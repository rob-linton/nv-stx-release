//! `LbAdapter::list_objects` (C2 method 10; XO ruling R1, 6 November 2026), both halves, over a store of real encoded
//! records and the sealed fixture's ports.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use super::*;
use crate::lb_adapter::{AdapterPorts, ServeMetaError, method};
use crate::record_value::encode_owned;
use crate::test_doubles::{FixtureParts, LbAdapterFixture, MemPolicyStore};
use crate::token_seal::RingKeyState;
use core::task::{Context, Poll, Waker};
use nv_stx_auth::s3cred::date_start_ms;
use nv_stx_metadata::authority::{
    NamespaceKey, ObjectHeadKey, PolicyStripeKey, Record, STRIPES, StripeScope,
};
use nv_stx_metadata::lb_adapter::LbVerifiedContext;
use nv_stx_metadata::records::publication::{
    EntryKind, HeadSummary, ManifestRootRef, PolicyStripe,
};
use nv_stx_types::generation::{CredentialGeneration, EndpointGeneration, PolicyGeneration};
use nv_stx_types::id::{
    BucketId, ClusterId, CredentialId, EndpointId, NamespaceId, NodeId, PrincipalId, TenantId,
};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::{CredentialRef, PolicyGuardKey, PolicyGuardSet, ServiceRole};

fn run<F: core::future::Future>(f: F) -> F::Output {
    let mut f = core::pin::pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("an in-memory read waited"),
    }
}

fn scope(n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
    }
}
fn a() -> NamespaceScope {
    scope(0x22)
}
fn b() -> NamespaceScope {
    scope(0x23)
}
fn bucket() -> BucketId {
    BucketId::from_bytes([0x42; 16]).unwrap()
}
fn node(b: u8) -> NodeId {
    NodeId::from_bytes([b; 16]).unwrap()
}
fn now() -> u64 {
    date_start_ms(*b"20261106").unwrap() + 3_600_000
}

/// Endpoint 0x45 at 7 is namespace A, 0x46 at 1 is namespace B; lb node 0x4C is assigned to A only.
fn fixture() -> LbAdapterFixture {
    LbAdapterFixture::for_test(FixtureParts {
        endpoints: vec![
            (
                EndpointId::from_bytes([0x45; 16]).unwrap(),
                EndpointGeneration::new(7).unwrap(),
                a(),
            ),
            (
                EndpointId::from_bytes([0x46; 16]).unwrap(),
                EndpointGeneration::new(1).unwrap(),
                b(),
            ),
        ],
        assignments: vec![(node(0x4C), a())],
        credentials: vec![],
        now_ms: now(),
        ring_key: zeroize::Zeroizing::new([0x6B; 32]),
        principal_mirrors: vec![],
        principal_facts: vec![],
        tenant_mirrors: vec![],
        namespace_owners: vec![],
        namespace_authorities: vec![],
        token_root: vec![(
            1,
            RingKeyState::Active,
            u64::MAX,
            zeroize::Zeroizing::new([0x7C; 32]),
        )],
        token_root_active: Some(1),
        cluster: ClusterId::from_bytes([0xC1; 16]).unwrap(),
        holders: vec![],
    })
    .unwrap()
}

fn put<R: Record>(m: &mut MemPolicyStore, owner: &NamespaceScope, key: Vec<u8>, body: &R) {
    let v = encode_owned(owner, &key, body).unwrap();
    m.insert(key, v);
}

fn head(
    owner: &NamespaceScope,
    bkt: BucketId,
    k: &str,
    kind: EntryKind,
    len: u64,
) -> (Vec<u8>, ObjectHead) {
    let object = kind == EntryKind::Object;
    (
        ObjectHeadKey {
            bucket: bkt,
            key: ObjectKey::from_wire_bytes(k.as_bytes()).unwrap(),
        }
        .encode_in(owner)
        .unwrap(),
        ObjectHead {
            current: vec![0x77; 16],
            current_kind: kind as i32,
            last_version_seq: 1,
            manifest_root: object.then(|| ManifestRootRef {
                manifest_id: vec![0x34; 16],
                page_count: 1,
                root_digest: vec![0xAB; 32],
                page_format_version: 1,
            }),
            summary: Some(HeadSummary {
                logical_length: if object { len } else { 0 },
                etag: if object { b"\"e1\"".to_vec() } else { vec![] },
                last_modified_ns: 1_762_000_000_123_456_789,
                storage_class: 0,
                tso_ordered: false,
            }),
            head_revision: 1,
            last_commit_id: vec![0x99; 16],
            ..Default::default()
        },
    )
}

/// Both namespaces' stripes at generation 4; in A's bucket: `a.txt`, `photos/1.jpg`, `photos/2.jpg`, `zz`, and the
/// delete marker `gone`; `secret` in another bucket of A and in B's bucket.
fn store() -> MemPolicyStore {
    let mut m = MemPolicyStore::default();
    for s in [a(), b()] {
        for stripe in 0..STRIPES {
            let k = PolicyStripeKey {
                scope: StripeScope::Namespace,
                stripe,
            }
            .encode_in(&s)
            .unwrap();
            put(
                &mut m,
                &s,
                k,
                &PolicyStripe {
                    policy_generation: 4,
                },
            );
        }
    }
    let rows = [
        (a(), bucket(), "a.txt", EntryKind::Object),
        (a(), bucket(), "photos/1.jpg", EntryKind::Object),
        (a(), bucket(), "photos/2.jpg", EntryKind::Object),
        (a(), bucket(), "zz", EntryKind::Object),
        (a(), bucket(), "gone", EntryKind::DeleteMarker),
        (
            a(),
            BucketId::from_bytes([0x43; 16]).unwrap(),
            "secret",
            EntryKind::Object,
        ),
        (b(), bucket(), "secret", EntryKind::Object),
    ];
    for (s, bkt, k, kind) in rows {
        let (key, h) = head(&s, bkt, k, kind, 4_000);
        put(&mut m, &s, key, &h);
    }
    m
}

type Fx<'a> = LbAdapter<
    &'a LbAdapterFixture,
    &'a LbAdapterFixture,
    MemPolicyStore,
    &'a LbAdapterFixture,
    &'a LbAdapterFixture,
    &'a LbAdapterFixture,
    &'a LbAdapterFixture,
    &'a LbAdapterFixture,
>;

fn adapter(fx: &LbAdapterFixture, store: MemPolicyStore) -> Fx<'_> {
    LbAdapter::new(AdapterPorts {
        endpoints: fx,
        assignments: fx,
        store,
        guards: fx,
        opener: fx,
        clock: fx,
        ring: fx,
        holders: fx,
        cluster: fx.cluster(),
    })
}

fn ctx(principal: u8, policy_generation: u64) -> LbVerifiedContext {
    LbVerifiedContext {
        endpoint: EndpointId::from_bytes([0x45; 16]).unwrap(),
        endpoint_generation: EndpointGeneration::new(7).unwrap(),
        scope: a(),
        principal: PrincipalId::from_bytes([principal; 16]).unwrap(),
        credential: CredentialRef {
            id: CredentialId::from_bytes([0x43; 16]).unwrap(),
            generation: CredentialGeneration::new(3).unwrap(),
        },
        policy_generation: PolicyGeneration::new(policy_generation).unwrap(),
        guards: PolicyGuardSet::new(vec![(
            PolicyGuardKey::NsPolicy { stripe: 3 },
            NonZeroU64::new(4).unwrap(),
        )])
        .unwrap(),
    }
}

fn req(prefix: &str, delimiter: &str, max_keys: u16) -> ListObjects {
    ListObjects {
        ctx: ctx(0x0F, 4),
        bucket: bucket(),
        prefix: prefix.as_bytes().to_vec(),
        delimiter: delimiter.as_bytes().to_vec(),
        start_after: Vec::new(),
        continuation: None,
        max_keys,
        encoding_url: false,
    }
}

fn lb() -> ServiceInstanceRef {
    ServiceInstanceRef {
        node: node(0x4C),
        role: ServiceRole::Lb,
    }
}

fn ask(
    a: &Fx<'_>,
    peer: &ServiceInstanceRef,
    r: &ListObjects,
) -> Result<ListObjectsAnswer, nv_stx_errors::ErrorCode> {
    let bytes = wire::encode_list_objects(r).unwrap();
    run(a.list_objects(peer, &bytes))
        .map(|b| wire::decode_list_objects_answer(&b).unwrap())
        .map_err(|e| e.code())
}

fn keys(ans: &ListObjectsAnswer) -> Vec<String> {
    ans.entries
        .iter()
        .map(|e| String::from_utf8(e.key.clone()).unwrap())
        .collect()
}

#[test]
fn preserve_the_bucket_lists_its_objects_in_key_order_and_nothing_else() {
    let fx = fixture();
    let ad = adapter(&fx, store());
    let ans = ask(&ad, &lb(), &req("", "", 1_000)).unwrap();
    // DENY half: the delete marker, another bucket's key and namespace B's key are absent
    assert_eq!(keys(&ans), ["a.txt", "photos/1.jpg", "photos/2.jpg", "zz"]);
    assert!(!ans.is_truncated && ans.next_continuation.is_none());
    let e = &ans.entries[0];
    assert_eq!(
        (e.logical_length, e.etag.as_slice()),
        (4_000, &b"\"e1\""[..])
    );
    assert_eq!(e.last_modified_ms, 1_762_000_000_123);
    // a prefix and a delimiter
    let ans = ask(&ad, &lb(), &req("", "/", 1_000)).unwrap();
    assert_eq!(keys(&ans), ["a.txt", "zz"]);
    assert_eq!(ans.common_prefixes, vec![b"photos/".to_vec()]);
    let ans = ask(&ad, &lb(), &req("photos/", "/", 1_000)).unwrap();
    assert_eq!(keys(&ans), ["photos/1.jpg", "photos/2.jpg"]);
    // start-after
    let mut r = req("", "", 1_000);
    r.start_after = b"photos/1.jpg".to_vec();
    assert_eq!(keys(&ask(&ad, &lb(), &r).unwrap()), ["photos/2.jpg", "zz"]);
    // max-keys 0: an empty, non-truncated page
    let ans = ask(&ad, &lb(), &req("", "", 0)).unwrap();
    assert!(ans.entries.is_empty() && !ans.is_truncated);
}

#[test]
fn preserve_pages_follow_their_token_to_the_end() {
    let fx = fixture();
    let ad = adapter(&fx, store());
    let mut r = req("", "", 2);
    let p1 = ask(&ad, &lb(), &r).unwrap();
    assert_eq!(keys(&p1), ["a.txt", "photos/1.jpg"]);
    assert!(p1.is_truncated);
    r.continuation = p1.next_continuation;
    // a token wins over start-after
    r.start_after = b"zz".to_vec();
    let p2 = ask(&ad, &lb(), &r).unwrap();
    assert_eq!(keys(&p2), ["photos/2.jpg", "zz"]);
    // the scan ended exactly at max-keys, so the third page is the empty last one or none at all
    if p2.is_truncated {
        r.continuation = p2.next_continuation;
        let p3 = ask(&ad, &lb(), &r).unwrap();
        assert!(p3.entries.is_empty() && !p3.is_truncated);
    }
}

#[test]
fn deny_a_token_for_another_principal_query_or_bucket_before_any_read() {
    let fx = fixture();
    let ad = adapter(&fx, store());
    let p1 = ask(&ad, &lb(), &req("", "", 1)).unwrap();
    let token = p1.next_continuation.unwrap();
    let before = ad.ports().store.snapshots();
    let mut other_principal = req("", "", 1);
    other_principal.ctx = ctx(0x0E, 4);
    let mut other_query = req("photos/", "", 1);
    // Per SEAM-07 §3.13, encoding-type is a fingerprint input, so the same token under url encoding is another query
    let mut other_encoding = req("", "", 1);
    other_encoding.encoding_url = true;
    let mut other_bucket = req("", "", 1);
    other_bucket.bucket = BucketId::from_bytes([0x43; 16]).unwrap();
    let mut tampered = req("", "", 1);
    let mut t = token.clone();
    let last = t.len() - 1;
    t[last] ^= 1;
    tampered.continuation = Some(t);
    for r in [
        &mut other_principal,
        &mut other_query,
        &mut other_encoding,
        &mut other_bucket,
    ] {
        r.continuation = Some(token.clone());
    }
    for r in [
        &other_principal,
        &other_query,
        &other_encoding,
        &other_bucket,
        &tampered,
    ] {
        assert_eq!(
            ask(&ad, &lb(), r).unwrap_err(),
            nv_stx_errors::md::MD_TOKEN_INVALID
        );
    }
    assert_eq!(
        ad.ports().store.snapshots(),
        before,
        "a refused token read nothing"
    );
    // PRESERVE: the same request with its own token continues
    let mut own = req("", "", 1);
    own.continuation = Some(token);
    assert_eq!(keys(&ask(&ad, &lb(), &own).unwrap()), ["photos/1.jpg"]);
}

#[test]
fn deny_the_acceptance_rule_before_any_read_and_a_moved_policy_after_it() {
    let fx = fixture();
    let ad = adapter(&fx, store());
    let storage = ServiceInstanceRef {
        node: node(0x4C),
        role: ServiceRole::Storage,
    };
    let unassigned = ServiceInstanceRef {
        node: node(0x4D),
        role: ServiceRole::Lb,
    };
    let mut foreign_scope = req("", "", 10);
    foreign_scope.ctx.scope = b();
    for (peer, r) in [
        (&storage, req("", "", 10)),
        (&unassigned, req("", "", 10)),
        (&lb(), foreign_scope),
    ] {
        assert_eq!(
            ask(&ad, peer, &r).unwrap_err(),
            nv_stx_errors::auz::AUZ_SERVICE_NOT_ASSIGNED
        );
    }
    assert_eq!(
        ad.ports().store.snapshots(),
        0,
        "no refused request read the store"
    );
    let mut moved = req("", "", 10);
    moved.ctx = ctx(0x0F, 5);
    assert_eq!(
        ask(&ad, &lb(), &moved).unwrap_err(),
        nv_stx_errors::auz::AUZ_POLICY_CHANGED
    );
}

#[test]
fn serve_meta_method_10_is_list_objects() {
    let fx = fixture();
    let ad = adapter(&fx, store());
    let bytes = wire::encode_list_objects(&req("", "/", 1_000)).unwrap();
    let out = match run(ad.serve_meta(&lb(), method::LIST_OBJECTS, &bytes)) {
        Ok(b) => b,
        Err(ServeMetaError::Failed(e)) => panic!("{:?}", e.code()),
        Err(e) => panic!("{e:?}"),
    };
    let ans = wire::decode_list_objects_answer(&out).unwrap();
    assert_eq!(keys(&ans), ["a.txt", "zz"]);
}
