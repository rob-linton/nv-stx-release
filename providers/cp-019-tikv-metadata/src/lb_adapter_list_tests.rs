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
use nv_stx_metadata::lb_adapter::{LbVerifiedContext, ListEntry};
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
        versions: None,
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

// --- S4.6 slice 3b: the versions mode -------------------------------------------------------------------------------

fn generation(n: u8) -> InternalGenerationId {
    InternalGenerationId::from_bytes([n; 16]).unwrap()
}

/// One stored version of `k` with its order row: generation `n`, sequence `seq`, `null` or versioned, a marker or not.
fn version(
    m: &mut MemPolicyStore,
    s: &NamespaceScope,
    bkt: BucketId,
    (k, n, seq, null, marker): (&str, u8, u64, bool, bool),
) {
    use nv_stx_metadata::authority::FAMILY_OBJECT_VERSION_ORDER;
    use nv_stx_metadata::key::KeyBuf;
    let key = ObjectKey::from_wire_bytes(k.as_bytes()).unwrap();
    let kind = if marker {
        EntryKind::DeleteMarker
    } else {
        EntryKind::Object
    };
    let vk = ObjectVersionKey {
        bucket: bkt,
        key,
        generation: generation(n),
    }
    .encode_in(s)
    .unwrap();
    put(
        m,
        s,
        vk,
        &ObjectVersion {
            generation: vec![n; 16],
            version_seq: seq,
            public_version: if null {
                PublicVersionKind::Null
            } else {
                PublicVersionKind::Versioned
            } as i32,
            kind: kind as i32,
            commit_id: vec![0x99; 16],
            committed_at_ns: 1_762_000_000_000_000_000 + i64::from(n) * 1_000_000,
            logical_length: if marker { 0 } else { u64::from(n) * 10 },
            etag: if marker {
                Vec::new()
            } else {
                b"\"e\"".to_vec()
            },
            manifest_root: (!marker).then(|| ManifestRootRef {
                manifest_id: vec![0x34; 16],
                page_count: 1,
                root_digest: vec![0xAB; 32],
                page_format_version: 1,
            }),
            representation: Some(nv_stx_metadata::records::publication::Representation {
                encryption_profile: vec![0x36; 16],
                pipeline_digest_alg: 1,
                pipeline_digest: vec![0x37; 32],
                record_format_version: 1,
            }),
            policy_generation: 4,
            placement_generation: 9,
            owner_principal: vec![6; 16],
            ..Default::default()
        },
    );
    // the order row's key as the publication writes it: in the object's group (§3.4.4, D37 K1)
    let mut kb = KeyBuf::object_group(
        s.tenant.as_bytes(),
        s.namespace.as_bytes(),
        bkt.as_bytes(),
        k.as_bytes(),
        FAMILY_OBJECT_VERSION_ORDER,
    )
    .unwrap();
    kb.inv_u64(seq);
    let ok = kb.finish().unwrap();
    put(
        m,
        s,
        ok,
        &ObjectVersionOrder {
            generation: vec![n; 16],
            kind: kind as i32,
        },
    );
}

/// [`store`], plus a versioned history in A's bucket: `k` has versions 0x61 and 0x62 and the current delete marker
/// 0x63; `n` has the null version 0x65 (current), which superseded the null version 0x64 whose rows remain; `old` is
/// an unversioned overwrite's leftover (its head names 0x67 as current and null, the order row also holds 0x66).
/// Another bucket of A and namespace B hold versions of `k` too.
fn versioned_store() -> MemPolicyStore {
    let mut m = store();
    let heads = [
        ("k", 0x63, EntryKind::DeleteMarker, vec![]),
        ("n", 0x65, EntryKind::Object, vec![0x65; 16]),
        ("old", 0x67, EntryKind::Object, vec![0x67; 16]),
    ];
    for (k, cur, kind, null) in heads {
        let (key, mut h) = head(&a(), bucket(), k, kind, 10);
        h.current = vec![cur; 16];
        h.null_version = null;
        put(&mut m, &a(), key, &h);
    }
    for row in [
        ("k", 0x61, 1, false, false),
        ("k", 0x62, 2, false, false),
        ("k", 0x63, 3, false, true),
        ("n", 0x64, 1, true, false),
        ("n", 0x65, 2, true, false),
        ("old", 0x66, 1, true, false),
        ("old", 0x67, 2, true, false),
    ] {
        version(&mut m, &a(), bucket(), row);
    }
    let other = BucketId::from_bytes([0x43; 16]).unwrap();
    version(&mut m, &a(), other, ("k", 0x71, 1, false, false));
    version(&mut m, &b(), bucket(), ("k", 0x72, 1, false, false));
    m
}

fn versions_req(max_keys: u16) -> ListObjects {
    ListObjects {
        versions: Some(VersionListing { after: None }),
        ..req("", "", max_keys)
    }
}

/// (key, generation byte, null, latest, delete marker) of each entry.
fn listed_versions_of(ans: &ListObjectsAnswer) -> Vec<(String, u8, bool, bool, bool)> {
    ans.entries
        .iter()
        .map(|e| {
            let v = e.version.expect("a versions page names each version");
            (
                String::from_utf8(e.key.clone()).unwrap(),
                v.generation.as_bytes()[0],
                v.null,
                v.latest,
                v.delete_marker,
            )
        })
        .collect()
}

/// ALLOW: a versioned bucket lists every version of each key, newest first, with its own ID, latest flag and marker
/// flag; the current delete marker is listed (no length or ETag). DENY on the same fixture: a superseded null
/// version, another bucket's and another namespace's versions are never listed.
#[test]
fn versions_mode_lists_each_live_version_newest_first_and_nothing_else() {
    let fx = fixture();
    let ad = adapter(&fx, versioned_store());
    let ans = ask(&ad, &lb(), &versions_req(1_000)).unwrap();
    assert_eq!(
        listed_versions_of(&ans),
        [
            ("k".to_owned(), 0x63, false, true, true),
            ("k".to_owned(), 0x62, false, false, false),
            ("k".to_owned(), 0x61, false, false, false),
            ("n".to_owned(), 0x65, true, true, false),
            ("old".to_owned(), 0x67, true, true, false),
        ]
    );
    assert!(!ans.is_truncated);
    let marker = &ans.entries[0];
    assert_eq!((marker.logical_length, marker.etag.len()), (0, 0));
    assert_eq!(ans.entries[1].logical_length, 0x62 * 10);
    // the head page of the same bucket is untouched: current objects only, no version facts
    let heads = ask(&ad, &lb(), &req("", "", 1_000)).unwrap();
    assert!(heads.entries.iter().all(|e| e.version.is_none()));
    assert!(!keys(&heads).contains(&"k".to_owned()));
}

/// PRESERVE: pages follow their `ListVersions` token mid-key; a version marker resumes after that version of the
/// key-marker's key (`null` included), and a marker naming none of the key's versions resumes after the key. DENY: a
/// ListObjectsV2 token is refused on a versions page, and a versions token on a head page.
#[test]
fn versions_pages_resume_mid_key_and_after_a_version_marker() {
    let fx = fixture();
    let ad = adapter(&fx, versioned_store());
    let mut r = versions_req(2);
    let p1 = ask(&ad, &lb(), &r).unwrap();
    assert_eq!(
        listed_versions_of(&p1)
            .iter()
            .map(|v| v.1)
            .collect::<Vec<_>>(),
        [0x63, 0x62]
    );
    assert!(p1.is_truncated);
    let token = p1.next_continuation.clone().unwrap();
    r.continuation = Some(token.clone());
    let p2 = ask(&ad, &lb(), &r).unwrap();
    assert_eq!(
        listed_versions_of(&p2)
            .iter()
            .map(|v| v.1)
            .collect::<Vec<_>>(),
        [0x61, 0x65]
    );
    // a version marker: after k's 0x62 come its 0x61 and the next keys
    let after = |k: &str, m: Option<VersionMarker>| ListObjects {
        start_after: k.as_bytes().to_vec(),
        versions: Some(VersionListing { after: m }),
        ..req("", "", 1_000)
    };
    let gens = |r: &ListObjects| -> Vec<u8> {
        listed_versions_of(&ask(&ad, &lb(), r).unwrap())
            .iter()
            .map(|v| v.1)
            .collect()
    };
    assert_eq!(
        gens(&after(
            "k",
            Some(VersionMarker::Generation(generation(0x62)))
        )),
        [0x61, 0x65, 0x67]
    );
    // `null`: after n's null version 0x65
    assert_eq!(gens(&after("n", Some(VersionMarker::Null))), [0x67]);
    // no version marker: after every version of k
    assert_eq!(gens(&after("k", None)), [0x65, 0x67]);
    // a marker naming none of k's versions (another bucket's 0x71): after every version of k
    assert_eq!(
        gens(&after(
            "k",
            Some(VersionMarker::Generation(generation(0x71)))
        )),
        [0x65, 0x67]
    );
    // DENY: a head page's token on a versions page, and a versions token on a head page
    let head_token = ask(&ad, &lb(), &req("", "", 1))
        .unwrap()
        .next_continuation
        .unwrap();
    let mut crossed = versions_req(2);
    crossed.continuation = Some(head_token);
    assert_eq!(
        ask(&ad, &lb(), &crossed).unwrap_err(),
        nv_stx_errors::md::MD_TOKEN_INVALID
    );
    let mut crossed = req("", "", 2);
    crossed.continuation = Some(token);
    assert_eq!(
        ask(&ad, &lb(), &crossed).unwrap_err(),
        nv_stx_errors::md::MD_TOKEN_INVALID
    );
}

/// S4.6 slice 3b review H1 (XO: the prefix is an authz boundary under a prefix-conditioned list policy). DENY: a
/// key-marker (with or without a version-id-marker) outside the request's prefix never lists that key's versions:
/// after the prefix it is an empty page, before it the page is the prefix's own versions. ALLOW: the same marker
/// inside the prefix resumes after that version.
#[test]
fn versions_mode_never_lists_a_marker_key_outside_the_prefix() {
    let fx = fixture();
    let ad = adapter(&fx, versioned_store());
    let gens = |prefix: &str, k: &str, m: Option<VersionMarker>| -> Vec<(String, u8)> {
        let r = ListObjects {
            start_after: k.as_bytes().to_vec(),
            versions: Some(VersionListing { after: m }),
            ..req(prefix, "", 1_000)
        };
        listed_versions_of(&ask(&ad, &lb(), &r).unwrap())
            .into_iter()
            .map(|v| (v.0, v.1))
            .collect()
    };
    let k62 = Some(VersionMarker::Generation(generation(0x62)));
    // DENY: k sorts before prefix "n" and after prefix "a": none of k's versions, either side
    assert_eq!(gens("n", "k", k62), [("n".to_owned(), 0x65)]);
    assert!(gens("a", "k", k62).is_empty());
    assert!(gens("a", "k", Some(VersionMarker::Null)).is_empty());
    assert!(gens("a", "k", None).is_empty());
    // ALLOW: inside the prefix the marker resumes after k's 0x62
    assert_eq!(gens("k", "k", k62), [("k".to_owned(), 0x61)]);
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

// --- S6.28 step 2: heads in their object group (layout 4) ------------------------------------------------------------

/// Other grouped rows per object of A's bucket (RecordDirectory, a family LIST never reads): more than one LIST read's
/// row budget ([`crate::head_place::LIST_WALK_BUDGET`]) per object, and over the bucket more than a page's scan budget
/// (`list::SCAN_BUDGET`), so both the read's resume and the page's budget continuation fire. A read that resumes after
/// an object skips the rest of its group, so each object charges at most one read's budget: the bucket needs more
/// than `SCAN_BUDGET / LIST_WALK_BUDGET` objects, hence the extra objects `x0`..`x5`.
const FILLER_PER_OBJECT: u32 = 1_100;

fn with_group_filler(mut m: MemPolicyStore) -> MemPolicyStore {
    use nv_stx_metadata::authority::FAMILY_RECORD_DIRECTORY;
    use nv_stx_metadata::key::KeyBuf;
    let s = a();
    let extra: Vec<String> = (0..6).map(|i| format!("x{i}")).collect();
    for k in &extra {
        let (key, h) = head(&s, bucket(), k, EntryKind::Object, 1);
        put(&mut m, &s, key, &h);
    }
    let objects = [
        "a.txt",
        "gone",
        "k",
        "n",
        "old",
        "photos/1.jpg",
        "photos/2.jpg",
        "zz",
    ];
    for k in objects.into_iter().chain(extra.iter().map(String::as_str)) {
        for i in 0..FILLER_PER_OBJECT {
            let mut kb = KeyBuf::object_group(
                s.tenant.as_bytes(),
                s.namespace.as_bytes(),
                bucket().as_bytes(),
                k.as_bytes(),
                FAMILY_RECORD_DIRECTORY,
            )
            .unwrap();
            kb.inv_u64(u64::from(i));
            m.insert(kb.finish().unwrap(), vec![0xEE]);
        }
    }
    m
}

/// Every page of `r`, following each token to the end: (pages, all entries, all common prefixes, pages the scan
/// budget cut short: truncated with fewer than max-keys entries).
fn all_pages(ad: &Fx<'_>, mut r: ListObjects) -> (usize, Vec<ListEntry>, Vec<Vec<u8>>, usize) {
    let (mut pages, mut entries, mut prefixes, mut short) = (0, Vec::new(), Vec::new(), 0);
    loop {
        let p = ask(ad, &lb(), &r).unwrap();
        pages += 1;
        assert!(pages < 500, "no progress");
        if p.is_truncated && p.entries.len() + p.common_prefixes.len() < usize::from(r.max_keys) {
            short += 1;
        }
        entries.extend(p.entries);
        prefixes.extend(p.common_prefixes);
        if !p.is_truncated {
            return (pages, entries, prefixes, short);
        }
        r.continuation = Some(
            p.next_continuation
                .expect("a truncated page names its token"),
        );
    }
}

/// S6.28 step 2 (SEAM-03 INV-MD-08; the co-owner's condition 1, the step 2 review's H1): `list_objects` over the same
/// objects stored in layout 3 and in layout 4 lists the same entries and common prefixes, in the same order, for V2
/// with and without a delimiter, a prefix, and the versions mode, at max-keys 1, 2 and 1000, following every token.
/// Layout 4 walks each object's other grouped rows: its reads resume on their row budget and its pages stop on the
/// scan budget with a continuation (asserted to happen), and still no entry is skipped or listed twice.
#[test]
fn list_pages_read_the_same_entries_with_heads_in_their_group() {
    use crate::head_place::Placement;
    use nv_stx_metadata::authority::FAMILY_OBJECT_HEAD;
    let fx = fixture();
    let plain = with_group_filler(versioned_store());
    let mut grouped = with_group_filler(versioned_store());
    grouped.set_placement(Placement::HEADS_GROUPED);
    // the harness: every head is stored in its group, none at its plain key
    assert!(
        grouped
            .stored_keys()
            .iter()
            .all(|k| k.len() <= 34 || k[34] != FAMILY_OBJECT_HEAD)
    );
    assert!(
        plain
            .stored_keys()
            .iter()
            .any(|k| k.len() > 34 && k[34] == FAMILY_OBJECT_HEAD)
    );
    let (off, on) = (adapter(&fx, plain), adapter(&fx, grouped));
    let mut cut_short = 0;
    for max_keys in [1, 2, 1_000] {
        for (what, r) in [
            ("v2", req("", "", max_keys)),
            ("v2 /", req("", "/", max_keys)),
            ("photos/ /", req("photos/", "/", max_keys)),
            ("versions", versions_req(max_keys)),
        ] {
            let (_, want, want_p, short_off) = all_pages(&off, r.clone());
            let (_, got, got_p, short_on) = all_pages(&on, r);
            let names = |e: &[ListEntry]| -> Vec<String> {
                e.iter()
                    .map(|e| String::from_utf8(e.key.clone()).unwrap())
                    .collect()
            };
            assert!(
                got == want,
                "{what} max-keys {max_keys}: {:?} != {:?}",
                names(&got),
                names(&want)
            );
            assert_eq!(got_p, want_p, "{what} max-keys {max_keys}");
            assert!(!want.is_empty(), "{what}: the fixture lists something");
            assert_eq!(short_off, 0, "{what}: layout 3 walks no other rows");
            cut_short += short_on;
        }
    }
    // the page budget ran out under layout 4 and its continuation resumed without a gap (the equality above)
    assert!(cut_short > 0, "harness: the scan budget must cut a page");
}
