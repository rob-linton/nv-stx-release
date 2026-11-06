//! `LbAdapter::list_uploads` and `list_parts` (C2 methods 12, 13; pilot multipart listing) over a store of real
//! encoded records and the sealed fixture's ports: what is listed (PRESERVE) and what never is (DENY: an aborted
//! upload, another bucket's, another namespace's, an unassigned peer, a part list asked under another key).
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
use core::num::NonZeroU64;
use core::task::{Context, Poll, Waker};
use nv_stx_auth::s3cred::date_start_ms;
use nv_stx_metadata::authority::{
    MultipartPartKey, NamespaceKey, PolicyStripeKey, Record, STRIPES, StripeScope,
};
use nv_stx_metadata::lb_adapter::{
    LbVerifiedContext, ListParts, ListPartsAnswer, ListUploads, ListUploadsAnswer,
};
use nv_stx_metadata::records::publication::PolicyStripe;
use nv_stx_types::generation::{CredentialGeneration, EndpointGeneration, PolicyGeneration};
use nv_stx_types::id::{
    BucketId, ClusterId, CredentialId, EndpointId, NamespaceId, NodeId, PrincipalId, TenantId,
};
use nv_stx_types::{CredentialRef, NamespaceScope, PolicyGuardKey, PolicyGuardSet, ServiceRole};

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
fn other_bucket() -> BucketId {
    BucketId::from_bytes([0x43; 16]).unwrap()
}
fn node(b: u8) -> NodeId {
    NodeId::from_bytes([b; 16]).unwrap()
}
fn up(n: u8) -> UploadId {
    UploadId::from_bytes([n; 16]).unwrap()
}

/// Endpoint 0x45 at 7 is namespace A; lb node 0x4C is assigned to A only.
fn fixture() -> LbAdapterFixture {
    LbAdapterFixture::for_test(FixtureParts {
        endpoints: vec![(
            EndpointId::from_bytes([0x45; 16]).unwrap(),
            EndpointGeneration::new(7).unwrap(),
            a(),
        )],
        assignments: vec![(node(0x4C), a())],
        credentials: vec![],
        now_ms: date_start_ms(*b"20261106").unwrap(),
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

fn upload(id: UploadId, key: &str, state: UploadState, initiated_ms: u64) -> MultipartUpload {
    MultipartUpload {
        upload_id: id.as_bytes().to_vec(),
        key: key.as_bytes().to_vec(),
        initiated_ns: initiated_ms * NS_PER_MS,
        owner_principal: vec![0x0F; 16],
        state: state as i32,
        policy_generation: 4,
        encryption_profile: vec![0xE0; 16],
        ..Default::default()
    }
}

fn part(n: u32) -> MultipartPart {
    MultipartPart {
        part_number: n,
        part_generation: 1,
        attempt: 1,
        size: 5 << 20,
        etag: format!("\"{n:032x}\"").into_bytes(),
        staged_manifest_id: vec![0x5A; 16],
        uploaded_ns: 1_762_000_000_000 * NS_PER_MS + u64::from(n),
        ..Default::default()
    }
}

/// A's stripes at generation 4. In A's bucket: `k1` (up 1, initiated, parts 1-3), `k0` (up 2, initiated), `gone` (up 3,
/// aborted); `secret` (up 4) in another bucket of A, and `secret` (up 5) in B.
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
        (a(), bucket(), up(1), "k1", UploadState::Initiated, 20),
        (a(), bucket(), up(2), "k0", UploadState::Initiated, 30),
        (a(), bucket(), up(3), "gone", UploadState::Aborted, 10),
        (
            a(),
            other_bucket(),
            up(4),
            "secret",
            UploadState::Initiated,
            10,
        ),
        (b(), bucket(), up(5), "secret", UploadState::Initiated, 10),
    ];
    for (s, bkt, id, k, st, ms) in rows {
        let key = MultipartUploadKey {
            bucket: bkt,
            upload: id,
        }
        .encode_in(&s)
        .unwrap();
        let mut u = upload(id, k, st, ms);
        if id == up(2) {
            // initiated by a principal other than the owner
            u.initiator = vec![0x1E; 16];
        }
        put(&mut m, &s, key, &u);
    }
    for n in [3u16, 1, 2] {
        let key = MultipartPartKey {
            bucket: bucket(),
            upload: up(1),
            part: n,
        }
        .encode_in(&a())
        .unwrap();
        put(&mut m, &a(), key, &part(u32::from(n)));
    }
    // the aborted upload's leftover part is never listed
    let key = MultipartPartKey {
        bucket: bucket(),
        upload: up(3),
        part: 1,
    }
    .encode_in(&a())
    .unwrap();
    put(&mut m, &a(), key, &part(1));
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

fn adapter(fx: &LbAdapterFixture) -> Fx<'_> {
    adapter_over(fx, store())
}

fn adapter_over(fx: &LbAdapterFixture, store: MemPolicyStore) -> Fx<'_> {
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

fn ctx() -> LbVerifiedContext {
    LbVerifiedContext {
        endpoint: EndpointId::from_bytes([0x45; 16]).unwrap(),
        endpoint_generation: EndpointGeneration::new(7).unwrap(),
        scope: a(),
        principal: PrincipalId::from_bytes([0x0F; 16]).unwrap(),
        credential: CredentialRef {
            id: CredentialId::from_bytes([0x43; 16]).unwrap(),
            generation: CredentialGeneration::new(3).unwrap(),
        },
        policy_generation: PolicyGeneration::new(4).unwrap(),
        guards: PolicyGuardSet::new(vec![(
            PolicyGuardKey::NsPolicy { stripe: 3 },
            NonZeroU64::new(4).unwrap(),
        )])
        .unwrap(),
    }
}

fn lb(n: u8) -> ServiceInstanceRef {
    ServiceInstanceRef {
        node: node(n),
        role: ServiceRole::Lb,
    }
}

fn uploads(
    ad: &Fx<'_>,
    peer: &ServiceInstanceRef,
    prefix: &str,
    max: u16,
) -> Result<ListUploadsAnswer, nv_stx_errors::ErrorCode> {
    uploads_after(ad, peer, prefix, max, &[], None)
}

fn uploads_after(
    ad: &Fx<'_>,
    peer: &ServiceInstanceRef,
    prefix: &str,
    max: u16,
    key_marker: &[u8],
    upload_id_marker: Option<UploadId>,
) -> Result<ListUploadsAnswer, nv_stx_errors::ErrorCode> {
    let r = ListUploads {
        ctx: ctx(),
        bucket: bucket(),
        prefix: prefix.as_bytes().to_vec(),
        max_uploads: max,
        key_marker: key_marker.to_vec(),
        upload_id_marker,
    };
    let bytes = wire::encode_list_uploads(&r).unwrap();
    run(ad.list_uploads(peer, &bytes))
        .map(|b| wire::decode_list_uploads_answer(&b).unwrap())
        .map_err(|e| e.code())
}

fn parts(
    ad: &Fx<'_>,
    key: &str,
    id: UploadId,
    marker: u16,
    max: u16,
) -> Result<ListPartsAnswer, nv_stx_errors::ErrorCode> {
    let r = ListParts {
        ctx: ctx(),
        bucket: bucket(),
        key: key.as_bytes().to_vec(),
        upload: id,
        part_number_marker: marker,
        max_parts: max,
    };
    let bytes = wire::encode_list_parts(&r).unwrap();
    run(ad.list_parts(&lb(0x4C), &bytes))
        .map(|b| wire::decode_list_parts_answer(&b).unwrap())
        .map_err(|e| e.code())
}

#[test]
fn list_uploads_shows_the_buckets_initiated_uploads_by_key_and_nothing_else() {
    let fx = fixture();
    let ad = adapter(&fx);
    // PRESERVE: k0 then k1 (key order), each with its upload ID and initiation time
    let got = uploads(&ad, &lb(0x4C), "", 1_000).unwrap();
    let listed: Vec<(&[u8], UploadId, u64)> = got
        .uploads
        .iter()
        .map(|u| (u.key.as_slice(), u.upload, u.initiated_ms))
        .collect();
    assert_eq!(
        listed,
        vec![(&b"k0"[..], up(2), 30), (&b"k1"[..], up(1), 20)]
    );
    assert!(!got.is_truncated);
    // DENY: the aborted upload, another bucket's and another namespace's are never listed
    assert!(
        got.uploads
            .iter()
            .all(|u| u.key != b"gone" && u.key != b"secret")
    );
    // the prefix and max-uploads
    assert_eq!(
        uploads(&ad, &lb(0x4C), "k1", 1_000).unwrap().uploads.len(),
        1
    );
    let one = uploads(&ad, &lb(0x4C), "", 1).unwrap();
    assert_eq!(one.uploads.len(), 1);
    assert!(one.is_truncated);
    // DENY: an lb node not assigned to the endpoint's namespace is refused before any read
    assert_eq!(
        uploads(&ad, &lb(0x4D), "", 1_000).unwrap_err(),
        nv_stx_errors::auz::AUZ_SERVICE_NOT_ASSIGNED
    );
}

/// An upload ID whose bytes order by `n` (the `0x30` range's scan order).
fn up_n(hi: u8, n: u32) -> UploadId {
    let mut b = [0u8; 16];
    b[0] = hi;
    b[1..5].copy_from_slice(&n.to_be_bytes());
    b[15] = 1;
    UploadId::from_bytes(b).unwrap()
}

#[test]
fn many_old_uploads_never_hide_an_in_flight_one_and_the_markers_page_through_all() {
    // 12,000 completed or aborted uploads come first in the 0x30 scan order (upload ID 0x01..), past the old 10,000
    // record cap; then 1,200 in-flight `live/NNNN` uploads and the in-flight `zz` with the highest ID
    let mut m = store();
    let mut put_upload = |id: UploadId, key: &str, st: UploadState| {
        let k = MultipartUploadKey {
            bucket: bucket(),
            upload: id,
        }
        .encode_in(&a())
        .unwrap();
        put(&mut m, &a(), k, &upload(id, key, st, 40));
    };
    for i in 0..12_000u32 {
        let st = if i % 2 == 0 {
            UploadState::Completed
        } else {
            UploadState::Aborted
        };
        put_upload(up_n(0x01, i), &format!("old/{i:05}"), st);
    }
    for i in 0..1_200u32 {
        put_upload(
            up_n(0x80, i),
            &format!("live/{:04}", 1_199 - i),
            UploadState::Initiated,
        );
    }
    put_upload(up_n(0xFE, 0), "zz", UploadState::Initiated);
    let fx = fixture();
    let ad = adapter_over(&fx, m);

    // PRESERVE: the in-flight upload behind 12,000 old records is listed
    let zz = uploads(&ad, &lb(0x4C), "zz", 1_000).unwrap();
    assert_eq!(zz.uploads.len(), 1, "the in-flight upload is not hidden");
    assert_eq!(zz.uploads[0].upload, up_n(0xFE, 0));
    assert!(!zz.is_truncated);

    // walking the pages by the next markers lists every in-flight upload once, in key order, and nothing terminal
    let mut seen: Vec<Vec<u8>> = Vec::new();
    let (mut km, mut um) = (Vec::new(), None);
    let mut pages = 0;
    loop {
        let page = uploads_after(&ad, &lb(0x4C), "", 1_000, &km, um).unwrap();
        pages += 1;
        seen.extend(page.uploads.iter().map(|u| u.key.clone()));
        if !page.is_truncated {
            break;
        }
        let last = page.uploads.last().unwrap();
        km = last.key.clone();
        um = Some(last.upload);
        assert!(pages < 5, "the walk ends");
    }
    assert_eq!(pages, 2);
    let mut want: Vec<Vec<u8>> = vec![b"k0".to_vec(), b"k1".to_vec()];
    want.extend((0..1_200u32).map(|i| format!("live/{i:04}").into_bytes()));
    want.push(b"zz".to_vec());
    want.sort();
    assert_eq!(seen, want);

    // key-marker alone skips the marker key's uploads; with upload-id-marker, its later uploads follow
    let after_k0 = uploads_after(&ad, &lb(0x4C), "k", 1_000, b"k0", None).unwrap();
    assert_eq!(
        after_k0
            .uploads
            .iter()
            .map(|u| u.key.as_slice())
            .collect::<Vec<_>>(),
        vec![&b"k1"[..]]
    );
    let below = uploads_after(&ad, &lb(0x4C), "k", 1_000, b"k1", Some(up_n(0x00, 0))).unwrap();
    assert_eq!(
        below.uploads.len(),
        1,
        "k1's upload ID is above the marker: listed"
    );
    let at = uploads_after(&ad, &lb(0x4C), "k", 1_000, b"k1", Some(up(1))).unwrap();
    assert!(
        at.uploads.is_empty(),
        "the marker upload itself is not listed again"
    );
}

#[test]
fn list_parts_shows_an_initiated_uploads_parts_in_order_and_conceals_the_rest() {
    let fx = fixture();
    let ad = adapter(&fx);
    // PRESERVE: parts 1, 2, 3 with their sizes and ETags
    let got = parts(&ad, "k1", up(1), 0, 1_000).unwrap();
    let numbers: Vec<u16> = got.parts.iter().map(|p| p.part_number).collect();
    assert_eq!(numbers, vec![1, 2, 3]);
    assert_eq!(got.parts[1].etag, format!("\"{:032x}\"", 2).into_bytes());
    assert_eq!(got.parts[0].size, 5 << 20);
    assert!(!got.is_truncated);
    // the Initiator is the record's own: its owner when `initiator` is empty, else the principal it names
    assert_eq!(got.initiator.as_bytes(), &[0x0F; 16]);
    let other = parts(&ad, "k0", up(2), 0, 1_000).unwrap();
    assert!(other.parts.is_empty());
    assert_eq!(other.initiator.as_bytes(), &[0x1E; 16]);
    assert_eq!(
        parts(&ad, "k0", up(2), 0, 0).unwrap().initiator.as_bytes(),
        &[0x1E; 16],
        "max-parts=0 names it too"
    );
    // paging by part-number-marker
    let first = parts(&ad, "k1", up(1), 0, 2).unwrap();
    assert!(first.is_truncated);
    assert_eq!(first.next_part_number_marker, 2);
    let rest = parts(&ad, "k1", up(1), 2, 2).unwrap();
    assert_eq!(
        rest.parts.iter().map(|p| p.part_number).collect::<Vec<_>>(),
        vec![3]
    );
    // DENY: another key's upload, an aborted upload, an unknown upload and another bucket's upload are all the one
    // concealed answer (NoSuchUpload)
    for (key, id) in [
        ("k0", up(1)),
        ("gone", up(3)),
        ("k1", up(9)),
        ("secret", up(4)),
    ] {
        assert_eq!(
            parts(&ad, key, id, 0, 1_000).unwrap_err(),
            err::ERR_CONCEALED_NOT_FOUND,
            "{key}"
        );
    }
}

#[test]
fn serve_meta_routes_methods_12_and_13() {
    let fx = fixture();
    let ad = adapter(&fx);
    let r = ListUploads {
        ctx: ctx(),
        bucket: bucket(),
        prefix: Vec::new(),
        max_uploads: 10,
        key_marker: Vec::new(),
        upload_id_marker: None,
    };
    let body = run(ad.serve_meta(
        &lb(0x4C),
        method::LIST_UPLOADS,
        &wire::encode_list_uploads(&r).unwrap(),
    ))
    .map_err(|e| match e {
        ServeMetaError::Failed(e) => e.code(),
        ServeMetaError::MethodUnsupported => panic!("method 12 unsupported"),
    })
    .unwrap();
    assert_eq!(
        wire::decode_list_uploads_answer(&body)
            .unwrap()
            .uploads
            .len(),
        2
    );
}
