//! S4.19 task 1 slice 2: storage's namespace bucket reads at their checks and their view. ALLOW: both are on CP-023's
//! allowlist (never the host's), a well-formed request is admitted for the chain's namespace (and the get's bucket) and
//! the dispatch's principal at its generation, and the view is exactly five fields (no owner principal, nv-stx7's ruling
//! (b)) with the state's name and the record revision as the generation and the get's ETag. DENY: every other request shape is malformed before any grant; a
//! state code outside Active and Deleting, a name that is not UTF-8, a revision of 0, an unparseable ID and a record of
//! another bucket than its row or than the one asked have no view: the read answers `ERR_INTERNAL` (500), never a
//! mapped, lossy or skipped value.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_metadata::records::policy_state::BucketRecord;
use nv_stx_mgmt_api::dispatch::{PathParam, ScopeRef};
use nv_stx_mgmt_api::scc::{HOST_METHOD_METADATA_DISPATCH, Origin};
use nv_stx_types::id::{NamespaceId, TenantId};

use super::super::tests::{PRINCIPAL, PSG, RID, profile_request};
use super::*;

/// The namespace of `profile_request`'s chain.
const NS: [u8; 16] = [0x81; 16];
const BUCKET: [u8; 16] = [0x30; 16];
const OWNER: [u8; 16] = [0x06; 16];

fn bucket_ref() -> ScopeRef {
    ScopeRef {
        kind: ScopeKind::Bucket as i32,
        id: BUCKET.to_vec(),
    }
}

/// A bucket read as CP-023 forwards it: `[tenant, namespace]` (and the get's bucket), fields 4 and 14, nothing else.
fn bucket_read(op: &str) -> DispatchRequest {
    let mut r = profile_request();
    r.operation = op.into();
    if op == OP_NAMESPACE_BUCKETS_GET {
        r.target_chain.push(bucket_ref());
    }
    r.if_match = None;
    r.idempotency = None;
    r.body = Vec::new();
    r.path_params = Vec::new();
    r
}

fn scope() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x61; 16]).unwrap(),
        namespace: NamespaceId::from_bytes(NS).unwrap(),
    }
}

/// A stored bucket as CP-019 answers it, with every field the view must leave out filled.
fn stored() -> NamespaceBucket {
    NamespaceBucket {
        bucket: BucketId::from_bytes(BUCKET).unwrap(),
        record: BucketRecord {
            bucket_id: BUCKET.to_vec(),
            name: b"photos".to_vec(),
            owner_principal: OWNER.to_vec(),
            created_at_ns: 1_700_000_000_000_000_000,
            versioning: 2,
            encryption_profile: vec![0x40; 16],
            pipeline_generation: 5,
            bucket_policy_generation: 6,
            state: BucketState::Active as i32,
            context: vec![0xCC; 70],
            folders_ever: true,
            provider_attachment: vec![0xA7; 8],
            require_whole_sha256: false,
        },
        revision: 4,
    }
}

fn input(get: bool) -> BucketReadInput {
    BucketReadInput {
        scope: scope(),
        bucket: get.then(|| BucketId::from_bytes(BUCKET).unwrap()),
        actor: PrincipalId::from_bytes(PRINCIPAL).unwrap(),
        principal_state_generation: PSG,
    }
}

/// ALLOW: both reads are admitted for CP-023 only, and a well-formed request names the chain's namespace (the get its
/// bucket too), the dispatch's principal and its generation.
#[test]
fn s419_t1b_bucket_reads_are_admitted_for_cp_023_only() {
    for (op, get) in [
        (OP_NAMESPACE_BUCKETS_GET, true),
        (OP_NAMESPACE_BUCKETS_LIST, false),
    ] {
        assert!(super::super::allowed(
            &Origin::Provider {
                code: HOST_METHOD_METADATA_DISPATCH,
                provider: "cp-023".into(),
                release_digest: [0xc2; 32],
            },
            op
        ));
        assert!(!super::super::allowed(&Origin::Host, op));
        assert!(!super::super::allowed(
            &Origin::Provider {
                code: HOST_METHOD_METADATA_DISPATCH,
                provider: "cp-005".into(),
                release_digest: [0xc2; 32],
            },
            op
        ));
        assert_eq!(read_input(&bucket_read(op), get).unwrap(), input(get));
    }
}

/// DENY: the get with the list's chain or a tenant-only one, the list with the get's chain, a bucket entry of another
/// kind or of an all-zero ID, a path parameter, a query, a body, an If-Match, no field 4 and field 14 of 0 are all
/// malformed, before any grant.
#[test]
fn s419_t1b_a_bucket_read_of_another_shape_is_malformed() {
    let get = || bucket_read(OP_NAMESPACE_BUCKETS_GET);
    let list = || bucket_read(OP_NAMESPACE_BUCKETS_LIST);
    let param = PathParam {
        name: "bucket_id".into(),
        value: BucketId::from_bytes(BUCKET).unwrap().to_text(),
    };
    let edit = |mut r: DispatchRequest, f: &dyn Fn(&mut DispatchRequest)| {
        f(&mut r);
        r
    };
    let cases: Vec<(DispatchRequest, bool, &str)> = vec![
        (list(), true, "a get with the list's chain"),
        (
            edit(get(), &|r| r.target_chain.truncate(1)),
            true,
            "a tenant-only chain",
        ),
        (get(), false, "a list with the get's chain"),
        (
            edit(get(), &|r| {
                r.target_chain[2].kind = ScopeKind::Namespace as i32
            }),
            true,
            "a third entry that is no bucket",
        ),
        (
            edit(get(), &|r| r.target_chain[2].id = vec![0; 16]),
            true,
            "an all-zero bucket ID",
        ),
        (
            edit(get(), &|r| r.path_params = vec![param.clone()]),
            true,
            "a path parameter",
        ),
        (
            edit(list(), &|r| r.query = vec![param.clone()]),
            false,
            "a query",
        ),
        (edit(list(), &|r| r.body = b"{}".to_vec()), false, "a body"),
        (edit(get(), &|r| r.if_match = Some(1)), true, "an If-Match"),
        (edit(get(), &|r| r.principal = None), true, "no field 4"),
        (
            edit(list(), &|r| r.principal_state_generation = 0),
            false,
            "field 14 of 0",
        ),
    ];
    for (r, as_get, what) in &cases {
        assert_eq!(
            read_input(r, *as_get).unwrap_err(),
            err::ERR_MALFORMED_MESSAGE,
            "{what}"
        );
    }
}

/// ALLOW (nv-stx5's C3; nv-stx7's condition 7 and ruling (b) of 18 November 2026): the view is exactly namespace_id,
/// bucket_id, name, state and generation, the IDs in their text forms, the state by its name and the record revision as
/// a decimal string; no owner principal (not as a field, not as its ID anywhere in the body), no other field of the
/// record (creation time, versioning, encryption profile, context, generations, folder flag, provider attachment) and
/// nothing that is not the view's. The get's ETag is that revision; the list is `{"buckets": [...]}` with no ETag.
#[test]
fn s419_t1b_the_bucket_view_has_exactly_five_fields_and_no_owner() {
    let v = view_of(&stored(), &scope()).unwrap();
    let want = serde_json::json!({
        "namespace_id": NamespaceId::from_bytes(NS).unwrap().to_text(),
        "bucket_id": BucketId::from_bytes(BUCKET).unwrap().to_text(),
        "name": "photos",
        "state": "active",
        "generation": "4",
    });
    assert_eq!(v, want);
    let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        ["bucket_id", "generation", "name", "namespace_id", "state"]
    );
    assert!(!keys.contains(&"owner_principal"), "no owner field");
    assert!(
        !v.to_string()
            .contains(&PrincipalId::from_bytes(OWNER).unwrap().to_text()),
        "the owner's ID appears nowhere in the view"
    );
    let deleting = NamespaceBucket {
        record: BucketRecord {
            state: BucketState::Deleting as i32,
            ..stored().record
        },
        ..stored()
    };
    assert_eq!(view_of(&deleting, &scope()).unwrap()["state"], "deleting");
    let big = NamespaceBucket {
        revision: u64::MAX,
        ..stored()
    };
    assert_eq!(
        view_of(&big, &scope()).unwrap()["generation"],
        u64::MAX.to_string()
    );
    // the get: the view and its ETag; the list: the views under "buckets", no ETag
    let g = answer(&RID, &input(true), &[stored()]);
    assert_eq!((g.status, g.etag_revision), (200, Some(4)));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&g.body).unwrap(),
        want
    );
    let l = answer(&RID, &input(false), &[stored(), deleting]);
    assert_eq!((l.status, l.etag_revision), (200, None));
    let body: serde_json::Value = serde_json::from_slice(&l.body).unwrap();
    assert_eq!(body.as_object().unwrap().len(), 1);
    assert_eq!(body["buckets"].as_array().unwrap().len(), 2);
    assert_eq!(body["buckets"][0], want);
    let empty = answer(&RID, &input(false), &[]);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&empty.body).unwrap(),
        serde_json::json!({ "buckets": [] })
    );
}

/// DENY: a state code outside Active and Deleting (0, Tombstoned, 4, 99), a name that is not UTF-8, a revision of 0, a
/// bucket ID that is not one, and a record naming another bucket than its row have no view; the read answers
/// `ERR_INTERNAL` (500) for the get and for the whole list, never a mapped, lossy or skipped value. A get answered with
/// another bucket than the one asked is `ERR_INTERNAL` too.
#[test]
fn s419_t1b_an_unknown_state_or_a_non_utf8_name_is_500_never_mapped() {
    let with = |f: &dyn Fn(&mut NamespaceBucket)| {
        let mut b = stored();
        f(&mut b);
        b
    };
    let bad = [
        with(&|b| b.record.state = 0),
        with(&|b| b.record.state = BucketState::Tombstoned as i32),
        with(&|b| b.record.state = 4),
        with(&|b| b.record.state = 99),
        with(&|b| b.record.name = vec![0x66, 0xFF, 0x6F]),
        with(&|b| b.revision = 0),
        with(&|b| b.record.bucket_id = vec![0; 16]),
        with(&|b| b.record.bucket_id = vec![0x30; 15]),
        with(&|b| b.record.bucket_id = vec![0x31; 16]),
    ];
    let internal = problem(err::ERR_INTERNAL, &RID);
    assert_eq!(internal.status, 500);
    for (i, b) in bad.iter().enumerate() {
        assert!(view_of(b, &scope()).is_none(), "case {i}");
        let g = answer(&RID, &input(true), core::slice::from_ref(b));
        assert_eq!((g.status, &g.body), (500, &internal.body), "get, case {i}");
        let l = answer(&RID, &input(false), &[stored(), b.clone()]);
        assert_eq!((l.status, &l.body), (500, &internal.body), "list, case {i}");
    }
    // the get's row is another (well-formed) bucket than the one asked
    let other = NamespaceBucket {
        bucket: BucketId::from_bytes([0x31; 16]).unwrap(),
        record: BucketRecord {
            bucket_id: vec![0x31; 16],
            ..stored().record
        },
        ..stored()
    };
    assert!(view_of(&other, &scope()).is_some());
    assert_eq!(answer(&RID, &input(true), &[other]).status, 500);
}
