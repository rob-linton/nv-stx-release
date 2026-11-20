//! q143 PR 3: `put_bucket_integrity` and `get_bucket_integrity` over the in-memory double, with the profile tests'
//! fixtures (this module is their child). The SEAM-03 owners' conditions (nv-stx (c), nv-stx5 4): one deny and one
//! allow per rule.
//!
//! - ALLOW: the tenant root sets the flag, then clears it; each change advances the bucket's policy generation and all
//!   S bucket stripes, writes one T1 audit row and one idempotency record, and after the clear the record's body is
//!   byte-identical to the body before the set (only the generation moved). A request for the state the bucket is
//!   already in bumps nothing. A replay answers the first outcome and writes nothing. The read answers the flag and the
//!   generation the ETag names.
//! - DENY (nothing written): another namespace's bucket (concealed), another tenant's scope, a member who is not the
//!   root, a stale `If-Match`, the same key with another digest, a scope of another purpose or actor.

use super::*;
use crate::bucket_admin::{
    BucketIntegrityWritten, PutBucketIntegrityRequest, get_bucket_integrity, put_bucket_integrity,
};
use nv_stx_metadata::authority::{BucketRecordKey, PolicyStripeKey, STRIPES, StripeScope};
use nv_stx_metadata::records::policy_state::BucketRecord;
use nv_stx_metadata::records::publication::PolicyStripe;

/// The bucket under test, created in namespace [`A`].
const BKT: u8 = 0x30;

/// The purpose-36 scope of tenant `tenant`'s namespace `ns`, acting as `who`.
fn bi_scope_as(tenant: [u8; 16], ns: u8, who: PrincipalId) -> MetadataScope {
    MetadataScope::for_test_bucket_integrity(
        TenantId::from_bytes(tenant).unwrap(),
        NamespaceId::from_bytes([ns; 16]).unwrap(),
        commit(0x77),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        who,
    )
}

fn bi_scope(ns: u8) -> MetadataScope {
    bi_scope_as(TENANT, ns, actor())
}

fn bi_idem(d: u8) -> ProfileIdempotency {
    ProfileIdempotency {
        operation: "metadata.bucket_integrity.update".into(),
        ..idem(NEXT_FP.fetch_add(1, Ordering::SeqCst), d)
    }
}

/// [`owned`] with bucket [`BKT`] created in namespace [`A`] (generation 1, every stripe at 1).
fn with_bucket() -> Mem {
    let mem = owned();
    let s = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(
        &mem,
        &super::super::create(&s, BKT, b"photos", 0x50),
    ))
    .unwrap();
    mem
}

fn put(
    mem: &Mem,
    s: &MetadataScope,
    flag: bool,
    if_match: u64,
    id: &ProfileIdempotency,
) -> Result<BucketIntegrityWritten, MdError> {
    block_on(put_bucket_integrity(
        mem,
        &PutBucketIntegrityRequest {
            scope: s,
            bucket: bucket(BKT),
            require_whole_sha256: flag,
            if_match,
            idem: id,
        },
        audit_of,
    ))
}

fn record(mem: &Mem) -> BucketRecord {
    mem.get::<BucketRecord>(
        &scope(A, OWNER, None),
        &BucketRecordKey {
            bucket: bucket(BKT),
        },
    )
    .unwrap()
    .record
}

fn body(r: &BucketRecord) -> Vec<u8> {
    let mut out = Vec::new();
    r.encode_body(&mut out).unwrap();
    out
}

fn stripes(mem: &Mem) -> Vec<u64> {
    (0..STRIPES)
        .map(|stripe| {
            mem.get::<PolicyStripe>(
                &scope(A, OWNER, None),
                &PolicyStripeKey {
                    scope: StripeScope::Bucket(bucket(BKT)),
                    stripe,
                },
            )
            .map_or(0, |v| v.record.policy_generation)
        })
        .collect()
}

fn all_at(g: u64) -> Vec<u64> {
    (0..STRIPES).map(|_| g).collect()
}

#[test]
fn q143_allow_set_then_clear_each_bumps_the_generation_and_stripes_and_the_clear_is_byte_identical()
{
    let mem = with_bucket();
    let before = record(&mem);
    assert!(!before.require_whole_sha256);
    assert_eq!(before.bucket_policy_generation, 1);
    assert_eq!(stripes(&mem), all_at(1));
    let s = bi_scope(A);
    // the set: generation 1 -> 2, every stripe with it, one audit row, one idempotency record
    let w = put(&mem, &s, true, 1, &bi_idem(0xD1)).unwrap();
    assert!(w.changed && !w.replayed);
    assert_eq!((w.view.require_whole_sha256, w.view.generation), (true, 2));
    let set = record(&mem);
    assert!(set.require_whole_sha256);
    assert_eq!(set.bucket_policy_generation, 2);
    assert_eq!(stripes(&mem), all_at(2));
    assert_eq!((rows_of(&mem, 0x70), rows_of(&mem, 0x0B)), (1, 1));
    // field 12 rides as one varint pair after the rest of the body
    let mut want = before.clone();
    want.bucket_policy_generation = 2;
    assert_eq!(body(&set), [body(&want), vec![0x60, 0x01]].concat());
    // the read answers the flag and the generation the ETag names
    let v = block_on(get_bucket_integrity(&mem, &s, bucket(BKT), actor(), GEN)).unwrap();
    assert_eq!((v.require_whole_sha256, v.generation), (true, 2));
    // the clear: generation 2 -> 3, every stripe with it; the body is the one before the set at the new generation
    let w = put(&mem, &s, false, 2, &bi_idem(0xD2)).unwrap();
    assert!(w.changed && !w.replayed);
    assert_eq!(w.view.generation, 3);
    let cleared = record(&mem);
    let mut want = before.clone();
    want.bucket_policy_generation = 3;
    assert_eq!(cleared, want);
    assert_eq!(body(&cleared), body(&want));
    assert_eq!(stripes(&mem), all_at(3));
    assert_eq!((rows_of(&mem, 0x70), rows_of(&mem, 0x0B)), (2, 2));
}

#[test]
fn q143_a_no_op_bumps_nothing_and_a_replay_writes_nothing() {
    let mem = with_bucket();
    let s = bi_scope(A);
    let rec = record(&mem);
    // the bucket already does not require it: the record and its stripes stay; the request's audit row and
    // idempotency record are its only writes (its 2xx carries an audit reference)
    let w = put(&mem, &s, false, 1, &bi_idem(0xD1)).unwrap();
    assert!(!w.changed && !w.replayed);
    assert_eq!(w.view.generation, 1);
    assert_eq!(record(&mem), rec);
    assert_eq!(stripes(&mem), all_at(1));
    assert_eq!((rows_of(&mem, 0x70), rows_of(&mem, 0x0B)), (1, 1));
    // a set, then the same set again under a new key: the second bumps nothing
    put(&mem, &s, true, 1, &bi_idem(0xD2)).unwrap();
    let set = record(&mem);
    let w = put(&mem, &s, true, 2, &bi_idem(0xD3)).unwrap();
    assert!(!w.changed);
    assert_eq!(w.view.generation, 2);
    assert_eq!(record(&mem), set);
    assert_eq!(stripes(&mem), all_at(2));
    // a replay under the first request's key and digest answers its outcome and writes nothing
    let id = bi_idem(0xD4);
    let first = put(&mem, &s, false, 2, &id).unwrap();
    let after = mem.snapshot();
    let again = put(&mem, &s, false, 2, &id).unwrap();
    assert!(again.replayed);
    assert_eq!(again.view.generation, first.view.generation);
    assert_eq!(again.audit, first.audit);
    assert_eq!(again.audit_event_id, first.audit_event_id);
    assert_eq!(mem.snapshot(), after);
    // DENY: the same key with another digest
    let reused = ProfileIdempotency {
        binding_digest: [0xEE; 32],
        ..id
    };
    assert_eq!(
        code(put(&mem, &s, true, 3, &reused)),
        err::ERR_IDEMPOTENCY_KEY_REUSED
    );
    assert_eq!(mem.snapshot(), after);
}

#[test]
fn q143_deny_another_namespaces_bucket_is_concealed_and_nothing_is_written() {
    let mem = with_bucket();
    let before = mem.snapshot();
    // the same bucket ID through namespace B's scope: no record of it there
    let other = bi_scope(B);
    assert_eq!(
        code(put(&mem, &other, true, 1, &bi_idem(0xD1))),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(
        code(block_on(get_bucket_integrity(
            &mem,
            &other,
            bucket(BKT),
            actor(),
            GEN
        ))),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(mem.snapshot(), before);
    // PRESERVE: the owner's own namespace still writes
    put(&mem, &bi_scope(A), true, 1, &bi_idem(0xD2)).unwrap();
    assert!(record(&mem).require_whole_sha256);
}

#[test]
fn q143_deny_another_tenant_a_non_root_a_stale_if_match_and_another_scope() {
    let mem = with_bucket();
    // an Active member of the tenant who is not its root
    let member = PrincipalId::from_bytes([0x6B; 16]).unwrap();
    principal_row(
        &mem,
        Some(TENANT),
        *member.as_bytes(),
        PRINCIPAL_ACTIVE,
        GEN,
    );
    let before = mem.snapshot();
    // another tenant's scope (tenant 2 has no root here): refused at the owner check
    assert_eq!(
        code(put(
            &mem,
            &bi_scope_as([2; 16], A, actor()),
            true,
            1,
            &bi_idem(0xD1)
        )),
        nv_stx_errors::auz::AUZ_DENIED
    );
    // the member, under its own scope and binding
    let mid = ProfileIdempotency {
        actor: member,
        ..bi_idem(0xD2)
    };
    let ms = bi_scope_as(TENANT, A, member);
    assert_eq!(
        code(put(&mem, &ms, true, 1, &mid)),
        nv_stx_errors::auz::AUZ_DENIED
    );
    assert_eq!(
        code(block_on(get_bucket_integrity(
            &mem,
            &ms,
            bucket(BKT),
            member,
            GEN
        ))),
        nv_stx_errors::auz::AUZ_DENIED
    );
    // a stale If-Match
    assert_eq!(
        code(put(&mem, &bi_scope(A), true, 7, &bi_idem(0xD3))),
        err::ERR_REVISION_CONFLICT
    );
    // a scope of another purpose (the profile grant's), or acting as another principal than the dispatch's
    assert_eq!(
        code(put(&mem, &grant_scope(A), true, 1, &bi_idem(0xD4))),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(
        code(put(&mem, &ms, true, 1, &bi_idem(0xD5))),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(mem.snapshot(), before);
    // PRESERVE: the root at the generation it read
    put(&mem, &bi_scope(A), true, 1, &bi_idem(0xD6)).unwrap();
    assert!(record(&mem).require_whole_sha256);
}
