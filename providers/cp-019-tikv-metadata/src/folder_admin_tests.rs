//! Folder-security unit half (S4.7, WP-D3-07) over the bucket-admin tests' TEST-ONLY in-memory `MetadataAuthority`
//! (never integration evidence, INV-MD-46).
//!
//! - allow: create, replace (same descriptor, generation + 1, own guard + 1), an identical re-put (nothing written), get,
//!   delete; every committed change advances all of the namespace's `S` stripes;
//! - (b2): a create or delete bumps the nearest explicit ancestor's `guard_generation` when one exists, else
//!   `BucketPolicy(bucket)` on the record and all `S` bucket stripes; a replace bumps neither;
//! - `a`, `a/` and `a/b` are three records;
//! - deny: a scope of another purpose or operation, a 65-deep prefix and a 61,441-byte descriptor are refused before
//!   any transaction; an absent bucket or record is concealed; namespace B never sees namespace A's records.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::folder_admin::{
    DeleteFolderSecurityRequest, PutFolderSecurityRequest, delete_folder_security,
    get_folder_security, put_folder_security,
};
use nv_stx_metadata::authority::{
    FolderSecurityKey, OP_DELETE_FOLDER_SECURITY, OP_GET_FOLDER_SECURITY, OP_PUT_FOLDER_SECURITY,
    OP_PUT_IDENTITY_MAPPING, SecurityDescriptorKey,
};
use nv_stx_metadata::records::folder_security::{FolderSecurity, SecurityDescriptorBody};
use nv_stx_types::id::DescriptorId;

const BKT: u8 = 0x30;
const NAME: &[u8] = b"photos";

/// A 20-byte "descriptor" distinguished by `tag` (MD never parses it).
fn sd(tag: u8) -> Vec<u8> {
    let mut b = vec![0x01, 0x00, 0x04, 0x80];
    b.extend_from_slice(&[tag; 16]);
    b
}

fn did(d: u8) -> DescriptorId {
    DescriptorId::from_bytes([d; 16]).unwrap()
}

fn with_bucket(ns: u8) -> Mem {
    let mem = Mem::default();
    let c = scope(ns, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&c, BKT, NAME, 0x50))).unwrap();
    mem
}

fn put(mem: &Mem, ns: u8, prefix: &[u8], bytes: &[u8], d: u8) -> Result<(u64, u64), MdError> {
    let s = scope(ns, OWNER, Some(OP_PUT_FOLDER_SECURITY));
    block_on(put_folder_security(
        mem,
        &PutFolderSecurityRequest {
            scope: &s,
            bucket_name: NAME,
            prefix,
            canonical: bytes,
            new_descriptor: did(d),
            commit_id: commit(d),
        },
    ))
    .map(|(r, _)| (r.folder.descriptor_generation, r.folder.guard_generation))
}

fn get(mem: &Mem, ns: u8, prefix: &[u8]) -> Result<Option<Vec<u8>>, MdError> {
    let s = scope(ns, OWNER, Some(OP_GET_FOLDER_SECURITY));
    block_on(get_folder_security(mem, &s, NAME, prefix)).map(|o| o.map(|r| r.descriptor.canonical))
}

fn delete(mem: &Mem, ns: u8, prefix: &[u8], c: u8) -> Result<(), MdError> {
    let s = scope(ns, OWNER, Some(OP_DELETE_FOLDER_SECURITY));
    block_on(delete_folder_security(
        mem,
        &DeleteFolderSecurityRequest {
            scope: &s,
            bucket_name: NAME,
            prefix,
            commit_id: commit(c),
        },
    ))
    .map(|_| ())
}

fn folder(mem: &Mem, ns: u8, prefix: &[u8]) -> Option<FolderSecurity> {
    mem.get::<FolderSecurity>(
        &scope(ns, OWNER, None),
        &FolderSecurityKey {
            bucket: bucket(BKT),
            prefix: prefix.to_vec(),
        },
    )
    .map(|v| v.record)
}

fn descriptor(mem: &Mem, ns: u8, d: u8) -> Option<SecurityDescriptorBody> {
    mem.get::<SecurityDescriptorBody>(
        &scope(ns, OWNER, None),
        &SecurityDescriptorKey { descriptor: did(d) },
    )
    .map(|v| v.record)
}

/// BucketPolicy(bucket): the record's generation, and every one of its S stripes (each must equal it).
fn bucket_policy(mem: &Mem, ns: u8) -> u64 {
    let s = scope(ns, OWNER, None);
    let g = mem
        .get::<BucketRecord>(
            &s,
            &BucketRecordKey {
                bucket: bucket(BKT),
            },
        )
        .unwrap()
        .record
        .bucket_policy_generation;
    for stripe in 0..STRIPES {
        let st = mem
            .get::<PolicyStripe>(
                &s,
                &PolicyStripeKey {
                    scope: StripeScope::Bucket(bucket(BKT)),
                    stripe,
                },
            )
            .unwrap();
        assert_eq!(st.record.policy_generation, g, "stripe {stripe}");
    }
    g
}

fn ns_policy(mem: &Mem, ns: u8) -> Vec<u64> {
    let s = scope(ns, OWNER, None);
    (0..STRIPES)
        .map(|stripe| {
            mem.get::<PolicyStripe>(
                &s,
                &PolicyStripeKey {
                    scope: StripeScope::Namespace,
                    stripe,
                },
            )
            .map_or(0, |v| v.record.policy_generation)
        })
        .collect()
}

/// (b2), SEAM-03 §3.8: a create with no explicit ancestor bumps BucketPolicy on all S stripes; a create under an
/// explicit ancestor bumps that ancestor's guard and leaves BucketPolicy; `a` (no separator) has no ancestor.
#[test]
fn b2_a_create_bumps_the_nearest_ancestor_or_bucket_policy() {
    let mem = with_bucket(A);
    assert_eq!(bucket_policy(&mem, A), 1);
    assert_eq!(put(&mem, A, b"a/", &sd(1), 0xD1).unwrap(), (1, 1));
    assert_eq!(bucket_policy(&mem, A), 2);
    assert_eq!(ns_policy(&mem, A), vec![1; STRIPES as usize]);
    assert_eq!(
        descriptor(&mem, A, 0xD1).unwrap().generation,
        1,
        "a create's descriptor is generation 1 under the minted ID"
    );
    // a/b's nearest explicit ancestor is a/: its guard moves, BucketPolicy does not
    assert_eq!(put(&mem, A, b"a/b", &sd(2), 0xD2).unwrap(), (1, 1));
    assert_eq!(folder(&mem, A, b"a/").unwrap().guard_generation, 2);
    assert_eq!(bucket_policy(&mem, A), 2);
    // a/b/c/d's candidates are a/b/c/ (absent) and a/; the record a/b is none (no trailing separator), so a/ again
    assert_eq!(put(&mem, A, b"a/b/c/d", &sd(3), 0xD3).unwrap(), (1, 1));
    assert_eq!(folder(&mem, A, b"a/").unwrap().guard_generation, 3);
    assert_eq!(folder(&mem, A, b"a/b").unwrap().guard_generation, 1);
    // `a` has no candidate ancestor: BucketPolicy
    assert_eq!(put(&mem, A, b"a", &sd(4), 0xD4).unwrap(), (1, 1));
    assert_eq!(bucket_policy(&mem, A), 3);
    assert_eq!(ns_policy(&mem, A), vec![4; STRIPES as usize]);
}

/// MVP §13 L985: `a`, `a/` and `a/b` are three records, each read back with its own bytes.
#[test]
fn a_a_slash_and_a_slash_b_are_distinct_records() {
    let mem = with_bucket(A);
    put(&mem, A, b"a", &sd(1), 0xD1).unwrap();
    put(&mem, A, b"a/", &sd(2), 0xD2).unwrap();
    put(&mem, A, b"a/b", &sd(3), 0xD3).unwrap();
    assert_eq!(get(&mem, A, b"a").unwrap(), Some(sd(1)));
    assert_eq!(get(&mem, A, b"a/").unwrap(), Some(sd(2)));
    assert_eq!(get(&mem, A, b"a/b").unwrap(), Some(sd(3)));
    assert_eq!(get(&mem, A, b"a/b/").unwrap(), None);
    delete(&mem, A, b"a/", 0x61).unwrap();
    assert_eq!(get(&mem, A, b"a").unwrap(), Some(sd(1)));
    assert_eq!(get(&mem, A, b"a/").unwrap(), None);
    assert_eq!(get(&mem, A, b"a/b").unwrap(), Some(sd(3)));
}

/// A replace keeps the descriptor ID, advances its generation and the folder's own guard, and makes no (b2) bump; an
/// identical re-put writes nothing (NsPolicy unchanged).
#[test]
fn a_replace_bumps_only_its_own_guard_and_a_re_put_writes_nothing() {
    let mem = with_bucket(A);
    put(&mem, A, b"a/", &sd(1), 0xD1).unwrap();
    put(&mem, A, b"a/b", &sd(2), 0xD2).unwrap();
    let (bp, ancestor, ns) = (
        bucket_policy(&mem, A),
        folder(&mem, A, b"a/").unwrap().guard_generation,
        ns_policy(&mem, A),
    );
    // a replace's own minted ID is unused: the stored descriptor ID stays
    assert_eq!(put(&mem, A, b"a/b", &sd(9), 0xE9).unwrap(), (2, 2));
    let f = folder(&mem, A, b"a/b").unwrap();
    assert_eq!(f.descriptor_id, vec![0xD2; 16]);
    assert_eq!(descriptor(&mem, A, 0xD2).unwrap().canonical, sd(9));
    assert!(descriptor(&mem, A, 0xE9).is_none());
    assert_eq!(bucket_policy(&mem, A), bp);
    assert_eq!(folder(&mem, A, b"a/").unwrap().guard_generation, ancestor);
    assert_eq!(
        ns_policy(&mem, A),
        ns.iter().map(|g| g + 1).collect::<Vec<_>>()
    );
    // the same bytes again: nothing is written
    let before = mem.snapshot();
    assert_eq!(put(&mem, A, b"a/b", &sd(9), 0xEA).unwrap(), (2, 2));
    assert_eq!(mem.snapshot(), before);
}

/// A delete removes both rows with the (b2) bump: the nearest ancestor's guard, else BucketPolicy. DENY: a second
/// delete is the concealed not found.
#[test]
fn a_delete_removes_both_rows_with_the_b2_bump() {
    let mem = with_bucket(A);
    put(&mem, A, b"a/", &sd(1), 0xD1).unwrap();
    put(&mem, A, b"a/b", &sd(2), 0xD2).unwrap();
    let bp = bucket_policy(&mem, A);
    delete(&mem, A, b"a/b", 0x61).unwrap();
    assert!(folder(&mem, A, b"a/b").is_none());
    assert!(descriptor(&mem, A, 0xD2).is_none());
    assert_eq!(folder(&mem, A, b"a/").unwrap().guard_generation, 3);
    assert_eq!(bucket_policy(&mem, A), bp);
    assert_eq!(
        delete(&mem, A, b"a/b", 0x62).unwrap_err().code(),
        err::ERR_CONCEALED_NOT_FOUND
    );
    delete(&mem, A, b"a/", 0x63).unwrap();
    assert!(descriptor(&mem, A, 0xD1).is_none());
    assert_eq!(bucket_policy(&mem, A), bp + 1);
}

/// The bucket's record as stored in namespace `ns`.
fn record(mem: &Mem, ns: u8) -> BucketRecord {
    mem.get::<BucketRecord>(
        &scope(ns, OWNER, None),
        &BucketRecordKey {
            bucket: bucket(BKT),
        },
    )
    .unwrap()
    .record
}

/// S4.7 (SEAM-03 §3.16, BucketRecord tag 11): a new bucket has `folders_ever` false; the first create sets it in its
/// own (b2) BucketPolicy write, keeping every other field; deleting every folder never clears it. A nested create
/// (ancestor bump) writes no BucketRecord. Another namespace's bucket of the same name is untouched.
#[test]
fn s47_the_first_create_sets_folders_ever_and_no_delete_clears_it() {
    let mem = with_bucket(A);
    let other = with_bucket(B);
    let before = record(&mem, A);
    assert!(!before.folders_ever, "a new bucket has had no folder");
    put(&mem, A, b"a/", &sd(1), 0xD1).unwrap();
    let after = record(&mem, A);
    assert!(after.folders_ever, "the first create opens the gate");
    // the read-modify-write keeps every other field
    let mut expect = before.clone();
    expect.bucket_policy_generation += 1;
    expect.folders_ever = true;
    assert_eq!(after, expect);
    // a nested create bumps its ancestor, never the record
    put(&mem, A, b"a/b/", &sd(2), 0xD2).unwrap();
    assert_eq!(record(&mem, A), after);
    delete(&mem, A, b"a/b/", 0x61).unwrap();
    delete(&mem, A, b"a/", 0x62).unwrap();
    assert!(folder(&mem, A, b"a/").is_none());
    let gone = record(&mem, A);
    assert!(gone.folders_ever, "never cleared");
    assert_eq!(
        gone.bucket_policy_generation,
        after.bucket_policy_generation + 1
    );
    // namespace B's bucket of the same name was never touched
    assert!(!record(&other, B).folders_ever);
    put(&other, B, b"x/", &sd(3), 0xD3).unwrap();
    assert!(record(&other, B).folders_ever);
}

/// DENY before any transaction: another purpose or operation (an identity-mapping scope included), a prefix with 65
/// candidate ancestors (never truncated), an empty prefix, a descriptor of 61,441 bytes. PRESERVE on the same fixture:
/// 64 candidates and exactly 61,440 bytes are written.
#[test]
fn refusals_before_any_transaction_and_their_bounds() {
    let mem = with_bucket(A);
    let begun = mem.begins();
    for op in [
        Some(OP_DELETE_FOLDER_SECURITY),
        Some(OP_PUT_IDENTITY_MAPPING),
        Some(OP_CREATE_BUCKET),
        None,
    ] {
        let s = scope(A, OWNER, op);
        let r = block_on(put_folder_security(
            &mem,
            &PutFolderSecurityRequest {
                scope: &s,
                bucket_name: NAME,
                prefix: b"a/",
                canonical: &sd(1),
                new_descriptor: did(0xD1),
                commit_id: commit(0xD1),
            },
        ));
        assert_eq!(r.unwrap_err().code(), md::MD_SCOPE_VIOLATION, "{op:?}");
        let g = block_on(get_folder_security(&mem, &s, NAME, b"a/"));
        assert_eq!(g.unwrap_err().code(), md::MD_SCOPE_VIOLATION, "{op:?}");
    }
    let deep = |n: usize| {
        let mut p = b"x/".repeat(n);
        p.push(b'y');
        p
    };
    assert_eq!(
        put(&mem, A, &deep(65), &sd(1), 0xD1).unwrap_err().code(),
        md::MD_BOUND_EXCEEDED
    );
    assert_eq!(
        delete(&mem, A, &deep(65), 0x61).unwrap_err().code(),
        md::MD_BOUND_EXCEEDED
    );
    assert_eq!(
        put(&mem, A, b"", &sd(1), 0xD1).unwrap_err().code(),
        md::MD_VALUE_MALFORMED
    );
    assert_eq!(
        put(&mem, A, b"a/", &vec![0x5A; 61_441], 0xD1)
            .unwrap_err()
            .code(),
        md::MD_BOUND_EXCEEDED
    );
    assert_eq!(mem.begins(), begun, "nothing was begun");
    assert_eq!(put(&mem, A, &deep(64), &sd(1), 0xD1).unwrap(), (1, 1));
    assert_eq!(
        put(&mem, A, b"b/", &vec![0x5A; 61_440], 0xD2).unwrap(),
        (1, 1)
    );
    assert_eq!(get(&mem, A, b"b/").unwrap().unwrap().len(), 61_440);
}

/// Concealment and tenancy: an absent bucket name is the concealed not found on every operation; an absent prefix reads
/// as none; namespace B (which has its own bucket of the same name) never sees A's records.
#[test]
fn an_absent_bucket_is_concealed_and_another_namespace_never_sees_a_record() {
    let mem = with_bucket(A);
    put(&mem, A, b"a/", &sd(1), 0xD1).unwrap();
    assert_eq!(get(&mem, A, b"z/").unwrap(), None);
    // B has no bucket of this name yet: concealed on all three operations
    assert_eq!(
        get(&mem, B, b"a/").unwrap_err().code(),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(
        put(&mem, B, b"a/", &sd(2), 0xD2).unwrap_err().code(),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(
        delete(&mem, B, b"a/", 0x61).unwrap_err().code(),
        err::ERR_CONCEALED_NOT_FOUND
    );
    // B's own bucket of the same name and ID: A's record is another key, absent here
    let c = scope(B, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&c, BKT, NAME, 0x51))).unwrap();
    assert_eq!(get(&mem, B, b"a/").unwrap(), None);
    assert_eq!(put(&mem, B, b"a/", &sd(2), 0xD2).unwrap(), (1, 1));
    assert_eq!(get(&mem, A, b"a/").unwrap(), Some(sd(1)));
    assert_eq!(get(&mem, B, b"a/").unwrap(), Some(sd(2)));
}

/// (S4.7 folder ACL slice A) A committed change returns its commit timestamp, which the storage caller drains writers
/// before (SEAM-05 G2, as a bucket-policy change): a create and a replace return the authority's `commit_ts`, a put of
/// the bytes already stored commits nothing and returns none (nothing to drain), and a delete returns its own.
#[test]
fn s47_folder_delete_a_folder_change_returns_its_commit_timestamp() {
    let mem = with_bucket(A);
    let s = scope(A, OWNER, Some(OP_PUT_FOLDER_SECURITY));
    let put_ts = |bytes: Vec<u8>, d: u8| {
        block_on(put_folder_security(
            &mem,
            &PutFolderSecurityRequest {
                scope: &s,
                bucket_name: NAME,
                prefix: b"a/",
                canonical: &bytes,
                new_descriptor: did(d),
                commit_id: commit(d),
            },
        ))
        .unwrap()
        .1
    };
    // the in-memory authority commits at 2 (`Mem::commit`)
    assert_eq!(put_ts(sd(1), 0xD1), Some(2), "a create");
    assert_eq!(put_ts(sd(1), 0xD2), None, "the bytes already stored");
    assert_eq!(put_ts(sd(2), 0xD3), Some(2), "a replace");
    let d = scope(A, OWNER, Some(OP_DELETE_FOLDER_SECURITY));
    let deleted = block_on(delete_folder_security(
        &mem,
        &DeleteFolderSecurityRequest {
            scope: &d,
            bucket_name: NAME,
            prefix: b"a/",
            commit_id: commit(0x61),
        },
    ));
    assert_eq!(deleted.unwrap(), 2, "a delete");
}
