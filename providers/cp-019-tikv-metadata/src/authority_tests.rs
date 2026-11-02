//! S2-min-a unit half: the pure logic of `TikvAuthority`, with no TiKV involved. Never integration evidence
//! (INV-MD-46). The real-store half is `tests/tikv_authority.rs`.
//! - expectations: `next_revision` for absent, exact-revision and any, both halves;
//! - bounds: `WriteBuffer` admits up to the mutation count and byte budget, then refuses with `MD_BOUND_EXCEEDED`;
//! - `HeadCondition` against decoded heads, both halves;
//! - error mapping: each tikv-client class to its SEAM-03 code.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use nv_stx_errors::{Deadline, ErrorCode, ReconcileRef};
use nv_stx_metadata::authority::TxnMode;
use std::time::Duration;

fn code(e: &MdError) -> ErrorCode {
    e.code()
}

#[test]
fn next_revision_both_halves() {
    // PRESERVE
    assert_eq!(next_revision(None, Expect::Any).unwrap(), 1);
    assert_eq!(next_revision(Some(4), Expect::Any).unwrap(), 5);
    assert_eq!(next_revision(None, Expect::Absent).unwrap(), 1);
    assert_eq!(next_revision(Some(4), Expect::Revision(4)).unwrap(), 5);
    // DENY: a stale or wrong expectation is a conflict, never a write
    assert_eq!(
        code(&next_revision(Some(1), Expect::Absent).unwrap_err()),
        md::MD_CONFLICT
    );
    assert_eq!(
        code(&next_revision(Some(5), Expect::Revision(4)).unwrap_err()),
        md::MD_CONFLICT
    );
    assert_eq!(
        code(&next_revision(None, Expect::Revision(4)).unwrap_err()),
        md::MD_CONFLICT
    );
    assert_eq!(
        code(&next_revision(Some(u64::MAX), Expect::Any).unwrap_err()),
        md::MD_BOUND_EXCEEDED
    );
}

fn opts(max_mutations: u16, max_write_bytes: u32) -> TxnOptions {
    TxnOptions {
        mode: TxnMode::Pessimistic,
        max_mutations,
        max_write_bytes,
        deadline: Deadline::after(Instant::now(), Duration::from_secs(5)),
    }
}

#[test]
fn write_buffer_bounds() {
    let mut b = WriteBuffer::new(&opts(2, 100));
    b.admit(60).unwrap();
    b.muts.push(Mutation {
        key: vec![1],
        op: Op::Delete,
        expect: Expect::Any,
    });
    // DENY: past the byte budget
    assert_eq!(code(&b.admit(41).unwrap_err()), md::MD_BOUND_EXCEEDED);
    // PRESERVE: exactly at the budget
    b.admit(40).unwrap();
    b.muts.push(Mutation {
        key: vec![2],
        op: Op::Delete,
        expect: Expect::Any,
    });
    // DENY: past the mutation count
    assert_eq!(code(&b.admit(0).unwrap_err()), md::MD_BOUND_EXCEEDED);
    assert_eq!(b.len(), 2);
}

fn generation(n: u8) -> InternalGenerationId {
    let mut b = [n; 16];
    b[0] = 0x01;
    InternalGenerationId::from_bytes(b).unwrap()
}

fn head(current: Option<InternalGenerationId>, revision: u64) -> Versioned<ObjectHead> {
    Versioned {
        record: ObjectHead {
            current: current.map(|g| g.as_bytes().to_vec()).unwrap_or_default(),
            ..Default::default()
        },
        revision,
    }
}

#[test]
fn head_condition_both_halves() {
    let g = generation(7);
    let h = head(Some(g), 3);
    let tombstone = head(None, 4);
    // PRESERVE
    assert!(head_condition_holds(None, HeadCondition::Absent));
    assert!(head_condition_holds(
        Some(&tombstone),
        HeadCondition::Absent
    ));
    assert!(head_condition_holds(
        Some(&h),
        HeadCondition::CurrentGeneration(g)
    ));
    assert!(head_condition_holds(Some(&h), HeadCondition::Revision(3)));
    // DENY
    assert!(!head_condition_holds(Some(&h), HeadCondition::Absent));
    assert!(!head_condition_holds(
        Some(&h),
        HeadCondition::CurrentGeneration(generation(8))
    ));
    assert!(!head_condition_holds(
        None,
        HeadCondition::CurrentGeneration(g)
    ));
    assert!(!head_condition_holds(Some(&h), HeadCondition::Revision(2)));
    assert!(!head_condition_holds(None, HeadCondition::Revision(3)));
}

#[test]
fn client_errors_map_to_their_seam_03_class() {
    use tikv_client::Error as E;
    let id = CommitId::from_bytes([0x5C; 16]).unwrap();
    let undetermined = E::UndeterminedError(Box::new(E::StringError("lost".into())));
    // an undetermined commit with a marker is ambiguous and carries the commit ID to reconcile (INV-MD-60)
    let a = map_client_error(&undetermined, Some(&id));
    assert_eq!(code(&a), md::MD_AMBIGUOUS_COMMIT);
    assert_eq!(
        a.reconcile(),
        Some(&ReconcileRef::Commit {
            commit_id: u128::from_be_bytes(*id.as_bytes())
        })
    );
    // without a marker nothing was committed (commit(None) refuses writes): no unknown effect without an identity
    let n = map_client_error(&undetermined, None);
    assert_eq!(code(&n), md::MD_QUORUM_UNAVAILABLE);
    assert!(n.reconcile().is_none());
    assert_eq!(
        code(&map_client_error(&E::KeyError(Box::default()), None)),
        md::MD_CONFLICT
    );
    assert_eq!(
        code(&map_client_error(&E::DuplicateKeyInsertion, None)),
        md::MD_CONFLICT
    );
    // a lost region or leader is a quorum loss, never success or a fallback (INV-MD-18)
    assert_eq!(
        code(&map_client_error(&E::RegionError(Box::default()), None)),
        md::MD_QUORUM_UNAVAILABLE
    );
    assert_eq!(
        code(&map_client_error(&E::NoCurrentRegions, None)),
        md::MD_QUORUM_UNAVAILABLE
    );
    assert_eq!(
        code(&map_client_error(&E::StringError("x".into()), None)),
        md::MD_AUTHORITY_UNAVAILABLE
    );
}
