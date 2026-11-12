//! Identity-mapping unit half (S4.7, WP-D3-07 task 2) over the bucket-admin tests' TEST-ONLY in-memory
//! `MetadataAuthority` (never integration evidence, INV-MD-46).
//!
//! - allow: put, get, change (old SID retired), list (subject rows only, principals then groups, paged), delete (SID row
//!   kept retired); every write advances all of the namespace's `S` stripes;
//! - deny: a SID another subject holds or held is `AUZ_SID_IN_USE` with nothing written; a delete of nothing is
//!   concealed; a scope of another purpose or operation is `MD_SCOPE_VIOLATION` before anything is read;
//! - tenancy: namespace B neither sees namespace A's mapping nor collides with its SID (CT-AUZ-24).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::identity_admin::{
    DeleteIdentityMappingRequest, PutIdentityMappingRequest, delete_identity_mapping,
    get_identity_mapping, list_identity_mappings, put_identity_mapping,
};
use nv_stx_errors::auz;
use nv_stx_metadata::authority::{
    IdentityMappingKey, OP_DELETE_IDENTITY_MAPPING, OP_GET_IDENTITY_MAPPING,
    OP_LIST_IDENTITY_MAPPINGS, OP_PUT_IDENTITY_MAPPING, SidLookupKey,
};
use nv_stx_metadata::records::identity_mapping::{SidLookup, SidState, SubjectKind};

const ALICE: [u8; 16] = [0xA1; 16];
const BOB: [u8; 16] = [0xB0; 16];

/// `S-1-5-21-1-2-3-<rid>` in binary form.
fn sid(rid: u32) -> Vec<u8> {
    let mut s = vec![1, 5, 0, 0, 0, 0, 0, 5];
    for sub in [21u32, 1, 2, 3, rid] {
        s.extend_from_slice(&sub.to_le_bytes());
    }
    s
}

fn put(mem: &Mem, ns: u8, subject: [u8; 16], sid: &[u8], c: u8) -> Result<u64, MdError> {
    let s = scope(ns, OWNER, Some(OP_PUT_IDENTITY_MAPPING));
    block_on(put_identity_mapping(
        mem,
        &PutIdentityMappingRequest {
            scope: &s,
            kind: SubjectKind::Principal,
            subject,
            sid,
            valid_from_ms: 1_000,
            valid_until_ms: 0,
            commit_id: commit(c),
        },
    ))
    .map(|m| m.generation)
}

fn get(mem: &Mem, ns: u8, subject: [u8; 16]) -> Option<Vec<u8>> {
    let s = scope(ns, OWNER, Some(OP_GET_IDENTITY_MAPPING));
    block_on(get_identity_mapping(
        mem,
        &s,
        SubjectKind::Principal,
        subject,
    ))
    .unwrap()
    .map(|m| m.sid)
}

fn delete(mem: &Mem, ns: u8, subject: [u8; 16], c: u8) -> Result<(), MdError> {
    let s = scope(ns, OWNER, Some(OP_DELETE_IDENTITY_MAPPING));
    block_on(delete_identity_mapping(
        mem,
        &DeleteIdentityMappingRequest {
            scope: &s,
            kind: SubjectKind::Principal,
            subject,
            commit_id: commit(c),
        },
    ))
}

fn sid_state(mem: &Mem, ns: u8, sid: &[u8]) -> Option<SidState> {
    let s = scope(ns, OWNER, None);
    mem.get::<SidLookup>(&s, &SidLookupKey { sid: sid.to_vec() })
        .and_then(|v| v.record.sid_state())
}

fn ns_generation(mem: &Mem, ns: u8) -> Vec<u64> {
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

#[test]
fn allow_put_get_change_list_and_delete_advance_ns_policy() {
    let mem = Mem::default();
    assert_eq!(put(&mem, A, ALICE, &sid(1001), 0x91).unwrap(), 1);
    assert_eq!(get(&mem, A, ALICE), Some(sid(1001)));
    assert_eq!(ns_generation(&mem, A), vec![1; STRIPES as usize]);
    // an identical re-put commits nothing
    assert_eq!(put(&mem, A, ALICE, &sid(1001), 0x92).unwrap(), 1);
    assert_eq!(ns_generation(&mem, A), vec![1; STRIPES as usize]);
    // a change: the new SID active, the old one retired, NsPolicy advanced
    assert_eq!(put(&mem, A, ALICE, &sid(1002), 0x93).unwrap(), 2);
    assert_eq!(sid_state(&mem, A, &sid(1002)), Some(SidState::Active));
    assert_eq!(sid_state(&mem, A, &sid(1001)), Some(SidState::Retired));
    assert_eq!(ns_generation(&mem, A), vec![2; STRIPES as usize]);
    // the list names subject rows only, never the SID rows
    put(&mem, A, BOB, &sid(1003), 0x94).unwrap();
    let ls = scope(A, OWNER, Some(OP_LIST_IDENTITY_MAPPINGS));
    let (rows, more) = block_on(list_identity_mappings(&mem, &ls, None, 10)).unwrap();
    assert_eq!(
        rows.iter()
            .map(|m| m.subject_id.clone())
            .collect::<Vec<_>>(),
        vec![ALICE.to_vec(), BOB.to_vec()]
    );
    assert!(!more);
    // paged: one row, then resume after it
    let (first, more) = block_on(list_identity_mappings(&mem, &ls, None, 1)).unwrap();
    assert!(more && first.len() == 1);
    let after = IdentityMappingKey {
        kind: SubjectKind::Principal,
        subject: ALICE,
    };
    let (rest, _) = block_on(list_identity_mappings(&mem, &ls, Some(after), 10)).unwrap();
    assert_eq!(rest.len(), 1);
    assert_eq!(rest[0].subject_id, BOB.to_vec());
    // delete: the subject row goes, its SID row stays retired
    delete(&mem, A, ALICE, 0x95).unwrap();
    assert_eq!(get(&mem, A, ALICE), None);
    assert_eq!(sid_state(&mem, A, &sid(1002)), Some(SidState::Retired));
}

#[test]
fn deny_a_sid_in_use_or_retired_and_a_delete_of_nothing() {
    let mem = Mem::default();
    put(&mem, A, ALICE, &sid(1001), 0x91).unwrap();
    let before = mem.snapshot();
    assert_eq!(
        code(put(&mem, A, BOB, &sid(1001), 0x92)),
        auz::AUZ_SID_IN_USE
    );
    assert_eq!(mem.snapshot(), before, "a refused put writes nothing");
    // retired after a move, then after a delete: never re-pointed
    put(&mem, A, ALICE, &sid(1002), 0x93).unwrap();
    assert_eq!(
        code(put(&mem, A, BOB, &sid(1001), 0x94)),
        auz::AUZ_SID_IN_USE
    );
    delete(&mem, A, ALICE, 0x95).unwrap();
    assert_eq!(
        code(put(&mem, A, BOB, &sid(1002), 0x96)),
        auz::AUZ_SID_IN_USE
    );
    assert_eq!(
        code(delete(&mem, A, BOB, 0x97)),
        err::ERR_CONCEALED_NOT_FOUND
    );
    // a malformed SID is refused before any transaction
    let begins = mem.begins.load(Ordering::SeqCst);
    assert_eq!(
        code(put(&mem, A, BOB, &[1, 0, 0, 0], 0x98)),
        md::MD_VALUE_MALFORMED
    );
    assert_eq!(mem.begins.load(Ordering::SeqCst), begins);
}

#[test]
fn another_namespace_neither_sees_nor_collides() {
    let mem = Mem::default();
    put(&mem, A, ALICE, &sid(1001), 0x91).unwrap();
    // namespace B: no mapping of ALICE, and the same SID maps another subject freely (another realm)
    assert_eq!(get(&mem, B, ALICE), None);
    put(&mem, B, BOB, &sid(1001), 0x92).unwrap();
    assert_eq!(get(&mem, B, BOB), Some(sid(1001)));
    assert_eq!(get(&mem, A, BOB), None);
    assert_eq!(
        code(delete(&mem, B, ALICE, 0x93)),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(get(&mem, A, ALICE), Some(sid(1001)));
}

#[test]
fn a_scope_of_another_purpose_or_operation_is_refused_before_any_read() {
    let mem = Mem::default();
    let begins = mem.begins.load(Ordering::SeqCst);
    for op in [None, Some(OP_GET_IDENTITY_MAPPING), Some(OP_CREATE_BUCKET)] {
        let s = scope(A, OWNER, op);
        let r = block_on(put_identity_mapping(
            &mem,
            &PutIdentityMappingRequest {
                scope: &s,
                kind: SubjectKind::Principal,
                subject: ALICE,
                sid: &sid(1001),
                valid_from_ms: 1_000,
                valid_until_ms: 0,
                commit_id: commit(0x91),
            },
        ));
        assert_eq!(code(r), md::MD_SCOPE_VIOLATION, "{op:?}");
    }
    for op in [None, Some(OP_PUT_IDENTITY_MAPPING), Some(OP_CREATE_BUCKET)] {
        let g = block_on(get_identity_mapping(
            &mem,
            &scope(A, OWNER, op),
            SubjectKind::Principal,
            ALICE,
        ));
        assert_eq!(code(g), md::MD_SCOPE_VIOLATION, "{op:?}");
    }
    assert_eq!(mem.begins.load(Ordering::SeqCst), begins);
}
