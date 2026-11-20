//! The `RoleActivation` payload codec, fold and crash-reconciliation table (KMS launch token slice (b0); the SEAM-19
//! co-owners' ruling 2 of 13 November 2026, conditions C1 and C2).
//!
//! - Oracle: two golden vectors assembled BY HAND below as literal `nvstx-dcbor-v1` bytes, never produced by the
//!   codec. Decode gives the expected record, and encode gives the same bytes. The reconcile rows are the ruling's
//!   table, written out here.
//! - PRESERVE: the goldens, every state, the largest generation; the fold's last-wins, its last `active` record, an
//!   outcome or a retry at the same generation, an exact replay.
//! - DENY: every reserved role, an unknown role code, an unknown or missing key, each wrong type, an unknown
//!   `payload_version`, generation 0 or above 2^53 - 1, a zero or short artifact, an unknown state, a non-map,
//!   malformed bytes; `encode` of a reserved role; a fold whose generation goes backwards or reuses an active
//!   generation, and an undecodable frame.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::num::NonZeroU64;

use nv_stx_config::helper::MAX_GENERATION;
use nv_stx_config::role_activation::{
    ActivationState, FoldError, Frame, PAYLOAD_VERSION, RECORD_TYPE, Reconcile, RecordError,
    RoleActivation, decode, encode, fold, reconcile,
};
use nv_stx_dcbor::DValue;
use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::topology::ServiceRole;

/// Golden A, by hand: `{1: 4, 2: h'ab' x 32, 3: 7, 4: 1}` (kms, activating at generation 7).
#[rustfmt::skip]
const GOLDEN_A: &[u8] = &[
    0xa4,                                           // map, 4 pairs
    0x01,                                           // key 1 (role)
    0x04,                                           //   uint 4: kms
    0x02,                                           // key 2 (artifact)
    0x58, 0x20,                                     //   bstr, 1-byte length follows: 32 bytes
    0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab,
    0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab,
    0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab,
    0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab,
    0x03,                                           // key 3 (generation)
    0x07,                                           //   uint 7 (immediate)
    0x04,                                           // key 4 (state)
    0x01,                                           //   uint 1: activating
];

/// Golden B, by hand: `{1: 4, 2: h'0102..20', 3: 1000, 4: 2}` (kms, active at generation 1000).
#[rustfmt::skip]
const GOLDEN_B: &[u8] = &[
    0xa4,                                           // map, 4 pairs
    0x01, 0x04,                                     // key 1 (role): uint 4, kms
    0x02, 0x58, 0x20,                               // key 2 (artifact): bstr, 32 bytes
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
    0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
    0x03, 0x19, 0x03, 0xe8,                         // key 3 (generation): uint, 2-byte argument, 1000
    0x04, 0x02,                                     // key 4 (state): uint 2, active
];

fn digest(b: u8) -> ArtifactDigest {
    ArtifactDigest([b; 32])
}

fn rec(artifact: u8, generation: u64, state: ActivationState) -> RoleActivation {
    RoleActivation {
        role: ServiceRole::Kms,
        artifact: digest(artifact),
        generation: NonZeroU64::new(generation).unwrap(),
        state,
    }
}

fn golden_a() -> RoleActivation {
    rec(0xab, 7, ActivationState::Activating)
}

fn golden_b() -> RoleActivation {
    let mut b = [0u8; 32];
    for (i, x) in b.iter_mut().enumerate() {
        *x = u8::try_from(i + 1).unwrap();
    }
    RoleActivation {
        role: ServiceRole::Kms,
        artifact: ArtifactDigest(b),
        generation: NonZeroU64::new(1000).unwrap(),
        state: ActivationState::Active,
    }
}

/// A map payload from `pairs`, through the dcbor encoder (used only for DENY shapes).
fn map(pairs: Vec<(u64, DValue)>) -> Vec<u8> {
    nv_stx_dcbor::encode(&DValue::Map(
        pairs
            .into_iter()
            .map(|(k, v)| (DValue::Uint(k), v))
            .collect(),
    ))
    .unwrap()
}

fn good_pairs() -> Vec<(u64, DValue)> {
    vec![
        (1, DValue::Uint(4)),
        (2, DValue::Bytes(vec![0xab; 32])),
        (3, DValue::Uint(7)),
        (4, DValue::Uint(1)),
    ]
}

fn with(key: u64, v: DValue) -> Vec<u8> {
    map(good_pairs()
        .into_iter()
        .map(|(k, old)| if k == key { (k, v.clone()) } else { (k, old) })
        .collect())
}

fn without(key: u64) -> Vec<u8> {
    map(good_pairs()
        .into_iter()
        .filter(|(k, _)| *k != key)
        .collect())
}

#[test]
fn the_record_type_is_non_critical_and_version_1() {
    // ruling 2, C1: bit 15 (the SEAM-19 §3.20 critical bit) is clear
    assert_eq!(RECORD_TYPE & 0x8000, 0);
    assert_eq!(RECORD_TYPE, 0x0084);
    assert_eq!(PAYLOAD_VERSION, 1);
}

#[test]
fn the_goldens_decode_and_encode_byte_for_byte() {
    assert_eq!(decode(GOLDEN_A, 1), Ok(golden_a()));
    assert_eq!(encode(&golden_a()).unwrap(), GOLDEN_A);
    assert_eq!(decode(GOLDEN_B, 1), Ok(golden_b()));
    assert_eq!(encode(&golden_b()).unwrap(), GOLDEN_B);
}

#[test]
fn every_state_and_the_largest_generation_round_trip() {
    for s in ActivationState::ALL {
        let r = rec(0x11, MAX_GENERATION, s);
        assert_eq!(decode(&encode(&r).unwrap(), 1), Ok(r));
    }
    assert_eq!(
        ActivationState::ALL.map(ActivationState::code),
        [1, 2, 3],
        "the codes are the ruling's"
    );
}

#[test]
fn every_role_but_the_five_activated_ones_is_reserved_and_refused() {
    for role in ServiceRole::ALL {
        let bytes = with(1, DValue::Uint(u64::from(role.code())));
        // the activated roles, spelled out here: kms (code 4), storage (code 3, the XO's q134), lb (code 2, S4.22),
        // metadata-tikv (code 8) and metadata-pd (code 9) (OQ-D0-17 (B) slice 2)
        if matches!(role.code(), 2..=4 | 8 | 9) {
            let r = decode(&bytes, 1).unwrap();
            assert_eq!(r.role, role);
            assert_eq!(decode(&encode(&r).unwrap(), 1), Ok(r), "{role:?}");
            continue;
        }
        assert_eq!(
            decode(&bytes, 1),
            Err(RecordError::Rule(
                "role is reserved: only kms, storage, lb, metadata-tikv and metadata-pd are activated"
            )),
            "{role:?}"
        );
        let mut r = golden_a();
        r.role = role;
        assert!(encode(&r).is_err(), "encode wrote reserved role {role:?}");
    }
    for code in [0, 11, 65_535, 70_000] {
        assert_eq!(
            decode(&with(1, DValue::Uint(code)), 1),
            Err(RecordError::Rule("role is not a ServiceRole code")),
            "{code}"
        );
    }
}

#[test]
fn shapes_outside_the_table_are_refused() {
    assert_eq!(
        decode(GOLDEN_A, 2),
        Err(RecordError::UnknownPayloadVersion(2))
    );
    assert_eq!(
        decode(GOLDEN_A, 0),
        Err(RecordError::UnknownPayloadVersion(0))
    );
    let mut extra = good_pairs();
    extra.push((5, DValue::Uint(0)));
    assert_eq!(decode(&map(extra), 1), Err(RecordError::UnknownKey));
    for k in 1..=4 {
        assert!(
            matches!(decode(&without(k), 1), Err(RecordError::Rule(_))),
            "key {k} missing was accepted"
        );
    }
    for (k, v) in [
        (1, DValue::Text("kms".into())),
        (2, DValue::Text("ab".into())),
        (2, DValue::Bytes(vec![0xab; 31])),
        (2, DValue::Bytes(vec![0xab; 33])),
        (2, DValue::Bytes(vec![0; 32])),
        (3, DValue::Uint(0)),
        (3, DValue::Uint(MAX_GENERATION + 1)),
        (3, DValue::Text("7".into())),
        (4, DValue::Uint(0)),
        (4, DValue::Uint(4)),
        (4, DValue::Text("active".into())),
    ] {
        assert!(
            matches!(decode(&with(k, v.clone()), 1), Err(RecordError::Rule(_))),
            "key {k} = {v:?} was accepted"
        );
    }
    assert!(matches!(
        decode(&nv_stx_dcbor::encode(&DValue::Uint(1)).unwrap(), 1),
        Err(RecordError::Rule(_))
    ));
    assert!(matches!(
        decode(&[0xa4, 0x01], 1),
        Err(RecordError::Malformed(_))
    ));
}

fn frames(recs: &[(u64, RoleActivation)]) -> Vec<(u64, Vec<u8>)> {
    recs.iter().map(|(s, r)| (*s, encode(r).unwrap())).collect()
}

fn folded(
    f: &[(u64, Vec<u8>)],
) -> Result<std::collections::BTreeMap<u16, nv_stx_config::role_activation::RoleFold>, FoldError> {
    fold(f.iter().map(|(seq, p)| Frame {
        seq: *seq,
        record_type: RECORD_TYPE,
        payload_version: 1,
        payload: p,
    }))
}

#[test]
fn the_fold_keeps_the_last_record_and_the_last_active_one() {
    use ActivationState::{Activating, Active, Failed};
    let f = frames(&[
        (3, rec(1, 1, Activating)),
        (4, rec(1, 1, Active)),
        (9, rec(2, 2, Activating)),
        (10, rec(2, 2, Failed)),
        // a retry at the same generation after a failure, then its outcome
        (12, rec(3, 2, Activating)),
        (13, rec(3, 2, Active)),
        // an exact replay of the active record
        (14, rec(3, 2, Active)),
        (20, rec(4, 5, Activating)),
    ]);
    let m = folded(&f).unwrap();
    let kms = &m[&ServiceRole::Kms.code()];
    assert_eq!(
        (kms.last.seq, &kms.last.record),
        (20, &rec(4, 5, Activating))
    );
    let a = kms.last_active.as_ref().unwrap();
    assert_eq!((a.seq, &a.record), (14, &rec(3, 2, Active)));
    // other record types are skipped, even with bytes this codec refuses
    let other = [0xffu8];
    let m = fold([
        Frame {
            seq: 1,
            record_type: 0x8082,
            payload_version: 1,
            payload: &other,
        },
        Frame {
            seq: 2,
            record_type: RECORD_TYPE,
            payload_version: 1,
            payload: GOLDEN_A,
        },
    ])
    .unwrap();
    assert_eq!(m[&4].last.seq, 2);
    assert_eq!(m[&4].last_active, None);
    assert!(folded(&[]).unwrap().is_empty());
}

#[test]
fn the_fold_refuses_a_generation_going_back_a_reused_active_generation_and_a_bad_frame() {
    use ActivationState::{Activating, Active};
    let back = frames(&[(3, rec(1, 4, Active)), (5, rec(2, 3, Activating))]);
    assert_eq!(
        folded(&back),
        Err(FoldError::GenerationBackwards {
            role: 4,
            last: 4,
            got: 3
        })
    );
    let reused = frames(&[(3, rec(1, 4, Active)), (5, rec(2, 4, Activating))]);
    assert_eq!(
        folded(&reused),
        Err(FoldError::GenerationReused {
            role: 4,
            generation: 4
        })
    );
    let bad = vec![(3, encode(&rec(1, 1, Active)).unwrap()), (8, vec![0xa0])];
    assert!(matches!(
        folded(&bad),
        Err(FoldError::Record { seq: 8, .. })
    ));
    // PRESERVE: the paired increasing journal folds
    let ok = frames(&[(3, rec(1, 4, Active)), (5, rec(2, 5, Activating))]);
    assert!(folded(&ok).is_ok());
}

// C2: one test per row of the reconcile table. The activation moves kms from (artifact 1, generation 3) to
// (artifact 2, generation 4).

fn prev() -> RoleActivation {
    rec(1, 3, ActivationState::Active)
}

#[test]
fn reconcile_activating_with_the_new_state_on_disk_journals_active() {
    let last = rec(2, 4, ActivationState::Activating);
    assert_eq!(
        reconcile(&last, Some(&prev()), Some(&digest(2)), 4),
        Reconcile::JournalActive
    );
}

#[test]
fn reconcile_activating_with_the_previous_state_on_disk_journals_failed() {
    let last = rec(2, 4, ActivationState::Activating);
    assert_eq!(
        reconcile(&last, Some(&prev()), Some(&digest(1)), 3),
        Reconcile::JournalFailed
    );
    // a first activation that never switched: no link, no generation file
    assert_eq!(
        reconcile(&rec(2, 1, ActivationState::Activating), None, None, 0),
        Reconcile::JournalFailed
    );
}

#[test]
fn reconcile_activating_with_a_partial_switch_fails_closed() {
    let last = rec(2, 4, ActivationState::Activating);
    // the link switched, the generation not written
    assert_eq!(
        reconcile(&last, Some(&prev()), Some(&digest(2)), 3),
        Reconcile::FailClosed
    );
    // the generation written over the old link, or a link no record names
    assert_eq!(
        reconcile(&last, Some(&prev()), Some(&digest(1)), 4),
        Reconcile::FailClosed
    );
    assert_eq!(
        reconcile(&last, Some(&prev()), Some(&digest(9)), 3),
        Reconcile::FailClosed
    );
    assert_eq!(
        reconcile(&last, Some(&prev()), None, 0),
        Reconcile::FailClosed
    );
}

#[test]
fn reconcile_active_matching_the_disk_does_nothing() {
    let last = rec(2, 4, ActivationState::Active);
    assert_eq!(
        reconcile(&last, Some(&prev()), Some(&digest(2)), 4),
        Reconcile::Nothing
    );
}

#[test]
fn reconcile_failed_with_the_previous_state_on_disk_does_nothing() {
    let last = rec(2, 4, ActivationState::Failed);
    assert_eq!(
        reconcile(&last, Some(&prev()), Some(&digest(1)), 3),
        Reconcile::Nothing
    );
    assert_eq!(
        reconcile(&rec(2, 1, ActivationState::Failed), None, None, 0),
        Reconcile::Nothing
    );
}

#[test]
fn reconcile_a_settled_record_the_disk_contradicts_fails_closed() {
    assert_eq!(
        reconcile(
            &rec(2, 4, ActivationState::Active),
            Some(&prev()),
            Some(&digest(2)),
            3
        ),
        Reconcile::FailClosed
    );
    assert_eq!(
        reconcile(
            &rec(2, 4, ActivationState::Failed),
            Some(&prev()),
            Some(&digest(2)),
            4
        ),
        Reconcile::FailClosed
    );
}
