//! The claim route's J1 records and the refusal fold (WP-D0-11). Oracles: the SEAM-18 reference goldens
//! (tools/fixture-ref/telemetry/audit_ref.py, an independent encoder) and SEAM-18 §3.7's fold rule as written.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)] // test module; SEAM-01 §3.11

use super::*;

/// The reference's bytes of `case`.
fn vector(case: &str) -> Vec<u8> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../schemas/telemetry/fixtures/audit/audit-event.v1.vectors.txt"
    );
    let text = std::fs::read_to_string(path).expect("harness: the SEAM-18 vectors");
    let block = text
        .split(&format!("== {case}\n"))
        .nth(1)
        .and_then(|b| b.split("\n\n").next())
        .expect("harness: the case");
    let hex: String = block
        .lines()
        .filter_map(|l| l.strip_prefix("hex: "))
        .collect();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn id(prefix: [u8; 2], last: u8) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..2].copy_from_slice(&prefix);
    b[15] = last;
    b
}

fn eid(n: u8) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0] = 0xA0;
    b[1] = n;
    b[15] = n;
    b
}

const T0: i64 = 1_793_000_000_123_456_789;

/// Each event is byte-identical to the reference golden built from the same inputs.
#[test]
fn claim_events_match_the_reference_goldens() {
    let node = id(*b"nd", 1);
    let consumed = event(
        eid(28),
        node,
        T0 + 28,
        ClaimEvent::Consumed {
            claim_id: id(*b"cl", 4),
        },
    );
    assert_eq!(encode(&consumed).unwrap(), vector("claim-consumed-local"));
    let refused = event(
        eid(29),
        node,
        T0 + 29,
        ClaimEvent::Refused {
            uid: 1000,
            suppressed: 3,
            route: LocalRoute::Claim,
        },
    );
    assert_eq!(
        encode(&refused).unwrap(),
        vector("local-only-refused-claim-route")
    );
    let renewed = event(
        eid(39),
        node,
        T0 + 39,
        ClaimEvent::Renewed {
            claim_id: id(*b"cl", 4),
            secret_generation: 2,
        },
    );
    assert_eq!(encode(&renewed).unwrap(), vector("claim-renewed-local"));
}

/// One record per uid per window: the first refusal opens it (0 folded), the rest fold, and the next window's first
/// carries the earlier window's count.
#[test]
fn a_uid_writes_one_record_per_window_with_the_earlier_count() {
    let mut f = RefusalFold::<u32>::default();
    assert_eq!(f.note(1000, 5), Some(0));
    assert_eq!(f.note(1000, 6), None);
    assert_eq!(f.note(1000, 7), None);
    assert_eq!(f.note(1001, 8), Some(0), "another uid is another key");
    assert_eq!(f.note(1000, 5 + FOLD_WINDOW_MS - 1), None);
    assert_eq!(f.note(1000, 5 + FOLD_WINDOW_MS), Some(3));
    assert_eq!(f.note(1000, 5 + FOLD_WINDOW_MS + 1), None);
    assert_eq!(f.note(1000, 5 + 3 * FOLD_WINDOW_MS), Some(1));
}

/// Past FOLD_KEYS uids, a refusal from a new uid folds into the one overflow key; a closed window with nothing folded
/// frees its key's place.
#[test]
fn the_table_is_bounded_and_overflows_into_one_key() {
    let mut f = RefusalFold::<u32>::default();
    for uid in 1..=u32::try_from(FOLD_KEYS).unwrap() {
        assert_eq!(f.note(uid, 0), Some(0));
        assert_eq!(f.note(uid, 1), None, "each held key has a folded refusal");
    }
    let past = u32::try_from(FOLD_KEYS).unwrap() + 1;
    assert_eq!(
        f.note(past, 2),
        Some(0),
        "the overflow key opens its window"
    );
    assert_eq!(f.note(past + 1, 3), None, "a second new uid folds into it");
    assert_eq!(f.keys.len(), FOLD_KEYS);
    // after the window, a held key with a folded count stays; one with none would be freed
    let mut g = RefusalFold::<u32>::default();
    for uid in 1..=u32::try_from(FOLD_KEYS).unwrap() {
        assert_eq!(g.note(uid, 0), Some(0));
    }
    assert_eq!(g.note(past, FOLD_WINDOW_MS), Some(0));
    assert!(
        g.keys.contains_key(&past),
        "the closed empty windows freed a place"
    );
    assert!(g.spill.is_none());
}

/// A record that was not written moves its refusal and its count into the key's open window, so the next window's
/// record carries them (none dropped uncounted).
#[test]
fn an_unwritten_record_carries_its_count_forward() {
    let mut f = RefusalFold::<u32>::default();
    assert_eq!(f.note(1000, 0), Some(0));
    f.unwritten(&1000, 0);
    assert_eq!(f.note(1000, 1), None);
    assert_eq!(
        f.note(1000, FOLD_WINDOW_MS),
        Some(2),
        "the unwritten refusal and the folded one"
    );
    f.unwritten(&1000, 2);
    assert_eq!(f.note(1000, 2 * FOLD_WINDOW_MS), Some(3));
}

/// A clean stop's drain: each key's folded count once (the spill key under the uid that opened it), then nothing.
#[test]
fn drain_returns_every_outstanding_count_once() {
    let mut f = RefusalFold::<u32>::default();
    assert_eq!(f.note(1000, 0), Some(0));
    assert_eq!(f.note(1000, 1), None);
    assert_eq!(f.note(1000, 2), None);
    assert_eq!(f.note(1001, 3), Some(0));
    for uid in 2000..2000 + u32::try_from(FOLD_KEYS).unwrap() - 2 {
        assert_eq!(f.note(uid, 4), Some(0));
    }
    assert_eq!(
        f.note(9000, 5),
        Some(0),
        "the spill key opens under uid 9000"
    );
    assert_eq!(f.note(9001, 6), None);
    assert_eq!(f.drain(), vec![(1000, 2), (9000, 1)]);
    assert_eq!(f.drain(), vec![], "drained counts are not written twice");
    assert_eq!(f.note(1000, 7), None, "the window stays open after a drain");
    assert_eq!(f.drain(), vec![(1000, 1)]);
}
