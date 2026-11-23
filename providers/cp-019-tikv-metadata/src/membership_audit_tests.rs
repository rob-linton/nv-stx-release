//! S6.23 M6b-1: the record's own rules (the release-level ALLOW/DENY is `authority_tests`'
//! `s623_m6b1_a_release_and_its_provisional_record_are_one_write_set`).
#![allow(clippy::unwrap_used, clippy::panic)]

use super::*;
use nv_stx_metadata::records::infra_audit::infra_audit_head_key;
use nv_stx_telemetry::audit::decode;

const X: [u8; 16] = [0x58; 16];
const Y: [u8; 16] = [0x59; 16];

fn ids() -> ReleaseAuditIds {
    ReleaseAuditIds {
        event_id: AuditEventId::from_bytes([0xA7; 16]).unwrap(),
        occurred_ns: 1_793_000_000_000_000_000,
    }
}

fn facts<'a>(writer: &'a [u8; 16], victim: &'a [u8; 16], epoch: u64, n: usize) -> ReleaseFacts<'a> {
    ReleaseFacts {
        writer,
        victim,
        cluster_epoch: epoch,
        pending_buckets: n,
        release_tso: 100,
    }
}

/// ALLOW: N above `u32::MAX` saturates (a count, never a list, nv-stx3's ruling). DENY: a release by the victim
/// itself, a zero epoch and a zero TSO are refused by SEAM-18's codec (`ERR_INTERNAL`, so nothing is released).
#[test]
fn the_record_saturates_its_count_and_refuses_a_wiring_fault() {
    let bytes = release_event(&facts(&X, &Y, 4, usize::MAX), &ids()).unwrap();
    let d = decode(&bytes).unwrap();
    let Some(Details::TopMembershipChanged(m)) =
        d.event().details.as_ref().and_then(|d| d.details.as_ref())
    else {
        panic!("not top.membership.changed");
    };
    assert_eq!(m.pending_buckets, u32::MAX);
    for bad in [
        facts(&Y, &Y, 4, 1),
        facts(&X, &Y, 0, 1),
        ReleaseFacts {
            release_tso: 0,
            ..facts(&X, &Y, 4, 1)
        },
    ] {
        assert_eq!(
            release_event(&bad, &ids()).map_err(|e| e.code()),
            Err(err::ERR_INTERNAL),
            "{bad:?}"
        );
    }
}

/// The append over the §3.9 tiers: `Normal` at lag 0, `Warn` at 921 (both appended, the head moved by one), refused
/// from 922 (mutation-floor) and 1004 (recovery-floor) with nothing to write.
#[test]
fn the_append_follows_the_reserve_tiers() {
    let hkey = infra_audit_head_key(0).unwrap();
    let event = release_event(&facts(&X, &Y, 4, 1), &ids()).unwrap();
    let (a, w) = infra_append(&hkey, None, false, 0, event.clone()).unwrap();
    assert_eq!(
        (a.seq, a.lag, a.tier, w.len()),
        (1, 0, ReserveTier::Normal, 2)
    );
    let head = |n: u64| encode_infra_audit_head(&hkey, &AdminAuditHead { next_seq: n }, 1).unwrap();
    let (a, _) = infra_append(&hkey, Some(&head(922)), false, 0, event.clone()).unwrap();
    assert_eq!((a.seq, a.tier), (922, ReserveTier::Warn));
    for n in [923, 1005] {
        assert_eq!(
            infra_append(&hkey, Some(&head(n)), false, 0, event.clone()).map_err(|e| e.code()),
            Err(tel::TEL_AUDIT_RESERVE_FULL)
        );
    }
}

/// OD-TEL-24: the lag counts only the events after the newest batch. ALLOW: head 1005 (lag 1004 unsealed: the
/// recovery floor) with 1000 sealed is lag 4, `Normal`; with 82 sealed, lag 922, still refused. DENY: a batch that
/// seals past the head is corruption (`MD_VALUE_MALFORMED`), never a negative lag; nothing to write either way.
#[test]
fn the_lag_starts_after_the_newest_batch_and_a_batch_past_the_head_is_corruption() {
    let hkey = infra_audit_head_key(0).unwrap();
    let event = release_event(&facts(&X, &Y, 4, 1), &ids()).unwrap();
    let head = encode_infra_audit_head(&hkey, &AdminAuditHead { next_seq: 1005 }, 1).unwrap();
    let (a, w) = infra_append(&hkey, Some(&head), false, 1000, event.clone()).unwrap();
    assert_eq!(
        (a.seq, a.lag, a.tier, w.len()),
        (1005, 4, ReserveTier::Normal, 2)
    );
    assert_eq!(
        infra_append(&hkey, Some(&head), false, 82, event.clone()).map_err(|e| e.code()),
        Err(tel::TEL_AUDIT_RESERVE_FULL)
    );
    assert_eq!(
        infra_append(&hkey, Some(&head), false, 1005, event).map_err(|e| e.code()),
        Err(nv_stx_errors::md::MD_VALUE_MALFORMED)
    );
}

/// The `TopMembershipChanged` details of an encoded record.
fn membership(bytes: &[u8]) -> proto::TopMembershipChanged {
    let d = decode(bytes).unwrap();
    match d.event().details.as_ref().and_then(|d| d.details.as_ref()) {
        Some(Details::TopMembershipChanged(m)) => m.clone(),
        _ => panic!("not top.membership.changed"),
    }
}

/// The bucket ID `n` (non-zero, ascending with `n`).
fn bucket(n: u16) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0] = 1;
    b[14..].copy_from_slice(&n.to_be_bytes());
    b
}

/// S6.23 S2b (q135; nv-stx5's rules 3 and 5): the release record names its buckets sorted by `BucketId` and each once,
/// whatever order and repeats the rows gave, so a replay repeats the same bytes; read back from the stream
/// (`last_release`), the release carries them, and the member's FINAL repeats them byte for byte.
#[test]
fn s623_s2b_the_release_names_its_buckets_sorted_and_the_final_repeats_them() {
    let given = [bucket(3), bucket(1), bucket(2), bucket(1)];
    let bytes = release_event_listing(&facts(&X, &Y, 4, 4), &given, &ids()).unwrap();
    let m = membership(&bytes);
    assert_eq!(
        m.released_buckets,
        [bucket(1), bucket(2), bucket(3)].concat()
    );
    assert!(!m.released_buckets_truncated);
    assert_eq!(m.pending_buckets, 4, "the count stays the rows' count");
    assert_eq!(
        release_event_listing(
            &facts(&X, &Y, 4, 4),
            &[bucket(1), bucket(3), bucket(2)],
            &ids()
        )
        .unwrap(),
        bytes,
        "the same bytes for the same set"
    );
    let (last, done) = last_release(&Y, &[(1, bytes)]).unwrap();
    let last = last.unwrap();
    assert!(!done);
    assert_eq!(last.released_buckets, m.released_buckets);
    let fin = final_event(&Y, &last, &FinalCounts::default(), &ids()).unwrap();
    let f = membership(&fin);
    assert_eq!(f.status, proto::TopMembershipStatus::Final as i32);
    assert_eq!(
        (f.released_buckets, f.released_buckets_truncated),
        (m.released_buckets, false)
    );
}

/// S6.23 S2c (seam owners' LOW (a)): an all-zero bucket id in the rows is left out of the listing, so the codec (which
/// refuses a zero id) still encodes and the release commits; the count stays whole.
#[test]
fn s623_s2c_a_zero_bucket_id_is_dropped_from_the_listing_and_the_release_encodes() {
    let given = [bucket(2), [0u8; 16], bucket(1)];
    let bytes = release_event_listing(&facts(&X, &Y, 4, 3), &given, &ids()).unwrap();
    let m = membership(&bytes);
    assert_eq!(m.released_buckets, [bucket(1), bucket(2)].concat());
    assert_eq!(m.pending_buckets, 3, "the count stays whole");
}

/// S6.23 S2b (nv-stx5's rules 1 and 4): at the cap, with every other field at its maximum (the count, epoch and TSO at
/// `u64::MAX`, the latest time), the encoded record stays within the SEAM-18 event bound and at or below HALF the
/// AuditEvent row's body bound, and appends: a future field's growth turns this red, never a release.
#[test]
fn s623_s2b_a_full_listing_with_every_field_at_its_maximum_fits_half_the_bound() {
    use nv_stx_metadata::records::admin_audit::MAX_ADMIN_AUDIT_EVENT_BODY;
    let full: Vec<[u8; 16]> = (0..u16::try_from(MAX_RELEASE_LISTED_BUCKETS).unwrap())
        .map(bucket)
        .collect();
    let max_ids = ReleaseAuditIds {
        event_id: AuditEventId::from_bytes([0xFF; 16]).unwrap(),
        occurred_ns: i64::MAX,
    };
    let f = ReleaseFacts {
        writer: &[0xFF; 16],
        victim: &[0xFE; 16],
        cluster_epoch: u64::MAX,
        pending_buckets: usize::MAX,
        release_tso: u64::MAX,
    };
    let bytes = release_event_listing(&f, &full, &max_ids).unwrap();
    assert!(
        bytes.len() <= nv_stx_telemetry::audit::MAX_EVENT_BYTES,
        "{}",
        bytes.len()
    );
    assert!(
        bytes.len() <= MAX_ADMIN_AUDIT_EVENT_BODY / 2,
        "{}",
        bytes.len()
    );
    let m = membership(&bytes);
    assert_eq!(m.released_buckets.len(), MAX_RELEASE_LISTED_BUCKETS * 16);
    assert!(!m.released_buckets_truncated, "exactly the cap is complete");
    let hkey = infra_audit_head_key(0).unwrap();
    assert!(
        infra_append(&hkey, None, false, 0, bytes).is_ok(),
        "appends"
    );
}

/// S6.23 S2b (nv-stx5's rules 2 and 4): more buckets than the cap: the record still encodes and appends (the release
/// commits), lists the first `MAX_RELEASE_LISTED_BUCKETS` in `BucketId` order, flags the truncation, and keeps the
/// full count; never a silent drop.
#[test]
fn s623_s2b_more_than_the_cap_is_listed_truncated_with_the_count_whole() {
    let many: Vec<[u8; 16]> = (0..300u16).rev().map(bucket).collect();
    let bytes = release_event_listing(&facts(&X, &Y, 4, 300), &many, &ids()).unwrap();
    let m = membership(&bytes);
    assert_eq!(m.pending_buckets, 300);
    assert!(m.released_buckets_truncated);
    let first: Vec<u8> = (0..u16::try_from(MAX_RELEASE_LISTED_BUCKETS).unwrap())
        .flat_map(bucket)
        .collect();
    assert_eq!(m.released_buckets, first);
    let hkey = infra_audit_head_key(0).unwrap();
    assert!(
        infra_append(&hkey, None, false, 0, bytes).is_ok(),
        "the release commits"
    );
}
