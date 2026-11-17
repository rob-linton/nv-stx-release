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
    let (a, w) = infra_append(&hkey, None, false, event.clone()).unwrap();
    assert_eq!(
        (a.seq, a.lag, a.tier, w.len()),
        (1, 0, ReserveTier::Normal, 2)
    );
    let head = |n: u64| encode_infra_audit_head(&hkey, &AdminAuditHead { next_seq: n }, 1).unwrap();
    let (a, _) = infra_append(&hkey, Some(&head(922)), false, event.clone()).unwrap();
    assert_eq!((a.seq, a.tier), (922, ReserveTier::Warn));
    for n in [923, 1005] {
        assert_eq!(
            infra_append(&hkey, Some(&head(n)), false, event.clone()).map_err(|e| e.code()),
            Err(tel::TEL_AUDIT_RESERVE_FULL)
        );
    }
}
