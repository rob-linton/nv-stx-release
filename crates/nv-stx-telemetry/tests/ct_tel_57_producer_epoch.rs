//! CT-TEL-57 (unit half): the producer epoch counter rule (SEAM-18 §3.18, OD-TEL-11) and the `ProducerKind` codes.
//! A normal restart gives `boot_seq` + 1 with no `reset_seen`; a missing, unreadable, garbage or wrapped counter gives
//! `boot_seq` = 1 with `reset_seen`. The file I/O half runs in nv-stx-lb (`metering` tests).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_telemetry::producer::{ProducerEpoch, ProducerKind, next_boot_seq};

#[test]
fn ct_tel_57_a_normal_restart_is_boot_seq_plus_one_without_reset() {
    assert_eq!(next_boot_seq(Some("1")), (2, false));
    assert_eq!(
        next_boot_seq(Some("41\n")),
        (42, false),
        "the file's newline"
    );
    assert_eq!(next_boot_seq(Some("  7 ")), (8, false));
    assert_eq!(next_boot_seq(Some("0")), (1, false), "0 is a counter value");
    assert_eq!(
        next_boot_seq(Some(&(u32::MAX - 1).to_string())),
        (u32::MAX, false),
        "the last value before the wrap"
    );
}

#[test]
fn ct_tel_57_a_lost_garbage_or_wrapped_counter_restarts_at_one_with_reset_seen() {
    for (text, why) in [
        (None, "missing or unreadable"),
        (Some(""), "empty"),
        (Some("   "), "blank"),
        (Some("abc"), "garbage"),
        (Some("-3"), "a sign"),
        (Some("+3"), "a sign"),
        (Some("1 2"), "two numbers"),
        (Some("4294967296"), "above u32"),
        (Some("0x10"), "hex"),
    ] {
        assert_eq!(next_boot_seq(text), (1, true), "{why}: {text:?}");
    }
    // a u32 wrap is a reset, never boot_seq 0 (an epoch of 0 is refused on every wire)
    assert_eq!(next_boot_seq(Some(&u32::MAX.to_string())), (1, true));
}

#[test]
fn ct_tel_57_producer_kind_codes_are_the_section_3_18_table() {
    let codes: Vec<(u8, ProducerKind)> = ProducerKind::ALL.iter().map(|k| (k.code(), *k)).collect();
    assert_eq!(
        codes,
        vec![
            (1, ProducerKind::LbRelay),
            (2, ProducerKind::StorageWorker),
            (3, ProducerKind::NvidiaAdapter),
            (4, ProducerKind::NicPort),
            (5, ProducerKind::IngressRole),
            (6, ProducerKind::ExtensionHost),
            (7, ProducerKind::VendorSource),
        ]
    );
    // DENY: 0 is invalid and an unknown code is no kind; PRESERVE: every code round-trips
    assert_eq!(ProducerKind::from_code(0), None);
    assert_eq!(ProducerKind::from_code(8), None);
    for k in ProducerKind::ALL {
        assert_eq!(ProducerKind::from_code(k.code()), Some(k));
    }
    // the re-exported epoch is the live-telemetry one: epochs order by boot_seq first
    let a = ProducerEpoch {
        boot_seq: 1,
        boot_nonce: u32::MAX,
    };
    let b = ProducerEpoch {
        boot_seq: 2,
        boot_nonce: 0,
    };
    assert!(a < b);
}
