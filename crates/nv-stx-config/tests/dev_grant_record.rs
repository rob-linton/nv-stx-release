//! The `0x0051 DevelopmentGrant` payload codec (SEAM-17 §3.18.4, SEAM-19 §3.20; XO ruling (A), 8 November 2026). The
//! payloads are assembled here by a CBOR head writer of this file (RFC 8949 §3, the deterministic form: shortest
//! heads, keys in encoded order), an encoder independent of `nv-stx-dcbor`: a round trip, the exact bytes of one
//! record, and one refusal per rule of the key table, in `decode` and, where a record can hold it, in `encode`. Then the
//! monotonic lifetime and the shared `/proc` text readers.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)] // an integration-test file; SEAM-01 §3.11

use nv_stx_config::dev_grant_record::{
    CAPABILITIES, DebugCapability, DevelopmentGrantRecord, PAYLOAD_VERSION, RECORD_TYPE,
    RecordError, TTL_MAX_MS, TTL_MIN_MS, TargetKind, boottime_ms_from_uptime, decode, encode,
    parse_boot_id, stat_start_time_ticks,
};
use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::DebugGrantId;

// ---------------------------------------------------------------------------------------------------------------
// The independent CBOR writer
// ---------------------------------------------------------------------------------------------------------------

/// A shortest-form head of major type `major` with argument `n`.
fn head(major: u8, n: u64) -> Vec<u8> {
    let m = major << 5;
    match n {
        0..=23 => vec![m | n as u8],
        24..=0xff => vec![m | 24, n as u8],
        0x100..=0xffff => {
            let mut v = vec![m | 25];
            v.extend((n as u16).to_be_bytes());
            v
        }
        0x1_0000..=0xffff_ffff => {
            let mut v = vec![m | 26];
            v.extend((n as u32).to_be_bytes());
            v
        }
        _ => {
            let mut v = vec![m | 27];
            v.extend(n.to_be_bytes());
            v
        }
    }
}

fn uint(n: u64) -> Vec<u8> {
    head(0, n)
}

fn bstr(b: &[u8]) -> Vec<u8> {
    let mut v = head(2, b.len() as u64);
    v.extend_from_slice(b);
    v
}

fn array(items: &[Vec<u8>]) -> Vec<u8> {
    let mut v = head(4, items.len() as u64);
    for i in items {
        v.extend_from_slice(i);
    }
    v
}

/// A map of uint keys (each below 24, so the encoded order is the numeric order) with already-encoded values.
fn map(entries: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let mut e = entries.to_vec();
    e.sort_by_key(|(k, _)| *k);
    let mut v = head(5, e.len() as u64);
    for (k, val) in e {
        v.extend(uint(k));
        v.extend(val);
    }
    v
}

// ---------------------------------------------------------------------------------------------------------------
// The record
// ---------------------------------------------------------------------------------------------------------------

const GRANT: [u8; 16] = [
    0x01, 0x8f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2a,
];
const BOOT: [u8; 16] = [0xb0; 16];
const BUILD: [u8; 32] = [0x5e; 32];

fn record() -> DevelopmentGrantRecord {
    DevelopmentGrantRecord {
        grant_id: DebugGrantId::from_bytes(GRANT).unwrap(),
        development_epoch: DevelopmentEpoch::new(3).unwrap(),
        target_kind: TargetKind::Provider,
        build_digest: ArtifactDigest(BUILD),
        pid: 4242,
        start_time_ticks: 777,
        capabilities: vec![DebugCapability::Attach, DebugCapability::Step],
        boot_id: BOOT,
        issued_boottime_ms: 1_000_000,
        ttl_ms: 600_000,
        actor_uid: 0,
    }
}

/// The record's map entries, as the independent writer encodes them.
fn entries() -> Vec<(u64, Vec<u8>)> {
    vec![
        (1, bstr(&GRANT)),
        (2, uint(3)),
        (3, uint(2)),
        (4, bstr(&BUILD)),
        (5, uint(4242)),
        (6, uint(777)),
        (7, array(&[uint(1), uint(3)])),
        (8, bstr(&BOOT)),
        (9, uint(1_000_000)),
        (10, uint(600_000)),
        (11, uint(0)),
    ]
}

fn with(key: u64, value: Vec<u8>) -> Vec<u8> {
    let mut e = entries();
    match e.iter_mut().find(|(k, _)| *k == key) {
        Some(slot) => slot.1 = value,
        None => e.push((key, value)),
    }
    map(&e)
}

fn rule(bytes: &[u8]) -> &'static str {
    match decode(bytes, PAYLOAD_VERSION) {
        Err(RecordError::Rule(r)) => r,
        other => panic!("expected a rule refusal, got {other:?}"),
    }
}

#[test]
fn the_registry_row_is_0x0051_non_critical_version_1() {
    assert_eq!(RECORD_TYPE, 0x0051);
    assert_eq!(RECORD_TYPE & 0x8000, 0, "non-critical (SEAM-19 §3.20)");
    assert_eq!(PAYLOAD_VERSION, 1);
}

/// The codec writes exactly the bytes the independent writer builds, and reads them back to the same record.
#[test]
fn the_record_round_trips_and_is_byte_identical_to_the_independent_encoding() {
    let bytes = encode(&record()).unwrap();
    assert_eq!(bytes, map(&entries()));
    assert_eq!(decode(&bytes, PAYLOAD_VERSION).unwrap(), record());
    // every capability and both kinds survive a round trip
    let mut r = record();
    r.capabilities = CAPABILITIES.to_vec();
    r.target_kind = TargetKind::Plugin;
    r.pid = u32::MAX;
    r.actor_uid = u32::MAX;
    r.ttl_ms = TTL_MAX_MS;
    assert_eq!(decode(&encode(&r).unwrap(), PAYLOAD_VERSION).unwrap(), r);
    r.ttl_ms = TTL_MIN_MS;
    assert_eq!(decode(&encode(&r).unwrap(), PAYLOAD_VERSION).unwrap(), r);
}

#[test]
fn an_unknown_payload_version_is_refused_before_the_bytes() {
    assert_eq!(
        decode(b"not even cbor", 2),
        Err(RecordError::UnknownPayloadVersion(2))
    );
    assert_eq!(
        decode(&map(&entries()), 0),
        Err(RecordError::UnknownPayloadVersion(0))
    );
}

#[test]
fn bytes_that_are_not_one_dcbor_item_are_malformed() {
    let mut trailing = map(&entries());
    trailing.push(0x00);
    for bad in [vec![], vec![0xff], trailing] {
        assert!(
            matches!(
                decode(&bad, PAYLOAD_VERSION),
                Err(RecordError::Malformed(_))
            ),
            "{bad:02x?}"
        );
    }
    assert_eq!(rule(&array(&[uint(1)])), "the payload is not a map");
}

#[test]
fn an_unknown_key_is_refused_never_skipped() {
    for k in [0, 12, 23] {
        assert_eq!(
            decode(&with(k, uint(1)), PAYLOAD_VERSION),
            Err(RecordError::UnknownKey),
            "key {k}"
        );
    }
}

#[test]
fn every_key_is_required() {
    for k in 1..=11 {
        let e: Vec<_> = entries().into_iter().filter(|(key, _)| *key != k).collect();
        let r = rule(&map(&e));
        assert!(r.ends_with("is missing"), "key {k}: {r}");
    }
}

#[test]
fn grant_id_is_a_16_byte_non_zero_id() {
    assert_eq!(
        rule(&with(1, bstr(&[1; 15]))),
        "grant_id is not a 16-byte bstr"
    );
    assert_eq!(rule(&with(1, uint(1))), "grant_id is not a 16-byte bstr");
    assert_eq!(rule(&with(1, bstr(&[0; 16]))), "grant_id is all-zero");
}

#[test]
fn development_epoch_is_at_least_1() {
    assert_eq!(
        rule(&with(2, uint(0))),
        "development_epoch is not a uint >= 1"
    );
    assert_eq!(
        rule(&with(2, bstr(&[3]))),
        "development_epoch is not a uint >= 1"
    );
}

#[test]
fn target_kind_is_provider_or_plugin_and_core_is_refused() {
    for code in [0, 1, 4, 258] {
        assert_eq!(
            rule(&with(3, uint(code))),
            "target_kind is not 2 (provider) or 3 (plugin)",
            "{code}"
        );
    }
    assert_eq!(TargetKind::from_code(1), None, "core is reserved");
    assert_eq!(TargetKind::from_name("core"), None);
}

#[test]
fn build_digest_is_32_bytes() {
    assert_eq!(
        rule(&with(4, bstr(&[1; 31]))),
        "build_digest is not a 32-byte bstr"
    );
    assert_eq!(
        rule(&with(4, bstr(&[1; 33]))),
        "build_digest is not a 32-byte bstr"
    );
}

#[test]
fn pid_is_1_to_u32_max() {
    assert_eq!(rule(&with(5, uint(0))), "pid is not 1..=2^32 - 1");
    assert_eq!(rule(&with(5, uint(1 << 32))), "pid is not 1..=2^32 - 1");
    let mut r = record();
    r.pid = 0;
    assert_eq!(
        encode(&r),
        Err(RecordError::Rule("pid is not 1..=2^32 - 1"))
    );
}

#[test]
fn start_time_ticks_is_a_uint() {
    assert_eq!(rule(&with(6, bstr(&[7]))), "start_time_ticks is not a uint");
}

#[test]
fn capabilities_are_non_empty_strictly_ascending_known_codes() {
    assert_eq!(rule(&with(7, array(&[]))), "capabilities is empty");
    assert_eq!(
        rule(&with(7, array(&[uint(3), uint(1)]))),
        "capabilities is not strictly ascending"
    );
    assert_eq!(
        rule(&with(7, array(&[uint(1), uint(1)]))),
        "capabilities is not strictly ascending"
    );
    for code in [0, 9, 257] {
        assert_eq!(
            rule(&with(7, array(&[uint(code)]))),
            "a capability is not a known code"
        );
    }
    assert_eq!(
        rule(&with(7, array(&[bstr(&[1])]))),
        "a capability is not a uint"
    );
    assert_eq!(rule(&with(7, uint(1))), "capabilities is not an array");
    let mut r = record();
    r.capabilities.clear();
    assert_eq!(encode(&r), Err(RecordError::Rule("capabilities is empty")));
    r.capabilities = vec![DebugCapability::Step, DebugCapability::Attach];
    assert_eq!(
        encode(&r),
        Err(RecordError::Rule("capabilities is not strictly ascending"))
    );
}

#[test]
fn the_capability_codes_and_names_follow_seam_17_order() {
    let names: Vec<&str> = CAPABILITIES.iter().map(|c| c.as_str()).collect();
    assert_eq!(
        names,
        [
            "attach",
            "breakpoints",
            "step",
            "memory_read",
            "memory_write",
            "profile",
            "dump",
            "pause"
        ]
    );
    for (i, c) in CAPABILITIES.iter().enumerate() {
        assert_eq!(u64::from(c.code()), i as u64 + 1);
        assert_eq!(DebugCapability::from_code(u64::from(c.code())), Some(*c));
        assert_eq!(DebugCapability::from_name(c.as_str()), Some(*c));
    }
    assert_eq!(DebugCapability::from_name("Attach"), None);
}

#[test]
fn boot_id_is_16_bytes() {
    assert_eq!(
        rule(&with(8, bstr(&[1; 15]))),
        "boot_id is not a 16-byte bstr"
    );
}

#[test]
fn issued_boottime_ms_is_a_uint_and_the_expiry_never_overflows() {
    assert_eq!(
        rule(&with(9, bstr(&[1]))),
        "issued_boottime_ms is not a uint"
    );
    assert_eq!(
        rule(&with(9, uint(u64::MAX - 999))),
        "issued_boottime_ms + ttl_ms overflows a u64"
    );
    let mut r = record();
    r.issued_boottime_ms = u64::MAX - TTL_MIN_MS + 1;
    r.ttl_ms = TTL_MIN_MS;
    assert_eq!(
        encode(&r),
        Err(RecordError::Rule(
            "issued_boottime_ms + ttl_ms overflows a u64"
        ))
    );
}

#[test]
fn ttl_ms_is_1_second_to_1_hour() {
    for ttl in [0, TTL_MIN_MS - 1, TTL_MAX_MS + 1] {
        assert_eq!(
            rule(&with(10, uint(ttl))),
            "ttl_ms is not 1000..=3600000",
            "{ttl}"
        );
        let mut r = record();
        r.ttl_ms = ttl;
        assert_eq!(
            encode(&r),
            Err(RecordError::Rule("ttl_ms is not 1000..=3600000"))
        );
    }
}

#[test]
fn actor_uid_fits_32_bits() {
    assert_eq!(
        rule(&with(11, uint(1 << 32))),
        "actor_uid is not a uint <= 2^32 - 1"
    );
}

/// The lifetime is CLOCK_BOOTTIME on the issuing boot only: live strictly before `issued + ttl`, never on another boot.
#[test]
fn the_lifetime_is_monotonic_and_bound_to_its_boot() {
    let r = record();
    // issued at 1_000_000, ttl 600_000: expires at 1_600_000
    assert_eq!(r.expires_boottime_ms(), Some(1_600_000));
    assert_eq!(r.remaining_ms(&BOOT, 1_000_000), Some(600_000));
    assert_eq!(r.remaining_ms(&BOOT, 1_599_999), Some(1));
    assert_eq!(
        r.remaining_ms(&BOOT, 1_600_000),
        None,
        "expired at the deadline"
    );
    assert_eq!(r.remaining_ms(&BOOT, u64::MAX), None);
    // a clock below the issue time cannot happen on one boot (CLOCK_BOOTTIME never runs back): fail closed
    assert_eq!(
        r.remaining_ms(&BOOT, 999_999),
        None,
        "a clock before the issue"
    );
    assert_eq!(r.remaining_ms(&BOOT, 0), None);
    let mut other = BOOT;
    other[15] ^= 1;
    assert_eq!(r.remaining_ms(&other, 1_000_000), None, "another boot");
    assert!(r.carries(DebugCapability::Attach) && !r.carries(DebugCapability::Pause));
}

#[test]
fn the_shared_proc_readers_take_only_the_kernels_forms() {
    assert_eq!(
        parse_boot_id("0123abcd-4567-89ef-0123-456789abcdef\n"),
        Some([
            0x01, 0x23, 0xab, 0xcd, 0x45, 0x67, 0x89, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef
        ])
    );
    assert!(parse_boot_id("0123abcd-4567-89ef-0123-456789abcdef").is_some());
    for bad in [
        "",
        "0123ABCD-4567-89ef-0123-456789abcdef",
        "0123abcd-4567-89ef-0123-456789abcde",
        "0123abcd04567-89ef-0123-456789abcdef",
        "0123abcd-4567-89ef-0123-456789abcdef\n\n",
        "0123abcg-4567-89ef-0123-456789abcdef",
    ] {
        assert_eq!(parse_boot_id(bad), None, "{bad:?}");
    }
    assert_eq!(
        boottime_ms_from_uptime("1000.25 4000.00\n"),
        Some(1_000_250)
    );
    assert_eq!(boottime_ms_from_uptime("0.00 0.00\n"), Some(0));
    for bad in [
        "",
        "1000 4.00",
        "1000.2 4.00",
        "-1.00 1.00",
        "1.000 2.00",
        "a.00 1.00",
        "18446744073709552.00 0",
    ] {
        assert_eq!(boottime_ms_from_uptime(bad), None, "{bad:?}");
    }
    let stat = "4242 (a b) c)) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 777 19 20\n";
    assert_eq!(stat_start_time_ticks(stat), Some(777));
    assert_eq!(stat_start_time_ticks("4242 no paren 1 2 3"), None);
    assert_eq!(stat_start_time_ticks("4242 (x) S 1 2"), None);
}
