//! CT-DEP-76's method (INV-DEP-62 strict host-journal payloads) applied to the `0x8032 InstallationRecord` payload
//! codec (SEAM-19 §3.17, §3.20 registry row `0x8032`; owner ruling Q4): the codec against the golden vectors of the
//! independent reference `tools/fixture-ref/installation_record_ref.py`, which reads the registered code names from
//! `schemas/errors/*.v1.toml` itself.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use nv_stx_config::helper::{HostedInstance, MAX_GENERATION};
use nv_stx_config::installation_record::{
    Decoded, DesiredState, InstallationRecord, InstallationState, Instance, MAX_REASON_BYTES,
    PAYLOAD_VERSION, PAYLOAD_VERSION_DESIRED, PAYLOAD_VERSION_PLUGIN, PAYLOAD_VERSION_REMOVED,
    PAYLOAD_VERSION_REVOKED, PLUGIN_INSTANCE, PLUGIN_REMOVABLE_PRIOR, RECORD_TYPE, RELEASE_KEPT,
    REMOVABLE_PRIOR, RecordError, Removal, Teardown, UnknownInstanceRecord, decode,
    decode_classified, decode_up_to, encode, reason_ok,
};
use nv_stx_types::id::{InstallationId, PrincipalId};

const VECTORS: &str = include_str!("vectors/installation-record-v1.txt");

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length in {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The vectors' byte field: "+"-joined parts, each lowercase hex or `<hh>*<n>` (n copies of byte hh).
fn unpack(field: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for part in field.split('+') {
        match part.split_once('*') {
            Some((b, n)) => {
                let byte = hex(b);
                assert_eq!(byte.len(), 1, "run part {part}");
                out.extend(std::iter::repeat_n(byte[0], n.parse::<usize>().unwrap()));
            }
            None => out.extend(hex(part)),
        }
    }
    out
}

struct Vector {
    kind: String,
    label: String,
    arg: String,
    bytes: Vec<u8>,
}

fn vectors() -> Vec<Vector> {
    VECTORS
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            assert_eq!(f.len(), 4, "vector line {l}");
            Vector {
                kind: f[0].to_owned(),
                label: f[1].to_owned(),
                arg: f[2].to_owned(),
                bytes: unpack(f[3]),
            }
        })
        .collect()
}

fn vector(label: &str) -> Vector {
    vectors()
        .into_iter()
        .find(|v| v.label == label)
        .unwrap_or_else(|| panic!("no vector {label}"))
}

/// The uint keys of a payload's top-level map, read with the generic `nvstx-dcbor-v1` decoder, never this codec.
fn top_level_keys(bytes: &[u8]) -> Vec<u64> {
    match nv_stx_dcbor::decode(bytes, nv_stx_dcbor::MAX_CAP).unwrap() {
        nv_stx_dcbor::DValue::Map(entries) => entries
            .iter()
            .map(|(k, _)| match k {
                nv_stx_dcbor::DValue::Uint(n) => *n,
                other => panic!("a non-uint key {other:?}"),
            })
            .collect(),
        other => panic!("not a map: {other:?}"),
    }
}

#[test]
fn ct_dep_76_installation_record_preserve_accept_vectors_round_trip() {
    assert_eq!(RECORD_TYPE, 0x8032);
    let mut n = 0;
    for v in vectors().iter().filter(|v| v.kind == "accept") {
        let rec = decode(&v.bytes, PAYLOAD_VERSION)
            .unwrap_or_else(|e| unreachable!("{}: refused as {e}", v.label));
        assert_eq!(
            u64::from(rec.state.code()),
            v.arg.parse::<u64>().unwrap(),
            "{}: state",
            v.label
        );
        assert_eq!(
            encode(&rec).unwrap(),
            v.bytes,
            "{}: re-encoding differs",
            v.label
        );
        n += 1;
    }
    assert_eq!(n, 9, "accept vectors read");
}

#[test]
fn ct_dep_76_installation_record_preserve_covers_every_state_and_bound() {
    let recs: Vec<InstallationRecord> = vectors()
        .iter()
        .filter(|v| v.kind == "accept")
        .map(|v| decode(&v.bytes, PAYLOAD_VERSION).unwrap())
        .collect();
    // state 6 is a plugin record's only, which version 1 never holds: its accept vectors are accept-v5's
    for s in InstallationState::ALL
        .into_iter()
        .filter(|s| *s != InstallationState::Installed)
    {
        assert!(
            recs.iter().any(|r| r.state == s),
            "no accept vector for {}",
            s.name()
        );
    }
    assert!(vectors().iter().any(|v| {
        v.kind == "accept-v5"
            && decode(&v.bytes, PAYLOAD_VERSION_PLUGIN)
                .is_ok_and(|r| r.state == InstallationState::Installed)
    }));
    // the SEAM-16 owner ruling on key 6: a registered EXT_* code is as valid as a DEP_* one
    for code in [
        "DEP_HELPER_REFUSED",
        "EXT_PACKAGE_REJECTED",
        "DEP_GENERATION_CONFLICT",
    ] {
        assert!(
            recs.iter().any(|r| r.dep_code.as_deref() == Some(code)),
            "no failed vector with {code}"
        );
    }
    assert!(recs.iter().any(|r| r.generation == 1));
    assert!(recs.iter().any(|r| r.generation == MAX_GENERATION));
    assert!(recs.iter().any(|r| r.instance.as_str() == "cp-020"));
    assert!(recs.iter().any(|r| r.instance.as_str() == "cp-023"));
    assert!(recs.iter().any(|r| r.floor.is_some()));
}

#[test]
fn ct_dep_76_installation_record_deny_refuse_vectors_by_class() {
    let mut n = 0;
    for v in vectors().iter().filter(|v| v.kind == "refuse") {
        let got = decode(&v.bytes, PAYLOAD_VERSION);
        let class = got.as_ref().map_err(RecordError::class);
        assert_eq!(class, Err(v.arg.as_str()), "{}: got {got:?}", v.label);
        n += 1;
    }
    // 37: S2.2 task 5b's desired-disabled-in-v1 and desired-enabled-in-v1 (key 8 is version 2's only); 39: S2.2 task
    // 5d-a's removed-by-in-v1 and removal-in-v1 (keys 20..23 are version 3's only); 42: the SEAM-19 owner's rule (b),
    // one vector per key (removal-key-, release-files- and teardown-in-v1); 43: key 24 (prior-state-in-v1); 47: S2.7
    // 3e B1 (state 6 exists: state-6 is PluginState, provider-cp-023-installed; state-7; "plugin" in version 1 twice);
    // 51: field row 43r3 (instance-cp-099 is UnknownInstance now; four lines keep another defect's class beside an
    // unknown name, or a name outside the grammar)
    assert_eq!(n, 51, "refuse vectors read");
}

/// `payload` (a `0x8032` map) with key `key` set to `value`, re-encoded through the generic codec, never this one.
fn with_key(payload: &[u8], key: u64, value: nv_stx_dcbor::DValue) -> Vec<u8> {
    let nv_stx_dcbor::DValue::Map(mut m) =
        nv_stx_dcbor::decode(payload, nv_stx_dcbor::MAX_CAP).unwrap()
    else {
        panic!("not a map")
    };
    for (k, v) in &mut m {
        if *k == nv_stx_dcbor::DValue::Uint(key) {
            *v = value.clone();
        }
    }
    nv_stx_dcbor::encode(&nv_stx_dcbor::DValue::Map(m)).unwrap()
}

fn text(s: &str) -> nv_stx_dcbor::DValue {
    nv_stx_dcbor::DValue::Text(s.to_owned())
}

/// Field row 43r3 (SEAM-19 INV-DEP-62). ALLOW: a record well formed in every rule whose key 2 is a grammatical
/// provider name outside the compiled list (a newer core's) is `UnknownInstance` from `decode` and keeps its fields
/// from `decode_classified`, in versions 1, 2 and 3 alike; a hosted record is `Decoded::Known`. DENY: the same unknown
/// name with any other defect keeps that defect's refusal (a 31-byte artifact `Rule`, state 6 `PluginState`, version 5
/// `VersionShape`, version 3 without its removal keys `RemovalShape`); a non-tstr key 2, a name outside the grammar and
/// `"plugin"` in versions 1 and 2 stay `Rule`.
#[test]
fn s19_unknown_instance_is_distinct_only_when_the_record_is_otherwise_well_formed() {
    assert_eq!(RecordError::UnknownInstance.class(), "UnknownInstance");
    let base = InstallationRecord {
        installation_id: InstallationId::from_bytes([0x21; 16]).unwrap(),
        instance: Instance::Hosted("cp-020".parse::<HostedInstance>().unwrap()),
        artifact: [0x5e; 32],
        generation: 3,
        state: InstallationState::Active,
        dep_code: None,
        floor: None,
        desired: DesiredState::Enabled,
        removal: None,
        reason: None,
    };
    let disabled = InstallationRecord {
        desired: DesiredState::Disabled,
        ..base.clone()
    };
    let removal = InstallationRecord {
        state: InstallationState::Removed,
        removal: Some(Removal {
            by: PrincipalId::from_bytes([0x51; 16]).unwrap(),
            key: "ik_remove-install.0001~".to_owned(),
            teardown: Teardown::Drain,
            prior: InstallationState::Active,
        }),
        ..base.clone()
    };
    // the revoke's floor (key 7) and a removal's prior state (key 24) are kept: the floor still binds this build
    let revoked = InstallationRecord {
        state: InstallationState::Revoked,
        floor: Some(9),
        reason: Some("CVE-2026-0001".to_owned()),
        ..base.clone()
    };
    let removed_revoked = InstallationRecord {
        floor: Some(9),
        removal: Some(Removal {
            prior: InstallationState::Revoked,
            ..removal.removal.clone().unwrap()
        }),
        ..removal.clone()
    };
    for r in [&base, &disabled, &removal, &revoked, &removed_revoked] {
        let v = r.payload_version();
        let known = encode(r).unwrap();
        assert_eq!(
            decode_classified(&known, v),
            Ok(Decoded::Known(r.clone())),
            "v{v}"
        );
        let unknown = with_key(&known, 2, text("nvi-12-new"));
        assert_eq!(
            decode(&unknown, v),
            Err(RecordError::UnknownInstance),
            "v{v}"
        );
        assert_eq!(
            decode_classified(&unknown, v),
            Ok(Decoded::UnknownInstance(UnknownInstanceRecord {
                installation_id: r.installation_id,
                instance: "nvi-12-new".to_owned(),
                artifact: r.artifact,
                generation: r.generation,
                state: r.state,
                floor: r.floor,
                prior: r.removal.as_ref().map(|m| m.prior),
            })),
            "v{v}"
        );
        // DENY: another defect beside the unknown name keeps its own refusal
        let short = with_key(&unknown, 3, nv_stx_dcbor::DValue::Bytes(vec![0x5e; 31]));
        assert_eq!(
            decode_classified(&short, v),
            Err(RecordError::Rule("artifact is not a 32-byte bstr")),
            "v{v}"
        );
        // DENY: a non-tstr key 2 and a name outside the grammar are no provider names
        for bad in [
            nv_stx_dcbor::DValue::Bytes(b"cp-099".to_vec()),
            nv_stx_dcbor::DValue::Uint(7),
        ] {
            assert_eq!(
                decode_classified(&with_key(&known, 2, bad), v),
                Err(RecordError::Rule("instance is not a tstr")),
                "v{v}"
            );
        }
        let too_long = "a".repeat(33);
        for bad in ["CP-099", "../x", "-cp", "", too_long.as_str(), "cp 099"] {
            assert_eq!(
                decode_classified(&with_key(&known, 2, text(bad)), v),
                Err(RecordError::Rule("instance is not a hostable provider")),
                "v{v} {bad:?}"
            );
        }
    }
    // the longest grammatical name (32 bytes) is still a provider name
    let long = with_key(&encode(&base).unwrap(), 2, text(&"a".repeat(32)));
    assert_eq!(
        decode(&long, PAYLOAD_VERSION),
        Err(RecordError::UnknownInstance)
    );
    // DENY: "plugin" in versions 1 and 2 stays the unknown-instance Rule, never skippable
    for r in [&base, &disabled] {
        let v = r.payload_version();
        let plugin = with_key(&encode(r).unwrap(), 2, text(PLUGIN_INSTANCE));
        assert_eq!(
            decode_classified(&plugin, v),
            Err(RecordError::Rule("instance is not a hostable provider")),
            "v{v}"
        );
    }
    // DENY: a provider record in state 6 keeps PluginState, an unknown name or not
    let installed = with_key(
        &with_key(&encode(&base).unwrap(), 5, nv_stx_dcbor::DValue::Uint(6)),
        2,
        text("cp-099"),
    );
    assert_eq!(
        decode_classified(&installed, PAYLOAD_VERSION),
        Err(RecordError::PluginState)
    );
    // DENY: version 5 holds only "plugin"; version 3 only a removal: the shape refusals come first
    let unknown_v1 = with_key(&encode(&base).unwrap(), 2, text("cp-099"));
    assert_eq!(
        decode_classified(&unknown_v1, PAYLOAD_VERSION_PLUGIN),
        Err(RecordError::VersionShape)
    );
    assert_eq!(
        decode_classified(&unknown_v1, PAYLOAD_VERSION_REMOVED),
        Err(RecordError::RemovalShape)
    );
}

/// S2.2 task 5b, PRESERVE: payload version 2 is a record whose desired state is `disabled` (key 8 = 2) in any
/// effective state; it round-trips byte for byte and is the version the record names. Every version-1 accept vector
/// is desired `enabled` and names version 1.
#[test]
fn ct_dep_76_installation_record_preserve_v2_desired_disabled_round_trips() {
    let mut n = 0;
    for v in vectors().iter().filter(|v| v.kind == "accept-v2") {
        let rec = decode(&v.bytes, PAYLOAD_VERSION_DESIRED)
            .unwrap_or_else(|e| unreachable!("{}: refused as {e}", v.label));
        assert_eq!(rec.desired, DesiredState::Disabled, "{}", v.label);
        assert_eq!(u64::from(rec.state.code()), v.arg.parse::<u64>().unwrap());
        assert_eq!(rec.payload_version(), PAYLOAD_VERSION_DESIRED);
        assert_eq!(encode(&rec).unwrap(), v.bytes, "{}: re-encoding", v.label);
        // DENY: key 8 is never a version-1 key
        assert_eq!(
            decode(&v.bytes, PAYLOAD_VERSION),
            Err(RecordError::UnknownKey),
            "{}",
            v.label
        );
        n += 1;
    }
    assert_eq!(n, 4, "accept-v2 vectors read");
    for v in vectors().iter().filter(|v| v.kind == "accept") {
        let rec = decode(&v.bytes, PAYLOAD_VERSION).unwrap();
        assert_eq!(rec.desired, DesiredState::Enabled, "{}", v.label);
        assert_eq!(rec.payload_version(), PAYLOAD_VERSION, "{}", v.label);
    }
}

/// S2.2 task 5b, DENY (the SEAM-19 owner's pinned downgrade behaviour): a reader of version 1 only, as main's codec
/// before this change and every older core, refuses each version-2 frame as `UnknownPayloadVersion(2)`, by type and
/// before reading a byte, never skipping it (the journal store then opens `ReadOnly`, SEAM-19 §3.20). The same bytes
/// decode under this build's gate, so only the version refused them.
#[test]
fn ct_dep_76_installation_record_deny_a_v1_only_reader_refuses_v2() {
    let mut n = 0;
    for v in vectors().iter().filter(|v| v.kind == "accept-v2") {
        assert_eq!(
            decode_up_to(&v.bytes, PAYLOAD_VERSION_DESIRED, PAYLOAD_VERSION),
            Err(RecordError::UnknownPayloadVersion(2)),
            "{}",
            v.label
        );
        assert!(
            decode_up_to(&v.bytes, PAYLOAD_VERSION_DESIRED, PAYLOAD_VERSION_DESIRED).is_ok(),
            "{}",
            v.label
        );
        n += 1;
    }
    assert_eq!(n, 4);
    // PRESERVE: the version-1 reader still reads every version-1 accept vector
    for v in vectors().iter().filter(|v| v.kind == "accept") {
        assert!(
            decode_up_to(&v.bytes, PAYLOAD_VERSION, PAYLOAD_VERSION).is_ok(),
            "{}",
            v.label
        );
    }
}

/// S2.2 task 5b, DENY: version 2 needs key 8 = 2 and keeps every version-1 key rule; state 6 does not exist.
#[test]
fn ct_dep_76_installation_record_deny_v2_refuse_vectors_by_class() {
    let mut n = 0;
    for v in vectors().iter().filter(|v| v.kind == "refuse-v2") {
        let got = decode(&v.bytes, PAYLOAD_VERSION_DESIRED);
        let class = got.as_ref().map_err(RecordError::class);
        assert_eq!(class, Err(v.arg.as_str()), "{}: got {got:?}", v.label);
        n += 1;
    }
    // 12: S2.2 task 5d-a's teardown-in-v2 and removal-in-v2 (keys 20..23 are version 3's only); 15: the SEAM-19
    // owner's rule (b), one vector per key (removed-by-, removal-key- and release-files-in-v2)
    // 16: key 24 (prior-state-in-v2); 17: S2.7 3e B1's instance-plugin-in-v2 (state-6-in-v2 is PluginState now)
    assert_eq!(n, 17, "refuse-v2 vectors read");
}

/// S2.2 task 5b, the SEAM-19 owner's two exact-shape rules, so a record has exactly one encoding. DENY: a version-1
/// frame carrying key 8 (enabled or disabled) is `UnknownKey`; a version-2 frame without key 8, or with key 8 = 1
/// (enabled), is `DesiredShape`, before any field rule (the owner's ruling: its own variant, its own class and text).
/// PRESERVE: the same record as version 1 without key 8 decodes, as desired enabled.
#[test]
fn ct_dep_76_installation_record_deny_desired_has_one_encoding() {
    assert_eq!(RecordError::DesiredShape.class(), "DesiredShape");
    assert_eq!(
        RecordError::DesiredShape.to_string(),
        "0x8032 payload: `desired` (key 8) is valid only in payload_version 2 with value disabled"
    );
    for label in ["desired-disabled-in-v1", "desired-enabled-in-v1"] {
        assert_eq!(
            decode(&vector(label).bytes, PAYLOAD_VERSION),
            Err(RecordError::UnknownKey),
            "{label}"
        );
    }
    for label in [
        "no-desired-in-v2",
        "desired-1-in-v2",
        "no-desired-dep-code-on-active-v2",
    ] {
        assert_eq!(
            decode(&vector(label).bytes, PAYLOAD_VERSION_DESIRED),
            Err(RecordError::DesiredShape),
            "{label}"
        );
    }
    // PRESERVE: the v2-without-key-8 bytes are exactly the version-1 active record, which decodes as enabled
    assert_eq!(vector("no-desired-in-v2").bytes, vector("active").bytes);
    let rec = decode(&vector("no-desired-in-v2").bytes, PAYLOAD_VERSION).unwrap();
    assert_eq!(rec.desired, DesiredState::Enabled);
    assert_eq!(rec.payload_version(), PAYLOAD_VERSION);
    // key 8 with a value that encodes no record stays a Rule refusal
    assert!(matches!(
        decode(&vector("desired-3-in-v2").bytes, PAYLOAD_VERSION_DESIRED),
        Err(RecordError::Rule(_))
    ));
}

#[test]
fn ct_dep_76_installation_record_deny_unknown_payload_version_is_typed() {
    let mut n = 0;
    for v in vectors().iter().filter(|v| v.kind == "refuse-version") {
        let version = v.arg.parse::<u16>().unwrap();
        assert_eq!(
            decode(&v.bytes, version),
            Err(RecordError::UnknownPayloadVersion(version)),
            "{}",
            v.label
        );
        // the same bytes are a valid version-1 payload, so only the version refused them
        assert!(decode(&v.bytes, PAYLOAD_VERSION).is_ok(), "{}", v.label);
        n += 1;
    }
    assert_eq!(n, 2);
}

/// SEAM-02 INV-DM-24: an all-zero `installation_id` is refused by `InstallationId::from_bytes`, while the
/// reference's ID (bytes 0x21..=0x30) decodes to exactly that ID.
#[test]
fn ct_dep_76_installation_record_deny_all_zero_installation_id() {
    assert_eq!(
        decode(&vector("installation-id-zero").bytes, PAYLOAD_VERSION),
        Err(RecordError::Rule(
            "installation_id is all-zero, not an InstallationId"
        ))
    );
    let rec = decode(&vector("active").bytes, PAYLOAD_VERSION).unwrap();
    let want: [u8; 16] = std::array::from_fn(|i| 0x21 + u8::try_from(i).unwrap());
    assert_eq!(rec.installation_id.as_bytes(), &want);
}

/// The SEAM-16 owner ruling on key 6: the refusal of an unregistered name is the registry's, and the same record
/// with a registered name decodes.
#[test]
fn ct_dep_76_installation_record_deny_unregistered_dep_code() {
    assert_eq!(
        decode(&vector("dep-code-unregistered").bytes, PAYLOAD_VERSION),
        Err(RecordError::Rule(
            "dep_code is not a registered SEAM-20 code"
        ))
    );
    assert!(nv_stx_errors::registry::lookup_name("DEP_NOT_A_REGISTERED_CODE").is_none());
    assert!(decode(&vector("failed-dep-helper-refused").bytes, PAYLOAD_VERSION).is_ok());
}

fn active() -> InstallationRecord {
    InstallationRecord {
        installation_id: InstallationId::from_bytes([9; 16]).unwrap(),
        instance: Instance::Hosted("cp-023".parse::<HostedInstance>().unwrap()),
        artifact: [3; 32],
        generation: 4,
        state: InstallationState::Active,
        dep_code: None,
        floor: None,
        desired: DesiredState::Enabled,
        removal: None,
        reason: None,
    }
}

#[test]
fn ct_dep_76_installation_record_deny_encode_refuses_what_decode_refuses() {
    // PRESERVE: the base record and its failed and revoked forms encode and decode back to themselves.
    for good in [
        active(),
        InstallationRecord {
            state: InstallationState::Failed,
            dep_code: Some("EXT_PACKAGE_REJECTED".into()),
            ..active()
        },
        InstallationRecord {
            state: InstallationState::Revoked,
            floor: Some(4),
            ..active()
        },
        InstallationRecord {
            generation: MAX_GENERATION,
            ..active()
        },
        // S2.2 task 5b: desired disabled, in an active and a revoked record (payload version 2)
        InstallationRecord {
            desired: DesiredState::Disabled,
            ..active()
        },
        InstallationRecord {
            state: InstallationState::Revoked,
            floor: Some(4),
            desired: DesiredState::Disabled,
            ..active()
        },
    ] {
        assert_eq!(
            decode(&encode(&good).unwrap(), good.payload_version()).unwrap(),
            good
        );
    }
    let broken: Vec<(&str, InstallationRecord)> = vec![
        (
            "dep_code on active",
            InstallationRecord {
                dep_code: Some("DEP_HELPER_REFUSED".into()),
                ..active()
            },
        ),
        (
            "unregistered dep_code",
            InstallationRecord {
                state: InstallationState::Failed,
                dep_code: Some("DEP_NOT_A_REGISTERED_CODE".into()),
                ..active()
            },
        ),
        (
            "failed without dep_code",
            InstallationRecord {
                state: InstallationState::Failed,
                ..active()
            },
        ),
        (
            "floor without revoked",
            InstallationRecord {
                floor: Some(2),
                ..active()
            },
        ),
        (
            "revoked without floor",
            InstallationRecord {
                state: InstallationState::Revoked,
                ..active()
            },
        ),
        (
            "floor 0",
            InstallationRecord {
                state: InstallationState::Revoked,
                floor: Some(0),
                ..active()
            },
        ),
        (
            "generation 0",
            InstallationRecord {
                generation: 0,
                ..active()
            },
        ),
        (
            "generation 2^53",
            InstallationRecord {
                generation: MAX_GENERATION + 1,
                ..active()
            },
        ),
    ];
    for (what, r) in broken {
        assert!(
            matches!(encode(&r), Err(RecordError::Rule(_))),
            "encode accepted: {what}"
        );
    }
}

/// The state codes the codec writes are the ones the owner rulings fix (1 activating, 2 active, 3 failed,
/// 4 removed, 5 revoked; nv-stx3's 15 November 2026 ruling appends 6 installed; append-only, never 0), and no code
/// outside them decodes.
#[test]
fn ct_dep_76_installation_record_oracle_state_codes() {
    let ruling = [
        (1, "activating"),
        (2, "active"),
        (3, "failed"),
        (4, "removed"),
        (5, "revoked"),
        (6, "installed"),
    ];
    assert_eq!(InstallationState::ALL.len(), ruling.len());
    for (s, (code, name)) in InstallationState::ALL.into_iter().zip(ruling) {
        assert_eq!(s.code(), code, "{name}");
        assert_eq!(s.name(), name);
        assert_eq!(InstallationState::from_code(u64::from(code)), Some(s));
    }
    assert_eq!(InstallationState::from_code(0), None);
    assert_eq!(InstallationState::from_code(7), None);
}

/// S2.2 task 5d-a, PRESERVE: payload version 3 is the removal record, state `removed` with keys 20..23 (the removal's
/// principal, its `Idempotency-Key`, the release files kept with their reclaim pending, the teardown mode); it
/// round-trips byte for byte and is the version the record names. DENY: keys 20..23 are never a version-1 or version-2
/// key.
#[test]
fn ct_dep_76_installation_record_preserve_v3_removal_round_trips() {
    let mut n = 0;
    let mut modes = Vec::new();
    for v in vectors().iter().filter(|v| v.kind == "accept-v3") {
        let rec = decode(&v.bytes, PAYLOAD_VERSION_REMOVED)
            .unwrap_or_else(|e| unreachable!("{}: refused as {e}", v.label));
        assert_eq!(rec.state, InstallationState::Removed, "{}", v.label);
        assert_eq!(v.arg, "4", "{}", v.label);
        let removal = rec
            .removal
            .as_ref()
            .expect("a version-3 record carries its removal");
        let want: [u8; 16] = std::array::from_fn(|i| 0x51 + u8::try_from(i).unwrap());
        assert_eq!(removal.by.as_bytes(), &want, "{}: key 20", v.label);
        modes.push(removal.teardown);
        // rule (a): no key 8, so the desired state is the default the decoder derives
        assert_eq!(rec.desired, DesiredState::Enabled, "{}", v.label);
        assert!(!top_level_keys(&v.bytes).contains(&8), "{}", v.label);
        assert_eq!(rec.payload_version(), PAYLOAD_VERSION_REMOVED);
        assert_eq!(encode(&rec).unwrap(), v.bytes, "{}: re-encoding", v.label);
        for older in [PAYLOAD_VERSION, PAYLOAD_VERSION_DESIRED] {
            assert_eq!(
                decode(&v.bytes, older),
                Err(RecordError::UnknownKey),
                "{} as version {older}",
                v.label
            );
        }
        n += 1;
    }
    // 5: the SEAM-19 owner's rule (a) moved removed-desired-disabled to the refusals (desired-2-in-v3); 7: key 24's
    // removed-prior-failed and removed-prior-revoked-floor; 10: S2.7 3e B1's plugin removals (prior 6, 3 and 5)
    assert_eq!(n, 10, "accept-v3 vectors read");
    assert!(modes.contains(&Teardown::Drain) && modes.contains(&Teardown::Cancel));
    for label in ["removed-key-16-bytes", "removed-key-128-bytes"] {
        let rec = decode(&vector(label).bytes, PAYLOAD_VERSION_REMOVED).unwrap();
        let len = rec.removal.unwrap().key.len();
        assert!(len == 16 || len == 128, "{label}: {len}");
    }
    for label in ["removed-by-in-v1", "removal-in-v1"] {
        assert_eq!(
            decode(&vector(label).bytes, PAYLOAD_VERSION),
            Err(RecordError::UnknownKey),
            "{label}"
        );
    }
    // PRESERVE: version 1's removed record (no producer writes it) still decodes, without a removal, as version 1
    let legacy = decode(&vector("removed").bytes, PAYLOAD_VERSION).unwrap();
    assert_eq!(legacy.removal, None);
    assert_eq!(legacy.payload_version(), PAYLOAD_VERSION);
}

/// The SEAM-19 owner's rule (d): an older core's reader of versions 1..=`max` refuses the reference's `refuse-reader`
/// vector for `max`, and every version-3 accept vector, as `UnknownPayloadVersion(3)` before reading a byte; the same
/// bytes decode under this build's gate. Returns the number of `refuse-reader` lines for `max`.
fn an_older_reader_refuses_v3(max: u16) -> usize {
    let mut lines = 0;
    for v in vectors()
        .iter()
        .filter(|v| v.kind == "refuse-reader" && v.arg.parse::<u16>().unwrap() == max)
    {
        assert_eq!(
            decode_up_to(&v.bytes, PAYLOAD_VERSION_REMOVED, max),
            Err(RecordError::UnknownPayloadVersion(3)),
            "{}",
            v.label
        );
        assert!(decode_up_to(&v.bytes, PAYLOAD_VERSION_REMOVED, PAYLOAD_VERSION_REMOVED).is_ok());
        lines += 1;
    }
    let mut n = 0;
    for v in vectors().iter().filter(|v| v.kind == "accept-v3") {
        assert_eq!(
            decode_up_to(&v.bytes, PAYLOAD_VERSION_REMOVED, max),
            Err(RecordError::UnknownPayloadVersion(3)),
            "{} (reader of 1..{max})",
            v.label
        );
        assert!(decode_up_to(&v.bytes, PAYLOAD_VERSION_REMOVED, PAYLOAD_VERSION_REMOVED).is_ok());
        n += 1;
    }
    assert_eq!(n, 10);
    lines
}

/// The SEAM-19 owner's rule (d), DENY (the downgrade: any installation removed): a reader of versions 1..2, the 5b/5c
/// core, refuses the version-3 removal record as `UnknownPayloadVersion(3)` before reading a byte, so its journal
/// store opens `ReadOnly`. PRESERVE: it still reads every version-1 and version-2 accept vector.
#[test]
fn ct_dep_76_installation_record_deny_a_v2_only_reader_refuses_v3() {
    assert_eq!(an_older_reader_refuses_v3(PAYLOAD_VERSION_DESIRED), 1);
    // PRESERVE: the version-2 reader still reads every version-1 and version-2 accept vector
    for v in vectors()
        .iter()
        .filter(|v| v.kind == "accept" || v.kind == "accept-v2")
    {
        let version = if v.kind == "accept" {
            PAYLOAD_VERSION
        } else {
            PAYLOAD_VERSION_DESIRED
        };
        assert!(
            decode_up_to(&v.bytes, version, PAYLOAD_VERSION_DESIRED).is_ok(),
            "{}",
            v.label
        );
    }
}

/// The SEAM-19 owner's rule (d), DENY: a reader of version 1 only, the core before 5b, refuses the version-3 removal
/// record as `UnknownPayloadVersion(3)` too, never as the version-2 refusal and never skipping it. PRESERVE: it still
/// reads every version-1 accept vector.
#[test]
fn ct_dep_76_installation_record_deny_a_v1_only_reader_refuses_v3() {
    assert_eq!(an_older_reader_refuses_v3(PAYLOAD_VERSION), 1);
    for v in vectors().iter().filter(|v| v.kind == "accept") {
        assert!(
            decode_up_to(&v.bytes, PAYLOAD_VERSION, PAYLOAD_VERSION).is_ok(),
            "{}",
            v.label
        );
    }
}

/// S2.2 task 5d-a, DENY: version 3 holds only a removal record. A version-3 frame missing one of keys 20..23, or whose
/// state is not removed, is `RemovalShape` before any field rule (the order-pin lines break a field rule too); value
/// rules of keys 20..23 are `Rule`; keys outside 1..8 and 20..23 are `UnknownKey`.
#[test]
fn ct_dep_76_installation_record_deny_v3_refuse_vectors_by_class() {
    assert_eq!(RecordError::RemovalShape.class(), "RemovalShape");
    assert_eq!(
        RecordError::RemovalShape.to_string(),
        "0x8032 payload: payload_version 3 holds only a removal record (key 5 = 4, keys 20 to 24 with key 22 = 1, key 23 = 1 or 2 and key 24 = 2, 3 or 5 (3, 5 or 6 for a plugin), key 7 exactly with key 24 = 5, no key 8)"
    );
    let mut n = 0;
    let mut shapes = 0;
    for v in vectors().iter().filter(|v| v.kind == "refuse-v3") {
        let got = decode(&v.bytes, PAYLOAD_VERSION_REMOVED);
        let class = got.as_ref().map_err(RecordError::class);
        assert_eq!(class, Err(v.arg.as_str()), "{}: got {got:?}", v.label);
        shapes += usize::from(v.arg == "RemovalShape");
        n += 1;
    }
    // (39, 26): the SEAM-19 owner's rules (a) and (c) made key 8 and every other value of keys 22 and 23 shape
    // refusals (desired-1/2/3-in-v3, release-files-*, teardown-*, three order pins); (51, 37): key 24 and key 7's
    // shape (11 more shape lines; floor-on-removed-v3 became floor-with-prior-active, and two key-7 Rule lines); (57,
    // 42): S2.7 3e B1's key 24 sets by key 2 (five shape lines) and plugin-instance-as-bstr-in-v3 (Rule)
    assert_eq!((n, shapes), (57, 42), "refuse-v3 vectors read");
    // the version-1 active body, as version 3, is the shape refusal, and as version 1 the active record it is
    assert_eq!(vector("v1-active-body-in-v3").bytes, vector("active").bytes);
    // the version-1 removed body (no keys 20..23) is not a version-3 record either
    assert_eq!(
        vector("v1-removed-body-in-v3").bytes,
        vector("removed").bytes
    );
}

/// The SEAM-19 owner's rule (a): version 3 carries no key 8, since `removed` implies the desired state. DENY: a
/// version-3 frame with key 8, whatever its value (1, 2 or 3), is `RemovalShape`, and before a field rule
/// (`desired-2-removal-key-short` also breaks key 21's bound); the encoder refuses a removal with desired `disabled`
/// rather than write key 8. PRESERVE: the encoder's removal record has no key 8 (read by the generic decoder) and
/// decodes back to desired `enabled`, the derived default.
#[test]
fn ct_dep_76_installation_record_deny_v3_carries_no_key_8() {
    for label in [
        "desired-1-in-v3",
        "desired-2-in-v3",
        "desired-3-in-v3",
        "desired-2-removal-key-short",
    ] {
        let v = vector(label);
        assert!(top_level_keys(&v.bytes).contains(&8), "{label}");
        assert_eq!(
            decode(&v.bytes, PAYLOAD_VERSION_REMOVED),
            Err(RecordError::RemovalShape),
            "{label}"
        );
    }
    // the same body without key 8 is the accepted removal record
    let ok = removed_with("ik_install_remove_01");
    let bytes = encode(&ok).unwrap();
    assert!(!top_level_keys(&bytes).contains(&8));
    assert_eq!(
        top_level_keys(&bytes),
        [1, 2, 3, 4, 5, 20, 21, 22, 23, 24],
        "the removal record's keys"
    );
    let back = decode(&bytes, PAYLOAD_VERSION_REMOVED).unwrap();
    assert_eq!(back.desired, DesiredState::Enabled);
    assert_eq!(back, ok);
    // DENY: the encoder never writes key 8 in version 3
    assert_eq!(
        encode(&InstallationRecord {
            desired: DesiredState::Disabled,
            ..ok
        }),
        Err(RecordError::Rule(
            "a removal carries no desired state (key 8): removed implies it"
        ))
    );
}

/// The SEAM-19 owner's rule (b): a version-1 or version-2 frame carrying any one of keys 20, 21, 22, 23 or 24 (with a
/// valid version-3 value) is `UnknownKey`, one reference vector per key per version, each holding that removal key
/// alone. PRESERVE: the same bodies without the key decode in their version.
#[test]
fn ct_dep_76_installation_record_deny_each_removal_key_in_v1_and_v2_is_unknown() {
    let names = [
        (20, "removed-by"),
        (21, "removal-key"),
        (22, "release-files"),
        (23, "teardown"),
        (24, "prior-state"),
    ];
    for (version, tag) in [(PAYLOAD_VERSION, "v1"), (PAYLOAD_VERSION_DESIRED, "v2")] {
        for (key, name) in names {
            let label = format!("{name}-in-{tag}");
            let v = vector(&label);
            let removal_keys: Vec<u64> = top_level_keys(&v.bytes)
                .into_iter()
                .filter(|k| (20..=24).contains(k))
                .collect();
            assert_eq!(removal_keys, [key], "{label}: the one removal key");
            assert_eq!(
                decode(&v.bytes, version),
                Err(RecordError::UnknownKey),
                "{label}"
            );
        }
    }
    assert!(decode(&vector("removed").bytes, PAYLOAD_VERSION).is_ok());
    assert!(decode(&vector("disabled-active").bytes, PAYLOAD_VERSION_DESIRED).is_ok());
}

/// The SEAM-19 owner's rule (c): key 22 is exactly 1 ([`RELEASE_KEPT`]) and key 23 exactly 1 (drain) or 2 (cancel).
/// DENY: any other value (0, 2 or text for key 22; 0, 3 or text for key 23) is `RemovalShape`, never `Rule`, and is
/// checked after the key table and before the field rules (the order pins also break key 20's or key 4's rule).
/// PRESERVE: keys 22 = 1 with 23 = 1 and 23 = 2 decode.
#[test]
fn ct_dep_76_installation_record_deny_v3_key_22_and_23_values_are_removal_shape() {
    for label in [
        "release-files-0",
        "release-files-2",
        "release-files-as-text",
        "teardown-0",
        "teardown-3",
        "teardown-as-text",
        "release-files-2-removed-by-zero",
        "teardown-0-generation-0",
    ] {
        assert_eq!(
            decode(&vector(label).bytes, PAYLOAD_VERSION_REMOVED),
            Err(RecordError::RemovalShape),
            "{label}"
        );
    }
    // after the key table: an unknown key beside a valid removal is still UnknownKey
    assert_eq!(
        decode(
            &vector("unknown-key-25-in-v3").bytes,
            PAYLOAD_VERSION_REMOVED
        ),
        Err(RecordError::UnknownKey)
    );
    for (label, mode) in [
        ("removed-drain", Teardown::Drain),
        ("removed-cancel", Teardown::Cancel),
    ] {
        let rec = decode(&vector(label).bytes, PAYLOAD_VERSION_REMOVED).unwrap();
        assert_eq!(rec.removal.unwrap().teardown, mode, "{label}");
    }
    assert_eq!(RELEASE_KEPT, 1);
}

/// The SEAM-19 owner's ruling on key 24 and key 7: key 24 `prior_state` is required in version 3 and is one of the
/// removable states (2 active, 3 failed, 5 revoked); key 7 `floor` is kept exactly when key 24 is revoked. DENY, each
/// `RemovalShape` before the field rules: no key 24; key 24 = 4 (removed) or 1 (activating), 0, 6 or text; key 7 with
/// key 24 active or failed (`floor-0-with-prior-active` also breaks key 7's value rule); key 24 revoked without key 7;
/// key 24 removed with generation 0. A floor of 0 or text beside key 24 revoked is a field `Rule`. The encoder refuses
/// the same records. PRESERVE: the prior-failed and prior-revoked removals decode, the latter with key 7's bytes exactly
/// the reference's revoked floor.
#[test]
fn ct_dep_76_installation_record_deny_v3_prior_state_and_floor_shape() {
    for label in [
        "no-prior-state",
        "prior-removed",
        "prior-activating",
        "prior-0",
        "prior-6",
        "prior-as-text",
        "floor-with-prior-active",
        "floor-with-prior-failed",
        "prior-revoked-no-floor",
        "prior-removed-generation-0",
        "floor-0-with-prior-active",
    ] {
        assert_eq!(
            decode(&vector(label).bytes, PAYLOAD_VERSION_REMOVED),
            Err(RecordError::RemovalShape),
            "{label}"
        );
    }
    assert!(!top_level_keys(&vector("no-prior-state").bytes).contains(&24));
    for label in ["floor-0-prior-revoked", "floor-as-text-prior-revoked"] {
        assert!(
            matches!(
                decode(&vector(label).bytes, PAYLOAD_VERSION_REMOVED),
                Err(RecordError::Rule(_))
            ),
            "{label}"
        );
    }
    // PRESERVE: each removable prior state decodes; only the revoked one carries the floor
    for (label, prior, floor) in [
        ("removed-drain", InstallationState::Active, None),
        ("removed-prior-failed", InstallationState::Failed, None),
        (
            "removed-prior-revoked-floor",
            InstallationState::Revoked,
            Some(0x0102_0304),
        ),
    ] {
        let rec = decode(&vector(label).bytes, PAYLOAD_VERSION_REMOVED).unwrap();
        assert_eq!(rec.removal.as_ref().unwrap().prior, prior, "{label}");
        assert_eq!(rec.floor, floor, "{label}");
    }
    // key 7's bytes in the removal are the reference's (uint 0x01020304: 1a 01 02 03 04), kept verbatim
    let kept = vector("removed-prior-revoked-floor").bytes;
    assert!(
        kept.windows(6)
            .any(|w| w == [0x07, 0x1a, 0x01, 0x02, 0x03, 0x04])
    );
    // the encoder refuses what the shape refuses
    let revoked = InstallationRecord {
        floor: Some(9),
        removal: Some(Removal {
            prior: InstallationState::Revoked,
            ..removed_with("ik_install_remove_01").removal.unwrap()
        }),
        ..removed_with("ik_install_remove_01")
    };
    assert_eq!(
        decode(&encode(&revoked).unwrap(), PAYLOAD_VERSION_REMOVED).unwrap(),
        revoked
    );
    let with_prior = |prior: InstallationState, floor: Option<u64>| InstallationRecord {
        floor,
        removal: Some(Removal {
            prior,
            ..revoked.removal.clone().unwrap()
        }),
        ..revoked.clone()
    };
    for (what, r) in [
        (
            "prior removed",
            with_prior(InstallationState::Removed, None),
        ),
        (
            "prior activating",
            with_prior(InstallationState::Activating, None),
        ),
        (
            "prior revoked, no floor",
            with_prior(InstallationState::Revoked, None),
        ),
        (
            "prior active, a floor",
            with_prior(InstallationState::Active, Some(9)),
        ),
        (
            "prior failed, a floor",
            with_prior(InstallationState::Failed, Some(9)),
        ),
        (
            "prior revoked, floor 0",
            with_prior(InstallationState::Revoked, Some(0)),
        ),
    ] {
        assert!(
            matches!(encode(&r), Err(RecordError::Rule(_))),
            "encode accepted: {what}"
        );
    }
    assert_eq!(
        REMOVABLE_PRIOR,
        [
            InstallationState::Active,
            InstallationState::Failed,
            InstallationState::Revoked
        ]
    );
}

fn removed_with(key: &str) -> InstallationRecord {
    InstallationRecord {
        state: InstallationState::Removed,
        desired: DesiredState::Enabled,
        removal: Some(Removal {
            by: PrincipalId::from_bytes([7; 16]).unwrap(),
            key: key.to_owned(),
            teardown: Teardown::Cancel,
            prior: InstallationState::Active,
        }),
        ..active()
    }
}

/// S2.2 task 5d-a: encode refuses what decode refuses for version 3 (a removal outside state removed; a key outside
/// the bound), and writes the bound itself.
#[test]
fn ct_dep_76_installation_record_deny_encode_refuses_a_bad_removal() {
    let ok = removed_with("ik_install_remove_01");
    assert_eq!(
        decode(&encode(&ok).unwrap(), PAYLOAD_VERSION_REMOVED).unwrap(),
        ok
    );
    for n in [16, 128] {
        assert!(encode(&removed_with(&"k".repeat(n))).is_ok(), "{n} bytes");
    }
    for (what, r) in [
        ("key of 15 bytes", removed_with(&"k".repeat(15))),
        ("key of 129 bytes", removed_with(&"k".repeat(129))),
        ("key with a space", removed_with("ik_install remove_01")),
        (
            "removal on active",
            InstallationRecord {
                state: InstallationState::Active,
                ..removed_with("ik_install_remove_01")
            },
        ),
        (
            "removal on failed",
            InstallationRecord {
                state: InstallationState::Failed,
                dep_code: Some("DEP_HELPER_REFUSED".into()),
                ..removed_with("ik_install_remove_01")
            },
        ),
    ] {
        assert!(
            matches!(encode(&r), Err(RecordError::Rule(_))),
            "encode accepted: {what}"
        );
    }
    assert_eq!(Teardown::from_code(0), None);
    assert_eq!(Teardown::from_code(3), None);
    // the revoke's version 4: a removal never carries a reason (key 25); its version 3 keeps key 7 only
    assert!(
        matches!(
            encode(&InstallationRecord {
                reason: Some("leaked".into()),
                ..removed_with("ik_install_remove_01")
            }),
            Err(RecordError::Rule(_))
        ),
        "encode accepted a reason on a removal"
    );
    assert_eq!(
        (Teardown::Drain.code(), Teardown::Cancel.code()),
        (1, 2),
        "key 23's codes"
    );
}

/// The revoke writer's version 4 (SEAM-19 owner's ruling), PRESERVE: payload version 4 is the revoked record with its
/// floor (key 7) and reason (key 25), no key 8 and none of keys 20..24; it round-trips byte for byte, names version 4,
/// and keeps the reason exactly as stored (the 256-byte and multi-byte UTF-8 bounds included). DENY: key 25 is never a
/// version-1, -2 or -3 key.
#[test]
fn ct_dep_76_installation_record_preserve_v4_revoked_round_trips() {
    let mut n = 0;
    for v in vectors().iter().filter(|v| v.kind == "accept-v4") {
        let rec = decode(&v.bytes, PAYLOAD_VERSION_REVOKED)
            .unwrap_or_else(|e| unreachable!("{}: refused as {e}", v.label));
        assert_eq!(rec.state, InstallationState::Revoked, "{}", v.label);
        assert_eq!(v.arg, "5", "{}", v.label);
        assert!(rec.floor.is_some_and(|f| f >= 1), "{}: key 7", v.label);
        let reason = rec
            .reason
            .as_deref()
            .expect("a version-4 record carries its reason");
        assert!(reason_ok(reason), "{}", v.label);
        assert_eq!(
            (rec.desired, rec.removal.as_ref(), rec.dep_code.as_ref()),
            (DesiredState::Enabled, None, None),
            "{}",
            v.label
        );
        let keys = top_level_keys(&v.bytes);
        assert!(keys.contains(&7) && keys.contains(&25), "{}", v.label);
        assert!(
            !keys.iter().any(|k| *k == 8 || (20..=24).contains(k)),
            "{}",
            v.label
        );
        assert_eq!(rec.payload_version(), PAYLOAD_VERSION_REVOKED);
        assert_eq!(encode(&rec).unwrap(), v.bytes, "{}: re-encoding", v.label);
        for older in [
            PAYLOAD_VERSION,
            PAYLOAD_VERSION_DESIRED,
            PAYLOAD_VERSION_REMOVED,
        ] {
            assert_eq!(
                decode(&v.bytes, older),
                Err(RecordError::UnknownKey),
                "{} as version {older}",
                v.label
            );
        }
        n += 1;
    }
    // 6: S2.7 3e B1's plugin-revoked-reason
    assert_eq!(n, 6, "accept-v4 vectors read");
    let max = decode(
        &vector("revoked-reason-256-bytes").bytes,
        PAYLOAD_VERSION_REVOKED,
    )
    .unwrap();
    assert_eq!(
        max.reason.as_deref(),
        Some("r".repeat(MAX_REASON_BYTES).as_str())
    );
    let utf8 = decode(
        &vector("revoked-reason-utf8").bytes,
        PAYLOAD_VERSION_REVOKED,
    )
    .unwrap();
    assert_eq!(utf8.reason.as_deref(), Some("révoqué : clé divulguée"));
    // PRESERVE (robustness only; no writer emits it): a version-1 revoked record, without a reason, still decodes
    let legacy = decode(&vector("revoked-floor").bytes, PAYLOAD_VERSION).unwrap();
    assert_eq!(
        (
            legacy.state,
            legacy.reason.as_deref(),
            legacy.payload_version()
        ),
        (InstallationState::Revoked, None, PAYLOAD_VERSION)
    );
}

/// The SEAM-19 owner's ruling, DENY: version 4 holds only a revoked record with its floor and reason. Another state,
/// no key 7, no key 25, key 8 (any value) or any of keys 20..24 is `RevokedShape` before any field rule (the order pins
/// also break a field rule); value rules of keys 7 and 25 are `Rule` (the reason: empty, 257 bytes, not a tstr, a Cc
/// character, a Cf character such as U+202E RIGHT-TO-LEFT OVERRIDE, U+200B or U+FEFF); keys outside the table are
/// `UnknownKey`.
#[test]
fn ct_dep_76_installation_record_deny_v4_refuse_vectors_by_class() {
    assert_eq!(RecordError::RevokedShape.class(), "RevokedShape");
    assert_eq!(
        RecordError::RevokedShape.to_string(),
        "0x8032 payload: payload_version 4 holds only a revoked record with its reason (key 5 = 5, keys 7 and 25, no key 8, no keys 20 to 24)"
    );
    let mut n = 0;
    let mut shapes = 0;
    for v in vectors().iter().filter(|v| v.kind == "refuse-v4") {
        let got = decode(&v.bytes, PAYLOAD_VERSION_REVOKED);
        let class = got.as_ref().map_err(RecordError::class);
        assert_eq!(class, Err(v.arg.as_str()), "{}: got {got:?}", v.label);
        shapes += usize::from(v.arg == "RevokedShape");
        n += 1;
    }
    // (46, 22): S2.7 3e B1's plugin-state-installed-with-reason
    assert_eq!((n, shapes), (46, 22), "refuse-v4 vectors read");
    // the version-1 revoked body, as version 4, is the shape refusal (no reason), and as version 1 a revoked record
    assert_eq!(
        vector("v1-revoked-body-in-v4").bytes,
        vector("revoked-floor").bytes
    );
    for (label, rule) in [
        (
            "reason-rlo-u202e",
            "reason is not 1..256 bytes of UTF-8 without a Cc or Cf character",
        ),
        (
            "reason-empty",
            "reason is not 1..256 bytes of UTF-8 without a Cc or Cf character",
        ),
        (
            "reason-257-bytes",
            "reason is not 1..256 bytes of UTF-8 without a Cc or Cf character",
        ),
        ("reason-as-bstr", "reason is not a tstr"),
    ] {
        assert_eq!(
            decode(&vector(label).bytes, PAYLOAD_VERSION_REVOKED),
            Err(RecordError::Rule(rule)),
            "{label}"
        );
    }
    // the rule itself: Cc and Cf refused, bounds in bytes
    for bad in [
        "",
        "a\u{202E}b",
        "a\u{200B}",
        "\u{FEFF}x",
        "a\nb",
        "a\u{0085}",
        "a\u{E0041}",
    ] {
        assert!(!reason_ok(bad), "{bad:?}");
    }
    assert!(!reason_ok(&"r".repeat(MAX_REASON_BYTES + 1)));
    assert!(reason_ok(&"r".repeat(MAX_REASON_BYTES)));
    assert!(reason_ok("révoqué"));
}

/// The SEAM-19 owner's ruling, DENY: key 25 in a version-1, -2 or -3 frame (with a valid version-4 value) is
/// `UnknownKey`, as on an older reader. PRESERVE: the version-3 removal of a revoked installation keeps key 7 and no
/// key 25 (`removed-prior-revoked-floor`).
#[test]
fn ct_dep_76_installation_record_deny_key_25_before_v4_is_unknown() {
    let mut n = 0;
    for v in vectors().iter().filter(|v| v.kind == "refuse-key-25") {
        let version = v.arg.parse::<u16>().unwrap();
        assert!(top_level_keys(&v.bytes).contains(&25), "{}", v.label);
        assert_eq!(
            decode(&v.bytes, version),
            Err(RecordError::UnknownKey),
            "{}",
            v.label
        );
        n += 1;
    }
    assert_eq!(n, 3);
    let kept = vector("removed-prior-revoked-floor");
    assert!(!top_level_keys(&kept.bytes).contains(&25));
    let rec = decode(&kept.bytes, PAYLOAD_VERSION_REMOVED).unwrap();
    assert_eq!((rec.floor, rec.reason), (Some(0x0102_0304), None));
}

/// The SEAM-19 owner's ruling (downgrade), DENY: a reader of versions 1..3, 1..2 or 1 only refuses every version-4
/// record as `UnknownPayloadVersion(4)` before reading a byte, so an older core's journal store opens `ReadOnly`; the
/// same bytes decode under this build's gate.
#[test]
fn ct_dep_76_installation_record_deny_an_older_reader_refuses_v4() {
    let mut lines = 0;
    for v in vectors().iter().filter(|v| v.kind == "refuse-reader-v4") {
        let max = v.arg.parse::<u16>().unwrap();
        assert_eq!(
            decode_up_to(&v.bytes, PAYLOAD_VERSION_REVOKED, max),
            Err(RecordError::UnknownPayloadVersion(4)),
            "{}",
            v.label
        );
        assert!(decode_up_to(&v.bytes, PAYLOAD_VERSION_REVOKED, PAYLOAD_VERSION_REVOKED).is_ok());
        lines += 1;
    }
    assert_eq!(lines, 3);
    for max in [
        PAYLOAD_VERSION,
        PAYLOAD_VERSION_DESIRED,
        PAYLOAD_VERSION_REMOVED,
    ] {
        for v in vectors().iter().filter(|v| v.kind == "accept-v4") {
            assert_eq!(
                decode_up_to(&v.bytes, PAYLOAD_VERSION_REVOKED, max),
                Err(RecordError::UnknownPayloadVersion(4)),
                "{} (reader of 1..{max})",
                v.label
            );
        }
    }
}

/// The SEAM-19 owner's ruling: encode refuses what decode refuses for version 4, so no writer emits a reason outside
/// a revoked record. DENY: a reason on an active, failed or removed record, beside a removal, with desired disabled
/// (version 4 has no key 8), empty, 257 bytes, with U+202E, U+200B or a control character; a revoked record with a
/// reason and no floor. PRESERVE: the revoked record with a reason is version 4 and decodes back to itself.
#[test]
fn ct_dep_76_installation_record_deny_encode_refuses_a_bad_reason() {
    let revoked = InstallationRecord {
        state: InstallationState::Revoked,
        floor: Some(6),
        reason: Some("credential leak".into()),
        ..active()
    };
    assert_eq!(revoked.payload_version(), PAYLOAD_VERSION_REVOKED);
    let bytes = encode(&revoked).unwrap();
    assert_eq!(top_level_keys(&bytes), [1, 2, 3, 4, 5, 7, 25]);
    assert_eq!(decode(&bytes, PAYLOAD_VERSION_REVOKED).unwrap(), revoked);
    let with = |r: &str| InstallationRecord {
        reason: Some(r.to_owned()),
        ..revoked.clone()
    };
    for (what, r) in [
        (
            "reason on active",
            InstallationRecord {
                state: InstallationState::Active,
                floor: None,
                ..revoked.clone()
            },
        ),
        (
            "reason on failed",
            InstallationRecord {
                state: InstallationState::Failed,
                floor: None,
                dep_code: Some("DEP_HELPER_REFUSED".into()),
                ..revoked.clone()
            },
        ),
        (
            "reason with desired disabled",
            InstallationRecord {
                desired: DesiredState::Disabled,
                ..revoked.clone()
            },
        ),
        (
            "reason without a floor",
            InstallationRecord {
                floor: None,
                ..revoked.clone()
            },
        ),
        ("empty reason", with("")),
        ("257-byte reason", with(&"r".repeat(MAX_REASON_BYTES + 1))),
        ("U+202E", with("leak\u{202E}kael")),
        ("U+200B", with("le\u{200B}ak")),
        ("a control character", with("leak\r\n")),
    ] {
        assert!(
            matches!(encode(&r), Err(RecordError::Rule(_))),
            "encode accepted: {what}"
        );
    }
    assert!(encode(&with(&"r".repeat(MAX_REASON_BYTES))).is_ok());
}

/// S2.7 3e B1 (nv-stx3's ruling, 15 November 2026), PRESERVE: payload version 5 is a plugin installation's record, key
/// 2 `"plugin"` and state 6 `installed` or 3 `failed`; it round-trips byte for byte, names version 5, carries no key
/// 8, and is never a provider's (`Instance::hosted` is `None`). DENY: its bytes under versions 1 and 2 refuse `"plugin"`
/// as an unknown instance (`Rule`), and under versions 3 and 4 are their shape refusals.
#[test]
fn ct_dep_76_installation_record_preserve_v5_plugin_round_trips() {
    let mut n = 0;
    let mut states = Vec::new();
    for v in vectors().iter().filter(|v| v.kind == "accept-v5") {
        let rec = decode(&v.bytes, PAYLOAD_VERSION_PLUGIN)
            .unwrap_or_else(|e| unreachable!("{}: refused as {e}", v.label));
        assert_eq!(u64::from(rec.state.code()), v.arg.parse::<u64>().unwrap());
        assert_eq!(rec.instance, Instance::Plugin, "{}", v.label);
        assert_eq!(rec.instance.as_str(), PLUGIN_INSTANCE);
        assert_eq!(
            rec.instance.hosted(),
            None,
            "{}: never a provider's",
            v.label
        );
        assert!(!rec.instance.is_hosted("plugin"));
        assert_eq!(rec.desired, DesiredState::Enabled);
        assert!(!top_level_keys(&v.bytes).contains(&8), "{}", v.label);
        assert_eq!(rec.payload_version(), PAYLOAD_VERSION_PLUGIN);
        assert_eq!(encode(&rec).unwrap(), v.bytes, "{}: re-encoding", v.label);
        // version 1 refuses "plugin" as an unknown instance; version 2 the missing key 8 first (its shape rule)
        assert_eq!(
            decode(&v.bytes, PAYLOAD_VERSION),
            Err(RecordError::Rule("instance is not a hostable provider")),
            "{}",
            v.label
        );
        assert_eq!(
            decode(&v.bytes, PAYLOAD_VERSION_DESIRED),
            Err(RecordError::DesiredShape),
            "{}",
            v.label
        );
        assert_eq!(
            decode(&v.bytes, PAYLOAD_VERSION_REMOVED),
            Err(RecordError::RemovalShape)
        );
        assert_eq!(
            decode(&v.bytes, PAYLOAD_VERSION_REVOKED),
            Err(RecordError::RevokedShape)
        );
        states.push(rec.state);
        n += 1;
    }
    assert_eq!(n, 4, "accept-v5 vectors read");
    assert!(
        states.contains(&InstallationState::Installed)
            && states.contains(&InstallationState::Failed)
    );
    // versions 1 and 2 keep refusing "plugin" as an unknown instance, whatever else the body holds
    for (label, version) in [
        ("instance-plugin-in-v1", PAYLOAD_VERSION),
        ("instance-plugin-active-in-v1", PAYLOAD_VERSION),
        ("instance-plugin-in-v2", PAYLOAD_VERSION_DESIRED),
    ] {
        assert_eq!(
            decode(&vector(label).bytes, version),
            Err(RecordError::Rule("instance is not a hostable provider")),
            "{label}"
        );
    }
}

/// S2.7 3e B1, DENY: version 5 holds only a plugin record. Key 2 anything but the tstr `"plugin"` (cp-023, cp-020,
/// absent, a bstr, `"Plugin"`), key 8 (0, 1 or 2) or key 5 = 4 or 5 is `VersionShape` before any field rule (the order
/// pins also break the plugin-state rule); a plugin record in state 1 or 2 is `PluginState`; the other keys' rules are
/// `Rule`; keys 20..25 are `UnknownKey`.
#[test]
fn ct_dep_76_installation_record_deny_v5_refuse_vectors_by_class() {
    assert_eq!(RecordError::VersionShape.class(), "VersionShape");
    assert_eq!(RecordError::PluginState.class(), "PluginState");
    assert_eq!(
        RecordError::VersionShape.to_string(),
        "0x8032 payload: payload_version 5 holds only a plugin installation record (key 2 = \"plugin\", key 5 = 6 or 3, no key 8)"
    );
    assert_eq!(
        RecordError::PluginState.to_string(),
        "0x8032 payload: a plugin record never takes state 1 or 2, and a provider record never state 6"
    );
    let mut n = 0;
    let mut by_class = std::collections::BTreeMap::<String, usize>::new();
    for v in vectors().iter().filter(|v| v.kind == "refuse-v5") {
        let got = decode(&v.bytes, PAYLOAD_VERSION_PLUGIN);
        let class = got.as_ref().map_err(RecordError::class);
        assert_eq!(class, Err(v.arg.as_str()), "{}: got {got:?}", v.label);
        *by_class.entry(v.arg.clone()).or_default() += 1;
        n += 1;
    }
    assert_eq!(n, 31, "refuse-v5 vectors read");
    assert_eq!(by_class.get("VersionShape"), Some(&13));
    assert_eq!(by_class.get("PluginState"), Some(&3));
    // the version-1 active body, as version 5, is the shape refusal
    assert_eq!(vector("v1-active-body-in-v5").bytes, vector("active").bytes);
    // the ruling's named lines
    for (label, want) in [
        ("cp-023-installed-in-v5", RecordError::VersionShape),
        ("desired-2-in-v5", RecordError::VersionShape),
        ("plugin-active", RecordError::PluginState),
    ] {
        assert_eq!(
            decode(&vector(label).bytes, PAYLOAD_VERSION_PLUGIN),
            Err(want),
            "{label}"
        );
    }
}

/// S2.7 3e B1, DENY: state 6 is a plugin record's only, in any version: a provider record in state 6 is
/// `PluginState` in versions 1 and 2 (the reference's `state-6`, `provider-cp-023-installed` and `state-6-in-v2`), and a
/// provider removal from state 6 is `RemovalShape` (key 24's provider set), as is a plugin removal from active,
/// activating or removed. PRESERVE: the plugin removal from installed, failed and revoked decodes as version 3 with key
/// 2 `"plugin"`, and the plugin revoke as version 4; each names its version and round-trips.
#[test]
fn ct_dep_76_installation_record_deny_state_6_is_a_plugins_only() {
    for (label, version) in [
        ("state-6", PAYLOAD_VERSION),
        ("provider-cp-023-installed", PAYLOAD_VERSION),
        ("state-6-in-v2", PAYLOAD_VERSION_DESIRED),
    ] {
        assert_eq!(
            decode(&vector(label).bytes, version),
            Err(RecordError::PluginState),
            "{label}"
        );
    }
    for label in [
        "prior-6",
        "provider-cp-023-prior-installed",
        "plugin-prior-active",
        "plugin-prior-activating",
        "plugin-prior-removed",
        "plugin-prior-installed-floor",
    ] {
        assert_eq!(
            decode(&vector(label).bytes, PAYLOAD_VERSION_REMOVED),
            Err(RecordError::RemovalShape),
            "{label}"
        );
    }
    for (label, prior, floor) in [
        (
            "plugin-removed-prior-installed",
            InstallationState::Installed,
            None,
        ),
        (
            "plugin-removed-prior-failed",
            InstallationState::Failed,
            None,
        ),
        (
            "plugin-removed-prior-revoked-floor",
            InstallationState::Revoked,
            Some(0x0102_0304),
        ),
    ] {
        let v = vector(label);
        let rec = decode(&v.bytes, PAYLOAD_VERSION_REMOVED).unwrap();
        assert_eq!(rec.instance, Instance::Plugin, "{label}");
        assert_eq!(rec.removal.as_ref().unwrap().prior, prior, "{label}");
        assert_eq!(rec.floor, floor, "{label}");
        assert_eq!(rec.payload_version(), PAYLOAD_VERSION_REMOVED);
        assert_eq!(encode(&rec).unwrap(), v.bytes, "{label}");
    }
    let v = vector("plugin-revoked-reason");
    let rec = decode(&v.bytes, PAYLOAD_VERSION_REVOKED).unwrap();
    assert_eq!(
        (rec.instance, rec.state, rec.payload_version()),
        (
            Instance::Plugin,
            InstallationState::Revoked,
            PAYLOAD_VERSION_REVOKED
        )
    );
    assert_eq!(encode(&rec).unwrap(), v.bytes);
    assert_eq!(
        PLUGIN_REMOVABLE_PRIOR,
        [
            InstallationState::Installed,
            InstallationState::Failed,
            InstallationState::Revoked
        ]
    );
}

/// S2.7 3e B1 (downgrade), DENY: a reader of versions 1..4, 1..3, 1..2 or 1 only refuses every version-5 record as
/// `UnknownPayloadVersion(5)` before reading a byte, so an older core's journal store opens `ReadOnly`; the same bytes
/// decode under this build's gate. A version 6 is refused by this build the same way.
#[test]
fn ct_dep_76_installation_record_deny_an_older_reader_refuses_v5() {
    let mut lines = 0;
    for v in vectors().iter().filter(|v| v.kind == "refuse-reader-v5") {
        let max = v.arg.parse::<u16>().unwrap();
        assert_eq!(
            decode_up_to(&v.bytes, PAYLOAD_VERSION_PLUGIN, max),
            Err(RecordError::UnknownPayloadVersion(5)),
            "{}",
            v.label
        );
        assert!(decode_up_to(&v.bytes, PAYLOAD_VERSION_PLUGIN, PAYLOAD_VERSION_PLUGIN).is_ok());
        lines += 1;
    }
    assert_eq!(lines, 4);
    for max in 1..PAYLOAD_VERSION_PLUGIN {
        for v in vectors().iter().filter(|v| v.kind == "accept-v5") {
            assert_eq!(
                decode_up_to(&v.bytes, PAYLOAD_VERSION_PLUGIN, max),
                Err(RecordError::UnknownPayloadVersion(5)),
                "{} (reader of 1..{max})",
                v.label
            );
        }
    }
    // version 6 is known since EX-D0-04 configure (ct_dep_76_installation_record_v6.rs); the first unknown one is 7
    assert_eq!(
        decode(&vector("plugin-installed").bytes, 7),
        Err(RecordError::UnknownPayloadVersion(7))
    );
}

fn plugin_installed() -> InstallationRecord {
    InstallationRecord {
        instance: Instance::Plugin,
        generation: 1,
        state: InstallationState::Installed,
        ..active()
    }
}

/// S2.7 3e B1: encode refuses what decode refuses for a plugin record, so no writer emits one outside the ruling's
/// shape. DENY: a plugin record activating or active (`PluginState`), a provider record installed (`PluginState`), a
/// plugin record with desired disabled (version 5 has no key 8, and versions 1 and 2 no "plugin"), removed without its
/// removal or revoked without its reason (version 5 holds neither state), a plugin removal from active and a provider
/// removal from installed. PRESERVE: the installed and failed plugin records are version 5, the removal from installed
/// version 3, the revoke version 4, and each decodes back to itself.
#[test]
fn ct_dep_76_installation_record_deny_encode_refuses_a_bad_plugin_record() {
    let removal = |prior: InstallationState| Removal {
        by: PrincipalId::from_bytes([7; 16]).unwrap(),
        key: "ik_install_remove_01".to_owned(),
        teardown: Teardown::Drain,
        prior,
    };
    for good in [
        plugin_installed(),
        InstallationRecord {
            state: InstallationState::Failed,
            dep_code: Some("DEP_HELPER_REFUSED".into()),
            ..plugin_installed()
        },
        InstallationRecord {
            state: InstallationState::Removed,
            removal: Some(removal(InstallationState::Installed)),
            ..plugin_installed()
        },
        InstallationRecord {
            state: InstallationState::Revoked,
            floor: Some(6),
            reason: Some("credential leak".into()),
            ..plugin_installed()
        },
    ] {
        let bytes = encode(&good).unwrap();
        let back = decode(&bytes, good.payload_version()).unwrap();
        assert_eq!(back, good);
        assert!(!top_level_keys(&bytes).contains(&8));
    }
    assert_eq!(plugin_installed().payload_version(), PAYLOAD_VERSION_PLUGIN);
    for (what, r, want) in [
        (
            "plugin active",
            InstallationRecord {
                state: InstallationState::Active,
                ..plugin_installed()
            },
            "PluginState",
        ),
        (
            "plugin activating",
            InstallationRecord {
                state: InstallationState::Activating,
                ..plugin_installed()
            },
            "PluginState",
        ),
        (
            "provider installed",
            InstallationRecord {
                state: InstallationState::Installed,
                ..active()
            },
            "PluginState",
        ),
        (
            "plugin desired disabled",
            InstallationRecord {
                desired: DesiredState::Disabled,
                ..plugin_installed()
            },
            "Rule",
        ),
        (
            "plugin removed without its removal",
            InstallationRecord {
                state: InstallationState::Removed,
                ..plugin_installed()
            },
            "Rule",
        ),
        (
            "plugin revoked without its reason",
            InstallationRecord {
                state: InstallationState::Revoked,
                floor: Some(6),
                ..plugin_installed()
            },
            "Rule",
        ),
        (
            "plugin removal from active",
            InstallationRecord {
                state: InstallationState::Removed,
                removal: Some(removal(InstallationState::Active)),
                ..plugin_installed()
            },
            "Rule",
        ),
        (
            "provider removal from installed",
            InstallationRecord {
                state: InstallationState::Removed,
                removal: Some(removal(InstallationState::Installed)),
                ..active()
            },
            "Rule",
        ),
    ] {
        assert_eq!(
            encode(&r).as_ref().map_err(RecordError::class),
            Err(want),
            "encode accepted: {what}"
        );
    }
}
