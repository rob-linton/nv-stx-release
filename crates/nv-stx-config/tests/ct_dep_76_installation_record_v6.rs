//! CT-DEP-76's method (INV-DEP-62 strict host-journal payloads) for the `0x8032` payload version 6 (EX-D0-04
//! "configure", the storage half; nv-stx's SEAM-19 conditions (1) and (2) of 24 November 2026): version 5's plugin
//! record plus keys 26 `settings`, 27 `settings_digest` and 28 `schema_digest`. One test per refusal of condition (1),
//! the downgrade of condition (2), and PRESERVE (a version-5 record and its bytes are unchanged).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use nv_stx_config::helper::HostedInstance;
use nv_stx_config::installation_record::{
    DesiredState, InstallationRecord, InstallationState, Instance, MAX_SETTINGS_BYTES,
    PAYLOAD_VERSION, PAYLOAD_VERSION_DESIRED, PAYLOAD_VERSION_PLUGIN, PAYLOAD_VERSION_REMOVED,
    PAYLOAD_VERSION_REVOKED, PAYLOAD_VERSION_SETTINGS, RecordError, Removal, Settings, Teardown,
    decode, decode_up_to, decode_with_settings, encode, encode_with_settings, settings_digest,
};
use nv_stx_dcbor::{DValue, MAX_CAP};
use nv_stx_types::id::{InstallationId, PrincipalId};

const SCHEMA: [u8; 32] = [0x5c; 32];
const JSON: &str = r#"{"level":3,"mode":"fast"}"#;

fn plugin(state: InstallationState) -> InstallationRecord {
    InstallationRecord {
        installation_id: InstallationId::from_bytes([0x21; 16]).unwrap(),
        instance: Instance::Plugin,
        artifact: [0xab; 32],
        generation: 1,
        state,
        dep_code: (state == InstallationState::Failed).then(|| "EXT_PACKAGE_REJECTED".to_owned()),
        floor: None,
        desired: DesiredState::Enabled,
        removal: None,
        reason: None,
    }
}

fn provider() -> InstallationRecord {
    InstallationRecord {
        instance: Instance::Hosted("cp-020".parse::<HostedInstance>().unwrap()),
        state: InstallationState::Active,
        dep_code: None,
        ..plugin(InstallationState::Installed)
    }
}

fn settings() -> Settings {
    Settings::new(JSON.to_owned(), SCHEMA).unwrap()
}

fn v6(state: InstallationState) -> Vec<u8> {
    let (version, bytes) = encode_with_settings(&plugin(state), Some(&settings())).unwrap();
    assert_eq!(version, PAYLOAD_VERSION_SETTINGS);
    bytes
}

fn entries(payload: &[u8]) -> Vec<(DValue, DValue)> {
    let DValue::Map(m) = nv_stx_dcbor::decode(payload, MAX_CAP).unwrap() else {
        panic!("not a map")
    };
    m
}

/// `payload` with `key` set to `value` (added when absent, in key order) or, for `None`, removed.
fn with(payload: &[u8], key: u64, value: Option<DValue>) -> Vec<u8> {
    let mut m: Vec<(DValue, DValue)> = entries(payload)
        .into_iter()
        .filter(|(k, _)| *k != DValue::Uint(key))
        .collect();
    if let Some(v) = value {
        m.push((DValue::Uint(key), v));
        m.sort_by_key(|(k, _)| match k {
            DValue::Uint(n) => *n,
            _ => u64::MAX,
        });
    }
    nv_stx_dcbor::encode(&DValue::Map(m)).unwrap()
}

fn text(s: &str) -> DValue {
    DValue::Text(s.to_owned())
}

/// ALLOW: an installed and a failed plugin record with settings encode as version 6 and decode back to the same record
/// and settings; key 27 is SHA-256 over key 26's bytes; `decode` returns the record alone.
#[test]
fn ct_dep_76_v6_allow_settings_round_trip() {
    for state in [InstallationState::Installed, InstallationState::Failed] {
        let bytes = v6(state);
        let (rec, s) = decode_with_settings(&bytes, PAYLOAD_VERSION_SETTINGS).unwrap();
        assert_eq!(rec, plugin(state));
        let s = s.expect("version 6 carries its settings");
        assert_eq!(s, settings());
        assert_eq!(s.json(), JSON);
        assert_eq!(s.schema_digest(), SCHEMA);
        assert_eq!(s.digest(), settings_digest(JSON));
        assert_eq!(
            decode(&bytes, PAYLOAD_VERSION_SETTINGS).unwrap(),
            plugin(state)
        );
        let keys: Vec<u64> = entries(&bytes)
            .iter()
            .filter_map(|(k, _)| match k {
                DValue::Uint(n) if *n >= 26 => Some(*n),
                _ => None,
            })
            .collect();
        assert_eq!(keys, [26, 27, 28]);
    }
}

/// PRESERVE: with no settings the encoder writes exactly version 5's bytes (and version 1's for a provider), and
/// those decode with no settings, as before this version existed.
#[test]
fn ct_dep_76_v6_preserve_configless_records_unchanged() {
    for rec in [plugin(InstallationState::Installed), provider()] {
        let (version, bytes) = encode_with_settings(&rec, None).unwrap();
        assert_eq!(version, rec.payload_version());
        assert_eq!(bytes, encode(&rec).unwrap());
        assert_eq!(
            decode_with_settings(&bytes, version).unwrap(),
            (rec.clone(), None)
        );
    }
    assert_eq!(
        plugin(InstallationState::Installed).payload_version(),
        PAYLOAD_VERSION_PLUGIN
    );
}

/// DENY (condition (1), "both or refused"): a version-6 frame without key 26, 27 or 28 is `SettingsShape`; so is one
/// outside version 5's plugin shape (a provider's key 2, key 8, state 4).
#[test]
fn ct_dep_76_v6_deny_missing_key_or_not_the_plugin_shape() {
    let good = v6(InstallationState::Installed);
    for key in [26, 27, 28] {
        assert_eq!(
            decode(&with(&good, key, None), PAYLOAD_VERSION_SETTINGS),
            Err(RecordError::SettingsShape),
            "without key {key}"
        );
    }
    for (key, value) in [
        (2, text("cp-020")),
        (8, DValue::Uint(2)),
        (5, DValue::Uint(4)),
    ] {
        assert_eq!(
            decode(&with(&good, key, Some(value)), PAYLOAD_VERSION_SETTINGS),
            Err(RecordError::SettingsShape),
            "key {key}"
        );
    }
    // a version-5 plugin record read as version 6 has none of the three keys
    assert_eq!(
        decode(
            &encode(&plugin(InstallationState::Installed)).unwrap(),
            PAYLOAD_VERSION_SETTINGS
        ),
        Err(RecordError::SettingsShape)
    );
}

/// DENY (condition (1), "recomputed on decode, mismatch refused"): a key 27 that is not SHA-256 over key 26 is
/// `SettingsDigest`, also when key 26 alone changed to other canonical settings.
#[test]
fn ct_dep_76_v6_deny_digest_mismatch() {
    let good = v6(InstallationState::Installed);
    let mut wrong = settings_digest(JSON);
    wrong[0] ^= 1;
    for bad in [
        with(&good, 27, Some(DValue::Bytes(wrong.to_vec()))),
        with(&good, 26, Some(text(r#"{"level":4,"mode":"fast"}"#))),
    ] {
        assert_eq!(
            decode(&bad, PAYLOAD_VERSION_SETTINGS),
            Err(RecordError::SettingsDigest)
        );
    }
}

/// DENY: key 26 outside the canonical form (whitespace, unsorted keys, not an object, a float, not JSON, not a tstr,
/// past 16 KiB) and keys 27/28 that are not 32-byte bstrs are `Rule` refusals, key 27 matching each text so that only
/// the text's rule refuses it. `Settings::new` refuses the same texts, so no writer can build them.
#[test]
fn ct_dep_76_v6_deny_settings_text_rules() {
    let good = v6(InstallationState::Installed);
    let long = format!(r#"{{"k":"{}"}}"#, "a".repeat(MAX_SETTINGS_BYTES));
    for bad in [
        r#"{"level": 3}"#,
        r#"{"mode":"fast","level":3}"#,
        "[]",
        r#""x""#,
        r#"{"level":1.5}"#,
        "{",
        long.as_str(),
    ] {
        let frame = with(&good, 26, Some(text(bad)));
        let frame = with(
            &frame,
            27,
            Some(DValue::Bytes(settings_digest(bad).to_vec())),
        );
        assert!(
            matches!(
                decode(&frame, PAYLOAD_VERSION_SETTINGS),
                Err(RecordError::Rule(_))
            ),
            "{bad}"
        );
        assert!(Settings::new(bad.to_owned(), SCHEMA).is_err(), "{bad}");
    }
    for (key, value) in [
        (26, DValue::Bytes(JSON.as_bytes().to_vec())),
        (27, DValue::Bytes(vec![0; 31])),
        (28, text("sha256")),
    ] {
        assert!(
            matches!(
                decode(&with(&good, key, Some(value)), PAYLOAD_VERSION_SETTINGS),
                Err(RecordError::Rule(_))
            ),
            "key {key}"
        );
    }
    // the bound itself is accepted: exactly MAX_SETTINGS_BYTES bytes of canonical text
    let at = format!(r#"{{"k":"{}"}}"#, "a".repeat(MAX_SETTINGS_BYTES - 8));
    assert_eq!(at.len(), MAX_SETTINGS_BYTES);
    assert!(Settings::new(at, SCHEMA).is_ok());
}

/// DENY (condition (1)): keys 26, 27 and 28 in a version-1..5 frame are `UnknownKey`, and keys 20..25 in a version-6
/// frame too.
#[test]
fn ct_dep_76_v6_deny_settings_keys_before_v6_and_removal_keys_in_v6() {
    let removal = InstallationRecord {
        state: InstallationState::Removed,
        dep_code: None,
        removal: Some(Removal {
            by: PrincipalId::from_bytes([7; 16]).unwrap(),
            key: "ik_install_remove_01".to_owned(),
            teardown: Teardown::Drain,
            prior: InstallationState::Failed,
        }),
        ..provider()
    };
    let revoked = InstallationRecord {
        state: InstallationState::Revoked,
        floor: Some(1),
        reason: Some("leak".to_owned()),
        ..provider()
    };
    let disabled = InstallationRecord {
        desired: DesiredState::Disabled,
        ..provider()
    };
    let older = [
        (PAYLOAD_VERSION, provider()),
        (PAYLOAD_VERSION_DESIRED, disabled),
        (PAYLOAD_VERSION_REMOVED, removal),
        (PAYLOAD_VERSION_REVOKED, revoked),
        (PAYLOAD_VERSION_PLUGIN, plugin(InstallationState::Installed)),
    ];
    for (version, rec) in older {
        assert_eq!(rec.payload_version(), version);
        let bytes = encode(&rec).unwrap();
        for (key, value) in [
            (26, text(JSON)),
            (27, DValue::Bytes(settings_digest(JSON).to_vec())),
            (28, DValue::Bytes(SCHEMA.to_vec())),
        ] {
            assert_eq!(
                decode(&with(&bytes, key, Some(value)), version),
                Err(RecordError::UnknownKey),
                "key {key} in version {version}"
            );
        }
    }
    let good = v6(InstallationState::Installed);
    for key in 20..=25 {
        assert_eq!(
            decode(
                &with(&good, key, Some(DValue::Uint(1))),
                PAYLOAD_VERSION_SETTINGS
            ),
            Err(RecordError::UnknownKey),
            "key {key}"
        );
    }
}

/// DENY (condition (1), "v3 removal / v4 revoke carry no settings"): the encoder refuses settings on any record but
/// version 5's plugin record, so no writer emits them.
#[test]
fn ct_dep_76_v6_deny_settings_only_on_the_plugin_record() {
    let s = settings();
    let removal = InstallationRecord {
        state: InstallationState::Removed,
        removal: Some(Removal {
            by: PrincipalId::from_bytes([7; 16]).unwrap(),
            key: "ik_install_remove_01".to_owned(),
            teardown: Teardown::Cancel,
            prior: InstallationState::Installed,
        }),
        ..plugin(InstallationState::Installed)
    };
    let revoked = InstallationRecord {
        state: InstallationState::Revoked,
        floor: Some(2),
        reason: Some("leak".to_owned()),
        ..plugin(InstallationState::Installed)
    };
    for rec in [provider(), removal, revoked] {
        assert_eq!(
            encode_with_settings(&rec, Some(&s)),
            Err(RecordError::SettingsShape),
            "{:?}",
            rec.state
        );
    }
}

/// DENY (condition (2), the downgrade): a reader of versions up to 5 (or fewer) meets a version-6 frame and refuses it
/// as `UnknownPayloadVersion(6)` before reading a byte: a defined answer (its journal store opens read-only), never
/// the installation read as configless.
#[test]
fn ct_dep_76_v6_deny_an_older_reader_fails_closed() {
    let bytes = v6(InstallationState::Installed);
    for max in PAYLOAD_VERSION..=PAYLOAD_VERSION_PLUGIN {
        assert_eq!(
            decode_up_to(&bytes, PAYLOAD_VERSION_SETTINGS, max),
            Err(RecordError::UnknownPayloadVersion(PAYLOAD_VERSION_SETTINGS)),
            "reader of 1..{max}"
        );
    }
    assert!(decode_up_to(&bytes, PAYLOAD_VERSION_SETTINGS, PAYLOAD_VERSION_SETTINGS).is_ok());
}

/// SEAM-17 INV-MGT-13: the settings' `Debug` shows lengths and digests, never the text.
#[test]
fn ct_dep_76_v6_settings_debug_never_shows_a_value() {
    let s = Settings::new(r#"{"k":"SENTINEL-c0ffee"}"#.to_owned(), SCHEMA).unwrap();
    let shown = format!("{s:?}");
    assert!(!shown.contains("SENTINEL"), "{shown}");
    assert!(shown.contains("len"), "{shown}");
}
