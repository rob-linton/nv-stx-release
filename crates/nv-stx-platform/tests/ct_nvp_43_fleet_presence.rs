//! CT-NVP-43 (SEAM-26 INV-NVP-47; S5.1 WP-D4-01), unit + golden fixture: a BlueField's presence, count or DPU mode is
//! never derived from fleet-manager mode settings or management-address counts. Each fixture under `tests/fixtures/`
//! carries its own hand-written expectation (the oracle), never derived from `bluefield_presence`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_platform::presence::{DeviceStatus, PresenceClaim, PresenceSource, bluefield_presence};
use serde_json::Value;

fn fixture(name: &str) -> Value {
    let p = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

/// Checks `bluefield_presence` over a fixture's claims against the fixture's own expectation.
fn check(name: &str) {
    let f = fixture(name);
    let claims: Vec<PresenceClaim> = serde_json::from_value(f["claims"].clone()).unwrap();
    let r = bluefield_presence(&claims);
    let e = &f["expect"];
    assert_eq!(
        r.count() as u64,
        e["count"].as_u64().unwrap(),
        "{name}: count"
    );
    for (list, want) in [
        ("present", DeviceStatus::Present),
        ("unassigned", DeviceStatus::Unassigned),
    ] {
        for d in e[list].as_array().unwrap() {
            let d = d.as_str().unwrap();
            assert_eq!(r.device(d).unwrap().status, want, "{name}: {d}");
        }
    }
    let modes = e["modes"].as_object().unwrap();
    for (d, v) in r.devices() {
        assert_eq!(
            v.dpu_mode.as_deref(),
            modes.get(d).map(|m| m.as_str().unwrap()),
            "{name}: mode of {d}"
        );
    }
}

/// DENY: Mission Control-style DPU-mode settings and management addresses, with no tray inventory, count nothing,
/// set no mode and leave every device Unassigned.
#[test]
fn ct_nvp_43_deny_a_fleet_manager_only_tray() {
    check("ct-nvp-43-mission-control-only.json");
}

/// ALLOW (PRESERVE): the agent's tray probe and the operator's inventory make a device present; the mode is the
/// probe's reading even when the fleet manager says otherwise; a fleet-only device beside them stays Unassigned.
#[test]
fn ct_nvp_43_allow_device_evidence() {
    check("ct-nvp-43-tray-inventory.json");
}

/// DENY, unit: however many fleet settings and addresses name one device, it is never present and has no mode.
#[test]
fn ct_nvp_43_deny_any_number_of_advisory_claims() {
    let mut claims = Vec::new();
    for i in 0..64 {
        claims.push(PresenceClaim {
            device: "bf-x".into(),
            source: PresenceSource::ManagementAddress {
                address: format!("10.0.0.{i}"),
            },
        });
        claims.push(PresenceClaim {
            device: "bf-x".into(),
            source: PresenceSource::FleetManagerMode {
                manager: "dpf".into(),
                mode: "DPU".into(),
            },
        });
    }
    let r = bluefield_presence(&claims);
    assert_eq!(r.count(), 0);
    let v = r.device("bf-x").unwrap();
    assert_eq!(v.status, DeviceStatus::Unassigned);
    assert_eq!(v.dpu_mode, None);
}

/// DENY: an unknown claim kind or field is refused at parse time, never read as device evidence.
#[test]
fn ct_nvp_43_deny_unknown_claim_kinds() {
    for bad in [
        r#"{"device":"a","source":{"kind":"fleet-count","count":4}}"#,
        r#"{"device":"a","source":{"kind":"tray-inventory","probe":"p","dpu":"x"}}"#,
    ] {
        assert!(serde_json::from_str::<PresenceClaim>(bad).is_err(), "{bad}");
    }
}
