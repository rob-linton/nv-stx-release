//! The supervision profile `nv-stx.supervision-profile.v1` (SEAM-19 §3.22, INV-DEP-37), the input of CT-DEP-81's
//! `core disable` busy check.
//!
//! - PRESERVE: the shipped `packaging/core/share/supervision-profile.json` parses, and its `role_units` equal the
//!   SEAM-19 §3.22 (0.30) list transcribed by hand below, worker templates included; templates expand to `@*` globs.
//! - DENY: another or a missing schema, an unknown key at the top level and in `core`, a mistyped value, a unit that
//!   is not an nv-stx `.service`/`.socket` name (an instance, a foreign unit, a timer), a template as the core unit,
//!   a duplicate, too large, not JSON.
//!
//! The fixture is read at run time from `CARGO_MANIFEST_DIR`, never through an out-of-package `include_str!`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use nv_stx_config::supervision::{
    MAX_PROFILE_BYTES, ProfileError, SCHEMA, SupervisionProfile, is_template, unit_glob,
};
use serde_json::{Value, json};

fn shipped_text() -> String {
    let path = format!(
        "{}/../../packaging/core/share/supervision-profile.json",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("harness: {path} is unreadable (NO DATA): {e}"))
}

fn shipped() -> Value {
    serde_json::from_str(&shipped_text()).expect("harness: the shipped profile is JSON")
}

fn parse(v: &Value) -> Result<SupervisionProfile, ProfileError> {
    SupervisionProfile::parse(serde_json::to_vec(v).unwrap().as_slice())
}

/// SEAM-19 §3.22 (0.30), `role_units`, transcribed by hand.
const SEAM_ROLE_UNITS: [&str; 12] = [
    "nv-stx-lb.service",
    "nv-stx-storage.service",
    "nv-stx-kms.service",
    "nv-stx-verifier.service",
    "nv-stx-tikv.service",
    "nv-stx-pd.service",
    "nv-stx-provider@.service",
    "nv-stx-provider@.socket",
    "nv-stx-provider-mgmt@.socket",
    "nv-stx-frontend.service",
    "nvstx-worker@.service",
    "nvstx-lbworker@.service",
];

#[test]
fn ct_dep_81_supervision_profile_shipped_parses_with_the_seam_role_units() {
    let profile =
        SupervisionProfile::parse(shipped_text().as_bytes()).expect("the shipped profile parses");
    assert_eq!(profile.schema, SCHEMA);
    assert_eq!(profile.role_units(), SEAM_ROLE_UNITS);
    assert_eq!(profile.core.unit, "nv-stx-agent.service");
    assert_eq!(
        profile.core.executable,
        "/usr/lib/nv-stx/core/bin/nv-stx-agent"
    );
    assert_eq!(profile.core.user, "nvstx-agent");
    assert_eq!(
        profile.core.readiness.local_socket,
        "/run/nv-stx/agent/mgmt.sock"
    );
    assert_eq!(profile.core.readiness.run_as, "root");
    assert_eq!(
        profile.core.restart,
        ["systemctl", "restart", "nv-stx-agent.service"]
    );
    assert_eq!(
        (
            profile.core.start_limit.interval_s,
            profile.core.start_limit.burst
        ),
        (300, 10)
    );
    assert_eq!(
        profile.state_file,
        "/var/lib/nv-stx/agent/supervision-state.json"
    );
    assert_eq!(profile.forbidden.len(), 4);
}

#[test]
fn ct_dep_81_supervision_profile_templates_expand_to_globs() {
    assert_eq!(unit_glob("nvstx-worker@.service"), "nvstx-worker@*.service");
    assert_eq!(
        unit_glob("nv-stx-provider@.socket"),
        "nv-stx-provider@*.socket"
    );
    assert_eq!(unit_glob("nv-stx-lb.service"), "nv-stx-lb.service");
    assert!(is_template("nvstx-lbworker@.service") && !is_template("nv-stx-lb.service"));
    let profile = SupervisionProfile::parse(shipped_text().as_bytes()).unwrap();
    let globs = profile.role_unit_globs();
    assert_eq!(globs.len(), SEAM_ROLE_UNITS.len());
    assert!(globs.contains(&"nvstx-worker@*.service".to_owned()));
    assert!(globs.contains(&"nvstx-lbworker@*.service".to_owned()));
    assert!(globs.contains(&"nv-stx-provider-mgmt@*.socket".to_owned()));
    assert!(globs.iter().all(|g| !g.contains("@.")));
}

#[test]
fn ct_dep_81_supervision_profile_refuses_another_schema() {
    assert!(parse(&shipped()).is_ok());
    let mut v = shipped();
    v["schema"] = json!("nv-stx.supervision-profile.v2");
    assert_eq!(
        parse(&v).unwrap_err(),
        ProfileError::UnsupportedSchema {
            found: Some("nv-stx.supervision-profile.v2".into())
        }
    );
    v.as_object_mut().unwrap().remove("schema");
    assert_eq!(
        parse(&v).unwrap_err(),
        ProfileError::UnsupportedSchema { found: None }
    );
}

#[test]
fn ct_dep_81_supervision_profile_refuses_unknown_and_mistyped_keys() {
    assert!(parse(&shipped()).is_ok());
    let mut v = shipped();
    v["extra"] = json!(true);
    assert_eq!(parse(&v).unwrap_err(), ProfileError::Shape);
    let mut v = shipped();
    v["core"]["extra"] = json!(1);
    assert_eq!(parse(&v).unwrap_err(), ProfileError::Shape);
    let mut v = shipped();
    v["core"]["start_limit"]["burst"] = json!(-1);
    assert_eq!(parse(&v).unwrap_err(), ProfileError::Shape);
    let mut v = shipped();
    v.as_object_mut().unwrap().remove("role_units");
    assert_eq!(parse(&v).unwrap_err(), ProfileError::Shape);
}

#[test]
fn ct_dep_81_supervision_profile_refuses_bad_unit_names() {
    assert!(parse(&shipped()).is_ok());
    for bad in [
        "nvstx-worker@1000000.service",
        "sshd.service",
        "nv-stx-x.timer",
        "nv-stx-a@b@.service",
        "",
    ] {
        let mut v = shipped();
        v["role_units"].as_array_mut().unwrap().push(json!(bad));
        assert_eq!(
            parse(&v).unwrap_err(),
            ProfileError::UnitName { at: "role_units" },
            "{bad}"
        );
    }
    let mut v = shipped();
    v["core"]["unit"] = json!("nv-stx-agent@.service");
    assert_eq!(
        parse(&v).unwrap_err(),
        ProfileError::UnitName { at: "core.unit" }
    );
    let mut v = shipped();
    v["core"]["logs"]["journald_unit"] = json!("systemd-journald.service");
    assert_eq!(
        parse(&v).unwrap_err(),
        ProfileError::UnitName {
            at: "core.logs.journald_unit"
        }
    );
}

#[test]
fn ct_dep_81_supervision_profile_refuses_a_duplicate_too_large_and_not_json() {
    let mut v = shipped();
    v["role_units"]
        .as_array_mut()
        .unwrap()
        .push(json!("nvstx-worker@.service"));
    assert_eq!(parse(&v).unwrap_err(), ProfileError::DuplicateUnit);
    let mut big = shipped_text().into_bytes();
    big.resize(usize::try_from(MAX_PROFILE_BYTES).unwrap() + 1, b' ');
    assert_eq!(
        SupervisionProfile::parse(&big).unwrap_err(),
        ProfileError::TooLarge
    );
    big.truncate(usize::try_from(MAX_PROFILE_BYTES).unwrap());
    assert!(
        SupervisionProfile::parse(&big).is_ok(),
        "trailing whitespace up to the bound is accepted"
    );
    assert_eq!(
        SupervisionProfile::parse(b"{").unwrap_err(),
        ProfileError::Syntax
    );
}
