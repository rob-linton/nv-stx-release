//! The UCX process-global pins in the role units (S0.9 task 4, WP-M0-09; XO ruling (a) of 20 Nov 2026: the units'
//! `Environment=` is the primary place, the shim only verifies). The processes that may load the NVIDIA shim are
//! `nv-stx-storage` and `nv-stx-lb` (both build CP-015 by default; SEAM-10's consumer table: storage when a profile
//! activates CP-010/011/012/015, the lb for the remote-RDMA profile). Each of their units must set exactly the pins of
//! `native/nvidia-shim/vendor-pins.toml` `[profile.<p>.process_env]`, the table the shim compiles in.
//!
//! The oracle is the vendor-pins file itself, read with the `toml` crate: the units are compared with it, never with a
//! copy kept here. The DENY cases feed the same comparison edited unit texts.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(rel: &str) -> String {
    let p = root().join(rel);
    std::fs::read_to_string(&p)
        .unwrap_or_else(|e| panic!("harness: {} is not readable (NO DATA): {e}", p.display()))
}

const PINS: &str = "native/nvidia-shim/vendor-pins.toml";
const UNITS: [&str; 2] = [
    "packaging/storage/systemd/nv-stx-storage.service",
    "packaging/lb/systemd/nv-stx-lb.service",
];

/// The one live profile's `process_env` table (a profile marked `status = "superseded"` is not live).
fn pinned() -> BTreeMap<String, String> {
    let v: toml::Value = toml::from_str(&read(PINS)).expect("vendor-pins.toml is TOML");
    let profiles = v["profile"].as_table().expect("[profile.*]");
    let live: Vec<_> = profiles
        .iter()
        .filter(|(_, p)| p.get("process_env").is_some())
        .collect();
    assert_eq!(
        live.len(),
        1,
        "exactly one profile carries process_env: {:?}",
        live.iter().map(|(n, _)| n).collect::<Vec<_>>()
    );
    let (name, p) = live[0];
    assert_ne!(
        p.get("status").and_then(toml::Value::as_str),
        Some("superseded"),
        "process_env sits in a superseded profile ({name})"
    );
    let table = p["process_env"].as_table().expect("process_env is a table");
    let pins: BTreeMap<String, String> = table
        .iter()
        .map(|(k, v)| {
            let s = v
                .as_str()
                .unwrap_or_else(|| panic!("{k}: every pin is a string"));
            (k.clone(), s.to_owned())
        })
        .collect();
    assert!(
        pins.len() >= 9,
        "harness: process_env parsed to {} pins (NO DATA)",
        pins.len()
    );
    pins
}

/// Every `[Service]` `Environment=` assignment of a unit text (systemd reads `#`/`;` only at the start of a line),
/// plus whether the unit names an `EnvironmentFile=`, which could override them.
fn unit_environment(text: &str) -> (BTreeMap<String, String>, bool) {
    let mut section = String::new();
    let mut env = BTreeMap::new();
    let mut env_file = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(s) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            s.clone_into(&mut section);
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        match (section.as_str(), k.trim()) {
            ("Service", "Environment") => {
                for word in v.split_whitespace() {
                    let (name, value) = word
                        .split_once('=')
                        .unwrap_or_else(|| panic!("not a NAME=VALUE assignment: {word}"));
                    assert!(
                        !value.contains('"') && !name.contains('"'),
                        "a quoted assignment needs a real parser: {word}"
                    );
                    assert!(
                        env.insert(name.to_owned(), value.to_owned()).is_none(),
                        "{name} assigned twice"
                    );
                }
            }
            (_, "EnvironmentFile") => env_file = true,
            _ => {}
        }
    }
    (env, env_file)
}

/// The UCX_* assignments of a unit compared with the pins: `Ok` only when they are exactly the pins.
fn compare(text: &str, pins: &BTreeMap<String, String>) -> Result<(), String> {
    let (env, env_file) = unit_environment(text);
    if env_file {
        return Err("an EnvironmentFile= could override the pins".to_owned());
    }
    let ucx: BTreeMap<String, String> = env
        .into_iter()
        .filter(|(k, _)| k.starts_with("UCX_"))
        .collect();
    if &ucx == pins {
        Ok(())
    } else {
        Err(format!(
            "unit UCX_* {ucx:?} != vendor-pins process_env {pins:?}"
        ))
    }
}

#[test]
fn ucx_pins_in_the_shim_loading_role_units_equal_vendor_pins_process_env() {
    let pins = pinned();
    for unit in UNITS {
        if let Err(e) = compare(&read(unit), &pins) {
            panic!("{unit}: {e}");
        }
    }
}

/// DENY: a changed value, a missing pin (the empty `UCX_ERROR_SIGNALS=` included), an extra UCX_* setting and an
/// `EnvironmentFile=` each fail the comparison that passes for the shipped units above.
#[test]
fn ucx_pin_drift_in_a_unit_is_refused() {
    let pins = pinned();
    let text = read(UNITS[0]);
    assert!(compare(&text, &pins).is_ok(), "paired positive");
    let edits: [(&str, String); 4] = [
        (
            "a pin with another value",
            text.replace(
                "Environment=UCX_HANDLE_ERRORS=none",
                "Environment=UCX_HANDLE_ERRORS=bt",
            ),
        ),
        (
            "the empty pin left out",
            text.replace("Environment=UCX_ERROR_SIGNALS=\n", ""),
        ),
        (
            "an extra UCX setting",
            text.replace(
                "Environment=UCX_VFS_ENABLE=n",
                "Environment=UCX_VFS_ENABLE=n\nEnvironment=UCX_TLS=tcp",
            ),
        ),
        (
            "an EnvironmentFile=",
            text.replace(
                "[Service]\n",
                "[Service]\nEnvironmentFile=-/etc/nv-stx/ucx.env\n",
            ),
        ),
    ];
    for (what, edited) in edits {
        assert_ne!(edited, text, "harness: the {what} edit did not apply");
        assert!(compare(&edited, &pins).is_err(), "{what} was accepted");
    }
}
