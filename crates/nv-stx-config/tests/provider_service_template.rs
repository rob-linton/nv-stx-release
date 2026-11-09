//! The provider service template `packaging/core/systemd/nv-stx-provider@.service` (S1.18 slice 2b; the SEAM-19
//! owner's rulings "2b: provider unit hardening" and "2b ruling" of 8 November 2026, citing SEAM-16 1.0-08). The
//! template is read from the shipped file and parsed into `(section, key, value)` assignments; the oracle is the
//! ruling's line list, written out below, never a list derived from the file.
//!
//! - PRESERVE: each required line is present exactly once, in `[Service]`, with the exact value.
//! - DENY: no `ExecStart`, `User`, `Group` or `PrivatePIDs` key in any section, and no `[Install]` section.
//! - FAIL CLOSED (review MED-2): the template has no `User=`, so an instance started without the helper's per-instance
//!   drop-in would run as root. `[Unit]` carries exactly one `AssertPathExists=` naming that drop-in, so such a start
//!   fails instead.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::path::Path;

/// The helper's drop-in layout (`services/nv-stx-agent/src/bin/nv-stx-helper/unit_control.rs`: `UNIT_DIR_REL`,
/// `DROPIN`, `CP023_SERVICE`, and `write_dropin`, which writes `<UNIT_DIR_REL>/<unit>.d/<DROPIN>`). Those constants
/// are `pub(crate)` in the `nv-stx-helper` binary of nv-stx-agent, which this L1 crate cannot depend on (SEAM-01
/// layering), so they are restated here as literals; a change to either side must change both.
const HELPER_UNIT_DIR_REL: &str = "usr/local/lib/systemd/system";
const HELPER_DROPIN: &str = "50-nv-stx.conf";
const HELPER_CP023_SERVICE: &str = "nv-stx-provider@cp-023.service";

/// The required `[Unit]` line, `(key, exact value)`, written out as the oracle (never derived from the file).
const REQUIRED_UNIT: (&str, &str) = (
    "AssertPathExists",
    "/usr/local/lib/systemd/system/nv-stx-provider@%i.service.d/50-nv-stx.conf",
);

/// The ruling's required `[Service]` lines, `(key, exact value)`.
const REQUIRED: [(&str, &str); 6] = [
    ("NoNewPrivileges", "yes"),
    ("CapabilityBoundingSet", ""),
    ("AmbientCapabilities", ""),
    ("RestrictNamespaces", "yes"),
    ("Slice", "nvstx-prov.slice"),
    ("IPAccounting", "yes"),
];

/// Keys the template must never carry: the per-instance drop-in owns the first three, and `PrivatePIDs` is ruled out.
const FORBIDDEN: [&str; 4] = ["ExecStart", "User", "Group", "PrivatePIDs"];

/// The only sections the template may have.
const SECTIONS: [&str; 2] = ["Unit", "Service"];

fn template() -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../packaging/core/systemd/nv-stx-provider@.service");
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// A unit file as `(sections in order, assignments)`. systemd reads `#` or `;` only at the start of a line, and
/// section names and keys are case-sensitive. A line that is neither a section, a comment nor `key=value` panics,
/// so the parser never skips text it does not understand.
fn parse(text: &str) -> (Vec<String>, Vec<(String, String, String)>) {
    let mut sections = Vec::new();
    let mut assignments = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(s) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            sections.push(s.to_owned());
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .unwrap_or_else(|| panic!("not a section, comment or key=value: {raw:?}"));
        let section = sections
            .last()
            .unwrap_or_else(|| panic!("an assignment before any section: {raw:?}"));
        assignments.push((
            section.clone(),
            key.trim().to_owned(),
            value.trim().to_owned(),
        ));
    }
    (sections, assignments)
}

fn violations(text: &str) -> Vec<String> {
    let (sections, assignments) = parse(text);
    let mut v = Vec::new();
    for s in &sections {
        if !SECTIONS.contains(&s.as_str()) {
            v.push(format!("section [{s}] is not allowed"));
        }
    }
    for want in SECTIONS {
        if sections.iter().filter(|s| *s == want).count() != 1 {
            v.push(format!("section [{want}] is not present exactly once"));
        }
    }
    for (key, value) in REQUIRED {
        let hits: Vec<_> = assignments.iter().filter(|(_, k, _)| k == key).collect();
        match hits.as_slice() {
            [(s, _, got)] if s == "Service" && got == value => {}
            [] => v.push(format!("{key}={value} is missing")),
            [(s, _, got)] => v.push(format!(
                "{key}={got} in [{s}], want {key}={value} in [Service]"
            )),
            _ => v.push(format!("{key} is set {} times", hits.len())),
        }
    }
    let (key, value) = REQUIRED_UNIT;
    let hits: Vec<_> = assignments.iter().filter(|(_, k, _)| k == key).collect();
    match hits.as_slice() {
        [(s, _, got)] if s == "Unit" && got == value => {}
        [] => v.push(format!("{key}={value} is missing")),
        [(s, _, got)] => v.push(format!(
            "{key}={got} in [{s}], want {key}={value} in [Unit]"
        )),
        _ => v.push(format!("{key} is set {} times", hits.len())),
    }
    for (s, k, _) in &assignments {
        if FORBIDDEN.contains(&k.as_str()) {
            v.push(format!("{k} in [{s}] is forbidden"));
        }
    }
    v
}

#[test]
fn the_template_carries_every_ruled_line_and_nothing_forbidden() {
    let v = violations(&template());
    assert!(v.is_empty(), "{v:#?}");
}

#[test]
fn the_template_has_no_install_section() {
    let (sections, _) = parse(&template());
    assert!(!sections.iter().any(|s| s == "Install"), "{sections:?}");
    assert_eq!(sections, ["Unit", "Service"]);
}

/// The asserted path is the one the helper writes: its unit directory, `<unit>.d/`, its drop-in name, with the
/// template's instance specifier; and for the one instance the helper serves today (cp-023) it expands to the exact
/// path `write_dropin` produces for `CP023_SERVICE`.
#[test]
fn the_unit_asserts_the_helpers_dropin_path() {
    let (sections, assignments) = parse(&template());
    assert_eq!(sections, ["Unit", "Service"]);
    let (key, value) = REQUIRED_UNIT;
    let got: Vec<_> = assignments
        .iter()
        .filter(|(s, k, _)| s == "Unit" && k == key)
        .map(|(_, _, v)| v.as_str())
        .collect();
    assert_eq!(got, [value], "exactly one {key}= in [Unit]");
    assert_eq!(
        value,
        format!("/{HELPER_UNIT_DIR_REL}/nv-stx-provider@%i.service.d/{HELPER_DROPIN}")
    );
    assert_eq!(
        value.replace("%i", "cp-023"),
        format!("/{HELPER_UNIT_DIR_REL}/{HELPER_CP023_SERVICE}.d/{HELPER_DROPIN}")
    );
}

/// Falsification: each mutation of the shipped text turns the check red, so the passing tests are not vacuous.
#[test]
fn every_mutation_of_the_template_is_caught() {
    let good = template();
    assert!(violations(&good).is_empty());
    let assert_line = format!("{}={}\n", REQUIRED_UNIT.0, REQUIRED_UNIT.1);
    assert!(good.contains(&assert_line));
    let mutants: Vec<(&str, String)> = vec![
        ("no drop-in assertion", good.replace(&assert_line, "")),
        (
            "the drop-in assertion in [Service]",
            good.replace(&assert_line, "")
                .replace("[Service]\n", &format!("[Service]\n{assert_line}")),
        ),
        (
            "a soft condition instead of an assertion",
            good.replace(&assert_line, &assert_line.replace("Assert", "Condition")),
        ),
        (
            "another drop-in name",
            good.replace(&assert_line, &assert_line.replace("50-nv-stx", "60-nv-stx")),
        ),
        (
            "a negated assertion",
            good.replace(&assert_line, &assert_line.replace("=/", "=!/")),
        ),
        (
            "an [Install] section",
            format!("{good}\n[Install]\nWantedBy=multi-user.target\n"),
        ),
        (
            "ExecStart",
            good.replace("[Service]\n", "[Service]\nExecStart=/bin/true\n"),
        ),
        (
            "User",
            good.replace("[Service]\n", "[Service]\nUser=nvstx-cp023\n"),
        ),
        (
            "Group",
            good.replace("[Service]\n", "[Service]\nGroup=nvstx-cp023\n"),
        ),
        (
            "PrivatePIDs",
            good.replace("[Service]\n", "[Service]\nPrivatePIDs=yes\n"),
        ),
        (
            "a capability",
            good.replace(
                "CapabilityBoundingSet=\n",
                "CapabilityBoundingSet=CAP_SETUID\n",
            ),
        ),
        (
            "an ambient capability",
            good.replace(
                "AmbientCapabilities=\n",
                "AmbientCapabilities=CAP_SYS_ADMIN\n",
            ),
        ),
        (
            "user namespaces only",
            good.replace("RestrictNamespaces=yes\n", "RestrictNamespaces=~user\n"),
        ),
        (
            "NoNewPrivileges off",
            good.replace("NoNewPrivileges=yes\n", "NoNewPrivileges=no\n"),
        ),
        (
            "another slice",
            good.replace("Slice=nvstx-prov.slice\n", "Slice=nvstx-core.slice\n"),
        ),
        ("no IPAccounting", good.replace("IPAccounting=yes\n", "")),
        (
            "a line in [Unit]",
            good.replace("IPAccounting=yes\n", "")
                .replace("[Unit]\n", "[Unit]\nIPAccounting=yes\n"),
        ),
        (
            "a duplicate line",
            good.replace(
                "Slice=nvstx-prov.slice\n",
                "Slice=nvstx-prov.slice\nSlice=nvstx-prov.slice\n",
            ),
        ),
    ];
    for (what, text) in mutants {
        assert_ne!(text, good, "{what}: the mutation did not apply");
        let caught = violations(&text);
        let install = parse(&text).0.iter().any(|s| s == "Install");
        assert!(!caught.is_empty() || install, "{what} was not caught");
    }
}
