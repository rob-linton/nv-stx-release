//! CT-DEP-83: IP accounting on every shipped core unit (SEAM-19 §3.5, INV-DEP-67). Every `.service`, `.socket` and
//! `.slice` file under `packaging/core/systemd/`, `packaging/console/systemd/` and `packaging/verifier/systemd/` sets `IPAccounting=yes` exactly once, in its own type section
//! (`[Service]`, `[Socket]`, `[Slice]`), and no `.path` or `.timer` unit names it: those units have no cgroup. The
//! oracle is the file text read against that unit-type rule, never a list of the files this change edited. A unit
//! type the rule does not name fails the test, so a new kind of unit gets a decision rather than a silent pass.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::path::{Path, PathBuf};

fn unit_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/core/systemd")
}

/// The console package's units (WP-D3-29 task 8); its slices are the core's files.
fn console_unit_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/console/systemd")
}

/// The sorted unit file names in `dir`.
fn unit_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("harness: {} is not readable (NO DATA): {e}", dir.display()))
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// Every rule violation among the units in `dir`.
fn violations(dir: &Path, names: &[String]) -> Vec<String> {
    names
        .iter()
        .filter_map(|n| check(n, &std::fs::read_to_string(dir.join(n)).unwrap()).err())
        .collect()
}

/// The section a unit type's `IPAccounting=` belongs in, or `None` for a type without a cgroup.
fn accounting_section(name: &str) -> Option<&'static str> {
    match name.rsplit_once('.').map(|(_, ext)| ext) {
        Some("service") => Some("Service"),
        Some("socket") => Some("Socket"),
        Some("slice") => Some("Slice"),
        Some("path" | "timer") => None,
        _ => panic!("{name}: a unit type the CT-DEP-83 rule does not name"),
    }
}

/// Every `IPAccounting` assignment in a unit as `(section, value)`. systemd reads a `#` or `;` only at the start of a
/// line, and section names and keys are case-sensitive.
fn ip_accounting_lines(text: &str) -> Vec<(String, String)> {
    let mut section = String::new();
    let mut found = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(s) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = s.to_owned();
            continue;
        }
        if let Some((key, value)) = line.split_once('=')
            && key.trim() == "IPAccounting"
        {
            found.push((section.clone(), value.trim().to_owned()));
        }
    }
    found
}

/// The rule for one unit; `Err` names what is wrong.
fn check(name: &str, text: &str) -> Result<(), String> {
    let lines = ip_accounting_lines(text);
    match accounting_section(name) {
        Some(want) => match lines.as_slice() {
            [(s, v)] if s == want && v == "yes" => Ok(()),
            [] => Err(format!("{name}: no IPAccounting=yes")),
            [(s, v)] => Err(format!(
                "{name}: IPAccounting={v} in [{s}], want yes in [{want}]"
            )),
            _ => Err(format!("{name}: IPAccounting is set {} times", lines.len())),
        },
        None if lines.is_empty() => Ok(()),
        None => Err(format!(
            "{name}: a unit without a cgroup names IPAccounting"
        )),
    }
}

#[test]
fn ct_dep_83_every_core_service_and_slice_accounts_ip() {
    let names = unit_names(&unit_dir());
    let count = |ext: &str| names.iter().filter(|n| n.ends_with(ext)).count();
    // Non-vacuity: the core ships the agent, the helper and the updater, their two path units and nine slices.
    assert!(
        count(".service") >= 3 && count(".slice") >= 9 && count(".path") >= 2,
        "harness: the core unit set is not the one shipped (NO DATA): {names:?}"
    );
    let bad = violations(&unit_dir(), &names);
    assert!(bad.is_empty(), "{bad:#?}");
}

/// The same rule over the console package's own units (packaging/console/systemd).
#[test]
fn ct_dep_83_every_console_unit_accounts_ip() {
    let names = unit_names(&console_unit_dir());
    // Non-vacuity: the console package ships nv-stx-console.service.
    assert!(
        names.iter().any(|n| n == "nv-stx-console.service"),
        "harness: the console unit set is not the one shipped (NO DATA): {names:?}"
    );
    let bad = violations(&console_unit_dir(), &names);
    assert!(bad.is_empty(), "{bad:#?}");
}

/// The same rule over the verifier release's units (packaging/verifier/systemd; S5.4 P2).
#[test]
fn ct_dep_83_every_verifier_unit_accounts_ip() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/verifier/systemd");
    let names = unit_names(&dir);
    // Non-vacuity: the verifier release ships nv-stx-verifier.service.
    assert!(
        names.iter().any(|n| n == "nv-stx-verifier.service"),
        "harness: the verifier unit set is not the one shipped (NO DATA): {names:?}"
    );
    let bad = violations(&dir, &names);
    assert!(bad.is_empty(), "{bad:#?}");
}

/// The rule refuses each way a unit can get it wrong (the mutants M1-M4 of the plan, as fixtures).
#[test]
fn ct_dep_83_the_rule_refuses_each_wrong_unit() {
    let ok_slice = "[Unit]\nDescription=x\n\n[Slice]\nIPAccounting=yes\n";
    let ok_service = "[Unit]\nDescription=x\n[Service]\nType=oneshot\nIPAccounting=yes\n";
    // PRESERVE: the shipped forms pass, and a path unit without the key passes.
    assert_eq!(check("nvstx.slice", ok_slice), Ok(()));
    assert_eq!(check("nv-stx-agent.service", ok_service), Ok(()));
    assert_eq!(
        check(
            "nv-stx-x.socket",
            "[Socket]\nListenStream=/run/x\nIPAccounting=yes\n"
        ),
        Ok(())
    );
    assert_eq!(
        check("nv-stx-helper.path", "[Path]\nPathExistsGlob=/run/x/*\n"),
        Ok(())
    );
    // DENY: missing (M1), misspelt (M2), in [Unit] (M3), on a path unit (M4), off, set twice, commented out.
    for (name, text) in [
        ("nvstx.slice", "[Unit]\nDescription=x\n"),
        ("nvstx.slice", "[Slice]\nIPAcounting=yes\n"),
        ("nvstx.slice", "[Unit]\nIPAccounting=yes\n"),
        (
            "nv-stx-helper.path",
            "[Path]\nPathExistsGlob=/run/x/*\nIPAccounting=yes\n",
        ),
        ("nv-stx-agent.service", "[Service]\nIPAccounting=no\n"),
        (
            "nv-stx-agent.service",
            "[Service]\nIPAccounting=yes\nIPAccounting=yes\n",
        ),
        ("nv-stx-agent.service", "[Service]\n# IPAccounting=yes\n"),
    ] {
        assert!(check(name, text).is_err(), "{name} accepted:\n{text}");
    }
}

#[test]
#[should_panic(expected = "a unit type the CT-DEP-83 rule does not name")]
fn ct_dep_83_an_unknown_unit_type_needs_a_decision() {
    let _ = check("nv-stx-x.mount", "[Mount]\nWhat=/dev/x\n");
}
