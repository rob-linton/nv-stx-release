//! The provider service template `packaging/core/systemd/nv-stx-provider@.service` (S1.18 slice 2b; the SEAM-19
//! owner's rulings "2b: provider unit hardening" and "2b ruling" of 8 November 2026, citing SEAM-16 1.0-08). Since the
//! merge with main the shipped template is #1805's (ruling of the SEAM-19 co-owner, 10 November 2026: main's
//! template wins; it fails closed by having no `ExecStart=`, which only the helper-rendered drop-in supplies). The
//! template is read from the shipped file and parsed into `(section, key, value)` assignments; the oracle is the line
//! list written out below from the seam text (SEAM-19 §3.5, §3.9), the 2b ruling and the template's header comment,
//! never a list derived from the file.
//!
//! - PRESERVE: each required line is present exactly once, in its section, with the exact value.
//! - DENY: no `ExecStart`, `User`, `Group`, `PrivatePIDs`, `RestrictAddressFamilies` or `ReadWritePaths` key in any
//!   section, no widening of the empty capability sets, and no `[Install]` section.
//! - FAIL CLOSED: the template carries no `ExecStart=`, `User=` or `Group=`, so an instance with no rendered drop-in
//!   cannot load and never runs as root.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::path::Path;

/// The required `[Unit]` lines, `(key, exact value)`. The template's header: "activated by
/// nv-stx-provider@<instance>.socket"; SEAM-19 §3.5's socket sketch: "nv-stx-provider@<instance>.service is
/// socket-activated from this unit".
const REQUIRED_UNIT: [(&str, &str); 2] = [
    ("Requires", "nv-stx-provider@%i.socket"),
    ("After", "nv-stx-provider@%i.socket"),
];

/// The required `[Service]` lines, `(key, exact value)`, each with its source.
const REQUIRED: [(&str, &str); 7] = [
    // the 2b ruling: SCM_CREDENTIALS proves the uid only without CAP_SETUID (SEAM-16 1.0-08)
    ("NoNewPrivileges", "yes"),
    // the 2b ruling: empty capability sets (SEAM-16 1.0-08); §3.5 storage sketch "empty: ... no capability"
    ("CapabilityBoundingSet", ""),
    ("AmbientCapabilities", ""),
    // the 2b ruling: no new namespaces (the pid proof holds only in the owning user namespace, SEAM-16 1.0-08)
    ("RestrictNamespaces", "yes"),
    // the slice tree of SEAM-19 §3.5: "nvstx-prov.slice  nv-stx-provider@*.service"
    ("Slice", "nvstx-prov.slice"),
    // the supervision rule "IP accounting" of SEAM-19 §3.5 (INV-DEP-67): every nv-stx .service
    ("IPAccounting", "yes"),
    // per SEAM-19 §3.5, a unit that cannot start for a usage, platform or configuration reason exits 64/69/78 and stays
    // failed with no restart loop (supervision rules; exit codes; every role sketch's RestartPreventExitStatus)
    ("RestartPreventExitStatus", "64 69 78"),
];

/// Keys the template must never carry. `ExecStart`, `User` and `Group` come only from the helper-rendered drop-in
/// (template header; §3.2 account rule: the instance name is not the account name); `PrivatePIDs` is ruled out (2b
/// ruling); `RestrictAddressFamilies` (CP-020 binds TCP and UDP) and `ReadWritePaths` (per instance) are excluded by
/// the template's header.
const FORBIDDEN: [&str; 6] = [
    "ExecStart",
    "User",
    "Group",
    "PrivatePIDs",
    "RestrictAddressFamilies",
    "ReadWritePaths",
];

/// The keys whose absence leaves an instance without a command or an account: systemd.service(5) requires exactly one
/// `ExecStart=` unless `Type=oneshot`, so with none the unit cannot load; without `User=` it would run as root, which
/// is why the template must never be loadable on its own.
const DROPIN_ONLY: [&str; 3] = ["ExecStart", "User", "Group"];

/// The only sections the template may have (no `[Install]`: SEAM-19 §3.5 supervision rule "Role and provider units
/// are not enabled at boot", OD-DEP-05; the template's header).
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

fn require_once(
    assignments: &[(String, String, String)],
    section: &str,
    key: &str,
    value: &str,
    v: &mut Vec<String>,
) {
    let hits: Vec<_> = assignments.iter().filter(|(_, k, _)| k == key).collect();
    match hits.as_slice() {
        [(s, _, got)] if s == section && got == value => {}
        [] => v.push(format!("{key}={value} is missing")),
        [(s, _, got)] => v.push(format!(
            "{key}={got} in [{s}], want {key}={value} in [{section}]"
        )),
        _ => v.push(format!("{key} is set {} times", hits.len())),
    }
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
    for (key, value) in REQUIRED_UNIT {
        require_once(&assignments, "Unit", key, value, &mut v);
    }
    for (key, value) in REQUIRED {
        require_once(&assignments, "Service", key, value, &mut v);
    }
    for (s, k, _) in &assignments {
        if FORBIDDEN.contains(&k.as_str()) {
            v.push(format!("{k} in [{s}] is forbidden"));
        }
        // no capability widening: only the two required empty sets may name a capability key
        let cap_key = k.contains("Capabilit");
        if cap_key && !["CapabilityBoundingSet", "AmbientCapabilities"].contains(&k.as_str()) {
            v.push(format!("{k} in [{s}] widens the capability sets"));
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

/// The template carries no `ExecStart=`, `User=` or `Group=`, so an instance with no rendered drop-in cannot load:
/// systemd.service(5) admits a service without `ExecStart=` only for `Type=oneshot`, so the template is not a oneshot
/// either. Fail closed: such an instance never runs, and in particular never runs as root.
#[test]
fn an_instance_without_its_rendered_drop_in_cannot_load() {
    let (_, assignments) = parse(&template());
    let present: Vec<_> = assignments
        .iter()
        .filter(|(_, k, _)| DROPIN_ONLY.contains(&k.as_str()))
        .collect();
    assert!(present.is_empty(), "{present:?}");
    let oneshot: Vec<_> = assignments
        .iter()
        .filter(|(s, k, val)| s == "Service" && k == "Type" && val == "oneshot")
        .collect();
    assert!(oneshot.is_empty(), "{oneshot:?}");
}

/// The socket template `nv-stx-provider@.socket` unlinks its socket file when stopped (`RemoveOnStop=yes` once, in
/// `[Socket]`; systemd.socket(5)). Without it a stopped unit leaves the file in `/run`, the agent's dial is refused
/// with ECONNREFUSED in place of "no socket", and its owed Start was never re-issued (S2.2 5d-b-1, fsp01 11 November
/// 2026). A text without the line, or with `RemoveOnStop=no`, is caught.
#[test]
fn the_socket_template_removes_its_socket_file_on_stop() {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../packaging/core/systemd/nv-stx-provider@.socket");
    let text = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    let check = |t: &str| {
        let (_, assignments) = parse(t);
        let mut v = Vec::new();
        require_once(&assignments, "Socket", "RemoveOnStop", "yes", &mut v);
        v
    };
    let v = check(&text);
    assert!(v.is_empty(), "{v:#?}");
    // falsification: the check is not vacuous
    assert!(!check(&text.replace("RemoveOnStop=yes\n", "")).is_empty());
    assert!(!check(&text.replace("RemoveOnStop=yes", "RemoveOnStop=no")).is_empty());
}

/// Falsification: each mutation of the shipped text turns the check red, so the passing tests are not vacuous.
#[test]
fn every_mutation_of_the_template_is_caught() {
    let good = template();
    assert!(violations(&good).is_empty());
    let mutants: Vec<(&str, String)> = vec![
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
            "ExecStart in [Unit]",
            good.replace("[Unit]\n", "[Unit]\nExecStart=/bin/true\n"),
        ),
        (
            "PrivatePIDs",
            good.replace("[Service]\n", "[Service]\nPrivatePIDs=yes\n"),
        ),
        (
            "RestrictAddressFamilies",
            good.replace(
                "[Service]\n",
                "[Service]\nRestrictAddressFamilies=AF_UNIX\n",
            ),
        ),
        (
            "ReadWritePaths",
            good.replace("[Service]\n", "[Service]\nReadWritePaths=/var/lib/nv-stx\n"),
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
            "a second capability line",
            good.replace(
                "CapabilityBoundingSet=\n",
                "CapabilityBoundingSet=\nCapabilityBoundingSet=CAP_NET_ADMIN\n",
            ),
        ),
        (
            "another capability key",
            good.replace(
                "AmbientCapabilities=\n",
                "AmbientCapabilities=\nCapabilities=cap_sys_admin+ep\n",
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
        (
            "a restart on a configuration failure",
            good.replace(
                "RestartPreventExitStatus=64 69 78\n",
                "RestartPreventExitStatus=64 69\n",
            ),
        ),
        (
            "no socket requirement",
            good.replace("Requires=nv-stx-provider@%i.socket\n", ""),
        ),
        (
            "no socket ordering",
            good.replace("After=nv-stx-provider@%i.socket\n", ""),
        ),
        (
            "another socket",
            good.replace(
                "Requires=nv-stx-provider@%i.socket\n",
                "Requires=nv-stx-provider-mgmt@%i.socket\n",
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

/// The drop-in-only rule is caught on its own as well: a template that gains any of `ExecStart=`, `User=` or `Group=`
/// fails `an_instance_without_its_rendered_drop_in_cannot_load`'s predicate, and so does `Type=oneshot`.
#[test]
fn the_cannot_load_check_catches_each_mutation() {
    let good = template();
    let cannot_load = |text: &str| {
        let (_, a) = parse(text);
        !a.iter().any(|(s, k, val)| {
            DROPIN_ONLY.contains(&k.as_str()) || (s == "Service" && k == "Type" && val == "oneshot")
        })
    };
    assert!(cannot_load(&good));
    for line in [
        "ExecStart=/bin/true",
        "User=root",
        "Group=root",
        "Type=oneshot",
    ] {
        let text = good.replace("[Service]\n", &format!("[Service]\n{line}\n"));
        assert_ne!(text, good, "{line}: the mutation did not apply");
        assert!(!cannot_load(&text), "{line} was not caught");
    }
}
