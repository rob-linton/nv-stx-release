//! The verifier release's role unit, accounts and directories (SEAM-19 §3.2, §3.4, §3.5, §3.9; S5.4 P2, WP-D4-04
//! task 1), modelled on `ct_dep_kms_role_unit.rs`. The CT-DEP number of the unit half is CT-DEP-44's (placement); the
//! own-card refusal is `services/nv-stx-verifier`'s.
//!
//! The oracle is the three shipped files read against the SEAM-19 rules (§3.4 rows `nvstx-verifier` and
//! `nvstx-verifier-worker`, §3.5 slice tree, §3.9 `verifier/` rows), never a list of what this change edited:
//! `packaging/verifier/systemd/nv-stx-verifier.service`, `packaging/verifier/sysusers.d/nv-stx-verifier.conf` and
//! `packaging/verifier/tmpfiles.d/nv-stx-verifier.conf`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::path::{Path, PathBuf};

fn verifier_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/verifier")
}

fn read(rel: &str) -> String {
    let p = verifier_dir().join(rel);
    std::fs::read_to_string(&p)
        .unwrap_or_else(|e| panic!("harness: {} is not readable (NO DATA): {e}", p.display()))
}

const UNIT: &str = "systemd/nv-stx-verifier.service";
const SYSUSERS: &str = "sysusers.d/nv-stx-verifier.conf";
const TMPFILES: &str = "tmpfiles.d/nv-stx-verifier.conf";
const SIGNER: &str = "nvstx-verifier";
const WORKER: &str = "nvstx-verifier-worker";

/// Every `(section, key, value)` assignment of a unit; systemd reads `#` and `;` only at the start of a line.
fn unit_lines(text: &str) -> Vec<(String, String, String)> {
    let mut section = String::new();
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(s) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = s.to_owned();
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .unwrap_or_else(|| panic!("not a key=value line: {line}"));
        out.push((section.clone(), k.trim().to_owned(), v.trim().to_owned()));
    }
    out
}

/// The single `[Service]` value of `key`; a repeated or missing key fails.
fn service_value<'a>(lines: &'a [(String, String, String)], key: &str) -> &'a str {
    let found: Vec<&str> = lines
        .iter()
        .filter(|(s, k, _)| s == "Service" && k == key)
        .map(|(_, _, v)| v.as_str())
        .collect();
    match found.as_slice() {
        [v] => v,
        _ => panic!("[Service] {key} set {} times, want once", found.len()),
    }
}

fn read_write_paths(lines: &[(String, String, String)]) -> Vec<String> {
    lines
        .iter()
        .filter(|(s, k, _)| s == "Service" && k == "ReadWritePaths")
        .flat_map(|(_, _, v)| v.split_whitespace().map(str::to_owned))
        .collect()
}

/// Non-comment lines of a sysusers or tmpfiles fragment, split on whitespace (sysusers GECOS quoted as one field).
fn fragment_rows(text: &str) -> Vec<Vec<String>> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let mut fields = Vec::new();
            let mut rest = l;
            while !rest.is_empty() {
                rest = rest.trim_start();
                if let Some(q) = rest.strip_prefix('"') {
                    let (f, r) = q.split_once('"').expect("closing quote");
                    fields.push(f.to_owned());
                    rest = r;
                } else {
                    let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
                    fields.push(rest[..end].to_owned());
                    rest = &rest[end..];
                }
            }
            fields
        })
        .collect()
}

/// The tmpfiles fragment's `d` rows as `(path, mode, user, group)`.
fn tmpfiles_dirs() -> Vec<(String, String, String, String)> {
    fragment_rows(&read(TMPFILES))
        .into_iter()
        .map(|r| {
            assert_eq!(r[0], "d", "only directories: {r:?}");
            (r[1].clone(), r[2].clone(), r[3].clone(), r[4].clone())
        })
        .collect()
}

/// The unit runs as the signer account, never root, and that account is the sysusers line SEAM-19 §3.4 names.
#[test]
fn ct_dep_verifier_role_unit_runs_as_nvstx_verifier_matching_its_sysusers_line() {
    let unit = unit_lines(&read(UNIT));
    let user = service_value(&unit, "User");
    let group = service_value(&unit, "Group");
    // DENY: root in any spelling, the worker's account, or no account at all
    assert!(!matches!(user, "" | "root" | "0" | WORKER), "User={user}");
    assert!(
        !matches!(group, "" | "root" | "0" | WORKER),
        "Group={group}"
    );
    assert_eq!((user, group), (SIGNER, SIGNER));
    assert!(
        !unit.iter().any(|(_, k, _)| k == "DynamicUser"),
        "DynamicUser would replace the declared account"
    );
    let users = fragment_rows(&read(SYSUSERS));
    let signer: Vec<&Vec<String>> = users
        .iter()
        .filter(|r| r[0] == "u" && r[1] == SIGNER)
        .collect();
    assert_eq!(
        signer.as_slice(),
        [&vec![
            "u".to_owned(),
            SIGNER.to_owned(),
            "-".to_owned(),
            "nv-stx verifier admission signer".to_owned(),
            "/var/lib/nv-stx/verifier".to_owned(),
            "-".to_owned()
        ]],
        "the signer account, with a system-allocated id, home /var/lib/nv-stx/verifier and no login shell field"
    );
    // DENY: no group or membership line: neither account joins a group (§3.4 rows name none)
    assert!(users.iter().all(|r| r[0] == "u"), "only u lines: {users:?}");
}

/// SEAM-19 §3.4 (L263-L264), SEAM-13 §3.17: the signer and the worker are two accounts that never share a uid, and the
/// worker has no writable state: no home, no tmpfiles row it owns, no write path in the unit, and the unit never runs
/// as it.
#[test]
fn ct_dep_verifier_signer_and_worker_never_share_a_uid_and_the_worker_has_no_writable_state() {
    let users = fragment_rows(&read(SYSUSERS));
    let names: Vec<&str> = users.iter().map(|r| r[1].as_str()).collect();
    assert_eq!(names, [SIGNER, WORKER], "exactly the two §3.4 accounts");
    // DENY: a pinned id would let both lines name one uid; "-" makes systemd-sysusers allocate each its own
    for r in &users {
        assert_eq!(r[2], "-", "{}: a pinned uid ({})", r[1], r[2]);
    }
    let worker = users.iter().find(|r| r[1] == WORKER).unwrap();
    assert_eq!(
        worker.as_slice(),
        ["u", WORKER, "-", "nv-stx verifier worker", "-", "-"],
        "the worker: system-allocated id, no home directory, no shell"
    );
    // DENY: no directory the worker owns or is the group of
    for (path, _, user, group) in tmpfiles_dirs() {
        assert!(
            user != WORKER && group != WORKER,
            "{path} gives the worker a state directory"
        );
    }
    // DENY: every write path of the unit is the signer's own 0700 directory, so the worker uid can write none of them
    let unit = unit_lines(&read(UNIT));
    let dirs = tmpfiles_dirs();
    for p in read_write_paths(&unit) {
        let d = dirs
            .iter()
            .find(|(d, ..)| *d == p)
            .unwrap_or_else(|| panic!("{p} has no tmpfiles line"));
        assert_eq!(
            (d.1.as_str(), d.2.as_str()),
            ("0700", SIGNER),
            "{p} is not the signer's private directory"
        );
    }
    let live: String = read(UNIT)
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !live.contains(WORKER),
        "the unit never names the worker account"
    );
}

/// The §3.5 hardening the role units share, the management slice, and budgets only in the preset drop-in.
#[test]
fn ct_dep_verifier_role_unit_is_hardened_and_carries_no_budget() {
    let unit = unit_lines(&read(UNIT));
    for (key, want) in [
        ("Type", "simple"),
        ("Slice", "nvstx-mgmt.slice"),
        ("NoNewPrivileges", "yes"),
        ("CapabilityBoundingSet", ""),
        ("ProtectSystem", "strict"),
        ("ProtectHome", "yes"),
        ("PrivateTmp", "yes"),
        ("PrivateDevices", "yes"),
        ("RestrictNamespaces", "yes"),
        ("MemoryDenyWriteExecute", "yes"),
        ("SystemCallFilter", "@system-service"),
        ("UMask", "0077"),
        ("LimitCORE", "0"),
        ("IPAccounting", "yes"),
        ("RestartPreventExitStatus", "64 69 78"),
        ("EnvironmentFile", "/etc/nv-stx/verifier/verifier.env"),
    ] {
        assert_eq!(service_value(&unit, key), want, "[Service] {key}");
    }
    // The production serve's flag form, paths under /var/lib/nv-stx/verifier and /etc/nv-stx/verifier only
    let exec = service_value(&unit, "ExecStart");
    let words: Vec<&str> = exec.split_whitespace().collect();
    assert_eq!(
        words[..2],
        [
            "/var/lib/nv-stx/roles/verifier/active/bin/nv-stx-verifier",
            "serve"
        ]
    );
    let flags: Vec<(&str, &str)> = words[2..]
        .chunks(2)
        .map(|c| match c {
            [k, v] => (*k, *v),
            _ => panic!("ExecStart: a flag without a value: {exec}"),
        })
        .collect();
    assert_eq!(
        flags,
        [
            (
                "--tls-chain",
                "/var/lib/nv-stx/verifier/signer/verifier.pem"
            ),
            ("--tls-key", "/var/lib/nv-stx/verifier/signer/verifier.key"),
            ("--member-key", "/var/lib/nv-stx/verifier/signer/member.key"),
            ("--journal-raft", "/var/lib/nv-stx/verifier/journal"),
            ("--associations", "/etc/nv-stx/verifier/associations"),
            ("--node", "${NVSTX_VERIFIER_NODE}"),
            ("--listen", "${NVSTX_VERIFIER_LISTEN}"),
        ]
    );
    // DENY: no development-mode argument (the production serve refuses each, q74 (c))
    for dev in [
        "--dir",
        "--time-source",
        "--device-ttl-ms",
        "--service-ttl-ms",
    ] {
        assert!(!words.contains(&dev), "{dev} is development-only");
    }
    // DENY: no capability is granted, and no budget is set in the unit (it comes from 50-nv-stx-preset.conf, §3.5)
    for key in [
        "AmbientCapabilities",
        "AllowedCPUs",
        "CPUAffinity",
        "MemoryHigh",
        "MemoryMax",
        "LimitMEMLOCK",
        "TasksMax",
        "IOWeight",
    ] {
        assert!(
            !unit.iter().any(|(_, k, _)| k == key),
            "{key} must not be set in the base unit"
        );
    }
    // ordering only between roles (INV-DEP-23), and no [Install]: a preset never enables it (INV-DEP-01)
    assert!(
        !unit
            .iter()
            .any(|(_, k, _)| k == "Requires" || k == "BindsTo"),
        "no Requires=/BindsTo="
    );
    assert!(
        !unit.iter().any(|(s, ..)| s == "Install"),
        "no [Install]: started only where the role is assigned"
    );
    let unit_section: Vec<(&str, &str)> = unit
        .iter()
        .filter(|(s, k, _)| s == "Unit" && k.starts_with("StartLimit"))
        .map(|(_, k, v)| (k.as_str(), v.as_str()))
        .collect();
    assert_eq!(
        unit_section,
        [("StartLimitIntervalSec", "300"), ("StartLimitBurst", "10")]
    );
    // DENY: no Exec*= line runs with full privileges
    for (s, k, v) in &unit {
        if k.starts_with("Exec") {
            assert!(
                !v.trim_start_matches(['-', '@', ':'])
                    .starts_with(['+', '!']),
                "[{s}] {k}={v} runs privileged"
            );
        }
    }
}

/// Every write path of the unit is created by the release's tmpfiles fragment with the §3.9 owner and mode
/// (`verifier/` root:root 0755, `journal/` and `signer/` nvstx-verifier 0700), in that order.
#[test]
fn ct_dep_verifier_role_unit_paths_match_tmpfiles() {
    let unit = unit_lines(&read(UNIT));
    let paths = read_write_paths(&unit);
    let want = [
        ("/var/lib/nv-stx/verifier", "0755", "root", "root"),
        ("/var/lib/nv-stx/verifier/journal", "0700", SIGNER, SIGNER),
        ("/var/lib/nv-stx/verifier/signer", "0700", SIGNER, SIGNER),
    ];
    assert_eq!(
        tmpfiles_dirs(),
        want.map(|(p, m, u, g)| (p.to_owned(), m.to_owned(), u.to_owned(), g.to_owned()))
            .to_vec()
    );
    assert_eq!(
        paths,
        want[1..]
            .iter()
            .map(|(p, ..)| (*p).to_owned())
            .collect::<Vec<_>>()
    );
    for p in &paths {
        assert!(!p.starts_with('-'), "{p}: the unit has no optional path");
    }
    // DENY: the root of verifier/ is never a write path (the worker's no-access rule rests on its children's 0700)
    assert!(!paths.iter().any(|p| p == "/var/lib/nv-stx/verifier"));
}
