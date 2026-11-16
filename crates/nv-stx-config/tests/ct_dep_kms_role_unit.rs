//! The KMS release's role unit, account and directories (SEAM-19 §3.2, §3.4, §3.5, §3.7, §3.9; WP-D3-14 task 0).
//! The CT-DEP number is assigned by the SEAM-19 owner in the docs PR; until then the test carries no number.
//!
//! The oracle is the three shipped files read against the SEAM-19 rules, never a list of what this change edited:
//! `packaging/kms/systemd/nv-stx-kms.service`, `packaging/kms/sysusers.d/nv-stx-kms.conf` and
//! `packaging/kms/tmpfiles.d/nv-stx-kms.conf`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::path::{Path, PathBuf};

fn kms_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/kms")
}

fn read(rel: &str) -> String {
    let p = kms_dir().join(rel);
    std::fs::read_to_string(&p)
        .unwrap_or_else(|e| panic!("harness: {} is not readable (NO DATA): {e}", p.display()))
}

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

/// The unit runs as the release's own account, never root, and that account is exactly the sysusers `u` line.
#[test]
fn ct_dep_kms_role_unit_runs_as_nvstx_kms_matching_its_sysusers_line() {
    let unit = unit_lines(&read("systemd/nv-stx-kms.service"));
    let user = service_value(&unit, "User");
    let group = service_value(&unit, "Group");
    // DENY: root in any spelling, or no account at all
    assert!(!matches!(user, "" | "root" | "0"), "User={user}");
    assert!(!matches!(group, "" | "root" | "0"), "Group={group}");
    assert_eq!((user, group), ("nvstx-kms", "nvstx-kms"));
    assert!(
        !unit.iter().any(|(_, k, _)| k == "DynamicUser"),
        "DynamicUser would replace the declared account"
    );

    let users = fragment_rows(&read("sysusers.d/nv-stx-kms.conf"));
    let u: Vec<&Vec<String>> = users.iter().filter(|r| r[0] == "u").collect();
    assert_eq!(u.len(), 1, "exactly one account in the KMS release");
    assert_eq!(
        u[0].as_slice(),
        [
            "u",
            "nvstx-kms",
            "-",
            "nv-stx key management service",
            "/var/lib/nv-stx/kms",
            "-"
        ],
        "the account the unit runs as, with a system-allocated id, home /var/lib/nv-stx/kms and no login shell field"
    );
    // DENY: the dev-combined-kms client group and any membership line are not part of the base release
    assert!(
        users.iter().all(|r| r[0] != "g" && r[0] != "m"),
        "no group or membership lines: {users:?}"
    );
}

/// The §3.5 hardening of a key-holding role, and budgets only in the preset drop-in.
#[test]
fn ct_dep_kms_role_unit_is_hardened_and_carries_no_budget() {
    let unit = unit_lines(&read("systemd/nv-stx-kms.service"));
    for (key, want) in [
        ("Type", "notify"),
        ("Slice", "nvstx-kms.slice"),
        ("NoNewPrivileges", "yes"),
        ("CapabilityBoundingSet", ""),
        ("ProtectSystem", "strict"),
        ("LimitCORE", "0"),
        ("IPAccounting", "yes"),
        ("RestartPreventExitStatus", "64 69 78"),
        (
            "ExecStart",
            "/var/lib/nv-stx/roles/kms/active/bin/nv-stx-kms serve --config /var/lib/nv-stx/services/kms/current.json",
        ),
    ] {
        assert_eq!(service_value(&unit, key), want, "[Service] {key}");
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
    // ordering only between roles (INV-DEP-23)
    assert!(
        !unit
            .iter()
            .any(|(_, k, _)| k == "Requires" || k == "BindsTo"),
        "no Requires=/BindsTo="
    );
    // a start that never reaches READY stops after a bounded number of tries, never an endless restart loop
    let unit_section: Vec<(&str, &str)> = unit
        .iter()
        .filter(|(s, k, _)| s == "Unit" && k.starts_with("StartLimit"))
        .map(|(_, k, v)| (k.as_str(), v.as_str()))
        .collect();
    assert_eq!(
        unit_section,
        [("StartLimitIntervalSec", "300"), ("StartLimitBurst", "10")]
    );
}

/// Every write path of the unit is created by the release's tmpfiles fragment with the §3.9 owner and mode, the
/// supervisor directory is the agent's to connect to (§3.7), and the base release holds no development-profile path.
#[test]
fn ct_dep_kms_role_unit_paths_match_tmpfiles_and_hold_no_dev_profile_path() {
    let unit = unit_lines(&read("systemd/nv-stx-kms.service"));
    let paths = read_write_paths(&unit);
    let dirs: Vec<(String, String, String, String)> =
        fragment_rows(&read("tmpfiles.d/nv-stx-kms.conf"))
            .into_iter()
            .map(|r| {
                assert_eq!(r[0], "d", "only directories: {r:?}");
                (r[1].clone(), r[2].clone(), r[3].clone(), r[4].clone())
            })
            .collect();
    // S1.6 part 3: the role's effective-configuration directory (§3.5, §3.10) is the agent's to write and, setgid, the
    // role's group's to read; it is never one of the role's write paths
    let config = (
        "/var/lib/nv-stx/services/kms".to_owned(),
        "2750".to_owned(),
        "nvstx-agent".to_owned(),
        "nvstx-kms".to_owned(),
    );
    assert_eq!(dirs.iter().filter(|d| **d == config).count(), 1, "{dirs:?}");
    assert!(
        !paths.contains(&config.0),
        "the role never writes its config"
    );
    let dirs: Vec<_> = dirs.into_iter().filter(|d| *d != config).collect();
    let want = [
        ("/var/lib/nv-stx/kms", "0700", "nvstx-kms", "nvstx-kms"),
        ("/var/lib/nv-stx/keys/kms", "0700", "nvstx-kms", "nvstx-kms"),
        (
            "/run/nv-stx/supervisor/kms",
            "2750",
            "nvstx-kms",
            "nvstx-agent",
        ),
    ];
    assert_eq!(
        dirs,
        want.map(|(p, m, u, g)| (p.to_owned(), m.to_owned(), u.to_owned(), g.to_owned()))
            .to_vec()
    );
    assert_eq!(paths, want.map(|(p, ..)| p.to_owned()).to_vec());
    // the SEAM-12 Binder chowns the supervisor socket to the agent group, which a non-member may do only when the
    // socket is born with that group (a 0750 supervisor/kms gave SocketGroupDenied): every /run directory whose group
    // is neither the owner's own nor one its sysusers fragment joins it to is setgid
    let joined: Vec<(String, String)> = fragment_rows(&read("sysusers.d/nv-stx-kms.conf"))
        .into_iter()
        .filter(|r| r[0] == "m")
        .map(|r| (r[1].clone(), r[2].clone()))
        .collect();
    for (path, mode, user, group) in &dirs {
        let foreign = group != user && !joined.iter().any(|(u, g)| u == user && g == group);
        if path.starts_with("/run/") && foreign {
            let bits = u32::from_str_radix(mode, 8).expect("an octal mode");
            assert_ne!(
                bits & 0o2000,
                0,
                "{path}: {user} is no member of {group}, so the directory must be setgid (got {mode})"
            );
        }
    }
    // every ReadWritePaths entry without "-" must exist at start, so tmpfiles creates it
    for p in &paths {
        assert!(
            !p.starts_with('-'),
            "{p}: the base unit has no optional path"
        );
        assert!(
            dirs.iter().any(|(d, ..)| d == p),
            "{p} has no tmpfiles line"
        );
    }
    // DENY: the dev-combined-kms state path, the kms.local socket directory and the client group stay out of the base
    let all = format!(
        "{}{}{}",
        read("systemd/nv-stx-kms.service"),
        read("sysusers.d/nv-stx-kms.conf"),
        read("tmpfiles.d/nv-stx-kms.conf")
    );
    let live: String = all
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    for banned in ["/var/lib/nv-stx/dev", "/run/nv-stx/kms", "nvstx-kmsclient"] {
        assert!(!live.contains(banned), "{banned} is dev-combined-kms only");
    }
}

/// An in-place upgrade without a reboot does not re-run tmpfiles, so the previous release's 0750 supervisor directory
/// would stay and kms (which accepts exactly the setgid mode) would not start. The unit's one root step sets the
/// tmpfiles line's mode before each start; nvstx-kms cannot, since chmod(2) clears S_ISGID for a caller outside the
/// file's group. No `-`: a failure stops the start. DENY: no other `Exec*=` line runs with full privileges.
#[test]
fn ct_dep_kms_role_unit_sets_its_supervisor_dir_mode_as_root_before_each_start() {
    let unit = unit_lines(&read("systemd/nv-stx-kms.service"));
    let dir = "/run/nv-stx/supervisor/kms";
    let mode = fragment_rows(&read("tmpfiles.d/nv-stx-kms.conf"))
        .into_iter()
        .find(|r| r[1] == dir)
        .map(|r| r[2].clone())
        .expect("a tmpfiles line for the supervisor directory");
    assert_eq!(mode, "2750", "the supervisor directory is setgid");
    assert_eq!(
        service_value(&unit, "ExecStartPre"),
        format!("+/usr/bin/chmod {mode} {dir}")
    );
    for (s, k, v) in &unit {
        if k.starts_with("Exec") && k != "ExecStartPre" {
            assert!(
                !v.trim_start_matches(['-', '@', ':'])
                    .starts_with(['+', '!']),
                "[{s}] {k}={v} runs privileged"
            );
        }
    }
}
