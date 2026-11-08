//! The verifier release's role unit, account and directories (SEAM-19 §3.2, §3.4, §3.5, §3.7, §3.9; WP-D3-17 task 0).
//! The CT-DEP number is assigned by the SEAM-19 owner in the docs PR; until then the test carries no number.
//!
//! The oracle is the three shipped files read against the SEAM-19 rules, never a list of what this change edited:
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

/// The unit runs as the signer's own account, never root, and that account is exactly the sysusers `u` line; the
/// release declares no worker account until a unit uses it.
#[test]
fn ct_dep_verifier_role_unit_runs_as_nvstx_verifier_matching_its_sysusers_line() {
    let unit = unit_lines(&read("systemd/nv-stx-verifier.service"));
    let user = service_value(&unit, "User");
    let group = service_value(&unit, "Group");
    // DENY: root in any spelling, or no account at all
    assert!(!matches!(user, "" | "root" | "0"), "User={user}");
    assert!(!matches!(group, "" | "root" | "0"), "Group={group}");
    assert_eq!((user, group), ("nvstx-verifier", "nvstx-verifier"));
    assert!(
        !unit.iter().any(|(_, k, _)| k == "DynamicUser"),
        "DynamicUser would replace the declared account"
    );

    let users = fragment_rows(&read("sysusers.d/nv-stx-verifier.conf"));
    let u: Vec<&Vec<String>> = users.iter().filter(|r| r[0] == "u").collect();
    assert_eq!(u.len(), 1, "exactly one account in this slice");
    assert_eq!(
        u[0].as_slice(),
        [
            "u",
            "nvstx-verifier",
            "-",
            "nv-stx admission verifier",
            "/var/lib/nv-stx/verifier",
            "-"
        ],
        "the account the unit runs as, with a system-allocated id and home /var/lib/nv-stx/verifier"
    );
    // DENY: an account no unit uses is surface with no purpose (the worker account comes with its own unit)
    assert!(
        users
            .iter()
            .all(|r| r[0] == "u" && r[1] != "nvstx-verifier-worker"),
        "no group, membership or worker lines: {users:?}"
    );
}

/// The §3.5 hardening of a key-holding role, and budgets only in the preset drop-in.
#[test]
fn ct_dep_verifier_role_unit_is_hardened_and_carries_no_budget() {
    let unit = unit_lines(&read("systemd/nv-stx-verifier.service"));
    for (key, want) in [
        ("Type", "simple"),
        ("Slice", "nvstx-mgmt.slice"),
        ("NoNewPrivileges", "yes"),
        ("CapabilityBoundingSet", ""),
        ("ProtectSystem", "strict"),
        ("RestrictAddressFamilies", "AF_UNIX AF_INET AF_INET6"),
        ("LimitCORE", "0"),
        ("IPAccounting", "yes"),
        ("RestartPreventExitStatus", "64 69 78"),
    ] {
        assert_eq!(service_value(&unit, key), want, "[Service] {key}");
    }
    // the signing keys are the serve --dir, inside a write path; nothing else is passed a secret
    let exec = service_value(&unit, "ExecStart");
    assert!(
        exec.starts_with("/var/lib/nv-stx/roles/verifier/active/bin/nv-stx-verifier serve "),
        "{exec}"
    );
    assert!(
        exec.contains("--dir /var/lib/nv-stx/verifier/signer "),
        "{exec}"
    );
    // DENY: no capability is granted, no address rule or port in the unit (SEAM-12's), and no budget (the preset's)
    for key in [
        "AmbientCapabilities",
        "IPAddressAllow",
        "IPAddressDeny",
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
    // a start that keeps failing stops after a bounded number of tries, never an endless restart loop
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

/// An environment file controls code loading (`LD_PRELOAD`), so no non-root account may be able to write it: it lives
/// in root's `/etc/nv-stx/`, never under a write path of the unit, a directory the release creates for a non-root
/// owner or group, a sysusers home, or the agent's `/var/lib/nv-stx/services/` (SEAM-19 §3.9: `nvstx-agent`-owned).
#[test]
fn ct_dep_verifier_role_unit_environment_files_are_root_only() {
    let unit = unit_lines(&read("systemd/nv-stx-verifier.service"));
    let env_files: Vec<String> = unit
        .iter()
        .filter(|(s, k, _)| s == "Service" && k == "EnvironmentFile")
        .map(|(_, _, v)| v.trim_start_matches('-').to_owned())
        .collect();
    assert!(
        !env_files.is_empty(),
        "the unit reads its node and listen address from an environment file"
    );
    let under =
        |p: &str, dir: &str| p == dir || p.starts_with(&format!("{}/", dir.trim_end_matches('/')));
    let writable_dirs: Vec<String> = {
        let mut v = read_write_paths(&unit);
        for r in fragment_rows(&read("tmpfiles.d/nv-stx-verifier.conf")) {
            // a directory a non-root account owns, or whose non-root group may write it
            let group_writes =
                r[2].len() == 4 && matches!(r[2].as_bytes()[2], b'2' | b'3' | b'6' | b'7');
            if r[3] != "root" || (r[4] != "root" && group_writes) {
                v.push(r[1].clone());
            }
        }
        for r in fragment_rows(&read("sysusers.d/nv-stx-verifier.conf")) {
            if r[0] == "u" && r.get(4).is_some_and(|h| h != "-") {
                v.push(r[4].clone());
            }
        }
        v.push("/var/lib/nv-stx/services".to_owned());
        v
    };
    for f in &env_files {
        // ALLOW: root's configuration tree
        assert!(
            f.starts_with("/etc/nv-stx/"),
            "{f}: an environment file lives in root's /etc/nv-stx/"
        );
        // DENY: under any directory a non-root account can write
        for d in &writable_dirs {
            assert!(
                !under(f, d),
                "{f} is under {d}, which a non-root account can write"
            );
        }
    }
    // the check refuses the path this unit used before (the oracle is not vacuous)
    assert!(
        writable_dirs
            .iter()
            .any(|d| under("/var/lib/nv-stx/services/verifier/serve.env", d))
    );
}

/// Every write path of the unit is created by the release's tmpfiles fragment with the §3.9 owner and mode, under a
/// root-owned parent, and the supervisor directory is the agent's to connect to (§3.7).
#[test]
fn ct_dep_verifier_role_unit_paths_match_tmpfiles() {
    let unit = unit_lines(&read("systemd/nv-stx-verifier.service"));
    let paths = read_write_paths(&unit);
    let dirs: Vec<(String, String, String, String)> =
        fragment_rows(&read("tmpfiles.d/nv-stx-verifier.conf"))
            .into_iter()
            .map(|r| {
                assert_eq!(r[0], "d", "only directories: {r:?}");
                (r[1].clone(), r[2].clone(), r[3].clone(), r[4].clone())
            })
            .collect();
    let want = [
        ("/var/lib/nv-stx/verifier", "0755", "root", "root"),
        (
            "/var/lib/nv-stx/verifier/journal",
            "0700",
            "nvstx-verifier",
            "nvstx-verifier",
        ),
        (
            "/var/lib/nv-stx/verifier/signer",
            "0700",
            "nvstx-verifier",
            "nvstx-verifier",
        ),
        (
            "/run/nv-stx/supervisor/verifier",
            "0750",
            "nvstx-verifier",
            "nvstx-agent",
        ),
    ];
    assert_eq!(
        dirs,
        want.map(|(p, m, u, g)| (p.to_owned(), m.to_owned(), u.to_owned(), g.to_owned()))
            .to_vec()
    );
    assert_eq!(
        paths,
        [
            "/var/lib/nv-stx/verifier/journal",
            "/var/lib/nv-stx/verifier/signer",
            "/run/nv-stx/supervisor/verifier"
        ]
    );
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
    // DENY: the root-owned parent is never writable by the role (only its two children are)
    assert!(!paths.iter().any(|p| p == "/var/lib/nv-stx/verifier"));
}
