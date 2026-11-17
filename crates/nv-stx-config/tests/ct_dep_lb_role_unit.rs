//! The lb role's unit, account and directories (SEAM-19 §3.2, §3.4, §3.5, §3.7, §3.9; S1.23 lb ungating). As the KMS
//! release's test, the CT-DEP number is assigned by the SEAM-19 owner in the docs PR; until then the test has none.
//!
//! The oracle is the three shipped files read against the SEAM-19 rules and the §3.5 lb sketch, never a list of what
//! this change edited: `packaging/lb/systemd/nv-stx-lb.service`, `packaging/lb/sysusers.d/nv-stx-lb.conf` and
//! `packaging/lb/tmpfiles.d/nv-stx-lb.conf`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::path::{Path, PathBuf};

fn lb_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/lb")
}

fn read(rel: &str) -> String {
    let p = lb_dir().join(rel);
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

/// DENY (P8 review L5): no system-call filter and no clock protection. `SystemCallFilter=@system-service` and
/// `ProtectClock=yes` both filter systemd's `@clock` set, which holds `adjtimex(2)`, the lb's one read-only source of
/// qualified time per request (SEAM-06 OD-LK-25 widened): either would make every S3 request 503. PRESERVE: the rest
/// of the §3.5 hardening stays.
#[test]
fn ct_dep_lb_role_unit_keeps_adjtimex_reachable() {
    let unit = unit_lines(&read("systemd/nv-stx-lb.service"));
    for key in ["SystemCallFilter", "ProtectClock"] {
        assert!(
            !unit.iter().any(|(_, k, _)| k == key),
            "{key} filters @clock (adjtimex): every lb request would be 503"
        );
    }
    for (key, want) in [
        ("NoNewPrivileges", "yes"),
        ("ProtectSystem", "strict"),
        ("PrivateDevices", "yes"),
        ("SystemCallArchitectures", "native"),
        ("MemoryDenyWriteExecute", "yes"),
        ("RestrictAddressFamilies", "AF_UNIX AF_INET AF_INET6"),
    ] {
        assert_eq!(service_value(&unit, key), want, "[Service] {key}");
    }
}

/// The unit runs as the release's own account, never root, and that account is exactly the sysusers `u` line.
#[test]
fn ct_dep_lb_role_unit_runs_as_nvstx_lb_matching_its_sysusers_line() {
    let unit = unit_lines(&read("systemd/nv-stx-lb.service"));
    let user = service_value(&unit, "User");
    let group = service_value(&unit, "Group");
    // DENY: root in any spelling, or no account at all
    assert!(!matches!(user, "" | "root" | "0"), "User={user}");
    assert!(!matches!(group, "" | "root" | "0"), "Group={group}");
    assert_eq!((user, group), ("nvstx-lb", "nvstx-lb"));
    assert!(
        !unit.iter().any(|(_, k, _)| k == "DynamicUser"),
        "DynamicUser would replace the declared account"
    );
    let users = fragment_rows(&read("sysusers.d/nv-stx-lb.conf"));
    let u: Vec<&Vec<String>> = users.iter().filter(|r| r[0] == "u").collect();
    assert_eq!(u.len(), 1, "exactly one account in the lb release");
    assert_eq!(u[0][1], "nvstx-lb", "the account the unit runs as");
    assert_eq!(u[0][2], "-", "a system-allocated id");
    // DENY: the optional groups (nvstx-kmsclient, nvstx-telemetry) are not part of the base release; no group lines
    assert!(
        users.iter().all(|r| r[0] != "g"),
        "no group lines: {users:?}"
    );
    // WP-D3-17 L2a (review H1): exactly one membership, nvstx-svcadmit (the core's group of agent.svcadmit.local), so
    // the lb can fetch its admission decision from the agent; any other membership is refused
    let m: Vec<&Vec<String>> = users.iter().filter(|r| r[0] == "m").collect();
    assert_eq!(m.len(), 1, "one membership line: {users:?}");
    assert_eq!(
        (m[0][1].as_str(), m[0][2].as_str()),
        ("nvstx-lb", "nvstx-svcadmit")
    );
}

/// The §3.5 role-unit rules and the lb sketch's lines; budgets only in the preset drop-in; one capability.
#[test]
fn ct_dep_lb_role_unit_is_the_sketch_and_carries_no_budget() {
    let unit = unit_lines(&read("systemd/nv-stx-lb.service"));
    for (key, want) in [
        ("Type", "notify"),
        ("NotifyAccess", "main"),
        ("Slice", "nvstx-data.slice"),
        ("CapabilityBoundingSet", "CAP_NET_BIND_SERVICE"),
        ("AmbientCapabilities", "CAP_NET_BIND_SERVICE"),
        ("LimitCORE", "0"),
        ("IPAccounting", "yes"),
        ("Restart", "on-failure"),
        ("RestartPreventExitStatus", "64 69 78"),
        (
            "ExecStart",
            "/var/lib/nv-stx/roles/lb/active/bin/nv-stx-lb --config /var/lib/nv-stx/services/lb/current.json",
        ),
    ] {
        assert_eq!(service_value(&unit, key), want, "[Service] {key}");
    }
    // DENY: 75 (no session, an unsynchronised clock at start) must stay restartable
    assert!(
        !service_value(&unit, "RestartPreventExitStatus")
            .split_whitespace()
            .any(|s| s == "75"),
        "75 is a temporary failure"
    );
    // DENY: no budget in the unit (it comes from 50-nv-stx-preset.conf, §3.5)
    for key in [
        "AllowedCPUs",
        "CPUAffinity",
        "MemoryHigh",
        "MemoryMax",
        "LimitMEMLOCK",
        "TasksMax",
        "IOWeight",
        "Delegate",
    ] {
        assert!(
            !unit.iter().any(|(_, k, _)| k == key),
            "{key} must not be set in the base unit"
        );
    }
    // ordering only between roles (INV-DEP-23): no BindsTo=, and the one Requires= names the lb release's own worker
    // slot records oneshot (S2.7, the SEAM-19 owner's ruling of 10 November 2026), which it is also ordered after
    assert!(!unit.iter().any(|(_, k, _)| k == "BindsTo"), "no BindsTo=");
    let requires: Vec<&str> = unit
        .iter()
        .filter(|(_, k, _)| k == "Requires")
        .flat_map(|(_, _, v)| v.split_whitespace())
        .collect();
    assert_eq!(
        requires,
        ["nv-stx-lbworker-slots.service"],
        "no Requires= on another role"
    );
    assert!(
        unit.iter().any(|(s, k, v)| s == "Unit"
            && k == "After"
            && v.split_whitespace()
                .any(|u| u == "nv-stx-lbworker-slots.service")),
        "ordered after its records oneshot"
    );
    let start_limits: Vec<(&str, &str)> = unit
        .iter()
        .filter(|(s, k, _)| s == "Unit" && k.starts_with("StartLimit"))
        .map(|(_, k, v)| (k.as_str(), v.as_str()))
        .collect();
    assert_eq!(
        start_limits,
        [("StartLimitIntervalSec", "300"), ("StartLimitBurst", "10")]
    );
    assert_eq!(
        service_value(&unit, "RestartSec"),
        "30",
        "[Service] RestartSec"
    );
    // the burst of exit-75 starts (an unsynchronised clock) spans the whole interval, so NTP has that long to
    // synchronise before the start limit stops the unit
    let secs = |v: &str| -> u64 {
        v.parse()
            .unwrap_or_else(|_| panic!("{v} is not a plain number of seconds"))
    };
    let restart = secs(service_value(&unit, "RestartSec"));
    let burst = secs(start_limits[1].1);
    let interval = secs(start_limits[0].1);
    assert!(
        restart.checked_mul(burst).is_some_and(|t| t >= interval),
        "RestartSec x StartLimitBurst ({restart} x {burst}) is shorter than StartLimitIntervalSec ({interval})"
    );
}

/// Every write path of the unit is created by the release's tmpfiles fragment with the §3.9 owner and mode, and the
/// supervisor directory is the agent's to connect to (§3.7).
#[test]
fn ct_dep_lb_role_unit_paths_match_tmpfiles() {
    let unit = unit_lines(&read("systemd/nv-stx-lb.service"));
    let paths: Vec<String> = unit
        .iter()
        .filter(|(s, k, _)| s == "Service" && k == "ReadWritePaths")
        .flat_map(|(_, _, v)| v.split_whitespace().map(str::to_owned))
        .collect();
    let dirs: Vec<(String, String, String, String)> =
        fragment_rows(&read("tmpfiles.d/nv-stx-lb.conf"))
            .into_iter()
            .map(|r| {
                assert_eq!(r[0], "d", "only directories: {r:?}");
                (r[1].clone(), r[2].clone(), r[3].clone(), r[4].clone())
            })
            .collect();
    // S1.6 part 3: the role's effective-configuration directory (§3.5, §3.10) is the agent's to write and, setgid, the
    // role's group's to read; it is never one of the role's write paths
    let config = (
        "/var/lib/nv-stx/services/lb".to_owned(),
        "2750".to_owned(),
        "nvstx-agent".to_owned(),
        "nvstx-lb".to_owned(),
    );
    assert_eq!(dirs.iter().filter(|d| **d == config).count(), 1, "{dirs:?}");
    assert!(
        !paths.contains(&config.0),
        "the role never writes its config"
    );
    let dirs: Vec<_> = dirs.into_iter().filter(|d| *d != config).collect();
    let want = [
        // S1.23 P11: the catalog floor file's directory (`[metadata] catalog_floor`)
        ("/var/lib/nv-stx/lb", "0700", "nvstx-lb", "nvstx-lb"),
        ("/var/lib/nv-stx/keys/lb", "0700", "nvstx-lb", "nvstx-lb"),
        (
            "/var/lib/nv-stx/producers/nvstx-lb",
            "0700",
            "nvstx-lb",
            "nvstx-lb",
        ),
        // S4.22 slice 1b (ruling R11): setgid, as storage's supervisor directory
        (
            "/run/nv-stx/supervisor/lb",
            "2750",
            "nvstx-lb",
            "nvstx-agent",
        ),
        // S2.7 (SEAM-16 §12.2 R-21): the lb's per-slot worker broker sockets
        ("/run/nv-stx/lbworkers", "0711", "nvstx-lb", "nvstx-lb"),
    ];
    assert_eq!(
        dirs,
        want.map(|(p, m, u, g)| (p.to_owned(), m.to_owned(), u.to_owned(), g.to_owned()))
            .to_vec()
    );
    assert_eq!(paths, want.map(|(p, ..)| p.to_owned()).to_vec());
    // the SEAM-12 Binder chowns the supervisor socket to the agent group, which a non-member may do only when the
    // socket is born with that group (storage's and kms's 0750 supervisor directories gave SocketGroupDenied): every
    // /run directory whose group is neither the owner's own nor one its sysusers fragment joins it to is setgid
    let joined: Vec<(String, String)> = fragment_rows(&read("sysusers.d/nv-stx-lb.conf"))
        .into_iter()
        .filter(|r| r[0] == "m")
        .map(|r| (r[1].clone(), r[2].clone()))
        .collect();
    let mut checked = 0;
    for (path, mode, user, group) in &dirs {
        let foreign = group != user && !joined.iter().any(|(u, g)| u == user && g == group);
        if path.starts_with("/run/") && foreign {
            checked += 1;
            let bits = u32::from_str_radix(mode, 8).expect("an octal mode");
            assert_ne!(
                bits & 0o2000,
                0,
                "{path}: {user} is no member of {group}, so the directory must be setgid (got {mode})"
            );
        }
    }
    assert_eq!(checked, 1, "non-vacuous: supervisor/lb is checked");
    // DENY: storage's socket directory is storage's (its release tmpfiles), never created or written by the lb
    let live: String = format!(
        "{}{}",
        read("systemd/nv-stx-lb.service"),
        read("tmpfiles.d/nv-stx-lb.conf")
    )
    .lines()
    .filter(|l| !l.trim_start().starts_with('#'))
    .collect::<Vec<_>>()
    .join("\n");
    assert!(
        !live.contains("/run/nv-stx/storage"),
        "the storage socket directory is storage's"
    );
}

/// An in-place upgrade without a reboot does not re-run tmpfiles, so the previous release's 0750 supervisor directory
/// would stay. The unit's one root step sets the tmpfiles line's mode before each start; nvstx-lb cannot, since
/// chmod(2) clears S_ISGID for a caller outside the file's group. No `-`: a failure stops the start. DENY: no other
/// `Exec*=` line runs with full privileges.
#[test]
fn ct_dep_lb_role_unit_sets_its_supervisor_dir_mode_as_root_before_each_start() {
    let unit = unit_lines(&read("systemd/nv-stx-lb.service"));
    let dir = "/run/nv-stx/supervisor/lb";
    let mode = fragment_rows(&read("tmpfiles.d/nv-stx-lb.conf"))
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

/// S4.22 (the lb an activated role; the SEAM-19 co-owner's condition (c)): a direct `systemctl start` of an lb that no
/// helper launch bound to an `active` `RoleActivation` record fails. The unit asserts, once and in `[Unit]`, the root
/// 0600 launch file the helper's lb row writes only for such a launch (`/run/nv-stx/helper/launch/<env_file>`, tmpfs,
/// removed by a role Stop; the helper's own test pins the same path against its row). DENY: a `Condition*=` would skip
/// the start silently, and an optional `-` path or any other path would let a direct start through.
#[test]
fn ct_dep_lb_role_unit_asserts_the_helper_launch_file() {
    let unit = unit_lines(&read("systemd/nv-stx-lb.service"));
    let asserts: Vec<(&str, &str)> = unit
        .iter()
        .filter(|(_, k, _)| k == "AssertPathExists")
        .map(|(s, _, v)| (s.as_str(), v.as_str()))
        .collect();
    assert_eq!(
        asserts,
        [("Unit", "/run/nv-stx/helper/launch/nv-stx-lb.service.env")],
        "one [Unit] AssertPathExists= naming the helper's lb launch file"
    );
    assert!(
        !unit
            .iter()
            .any(|(_, k, v)| k.starts_with("Condition") && v.contains("/run/nv-stx/helper")),
        "a condition skips the start silently instead of failing it"
    );
}
