//! The TiKV and PD role units, their account and directories (SEAM-19 §3.2, §3.4, §3.5, §3.9; OQ-D0-17 (B) slice 2).
//! As the KMS and lb releases' tests, the CT-DEP number is assigned by the SEAM-19 owner in the docs PR; until then the
//! test has none.
//!
//! The oracle is the shipped files read against the SEAM-19 rules: the account and the slice of each unit are read from
//! the seam document's own process table (§3.2) and slice tree (§3.5), never from a list this change wrote. The files
//! are `packaging/meta/systemd/nv-stx-{tikv,pd}.service`, `packaging/meta/sysusers.d/nv-stx-tikv.conf` and
//! `packaging/meta/tmpfiles.d/nv-stx-meta.conf`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::path::{Path, PathBuf};

const SEAM19: &str =
    include_str!("../../../PLANS/architecture/seams/SEAM-19-deployment-runtime.md");

/// (unit, role directory, entrypoint, data directory, config file).
const UNITS: [(&str, &str, &str, &str, &str); 2] = [
    (
        "nv-stx-tikv.service",
        "metadata-tikv",
        "tikv-server",
        "/var/lib/nv-stx/tikv",
        "tikv.toml",
    ),
    (
        "nv-stx-pd.service",
        "metadata-pd",
        "pd-server",
        "/var/lib/nv-stx/pd",
        "pd.toml",
    ),
];

fn meta_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/meta")
}

fn read(rel: &str) -> String {
    let p = meta_dir().join(rel);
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

/// The account of `unit` in SEAM-19 §3.2's process table: the cell after the one naming the unit.
fn seam_account(unit: &str) -> String {
    let cell = format!("`{unit}`");
    let rows: Vec<Vec<&str>> = SEAM19
        .lines()
        .filter(|l| l.starts_with('|'))
        .map(|l| l.split('|').map(str::trim).collect::<Vec<_>>())
        .filter(|c| c.get(3) == Some(&cell.as_str()))
        .collect();
    let [row] = rows.as_slice() else {
        panic!(
            "harness: SEAM-19 §3.2 has {} process rows for {unit} (NO DATA)",
            rows.len()
        );
    };
    row[4].trim_matches('`').to_owned()
}

/// The slice whose §3.5 tree line lists `stem` (`nv-stx-tikv`).
fn seam_slice(stem: &str) -> String {
    let lines: Vec<&str> = SEAM19
        .lines()
        .filter(|l| l.contains("├─") || l.contains("└─"))
        .filter(|l| {
            l.split_whitespace()
                .skip(2)
                .any(|w| w.trim_end_matches(',') == stem)
        })
        .collect();
    let [line] = lines.as_slice() else {
        panic!(
            "harness: SEAM-19 §3.5 lists {stem} under {} slices (NO DATA)",
            lines.len()
        );
    };
    line.split_whitespace()
        .find(|w| w.ends_with(".slice"))
        .expect("a slice name")
        .to_owned()
}

/// TPR first install: the shipped sysusers fragment is the one `nv-stx-helper`'s InstallRelease applies from each
/// member's release, so it passes the helper's grammar (`parse_role_sysusers`) under both members' compiled
/// `ROLE_ACCOUNTS` rows: the seam's account, no membership, no group created. DENY: it is refused under the storage
/// row (another account), so the rows and the file stay in step.
#[test]
fn tpr_the_shipped_sysusers_fragment_passes_both_member_rows() {
    use nv_stx_config::core_layout::{parse_role_sysusers, role_account};
    let bytes = read("sysusers.d/nv-stx-tikv.conf");
    for (unit, ..) in UNITS {
        let row = role_account(unit).unwrap_or_else(|| panic!("{unit}: no ROLE_ACCOUNTS row"));
        assert_eq!(row.account, seam_account(unit), "{unit}");
        assert!(row.member_of.is_empty() && row.creates.is_empty(), "{unit}");
        let (account, created) = parse_role_sysusers(bytes.as_bytes(), row).unwrap();
        assert_eq!(account.name, seam_account(unit));
        assert!(account.groups.is_empty() && created.is_empty(), "{unit}");
    }
    let storage = role_account("nv-stx-storage.service").unwrap();
    assert!(parse_role_sysusers(bytes.as_bytes(), storage).is_err());
}

/// Each unit runs as the account and in the slice SEAM-19 names for it (§3.2 table, §3.5 tree), never root, and that
/// account is exactly the sysusers fragment's one `u` line, with a system-allocated id and no group or membership.
#[test]
fn ct_dep_meta_role_units_run_as_the_seam_account_in_the_seam_slice() {
    let users = fragment_rows(&read("sysusers.d/nv-stx-tikv.conf"));
    let u: Vec<&Vec<String>> = users.iter().filter(|r| r[0] == "u").collect();
    assert_eq!(u.len(), 1, "exactly one account for TiKV and PD: {users:?}");
    assert_eq!(u[0][2], "-", "a system-allocated id");
    // DENY: no group and no membership lines (the account joins nothing)
    assert!(users.iter().all(|r| r[0] == "u"), "{users:?}");
    for (unit, ..) in UNITS {
        let lines = unit_lines(&read(&format!("systemd/{unit}")));
        let want = seam_account(unit);
        let user = service_value(&lines, "User");
        let group = service_value(&lines, "Group");
        // DENY: root in any spelling, or no account at all
        assert!(!matches!(user, "" | "root" | "0"), "{unit}: User={user}");
        assert_eq!((user, group), (want.as_str(), want.as_str()), "{unit}");
        assert_eq!(u[0][1], want, "{unit}: the sysusers account");
        assert!(
            !lines.iter().any(|(_, k, _)| k == "DynamicUser"),
            "{unit}: DynamicUser would replace the declared account"
        );
        let stem = unit.trim_end_matches(".service");
        assert_eq!(
            service_value(&lines, "Slice"),
            seam_slice(stem),
            "{unit}: the §3.5 slice"
        );
    }
    // non-vacuous: the oracle reads what the brief cites (SEAM-19 lines 136-137 and 395)
    assert_eq!(seam_account("nv-stx-pd.service"), "nvstx-tikv");
    assert_eq!(seam_slice("nv-stx-pd"), "nvstx-meta.slice");
}

/// The §3.5 role-unit rules: the kms unit's hardening, no capability, no core dumps, IP accounting, budgets only in the
/// preset drop-in, ordering only between roles, enabled only by the helper after activation (one
/// `WantedBy=multi-user.target`), and the ExecStart below the role's admitted release.
#[test]
fn ct_dep_meta_role_units_are_hardened_role_units_without_a_budget() {
    for (unit, role, entrypoint, _, config) in UNITS {
        let lines = unit_lines(&read(&format!("systemd/{unit}")));
        for (key, want) in [
            ("Type", "simple"),
            ("NoNewPrivileges", "yes"),
            ("CapabilityBoundingSet", ""),
            ("ProtectSystem", "strict"),
            ("ProtectHome", "yes"),
            ("PrivateTmp", "yes"),
            ("PrivateDevices", "yes"),
            ("ProtectKernelTunables", "yes"),
            ("ProtectKernelModules", "yes"),
            ("ProtectControlGroups", "yes"),
            ("RestrictNamespaces", "yes"),
            ("RestrictAddressFamilies", "AF_UNIX AF_INET AF_INET6"),
            ("LockPersonality", "yes"),
            ("MemoryDenyWriteExecute", "yes"),
            ("SystemCallArchitectures", "native"),
            ("SystemCallFilter", "@system-service"),
            ("UMask", "0077"),
            ("LimitCORE", "0"),
            ("IPAccounting", "yes"),
            ("Restart", "on-failure"),
            ("OOMScoreAdjust", "1000"),
        ] {
            assert_eq!(service_value(&lines, key), want, "{unit}: [Service] {key}");
        }
        // the release's entrypoint below roles/<role>/active (the helper's ROLE_UNITS row reads the same path), and the
        // role's rendered configuration below services/<role>/
        assert_eq!(
            service_value(&lines, "ExecStart"),
            format!(
                "/var/lib/nv-stx/roles/{role}/active/bin/{entrypoint} --config /var/lib/nv-stx/services/{role}/{config}"
            ),
            "{unit}"
        );
        // DENY: no capability is ever granted, and nothing runs privileged
        assert!(
            !lines.iter().any(|(_, k, _)| k == "AmbientCapabilities"),
            "{unit}: no ambient capability"
        );
        for (s, k, v) in &lines {
            if k.starts_with("Exec") {
                assert!(
                    !v.trim_start_matches(['-', '@', ':'])
                        .starts_with(['+', '!']),
                    "{unit}: [{s}] {k}={v} runs privileged"
                );
            }
        }
        // DENY: no budget in the unit (it comes from 50-nv-stx-preset.conf, §3.5)
        for key in [
            "AllowedCPUs",
            "CPUAffinity",
            "CPUQuota",
            "MemoryHigh",
            "MemoryMax",
            "LimitMEMLOCK",
            "LimitNOFILE",
            "TasksMax",
            "IOWeight",
            "Delegate",
        ] {
            assert!(
                !lines.iter().any(|(_, k, _)| k == key),
                "{unit}: {key} must not be set in the base unit"
            );
        }
        // DENY: ordering only between roles (INV-DEP-23)
        for key in ["Requires", "BindsTo", "Wants", "Requisite"] {
            assert!(
                !lines.iter().any(|(_, k, _)| k == key),
                "{unit}: {key}= between roles"
            );
        }
        // TPR first install (XO ruling of 24 November 2026: the member returns after a reboot): the [Install] section
        // is exactly one WantedBy=multi-user.target, read only by the helper's enable after the role's generation is
        // activated; DENY any other install key (Alias=, Also=, RequiredBy=, DefaultInstance=) or target
        let install: Vec<(&str, &str)> = lines
            .iter()
            .filter(|(s, ..)| s == "Install")
            .map(|(_, k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            install,
            [("WantedBy", "multi-user.target")],
            "{unit}: the [Install] section"
        );
        // the unit keeps the reason it is installed disabled: enabled only by the helper after its activation
        let text = read(&format!("systemd/{unit}"));
        let prose = text
            .lines()
            .filter_map(|l| l.strip_prefix("# "))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            prose.contains("enabled only by the helper after its generation is activated"),
            "{unit}: the installed-disabled comment"
        );
        let start_limits: Vec<(&str, &str)> = lines
            .iter()
            .filter(|(s, k, _)| s == "Unit" && k.starts_with("StartLimit"))
            .map(|(_, k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            start_limits,
            [("StartLimitIntervalSec", "300"), ("StartLimitBurst", "10")],
            "{unit}"
        );
    }
}

/// Every write path of each unit is its data directory, created by the tmpfiles fragment `nvstx-tikv` 0700 (§3.9); the
/// key directory and each role's configuration directory exist with their §3.9 owner and mode, and neither is a write
/// path.
#[test]
fn ct_dep_meta_role_units_paths_match_tmpfiles() {
    let dirs: Vec<(String, String, String, String)> =
        fragment_rows(&read("tmpfiles.d/nv-stx-meta.conf"))
            .into_iter()
            .map(|r| {
                assert_eq!(r[0], "d", "only directories: {r:?}");
                (r[1].clone(), r[2].clone(), r[3].clone(), r[4].clone())
            })
            .collect();
    let row = |p: &str, m: &str, u: &str, g: &str| {
        (p.to_owned(), m.to_owned(), u.to_owned(), g.to_owned())
    };
    let mut want = vec![];
    for (unit, role, _, data, _) in UNITS {
        let lines = unit_lines(&read(&format!("systemd/{unit}")));
        assert_eq!(service_value(&lines, "ReadWritePaths"), data, "{unit}");
        want.push(row(data, "0700", "nvstx-tikv", "nvstx-tikv"));
        let config = format!("/var/lib/nv-stx/services/{role}");
        assert!(
            dirs.contains(&row(&config, "2750", "nvstx-agent", "nvstx-tikv")),
            "{unit}: {config} is the agent's to write and the role's group's to read: {dirs:?}"
        );
    }
    want.push(row(
        "/var/lib/nv-stx/keys/tikv",
        "0700",
        "nvstx-tikv",
        "nvstx-tikv",
    ));
    for w in &want {
        assert!(dirs.contains(w), "{w:?} missing: {dirs:?}");
    }
    assert_eq!(dirs.len(), want.len() + 2, "nothing else: {dirs:?}");
}
