//! The storage role's unit, account and directories (SEAM-19 §3.2, §3.4, §3.5, §3.7, §3.9; q115, WP-D0-04 task 6
//! slice 1). As the lb release's test, the CT-DEP number is assigned by the SEAM-19 owner in the docs PR; until then the
//! test has none.
//!
//! The oracles are independent of this change: the §3.5 storage role-unit sketch read from the SEAM-19 document itself,
//! the core's supervision profile (`role_units`), and the release's own sysusers and tmpfiles fragments, against the
//! three shipped files `packaging/storage/systemd/nv-stx-storage.service`, `packaging/storage/sysusers.d/
//! nv-stx-storage.conf` and `packaging/storage/tmpfiles.d/nv-stx-storage.conf`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(rel: &str) -> String {
    let p = root().join(rel);
    std::fs::read_to_string(&p)
        .unwrap_or_else(|e| panic!("harness: {} is not readable (NO DATA): {e}", p.display()))
}

const UNIT: &str = "packaging/storage/systemd/nv-stx-storage.service";
const SYSUSERS: &str = "packaging/storage/sysusers.d/nv-stx-storage.conf";
const TMPFILES: &str = "packaging/storage/tmpfiles.d/nv-stx-storage.conf";

/// Every `(section, key, value)` assignment of a unit text; systemd reads `#` and `;` only at the start of a line.
/// `inline` also strips a trailing `  # comment` (the seam document's sketches annotate lines that way; a shipped unit
/// never may, since systemd would read the comment as part of the value).
fn unit_lines(text: &str, inline: bool) -> Vec<(String, String, String)> {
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
        let line = if inline {
            line.split_once(" #").map_or(line, |(v, _)| v)
        } else {
            line
        };
        let (k, v) = line
            .split_once('=')
            .unwrap_or_else(|| panic!("not a key=value line: {line}"));
        out.push((section.clone(), k.trim().to_owned(), v.trim().to_owned()));
    }
    out
}

/// The whitespace tokens of every `[section] key` value, in order.
fn tokens(lines: &[(String, String, String)], section: &str, key: &str) -> Vec<String> {
    lines
        .iter()
        .filter(|(s, k, _)| s == section && k == key)
        .flat_map(|(_, _, v)| v.split_whitespace().map(str::to_owned))
        .collect()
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

/// The SEAM-19 §3.5 storage role-unit sketch, from the seam document.
fn sketch() -> Vec<(String, String, String)> {
    let doc = read("PLANS/architecture/seams/SEAM-19-deployment-runtime.md");
    let start = doc
        .find("# /usr/local/lib/systemd/system/nv-stx-storage.service  (sketch)")
        .expect("the §3.5 storage sketch is in the seam document");
    let block = &doc[start..];
    let end = block.find("```").expect("the sketch's code block ends");
    let lines = unit_lines(&block[..end], true);
    assert!(
        lines.len() >= 20,
        "harness: the sketch parsed to {} lines (NO DATA)",
        lines.len()
    );
    lines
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

/// Every assignment of the §3.5 sketch is in the shipped unit with the same value. The unit adds only the release's own
/// worker-slot oneshot (Requires=/After=, as the lb release's nv-stx-lbworker-slots.service), `UMask=0077` (the lb
/// unit's line), `MemorySwapMax=0` (S4.12b C3, SEAM-15 OD-KEY-23 (a), XO ruling of 15 November 2026: the key-holding
/// process never swaps, as the workers' R-14 line), the root start step that sets the supervisor directory's setgid
/// mode (pinned exactly by the q121 test below) and the restart-storm cap `StartLimitIntervalSec=300`/
/// `StartLimitBurst=10` (S0.9 task 5, XO GO of 20 November 2026: a native fail-stop exits for a supervised restart, and a
/// storm of them leaves the unit failed; the agent, kms and verifier units' values), and (S4.23 task 5) `Wants=`/
/// `After=` on the release's own `nv-stx-worker-ctl-storage.socket`; the docs PR brings them into the
/// §3.5 sketch (contracts following code); anything else would be a drift from the seam document.
#[test]
fn ct_dep_storage_role_unit_is_the_section_3_5_sketch() {
    let unit = unit_lines(&read(UNIT), false);
    let sketch = sketch();
    let keys: BTreeSet<(String, String)> = sketch
        .iter()
        .map(|(s, k, _)| (s.clone(), k.clone()))
        .collect();
    let extra = |s: &str, k: &str| -> Vec<&str> {
        match (s, k) {
            ("Unit", "After") => vec![
                "nv-stx-worker-slots.service",
                "nv-stx-worker-ctl-storage.socket",
            ],
            ("Service", "ExecStartPre") => {
                vec!["+/usr/bin/chmod", "2750", "/run/nv-stx/supervisor/storage"]
            }
            _ => Vec::new(),
        }
    };
    for (s, k) in &keys {
        // the release's additions leave both sides, so a sketch that later names one too still compares equal
        let mut got = tokens(&unit, s, k);
        got.retain(|t| !extra(s, k).contains(&t.as_str()));
        let mut want = tokens(&sketch, s, k);
        want.retain(|t| !extra(s, k).contains(&t.as_str()));
        assert_eq!(got, want, "[{s}] {k}");
    }
    // ... and the unit sets nothing the sketch does not, but those two additions
    let allowed: BTreeSet<(String, String)> = keys
        .iter()
        .cloned()
        .chain([
            ("Unit".to_owned(), "Requires".to_owned()),
            // S4.23 task 5: the release's own worker unit control socket
            ("Unit".to_owned(), "Wants".to_owned()),
            ("Unit".to_owned(), "StartLimitIntervalSec".to_owned()),
            ("Unit".to_owned(), "StartLimitBurst".to_owned()),
            ("Service".to_owned(), "UMask".to_owned()),
            ("Service".to_owned(), "MemorySwapMax".to_owned()),
            // S0.9 task 4: the UCX process-global pins, equal to vendor-pins.toml process_env
            // (tests/ucx_process_env_units.rs pins the values), and S6.28 fix B's GLIBC_TUNABLES (pinned below)
            ("Service".to_owned(), "Environment".to_owned()),
        ])
        .collect();
    for (s, k, v) in &unit {
        assert!(
            allowed.contains(&(s.clone(), k.clone())),
            "[{s}] {k}={v} is not in the §3.5 sketch"
        );
    }
    assert_eq!(
        tokens(&unit, "Unit", "Requires"),
        ["nv-stx-worker-slots.service"]
    );
    assert_eq!(
        tokens(&unit, "Unit", "Wants"),
        ["nv-stx-worker-ctl-storage.socket"]
    );
    assert_eq!(service_value(&unit, "UMask"), "0077");
    assert_eq!(service_value(&unit, "MemorySwapMax"), "0");
    assert_eq!(tokens(&unit, "Unit", "StartLimitIntervalSec"), ["300"]);
    assert_eq!(tokens(&unit, "Unit", "StartLimitBurst"), ["10"]);
}

/// The storage unit has exactly two root steps, in this order:
/// - the supervisor directory's mode, set as root before each start to the release's tmpfiles mode, which is setgid
///   (an in-place upgrade without a reboot does not re-run tmpfiles, so the previous release's 0750 directory would
///   stay, and nvstx-storage cannot set S_ISGID itself: chmod(2) clears it for a caller outside the file's group).
///   No `-`: a failure stops the start;
/// - q121: the helper's `pool-readahead`, with no argument (no path or value from configuration reaches a root
///   process) and the `-` prefix (a refusal never blocks the start).
///
/// No other `ExecStartPre=`, `ExecStartPost=` or `ExecStart=` line runs with `+` (full privileges).
#[test]
fn q121_the_storage_units_root_steps_are_the_supervisor_dir_mode_and_pool_readahead() {
    let unit = unit_lines(&read(UNIT), false);
    let dir = "/run/nv-stx/supervisor/storage";
    let mode = fragment_rows(&read(TMPFILES))
        .into_iter()
        .find(|r| r[1] == dir)
        .map(|r| r[2].clone())
        .expect("a tmpfiles line for the supervisor directory");
    assert_eq!(mode, "2750", "the supervisor directory is setgid");
    let pre: Vec<&str> = unit
        .iter()
        .filter(|(s, k, _)| s == "Service" && k == "ExecStartPre")
        .map(|(_, _, v)| v.as_str())
        .collect();
    assert_eq!(
        pre,
        [
            format!("+/usr/bin/chmod {mode} {dir}").as_str(),
            "-+/usr/lib/nv-stx/core/bin/nv-stx-helper pool-readahead",
        ]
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

/// DENY: no capability, no root, no budget in the unit text (budgets come only from the rendered preset drop-in, §3.8),
/// no Delegate= (workers are their own units, D-9), no [Install] (a role unit starts where the role is assigned), and
/// none of the lines that would break storage's adjtimex time read or its card RDMA devices.
#[test]
fn ct_dep_storage_role_unit_holds_no_capability_and_carries_no_budget() {
    let text = read(UNIT);
    let unit = unit_lines(&text, false);
    assert_eq!(
        service_value(&unit, "CapabilityBoundingSet"),
        "",
        "storage holds no capability (INV-DEP-55)"
    );
    for key in [
        "AmbientCapabilities",
        "Delegate",
        "DynamicUser",
        "AllowedCPUs",
        "CPUQuota",
        "MemoryHigh",
        "MemoryMax",
        "LimitMEMLOCK",
        "TasksMax",
        "IOWeight",
        "SystemCallFilter",
        "ProtectClock",
        "PrivateDevices",
        "RestrictAddressFamilies",
    ] {
        assert!(
            !unit.iter().any(|(_, k, _)| k == key),
            "{key} must not be in the role unit"
        );
    }
    assert!(
        !unit.iter().any(|(s, ..)| s == "Install"),
        "no [Install] section"
    );
    // PRESERVE: the hardening the sketch keeps
    for (key, want) in [
        ("NoNewPrivileges", "yes"),
        ("ProtectSystem", "strict"),
        ("ProtectHome", "yes"),
        ("PrivateTmp", "yes"),
        ("SystemCallArchitectures", "native"),
        ("LimitCORE", "0"),
        // S4.12b C3 (SEAM-15 OD-KEY-23 (a), INV-KEY-12): the key-holding process never swaps
        ("MemorySwapMax", "0"),
        ("IPAccounting", "yes"),
    ] {
        assert_eq!(service_value(&unit, key), want, "[Service] {key}");
    }
}

/// The unit runs as the release's own account, never root, and that account is exactly the sysusers `u` line. The one
/// group line is nvstx-lb, the group of `/run/nv-stx/storage`, so a storage-only card still creates that directory;
/// storage is never made a member of it; its one `m` line is nvstx-svcadmit (WP-D3-17 L2a).
#[test]
fn ct_dep_storage_role_unit_runs_as_nvstx_storage_matching_its_sysusers_line() {
    let unit = unit_lines(&read(UNIT), false);
    let (user, group) = (service_value(&unit, "User"), service_value(&unit, "Group"));
    assert!(!matches!(user, "" | "root" | "0"), "User={user}");
    assert!(!matches!(group, "" | "root" | "0"), "Group={group}");
    assert_eq!((user, group), ("nvstx-storage", "nvstx-storage"));
    let users = fragment_rows(&read(SYSUSERS));
    let u: Vec<&Vec<String>> = users.iter().filter(|r| r[0] == "u").collect();
    assert_eq!(u.len(), 1, "exactly one account in the storage release");
    assert_eq!((u[0][1].as_str(), u[0][2].as_str()), ("nvstx-storage", "-"));
    let g: Vec<&Vec<String>> = users.iter().filter(|r| r[0] == "g").collect();
    assert_eq!(g.len(), 1, "one group line: {users:?}");
    assert_eq!((g[0][1].as_str(), g[0][2].as_str()), ("nvstx-lb", "-"));
    assert!(
        users
            .iter()
            .all(|r| matches!(r[0].as_str(), "u" | "g" | "m")),
        "no other lines: {users:?}"
    );
    // WP-D3-17 L2a (review H1): exactly one membership, nvstx-svcadmit (the core's group of agent.svcadmit.local), so
    // storage can fetch its admission decision from the agent; never nvstx-lb or any other group
    let m: Vec<&Vec<String>> = users.iter().filter(|r| r[0] == "m").collect();
    assert_eq!(m.len(), 1, "one membership line: {users:?}");
    assert_eq!(
        (m[0][1].as_str(), m[0][2].as_str()),
        ("nvstx-storage", "nvstx-svcadmit")
    );
}

/// Every write path of the unit is created by the release's tmpfiles fragment, in order, with the §3.9 owner and mode:
/// the pools parent is root's 0755 (storage cannot create, rename or remove a mountpoint), the socket directories carry
/// the group that connects (nvstx-lb to rpc.sock, the core's nvstx-mdadmin to the broker, nvstx-agent to the supervisor
/// socket), setgid where storage binds its sockets with that group, and the worker socket directory is 0711 (SEAM-16
/// §12.2 R-21).
#[test]
fn ct_dep_storage_role_unit_paths_match_tmpfiles() {
    let unit = unit_lines(&read(UNIT), false);
    let paths = tokens(&unit, "Service", "ReadWritePaths");
    let dirs: Vec<[String; 4]> = fragment_rows(&read(TMPFILES))
        .into_iter()
        .map(|r| {
            assert_eq!(r[0], "d", "only directories: {r:?}");
            assert_eq!(r[5], "-", "no age: {r:?}");
            [r[1].clone(), r[2].clone(), r[3].clone(), r[4].clone()]
        })
        .collect();
    // S1.6 part 3: the role's effective-configuration directory (§3.5, §3.10) is the agent's to write and, setgid, the
    // role's group's to read; it is never one of the role's write paths
    let config = [
        "/var/lib/nv-stx/services/storage",
        "2750",
        "nvstx-agent",
        "nvstx-storage",
    ]
    .map(str::to_owned);
    assert_eq!(dirs.iter().filter(|d| **d == config).count(), 1, "{dirs:?}");
    assert!(
        !paths.contains(&config[0]),
        "the role never writes its config"
    );
    // CP-001 / S4.23 T2 (b) P1: the webhook files' directory is storage's own and closed to group and other, and the
    // helper's install_webhook_file writes it; storage only reads its files, so it is never one of the write paths
    let webhook = [
        "/var/lib/nv-stx/services/storage/webhook",
        "0700",
        "nvstx-storage",
        "nvstx-storage",
    ]
    .map(str::to_owned);
    assert_eq!(
        dirs.iter().filter(|d| **d == webhook).count(),
        1,
        "{dirs:?}"
    );
    assert_eq!(
        dirs.iter().position(|d| *d == webhook),
        dirs.iter().position(|d| *d == config).map(|i| i + 1),
        "right after its parent: {dirs:?}"
    );
    assert!(
        !paths.contains(&webhook[0]),
        "the role never writes its webhook files"
    );
    let dirs: Vec<_> = dirs
        .into_iter()
        .filter(|d| *d != config && *d != webhook)
        .collect();
    let want = [
        ["/srv/nv-stx/pools", "0755", "root", "root"],
        [
            "/var/lib/nv-stx/storage",
            "0700",
            "nvstx-storage",
            "nvstx-storage",
        ],
        [
            "/var/lib/nv-stx/keys/storage",
            "0700",
            "nvstx-storage",
            "nvstx-storage",
        ],
        [
            "/var/lib/nv-stx/producers/nvstx-storage",
            "0700",
            "nvstx-storage",
            "nvstx-storage",
        ],
        ["/run/nv-stx/storage", "2750", "nvstx-storage", "nvstx-lb"],
        [
            "/run/nv-stx/mdbroker",
            "2750",
            "nvstx-storage",
            "nvstx-mdadmin",
        ],
        [
            "/run/nv-stx/supervisor/storage",
            "2750",
            "nvstx-storage",
            "nvstx-agent",
        ],
        [
            "/run/nv-stx/workers",
            "0711",
            "nvstx-storage",
            "nvstx-storage",
        ],
    ];
    assert_eq!(dirs, want.map(|r| r.map(str::to_owned)).to_vec());
    assert_eq!(paths, want.map(|r| r[0].to_owned()).to_vec());
    // the SEAM-12 Binder chowns each socket to the group it is asked for, which a non-member may do only when the
    // socket is born with that group (S1.18 B2: 0750 supervisor/storage, SocketGroupDenied): every /run directory
    // whose group is neither the owner's own nor one its sysusers fragment joins it to is setgid
    let joined: Vec<(String, String)> = fragment_rows(&read(SYSUSERS))
        .into_iter()
        .filter(|r| r[0] == "m")
        .map(|r| (r[1].clone(), r[2].clone()))
        .collect();
    for [path, mode, user, group] in &dirs {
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
    // the groups the fragment names exist: nvstx-lb from the storage release itself (a storage-only card) and the lb
    // release's account, the rest from the core's sysusers
    let core = fragment_rows(&read("packaging/core/sysusers.d/nv-stx.conf"));
    let lb = fragment_rows(&read("packaging/lb/sysusers.d/nv-stx-lb.conf"));
    for g in ["nvstx-mdadmin", "nvstx-agent"] {
        assert!(
            core.iter().any(|r| r.get(1).is_some_and(|n| n == g)),
            "{g} is a core account or group"
        );
    }
    assert!(
        lb.iter().any(|r| r[0] == "u" && r[1] == "nvstx-lb"),
        "nvstx-lb is the lb release's account"
    );
    assert!(
        fragment_rows(&read(SYSUSERS))
            .iter()
            .any(|r| r[0] == "g" && r[1] == "nvstx-lb"),
        "a storage-only card has the nvstx-lb group too"
    );
}

/// Every `[Service]` `Environment=` value naming `GLIBC_TUNABLES` in a unit text, in order.
fn glibc_tunables(text: &str) -> Vec<String> {
    tokens(&unit_lines(text, false), "Service", "Environment")
        .into_iter()
        .filter_map(|w| w.strip_prefix("GLIBC_TUNABLES=").map(str::to_owned))
        .collect()
}

/// The dynamic loader of this host (x86_64 or aarch64 glibc), whose `--list-tunables` (glibc >= 2.33) prints every
/// tunable's value after parsing `GLIBC_TUNABLES`.
fn loader() -> &'static str {
    ["/lib64/ld-linux-x86-64.so.2", "/lib/ld-linux-aarch64.so.1"]
        .into_iter()
        .find(|p| Path::new(p).exists())
        .unwrap_or_else(|| panic!("harness: no glibc dynamic loader on this host (NO DATA)"))
}

/// `glibc.malloc.tcache_count` as glibc itself parses it from `tunables` (None: GLIBC_TUNABLES unset).
fn glibc_tcache_count(tunables: Option<&str>) -> u64 {
    let mut cmd = std::process::Command::new(loader());
    cmd.arg("--list-tunables").env_clear();
    if let Some(t) = tunables {
        cmd.env("GLIBC_TUNABLES", t);
    }
    let out = cmd
        .output()
        .unwrap_or_else(|e| panic!("harness: {} --list-tunables (NO DATA): {e}", loader()));
    assert!(
        out.status.success(),
        "harness: --list-tunables failed (NO DATA)"
    );
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text
        .lines()
        .find(|l| l.starts_with("glibc.malloc.tcache_count:"))
        .unwrap_or_else(|| panic!("harness: no tcache_count tunable listed (NO DATA): {text}"));
    let hex = line
        .split_whitespace()
        .nth(1)
        .and_then(|v| v.strip_prefix("0x"))
        .unwrap_or_else(|| panic!("harness: unparsed tunable line (NO DATA): {line}"));
    u64::from_str_radix(hex, 16).expect("a hex tunable value")
}

/// S6.28 fix B: the storage unit gives storage exactly one glibc malloc tunable, the per-thread cache's chunk count per
/// size class (32, glibc's default 7). The BF3 64 KiB PUT c32 profile put 71 % of storage's malloc/free time behind the
/// per-thread cache and none in mmap/munmap/madvise/brk, so no arena, trim, mmap or tcache_max knob is set (glibc 2.39
/// caps tcache_max at its default, 1032 bytes). The lb's unit carries none: its allocation was not the measured cost.
///
/// Oracle for the value reaching malloc: glibc's own loader parses the unit's string (`--list-tunables`), so a misspelt
/// name, which glibc ignores silently, would fail here; the paired DENY shows the oracle tells the two apart.
#[test]
fn s628_storage_unit_sets_only_the_glibc_tcache_count() {
    let text = read(UNIT);
    assert_eq!(
        glibc_tunables(&text),
        ["glibc.malloc.tcache_count=32"],
        "exactly one GLIBC_TUNABLES assignment, with exactly one tunable"
    );
    // DENY: glibc's legacy malloc variables would set the knobs the data does not support, beside the tunable
    let env = tokens(&unit_lines(&text, false), "Service", "Environment");
    assert!(
        !env.iter()
            .any(|w| w.starts_with("MALLOC_") || w.starts_with("LD_PRELOAD=")),
        "no MALLOC_* variable and no preloaded allocator: {env:?}"
    );
    assert!(
        glibc_tunables(&read("packaging/lb/systemd/nv-stx-lb.service")).is_empty(),
        "the lb unit sets no malloc tunable"
    );
    // ALLOW: glibc reads the shipped string as tcache_count 32
    let shipped = glibc_tunables(&text).remove(0);
    assert_eq!(glibc_tcache_count(Some(&shipped)), 32);
    // DENY (the oracle's own pair): unset, or a misspelt name, leaves glibc's value where it was
    let unset = glibc_tcache_count(None);
    assert_ne!(
        unset, 32,
        "harness: the baseline already reads 32 (NO DATA)"
    );
    assert_eq!(
        glibc_tcache_count(Some("glibc.malloc.tcache_cnt=32")),
        unset
    );
}

/// The unit is a role unit of the core's supervision profile: the name the agent supervises and whose state its
/// data-stack probe reads (WP-D1-04 task 3).
#[test]
fn ct_dep_storage_role_unit_is_a_supervision_profile_role_unit() {
    let profile: serde_json::Value =
        serde_json::from_str(&read("packaging/core/share/supervision-profile.json")).unwrap();
    let roles: Vec<&str> = profile["role_units"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(roles.contains(&"nv-stx-storage.service"));
    let name = Path::new(UNIT).file_name().unwrap().to_str().unwrap();
    assert_eq!(name, "nv-stx-storage.service");
    // the release's worker-slot oneshot orders itself before this unit (CT-DEP-91's line)
    let slots = read("packaging/storage/systemd/nv-stx-worker-slots.service");
    assert!(
        slots
            .lines()
            .any(|l| l.trim() == "Before=nv-stx-storage.service")
    );
}
