//! The worker slots' static NSS records (SEAM-19 §3.4, §3.5, §3.8; OD-DEP-06; SEAM-16 §12.2 R-01). The CT-DEP number
//! is assigned by the SEAM-19 owner in the docs PR; until then the test carries no number.
//!
//! DENY (a): the shipped root generator `packaging/storage/libexec/nv-stx-worker-slots-userdb`, run into a scratch
//! directory, emits exactly the 4,096 entries of the 1,024 slots [1000000, 1001023] and nothing else: no record
//! outside the range, never uid or gid 0, never a group-membership field. The oracle for each record is its own
//! spelling below (the r3 field set) plus a JSON parse with exact key sets, never the generator's text.
//! PRESERVE: both range ends are present and well-formed; the unit runs the generator as root with no capability and
//! the storage crate's range equals the generator's.
//!
//! DENY (b) (`nvstx-storage` cannot write `/run/userdb`) and ALLOW (getent resolves 1000000 and 1001023; the worker
//! runs with `/proc` Uid and Gid = slot) need the card: owed as a card window.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use nv_stx_config::worker_slots::{
    LB_SLOT_COUNT, LB_SLOT_UID_FIRST, LB_SLOT_UID_LAST, LbSlotUid, SLOT_COUNT, SLOT_UID_FIRST,
    SLOT_UID_LAST, SlotUid,
};
use serde_json::Value;

fn storage_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/storage")
}

fn read(rel: &str) -> String {
    let p = storage_dir().join(rel);
    std::fs::read_to_string(&p)
        .unwrap_or_else(|e| panic!("harness: {} is not readable (NO DATA): {e}", p.display()))
}

const GENERATOR: &str = "libexec/nv-stx-worker-slots-userdb";

/// Runs the generator for `pool` (`storage` or `lb`) into a fresh scratch directory and returns it.
fn generate(tag: &str, pool: &str) -> PathBuf {
    let out = std::env::temp_dir().join(format!("nvstx-worker-slots-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    let status = Command::new("/bin/sh")
        .arg(storage_dir().join(GENERATOR))
        .arg(pool)
        .arg(&out)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .status()
        .unwrap_or_else(|e| panic!("harness: /bin/sh did not start (NO DATA): {e}"));
    assert!(status.success(), "the generator failed: {status}");
    out
}

/// A slot's record name prefix and `realName` label: storage's `nvstx-w-`, or (S2.7, OD-EXT-04 (a)) the lb's
/// `nvstx-lw-`; `None` for a uid in neither range.
fn pool(n: u32) -> Option<(&'static str, &'static str)> {
    if SlotUid::new(n).is_some() {
        Some(("nvstx-w-", "nv-stx worker slot"))
    } else if LbSlotUid::new(n).is_some() {
        Some(("nvstx-lw-", "nv-stx lb worker slot"))
    } else {
        None
    }
}

fn expected_user(n: u32) -> String {
    let (p, label) = pool(n).expect("an in-range slot");
    format!(
        "{{\"userName\":\"{p}{n}\",\"uid\":{n},\"gid\":{n},\"realName\":\"{label} {n}\",\
         \"homeDirectory\":\"/\",\"shell\":\"/usr/sbin/nologin\"}}\n"
    )
}

fn expected_group(n: u32) -> String {
    let (p, _) = pool(n).expect("an in-range slot");
    format!("{{\"groupName\":\"{p}{n}\",\"gid\":{n}}}\n")
}

/// The slot an entry stem names: `<prefix><uid>` of its own range, or a bare `<uid>` of either range (canonical
/// form only); `None` for anything else (a record outside both ranges, or a prefix of the other range).
fn slot_of(stem: &str) -> Option<(bool, u32)> {
    if let Some(t) = stem.strip_prefix("nvstx-w-") {
        return SlotUid::parse(t).map(|s| (false, s.get()));
    }
    if let Some(t) = stem.strip_prefix("nvstx-lw-") {
        return LbSlotUid::parse(t).map(|s| (false, s.get()));
    }
    SlotUid::parse(stem)
        .map(SlotUid::get)
        .or_else(|| LbSlotUid::parse(stem).map(LbSlotUid::get))
        .map(|n| (true, n))
}

/// Every record one pool's run must write: four entries per slot of that pool (storage's 1,024 or the lb's 4,096).
fn total_entries(lb: bool) -> usize {
    4 * usize::try_from(if lb { LB_SLOT_COUNT } else { SLOT_COUNT }).unwrap()
}

fn keys(v: &Value) -> BTreeSet<&str> {
    v.as_object()
        .expect("a record is a JSON object")
        .keys()
        .map(String::as_str)
        .collect()
}

#[test]
fn deny_a_the_generator_emits_only_in_range_records_with_no_membership() {
    check_pool(false);
}

/// The SEAM-19 owner's ruling (10 November 2026): each release writes its own range only. DENY: the lb run writes no
/// storage-range record (and the storage run none of the lb's, above); ALLOW: exactly the lb range, both edges.
#[test]
fn deny_a_the_lb_run_emits_only_the_lb_range() {
    check_pool(true);
}

/// Runs one pool (`lb` or storage) and checks every entry, both edges of its range, and that no record of the other
/// pool or just outside its own range exists.
fn check_pool(lb: bool) {
    let out = generate(
        if lb { "a-lb" } else { "a" },
        if lb { "lb" } else { "storage" },
    );
    let dir_mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o7777;
    assert_eq!(dir_mode, 0o755, "the userdb directory is 0755");

    let mut seen = BTreeSet::new();
    for entry in std::fs::read_dir(&out).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().expect("ASCII names only");
        let meta = std::fs::symlink_metadata(entry.path()).unwrap();
        // every entry must be one of the four forms of an in-range slot; anything else is a record outside the range
        let (stem, kind) = name
            .rsplit_once('.')
            .unwrap_or_else(|| panic!("unexpected entry {name}"));
        assert!(kind == "user" || kind == "group", "unexpected entry {name}");
        let (numeric, n) =
            slot_of(stem).unwrap_or_else(|| panic!("entry outside both slot ranges: {name}"));
        assert_ne!(n, 0);
        // DENY: a record of the other pool's range
        assert_eq!(
            LbSlotUid::new(n).is_some(),
            lb,
            "{name}: the other pool's record"
        );
        if numeric {
            assert!(meta.file_type().is_symlink(), "{name} is a symlink");
            let target = std::fs::read_link(entry.path()).unwrap();
            let (p, _) = pool(n).unwrap();
            assert_eq!(target, Path::new(&format!("{p}{n}.{kind}")), "{name}");
        } else {
            assert!(meta.file_type().is_file(), "{name} is a regular file");
            assert_eq!(meta.permissions().mode() & 0o7777, 0o644, "{name} is 0644");
            let text = std::fs::read_to_string(entry.path()).unwrap();
            let v: Value = serde_json::from_str(&text).unwrap();
            if kind == "user" {
                assert_eq!(text, expected_user(n), "{name}");
                assert_eq!(
                    keys(&v),
                    BTreeSet::from([
                        "userName",
                        "uid",
                        "gid",
                        "realName",
                        "homeDirectory",
                        "shell"
                    ]),
                    "{name}: no field beyond r3's, no memberOf"
                );
                assert_eq!(v["uid"].as_u64(), Some(u64::from(n)));
            } else {
                assert_eq!(text, expected_group(n), "{name}");
                assert_eq!(
                    keys(&v),
                    BTreeSet::from(["groupName", "gid"]),
                    "{name}: no members"
                );
            }
            assert_eq!(v["gid"].as_u64(), Some(u64::from(n)), "{name}: gid = uid");
            assert!(
                !text.contains("memberOf") && !text.contains("members"),
                "{name}"
            );
        }
        assert!(seen.insert(name), "duplicate entry");
    }
    // PRESERVE: every slot of the pool's range has all four entries, both range ends included
    assert_eq!(seen.len(), total_entries(lb));
    let ends = if lb {
        [LB_SLOT_UID_FIRST, LB_SLOT_UID_LAST]
    } else {
        [SLOT_UID_FIRST, SLOT_UID_LAST]
    };
    for n in ends {
        let (p, _) = pool(n).unwrap();
        for e in [
            format!("{p}{n}.user"),
            format!("{n}.user"),
            format!("{p}{n}.group"),
            format!("{n}.group"),
        ] {
            assert!(seen.contains(&e), "{e} missing");
        }
    }
    // DENY: nothing just outside either range, nothing between them, and no edge of the other pool
    for n in [
        SLOT_UID_FIRST - 1,
        SLOT_UID_LAST + 1,
        LB_SLOT_UID_FIRST - 1,
        LB_SLOT_UID_LAST + 1,
    ] {
        assert!(!seen.contains(&format!("{n}.user")), "{n} has a record");
    }
    let other = if lb {
        [SLOT_UID_FIRST, SLOT_UID_LAST]
    } else {
        [LB_SLOT_UID_FIRST, LB_SLOT_UID_LAST]
    };
    for n in other {
        assert!(!seen.contains(&format!("{n}.user")), "{n}: the other pool");
    }
    std::fs::remove_dir_all(&out).unwrap();
}

/// DENY: with no pool, or an unknown one, the generator writes nothing and exits 64 (usage).
#[test]
fn deny_a_run_without_a_known_pool_writes_nothing() {
    for args in [&[][..], &["both"], &["Storage"]] {
        let out = std::env::temp_dir().join(format!("nvstx-worker-slots-u-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&out);
        let status = Command::new("/bin/sh")
            .arg(storage_dir().join(GENERATOR))
            .args(args)
            .arg(&out)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .status()
            .unwrap();
        // with no pool the scratch path itself is the first argument, so it is the unknown pool
        assert_eq!(status.code(), Some(64), "{args:?}");
        assert!(!out.exists(), "{args:?}: nothing written");
    }
}

#[test]
fn a_second_run_rewrites_the_same_records() {
    let out = generate("b", "storage");
    std::fs::write(out.join("nvstx-w-1000000.user"), "{\"stale\":1}\n").unwrap();
    let status = Command::new("/bin/sh")
        .arg(storage_dir().join(GENERATOR))
        .arg("storage")
        .arg(&out)
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(
        std::fs::read_to_string(out.join("nvstx-w-1000000.user")).unwrap(),
        expected_user(1_000_000)
    );
    assert_eq!(
        std::fs::read_dir(&out).unwrap().count(),
        total_entries(false)
    );
    std::fs::remove_dir_all(&out).unwrap();
}

#[test]
fn the_generator_range_equals_storage_range() {
    let script = read(GENERATOR);
    let value = |key: &str| -> u32 {
        let line = script
            .lines()
            .find(|l| l.starts_with(&format!("{key}=")))
            .unwrap_or_else(|| panic!("no {key}= line"));
        line[key.len() + 1..].parse().unwrap()
    };
    assert_eq!(value("first"), SLOT_UID_FIRST);
    assert_eq!(value("last"), SLOT_UID_LAST);
    assert_eq!(value("lb_first"), LB_SLOT_UID_FIRST);
    assert_eq!(value("lb_last"), LB_SLOT_UID_LAST);
    // the default output is /run/userdb; the argument exists for tests only
    assert!(script.contains("dir=${2:-/run/userdb}"));
    // boot time (S2.7): the links are made in one process, never one `ln` per link (25 s for the 5,120 slots)
    assert!(
        !script.lines().any(|l| {
            let l = l.trim_start();
            !l.starts_with('#') && (l.starts_with("ln ") || l.contains(" ln "))
        }),
        "no per-link ln"
    );
}

#[test]
fn the_unit_runs_the_generator_as_root_with_no_capability() {
    let unit = read("systemd/nv-stx-worker-slots.service");
    let lines: Vec<&str> = unit
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    let has = |l: &str| lines.contains(&l);
    assert!(has(
        "ExecStart=/usr/lib/nv-stx/storage/libexec/nv-stx-worker-slots-userdb storage"
    ));
    assert!(has("Type=oneshot"));
    assert!(has("CapabilityBoundingSet="));
    assert!(has("NoNewPrivileges=yes"));
    assert!(has("ProtectSystem=strict"));
    assert!(has("RuntimeDirectory=userdb"));
    assert!(has("RuntimeDirectoryMode=0755"));
    assert!(has("IPAccounting=yes"));
    // off the sysinit path (3.6 s on the BF3, window od06-r1), but before storage
    assert!(has("WantedBy=multi-user.target"));
    assert!(has("Before=nv-stx-storage.service"));
    assert!(
        !lines
            .iter()
            .any(|l| l.starts_with("DefaultDependencies=") || l.contains("sysinit.target"))
    );
    // root: no User=, Group= or DynamicUser=; the storage account never runs it
    assert!(
        !lines.iter().any(|l| l.starts_with("User=")
            || l.starts_with("Group=")
            || l.starts_with("DynamicUser=")),
        "the generator runs as root"
    );
    // the script's own header names the same install path
    assert!(read(GENERATOR).contains("/usr/lib/nv-stx/storage/libexec/nv-stx-worker-slots-userdb"));
}

/// The lb release's oneshot (the SEAM-19 owner's ruling, 10 November 2026) is storage's with exactly these
/// differences: its description, ordering before nv-stx-lb instead of storage, and the lb release's generator run for
/// the lb pool. The oracle is storage's unit as the second source, so every hardening line is the same.
#[test]
fn the_lb_oneshot_is_storages_for_the_lb_pool_before_the_lb() {
    let directives = |text: &str| -> Vec<String> {
        text.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(str::to_owned)
            .collect()
    };
    let storage = directives(&read("systemd/nv-stx-worker-slots.service"));
    let lb_path = storage_dir().join("../lb/systemd/nv-stx-lbworker-slots.service");
    let lb = directives(
        &std::fs::read_to_string(&lb_path)
            .unwrap_or_else(|e| panic!("harness: {} (NO DATA): {e}", lb_path.display())),
    );
    let swap = |l: &str| -> String {
        match l {
            "Description=nv-stx worker slot NSS records (/run/userdb)" => {
                "Description=nv-stx lb worker slot NSS records (/run/userdb)".into()
            }
            "Before=nv-stx-storage.service" => "Before=nv-stx-lb.service".into(),
            "ExecStart=/usr/lib/nv-stx/storage/libexec/nv-stx-worker-slots-userdb storage" => {
                "ExecStart=/usr/lib/nv-stx/lb/libexec/nv-stx-worker-slots-userdb lb".into()
            }
            other => other.into(),
        }
    };
    let expected: Vec<String> = storage.iter().map(|l| swap(l)).collect();
    assert_eq!(lb, expected);
    // DENY: the lb oneshot never runs the storage pool and is never ordered before storage
    assert!(!lb.iter().any(|l| l.contains("storage")), "{lb:?}");
    assert!(lb.iter().any(|l| l == "Before=nv-stx-lb.service"));
}
