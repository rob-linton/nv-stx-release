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

use nv_stx_config::worker_slots::{SLOT_COUNT, SLOT_UID_FIRST, SLOT_UID_LAST, SlotUid};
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

/// Runs the generator into a fresh scratch directory and returns it.
fn generate(tag: &str) -> PathBuf {
    let out = std::env::temp_dir().join(format!("nvstx-worker-slots-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    let status = Command::new("/bin/sh")
        .arg(storage_dir().join(GENERATOR))
        .arg(&out)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .status()
        .unwrap_or_else(|e| panic!("harness: /bin/sh did not start (NO DATA): {e}"));
    assert!(status.success(), "the generator failed: {status}");
    out
}

fn expected_user(n: u32) -> String {
    format!(
        "{{\"userName\":\"nvstx-w-{n}\",\"uid\":{n},\"gid\":{n},\"realName\":\"nv-stx worker slot {n}\",\
         \"homeDirectory\":\"/\",\"shell\":\"/usr/sbin/nologin\"}}\n"
    )
}

fn expected_group(n: u32) -> String {
    format!("{{\"groupName\":\"nvstx-w-{n}\",\"gid\":{n}}}\n")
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
    let out = generate("a");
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
        let (numeric, uid_text) = match stem.strip_prefix("nvstx-w-") {
            Some(t) => (false, t),
            None => (true, stem),
        };
        let slot = SlotUid::parse(uid_text)
            .unwrap_or_else(|| panic!("entry outside the slot range: {name}"));
        let n = slot.get();
        assert_ne!(n, 0);
        if numeric {
            assert!(meta.file_type().is_symlink(), "{name} is a symlink");
            let target = std::fs::read_link(entry.path()).unwrap();
            assert_eq!(target, Path::new(&format!("nvstx-w-{n}.{kind}")), "{name}");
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
    // PRESERVE: every slot has all four entries, the range ends included
    assert_eq!(seen.len(), 4 * usize::try_from(SLOT_COUNT).unwrap());
    for n in [SLOT_UID_FIRST, SLOT_UID_LAST] {
        for e in [
            format!("nvstx-w-{n}.user"),
            format!("{n}.user"),
            format!("nvstx-w-{n}.group"),
            format!("{n}.group"),
        ] {
            assert!(seen.contains(&e), "{e} missing");
        }
    }
    std::fs::remove_dir_all(&out).unwrap();
}

#[test]
fn a_second_run_rewrites_the_same_records() {
    let out = generate("b");
    std::fs::write(out.join("nvstx-w-1000000.user"), "{\"stale\":1}\n").unwrap();
    let status = Command::new("/bin/sh")
        .arg(storage_dir().join(GENERATOR))
        .arg(&out)
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(
        std::fs::read_to_string(out.join("nvstx-w-1000000.user")).unwrap(),
        expected_user(1_000_000)
    );
    assert_eq!(std::fs::read_dir(&out).unwrap().count(), 4096);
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
    // the default output is /run/userdb; the argument exists for tests only
    assert!(script.contains("dir=${1:-/run/userdb}"));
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
        "ExecStart=/usr/lib/nv-stx/storage/libexec/nv-stx-worker-slots-userdb"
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
