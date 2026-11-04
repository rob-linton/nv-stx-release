//! Tests of `tests/benchmarks/m0/card-window/postreboot-check.sh`, the read-only post-reboot health check of the fsp01
//! BF3 (WP-M0-03 harness; after card window 6's root-file-system I/O errors). The script runs with `bash` and stub
//! `sudo`, `nvme`, `findmnt`, `systemctl` and `dmesg` on `PATH` that print readings the test sets, against a fixture
//! sysfs tree and a fixture data directory. PRESERVE: a healthy set proceeds, with the fixture file's SHA-256 checked
//! against a constant (an oracle independent of the script's own `sha256sum`). DENY: each stop rule (XO rulings of
//! 1 November 2026) changes one reading of the healthy set and must stop.
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// SHA-256 of `hello\n`, the fixture data file.
const HELLO_SHA256: &str = "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03";
const UUID: &str = "835795b2-a3af-48a4-a664-ee111e32d498";
/// A fake boot_id for the fixture's `proc/sys/kernel/random/boot_id` (no real card's).
const BOOT_ID: &str = "00000000-0000-4000-8000-00000000b007";

fn script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../benchmarks/m0/card-window/postreboot-check.sh")
}

fn tool(dir: &Path, name: &str, body: &str) {
    let p = dir.join(name);
    std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// One fixture: stub tools reading `readings/<name>` files, a sysfs tree and a data directory.
struct Fx {
    dir: PathBuf,
}

impl Fx {
    fn new(name: &str) -> Fx {
        let dir =
            std::env::temp_dir().join(format!("nvstx-postreboot-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for d in [
            "bin",
            "readings",
            "sys/fs/ext4/nvme0n1p2",
            "data",
            "proc/sys/kernel/random",
        ] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        let r = dir.join("readings");
        let bin = dir.join("bin");
        tool(&bin, "sudo", "shift; exec \"$@\"");
        tool(
            &bin,
            "nvme",
            &format!(
                "case \"$1\" in smart-log) cat '{0}/smart' ;; error-log) cat '{0}/errlog' ;; *) exit 2 ;; esac",
                r.display()
            ),
        );
        // `findmnt -n -o <cols> <target>`: the root options for `/`, the data line for anything else.
        tool(
            &bin,
            "findmnt",
            &format!(
                "for a; do t=$a; done; if [ \"$t\" = / ]; then cat '{0}/root_opts'; else cat '{0}/data_line'; fi",
                r.display()
            ),
        );
        tool(&bin, "systemctl", &format!("cat '{}/failed'", r.display()));
        tool(&bin, "dmesg", &format!("cat '{}/dmesg'", r.display()));
        let fx = Fx { dir };
        fx.healthy();
        fx
    }

    fn set(&self, name: &str, value: &str) {
        std::fs::write(self.dir.join("readings").join(name), value).unwrap();
    }

    fn smart(&self, critical_warning: u64, media_errors: u64, entries: u64) {
        self.set(
            "smart",
            &format!(
                "{{\"critical_warning\":{critical_warning},\"temperature\":354,\"avail_spare\":100,\
                 \"spare_thresh\":10,\"percent_used\":3,\"media_errors\":{media_errors},\
                 \"num_err_log_entries\":{entries},\"unsafe_shutdowns\":40}}"
            ),
        );
    }

    /// The healthy reading set: every check passes.
    fn healthy(&self) {
        self.smart(0, 0, 0);
        self.set("errlog", "{\"errors\":[{\"error_count\":0}]}");
        self.set("root_opts", "rw,relatime\n");
        self.set(
            "data_line",
            &format!("/dev/nvme1n1 xfs {UUID} rw,relatime\n"),
        );
        self.set("failed", "");
        self.set(
            "dmesg",
            "[    1.000000] nvme nvme0: pci function 0000:01:00.0\n[    2.0] EXT4-fs (nvme0n1p2): mounted filesystem\n",
        );
        std::fs::write(self.dir.join("sys/fs/ext4/nvme0n1p2/errors_count"), "0\n").unwrap();
        std::fs::write(self.dir.join("data/.nvmeof-write-test"), "hello\n").unwrap();
        std::fs::write(self.boot_id_file(), format!("{BOOT_ID}\n")).unwrap();
    }

    fn boot_id_file(&self) -> PathBuf {
        self.dir.join("proc/sys/kernel/random/boot_id")
    }

    fn run(&self, extra: &[(&str, &str)]) -> (i32, serde_json::Value) {
        let path = format!(
            "{}:{}",
            self.dir.join("bin").display(),
            std::env::var("PATH").unwrap()
        );
        let mut c = Command::new("bash");
        c.arg(script())
            .env("PATH", path)
            .env("PRC_SYSFS", self.dir.join("sys"))
            .env("PRC_DATA_MNT", self.dir.join("data"))
            // always the fixture's proc tree: unset, the script would read this host's real boot_id
            .env("PRC_PROC", self.dir.join("proc"))
            .env_remove("PRC_EXPECT_ERR_LOG_ENTRIES")
            .env_remove("PRC_ALLOW_FAILED_UNITS");
        for (k, v) in extra {
            c.env(k, v);
        }
        let out = c.output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let v = serde_json::from_str(text.trim())
            .map_err(|e| format!("{e}: {text}"))
            .unwrap();
        (out.status.code().unwrap_or(-1), v)
    }
}

impl Drop for Fx {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn reasons(v: &serde_json::Value) -> Vec<String> {
    v["stop_reasons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn a_healthy_card_proceeds_with_the_data_checks_recorded() {
    let fx = Fx::new("healthy");
    let (rc, v) = fx.run(&[]);
    assert_eq!(rc, 0, "{v}");
    assert_eq!(v["schema"], "nv-stx.m0.card-window.postreboot-check.v1");
    assert_eq!(v["verdict"], "proceed", "{v}");
    assert!(
        reasons(&v).is_empty() && v["review"].as_array().unwrap().is_empty(),
        "{v}"
    );
    assert_eq!(v["data"]["uuid"], UUID);
    assert_eq!(v["data"]["root"], serde_json::json!([".nvmeof-write-test"]));
    // The oracle: the fixture file's digest is a constant, not the script's own computation compared with itself.
    assert_eq!(
        v["data"]["sha256"],
        serde_json::json!([{"path": "./.nvmeof-write-test", "sha256": HELLO_SHA256}])
    );
    assert_eq!(v["ext4_errors_count"], 0);
    assert_eq!(v["smart"]["media_errors"], 0);
}

/// The JSON names the boot it was taken on (#631 review LOW-3: a capture is bound to its boot by the file itself, not
/// by capture times). boot_id is provenance, not health, so an unreadable or malformed one is `null` and changes no
/// verdict.
#[test]
fn the_json_records_the_boot_it_ran_on() {
    let fx = Fx::new("bootid");
    let (rc, v) = fx.run(&[]);
    assert_eq!(rc, 0, "{v}");
    assert_eq!(v["boot_id"], BOOT_ID, "{v}");

    std::fs::remove_file(fx.boot_id_file()).unwrap();
    let (rc, v) = fx.run(&[]);
    assert_eq!(rc, 0, "{v}");
    assert_eq!(v["verdict"], "proceed", "{v}");
    assert!(
        v.as_object().unwrap().contains_key("boot_id") && v["boot_id"].is_null(),
        "{v}"
    );

    for bad in [
        "not-a-uuid\n",
        "",
        "00000000-0000-4000-8000-00000000b007-extra\n",
    ] {
        std::fs::write(fx.boot_id_file(), bad).unwrap();
        let (rc, v) = fx.run(&[]);
        assert_eq!(rc, 0, "{bad:?}: {v}");
        assert!(v["boot_id"].is_null(), "{bad:?}: {v}");
    }
}

#[test]
fn each_stop_rule_stops() {
    type Change = fn(&Fx);
    let cases: [(&str, Change, &str); 11] = [
        (
            "cw-bit1",
            |f| f.smart(0b10, 0, 0),
            "critical-warning:over-temperature",
        ),
        (
            "cw-bit2",
            |f| f.smart(0b100, 0, 0),
            "critical-warning:reliability",
        ),
        (
            "cw-bit3",
            |f| f.smart(0b1000, 0, 0),
            "critical-warning:read-only",
        ),
        ("media", |f| f.smart(0, 1, 0), "media-errors:1"),
        ("smart-gone", |f| f.set("smart", ""), "smart-log-unreadable"),
        (
            "ro",
            |f| f.set("root_opts", "ro,relatime\n"),
            "root-fs-read-only",
        ),
        (
            "ext4",
            |f| std::fs::write(f.dir.join("sys/fs/ext4/nvme0n1p2/errors_count"), "3\n").unwrap(),
            "ext4-errors:3",
        ),
        (
            "unit",
            |f| {
                f.set(
                    "failed",
                    "ssh.service loaded failed failed OpenBSD Secure Shell server\n",
                )
            },
            "failed-units:ssh.service",
        ),
        (
            "klog",
            |f| {
                f.set("dmesg", "[ 9.1] EXT4-fs error (device nvme0n1p2): ext4_journal_check_start: Detected aborted journal\n")
            },
            "kernel-error-lines:1",
        ),
        (
            "uuid",
            |f| {
                f.set(
                    "data_line",
                    "/dev/nvme1n1 xfs 00000000-0000-0000-0000-000000000000 rw\n",
                )
            },
            "data-uuid:00000000-0000-0000-0000-000000000000",
        ),
        (
            "extra-file",
            |f| std::fs::write(f.dir.join("data/stray"), "x").unwrap(),
            "data-root:.nvmeof-write-test,stray",
        ),
    ];
    for (name, change, want) in cases {
        let fx = Fx::new(name);
        change(&fx);
        let (rc, v) = fx.run(&[]);
        assert_eq!(
            (rc, v["verdict"].as_str()),
            (4, Some("stop")),
            "{name}: {v}"
        );
        assert!(
            reasons(&v).iter().any(|r| r == want),
            "{name}: want {want} in {v}"
        );
    }
    // Several bits are all named.
    let fx = Fx::new("cw-many");
    fx.smart(0b1110, 0, 0);
    let (_, v) = fx.run(&[]);
    assert_eq!(
        v["critical_warning_bits"],
        serde_json::json!(["over-temperature", "reliability", "read-only"])
    );
}

#[test]
fn error_log_entries_need_a_baseline() {
    let fx = Fx::new("errlog");
    fx.smart(0, 0, 7);
    // No baseline: the check cannot judge "new" entries, so the XO decides.
    let (rc, v) = fx.run(&[]);
    assert_eq!((rc, v["verdict"].as_str()), (5, Some("review")), "{v}");
    assert_eq!(
        v["review"],
        serde_json::json!(["error-log-entries-no-baseline:7"])
    );
    // At the baseline it proceeds; above it, it stops.
    let (rc, v) = fx.run(&[("PRC_EXPECT_ERR_LOG_ENTRIES", "7")]);
    assert_eq!((rc, v["verdict"].as_str()), (0, Some("proceed")), "{v}");
    let (rc, v) = fx.run(&[("PRC_EXPECT_ERR_LOG_ENTRIES", "6")]);
    assert_eq!((rc, v["verdict"].as_str()), (4, Some("stop")), "{v}");
    assert_eq!(
        reasons(&v),
        vec!["error-log-entries:7>baseline:6".to_owned()]
    );
}

#[test]
fn an_absent_data_mount_stops_and_an_unreadable_counter_goes_to_review() {
    let fx = Fx::new("absent");
    fx.set("data_line", "");
    let (rc, v) = fx.run(&[]);
    assert_eq!(rc, 4, "{v}");
    assert!(reasons(&v).contains(&"data-mount-absent".to_owned()), "{v}");
    let fx = Fx::new("no-ext4");
    std::fs::remove_file(fx.dir.join("sys/fs/ext4/nvme0n1p2/errors_count")).unwrap();
    let (rc, v) = fx.run(&[]);
    assert_eq!((rc, v["verdict"].as_str()), (5, Some("review")), "{v}");
    assert_eq!(v["review"], serde_json::json!(["ext4-errors-unreadable"]));
}

/// `systemctl --failed --no-legend --plain` lines as the fsp01 BF3 prints them (tee-supplicant: window
/// 20261104-dcr13, verbatim).
const TEE: &str = "tee-supplicant.service loaded failed failed TEE Supplicant\n";
const FWUPD: &str =
    "fwupd-refresh.service loaded failed failed Refresh fwupd metadata and update motd\n";
const SSH: &str = "ssh.service loaded failed failed OpenBSD Secure Shell server\n";
/// fsp01's value (XO ruling 3 on DCR-13, 4 November 2026; fsp01-card.md L117).
const FSP01_ALLOW: &str = "tee-supplicant.service,fwupd-refresh.service";

/// XO ruling 3 on DCR-13 (4 November 2026), both halves: the two reviewed units may fail without stopping the check
/// only when the setting names them; any other failed unit still stops, listing only itself.
#[test]
fn allowed_failed_units_proceed_only_when_listed_and_reviewed() {
    let fx = Fx::new("allow");
    // PRESERVE: tee-supplicant failed, both reviewed units allowed
    fx.set("failed", TEE);
    let (rc, v) = fx.run(&[("PRC_ALLOW_FAILED_UNITS", FSP01_ALLOW)]);
    assert_eq!((rc, v["verdict"].as_str()), (0, Some("proceed")), "{v}");
    assert_eq!(
        v["allowed_failed_units"],
        serde_json::json!(["tee-supplicant.service"])
    );
    assert_eq!(
        v["failed_units"],
        serde_json::json!(["tee-supplicant.service"])
    );
    assert_eq!(
        v["allow_failed_units"],
        serde_json::json!(["tee-supplicant.service", "fwupd-refresh.service"])
    );
    // DENY: the same failure with no allowance stops, as before this setting existed
    let (rc, v) = fx.run(&[]);
    assert_eq!((rc, v["verdict"].as_str()), (4, Some("stop")), "{v}");
    assert_eq!(
        reasons(&v),
        vec!["failed-units:tee-supplicant.service".to_owned()]
    );
    assert_eq!(v["allowed_failed_units"], serde_json::json!([]));
    // DENY: another failed unit beside an allowed one stops, naming only the unit not allowed
    fx.set("failed", &format!("{SSH}{TEE}"));
    let (rc, v) = fx.run(&[("PRC_ALLOW_FAILED_UNITS", FSP01_ALLOW)]);
    assert_eq!((rc, v["verdict"].as_str()), (4, Some("stop")), "{v}");
    assert_eq!(reasons(&v), vec!["failed-units:ssh.service".to_owned()]);
    assert_eq!(
        v["allowed_failed_units"],
        serde_json::json!(["tee-supplicant.service"])
    );
    // PRESERVE: both reviewed units failed, both allowed, written with spaces and an empty item
    fx.set("failed", &format!("{FWUPD}{TEE}"));
    let (rc, v) = fx.run(&[(
        "PRC_ALLOW_FAILED_UNITS",
        " tee-supplicant.service , ,fwupd-refresh.service,",
    )]);
    assert_eq!((rc, v["verdict"].as_str()), (0, Some("proceed")), "{v}");
    assert_eq!(
        v["allowed_failed_units"],
        serde_json::json!(["fwupd-refresh.service", "tee-supplicant.service"])
    );
    // DENY: allowing only one of them leaves the other stopping
    let (rc, v) = fx.run(&[("PRC_ALLOW_FAILED_UNITS", "tee-supplicant.service")]);
    assert_eq!((rc, v["verdict"].as_str()), (4, Some("stop")), "{v}");
    assert_eq!(
        reasons(&v),
        vec!["failed-units:fwupd-refresh.service".to_owned()]
    );
}

/// A setting naming anything outside the reviewed set stops the check on its own (no unit has failed here), so the
/// allowance can never be widened by a typo or a wildcard.
#[test]
fn an_unreviewed_or_inexact_allowance_stops() {
    let fx = Fx::new("allow-bad");
    for bad in [
        "ssh.service",
        "tee-supplicant",
        "*",
        "TEE-SUPPLICANT.SERVICE",
    ] {
        let (rc, v) = fx.run(&[(
            "PRC_ALLOW_FAILED_UNITS",
            &format!("fwupd-refresh.service,{bad}"),
        )]);
        assert_eq!((rc, v["verdict"].as_str()), (4, Some("stop")), "{bad}: {v}");
        assert_eq!(
            reasons(&v),
            vec![format!("allow-failed-units-invalid:{bad}")],
            "{bad}"
        );
    }
    // and an unreviewed name allows nothing: ssh.service failed with ssh.service "allowed" stops on both counts
    fx.set("failed", SSH);
    let (rc, v) = fx.run(&[("PRC_ALLOW_FAILED_UNITS", "ssh.service")]);
    assert_eq!(rc, 4, "{v}");
    assert_eq!(
        reasons(&v),
        vec![
            "allow-failed-units-invalid:ssh.service".to_owned(),
            "failed-units:ssh.service".to_owned()
        ]
    );
}
