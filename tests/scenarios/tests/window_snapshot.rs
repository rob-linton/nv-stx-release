//! Tests of `tests/benchmarks/m0/card-window/snapshot.sh`, the read-only card-window snapshot whose verdict decides
//! a window's START and close (WP-M0-03 harness). The script runs with stub `findmnt`, `stat`, `pgrep`, `ss` and
//! `getconf` that print readings the test sets, a fixture data directory, home and sysfs. PRESERVE: fsp01's clean
//! start state is `clean`. DENY: each rule changes one reading and must be `dirty` with its reason.
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const UUID: &str = "835795b2-a3af-48a4-a664-ee111e32d498";

fn script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../benchmarks/m0/card-window/snapshot.sh")
}

fn tool(dir: &Path, name: &str, body: &str) {
    let p = dir.join(name);
    std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
}

struct Fx {
    dir: PathBuf,
}

impl Fx {
    fn new(name: &str) -> Fx {
        let dir = std::env::temp_dir().join(format!("nvstx-snap-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for d in [
            "bin",
            "readings",
            "data",
            "home",
            "sys/class/hwmon/hwmon0",
            "sys/class/hwmon/hwmon1",
        ] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        let (r, bin) = (dir.join("readings"), dir.join("bin"));
        tool(&bin, "findmnt", &format!("cat '{}/mount'", r.display()));
        tool(&bin, "stat", &format!("cat '{}/owner'", r.display()));
        // `pgrep -af <pattern>`: the PD/TiKV query, or the probe query.
        tool(
            &bin,
            "pgrep",
            &format!(
                "case \"$2\" in *tikv-server*) cat '{0}/pdtikv' ;; *) cat '{0}/probes' ;; esac",
                r.display()
            ),
        );
        tool(&bin, "ss", &format!("cat '{}/udp'", r.display()));
        tool(&bin, "getconf", "echo 100");
        std::fs::write(dir.join("sys/class/hwmon/hwmon0/name"), "mlx5\n").unwrap();
        std::fs::write(dir.join("sys/class/hwmon/hwmon0/temp1_input"), "93000\n").unwrap();
        std::fs::write(dir.join("sys/class/hwmon/hwmon1/name"), "nvme\n").unwrap();
        std::fs::write(dir.join("sys/class/hwmon/hwmon1/temp1_input"), "81850\n").unwrap();
        let fx = Fx { dir };
        // fsp01's clean start state (window-5 record).
        fx.set("mount", &format!("/dev/nvme1n1 xfs {UUID}\n"));
        fx.set("owner", "root:root 755\n");
        for f in ["pdtikv", "probes", "udp"] {
            fx.set(f, "");
        }
        std::fs::write(fx.dir.join("data/.nvmeof-write-test"), "x").unwrap();
        fx
    }

    fn set(&self, name: &str, v: &str) {
        std::fs::write(self.dir.join("readings").join(name), v).unwrap();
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
            .env("SNAP_DATA_MNT", self.dir.join("data"))
            .env("SNAP_HOME", self.dir.join("home"))
            .env("SNAP_SYSFS", self.dir.join("sys"))
            .env_remove("SNAP_ALLOW_DEV");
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
    v["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn the_clean_start_state_is_clean() {
    let fx = Fx::new("clean");
    let (rc, v) = fx.run(&[]);
    assert_eq!((rc, v["verdict"].as_str()), (0, Some("clean")), "{v}");
    assert_eq!(v["schema"], "nv-stx.m0.card-window.snapshot.v1");
    assert_eq!(v["data"]["uuid"], UUID);
    assert_eq!(v["data"]["root"], serde_json::json!([".nvmeof-write-test"]));
    assert_eq!(
        v["temps_mc"],
        serde_json::json!({"mlx5": 93000, "nvme": 81850})
    );
    assert_eq!(v["clk_tck"], "100");
    assert_eq!(v["nv_stx_dev_present"], false);
}

#[test]
fn each_leftover_makes_the_card_dirty() {
    type Change = fn(&Fx);
    let cases: [(&str, Change, &str); 9] = [
        (
            "uuid",
            |f| {
                f.set(
                    "mount",
                    "/dev/nvme1n1 xfs 00000000-0000-0000-0000-000000000000\n",
                )
            },
            "data-uuid:00000000-0000-0000-0000-000000000000",
        ),
        ("absent", |f| f.set("mount", ""), "data-mount-absent"),
        (
            "owner",
            |f| f.set("owner", "ubuntu:ubuntu 755\n"),
            "mount-root-owner:ubuntu:ubuntu",
        ),
        (
            "extra",
            |f| std::fs::write(f.dir.join("data/stray"), "x").unwrap(),
            "mount-root-extra:stray",
        ),
        (
            "dev",
            |f| std::fs::create_dir(f.dir.join("data/nv-stx-dev")).unwrap(),
            "mount-root-extra:nv-stx-dev",
        ),
        (
            "scratch",
            |f| std::fs::create_dir(f.dir.join("home/nv-stx-run-m0-tel-p30")).unwrap(),
            "scratch:1",
        ),
        (
            "tikv",
            |f| f.set("pdtikv", "4242 ./tikv-server --config c.toml\n"),
            "pd-tikv:1",
        ),
        (
            "guard",
            |f| f.set("probes", "4343 ./card-guard --definition d.json\n"),
            "probe:1",
        ),
        (
            "udp",
            |f| f.set("udp", "UNCONN 0 0 10.9.1.2:7446 0.0.0.0:*\n"),
            "udp-7446:1",
        ),
    ];
    for (name, change, want) in cases {
        let fx = Fx::new(name);
        change(&fx);
        let (rc, v) = fx.run(&[]);
        assert_eq!(
            (rc, v["verdict"].as_str()),
            (4, Some("dirty")),
            "{name}: {v}"
        );
        assert!(
            reasons(&v).iter().any(|r| r == want),
            "{name}: want {want} in {v}"
        );
    }
}

#[test]
fn a_mid_window_snapshot_allows_only_nv_stx_dev() {
    let fx = Fx::new("mid");
    std::fs::create_dir(fx.dir.join("data/nv-stx-dev")).unwrap();
    let (rc, v) = fx.run(&[("SNAP_ALLOW_DEV", "1")]);
    assert_eq!((rc, v["verdict"].as_str()), (0, Some("clean")), "{v}");
    assert_eq!(v["nv_stx_dev_present"], true);
    // Every other rule still applies.
    std::fs::write(fx.dir.join("data/stray"), "x").unwrap();
    let (rc, v) = fx.run(&[("SNAP_ALLOW_DEV", "1")]);
    assert_eq!(rc, 4, "{v}");
    assert_eq!(reasons(&v), vec!["mount-root-extra:stray".to_owned()]);
}

#[test]
fn the_snapshot_reads_no_serial_number() {
    // The redaction rule by construction (XO ruling, 1 November 2026): no committed record holds a device serial, so
    // the tool never reads one.
    let text = std::fs::read_to_string(script()).unwrap();
    assert!(
        !text
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .any(|l| l.to_lowercase().contains("serial")),
        "snapshot.sh must not read a serial"
    );
}
