//! Tests of `tests/benchmarks/m0/card-window/prepare-window.py`, the card-window plan preparation (WP-M0-03 harness):
//! provenance from the builder transcript, plan copies with the window's revision, artifact paths, stage paths and
//! workload rewrites, and its refusals. The fixture artifact's SHA-256 is a constant here (an oracle independent of
//! the tool's own hashing). Each refusal must write nothing.
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code

use std::path::{Path, PathBuf};
use std::process::Command;

const REV: &str = "1111111111111111111111111111111111111111";
/// SHA-256 of `hello\n` (the fixture probe binary's bytes).
const HELLO: &str = "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03";
/// SHA-256 of the empty file (the fixture card-guard).
const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn tool() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../benchmarks/m0/card-window/prepare-window.py")
}

struct Fx {
    dir: PathBuf,
}

impl Fx {
    fn new(name: &str) -> Fx {
        let dir = std::env::temp_dir().join(format!("nvstx-prepwin-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("out-bin")).unwrap();
        std::fs::write(dir.join("out-bin/card-guard"), "").unwrap();
        std::fs::write(dir.join("out-bin/spool_fsync_probe"), "hello\n").unwrap();
        std::fs::write(
            dir.join("transcript.txt"),
            format!(
                "builder: host=ip-1 target=aarch64-unknown-linux-gnu glibc=2.35 nproc=16\n\
                 builder: rustc 1.98.1 (48a229cea 2026-09-01)\nbuilder: git={REV} token=t\n\
                 artifact: card-guard sha256={EMPTY} bytes=0\nartifact: spool_fsync_probe sha256={HELLO} bytes=6\n"
            ),
        )
        .unwrap();
        let plan = |rid: &str, dir_arg: &str| {
            serde_json::json!({
                "schema": "nv-stx.m0.runner.plan.v1", "run_id": rid, "source_revision": "0".repeat(40),
                "artifacts": [{"local": "target/x/card-guard", "name": "card-guard"},
                              {"local": "target/x/spool_fsync_probe", "name": "spool_fsync_probe"}],
                "guard": {"workload": ["./spool_fsync_probe", "--dir", dir_arg, "--seconds", "60"]}
            })
        };
        for (rid, d) in [("p41-boot", "."), ("p41-data", "/mnt/k/nv-stx-scratch")] {
            std::fs::write(
                dir.join(format!("{rid}.plan.json")),
                plan(rid, d).to_string(),
            )
            .unwrap();
        }
        Fx { dir }
    }

    /// Runs the tool with the base arguments, `extra` and both plans; returns the exit code and stderr.
    fn run(&self, rev: &str, extra: &[&str]) -> (i32, String) {
        let d = &self.dir;
        let out = Command::new("python3")
            .arg("-I")
            .arg(tool())
            .args(["--source-revision", rev, "--transcript"])
            .arg(d.join("transcript.txt"))
            .arg("--artifact-dir")
            .arg(d.join("out-bin"))
            .args([
                "--data-mount",
                "/mnt/k",
                "--data-root-allow",
                "nv-stx-dev",
                "--out",
            ])
            .arg(d.join("w"))
            .arg("--set")
            .arg(d.join("set.txt"))
            .args(extra)
            .arg(d.join("p41-boot.plan.json"))
            .arg(d.join("p41-data.plan.json"))
            .output()
            .unwrap();
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    fn wrote_nothing(&self) -> bool {
        !self.dir.join("w").exists() && !self.dir.join("set.txt").exists()
    }
}

impl Drop for Fx {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

const FIX: &str = "p41-data:/mnt/k/nv-stx-scratch=/mnt/k/nv-stx-dev/nv-stx-scratch";

#[test]
fn a_window_is_prepared_from_the_transcript() {
    let fx = Fx::new("ok");
    let (rc, err) = fx.run(REV, &["--rewrite", FIX, "--builder-note", "native aarch64"]);
    assert_eq!(rc, 0, "{err}");
    let prov: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(fx.dir.join("w/provenance.json")).unwrap())
            .unwrap();
    assert_eq!(prov["git_sha"], REV);
    assert_eq!(prov["builder_host"], "ip-1; native aarch64");
    assert_eq!(
        prov["binaries"],
        serde_json::json!([{"name": "card-guard", "sha256": EMPTY}, {"name": "spool_fsync_probe", "sha256": HELLO}])
    );
    let p: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(fx.dir.join("w/plans/p41-data.plan.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(p["source_revision"], REV);
    assert_eq!(p["provenance"], prov);
    assert_eq!(
        p["artifacts"][1]["local"],
        fx.dir
            .join("out-bin/spool_fsync_probe")
            .to_string_lossy()
            .as_ref()
    );
    assert_eq!(
        p["guard"]["workload"][2],
        "/mnt/k/nv-stx-dev/nv-stx-scratch"
    );
    // The set file lists the plans in argument order.
    let set = std::fs::read_to_string(fx.dir.join("set.txt")).unwrap();
    let lines: Vec<&str> = set.lines().filter(|l| !l.starts_with('#')).collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].ends_with("p41-boot.plan.json") && lines[1].ends_with("p41-data.plan.json"));
}

#[test]
fn a_path_at_the_data_mount_root_is_refused() {
    // Window 6's case: the committed plan names the mount root; without the rewrite the window is not prepared.
    let fx = Fx::new("root");
    let (rc, err) = fx.run(REV, &[]);
    assert_eq!(rc, 2, "{err}");
    assert!(
        err.contains(
            "p41-data: workload argument '/mnt/k/nv-stx-scratch' is at the data-mount root"
        ),
        "{err}"
    );
    assert!(fx.wrote_nothing());
}

#[test]
fn refusals_write_nothing() {
    type Break = fn(&Fx);
    let cases: [(&str, Break, &str, &str); 4] = [
        (
            "digest",
            |f| std::fs::write(f.dir.join("out-bin/spool_fsync_probe"), "tampered\n").unwrap(),
            REV,
            "differs from the recorded sha256",
        ),
        (
            "missing",
            |f| std::fs::remove_file(f.dir.join("out-bin/card-guard")).unwrap(),
            REV,
            "no built file",
        ),
        (
            "git",
            |_| {},
            "2222222222222222222222222222222222222222",
            "is not --source-revision",
        ),
        ("unmatched", |_| {}, REV, "matches 0 workload arguments"),
    ];
    for (name, brk, rev, want) in cases {
        let fx = Fx::new(name);
        brk(&fx);
        let extra: &[&str] = if name == "unmatched" {
            &["--rewrite", FIX, "--rewrite", "p41-boot:/nowhere=/x"]
        } else {
            &["--rewrite", FIX]
        };
        let (rc, err) = fx.run(rev, extra);
        assert_eq!(rc, 2, "{name}: {err}");
        assert!(err.contains(want), "{name}: want {want:?} in {err}");
        assert!(fx.wrote_nothing(), "{name}: wrote output");
    }
}
