//! `nv-stx-scenarios run-set` end to end against an unreachable card (an SSH config whose host refuses the
//! connection, the dry-run pattern of the window plans): a set with one bad plan runs nothing, and a set whose first
//! run cannot reach the card stops after that run with a transport stop. The card's own stop reasons (pull-back,
//! abort, unhealthy probe) are covered by `nv_stx_testkit::runner` tests with the fake transport.
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code

use nv_stx_testkit::runner::sha256_hex;
use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_nv-stx-scenarios")
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// A card-ready copy of the committed `cg-qual-r1-positive` plan with run ID `id`: its one artifact is a local file
/// in `dir`, and the interim provenance names that file's digest at the plan's source revision.
fn plan(dir: &Path, id: &str) -> PathBuf {
    let mut p: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(root().join("tests/benchmarks/m0/runs/cg-qual-r1-positive.json"))
            .unwrap(),
    )
    .unwrap();
    let bin = dir.join(format!("{id}-card-guard"));
    std::fs::write(&bin, b"\x7fELF-not-a-real-guard").unwrap();
    let sha = sha256_hex(&std::fs::read(&bin).unwrap());
    p["run_id"] = id.into();
    p["guard"]["run_id"] = id.into();
    p["scratch_dir"] = format!("/home/ubuntu/nv-stx-run-{id}").into();
    p["artifacts"] = serde_json::json!([{ "local": bin, "name": "card-guard" }]);
    p["provenance"] = serde_json::json!({
        "status": "interim-pre-0.5", "builder_host": "test", "rustc_v": "rustc 1.98.1",
        "git_sha": p["source_revision"], "binaries": [{ "name": "card-guard", "sha256": sha }]
    });
    let path = dir.join(format!("{id}.plan.json"));
    std::fs::write(&path, serde_json::to_vec_pretty(&p).unwrap()).unwrap();
    path
}

fn setup(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nvstx-runset-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("ssh_config"),
        "Host fsp01\n  HostName 127.0.0.1\n  Port 9\n  BatchMode yes\n  ConnectTimeout 2\n",
    )
    .unwrap();
    dir
}

fn run_set(dir: &Path, set: &str) -> (i32, String, String) {
    let set_file = dir.join("set.txt");
    std::fs::write(&set_file, set).unwrap();
    let out = Command::new(bin())
        .arg("run-set")
        .arg("--set")
        .arg(&set_file)
        .arg("--ssh-config")
        .arg(dir.join("ssh_config"))
        .arg("--nvme-t2-idle-rate")
        .arg("0.9957")
        .arg("--out")
        .arg(dir.join("out"))
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn a_bad_plan_in_the_set_means_nothing_runs() {
    let dir = setup("bad");
    let good = plan(&dir, "rs-good-1");
    let set = format!(
        "# window set\n{}\n\n{}\n",
        good.display(),
        dir.join("missing.plan.json").display()
    );
    let (rc, stdout, stderr) = run_set(&dir, &set);
    assert_eq!(rc, 2, "{stdout}{stderr}");
    assert!(stderr.contains("nothing was run"), "{stderr}");
    assert!(!stdout.contains("run-set:"), "no run started: {stdout}");
    assert!(!dir.join("out").exists(), "no run output was written");
    // An idle rate outside the guard's bounds is refused the same way, before anything runs.
    let set = format!("{}\n", good.display());
    let set_file = dir.join("set.txt");
    std::fs::write(&set_file, set).unwrap();
    let out = Command::new(bin())
        .args(["run-set", "--set"])
        .arg(&set_file)
        .arg("--ssh-config")
        .arg(dir.join("ssh_config"))
        .args(["--nvme-t2-idle-rate", "3.0"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("nvme_t2_idle_rate"));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn an_unreachable_card_stops_the_set_after_the_first_run() {
    let dir = setup("down");
    let a = plan(&dir, "rs-a-1");
    let b = plan(&dir, "rs-b-1");
    let (rc, stdout, stderr) = run_set(&dir, &format!("{}\n{}\n", a.display(), b.display()));
    assert_eq!(rc, 3, "{stdout}{stderr}");
    assert!(stdout.contains("run-set: rs-a-1 "), "{stdout}");
    assert!(stdout.contains("stop: transport"), "{stdout}");
    assert!(
        stdout.contains("run-set: 1/2 ran, stopped after rs-a-1: transport"),
        "{stdout}"
    );
    assert!(
        !stdout.contains("run-set: rs-b-1"),
        "the second plan never ran: {stdout}"
    );
    // The first run's record was written as `run` writes it, with the idle rate on the guard definition.
    let rec = std::fs::read_to_string(dir.join("out/rs-a-1/run-record.unpublished.json")).unwrap();
    assert!(rec.contains("\"harness_failure\""), "{rec}");
    assert!(!dir.join("out/rs-b-1").exists());
    std::fs::remove_dir_all(&dir).unwrap();
}
