//! D35 EFA S1 bed script checks (`tests/benchmarks/d35-efa/s1/s1.sh`; lane nv-stx8;
//! `PLANS/implementation/notes/D35-efa-s1-followups.md` F1).
//!
//! The S1 run of 2 November 2026 found `OUTBOX.SHA256SUMS` failing on `s1.log`: the script logged a line after
//! hashing. This test runs the real script in a temporary directory, with stub tools on `PATH` and a stub staged set,
//! in every mode, and requires `sha256sum --check --strict OUTBOX.SHA256SUMS` to pass on the untouched outbox and to
//! fail once one byte is appended to `s1.log`, so the check is shown to cover the log. `NVSTX_S1_SCRIPT` points the
//! test at another copy of the script (how the defective S1 copy was shown to fail it).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn script() -> PathBuf {
    std::env::var_os("NVSTX_S1_SCRIPT")
        .map(PathBuf::from)
        .unwrap_or_else(|| root().join("tests/benchmarks/d35-efa/s1/s1.sh"))
}

fn write_exec(p: &Path, body: &str) {
    fs::write(p, body).unwrap();
    fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
}

fn fresh(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nvstx-s1-test-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

/// The harness: the tools the script and this test need, a stub staged set whose own sums verify, stub vendor tools.
/// Any failure here is a harness failure, reported as such, never a pass.
fn harness(tag: &str) -> (PathBuf, PathBuf, PathBuf) {
    for tool in ["bash", "sha256sum", "timeout", "tee", "grep"] {
        let ok = Command::new("bash")
            .args(["-c", &format!("command -v {tool}")])
            .status()
            .is_ok_and(|s| s.success());
        assert!(ok, "harness: {tool} missing (NO DATA, not a script result)");
    }
    let base = fresh(tag);
    let stage = base.join("stage");
    let bin = base.join("bin");
    fs::create_dir_all(&stage).unwrap();
    fs::create_dir_all(&bin).unwrap();
    fs::copy(script(), stage.join("s1.sh")).unwrap();
    for t in [
        "ct_ffi_37_live",
        "ct_ffi_11_fabric_positive_control",
        "ct_ffi_38_null_shim_refusal",
        "ct_tr_53_libfabric_selection",
    ] {
        write_exec(
            &stage.join(t),
            "#!/bin/sh\necho 'test result: ok. 1 passed; 0 failed'\n",
        );
    }
    fs::write(stage.join("libnvstx_fabric_shim.so.0"), b"stub shim").unwrap();
    let sums = Command::new("bash")
        .current_dir(&stage)
        .args(["-c", "sha256sum ct_* libnvstx_fabric_shim.so.0 > SHA256SUMS && sha256sum -c --quiet SHA256SUMS"])
        .status()
        .unwrap();
    assert!(
        sums.success(),
        "harness: the stub stage's own sums do not verify"
    );
    for (tool, out) in [
        ("fi_info", "libfabric: 2.7.0-stub"),
        ("ibv_devinfo", "hca_id: stub"),
        ("fi_pingpong", "bytes iters total time"),
        ("lsblk", "NAME MODEL SIZE TYPE"),
    ] {
        write_exec(&bin.join(tool), &format!("#!/bin/sh\necho '{out}'\n"));
    }
    (base, stage, bin)
}

fn run_mode(stage: &Path, bin: &Path, args: &[&str]) {
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let out = Command::new("bash")
        .arg(stage.join("s1.sh"))
        .args(args)
        .env("PATH", path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "s1.sh {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn sums_ok(outbox: &Path) -> bool {
    Command::new("sha256sum")
        .args(["--check", "--strict", "--quiet", "OUTBOX.SHA256SUMS"])
        .current_dir(outbox)
        .status()
        .unwrap()
        .success()
}

/// Every mode's outbox verifies untouched (the positive), and a byte appended to `s1.log` makes the same check fail
/// (the negative: the sums really cover the final log).
#[test]
fn s1_outbox_sums_cover_the_final_log_in_every_mode() {
    let (base, stage, bin) = harness("modes");
    let cases: [(&str, Vec<&str>); 3] = [
        ("e0e2", vec!["e0e2"]),
        ("e1-server", vec!["e1-server"]),
        ("e1-client", vec!["e1-client", "127.0.0.1"]),
    ];
    for (name, mut args) in cases {
        let outbox = base.join(format!("out-{name}"));
        args.push(outbox.to_str().unwrap());
        run_mode(&stage, &bin, &args);
        let sums = fs::read_to_string(outbox.join("OUTBOX.SHA256SUMS")).unwrap();
        assert!(
            sums.contains("./s1.log"),
            "{name}: s1.log not hashed: {sums}"
        );
        assert!(
            sums_ok(&outbox),
            "{name}: the untouched outbox does not verify"
        );
        // The script's own record: the staged set verified before and after.
        let log = fs::read_to_string(outbox.join("s1.log")).unwrap();
        assert!(
            log.contains("health pre: staged-set sha256 check rc=0"),
            "{name}: {log}"
        );
        assert!(
            log.contains("health post: staged-set sha256 check rc=0"),
            "{name}: {log}"
        );
        // The negative half on the same outbox.
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(outbox.join("s1.log"))
            .unwrap();
        std::io::Write::write_all(&mut f, b"x").unwrap();
        assert!(!sums_ok(&outbox), "{name}: an appended log still verifies");
    }
    // E2-null logged a passing result line for each of the four stub executables.
    let log = fs::read_to_string(base.join("out-e0e2/s1.log")).unwrap();
    for t in [
        "ct_ffi_37_live",
        "ct_ffi_11_fabric_positive_control",
        "ct_ffi_38_null_shim_refusal",
        "ct_tr_53_libfabric_selection",
    ] {
        assert!(
            log.contains(&format!("E2-null {t} rc=0 test result: ok.")),
            "{t}: {log}"
        );
    }
    let _ = fs::remove_dir_all(&base);
}
