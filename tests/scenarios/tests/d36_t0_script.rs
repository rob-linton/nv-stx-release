//! D36 T0 stage-harness script checks (`tests/benchmarks/d36-raw-s3/t0/t0.sh`; lane nv-stx2).
//!
//! The script runs with bash against a temporary bindir of stub tools that log their argv, so every gate is exercised
//! without a bed:
//! - **DENY:** the front gates (mode, session, role, architecture, namespace, duplicate, shipped-file sums, test-only
//!   overrides) exit 2 before any tool runs, and a namespace `host-facts classify` refuses means fio never runs (NO
//!   DATA).
//! - **PRESERVE:** with every namespace admitted, the stages run in order, and fio writes only the admitted namespaces
//!   with `--direct=1`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn script() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/benchmarks/d36-raw-s3/t0/t0.sh")
}

fn arch() -> &'static str {
    if std::env::consts::ARCH == "aarch64" {
        "arm64"
    } else {
        "x86_64"
    }
}

fn other_arch() -> &'static str {
    if arch() == "arm64" { "x86_64" } else { "arm64" }
}

/// A stub that appends `<name> <argv>` to `$T0_STUB_LOG`; `host-facts classify` refuses (exit 3) the namespace named
/// in `$T0_STUB_REFUSE`.
fn stub(dir: &Path, name: &str) {
    let body = format!(
        "#!/usr/bin/env bash\nprintf '%s %s\\n' {name} \"$*\" >> \"$T0_STUB_LOG\"\n\
         if [ {name} = host-facts ] && [ \"$1\" = classify ] && [ \"$2\" = \"${{T0_STUB_REFUSE:-none}}\" ]; then exit 3; fi\n\
         if [ {name} = iperf3 ] && [ \"$1\" = --version ]; then echo 'iperf 3.9'; fi\n\
         exit 0\n"
    );
    let p = dir.join(name);
    std::fs::write(&p, body).unwrap();
    let st = Command::new("chmod").arg("755").arg(&p).status().unwrap();
    assert!(st.success());
}

struct Bed {
    root: PathBuf,
    bin: PathBuf,
    path: PathBuf,
    log: PathBuf,
    out: PathBuf,
}

fn bed(tag: &str) -> Bed {
    let root = std::env::temp_dir().join(format!("nvstx-d36-t0-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let (bin, path, out) = (root.join("bin"), root.join("path"), root.join("out"));
    for d in [&bin, &path, &out] {
        std::fs::create_dir_all(d).unwrap();
    }
    for t in ["host-facts", "membw", "crypto-bench"] {
        stub(&bin, t);
    }
    for t in ["fio", "iperf3"] {
        stub(&path, t);
    }
    std::fs::write(
        bin.join("ec2-generic-host.v1.toml"),
        "instance_store_model_strings = [\"Amazon EC2 NVMe Instance Storage\"]\n",
    )
    .unwrap();
    let st = Command::new("bash")
        .arg("-c")
        .arg("cd \"$1\" && sha256sum host-facts membw crypto-bench ec2-generic-host.v1.toml > SHA256SUMS")
        .arg("_")
        .arg(&bin)
        .status()
        .unwrap();
    assert!(st.success());
    let log = root.join("stub.log");
    std::fs::write(&log, "").unwrap();
    Bed {
        root,
        bin,
        path,
        log,
        out,
    }
}

impl Bed {
    fn run(&self, args: &[&str], refuse: Option<&str>, test_env: bool) -> Output {
        let mut c = Command::new("bash");
        c.arg(script()).args(args);
        c.env(
            "PATH",
            format!("{}:{}", self.path.display(), std::env::var("PATH").unwrap()),
        );
        c.env("T0_STUB_LOG", &self.log);
        if test_env {
            c.env("T0_TEST", "1")
                .env("T0_OUTROOT", &self.out)
                .env("T0_SUDO", "");
        }
        if let Some(r) = refuse {
            c.env("T0_STUB_REFUSE", r);
        }
        c.output().unwrap()
    }

    fn log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap()
    }

    fn bin(&self) -> &str {
        self.bin.to_str().unwrap()
    }
}

impl Drop for Bed {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// A stub with its own body (the generic [`stub`] always exits 0).
fn stub_with(dir: &Path, name: &str, body: &str) {
    let p = dir.join(name);
    std::fs::write(&p, format!("#!/usr/bin/env bash\n{body}\n")).unwrap();
    let st = Command::new("chmod").arg("755").arg(&p).status().unwrap();
    assert!(st.success());
}

/// The aarch64 test leg runs workloads in an unmapped user namespace, where `id` reads the overflow id 65534 and
/// chown to it is EINVAL; there the three admitted-path tests failed at `chown $OUTROOT` (diagnosed on the aarch64
/// builder at main fb85ee84: "to 65534:65534 failed (owner 65534:65534; uid_map: )"). The chown only hands a
/// sudo-created output root to the caller.
/// - PRESERVE: a caller that already owns the output root never calls chown. The stub chown fails like the unmapped
///   namespace's, and the run still completes.
/// - DENY: an output root owned by someone else (a stat stub reports 0:0) is chowned to the caller, and a failing
///   chown still stops the run, naming the ids.
#[test]
fn the_output_root_is_chowned_only_when_another_user_owns_it() {
    let fail_chown = "printf 'chown %s\\n' \"$*\" >> \"$T0_STUB_LOG\"\n\
                      echo \"chown: changing ownership of '$2': Invalid argument\" >&2; exit 1";
    let b = bed("chown-own");
    stub_with(&b.path, "chown", fail_chown);
    let s = session("storage", arch());
    let o = b.run(&["storage", b.bin(), &s, "/dev/nvme1n1"], None, true);
    assert_eq!(
        o.status.code(),
        Some(0),
        "PRESERVE: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(!b.log().contains("chown "), "chown was called: {}", b.log());

    let b = bed("chown-other");
    stub_with(&b.path, "chown", fail_chown);
    stub_with(&b.path, "stat", "echo 0:0");
    let o = b.run(&["storage", b.bin(), &s, "/dev/nvme1n1"], None, true);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(2), "DENY: {err}");
    let id = |f: &str| {
        let o = Command::new("id").arg(f).output().unwrap();
        String::from_utf8_lossy(&o.stdout).trim().to_owned()
    };
    let want = format!("{}:{}", id("-u"), id("-g"));
    assert!(
        b.log().contains(&format!("chown {want} ")),
        "chown not called with {want}: {}",
        b.log()
    );
    assert!(
        err.contains(&format!("to {want} failed (owner 0:0")),
        "{err}"
    );
}

fn session(role: &str, a: &str) -> String {
    format!("d36-t0-20261102T0100Z-{role}-{a}")
}

#[test]
fn front_gates_refuse_before_any_tool_runs() {
    let b = bed("gates");
    let s = session("storage", arch());
    let bin = b.bin().to_owned();
    let cases: Vec<Vec<String>> = vec![
        vec![
            "bogus".into(),
            bin.clone(),
            s.clone(),
            "/dev/nvme1n1".into(),
        ],
        vec![
            "storage".into(),
            bin.clone(),
            "d36-t0-bad".into(),
            "/dev/nvme1n1".into(),
        ],
        vec![
            "storage".into(),
            bin.clone(),
            session("client", arch()),
            "/dev/nvme1n1".into(),
        ],
        vec![
            "storage".into(),
            bin.clone(),
            session("storage", other_arch()),
            "/dev/nvme1n1".into(),
        ],
        vec![
            "storage".into(),
            bin.clone(),
            s.clone(),
            "/dev/nvme1n1p1".into(),
        ],
        vec!["storage".into(), bin.clone(), s.clone(), "/dev/sda".into()],
        vec![
            "storage".into(),
            bin.clone(),
            s.clone(),
            "/dev/nvme1n1".into(),
            "/dev/nvme1n1".into(),
        ],
        vec!["storage".into(), bin.clone(), s.clone()],
        vec![
            "client".into(),
            bin.clone(),
            session("client", arch()),
            "10.0.0.x".into(),
        ],
        vec![
            "netserver".into(),
            bin.clone(),
            session("netserver", arch()),
            "extra".into(),
        ],
    ];
    for c in &cases {
        let args: Vec<&str> = c.iter().map(String::as_str).collect();
        let o = b.run(&args, None, true);
        assert_eq!(
            o.status.code(),
            Some(2),
            "{c:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
    // a shipped file that differs from SHA256SUMS
    std::fs::write(b.bin.join("membw"), "#!/usr/bin/env bash\nexit 0\n").unwrap();
    let o = b.run(&["storage", b.bin(), &s, "/dev/nvme1n1"], None, true);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("SHA256SUMS"));
    assert_eq!(b.log(), "", "no tool ran on any refused front gate");
}

#[test]
fn test_only_overrides_are_refused_on_a_bed() {
    let b = bed("override");
    let s = session("storage", arch());
    let o = Command::new("bash")
        .arg(script())
        .args(["storage", b.bin(), &s, "/dev/nvme1n1"])
        .env("T0_OUTROOT", &b.out)
        .env("T0_STUB_LOG", &b.log)
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("test-only"));
    assert_eq!(b.log(), "");
}

#[test]
fn a_refused_namespace_means_nothing_is_written() {
    let b = bed("refuse");
    let s = session("storage", arch());
    let o = b.run(
        &["storage", b.bin(), &s, "/dev/nvme1n1", "/dev/nvme2n1"],
        Some("/dev/nvme2n1"),
        true,
    );
    assert_eq!(
        o.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let log = b.log();
    assert!(log.contains("host-facts classify /dev/nvme1n1"), "{log}");
    assert!(log.contains("host-facts classify /dev/nvme2n1"), "{log}");
    assert!(
        !log.contains("fio --direct"),
        "fio ran despite a refused namespace: {log}"
    );
    let steps = std::fs::read_to_string(b.out.join(&s).join("steps.tsv")).unwrap();
    assert!(
        steps.contains("verdict\tno-data: /dev/nvme2n1 refused by classify"),
        "{steps}"
    );
    assert!(b.out.join(&s).join("SHA256SUMS").is_file());
}

#[test]
fn admitted_namespaces_run_every_stage_in_order() {
    let b = bed("ok");
    let s = session("storage", arch());
    let o = b.run(
        &["storage", b.bin(), &s, "/dev/nvme1n1", "/dev/nvme2n1"],
        None,
        true,
    );
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let log = b.log();
    let pos = |needle: &str| {
        log.find(needle)
            .unwrap_or_else(|| panic!("missing {needle}: {log}"))
    };
    // order: health, both classifies, then the fio steps, membw, crypto-bench, health post
    assert!(pos("host-facts health --out") < pos("host-facts classify /dev/nvme1n1"));
    assert!(pos("host-facts classify /dev/nvme2n1") < pos("fio --direct=1"));
    assert!(pos("fio --direct=1") < pos("membw --mib 8192 --threads 1"));
    assert!(pos("membw --mib 8192 --threads all") < pos("crypto-bench --reps 3"));
    assert!(log.contains("--phase post"));
    // fio only ever targets the admitted namespaces, always with O_DIRECT
    for line in log.lines().filter(|l| l.starts_with("fio --direct")) {
        assert!(line.contains("--direct=1"), "{line}");
        for f in line
            .split_whitespace()
            .filter_map(|w| w.strip_prefix("--filename="))
        {
            assert!(["/dev/nvme1n1", "/dev/nvme2n1"].contains(&f), "{line}");
        }
    }
    let fio_runs = log
        .lines()
        .filter(|l| l.starts_with("fio --direct"))
        .count();
    assert_eq!(
        fio_runs,
        2 * 2 + 2,
        "write and read per device, then write and read for all"
    );
    // the crypto-bench label satisfies crypto-bench's own rule ([a-z0-9-]+) on this architecture
    let label = log
        .lines()
        .find(|l| l.starts_with("crypto-bench"))
        .and_then(|l| l.split("--label ").nth(1))
        .unwrap()
        .trim()
        .to_owned();
    assert!(label.starts_with("d36-t0-"), "{label}");
    assert!(
        label
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-'),
        "{label}"
    );
    let steps = std::fs::read_to_string(b.out.join(&s).join("steps.tsv")).unwrap();
    assert!(steps.contains("verdict\tstorage complete"), "{steps}");
    // the outbox sums check
    let st = Command::new("bash")
        .arg("-c")
        .arg("cd \"$1\" && sha256sum --check --quiet --strict SHA256SUMS")
        .arg("_")
        .arg(b.out.join(&s))
        .status()
        .unwrap();
    assert!(st.success());
    // a session directory is never reused
    let o = b.run(&["storage", b.bin(), &s, "/dev/nvme1n1"], None, true);
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn client_and_netserver_run_the_fabric_stage() {
    let b = bed("net");
    let o = b.run(
        &["netserver", b.bin(), &session("netserver", arch())],
        None,
        true,
    );
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let o = b.run(
        &["client", b.bin(), &session("client", arch()), "10.1.2.3"],
        None,
        true,
    );
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let log = b.log();
    assert_eq!(
        log.lines()
            .filter(|l| l.starts_with("iperf3 -s -1 --json"))
            .count(),
        3,
        "{log}"
    );
    for p in [1, 8, 32] {
        assert!(
            log.contains(&format!("iperf3 -c 10.1.2.3 -t 30 -P {p} --json")),
            "{log}"
        );
    }
    assert!(
        !log.contains("fio --direct"),
        "only the storage mode writes devices: {log}"
    );
}
