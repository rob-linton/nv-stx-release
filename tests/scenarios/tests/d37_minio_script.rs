//! D37 MinIO comparator script checks (`tests/benchmarks/d36-raw-s3/t1/minio/minio-baseline.sh`; lane nv-stx3).
//!
//! The script runs with bash against stub `minio`, `mc` and `curl`, so every gate is exercised without a bed. The real
//! MinIO run is the workstation proof under `evidence/runs/d37-minio-source-build-20261102/`.
//! - **DENY:** usage gates exit 2 before any tool runs, including a public or wildcard `--listen` (mitigation for the
//!   advisories open at the last community release) and test-only overrides without `D37_TEST=1`. A binary that
//!   differs from its pin, credentials wider than 0600 and a drive that is not a mountpoint are NO DATA (3), and
//!   `minio` never starts. MinIO's SUBNET refusal is NO DATA with its cause. `health` fails while `cluster` is 503,
//!   even with `live` 200. `fetch` refuses a source build that is not the pinned bytes, a missing `--minio-build`, a
//!   pin line in the old five-column format and a published sum that disagrees; it has no minimum release age (D30).
//! - **PRESERVE:** start, health, info (parity read back), perf-object, perf-net, stop and a second stop all succeed,
//!   with records that carry the source-build provenance. The root password reaches the `minio` and `mc`
//!   environments, and never an argv, a log, a record or a stdout/stderr file.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const PASSWORD: &str = "Zq8testpasswordNOTsecret0042";
const MINIO_TAG: &str = "RELEASE.2025-10-15T17-29-55Z";
const MINIO_COMMIT: &str = "9e49d5e7a648f00e26f2246f4dc28e6b07f8c84a";

fn script() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/benchmarks/d36-raw-s3/t1/minio/minio-baseline.sh")
}

fn host_arch() -> &'static str {
    if std::env::consts::ARCH == "aarch64" {
        "arm64"
    } else {
        "amd64"
    }
}

fn write_exec(p: &Path, body: &str) {
    std::fs::write(p, body).unwrap();
    assert!(
        Command::new("chmod")
            .arg("755")
            .arg(p)
            .status()
            .unwrap()
            .success()
    );
}

fn sha256(p: &Path) -> String {
    let out = Command::new("sha256sum").arg(p).output().unwrap();
    String::from_utf8(out.stdout)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned()
}

struct Bed {
    root: PathBuf,
    bin: PathBuf,
    stub: PathBuf,
    path: PathBuf,
    outbox: PathBuf,
    run: PathBuf,
    drives: Vec<PathBuf>,
    pins: PathBuf,
    creds: PathBuf,
    ca: PathBuf,
}

impl Drop for Bed {
    fn drop(&mut self) {
        // never leave a stub server behind, whatever the test did
        if let Ok(pid) = std::fs::read_to_string(self.run.join("minio.pid")) {
            let _ = Command::new("kill").arg("-9").arg(pid.trim()).status();
        }
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn bed(tag: &str) -> Bed {
    let root = std::env::temp_dir().join(format!("nvstx-d37-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let (bin, stub, path, outbox, run) = (
        root.join("bin"),
        root.join("stub"),
        root.join("path"),
        root.join("outbox"),
        root.join("run"),
    );
    for d in [&bin, &stub, &path, &outbox] {
        std::fs::create_dir_all(d).unwrap();
    }
    let drives: Vec<PathBuf> = (1..=4).map(|i| root.join(format!("drive{i}"))).collect();
    for d in &drives {
        std::fs::create_dir_all(d).unwrap();
    }
    // minio: records argv and whether the password reached its environment, then stays alive as a server would
    write_exec(
        &bin.join("minio"),
        "#!/usr/bin/env bash\nprintf 'minio %s\\n' \"$*\" >> \"$D37_STUB/log\"\n\
         if [ \"${MINIO_ROOT_PASSWORD:-}\" = \"$D37_STUB_PW\" ]; then echo pw=yes > \"$D37_STUB/minio.env\"; \
         else echo pw=no > \"$D37_STUB/minio.env\"; fi\n\
         while :; do sleep 0.2; done\n",
    );
    // mc: records argv and whether MC_HOST_d37 carries the password; perf is refused while $D37_STUB/gate exists
    write_exec(
        &bin.join("mc"),
        "#!/usr/bin/env bash\nprintf 'mc %s\\n' \"$*\" >> \"$D37_STUB/log\"\n\
         case \"${MC_HOST_d37:-}\" in *\"$D37_STUB_PW\"*) echo pw=yes > \"$D37_STUB/mc.env\" ;; *) echo pw=no > \"$D37_STUB/mc.env\" ;; esac\n\
         shift 2\n\
         if [ \"$1 $2\" = 'admin info' ]; then echo '{\"status\":\"success\",\"info\":{\"mode\":\"online\",\"backend\":{\"backendType\":\"Erasure\",\"standardSCParity\":2}}}'; exit 0; fi\n\
         if [ \"$1\" = mb ]; then echo '{\"status\":\"success\"}'; exit 0; fi\n\
         if [ \"$1\" = stat ]; then [ -e \"$D37_STUB/statfail\" ] && exit 1; echo '{\"status\":\"success\",\"type\":\"folder\"}'; exit 0; fi\n\
         if [ \"$1 $2\" = 'support perf' ]; then\n\
           if [ -e \"$D37_STUB/gate\" ]; then echo '{\"status\":\"error\",\"error\":{\"cause\":{\"message\":\"Please register the cluster first by running '\\''mc license register d37'\\''\"}}}'; exit 1; fi\n\
           echo '{\"status\":\"ok\"}'; exit 0\n\
         fi\nexit 9\n",
    );
    // curl: health codes come from $D37_STUB/{live,cluster} (default 200); -o downloads copy from $D37_STUB/fetch
    write_exec(
        &path.join("curl"),
        "#!/usr/bin/env bash\nprintf 'curl %s\\n' \"$*\" >> \"$D37_STUB/log\"\nout=; url=\"${!#}\"\n\
         while [ \"$#\" -gt 0 ]; do [ \"$1\" = -o ] && out=$2; shift; done\n\
         case \"$url\" in\n\
           */minio/health/live) cat \"$D37_STUB/live\" 2>/dev/null || printf 200; exit 0 ;;\n\
           */minio/health/cluster) cat \"$D37_STUB/cluster\" 2>/dev/null || printf 200; exit 0 ;;\n\
           https://github.com/*) src=\"$D37_STUB/fetch/${url##*/}\"; [ -f \"$src\" ] || exit 22; cp \"$src\" \"$out\"; exit 0 ;;\n\
         esac\nexit 7\n",
    );
    let pins = root.join("pins.tsv");
    let arch = host_arch();
    std::fs::write(
        &pins,
        format!(
            "# test pins\nminio\t{arch}\t{MINIO_TAG}\t{}\t2025-10-16T19:33:51Z\tsource-build\t{MINIO_COMMIT}\tgo1.24.8\n\
             mc\t{arch}\tRELEASE.2025-08-13T08-35-41Z\t{}\t2025-09-07T04:51:50Z\tgithub-release\t-\t-\n",
            sha256(&bin.join("minio")),
            sha256(&bin.join("mc"))
        ),
    )
    .unwrap();
    let creds = root.join("creds");
    std::fs::write(
        &creds,
        format!("MINIO_ROOT_USER=d37test\nMINIO_ROOT_PASSWORD={PASSWORD}\n"),
    )
    .unwrap();
    assert!(
        Command::new("chmod")
            .arg("600")
            .arg(&creds)
            .status()
            .unwrap()
            .success()
    );
    let ca = root.join("ca.crt");
    for f in ["ca.crt", "server.crt", "server.key"] {
        std::fs::write(root.join(f), format!("stub {f}\n")).unwrap();
    }
    Bed {
        root,
        bin,
        stub,
        path,
        outbox,
        run,
        drives,
        pins,
        creds,
        ca,
    }
}

impl Bed {
    fn base_env(&self, cmd: &mut Command) {
        let path = format!("{}:{}", self.path.display(), std::env::var("PATH").unwrap());
        cmd.env("PATH", path)
            .env("D37_STUB", &self.stub)
            .env("D37_STUB_PW", PASSWORD)
            .env("D37_TEST", "1")
            .env("D37_PINS", &self.pins)
            .env("D37_NO_MOUNTCHECK", "1")
            .env("D37_START_TIMEOUT", "5");
    }

    fn common(&self, sub: &str) -> Vec<String> {
        vec![
            sub.into(),
            "--session".into(),
            "d37-test".into(),
            "--outbox".into(),
            self.outbox.display().to_string(),
            "--run-dir".into(),
            self.run.display().to_string(),
            "--listen".into(),
            "127.0.0.1:19999".into(),
            "--bin".into(),
            self.bin.display().to_string(),
            "--creds".into(),
            self.creds.display().to_string(),
        ]
    }

    fn start_args(&self) -> Vec<String> {
        let mut a = self.common("start");
        let drives: Vec<String> = self
            .drives
            .iter()
            .map(|d| d.display().to_string())
            .collect();
        a.extend([
            "--drives".into(),
            drives.join(","),
            "--parity".into(),
            "2".into(),
            "--cert".into(),
            self.root.join("server.crt").display().to_string(),
            "--key".into(),
            self.root.join("server.key").display().to_string(),
            "--ca".into(),
            self.ca.display().to_string(),
        ]);
        a
    }

    fn run(&self, args: &[String], tweak: impl FnOnce(&mut Command)) -> Output {
        let mut cmd = Command::new("bash");
        cmd.arg(script()).args(args);
        self.base_env(&mut cmd);
        tweak(&mut cmd);
        cmd.output().unwrap()
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.stub.join("log")).unwrap_or_default()
    }

    fn record(&self, sub: &str, seq: u32) -> serde_json::Value {
        let p = self
            .outbox
            .join("d37-test")
            .join(format!("minio-{sub}-{seq}.json"));
        serde_json::from_str(
            &std::fs::read_to_string(&p).unwrap_or_else(|_| panic!("no {}", p.display())),
        )
        .unwrap()
    }

    fn set(&self, name: &str, value: &str) {
        std::fs::write(self.stub.join(name), value).unwrap();
    }
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

/// Every file under `dir`, recursively, contains no occurrence of the password.
fn assert_no_password(dir: &Path) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let p = entry.unwrap().path();
        if p.is_dir() {
            assert_no_password(&p);
        } else if let Ok(text) = std::fs::read(&p) {
            assert!(
                !String::from_utf8_lossy(&text).contains(PASSWORD),
                "password found in {}",
                p.display()
            );
        }
    }
}

#[test]
fn d37_usage_gates_exit_2_before_any_tool() {
    let b = bed("usage");
    let mut cases: Vec<Vec<String>> = vec![vec![], vec!["launch".into()]];
    for listen in [
        "0.0.0.0:9000",
        "8.8.8.8:9000",
        "172.32.0.1:9000",
        "127.0.0.1:70000",
        "localhost:9000",
    ] {
        let mut a = b.start_args();
        let i = a.iter().position(|x| x == "--listen").unwrap();
        a[i + 1] = listen.into();
        cases.push(a);
    }
    let mut upper = b.start_args();
    upper[2] = "D37-Test".into();
    cases.push(upper);
    let mut dup = b.start_args();
    let i = dup.iter().position(|x| x == "--drives").unwrap();
    dup[i + 1] = format!("{0},{0}", b.drives[0].display());
    cases.push(dup);
    let mut parity = b.start_args();
    let i = parity.iter().position(|x| x == "--parity").unwrap();
    parity[i + 1] = "3".into();
    cases.push(parity);
    // DENY: the S4.12 EC A/B's start health wait outside 1..600 s, or not a plain decimal
    for bad in ["0", "601", "010", "abc", "-5", "1e3", ""] {
        cases.push(with(b.start_args(), &["--start-timeout", bad]));
    }
    for args in cases {
        let o = b.run(&args, |_| {});
        assert_eq!(
            code(&o),
            2,
            "{args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
    // test-only overrides are refused on a bed (no D37_TEST)
    let o = b.run(&b.start_args(), |c| {
        c.env_remove("D37_TEST");
    });
    assert_eq!(code(&o), 2);
    assert!(String::from_utf8_lossy(&o.stderr).contains("test-only"));
    assert!(
        !b.log().contains("minio server"),
        "no tool may run: {}",
        b.log()
    );
    // PRESERVE half of the listen rule: each private range is accepted (the start then proceeds)
    for listen in ["10.1.2.3:9000", "172.16.0.9:9000", "192.168.4.5:9000"] {
        let mut a = b.start_args();
        let i = a.iter().position(|x| x == "--listen").unwrap();
        a[i + 1] = listen.into();
        let o = b.run(&a, |_| {});
        assert_eq!(
            code(&o),
            0,
            "{listen}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        let o = b.run(&b.common("stop"), |_| {});
        assert_eq!(code(&o), 0);
    }
}

#[test]
fn d37_pin_mismatch_is_no_data_and_starts_nothing() {
    let b = bed("pin");
    std::fs::write(b.bin.join("mc"), "#!/usr/bin/env bash\necho tampered\n").unwrap();
    let o = b.run(&b.start_args(), |_| {});
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(b.record("start", 1)["cause"], "sha256-mismatch-mc");
    assert!(!b.log().contains("minio server"));
    assert!(!b.run.join("minio.pid").exists());
}

#[test]
fn d37_bad_credentials_and_unmounted_drives_are_no_data() {
    let b = bed("creds");
    assert!(
        Command::new("chmod")
            .arg("644")
            .arg(&b.creds)
            .status()
            .unwrap()
            .success()
    );
    let o = b.run(&b.start_args(), |_| {});
    assert_eq!(code(&o), 3);
    assert_eq!(b.record("start", 1)["cause"], "creds-mode-not-0600");
    assert!(
        Command::new("chmod")
            .arg("600")
            .arg(&b.creds)
            .status()
            .unwrap()
            .success()
    );
    std::fs::write(
        &b.creds,
        "MINIO_ROOT_USER=d37test\nMINIO_ROOT_PASSWORD=has@special:chars\n",
    )
    .unwrap();
    let o = b.run(&b.start_args(), |_| {});
    assert_eq!(code(&o), 3);
    assert_eq!(
        b.record("start", 2)["cause"],
        "creds-password-must-be-8-128-alphanumerics"
    );
    std::fs::write(
        &b.creds,
        format!("MINIO_ROOT_USER=d37test\nMINIO_ROOT_PASSWORD={PASSWORD}\nEXTRA=1\n"),
    )
    .unwrap();
    let o = b.run(&b.start_args(), |_| {});
    assert_eq!(code(&o), 3);
    assert_eq!(b.record("start", 3)["cause"], "creds-unexpected-line");
    // a temporary directory is not a mountpoint: without the test override that is NO DATA
    std::fs::write(
        &b.creds,
        format!("MINIO_ROOT_USER=d37test\nMINIO_ROOT_PASSWORD={PASSWORD}\n"),
    )
    .unwrap();
    let o = b.run(&b.start_args(), |c| {
        c.env_remove("D37_NO_MOUNTCHECK");
    });
    assert_eq!(code(&o), 3);
    assert_eq!(b.record("start", 4)["cause"], "drive-not-a-mountpoint");
    assert!(!b.log().contains("minio server"));
    assert_no_password(&b.outbox);
}

#[test]
fn d37_full_cycle_records_everything_and_never_leaks_the_password() {
    let b = bed("cycle");
    let o = b.run(&b.start_args(), |_| {});
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let start = b.record("start", 1);
    assert_eq!(start["rc"], 0);
    assert_eq!(start["parity_requested"], 2);
    assert_eq!(start["env"]["MINIO_ROOT_PASSWORD"], "<redacted>");
    assert_eq!(start["env"]["MINIO_ROOT_USER"], "<redacted>");
    assert_eq!(start["env"]["MINIO_STORAGE_CLASS_STANDARD"], "EC:2");
    assert_eq!(
        start["minio_pin"], "minio",
        "the release pin, not the profile kit's symbols row"
    );
    let minio = &start["releases"]["minio"];
    assert_eq!(minio["tag"], MINIO_TAG);
    assert_eq!(minio["source"], "source-build");
    assert_eq!(minio["commit"], MINIO_COMMIT);
    assert_eq!(minio["toolchain"], "go1.24.8");
    assert_eq!(
        minio["sha256"].as_str().unwrap(),
        sha256(&b.bin.join("minio"))
    );
    let mc = &start["releases"]["mc"];
    assert_eq!(mc["sha256"].as_str().unwrap(), sha256(&b.bin.join("mc")));
    assert_eq!(mc["source"], "github-release");
    assert!(mc["commit"].is_null() && mc["toolchain"].is_null());
    let adv: Vec<&str> = start["known_advisories"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(adv.len(), 7, "{adv:?}");
    assert!(adv.contains(&"GHSA-hv4r-mvr4-25vw") && adv.contains(&"GHSA-9c4q-hq6p-c237"));
    assert!(
        !adv.contains(&"GHSA-jjjj-jwhf-8rgr"),
        "fixed in the pinned tag"
    );
    assert_eq!(start["drives"].as_array().unwrap().len(), 4);
    assert!(
        start["minio_command"]
            .as_str()
            .unwrap()
            .contains("--certs-dir")
    );
    assert!(b.log().contains("minio server --address 127.0.0.1:19999"));
    // a second start finds the healthy instance and starts nothing new
    let o = b.run(&b.start_args(), |_| {});
    assert_eq!(code(&o), 0);
    assert!(
        b.record("start", 2)["result"]
            .as_str()
            .unwrap()
            .starts_with("already running")
    );
    assert_eq!(b.log().matches("minio server").count(), 1);
    for (sub, expect) in [
        ("health", 0),
        ("info", 0),
        ("perf-object", 0),
        ("perf-net", 0),
    ] {
        let o = b.run(&b.common(sub), |_| {});
        assert_eq!(
            code(&o),
            expect,
            "{sub}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
    assert_eq!(b.record("info", 1)["parity_accepted"], 2);
    assert!(
        b.record("perf-net", 1)["result"]
            .as_str()
            .unwrap()
            .starts_with("no MinIO equivalent on one node")
    );
    // PRESERVE: the credentials reached both environments
    assert_eq!(
        std::fs::read_to_string(b.stub.join("minio.env"))
            .unwrap()
            .trim(),
        "pw=yes"
    );
    assert_eq!(
        std::fs::read_to_string(b.stub.join("mc.env"))
            .unwrap()
            .trim(),
        "pw=yes"
    );
    // stop without --bin identifies the server by its --certs-dir; a second stop is a no-op
    let stop: Vec<String> = b.common("stop")[..9].to_vec();
    let o = b.run(&stop, |_| {});
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(
        b.record("stop", 1)["result"]
            .as_str()
            .unwrap()
            .starts_with("stopped")
    );
    assert!(!b.run.join("minio.pid").exists());
    let o = b.run(&stop, |_| {});
    assert_eq!(code(&o), 0);
    assert_eq!(b.record("stop", 2)["result"], "not running");
    // DENY: the password is in no argv (the stub log), record, stdout, stderr or run-dir file
    assert!(!b.log().contains(PASSWORD));
    assert_no_password(&b.outbox);
    assert_no_password(&b.run);
}

#[test]
fn d37_subnet_gate_is_no_data_with_its_cause() {
    let b = bed("gate");
    assert_eq!(code(&b.run(&b.start_args(), |_| {})), 0);
    b.set("gate", "1");
    for (i, sub) in ["perf-drive", "perf-net", "perf-object"].iter().enumerate() {
        let o = b.run(&b.common(sub), |_| {});
        assert_eq!(code(&o), 3, "{sub}");
        let r = b.record(sub, 1);
        assert_eq!(r["cause"], "subnet-registration-required", "{sub} ({i})");
        let out = std::fs::read_to_string(
            b.outbox
                .join("d37-test")
                .join(format!("minio-{sub}-1.stdout")),
        )
        .unwrap();
        assert!(
            out.contains("register the cluster first"),
            "raw output kept"
        );
    }
    assert_eq!(code(&b.run(&b.common("stop"), |_| {})), 0);
}

#[test]
fn d37_health_needs_cluster_not_just_live() {
    let b = bed("health");
    assert_eq!(code(&b.run(&b.start_args(), |_| {})), 0);
    b.set("live", "200");
    b.set("cluster", "503");
    let o = b.run(&b.common("health"), |_| {});
    assert_eq!(code(&o), 1, "live 200 alone must not pass");
    assert_eq!(b.record("health", 1)["result"], "live=200 cluster=503");
    b.set("cluster", "200");
    assert_eq!(code(&b.run(&b.common("health"), |_| {})), 0);
    assert_eq!(code(&b.run(&b.common("stop"), |_| {})), 0);
    // a server that never reaches cluster health within the window is NO DATA, and it is stopped again
    b.set("cluster", "503");
    let o = b.run(&b.start_args(), |_| {});
    assert_eq!(code(&o), 3);
    assert!(
        b.record("start", 2)["cause"]
            .as_str()
            .unwrap()
            .starts_with("not-healthy-within-")
    );
    assert!(!b.run.join("minio.pid").exists());
    // ALLOW: --start-timeout sets the wait (here over the test's D37_START_TIMEOUT of 5 s) and names it in the cause
    let o = b.run(&with(b.start_args(), &["--start-timeout", "1"]), |_| {});
    assert_eq!(code(&o), 3);
    assert_eq!(b.record("start", 3)["cause"], "not-healthy-within-1s");
    assert!(!b.run.join("minio.pid").exists());
}

#[test]
fn d37_fetch_verifies_pins_published_sums_and_age() {
    let b = bed("fetch");
    let arch = host_arch();
    // mc is a GitHub release asset with a published .sha256sum; minio is a source build (no asset to download)
    let src = b.stub.join("fetch");
    std::fs::create_dir_all(&src).unwrap();
    let mc_asset = format!("mc.linux-{arch}.RELEASE.2025-08-13T08-35-41Z");
    std::fs::copy(b.bin.join("mc"), src.join(&mc_asset)).unwrap();
    std::fs::write(
        src.join(format!("{mc_asset}.sha256sum")),
        format!("{} {mc_asset}\n", sha256(&b.bin.join("mc"))),
    )
    .unwrap();
    let fetch = |out: &str, build: Option<&Path>, pins: Option<&Path>| {
        let mut args: Vec<String> = vec![
            "fetch".into(),
            "--arch".into(),
            arch.into(),
            "--out".into(),
            b.root.join(out).display().to_string(),
        ];
        if let Some(p) = build {
            args.push("--minio-build".into());
            args.push(p.display().to_string());
        }
        b.run(&args, |c| {
            if let Some(p) = pins {
                c.env("D37_PINS", p);
            }
        })
    };
    let built = b.bin.join("minio");
    // PRESERVE: the source build equals its pin, mc matches its pin and published sum, both old enough
    let o = fetch("good", Some(&built), None);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let sums = std::fs::read_to_string(b.root.join("good/SHA256SUMS")).unwrap();
    assert!(sums.contains(&sha256(&built)) && sums.contains(&sha256(&b.bin.join("mc"))));
    let rel = std::fs::read_to_string(b.root.join("good/RELEASE.tsv")).unwrap();
    assert!(rel.contains(&format!("{MINIO_TAG}\t{}", sha256(&built))));
    assert!(rel.contains("\tsource-build\n") && rel.contains("\tgithub-release\n"));
    assert!(
        !b.log().contains(&format!("minio.linux-{arch}")),
        "minio is never downloaded"
    );
    // DENY: a source-build pin without --minio-build is a usage error, nothing staged
    let o = fetch("nobuild", None, None);
    assert_eq!(code(&o), 2, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!b.root.join("nobuild/minio").exists());
    // DENY: a --minio-build whose bytes are not the pin (here: the mc stub) is NO DATA and not kept
    let o = fetch("wrongbuild", Some(&b.bin.join("mc")), None);
    assert_eq!(code(&o), 3);
    assert!(String::from_utf8_lossy(&o.stderr).contains("source-build pin"));
    assert!(
        !b.root.join("wrongbuild/minio").exists(),
        "a rejected build is not kept"
    );
    // DENY: a pin file in the old five-column format has no usable pin
    let old = b.root.join("old-pins.tsv");
    std::fs::write(
        &old,
        format!(
            "minio\t{arch}\t{MINIO_TAG}\t{}\t2025-10-16T19:33:51Z\n",
            sha256(&built)
        ),
    )
    .unwrap();
    assert_eq!(code(&fetch("oldpins", Some(&built), Some(&old))), 3);
    // PRESERVE: no minimum release age (D30; the 2-week rule removed for good, 6 November 2026). Both pins dated in the
    // future, which any age gate would refuse, are staged on their bytes and published sum alone
    let fresh = b.root.join("fresh-pins.tsv");
    let pins = std::fs::read_to_string(&b.pins).unwrap();
    std::fs::write(
        &fresh,
        pins.replace("2025-10-16T19:33:51Z", "2099-01-01T00:00:00Z")
            .replace("2025-09-07T04:51:50Z", "2099-01-01T00:00:00Z"),
    )
    .unwrap();
    let o = fetch("fresh", Some(&built), Some(&fresh));
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(
        std::fs::read_to_string(b.root.join("fresh/RELEASE.tsv"))
            .unwrap()
            .contains("2099-01-01T00:00:00Z")
    );
    // DENY: the published .sha256sum disagrees with the pin
    std::fs::write(
        src.join(format!("{mc_asset}.sha256sum")),
        format!("{} mc\n", "0".repeat(64)),
    )
    .unwrap();
    let o = fetch("badsum", Some(&built), None);
    assert_eq!(code(&o), 3);
    assert!(
        !b.root.join("badsum/mc").exists(),
        "a rejected binary is not kept"
    );
}

#[test]
fn d37_a_symbolised_build_passes_only_on_its_own_pin() {
    // S4.12 P1a profile kit (XO ruling (a), 15 Nov 2026): `minio-source-build.sh --symbols` keeps the symbol tables, so
    // it is other bytes than the release pin. fetch and start accept it as `minio` only when it equals the pins row
    // `minio-symbols`, and RELEASE.tsv and the call record name that row.
    let b = bed("sym");
    let arch = host_arch();
    let src = b.stub.join("fetch");
    std::fs::create_dir_all(&src).unwrap();
    let mc_asset = format!("mc.linux-{arch}.RELEASE.2025-08-13T08-35-41Z");
    std::fs::copy(b.bin.join("mc"), src.join(&mc_asset)).unwrap();
    std::fs::write(
        src.join(format!("{mc_asset}.sha256sum")),
        format!("{} {mc_asset}\n", sha256(&b.bin.join("mc"))),
    )
    .unwrap();
    let sym = b.root.join("minio.symbols");
    let release = std::fs::read_to_string(b.bin.join("minio")).unwrap();
    write_exec(&sym, &format!("{release}# symbols kept\n"));
    let with_sym = b.root.join("pins-sym.tsv");
    std::fs::write(
        &with_sym,
        format!(
            "{}minio-symbols\t{arch}\t{MINIO_TAG}\t{}\t2025-10-16T19:33:51Z\tsource-build\t{MINIO_COMMIT}\tgo1.24.8\n",
            std::fs::read_to_string(&b.pins).unwrap(),
            sha256(&sym)
        ),
    )
    .unwrap();
    let fetch = |out: &str, pins: &Path| {
        let args: Vec<String> = vec![
            "fetch".into(),
            "--arch".into(),
            arch.into(),
            "--out".into(),
            b.root.join(out).display().to_string(),
            "--minio-build".into(),
            sym.display().to_string(),
        ];
        b.run(&args, |c| {
            c.env("D37_PINS", pins);
        })
    };
    // DENY: without a minio-symbols row the symbolised bytes are not the pin
    let o = fetch("nosym", &b.pins);
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!b.root.join("nosym/minio").exists());
    // ALLOW: on its own row, staged as `minio`, and RELEASE.tsv names the row
    let o = fetch("sym", &with_sym);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(sha256(&b.root.join("sym/minio")), sha256(&sym));
    let rel = std::fs::read_to_string(b.root.join("sym/RELEASE.tsv")).unwrap();
    assert!(
        rel.starts_with(&format!(
            "minio-symbols\t{arch}\t{MINIO_TAG}\t{}\t",
            sha256(&sym)
        )),
        "{rel}"
    );
    // DENY: start with the symbolised binary and no minio-symbols row is NO DATA; nothing starts
    std::fs::copy(&sym, b.bin.join("minio")).unwrap();
    let o = b.run(&b.start_args(), |_| {});
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(b.record("start", 1)["cause"], "sha256-mismatch-minio");
    assert!(!b.log().contains("minio server"));
    // ALLOW: with the row, the server starts and the record says which pin it ran on
    let o = b.run(&b.start_args(), |c| {
        c.env("D37_PINS", &with_sym);
    });
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let start = b.record("start", 2);
    assert_eq!(start["minio_pin"], "minio-symbols");
    assert_eq!(
        start["releases"]["minio-symbols"]["sha256"]
            .as_str()
            .unwrap(),
        sha256(&sym)
    );
    let _ = b.run(&b.common("stop"), |c| {
        c.env("D37_PINS", &with_sym);
    });
}

fn with(mut a: Vec<String>, extra: &[&str]) -> Vec<String> {
    a.extend(extra.iter().map(|s| s.to_string()));
    a
}

fn pid_of(b: &Bed) -> String {
    std::fs::read_to_string(b.run.join("minio.pid"))
        .unwrap_or_default()
        .trim()
        .to_owned()
}

fn alive(pid: &str) -> bool {
    !pid.is_empty()
        && Command::new("kill")
            .args(["-0", pid])
            .status()
            .unwrap()
            .success()
}

#[test]
fn d37_bucket_creates_once_and_validates_the_name() {
    let b = bed("bucket");
    let o = b.run(&b.start_args(), |_| {});
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    // DENY: names outside the S3 grammar, an IPv4 shape and `..` are usage errors, and no mc runs
    for bad in ["Bad_Name", "ab", "a..b", "192.168.0.1", "-abc", "abc-"] {
        let o = b.run(&with(b.common("bucket"), &["--name", bad]), |_| {});
        assert_eq!(code(&o), 2, "--name {bad}");
    }
    assert!(!b.log().contains(" mb "), "no mc call for a bad name");
    let a = with(b.common("bucket"), &["--name", "d36"]);
    // DENY: not healthy is NO DATA, before any mc call
    b.set("cluster", "503");
    assert_eq!(code(&b.run(&a, |_| {})), 3);
    assert!(!b.log().contains(" mb "));
    std::fs::remove_file(b.stub.join("cluster")).unwrap();
    // PRESERVE: mb then stat; the record names both commands without the password
    let o = b.run(&a, |_| {});
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let log = b.log();
    assert!(log.contains(" mb --ignore-existing d37/d36"), "{log}");
    assert!(log.contains(" stat d37/d36 --json"), "{log}");
    let r = b.record("bucket", 2);
    assert_eq!(r["rc"], 0);
    assert_eq!(r["result"], "bucket d36 exists");
    assert!(r["mc_command"].as_str().unwrap().contains("stat d37/d36"));
    // idempotent
    assert_eq!(code(&b.run(&a, |_| {})), 0);
    // DENY: a bucket that cannot be found after mb is a product failure (rc 1), never ok
    b.set("statfail", "1");
    assert_eq!(code(&b.run(&a, |_| {})), 1);
    assert_no_password(&b.outbox);
    assert_no_password(&b.run);
}

#[test]
fn d37_empty_wipes_only_our_drive_dirs_and_restarts() {
    let b = bed("empty");
    let plant = |b: &Bed| {
        for d in &b.drives {
            std::fs::create_dir_all(d.join("minio/.minio.sys/tmp")).unwrap();
            std::fs::write(d.join("minio/.minio.sys/tmp/lingering"), "x").unwrap();
            std::fs::write(d.join("keep"), "outside minio/").unwrap();
        }
    };
    let planted = |b: &Bed| {
        b.drives
            .iter()
            .all(|d| d.join("minio/.minio.sys/tmp/lingering").exists())
    };
    let e = b.common("empty");
    plant(&b);
    // DENY: never started (no server.conf) is NO DATA and nothing is wiped
    assert_eq!(code(&b.run(&e, |_| {})), 3);
    assert!(planted(&b));
    // DENY: a drive with a `..` segment is refused by start
    let mut bad = b.start_args();
    let i = bad.iter().position(|s| s == "--drives").unwrap() + 1;
    bad[i] = format!("{}/x/..", b.drives[0].display());
    assert_eq!(code(&b.run(&bad, |_| {})), 2);
    let o = b.run(&b.start_args(), |_| {});
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let first = pid_of(&b);
    plant(&b);

    // PRESERVE: only <drive>/minio is wiped, the server restarts and is healthy, free space is recorded
    let o = b.run(&e, |_| {});
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    for d in &b.drives {
        assert!(d.join("minio").is_dir());
        assert_eq!(
            std::fs::read_dir(d.join("minio")).unwrap().count(),
            0,
            "{} emptied",
            d.display()
        );
        assert!(d.join("keep").exists(), "a file beside minio/ survives");
    }
    let second = pid_of(&b);
    assert!(
        alive(&second) && second != first && !alive(&first),
        "restarted"
    );
    let r = b.record("empty", 2);
    assert_eq!(r["rc"], 0);
    let free = r["drives_free_bytes"].as_object().unwrap();
    assert_eq!(free.len(), 4);
    assert!(free.values().all(|v| v.as_u64().unwrap() > 0));
    assert_eq!(r["parity_requested"], 2);

    // DENY: another listener than the one start used is a usage error, and nothing is stopped
    let mut other = e.clone();
    let i = other.iter().position(|s| s == "--listen").unwrap() + 1;
    other[i] = "127.0.0.1:19998".into();
    assert_eq!(code(&b.run(&other, |_| {})), 2);
    assert!(alive(&second));

    // DENY: a symlinked <drive>/minio is NO DATA; nothing is stopped and the link target is untouched
    let outside = b.root.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("precious"), "p").unwrap();
    std::fs::remove_dir_all(b.drives[1].join("minio")).unwrap();
    std::os::unix::fs::symlink(&outside, b.drives[1].join("minio")).unwrap();
    plant(&b);
    assert_eq!(code(&b.run(&e, |_| {})), 3);
    assert!(outside.join("precious").exists() && alive(&second));
    assert!(
        b.drives[0].join("minio/.minio.sys/tmp/lingering").exists(),
        "no drive wiped"
    );
    std::fs::remove_file(b.drives[1].join("minio")).unwrap();
    std::fs::create_dir(b.drives[1].join("minio")).unwrap();

    // DENY: a server.conf that is not private is NO DATA and nothing is wiped
    let conf = b.run.join("server.conf");
    assert!(
        Command::new("chmod")
            .args(["644"])
            .arg(&conf)
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(code(&b.run(&e, |_| {})), 3);
    assert!(b.drives[0].join("minio/.minio.sys/tmp/lingering").exists() && alive(&second));
    assert!(
        Command::new("chmod")
            .args(["600"])
            .arg(&conf)
            .status()
            .unwrap()
            .success()
    );

    // DENY: a free-space floor no drive can meet is NO DATA after the wipe, and the server stays stopped
    assert_eq!(
        code(&b.run(&with(e.clone(), &["--min-free-gb", "999999999"]), |_| {})),
        3
    );
    assert!(!alive(&second) && pid_of(&b).is_empty());
    // PRESERVE: the next empty (no floor) starts it again
    assert_eq!(code(&b.run(&e, |_| {})), 0);
    let third = pid_of(&b);
    assert!(alive(&third));

    // DENY: a pid file naming a live process that is not our server: NO DATA, nothing killed or wiped
    assert_eq!(code(&b.run(&b.common("stop"), |_| {})), 0);
    let mut foreign = Command::new("sleep").arg("30").spawn().unwrap();
    std::fs::write(b.run.join("minio.pid"), foreign.id().to_string()).unwrap();
    plant(&b);
    assert_eq!(code(&b.run(&e, |_| {})), 3);
    assert!(
        alive(&foreign.id().to_string()),
        "the foreign process is never signalled"
    );
    assert!(planted(&b));
    foreign.kill().unwrap();
    let _ = foreign.wait();
    std::fs::remove_file(b.run.join("minio.pid")).unwrap();
    assert_no_password(&b.outbox);
}

/// #430's precheck (lane nv-stx2, `tests/benchmarks/d36-raw-s3/t1/bed/t1_bed.py` L269-L281 at e0e77b85) finds D1 and
/// D11 by a case label `^\s*bucket\)` / `^\s*empty\)` (multi-line) in this script; the same test on the real file.
#[test]
fn d37_the_t1_bed_precheck_finds_bucket_and_empty() {
    let text = std::fs::read_to_string(script()).unwrap();
    for name in ["bucket", "empty"] {
        let label = format!("{name})");
        assert!(
            text.lines().any(|l| l.trim_start().starts_with(&label)),
            "no `{label}` case label"
        );
    }
}
