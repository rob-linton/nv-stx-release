//! The card-side MinIO wrapper of the fsp01 BF3 MinIO baseline (gap G1;
//! `tests/benchmarks/d36-raw-s3/t1/card/minio-guarded.sh`; lane nv-stx2, 5 November 2026).
//!
//! The wrapper runs with bash against stub `ip`, `pgrep`, `ss`, `mountpoint` and `minio`, spawned and stopped the way
//! card-guard does it (its own process group, stdin null, SIGTERM to the group then SIGKILL after `grace_s`).
//! - **PRESERVE:** a marker stop exits 0 with MinIO's measured SIGTERM status; MinIO's argv is exactly the pinned form
//!   and its environment exactly six names (a `MINIO_CI_CD=on` in the wrapper's environment never reaches it), with
//!   the password in that environment only; certs are laid out as `minio-baseline.sh start` does; `--wipe` empties
//!   the data directory and keeps its inode; a group SIGTERM stops MinIO first and still writes the record (143).
//! - **DENY:** a wildcard, loopback or public `--listen`, a management or loopback interface and a `--grace-s` that
//!   the guard's SIGKILL would cut short are usage (2); an address not on the interface, loose or foreign creds, an
//!   extra creds line, a pin mismatch, a non-mountpoint, a live MinIO, a taken port, a symlinked data directory and
//!   free space below the floor are NO DATA (3), each with MinIO never started. MinIO ending by itself is 4, a MinIO
//!   that ignores SIGTERM is 5 (never 0) and an unexpected SIGTERM status is 6.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const PASSWORD: &str = "Zq8wrapperpasswordNOTsecret0042";
const IP: &str = "10.99.98.2";
const IFACE: &str = "enp3s0f0s0";
const PORT: &str = "19000";

fn wrapper() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/benchmarks/d36-raw-s3/t1/card/minio-guarded.sh")
}

fn write_exec(p: &Path, body: &str) {
    std::fs::write(p, body).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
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

fn harness_check() {
    for tool in ["bash", "python3", "stat", "find", "df", "sha256sum"] {
        let ok = Command::new("sh")
            .arg("-c")
            .arg(format!("command -v {tool}"))
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        assert!(ok, "HARNESS: {tool} missing on this host");
    }
}

struct Bed {
    root: PathBuf,
    w: PathBuf,
    run: PathBuf,
    bin: PathBuf,
    drive: PathBuf,
    creds: PathBuf,
    path: PathBuf,
    home: PathBuf,
}

impl Drop for Bed {
    fn drop(&mut self) {
        if let Ok(pid) = std::fs::read_to_string(self.run.join("minio.pid")) {
            let _ = Command::new("kill").arg("-9").arg(pid.trim()).status();
        }
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// A bed: the wrapper copied beside a `pins.tsv` naming the stub `minio`, stub tools on PATH, a 0700 run dir with
/// TLS, a 0600 creds file and a drive with its `minio` data directory.
fn bed(tag: &str) -> Bed {
    harness_check();
    let root = std::env::temp_dir().join(format!("nvstx-g1w-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let (w, run, bin, drive, path, home) = (
        root.join("w"),
        root.join("run"),
        root.join("bin"),
        root.join("drive"),
        root.join("path"),
        root.join("home"),
    );
    for d in [
        &w,
        &run,
        &bin,
        &drive.join("minio"),
        &path,
        &home,
        &run.join("tls"),
    ] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::copy(wrapper(), w.join("minio-guarded.sh")).unwrap();
    // the stub server: argv and environment names to $HOME, the password's presence, SIGTERM behaviour from a file
    write_exec(
        &bin.join("minio"),
        "#!/bin/bash\nprintf '%s\\n' \"$*\" >> \"$HOME/minio.argv\"\n\
         tr '\\0' '\\n' < /proc/$$/environ | cut -d= -f1 | sort > \"$HOME/minio.envnames\"\n\
         if [ \"$MINIO_ROOT_PASSWORD\" = \"$(cat \"$HOME/pw.expected\")\" ]; then echo pw=yes > \"$HOME/minio.pw\"; else echo pw=no > \"$HOME/minio.pw\"; fi\n\
         mode=$(cat \"$HOME/minio.mode\" 2>/dev/null)\n\
         case \"$mode\" in ignore) trap '' TERM ;; status7) trap 'exit 7' TERM ;; *) trap 'exit 0' TERM ;; esac\n\
         if [ \"$mode\" = die ]; then sleep 0.5; exit 1; fi\n\
         while :; do sleep 0.1; done\n",
    );
    let arch = if std::env::consts::ARCH == "aarch64" {
        "arm64"
    } else {
        "amd64"
    };
    std::fs::write(
        w.join("pins.tsv"),
        format!(
            "# test pins\nminio\t{arch}\tRELEASE.test\t{}\t-\tsource-build\t-\t-\n",
            sha256(&bin.join("minio"))
        ),
    )
    .unwrap();
    std::fs::write(home.join("pw.expected"), PASSWORD).unwrap();
    // every stub records its argv, so a password on any argv would show
    let rec = |name: &str, body: &str| {
        write_exec(
            &path.join(name),
            &format!("#!/bin/bash\nprintf '{name} %s\\n' \"$*\" >> \"$G1W_LOG\"\n{body}"),
        );
    };
    rec(
        "ip",
        &format!(
            "[ -e \"$G1W/ip-none\" ] && exit 0\necho \"7: {IFACE}    inet {IP}/24 brd 10.99.98.255 scope global {IFACE}\"\n\
             echo \"1: lo    inet 127.0.0.1/8 scope host lo\"\n"
        ),
    );
    rec("pgrep", "cat \"$G1W/pgrep\" 2>/dev/null; exit 0\n");
    rec("ss", "cat \"$G1W/ss\" 2>/dev/null; exit 0\n");
    rec(
        "mountpoint",
        "[ -e \"$G1W/not-mountpoint\" ] && exit 1; exit 0\n",
    );
    rec(
        "env",
        "echo env-stub-called >> \"$G1W/env-called\"; exec /usr/bin/env \"$@\"\n",
    );
    for f in ["server.crt", "server.key", "ca.crt"] {
        std::fs::write(run.join("tls").join(f), format!("test {f}\n")).unwrap();
    }
    let creds = root.join("creds");
    std::fs::write(
        &creds,
        format!("MINIO_ROOT_USER=g1testuser\nMINIO_ROOT_PASSWORD={PASSWORD}\n"),
    )
    .unwrap();
    std::fs::set_permissions(&creds, std::fs::Permissions::from_mode(0o600)).unwrap();
    Bed {
        root,
        w,
        run,
        bin,
        drive,
        creds,
        path,
        home,
    }
}

impl Bed {
    fn args(&self, extra: &[&str]) -> Vec<String> {
        let mut a: Vec<String> = [
            "--run-id",
            "g1",
            "--run-dir",
            self.run.to_str().unwrap(),
            "--bin",
            self.bin.to_str().unwrap(),
            "--drive",
            self.drive.to_str().unwrap(),
            "--listen",
            &format!("{IP}:{PORT}"),
            "--iface",
            IFACE,
            "--creds",
            self.creds.to_str().unwrap(),
            "--parity",
            "0",
            "--grace-s",
            "2",
            "--guard-grace-s",
            "6",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        // a later duplicate overrides the default, as the wrapper's parser takes the last value
        a.extend(extra.iter().map(|s| s.to_string()));
        a
    }

    /// Spawned as card-guard spawns its workload: own process group, stdin null, stdout/stderr to files.
    fn spawn(&self, extra: &[&str], env: &[(&str, &str)]) -> Child {
        let mut c = Command::new("bash");
        c.arg(self.w.join("minio-guarded.sh"))
            .args(self.args(extra))
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin:/usr/sbin:/sbin", self.path.display()),
            )
            .env("HOME", &self.home)
            .env("G1W", &self.root)
            .env("G1W_LOG", self.root.join("argv.log"))
            .env("MINIO_CI_CD", "on")
            .env_remove("MINIO_G1_TEST")
            .stdin(Stdio::null())
            .stdout(std::fs::File::create(self.root.join("w.stdout")).unwrap())
            .stderr(std::fs::File::create(self.root.join("w.stderr")).unwrap())
            .process_group(0);
        for (k, v) in env {
            c.env(k, v);
        }
        c.spawn().unwrap()
    }

    fn run(&self, extra: &[&str]) -> i32 {
        let mut ch = self.spawn(extra, &[]);
        wait(&mut ch, 20).expect("the wrapper ended")
    }

    fn started(&self) -> bool {
        self.home.join("minio.argv").exists()
    }

    fn wait_started(&self) {
        let t = Instant::now();
        while !self.run.join("minio.pid").exists() || !self.started() {
            assert!(
                t.elapsed() < Duration::from_secs(10),
                "MinIO never started: {}",
                std::fs::read_to_string(self.root.join("w.stderr")).unwrap_or_default()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn record(&self) -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string(self.run.join("wrapper-g1.json")).unwrap())
            .unwrap()
    }

    fn minio_alive(&self) -> bool {
        let pid = std::fs::read_to_string(self.run.join("minio.pid")).unwrap_or_default();
        !pid.trim().is_empty()
            && Path::new(&format!("/proc/{}", pid.trim())).exists()
            && std::fs::read_to_string(format!("/proc/{}/stat", pid.trim()))
                .map(|s| !s.contains(") Z "))
                .unwrap_or(false)
    }

    fn assert_no_secret_anywhere(&self) {
        for f in [
            "argv.log",
            "w.stdout",
            "w.stderr",
            "home/minio.argv",
            "run/wrapper-g1.json",
            "run/minio-g1.log",
        ] {
            let t = std::fs::read_to_string(self.root.join(f)).unwrap_or_default();
            assert!(!t.contains(PASSWORD), "the password leaked into {f}");
        }
        assert!(
            !self.root.join("env-called").exists(),
            "the env stub was called"
        );
    }
}

fn wait(ch: &mut Child, secs: u64) -> Option<i32> {
    let t = Instant::now();
    loop {
        if let Some(s) = ch.try_wait().unwrap() {
            return Some(s.code().unwrap_or_else(|| {
                128 + std::os::unix::process::ExitStatusExt::signal(&s).unwrap()
            }));
        }
        if t.elapsed() > Duration::from_secs(secs) {
            let _ = ch.kill();
            return None;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn preserve_marker_stop_exits_0_with_exact_argv_and_environment() {
    let b = bed("ok");
    let mut ch = b.spawn(&[], &[]);
    b.wait_started();
    // the paired positive of the leak scan: the password did reach MinIO's own environment
    let t = Instant::now();
    while !b.home.join("minio.pw").exists() && t.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        std::fs::read_to_string(b.home.join("minio.pw"))
            .unwrap()
            .trim(),
        "pw=yes"
    );
    let names = std::fs::read_to_string(b.home.join("minio.envnames")).unwrap();
    assert_eq!(
        names.split_whitespace().collect::<Vec<_>>(),
        vec![
            "HOME",
            "MINIO_BROWSER",
            "MINIO_ROOT_PASSWORD",
            "MINIO_ROOT_USER",
            "MINIO_STORAGE_CLASS_STANDARD",
            "PATH"
        ],
        "exactly six names; MINIO_CI_CD never reaches MinIO"
    );
    let argv = std::fs::read_to_string(b.home.join("minio.argv")).unwrap();
    assert_eq!(
        argv.trim(),
        format!(
            "server --address {IP}:{PORT} --certs-dir {}/certs --quiet --json {}/minio",
            b.run.display(),
            b.drive.display()
        )
    );
    for f in [
        "certs/public.crt",
        "certs/CAs/ca.crt",
        "mc/certs/CAs/ca.crt",
    ] {
        assert!(b.run.join(f).exists(), "{f}");
    }
    let key = std::fs::metadata(b.run.join("certs/private.key")).unwrap();
    assert_eq!(key.permissions().mode() & 0o777, 0o600);
    std::fs::write(b.run.join("stop-g1"), "").unwrap();
    assert_eq!(wait(&mut ch, 10), Some(0));
    let r = b.record();
    assert_eq!(
        (
            r["end"].as_str(),
            r["why"].as_str(),
            r["minio_status"].as_i64()
        ),
        (Some("marker"), Some("stopped"), Some(0))
    );
    assert_eq!(r["test_mode"], serde_json::json!(false));
    assert!(!b.minio_alive(), "no MinIO left");
    b.assert_no_secret_anywhere();
}

#[test]
fn preserve_wipe_empties_the_data_dir_and_keeps_its_inode() {
    let b = bed("wipe");
    let d = b.drive.join("minio");
    std::fs::create_dir_all(d.join(".minio.sys/x")).unwrap();
    std::fs::write(d.join("obj"), "old").unwrap();
    let ino = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&d).unwrap());
    let mut ch = b.spawn(&["--wipe", "--min-free-gb", "0"], &[]);
    b.wait_started();
    assert_eq!(std::fs::read_dir(&d).unwrap().count(), 0, "emptied");
    assert_eq!(
        std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&d).unwrap()),
        ino,
        "the directory itself is kept"
    );
    std::fs::write(b.run.join("stop-g1"), "").unwrap();
    assert_eq!(wait(&mut ch, 10), Some(0));
    assert_eq!(b.record()["wipe"], serde_json::json!(true));
}

/// card-guard's stop: SIGTERM to the whole group, `grace_s`, then SIGKILL. The wrapper stops MinIO, writes its record
/// and exits 143 well inside the grace.
#[test]
fn preserve_group_sigterm_stops_minio_and_records_143() {
    let b = bed("term");
    let mut ch = b.spawn(&[], &[]);
    b.wait_started();
    let pgid = ch.id();
    let t = Instant::now();
    Command::new("kill")
        .args(["-TERM", "--", &format!("-{pgid}")])
        .status()
        .unwrap();
    assert_eq!(wait(&mut ch, 6), Some(143), "before the guard's SIGKILL");
    assert!(t.elapsed() < Duration::from_secs(5));
    let r = b.record();
    assert_eq!(r["end"].as_str(), Some("guard-signal"));
    assert!(!b.minio_alive());
    b.assert_no_secret_anywhere();
}

#[test]
fn deny_usage_refusals_never_start_minio() {
    for (extra, why) in [
        (vec!["--listen", "0.0.0.0:19000"], "wildcard"),
        (vec!["--listen", "127.0.0.1:19000"], "loopback"),
        // RFC 5737 TEST-NET-1: a public (non-RFC 1918) address that is never a real host
        (vec!["--listen", "192.0.2.10:19000"], "public"),
        (vec!["--iface", "oob_net0"], "oob"),
        (vec!["--iface", "tmfifo_net0"], "tmfifo"),
        (vec!["--iface", "lo"], "lo"),
        (vec!["--grace-s", "4"], "grace not below grace_s - 2"),
        (vec!["--wipe"], "wipe without a floor"),
    ] {
        let b = bed(&format!("u-{}", why.replace(' ', "-")));
        assert_eq!(b.run(&extra), 2, "{why}");
        assert!(!b.started(), "{why}: MinIO started");
    }
}

#[test]
fn deny_nodata_refusals_never_start_minio() {
    type Setup = fn(&Bed);
    let cases: Vec<(&str, Setup)> = vec![
        ("not-on-iface", |b| {
            std::fs::write(b.root.join("ip-none"), "").unwrap()
        }),
        ("creds-0644", |b| {
            std::fs::set_permissions(&b.creds, std::fs::Permissions::from_mode(0o644)).unwrap()
        }),
        ("creds-extra-line", |b| {
            std::fs::write(
                &b.creds,
                format!("MINIO_ROOT_USER=g1testuser\nMINIO_ROOT_PASSWORD={PASSWORD}\nX=1\n"),
            )
            .unwrap()
        }),
        ("creds-symlink", |b| {
            let real = b.root.join("creds.real");
            std::fs::rename(&b.creds, &real).unwrap();
            std::os::unix::fs::symlink(&real, &b.creds).unwrap();
        }),
        ("pin-mismatch", |b| {
            std::fs::write(b.bin.join("minio"), "#!/bin/bash\nexit 0\n").unwrap()
        }),
        ("not-a-mountpoint", |b| {
            std::fs::write(b.root.join("not-mountpoint"), "").unwrap()
        }),
        ("minio-alive", |b| {
            std::fs::write(b.root.join("pgrep"), "4242\n").unwrap()
        }),
        ("port-taken", |b| {
            std::fs::write(
                b.root.join("ss"),
                format!("LISTEN 0 4096 {IP}:{PORT} 0.0.0.0:*\n"),
            )
            .unwrap()
        }),
        ("tls-missing", |b| {
            std::fs::remove_file(b.run.join("tls/server.key")).unwrap()
        }),
    ];
    for (why, setup) in cases {
        let b = bed(&format!("n-{why}"));
        setup(&b);
        assert_eq!(b.run(&[]), 3, "{why}");
        assert!(!b.started(), "{why}: MinIO started");
        assert_eq!(b.record()["end"].as_str(), Some("nodata"), "{why}");
    }
}

#[test]
fn deny_symlinked_data_dir_is_never_wiped() {
    let b = bed("symlink");
    let target = b.root.join("elsewhere");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::write(target.join("keep"), "keep").unwrap();
    std::fs::remove_dir(b.drive.join("minio")).unwrap();
    std::os::unix::fs::symlink(&target, b.drive.join("minio")).unwrap();
    assert_eq!(b.run(&["--wipe", "--min-free-gb", "0"]), 3);
    assert!(!b.started());
    assert!(target.join("keep").exists(), "the target is untouched");
}

#[test]
fn deny_free_space_below_the_floor() {
    let b = bed("floor");
    assert_eq!(b.run(&["--wipe", "--min-free-gb", "999999"]), 3);
    assert!(!b.started());
    assert_eq!(b.record()["why"].as_str(), Some("free-space-below-floor"));
}

#[test]
fn deny_minio_ending_by_itself_ignoring_sigterm_or_odd_status() {
    let b = bed("die");
    std::fs::write(b.home.join("minio.mode"), "die").unwrap();
    assert_eq!(b.run(&[]), 4, "MinIO ended before the marker");
    assert_eq!(b.record()["minio_status"].as_i64(), Some(1));

    let b = bed("ignore");
    std::fs::write(b.home.join("minio.mode"), "ignore").unwrap();
    let mut ch = b.spawn(&[], &[]);
    b.wait_started();
    std::fs::write(b.run.join("stop-g1"), "").unwrap();
    assert_eq!(
        wait(&mut ch, 15),
        Some(5),
        "a MinIO that had to be killed never counts"
    );
    assert!(!b.minio_alive());

    let b = bed("status7");
    std::fs::write(b.home.join("minio.mode"), "status7").unwrap();
    let mut ch = b.spawn(&[], &[]);
    b.wait_started();
    std::fs::write(b.run.join("stop-g1"), "").unwrap();
    assert_eq!(wait(&mut ch, 10), Some(6));
    assert_eq!(b.record()["minio_status"].as_i64(), Some(7));
}

/// The loopback override exists only under MINIO_G1_TEST=1, and the record says it was set.
#[test]
fn test_mode_admits_loopback_and_says_so() {
    let b = bed("testmode");
    let mut ch = b.spawn(
        &["--listen", "127.0.0.1:19000", "--iface", "lo"],
        &[("MINIO_G1_TEST", "1")],
    );
    b.wait_started();
    std::fs::write(b.run.join("stop-g1"), "").unwrap();
    assert_eq!(wait(&mut ch, 10), Some(0));
    assert_eq!(b.record()["test_mode"], serde_json::json!(true));
}
