//! WP-D0-04 tasks 1 and 2, process tests: the built `nv-stx-agent` exec'd directly (never through systemd; the
//! systemd-start check is owed to task 4), with a test `NOTIFY_SOCKET` this test binds (SEAM-19 §3.5, §3.12, §3.27,
//! 0.29; CT-DEP-28's exit-status half, CT-DEP-43's process half).
//!
//! Every run starts with the harness-health check (the binary exists and `--version` exits 0). A child that never
//! exits, or dies of a signal the test did not send, is a harness failure, never a pass.
//!
//! The tests that reach `READY=1` need the sealed test feature `bed-probe-root` (SEAM-01 0.58 §3.5): its fixture
//! probe root, card-facts file and preset directory. READY on injected facts is process-test evidence of the service
//! main's sequencing only, never card or BOM-preflight evidence, and no DCR row may score management readiness or
//! CT-DEP-05 from it (no management listener exists in this slice).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)] // test target; SEAM-01 §3.11

use std::io::Read;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_nv-stx-agent");

/// The smallest valid `node.toml` (SEAM-19 §3.10): the default preset `empty-core@2`.
const NODE_TOML: &str = "schema = \"nv-stx.node-bootstrap.v1\"\ninstance_id = \"bf-test-1\"\n\n\
                         [management]\nbind = [\"127.0.0.1:7443\"]\ninterface = \"lo\"\n";

/// A fresh, empty temp directory, unique per call.
fn tmp(tag: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let p = std::env::temp_dir().join(format!(
        "nvstx-svc-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn put(root: &Path, rel: &str, bytes: &[u8]) -> PathBuf {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(&p, bytes).unwrap();
    p
}

/// Harness health: the binary exists and `--version` exits 0. Anything else is NO DATA for the calling test.
fn healthy() {
    assert!(
        Path::new(BIN).is_file(),
        "harness: {BIN} is not built (NO DATA)"
    );
    let out = Command::new(BIN)
        .arg("--version")
        .env_clear()
        .output()
        .unwrap_or_else(|e| panic!("harness: cannot exec {BIN} (NO DATA): {e}"));
    assert_eq!(
        out.status.code(),
        Some(0),
        "harness: --version did not exit 0 (NO DATA)"
    );
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("nv-stx-agent "));
}

/// Spawns the agent with exactly `env` (the agent reads only `NOTIFY_SOCKET` and `WATCHDOG_USEC`).
fn spawn(args: &[&str], env: &[(&str, &str)]) -> Child {
    let mut c = Command::new(BIN);
    c.args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    for (k, v) in env {
        c.env(k, v);
    }
    c.spawn()
        .unwrap_or_else(|e| panic!("harness: cannot exec {BIN} (NO DATA): {e}"))
}

/// Waits for the child to exit within `limit`; a hang is killed and is a harness failure.
fn wait_exit(child: &mut Child, limit: Duration) -> ExitStatus {
    let deadline = Instant::now() + limit;
    loop {
        if let Some(s) = child.try_wait().unwrap() {
            return s;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("harness: the agent did not exit within {limit:?} (NO DATA)");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn stderr_of(child: &mut Child) -> String {
    let mut s = String::new();
    child.stderr.take().unwrap().read_to_string(&mut s).unwrap();
    s
}

/// Runs the agent to its exit; returns the exit code (a signal death is a harness failure) and stderr.
fn run(args: &[&str], env: &[(&str, &str)]) -> (i32, String) {
    let mut child = spawn(args, env);
    let status = wait_exit(&mut child, Duration::from_secs(20));
    let err = stderr_of(&mut child);
    let code = status.code().unwrap_or_else(|| {
        panic!(
            "harness: the agent died of signal {:?} nobody sent (NO DATA): {err}",
            status.signal()
        )
    });
    (code, err)
}

#[test]
fn version_exits_0_and_bad_argv_exits_64() {
    healthy();
    for bad in [
        &[][..],
        &["--config"],
        &["--config", "/x", "--config", "/y"],
        &["--help"],
        &["--version", "--config", "/x"],
    ] {
        let (code, err) = run(bad, &[]);
        assert_eq!(code, 64, "{bad:?}: {err}");
        assert!(err.contains("exit 64"), "{bad:?}: {err}");
    }
}

/// DENY (default build): the sealed feature's flags do not exist, so the same argv the feature build serves is 64.
#[cfg(not(feature = "bed-probe-root"))]
#[test]
fn the_test_flags_without_the_feature_exit_64() {
    healthy();
    let d = tmp("nofeat");
    let config = put(&d, "node.toml", NODE_TOML.as_bytes());
    for flag in [
        "--probe-root",
        "--preset-dir",
        "--state-root",
        "--bed-storage-token-file",
    ] {
        let (code, err) = run(
            &[
                "--config",
                config.to_str().unwrap(),
                flag,
                d.to_str().unwrap(),
            ],
            &[],
        );
        assert_eq!(code, 64, "{flag}: {err}");
    }
    let _ = std::fs::remove_dir_all(d);
}

/// CT-DEP-28's exit-78 half: an unreadable or invalid `node.toml` is 78 (never restarted), an unknown key with DEP 20.
#[test]
fn a_bad_node_toml_exits_78_and_an_unknown_key_names_dep_20() {
    healthy();
    let d = tmp("badcfg");
    let missing = d.join("absent.toml");
    let (code, err) = run(&["--config", missing.to_str().unwrap()], &[]);
    assert_eq!(code, 78, "{err}");
    let garbage = put(&d, "garbage.toml", b"this is = = not toml");
    let (code, err) = run(&["--config", garbage.to_str().unwrap()], &[]);
    assert_eq!(code, 78, "{err}");
    let unknown = put(
        &d,
        "unknown.toml",
        format!("{NODE_TOML}\n[enrollment]\nurl = \"x\"\n").as_bytes(),
    );
    let (code, err) = run(&["--config", unknown.to_str().unwrap()], &[]);
    assert_eq!(code, 78, "{err}");
    assert!(err.contains("DEP_CONFIG_UNKNOWN_KEY"), "{err}");
    let _ = std::fs::remove_dir_all(d);
}

/// S5.8 slice 9: a `[frontend]` binding with a bad frontend token or ingress group refuses the start with 78 (never
/// restarted), naming the key; a missing binding key likewise.
#[test]
fn a_bad_frontend_binding_exits_78_naming_the_key() {
    healthy();
    let d = tmp("badfe");
    let ig = nv_stx_types::id::IngressGroupId::from_bytes([7; 16])
        .unwrap()
        .to_text();
    for (n, (lines, key)) in [
        (
            format!("ingress_group = \"{ig}\"\nfrontend = \"Bad Token\""),
            "frontend.frontend",
        ),
        (
            "ingress_group = \"ig_nope\"\nfrontend = \"fe-01\"".to_owned(),
            "frontend.ingress_group",
        ),
        ("frontend = \"fe-01\"".to_owned(), "frontend.ingress_group"),
    ]
    .into_iter()
    .enumerate()
    {
        let cfg = put(
            &d,
            &format!("fe{n}.toml"),
            format!("{NODE_TOML}\n[frontend]\n{lines}\n").as_bytes(),
        );
        let (code, err) = run(&["--config", cfg.to_str().unwrap()], &[]);
        assert_eq!(code, 78, "{lines}: {err}");
        assert!(err.contains(key), "{lines}: {err}");
    }
    let _ = std::fs::remove_dir_all(d);
}

/// No preset or BOM ships yet: a valid `node.toml` exits 78 naming the absent preset (XO, 4 November 2026: no invented
/// default). In the default build this is the production share directory; with the feature, an empty preset directory.
#[test]
fn an_absent_preset_exits_78_naming_it() {
    healthy();
    let d = tmp("nopreset");
    let config = put(&d, "node.toml", NODE_TOML.as_bytes());
    #[cfg(not(feature = "bed-probe-root"))]
    let (code, err) = {
        assert!(
            !Path::new("/usr/lib/nv-stx/core/share/presets/empty-core@2.json").exists(),
            "harness: this host has a production preset installed (NO DATA)"
        );
        run(&["--config", config.to_str().unwrap()], &[])
    };
    #[cfg(feature = "bed-probe-root")]
    let (code, err) = {
        let empty = tmp("empty-share");
        let r = run(
            &[
                "--config",
                config.to_str().unwrap(),
                "--preset-dir",
                empty.to_str().unwrap(),
            ],
            &[],
        );
        let _ = std::fs::remove_dir_all(empty);
        r
    };
    assert_eq!(code, 78, "{err}");
    assert!(err.contains("preset `empty-core@2` not found"), "{err}");
    let _ = std::fs::remove_dir_all(d);
}

#[cfg(feature = "bed-probe-root")]
mod bed {
    //! The feature build's fixture bed: a probe root with the fsp01 card's OS files and the card-facts file (values
    //! from the r2 BOM), and a preset directory binding the default preset name `empty-core@2` to the r2 BOM by its
    //! `bom_digest` (a bed fixture: the shipped @2 binds r3; the bed keeps r2 and its matching card facts).

    use super::*;
    use std::os::unix::net::UnixDatagram;

    /// The r2 BOM, as committed.
    pub(super) fn r2_raw() -> String {
        std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../evidence/bom/bf3-b3220-fsp01-dev-r2/bom.json.raw"),
        )
        .unwrap_or_else(|e| panic!("harness: the fsp01 r2 BOM is not readable (NO DATA): {e}"))
    }

    /// One string field of the r2 BOM, by plain text search (independent of the agent's parser).
    pub(super) fn field(key: &str) -> String {
        let text = r2_raw();
        let needle = format!("\"{key}\": \"");
        let at = text
            .find(&needle)
            .unwrap_or_else(|| panic!("harness: `{key}` not in the BOM (NO DATA)"))
            + needle.len();
        text[at..text[at..].find('"').unwrap() + at].to_owned()
    }

    pub(super) struct Bed {
        pub(super) dir: PathBuf,
        pub(super) config: PathBuf,
        pub(super) probe: PathBuf,
        pub(super) share: PathBuf,
        /// The node identity's state root (`--state-root`).
        pub(super) state: PathBuf,
        /// This bed's `node.toml` text: `agent.mgmt` on its own loopback port, so parallel tests never share one.
        pub(super) node_toml: String,
        /// That port.
        pub(super) port: u16,
    }

    impl Bed {
        pub(super) fn args(&self) -> Vec<String> {
            vec![
                "--config".into(),
                self.config.display().to_string(),
                "--probe-root".into(),
                self.probe.display().to_string(),
                "--preset-dir".into(),
                self.share.display().to_string(),
                "--state-root".into(),
                self.state.display().to_string(),
            ]
        }
    }

    /// A loopback port free at the time of the call (harness: the kernel picks it, the bed then names it).
    /// The agent's listener port, claimed and held until this test binary exits (`nv_stx_testkit::ports`): a `:0`
    /// probe's port could be handed to a parallel `:0` bind or connect before the agent binds it.
    fn free_port() -> u16 {
        nv_stx_testkit::ports::claim_port()
            .unwrap_or_else(|e| panic!("harness: no free loopback port (NO DATA): {e}"))
            .keep()
    }

    impl Drop for Bed {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    pub(super) fn card_facts() -> String {
        format!(
            "part_number={}\npsid={}\ngeneration={}\nexecution_mode={}\nfirmware={}\nbsp={}\ndoca={}\n",
            field("part_number"),
            field("psid"),
            field("generation"),
            field("execution_mode"),
            field("firmware"),
            field("bsp"),
            // the first `"release"` in the record is `doca.release`
            field("release"),
        )
    }

    pub(super) fn new(tag: &str) -> Bed {
        let dir = tmp(tag);
        let port = free_port();
        let node_toml = NODE_TOML.replace("127.0.0.1:7443", &format!("127.0.0.1:{port}"));
        assert_ne!(node_toml, NODE_TOML, "harness: the port edit did not apply");
        let config = put(&dir, "node.toml", node_toml.as_bytes());
        let state = dir.join("state");
        let probe = dir.join("root");
        put(
            &probe,
            "proc/sys/kernel/osrelease",
            format!("{}\n", field("kernel")).as_bytes(),
        );
        put(
            &probe,
            "etc/os-release",
            b"NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nID=ubuntu\nID_LIKE=debian\n",
        );
        put(
            &probe,
            "proc/mounts",
            b"cgroup2 /sys/fs/cgroup cgroup2 rw,nosuid,nodev,noexec,relatime 0 0\n",
        );
        put(
            &probe,
            "proc/self/maps",
            b"aaaa0000-aaaa1000 r-xp 00000000 103:02 1 /usr/lib/aarch64-linux-gnu/libc.so.6\n",
        );
        put(
            &probe,
            "usr/lib/aarch64-linux-gnu/libc.so.6",
            format!(
                "\x7fELF\0GNU C Library stable release version {}.\n\0",
                field("glibc")
            )
            .as_bytes(),
        );
        put(
            &probe,
            &format!(
                "usr/lib/{}-linux-gnu/systemd/libsystemd-shared-{}.so",
                std::env::consts::ARCH,
                field("systemd")
            ),
            b"",
        );
        put(&probe, "nv-stx-test/card-facts", card_facts().as_bytes());
        let share = dir.join("share");
        host_files(&probe);
        let (digest, bom) = bound_bom();
        put(&share, &format!("bom/{digest}.json"), bom.as_bytes());
        put(
            &share,
            "presets/empty-core@2.json",
            format!(
                "{{\"schema\":\"nv-stx.resource-preset.v1\",\"id\":\"empty-core@2\",\"bom\":\"{digest}\"}}"
            )
            .as_bytes(),
        );
        Bed {
            dir,
            config,
            probe,
            share,
            state,
            node_toml,
            port,
        }
    }

    /// The digest and text of the BOM the bed's preset binds: the fsp01 card's r2 record in a `bluefield` build.
    #[cfg(not(feature = "generic"))]
    pub(super) fn bound_bom() -> (String, String) {
        (field("bom_digest"), r2_raw())
    }

    /// The host facts below the probe root: none in a `bluefield` build (the card facts file is written instead).
    #[cfg(not(feature = "generic"))]
    fn host_files(_probe: &Path) {}

    /// In a `generic` build (`--all-features`), the EC2 host facts the generic BOM names (SEAM-19 OD-DEP-32 (a)).
    #[cfg(feature = "generic")]
    fn host_files(probe: &Path) {
        put(
            probe,
            "sys/devices/virtual/dmi/id/sys_vendor",
            b"Amazon EC2\n",
        );
        put(
            probe,
            "sys/devices/virtual/dmi/id/product_name",
            b"c7i.16xlarge\n",
        );
        put(
            probe,
            "proc/cpuinfo",
            b"model name\t: Intel(R) Xeon(R) Platinum 8488C\n",
        );
    }

    /// In a `generic` build: a generic-host BOM of this machine's host class with the r2 OS values the probe root
    /// holds; the digest is recomputed by `nv_stx_config::bom::digest_of` (the bound path then re-checks it four
    /// ways). Deterministic, so a test can name the same digest.
    #[cfg(feature = "generic")]
    pub(super) fn bound_bom() -> (String, String) {
        let mut v = serde_json::json!({
            "schema": "nv-stx.platform-bom.v1",
            "status": "proposed",
            "host": {
                "host_class": format!("generic-{}-nvme", std::env::consts::ARCH),
                "instance_type": "c7i.16xlarge",
                "cpu_model": "Intel(R) Xeon(R) Platinum 8488C",
            },
            "os": {
                "kernel": field("kernel"),
                "glibc": field("glibc"),
                "systemd": field("systemd"),
                "cgroup_mode": "cgroup2fs",
            },
            "doca": null,
        });
        let digest = nv_stx_config::bom::digest_of(&v).unwrap_or_else(|e| {
            panic!("harness: the bed's generic BOM has no digest (NO DATA): {e}")
        });
        v["bom_digest"] = serde_json::Value::String(digest.clone());
        (digest, v.to_string())
    }

    /// The test's notification socket (a path datagram socket) and its `NOTIFY_SOCKET` value.
    pub(super) fn notify_socket(b: &Bed) -> (UnixDatagram, String) {
        let path = b.dir.join("notify.sock");
        let sock = UnixDatagram::bind(&path)
            .unwrap_or_else(|e| panic!("harness: cannot bind the notify socket (NO DATA): {e}"));
        (sock, path.display().to_string())
    }

    /// The next datagram within `limit`, or `None`.
    pub(super) fn recv(sock: &UnixDatagram, limit: Duration) -> Option<String> {
        sock.set_read_timeout(Some(limit)).unwrap();
        let mut buf = [0u8; 2048];
        match sock.recv(&mut buf) {
            Ok(n) => Some(String::from_utf8_lossy(&buf[..n]).into_owned()),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                None
            }
            Err(e) => panic!("harness: notify socket read failed (NO DATA): {e}"),
        }
    }

    /// Datagrams until one starts with `prefix` (returned with every one before it), within `limit`.
    pub(super) fn until(sock: &UnixDatagram, prefix: &str, limit: Duration) -> Vec<String> {
        let deadline = Instant::now() + limit;
        let mut seen = Vec::new();
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            match recv(sock, left.max(Duration::from_millis(1))) {
                Some(m) => {
                    let done = m.starts_with(prefix);
                    seen.push(m);
                    if done {
                        return seen;
                    }
                }
                None => break,
            }
        }
        panic!("no `{prefix}` datagram within {limit:?}; saw {seen:?}");
    }

    pub(super) fn kill(child: &Child, sig: &str) {
        let ok = Command::new("kill")
            .args([sig, &child.id().to_string()])
            .status()
            .unwrap_or_else(|e| panic!("harness: cannot run kill (NO DATA): {e}"))
            .success();
        assert!(ok, "harness: kill {sig} failed (NO DATA)");
    }

    /// The summed (voluntary, nonvoluntary) context switches of the child's threads except the watchdog pinger
    /// (thread name `nv-stx-watchdog`); `None` if the child is gone or `/proc` cannot be read (NO DATA).
    ///
    /// Only the voluntary count is the agent's own wakeups: a thread that parks and is woken. The nonvoluntary
    /// count is preemption by other runnable work on the host, so it grows with the builder's load, not with
    /// anything the agent does. The idle bound reads the voluntary count only; the nonvoluntary count is printed as a
    /// diagnostic.
    pub(super) fn ctxt_switches(pid: u32) -> Option<(u64, u64)> {
        let (mut voluntary, mut nonvoluntary) = (0u64, 0u64);
        for t in std::fs::read_dir(format!("/proc/{pid}/task")).ok()? {
            let t = t.ok()?.path();
            let comm = std::fs::read_to_string(t.join("comm")).ok()?;
            if comm.trim_end() == "nv-stx-watchdog" {
                continue;
            }
            let status = std::fs::read_to_string(t.join("status")).ok()?;
            for line in status.lines() {
                if let Some(v) = line.strip_prefix("voluntary_ctxt_switches:") {
                    voluntary += v.trim().parse::<u64>().ok()?;
                } else if let Some(v) = line.strip_prefix("nonvoluntary_ctxt_switches:") {
                    nonvoluntary += v.trim().parse::<u64>().ok()?;
                }
            }
        }
        Some((voluntary, nonvoluntary))
    }

    /// Whether `pid` has a handler installed for SIGTERM (`SigCgt` bit 14).
    pub(super) fn catches_sigterm(pid: u32) -> bool {
        std::fs::read_to_string(format!("/proc/{pid}/status"))
            .ok()
            .and_then(|s| {
                s.lines()
                    .find_map(|l| l.strip_prefix("SigCgt:"))
                    .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
            })
            .is_some_and(|mask| mask & (1 << 14) != 0)
    }
}

/// PRESERVE: a matching fixture BOM and probe root reach `READY=1` (then `STATUS=`), a watchdog ping arrives, and
/// `SIGTERM` gives `STOPPING=1` and exit 0. Startup time to READY is reported, not gated (CT-DEP-05 is the card's).
#[cfg(feature = "bed-probe-root")]
#[test]
fn ready_then_watchdog_then_sigterm_stops_cleanly() {
    healthy();
    let b = bed::new("ready");
    let (sock, path) = bed::notify_socket(&b);
    let args = b.args();
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let t0 = Instant::now();
    let mut child = spawn(
        &argv,
        &[("NOTIFY_SOCKET", &path), ("WATCHDOG_USEC", "400000")],
    );
    let before = bed::until(&sock, "READY=1", Duration::from_secs(10));
    eprintln!("READY=1 after {:?} (reported, not a gate)", t0.elapsed());
    assert_eq!(before, ["READY=1"], "nothing precedes READY=1");
    let status = bed::recv(&sock, Duration::from_secs(2)).expect("STATUS= after READY=1");
    assert!(status.starts_with("STATUS=agent.mgmt serving"), "{status}");
    // the text says what main serves: session login is implemented
    assert!(!status.contains("not yet implemented"), "{status}");
    assert!(
        status.starts_with(
            "STATUS=agent.mgmt serving (local password login at POST /v1/auth/sessions; provider-mechanism login \
             at POST /v1/auth/challenges when authn-reference is hosted; any other well-formed request without a \
             valid session bearer is 401)"
        ),
        "{status}"
    );
    // WP-D0-04 task 7: the empty host is management-ready and data unconfigured, per role (INV-DEP-31); task 8: the
    // ownership registry is hosted with the M0 baseline record and no adapter
    assert!(
        status.ends_with("; ownership: 1 record (0 adapters)"),
        "{status}"
    );
    // WP-D0-04 task 7: the empty host is management-ready and data unconfigured, per role (INV-DEP-31)
    assert!(
        status.contains("; management ready; data unconfigured; roles: none;"),
        "{status}"
    );
    // WP-D0-05 PR-1: READY means agent.mgmt is bound on the configured address, and the public CA file exists
    assert!(
        std::net::TcpStream::connect(("127.0.0.1", b.port)).is_ok(),
        "agent.mgmt accepts on 127.0.0.1:{}",
        b.port
    );
    assert!(b.state.join("mgmt-ca.pem").is_file());
    let pings = bed::until(&sock, "WATCHDOG=1", Duration::from_secs(2));
    assert_eq!(pings, ["WATCHDOG=1"]);
    bed::kill(&child, "-TERM");
    let tail = bed::until(&sock, "STOPPING=1", Duration::from_secs(5));
    assert!(
        tail.iter().all(|m| m == "WATCHDOG=1" || m == "STOPPING=1"),
        "{tail:?}"
    );
    let st = wait_exit(&mut child, Duration::from_secs(5));
    let err = stderr_of(&mut child);
    assert_eq!(st.code(), Some(0), "{st:?} {err}");
    assert!(err.contains("stopped on SIGTERM"), "{err}");
    // WP-D0-11 task 1: the agent's events are nvstx.log.v1 lines in its bounded log file under the state root
    let log =
        std::fs::read_to_string(b.state.join("log/log.v1.jsonl")).expect("the agent's log file");
    assert!(
        log.lines()
            .all(|l| l.starts_with("{\"schema\":\"nvstx.log.v1\"")),
        "{log}"
    );
    assert!(
        log.contains("\"svc\":\"agent\"") && log.contains("node identity ready"),
        "{log}"
    );
    assert!(
        err.contains("activated now"),
        "first start activates: {err}"
    );

    // a restart on the same state root serves the same NodeId and fingerprint and activates nothing (INV-ID-13)
    let node_line = |e: &str| {
        e.lines()
            .find_map(|l| {
                l.split("agent.mgmt: node ")
                    .nth(1)
                    .map(|r| r.split(" (MK").next().unwrap_or("").to_owned())
            })
            .unwrap_or_else(|| panic!("no node line: {e}"))
    };
    let first = node_line(&err);
    let mut again = spawn(&argv, &[("NOTIFY_SOCKET", &path)]);
    bed::until(&sock, "READY=1", Duration::from_secs(10));
    bed::kill(&again, "-TERM");
    let st = wait_exit(&mut again, Duration::from_secs(5));
    let err2 = stderr_of(&mut again);
    assert_eq!(st.code(), Some(0), "{st:?} {err2}");
    assert_eq!(node_line(&err2), first);
    assert!(!err2.contains("activated now"), "{err2}");
}

/// S4.17, the SEAM-19 owner's rule 1: a `node.toml` whose `[identity.store]` pin is not 64 hex digits (and whose
/// `[identity.feed]` carries storage's unknown key) still starts: READY=1, `agent.mgmt` answers `GET /v1/health` over
/// the pinned `mgmt` TLS (401 without a session: the route is served), and the agent logs a WARN naming each key.
/// The relay half of the rule (closed, never served) is `mgmt::kms_relay::tests`, since this bed is no KMS card.
#[cfg(feature = "bed-probe-root")]
#[test]
fn a_bad_identity_table_never_fails_the_start() {
    use nv_stx_identity::cert::pem_certificates;
    use nv_stx_identity::tls::mgmt::{MgmtPin, mgmt_client_config};
    use std::io::Write as _;
    healthy();
    let b = bed::new("bad-identity");
    let toml = format!(
        "{}\n[identity.store]\nroot_spki_sha256 = \"not-a-pin\"\ntrust_bundle = \"/nonexistent/bundle.cbor\"\n\
         [identity.feed]\ncluster_id = \"{}\"\nvoters = []\nmetadata_trust_bundle = \"/m\"\n",
        b.node_toml,
        "c1".repeat(16)
    );
    put(&b.dir, "node.toml", toml.as_bytes());
    let (sock, path) = bed::notify_socket(&b);
    let args = b.args();
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut child = spawn(&argv, &[("NOTIFY_SOCKET", &path)]);
    let before = bed::until(&sock, "READY=1", Duration::from_secs(10));
    assert_eq!(
        before,
        ["READY=1"],
        "a bad [identity] never stops the start"
    );
    let pem = std::fs::read(b.state.join("mgmt-ca.pem")).unwrap();
    let pin = MgmtPin::from_mk_certificate(&pem_certificates(&pem).unwrap()[0]).unwrap();
    let mut cfg = mgmt_client_config(pin).unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let conn = rustls::ClientConnection::new(
        std::sync::Arc::new(cfg),
        rustls::pki_types::ServerName::IpAddress(std::net::IpAddr::from([127, 0, 0, 1]).into()),
    )
    .unwrap();
    let tcp = std::net::TcpStream::connect(("127.0.0.1", b.port)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    tls.write_all(b"GET /v1/health HTTP/1.1\r\nhost: node\r\n\r\n")
        .unwrap();
    let mut out = Vec::new();
    let _ = tls.read_to_end(&mut out);
    let text = String::from_utf8_lossy(&out);
    assert!(text.starts_with("HTTP/1.1 401 "), "{text}");
    bed::kill(&child, "-TERM");
    bed::until(&sock, "STOPPING=1", Duration::from_secs(5));
    let st = wait_exit(&mut child, Duration::from_secs(5));
    let err = stderr_of(&mut child);
    assert_eq!(st.code(), Some(0), "{st:?} {err}");
    let log = std::fs::read_to_string(b.state.join("log/log.v1.jsonl")).unwrap_or_default();
    for key in [
        "identity.store.root_spki_sha256",
        "identity.feed.metadata_trust_bundle",
    ] {
        assert!(
            log.contains(key) || err.contains(key),
            "{key}: {err}\n{log}"
        );
    }
}

/// DENY: the node is not the platform the BOM qualifies (69, DEP 25), every mismatching field named, and no READY.
#[cfg(feature = "bed-probe-root")]
#[test]
fn a_bom_mismatch_exits_69_naming_the_fields_and_never_readies() {
    healthy();
    let b = bed::new("mismatch");
    // a card dimension in a `bluefield` build; a host dimension in a `generic` build (OD-DEP-32 (a))
    #[cfg(not(feature = "generic"))]
    let (wanted, found) = {
        let facts = bed::card_facts().replace(
            &format!("firmware={}", bed::field("firmware")),
            "firmware=32.0.0",
        );
        put(&b.probe, "nv-stx-test/card-facts", facts.as_bytes());
        ("firmware expected 32.50.1002 found 32.0.0", "firmware")
    };
    #[cfg(feature = "generic")]
    let (wanted, found) = {
        put(
            &b.probe,
            "sys/devices/virtual/dmi/id/product_name",
            b"c7i.8xlarge\n",
        );
        (
            "host.instance_type expected c7i.16xlarge found c7i.8xlarge",
            "host.instance_type",
        )
    };
    put(
        &b.probe,
        "proc/sys/kernel/osrelease",
        b"6.8.0-1031-bluefield\n",
    );
    let (sock, path) = bed::notify_socket(&b);
    let args = b.args();
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let (code, err) = run(&argv, &[("NOTIFY_SOCKET", &path)]);
    assert_eq!(code, 69, "{err}");
    assert!(err.contains("DEP_PLATFORM_UNSUPPORTED"), "{err}");
    assert!(err.contains(wanted), "{found}: {err}");
    assert!(
        err.contains("os.kernel expected 6.8.0-1030-bluefield found 6.8.0-1031-bluefield"),
        "{err}"
    );
    let msgs: Vec<String> =
        std::iter::from_fn(|| bed::recv(&sock, Duration::from_millis(200))).collect();
    assert!(!msgs.iter().any(|m| m == "READY=1"), "{msgs:?}");
    assert!(
        msgs.iter().any(|m| m.starts_with("STATUS=exit 69")),
        "{msgs:?}"
    );
}

/// DENY: unknowable facts are 78, all named; an empty kernel never reaches the preflight as "" (the coordinator's
/// rule, 4 November 2026).
#[cfg(feature = "bed-probe-root")]
#[test]
fn a_missing_or_empty_fact_exits_78_naming_it() {
    healthy();
    let b = bed::new("missing");
    // the card facts in a `bluefield` build; the CPU model in a `generic` build (OD-DEP-32 (a))
    #[cfg(not(feature = "generic"))]
    let (file, names) = (
        "nv-stx-test/card-facts",
        &[
            "card.psid (absent)",
            "firmware (absent)",
            "doca.release (absent)",
        ][..],
    );
    #[cfg(feature = "generic")]
    let (file, names) = ("proc/cpuinfo", &["host.cpu_model (absent)"][..]);
    let saved = std::fs::read(b.probe.join(file)).unwrap();
    std::fs::remove_file(b.probe.join(file)).unwrap();
    let args = b.args();
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let (code, err) = run(&argv, &[]);
    assert_eq!(code, 78, "{err}");
    for name in names {
        assert!(err.contains(name), "{name}: {err}");
    }
    put(&b.probe, file, &saved);
    put(&b.probe, "proc/sys/kernel/osrelease", b"\n");
    let (code, err) = run(&argv, &[]);
    assert_eq!(code, 78, "{err}");
    assert!(err.contains("os.kernel (unreadable)"), "{err}");
}

/// DENY (A2): a BOM that is not the record the preset binds is 78: its content changed under the same name (recomputed
/// digest differs from the recorded one), or a preset naming a different digest than the record carries.
#[cfg(feature = "bed-probe-root")]
#[test]
fn a_bom_not_bound_to_the_preset_exits_78() {
    healthy();
    let b = bed::new("unbound");
    let (digest, bound) = bed::bound_bom();
    let args = b.args();
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    // the PRESERVE twin passes the BOM step (the run reaches READY in ready_then_watchdog_then_sigterm_stops_cleanly)
    let edited = bound.replace("\"2.39\"", "\"2.40\"");
    assert_ne!(edited, bound, "harness: edit did not apply");
    put(&b.share, &format!("bom/{digest}.json"), edited.as_bytes());
    let (code, err) = run(&argv, &[]);
    assert_eq!(code, 78, "{err}");
    assert!(err.contains(&format!("BOM `{digest}`")), "{err}");
    // the r2 record under another name, and a preset binding that name
    let other = "1".repeat(64);
    put(&b.share, &format!("bom/{other}.json"), bound.as_bytes());
    put(
        &b.share,
        "presets/empty-core@2.json",
        format!("{{\"schema\":\"nv-stx.resource-preset.v1\",\"id\":\"empty-core@2\",\"bom\":\"{other}\"}}")
            .as_bytes(),
    );
    let (code, err) = run(&argv, &[]);
    assert_eq!(code, 78, "{err}");
    assert!(err.contains(&format!("BOM `{other}`")), "{err}");
}

/// DENY (check-gaps gap 3): a valid preset whose bound BOM file is absent exits 78 naming the digest and the preset,
/// never READY; the PRESERVE twin with the file present is `ready_then_watchdog_then_sigterm_stops_cleanly`.
#[cfg(feature = "bed-probe-root")]
#[test]
fn an_absent_bom_exits_78_naming_it() {
    healthy();
    let b = bed::new("bom-absent");
    let (digest, _) = bed::bound_bom();
    let args = b.args();
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let bom = b.share.join(format!("bom/{digest}.json"));
    assert!(bom.exists(), "harness: the bed has no BOM file to remove");
    std::fs::remove_file(&bom).unwrap();
    let (code, err) = run(&argv, &[]);
    assert_eq!(code, 78, "{err}");
    assert!(
        err.contains(&format!("BOM `{digest}`")) && err.contains("not found"),
        "{err}"
    );
}

/// CT-DEP-26 start path (SEAM-19 §3.8, §3.12): the bed selects the budgeted fixture `id` in `node.toml`, its preset
/// file binds the bed's BOM (only `bom` is changed from the committed fixture), and the probe root holds fsp01's node
/// facts: MemTotal from the r3 BOM's usable RAM and the online CPUs from the committed capture of 4 November 2026
/// (`nr_cpus=8`), never a value typed here.
#[cfg(feature = "bed-probe-root")]
fn budgeted_bed(tag: &str, id: &str) -> bed::Bed {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read = |rel: &str| {
        std::fs::read_to_string(repo.join(rel))
            .unwrap_or_else(|e| panic!("harness: {rel} unreadable (NO DATA): {e}"))
    };
    let b = bed::new(tag);
    let toml = format!("{}\n[resources]\npreset = \"{id}\"\n", b.node_toml);
    put(&b.dir, "node.toml", toml.as_bytes());
    let mut preset: serde_json::Value = serde_json::from_str(&read(&format!(
        "schemas/config/fixtures/resource-preset/{id}.json"
    )))
    .unwrap();
    assert_eq!(preset["id"], id, "harness: fixture id");
    preset["bom"] = serde_json::Value::String(bed::bound_bom().0);
    put(
        &b.share,
        &format!("presets/{id}.json"),
        preset.to_string().as_bytes(),
    );
    let r3: serde_json::Value =
        serde_json::from_str(&read("evidence/bom/bf3-b3220-fsp01-dev-r3/bom.json.raw")).unwrap();
    let kib = r3["card"]["usable_ram_mib"].as_u64().unwrap() * 1024;
    put(
        &b.probe,
        "proc/meminfo",
        format!("MemTotal:       {kib} kB\nMemFree: 1 kB\n").as_bytes(),
    );
    let capture =
        read("evidence/runs/dcr-13-fsp01-reboot-20261104/eight-core-check-after-reboot-a.txt.raw");
    let online = capture
        .split_once("=== cpu_online\n")
        .expect("harness: no cpu_online block (NO DATA)")
        .1
        .lines()
        .next()
        .unwrap()
        .to_owned();
    assert_eq!(online, "0-7", "harness: the capture is fsp01's eight cores");
    put(
        &b.probe,
        "sys/devices/system/cpu/online",
        format!("{online}\n").as_bytes(),
    );
    b
}

/// CT-DEP-26 DENY, through the service main: the §3.8 starting table (`starting-table-16c@1`, CPUs 0-15) selected on
/// fsp01's eight online CPUs passes the BOM preflight and then stops the start with exit 78 and `DEP_PRESET_UNFIT`
/// (rule 3, naming the offline CPUs), and never sends `READY=1`. The ALLOW twin is
/// `a_fitting_budgeted_preset_passes_the_fit_check_and_readies`.
#[cfg(feature = "bed-probe-root")]
#[test]
fn an_unfit_budgeted_preset_exits_78_dep_preset_unfit_and_never_readies() {
    healthy();
    let b = budgeted_bed("unfit", "starting-table-16c@1");
    let (sock, path) = bed::notify_socket(&b);
    let args = b.args();
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut child = spawn(&argv, &[("NOTIFY_SOCKET", &path)]);
    // every datagram up to the first STATUS= (the exit status on a refusal; the serving text after READY=1)
    let msgs = bed::until(&sock, "STATUS=", Duration::from_secs(10));
    if msgs.iter().any(|m| m == "READY=1") {
        bed::kill(&child, "-KILL");
        let _ = child.wait();
        panic!("an unfit preset reached READY=1 (the fit check did not stop the start): {msgs:?}");
    }
    assert!(
        msgs.last().is_some_and(|m| m.starts_with("STATUS=exit 78")),
        "{msgs:?}"
    );
    let st = wait_exit(&mut child, Duration::from_secs(10));
    let err = stderr_of(&mut child);
    assert_eq!(st.code(), Some(78), "{st:?} {err}");
    assert!(err.contains("DEP_PRESET_UNFIT"), "{err}");
    assert!(
        err.contains("rule 3 (cpu)") && err.contains("allowed_cpus 8-10"),
        "{err}"
    );
    // the refusal is the fit step's: the BOM preflight before it admitted the node
    assert!(!err.contains("DEP_PLATFORM_UNSUPPORTED"), "{err}");
    // nothing after the preflight ran: no node identity, no agent.mgmt
    assert!(!b.state.join("mgmt-ca.pem").exists());
}

/// CT-DEP-26 ALLOW, through the service main: the fitting 8-core fixture (`fit-bf3-8c@1`) on the same fsp01 facts is
/// evaluated (the fit is logged as a fit, never as "not evaluated") and the agent reaches `READY=1`, then stops on
/// `SIGTERM` with exit 0.
#[cfg(feature = "bed-probe-root")]
#[test]
fn a_fitting_budgeted_preset_passes_the_fit_check_and_readies() {
    healthy();
    let b = budgeted_bed("fits", "fit-bf3-8c@1");
    let (sock, path) = bed::notify_socket(&b);
    let args = b.args();
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut child = spawn(&argv, &[("NOTIFY_SOCKET", &path)]);
    let before = bed::until(&sock, "READY=1", Duration::from_secs(10));
    assert_eq!(before, ["READY=1"], "nothing precedes READY=1");
    bed::kill(&child, "-TERM");
    bed::until(&sock, "STOPPING=1", Duration::from_secs(5));
    let st = wait_exit(&mut child, Duration::from_secs(5));
    let err = stderr_of(&mut child);
    assert_eq!(st.code(), Some(0), "{st:?} {err}");
    let log = std::fs::read_to_string(b.state.join("log/log.v1.jsonl")).unwrap_or_default();
    let fits = |t: &str| t.contains("the preset fits the node") && t.contains("fit-bf3-8c@1");
    assert!(fits(&err) || fits(&log), "no fit line: {err}\n{log}");
    assert!(
        !err.contains("fit not evaluated") && !log.contains("fit not evaluated"),
        "{err}"
    );
}

/// Adopted item 9: a stop that arrives during startup is honoured before READY. `node.toml` is a FIFO, so the agent
/// blocks in startup step 5 with its signal handlers installed; SIGTERM then, and the FIFO filled after it: the agent
/// passes the preflight, never sends READY=1, sends STOPPING=1 and exits 0.
#[cfg(feature = "bed-probe-root")]
#[test]
fn a_stop_during_startup_is_honoured_before_ready() {
    healthy();
    let b = bed::new("early-stop");
    let fifo = b.dir.join("node.fifo");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .is_ok_and(|s| s.success()),
        "harness: mkfifo failed (NO DATA)"
    );
    let (sock, path) = bed::notify_socket(&b);
    let mut args = b.args();
    args[1] = fifo.display().to_string();
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut child = spawn(&argv, &[("NOTIFY_SOCKET", &path)]);
    let deadline = Instant::now() + Duration::from_secs(10);
    while !bed::catches_sigterm(child.id()) {
        assert!(
            Instant::now() < deadline,
            "harness: the agent never installed its SIGTERM handler (NO DATA)"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    bed::kill(&child, "-TERM");
    // let the runtime's signal driver take the signal before startup continues
    std::thread::sleep(Duration::from_millis(300));
    std::fs::write(&fifo, &b.node_toml).unwrap();
    let st = wait_exit(&mut child, Duration::from_secs(10));
    let err = stderr_of(&mut child);
    assert_eq!(st.code(), Some(0), "{st:?} {err}");
    let msgs: Vec<String> =
        std::iter::from_fn(|| bed::recv(&sock, Duration::from_millis(200))).collect();
    assert_eq!(msgs, ["STOPPING=1"], "{err}");
}

/// Idle (SEAM-19 §3.23, off-card proxy; the [ARCH] idle numbers stay the card's CT): after READY, with a 1 s ping,
/// only `WATCHDOG=1` datagrams arrive, and the child's threads other than the pinger stay within a voluntary
/// context-switch bound proportional to the pings (each ping is one liveness round trip through the runtime). A periodic task of its
/// own (the mutant: a 50 ms tick) breaks the bound. A child gone mid-window, or a `/proc` read failure, is NO DATA.
#[cfg(feature = "bed-probe-root")]
#[test]
fn an_idle_agent_wakes_only_for_the_watchdog() {
    healthy();
    let b = bed::new("idle");
    let (sock, path) = bed::notify_socket(&b);
    let args = b.args();
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut child = spawn(
        &argv,
        &[("NOTIFY_SOCKET", &path), ("WATCHDOG_USEC", "2000000")],
    );
    bed::until(&sock, "READY=1", Duration::from_secs(10));
    bed::until(&sock, "STATUS=", Duration::from_secs(2));
    // settle past startup, then one ping to align the window
    bed::until(&sock, "WATCHDOG=1", Duration::from_secs(3));
    let pid = child.id();
    let start = bed::ctxt_switches(pid).expect("harness: /proc unreadable at the start (NO DATA)");
    let window = Instant::now() + Duration::from_secs(3);
    let mut pings = 0u64;
    while let Some(left) = window.checked_duration_since(Instant::now()) {
        if let Some(m) = bed::recv(&sock, left.max(Duration::from_millis(1))) {
            assert_eq!(m, "WATCHDOG=1", "only pings while idle");
            pings += 1;
        }
    }
    let end = bed::ctxt_switches(pid).expect("harness: /proc unreadable at the end (NO DATA)");
    assert!(
        child.try_wait().unwrap().is_none(),
        "harness: the agent exited mid-window (NO DATA)"
    );
    let (used, preempted) = match (end.0.checked_sub(start.0), end.1.checked_sub(start.1)) {
        (Some(v), Some(n)) => (v, n),
        _ => panic!("harness: a thread exited mid-window, the counts are not comparable (NO DATA)"),
    };
    // clean runs on the x86 builder measured 6 switches for 3 pings (2 per ping: the worker woken for the liveness
    // task, and its return to park); k = 4 per ping plus a slack of 10 leaves headroom, while a 50 ms tick adds ~60
    // (recorded in the verification manifest). The bound is on VOLUNTARY switches only: preemptions (nonvoluntary)
    // follow the host's load, not the agent, and evicted merge-queue units when they were summed in (21-23 Nov).
    let bound = pings * 4 + 10;
    eprintln!(
        "idle window: {pings} pings, {used} voluntary non-watchdog context switches (bound {bound}), \
         {preempted} nonvoluntary (diagnostic, not bounded)"
    );
    assert!(
        (2..=4).contains(&pings),
        "harness: {pings} pings in 3 s at a 1 s interval (NO DATA)"
    );
    assert!(
        used <= bound,
        "{used} voluntary context switches > {bound} for {pings} pings ({preempted} nonvoluntary)"
    );
    bed::kill(&child, "-TERM");
    let st = wait_exit(&mut child, Duration::from_secs(5));
    assert_eq!(st.code(), Some(0), "{st:?}");
}

/// EX-D0-02 card dry read, argv half (every build): `--probe-facts` with any other argument is 64.
#[test]
fn probe_facts_with_another_argument_exits_64() {
    healthy();
    for bad in [
        &["--probe-facts", "extra"][..],
        &["--probe-facts", "--probe-facts"],
        &["--probe-facts", "--version"],
        &["--probe-facts", "--config", "/x"],
        &["--config", "/x", "--probe-facts"],
    ] {
        let (code, err) = run(bad, &[]);
        assert_eq!(code, 64, "{bad:?}: {err}");
        assert!(err.contains("exit 64"), "{bad:?}: {err}");
    }
}

/// `--probe-facts` over a probe root: (exit code, stdout, stderr). A hang or a signal death is a harness failure.
#[cfg(all(feature = "bed-probe-root", not(feature = "generic")))]
fn probe_facts(root: &Path) -> (i32, String, String) {
    let mut child = Command::new(BIN)
        .args(["--probe-facts", "--probe-root", root.to_str().unwrap()])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("harness: cannot exec {BIN} (NO DATA): {e}"));
    let status = wait_exit(&mut child, Duration::from_secs(20));
    let mut out = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    let err = stderr_of(&mut child);
    let code = status.code().unwrap_or_else(|| {
        panic!(
            "harness: the agent died of signal {:?} nobody sent (NO DATA): {err}",
            status.signal()
        )
    });
    (code, out, err)
}

/// The bed's probe root (fsp01's OS files, and a card-facts file holding r2's VPD part number) plus the committed
/// fsp01 sysfs and DOCA fixture (`tests/data/card-facts-fsp01/{sys,opt}`).
#[cfg(all(feature = "bed-probe-root", not(feature = "generic")))]
fn fsp01_probe_bed(tag: &str) -> bed::Bed {
    fn copy_tree(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        for e in std::fs::read_dir(from).unwrap_or_else(|e| {
            panic!(
                "harness: fixture {} unreadable (NO DATA): {e}",
                from.display()
            )
        }) {
            let e = e.unwrap();
            let dst = to.join(e.file_name());
            if e.file_type().unwrap().is_dir() {
                copy_tree(&e.path(), &dst);
            } else {
                std::fs::copy(e.path(), dst).unwrap();
            }
        }
    }
    let b = bed::new(tag);
    for top in ["sys", "opt"] {
        copy_tree(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/data/card-facts-fsp01")
                .join(top),
            &b.probe.join(top),
        );
    }
    assert!(
        b.probe.join("opt/mellanox/doca/VERSION").is_file()
            && b.probe
                .join("sys/class/net/pf0hpf/phys_port_name")
                .is_file(),
        "harness: fixture not copied (NO DATA)"
    );
    b
}

/// EX-D0-02 card dry read (bed build): `--probe-facts --probe-root <fsp01 fixture>` prints one line per fact in probe
/// order, all seven card facts with fsp01's values read from the fixture's sysfs and DOCA files (oracle: the committed
/// r3 BOM, whose part number is the DMI form; the bed's card-facts file holding r2's VPD form is never read), and
/// exits 0. It writes nothing: the bed's state root is never created.
#[cfg(all(feature = "bed-probe-root", not(feature = "generic")))]
#[test]
fn probe_facts_prints_the_fsp01_card_facts_and_exits_0() {
    healthy();
    let b = fsp01_probe_bed("pf-fsp01");
    let r3 = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../evidence/bom/bf3-b3220-fsp01-dev-r3/bom.json.raw"),
    )
    .unwrap_or_else(|e| panic!("harness: the fsp01 r3 BOM is not readable (NO DATA): {e}"));
    let r3_field = |key: &str| {
        let needle = format!("\"{key}\": \"");
        let at = r3
            .find(&needle)
            .unwrap_or_else(|| panic!("harness: `{key}` not in r3 (NO DATA)"))
            + needle.len();
        r3[at..r3[at..].find('"').unwrap() + at].to_owned()
    };
    let (code, out, err) = probe_facts(&b.probe);
    assert_eq!(code, 0, "{out}{err}");
    let keys: Vec<&str> = out
        .lines()
        .map(|l| l.split_once('=').map_or(l, |(k, _)| k))
        .collect();
    assert_eq!(
        keys,
        [
            "triple",
            "os",
            "os.kernel",
            "os.glibc",
            "os.systemd",
            "os.cgroup_mode",
            "cpu_features",
            "card.part_number",
            "card.psid",
            "card.generation",
            "card.execution_mode",
            "firmware",
            "os.bsp",
            "doca.release",
        ],
        "{out}"
    );
    for (key, bom_key) in [
        ("card.part_number", "part_number"),
        ("card.psid", "psid"),
        ("card.generation", "generation"),
        ("card.execution_mode", "execution_mode"),
        ("firmware", "firmware"),
        ("os.bsp", "bsp"),
        // the first `"release"` in the record is `doca.release`
        ("doca.release", "release"),
        ("os.kernel", "kernel"),
    ] {
        let want = format!("{key}={}", r3_field(bom_key));
        assert!(out.lines().any(|l| l == want), "{want}: {out}");
    }
    assert!(
        out.lines()
            .any(|l| l == "card.part_number=900-9D3B6-00CV-AA0"),
        "harness: r3 part number: {out}"
    );
    assert!(
        !out.contains("900-9D3B6-00CV-A_Ax"),
        "the card-facts file is never read: {out}"
    );
    assert!(
        out.bytes()
            .all(|c| c == b'\n' || (b' '..=b'~').contains(&c))
    );
    assert!(!b.state.exists(), "--probe-facts wrote a state root");
}

/// EX-D0-02 card dry read DENY (bed build): with fsp01's host-PF representors removed the report says
/// `card.execution_mode absent` and the agent exits 78 naming it on stderr, never a default mode.
#[cfg(all(feature = "bed-probe-root", not(feature = "generic")))]
#[test]
fn probe_facts_without_host_pf_representors_exits_78_naming_the_execution_mode() {
    healthy();
    let b = fsp01_probe_bed("pf-norep");
    for dev in ["pf0hpf", "pf1hpf"] {
        std::fs::remove_dir_all(b.probe.join("sys/class/net").join(dev)).unwrap();
    }
    let (code, out, err) = probe_facts(&b.probe);
    assert_eq!(code, 78, "{out}{err}");
    assert!(
        out.lines().any(|l| l == "card.execution_mode absent"),
        "{out}"
    );
    assert!(
        out.lines().any(|l| l == "card.psid=MT_0000000884"),
        "the other facts still print: {out}"
    );
    assert!(err.contains("exit 78"), "{err}");
    assert!(err.contains("card.execution_mode (absent)"), "{err}");
    assert!(!b.state.exists(), "--probe-facts wrote a state root");
}
