//! D36 D9-1a §9: the real `nv-stx-storage` binary starts, binds its two local listeners (SEAM-12 0x0021 seqpacket,
//! 0x0022 stream), reports `READY=1` over `NOTIFY_SOCKET`, closes accepted connections at once (XO D2), and stops on
//! `SIGTERM` with `STOPPING=1`, exit 0 and its sockets removed. Both halves: the refusals (a missing or symlinked pool,
//! a live socket at the path) exit with their SEAM-19 codes, never `READY=1`, and never steal a socket.
//!
//! Every wait is bounded and every child is killed on every path (a drop guard). No tracing subscriber is installed yet,
//! so the tests assert on exit codes, notify messages and the filesystem, never on log text.
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // an integration-test file; SEAM-01 §3.11

use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use serde_json::{Map, Value, json};

const EXE: &str = env!("CARGO_BIN_EXE_nv-stx-storage");
const WAIT: Duration = Duration::from_secs(20);

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A short scratch directory (the socket paths must fit `sun_path`).
fn scratch(tag: &str) -> Scratch {
    let d = PathBuf::from(format!("/tmp/nvs-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("harness: scratch");
    Scratch(d)
}

fn config(dir: &Path, pool: &Path) -> PathBuf {
    let mut values = json!({
        "pools": [pool.to_str().expect("utf-8")],
        "metadata": { "pd_endpoints": ["127.0.0.1:2379"] },
        "runtime_dir": dir.join("run").to_str().expect("utf-8")
    });
    if cfg!(feature = "bed-file-identity") {
        let key = |name: &str| {
            let p = dir.join(name);
            std::fs::write(&p, b"test placeholder, not a key\n").expect("write");
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).expect("chmod");
            p.to_str().expect("utf-8").to_owned()
        };
        values["identity"] = json!({ "files": {
            "service_cert_chain": "/etc/nvstx-test/storage.pem",
            "service_key": key("service.key"),
            "trust_bundle": "/etc/nvstx-test/ca.pem",
            "metadata_cert_chain": "/etc/nvstx-test/meta.pem",
            "metadata_key": key("meta.key")
        }});
    }
    let mut env = Map::new();
    env.insert("schema".into(), json!(nv_stx_config::effective::SCHEMA));
    env.insert("role".into(), json!("storage"));
    env.insert("generation".into(), json!("1"));
    env.insert("release".into(), json!("00".repeat(32)));
    env.insert("preset".into(), json!("storage-start"));
    env.insert("provenance".into(), json!({}));
    env.insert("values".into(), values);
    let digest = nv_stx_config::effective::digest_of(&env).expect("digest");
    env.insert("digest".into(), json!(digest));
    let path = dir.join("storage.json");
    std::fs::write(
        &path,
        nv_stx_config::effective::canonical(&Value::Object(env)).expect("canonical"),
    )
    .expect("write config");
    path
}

/// The running binary, its notify socket, and a kill on drop.
struct Storage {
    child: Option<Child>,
    notify: Option<UnixDatagram>,
}

impl Drop for Storage {
    fn drop(&mut self) {
        if let Some(c) = self.child.as_mut() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Storage {
    fn spawn(dir: &Path, cfg: &Path, with_notify: bool) -> Self {
        let mut cmd = Command::new(EXE);
        cmd.args(["--config", cfg.to_str().expect("utf-8")])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let notify = if with_notify {
            let p = dir.join("notify.sock");
            // a second run in one scratch directory gets a fresh notify socket
            let _ = std::fs::remove_file(&p);
            let s = UnixDatagram::bind(&p).expect("harness: notify socket");
            s.set_read_timeout(Some(Duration::from_millis(100)))
                .expect("harness: timeout");
            cmd.env("NOTIFY_SOCKET", &p);
            Some(s)
        } else {
            cmd.env_remove("NOTIFY_SOCKET");
            None
        };
        Storage {
            child: Some(cmd.spawn().expect("harness: spawn")),
            notify,
        }
    }

    /// Waits for a notify line equal to `want`; `Err(code)` when the child exits first.
    fn wait_for(&mut self, want: &str) -> Result<(), Option<i32>> {
        let deadline = Instant::now() + WAIT;
        let mut buf = [0u8; 2048];
        while Instant::now() < deadline {
            if let Some(n) = self.notify.as_ref().and_then(|s| s.recv(&mut buf).ok())
                && String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .any(|l| l == want)
            {
                return Ok(());
            }
            if let Some(st) = self
                .child
                .as_mut()
                .and_then(|c| c.try_wait().ok().flatten())
            {
                return Err(st.code());
            }
        }
        panic!("harness: no {want} within {WAIT:?} from a running child (NO DATA)");
    }

    fn exit_code(&mut self) -> Option<i32> {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(st) = self
                .child
                .as_mut()
                .and_then(|c| c.try_wait().ok().flatten())
            {
                self.child = None;
                return st.code();
            }
            assert!(Instant::now() < deadline, "storage did not exit in time");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn sigterm(&self) {
        let pid = self.child.as_ref().expect("running").id();
        let pid = rustix::process::Pid::from_raw(i32::try_from(pid).expect("pid")).expect("pid");
        rustix::process::kill_process(pid, rustix::process::Signal::TERM).expect("SIGTERM");
    }
}

fn connect(path: &Path, ty: SocketType) -> rustix::io::Result<std::os::fd::OwnedFd> {
    let fd = rustix::net::socket_with(AddressFamily::UNIX, ty, SocketFlags::CLOEXEC, None)?;
    rustix::net::connect(&fd, &SocketAddrUnix::new(path)?)?;
    Ok(fd)
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).expect("stat").permissions().mode() & 0o7777
}

#[test]
fn storage_starts_binds_reports_ready_and_stops_cleanly() {
    let s = scratch("ok");
    let pool = s.0.join("pool");
    std::fs::create_dir(&pool).expect("pool");
    let cfg = config(&s.0, &pool);
    let rpc = s.0.join("run/storage/rpc.sock");
    let payload = s.0.join("run/storage/payload.sock");
    let mut st = Storage::spawn(&s.0, &cfg, true);
    // PRESERVE: READY=1, and at READY both listeners already exist (no READY before bind)
    st.wait_for("READY=1").expect("READY=1");
    for p in [&rpc, &payload] {
        let md = std::fs::symlink_metadata(p).expect("socket file at READY");
        assert!(md.file_type().is_socket(), "{} is a socket", p.display());
        assert_eq!(mode(p), 0o660, "{} mode", p.display());
    }
    assert_eq!(mode(&pool.join("nvstx")), 0o700, "pool subtree mode");
    // rpc.sock is SEQPACKET (SEAM-12 0x0021): a STREAM connect is refused, a SEQPACKET one is accepted and then closed
    // with no bytes (XO D2: never a fake HELLO_ACK)
    assert!(
        connect(&rpc, SocketType::STREAM).is_err(),
        "rpc.sock took a STREAM peer"
    );
    let c = connect(&rpc, SocketType::SEQPACKET).expect("rpc.sock accepts a SEQPACKET peer");
    rustix::net::sockopt::set_socket_timeout(
        &c,
        rustix::net::sockopt::Timeout::Recv,
        Some(Duration::from_secs(5)),
    )
    .expect("timeout");
    let mut buf = [0u8; 64];
    assert_eq!(
        rustix::net::recv(&c, &mut buf, rustix::net::RecvFlags::empty())
            .map(|(n, _)| n)
            .expect("EOF, not a timeout"),
        0,
        "storage sent bytes on rpc.sock"
    );
    // payload.sock is STREAM (0x0022)
    assert!(
        connect(&payload, SocketType::STREAM).is_ok(),
        "payload.sock accepts a STREAM peer"
    );
    // SIGTERM: STOPPING=1, exit 0, both sockets removed
    st.sigterm();
    st.wait_for("STOPPING=1").expect("STOPPING=1");
    assert_eq!(st.exit_code(), Some(0));
    assert!(
        std::fs::symlink_metadata(&rpc).is_err(),
        "rpc.sock left behind"
    );
    assert!(
        std::fs::symlink_metadata(&payload).is_err(),
        "payload.sock left behind"
    );
    // the pool subtree stays (only sockets are removed)
    assert!(pool.join("nvstx").is_dir());
}

#[test]
fn without_notify_socket_storage_still_binds_and_serves() {
    let s = scratch("nonotify");
    let pool = s.0.join("pool");
    std::fs::create_dir(&pool).expect("pool");
    let cfg = config(&s.0, &pool);
    let rpc = s.0.join("run/storage/rpc.sock");
    let mut st = Storage::spawn(&s.0, &cfg, false);
    let deadline = Instant::now() + WAIT;
    while connect(&rpc, SocketType::SEQPACKET).is_err() {
        assert!(
            st.child
                .as_mut()
                .and_then(|c| c.try_wait().ok().flatten())
                .is_none(),
            "storage exited without NOTIFY_SOCKET"
        );
        assert!(
            Instant::now() < deadline,
            "harness: rpc.sock never accepted (NO DATA)"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    st.sigterm();
    assert_eq!(st.exit_code(), Some(0));
}

#[test]
fn a_missing_or_symlinked_pool_refuses_the_start() {
    // DENY: a pool root that does not exist (78), with no READY=1 and no socket
    let s = scratch("nopool");
    let cfg = config(&s.0, &s.0.join("absent"));
    let mut st = Storage::spawn(&s.0, &cfg, true);
    assert_eq!(st.wait_for("READY=1"), Err(Some(78)));
    assert!(std::fs::symlink_metadata(s.0.join("run/storage/rpc.sock")).is_err());
    // DENY: a pool whose `nvstx` subtree is a symlink (78), and nothing written through it
    let s = scratch("symsub");
    let pool = s.0.join("pool");
    let elsewhere = s.0.join("elsewhere");
    std::fs::create_dir(&pool).expect("pool");
    std::fs::create_dir(&elsewhere).expect("target");
    std::os::unix::fs::symlink(&elsewhere, pool.join("nvstx")).expect("symlink");
    let cfg = config(&s.0, &pool);
    let mut st = Storage::spawn(&s.0, &cfg, true);
    assert_eq!(st.wait_for("READY=1"), Err(Some(78)));
    assert_eq!(std::fs::read_dir(&elsewhere).expect("dir").count(), 0);
    // DENY: a pool root that is itself a symlink (78)
    let s = scratch("symroot");
    let real = s.0.join("real");
    std::fs::create_dir(&real).expect("real");
    std::os::unix::fs::symlink(&real, s.0.join("link")).expect("symlink");
    let cfg = config(&s.0, &s.0.join("link"));
    let mut st = Storage::spawn(&s.0, &cfg, true);
    assert_eq!(st.wait_for("READY=1"), Err(Some(78)));
}

#[test]
fn a_live_socket_at_the_path_is_never_stolen() {
    // DENY: another live listener holds rpc.sock: storage exits 70 without READY and the listener keeps its socket
    let s = scratch("live");
    let pool = s.0.join("pool");
    std::fs::create_dir(&pool).expect("pool");
    let cfg = config(&s.0, &pool);
    let dir = s.0.join("run/storage");
    std::fs::create_dir_all(&dir).expect("runtime dir");
    let rpc = dir.join("rpc.sock");
    let holder = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .expect("holder");
    rustix::net::bind(&holder, &SocketAddrUnix::new(&rpc).expect("addr")).expect("bind");
    rustix::net::listen(&holder, 4).expect("listen");
    let mut st = Storage::spawn(&s.0, &cfg, true);
    assert_eq!(st.wait_for("READY=1"), Err(Some(70)));
    assert!(
        connect(&rpc, SocketType::SEQPACKET).is_ok(),
        "the holder's socket was stolen"
    );
    // PRESERVE pair: a stale socket file (nothing accepts) is replaced, and storage reaches READY
    drop(holder);
    let mut st = Storage::spawn(&s.0, &cfg, true);
    st.wait_for("READY=1").expect("READY=1 over a stale socket");
    st.sigterm();
    assert_eq!(st.exit_code(), Some(0));
}
