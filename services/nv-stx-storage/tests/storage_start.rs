//! D36 D9-1a §9: the real `nv-stx-storage` binary starts, binds its two local listeners (SEAM-12 0x0021 seqpacket,
//! 0x0022 stream), reports `READY=1` over `NOTIFY_SOCKET`, closes accepted connections at once (XO D2), and stops on
//! `SIGTERM` with `STOPPING=1`, exit 0 and its sockets removed. Both halves: the refusals (a missing or symlinked pool,
//! a live socket at the path) exit with their SEAM-19 codes, never `READY=1`, and never steal a socket.
//!
//! Every wait is bounded and every child is killed on every path (a drop guard). No tracing subscriber is installed yet,
//! so the tests assert on exit codes, notify messages and the filesystem, never on log text.
//!
//! D9-1b: in a `bed-file-identity` build the config names real bed identity files (storage verifies them before READY),
//! and rpc.sock holds an accepted connection open awaiting its HELLO instead of closing it (the handshake itself is
//! `tests/storage_acceptor.rs`); the close-at-once assertion holds for the production build only. In a user namespace
//! that does not map this uid a bed start is refused (78) by design, so the tests that need READY assert that and stop.
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // an integration-test file; SEAM-01 §3.11

mod support;

use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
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
    #[cfg_attr(not(feature = "bed-file-identity"), allow(unused_mut))]
    let mut values = json!({
        "pools": [pool.to_str().expect("utf-8")],
        "metadata": { "pd_endpoints": ["127.0.0.1:2379"] },
        "runtime_dir": dir.join("run").to_str().expect("utf-8")
    });
    // D9-1b: a bed build verifies its own identity before READY (SEAM-13 0.23 §3.15a), so its config names real bed
    // files: a scratch CA, a Storage decision bound to the leaf, the signers file and the topology labels
    #[cfg(feature = "bed-file-identity")]
    {
        let bed = support::bed::Bed::new();
        let (identity, topology) = support::bed::StorageFiles::valid(&bed).write(dir);
        values["identity"] = identity;
        values["topology"] = topology;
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

/// In a bed build in a user namespace that does not map this uid, storage refuses its private files (78) by design:
/// asserts that and returns true, so a test that needs READY stops there.
#[allow(
    clippy::print_stderr,
    reason = "the harness reports why a test stopped early"
)]
fn bed_unmapped(dir: &Path, cfg: &Path) -> bool {
    #[cfg(feature = "bed-file-identity")]
    if support::bed::unmapped() {
        let mut st = Storage::spawn(dir, cfg, true);
        assert_eq!(st.wait_for("READY=1"), Err(Some(78)));
        eprintln!(
            "unmapped user namespace: the bed start is refused (78); READY-dependent checks not run"
        );
        return true;
    }
    let _ = (dir, cfg);
    false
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
    if bed_unmapped(&s.0, &cfg) {
        return;
    }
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
    assert_eq!(mode(&pool.join("nv-stx")), 0o700, "pool subtree mode");
    // rpc.sock is SEQPACKET (SEAM-12 0x0021): a STREAM connect is refused, a SEQPACKET one is accepted
    assert!(
        connect(&rpc, SocketType::STREAM).is_err(),
        "rpc.sock took a STREAM peer"
    );
    let c = connect(&rpc, SocketType::SEQPACKET).expect("rpc.sock accepts a SEQPACKET peer");
    let mut buf = [0u8; 64];
    if cfg!(feature = "bed-file-identity") {
        // bed (D9-1b): the acceptor awaits the peer's HELLO and sends nothing first (never an unsolicited
        // HELLO_ACK); within 1 s the connection is neither written to nor closed
        rustix::net::sockopt::set_socket_timeout(
            &c,
            rustix::net::sockopt::Timeout::Recv,
            Some(Duration::from_secs(1)),
        )
        .expect("timeout");
        assert_eq!(
            rustix::net::recv(&c, &mut buf, rustix::net::RecvFlags::empty()).map(|(n, _)| n),
            Err(rustix::io::Errno::AGAIN),
            "storage wrote to or closed an rpc.sock peer before its HELLO"
        );
    } else {
        // production: closed with no bytes (XO D2: never a fake HELLO_ACK)
        rustix::net::sockopt::set_socket_timeout(
            &c,
            rustix::net::sockopt::Timeout::Recv,
            Some(Duration::from_secs(5)),
        )
        .expect("timeout");
        assert_eq!(
            rustix::net::recv(&c, &mut buf, rustix::net::RecvFlags::empty())
                .map(|(n, _)| n)
                .expect("EOF, not a timeout"),
            0,
            "storage sent bytes on rpc.sock"
        );
    }
    drop(c);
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
    assert!(pool.join("nv-stx").is_dir());
}

#[test]
fn without_notify_socket_storage_still_binds_and_serves() {
    let s = scratch("nonotify");
    let pool = s.0.join("pool");
    std::fs::create_dir(&pool).expect("pool");
    let cfg = config(&s.0, &pool);
    if bed_unmapped(&s.0, &cfg) {
        return;
    }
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
    // DENY: a mount whose `nv-stx` pool root (SEAM-04 §3.4) is a symlink (78), and nothing written through it
    let s = scratch("symsub");
    let pool = s.0.join("pool");
    let elsewhere = s.0.join("elsewhere");
    std::fs::create_dir(&pool).expect("pool");
    std::fs::create_dir(&elsewhere).expect("target");
    std::os::unix::fs::symlink(&elsewhere, pool.join("nv-stx")).expect("symlink");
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

/// `O_CLOEXEC` as `/proc/<pid>/fdinfo` reports it (octal `flags:`).
const O_CLOEXEC: u32 = 0o2_000_000;

/// The `fdinfo` flags of every fd of `pid` whose `/proc/<pid>/fd` link satisfies `want`.
fn fd_flags(pid: u32, want: impl Fn(&str) -> bool) -> Vec<u32> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(format!("/proc/{pid}/fd")).expect("harness: /proc fd") {
        let e = e.expect("harness: fd entry");
        let Ok(link) = std::fs::read_link(e.path()) else {
            continue;
        };
        if !want(&link.to_string_lossy()) {
            continue;
        }
        let n = e.file_name().to_string_lossy().into_owned();
        let info =
            std::fs::read_to_string(format!("/proc/{pid}/fdinfo/{n}")).expect("harness: fdinfo");
        let flags = info
            .lines()
            .find_map(|l| l.strip_prefix("flags:"))
            .map(|f| u32::from_str_radix(f.trim(), 8).expect("harness: octal flags"))
            .expect("harness: flags line");
        out.push(flags);
    }
    out
}

/// The inode of the listening socket bound at `path`, from the kernel's own table (`/proc/<pid>/net/unix`: Num
/// RefCount Protocol Flags Type St Inode Path; a listener has Flags `00010000`, `__SO_ACCEPTCON`).
fn listener_inode(pid: u32, path: &Path) -> String {
    let table =
        std::fs::read_to_string(format!("/proc/{pid}/net/unix")).expect("harness: net/unix");
    let p = path.to_str().expect("utf-8");
    let found: Vec<String> = table
        .lines()
        .filter_map(|l| {
            let c: Vec<&str> = l.split_whitespace().collect();
            (c.len() >= 8 && c[3] == "00010000" && c[7] == p).then(|| c[6].to_owned())
        })
        .collect();
    assert_eq!(found.len(), 1, "one listener at {p}: {found:?}");
    found[0].clone()
}

#[test]
fn listener_and_lock_fds_are_cloexec_and_a_second_storage_is_refused() {
    // Storage will spawn workers (SEAM-16): no listening fd and not the runtime lock may survive an exec.
    let s = scratch("fds");
    let pool = s.0.join("pool");
    std::fs::create_dir(&pool).expect("pool");
    let cfg = config(&s.0, &pool);
    if bed_unmapped(&s.0, &cfg) {
        return;
    }
    let rpc = s.0.join("run/storage/rpc.sock");
    let payload = s.0.join("run/storage/payload.sock");
    let mut st = Storage::spawn(&s.0, &cfg, true);
    st.wait_for("READY=1").expect("READY=1");
    let pid = st.child.as_ref().expect("running").id();
    for p in [&rpc, &payload] {
        let ino = listener_inode(pid, p);
        let link = format!("socket:[{ino}]");
        let flags = fd_flags(pid, |l| l == link);
        assert_eq!(flags.len(), 1, "storage holds one fd for {}", p.display());
        assert_ne!(
            flags[0] & O_CLOEXEC,
            0,
            "{} listener fd is inheritable",
            p.display()
        );
    }
    let lock = fd_flags(pid, |l| l.ends_with("/run/storage/.lock"));
    assert_eq!(lock.len(), 1, "storage holds the runtime-dir lock");
    assert_ne!(lock[0] & O_CLOEXEC, 0, "the runtime lock fd is inheritable");
    // DENY: a second storage on the same runtime directory is refused by the lock (70), never reaching the probe or the
    // unlink; the first keeps the very socket files it bound
    let before = std::fs::symlink_metadata(&rpc).expect("rpc.sock");
    let mut second = Command::new(EXE);
    second
        .args(["--config", cfg.to_str().expect("utf-8")])
        .env_remove("NOTIFY_SOCKET")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut second = Storage {
        child: Some(second.spawn().expect("harness: spawn")),
        notify: None,
    };
    let mut err = second
        .child
        .as_mut()
        .and_then(|c| c.stderr.take())
        .expect("harness: stderr pipe");
    assert_eq!(second.exit_code(), Some(70));
    let mut text = String::new();
    std::io::Read::read_to_string(&mut err, &mut text).expect("harness: stderr");
    assert!(
        text.contains("another nv-stx-storage holds"),
        "refused by the lock: {text}"
    );
    let after = std::fs::symlink_metadata(&rpc).expect("rpc.sock still there");
    assert_eq!(
        (before.dev(), before.ino()),
        (after.dev(), after.ino()),
        "rpc.sock was replaced"
    );
    assert!(connect(&rpc, SocketType::SEQPACKET).is_ok());
    st.sigterm();
    assert_eq!(st.exit_code(), Some(0));
}

#[test]
fn a_symlinked_runtime_dir_refuses_the_start() {
    // DENY: `<runtime_dir>/storage` is a symlink: 70, no READY=1, and nothing (lock, socket) created through it. Its
    // PRESERVE pair is storage_starts_binds_reports_ready_and_stops_cleanly (the directory absent, then created).
    let s = scratch("symrun");
    let pool = s.0.join("pool");
    std::fs::create_dir(&pool).expect("pool");
    let cfg = config(&s.0, &pool);
    if bed_unmapped(&s.0, &cfg) {
        return;
    }
    let elsewhere = s.0.join("elsewhere");
    std::fs::create_dir(&elsewhere).expect("target");
    std::fs::create_dir(s.0.join("run")).expect("run");
    std::os::unix::fs::symlink(&elsewhere, s.0.join("run/storage")).expect("symlink");
    let mut st = Storage::spawn(&s.0, &cfg, true);
    assert_eq!(st.wait_for("READY=1"), Err(Some(70)));
    assert_eq!(std::fs::read_dir(&elsewhere).expect("dir").count(), 0);
}

#[test]
fn a_malformed_notify_socket_refuses_before_any_file_is_written() {
    // DENY: a relative NOTIFY_SOCKET is refused (70) before the pools and sockets, so no socket file is left behind
    let s = scratch("badnotify");
    let pool = s.0.join("pool");
    std::fs::create_dir(&pool).expect("pool");
    let cfg = config(&s.0, &pool);
    let mut cmd = Command::new(EXE);
    cmd.args(["--config", cfg.to_str().expect("utf-8")])
        .env("NOTIFY_SOCKET", "relative/notify.sock")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut st = Storage {
        child: Some(cmd.spawn().expect("harness: spawn")),
        notify: None,
    };
    assert_eq!(st.exit_code(), Some(70));
    assert!(std::fs::symlink_metadata(s.0.join("run/storage/rpc.sock")).is_err());
    assert!(std::fs::symlink_metadata(s.0.join("run/storage/payload.sock")).is_err());
    assert!(std::fs::symlink_metadata(pool.join("nv-stx")).is_err());
}

#[test]
fn a_live_socket_at_the_path_is_never_stolen() {
    // DENY: another live listener holds rpc.sock: storage exits 70 without READY and the listener keeps its socket
    let s = scratch("live");
    let pool = s.0.join("pool");
    std::fs::create_dir(&pool).expect("pool");
    let cfg = config(&s.0, &pool);
    if bed_unmapped(&s.0, &cfg) {
        return;
    }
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
