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
    config_with(dir, pool, |_| {})
}

/// [`config`], with `edit` applied to the `values` object before the envelope is sealed.
fn config_with(dir: &Path, pool: &Path, edit: impl FnOnce(&mut Value)) -> PathBuf {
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
    edit(&mut values);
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
    // Q8 (SEAM-19 0.39, §3.12): storage start creates no pool root, so the fixture holds one, as adoption leaves it
    pool_root(&pool);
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
    assert_eq!(
        mode(&pool.join("nv-stx")),
        0o700,
        "the existing pool root is untouched"
    );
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
    // the pool root stays (only sockets are removed)
    assert!(pool.join("nv-stx").is_dir());
}

/// A pool root as adoption (or the bed's init tool) leaves it: `<mount>/nv-stx/`, mode 0700.
fn pool_root(pool: &Path) {
    use std::os::unix::fs::DirBuilderExt as _;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(pool.join("nv-stx"))
        .expect("harness: pool root");
}

impl Storage {
    /// Waits for a notify line satisfying `want`; `Err(code)` when the child exits first.
    fn wait_for_line(&mut self, want: impl Fn(&str) -> bool) -> Result<String, Option<i32>> {
        let deadline = Instant::now() + WAIT;
        let mut buf = [0u8; 2048];
        while Instant::now() < deadline {
            if let Some(n) = self.notify.as_ref().and_then(|s| s.recv(&mut buf).ok())
                && let Some(l) = String::from_utf8_lossy(&buf[..n]).lines().find(|l| want(l))
            {
                return Ok(l.to_owned());
            }
            if let Some(st) = self
                .child
                .as_mut()
                .and_then(|c| c.try_wait().ok().flatten())
            {
                return Err(st.code());
            }
        }
        panic!("harness: no matching notify line within {WAIT:?} from a running child (NO DATA)");
    }
}

/// SEAM-19 0.39 §3.12 (lane nv-stx's Q8 ruling), CT-PF-08 at storage level. DENY: a configured mount with no `nv-stx/`
/// pool root is not created at start (INV-PF-10: on a missing device it would land on the parent filesystem). The start
/// is not refused: READY=1, the role reads `data=not_ready (pools_not_open)`, and after the stop the root still does
/// not exist and the mount is empty. In a build with no registration source this is the binary-level check of "no
/// registration source: READY=1, then pools_not_open"; a bed-config-source build's open path is the bed run's.
#[test]
fn a_missing_pool_root_is_not_created_at_start() {
    let s = scratch("noroot");
    let pool = s.0.join("pool");
    std::fs::create_dir(&pool).expect("pool");
    let cfg = config(&s.0, &pool);
    if bed_unmapped(&s.0, &cfg) {
        assert!(std::fs::symlink_metadata(pool.join("nv-stx")).is_err());
        return;
    }
    let mut st = Storage::spawn(&s.0, &cfg, true);
    st.wait_for("READY=1")
        .expect("READY=1: a missing pool root is no start refusal");
    let status = st
        .wait_for_line(|l| l.starts_with("STATUS=") && l.contains("data="))
        .expect("a STATUS line");
    assert!(
        status.ends_with("data=not_ready (pools_not_open)"),
        "{status}"
    );
    // pilot shortcut 7b.3 (1): the node mode is the never-entered constant, reported with no supervisor channel; the
    // time evaluator (WP-D0-13 5/5a, reporting mode) admits no source on it, so it reports Unqualified
    // WP-D3-17 L2b (the SEAM-19 key owner's condition (b)): a bed's dev-* identity without [identity.feed] carries the
    // advisory revocation_feed_unconfigured; a product build without [identity.store] has no identity and no feed
    let feed = if cfg!(feature = "bed-file-identity") {
        "; advisories: revocation_feed_unconfigured"
    } else {
        ""
    };
    // S4.32 S5m: a data-path build names its cross-server PUT counters before `data=`, every one zero at a fresh start
    let counters = if cfg!(feature = "data-path") {
        "; counters={\"nvstx_io_peer_breaker_opens_total\":{},\"nvstx_io_put_layout_total\":{\"E6\":0,\"E3\":0,\
         \"C3\":0,\"D2\":0,\"U\":0,\"local-dev\":0,\"R\":0},\"nvstx_io_put_slots_replaced_total\":0}"
    } else {
        ""
    };
    assert!(
        status.contains(&format!(
            "; mode=production epoch=1; time=unqualified test_clock=false time_policy=none{feed}{counters}; data="
        )),
        "{status}"
    );
    assert!(
        std::fs::symlink_metadata(pool.join("nv-stx")).is_err(),
        "storage start created the pool root"
    );
    st.sigterm();
    assert_eq!(st.exit_code(), Some(0));
    assert_eq!(
        std::fs::read_dir(&pool).expect("mount").count(),
        0,
        "nothing written in the mount"
    );
}

/// P7 (product data path, G3; XO ruling (a), 10 Nov 2026): a product build opens its configured pools against the P6
/// catalog's pool rows, a stub that refuses until q88. The start is not refused (exit 78 is not taken): READY=1, the
/// role reads `data=not_ready (pools_not_open)` though the mount holds a pool root, and nothing is written in it. The
/// refusal's `no-registration-source` line is checked by `pools::tests` (a product build installs no log subscriber).
#[cfg(not(feature = "bed-config-source"))]
#[test]
fn a_product_start_with_the_catalog_stub_is_ready_and_opens_no_pool() {
    let s = scratch("p7stub");
    let pool = s.0.join("pool");
    std::fs::create_dir_all(pool.join("nv-stx")).expect("pool root");
    let cfg = config(&s.0, &pool);
    if bed_unmapped(&s.0, &cfg) {
        return;
    }
    let mut st = Storage::spawn(&s.0, &cfg, true);
    st.wait_for("READY=1")
        .expect("READY=1: the stub refuses the pools, never the start");
    let status = st
        .wait_for_line(|l| l.starts_with("STATUS=") && l.contains("data="))
        .expect("a STATUS line");
    assert!(
        status.ends_with("data=not_ready (pools_not_open)"),
        "{status}"
    );
    st.sigterm();
    assert_eq!(st.exit_code(), Some(0));
    assert_eq!(
        std::fs::read_dir(pool.join("nv-stx"))
            .expect("root")
            .count(),
        0,
        "nothing written in the pool root"
    );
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

/// Runs the binary on `cfg` until READY or exit: `Ok(())` at READY (then stopped with SIGTERM, exit 0) or the exit code,
/// with the stderr text of a refused start.
fn start_outcome(dir: &Path, cfg: &Path) -> (Result<(), Option<i32>>, String) {
    let p = dir.join("notify.sock");
    let _ = std::fs::remove_file(&p);
    let notify = UnixDatagram::bind(&p).expect("harness: notify socket");
    notify
        .set_read_timeout(Some(Duration::from_millis(100)))
        .expect("harness: timeout");
    let mut cmd = Command::new(EXE);
    cmd.args(["--config", cfg.to_str().expect("utf-8")])
        .env("NOTIFY_SOCKET", &p)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut st = Storage {
        child: Some(cmd.spawn().expect("harness: spawn")),
        notify: Some(notify),
    };
    let err = st.child.as_mut().and_then(|c| c.stderr.take());
    let r = st.wait_for("READY=1");
    if r.is_ok() {
        st.sigterm();
        assert_eq!(st.exit_code(), Some(0));
    }
    let mut text = String::new();
    if let Some(mut e) = err {
        std::io::Read::read_to_string(&mut e, &mut text).expect("harness: stderr");
    }
    (r, text)
}

/// [`start_outcome`] with the bench marker variable set to `marker` (`None` removes it from the child's environment).
fn start_outcome_marked(
    dir: &Path,
    cfg: &Path,
    marker: Option<&str>,
) -> (Result<(), Option<i32>>, String) {
    const MARKER_ENV: &str = "NV_STX_BENCH_MARKER";
    let p = dir.join("notify.sock");
    let _ = std::fs::remove_file(&p);
    let notify = UnixDatagram::bind(&p).expect("harness: notify socket");
    notify
        .set_read_timeout(Some(Duration::from_millis(100)))
        .expect("harness: timeout");
    let mut cmd = Command::new(EXE);
    cmd.args(["--config", cfg.to_str().expect("utf-8")])
        .env("NOTIFY_SOCKET", &p)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    match marker {
        Some(m) => cmd.env(MARKER_ENV, m),
        None => cmd.env_remove(MARKER_ENV),
    };
    let mut st = Storage {
        child: Some(cmd.spawn().expect("harness: spawn")),
        notify: Some(notify),
    };
    let err = st.child.as_mut().and_then(|c| c.stderr.take());
    let r = st.wait_for("READY=1");
    if r.is_ok() {
        st.sigterm();
        assert_eq!(st.exit_code(), Some(0));
    }
    let mut text = String::new();
    if let Some(mut e) = err {
        std::io::Read::read_to_string(&mut e, &mut text).expect("harness: stderr");
    }
    (r, text)
}

/// P3a/P9 of the product data path, on the real binary of a product build: DENY, a config naming `[identity.store]`
/// whose files do not exist is refused (78) at the product start check, never READY, before any socket is bound.
/// PRESERVE: the same config without it starts. The checks themselves are `acceptor::product_tests`' p9_ tests.
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn a_product_identity_store_with_no_identity_files_refuses_the_start() {
    let s = scratch("id-store");
    let pool = s.0.join("pool");
    std::fs::create_dir(&pool).expect("pool");
    let cfg = config_with(&s.0, &pool, |v| {
        v["identity"] = json!({ "store": {
            "root_spki_sha256": "ab".repeat(32),
            "trust_bundle": "/etc/nv-stx/identity/bundle.cose",
            "service_cert_chain": "/etc/nv-stx/identity/storage.pem",
            "key_store": "/var/lib/nv-stx/storage/keys",
            "admission_result": "/var/lib/nv-stx/storage/admission.cose"
        }});
    });
    // S1.23 P9: the start reads the synchronised kernel clock (SEAM-06 OD-LK-25 widened); on a synchronised host the
    // missing identity files refuse it (78), on an unsynchronised one the clock does (75, restartable); never READY
    let (r, text) = start_outcome(&s.0, &cfg);
    if text.contains("unsynchronised") {
        assert_eq!(r, Err(Some(75)), "{text}");
    } else {
        assert_eq!(r, Err(Some(78)), "{text}");
        assert!(
            text.contains("product identity refused: identity.store"),
            "{text}"
        );
    }
    let cfg = config(&s.0, &pool);
    let (r, text) = start_outcome(&s.0, &cfg);
    assert_eq!(r, Ok(()), "{text}");
}

/// BENCH CEILING, the hard gate on the real binary, in every build without `bench-ack-before-publish`: a config naming
/// `bench_ack_before_publish` is refused as an unknown key (78), never READY, even with the environment marker set. Its
/// PRESERVE pair is the same config without the key.
#[cfg(not(feature = "bench-ack-before-publish"))]
#[test]
fn the_bench_ceiling_key_refuses_the_start_without_the_feature() {
    let s = scratch("bench-deny");
    let pool = s.0.join("pool");
    std::fs::create_dir(&pool).expect("pool");
    let cfg = config_with(&s.0, &pool, |v| {
        v["bench_ack_before_publish"] = json!(true);
    });
    let (r, text) = start_outcome_marked(&s.0, &cfg, Some("ceiling-not-crash-safe"));
    assert_eq!(r, Err(Some(78)), "{text}");
    assert!(text.contains("DEP_CONFIG_UNKNOWN_KEY"), "{text}");
    assert!(!text.contains("BENCH CEILING"), "{text}");
    // PRESERVE pair: the same config without the key starts (or, unmapped, is refused for the bed files, not the key)
    let cfg = config(&s.0, &pool);
    let (r, text) = start_outcome_marked(&s.0, &cfg, Some("ceiling-not-crash-safe"));
    #[cfg(feature = "bed-file-identity")]
    if support::bed::unmapped() {
        assert_eq!(r, Err(Some(78)));
        assert!(!text.contains("DEP_CONFIG_UNKNOWN_KEY"), "{text}");
        return;
    }
    assert_eq!(r, Ok(()), "{text}");
    assert!(!text.contains("BENCH CEILING"), "{text}");
}

/// BENCH CEILING, the runtime marker on the real binary (a `bench-ack-before-publish` build). DENY: the config key
/// without `NV_STX_BENCH_MARKER`, or with another value, refuses the start (78) with a message naming both, never READY.
/// PRESERVE: with the marker the start passes the gate and logs the one WARN line (this harness has no bed source, so
/// no PUT is served; it then starts or, unmapped, is refused for the bed files).
#[cfg(feature = "bench-ack-before-publish")]
#[test]
#[allow(
    clippy::print_stderr,
    reason = "the harness reports why a test stopped early"
)]
fn the_bench_ceiling_key_needs_the_marker() {
    let s = scratch("bench-marker");
    let pool = s.0.join("pool");
    std::fs::create_dir(&pool).expect("pool");
    let cfg = config_with(&s.0, &pool, |v| {
        v["bench_ack_before_publish"] = json!(true);
    });
    if support::bed::unmapped() {
        let (r, text) = start_outcome_marked(&s.0, &cfg, None);
        assert_eq!(r, Err(Some(78)), "{text}");
        eprintln!(
            "unmapped user namespace: the bed identity refuses first (78); the bench gate was not reached (NO DATA)"
        );
        return;
    }
    for marker in [None, Some(""), Some("yes")] {
        let (r, text) = start_outcome_marked(&s.0, &cfg, marker);
        assert_eq!(r, Err(Some(78)), "{marker:?}: {text}");
        assert!(
            text.contains("bench_ack_before_publish") && text.contains("NV_STX_BENCH_MARKER"),
            "{marker:?}: {text}"
        );
        assert!(!text.contains("BENCH CEILING: PUTs"), "{text}");
    }
    let (r, text) = start_outcome_marked(&s.0, &cfg, Some("ceiling-not-crash-safe"));
    assert!(
        text.contains("BENCH CEILING: PUTs are acknowledged before publication; not crash-safe"),
        "{r:?}: {text}"
    );
    assert_eq!(r, Ok(()), "{text}");
}

/// Q8, the gate's DENY half in every build without `bed-config-source` (default, generic, bed-file-identity alone):
/// a config naming `[metadata] bed_source` is refused as an unknown key (78), never READY, with or without the file;
/// its PRESERVE pair is the same config without the key.
#[cfg(not(feature = "bed-config-source"))]
#[test]
fn a_bed_source_key_is_an_unknown_key_outside_a_bed_config_source_build() {
    let s = scratch("bedsrc-deny");
    let pool = s.0.join("pool");
    std::fs::create_dir(&pool).expect("pool");
    let source = s.0.join("bed-source.json");
    std::fs::write(&source, b"{}").expect("harness: source");
    let cfg = config_with(&s.0, &pool, |v| {
        v["metadata"]["bed_source"] = json!(source.to_str().expect("utf-8"));
    });
    let (r, text) = start_outcome(&s.0, &cfg);
    assert_eq!(r, Err(Some(78)), "{text}");
    assert!(text.contains("DEP_CONFIG_UNKNOWN_KEY"), "{text}");
    // PRESERVE pair: the same config without the key starts (or, unmapped, is refused for the bed files, not the key)
    let cfg = config(&s.0, &pool);
    let (r, text) = start_outcome(&s.0, &cfg);
    #[cfg(feature = "bed-file-identity")]
    if support::bed::unmapped() {
        assert_eq!(r, Err(Some(78)));
        assert!(!text.contains("DEP_CONFIG_UNKNOWN_KEY"), "{text}");
        return;
    }
    assert_eq!(r, Ok(()), "{text}");
}

/// S4.32 S5 part 3 (XO, item 1 (b)), at the binary: a production build (no `bed-config-source`) boots with copies OFF.
/// The copier's two inputs, the node's own `server` label and `[[storage_peers]]`, are unknown keys there (78, never
/// READY), so no production start can bind servers or name a peer to copy to; its PRESERVE pair is the plain config,
/// which starts. (In process, `s432_s5_a_production_put_takes_mains_path_with_no_w1_source` shows the PUT the
/// production exec host then serves: no W1 source, main's one placement.)
#[cfg(not(feature = "bed-config-source"))]
#[test]
fn s432_s5_a_production_build_boots_with_copies_off() {
    let s = scratch("s5-prod");
    let pool = s.0.join("pool");
    std::fs::create_dir(&pool).expect("pool");
    for (what, set) in [
        ("server", json!({ "server": "srv-a" })),
        (
            "storage_peers",
            json!({ "storage_peers": [
                { "node": "3d".repeat(16), "addr": "tcp://10.0.0.2:7443", "server": "srv-b" }
            ] }),
        ),
    ] {
        let cfg = config_with(&s.0, &pool, |v| {
            for (k, x) in set.as_object().expect("an object") {
                v[k] = x.clone();
            }
        });
        let (r, text) = start_outcome(&s.0, &cfg);
        assert_eq!(r, Err(Some(78)), "{what}: {text}");
        assert!(text.contains("DEP_CONFIG_UNKNOWN_KEY"), "{what}: {text}");
    }
    let cfg = config(&s.0, &pool);
    let (r, text) = start_outcome(&s.0, &cfg);
    #[cfg(feature = "bed-file-identity")]
    if support::bed::unmapped() {
        assert_eq!(r, Err(Some(78)));
        assert!(!text.contains("DEP_CONFIG_UNKNOWN_KEY"), "{text}");
        return;
    }
    assert_eq!(r, Ok(()), "{text}");
}

/// A complete `nv-stx.bed-metadata-source.v1` file for `bed`'s trust domain, its two ring key files 0600 beside it
/// (CP-019's bed_source tests' `doc()` shape).
#[cfg(feature = "bed-config-source")]
fn bed_source_file(dir: &Path) -> PathBuf {
    use nv_stx_types::id::{
        ClusterId, EndpointId, NamespaceId, NamespaceProfileId, NodeId, PrincipalId, TenantId,
    };
    let key = |name: &str, b: u8| {
        let p = dir.join(name);
        std::fs::write(&p, format!("{b:02x}").repeat(32)).expect("harness: key file");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        p
    };
    let token = key("token-root-1", 0x7C);
    let seal = key("seal-1", 0x6B);
    let tn = TenantId::from_bytes([0x11; 16]).unwrap().to_text();
    let ns = NamespaceId::from_bytes([0x22; 16]).unwrap().to_text();
    let doc = json!({
        "schema": "nv-stx.bed-metadata-source.v1",
        "trust_domain": support::bed::TRUST_DOMAIN,
        "cluster": ClusterId::from_bytes([0x31; 16]).unwrap().to_text(),
        "endpoints": [{
            "endpoint": EndpointId::from_bytes([0x45; 16]).unwrap().to_text(),
            "generation": 7, "tenant": tn, "namespace": ns,
        }],
        "assignments": [{
            "node": NodeId::from_bytes([0x4C; 16]).unwrap().to_text(),
            "tenant": tn, "namespace": ns,
        }],
        "namespaces": [{
            "tenant": tn,
            "namespace": ns,
            "tenant_mirror": 2,
            "principal_mirrors": [{
                "principal": PrincipalId::from_bytes([0x0F; 16]).unwrap().to_text(),
                "generation": 9,
                // (SEAM-03 0.32) every bed principal row states its facts
                "kind": "local-user",
                "home": format!("tenant:{tn}"),
                "membership": "active",
            }],
            "owner": PrincipalId::from_bytes([0x5B; 16]).unwrap().to_text(),
            "default_bucket_profile": "none",
            "namespace_authority": {
                "profile_id": NamespaceProfileId::from_bytes([0x60; 16]).unwrap().to_text(),
                "profile_version": 2,
                "trust_class": "trusted-infrastructure",
                "namespace_epoch": 3,
                "storage_format_version": 1,
                "authz_selection": "0001",
                "read_audit": "not-required",
                "storage_provider_profile_generation": 5,
            },
        }],
        "token_root": [{ "key_id": 1, "state": "active", "not_after_ms": u64::MAX, "key_file": token }],
        "token_root_active": 1,
        "s3_credential_seal": [{ "key_id": 1, "key_file": seal }],
    });
    let p = dir.join("bed-source.json");
    std::fs::write(&p, serde_json::to_vec(&doc).unwrap()).expect("harness: source");
    p
}

/// Q8, the PRESERVE half in a `bed-config-source` build: the key is accepted and CP-019 really reads the file. A file
/// that is not the schema refuses the start (78); the valid file passes the C2 gate and the source load and reaches the
/// PD connection, which this harness has no PD for, so the start is refused there (70), never READY.
#[cfg(feature = "bed-config-source")]
#[test]
#[allow(
    clippy::print_stderr,
    reason = "the harness reports why a test stopped early"
)]
fn a_bed_config_source_build_reads_the_bed_source_before_ready() {
    let s = scratch("bedsrc");
    let pool = s.0.join("pool");
    std::fs::create_dir(&pool).expect("pool");
    let unmapped = support::bed::unmapped();
    let with_source = |source: &Path| {
        config_with(&s.0, &pool, |v| {
            v["metadata"]["bed_source"] = json!(source.to_str().expect("utf-8"));
            // nothing listens on port 1: the connection is refused at once
            v["metadata"]["pd_endpoints"] = json!(["127.0.0.1:1"]);
        })
    };
    // DENY: a file that is not the schema
    let garbage = s.0.join("garbage.json");
    std::fs::write(&garbage, b"{\"schema\": \"something else\"}").expect("harness: garbage");
    let (r, text) = start_outcome(&s.0, &with_source(&garbage));
    assert_eq!(r, Err(Some(78)), "{text}");
    if unmapped {
        eprintln!(
            "unmapped user namespace: the bed identity refuses first (78); the source was not reached (NO DATA)"
        );
        return;
    }
    assert!(text.contains("metadata.bed_source"), "{text}");
    // PRESERVE: the valid file is read, so the start gets as far as PD
    let (r, text) = start_outcome(&s.0, &with_source(&bed_source_file(&s.0)));
    assert_eq!(r, Err(Some(70)), "{text}");
    assert!(text.contains("metadata.pd_endpoints"), "{text}");
    assert!(!text.contains("metadata.bed_source"), "{text}");
}
