//! CT-NET-48 (SEAM-12 0.8): the unix half of the §3.4 Binder and the sealed peer credential, both halves of every
//! rule, on a real kernel (Linux, unprivileged; the builder runs the tests as an ordinary user).
//!
//! Oracles independent of the code under test: the mode, owner and group are read back with `std::fs` (not the
//! Binder's own `lstat`); the expected uid comes from `proc_ids::current()` (`/proc/self/status`, SEAM-13's reader)
//! and the expected gid from a file the test creates, the expected pid from `std::process::id()`. Every refusal has a
//! sibling that binds in the same directory, so a Binder that refuses everything fails.
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt, symlink};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard};

use super::unix::{
    dir_verdict, existing_verdict, runtime_dir_is_plain, type_verdict, verify_verdict,
};
use super::*;
use crate::error::NetError;
use crate::proc_ids;
use crate::registry::{
    EnableCondition, ListenerId, ListenerSpec, ListenerTransport, PreAuthClass, ServiceKind,
};
use nv_stx_types::topology::ServiceRole;

/// SEAM-12 §3.3 0x0002 `agent.mgmt.local`, with the mode under test.
fn mgmt(mode: Option<u32>) -> ListenerSpec {
    ListenerSpec {
        id: ListenerId(0x0002),
        name: "agent.mgmt.local",
        service: ServiceKind::Agent,
        plane: crate::plane::NetworkPlane::Local,
        transport: ListenerTransport::UnixStream,
        default_port: None,
        default_socket: Some("agent/mgmt.sock"),
        socket_mode: mode,
        tls_policy: None,
        preauth: PreAuthClass::Local,
        enabled_when: EnableCondition::HostEnabled,
    }
}

const MGMT: BindPlan = BindPlan::Unix {
    path: "agent/mgmt.sock",
};

/// A runtime directory one test owns: created fresh, removed when dropped. A failing test keeps it for inspection; its
/// random name means no later test can ever meet it.
#[derive(Debug)]
struct Runtime(PathBuf);

impl std::ops::Deref for Runtime {
    type Target = PathBuf;
    fn deref(&self) -> &PathBuf {
        &self.0
    }
}

impl AsRef<Path> for Runtime {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        // a failed case keeps its directory (named nvstx-ct-net-48-<pid>-<n>-<random> in the temp dir) for inspection
        if std::thread::panicking() {
            return;
        }
        // a case may leave a subdirectory it made unsearchable or read-only; give every directory back its owner
        // bits first, so the removal is never stopped by a mode the case set
        fn writable(p: &Path) {
            if std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir()) {
                let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700));
                if let Ok(rd) = std::fs::read_dir(p) {
                    for e in rd.flatten() {
                        writable(&e.path());
                    }
                }
            }
        }
        writable(&self.0);
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// 16 random bytes as hex, from the kernel (no dependency, no clock): a runtime name no other run or process takes.
fn random_suffix() -> String {
    use std::io::Read;
    let mut b = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .expect("HARNESS: /dev/urandom");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A fresh runtime directory with an `agent/` subdirectory, both 0755 and ours, removed when the [`Runtime`] drops.
/// Its name is random (with the pid and a per-process counter for reading), never pid plus counter alone: under
/// nextest every test runs in its own process, so the counter is always 0 and a reused pid would otherwise name a
/// directory an earlier run left behind (the train 145206Z failure; that cause is a hypothesis, unproven). An
/// existing directory is a harness fault, never reused.
fn runtime() -> Runtime {
    static N: AtomicU32 = AtomicU32::new(0);
    let d = std::env::temp_dir().join(format!(
        "nvstx-ct-net-48-{}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed),
        random_suffix()
    ));
    runtime_in(d).expect("HARNESS: the runtime dir already exists or cannot be made")
}

/// The runtime directory at `d`, which must not exist yet.
fn runtime_in(d: PathBuf) -> std::io::Result<Runtime> {
    // create_dir, not create_dir_all: a directory already there is refused, never adopted
    std::fs::create_dir(&d)?;
    let rt = Runtime(d);
    std::fs::create_dir(rt.join("agent"))?;
    for p in [rt.0.clone(), rt.join("agent")] {
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755))?;
    }
    Ok(rt)
}

/// HARNESS (the train 145206Z flake): two runtimes of one process never share a directory; a directory left behind
/// with a socket file in it is never adopted, even at the very name a reused pid would give (it is refused
/// `AlreadyExists`), and a runtime made after it starts empty; and a dropped runtime is gone.
#[test]
fn ct_net_48_harness_runtimes_never_collide() {
    let a = runtime();
    let b = runtime();
    assert_ne!(*a, *b);
    // a case that left its socket behind, and whose directory is never removed
    std::fs::write(a.join("agent/mgmt.sock"), b"").expect("stale socket file");
    let left = a.0.clone();
    let _never_dropped = std::mem::ManuallyDrop::new(a);
    assert_eq!(
        runtime_in(left.clone())
            .map(|r| r.0.clone())
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::AlreadyExists
    );
    assert!(
        left.join("agent/mgmt.sock").exists(),
        "the refusal removed nothing"
    );
    let c = runtime();
    assert_ne!(*c, left);
    assert!(!c.join("agent/mgmt.sock").exists());
    assert!(c.join("agent").is_dir());
    let gone = b.0.clone();
    drop(b);
    assert!(!gone.exists());
    // the forgotten one is the test's own to clean up
    drop(Runtime(left.clone()));
    assert!(!left.exists());
}

/// This process's effective gid, read from a file it creates (independent of the Binder and of SO_PEERCRED).
fn own_gid(rt: &Path) -> u32 {
    let f = rt.join("gid-probe");
    std::fs::write(&f, b"x").expect("probe file");
    std::fs::metadata(&f).expect("probe meta").gid()
}

fn euid() -> u32 {
    proc_ids::current().expect("proc ids").euid
}

/// The harness precondition: the DENY halves need an unprivileged process (root may chown to any group and owns
/// every directory). A root run is a harness failure, not a product result.
fn unprivileged() {
    assert_ne!(
        euid(),
        0,
        "HARNESS: CT-NET-48 must run unprivileged; a root run is NO DATA"
    );
}

/// Serializes this binary's process spawns with every drop-then-rebind that expects the dropped listener to be stale.
/// A child between clone and exec holds a copy of every fd, the listener's too (CLOEXEC closes it only at exec), so a
/// spawn in a parallel test makes a just-dropped listener answer the probe and the rebind read `SocketInUse`
/// (train-20261106T014325Z; reproduced on the builder: 50 of 3000 rebinds beside a spawning thread, every one inside a
/// spawn window, 0 of 3000 without one). The Binder is right to refuse: a held listener accepts connections.
static SPAWN_LOCK: Mutex<()> = Mutex::new(());

/// Held across a spawn and across a drop-then-rebind; a panic in another holder does not stop the rest.
fn spawn_lock() -> MutexGuard<'static, ()> {
    SPAWN_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// A gid this process is not in: not its egid and not in its supplementary list, as `id -G` (coreutils, an oracle
/// outside this crate) reports for the user this test runs as (SEAM-13 CT-WS-64 keeps the `/proc` reads in
/// `proc_ids`). The only process spawn in this binary, under [`spawn_lock`].
fn foreign_gid(rt: &Path) -> u32 {
    let out = {
        let _spawn = spawn_lock();
        std::process::Command::new("id").arg("-G").output()
    }
    .expect("HARNESS: `id -G` must run");
    assert!(out.status.success(), "HARNESS: `id -G` failed");
    let groups: Vec<u32> = String::from_utf8(out.stdout)
        .expect("utf-8")
        .split_whitespace()
        .map(|g| g.parse().expect("gid"))
        .collect();
    assert!(!groups.is_empty(), "HARNESS: `id -G` listed no group");
    let own = own_gid(rt);
    (60000..65000)
        .find(|g| *g != own && !groups.contains(g))
        .expect("a foreign gid")
}

fn assert_socket(path: &Path, mode: u32, gid: u32) {
    let m = std::fs::symlink_metadata(path).expect("socket meta");
    assert!(m.file_type().is_socket(), "{path:?} is not a socket");
    assert_eq!(m.mode() & 0o7777, mode, "{path:?} mode");
    assert_eq!(m.uid(), euid(), "{path:?} owner");
    assert_eq!(m.gid(), gid, "{path:?} group");
}

/// PRESERVE: 0o660 with the process's own primary gid (a group it is surely in), connect, accept, and the sealed
/// credential is this process's own uid, gid and pid.
#[test]
fn ct_net_48_binds_0660_with_a_member_group_and_accept_seals_the_peer() {
    unprivileged();
    let rt = runtime();
    let gid = own_gid(&rt);
    let h = bind_unix(&mgmt(Some(0o660)), &MGMT, &rt, Some(gid)).expect("bind");
    assert_eq!(h.path(), rt.join("agent/mgmt.sock"));
    assert_socket(h.path(), 0o660, gid);
    let _c = UnixStream::connect(h.path()).expect("connect");
    let (_s, cred) = h.accept().expect("accept");
    assert_eq!(cred.uid(), euid());
    assert_eq!(cred.gid(), gid);
    assert_eq!(cred.pid(), i32::try_from(std::process::id()).expect("pid"));
    assert!(!cred.is_root());
}

/// PRESERVE: 0o600 with no group keeps the process's own group (SEAM-12 0x0006 `agent.admin.local`).
#[test]
fn ct_net_48_binds_0600_without_a_group() {
    unprivileged();
    let rt = runtime();
    let h = bind_unix(&mgmt(Some(0o600)), &MGMT, &rt, None).expect("bind");
    assert_socket(h.path(), 0o600, own_gid(&rt));
}

/// DENY: no mode, an "other" bit, bits outside 0o777, or a group bit with no group; a non-Unix plan and a seqpacket
/// spec. Nothing is created. PRESERVE: the same directory then binds.
#[test]
fn ct_net_48_refuses_a_missing_or_unsafe_mode() {
    unprivileged();
    let rt = runtime();
    let gid = own_gid(&rt);
    for (mode, group) in [
        (None, Some(gid)),
        (Some(0o666), Some(gid)),
        (Some(0o604), None),
        (Some(0o4660), Some(gid)),
        (Some(0o660), None),
        (Some(0o640), None),
    ] {
        assert_eq!(
            bind_unix(&mgmt(mode), &MGMT, &rt, group).unwrap_err(),
            NetError::SocketModeInvalid,
            "{mode:?} {group:?}"
        );
        assert!(!rt.join("agent/mgmt.sock").exists());
    }
    assert_eq!(
        bind_unix(&mgmt(Some(0o660)), &BindPlan::Skip, &rt, Some(gid)).unwrap_err(),
        NetError::SocketModeInvalid
    );
    let mut seq = mgmt(Some(0o660));
    seq.transport = ListenerTransport::UnixSeqpacket;
    assert_eq!(
        bind_unix(&seq, &MGMT, &rt, Some(gid)).unwrap_err(),
        NetError::SocketModeInvalid
    );
    bind_unix(&mgmt(Some(0o660)), &MGMT, &rt, Some(gid)).expect("PRESERVE");
}

/// DENY: a group this process is not in is refused by the kernel (EPERM, or EINVAL where the gid is not mapped into
/// the test's user namespace, as on the arm runner) and the socket it bound is removed.
/// PRESERVE: the same path then binds with the own group.
#[test]
fn ct_net_48_refuses_a_group_the_process_is_not_in() {
    unprivileged();
    let rt = runtime();
    let foreign = foreign_gid(&rt);
    assert_eq!(
        bind_unix(&mgmt(Some(0o660)), &MGMT, &rt, Some(foreign)).unwrap_err(),
        NetError::SocketGroupDenied
    );
    assert!(
        std::fs::symlink_metadata(rt.join("agent/mgmt.sock")).is_err(),
        "the refused socket must not remain"
    );
    let gid = own_gid(&rt);
    let h = bind_unix(&mgmt(Some(0o660)), &MGMT, &rt, Some(gid)).expect("PRESERVE");
    assert_socket(h.path(), 0o660, gid);
}

/// DENY: a live socket is never stolen, and stays reachable. PRESERVE: a stale one (its listener dropped) is
/// unlinked and rebound.
#[test]
fn ct_net_48_refuses_a_live_socket_and_replaces_a_stale_one() {
    unprivileged();
    let rt = runtime();
    let gid = own_gid(&rt);
    let live = bind_unix(&mgmt(Some(0o660)), &MGMT, &rt, Some(gid)).expect("first");
    assert_eq!(
        bind_unix(&mgmt(Some(0o660)), &MGMT, &rt, Some(gid)).unwrap_err(),
        NetError::SocketInUse
    );
    let _c = UnixStream::connect(live.path()).expect("the live listener still accepts");
    // a live listener whose backlog is full (nobody accepts): still live, refused at once, never a hang
    let addr = rustix::net::SocketAddrUnix::new(live.path()).expect("addr");
    let mut queued = Vec::new();
    let full = (0..4096).any(|_| {
        let s = rustix::net::socket_with(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::STREAM,
            rustix::net::SocketFlags::CLOEXEC | rustix::net::SocketFlags::NONBLOCK,
            None,
        )
        .expect("socket");
        let r = rustix::net::connect(&s, &addr);
        queued.push(s);
        r == Err(rustix::io::Errno::AGAIN)
    });
    assert!(full, "HARNESS: the backlog never filled");
    assert_eq!(
        bind_unix(&mgmt(Some(0o660)), &MGMT, &rt, Some(gid)).unwrap_err(),
        NetError::SocketInUse
    );
    let spawn = spawn_lock();
    drop(queued);
    drop(live);
    assert!(
        rt.join("agent/mgmt.sock").exists(),
        "a dropped listener leaves its path"
    );
    let h = bind_unix(&mgmt(Some(0o660)), &MGMT, &rt, Some(gid)).expect("stale replaced");
    drop(spawn);
    let _c = UnixStream::connect(h.path()).expect("connect");
    h.accept().expect("accept");
}

/// The stale half beside a process spawn (the [`SPAWN_LOCK`] race): a thread spawns `id -G` 60 times while this one
/// drops and rebinds the listener; every rebind must replace the stale path. Without the lock a spawn lands between
/// a drop and its rebind about once in five spawns, so 60 make a miss vanishingly unlikely.
#[test]
fn ct_net_48_replaces_a_stale_socket_beside_concurrent_spawns() {
    unprivileged();
    let rt = runtime();
    let gid = own_gid(&rt);
    let done = AtomicBool::new(false);
    std::thread::scope(|s| {
        let spawner = s.spawn(|| {
            for _ in 0..60 {
                foreign_gid(&rt);
            }
            done.store(true, Ordering::Release);
        });
        let mut h = bind_unix(&mgmt(Some(0o660)), &MGMT, &rt, Some(gid)).expect("first");
        let mut rebinds = 0u32;
        while !done.load(Ordering::Acquire) {
            {
                let _spawn = spawn_lock();
                drop(h);
                h = bind_unix(&mgmt(Some(0o660)), &MGMT, &rt, Some(gid))
                    .expect("stale replaced beside a spawn");
            }
            rebinds += 1;
            // outside the lock, so the spawner gets it (a std Mutex is not fair)
            std::thread::sleep(std::time::Duration::from_micros(200));
        }
        spawner.join().expect("spawner");
        assert!(rebinds > 0, "HARNESS: no rebind ran beside the spawns");
    });
}

/// DENY: a regular file, a directory, and a symlink to a live or a stale socket at the path are refused and left
/// untouched. PRESERVE: once the path is free, the same directory binds.
#[test]
fn ct_net_48_refuses_a_non_socket_at_the_path_untouched() {
    unprivileged();
    let rt = runtime();
    let gid = own_gid(&rt);
    let path = rt.join("agent/mgmt.sock");
    let spec = mgmt(Some(0o660));

    std::fs::write(&path, b"keep me").expect("file");
    assert_eq!(
        bind_unix(&spec, &MGMT, &rt, Some(gid)).unwrap_err(),
        NetError::SocketPathUnsafe
    );
    assert_eq!(std::fs::read(&path).expect("file kept"), b"keep me");
    std::fs::remove_file(&path).expect("rm");

    std::fs::create_dir(&path).expect("dir");
    assert_eq!(
        bind_unix(&spec, &MGMT, &rt, Some(gid)).unwrap_err(),
        NetError::SocketPathUnsafe
    );
    assert!(path.is_dir());
    std::fs::remove_dir(&path).expect("rmdir");

    // a live socket elsewhere, reached through a symlink: refused, the target stays live
    let other = runtime();
    let target = bind_unix(&spec, &MGMT, &other, Some(gid)).expect("target");
    symlink(target.path(), &path).expect("symlink");
    assert_eq!(
        bind_unix(&spec, &MGMT, &rt, Some(gid)).unwrap_err(),
        NetError::SocketPathUnsafe
    );
    let _c = UnixStream::connect(target.path()).expect("target still live");
    // the same symlink once the target is stale: refused, neither the link nor the target is unlinked
    let tpath = target.path().to_path_buf();
    drop(target);
    assert_eq!(
        bind_unix(&spec, &MGMT, &rt, Some(gid)).unwrap_err(),
        NetError::SocketPathUnsafe
    );
    assert!(
        std::fs::symlink_metadata(&path)
            .expect("link kept")
            .file_type()
            .is_symlink()
    );
    assert!(
        std::fs::symlink_metadata(&tpath)
            .expect("target kept")
            .file_type()
            .is_socket()
    );
    std::fs::remove_file(&path).expect("rm link");

    bind_unix(&spec, &MGMT, &rt, Some(gid)).expect("PRESERVE");
}

/// DENY: the socket's directory is a symlink, writable by others, not ours (`/`), or missing; the plan's path climbs
/// or is absolute. PRESERVE: the directory once fixed binds.
#[test]
fn ct_net_48_refuses_an_unsafe_directory() {
    unprivileged();
    let gid = {
        let rt = runtime();
        own_gid(&rt)
    };
    let spec = mgmt(Some(0o660));

    // agent/ is a symlink to a real, safe directory
    let rt = runtime();
    let real = rt.join("real-agent");
    std::fs::create_dir(&real).expect("mkdir");
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    std::fs::remove_dir(rt.join("agent")).expect("rmdir");
    symlink(&real, rt.join("agent")).expect("symlink");
    assert_eq!(
        bind_unix(&spec, &MGMT, &rt, Some(gid)).unwrap_err(),
        NetError::SocketPathUnsafe
    );
    assert!(!real.join("mgmt.sock").exists());

    // agent/ or the runtime directory above it is writable by others or by its group (a group member could swap the
    // socket for a symlink before chmod); then fixed
    for (which, mode) in [
        ("agent", 0o777),
        ("agent", 0o775),
        ("agent", 0o770),
        ("", 0o775),
        ("", 0o757),
    ] {
        let rt = runtime();
        let d = rt.join(which);
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(mode)).expect("chmod");
        assert_eq!(
            bind_unix(&spec, &MGMT, &rt, Some(gid)).unwrap_err(),
            NetError::SocketPathUnsafe,
            "{which:?} {mode:o}"
        );
        assert!(std::fs::symlink_metadata(rt.join("agent/mgmt.sock")).is_err());
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        bind_unix(&spec, &MGMT, &rt, Some(gid)).expect("PRESERVE after the fix");
    }

    // the runtime directory itself is a symlink to a safe one
    let real_rt = runtime();
    let link_rt = real_rt.with_extension("link");
    symlink(&real_rt, &link_rt).expect("symlink");
    assert_eq!(
        bind_unix(&spec, &MGMT, &link_rt, Some(gid)).unwrap_err(),
        NetError::SocketPathUnsafe
    );
    assert!(!real_rt.join("agent/mgmt.sock").exists());
    bind_unix(&spec, &MGMT, &real_rt, Some(gid)).expect("PRESERVE through the real path");

    // a directory owned by root
    let at_root = BindPlan::Unix {
        path: "nvstx-ct-net-48.sock",
    };
    assert_eq!(
        bind_unix(&spec, &at_root, Path::new("/"), Some(gid)).unwrap_err(),
        NetError::SocketPathUnsafe
    );

    // a runtime directory that is relative, or whose own path does not resolve: through a regular file (ENOTDIR) or
    // through a directory this process may not search (EACCES)
    // (each refusal of the plain-form rule is also a row of ct_net_48_runtime_dir_must_be_plain, which can fail where
    // this one could not: a relative path that does not resolve is refused by lstat too)
    assert_eq!(
        bind_unix(&spec, &MGMT, Path::new("relative/rt"), Some(gid)).unwrap_err(),
        NetError::SocketPathUnsafe
    );
    // a trailing `/` on a symlinked runtime_dir would make lstat follow the link: refused although the target is safe
    let target = runtime();
    let linked = target.with_extension("lnk");
    symlink(&target, &linked).expect("symlink");
    let mut slashed = linked.clone().into_os_string();
    slashed.push("/");
    assert_eq!(
        bind_unix(&spec, &MGMT, Path::new(&slashed), Some(gid)).unwrap_err(),
        NetError::SocketPathUnsafe,
        "trailing slash"
    );
    bind_unix(&spec, &MGMT, &target, Some(gid)).expect("PRESERVE: the link's target itself");
    let base = runtime();
    std::fs::write(base.join("file"), b"x").expect("file");
    assert_eq!(
        bind_unix(&spec, &MGMT, &base.join("file/rt"), Some(gid)).unwrap_err(),
        NetError::SocketPathUnsafe,
        "ENOTDIR"
    );
    let locked = base.join("locked");
    std::fs::create_dir_all(locked.join("rt/agent")).expect("mkdir");
    for p in [locked.join("rt"), locked.join("rt/agent")] {
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).expect("chmod");
    let r = bind_unix(&spec, &MGMT, &locked.join("rt"), Some(gid));
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).expect("chmod back");
    assert_eq!(r.unwrap_err(), NetError::SocketPathUnsafe, "EACCES");
    bind_unix(&spec, &MGMT, &locked.join("rt"), Some(gid)).expect("PRESERVE once searchable");

    // a missing directory, a climbing and an absolute path
    let rt = runtime();
    for p in [
        "missing/mgmt.sock",
        "agent/../agent/mgmt.sock",
        "agent/./mgmt.sock",
        "agent//mgmt.sock",
        "agent/mgmt.sock/",
        "./agent/mgmt.sock",
        "/tmp/mgmt.sock",
        "",
    ] {
        assert_eq!(
            bind_unix(&spec, &BindPlan::Unix { path: p }, &rt, Some(gid)).unwrap_err(),
            NetError::SocketPathUnsafe,
            "{p}"
        );
    }
    bind_unix(&spec, &MGMT, &rt, Some(gid)).expect("PRESERVE");
}

/// This process's ids for the verdict tables, and a foreign uid. Unprivileged, so that root (uid 0) is never "ours".
fn me() -> (proc_ids::ProcessIds, u32, u32) {
    unprivileged();
    let ids = proc_ids::current().expect("proc ids");
    let other = ids.euid.checked_add(1).expect("foreign uid");
    (ids, ids.euid, other)
}

/// A simulated unmapped view (SEAM-13 INV-ID-58, CT-ID-68: `euid == overflow`, every owner reads as the overflow
/// uid). SEAM-13 §3.5 item 1 and CT-WS-64 refuse a `ProcessIds` literal in product code only; a test may build one.
/// With it, an `owner == euid` mutant of any verdict accepts the overflow-owned inode and turns its DENY row red.
const UNMAPPED: proc_ids::ProcessIds = proc_ids::ProcessIds {
    euid: 65_534,
    overflow: 65_534,
};

#[test]
fn ct_net_48_runtime_dir_must_be_plain() {
    for (p, ok) in [
        ("/run/nv-stx", true),
        ("/", true),
        ("relative/rt", false),
        ("rt", false),
        ("/run/nv-stx/", false),
        ("/run//nv-stx", false),
        ("/run/./nv-stx", false),
        ("/run/nv-stx/.", false),
        ("/run/../run/nv-stx", false),
    ] {
        assert_eq!(runtime_dir_is_plain(Path::new(p)), ok, "{p}");
    }
}

#[test]
fn ct_net_48_directory_verdicts() {
    use rustix::fs::FileType::{Directory, RegularFile, Symlink};
    let (ids, us, other) = me();
    let deny = Err(NetError::SocketPathUnsafe);
    // (kind, owner, st_mode, socket_dir) -> verdict
    for (kind, owner, mode, socket_dir, want) in [
        // PRESERVE: ours at the shipped modes; a root-owned ancestor above the socket's own directory
        (Directory, us, 0o755, true, Ok(())),
        (Directory, us, 0o700, false, Ok(())),
        (Directory, 0, 0o755, false, Ok(())),
        (Directory, 0, 0o1755, false, Ok(())),
        // DENY: root may not own the socket's own directory; a foreign owner anywhere
        (Directory, 0, 0o755, true, deny),
        (Directory, other, 0o755, false, deny),
        (Directory, other, 0o755, true, deny),
        // DENY: writable by group or others, ours or root's (never relaxed to 0o002)
        (Directory, us, 0o775, true, deny),
        (Directory, us, 0o757, false, deny),
        (Directory, 0, 0o775, false, deny),
        (Directory, 0, 0o1777, false, deny),
        // DENY: not a directory
        (Symlink, us, 0o755, false, deny),
        (RegularFile, us, 0o755, true, deny),
    ] {
        assert_eq!(
            dir_verdict(kind, owner, mode, ids, socket_dir),
            want,
            "{kind:?} uid {owner} {mode:o} socket_dir={socket_dir}"
        );
    }
    // DENY (INV-ID-58): an unmapped view owns nothing, so the overflow-owned directory and even a root-owned ancestor
    // are refused first; the mapped PRESERVE rows above are the same shapes accepted
    for (owner, socket_dir) in [(65_534, true), (65_534, false), (0, false)] {
        assert_eq!(
            dir_verdict(Directory, owner, 0o755, UNMAPPED, socket_dir),
            deny,
            "unmapped: uid {owner} socket_dir={socket_dir}"
        );
    }
}

#[test]
fn ct_net_48_existing_inode_verdicts() {
    use rustix::fs::FileType::{Directory, RegularFile, Socket, Symlink};
    let (ids, us, other) = me();
    assert_eq!(
        existing_verdict(Socket, us, ids),
        Ok(()),
        "PRESERVE: our socket"
    );
    for (kind, owner) in [
        (Socket, other),
        (Socket, 0),
        (Symlink, us),
        (RegularFile, us),
        (Directory, us),
    ] {
        assert_eq!(
            existing_verdict(kind, owner, ids),
            Err(NetError::SocketPathUnsafe),
            "{kind:?} uid {owner}"
        );
    }
    // DENY (INV-ID-58): under an unmapped view an overflow-owned socket is not ours (PRESERVE: "our socket" above)
    assert_eq!(
        existing_verdict(Socket, 65_534, UNMAPPED),
        Err(NetError::SocketPathUnsafe),
        "unmapped"
    );
}

#[test]
fn ct_net_48_verify_verdicts() {
    use rustix::fs::FileType::{RegularFile, Socket, Symlink};
    let (ids, us, other) = me();
    let deny = Err(NetError::SocketVerifyFailed);
    // (kind, (owner, gid, st_mode), group, mode) -> verdict; st_mode carries the type bits as lstat returns them
    for (kind, stat, group, mode, want) in [
        // PRESERVE: the asked group and mode; with no group asked, any gid
        (Socket, (us, 990, 0o140_660), Some(990), 0o660, Ok(())),
        (Socket, (us, 1234, 0o140_600), None, 0o600, Ok(())),
        // DENY: another owner, another group, another mode, an extra special bit, not a socket
        (Socket, (other, 990, 0o140_660), Some(990), 0o660, deny),
        (Socket, (0, 990, 0o140_660), Some(990), 0o660, deny),
        (Socket, (us, 991, 0o140_660), Some(990), 0o660, deny),
        (Socket, (us, 990, 0o140_664), Some(990), 0o660, deny),
        (Socket, (us, 990, 0o140_640), Some(990), 0o660, deny),
        (Socket, (us, 990, 0o142_660), Some(990), 0o660, deny),
        (Symlink, (us, 990, 0o120_660), Some(990), 0o660, deny),
        (RegularFile, (us, 990, 0o100_660), Some(990), 0o660, deny),
    ] {
        assert_eq!(
            verify_verdict(kind, stat, ids, group, mode),
            want,
            "{kind:?} {stat:?} {group:?} {mode:o}"
        );
    }
    // DENY (INV-ID-58): under an unmapped view the overflow-owned socket fails the verify (PRESERVE: the first row)
    assert_eq!(
        verify_verdict(Socket, (65_534, 990, 0o140_660), UNMAPPED, Some(990), 0o660),
        deny,
        "unmapped"
    );
}

/// DENY: gid 4294967295, `chown`'s "leave unchanged", is refused before anything is created (`group_gid` refuses it
/// too); it never reaches `chownat`, whose `Gid` would panic on it. PRESERVE: the same path then binds. The step 7
/// read-back verify has no unprivileged trigger (a group that does not take needs `CAP_CHOWN` to set up): its
/// decision is `ct_net_48_verify_verdicts`'s table.
#[test]
fn ct_net_48_refuses_the_unchanged_gid() {
    unprivileged();
    let rt = runtime();
    assert_eq!(
        bind_unix(&mgmt(Some(0o660)), &MGMT, &rt, Some(u32::MAX)).unwrap_err(),
        NetError::SocketModeInvalid
    );
    assert!(
        std::fs::symlink_metadata(rt.join("agent/mgmt.sock")).is_err(),
        "nothing may be created"
    );
    let gid = own_gid(&rt);
    bind_unix(&mgmt(Some(0o660)), &MGMT, &rt, Some(gid)).expect("PRESERVE");
}

/// `group_gid`: PRESERVE a well-formed unique entry; DENY a missing, duplicate or gid-0 name and any malformed line.
#[test]
fn ct_net_48_group_gid_fails_closed() {
    let good = "root:x:0:\nnvstx-agent:x:990:\nnvstx-admin:x:991:nvstx-agent\nnvstx-recovery:x:992:nvstx-agent\n";
    assert_eq!(group_gid(good, "nvstx-admin"), Ok(991));
    assert_eq!(group_gid(good, "nvstx-recovery"), Ok(992));
    for (text, name) in [
        (good, "nvstx-missing"),
        (good, "root"),
        (good, ""),
        ("nvstx-admin:x:991:\nnvstx-admin:x:993:\n", "nvstx-admin"),
        ("nvstx-admin:x:991\n", "nvstx-admin"),
        ("nvstx-admin:x:99a:\n", "nvstx-admin"),
        ("nvstx-admin:x::\n", "nvstx-admin"),
        ("nvstx-admin:x:+991:\n", "nvstx-admin"),
        ("nvstx-admin:x:99999999999:\n", "nvstx-admin"),
        ("nvstx-admin:x:991:\n:x:5:\n", "nvstx-admin"),
        ("nvstx-admin:x:991:\nbroken line\n", "nvstx-admin"),
        ("nvstx-admin:x:991:a:b\n", "nvstx-admin"),
        ("nvstx-admin:x:4294967295:\n", "nvstx-admin"),
    ] {
        assert_eq!(
            group_gid(text, name),
            Err(NetError::GroupUnresolved),
            "{text:?} {name}"
        );
    }
}

/// Every new refusal carries a registered NET code (SEAM-12 §6, 0.8).
#[test]
fn ct_net_48_codes() {
    use nv_stx_errors::net;
    for e in [
        NetError::SocketModeInvalid,
        NetError::SocketPathUnsafe,
        NetError::SocketGroupDenied,
        NetError::SocketVerifyFailed,
        NetError::GroupUnresolved,
    ] {
        assert_eq!(e.code(), net::NET_BIND_SOCKET_UNSAFE, "{e:?}");
    }
    assert_eq!(NetError::SocketInUse.code(), net::NET_BIND_PORT_IN_USE);
    assert_eq!(
        NetError::SocketIo {
            op: "bind",
            errno: 1
        }
        .code(),
        net::NET_BIND_SOCKET_FAILED
    );
}

// The seqpacket half (`bind_unix_seqpacket`). It shares every step with the stream half, so the verdict tables above
// cover its directory, existing-inode and verify decisions (the unmapped INV-ID-58 view included); the cases below run
// what differs or what its first consumer, SEAM-12 0x0005 `svc.supervisor`, needs, on a real kernel.

/// The registry's own row 0x0005 `svc.supervisor` (SEAM-19 §3.7: socket 0660, group `nvstx-agent`; the test uses its
/// own gid), with the mode under test.
fn supervisor(mode: Option<u32>) -> ListenerSpec {
    let mut s = crate::registry::listener_by_name("svc.supervisor")
        .expect("registry row 0x0005")
        .clone();
    s.socket_mode = mode;
    s
}

/// The row's per-role plan, as `plan_bind` returns it for a unix row: the registry path, `<role>` unresolved.
const SUP: BindPlan = BindPlan::Unix {
    path: "supervisor/<role>/supervisor.sock",
};

/// The kms instance's resolved path, for a stream spec at the same place.
const SUP_KMS: BindPlan = BindPlan::Unix {
    path: "supervisor/kms/supervisor.sock",
};

/// The process role of every seqpacket case: nv-stx-kms, nv-stx7's first consumer.
const KMS: ServiceRole = ServiceRole::Kms;

/// The same row as a stream row.
fn supervisor_stream() -> ListenerSpec {
    let mut s = supervisor(Some(0o660));
    s.transport = ListenerTransport::UnixStream;
    s
}

/// A runtime directory with `supervisor/` (0755) and `supervisor/kms/` (0750, SEAM-19 §3.7's mode), both ours.
fn sup_runtime() -> Runtime {
    let rt = runtime();
    for (d, mode) in [("supervisor", 0o755), ("supervisor/kms", 0o750)] {
        std::fs::create_dir(rt.join(d)).expect("HARNESS: mkdir");
        std::fs::set_permissions(rt.join(d), std::fs::Permissions::from_mode(mode))
            .expect("HARNESS: chmod");
    }
    rt
}

/// A blocking `SOCK_SEQPACKET` client connected to `path`.
fn seq_client(path: &Path) -> rustix::io::Result<std::os::fd::OwnedFd> {
    let s = rustix::net::socket_with(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::SEQPACKET,
        rustix::net::SocketFlags::CLOEXEC,
        None,
    )?;
    rustix::net::connect(&s, &rustix::net::SocketAddrUnix::new(path)?)?;
    Ok(s)
}

fn gone(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_err()
}

/// ALLOW: the registry row 0x0005 (mode 0660) bound by the kms role resolves to `supervisor/kms/supervisor.sock` and
/// binds with a member group; a `SOCK_SEQPACKET` peer connects (a stream peer is refused by the kernel); accept seals
/// the peer's credential; two sends read as two packets through `UnixSeqpacketConn::recv`, and a 64 KiB message
/// (SEAM-19 §3.7's bound) sent by `UnixSeqpacketConn::send` comes back as one. Oracles: the mode and group read back
/// with `std::fs`, the type with `SO_TYPE` on both ends, the client side with raw `send`/`recv`, the boundaries by
/// reads into a buffer larger than both messages together.
#[test]
fn ct_net_48_seqpacket_binds_0660_accepts_and_keeps_packet_boundaries() {
    use rustix::net::{RecvFlags, SendFlags, SocketType, recv, send, sockopt::socket_type};
    unprivileged();
    let row = crate::registry::listener_by_name("svc.supervisor").expect("row 0x0005");
    assert_eq!(
        row.default_socket,
        Some("supervisor/<role>/supervisor.sock")
    );
    assert_eq!(row.socket_mode, Some(0o660));
    let rt = sup_runtime();
    let gid = own_gid(&rt);
    let h = bind_unix_seqpacket(row, &SUP, &rt, Some(gid), KMS).expect("bind");
    assert_eq!(h.path(), rt.join("supervisor/kms/supervisor.sock"));
    assert_socket(h.path(), 0o660, gid);
    // the inode is a seqpacket socket: a stream connect gets EPROTOTYPE from the kernel
    let e = UnixStream::connect(h.path()).expect_err("a stream peer is refused");
    assert_eq!(
        e.raw_os_error(),
        Some(rustix::io::Errno::PROTOTYPE.raw_os_error())
    );
    let c = seq_client(h.path()).expect("seqpacket connect");
    let (s, cred) = h.accept().expect("accept");
    assert_eq!(cred.uid(), euid());
    assert_eq!(cred.gid(), gid);
    assert_eq!(cred.pid(), i32::try_from(std::process::id()).expect("pid"));
    assert_eq!(socket_type(&s).expect("SO_TYPE"), SocketType::SEQPACKET);
    assert_eq!(socket_type(&c).expect("SO_TYPE"), SocketType::SEQPACKET);
    assert_eq!(
        socket_type(h.listener()).expect("SO_TYPE"),
        SocketType::SEQPACKET
    );

    // two sends, two packets: a stream would hand both back in one read of 12 bytes
    assert_eq!(send(&c, b"hello", SendFlags::empty()).expect("send"), 5);
    assert_eq!(send(&c, b"world!!", SendFlags::empty()).expect("send"), 7);
    let mut buf = [0u8; 64];
    let n = s.recv(&mut buf).expect("recv 1");
    assert_eq!(buf.get(..n), Some(&b"hello"[..]));
    let n = s.recv(&mut buf).expect("recv 2");
    assert_eq!(buf.get(..n), Some(&b"world!!"[..]));

    // the other way, one 64 KiB message in one packet
    let msg: Vec<u8> = (0..65_536u32)
        .map(|i| u8::try_from(i % 251).expect("byte"))
        .collect();
    s.send(&msg).expect("send 64 KiB");
    let mut big = vec![0u8; 65_536 + 64];
    let (n, full) = recv(&c, &mut big[..], RecvFlags::empty()).expect("recv 64 KiB");
    assert_eq!((n, full), (65_536, 65_536));
    assert_eq!(big.get(..n), Some(msg.as_slice()));

    // DENY: a packet longer than the buffer is an error, never a silent cut; PRESERVE: the next packet reads whole
    assert_eq!(
        send(&c, &[7u8; 100], SendFlags::empty()).expect("send"),
        100
    );
    assert_eq!(send(&c, b"next", SendFlags::empty()).expect("send"), 4);
    let mut small = [0u8; 64];
    assert_eq!(
        s.recv(&mut small).expect_err("100 bytes into 64").kind(),
        std::io::ErrorKind::InvalidData
    );
    let n = s.recv(&mut small).expect("recv next");
    assert_eq!(small.get(..n), Some(&b"next"[..]));

    // the peer closed: recv reads 0, send is an error (EPIPE under MSG_NOSIGNAL, no SIGPIPE)
    drop(c);
    assert_eq!(s.recv(&mut small).expect("eof"), 0);
    assert!(s.send(b"gone").is_err());
}

/// ALLOW: the agent's dial (`connect_unix_seqpacket`) of the kms role's `svc.supervisor` reaches the bound listener as
/// a `SOCK_SEQPACKET` peer whose sealed credential is this process's, and packets keep their boundaries both ways;
/// a silent peer ends a receive at the timeout instead of blocking for ever. DENY: a zero timeout, a path with no
/// listener and a stream listener at the path are refused with `SocketIo`. Oracles: `SO_TYPE` on the dialled
/// descriptor, the accepted credential, and the elapsed time on the monotonic clock.
#[test]
fn ct_net_48_seqpacket_dial_reaches_the_role_with_packets_and_a_timeout() {
    use rustix::net::{SocketType, sockopt::socket_type};
    unprivileged();
    let row = crate::registry::listener_by_name("svc.supervisor").expect("row 0x0005");
    let rt = sup_runtime();
    let gid = own_gid(&rt);
    let h = bind_unix_seqpacket(row, &SUP, &rt, Some(gid), KMS).expect("bind");
    let timeout = std::time::Duration::from_millis(200);
    let c = connect_unix_seqpacket(h.path(), timeout).expect("dial");
    assert_eq!(socket_type(&c).expect("SO_TYPE"), SocketType::SEQPACKET);
    let (s, cred) = h.accept().expect("accept");
    assert_eq!(cred.uid(), euid());
    c.send(b"hello").expect("send");
    c.send(b"world!!").expect("send");
    let mut buf = [0u8; 64];
    let n = s.recv(&mut buf).expect("recv 1");
    assert_eq!(buf.get(..n), Some(&b"hello"[..]));
    let n = s.recv(&mut buf).expect("recv 2");
    assert_eq!(buf.get(..n), Some(&b"world!!"[..]));
    s.send(b"ack").expect("send back");
    let n = c.recv(&mut buf).expect("recv back");
    assert_eq!(buf.get(..n), Some(&b"ack"[..]));
    // nothing more is sent: the receive ends at the timeout
    let started = std::time::Instant::now();
    let e = c.recv(&mut buf).expect_err("a silent peer times out");
    assert!(
        matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ),
        "{e:?}"
    );
    assert!(started.elapsed() >= std::time::Duration::from_millis(150));

    // DENY
    assert!(matches!(
        connect_unix_seqpacket(h.path(), std::time::Duration::ZERO).unwrap_err(),
        NetError::SocketIo { .. }
    ));
    assert!(matches!(
        connect_unix_seqpacket(&rt.join("supervisor/kms/absent.sock"), timeout).unwrap_err(),
        NetError::SocketIo { op: "connect", .. }
    ));
    let stream = rt.join("supervisor/kms/stream.sock");
    let _l = std::os::unix::net::UnixListener::bind(&stream).expect("HARNESS: stream listener");
    assert!(matches!(
        connect_unix_seqpacket(&stream, timeout).unwrap_err(),
        NetError::SocketIo { op: "connect", .. }
    ));
}

/// DENY: a process whose role is no role service (every `ServiceRole` but lb, storage and kms) binding the per-role
/// row is refused with the distinct `SocketRoleUnknown` before anything is created; the stream half never binds a
/// `<role>` path literally. PRESERVE: kms binds the same row in the same directory.
#[test]
fn ct_net_48_seqpacket_refuses_an_unknown_role() {
    unprivileged();
    let rt = sup_runtime();
    let gid = own_gid(&rt);
    let unknown: Vec<ServiceRole> = ServiceRole::ALL
        .into_iter()
        .filter(|r| !matches!(r, ServiceRole::Lb | ServiceRole::Storage | ServiceRole::Kms))
        .collect();
    assert_eq!(unknown.len(), ServiceRole::ALL.len() - 3, "HARNESS");
    for role in unknown {
        assert_eq!(
            bind_unix_seqpacket(&supervisor(Some(0o660)), &SUP, &rt, Some(gid), role).unwrap_err(),
            NetError::SocketRoleUnknown,
            "{role:?}"
        );
    }
    assert_eq!(
        NetError::SocketRoleUnknown.code(),
        nv_stx_errors::net::NET_BIND_SOCKET_UNSAFE
    );
    // the stream half has no role: a `<role>` path is unsafe there, and no `<role>` directory is ever used
    let mut stream = supervisor_stream();
    stream.default_socket = Some("supervisor/<role>/supervisor.sock");
    std::fs::create_dir(rt.join("supervisor/<role>")).expect("HARNESS: a literal <role> dir");
    std::fs::set_permissions(
        rt.join("supervisor/<role>"),
        std::fs::Permissions::from_mode(0o750),
    )
    .expect("HARNESS: chmod");
    assert_eq!(
        bind_unix(&stream, &SUP, &rt, Some(gid)).unwrap_err(),
        NetError::SocketPathUnsafe
    );
    assert_eq!(
        std::fs::read_dir(rt.join("supervisor/<role>"))
            .expect("dir")
            .count(),
        0,
        "nothing bound at the literal template"
    );
    assert_eq!(
        std::fs::read_dir(rt.join("supervisor/kms"))
            .expect("dir")
            .count(),
        0,
        "nothing created by a refusal"
    );
    let h =
        bind_unix_seqpacket(&supervisor(Some(0o660)), &SUP, &rt, Some(gid), KMS).expect("PRESERVE");
    assert_eq!(h.path(), rt.join("supervisor/kms/supervisor.sock"));
}

/// The pure resolution, for every role: lb, storage and kms resolve to their own directory (SEAM-19 §3.9
/// `supervisor/<role>/`), every other role is `SocketRoleUnknown`; a path without the placeholder ignores the role;
/// any other bracketed component is unsafe.
#[test]
fn ct_net_48_role_paths_resolve() {
    let tmpl = "supervisor/<role>/supervisor.sock";
    for role in ServiceRole::ALL {
        let want = match role {
            ServiceRole::Lb => Ok("supervisor/lb/supervisor.sock".to_owned()),
            ServiceRole::Storage => Ok("supervisor/storage/supervisor.sock".to_owned()),
            ServiceRole::Kms => Ok("supervisor/kms/supervisor.sock".to_owned()),
            _ => Err(NetError::SocketRoleUnknown),
        };
        assert_eq!(resolve_socket_path(tmpl, role), want, "{role:?}");
        assert_eq!(
            resolve_socket_path("storage/rpc.sock", role),
            Ok("storage/rpc.sock".to_owned()),
            "{role:?}"
        );
    }
    for bad in [
        "supervisor/<node>/supervisor.sock",
        "supervisor/x<role>/supervisor.sock",
        "supervisor/<role/supervisor.sock",
    ] {
        assert_eq!(
            resolve_socket_path(bad, KMS),
            Err(NetError::SocketPathUnsafe),
            "{bad}"
        );
    }
}

/// DENY: no mode, an "other" bit, a special bit, a group bit with no group, gid 4294967295; a stream row given to the
/// seqpacket half and the seqpacket row given to the stream half; a non-Unix plan. Nothing is created.
/// PRESERVE: the same directory then binds.
#[test]
fn ct_net_48_seqpacket_refuses_an_unsafe_mode_or_the_other_transport() {
    unprivileged();
    let rt = sup_runtime();
    let gid = own_gid(&rt);
    let path = rt.join("supervisor/kms/supervisor.sock");
    for (mode, group) in [
        (None, Some(gid)),
        (Some(0o666), Some(gid)),
        (Some(0o662), Some(gid)),
        (Some(0o4660), Some(gid)),
        (Some(0o660), None),
        (Some(0o660), Some(u32::MAX)),
    ] {
        assert_eq!(
            bind_unix_seqpacket(&supervisor(mode), &SUP, &rt, group, KMS).unwrap_err(),
            NetError::SocketModeInvalid,
            "{mode:?} {group:?}"
        );
        assert!(gone(&path), "{mode:?} {group:?}: nothing created");
    }
    assert_eq!(
        bind_unix_seqpacket(&supervisor_stream(), &SUP, &rt, Some(gid), KMS).unwrap_err(),
        NetError::SocketModeInvalid,
        "a stream row to the seqpacket half"
    );
    assert_eq!(
        bind_unix(&supervisor(Some(0o660)), &SUP_KMS, &rt, Some(gid)).unwrap_err(),
        NetError::SocketModeInvalid,
        "the seqpacket row to the stream half"
    );
    assert_eq!(
        bind_unix_seqpacket(
            &supervisor(Some(0o660)),
            &BindPlan::Skip,
            &rt,
            Some(gid),
            KMS
        )
        .unwrap_err(),
        NetError::SocketModeInvalid
    );
    assert!(gone(&path));
    let h =
        bind_unix_seqpacket(&supervisor(Some(0o660)), &SUP, &rt, Some(gid), KMS).expect("PRESERVE");
    assert_socket(h.path(), 0o660, gid);
}

/// DENY: a group this process is not in (the kernel's `EPERM`, or `EINVAL` where the gid is not mapped into the
/// test's user namespace) refuses, and the socket bound before the chown is removed. PRESERVE: the own gid binds.
#[test]
fn ct_net_48_seqpacket_refuses_a_group_the_process_is_not_in() {
    unprivileged();
    let rt = sup_runtime();
    let foreign = foreign_gid(&rt);
    let path = rt.join("supervisor/kms/supervisor.sock");
    assert_eq!(
        bind_unix_seqpacket(&supervisor(Some(0o660)), &SUP, &rt, Some(foreign), KMS).unwrap_err(),
        NetError::SocketGroupDenied
    );
    assert!(gone(&path), "the refused socket must not remain");
    let gid = own_gid(&rt);
    let h =
        bind_unix_seqpacket(&supervisor(Some(0o660)), &SUP, &rt, Some(gid), KMS).expect("PRESERVE");
    assert_socket(h.path(), 0o660, gid);
}

/// DENY: a live seqpacket listener at the path is never stolen and stays reachable; a live listener of the other type
/// at the path (stream at the seqpacket half's path, seqpacket at the stream half's) is in use too, never stale.
/// PRESERVE: once dropped, a stale socket of either type is unlinked and the path rebinds.
#[test]
fn ct_net_48_seqpacket_refuses_a_live_socket_and_replaces_a_stale_one() {
    unprivileged();
    let rt = sup_runtime();
    let gid = own_gid(&rt);
    let live =
        bind_unix_seqpacket(&supervisor(Some(0o660)), &SUP, &rt, Some(gid), KMS).expect("first");
    assert_eq!(
        bind_unix_seqpacket(&supervisor(Some(0o660)), &SUP, &rt, Some(gid), KMS).unwrap_err(),
        NetError::SocketInUse
    );
    assert_eq!(
        bind_unix(&supervisor_stream(), &SUP_KMS, &rt, Some(gid)).unwrap_err(),
        NetError::SocketInUse,
        "the stream half meets a live seqpacket listener"
    );
    let _c = seq_client(live.path()).expect("the live listener still accepts");
    live.accept().expect("accept");

    // a live stream listener at the seqpacket half's path
    let other = sup_runtime();
    let stream = bind_unix(&supervisor_stream(), &SUP_KMS, &other, Some(gid)).expect("stream");
    assert_eq!(
        bind_unix_seqpacket(&supervisor(Some(0o660)), &SUP, &other, Some(gid), KMS).unwrap_err(),
        NetError::SocketInUse,
        "the seqpacket half meets a live stream listener"
    );
    let queued = UnixStream::connect(stream.path()).expect("the stream listener still accepts");

    let spawn = spawn_lock();
    drop(live);
    drop(queued);
    drop(stream);
    assert!(!gone(&rt.join("supervisor/kms/supervisor.sock")));
    assert!(!gone(&other.join("supervisor/kms/supervisor.sock")));
    let h = bind_unix_seqpacket(&supervisor(Some(0o660)), &SUP, &rt, Some(gid), KMS)
        .expect("stale seqpacket replaced");
    let second = bind_unix_seqpacket(&supervisor(Some(0o660)), &SUP, &other, Some(gid), KMS)
        .expect("stale stream socket replaced");
    drop(spawn);
    for h in [h, second] {
        let _c = seq_client(h.path()).expect("connect");
        h.accept().expect("accept");
    }
}

/// Step 7's `SO_TYPE` decision: exactly the row's type.
#[test]
fn ct_net_48_socket_type_verdicts() {
    use rustix::net::SocketType;
    for (got, want, ok) in [
        (SocketType::SEQPACKET, SocketType::SEQPACKET, true),
        (SocketType::STREAM, SocketType::STREAM, true),
        (SocketType::STREAM, SocketType::SEQPACKET, false),
        (SocketType::SEQPACKET, SocketType::STREAM, false),
        (SocketType::DGRAM, SocketType::SEQPACKET, false),
    ] {
        assert_eq!(
            type_verdict(got, want),
            if ok {
                Ok(())
            } else {
                Err(NetError::SocketVerifyFailed)
            },
            "{got:?} {want:?}"
        );
    }
}
