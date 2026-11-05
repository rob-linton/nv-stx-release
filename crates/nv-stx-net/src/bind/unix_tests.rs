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
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use super::unix::{dir_verdict, existing_verdict, runtime_dir_is_plain, verify_verdict};
use super::*;
use crate::error::NetError;
use crate::proc_ids;
use crate::registry::{
    EnableCondition, ListenerId, ListenerSpec, ListenerTransport, PreAuthClass, ServiceKind,
};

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

/// A fresh runtime directory with an `agent/` subdirectory, both 0755 and ours. Left in the temp directory after
/// the run (each name carries the pid), for inspection when a case fails; CT-NET-49 removes its own.
fn runtime() -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let d = std::env::temp_dir().join(format!(
        "nvstx-ct-net-48-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(d.join("agent")).expect("mkdir");
    for p in [d.clone(), d.join("agent")] {
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).expect("chmod dir");
    }
    d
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

/// HARNESS: serialises this binary's one process spawn (`foreign_gid`'s `id -G`) with every test section that drops
/// a listener and expects its socket to be stale. A fork in flight holds a copy of every open fd until its exec, so a
/// listener another test has just dropped stays live for that window and the probe reads it as in use (measured on
/// the builder, 6 November 2026: 282 `SocketInUse` in 3000 stale rebinds beside a `Command` spawner, 0 without).
/// Test code only: a product binder is not judged by a race of the test runner.
static FORK_GATE: Mutex<()> = Mutex::new(());

fn fork_gate() -> MutexGuard<'static, ()> {
    FORK_GATE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A gid this process is not in: not its egid and not in its supplementary list, as `id -G` (coreutils, an oracle
/// outside this crate) reports for the user this test runs as (SEAM-13 CT-WS-64 keeps the `/proc` reads in
/// `proc_ids`).
fn foreign_gid(rt: &Path) -> u32 {
    let out = {
        let _gate = fork_gate();
        std::process::Command::new("id")
            .arg("-G")
            .output()
            .expect("HARNESS: `id -G` must run")
    };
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

/// DENY: a group this process is not in is refused by the kernel (EPERM) and the socket it bound is removed.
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
    let _gate = fork_gate();
    drop(queued);
    drop(live);
    assert!(
        rt.join("agent/mgmt.sock").exists(),
        "a dropped listener leaves its path"
    );
    let h = bind_unix(&mgmt(Some(0o660)), &MGMT, &rt, Some(gid)).expect("stale replaced");
    let _c = UnixStream::connect(h.path()).expect("connect");
    h.accept().expect("accept");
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

// ---- The seqpacket half (0x0005 `svc.supervisor`): the same Binder steps with SOCK_SEQPACKET, the accepted and the
// connected SeqpacketConn with the sealed peer credential, and the one-message-per-packet rules (SEAM-17 §3.21.1,
// §3.27: at most 64 KiB, never cut short).

/// SEAM-12 §3.3 0x0005 `svc.supervisor`, the storage role's instance, with the mode under test.
fn supervisor(mode: Option<u32>) -> ListenerSpec {
    ListenerSpec {
        id: ListenerId(0x0005),
        name: "svc.supervisor",
        service: ServiceKind::Storage,
        plane: crate::plane::NetworkPlane::Local,
        transport: ListenerTransport::UnixSeqpacket,
        default_port: None,
        default_socket: Some("supervisor/storage/supervisor.sock"),
        socket_mode: mode,
        tls_policy: None,
        preauth: PreAuthClass::Local,
        enabled_when: EnableCondition::HostEnabled,
    }
}

const SUP: BindPlan = BindPlan::Unix {
    path: "supervisor/storage/supervisor.sock",
};

/// 64 KiB + 1: the smallest message over the bound (a literal, so the test does not compute it from the constant
/// under test).
const OVER_MAX: usize = 65_537;
/// A receive buffer that would hold twice the bound.
const ROOMY: usize = 131_072;

/// A fresh runtime directory with `supervisor/storage/`, the role's own directory at SEAM-19's 0750 and the ones
/// above at 0755, all ours.
fn sup_runtime() -> PathBuf {
    let rt = runtime();
    let role = rt.join("supervisor/storage");
    std::fs::create_dir_all(&role).expect("mkdir");
    std::fs::set_permissions(
        rt.join("supervisor"),
        std::fs::Permissions::from_mode(0o755),
    )
    .expect("chmod dir");
    std::fs::set_permissions(&role, std::fs::Permissions::from_mode(0o750)).expect("chmod dir");
    rt
}

/// The kernel's answer to a SOCK_STREAM connect (std, outside this crate) at `path`: the socket-type oracle.
fn stream_connect_errno(path: &Path) -> Option<i32> {
    UnixStream::connect(path)
        .err()
        .and_then(|e| e.raw_os_error())
}

/// Binds 0x0005 at 0o660 with the process's own group, connects and accepts: (listener, connected end, accepted end).
fn sup_pair(rt: &Path) -> (SeqpacketListenerHandle, SeqpacketConn, SeqpacketConn) {
    let gid = own_gid(rt);
    let l = bind_unix_seqpacket(&supervisor(Some(0o660)), &SUP, rt, Some(gid)).expect("bind");
    let c = connect_unix_seqpacket(l.path()).expect("connect");
    let a = l.accept().expect("accept");
    (l, c, a)
}

/// PRESERVE: 0x0005 binds a SOCK_SEQPACKET socket at 0o660 with a member group; the agent end's connect and the
/// role end's accept each seal the other side's credential, checked against independent sources (`proc_ids` for the
/// uid, a file this test creates for the gid, `std::process::id()` for the pid); one message each way.
#[test]
fn ct_net_48_seqpacket_binds_and_both_ends_seal_the_peer() {
    unprivileged();
    let rt = sup_runtime();
    let gid = own_gid(&rt);
    let l = bind_unix_seqpacket(&supervisor(Some(0o660)), &SUP, &rt, Some(gid)).expect("bind");
    assert_eq!(l.path(), rt.join("supervisor/storage/supervisor.sock"));
    assert_socket(l.path(), 0o660, gid);
    // the kernel says it is not a stream socket: a std stream connect gets EPROTOTYPE
    assert_eq!(
        stream_connect_errno(l.path()),
        Some(rustix::io::Errno::PROTOTYPE.raw_os_error()),
        "0x0005 must be SOCK_SEQPACKET"
    );
    let c = connect_unix_seqpacket(l.path()).expect("connect");
    let a = l.accept().expect("accept");
    let pid = i32::try_from(std::process::id()).expect("pid");
    for (side, cred) in [("connect", c.peer()), ("accept", a.peer())] {
        assert_eq!(cred.uid(), euid(), "{side} uid");
        assert_eq!(cred.gid(), gid, "{side} gid");
        assert_eq!(cred.pid(), pid, "{side} pid");
        assert!(!cred.is_root(), "{side}");
    }
    c.send(b"hello").expect("send");
    let mut buf = [0u8; 64];
    let n = a.recv(&mut buf).expect("recv");
    assert_eq!(buf.get(..n), Some(b"hello".as_slice()));
    a.send(b"ack").expect("send back");
    let n = c.recv(&mut buf).expect("recv back");
    assert_eq!(buf.get(..n), Some(b"ack".as_slice()));
}

/// PRESERVE: two sends arrive as two packets of exactly their lengths (no coalescing, no splitting), and a packet of
/// exactly 64 KiB passes whole.
#[test]
fn ct_net_48_seqpacket_keeps_message_boundaries() {
    unprivileged();
    let rt = sup_runtime();
    let (_l, c, a) = sup_pair(&rt);
    // SEAM-17 §3.27: "Supervisor-channel message ≤ 64 KiB"
    assert_eq!(SEQPACKET_MAX_PACKET, 65_536);
    let max = vec![0x5Au8; 65_536];
    c.send(b"abc").expect("send 1");
    c.send(b"defghij").expect("send 2");
    c.send(&max).expect("send max");
    let mut buf = vec![0u8; ROOMY];
    let n = a.recv(&mut buf).expect("recv 1");
    assert_eq!(buf.get(..n), Some(b"abc".as_slice()));
    let n = a.recv(&mut buf).expect("recv 2");
    assert_eq!(buf.get(..n), Some(b"defghij".as_slice()));
    let n = a.recv(&mut buf).expect("recv max");
    assert_eq!(n, 65_536);
    assert_eq!(buf.get(..n), Some(max.as_slice()));
}

/// DENY: a packet longer than the buffer is `Oversize` with its full length, never a short read, and a packet over
/// 64 KiB from a raw peer is `Oversize` even into a buffer that would hold it. PRESERVE: the packet after each is
/// read whole, so the boundary survives the refusal.
#[test]
fn ct_net_48_seqpacket_oversize_packet_is_refused_not_short() {
    unprivileged();
    let rt = sup_runtime();
    let (l, c, a) = sup_pair(&rt);
    c.send(&[7u8; 100]).expect("send 100");
    c.send(b"next").expect("send next");
    let mut small = [0u8; 10];
    assert_eq!(a.recv(&mut small), Err(PacketError::Oversize { len: 100 }));
    let mut buf = [0u8; 16];
    let n = a.recv(&mut buf).expect("the next packet");
    assert_eq!(buf.get(..n), Some(b"next".as_slice()));

    // a peer that does not use SeqpacketConn sends 64 KiB + 1
    let raw = rustix::net::socket_with(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::SEQPACKET,
        rustix::net::SocketFlags::CLOEXEC,
        None,
    )
    .expect("socket");
    rustix::net::connect(
        &raw,
        &rustix::net::SocketAddrUnix::new(l.path()).expect("addr"),
    )
    .expect("raw connect");
    let r = l.accept().expect("accept raw");
    let big = vec![1u8; OVER_MAX];
    assert_eq!(
        rustix::net::send(&raw, &big, rustix::net::SendFlags::empty()).expect("raw send"),
        big.len()
    );
    rustix::net::send(&raw, b"after", rustix::net::SendFlags::empty()).expect("raw send 2");
    let mut roomy = vec![0u8; ROOMY];
    assert_eq!(
        r.recv(&mut roomy),
        Err(PacketError::Oversize { len: OVER_MAX })
    );
    let n = r.recv(&mut roomy).expect("the packet after");
    assert_eq!(roomy.get(..n), Some(b"after".as_slice()));
}

/// DENY: an empty message and one of 64 KiB + 1 are refused before anything is sent. PRESERVE: the peer's first
/// packet is the 64 KiB one sent next (neither refusal reached it as a packet or a close).
#[test]
fn ct_net_48_seqpacket_send_refuses_empty_and_oversize() {
    unprivileged();
    let rt = sup_runtime();
    let (_l, c, a) = sup_pair(&rt);
    assert_eq!(c.send(&[]), Err(PacketError::SendEmpty));
    let over = vec![0u8; OVER_MAX];
    assert_eq!(
        c.send(&over),
        Err(PacketError::SendTooLarge { len: OVER_MAX })
    );
    c.send(&vec![0u8; 65_536]).expect("PRESERVE: 64 KiB");
    let mut buf = vec![0u8; ROOMY];
    assert_eq!(a.recv(&mut buf), Ok(65_536));
}

/// PRESERVE: a packet sent before the close is read. DENY: then the close reads as `Closed`, and a send to the
/// closed peer is `Closed` too (no SIGPIPE: the test process survives it).
#[test]
fn ct_net_48_seqpacket_peer_close_is_closed() {
    unprivileged();
    let rt = sup_runtime();
    let (_l, c, a) = sup_pair(&rt);
    c.send(b"last").expect("send");
    drop(c);
    let mut buf = [0u8; 16];
    assert_eq!(a.recv(&mut buf), Ok(4));
    assert_eq!(a.recv(&mut buf), Err(PacketError::Closed));
    assert_eq!(a.send(b"x"), Err(PacketError::Closed));
}

/// DENY: with a timeout set, a silent peer is `TimedOut`, not a hang; a zero timeout is refused. PRESERVE: the same
/// connection then receives a packet.
#[test]
fn ct_net_48_seqpacket_timeout() {
    unprivileged();
    let rt = sup_runtime();
    let (_l, c, a) = sup_pair(&rt);
    assert!(matches!(
        a.set_timeout(Some(std::time::Duration::ZERO)),
        Err(NetError::SocketIo { .. })
    ));
    a.set_timeout(Some(std::time::Duration::from_millis(50)))
        .expect("timeout");
    let mut buf = [0u8; 16];
    assert_eq!(a.recv(&mut buf), Err(PacketError::TimedOut));
    c.send(b"late").expect("send");
    assert_eq!(a.recv(&mut buf), Ok(4));
}

/// DENY: a live seqpacket listener is never stolen: the stale probe has the row's type, so the kernel reports it
/// live (a stream probe would get EPROTOTYPE and the bind would fail as an OS error instead of in use); it stays
/// reachable. PRESERVE: once its listener is dropped the stale socket file is replaced and the new one serves.
#[test]
fn ct_net_48_seqpacket_refuses_a_live_socket_and_replaces_a_stale_one() {
    unprivileged();
    let rt = sup_runtime();
    let gid = own_gid(&rt);
    let spec = supervisor(Some(0o660));
    let live = bind_unix_seqpacket(&spec, &SUP, &rt, Some(gid)).expect("first");
    assert_eq!(
        bind_unix_seqpacket(&spec, &SUP, &rt, Some(gid)).unwrap_err(),
        NetError::SocketInUse
    );
    let c = connect_unix_seqpacket(live.path()).expect("the live listener still accepts");
    live.accept().expect("accept");
    let _gate = fork_gate();
    drop(c);
    drop(live);
    assert!(
        rt.join("supervisor/storage/supervisor.sock").exists(),
        "a dropped listener leaves its path"
    );
    let h = bind_unix_seqpacket(&spec, &SUP, &rt, Some(gid)).expect("stale replaced");
    assert_socket(h.path(), 0o660, gid);
    let c = connect_unix_seqpacket(h.path()).expect("connect");
    let a = h.accept().expect("accept");
    c.send(b"ok").expect("send");
    let mut buf = [0u8; 4];
    assert_eq!(a.recv(&mut buf), Ok(2));
}

/// DENY: each binder refuses the other transport's row and a non-Unix plan; the shared steps refuse a mode with an
/// "other" bit, a group the process is not in (the bound socket removed), a non-socket at the path (untouched) and a
/// group-writable role directory. PRESERVE: the same directory then binds 0x0005, and the stream binder still binds
/// its own row.
#[test]
fn ct_net_48_seqpacket_binder_refuses_what_the_stream_binder_refuses() {
    unprivileged();
    let rt = sup_runtime();
    let gid = own_gid(&rt);
    let foreign = foreign_gid(&rt);
    let path = rt.join("supervisor/storage/supervisor.sock");
    let spec = supervisor(Some(0o660));

    assert_eq!(
        bind_unix_seqpacket(&mgmt(Some(0o660)), &MGMT, &rt, Some(gid)).unwrap_err(),
        NetError::SocketModeInvalid,
        "a stream row"
    );
    assert_eq!(
        bind_unix(&spec, &SUP, &rt, Some(gid)).unwrap_err(),
        NetError::SocketModeInvalid,
        "a seqpacket row through the stream binder"
    );
    assert_eq!(
        bind_unix_seqpacket(&spec, &BindPlan::Skip, &rt, Some(gid)).unwrap_err(),
        NetError::SocketModeInvalid
    );
    assert_eq!(
        bind_unix_seqpacket(&supervisor(Some(0o666)), &SUP, &rt, Some(gid)).unwrap_err(),
        NetError::SocketModeInvalid
    );
    assert_eq!(
        bind_unix_seqpacket(&supervisor(None), &SUP, &rt, Some(gid)).unwrap_err(),
        NetError::SocketModeInvalid
    );
    assert!(std::fs::symlink_metadata(&path).is_err());

    assert_eq!(
        bind_unix_seqpacket(&spec, &SUP, &rt, Some(foreign)).unwrap_err(),
        NetError::SocketGroupDenied
    );
    assert!(
        std::fs::symlink_metadata(&path).is_err(),
        "the refused socket must not remain"
    );

    std::fs::write(&path, b"keep me").expect("file");
    assert_eq!(
        bind_unix_seqpacket(&spec, &SUP, &rt, Some(gid)).unwrap_err(),
        NetError::SocketPathUnsafe
    );
    assert_eq!(std::fs::read(&path).expect("file kept"), b"keep me");
    std::fs::remove_file(&path).expect("rm");

    let role = rt.join("supervisor/storage");
    std::fs::set_permissions(&role, std::fs::Permissions::from_mode(0o770)).expect("chmod");
    assert_eq!(
        bind_unix_seqpacket(&spec, &SUP, &rt, Some(gid)).unwrap_err(),
        NetError::SocketPathUnsafe
    );
    assert!(std::fs::symlink_metadata(&path).is_err());
    std::fs::set_permissions(&role, std::fs::Permissions::from_mode(0o750)).expect("chmod");

    let h = bind_unix_seqpacket(&spec, &SUP, &rt, Some(gid)).expect("PRESERVE");
    assert_socket(h.path(), 0o660, gid);
    let s = bind_unix(&mgmt(Some(0o660)), &MGMT, &rt, Some(gid)).expect("PRESERVE stream");
    assert_eq!(
        stream_connect_errno(s.path()),
        None,
        "the stream row stays SOCK_STREAM"
    );
}

/// DENY: the connecting end fails closed on a missing path, a regular file, a stale seqpacket socket, a live stream
/// listener (another socket type) and a relative or non-plain path; nothing is connected. PRESERVE: a live 0x0005
/// listener connects.
#[test]
fn ct_net_48_seqpacket_connect_fails_closed() {
    unprivileged();
    let rt = sup_runtime();
    let gid = own_gid(&rt);
    let io = |r: Result<SeqpacketConn, NetError>, what: &str| match r {
        Err(NetError::SocketIo { op: "connect", .. }) => {}
        other => panic!("{what}: {other:?}"),
    };
    io(
        connect_unix_seqpacket(&rt.join("supervisor/storage/missing.sock")),
        "missing",
    );
    let file = rt.join("supervisor/storage/file.sock");
    std::fs::write(&file, b"x").expect("file");
    io(connect_unix_seqpacket(&file), "regular file");
    let stale = bind_unix_seqpacket(&supervisor(Some(0o660)), &SUP, &rt, Some(gid)).expect("bind");
    let stale_path = stale.path().to_path_buf();
    {
        let _gate = fork_gate();
        drop(stale);
        io(connect_unix_seqpacket(&stale_path), "stale");
    }
    let stream = bind_unix(&mgmt(Some(0o660)), &MGMT, &rt, Some(gid)).expect("stream bind");
    io(connect_unix_seqpacket(stream.path()), "a stream listener");
    for p in [
        "relative/supervisor.sock",
        "/run/nv-stx/../supervisor.sock",
        "/run//nv-stx/supervisor.sock",
    ] {
        assert_eq!(
            connect_unix_seqpacket(Path::new(p)).unwrap_err(),
            NetError::SocketPathUnsafe,
            "{p}"
        );
    }
    let live = bind_unix_seqpacket(&supervisor(Some(0o660)), &SUP, &rt, Some(gid)).expect("bind");
    let c = connect_unix_seqpacket(live.path()).expect("PRESERVE");
    assert_eq!(c.peer().uid(), euid());
}

/// `user_uid`: PRESERVE a well-formed unique entry; DENY a missing, duplicate, uid-0 or uid-4294967295 name and any
/// malformed line.
#[test]
fn ct_net_48_user_uid_fails_closed() {
    let good = "root:x:0:0:root:/root:/bin/bash\n\
                nvstx-agent:x:990:990::/var/lib/nv-stx:/usr/sbin/nologin\n\
                nvstx-storage:x:991:991::/var/lib/nv-stx:/usr/sbin/nologin\n";
    assert_eq!(user_uid(good, "nvstx-agent"), Ok(990));
    assert_eq!(user_uid(good, "nvstx-storage"), Ok(991));
    for (text, name) in [
        (good, "nvstx-missing"),
        (good, "root"),
        (good, ""),
        (
            "nvstx-agent:x:990:990:::\nnvstx-agent:x:993:993:::\n",
            "nvstx-agent",
        ),
        ("nvstx-agent:x:990:990::\n", "nvstx-agent"),
        ("nvstx-agent:x:990:990::::\n", "nvstx-agent"),
        ("nvstx-agent:x:99a:990:::\n", "nvstx-agent"),
        ("nvstx-agent:x::990:::\n", "nvstx-agent"),
        ("nvstx-agent:x:+990:990:::\n", "nvstx-agent"),
        ("nvstx-agent:x:990:x:::\n", "nvstx-agent"),
        ("nvstx-agent:x:99999999999:990:::\n", "nvstx-agent"),
        ("nvstx-agent:x:990:990:::\n:x:5:5:::\n", "nvstx-agent"),
        ("nvstx-agent:x:990:990:::\nbroken line\n", "nvstx-agent"),
        ("nvstx-agent:x:4294967295:990:::\n", "nvstx-agent"),
    ] {
        assert_eq!(
            user_uid(text, name),
            Err(NetError::UserUnresolved),
            "{text:?} {name}"
        );
    }
}

/// The new refusals' codes: `UserUnresolved` is a registered NET code; a socket failure under a packet operation
/// keeps its NET code; the packet outcomes carry none (the consuming protocol maps them).
#[test]
fn ct_net_48_seqpacket_codes() {
    use nv_stx_errors::net;
    assert_eq!(NetError::UserUnresolved.code(), net::NET_BIND_SOCKET_UNSAFE);
    let io = NetError::SocketIo {
        op: "recv",
        errno: 5,
    };
    assert_eq!(
        PacketError::Socket(io).code(),
        Some(net::NET_BIND_SOCKET_FAILED)
    );
    for e in [
        PacketError::SendEmpty,
        PacketError::SendTooLarge { len: 1 },
        PacketError::Oversize { len: 1 },
        PacketError::Closed,
        PacketError::TimedOut,
    ] {
        assert_eq!(e.code(), None, "{e:?}");
    }
}
