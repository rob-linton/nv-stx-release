//! Tests of the trusted launcher's channel and in-unit launch (SEAM-16 §12.2 R-20 to R-22).

use std::os::unix::net::UnixDatagram;
use std::process::{Command, Stdio};
use std::time::Instant;

use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::{GateOutcome, HookId};
use rustix::net::socketpair;

use super::*;
use crate::rpc::hello::BrokerOffer;
use crate::rpc::proto as bp;
use crate::rpc::session::{BrokerSession, HELLO_DEADLINE, StartFailure};
use crate::sandbox::local_dev::host_library_dirs;
use crate::sandbox::peer::ExpectedPeer;

#[allow(clippy::duplicate_mod)]
#[path = "../../../tests/support/dep_info.rs"]
mod dep_info;

/// The environment variable that turns `launcher_child` into the launcher: the broker socket path.
const CHILD_SOCKET: &str = "NVSTX_TEST_UNIT_LAUNCH_SOCKET";
/// The worker's mode (`argv[0]`), for the child.
const CHILD_ENTRY: &str = "NVSTX_TEST_UNIT_LAUNCH_ENTRY";

fn pair() -> (OwnedFd, OwnedFd) {
    socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap()
}

fn send_raw(conn: BorrowedFd<'_>, bytes: &[u8], fds: &[BorrowedFd<'_>]) {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(3))];
    let mut cmsg = SendAncillaryBuffer::new(&mut space);
    if !fds.is_empty() {
        assert!(cmsg.push(SendAncillaryMessage::ScmRights(fds)));
    }
    sendmsg(conn, &[IoSlice::new(bytes)], &mut cmsg, SendFlags::empty()).unwrap();
}

fn refused(r: Result<OwnedFd, UnitLaunchError>) -> MaterialError {
    match r {
        Err(UnitLaunchError::Material(m)) => m,
        other => panic!("expected a material refusal, got {other:?}"),
    }
}

#[test]
fn deny_malformed_material_is_refused() {
    let exe = File::open(std::env::current_exe().unwrap()).unwrap();
    let dir = File::open(std::env::temp_dir()).unwrap();
    // the wrong bytes, with a valid fd
    let (b, l) = pair();
    send_raw(b.as_fd(), b"nv-stx/worker-launch/v0", &[exe.as_fd()]);
    assert_eq!(refused(recv_material(l.as_fd())), MaterialError::Tag);
    // trailing bytes after the tag
    let (b, l) = pair();
    send_raw(b.as_fd(), b"nv-stx/worker-launch/v1\0", &[exe.as_fd()]);
    assert_eq!(refused(recv_material(l.as_fd())), MaterialError::Tag);
    // no fd, and two fds
    let (b, l) = pair();
    send_raw(b.as_fd(), MATERIAL_TAG, &[]);
    assert_eq!(refused(recv_material(l.as_fd())), MaterialError::FdCount(0));
    let (b, l) = pair();
    send_raw(b.as_fd(), MATERIAL_TAG, &[exe.as_fd(), exe.as_fd()]);
    assert_eq!(refused(recv_material(l.as_fd())), MaterialError::FdCount(2));
    // a directory, not a file
    let (b, l) = pair();
    send_raw(b.as_fd(), MATERIAL_TAG, &[dir.as_fd()]);
    assert_eq!(refused(recv_material(l.as_fd())), MaterialError::NotAFile);
    // the broker closed without sending
    let (b, l) = pair();
    drop(b);
    assert!(matches!(
        recv_material(l.as_fd()),
        Err(UnitLaunchError::Receive(io::ErrorKind::UnexpectedEof))
    ));
}

#[test]
fn allow_the_material_carries_the_executable() {
    let exe = File::open(std::env::current_exe().unwrap()).unwrap();
    let (b, l) = pair();
    send_material(b.as_fd(), exe.as_fd()).unwrap();
    let got = File::from(recv_material(l.as_fd()).unwrap());
    let (a, g) = (exe.metadata().unwrap(), got.metadata().unwrap());
    use std::os::unix::fs::MetadataExt;
    assert_eq!((a.dev(), a.ino()), (g.dev(), g.ino()));
}

#[test]
fn deny_no_broker_socket_is_a_connect_error() {
    let devnull = OwnedFd::from(File::open("/dev/null").unwrap());
    let path = std::env::temp_dir().join(format!("nvstx-no-broker-{}.sock", std::process::id()));
    assert!(matches!(
        launch_in_unit(&path, &[], "worker", devnull),
        UnitLaunchError::Connect(io::ErrorKind::NotFound)
    ));
    assert_eq!(
        socket_path(1_000_042),
        Path::new("/run/nv-stx/workers/1000042.sock")
    );
}

/// The launcher half of the re-executed test: runs only in the child `run_launcher` starts (`--ignored`, with
/// the socket in the environment), where it becomes the worker and never returns.
#[test]
#[ignore = "the child process of run_launcher; not a test on its own"]
fn launcher_child() {
    let Some(sock) = std::env::var_os(CHILD_SOCKET) else {
        return;
    };
    let entry = std::env::var(CHILD_ENTRY).unwrap_or_else(|_| "worker".to_owned());
    let devnull = OwnedFd::from(
        File::options()
            .read(true)
            .write(true)
            .open("/dev/null")
            .unwrap(),
    );
    let e = launch_in_unit(
        Path::new(&sock),
        &host_library_dirs().unwrap(),
        &entry,
        devnull,
    );
    panic!("the launcher returned: {e:?}");
}

/// One launch through the real path: a broker socket, this test binary re-executed as the launcher (connect,
/// material, in-place sandbox and exec of the real SDK worker), `LAUNCH`/`HELLO` checked against the child's pid,
/// then `script`. Returns the script's outcomes (None: `HELLO` failed) and the child's exit status.
fn run_launcher(
    entry: &str,
    script: fn(&mut BrokerSession<UnixDatagram>) -> Vec<Result<GateOutcome, ExtError>>,
) -> (
    Result<Vec<Result<GateOutcome, ExtError>>, StartFailure>,
    std::process::ExitStatus,
) {
    let worker = File::open(dep_info::example("seccomp_worker")).unwrap();
    let dir =
        std::env::temp_dir().join(format!("nvstx-unit-launch-{}-{entry}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("broker.sock");
    let listener = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    rustix::net::bind(&listener, &SocketAddrUnix::new(&sock).unwrap()).unwrap();
    rustix::net::listen(&listener, 1).unwrap();
    // accept honours the receive timeout, so a child that never connects fails the test instead of hanging it
    rustix::net::sockopt::set_socket_timeout(
        &listener,
        rustix::net::sockopt::Timeout::Recv,
        Some(Duration::from_secs(15)),
    )
    .unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "sandbox::unit_launch::tests::launcher_child",
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_SOCKET, &sock)
        .env(CHILD_ENTRY, entry)
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let conn = rustix::net::accept_with(&listener, SocketFlags::CLOEXEC).unwrap();
    send_material(conn.as_fd(), worker.as_fd()).unwrap();
    let offer = BrokerOffer {
        rpc_min: 1,
        rpc_max: 1,
        known_features: 0,
        required_features: 0,
        pinned_digest: [0x22; 32],
        launched_digest: [0x22; 32],
        spawn_nonce: [0x11; 32],
    };
    // the session belongs to the launcher's own pid: the exec was in place, under this test's uid
    let peer = ExpectedPeer {
        pid: i32::try_from(child.id()).unwrap(),
        uid: rustix::process::getuid().as_raw(),
    };
    let out = BrokerSession::start(UnixDatagram::from(conn), &offer, HELLO_DEADLINE, &peer)
        .map(|mut s| script(&mut s));
    let deadline = Instant::now() + Duration::from_secs(15);
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            break child.wait().unwrap();
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let _ = std::fs::remove_dir_all(&dir);
    (out, status)
}

fn put(
    s: &mut BrokerSession<UnixDatagram>,
    pairs: &[(&str, &str)],
) -> Result<GateOutcome, ExtError> {
    s.invoke(
        HookId::from_name("put.admit").unwrap(),
        bp::InvocationContext {
            invocation_id: vec![1, 2, 3, 4],
            hook: 0,
            binding_set_generation: 7,
            deadline_ms: 0,
        },
        bp::MetadataInput {
            user_metadata: pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            content_type: "text/csv".to_owned(),
        },
        Duration::from_secs(2),
    )
}

/// ALLOW (SEAM-16 §12.2 R-22, T-03's off-card half): the launcher becomes the real SDK worker in place, under the
/// production seccomp program and Landlock (libraries plus the executable's own file rule, no package path),
/// completes `HELLO` from the launcher's pid and serves `put.admit` both ways.
#[test]
fn allow_the_launcher_becomes_the_worker_and_serves() {
    let (out, status) = run_launcher("worker", |s| {
        vec![put(s, &[("dataset-id", "ds-42")]), put(s, &[])]
    });
    let out = out.expect("HELLO from the launcher's pid");
    assert_eq!(out[0], Ok(GateOutcome::Continue));
    assert!(
        matches!(out[1], Ok(GateOutcome::Deny { .. })),
        "{:?}",
        out[1]
    );
    // the broker closed the session; the worker ended on its own
    assert!(status.code().is_some(), "{status:?}");
}

/// DENY: the in-place seccomp filter is the production one: a worker that makes a syscall outside the
/// allowlist is killed by the kernel and never completes `HELLO`.
#[test]
fn deny_a_syscall_outside_the_allowlist_kills_the_worker() {
    let (out, status) = run_launcher("forbidden", |_| Vec::new());
    assert!(out.is_err(), "{out:?}");
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(status.signal(), Some(libc::SIGSYS), "{status:?}");
}
