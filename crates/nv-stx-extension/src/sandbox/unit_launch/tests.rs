//! Tests of the trusted launcher's channel and in-unit launch (SEAM-16 §12.2 R-20 to R-22).

use std::process::{Command, Stdio};
use std::time::Instant;

use rustix::net::socketpair;

use super::*;
use crate::rpc::proto as bp;
use crate::sandbox::local_dev::host_library_dirs;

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
        config: Default::default(),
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
            correlation: Vec::new(),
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

// ---- The broker side ----

/// R-23 DENY: v1 or hybrid text, another unit, the unit's name inside another unit's delegated tree, the root, a
/// missing prefix; ALLOW: the unit under its slices, and a delegated sub-cgroup of it.
#[test]
fn cgroup_in_unit_accepts_only_the_unit_under_slices() {
    let unit = "nvstx-worker@1000042.service";
    let ok =
        "0::/nvstx.slice/nvstx-data.slice/nvstx-data-workers.slice/nvstx-worker@1000042.service\n";
    assert!(cgroup_in_unit(ok, unit));
    assert!(cgroup_in_unit(
        "0::/nvstx-data-workers.slice/nvstx-worker@1000042.service/worker\n",
        unit
    ));
    for bad in [
        "",
        "0::/",
        "/nvstx-data-workers.slice/nvstx-worker@1000042.service",
        "0::/nvstx-data-workers.slice/nvstx-worker@1000043.service",
        "0::/user.slice/user-1000.slice/user@1000.service/nvstx-worker@1000042.service",
        "0::/system.slice/nv-stx-storage.service/nvstx-worker@1000042.service",
        "1:name=systemd:/nvstx-data-workers.slice/nvstx-worker@1000042.service\n0::/nvstx-data-workers.slice/nvstx-worker@1000042.service",
        "0::/nvstx-data-workers.slice/nvstx-worker@1000042.service\n0::/x.slice",
    ] {
        assert!(!cgroup_in_unit(bad, unit), "{bad:?}");
    }
}

/// DENY (the review's M1): `spawn` refuses the in-unit plan, which leaves namespaces, mounts, the uid and the cgroup
/// to a systemd unit; it never runs from a service.
#[test]
fn deny_spawn_refuses_the_in_unit_plan() {
    let plan = SpawnPlan::in_unit(
        &SandboxPolicy::for_worker(DEFAULT_LIMITS),
        &["/usr/lib".into()],
        "worker",
    )
    .unwrap();
    let exe = OwnedFd::from(File::open(std::env::current_exe().unwrap()).unwrap());
    let (_b, w) = pair();
    match crate::sandbox::spawn::spawn(&plan, &exe, w) {
        Err(SpawnError::NotImplemented(c)) => {
            assert!(c.contains(&crate::sandbox::plan::Control::Cgroup), "{c:?}")
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// A stand-in for systemd: `start` runs this test binary as the launcher (connecting to the target's socket), as
/// this test's uid in this test's cgroup; `end` kills and reaps it.
struct FakeUnits {
    socket: PathBuf,
    /// Connect an impostor to the socket before the launcher starts (it is accepted first).
    impostor_first: bool,
    impostor: std::sync::Mutex<Option<OwnedFd>>,
    child: std::sync::Mutex<Option<std::process::Child>>,
    starts: std::sync::atomic::AtomicU32,
    ends: std::sync::atomic::AtomicU32,
}

impl FakeUnits {
    /// The launcher's pid, once started.
    fn launcher_pid(&self) -> Option<i32> {
        self.child
            .lock()
            .unwrap()
            .as_ref()
            .map(|c| i32::try_from(c.id()).unwrap())
    }

    fn new(socket: &Path) -> Arc<FakeUnits> {
        Arc::new(FakeUnits {
            socket: socket.to_path_buf(),
            impostor_first: false,
            impostor: std::sync::Mutex::new(None),
            child: std::sync::Mutex::new(None),
            starts: Default::default(),
            ends: Default::default(),
        })
    }

    /// Waits (bounded) for the launcher process to end and returns its status.
    fn wait(&self) -> Option<std::process::ExitStatus> {
        let mut g = self.child.lock().unwrap();
        let c = g.as_mut()?;
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(st) = c.try_wait().unwrap() {
                return Some(st);
            }
            if Instant::now() > deadline {
                let _ = c.kill();
                return c.wait().ok();
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl UnitControl for FakeUnits {
    fn start(&self, _uid: u32) -> io::Result<()> {
        self.starts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.impostor_first {
            *self.impostor.lock().unwrap() = Some(connect(&self.socket)?);
        }
        let child = Command::new(std::env::current_exe()?)
            .args([
                "sandbox::unit_launch::tests::launcher_child",
                "--exact",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_SOCKET, &self.socket)
            .env(CHILD_ENTRY, "worker")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()?;
        *self.child.lock().unwrap() = Some(child);
        Ok(())
    }

    fn end(&self, _uid: u32) {
        self.ends.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if let Some(c) = self.child.lock().unwrap().as_mut() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// The system unit a `/proc/<pid>/cgroup` text puts its process in: the first path component that is not a
/// `.slice`. Whatever cgroups lie below it (a user manager's `app.slice` and scopes, a runner's own scope) are that
/// unit's delegated subtree, which R-23 accepts as the unit; `None` for the root or a non-v2 text.
fn enclosing_unit(text: &str) -> Option<String> {
    let path = text.trim_end().strip_prefix("0::/")?;
    path.split('/')
        .find(|c| !c.ends_with(".slice"))
        .filter(|c| !c.is_empty())
        .map(str::to_owned)
}

/// The system unit this test process runs in (a login session's scope, or the user manager `user@<uid>.service` when
/// the runner wraps it in `systemd-run --user --scope`): the stand-in for `nvstx-worker@<uid>.service`, whose
/// delegated sub-cgroups R-23 also accepts. The fake launcher is spawned into this process's cgroup, so it is in the
/// unit exactly as a worker is in its own.
fn own_unit() -> String {
    let t = std::fs::read_to_string("/proc/self/cgroup").unwrap();
    let unit = enclosing_unit(&t)
        .unwrap_or_else(|| panic!("this test needs a cgroup v2 path inside a unit: {t:?}"));
    assert!(cgroup_in_unit(&t, &unit), "{t:?} is not in {unit}");
    unit
}

/// The stand-in unit is the enclosing system unit, never the leaf: a test runner under `systemd-run --user --scope`
/// (the aarch64 ci leg) is inside `user@<uid>.service`, whose own scopes are not under slices only, so its leaf is
/// not a unit R-23 accepts while the user manager is. DENY: the root, a v1 line, slices only.
#[test]
fn the_stand_in_unit_is_the_enclosing_system_unit() {
    let arm = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/run-r1d2c.scope\n";
    assert_eq!(enclosing_unit(arm).as_deref(), Some("user@1000.service"));
    assert!(cgroup_in_unit(arm, "user@1000.service"));
    assert!(!cgroup_in_unit(arm, "run-r1d2c.scope"));
    let session = "0::/user.slice/user-1000.slice/session-7.scope\n";
    assert_eq!(enclosing_unit(session).as_deref(), Some("session-7.scope"));
    assert!(cgroup_in_unit(session, "session-7.scope"));
    for bad in [
        "0::/\n",
        "0::/a.slice/b.slice\n",
        "1:name=systemd:/x.service\n",
        "",
    ] {
        assert_eq!(enclosing_unit(bad), None, "{bad:?}");
    }
}

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nvstx-unit-broker-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn worker_exe() -> (PathBuf, [u8; 32]) {
    let p = dep_info::example("seccomp_worker");
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &std::fs::read(&p).unwrap());
    let mut digest = [0u8; 32];
    digest.copy_from_slice(d.as_ref());
    (p, digest)
}

fn me() -> u32 {
    rustix::process::getuid().as_raw()
}

/// ALLOW (R-21 to R-23, T-03's off-card half): the unit is started, its launcher connects as the expected uid from
/// the expected cgroup, gets the executable, becomes the worker in place and answers `put.admit` both ways; the
/// socket is gone once accepted; `end` ends the unit once, and the process with it.
#[test]
fn allow_start_in_unit_serves_and_end_ends_the_unit() {
    let dir = scratch("allow");
    let socket = dir.join("w.sock");
    let units = FakeUnits::new(&socket);
    let (exe, digest) = worker_exe();
    let target = UnitTarget {
        uid: me(),
        unit: own_unit(),
        socket: socket.clone(),
    };
    let mut w = start_in_unit(
        units.clone(),
        &target,
        &PinnedExecutable::bare(exe.clone(), digest),
        Duration::from_secs(15),
        &BindingConfigOffer::default(),
        None,
    )
    .expect("the unit's worker starts");
    assert!(!socket.exists(), "the socket is removed once accepted");
    assert_eq!(w.digest(), digest);
    let put = |w: &mut UnitWorker, md: &[(&str, &str)]| {
        w.invoke(
            HookId::from_name("put.admit").unwrap(),
            md.iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            "text/csv",
            Duration::from_secs(2),
        )
    };
    assert_eq!(
        put(&mut w, &[("dataset-id", "ds-1")]),
        Ok(GateOutcome::Continue)
    );
    assert!(matches!(put(&mut w, &[]), Ok(GateOutcome::Deny { .. })));
    w.end();
    w.end();
    drop(w);
    assert_eq!(units.ends.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(
        units.wait().is_some_and(|s| !s.success()),
        "the worker was killed"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// DENY (R-23): a peer outside the unit's cgroup, or with another uid, gets nothing (EOF; it never execs) and the unit
/// is ended; nothing is left at the socket path.
#[test]
fn deny_a_peer_outside_the_unit_or_slot_gets_no_executable() {
    let (exe, digest) = worker_exe();
    for (tag, uid, unit, want) in [
        (
            "cgroup",
            me(),
            "nvstx-worker@1000042.service".to_owned(),
            PeerRefusal::Cgroup,
        ),
        (
            "uid",
            me().wrapping_add(1),
            own_unit(),
            PeerRefusal::Uid(me()),
        ),
    ] {
        let dir = scratch(tag);
        let socket = dir.join("w.sock");
        let units = FakeUnits::new(&socket);
        let target = UnitTarget {
            uid,
            unit,
            socket: socket.clone(),
        };
        // a refused peer is dropped and accept goes on, so the start ends only at the deadline
        match start_in_unit(
            units.clone(),
            &target,
            &PinnedExecutable::bare(exe.clone(), digest),
            Duration::from_secs(3),
            &BindingConfigOffer::default(),
            None,
        ) {
            Err(UnitStartError::Peer(p)) => assert_eq!(p, want, "{tag}"),
            Err(e) => panic!("{tag}: expected a peer refusal, got {e:?}"),
            Ok(_) => panic!("{tag}: expected a peer refusal, got a worker"),
        }
        assert_eq!(
            units.ends.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "{tag}"
        );
        assert!(!socket.exists(), "{tag}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// DENY (INV-EXT-29): an executable whose bytes are not the pinned release starts no unit at all.
#[test]
fn deny_a_digest_mismatch_starts_no_unit() {
    let dir = scratch("digest");
    let socket = dir.join("w.sock");
    let units = FakeUnits::new(&socket);
    let (exe, digest) = worker_exe();
    let target = UnitTarget {
        uid: me(),
        unit: own_unit(),
        socket: socket.clone(),
    };
    assert!(matches!(
        start_in_unit(
            units.clone(),
            &target,
            // the release digest is right, the executable's bytes are not its entry's
            &PinnedExecutable::of_release(exe.clone(), [0x5a; 32], digest),
            Duration::from_secs(5),
            &BindingConfigOffer::default(),
            None,
        ),
        Err(UnitStartError::DigestMismatch)
    ));
    assert_eq!(units.starts.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert!(!socket.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// ALLOW (S2.7 3e, the R-21 launch-digest ruling): an executable of a release whose digest is its manifest's, not the
/// executable's, starts when its bytes match its `files[]` entry; `LAUNCH` carries the release digest, the worker
/// echoes it in `HELLO` and the session pins it, so the worker reports the release, never the executable's hash.
#[test]
fn allow_a_release_s_executable_launches_under_the_release_digest() {
    const RELEASE: [u8; 32] = [0x7e; 32];
    let dir = scratch("release");
    let socket = dir.join("w.sock");
    let units = FakeUnits::new(&socket);
    let (exe, digest) = worker_exe();
    assert_ne!(digest, RELEASE);
    let target = UnitTarget {
        uid: me(),
        unit: own_unit(),
        socket: socket.clone(),
    };
    let mut w = start_in_unit(
        units.clone(),
        &target,
        &PinnedExecutable::of_release(exe.clone(), digest, RELEASE),
        Duration::from_secs(15),
        &BindingConfigOffer::default(),
        // no host grant: this test checks the release pin, not capabilities
        None,
    )
    .expect("the release's worker starts");
    assert_eq!(w.digest(), RELEASE, "the session pins the release digest");
    assert_eq!(
        w.invoke(
            HookId::from_name("put.admit").unwrap(),
            [("dataset-id".to_owned(), "ds-1".to_owned())].into(),
            "text/csv",
            Duration::from_secs(2),
        ),
        Ok(GateOutcome::Continue)
    );
    w.end();
    let _ = std::fs::remove_dir_all(&dir);
}

/// MED-2 of the review, SEAM-19 §3.4: a peer with another uid that connects first is refused and closed, accept goes
/// on, and the real launcher that connects next is served. The impostor is this test process itself, presented to the
/// real check under another uid (a test cannot connect as another uid); the launcher's own connection is checked
/// as it is.
#[test]
fn allow_a_wrong_uid_peer_first_does_not_block_the_launcher() {
    let dir = scratch("impostor");
    let socket = dir.join("w.sock");
    let mut fake = FakeUnits::new(&socket);
    Arc::get_mut(&mut fake).unwrap().impostor_first = true;
    let units = fake;
    let (exe, digest) = worker_exe();
    let target = UnitTarget {
        uid: me(),
        unit: own_unit(),
        socket: socket.clone(),
    };
    let seen = {
        let units = units.clone();
        move |pid: i32, uid: u32| {
            if units.launcher_pid() == Some(pid) {
                uid
            } else {
                uid.wrapping_add(1)
            }
        }
    };
    let control: Arc<dyn UnitControl> = units.clone();
    let mut w = start_checked(
        control,
        &target,
        &PinnedExecutable::bare(exe.clone(), digest),
        Duration::from_secs(15),
        &BindingConfigOffer::default(),
        None,
        &seen,
    )
    .expect("the launcher is served after the impostor");
    assert_eq!(w.refused_peers(), 1, "the impostor was refused and dropped");
    assert_eq!(
        w.invoke(
            HookId::from_name("put.admit").unwrap(),
            [("dataset-id".to_owned(), "ds-1".to_owned())].into(),
            "text/csv",
            Duration::from_secs(2),
        ),
        Ok(GateOutcome::Continue)
    );
    // the impostor got nothing: its connection was closed with no message
    let imp = units.impostor.lock().unwrap().take().unwrap();
    let mut buf = [0u8; 64];
    assert_eq!(rustix::io::read(&imp, &mut buf).unwrap(), 0);
    w.end();
    let _ = std::fs::remove_dir_all(&dir);
}
