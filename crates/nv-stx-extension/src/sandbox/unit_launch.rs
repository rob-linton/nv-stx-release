//! The trusted launcher's channel to the broker (SEAM-16 §12.2 R-20 to R-23; SEAM-19 §3.4, §3.5). Safe code, on rustix.
//!
//! The broker (nv-stx-storage) listens on `/run/nv-stx/workers/<uid>.sock` (`SOCK_SEQPACKET`). systemd starts the
//! launcher as `nvstx-worker@<uid>.service` under the slot uid. The launcher connects, receives one launch-material
//! message (exactly [`MATERIAL_TAG`] and exactly one fd, the verified executable, by `SCM_RIGHTS`; no path crosses),
//! and becomes the worker in place (`spawn::exec_in_place`) with the connection on fd 3. The broker then sends
//! `LAUNCH` on the same connection, as on the local socketpair (§3.12.1), and checks the kernel-attached credentials of
//! `HELLO`. The uid check that comes before all of this (R-03 (c)) is the launcher binary's first action, not here.
//!
//! The broker side ([`start_in_unit`], R-21 and R-23) binds the socket, starts the unit through a [`UnitControl`]
//! (storage's systemd client), accepts one connection, checks with `SO_PEERCRED` and `/proc/<pid>/cgroup` that it is
//! the slot uid inside the slot's unit, and only then sends the material and starts the session.
//!
//! Not passed yet (recorded gaps): the package-directory fd and a scratch directory, so the worker reads only its
//! executable and the runtime libraries and writes nowhere.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, IoSlice, IoSliceMut, Read};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::{GateOutcome, HookId};
use nv_stx_extension_api::nvwk::RPC_VERSION;

use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
    SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketAddrUnix, SocketFlags, SocketType,
    recvmsg, sendmsg,
};

use super::peer::ExpectedPeer;
use super::plan::{PlanError, SpawnPlan};
use super::policy::{DEFAULT_LIMITS, SandboxPolicy};
use super::spawn::{SpawnError, exec_in_place};
use crate::rpc::hello::BrokerOffer;
use crate::rpc::proto;
use crate::rpc::session::{BrokerSession, HELLO_DEADLINE, StartFailure};

/// The directory of the per-slot broker sockets (SEAM-16 §12.2 R-21; SEAM-19 §3.9).
pub const WORKER_SOCKET_DIR: &str = "/run/nv-stx/workers";

/// The bytes of the launch-material message; anything else is refused.
pub const MATERIAL_TAG: &[u8] = b"nv-stx/worker-launch/v1";

/// How long the launcher waits for the material after connecting. An implementation bound, inside the broker's
/// `HELLO` deadline, which bounds the whole start.
pub const MATERIAL_DEADLINE: Duration = Duration::from_secs(5);

/// The broker socket of a slot: `/run/nv-stx/workers/<uid>.sock`.
pub fn socket_path(slot_uid: u32) -> PathBuf {
    Path::new(WORKER_SOCKET_DIR).join(format!("{slot_uid}.sock"))
}

/// Why the launch material was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaterialError {
    /// The message is not exactly [`MATERIAL_TAG`], or it or its control data was truncated.
    Tag,
    /// Not exactly one fd was attached (every fd received is closed).
    FdCount(usize),
    /// The fd is not a regular file.
    NotAFile,
}

/// Why the launcher did not become the worker. Every variant ends the launcher; nothing is retried.
#[derive(Debug)]
pub enum UnitLaunchError {
    /// The broker socket could not be created or connected.
    Connect(io::ErrorKind),
    /// Receiving the material failed, timed out or met EOF.
    Receive(io::ErrorKind),
    /// The material was malformed.
    Material(MaterialError),
    /// The plan could not be built.
    Plan(PlanError),
    /// Applying the plan or exec failed before any report reached the broker.
    Spawn(SpawnError),
}

/// The broker side: sends the material, with `exe` attached, on an accepted connection.
pub fn send_material(conn: BorrowedFd<'_>, exe: BorrowedFd<'_>) -> io::Result<()> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut cmsg = SendAncillaryBuffer::new(&mut space);
    let fds = [exe];
    if !cmsg.push(SendAncillaryMessage::ScmRights(&fds)) {
        return Err(io::Error::other("control buffer too small"));
    }
    let n = sendmsg(
        conn,
        &[IoSlice::new(MATERIAL_TAG)],
        &mut cmsg,
        SendFlags::NOSIGNAL,
    )?;
    if n != MATERIAL_TAG.len() {
        return Err(io::Error::from(io::ErrorKind::WriteZero));
    }
    Ok(())
}

/// The launcher side: receives the material and returns the executable fd (`O_CLOEXEC`).
pub fn recv_material(conn: BorrowedFd<'_>) -> Result<OwnedFd, UnitLaunchError> {
    // room for two fds, so a second one is seen (and refused) rather than silently truncated
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
    let mut cmsg = RecvAncillaryBuffer::new(&mut space);
    let mut buf = [0u8; 64];
    let r = recvmsg(
        conn,
        &mut [IoSliceMut::new(&mut buf)],
        &mut cmsg,
        RecvFlags::CMSG_CLOEXEC,
    )
    .map_err(|e| UnitLaunchError::Receive(io::Error::from(e).kind()))?;
    let mut fds: Vec<OwnedFd> = Vec::new();
    for m in cmsg.drain() {
        if let RecvAncillaryMessage::ScmRights(rights) = m {
            fds.extend(rights);
        }
    }
    if r.bytes == 0 && fds.is_empty() {
        return Err(UnitLaunchError::Receive(io::ErrorKind::UnexpectedEof));
    }
    if r.flags.intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC)
        || buf.get(..r.bytes) != Some(MATERIAL_TAG)
    {
        return Err(UnitLaunchError::Material(MaterialError::Tag));
    }
    if fds.len() != 1 {
        return Err(UnitLaunchError::Material(MaterialError::FdCount(fds.len())));
    }
    let file = File::from(fds.remove(0));
    match file.metadata() {
        Ok(m) if m.is_file() => Ok(OwnedFd::from(file)),
        _ => Err(UnitLaunchError::Material(MaterialError::NotAFile)),
    }
}

/// Connects to the broker socket at `path` (`SOCK_SEQPACKET`, `O_CLOEXEC`).
pub fn connect(path: &Path) -> io::Result<OwnedFd> {
    let fd = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    rustix::net::connect(&fd, &SocketAddrUnix::new(path)?)?;
    Ok(fd)
}

/// The launcher after its uid check: connects to `socket`, receives the material and becomes the worker in place,
/// under `SpawnPlan::in_unit` over the production worker policy, with `libraries` as the runtime-library
/// directories, `entry` as `argv[0]` and `devnull` on fds 0-2. Returns only on failure.
pub fn launch_in_unit(
    socket: &Path,
    libraries: &[PathBuf],
    entry: &str,
    devnull: OwnedFd,
) -> UnitLaunchError {
    let conn = match connect(socket) {
        Ok(c) => c,
        Err(e) => return UnitLaunchError::Connect(e.kind()),
    };
    let timeout = |d| {
        rustix::net::sockopt::set_socket_timeout(&conn, rustix::net::sockopt::Timeout::Recv, d)
            .map_err(|e| UnitLaunchError::Receive(io::Error::from(e).kind()))
    };
    if let Err(e) = timeout(Some(MATERIAL_DEADLINE)) {
        return e;
    }
    let exe = match recv_material(conn.as_fd()) {
        Ok(f) => f,
        Err(e) => return e,
    };
    // the worker's fd 3 carries no receive timeout: its loop blocks until the broker writes or closes
    if let Err(e) = timeout(None) {
        return e;
    }
    let plan =
        match SpawnPlan::in_unit(&SandboxPolicy::for_worker(DEFAULT_LIMITS), libraries, entry) {
            Ok(p) => p,
            Err(e) => return UnitLaunchError::Plan(e),
        };
    UnitLaunchError::Spawn(exec_in_place(&plan, exe, conn, devnull))
}

// ---- The broker side (SEAM-16 §12.2 R-21, R-23): nv-stx-storage starts a worker unit and checks who connected ----

/// Starts and ends worker units: storage's `WorkerUnits` over systemd and polkit in production (SEAM-19 §3.5).
pub trait UnitControl: Send + Sync {
    /// Starts the unit of slot `uid`; returns once systemd has started its launcher.
    ///
    /// # Errors
    /// Why the unit did not start (polkit's refusal, a failed start, a timeout).
    fn start(&self, uid: u32) -> io::Result<()>;
    /// Ends the unit of slot `uid`: `SIGKILL` to all of its processes, then stop (R-04). Best effort, idempotent.
    fn end(&self, uid: u32);
}

/// Where one worker unit runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitTarget {
    /// The slot uid: the uid the peer must have, on the connection and on `HELLO`.
    pub uid: u32,
    /// The unit name the peer's cgroup must be in, `nvstx-worker@<uid>.service`.
    pub unit: String,
    /// The broker socket, `/run/nv-stx/workers/<uid>.sock` ([`socket_path`]).
    pub socket: PathBuf,
}

/// Why the peer that connected was refused (R-23). The launcher gets EOF and the unit is ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerRefusal {
    /// Its uid is not the slot's.
    Uid(u32),
    /// Its cgroup is not the slot's unit (or could not be read).
    Cgroup,
}

/// Why no worker unit was started and served.
#[derive(Debug)]
pub enum UnitStartError {
    /// The executable could not be read.
    Executable(io::ErrorKind),
    /// The executable's bytes are not the pinned release: nothing was started.
    DigestMismatch,
    /// The broker socket could not be made.
    Socket(io::ErrorKind),
    /// The unit did not start.
    Start(io::ErrorKind),
    /// No launcher connected within the deadline, or accept failed.
    Accept(io::ErrorKind),
    /// The connected peer is not the unit's launcher.
    Peer(PeerRefusal),
    /// The launch material could not be sent.
    Material(io::ErrorKind),
    /// The system random source failed (the spawn nonce).
    Entropy,
    /// The worker did not complete `HELLO`.
    Hello(StartFailure),
}

/// R-23: whether a `/proc/<pid>/cgroup` text puts the process in `unit`, a system unit placed directly under
/// slices. The text must be the one cgroup v2 line `0::<path>`; the unit must be a component of the path with only
/// `.slice` components before it, so a cgroup of the same name inside another unit's delegated tree (a user
/// manager's, say) is refused, while the unit's own delegated sub-cgroups (`Delegate=yes`) are accepted.
pub fn cgroup_in_unit(text: &str, unit: &str) -> bool {
    let mut lines = text.lines();
    let (Some(line), None) = (lines.next(), lines.next()) else {
        return false;
    };
    let Some(path) = line.strip_prefix("0::/") else {
        return false;
    };
    for c in path.split('/') {
        if c == unit {
            return true;
        }
        if !c.ends_with(".slice") {
            return false;
        }
    }
    false
}

/// A worker running in its systemd unit, with its checked session. Dropped without [`UnitWorker::end`], it ends
/// the unit, so no worker outlives its handle.
pub struct UnitWorker {
    session: BrokerSession<UnixDatagram>,
    control: Arc<dyn UnitControl>,
    uid: u32,
    pid: i32,
    digest: [u8; 32],
    next_invocation: u64,
    ended: bool,
}

impl UnitWorker {
    /// The SHA-256 of the executed bytes.
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// The worker's pid in storage's pid namespace (diagnostics only).
    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// Runs one gate hook within `deadline`.
    pub fn invoke(
        &mut self,
        hook: HookId,
        user_metadata: BTreeMap<String, String>,
        content_type: &str,
        deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        let n = self.next_invocation;
        self.next_invocation = n.saturating_add(1);
        let context = proto::InvocationContext {
            invocation_id: n.to_be_bytes().to_vec(),
            hook: 0,
            binding_set_generation: 0,
            deadline_ms: 0,
        };
        let input = proto::MetadataInput {
            user_metadata,
            content_type: content_type.to_owned(),
        };
        self.session.invoke(hook, context, input, deadline)
    }

    /// Ends the unit now (R-04: kill, then stop). Idempotent.
    pub fn end(&mut self) {
        if !self.ended {
            self.ended = true;
            self.control.end(self.uid);
        }
    }
}

impl Drop for UnitWorker {
    fn drop(&mut self) {
        self.end();
    }
}

/// Ends the unit (if started) and removes the socket when a start fails part-way.
struct StartGuard<'a> {
    control: &'a Arc<dyn UnitControl>,
    target: &'a UnitTarget,
    started: bool,
    armed: bool,
}

impl Drop for StartGuard<'_> {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.target.socket);
        if self.armed && self.started {
            self.control.end(self.target.uid);
        }
    }
}

/// Starts the worker unit of `target` and serves it the executable `exe`, whose bytes must be `pinned`:
///
/// 1. the digest is taken from the descriptor that will be sent, and checked before anything starts
///    (SEAM-16 INV-EXT-29);
/// 2. the broker socket is bound at `target.socket`, mode 0666 (storage has no `CAP_CHOWN`; the boundary is the
///    peer check, R-21), and the unit is started;
/// 3. the one accepted connection must come from `target.uid` in `target.unit`'s cgroup (R-23), otherwise it is
///    closed and the unit ended; the socket is removed as soon as it is accepted, so no second peer can connect;
/// 4. the material (the executable fd) is sent, then `LAUNCH`, and `HELLO` must carry the same pid and the slot uid.
///
/// # Errors
/// Every failure ends the unit if it was started and removes the socket.
pub fn start_in_unit(
    control: Arc<dyn UnitControl>,
    target: &UnitTarget,
    exe: &Path,
    pinned: [u8; 32],
    accept_deadline: Duration,
) -> Result<UnitWorker, UnitStartError> {
    let mut file = File::open(exe).map_err(|e| UnitStartError::Executable(e.kind()))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|e| UnitStartError::Executable(e.kind()))?;
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes);
    drop(bytes);
    let mut digest = [0u8; 32];
    digest.copy_from_slice(d.as_ref());
    if digest != pinned {
        return Err(UnitStartError::DigestMismatch);
    }
    let mut guard = StartGuard {
        control: &control,
        target,
        started: false,
        armed: true,
    };
    let sock = |e: io::Error| UnitStartError::Socket(e.kind());
    match std::fs::remove_file(&target.socket) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(sock(e)),
        _ => {}
    }
    let listener = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|e| sock(e.into()))?;
    rustix::net::bind(
        &listener,
        &SocketAddrUnix::new(&target.socket).map_err(|e| sock(e.into()))?,
    )
    .map_err(|e| sock(e.into()))?;
    std::fs::set_permissions(&target.socket, std::fs::Permissions::from_mode(0o666))
        .map_err(sock)?;
    rustix::net::listen(&listener, 1).map_err(|e| sock(e.into()))?;
    // accept honours the receive timeout: a launcher that never connects is a bounded failure
    rustix::net::sockopt::set_socket_timeout(
        &listener,
        rustix::net::sockopt::Timeout::Recv,
        Some(accept_deadline),
    )
    .map_err(|e| sock(e.into()))?;
    control
        .start(target.uid)
        .map_err(|e| UnitStartError::Start(e.kind()))?;
    guard.started = true;
    let conn = rustix::net::accept_with(&listener, SocketFlags::CLOEXEC)
        .map_err(|e| UnitStartError::Accept(io::Error::from(e).kind()))?;
    drop(listener);
    let _ = std::fs::remove_file(&target.socket);
    let cred = rustix::net::sockopt::socket_peercred(&conn)
        .map_err(|e| UnitStartError::Accept(io::Error::from(e).kind()))?;
    let (pid, uid) = (cred.pid.as_raw_nonzero().get(), cred.uid.as_raw());
    // SEAM-16 INV-EXT-59: only the unit's own launcher, as the slot uid, gets the executable
    if uid != target.uid {
        return Err(UnitStartError::Peer(PeerRefusal::Uid(uid)));
    }
    let in_unit = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .is_ok_and(|t| cgroup_in_unit(&t, &target.unit));
    if !in_unit {
        return Err(UnitStartError::Peer(PeerRefusal::Cgroup));
    }
    send_material(conn.as_fd(), file.as_fd()).map_err(|e| UnitStartError::Material(e.kind()))?;
    let mut nonce = [0u8; 32];
    aws_lc_rs::rand::fill(&mut nonce).map_err(|_| UnitStartError::Entropy)?;
    let offer = BrokerOffer {
        rpc_min: RPC_VERSION,
        rpc_max: RPC_VERSION,
        known_features: 0,
        required_features: 0,
        pinned_digest: pinned,
        launched_digest: digest,
        spawn_nonce: nonce,
    };
    // the exec is in place, so HELLO comes from the pid that connected, as the slot uid
    let peer = ExpectedPeer {
        pid,
        uid: target.uid,
    };
    let session = BrokerSession::start(UnixDatagram::from(conn), &offer, HELLO_DEADLINE, &peer)
        .map_err(UnitStartError::Hello)?;
    guard.armed = false;
    drop(guard);
    Ok(UnitWorker {
        session,
        control,
        uid: target.uid,
        pid,
        digest,
        next_invocation: 1,
        ended: false,
    })
}

#[cfg(test)]
mod tests;
