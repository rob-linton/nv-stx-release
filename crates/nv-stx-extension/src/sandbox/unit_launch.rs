//! The trusted launcher's channel to the broker (SEAM-16 §12.2 R-20 to R-23; SEAM-19 §3.4, §3.5). Safe code, on rustix.
//!
//! The broker (nv-stx-storage) listens on `/run/nv-stx/workers/<uid>.sock` (`SOCK_SEQPACKET`). systemd starts the
//! launcher as `nvstx-worker@<uid>.service` under the slot uid. The launcher connects, receives one launch-material
//! message (exactly [`MATERIAL_TAG`] and exactly one fd, the verified executable, by `SCM_RIGHTS`; no path crosses),
//! and becomes the worker in place (`spawn::exec_in_place`) with the connection on fd 3. The broker then sends
//! `LAUNCH` on the same connection, as on the local socketpair (§3.12.1), and checks the kernel-attached credentials of
//! `HELLO`. The uid check that comes before all of this (R-03 (c)) is the launcher binary's first action, not here.
//!
//! Not passed yet (recorded gaps): the package-directory fd and a scratch directory, so the worker reads only its
//! executable and the runtime libraries and writes nowhere.

use std::fs::File;
use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
    SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketAddrUnix, SocketFlags, SocketType,
    recvmsg, sendmsg,
};

use super::plan::{PlanError, SpawnPlan};
use super::policy::{DEFAULT_LIMITS, SandboxPolicy};
use super::spawn::{SpawnError, exec_in_place};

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

#[cfg(test)]
mod tests;
