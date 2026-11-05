//! The unix half of the SEAM-12 §3.4 `Binder`: steps 7-9 for a [`BindPlan::Unix`] plan, for both local transports of
//! the §3.3 registry. [`bind_unix`] opens an `AF_UNIX` stream row (0.8) and [`bind_unix_seqpacket`] a seqpacket row
//! (0x0005 `svc.supervisor`, SEAM-17 §3.21.1, SEAM-19 §3.7); their accepts build the sealed [`PeerCred`];
//! [`connect_unix_seqpacket`] is the connecting end of a seqpacket row (nv-stx-agent to a role's `svc.supervisor`),
//! which seals the listener's credential the same way. The `/etc/group` and `/etc/passwd` readers turn a SEAM-19 §3.9
//! group or account name into a gid or uid.
//!
//! Order, with nothing reachable before ownership and mode are final (nv-stx's ruling, 5 November 2026):
//! 1. the spec's mode is checked (present, no "other" bit; no group bit when no group is asked for);
//! 2. every directory from `runtime_dir` down to the socket's own is checked with `lstat`: under an unmapped view
//!    (euid == overflow) any owner is refused first; otherwise a directory, not a
//!    symlink, owned by this process's euid (SEAM-13's `proc_ids::owner_rule`) or root, and writable by neither its
//!    group nor others (`0o022` clear); the socket's own directory must be this process's;
//! 3. an existing path is judged without following it: anything but a socket inode owned by this process is refused
//!    and left untouched; a socket that accepts, or would accept once its full backlog drains (a nonblocking probe's
//!    `EAGAIN`), is a live listener and refused; only a socket whose probe gets `ECONNREFUSED` is stale and unlinked.
//!    The probe has the row's own socket type: the kernel answers a probe of the other type with `EPROTOTYPE` for a
//!    live socket and `ECONNREFUSED` for a stale one, so a stream probe would read a live seqpacket listener as an OS
//!    failure instead of in use;
//! 4. `socket(AF_UNIX, <the row's type> | SOCK_CLOEXEC)`, `bind`: `SOCK_STREAM` for a stream row, `SOCK_SEQPACKET`
//!    for a seqpacket row;
//! 5. `chownat(path, keep uid, gid, AT_SYMLINK_NOFOLLOW)` when a group is asked for; the kernel's `EPERM` (this
//!    process is not in the group) refuses, with no `CAP_CHOWN` anywhere (SEAM-19 §3.3: the agent is a supplementary
//!    member of `nvstx-admin` and `nvstx-recovery` for exactly this);
//! 6. `chmod(path, spec mode)`;
//! 7. `lstat` verify: a socket, owned by the euid, of the asked group (or unchanged), with exactly the spec's mode;
//! 8. `listen`. A connect before `listen` is refused by the kernel, so the umask-derived mode of step 4 is never
//!    reachable (std's `UnixListener::bind` binds and listens in one call and would leave that window).
//!
//! The swap race is closed by step 2: `chmod` follows a symlink, so between `bind` and `chmod` nobody but this
//! process or root may be able to replace the path or any directory above it. That needs every directory on the way
//! closed to group and other writes, not only to other writes: a group member of a `0o775` directory could swap the
//! new socket for a symlink and have `chmod` change the target. `runtime_dir` must be absolute and in plain form (no
//! `.`, `..`, repeated or trailing `/`: a trailing `/` makes `lstat` follow a final symlink); the directories above
//! it (SEAM-19's `/run`, `/`) are trusted, not checked. A failure after step 4 unlinks the socket this call created,
//! best effort: a socket left behind by a failed unlink never listens, so connects get `ECONNREFUSED` and the next
//! bind replaces it as stale. The mode check refuses looser bits only; a mode without the owner's bits (`0o060`) is
//! stricter and passes.
//!
//! One binder per path: two processes binding the same listener at once can unlink each other's socket between
//! `bind` and `listen`. The role's single instance (systemd) or its lock guarantees one binder; this function does
//! not. The mode check reads permission bits only; a POSIX ACL on the socket's directory is the directory owner's
//! (this process's or root's) to set, and none is shipped.
//!
//! A seqpacket connection ([`SeqpacketConn`]) carries one message per packet, at most [`SEQPACKET_MAX_PACKET`] bytes
//! (SEAM-17 §3.27 "Supervisor-channel message ≤ 64 KiB, one per packet"). Its `recv` asks the kernel for the packet's
//! full length (`MSG_TRUNC`), so a packet longer than the buffer or than the bound is refused, never returned short
//! (a plain `read` would cut it silently and the rest would be lost).

use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use nv_stx_errors::ErrorCode;
use nv_stx_peer_seal::{NetSeal, PeerCred};
use rustix::fs::{AtFlags, CWD, FileType, Gid, Mode};
use rustix::io::Errno;
use rustix::net::sockopt::Timeout;
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketAddrUnix, SocketFlags, SocketType};

use super::BindPlan;
use crate::error::NetError;
use crate::proc_ids;
use crate::registry::{ListenerSpec, ListenerTransport};

/// The listen backlog of a local socket. Local peers are few (nv-stxctl, the role services); a full backlog makes a
/// connect wait or fail, never queue without bound (SEAM-12 INV-NET-18).
const BACKLOG: i32 = 64;

/// The largest message a seqpacket connection sends or accepts: 64 KiB, the supervisor channel's bound (SEAM-17
/// §3.27, §3.21.1; packetization SEAM-19 §3.7).
pub const SEQPACKET_MAX_PACKET: usize = 65_536;

/// A bound, listening local socket opened by [`bind_unix`].
#[derive(Debug)]
pub struct UnixListenerHandle {
    listener: UnixListener,
    path: PathBuf,
}

impl UnixListenerHandle {
    /// The socket's path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Accepts one connection and returns it with the kernel's `SO_PEERCRED` view of the peer, sealed as
    /// [`PeerCred`] (SEAM-12 INV-NET-39).
    ///
    /// # Errors
    /// [`NetError::SocketIo`] when `accept` or `getsockopt(SO_PEERCRED)` fails; the connection is dropped, never
    /// served without a credential.
    pub fn accept(&self) -> Result<(UnixStream, PeerCred), NetError> {
        let (stream, _) = self.listener.accept().map_err(|e| io_err("accept", &e))?;
        let cred = sealed_peer(&stream)?;
        Ok((stream, cred))
    }

    /// The listener, for a caller that drives it (nonblocking mode, an event loop). Its accepted connections carry no
    /// [`PeerCred`]: use [`UnixListenerHandle::accept`] for those.
    pub fn listener(&self) -> &UnixListener {
        &self.listener
    }
}

/// A bound, listening seqpacket socket opened by [`bind_unix_seqpacket`]. Dropping it closes the listener and leaves
/// the path, which the next bind replaces as stale.
#[derive(Debug)]
pub struct SeqpacketListenerHandle {
    fd: OwnedFd,
    path: PathBuf,
}

impl SeqpacketListenerHandle {
    /// The socket's path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Accepts one connection (blocking) with the kernel's `SO_PEERCRED` view of the connecting peer, sealed in the
    /// returned [`SeqpacketConn`] (SEAM-12 INV-NET-39). The handle exposes no raw listener: every accepted seqpacket
    /// connection carries its credential.
    ///
    /// # Errors
    /// [`NetError::SocketIo`] when `accept` or `getsockopt(SO_PEERCRED)` fails; the connection is dropped, never
    /// served without a credential.
    pub fn accept(&self) -> Result<SeqpacketConn, NetError> {
        let fd = loop {
            match rustix::net::accept_with(&self.fd, SocketFlags::CLOEXEC) {
                Ok(fd) => break fd,
                Err(Errno::INTR) => {}
                Err(e) => return Err(errno("accept", e)),
            }
        };
        let peer = sealed_peer(&fd)?;
        Ok(SeqpacketConn { fd, peer })
    }
}

/// One connected seqpacket socket and the sealed credential of its peer, read once when the connection was made
/// ([`SeqpacketListenerHandle::accept`] or [`connect_unix_seqpacket`]). One message per [`SeqpacketConn::send`] and
/// per [`SeqpacketConn::recv`], each at most [`SEQPACKET_MAX_PACKET`] bytes and never empty. Blocking; the socket is
/// not exposed, so no read can bypass the length check.
#[derive(Debug)]
pub struct SeqpacketConn {
    fd: OwnedFd,
    peer: PeerCred,
}

/// Why a seqpacket [`SeqpacketConn::send`] or [`SeqpacketConn::recv`] failed.
///
/// The packet outcomes (`SendEmpty`, `SendTooLarge`, `Oversize`, `Closed`, `TimedOut`) are the session's, not a bind
/// refusal: no `NET_*` code describes them, and the protocol on top (SEAM-17 §3.21.1 supervisor channel,
/// `nv-stx-runtime::supervisor`) maps them to its own codes. [`PacketError::code`] is therefore `None` for them and
/// the registered `NET_*` code only for [`PacketError::Socket`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PacketError {
    /// `send` was given an empty message; nothing was sent. A zero-length packet reads as a close at the peer.
    SendEmpty,
    /// `send` was given more than [`SEQPACKET_MAX_PACKET`] bytes (or the kernel refused the size, `EMSGSIZE`);
    /// nothing was sent.
    SendTooLarge {
        /// The message's length.
        len: usize,
    },
    /// A received packet was longer than the buffer or than [`SEQPACKET_MAX_PACKET`]. The kernel consumed it, so the
    /// session has lost a message: the caller ends the session. Never returned as a short read.
    Oversize {
        /// The packet's full length, as the kernel reported it.
        len: usize,
    },
    /// The peer closed the connection (a zero-length receive, `EPIPE` or `ECONNRESET`).
    Closed,
    /// The timeout set by [`SeqpacketConn::set_timeout`] passed with nothing sent or received.
    TimedOut,
    /// An OS call failed ([`NetError::SocketIo`]).
    Socket(NetError),
}

impl PacketError {
    /// The registered SEAM-20 code: the `NET_*` code of a [`PacketError::Socket`]; `None` for a packet outcome, which
    /// the consuming protocol maps (see the type's documentation).
    pub fn code(self) -> Option<ErrorCode> {
        match self {
            PacketError::Socket(e) => Some(e.code()),
            PacketError::SendEmpty
            | PacketError::SendTooLarge { .. }
            | PacketError::Oversize { .. }
            | PacketError::Closed
            | PacketError::TimedOut => None,
        }
    }
}

impl SeqpacketConn {
    /// The peer's credential, as the kernel reported it when the connection was made: for an accepted connection the
    /// process that connected, for [`connect_unix_seqpacket`] the process that called `listen` on the socket.
    pub fn peer(&self) -> &PeerCred {
        &self.peer
    }

    /// Sets the send and receive timeouts (`SO_SNDTIMEO`, `SO_RCVTIMEO`); `None` blocks without limit. A timeout
    /// that passes is [`PacketError::TimedOut`].
    ///
    /// # Errors
    /// [`NetError::SocketIo`] when the kernel refuses the value; `Some(Duration::ZERO)` is refused (zero is the
    /// kernel's "no limit").
    pub fn set_timeout(&self, timeout: Option<Duration>) -> Result<(), NetError> {
        rustix::net::sockopt::set_socket_timeout(&self.fd, Timeout::Recv, timeout)
            .map_err(|e| errno("SO_RCVTIMEO", e))?;
        rustix::net::sockopt::set_socket_timeout(&self.fd, Timeout::Send, timeout)
            .map_err(|e| errno("SO_SNDTIMEO", e))
    }

    /// Sends `msg` as one packet. A seqpacket send delivers all of it or nothing.
    ///
    /// # Errors
    /// [`PacketError::SendEmpty`] and [`PacketError::SendTooLarge`] before anything is sent; [`PacketError::Closed`]
    /// when the peer is gone (`EPIPE`, `ECONNRESET`; no `SIGPIPE`); [`PacketError::TimedOut`];
    /// [`PacketError::Socket`] for any other OS failure, or a send the kernel reports as partial.
    pub fn send(&self, msg: &[u8]) -> Result<(), PacketError> {
        if msg.is_empty() {
            return Err(PacketError::SendEmpty);
        }
        if msg.len() > SEQPACKET_MAX_PACKET {
            return Err(PacketError::SendTooLarge { len: msg.len() });
        }
        loop {
            match rustix::net::send(&self.fd, msg, SendFlags::NOSIGNAL) {
                Ok(n) if n == msg.len() => return Ok(()),
                Ok(_) => {
                    return Err(PacketError::Socket(NetError::SocketIo {
                        op: "send partial",
                        errno: 0,
                    }));
                }
                Err(Errno::INTR) => {}
                Err(Errno::PIPE | Errno::CONNRESET) => return Err(PacketError::Closed),
                Err(Errno::AGAIN) => return Err(PacketError::TimedOut),
                Err(Errno::MSGSIZE) => return Err(PacketError::SendTooLarge { len: msg.len() }),
                Err(e) => return Err(PacketError::Socket(errno("send", e))),
            }
        }
    }

    /// Receives one packet into `buf` and returns its length.
    ///
    /// # Errors
    /// [`PacketError::Oversize`] when the packet is longer than `buf` or than [`SEQPACKET_MAX_PACKET`] (the packet is
    /// gone: end the session); [`PacketError::Closed`] when the peer closed (a zero-length packet reads as a close,
    /// which is why [`SeqpacketConn::send`] refuses one); [`PacketError::TimedOut`]; [`PacketError::Socket`] for any
    /// other OS failure.
    pub fn recv(&self, buf: &mut [u8]) -> Result<usize, PacketError> {
        let cap = buf.len();
        loop {
            // MSG_TRUNC: the kernel returns the packet's full length even when it is longer than the buffer, so an
            // oversize packet is seen and refused instead of read short
            match rustix::net::recv(&self.fd, &mut *buf, RecvFlags::TRUNC) {
                Ok((_, full)) if full > cap || full > SEQPACKET_MAX_PACKET => {
                    return Err(PacketError::Oversize { len: full });
                }
                Ok((_, 0)) => return Err(PacketError::Closed),
                // `got` is the count rustix wrote into `buf`: min(buffer, packet), here the whole packet
                Ok((got, _)) => return Ok(got),
                Err(Errno::INTR) => {}
                Err(Errno::CONNRESET) => return Err(PacketError::Closed),
                Err(Errno::AGAIN) => return Err(PacketError::TimedOut),
                Err(e) => return Err(PacketError::Socket(errno("recv", e))),
            }
        }
    }
}

/// Connects to the seqpacket listener at `path` (blocking; a full backlog makes it wait) and seals the listener's
/// `SO_PEERCRED` in the returned [`SeqpacketConn`] (SEAM-12 INV-NET-39), exactly as an accept does: the caller checks
/// the peer's uid before it sends anything that matters (SEAM-19 §3.7: the agent expects the role account). The path
/// is not judged here: the peer credential is the check.
///
/// # Errors
/// - [`NetError::SocketPathUnsafe`]: `path` is relative or not in plain form (a `.` or `..` component, a repeated or
///   trailing `/`);
/// - [`NetError::SocketIo`]: the path is too long, or `socket`, `connect` (no such path, not a socket, a stale
///   socket, a listener of another type: `ENOENT`, `ECONNREFUSED`, `EPROTOTYPE`) or `getsockopt(SO_PEERCRED)` failed.
///   Nothing is connected then.
pub fn connect_unix_seqpacket(path: &Path) -> Result<SeqpacketConn, NetError> {
    if !runtime_dir_is_plain(path) {
        return Err(NetError::SocketPathUnsafe);
    }
    let addr = SocketAddrUnix::new(path).map_err(|e| errno("sockaddr", e))?;
    let fd = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|e| errno("socket", e))?;
    rustix::net::connect(&fd, &addr).map_err(|e| errno("connect", e))?;
    let peer = sealed_peer(&fd)?;
    Ok(SeqpacketConn { fd, peer })
}

/// The kernel's `SO_PEERCRED` answer for one connected socket, sealed. The only place this crate builds a
/// [`PeerCred`]: after `accept` (stream or seqpacket) or after a seqpacket `connect`.
fn sealed_peer(fd: impl AsFd) -> Result<PeerCred, NetError> {
    // HYPOTHESIS (not reproduced; a SEAM-12 §3.19 limit; owed by their owners: the no-PrivatePIDs rule of the
    // deployment seam 19, the pin note of seam 01, the receiver rule of seam 16): rustix 1.1.5's socket_peercred is
    // getsockopt::<UCred> ending in `value.assume_init()` (src/backend/linux_raw/net/sockopt.rs:61, :892-894), and
    // UCred.pid is `Pid(NonZeroI32)` (src/net/types.rs:2095, src/pid.rs:19). A peer whose pid the kernel reports as
    // 0 (outside this process's pid namespace) would be undefined behaviour there. Every bind_unix, bind_unix_seqpacket
    // and connect_unix_seqpacket caller runs in the host pid namespace until tested; reproducing needs `unshare -p`
    // (privileged).
    let c = rustix::net::sockopt::socket_peercred(fd).map_err(|e| errno("SO_PEERCRED", e))?;
    // SEAM-12 INV-NET-39: the sealed credential is built only here, from the kernel's answer for this connection
    Ok(PeerCred::from_socket_peer(
        NetSeal::new(),
        c.uid.as_raw(),
        c.gid.as_raw(),
        c.pid.as_raw_nonzero().get(),
    ))
}

fn errno(op: &'static str, e: Errno) -> NetError {
    NetError::SocketIo {
        op,
        errno: e.raw_os_error(),
    }
}

fn io_err(op: &'static str, e: &std::io::Error) -> NetError {
    NetError::SocketIo {
        op,
        errno: e.raw_os_error().unwrap_or(0),
    }
}

/// The permission bits of a mode.
const PERM: u32 = 0o7777;

/// Opens `spec`'s local stream socket from its `plan` under `runtime_dir` (SEAM-19's `/run/nv-stx`), owned by this
/// process, with group `group` (the gid of the socket's SEAM-19 §3.9 group, from [`read_group_gid`]) or, with `None`,
/// the process's own group, and the spec's mode. See the module documentation for the order.
///
/// # Errors
/// - [`NetError::SocketModeInvalid`]: the spec has no mode, a mode with an "other" bit or outside `0o777`, or a group
///   bit with `group == None`; `group` is `Some(u32::MAX)`; or the plan is not `Unix`, or `spec` is not a unix-stream
///   listener (a seqpacket row binds through [`bind_unix_seqpacket`]);
/// - [`NetError::SocketPathUnsafe`]: the plan's path is absolute, empty, has a `.` or `..`, or a repeated or trailing
///   `/`; `runtime_dir` is relative or not in plain form (a `.` or `..` component, a repeated or trailing `/`);
///   `runtime_dir` or a directory under it on the way is missing, a symlink, not a directory, owned by neither this
///   process nor root, or writable by its group or others; the socket's own directory is not this process's; or the
///   path holds anything but a socket (left untouched);
/// - [`NetError::SocketInUse`]: a socket at the path still accepts connections, or `bind` found the path taken
///   (`EADDRINUSE`, a race with another binder since step 3) (`NET_BIND_PORT_IN_USE`);
/// - [`NetError::SocketGroupDenied`]: the kernel refused the group (`EPERM`: this process is not a member);
/// - [`NetError::SocketVerifyFailed`]: the socket's owner, group, type or mode after `chmod` is not the one asked for;
/// - [`NetError::SocketIo`]: an OS call failed, or this process's uids could not be read.
pub fn bind_unix(
    spec: &ListenerSpec,
    plan: &BindPlan,
    runtime_dir: &Path,
    group: Option<u32>,
) -> Result<UnixListenerHandle, NetError> {
    let (fd, path) = bind_local(
        spec,
        plan,
        runtime_dir,
        group,
        ListenerTransport::UnixStream,
    )?;
    Ok(UnixListenerHandle {
        listener: UnixListener::from(fd),
        path,
    })
}

/// Opens `spec`'s local seqpacket socket (SEAM-12 0x0005 `svc.supervisor`: the role binds, nv-stx-agent connects
/// with [`connect_unix_seqpacket`]) with the same steps, checks and errors as [`bind_unix`]; the stale-socket probe
/// and the socket are `SOCK_SEQPACKET`. Accepted connections are [`SeqpacketConn`]s.
///
/// # Errors
/// As [`bind_unix`], with [`NetError::SocketModeInvalid`] also when `spec` is not a unix-seqpacket listener.
pub fn bind_unix_seqpacket(
    spec: &ListenerSpec,
    plan: &BindPlan,
    runtime_dir: &Path,
    group: Option<u32>,
) -> Result<SeqpacketListenerHandle, NetError> {
    let (fd, path) = bind_local(
        spec,
        plan,
        runtime_dir,
        group,
        ListenerTransport::UnixSeqpacket,
    )?;
    Ok(SeqpacketListenerHandle { fd, path })
}

/// The socket type of a local transport; any other transport has no unix socket.
fn socket_type(t: ListenerTransport) -> Result<SocketType, NetError> {
    match t {
        ListenerTransport::UnixStream => Ok(SocketType::STREAM),
        ListenerTransport::UnixSeqpacket => Ok(SocketType::SEQPACKET),
        _ => Err(NetError::SocketModeInvalid),
    }
}

/// Steps 1-8 for a spec whose transport must be `want`; the socket type of steps 3 and 4 follows it.
fn bind_local(
    spec: &ListenerSpec,
    plan: &BindPlan,
    runtime_dir: &Path,
    group: Option<u32>,
    want: ListenerTransport,
) -> Result<(OwnedFd, PathBuf), NetError> {
    let BindPlan::Unix { path: rel } = plan else {
        return Err(NetError::SocketModeInvalid);
    };
    // one entry point per transport: a stream row never binds a seqpacket socket or the reverse. storage.rpc.local
    // (0x0021, seqpacket) keeps its own binder (nv_stx_transport::local_ipc::seqpacket) until it adopts this one
    if spec.transport != want {
        return Err(NetError::SocketModeInvalid);
    }
    let ty = socket_type(want)?;
    // Step 1. SEAM-12 INV-NET-40: the registry's mode or nothing; never an "other" bit, never a group bit for a socket
    // that keeps the process's own group
    let mode = spec.socket_mode.ok_or(NetError::SocketModeInvalid)?;
    if mode & !0o777 != 0 || mode & 0o007 != 0 || (group.is_none() && mode & 0o070 != 0) {
        return Err(NetError::SocketModeInvalid);
    }
    // gid 4294967295 is chown's "leave unchanged" (and rustix's Gid refuses it with a panic): never a group
    if group == Some(u32::MAX) {
        return Err(NetError::SocketModeInvalid);
    }
    let rel = Path::new(rel);
    // plain form, as runtime_dir: `components()` would silently drop a `.`, a repeated or a trailing `/`
    if rel.as_os_str().is_empty()
        || !rel.components().all(|c| matches!(c, Component::Normal(_)))
        || rel.components().collect::<PathBuf>().as_os_str() != rel.as_os_str()
    {
        return Err(NetError::SocketPathUnsafe);
    }
    if !runtime_dir_is_plain(runtime_dir) {
        return Err(NetError::SocketPathUnsafe);
    }
    let path = runtime_dir.join(rel);
    let ids = proc_ids::current().map_err(|_| NetError::SocketIo {
        op: "proc_ids",
        errno: 0,
    })?;
    // Step 2. SEAM-12 INV-NET-40: runtime_dir and every directory under it on the way to the socket are closed to
    // group and other writes and owned by us or root, and the socket's own directory is ours: nobody else can swap
    // the path between bind and chmod
    let parents: Vec<Component<'_>> = rel
        .parent()
        .map(|p| p.components().collect())
        .unwrap_or_default();
    let mut dir = runtime_dir.to_path_buf();
    check_dir(&dir, ids, parents.is_empty())?;
    let last = parents.len().checked_sub(1);
    for (i, c) in parents.iter().enumerate() {
        dir.push(c);
        check_dir(&dir, ids, Some(i) == last)?;
    }
    let addr = SocketAddrUnix::new(&path).map_err(|e| errno("sockaddr", e))?;
    // Step 3. an existing path: lstat first (connect would follow a symlink), probe only a socket inode, unlink only
    // on ECONNREFUSED
    match rustix::fs::lstat(&path) {
        Ok(st) => {
            existing_verdict(FileType::from_raw_mode(st.st_mode), st.st_uid, ids)?;
            // nonblocking, so a live listener with a full backlog answers EAGAIN instead of hanging the binder; the
            // row's own type, so a live listener answers as one (another type gets EPROTOTYPE, an OS failure here)
            let probe = rustix::net::socket_with(
                AddressFamily::UNIX,
                ty,
                SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
                None,
            )
            .map_err(|e| errno("socket", e))?;
            match rustix::net::connect(&probe, &addr) {
                Ok(()) | Err(Errno::AGAIN) | Err(Errno::INPROGRESS) => {
                    return Err(NetError::SocketInUse);
                }
                Err(Errno::CONNREFUSED) => {
                    rustix::fs::unlink(&path).map_err(|e| errno("unlink", e))?;
                }
                Err(e) => return Err(errno("probe", e)),
            }
        }
        Err(Errno::NOENT) => {}
        Err(e) => return Err(errno("lstat", e)),
    }
    // Step 4
    let fd = rustix::net::socket_with(AddressFamily::UNIX, ty, SocketFlags::CLOEXEC, None)
        .map_err(|e| errno("socket", e))?;
    // another binder that won the race between step 3 and here holds the path: in use, not an OS failure. The kernel
    // answers EADDRINUSE for any inode at the path, so a non-socket appearing in the same window reads as in use too;
    // that fails closed, unlinks nothing, and only this euid or root can write there (step 2). Untested: the window
    // cannot be hit deterministically without privilege.
    rustix::net::bind(&fd, &addr).map_err(|e| {
        if e == Errno::ADDRINUSE {
            NetError::SocketInUse
        } else {
            errno("bind", e)
        }
    })?;
    // Steps 5-7 on the path this call created; any failure removes it before returning
    let finish = || -> Result<(), NetError> {
        if let Some(g) = group {
            // SEAM-12 INV-NET-40: the kernel is the membership oracle; EPERM means this process is not in the group
            rustix::fs::chownat(
                CWD,
                &path,
                None,
                Some(Gid::from_raw(g)),
                AtFlags::SYMLINK_NOFOLLOW,
            )
            .map_err(|e| {
                if e == Errno::PERM {
                    NetError::SocketGroupDenied
                } else {
                    errno("chown", e)
                }
            })?;
        }
        rustix::fs::chmod(&path, Mode::from_raw_mode(mode)).map_err(|e| errno("chmod", e))?;
        let s = rustix::fs::lstat(&path).map_err(|e| errno("lstat", e))?;
        verify_verdict(
            FileType::from_raw_mode(s.st_mode),
            (s.st_uid, s.st_gid, s.st_mode),
            ids,
            group,
            mode,
        )
    };
    if let Err(e) = finish() {
        let _ = rustix::fs::unlink(&path);
        return Err(e);
    }
    // Step 8: only now can a peer connect
    if let Err(e) = rustix::net::listen(&fd, BACKLOG) {
        let _ = rustix::fs::unlink(&path);
        return Err(errno("listen", e));
    }
    Ok((fd, path))
}

/// Step 2 for one directory: `lstat`ed (a symlink is not a directory), owned by this process or, above the socket's
/// own directory, by root, and closed to group and other writes. A path that does not resolve to a directory is
/// unsafe; any other `lstat` failure is an OS failure (`NET_BIND_SOCKET_FAILED`).
fn check_dir(dir: &Path, ids: proc_ids::ProcessIds, socket_dir: bool) -> Result<(), NetError> {
    let d = rustix::fs::lstat(dir).map_err(|e| match e {
        Errno::NOENT | Errno::NOTDIR | Errno::LOOP | Errno::ACCESS => NetError::SocketPathUnsafe,
        e => errno("lstat dir", e),
    })?;
    dir_verdict(
        FileType::from_raw_mode(d.st_mode),
        d.st_uid,
        d.st_mode,
        ids,
        socket_dir,
    )
}

/// `runtime_dir` is absolute and in plain form: no `.` or `..` component and no repeated or trailing `/`. A trailing
/// `/` (or a `/.`) makes `lstat` follow a final symlink, and a `..` resolves through the directory before it, so
/// step 2's "not a symlink" would not hold for the path as written.
pub(super) fn runtime_dir_is_plain(dir: &Path) -> bool {
    dir.is_absolute()
        && !dir.components().any(|c| c == Component::ParentDir)
        && dir.components().collect::<PathBuf>().as_os_str() == dir.as_os_str()
}

/// Step 2's decision on one directory's `lstat` answer (`kind`, `owner`, `st_mode`). Pure, so that every branch has
/// a table test (CT-NET-48), including the root-owned ancestor no unprivileged bind can set up portably.
pub(super) fn dir_verdict(
    kind: FileType,
    owner: u32,
    st_mode: u32,
    ids: proc_ids::ProcessIds,
    socket_dir: bool,
) -> Result<(), NetError> {
    let rule = proc_ids::owner_rule(owner, ids);
    // SEAM-13 INV-ID-58: an unmapped view (euid == overflow) owns nothing, so it is refused first, whatever the owner
    // (a root-owned ancestor included), not only at the socket's own directory
    if rule == Err(proc_ids::OwnerRefusal::Unmapped) {
        return Err(NetError::SocketPathUnsafe);
    }
    let ours = rule.is_ok();
    if kind != FileType::Directory || !(ours || (!socket_dir && owner == 0)) || st_mode & 0o022 != 0
    {
        return Err(NetError::SocketPathUnsafe);
    }
    Ok(())
}

/// Step 3's decision on an inode already at the socket path: a socket owned by this process may be probed (§3.4:
/// "owned by the service user"); anything else is refused and left untouched.
pub(super) fn existing_verdict(
    kind: FileType,
    owner: u32,
    ids: proc_ids::ProcessIds,
) -> Result<(), NetError> {
    if kind != FileType::Socket || proc_ids::owner_rule(owner, ids).is_err() {
        return Err(NetError::SocketPathUnsafe);
    }
    Ok(())
}

/// Step 7's decision on the new socket's `lstat` answer (`kind`; `(owner, gid, st_mode)`): a socket, owned by this
/// process, of the asked group (any group with `None`), with exactly the asked permission bits.
pub(super) fn verify_verdict(
    kind: FileType,
    (owner, gid, st_mode): (u32, u32, u32),
    ids: proc_ids::ProcessIds,
    group: Option<u32>,
    mode: u32,
) -> Result<(), NetError> {
    let group_ok = group.is_none_or(|g| gid == g);
    if kind != FileType::Socket
        || proc_ids::owner_rule(owner, ids).is_err()
        || !group_ok
        || st_mode & PERM != mode
    {
        return Err(NetError::SocketVerifyFailed);
    }
    Ok(())
}

/// A decimal `u32` field of a passwd or group line: digits only (no sign, no space), not empty.
fn decimal_u32(field: &str) -> Option<u32> {
    if field.is_empty() || !field.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    field.parse().ok()
}

/// The gid of group `name` in `etc_group`, the text of `/etc/group` (SEAM-19 §3.3 declares the groups through
/// `sysusers.d`; no NSS: a local socket's group is a local group).
///
/// # Errors
/// [`NetError::GroupUnresolved`] when any line is malformed (not four `:` fields, an empty name, a gid that is not a
/// decimal `u32`), when `name` is absent or listed twice, or when its gid is 0 (no nv-stx socket belongs to root's
/// group) or 4294967295 (`chown`'s "unchanged"). Fails closed: a file it cannot read whole is not trusted for any name.
pub fn group_gid(etc_group: &str, name: &str) -> Result<u32, NetError> {
    if name.is_empty() {
        return Err(NetError::GroupUnresolved);
    }
    let mut found = None;
    for line in etc_group.lines() {
        if line.is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split(':').collect();
        let [n, _, gid, _] = f.as_slice() else {
            return Err(NetError::GroupUnresolved);
        };
        if n.is_empty() {
            return Err(NetError::GroupUnresolved);
        }
        let g = decimal_u32(gid).ok_or(NetError::GroupUnresolved)?;
        if *n == name {
            if found.is_some() {
                return Err(NetError::GroupUnresolved);
            }
            found = Some(g);
        }
    }
    // u32::MAX is chown's "leave unchanged", never a group
    match found {
        Some(0 | u32::MAX) | None => Err(NetError::GroupUnresolved),
        Some(g) => Ok(g),
    }
}

/// [`group_gid`] over this host's `/etc/group`.
///
/// # Errors
/// [`NetError::GroupUnresolved`] when the file cannot be read or [`group_gid`] refuses.
pub fn read_group_gid(name: &str) -> Result<u32, NetError> {
    let text = std::fs::read_to_string("/etc/group").map_err(|_| NetError::GroupUnresolved)?;
    group_gid(&text, name)
}

/// The uid of account `name` in `etc_passwd`, the text of `/etc/passwd`: the expected peer uid of a local socket
/// (SEAM-19 §3.7: a role expects `nvstx-agent`, the agent expects the role's account; the accounts are SEAM-19 §3.9's,
/// declared through `sysusers.d`; no NSS: a service account is a local account).
///
/// # Errors
/// [`NetError::UserUnresolved`] when any line is malformed (not seven `:` fields, an empty name, a uid or gid that is
/// not a decimal `u32`), when `name` is absent or listed twice, or when its uid is 0 (no nv-stx peer is root) or
/// 4294967295 (the kernel's "no uid"). Fails closed: a file it cannot read whole is not trusted for any name.
pub fn user_uid(etc_passwd: &str, name: &str) -> Result<u32, NetError> {
    if name.is_empty() {
        return Err(NetError::UserUnresolved);
    }
    let mut found = None;
    for line in etc_passwd.lines() {
        if line.is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split(':').collect();
        let [n, _, uid, gid, _, _, _] = f.as_slice() else {
            return Err(NetError::UserUnresolved);
        };
        if n.is_empty() || decimal_u32(gid).is_none() {
            return Err(NetError::UserUnresolved);
        }
        let u = decimal_u32(uid).ok_or(NetError::UserUnresolved)?;
        if *n == name {
            if found.is_some() {
                return Err(NetError::UserUnresolved);
            }
            found = Some(u);
        }
    }
    match found {
        Some(0 | u32::MAX) | None => Err(NetError::UserUnresolved),
        Some(u) => Ok(u),
    }
}

/// [`user_uid`] over this host's `/etc/passwd`.
///
/// # Errors
/// [`NetError::UserUnresolved`] when the file cannot be read or [`user_uid`] refuses.
pub fn read_user_uid(name: &str) -> Result<u32, NetError> {
    let text = std::fs::read_to_string("/etc/passwd").map_err(|_| NetError::UserUnresolved)?;
    user_uid(&text, name)
}
