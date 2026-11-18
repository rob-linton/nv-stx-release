//! The unix half of the SEAM-12 §3.4 `Binder` (0.8): steps 7-9 for a [`BindPlan::Unix`] plan, the accept that builds
//! the sealed [`PeerCred`], and the `/etc/group` reader that turns a SEAM-19 §3.9 group name into a gid.
//!
//! Order, with nothing reachable before ownership and mode are final (nv-stx's ruling, 5 November 2026):
//! 0. the plan's path is resolved: a per-role row's `<role>` component (0x0005 `svc.supervisor`) becomes the process's
//!    own role token in the seqpacket half ([`bind_unix_seqpacket`]'s `role`; a role that is no role service is
//!    [`NetError::SocketRoleUnknown`]); any other `<`/`>` component, and `<role>` in the stream half, is unsafe;
//! 1. the spec's mode is checked (present, no "other" bit; no group bit when no group is asked for);
//! 2. every directory from `runtime_dir` down to the socket's own is checked with `lstat`: under an unmapped view
//!    (euid == overflow) any owner is refused first; otherwise a directory, not a
//!    symlink, owned by this process's euid (SEAM-13's `proc_ids::owner_rule`) or root, and writable by neither its
//!    group nor others (`0o022` clear); the socket's own directory must be this process's;
//! 3. an existing path is judged without following it: anything but a socket inode owned by this process is refused
//!    and left untouched; a socket that accepts, or would accept once its full backlog drains (a nonblocking probe's
//!    `EAGAIN`), is a live listener and refused, and so is a socket of the other type still bound there (the probe's
//!    `EPROTOTYPE`: the kernel answers it only for a bound socket); only a socket whose probe gets `ECONNREFUSED` is
//!    stale and unlinked;
//! 4. `socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC)` for a `UnixStream` row ([`bind_unix`]) or
//!    `socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC)` for a `UnixSeqpacket` row ([`bind_unix_seqpacket`]), `bind`;
//! 5. `chownat(path, keep uid, gid, AT_SYMLINK_NOFOLLOW)` when a group is asked for; the kernel's `EPERM` (this
//!    process is not in the group) or `EINVAL` (the gid is not mapped into this user namespace) refuses, with no `CAP_CHOWN` anywhere (SEAM-19 §3.3: the agent is a supplementary
//!    member of `nvstx-admin` and `nvstx-recovery` for exactly this);
//! 6. `chmod(path, spec mode)`;
//! 7. `lstat` verify: a socket, owned by the euid, of the asked group (or unchanged), with exactly the spec's mode;
//!    and the bound socket's `SO_TYPE` is the row's (`lstat` reports only "a socket", never stream or seqpacket);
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

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};

use nv_stx_peer_seal::{NetSeal, PeerCred};
use rustix::fs::{AtFlags, CWD, FileType, Gid, Mode};
use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};

use super::BindPlan;
use crate::error::NetError;
use crate::proc_ids;
use crate::registry::{ListenerSpec, ListenerTransport, ROLE_PLACEHOLDER, role_service_token};
use nv_stx_types::topology::ServiceRole;

/// The listen backlog of a local socket. Local peers are few (nv-stxctl, the role services); a full backlog makes a
/// connect wait or fail, never queue without bound (SEAM-12 INV-NET-18).
const BACKLOG: i32 = 64;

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
    /// [`PeerCred`] (SEAM-12 INV-NET-39): the only place a `PeerCred` is built.
    ///
    /// # Errors
    /// [`NetError::SocketIo`] when `accept` or `getsockopt(SO_PEERCRED)` fails; the connection is dropped, never
    /// served without a credential.
    pub fn accept(&self) -> Result<(UnixStream, PeerCred), NetError> {
        let (stream, _) = self.listener.accept().map_err(|e| io_err("accept", &e))?;
        let cred = seal_peer(stream.as_fd())?;
        Ok((stream, cred))
    }

    /// The listener, for a caller that drives it (nonblocking mode, an event loop). Its accepted connections carry no
    /// [`PeerCred`]: use [`UnixListenerHandle::accept`] for those.
    pub fn listener(&self) -> &UnixListener {
        &self.listener
    }
}

/// A bound, listening `SOCK_SEQPACKET` local socket opened by [`bind_unix_seqpacket`] (for example SEAM-12 0x0005
/// `svc.supervisor`: one message per packet, boundaries kept by the kernel). Its own type, never a mode of
/// [`UnixListenerHandle`]: no stream API reaches a seqpacket socket.
#[derive(Debug)]
pub struct UnixSeqpacketListener {
    listener: OwnedFd,
    path: PathBuf,
}

impl UnixSeqpacketListener {
    /// The socket's path (the resolved one, for a per-role row).
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Accepts one connection (`SOCK_CLOEXEC`, blocking unless the listener was made nonblocking) and returns it with
    /// the kernel's `SO_PEERCRED` view of the peer, sealed as [`PeerCred`] (SEAM-12 INV-NET-39), as
    /// [`UnixListenerHandle::accept`] does for a stream.
    ///
    /// # Errors
    /// [`NetError::SocketIo`] when `accept` or `getsockopt(SO_PEERCRED)` fails; the connection is dropped, never
    /// served without a credential.
    pub fn accept(&self) -> Result<(UnixSeqpacketConn, PeerCred), NetError> {
        let fd = rustix::net::accept_with(&self.listener, SocketFlags::CLOEXEC)
            .map_err(|e| errno("accept", e))?;
        let cred = seal_peer(fd.as_fd())?;
        Ok((UnixSeqpacketConn { fd }, cred))
    }

    /// The listener's descriptor, for a caller that drives it (nonblocking mode, an event loop). Connections it
    /// accepts itself carry no [`PeerCred`]: use [`UnixSeqpacketListener::accept`] for those.
    pub fn listener(&self) -> BorrowedFd<'_> {
        self.listener.as_fd()
    }
}

/// One accepted `SOCK_SEQPACKET` connection: every [`send`](UnixSeqpacketConn::send) is one packet and every
/// [`recv`](UnixSeqpacketConn::recv) reads exactly one.
#[derive(Debug)]
pub struct UnixSeqpacketConn {
    fd: OwnedFd,
}

impl UnixSeqpacketConn {
    /// Sends `msg` as one packet (`MSG_NOSIGNAL`: a closed peer is an `EPIPE` error, never a `SIGPIPE`). The kernel
    /// sends a seqpacket message whole or not at all.
    ///
    /// # Errors
    /// The OS error (`EMSGSIZE` above the socket's send buffer, `EPIPE` after the peer closed, `EAGAIN` when
    /// nonblocking and full), or `WriteZero` should the kernel ever report a partial send.
    pub fn send(&self, msg: &[u8]) -> std::io::Result<()> {
        let n = rustix::net::send(&self.fd, msg, rustix::net::SendFlags::NOSIGNAL)?;
        if n != msg.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "partial seqpacket send",
            ));
        }
        Ok(())
    }

    /// Receives one packet into `buf` and returns its length; 0 once the peer has closed (or for an empty packet).
    /// A packet longer than `buf` is never returned cut short: it is an `InvalidData` error (the kernel discards the
    /// rest of a seqpacket message, so the connection should be closed).
    ///
    /// # Errors
    /// The OS error, or `InvalidData` for a packet longer than `buf`.
    pub fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        let cap = buf.len();
        // MSG_TRUNC makes the kernel report the packet's real length, so a short buffer is seen, never a silent cut
        let (n, full) = rustix::net::recv(&self.fd, buf, rustix::net::RecvFlags::TRUNC)?;
        if full > cap {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("seqpacket message of {full} bytes exceeds the {cap}-byte buffer"),
            ));
        }
        Ok(n)
    }

    /// The kernel's sealed `SO_PEERCRED` view of this connection's peer. On a connection [`connect_unix_seqpacket`]
    /// dialled it names the process that bound and listens on the socket, so a dialler can judge who it is talking to
    /// before it writes a byte (the agent's officer unseal-share end requires the KMS unit account, WP-D3-14 task 5).
    ///
    /// # Errors
    /// [`NetError::SocketIo`] when `getsockopt(SO_PEERCRED)` fails.
    pub fn peer(&self) -> Result<PeerCred, NetError> {
        seal_peer(self.fd.as_fd())
    }
}

impl AsFd for UnixSeqpacketConn {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

/// Dials the `SOCK_SEQPACKET` socket at `path` (`SOCK_CLOEXEC`, blocking) with `timeout` on every later send and
/// receive: the agent's end of a role's `svc.supervisor` (SEAM-12 0x0005; the role binds and the agent connects,
/// OD-NET-21). A zero `timeout` is refused (it would mean "no timeout" to the kernel). The peer is not judged here: the
/// caller's launch proof (SEAM-17 §3.21.1 `HelloAck.instance_token`) decides whether it is the current role.
///
/// # Errors
/// [`NetError::SocketIo`] when `socket`, `connect` or a timeout option fails, or `timeout` is zero.
pub fn connect_unix_seqpacket(
    path: &Path,
    timeout: std::time::Duration,
) -> Result<UnixSeqpacketConn, NetError> {
    if timeout.is_zero() {
        return Err(NetError::SocketIo {
            op: "SO_RCVTIMEO",
            errno: Errno::INVAL.raw_os_error(),
        });
    }
    let fd = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|e| errno("socket", e))?;
    let addr = SocketAddrUnix::new(path).map_err(|e| errno("connect", e))?;
    rustix::net::connect(&fd, &addr).map_err(|e| errno("connect", e))?;
    for (op, which) in [
        ("SO_RCVTIMEO", rustix::net::sockopt::Timeout::Recv),
        ("SO_SNDTIMEO", rustix::net::sockopt::Timeout::Send),
    ] {
        rustix::net::sockopt::set_socket_timeout(&fd, which, Some(timeout))
            .map_err(|e| errno(op, e))?;
    }
    Ok(UnixSeqpacketConn { fd })
}

/// The kernel's `SO_PEERCRED` answer for one accepted connection, sealed: the only place a [`PeerCred`] is built.
fn seal_peer(conn: BorrowedFd<'_>) -> Result<PeerCred, NetError> {
    // HYPOTHESIS (not reproduced; a SEAM-12 §3.19 limit; owed by their owners: the no-PrivatePIDs rule of the
    // deployment seam 19, the pin note of seam 01, the receiver rule of seam 16): rustix 1.1.5's socket_peercred is
    // getsockopt::<UCred> ending in `value.assume_init()` (src/backend/linux_raw/net/sockopt.rs:61, :892-894), and
    // UCred.pid is `Pid(NonZeroI32)` (src/net/types.rs:2095, src/pid.rs:19). A peer whose pid the kernel reports as
    // 0 (outside this process's pid namespace) would be undefined behaviour there. Every bind_unix and
    // bind_unix_seqpacket caller runs in the host pid namespace until tested; reproducing needs `unshare -p`
    // (privileged).
    let c = rustix::net::sockopt::socket_peercred(conn).map_err(|e| errno("SO_PEERCRED", e))?;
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

/// Opens `spec`'s local socket from its `plan` under `runtime_dir` (SEAM-19's `/run/nv-stx`), owned by this process,
/// with group `group` (the gid of the socket's SEAM-19 §3.9 group, from [`read_group_gid`]) or, with `None`, the
/// process's own group, and the spec's mode. See the module documentation for the order.
///
/// # Errors
/// - [`NetError::SocketModeInvalid`]: the spec has no mode, a mode with an "other" bit or outside `0o777`, or a group
///   bit with `group == None`; `group` is `Some(u32::MAX)`; or the plan is not `Unix`, or `spec` is not a unix-stream
///   listener (a `UnixSeqpacket` row goes to [`bind_unix_seqpacket`]);
/// - [`NetError::SocketPathUnsafe`]: the plan's path is absolute, empty, has a `.` or `..`, or a repeated or trailing
///   `/`, or carries a `<`/`>` template component (a per-role path is resolved only by [`bind_unix_seqpacket`]);
///   `runtime_dir` is relative or not in plain form (a `.` or `..` component, a repeated or trailing `/`);
///   `runtime_dir` or a directory under it on the way is missing, a symlink, not a directory, owned by neither this
///   process nor root, or writable by its group or others; the socket's own directory is not this process's; or the
///   path holds anything but a socket (left untouched);
/// - [`NetError::SocketInUse`]: a socket at the path still accepts connections, a socket of the other type is still
///   bound there, or `bind` found the path taken (`EADDRINUSE`, a race with another binder since step 3)
///   (`NET_BIND_PORT_IN_USE`);
/// - [`NetError::SocketGroupDenied`]: the kernel refused the group (`EPERM`: this process is not a member; `EINVAL`:
///   the gid is not mapped into this process's user namespace);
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
        None,
    )?;
    Ok(UnixListenerHandle {
        listener: UnixListener::from(fd),
        path,
    })
}

/// The seqpacket half of [`bind_unix`]: opens a `UnixSeqpacket` row's socket (`SOCK_SEQPACKET`) with the same steps,
/// checks and errors, from the same code path. The stale-socket probe connects with `SOCK_SEQPACKET`, and the verify
/// of step 7 reads the bound socket's `SO_TYPE` back as `SOCK_SEQPACKET`; a `UnixStream` spec is
/// [`NetError::SocketModeInvalid`].
///
/// `role` is the process's own role (from its configuration or identity, never a path): a per-role row's path
/// (0x0005 `svc.supervisor`, `supervisor/<role>/supervisor.sock`) has its [`ROLE_PLACEHOLDER`] component replaced by
/// [`role_service_token`]`(role)`, so nv-stx-kms binds `supervisor/kms/supervisor.sock`. A path without the
/// placeholder ignores `role`.
///
/// # Errors
/// As [`bind_unix`], with "unix-seqpacket" for "unix-stream", and [`NetError::SocketRoleUnknown`] when the path
/// carries [`ROLE_PLACEHOLDER`] and `role` is no role service (the service exits 78).
pub fn bind_unix_seqpacket(
    spec: &ListenerSpec,
    plan: &BindPlan,
    runtime_dir: &Path,
    group: Option<u32>,
    role: ServiceRole,
) -> Result<UnixSeqpacketListener, NetError> {
    let (listener, path) = bind_local(
        spec,
        plan,
        runtime_dir,
        group,
        ListenerTransport::UnixSeqpacket,
        Some(role),
    )?;
    Ok(UnixSeqpacketListener { listener, path })
}

/// A registry socket path with its [`ROLE_PLACEHOLDER`] component, if any, replaced by `role`'s token: what a role
/// service binds and what nv-stx-agent connects to, relative to the runtime directory (SEAM-19 §3.7). Pure; the
/// result is checked for plain form by the `Binder`, not here.
///
/// # Errors
/// [`NetError::SocketRoleUnknown`] when the path carries the placeholder and `role` is no role service;
/// [`NetError::SocketPathUnsafe`] for any other `<` or `>` in the path.
pub fn resolve_socket_path(path: &str, role: ServiceRole) -> Result<String, NetError> {
    resolve(path, Some(role))
}

/// [`resolve_socket_path`] with `None` for the stream half, which resolves no template: the placeholder is then an
/// unsafe path, never bound literally.
fn resolve(path: &str, role: Option<ServiceRole>) -> Result<String, NetError> {
    let mut out: Vec<&str> = Vec::new();
    // split, not components(): an empty, `.` or `..` component survives for the plain-form check after
    for c in path.split('/') {
        if c == ROLE_PLACEHOLDER {
            let r = role.ok_or(NetError::SocketPathUnsafe)?;
            out.push(role_service_token(r).ok_or(NetError::SocketRoleUnknown)?);
        } else if c.contains(['<', '>']) {
            return Err(NetError::SocketPathUnsafe);
        } else {
            out.push(c);
        }
    }
    Ok(out.join("/"))
}

/// Steps 1-8 for both halves: `want` is the transport the caller opens, and `spec` must be a row of it; `role` is the
/// seqpacket half's process role for a per-role path.
fn bind_local(
    spec: &ListenerSpec,
    plan: &BindPlan,
    runtime_dir: &Path,
    group: Option<u32>,
    want: ListenerTransport,
    role: Option<ServiceRole>,
) -> Result<(OwnedFd, PathBuf), NetError> {
    let BindPlan::Unix { path: template } = plan else {
        return Err(NetError::SocketModeInvalid);
    };
    // each half opens only its own transport's rows: a stream row never becomes a seqpacket socket or the reverse
    let kind = match want {
        ListenerTransport::UnixStream => SocketType::STREAM,
        ListenerTransport::UnixSeqpacket => SocketType::SEQPACKET,
        _ => return Err(NetError::SocketModeInvalid),
    };
    if spec.transport != want {
        return Err(NetError::SocketModeInvalid);
    }
    // the per-role path from the process's own role (an unknown role is refused here, before anything exists)
    let resolved = resolve(template, role)?;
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
    let rel = Path::new(&resolved);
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
            // nonblocking, so a live listener with a full backlog answers EAGAIN instead of hanging the binder; of the
            // row's own type, so that a live listener of that type is told apart from a stale inode
            let probe = rustix::net::socket_with(
                AddressFamily::UNIX,
                kind,
                SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
                None,
            )
            .map_err(|e| errno("socket", e))?;
            match rustix::net::connect(&probe, &addr) {
                Ok(()) | Err(Errno::AGAIN) | Err(Errno::INPROGRESS) => {
                    return Err(NetError::SocketInUse);
                }
                // the kernel answers EPROTOTYPE only after finding a socket still bound at the inode (a stale inode
                // is ECONNREFUSED first): a live socket of the other type holds the path, never stale
                Err(Errno::PROTOTYPE) => return Err(NetError::SocketInUse),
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
    let fd = rustix::net::socket_with(AddressFamily::UNIX, kind, SocketFlags::CLOEXEC, None)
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
            // and EINVAL means the gid is not mapped into this user namespace (chown_common), so not ours either
            rustix::fs::chownat(
                CWD,
                &path,
                None,
                Some(Gid::from_raw(g)),
                AtFlags::SYMLINK_NOFOLLOW,
            )
            .map_err(|e| {
                if e == Errno::PERM || e == Errno::INVAL {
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
        )?;
        // lstat says only "a socket": the type is the bound socket's own SO_TYPE
        let got = rustix::net::sockopt::socket_type(&fd).map_err(|e| errno("SO_TYPE", e))?;
        type_verdict(got, kind)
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

/// Step 7's decision on the bound socket's `SO_TYPE`: exactly the row's (`SOCK_STREAM` or `SOCK_SEQPACKET`).
pub(super) fn type_verdict(got: SocketType, want: SocketType) -> Result<(), NetError> {
    if got != want {
        return Err(NetError::SocketVerifyFailed);
    }
    Ok(())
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
        if n.is_empty() || gid.is_empty() || !gid.bytes().all(|b| b.is_ascii_digit()) {
            return Err(NetError::GroupUnresolved);
        }
        let g: u32 = gid.parse().map_err(|_| NetError::GroupUnresolved)?;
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
