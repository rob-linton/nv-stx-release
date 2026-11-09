//! The KMS role's end of its supervisor socket (SEAM-19 §3.7; SEAM-12 `svc.supervisor` 0x0005), smallest form:
//! only the member-local unseal ops of [`nv_stx_kms_proto::admin`] (`GetMemberStatus` progress, `SubmitUnsealShare`,
//! `AbortCeremony`), answered by [`crate::ceremony`]. The SEAM-17 service-control messages (`Hello`/`HelloAck` with the
//! per-launch `instance_token`, `Readiness`, `Drain`, ...) and `nv-stx-runtime::supervisor` do not exist yet; this is
//! code first, with the SEAM-17/SEAM-19 documents owed.
//!
//! - **Socket**: `<runtime>/supervisor/kms/supervisor.sock` (default `/run/nv-stx/supervisor/kms/supervisor.sock`),
//!   `AF_UNIX` `SOCK_SEQPACKET`; the role binds, the agent connects. `<runtime>` and `supervisor/` (created 0755
//!   if absent) must each be a real directory (not a symlink), owned by this process or root and writable by neither
//!   group nor others, as `bind_unix`'s step 2; anything else refuses the start; `kms/` is created
//!   0750 with the agent group (`nvstx-agent` by default; the release's `tmpfiles.d` creates it in production) or must
//!   already be exactly this process's, 0750, that group. The socket is 0660 with the agent group, checked by `lstat`
//!   after `bind` and before `listen`. A socket left at the path is removed only when it is this process's and refuses
//!   a connection (a stale one); a live socket or any other file is refused.
//!   `nv_stx_net::bind::bind_unix` refuses `UnixSeqpacket` rows, so this follows its steps over rustix's safe calls
//!   (SEAM-12 INV-NET-05 interim: the 0x0005 row is not bound through the `Binder` yet).
//! - **Peer**: after `accept`, the kernel's `SO_PEERCRED` uid must be the configured agent uid
//!   (`nv_stx_net::proc_ids::peer_uid_allowed`), judged before any byte is read; a refused connection is closed
//!   unread. The `instance_token` launch proof and the `KmsAdminAssertion` the KMS must verify itself (SEAM-22
//!   INV-KMS-22) are owed with the SEAM-17 channel.
//! - **Packets**: one request per packet, received straight into a locked arena slot of 4 KiB (the largest request is
//!   far smaller; a larger packet, at most SEAM-19's 64 KiB, is refused and the connection closed), wiped after each
//!   packet. A packet that does not decode closes the connection unanswered. Each answer is one `UnsealProgress`
//!   packet. At most two agent connections are served at once (one locked slot each).

use std::fs;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use nv_stx_kms_core::secret_memory::{SecretArena, SecretSlot};
use nv_stx_kms_proto::admin::AdminRequest;
use nv_stx_kms_proto::messages::Body;
use nv_stx_net::proc_ids::{self, PeerRefusal, ProcessIds};
use rustix::io::Errno;
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketAddrUnix, SocketFlags, SocketType, accept_with,
    bind, connect, listen, recv, send, socket_with, sockopt,
};
use zeroize::Zeroize;

use crate::ceremony;
use crate::serve::Service;

/// The default supervisor socket (SEAM-19 §3.7).
pub(crate) const SUPERVISOR_DEFAULT: &str = "/run/nv-stx/supervisor/kms/supervisor.sock";
/// The default agent group (SEAM-19 §3.7: socket group `nvstx-agent`).
pub(crate) const AGENT_GROUP_DEFAULT: &str = "nvstx-agent";
const SOCKET_FILE: &str = "supervisor.sock";
const ROLE_DIR: &str = "kms";
const PARENT_DIR: &str = "supervisor";
/// `<role account>:nvstx-agent 0750` (SEAM-19 §3.7).
const DIR_MODE: u32 = 0o750;
/// Owner and the agent group (SEAM-19 §3.7).
const SOCKET_MODE: u32 = 0o660;
/// The receive slot: one request packet.
const RECV_SLOT: usize = 4096;
/// Agent connections served at once (one receive slot each).
const MAX_AGENT_CONNECTIONS: usize = 2;
const BACKLOG: i32 = 4;

/// The bound supervisor socket and its locked receive slots.
pub(crate) struct SupervisorListener {
    fd: OwnedFd,
    path: PathBuf,
    slots: SecretArena,
}

impl std::fmt::Debug for SupervisorListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // SEAM-22 INV-KMS-13: the path and the arena's own redacted form (slot sizes), never a received byte
        f.debug_struct("SupervisorListener")
            .field("path", &self.path)
            .field("slots", &self.slots)
            .finish_non_exhaustive()
    }
}

// SEAM-18 INV-TEL-07: its receive arena holds each request packet, an officer share included (S5)
impl nv_stx_telemetry::scope::NeverEmit for SupervisorListener {}

impl SupervisorListener {
    /// The socket's path.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Accepts one connection and returns it with the kernel's `SO_PEERCRED` uid of the peer.
    ///
    /// # Errors
    /// `accept` or `getsockopt(SO_PEERCRED)` failed; the connection is dropped.
    pub(crate) fn accept(&self) -> Result<(OwnedFd, u32), String> {
        let conn =
            accept_with(&self.fd, SocketFlags::CLOEXEC).map_err(|e| format!("accept: {e}"))?;
        // HYPOTHESIS (as nv-stx-net's bind_unix records it): rustix 1.1.5's socket_peercred assumes a non-zero pid;
        // every caller runs in the host pid namespace until tested
        let c = sockopt::socket_peercred(&conn).map_err(|e| format!("SO_PEERCRED: {e}"))?;
        Ok((conn, c.uid.as_raw()))
    }

    /// A locked receive slot for one connection, or `None` when [`MAX_AGENT_CONNECTIONS`] are served.
    pub(crate) fn recv_slot(&self) -> Option<SecretSlot> {
        self.slots.alloc().ok()
    }
}

fn plain_absolute(p: &Path) -> bool {
    p.is_absolute()
        && p.components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
        && p.components().collect::<PathBuf>().as_os_str() == p.as_os_str()
}

/// Binds the supervisor socket at `socket` with group `gid` (module docs "Socket"); the receive slots are locked now.
///
/// # Errors
/// A path, ownership, mode or socket refusal, or an unlockable receive arena (exit 78).
pub(crate) fn bind_supervisor(
    socket: &Path,
    gid: u32,
    ids: ProcessIds,
) -> Result<SupervisorListener, String> {
    let shown = socket.display();
    if !plain_absolute(socket) {
        return Err(format!(
            "{shown}: the supervisor socket must be absolute and in plain form"
        ));
    }
    let names_ok = socket.file_name().and_then(|n| n.to_str()) == Some(SOCKET_FILE)
        && socket
            .parent()
            .and_then(Path::file_name)
            .and_then(|n| n.to_str())
            == Some(ROLE_DIR)
        && socket
            .parent()
            .and_then(Path::parent)
            .and_then(Path::file_name)
            .and_then(|n| n.to_str())
            == Some(PARENT_DIR);
    if !names_ok {
        return Err(format!(
            "{shown}: the supervisor socket must be <runtime>/{PARENT_DIR}/{ROLE_DIR}/{SOCKET_FILE}"
        ));
    }
    let role_dir = socket.parent().ok_or("no role directory")?;
    let parent = role_dir.parent().ok_or("no supervisor directory")?;
    let runtime = parent.parent().ok_or("no runtime directory")?;
    let real_dir = |d: &Path| -> Result<fs::Metadata, String> {
        let m = fs::symlink_metadata(d).map_err(|e| format!("{}: {e}", d.display()))?;
        if m.file_type().is_dir() {
            Ok(m)
        } else {
            Err(format!(
                "{}: must be a directory, not a symlink",
                d.display()
            ))
        }
    };
    // as bind_unix's step 2 (SEAM-12 §3.4, INV-NET-40): every directory above the socket's own is a real directory,
    // owned by this process or root and closed to group and other writes, so nobody else can swap `supervisor/` or
    // `kms/` for one of theirs and receive the officer shares (SEAM-22 INV-KMS-13); the unmapped view owns nothing
    let above = |d: &Path| -> Result<(), String> {
        let m = real_dir(d)?;
        let rule = proc_ids::owner_rule(m.uid(), ids);
        if rule == Err(proc_ids::OwnerRefusal::Unmapped)
            || !(rule.is_ok() || m.uid() == 0)
            || m.permissions().mode() & 0o022 != 0
        {
            return Err(format!(
                "{}: must be owned by this process or root and not writable by group or others",
                d.display()
            ));
        }
        Ok(())
    };
    above(runtime)?;
    match fs::DirBuilder::new().mode(0o755).create(parent) {
        Ok(()) => {
            // whatever the umask: the agent traverses it
            fs::set_permissions(parent, fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("{}: {e}", parent.display())),
    }
    above(parent)?;
    match fs::DirBuilder::new().mode(0o700).create(role_dir) {
        Ok(()) => {
            // <role account>:<agent group> 0750: the group first, then the mode, on a directory only we can reach
            std::os::unix::fs::lchown(role_dir, None, Some(gid))
                .map_err(|e| format!("{}: group {gid}: {e}", role_dir.display()))?;
            fs::set_permissions(role_dir, fs::Permissions::from_mode(DIR_MODE))
                .map_err(|e| format!("{}: {e}", role_dir.display()))?;
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("{}: {e}", role_dir.display())),
    }
    let m = real_dir(role_dir)?;
    // SEAM-13 INV-ID-58: ours by the one owner rule (unmapped view refused first)
    if proc_ids::owner_rule(m.uid(), ids).is_err()
        || m.permissions().mode() & 0o7777 != DIR_MODE
        || m.gid() != gid
    {
        return Err(format!(
            "{}: must be this process's, mode 0750, group {gid}",
            role_dir.display()
        ));
    }
    remove_stale(socket, ids)?;
    // SEAM-22 INV-KMS-31: packets that may carry a share are received only into locked slots
    let slots = SecretArena::new(RECV_SLOT * MAX_AGENT_CONNECTIONS, RECV_SLOT)
        .map_err(|e| format!("the supervisor receive arena cannot be locked: {e}"))?;
    let fd = socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|e| format!("socket: {e}"))?;
    let addr = SocketAddrUnix::new(socket).map_err(|e| format!("{shown}: {e}"))?;
    bind(&fd, &addr).map_err(|e| format!("bind {shown}: {e}"))?;
    let finish = || -> Result<(), String> {
        std::os::unix::fs::lchown(socket, None, Some(gid))
            .map_err(|e| format!("{shown}: group {gid}: {e}"))?;
        // the directory is ours and closed to others, so the path cannot be swapped between bind and chmod
        fs::set_permissions(socket, fs::Permissions::from_mode(SOCKET_MODE))
            .map_err(|e| format!("{shown}: {e}"))?;
        let s = fs::symlink_metadata(socket).map_err(|e| format!("{shown}: {e}"))?;
        if !s.file_type().is_socket()
            || proc_ids::owner_rule(s.uid(), ids).is_err()
            || s.permissions().mode() & 0o7777 != SOCKET_MODE
            || s.gid() != gid
        {
            return Err(format!(
                "{shown}: not this process's 0660 socket of group {gid}"
            ));
        }
        listen(&fd, BACKLOG).map_err(|e| format!("listen {shown}: {e}"))
    };
    if let Err(e) = finish() {
        let _ = fs::remove_file(socket);
        return Err(e);
    }
    Ok(SupervisorListener {
        fd,
        path: socket.to_path_buf(),
        slots,
    })
}

/// A file left at the socket path: absent is fine; this process's socket that refuses a connection is removed; a
/// live socket or anything else is refused.
fn remove_stale(socket: &Path, ids: ProcessIds) -> Result<(), String> {
    let shown = socket.display();
    let m = match fs::symlink_metadata(socket) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("{shown}: {e}")),
    };
    if !m.file_type().is_socket() || proc_ids::owner_rule(m.uid(), ids).is_err() {
        return Err(format!("{shown}: exists and is not this process's socket"));
    }
    let probe = socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .map_err(|e| format!("socket: {e}"))?;
    let addr = SocketAddrUnix::new(socket).map_err(|e| format!("{shown}: {e}"))?;
    match connect(&probe, &addr) {
        Err(Errno::CONNREFUSED) => {
            fs::remove_file(socket).map_err(|e| format!("{shown}: {e}"))?;
            Ok(())
        }
        Ok(()) | Err(Errno::AGAIN) => Err(format!("{shown}: a live socket is bound there")),
        Err(e) => Err(format!("{shown}: probe: {e}")),
    }
}

/// How one agent connection ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AgentServed {
    /// The peer's uid was refused before any of its bytes was read.
    PeerRefused(PeerRefusal),
    /// The agent closed after `requests` answered requests.
    Closed { requests: u32 },
    /// A packet was refused (oversized or undecodable) or the socket failed: closed unanswered.
    Refused(String),
}

/// Serves one accepted agent connection to its end (module docs "Peer", "Packets").
pub(crate) fn serve_agent(
    svc: &Service,
    conn: OwnedFd,
    peer_uid: u32,
    slot: &mut SecretSlot,
) -> AgentServed {
    let allowed: Vec<u32> = svc.agent_uid.into_iter().collect();
    // SEAM-13 INV-ID-58: the SO_PEERCRED uid is judged before any byte of the peer is read; a refused peer's
    // connection is closed unread
    if let Err(why) = proc_ids::peer_uid_allowed(peer_uid, &allowed, svc.ids) {
        drop(conn);
        tracing::warn!(peer_uid, refusal = %why, "supervisor socket peer refused");
        return AgentServed::PeerRefused(why);
    }
    let mut requests = 0u32;
    loop {
        // SEAM-22 INV-KMS-31: the packet lands in the locked slot only
        let got = slot.fill(|buf| {
            loop {
                match recv(&conn, &mut *buf, RecvFlags::TRUNC) {
                    Err(Errno::INTR) => {}
                    other => break other,
                }
            }
        });
        let n = match got {
            None => return AgentServed::Refused("the receive slot is unreadable".to_owned()),
            Some(Err(e)) => return AgentServed::Refused(format!("recv: {e}")),
            Some(Ok((_, 0))) => return AgentServed::Closed { requests },
            Some(Ok((_, full))) if full > RECV_SLOT => {
                let _ = slot.fill(|b| b.zeroize());
                tracing::warn!(
                    len = full,
                    "supervisor packet refused: larger than any request"
                );
                return AgentServed::Refused(format!("a {full}-byte packet"));
            }
            Some(Ok((got, _))) => got,
        };
        let req = slot
            .expose(|b| b.get(..n).map(AdminRequest::decode_packet))
            .flatten();
        // SEAM-22 INV-KMS-13: the received bytes are wiped from the slot once decoded
        let _ = slot.fill(|b| b.zeroize());
        let req = match req {
            Some(Ok(r)) => r,
            Some(Err(e)) => {
                tracing::warn!(refusal = %e.label(), "supervisor packet refused");
                return AgentServed::Refused(format!("undecodable packet: {}", e.label()));
            }
            None => return AgentServed::Refused("the receive slot is unreadable".to_owned()),
        };
        let answer = ceremony::handle(svc, req);
        let bytes = match answer.encode_body() {
            Ok(b) => b,
            Err(e) => return AgentServed::Refused(format!("answer: {}", e.label())),
        };
        if let Err(e) = send(&conn, &bytes, SendFlags::NOSIGNAL) {
            return AgentServed::Refused(format!("send: {e}"));
        }
        requests = requests.saturating_add(1);
    }
}

/// Accepts agent connections forever, each served on its own thread with its own locked receive slot.
pub(crate) fn accept_loop(listener: &Arc<SupervisorListener>, svc: &Arc<Service>) {
    loop {
        let (conn, peer_uid) = match listener.accept() {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, "supervisor accept failed");
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        let Some(mut slot) = listener.recv_slot() else {
            drop(conn);
            tracing::warn!(peer_uid, "supervisor socket busy: connection closed unread");
            continue;
        };
        let svc = Arc::clone(svc);
        let spawned = std::thread::Builder::new()
            .name("kms-supervisor".to_owned())
            .spawn(move || {
                let served = serve_agent(&svc, conn, peer_uid, &mut slot);
                match served {
                    AgentServed::Refused(e) => {
                        tracing::warn!(error = %e, "supervisor connection closed")
                    }
                    other => tracing::debug!(outcome = ?other, "supervisor connection ended"),
                }
            });
        if let Err(e) = spawned {
            tracing::error!(error = %e, "supervisor connection thread could not start");
        }
    }
}
