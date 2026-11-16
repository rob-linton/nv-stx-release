//! The KMS role's end of its supervisor socket (SEAM-19 §3.7; SEAM-12 `svc.supervisor` 0x0005): the member-local
//! unseal ops of [`nv_stx_kms_proto::admin`] (`GetMemberStatus` progress, `SubmitUnsealShare`, `AbortCeremony`),
//! answered by [`crate::ceremony`], and the SEAM-17 §3.21.1 supervisor channel (SCC): `Hello` → `HelloAck` with the
//! per-launch `instance_token`, then `KmsAdmin` → `KmsAdminResult` ([`crate::admin`]; WP-D3-14 task 6 slice 3b).
//! `nv-stx-runtime::supervisor` and the other SCC messages (`Readiness`, `Drain`, ...) do not exist yet.
//!
//! - **Socket**: `<runtime>/supervisor/kms/supervisor.sock` (default `/run/nv-stx/supervisor/kms/supervisor.sock`),
//!   `AF_UNIX` `SOCK_SEQPACKET`; the role binds, the agent connects. `<runtime>` and `supervisor/` (created 0755
//!   if absent) must each be a real directory (not a symlink), owned by this process or root and writable by neither
//!   group nor others; anything else refuses the start before anything is created under it. `kms/` is created 2750
//!   with the agent group (`nvstx-agent` by default; the release's `tmpfiles.d` creates it in production) or must
//!   already be exactly this process's, 2750, that group. The setgid bit makes the socket born with the agent group,
//!   so the `Binder`'s chown to it needs no membership: `nvstx-kms` is no member of `nvstx-agent` (a 0750 `kms/`
//!   gave the socket `nvstx-kms`'s group and the chown `EPERM`). The socket itself is bound through the SEAM-12 `Binder`
//!   (`nv_stx_net::bind::bind_unix_seqpacket`, registry row 0x0005, role `kms`): it re-checks every directory from
//!   `<runtime>` down, removes only a stale socket of this process's, and makes the socket 0660 with the agent group,
//!   verified by `lstat` and `SO_TYPE`, before `listen` (SEAM-12 INV-NET-05, INV-NET-40).
//! - **Peer**: after `accept`, the sealed `PeerCred` uid (`SO_PEERCRED`) must be the configured agent uid
//!   (`nv_stx_net::proc_ids::peer_uid_allowed`), judged before any byte is read; a refused connection is closed
//!   unread.
//! - **Packets**: one message per packet, received straight into a locked arena slot of 20 KiB (the largest is an SCC
//!   `KmsAdmin` around a `KmsAdminRequest` of at most 16 KiB; a larger packet, at most SEAM-19's 64 KiB, is refused
//!   and the connection closed), wiped after each packet. At most two agent connections are served at once (one
//!   locked slot each).
//! - **Mode** ([PROPOSED] interim, WP-D3-14 task 6 slice 3b, until the unseal ops move onto SCC messages): the first
//!   packet of a connection decides it. A packet that decodes as an SCC `ScMessage` makes the connection an SCC
//!   session, which must open with `Hello`; anything else first closes it unanswered. Otherwise the packet must decode
//!   as an unseal request, and the connection stays an unseal connection (each answer one `UnsealProgress` packet).
//!   The two cannot be confused: an unseal request's first field is a varint (field 1), which no `ScMessage` accepts.
//!   A packet that fits neither closes the connection unanswered.
//! - **SCC**: `Hello` with another protocol major, a second `Hello`, a `KmsAdmin` before `Hello`, a role-to-agent
//!   message or an undecodable packet closes the connection unanswered. `HelloAck` carries role `Kms`, this pid, the
//!   launch's `NVSTX_INSTANCE_TOKEN` (32 raw bytes, read once at start; never logged), the loaded artifact digest,
//!   this release's version and the capability `kms-admin.v1`. The digest is **interim** ([PROPOSED]): the SHA-256 of
//!   this executable's file read once at start, until the SEAM-19 artifact manifest's `ArtifactDigest` reaches the
//!   process.

use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::digest::{Context, SHA256};
use nv_stx_config::instance_token::InstanceToken;
use nv_stx_kms_core::secret_memory::{SecretArena, SecretSlot};
use nv_stx_kms_proto::admin::AdminRequest;
use nv_stx_kms_proto::messages::Body;
use nv_stx_mgmt_api::scc::{
    self, ARTIFACT_DIGEST_LEN, CAP_KMS_ADMIN_V1, HelloAck, KmsAdminResult, Role,
    SCC_PROTOCOL_MAJOR, SCC_PROTOCOL_MINOR, ScBody,
};
use nv_stx_net::bind::{
    BindPlan, PeerCred, UnixSeqpacketConn, UnixSeqpacketListener, bind_unix_seqpacket,
};
use nv_stx_net::proc_ids::{self, PeerRefusal, ProcessIds};
use nv_stx_net::registry::{self, ListenerId};
use nv_stx_types::topology::ServiceRole;
use zeroize::{Zeroize, Zeroizing};

use crate::serve::Service;
use crate::{admin, ceremony};

/// The default supervisor socket (SEAM-19 §3.7).
pub(crate) const SUPERVISOR_DEFAULT: &str = "/run/nv-stx/supervisor/kms/supervisor.sock";
/// The default agent group (SEAM-19 §3.7: socket group `nvstx-agent`).
pub(crate) const AGENT_GROUP_DEFAULT: &str = "nvstx-agent";
/// SEAM-12 `svc.supervisor`.
const SUPERVISOR_ROW: ListenerId = ListenerId(0x0005);
const SOCKET_FILE: &str = "supervisor.sock";
const ROLE_DIR: &str = "kms";
const PARENT_DIR: &str = "supervisor";
/// `<role account>:nvstx-agent 2750` (SEAM-19 §3.7; the release's `tmpfiles.d`): setgid, so that the socket is born
/// with the agent group (module docs "Socket").
const DIR_MODE: u32 = 0o2750;
/// The receive slot: one packet (module docs "Packets").
pub(crate) const RECV_SLOT: usize = 20 * 1024;
/// Agent connections served at once (one receive slot each).
const MAX_AGENT_CONNECTIONS: usize = 2;
/// Largest executable read for the interim artifact digest.
const EXE_MAX: u64 = 1 << 30;

/// What this launch says in `HelloAck` (module docs "SCC").
pub(crate) struct SccLaunch {
    token: InstanceToken,
    digest: [u8; ARTIFACT_DIGEST_LEN],
}

impl std::fmt::Debug for SccLaunch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // SEAM-17 INV-MGT-13: (SEAM-19 §3.7) the instance token is never printed
        f.debug_struct("SccLaunch").finish_non_exhaustive()
    }
}

// SEAM-18 INV-TEL-07: holds the per-launch instance token
impl nv_stx_telemetry::scope::NeverEmit for SccLaunch {}

impl SccLaunch {
    /// The launch with its token, and the interim artifact digest: SHA-256 of this executable's file.
    ///
    /// # Errors
    /// The executable cannot be found or read.
    pub(crate) fn new(token: InstanceToken) -> Result<SccLaunch, String> {
        let exe = std::env::current_exe().map_err(|e| format!("this executable: {e}"))?;
        let mut f = File::open(&exe).map_err(|e| format!("{}: {e}", exe.display()))?;
        let mut ctx = Context::new(&SHA256);
        let mut buf = vec![0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = match f.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("{}: {e}", exe.display())),
            };
            total = total.saturating_add(n as u64);
            if total > EXE_MAX {
                return Err(format!("{}: larger than {EXE_MAX} bytes", exe.display()));
            }
            ctx.update(buf.get(..n).unwrap_or_default());
        }
        let mut digest = [0u8; ARTIFACT_DIGEST_LEN];
        digest.copy_from_slice(ctx.finish().as_ref());
        Ok(SccLaunch { token, digest })
    }

    /// This launch's `HelloAck`.
    fn hello_ack(&self) -> HelloAck {
        HelloAck {
            protocol_major: SCC_PROTOCOL_MAJOR,
            protocol_minor: SCC_PROTOCOL_MINOR,
            role: Role::Kms as i32,
            pid: std::process::id(),
            instance_token: self.token.wire_bytes().to_vec(),
            loaded_artifact_digest: self.digest.to_vec(),
            release_version: env!("CARGO_PKG_VERSION").to_owned(),
            capabilities: vec![CAP_KMS_ADMIN_V1.to_owned()],
        }
    }
}

/// The bound supervisor socket and its locked receive slots.
pub(crate) struct SupervisorListener {
    listener: UnixSeqpacketListener,
    slots: SecretArena,
}

impl std::fmt::Debug for SupervisorListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // SEAM-22 INV-KMS-13: the path and the arena's own redacted form (slot sizes), never a received byte
        f.debug_struct("SupervisorListener")
            .field("path", &self.listener.path())
            .field("slots", &self.slots)
            .finish_non_exhaustive()
    }
}

// SEAM-18 INV-TEL-07: its receive arena holds each request packet, an officer share included (S5)
impl nv_stx_telemetry::scope::NeverEmit for SupervisorListener {}

impl SupervisorListener {
    /// The socket's path.
    pub(crate) fn path(&self) -> &Path {
        self.listener.path()
    }

    /// Accepts one connection with the sealed `SO_PEERCRED` view of its peer.
    ///
    /// # Errors
    /// `accept` or `getsockopt(SO_PEERCRED)` failed; the connection is dropped.
    pub(crate) fn accept(&self) -> Result<(UnixSeqpacketConn, PeerCred), String> {
        self.listener.accept().map_err(|e| format!("accept: {e:?}"))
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
/// `ids` judges the directories this function creates or checks before the `Binder` runs.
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
    // as the Binder's step 2 (SEAM-12 §3.4, INV-NET-40), before anything is created: every directory above the
    // socket's own is a real directory, owned by this process or root and closed to group and other writes, so nobody
    // else can swap `supervisor/` or `kms/` for one of theirs and receive the officer shares (SEAM-22 INV-KMS-13); the
    // unmapped view owns nothing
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
            // <role account>:<agent group> 2750: the group first, then the mode, on a directory only we can reach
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
            "{}: must be this process's, mode 2750, group {gid}",
            role_dir.display()
        ));
    }
    // SEAM-22 INV-KMS-31: packets that may carry a share are received only into locked slots
    let slots = SecretArena::new(RECV_SLOT * MAX_AGENT_CONNECTIONS, RECV_SLOT)
        .map_err(|e| format!("the supervisor receive arena cannot be locked: {e}"))?;
    // SEAM-12 INV-NET-05: the registry row, bound through the Binder from the runtime directory down, at the row's
    // per-role path for this process's own role
    let spec = registry::listener(SUPERVISOR_ROW).ok_or("listener 0x0005 is not registered")?;
    let template = spec
        .default_socket
        .ok_or("listener 0x0005 has no socket path")?;
    let listener = bind_unix_seqpacket(
        spec,
        &BindPlan::Unix { path: template },
        runtime,
        Some(gid),
        ServiceRole::Kms,
    )
    .map_err(|e| format!("bind {shown}: {e:?}"))?;
    if listener.path() != socket {
        let _ = fs::remove_file(listener.path());
        return Err(format!(
            "{shown}: the registry path resolved to {}",
            listener.path().display()
        ));
    }
    Ok(SupervisorListener { listener, slots })
}

/// How one agent connection ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AgentServed {
    /// The peer's uid was refused before any of its bytes was read.
    PeerRefused(PeerRefusal),
    /// The agent closed after `requests` answered packets.
    Closed { requests: u32 },
    /// A packet was refused (oversized, undecodable, out of order) or the socket failed: closed unanswered.
    Refused(String),
}

/// What the first packet made of the connection (module docs "Mode").
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Undecided,
    Unseal,
    Scc,
}

/// One decoded packet.
enum Packet {
    Unseal(AdminRequest),
    Scc(ScBody),
}

fn decode(p: &[u8], mode: Mode) -> Result<Packet, String> {
    let unseal = |p: &[u8]| {
        AdminRequest::decode_packet(p)
            .map(Packet::Unseal)
            .map_err(|e| format!("undecodable packet: {}", e.label()))
    };
    let sccp = |p: &[u8]| {
        scc::decode_packet(p)
            .map(Packet::Scc)
            .map_err(|e| format!("undecodable SCC packet: {e}"))
    };
    match mode {
        Mode::Unseal => unseal(p),
        Mode::Scc => sccp(p),
        Mode::Undecided => sccp(p).or_else(|_| unseal(p)),
    }
}

/// Sends `bytes` as one packet and wipes them.
fn send_wiped(conn: &UnixSeqpacketConn, bytes: &mut [u8]) -> Result<(), String> {
    let r = conn.send(bytes).map_err(|e| format!("send: {e}"));
    bytes.zeroize();
    r
}

/// Serves one accepted agent connection to its end (module docs "Peer", "Packets", "Mode", "SCC").
pub(crate) fn serve_agent(
    svc: &Service,
    conn: UnixSeqpacketConn,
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
    let mut mode = Mode::Undecided;
    loop {
        // SEAM-22 INV-KMS-31: the packet lands in the locked slot only
        let got = slot.fill(|buf| {
            loop {
                match conn.recv(buf) {
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    other => break other,
                }
            }
        });
        let n = match got {
            None => return AgentServed::Refused("the receive slot is unreadable".to_owned()),
            Some(Ok(0)) => return AgentServed::Closed { requests },
            Some(Ok(n)) => n,
            Some(Err(e)) if e.kind() == io::ErrorKind::InvalidData => {
                let _ = slot.fill(|b| b.zeroize());
                tracing::warn!(
                    slot = RECV_SLOT,
                    "supervisor packet refused: larger than the receive slot"
                );
                return AgentServed::Refused(format!("a packet over {RECV_SLOT} bytes"));
            }
            Some(Err(e)) => return AgentServed::Refused(format!("recv: {e}")),
        };
        let packet = slot
            .expose(|b| b.get(..n).map(|p| decode(p, mode)))
            .flatten();
        // SEAM-22 INV-KMS-13: the received bytes are wiped from the slot once decoded
        let _ = slot.fill(|b| b.zeroize());
        let packet = match packet {
            Some(Ok(p)) => p,
            Some(Err(e)) => {
                tracing::warn!(refusal = %e, "supervisor packet refused");
                return AgentServed::Refused(e);
            }
            None => return AgentServed::Refused("the receive slot is unreadable".to_owned()),
        };
        let answered = match (mode, packet) {
            (Mode::Undecided | Mode::Unseal, Packet::Unseal(req)) => {
                mode = Mode::Unseal;
                match ceremony::handle(svc, req).encode_body() {
                    Ok(mut b) => send_wiped(&conn, &mut b),
                    Err(e) => Err(format!("answer: {}", e.label())),
                }
            }
            (Mode::Undecided, Packet::Scc(ScBody::Hello(h))) => match scc::check_hello(&h) {
                Ok(()) => match svc.scc.as_ref() {
                    Some(launch) => {
                        mode = Mode::Scc;
                        match scc::encode_packet(ScBody::HelloAck(launch.hello_ack())) {
                            Ok(b) => send_wiped(&conn, &mut Zeroizing::new(b)),
                            Err(e) => Err(format!("HelloAck: {e}")),
                        }
                    }
                    None => Err("no SCC launch identity".to_owned()),
                },
                Err(e) => {
                    tracing::warn!(refusal = %e, "SCC Hello refused");
                    Err(format!("Hello refused: {e}"))
                }
            },
            (Mode::Scc, Packet::Scc(ScBody::KmsAdmin(k))) => {
                let result = admin::handle(svc, &k.request);
                match result.encode_body() {
                    Ok(r) => match scc::encode_packet(ScBody::KmsAdminResult(KmsAdminResult {
                        result: r.to_vec(),
                    })) {
                        Ok(mut b) => send_wiped(&conn, &mut b),
                        Err(e) => Err(format!("KmsAdminResult: {e}")),
                    },
                    Err(e) => Err(format!("KmsAdminResult: {}", e.label())),
                }
            }
            (Mode::Undecided, Packet::Scc(_)) => {
                Err("an SCC session must open with Hello".to_owned())
            }
            (Mode::Scc, Packet::Scc(ScBody::Hello(_))) => Err("a second Hello".to_owned()),
            (Mode::Scc, Packet::Scc(_)) => Err("a message the role does not accept".to_owned()),
            (Mode::Scc, Packet::Unseal(_)) | (Mode::Unseal, Packet::Scc(_)) => {
                Err("a packet of the other mode".to_owned())
            }
        };
        if let Err(e) = answered {
            tracing::warn!(refusal = %e, "supervisor connection closed");
            return AgentServed::Refused(e);
        }
        requests = requests.saturating_add(1);
    }
}

/// Accepts agent connections forever, each served on its own thread with its own locked receive slot.
pub(crate) fn accept_loop(listener: &Arc<SupervisorListener>, svc: &Arc<Service>) {
    loop {
        let (conn, cred) = match listener.accept() {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, "supervisor accept failed");
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        let peer_uid = cred.uid();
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
