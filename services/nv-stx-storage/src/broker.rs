//! `storage.broker.local` (SEAM-12 0x0026; SEAM-03 OD-MD-09; SEAM-19 §3.9): the local socket by which nv-stx-agent's
//! management host reaches the CP-019 broker in this process, serving the broker protocol v1
//! (`nv_stx_metadata::broker`, never `nvrpc/1`). In every build that links CP-019 and has a META host (the product
//! META host of `default` and `generic`, or the bed's): the broker answers from the same CP-019 adapter and TiKV store
//! the META host uses (S4.2 slice c, `POST /v1/search`, version counts, metadata indexes). No META host, no socket: the
//! agent's broker routes stay 503 (fail closed). OQ-D0-17 (B) slice 1 adds the scope-free meta-health read: CP-019
//! answers it from PD with its own meta-plane credential within [`CALL_BOUND`], never behind the search barrier; with
//! no META host there is no socket, so the agent's member-roll gate reads no view and refuses (fail closed).
//!
//! - **Socket.** `<runtime_dir>/mdbroker/broker.sock`, mode 0660, in `mdbroker/` (0750, created only when absent),
//!   never under `storage/` (SEAM-19 §3.9: `nvstx-mdadmin` grants the agent this socket only). Bound through
//!   `nv_stx_net::bind::bind_unix` (SEAM-12 §3.4 order; a live socket is never stolen). The group is `mdbroker/`'s
//!   own: on a card SEAM-19's `nvstx-mdadmin` (the release's tmpfiles fragment makes the directory setgid, so the
//!   socket is born with that group and storage needs no membership); the bed creates the directory itself, so the
//!   bed's socket keeps this process's own group.
//! - **Peer.** The role comes from the kernel's `SO_PEERCRED`, sealed at accept (SEAM-12 INV-NET-39), never from a
//!   request byte. A peer of this process's own uid is admitted as `ServiceRole::Agent` (SEAM-13 `owner_rule`): bed
//!   processes share one account. Where the accounts are split (SEAM-19 §3.3, the card's q115 install: storage as
//!   `nvstx-storage`, the agent as `nvstx-agent`), the `nvstx-agent` account's uid, read once at start from
//!   `/etc/passwd` without NSS, is admitted too (`proc_ids::peer_uid_allowed`). Any other peer is closed before a byte
//!   is read.
//! - **Frames.** One request at a time per connection: the 8-byte `NVMB` header is checked against
//!   [`broker::REQUEST_MAX`] before the body is read; each read and write is bounded by [`IO_TIMEOUT`], and each call by
//!   [`CALL_BOUND`] (an overrun answers `ERR_DEADLINE_EXCEEDED`). A malformed frame closes the connection.
//! - **Connections.** One thread per connection, at most [`MAX_CONNECTIONS`]; one more is closed at accept. The accept
//!   thread polls with a 200 ms timeout and stops with the process.
//!
//! Nothing here logs a body, a key or a principal.

use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use nv_stx_errors::{ErrorCode, err};
use nv_stx_metadata::broker::{
    self, BrokerAnswer, FRAME_HEADER_LEN, REQUEST_MAX, frame_header, read_frame_header,
};
use nv_stx_net::bind::{BindPlan, UnixListenerHandle, bind_unix};
use nv_stx_net::error::NetError;
use nv_stx_net::plane::NetworkPlane;
use nv_stx_net::proc_ids::{self, ProcessIds};
use nv_stx_net::registry::{
    EnableCondition, ListenerId, ListenerSpec, ListenerTransport, PreAuthClass, ServiceKind,
};
use nv_stx_types::topology::ServiceRole;

use crate::config::STORAGE_BROKER_SOCKET;

/// The most connections served at once; one more is closed at accept.
pub(crate) const MAX_CONNECTIONS: usize = 8;
/// The longest one broker call may run.
pub(crate) const CALL_BOUND: Duration = Duration::from_secs(1);
/// The longest one version count may run (S4.2 C2): a count scans a whole bucket. It is longer than the broker's own
/// deadline for the count (CP-019's 6 s), so the count ends there and releases its snapshot lease before this bound
/// cancels it, and shorter than the agent's 9 s wait (under its 10 s request deadline), so the agent always sees this
/// host's answer, a deadline refusal included.
pub(crate) const COUNT_CALL_BOUND: Duration = Duration::from_secs(8);

/// The bound of the call `body` asks for: [`COUNT_CALL_BOUND`] for a version count, [`CALL_BOUND`] for anything else
/// (a body that does not decode is refused within the short bound).
pub(crate) fn bound_for(body: &[u8]) -> Duration {
    match nv_stx_metadata::broker::decode_request(body) {
        Ok(r) if matches!(r.op, nv_stx_metadata::broker::BrokerOp::CountVersions(_)) => {
            COUNT_CALL_BOUND
        }
        _ => CALL_BOUND,
    }
}
/// Whether `body` is a scope-free meta-plane call: the meta-health read (OQ-D0-17 (B) slice 1) or the member-roll
/// call (slice 3); both bound by [`CALL_BOUND`] and never behind the search barrier.
#[cfg(any(feature = "data-path", test))]
pub(crate) fn is_meta_health(body: &[u8]) -> bool {
    matches!(
        nv_stx_metadata::broker::decode_call(body),
        Ok(nv_stx_metadata::broker::BrokerCall::MetaHealth(_)
            | nv_stx_metadata::broker::BrokerCall::MetaRoll(_))
    )
}

/// The longest one read or write on a connection may block (an idle connection is closed after it).
pub(crate) const IO_TIMEOUT: Duration = Duration::from_secs(2);

/// What answers one broker request: the META host's CP-019 adapter in the process, a double in tests.
pub(crate) trait BrokerServe: Send + Sync {
    /// The encoded answer to `body` from a peer of `role`, within [`CALL_BOUND`].
    fn serve_broker(&self, role: ServiceRole, body: &[u8]) -> Vec<u8>;
}

/// SEAM-12 row 0x0026 `storage.broker.local`: `mdbroker/broker.sock`, mode 0660.
pub(crate) fn spec() -> ListenerSpec {
    ListenerSpec {
        id: ListenerId(0x0026),
        name: "storage.broker.local",
        service: ServiceKind::Storage,
        plane: NetworkPlane::Local,
        transport: ListenerTransport::UnixStream,
        default_port: None,
        default_socket: Some(STORAGE_BROKER_SOCKET),
        socket_mode: Some(0o660),
        tls_policy: None,
        preauth: PreAuthClass::Local,
        enabled_when: EnableCondition::ProviderInstalled("cp-019"),
    }
}

/// The peer's role. The agent is this process's own uid (the bed's one account) or, where the accounts are split
/// (SEAM-19 §3.3: storage runs as `nvstx-storage`, the agent as `nvstx-agent`), `agent_uid`, the `nvstx-agent`
/// account's uid read at start ([`agent_account_uid`]). Anything else, or an unmapped view of uids, is no role.
pub(crate) fn admit(peer_uid: u32, ids: ProcessIds, agent_uid: Option<u32>) -> Option<ServiceRole> {
    // SEAM-13 INV-ID-58: the kernel's uid against this process's, through the one owner rule
    if proc_ids::owner_rule(peer_uid, ids).is_ok() {
        return Some(ServiceRole::Agent);
    }
    // SEAM-13 INV-ID-58: the split-account rule, the allow list of exactly the agent account's uid (an unmapped view
    // or an unmapped peer never matches it)
    let uid = agent_uid?;
    proc_ids::peer_uid_allowed(peer_uid, &[uid], ids)
        .ok()
        .map(|()| ServiceRole::Agent)
}

/// The `nvstx-agent` account's uid from `etc_passwd` (the text of `/etc/passwd`, no NSS), when it is not this
/// process's own (`euid`): `None` on the bed's one account, when no such account exists, and, failing closed, when the
/// file is malformed, names the account twice or shares its uid with another account, or gives uid 0.
pub(crate) fn agent_account_uid(etc_passwd: &str, euid: u32) -> Option<u32> {
    match proc_ids::account_uid(etc_passwd, nv_stx_config::core_layout::AGENT_ACCOUNT) {
        Ok(uid) if uid != euid => Some(uid),
        Ok(_) | Err(proc_ids::AccountRefusal::Absent) => None,
        Err(why) => {
            tracing::warn!(
                listener = "storage.broker.local",
                reason = %why,
                "the nvstx-agent account cannot be read; only this process's own uid is admitted"
            );
            None
        }
    }
}

/// A bound broker socket and the accept thread serving it.
pub(crate) struct BrokerListener {
    path: PathBuf,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl BrokerListener {
    /// Creates `<runtime_dir>/mdbroker/` (0750) when absent, binds the socket and starts serving it with `serve`.
    ///
    /// # Errors
    /// The directory could not be made, the bind was refused (`bind_unix`'s [`NetError`], as text), or the thread
    /// could not start.
    pub(crate) fn start(runtime_dir: &Path, serve: Arc<dyn BrokerServe>) -> Result<Self, String> {
        let ids = proc_ids::current().map_err(|e| format!("process ids: {e:?}"))?;
        // the split-account rule's one uid, read once: an unreadable /etc/passwd admits only this process's own uid
        let agent_uid = std::fs::read_to_string("/etc/passwd")
            .ok()
            .and_then(|text| agent_account_uid(&text, ids.euid));
        Self::start_with(runtime_dir, serve, ids, agent_uid)
    }

    /// [`Self::start`] with the peer rule's inputs given: this process's `ids` and the split account's `agent_uid`
    /// (tests pin them so the test's own uid is a foreign peer).
    pub(crate) fn start_with(
        runtime_dir: &Path,
        serve: Arc<dyn BrokerServe>,
        ids: ProcessIds,
        agent_uid: Option<u32>,
    ) -> Result<Self, String> {
        let dir = runtime_dir.join(
            Path::new(STORAGE_BROKER_SOCKET)
                .parent()
                .ok_or("broker socket path has no directory")?,
        );
        // the socket takes its directory's group: the bed creates mdbroker/ itself (this process's own gid), and the
        // card's tmpfiles fragment makes it setgid nvstx-mdadmin, so the bound socket already has that group and the
        // bind's chown is a no-op that needs no membership
        let gid = match std::fs::symlink_metadata(&dir) {
            Ok(m) if m.file_type().is_dir() => m.gid(),
            Ok(_) => return Err(format!("{} is not a directory", dir.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::DirBuilder::new()
                    .mode(0o750)
                    .create(&dir)
                    .map_err(|e| format!("create {}: {e}", dir.display()))?;
                std::fs::symlink_metadata(&dir)
                    .map_err(|e| format!("{}: {e}", dir.display()))?
                    .gid()
            }
            Err(e) => return Err(format!("{}: {e}", dir.display())),
        };
        tracing::info!(
            listener = "storage.broker.local",
            split_agent_account = agent_uid.is_some(),
            "broker peer rule: this process's uid{}",
            if agent_uid.is_some() {
                " and the nvstx-agent account"
            } else {
                ""
            }
        );
        let handle = bind_unix(
            &spec(),
            &BindPlan::Unix {
                path: STORAGE_BROKER_SOCKET,
            },
            runtime_dir,
            Some(gid),
        )
        .map_err(|e: NetError| format!("storage.broker.local: {e:?}"))?;
        handle
            .listener()
            .set_nonblocking(true)
            .map_err(|e| format!("storage.broker.local nonblocking: {e}"))?;
        let path = handle.path().to_path_buf();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let thread = std::thread::Builder::new()
            .name("storage-broker-accept".into())
            .spawn(move || accept_loop(&handle, &*serve, ids, agent_uid, &flag))
            .map_err(|e| format!("broker accept thread: {e}"))?;
        tracing::info!(listener = "storage.broker.local", "broker socket bound");
        Ok(Self {
            path,
            stop,
            thread: Some(thread),
        })
    }

    /// Stops accepting and removes the socket file.
    pub(crate) fn stop(mut self) {
        self.halt();
    }

    fn halt(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
            if let Err(e) = std::fs::remove_file(&self.path) {
                tracing::warn!(error = %e, "storage.broker.local: socket file not removed at stop");
            }
        }
    }
}

impl Drop for BrokerListener {
    fn drop(&mut self) {
        self.halt();
    }
}

fn accept_loop(
    handle: &UnixListenerHandle,
    serve: &dyn BrokerServe,
    ids: ProcessIds,
    agent_uid: Option<u32>,
    stop: &AtomicBool,
) {
    use rustix::event::{PollFd, PollFlags, Timespec};
    let timeout = Timespec {
        tv_sec: 0,
        tv_nsec: 200_000_000,
    };
    let live = Arc::new(AtomicUsize::new(0));
    std::thread::scope(|scope| {
        while !stop.load(Ordering::Relaxed) {
            let mut fds = [PollFd::new(handle.listener(), PollFlags::IN)];
            match rustix::event::poll(&mut fds, Some(&timeout)) {
                Ok(0) | Err(rustix::io::Errno::INTR) => continue,
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(listener = "storage.broker.local", error = %e, "poll failed");
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
            }
            let (stream, peer) = match handle.accept() {
                Ok(c) => c,
                Err(NetError::SocketIo { errno, .. })
                    if errno == rustix::io::Errno::AGAIN.raw_os_error()
                        || errno == rustix::io::Errno::INTR.raw_os_error()
                        || errno == rustix::io::Errno::CONNABORTED.raw_os_error() =>
                {
                    continue;
                }
                Err(e) => {
                    tracing::warn!(listener = "storage.broker.local", error = ?e, "accept failed");
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
            };
            // SEAM-12 INV-NET-39: the role is the kernel's SO_PEERCRED of this connection, never a request byte
            let Some(role) = admit(peer.uid(), ids, agent_uid) else {
                tracing::warn!(
                    listener = "storage.broker.local",
                    "a peer that is not the agent was closed"
                );
                continue;
            };
            // SEAM-12 INV-NET-18: a bounded number of connections; one more is closed, never queued
            if live.fetch_add(1, Ordering::AcqRel) >= MAX_CONNECTIONS {
                live.fetch_sub(1, Ordering::AcqRel);
                tracing::warn!(
                    listener = "storage.broker.local",
                    "connection cap reached; closed"
                );
                continue;
            }
            let live = Arc::clone(&live);
            scope.spawn(move || {
                connection(stream, role, serve, stop);
                live.fetch_sub(1, Ordering::AcqRel);
            });
        }
    });
}

/// Serves one connection's requests one at a time until the peer closes, a frame is malformed or a timeout runs out.
pub(crate) fn connection(
    mut s: UnixStream,
    role: ServiceRole,
    serve: &dyn BrokerServe,
    stop: &AtomicBool,
) {
    if s.set_read_timeout(Some(IO_TIMEOUT)).is_err()
        || s.set_write_timeout(Some(IO_TIMEOUT)).is_err()
    {
        return;
    }
    while !stop.load(Ordering::Relaxed) {
        let mut head = [0u8; FRAME_HEADER_LEN];
        if s.read_exact(&mut head).is_err() {
            return;
        }
        // the bound is checked before any body byte is read or allocated
        let Ok(len) = read_frame_header(&head, REQUEST_MAX) else {
            tracing::debug!(
                listener = "storage.broker.local",
                "malformed frame header; closed"
            );
            return;
        };
        let mut body = vec![0u8; len];
        if s.read_exact(&mut body).is_err() {
            return;
        }
        let answer = serve.serve_broker(role, &body);
        let Ok(h) = frame_header(answer.len(), broker::ANSWER_MAX) else {
            tracing::error!(
                listener = "storage.broker.local",
                "an answer over its bound; closed"
            );
            return;
        };
        if s.write_all(&h).is_err() || s.write_all(&answer).is_err() {
            return;
        }
    }
}

/// The encoded refusal `code`, the answer when the call itself could not run.
pub(crate) fn refusal(code: ErrorCode) -> Vec<u8> {
    broker::encode_answer(&BrokerAnswer::Refused(code)).unwrap_or_default()
}

/// The refusal of a call that ran out of [`CALL_BOUND`].
pub(crate) fn deadline_refusal() -> Vec<u8> {
    refusal(err::ERR_DEADLINE_EXCEEDED)
}

#[cfg(test)]
mod tests;
