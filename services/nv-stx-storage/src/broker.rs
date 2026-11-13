//! `storage.broker.local` (SEAM-12 0x0026; SEAM-03 OD-MD-09; SEAM-19 §3.9): the local socket by which nv-stx-agent's
//! management host reaches the CP-019 broker in this process, serving the broker protocol v1
//! (`nv_stx_metadata::broker`, never `nvrpc/1`). Only in a `bed-config-source` build with a META host: the broker
//! answers from the same CP-019 adapter and TiKV store the META host uses (S4.2 slice c, `POST /v1/search`).
//!
//! - **Socket.** `<runtime_dir>/mdbroker/broker.sock`, mode 0660, in `mdbroker/` (0750, created only when absent),
//!   never under `storage/` (SEAM-19 §3.9: `nvstx-mdadmin` grants the agent this socket only). Bound through
//!   `nv_stx_net::bind::bind_unix` (SEAM-12 §3.4 order; a live socket is never stolen). The group is SEAM-19's
//!   `nvstx-mdadmin`; the bed has no such group, so the bed binds with this process's own effective gid (owed: the
//!   product group with the product listener).
//! - **Peer.** The role comes from the kernel's `SO_PEERCRED`, sealed at accept (SEAM-12 INV-NET-39), never from a
//!   request byte. The bed admits a peer of this process's own uid as `ServiceRole::Agent` (SEAM-13 `owner_rule`):
//!   bed processes share one account. Any other peer is closed before a byte is read. The product rule (the
//!   `nvstx-agent` uid) is owed with the product listener.
//! - **Frames.** One request at a time per connection: the 8-byte `NVMB` header is checked against
//!   [`broker::REQUEST_MAX`] before the body is read; each read and write is bounded by [`IO_TIMEOUT`], and each call by
//!   [`CALL_BOUND`] (an overrun answers `ERR_DEADLINE_EXCEEDED`). A malformed frame closes the connection.
//! - **Connections.** One thread per connection, at most [`MAX_CONNECTIONS`]; one more is closed at accept. The accept
//!   thread polls with a 200 ms timeout and stops with the process.
//!
//! Nothing here logs a body, a key or a principal.

use std::io::{Read, Write};
use std::os::unix::fs::DirBuilderExt as _;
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

/// The peer's role: this process's own uid is the agent (the bed's one account); anything else, or an unmapped view
/// of uids, is no role.
pub(crate) fn admit(peer_uid: u32, ids: ProcessIds) -> Option<ServiceRole> {
    // SEAM-13 INV-ID-58: the kernel's uid against this process's, through the one owner rule
    proc_ids::owner_rule(peer_uid, ids)
        .ok()
        .map(|()| ServiceRole::Agent)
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
        let dir = runtime_dir.join(
            Path::new(STORAGE_BROKER_SOCKET)
                .parent()
                .ok_or("broker socket path has no directory")?,
        );
        match std::fs::symlink_metadata(&dir) {
            Ok(m) if m.file_type().is_dir() => {}
            Ok(_) => return Err(format!("{} is not a directory", dir.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::DirBuilder::new()
                    .mode(0o750)
                    .create(&dir)
                    .map_err(|e| format!("create {}: {e}", dir.display()))?;
            }
            Err(e) => return Err(format!("{}: {e}", dir.display())),
        }
        let ids = proc_ids::current().map_err(|e| format!("process ids: {e:?}"))?;
        // the bed's group: this process's own (no nvstx-mdadmin group on the bed)
        let gid = rustix::process::getegid().as_raw();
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
            .spawn(move || accept_loop(&handle, &*serve, ids, &flag))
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
            let Some(role) = admit(peer.uid(), ids) else {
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
