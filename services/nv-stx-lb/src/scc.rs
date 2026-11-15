//! The lb's end of its supervisor channel (SEAM-17 §3.21.1; SEAM-19 §3.7; SEAM-12 `svc.supervisor` 0x0005), S4.22
//! task 2 slice 1b: `Hello` → `HelloAck` offering `ns-metrics.v1`, then `NamespaceMetricsQuery` →
//! `NamespaceMetricsReport` (tags 12/13, the SEAM-17/SEAM-18 owner's ruling R9 of 16 November 2026), the agent's
//! on-demand pull of the per-namespace S3 request metrics ([`crate::pipeline::s3_metrics`]). The other SCC messages
//! (`Readiness`, `Drain`, `ProductDispatch` for CP-021, ...) are not served here yet.
//!
//! - **Socket**: `<runtime_dir>/supervisor/lb/supervisor.sock`, `AF_UNIX` `SOCK_SEQPACKET`, bound through the SEAM-12
//!   `Binder` (registry row 0x0005, role `lb`) with group `nvstx-agent`; the release's `tmpfiles.d` creates
//!   `supervisor/lb/` (2750 `nvstx-lb:nvstx-agent`, setgid as storage's, ruling R11), and the `Binder` re-checks every
//!   directory from the runtime directory down (SEAM-12 INV-NET-05). Nothing here creates a directory.
//! - **Peer**: after `accept`, the `SO_PEERCRED` uid must be the `nvstx-agent` account's (`/etc/passwd`, read once at
//!   start), judged before any byte is read; a refused connection is closed unread.
//! - **Packets**: one `ScMessage` per packet, at most 64 KiB, refused before decoding when larger (the connection is
//!   closed). At most [`MAX_AGENT_CONNECTIONS`] connections are served at once, one thread each.
//! - **Session**: it must open with `Hello` (protocol major 1); a second `Hello`, a query before `Hello`, a message the
//!   lb does not accept or an undecodable packet closes it unanswered. A query with `part` 0 and `snapshot_id` 0 takes
//!   one snapshot of the recorder, packs it (`nv_stx_mgmt_api::scc::pack_reports`, each report at most 56 KiB) and keeps
//!   the packed parts as this session's state under a fresh non-zero `snapshot_id`; each later query must name the next
//!   part of that snapshot, else the session is closed. A query's `request_id` must be 16 bytes, not all zero; each
//!   report echoes it. A new part-0 query replaces the held snapshot; the last part releases it.
//! - **HelloAck**: role `Lb`, this pid, the launch's `NVSTX_INSTANCE_TOKEN` (read once at start, never logged), the
//!   interim loaded-artifact digest (SHA-256 of this executable), this release's version and `ns-metrics.v1`.
//! - **Launch** (slice 1b-2): the agent's lb launcher (`nv-stx-agent` `mgmt::lb_launch`) starts the lb through the
//!   helper's `nv-stx-lb.service` row with a fresh instance token, or adopts a running lb whose `HelloAck` returns the
//!   token of its copy. An lb started without one (by hand, or before the agent launched it) warns once and serves no
//!   SCC (as storage does without one). The no-`provider-cp-021` build has no recorder and serves no SCC at all.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use aws_lc_rs::digest::{Context, SHA256};
use nv_stx_config::instance_token::{INSTANCE_TOKEN_ENV, InstanceToken};
use nv_stx_mgmt_api::scc::{
    self, ARTIFACT_DIGEST_LEN, CAP_NS_METRICS_V1, HelloAck, MAX_PACKET_BYTES,
    NamespaceMetricsQuery, NamespaceMetricsReport, Role, SCC_PROTOCOL_MAJOR, SCC_PROTOCOL_MINOR,
    ScBody, pack_reports,
};
use nv_stx_net::bind::{BindPlan, UnixSeqpacketConn, UnixSeqpacketListener, bind_unix_seqpacket};
use nv_stx_net::proc_ids::{self, ProcessIds};
use nv_stx_net::registry::{self, ListenerId};
use nv_stx_types::topology::ServiceRole;

use crate::pipeline::s3_metrics::{S3RequestMetrics, Snapshot};

/// The agent's account and the socket's group (SEAM-19 §3.7, §3.9).
pub(crate) const AGENT_ACCOUNT: &str = "nvstx-agent";
/// SEAM-12 `svc.supervisor`.
const SUPERVISOR_ROW: ListenerId = ListenerId(0x0005);
/// Agent connections served at once.
const MAX_AGENT_CONNECTIONS: usize = 2;
/// Largest executable read for the interim artifact digest.
const EXE_MAX: u64 = 1 << 30;
/// `request_id` length (SEAM-02 `RequestId`, raw).
const REQUEST_ID_LEN: usize = 16;

/// Where a session's snapshot comes from: the recorder in service, a fixed snapshot in tests.
pub(crate) trait SnapshotSource: Send + Sync {
    /// Every held namespace's families, with the recorder's epoch and dropped points.
    fn snapshot(&self) -> Snapshot;
}

impl SnapshotSource for S3RequestMetrics {
    fn snapshot(&self) -> Snapshot {
        S3RequestMetrics::snapshot(self)
    }
}

/// What this launch says in `HelloAck`.
///
/// Ruling R12: the third copy of `SccLaunch::from_process`, beside nv-stx-storage's
/// (`services/nv-stx-storage/src/scc_metadata.rs` `SccLaunch`) and nv-stx-kms's (`services/nv-stx-kms/src/supervisor.rs`
/// `SccLaunch::new`); the three converge when the SEAM-19 manifest digest reaches the process.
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
    /// The launch from its token and loaded-artifact digest.
    pub(crate) fn new(token: InstanceToken, digest: [u8; ARTIFACT_DIGEST_LEN]) -> Self {
        Self { token, digest }
    }

    /// This process's launch: the token from `NVSTX_INSTANCE_TOKEN` and the interim digest of this executable.
    ///
    /// # Errors
    /// The variable is absent or malformed, or the executable cannot be read.
    pub(crate) fn from_process() -> Result<Self, String> {
        let token = InstanceToken::from_env(std::env::var_os(INSTANCE_TOKEN_ENV).as_deref())
            .map_err(|e| format!("{INSTANCE_TOKEN_ENV}: {e}"))?;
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
        Ok(Self::new(token, digest))
    }

    fn hello_ack(&self) -> HelloAck {
        HelloAck {
            protocol_major: SCC_PROTOCOL_MAJOR,
            protocol_minor: SCC_PROTOCOL_MINOR,
            role: Role::Lb as i32,
            pid: std::process::id(),
            instance_token: self.token.wire_bytes().to_vec(),
            loaded_artifact_digest: self.digest.to_vec(),
            release_version: env!("CARGO_PKG_VERSION").to_owned(),
            capabilities: vec![CAP_NS_METRICS_V1.to_owned()],
        }
    }
}

/// What a session does after one packet.
#[derive(Debug, PartialEq)]
pub(crate) enum Next {
    /// Send these packets (possibly none) and read on.
    Answer(Vec<ScBody>),
    /// Close the connection unanswered.
    Close(&'static str),
}

/// The snapshot a session holds between parts.
struct Held {
    snapshot_id: u64,
    parts: Vec<NamespaceMetricsReport>,
    next: u32,
}

/// One agent session's state (module docs "Session"): no I/O, so the tests drive it packet by packet.
pub(crate) struct Session<'a, S: SnapshotSource + ?Sized> {
    launch: &'a SccLaunch,
    source: &'a S,
    opened: bool,
    last_snapshot_id: u64,
    held: Option<Held>,
}

impl<'a, S: SnapshotSource + ?Sized> Session<'a, S> {
    pub(crate) fn new(launch: &'a SccLaunch, source: &'a S) -> Self {
        Self {
            launch,
            source,
            opened: false,
            last_snapshot_id: 0,
            held: None,
        }
    }

    /// Takes one received packet.
    pub(crate) fn on_packet(&mut self, packet: &[u8]) -> Next {
        let body = match scc::decode_packet(packet) {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(refusal = %e, "SCC packet refused; supervisor connection closed");
                return Next::Close("undecodable packet");
            }
        };
        match (self.opened, body) {
            (false, ScBody::Hello(h)) => match scc::check_hello(&h) {
                Ok(()) => {
                    self.opened = true;
                    Next::Answer(vec![ScBody::HelloAck(self.launch.hello_ack())])
                }
                Err(e) => {
                    tracing::warn!(refusal = %e, "SCC Hello refused");
                    Next::Close("Hello refused")
                }
            },
            (false, _) => Next::Close("an SCC session must open with Hello"),
            (true, ScBody::Hello(_)) => Next::Close("a second Hello"),
            (true, ScBody::NamespaceMetricsQuery(q)) => self.query(&q),
            (true, _) => Next::Close("a message the lb does not accept"),
        }
    }

    /// One namespace metrics query (module docs "Session").
    fn query(&mut self, q: &NamespaceMetricsQuery) -> Next {
        if q.request_id.len() != REQUEST_ID_LEN || q.request_id.iter().all(|b| *b == 0) {
            tracing::warn!("SCC namespace metrics query refused: a malformed request_id");
            return Next::Close("a malformed request_id");
        }
        if q.part == 0 && q.snapshot_id == 0 {
            self.held = Some(self.take_snapshot());
        }
        let Some(held) = self.held.as_mut() else {
            tracing::warn!(
                part = q.part,
                "SCC namespace metrics query refused: no snapshot held"
            );
            return Next::Close("a namespace metrics part without a held snapshot");
        };
        // part 0 asks for a new snapshot (ID 0); every later part names the held one
        let want_id = if q.part == 0 { 0 } else { held.snapshot_id };
        if q.snapshot_id != want_id || q.part != held.next {
            tracing::warn!(
                part = q.part,
                expected_part = held.next,
                same_snapshot = q.snapshot_id == held.snapshot_id,
                "SCC namespace metrics query refused: not the next part of the held snapshot"
            );
            self.held = None;
            return Next::Close("not the next part of the held snapshot");
        }
        let Some(part) = held.parts.get(q.part as usize) else {
            self.held = None;
            return Next::Close("a namespace metrics part past the last");
        };
        let mut report = part.clone();
        report.request_id.clone_from(&q.request_id);
        held.next = held.next.saturating_add(1);
        if report.last {
            self.held = None;
        }
        Next::Answer(vec![ScBody::NamespaceMetricsReport(report)])
    }

    /// The recorder's snapshot, packed under the next snapshot ID.
    fn take_snapshot(&mut self) -> Held {
        let s = self.source.snapshot();
        self.last_snapshot_id = self.last_snapshot_id.wrapping_add(1).max(1);
        let namespaces: Vec<_> = s
            .namespaces
            .into_iter()
            .map(|n| (n.namespace, n.families))
            .collect();
        let packed = pack_reports(
            self.last_snapshot_id,
            s.epoch,
            s.series_dropped,
            &namespaces,
        );
        if packed.families_left_out > 0 || packed.samples_left_out > 0 {
            tracing::warn!(
                families_left_out = packed.families_left_out,
                samples_left_out = packed.samples_left_out,
                "lb namespace metrics snapshot: series past the report bounds left out"
            );
        }
        Held {
            snapshot_id: self.last_snapshot_id,
            parts: packed.parts,
            next: 0,
        }
    }
}

/// The bound supervisor socket, the agent's uid and the connections being served.
pub(crate) struct Endpoint {
    listener: UnixSeqpacketListener,
    agent_uid: u32,
    ids: ProcessIds,
    launch: SccLaunch,
    serving: AtomicUsize,
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Endpoint")
            .field("path", &self.listener.path())
            .field("agent_uid", &self.agent_uid)
            .finish_non_exhaustive()
    }
}

/// Binds the supervisor socket under `runtime` (module docs "Socket") for `launch`; `agent_uid` and `agent_gid` are
/// the agent account's.
///
/// # Errors
/// The registry row is missing, or the `Binder` refuses (a directory, mode, group or socket refusal).
pub(crate) fn bind(
    runtime: &Path,
    agent_uid: u32,
    agent_gid: u32,
    launch: SccLaunch,
) -> Result<Endpoint, String> {
    let ids = proc_ids::current().map_err(|e| format!("uid view: {e:?}"))?;
    let spec = registry::listener(SUPERVISOR_ROW).ok_or("listener 0x0005 is not registered")?;
    let template = spec
        .default_socket
        .ok_or("listener 0x0005 has no socket path")?;
    let listener = bind_unix_seqpacket(
        spec,
        &BindPlan::Unix { path: template },
        runtime,
        Some(agent_gid),
        ServiceRole::Lb,
    )
    .map_err(|e| format!("bind the lb supervisor socket: {e:?}"))?;
    tracing::info!(path = %listener.path().display(), agent_uid, "lb supervisor socket bound (SCC namespace metrics)");
    Ok(Endpoint {
        listener,
        agent_uid,
        ids,
        launch,
        serving: AtomicUsize::new(0),
    })
}

/// Serves one accepted connection until it closes (module docs "Peer", "Packets").
fn serve_agent<S: SnapshotSource + ?Sized>(
    ep: &Endpoint,
    source: &S,
    conn: &UnixSeqpacketConn,
    peer_uid: u32,
) -> Result<u32, String> {
    if let Err(why) = proc_ids::peer_uid_allowed(peer_uid, &[ep.agent_uid], ep.ids) {
        tracing::warn!(peer_uid, refusal = %why, "supervisor socket peer refused");
        return Err(format!("peer refused: {why}"));
    }
    let mut session = Session::new(&ep.launch, source);
    let mut buf = vec![0u8; MAX_PACKET_BYTES];
    let mut packets = 0u32;
    loop {
        let n = match conn.recv(&mut buf) {
            Ok(0) => return Ok(packets),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("recv: {e}")),
        };
        packets = packets.saturating_add(1);
        match session.on_packet(buf.get(..n).unwrap_or_default()) {
            Next::Close(why) => return Err(why.to_owned()),
            Next::Answer(out) => {
                for body in out {
                    let bytes = scc::encode_packet(body).map_err(|e| format!("encode: {e}"))?;
                    conn.send(&bytes).map_err(|e| format!("send: {e}"))?;
                }
            }
        }
    }
}

/// Accepts agent connections for ever, one thread each, at most [`MAX_AGENT_CONNECTIONS`] at once.
pub(crate) fn accept_loop<S: SnapshotSource + ?Sized + 'static>(
    ep: &Arc<Endpoint>,
    source: &Arc<S>,
) {
    loop {
        let (conn, cred) = match ep.listener.accept() {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = ?e, "supervisor accept failed");
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        let peer_uid = cred.uid();
        if ep.serving.fetch_add(1, Ordering::AcqRel) >= MAX_AGENT_CONNECTIONS {
            ep.serving.fetch_sub(1, Ordering::AcqRel);
            tracing::warn!(peer_uid, "supervisor socket busy: connection closed unread");
            continue;
        }
        let (ep2, s) = (Arc::clone(ep), Arc::clone(source));
        let spawned = std::thread::Builder::new()
            .name("lb-scc".to_owned())
            .spawn(move || {
                match serve_agent(&ep2, &*s, &conn, peer_uid) {
                    Ok(packets) => tracing::debug!(packets, "supervisor connection ended"),
                    Err(e) => tracing::warn!(error = %e, "supervisor connection closed"),
                }
                ep2.serving.fetch_sub(1, Ordering::AcqRel);
            });
        if let Err(e) = spawned {
            ep.serving.fetch_sub(1, Ordering::AcqRel);
            tracing::error!(error = %e, "supervisor connection thread could not start");
        }
    }
}

/// Serves the lb's supervisor channel under `runtime` for `metrics` on its own threads, or warns and serves nothing
/// (module docs "Launch"): without a launch identity, an agent account or group, or a socket the `Binder` accepts.
pub(crate) fn start(runtime: &Path, metrics: Arc<S3RequestMetrics>) {
    let launch = match SccLaunch::from_process() {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!(reason = %e, "lb supervisor channel not served: no launch identity");
            return;
        }
    };
    let ids = (
        proc_ids::read_account_uid(AGENT_ACCOUNT),
        nv_stx_net::bind::read_group_gid(AGENT_ACCOUNT),
    );
    let (Ok(uid), Ok(gid)) = ids else {
        tracing::warn!(
            account = AGENT_ACCOUNT,
            "lb supervisor channel not served: no agent account or group"
        );
        return;
    };
    let ep = match bind(runtime, uid, gid, launch) {
        Ok(ep) => Arc::new(ep),
        Err(e) => {
            tracing::error!(reason = %e, "lb supervisor channel not served: the socket was refused");
            return;
        }
    };
    let spawned = std::thread::Builder::new()
        .name("lb-scc-accept".to_owned())
        .spawn(move || accept_loop(&ep, &metrics));
    if let Err(e) = spawned {
        tracing::error!(error = %e, "lb supervisor channel: the accept thread did not start");
    }
}

// pub(crate): the pipeline's end-to-end test drives a real request's snapshot through this session (`Bridge`)
#[cfg(test)]
pub(crate) mod tests;
