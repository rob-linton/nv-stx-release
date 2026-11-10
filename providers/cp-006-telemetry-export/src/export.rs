//! CP-006's OTLP metrics exporter (S4.22 S2b-2; SEAM-18 §3.29, OTLP export profile v1
//! `schemas/telemetry/otlp-export-profile.v1.md`).
//!
//! - **Configuration.** The agent's `CONFIG_APPLY` carries the node's export sinks pinned to the S1 generation
//!   ([`Exporter::apply`]). The body is re-checked with `SinkSet::configure`; an older generation is refused and changes
//!   nothing, the same generation again (after a reconnect) is a no-op, and a newer one replaces every sink. Each
//!   `otlp` sink with the `metrics` plane gets one E-10 [`EgressGrant`] (SEAM-12 §3.5; nv-stx8's Q12/Q13): owner
//!   `Provider("cp-006")`, exactly the endpoint's scheme, host and port, `enabled_by` the generation, identified by
//!   (generation, sink name) with no minted 0x0049. Replacing the set drops the old grants, so nothing dials under
//!   them again; with no sinks there are no grants.
//! - **Snapshot.** Each round the exporter calls the host method `metrics_snapshot` (`REQUEST`, ruling Q1) with the
//!   status of the sinks it applied, and gets the node's system-scope families back.
//! - **Encoding.** S2b-1's `export::otlp` encoder. Both timestamps come from one wall-clock read per round, and the
//!   producer epoch (`start_time_unix_nano`) is re-anchored when the producer restarted (its `producer_instance`
//!   changed) or the wall clock stepped back below it, so a clock step never refuses every export
//!   (`StartAfterTime`, S2b-1 review LOW-3).
//! - **Delivery.** One HTTP/1.1 `POST` per sink over TLS 1.3 (`tls.external`, the grant's server identity, the
//!   provider's trust anchors only), after `egress::connect` authorized every resolved address. A redirect is never
//!   followed (`NET_EGRESS_REDIRECT_DENIED`); a refused dial is `NET_EGRESS_DENIED`, logged with the grant's identity
//!   and the reason only. 429, 502, 503, 504 and connection, TLS or timeout failures are retried with exponential
//!   backoff and jitter from 1 s, at most 5 min a wait, `Retry-After` honoured within those bounds, until the batch's
//!   retry budget is spent (profile v1 §3, S2b-1 review MED-1). A `200` is read as a profile-v1 response only when its
//!   `Content-Type` says so. Every other answer rejects the batch.
//!
//! The exporter runs on its own thread, off every request path: an export failure is counted on its sink and changes
//! nothing else (SEAM-18 INV-TEL-36).

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use nv_stx_net::egress::{
    self, Destination, EgressGrant, EgressOwner, EgressPolicy, EgressPurpose, Resolve,
    ServerIdentity, Target,
};
use nv_stx_net::error::NetError;
use nv_stx_net::plane::NetworkPlane;
use nv_stx_net::tls::{ClientTlsPolicy, client_config};
use nv_stx_provider_sdk::nvpv::{RequestError, Requester};
use nv_stx_telemetry::export::channel::{self, SinkStatus, SnapshotRequest};
use nv_stx_telemetry::export::otlp::{self, SystemSnapshot};
use nv_stx_telemetry::export::sink::{Plane, SinkKind};
use nv_stx_types::generation::ConfigGeneration;
use prost::Message;
use rustls::pki_types::CertificateDer;

use crate::http;
use crate::provider::EnvError;

/// The grant owner of every CP-006 dial (SEAM-12 §3.5, nv-stx8's Q13).
pub const OWNER: EgressOwner = EgressOwner::Provider("cp-006");
/// The trust-anchor name of every E-10 grant: the PEM file [`ENV_TRUST_ANCHORS`] names.
pub const TRUST_ANCHOR: &str = "ca_file:cp-006";
/// The PEM file of the CA certificates an OTLP collector's server certificate is verified against (optional; with
/// none, every export fails as `no_trust_anchor`). Never the OS store (SEAM-01 INV-WS-53).
pub const ENV_TRUST_ANCHORS: &str = "NVSTX_CP006_TRUST_ANCHORS";
/// The largest trust-anchor file read.
const MAX_ANCHOR_BYTES: u64 = 1 << 20;
/// CP-006's family index in its `HELLO` (it offers exactly one family).
pub const FAMILY_INDEX: u16 = 0;
/// The time between export rounds.
pub const INTERVAL: Duration = Duration::from_secs(15);
/// How long a `metrics_snapshot` request may wait for its answer.
pub const REQUEST_DEADLINE: Duration = Duration::from_secs(10);
/// The read and write timeout of one exchange with a collector.
pub const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// The retry schedule of one batch (profile v1 §3; SEAM-18 §3.29 reconnect backoff).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Backoff {
    /// The first wait.
    pub initial: Duration,
    /// The longest wait.
    pub cap: Duration,
    /// The most waiting one batch may do before it is given up (and counted failed).
    pub budget: Duration,
}

impl Backoff {
    /// 1 s doubling to 5 min, at most 60 s of waiting per batch in this slice (the spool and its long backoff are S3).
    pub const PROFILE_V1: Self = Self {
        initial: Duration::from_secs(1),
        cap: Duration::from_secs(300),
        budget: Duration::from_secs(60),
    };
}

/// What the exporter dials with and how it waits: the production values, or a test's.
#[derive(Clone)]
pub struct ExportEnv {
    /// Judges every resolved address (production: `ProductionPolicy`).
    pub policy: Arc<dyn EgressPolicy>,
    /// Name resolution (production: the system resolver).
    pub resolver: Arc<dyn Resolve>,
    /// The `tls.external` client configuration over the trust anchors; `None` when there is no usable anchor.
    pub tls: Option<Arc<rustls::ClientConfig>>,
    /// The wall clock, Unix nanoseconds: the one source of both OTLP timestamps.
    pub wall_ns: Arc<dyn Fn() -> u64 + Send + Sync>,
    /// How a retry waits.
    pub sleep: Arc<dyn Fn(Duration) + Send + Sync>,
    /// The retry schedule.
    pub backoff: Backoff,
    /// Read and write timeout of one exchange.
    pub io_timeout: Duration,
}

impl std::fmt::Debug for ExportEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportEnv")
            .field("tls", &self.tls.is_some())
            .field("backoff", &self.backoff)
            .finish_non_exhaustive()
    }
}

/// The wall clock in Unix nanoseconds. Telemetry timestamps are display data, never authority (SEAM-18 INV-TEL-25),
/// so the host clock is read directly; a clock before 1970 reads as 0.
fn wall_ns() -> u64 {
    // the exporter's one wall-clock read: OTLP timestamps describe, they never decide (SEAM-06 trusted time not needed)
    #[allow(clippy::disallowed_methods)]
    let now = std::time::SystemTime::now();
    now.duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

impl ExportEnv {
    /// The production environment over `anchors`: `ProductionPolicy`, the system resolver, the host clock,
    /// [`Backoff::PROFILE_V1`] and [`IO_TIMEOUT`].
    #[must_use]
    pub fn production(anchors: &[CertificateDer<'static>]) -> Self {
        Self {
            policy: Arc::new(egress::ProductionPolicy),
            resolver: Arc::new(egress::SystemResolver),
            tls: client_config(ClientTlsPolicy::External, anchors)
                .ok()
                .map(Arc::new),
            wall_ns: Arc::new(wall_ns),
            sleep: Arc::new(std::thread::sleep),
            backoff: Backoff::PROFILE_V1,
            io_timeout: IO_TIMEOUT,
        }
    }
}

/// Reads the trust anchors [`ENV_TRUST_ANCHORS`] names through `get`: none when it is unset.
///
/// # Errors
/// [`EnvError`] (exit 78) naming the variable when the file cannot be read, is over 1 MiB, or holds no certificate.
pub fn anchors_from_env(
    get: impl Fn(&str) -> Option<String>,
) -> Result<Vec<CertificateDer<'static>>, EnvError> {
    use rustls::pki_types::pem::PemObject;
    use std::io::Read;
    let Some(path) = get(ENV_TRUST_ANCHORS) else {
        return Ok(Vec::new());
    };
    let err = |reason| EnvError {
        variable: ENV_TRUST_ANCHORS,
        reason,
    };
    let mut pem = Vec::new();
    std::fs::File::open(&path)
        .and_then(|f| {
            f.take(MAX_ANCHOR_BYTES.saturating_add(1))
                .read_to_end(&mut pem)
        })
        .map_err(|_| err("names a file that cannot be read"))?;
    if pem.len() as u64 > MAX_ANCHOR_BYTES {
        return Err(err("names a file over 1 MiB"));
    }
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<_, _>>()
        .map_err(|_| err("names a file that is not PEM certificates"))?;
    if certs.is_empty() {
        return Err(err("names a file with no certificate"));
    }
    Ok(certs)
}

/// One sink's exporter, derived from its configured sink at apply.
struct SinkRt {
    name: String,
    grant: EgressGrant,
    target: Target,
    /// The `Host` header: the endpoint's authority as configured.
    authority: String,
    /// The request target: the endpoint's path with `v1/metrics` appended.
    path: String,
    status: SinkStatus,
}

/// What [`Exporter::apply`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplyOutcome {
    /// The generation replaced the previous one, with this many OTLP metrics sinks.
    Applied {
        /// The sinks exported to.
        sinks: usize,
    },
    /// The generation was already applied (a re-send after a reconnect): nothing changed.
    Unchanged,
    /// An older generation: refused, nothing changed.
    Stale,
    /// The body of a newer generation was refused (it fails `configure`, or an endpoint has no grant form). Fail
    /// closed (XO ruling on S2b-2 review MED-3): the refused generation may be the operator removing a sink, so every
    /// sink of the previous generation is dropped with its grant, and nothing is exported until a newer generation
    /// applies.
    Refused,
}

/// The exporter's state, shared by the session (configuration) and the export thread.
#[derive(Default)]
pub struct Exporter {
    generation: u64,
    sinks: Vec<SinkRt>,
    /// `(producer_instance, epoch_ns)`: the producer epoch and the producer it belongs to.
    epoch: Option<(u64, u64)>,
}

impl std::fmt::Debug for Exporter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Exporter")
            .field("generation", &self.generation)
            .field("sinks", &self.sinks.len())
            .finish_non_exhaustive()
    }
}

/// An endpoint in the forms a grant and a request need.
struct Parsed {
    destination: Destination,
    target: Target,
    identity: String,
    authority: String,
    path: String,
}

/// Splits an `https://<host>[:<port>][/<path>]` endpoint (already checked by `SinkSet::configure`): an IP literal is a
/// literal `Addr` grant, a name a `Host` grant; the request target is the path with `v1/metrics` appended after one
/// `/` (profile v1 §2, the base-endpoint rule).
fn parse_endpoint(endpoint: &str) -> Option<Parsed> {
    let rest = endpoint.strip_prefix("https://")?;
    let (authority, base) = rest.find('/').map_or((rest, ""), |i| rest.split_at(i));
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, after) = v6.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if after.is_empty() => 443,
            None => return None,
        };
        (h, port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h, p.parse().ok()?),
            None => (authority, 443),
        }
    };
    if host.is_empty() || port == 0 {
        return None;
    }
    let base = base.trim_end_matches('/');
    let path = format!("{base}/v1/metrics");
    let (destination, target, identity) = match host.parse::<IpAddr>() {
        Ok(ip) => {
            let a = SocketAddr::new(ip, port);
            (Destination::Addr(a), Target::Addr(a), ip.to_string())
        }
        Err(_) => (
            Destination::Host {
                name: host.to_owned(),
                port,
            },
            Target::Host {
                name: host.to_owned(),
                port,
            },
            host.to_owned(),
        ),
    };
    Some(Parsed {
        destination,
        target,
        identity,
        authority: authority.to_owned(),
        path,
    })
}

fn lock(m: &Mutex<Exporter>) -> MutexGuard<'_, Exporter> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Exporter {
    /// Applies a `CONFIG_APPLY` of `generation` with the sink `body`.
    pub fn apply(&mut self, generation: u64, body: &[u8]) -> ApplyOutcome {
        // SEAM-12 INV-NET-28: a stale generation is refused and never revives the grants it named (nv-stx8's Q13)
        if generation < self.generation {
            return ApplyOutcome::Stale;
        }
        if generation == self.generation {
            return ApplyOutcome::Unchanged;
        }
        let (Ok(set), Some(enabled_by)) = (
            channel::decode_config(body),
            ConfigGeneration::new(generation),
        ) else {
            return self.revoke(generation);
        };
        let mut sinks = Vec::new();
        for s in set
            .export_sinks()
            .filter(|s| s.kind() == SinkKind::Otlp && s.planes().contains(Plane::Metrics))
        {
            let Some(p) = parse_endpoint(s.endpoint()) else {
                return self.revoke(generation);
            };
            // SEAM-12 INV-NET-28: one E-10 grant per sink, exactly its scheme, host and port, enabled by this generation
            let mut grant = EgressGrant::new(
                None,
                OWNER,
                EgressPurpose::E10,
                NetworkPlane::External,
                p.destination,
                ServerIdentity {
                    dns_name: p.identity,
                    trust_anchor: TRUST_ANCHOR.to_owned(),
                },
                enabled_by,
            );
            grant.config_name = Some(s.name().to_owned());
            sinks.push(SinkRt {
                name: s.name().to_owned(),
                grant,
                target: p.target,
                authority: p.authority,
                path: p.path,
                status: SinkStatus {
                    name: s.name().to_owned(),
                    ..SinkStatus::default()
                },
            });
        }
        // the previous generation's grants are dropped here: nothing dials under them again
        self.generation = generation;
        self.sinks = sinks;
        ApplyOutcome::Applied {
            sinks: self.sinks.len(),
        }
    }

    /// A newer `generation` was refused: every sink of the previous generation is dropped with its grant, and the
    /// refused generation is recorded, so neither it nor an older one revives them (fail closed).
    fn revoke(&mut self, generation: u64) -> ApplyOutcome {
        // SEAM-12 INV-NET-28: a refused generation revokes the grants of the one before it; no egress under them again
        let dropped = self.sinks.len();
        self.generation = generation;
        self.sinks.clear();
        tracing::warn!(
            generation,
            dropped,
            "otlp export: configuration refused; every sink and grant of the previous generation revoked"
        );
        ApplyOutcome::Refused
    }

    /// Whether `grant` is one of the generation applied now: the only grants anything may dial under.
    fn admits(&self, grant: &EgressGrant) -> bool {
        self.sinks.iter().any(|s| s.grant == *grant)
    }

    /// What one round sends: each sink of the generation applied now, with its grant.
    fn jobs(&self) -> Vec<Job> {
        self.sinks
            .iter()
            .map(|s| Job {
                name: s.name.clone(),
                grant: s.grant.clone(),
                target: s.target.clone(),
                authority: s.authority.clone(),
                path: s.path.clone(),
            })
            .collect()
    }

    /// The generation applied (0 when none).
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Whether any sink is exported to.
    #[must_use]
    pub fn has_sinks(&self) -> bool {
        !self.sinks.is_empty()
    }

    /// The status of every sink, in configuration order.
    #[must_use]
    pub fn status(&self) -> Vec<SinkStatus> {
        self.sinks.iter().map(|s| s.status.clone()).collect()
    }

    /// The `metrics_snapshot` request body: the generation and its sinks' status.
    #[must_use]
    pub fn status_request(&self) -> SnapshotRequest {
        SnapshotRequest {
            generation: self.generation,
            sinks: self.status(),
        }
    }

    /// The producer epoch for a snapshot of `producer` observed at `now_ns`: kept while the producer is the same and
    /// the epoch is not after `now_ns`, otherwise re-anchored at `now_ns`.
    fn anchor(&mut self, producer: u64, now_ns: u64) -> u64 {
        match self.epoch {
            Some((p, e)) if p == producer && e <= now_ns => e,
            // a first snapshot, a producer restart, or a wall clock stepped back below the epoch: a new cumulative
            // series starts now, so start_time is never after time (S2b-1 review LOW-3)
            _ => {
                self.epoch = Some((producer, now_ns));
                now_ns
            }
        }
    }
}

/// One sink's work for a round, copied out of the shared state so no lock is held over the network.
struct Job {
    name: String,
    grant: EgressGrant,
    target: Target,
    authority: String,
    path: String,
}

/// What one attempt got.
enum Attempt {
    /// A `200` the profile accepts, with the data points the collector rejected.
    Accepted(u64),
    /// A retryable failure, with the server's `Retry-After`.
    Retry(Option<Duration>),
    /// The batch is given up (the reason, for the log).
    Failed(&'static str),
}

/// The status of a `200` (S2b-1 review note: the `Content-Type` is checked before `partial_success` is decoded): an
/// empty body accepts; a non-empty body is read only as `application/x-protobuf`.
fn accepted(r: &http::Response) -> Attempt {
    if r.body.is_empty() {
        return Attempt::Accepted(0);
    }
    if r.content_type.as_deref() != Some(otlp::CONTENT_TYPE) {
        return Attempt::Failed("content_type");
    }
    match otlp::rejected_data_points(&r.body) {
        Ok(n) => Attempt::Accepted(n),
        Err(_) => Attempt::Failed("malformed_response"),
    }
}

/// Classifies one response (profile v1 §3).
fn classify(r: &http::Response, grant: &EgressGrant) -> Attempt {
    match r.status {
        200 => accepted(r),
        // profile v1 §3 (S2b-1 review MED-1): the OTLP/HTTP retryable statuses
        429 | 502 | 503 | 504 => Attempt::Retry(r.retry_after_s.map(Duration::from_secs)),
        300..=399 => {
            // SEAM-12 INV-NET-28: a redirect is never followed; the grant's policy is Deny
            if let Err(e) = grant.redirect() {
                tracing::warn!(
                    grant = %grant.log_id(),
                    reason = "redirect",
                    code = ?e.code().name(),
                    "otlp export: redirect refused"
                );
            }
            Attempt::Failed("redirect")
        }
        _ => Attempt::Failed("rejected"),
    }
}

/// One `POST` of `body` to `job`'s sink: dial under the grant, TLS, then the exchange.
fn attempt(state: &Mutex<Exporter>, job: &Job, env: &ExportEnv, body: &[u8]) -> Attempt {
    // SEAM-12 INV-NET-28: a grant a newer generation replaced or revoked is never dialled under again, even by a
    // batch already in flight (each retry is checked)
    let admitted = lock(state).admits(&job.grant);
    if !admitted {
        tracing::warn!(
            grant = %job.grant.log_id(),
            reason = "revoked",
            code = "NET_EGRESS_DENIED",
            "otlp export: dial refused"
        );
        return Attempt::Failed("egress_denied");
    }
    let now_ms = (env.wall_ns)() / 1_000_000;
    // SEAM-12 INV-NET-28: the only dial is egress::connect under the sink's grant, every resolved address judged first
    let tcp = match egress::connect(
        &job.grant,
        &job.target,
        env.policy.as_ref(),
        env.resolver.as_ref(),
        now_ms,
    ) {
        Ok((tcp, _permit)) => tcp,
        Err(NetError::EgressDenied { reason }) => {
            // the grant's identity and the reason only: never the endpoint or an address (class S3)
            tracing::warn!(
                grant = %job.grant.log_id(),
                reason = reason.as_str(),
                code = "NET_EGRESS_DENIED",
                "otlp export: dial refused"
            );
            return Attempt::Failed("egress_denied");
        }
        Err(_) => return Attempt::Retry(None),
    };
    if tcp.set_read_timeout(Some(env.io_timeout)).is_err()
        || tcp.set_write_timeout(Some(env.io_timeout)).is_err()
    {
        return Attempt::Retry(None);
    }
    let Some(tls) = env.tls.clone() else {
        return Attempt::Failed("no_trust_anchor");
    };
    let Ok(server_name) = job
        .grant
        .server_identity
        .server_name_for(&job.grant.destination)
    else {
        return Attempt::Failed("server_identity");
    };
    let Ok(conn) = rustls::ClientConnection::new(tls, server_name) else {
        return Attempt::Failed("tls");
    };
    let mut stream = rustls::StreamOwned::new(conn, tcp);
    match http::post(
        &mut stream,
        &job.authority,
        &job.path,
        otlp::CONTENT_TYPE,
        body,
    ) {
        Ok(r) => classify(&r, &job.grant),
        // connection, TLS and timeout failures are retried like 429/503 (profile v1 §3)
        Err(_) => Attempt::Retry(None),
    }
}

/// A cheap jitter source for the backoff (not a secret): xorshift over the wall clock.
fn jitter(seed: u64, d: Duration) -> Duration {
    let mut x = seed | 1;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    let ms = u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
    let half = ms / 2;
    // between half the delay and the whole delay
    Duration::from_millis(half.saturating_add(x % half.saturating_add(1)))
}

/// Sends `body` to `job`'s sink with the profile's retries.
///
/// # Errors
/// Why the batch was given up.
fn send(
    state: &Mutex<Exporter>,
    job: &Job,
    env: &ExportEnv,
    body: &[u8],
) -> Result<u64, &'static str> {
    let mut delay = env.backoff.initial;
    let mut spent = Duration::ZERO;
    loop {
        match attempt(state, job, env, body) {
            Attempt::Accepted(n) => return Ok(n),
            Attempt::Failed(why) => return Err(why),
            Attempt::Retry(after) => {
                // Retry-After is honoured within the backoff bounds; otherwise the jittered exponential delay
                let wait = after.map_or_else(
                    || jitter((env.wall_ns)(), delay),
                    |a| a.clamp(env.backoff.initial, env.backoff.cap),
                );
                if spent.saturating_add(wait) > env.backoff.budget {
                    return Err("retries_exhausted");
                }
                (env.sleep)(wait);
                spent = spent.saturating_add(wait);
                delay = delay.saturating_mul(2).min(env.backoff.cap);
            }
        }
    }
}

/// What one round did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Round {
    /// No sink is configured: no request was made.
    Idle,
    /// The snapshot was exported (each sink's outcome is in its status).
    Exported,
    /// The host answered the request with this status, or with a body that is not a snapshot.
    HostRefused(String),
    /// No answer.
    NoAnswer(RequestError),
    /// The snapshot could not be encoded under profile v1.
    NotEncoded,
}

/// Exports one snapshot `body` (a `metrics_snapshot` answer) to every sink of the generation applied now.
pub fn export_snapshot(state: &Mutex<Exporter>, env: &ExportEnv, body: &[u8]) -> Round {
    let Ok(snap) = channel::decode_snapshot(body) else {
        return Round::HostRefused("snapshot".to_owned());
    };
    // one clock read gives both timestamps (S2b-1 review LOW-3)
    let now = (env.wall_ns)();
    let (generation, jobs, start) = {
        let mut st = lock(state);
        let start = st.anchor(snap.producer_instance, now);
        (st.generation, st.jobs(), start)
    };
    let request = otlp::encode(&SystemSnapshot {
        service_name: &snap.service_name,
        service_instance_id: &snap.service_instance_id,
        start_time_unix_nano: start,
        time_unix_nano: now,
        families: &snap.families,
    });
    let Ok(request) = request else {
        tracing::warn!("otlp export: the snapshot does not encode under profile v1");
        return Round::NotEncoded;
    };
    for job in jobs {
        let outcome = send(state, &job, env, &request);
        let done_ms = (env.wall_ns)() / 1_000_000;
        let mut st = lock(state);
        // a newer generation applied meanwhile owns the status from now on
        if st.generation != generation {
            break;
        }
        let Some(s) = st.sinks.iter_mut().find(|s| s.name == job.name) else {
            continue;
        };
        match outcome {
            Ok(rejected) => {
                s.status.exported_batches = s.status.exported_batches.saturating_add(1);
                s.status.last_success_unix_ms = done_ms;
                if rejected > 0 {
                    tracing::info!(sink = %job.name, rejected, "otlp export: the collector rejected data points");
                }
            }
            Err(why) => {
                s.status.failed_batches = s.status.failed_batches.saturating_add(1);
                tracing::warn!(grant = %job.grant.log_id(), reason = why, "otlp export: batch not delivered");
            }
        }
    }
    Round::Exported
}

/// One round: ask the host for a snapshot (reporting the sinks' status), then export it.
pub fn round(state: &Mutex<Exporter>, requester: &Requester, env: &ExportEnv) -> Round {
    let req = {
        let st = lock(state);
        if !st.has_sinks() {
            return Round::Idle;
        }
        st.status_request()
    };
    match requester.request(
        FAMILY_INDEX,
        channel::METHOD_METRICS_SNAPSHOT,
        &req.encode_to_vec(),
        REQUEST_DEADLINE,
    ) {
        Ok(r) if r.status.is_empty() => export_snapshot(state, env, &r.body),
        Ok(r) => Round::HostRefused(r.status),
        Err(e) => Round::NoAnswer(e),
    }
}

/// The export thread: a round every `interval` until `stop` is set.
pub fn run(
    state: &Mutex<Exporter>,
    requester: &Requester,
    env: &ExportEnv,
    interval: Duration,
    stop: &AtomicBool,
) {
    while !stop.load(Ordering::SeqCst) {
        std::thread::sleep(interval);
        match round(state, requester, env) {
            Round::Idle | Round::Exported | Round::NoAnswer(RequestError::NoSession) => {}
            other => tracing::warn!(outcome = ?other, "otlp export: round did not export"),
        }
    }
}

#[cfg(test)]
mod tests;
