//! `lb.readiness` (SEAM-12 §3.3 0x0012, §3.11.1; S5.8 slice 4, WP-D4-08 task 2): the per-pool readiness endpoint
//! HAProxy probes, separate from public S3. A product build binds it when `[readiness]` is configured
//! ([`crate::config::ReadinessConfig`]); a bed build refuses the table (no frontend plane to verify a probe under).
//!
//! * **TLS.** SEAM-12 `tls.service` (`nv_stx_net::tls::service_server_config`: TLS 1.3 only, the service groups, no
//!   0-RTT, ALPN `http/1.1` required), the lb's own `svc` leaf as the server certificate, and [`verify`]'s client
//!   verifier: only a SEAM-13 `frontend` certificate chained to the trust bundle's `frontend` plane whose qualifier is
//!   this lb's ingress group.
//! * **Sources.** (slice 7) Only TCP from `[readiness] allowed_sources` ([`sources`]); any other source is reset at
//!   accept, before the pre-auth gate and the TLS acceptor.
//! * **Evaluation.** nv-stx-net's [`Evaluator`] every [`EVALUATION_PERIOD_MS`] over [`LbInputs`]; probes are answered
//!   from the cached report, never evaluated at probe time (INV-NET-10).
//! * **Requests.** One HTTP/1.1 request per connection: `GET /readiness/v1/pools/{pool}` is 200, 404 or 503 with the
//!   `net-readiness.v1` body; another pool is 503 `not_assigned`; anything else 400, never 404 (404 means draining to
//!   HAProxy).
//!
//! Inputs, slice 4: no S3 front end (a build without CP-021) is `s3_provider_absent`; an empty endpoint directory is
//! `not_assigned` (INV-NET-11); the service decision missing or past its `not_after` is `authority_invalid` or
//! `admission_expired`, and an unsynchronised kernel clock `clock_untrusted` (each fail closed); a storage session down
//! (`STATUS=` degraded) is `metadata_unreachable` (transient); a stop is `draining` (404). Transport capacity and RDMA
//! have no source yet and read as available. The pool, the member and the ingress group come from the configuration until
//! the agent's frontend reconciler delivers the ingress-group record.
//!
//! Drain (slice 8, WP-D4-08 task 3). On a stop the cached report is re-evaluated at once ([`Signals::drain`]) and
//! [`drain_window`] keeps this listener and `lb.s3` open until every frontend source that probed in the last
//! `[readiness] drain_s` has been answered non-200 since the stop and no `lb.s3` connection is open, never past
//! `drain_s`; a second stop signal ends it at once.

use core::convert::Infallible;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use nv_stx_net::bind::{BindPlan, plan_bind};
use nv_stx_net::egress::IpNet;
use nv_stx_net::plane::NodeNetworkConfig;
use nv_stx_net::readiness::{
    EVALUATION_PERIOD_MS, Evaluator, OpaquePoolRef, ReadinessInputs, ReadinessReport,
    ReadinessRequest, ReasonCode, route,
};
use nv_stx_net::registry::ListenerSpec;
use nv_stx_net::tls::{NodeCertSource, ServerIdentity, service_server_config};
use nv_stx_types::generation::{ConfigGeneration, InstanceGeneration};
use nv_stx_types::id::NodeId;
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, watch};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;

use crate::config::{LB_READINESS, LbConfigError, ReadinessConfig, field};
use crate::serve::gate::{ConnPermit, Gate, Limits};
use crate::serve::respond::{Head, HeadSource, read_head};

pub(crate) mod sources;
pub(crate) mod verify;

/// The listener's registry name (SEAM-12 §3.3 0x0012).
pub(crate) const LB_READINESS_NAME: &str = "lb.readiness";
/// The listener's ALPN (§3.3 0x0012: `http/1.1`); `tls.service` requires the client to offer it.
pub(crate) const HTTP_ALPN: &[&[u8]] = &[b"http/1.1"];
/// The largest request head read: a probe's request line and a few headers.
const HEAD_CAP: usize = 4 * 1024;
/// SEAM-12 §3.2: the effective-config schema of a `NodeNetworkConfig`.
const NODE_NETWORK_SCHEMA: u16 = 1;
/// The most probe sources remembered for the drain window (slice 8); past it the longest-silent one is forgotten.
/// `lb.readiness` answers verified `frontend` certificates only, and a group has at most 16 frontends
/// (`nv_stx_net::ingress::MAX_FRONTENDS`).
const MAX_PROBE_SOURCES: usize = 64;

/// SEAM-12 §3.3 row 0x0012 `lb.readiness`, from nv-stx-net's generated `LISTENERS` table; `None` only if the
/// registry lost the row.
pub(crate) fn spec() -> Option<&'static ListenerSpec> {
    nv_stx_net::registry::listener(LB_READINESS)
}

/// SEAM-12 §3.4 steps 2-4 and 6 for `lb.readiness` (`plan_bind`), on the configured `Management` plane binding.
///
/// # Errors
/// A field refusal (78) for a wildcard or absent address, a forbidden plane or a missing registry row.
pub(crate) fn plan(
    r: &ReadinessConfig,
    generation: u64,
    node: NodeId,
) -> Result<SocketAddr, LbConfigError> {
    let config_generation =
        ConfigGeneration::new(generation).ok_or(field("generation", "must be non-zero"))?;
    let node_cfg = NodeNetworkConfig {
        schema: NODE_NETWORK_SCHEMA,
        node_id: node,
        config_generation,
        profile: crate::serve::PROFILE,
        planes: vec![r.management.clone()],
        collapses: Vec::new(),
        listener_overrides: vec![r.listener.clone()],
    };
    let class = crate::serve::interface_class(&r.management.interface);
    let spec = spec().ok_or(field(
        "net.listeners.lb_readiness",
        "lb.readiness is not in the SEAM-12 listener registry",
    ))?;
    // SEAM-12 INV-NET-01: nv-stx-net's plan; a wildcard or absent address, or a Platform interface, is refused here
    match plan_bind(spec, &node_cfg, class, 0) {
        Ok(BindPlan::Inet { addr, .. }) => Ok(addr),
        Ok(BindPlan::Unix { .. } | BindPlan::Skip) => Err(field(
            "net.listeners.lb_readiness",
            "lb.readiness has no TCP bind plan",
        )),
        Err(e) => Err(field(
            "net.management",
            e.code().name().unwrap_or("NET_BIND_REFUSED"),
        )),
    }
}

/// The lb's live state the evaluation reads, written by the start path: the storage sessions' health (`STATUS=`
/// degraded), the stop, the current service decision's `not_after` and server certificate.
#[derive(Default)]
pub(crate) struct Signals {
    degraded: AtomicBool,
    draining: AtomicBool,
    not_after_ms: AtomicU64,
    leaf: RwLock<Option<Arc<CertifiedKey>>>,
    changed: Notify,
    /// Slice 8: each probe source's last answer and whether one since the stop was not 200.
    sources: Mutex<HashMap<IpAddr, Answered>>,
    answered: Notify,
}

/// A probe source's last answer (slice 8).
#[derive(Clone, Copy, Debug)]
struct Answered {
    at: Instant,
    /// Answered non-200 (404 `draining`, or a fail-closed 503) since the stop.
    told: bool,
}

impl core::fmt::Debug for Signals {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Signals")
            .field("degraded", &self.degraded.load(Ordering::Relaxed))
            .field("draining", &self.draining.load(Ordering::Relaxed))
            .field("not_after_ms", &self.not_after_ms.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl Signals {
    /// A storage session is down (q81 degraded), or serving again.
    pub(crate) fn set_degraded(&self, on: bool) {
        self.degraded.store(on, Ordering::Release);
    }

    /// The lb is stopping: readiness answers 404 from the next evaluation, which runs at once.
    pub(crate) fn drain(&self) {
        self.draining.store(true, Ordering::Release);
        self.changed.notify_one();
    }

    /// Slice 8: a probe from `source` was answered `status`. Remembered for the drain window: a non-200 answer once the
    /// lb is draining tells that frontend of the drain.
    pub(crate) fn answered(&self, source: IpAddr, status: u16) {
        let source = source.to_canonical();
        let told = status != 200 && self.draining.load(Ordering::Acquire);
        let at = Instant::now();
        {
            let mut m = self.sources.lock().unwrap_or_else(PoisonError::into_inner);
            if !m.contains_key(&source) && m.len() >= MAX_PROBE_SOURCES {
                let oldest = m.iter().min_by_key(|(_, a)| a.at).map(|(k, _)| *k);
                if let Some(k) = oldest {
                    m.remove(&k);
                }
            }
            let e = m.entry(source).or_insert(Answered { at, told });
            e.at = at;
            e.told |= told;
        }
        self.answered.notify_waiters();
    }

    /// Slice 8: the sources answered at or after `since - lookback` that have not been answered non-200 since the
    /// stop (each is a frontend that may not yet know of the drain).
    fn untold(&self, since: Instant, lookback: Duration) -> usize {
        let from = since.checked_sub(lookback).unwrap_or(since);
        self.sources
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .filter(|a| a.at >= from && !a.told)
            .count()
    }

    /// Slice 8: resolves once [`untold`](Self::untold) is 0.
    async fn told(&self, since: Instant, lookback: Duration) {
        loop {
            let answered = self.answered.notified();
            tokio::pin!(answered);
            // registered before the table is read, so an answer between the two is not missed
            answered.as_mut().enable();
            if self.untold(since, lookback) == 0 {
                return;
            }
            answered.await;
        }
    }

    /// The current service decision's `not_after_ms` and the leaf it certifies (at start and on each refresh).
    pub(crate) fn adopt(&self, not_after_ms: u64, leaf: Arc<CertifiedKey>) {
        self.not_after_ms.store(not_after_ms, Ordering::Release);
        *self.leaf.write().unwrap_or_else(PoisonError::into_inner) = Some(leaf);
    }
}

impl NodeCertSource for Signals {
    fn current(&self) -> Option<Arc<CertifiedKey>> {
        self.leaf
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// The lb's svc leaf and key-store key as `lb.readiness`'s server certificate (the `storage.rpc` client's, S5.6-3a).
pub(crate) fn leaf_of(id: &crate::admission::Identity) -> Option<Arc<CertifiedKey>> {
    let key = nv_stx_identity::tls::mgmt::KeyStoreTlsKey::new(
        Arc::clone(&id.service_key),
        crate::admission::SERVICE_KEY_NAME,
    )
    .ok()?;
    Some(Arc::new(CertifiedKey::new(
        id.service_cert_chain.clone(),
        Arc::new(key),
    )))
}

/// The lb's [`ReadinessInputs`]: its fixed facts and its [`Signals`].
pub(crate) struct LbInputs {
    /// The S3 front end (CP-021) is linked.
    pub(crate) s3: bool,
    /// The endpoint directory's size at load.
    pub(crate) endpoints: usize,
    /// The generation the body reports as `service_generation`. Interim: this lb's SEAM-11 instance generation is not
    /// known to it before the reconciler slice; its service decision's admission generation stands in.
    pub(crate) service_generation: InstanceGeneration,
    /// The trusted clock (the synchronised kernel clock of a product build).
    pub(crate) clock: crate::admission::Clock,
    /// The live state.
    pub(crate) signals: Arc<Signals>,
}

impl ReadinessInputs for LbInputs {
    fn endpoints_loaded(&self, _pool: &OpaquePoolRef) -> Result<(), ReasonCode> {
        // SEAM-12 INV-NET-11: an empty node (no S3 provider, no endpoint) is never pool-ready
        if !self.s3 {
            return Err(ReasonCode::S3ProviderAbsent);
        }
        if self.endpoints == 0 {
            return Err(ReasonCode::NotAssigned);
        }
        Ok(())
    }

    fn service_generation_current(&self) -> Result<InstanceGeneration, ReasonCode> {
        Ok(self.service_generation)
    }

    fn authority_valid(&self) -> Result<(), ReasonCode> {
        // SEAM-12 INV-NET-10: fail closed: no decision, no trusted time or a decision past its not_after
        let not_after = self.signals.not_after_ms.load(Ordering::Acquire);
        if not_after == 0 {
            return Err(ReasonCode::AuthorityInvalid);
        }
        let (now, _) = (self.clock)().ok_or(ReasonCode::ClockUntrusted)?;
        if now >= not_after {
            return Err(ReasonCode::AdmissionExpired);
        }
        Ok(())
    }

    fn metadata_reachable(&self) -> Result<(), ReasonCode> {
        if self.signals.degraded.load(Ordering::Acquire) {
            return Err(ReasonCode::MetadataUnreachable);
        }
        Ok(())
    }

    fn clock_trusted(&self) -> Result<(), ReasonCode> {
        // SEAM-12 INV-NET-32: an untrusted clock is not-ready, never a skipped check
        (self.clock)().map(|_| ()).ok_or(ReasonCode::ClockUntrusted)
    }

    fn transport_capacity(&self) -> Result<(), ReasonCode> {
        // no admitted-capacity source in slice 4 (SEAM-09/SEAM-21 inputs arrive with their owners)
        Ok(())
    }

    fn drain_requested(&self) -> bool {
        self.signals.draining.load(Ordering::Acquire)
    }
}

/// The body's `evaluated_at_ms`: the trusted clock's reading (SEAM-06), 0 when there is none (the answer then says
/// `clock_untrusted`).
fn now_ms(inputs: &LbInputs) -> u64 {
    (inputs.clock)().map_or(0, |(ms, _)| ms)
}

/// The cache probes read: the first evaluation, done now, and its sender.
pub(crate) fn cache(
    evaluator: &mut Evaluator,
    inputs: &LbInputs,
) -> (
    watch::Sender<ReadinessReport>,
    watch::Receiver<ReadinessReport>,
) {
    watch::channel(evaluator.evaluate(inputs, now_ms(inputs)))
}

/// Evaluates every [`EVALUATION_PERIOD_MS`] (and at once on a drain) into `cache`; never ends. A change of state or
/// reason is logged.
pub(crate) async fn evaluate(
    mut evaluator: Evaluator,
    inputs: LbInputs,
    cache: watch::Sender<ReadinessReport>,
) -> Infallible {
    let period = Duration::from_millis(EVALUATION_PERIOD_MS);
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            () = inputs.signals.changed.notified() => {}
        }
        let r = evaluator.evaluate(&inputs, now_ms(&inputs));
        let before = {
            let b = cache.borrow();
            (b.state, b.reason)
        };
        if before != (r.state, r.reason) {
            tracing::info!(
                listener = LB_READINESS_NAME,
                pool = r.pool.as_str(),
                state = r.state.as_str(),
                reason = r.reason.as_str(),
                "pool readiness changed"
            );
        }
        cache.send_replace(r);
    }
}

/// The `tls.service` acceptor of `lb.readiness`: the lb's svc leaf from `signals`, probes judged by `clients`.
///
/// # Errors
/// The rustls refusal, as a static description.
pub(crate) fn acceptor(
    signals: Arc<Signals>,
    clients: Arc<verify::FrontendProbeVerifier>,
) -> Result<TlsAcceptor, &'static str> {
    // SEAM-12 INV-NET-06: nv-stx-net's tls.service as it is: TLS 1.3, no early data, a client certificate mandatory
    service_server_config(ServerIdentity::Node(signals), clients, HTTP_ALPN)
        .map(|c| TlsAcceptor::from(Arc::new(c)))
        .map_err(|_| "nv-stx-net's tls.service configuration for lb.readiness")
}

/// Head reads straight from the TLS stream: the probe class bounds its connections, and no held-bytes tracker runs.
impl HeadSource for BufReader<tokio_rustls::server::TlsStream<TcpStream>> {
    fn returned(&mut self, _n: usize) {}
}

/// How a probe connection ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    Refused,
    HandshakeTimeout,
    HandshakeFailed,
    NoRequest,
    WriteFailed,
    Answered(u16),
}

/// The accept loop of `lb.readiness`, taking TCP only from `allowed`; never returns. Dropping it closes the listener
/// and aborts every connection.
pub(crate) async fn run(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    limits: Limits,
    allowed: Vec<IpNet>,
    cache: watch::Receiver<ReadinessReport>,
    signals: Arc<Signals>,
) -> Infallible {
    let gate = Gate::new(limits);
    let mut fold = sources::RefusalFold::default();
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            accepted = listener.accept() => match accepted {
                // SEAM-12 INV-NET-18: approved HAProxy frontend sources only (§3.3 row 0x0012), checked first: any
                // other source is reset before the gate and the TLS acceptor read a byte
                Ok((tcp, peer)) if !sources::allows(&allowed, peer.ip()) => {
                    crate::serve::refuse(tcp);
                    if let Some(r) = fold.refused(peer.ip(), Instant::now()) {
                        // SEAM-18 INV-TEL-10: a source address is S3 class, so the record names its family only
                        tracing::info!(
                            listener = LB_READINESS_NAME,
                            outcome = "source_not_allowed",
                            source_family = if peer.ip().to_canonical().is_ipv4() { "ipv4" } else { "ipv6" },
                            overflow = r.overflow,
                            suppressed = r.suppressed,
                            refused_total = r.refused_total,
                            "probe connection refused: source not in readiness.allowed_sources"
                        );
                    }
                }
                Ok((tcp, peer)) => match gate.admit(peer.ip()) {
                    Ok(permit) => {
                        let (acceptor, gate, cache) = (acceptor.clone(), Arc::clone(&gate), cache.clone());
                        let signals = Arc::clone(&signals);
                        tasks.spawn(async move {
                            let o = connection(tcp, acceptor, gate, limits, permit, cache).await;
                            // slice 8: the drain window waits until each recent prober has seen the drain
                            if let Outcome::Answered(status) = o {
                                signals.answered(peer.ip(), status);
                            }
                            tracing::debug!(listener = LB_READINESS_NAME, outcome = ?o, "probe connection");
                        });
                    }
                    Err(r) => {
                        // SEAM-12 INV-NET-18: the probe class's budgets; a refusal renders nothing
                        crate::serve::refuse(tcp);
                        tracing::debug!(
                            listener = LB_READINESS_NAME,
                            outcome = ?Outcome::Refused,
                            refusal = ?r,
                            err.code = nv_stx_errors::adm::ADM_PREAUTH_BUDGET.name(),
                            "probe connection refused"
                        );
                    }
                },
                Err(e) => {
                    tracing::warn!(listener = LB_READINESS_NAME, error = %e, "accept failed; backing off");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
}

/// One probe: the handshake permit and the TLS handshake within the handshake deadline, one head within the head
/// deadline, the answer, the close.
async fn connection(
    tcp: TcpStream,
    acceptor: TlsAcceptor,
    gate: Arc<Gate>,
    limits: Limits,
    permit: ConnPermit,
    cache: watch::Receiver<ReadinessReport>,
) -> Outcome {
    let _permit = permit;
    let handshake = tokio::time::timeout(limits.handshake, async {
        let Ok(_slot) = gate.handshake().await else {
            crate::serve::refuse(tcp);
            return Err(Outcome::Refused);
        };
        // SEAM-13 INV-ID-48: the verifier admits only a frontend-plane frontend certificate; anything else fails here
        acceptor
            .accept(tcp)
            .await
            .map_err(|_| Outcome::HandshakeFailed)
    })
    .await;
    let tls = match handshake {
        Ok(Ok(t)) => t,
        Ok(Err(o)) => return o,
        Err(_) => return Outcome::HandshakeTimeout,
    };
    let mut io = BufReader::new(tls);
    let mut buf = vec![0u8; HEAD_CAP];
    let head = tokio::time::timeout(limits.head, read_head(&mut io, &mut buf)).await;
    let line = match head {
        Ok(Ok((Head::Complete, n))) => buf
            .get(..n)
            .and_then(|h| h.split(|b| *b == b'\n').next())
            .and_then(|l| l.strip_suffix(b"\r"))
            .and_then(|l| std::str::from_utf8(l).ok()),
        // a capped head or another request shape is a bad request
        Ok(Ok((Head::Capped, _))) => None,
        Ok(Ok((Head::Eof, _)) | Err(_)) | Err(_) => {
            let _ = tokio::time::timeout(limits.respond, io.shutdown()).await;
            return Outcome::NoRequest;
        }
    };
    let report = cache.borrow().clone();
    let response = answer(line.map_or(ReadinessRequest::Bad, route), &report);
    let status = response.0;
    let sent = tokio::time::timeout(limits.respond, async {
        io.write_all(&response.1).await?;
        io.shutdown().await
    })
    .await;
    if matches!(sent, Ok(Ok(()))) {
        Outcome::Answered(status)
    } else {
        Outcome::WriteFailed
    }
}

/// The answer to `request` from the cached `report` of this member's pool: (status, response bytes).
pub(crate) fn answer(request: ReadinessRequest, report: &ReadinessReport) -> (u16, Vec<u8>) {
    let ReadinessRequest::Pool(pool) = request else {
        // never 404 here: 404 is draining to HAProxy (§3.11.1)
        return (
            400,
            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        );
    };
    let r = if pool == report.pool {
        report.clone()
    } else {
        report.not_assigned(pool)
    };
    let status = r.http_status();
    let text = match status {
        200 => "OK",
        404 => "Not Found",
        _ => "Service Unavailable",
    };
    let body = r.to_json();
    let bytes = format!(
        "HTTP/1.1 {status} {text}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes();
    (status, bytes)
}

/// How a stop's drain window ended (slice 8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DrainEnd {
    /// Every recent prober was told and no `lb.s3` connection is open.
    Drained,
    /// The `drain_s` bound was reached first.
    Bound,
    /// A second stop signal ended it.
    Overridden,
}

impl DrainEnd {
    fn as_str(self) -> &'static str {
        match self {
            DrainEnd::Drained => "drained",
            DrainEnd::Bound => "bound",
            DrainEnd::Overridden => "second_signal",
        }
    }
}

/// The stop's drain window (slice 8, WP-D4-08 task 3), run after [`Signals::drain`] while the caller keeps serving
/// `lb.readiness` and `lb.s3`: it ends once every source answered within the last `bound` before the stop has been
/// answered non-200 since (HAProxy's check has seen 404 `draining`; the rendered check carries `http-check
/// disable-on-404`, `nv_stx_net::haproxy`) and no `lb.s3` connection in `open` is open, never later than `bound`
/// after it began, or at once when `overridden` resolves (a second stop signal).
pub(crate) async fn drain_window(
    signals: &Signals,
    open: &crate::serve::OpenConnections,
    bound: Duration,
    overridden: impl Future<Output = ()>,
) -> DrainEnd {
    let since = Instant::now();
    tracing::info!(
        listener = LB_READINESS_NAME,
        drain_bound_ms = u64::try_from(bound.as_millis()).unwrap_or(u64::MAX),
        untold_sources = signals.untold(since, bound),
        open_connections = open.count(),
        "drain window: lb.readiness answers 404 draining and lb.s3 keeps serving"
    );
    // SEAM-12 INV-NET-12: readiness is draining before anything closes, and the drain is bounded
    let drained = async {
        signals.told(since, bound).await;
        open.idle().await;
    };
    let end = tokio::select! {
        r = tokio::time::timeout(bound, drained) => if r.is_ok() { DrainEnd::Drained } else { DrainEnd::Bound },
        () = overridden => DrainEnd::Overridden,
    };
    tracing::info!(
        listener = LB_READINESS_NAME,
        outcome = end.as_str(),
        elapsed_ms = u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX),
        untold_sources = signals.untold(since, bound),
        open_connections = open.count(),
        "drain window ended; lb.readiness closes"
    );
    end
}

/// Everything `lb.readiness` needs, prepared at load (a product start).
pub(crate) struct Prepared {
    /// The planned address.
    pub(crate) addr: SocketAddr,
    /// The approved HAProxy frontend sources (slice 7).
    pub(crate) allowed: Vec<IpNet>,
    /// The stop's drain window bound (slice 8, `[readiness] drain_s`).
    pub(crate) drain: Duration,
    /// `tls.service` with the frontend verifier.
    pub(crate) acceptor: TlsAcceptor,
    /// The evaluation and its inputs.
    pub(crate) evaluator: Evaluator,
    pub(crate) inputs: LbInputs,
}

impl Prepared {
    /// The live state the start path writes.
    pub(crate) fn signals(&self) -> Arc<Signals> {
        Arc::clone(&self.inputs.signals)
    }

    /// `lb.readiness` for a product start: the bind plan, the frontend verifier over `bundle`'s `frontend` plane, the
    /// lb's svc leaf and decision from `id`, and the evaluator. `s3` and `endpoints` are the S3 front end's presence
    /// and its endpoint directory's size.
    ///
    /// # Errors
    /// A field refusal (78): the bind plan, no usable `frontend` anchor, or the lb's own key or leaf.
    pub(crate) fn load(
        r: &ReadinessConfig,
        cfg_generation: u64,
        id: &crate::admission::Identity,
        bundle: &nv_stx_identity::trust::VerifiedTrustBundle,
        (s3, endpoints): (bool, usize),
    ) -> Result<Prepared, LbConfigError> {
        let addr = plan(r, cfg_generation, id.admission_ref.service.node)?;
        let verifier =
            verify::FrontendProbeVerifier::new(bundle, &id.peers.trust_domain, r.ingress_group)
                .map_err(|_| {
                    field(
                        "identity.store.trust_bundle",
                        "lb.readiness needs a usable frontend plane in the trust bundle",
                    )
                })?;
        let signals = Arc::new(Signals::default());
        let leaf = leaf_of(id).ok_or(field(
            "identity.store.key_store",
            "the lb's service key cannot serve lb.readiness",
        ))?;
        signals.adopt(id.not_after_ms, leaf);
        let acceptor = acceptor(Arc::clone(&signals), Arc::new(verifier))
            .map_err(|_| field("readiness", "the lb.readiness TLS configuration"))?;
        let config_generation =
            ConfigGeneration::new(cfg_generation).ok_or(field("generation", "must be non-zero"))?;
        let service_generation = InstanceGeneration::new(id.admission_ref.generation.get())
            .ok_or(field("identity.store.admission_result", "generation 0"))?;
        Ok(Prepared {
            addr,
            allowed: r.allowed_sources.clone(),
            drain: r.drain,
            acceptor,
            evaluator: Evaluator::new(
                r.member.clone(),
                r.pool.clone(),
                config_generation,
                service_generation,
            ),
            inputs: LbInputs {
                s3,
                endpoints,
                service_generation,
                clock: id.clock,
                signals,
            },
        })
    }

    /// Binds the planned address and serves until dropped. A bind failure leaves the listener absent and the lb
    /// running (SEAM-12 §3.4: a missing binding makes the feature unavailable, never a restart loop): HAProxy then sees
    /// no ready member here. Never returns.
    pub(crate) async fn serve(self, limits: Limits) -> Infallible {
        let Prepared {
            addr,
            allowed,
            drain: _,
            acceptor,
            mut evaluator,
            inputs,
        } = self;
        let listener = match crate::serve::bind(addr) {
            Ok(l) => l,
            Err(e) => {
                // SEAM-12 INV-NET-05: the planned address only, never another address or port
                tracing::error!(
                    listener = LB_READINESS_NAME,
                    %addr,
                    err.code = e.code().and_then(nv_stx_errors::ErrorCode::name),
                    error = ?e,
                    "lb.readiness cannot be bound; it stays absent (HAProxy sees no ready member here)"
                );
                return std::future::pending().await;
            }
        };
        tracing::info!(
            listener = LB_READINESS_NAME,
            %addr,
            tls_policy = "tls.service",
            pool = evaluator.pool().as_str(),
            allowed_sources = allowed.len(),
            "lb.readiness bound and accepting probes"
        );
        let (tx, rx) = cache(&mut evaluator, &inputs);
        let signals = Arc::clone(&inputs.signals);
        let eval = evaluate(evaluator, inputs, tx);
        tokio::select! {
            never = eval => match never {},
            never = run(listener, acceptor, limits, allowed, rx, signals) => match never {},
        }
    }
}

#[cfg(test)]
mod tests;
