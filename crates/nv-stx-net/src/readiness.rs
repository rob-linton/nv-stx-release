//! SEAM-12 §3.11.1: the per-pool readiness endpoint's model, pure (S5.8 slice 4, WP-D4-08 task 2).
//!
//! nv-stx-lb serves `GET /readiness/v1/pools/{pool_ref}` on `lb.readiness` (0x0012); HAProxy probes it (the rendered
//! `http-check` of [`crate::haproxy`]). This module holds what the answer is, never how it is served:
//! * [`ReadinessState`] and [`ReasonCode`] (the §3.11.1 values), the status mapping 200 / 404 / 503;
//! * [`ReadinessReport`] and its `net-readiness.v1` JSON body ([`ReadinessReport::to_json`], at most [`MAX_BODY`]
//!   bytes, opaque references only, generations as decimal strings);
//! * [`ReadinessInputs`], which the serving service implements from its neighbours' state;
//! * [`Evaluator`], the §3.11.1 evaluation rules: fail-closed reasons switch to `not_ready` at once, transient ones
//!   ([`ReasonCode::is_transient`]) fall after [`FALL_AFTER`] consecutive bad evaluations and rise after
//!   [`RISE_AFTER`] good ones. The service evaluates every [`EVALUATION_PERIOD_MS`] and answers probes from the cached
//!   report, never from a probe-time evaluation (INV-NET-10).

use core::fmt;
use core::fmt::Write as _;

use nv_stx_types::generation::{ConfigGeneration, InstanceGeneration};

use crate::haproxy::Token;

/// The pool reference in the probe path and the body: the token the HAProxy renderer writes into the `http-check`
/// line (1-32 bytes of `[a-z0-9_-]`, starting with a letter), so what HAProxy sends is what parses here.
pub type OpaquePoolRef = Token;
/// The member reference in the body (the same token form).
pub type OpaqueMemberRef = Token;

/// The request path prefix; the pool reference follows it, alone.
pub const PATH_PREFIX: &str = "/readiness/v1/pools/";
/// The body's schema version (`v`).
pub const BODY_VERSION: u16 = 1;
/// The largest body (§3.11.1).
pub const MAX_BODY: usize = 512;
/// How often the service evaluates (§3.11.1: every 1 s).
pub const EVALUATION_PERIOD_MS: u64 = 1_000;
/// Consecutive bad evaluations of a transient reason before readiness falls (§3.11.1).
pub const FALL_AFTER: u8 = 2;
/// Consecutive good evaluations before readiness rises (§3.11.1).
pub const RISE_AFTER: u8 = 3;
/// The weight a ready member reports. Slow start and capacity scaling are not built (S5.8 slice 4).
pub const FULL_WEIGHT_PCT: u8 = 100;

/// The answer's state (§3.11.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadinessState {
    /// Selectable for new connections: 200.
    Ready,
    /// No new connections; existing ones continue: 404.
    Draining,
    /// Not selectable after the frontend's `fall`: 503.
    NotReady,
    /// As [`ReadinessState::NotReady`], for maintenance: 503.
    Maintenance,
}

impl ReadinessState {
    /// The body's `state` value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            ReadinessState::Ready => "ready",
            ReadinessState::Draining => "draining",
            ReadinessState::NotReady => "not_ready",
            ReadinessState::Maintenance => "maintenance",
        }
    }

    /// The HTTP status (§3.11.1). 404 means draining to HAProxy (`http-check disable-on-404`), so nothing else answers
    /// 404 on this endpoint.
    #[must_use]
    pub const fn http_status(self) -> u16 {
        match self {
            ReadinessState::Ready => 200,
            ReadinessState::Draining => 404,
            ReadinessState::NotReady | ReadinessState::Maintenance => 503,
        }
    }
}

/// Why the state is what it is (§3.11.1; the `u16` values are the seam's).
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReasonCode {
    /// Ready.
    Ok = 0,
    /// Drain requested.
    Draining = 1,
    /// Not yet evaluated good [`RISE_AFTER`] times.
    Starting = 2,
    /// This member serves no endpoint of the pool (or not this pool).
    NotAssigned = 3,
    /// No S3 provider is installed.
    S3ProviderAbsent = 4,
    /// No TLS configuration for the pool's endpoints.
    TlsConfigMissing = 5,
    /// An endpoint certificate is invalid.
    CertificateInvalid = 6,
    /// The service generation is stale.
    ServiceGenerationStale = 7,
    /// The service's authority is missing or invalid.
    AuthorityInvalid = 8,
    /// Metadata is unreachable (transient).
    MetadataUnreachable = 9,
    /// The service admission expired.
    AdmissionExpired = 10,
    /// The clock is not trusted.
    ClockUntrusted = 11,
    /// Admitted transport capacity is unavailable (transient).
    TransportCapacityUnavailable = 12,
    /// RDMA peers are unreachable (transient).
    RdmaUnreachable = 13,
    /// The topology is invalid.
    TopologyInvalid = 14,
    /// The profile is unsupported.
    ProfileUnsupported = 15,
    /// Development mode on a production pool.
    DevelopmentMode = 16,
    /// Maintenance.
    Maintenance = 17,
}

impl ReasonCode {
    /// Every code, in value order.
    pub const ALL: [ReasonCode; 18] = [
        ReasonCode::Ok,
        ReasonCode::Draining,
        ReasonCode::Starting,
        ReasonCode::NotAssigned,
        ReasonCode::S3ProviderAbsent,
        ReasonCode::TlsConfigMissing,
        ReasonCode::CertificateInvalid,
        ReasonCode::ServiceGenerationStale,
        ReasonCode::AuthorityInvalid,
        ReasonCode::MetadataUnreachable,
        ReasonCode::AdmissionExpired,
        ReasonCode::ClockUntrusted,
        ReasonCode::TransportCapacityUnavailable,
        ReasonCode::RdmaUnreachable,
        ReasonCode::TopologyInvalid,
        ReasonCode::ProfileUnsupported,
        ReasonCode::DevelopmentMode,
        ReasonCode::Maintenance,
    ];

    /// The body's `reason` value: the variant name in snake case.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            ReasonCode::Ok => "ok",
            ReasonCode::Draining => "draining",
            ReasonCode::Starting => "starting",
            ReasonCode::NotAssigned => "not_assigned",
            ReasonCode::S3ProviderAbsent => "s3_provider_absent",
            ReasonCode::TlsConfigMissing => "tls_config_missing",
            ReasonCode::CertificateInvalid => "certificate_invalid",
            ReasonCode::ServiceGenerationStale => "service_generation_stale",
            ReasonCode::AuthorityInvalid => "authority_invalid",
            ReasonCode::MetadataUnreachable => "metadata_unreachable",
            ReasonCode::AdmissionExpired => "admission_expired",
            ReasonCode::ClockUntrusted => "clock_untrusted",
            ReasonCode::TransportCapacityUnavailable => "transport_capacity_unavailable",
            ReasonCode::RdmaUnreachable => "rdma_unreachable",
            ReasonCode::TopologyInvalid => "topology_invalid",
            ReasonCode::ProfileUnsupported => "profile_unsupported",
            ReasonCode::DevelopmentMode => "development_mode",
            ReasonCode::Maintenance => "maintenance",
        }
    }

    /// The `u16` value.
    #[must_use]
    pub const fn code(self) -> u16 {
        self as u16
    }

    /// Whether the reason is transient (§3.11.1: `MetadataUnreachable`, `RdmaUnreachable`,
    /// `TransportCapacityUnavailable`): it falls and rises with hysteresis. Every other non-`Ok` reason fails closed at
    /// once.
    #[must_use]
    pub const fn is_transient(self) -> bool {
        matches!(
            self,
            ReasonCode::MetadataUnreachable
                | ReasonCode::RdmaUnreachable
                | ReasonCode::TransportCapacityUnavailable
        )
    }
}

impl fmt::Display for ReasonCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One evaluation's answer (§3.11.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadinessReport {
    /// The body's schema version, [`BODY_VERSION`].
    pub v: u16,
    /// This member.
    pub member: OpaqueMemberRef,
    /// The pool asked about.
    pub pool: OpaquePoolRef,
    /// The state.
    pub state: ReadinessState,
    /// 1..=100; [`FULL_WEIGHT_PCT`] in slice 4.
    pub weight_pct: u8,
    /// This instance's generation (SEAM-02; semantics SEAM-11).
    pub service_generation: InstanceGeneration,
    /// The desired-configuration generation applied (SEAM-02).
    pub config_generation: ConfigGeneration,
    /// Why.
    pub reason: ReasonCode,
    /// When it was evaluated (Unix ms, the service's clock).
    pub evaluated_at_ms: u64,
}

impl ReadinessReport {
    /// The HTTP status of the answer.
    #[must_use]
    pub const fn http_status(&self) -> u16 {
        self.state.http_status()
    }

    /// This report answering for `pool`, which this member does not serve: `not_ready`, [`ReasonCode::NotAssigned`].
    #[must_use]
    pub fn not_assigned(&self, pool: OpaquePoolRef) -> ReadinessReport {
        ReadinessReport {
            pool,
            state: ReadinessState::NotReady,
            reason: ReasonCode::NotAssigned,
            ..self.clone()
        }
    }

    /// The `net-readiness.v1` body (`schemas/config/net-readiness.v1.schema.json`): compact JSON in the §3.11.1 member
    /// order, generations as decimal strings (SEAM-02 §3.8). Every value is a token, a fixed word or a number, so
    /// nothing needs escaping, and the body is at most [`MAX_BODY`] bytes (two 32-byte tokens, two 20-digit
    /// generations, the longest state and reason: under 300).
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut s = String::with_capacity(320);
        // SEAM-12 INV-NET-27: opaque references only; no tenant, namespace or endpoint name reaches the body
        let _ = write!(
            s,
            "{{\"v\":{},\"member\":\"{}\",\"pool\":\"{}\",\"state\":\"{}\",\"weight_pct\":{},\
             \"service_generation\":\"{}\",\"config_generation\":\"{}\",\"reason\":\"{}\",\"evaluated_at_ms\":{}}}",
            self.v,
            self.member.as_str(),
            self.pool.as_str(),
            self.state.as_str(),
            self.weight_pct,
            self.service_generation.get(),
            self.config_generation.get(),
            self.reason.as_str(),
            self.evaluated_at_ms,
        );
        s
    }
}

/// The inputs an evaluation reads (§3.11.1), implemented by the serving service from its neighbours' state. Each
/// `Err` names the reason; whether it fails closed or is transient is [`ReasonCode::is_transient`]'s, never the
/// input's.
pub trait ReadinessInputs {
    /// The pool's endpoints are loaded with their certificates (NET, ID).
    ///
    /// # Errors
    /// The reason they are not.
    fn endpoints_loaded(&self, pool: &OpaquePoolRef) -> Result<(), ReasonCode>;
    /// This instance's current generation (DEP, TOP).
    ///
    /// # Errors
    /// The reason it is not current.
    fn service_generation_current(&self) -> Result<InstanceGeneration, ReasonCode>;
    /// Admission, authorization and epoch authority (ID, AUZ, LK).
    ///
    /// # Errors
    /// The reason it is not valid.
    fn authority_valid(&self) -> Result<(), ReasonCode>;
    /// The metadata adapter is reachable (SEAM-08 META).
    ///
    /// # Errors
    /// The reason it is not.
    fn metadata_reachable(&self) -> Result<(), ReasonCode>;
    /// The clock is trusted (LK).
    ///
    /// # Errors
    /// The reason it is not.
    fn clock_trusted(&self) -> Result<(), ReasonCode>;
    /// Admitted transport capacity (TR, ADM).
    ///
    /// # Errors
    /// The reason it is unavailable.
    fn transport_capacity(&self) -> Result<(), ReasonCode>;
    /// Whether a drain is requested (desired state).
    fn drain_requested(&self) -> bool;
}

/// The §3.11.1 evaluation of one member's pool, with its hysteresis state. It starts fallen
/// ([`ReasonCode::Starting`]): a member is ready only after [`RISE_AFTER`] good evaluations.
#[derive(Clone, Debug)]
pub struct Evaluator {
    member: OpaqueMemberRef,
    pool: OpaquePoolRef,
    config_generation: ConfigGeneration,
    service_generation: InstanceGeneration,
    /// `Some(reason)` while fallen.
    down: Option<ReasonCode>,
    /// Consecutive evaluations with a transient fault (while up).
    bad: u8,
    /// Consecutive good evaluations (while down).
    good: u8,
}

impl Evaluator {
    /// An evaluator for `member` serving `pool`, at configuration generation `config_generation`; until the inputs
    /// name one, the service generation is `service_generation`.
    #[must_use]
    pub fn new(
        member: OpaqueMemberRef,
        pool: OpaquePoolRef,
        config_generation: ConfigGeneration,
        service_generation: InstanceGeneration,
    ) -> Evaluator {
        Evaluator {
            member,
            pool,
            config_generation,
            service_generation,
            down: Some(ReasonCode::Starting),
            bad: 0,
            good: 0,
        }
    }

    /// The pool this member serves.
    #[must_use]
    pub fn pool(&self) -> &OpaquePoolRef {
        &self.pool
    }

    /// One evaluation at `now_ms` (the service calls it every [`EVALUATION_PERIOD_MS`]).
    ///
    /// Order: a fail-closed reason (the first input, in trait order, whose reason is not transient) is `not_ready` at
    /// once, and the member must then rise again; then a requested drain is `draining`; then a transient reason counts
    /// towards the fall. A member that is up keeps answering ready until the fall; a fallen one answers its reason
    /// until the rise.
    pub fn evaluate(&mut self, inputs: &dyn ReadinessInputs, now_ms: u64) -> ReadinessReport {
        let generation = inputs.service_generation_current();
        if let Ok(g) = generation {
            self.service_generation = g;
        }
        let results = [
            inputs.endpoints_loaded(&self.pool),
            generation.map(|_| ()),
            inputs.authority_valid(),
            inputs.clock_trusted(),
            inputs.metadata_reachable(),
            inputs.transport_capacity(),
        ];
        let fail_closed = results
            .iter()
            .filter_map(|r| r.err())
            .find(|r| !r.is_transient());
        let transient = results
            .iter()
            .filter_map(|r| r.err())
            .find(|r| r.is_transient());
        let (state, reason) = if let Some(r) = fail_closed {
            // SEAM-12 INV-NET-10: authority failures fail closed at once, with no hysteresis
            self.fall(r);
            (state_of(r), r)
        } else if inputs.drain_requested() {
            // SEAM-12 INV-NET-12: a drain answers 404 before anything is closed (§3.11.3)
            (ReadinessState::Draining, ReasonCode::Draining)
        } else {
            self.step(transient)
        };
        ReadinessReport {
            v: BODY_VERSION,
            member: self.member.clone(),
            pool: self.pool.clone(),
            state,
            weight_pct: FULL_WEIGHT_PCT,
            service_generation: self.service_generation,
            config_generation: self.config_generation,
            reason,
            evaluated_at_ms: now_ms,
        }
    }

    fn fall(&mut self, reason: ReasonCode) {
        self.down = Some(reason);
        self.bad = 0;
        self.good = 0;
    }

    /// The hysteresis step with no fail-closed reason: `transient` is the first transient fault, if any.
    fn step(&mut self, transient: Option<ReasonCode>) -> (ReadinessState, ReasonCode) {
        match (self.down, transient) {
            // up, fault: falls on the FALL_AFTER-th consecutive one
            (None, Some(r)) => {
                self.bad = self.bad.saturating_add(1);
                if self.bad >= FALL_AFTER {
                    self.fall(r);
                    (ReadinessState::NotReady, r)
                } else {
                    (ReadinessState::Ready, ReasonCode::Ok)
                }
            }
            (None, None) => {
                self.bad = 0;
                (ReadinessState::Ready, ReasonCode::Ok)
            }
            // down, fault: stays down, the count of good ones restarts
            (Some(_), Some(r)) => {
                self.down = Some(r);
                self.good = 0;
                (ReadinessState::NotReady, r)
            }
            // down, good: rises on the RISE_AFTER-th consecutive one
            (Some(r), None) => {
                self.good = self.good.saturating_add(1);
                if self.good >= RISE_AFTER {
                    self.down = None;
                    self.good = 0;
                    self.bad = 0;
                    (ReadinessState::Ready, ReasonCode::Ok)
                } else {
                    (state_of(r), r)
                }
            }
        }
    }
}

/// The state a not-ok reason puts the member in.
const fn state_of(r: ReasonCode) -> ReadinessState {
    match r {
        ReasonCode::Maintenance => ReadinessState::Maintenance,
        ReasonCode::Draining => ReadinessState::Draining,
        _ => ReadinessState::NotReady,
    }
}

/// What a request's line asks for (the handler's routing, pure).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadinessRequest {
    /// `GET /readiness/v1/pools/{pool}` with a well-formed pool reference.
    Pool(OpaquePoolRef),
    /// Anything else: another method, path or version, a query, or a malformed reference. Answered 400, never 404
    /// (404 means draining to HAProxy).
    Bad,
}

/// Routes an HTTP/1.1 request line (without its CRLF).
#[must_use]
pub fn route(request_line: &str) -> ReadinessRequest {
    let mut parts = request_line.split(' ');
    let (Some("GET"), Some(target), Some("HTTP/1.1"), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return ReadinessRequest::Bad;
    };
    target
        .strip_prefix(PATH_PREFIX)
        .and_then(Token::new)
        .map_or(ReadinessRequest::Bad, ReadinessRequest::Pool)
}

#[cfg(test)]
#[path = "readiness_tests.rs"]
mod tests;
