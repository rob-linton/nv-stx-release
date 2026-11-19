//! S4.20 P1b-2b: the host-driven provider tick. The agent knows only "tick a provider": it never knows what a tick does
//! (CP-023's billing intake is P1b-3). Binding conditions: the SEAM-17 co-owner nv-stx's 1-6 and the SEAM-16 owner
//! nv-stx6's (1)a-e and (A)/(B) of 18-19 November 2026.
//!
//! - **Who is ticked.** A trusted `provider-process` provider (`nv-stx-provider@<cp>` over `nvpv/1`, operator-installed)
//!   whose running release's manifest declares `tick_s` (5..=3600, refused outside at verify: `nv-stx-package`), and
//!   only while its supervised session is up (the verified `HELLO`), with no revoke or removal teardown held and no
//!   drain running. Anything else is skipped, never queued: there is no catch-up after a restart or an outage.
//! - **The grant.** The tick grant of an installation is its manifest's declared `tick_capabilities` intersected with
//!   [`TICK_CEILING`], a static per-provider ceiling table (no per-installation grant mechanism exists for providers
//!   yet; an operator-installed provider's grant is its declared set capped by this table). Storage's own static
//!   allowlist (`scc_metadata::allowed`) stays the outer ceiling and is never widened by this.
//! - **The schedule.** One thread per [`TICK_CEILING`] instance; at most one tick in flight (the thread is the only
//!   sender), so ticks never overlap: a tick that runs past its next slot skips it, counted (one WARN and
//!   [`TickCounters::skipped`]). Each period is `tick_s` with ±10% jitter; the deadline is `min(0.8·tick_s, 30 s)`,
//!   always below the shortest jittered period, and a tick still running at it is cancelled (the `nvpv/1` session is
//!   closed, as after any timeout) and counted (one WARN and [`TickCounters::cancelled`]).
//! - **The dispatch.** A `DISPATCH` of the family-independent `METHOD_TICK` on `nv-stx.mgmt-handler.v1`, whose body is a
//!   `DispatchRequest` of operation `provider.tick` with a fresh request ID (never replayed: it is minted per tick and
//!   kept nowhere), the instance's own service principal ([`tick_principal`]: `ServiceIdentity`, no tenant home, node
//!   authority), no target chain and no idempotency binding. Only host method `0x0101` is listed inside it.
//! - **The relay.** Every nested `0x0101` must carry the tick's request ID and principal byte for byte, no field 3, no
//!   field 9, field 14 zero (else a protocol violation, nothing forwarded), and name an operation in the tick grant
//!   (else `EXT_CAPABILITY_DENIED`, nothing forwarded). A granted one is relayed byte for byte to storage's Metadata
//!   role under origin `(0x0101, <instance>, <admitted release digest>)`, with an INFO naming the actor (the instance)
//!   and the tick's request ID: storage's provider-records arms log the same pair at commit.
//! - **Telemetry.** The tick and its outcome are a `provider.tick` span with `provider`, `request_id`, `outcome` and
//!   `elapsed_ms` (SEAM-18 fields); no audit row is written per tick.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use nv_stx_errors::ErrorCode;
use nv_stx_extension_api::provider_channel::METHOD_TICK;
use nv_stx_extension_api::provider_channel::host::{
    ChannelError, DispatchIds, HostMethods, HostSession, NestedAnswer, NestedRequest,
};
use nv_stx_mgmt_api::dispatch::{
    self, DispatchRequest, METHOD_METADATA_DISPATCH, OPERATION_PROVIDER_TICK, PrincipalContext,
};
use nv_stx_mgmt_api::scc::{HOST_METHOD_METADATA_DISPATCH, HandlerRole, ProviderOrigin};
use nv_stx_package::extension::manifest::{ExtensionManifest, TICK_CAPABILITIES};
use nv_stx_types::id::{NodeId, RequestId};
use prost::Message as _;

use super::cluster_session::{SccFailure, StorageScc};

/// The static per-provider tick ceiling (S4.20 P1b-2b, the brief's fallback: no installation grant mechanism exists for
/// providers): an installation's tick grant is its declared tick capabilities intersected with its row; an instance
/// with no row is granted nothing. A new row is a reviewed PR.
pub(crate) const TICK_CEILING: [(&str, &[&str]); 1] = [("cp-023", &TICK_CAPABILITIES)];

/// The host methods a tick lists: `0x0101` `metadata.dispatch` only (nv-stx6's (1)c).
pub(crate) const TICK_HOST_METHODS: [u16; 1] = [METHOD_METADATA_DISPATCH];

/// The code a nested call outside the tick grant is answered with (nv-stx6's (1)c).
pub(crate) const CAPABILITY_DENIED: &str = "EXT_CAPABILITY_DENIED";

/// The longest tick deadline, whatever `tick_s` says (the brief: `min(0.8·tick_s, 30 s)`), in time units.
const MAX_DEADLINE_UNITS: u32 = 30;

/// One installation's tick plan: its period and its granted nested operations (never empty).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TickPlan {
    /// The manifest's `tick_s`.
    pub(crate) tick_s: u32,
    /// declared ∩ [`TICK_CEILING`].
    pub(crate) grant: BTreeSet<String>,
}

/// The tick grant of `instance` (module docs): `declared` ∩ `ceiling`'s row for it; empty for an instance with no row.
pub(crate) fn grant(
    instance: &str,
    declared: &BTreeSet<&str>,
    ceiling: &[(&str, &[&str])],
) -> BTreeSet<String> {
    // SEAM-16 INV-EXT-14: the effective set is an intersection; no input adds anything
    ceiling
        .iter()
        .filter(|(i, _)| *i == instance)
        .flat_map(|(_, ops)| ops.iter())
        .filter(|op| declared.contains(*op))
        .map(|op| (*op).to_owned())
        .collect()
}

/// The tick plan of `instance` from its release's `manifest.json` bytes, checked against the release `digest` it is
/// running (the artifact digest is SHA-256 of the manifest's JCS form): `Ok(None)` when the manifest declares no tick
/// or nothing is granted.
///
/// # Errors
/// The manifest is not the release's, not a provider's, or its `extension` object does not parse.
pub(crate) fn plan_from_manifest(
    instance: &str,
    bytes: &[u8],
    digest: &[u8; 32],
    ceiling: &[(&str, &[&str])],
) -> Result<Option<TickPlan>, String> {
    if nv_stx_package::digest::artifact_digest(bytes).as_bytes() != digest {
        return Err("manifest.json is not the running release's".to_owned());
    }
    let v: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|e| format!("manifest.json: {e}"))?;
    if v.get("artifact_kind").and_then(serde_json::Value::as_str) != Some("provider") {
        return Err("not a provider release".to_owned());
    }
    let Some(ext) = v.get("extension") else {
        return Ok(None);
    };
    let x = ExtensionManifest::from_value(ext).map_err(|e| format!("extension: {e}"))?;
    let Some(tick_s) = x.tick_s else {
        return Ok(None);
    };
    let grant = grant(instance, &x.tick_capability_names(), ceiling);
    if grant.is_empty() {
        return Ok(None);
    }
    Ok(Some(TickPlan { tick_s, grant }))
}

/// The instance's own service principal for its ticks (nv-stx6's (1)b, condition 1): kind `ServiceIdentity`, no
/// tenant home (a system principal with no tenant authority), the node's authority; its IDs are derived from the
/// instance (the principal) and the instance's admitted release (the credential), never from a tenant or user.
pub(crate) fn tick_principal(instance: &str, digest: &[u8; 32], node: NodeId) -> PrincipalContext {
    let derive = |label: &[u8], extra: &[u8]| {
        let mut input = Vec::with_capacity(label.len() + instance.len() + 1 + extra.len());
        input.extend_from_slice(label);
        input.extend_from_slice(instance.as_bytes());
        input.push(0);
        input.extend_from_slice(extra);
        let h = nv_stx_package::sha256(&input);
        let mut id = [0u8; 16];
        id.copy_from_slice(h.get(..16).unwrap_or(&[1; 16]));
        // never all zero (SEAM-02): a zero hash prefix is not a concern in practice, but the rule is held anyway
        if id.iter().all(|b| *b == 0) {
            id[15] = 1;
        }
        id.to_vec()
    };
    PrincipalContext {
        principal_id: derive(b"nv-stx.provider-tick.principal.v1\0", &[]),
        kind: dispatch::PrincipalKind::ServiceIdentity as i32,
        home_tenant_id: Vec::new(),
        credential_id: derive(b"nv-stx.provider-tick.credential.v1\0", digest),
        credential_generation: 1,
        authority: Some(dispatch::AuthorityScope::from_domain(
            &nv_stx_types::principal::AuthorityScope::Node(node),
        )),
    }
}

/// The tick's `DispatchRequest` (module docs): request `id`, the instance's principal, no chain, no idempotency. The
/// agent has no trusted wall clock (SEAM-06), so the deadline field is the no-wall-clock sentinel, as on every routed
/// dispatch: the tick is bounded on the agent's monotonic clock by the `DISPATCH` deadline, and storage clamps any
/// nested deadline to its own cap.
pub(crate) fn tick_request(id: &RequestId, principal: PrincipalContext) -> DispatchRequest {
    DispatchRequest {
        request_id: id.as_bytes().to_vec(),
        operation: OPERATION_PROVIDER_TICK.to_owned(),
        principal: Some(principal),
        deadline_unix_ms: dispatch::DEADLINE_NO_WALL_CLOCK,
        ..DispatchRequest::default()
    }
}

/// What the relay compares every nested request of one tick with: the tick's request ID and encoded principal.
pub(crate) struct OwnTick {
    request_id: Vec<u8>,
    principal: Vec<u8>,
}

impl OwnTick {
    /// The fields of `request`, the tick's own.
    pub(crate) fn of(request: &DispatchRequest) -> Self {
        Self {
            request_id: request.request_id.clone(),
            principal: request
                .principal
                .as_ref()
                .map(prost::Message::encode_to_vec)
                .unwrap_or_default(),
        }
    }
}

fn hex16(b: &[u8; 16]) -> String {
    b.iter().fold(String::with_capacity(32), |mut s, x| {
        use std::fmt::Write as _;
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// The relay of one tick's nested requests (module docs): the caller check, then the grant check, then storage.
pub(crate) fn tick_relay<'a>(
    storage: &'a dyn StorageScc,
    instance: &'static str,
    grant: &'a BTreeSet<String>,
    own: &'a OwnTick,
) -> impl FnMut(&[u8; 32], NestedRequest<'_>) -> NestedAnswer + 'a {
    move |digest: &[u8; 32], n: NestedRequest<'_>| -> NestedAnswer {
        // nv-stx6's (1)c: a tick lists 0x0101 alone; the session answers any other ERR_UNSUPPORTED before this runs
        if n.method != METHOD_METADATA_DISPATCH {
            return NestedAnswer::Violation("a tick's nested request on another host method");
        }
        let Ok(f) = dispatch::inner_hop_fields(n.body) else {
            tracing::warn!(
                provider = instance,
                "provider tick: a nested request that does not decode; session closed"
            );
            return NestedAnswer::Violation("a nested request that does not decode");
        };
        // SEAM-16 INV-EXT-15: (nv-stx6's (1)b, condition 1) the caller is the instance's own service principal, as the
        // tick named it, and nothing nested acts as a tenant or carries an authority, a key or a session generation
        if f.principal != own.principal.as_slice()
            || f.request_id != own.request_id.as_slice()
            || !f.idempotency.is_empty()
            || !f.authority.is_empty()
            || f.principal_state_generation != 0
        {
            tracing::warn!(
                provider = instance,
                "provider tick: a nested request for another caller; session closed"
            );
            return NestedAnswer::Violation("a nested request for another caller");
        }
        let Ok(id) = <[u8; 16]>::try_from(f.request_id) else {
            return NestedAnswer::Violation("a nested request without its ID");
        };
        let Ok(request) = dispatch::decode_request(n.body) else {
            return NestedAnswer::Respond(Err("ERR_MALFORMED_MESSAGE"));
        };
        // SEAM-16 INV-EXT-14: (nv-stx6's (1)c and (B)) declared ∩ granted, checked here; storage's allowlist stays the
        // outer ceiling. Anything else is refused and nothing is forwarded
        if !grant.contains(&request.operation) {
            tracing::warn!(
                provider = instance,
                operation = %request.operation,
                request_id = %hex16(&id),
                "provider tick: a nested call outside the tick grant; refused EXT_CAPABILITY_DENIED"
            );
            return NestedAnswer::Respond(Err(CAPABILITY_DENIED));
        }
        // SEAM-18 INV-TEL-07: (condition 2) a nested write's actor is the instance, with the tick's request ID
        tracing::info!(
            actor = instance,
            operation = %request.operation,
            request_id = %hex16(&id),
            "provider tick: nested call relayed"
        );
        let origin = ProviderOrigin {
            provider_code: HOST_METHOD_METADATA_DISPATCH,
            provider: instance.to_owned(),
            release_digest: digest.to_vec(),
        };
        match storage.forward(HandlerRole::Metadata, &id, n.body, origin) {
            Ok(answer) => NestedAnswer::Respond(Ok(answer.encode_to_vec())),
            Err(SccFailure::Busy | SccFailure::NotSent) => {
                NestedAnswer::Respond(Err("ERR_DEPENDENCY_UNAVAILABLE"))
            }
            Err(SccFailure::Unknown) => NestedAnswer::Respond(Err("ERR_OUTCOME_UNKNOWN")),
        }
    }
}

/// What became of one tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TickOutcome {
    /// The provider answered success.
    Done,
    /// The provider answered a code (`ERR_UNSUPPORTED` from a provider that implements no tick).
    Refused(ErrorCode),
    /// The deadline passed: the tick was cancelled and its session closed.
    Cancelled,
    /// The session failed after the tick was sent.
    Failed,
    /// Nothing was sent: no session, the family not negotiated, or the session stayed busy.
    NotSent,
}

impl TickOutcome {
    /// The span's `outcome` word.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Done => "done",
            Self::Refused(_) => "refused",
            Self::Cancelled => "cancelled",
            Self::Failed => "failed",
            Self::NotSent => "not_sent",
        }
    }
}

/// One tick on `s` (the provider's supervised session): `METHOD_TICK` on `nv-stx.mgmt-handler.v1` with `request` as its
/// body, [`TICK_HOST_METHODS`] served by `relay`, bounded by `deadline`.
pub(crate) fn send_on(
    s: &mut HostSession,
    digest: &[u8; 32],
    request: &DispatchRequest,
    deadline: Duration,
    relay: &mut dyn FnMut(&[u8; 32], NestedRequest<'_>) -> NestedAnswer,
) -> TickOutcome {
    let Some(family) = s.family_index(dispatch::FAMILY_ID, dispatch::FAMILY_MAJOR) else {
        return TickOutcome::NotSent;
    };
    let Ok(id) = <[u8; 16]>::try_from(request.request_id.as_slice()) else {
        return TickOutcome::NotSent;
    };
    let Ok(ids) = DispatchIds::new(
        nv_stx_errors::ReconcileRef::Operation {
            operation_id: u128::from_be_bytes(id),
        },
        [0; 32],
    ) else {
        return TickOutcome::NotSent;
    };
    let methods: Vec<(u16, u16)> = TICK_HOST_METHODS.iter().map(|m| (family, *m)).collect();
    let mut serve = |n: NestedRequest<'_>| relay(digest, n);
    match s.dispatch_serving(
        family,
        METHOD_TICK,
        &request.encode_to_vec(),
        deadline,
        &ids,
        HostMethods {
            methods: &methods,
            serve: &mut serve,
        },
    ) {
        Ok(r) => r
            .status_code()
            .map_or(TickOutcome::Done, TickOutcome::Refused),
        Err(ChannelError::DeadlineExceeded { .. }) => TickOutcome::Cancelled,
        Err(ChannelError::Interrupted { .. }) => TickOutcome::Failed,
        Err(_) => TickOutcome::NotSent,
    }
}

/// What the scheduler needs of the supervised providers ([`super::providers::ProviderSet`] in production).
pub(crate) trait TickHost: Send + Sync {
    /// The admitted release digest of `instance`'s session when a tick may go out now: the session is up, and no
    /// revoke or removal teardown is held and no drain runs; `None` otherwise.
    fn eligible(&self, instance: &str) -> Option<[u8; 32]>;

    /// The tick plan of `instance`'s release `digest` ([`plan_from_manifest`] over its `manifest.json`).
    ///
    /// # Errors
    /// The manifest could not be read or checked.
    fn plan(&self, instance: &'static str, digest: &[u8; 32]) -> Result<Option<TickPlan>, String>;

    /// Sends one tick ([`send_on`] on the supervised session, after a bounded wait for it).
    fn send(
        &self,
        instance: &'static str,
        request: &DispatchRequest,
        deadline: Duration,
        relay: &mut dyn FnMut(&[u8; 32], NestedRequest<'_>) -> NestedAnswer,
    ) -> TickOutcome;
}

/// The counters of one instance's ticks (a counter field per lifecycle condition).
#[derive(Debug, Default)]
pub(crate) struct TickCounters {
    /// Ticks sent.
    pub(crate) sent: AtomicU64,
    /// Slots skipped because the tick before ran past them (never caught up).
    pub(crate) skipped: AtomicU64,
    /// Ticks cancelled at their deadline.
    pub(crate) cancelled: AtomicU64,
}

/// The scheduler's stop flag and its wake-up.
#[derive(Debug, Default)]
pub(crate) struct TickStop {
    stopped: Mutex<bool>,
    wake: Condvar,
}

impl TickStop {
    /// Waits up to `d`; true once stopped.
    pub(crate) fn wait(&self, d: Duration) -> bool {
        let g = self.stopped.lock().unwrap_or_else(PoisonError::into_inner);
        let (g, _) = self
            .wake
            .wait_timeout_while(g, d, |stopped| !*stopped)
            .unwrap_or_else(PoisonError::into_inner);
        *g
    }

    /// Stops the scheduler.
    pub(crate) fn signal(&self) {
        *self.stopped.lock().unwrap_or_else(PoisonError::into_inner) = true;
        self.wake.notify_all();
    }
}

/// A jitter draw: uniform over `u32`.
pub(crate) type Draw = Box<dyn FnMut() -> u32 + Send>;

/// The production jitter source: the OS CSPRNG, or no jitter if it fails.
pub(crate) fn os_draw() -> Draw {
    let rng = aws_lc_rs::rand::SystemRandom::new();
    Box::new(move || {
        let mut b = [0u8; 4];
        match aws_lc_rs::rand::SecureRandom::fill(&rng, &mut b) {
            Ok(()) => u32::from_be_bytes(b),
            Err(_) => u32::MAX / 2,
        }
    })
}

/// `tick_s` time units, jittered by `draw` within ±10% (condition 4).
pub(crate) fn jittered(unit: Duration, tick_s: u32, draw: u32) -> Duration {
    let base = unit.as_nanos().saturating_mul(u128::from(tick_s));
    // 900_000..=1_100_000 parts per million
    let ppm = 900_000 + u128::from(draw) * 200_000 / u128::from(u32::MAX);
    let nanos = base.saturating_mul(ppm) / 1_000_000;
    Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
}

/// A tick's deadline: `min(0.8·tick_s, 30)` time units, below the shortest jittered period (`0.9·tick_s`).
pub(crate) fn deadline_for(unit: Duration, tick_s: u32) -> Duration {
    let units_x10 = (tick_s.saturating_mul(8)).min(MAX_DEADLINE_UNITS * 10);
    unit.saturating_mul(units_x10) / 10
}

/// One instance's tick scheduler (module docs).
pub(crate) struct TickSchedule {
    pub(crate) instance: &'static str,
    /// One second in production; a test's shorter unit scales `tick_s`, the deadline and the poll alike.
    pub(crate) unit: Duration,
    /// How often an ineligible provider is looked at again, and the longest wait between looks.
    pub(crate) poll: Duration,
    pub(crate) storage: Arc<dyn StorageScc>,
    pub(crate) node: NodeId,
    pub(crate) counters: Arc<TickCounters>,
    pub(crate) draw: Draw,
    /// Mints each tick's request ID (production: the agent's own `rq_` mint).
    pub(crate) mint: Box<dyn FnMut() -> Option<RequestId> + Send>,
}

impl TickSchedule {
    /// Runs until `stop` or until `host` is gone.
    pub(crate) fn run<H: TickHost + ?Sized>(mut self, host: &Weak<H>, stop: &TickStop) {
        // the plan read for one release digest, kept until the digest changes (a failed read is not retried for it)
        let mut cached: Option<([u8; 32], Option<TickPlan>)> = None;
        // the release digest the schedule is armed for and its next due time
        let mut armed: Option<([u8; 32], Instant)> = None;
        loop {
            let Some(h) = host.upgrade() else {
                return;
            };
            let ready = h.eligible(self.instance).and_then(|digest| {
                if cached.as_ref().is_none_or(|(d, _)| *d != digest) {
                    let plan = h.plan(self.instance, &digest).unwrap_or_else(|e| {
                        tracing::warn!(provider = self.instance, reason = %e, "provider tick: no tick plan for the running release; not ticked");
                        None
                    });
                    cached = Some((digest, plan));
                }
                cached
                    .as_ref()
                    .and_then(|(_, p)| p.clone())
                    .map(|p| (digest, p))
            });
            // nv-stx6's (1)d, condition 4: not running, draining or stopped, or no tick declared: skipped, never queued
            let Some((digest, plan)) = ready else {
                armed = None;
                drop(h);
                if stop.wait(self.poll) {
                    return;
                }
                continue;
            };
            let now = Instant::now();
            let due = match armed {
                Some((d, due)) if d == digest => due,
                // a new session or release: the first tick is one jittered period away (no catch-up burst)
                _ => {
                    let due = now + jittered(self.unit, plan.tick_s, (self.draw)());
                    armed = Some((digest, due));
                    due
                }
            };
            if now < due {
                drop(h);
                if stop.wait((due - now).min(self.poll)) {
                    return;
                }
                continue;
            }
            self.tick_once(&*h, &digest, &plan);
            drop(h);
            let after = Instant::now();
            let period = jittered(self.unit, plan.tick_s, (self.draw)());
            let next = due + period;
            let next = if after >= next {
                // condition 4: ticks never overlap; the slots this one ran past are skipped and counted, never caught up
                let per = period.as_nanos().max(1);
                let missed =
                    1 + u64::try_from((after - next).as_nanos() / per).unwrap_or(u64::MAX - 1);
                let total = self.counters.skipped.fetch_add(missed, Ordering::SeqCst) + missed;
                tracing::warn!(
                    provider = self.instance,
                    skipped = missed,
                    skipped_total = total,
                    "provider tick: a tick ran past its next slot; skipped, never caught up"
                );
                after + jittered(self.unit, plan.tick_s, (self.draw)())
            } else {
                next
            };
            armed = Some((digest, next));
        }
    }

    /// One tick (module docs), on its span.
    fn tick_once<H: TickHost + ?Sized>(&mut self, host: &H, digest: &[u8; 32], plan: &TickPlan) {
        // condition 5: a fresh request ID per tick, minted now and kept nowhere, so never replayed after a restart
        let Some(id) = (self.mint)() else {
            tracing::warn!(
                provider = self.instance,
                "provider tick: no request ID could be minted; this tick is skipped"
            );
            return;
        };
        let deadline = deadline_for(self.unit, plan.tick_s);
        let request = tick_request(&id, tick_principal(self.instance, digest, self.node));
        let own = OwnTick::of(&request);
        // nv-stx6's (1)e: the tick and its outcome on a span (SEAM-18 fields); no audit row per tick
        let span = tracing::info_span!(
            "provider.tick",
            provider = self.instance,
            request_id = %id.to_text(),
            outcome = tracing::field::Empty,
            elapsed_ms = tracing::field::Empty,
        );
        let _entered = span.enter();
        let started = Instant::now();
        let mut relay = tick_relay(&*self.storage, self.instance, &plan.grant, &own);
        self.counters.sent.fetch_add(1, Ordering::SeqCst);
        let outcome = host.send(self.instance, &request, deadline, &mut relay);
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        span.record("outcome", outcome.as_str());
        span.record("elapsed_ms", elapsed_ms);
        match outcome {
            TickOutcome::Done => {
                tracing::debug!(provider = self.instance, elapsed_ms, "provider tick: done");
            }
            TickOutcome::Cancelled => {
                let total = self.counters.cancelled.fetch_add(1, Ordering::SeqCst) + 1;
                tracing::warn!(
                    provider = self.instance,
                    elapsed_ms,
                    cancelled_total = total,
                    "provider tick: cancelled at its deadline; the session is closed"
                );
            }
            TickOutcome::Refused(code) => {
                tracing::info!(provider = self.instance, code = %code, "provider tick: refused by the provider");
            }
            TickOutcome::Failed | TickOutcome::NotSent => {
                tracing::warn!(
                    provider = self.instance,
                    outcome = outcome.as_str(),
                    "provider tick: not completed"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests;
