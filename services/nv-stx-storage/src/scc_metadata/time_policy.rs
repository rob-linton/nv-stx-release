//! SEAM-06 §3.15.5: CP-019's answers to CP-023's forwarded trusted-time policy read and change,
//! `metadata.time_policy.get` and `metadata.time_policy.put`, behind the same supervisor-channel checks and allowlist
//! as the ingress-group rows ([`super::allowed`]: CP-023 under host method 0x0101 only). They serve `GET S/time-policy`
//! and `PATCH S/time-policy` (SEAM-17 rows `system.time_policy.get` and `system.time_policy.update`); CP-023 parses the
//! JSON body and sends the TimePolicy `0x0F` body (`schema_id` 0x0603) it encodes.
//!
//! - **Input**, checked before anything is granted, read or written: `target_chain` exactly `[System(cluster)]` of this
//!   storage's verified cluster (another cluster's: concealed), no path parameter and no query (`ERR_MALFORMED_MESSAGE`:
//!   CP-023 builds the request). The change also needs fields 4, 9 and 14 (`ERR_MALFORMED_MESSAGE`), `If-Match`
//!   (`ERR_PRECONDITION_REQUIRED`, the 428; the agent answers it first, so this is defence in depth: 0 expects no
//!   policy, `n` the stored generation `n`) and a canonical 0x0603 body (`ERR_MALFORMED_MESSAGE`; its `generation` is
//!   ignored, CP-019 owns it).
//! - **The bar** (the XO's ruling of 10 November 2026, never relaxed; nv-stx3's ruling: enforced here, not only at the
//!   agent): the body counts only NTS, from at least two independent operators
//!   ([`nv_stx_locks::time::policy_bar::check_product_policy`]). A refusal is 422 `MGT_FIELD_INVALID` naming the rule,
//!   before any grant, read or write.
//! - **Evaluation** (as the ingress-group write's, [`super::ingress_groups::put::evaluate_system_write`]): storage
//!   evaluates `mgmt:system.time_policy.update` for the relayed caller on the System rows it reads, and seals an ALLOW on
//!   one binding. Only `system.super-admin` holds it (nv-stx7's ruling: time policy is trust, not infrastructure); an
//!   infrastructure administrator, a read-only or unbound principal and every tenant principal are `AUZ_DENIED`.
//! - **Write** (nv-stx5's conditions 1-6): the kernel's `mint_time_policy_write_grant` consumes the allow (CP-023 under
//!   0x0101 only, this cluster, the update action; deadline capped), and its `TimePolicyWrite` scope is the authority
//!   of CP-019's `update_time_policy`: a compare-and-swap on the generation, the `lk.time_policy.updated` record
//!   (0x00030007, action 144) appended to the infrastructure stream in the same transaction.
//! - **Answer.** `Updated`: 200 with the stored body at its new generation, the generation as the ETag revision, and
//!   the record's `AuditRef` (infrastructure stream, head seq). `Unchanged`: 200 with the body at the stored generation
//!   and no `AuditRef` (nothing was written). `Precondition`: 412 `ERR_REVISION_CONFLICT` whose detail names the current
//!   generation. Every refusal writes nothing and records nothing (a WARN line only).
//! - **Read.** `metadata.time_policy.get` reads TimePolicy through CP-019's `read_time_state` (which refuses a test-clock
//!   policy outside the bed): 200 with the stored body and its generation as the ETag revision; no policy is the
//!   concealed not-found. The authorization (`mgmt:system.time_policy.read`) is the agent's, before it dispatches.

use std::io;

use nv_stx_cp_019_tikv_metadata::time_state::PolicyUpdate;
use nv_stx_errors::{ErrorCode, err, mgt};
use nv_stx_locks::time::SourceKind;
use nv_stx_locks::time::policy_bar::{BarSource, PolicyBar, check_product_policy};
use nv_stx_metadata::authority::MetadataScope;
use nv_stx_metadata::records::infra_audit::INFRA_AUDIT_PARTITION;
use nv_stx_metadata::records::time_state::{TimePolicy, TimeSourceKind};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse, ScopeKind};
use nv_stx_mgmt_api::scc::Origin;
use prost::Message as _;

use super::ingress_groups::put::evaluate_system_write;
use super::{Caller, ProductHandler, caller_of};
use crate::scc_session::SessionResolveDeps;

/// The time policy's read.
pub(crate) const OP_TIME_POLICY_GET: &str = "metadata.time_policy.get";
/// The time policy's change.
pub(crate) const OP_TIME_POLICY_PUT: &str = "metadata.time_policy.put";

/// The route's registry operation (SEAM-17), the audit details' operation.
const OPERATION: &str = "system.time_policy.update";
/// The route's registry `audit_code` (SEAM-17; the record's `action`; nv-stx3's ledger row 144).
pub(crate) const ACTION_TIME_POLICY_UPDATE: u32 = 144;

fn problem(code: ErrorCode, id: &[u8; 16]) -> DispatchResponse {
    dispatch::problem_response(code, id)
        .or_else(|| dispatch::problem_response(err::ERR_INTERNAL, id))
        .unwrap_or(DispatchResponse {
            status: 500,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        })
}

fn detailed(code: ErrorCode, id: &[u8; 16], detail: &str) -> DispatchResponse {
    dispatch::problem_response_detailed(code, id, detail).unwrap_or_else(|| problem(code, id))
}

/// What the handler calls: CP-019 through the product's authority, or a test's recorder.
pub(crate) trait TimePolicyStore {
    /// The stored policy and its record revision, if any.
    ///
    /// # Errors
    /// CP-019's refusal code.
    fn read_policy(&self) -> Result<Option<TimePolicy>, ErrorCode>;
    /// The change under `scope`; `event` encodes its record.
    ///
    /// # Errors
    /// CP-019's refusal code.
    fn update_policy(
        &self,
        scope: MetadataScope,
        expected_generation: u64,
        policy: TimePolicy,
        event: PolicyEvent,
    ) -> Result<PolicyUpdate, ErrorCode>;
}

/// Whether `origin` is CP-023's forwarded dispatch (host method 0x0101).
fn is_cp_023(origin: &Origin) -> bool {
    matches!(origin, Origin::Provider { code, provider, .. }
        if *code == nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH && provider == super::CP_023)
}

/// The checked `[System(cluster)]` target (module docs, "Input").
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE`, `ERR_DEPENDENCY_UNAVAILABLE` or `ERR_CONCEALED_NOT_FOUND`.
fn target(
    request: &DispatchRequest,
    cluster: Option<nv_stx_types::id::ClusterId>,
) -> Result<nv_stx_types::id::ClusterId, ErrorCode> {
    let [system] = request.target_chain.as_slice() else {
        return Err(err::ERR_MALFORMED_MESSAGE);
    };
    if system.kind != ScopeKind::System as i32
        || !request.path_params.is_empty()
        || !request.query.is_empty()
    {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    let cluster = cluster.ok_or(err::ERR_DEPENDENCY_UNAVAILABLE)?;
    // SEAM-03 INV-MD-02: the system scope is this storage's own cluster, from its verified catalog, never the request's
    if system.id.as_slice() != cluster.as_bytes() {
        tracing::warn!("SCC time policy: a system scope of another cluster; concealed");
        return Err(err::ERR_CONCEALED_NOT_FOUND);
    }
    Ok(cluster)
}

/// A change's request, checked before anything is granted, read or written (module docs, "Input", "The bar").
#[derive(Debug)]
pub(super) struct PutInput {
    pub(super) cluster: nv_stx_types::id::ClusterId,
    pub(super) caller: Caller,
    pub(super) expected_generation: u64,
    pub(super) policy: TimePolicy,
    pub(super) bar: PolicyBar,
}

/// The bar over `policy` (module docs, "The bar").
///
/// # Errors
/// The rule broken, as its text.
pub(crate) fn bar_of(policy: &TimePolicy) -> Result<PolicyBar, &'static str> {
    let sources: Vec<BarSource<'_>> = policy
        .sources
        .iter()
        .map(|s| BarSource {
            kind: (s.kind == TimeSourceKind::Nts as i32).then_some(SourceKind::Nts),
            endpoint_ref: &s.endpoint_ref,
        })
        .collect();
    check_product_policy(&sources, policy.min_agreeing_sources).map_err(|r| r.as_str())
}

/// `request`'s [`PutInput`] against this storage's `cluster`.
///
/// # Errors
/// As [`target`]; `ERR_MALFORMED_MESSAGE` without field 4, 9 or 14 or for a body that does not decode;
/// `ERR_PRECONDITION_REQUIRED` without `If-Match`; `(MGT_FIELD_INVALID, rule)` for a policy below the bar.
pub(super) fn put_input(
    request: &DispatchRequest,
    cluster: Option<nv_stx_types::id::ClusterId>,
) -> Result<PutInput, (ErrorCode, Option<&'static str>)> {
    let cluster = target(request, cluster).map_err(|c| (c, None))?;
    // fields 4, 9 and 14 (SEAM-17 §3.2.1): without them nothing is attributable or evaluated
    let caller = caller_of(request).ok_or((err::ERR_MALFORMED_MESSAGE, None))?;
    // SEAM-17 INV-MGT-11: never applied blind; the agent answered 428 first
    let expected_generation = request
        .if_match
        .ok_or((err::ERR_PRECONDITION_REQUIRED, None))?;
    // SEAM-03 INV-MD-38: the metadata crate's own codec (canonical form, every body rule)
    let policy: TimePolicy = nv_stx_metadata::records::publication::decode_body(&request.body)
        .map_err(|_| (err::ERR_MALFORMED_MESSAGE, None))?;
    // SEAM-06 INV-LK-33: only NTS from at least two independent operators, refused before any grant (the XO's bar)
    let bar = bar_of(&policy).map_err(|rule| (mgt::MGT_FIELD_INVALID, Some(rule)))?;
    Ok(PutInput {
        cluster,
        caller,
        expected_generation,
        policy,
        bar,
    })
}

/// The infrastructure T2 stream: partition 0 of the system scope (SEAM-18 §3.7), where CP-019 appends the record.
fn infra_stream() -> nv_stx_telemetry::audit::proto::AuditStreamRef {
    use nv_stx_telemetry::audit::proto;
    proto::AuditStreamRef {
        scope: Some(system_scope()),
        stream_kind: proto::StreamKind::T2 as i32,
        partition: INFRA_AUDIT_PARTITION.to_be_bytes().to_vec(),
    }
}

fn system_scope() -> nv_stx_telemetry::audit::proto::TelemetryScope {
    use nv_stx_telemetry::audit::proto;
    proto::TelemetryScope {
        kind: proto::ScopeKind::System as i32,
        ..Default::default()
    }
}

/// Everything of the change's `lk.time_policy.updated` record but its generations, which only the transaction reads.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PolicyEvent {
    pub(crate) event_id: [u8; 16],
    pub(crate) node: [u8; 16],
    /// This process's audit `boot_epoch` (>= 1).
    pub(crate) boot_epoch: u32,
    pub(crate) actor: [u8; 16],
    pub(crate) request_id: [u8; 16],
    pub(crate) occurred_unix_ns: i64,
    /// The dispatch's `actor_key_digest`, the record's `idempotency_digest` verbatim; `None` leaves it unset.
    pub(crate) idempotency_digest: Option<[u8; 32]>,
    /// The stored policy's sources and distinct operators (the bar's counts).
    pub(crate) bar: PolicyBar,
}

impl PolicyEvent {
    /// The unencoded record of the generation change `old` → `new`: the counts and the generations only, never a
    /// source's id, endpoint, trust anchor or operator name (nv-stx3's ruling).
    pub(crate) fn event(&self, old: u64, new: u64) -> nv_stx_telemetry::audit::proto::AuditEvent {
        use nv_stx_telemetry::audit::proto::{
            self, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
            audit_source::Source, mode_stamp::Mode,
        };
        proto::AuditEvent {
            schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
            event_id: self.event_id.to_vec(),
            kind_code: nv_stx_telemetry::audit::kinds::LK_TIME_POLICY_UPDATED,
            stream: Some(infra_stream()),
            occurred_unix_ns: self.occurred_unix_ns,
            clock: Some(proto::ClockQualityStamp {
                state: proto::ClockState::Unqualified as i32,
                uncertainty_ns: None,
                policy_generation: 0,
            }),
            source: Some(proto::AuditSource {
                source: Some(Source::Live(proto::LiveSource {
                    node_id: self.node.to_vec(),
                    service: "storage".into(),
                    boot_epoch: u64::from(self.boot_epoch),
                    console_id: Vec::new(),
                })),
            }),
            actor: Some(proto::Actor {
                actor: Some(ActorForm::Principal(proto::PrincipalActor {
                    principal_id: self.actor.to_vec(),
                    ..Default::default()
                })),
            }),
            target: Some(proto::AuditTarget {
                scope: Some(system_scope()),
                resource_kind: "time_policy".into(),
                resource_id: Vec::new(),
            }),
            action: ACTION_TIME_POLICY_UPDATE,
            outcome: Some(proto::AuditOutcome {
                outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
            }),
            request_id: self.request_id.to_vec(),
            idempotency_digest: self
                .idempotency_digest
                .map_or_else(Vec::new, |d| d.to_vec()),
            mode: Some(proto::ModeStamp {
                mode: Some(Mode::Production(proto::Production {})),
            }),
            details: Some(proto::AuditDetails {
                details: Some(Details::LkTimePolicyUpdated(proto::LkTimePolicyUpdated {
                    old_generation: old,
                    new_generation: new,
                    source_count: self.bar.source_count,
                    operator_count: self.bar.operator_count,
                })),
            }),
            ..Default::default()
        }
    }

    /// The encoded record of `old` → `new`.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the SEAM-18 codec refuses it (a wiring fault): nothing commits without its record.
    pub(crate) fn encode(&self, old: u64, new: u64) -> Result<Vec<u8>, nv_stx_errors::NvStxError> {
        nv_stx_telemetry::audit::encode(&self.event(old, new)).map_err(|e| {
            tracing::error!(
                err.reason = e.reason(),
                operation = OPERATION,
                "SCC time policy: the audit record was refused by its codec; nothing commits"
            );
            nv_stx_errors::NvStxError::builder(err::ERR_INTERNAL).build()
        })
    }
}

/// The 200 of a stored `policy` at `generation`.
fn stored_answer(
    mut policy: TimePolicy,
    generation: u64,
    audit_ref: Vec<u8>,
    id: &[u8; 16],
) -> DispatchResponse {
    policy.generation = generation;
    match nv_stx_metadata::records::publication::encode_body(&policy) {
        Ok(body) => DispatchResponse {
            status: 200,
            body,
            etag_revision: Some(generation),
            audit_ref,
        },
        Err(_) => {
            tracing::error!("SCC time policy: the stored policy does not re-encode");
            problem(err::ERR_INTERNAL, id)
        }
    }
}

/// `metadata.time_policy.get` (module docs, "Read").
pub(crate) fn answer_get<D: SessionResolveDeps>(
    deps: &D,
    store: &dyn TimePolicyStore,
    origin: &Origin,
    id: &[u8; 16],
    request: &DispatchRequest,
) -> DispatchResponse {
    // SEAM-03 INV-MD-02: CP-023's forwarded dispatch only (the allowlist's rule, checked again here before any read)
    if !is_cp_023(origin) {
        tracing::warn!("SCC time policy read refused: not CP-023's dispatch (before any read)");
        return problem(err::ERR_CONCEALED_NOT_FOUND, id);
    }
    if let Err(code) = target(request, deps.cluster()) {
        return problem(code, id);
    }
    match store.read_policy() {
        Ok(Some(p)) => {
            let generation = p.generation;
            stored_answer(p, generation, Vec::new(), id)
        }
        Ok(None) => problem(err::ERR_CONCEALED_NOT_FOUND, id),
        Err(code) => {
            tracing::warn!(code = %code, "SCC time policy read refused by CP-019");
            problem(code, id)
        }
    }
}

/// `metadata.time_policy.put` (module docs), over `deps` (the evaluation), `store` (CP-019), the kernel clock reading
/// `clock` and this process's audit `boot_epoch`.
pub(crate) fn answer_put<D: SessionResolveDeps>(
    deps: &D,
    store: &dyn TimePolicyStore,
    origin: &Origin,
    id: &[u8; 16],
    request: &DispatchRequest,
    clock: io::Result<nv_stx_kernel_clock::KernelClockReading>,
    boot_epoch: Option<u32>,
) -> DispatchResponse {
    let input = match put_input(request, deps.cluster()) {
        Ok(i) => i,
        Err((code, rule)) => {
            tracing::warn!(code = %code, rule = rule.unwrap_or(""), "SCC time policy change refused before any grant (nothing written, no audit)");
            return match rule {
                Some(r) => detailed(code, id, r),
                None => problem(code, id),
            };
        }
    };
    let Some(boot_epoch) = boot_epoch.filter(|b| *b >= 1) else {
        return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
    };
    let deadline = match super::deadline_of(request.deadline_unix_ms, clock) {
        Ok(d) => d,
        Err(code) => return problem(code, id),
    };
    let live = match deps.live() {
        Ok(l) => l,
        Err(code) => return problem(code, id),
    };
    // SEAM-14 INV-AUZ-22: storage evaluates the change itself; only a sealed allow of the update action continues
    let allow = match evaluate_system_write(
        deps,
        origin,
        id,
        &input.caller,
        nv_stx_auth::catalogue::ACTION_SYSTEM_TIME_POLICY_UPDATE,
        input.cluster,
        deadline,
        &live,
    ) {
        Ok(a) => a,
        Err(r) => return r,
    };
    // SEAM-03 INV-MD-02: (nv-stx5's condition 4) the write scope is minted from the sealed allow, never a request field
    let grant = match nv_stx_kernel::authority::mint_time_policy_write_grant(
        &live,
        deps.local(),
        super::ingress_groups::origin_ref(origin),
        allow,
        input.cluster,
        deadline,
    ) {
        Ok(g) => g,
        Err(nv_stx_types::DomainError::ScopeMismatch) => {
            return problem(err::ERR_CONCEALED_NOT_FOUND, id);
        }
        Err(e) => {
            tracing::warn!(refusal = ?e, "SCC time policy: write grant refused");
            return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
        }
    };
    let scope = MetadataScope::for_time_policy_write(grant);
    // AuditEventId (0x00A3) is the storage kernel's to mint (SEAM-02)
    let mut entropy = crate::exec::entropy::OsEntropy::new();
    let Ok(event_id) = nv_stx_kernel::ids::mint::<
        nv_stx_kernel::ids::Storage,
        nv_stx_types::id::AuditEventKind,
    >(&mut entropy) else {
        tracing::error!("SCC time policy: no AuditEventId drawn");
        return problem(err::ERR_INTERNAL, id);
    };
    let event = PolicyEvent {
        event_id: *event_id.as_bytes(),
        node: *deps.local().issuer.node.as_bytes(),
        boot_epoch,
        actor: *input.caller.principal.as_bytes(),
        request_id: *id,
        occurred_unix_ns: crate::exec::audit_s1::wall_ns().max(1),
        idempotency_digest: input.caller.actor_key_digest,
        bar: input.bar,
    };
    let policy = input.policy.clone();
    let result = store.update_policy(scope, input.expected_generation, input.policy, event);
    updated_answer(result, policy, &event, id)
}

/// The dispatch answer to CP-019's change result (module docs, "Answer").
fn updated_answer(
    result: Result<PolicyUpdate, ErrorCode>,
    policy: TimePolicy,
    event: &PolicyEvent,
    id: &[u8; 16],
) -> DispatchResponse {
    use nv_stx_telemetry::audit::proto::{AuditRef, HeadPosition, audit_ref::Position};
    match result {
        Ok(PolicyUpdate::Updated {
            old_generation,
            new_generation,
            audit_seq,
        }) => {
            tracing::info!(
                old_generation,
                new_generation,
                audit.seq = audit_seq,
                "SCC time policy: changed with its infrastructure audit record"
            );
            let audit_ref = AuditRef {
                stream: Some(infra_stream()),
                event_id: event.event_id.to_vec(),
                position: Some(Position::Head(HeadPosition { seq: audit_seq })),
            }
            .encode_to_vec();
            stored_answer(policy, new_generation, audit_ref, id)
        }
        Ok(PolicyUpdate::Unchanged { generation }) => {
            tracing::info!(
                generation,
                "SCC time policy: the change says what is stored; nothing written, no audit"
            );
            stored_answer(policy, generation, Vec::new(), id)
        }
        Ok(PolicyUpdate::Precondition { current }) => {
            tracing::warn!(
                current,
                "SCC time policy change refused: If-Match is not the stored generation (nothing written, no audit)"
            );
            detailed(
                err::ERR_REVISION_CONFLICT,
                id,
                &format!("current generation {current}"),
            )
        }
        Err(code) => {
            tracing::warn!(code = %code, "SCC time policy change refused by CP-019 (nothing written, no audit)");
            problem(code, id)
        }
    }
}

impl TimePolicyStore for ProductHandler {
    fn read_policy(&self) -> Result<Option<TimePolicy>, ErrorCode> {
        self.rt
            .block_on(self.authority.authority().read_time_state())
            .map(|s| s.policy.map(|(p, _)| p))
            .map_err(|e| e.code())
    }

    fn update_policy(
        &self,
        scope: MetadataScope,
        expected_generation: u64,
        policy: TimePolicy,
        event: PolicyEvent,
    ) -> Result<PolicyUpdate, ErrorCode> {
        self.rt
            .block_on(self.authority.authority().update_time_policy(
                &scope,
                expected_generation,
                policy,
                |old, new| event.encode(old, new),
            ))
            .map_err(|e| e.code())
    }
}

#[cfg(test)]
mod tests;
