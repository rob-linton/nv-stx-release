//! (S4.20 P3) A provider ROUTE commit's audit and idempotency rows (SEAM-17 §3.6 "Storage", SEAM-18 INV-TEL-02,
//! SEAM-20 INV-ERR-24, SEAM-25 INV-BIL-35). A route `records.commit` writes CP-023's Invoice `0x1C` (and BillingSystem
//! `0x1F`) rows; storage, not the provider, decides what the commit is and audits it in the same transaction:
//!
//! - the commit names exactly one Invoice write, and it is one of two transitions: an insert of a Draft at revision 1
//!   (`bil.invoice.drafted`, the route `tenants.billing.invoices.create`, 201) or a compare-and-set to Finalized
//!   carrying its FinalizationRecord bound to this dispatch's principal and key fingerprint (`bil.invoice.finalized`,
//!   `tenants.billing.invoices.finalize`, 200); the invoice names the chain's namespace. The number counter moves only
//!   with a finalization: a draft writes no BillingSystem `0x1F` row, a finalization exactly one, its tenant's counter
//!   of its prefix at its sequence number (OD-BIL-10). Anything else is refused before any grant
//!   ([`Refusal::Unaudited`]);
//! - a commit of no writes is a finalize replay PROBE: it reads the actor's record and writes nothing;
//! - in one transaction under the route scope (`MetadataScope::for_provider_owned_route_records`, the dispatch's
//!   principal as its actor): the actor's namespace Idempotency `0x0B` record of the key fingerprint is read first. A
//!   record of the same binding digest and route answers its stored outcome (the invoice ID and the `AuditRef`),
//!   writing nothing; another digest or route is `ERR_IDEMPOTENCY_KEY_REUSED`. Otherwise the writes are queued, the T1
//!   `audit.required` event is emitted on partition 0 and the `0x0B` record inserted, and all of it commits or nothing
//!   does: the provider's answer then carries the event's `AuditRef` (an acknowledgement after a durable audit row).
//!
//! The dispatch's fields 4 (principal) and 9 (idempotency binding) are the outer route's, byte for byte (the agent's
//! inner-hop check); a route commit without them is refused: nothing a route writes goes unaudited.

use super::{
    CheckedCommit, CheckedWrite, Failure, MdError, MetadataAuthority, MetadataScope,
    NamespaceScope, NvStxError, Refusal, TxnOptions, err, hex, put_row,
};
use nv_stx_billing::records::{Invoice, decode_billing_system, decode_invoice, invoice_state};
use nv_stx_metadata::authority::{GuardedTxn, IdempotencyRecordKey, OutboxEventDraft};
use nv_stx_metadata::records::idempotency::{IdempotencyRecord, idem_key_of};
use nv_stx_mgmt_api::dispatch::DispatchRequest;
use nv_stx_mgmt_api::provider_records::CommitAnswer;
use nv_stx_types::id::{CommitId, OutboxEventId, PrincipalId};
use prost::Message as _;

/// The create route's registry operation (SEAM-17), recorded in the idempotency record and the audit details.
pub(crate) const CREATE_OPERATION: &str = "tenants.billing.invoices.create";
/// The finalize route's registry operation.
pub(crate) const FINALIZE_OPERATION: &str = "tenants.billing.invoices.finalize";
/// The create route's registry `audit_code` (the event's `action`).
pub(crate) const CREATE_ACTION: u32 = 164;
/// The finalize route's registry `audit_code`.
pub(crate) const FINALIZE_ACTION: u32 = 165;
/// The Invoice family.
const FAMILY_INVOICE: u8 = 0x1C;
/// The BillingSystem family (the number counter).
const FAMILY_COUNTER: u8 = 0x1F;

/// The dispatch's attribution and replay binding (fields 4 and 9), as the agent filled them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RouteCaller {
    pub(crate) principal: PrincipalId,
    pub(crate) fingerprint: [u8; 8],
    pub(crate) digest: [u8; 32],
    pub(crate) actor_key_digest: Option<[u8; 32]>,
}

/// The one audited transition of a route commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Transition {
    /// An insert of a Draft at revision 1.
    Drafted,
    /// A compare-and-set to Finalized.
    Finalized,
}

impl Transition {
    const fn operation(self) -> &'static str {
        match self {
            Self::Drafted => CREATE_OPERATION,
            Self::Finalized => FINALIZE_OPERATION,
        }
    }
    const fn action(self) -> u32 {
        match self {
            Self::Drafted => CREATE_ACTION,
            Self::Finalized => FINALIZE_ACTION,
        }
    }
    const fn status(self) -> u32 {
        match self {
            Self::Drafted => 201,
            Self::Finalized => 200,
        }
    }
}

/// A route commit, checked: its caller and its transition (`None`: the replay probe of no writes) with the invoice
/// written.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct RouteCommit {
    pub(crate) caller: RouteCaller,
    pub(crate) transition: Option<(Transition, Invoice)>,
}

/// The dispatch's [`RouteCaller`]: a SEAM-02 principal (field 4) and a well-formed binding (field 9).
fn route_caller(request: &DispatchRequest) -> Option<RouteCaller> {
    let principal = request.principal.as_ref()?.to_domain()?.principal;
    let binding = request.idempotency.as_ref()?;
    let fingerprint = binding.fingerprint()?;
    let digest = <[u8; 32]>::try_from(binding.binding_digest.as_slice()).ok()?;
    if digest == [0; 32] || !binding.actor_key_digest_ok() {
        return None;
    }
    Some(RouteCaller {
        principal,
        fingerprint,
        digest,
        actor_key_digest: binding.actor_key_digest(),
    })
}

/// The transition `w` (an Invoice write) is, for `caller` in `ns`.
fn transition_of(
    w: &CheckedWrite,
    caller: &RouteCaller,
    ns: &NamespaceScope,
) -> Result<(Transition, Invoice), Refusal> {
    let invoice = decode_invoice(&w.body).map_err(|_| Refusal::Undecodable)?;
    // SEAM-03 INV-MD-05: the invoice names the chain's namespace (ownership in key and value: the tenant is checked by
    // the row's own rule)
    match invoice.namespace() {
        Ok(Some(n)) if n == *ns.namespace.as_bytes() => {}
        _ => return Err(Refusal::OtherNamespace),
    }
    // SEAM-18 INV-TEL-02: every field the audit event names is checked here, before any grant, so the event's codec
    // never refuses inside the transaction
    let t = match (w.expected, invoice.state, &invoice.finalization) {
        (None, invoice_state::DRAFT, None)
            if invoice.revision == 1
                && invoice.period_start_ms >= 0
                && invoice.period_end_ms > invoice.period_start_ms =>
        {
            Transition::Drafted
        }
        // SEAM-25 INV-BIL-08: the FinalizationRecord is this dispatch's: its actor and its key fingerprint
        (Some(_), invoice_state::FINALIZED, Some(f))
            if invoice.revision >= 2
                && f.actor.as_slice() == caller.principal.as_bytes().as_slice()
                && f.idempotency_key == idem_key_of(&caller.fingerprint)
                && f.seq >= 1
                && (1..=64).contains(&f.number.len())
                && f.inputs_digest.len() == 32 =>
        {
            Transition::Finalized
        }
        _ => return Err(Refusal::Unaudited),
    };
    Ok((t, invoice))
}

/// SEAM-25 OD-BIL-10: the number counter moves only with a finalization, to exactly its number: a draft commit writes
/// no `0x1F` row, and a finalization exactly one, the counter of its tenant and prefix at its sequence number.
fn counter_bound(
    checked: &CheckedCommit,
    transition: Option<&(Transition, Invoice)>,
    ns: &NamespaceScope,
) -> Result<(), Refusal> {
    let mut counters = checked.writes.iter().filter(|w| w.family == FAMILY_COUNTER);
    let ok = match transition {
        None => checked.writes.is_empty(),
        Some((Transition::Drafted, _)) => counters.next().is_none(),
        Some((Transition::Finalized, invoice)) => match (counters.next(), counters.next()) {
            (Some(w), None) => {
                let f = invoice.finalization.as_ref().ok_or(Refusal::Unaudited)?;
                let c = decode_billing_system(&w.body).map_err(|_| Refusal::Undecodable)?;
                c.key == [ns.tenant.as_bytes().as_slice(), f.prefix.as_bytes()].concat()
                    && c.last_number == f.seq
            }
            _ => false,
        },
    };
    if ok { Ok(()) } else { Err(Refusal::Unaudited) }
}

/// A route commit's checks, after [`super::check_commit`] and before any grant (module docs).
///
/// # Errors
/// [`Refusal::Unaudited`] for a commit with no principal or binding, more than one Invoice write, a write but none
/// of an Invoice, or another transition; [`Refusal::OtherNamespace`] for an invoice of another namespace.
pub(crate) fn check_route_commit(
    request: &DispatchRequest,
    ns: &NamespaceScope,
    checked: &CheckedCommit,
) -> Result<RouteCommit, Refusal> {
    let caller = route_caller(request).ok_or(Refusal::Unaudited)?;
    let mut invoices = checked.writes.iter().filter(|w| w.family == FAMILY_INVOICE);
    let transition = match (invoices.next(), invoices.next()) {
        (None, _) if checked.writes.is_empty() => None,
        (Some(w), None) => Some(transition_of(w, &caller, ns)?),
        _ => return Err(Refusal::Unaudited),
    };
    counter_bound(checked, transition.as_ref(), ns)?;
    Ok(RouteCommit { caller, transition })
}

/// What the T1 event names beside the transition: the kernel-minted IDs, this process's node and boot, the
/// namespace's policy generation, the dispatch's request ID and the time it occurred.
#[derive(Clone, Copy, Debug)]
pub(crate) struct EventIds {
    pub(crate) event_id: [u8; 16],
    pub(crate) outbox_event_id: OutboxEventId,
    pub(crate) commit: CommitId,
    pub(crate) policy_generation: u64,
    pub(crate) node: [u8; 16],
    pub(crate) boot_epoch: u32,
    pub(crate) scope: NamespaceScope,
    pub(crate) request_id: [u8; 16],
    pub(crate) occurred_unix_ns: i64,
}

/// The unencoded `bil.invoice.*` event of `t` on `invoice` by `caller`.
pub(crate) fn event(
    ids: &EventIds,
    caller: &RouteCaller,
    t: Transition,
    invoice: &Invoice,
) -> nv_stx_telemetry::audit::proto::AuditEvent {
    use nv_stx_telemetry::audit::proto::{
        self, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
        audit_source::Source, mode_stamp::Mode,
    };
    let common = Some(proto::MgtCommon {
        origin: proto::MgtOrigin::HttpCluster as i32,
        operation_name: t.operation().into(),
        route_registry_version: u32::from(nv_stx_mgmt_api::generated::routes::REGISTRY_VERSION),
        accepted_async: false,
    });
    let development = invoice.development_clock || invoice.development_interval;
    let details = match (t, &invoice.finalization) {
        (Transition::Finalized, Some(f)) => {
            Details::BilInvoiceFinalized(proto::BilInvoiceFinalized {
                common,
                namespace_id: ids.scope.namespace.as_bytes().to_vec(),
                invoice_id: invoice.invoice_id.clone(),
                revision: invoice.revision,
                number: f.number.clone(),
                seq: f.seq,
                inputs_digest: f.inputs_digest.clone(),
                key_fingerprint: caller.fingerprint.to_vec(),
                development,
            })
        }
        _ => Details::BilInvoiceDrafted(proto::BilInvoiceDrafted {
            common,
            namespace_id: ids.scope.namespace.as_bytes().to_vec(),
            invoice_id: invoice.invoice_id.clone(),
            revision: invoice.revision,
            period_start_ms: invoice.period_start_ms,
            period_end_ms: invoice.period_end_ms,
            key_fingerprint: caller.fingerprint.to_vec(),
            development,
        }),
    };
    proto::AuditEvent {
        schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
        event_id: ids.event_id.to_vec(),
        kind_code: match t {
            Transition::Drafted => nv_stx_telemetry::audit::kinds::BIL_INVOICE_DRAFTED,
            Transition::Finalized => nv_stx_telemetry::audit::kinds::BIL_INVOICE_FINALIZED,
        },
        stream: Some(super::super::profile_stream(ids.scope)),
        occurred_unix_ns: ids.occurred_unix_ns,
        clock: Some(proto::ClockQualityStamp {
            state: proto::ClockState::Unqualified as i32,
            uncertainty_ns: None,
            policy_generation: 0,
        }),
        source: Some(proto::AuditSource {
            source: Some(Source::Live(proto::LiveSource {
                node_id: ids.node.to_vec(),
                service: "storage".into(),
                boot_epoch: u64::from(ids.boot_epoch),
                console_id: Vec::new(),
            })),
        }),
        actor: Some(proto::Actor {
            actor: Some(ActorForm::Principal(proto::PrincipalActor {
                principal_id: caller.principal.as_bytes().to_vec(),
                ..Default::default()
            })),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(super::super::namespace_scope(ids.scope)),
            resource_kind: "invoice".into(),
            resource_id: invoice.invoice_id.clone(),
        }),
        action: t.action(),
        outcome: Some(proto::AuditOutcome {
            outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
        }),
        request_id: ids.request_id.to_vec(),
        idempotency_digest: caller
            .actor_key_digest
            .map_or_else(Vec::new, |d| d.to_vec()),
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        details: Some(proto::AuditDetails {
            details: Some(details),
        }),
        ..Default::default()
    }
}

/// The hex of the `AuditRef` of the T1 event `event_id` at (`partition`, `commit_order`) in `scope`'s stream.
fn audit_ref_hex(
    scope: NamespaceScope,
    event_id: &[u8],
    partition: u32,
    commit_order: u64,
) -> String {
    use nv_stx_telemetry::audit::proto::{AuditRef, OutboxPosition, audit_ref::Position};
    hex(&AuditRef {
        stream: Some(super::super::profile_stream(scope)),
        event_id: event_id.to_vec(),
        position: Some(Position::Outbox(OutboxPosition {
            partition,
            commit_order,
        })),
    }
    .encode_to_vec())
}

fn code(c: nv_stx_errors::ErrorCode) -> MdError {
    NvStxError::builder(c).build()
}

/// The idempotency record's key: the actor's, of the key fingerprint's hex.
fn idem_key(caller: &RouteCaller) -> IdempotencyRecordKey {
    IdempotencyRecordKey {
        actor_id: *caller.principal.as_bytes(),
        idem_key: idem_key_of(&caller.fingerprint),
    }
}

/// The replay answer of the stored record `r` for a commit expecting `operation`.
fn replayed(
    r: &IdempotencyRecord,
    caller: &RouteCaller,
    operation: &str,
    scope: NamespaceScope,
) -> Result<CommitAnswer, MdError> {
    // SEAM-20 INV-ERR-24: a key reused for another request is refused, never answered
    if r.binding_digest.as_slice() != caller.digest.as_slice() || r.operation != operation {
        return Err(code(err::ERR_IDEMPOTENCY_KEY_REUSED));
    }
    if r.resource_id.len() != 16 || r.audit_event_id.len() != 16 {
        return Err(MdError::from(
            nv_stx_metadata::error::MdCodecError::ValueMalformed(
                "idempotency record names no outcome",
            ),
        ));
    }
    Ok(CommitAnswer {
        written: 0,
        acked_order: None,
        audit_ref: Some(audit_ref_hex(
            scope,
            &r.audit_event_id,
            r.audit_partition,
            r.audit_commit_order,
        )),
        replayed_resource: Some(hex(&r.resource_id)),
    })
}

/// The route commit `rc` of `c` in one transaction under `scope` (module docs).
///
/// # Errors
/// `ERR_IDEMPOTENCY_KEY_REUSED`; `ERR_INTERNAL` when the SEAM-18 codec refuses the event; the store's errors
/// (`MD_CONFLICT` for a stale compare-and-set or an existing key). Nothing is written on any error.
pub(crate) async fn commit_route<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    c: &CheckedCommit,
    rc: &RouteCommit,
    ids: &EventIds,
) -> Result<CommitAnswer, Failure> {
    let mut t = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let r = route_in(&mut t, c, rc, ids).await;
    match r {
        Ok((answer, true)) => {
            t.commit(None).await?;
            Ok(answer)
        }
        Ok((answer, false)) => {
            let _ = t.rollback().await;
            Ok(answer)
        }
        Err(e) => {
            let _ = t.rollback().await;
            Err(e.into())
        }
    }
}

/// The transaction's work: the answer, and whether there is anything to commit.
async fn route_in<T: GuardedTxn>(
    t: &mut T,
    c: &CheckedCommit,
    rc: &RouteCommit,
    ids: &EventIds,
) -> Result<(CommitAnswer, bool), MdError> {
    let operation = rc
        .transition
        .as_ref()
        .map_or(FINALIZE_OPERATION, |(tr, _)| tr.operation());
    // SEAM-20 INV-ERR-24: the actor's record under the key is read first: a replay writes nothing
    if let Some(prior) = t.get::<IdempotencyRecord>(&idem_key(&rc.caller)).await? {
        return Ok((
            replayed(&prior.record, &rc.caller, operation, ids.scope)?,
            false,
        ));
    }
    let Some((tr, invoice)) = &rc.transition else {
        // the probe found no record: nothing to answer but that
        return Ok((
            CommitAnswer {
                written: 0,
                acked_order: None,
                audit_ref: None,
                replayed_resource: None,
            },
            false,
        ));
    };
    for w in &c.writes {
        put_row(t, w)?;
    }
    // SEAM-18 INV-TEL-02: (SEAM-25 INV-BIL-35) the T1 audit row commits with the invoice or not at all
    let data = nv_stx_telemetry::audit::encode(&event(ids, &rc.caller, *tr, invoice)).map_err(|e| {
        tracing::error!(
            err.reason = e.reason(),
            "provider records: the invoice audit event was refused by its codec; nothing commits"
        );
        code(err::ERR_INTERNAL)
    })?;
    let at = t
        .emit(OutboxEventDraft {
            event_id: ids.outbox_event_id,
            class: nv_stx_metadata::outbox::EventClass::AuditRequired,
            partition: super::super::PROFILE_PARTITION,
            time_ns: ids.occurred_unix_ns,
            commit_id: Some(ids.commit),
            policy_generation: ids.policy_generation,
            trace_id: None,
            data,
        })
        .await?;
    // SEAM-20 INV-ERR-24: the outcome's idempotency record, insert-if-absent, in the same transaction
    t.put_if_revision(
        &idem_key(&rc.caller),
        &IdempotencyRecord {
            actor_id: rc.caller.principal.as_bytes().to_vec(),
            key_fingerprint: rc.caller.fingerprint.to_vec(),
            binding_digest: rc.caller.digest.to_vec(),
            operation: tr.operation().into(),
            status: tr.status(),
            etag_revision: Some(invoice.revision),
            commit_id: ids.commit.as_bytes().to_vec(),
            audit_event_id: ids.event_id.to_vec(),
            audit_partition: u32::from(at.partition),
            audit_commit_order: at.commit_order,
            committed_unix_ms: ids.occurred_unix_ns.div_euclid(1_000_000).max(1),
            resource_id: invoice.invoice_id.clone(),
            answer: Vec::new(),
        },
        None,
    )?;
    Ok((
        CommitAnswer {
            written: u32::try_from(c.writes.len()).unwrap_or(u32::MAX),
            acked_order: None,
            audit_ref: Some(audit_ref_hex(
                ids.scope,
                &ids.event_id,
                u32::from(at.partition),
                at.commit_order,
            )),
            replayed_resource: None,
        },
        true,
    ))
}
