//! S4.32 S6r PR C (XO ruling option 1, 22 November 2026): the per-transition audit record of the lost-rows census. Where
//! the census owner logs a namespace's ERROR transition ([`super::Event::Raised`], [`super::Event::Cleared`]), it also
//! writes ONE SEAM-18 `top.protection.rows_lost` event (kind 0x000D0001, nv-stx3's allocation: stream namespace, A2, no
//! details; `action` [`ACTION_ROWS_LOST_RAISED`] or [`ACTION_ROWS_LOST_CLEARED`]) into that namespace's outbox
//! partition 0 (`audit.required`), in a transaction of its own under the kernel's [`ProtectionAuditGrant`] (SEAM-03
//! purpose 58, whose gate admits exactly that write), then hands the namespace to the T1 sealer
//! ([`AuditSealer::resume_namespace`]), which seals a bucketless namespace through its mint port.
//!
//! The record is a monitoring signal only: a failed write is one WARN naming the namespace and the transition, and
//! changes nothing the census decided (its counts, the gauge, the advisory). The actor is the system service `storage`,
//! never a principal; the target is the namespace; nothing about the rows (counts, keys, IDs) is in the event.
//!
//! [`ProtectionAuditGrant`]: nv_stx_types::context::ProtectionAuditGrant

use core::future::Future;
use core::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nv_stx_errors::{Deadline, NvStxError, err};
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_metadata::authority::{
    GuardedTxn, MetadataAuthority, MetadataScope, OutboxEventDraft, TxnOptions,
};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_types::id::{AuditEventKind, CommitKind, NodeId, OutboxEventKind};
use nv_stx_types::scope::NamespaceScope;

use super::super::audit_sealer::AuditSealer;
use super::super::entropy::OsEntropy;
use super::super::outbox_scan::GrantLive;

/// The `top.protection.rows_lost` event's `action` when a namespace's lost count went from none to some (nv-stx3's
/// allocation of 22 November 2026: no management route drives it).
pub(crate) const ACTION_ROWS_LOST_RAISED: u32 = 155;

/// The `top.protection.rows_lost` event's `action` when a namespace's lost count went back to none.
pub(crate) const ACTION_ROWS_LOST_CLEARED: u32 = 156;

/// The system actor and the live source's service.
const SERVICE: &str = "storage";

/// The deadline each record's grant is minted with (the kernel caps it at its own bound).
const GRANT_DEADLINE: Duration = Duration::from_secs(30);

/// A namespace's protection-rows-lost transition, as the census logged it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Transition {
    /// The namespace's lost count went from none (or never counted) to some.
    Raised,
    /// The namespace's lost count went back to none.
    Cleared,
}

impl Transition {
    /// The event's `action`.
    pub(crate) const fn action(self) -> u32 {
        match self {
            Self::Raised => ACTION_ROWS_LOST_RAISED,
            Self::Cleared => ACTION_ROWS_LOST_CLEARED,
        }
    }

    /// The name a log line carries.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Raised => "raised",
            Self::Cleared => "cleared",
        }
    }
}

/// One record's write (not `Send`: a live view's read is not).
pub(crate) type AuditFuture<'a> = Pin<Box<dyn Future<Output = Result<(), NvStxError>> + 'a>>;

/// Where the census writes its per-transition records.
pub(crate) trait TransitionAudit: Send + Sync {
    /// Writes `ns`'s record of `t`, the grant minted from `grants`' live view read now.
    fn record<'a>(
        &'a self,
        grants: &'a dyn GrantLive,
        ns: NamespaceScope,
        t: Transition,
    ) -> AuditFuture<'a>;
}

/// The product's: the shared metadata authority, this node's T1 sealer, this storage node (the live source) and the
/// host's informational stamp clock (the event's `occurred_unix_ns`).
pub(crate) struct MdTransitionAudit {
    pub(crate) meta: crate::meta_serve::SharedAuthority,
    pub(crate) sealer: Arc<AuditSealer>,
    pub(crate) node: NodeId,
    pub(crate) stamp: crate::stamp::StampClock,
}

impl TransitionAudit for MdTransitionAudit {
    fn record<'a>(
        &'a self,
        grants: &'a dyn GrantLive,
        ns: NamespaceScope,
        t: Transition,
    ) -> AuditFuture<'a> {
        Box::pin(record(
            self.meta.authority(),
            &self.sealer,
            grants,
            (self.node, self.stamp),
            ns,
            t,
        ))
    }
}

fn internal(what: &'static str) -> NvStxError {
    tracing::error!(
        reason = what,
        "storage: lost-rows census: a transition's audit record was not built"
    );
    NvStxError::builder(err::ERR_INTERNAL).build()
}

/// Writes `ns`'s `top.protection.rows_lost` record of `t` through `md`, stamped by `(node, stamp)` (the live source and
/// the clock; with no stamp, the clock not synchronised, no record): the kernel's grant from `grants`' live view read
/// now, one transaction of its own that emits the one event and commits self-marked (no PublicationMarker, no bucket),
/// then the namespace queued on `sealer` (also after a commit error: the commit may have landed, and a queued partition
/// with nothing new seals nothing).
///
/// # Errors
/// The live view's read; `ERR_DEPENDENCY_UNAVAILABLE` for no stamp or a refused grant; `ERR_INTERNAL` for an ID draw or
/// an event the SEAM-18 codec refuses; the transaction's.
pub(crate) async fn record<M: MetadataAuthority>(
    md: &M,
    sealer: &AuditSealer,
    grants: &dyn GrantLive,
    (node, stamp): (NodeId, crate::stamp::StampClock),
    ns: NamespaceScope,
    t: Transition,
) -> Result<(), NvStxError> {
    let Some(now_ns) = stamp.unix_ns() else {
        return Err(NvStxError::builder(err::ERR_DEPENDENCY_UNAVAILABLE).build());
    };
    let live = grants.live(ns).await?;
    // SEAM-14 INV-AUZ-34: the kernel mints the write's authority from its live view; the census names the namespace only
    let grant = nv_stx_kernel::authority::mint_protection_audit_grant(
        &*live,
        &grants.local(),
        ns,
        Deadline::after(Instant::now(), GRANT_DEADLINE),
    )
    .map_err(|e| {
        tracing::warn!(namespace = %ns.namespace, refusal = ?e, "storage: lost-rows census: the kernel refused the audit grant");
        NvStxError::builder(err::ERR_DEPENDENCY_UNAVAILABLE).build()
    })?;
    let commit = ids::mint::<Storage, CommitKind>(&mut OsEntropy::new())
        .map_err(|_| internal("no CommitId"))?;
    // SEAM-03 INV-MD-02: the ProtectionAudit scope, built from the kernel's grant only; self-marked with its CommitId
    let scope = MetadataScope::for_protection_audit(grant, commit);
    let ev = draft(&scope, node, t, now_ns)?;
    let mut txn = md
        .begin(&scope, TxnOptions::publication(scope.deadline()))
        .await?;
    if let Err(e) = txn.emit(ev).await {
        let _ = txn.rollback().await;
        return Err(e);
    }
    // SEAM-20 INV-ERR-13: the scope's CommitId is the commit's reconcile identity; no 0x16 row (no bucket)
    let committed = txn.commit(None).await;
    // SEAM-18 INV-TEL-03: the committed event is sealed by the namespace's T1 sealer, with no later write
    sealer.resume_namespace(ns);
    committed.map(|_| ())
}

/// The outbox draft of `t`'s `top.protection.rows_lost` event in `scope`'s namespace: the T1 stream and partition 0,
/// the live source `node`, the system actor `storage`, the namespace as the target, the transition's `action`, outcome
/// succeeded, no details; encoded by the SEAM-18 codec into an `audit.required` draft.
///
/// # Errors
/// `ERR_INTERNAL` for a scope without a namespace, an ID draw that failed, or an event the codec refuses (a wiring
/// fault).
pub(crate) fn draft(
    scope: &MetadataScope,
    node: NodeId,
    t: Transition,
    now_ns: i64,
) -> Result<OutboxEventDraft, NvStxError> {
    use nv_stx_telemetry::audit::kinds::TOP_PROTECTION_ROWS_LOST;
    use nv_stx_telemetry::audit::proto::{
        self, AuditEvent, TelemetryScope, actor::Actor as ActorForm, audit_outcome::Outcome,
        audit_source::Source, mode_stamp::Mode,
    };
    let (Some(tenant), Some(namespace)) = (scope.tenant_id(), scope.namespace_id()) else {
        return Err(internal("the audit scope names no namespace"));
    };
    let audit_id = ids::mint::<Storage, AuditEventKind>(&mut OsEntropy::new())
        .map_err(|_| internal("no audit event ID"))?;
    let outbox_id = ids::mint::<Storage, OutboxEventKind>(&mut OsEntropy::new())
        .map_err(|_| internal("no outbox event ID"))?;
    let scope_t = TelemetryScope {
        kind: proto::ScopeKind::Namespace as i32,
        tenant_id: tenant.as_bytes().to_vec(),
        namespace_id: namespace.as_bytes().to_vec(),
        ..Default::default()
    };
    let ev = AuditEvent {
        schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
        event_id: audit_id.as_bytes().to_vec(),
        kind_code: TOP_PROTECTION_ROWS_LOST,
        stream: Some(proto::AuditStreamRef {
            scope: Some(scope_t.clone()),
            stream_kind: proto::StreamKind::T1 as i32,
            partition: 0u16.to_be_bytes().to_vec(),
        }),
        occurred_unix_ns: now_ns,
        clock: Some(proto::ClockQualityStamp {
            state: proto::ClockState::Unqualified as i32,
            uncertainty_ns: None,
            policy_generation: 0,
        }),
        source: Some(proto::AuditSource {
            source: Some(Source::Live(proto::LiveSource {
                node_id: node.as_bytes().to_vec(),
                service: SERVICE.into(),
                boot_epoch: 0,
                console_id: Vec::new(),
            })),
        }),
        // the system service, never a principal: the census has none
        actor: Some(proto::Actor {
            actor: Some(ActorForm::System(proto::SystemActor {
                service: SERVICE.into(),
            })),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(scope_t),
            ..Default::default()
        }),
        action: t.action(),
        outcome: Some(proto::AuditOutcome {
            outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
        }),
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        // nv-stx3's allocation: no details
        details: None,
        ..Default::default()
    };
    let data = nv_stx_telemetry::audit::encode(&ev).map_err(|e| {
        tracing::error!(
            kind_code = TOP_PROTECTION_ROWS_LOST,
            err.reason = e.reason(),
            "storage: lost-rows census: a transition's audit event refused by its codec"
        );
        NvStxError::builder(err::ERR_INTERNAL).build()
    })?;
    Ok(OutboxEventDraft {
        event_id: outbox_id,
        class: EventClass::AuditRequired,
        partition: 0,
        time_ns: now_ns,
        commit_id: None,
        policy_generation: scope.policy_generation().get(),
        trace_id: None,
        data,
    })
}
