//! S4.19 T1 slice 5 (nv-stx3 as SEAM-18 owner, 18 November 2026; SEAM-14 §3.22, nv-stx7's yes): the J1 records of a
//! system-role caller's tenant read on `agent.mgmt.cluster`, `auz.system_read.allowed` 0x00010005 and
//! `auz.system_read.denied` 0x00010006, written by the agent through the journal's audit-only door (the cluster login's
//! door, [`super::session_audit`]), never from the metadata read path.
//!
//! - Stream and target: `Node(<this node>)`, J1. The target is `tenant` (the get's tenant ID; the list names none).
//!   (S4.19 T1 slice 6) The namespace list's target is its `tenant`; the namespace get's is the `namespace` (its ID on
//!   an allowed record; a denied one names none, since the path's ID is never read before the decision).
//! - Actor: the caller's principal with its cluster session; claim class RuntimeObserved.
//! - `action`: the route's SEAM-17 MGT audit_code, [`ACTION_TENANTS_GET`] 127 or [`ACTION_TENANTS_LIST`] 128; (slice 6)
//!   [`ACTION_TENANTS_NAMESPACES_LIST`] 129 or [`ACTION_NAMESPACES_GET`] 130.
//! - Allowed: outcome succeeded; details the granting binding and the get's tenant or the list's count; (slice 6) the
//!   namespace list's tenant and count, the namespace get's owner tenant and namespace (details field 5). Written before
//!   the 200, durable (one `fdatasync`), or the read is refused: [`super::cluster_dispatch::ClusterDispatch`] answers
//!   503 and serves nothing.
//! - Denied: outcome denied with the code the client got (`AUZ_DENIED`); details the real reason, which the client never
//!   sees. Written before the answer; a failed write is logged and the deny still answered.
//! - Tenant-scope callers are never recorded here. The event ID is drawn from the OS CSPRNG; a failed draw writes
//!   nothing (and so refuses an allowed read).

use std::sync::Arc;

use aws_lc_rs::rand::SystemRandom;
use nv_stx_telemetry::audit::kinds::{AUZ_SYSTEM_READ_ALLOWED, AUZ_SYSTEM_READ_DENIED};
use nv_stx_telemetry::audit::proto::{
    self, AuditEvent, TelemetryScope, actor::Actor as ActorForm, audit_details::Details,
    audit_outcome::Outcome, audit_source::Source, mode_stamp::Mode,
};
use nv_stx_telemetry::audit::{SCHEMA_VERSION, encode};
use nv_stx_types::id::{AuditEventId, NodeId};

use crate::bootstrap_store::JournalBootstrapStore;
use crate::mgmt::core_audit::CoreAuditError;
use crate::mgmt::listener::OsEntropy;

/// `action` of `GET /v1/tenants/{tenant_id}`: SEAM-17's MGT audit_code 127, `tenants.get`.
pub(crate) const ACTION_TENANTS_GET: u32 = 127;
/// `action` of `GET /v1/tenants`: SEAM-17's MGT audit_code 128, `tenants.list`.
pub(crate) const ACTION_TENANTS_LIST: u32 = 128;
/// (S4.19 T1 slice 6) `action` of `GET /v1/tenants/{tenant_id}/namespaces`: SEAM-17's MGT audit_code 129,
/// `tenants.namespaces.list`.
pub(crate) const ACTION_TENANTS_NAMESPACES_LIST: u32 = 129;
/// (S4.19 T1 slice 6) `action` of `GET /v1/namespaces/{namespace_id}`: SEAM-17's MGT audit_code 130, `namespaces.get`.
pub(crate) const ACTION_NAMESPACES_GET: u32 = 130;
/// The source's `service`, the agent's `svc`.
const SOURCE_SERVICE: &str = "agent";

/// Why a system caller's read was refused (the details' reason; internal only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Denial {
    /// Storage's evaluate answered `CONCEALED`: no Active binding grants the read.
    NoGrant,
    /// The principal moved again after the session was re-resolved.
    StaleSession,
    /// A restricted session.
    RestrictedSession,
    /// A session that is not the cluster's (a node-only caller).
    OtherAudience,
}

impl Denial {
    const fn wire(self) -> proto::AuzSystemReadDenial {
        match self {
            Self::NoGrant => proto::AuzSystemReadDenial::NoGrant,
            Self::StaleSession => proto::AuzSystemReadDenial::StaleSession,
            Self::RestrictedSession => proto::AuzSystemReadDenial::RestrictedSession,
            Self::OtherAudience => proto::AuzSystemReadDenial::OtherAudience,
        }
    }
}

/// What one record says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReadOutcome {
    /// The read is answered 200.
    Allowed {
        /// The granting binding.
        binding: [u8; 16],
        /// The get's tenant, (slice 6) the namespace list's tenant and the namespace get's owner tenant; `None` on the
        /// tenant list.
        tenant: Option<[u8; 16]>,
        /// The lists' count; `None` on the gets.
        returned: Option<u32>,
        /// (S4.19 T1 slice 6) The namespace get's namespace; `None` on every other read.
        namespace: Option<[u8; 16]>,
    },
    /// The read is answered the system deny, for this reason.
    Denied(Denial),
}

/// One system read to record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SystemRead {
    /// The caller.
    pub(crate) principal: [u8; 16],
    /// Its cluster session.
    pub(crate) session: [u8; 16],
    /// [`ACTION_TENANTS_GET`], [`ACTION_TENANTS_LIST`], (slice 6) [`ACTION_TENANTS_NAMESPACES_LIST`] or
    /// [`ACTION_NAMESPACES_GET`].
    pub(crate) action: u32,
    /// The request's ID.
    pub(crate) request_id: [u8; 16],
    /// What happened.
    pub(crate) outcome: ReadOutcome,
}

/// Where the records go: `Ok` only once the record is durable. The agent's wiring is [`journal_sink`]; a dispatch with
/// none refuses every allowed read (fail closed).
pub(crate) type SystemReadAudit = Arc<dyn Fn(&SystemRead) -> Result<(), ()> + Send + Sync>;

/// A sink that writes nothing and fails: the default of a dispatch built without the journal (fail closed).
pub(crate) fn refusing_sink() -> SystemReadAudit {
    Arc::new(|_| Err(()))
}

/// The SEAM-17 operation name of `action` (an action of no system read names none, and the codec refuses its record).
const fn operation_of(action: u32) -> &'static str {
    match action {
        ACTION_TENANTS_GET => "tenants.get",
        ACTION_TENANTS_LIST => "tenants.list",
        ACTION_TENANTS_NAMESPACES_LIST => "tenants.namespaces.list",
        ACTION_NAMESPACES_GET => "namespaces.get",
        _ => "",
    }
}

/// The event of `r` on `node` at `occurred_unix_ns` under `event_id`, unencoded.
pub(crate) fn event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    r: &SystemRead,
) -> AuditEvent {
    let scope = TelemetryScope {
        kind: proto::ScopeKind::Node as i32,
        node_id: node.to_vec(),
        ..Default::default()
    };
    let common = Some(proto::MgtCommon {
        origin: proto::MgtOrigin::HttpCluster as i32,
        operation_name: operation_of(r.action).into(),
        route_registry_version: 1,
        accepted_async: false,
    });
    // (S4.19 T1 slice 6) the namespace get's target is the namespace; every other read's the tenant
    let resource_kind = if r.action == ACTION_NAMESPACES_GET {
        "namespace"
    } else {
        "tenant"
    };
    let (kind_code, outcome, details, target_id) = match r.outcome {
        ReadOutcome::Allowed {
            binding,
            tenant,
            returned,
            namespace,
        } => (
            AUZ_SYSTEM_READ_ALLOWED,
            Outcome::Succeeded(proto::Succeeded {}),
            Details::AuzSystemReadAllowed(proto::AuzSystemReadAllowed {
                common,
                binding_id: binding.to_vec(),
                tenant_id: tenant.map(|t| t.to_vec()).unwrap_or_default(),
                returned,
                namespace_id: namespace.map(|n| n.to_vec()).unwrap_or_default(),
            }),
            namespace.or(tenant).map(|t| t.to_vec()).unwrap_or_default(),
        ),
        ReadOutcome::Denied(why) => (
            AUZ_SYSTEM_READ_DENIED,
            Outcome::Denied(proto::Denied {
                reason: "AUZ_DENIED".into(),
            }),
            Details::AuzSystemReadDenied(proto::AuzSystemReadDenied {
                common,
                reason: why.wire() as i32,
            }),
            Vec::new(),
        ),
    };
    AuditEvent {
        schema_version: SCHEMA_VERSION,
        event_id: event_id.to_vec(),
        kind_code,
        stream: Some(proto::AuditStreamRef {
            scope: Some(scope.clone()),
            stream_kind: proto::StreamKind::J1 as i32,
            partition: vec![],
        }),
        occurred_unix_ns,
        clock: Some(proto::ClockQualityStamp {
            state: proto::ClockState::Unqualified as i32,
            uncertainty_ns: None,
            policy_generation: 0,
        }),
        source: Some(proto::AuditSource {
            source: Some(Source::Live(proto::LiveSource {
                node_id: node.to_vec(),
                service: SOURCE_SERVICE.into(),
                boot_epoch: 0,
                console_id: Vec::new(),
            })),
        }),
        actor: Some(proto::Actor {
            actor: Some(ActorForm::Principal(proto::PrincipalActor {
                principal_id: r.principal.to_vec(),
                realm: "local".into(),
                session_id: r.session.to_vec(),
                ..Default::default()
            })),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(scope),
            resource_kind: resource_kind.into(),
            resource_id: target_id,
        }),
        action: r.action,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(outcome),
        }),
        request_id: r.request_id.to_vec(),
        claim_class: proto::ClaimClass::RuntimeObserved as i32,
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        details: Some(proto::AuditDetails {
            details: Some(details),
        }),
        ..Default::default()
    }
}

/// The event bytes of `r`, under a fresh event ID.
///
/// # Errors
/// [`CoreAuditError`]: no ID from the CSPRNG, or an event the codec refuses.
pub(crate) fn record(
    node: [u8; 16],
    occurred_unix_ns: i64,
    r: &SystemRead,
) -> Result<Vec<u8>, CoreAuditError> {
    let id = AuditEventId::generate(&mut OsEntropy(SystemRandom::new()))
        .map_err(|_| CoreAuditError::Entropy)?;
    encode(&event(*id.as_bytes(), node, occurred_unix_ns, r)).map_err(CoreAuditError::Codec)
}

/// The agent's sink: each record through the journal's audit-only door of `store`, on `node` (blocking: one
/// `fdatasync`). A record that cannot be built or written is `Err`, logged without the IDs' bytes.
pub(crate) fn journal_sink(store: JournalBootstrapStore, node: NodeId) -> SystemReadAudit {
    Arc::new(move |r: &SystemRead| {
        let at = store.now_unix_ns().ok_or(())?;
        let bytes = record(*node.as_bytes(), at, r).map_err(|e| {
            tracing::warn!(error = %e, "system read audit: the record was not built");
        })?;
        store.append_audit_bytes(&bytes).map_err(|e| {
            tracing::warn!(error = ?e, "system read audit: the record was not written");
        })
    })
}

#[cfg(test)]
#[path = "system_read_audit_tests.rs"]
mod tests;
