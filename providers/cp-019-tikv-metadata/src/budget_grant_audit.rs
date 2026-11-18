//! S4.19 T3 (WP-D3-19 task 3, "BudgetGrant issuance"; nv-stx3 as SEAM-18 owner, 18 November 2026, code first under
//! pilot): the `adm.budget_grant.issued` record (0x0007001B) of a namespace's BudgetGrant (SEAM-21 §3.8.2), written by
//! CP-019 in the issuing infrastructure transaction of a namespace limits PUT, so the grant and its record commit
//! together or not at all.
//!
//! - **The record** ([`budget_grant_issued_event`]): kind `adm.budget_grant.issued`, infrastructure stream T2 at system
//!   scope, partition 0 (AuditEvent `0x12`, AuditHead `0x13`, as `top.membership.changed`); source live `storage` on
//!   this node; actor the PUT's principal; target the grant (`resource_kind` `budget_grant`, system scope); MGT audit
//!   code 122 (a non-route sub-step of `metadata.namespace_limits.update`, origin ROUTE); the PUT's `RequestId` and, when
//!   the dispatch carries one, its actor key digest. The infrastructure stream names no tenant or namespace outside
//!   `details` (SEAM-18 0.16), so the envelope's stream and target scopes are both system.
//! - **The envelope** (S4.19 envelope refresh): a tenant limits change that rewrites the tenant envelope appends the same
//!   record for the envelope grant (no new kind or code), its namespace the envelope's own 16 zero bytes and its
//!   `grant_kind` (field 6) 0x03, the SEAM-18 INV-TEL-54 envelope exception (nv-stx3's ruling of 18 November 2026). A
//!   namespace grant's record leaves `grant_kind` absent, so its bytes are as before.
//! - **The details**: ids only: the tenant, the namespace, the grant, its generation and the actor. Never a limit value
//!   or an amount.
//! - **Fail closed**: a codec refusal (a wiring fault, such as generation 0) answers `ERR_INTERNAL`, so the caller's
//!   transaction writes nothing: no grant without its record. The append itself is
//!   [`crate::membership_audit::infra_append`]'s, with its reserve check.

use nv_stx_errors::{NvStxError, err};
use nv_stx_metadata::authority::MdError;
use nv_stx_metadata::records::budget_grant::GRANT_KIND_TENANT_ENVELOPE;
use nv_stx_metadata::records::infra_audit::INFRA_AUDIT_PARTITION;
use nv_stx_telemetry::audit::encode;
use nv_stx_telemetry::audit::kinds::ADM_BUDGET_GRANT_ISSUED;
use nv_stx_telemetry::audit::proto::{
    self, AuditDetails, AuditEvent, TelemetryScope, actor::Actor as ActorForm,
    audit_details::Details, audit_outcome::Outcome, audit_source::Source, mode_stamp::Mode,
};
use nv_stx_types::id::{AuditEventId, GrantId, NamespaceId, PrincipalId, TenantId};

/// S4.19 T3: SEAM-17 MGT audit code 122, the issue of a namespace's BudgetGrant (a non-route sub-step of
/// `metadata.namespace_limits.update`, origin ROUTE; nv-stx3 and the XO, 18 November 2026).
pub const ACTION_BUDGET_GRANT_ISSUE: u32 = 122;
/// The target's `resource_kind`.
pub const RESOURCE_KIND: &str = "budget_grant";
/// The source's `service`, storage's `svc`.
const SOURCE_SERVICE: &str = "storage";

/// One issued grant, as its record names it, with what the issuing caller mints and knows for the envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetGrantIssuedFacts {
    /// The SEAM-18 `event_id` (`ids::mint::<Storage, AuditEventKind>`).
    pub event_id: AuditEventId,
    /// The grant's tenant.
    pub tenant: TenantId,
    /// The grant's namespace; `None` for the tenant envelope (S4.19 envelope refresh), written as the envelope record's
    /// own `namespace_id`, 16 zero bytes.
    pub namespace: Option<NamespaceId>,
    /// The issued grant.
    pub grant: GrantId,
    /// The issued grant's generation, at least 1.
    pub grant_generation: u64,
    /// The namespace limits PUT's principal.
    pub actor: PrincipalId,
    /// `occurred_unix_ns`, at least 1 (advisory; the order is the stream's seq).
    pub occurred_ns: i64,
    /// The source: this storage node's `NodeId` bytes.
    pub node: [u8; 16],
    /// This storage process's audit boot epoch (the S1 spool's boot, at least 1).
    pub boot_epoch: u32,
    /// The PUT dispatch's SEAM-02 `RequestId`.
    pub request_id: [u8; 16],
    /// The dispatch's `actor_key_digest` (SEAM-18 `idempotency_digest`), copied verbatim; `None` leaves it unset.
    pub idempotency_digest: Option<[u8; 32]>,
}

fn system_scope() -> TelemetryScope {
    TelemetryScope {
        kind: proto::ScopeKind::System as i32,
        ..Default::default()
    }
}

/// The `adm.budget_grant.issued` event of `f`, unencoded.
#[must_use]
pub fn budget_grant_issued_event_unencoded(f: &BudgetGrantIssuedFacts) -> AuditEvent {
    AuditEvent {
        schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
        event_id: f.event_id.as_bytes().to_vec(),
        kind_code: ADM_BUDGET_GRANT_ISSUED,
        stream: Some(proto::AuditStreamRef {
            scope: Some(system_scope()),
            stream_kind: proto::StreamKind::T2 as i32,
            partition: INFRA_AUDIT_PARTITION.to_be_bytes().to_vec(),
        }),
        occurred_unix_ns: f.occurred_ns,
        clock: Some(proto::ClockQualityStamp {
            state: proto::ClockState::Unqualified as i32,
            uncertainty_ns: None,
            policy_generation: 0,
        }),
        source: Some(proto::AuditSource {
            source: Some(Source::Live(proto::LiveSource {
                node_id: f.node.to_vec(),
                service: SOURCE_SERVICE.into(),
                boot_epoch: u64::from(f.boot_epoch),
                console_id: Vec::new(),
            })),
        }),
        actor: Some(proto::Actor {
            actor: Some(ActorForm::Principal(proto::PrincipalActor {
                principal_id: f.actor.as_bytes().to_vec(),
                ..Default::default()
            })),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(system_scope()),
            resource_kind: RESOURCE_KIND.into(),
            resource_id: f.grant.as_bytes().to_vec(),
        }),
        action: ACTION_BUDGET_GRANT_ISSUE,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
        }),
        request_id: f.request_id.to_vec(),
        idempotency_digest: f.idempotency_digest.map_or_else(Vec::new, |d| d.to_vec()),
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        details: Some(AuditDetails {
            details: Some(Details::AdmBudgetGrantIssued(proto::AdmBudgetGrantIssued {
                tenant_id: f.tenant.as_bytes().to_vec(),
                namespace_id: f
                    .namespace
                    .map_or_else(|| vec![0; 16], |n| n.as_bytes().to_vec()),
                grant_id: f.grant.as_bytes().to_vec(),
                grant_generation: f.grant_generation,
                actor: f.actor.as_bytes().to_vec(),
                // SEAM-18 INV-TEL-54: envelope exception (nv-stx3's ruling of 18 November 2026): namespace_id is all zero
                // iff grant_kind = TENANT_ENVELOPE; a namespace grant leaves the field absent (its records unchanged)
                grant_kind: if f.namespace.is_none() {
                    u32::from(GRANT_KIND_TENANT_ENVELOPE)
                } else {
                    0
                },
            })),
        }),
        ..Default::default()
    }
}

/// The encoded `nvstx.audit.v1` bytes of `f`'s `adm.budget_grant.issued` record (module doc).
///
/// # Errors
/// `ERR_INTERNAL` when the SEAM-18 codec refuses the event (a wiring fault, such as grant generation 0 or occurred
/// time 0), so the caller's transaction writes nothing: no grant without its record.
pub fn budget_grant_issued_event(f: &BudgetGrantIssuedFacts) -> Result<Vec<u8>, MdError> {
    encode(&budget_grant_issued_event_unencoded(f)).map_err(|e| {
        tracing::error!(
            err.reason = e.reason(),
            "S4.19 T3: the adm.budget_grant.issued record was refused by its codec; no grant is issued"
        );
        NvStxError::builder(err::ERR_INTERNAL).build()
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::*;
    use nv_stx_telemetry::audit::decode;

    const NODE: [u8; 16] = [0x4E; 16];
    const REQ: [u8; 16] = [0x52; 16];

    fn facts() -> BudgetGrantIssuedFacts {
        BudgetGrantIssuedFacts {
            event_id: AuditEventId::from_bytes([0xA7; 16]).unwrap(),
            tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
            namespace: Some(NamespaceId::from_bytes([0x22; 16]).unwrap()),
            grant: GrantId::from_bytes([0x33; 16]).unwrap(),
            grant_generation: 3,
            actor: PrincipalId::from_bytes([0x44; 16]).unwrap(),
            occurred_ns: 1_793_000_000_000_000_000,
            node: NODE,
            boot_epoch: 2,
            request_id: REQ,
            idempotency_digest: Some([0x5A; 32]),
        }
    }

    /// ALLOW: the record decodes back to kind 0x0007001B on the system-scope infrastructure T2 stream, partition 0,
    /// action 122, the PUT's principal as the actor, the grant as the system-scope target, and the five details ids.
    #[test]
    fn the_record_decodes_to_its_kind_stream_action_and_ids() {
        let f = facts();
        let bytes = budget_grant_issued_event(&f).unwrap();
        let d = decode(&bytes).unwrap();
        let ev = d.event();
        assert_eq!(ev.kind_code, 0x0007_001B);
        assert_eq!(ev.kind_code, ADM_BUDGET_GRANT_ISSUED);
        let stream = ev.stream.as_ref().unwrap();
        assert_eq!(stream.stream_kind, proto::StreamKind::T2 as i32);
        assert_eq!(stream.partition, vec![0, 0]);
        assert_eq!(
            stream.scope.as_ref().unwrap().kind,
            proto::ScopeKind::System as i32
        );
        assert!(stream.scope.as_ref().unwrap().tenant_id.is_empty());
        assert!(stream.scope.as_ref().unwrap().namespace_id.is_empty());
        assert_eq!(ev.action, 122);
        assert_eq!(ev.action, ACTION_BUDGET_GRANT_ISSUE);
        let Some(ActorForm::Principal(p)) = ev.actor.as_ref().and_then(|a| a.actor.as_ref()) else {
            panic!("not a principal actor");
        };
        assert_eq!(p.principal_id, f.actor.as_bytes().to_vec());
        let target = ev.target.as_ref().unwrap();
        assert_eq!(
            target.scope.as_ref().unwrap().kind,
            proto::ScopeKind::System as i32
        );
        assert_eq!(target.resource_kind, RESOURCE_KIND);
        assert_eq!(target.resource_id, f.grant.as_bytes().to_vec());
        assert_eq!(ev.request_id, REQ.to_vec());
        assert_eq!(ev.idempotency_digest, vec![0x5A; 32]);
        let Some(Details::AdmBudgetGrantIssued(g)) =
            ev.details.as_ref().and_then(|d| d.details.as_ref())
        else {
            panic!("not adm.budget_grant.issued");
        };
        assert_eq!(g.tenant_id, f.tenant.as_bytes().to_vec());
        assert_eq!(g.namespace_id, vec![0x22; 16]);
        assert_eq!(g.grant_id, f.grant.as_bytes().to_vec());
        assert_eq!(g.grant_generation, 3);
        assert_eq!(g.actor, f.actor.as_bytes().to_vec());
        // no digest: the field stays unset and the record still encodes
        let bytes = budget_grant_issued_event(&BudgetGrantIssuedFacts {
            idempotency_digest: None,
            ..f
        })
        .unwrap();
        assert!(
            decode(&bytes)
                .unwrap()
                .event()
                .idempotency_digest
                .is_empty()
        );
        // (S4.19 envelope refresh) the tenant envelope's record names no namespace: its own 16 zero bytes, and it
        // still encodes and decodes as the same kind
        let bytes = budget_grant_issued_event(&BudgetGrantIssuedFacts {
            namespace: None,
            ..f
        })
        .unwrap();
        let d = decode(&bytes).unwrap();
        assert_eq!(d.event().kind_code, ADM_BUDGET_GRANT_ISSUED);
        let Some(Details::AdmBudgetGrantIssued(g)) =
            d.event().details.as_ref().and_then(|d| d.details.as_ref())
        else {
            panic!("not adm.budget_grant.issued");
        };
        assert_eq!(g.namespace_id, vec![0; 16]);
        assert_eq!(g.grant_kind, 0x03);
    }

    /// SEAM-18 INV-TEL-54 envelope exception (nv-stx3's ruling of 18 November 2026), through the SEAM-18 codec the
    /// record is encoded with. ALLOW: the envelope's record (grant_kind 0x03, zero namespace); a namespace grant's record
    /// leaves grant_kind absent (encoded bytes carry no field 6). DENY: a namespace grant (kind absent, 0x01 or 0x02)
    /// with a zero namespace; an envelope with a non-zero namespace; an unknown grant_kind (0x04, 0xFF).
    #[test]
    fn the_envelope_exception_admits_a_zero_namespace_for_the_envelope_only() {
        let envelope = budget_grant_issued_event_unencoded(&BudgetGrantIssuedFacts {
            namespace: None,
            ..facts()
        });
        encode(&envelope).unwrap();
        let namespace = budget_grant_issued_event_unencoded(&facts());
        let bytes = encode(&namespace).unwrap();
        let Some(Details::AdmBudgetGrantIssued(g)) = decode(&bytes)
            .unwrap()
            .event()
            .details
            .clone()
            .and_then(|d| d.details)
        else {
            panic!("not adm.budget_grant.issued");
        };
        assert_eq!(
            g.grant_kind, 0,
            "a namespace grant's record leaves field 6 absent"
        );
        let with = |ev: &AuditEvent, f: &dyn Fn(&mut proto::AdmBudgetGrantIssued)| {
            let mut ev = ev.clone();
            if let Some(AuditDetails {
                details: Some(Details::AdmBudgetGrantIssued(g)),
            }) = ev.details.as_mut()
            {
                f(g);
            }
            ev
        };
        for kind in [0, 0x01, 0x02] {
            let bad = with(&namespace, &|g| {
                g.namespace_id = vec![0; 16];
                g.grant_kind = kind;
            });
            assert!(encode(&bad).is_err(), "kind {kind} with a zero namespace");
        }
        let bad = with(&envelope, &|g| g.namespace_id = vec![0x22; 16]);
        assert!(encode(&bad).is_err(), "an envelope with a namespace");
        for kind in [0x04, 0xFF] {
            let bad = with(&namespace, &|g| g.grant_kind = kind);
            assert!(encode(&bad).is_err(), "unknown kind {kind}");
        }
        // PRESERVE: a namespace grant naming its kind explicitly still encodes
        encode(&with(&namespace, &|g| g.grant_kind = 0x01)).unwrap();
    }

    /// DENY: a wiring fault (grant generation 0, occurred time 0) is refused by SEAM-18's codec and answers
    /// `ERR_INTERNAL`, so no grant is issued without its record.
    #[test]
    fn a_wiring_fault_is_refused_closed() {
        for bad in [
            BudgetGrantIssuedFacts {
                grant_generation: 0,
                ..facts()
            },
            BudgetGrantIssuedFacts {
                occurred_ns: 0,
                ..facts()
            },
        ] {
            let e = budget_grant_issued_event(&bad).unwrap_err();
            assert_eq!(e.code(), err::ERR_INTERNAL, "{e:?}");
        }
    }
}
