//! S6.23 M9-2: CP-019's answers to CP-023's forwarded cluster-membership operations (SEAM-11 `S/membership`; owner
//! rulings R17-R21 of 16 November 2026, R19 as amended), behind the same supervisor-channel checks and allowlist as the
//! other product operations ([`super::allowed`]: CP-023 only).
//!
//! - `metadata.cluster_membership.get` (`target_chain` `[Cluster(this storage's verified cluster)]`, fields 4 and 14):
//!   the ClusterMembership record as the route's `MembershipView`, its revision as the ETag (none, and `"r0"` in the
//!   body, while no record exists), read by CP-019 with the caller's system Principal row at one snapshot
//!   (`TikvAuthority::cluster_membership_for`: only an Active system principal at the session's generation).
//! - `metadata.cluster_membership.declare` (the same chain, fields 4, 9 and 14 and `If-Match` required; the body
//!   `{"node_id":"nd_…"}` the agent built from the path): CP-019's one pessimistic transaction
//!   (`TikvAuthority::declare_cluster_member`) writes the record, its DECLARED infrastructure audit row and the
//!   system-scope idempotency record together. The 2xx carries the row's `AuditRef` (T2, system scope, partition 0, at
//!   its head seq); the body is `{"node_id", "state": "declared_api", "etag"}`, rebuilt from what the idempotency record
//!   holds, so a replay answers the same bytes.
//! - S6.23 M9-2b (nv-stx3's R28): `metadata.cluster_membership.drain` and `.remove`, the same checks, body and
//!   transaction (`TikvAuthority::cluster_member_admin`); the answer is `MembershipMemberChanged`
//!   `{"node_id", "state": "draining" | "removed", "etag"}`, the state fixed by the operation, so a replay answers the
//!   same bytes. A refusal CP-019 gave a detail (the last Active member, the member bound's tombstone count) carries it
//!   as the problem's `detail`.
//!
//! Before anything is read: the chain, the fields, this instance's own admission now, and the dispatch's deadline on a
//! synchronised kernel clock.

use nv_stx_cp_019_tikv_metadata::authority::membership_declare::{
    MemberDeclare, MemberDeclared, membership_detail,
};
use nv_stx_cp_019_tikv_metadata::membership_audit::DeclareAuditIds;
use nv_stx_errors::{ErrorCode, err};
use nv_stx_metadata::records::cluster_membership::{AdminOp, ClusterMembership, MemberState};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse, ScopeKind};
use prost::Message as _;

use super::{Caller, ProductHandler, boot_epoch_of, caller_of, deadline_of};

/// The cluster's membership read.
pub(crate) const OP_MEMBERSHIP_GET: &str = "metadata.cluster_membership.get";
/// A cluster administrator's declare of a node.
pub(crate) const OP_MEMBERSHIP_DECLARE: &str = "metadata.cluster_membership.declare";
/// S6.23 M9-2b: a cluster administrator's drain of a node.
pub(crate) const OP_MEMBERSHIP_DRAIN: &str = "metadata.cluster_membership.drain";
/// S6.23 M9-2b: a cluster administrator's remove of a node.
pub(crate) const OP_MEMBERSHIP_REMOVE: &str = "metadata.cluster_membership.remove";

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

/// Whether `chain` is exactly `[Cluster(cluster)]`.
pub(crate) fn chain_is_cluster(
    chain: &[dispatch::ScopeRef],
    cluster: Option<nv_stx_types::id::ClusterId>,
) -> bool {
    match (chain, cluster) {
        ([c], Some(cluster)) => {
            c.kind == ScopeKind::Cluster as i32 && c.id.as_slice() == cluster.as_bytes().as_slice()
        }
        _ => false,
    }
}

/// The declare's node from its dispatch body `{"node_id":"nd_…"}` (exactly that one member).
pub(crate) fn declared_node(body: &[u8]) -> Option<nv_stx_types::id::NodeId> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        node_id: String,
    }
    let b: Body = serde_json::from_slice(body).ok()?;
    nv_stx_types::id::NodeId::parse_text(&b.node_id).ok()
}

/// A state's wire name in `MembershipView` (`None` for 0 or an unknown value, which the record's codec refuses).
fn state_name(s: MemberState) -> Option<&'static str> {
    Some(match s {
        MemberState::Unspecified => return None,
        MemberState::DeclaredSeeded => "declared_seeded",
        MemberState::DeclaredApi => "declared_api",
        MemberState::Joining => "joining",
        MemberState::Active => "active",
        MemberState::Draining => "draining",
        MemberState::Drained => "drained",
        MemberState::Fenced => "fenced",
        MemberState::Removed => "removed",
    })
}

/// The route's `MembershipView` of `record` at `revision` (`None`: no record yet: epoch "0", floor 0, no members,
/// "r0"), or `None` for a member whose node or state does not render (never a partial view).
pub(crate) fn view_body(record: Option<&(ClusterMembership, u64)>) -> Option<Vec<u8>> {
    let Some((r, revision)) = record else {
        return Some(
            serde_json::json!({
                "cluster_epoch": "0",
                "protocol_floor": 0,
                "members": [],
                "etag": "\"r0\"",
            })
            .to_string()
            .into_bytes(),
        );
    };
    let mut members = Vec::with_capacity(r.members.len());
    for m in &r.members {
        let node = <[u8; 16]>::try_from(m.node.as_slice())
            .ok()
            .and_then(|b| nv_stx_types::id::NodeId::from_bytes(b).ok())?;
        members.push(serde_json::json!({
            "node_id": node.to_text(),
            "state": state_name(m.member_state())?,
            "instance_generation": m.instance_generation.to_string(),
        }));
    }
    Some(
        serde_json::json!({
            "cluster_epoch": r.cluster_epoch.to_string(),
            "protocol_floor": r.protocol_floor,
            "members": members,
            "etag": format!("\"r{revision}\""),
        })
        .to_string()
        .into_bytes(),
    )
}

/// The `MembershipDeclared` (M9-2b: `MembershipMemberChanged` for a drain or remove) body of `node` at `revision`:
/// only what the idempotency record holds and the operation fixes (its state), so a replay is byte-identical.
pub(crate) fn declared_body(
    op: AdminOp,
    node: &nv_stx_types::id::NodeId,
    revision: u64,
) -> Vec<u8> {
    let state = match op {
        AdminOp::Declare => "declared_api",
        AdminOp::Drain => "draining",
        AdminOp::Remove => "removed",
    };
    serde_json::json!({
        "node_id": node.to_text(),
        "state": state,
        "etag": format!("\"r{revision}\""),
    })
    .to_string()
    .into_bytes()
}

/// The encoded SEAM-18 `AuditRef` of a declare's DECLARED row: the infrastructure stream (T2, system scope, partition
/// 0) at its head seq (what CP-023's `check_system_audit` demands of the 2xx).
pub(crate) fn declare_audit_ref(d: &MemberDeclared) -> Vec<u8> {
    use nv_stx_telemetry::audit::proto::{
        AuditRef, AuditStreamRef, HeadPosition, ScopeKind as Tel, StreamKind, TelemetryScope,
        audit_ref::Position,
    };
    AuditRef {
        stream: Some(AuditStreamRef {
            scope: Some(TelemetryScope {
                kind: Tel::System as i32,
                ..Default::default()
            }),
            stream_kind: StreamKind::T2 as i32,
            partition: nv_stx_metadata::records::infra_audit::INFRA_AUDIT_PARTITION
                .to_be_bytes()
                .to_vec(),
        }),
        event_id: d.audit_event_id.to_vec(),
        position: Some(Position::Head(HeadPosition { seq: d.audit_seq })),
    }
    .encode_to_vec()
}

/// A declare's request, checked before anything is read or written.
pub(crate) struct DeclareInput {
    pub(crate) caller: Caller,
    pub(crate) if_match: u64,
    pub(crate) node: nv_stx_types::id::NodeId,
}

/// `request`'s [`DeclareInput`] for this storage's `cluster`.
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` for a chain other than `[Cluster(cluster)]`, an absent or malformed field 4, 9 or 14, or a
/// body other than `{"node_id":"nd_…"}`; `ERR_PRECONDITION_REQUIRED` without `If-Match`.
pub(crate) fn declare_input(
    request: &DispatchRequest,
    cluster: Option<nv_stx_types::id::ClusterId>,
) -> Result<DeclareInput, ErrorCode> {
    // SEAM-17 INV-MGT-08: (R17) the target is this storage's own verified cluster, never another
    if !chain_is_cluster(&request.target_chain, cluster) {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    // fields 4, 9 and 14 (SEAM-17 §3.2.1): without them nothing is attributable, replayable or checked
    let caller = caller_of(request).ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let if_match = request.if_match.ok_or(err::ERR_PRECONDITION_REQUIRED)?;
    let node = declared_node(&request.body).ok_or(err::ERR_MALFORMED_MESSAGE)?;
    Ok(DeclareInput {
        caller,
        if_match,
        node,
    })
}

/// The dispatch answer to CP-019's `op` result: a commit or a replay is 200 with [`declared_body`], the revision as
/// the ETag and the row's `AuditRef`; `MD_AMBIGUOUS_COMMIT` carries `commit` to reconcile by; any other refusal is its
/// registered problem document, with CP-019's detail when it gave one (M9-2b).
pub(crate) fn declare_answer(
    op: AdminOp,
    result: Result<MemberDeclared, nv_stx_errors::NvStxError>,
    node: &nv_stx_types::id::NodeId,
    id: &[u8; 16],
    commit: nv_stx_types::id::CommitId,
) -> DispatchResponse {
    match result {
        Ok(d) => {
            tracing::info!(
                revision = d.revision,
                changed = d.changed,
                replayed = d.replayed,
                audit.seq = d.audit_seq,
                ?op,
                "SCC membership: committed with its infrastructure audit row and idempotency record"
            );
            DispatchResponse {
                status: 200,
                body: declared_body(op, node, d.revision),
                etag_revision: Some(d.revision),
                audit_ref: declare_audit_ref(&d),
            }
        }
        // SEAM-20 INV-ERR-13: an unknown outcome carries the commit identity to reconcile by
        Err(e) if e.code() == nv_stx_errors::md::MD_AMBIGUOUS_COMMIT => {
            let reconcile = nv_stx_errors::map::problem::ProblemReconcile {
                kind: nv_stx_errors::map::problem::ProblemReconcileKind::Commit,
                id: commit.to_text(),
            };
            dispatch::problem_response_reconciled(e.code(), id, Some(reconcile))
                .unwrap_or_else(|| problem(err::ERR_INTERNAL, id))
        }
        Err(e) => {
            tracing::warn!(code = %e.code(), ?op, "SCC membership write refused by CP-019");
            match membership_detail(&e) {
                Some(detail) => dispatch::problem_response_detailed(e.code(), id, detail)
                    .unwrap_or_else(|| problem(e.code(), id)),
                None => problem(e.code(), id),
            }
        }
    }
}

impl ProductHandler {
    /// SEAM-13 INV-ID-09: nothing is read or written for an instance not admitted now; then the dispatch's deadline.
    fn membership_precheck(&self, deadline_unix_ms: u64) -> Result<(), ErrorCode> {
        if self.own.admitted_now().is_err() {
            tracing::warn!("SCC membership: this instance is not admitted now; refused");
            return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
        }
        deadline_of(deadline_unix_ms, nv_stx_kernel_clock::read()).map(drop)
    }

    /// `metadata.cluster_membership.get` (module docs).
    pub(super) fn membership_get(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
    ) -> DispatchResponse {
        if !chain_is_cluster(&request.target_chain, self.stand_ins.cluster()) {
            return problem(err::ERR_MALFORMED_MESSAGE, id);
        }
        let Some(actor) = request
            .principal
            .as_ref()
            .and_then(|p| p.to_domain())
            .map(|p| p.principal)
        else {
            return problem(err::ERR_MALFORMED_MESSAGE, id);
        };
        if let Err(code) = self.membership_precheck(request.deadline_unix_ms) {
            return problem(code, id);
        }
        let read = self.rt.block_on(
            self.authority
                .authority()
                .cluster_membership_for(actor, request.principal_state_generation),
        );
        let record = match read {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(code = %e.code(), "SCC membership read refused by CP-019");
                return problem(e.code(), id);
            }
        };
        let Some(body) = view_body(record.as_ref()) else {
            tracing::error!("SCC membership read: a member does not render");
            return problem(err::ERR_INTERNAL, id);
        };
        DispatchResponse {
            status: 200,
            body,
            etag_revision: record.as_ref().map(|(_, r)| *r).filter(|r| *r >= 1),
            audit_ref: Vec::new(),
        }
    }

    /// `metadata.cluster_membership.declare`, (M9-2b) `.drain` and `.remove` (module docs).
    pub(super) fn membership_declare(
        &self,
        op: AdminOp,
        id: &[u8; 16],
        request: &DispatchRequest,
    ) -> DispatchResponse {
        let input = match declare_input(request, self.stand_ins.cluster()) {
            Ok(i) => i,
            Err(code) => return problem(code, id),
        };
        // a live audit source names this process's real boot epoch, never 0; without one nothing is written
        let Some(boot_epoch) = boot_epoch_of(self.boot_epoch) else {
            return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
        };
        if let Err(code) = self.membership_precheck(request.deadline_unix_ms) {
            return problem(code, id);
        }
        // CommitId (0x0013) and AuditEventId (0x00A3) are the storage kernel's to mint (SEAM-02)
        let mut entropy = crate::exec::entropy::OsEntropy::new();
        let ids = (
            nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::CommitKind>(
                &mut entropy,
            ),
            nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::AuditEventKind>(
                &mut entropy,
            ),
        );
        let (Ok(commit), Ok(event_id)) = ids else {
            tracing::error!("SCC membership declare: no CommitId or AuditEventId drawn");
            return problem(err::ERR_INTERNAL, id);
        };
        let audit = DeclareAuditIds {
            event_id,
            occurred_ns: crate::exec::audit_s1::wall_ns().max(1),
            node: *self.local.issuer.node.as_bytes(),
            boot_epoch,
            request_id: *id,
            idempotency_digest: input.caller.actor_key_digest,
        };
        let d = MemberDeclare {
            actor: input.caller.principal,
            principal_state_generation: input.caller.principal_state_generation,
            key_fingerprint: input.caller.fingerprint,
            binding_digest: input.caller.digest,
            if_match: input.if_match,
            node: input.node,
            commit,
            committed_unix_ms: crate::exec::audit_s1::wall_ns()
                .div_euclid(1_000_000)
                .max(1),
            audit: &audit,
        };
        let result = self
            .rt
            .block_on(self.authority.authority().cluster_member_admin(op, &d));
        declare_answer(op, result, &input.node, id, commit)
    }
}

#[cfg(test)]
mod tests;
