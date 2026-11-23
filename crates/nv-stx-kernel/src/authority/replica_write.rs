//! S4.32 slice S2: the coordinator storage kernel's `ReplicaWrite` (kind 6) issuer, behind the kernel feature
//! `replica-write-mint` (SEAM-01 `[kernel-features]`: nv-stx-storage alone; the SEAM-14 owner nv-stx7's acceptance of
//! 21 November 2026: the coordinator's kernel mints the peer-stage token). xtask's grantee check keeps the feature to
//! nv-stx-storage. The feature enables `nv-stx-auth/mint-replica-write`, never `nv-stx-auth/mint` (xtask refuses any
//! package but nv-stx-lb enabling a kernel feature that reaches `nv-stx-auth/mint`), so the storage build has no
//! generic minter: no `mint`, `mint_bucket_admin` or `mint_writer_lock`. What remains: Cargo unifies
//! `mint-replica-write` into storage's own direct nv-stx-auth dependency, so storage code can still call
//! `nv_stx_auth::capability::mint_replica_write` without this issuer's R1-R4. That is within storage's own kind: the
//! token can only `STAGE` (never publish, read or delete), and an unpublished stage is reclaimed.
//!
//! The rules, in order (each refusal is `AUZ_CAPABILITY_INVALID`, nothing minted, one `tracing::warn!` naming it):
//! - **R1** the context is a kernel-minted write context (`AccessClass::Write`): a peer stage exists only for an
//!   admitted write; the namespace comes from that context, never a caller field;
//! - **R2** the target is a storage worker whose admission names it, with a non-zero device context digest;
//! - **R3** 1..=128 record IDs (sorted and deduplicated here, so the binding is canonical);
//! - **R4** the lifetime is 1..=300,000 ms (default 30 s).
//!
//! The commit, the target's allocation and the placement generation are the coordinator's validated placement's
//! (SEAM-11 §3.20, slice S5); this issuer binds them as given and the target checks each against its own state.

use nv_stx_auth::capability::{
    DEFAULT_TTL_MS, HolderBinding, MAX_REPLICA_RECORDS, MAX_TTL_MS, ReplicaAllocation,
    ReplicaWriteBinding, ReplicaWriteMintRequest, SessionCapKey, mint_replica_write,
};
use nv_stx_auth::error::AuthError;
use nv_stx_types::context::{AccessClass, AdmissionRef, RequestContext};
use nv_stx_types::generation::PlacementGeneration;
use nv_stx_types::id::{CommitId, RecordId, ScopedCapabilityId};
use nv_stx_types::topology::{InstanceRef, ServiceInstanceRef, ServiceRole};

/// The peer target a `ReplicaWrite` token is for: as the lb issuer's holder facts, from the target's verified C4
/// HELLO_ACK and admission decision (never the target's self-report of anything else).
#[derive(Clone, Copy, Debug)]
pub struct ReplicaTarget {
    /// The target's SEAM-11 instance and generation.
    pub instance: InstanceRef,
    /// Its service instance: its node, role `Storage`; must equal `admission.service`.
    pub service: ServiceInstanceRef,
    /// Its current admission.
    pub admission: AdmissionRef,
    /// `nv_stx_auth::capability::device_context_digest` over its verified decision; never all zero.
    pub device_context_digest: [u8; 16],
}

/// One `ReplicaWrite` issuance.
#[derive(Debug)]
pub struct ReplicaWriteIssue<'a> {
    /// The coordinator's kernel-minted write context (the admitted PUT, part or Complete).
    pub ctx: &'a RequestContext,
    /// The commit the records belong to (the coordinator kernel's W1 `CommitId`).
    pub commit_id: CommitId,
    /// The target's allocation of the context's namespace, from the validated placement, or (S4.32 S5 part 3) the
    /// target-chosen marker: the target then picks its own current write allocation.
    pub allocation: ReplicaAllocation,
    /// The placement generation the target was validated under.
    pub placement: PlacementGeneration,
    /// The records the target may stage.
    pub record_ids: &'a [RecordId],
    /// The target.
    pub target: ReplicaTarget,
    /// This coordinator kernel's SEAM-11 instance.
    pub issuer: InstanceRef,
    /// The caller's SEAM-06 trusted time, else 0 (OD-AUZ-05).
    pub issued_at_ms: u64,
    /// The lifetime; `None` is the default 30 s.
    pub ttl_ms: Option<u32>,
}

/// A minted `ReplicaWrite` token and its id. No accessor hands out the binding; `Debug` prints the id and the token
/// length only (SEAM-14 INV-AUZ-42).
pub struct IssuedReplicaWrite {
    id: ScopedCapabilityId,
    token: Vec<u8>,
}

impl core::fmt::Debug for IssuedReplicaWrite {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-14 INV-AUZ-42: the token never reaches a diagnostic, only its length
        f.debug_struct("IssuedReplicaWrite")
            .field("id", &self.id)
            .field("token_len", &self.token.len())
            .finish()
    }
}

impl IssuedReplicaWrite {
    /// The token's id.
    pub fn id(&self) -> ScopedCapabilityId {
        self.id
    }

    /// The token bytes (SEAM-08 `StageProtected.capability`).
    pub fn token(&self) -> &[u8] {
        &self.token
    }
}

fn check(
    req: &ReplicaWriteIssue<'_>,
) -> Result<(u32, Vec<RecordId>), (&'static str, &'static str)> {
    if req.ctx.access() != AccessClass::Write {
        return Err(("R1", "the context's access class is not Write"));
    }
    let t = &req.target;
    // SEAM-14 INV-AUZ-34: the target's admission is its own service's, and it is a storage worker
    if t.service != t.admission.service {
        return Err(("R2", "the target's admission names another service"));
    }
    if t.service.role != ServiceRole::Storage {
        return Err(("R2", "the target is not a storage worker"));
    }
    // SEAM-14 INV-AUZ-31: the target's device context is bound; an empty one binds nothing
    if t.device_context_digest == [0u8; 16] {
        return Err(("R2", "the target's device context digest is all zero"));
    }
    let mut ids = req.record_ids.to_vec();
    ids.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    ids.dedup();
    if ids.is_empty() || ids.len() > MAX_REPLICA_RECORDS {
        return Err(("R3", "the record set is empty or above 128"));
    }
    let ttl = req.ttl_ms.unwrap_or(DEFAULT_TTL_MS);
    if ttl == 0 || ttl > MAX_TTL_MS {
        return Err(("R4", "the lifetime is outside 1..=300,000 ms"));
    }
    Ok((ttl, ids))
}

/// Issues one `ReplicaWrite` token (kind 6, ops exactly `STAGE`) for one peer target of one commit.
///
/// # Errors
/// `AUZ_CAPABILITY_INVALID`, with nothing minted, when a rule refuses or a field is outside `mint_replica_write`'s
/// bounds.
// SEAM-14 INV-AUZ-68: a capability is issued only by the kernel, from a kernel-minted context
pub fn issue_replica_write(
    req: &ReplicaWriteIssue<'_>,
    capability_id: ScopedCapabilityId,
    key: &SessionCapKey,
) -> Result<IssuedReplicaWrite, AuthError> {
    let (ttl_ms, record_ids) = match check(req) {
        Ok(t) => t,
        Err((rule, reason)) => {
            tracing::warn!(
                rule,
                reason,
                request_id = %req.ctx.request_id(),
                "SEAM-14 ReplicaWrite issuance refused"
            );
            return Err(AuthError::CapabilityInvalid);
        }
    };
    let binding = ReplicaWriteBinding {
        // SEAM-14 INV-AUZ-31: the namespace from the kernel-minted context, never a caller field
        scope: *req.ctx.scope(),
        commit_id: req.commit_id,
        allocation: req.allocation,
        target: req.target.service,
        placement: req.placement,
        record_ids,
    };
    let minted = mint_replica_write(
        &ReplicaWriteMintRequest {
            capability_id,
            issuer: req.issuer,
            holder: HolderBinding {
                instance: req.target.instance,
                device_context_digest: req.target.device_context_digest,
            },
            issued_at_ms: req.issued_at_ms,
            ttl_ms,
            binding: &binding,
            admission: req.target.admission,
        },
        key,
    );
    match minted {
        Ok(token) => Ok(IssuedReplicaWrite {
            id: capability_id,
            token,
        }),
        Err(e) => {
            tracing::warn!(
                rule = "mint",
                reason = "a field is outside the token's bounds",
                request_id = %req.ctx.request_id(),
                "SEAM-14 ReplicaWrite issuance refused"
            );
            Err(e)
        }
    }
}
