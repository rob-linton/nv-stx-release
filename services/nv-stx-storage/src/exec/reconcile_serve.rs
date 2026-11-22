//! S1.16 (G4 PR-1, EX-D0-10): EXEC method 4 `Reconcile` (SEAM-08 §3.9, §3.19), served where every storage worker
//! answered `METHOD_UNSUPPORTED` before. The lb calls it after a PUT's permit when the outcome became uncertain (a
//! `Cancel`, a lost session, the answer deadline, `IO_COMMIT_AMBIGUOUS`), through any session whose storage advertises
//! feature bit 11 `reconcile.fence`, and never replays the body (INV-RPC-07).
//!
//! The order, each step before the next and the first failure final:
//! 1. [`asked`]: the request's structure. The CommitId is 16 bytes and equal to `Envelope.ids.commit_id`; `bucket`,
//!    `key` and `generation` are present and well-formed. Anything else is `PROTOCOL_VIOLATION`
//!    (`ERR_MALFORMED_MESSAGE`, not retryable) with no read and no marker write: nothing is derived or guessed.
//! 2. Tenancy: the namespace of the envelope's scope must own `bucket` in storage's own live view, read before any
//!    marker read ([`context`]: the kernel's recovery mint refuses a foreign bucket). A foreign bucket is refused
//!    concealed (`NAMESPACE_MISMATCH`, `DM_OWNERSHIP`), with no marker write: another tenant's `fence = true` never
//!    writes `Abandoned` into this object group.
//! 3. [`settle`]: `fence_if_unpublished = true` is object-io's `reconcile_commit` (one CP-019 transaction: a
//!    `Committed` marker answers `committed`; no marker writes `Abandoned` and answers `fenced`; an `Abandoned` one
//!    answers `fenced` again). `false` is the read-only `marker_resolution`, which answers `pending` for no marker.

use std::sync::Arc;
use std::time::{Duration, Instant};

use nv_stx_errors::{Deadline, NvStxError, dm, err, io, md};
use nv_stx_kernel::authority::{LiveAuthority, LocalService, mint_recovery_context};
use nv_stx_metadata::authority::MetadataAuthority;
use nv_stx_object_io::pipeline::reconcile::{
    CommitTarget, Resolution, marker_resolution, reconcile_commit,
};
use nv_stx_rpc::proto::{self, exec as px};
use nv_stx_rpc::status::RpcStatus;
use nv_stx_types::DomainError;
use nv_stx_types::context::RequestContext;
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{
    BucketId, ClusterId, CommitId, CredentialId, InternalGenerationId, PrincipalId, RequestId,
};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::principal::{
    AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
};
use nv_stx_types::scope::NamespaceScope;

/// A structurally valid `Reconcile` (step 1).
#[derive(Clone, Debug)]
pub(crate) struct Asked {
    pub(crate) scope: NamespaceScope,
    pub(crate) request_id: RequestId,
    pub(crate) budget: Duration,
    pub(crate) commit_id: CommitId,
    pub(crate) bucket: BucketId,
    pub(crate) key: ObjectKey,
    pub(crate) generation: InternalGenerationId,
    pub(crate) fence: bool,
}

fn answer(status: RpcStatus, e: &NvStxError) -> proto::ResponseEnvelope {
    proto::ResponseEnvelope {
        status: status.to_wire(),
        error: Some(e.to_status().into()),
        required: None,
        body: None,
    }
}

/// The non-retryable invalid-argument refusal of every structural or target failure: no read, no write.
pub(crate) fn invalid(why: &'static str) -> proto::ResponseEnvelope {
    tracing::info!(
        why,
        "exec: Reconcile refused as malformed (no marker read or write)"
    );
    answer(
        RpcStatus::ProtocolViolation,
        &NvStxError::builder(err::ERR_MALFORMED_MESSAGE).build(),
    )
}

fn id16(b: &[u8]) -> Option<[u8; 16]> {
    <[u8; 16]>::try_from(b).ok()
}

/// Step 1: the request's structure (module docs). `env` already passed `validate_envelope`.
///
/// # Errors
/// The `PROTOCOL_VIOLATION` answer, with nothing read or written.
pub(crate) fn asked(
    env: &proto::Envelope,
    r: &px::Reconcile,
) -> Result<Asked, Box<proto::ResponseEnvelope>> {
    let scope = env
        .scope
        .as_ref()
        .and_then(super::envelope_scope)
        .ok_or_else(|| invalid("scope"))?;
    let ids = env.ids.as_ref().ok_or_else(|| invalid("ids"))?;
    // SEAM-08 INV-RPC-07: the CommitId reconciled is exactly the envelope's
    let commit = id16(&r.commit_id).ok_or_else(|| invalid("commit_id"))?;
    if id16(&ids.commit_id) != Some(commit) {
        return Err(Box::new(invalid("ids.commit_id == commit_id")));
    }
    let commit_id = CommitId::from_bytes(commit).map_err(|_| invalid("commit_id"))?;
    let request_id = id16(&ids.request_id)
        .and_then(|b| RequestId::from_bytes(b).ok())
        .ok_or_else(|| invalid("ids.request_id"))?;
    // (nv-stx's condition, 22 November) no fallback: each of the three present and well-formed, never derived
    let bucket = id16(&r.bucket)
        .and_then(|b| BucketId::from_bytes(b).ok())
        .ok_or_else(|| invalid("bucket"))?;
    let key = ObjectKey::from_wire_bytes(&r.key).map_err(|_| invalid("key"))?;
    let generation = id16(&r.generation)
        .and_then(|g| InternalGenerationId::from_bytes(g).ok())
        .ok_or_else(|| invalid("generation"))?;
    Ok(Asked {
        scope,
        request_id,
        budget: Duration::from_millis(u64::from(env.budget_ms)),
        commit_id,
        bucket,
        key,
        generation,
        fence: r.fence_if_unpublished,
    })
}

/// The principal a reconcile context acts as: this storage instance's own admitted identity, kind `ServiceIdentity`,
/// under `cluster`'s authority (never a node's, SEAM-14 INV-AUZ-13), homed in the scope's tenant, as the kernel's scrub
/// mints name it. A reconcile settles a commit the lb's PUT made; it takes no authorization decision of its own.
fn service_principal(
    local: &LocalService,
    scope: NamespaceScope,
    cluster: ClusterId,
) -> Option<PrincipalContext> {
    let identity = *local.admission.admission.as_bytes();
    Some(PrincipalContext {
        principal: PrincipalId::from_bytes(identity).ok()?,
        kind: PrincipalKind::ServiceIdentity,
        home: PrincipalHome::Tenant(scope.tenant),
        credential: CredentialRef {
            id: CredentialId::from_bytes(identity).ok()?,
            generation: CredentialGeneration::new(local.admission.generation.get())?,
        },
        authority: AuthorityScope::Cluster(cluster),
    })
}

/// Step 2: the reconcile's context from `live`, storage's own view of `a.scope` and `a.bucket` (SEAM-02 INV-DM-09:
/// every authority value from the live view, none from the request).
///
/// # Errors
/// - A bucket the scope's namespace does not own, or a namespace not live: the concealed `NAMESPACE_MISMATCH`
///   (`DM_OWNERSHIP`), with no marker read or write (SEAM-02 INV-DM-18).
/// - This instance's admission not the live one, or no principal: `AUTHORITY_UNAVAILABLE` (retryable).
pub(crate) fn context(
    live: &dyn LiveAuthority,
    local: &LocalService,
    cluster: ClusterId,
    a: &Asked,
) -> Result<Arc<RequestContext>, Box<proto::ResponseEnvelope>> {
    let unavailable = || {
        answer(
            RpcStatus::AuthorityUnavailable,
            &NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build(),
        )
    };
    let principal = service_principal(local, a.scope, cluster).ok_or_else(unavailable)?;
    let deadline = Deadline::after(Instant::now(), a.budget);
    match mint_recovery_context(
        live,
        local,
        a.scope,
        a.bucket,
        a.key.clone(),
        principal,
        a.request_id,
        deadline,
    ) {
        Ok(ctx) => Ok(ctx),
        // SEAM-02 INV-DM-18: (nv-stx5's review point 2) a foreign bucket is refused before any marker read
        Err(DomainError::ScopeMismatch) => {
            tracing::warn!(
                status = RpcStatus::NamespaceMismatch.name(),
                "exec: Reconcile refused, the scope's namespace does not own the bucket (no marker read or write)"
            );
            Err(Box::new(answer(
                RpcStatus::NamespaceMismatch,
                &NvStxError::builder(dm::DM_OWNERSHIP).build(),
            )))
        }
        Err(e) => {
            tracing::warn!(error = ?e, "exec: no reconcile context (retryable)");
            Err(Box::new(unavailable()))
        }
    }
}

/// The `committed` answer for `a`: the dispatched generation and the CommitId, the version's own ETag and version ID;
/// for a version gone since (superseded or deleted), an empty ETag and version ID (never invented). `unversioned`: the
/// bucket was never versioned, whose PUT names no version (as the PUT's own answer, `put::committed_outcome`).
fn committed(
    a: &Asked,
    etag: Vec<u8>,
    exists: bool,
    versioned: bool,
    unversioned: bool,
) -> px::CommittedOutcome {
    px::CommittedOutcome {
        internal_generation: a.generation.as_bytes().to_vec(),
        public_version_id: if exists && !unversioned {
            super::put::public_version_text(a.generation, versioned)
        } else {
            Vec::new()
        },
        etag,
        commit_id: a.commit_id.as_bytes().to_vec(),
        delete_marker: false,
    }
}

fn result(outcome: px::reconcile_result::Outcome) -> proto::ResponseEnvelope {
    proto::ResponseEnvelope {
        status: RpcStatus::Ok.to_wire(),
        error: None,
        required: None,
        body: Some(proto::response_envelope::Body::ReconcileResult(
            px::ReconcileResult {
                outcome: Some(outcome),
            },
        )),
    }
}

/// Step 3 (module docs) under `ctx`, the context [`context`] minted for `a`.
pub(crate) async fn settle<Md: MetadataAuthority>(
    md: &Md,
    ctx: &RequestContext,
    a: &Asked,
    unversioned: bool,
) -> proto::ResponseEnvelope {
    use px::reconcile_result::Outcome;
    let target = CommitTarget {
        bucket: a.bucket,
        key: &a.key,
        generation: a.generation,
        chunks: None,
    };
    let settled = if a.fence {
        reconcile_commit(md, ctx, a.commit_id, &target)
            .await
            .map(Some)
    } else {
        marker_resolution(md, ctx, a.commit_id, &target).await
    };
    let (outcome, name) = match settled {
        Ok(Some(Resolution::Committed {
            version,
            versioned,
            etag,
        })) => {
            let exists = version.is_some();
            (
                Outcome::Committed(committed(a, etag, exists, versioned, unversioned)),
                "committed",
            )
        }
        Ok(Some(Resolution::Abandoned | Resolution::Withdrawn)) => {
            (Outcome::Fenced(px::Fenced {}), "fenced")
        }
        // SEAM-08 INV-RPC-07: Pending only when the caller did not ask for a fence (a fence always settles the marker)
        Ok(None) => (Outcome::Pending(px::Pending {}), "pending"),
        // (nv-stx5's review point 3) the right CommitId with another bucket, key or generation: the INV-IO-44 check,
        // reachable from the wire now, is the caller's invalid argument (nothing was written), never a 500
        Err(e) if e.code() == io::IO_INTEGRITY_FAILURE => {
            return invalid("the marker names another bucket, key or generation");
        }
        Err(e) => {
            tracing::warn!(code = %e.code(), fence = a.fence, "exec: Reconcile not settled");
            return answer(super::put::engine_status(&e), &e);
        }
    };
    // SEAM-18 INV-TEL-10: the CommitId and the result are logged, never key bytes
    tracing::info!(
        commit = %hex16(a.commit_id.as_bytes()),
        fence = a.fence,
        result = name,
        "exec: Reconcile answered"
    );
    result(outcome)
}

fn hex16(b: &[u8; 16]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::with_capacity(32), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

#[cfg(test)]
mod tests;
