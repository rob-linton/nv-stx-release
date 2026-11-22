//! D9 S1.13: the in-request reconcile of an undetermined commit by its `CommitId` (SEAM-05 §3.7 "Ambiguity
//! reconciliation" steps 2-7), shared by the PUT publication and the pilot key DELETE.
//!
//! The executor that lost the outcome is the candidate's only publisher and will never commit it again, so it settles
//! the outcome itself, through the candidate's exclusion key (the `PublicationMarker` under its `CommitId`):
//! - a `Committed` marker: the mutation committed (the client gets success, never a duplicate);
//! - an `Abandoned` marker: it never will;
//! - no marker: this reconcile writes `Abandoned` by compare-and-swap on absence (SEAM-03 INV-MD-60). The commit
//!   transaction writes the same key, so exactly one of the two can ever succeed (INV-IO-44); a conflict means the
//!   commit landed first, and the marker is read again.
//!
//! An unavailable store, a conflict or an undetermined abandonment is retried with a bounded pause until the request
//! deadline; past it the outcome stays `IO_COMMIT_AMBIGUOUS` with its `ReconcileRef` (absence never proves a failure).

use std::time::Duration;

use nv_stx_errors::{ErrorKind, NvStxError, err, io, md};
use nv_stx_metadata::authority::{
    GuardedTxn, MarkerPut, MetadataAuthority, MetadataScope, ObjectVersionKey,
    PublicationMarkerKey, ScopePurpose, TxnOptions,
};
use nv_stx_metadata::records::publication::{MarkerOutcome, ObjectVersion, PublicationMarker};
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{BucketId, CommitId, InternalGenerationId};
use nv_stx_types::name::ObjectKey;

use super::publication::{Pacer, TokioPacer, commit_ambiguous};

/// The static origin of this module's errors (operator audience only).
const ORIGIN: &str = "nv-stx-object-io/pipeline.reconcile";
/// The pause before reconcile attempt `n + 1`: 50 ms doubling, at most [`PAUSE_CAP`] (a PD/TiKV restart takes seconds).
const PAUSE_FIRST: Duration = Duration::from_millis(50);
const PAUSE_CAP: Duration = Duration::from_secs(1);
/// At most this many marker reads, whatever the deadline leaves.
pub const RECONCILE_ATTEMPTS: u32 = 64;

/// The candidate whose commit is undetermined: what its marker names.
#[derive(Clone, Copy, Debug)]
pub struct CommitTarget<'a> {
    /// The bucket the commit wrote.
    pub bucket: BucketId,
    /// The object key.
    pub key: &'a ObjectKey,
    /// The generation the commit published or removed.
    pub generation: InternalGenerationId,
    /// (q79 C3b, lane nv-stx's ruling, condition 2) The chunks of an ANSWERED chunked PUT this commit is: an abandon
    /// that writes its `Abandoned` marker emits their [`super::gc_handoff::Handoff::AnsweredStagedChunks`] in the same
    /// transaction, so CP-017 retires them after the withdrawal. `None` for every other commit.
    pub chunks: Option<&'a super::gc_handoff::AnsweredChunks>,
}

/// The settled outcome of one `CommitId`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resolution {
    /// The commit happened. `version` is the version at the target's generation when it still exists:
    /// (`commit_id`, `version_seq`). A DELETE's version is gone by design.
    Committed {
        /// The version's own `commit_id` and `version_seq`, read in the same snapshot as the marker.
        version: Option<(CommitId, u64)>,
        /// S4.6 slice 2: that version has a version ID of its own (`PublicVersionKind::Versioned`), so the answer
        /// names it, never `null`; `false` when it is `null` or gone.
        versioned: bool,
        /// S1.16 (G4 PR-1): that version's ETag (`ObjectVersion.etag`), read in the same snapshot; empty when the
        /// version is gone (superseded or deleted), since no other commit record holds one. Never invented.
        etag: Vec<u8>,
    },
    /// An `Abandoned` marker was already there: the commit never happened and never will.
    Abandoned,
    /// This reconcile wrote the `Abandoned` marker: the commit never happened and never will, because the store
    /// failed it before it applied.
    Withdrawn,
}

/// One attempt's result.
enum Step {
    Done(Resolution),
    Again,
}

/// Settles `commit_id` within `ctx`'s deadline (module docs). Never re-executes the mutation (INV-IO-21).
///
/// # Errors
/// - `IO_COMMIT_AMBIGUOUS` (effect unknown, `ReconcileRef::Commit`): the deadline or [`RECONCILE_ATTEMPTS`] ran out
///   with the outcome still open.
/// - `IO_INTEGRITY_FAILURE`: the marker under `commit_id` names another bucket, key or generation.
/// - Any other store error that a retry cannot clear (a malformed record, a scope violation), unchanged.
pub async fn reconcile_commit<Md: MetadataAuthority>(
    md: &Md,
    ctx: &RequestContext,
    commit_id: CommitId,
    target: &CommitTarget<'_>,
) -> Result<Resolution, NvStxError> {
    reconcile_paced(md, ctx, commit_id, target, &TokioPacer).await
}

/// Option (A) (`object-meta`): what `commit_id`'s marker says, read only. Unlike [`reconcile_commit`],
/// an absent marker is reported, never withdrawn: an answered PUT whose durable OBJECT_META is its authority must stay
/// publishable (`small-put-parity-replay.md` §3).
#[cfg(feature = "object-meta")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarkerState {
    /// No marker: nothing committed, and the commit can still happen.
    Absent,
    /// The commit committed.
    Committed,
    /// Withdrawn: the commit never happened and never will.
    Abandoned,
}

/// Reads `commit_id`'s marker in one transaction that writes nothing (rolled back). S1.16: a product path too; the
/// read-only `Reconcile` (fence_if_unpublished = false) takes [`marker_resolution`], which also reads the version.
///
/// # Errors
/// The store's; `IO_INTEGRITY_FAILURE` for a marker that names another bucket, key or generation (SEAM-05 INV-IO-44).
#[cfg(feature = "object-meta")]
pub async fn marker_state<Md: MetadataAuthority>(
    md: &Md,
    ctx: &RequestContext,
    commit_id: CommitId,
    target: &CommitTarget<'_>,
) -> Result<MarkerState, NvStxError> {
    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo)?;
    marker_state_in(md, &scope, commit_id, target).await
}

/// [`marker_state`] under `scope`, within `scope`'s deadline (for a publication owed after its request answered; see
/// `publication::publish_in`).
///
/// # Errors
/// As [`marker_state`].
#[cfg(feature = "object-meta")]
pub async fn marker_state_in<Md: MetadataAuthority>(
    md: &Md,
    scope: &MetadataScope,
    commit_id: CommitId,
    target: &CommitTarget<'_>,
) -> Result<MarkerState, NvStxError> {
    let mut txn = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let marker = txn
        .get::<PublicationMarker>(&PublicationMarkerKey::Object {
            bucket: target.bucket,
            key: target.key.clone(),
            commit: commit_id,
        })
        .await;
    let _ = txn.rollback().await;
    Ok(match marker? {
        None => MarkerState::Absent,
        Some(m) => {
            if m.record.outcome == MarkerOutcome::Abandoned as i32 {
                MarkerState::Abandoned
            } else if m.record.bucket_id.as_slice() == target.bucket.as_bytes()
                && m.record.key.as_slice() == target.key.as_bytes()
                && m.record.generation.as_slice() == target.generation.as_bytes()
            {
                MarkerState::Committed
            } else {
                // SEAM-05 INV-IO-44: one CommitId names one candidate; another candidate's marker is corruption
                return Err(NvStxError::builder(io::IO_INTEGRITY_FAILURE)
                    .origin(ORIGIN)
                    .build());
            }
        }
    })
}

/// S1.16 (G4 PR-1): what `commit_id`'s marker says, read only, in one transaction that writes nothing (rolled back):
/// `None` when there is no marker (the commit can still happen: SEAM-08 `Pending`), else [`Resolution::Abandoned`] or
/// [`Resolution::Committed`] with the version read in the same snapshot, exactly as [`reconcile_commit`] answers it.
///
/// # Errors
/// The store's; `IO_INTEGRITY_FAILURE` for a marker that names another bucket, key or generation (SEAM-05 INV-IO-44).
pub async fn marker_resolution<Md: MetadataAuthority>(
    md: &Md,
    ctx: &RequestContext,
    commit_id: CommitId,
    target: &CommitTarget<'_>,
) -> Result<Option<Resolution>, NvStxError> {
    // SEAM-03 INV-MD-02: the scope comes from the kernel-minted context only
    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo)?;
    let mut txn = md
        .begin(&scope, TxnOptions::publication(ctx.deadline()))
        .await?;
    let read = read_marker(&mut txn, commit_id, target).await;
    let _ = txn.rollback().await;
    read
}

/// The marker under `commit_id` in `txn`, and for a `Committed` one the version at the target's generation in the same
/// snapshot (nothing is written; the caller ends `txn`). `None`: no marker.
async fn read_marker<T: GuardedTxn>(
    txn: &mut T,
    commit_id: CommitId,
    target: &CommitTarget<'_>,
) -> Result<Option<Resolution>, NvStxError> {
    // D37 K1: an object publication's marker is in its object's group, which the reconcile target names
    let Some(m) = txn
        .get::<PublicationMarker>(&PublicationMarkerKey::Object {
            bucket: target.bucket,
            key: target.key.clone(),
            commit: commit_id,
        })
        .await?
    else {
        return Ok(None);
    };
    let named = m.record.bucket_id.as_slice() == target.bucket.as_bytes()
        && m.record.key.as_slice() == target.key.as_bytes()
        && m.record.generation.as_slice() == target.generation.as_bytes();
    if !named {
        // SEAM-05 INV-IO-44: one CommitId names one candidate; another candidate's marker is corruption
        return Err(NvStxError::builder(io::IO_INTEGRITY_FAILURE)
            .origin(ORIGIN)
            .build());
    }
    if m.record.outcome == MarkerOutcome::Abandoned as i32 {
        return Ok(Some(Resolution::Abandoned));
    }
    // SEAM-05 INV-IO-22: success only from a Committed marker (the body check admits only the two outcomes)
    let version = txn
        .get::<ObjectVersion>(&ObjectVersionKey {
            bucket: target.bucket,
            key: target.key.clone(),
            generation: target.generation,
        })
        .await?;
    let versioned = version.as_ref().is_some_and(|v| {
        v.record.public_version
            == nv_stx_metadata::records::publication::PublicVersionKind::Versioned as i32
    });
    // (nv-stx5's review point 1) a version gone since its commit leaves no etag in any commit record: empty, never invented
    let etag = version
        .as_ref()
        .map(|v| v.record.etag.clone())
        .unwrap_or_default();
    let version = match version {
        None => None,
        Some(v) => {
            let id: [u8; 16] = v
                .record
                .commit_id
                .as_slice()
                .try_into()
                .map_err(|_| integrity())?;
            Some((
                CommitId::from_bytes(id).map_err(|_| integrity())?,
                v.record.version_seq,
            ))
        }
    };
    Ok(Some(Resolution::Committed {
        version,
        versioned,
        etag,
    }))
}

pub(crate) async fn reconcile_paced<Md: MetadataAuthority, P: Pacer>(
    md: &Md,
    ctx: &RequestContext,
    commit_id: CommitId,
    target: &CommitTarget<'_>,
    pacer: &P,
) -> Result<Resolution, NvStxError> {
    // SEAM-03 INV-MD-02: the scope comes from the kernel-minted context only
    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo)?;
    let deadline = ctx.deadline();
    let mut pause = PAUSE_FIRST;
    // set once this reconcile sent its own Abandoned CAS: an Abandoned marker read after that is its own write
    let mut cas_sent = false;
    for n in 1..=RECONCILE_ATTEMPTS {
        match attempt(md, &scope, ctx, commit_id, target, &mut cas_sent).await {
            Ok(Step::Done(r)) => {
                tracing::info!(attempt = n, resolution = ?r, "reconcile: an ambiguous commit is settled");
                // SEAM-05 OD-IO-05: a settled commit can no longer commit later, so a policy writer's drain (G2)
                // stops waiting for it
                md.commit_settled(commit_id);
                return Ok(r);
            }
            Ok(Step::Again) => {}
            Err(e) if retryable(&e) => {
                tracing::warn!(attempt = n, code = %e.code(), "reconcile: the marker read or write failed; retrying");
            }
            Err(e) => return Err(e),
        }
        // SEAM-20 INV-ERR-19: a retry never outlives the request; SEAM-05 INV-IO-05: no wait inside a transaction
        match deadline.remaining(pacer.now()) {
            Some(left) if left > pause => {}
            _ => break,
        }
        pacer.pause(pause).await;
        pause = pause.saturating_mul(2).min(PAUSE_CAP);
    }
    // SEAM-03 INV-MD-60: an outcome still open is never read as a failure
    tracing::warn!("reconcile: the commit outcome is still unknown at the deadline");
    Err(commit_ambiguous(commit_id))
}

/// A failure the next attempt may clear: the store unavailable, a lock or write conflict, an undetermined
/// abandonment (its own marker read settles it), or a store deadline.
fn retryable(e: &NvStxError) -> bool {
    e.code() == md::MD_CONFLICT
        || e.code() == md::MD_AMBIGUOUS_COMMIT
        || matches!(
            e.kind(),
            ErrorKind::QuorumUnavailable
                | ErrorKind::AuthorityUnavailable
                | ErrorKind::DeadlineExceeded
                | ErrorKind::TransportFailure
        )
}

async fn attempt<Md: MetadataAuthority>(
    md: &Md,
    scope: &MetadataScope,
    ctx: &RequestContext,
    commit_id: CommitId,
    target: &CommitTarget<'_>,
    cas_sent: &mut bool,
) -> Result<Step, NvStxError> {
    let mut txn = md
        .begin(scope, TxnOptions::publication(ctx.deadline()))
        .await?;
    // S1.16: the marker (and a Committed one's version) as the read-only `marker_resolution` reads it
    match read_marker(&mut txn, commit_id, target).await {
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
        Ok(Some(r)) => {
            let _ = txn.rollback().await;
            Ok(Step::Done(match r {
                // our own CAS that landed but lost its ack is still our withdrawal (the retryable 503, not a 500)
                Resolution::Abandoned if *cas_sent => Resolution::Withdrawn,
                r => r,
            }))
        }
        Ok(None) => {
            // SEAM-05 INV-IO-44: abandonment writes the exclusion key by CAS on absence (CP-019 queues every
            // marker expected absent), so a commit that lands first makes this a conflict, never a second outcome
            // D37 K1: at the same grouped key the publication's own marker would take
            let abandon = MarkerPut::object_of(
                target.bucket,
                target.key.clone(),
                commit_id,
                PublicationMarker {
                    commit_id: Vec::new(),
                    outcome: MarkerOutcome::Abandoned as i32,
                    bucket_id: Vec::new(),
                    key: Vec::new(),
                    generation: target.generation.as_bytes().to_vec(),
                    expires_after_ns: 0,
                },
            );
            // q79 C3b: an answered chunked PUT's withdrawal hands its chunks to CP-017 in the same transaction
            if let Some(ch) = target.chunks {
                if ch.commit != commit_id {
                    let _ = txn.rollback().await;
                    return Err(NvStxError::builder(err::ERR_INTERNAL)
                        .origin(ORIGIN)
                        .build());
                }
                let queued =
                    match ch.draft(ctx, commit_id, target.bucket, target.key, target.generation) {
                        Some(ev) => txn.emit(ev).await.map(|_| ()),
                        None => Err(NvStxError::builder(err::ERR_INTERNAL)
                            .origin(ORIGIN)
                            .build()),
                    };
                if let Err(e) = queued {
                    let _ = txn.rollback().await;
                    return if e.code() == md::MD_CONFLICT {
                        Ok(Step::Again)
                    } else {
                        Err(e)
                    };
                }
            }
            *cas_sent = true;
            match txn.commit(Some(abandon)).await {
                Ok(_) => Ok(Step::Done(Resolution::Withdrawn)),
                Err(e) if e.code() == md::MD_CONFLICT || e.code() == md::MD_AMBIGUOUS_COMMIT => {
                    Ok(Step::Again)
                }
                Err(e) => Err(e),
            }
        }
    }
}

fn integrity() -> NvStxError {
    NvStxError::builder(io::IO_INTEGRITY_FAILURE)
        .origin(ORIGIN)
        .build()
}

#[cfg(test)]
#[path = "reconcile_tests.rs"]
mod tests;
