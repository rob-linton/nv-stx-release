//! S4.18 T4-3d d2: CP-005's restore stager, its answer to the kernel's `StageRestore` `DISPATCH`
//! ([`STAGE_RESTORE`], SEAM-24 §3.6 `RestoreHost`, §3.14.2) on the `nvpv` session with nv-stx-storage. The kernel
//! reads every snapshot part itself and checks it against the manifest it verified (ruling Q-1 (B)); CP-005 names the
//! restore, a part and a batch index, never a key's bytes, and holds no repository read of its own here.
//!
//! Inside the open `DISPATCH`, through the session's host methods (nested in it, each with a bounded wait), in this
//! order:
//! 1. `BeginStage` ([`BEGIN_STAGE`], `plan_restore`) for the restore and stage generation the dispatch names: the host
//!    answers the kernel's [`StageTicket`] (the sealed kind-4 handle, the restore's scope, the verified manifest's
//!    parts, the record's cursor and the part holding it). The ticket must name the dispatched restore and generation,
//!    and its parts must be the manifest's `snapshot_part_key`s `0..n` of its seq and checkpoint, in order; anything
//!    else is `ERR_MALFORMED_MESSAGE` and nothing is staged.
//! 2. `StageMetadata` ([`STAGE_METADATA`]) from the cursor's batch (ruling Q-4: a new start resumes where the record
//!    stopped) until the host's ack says `done`; each ack must answer the batch sent and move on by exactly one batch,
//!    within the listed parts. The rows of every batch the host wrote are tallied (a replayed batch wrote nothing).
//! 3. `BeginStage` again, same generation (ruling Q-4: a handle is never renewed; the kernel re-adopts its lease, its
//!    batch bases kept): the fresh handle, and the record's chain and last batch digest after the last batch, which
//!    only the kernel computes (it read the frames, CP-005 did not). It must say every part is staged.
//! 4. `CompleteStage` ([`COMPLETE_STAGE`]) with CP-005's tally and that chain: the kernel accepts only its own record's
//!    count (a tally other than it fails the restore, SEAM-24 INV-BAK-12), commits `Staged`, then verifies.
//! 5. The answer is the [`StageRestoreReport`] (the restore, the generation, the progress reported).
//!
//! Any refusal (the host's, or the stager's own) answers the refusal's code, and nothing after it is sent: no batch
//! after a refused batch, no `CompleteStage` after a refused batch or a malformed ack. Every other method goes on to the
//! next session handler unchanged.

use nv_stx_backup::recovery_family::{BEGIN_STAGE, COMPLETE_STAGE, STAGE_METADATA, STAGE_RESTORE};
use nv_stx_backup::restore_handle::RESTORE_HANDLE_LEN;
use nv_stx_backup::verify::snapshot_part_key;
use nv_stx_backup::wire::{
    BeginStageRequest, CompleteStageRequest, StageAck, StageCompleted, StageMetadataRequest,
    StageProgress, StageRestoreReport, StageRestoreRequest, StageTicket,
};
use nv_stx_provider_sdk::nvpv::HandlerResult;
use nv_stx_types::id::CheckpointId;
use prost::Message as _;

use crate::builder::RecoveryCalls;
use crate::export_builder::{call_ok, id16};

const MALFORMED: &str = "ERR_MALFORMED_MESSAGE";

/// What one `BeginStage` gave: the handle and the plan it stages.
#[derive(Debug)]
struct Planned {
    handle: Vec<u8>,
    cursor: StageProgress,
    parts: u32,
    resume_part: u32,
}

/// `BeginStage` of `restore` at `generation`, its ticket checked (module docs step 1).
fn plan_restore(
    host: &dyn RecoveryCalls,
    restore: &[u8; 16],
    generation: u64,
) -> Result<Planned, &'static str> {
    let begin = BeginStageRequest {
        restore_id: restore.to_vec(),
        stage_generation: generation,
    };
    // SEAM-24 INV-BAK-12: the kernel's ticket names the plan and the cursor; CP-005 only names the restore it was sent
    let ticket = call_ok(host, BEGIN_STAGE, &begin.encode_to_vec())?;
    let t = StageTicket::decode(ticket.as_slice()).map_err(|_| MALFORMED)?;
    if t.restore_id.as_slice() != restore.as_slice()
        || t.stage_generation != generation
        || t.handle.len() != RESTORE_HANDLE_LEN
    {
        tracing::warn!(
            provider = "cp-005",
            "restore stage: the host's ticket names another restore or generation; nothing staged"
        );
        return Err(MALFORMED);
    }
    let checkpoint = CheckpointId::from_bytes(id16(&t.checkpoint_id)?).map_err(|_| MALFORMED)?;
    let parts = u32::try_from(t.parts.len()).map_err(|_| MALFORMED)?;
    // SEAM-24 INV-BAK-07: only the snapshot parts of the ticket's own checkpoint, every one in order
    let listed = parts > 0
        && t.parts.iter().zip(0u32..).all(|(p, i)| {
            p.index == i
                && p.key == snapshot_part_key(t.seq, &checkpoint, i)
                && p.sha256.len() == 32
        });
    let cursor = t.cursor.ok_or(MALFORMED)?;
    if !listed
        || t.resume_part > parts
        || cursor.chain.len() != 32
        || cursor.last_digest.len() != 32
    {
        tracing::warn!(
            provider = "cp-005",
            "restore stage: the host's ticket lists parts other than its checkpoint's; nothing staged"
        );
        return Err(MALFORMED);
    }
    Ok(Planned {
        handle: t.handle,
        cursor,
        parts,
        resume_part: t.resume_part,
    })
}

/// Stages every batch from `p`'s cursor (module docs step 2): the batches and rows the host wrote, added to the
/// cursor's.
fn stage_all(
    host: &dyn RecoveryCalls,
    restore: &[u8; 16],
    p: &Planned,
) -> Result<(u32, u64), &'static str> {
    let (mut batches, mut rows) = (p.cursor.batches, p.cursor.rows);
    let (mut part, mut batch) = (p.resume_part, p.cursor.batches);
    while part < p.parts {
        let req = StageMetadataRequest {
            restore_id: restore.to_vec(),
            handle: p.handle.clone(),
            batch_index: batch,
            part,
        };
        let ack = call_ok(host, STAGE_METADATA, &req.encode_to_vec())?;
        let a = StageAck::decode(ack.as_slice()).map_err(|_| MALFORMED)?;
        let next = batch.checked_add(1).ok_or(MALFORMED)?;
        // the ack answers the batch sent, and moves on by one batch, within the listed parts
        let moved = a.next_part == part || a.next_part == part.saturating_add(1);
        if a.batch_index != batch
            || a.next_batch_index != next
            || !moved
            || a.done != (a.next_part == p.parts)
        {
            tracing::warn!(
                provider = "cp-005",
                batch,
                part,
                "restore stage: the host's ack does not follow the batch sent; staging stopped"
            );
            return Err(MALFORMED);
        }
        if !a.replayed {
            batches = batches.checked_add(1).ok_or(MALFORMED)?;
            rows = rows.checked_add(u64::from(a.rows)).ok_or(MALFORMED)?;
        }
        part = a.next_part;
        batch = next;
    }
    Ok((batches, rows))
}

/// Answers the kernel's `StageRestore` (module docs).
///
/// # Errors
/// A registered SEAM-20 code name: the host's refusal, `ERR_MALFORMED_MESSAGE` for a request, ticket or ack that does
/// not fit, or the transport's code of a host method with no answer.
pub fn stage(body: &[u8], host: &dyn RecoveryCalls) -> HandlerResult {
    let req = StageRestoreRequest::decode(body).map_err(|_| MALFORMED)?;
    let restore = id16(&req.restore_id)?;
    if restore == [0; 16] || req.stage_generation == 0 {
        return Err(MALFORMED);
    }
    let g = req.stage_generation;
    let first = plan_restore(host, &restore, g)?;
    let (batches, rows, last) = if first.resume_part == first.parts {
        // every batch was staged before this dispatch: the ticket's cursor is the record's
        (first.cursor.batches, first.cursor.rows, first)
    } else {
        let (batches, rows) = stage_all(host, &restore, &first)?;
        // the kernel's chain after the last batch, with a fresh handle (module docs step 3)
        let last = plan_restore(host, &restore, g)?;
        if last.resume_part != last.parts {
            tracing::warn!(
                provider = "cp-005",
                "restore stage: the host says parts are left after the last batch; not completed"
            );
            return Err(MALFORMED);
        }
        (batches, rows, last)
    };
    let report = StageProgress {
        batches,
        rows,
        chain: last.cursor.chain.clone(),
        last_digest: last.cursor.last_digest.clone(),
    };
    let complete = CompleteStageRequest {
        restore_id: restore.to_vec(),
        handle: last.handle,
        report: Some(report.clone()),
    };
    // SEAM-24 INV-BAK-12: CP-005's tally is a claim; the kernel completes only on its own record's count
    let done = call_ok(host, COMPLETE_STAGE, &complete.encode_to_vec())?;
    let c = StageCompleted::decode(done.as_slice()).map_err(|_| MALFORMED)?;
    tracing::info!(
        provider = "cp-005",
        stage_generation = g,
        batches,
        rows,
        state = c.state,
        "restore stage: the restore is staged"
    );
    Ok(StageRestoreReport {
        restore_id: restore.to_vec(),
        stage_generation: g,
        progress: Some(report),
    }
    .encode_to_vec())
}

/// One `nvpv` `DISPATCH` of the session: [`STAGE_RESTORE`] runs [`stage`]; `None` for every other method.
pub fn dispatch_stage(method: u16, body: &[u8], host: &dyn RecoveryCalls) -> Option<HandlerResult> {
    (method == STAGE_RESTORE).then(|| stage(body, host))
}

#[cfg(test)]
#[path = "stager_tests.rs"]
mod tests;
