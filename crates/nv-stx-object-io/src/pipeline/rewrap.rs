//! S4.3 PR-B: the metadata half of a same-profile rewrap (SEAM-03 §3.6.3 SupersedingEnvelope `0x26`; SEAM-04
//! OD-PF-18 (b), INV-PF-20, CT-PF-45; SEAM-15 §3.7, INV-KEY-32). A rewrap moves a sealed record's DEK to a newer key version by
//! writing one SupersedingEnvelope row per record: the record, its segment and its directory entry are never rewritten.
//! The key half (the KMS's `RewrapEnvelopes`) and the reads that feed it ([`super::get::GetEngine::sealed_records`])
//! stay with the caller; this module names no key client and no crypto provider.
//!
//! [`write_superseding`] writes at most [`REWRAP_BATCH`] rows in one guarded transaction. Each row is written only
//! while its record's RecordDirectory entry still holds the `live_generation` the rewrap read and is `PROTECTED` (the
//! entry is read locked, so a reclaim that retires the record in between conflicts instead of racing), and only when
//! no row exists at its key (insert-only: an existing row is never overwritten). The transaction commits under a
//! standalone marker, as a compaction's does: it publishes no object.

use nv_stx_errors::{NvStxError, err};
use nv_stx_metadata::authority::{
    GuardedTxn, MarkerPut, MetadataAuthority, MetadataScope, RecordDirectoryKey,
    SupersedingEnvelopeKey, TxnOptions, commit_placed,
};
use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker};
use nv_stx_metadata::records::record_directory::{
    ProtectionState, RecordDirectoryEntry, SupersedingEnvelope,
};
use nv_stx_types::id::{BucketId, CommitId, RecordId};
use nv_stx_types::name::ObjectKey;

/// The most rows one [`write_superseding`] writes: SEAM-15 §3.13's `RewrapEnvelopes` batch (`items ≤ 64`), so one
/// KMS answer is one transaction (well inside CP-019's `MAX_MUTATIONS`, with the marker).
pub const REWRAP_BATCH: usize = 64;

/// The marker key of a rewrap's commit (no object is published).
const REWRAP_MARKER_KEY: &[u8] = b"rewrap";

/// One record's new envelope, ready to write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RewrapRow {
    /// The record (the row's key and the directory entry's).
    pub record: RecordId,
    /// The directory entry's `live_generation` the rewrap read the record's envelope under.
    pub live_generation: u64,
    /// The row; its `commit_ts` is set here, to the transaction's start timestamp.
    pub row: SupersedingEnvelope,
}

/// What one [`write_superseding`] did, by count.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RewrapWritten {
    /// Rows written.
    pub written: usize,
    /// Rows not written because one already exists at their key.
    pub present: usize,
    /// Rows not written because the record's directory entry is gone, not `PROTECTED`, or at another
    /// `live_generation`.
    pub stale: usize,
}

/// Writes `rows` (1..=[`REWRAP_BATCH`]) for records of object `(bucket, key)` in one transaction under `scope` (module
/// docs). `mint` draws the marker's commit ID. With nothing to write, the transaction is rolled back and nothing
/// commits.
///
/// # Errors
/// `ERR_INTERNAL` for an empty or oversized batch, or a row whose `key_ref` names no key; the store's failure
/// class (a conflict with a concurrent writer of an entry is `MD_CONFLICT`, and nothing is written).
pub async fn write_superseding<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    bucket: BucketId,
    key: &ObjectKey,
    rows: &[RewrapRow],
    mint: impl FnOnce() -> Result<CommitId, NvStxError>,
) -> Result<RewrapWritten, NvStxError> {
    if rows.is_empty() || rows.len() > REWRAP_BATCH {
        return Err(NvStxError::builder(err::ERR_INTERNAL).build());
    }
    let mut txn = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let commit_ts = txn.start_ts();
    let staged = async {
        let mut done = RewrapWritten::default();
        for r in rows {
            let (key_id, key_version) = r
                .row
                .key_of_ref()
                .ok_or_else(|| NvStxError::builder(err::ERR_INTERNAL).build())?;
            let dir = RecordDirectoryKey {
                bucket,
                key: key.clone(),
                record: r.record,
            };
            // SEAM-04 OD-PF-18: a row stands only for the live record the rewrap read; the entry is locked so a
            // reclaim that retires it in between conflicts with this transaction
            let live = txn.get_for_update::<RecordDirectoryEntry>(&dir).await?;
            if !live.is_some_and(|e| {
                e.record.live_generation == r.live_generation
                    && e.record.protection_state == ProtectionState::Protected as i32
            }) {
                done.stale += 1;
                continue;
            }
            let k = SupersedingEnvelopeKey {
                record: r.record,
                key_id,
                key_version,
            };
            // SEAM-04 OD-PF-18: insert-only (CT-PF-45); an existing envelope is never replaced
            if txn.get::<SupersedingEnvelope>(&k).await?.is_some() {
                done.present += 1;
                continue;
            }
            let row = SupersedingEnvelope {
                commit_ts,
                ..r.row.clone()
            };
            txn.put_if_revision(&k, &row, None)?;
            done.written += 1;
        }
        Ok::<_, NvStxError>(done)
    }
    .await;
    let done = match staged {
        Ok(d) if d.written > 0 => d,
        other => {
            let _ = txn.rollback().await;
            return other;
        }
    };
    let id = match mint() {
        Ok(id) => id,
        Err(e) => {
            let _ = txn.rollback().await;
            return Err(e);
        }
    };
    let marker = PublicationMarker {
        commit_id: id.as_bytes().to_vec(),
        outcome: MarkerOutcome::Committed as i32,
        bucket_id: bucket.as_bytes().to_vec(),
        key: REWRAP_MARKER_KEY.to_vec(),
        generation: id.as_bytes().to_vec(),
        expires_after_ns: 0,
    };
    // D37 K1: a rewrap publishes no object; its marker stays at `0x16 commit_id`
    commit_placed(txn, MarkerPut::standalone, marker).await?;
    Ok(done)
}

#[cfg(test)]
#[path = "rewrap_tests.rs"]
mod tests;
