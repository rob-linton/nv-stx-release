//! D37 key layout K2 (operator q50; plan `D37-key-layout-plan.md` §4 K-2): the RecordOwner `0x2B` intent rows of a
//! candidate's records.
//!
//! Since K2 a record's RecordDirectory `0x22` entry sits in its object's group (`0xE7 ‖ bucket ‖ esc(key) ‖ 0x22 ‖
//! record_id`), so a reader holding only the record ID (the segment sweep) finds it through the record's intent row,
//! `0x2B ‖ record_id → {record_id, bucket_id, key, generation, staging_lease}`. Two rules make that sound:
//!
//! - **No `0x22` entry exists without its `0x2B` intent.** [`write_intents`] commits the intents, after the records
//!   are durable and before anything references them, and returns [`IntentsWritten`], the only proof
//!   [`super::publication::publish`] and [`super::multipart::commit_part`] accept for a candidate with records: without
//!   one that covers every record, neither starts (fail closed).
//! - **An intent outlives every directory entry of its record.** Retire and flip never delete it, so the sweep still
//!   finds a `Retiring` entry and applies the retirement delay and the reclaim floor to it (SEAM-24 INV-BAK-05).
//!
//! Each intent transaction writes its intents expected absent (TiKV checks them at prewrite; no lock round trip) and a
//! standalone PublicationMarker under a kernel-minted `CommitId`, the reconcile identity SEAM-20 INV-ERR-13 requires of
//! a write commit. Both are plain namespace keys, so a small write set usually sits in one region and commits in one
//! phase. Storage runs it while the lb's FinalValidationPermit is on its way, so it adds no serial latency when the
//! permit is the slower of the two.

use nv_stx_errors::{NvStxError, err};
use nv_stx_metadata::authority::{
    GuardedTxn, MarkerPut, MetadataAuthority, MetadataScope, RecordOwnerKey, TxnOptions,
    commit_placed,
};
use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker};
use nv_stx_metadata::records::record_directory::RecordOwner;
use nv_stx_types::id::{BucketId, CommitId, InternalGenerationId, RecordId, StagingLeaseId};
use nv_stx_types::name::ObjectKey;

const ORIGIN: &str = "io.intent";

/// Intents per transaction: below SEAM-03 §3.23's 256 mutations with room for the marker.
pub const INTENTS_PER_TXN: usize = 200;

/// The transactions [`write_intents`] runs for `records` records, so one `CommitId` each.
#[must_use]
pub fn intent_txns(records: usize) -> usize {
    records.div_ceil(INTENTS_PER_TXN)
}

/// What [`write_intents`] writes: one candidate's object, generation and records.
#[derive(Clone, Debug)]
pub struct IntentArgs {
    pub bucket: BucketId,
    pub key: ObjectKey,
    pub generation: InternalGenerationId,
    /// Every record of the candidate with the staging lease it was written under.
    pub records: Vec<(RecordId, StagingLeaseId)>,
    /// One kernel-minted `CommitId` per transaction ([`intent_txns`]); object-io mints nothing (SEAM-02 INV-DM-32).
    pub commit_ids: Vec<CommitId>,
}

/// Proof that the intents of a candidate's records are committed. Only [`write_intents`] makes one.
#[derive(Debug)]
pub struct IntentsWritten {
    bucket: BucketId,
    key: ObjectKey,
    generation: InternalGenerationId,
    /// Sorted.
    records: Vec<RecordId>,
}

impl IntentsWritten {
    /// Whether these intents name exactly this object and generation and cover every one of `records`.
    #[must_use]
    pub fn cover(
        &self,
        bucket: BucketId,
        key: &ObjectKey,
        generation: InternalGenerationId,
        records: impl IntoIterator<Item = RecordId>,
    ) -> bool {
        self.bucket == bucket
            && &self.key == key
            && self.generation == generation
            && records
                .into_iter()
                .all(|r| self.records.binary_search(&r).is_ok())
    }
}

fn refuse(code: nv_stx_errors::ErrorCode) -> NvStxError {
    NvStxError::builder(code).origin(ORIGIN).build()
}

/// Commits the RecordOwner intent of every record of `args` (module doc), [`INTENTS_PER_TXN`] per transaction, each
/// under its own `CommitId` from `args.commit_ids`.
///
/// # Errors
/// `ERR_INTERNAL` for no record or the wrong number of `CommitId`s; the store's errors, among them an intent that
/// exists already (a record ID reused) and an undetermined commit. Any error leaves the candidate without its proof:
/// it is never published, and its records are reclaimed as orphans.
pub async fn write_intents<Md: MetadataAuthority>(
    md: &Md,
    scope: &MetadataScope,
    args: &IntentArgs,
) -> Result<IntentsWritten, NvStxError> {
    let batches = args.records.chunks(INTENTS_PER_TXN);
    if args.records.is_empty() || batches.len() != args.commit_ids.len() {
        return Err(refuse(err::ERR_INTERNAL));
    }
    for (batch, commit_id) in batches.zip(&args.commit_ids) {
        let mut txn = md
            .begin(scope, TxnOptions::publication(scope.deadline()))
            .await?;
        for (record, lease) in batch {
            let intent = RecordOwner {
                record_id: record.as_bytes().to_vec(),
                bucket_id: args.bucket.as_bytes().to_vec(),
                key: args.key.as_bytes().to_vec(),
                generation: args.generation.as_bytes().to_vec(),
                staging_lease: lease.as_bytes().to_vec(),
            };
            // SEAM-03 INV-MD-38: a fresh record's intent is expected absent; one present means a reused record ID
            if let Err(e) = txn.put_if_revision(&RecordOwnerKey { record: *record }, &intent, None)
            {
                let _ = txn.rollback().await;
                return Err(e);
            }
        }
        let marker = PublicationMarker {
            commit_id: commit_id.as_bytes().to_vec(),
            outcome: MarkerOutcome::Committed as i32,
            bucket_id: args.bucket.as_bytes().to_vec(),
            key: args.key.as_bytes().to_vec(),
            generation: args.generation.as_bytes().to_vec(),
            expires_after_ns: 0,
        };
        // SEAM-20 INV-ERR-13: the write commit's reconcile identity; standalone, a plain namespace key as the intents
        commit_placed(txn, MarkerPut::standalone, marker).await?;
    }
    let mut records: Vec<RecordId> = args.records.iter().map(|(r, _)| *r).collect();
    records.sort_unstable();
    Ok(IntentsWritten {
        bucket: args.bucket,
        key: args.key.clone(),
        generation: args.generation,
        records,
    })
}
