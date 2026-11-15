//! S4.12b R1a (cargo feature `ec-provisional`): the repair of a lost or corrupt erasure-coded DATA member, on demand.
//!
//! A GET that rebuilds a data member because the member's own read failed (a store refusal, a CRC or window mismatch;
//! never a pool that is merely not open here, which is R1d's) offers a [`RepairIntent`] to the host's bounded
//! [`RepairQueue`]: the rebuilt fragment, checked by the rebuild against its descriptor CRC32C, and the non-physical
//! header fields of a verified sibling data member of the same stripe (one PUT wrote them all with the same kind,
//! representation, staging lease and TLVs). The host's maintenance pass drains it into [`repair_member`]:
//!
//! 1. the fragment's CRC32C must be the descriptor's (nothing written otherwise);
//! 2. the store rewrites the record under the SAME record ID into a fresh compaction segment of the member's own
//!    allocation, refusing unless the copy at the old locator is lost (SEAM-04 `rewrite_record`, INV-PF-20; R1-S);
//! 3. ONE pessimistic transaction locks the record's RecordOwner `0x2B` and RecordDirectory `0x22` rows, requires
//!    `Protected`, the same stripe and member index and the old placement byte-equal, re-reads the new copy under the
//!    lock (store read and CRC: a sweep may have taken it, SEAM-04 owner's HIGH of 14 November 2026), and switches the
//!    placement with `put_if_revision`, under a Committed PublicationMarker, as compaction does (SEAM-05 INV-IO-35: the
//!    new protection is verified and committed before the old location is released; the old segment is the sweep's,
//!    after the grace). The placement's `placement_generation` is kept (INV-IO-35 reading of 16 November 2026).
//!
//! R1b: a PARITY member a rebuild found unreadable is offered the same way, its fragment re-encoded from the `k` data
//! fragments by the stripe's coder (the PUT's) and checked against its descriptor CRC32C before it is queued; the same
//! repair writes it (the PUT wrote parity records with the data records' kind, representation, lease and TLVs). A
//! parity member is read only by a rebuild, so a parity loss with every data member readable is not found by a GET
//! (residual: no scrub reads parity yet).
//!
//! Copies (R1c) and a lost pool with no spare (R1d) are not repaired here.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use nv_stx_encoded_store::store::{
    EncodedStore, ReadRequest, Representation, RewriteRecord, StoreScope,
};
use nv_stx_errors::{NvStxError, err};
use nv_stx_format::crc32c::crc32c;
use nv_stx_format::desc::MediaClass;
use nv_stx_format::locator::{RecordLocatorV1, encode_locator};
use nv_stx_format::record::{RecordKind, Tlv};
use nv_stx_metadata::authority::{
    GuardedTxn, MarkerPut, MetadataAuthority, MetadataScope, TxnOptions, commit_placed,
};
use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker};
use nv_stx_metadata::records::record_directory::{ProtectionState, RecordDirectoryEntry};
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{BucketId, CommitId, EcGroupId, RecordId, SecurityDomainId, StagingLeaseId};
use nv_stx_types::name::ObjectKey;

use super::reclaim::owned_entry_keyed;

const ORIGIN: &str = "io.repair";

/// The intents a [`RepairQueue`] holds at most: each carries one fragment (at most a record's size), so the queue's
/// memory stays bounded; an intent over the bound is dropped (logged) and offered again by the next degraded GET.
pub const REPAIR_QUEUE_CAP: usize = 8;

/// One data member to repair, as a degraded GET found and rebuilt it.
#[derive(Clone, Debug)]
pub struct RepairIntent {
    /// The context of the GET that found the member lost (its tenant and namespace checked against the stripe): the
    /// host lends it the namespace only, for the repair's maintenance scope, as the start's replay does (never an actor).
    pub ctx: Arc<RequestContext>,
    /// The scoped capability of the lost member's READ scope, under which the host mints the repair's store scopes.
    pub capability: [u8; 16],
    pub bucket: BucketId,
    pub key: ObjectKey,
    pub stripe: EcGroupId,
    pub member_index: u32,
    pub record_id: RecordId,
    pub security_domain: SecurityDomainId,
    /// The lost copy's locator, as the GET's snapshot named it.
    pub replaces: RecordLocatorV1,
    /// The descriptor's CRC32C of the fragment as written.
    pub crc: u32,
    /// The rebuilt fragment (unpadded: the member's span).
    pub payload: Vec<u8>,
    /// A verified sibling data member's non-physical header fields (the same PUT wrote every data member with them).
    pub kind: RecordKind,
    pub representation: Representation,
    pub staging_lease: StagingLeaseId,
    pub tlvs: Vec<Tlv>,
}

/// The host's bounded, de-duplicated queue of [`RepairIntent`]s (in memory only: a restart loses it, and the next
/// degraded GET offers the member again).
#[derive(Debug, Default)]
pub struct RepairQueue {
    q: Mutex<VecDeque<RepairIntent>>,
}

impl RepairQueue {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Queues `i` unless the same stripe member is already queued or the queue is full; whether it was queued.
    pub fn offer(&self, i: RepairIntent) -> bool {
        let Ok(mut q) = self.q.lock() else {
            return false;
        };
        if q.iter()
            .any(|x| x.stripe == i.stripe && x.member_index == i.member_index)
        {
            return false;
        }
        if q.len() >= REPAIR_QUEUE_CAP {
            tracing::warn!(
                stripe = ?i.stripe,
                member = i.member_index,
                origin = ORIGIN,
                "io.repair: the repair queue is full; the member is offered again by its next degraded GET"
            );
            return false;
        }
        q.push_back(i);
        true
    }

    /// Takes every queued intent, whatever its namespace (XO MAJOR, 16 November 2026: a namespace that only serves GETs
    /// is never noted by the host's pass, so an intent held for it would wedge the queue for good).
    pub fn take_all(&self) -> Vec<RepairIntent> {
        self.q
            .lock()
            .map(|mut q| q.drain(..).collect())
            .unwrap_or_default()
    }

    /// The intents queued.
    pub fn len(&self) -> usize {
        self.q.lock().map(|q| q.len()).unwrap_or(0)
    }

    /// Whether nothing is queued.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The outcome of one [`repair_member`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Repaired {
    /// The row now names the new copy.
    Switched,
    /// Nothing changed: the rebuilt bytes did not check out, the store refused the rewrite (the copy still reads, or
    /// a scope or ownership refusal), the row moved on, or the new copy did not read back under the lock.
    NotSwitched,
}

fn refuse(code: nv_stx_errors::ErrorCode) -> NvStxError {
    NvStxError::builder(code).origin(ORIGIN).build()
}

fn skip(why: &'static str, i: &RepairIntent) -> Repaired {
    tracing::info!(
        stripe = ?i.stripe,
        member = i.member_index,
        why,
        origin = ORIGIN,
        "io.repair: a data member was not repaired"
    );
    Repaired::NotSwitched
}

/// Repairs the data member `i` names under the metadata `scope` (the namespace's maintenance scope) and the kernel's
/// store scope `write` for the member's allocation (READ, WRITE and RELOCATE): see the module comment.
///
/// # Errors
/// Metadata store errors; a commit identity `mint` refuses.
pub async fn repair_member<M: MetadataAuthority, S: EncodedStore>(
    md: &M,
    store: &S,
    scope: &MetadataScope,
    write: &StoreScope,
    i: &RepairIntent,
    mint: &mut impl FnMut() -> Result<CommitId, NvStxError>,
) -> Result<Repaired, NvStxError> {
    // SEAM-04 INV-PF-20: the same record ID only ever holds the bytes the PUT wrote
    if crc32c(&i.payload) != i.crc {
        return Ok(skip(
            "the rebuilt fragment's CRC32C is not the descriptor's",
            i,
        ));
    }
    let logical_length = u64::try_from(i.payload.len()).map_err(|_| refuse(err::ERR_INTERNAL))?;
    let copy = match store
        .rewrite_record(
            write,
            RewriteRecord {
                record_id: i.record_id,
                kind: i.kind,
                security_domain: i.security_domain,
                representation: i.representation,
                logical_length,
                payload: &i.payload,
                tlvs: &i.tlvs,
                staging_lease: i.staging_lease,
                replaces: i.replaces,
                expected_payload_crc32c: i.crc,
                media: MediaClass::Nvme,
            },
        )
        .await
    {
        Ok(c) if c.record_id == i.record_id && c.from == i.replaces => c,
        Ok(_) => return Ok(skip("the store's receipt names another record", i)),
        Err(e) => {
            tracing::info!(
                code = %e.code(),
                stripe = ?i.stripe,
                member = i.member_index,
                origin = ORIGIN,
                "io.repair: the store did not rewrite a data member"
            );
            return Ok(Repaired::NotSwitched);
        }
    };
    let old = encode_locator(&i.replaces).map_err(|_| refuse(err::ERR_INTERNAL))?;
    let new = encode_locator(&copy.copy.locator).map_err(|_| refuse(err::ERR_INTERNAL))?;
    let mut txn = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let switched = async {
        // SEAM-05 INV-IO-33: the row is locked (0x2B, then 0x22) and rechecked in the transaction that switches it
        let Some((key, row)) = owned_entry_keyed(&mut txn, i.record_id, true).await? else {
            return Ok::<_, NvStxError>(Err("the record has no directory entry"));
        };
        if key.bucket != i.bucket || key.key != i.key {
            return Ok(Err("the record's entry is another object's"));
        }
        let e: &RecordDirectoryEntry = &row.record;
        let same_stripe = e.stripe.as_ref().is_some_and(|s| {
            s.stripe_id.as_slice() == i.stripe.as_bytes().as_slice()
                && s.member_index == i.member_index
        });
        if e.protection_state != ProtectionState::Protected as i32
            || !same_stripe
            || e.placements.len() != 1
            || e.placements.first().map(|p| p.locator.as_slice()) != Some(old.as_slice())
        {
            return Ok(Err("the record's row changed since the GET"));
        }
        // the new copy must still read and verify NOW, under the lock: a sweep that took its segment aborts the switch
        let mut buf = vec![0u8; i.payload.len()];
        let back = store
            .read_record(
                write,
                ReadRequest {
                    record_id: i.record_id,
                    security_domain: i.security_domain,
                    locator: copy.copy.locator,
                    range: None,
                },
                &mut buf,
            )
            .await;
        match back {
            Ok(r) if crc32c(r.payload) == i.crc => {}
            _ => return Ok(Err("the new copy does not read back under the lock")),
        }
        let mut placements = e.placements.clone();
        let Some(p) = placements.first_mut() else {
            return Ok(Err("the record has no placement"));
        };
        // SEAM-04 INV-PF-19: only where the copy lives (and its receipt's physical facts) change; the placement
        // generation is kept (SEAM-05 INV-IO-35 reading of 16 November 2026)
        p.node_id = copy.copy.node.as_bytes().to_vec();
        p.pool_id = copy.copy.locator.pool_id.to_vec();
        p.locator = new.to_vec();
        p.allocation_generation = copy.copy.allocation_generation;
        p.flush_profile = u32::from(copy.copy.flush_profile.code());
        p.qualification = u32::from(copy.copy.qualification.code());
        p.writer_epoch = copy.copy.writer_epoch;
        let next = RecordDirectoryEntry {
            placements,
            ..row.record.clone()
        };
        txn.put_if_revision(&key, &next, Some(row.revision))?;
        Ok(Ok(key.bucket))
    }
    .await;
    let bucket = match switched {
        Ok(Ok(b)) => b,
        Ok(Err(why)) => {
            let _ = txn.rollback().await;
            return Ok(skip(why, i));
        }
        Err(e) => {
            let _ = txn.rollback().await;
            return Err(e);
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
        key: Vec::new(),
        generation: id.as_bytes().to_vec(),
        expires_after_ns: 0,
    };
    // as compaction's: a repair publishes no object, so its marker stays at `0x16 commit_id` (D37 K1)
    commit_placed(txn, MarkerPut::standalone, marker).await?;
    tracing::warn!(
        stripe = ?i.stripe,
        member = i.member_index,
        origin = ORIGIN,
        "io.repair: a lost erasure-coded data member was rewritten and its row switched to the new copy"
    );
    Ok(Repaired::Switched)
}
