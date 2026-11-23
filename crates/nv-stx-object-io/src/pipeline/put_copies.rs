//! Rob q125 (14 November 2026; cargo feature `ec-provisional`): the PUT session's half of a body written as `m + 1`
//! full copies under an EC layout. Every body the layout does not erasure-code (more records than its publication
//! holds, a multipart part of at most the inline size, a sealed session the layout does not code, a body under the
//! cell size, fewer pools than `m + 2`) is stored as `m + 1` copies
//! on `m + 1` distinct pools, so it survives the loss of `m` pools as a coded stripe does, and is never acknowledged as
//! one copy. [`PutSession::set_copies`] takes the copy pools before any byte; every gathered batch is then written to
//! every pool at once, each pool on its own writer threads ([`DynDriveIo`]), the same record (ID, representation,
//! bytes; a sealed record is sealed once and its ciphertext written to each pool) on each. The write returns only once
//! every copy of the batch has its receipt (SEAM-05 INV-IO-01), and a failed copy fails the PUT: the copies already
//! written are orphans for the reclaimer, as an abandoned PUT's records are.

use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_encoded_store::store::{EncodedStore, StoreOps, StoreScope};
use nv_stx_errors::{NvStxError, err};
use nv_stx_format::desc::MediaClass;
use nv_stx_format::record::RecordKind;
use nv_stx_format::segment::LaneClass;
use nv_stx_types::context::RequestContext;

use super::super::drive_io::{DriveId, DynDriveIo};
use super::super::ec::{CopyPlan, CopyRows};
use super::{
    InFlight, OwnedRecord, Payload, PutSession, RAW, RecordIds, WriteJob, answered_all,
    bind_store_scope, refuse,
};

/// A copied session's pools and the copies written so far.
pub(super) struct CopyState<'s> {
    drives: &'s dyn DynDriveIo,
    /// `(pool, scope)` of copies `0..m + 1`; copy 0 is the session's home pool.
    pools: Vec<(DriveId, StoreScope)>,
    /// `extra[i]`: record `i`'s copies on pools `1..`, in pool order.
    extra: Vec<Vec<DurabilityReceipt>>,
}

/// Whether `c` is the same record as `r`, durable elsewhere: the same ID, owner, security domain, representation,
/// lengths and payload CRC (SEAM-04 INV-PF-30: each echoed from its own written header).
fn same_record(r: &DurabilityReceipt, c: &DurabilityReceipt) -> bool {
    c.record_id == r.record_id
        && c.tenant == r.tenant
        && c.namespace == r.namespace
        && c.security_domain == r.security_domain
        && c.representation == r.representation
        && c.logical_length == r.logical_length
        && c.stored_length == r.stored_length
        && c.payload_crc32c == r.payload_crc32c
}

impl<'s, St: EncodedStore> PutSession<'s, St> {
    /// Rob q125: writes this PUT's records as `plan.pools.len()` full copies, one on each pool (`m + 1` under an EC
    /// layout). Applies before any byte to a session that writes records (not inline, not empty), written through the
    /// drives on no stripe and not erasure-coded; a session that writes no record is unchanged and this returns
    /// `Ok(false)`. A sealed session and a stream-lane session are copied too (the sealed bytes, each pool's own
    /// stream). Copy 0 must be the session's home pool (its own scope), every scope bound to `ctx` for WRITE and the
    /// pools distinct and open.
    ///
    /// # Errors
    /// `ERR_INTERNAL` for a plan that is not as above, or a session already striped, coded, copied, held or fed;
    /// `bind_store_scope`'s refusal of a scope. Nothing is written.
    pub fn set_copies(
        &mut self,
        ctx: &RequestContext,
        plan: CopyPlan<'s>,
    ) -> Result<bool, NvStxError> {
        if self.failed {
            return Err(refuse(err::ERR_INTERNAL));
        }
        // S4.8 task 3: compression under an EC layout (copies) is not served; refused, never written uncopied
        // S4.9 slice 1: nor is deduplication (slice 4's)
        if self.codec.is_some() || self.dedup.is_some() {
            return Err(refuse(err::ERR_UNSUPPORTED));
        }
        if !self.writes_records() {
            return Ok(false);
        }
        #[cfg(feature = "object-meta")]
        let held_last = self.defer_last;
        #[cfg(not(feature = "object-meta"))]
        let held_last = false;
        if self.ec.is_some()
            || self.stripe.is_some()
            || self.copies.is_some()
            || self.holds_record()
            || held_last
            || self.cutter.received() > 0
            || plan.pools.len() < 2
            || plan.pools.first().map(|(_, s)| s) != Some(&self.scope)
        {
            return Err(refuse(err::ERR_INTERNAL));
        }
        let open = plan.drives.pool_ids();
        for (i, (pool, scope)) in plan.pools.iter().enumerate() {
            // SEAM-05 INV-IO-14: every copy's scope is this request's own namespace, under WRITE with its epoch
            bind_store_scope(ctx, scope, StoreOps::WRITE)?;
            // SEAM-05 INV-IO-16: the copies sit on distinct pools
            if !open.contains(pool) || plan.pools[..i].iter().any(|(p, _)| p == pool) {
                return Err(refuse(err::ERR_INTERNAL));
            }
        }
        self.copies = Some(CopyState {
            drives: plan.drives,
            pools: plan.pools,
            extra: Vec::new(),
        });
        Ok(true)
    }

    /// Writes the gathered records to every copy pool at once, each pool's job on its own threads, and returns once
    /// every job is answered; each job's receipts are checked on their own (SEAM-04 INV-PF-11) and every copy must be
    /// the same record as copy 0's. A record's bytes are shared by its copies (reference-counted, never copied); a
    /// sealed session seals each record once. A failed job fails the PUT.
    pub(super) async fn write_copies(
        &mut self,
        ids: &mut impl RecordIds,
    ) -> Result<(), NvStxError> {
        let payloads = core::mem::take(&mut self.pending);
        let mut records: Vec<OwnedRecord> = Vec::with_capacity(payloads.len());
        for payload in payloads {
            let record_id = ids.record_id()?;
            let (representation, parts, tlvs) = if self.sealer.is_some() {
                // a sealed session is fed by `write` only (`write_shared` delegates), so each record is one owned
                // buffer
                let Payload::Flat(buf) = payload else {
                    return Err(refuse(err::ERR_INTERNAL));
                };
                // SEAM-05 INV-IO-09: sealed before any copy of it is written, or the PUT fails
                let (representation, buf, tlvs) = self.seal_record(record_id, buf)?;
                (representation, vec![bytes::Bytes::from(buf)], tlvs)
            } else {
                let parts = match payload {
                    Payload::Flat(v) => vec![bytes::Bytes::from(v)],
                    Payload::Parts(p) => p,
                };
                (RAW, parts, vec![self.profile_context.clone()])
            };
            let logical_length = parts
                .iter()
                .try_fold(0u64, |n, b| n.checked_add(u64::try_from(b.len()).ok()?))
                .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
            records.push(OwnedRecord {
                record_id,
                kind: RecordKind::DataChunk,
                security_domain: self.security_domain,
                representation,
                logical_length,
                payload: Vec::new(),
                parts,
                tlvs,
                staging_lease: self.staging_lease,
            });
        }
        let stream = self.stream;
        let io = self.write_io;
        let Self {
            copies, receipts, ..
        } = self;
        let Some(s) = copies.as_mut() else {
            return Err(refuse(err::ERR_INTERNAL));
        };
        let reprs: Vec<_> = records.iter().map(|r| r.representation).collect();
        let n = records.len();
        let mut jobs = Vec::with_capacity(s.pools.len());
        for (pool, scope) in &s.pools {
            jobs.push(InFlight::issue(
                s.drives,
                *pool,
                WriteJob {
                    scope: scope.clone(),
                    lane: LaneClass::LargeSequential,
                    media: MediaClass::Nvme,
                    records: records.clone(),
                    stream,
                    io,
                },
            ));
        }
        drop(records);
        // SEAM-05 INV-IO-01: the batch is durable only with every copy durable, each from its own pool's fdatasync
        answered_all(&mut jobs).await;
        let mut per_pool = Vec::with_capacity(jobs.len());
        for j in jobs {
            per_pool.push(j.receipts()?);
        }
        let mut pools = per_pool.into_iter();
        let first = pools.next().ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        let rest: Vec<Vec<DurabilityReceipt>> = pools.collect();
        if first.len() != n
            || first
                .iter()
                .zip(&reprs)
                .any(|(r, p)| r.representation != *p)
            || rest.iter().any(|p| p.len() != n)
        {
            return Err(refuse(err::ERR_INTERNAL));
        }
        for (i, r) in first.iter().enumerate() {
            let mut extra = Vec::with_capacity(rest.len());
            for p in &rest {
                let c = p.get(i).ok_or_else(|| refuse(err::ERR_INTERNAL))?;
                if !same_record(r, c) {
                    return Err(refuse(err::ERR_INTERNAL));
                }
                extra.push(c.clone());
            }
            s.extra.push(extra);
        }
        tracing::debug!(
            records = n,
            copies = s.pools.len(),
            "io.put: a batch written as full copies under the EC layout"
        );
        receipts.extend(first);
        Ok(())
    }

    /// Rob q125: the copies written so far beyond the receipts, record by record (storage tracks a stream-lane PUT's
    /// segments on every copy pool to end or reclaim each pool's stream).
    pub fn copy_receipts(&self) -> impl Iterator<Item = &DurabilityReceipt> {
        self.copies
            .iter()
            .flat_map(|s| s.extra.iter().flat_map(|e| e.iter()))
    }
}

/// The copies for [`PutSession::finish`]: `None` without a plan; with one, exactly one set of `pools - 1` copies per
/// record receipt.
pub(super) fn rows(
    copies: Option<CopyState<'_>>,
    records: usize,
) -> Result<Option<CopyRows>, NvStxError> {
    let Some(s) = copies else {
        return Ok(None);
    };
    let want = s.pools.len().saturating_sub(1);
    if s.extra.len() != records || s.extra.iter().any(|e| e.len() != want) {
        return Err(refuse(err::ERR_INTERNAL));
    }
    Ok(Some(CopyRows::new(s.extra)))
}
