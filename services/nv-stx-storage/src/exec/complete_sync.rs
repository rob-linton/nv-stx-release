//! q87 MP2b: the one-sync CompleteMultipartUpload on one node (design v2 §3.3; plan
//! `/var/tmp/nvstx-nv-stx5/plan-mp2b.md`). Option (A) only (`data-path`, as the rest of option (A) since P3b-2 S4).
//!
//! The Complete takes its key's next place (`bench_ack::BenchPut::start`) before its order stamp `T_c` (a fresh TSO);
//! the read barrier already waited for the key's answered parts (`bench_ack::read_barrier`, `Kind::Complete`), so on
//! one node a part not found now is exactly InvalidPart. Then [`complete_early`]:
//! 1. `plan_complete` (object-io) assembles the listed parts read-only and pins the ASSEMBLY root page;
//! 2. the page is written as the payload of ONE record carrying OBJECT_META v4 (the complete section), under one
//!    fdatasync: its durability is the commit mark the start's replay publishes from;
//! 3. the client is answered, and the background thread publishes it by order (`complete_upload_ordered`).
//!
//! A repeat of a Complete already published (the same parts) is answered 200 with nothing written; more than 509
//! parts (more than one root page) take the two-sync path, counted ([`COMPLETE_TWO_SYNC`]).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_encoded_store::store::EncodedStore;
use nv_stx_errors::{NvStxError, err};
use nv_stx_format::object_meta::{MetaAudit, MetaComplete, ObjectMetaV1};
use nv_stx_metadata::authority::MetadataAuthority;
use nv_stx_object_io::pipeline::engine::{PutCondition, PutMetadata, PutRequest};
use nv_stx_object_io::pipeline::multipart::{
    CompleteOutcome, CompletePlan, CompleteRequest, page_sha256, plan_complete,
};
use nv_stx_object_io::pipeline::put::{CommitLane, PutReady};
use nv_stx_types::id::{AuditEventId, OutboxEventId, RecordId};

use super::bench_ack::{Job, JobComplete};

/// Completes of more than 509 parts (more than one ASSEMBLY root page) that took the two-sync path
/// (`nvstx_multipart_complete_two_sync_total` when SEAM-18 registers it). Process-wide.
pub(crate) static COMPLETE_TWO_SYNC: AtomicU64 = AtomicU64::new(0);
/// Completes answered after their carrier's fdatasync, before their publication. Process-wide.
pub(crate) static COMPLETE_EARLY: AtomicU64 = AtomicU64::new(0);

/// q120 / q79 C10: one-sync Completes sent to two-sync because the start's storage membership did not admit them
/// ([`one_sync_membership`]). Process-wide; the metric `nvstx_multipart_complete_multi_holder_total` once the telemetry
/// seam registers it.
pub(crate) static COMPLETE_MULTI_HOLDER: AtomicU64 = AtomicU64::new(0);

/// q79 C10 (lifts q120's interim; nv-stx's SEAM-05 GATE and C8d ruling, condition 3), S6.23 M3: whether a Complete may
/// take the one-sync path, with `window` whether this start keeps NodeWindow rows (S6.23 M1: every bed node does, a lone
/// one too) and `cross_node` whether CP-017's cross-node barrier is installed (`LiveLeases::has_remote`, C8d: every bed
/// start installs it, whatever its node count) AND every ack-capable member of the membership record advertises it
/// (`bench_ack::holders_advertise_barrier`). A one-sync Complete's pinned ASSEMBLY lives only in its carrier until its
/// background publication: this node sees it through its own pending-Complete hold (C8a); another node's CP-017,
/// present now or joining later, sees it only through that barrier, which waits on the NodeWindow rows. On a bed every
/// node keeps rows, so the member count no longer decides (never `holders[]`): one-sync iff both hold. Fail closed: no
/// window, or no barrier, takes two-sync, which records the completion before its answer. The client never sees a
/// refusal; only the mode falls back (counted in [`COMPLETE_MULTI_HOLDER`]).
pub(crate) fn one_sync_membership(window: bool, cross_node: bool) -> bool {
    if window && cross_node {
        return true;
    }
    COMPLETE_MULTI_HOLDER.fetch_add(1, Ordering::Relaxed);
    tracing::info!(
        window,
        cross_node,
        "q79 C10: a Complete whose storage membership does not admit one-sync takes two-sync"
    );
    false
}

/// S4.7 folder ACL slice B (nv-stx's SEAM-08 ruling of 16 November 2026): whether the bed's Complete arm may try the
/// one-sync path at all: with the bench object-meta switch on (`object_meta`), no `object.pre-publish` gate bound
/// (`pre_publish_bound`, WP-D2-02), and no folder pin (`pinned`: `CompleteTarget.expected_head` carried). A pinned
/// Complete is never answered before its W6 transaction, which alone holds the head to the pin (SEAM-05 G3 `HeadIs`):
/// it always takes two-sync. An unpinned Complete keeps today's early path unchanged. q150 P1 review M1: with metering on
/// (`metered`) a Complete takes two-sync, whose publication charges the bucket's metered usage (the one-sync ordered
/// publication carries no charge), so no Complete's bytes go missing from `/usage`.
pub(crate) fn may_try_one_sync(
    object_meta: bool,
    pre_publish_bound: bool,
    pinned: bool,
    metered: bool,
) -> bool {
    object_meta && !pre_publish_bound && !pinned && !metered
}

/// q150 P1 (arm64 smoke 20 Nov, instrumentation before a fix): a Complete that took two-sync at a step that counts
/// nothing else, logged per `reason` on its first occurrence and every 100th after, with `detail` (the step's inputs).
/// Diagnostic only: decides nothing.
pub(crate) fn note_two_sync(reason: &'static str, detail: &str) {
    if let Some(n) = note_n(reason) {
        tracing::info!(reason, detail, n, "q150 P1: a Complete takes two-sync");
    }
}

/// q150 P1 diagnostic (20 Nov, second pass): a Complete answered one-sync, logged as `note_two_sync` is.
pub(crate) fn note_one_sync() {
    if let Some(n) = note_n("acked") {
        tracing::info!(n, "q150 P1: a Complete answered one-sync");
    }
}

/// The per-reason count `n`, `Some` when it is logged: each of the first 200, then every 100th.
fn note_n(reason: &'static str) -> Option<u64> {
    static SEEN: std::sync::Mutex<Vec<(&'static str, u64)>> = std::sync::Mutex::new(Vec::new());
    let n = {
        let mut seen = SEEN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(e) = seen.iter_mut().find(|e| e.0 == reason) {
            e.1 = e.1.saturating_add(1);
            e.1
        } else {
            seen.push((reason, 1));
            1
        }
    };
    (n <= 200 || n.is_multiple_of(100)).then_some(n)
}

/// q150 P1: whether a Complete on a start that keeps no NodeWindow rows (a product start; the bed's gate is
/// [`one_sync_membership`]) may try one-sync: only on a windowless node (`windowless`: `BenchAck::windowless` set, a
/// product one-sync start) with a writer lease set (`lease`: its membership is on). This gate decides nothing else: the
/// one-sync PUT's own admission decides for THIS Complete, when it takes its key's place (`BenchPut::start`, i.e.
/// `BenchAck::admit`): the lease held for an ack, this node's own entry not Draining, not demoted (`one_sync_off`: one
/// ack-capable member only, under its own windowless flag), and no process or bucket fallback. A no here is counted in
/// [`COMPLETE_MULTI_HOLDER`]; the client never sees a refusal, only the mode falls back.
pub(crate) fn one_sync_windowless(windowless: bool, lease: bool) -> bool {
    if windowless && lease {
        return true;
    }
    COMPLETE_MULTI_HOLDER.fetch_add(1, Ordering::Relaxed);
    tracing::info!(
        windowless,
        lease,
        "q150 P1: a Complete on a start with no window rows and no windowless writer lease takes two-sync"
    );
    false
}

/// SEAM-21 INV-ADM-02 (#1743 over q87 MP2b): whether a Complete into `key`'s bucket may take the one-sync path. A
/// limited bucket's Complete is charged in its own transaction (`multipart::complete_upload`, R7), which the one-sync
/// publication never runs, and is answered only after that charge. So only a bucket read as unlimited (fresh in
/// `cache`, or by `probe` now) takes one-sync. A limited bucket or a failed probe takes two-sync (fail closed: nothing
/// is written before this). A successful probe is cached, as a PUT's W1 caches it.
pub(crate) fn one_sync_unlimited(
    cache: &super::quota_cache::QuotaCeilingCache,
    key: super::quota_cache::CeilingKey,
    now: std::time::Instant,
    probe: impl FnOnce() -> Result<Option<nv_stx_kernel::resources::admission::QuotaCommit>, NvStxError>,
) -> bool {
    if cache.fresh_unlimited(key, now) {
        return true;
    }
    match probe() {
        Ok(q) => {
            let ceiling = q.map(|q| q.ceiling);
            cache.store(key, ceiling, now);
            ceiling.is_none()
        }
        Err(e) => {
            tracing::info!(code = %e.code(), "q87 MP2b: a Complete's ceiling probe failed; it takes two-sync");
            false
        }
    }
}

/// What [`complete_early`] reads and writes.
pub(crate) trait CompletePorts {
    /// object-io `plan_complete` (read-only).
    ///
    /// # Errors
    /// The plan's: NoSuchUpload (concealed), InvalidPart, the store's.
    fn plan(&self, req: &CompleteRequest<'_>) -> Result<CompletePlan, NvStxError>;
    /// Writes `page` as the payload of record `record_id`, carrying `meta` (OBJECT_META v4), and returns its receipt
    /// once its fdatasync returned.
    ///
    /// # Errors
    /// The store's; `ERR_INTERNAL` for a receipt that does not name the record (it may be durable).
    fn write_carrier(
        &self,
        record_id: RecordId,
        page: &[u8],
        meta: Vec<u8>,
    ) -> Result<DurabilityReceipt, NvStxError>;
}

/// The live ports: the metadata authority and the carrier's [`CommitLane`], each run to its end on `rt`.
pub(crate) struct LivePorts<'a, Md, St: EncodedStore> {
    pub(crate) md: &'a Md,
    pub(crate) lane: &'a CommitLane<'a, St>,
    pub(crate) rt: &'a tokio::runtime::Handle,
}

impl<Md: MetadataAuthority, St: EncodedStore> CompletePorts for LivePorts<'_, Md, St> {
    fn plan(&self, req: &CompleteRequest<'_>) -> Result<CompletePlan, NvStxError> {
        self.rt.block_on(plan_complete(self.md, req))
    }

    fn write_carrier(
        &self,
        record_id: RecordId,
        page: &[u8],
        meta: Vec<u8>,
    ) -> Result<DurabilityReceipt, NvStxError> {
        self.rt
            .block_on(self.lane.write_payload(record_id, page, meta))
    }
}

/// The IDs a one-sync Complete draws before its carrier is written (kernel-issued, SEAM-02 INV-DM-24).
#[derive(Clone, Copy, Debug)]
pub(crate) struct EarlyIds {
    pub(crate) record_id: RecordId,
    pub(crate) audit_event_id: AuditEventId,
    pub(crate) outbox_event_id: OutboxEventId,
}

/// What [`complete_early`] decided.
pub(crate) enum EarlyComplete {
    /// The answer, with nothing to publish (a repeat answered 200, or a refusal).
    Answer(Result<CompleteOutcome, NvStxError>),
    /// The carrier is durable: answer `CompleteOutcome`, then hand the [`Job`] to the key's publication thread.
    Acked(CompleteOutcome, Box<Job>),
    /// Nothing was written: the Complete takes the two-sync path (more than one root page, or no meta).
    TwoSync,
}

/// Steps 1-2 of the module doc for `req` (stamped `T_c` = `req.committed_at_ns`, from a TSO) of `upload_id`.
pub(crate) fn complete_early(
    ports: &dyn CompletePorts,
    req: &CompleteRequest<'_>,
    ids: EarlyIds,
) -> EarlyComplete {
    // S4.7 folder ACL slice B: a pinned Complete is never answered here (`may_try_one_sync` keeps it off this arm; this
    // holds the rule where it would matter): nothing is planned or written, and it takes two-sync
    if req.expected_head.is_some() || req.if_none_match_any {
        return EarlyComplete::TwoSync;
    }
    let t_plan = std::time::Instant::now();
    let planned = ports.plan(req);
    let plan_us = u64::try_from(t_plan.elapsed().as_micros()).unwrap_or(u64::MAX);
    let (root_page, logical_length, etag) = match planned {
        Err(e) => return EarlyComplete::Answer(Err(e)),
        // S3's repeated Complete: the generation the first one published, nothing written
        Ok(CompletePlan::Repeated { etag, generation }) => {
            return EarlyComplete::Answer(Ok(CompleteOutcome {
                generation,
                version_seq: 0,
                commit_id: req.commit_id,
                commit_ts: 0,
                logical_length: 0,
                etag,
                // the one-sync Complete serves only an unversioned bucket, which names no version
                public_version: None,
            }));
        }
        Ok(CompletePlan::TooManyParts) => {
            let n = COMPLETE_TWO_SYNC
                .fetch_add(1, Ordering::Relaxed)
                .saturating_add(1);
            tracing::info!(
                complete_two_sync = n,
                "q87 MP2b: a Complete of more than 509 parts takes two-sync"
            );
            return EarlyComplete::TwoSync;
        }
        // q150 P1 review H1: a bucket versioned since the start (a lock-enabled CreateBucket) is never refused here; the
        // two-sync path serves it, nothing written
        Ok(CompletePlan::Versioned) => {
            tracing::info!("q150 P1: a Complete into a versioned bucket takes two-sync");
            return EarlyComplete::TwoSync;
        }
        Ok(CompletePlan::Assembled {
            root_page,
            logical_length,
            etag,
        }) => (root_page, logical_length, etag),
    };
    let sha256 = page_sha256(&root_page);
    let ctx = req.ctx;
    let meta = ObjectMetaV1 {
        bucket: *req.bucket.as_bytes(),
        generation: *req.generation.as_bytes(),
        commit_id: *req.commit_id.as_bytes(),
        manifest_id: *req.manifest_id.as_bytes(),
        policy_generation: ctx.policy_generation().get(),
        placement_generation: req.placement_generation,
        committed_at_ns: req.committed_at_ns,
        logical_length,
        // SEAM-04 INV-PF-33: the carrier's payload is the pinned page; the replay checks it against this digest
        sha256: Some(sha256),
        etag: etag.clone(),
        key: req.key.as_bytes().to_vec(),
        content_type: Vec::new(),
        // the owner the publication names (`multipart::complete_upload_ordered`); the replay mints its context for it
        principal: nv_stx_types::Cbe::to_cbe_vec(ctx.principal()),
        user_metadata: Vec::new(),
        tags: Vec::new(),
        records: Vec::new(),
        carrier_is_object: true,
        audit: Some(MetaAudit {
            request_id: *ctx.request_id().as_bytes(),
            audit_event_id: *ids.audit_event_id.as_bytes(),
        }),
        part: None,
        complete: Some(MetaComplete {
            upload_id: *req.upload_id.as_bytes(),
        }),
        earlier: Vec::new(),
        chain: None,
    };
    // a meta the codec refuses (a field past its bound) has written nothing: two-sync, as a PUT whose meta will not fit
    let Ok(meta) = meta.encode() else {
        return EarlyComplete::TwoSync;
    };
    let t_carrier = std::time::Instant::now();
    let written = ports.write_carrier(ids.record_id, &root_page, meta);
    tracing::info!(
        plan_us,
        carrier_us = u64::try_from(t_carrier.elapsed().as_micros()).unwrap_or(u64::MAX),
        parts = req.parts.len(),
        page_bytes = root_page.len(),
        logical_length,
        "q150 P1 timing: one-sync Complete plan and carrier (write + fdatasync)"
    );
    let receipt = match written {
        Ok(r) => r,
        // SEAM-20 INV-ERR-13: a receipt that does not name the record may be durable (the replay would publish it):
        // the outcome is open, never a definite refusal; any other store error wrote nothing durable
        Err(e) if e.code() == err::ERR_INTERNAL => {
            return EarlyComplete::Answer(Err(super::put::commit_ambiguous(req.commit_id)));
        }
        Err(e) => return EarlyComplete::Answer(Err(e)),
    };
    // the receipt must name the carrier and its whole page; a durable record that does not is the replay's to judge
    let page_len = u64::try_from(root_page.len()).unwrap_or(u64::MAX);
    if receipt.record_id != ids.record_id {
        return EarlyComplete::Answer(Err(super::put::commit_ambiguous(req.commit_id)));
    }
    let Ok((ready, verdict)) = PutReady::recovered(req.commit_id, page_len, Some(sha256), receipt)
    else {
        return EarlyComplete::Answer(Err(super::put::commit_ambiguous(req.commit_id)));
    };
    let n = COMPLETE_EARLY
        .fetch_add(1, Ordering::Relaxed)
        .saturating_add(1);
    tracing::debug!(
        complete_early = n,
        "q87 MP2b: a Complete answered after its carrier's fdatasync"
    );
    let job = Job {
        ctx: Arc::new(ctx.clone()),
        put: PutRequest {
            bucket: req.bucket,
            key: req.key.clone(),
            len: logical_length,
            conditional: PutCondition::None,
            generation: req.generation,
            metadata: PutMetadata::default(),
            expected_head: None,
        },
        verdict,
        ready,
        commit_id: req.commit_id,
        manifest_id: req.manifest_id,
        etag: etag.clone(),
        committed_at_ns: req.committed_at_ns,
        // S6.23 A2: `T_c` is this process's raw TSO stamp
        tso_ordered: true,
        placement_generation: req.placement_generation,
        audit_event_id: ids.audit_event_id,
        outbox_event_id: ids.outbox_event_id,
        handoff_event_id: req.handoff_event_id,
        chunks: Vec::new(),
        staged_event_id: None,
        part: None,
        // SEAM-21 INV-ADM-02: only an unlimited bucket's Complete takes this path ([`one_sync_unlimited`]): nothing to
        // convert at E8 and no in-process hold
        quota: None,
        hold: None,
        complete: Some(JobComplete {
            upload_id: req.upload_id,
            root_page,
            logical_length,
            // the caller attaches its hold (`SessionExec::complete_one_sync`)
            pending: None,
        }),
        // S6.24 slice 1: a one-sync Complete serves only an unversioned bucket (an Enabled one's take two-sync,
        // `BenchAck::puts_only`), so no versioning was decided for it
        disposition: None,
    };
    EarlyComplete::Acked(
        CompleteOutcome {
            generation: req.generation,
            version_seq: 0,
            commit_id: req.commit_id,
            commit_ts: 0,
            logical_length,
            etag,
            // the one-sync Complete serves only an unversioned bucket, which names no version
            public_version: None,
        },
        Box::new(job),
    )
}

/// The upload ID `job` completes (tests).
#[cfg(test)]
pub(crate) fn upload_of(job: &Job) -> Option<nv_stx_types::id::UploadId> {
    job.complete.as_ref().map(|c| c.upload_id)
}
