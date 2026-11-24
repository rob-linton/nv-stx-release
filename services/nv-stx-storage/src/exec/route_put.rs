//! D9 pilot (MASTER_PLAN "INTEGRATE FIRST"): the PUT arm of the exec server loop. One admitted PUT on one Dispatch
//! stream, served inline on the session's thread:
//! 1. `Accepted`, carrying [`CREDITS`] window grants (`window_seq` 0..[`CREDITS`]);
//! 2. per inline `WindowPosted`: its CRC-32C and length checked here, queued for the PUT's ingest thread, then at once
//!    `WindowReleased { seq }` (the private copy, not durability) and `WindowGrant { seq + CREDITS }`; the ingest
//!    thread writes the windows through [`PutExec::window`] in order (D9-4h, [`ingest_body`]);
//! 3. `StreamEnd`, then the lb's `FinalValidationPermit`, re-run over a fresh view of the PUT's scope
//!    ([`PutExec::permit_over_reads`]) and published to the metadata store through [`MdPublisher`].
//!
//! The loop sends the returned `Completed`, or an `ErrorStatus` built from the [`PutFailure`].
//!
//! Pilot deviations, agreed with nv-stx5 (the loop) and nv-stx8 (the lb) on 6 November 2026:
//! - the payload rides inline in `WindowPosted.window` (at most [`MAX_WINDOW`] bytes), not on a SEAM-09 payload
//!   channel;
//! - the loop passes `AuditEvidence { required: false }`; a PUT publication replaces it with the T1 `AuditRef` of the
//!   `audit.required` outbox event its own transaction wrote (WP-D0-11 (e) slice 1); a one-sync PUT answered before
//!   its publication (option (A), OBJECT_META on) replaces it with a T1 *carried* `AuditRef` (commit, event, partition;
//!   S6.20 E3b-2), built only after the fdatasync of the carrier record that holds the event's `MetaAudit` and resolved
//!   at read time through the commit's PublicationMarker; the bench ceiling (no carrier record) keeps it; an
//!   UploadPart keeps it;
//! - [`MdPublisher::reconcile`] settles an ambiguous publication by its `CommitId` within the request deadline (D9
//!   S1.13, object-io `reconcile`); only a store that stays unavailable to the deadline leaves `IO_COMMIT_AMBIGUOUS`.
//!
//! PILOT multipart (S1): an admitted UploadPart runs this same loop. `PutExec` holds the part's binding, checks that the
//! permit names the part, and commits through [`MdPublisher`]'s `commit_part` instead of publishing; its `Completed`
//! is `PartStaged`. An ambiguous part commit is not reconciled either (unresolved `IO_COMMIT_AMBIGUOUS`).

use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_cp_019_tikv_metadata::lb_adapter::{GuardStandIns, PolicyStateStore};
use nv_stx_encoded_store::store::{EncodedStore, SegmentRef, StoreScope};
use nv_stx_errors::{ErrorCode, NvStxError, dm, err, io};
// the hardware CRC32C (crc-fast) on every PUT window; the byte-table one in nv-stx-metadata is for value bytes only
use nv_stx_format::crc32c::crc32c;
use nv_stx_kernel::resources::admission::QuotaCommit;
use nv_stx_kernel::resources::admission::QuotaMode;
use nv_stx_kms_client::KeyProviderHandle;
use nv_stx_metadata::authority::{MetadataAuthority, MetadataScope, ScopePurpose};
use nv_stx_object_io::pipeline::dedup::{
    self, Fingerprint, MdReuse, RecordFingerprinter, ReuseLookup,
};
use nv_stx_object_io::pipeline::engine::{EngineLimits, PutRequest};
use nv_stx_object_io::pipeline::export::StageSource;
use nv_stx_object_io::pipeline::multipart::{self, PartCommitRequest, PartOutcome};
use nv_stx_object_io::pipeline::publication::{self, PublishOutcome, PublishRequest};
use nv_stx_object_io::pipeline::quota::{self, ReleaseRequest, Released, ReserveRequest};
use nv_stx_object_io::pipeline::reclaim::LiveLeases;
use nv_stx_object_io::pipeline::reconcile::{self, CommitTarget, Resolution};
use nv_stx_rpc::exec::server::Timeouts;
use nv_stx_rpc::proto;
use nv_stx_rpc::proto::exec as px;
use nv_stx_rpc::proto::exec::stream_event::Event;
use nv_stx_rpc::status::RpcStatus;
use nv_stx_telemetry::explain::{QuotaOutcome, SpanAttr};
use nv_stx_telemetry::stage::{Stage, StageMeter};
use nv_stx_types::context::{AdmissionRef, EncryptionSummary, RequestContext};
use nv_stx_types::id::{BucketId, CommitId, IdEntropy, RecordId, StagingLeaseId};

use super::audit_sealer::AuditSealer;
use super::bed_authority::ExecReads;
use super::committed_feed::CommittedFeed;
use super::entropy::OsEntropy;
use super::failpoint::{self, Failpoints, W6};
use super::index_feed::IndexFeed;
use super::phase_point::PhaseSet;
use super::put::{Outcome, Publish, PutAnswer, PutExec, PutRefused, Reconciled};
use super::quota_cache::QuotaCeilingCache;
use super::reclaim::Reclaimer;
use super::{Admitted, ExecSession};
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_kernel::resources::metering::Metering;
use nv_stx_topology::layout::{BodyClass, Case};
use nv_stx_types::id::OutboxEventKind;

/// The window grants outstanding at any time: the lb posts only on a sequence number it holds.
pub(crate) const CREDITS: u32 = 4;
/// The largest inline window the pilot accepts: a 64 KiB frame body less its envelope (agreed with the lb).
pub(crate) const MAX_WINDOW: usize = 61_440;
/// The `payload_bind` token's lifetime; the pilot opens no payload channel, so the token is never presented.
const PAYLOAD_TOKEN_TTL_MS: u32 = 10_000;

/// WP-D0-11 PR-2a: the PUT arm's stage meters (SEAM-18 §3.12.1, `Dir::Write`), exported with the read path's to the
/// storage spool. `Stage::Stage`: each window the ingest thread wrote durably, its bytes and its write time.
/// `Stage::Publish`: each completed PUT, its body bytes and the time from the permit to `Completed`.
#[derive(Clone, Debug, Default)]
pub(crate) struct PutMeters {
    pub(crate) stage: Arc<StageMeter>,
    pub(crate) publish: Arc<StageMeter>,
}

impl PutMeters {
    /// The two meters as exporter sources, each with concurrency 1 (one ingest thread and one permit per PUT; a
    /// line's busy time then sums over the PUTs the interval served).
    pub(crate) fn sources(&self) -> [StageSource; 2] {
        [
            StageSource {
                stage: Stage::Stage,
                concurrency: NonZeroU32::MIN,
                meter: Arc::clone(&self.stage),
            },
            StageSource {
                stage: Stage::Publish,
                concurrency: NonZeroU32::MIN,
                meter: Arc::clone(&self.publish),
            },
        ]
    }
}

/// The Dispatch stream's events, as the loop carries them.
pub(crate) trait StreamIo {
    /// The next `EVENT` frame of this stream. `Err` when the stream or the session ended (a `CANCEL`, a lost peer).
    fn recv_event(&mut self) -> Result<px::StreamEvent, StreamClosed>;
    /// S6.27 (`put_zero_copy`): [`StreamIo::recv_event`] with a `WindowPosted`'s window as a `Bytes` slice of the frame
    /// it arrived in. The session's stream receives such a frame into a buffer of its own and decodes the window as a
    /// slice of it, with no copy; the default (test doubles) converts `recv_event`'s event (its window's `Vec` becomes
    /// the `Bytes`, also uncopied). The event is the same either way.
    fn recv_event_shared(&mut self) -> Result<px::StreamEventShared, StreamClosed> {
        self.recv_event().map(px::StreamEventShared::from)
    }
    /// Sends one `EVENT` frame; `false` when the session is gone.
    fn send_event(&mut self, ev: px::StreamEvent) -> bool;
    /// Sends one GET `WindowPosted` frame whose `window` is `window` (`len` is its length). The session's stream sends
    /// the bytes from `window` itself, with no copy; the default (test doubles) builds the event and calls
    /// [`StreamIo::send_event`]. The frame's bytes are the same either way.
    fn send_window(&mut self, seq: u32, logical_offset: u64, window: &[u8], crc32c: u32) -> bool {
        self.send_event(px::StreamEvent {
            event: Some(px::stream_event::Event::WindowPosted(px::WindowPosted {
                seq,
                logical_offset,
                len: u32::try_from(window.len()).unwrap_or(u32::MAX),
                window: window.to_vec(),
                crc32c,
            })),
        })
    }
    /// `true` when this stream's last failed send failed for want of memory (`ENOBUFS`, `ENOMEM`, retried for a bounded
    /// time first), not because the session is gone: the GET answers a retryable overload instead of a lost transport.
    /// The default (test doubles): never.
    fn send_failed_short(&self) -> bool {
        false
    }
    /// (D36 (c)) The sequences of the PUT windows this stream has already read and holds for [`StreamIo::recv_event`]:
    /// before `Accepted`, the early windows the session read meanwhile. The default (test doubles) holds none.
    fn held_windows(&self) -> Vec<u32> {
        Vec::new()
    }
    /// (operator q44 R-E) The session's bound GET relay pool, if any. The default (test doubles) has none.
    fn relay(&self) -> Option<&nv_stx_transport::local_ipc::relay::RelayPool> {
        None
    }
    /// (R-E read-into-slot) The kernel pool over the session's relay slots (one ledger per session, SEAM-09
    /// INV-TR-05), if the pool was bound and its ledger built. The default (test doubles) has none.
    fn relay_slots(&self) -> Option<nv_stx_kernel::resources::buffers::HostPool> {
        None
    }
    /// The next `EVENT` frame of this stream if one has arrived, without waiting: `Ok(None)` when none is ready. The
    /// default (test doubles) has none ready.
    fn try_recv_event(&mut self) -> Result<Option<px::StreamEvent>, StreamClosed> {
        Ok(None)
    }
    /// The most payload bytes one GET `WindowPosted` frame of this stream can carry (the session's frame bound and the
    /// socket's packet cap, less the frame header and the event's own fields). The default (test doubles) is the 64 KiB
    /// frame's [`super::serve::WINDOW_BYTES`].
    fn max_window(&self) -> usize {
        super::serve::WINDOW_BYTES
    }
    /// Serves the session for about `slice` while an operation runs off this thread: the timer runs and every frame
    /// that arrives is fed to the machine, so a PING is answered (SEAM-08 §3.6 rule 10) and the peer's liveness never
    /// closes a session whose worker is still busy. An `EVENT` of this stream is kept for [`StreamIo::recv_event`].
    /// `Err` when the stream or the session ended. The default (test doubles, which have no session) does nothing.
    fn keepalive(&mut self, slice: std::time::Duration) -> Result<(), StreamClosed> {
        let _ = slice;
        Ok(())
    }
}

/// The stream ended before the PUT did.
#[derive(Debug)]
pub(crate) struct StreamClosed;

/// A PUT that ended without `Completed`: the loop's `ErrorStatus` is built from both fields.
#[derive(Debug)]
pub(crate) struct PutFailure {
    /// The SEAM-08 status.
    pub(crate) status: RpcStatus,
    /// The SEAM-20 error.
    pub(crate) error: NvStxError,
}

impl From<PutRefused> for PutFailure {
    fn from(r: PutRefused) -> Self {
        Self {
            status: r.status,
            error: r.error,
        }
    }
}

/// A silent `ERR_INTERNAL` of the PUT path (an event or metering ID not minted, a bench publish not served), named by
/// its raise site (s629rf3 attempt 3: 3-server PUTs refused at Publish with a plain ERR_INTERNAL and no cause logged).
/// Source location only, never a key, bucket or request byte (SEAM-18 INV-TEL-10).
#[track_caller]
fn raised_internal() -> NvStxError {
    let at = core::panic::Location::caller();
    tracing::warn!(
        at.file = at.file(),
        at.line = at.line(),
        "exec put: an internal refusal raised"
    );
    NvStxError::builder(err::ERR_INTERNAL).build()
}

fn failure(status: RpcStatus, code: ErrorCode) -> PutFailure {
    PutFailure {
        status,
        error: NvStxError::builder(code).build(),
    }
}

/// The sealer step of an ordered (one-sync) Complete's publication `out` of `req`: committed, its outbox events (a
/// superseded version's `gc.handoff` and, when an ID was drawn, the `object.committed` event) count in the namespace's
/// T1 reserve now, in the object's partition, and the partition is queued for sealing (`serve::complete_committed`,
/// the two-sync Complete's own step); failed, the namespace turns Unknown until its next load
/// (`serve::complete_failed`: a failure that names a reconcile may have committed).
pub(crate) fn complete_ordered_to_sealer(
    sealer: &AuditSealer,
    req: &multipart::OrderedComplete<'_>,
    out: &Result<(multipart::CompleteFate, bool), NvStxError>,
) {
    match out {
        Ok(_) => super::serve::complete_committed(
            sealer,
            req.ctx,
            req.bucket,
            req.key,
            req.committed_event_id.is_some(),
        ),
        Err(e) => super::serve::complete_failed(sealer, req.ctx, req.bucket, e),
    }
}

/// [`Publish`] over a `MetadataAuthority`: SEAM-05 W6-W7 through object-io's `publish`, the rows the GET engine and
/// the lb's `ResolveRead` read. With a [`Reclaimer`] and the request's capability, a committed unversioned overwrite
/// hands the version it took out of the head to CP-017 after the commit (WP-D0-13 task 6; no read is added to the
/// commit transaction, and a crash before the handoff leaves that version's records `Protected`, the named residual).
/// With [`Failpoints`], a key armed at a W6 failpoint leaves its commit undetermined, and one armed at a write-phase
/// point (W1..W5, S5.9 task 7) is refused at that phase ([`Publish::phase_points`]) (bed evidence only). With an
/// [`AuditSealer`], a committed publication queues the outbox partition of its T1 event for sealing (WP-D0-11 (e)
/// slice 2c-2; nothing is added to the commit). With a [`CommittedFeed`] (WP-D1-07 task 5 slice 2), the publication
/// also writes its `object.committed` outbox event (one more key in the same emit), and its partition is queued for
/// delivery after the commit. With an [`IndexFeed`] (S4.2 slice (d)), the publication writes the same one event
/// (whichever consumer is present), and its partition is queued for the content-type index after the commit. With
/// [`Metering::Enabled`] (S6.25 item 1(b), `[billing] metering_enabled`), every publication through it (two-sync, and
/// through [`MdBackground`] the one-sync background publication and the start's replay) writes the version's
/// `metering.evidence` event in its own transaction, its ID drawn here.
pub(crate) struct MdPublisher<'a, Md>(
    pub(crate) &'a Md,
    pub(crate) Option<(&'a Reclaimer, [u8; 16])>,
    pub(crate) Option<&'a Failpoints>,
    pub(crate) Option<&'a AuditSealer>,
    pub(crate) Option<&'a CommittedFeed>,
    pub(crate) Option<&'a IndexFeed>,
    pub(crate) Metering,
);

/// The node's metering switch at start (S6.25 item 1(b); SEAM-25 owner ruling STOP-4, nv-stx3, 9 November 2026): the
/// key `[billing] metering_enabled`, read by every `data-path` build since S4.19 (absent: on in a product build
/// since S4.20, off in a bed build). On, one WARN: the evidence is development-only. The mandatory `cp023.metering`
/// consumer is registered at start ([`super::metering_consumer`]; both starts) and holds the retention trim at its first
/// unread evidence, so the evidence is retained until its reader, CP-023's intake, reads and acks it; the trim then
/// releases what the consumer acked. Only a PUT writes evidence, so levels drift.
pub(crate) fn metering_at_start(enabled: bool) -> Metering {
    if !enabled {
        return Metering::Disabled;
    }
    tracing::warn!(
        key = crate::config::METERING_ENABLED_KEY,
        consumer = super::metering_consumer::CONSUMER,
        reader = "none",
        "METERING: each PUT publication writes a metering.evidence outbox event, retained for the registered \
         cp023.metering consumer until CP-023's intake reads it; that intake does not run yet, so it is \
         DEVELOPMENT-ONLY evidence (PUT only: levels drift), never billing input"
    );
    Metering::Enabled
}

/// (S4.19 PR-A) Whether the node's metering switch `m` is on: the `metered` flag storage hands a DELETE, a multipart
/// Complete and a CreateBucket (an unlimited bucket's usage is counted, and a new bucket's coverage recorded, only
/// then; XO ruling Q1). Kept here so `serve.rs` names no `Metering` constant (its host-wiring guard).
pub(crate) fn metered(m: Metering) -> bool {
    m == Metering::Enabled
}

impl<Md: MetadataAuthority> MdPublisher<'_, Md> {
    /// [`Publish::publish`], within `deadline` when given, else within `req.ctx`'s.
    async fn publish_within(
        &self,
        req: &PublishRequest<'_>,
        deadline: Option<nv_stx_errors::Deadline>,
    ) -> Result<PublishOutcome, NvStxError> {
        let fp = self
            .2
            .and_then(|f| f.at(req.ctx, req.put.bucket, &req.put.key));
        if let Some(p @ W6::BeforeCommit) = fp {
            return Err(failpoint::ambiguous(p, req.commit_id));
        }
        // WP-D1-07 task 5 slice 2: with a feed, the version's object.committed event commits with it (its ID drawn
        // here, before the transaction; no ID refuses the PUT rather than publish it without its event). S4.2 (d): the
        // content-type index consumes the same event, so an enabled index also names it
        let with_event;
        let minted = self
            .4
            .map(CommittedFeed::event_id)
            .or_else(|| self.5.map(IndexFeed::event_id));
        let req = match minted {
            Some(id) => {
                let Some(id) = id else {
                    return Err(raised_internal());
                };
                with_event = PublishRequest {
                    committed_event_id: Some(id),
                    ..req.clone()
                };
                &with_event
            }
            None => req,
        };
        // S6.25 item 1(b): with metering on, the version's metering.evidence event commits with it, its ID drawn here
        // (the storage kernel's, SEAM-02 0x0022); no ID refuses the PUT rather than publish it unmetered
        let metered;
        let req = match self.6 {
            Metering::Enabled => {
                let id = ids::mint::<Storage, OutboxEventKind>(&mut OsEntropy::new())
                    .map_err(|_| raised_internal())?;
                metered = PublishRequest {
                    metering_event_id: Some(id),
                    ..req.clone()
                };
                &metered
            }
            Metering::Disabled => req,
        };
        let t = super::spans::Timer::start();
        // S6.25 item 1(b): both entries carry the node's metering switch, so a one-sync PUT's renewed-deadline
        // publication writes the same metering.evidence event as a two-sync PUT's
        let out = match deadline {
            None => publication::publish_metered(self.0, req, self.6).await,
            // SEAM-03 INV-MD-02: the PUT's kernel-minted scope, only the deadline renewed (option (A): it has answered)
            Some(d) => {
                let scope = nv_stx_metadata::authority::MetadataScope::for_maintenance(req.ctx, d);
                publication::publish_metered_in(self.0, &scope, req, self.6).await
            }
        }
        .map(|(outcome, _evidence)| outcome);
        // S3.7: the committed version, the join to its object.committed deliveries, and (WP-D2-07 task 1) the outbox
        // events its commit emitted; a failed publication names the version only
        let version = *req.put.generation.as_bytes();
        t.end_with(
            "cp019.publish",
            out.is_ok(),
            Some(
                out.as_ref()
                    .map_or(SpanAttr::VersionGeneration(version), |o| {
                        SpanAttr::Published {
                            version,
                            outbox_events: o.outbox_events,
                        }
                    }),
            ),
        );
        if let (Some(sealer), Err(e)) = (self.3, &out) {
            sealer.publish_failed(req.ctx, req.put.bucket, e);
        }
        if let (Some(feed), Err(e)) = (self.4, &out) {
            feed.publish_failed(req.ctx, req.put.bucket, e);
        }
        if let (Some(index), Err(e)) = (self.5, &out) {
            index.publish_failed(req.ctx, req.put.bucket, e);
        }
        let out = out?;
        if let (Some(feed), Some(at)) = (self.4, out.audit) {
            // the event is in the audit event's partition; queued before the W6 failpoint, as a lost reply still
            // committed it
            feed.committed(req.ctx, req.put.bucket, at.partition);
        }
        if let (Some(index), Some(at)) = (self.5, out.audit) {
            index.committed(req.ctx, req.put.bucket, at.partition);
        }
        if let Some(p @ W6::AfterCommitBeforeReply) = fp {
            return Err(failpoint::ambiguous(p, req.commit_id));
        }
        if let (Some(sealer), Some(at)) = (self.3, out.audit) {
            sealer.committed(req.ctx, req.put.bucket, at.partition);
        }
        // WP-D0-13 task 6: an overwrite's handoff committed with it (its gc.handoff event); the namespace is noted so
        // CP-017's consumer reads it
        if let Some((reclaimer, cap)) = self.1 {
            reclaimer.note(req.ctx, cap);
        }
        Ok(out)
    }

    /// S6.28 L1: [`Self::publish_within`] of every request in `reqs` in ONE transaction under the first one's scope,
    /// within `deadline`: the same outbox events (each member's IDs drawn here), and on a commit the same per-member
    /// notes (feed, index, sealer, CP-017). Never with W6 failpoints armed (bed evidence publishes each PUT alone), nor
    /// for members whose contexts give another scope (INV-MD-04): those answer `Failed`, so each publishes alone.
    #[cfg(feature = "data-path")]
    async fn publish_group_within(
        &self,
        reqs: &[PublishRequest<'_>],
        deadline: nv_stx_errors::Deadline,
    ) -> publication::GroupOutcome {
        use nv_stx_metadata::authority::MetadataScope;
        use publication::GroupOutcome;
        let disabled =
            || GroupOutcome::Failed(NvStxError::builder(err::ERR_FEATURE_DISABLED).build());
        let internal = || GroupOutcome::Failed(raised_internal());
        let Some(first) = reqs.first() else {
            return internal();
        };
        if self.2.is_some() {
            return disabled();
        }
        // SEAM-03 INV-MD-02: the first PUT's kernel-minted scope, only the deadline renewed; INV-MD-04: every member's
        // context gives the same scope, or the group is not published together
        let scope = MetadataScope::for_maintenance(first.ctx, deadline);
        if !reqs
            .iter()
            .all(|r| MetadataScope::for_maintenance(r.ctx, deadline).same_authority(&scope))
        {
            return disabled();
        }
        // as `publish_within`: each member's object.committed and metering.evidence event IDs, drawn before the
        // transaction; a missing one gives the group back
        let mut owned = Vec::with_capacity(reqs.len());
        for r in reqs {
            let mut r = r.clone();
            if let Some(id) = self
                .4
                .map(CommittedFeed::event_id)
                .or_else(|| self.5.map(IndexFeed::event_id))
            {
                let Some(id) = id else {
                    return internal();
                };
                r.committed_event_id = Some(id);
            }
            if self.6 == Metering::Enabled {
                let Ok(id) = ids::mint::<Storage, OutboxEventKind>(&mut OsEntropy::new()) else {
                    return internal();
                };
                r.metering_event_id = Some(id);
            }
            owned.push(r);
        }
        let t = super::spans::Timer::start();
        let out = publication::publish_group_in(self.0, &scope, &owned, self.6).await;
        t.end(
            "cp019.publish_group",
            matches!(out, GroupOutcome::Committed(_)),
        );
        match &out {
            GroupOutcome::Committed(outs) => {
                for (r, o) in owned.iter().zip(outs) {
                    if let (Some(feed), Some(at)) = (self.4, o.audit) {
                        feed.committed(r.ctx, r.put.bucket, at.partition);
                    }
                    if let (Some(index), Some(at)) = (self.5, o.audit) {
                        index.committed(r.ctx, r.put.bucket, at.partition);
                    }
                    if let (Some(sealer), Some(at)) = (self.3, o.audit) {
                        sealer.committed(r.ctx, r.put.bucket, at.partition);
                    }
                    if let Some((reclaimer, cap)) = self.1 {
                        reclaimer.note(r.ctx, cap);
                    }
                }
            }
            // an outcome that may have committed: every member's partition is noted as `publish_within` notes one
            GroupOutcome::Failed(e) => {
                for r in &owned {
                    if let Some(sealer) = self.3 {
                        sealer.publish_failed(r.ctx, r.put.bucket, e);
                    }
                    if let Some(feed) = self.4 {
                        feed.publish_failed(r.ctx, r.put.bucket, e);
                    }
                    if let Some(index) = self.5 {
                        index.publish_failed(r.ctx, r.put.bucket, e);
                    }
                }
            }
            // nothing committed; the refused member publishes alone, through `publish_within`
            GroupOutcome::Member(..) => {}
        }
        out
    }
}

impl<Md: MetadataAuthority> MdPublisher<'_, Md> {
    /// SEAM-05 INV-IO-21: D9 S1.13, the marker under this CommitId settles the outcome (object-io's reconcile); q79 C4:
    /// an answered chained body's withdrawal hands `chunks` to CP-017 in the same transaction.
    async fn settle(
        &self,
        ctx: &RequestContext,
        put: &PutRequest,
        commit_id: CommitId,
        chunks: Option<&nv_stx_object_io::pipeline::gc_handoff::AnsweredChunks>,
    ) -> Result<Reconciled, NvStxError> {
        let target = CommitTarget {
            bucket: put.bucket,
            key: &put.key,
            generation: put.generation,
            chunks,
        };
        Ok(
            match reconcile::reconcile_commit(self.0, ctx, commit_id, &target).await? {
                // commit_ts is not read back (unused by the answer); a version removed since keeps the marker's word
                Resolution::Committed {
                    version, versioned, ..
                } => {
                    let (version_commit, version_seq) = version.unwrap_or((commit_id, 0));
                    // slice 2c-2: the lost answer named no outbox position, so every partition is queued
                    if let Some(sealer) = self.3 {
                        sealer.committed_somewhere(ctx, put.bucket);
                    }
                    if let Some(feed) = self.4 {
                        feed.committed_somewhere(ctx, put.bucket);
                    }
                    if let Some(index) = self.5 {
                        index.committed_somewhere(ctx, put.bucket);
                    }
                    // WP-D0-13 task 6: a lost answer loses no handoff (it committed with the overwrite); the namespace
                    // is noted so CP-017's consumer reads it
                    if let Some((reclaimer, cap)) = self.1 {
                        reclaimer.note(ctx, cap);
                    }
                    Reconciled::Committed {
                        version_commit,
                        generation: put.generation,
                        version_seq,
                        commit_ts: 0,
                        versioned,
                    }
                }
                Resolution::Abandoned => Reconciled::Abandoned,
                Resolution::Withdrawn => Reconciled::Withdrawn,
            },
        )
    }
}

impl<Md: MetadataAuthority> Publish for MdPublisher<'_, Md> {
    async fn gate_facts(
        &self,
        ctx: &RequestContext,
        bucket: nv_stx_types::id::BucketId,
    ) -> Result<super::put::GateRead, NvStxError> {
        publication::gate_facts(self.0, ctx, bucket).await
    }

    #[cfg(feature = "provider-cp-011")]
    async fn registration_revision(
        &self,
        ctx: &RequestContext,
        security_domain: nv_stx_types::id::SecurityDomainId,
    ) -> Result<Option<u64>, NvStxError> {
        crate::cp011::registration_revision(self.0, ctx, security_domain).await
    }

    async fn publish(&self, req: &PublishRequest<'_>) -> Result<PublishOutcome, NvStxError> {
        self.publish_within(req, None).await
    }

    fn phase_points(&self, key: &nv_stx_types::name::ObjectKey) -> PhaseSet {
        self.2.map_or(PhaseSet::EMPTY, |f| f.phases(key))
    }

    fn reuse_lookup<'a, St: EncodedStore>(
        &'a self,
        ctx: &RequestContext,
        store: &'a St,
        read: Vec<StoreScope>,
        now_ns: i64,
    ) -> Result<Option<Box<dyn ReuseLookup + 'a>>, NvStxError> {
        // SEAM-03 INV-MD-01: the lookup's scope is the verified context's, never one the PUT names
        let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo)?;
        Ok(Some(Box::new(MdReuse::new(
            self.0,
            scope,
            store,
            read,
            now_ns,
            Box::new(mint_commit),
        ))))
    }

    async fn index_fresh(&self, ctx: &RequestContext, fresh: &[(RecordId, Fingerprint)]) -> usize {
        let (Ok(scope), Some(bucket)) = (
            MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo),
            ctx.bucket(),
        ) else {
            return 0;
        };
        dedup::index_fresh(
            self.0,
            &scope,
            bucket.bucket,
            bucket.encryption.security_domain,
            fresh,
            &mint_commit,
        )
        .await
    }

    async fn commit_part(&self, req: &PartCommitRequest<'_>) -> Result<PartOutcome, NvStxError> {
        let t = super::spans::Timer::start();
        let out = multipart::commit_part(self.0, req).await;
        t.end("cp019.commit_part", out.is_ok());
        out
    }

    async fn quota_reserve(
        &self,
        req: &ReserveRequest<'_>,
    ) -> Result<Option<QuotaCommit>, NvStxError> {
        let t = super::spans::Timer::start();
        let out = quota::reserve(self.0, req).await;
        t.end("cp019.quota_reserve", out.is_ok());
        out
    }

    async fn quota_ceiling(
        &self,
        ctx: &RequestContext,
        bucket: BucketId,
    ) -> Result<Option<u64>, NvStxError> {
        let t = super::spans::Timer::start();
        let out = quota::admitted_local(self.0, ctx, bucket)
            .await
            .map(|q| q.map(|q| q.ceiling));
        t.end("cp019.quota_ceiling", out.is_ok());
        out
    }

    async fn quota_release(&self, req: &ReleaseRequest<'_>) -> Result<Released, NvStxError> {
        let t = super::spans::Timer::start();
        let out = quota::release(self.0, req).await;
        t.end("cp019.quota_release", out.is_ok());
        out
    }

    async fn commit_part_ordered(
        &self,
        req: &PartCommitRequest<'_>,
    ) -> Result<(PartOutcome, multipart::PartFate), NvStxError> {
        let t = super::spans::Timer::start();
        let out = multipart::commit_part_ordered(self.0, req).await;
        t.end("cp019.commit_part", out.is_ok());
        out
    }

    async fn complete_upload_ordered(
        &self,
        req: &multipart::OrderedComplete<'_>,
    ) -> Result<(multipart::CompleteFate, bool), NvStxError> {
        // as `publish`: with a feed or an index, the assembled version's object.committed event commits with it (its ID
        // drawn here; no ID refuses the publication rather than publish it without its event)
        let with_event;
        let minted = self
            .4
            .map(CommittedFeed::event_id)
            .or_else(|| self.5.map(IndexFeed::event_id));
        let req = match minted {
            Some(id) => {
                let Some(id) = id else {
                    return Err(raised_internal());
                };
                with_event = multipart::OrderedComplete {
                    committed_event_id: Some(id),
                    ..*req
                };
                &with_event
            }
            None => req,
        };
        let t = super::spans::Timer::start();
        let out = multipart::complete_upload_ordered(self.0, req).await;
        t.end("cp019.complete_ordered", out.is_ok());
        // S6.20 E3b-3 B8 (nv-stx6's finding): the background publication of a one-sync Complete reports to the sealer
        // as the two-sync Complete does, so its outbox events count in the namespace's T1 reserve and are sealed
        if let Some(sealer) = self.3 {
            complete_ordered_to_sealer(sealer, req, &out);
        }
        // as the two-sync Complete (serve's `complete`): a supersede's gc.handoff may have committed with it, and the
        // assembled version's object.committed event; a failure that may have committed queues its namespace
        let partition =
            nv_stx_object_io::pipeline::committed_event::partition_of(req.bucket, req.key);
        match &out {
            Ok(_) => {
                if let Some((reclaimer, cap)) = self.1 {
                    reclaimer.note(req.ctx, cap);
                }
                if let Some(feed) = self.4 {
                    feed.committed(req.ctx, req.bucket, partition);
                }
                if let Some(index) = self.5 {
                    index.committed(req.ctx, req.bucket, partition);
                }
            }
            Err(e) => {
                if let Some(feed) = self.4 {
                    feed.publish_failed(req.ctx, req.bucket, e);
                }
                if let Some(index) = self.5 {
                    index.publish_failed(req.ctx, req.bucket, e);
                }
            }
        }
        out
    }

    async fn reconcile(
        &self,
        ctx: &RequestContext,
        put: &PutRequest,
        commit_id: CommitId,
    ) -> Result<Reconciled, NvStxError> {
        self.settle(ctx, put, commit_id, None).await
    }
    async fn reconcile_chunked(
        &self,
        ctx: &RequestContext,
        put: &PutRequest,
        commit_id: CommitId,
        chunks: &nv_stx_object_io::pipeline::gc_handoff::AnsweredChunks,
    ) -> Result<Reconciled, NvStxError> {
        self.settle(ctx, put, commit_id, Some(chunks)).await
    }
    async fn marker(
        &self,
        ctx: &RequestContext,
        put: &PutRequest,
        commit_id: CommitId,
    ) -> Result<nv_stx_object_io::pipeline::reconcile::MarkerState, NvStxError> {
        let target = CommitTarget {
            bucket: put.bucket,
            key: &put.key,
            generation: put.generation,
            chunks: None,
        };
        reconcile::marker_state(self.0, ctx, commit_id, &target).await
    }
    #[cfg(feature = "data-path")]
    async fn publish_until(
        &self,
        req: &PublishRequest<'_>,
        deadline: nv_stx_errors::Deadline,
    ) -> Result<PublishOutcome, NvStxError> {
        self.publish_within(req, Some(deadline)).await
    }
    #[cfg(feature = "data-path")]
    async fn marker_until(
        &self,
        ctx: &RequestContext,
        put: &PutRequest,
        commit_id: CommitId,
        deadline: nv_stx_errors::Deadline,
    ) -> Result<nv_stx_object_io::pipeline::reconcile::MarkerState, NvStxError> {
        let target = CommitTarget {
            bucket: put.bucket,
            key: &put.key,
            generation: put.generation,
            chunks: None,
        };
        // SEAM-03 INV-MD-02: the PUT's kernel-minted scope, only the deadline renewed
        let scope = nv_stx_metadata::authority::MetadataScope::for_maintenance(ctx, deadline);
        reconcile::marker_state_in(self.0, &scope, commit_id, &target).await
    }
}

/// BENCH CEILING ONLY, NOT CRASH-SAFE (`super::bench_ack`): the PUT arm's [`MdPublisher`] owned, so an early-answered
/// PUT's publication can run on a thread of its own after the request returned. The same publication, outbox events
/// and CP-017 handoff; no W6 failpoint (bed evidence only, never armed on a bench).
pub(crate) struct MdBackground<A = crate::meta_serve::SharedAuthority> {
    pub(crate) meta: A,
    pub(crate) reclaim: Arc<Reclaimer>,
    pub(crate) cap: [u8; 16],
    pub(crate) sealer: Arc<AuditSealer>,
    pub(crate) feed: Option<Arc<CommittedFeed>>,
    /// S4.2 slice (d): the content-type index feed, as the normal path's publisher carries it, so a background
    /// publication writes the same outbox event and queues the same partition.
    pub(crate) index: Option<Arc<IndexFeed>>,
    /// S6.25 item 1(b): the node's metering switch, as the normal path's publisher carries it, so the one-sync
    /// background publication and the start's replay write the same `metering.evidence` event as a two-sync PUT.
    pub(crate) metering: Metering,
}

/// The metadata authority a [`MdBackground`] publishes through: the node's one `TikvAuthority` in the product; the
/// storage tests' in-memory double in theirs (the background path's metering is tested through the real port).
pub(crate) trait BackgroundAuthority: Send + Sync {
    /// The authority.
    type Md: MetadataAuthority + Sync;
    /// The authority every background publication of this node uses.
    fn authority(&self) -> &Self::Md;
}

impl BackgroundAuthority for crate::meta_serve::SharedAuthority {
    type Md = nv_stx_cp_019_tikv_metadata::authority::TikvAuthority;
    fn authority(&self) -> &Self::Md {
        crate::meta_serve::SharedAuthority::authority(self)
    }
}

impl<A: BackgroundAuthority> MdBackground<A> {
    fn port(&self) -> MdPublisher<'_, A::Md> {
        MdPublisher(
            self.meta.authority(),
            Some((&*self.reclaim, self.cap)),
            None,
            Some(&*self.sealer),
            self.feed.as_deref(),
            self.index.as_deref(),
            self.metering,
        )
    }
}

impl<A: BackgroundAuthority> Publish for MdBackground<A> {
    async fn publish(&self, req: &PublishRequest<'_>) -> Result<PublishOutcome, NvStxError> {
        self.port().publish(req).await
    }

    #[cfg(feature = "provider-cp-011")]
    async fn registration_revision(
        &self,
        ctx: &RequestContext,
        security_domain: nv_stx_types::id::SecurityDomainId,
    ) -> Result<Option<u64>, NvStxError> {
        self.port()
            .registration_revision(ctx, security_domain)
            .await
    }

    async fn quota_reserve(
        &self,
        req: &ReserveRequest<'_>,
    ) -> Result<Option<QuotaCommit>, NvStxError> {
        self.port().quota_reserve(req).await
    }

    fn phase_points(&self, key: &nv_stx_types::name::ObjectKey) -> PhaseSet {
        self.port().phase_points(key)
    }

    async fn quota_ceiling(
        &self,
        ctx: &RequestContext,
        bucket: BucketId,
    ) -> Result<Option<u64>, NvStxError> {
        self.port().quota_ceiling(ctx, bucket).await
    }

    async fn quota_release(&self, req: &ReleaseRequest<'_>) -> Result<Released, NvStxError> {
        self.port().quota_release(req).await
    }

    async fn commit_part_ordered(
        &self,
        req: &PartCommitRequest<'_>,
    ) -> Result<(PartOutcome, multipart::PartFate), NvStxError> {
        self.port().commit_part_ordered(req).await
    }

    async fn complete_upload_ordered(
        &self,
        req: &multipart::OrderedComplete<'_>,
    ) -> Result<(multipart::CompleteFate, bool), NvStxError> {
        self.port().complete_upload_ordered(req).await
    }

    async fn reconcile(
        &self,
        ctx: &RequestContext,
        put: &PutRequest,
        commit_id: CommitId,
    ) -> Result<Reconciled, NvStxError> {
        self.port().reconcile(ctx, put, commit_id).await
    }
    async fn reconcile_chunked(
        &self,
        ctx: &RequestContext,
        put: &PutRequest,
        commit_id: CommitId,
        chunks: &nv_stx_object_io::pipeline::gc_handoff::AnsweredChunks,
    ) -> Result<Reconciled, NvStxError> {
        self.port()
            .reconcile_chunked(ctx, put, commit_id, chunks)
            .await
    }
    async fn marker(
        &self,
        ctx: &RequestContext,
        put: &PutRequest,
        commit_id: CommitId,
    ) -> Result<nv_stx_object_io::pipeline::reconcile::MarkerState, NvStxError> {
        self.port().marker(ctx, put, commit_id).await
    }
    async fn publish_until(
        &self,
        req: &PublishRequest<'_>,
        deadline: nv_stx_errors::Deadline,
    ) -> Result<PublishOutcome, NvStxError> {
        self.port().publish_until(req, deadline).await
    }
    async fn marker_until(
        &self,
        ctx: &RequestContext,
        put: &PutRequest,
        commit_id: CommitId,
        deadline: nv_stx_errors::Deadline,
    ) -> Result<nv_stx_object_io::pipeline::reconcile::MarkerState, NvStxError> {
        self.port()
            .marker_until(ctx, put, commit_id, deadline)
            .await
    }
    #[cfg(feature = "data-path")]
    async fn publish_group_until(
        &self,
        reqs: &[PublishRequest<'_>],
        deadline: nv_stx_errors::Deadline,
    ) -> publication::GroupOutcome {
        self.port().publish_group_within(reqs, deadline).await
    }
}

/// What one PUT needs from the session and the node.
pub(crate) struct PutArgs<'a, St, S, G, Pb> {
    /// The nvrpc/1 session the Dispatch arrived on.
    pub(crate) session: &'a ExecSession,
    /// The Dispatch's admission (with its stage pass).
    pub(crate) admitted: Admitted,
    /// The session peer's HELLO-verified instance: the only issuer a permit may name.
    pub(crate) lb: proto::InstanceRef,
    /// The session peer's HELLO-verified admission, for the permit's fresh view.
    pub(crate) lb_admission: AdmissionRef,
    /// The exec reads: one fresh view per permit, never the admission's.
    pub(crate) reads: &'a ExecReads<S, G>,
    /// The opened pool's store.
    pub(crate) store: &'a St,
    /// The pool's store scope.
    pub(crate) scope: StoreScope,
    /// (SEAM-04 0.14) The kernel's RECLAIM scope over the same allocation, for an abandoned chunked PUT's stream
    /// segments; `None` keeps them for CP-017.
    pub(crate) reclaim: Option<StoreScope>,
    /// S6.27: the stripe over the node's pools (`scope` is its home), set right after the bench hold so a held record
    /// never stripes; `None` writes every record through `store` under `scope`.
    pub(crate) stripe: Option<nv_stx_object_io::pipeline::put::StripePlan<'a>>,
    /// S4.12 slice 1: the node's EC wiring (`ec_layout`), tried before `stripe`; a PUT its stripe applies to is written
    /// as one erasure-coded stripe, and (Rob q125) any other PUT that writes records as `m + 1` copies on its copy
    /// pools, each taking no `stripe`. `None` (the default: no `ec_layout`) changes nothing.
    pub(crate) ec: Option<super::ec::EcWiring<'a>>,
    /// The publication port: in product `MdPublisher` over the metadata store the GET engine reads.
    pub(crate) publisher: &'a Pb,
    /// The runtime the async engine and metadata calls run on.
    pub(crate) rt: &'a tokio::runtime::Handle,
    /// The service's key provider: `Absent` while no key consumer is configured (SEAM-15 §3.9, WP-D0-13 task 7).
    pub(crate) keys: &'a KeyProviderHandle,
    /// The PUT arm's stage meters (WP-D0-11 PR-2a).
    pub(crate) meters: &'a PutMeters,
    /// (WP-D0-13 task 6 PR-2) The leases of the requests in flight: this one holds its own from `accept` until it
    /// returns, so CP-017 never takes its records as orphans; `None` holds nothing (tests without a reclaimer).
    pub(crate) live: Option<&'a LiveLeases>,
    /// The engine's record and inline sizes (`EngineLimits::DEFAULT` in the server; B4's `inline_max` 0 writes every
    /// body as records).
    pub(crate) limits: EngineLimits,
    /// SEAM-21 slice 2 W1: the process's buckets last read as unlimited ([`QuotaCeilingCache`]); W1 consults it first.
    pub(crate) quota_ceilings: &'a QuotaCeilingCache,
    /// BENCH CEILING ONLY, NOT CRASH-SAFE: `Some` only when the start passed `bench_ack::gate`; an eligible PUT is then
    /// answered before its publication ([`bench_permit`]).
    pub(crate) bench: Option<super::bench_ack::BenchPut>,
    /// (P3b-2 S2) The clock of a two-sync PUT's `Last-Modified` with option (A) off: the bed's, or the synced kernel
    /// clock (none: the PUT is refused retryable before its publication).
    pub(crate) stamp: crate::stamp::StampClock,
    /// (D36 (c), feature bit 20) The Dispatch's `early_windows` k: windows 0..k the lb posts before `Accepted`, which
    /// this arm reads only after it (admission and the W1 pin first); 0 for every other Dispatch.
    pub(crate) early_windows: u32,
    /// WP-D2-02 slice 2: the bed's `object.pre-publish` gate, run at W5 on a whole PUT; `None` runs none.
    pub(crate) pre_publish: Option<super::pre_publish::PrePublishGate>,
    /// WP-D2-03 task 3: the bed's `put.inspect` gate, run at W2 on a whole PUT's first window; `None` runs none.
    pub(crate) put_inspect: Option<super::pre_publish::PrePublishGate>,
    /// WP-D2-03 task 3: the bed's `multipart.part-ready` gate, run on an UploadPart before its commit; `None` runs none.
    pub(crate) part_ready: Option<super::pre_publish::PrePublishGate>,
    /// S3.3 G6: a whole PUT's required earlier gates (`put.admit`, `put.inspect`) whose receipts its release needs.
    pub(crate) prior: Vec<super::receipts::PriorGate>,
    /// S3.7 task 4b: where a whole PUT's `object.pre-publish` refusal goes as `ext.hook.denied` (the S1 writer); `None`
    /// hands none over. The refusal is the same either way.
    pub(crate) hook_audit: Option<std::sync::Arc<dyn super::hook_denied::DenialSink>>,
    /// S6.27 (`put_zero_copy`, off by default): the body's windows are received as `Bytes` slices of their frames and
    /// handed to the record write as they are ([`ingest_body`]); off, each window is copied into its records as before.
    pub(crate) put_zero_copy: bool,
    /// S4.32 S5: where the W1 pin reads the cluster's bound view (`super::cross_server::W1Source`); `None`, or a source
    /// with no view, takes main's path (as case U and `local-dev` do).
    pub(crate) cross_server: Option<&'a dyn super::cross_server::W1Source>,
    /// S4.9 slice 1: what a dedup bucket's PUT fingerprints and reads candidates with ([`DedupArgs`]); the default holds
    /// nothing, and a dedup PUT is then refused before any byte.
    pub(crate) dedup: DedupArgs,
}

/// S4.9 slice 1: a dedup bucket's PUT inputs from the host: the node's keyed fingerprinter (`None` without a data-KMS
/// or without CP-009 linked) and the node's READ scopes of the namespace, through which reuse reads a candidate's bytes
/// (empty for a PUT into any other bucket: nothing is read).
#[derive(Clone, Default)]
pub(crate) struct DedupArgs {
    pub(crate) fingerprinter: Option<Arc<dyn RecordFingerprinter>>,
    pub(crate) read: Vec<StoreScope>,
}

impl core::fmt::Debug for DedupArgs {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DedupArgs")
            .field("fingerprinter", &self.fingerprinter.is_some())
            .field("read", &self.read.len())
            .finish()
    }
}

/// S4.9 slice 1: a fresh CommitId for a reuse pin's or an index append's standalone marker (the kernel's mint over the
/// OS CSPRNG, as every storage CommitId).
fn mint_commit() -> Result<CommitId, NvStxError> {
    ids::mint::<Storage, nv_stx_types::id::CommitKind>(&mut OsEntropy::new())
        .map_err(NvStxError::from)
}

/// S4.9 slice 1: whether `ctx`'s bucket selects deduplication.
pub(crate) fn selects_dedup(ctx: &RequestContext) -> bool {
    ctx.bucket()
        .is_some_and(|b| !matches!(b.deduplication, nv_stx_types::profile::Selection::None))
}

/// S4.9 slice 1 (SEAM-05 INV-IO-09; SEAM-16 INV-EXT-39): whether a PUT into `ctx`'s bucket deduplicates. `Ok(false)`
/// for a bucket that selects no dedup (no fingerprint, no key call). With CP-009 linked, `Ok(true)` for a whole,
/// unencrypted, uncompressed PUT on a node with no EC layout into a bucket selecting the built-in CP-009 release and
/// chunking, with a fingerprinter (`keyed`); another selection, with encryption or compression, a `part` or an
/// `ec_layout` refused `ERR_UNSUPPORTED`; no fingerprinter (no data-KMS) refused `ERR_FEATURE_NOT_INSTALLED`. A build
/// without CP-009 refuses every dedup PUT `ERR_FEATURE_NOT_INSTALLED`. Every refusal comes before any key call or
/// byte: never written without its fingerprint.
///
/// # Errors
/// The refusal's code.
fn dedup_applies(
    ctx: &RequestContext,
    part: bool,
    ec_layout: bool,
    keyed: bool,
) -> Result<bool, ErrorCode> {
    if !selects_dedup(ctx) {
        return Ok(false);
    }
    #[cfg(feature = "provider-cp-009")]
    {
        use nv_stx_types::profile::{BUILTIN_CP009_CHUNKING, BUILTIN_CP009_PROVIDER, Selection};
        let Some(bucket) = ctx.bucket() else {
            return Err(err::ERR_CONCEALED_NOT_FOUND);
        };
        let Selection::Selected(sel) = &bucket.deduplication else {
            return Ok(false);
        };
        // SEAM-16 INV-EXT-39: only the linked release and chunking dedup; another is refused, never substituted
        if sel.provider() != &BUILTIN_CP009_PROVIDER || sel.chunking() != BUILTIN_CP009_CHUNKING {
            return Err(err::ERR_UNSUPPORTED);
        }
        // S4.9 slice 1 scope: dedup with encryption or compression, multipart parts and EC layouts are not served
        if !matches!(bucket.encryption.mode, EncryptionSummary::None)
            || !matches!(bucket.compression, Selection::None)
            || part
            || ec_layout
        {
            return Err(err::ERR_UNSUPPORTED);
        }
        // SEAM-15 INV-KEY-03: no fingerprint key provider is an explicit refusal, never an unkeyed fingerprint
        if !keyed {
            return Err(err::ERR_FEATURE_NOT_INSTALLED);
        }
        Ok(true)
    }
    #[cfg(not(feature = "provider-cp-009"))]
    {
        let _ = (part, ec_layout, keyed);
        Err(err::ERR_FEATURE_NOT_INSTALLED)
    }
}

/// S4.9 slice 1: the dedup session inputs of a PUT into `ctx`'s bucket ([`dedup_applies`]): `None` without dedup;
/// the fingerprinter and the reuse lookup over `publisher`'s metadata store, `store` and the node's READ scopes, or a
/// port with no metadata store refused `ERR_FEATURE_NOT_INSTALLED`.
///
/// # Errors
/// The refusal's code.
fn dedup_session<'a, St: EncodedStore, Pb: Publish>(
    ctx: &RequestContext,
    part: bool,
    ec_layout: bool,
    args: &DedupArgs,
    publisher: &'a Pb,
    store: &'a St,
) -> Result<Option<super::put::DedupBegin<'a>>, ErrorCode> {
    if !dedup_applies(ctx, part, ec_layout, args.fingerprinter.is_some())? {
        return Ok(None);
    }
    let Some(fingerprinter) = args.fingerprinter.clone() else {
        return Err(err::ERR_FEATURE_NOT_INSTALLED);
    };
    // the Staging pin's created and expiry stamps: the host's wall clock, informational in slice 1 (no sweeper reads
    // them; slice 2's sweeper takes SEAM-06 trusted time)
    let now_ns = super::audit_s1::wall_ns();
    let lookup = publisher
        .reuse_lookup(ctx, store, args.read.clone(), now_ns)
        .map_err(|e| e.code())?
        .ok_or(err::ERR_FEATURE_NOT_INSTALLED)?;
    Ok(Some(super::put::DedupBegin {
        fingerprinter,
        lookup,
    }))
}

fn event(e: Event) -> px::StreamEvent {
    px::StreamEvent { event: Some(e) }
}

/// S4.8 task 3 (SEAM-05 INV-IO-09; SEAM-16 owner condition (b)): the record codec of a PUT into `ctx`'s bucket. `None`
/// for a bucket that selects no compression (the raw path, default off). With CP-010 linked (an rlib until OD-EXT-03),
/// the codec of a whole PUT into a bucket selecting the built-in release and codec, every other case (another codec or
/// release, with encryption, a `part`, an `ec_layout`) refused `ERR_UNSUPPORTED`; without it every compressed bucket's
/// PUT is refused `ERR_FEATURE_NOT_INSTALLED`. Either refusal comes before any key call or byte: never written raw.
///
/// # Errors
/// The refusal's code.
fn compression_codec(
    ctx: &RequestContext,
    part: bool,
    ec_layout: bool,
) -> Result<Option<Arc<dyn nv_stx_object_io::pipeline::codec::RecordCodec>>, ErrorCode> {
    let compressed = ctx
        .bucket()
        .is_some_and(|b| !matches!(b.compression, nv_stx_types::profile::Selection::None));
    if !compressed {
        return Ok(None);
    }
    #[cfg(feature = "provider-cp-010")]
    return crate::cp010::codec_for(ctx, part, ec_layout).map_err(|e| e.code());
    #[cfg(not(feature = "provider-cp-010"))]
    {
        let _ = (part, ec_layout);
        Err(err::ERR_FEATURE_NOT_INSTALLED)
    }
}

/// Serves one admitted PUT to its end (module doc).
///
/// # Errors
/// A [`PutFailure`] for any refusal, a lost stream or an event out of order; the PUT is then abandoned, or its
/// publication's outcome stays open (`OutcomeUnknown`).
pub(crate) fn route_put<St, S, G, Pb>(
    a: PutArgs<'_, St, S, G, Pb>,
    io: &mut dyn StreamIo,
) -> Result<px::Completed, PutFailure>
where
    St: EncodedStore,
    S: PolicyStateStore,
    G: GuardStandIns,
    Pb: Publish,
{
    route_put_with(a, io, OsEntropy::new())
}

/// [`route_put`] with the stream's ID entropy (a test's fixed sequence).
pub(crate) fn route_put_with<St, S, G, Pb, E>(
    a: PutArgs<'_, St, S, G, Pb>,
    io: &mut dyn StreamIo,
    entropy: E,
) -> Result<px::Completed, PutFailure>
where
    St: EncodedStore,
    S: PolicyStateStore,
    G: GuardStandIns,
    Pb: Publish,
    // the ingest thread draws record IDs (D9-4h)
    E: IdEntropy + Send,
{
    // S4.8 task 3 (SEAM-05 INV-IO-09): a compressed bucket's PUT compresses its records with the linked CP-010 codec;
    // every case it does not serve is refused here, before any key call or byte ([`compression_codec`])
    let codec = compression_codec(
        &a.admitted.ctx,
        matches!(&a.admitted.target, super::AdmittedTarget::Part { .. }),
        a.ec.is_some(),
    )
    .map_err(|c| failure(RpcStatus::Failed, c))?;
    // S4.9 slice 1 (SEAM-05 INV-IO-09): a dedup bucket's PUT fingerprints its records and reuses identical pinned ones;
    // every case it does not serve is refused here, before any key call or byte ([`dedup_session`])
    let dedup = dedup_session(
        &a.admitted.ctx,
        matches!(&a.admitted.target, super::AdmittedTarget::Part { .. }),
        a.ec.is_some(),
        &a.dedup,
        a.publisher,
        a.store,
    )
    .map_err(|c| failure(RpcStatus::Failed, c))?;
    // SEAM-15 INV-KEY-01: a raw bucket makes no key call; a bucket whose profile selects encryption is refused here,
    // before any byte, when no key provider is present: an explicit failure, never a raw write
    let selected = a
        .admitted
        .ctx
        .bucket()
        .is_some_and(|b| !matches!(b.encryption.mode, EncryptionSummary::None));
    // fail closed: any refusal of the key path, whatever its variant, refuses the PUT
    #[cfg(not(feature = "provider-cp-011"))]
    if a.keys.admit(selected).is_err() {
        return Err(failure(RpcStatus::Failed, err::ERR_FEATURE_NOT_INSTALLED));
    }
    // WP-M0-20 4c slice 2b: with CP-011 linked, an encrypted bucket's PUT is sealed record by record; the raw path
    // (`selected` false) builds nothing and makes no key call
    #[cfg(feature = "provider-cp-011")]
    let sealer = if selected {
        let (part, declared_len) = match &a.admitted.target {
            super::AdmittedTarget::Put { declared_len, .. } => (false, *declared_len),
            super::AdmittedTarget::Part { declared_len, .. } => (true, *declared_len),
            _ => return Err(failure(RpcStatus::Failed, err::ERR_INTERNAL)),
        };
        crate::cp011::sealer_for(
            a.keys,
            &a.admitted.ctx,
            part,
            declared_len,
            a.limits.record_size,
        )
        .map_err(|e| failure(RpcStatus::Failed, e.code()))?
    } else {
        None
    };
    // S4.12b C3: whether this PUT seals its records (an encrypted bucket's, with CP-011 linked)
    #[cfg(feature = "provider-cp-011")]
    let sealed = sealer.is_some();
    // (S4.10b2-2) where the sealer leaves a refused IssueDekBatch, and the context its registration is read under
    #[cfg(feature = "provider-cp-011")]
    let refusal = sealer
        .as_ref()
        .map(|s| (s.refusal_note(), Arc::clone(&a.admitted.ctx)));
    #[cfg(not(feature = "provider-cp-011"))]
    let sealed = false;
    let write_scope = a.scope.clone();
    // S4.12 slice 1: a whole-object PUT of n stripes is cut into exactly n x k records (S4.12b A1, `super::ec::limits`;
    // A2: over one page too, published in chunks); Rob q125: any other PUT under the EC layout is written as m + 1
    // copies, or refused with fewer pools
    // S4.12b C2b-2: the stripe descriptor authenticator, injected once the session takes its coded plan; (C3) borrowed
    // here, cloned only for a sealed session
    let descriptor_auth = a.ec.as_ref().and_then(|w| w.auth);
    // S4.32 S5e part 3 (the SEAM-03 owner's ruling of 24 November 2026, option A): the W1 view is read ONCE, here,
    // before the session begins, and the W1 pin below resolves over the SAME view. Under an open EC gate a raw
    // whole-object body above the inline size (never a part, a sealed or a compressed body, nor one on a node with a
    // node-local `ec_layout`) is pre-selected at rotation 0 (the case and its policy depend on the eligible servers
    // only; the rotation orders the fill): an EC layout sizes its records with `ec_limits(len, k)` (`n × k` records),
    // any other body is Uncoded (C3 through the copier). With the gate closed nothing changes (`Coded`, as S5 passed)
    let w1_view = a.cross_server.and_then(|s| s.view());
    let gate_open = a.cross_server.is_some_and(super::cross_server::gate_open);
    let coded_candidate = gate_open
        && a.ec.is_none()
        && !sealed
        && codec.is_none()
        && matches!(&a.admitted.target, super::AdmittedTarget::Put { declared_len, .. } if *declared_len > a.limits.inline_max);
    let mut cluster_k: Option<(Case, u8)> = None;
    let mut put_limits = a.limits;
    if let (true, Some(v), super::AdmittedTarget::Put { declared_len, .. }) =
        (coded_candidate, w1_view.as_ref(), &a.admitted.target)
        && let Ok(pre) = v.resolve_at(0, gate_open, BodyClass::Coded)
        && let Some(k) = super::ec::layout_k(pre.selected())
        && let Ok(l) = nv_stx_object_io::pipeline::ec::ec_limits(*declared_len, k, &a.limits)
    {
        cluster_k = Some((pre.case(), k));
        put_limits = l;
    }
    // a node-local `ec_layout` keeps `Coded` under an open gate, so a cluster EC layout there is refused at the W1 pin
    // (never combined), as a bound copies one is
    let body_class = if gate_open && cluster_k.is_none() && a.ec.is_none() {
        BodyClass::Uncoded
    } else {
        BodyClass::Coded
    };
    let (ec_choice, limits) = super::ec::limits(a.ec, &a.admitted, put_limits);
    let ec_layout = ec_choice.copies.is_some();
    // S4.32 S5 part 2: a bound copies PUT's cross-server copies (its peer drives), declared before the PUT session that
    // borrows them; the W1 pin below sets it
    let cross: Option<super::copier::Prepared<'_>>;
    // S4.32 S5e part 3: an erasure-coded cross-server PUT's stripe (its pieces, coder, stager and W1 facts), declared
    // before the PUT session whose EC plan borrows its stager; the W1 pin below sets it
    let cluster_ec: Option<ClusterEc>;
    let put_ctx = Arc::clone(&a.admitted.ctx);
    let placement_generation = a.admitted.placement;
    let mut put = PutExec::accept_with(
        a.session,
        a.admitted,
        a.store,
        a.scope,
        a.lb,
        Timeouts::default(),
        &limits,
        entropy,
        Instant::now(),
        #[cfg(feature = "provider-cp-011")]
        sealer.map(|s| Box::new(s) as Box<dyn nv_stx_object_io::pipeline::seal::RecordSealer + '_>),
        #[cfg(not(feature = "provider-cp-011"))]
        None,
        codec,
        dedup,
    )?;
    // S5.9 task 7: the SEAM-05 §3.29 write-phase failpoints the bed armed for this key (none on a product host)
    let points = a.publisher.phase_points(put.object_key());
    put.set_phase_points(points);
    // S4.32 S5 (DESIGN §3.6 R1): the W1 pin's cross-server placement, before the W1 reservation, `Accepted` and any byte.
    // A lone server (fewer than 2 eligible bound servers) refuses the PUT: FAILED `IO_ADMISSION_REJECTED` (503 SlowDown)
    // with `retry_after_ms`; writes resume by themselves once a second server is eligible again. No bound view, U and
    // local-dev take main's path unchanged
    let mut copier: Option<(Arc<super::copier::Copier>, super::cross_server::W1View)> = None;
    let placement = match w1_view.as_ref() {
        None => None,
        Some(v) => {
            let r = v.resolve_at(
                super::cross_server::rotation(put.commit_id()),
                gate_open,
                body_class,
            );
            super::cross_server::report_level(&r);
            match r {
                // SEAM-05 INV-IO-17: a bound copies layout is never written as main's one local copy: (S4.32 S5 part 2)
                // it is written through the cross-server copier when the source supplies one; without one it is
                // refused retryable, as R is, never acked on one server
                Ok(p) if p.bound_copies() => match a
                    .cross_server
                    .and_then(|s| s.copier())
                    .filter(|_| super::cross_server::COPIER_ACKS)
                {
                    Some(c) => {
                        copier = Some((c, v.clone()));
                        Some(p)
                    }
                    None => {
                        super::cross_server::copier_missing(&p);
                        return Err(cross_refused());
                    }
                },
                // SEAM-05 INV-IO-17: (S4.32 S5e part 3) an EC placement is written only as the stripe its records were
                // sized for at the pre-selection: another case or k (or none: a body not sized for EC, a node-local
                // `ec_layout`) is refused retryable, never written as main's one local copy
                Ok(p) if p.is_ec() => {
                    let resolved = (p.case(), super::ec::layout_k(p.selected()));
                    match cluster_k {
                        Some((case, k)) if (case, Some(k)) == resolved => Some(p),
                        _ => {
                            tracing::warn!(
                                pre_case = ?cluster_k.map(|(c, _)| c.as_str()),
                                pre_k = ?cluster_k.map(|(_, k)| k),
                                case = resolved.0.as_str(),
                                k = ?resolved.1,
                                "S4.32 S5e: an EC placement with no EC write sized for it (another case or k than the \
                                 pre-selection, or a body not sized for EC); refused retryable before any byte"
                            );
                            return Err(cross_refused());
                        }
                    }
                }
                Ok(p) => Some(p),
                Err(refused) => {
                    // SEAM-05 INV-IO-17: never acked on fewer than two servers, never a silent reduction
                    return Err(PutFailure {
                        status: RpcStatus::Failed,
                        error: NvStxError::builder(io::IO_ADMISSION_REJECTED)
                            .retry_after(refused.retry_after_ms())
                            .build(),
                    });
                }
            }
        }
    };
    // S4.32 S5 part 3 (item 1): a bound write re-reads its bucket's versioning at commit time
    #[cfg(feature = "data-path")]
    put.set_bound_copies(placement.as_ref().is_some_and(|p| p.bound_copies()));
    // S4.32 S5 part 2 (DESIGN §3.5): the copier's slots, each peer slot's node reachable now or re-placed once, before
    // any byte; a slot with no node, a node-local EC layout (never combined with cross-server copies in this slice) or a
    // node without its drives is refused retryable, as a missing copier is
    cross = match (&placement, copier) {
        (Some(p), Some((c, view))) => {
            let Some(stripe) = a
                .stripe
                .as_ref()
                .filter(|_| !ec_layout && ec_choice.coded.is_none())
            else {
                tracing::error!(
                    case = p.case().as_str(),
                    "S4.32 S5: a bound copies PUT on a node without its drive plan, or under a node-local EC layout, \
                     is refused retryable"
                );
                return Err(cross_refused());
            };
            match super::copier::prepare(
                &c,
                p,
                &view,
                &put_ctx,
                put.commit_id(),
                placement_generation,
                stripe.drives,
                &stripe.scopes,
                stripe.start,
            ) {
                Ok(prepared) => Some(prepared),
                Err(e) => {
                    tracing::warn!(
                        case = p.case().as_str(),
                        reason = e.as_str(),
                        "S4.32 S5: a bound copies PUT has no slot set; refused retryable before any byte"
                    );
                    return Err(cross_refused());
                }
            }
        }
        _ => None,
    };
    // S4.32 S5e part 3 (nv-stx7 EC-chain ruling, 24 November 2026): an EC placement's stripe, keyed on the LAYOUT
    // (`exec::ec::cluster_write`): its members placed by the cluster layout (this node's on its own pools, each peer's
    // under its NAMED allocation), staged through the copier's C4 lanes, before any byte. No copier, no drive plan, a
    // node-local EC layout, no parity coder or members outside the layout's caps refuse it retryable, never written
    // as copies or one local copy
    cluster_ec = match (&placement, w1_view.as_ref()) {
        (Some(p), Some(v)) if p.is_ec() => {
            match cluster_ec_for(
                p,
                v,
                a.cross_server,
                a.stripe
                    .as_ref()
                    .filter(|_| !ec_layout && ec_choice.coded.is_none()),
                &put_ctx,
                put.commit_id(),
                placement_generation,
            ) {
                Ok(e) => Some(e),
                Err(why) => {
                    tracing::warn!(
                        case = p.case().as_str(),
                        reason = why,
                        "S4.32 S5e: an EC placement has no stripe to write; refused retryable before any byte"
                    );
                    return Err(cross_refused());
                }
            }
        }
        _ => None,
    };
    // SEAM-21 INV-ADM-01: (W1, R3) the bucket's logical_total_bytes reservation, before Accepted; a refusal is answered
    // FAILED with nothing written. S2.10 c: the whole W1 step is the `kernel.quota.reserve` span, with its outcome
    let w1_timer = super::spans::Timer::start();
    let w1 = quota_w1(
        &mut put,
        a.publisher,
        a.rt,
        a.quota_ceilings,
        Instant::now(),
        #[cfg(feature = "data-path")]
        a.bench.as_ref(),
    );
    w1_timer.end_with(
        "kernel.quota.reserve",
        w1.is_ok(),
        Some(SpanAttr::Quota(quota_outcome(w1.is_ok(), put.quota()))),
    );
    // BENCH ARM (A) 1-sync ONLY: a PUT certain to be eligible holds its one record until after its verdict, when it is
    // written with its OBJECT_META under one fdatasync (before any window, so nothing is written yet). R6: a PUT holding
    // a durable reservation is never eligible, so it never holds its record
    // Rob q125: never under an EC layout, whose PUT is coded or copied (a held record is written on one pool). S4.32 S9:
    // the cluster's protection.ack_mode is read here, at the W1 pin of every PUT; under one-sync-holders a PUT over
    // bound copies with the S6.26 cross-server gate closed holds nothing, so it takes two-sync (an EC one is two-sync
    // under every mode; a single-node or case U PUT keeps q90 one-sync)
    // S4.32 S5: a PUT whose W1 placement is resolved reads its own facts (bound copies, below policy), the facts S6.23
    // slice G reads; the S9 hook for writes over bound copies. S6.23 slice G: past an open gate the placement's holder
    // count and the bucket's versioning (as this process already holds it, no metadata read) decide
    let ack_two_sync = |b: &super::bench_ack::BenchPut| {
        let versioned = b.ack.bucket_versioned(put.read_scope().1);
        match &placement {
            Some(p) => b.ack.ack_mode_two_sync_at(
                ec_layout || p.is_ec(),
                p.bound_copies(),
                p.below_policy(),
                p.one_sync_holders(),
                versioned,
            ),
            None => b.ack.ack_mode_two_sync(ec_layout, versioned),
        }
    };
    // S6.23 slice G decides (and counts) for every W1-admitted PUT, a copied one too
    let g_two_sync = w1.is_ok() && a.bench.as_ref().is_some_and(ack_two_sync);
    // S4.32 S5: a cross-server copied PUT is two-sync: it waits for every slot and never holds a record
    if w1.is_ok()
        && cross.is_none()
        && cluster_ec.is_none()
        && !g_two_sync
        && !ec_layout
        && a.bench.as_ref().is_some_and(|b| b.ack.one_sync())
        && !matches!(
            put.quota(),
            Some(QuotaCommit {
                mode: QuotaMode::Reserved { .. },
                ..
            })
        )
    {
        // q79 slice 3: a body of 2..=16 records holds its last record only with `object_meta_one_sync_multi_record`
        // q79 C4: a body of more than 16 records holds as a chain only with `object_meta_one_sync_chained`
        // S6.21 gap 3d': an UploadPart of 2..=16 records also needs `object_meta_one_sync_multipart_parts` (off by default)
        // S6.21 gap 3e: a whole PutObject with If-None-Match is held only with `object_meta_one_sync_conditional` on a
        // single-holder start (off by default)
        put.set_conditional_one_sync(
            a.bench
                .as_ref()
                .filter(|b| b.ack.conditional_one_sync())
                .map(|b| Arc::clone(&b.ack)),
        );
        put.defer_for_bench(
            a.bench.as_ref().is_some_and(|b| b.ack.multi_record()),
            a.bench.as_ref().is_some_and(|b| b.ack.chained()),
            a.bench.as_ref().is_some_and(|b| b.ack.multipart_parts()),
        );
    }
    // S6.27: a multi-record PUT stripes over the node's pools; a plan the session refuses is answered before any byte
    // (fail closed, never a silent fallback to one pool), its W1 reservation returned below. Only a PUT W1 admitted
    // takes its plan: `set_ec` may wait for gather budget
    let (coded, ec_refused) = match ec_choice
        .coded
        .filter(|_| w1.is_ok())
        .map(|plan| put.set_ec(plan))
    {
        None => (false, None),
        Some(Ok(on)) => {
            if let Some(auth) = descriptor_auth_for(on, sealed, descriptor_auth) {
                put.set_descriptor_auth(auth);
            }
            (on, None)
        }
        Some(Err(e)) => (false, Some(ec_refusal(&e))),
    };
    // Rob q125: a PUT under the EC layout that is not coded and writes any record is written as m + 1 full copies on
    // distinct pools, acknowledged only with every copy durable; with fewer than m + 1 write pools it is refused
    // SlowDown before any byte, never written with fewer copies. Each copy pool's (WRITE, RECLAIM) scopes, for its
    // stream's end
    let mut copy_pools: Vec<(StoreScope, Option<StoreScope>)> = Vec::new();
    let (copied, ec_refused) = match ec_choice
        .copies
        .filter(|_| w1.is_ok() && !coded && ec_refused.is_none())
    {
        None => (false, ec_refused),
        Some(super::ec::Copies::Plan(plan, reclaim)) => {
            let pools: Vec<_> = plan
                .pools
                .iter()
                .skip(1)
                .map(|(_, s)| s.clone())
                .zip(reclaim)
                .collect();
            match put.set_copies(plan) {
                Ok(on) => {
                    if on {
                        copy_pools = pools;
                    }
                    (on, None)
                }
                Err(e) => (false, Some(ec_refusal(&e))),
            }
        }
        Some(super::ec::Copies::TooFewPools) if put.writes_records() => {
            (false, Some(ec_copies_refused()))
        }
        Some(super::ec::Copies::TooFewPools) => (false, None),
    };
    // S4.32 S5 part 2: a bound copies PUT is written as copies on its slots' pools (Rob q125's write path): slot 0 the
    // home pool, a coordinator D2 slot its own named pool, each peer slot the copier's pool for that peer. A body that
    // writes no record (inline or empty) has nothing to copy. The ack waits for every slot (a copied PUT is never
    // answered early), and the W6 re-check holds before the publication
    let (cross_copied, ec_refused) = match cross.as_ref() {
        Some(c) if w1.is_ok() && ec_refused.is_none() => {
            match put.set_copies(nv_stx_object_io::pipeline::ec::CopyPlan {
                drives: &c.drives,
                pools: c.pools.clone(),
            }) {
                Ok(on) => {
                    if on {
                        copy_pools.extend(c.local_extra.iter().cloned().map(|s| (s, None)));
                        let peer = Arc::clone(c.drives.put());
                        let source = a.cross_server;
                        put.set_copies_check(Box::new(move |receipts, copies| {
                            // SEAM-05 INV-IO-17: the copies held, against a snapshot read again; none refuses
                            match peer.w6(source.and_then(|s| s.view()), receipts, copies) {
                                Ok(()) => true,
                                Err(r) => {
                                    tracing::warn!(
                                        reason = r.as_str(),
                                        "S4.32 S5: the W6 re-check refused a copied PUT's copies; nothing is published"
                                    );
                                    false
                                }
                            }
                        }));
                    }
                    (on, None)
                }
                Err(e) => (false, Some(ec_refusal(&e))),
            }
        }
        _ => (false, ec_refused),
    };
    // S4.32 S5e part 3: an EC placement's stripe is written through the session's EC plan over its members (this node's
    // on its own pools, the peers' staged through the copier's C4 lanes); a session that does not take it (`Ok(false)`)
    // is refused retryable, never written plain or as copies. Its W6 step re-checks the stripes' durable pieces against
    // a view read again, runs the stage-pin confirm hook and only then builds field 16 (`exec::ec::w6_pieces`)
    let (cluster_coded, ec_refused) = match (cluster_ec.as_ref(), a.stripe.as_ref()) {
        (Some(e), Some(stripe)) if w1.is_ok() && ec_refused.is_none() => {
            match super::ec::cluster_plan(
                &e.pieces,
                &e.coder,
                stripe.drives,
                &stripe.scopes,
                &e.stager,
                e.topology_generation,
            )
            .map(|plan| put.set_ec(plan))
            {
                Some(Ok(true)) => {
                    let (w1_facts, stager, source) = (e.w1.clone(), &e.stager, a.cross_server);
                    let deadline = put.deadline();
                    put.set_pieces_check(Box::new(move |receipts, rows| {
                        let fresh = source.and_then(|s| s.view());
                        // (S4.32 S5e part 3 stage 2, #4068) the probe runs once, inside what is left of the PUT's
                        // context deadline, which also bounds the commit that follows (PROBE_HOLD 120 s covers both)
                        let confirm = || {
                            let left = deadline
                                .remaining(std::time::Instant::now())
                                .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
                            stager.confirm(left)
                        };
                        match super::ec::w6_pieces(
                            &w1_facts,
                            receipts,
                            rows,
                            fresh.as_ref(),
                            &confirm,
                        ) {
                            Ok(coverage) => Ok(coverage),
                            Err(why) => {
                                tracing::warn!(
                                    reasons = ?why,
                                    "S4.32 S5e: the W6 re-check refused an EC PUT's pieces; nothing is published"
                                );
                                Err(())
                            }
                        }
                    }));
                    (true, None)
                }
                Some(Ok(false)) | None => {
                    tracing::warn!(
                        "S4.32 S5e: the session did not take the EC placement's stripe; refused retryable"
                    );
                    (false, Some(cross_refused()))
                }
                Some(Err(e)) => (false, Some(ec_refusal(&e))),
            }
        }
        (Some(_), _) => (false, ec_refused.or_else(|| w1.is_ok().then(cross_refused))),
        (None, _) => (false, ec_refused),
    };
    if let Some(plan) = a
        .stripe
        .filter(|_| !coded && !copied && !cross_copied && !cluster_coded && ec_refused.is_none())
        && let Err(e) = put.set_stripe(plan)
    {
        tracing::error!(err.code = %e.code(), "exec: a PUT's stripe plan was refused before any byte");
        return Err(failure(RpcStatus::Failed, err::ERR_INTERNAL));
    }
    put.set_pre_publish(a.pre_publish);
    put.set_put_inspect(a.put_inspect);
    put.set_part_ready(a.part_ready);
    put.set_prior_gates(a.prior);
    put.set_hook_audit(a.hook_audit);
    // SEAM-05 INV-IO-23: held before the first record is written (accept writes none) and released only when this
    // request returns, committed (its rows exist) or failed (its records are orphans CP-017 may take after the grace)
    let _live = a.live.map(|l| l.hold(put.staging_lease()));
    let drive = Drive {
        session: a.session,
        reads: a.reads,
        lb_admission: a.lb_admission,
        publisher: a.publisher,
        rt: a.rt,
        meters: a.meters,
        bench: a.bench.as_ref(),
        stamp: a.stamp,
        early: a.early_windows,
        put_zero_copy: a.put_zero_copy,
    };
    let mut out = match (w1, ec_refused) {
        (Ok(()), None) => serve_put(&mut put, &drive, io),
        (Ok(()), Some(f)) => Err(f),
        (Err(r), _) => Err(r.into()),
    };
    // S4.32 S5 part 2: a copied PUT that did not commit abandons every peer stage it holds (never one whose publication's
    // outcome is still open), and a peer copy's failure is answered retryable, never acked with fewer copies
    if let Some(c) = cross.as_ref() {
        let peer = c.drives.put();
        if let Err(f) = &mut out
            && put.outcome() != Outcome::Publishing
            && f.status != RpcStatus::OutcomeUnknown
            && f.error.code() != nv_stx_errors::io::IO_COMMIT_AMBIGUOUS
        {
            peer.abandon_all();
            // SEAM-05 INV-IO-17: the PUT is refused retryable with Retry-After
            if peer.failed() {
                *f = cross_refused();
            }
        }
    }
    // S4.32 S5e part 3: an EC PUT that did not commit abandons every member stage it holds (never one whose
    // publication's outcome is still open), and its refusal is retryable with Retry-After, never an ack
    if let Some(e) = cluster_ec.as_ref()
        && let Err(f) = &mut out
        && put.outcome() != Outcome::Publishing
        && f.status != RpcStatus::OutcomeUnknown
        && f.error.code() != nv_stx_errors::io::IO_COMMIT_AMBIGUOUS
    {
        e.stager.abandon_all(e.budget_ms);
        // SEAM-05 INV-IO-17: the PUT is refused retryable with Retry-After
        if f.error.code() == io::IO_ADMISSION_REJECTED {
            *f = cross_refused();
        }
    }
    // SEAM-21 INV-ADM-09: (R5) a PUT that ended without committing returns its reservation, except one whose
    // publication's outcome is still open (an unresolved IO_COMMIT_AMBIGUOUS): its holder is not fenced
    if let Err(f) = &out
        && put.outcome() != Outcome::Publishing
        && f.status != RpcStatus::OutcomeUnknown
        && f.error.code() != nv_stx_errors::io::IO_COMMIT_AMBIGUOUS
    {
        a.rt.block_on(put.release_quota(a.publisher));
    }
    release_stream(
        &put,
        out.is_ok(),
        a.store,
        &write_scope,
        a.reclaim.as_ref(),
        a.rt,
    );
    release_copy_streams(&put, out.is_ok(), a.store, &copy_pools, a.rt);
    // SEAM-15 INV-KEY-03: (S4.10b2-2; nv-stx7's Q2 (c)) a PUT the KMS refused keys for, in a domain this namespace
    // registered, is logged as an error: the answer is unchanged (failed closed above)
    #[cfg(feature = "provider-cp-011")]
    if let (Err(f), Some((note, ctx))) = (&out, refusal) {
        let refused = note.lock().ok().and_then(|n| *n);
        if let Some(r) = refused {
            let revision =
                a.rt.block_on(a.publisher.registration_revision(&ctx, r.security_domain))
                    .map_err(|e| e.code());
            crate::cp011::report_issue_refusal(&r, ctx.scope(), revision, f.status);
        }
    }
    out
}

/// S4.32 S5 (DESIGN §3.6 R1, §3.5): a bound copies PUT that cannot be written with all its cross-server copies is
/// FAILED `IO_ADMISSION_REJECTED` (the lb's 503 SlowDown) with `retry_after_ms` = `protection.refuse_retry_after_s` ×
/// 1000, never acked with fewer copies.
/// S4.32 S5e part 3: one erasure-coded cross-server PUT's stripe, fixed at its W1 pin: its members, the coder, the C4
/// stager its EC plan borrows, the W1 facts its W6 re-check reads, and its C4 budget for an abandon.
struct ClusterEc {
    pieces: super::peer_client::ec::PiecePlan,
    coder: Arc<dyn nv_stx_object_io::pipeline::ec::ParityCoder>,
    stager: super::peer_client::ec::PeerEcStager<'static>,
    w1: super::ec::EcW1,
    topology_generation: u64,
    budget_ms: u64,
}

/// S4.32 S5e part 3: the [`ClusterEc`] of the EC placement `p` resolved over `v`, or why it cannot be written: no
/// copier (or a product build, `COPIER_ACKS` false), no drive plan (or a node-local EC layout), no parity coder, or
/// members outside the layout's caps or without a NAMED allocation (`exec::ec::cluster_write`).
fn cluster_ec_for(
    p: &super::cross_server::ResolvedPlacement,
    v: &super::cross_server::W1View,
    source: Option<&dyn super::cross_server::W1Source>,
    stripe: Option<&nv_stx_object_io::pipeline::put::StripePlan<'_>>,
    ctx: &Arc<RequestContext>,
    commit: CommitId,
    placement_generation: u64,
) -> Result<ClusterEc, &'static str> {
    use super::ec::ClusterWrite;
    // SEAM-05 INV-IO-17: an EC PUT is acked only through the copier's lanes, where a bound copies one may be
    let Some(copier) = source
        .and_then(|s| s.copier())
        .filter(|_| super::cross_server::COPIER_ACKS)
    else {
        super::cross_server::copier_missing(p);
        return Err("no-copier");
    };
    let stripe = stripe.ok_or("no-drive-plan-or-node-local-ec")?;
    let coder = source.and_then(|s| s.parity_coder());
    let ns = *ctx.scope();
    let alloc_of = |n: &nv_stx_types::id::NodeId,
                    pool: &nv_stx_object_io::pipeline::drive_io::DriveId| {
        if *n == v.coordinator {
            // this node's member: its own WRITE scope's allocation on that pool
            stripe
                .scopes
                .iter()
                .find(|(d, _)| d == pool)
                .map(|(_, s)| s.allocation)
        } else {
            copier.named_allocation(n, pool, &ns)
        }
    };
    let pieces = match super::ec::cluster_write(
        p.selected(),
        coder.as_ref(),
        &v.snapshot,
        &v.eligible,
        v.coordinator,
        &alloc_of,
    ) {
        ClusterWrite::Pieces(pieces) => pieces,
        ClusterWrite::Refused(why) => return Err(why),
        ClusterWrite::NotEc => return Err("not-an-ec-layout"),
    };
    let coder = coder.ok_or("no-parity-coder")?;
    let w1 = super::ec::EcW1::of(p.selected(), &v.snapshot, v.target).ok_or("not-an-ec-layout")?;
    let topology_generation = super::topology_generation().get();
    let stager = super::copier::ec_stager(
        &copier,
        ctx,
        commit,
        placement_generation,
        topology_generation,
        pieces.clone(),
    );
    Ok(ClusterEc {
        pieces,
        coder,
        stager,
        w1,
        topology_generation,
        budget_ms: copier.put_budget_ms(),
    })
}

fn cross_refused() -> PutFailure {
    PutFailure {
        status: RpcStatus::Failed,
        error: NvStxError::builder(io::IO_ADMISSION_REJECTED)
            .retry_after(super::cross_server::REFUSE_RETRY_AFTER_S * 1000)
            .build(),
    }
}

/// S4.12b C3: the stripe-descriptor authenticator a PUT session takes: the host's (`auth`, borrowed from
/// [`super::ec::EcWiring::auth`]) cloned only when the session took its coded plan (`coded`) and seals its records
/// (`sealed`). An unencrypted PUT, coded or not, clones nothing: its descriptors are v1 and never touch it.
pub(crate) fn descriptor_auth_for(
    coded: bool,
    sealed: bool,
    auth: Option<&Arc<dyn nv_stx_object_io::pipeline::stripe_auth::DescriptorAuth>>,
) -> Option<Arc<dyn nv_stx_object_io::pipeline::stripe_auth::DescriptorAuth>> {
    auth.filter(|_| coded && sealed).map(Arc::clone)
}

/// S4.12: the answer to a PUT whose EC plan `PutSession::set_ec` refused, before any byte. SEAM-05 INV-IO-40: no gather
/// budget for the stripe within its bounded wait is FAILED `IO_ADMISSION_REJECTED`, which the lb renders `503 SlowDown`
/// (the PUT is never written plain under the EC layout); any other refusal is a host bug, `ERR_INTERNAL`.
pub(crate) fn ec_refusal(e: &NvStxError) -> PutFailure {
    if e.code() == io::IO_ADMISSION_REJECTED {
        return failure(RpcStatus::Failed, io::IO_ADMISSION_REJECTED);
    }
    tracing::error!(err.code = %e.code(), "exec: a PUT's EC plan was refused before any byte");
    failure(RpcStatus::Failed, err::ERR_INTERNAL)
}

/// The PUTs this process refused for want of `m + 1` write pools under the EC layout.
static TOO_FEW_POOLS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Rob q125: the answer to a PUT under the EC layout that is not coded and writes records, on a node where fewer than
/// `m + 1` pools take its namespace's writes: FAILED `IO_ADMISSION_REJECTED` (S3 `503 SlowDown`) before any byte, never
/// written with fewer copies. Logged as a warning on the first refusal and every 1024th, with the count.
pub(crate) fn ec_copies_refused() -> PutFailure {
    let n = TOO_FEW_POOLS
        .fetch_add(1, core::sync::atomic::Ordering::Relaxed)
        .wrapping_add(1);
    if n == 1 || n.is_multiple_of(1024) {
        tracing::warn!(
            ec.refused_total = n,
            "exec: a PUT under the EC layout has fewer than m + 1 write pools for its copies; refused \
             IO_ADMISSION_REJECTED (SlowDown), never written with fewer copies"
        );
    }
    failure(RpcStatus::Failed, io::IO_ADMISSION_REJECTED)
}

/// The `kernel.quota.reserve` span's outcome (S2.10 c) from W1's result and the decision it left on the PUT: refused,
/// none (an unlimited bucket, or a reserve that answered `None`), a durable reservation, or the one-sync in-process
/// admission.
pub(crate) fn quota_outcome(ok: bool, q: Option<QuotaCommit>) -> QuotaOutcome {
    match (ok, q) {
        (false, _) => QuotaOutcome::Refused,
        (true, None) => QuotaOutcome::Unlimited,
        (
            true,
            Some(QuotaCommit {
                mode: QuotaMode::Reserved { .. },
                ..
            }),
        ) => QuotaOutcome::Reserved,
        (
            true,
            Some(QuotaCommit {
                mode: QuotaMode::AdmittedLocal,
                ..
            }),
        ) => QuotaOutcome::AdmittedLocal,
    }
}

/// SEAM-21 slice 2 W1 (R3, R6) for an accepted PUT. Under an active bench start every W1 of a bucket runs holding the
/// bucket's in-process gate and counts its pending in-process admissions `P`; a one-sync candidate that fits beside
/// them is admitted in process and counted in `P` until its publication ends. Any other PUT takes the durable
/// reservation (and is then never answered early, `PutExec::early_eligible`).
///
/// On both paths, first: a bucket `ceilings` read as unlimited less than `QUOTA_CEILING_TTL` before `now` skips W1
/// with no CP-019 read; any other bucket is probed (read-only, no gate), and only a limited one (or a failed probe)
/// goes on to the reserve, whose own transaction re-reads the ceiling.
pub(crate) fn quota_w1<St: EncodedStore, E: IdEntropy, Pb: Publish>(
    put: &mut PutExec<'_, St, E>,
    publisher: &Pb,
    rt: &tokio::runtime::Handle,
    ceilings: &QuotaCeilingCache,
    now: Instant,
    #[cfg(feature = "data-path")] bench: Option<&super::bench_ack::BenchPut>,
) -> Result<(), PutRefused> {
    reserve_w1(
        put,
        publisher,
        rt,
        ceilings,
        now,
        #[cfg(feature = "data-path")]
        bench,
    )?;
    // io.w1.after_reserve (SEAM-05 §3.29): after the reserve step, taken or skipped (an unlimited bucket, a part); a
    // hit is refused like a W1 refusal, so the caller releases a reservation it took
    put.after_reserve()
}

/// [`quota_w1`]'s reserve step.
fn reserve_w1<St: EncodedStore, E: IdEntropy, Pb: Publish>(
    put: &mut PutExec<'_, St, E>,
    publisher: &Pb,
    rt: &tokio::runtime::Handle,
    ceilings: &QuotaCeilingCache,
    now: Instant,
    #[cfg(feature = "data-path")] bench: Option<&super::bench_ack::BenchPut>,
) -> Result<(), PutRefused> {
    // SEAM-21 INV-ADM-01: (R1/R6, #1743-stack pilot review HIGH 1) the reserve (and, under a bench start, the bucket gate) only for
    // a LIMITED bucket. An unlimited bucket's PUTs never queue behind each other and make no reserve (it would answer
    // `None`). SEAM-21 R2: a limit set after the probe, or less than `QUOTA_CEILING_TTL` before this PUT on another
    // process, does not count this PUT, as for one set between W1 and E8. A probe that fails takes the reserve below,
    // which fails closed.
    if !rt.block_on(put.quota_limited(publisher, ceilings, now)) {
        return Ok(());
    }
    #[cfg(feature = "data-path")]
    if let Some(b) = bench {
        let gate = b.ack.quota_gate(put.read_scope().1);
        let mut pending = gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let q = rt.block_on(put.reserve_quota(publisher, *pending, b.ack.one_sync()))?;
        if matches!(
            q,
            Some(QuotaCommit {
                mode: QuotaMode::AdmittedLocal,
                ..
            })
        ) {
            put.hold_quota(&gate, &mut pending);
        }
        return Ok(());
    }
    rt.block_on(put.reserve_quota(publisher, 0, false))
        .map(|_| ())
}

/// (SEAM-04 0.14 §3.18 "Abandoned stream segments") Ends a chunked PUT's stream: kept when it completed or its
/// publication began, its segments reclaimed under `reclaim` when it was abandoned before. A failed release only logs:
/// the segments stay for CP-017, and the PUT's answer is unchanged.
fn release_stream<St: EncodedStore, E: IdEntropy>(
    put: &PutExec<'_, St, E>,
    completed: bool,
    store: &St,
    write_scope: &StoreScope,
    reclaim: Option<&StoreScope>,
    rt: &tokio::runtime::Handle,
) {
    let Some((stream, segments)) = put.stream_release(completed) else {
        return;
    };
    release_on(store, stream, segments, write_scope, reclaim, rt);
}

/// Rob q125: [`release_stream`] on each copy pool of a PUT written as `m + 1` copies (`copies`: each copy pool's WRITE
/// scope after the home and its RECLAIM scope), with the segments its copies wrote there: each pool's stream is ended,
/// and a PUT abandoned before its publication reclaims them as on its home pool.
fn release_copy_streams<St: EncodedStore, E: IdEntropy>(
    put: &PutExec<'_, St, E>,
    completed: bool,
    store: &St,
    copies: &[(StoreScope, Option<StoreScope>)],
    rt: &tokio::runtime::Handle,
) {
    for (write_scope, reclaim) in copies {
        let Some((stream, segments)) = put.copy_stream_release(completed, write_scope) else {
            return;
        };
        release_on(store, stream, &segments, write_scope, reclaim.as_ref(), rt);
    }
}

/// One pool's stream release: kept (`segments` empty, under `write_scope`) or its segments reclaimed under `reclaim`.
fn release_on<St: EncodedStore>(
    store: &St,
    stream: StagingLeaseId,
    segments: &[SegmentRef],
    write_scope: &StoreScope,
    reclaim: Option<&StoreScope>,
    rt: &tokio::runtime::Handle,
) {
    let scope = if segments.is_empty() {
        write_scope
    } else if let Some(r) = reclaim {
        r
    } else {
        tracing::warn!(
            segments = segments.len(),
            "exec: no RECLAIM scope; an abandoned PUT's stream segments stay for CP-017"
        );
        return;
    };
    let t = super::spans::Timer::start();
    let released = rt.block_on(store.release_stream(scope, stream, segments));
    t.end("cp014.release", released.is_ok());
    match released {
        Ok(()) if !segments.is_empty() => tracing::info!(
            segments = segments.len(),
            "exec: an abandoned PUT's stream segments reclaimed"
        ),
        Ok(()) => {}
        Err(e) => tracing::warn!(
            code = %e.code(),
            segments = segments.len(),
            "exec: a PUT stream's release failed; its segments stay for CP-017"
        ),
    }
}

/// What the event loop reads from the session and the node.
struct Drive<'a, S, G, Pb> {
    session: &'a ExecSession,
    reads: &'a ExecReads<S, G>,
    lb_admission: AdmissionRef,
    publisher: &'a Pb,
    rt: &'a tokio::runtime::Handle,
    meters: &'a PutMeters,
    bench: Option<&'a super::bench_ack::BenchPut>,
    stamp: crate::stamp::StampClock,
    early: u32,
    /// S6.27: [`PutArgs::put_zero_copy`].
    put_zero_copy: bool,
}

/// BENCH CEILING ONLY: what the bench path did with a permit.
enum BenchStep {
    /// Not eligible (or no early place): the normal path serves it, holding the key writer's fence (E3b-2 HIGH fix)
    /// until its commit ends.
    Normal(Option<super::bench_ack::KeyWriterFence>),
    /// The permit arrived after the outcome resolved: nothing to send.
    Ignored,
    /// The PUT's answer.
    Done(Result<px::Completed, PutFailure>),
}

/// S6.20 E3b-3 (review MED-2, false-safe after durability): the answer to `e`, an error of the publication that the
/// Unknown-at-re-check path runs after the carrier's flush. Its OBJECT_META carrier and commit mark are durable then,
/// so the next start's replay may publish the PUT whatever `e` says: the answer's effect is `Unknown`, reconciled by
/// the PUT's `commit_id`. The code is kept when the registry allows `unknown` for it, else it is `IO_COMMIT_AMBIGUOUS`
/// (the registered ambiguous outcome); an error that is already `Unknown` with its reconcile is kept as it is.
pub(crate) fn unknown_after_flush(e: NvStxError, commit_id: CommitId) -> NvStxError {
    use nv_stx_errors::{Effect, ReconcileRef, io, registry};
    if e.effect() == Effect::Unknown && e.reconcile().is_some() {
        return e;
    }
    let entry = registry::lookup(e.code()).filter(|c| c.allows_effect(Effect::Unknown));
    let code = entry.map_or(io::IO_COMMIT_AMBIGUOUS, |_| e.code());
    tracing::warn!(
        code = %e.code(),
        answered = %code,
        "E3b-3: the publication failed after the carrier's flush; answered effect unknown (the replay may publish it)"
    );
    let mut b = NvStxError::builder(code);
    if entry.is_some_and(|c| c.allows_retry(e.retry())) {
        b = b.retry(e.retry());
    }
    // SEAM-20 INV-ERR-13: an outcome that may still commit is never answered as a definite failure
    b.effect(Effect::Unknown)
        .reconcile(ReconcileRef::Commit {
            commit_id: u128::from_be_bytes(*commit_id.as_bytes()),
        })
        .build()
}

/// S6.23 C1 (the writer lease, check 2 of 2): the answer to a one-sync write whose writer lease lapsed between its
/// admission and its ack. Its records are durable and were handed to their background publication (the place stays
/// held), so the write may still become visible: `IO_COMMIT_AMBIGUOUS`, effect unknown, retry `reconcile`, reconciled by
/// its `commit_id`. Never a definite failure and never Ok.
pub(crate) fn lease_lapsed(commit_id: CommitId) -> NvStxError {
    use nv_stx_errors::{Effect, ReconcileRef, RetryClass, io};
    // SEAM-20 INV-ERR-13: an outcome that may still commit is answered unknown, with its reconcile identity
    NvStxError::builder(io::IO_COMMIT_AMBIGUOUS)
        .retry(RetryClass::Reconcile)
        .effect(Effect::Unknown)
        .reconcile(ReconcileRef::Commit {
            commit_id: u128::from_be_bytes(*commit_id.as_bytes()),
        })
        .build()
}

/// S6.28 A′ (XO ruling, 12 Nov 2026): a one-sync candidate's early place, taken at admit so its permit view can be read
/// while the body streams. Taken only when the audit reserve is below its floor (or not kept), exactly as
/// [`bench_permit`] takes one; any other verdict, an ineligible stream or a refused place leaves the decision to
/// [`bench_permit`] at the permit, as before. The place precedes the view (E3b-2 HIGH-2), so a revoke's policy drain,
/// a DeleteBucket's gate and a key writer's fence see it while the body streams.
fn early_place<St: EncodedStore, E: IdEntropy + Send>(
    put: &mut PutExec<'_, St, E>,
    bench: &super::bench_ack::BenchPut,
) -> Option<super::bench_ack::Slot> {
    // S6.23 C1: without a held writer lease no early place is tried; the permit's admission ([`bench_permit`]) refuses
    // and counts the PUT once
    if !put.early_candidate() || !bench.ack.lease_held() {
        return None;
    }
    let (scope, bucket) = put.read_scope();
    let reserve = super::audit_reserve::ReserveCheck::of(&bench.ack);
    match reserve
        .as_ref()
        .map(|c| c.verdict(put.context(), bucket, 0))
    {
        Some(super::audit_reserve::Verdict::Below(_)) | None => {}
        Some(_) => return None,
    }
    let slot = bench.start(&scope, bucket, put.key_bytes(), put.staging_lease())?;
    put.set_reserve_check(reserve);
    Some(slot)
}

#[cfg(test)]
thread_local! {
    /// TEST ONLY: run by [`during_body`] once, on the session's thread, after the early view was asked for and before
    /// the body is ingested (the S6.28 A′ (d) tests: a slow body, a revoke while it streams).
    pub(crate) static DURING_BODY: core::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { core::cell::RefCell::new(None) };
}

/// TEST ONLY: runs and clears this thread's [`DURING_BODY`] hook, if one is set.
#[cfg(test)]
fn during_body() {
    if let Some(hook) = DURING_BODY.with(|h| h.borrow_mut().take()) {
        hook();
    }
}

/// BENCH CEILING ONLY, NOT CRASH-SAFE (`super::bench_ack`): the permit of a PUT under an active bench start. An
/// eligible PUT takes its key's next place and starts its background publication (which holds the staging lease live),
/// then reads its permit view (and its TSO), then takes its commit time from that TSO under the BenchAck lock
/// (E3b-2 HIGH-2 fix: place, view, issue), runs steps 1-4 ([`PutExec::permit_early_with`]) and is answered before its
/// publication commits. Any other PUT, and an
/// eligible one with no early place, is a key writer on the normal path: it fences the key
/// ([`super::bench_ack::fence_key_writer`]: no new early place, the key's earlier answered publications settled, at
/// most `min(READ_BARRIER, its deadline)`) and holds the fence until its commit ends.
fn bench_permit<St, S, G, Pb, E>(
    put: &mut PutExec<'_, St, E>,
    a: &Drive<'_, S, G, Pb>,
    bench: &super::bench_ack::BenchPut,
    p: &px::FinalValidationPermit,
    audit: px::AuditEvidence,
    io: &mut dyn StreamIo,
    early: Option<(super::bench_ack::Slot, Option<super::put::EarlyView>)>,
) -> BenchStep
where
    St: EncodedStore,
    S: PolicyStateStore,
    G: GuardStandIns,
    Pb: Publish,
    E: IdEntropy + Send,
{
    use super::put::Early;
    let (scope, bucket) = put.read_scope();
    // BENCH ARM (A) ONLY: the OBJECT_META record before the answer, when the start asked for it; the token is also
    // what lets the answer carry a T1 carried ref (C1: only under the publish_settled arm)
    put.set_object_meta(bench.ack.settles());
    // S6.28 A′: the place taken at admit (`early_place`) and the view read while the body streamed serve an eligible
    // stream; a stream that turned out ineligible releases that place here (the slot drops) and keeps no reserve check
    let (early_slot, early_view) = match early {
        Some((slot, view)) if put.early_eligible() => (Some(slot), view),
        Some((slot, _)) => {
            // review HIGH-1: drop the place here, before the normal path's key fence waits for this key's places
            drop(slot);
            put.set_reserve_check(None);
            (None, None)
        }
        None => (None, None),
    };
    // E3b-2 HIGH-2 fix: the early place is taken BEFORE the permit view is read (as #1660's `BenchPut::start` was), so a
    // drain or gate that checks this process's places after a change committed at C (DeleteBucket's gate, a key
    // writer's fence) either sees this PUT's place or this PUT's view TSO is later than C. A refused place reads no
    // view for the early path: the PUT goes straight to the normal path
    // S6.21 gap 3e: a conditional PUT's fence, held from before its place until its commit time is issued (below)
    let mut cond_fence: Option<super::bench_ack::ConditionalFence> = None;
    let slot = if early_slot.is_some() {
        early_slot
    } else if put.early_eligible() {
        // S6.20 E3b-3: the namespace's T1 audit reserve before the place. At mutation-floor or worse the PUT takes no
        // early place and is refused (no marker, no version, no E11 row) and the sealer is kicked so the reserve drains;
        // Unknown takes two-sync (the normal path below) and succeeds as before; below the floor nothing changes
        let reserve = super::audit_reserve::ReserveCheck::of(&bench.ack);
        let verdict = reserve
            .as_ref()
            .map(|c| c.verdict(put.context(), bucket, 0));
        match verdict {
            // SEAM-18 INV-TEL-02: refused before any side effect, never answered ahead of an audit event the reserve
            // cannot admit
            Some(super::audit_reserve::Verdict::Floor(_)) => {
                bench.ack.fell_back();
                if let Some(c) = &reserve {
                    c.kick(put.context(), bucket);
                }
                return BenchStep::Done(Err(put.refuse_reserve_full().into()));
            }
            Some(super::audit_reserve::Verdict::Unknown) => {
                bench.ack.fell_back();
                None
            }
            Some(super::audit_reserve::Verdict::Below(_)) | None => {
                put.set_reserve_check(reserve);
                let slot = if put.decides_condition() {
                    // SEAM-05 INV-IO-45: S6.21 gap 3e (owner conditions 2 and 3a), a conditional PUT fences its key first
                    // (every pending answered write of it published, no other key writer granted), then takes its place
                    // through that fence, then reads the view it decides on (`permit_early_with`)
                    cond_fence = super::bench_ack::fence_conditional(
                        &bench.ack,
                        bucket,
                        put.key_bytes(),
                        put.deadline(),
                    );
                    let slot = cond_fence
                        .as_ref()
                        .and_then(|f| bench.start_fenced(&scope, f, put.staging_lease()));
                    if slot.is_none() {
                        // released before the normal path fences the key itself
                        drop(cond_fence.take());
                    }
                    slot
                } else {
                    bench.start(&scope, bucket, put.key_bytes(), put.staging_lease())
                };
                if slot.is_none() {
                    // review M1: an eligible PUT with no early place is counted (and logged every 100), never silent
                    bench.ack.fell_back();
                }
                slot
            }
        }
    } else {
        None
    };
    if let Some(slot) = slot {
        // S6.22 slice A: the permit view's TSO is the PUT's order stamp (every guard is decided at that timestamp).
        // E3b-2 HIGH-2 fix: the order is place (above), then the view (its TSO, read with no lock held), then the
        // commit time issued from that TSO under the BenchAck lock (`Slot::issue`); every exit without an answer drops
        // the slot, which releases the place
        // D36 (q66): the permit's re-run is this write's metadata wait on the early-ack path too (option (A) 1-sync is
        // on by default in every bed-config-source build, q76), as `permit_over_reads` is on the normal path; the
        // background publication runs on its own unarmed thread and is never counted
        let waiting = super::warm::awaiting();
        let early = a.rt.block_on(put.permit_early_with(
            a.session,
            a.reads,
            a.lb_admission,
            p,
            audit,
            Instant::now(),
            early_view,
            |order_ts| slot.issue(order_ts),
        ));
        drop(waiting);
        // S6.21 gap 3e: decided, and (when answered) its commit time issued under the fence: every later writer of the
        // key now waits for this place (an exit without an answer releases the place when the slot drops)
        drop(cond_fence.take());
        match early {
            Early::Acked(c, job) => {
                // S6.20 E3b-3: the reserve turned Unknown between the place and the answer: the publication runs here,
                // before the answer (two-sync), never one-sync; the session is served meanwhile, as below. SEAM-05
                // INV-IO-01 (q162 C2, condition 2): so too when the flag period this PUT's bucket was listed in ended
                // before this answer (the windowless flag cleared, the entry released or its list shrunk)
                if put.publish_before_answer() || !slot.listed_still() {
                    let unsent = slot.hold(job);
                    let publisher = &*bench.publisher;
                    let rt = a.rt;
                    let published =
                        super::serve::serving(io, move || unsent.publish_inline(publisher, rt))
                            .unwrap_or_else(|| Err(raised_internal()));
                    if let Err(e) = published {
                        // review MED-2: the carrier is durable, so the next start's replay may publish it
                        let e = unknown_after_flush(e, put.commit_id());
                        return BenchStep::Done(Err(PutFailure {
                            status: super::put::engine_status(&e),
                            error: e,
                        }));
                    }
                    return BenchStep::Done(Ok(*c));
                }
                // S6.23 C1 (check 2 of 2): the writer lease, immediately before the one-sync ack. Lapsed since the
                // admission: the job still goes to its publication (the place stays held; dropping the slot would
                // release it and lose a durable write), and the answer is outcome unknown
                if !bench.ack.lease_held() {
                    bench.ack.note_ack_lapse();
                    let commit_id = job.commit_id;
                    if let Err(unsent) = slot.send(job) {
                        tracing::error!(
                            "BENCH CEILING: the background publication thread is gone; publishing inline"
                        );
                        let publisher = &*bench.publisher;
                        let rt = a.rt;
                        let published =
                            super::serve::serving(io, move || unsent.publish_inline(publisher, rt))
                                .unwrap_or_else(|| Err(raised_internal()));
                        // published before the answer: a two-sync answer, which needs no lease
                        if published.is_ok() {
                            return BenchStep::Done(Ok(*c));
                        }
                    }
                    // SEAM-05 INV-IO-01: no one-sync ack without a held lease; SEAM-20 INV-ERR-13: never a definite
                    // failure for a write that may still publish
                    let e = lease_lapsed(commit_id);
                    return BenchStep::Done(Err(PutFailure {
                        status: super::put::engine_status(&e),
                        error: e,
                    }));
                }
                // SEAM-05 INV-IO-01: bed fault io.w7.after_ack (dev-failpoints only): answered, its publication held
                #[cfg(feature = "dev-failpoints")]
                let Some((slot, job)) = bench.failpoints.after_ack(slot, job) else {
                    return BenchStep::Done(Ok(*c));
                };
                let commit_id = job.commit_id;
                if let Err(unsent) = slot.send(job) {
                    // the thread is gone (a panic): publish here, before the answer, which then stays truthful
                    tracing::error!(
                        "BENCH CEILING: the background publication thread is gone; publishing inline"
                    );
                    // C1: the thread's own arm, so an answer carrying a T1 carried ref is never withdrawn here
                    // either; E3b-2: the place is held until it returns (no key writer takes a time meanwhile), and
                    // the session is served meanwhile (PINGs answered), as a Complete's commit is
                    let publisher = &*bench.publisher;
                    let rt = a.rt;
                    let published =
                        super::serve::serving(io, move || unsent.publish_inline(publisher, rt))
                            .unwrap_or_else(|| Err(raised_internal()));
                    if let Err(e) = published {
                        // E3b-3 (false-safe after durability, as MED-2; nv-stx5 10 Nov): the carrier is durable, so the
                        // next start's replay may publish it, mark or no mark: the answer is always outcome-unknown
                        let e = unknown_after_flush(e, commit_id);
                        return BenchStep::Done(Err(PutFailure {
                            status: super::put::engine_status(&e),
                            error: e,
                        }));
                    }
                }
                return BenchStep::Done(Ok(*c));
            }
            // S6.22 slice A2: a pre-TSO head; the slot is dropped (its thread ends with nothing published and releases
            // its place), then the PUT is a key writer on the normal path below (fence: orders after the key's earlier
            // answered publications) and takes two-sync once
            // q87 MP1: or a part whose upload the view did not find Initiated (or another checksum algorithm): its
            // two-sync commit refuses it as before (not a pre-TSO head, so not counted as one)
            Early::Normal => {
                drop(slot);
                if !put.is_part() {
                    bench.ack.pre_tso_two_sync();
                }
            }
            // S6.25 slice 1 item 1: a writer lock on the key at this PUT's T; the slot is dropped (nothing published,
            // its place released), then the PUT is a key writer on the normal path below, whose publication guard
            // answers it (SEAM-06 §3.9) before any answer is sent
            Early::Locked(code) => {
                drop(slot);
                bench.ack.locked_two_sync(code);
            }
            // SEAM-05 INV-IO-01: one-sync is off for lock-enabled buckets (OL2 D1, nv-stx5 + nv-stx-8c, 10 Nov 2026);
            // the slot is dropped (nothing published, its place released), and the PUT is a key writer on the normal
            // path below, answered only after its publication
            Early::LockEnabled => {
                drop(slot);
                bench.ack.lock_enabled_two_sync();
            }
            // S6.24 slice 1: a bucket versioning this build does not answer one-sync, read at this PUT's T (Suspended,
            // or no provider able to decide); the slot is dropped (nothing published, its place released),
            // and the PUT is a key writer on the normal path below, answered only after its publication
            Early::Versioned => {
                drop(slot);
                bench.ack.versioned_two_sync();
            }
            // S4.32 S5 part 3 (item 1): a bound write read a versioned bucket at commit time; the slot is dropped
            // (nothing published, its place released), and the PUT is a key writer on the normal path below, answered
            // only after its publication, never one-sync
            Early::BoundVersioned => {
                drop(slot);
                bench.ack.bound_versioned_at_commit();
            }
            // SEAM-05 INV-IO-07: S6.21 gap 3e, a conditional PUT that found a head row under its fence; the slot is
            // dropped (nothing published, its place released), and the PUT is a key writer on the normal path below,
            // whose publication's G3 answers it (412 over a current object) before any answer is sent
            Early::HeadPresent => {
                drop(slot);
            }
            // SEAM-05 INV-IO-01: S6.21 gap 3e (the SEAM-05 owner's ruling on review M1), a conditional PUT whose start was
            // demoted from single-holder before its decision; the slot is dropped (nothing published, its place
            // released), and the PUT is a key writer on the normal path below (two-sync, a cluster's ack), counted
            Early::Demoted => {
                drop(slot);
                bench.ack.fell_back();
            }
            // dropping the slot ends its thread with nothing published
            Early::Answer(PutAnswer::Completed(c)) => return BenchStep::Done(Ok(*c)),
            // a refusal after the mark became durable: its commit is withdrawn while `slot` still holds the key's
            // place, so no DELETE of the key is answered before it (its read barrier waits for the place); the replay
            // would otherwise publish the mark after that DELETE (a deleted object back at restart)
            #[cfg(feature = "data-path")]
            Early::Answer(PutAnswer::Refused(_)) if put.mark_durable() => {
                let r = a.rt.block_on(put.withdraw_durable_mark(a.publisher));
                drop(slot);
                return BenchStep::Done(Err(r.into()));
            }
            Early::Answer(PutAnswer::Refused(r)) => return BenchStep::Done(Err(r.into())),
            Early::Answer(PutAnswer::Ignored) => return BenchStep::Ignored,
        }
    }
    // SEAM-05 INV-IO-45: a PUT on the normal path is a key writer: it takes its commit time only after every earlier
    // answered PUT of its key settled, and no PUT of the key is answered early until its commit ended
    let fence = match super::bench_ack::fence_key_writer(
        Some(&bench.ack),
        bucket,
        put.key_bytes(),
        put.deadline(),
    ) {
        Ok(fence) => fence,
        Err(e) => {
            return BenchStep::Done(Err(PutFailure {
                status: RpcStatus::AuthorityUnavailable,
                error: e,
            }));
        }
    };
    // q90 Q3 review HIGH (#1830): and after the other nodes' answered PUTs of its bucket, so a conditional PUT decides
    // on their heads (If-None-Match / If-Match on another node), never on a view missing them; the key's fence (above)
    // is released if that barrier does not clear
    if super::bench_ack::cross_node_barrier(&bench.ack, &scope, bucket) {
        BenchStep::Normal(fence)
    } else {
        drop(fence);
        BenchStep::Done(Err(failure(
            RpcStatus::AuthorityUnavailable,
            nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE,
        )))
    }
}

/// The accepted PUT's events, from `Accepted` to `Completed` or a failure (module doc).
fn serve_put<St, S, G, Pb, E>(
    put: &mut PutExec<'_, St, E>,
    a: &Drive<'_, S, G, Pb>,
    io: &mut dyn StreamIo,
) -> Result<px::Completed, PutFailure>
where
    St: EncodedStore,
    S: PolicyStateStore,
    G: GuardStandIns,
    Pb: Publish,
    E: IdEntropy + Send,
{
    let mut accepted = put.accepted();
    // The payload-channel token (SEAM-09 §3.13) that `validate_accepted` requires of every Accepted: the pilot carries
    // the bytes inline, so the token is a fresh random value that nothing ever presents
    let mut token = [0u8; 32];
    if SystemRandom::new().fill(&mut token).is_err() {
        put.session_lost();
        return Err(failure(RpcStatus::Internal, err::ERR_INTERNAL));
    }
    accepted.payload_bind = Some(px::PayloadChannelToken {
        namespace: put.read_scope().0.namespace.as_bytes().to_vec(),
        token: token.to_vec(),
        ttl_ms: PAYLOAD_TOKEN_TTL_MS,
    });
    // D36 (c), nv-stx8 C1/C6: windows the session already read before Accepted are early windows; there are at most k
    // of them, each with a sequence below k, and none at all on a Dispatch that declared none
    let held = io.held_windows();
    if u32::try_from(held.len()).map_or(true, |n| n > a.early) || held.iter().any(|s| *s >= a.early)
    {
        put.session_lost();
        return Err(failure(
            RpcStatus::ProtocolViolation,
            err::ERR_MALFORMED_MESSAGE,
        ));
    }
    // the k early windows hold the first k of the CREDITS window credits (nv-stx8: out of the initial credit, never
    // on top of it); Accepted grants the rest, from k (nv-stx's item 4)
    accepted.first_granted_seq = a.early;
    accepted.windows = (a.early..CREDITS)
        .map(|window_seq| px::WindowGrantEntry {
            window_seq,
            remote_window: Vec::new(),
        })
        .collect();
    if !io.send_event(event(Event::Accepted(accepted))) {
        put.session_lost();
        return Err(failure(RpcStatus::Cancelled, err::ERR_CANCELLED));
    }
    // S6.28 A′ (XO ruling, 12 Nov 2026): under an active bench start a one-sync candidate takes its early place now,
    // before its permit view (the E3b-2 HIGH-2 order: place, view, issue), and reads that view on a thread of its own
    // while the body streams; the permit uses it only within `put::early_view_bound`
    let mut early = a.bench.and_then(|bench| early_place(put, bench));
    let read = early.as_ref().map(|_| {
        let (scope, bucket) = put.read_scope();
        (scope, bucket, put.object_key().clone())
    });
    // D9-4h: the body's windows go through the ingest thread; the first other event (normally `StreamEnd`) comes back
    // only after every window before it is written durably
    let t = super::spans::Timer::start();
    let (ingested, early_view) = std::thread::scope(|sc| {
        let view = read.map(|(scope, bucket, key)| {
            let (reads, rt, peer, admission) = (a.reads, a.rt, &a.session.peer, a.lb_admission);
            sc.spawn(move || {
                let mut span = super::spans::Child::new("cp019.permit_view");
                let read_at = Instant::now();
                let timer = super::spans::Timer::start();
                let view = rt.block_on(reads.view_for_put(peer, admission, scope, bucket, &key));
                span.add(timer, view.is_ok());
                (super::put::EarlyView { read_at, view }, span)
            })
        });
        // TEST ONLY: the (d) tests hold the body here, with the early view already asked for
        #[cfg(test)]
        during_body();
        let ingested = ingest_body(put, a.session, a.rt, io, &a.meters.stage, a.put_zero_copy);
        t.end("exec.body", ingested.is_ok());
        (ingested, view.and_then(|h| h.join().ok()))
    });
    let mut early = early.take().map(|slot| {
        let view = early_view.map(|(view, span)| {
            super::spans::merge(span);
            view
        });
        (slot, view)
    });
    let (first, body_bytes) = ingested?;
    // D36: from every window durable (the first other event in hand) to the lb's permit received
    let mut permit_wait = Some(super::spans::Timer::start());
    let mut next = Some(first);
    loop {
        let ev = match next.take() {
            Some(ev) => ev,
            None => {
                let Ok(ev) = io.recv_event() else {
                    put.session_lost();
                    return Err(failure(RpcStatus::Cancelled, err::ERR_CANCELLED));
                };
                ev
            }
        };
        match ev.event {
            Some(Event::WindowPosted(w)) => {
                // a window after the body's end: `PutExec::window` refuses it as out of order (the in-line path of
                // before D9-4h, kept for that refusal)
                if !window_ok(&w) {
                    put.session_lost();
                    return Err(failure(
                        RpcStatus::PayloadInvalid,
                        dm::DM_MALFORMED_ENCODING,
                    ));
                }
                let t = super::spans::Timer::start();
                let wrote =
                    a.rt.block_on(put.window(a.session, &w, &w.window, Instant::now()));
                t.end("cp014.write", wrote.is_ok());
                wrote?;
                if !release_and_regrant(io, w.seq) {
                    put.session_lost();
                    return Err(failure(RpcStatus::Cancelled, err::ERR_CANCELLED));
                }
            }
            Some(Event::StreamEnd(e)) => put.stream_end(a.session, &e, Instant::now())?,
            Some(Event::FinalValidationPermit(p)) => {
                if let Some(t) = permit_wait.take() {
                    t.end("exec.permit_wait", true);
                }
                // the caller's evidence (module doc): a publication answers with its T1 outbox ref instead, a one-sync
                // early answer with its T1 carried ref (`put::carried_evidence`); the ceiling and a part keep this one
                let audit = px::AuditEvidence {
                    required: false,
                    persisted: Vec::new(),
                };
                let permit_at = Instant::now();
                // E3b-2 HIGH fix: a normal-path PUT under an active bench start holds its key writer's fence from here
                // until this permit's commit ended (dropped at the end of this arm, whatever its outcome)
                let mut fence = None;
                // BENCH CEILING ONLY: under an active bench start an eligible PUT is answered before its publication
                if let Some(bench) = a.bench {
                    match bench_permit(put, a, bench, &p, audit.clone(), io, early.take()) {
                        BenchStep::Normal(f) => fence = f,
                        BenchStep::Ignored => continue,
                        BenchStep::Done(r) => {
                            if r.is_ok() {
                                a.meters.publish.record(body_bytes, permit_at.elapsed());
                            }
                            return r;
                        }
                    }
                }
                // S6.22 slice A: with option (A) configured a two-sync PUT is ordered by a TSO taken after its permit,
                // as a one-sync PUT is by its view's, so the two paths' commit times share one clock (PD's)
                let ordered = a.bench.is_some_and(|b| b.ack.object_meta());
                // P3b-2 S2: no TSO, or no synced stamp, refuses retryable here, before any metadata write
                let at_ns = match commit_time_under(
                    a.reads,
                    a.rt,
                    &put.read_scope().0,
                    ordered,
                    a.stamp,
                    fence.as_ref(),
                ) {
                    Ok(at) => at,
                    Err(refused) => {
                        let (status, error) = refused.into_failure();
                        return Err(PutFailure { status, error });
                    }
                };
                // D36 (q66): the permit's re-run and the publication are the write's other metadata wait
                let waiting = super::warm::awaiting();
                let answer = a.rt.block_on(put.permit_over_reads(
                    a.session,
                    a.reads,
                    a.lb_admission,
                    &p,
                    audit,
                    at_ns,
                    a.publisher,
                    Instant::now(),
                ));
                drop(waiting);
                match answer {
                    PutAnswer::Completed(c) => {
                        a.meters.publish.record(body_bytes, permit_at.elapsed());
                        return Ok(*c);
                    }
                    PutAnswer::Refused(r) => return Err(r.into()),
                    PutAnswer::Ignored => {}
                }
            }
            _ => {
                put.session_lost();
                return Err(failure(
                    RpcStatus::ProtocolViolation,
                    err::ERR_MALFORMED_MESSAGE,
                ));
            }
        }
    }
}

/// D9-4h: the windows the ingest thread may hold queued behind the one it is writing, about one 4 MiB record (70 of
/// [`MAX_WINDOW`]). While it syncs a record, the session keeps taking the lb's windows into this queue instead of
/// stalling the stream; a full queue holds the window's release back, so the lb waits (bounded memory, never a whole
/// object).
///
/// S6.18 (x86 64 MiB PUT c1 tail): the queue is this many windows per record the engine syncs at once
/// ([`ingest_depth`]). A PUT with a gather hold syncs four records (16 MiB) per `fdatasync`; a one-record queue let
/// the lb run ahead by 4 MiB only, so it stalled for the rest of each batch's sync and the disk idled while the next
/// batch filled. The deeper queue exists only for a PUT that holds a share of the engine's gather budget, so the
/// budget bounds it: the smallest hold is one 4 MiB record (a two-record PUT, batch 2), so at most 96 such PUTs
/// (384 MiB / 4 MiB) hold one at once, each queueing up to two records' windows: about 768 MiB worst case.
const INGEST_DEPTH: usize = 72;

/// S6.18: the ingest queue of a PUT whose engine writes `batch` records per `fdatasync`.
fn ingest_depth(batch: usize) -> usize {
    INGEST_DEPTH.saturating_mul(batch.max(1))
}

/// The pilot's inline window: its own length bound and checksum, before a byte reaches the engine.
fn window_ok(w: &px::WindowPosted) -> bool {
    w.window.len() <= MAX_WINDOW && crc32c(&w.window) == w.crc32c
}

/// [`window_ok`] for a shared window (S6.27): the same bound and the same CRC-32C over the same bytes.
fn shared_window_ok(w: &px::WindowPostedShared) -> bool {
    w.window.len() <= MAX_WINDOW && crc32c(&w.window) == w.crc32c
}

/// A window queued for the ingest thread: decoded into its own `Vec` (today's path), or (S6.27, `put_zero_copy`) its
/// fields and its bytes as a `Bytes` slice of the frame it arrived in.
enum Queued {
    Copied(px::WindowPosted),
    Shared(px::WindowPosted, prost::bytes::Bytes),
}

impl Queued {
    fn len(&self) -> usize {
        match self {
            Self::Copied(w) => w.window.len(),
            Self::Shared(_, b) => b.len(),
        }
    }

    /// The window into `put`: copied into its records ([`PutExec::window`]), or its slice handed on as it is
    /// ([`PutExec::window_shared`]).
    async fn write_to<St: EncodedStore, E: IdEntropy>(
        self,
        put: &mut PutExec<'_, St, E>,
        session: &ExecSession,
        at: Instant,
    ) -> Result<(), PutRefused> {
        match self {
            Self::Copied(w) => put.window(session, &w, &w.window, at).await,
            Self::Shared(w, b) => put.window_shared(session, &w, b, at).await,
        }
    }
}

/// S6.27: the next event as a shared window ([`StreamIo::recv_event_shared`]): its fields and its bytes (a `Bytes`
/// slice of its frame) with its sequence number, checked as the copying path checks a window ([`shared_window_ok`]).
/// Any other event, a bad window or a lost stream stops the body exactly as it stops the copying path.
fn recv_shared(io: &mut dyn StreamIo) -> Result<(Queued, u32), BodyStop> {
    let Ok(ev) = io.recv_event_shared() else {
        return Err(BodyStop::Lost);
    };
    let w = match ev.event {
        Some(px::stream_event_shared::Event::WindowPosted(w)) => w,
        _ => return Err(BodyStop::Event(Box::new(ev.into()))),
    };
    if !shared_window_ok(&w) {
        return Err(BodyStop::BadWindow);
    }
    let fields = w.fields();
    let seq = fields.seq;
    Ok((Queued::Shared(fields, w.window), seq))
}

/// The window's `WindowReleased` and the grant of the next sequence number; `false` when the stream is gone.
fn release_and_regrant(io: &mut dyn StreamIo, seq: u32) -> bool {
    let released = event(Event::WindowReleased(px::WindowReleased { seq }));
    let grant = event(Event::WindowGrant(px::WindowGrant {
        grants: vec![px::WindowGrantEntry {
            window_seq: seq.wrapping_add(CREDITS),
            remote_window: Vec::new(),
        }],
    }));
    io.send_event(released) && io.send_event(grant)
}

/// Why the session stopped handing windows to the ingest thread.
enum BodyStop {
    /// The first event that is not a window (normally `StreamEnd`), for the caller's loop.
    Event(Box<px::StreamEvent>),
    /// The stream or session ended.
    Lost,
    /// A window over the bound or with a wrong CRC.
    BadWindow,
    /// The ingest thread stopped taking windows (it refused one; its error is the answer).
    IngestEnded,
    /// The ingest thread could not be started.
    NoThread,
}

/// D9-4h: the PUT body. The session thread reads each window, checks it, queues it for the ingest thread and at once
/// releases it and grants the next one: the window is the session's private copy once decoded (SEAM-09 §3.11
/// `WindowReleased`: "or finished its private copy"), so the lb's stream no longer waits on each record's
/// `fdatasync`. The ingest thread runs [`PutExec::window`] on every window in order (digest, cut, durable record
/// writes). The first other event is returned only after the ingest thread has written every queued window, so
/// `StreamEnd` still finds every record durable (SEAM-05 §3.7; SEAM-04 INV-PF-11). A refused window ends the body
/// with that refusal, exactly as the in-line path did. Each written window is recorded on `meter` (WP-D0-11 PR-2a);
/// the answer carries the body's written bytes.
///
/// S6.27 (`shared`, the product key `put_zero_copy`): the session reads each window with
/// [`StreamIo::recv_event_shared`], so its bytes are a `Bytes` slice of the frame it arrived in, and the ingest thread
/// hands that slice on ([`PutExec::window_shared`]): the payload is never copied between the frame and the drive
/// writer's `pwritev`. The checks, the order, the releases and grants, the digest and the bytes written are the same.
fn ingest_body<St: EncodedStore, E: IdEntropy + Send>(
    put: &mut PutExec<'_, St, E>,
    session: &ExecSession,
    rt: &tokio::runtime::Handle,
    io: &mut dyn StreamIo,
    meter: &StageMeter,
    shared: bool,
) -> Result<(px::StreamEvent, u64), PutFailure> {
    // the ingest thread's pool writes, folded there and merged into the Dispatch's spans after the join
    let writes = Mutex::new(super::spans::Child::new("cp014.write"));
    // S6.18: deep enough for the windows of one whole `fdatasync` batch, so the lb streams on while it syncs
    let depth = ingest_depth(put.ingest_batch());
    let (stop, written) = std::thread::scope(|sc| {
        let (tx, rx) = std::sync::mpsc::sync_channel::<Queued>(depth);
        let ingest = &mut *put;
        let writes = &writes;
        let worker = std::thread::Builder::new()
            .name("put-ingest".into())
            // D36 #110 follow-up (measurement only): the thread's own collector takes its drive span lines, folded into
            // the Dispatch's after the join
            .spawn_scoped(sc, move || {
                super::spans::collect(|| -> Result<u64, PutRefused> {
                    let mut bytes = 0u64;
                    for w in rx {
                        let at = Instant::now();
                        let t = super::spans::Timer::start();
                        // S6.27: a shared window's bytes go on uncopied ([`Queued::write_to`])
                        let len = w.len();
                        let wrote = rt.block_on(w.write_to(ingest, session, at));
                        if let Ok(mut f) = writes.lock() {
                            f.add(t, wrote.is_ok());
                        }
                        wrote?;
                        let n = u64::try_from(len).unwrap_or(u64::MAX);
                        meter.record(n, at.elapsed());
                        bytes = bytes.saturating_add(n);
                    }
                    Ok(bytes)
                })
            });
        let Ok(worker) = worker else {
            return (BodyStop::NoThread, Some(Ok(0)));
        };
        let stop = loop {
            // S6.27 (`put_zero_copy`): the window as a `Bytes` slice of its frame ([`recv_shared`]); else as before
            if shared {
                let (w, seq) = match recv_shared(&mut *io) {
                    Ok(w) => w,
                    Err(stop) => break stop,
                };
                if tx.send(w).is_err() {
                    break BodyStop::IngestEnded;
                }
                if !release_and_regrant(io, seq) {
                    break BodyStop::Lost;
                }
                continue;
            }
            let Ok(ev) = io.recv_event() else {
                break BodyStop::Lost;
            };
            let w = match ev.event {
                Some(Event::WindowPosted(w)) => w,
                _ => break BodyStop::Event(Box::new(ev)),
            };
            if !window_ok(&w) {
                break BodyStop::BadWindow;
            }
            let seq = w.seq;
            if tx.send(Queued::Copied(w)).is_err() {
                break BodyStop::IngestEnded;
            }
            if !release_and_regrant(io, seq) {
                break BodyStop::Lost;
            }
        };
        // the queue closes, the ingest thread writes what it holds and ends
        drop(tx);
        (stop, worker.join().ok().map(super::spans::fold_back))
    });
    if let Ok(f) = writes.into_inner() {
        super::spans::merge(f);
    }
    match (written, stop) {
        // the ingest thread's refusal (it abandoned the PUT) comes first: it is about an earlier window
        (Some(Err(r)), _) => Err(r.into()),
        (Some(Ok(bytes)), BodyStop::Event(ev)) => Ok((*ev, bytes)),
        (Some(Ok(_)), BodyStop::Lost) => {
            put.session_lost();
            Err(failure(RpcStatus::Cancelled, err::ERR_CANCELLED))
        }
        (Some(Ok(_)), BodyStop::BadWindow) => {
            put.session_lost();
            Err(failure(
                RpcStatus::PayloadInvalid,
                dm::DM_MALFORMED_ENCODING,
            ))
        }
        // a panic in the ingest thread, a thread that could not start, or one that stopped without a refusal
        (None, _) | (Some(Ok(_)), BodyStop::IngestEnded | BodyStop::NoThread) => {
            tracing::error!("storage: the PUT's ingest thread ended without an answer");
            put.session_lost();
            Err(failure(RpcStatus::Internal, err::ERR_INTERNAL))
        }
    }
}

/// (WP-D2-05 slice 1) A derived output's ingest (`super::derived`): `body` through the same engine a PutObject's body
/// takes, as one inline object page (`begin_object`; B4), under `scope` (the kernel's WRITE scope from the job's
/// placement verdict). Slice 1 publishes inline only, so a body above the inline bound writes no record: the caller
/// refuses it before this, and `PutReady::inline` is `None` if it ever got here. Kept on the PUT path, the only
/// storage files that name a write path (`pools::tests::no_write_path_reaches_an_opened_pool`, `tests/q5`).
#[allow(
    clippy::too_many_arguments,
    reason = "one caller; the engine's begin_object arguments plus the body and its record IDs"
)]
pub(crate) async fn ingest_derived<St: EncodedStore>(
    ctx: &RequestContext,
    store: &St,
    scope: StoreScope,
    put: &PutRequest,
    limits: &EngineLimits,
    lease: nv_stx_types::id::StagingLeaseId,
    body: &[u8],
    entropy: &mut OsEntropy,
) -> Result<nv_stx_object_io::pipeline::put::PutReady, NvStxError> {
    let mut session = nv_stx_object_io::pipeline::put::PutSession::begin_object(
        ctx, store, scope, put, limits, lease,
    )?;
    session
        .write(body, &mut super::put::Minted(entropy))
        .await?;
    session.finish()
}

/// A version's commit time (`committed_at_ns`, its `Last-Modified`) with option (A) off: `wall_ns`, an informational
/// stamp read from the host's `StampClock` (the bed's system clock, or in a product the synced kernel clock, P3b-2 S2;
/// a write with no stamp is refused before this, never stamped from another clock), through the process's
/// [`COMMIT_CLOCK`], so it never goes backwards. With option (A) configured every commit time is [`ordered_at_ns`]
/// instead ([`commit_time_under`]).
pub(crate) fn committed_at_ns(wall_ns: i64) -> i64 {
    COMMIT_CLOCK.issue(wall_ns)
}

/// S6.22 slice A: PD TSO `ts` as a commit time in ns: its physical milliseconds × 10⁶ plus its logical count (18 bits,
/// below 10⁶). Strictly increasing with the TSO, and its milliseconds are the TSO's physical time, so `Last-Modified`
/// (`committed_at_ns / 10⁶`) is PD's time, never this host's clock (SEAM-06 INV-LK-31: nv-stx orders by no node clock).
pub(crate) fn tso_ns(ts: u64) -> i64 {
    use nv_stx_cp_019_tikv_metadata::gc_safepoint::{physical_ms, ts_at_ms};
    let ms = physical_ms(ts);
    let logical = ts.saturating_sub(ts_at_ms(ms));
    i64::try_from(ms)
        .ok()
        .and_then(|ms| ms.checked_mul(1_000_000))
        .zip(i64::try_from(logical).ok())
        .and_then(|(ns, l)| ns.checked_add(l))
        .unwrap_or(i64::MAX)
}

/// S6.22 slice A2 (v5 §4, q85): the commit time of a write ordered at TSO `ts` (its `order_ts`), taken after the
/// write registered: the raw [`tso_ns`], never lifted. Every write takes its own TSO (its permit view's, or a fresh
/// one), so stamps are distinct and ordered as PD issued them on every node; a process-local lift (the old
/// `max(tso, last + 1)` over a start seed 2 s ahead of PD) stamped a node's writes ahead of PD after its start, so a
/// later write on another node lost to an older one. [`COMMIT_CLOCK`] only observes it (its `latest` bounds the
/// replay floor and the outbox trim's now).
pub(crate) fn ordered_at_ns(ts: u64) -> i64 {
    let at = tso_ns(ts);
    COMMIT_CLOCK.observe(at);
    // q90 Q2: every order stamp raises the floor of the places taken after it
    #[cfg(feature = "bed-config-source")]
    super::node_window::saw_tso(ts);
    at
}

/// The commit time of a write with no view TSO of its own (a two-sync PUT, whose view is folded into its publication):
/// with option (A) configured (`ordered`), one fresh TSO from `reads` ([`ordered_at_ns`]); otherwise
/// [`committed_at_ns`] from `stamp`. The error is the code the write is refused with, retryable
/// (`AuthorityUnavailable`), before its publication: `MD_AUTHORITY_UNAVAILABLE` when option (A) is configured and no TSO
/// was read (no TSO means no publication either), `AUZ_TIME_UNTRUSTED` when `stamp` gives none. Never stamped from
/// another clock. (E3b-2: every key writer takes [`commit_time_under`] with its fence; this is its unfenced form.)
#[cfg(test)]
pub(crate) fn commit_time<S, G>(
    reads: &ExecReads<S, G>,
    rt: &tokio::runtime::Handle,
    scope: &nv_stx_types::scope::NamespaceScope,
    ordered: bool,
    stamp: crate::stamp::StampClock,
) -> Result<i64, nv_stx_errors::ErrorCode>
where
    S: PolicyStateStore,
    G: GuardStandIns,
{
    commit_time_under(reads, rt, scope, ordered, stamp, None).map_err(|refused| match refused {
        CommitTimeRefused::NoTso => nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE,
        CommitTimeRefused::NoStamp => nv_stx_errors::auz::AUZ_TIME_UNTRUSTED,
        CommitTimeRefused::Fence(r) => r.into_error().code(),
    })
}

/// Why [`commit_time_under`] gave no commit time.
#[derive(Debug)]
pub(crate) enum CommitTimeRefused {
    /// Option (A) configured and no TSO was read: refused retryable (`MD_AUTHORITY_UNAVAILABLE`), nothing written.
    NoTso,
    /// P3b-2 S2: option (A) off and the host's `StampClock` gave no stamp: refused retryable (`AUZ_TIME_UNTRUSTED`),
    /// nothing written.
    NoStamp,
    /// The writer's fence refused its time (SEAM-05 owner ruling (b), item 3; bug-only): an internal error.
    Fence(super::bench_ack::KeyWriterTimeRefused),
}

impl CommitTimeRefused {
    /// The refusal as the writer's status and error.
    pub(crate) fn into_failure(self) -> (RpcStatus, NvStxError) {
        match self {
            Self::NoTso => (
                RpcStatus::AuthorityUnavailable,
                NvStxError::builder(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE).build(),
            ),
            Self::NoStamp => (
                RpcStatus::AuthorityUnavailable,
                NvStxError::builder(nv_stx_errors::auz::AUZ_TIME_UNTRUSTED).build(),
            ),
            Self::Fence(r) => (RpcStatus::Internal, r.into_error()),
        }
    }
}

/// The commit time of a key writer (a two-sync PUT, a Complete), as [`commit_time`] takes it, issued through the
/// writer's `fence` when it holds one (`bench_ack::fence_key_writer`, E3b-2 HIGH fix): the TSO (an RPC) is read here
/// first, with no lock held, and only the fence's check runs under the BenchAck lock
/// ([`super::bench_ack::KeyWriterFence::issue`]). With option (A) configured (`ordered`) the time is the raw TSO stamp
/// ([`ordered_at_ns`], SEAM-05 owner ruling (b)), fenced or not; only option (A) off takes an informational stamp from
/// `stamp` (P3b-2 S2: the bed's system clock or the product's synced kernel clock) through `COMMIT_CLOCK.issue`.
///
/// # Errors
/// [`CommitTimeRefused::NoTso`] when option (A) is configured and no TSO was read; [`CommitTimeRefused::NoStamp`] when
/// option (A) is off and `stamp` gives none; [`CommitTimeRefused::Fence`] when the fence refused the time.
pub(crate) fn commit_time_under<S, G>(
    reads: &ExecReads<S, G>,
    rt: &tokio::runtime::Handle,
    scope: &nv_stx_types::scope::NamespaceScope,
    ordered: bool,
    stamp: crate::stamp::StampClock,
    fence: Option<&super::bench_ack::KeyWriterFence>,
) -> Result<i64, CommitTimeRefused>
where
    S: PolicyStateStore,
    G: GuardStandIns,
{
    use super::bench_ack::CommitAt;
    // SEAM-05 INV-IO-45: a fenced writer's time is decided under the lock that issues the key's answered PUTs' stamps
    let issue = |at: CommitAt| match fence {
        Some(f) => f.issue(at).map_err(CommitTimeRefused::Fence),
        None => Ok(match at {
            CommitAt::Tso(ts) => ordered_at_ns(ts),
            // option (A) off only: the one path that still lifts, `COMMIT_CLOCK.issue` over the stamp
            CommitAt::Wall(wall) => committed_at_ns(wall),
        }),
    };
    if !ordered {
        // P3b-2 S2: the informational stamp from `stamp` only, never another clock
        let Some(wall) = stamp.unix_ns() else {
            tracing::warn!(
                "no synchronised clock for a write's commit time; the write is refused (retryable)"
            );
            return Err(CommitTimeRefused::NoStamp);
        };
        return issue(CommitAt::Wall(wall));
    }
    match rt.block_on(reads.fresh_ts(scope)) {
        Ok(Some(ts)) => issue(CommitAt::Tso(ts)),
        Ok(None) | Err(_) => {
            tracing::warn!(
                "OPTION (A): no TSO for a write's commit time; the write is refused (retryable)"
            );
            Err(CommitTimeRefused::NoTso)
        }
    }
}

/// E3 (option (A) promotion, XO HIGH): the process's one commit clock. Option (A) orders the answered writes of a key by
/// commit time: the background publication's head-age guard (`PutCondition::HeadOlderThan`, a strict `<`) and the crash
/// replay's §3 rule both compare `committed_at_ns`, which the OBJECT_META a 1-sync record carries holds. Raw wall time
/// at millisecond resolution let a backward clock step (or two PUTs in one millisecond) drop a later answered overwrite.
/// So every commit time is `max(wall, last + 1 ns)`: strictly increasing within the process, equal to the wall clock
/// whenever that is ahead of everything issued (S3 `Last-Modified` stays wall time, and drifts ahead of it only by 1 ns
/// per write while the wall clock is behind). Across a restart the start's replay scan seeds it ([`Self::observe`])
/// with the newest commit time any OBJECT_META in the pool carries, before anything is served.
#[derive(Debug)]
pub(crate) struct CommitClock {
    last: std::sync::atomic::AtomicI64,
}

/// The process's commit clock ([`committed_at_ns`]).
pub(crate) static COMMIT_CLOCK: CommitClock = CommitClock::new();

impl CommitClock {
    /// A clock that has issued nothing.
    pub(crate) const fn new() -> Self {
        Self {
            last: std::sync::atomic::AtomicI64::new(i64::MIN),
        }
    }

    /// The commit time of a write read at wall time `wall_ns`: `wall_ns`, or 1 ns past the latest time this clock issued
    /// or observed when that is not before it.
    pub(crate) fn issue(&self, wall_ns: i64) -> i64 {
        use std::sync::atomic::Ordering;
        let mut next = wall_ns;
        // the closure always answers Some, so the update always lands; `next` is the value it stored
        let _ = self
            .last
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |last| {
                next = wall_ns.max(last.saturating_add(1));
                Some(next)
            });
        next
    }

    /// A commit time written before this process (the replay scan's): every later [`Self::issue`] is past it.
    pub(crate) fn observe(&self, at: i64) {
        self.last.fetch_max(at, std::sync::atomic::Ordering::AcqRel);
    }

    /// Option (A), S6.20 E5: the latest time this clock issued or observed (`i64::MIN` before any): at least the commit
    /// time of every OBJECT_META this process wrote or its start's scan read, the replay floor's bound for the
    /// segments it lists.
    pub(crate) fn latest(&self) -> i64 {
        self.last.load(std::sync::atomic::Ordering::Acquire)
    }
}

#[cfg(test)]
mod depth_tests {
    use super::{INGEST_DEPTH, ingest_depth};

    /// S6.18: one record's windows per record the engine syncs at once; a PUT without a gather hold (batch 1) keeps the
    /// one-record queue it had.
    #[test]
    fn the_ingest_queue_covers_one_sync_batch() {
        assert_eq!(ingest_depth(1), INGEST_DEPTH);
        assert_eq!(ingest_depth(0), INGEST_DEPTH);
        assert_eq!(
            ingest_depth(nv_stx_object_io::pipeline::put::BATCH_RECORDS),
            4 * INGEST_DEPTH
        );
    }
}

#[cfg(test)]
mod compression_tests {
    #![allow(clippy::unwrap_used)]

    use super::compression_codec;
    use crate::exec::audit_sealer::run_tests::{ctx, ctx_for_transforms, tid};
    use nv_stx_errors::err;
    use nv_stx_types::context::{BucketEncryptionSummary, EncryptionSummary};
    use nv_stx_types::profile::{
        BUILTIN_CP010_CODEC, BUILTIN_CP010_PROVIDER, CodecSelection, Selection,
    };
    use nv_stx_types::scope::NamespaceScope;

    fn compressed() -> std::sync::Arc<nv_stx_types::context::RequestContext> {
        ctx_for_transforms(
            NamespaceScope {
                tenant: tid(0x01),
                namespace: tid(0x02),
            },
            BucketEncryptionSummary {
                id: tid(0x0E),
                mode: EncryptionSummary::None,
                security_domain: tid(0x0F),
            },
            1,
            Selection::Selected(
                CodecSelection::new(BUILTIN_CP010_PROVIDER, BUILTIN_CP010_CODEC).unwrap(),
            ),
        )
    }

    /// PRESERVE (default off, every build): a bucket that selects no compression gets no codec, whatever the PUT.
    #[test]
    fn s48_an_uncompressed_bucket_gets_no_codec() {
        for (part, ec) in [(false, false), (true, false), (false, true)] {
            assert!(compression_codec(&ctx(), part, ec).unwrap().is_none());
        }
    }

    /// ALLOW (SEAM-16 owner condition (b), a `provider-cp-010` build): a whole PUT into a bucket selecting the built-in
    /// CP-010 gets its codec; DENY: a part and an EC layout are refused `ERR_UNSUPPORTED`.
    #[cfg(feature = "provider-cp-010")]
    #[test]
    fn s48_a_cp010_build_compresses_a_whole_put_only() {
        let codec = compression_codec(&compressed(), false, false).unwrap();
        assert_eq!(codec.unwrap().tag(), BUILTIN_CP010_CODEC);
        for (part, ec) in [(true, false), (false, true)] {
            assert_eq!(
                compression_codec(&compressed(), part, ec).err(),
                Some(err::ERR_UNSUPPORTED)
            );
        }
    }

    /// DENY (SEAM-16 owner condition (b), a build without `provider-cp-010`): a compressed bucket's PUT is refused
    /// `ERR_FEATURE_NOT_INSTALLED` before any byte, never written raw.
    #[cfg(not(feature = "provider-cp-010"))]
    #[test]
    fn s48_a_build_without_cp010_refuses_a_compressed_put() {
        for (part, ec) in [(false, false), (true, false), (false, true)] {
            assert_eq!(
                compression_codec(&compressed(), part, ec).err(),
                Some(err::ERR_FEATURE_NOT_INSTALLED)
            );
        }
    }
}

#[cfg(test)]
mod dedup_tests {
    #![allow(clippy::unwrap_used)]

    use super::dedup_applies;
    use crate::exec::audit_sealer::run_tests::{ctx, ctx_for_dedup, tid};
    use nv_stx_errors::err;
    use nv_stx_types::context::{BucketEncryptionSummary, EncryptionSummary};
    use nv_stx_types::profile::{
        BUILTIN_CP009_CHUNKING, BUILTIN_CP009_PROVIDER, CodecSelection, DedupSelection, Selection,
    };
    use nv_stx_types::scope::NamespaceScope;

    fn ns() -> NamespaceScope {
        NamespaceScope {
            tenant: tid(0x01),
            namespace: tid(0x02),
        }
    }

    fn plain() -> BucketEncryptionSummary {
        BucketEncryptionSummary {
            id: tid(0x0E),
            mode: EncryptionSummary::None,
            security_domain: tid(0x0F),
        }
    }

    fn builtin() -> Selection<DedupSelection> {
        Selection::Selected(
            DedupSelection::new(BUILTIN_CP009_PROVIDER, BUILTIN_CP009_CHUNKING).unwrap(),
        )
    }

    fn deduped(
        compression: Selection<CodecSelection>,
    ) -> std::sync::Arc<nv_stx_types::context::RequestContext> {
        ctx_for_dedup(ns(), tid(0x0D), plain(), compression, builtin())
    }

    /// PRESERVE (default off, every build): a bucket that selects no dedup never deduplicates, whatever the PUT and
    /// with or without a fingerprinter.
    #[test]
    fn s49_a_bucket_without_dedup_never_deduplicates() {
        for (part, ec, keyed) in [
            (false, false, false),
            (false, false, true),
            (true, false, true),
            (false, true, true),
        ] {
            assert!(!dedup_applies(&ctx(), part, ec, keyed).unwrap());
        }
    }

    /// ALLOW (a `provider-cp-009` build): a whole, raw PUT into a bucket selecting the built-in CP-009 deduplicates.
    /// DENY: a part, an EC layout, compression, another chunking are `ERR_UNSUPPORTED`; no fingerprinter (no
    /// data-KMS) is `ERR_FEATURE_NOT_INSTALLED`; each before any key call or byte.
    #[cfg(feature = "provider-cp-009")]
    #[test]
    fn s49_a_cp009_build_deduplicates_a_whole_raw_put_only() {
        assert!(dedup_applies(&deduped(Selection::None), false, false, true).unwrap());
        for (part, ec) in [(true, false), (false, true)] {
            assert_eq!(
                dedup_applies(&deduped(Selection::None), part, ec, true).err(),
                Some(err::ERR_UNSUPPORTED)
            );
        }
        use nv_stx_types::profile::{BUILTIN_CP010_CODEC, BUILTIN_CP010_PROVIDER};
        let lz4 = Selection::Selected(
            CodecSelection::new(BUILTIN_CP010_PROVIDER, BUILTIN_CP010_CODEC).unwrap(),
        );
        assert_eq!(
            dedup_applies(&deduped(lz4), false, false, true).err(),
            Some(err::ERR_UNSUPPORTED),
            "dedup with compression"
        );
        let sealed = BucketEncryptionSummary {
            mode: EncryptionSummary::encrypted(nv_stx_types::repr::ReprTag {
                code: nv_stx_types::repr::ENCRYPTION_AES_256_GCM,
                version: 1,
            })
            .unwrap(),
            ..plain()
        };
        assert_eq!(
            dedup_applies(
                &ctx_for_dedup(ns(), tid(0x0D), sealed, Selection::None, builtin()),
                false,
                false,
                true
            )
            .err(),
            Some(err::ERR_UNSUPPORTED),
            "dedup with encryption"
        );
        let other = Selection::Selected(
            DedupSelection::new(
                BUILTIN_CP009_PROVIDER,
                nv_stx_types::repr::ReprTag {
                    version: BUILTIN_CP009_CHUNKING.version + 1,
                    ..BUILTIN_CP009_CHUNKING
                },
            )
            .unwrap(),
        );
        assert_eq!(
            dedup_applies(
                &ctx_for_dedup(ns(), tid(0x0D), plain(), Selection::None, other),
                false,
                false,
                true
            )
            .err(),
            Some(err::ERR_UNSUPPORTED),
            "another chunking"
        );
        assert_eq!(
            dedup_applies(&deduped(Selection::None), false, false, false).err(),
            Some(err::ERR_FEATURE_NOT_INSTALLED),
            "no fingerprint key provider"
        );
    }

    /// DENY (a build without `provider-cp-009`): a dedup bucket's PUT is refused `ERR_FEATURE_NOT_INSTALLED` before
    /// any byte, never written without its fingerprint.
    #[cfg(not(feature = "provider-cp-009"))]
    #[test]
    fn s49_a_build_without_cp009_refuses_a_dedup_put() {
        for (part, ec, keyed) in [
            (false, false, true),
            (true, false, true),
            (false, true, false),
        ] {
            assert_eq!(
                dedup_applies(&deduped(Selection::None), part, ec, keyed).err(),
                Some(err::ERR_FEATURE_NOT_INSTALLED)
            );
        }
    }
}
