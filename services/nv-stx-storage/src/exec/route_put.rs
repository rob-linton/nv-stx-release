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
//!   `audit.required` outbox event its own transaction wrote (WP-D0-11 (e) slice 1); an UploadPart keeps it;
//! - [`MdPublisher::reconcile`] settles an ambiguous publication by its `CommitId` within the request deadline (D9
//!   S1.13, object-io `reconcile`); only a store that stays unavailable to the deadline leaves `IO_COMMIT_AMBIGUOUS`.
//!
//! PILOT multipart (S1): an admitted UploadPart runs this same loop. `PutExec` holds the part's binding, checks that the
//! permit names the part, and commits through [`MdPublisher`]'s `commit_part` instead of publishing; its `Completed`
//! is `PartStaged`. An ambiguous part commit is not reconciled either (unresolved `IO_COMMIT_AMBIGUOUS`).

use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_cp_019_tikv_metadata::lb_adapter::{GuardStandIns, PolicyStateStore};
use nv_stx_encoded_store::store::{EncodedStore, StoreScope};
use nv_stx_errors::{ErrorCode, NvStxError, dm, err};
// the hardware CRC32C (crc-fast) on every PUT window; the byte-table one in nv-stx-metadata is for value bytes only
use nv_stx_format::crc32c::crc32c;
use nv_stx_kms_client::KeyProviderHandle;
use nv_stx_metadata::authority::MetadataAuthority;
use nv_stx_object_io::pipeline::engine::{EngineLimits, PutRequest};
use nv_stx_object_io::pipeline::export::StageSource;
use nv_stx_object_io::pipeline::multipart::{self, PartCommitRequest, PartOutcome};
use nv_stx_object_io::pipeline::publication::{self, PublishOutcome, PublishRequest};
use nv_stx_object_io::pipeline::reclaim::LiveLeases;
use nv_stx_object_io::pipeline::reconcile::{self, CommitTarget, Resolution};
use nv_stx_rpc::exec::server::Timeouts;
use nv_stx_rpc::proto;
use nv_stx_rpc::proto::exec as px;
use nv_stx_rpc::proto::exec::stream_event::Event;
use nv_stx_rpc::status::RpcStatus;
use nv_stx_telemetry::stage::{Stage, StageMeter};
use nv_stx_types::context::{AdmissionRef, EncryptionSummary, RequestContext};
use nv_stx_types::id::{CommitId, IdEntropy};

use super::audit_sealer::AuditSealer;
use super::bed_authority::ExecReads;
use super::entropy::OsEntropy;
use super::failpoint::{self, Failpoints, W6};
use super::put::{EarlyView, Publish, PutAnswer, PutExec, PutRefused, Reconciled};
use super::reclaim::Reclaimer;
use super::{Admitted, ExecSession};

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
    /// The permit-view hoist's gate ([`EarlyGate`]).
    pub(crate) early: Arc<EarlyGate>,
}

/// Issue the early permit view only while both recent averages are at most this: the view and the body's last durable
/// write run side by side, so the view's age at the re-run is about the longer of the two, and this leaves room under
/// [`super::put::PERMIT_VIEW_MAX_AGE`] for the steps between them and the re-run.
const EARLY_ISSUE_BELOW_NS: u64 = 1_500_000;

/// The permit-view hoist's gate: the node's recent averages (1/8 weight per PUT) of the ingest tail (from the queue's
/// close to the last window durable) and of the early view's read. A PUT issues its view early only while both fit
/// [`EARLY_ISSUE_BELOW_NS`], so a node whose tail or view does not fit the bound reads at the permit as before, with no
/// read wasted on a view the re-run would refuse as stale. A PUT that does not issue decays the view average by 1/64,
/// so a node that was slow tries again. The gate only decides when a view is read; the bound itself is
/// [`EarlyView`]'s check at the re-run.
#[derive(Debug, Default)]
pub(crate) struct EarlyGate {
    tail_ns: AtomicU64,
    view_ns: AtomicU64,
}

impl EarlyGate {
    fn issue(&self) -> bool {
        self.tail_ns.load(Ordering::Relaxed) <= EARLY_ISSUE_BELOW_NS
            && self.view_ns.load(Ordering::Relaxed) <= EARLY_ISSUE_BELOW_NS
    }

    fn average(cell: &AtomicU64, d: Duration) {
        let x = u64::try_from(d.as_nanos()).unwrap_or(u64::MAX);
        let old = cell.load(Ordering::Relaxed);
        cell.store(old - old / 8 + x / 8, Ordering::Relaxed);
    }

    fn tail(&self, d: Duration) {
        Self::average(&self.tail_ns, d);
    }

    fn view(&self, d: Duration) {
        Self::average(&self.view_ns, d);
    }

    fn skipped(&self) {
        let old = self.view_ns.load(Ordering::Relaxed);
        self.view_ns.store(old - old / 64, Ordering::Relaxed);
    }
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

fn failure(status: RpcStatus, code: ErrorCode) -> PutFailure {
    PutFailure {
        status,
        error: NvStxError::builder(code).build(),
    }
}

/// [`Publish`] over a `MetadataAuthority`: SEAM-05 W6-W7 through object-io's `publish`, the rows the GET engine and
/// the lb's `ResolveRead` read. With a [`Reclaimer`] and the request's capability, a committed unversioned overwrite
/// hands the version it took out of the head to CP-017 after the commit (WP-D0-13 task 6; no read is added to the
/// commit transaction, and a crash before the handoff leaves that version's records `Protected`, the named residual).
/// With [`Failpoints`], a key armed at a W6 failpoint leaves its commit undetermined (bed evidence only). With an
/// [`AuditSealer`], a committed publication queues the outbox partition of its T1 event for sealing (WP-D0-11 (e)
/// slice 2c-2; nothing is added to the commit).
pub(crate) struct MdPublisher<'a, Md>(
    pub(crate) &'a Md,
    pub(crate) Option<(&'a Reclaimer, [u8; 16])>,
    pub(crate) Option<&'a Failpoints>,
    pub(crate) Option<&'a AuditSealer>,
);

impl<Md: MetadataAuthority> Publish for MdPublisher<'_, Md> {
    async fn publish(&self, req: &PublishRequest<'_>) -> Result<PublishOutcome, NvStxError> {
        let fp = self.2.and_then(|f| f.at(&req.put.key));
        if let Some(p @ W6::BeforeCommit) = fp {
            return Err(failpoint::ambiguous(p, req.commit_id));
        }
        let t = super::spans::Timer::start();
        let out = publication::publish(self.0, req).await;
        t.end("cp019.publish", out.is_ok());
        if let (Some(sealer), Err(e)) = (self.3, &out) {
            sealer.publish_failed(req.ctx, req.put.bucket, e);
        }
        let out = out?;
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

    async fn commit_part(&self, req: &PartCommitRequest<'_>) -> Result<PartOutcome, NvStxError> {
        let t = super::spans::Timer::start();
        let out = multipart::commit_part(self.0, req).await;
        t.end("cp019.commit_part", out.is_ok());
        out
    }

    async fn reconcile(
        &self,
        ctx: &RequestContext,
        put: &PutRequest,
        commit_id: CommitId,
    ) -> Result<Reconciled, NvStxError> {
        // SEAM-05 INV-IO-21: D9 S1.13, the marker under this CommitId settles the outcome (object-io's reconcile)
        let target = CommitTarget {
            bucket: put.bucket,
            key: &put.key,
            generation: put.generation,
        };
        Ok(
            match reconcile::reconcile_commit(self.0, ctx, commit_id, &target).await? {
                // commit_ts is not read back (unused by the answer); a version removed since keeps the marker's word
                Resolution::Committed { version } => {
                    let (version_commit, version_seq) = version.unwrap_or((commit_id, 0));
                    // slice 2c-2: the lost answer named no outbox position, so every partition is queued
                    if let Some(sealer) = self.3 {
                        sealer.committed_somewhere(ctx, put.bucket);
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
                    }
                }
                Resolution::Abandoned => Reconciled::Abandoned,
                Resolution::Withdrawn => Reconciled::Withdrawn,
            },
        )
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
}

fn event(e: Event) -> px::StreamEvent {
    px::StreamEvent { event: Some(e) }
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
    // SEAM-15 INV-KEY-01: a raw bucket makes no key call; a bucket whose profile selects encryption is refused here,
    // before any byte, when no key provider is present: an explicit failure, never a raw write
    let selected = a
        .admitted
        .ctx
        .bucket()
        .is_some_and(|b| !matches!(b.encryption.mode, EncryptionSummary::None));
    // fail closed: any refusal of the key path, whatever its variant, refuses the PUT
    if a.keys.admit(selected).is_err() {
        return Err(failure(RpcStatus::Failed, err::ERR_FEATURE_NOT_INSTALLED));
    }
    let write_scope = a.scope.clone();
    let mut put = PutExec::accept(
        a.session,
        a.admitted,
        a.store,
        a.scope,
        a.lb,
        Timeouts::default(),
        &a.limits,
        entropy,
        Instant::now(),
    )?;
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
    };
    let out = serve_put(&mut put, &drive, io);
    release_stream(
        &put,
        out.is_ok(),
        a.store,
        &write_scope,
        a.reclaim.as_ref(),
        a.rt,
    );
    out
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
    accepted.windows = (0..CREDITS)
        .map(|window_seq| px::WindowGrantEntry {
            window_seq,
            remote_window: Vec::new(),
        })
        .collect();
    if !io.send_event(event(Event::Accepted(accepted))) {
        put.session_lost();
        return Err(failure(RpcStatus::Cancelled, err::ERR_CANCELLED));
    }
    // D9-4h: the body's windows go through the ingest thread; the first other event (normally `StreamEnd`) comes back
    // only after every window before it is written durably
    // the permit-view hoist: the re-run's view, read beside the body's last durable write instead of after the permit
    let (scope, bucket) = put.read_scope();
    let gate = &*a.meters.early;
    let issue = || {
        let issued = Instant::now();
        let t = super::spans::Timer::start();
        let view =
            a.rt.block_on(
                a.reads
                    .view(&a.session.peer, a.lb_admission, scope, Some(bucket)),
            );
        t.end("cp019.permit_view_early", view.is_ok());
        gate.view(issued.elapsed());
        EarlyView::new(issued, view)
    };
    let t = super::spans::Timer::start();
    let ingested = ingest_body(put, a.session, a.rt, io, &a.meters.stage, gate, issue);
    t.end("exec.body", ingested.is_ok());
    let (first, body_bytes, mut early) = ingested?;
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
                let audit = px::AuditEvidence {
                    required: false,
                    persisted: Vec::new(),
                };
                let permit_at = Instant::now();
                match a.rt.block_on(put.permit_over_reads(
                    a.session,
                    a.reads,
                    a.lb_admission,
                    &p,
                    audit,
                    committed_at_ns(),
                    a.publisher,
                    Instant::now(),
                    early.take(),
                )) {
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
const INGEST_DEPTH: usize = 72;

/// The pilot's inline window: its own length bound and checksum, before a byte reaches the engine.
fn window_ok(w: &px::WindowPosted) -> bool {
    w.window.len() <= MAX_WINDOW && crc32c(&w.window) == w.crc32c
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
/// the answer carries the body's written bytes. The permit-view hoist: when the first other event is `StreamEnd` and
/// `gate` allows it, the session thread runs `issue` (the re-run's view) while the ingest thread finishes the last
/// window, and the answer carries it; `gate` learns the tail either way.
fn ingest_body<St: EncodedStore, E: IdEntropy + Send>(
    put: &mut PutExec<'_, St, E>,
    session: &ExecSession,
    rt: &tokio::runtime::Handle,
    io: &mut dyn StreamIo,
    meter: &StageMeter,
    gate: &EarlyGate,
    issue: impl FnOnce() -> EarlyView,
) -> Result<(px::StreamEvent, u64, Option<EarlyView>), PutFailure> {
    // the ingest thread's pool writes, folded there and merged into the Dispatch's spans after the join
    let writes = Mutex::new(super::spans::Child::new("cp014.write"));
    let (stop, written, early) = std::thread::scope(|sc| {
        let (tx, rx) = std::sync::mpsc::sync_channel::<px::WindowPosted>(INGEST_DEPTH);
        let ingest = &mut *put;
        let writes = &writes;
        let worker = std::thread::Builder::new()
            .name("put-ingest".into())
            .spawn_scoped(sc, move || -> Result<(u64, Instant), PutRefused> {
                let mut bytes = 0u64;
                for w in rx {
                    let at = Instant::now();
                    let t = super::spans::Timer::start();
                    let wrote = rt.block_on(ingest.window(session, &w, &w.window, at));
                    if let Ok(mut f) = writes.lock() {
                        f.add(t, wrote.is_ok());
                    }
                    wrote?;
                    let n = u64::try_from(w.window.len()).unwrap_or(u64::MAX);
                    meter.record(n, at.elapsed());
                    bytes = bytes.saturating_add(n);
                }
                // the last window durable: the end of the tail the hoist's gate learns
                Ok((bytes, Instant::now()))
            });
        let Ok(worker) = worker else {
            return (BodyStop::NoThread, Some(Ok(0)), None);
        };
        let stop = loop {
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
            if tx.send(w).is_err() {
                break BodyStop::IngestEnded;
            }
            if !release_and_regrant(io, seq) {
                break BodyStop::Lost;
            }
        };
        // the queue closes, the ingest thread writes what it holds and ends
        drop(tx);
        let closed = Instant::now();
        let stream_end =
            matches!(&stop, BodyStop::Event(ev) if matches!(ev.event, Some(Event::StreamEnd(_))));
        let early = if stream_end && gate.issue() {
            Some(issue())
        } else {
            gate.skipped();
            None
        };
        let written = worker.join().ok();
        if let Some(Ok((_, durable))) = &written {
            gate.tail(durable.saturating_duration_since(closed));
        }
        (stop, written.map(|w| w.map(|(bytes, _)| bytes)), early)
    });
    if let Ok(f) = writes.into_inner() {
        super::spans::merge(f);
    }
    match (written, stop) {
        // the ingest thread's refusal (it abandoned the PUT) comes first: it is about an earlier window
        (Some(Err(r)), _) => Err(r.into()),
        (Some(Ok(bytes)), BodyStop::Event(ev)) => Ok((*ev, bytes, early)),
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

/// `Last-Modified`: informational only (SEAM-06 INV-LK-31), from the bed's system clock (this module exists only in a
/// bed build; a production build reads SEAM-06 `TrustedTime`).
fn committed_at_ns() -> i64 {
    let (unix_ms, _) = crate::acceptor::bed_system_clock();
    i64::try_from(unix_ms).map_or(i64::MAX, |ms| ms.saturating_mul(1_000_000))
}
