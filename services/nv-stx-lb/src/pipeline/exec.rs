//! The lb's exec client (pilot, goal 1: one S3 PUT and one GET end to end): one `PutObject` or `GetObject` relayed to
//! the session's storage worker over the EXEC service (SEAM-08 §3.8-§3.14), ordered by
//! `nv_stx_rpc::exec::client::Operation`, the lb's §3.14 machine.
//!
//! The pilot shape, agreed with the storage loop's owners (lanes nv-stx5 and nv-stx6, 6 November 2026):
//! - `ReserveCredits` is a unary stream; its `CreditGrant` is the `Dispatch`'s credit.
//! - `Dispatch` opens the operation's stream. Every EVENT on it, either way, is one encoded `StreamEvent`. A GET's
//!   half closes with its `Dispatch`; a PUT's closes with its permit.
//! - Payload bytes ride inline in `WindowPosted.window` (at most [`INLINE_WINDOW`] bytes, CRC-32C over them) until the
//!   SEAM-09 payload channel is wired. The session's `max_frame_body` is 64 KiB, so a window is 60 KiB.
//! - PUT: `Accepted` grants the windows; the lb posts only on a sequence it holds; storage's `WindowReleased` +
//!   `WindowGrant` return them; then `StreamEnd` and the signed `FinalValidationPermit`; storage answers `Completed`.
//! - GET: storage posts its windows against the session's event credits, with no window grant from the lb, then
//!   `StreamEnd`, then `Completed`. The lb pins the head to the generation and length it resolved, and streams each
//!   checked window to the client one window behind storage ([`GetOut`]).
//! - DELETE (XO ruling R2): unary. `ReserveCredits` (write), then a `Dispatch` with a `DeleteTarget` naming the
//!   generation the lb resolved; storage's only answer is `Completed` (no `Accepted`, no stream event).
//! - Storage serves one exec request per session at a time, so the lb runs one operation at a time per session
//!   ([`ExecClient`]) and holds several sessions ([`ExecPool`], D9-4c: T1-37's concurrent tiers). Each relay takes one
//!   member and mints its capability under that member's own session key, so a token only ever travels on the session
//!   it was minted for.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use nv_stx_errors::map::rpc::{Call, decode_missing, decode_status};
use nv_stx_errors::{Deadline, ErrorCode, HopReserve, MAX_WIRE_BUDGET, err, s3};
use nv_stx_rpc::exec::client::{Operation, ResolvedHead, Step};
use nv_stx_rpc::exec::{self, method, service};
use nv_stx_rpc::features::{Feature, FeatureSet};
use nv_stx_rpc::proto;
use nv_stx_rpc::proto::exec as px;
use nv_stx_rpc::status::RpcStatus;
use nv_stx_s3::adapter::ReceivedDigest;
use nv_stx_transport::local_ipc::channel::{Crc32c, WindowCrc as _};
use prost::Message as _;
use tokio::io::{AsyncWrite, AsyncWriteExt as _};
use tokio::sync::{Mutex, OwnedMutexGuard};
use zeroize::Zeroizing;

use super::multipart::CompletePlan;
use crate::membership::{MembershipView, Route};
use crate::meta::MetaHeader;
use crate::session::relay::{self, Fenced, Relay, StreamSlots};
use crate::session::streams::{
    Client, EventBody, EventError, EventSent, Inbound, OpenError, Stream,
};
use crate::session::{ExecPeer, Hop};
use place::{EligibleCache, IneligibleCache, Probe, PutReason, RouteTry};

// S6.29-AIS-L1 option C: holder-local PUT placement (the predicate, the ineligible cache and the counts)
pub(crate) mod place;

/// The most payload bytes one inline PUT window carries: the 64 KiB §3.3 frame bound less the `StreamEvent` framing
/// (pilot rule agreed with storage).
pub(crate) const INLINE_WINDOW: usize = 61_440;
/// `TransportPlan.window_size`: the largest GET window storage may send (stage 1, XO GO of 7 November 2026; storage
/// sends less when its socket's packet cap is lower). A power of two in `validate_plan`'s range, at least
/// [`INLINE_WINDOW`]. 256 KiB keeps 16 queued event credits × 32 streams inside the 128 MiB relay-window budget
/// (SEAM-19 §3.10's lb ceiling).
const PLAN_WINDOW: u32 = 262_144;
/// `TransportPlan.initial_window_credits`.
const PLAN_CREDITS: u32 = 4;
/// (operator q44 R-E) Released relay slots are granted again in batches of this many: half the stream's slots, so
/// storage always holds grants while the lb writes, at one event credit per batch.
// a relay plan's window is exactly one slot (SEAM-08 validate_plan): the GET plan's window is the slot size
const _: () = assert!(PLAN_WINDOW == exec::RELAY_SLOT_SIZE);
/// SEAM-09 payload class of an object body.
const PLAN_CLASS: u32 = 0x0401;
/// SEAM-08 §3.28 `op_class`: 1 `READ`, 2 `WRITE`.
const OP_CLASS_READ: u32 = 1;
const OP_CLASS_WRITE: u32 = 2;
/// How long a send waits before trying again when the stream has no event credit left.
const CREDIT_RETRY: Duration = Duration::from_millis(2);
/// The body phase's progress bound (D9-4e): once storage has accepted a PUT or a GET, each step (a storage frame, an
/// event send, a client read or write) has this long, with no total limit on a stream that keeps progressing. SEAM-20
/// §3.13 ("S3 body streams: idle 60 s, no total limit while progressing") and SEAM-08 §3.18 (exec stream idle 60 s;
/// large-object streams have no total-duration limit, MVP §7 L504). The head phase (slot, reservation, Dispatch, up to
/// `Accepted`) keeps the request's deadline.
pub(crate) const BODY_IDLE: Duration = Duration::from_secs(60);

/// The next body step's bound: [`BODY_IDLE`] from now.
fn idle() -> tokio::time::Instant {
    tokio::time::Instant::now() + BODY_IDLE
}

/// The slot wait's progress bound (XO, 6 November 2026: a 1 GiB PUT at c64 never gets a 504 while it waits for a
/// session). A relay waiting for its session's one exec slot keeps waiting while that session progresses (a step of
/// the operation holding the slot, or a release), with no total limit, and gives up only after `SLOT_IDLE` with none.
/// Twice [`BODY_IDLE`]: each step of a holder is bounded by `BODY_IDLE` (and its head phase by the 30 s head
/// deadline), so a stalled holder fails and frees the slot before a waiter could give up on it.
const SLOT_IDLE: Duration = BODY_IDLE.saturating_mul(2);

/// One session's exec slot. Storage serves one exec request per session at a time (pilot loop), so one operation at a
/// time holds it; `progress` counts the holder's steps and each release.
#[derive(Default)]
struct ExecSlot {
    one: std::sync::Arc<Mutex<()>>,
    progress: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

/// How long an operation waits for its session's exec slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SlotWait {
    /// A PUT, UploadPart or GET body stream: while the session progresses ([`SLOT_IDLE`]), with no total limit, and
    /// the request's head deadline excludes the wait.
    Stream,
    /// A unary or bucket operation (DELETE, CreateBucket, Create/Complete/AbortMultipartUpload): within the request's
    /// head deadline, its SEAM-20 §3.13 budget (XO ruling on the #slot review, 6 November 2026), as before this change.
    Head,
}

impl ExecSlot {
    /// Takes the slot, in queue order, waiting while the session progresses: `ERR_DEADLINE_EXCEEDED` after `idle` with
    /// no step and no release on it, or at `until` (a [`SlotWait::Head`] wait's head deadline) whichever comes first.
    async fn take(
        &self,
        idle: Duration,
        until: Option<tokio::time::Instant>,
    ) -> Result<Slot, ExecFail> {
        use std::sync::atomic::Ordering;
        // one lock future for the whole wait, so a waiter keeps its place in the queue (tokio's Mutex is fair, FIFO)
        let lock = self.one.clone().lock_owned();
        tokio::pin!(lock);
        let mut seen = self.progress.load(Ordering::Acquire);
        let mut window = tokio::time::Instant::now() + idle;
        loop {
            let wake = until.map_or(window, |u| u.min(window));
            if let Ok(guard) = tokio::time::timeout_at(wake, &mut lock).await {
                return Ok(Slot {
                    guard: std::sync::Arc::new(guard),
                    progress: std::sync::Arc::clone(&self.progress),
                });
            }
            let now = tokio::time::Instant::now();
            if until.is_some_and(|u| now >= u) {
                return Err(fail(
                    err::ERR_DEADLINE_EXCEEDED,
                    "waiting for the session's exec slot",
                ));
            }
            if now < window {
                continue;
            }
            let p = self.progress.load(Ordering::Acquire);
            if p == seen {
                return Err(fail(
                    err::ERR_DEADLINE_EXCEEDED,
                    "the session's exec slot made no progress",
                ));
            }
            seen = p;
            window = now + idle;
        }
    }
}

/// A PUT's `Content-Type` and `x-amz-meta-*`, carried in `PutTarget` fields 5 and 6 so storage can gate and store
/// them. Empty fields cost zero wire bytes, so a PUT without metadata dispatches exactly as before.
#[derive(Default)]
pub(crate) struct PutMetadata {
    content_type: Vec<u8>,
    user_metadata: Vec<px::UserMetadataEntry>,
    /// S4.6, `PutTarget` field 7: the tag set, ascending by key; empty for none (zero wire bytes).
    tags: Vec<px::Tag>,
    /// S4.6 slice 3, `PutTarget` field 8: the holder's writer-lock token (210 bytes) the capability's io names; empty
    /// for none (zero wire bytes).
    lock_token: Vec<u8>,
    /// (S3 If-None-Match) `PutTarget` field 11: the PutObject's `If-None-Match: *` (CP-021's `Conditions`); `false`
    /// for none (zero wire bytes).
    if_none_match_any: bool,
}

impl PutMetadata {
    /// S4.6 slice 3: the writer-lock token a whole PutObject presents, after `check_plaintext` (`None`: none).
    pub(crate) fn with_lock_token(mut self, token: Option<Zeroizing<Vec<u8>>>) -> PutMetadata {
        self.lock_token = token.map(|t| t.to_vec()).unwrap_or_default();
        self
    }

    /// (S3 If-None-Match) The PutObject's `If-None-Match: *`, from its normalized `Conditions`.
    pub(crate) fn with_if_none_match(mut self, any: bool) -> PutMetadata {
        self.if_none_match_any = any;
        self
    }

    /// S4.6: the PutObject's `x-amz-tagging` set, as CP-021's `tagging::put_tagging` parsed, bounded and sorted it.
    pub(crate) fn with_tags(mut self, tags: Vec<(Vec<u8>, Vec<u8>)>) -> PutMetadata {
        self.tags = tags
            .into_iter()
            .map(|(key, value)| px::Tag { key, value })
            .collect();
        self
    }

    /// What `put.admit` sees of the PUT (S2.7): its `Content-Type` (empty for none) and its `x-amz-meta-*` entries,
    /// sorted by name, never the tags or the body (SEAM-16 INV-EXT-32).
    pub(crate) fn gate_view(&self) -> (&[u8], &[px::UserMetadataEntry]) {
        (&self.content_type, &self.user_metadata)
    }

    /// From CP-021's parse (SEAM-07 `PutArgs`). CP-021 has already bounded both and refused over-bound metadata
    /// (`S3_METADATA_TOO_LARGE`) and a repeated name before any dispatch; the entries are sorted by name bytes here, so
    /// the wire has one encoding and storage stores them in a deterministic order.
    pub(crate) fn from_args(p: &nv_stx_s3::op::PutArgs) -> PutMetadata {
        let mut user_metadata: Vec<px::UserMetadataEntry> = p
            .user_metadata
            .iter()
            .map(|(n, v)| px::UserMetadataEntry {
                name: n.as_bytes().to_vec(),
                value: v.as_bytes().to_vec(),
            })
            .collect();
        user_metadata.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        PutMetadata {
            content_type: p
                .content_type
                .as_ref()
                .map(|c| c.as_bytes().to_vec())
                .unwrap_or_default(),
            user_metadata,
            tags: Vec::new(),
            lock_token: Vec::new(),
            if_none_match_any: false,
        }
    }

    /// A version's stored metadata, as its read plan answered it (`LbReadPlan` fields 14 and 15): what a CopyObject
    /// under the `COPY` metadata directive gives its destination (S3: the source's `Content-Type` and user metadata).
    /// The entries were stored under SEAM-03 R3, the same bound `PutTarget` 5/6 carries; they are sorted by name here,
    /// as [`PutMetadata::from_args`] sorts, so the wire keeps one encoding. S4.6: the source's tag set (field 16) too,
    /// as S3's default `COPY` tagging directive carries it; it is stored ascending, so it is sent in that order.
    pub(crate) fn from_stored(
        content_type: &[u8],
        entries: &[nv_stx_metadata::lb_adapter::UserMetadataEntry],
        tags: &[nv_stx_metadata::lb_adapter::TagEntry],
    ) -> PutMetadata {
        let mut user_metadata: Vec<px::UserMetadataEntry> = entries
            .iter()
            .map(|e| px::UserMetadataEntry {
                name: e.name.clone(),
                value: e.value.clone(),
            })
            .collect();
        user_metadata.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        PutMetadata {
            content_type: content_type.to_vec(),
            user_metadata,
            tags: tags
                .iter()
                .map(|t| px::Tag {
                    key: t.key.clone(),
                    value: t.value.clone(),
                })
                .collect(),
            // a COPY's destination write presents no lock token (owed; CP-021 refuses one on a COPY)
            lock_token: Vec::new(),
            // nor a destination condition (CP-021 refuses one on a COPY)
            if_none_match_any: false,
        }
    }
}

/// A session's exec slot, held by one operation until it drops. Each step the operation makes, and its release, is
/// progress for the relays waiting behind it ([`ExecSlot::take`]).
pub(crate) struct Slot {
    /// The session's slot, shared with the operation's stream ([`Slot::link`]): it is released when both have gone.
    guard: std::sync::Arc<OwnedMutexGuard<()>>,
    progress: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl Slot {
    /// One step of the holder (a frame received, a window queued).
    fn step(&self) {
        self.progress
            .fetch_add(1, std::sync::atomic::Ordering::Release);
    }

    /// A hold on this slot for the operation's stream ([`Owned`]): an operation that ends before storage has ended
    /// its stream keeps the session's slot through that stream's drain, bounded by [`BODY_IDLE`].
    fn link(&self) -> SlotLink {
        SlotLink {
            _guard: std::sync::Arc::clone(&self.guard),
            progress: std::sync::Arc::clone(&self.progress),
            drain_idle: BODY_IDLE,
        }
    }
}

/// The session's exec slot as an operation's stream holds it ([`Slot::link`]). Storage serves one exec per session and
/// refuses any other request while a stream is open (`DeclinedOverload`, a client 503), so a stream the operation gave
/// up on keeps the slot until storage has ended it (S6.29 rt=4: an aborted GET's slot went at once, and the next
/// relays' Dispatches were refused in bursts of up to 172 on one session).
pub(crate) struct SlotLink {
    _guard: std::sync::Arc<OwnedMutexGuard<()>>,
    progress: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// How long the drain waits for storage's next frame before it retires the session ([`BODY_IDLE`]; shorter in
    /// tests).
    drain_idle: Duration,
}

impl Drop for SlotLink {
    fn drop(&mut self) {
        // the slot's release (when this was its last hold) is progress for the relays waiting on it
        self.progress
            .fetch_add(1, std::sync::atomic::Ordering::Release);
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.step();
    }
}

/// A session's exec slot as an operation holds it, with the request's header whose head deadline excludes the slot
/// wait ([`ExecClient::slot`]).
struct Held {
    slot: Slot,
    header: MetaHeader,
}

/// The head deadline `d` moved past the slot wait: the wait follows the progress rule, not the head deadline, so the
/// head budget left at `entry` is still left at `now`, when the slot is taken. An expired deadline stays as it was.
fn past_slot_wait(d: Deadline, entry: Instant, now: Instant) -> Deadline {
    d.remaining(entry)
        .map_or(d, |left| Deadline::after(now, left))
}

/// Why a relayed operation failed: the code the client's error renders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ExecFail {
    /// The registered code.
    pub(crate) code: ErrorCode,
    /// Why, for the one log line (never a byte of a body).
    pub(crate) rule: &'static str,
    /// The CommitId an `ERR_OUTCOME_UNKNOWN` after a permit is reconciled by (`Accepted`'s), when the lb holds one.
    pub(crate) commit: Option<[u8; 16]>,
    /// (S4.32 S5) The retry hint storage's refusal carried (`ErrorStatus.retry_after_ms`, SEAM-20 decoded), rendered
    /// as the S3 `Retry-After` (DESIGN §3.6 R1: a lone server's 503 with `Retry-After: 5`); `None` when it carried none.
    pub(crate) retry_after_ms: Option<u32>,
}

fn fail(code: ErrorCode, rule: &'static str) -> ExecFail {
    ExecFail {
        code,
        rule,
        commit: None,
        retry_after_ms: None,
    }
}

/// D503: the rule of a GET whose storage session was lost before storage sent anything for it: its reservation could
/// not open or ended unanswered, or (with no explicit reservation answered) its `Dispatch` could not open or the
/// stream ended before its first frame. Nothing reached the client and no answer byte arrived, so the GET may run once
/// on another session ([`ExecPool::repick_get`]); [`ExecFail::lost_before_answer`] is the only test of it.
pub(crate) const GET_LOST_BEFORE_ANSWER: &str =
    "the storage session was lost before storage answered any of the GET";
/// The reservation's own stream did not open (the session had ended).
const RESERVE_OPEN_LOST: &str = "the reservation stream could not open";
/// The session ended before the reservation's answer.
const RESERVE_LOST: &str = "the session ended during the reservation";

impl ExecFail {
    /// D503: a GET lost before storage answered anything of it ([`GET_LOST_BEFORE_ANSWER`]); nothing else is.
    pub(crate) fn lost_before_answer(&self) -> bool {
        self.code == err::ERR_TRANSPORT_LOST && self.rule == GET_LOST_BEFORE_ANSWER
    }

    /// D503: this failure as [`GET_LOST_BEFORE_ANSWER`] when `unanswered` and it is a transport loss, else unchanged.
    fn before_answer_if(self, unanswered: bool) -> ExecFail {
        if unanswered && self.code == err::ERR_TRANSPORT_LOST {
            fail(err::ERR_TRANSPORT_LOST, GET_LOST_BEFORE_ANSWER)
        } else {
            self
        }
    }

    /// S1.16: this failure naming `commit` (a 16-byte CommitId) as what reconciles it; any other length names none.
    fn reconciled_by(self, commit: Option<&[u8]>) -> ExecFail {
        ExecFail {
            commit: commit.and_then(|c| <[u8; 16]>::try_from(c).ok()),
            ..self
        }
    }
}

/// S6.29-AIS-L1 option C: a placed PUT's reservation declined `DECLINED_INELIGIBLE` after its probe chose the worker
/// (the single alternate's, or the own node's whose pools changed since its probe): a retryable overload, never a
/// further worker (SEAM-08 INV-RPC-08).
fn placed_declined() -> ExecFail {
    fail(
        err::ERR_RESERVE_EXHAUSTED,
        "storage declined the placed PUT's reservation as ineligible; no further alternate",
    )
}

/// S6.23 M5a: the membership routes this request to no session (no node takes new writes, or the session's node is
/// not routed): the retryable 503 `DEP_NOT_READY`, nothing sent.
pub(crate) fn not_routed(rule: &'static str) -> ExecFail {
    fail(nv_stx_errors::dep::DEP_NOT_READY, rule)
}

fn internal(rule: &'static str) -> ExecFail {
    fail(err::ERR_INTERNAL, rule)
}

/// S1.16 (G4 PR-1): the rule of a PutObject whose `Reconcile(fence = true)` answered `fenced`: it definitely did not
/// commit and never will (its CommitId's `Abandoned` marker), so the client gets the retryable `ServiceUnavailable`
/// with `Retry-After` (`relay::exec_err`), never `SlowDown`. Its retry is a new PUT with a new CommitId.
pub(crate) const RECONCILE_FENCED: &str =
    "the reconcile fenced the PUT's commit after its permit: nothing was published";
/// S1.16 (G4 PR-2): the rule of a permit-gated Complete (bit 27 negotiated) that storage answered with success before
/// its `Accepted` and permit: a protocol violation, refused, never the Complete's answer.
pub(crate) const COMPLETE_UNPERMITTED: &str =
    "storage answered a permit-gated Complete with success before its Accepted";

/// S1.16: at most this many `Reconcile` attempts settle one PutObject, each through a live session whose storage
/// advertises bit 11 (note r3 §3.4).
pub(crate) const RECONCILE_ATTEMPTS: u32 = 3;
/// S1.16: the reconcile's own deadline. After the permit the request has no total limit while it progresses (SEAM-20
/// §3.13), so the reconcile gets a fresh bounded budget, never the head deadline its body may have outlived.
pub(crate) const RECONCILE_BUDGET: Duration = Duration::from_secs(10);

/// S1.16: what a PutObject's `Reconcile` names besides its CommitId (`PutTarget` fields 1, 2 and 4).
#[derive(Clone, Debug)]
pub(crate) struct ReconcileTarget {
    bucket: Vec<u8>,
    key: Vec<u8>,
    generation: Vec<u8>,
}

/// S1.16: an ending after the permit whose outcome storage alone knows: storage's `Cancel` (answered
/// `ERR_OUTCOME_UNKNOWN`), a lost session, the answer deadline, or an ambiguous commit storage reported itself.
pub(crate) fn uncertain_after_permit(f: &ExecFail) -> bool {
    f.code == err::ERR_OUTCOME_UNKNOWN
        || f.code == err::ERR_TRANSPORT_LOST
        || f.code == err::ERR_DEADLINE_EXCEEDED
        || f.code == nv_stx_errors::io::IO_COMMIT_AMBIGUOUS
}

/// S1.16: the honest answer when no reconcile settled the outcome (no bit-11 session, every attempt failed, or a
/// protocol violation): `ERR_OUTCOME_UNKNOWN`, as before the reconcile existed; never a guess. It names `commit`, the
/// CommitId the PUT or Complete was accepted under, as what reconciles it.
fn unknown_after(f: ExecFail, commit: &[u8], why: &'static str) -> ExecFail {
    tracing::warn!(
        err.code = f.code.name(),
        rule = f.rule,
        why,
        commit = %hex16(commit),
        "a PUT's outcome stays unknown"
    );
    // SEAM-20 INV-ERR-13: an unknown outcome names what reconciles it, the CommitId
    fail(err::ERR_OUTCOME_UNKNOWN, why).reconciled_by(Some(commit))
}

/// S1.16: one `Reconcile` attempt in flight: its `ReconcileResult`, or why there is none.
pub(crate) type ReconcileCall<'a> = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<px::ReconcileResult, ExecFail>> + Send + 'a>,
>;

/// S1.16: one `Reconcile` through some live session whose storage advertises bit 11.
pub(crate) trait ReconcilePeers {
    /// `None`: no live session negotiated bit 11 `reconcile.fence`.
    fn attempt<'a>(&'a self, h: &'a MetaHeader, r: &'a px::Reconcile) -> Option<ReconcileCall<'a>>;
}

impl ReconcilePeers for ExecPool {
    fn attempt<'a>(&'a self, h: &'a MetaHeader, r: &'a px::Reconcile) -> Option<ReconcileCall<'a>> {
        // note r3 §3.4: any live storage session, not only the one that was lost
        let picked = self.pick_live(|c| c.negotiated(Feature::RECONCILE_FENCE))?;
        Some(Box::pin(async move { picked.reconcile(h, r).await }))
    }
}

fn hex16(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::with_capacity(32), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// S1.16 (G4 PR-1): settles a PutObject whose outcome became uncertain after its permit (`after`) with
/// `Reconcile(fence = true)` (`ask`), at most [`RECONCILE_ATTEMPTS`] attempts within [`RECONCILE_BUDGET`], each through
/// a live bit-11 session of `peers`; never a replay (SEAM-08 INV-RPC-07). `committed` is the PUT's success, rendered from
/// the reconciled outcome; `fenced` is [`RECONCILE_FENCED`]; anything else is `ERR_OUTCOME_UNKNOWN`. One warn line per
/// reconcile with the CommitId and the result, never key bytes (SEAM-18).
///
/// # Errors
/// [`RECONCILE_FENCED`]'s `ERR_DEPENDENCY_UNAVAILABLE`, or `ERR_OUTCOME_UNKNOWN`.
pub(crate) async fn reconcile_put(
    peers: &(dyn ReconcilePeers + Sync),
    h: &MetaHeader,
    ask: &px::Reconcile,
    after: ExecFail,
) -> Result<Committed, ExecFail> {
    let commit = hex16(&ask.commit_id);
    let now = Instant::now();
    let header = MetaHeader {
        deadline: Deadline::after(now, RECONCILE_BUDGET),
        ..h.clone()
    };
    let until = tokio::time::Instant::from_std(now) + RECONCILE_BUDGET;
    let mut tried = 0u32;
    let settled = loop {
        if tried == RECONCILE_ATTEMPTS {
            break Err(unknown_after(
                after,
                &ask.commit_id,
                "every reconcile attempt failed",
            ));
        }
        let Some(call) = peers.attempt(&header, ask) else {
            break Err(unknown_after(
                after,
                &ask.commit_id,
                "no live storage session advertises reconcile.fence",
            ));
        };
        tried += 1;
        match tokio::time::timeout_at(until, call).await {
            Ok(Ok(r)) => break judge(ask, &r, after),
            Ok(Err(f)) => {
                tracing::warn!(commit = %commit, attempt = tried, err.code = f.code.name(), rule = f.rule,
                    "a PUT's reconcile attempt failed");
            }
            Err(_) => {
                break Err(unknown_after(
                    after,
                    &ask.commit_id,
                    "the reconcile ran out of its budget",
                ));
            }
        }
    };
    let result = match &settled {
        Ok(_) => "committed",
        Err(f) if f.rule == RECONCILE_FENCED => "fenced",
        Err(_) => "unknown",
    };
    tracing::warn!(commit = %commit, attempts = tried, cause = after.code.name(), result,
        "a PUT's uncertain outcome was reconciled");
    settled
}

/// S1.16: the client's answer from one `ReconcileResult` `r` of `ask`.
fn judge(
    ask: &px::Reconcile,
    r: &px::ReconcileResult,
    after: ExecFail,
) -> Result<Committed, ExecFail> {
    use px::reconcile_result::Outcome;
    // SEAM-08 INV-RPC-07: Pending is refused after fence_if_unpublished (a protocol violation, never success or a retry)
    if matches!(r.outcome, Some(Outcome::Pending(_))) {
        tracing::error!(commit = %hex16(&ask.commit_id),
            "storage answered Pending to a Reconcile with fence_if_unpublished: a protocol violation");
        return Err(unknown_after(
            after,
            &ask.commit_id,
            "storage answered Pending after a fence",
        ));
    }
    if exec::validate_reconcile_result(r, true).is_err() {
        return Err(unknown_after(
            after,
            &ask.commit_id,
            "a ReconcileResult outside its shape",
        ));
    }
    match &r.outcome {
        Some(Outcome::Committed(o))
            if o.commit_id == ask.commit_id && o.internal_generation == ask.generation =>
        {
            Ok(Committed {
                etag: o.etag.clone(),
                public_version_id: o.public_version_id.clone(),
                commit_id: o.commit_id.clone(),
            })
        }
        Some(Outcome::Fenced(_)) => Err(fail(err::ERR_DEPENDENCY_UNAVAILABLE, RECONCILE_FENCED)),
        _ => Err(unknown_after(
            after,
            &ask.commit_id,
            "a ReconcileResult for another commit",
        )),
    }
}

/// (S4.7 folder ACL slice B) The rule a pinned PUT is refused by on a session without bit 25 `exec.put-pin` (a session
/// to an older storage): never sent unpinned instead.
pub(crate) const PUT_PIN_UNNEGOTIATED: &str =
    "a pinned PutTarget needs bit 25 exec.put-pin negotiated";

/// (S4.7 folder ACL slice B) `PutTarget.expected_head` for the folder decision's `pin` on a session where bit 25 is
/// `negotiated`. No pin is no field. A pin the session cannot carry is the retryable 503 `AUZ_DEPENDENCY_UNAVAILABLE`
/// (as an unnegotiated ResolveRead pin is, `MetaError::resolve_code`), never an unpinned PUT: a folder decision is
/// never published unpinned.
fn put_pin(
    pin: Option<nv_stx_metadata::lb_adapter::EvaluatedSelection>,
    negotiated: bool,
) -> Result<Option<px::put_target::ExpectedHead>, ExecFail> {
    use nv_stx_metadata::lb_adapter::EvaluatedSelection;
    use px::put_target::ExpectedHead;
    let Some(pin) = pin else {
        return Ok(None);
    };
    if !negotiated {
        // SEAM-18 INV-TEL-10: the rule only, never the key or the pinned generation
        tracing::warn!(
            rule = PUT_PIN_UNNEGOTIATED,
            "a folder decision's PUT pin cannot be carried; refused, never sent unpinned"
        );
        return Err(fail(
            nv_stx_errors::auz::AUZ_DEPENDENCY_UNAVAILABLE,
            PUT_PIN_UNNEGOTIATED,
        ));
    }
    Ok(Some(match pin {
        EvaluatedSelection::Version(g) => ExpectedHead::ExpectedGeneration(g.as_bytes().to_vec()),
        EvaluatedSelection::NoVersion => ExpectedHead::ExpectedNone(true),
    }))
}

/// (S4.7 folder ACL slice B) `CompleteTarget.expected_head` (fields 7/8) for the fresh Complete-time folder decision's
/// `pin`, by [`put_pin`]'s rules (bit 25 carries both targets' pins; they ship together).
pub(crate) fn complete_pin(
    pin: Option<nv_stx_metadata::lb_adapter::EvaluatedSelection>,
    negotiated: bool,
) -> Result<Option<px::complete_target::ExpectedHead>, ExecFail> {
    use px::complete_target::ExpectedHead as Complete;
    use px::put_target::ExpectedHead as Put;
    Ok(put_pin(pin, negotiated)?.map(|h| match h {
        Put::ExpectedGeneration(g) => Complete::ExpectedGeneration(g),
        Put::ExpectedNone(n) => Complete::ExpectedNone(n),
    }))
}

/// (S3 If-None-Match) The rule a PutObject or CompleteMultipartUpload with `If-None-Match: *` is refused by on a session
/// without bit 26 `exec.put-if-none-match` (a session to an older storage, which would overwrite): never sent
/// unconditionally instead.
pub(crate) const PUT_INM_UNNEGOTIATED: &str =
    "If-None-Match: * needs bit 26 exec.put-if-none-match negotiated";

/// (S3 If-None-Match) `if_none_match_any` for a `PutTarget` or `CompleteTarget` on a session where bit 26 is
/// `negotiated`. A condition the session cannot carry is `501 S3_HEADER_UNSUPPORTED`, as CP-021 answered every PUT
/// precondition before bit 26 (SEAM-07 INV-S3-22): never a write without it.
pub(crate) fn put_if_none_match(inm: bool, negotiated: bool) -> Result<bool, ExecFail> {
    if inm && !negotiated {
        // SEAM-18 INV-TEL-10: the rule only, never the key
        tracing::warn!(
            rule = PUT_INM_UNNEGOTIATED,
            "a PUT's If-None-Match cannot be carried; refused, never sent unconditional"
        );
        return Err(fail(
            nv_stx_errors::s3::S3_HEADER_UNSUPPORTED,
            PUT_INM_UNNEGOTIATED,
        ));
    }
    Ok(inm)
}

/// Whether `body` is a CompleteMultipartUpload Dispatch.
fn is_complete(body: &proto::envelope::Body) -> bool {
    matches!(
        body,
        proto::envelope::Body::Dispatch(d)
            if matches!(
                d.target.as_ref().and_then(|t| t.kind.as_ref()),
                Some(px::target_identity::Kind::Complete(_))
            )
    )
}

/// Whether `body` is a Dispatch of a continued Complete (SEAM-08 §3.3).
fn is_continued_complete(body: &proto::envelope::Body) -> bool {
    matches!(
        body,
        proto::envelope::Body::Dispatch(d)
            if matches!(
                d.target.as_ref().and_then(|t| t.kind.as_ref()),
                Some(px::target_identity::Kind::Complete(c)) if c.continued
            )
    )
}

/// The `required` set of an EXEC request on a session that `negotiated` these features: `CORE_V1`, plus every feature
/// the body cannot be served without.
fn required_features(body: &proto::envelope::Body, negotiated: FeatureSet) -> FeatureSet {
    let mut required = FeatureSet::EMPTY.with(Feature::CORE_V1);
    // SEAM-08 INV-RPC-05: (S1.16 G4 PR-2, note r3 §3.3 A1) a Complete on a session that negotiated bit 27
    // `exec.complete-permit` requires it: storage then answers one Accepted and publishes only after the permit
    // (`ExecClient::unary`); a session without bit 27 keeps the unary Complete. Bit 11 never gates a Complete.
    if is_complete(body) && negotiated.contains(Feature::EXEC_COMPLETE_PERMIT) {
        required = required.with(Feature::EXEC_COMPLETE_PERMIT);
    }
    // SEAM-08 INV-RPC-05: a continued Complete requires bit 17, so a worker without it refuses the Dispatch
    // instead of publishing the first chunk alone
    if is_continued_complete(body) {
        required = required.with(Feature::EXEC_COMPLETE_CONTINUATION);
    }
    // SEAM-08 INV-RPC-05: a CRC-32C permit digest requires bit 18, so a worker that cannot match it refuses it
    if matches!(body, proto::envelope::Body::Dispatch(d)
        if d.transport.as_ref().is_some_and(|p| p.digest_alg == exec::DIGEST_CRC32C))
    {
        required = required.with(Feature::PERMIT_CRC32C);
    }
    // SEAM-08 INV-RPC-09 OD-RPC-15: an inline reservation requires bit 12 (INV-RPC-05), so a worker that only redeems
    // explicit grants refuses the Dispatch instead of running it unreserved
    if matches!(body, proto::envelope::Body::Dispatch(d)
        if matches!(d.credit.as_ref().and_then(|c| c.kind.as_ref()),
            Some(px::credit_ref::Kind::ReserveInline(_))))
    {
        required = required.with(Feature::EXEC_RESERVE_INLINE);
    }
    // D36 (c), SEAM-08 INV-RPC-05: early windows require bit 20, so a worker that cannot hold them refuses the Dispatch
    if matches!(body, proto::envelope::Body::Dispatch(d) if d.early_windows > 0) {
        required = required.with(Feature::EXEC_EARLY_WINDOWS);
    }
    // SEAM-08 INV-RPC-05: (S1.16) a Reconcile's bucket, key and generation are bit 11's, so a worker without it refuses
    // the request instead of reading it without them
    if matches!(body, proto::envelope::Body::Reconcile(_)) {
        required = required.with(Feature::RECONCILE_FENCE);
    }
    required
}

/// A `Dispatch` that could not open. Only a CompleteMultipartUpload grows past 64 KiB, and its list was checked
/// against the session's cap before anything was sent, so `TooLarge` here is the backstop: `EntityTooLarge`.
fn open_fail(e: OpenError) -> ExecFail {
    match e {
        OpenError::TooLarge => fail(
            s3::S3_ENTITY_TOO_LARGE,
            "the Dispatch is over the frame bound",
        ),
        _ => fail(
            err::ERR_TRANSPORT_LOST,
            "the Dispatch stream could not open",
        ),
    }
}

/// One GET window's bytes as [`GetOut`] holds them: its own buffer, or a range of the frame it arrived in (the
/// handed-over receive buffer, marked payload so its drop skips the wipe), so the window is never copied out of the frame.
pub(crate) enum Window {
    Owned(Vec<u8>),
    Frame {
        body: crate::session::streams::Body,
        at: std::ops::Range<usize>,
    },
    /// (operator q44 R-E) The first `len` bytes of a relay slot storage posted: read in place, never copied. The slot
    /// stays this stream's, and storage writes it again only after the lb grants it again, once this window is written.
    Slot {
        relay: std::sync::Arc<Relay>,
        slot: u32,
        len: usize,
    },
}

impl Window {
    /// The window's bytes: a relay slot's are held as a read for as long as the view lives (the lb cannot clear the
    /// slot under it, nv-stx4's review M4).
    fn bytes(&self) -> WindowBytes<'_> {
        match self {
            Window::Owned(v) => WindowBytes::Plain(v),
            Window::Frame { body, at } => {
                WindowBytes::Plain(body.get(at.clone()).unwrap_or_default())
            }
            Window::Slot { relay, slot, len } => relay
                .bytes(*slot, *len)
                .map_or(WindowBytes::Plain(&[]), WindowBytes::Slot),
        }
    }
}

/// A [`Window`]'s bytes while they are written.
enum WindowBytes<'a> {
    Plain(&'a [u8]),
    Slot(nv_stx_transport::local_ipc::relay::SlotRead<'a>),
}

impl core::ops::Deref for WindowBytes<'_> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            WindowBytes::Plain(b) => b,
            WindowBytes::Slot(r) => r,
        }
    }
}

impl From<Vec<u8>> for Window {
    fn from(v: Vec<u8>) -> Window {
        Window::Owned(v)
    }
}

/// B3: renders the framed response head from the worker's `HeadConfirm`; `None` refuses the stream before any client
/// byte.
pub(crate) type HeadRender<'r> = dyn FnMut(&px::HeadConfirm) -> Option<Vec<u8>> + Send + 'r;

/// Where a streamed GET's bytes go (D9-4d): the response head, then the body in order, always one window behind
/// storage. A window is written only when the next one arrives, and the last only when storage's `Completed` is
/// accepted ([`GetOut::finish`]), so a GET that fails late (a digest or a read error at the end of the object) never
/// hands the client its whole `Content-Length`. The head waits for the first window too, so a GET refused before any
/// byte still gets its rendered error. At most one window is held.
pub(crate) struct GetOut<'w, W> {
    out: &'w mut W,
    /// The framed response head, until it is written.
    head: Option<Vec<u8>>,
    /// B3: the head is rendered only from the worker's `HeadConfirm`; until then nothing has been written.
    pending: bool,
    /// The newest window, not yet written.
    held: Option<Window>,
    /// Each write (the head and a window, or the flush) has this long: a client that stops reading is cut after it,
    /// and frees its exec session (D9-4e, #794 review MED-1); one that keeps reading has no total limit.
    idle: Duration,
}

impl<'w, W: AsyncWrite + Unpin> GetOut<'w, W> {
    /// A GET body for `out`, behind the framed `head`; each write has [`BODY_IDLE`].
    pub(crate) fn new(out: &'w mut W, head: Vec<u8>) -> Self {
        GetOut {
            out,
            head: Some(head),
            pending: false,
            held: None,
            idle: BODY_IDLE,
        }
    }

    /// B3: a GET body for `out` whose head is set at `Accepted` ([`GetOut::set_head`]), from the worker's resolution.
    pub(crate) fn pending(out: &'w mut W) -> Self {
        GetOut {
            out,
            head: None,
            pending: true,
            held: None,
            idle: BODY_IDLE,
        }
    }

    /// B3: the framed head rendered from the worker's `HeadConfirm`, written before the first window.
    fn set_head(&mut self, head: Vec<u8>) {
        self.head = Some(head);
        self.pending = false;
    }

    /// A `GetOut` whose writes each have `idle` (tests; the product's is [`BODY_IDLE`]).
    #[cfg(test)]
    fn with_idle(out: &'w mut W, head: Vec<u8>, idle: Duration) -> Self {
        GetOut {
            out,
            head: Some(head),
            pending: false,
            held: None,
            idle,
        }
    }

    /// A byte of the response is on the connection: a failure now can render nothing, and the connection must be
    /// aborted short of the body's `Content-Length`.
    pub(crate) fn started(&self) -> bool {
        self.head.is_none() && !self.pending
    }

    /// The next window: the one held before it goes to the client, and is returned once written (a relay slot is
    /// granted again only then).
    async fn window(&mut self, bytes: impl Into<Window>) -> std::io::Result<Option<Window>> {
        match self.held.replace(bytes.into()) {
            Some(prev) => {
                let written = self.write(&prev.bytes()).await;
                written.map(|()| Some(prev))
            }
            None => Ok(None),
        }
    }

    /// The held window is dropped unwritten: the GET failed, and its slot may go back to the pool.
    fn discard(&mut self) {
        self.held = None;
    }

    /// The head, if not yet written, then `bytes`.
    async fn write(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        let idle = self.idle;
        let out = &mut *self.out;
        let head = self.head.take();
        tokio::time::timeout(idle, async move {
            // R4: the head's own write is the child span `lb.reply_head` (bed_spans); a direct GET's empty head is none
            if let Some(h) = head.filter(|h| !h.is_empty()) {
                let timer = crate::spans::Timer::start();
                let wrote = out.write_all(&h).await;
                timer.end("lb.reply_head", wrote.is_ok());
                wrote?;
            }
            out.write_all(bytes).await
        })
        .await
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))?
    }

    /// Storage's `Completed` was accepted: the held window, then the flush.
    async fn finish(&mut self) -> std::io::Result<()> {
        let last = self.held.take();
        let bytes = last.as_ref().map(Window::bytes);
        self.write(bytes.as_deref().unwrap_or_default()).await?;
        tokio::time::timeout(self.idle, self.out.flush())
            .await
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))?
    }
}

/// The rule of a GET whose client ended its connection during the body ([`client_gone`]): a client abort, not a server
/// fault (`relay`'s stopped-after-head log line).
pub(crate) const CLIENT_GONE: &str = "the client's connection ended during the GET's body";

/// The client stopped taking the body: a stall past [`BODY_IDLE`] (#794 review LOW-1: logged as the deadline it is),
/// or the connection gone.
fn client_gone(e: std::io::Error) -> ExecFail {
    if e.kind() == std::io::ErrorKind::TimedOut {
        fail(
            err::ERR_DEADLINE_EXCEEDED,
            "the client took no GET body bytes within the idle bound",
        )
    } else {
        fail(err::ERR_TRANSPORT_LOST, CLIENT_GONE)
    }
}

/// The parts of a `Dispatch` the pipeline builds (the kernel's context claim and capability among them).
#[derive(Debug)]
pub(crate) struct DispatchParts {
    /// The encoded `NormalizedOperation` (SEAM-07 §3.9.1).
    pub(crate) op: Vec<u8>,
    /// The `ContextClaim`, DM-CBE.
    pub(crate) context: Vec<u8>,
    /// The capability token.
    pub(crate) capability: Zeroizing<Vec<u8>>,
    /// Its `ScopedCapabilityId`.
    pub(crate) capability_id: [u8; 16],
    /// The original request (SEAM-08 INV-RPC-20: byte-exact).
    pub(crate) evidence: px::OriginalRequestEvidence,
    /// The pinned generations.
    pub(crate) pins: px::PinnedGenerations,
    /// The accepted decision's guard set, as carried (SEAM-08 0.14 `policy_guards`).
    pub(crate) policy_guards: Vec<u8>,
    /// The permit digest algorithm the dispatch declares (`TransportPlan.digest_alg`): SHA-256, or CRC-32C for a
    /// PutObject the relay found eligible on a session with bit 18 ([`ExecClient::permit_crc32c`]).
    pub(crate) digest_alg: u32,
}

/// What a committed PUT answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Committed {
    /// The ETag, as storage stored it (quoted).
    pub(crate) etag: Vec<u8>,
    /// The public version ID; empty for an unversioned bucket.
    pub(crate) public_version_id: Vec<u8>,
    /// S1.16 (G4 PR-2): the commit's 16-byte CommitId (`CommittedOutcome.commit_id`), the `ReconcileRef` of an outcome
    /// the lb cannot render (a reconciled copy with no ETag, `copy::copy_etag`).
    pub(crate) commit_id: Vec<u8>,
}

/// The lb's exec client over its one storage session.
pub(crate) struct ExecClient {
    session: Client,
    peer: ExecPeer,
    /// Storage serves one exec request per session at a time (pilot loop): one operation at a time here.
    one: ExecSlot,
    /// S6.29-AIS-L1 option C: the routes of the PutObjects [`ExecPool::pick_put`] placed on this session, by request ID,
    /// at most [`PLACED_MAX`].
    placed: std::sync::Mutex<VecDeque<([u8; 16], RouteTry)>>,
    /// S6.23 M5a: the membership this session's node is routed by (`None`: no filter, none wired).
    membership: Option<std::sync::Arc<MembershipView>>,
}

impl core::fmt::Debug for ExecClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ExecClient")
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

/// S6.29 s629r3h (XO 21 Nov, proof before a fix): the PutObject placements this process has made; the first logs the
/// pool's members ([`ExecPool::place_put`]).
static PUT_PLACEMENTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// S6.29 s629r3h: how many of the first PutObject placements log the node picked (bounded log volume).
const PUT_PICKS_LOGGED: u64 = 8;

/// S6.29 s629r3i (XO 21 Nov ruling 1): the members' indices in the order [`ExecPool::pick_tier`]'s rotation visits
/// them: round-robin over the storage targets, each target's members in their own order. Tied picks (every load equal,
/// as in a short burst or a run's first PUTs) then go node by node instead of filling target 0's sessions first: s629r3i
/// placed all 24 datagen PUTs on one node of three. The identity on a one-target pool (single-node order unchanged).
fn interleaved(targets: &[usize]) -> Vec<usize> {
    let mut by_target =
        std::collections::BTreeMap::<usize, std::collections::VecDeque<usize>>::new();
    for (i, t) in targets.iter().enumerate() {
        by_target.entry(*t).or_default().push_back(i);
    }
    let mut order = Vec::with_capacity(targets.len());
    while order.len() < targets.len() {
        for q in by_target.values_mut() {
            if let Some(i) = q.pop_front() {
                order.push(i);
            }
        }
    }
    order
}

/// D9-4c PILOT: the lb's storage sessions for the exec path. [`ExecPool::pick`] hands a relay the member with the
/// fewest relays in flight (ties to the next in rotation); the relay mints and sends on that one member only.
/// Clones share the members: `main` keeps one to put a re-established session in a lost one's place
/// ([`ExecPool::replace`]); a relay keeps the member it picked until it is done.
pub(crate) struct ExecPool<T = ExecClient> {
    members: std::sync::Arc<[Member<T>]>,
    next: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// S6.29 s629r3i (XO 21 Nov ruling 1): the order the rotation visits the members in, round-robin over the targets
    /// ([`interleaved`]); member indices themselves never move ([`ExecPool::replace`] keeps a session task's index).
    order: std::sync::Arc<[usize]>,
    /// E4b: how many storage targets (nodes) the members are spread over; 1 on a single-node bed.
    targets: usize,
    /// S6.29-AIS-L1 option C: whether a PutObject prefers the lb's own node (`put_local_preference`, off by default).
    put_local: bool,
    /// S6.29-AIS-L1 option C: the (namespace, node) pairs a PUT reservation was declined on, shared by the clones and
    /// dropped when a session is re-established ([`ExecPool::replace`]).
    ineligible: std::sync::Arc<IneligibleCache>,
    /// S6.29-AIS-L1 option C: the (namespace, node) pairs a PUT probe reservation was granted on (their PUTs are not
    /// probed), shared and dropped like `ineligible`.
    eligible: std::sync::Arc<EligibleCache>,
    /// S6.23 M5a: the membership the places are routed by, and each member's storage node; `None` (before the start
    /// wires it): every place is routed as before.
    membership: Option<PoolMembership<T>>,
    /// CT-RPC-40: the pool's current SEAM-11 topology generation, the highest a member's verified HELLO_ACK named (0:
    /// none seen yet), shared by the clones.
    topology: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// CT-RPC-40: how a member names its session's topology generation (`None` from it: unknown); `None` (a pool not
    /// given one, unit tests of other rules): locality is not judged by topology.
    topology_of: Option<fn(&T) -> Option<u64>>,
}

/// S6.23 M5a: a pool's membership view and how a member names its storage node.
type PoolMembership<T> = (std::sync::Arc<MembershipView>, fn(&T) -> [u8; 16]);

/// S6.23 M5a: what a pick needs of a place's membership route. A pick for [`Need::Routed`] or [`Need::NewWrite`] takes
/// a Joining node only when no live place of the preferred tier meets the need ([`ExecPool::pick_need`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Need {
    /// Any routed node (Active, Draining; Joining at the lower tier): reads, deletes, anything else.
    Routed,
    /// A node that takes new writes (Active; Joining at the lower tier): a new PutObject, CreateMultipartUpload or
    /// CopyObject (C2).
    NewWrite,
    /// The node holding an existing upload (Active, Joining or Draining, one tier): its UploadPart, UploadPartCopy,
    /// Complete and Abort (C2, H1), never repicked elsewhere.
    Holder,
    /// No membership filter: the last resort of [`ExecPool::pick`] when no place is routed (its session then refuses
    /// to send, [`ExecClient::envelope_at`]).
    Unrouted,
}

/// S6.29-AIS-L1 option C: a PutObject's session and why it was chosen. `probe`: the picked session's node when its
/// (namespace, node) pair is in neither cache, so its reservation is probed first (the key a decline or a grant is
/// cached under); `None`: routed as before, no probe.
pub(crate) struct Placed<'a, T> {
    pub(crate) picked: Picked<'a, T>,
    pub(crate) reason: PutReason,
    pub(crate) probe: Option<[u8; 16]>,
}

/// One place in the pool: its current session, the relays in flight on that place, and whether its session is lost
/// (set by `main` when the session ends after READY, cleared when [`ExecPool::replace`] fills the place again).
struct Member<T> {
    /// E4b: the storage target (configured socket) this place's sessions dial; re-established on the same one.
    target: usize,
    now: std::sync::RwLock<std::sync::Arc<T>>,
    load: std::sync::atomic::AtomicUsize,
    lost: std::sync::atomic::AtomicBool,
    /// D503: the place's session task has ended ([`ExecPool::mark_lost`]); a place only `lost` is a running session of
    /// a node another of whose sessions ended ([`ExecPool::mark_suspect`]). When every eligible place is lost, an ended
    /// one is the last choice.
    ended: std::sync::atomic::AtomicBool,
}

impl<T> Member<T> {
    fn current(&self) -> std::sync::Arc<T> {
        std::sync::Arc::clone(
            &self
                .now
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }
}

impl<T> Clone for ExecPool<T> {
    fn clone(&self) -> Self {
        ExecPool {
            members: std::sync::Arc::clone(&self.members),
            next: std::sync::Arc::clone(&self.next),
            order: std::sync::Arc::clone(&self.order),
            targets: self.targets,
            put_local: self.put_local,
            ineligible: std::sync::Arc::clone(&self.ineligible),
            eligible: std::sync::Arc::clone(&self.eligible),
            membership: self.membership.clone(),
            topology: std::sync::Arc::clone(&self.topology),
            topology_of: self.topology_of,
        }
    }
}

impl<T> core::fmt::Debug for ExecPool<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ExecPool")
            .field("members", &self.members.len())
            .finish_non_exhaustive()
    }
}

/// One relay's member of the pool; its in-flight count falls when it drops.
pub(crate) struct Picked<'a, T> {
    member: std::sync::Arc<T>,
    load: &'a std::sync::atomic::AtomicUsize,
}

impl<T> core::ops::Deref for Picked<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.member
    }
}

impl<T> Drop for Picked<'_, T> {
    fn drop(&mut self) {
        self.load.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        nv_stx_runtime::placement::leave();
    }
}

impl<T> ExecPool<T> {
    /// The pool over `members`, all on one storage target; `None` when there is none.
    #[cfg(test)]
    pub(crate) fn new(members: Vec<T>) -> Option<Self> {
        Self::with_targets(members.into_iter().map(|m| (0, m)).collect())
    }

    /// E4b: the pool over `members`, each tagged with the storage target it dials; `None` when there is none.
    pub(crate) fn with_targets(members: Vec<(usize, T)>) -> Option<Self> {
        if members.is_empty() {
            return None;
        }
        let targets = members
            .iter()
            .map(|(t, _)| *t)
            .max()
            .map_or(1, |t| t.saturating_add(1));
        let order = interleaved(&members.iter().map(|(t, _)| *t).collect::<Vec<_>>()).into();
        Some(ExecPool {
            members: members
                .into_iter()
                .map(|(target, m)| Member {
                    target,
                    now: std::sync::RwLock::new(std::sync::Arc::new(m)),
                    load: std::sync::atomic::AtomicUsize::new(0),
                    lost: std::sync::atomic::AtomicBool::new(false),
                    ended: std::sync::atomic::AtomicBool::new(false),
                })
                .collect(),
            next: std::sync::Arc::default(),
            order,
            targets,
            put_local: false,
            ineligible: std::sync::Arc::default(),
            eligible: std::sync::Arc::default(),
            membership: None,
            topology: std::sync::Arc::default(),
            topology_of: None,
        })
    }

    /// CT-RPC-40: the pool judging locality by its members' topology generations, `of(m)` naming member `m`'s (its
    /// session's verified HELLO_ACK `topology_generation`); the pool's current one starts at the highest of them.
    pub(crate) fn with_topology(mut self, of: fn(&T) -> Option<u64>) -> Self {
        self.topology_of = Some(of);
        for m in self.members.iter() {
            if let Some(g) = of(&m.current()) {
                self.note_topology(g);
            }
        }
        self
    }

    /// CT-RPC-40: a session of topology generation `g` was (re)established. Above the pool's current one it becomes
    /// current and both locality caches are dropped (SEAM-08 §3.11: a topology change invalidates locality); `true`
    /// then.
    pub(crate) fn note_topology(&self, g: u64) -> bool {
        let before = self
            .topology
            .fetch_max(g, std::sync::atomic::Ordering::AcqRel);
        if g > before {
            self.invalidate_locality();
            return true;
        }
        false
    }

    /// CT-RPC-40: storage answered an operation of this pool with `code`. A `DM_STALE_GENERATION` (a stale route,
    /// namespace epoch or topology pin, SEAM-08 INV-RPC-24) drops both locality caches; `true` then.
    pub(crate) fn note_answer(&self, code: ErrorCode) -> bool {
        if code == nv_stx_errors::dm::DM_STALE_GENERATION {
            self.invalidate_locality();
            return true;
        }
        false
    }

    /// Drops every cached (namespace, node) pair, ineligible and eligible alike.
    fn invalidate_locality(&self) {
        self.ineligible.clear();
        self.eligible.clear();
    }

    /// CT-RPC-40: whether member `m` may be scored local: its session's topology generation is known and is the pool's
    /// current one (always, for a pool not given its members' generations).
    fn topology_current(&self, m: &T) -> bool {
        let Some(of) = self.topology_of else {
            return true;
        };
        let current = self.topology.load(std::sync::atomic::Ordering::Acquire);
        // SEAM-08 INV-RPC-24: unknown topology is not zero-cost local traffic, nor is a stale one
        of(m).is_some_and(|g| g != 0 && g == current)
    }

    /// S6.29-AIS-L1 option C: the pool with the PutObject local preference `on` or off (`put_local_preference`).
    pub(crate) fn with_put_local_preference(mut self, on: bool) -> Self {
        self.put_local = on;
        self
    }

    /// S6.23 M5a: the pool routed by `view`, `node(m)` naming member `m`'s storage node; `None`: no filter (every
    /// product start).
    pub(crate) fn with_membership(
        mut self,
        view: Option<std::sync::Arc<MembershipView>>,
        node: fn(&T) -> [u8; 16],
    ) -> Self {
        self.membership = view.map(|v| (v, node));
        self
    }

    /// S6.23 M5a: whether member `m`'s node meets `need` (always, with no membership); `joining`: a Joining node
    /// counts (the lower tier).
    fn meets(&self, m: &T, need: Need, joining: bool) -> bool {
        let Some((view, node)) = &self.membership else {
            return true;
        };
        match (need, view.route(&node(m))) {
            (Need::Unrouted, _)
            | (Need::Holder, Route::All | Route::Joining | Route::NoNewWrites)
            | (Need::Routed, Route::All | Route::NoNewWrites)
            | (Need::NewWrite, Route::All) => true,
            (Need::Routed | Need::NewWrite, Route::Joining) => joining,
            (_, Route::Nothing) | (Need::NewWrite, Route::NoNewWrites) => false,
        }
    }

    /// S6.23 M5a: whether some place takes a new write (C2), lost or not, Joining included (with no membership,
    /// always).
    pub(crate) fn any_writable(&self) -> bool {
        self.membership.is_none()
            || self
                .members
                .iter()
                .any(|m| self.meets(&m.current(), Need::NewWrite, true))
    }

    /// S6.23 M5a: whether a live place's node takes new writes at the preferred tier (Active, or no membership).
    fn top_writable_live(&self) -> bool {
        self.members.iter().any(|m| {
            !m.lost.load(std::sync::atomic::Ordering::Acquire)
                && self.meets(&m.current(), Need::NewWrite, false)
        })
    }

    /// S6.23 M5a (C2): where a CopyObject's destination, a new write, is written once its source was read on `read`.
    /// `None`: on `read` itself (its node takes new writes at the preferred tier, or at the lower one while no live
    /// place's node is at the preferred one; always with no membership). Else the session of a place that takes new
    /// writes (any node may write a CopyObject's destination: single copy).
    ///
    /// # Errors
    /// The retryable 503 when no place takes new writes (as a PutObject's, [`ExecPool::any_writable`]).
    pub(crate) fn pick_copy_writer(&self, read: &T) -> Result<Option<Picked<'_, T>>, ExecFail> {
        if self.meets(read, Need::NewWrite, false)
            || (self.meets(read, Need::NewWrite, true) && !self.top_writable_live())
        {
            return Ok(None);
        }
        self.pick_need(|_| true, Need::NewWrite)
            .map(Some)
            .ok_or_else(|| {
                not_routed(
                    "S6.23 M5a: no storage node the membership routes takes a new CopyObject",
                )
            })
    }

    /// S6.23 M5a (H1): the session an existing upload's step (UploadPart, UploadPartCopy, Complete, Abort) runs on in a
    /// pool of several targets: target 0's (sticky until the upload names its node, E4b-2), the node holding the upload,
    /// Joining or Draining included. Never another node's (which would answer a non-retryable NoSuchUpload): when the
    /// membership routes nothing to target 0's node, the retryable 503. With no place on target 0, any (as before).
    ///
    /// # Errors
    /// That 503.
    pub(crate) fn pick_upload_step(&self) -> Result<Picked<'_, T>, ExecFail> {
        if !self.members.iter().any(|m| m.target == 0) {
            return Ok(self.pick());
        }
        self.pick_target(0).ok_or_else(|| {
            not_routed("S6.23 M5a: the membership routes nothing to the node holding the upload")
        })
    }

    /// S6.23 M5a: the session a new CreateMultipartUpload runs on, routed only to a node that takes new writes (C2):
    /// on several targets target 0's (an upload's later steps stay on target 0 until it names its node, E4b-2), else
    /// any. `None`: no such place (the caller's retryable 503), never a place whose later steps could not follow it.
    pub(crate) fn pick_create(&self) -> Option<Picked<'_, T>> {
        if self.targets > 1 && self.members.iter().any(|m| m.target == 0) {
            self.pick_need(|m| m.target == 0, Need::NewWrite)
        } else {
            self.pick_need(|_| true, Need::NewWrite)
        }
    }

    /// E4b: how many storage targets the pool spans (1 on a single-node bed, where nothing routes by holder).
    pub(crate) fn targets(&self) -> usize {
        self.targets
    }

    /// Puts `m` in place `i` (a re-established session in a lost one's place); relays already holding the old member
    /// finish on it. `false` when there is no place `i`.
    pub(crate) fn replace(&self, i: usize, m: T) -> bool {
        let Some(member) = self.members.get(i) else {
            return false;
        };
        let topology = self.topology_of.and_then(|of| of(&m));
        *member
            .now
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = std::sync::Arc::new(m);
        member
            .ended
            .store(false, std::sync::atomic::Ordering::Release);
        member
            .lost
            .store(false, std::sync::atomic::Ordering::Release);
        // CT-RPC-40: a re-established session of a higher topology generation makes it the pool's current one
        if let Some(g) = topology {
            self.note_topology(g);
        }
        // S6.29-AIS-L1 option C: no placement generation reaches the lb yet, and the topology generation does not move
        // when a worker's pools change, so a re-established session (its worker's pools may have changed) drops every
        // cached pair, ineligible (the SEAM-08 owner's condition 3) and eligible alike
        self.invalidate_locality();
        true
    }

    /// Marks place `i`'s session lost (#830 review MED-2): [`ExecPool::pick`] passes it over until
    /// [`ExecPool::replace`] fills the place again. `false` when there is no place `i`.
    pub(crate) fn mark_lost(&self, i: usize) -> bool {
        let Some(member) = self.members.get(i) else {
            return false;
        };
        member
            .ended
            .store(true, std::sync::atomic::Ordering::Release);
        member
            .lost
            .store(true, std::sync::atomic::Ordering::Release);
        // S6.23 M5a: a lost session reads the membership at once
        if let Some((view, _)) = &self.membership {
            view.wake();
        }
        true
    }

    /// D503: marks place `i` lost while its session still runs, because another session of its node ended (the node
    /// may be down, and its other sessions have not seen it yet): [`ExecPool::pick`] passes it over while any other
    /// eligible place is live, and prefers it to an ended place. [`ExecPool::mark_live`] or [`ExecPool::replace`] clears
    /// it. `false` when there is no place `i`.
    pub(crate) fn mark_suspect(&self, i: usize) -> bool {
        let Some(member) = self.members.get(i) else {
            return false;
        };
        member
            .lost
            .store(true, std::sync::atomic::Ordering::Release);
        true
    }

    /// D503: place `i`'s running session is live again (its node formed a new session); a place whose session ended
    /// stays lost until [`ExecPool::replace`]. `false` when there is no place `i` or its session ended.
    pub(crate) fn mark_live(&self, i: usize) -> bool {
        use std::sync::atomic::Ordering;
        let Some(member) = self.members.get(i) else {
            return false;
        };
        if member.ended.load(Ordering::Acquire) {
            return false;
        }
        member.lost.store(false, Ordering::Release);
        true
    }

    /// D503: the places whose current session satisfies `f`: how many are live (not lost), and how many in all.
    pub(crate) fn places_where(&self, f: impl Fn(&T) -> bool) -> (usize, usize) {
        use std::sync::atomic::Ordering;
        self.members
            .iter()
            .filter(|m| f(&m.current()))
            .fold((0, 0), |(live, all), m| {
                (
                    live.saturating_add(usize::from(!m.lost.load(Ordering::Acquire))),
                    all.saturating_add(1),
                )
            })
    }

    /// D503: [`ExecPool::pick`] among the live (not lost) places whose current session satisfies `f`; `None` when no
    /// live place does (never a lost one).
    pub(crate) fn pick_live(&self, f: impl Fn(&T) -> bool) -> Option<Picked<'_, T>> {
        self.pick_among(|m| !m.lost.load(std::sync::atomic::Ordering::Acquire) && f(&m.current()))
    }

    /// q81: whether any place's session is lost and not yet replaced (the lb is re-establishing it).
    pub(crate) fn any_lost(&self) -> bool {
        self.members
            .iter()
            .any(|m| m.lost.load(std::sync::atomic::Ordering::Acquire))
    }

    /// How many sessions the pool holds.
    pub(crate) fn len(&self) -> usize {
        self.members.len()
    }

    /// The member with the fewest relays in flight, counted as one more until the returned [`Picked`] drops. A place
    /// whose session is lost is passed over while any other place is live (#830 review MED-2: the gap's requests go to
    /// the live sessions, never a 503 from the lost one); only when every place is lost is one picked, and its relay
    /// fails (the 503 a request then deserves). S6.23 M5a: only places the membership routes, unless it routes none:
    /// then any place, whose session refuses to send ([`ExecClient::envelope_at`]: the same 503).
    pub(crate) fn pick(&self) -> Picked<'_, T> {
        loop {
            if let Some(p) = self
                .pick_among(|_| true)
                .or_else(|| self.pick_need(|_| true, Need::Unrouted))
            {
                return p;
            }
        }
    }

    /// E4b: [`ExecPool::pick`] among the places of storage target `t` only (multipart on a multi-target pool stays on
    /// target 0 until the upload names its node, E4b-2); `None` when the pool has no place on `t`.
    pub(crate) fn pick_target(&self, t: usize) -> Option<Picked<'_, T>> {
        self.pick_need(|m| m.target == t, Need::Holder)
    }

    /// E4b: [`ExecPool::pick`] among the places whose current session satisfies `f`; `None` when no place does.
    pub(crate) fn pick_where(&self, f: impl Fn(&T) -> bool) -> Option<Picked<'_, T>> {
        self.pick_among(|m| f(&m.current()))
    }

    /// E4b: the session a resolved read runs on. No holder named (a plan with no candidate: SEAM-03 §3.16 lets the lb
    /// take any eligible worker): the least-loaded of all. A named holder: its least-loaded place (`is` matches a
    /// member to it), `None` when no place is it (the caller's 503, never another node's read).
    pub(crate) fn pick_for_holder<W>(
        &self,
        holder: Option<W>,
        is: impl Fn(&T, &W) -> bool,
    ) -> Option<Picked<'_, T>> {
        match holder {
            None => Some(self.pick()),
            Some(w) => self.pick_where(|m| is(m, &w)),
        }
    }

    /// E4b: where a multipart step writes on a multi-target pool: target 0 (sticky until E4b-2 records the upload's
    /// node), [`ExecPool::pick_upload_step`] (its `Err`: the retryable 503, S6.23 M5a H1); `None` on a single-target
    /// pool (the caller keeps the session it has).
    pub(crate) fn pick_upload_writer(&self) -> Option<Result<Picked<'_, T>, ExecFail>> {
        (self.targets > 1).then(|| self.pick_upload_step())
    }

    /// S6.29-AIS-L1 option C: the session a single-shot PutObject of `namespace` runs on, and why. `own(c)` is
    /// `Some(node)` when session `c`'s storage worker is on the lb's own node; `node(c)` is session `c`'s storage node
    /// (`None`: unknown, never cached or probed). With one target, [`ExecPool::pick`] as before.
    ///
    /// Preference off (the default): the least-loaded live session whose (namespace, node) pair is not cached
    /// ineligible at `now` (any session when every one is), its reservation probed first when its pair is in neither
    /// cache ([`Placed::probe`]).
    ///
    /// Preference on (SEAM-11 §3.21 "Rack-local PUT preference", at node grain): the least-loaded own-node session,
    /// probed first unless its pair is cached eligible, unless the pool has no live one, the node is cached ineligible
    /// for the namespace at `now`, or it is saturated (every live own-node session has a relay in flight while another
    /// node has an idle session): then the least-loaded session of another node (any session when there is none), not
    /// probed.
    ///
    /// Selection reads the lb's own in-flight counts and storage's own earlier answers only; nothing here authorizes or
    /// makes a worker eligible (SEAM-11 INV-TOP-26).
    ///
    /// S6.29 s629r3h (XO 21 Nov, proof before a fix): the first PutObject placement of the process logs every member's
    /// placement inputs at WARN ([`ExecPool::warn_put_members`]), and the first [`PUT_PICKS_LOGGED`] placements log
    /// the node picked and why, so a pool whose PUTs all land on one node shows why the others were passed over.
    pub(crate) fn place_put(
        &self,
        namespace: [u8; 16],
        own: impl Fn(&T) -> Option<[u8; 16]>,
        node: impl Fn(&T) -> Option<[u8; 16]>,
        now: Instant,
    ) -> Placed<'_, T> {
        use std::sync::atomic::Ordering;
        let seq = PUT_PLACEMENTS.fetch_add(1, Ordering::Relaxed);
        if seq == 0 {
            self.warn_put_members(namespace, &node, now);
        }
        let placed = self.place_put_inner(namespace, own, &node, now);
        if seq < PUT_PICKS_LOGGED {
            tracing::warn!(
                target: "nvstx.lb.placement",
                seq,
                reason = ?placed.reason,
                node = %node(&placed.picked).map_or_else(|| "unknown".to_owned(), |n| crate::membership::hex(&n)),
                probe = placed.probe.is_some(),
                "lb: PUT placed"
            );
        }
        placed
    }

    /// S6.29 s629r3h: one WARN line per member with what [`ExecPool::place_put`] reads of it (bounded by the pool's
    /// size, once per process), and `passed_over`: the first reason a preference-off NewWrite pick skips it, or
    /// `none` when it is a candidate.
    fn warn_put_members(
        &self,
        namespace: [u8; 16],
        node: &impl Fn(&T) -> Option<[u8; 16]>,
        now: Instant,
    ) {
        use std::sync::atomic::Ordering;
        let top = self.top_writable_live();
        tracing::warn!(
            target: "nvstx.lb.placement",
            members = self.members.len(),
            targets = self.targets,
            put_local = self.put_local,
            membership = self.membership.is_some(),
            top_writable_live = top,
            "lb: first PUT placement: the pool"
        );
        for (i, m) in self.members.iter().enumerate() {
            let c = m.current();
            let n = node(&c);
            let route = self
                .membership
                .as_ref()
                .map(|(view, node_of)| view.route(&node_of(&c)));
            tracing::warn!(
                target: "nvstx.lb.placement",
                member = i,
                target_index = m.target,
                node = %n.map_or_else(|| "unknown".to_owned(), |n| crate::membership::hex(&n)),
                route = ?route,
                lost = m.lost.load(Ordering::Acquire),
                ended = m.ended.load(Ordering::Acquire),
                load = m.load.load(Ordering::Acquire),
                new_write_active = self.meets(&c, Need::NewWrite, false),
                new_write_joining = self.meets(&c, Need::NewWrite, true),
                eligible_cached = n.is_some_and(|n| self.eligible.hit(namespace, n, now)),
                ineligible_cached = n.is_some_and(|n| self.ineligible.hit(namespace, n, now)),
                passed_over = self.put_pass_over(m, n, namespace, now, top),
                "lb: first PUT placement: a member"
            );
        }
    }

    /// S6.29 s629r3h: the first reason a preference-off NewWrite pick ([`ExecPool::place_put`]) passes over member `m`
    /// (storage node `n`), or `"none"` when it is a candidate; `top`: [`ExecPool::top_writable_live`].
    fn put_pass_over(
        &self,
        m: &Member<T>,
        n: Option<[u8; 16]>,
        namespace: [u8; 16],
        now: Instant,
        top: bool,
    ) -> &'static str {
        let c = m.current();
        if m.lost.load(std::sync::atomic::Ordering::Acquire) {
            "lost"
        } else if !self.meets(&c, Need::NewWrite, true) {
            "route takes no new write"
        } else if top && !self.meets(&c, Need::NewWrite, false) {
            "tier: Joining while a live place is Active"
        } else if n.is_some_and(|n| self.ineligible.hit(namespace, n, now)) {
            "pair cached ineligible"
        } else {
            "none"
        }
    }

    /// S6.29 s629r3h: [`ExecPool::put_pass_over`] for every member, in member order (tests).
    #[cfg(test)]
    fn put_pass_overs(
        &self,
        node: impl Fn(&T) -> Option<[u8; 16]>,
        namespace: [u8; 16],
        now: Instant,
    ) -> Vec<&'static str> {
        let top = self.top_writable_live();
        self.members
            .iter()
            .map(|m| self.put_pass_over(m, node(&m.current()), namespace, now, top))
            .collect()
    }

    fn place_put_inner(
        &self,
        namespace: [u8; 16],
        own: impl Fn(&T) -> Option<[u8; 16]>,
        node: impl Fn(&T) -> Option<[u8; 16]>,
        now: Instant,
    ) -> Placed<'_, T> {
        use std::sync::atomic::Ordering;
        // CT-RPC-40: a member is the lb's own node only when its session's topology generation is known and current;
        // any other is scored as another node's (SEAM-08 INV-RPC-24: unknown topology is not zero-cost local)
        let own = |m: &T| own(m).filter(|_| self.topology_current(m));
        // S6.23 M5a: a new PutObject only on a node the membership lets take new writes (C2); the caller refuses the PUT
        // when there is none ([`ExecPool::any_writable`]), so the last resort here is only a race with a membership read.
        // An Active node first: a Joining one only while no live place's node is Active (`tier`)
        let top = self.top_writable_live();
        let tier = |m: &Member<T>| !top || self.meets(&m.current(), Need::NewWrite, false);
        let any = |reason| Placed {
            picked: self
                .pick_need(|_| true, Need::NewWrite)
                .unwrap_or_else(|| self.pick()),
            reason,
            probe: None,
        };
        if self.targets <= 1 {
            return any(PutReason::SingleTarget);
        }
        if !self.put_local {
            // eligibility without locality: pass over the nodes that declined the namespace, probe an unknown pair
            let Some(picked) = self.pick_need(
                |m| {
                    tier(m)
                        && node(&m.current())
                            .is_none_or(|n| !self.ineligible.hit(namespace, n, now))
                },
                Need::NewWrite,
            ) else {
                return any(PutReason::OffAllIneligible);
            };
            let probe = node(&picked).filter(|n| !self.eligible.hit(namespace, *n, now));
            return Placed {
                picked,
                reason: if probe.is_some() {
                    PutReason::OffProbed
                } else {
                    PutReason::Off
                },
                probe,
            };
        }
        let (mut mine, mut own_all_busy, mut other_idle) = (None, true, false);
        for m in self.members.iter() {
            if m.lost.load(Ordering::Acquire)
                || !tier(m)
                || !self.meets(&m.current(), Need::NewWrite, true)
            {
                continue;
            }
            let busy = m.load.load(Ordering::Acquire) >= 1;
            match own(&m.current()) {
                Some(n) => {
                    mine.get_or_insert(n);
                    own_all_busy &= busy;
                }
                None => other_idle |= !busy,
            }
        }
        let Some(n) = mine else {
            return any(PutReason::RemoteNoLocal);
        };
        let remote = |reason| Placed {
            picked: self
                .pick_need(|m| tier(m) && own(&m.current()).is_none(), Need::NewWrite)
                .or_else(|| self.pick_need(|_| true, Need::NewWrite))
                .unwrap_or_else(|| self.pick()),
            reason,
            probe: None,
        };
        if self.ineligible.hit(namespace, n, now) {
            return remote(PutReason::RemoteCachedIneligible);
        }
        if own_all_busy && other_idle {
            return remote(PutReason::RemoteSaturated);
        }
        match self.pick_need(|m| tier(m) && own(&m.current()).is_some(), Need::NewWrite) {
            Some(picked) => Placed {
                picked,
                reason: PutReason::Local,
                // a pair cached eligible skips the probe's round trip (steady-state local PUTs)
                probe: (!self.eligible.hit(namespace, n, now)).then_some(n),
            },
            None => any(PutReason::RemoteNoLocal),
        }
    }

    /// S6.29-AIS-L1 option C: [`ExecPool::place_put`], with a pick whose (namespace, node) pair is in neither cache
    /// probed (`probe`, an explicit reservation) before the PUT is minted for it. The session and the route its PUT runs
    /// under:
    /// - a granted probe caches the pair eligible for [`place::PAIR_TTL`] and the PUT runs on the probed session under
    ///   [`RouteTry::LOCAL`] (preference on) or [`RouteTry::PROBED`] (off), redeeming the probe's grant;
    /// - a probe declined ineligible caches the pair ineligible for [`place::PAIR_TTL`] (and drops it from the eligible
    ///   cache), and exactly one alternate runs the PUT: the least-loaded session of another node not cached ineligible,
    ///   under [`RouteTry::ALTERNATE`] (`route_attempt` 2, explicit, so a decline there is `begin_stream`'s retryable
    ///   overload, never a further worker). `None` back when there is no such session: the caller's retryable overload;
    /// - a pick not probed (cached eligible, or any other placement), or a probe answered otherwise: `None`, routed as
    ///   before.
    ///
    /// Known limit: a pair cached eligible is trusted for [`place::PAIR_TTL`]; a node that loses the namespace's
    /// allocation inside it declines the PUT's own reservation, which the client gets as main's behaviour before
    /// option C: HTTP 501 `ERR_NOT_AVAILABLE`, retry class `after_change`, not a retryable 503 (S6.29 lp5 bench
    /// run). That lasts until the pair lapses or a session is re-established. Each placement is counted in `counts`.
    pub(crate) async fn place_put_probed(
        &self,
        namespace: [u8; 16],
        own: impl Fn(&T) -> Option<[u8; 16]>,
        node: impl Fn(&T) -> Option<[u8; 16]>,
        now: Instant,
        counts: &place::PlacementCounts,
        probe: impl AsyncFnOnce(&T) -> Probe,
    ) -> Option<(Picked<'_, T>, Option<RouteTry>)> {
        let placed = self.place_put(namespace, &own, &node, now);
        let Some(probed) = placed.probe else {
            counts.note(placed.reason);
            return Some((placed.picked, None));
        };
        let local = placed.reason == PutReason::Local;
        match probe(&placed.picked).await {
            Probe::Granted => {
                // cached from `now`, before the probe went out: the entry lapses no later than PAIR_TTL after the grant
                self.eligible.insert(namespace, probed, now);
                counts.note(placed.reason);
                let route = if local {
                    RouteTry::LOCAL
                } else {
                    RouteTry::PROBED
                };
                Some((placed.picked, Some(route)))
            }
            Probe::Other => {
                counts.note(placed.reason);
                Some((placed.picked, None))
            }
            Probe::Ineligible => {
                drop(placed.picked);
                self.ineligible.insert(namespace, probed, Instant::now());
                self.eligible.remove(namespace, probed);
                counts.note(if local {
                    PutReason::RemoteDeclined
                } else {
                    PutReason::OffDeclinedAlternate
                });
                // SEAM-08 INV-RPC-08: after a decline at most one alternate is tried, on another node not known to
                // have declined the namespace
                let alt = self.pick_need(
                    |m| {
                        node(&m.current())
                            .is_some_and(|n| n != probed && !self.ineligible.hit(namespace, n, now))
                    },
                    Need::NewWrite,
                );
                if alt.is_none() {
                    tracing::warn!(
                        "lb: the PUT's node declined it as ineligible and no session of another node can take it; \
                         answered as a retryable overload"
                    );
                }
                alt.map(|a| (a, Some(RouteTry::ALTERNATE)))
            }
        }
    }

    /// S6.29-AIS-L1 option C: `node` declined a PUT reservation of `namespace` as ineligible at `now`.
    #[cfg(test)]
    pub(crate) fn note_ineligible(&self, namespace: [u8; 16], node: [u8; 16], now: Instant) {
        self.ineligible.insert(namespace, node, now);
    }

    /// S6.29-AIS-L1 option C: `node` granted a PUT probe reservation of `namespace` at `now`.
    #[cfg(test)]
    pub(crate) fn note_eligible(&self, namespace: [u8; 16], node: [u8; 16], now: Instant) {
        self.eligible.insert(namespace, node, now);
    }

    /// The least-loaded eligible place (lost ones passed over while an eligible one is live), claimed; `None` when no
    /// place is eligible. S6.23 M5a: only places whose node the membership routes.
    fn pick_among(&self, eligible: impl Fn(&Member<T>) -> bool) -> Option<Picked<'_, T>> {
        self.pick_need(eligible, Need::Routed)
    }

    /// [`ExecPool::pick_among`] among the places whose node meets `need` (S6.23 M5a): first among the live places of
    /// the preferred tier (no Joining node), then, when none is, among every place a Joining node's included.
    fn pick_need(
        &self,
        eligible: impl Fn(&Member<T>) -> bool,
        need: Need,
    ) -> Option<Picked<'_, T>> {
        use std::sync::atomic::Ordering;
        self.pick_tier(|m| {
            !m.lost.load(Ordering::Acquire) && eligible(m) && self.meets(&m.current(), need, false)
        })
        .or_else(|| self.pick_tier(|m| eligible(m) && self.meets(&m.current(), need, true)))
    }

    /// The least-loaded `eligible` place (lost ones passed over while an eligible one is live), claimed.
    fn pick_tier(&self, eligible: impl Fn(&Member<T>) -> bool) -> Option<Picked<'_, T>> {
        use std::sync::atomic::Ordering;
        let n = self.members.len();
        let start = self.next.fetch_add(1, Ordering::Relaxed) % n;
        loop {
            let ok: Vec<bool> = self.members.iter().map(&eligible).collect();
            let any_live = self
                .members
                .iter()
                .zip(&ok)
                .any(|(m, ok)| *ok && !m.lost.load(Ordering::Acquire));
            // D503: with no eligible place live, a running session (only suspect) before one whose task ended (a dead
            // session's relays fail at once, so it would stay the least loaded)
            let any_running = self
                .members
                .iter()
                .zip(&ok)
                .any(|(m, ok)| *ok && !m.ended.load(Ordering::Acquire));
            let mut best = None;
            let mut best_load = usize::MAX;
            for k in 0..n {
                // S6.29 s629r3i: the k-th member in rotation order (out of range, so passed over, never on a short order)
                let i = self.order.get((start + k) % n).copied().unwrap_or(n);
                let (Some(m), Some(true)) = (self.members.get(i), ok.get(i)) else {
                    continue;
                };
                let passed_over = if any_live {
                    m.lost.load(Ordering::Acquire)
                } else {
                    any_running && m.ended.load(Ordering::Acquire)
                };
                let l = if passed_over {
                    usize::MAX
                } else {
                    m.load.load(Ordering::Acquire)
                };
                if best.is_none() || l < best_load {
                    best = Some(i);
                    best_load = l;
                }
            }
            let member = self.members.get(best?)?;
            let load = &member.load;
            // claimed only if no other relay took it since it was read; otherwise look again
            if load
                .compare_exchange(
                    best_load,
                    best_load.saturating_add(1),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                // Quiet placement (SEAM-19 §3.10): one relay in flight more (a no-op when it is off)
                nv_stx_runtime::placement::enter();
                return Some(Picked {
                    member: member.current(),
                    load,
                });
            }
        }
    }
}

impl ExecPool<ExecClient> {
    /// E4b: [`ExecPool::pick_for_holder`] by the admitted storage instance, the holder a C2 `ResolveRead` named (`None`:
    /// no candidate, any session); `None` back when no session of the pool is that instance (the caller's 503).
    pub(crate) fn pick_holder(
        &self,
        worker: Option<nv_stx_types::topology::InstanceRef>,
    ) -> Option<Picked<'_, ExecClient>> {
        self.pick_for_holder(worker, |c, w| c.peer.storage.instance == *w)
    }

    /// D503: the places of storage instance `w`: how many are live (not lost), and how many in all.
    pub(crate) fn holder_places(&self, w: &nv_stx_types::topology::InstanceRef) -> (usize, usize) {
        self.places_where(|c| c.peer.storage.instance == *w)
    }

    /// D503: the one other session a GET whose session `failed` was lost before storage answered anything may run on,
    /// never `failed` itself and never a lost place. A named holder (`Some`): a live place of that holder only (another
    /// node's read is never the answer). No holder (a plan with no candidate, which any storage serves): a live place
    /// of another node, else a live place of the same node. `None` when there is none: the first failure is the answer.
    pub(crate) fn repick_get(
        &self,
        holder: Option<nv_stx_types::topology::InstanceRef>,
        failed: &ExecClient,
    ) -> Option<Picked<'_, ExecClient>> {
        let other = |c: &ExecClient| !core::ptr::eq(c, failed);
        match holder {
            Some(w) => self.pick_live(|c| other(c) && c.peer.storage.instance == w),
            None => {
                let node = failed.peer.storage.instance;
                self.pick_live(|c| other(c) && c.peer.storage.instance != node)
                    .or_else(|| self.pick_live(other))
            }
        }
    }

    /// S6.29-AIS-L1 option C (module [`place`]): the session a single-shot PutObject of `namespace` runs on, by the
    /// product rule (a session's node is its verified storage `node_id`, key 7 of storage's decision; it is the lb's own
    /// node when that is the node of the lb's own admission) and [`ExecPool::place_put_probed`], a pick whose
    /// (namespace, node) pair is in neither cache probed with an explicit `ReserveCredits` under the request's EXEC
    /// header (`header`, built only for a probe; [`ExecClient::probe_put`]).
    /// The route its `begin_put` takes is left on the session ([`ExecClient::place_next`]). A probe declined with no
    /// other node to take the PUT is a retryable overload (`ERR_RESERVE_EXHAUSTED`, 503), never a client 4xx.
    ///
    /// # Errors
    /// That overload.
    pub(crate) async fn pick_put(
        &self,
        namespace: [u8; 16],
        header: impl FnOnce() -> MetaHeader,
    ) -> Result<Picked<'_, ExecClient>, ExecFail> {
        // S6.23 M5a (C2): no node takes a new PutObject (each is Draining, or not routed): retryable, nothing sent
        if !self.any_writable() {
            return Err(not_routed(
                "S6.23 M5a: no storage node the membership routes takes new writes",
            ));
        }
        // D37 item C: the placement is a child span of the PUT (bed_spans); its reason is the counts line's
        let timer = crate::spans::Timer::start();
        let mut request = None;
        let placed = self
            .place_put_probed(
                namespace,
                own_node,
                session_node,
                Instant::now(),
                &place::COUNTS,
                async |c: &ExecClient| {
                    let h = header();
                    request = Some(h.request_id);
                    c.probe_put(&h).await
                },
            )
            .await;
        timer.end("exec.place", placed.is_some());
        let (picked, route) = placed.ok_or_else(placed_declined)?;
        if let (Some(route), Some(id)) = (route, request) {
            picked.place_next(&id, route);
        }
        Ok(picked)
    }
}

/// How many placed PUT routes one session holds for their `begin_put` (the oldest dropped past it: its PUT then runs
/// as before, its probe's grant expiring unused inside the worker's bound).
const PLACED_MAX: usize = 64;

/// S6.29-AIS-L1 option C: `c`'s storage node when it is the lb's own (its admission's node), else `None`.
fn own_node(c: &ExecClient) -> Option<[u8; 16]> {
    let s = c.peer.storage.node_id;
    (s == c.peer.own_admission.service.node).then(|| *s.as_bytes())
}

/// S6.29-AIS-L1 option C: `c`'s storage node (its verified HELLO `node_id`), the node half of the placement caches' key
/// (always known for a live session; [`ExecPool::place_put`] also takes an unknown one).
fn session_node(c: &ExecClient) -> Option<[u8; 16]> {
    Some(*c.peer.storage.node_id.as_bytes())
}

/// S6.23 M5a (C3): the refusal of a new operation (a reservation or a dispatch, method `m`) to `node`'s session when
/// `view` routes nothing to that node; `None`: it is sent (a Joining node's included, whose storage then answers its own
/// M4 503, passed through as it is). A Reconcile of an operation already sent always goes.
fn unrouted_send(view: Option<&MembershipView>, node: &[u8; 16], m: u32) -> Option<ExecFail> {
    (matches!(m, method::RESERVE_CREDITS | method::DISPATCH)
        && view.is_some_and(|v| v.route(node) == Route::Nothing))
    .then(|| not_routed("S6.23 M5a: the membership routes nothing to this session's storage node"))
}

/// CT-RPC-40: `c`'s session topology generation (storage's verified HELLO_ACK, always known for a live session), what
/// [`ExecPool::with_topology`] judges its locality by.
pub(crate) fn session_topology(c: &ExecClient) -> Option<u64> {
    Some(c.peer.storage.topology.get())
}

/// S6.23 M5a: `c`'s storage node, the key the membership routes its session by.
pub(crate) fn membership_node(c: &ExecClient) -> [u8; 16] {
    *c.peer.storage.node_id.as_bytes()
}

impl ExecClient {
    /// The client over `session`, with the exec part of the same session.
    pub(crate) fn new(session: Client, peer: ExecPeer) -> ExecClient {
        ExecClient {
            session,
            peer,
            one: ExecSlot::default(),
            placed: std::sync::Mutex::default(),
            membership: None,
        }
    }

    /// S6.23 M5a: the client whose new operations its node's membership route must allow
    /// ([`ExecClient::envelope_at`]); `None`: no filter (none wired).
    pub(crate) fn with_membership(
        mut self,
        view: Option<std::sync::Arc<MembershipView>>,
    ) -> ExecClient {
        self.membership = view;
        self
    }

    /// S6.29-AIS-L1 option C: the PutObject of request `id` on this session runs under `route` ([`ExecPool::pick_put`]
    /// placed it here); its `begin_put` takes it ([`Self::take_placed`]).
    pub(crate) fn place_next(&self, id: &nv_stx_types::id::RequestId, route: RouteTry) {
        let mut q = self
            .placed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        q.retain(|(r, _)| r != id.as_bytes());
        if q.len() >= PLACED_MAX {
            q.pop_front();
        }
        q.push_back((*id.as_bytes(), route));
    }

    /// S6.29-AIS-L1 option C: the route [`Self::place_next`] left for request `id`, once; `None`: routed as before.
    fn take_placed(&self, id: &nv_stx_types::id::RequestId) -> Option<RouteTry> {
        let mut q = self
            .placed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let i = q.iter().position(|(r, _)| r == id.as_bytes())?;
        q.remove(i).map(|(_, route)| route)
    }

    /// S6.29-AIS-L1 option C: the own-node probe of a PutObject under `h`: an explicit `ReserveCredits` (Write) at
    /// `route_attempt` 1, under the session's one exec slot, before any capability is minted. A grant stays for the PUT,
    /// whose explicit reservation at the same (request, attempt) storage answers with it again (SEAM-08 §3.9); a
    /// `DECLINED_INELIGIBLE` with `RPC_DECLINED_INELIGIBLE` is [`Probe::Ineligible`].
    pub(crate) async fn probe_put(&self, h: &MetaHeader) -> Probe {
        let Ok(held) = self.slot(h, SlotWait::Head).await else {
            return Probe::Other;
        };
        let mut op = Operation::put(h.scope.clone());
        match self
            .reserve_explicit(&held.header, &mut op, OP_CLASS_WRITE, 0, 1)
            .await
        {
            Ok(_) => Probe::Granted,
            Err(e) if e.code == nv_stx_errors::rpc::RPC_DECLINED_INELIGIBLE => Probe::Ineligible,
            Err(_) => Probe::Other,
        }
    }

    /// The session's exec facts (the capability holder, the keys).
    pub(crate) fn peer(&self) -> &ExecPeer {
        &self.peer
    }

    /// (S4.6 slice 3c) The session negotiated `f` (SEAM-08 §3.6: both peers offered it).
    pub(crate) fn negotiated(&self, f: nv_stx_rpc::features::Feature) -> bool {
        self.session.features().contains(f)
    }

    /// Takes the session's one exec slot as `wait` says ([`SlotWait`]) and returns it with the header the operation
    /// runs under: for a [`SlotWait::Stream`], `h` with its head deadline moved past the wait ([`past_slot_wait`]), so
    /// the head phase starts at the slot; for a [`SlotWait::Head`], `h` unchanged (the wait spent its budget). Boxed
    /// (the wait and the result), so the relay futures that hold them stay within clippy's large-future bound.
    async fn slot(&self, h: &MetaHeader, wait: SlotWait) -> Result<Box<Held>, ExecFail> {
        let entry = Instant::now();
        let until = (wait == SlotWait::Head).then(|| until(h.deadline));
        let slot = Box::pin(self.one.take(SLOT_IDLE, until)).await?;
        let mut header = h.clone();
        if wait == SlotWait::Stream {
            header.deadline = past_slot_wait(header.deadline, entry, Instant::now());
        }
        Ok(Box::new(Held { slot, header }))
    }

    /// The EXEC envelope of `body`, checked by the receiver's own structural rules before anything is sent. `stream`:
    /// the `Dispatch` of a body stream (a PUT or a GET), whose budget is the wire's largest instead of what is left of
    /// the request's deadline. `attempt`: its SEAM-08 `route_attempt` (1; 2 only for a placed PUT's single alternate
    /// after a decline, S6.29-AIS-L1 option C).
    fn envelope_at(
        &self,
        h: &MetaHeader,
        m: u32,
        body: proto::envelope::Body,
        stream: bool,
        attempt: u32,
    ) -> Result<(Zeroizing<Vec<u8>>, Duration), ExecFail> {
        self.envelope_ids(h, m, body, stream, attempt, Vec::new())
    }

    /// [`Self::envelope_at`] with `ids.commit_id` = `commit_id` (S1.16: a `Reconcile`'s, equal to its body's; empty on
    /// every other request).
    fn envelope_ids(
        &self,
        h: &MetaHeader,
        m: u32,
        body: proto::envelope::Body,
        stream: bool,
        attempt: u32,
        commit_id: Vec<u8>,
    ) -> Result<(Zeroizing<Vec<u8>>, Duration), ExecFail> {
        // S6.23 M5a (C3): no new operation (a reservation or a dispatch) goes to a node the membership routes nothing
        // to, however this session was picked (the pool's last resort when it routes no place); a Reconcile of an
        // operation already sent still goes
        if let Some(refused) = unrouted_send(self.membership.as_deref(), &membership_node(self), m)
        {
            return Err(refused);
        }
        let negotiated = self.session.features();
        let now = Instant::now();
        // SEAM-20 INV-ERR-19: the forwarded budget is what is left of the request's deadline after this hop's reserve.
        // A body stream has no total limit while it progresses (SEAM-20 §3.13, SEAM-08 §3.18): its Dispatch forwards the
        // largest budget a wire carries, so storage's context (staging, publication) is not cut at the request's 30 s.
        // The lb bounds each body step by BODY_IDLE; storage has no per-step idle timer yet, so its context still ends
        // MAX_WIRE_BUDGET (900 s) after the Dispatch (D9-4e review MED-1, open)
        // A Complete's one transaction grows with its part count, past the head deadline: it gets BODY_IDLE, inside the
        // lb's wait for its answer (`unary`), so storage commits while the lb still waits or refuses in time
        let parent = if stream {
            Deadline::after(now, MAX_WIRE_BUDGET)
        } else if is_complete(&body) {
            Deadline::after(now, BODY_IDLE)
        } else {
            h.deadline
        };
        let budget = parent
            .forward(now, &HopReserve::STANDARD)
            .map_err(|_| fail(err::ERR_DEADLINE_EXCEEDED, "no budget left to forward"))?;
        // SEAM-08 INV-RPC-05: bits 17 and 18 required where the body needs them
        let required = required_features(&body, negotiated);
        let e = proto::Envelope {
            service: service::EXEC,
            method: m,
            required: Some(required.into()),
            ids: Some(proto::RequestIds {
                request_id: h.request_id.as_bytes().to_vec(),
                route_attempt: attempt,
                // SEAM-08 INV-RPC-08: lb to storage is depth 1
                delegation_depth: 1,
                commit_id,
            }),
            scope: Some(h.scope.clone()),
            budget_ms: budget.millis(),
            trace: h.trace.to_vec(),
            config_generation: h.config_generation.get(),
            ext: Vec::new(),
            body: Some(body),
        };
        // SEAM-08 INV-RPC-05: the receiver's structural rules, before anything is sent
        if let Err(x) = exec::validate_envelope(&e, negotiated) {
            tracing::warn!(
                method = m,
                rule = x.name(),
                "an EXEC request the lb built is outside SEAM-08's shape"
            );
            return Err(internal("an EXEC request outside its shape"));
        }
        Ok((
            Zeroizing::new(e.encode_to_vec()),
            Duration::from_millis(u64::from(budget.millis())),
        ))
    }

    /// S1.16 (G4 PR-1): one `Reconcile` `r` (EXEC 4) on this session, under `h`: its `ReconcileResult`, or why there
    /// is none (a refusal, a lost session, the budget). Unary, on the session's one exec slot; never a body replay.
    pub(crate) async fn reconcile(
        &self,
        h: &MetaHeader,
        r: &px::Reconcile,
    ) -> Result<px::ReconcileResult, ExecFail> {
        let held = self.slot(h, SlotWait::Head).await?;
        let h = &held.header;
        let body = proto::envelope::Body::Reconcile(r.clone());
        let (envelope, wait) =
            self.envelope_ids(h, method::RECONCILE, body, false, 1, r.commit_id.clone())?;
        let first = tokio::time::timeout(wait, async {
            let mut s = self.session.open_unary(envelope, wait).await.map_err(|_| {
                fail(
                    err::ERR_TRANSPORT_LOST,
                    "the Reconcile stream could not open",
                )
            })?;
            s.recv().await.map_err(|_| {
                fail(
                    err::ERR_TRANSPORT_LOST,
                    "the session ended during the Reconcile",
                )
            })
        })
        .await
        .map_err(|_| {
            fail(
                err::ERR_DEADLINE_EXCEEDED,
                "no ReconcileResult within the budget",
            )
        })??;
        let Inbound::Response { body, .. } = first else {
            return Err(internal(
                "a Reconcile answered with other than its terminal RESPONSE",
            ));
        };
        let resp = proto::ResponseEnvelope::decode(body.as_slice()).map_err(|_| {
            fail(
                err::ERR_MALFORMED_MESSAGE,
                "a ReconcileResult RESPONSE that does not decode",
            )
        })?;
        // `Body` wipes itself on drop, so the result is cloned out, never moved
        match (wire_status(resp.status), &resp.body) {
            (RpcStatus::Ok, Some(proto::response_envelope::Body::ReconcileResult(rr))) => {
                Ok(rr.clone())
            }
            (RpcStatus::Ok, _) => Err(fail(
                err::ERR_MALFORMED_MESSAGE,
                "an OK Reconcile answer without a ReconcileResult",
            )),
            (status, _) => Err(peer_fail(
                status,
                resp.error,
                "storage refused the Reconcile",
            )),
        }
    }

    /// The credit of one operation of `class` (SEAM-08 INV-RPC-09): with bit 12 negotiated (OD-RPC-15 (b)) the
    /// `Dispatch` reserves it itself, with no round trip first; else `ReserveCredits` and its grant ID.
    async fn reserve(
        &self,
        h: &MetaHeader,
        op: &mut Operation,
        class: u32,
        est_bytes: u64,
    ) -> Result<px::credit_ref::Kind, ExecFail> {
        self.reserve_routed(h, op, class, est_bytes, RouteTry::FIRST)
            .await
    }

    /// [`Self::reserve`] for an operation routed as `route`: a placed PUT's try (`route.explicit`, S6.29-AIS-L1 option C)
    /// always sends `ReserveCredits`, so storage's reserve-time decline comes before the `Dispatch` and its early windows.
    async fn reserve_routed(
        &self,
        h: &MetaHeader,
        op: &mut Operation,
        class: u32,
        est_bytes: u64,
        route: RouteTry,
    ) -> Result<px::credit_ref::Kind, ExecFail> {
        if !route.explicit
            && self
                .session
                .features()
                .contains(Feature::EXEC_RESERVE_INLINE)
        {
            op.reserve_inline().map_err(|_| internal("reserve order"))?;
            return Ok(px::credit_ref::Kind::ReserveInline(px::ReserveInline {}));
        }
        self.reserve_explicit(h, op, class, est_bytes, route.attempt)
            .await
            .map(px::credit_ref::Kind::GrantId)
    }

    /// `ReserveCredits` for one operation of `class` at `route_attempt` `attempt`: the grant ID.
    async fn reserve_explicit(
        &self,
        h: &MetaHeader,
        op: &mut Operation,
        class: u32,
        est_bytes: u64,
        attempt: u32,
    ) -> Result<u64, ExecFail> {
        op.reserve().map_err(|_| internal("reserve order"))?;
        let body = proto::envelope::Body::ReserveCredits(px::ReserveCredits {
            op_class: class,
            est_bytes,
            est_cpu_us: 0,
            namespace: h.scope.namespace.clone(),
        });
        let (envelope, wait) =
            self.envelope_at(h, method::RESERVE_CREDITS, body, false, attempt)?;
        let first = tokio::time::timeout(wait, async {
            let mut s = self
                .session
                .open_unary(envelope, wait)
                .await
                .map_err(|_| fail(err::ERR_TRANSPORT_LOST, RESERVE_OPEN_LOST))?;
            s.recv()
                .await
                .map_err(|_| fail(err::ERR_TRANSPORT_LOST, RESERVE_LOST))
        })
        .await
        .map_err(|_| {
            fail(
                err::ERR_DEADLINE_EXCEEDED,
                "no CreditGrant within the budget",
            )
        })??;
        let Inbound::Response { body, end: true } = first else {
            return Err(internal(
                "a reservation answered with other than its terminal RESPONSE",
            ));
        };
        let r = proto::ResponseEnvelope::decode(body.as_slice()).map_err(|_| {
            fail(
                err::ERR_MALFORMED_MESSAGE,
                "a CreditGrant RESPONSE that does not decode",
            )
        })?;
        match (wire_status(r.status), &r.body) {
            (RpcStatus::Ok, Some(proto::response_envelope::Body::CreditGrant(g))) => {
                op.credit_granted(g).map_err(|_| {
                    fail(
                        err::ERR_MALFORMED_MESSAGE,
                        "a CreditGrant outside its shape",
                    )
                })?;
                Ok(g.grant_id)
            }
            (RpcStatus::Ok, _) => Err(fail(
                err::ERR_MALFORMED_MESSAGE,
                "an OK reservation without a CreditGrant",
            )),
            (status, _) => {
                // SEAM-08 INV-RPC-08: a decline is a retryable overload for the client (one worker, no alternate)
                let _ = op.reserve_declined(status);
                Err(peer_fail(
                    status,
                    r.error,
                    "storage declined the reservation",
                ))
            }
        }
    }

    /// Sends the `Dispatch` (after a grant): the operation's stream.
    async fn dispatch(
        &self,
        h: &MetaHeader,
        parts: DispatchParts,
        target: px::target_identity::Kind,
        credit: px::credit_ref::Kind,
        relay: bool,
        early: u32,
    ) -> Result<Stream, ExecFail> {
        self.dispatch_routed(h, parts, target, credit, (relay, early), RouteTry::FIRST)
            .await
    }

    /// [`Self::dispatch`] of an operation routed as `route` (its `route_attempt` and `SelectionReason`); `relay` and
    /// `early` as there.
    async fn dispatch_routed(
        &self,
        h: &MetaHeader,
        parts: DispatchParts,
        target: px::target_identity::Kind,
        credit: px::credit_ref::Kind,
        (relay, early): (bool, u32),
        route: RouteTry,
    ) -> Result<Stream, ExecFail> {
        // a GET's plan carries its release token; a PUT's and a DELETE's carry none (SEAM-08 validate_plan)
        let read = matches!(target, px::target_identity::Kind::Read(_));
        // only a PUT or a part (its body and permit), a continued Complete (its CompleteParts, SEAM-08 §3.3) and a relay
        // GET (its slot grants, operator q44 R-E) send after their Dispatch; a GET's and a unary operation's half closes
        // with it
        let close = !relay
            && !matches!(
                &target,
                px::target_identity::Kind::Put(_) | px::target_identity::Kind::Part(_)
            )
            && !matches!(&target, px::target_identity::Kind::Complete(c) if c.continued)
            // S1.16 (G4 PR-2): a bit-27 Complete's half ends with its permit
            && !(matches!(&target, px::target_identity::Kind::Complete(_))
                && self.negotiated(Feature::EXEC_COMPLETE_PERMIT));
        // a PUT, a part or a GET carries a body; a DELETE and the other upload operations are unary
        let stream = matches!(
            target,
            px::target_identity::Kind::Put(_)
                | px::target_identity::Kind::Part(_)
                | px::target_identity::Kind::Read(_)
        );
        let storage = self.peer.storage.instance;
        let digest_alg = parts.digest_alg;
        // SEAM-08 INV-RPC-24: the Dispatch pins the topology generation of the session it goes on (storage's verified
        // HELLO_ACK); storage refuses any other STALE_GENERATION (CT-RPC-40)
        let mut pins = parts.pins;
        pins.topology = self.peer.storage.topology.get();
        let d = px::Dispatch {
            op: parts.op,
            context: parts.context,
            capability: parts.capability.to_vec(),
            capability_id: parts.capability_id.to_vec(),
            evidence: Some(parts.evidence),
            pins: Some(pins),
            target: Some(px::TargetIdentity { kind: Some(target) }),
            credit: Some(px::CreditRef { kind: Some(credit) }),
            transport: Some(px::TransportPlan {
                kind: if relay {
                    exec::TRANSPORT_LOCAL_RELAY
                } else {
                    exec::TRANSPORT_LOCAL_IPC
                },
                protection: exec::PROTECTION_LOCAL_PROCESS,
                suite: 0,
                // a relay GET's window is one slot of the session's bound pool (the slot-size knob)
                window_size: plan_window(relay, self.peer.relay.as_ref().map(|r| r.slot_size())),
                initial_window_credits: PLAN_CREDITS,
                class: PLAN_CLASS,
                digest_alg,
                release_token: if read { random_vec(32)? } else { Vec::new() },
            }),
            // SEAM-08 INV-RPC-24: the chosen worker is the session's storage instance at its HELLO generation; the
            // pilot has one candidate (§3.11 selection over one session peer)
            route: Some(px::RouteDecisionRecord {
                // SEAM-08 INV-RPC-08: attempt 2 only for the single alternate after a decline
                attempt: route.attempt,
                chosen: Some(proto::InstanceRef {
                    instance_id: storage.id.as_bytes().to_vec(),
                    generation: storage.generation.get(),
                }),
                reason: route.reason,
                band_floor_us: 0,
                band_ceiling_us: 0,
                candidates_considered: 1,
                fallback: 0,
            }),
            policy_guards: parts.policy_guards,
            early_windows: early,
        };
        let (envelope, _) = self.envelope_at(
            h,
            method::DISPATCH,
            proto::envelope::Body::Dispatch(d),
            stream,
            route.attempt,
        )?;
        self.session.open(envelope, close).await.map_err(open_fail)
    }

    /// The largest REQUEST envelope this client's session sends (its agreed `max_frame_body` and the kernel's packet
    /// bound).
    pub(crate) fn request_cap(&self) -> u32 {
        self.session.request_cap()
    }

    /// Whether the session enabled `exec.complete-continuation` (SEAM-08 §3.3, bit 17).
    pub(crate) fn complete_continuation(&self) -> bool {
        self.session
            .features()
            .contains(Feature::EXEC_COMPLETE_CONTINUATION)
    }

    /// Whether the session enabled `permit.crc32c` (SEAM-08 §3.14 rule 14, bit 18).
    pub(crate) fn permit_crc32c(&self) -> bool {
        self.session.features().contains(Feature::PERMIT_CRC32C)
    }

    /// Starts a single-shot PUT of `declared_len` bytes at the lb-minted `generation`: reserve, dispatch, `Accepted`.
    /// The returned [`PutStream`] takes the body. A PutObject [`ExecPool::pick_put`] placed on this session runs under
    /// the route it left ([`Self::place_next`], S6.29-AIS-L1 option C); any other under [`RouteTry::FIRST`].
    ///
    /// (S4.7 folder ACL slice B) `pin` is the selection the request's folder decision was made on
    /// (`Decided::evaluated_selection`), sent as `PutTarget.expected_head` so storage publishes only while the head still
    /// selects it (SEAM-05 G3 `HeadIs`); `None` sends no field (byte-identical to before). A pin on a session that did
    /// not negotiate bit 25 `exec.put-pin` is refused here, before anything is sent: never sent unpinned instead.
    // each argument is one PutTarget field or one stream input; a builder would only rename them
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn begin_put(
        &self,
        h: &MetaHeader,
        parts: DispatchParts,
        bucket: Vec<u8>,
        key: Vec<u8>,
        declared_len: u64,
        generation: [u8; 16],
        metadata: PutMetadata,
        pin: Option<nv_stx_metadata::lb_adapter::EvaluatedSelection>,
    ) -> Result<PutStream, ExecFail> {
        let expected_head = put_pin(pin, self.negotiated(Feature::EXEC_PUT_PIN))?;
        // S3 If-None-Match (SEAM-07 §3.11): held by storage's publication (G3), never decided here
        let if_none_match_any = put_if_none_match(
            metadata.if_none_match_any,
            self.negotiated(Feature::EXEC_PUT_IF_NONE_MATCH),
        )?;
        let route = self.take_placed(&h.request_id).unwrap_or(RouteTry::FIRST);
        let target = px::target_identity::Kind::Put(px::PutTarget {
            bucket,
            key,
            declared_len: Some(declared_len),
            // SEAM-08 INV-RPC-37: the lb-minted write generation the capability binds
            generation: generation.to_vec(),
            content_type: metadata.content_type,
            user_metadata: metadata.user_metadata,
            tags: metadata.tags,
            // S4.6 slice 3: the token the capability's io fingerprint names; storage compares the two before opening it
            lock_token: metadata.lock_token,
            expected_head,
            if_none_match_any,
        });
        self.begin_stream(
            h,
            parts,
            Operation::put(h.scope.clone()),
            target,
            declared_len,
            (None, route),
        )
        .await
    }

    /// Pilot multipart: starts an UploadPart of `target.declared_len` bytes; it streams exactly as a PUT does, and its
    /// permit is a `PermitPart` naming the target's upload, part number and generation.
    pub(crate) async fn begin_part(
        &self,
        h: &MetaHeader,
        parts: DispatchParts,
        target: px::PartTarget,
    ) -> Result<PutStream, ExecFail> {
        let declared_len = target
            .declared_len
            .ok_or_else(|| internal("a part without its declared length"))?;
        let op = Operation::part(
            h.scope.clone(),
            target.upload_id.clone(),
            target.part_number,
        );
        let of = PartPermit {
            upload_id: target.upload_id.clone(),
            part_number: target.part_number,
            generation: target.generation.clone(),
        };
        let kind = px::target_identity::Kind::Part(target);
        self.begin_stream(
            h,
            parts,
            op,
            kind,
            declared_len,
            (Some(of), RouteTry::FIRST),
        )
        .await
    }

    /// Reserve, dispatch, `Accepted`: the returned [`PutStream`] takes the body. `part`: an UploadPart's permit terms
    /// (`None`: a PutObject); `route`: how the attempt was routed.
    async fn begin_stream(
        &self,
        h: &MetaHeader,
        parts: DispatchParts,
        mut op: Operation,
        target: px::target_identity::Kind,
        declared_len: u64,
        (part, route): (Option<PartPermit>, RouteTry),
    ) -> Result<PutStream, ExecFail> {
        // S1.16: what a PutObject's Reconcile names, taken before the target is sent
        let reconcile = match &target {
            px::target_identity::Kind::Put(t) if part.is_none() => Some(ReconcileTarget {
                bucket: t.bucket.clone(),
                key: t.key.clone(),
                generation: t.generation.clone(),
            }),
            _ => None,
        };
        // D37 item C: each step of SEAM-08 §3.14's stream start is a child span (bed_spans)
        let timer = crate::spans::Timer::start();
        let held = self.slot(h, SlotWait::Stream).await;
        timer.end("exec.slot", held.is_ok());
        let held = held?;
        let h = &held.header;
        let timer = crate::spans::Timer::start();
        let grant = self
            .reserve_routed(h, &mut op, OP_CLASS_WRITE, declared_len, route)
            .await;
        timer.end("exec.reserve", grant.is_ok());
        let grant = match grant {
            Ok(g) => g,
            // S6.29-AIS-L1 option C: a placed PUT declined ineligible after its probe (the single alternate's decline):
            // nothing else was sent, and it is a retryable overload, never a further worker or a client 4xx
            Err(e) if route.explicit && e.code == nv_stx_errors::rpc::RPC_DECLINED_INELIGIBLE => {
                return Err(placed_declined());
            }
            Err(e) => return Err(e),
        };
        // D36 (c): a single-shot PutObject posts its first windows with the Dispatch when storage named a cap; they
        // hold the first k of the plan's credits, and Accepted grants from k
        let early = if part.is_none() {
            early_windows(self.peer.early_windows, declared_len)
        } else {
            0
        };
        op.early_windows(early)
            .map_err(|_| internal("early windows outside a single-shot PUT"))?;
        let timer = crate::spans::Timer::start();
        let dispatched = self
            .dispatch_routed(h, parts, target, grant, (false, early), route)
            .await;
        timer.end("exec.dispatch", dispatched.is_ok());
        let stream = Owned(dispatched?, None, Some(held.slot.link()));
        let until = until(h.deadline);
        let scope = h.scope.clone();
        let mut put = PutStream {
            stream,
            op,
            grants: (0..early).collect(),
            until,
            scope,
            exec: None,
            ended: false,
            in_flight: None,
            part,
            held,
            checksum: None,
            accepted: false,
            reconcile,
        };
        if early == 0 {
            put.take_accepted().await?;
        }
        Ok(put)
    }

    /// One GET of `head` (the version the lb resolved): reserve, dispatch, then storage's windows, streamed to the
    /// client through `out` as they arrive (D9-4d; no whole-object buffer). `start` is the object offset of the first
    /// byte (0, or a range's first byte) and `expected` the bytes read. On an error, `out.started()` says whether the
    /// client already has the head.
    #[allow(
        clippy::too_many_arguments,
        reason = "the dispatch's parts, the resolved head and range, and the client's writer"
    )]
    pub(crate) async fn get<W: AsyncWrite + Unpin>(
        &self,
        h: &MetaHeader,
        parts: DispatchParts,
        target: px::ReadTarget,
        head: ResolvedHead,
        start: u64,
        expected: u64,
        out: &mut GetOut<'_, W>,
    ) -> Result<(), ExecFail> {
        let op = Operation::read_range(h.scope.clone(), head, start, expected);
        self.read_stream(h, parts, target, op, expected, None, out)
            .await
    }

    /// B3: one GET of the current version that the worker resolves itself (one metadata snapshot per GET). `out` is
    /// [`GetOut::pending`]; at `Accepted`, `render` turns the worker's `HeadConfirm` into the framed response head
    /// (`None` refuses the stream before any client byte), and every window is then checked against that head and its
    /// `served` range exactly as for a resolved GET.
    pub(crate) async fn get_unresolved<W: AsyncWrite + Unpin>(
        &self,
        h: &MetaHeader,
        parts: DispatchParts,
        target: px::ReadTarget,
        render: &mut HeadRender<'_>,
        out: &mut GetOut<'_, W>,
    ) -> Result<(), ExecFail> {
        let op = Operation::read_unresolved(h.scope.clone());
        // the length is the worker's to find: the reservation's estimate is unknown (no reader uses it)
        self.read_stream(h, parts, target, op, 0, Some(render), out)
            .await
    }

    /// (operator q44 R-E) The relay slots for one GET of `h`'s namespace, when the session bound a pool and enough of
    /// it is free.
    fn relay_slots(&self, h: &MetaHeader) -> Option<StreamSlots> {
        let r = self.peer.relay.as_ref()?;
        let Ok(namespace) = <[u8; 16]>::try_from(h.scope.namespace.as_slice()) else {
            if r.once(1) {
                tracing::warn!(
                    len = h.scope.namespace.len(),
                    "lb: a GET scope without a 16-byte namespace runs inline"
                );
            }
            return None;
        };
        let slots = r.take(r.slots(), namespace);
        match &slots {
            Some(_) if r.once(2) => {
                tracing::info!("lb: first relay GET on this session")
            }
            None if r.once(4) => tracing::warn!(
                fenced = r.is_fenced(),
                "lb: a GET found the session's relay slots taken or retired; it runs inline"
            ),
            _ => {}
        }
        slots
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "the dispatch's parts, the read operation, its estimate and head renderer, and the client's writer"
    )]
    async fn read_stream<W: AsyncWrite + Unpin>(
        &self,
        h: &MetaHeader,
        parts: DispatchParts,
        target: px::ReadTarget,
        mut op: Operation,
        est_bytes: u64,
        mut render: Option<&mut HeadRender<'_>>,
        out: &mut GetOut<'_, W>,
    ) -> Result<(), ExecFail> {
        // R4: the GET's stream steps are child spans (bed_spans), as the PUT's stream start; then `exec.accepted`,
        // `exec.stream` and `exec.tail` below
        let timer = crate::spans::Timer::start();
        let held = self.slot(h, SlotWait::Stream).await;
        timer.end("exec.slot", held.is_ok());
        let held = held?;
        let h = &held.header;
        let until = until(h.deadline);
        let timer = crate::spans::Timer::start();
        let grant = self.reserve(h, &mut op, OP_CLASS_READ, est_bytes).await;
        timer.end("exec.reserve", grant.is_ok());
        // D503: a reservation that never opened, or ended unanswered, is a loss before any answer
        let grant = grant.map_err(|e| {
            let unanswered = e.rule == RESERVE_OPEN_LOST || e.rule == RESERVE_LOST;
            e.before_answer_if(unanswered)
        })?;
        // D503: until storage's first frame on the Dispatch stream nothing of the GET is answered, unless an explicit
        // reservation was granted (then storage already answered on this session, and nothing is run again)
        let mut unanswered = matches!(grant, px::credit_ref::Kind::ReserveInline(_));
        // operator q44 R-E: on a session with a bound relay pool, the GET's windows come in the pool's slots, all of
        // them this stream's from its grant to storage's terminal frame; with none free (or a fenced relay) it runs
        // inline
        let slots = self.relay_slots(h);
        // whether this GET's windows come in the slots: the plan's choice, until storage's Accepted says it serves the
        // GET inline (its length is outside the size band); the slots stay this stream's to storage's terminal frame
        let mut relay = slots.is_some();
        // the window this GET's plan names (the dispatch's `window_size`): storage serves a declined relay GET inline in
        // windows of this size, so every inline window of this GET is bounded by it, never by the inline plan's
        let window = plan_window(relay, self.peer.relay.as_ref().map(|r| r.slot_size()));
        let timer = crate::spans::Timer::start();
        let dispatched = self
            .dispatch(
                h,
                parts,
                px::target_identity::Kind::Read(target),
                grant,
                relay,
                0,
            )
            .await;
        timer.end("exec.dispatch", dispatched.is_ok());
        // R4: Dispatch sent to `Accepted`, `Accepted` to `StreamEnd`, `StreamEnd` to `Completed` handled
        let mut to_accepted = Some(crate::spans::Timer::start());
        let mut to_stream_end: Option<crate::spans::Timer> = None;
        let mut to_completed: Option<crate::spans::Timer> = None;
        let mut stream = Owned(
            dispatched.map_err(|e| e.before_answer_if(unanswered))?,
            // the GET's relay slots ride with its stream: an abandoned GET hands them to the drain (`Owned`'s drop)
            slots,
            // and so does its hold on the session's exec slot
            Some(held.slot.link()),
        );
        // relay slots whose window went to the client, not yet granted again
        let mut released: Vec<u32> = Vec::with_capacity(relay::POOL_SLOTS);
        // the bound pool's slot size and its regrant batch: grants go in batches of half the pool, one event credit each
        let (slot_size, regrant_batch) = self
            .peer
            .relay
            .as_ref()
            .map_or((exec::RELAY_SLOT_SIZE, 1), |r| {
                (r.slot_size(), (r.slots() / 2).max(1))
            });
        // the last relay window posted (its seq ends the lb's half)
        let mut last_seq = 0u32;
        // the regrant queued on the session task, not yet confirmed sent (the GET goes on writing to the client)
        let mut in_flight: Option<(EventSent, Zeroizing<Vec<u8>>)> = None;
        // a declined GET's end of the lb's half, queued at `Accepted` and settled at the StreamEnd (`half_end`)
        let mut closing: Option<(EventSent, Zeroizing<Vec<u8>>)> = None;
        // the head phase ends at `Accepted`; from then each frame has BODY_IDLE, with no total limit
        let mut body = false;
        loop {
            let frame = recv_until(&mut stream, if body { idle() } else { until })
                .await
                .map_err(|e| e.before_answer_if(unanswered))?;
            unanswered = false;
            held.slot.step();
            match frame {
                Inbound::Event { body: mut b, .. } => {
                    // storage's own window layout: read in place, the window borrowed from the frame (no copy)
                    if !relay && let Some((w, at)) = borrowed_window(&b) {
                        let e = px::StreamEvent {
                            event: Some(px::stream_event::Event::WindowPosted(w)),
                        };
                        // the shape rules event_of runs, on the event with its window left empty: the window's
                        // length against `len` is check_window_bytes'
                        exec::validate_event(&e, window)
                            .map_err(|why| shape_fail(&e, &why, window))?;
                        let Some(px::stream_event::Event::WindowPosted(w)) = e.event else {
                            return Err(internal("a borrowed window that is not a WindowPosted"));
                        };
                        // object payload: its frame is dropped without the wipe (session::streams::Body)
                        b.payload();
                        check_window_bytes(
                            &w,
                            b.get(at.clone()).unwrap_or_default(),
                            self.peer.hop,
                        )?;
                        op.on_window_posted(&w).map_err(|_| {
                            internal("a GET window out of order or past the object")
                        })?;
                        // checked above (length, the CRC on a cross-machine hop, order, inside the object): only then may the client have it
                        out.window(Window::Frame { body: b, at })
                            .await
                            .map_err(client_gone)?;
                        continue;
                    }
                    let e = if relay {
                        relay_event_of(&b, slot_size)?
                    } else {
                        event_in(&b, window)?
                    };
                    if matches!(e, px::stream_event::Event::WindowPosted(_)) {
                        // object payload: its frame is dropped without the wipe (session::streams::Body)
                        b.payload();
                    }
                    match e {
                        px::stream_event::Event::Accepted(a) => {
                            if let Some(t) = to_accepted.take() {
                                t.end("exec.accepted", true);
                            }
                            to_stream_end = Some(crate::spans::Timer::start());
                            // operator q44 R-E, the size band: storage serves this GET inline, announced before any
                            // window (INV-RPC-04); only a relay plan may be declined
                            relay = relay_after_accepted(relay, a.served_inline)?;
                            match op.on_accepted(&a) {
                                Ok(Step::HeadersMayBeSent) => {
                                    // B3: the head comes from the worker's resolution, rendered before any window
                                    if let Some(render) = render.as_mut() {
                                        let framed = a.head.as_ref().and_then(&mut **render).ok_or_else(
                                        || internal("the worker's HeadConfirm renders no response head"),
                                    )?;
                                        out.set_head(framed);
                                    }
                                    body = true;
                                }
                                Ok(Step::Cancel(..)) => {
                                    return Err(internal(
                                        "storage confirmed another head than the one resolved",
                                    ));
                                }
                                _ => return Err(internal("an Accepted out of order")),
                            }
                            // the relay's first grant goes only to a GET storage relays (in the size band): it zeroes
                            // any slot another namespace last wrote, so a declined GET costs no zeroing (XO, 8 Nov)
                            if relay && let Some(s) = stream.1.as_mut() {
                                let g = s.initial_grants().ok_or_else(|| {
                                    internal("a relay slot generation out of range")
                                })?;
                                send(
                                    &stream,
                                    event(px::stream_event::Event::WindowGrant(g)),
                                    false,
                                    until,
                                )
                                .await?;
                            }
                            // #42 (arm64, 7 November 2026): a declined GET's half carries no grant, so it ends here,
                            // queued and not awaited, and its close overlaps the windows instead of waiting on the
                            // GET's tail (4.45 µs a GET at the StreamEnd). Its slots stay the stream's to storage's
                            // terminal frame: storage never writes them, but only that frame proves it (an abort
                            // still hands them to the drain, `Owned`'s drop)
                            if half_end(stream.1.is_some(), relay) == HalfEnd::Accepted {
                                let end = px::WindowReleased { seq: 0 };
                                let body = Zeroizing::new(
                                    event(px::stream_event::Event::WindowReleased(end))
                                        .encode_to_vec(),
                                );
                                let sent = stream
                                    .queue_event(body.clone(), true)
                                    .await
                                    .map_err(event_fail)?;
                                closing = Some((sent, body));
                            }
                        }
                        px::stream_event::Event::WindowPosted(w) => {
                            let (true, Some(s)) = (relay, stream.1.as_mut()) else {
                                check_window(&w, self.peer.hop)?;
                                op.on_window_posted(&w).map_err(|_| {
                                    internal("a GET window out of order or past the object")
                                })?;
                                // checked above (length, the CRC on a cross-machine hop, order, inside the object): only then may the client have it
                                out.window(w.window).await.map_err(client_gone)?;
                                continue;
                            };
                            // the post names the oldest window granted, its slot and generation, within the slot; anything
                            // else fences the session's relay (SEAM-09 INV-TR-31) and no byte of it leaves
                            let (slot, len) = s.on_posted(&w).map_err(|Fenced(why)| {
                                tracing::error!(
                                    why,
                                    "lb: storage broke the relay slot protocol; the relay is fenced"
                                );
                                internal("a relay post outside its grant")
                            })?;
                            check_window_bytes(
                                &w,
                                s.bytes(slot, len).as_deref().unwrap_or_default(),
                                self.peer.hop,
                            )?;
                            last_seq = w.seq;
                            op.on_window_posted(&w).map_err(|e| {
                                // the rule and the window, once per session (the bench found storage posting a wrong `len`)
                                if s.relay().once(8) {
                                    tracing::warn!(err = ?e, seq = w.seq, offset = w.logical_offset,
                                        len = w.len, "lb: a relay GET window the read operation refuses");
                                }
                                internal("a GET window out of order or past the object")
                            })?;
                            let written = out
                                .window(Window::Slot {
                                    relay: s.relay(),
                                    slot,
                                    len,
                                })
                                .await
                                .map_err(client_gone)?;
                            // SEAM-09 INV-TR-13: the previous window's `write` returned (it copies: no kernel or NIC
                            // reference to the slot remains), so its slot is released by granting it again; grants go in
                            // batches, one event credit per batch
                            if let Some(Window::Slot { slot, .. }) = written {
                                released.push(slot);
                            }
                            if released.len() >= regrant_batch {
                                if let Some(g) = s.regrant(&released) {
                                    // queued, not awaited (the bench, arm64 7 Nov: awaiting each regrant parked the GET
                                    // between client writes); the previous one is settled first, so grants stay in order
                                    settle(&stream, &mut in_flight).await?;
                                    let body = Zeroizing::new(
                                        event(px::stream_event::Event::WindowGrant(g))
                                            .encode_to_vec(),
                                    );
                                    let sent = stream
                                        .queue_event(body.clone(), false)
                                        .await
                                        .map_err(event_fail)?;
                                    in_flight = Some((sent, body));
                                }
                                released.clear();
                            }
                        }
                        px::stream_event::Event::StreamEnd(e) => {
                            if let Some(t) = to_stream_end.take() {
                                t.end("exec.stream", true);
                            }
                            to_completed = Some(crate::spans::Timer::start());
                            op.on_stream_end(&e).map_err(|_| {
                                internal("a StreamEnd that is not the bytes received")
                            })?;
                            match half_end(stream.1.is_some(), relay) {
                                // a relay GET's half stayed open for its grants: storage posts no more, so it closes
                                // here
                                HalfEnd::StreamEnd => {
                                    settle(&stream, &mut in_flight).await?;
                                    let end = px::WindowReleased { seq: last_seq };
                                    send(
                                        &stream,
                                        event(px::stream_event::Event::WindowReleased(end)),
                                        true,
                                        idle(),
                                    )
                                    .await?;
                                }
                                // a declined GET's close went at `Accepted`: only its confirmation is read here
                                HalfEnd::Accepted => settle_end(&stream, &mut closing).await?,
                                HalfEnd::Dispatch => {}
                            }
                        }
                        ref other @ (px::stream_event::Event::WindowGrant(_)
                        | px::stream_event::Event::WindowReleased(_)) => {
                            op.on_window_event(other)
                                .map_err(|_| internal("a window event out of order"))?;
                        }
                        px::stream_event::Event::FinalValidationPermit(_) => {
                            return Err(internal("storage sent a permit on a GET"));
                        }
                        px::stream_event::Event::CompleteParts(_) => {
                            return Err(internal("storage sent a Complete part list on a GET"));
                        }
                    }
                }
                Inbound::Response { body: b, .. } => {
                    // storage answered before `Accepted` (a refusal), or ended the stream without its StreamEnd
                    if let Some(t) = to_accepted.take() {
                        t.end("exec.accepted", false);
                    }
                    if let Some(t) = to_stream_end.take() {
                        t.end("exec.stream", false);
                    }
                    let done = match completed(&b, "the GET") {
                        Ok(c) => match op.on_completed(&c) {
                            // every byte is accounted for (`ReadDone.bytes_sent`, the StreamEnd): the held window goes
                            Ok(Step::Done(px::outcome::Kind::ReadDone(_))) => {
                                out.finish().await.map_err(client_gone)
                            }
                            other => {
                                // the refusal names its rule or field (b1, 6 November 2026: a Completed without its
                                // required `audit`); an `OrderError` or `Step` carries no payload byte and no secret
                                tracing::warn!(result = ?other, audit = c.audit.is_some(), "the GET's Completed is refused");
                                Err(internal("a GET Completed the read operation refuses"))
                            }
                        },
                        Err(e) => Err(e),
                    };
                    if let Some(t) = to_completed.take() {
                        t.end("exec.tail", done.is_ok());
                    }
                    // storage's terminal frame: it writes none of the stream's slots again, so they go back to the
                    // pool, after the last window was written (or dropped unwritten)
                    if done.is_err() {
                        out.discard();
                    }
                    if let Some(s) = stream.1.take() {
                        s.finish();
                    }
                    return done;
                }
                Inbound::Cancel { .. } => {
                    out.discard();
                    if let Some(s) = stream.1.take() {
                        s.finish();
                    }
                    return Err(fail(err::ERR_CANCELLED, "storage cancelled the GET"));
                }
            }
        }
    }

    /// (S1.14 task 3) One CreateTenantPrincipal: a unary `Dispatch` with the `Principal` target whose only answer is
    /// `Completed` with `PrincipalDone`. Never replayed (the client's machine fails a session lost after `Dispatched` as
    /// outcome-unknown): a re-sent create would mint a second principal.
    pub(crate) async fn principal(
        &self,
        h: &MetaHeader,
        parts: DispatchParts,
        target: px::PrincipalTarget,
    ) -> Result<px::PrincipalDone, ExecFail> {
        let op = Operation::principal(h.scope.clone());
        match self
            .unary(
                h,
                parts,
                op,
                px::target_identity::Kind::Principal(target),
                Vec::new(),
                &mut None,
            )
            .await?
        {
            px::outcome::Kind::Principal(done) => Ok(done),
            _ => Err(internal("a principal Completed outside its shape")),
        }
    }

    /// (S4.7) One identity-mapping operation (`target.op`): a unary `Dispatch` with the `IdentityMapping` target whose
    /// only answer is `Completed` with `IdentityMappingDone`. Never replayed (a session lost after `Dispatched` is
    /// outcome-unknown), as a principal create.
    pub(crate) async fn identity_mapping(
        &self,
        h: &MetaHeader,
        parts: DispatchParts,
        target: px::IdentityMappingTarget,
    ) -> Result<px::IdentityMappingDone, ExecFail> {
        let op = Operation::identity_mapping(h.scope.clone());
        match self
            .unary(
                h,
                parts,
                op,
                px::target_identity::Kind::IdentityMapping(target),
                Vec::new(),
                &mut None,
            )
            .await?
        {
            px::outcome::Kind::IdentityMapping(done) => Ok(done),
            _ => Err(internal("an identity-mapping Completed outside its shape")),
        }
    }

    /// (S4.7, WP-D3-07) One folder-security operation: a unary `Dispatch` with the `FolderSecurity` target whose only
    /// answer is `Completed` with `FolderSecurityDone` ([`Self::identity_mapping`]'s shape; never replayed).
    pub(crate) async fn folder_security(
        &self,
        h: &MetaHeader,
        parts: DispatchParts,
        target: px::FolderSecurityTarget,
    ) -> Result<px::FolderSecurityDone, ExecFail> {
        let op = Operation::folder_security(h.scope.clone());
        match self
            .unary(
                h,
                parts,
                op,
                px::target_identity::Kind::FolderSecurity(target),
                Vec::new(),
                &mut None,
            )
            .await?
        {
            px::outcome::Kind::FolderSecurity(done) => Ok(done),
            _ => Err(internal("a folder-security Completed outside its shape")),
        }
    }

    /// One CreateBucket (bucket ops PR2b): reserve a Write grant, then a unary `Dispatch` with the `Bucket` target
    /// whose only answer is `Completed` with `BucketDone`. Never replayed: a lost session or a deadline is a retryable
    /// refusal, and a client retry of a create that had committed answers 409 BucketAlreadyOwnedByYou.
    pub(crate) async fn bucket(
        &self,
        h: &MetaHeader,
        parts: DispatchParts,
        target: px::BucketTarget,
    ) -> Result<px::BucketDone, ExecFail> {
        let held = self.slot(h, SlotWait::Head).await?;
        let h = &held.header;
        let until = until(h.deadline);
        let mut op = Operation::bucket(h.scope.clone());
        let grant = self.reserve(h, &mut op, OP_CLASS_WRITE, 0).await?;
        let mut stream = Owned(
            self.dispatch(
                h,
                parts,
                px::target_identity::Kind::Bucket(target),
                grant,
                false,
                0,
            )
            .await?,
            None,
            Some(held.slot.link()),
        );
        match recv_until(&mut stream, until).await? {
            Inbound::Response { body, .. } => {
                let c = completed(&body, "the bucket operation")?;
                match op.on_completed(&c) {
                    Ok(Step::Done(px::outcome::Kind::Bucket(done))) => Ok(done),
                    _ => Err(internal("a bucket Completed outside its shape")),
                }
            }
            Inbound::Event { .. } => Err(internal(
                "storage sent a stream event on a bucket operation",
            )),
            Inbound::Cancel { .. } => Err(fail(
                err::ERR_CANCELLED,
                "storage cancelled the bucket operation",
            )),
        }
    }

    /// One key DELETE of `target.generation`, the current version the lb resolved (XO ruling R2): reserve, then a
    /// unary `Dispatch` whose only answer is `Completed`. The pilot never replays it: a lost session or a deadline is a
    /// retryable refusal, and the client's retry resolves again. `Some` is the delete marker's version (S4.6 slice 2),
    /// which the machine checked is SEAM-02 text.
    pub(crate) async fn delete(
        &self,
        h: &MetaHeader,
        parts: DispatchParts,
        target: px::DeleteTarget,
    ) -> Result<Option<Vec<u8>>, ExecFail> {
        let op = Operation::delete(h.scope.clone(), target.generation.clone());
        // nv-stx6 #739 LOW-2: the generation it was dispatched for, and a public version only with a delete marker (the
        // machine's checks)
        match self
            .unary(
                h,
                parts,
                op,
                px::target_identity::Kind::Delete(target),
                Vec::new(),
                &mut None,
            )
            .await?
        {
            px::outcome::Kind::Committed(o) => Ok(o.delete_marker.then_some(o.public_version_id)),
            _ => Err(internal("a DELETE Completed outside its shape")),
        }
    }

    /// S4.6 tagging slice 2: one PutObjectTagging or DeleteObjectTagging of `target.generation`, the current version
    /// the lb resolved, as a DELETE is: reserve, then a unary `Dispatch` whose only answer is `Committed`, never
    /// replayed (a client's retry resolves again).
    pub(crate) async fn metadata(
        &self,
        h: &MetaHeader,
        parts: DispatchParts,
        target: px::MetadataTarget,
    ) -> Result<(), ExecFail> {
        let op = Operation::metadata(h.scope.clone(), target.generation.clone());
        match self
            .unary(
                h,
                parts,
                op,
                px::target_identity::Kind::Metadata(target),
                Vec::new(),
                &mut None,
            )
            .await?
        {
            px::outcome::Kind::Committed(_) => Ok(()),
            // a write's answer is Committed only; a LegalHoldDone never stands in for it
            _ => Err(internal("a metadata write Completed outside its shape")),
        }
    }

    /// (S4.6 Object Lock slice 1) One GetObjectLegalHold of `target.generation`: reserve (read), then a unary
    /// `Dispatch` whose only answer is `LegalHoldDone` naming that generation; `true` for a hold ON.
    pub(crate) async fn legal_hold_read(
        &self,
        h: &MetaHeader,
        parts: DispatchParts,
        target: px::MetadataTarget,
    ) -> Result<bool, ExecFail> {
        let op = Operation::metadata(h.scope.clone(), target.generation.clone());
        match self
            .unary(
                h,
                parts,
                op,
                px::target_identity::Kind::Metadata(target),
                Vec::new(),
                &mut None,
            )
            .await?
        {
            px::outcome::Kind::LegalHold(done) => Ok(done.status == px::LEGAL_HOLD_ON),
            _ => Err(internal("a legal-hold read Completed outside its shape")),
        }
    }

    /// (S4.6 Object Lock slice 2) One unary GetObjectRetention `Metadata` dispatch. Its only answer is `Completed` with
    /// `RetentionDone` (validated: a mode exactly with a non-zero date). Never replayed.
    pub(crate) async fn retention_read(
        &self,
        h: &MetaHeader,
        parts: DispatchParts,
        target: px::MetadataTarget,
    ) -> Result<px::RetentionDone, ExecFail> {
        let op = Operation::metadata(h.scope.clone(), target.generation.clone());
        match self
            .unary(
                h,
                parts,
                op,
                px::target_identity::Kind::Metadata(target),
                Vec::new(),
                &mut None,
            )
            .await?
        {
            px::outcome::Kind::Retention(done) => Ok(done),
            _ => Err(internal("a retention read Completed outside its shape")),
        }
    }

    /// (S4.6 writer locks) One unary WriterLock Acquire, Heartbeat or Release. Its only answer is `Completed` with
    /// `WriterLockDone`. Never replayed: a lost session is an unknown outcome.
    pub(crate) async fn writer_lock(
        &self,
        h: &MetaHeader,
        parts: DispatchParts,
        target: px::WriterLockTarget,
    ) -> Result<px::WriterLockDone, ExecFail> {
        let op = Operation::writer_lock(h.scope.clone());
        match self
            .unary(
                h,
                parts,
                op,
                px::target_identity::Kind::WriterLock(target),
                Vec::new(),
                &mut None,
            )
            .await?
        {
            px::outcome::Kind::WriterLock(done) => Ok(done),
            _ => Err(internal("a writer-lock Completed outside its shape")),
        }
    }

    /// Pilot multipart: one unary CreateMultipartUpload or AbortMultipartUpload (`target.op`). Its only answer is
    /// `Completed` with `Meta` naming `target.upload_id`. Never replayed: a lost session is an unknown outcome.
    pub(crate) async fn upload(
        &self,
        h: &MetaHeader,
        parts: DispatchParts,
        target: px::UploadTarget,
    ) -> Result<(), ExecFail> {
        let op = Operation::upload(h.scope.clone(), target.upload_id.clone());
        match self
            .unary(
                h,
                parts,
                op,
                px::target_identity::Kind::Upload(target),
                Vec::new(),
                &mut None,
            )
            .await?
        {
            px::outcome::Kind::Meta(_) => Ok(()),
            _ => Err(internal("an upload Completed outside its shape")),
        }
    }

    /// Pilot multipart: one unary CompleteMultipartUpload publishing `target.generation`. Its only answer is
    /// `Completed` with `Committed` (the multipart ETag). Never replayed: a lost session or `IO_COMMIT_AMBIGUOUS` is an
    /// unknown outcome, never success. A continued plan sends its `CompleteParts` EVENTs after the Dispatch, the last
    /// with END_STREAM (SEAM-08 §3.3), before it waits for the answer.
    ///
    /// S1.16 (G4 PR-1): an `IO_COMMIT_AMBIGUOUS` carrying the CommitId is reconciled through `pool` (fence = true), as a
    /// PutObject's ([`reconcile_put`]). (G4 PR-2, note r3 §3.3 A1) On a bit-27 session the Complete is permit-gated: after
    /// its permit, a `Cancel`, lost session or timeout is reconciled by its `Accepted` CommitId too
    /// ([`settle_complete`]), and a unary success is refused ([`COMPLETE_UNPERMITTED`]); a session without bit 27 keeps
    /// the unary Complete, whose lost session stays final.
    pub(crate) async fn complete(
        &self,
        h: &MetaHeader,
        parts: DispatchParts,
        plan: CompletePlan,
        pool: Option<&ExecPool>,
    ) -> Result<Committed, ExecFail> {
        let (target, more) = match plan {
            CompletePlan::One(t) => (t, Vec::new()),
            CompletePlan::Continued(t, more) => (t, more),
        };
        let op = Operation::complete(h.scope.clone(), target.generation.clone());
        let trailer = more
            .into_iter()
            .map(|c| px::StreamEvent {
                event: Some(px::stream_event::Event::CompleteParts(c)),
            })
            .collect();
        // S1.16: what a Reconcile of this Complete names (CompleteTarget fields 1, 2 and 4)
        let (bucket, key, generation) = (
            target.bucket.clone(),
            target.key.clone(),
            target.generation.clone(),
        );
        let mut ambiguous = None;
        let done = self
            .unary(
                h,
                parts,
                op,
                px::target_identity::Kind::Complete(target),
                trailer,
                &mut ambiguous,
            )
            .await;
        let pool = pool.map(|p| p as &(dyn ReconcilePeers + Sync));
        let done = settle_complete(pool, h, done, ambiguous, (bucket, key, generation)).await?;
        match done {
            SettledComplete::Answered(px::outcome::Kind::Committed(o)) => Ok(Committed {
                etag: o.etag,
                public_version_id: o.public_version_id,
                commit_id: o.commit_id,
            }),
            SettledComplete::Reconciled(c) => Ok(c),
            SettledComplete::Answered(_) => Err(internal("a Complete Completed outside its shape")),
        }
    }

    /// S1.16 (G4 PR-2, note r3 §3.3 A1): a gated Complete's first event `body` must be its `Accepted`; the lb then signs
    /// its permit (`PermitComplete` for `upload_id` and `generation`, same key and issuer as a PUT's) and sends it on
    /// `stream` with END_STREAM. `ambiguous` takes the `Accepted` CommitId before the permit goes out: from then an
    /// uncertain ending is reconciled by it ([`settle_complete`]), never replayed.
    async fn complete_gate(
        &self,
        h: &MetaHeader,
        op: &mut Operation,
        stream: &Stream,
        body: &[u8],
        (upload_id, generation): (Vec<u8>, Vec<u8>),
        ambiguous: &mut Option<Vec<u8>>,
    ) -> Result<(), ExecFail> {
        let a = complete_accepted(op, body)?;
        let key = self
            .peer
            .permit_key
            .as_ref()
            .ok_or_else(|| fail(err::ERR_UNSUPPORTED, "storage sent no permit key at HELLO"))?;
        let permit = complete_permit(&self.peer, &h.scope, &a, upload_id, generation)?;
        let Ok(Step::Send(events)) = op.complete_permit(permit, key) else {
            return Err(internal(
                "the Complete's permit could not be signed or bound",
            ));
        };
        // SEAM-08 INV-RPC-07: from here the outcome may be storage's: reconciled by this CommitId, never replayed
        *ambiguous = Some(a.commit_id);
        let last = events.len().saturating_sub(1);
        for (i, e) in events.into_iter().enumerate() {
            send(stream, e, i == last, idle()).await?;
        }
        Ok(())
    }

    /// Reserve (write), then a unary `Dispatch` whose only answer is `Completed`, checked by `op`. `trailer` (a
    /// continued Complete's `CompleteParts`; empty otherwise, and the Dispatch half-closes) follows the Dispatch, the
    /// last event with END_STREAM.
    /// S1.16: `ambiguous` takes the CommitId of a Complete storage refused `IO_COMMIT_AMBIGUOUS` with a
    /// `ReconcileRef::Commit` (its outcome is then reconciled by it, never replayed); every other caller passes `None`.
    async fn unary(
        &self,
        h: &MetaHeader,
        parts: DispatchParts,
        mut op: Operation,
        target: px::target_identity::Kind,
        trailer: Vec<px::StreamEvent>,
        ambiguous: &mut Option<Vec<u8>>,
    ) -> Result<px::outcome::Kind, ExecFail> {
        let held = self.slot(h, SlotWait::Head).await?;
        let h = &held.header;
        let until = until(h.deadline);
        let complete = matches!(target, px::target_identity::Kind::Complete(_));
        // S1.16 (G4 PR-2, note r3 §3.3 A1): a Complete on a bit-27 session is permit-gated (its Dispatch requires bit
        // 27): storage's one Accepted names its CommitId, then the lb's permit ends the lb's half
        let gated = match &target {
            px::target_identity::Kind::Complete(c)
                if self.negotiated(Feature::EXEC_COMPLETE_PERMIT) =>
            {
                Some((c.upload_id.clone(), c.generation.clone()))
            }
            _ => None,
        };
        // S4.6 Object Lock slice 1: a GetObjectLegalHold is a read, paid from a Read grant (storage refuses a Write one)
        let class = match &target {
            px::target_identity::Kind::Metadata(m) if m.op == px::METADATA_OP_GET_LEGAL_HOLD => {
                OP_CLASS_READ
            }
            _ => OP_CLASS_WRITE,
        };
        let grant = self.reserve(h, &mut op, class, 0).await?;
        let mut stream = Owned(
            self.dispatch(h, parts, target, grant, false, 0).await?,
            None,
            Some(held.slot.link()),
        );
        let n = trailer.len();
        for (i, ev) in trailer.into_iter().enumerate() {
            send(&stream.0, ev, i + 1 == n && gated.is_none(), until).await?;
        }
        // a Complete's one transaction grows with its part count (about 37 s for 10,000 parts on b1), past the 30 s head
        // deadline: its answer is awaited for BODY_IDLE from here, while storage answers PING (a dead storage still ends
        // the session); a Complete that commits is never answered with a timeout
        let answer_by = if complete { until.max(idle()) } else { until };
        let mut frame =
            recv_until(&mut stream, if gated.is_some() { until } else { answer_by }).await?;
        // S1.16 (G4 PR-2): a gated Complete's Accepted (storage's refusal before it stays the terminal answer below)
        let mut unpermitted = gated.is_some();
        if let (Some(target), Inbound::Event { body, .. }) = (gated, &frame) {
            // boxed: the gate's state stays out of every unary operation's future
            Box::pin(self.complete_gate(h, &mut op, &stream.0, body, target, ambiguous)).await?;
            unpermitted = false;
            frame = recv_until(&mut stream, answer_by).await?;
        }
        match frame {
            Inbound::Response { body, .. } => {
                // S1.16: storage's own ambiguous commit names its CommitId (a gated Complete's is the Accepted one)
                if complete && let Some(commit) = ambiguous_commit(&body) {
                    *ambiguous = Some(commit);
                }
                let c = completed(&body, "a unary operation")?;
                // SEAM-08 INV-RPC-05: (S1.16 G4 PR-2) a Complete that required bit 27 succeeds only after its Accepted
                // and permit: a unary success is a protocol violation, refused (fail closed), never taken as the
                // Complete's answer and never a fallback to the unary flow
                if unpermitted {
                    tracing::error!(
                        "storage answered a permit-gated Complete (bit 27) with success before its Accepted and permit: a protocol violation"
                    );
                    return Err(internal(COMPLETE_UNPERMITTED));
                }
                match op.on_completed(&c) {
                    Ok(Step::Done(kind)) => Ok(kind),
                    other => {
                        tracing::warn!(result = ?other, audit = c.audit.is_some(), "a unary Completed is refused");
                        Err(internal("a unary Completed outside its shape"))
                    }
                }
            }
            Inbound::Event { .. } => {
                Err(internal("storage sent a stream event on a unary operation"))
            }
            // SEAM-08 INV-RPC-07: (S1.16) after a gated Complete's permit the outcome is storage's: uncertain
            // SEAM-20 INV-ERR-13: an unknown outcome names what reconciles it, the Complete's CommitId
            Inbound::Cancel { .. } if ambiguous.is_some() => Err(fail(
                err::ERR_OUTCOME_UNKNOWN,
                "storage cancelled the Complete after its permit",
            )
            .reconciled_by(ambiguous.as_deref())),
            Inbound::Cancel { .. } => Err(fail(
                err::ERR_CANCELLED,
                "storage cancelled a unary operation",
            )),
        }
    }
}

/// S1.16: a Complete's answer `done`, settled. A failure that leaves the outcome to storage (`uncertain_after_permit`)
/// with a CommitId the lb holds (`commit`: storage's `IO_COMMIT_AMBIGUOUS` one, or (G4 PR-2) a gated Complete's from its
/// `Accepted`, once its permit was sent) is reconciled through `pool` by that CommitId and the `CompleteTarget`'s
/// (`bucket`, `key`, `generation`), as a PutObject's ([`reconcile_put`]); never replayed. `committed` is the Complete's
/// success (an empty ETag renders the result without `<ETag>`, note r3 §3.2), `fenced` the retryable 503. Every other
/// answer passes through as before.
///
/// # Errors
/// The reconcile's, or `done`'s own failure.
pub(crate) async fn settle_complete(
    pool: Option<&(dyn ReconcilePeers + Sync)>,
    h: &MetaHeader,
    done: Result<px::outcome::Kind, ExecFail>,
    commit: Option<Vec<u8>>,
    (bucket, key, generation): (Vec<u8>, Vec<u8>, Vec<u8>),
) -> Result<SettledComplete, ExecFail> {
    match (done, commit, pool) {
        // SEAM-08 INV-RPC-07: (S1.16) an uncertain Complete names its CommitId: reconciled, never replayed
        (Err(f), Some(commit_id), Some(pool)) if uncertain_after_permit(&f) => {
            let ask = px::Reconcile {
                commit_id,
                fence_if_unpublished: true,
                bucket,
                key,
                generation,
            };
            Box::pin(reconcile_put(pool, h, &ask, f))
                .await
                .map(SettledComplete::Reconciled)
        }
        (Err(f), Some(commit_id), None) if uncertain_after_permit(&f) => Err(unknown_after(
            f,
            &commit_id,
            "no storage pool to reconcile through",
        )),
        (done, _, _) => done.map(SettledComplete::Answered),
    }
}

/// S1.16: a settled Complete: storage's own answer, or the reconciled commit.
#[derive(Debug)]
pub(crate) enum SettledComplete {
    /// Storage's `Completed` outcome.
    Answered(px::outcome::Kind),
    /// The reconcile's `committed`.
    Reconciled(Committed),
}

/// S1.16 (G4 PR-2): a gated Complete's first event `body`, which must be its one `Accepted` (`op` checks its shape and
/// order). Any other event stays a protocol violation, as on every unary operation.
///
/// # Errors
/// `ERR_INTERNAL` for another event or an `Accepted` outside its shape or order; a body that does not decode.
pub(crate) fn complete_accepted(op: &mut Operation, body: &[u8]) -> Result<px::Accepted, ExecFail> {
    match event_of(body)? {
        px::stream_event::Event::Accepted(a) => {
            op.on_complete_accepted(&a)
                .map_err(|_| internal("a Complete's Accepted outside its shape or order"))?;
            Ok(a)
        }
        _ => Err(internal("storage sent a stream event on a unary operation")),
    }
}

/// S1.16 (G4 PR-2): the unsigned permit of a gated Complete accepted as `a`: a `PermitComplete` naming its commit,
/// `upload_id` and `generation`, with a Complete's body-less terms, issued by this lb (`peer.own`) under `scope`.
///
/// # Errors
/// `ERR_INTERNAL` when no random permit ID could be drawn.
pub(crate) fn complete_permit(
    peer: &ExecPeer,
    scope: &proto::EnvelopeScope,
    a: &px::Accepted,
    upload_id: Vec<u8>,
    generation: Vec<u8>,
) -> Result<px::FinalValidationPermit, ExecFail> {
    Ok(px::FinalValidationPermit {
        permit_id: random_vec(16)?,
        tenant: scope.tenant.clone(),
        namespace: scope.namespace.clone(),
        target: Some(px::PermitTarget {
            kind: Some(px::permit_target::Kind::Complete(px::PermitComplete {
                commit_id: a.commit_id.clone(),
                upload_id,
                generation,
            })),
        }),
        exec: a.exec.clone(),
        actual_len: 0,
        digest: Some(px::Digest {
            alg: exec::DIGEST_SHA256,
            value: exec::COMPLETE_PERMIT_SHA256.to_vec(),
        }),
        content_md5: exec::COMPLETE_PERMIT_MD5.to_vec(),
        checksums: Vec::new(),
        validated: 0,
        // SEAM-08 INV-RPC-06: the issuer is the lb, the session peer storage verified at HELLO (as a PUT's)
        issuer: Some(proto::InstanceRef {
            instance_id: peer.own.id.as_bytes().to_vec(),
            generation: peer.own.generation.get(),
        }),
        auth: None,
    })
}

/// What a part's permit names besides its commit (SEAM-08 `PermitPart`).
#[derive(Clone, Debug)]
struct PartPermit {
    upload_id: Vec<u8>,
    part_number: u32,
    generation: Vec<u8>,
}

/// An exec stream that is abandoned when dropped (review H2): every exit (a `?`, a refusal, a stalled client, a
/// dropped future) closes the lb's half with a CANCEL if it is still open and drains storage's frames, so a stream never
/// keeps a slot of the session (SEAM-08 §3.17). On a completed operation it finds the stream ended and does nothing.
///
/// A relay GET's slots (operator q44 R-E) ride in the second field until storage's terminal frame finishes them. A GET
/// that ends before it (the client gone, BODY_IDLE, the deadline) hands them to the drain: storage may still write its
/// granted slots until it ends its half, so they go back to the pool when the drain reaches that frame, and are retired
/// for the session's life (`StreamSlots`' drop) only if it never comes. Before, every aborted GET retired all of the
/// session's slots, and that session's later GETs ran inline (R-E review M1).
///
/// The third field holds the session's exec slot ([`SlotLink`]) the same way: a stream storage has not ended keeps it
/// until the drain reaches storage's terminal frame, so the session's next Dispatch never meets the open stream (which
/// storage refuses, one exec per session). A drain that hears nothing from storage for [`SlotLink`]'s bound retires
/// the session and then releases the slot ([`Stream::abandon_within`]).
struct Owned(Stream, Option<StreamSlots>, Option<SlotLink>);

impl Drop for Owned {
    fn drop(&mut self) {
        let cancel = px::Cancel {
            reason: exec::CANCEL_CLIENT_ABORT,
            transport_reason: None,
            fence_seq: 0,
            detail: String::new(),
        };
        let cancel = Zeroizing::new(cancel.encode_to_vec());
        // storage ended the stream (a completed operation): the slot goes now, with no drain
        let ended = self.0.is_ended();
        let link = self.2.take().filter(|_| !ended);
        match (self.1.take(), link) {
            (slots, Some(link)) => {
                let idle = link.drain_idle;
                self.0.abandon_within(cancel, Some(idle), move || {
                    if let Some(slots) = slots {
                        slots.finish();
                    }
                    drop(link);
                });
            }
            (Some(slots), None) => self.0.abandon_then(cancel, move || slots.finish()),
            (None, None) => self.0.abandon(cancel),
        }
    }
}

impl core::ops::Deref for Owned {
    type Target = Stream;
    fn deref(&self) -> &Stream {
        &self.0
    }
}

impl core::ops::DerefMut for Owned {
    fn deref_mut(&mut self) -> &mut Stream {
        &mut self.0
    }
}

/// A PUT between `Accepted` and `Completed`: the lb posts the body window by window, then finishes it.
pub(crate) struct PutStream {
    stream: Owned,
    op: Operation,
    /// The window sequences the lb holds (granted, not yet posted).
    grants: VecDeque<u32>,
    /// The head phase's end (the request's deadline), for `Accepted`; the body's steps have [`BODY_IDLE`] each.
    until: tokio::time::Instant,
    scope: proto::EnvelopeScope,
    exec: Option<px::ExecutionRef>,
    /// `StreamEnd` was sent: later grants are moot.
    ended: bool,
    /// The last window posted, queued on the session task and not yet confirmed (at most one), with its event for a
    /// resend when it went out without a credit.
    in_flight: Option<(EventSent, EventBody)>,
    /// Pilot multipart: set for an UploadPart, whose permit is a `PermitPart`.
    part: Option<PartPermit>,
    /// The session's exec slot; each window queued and each frame received is a step of it.
    held: Box<Held>,
    /// The trailer checksum CP-021's validator matched over the body (set by the relay at the body's end); it goes
    /// into the permit's `checksums`, so storage keeps it with a part (SEAM-07 INV-S3-22).
    pub(crate) checksum: Option<nv_stx_s3::adapter::VerifiedChecksum>,
    /// `Accepted` arrived. With early windows (D36 (c)) the stream starts without it, holding grants 0..k, and takes it
    /// when those run out or at the body's end.
    accepted: bool,
    /// S1.16 (G4 PR-1): a PutObject's `PutTarget` fields 1, 2 and 4 (bucket, key, generation), which a `Reconcile` after
    /// its permit names; `None` for an UploadPart (never reconciled, note r3 §1).
    reconcile: Option<ReconcileTarget>,
}

/// (D36 (c)) The windows a single-shot PutObject of `declared_len` bytes posts before `Accepted`: none without the
/// session's cap, else as many as its body needs, within the plan's credits and the cap.
fn early_windows(cap: u32, declared_len: u64) -> u32 {
    let needed = declared_len.div_ceil(INLINE_WINDOW as u64);
    u32::try_from(needed)
        .unwrap_or(u32::MAX)
        .min(PLAN_CREDITS)
        .min(cap)
}

impl core::fmt::Debug for PutStream {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PutStream")
            .field("stream", &self.stream.id())
            .field("bytes", &self.op.bytes())
            .field("grants", &self.grants.len())
            .finish_non_exhaustive()
    }
}

impl PutStream {
    /// Waits for `Accepted`, as the `exec.accepted` child span (D37 item C).
    async fn take_accepted(&mut self) -> Result<(), ExecFail> {
        let timer = crate::spans::Timer::start();
        let accepted = self.accepted().await;
        timer.end("exec.accepted", accepted.is_ok());
        accepted
    }

    /// Waits for `Accepted` (the commit ID and the first window grants).
    async fn accepted(&mut self) -> Result<(), ExecFail> {
        match recv_until(&mut self.stream, self.until).await? {
            Inbound::Event { body, .. } => match event_of(&body)? {
                px::stream_event::Event::Accepted(a) => {
                    self.op
                        .on_accepted(&a)
                        .map_err(|_| internal("an Accepted outside its shape or order"))?;
                    self.grants.extend(a.windows.iter().map(|w| w.window_seq));
                    self.exec = a.exec;
                    self.accepted = true;
                    Ok(())
                }
                _ => Err(internal("a PUT event before Accepted")),
            },
            Inbound::Response { body, .. } => {
                let r = proto::ResponseEnvelope::decode(body.as_slice()).map_err(|_| {
                    fail(
                        err::ERR_MALFORMED_MESSAGE,
                        "a Dispatch RESPONSE that does not decode",
                    )
                })?;
                let status = wire_status(r.status);
                let _ = self.op.rejected_before_accepted(status);
                Err(peer_fail(
                    status,
                    r.error,
                    "storage refused the PUT before Accepted",
                ))
            }
            Inbound::Cancel { .. } => Err(fail(err::ERR_CANCELLED, "storage cancelled the PUT")),
        }
    }

    /// Applies one storage event while the body streams (a grant, a release).
    fn on_event(&mut self, e: &px::stream_event::Event) -> Result<(), ExecFail> {
        match e {
            px::stream_event::Event::WindowGrant(g) => {
                if self.ended {
                    // a grant storage sent before it saw StreamEnd: moot (no window follows StreamEnd)
                    return Ok(());
                }
                self.op
                    .on_window_event(e)
                    .map_err(|_| internal("a WindowGrant out of order"))?;
                self.grants.extend(g.grants.iter().map(|w| w.window_seq));
                Ok(())
            }
            px::stream_event::Event::WindowReleased(_) => self
                .op
                .on_window_event(e)
                .map(|_| ())
                .map_err(|_| internal("a WindowReleased out of order")),
            _ => Err(internal("a storage event the PUT stream does not take")),
        }
    }

    /// Posts one window of decoded body bytes (1 to [`INLINE_WINDOW`] of them), waiting for a grant if none is held.
    pub(crate) async fn post(&mut self, bytes: &[u8]) -> Result<(), ExecFail> {
        let len = u32::try_from(bytes.len())
            .ok()
            .filter(|l| *l > 0 && usize::try_from(*l).is_ok_and(|l| l <= INLINE_WINDOW))
            .ok_or_else(|| internal("a window of 0 or more than INLINE_WINDOW bytes"))?;
        // one window in flight: the previous one is confirmed before this one is queued, so windows go out in order
        // and a failure is the window's own
        self.settle().await?;
        // D36 (c): the early windows' grants are spent; Accepted (or storage's refusal) comes before any other grant
        if self.grants.is_empty() && !self.accepted {
            self.take_accepted().await?;
        }
        while self.grants.is_empty() {
            // body phase: each grant wait has BODY_IDLE (no total limit while storage keeps granting)
            let frame = recv_until(&mut self.stream, idle()).await?;
            self.held.slot.step();
            match frame {
                Inbound::Event { body, .. } => {
                    let e = event_of(&body)?;
                    self.on_event(&e)?;
                }
                Inbound::Response { body, .. } => {
                    let r = proto::ResponseEnvelope::decode(body.as_slice()).map_err(|_| {
                        fail(
                            err::ERR_MALFORMED_MESSAGE,
                            "a PUT RESPONSE that does not decode",
                        )
                    })?;
                    return Err(peer_fail(
                        wire_status(r.status),
                        r.error,
                        "storage ended the PUT before its body",
                    ));
                }
                Inbound::Cancel { .. } => {
                    return Err(fail(err::ERR_CANCELLED, "storage cancelled the PUT"));
                }
            }
        }
        let seq = self
            .grants
            .pop_front()
            .ok_or_else(|| internal("no window grant held"))?;
        let offset = self.op.bytes();
        self.op
            .window_posted(offset, len)
            .map_err(|_| internal("a PUT window out of order"))?;
        let ev = event(px::stream_event::Event::WindowPosted(px::WindowPosted {
            seq,
            logical_offset: offset,
            len,
            window: bytes.to_vec(),
            crc32c: Crc32c.crc32c(bytes),
        }));
        // queued, not awaited: the relay validates the next window while the session task sends this one. Object bytes:
        // the payload class (lane nv-stx's ruling; SEAM-08 INV-RPC-19 keeps every other event wiped), one plain
        // allocation shared by the queued frame and the resend handle, freed when both drop, never pooled
        let body = EventBody::payload(ev.encode_to_vec());
        let sent = self
            .stream
            .queue_event(body.clone(), false)
            .await
            .map_err(event_fail)?;
        self.in_flight = Some((sent, body));
        self.held.slot.step();
        Ok(())
    }

    /// Waits for the window in flight to be sent; one that went out without a credit is sent again, waiting for a
    /// credit as [`send`] does.
    async fn settle(&mut self) -> Result<(), ExecFail> {
        let Some((sent, body)) = self.in_flight.take() else {
            return Ok(());
        };
        match sent.sent().await {
            Ok(()) => {
                self.held.slot.step();
                Ok(())
            }
            Err(EventError::NoCredit) => send_body(&self.stream, body, false, idle()).await,
            Err(e) => Err(event_fail(e)),
        }
    }

    /// Ends the body: `StreamEnd` and the signed permit over what was posted (`md5` and `sha256` of the decoded body,
    /// `validated` = what CP-021's validator proved), then waits for `Completed`.
    ///
    /// S1.16 (G4 PR-1): after the permit was sent, an uncertain ending (storage's `Cancel`, a lost session, the answer
    /// deadline, `IO_COMMIT_AMBIGUOUS`) is settled by `Reconcile(fence = true)` through `pool` ([`reconcile_put`]),
    /// never by a replay of the body (SEAM-08 INV-RPC-07). Before the permit nothing changes.
    pub(crate) async fn finish(
        mut self,
        peer: &ExecPeer,
        md5: [u8; 16],
        digest: ReceivedDigest,
        validated: u32,
        pool: Option<&ExecPool>,
    ) -> Result<Committed, ExecFail> {
        match self.finish_outcome(peer, md5, digest, validated).await {
            Ok(px::outcome::Kind::Committed(o)) => Ok(Committed {
                etag: o.etag,
                public_version_id: o.public_version_id,
                commit_id: o.commit_id,
            }),
            Ok(_) => Err(internal("a PUT Completed that is not its commit")),
            Err(f) => {
                let Some(ask) = self.uncertain(&f) else {
                    return Err(f);
                };
                let header = self.held.header.clone();
                // the stream (CANCEL if still open) and the session's slot go first: the reconcile may take this session
                drop(self);
                match pool {
                    Some(pool) => Box::pin(reconcile_put(pool, &header, &ask, f)).await,
                    None => Err(unknown_after(
                        f,
                        &ask.commit_id,
                        "no storage pool to reconcile through",
                    )),
                }
            }
        }
    }

    /// S1.16: the `Reconcile(fence = true)` this PutObject's failure `f` calls for: only after its permit was sent, and
    /// only for an uncertain ending ([`uncertain_after_permit`]). `None` for an UploadPart or any other failure.
    fn uncertain(&self, f: &ExecFail) -> Option<px::Reconcile> {
        let t = self.reconcile.as_ref()?;
        let commit_id = self.op.commit_id()?.to_vec();
        (self.ended && uncertain_after_permit(f)).then(|| px::Reconcile {
            commit_id,
            fence_if_unpublished: true,
            bucket: t.bucket.clone(),
            key: t.key.clone(),
            generation: t.generation.clone(),
        })
    }

    /// Pilot multipart: ends a part's body as [`PutStream::finish`] does, with a `PermitPart`; the staged part's ETag
    /// (quoted, as storage stored it).
    pub(crate) async fn finish_part(
        mut self,
        peer: &ExecPeer,
        md5: [u8; 16],
        digest: ReceivedDigest,
        validated: u32,
    ) -> Result<Vec<u8>, ExecFail> {
        match self.finish_outcome(peer, md5, digest, validated).await? {
            px::outcome::Kind::PartStaged(s) => Ok(s.etag),
            _ => Err(internal("a part Completed that is not its staged part")),
        }
    }

    async fn finish_outcome(
        &mut self,
        peer: &ExecPeer,
        md5: [u8; 16],
        digest: ReceivedDigest,
        validated: u32,
    ) -> Result<px::outcome::Kind, ExecFail> {
        // SEAM-09 INV-TR-12: the permit covers what was posted, so the last window is confirmed sent before it
        let timer = crate::spans::Timer::start();
        let settled = self.settle().await;
        timer.end("exec.settle", settled.is_ok());
        settled?;
        // D36 (c): a body of k early windows or fewer ends before Accepted; the permit needs its commit ID
        if !self.accepted {
            self.take_accepted().await?;
        }
        let key = peer
            .permit_key
            .as_ref()
            .ok_or_else(|| fail(err::ERR_UNSUPPORTED, "storage sent no permit key at HELLO"))?;
        let commit_id = self
            .op
            .commit_id()
            .ok_or_else(|| internal("finish before Accepted"))?
            .to_vec();
        let permit = px::FinalValidationPermit {
            permit_id: random_vec(16)?,
            tenant: self.scope.tenant.clone(),
            namespace: self.scope.namespace.clone(),
            target: Some(px::PermitTarget {
                kind: Some(match &self.part {
                    None => px::permit_target::Kind::Put(px::PermitPut { commit_id }),
                    // pilot multipart: the commit, upload, part number and generation the worker matches its part to
                    Some(p) => px::permit_target::Kind::Part(px::PermitPart {
                        commit_id,
                        upload_id: p.upload_id.clone(),
                        part_number: p.part_number,
                        generation: p.generation.clone(),
                    }),
                }),
            }),
            exec: self.exec.clone(),
            actual_len: self.op.bytes(),
            // the validator's digest: SHA-256, or CRC-32C only from body_validator_crc32c (bit 18); storage holds the
            // alg to its dispatch's and matches it with its own
            digest: Some(match (digest.as_sha256(), digest.as_crc32c()) {
                (Some(sha256), _) => px::Digest {
                    alg: exec::DIGEST_SHA256,
                    value: sha256.to_vec(),
                },
                (None, Some(crc)) => px::Digest {
                    alg: exec::DIGEST_CRC32C,
                    value: crc.to_be_bytes().to_vec(),
                },
                (None, None) => return Err(internal("a received digest of neither form")),
            }),
            content_md5: md5.to_vec(),
            // the trailer checksum the validator matched (MAC-covered, §3.28): storage keeps it with a part
            checksums: self
                .checksum
                .iter()
                .map(|c| px::ChecksumValue {
                    algorithm: c.algorithm.as_bytes().to_vec(),
                    value: c.value().to_vec(),
                })
                .collect(),
            validated,
            // SEAM-08 INV-RPC-06: the issuer is the lb, the session peer storage verified at HELLO
            issuer: Some(proto::InstanceRef {
                instance_id: peer.own.id.as_bytes().to_vec(),
                generation: peer.own.generation.get(),
            }),
            auth: None,
        };
        let events = match self.op.finish_body(permit, key) {
            Ok(Step::Send(events)) => events,
            _ => return Err(internal("the permit could not be signed or bound")),
        };
        self.ended = true;
        let last = events.len().saturating_sub(1);
        // body phase to the end: the permit's sends and each frame up to `Completed` (storage's publication) have
        // BODY_IDLE each
        for (i, e) in events.into_iter().enumerate() {
            send(&self.stream, e, i == last, idle()).await?;
        }
        let timer = crate::spans::Timer::start();
        let completed = self.await_completed().await;
        timer.end("exec.completed", completed.is_ok());
        completed
    }

    /// After the permit: each frame up to storage's `Completed` (its write tail and publication), the outcome it names.
    async fn await_completed(&mut self) -> Result<px::outcome::Kind, ExecFail> {
        loop {
            let frame = recv_until(&mut self.stream, idle()).await?;
            self.held.slot.step();
            match frame {
                Inbound::Event { body, .. } => {
                    let e = event_of(&body)?;
                    self.on_event(&e)?;
                }
                Inbound::Response { body, .. } => {
                    let c = completed(&body, "the PUT")?;
                    return match self.op.on_completed(&c) {
                        Ok(Step::Done(kind)) => Ok(kind),
                        other => {
                            // as the GET's: the refusal names its rule or field, never a payload byte or secret
                            tracing::warn!(result = ?other, audit = c.audit.is_some(), "the PUT's Completed is refused");
                            Err(internal("a PUT Completed that is not its commit"))
                        }
                    };
                }
                Inbound::Cancel { .. } => {
                    // SEAM-08 INV-RPC-07: after the permit the outcome is storage's; never replayed
                    // SEAM-20 INV-ERR-13: an unknown outcome names what reconciles it, the Accepted CommitId
                    return Err(fail(
                        err::ERR_OUTCOME_UNKNOWN,
                        "storage cancelled the PUT after its permit",
                    )
                    .reconciled_by(self.op.commit_id()));
                }
            }
        }
    }
}

/// The deadline as a tokio instant.
fn until(d: Deadline) -> tokio::time::Instant {
    let now = Instant::now();
    let left = d.remaining(now).unwrap_or_default();
    tokio::time::Instant::from_std(now)
        .checked_add(left)
        .unwrap_or_else(tokio::time::Instant::now)
}

fn event(e: px::stream_event::Event) -> px::StreamEvent {
    px::StreamEvent { event: Some(e) }
}

/// The `StreamEvent` an EVENT carries, checked by SEAM-08's structural rules.
fn event_of(body: &[u8]) -> Result<px::stream_event::Event, ExecFail> {
    event_in(body, PLAN_WINDOW)
}

/// The `TransportPlan.window_size` of a dispatch: one slot of the session's bound pool (`slot_size`) for a relay plan,
/// else [`PLAN_WINDOW`]. It is also the bound of the plan's inline windows: storage serves a relay GET it declines
/// (`Accepted.served_inline`, its length outside the size band) inline in windows of the plan's size (`get_window`), so
/// a GET whose plan named 1 MiB slots gets 1 MiB inline windows; bounding those by [`PLAN_WINDOW`] refused every one of
/// them (every GET outside the band on an lb with the 1 MiB slot default failed, 9 November 2026).
fn plan_window(relay: bool, slot_size: Option<u32>) -> u32 {
    match (relay, slot_size) {
        (true, Some(size)) => size,
        _ => PLAN_WINDOW,
    }
}

/// [`event_of`] for a stream whose plan has `window` (a GET's: [`plan_window`]).
fn event_in(body: &[u8], window: u32) -> Result<px::stream_event::Event, ExecFail> {
    let e = px::StreamEvent::decode(body).map_err(|_| {
        fail(
            err::ERR_MALFORMED_MESSAGE,
            "an EVENT that is not a StreamEvent",
        )
    })?;
    exec::validate_event(&e, window).map_err(|why| shape_fail(&e, &why, window))?;
    e.event
        .ok_or_else(|| fail(err::ERR_MALFORMED_MESSAGE, "an empty StreamEvent"))
}

/// The refusal of an event outside its shape, logged with the rule and the event's shape (never its bytes): the first
/// [`SHAPE_LOGS`] of this process, so a peer that keeps breaking it cannot flood the log.
fn shape_fail(e: &px::StreamEvent, why: &exec::ExecError, window: u32) -> ExecFail {
    static LOGGED: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    if LOGGED.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < SHAPE_LOGS {
        use px::stream_event::Event;
        let (kind, len, bytes, offset) = match &e.event {
            Some(Event::WindowPosted(w)) => {
                ("WindowPosted", w.len, w.window.len(), w.logical_offset)
            }
            Some(Event::WindowGrant(g)) => ("WindowGrant", 0, g.grants.len(), 0),
            Some(Event::CompleteParts(c)) => ("CompleteParts", 0, c.parts.len(), 0),
            Some(_) => ("other", 0, 0, 0),
            None => ("none", 0, 0, 0),
        };
        tracing::warn!(err = ?why, kind, len, bytes, offset, window,
            "lb: a StreamEvent outside its shape is refused");
    }
    fail(
        err::ERR_MALFORMED_MESSAGE,
        "a StreamEvent outside its shape",
    )
}

/// How many [`shape_fail`] refusals one lb process logs.
const SHAPE_LOGS: u32 = 64;

/// (operator q44 R-E, the size band) Whether a GET's windows still come in its relay slots once storage's `Accepted`
/// arrived: a relay plan stays relayed unless storage announces it serves the GET inline (`served_inline`, its length
/// outside the band). An inline plan never has a relay to decline, so that announcement is refused.
fn relay_after_accepted(relay: bool, served_inline: bool) -> Result<bool, ExecFail> {
    match (relay, served_inline) {
        (relay, false) => Ok(relay),
        (true, true) => Ok(false),
        (false, true) => Err(internal(
            "storage declined a relay the GET's plan never asked for",
        )),
    }
}

/// Where a GET's lb half ends (operator q44 R-E; #42).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HalfEnd {
    /// An inline plan: the `Dispatch` closed it.
    Dispatch,
    /// A relay plan storage declined: no grant will ride it, so it ends at `Accepted`.
    Accepted,
    /// A relayed GET: it carries the regrants and ends at storage's StreamEnd.
    StreamEnd,
}

/// [`HalfEnd`] from whether the plan took relay slots and whether the GET is still relayed after `Accepted`
/// ([`relay_after_accepted`]).
fn half_end(plan_relay: bool, relay: bool) -> HalfEnd {
    match (plan_relay, relay) {
        (false, _) => HalfEnd::Dispatch,
        (true, false) => HalfEnd::Accepted,
        (true, true) => HalfEnd::StreamEnd,
    }
}

/// [`event_of`] on a relay GET (operator q44 R-E): a window names its slot (12 bytes), never carries bytes.
fn relay_event_of(body: &[u8], slot_size: u32) -> Result<px::stream_event::Event, ExecFail> {
    let e = px::StreamEvent::decode(body).map_err(|_| {
        fail(
            err::ERR_MALFORMED_MESSAGE,
            "an EVENT that is not a StreamEvent",
        )
    })?;
    exec::validate_relay_event(&e, slot_size).map_err(|_| {
        fail(
            err::ERR_MALFORMED_MESSAGE,
            "a relay StreamEvent outside its shape",
        )
    })?;
    e.event
        .ok_or_else(|| fail(err::ERR_MALFORMED_MESSAGE, "an empty StreamEvent"))
}

/// A `StreamEvent { window_posted }` body in storage's own layout, read without copying the window: the event's
/// fields (its `window` left empty) and where the window's bytes are in `body`. Only the layout a prost encoder writes is
/// taken: the oneof field 3 as the whole body, then `WindowPosted`'s fields 1-5 in ascending order, each at most once,
/// every one known, nothing after. Every such body has one decoding, and prost's decode of it gives the same fields and
/// window bytes (`a_borrowed_window_is_prosts_decode`). Anything else is `None` and goes through prost ([`event_of`]),
/// so an unusual but valid encoding is still read, and an invalid one still refused, exactly as before.
fn borrowed_window(body: &[u8]) -> Option<(px::WindowPosted, std::ops::Range<usize>)> {
    fn varint(b: &[u8], at: &mut usize) -> Option<u64> {
        let mut v = 0u64;
        for i in 0..10 {
            let byte = *b.get(*at)?;
            *at += 1;
            v |= u64::from(byte & 0x7F) << (7 * i);
            if byte & 0x80 == 0 {
                // the tenth byte carries bit 63 only
                return (i < 9 || byte <= 1).then_some(v);
            }
        }
        None
    }
    let u32_of = |v: u64| u32::try_from(v).ok();
    let mut at = 0usize;
    // StreamEvent.window_posted = 3, length-delimited, spanning the rest of the body
    if *body.first()? != (3 << 3 | 2) {
        return None;
    }
    at += 1;
    let len = usize::try_from(varint(body, &mut at)?).ok()?;
    if at.checked_add(len)? != body.len() {
        return None;
    }
    let mut w = px::WindowPosted::default();
    let mut window = at..at;
    let mut last = 0u8;
    while at < body.len() {
        let key = varint(body, &mut at)?;
        let (field, wire) = (u8::try_from(key >> 3).ok()?, key & 7);
        if field <= last || field > 5 || wire != if field == 4 { 2 } else { 0 } {
            return None;
        }
        last = field;
        let v = varint(body, &mut at)?;
        match field {
            1 => w.seq = u32_of(v)?,
            2 => w.logical_offset = v,
            3 => w.len = u32_of(v)?,
            4 => {
                let end = at.checked_add(usize::try_from(v).ok()?)?;
                if end > body.len() {
                    return None;
                }
                window = at..end;
                at = end;
            }
            _ => w.crc32c = u32_of(v)?,
        }
    }
    Some((w, window))
}

/// A GET window's inline bytes: exactly `len` of them, and on a cross-machine hop under their CRC-32C.
fn check_window(w: &px::WindowPosted, hop: Hop) -> Result<(), ExecFail> {
    check_window_bytes(w, &w.window, hop)
}

/// [`check_window`] for a window whose bytes are `bytes` (borrowed from the received frame, [`borrowed_window`]). The
/// length check always runs. Operator q44 R-D (7 November 2026 20:07): on the same-machine hop the lb does not
/// recompute the CRC-32C, which storage verified against the stored record before posting; a cross-machine hop keeps it.
fn check_window_bytes(w: &px::WindowPosted, bytes: &[u8], hop: Hop) -> Result<(), ExecFail> {
    if usize::try_from(w.len).ok() != Some(bytes.len()) {
        return Err(fail(
            err::ERR_MALFORMED_MESSAGE,
            "a GET window without its inline bytes",
        ));
    }
    if hop.verifies_window_crc() && Crc32c.crc32c(bytes) != w.crc32c {
        return Err(fail(
            err::ERR_MALFORMED_MESSAGE,
            "a GET window whose CRC-32C does not match",
        ));
    }
    Ok(())
}

/// A RESPONSE's status; a code this build does not know is the peer's protocol violation, never success.
fn wire_status(v: u32) -> RpcStatus {
    RpcStatus::from_wire(v).unwrap_or(RpcStatus::ProtocolViolation)
}

/// S1.16: the 16-byte CommitId of a terminal refusal `IO_COMMIT_AMBIGUOUS` carrying `ReconcileRef::Commit` (wire kind 1);
/// `None` for any other answer.
fn ambiguous_commit(body: &[u8]) -> Option<Vec<u8>> {
    let r = proto::ResponseEnvelope::decode(body).ok()?;
    let e = r.error.as_ref()?;
    let rr = e.reconcile.as_ref()?;
    (wire_status(r.status) != RpcStatus::Ok
        && ErrorCode::from_wire(e.code) == Some(nv_stx_errors::io::IO_COMMIT_AMBIGUOUS)
        && rr.kind == 1
        && rr.id.len() == 16)
        .then(|| rr.id.clone())
}

/// The terminal RESPONSE: `Completed`, or the peer's refusal.
fn completed(body: &[u8], what: &'static str) -> Result<px::Completed, ExecFail> {
    let r = proto::ResponseEnvelope::decode(body).map_err(|_| {
        fail(
            err::ERR_MALFORMED_MESSAGE,
            "a terminal RESPONSE that does not decode",
        )
    })?;
    // `Body` wipes itself on drop (a META answer may hold a secret), so `Completed` is cloned out, never moved
    match (wire_status(r.status), &r.body) {
        (RpcStatus::Ok, Some(proto::response_envelope::Body::Completed(c))) => Ok(c.clone()),
        (RpcStatus::Ok, _) => Err(fail(
            err::ERR_MALFORMED_MESSAGE,
            "an OK terminal RESPONSE without Completed",
        )),
        (status, _) => {
            tracing::debug!(what, status = ?status, "storage refused a relayed operation");
            Err(peer_fail(status, r.error, "storage refused the operation"))
        }
    }
}

/// The client-facing code of a peer refusal: its `ErrorStatus` code when it carries one, else the status's own.
///
/// A decline (`DeclinedOverload`, `DeclinedIneligible`) keeps the registered code storage carried with it (b1,
/// 7 November 2026: storage with no open pool declined every Dispatch `ERR_NOT_AVAILABLE`, and the lb answered
/// reserve exhaustion, hiding the cause). Only a decline that carries no code, or one the registry cannot classify,
/// falls back to `ERR_RESERVE_EXHAUSTED`.
fn peer_fail(
    status: RpcStatus,
    error: Option<proto::errors::ErrorStatus>,
    rule: &'static str,
) -> ExecFail {
    let declined = matches!(
        status,
        RpcStatus::DeclinedOverload | RpcStatus::DeclinedIneligible
    );
    let decoded = match error {
        Some(s) => {
            let len = s.encoded_len();
            decode_status(&s.into(), len, Call::Read)
        }
        None if declined => return fail(err::ERR_RESERVE_EXHAUSTED, rule),
        None => decode_missing(Call::Read),
    };
    // the decoded code is the wire code only when the registry classifies it, else a substitute
    if declined && ErrorCode::from_wire(decoded.wire_code) != Some(decoded.code) {
        return fail(err::ERR_RESERVE_EXHAUSTED, rule);
    }
    // SEAM-08 INV-RPC-27: (S4.32 S5) storage's retry hint is a relative duration, passed through as the S3 Retry-After
    ExecFail {
        retry_after_ms: decoded
            .retry_after
            .map(nv_stx_errors::RetryAfter::as_millis),
        ..fail(decoded.code, rule)
    }
}

async fn recv_until(stream: &mut Stream, until: tokio::time::Instant) -> Result<Inbound, ExecFail> {
    tokio::time::timeout_at(until, stream.recv())
        .await
        .map_err(|_| {
            fail(
                err::ERR_DEADLINE_EXCEEDED,
                "storage did not answer within the request's deadline or the body's idle bound",
            )
        })?
        .map_err(|_| {
            fail(
                err::ERR_TRANSPORT_LOST,
                "the storage session ended mid-operation",
            )
        })
}

/// Sends one event, waiting out a stream with no event credit left until `until`.
async fn send(
    stream: &Stream,
    e: px::StreamEvent,
    end: bool,
    until: tokio::time::Instant,
) -> Result<(), ExecFail> {
    send_body(stream, Zeroizing::new(e.encode_to_vec()), end, until).await
}

/// [`send`] of an event already encoded.
async fn send_body(
    stream: &Stream,
    body: impl Into<EventBody>,
    end: bool,
    until: tokio::time::Instant,
) -> Result<(), ExecFail> {
    let body = body.into();
    loop {
        match stream.send_event(body.clone(), end).await {
            Ok(()) => return Ok(()),
            Err(EventError::NoCredit) => {
                if tokio::time::Instant::now() >= until {
                    return Err(fail(
                        err::ERR_DEADLINE_EXCEEDED,
                        "storage returned no event credit in time",
                    ));
                }
                tokio::time::sleep(CREDIT_RETRY).await;
            }
            Err(e) => return Err(event_fail(e)),
        }
    }
}

/// Waits for the event `in_flight` names to be sent; one that went out without a credit is sent again, waiting for a
/// credit as [`send`] does.
async fn settle(
    stream: &Stream,
    in_flight: &mut Option<(EventSent, Zeroizing<Vec<u8>>)>,
) -> Result<(), ExecFail> {
    settle_with(stream, in_flight, false).await
}

/// [`settle`] for a declined GET's end of the lb's half (queued at `Accepted`): sent again, it keeps its END_STREAM.
async fn settle_end(
    stream: &Stream,
    closing: &mut Option<(EventSent, Zeroizing<Vec<u8>>)>,
) -> Result<(), ExecFail> {
    settle_with(stream, closing, true).await
}

async fn settle_with(
    stream: &Stream,
    queued: &mut Option<(EventSent, Zeroizing<Vec<u8>>)>,
    end: bool,
) -> Result<(), ExecFail> {
    let Some((sent, body)) = queued.take() else {
        return Ok(());
    };
    match sent.sent().await {
        Ok(()) => Ok(()),
        Err(EventError::NoCredit) => send_body(stream, body, end, idle()).await,
        Err(e) => Err(event_fail(e)),
    }
}

/// An event that was not sent and cannot be retried: the stream or the session is gone, or it was over the frame bound.
fn event_fail(e: EventError) -> ExecFail {
    match e {
        EventError::TooLarge => internal("an EVENT over max_frame_body"),
        EventError::NoCredit => internal("an EVENT refused for credit outside the credit wait"),
        EventError::NoStream | EventError::Lost => fail(
            err::ERR_TRANSPORT_LOST,
            "the PUT stream ended before its body",
        ),
    }
}

/// `n` bytes from the CSPRNG (permit IDs, the read release token), never all zero.
fn random_vec(n: usize) -> Result<Vec<u8>, ExecFail> {
    use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
    let mut v = vec![0u8; n];
    SystemRandom::new()
        .fill(&mut v)
        .map_err(|_| internal("the system CSPRNG"))?;
    if let Some(b) = v.first_mut() {
        *b |= 1;
    }
    Ok(v)
}

#[cfg(test)]
#[allow(clippy::expect_used, reason = "test harness")]
mod place_tests {
    use super::*;

    const OWN: [u8; 16] = [0x0A; 16];
    /// The node of every session not on the lb's own node.
    const OTHER: [u8; 16] = [0x0B; 16];
    const NS: [u8; 16] = [0x4E; 16];

    /// A member: its id and, when its storage worker is on the lb's own node, that node.
    type M = (u8, Option<[u8; 16]>);

    fn own(m: &M) -> Option<[u8; 16]> {
        m.1
    }

    /// A member's storage node: the own node, or [`OTHER`].
    fn node(m: &M) -> Option<[u8; 16]> {
        Some(m.1.unwrap_or(OTHER))
    }

    /// Two own-node sessions (ids 0, 1) on target 0 and two of another node (ids 2, 3) on target 1, with the locality
    /// preference on (the default is off).
    fn pool() -> ExecPool<M> {
        off_pool().with_put_local_preference(true)
    }

    /// [`pool`] with the preference off (the default): node a is [`OWN`] (ids 0, 1), node b is [`OTHER`] (ids 2, 3).
    fn off_pool() -> ExecPool<M> {
        ExecPool::with_targets(vec![
            (0, (0, Some(OWN))),
            (0, (1, Some(OWN))),
            (1, (2, None)),
            (1, (3, None)),
        ])
        .expect("pool")
    }

    /// The default is off.
    #[test]
    fn the_locality_preference_is_off_by_default() {
        assert!(!off_pool().put_local);
        assert!(pool().put_local);
    }

    /// S6.29-AIS-L1 option C, ALLOW: a PutObject prefers the least-loaded own-node session while one is idle or
    /// another node has none idle; DENY of the preference: one target, the preference off, or no live own-node session
    /// keep today's pick, each with its reason (off: a pair in neither cache is probed first, `OffProbed`).
    /// CT-RPC-40 (unit part): a session with no own node (unknown topology) is never scored as local (`RemoteNoLocal`).
    /// CT-TOP-28 and CT-RPC-20 (unit part, at node grain): with comparable cost a PutObject picks the own node
    /// (`Local`); with no live own-node session (the compute-only case) it routes remotely (`RemoteNoLocal`).
    #[test]
    fn a_put_prefers_the_own_node_and_says_why_when_it_does_not() {
        let p = pool();
        let now = Instant::now();
        let a = p.place_put(NS, own, node, now);
        assert_eq!(
            (a.reason, a.probe),
            (PutReason::Local, Some(OWN)),
            "an unknown own-node pair is probed"
        );
        assert!(a.picked.1.is_some(), "an own-node session");
        let b = p.place_put(NS, own, node, now);
        assert_eq!(b.reason, PutReason::Local);
        assert_ne!(a.picked.0, b.picked.0, "the least-loaded own-node session");
        drop((a, b));
        let off = off_pool();
        let o = off.place_put(NS, own, node, now);
        assert_eq!(
            (o.reason, o.probe),
            (PutReason::OffProbed, node(&o.picked)),
            "off: the pick's own node is probed"
        );
        let one = ExecPool::new(vec![(0_u8, Some(OWN))]).expect("pool");
        let s = one.place_put(NS, own, node, now);
        assert_eq!((s.reason, s.probe), (PutReason::SingleTarget, None));
        let none = ExecPool::with_targets(vec![(0, (0_u8, None)), (1, (1, None))])
            .expect("pool")
            .with_put_local_preference(true);
        let n = none.place_put(NS, own, node, now);
        assert_eq!((n.reason, n.probe), (PutReason::RemoteNoLocal, None));
        // a lost own-node place is not a live one
        let p = pool();
        assert!(p.mark_lost(0) && p.mark_lost(1));
        assert_eq!(
            p.place_put(NS, own, node, now).reason,
            PutReason::RemoteNoLocal
        );
    }

    /// Saturation: every own-node session busy while another node has an idle one sends the PUT to that node; with no
    /// idle session anywhere the own node keeps it.
    /// CT-TOP-28 and CT-RPC-20 (unit part, at node grain): the faster remote wins over a saturated own node.
    #[test]
    fn a_saturated_own_node_sends_the_put_to_an_idle_other_node() {
        let p = pool();
        let now = Instant::now();
        let held = (p.pick_target(0).expect("0"), p.pick_target(0).expect("1"));
        let s = p.place_put(NS, own, node, now);
        assert_eq!(s.reason, PutReason::RemoteSaturated);
        assert!(s.picked.1.is_none(), "another node's session");
        let t = p.place_put(NS, own, node, now);
        assert_eq!(
            t.reason,
            PutReason::RemoteSaturated,
            "one other-node session still idle"
        );
        let u = p.place_put(NS, own, node, now);
        assert_eq!(
            u.reason,
            PutReason::Local,
            "nothing idle anywhere: the own node"
        );
        drop((held, s, t, u));
    }

    /// The SEAM-08 owner's condition 3: a cached decline skips the local try for the namespace (and only it) until it
    /// lapses at 10 s or a session is re-established; the alternate is always another node's session.
    /// CT-RPC-40 (unit part): re-establishing a session (a new instance generation) drops the cached locality.
    #[test]
    fn a_cached_decline_skips_the_local_try_until_it_lapses_or_a_session_returns() {
        let p = pool();
        let now = Instant::now();
        p.note_ineligible(NS, OWN, now);
        let c = p.place_put(NS, own, node, now);
        assert_eq!(c.reason, PutReason::RemoteCachedIneligible);
        assert!(c.picked.1.is_none());
        drop(c);
        assert_eq!(
            p.place_put([0x4F; 16], own, node, now).reason,
            PutReason::Local
        );
        let later = now + place::INELIGIBLE_TTL;
        assert_eq!(p.place_put(NS, own, node, later).reason, PutReason::Local);
        p.note_ineligible(NS, OWN, now);
        assert!(p.replace(2, (2, None)));
        assert_eq!(
            p.place_put(NS, own, node, now).reason,
            PutReason::Local,
            "dropped on re-establishment"
        );
    }

    /// One placed PUT: the session id and route chosen (`None`: the overload).
    type Out = Option<(u8, Option<RouteTry>)>;

    /// Runs [`ExecPool::place_put_probed`] on `p` at `now`, a probe of node `n` answered `answer(n)`. Returns the
    /// outcome, the nodes probed in order and the counts.
    fn run(
        p: &ExecPool<M>,
        now: Instant,
        answer: impl Fn([u8; 16]) -> place::Probe,
    ) -> (Out, Vec<[u8; 16]>, place::Snapshot) {
        let counts = place::PlacementCounts::new();
        let mut probes = Vec::new();
        let out = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime")
            .block_on(
                p.place_put_probed(NS, own, node, now, &counts, async |m: &M| {
                    let n = node(m).expect("harness: a known node");
                    probes.push(n);
                    answer(n)
                }),
            )
            .map(|(picked, route)| (picked.0, route));
        (out, probes, counts.snapshot())
    }

    /// Runs [`ExecPool::place_put_probed`] on `p` with an own-node probe answering `probe`. Returns the session id and
    /// route chosen (`None`: the overload), how many probes ran and the counts.
    fn probed(p: &ExecPool<M>, probe: place::Probe) -> (Out, u32, place::Snapshot) {
        let (out, probes, s) = run(p, Instant::now(), |_| probe);
        assert!(
            probes.iter().all(|n| *n == OWN),
            "only an own-node session is probed"
        );
        (out, u32::try_from(probes.len()).expect("few"), s)
    }

    /// ALLOW: a granted probe keeps the PUT on its own node under the explicit LOCAL route (`route_attempt` 1,
    /// `SameRackPut`), counted `local`; a probe answered otherwise keeps it there as before (no route).
    #[test]
    fn a_granted_probe_keeps_the_put_local_at_route_attempt_1() {
        let (out, probes, s) = probed(&pool(), place::Probe::Granted);
        let (id, route) = out.expect("placed");
        assert!(id <= 1, "an own-node session");
        assert_eq!(
            route,
            Some(RouteTry {
                attempt: 1,
                reason: place::REASON_SAME_RACK_PUT,
                explicit: true,
            })
        );
        assert_eq!((probes, s.local, s.remote_declined), (1, 1, 0));
        let (out, _, _) = probed(&pool(), place::Probe::Other);
        assert_eq!(out.expect("placed").1, None);
    }

    /// The SEAM-08 owner's conditions 3 and 5: a probe declined ineligible runs exactly one alternate, on another node's
    /// session, at `route_attempt` 2 (`AlternateAfterDecline`, explicit, so a second decline is an overload in
    /// `begin_stream`, never a further worker); the (namespace, node) pair is cached, so the next PUT of the namespace is
    /// not probed again. With no other node there is no alternate: the overload.
    #[test]
    fn a_declined_probe_runs_exactly_one_alternate_at_route_attempt_2() {
        let p = pool();
        let (out, probes, s) = probed(&p, place::Probe::Ineligible);
        let (id, route) = out.expect("the alternate");
        assert!(id >= 2, "another node's session");
        assert_eq!(
            route,
            Some(RouteTry {
                attempt: 2,
                reason: place::REASON_ALTERNATE_AFTER_DECLINE,
                explicit: true,
            })
        );
        assert_eq!((probes, s.remote_declined, s.local), (1, 1, 0));
        // the cache hit skips the local try: no probe, another node, routed as before
        let (out, probes, s) = probed(&p, place::Probe::Ineligible);
        let (id, route) = out.expect("placed");
        assert!(id >= 2 && route.is_none());
        assert_eq!((probes, s.remote_cached_ineligible), (0, 1));
        let lone = ExecPool::with_targets(vec![(0, (0_u8, Some(OWN))), (1, (1, Some(OWN)))])
            .expect("pool");
        let (out, probes, _) = probed(&lone, place::Probe::Ineligible);
        assert!(out.is_none(), "no other node: the retryable overload");
        assert_eq!(probes, 1);
    }

    /// The other placements are never probed: the preference off with the pick's pair cached eligible (`off`, routed as
    /// before), and one target. (Off with a pair in neither cache is probed: the `off_` tests below.)
    /// CT-TOP-28 (unit part): the preference is soft; with it off, a PUT routes as before and nothing extra is asked.
    #[test]
    fn no_other_placement_is_probed() {
        let off = off_pool();
        let now = Instant::now();
        off.note_eligible(NS, OWN, now);
        off.note_eligible(NS, OTHER, now);
        let (out, probes, s) = run(&off, now, |_| place::Probe::Ineligible);
        assert_eq!((out.expect("placed").1, probes.len(), s.off), (None, 0, 1));
        let one = ExecPool::new(vec![(0_u8, Some(OWN))]).expect("pool");
        let (_, probes, s) = probed(&one, place::Probe::Ineligible);
        assert_eq!((probes, s.single_target), (0, 1));
    }

    /// S6.29-AIS-L1 option C, ALLOW (preference off, the namespace allocated on both nodes): the first PUT whose pick
    /// lands on a (namespace, node) pair probes it once, granted, and runs there under the explicit probed route
    /// (`route_attempt` 1, reason 1, explicit so the probe's grant is redeemed); every later PUT on that pair within
    /// 10 s is not probed and is routed as before (`off`); once the pairs lapse at 10 s the next PUT probes again.
    #[test]
    fn off_a_granted_pair_is_probed_once_then_cached_for_ten_seconds() {
        let p = off_pool();
        let t0 = Instant::now();
        let probed_route = Some(RouteTry {
            attempt: 1,
            reason: 1,
            explicit: true,
        });
        let mut seen: Vec<[u8; 16]> = Vec::new();
        let mut total = 0;
        for i in 0..16_u64 {
            let (out, probes, s) = run(&p, t0 + Duration::from_millis(i * 500), |_| {
                place::Probe::Granted
            });
            let (id, route) = out.expect("placed");
            let n = if id <= 1 { OWN } else { OTHER };
            if seen.contains(&n) {
                assert!(
                    probes.is_empty(),
                    "PUT {i}: a pair cached eligible is not probed"
                );
                assert_eq!((route, s.off), (None, 1), "PUT {i}");
            } else {
                assert_eq!(
                    probes,
                    vec![n],
                    "PUT {i}: the pair's first PUT probes it once"
                );
                assert_eq!((route, s.off_probed), (probed_route, 1), "PUT {i}");
                seen.push(n);
            }
            total += probes.len();
        }
        assert_eq!(seen.len(), 2, "both nodes took PUTs");
        assert_eq!(total, 2, "one probe per pair in 10 s");
        // the last pair was cached at 7.5 s at the latest: past 7.5 s + 10 s both have lapsed
        let later = t0 + Duration::from_millis(7_500) + place::PAIR_TTL;
        let (out, probes, s) = run(&p, later, |_| place::Probe::Granted);
        assert_eq!(probes.len(), 1, "a lapsed pair is probed again");
        assert_eq!((out.expect("placed").1, s.off_probed), (probed_route, 1));
    }

    /// S6.29-AIS-L1 option C, DENY (preference off, the namespace allocated only on node b, picks favouring node a:
    /// both of b's sessions busy): the first PUT probes a, which declines it ineligible, and runs exactly once on b at
    /// `route_attempt` 2 (`AlternateAfterDecline`, explicit, so a decline there is `begin_stream`'s retryable overload).
    /// Within 10 s no PUT picks or probes a again: b's own pair is probed once (granted), then cached; no PUT is routed
    /// to a.
    #[test]
    fn off_a_node_without_the_namespace_declines_once_and_is_passed_over_for_ten_seconds() {
        let p = off_pool();
        let t0 = Instant::now();
        let answer = |n: [u8; 16]| {
            if n == OTHER {
                place::Probe::Granted
            } else {
                place::Probe::Ineligible
            }
        };
        let busy_b = (p.pick_target(1).expect("2"), p.pick_target(1).expect("3"));
        let (out, probes, s) = run(&p, t0, answer);
        let (id, route) = out.expect("the alternate");
        assert!(id >= 2, "the alternate is on node b");
        assert_eq!(probes, vec![OWN], "a probed once");
        assert_eq!(
            route,
            Some(RouteTry {
                attempt: 2,
                reason: place::REASON_ALTERNATE_AFTER_DECLINE,
                explicit: true,
            })
        );
        assert_eq!((s.off_declined_alternate, s.off_probed), (1, 0));
        let mut probed_b = 0;
        for i in 1..20_u64 {
            let (out, probes, _) = run(&p, t0 + Duration::from_millis(i * 450), answer);
            let (id, _) = out.expect("placed");
            assert!(id >= 2, "PUT {i}: never node a's session");
            assert!(!probes.contains(&OWN), "PUT {i}: node a never probed again");
            probed_b += probes.len();
        }
        assert_eq!(probed_b, 1, "b's pair probed once, then cached eligible");
        drop(busy_b);
    }

    /// DENY (preference off): a declined probe whose only other node is cached ineligible has no alternate (`None`: the
    /// caller's retryable overload, never a further worker); the next PUT, every node now cached ineligible, goes to any
    /// session unprobed and routed as before (`off_all_ineligible`; its decline is the retryable 503).
    #[test]
    fn off_a_decline_with_every_other_node_declined_has_no_alternate() {
        let p = off_pool();
        let t0 = Instant::now();
        p.note_ineligible(NS, OTHER, t0);
        let (out, probes, s) = run(&p, t0, |_| place::Probe::Ineligible);
        assert!(out.is_none(), "no alternate: the retryable overload");
        assert_eq!((probes, s.off_declined_alternate), (vec![OWN], 1));
        let (out, probes, s) = run(&p, t0 + Duration::from_secs(1), |_| {
            place::Probe::Ineligible
        });
        assert_eq!(out.expect("any session").1, None);
        assert!(probes.is_empty());
        assert_eq!(s.off_all_ineligible, 1);
    }

    /// The preference on: a granted own-node probe caches the pair eligible, so the next local PUTs within 10 s skip the
    /// probe's round trip (counted `local`, routed as before); at 10 s the own node is probed again.
    #[test]
    fn on_an_eligible_own_node_is_not_probed_again_for_ten_seconds() {
        let p = pool();
        let t0 = Instant::now();
        let (out, probes, s) = run(&p, t0, |_| place::Probe::Granted);
        assert_eq!(
            (out.expect("placed").1, probes, s.local),
            (Some(RouteTry::LOCAL), vec![OWN], 1)
        );
        for i in 1..10_u64 {
            let (out, probes, s) = run(&p, t0 + Duration::from_millis(i * 900), |_| {
                place::Probe::Granted
            });
            let (id, route) = out.expect("placed");
            assert!(id <= 1, "PUT {i}: an own-node session");
            assert!(
                probes.is_empty(),
                "PUT {i}: the eligible pair skips the probe"
            );
            assert_eq!((route, s.local), (None, 1), "PUT {i}");
        }
        let (_, probes, _) = run(&p, t0 + place::PAIR_TTL, |_| place::Probe::Granted);
        assert_eq!(probes, vec![OWN], "lapsed: probed again");
    }
}

/// CT-RPC-40 (unit part, lb): locality by the sessions' topology generations.
#[cfg(test)]
#[allow(clippy::expect_used, reason = "test harness")]
mod topology_place_tests {
    use super::*;

    const OWN: [u8; 16] = [0x0A; 16];
    const OTHER: [u8; 16] = [0x0B; 16];
    const NS: [u8; 16] = [0x4E; 16];

    /// A member: its id, the lb's own node when its storage worker is there, and its session's topology generation.
    type M = (u8, Option<[u8; 16]>, Option<u64>);

    fn own(m: &M) -> Option<[u8; 16]> {
        m.1
    }

    fn node(m: &M) -> Option<[u8; 16]> {
        Some(m.1.unwrap_or(OTHER))
    }

    fn topology(m: &M) -> Option<u64> {
        m.2
    }

    /// Two own-node sessions (ids 0, 1) at topology `own_at` and two of another node (ids 2, 3) at `other_at`, with
    /// the locality preference on and locality judged by topology.
    fn pool(own_at: Option<u64>, other_at: Option<u64>) -> ExecPool<M> {
        ExecPool::with_targets(vec![
            (0, (0, Some(OWN), own_at)),
            (0, (1, Some(OWN), own_at)),
            (1, (2, None, other_at)),
            (1, (3, None, other_at)),
        ])
        .expect("pool")
        .with_put_local_preference(true)
        .with_topology(topology)
    }

    /// CT-RPC-40 (unit part): an own-node session whose topology generation is below the pool's current one, or
    /// unknown, is not scored local (`RemoteNoLocal`: placed as any session, its own node not probed); ALLOW: at the
    /// current one it is (`Local`).
    #[test]
    fn ct_rpc_40_a_session_off_the_current_topology_is_not_scored_local() {
        let now = Instant::now();
        for (own_at, why) in [(Some(1), "below the current"), (None, "unknown")] {
            let p = pool(own_at, Some(2));
            let s = p.place_put(NS, own, node, now);
            assert_eq!(
                (s.reason, s.probe),
                (PutReason::RemoteNoLocal, None),
                "{why}: not scored local, and no own-node probe"
            );
        }
        let p = pool(Some(2), Some(2));
        let s = p.place_put(NS, own, node, now);
        assert_eq!((s.reason, s.probe), (PutReason::Local, Some(OWN)));
        assert!(s.picked.1.is_some(), "an own-node session");
    }

    /// CT-RPC-40 (unit part): a session of a higher topology generation clears both locality caches and becomes the
    /// pool's current one, so the own-node sessions still at the old one are no longer local; the same or a lower
    /// generation clears nothing.
    #[test]
    fn ct_rpc_40_a_higher_topology_generation_clears_both_caches() {
        let now = Instant::now();
        let p = pool(Some(1), Some(1));
        p.note_ineligible(NS, OTHER, now);
        p.note_eligible(NS, OWN, now);
        assert!(!p.note_topology(1), "the current generation");
        assert_eq!((p.ineligible.len(), p.eligible.len()), (1, 1));
        assert!(p.note_topology(2), "a higher generation");
        assert_eq!((p.ineligible.len(), p.eligible.len()), (0, 0));
        p.note_ineligible(NS, OTHER, now);
        p.note_eligible(NS, OWN, now);
        assert!(!p.note_topology(1), "a lower generation");
        assert_eq!((p.ineligible.len(), p.eligible.len()), (1, 1));
        assert_eq!(
            p.place_put(NS, own, node, now).reason,
            PutReason::RemoteNoLocal,
            "the own node's sessions are at the old generation"
        );
        // a re-established session of a higher generation does the same through the pool
        let p = pool(Some(1), Some(1));
        assert!(p.replace(2, (2, None, Some(3))));
        assert_eq!(
            p.place_put(NS, own, node, now).reason,
            PutReason::RemoteNoLocal
        );
    }

    /// CT-RPC-40 (unit part): a `DM_STALE_GENERATION` answer clears both locality caches; another refusal (a decline,
    /// a stale capability) clears neither.
    #[test]
    fn ct_rpc_40_a_stale_generation_answer_clears_both_caches() {
        let now = Instant::now();
        let p = pool(Some(1), Some(1));
        p.note_ineligible(NS, OTHER, now);
        p.note_eligible(NS, OWN, now);
        for kept in [
            nv_stx_errors::rpc::RPC_DECLINED_INELIGIBLE,
            nv_stx_errors::auz::AUZ_STALE_GENERATION,
        ] {
            assert!(!p.note_answer(kept));
            assert_eq!((p.ineligible.len(), p.eligible.len()), (1, 1));
        }
        assert!(p.note_answer(nv_stx_errors::dm::DM_STALE_GENERATION));
        assert_eq!((p.ineligible.len(), p.eligible.len()), (0, 0));
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, reason = "test harness")]
mod slot_tests {
    use super::*;

    /// The tests' slot window, standing in for [`SLOT_IDLE`]; a holder steps every `STEP`, ten times a window.
    const WINDOW: Duration = Duration::from_millis(400);
    const STEP: Duration = Duration::from_millis(40);
    /// One operation's steps: as long as a whole window, so the last relays wait several windows.
    const STEPS: u32 = 10;

    /// XO (6 November 2026), the c64 slot-wait 504: six relays on a pool of two sessions (three per session, more than
    /// the slot count), each holding its slot for a window of steady steps. Every relay gets its slot, none fails with
    /// `ERR_DEADLINE_EXCEEDED`, though the last of each session waits two windows, longer than its head deadline (the
    /// old rule's 504). Each relay's head budget is whole again when it takes the slot.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn preserve_more_relays_than_slots_all_get_a_slot_while_the_holders_progress() {
        let pool = ExecPool::new(vec![ExecSlot::default(), ExecSlot::default()]).expect("pool");
        let head = Duration::from_millis(600);
        let mut relays = Vec::new();
        for _ in 0..6 {
            let pool = pool.clone();
            relays.push(tokio::spawn(async move {
                let picked = pool.pick();
                let entry = Instant::now();
                let deadline = Deadline::after(entry, head);
                let slot = picked.take(WINDOW, None).await?;
                let now = Instant::now();
                let waited = now.duration_since(entry);
                let left = past_slot_wait(deadline, entry, now)
                    .remaining(now)
                    .unwrap_or_default();
                for _ in 0..STEPS {
                    tokio::time::sleep(STEP).await;
                    slot.step();
                }
                Ok::<_, ExecFail>((waited, left))
            }));
        }
        let mut past_head = 0;
        for r in relays {
            let (waited, left) = r
                .await
                .expect("relay task")
                .expect("no 504 while the holders progress");
            assert!(
                left > head.saturating_sub(Duration::from_millis(50)),
                "the head budget excludes the slot wait: {left:?} left after waiting {waited:?}"
            );
            if waited > head {
                past_head += 1;
            }
        }
        assert!(
            past_head >= 2,
            "at least the last relay of each session waited past its head deadline ({past_head})"
        );
    }

    /// The bound half: a holder that makes no step and keeps the slot fails its waiter after one window with
    /// `ERR_DEADLINE_EXCEEDED`, never sooner and never an unbounded wait; once the holder drops, the slot is taken.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn deny_a_waiter_behind_a_stalled_holder_gets_deadline_exceeded_after_one_window() {
        let one = std::sync::Arc::new(ExecSlot::default());
        let held = one.take(WINDOW, None).await.expect("free slot");
        let start = Instant::now();
        let refused = one.take(WINDOW, None).await;
        let waited = start.elapsed();
        let e = refused
            .err()
            .expect("a stalled holder's waiter never gets the slot");
        assert_eq!(e.code, err::ERR_DEADLINE_EXCEEDED);
        assert!(
            waited >= WINDOW && waited < WINDOW.saturating_mul(2),
            "gave up after one window without progress: {waited:?}"
        );
        drop(held);
        let start = Instant::now();
        let _next = one.take(WINDOW, None).await.expect("the released slot");
        assert!(start.elapsed() < WINDOW, "a released slot is taken at once");
    }

    /// XO ruling (6 November 2026): a unary or bucket operation keeps its SEAM-20 §3.13 budget. With the session's slot
    /// held by a stream that keeps progressing (as a 1 GiB PUT would), a `SlotWait::Head` waiter answers
    /// `ERR_DEADLINE_EXCEEDED` at its head deadline, not after the stream; a stream waiter behind the same holder keeps
    /// waiting past that deadline.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn preserve_a_unary_op_answers_within_its_head_budget_while_the_slot_is_held() {
        let one = std::sync::Arc::new(ExecSlot::default());
        let held = one.take(WINDOW, None).await.expect("free slot");
        let holder = tokio::spawn(async move {
            for _ in 0..(3 * STEPS) {
                tokio::time::sleep(STEP).await;
                held.step();
            }
        });
        let head = Duration::from_millis(300);
        let start = Instant::now();
        let unary = one
            .take(WINDOW, Some(tokio::time::Instant::now() + head))
            .await;
        let waited = start.elapsed();
        let e = unary
            .err()
            .expect("a unary op never waits out a progressing stream");
        assert_eq!(e.code, err::ERR_DEADLINE_EXCEEDED);
        assert!(
            waited >= head && waited < WINDOW,
            "answered at its head deadline, within its budget: {waited:?}"
        );
        let start = Instant::now();
        let _stream = one
            .take(WINDOW, None)
            .await
            .expect("a stream waiter gets the slot once the holder is done");
        assert!(
            start.elapsed() > head,
            "the stream waiter waited past the unary op's head deadline"
        );
        holder.await.expect("holder");
    }

    /// The head budget left when the wait began is left when the slot is taken; an expired deadline stays expired.
    #[test]
    fn the_head_deadline_moves_past_the_slot_wait() {
        let entry = Instant::now();
        let now = entry + Duration::from_secs(50);
        let d = Deadline::after(entry, Duration::from_secs(30));
        assert_eq!(
            past_slot_wait(d, entry, now).remaining(now),
            Some(Duration::from_secs(30))
        );
        let gone = Deadline::after(entry, Duration::ZERO);
        assert!(past_slot_wait(gone, entry, now).expired(now));
    }
}

#[cfg(test)]
mod pool_tests {
    use super::{ExecPool, interleaved};

    /// D9-4c: concurrent relays go to different sessions, a freed session is picked next, and with one session both
    /// relays share it (they then queue on its one exec slot). The keys half, a token admitted only on the session
    /// whose key minted it, is storage's `exec::tests::a_pooled_sessions_token_is_admitted_only_on_its_own_session`;
    /// here the relay mints with `peer()` of the very member it sends on (`Pipeline::relay(&picked)`).
    #[test]
    fn concurrent_relays_take_different_sessions() {
        assert!(ExecPool::<u32>::new(Vec::new()).is_none());
        let pool = ExecPool::new(vec![10_u32, 11, 12]).unwrap();
        assert_eq!(pool.len(), 3);
        let a = pool.pick();
        let b = pool.pick();
        let c = pool.pick();
        let mut held = vec![*a, *b, *c];
        held.sort_unstable();
        assert_eq!(held, vec![10, 11, 12], "three in flight: one each");
        // the freed member is the least loaded, so the next relay takes it
        let freed = *b;
        drop(b);
        let d = pool.pick();
        assert_eq!(*d, freed);
        drop((a, c, d));
        let one = ExecPool::new(vec![7_u32]).unwrap();
        let x = one.pick();
        let y = one.pick();
        assert_eq!((*x, *y), (7, 7));
    }

    /// S6.29 s629r3i (XO 21 Nov ruling 1): with every load equal, consecutive picks rotate node by node. 27 sessions
    /// over 3 targets (grouped by target, as the lb builds them): the first 3 tied picks hit 3 distinct nodes and
    /// every 9 picks take 3 per node (s629r3i: 8 PUTs per lb all on target 0). Member indices are unchanged.
    #[test]
    fn s629r3i_tied_picks_rotate_across_targets() {
        let members: Vec<(usize, u32)> = (0..27_u32).map(|i| ((i / 9) as usize, i)).collect();
        let pool = ExecPool::with_targets(members).unwrap();
        assert_eq!(pool.targets(), 3);
        let target = |m: u32| m / 9;
        let picks: Vec<u32> = (0..9).map(|_| *pool.pick()).collect();
        let mut first3: Vec<u32> = picks.iter().take(3).map(|m| target(*m)).collect();
        first3.sort_unstable();
        assert_eq!(
            first3,
            vec![0, 1, 2],
            "first 3 tied picks on 3 distinct nodes: {picks:?}"
        );
        for t in 0..3 {
            assert_eq!(
                picks.iter().filter(|m| target(**m) == t).count(),
                3,
                "3 of 9 on node {t}: {picks:?}"
            );
        }
        assert_eq!(picks, vec![0, 9, 18, 1, 10, 19, 2, 11, 20]);
        assert!(pool.replace(9, 99), "place 9 is still the 10th member");
        assert_eq!(
            interleaved(&[0, 0, 0, 1]),
            vec![0, 3, 1, 2],
            "uneven targets: round-robin, then the rest"
        );
    }

    /// S6.29 s629r3i PRESERVE (D36 single-node numbers): a one-target pool's tied picks run in member order, as on
    /// main before the interleave (0, 1, 2, 0, ...), and its rotation order is the identity.
    #[test]
    fn s629r3i_single_target_pick_order_unchanged() {
        let pool = ExecPool::new(vec![10_u32, 11, 12]).unwrap();
        let picks: Vec<u32> = (0..7).map(|_| *pool.pick()).collect();
        assert_eq!(picks, vec![10, 11, 12, 10, 11, 12, 10]);
        assert_eq!(interleaved(&[0; 9]), (0..9).collect::<Vec<_>>());
        let one = ExecPool::new(vec![7_u32]).unwrap();
        assert_eq!((*one.pick(), *one.pick()), (7, 7));
    }

    /// A lost session's place takes its re-established successor, seen through every clone of the pool (the
    /// pipeline's); a relay already holding the old member keeps it until it is done. There is no place 3 of three.
    #[test]
    fn a_replaced_member_is_picked_through_every_clone() {
        let pool = ExecPool::new(vec![10_u32, 11, 12]).unwrap();
        let pipeline = pool.clone();
        let held = pipeline.pick();
        let was = *held;
        let i = [10, 11, 12].iter().position(|m| *m == was).unwrap();
        assert!(pool.replace(i, 20));
        assert!(!pool.replace(3, 99), "no place 3");
        assert_eq!(*held, was, "the relay in flight keeps its member");
        drop(held);
        let picks: Vec<_> = (0..3).map(|_| pipeline.pick()).collect();
        let mut now: Vec<u32> = picks.iter().map(|p| **p).collect();
        now.sort_unstable();
        let mut want = vec![10_u32, 11, 12];
        want[i] = 20;
        want.sort_unstable();
        assert_eq!(
            now, want,
            "three picks in flight: one per place, the new member in the lost one's place"
        );
    }

    /// #830 review MED-2: with one of three places lost, requests in the gap are served by the two live places, even
    /// when the lost one has the fewest relays in flight; once replaced it is picked again. With every place lost a
    /// pick still returns one (its relay fails: the 503 the request then deserves).
    #[test]
    fn a_lost_place_is_passed_over_until_replaced() {
        let pool = ExecPool::new(vec![10_u32, 11, 12]).unwrap();
        let pipeline = pool.clone();
        assert!(pool.mark_lost(1));
        assert!(!pool.mark_lost(3), "no place 3");
        // one at a time (each dropped): the lost place is idle, yet never chosen
        for _ in 0..9 {
            assert_ne!(*pipeline.pick(), 11, "the lost place is passed over");
        }
        // concurrently: the live places share the load
        let held: Vec<_> = (0..4).map(|_| pipeline.pick()).collect();
        assert!(held.iter().all(|p| **p != 11));
        drop(held);
        assert!(pool.replace(1, 21));
        let picks: Vec<_> = (0..3).map(|_| pipeline.pick()).collect();
        let mut now: Vec<u32> = picks.iter().map(|p| **p).collect();
        now.sort_unstable();
        assert_eq!(
            now,
            vec![10, 12, 21],
            "the replaced place takes relays again"
        );
        drop(picks);
        for i in 0..3 {
            assert!(pool.mark_lost(i));
        }
        assert!(
            [10, 21, 12].contains(&*pipeline.pick()),
            "every place lost: one is still picked"
        );
    }

    /// E4b (multi-node bed): members tagged by target. ALLOW: a pick by target or by member takes only an eligible
    /// place, least-loaded among them, and a plain pick spans every target. DENY: no eligible place is `None` (the
    /// relay's 503), never another node's session; a lost eligible place is still the answer when it is the only one
    /// (its relay fails), never a live place of another target.
    #[test]
    fn e4b_a_pick_by_target_or_holder_never_takes_another_nodes_session() {
        let pool = ExecPool::with_targets(vec![(0, 10_u32), (0, 11), (1, 20), (1, 21)]).unwrap();
        assert_eq!(pool.targets(), 2);
        assert_eq!(ExecPool::new(vec![1_u32, 2]).unwrap().targets(), 1);
        let held: Vec<_> = (0..2).map(|_| pool.pick_target(1).unwrap()).collect();
        let mut on1: Vec<u32> = held.iter().map(|p| **p).collect();
        on1.sort_unstable();
        assert_eq!(on1, vec![20, 21], "least-loaded within target 1 only");
        drop(held);
        assert!(pool.pick_target(2).is_none(), "no place on target 2");
        for _ in 0..6 {
            assert_eq!(*pool.pick_where(|m| *m == 11).unwrap(), 11);
        }
        assert!(pool.pick_where(|m| *m == 99).is_none(), "no holder: None");
        let all: Vec<_> = (0..4).map(|_| pool.pick()).collect();
        let mut any: Vec<u32> = all.iter().map(|p| **p).collect();
        any.sort_unstable();
        assert_eq!(any, vec![10, 11, 20, 21], "a PUT spans every target");
        drop(all);
        assert!(pool.mark_lost(2));
        assert!(pool.mark_lost(3));
        assert!(
            [20, 21].contains(&*pool.pick_target(1).unwrap()),
            "target 1 all lost: still its own place, never target 0's"
        );
        assert!(
            [10, 11].contains(&*pool.pick()),
            "a plain pick skips the lost places"
        );
    }

    /// E4b-1 review H1/H2. ALLOW: a plan with no candidate (inline, empty, multi-page) is read on any session, never a
    /// 503; a named holder on its own place. DENY: a holder no place is gives `None` (503). A multipart write (a part
    /// copy's included) goes to target 0 whichever node held the source; a single-target pool keeps its session.
    #[test]
    fn e4b_no_candidate_reads_anywhere_and_a_part_copy_writes_on_target_zero() {
        let pool = ExecPool::with_targets(vec![(0, 10_u32), (1, 20)]).unwrap();
        let is = |m: &u32, w: &u32| m == w;
        let held: Vec<_> = (0..2)
            .map(|_| {
                pool.pick_for_holder(None, is)
                    .expect("no candidate: any session")
            })
            .collect();
        let mut any: Vec<u32> = held.iter().map(|p| **p).collect();
        any.sort_unstable();
        assert_eq!(any, vec![10, 20], "spread over both targets");
        drop(held);
        for _ in 0..4 {
            assert_eq!(*pool.pick_for_holder(Some(20), is).unwrap(), 20);
        }
        assert!(
            pool.pick_for_holder(Some(99), is).is_none(),
            "unknown holder: 503"
        );
        for _ in 0..4 {
            let _source = pool.pick_for_holder(Some(20), is).unwrap();
            assert_eq!(
                *pool.pick_upload_writer().unwrap().ok().unwrap(),
                10,
                "the part is staged on target 0"
            );
        }
        let one = ExecPool::new(vec![7_u32]).unwrap();
        assert!(
            one.pick_upload_writer().is_none(),
            "one target: the reading session writes"
        );
    }

    /// D503: node 1's places marked suspect (a session of node 1 ended; these still run) are passed over while node 0
    /// has a live place; among node 1's own places, with all of them lost, a running (suspect) one is chosen before an
    /// ended one, even when the ended one is idle; `mark_live` makes a suspect place live again and never an ended one;
    /// `pick_live` never returns a lost place, and `places_where` counts live and all.
    #[test]
    fn d503_suspect_places_are_passed_over_and_an_ended_place_is_the_last_choice() {
        let pool = ExecPool::with_targets(vec![(0, 10_u32), (1, 20), (1, 21)]).unwrap();
        assert!(pool.mark_lost(1));
        assert!(pool.mark_suspect(2));
        assert!(!pool.mark_suspect(3), "no place 3");
        for _ in 0..6 {
            assert_eq!(*pool.pick(), 10, "node 0's live place only");
        }
        // node 1 only (a holder pick): the running suspect place, never the idle ended one
        let held: Vec<_> = (0..3)
            .map(|_| pool.pick_where(|m| *m >= 20).unwrap())
            .collect();
        assert!(
            held.iter().all(|p| **p == 21),
            "the ended place is the last choice"
        );
        drop(held);
        assert_eq!(pool.places_where(|m| *m >= 20), (0, 2));
        assert!(
            pool.pick_live(|m| *m >= 20).is_none(),
            "no live place of node 1"
        );
        // node 1 formed a session again
        assert!(pool.mark_live(2));
        assert!(
            !pool.mark_live(1),
            "an ended place waits for its replacement"
        );
        assert_eq!(pool.places_where(|m| *m >= 20), (1, 2));
        assert_eq!(*pool.pick_live(|m| *m >= 20).unwrap(), 21);
        // every place of node 1 ended: one of them is still the holder pick (its relay fails: the 503)
        assert!(pool.mark_lost(2));
        assert!([20, 21].contains(&*pool.pick_where(|m| *m >= 20).unwrap()));
        assert!(pool.replace(1, 22));
        assert_eq!(pool.places_where(|m| *m >= 20), (1, 2));
    }
}

/// S6.23 M5a: the pool routed by the ClusterMembership view (nv-stx's conditions C1-C3), over the functions
/// `Pipeline::route` calls: `pick_put`'s `place_put` (a PutObject), `pick_create` (CreateMultipartUpload),
/// `pick_upload_step` (an existing upload's UploadPart / Complete / Abort), `pick_where` (a GET's holder, `pick_holder`)
/// and `pick` (everything else).
#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test harness")]
mod membership_pool_tests {
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use std::time::Instant;

    use nv_stx_metadata::records::cluster_membership::{ClusterMembership, Member, MemberState};

    use super::ExecPool;
    use crate::membership::MembershipView;

    /// Places 10, 11 are node 1 on target 0; places 20, 21 are node 2 on target 1.
    fn node(m: &u32) -> [u8; 16] {
        [u8::try_from(*m / 10).unwrap_or(u8::MAX); 16]
    }

    fn pool(view: &Arc<MembershipView>) -> ExecPool<u32> {
        ExecPool::with_targets(vec![(0, 10_u32), (0, 11), (1, 20), (1, 21)])
            .unwrap()
            .with_membership(Some(Arc::clone(view)), node)
    }

    fn apply(view: &MembershipView, members: &[(u8, MemberState, u64)]) {
        let members = members
            .iter()
            .map(|(n, state, generation)| Member {
                node: vec![*n; 16],
                state: *state as i32,
                instance_generation: *generation,
                protocol: 1,
                windowless_acks: false,
                pending_buckets: Vec::new(),
                pending_all: false,
                fenced_at_generation: if *state == MemberState::Fenced {
                    *generation
                } else {
                    0
                },
            })
            .collect();
        view.apply(
            Ok(Some(ClusterMembership {
                cluster_epoch: 1,
                protocol_floor: 1,
                created_on_empty: false,
                members,
            })),
            Instant::now(),
        );
    }

    /// The places four concurrent PutObjects are placed on (each held while the next is placed).
    fn puts(p: &ExecPool<u32>) -> BTreeSet<u32> {
        let held: Vec<_> = (0..4)
            .map(|_| {
                p.place_put([7; 16], |_| None, |m| Some(node(m)), Instant::now())
                    .picked
            })
            .collect();
        held.iter().map(|h| **h).collect()
    }

    /// C1: a record that does not exist routes PUT and GET to every configured target, as before.
    #[test]
    fn s623_m5a_c1_an_absent_record_routes_put_and_get_to_every_target() {
        let view = Arc::new(MembershipView::default());
        view.apply(Ok(None), Instant::now());
        let p = pool(&view);
        assert!(p.any_writable());
        assert_eq!(puts(&p), BTreeSet::from([10, 11, 20, 21]));
        assert!(
            [20, 21].contains(&*p.pick_where(|m| *m >= 20).unwrap()),
            "GET on node 2"
        );
        assert!(
            [10, 11].contains(&*p.pick_where(|m| *m < 20).unwrap()),
            "GET on node 1"
        );
        assert!([10, 11].contains(&*p.pick_create().unwrap()));
    }

    /// Active-only PUT routing; C2: Draining takes no new PutObject or CreateMultipartUpload, but an upload created
    /// before it keeps its steps on its node, and its GETs still route.
    #[test]
    fn s623_m5a_c2_draining_takes_no_new_writes_but_its_upload_completes_and_gets_route() {
        let view = Arc::new(MembershipView::default());
        let p = pool(&view);
        apply(
            &view,
            &[(1, MemberState::Active, 1), (2, MemberState::Draining, 1)],
        );
        assert_eq!(
            puts(&p),
            BTreeSet::from([10, 11]),
            "PUTs on the Active node only"
        );
        assert!(
            [20, 21].contains(&*p.pick_where(|m| *m >= 20).unwrap()),
            "GET on the Draining node"
        );
        // an upload created on target 0 (node 1) while it is Active ...
        let created = *p.pick_create().unwrap();
        assert!([10, 11].contains(&created));
        // ... then node 1 drains: a new upload is refused (none takes it on target 0), the existing upload's steps
        // (UploadPart, Complete, Abort: `pick_target(0)`) and its GETs still reach node 1, and PUTs go to node 2
        apply(
            &view,
            &[(1, MemberState::Draining, 1), (2, MemberState::Active, 1)],
        );
        assert!(
            p.pick_create().is_none(),
            "no new upload on a Draining node"
        );
        assert!(
            [10, 11].contains(&*p.pick_target(0).unwrap()),
            "the upload completes"
        );
        assert!(
            [10, 11].contains(&*p.pick_where(|m| *m < 20).unwrap()),
            "GET still routes"
        );
        assert_eq!(puts(&p), BTreeSet::from([20, 21]));
        // every node Draining: no new PUT anywhere (pick_put refuses 503), reads still route
        apply(
            &view,
            &[(1, MemberState::Draining, 1), (2, MemberState::Draining, 1)],
        );
        assert!(!p.any_writable());
        assert!([10, 11, 20, 21].contains(&*p.pick()));
    }

    /// C3: a Fenced node's sessions are not routed (a GET naming it as holder finds none: the caller's 503), a stale map
    /// does not revive them, a new instance generation does; a node the record does not name is not routed; with no
    /// routed place `pick` still returns (its session then refuses to send) instead of spinning.
    #[test]
    fn s623_m5a_c3_fenced_and_unknown_nodes_are_not_routed_until_a_new_generation() {
        let view = Arc::new(MembershipView::default());
        let p = pool(&view);
        apply(
            &view,
            &[(1, MemberState::Active, 4), (2, MemberState::Fenced, 4)],
        );
        for _ in 0..8 {
            assert!([10, 11].contains(&*p.pick()), "never the fenced node");
        }
        assert!(
            p.pick_where(|m| *m >= 20).is_none(),
            "a fenced holder is never chosen"
        );
        assert_eq!(puts(&p), BTreeSet::from([10, 11]));
        apply(
            &view,
            &[(1, MemberState::Active, 4), (2, MemberState::Active, 4)],
        );
        assert!(
            p.pick_where(|m| *m >= 20).is_none(),
            "a stale map revives nothing"
        );
        apply(
            &view,
            &[(1, MemberState::Active, 4), (2, MemberState::Active, 5)],
        );
        assert!(
            p.pick_where(|m| *m >= 20).is_some(),
            "the new instance is routed"
        );
        // node 2 is not in the record
        apply(&view, &[(1, MemberState::Active, 4)]);
        assert!(
            p.pick_where(|m| *m >= 20).is_none(),
            "an unknown node is not routed"
        );
        // no node is in the record: nothing is routed, nothing writable, and pick still answers (no spin)
        apply(&view, &[(3, MemberState::Active, 1)]);
        assert!(!p.any_writable());
        assert!(p.pick_create().is_none());
        assert!([10, 11, 20, 21].contains(&*p.pick()));
    }

    /// S6.23 L1, the XO's ruling Q1: a product lb's pool. DENY: a Fenced node gets no request (no pick, no PUT, a GET
    /// naming it as holder finds none: the caller's 503), while a GET held on the live node is picked there; a Draining
    /// node takes no new PutObject or CreateMultipartUpload. ALLOW: a Declared-seeded node and a node the record does
    /// not name take PUTs and GETs, as before the product lb read the record.
    #[test]
    fn s623_l1_a_product_pool_skips_only_fenced_nodes_and_drains_draining_ones() {
        let view = Arc::new(MembershipView::product());
        let p = pool(&view);
        apply(
            &view,
            &[(1, MemberState::Active, 4), (2, MemberState::Fenced, 4)],
        );
        for _ in 0..8 {
            assert!([10, 11].contains(&*p.pick()), "never the fenced node");
        }
        assert!(
            p.pick_where(|m| *m >= 20).is_none(),
            "a GET held on the fenced node finds no session"
        );
        assert!(
            [10, 11].contains(&*p.pick_where(|m| *m < 20).unwrap()),
            "a GET held on the live node is picked there"
        );
        assert_eq!(puts(&p), BTreeSet::from([10, 11]), "PUTs on the live node");
        // node 1 drains; node 2's next instance (generation 5) is Active
        apply(
            &view,
            &[(1, MemberState::Draining, 4), (2, MemberState::Active, 5)],
        );
        assert_eq!(
            puts(&p),
            BTreeSet::from([20, 21]),
            "no new PUT on the Draining node"
        );
        assert!(
            p.pick_create().is_none(),
            "no new upload on the Draining node"
        );
        assert!(
            [10, 11].contains(&*p.pick_where(|m| *m < 20).unwrap()),
            "a GET still reaches the Draining node"
        );
        // ALLOW (a fresh view: a node once Fenced stays barred until its entry shows a higher generation, C3): node 1
        // Declared-seeded, node 2 not in the record: every target, PUT and GET, as before
        let view = Arc::new(MembershipView::product());
        let p = pool(&view);
        apply(
            &view,
            &[
                (1, MemberState::DeclaredSeeded, 0),
                (3, MemberState::Active, 1),
            ],
        );
        assert!(p.any_writable());
        assert_eq!(puts(&p), BTreeSet::from([10, 11, 20, 21]));
        assert!([10, 11].contains(&*p.pick_create().unwrap()));
        assert!([20, 21].contains(&*p.pick_where(|m| *m >= 20).unwrap()));
        assert!([10, 11].contains(&*p.pick_where(|m| *m < 20).unwrap()));
    }

    /// The code of a pick's refusal (`None`: it picked a place).
    fn refused<P>(r: Result<P, super::ExecFail>) -> Option<nv_stx_errors::ErrorCode> {
        r.err().map(|e| e.code)
    }

    /// H1 (lb owner MED-2): an existing upload's steps (UploadPart, UploadPartCopy, Complete, Abort: `pick_upload_step`
    /// and `pick_upload_writer`) stay on target 0's node, Joining or Draining included; when the membership routes
    /// nothing there (Fenced, not in the record) they get the retryable 503, never node 2's session.
    #[test]
    fn s623_m5a_h1_an_existing_uploads_steps_are_never_repicked_onto_another_node() {
        let view = Arc::new(MembershipView::default());
        let p = pool(&view);
        for state in [MemberState::Joining, MemberState::Draining] {
            apply(&view, &[(1, state, 1), (2, MemberState::Active, 1)]);
            assert!(
                [10, 11].contains(&*p.pick_upload_step().ok().unwrap()),
                "{state:?}"
            );
            assert!([10, 11].contains(&*p.pick_upload_writer().unwrap().ok().unwrap()));
        }
        // DENY: node 1 not in the record, then Fenced: 503 DEP_NOT_READY, never node 2
        apply(&view, &[(2, MemberState::Active, 1)]);
        assert_eq!(
            refused(p.pick_upload_step()),
            Some(nv_stx_errors::dep::DEP_NOT_READY),
            "unlisted"
        );
        apply(
            &view,
            &[(1, MemberState::Fenced, 1), (2, MemberState::Active, 1)],
        );
        for _ in 0..4 {
            assert_eq!(
                refused(p.pick_upload_step()),
                Some(nv_stx_errors::dep::DEP_NOT_READY),
                "fenced"
            );
            assert_eq!(
                refused(p.pick_upload_writer().unwrap()),
                Some(nv_stx_errors::dep::DEP_NOT_READY)
            );
        }
        // PRESERVE: with no place on target 0 any session serves (as before), and with no membership target 0's
        let t1 = ExecPool::with_targets(vec![(1, 20_u32), (1, 21)])
            .unwrap()
            .with_membership(Some(Arc::clone(&view)), node);
        assert!([20, 21].contains(&*t1.pick_upload_step().ok().unwrap()));
        let plain = ExecPool::with_targets(vec![(0, 10_u32), (1, 20)]).unwrap();
        assert_eq!(*plain.pick_upload_step().ok().unwrap(), 10);
    }

    /// S6.29 s629r3h: the first-placement log names why a PutObject passes over a member: a Joining node while an
    /// Active one is live, a node the bed record does not hold (routes nothing), a pair cached ineligible; the
    /// candidates say `none` and are exactly where the PUTs go.
    #[test]
    fn s629r3h_put_pass_over_reasons() {
        let ns = [7; 16];
        let now = Instant::now();
        let some = |m: &u32| Some(node(m));
        let view = Arc::new(MembershipView::default());
        let p = pool(&view);
        apply(
            &view,
            &[(1, MemberState::Active, 1), (2, MemberState::Joining, 1)],
        );
        let tier = "tier: Joining while a live place is Active";
        assert_eq!(
            p.put_pass_overs(some, ns, now),
            ["none", "none", tier, tier]
        );
        assert_eq!(puts(&p), BTreeSet::from([10, 11]));
        // a bed record that holds only node 1: node 2 routes nothing
        let view = Arc::new(MembershipView::default());
        let p = pool(&view);
        apply(&view, &[(1, MemberState::Active, 1)]);
        let none = "route takes no new write";
        assert_eq!(
            p.put_pass_overs(some, ns, now),
            ["none", "none", none, none]
        );
        assert_eq!(puts(&p), BTreeSet::from([10, 11]));
        // both Active: every member a candidate, PUTs on both nodes; node 2 cached ineligible is passed over
        let view = Arc::new(MembershipView::default());
        let p = pool(&view);
        apply(
            &view,
            &[(1, MemberState::Active, 1), (2, MemberState::Active, 1)],
        );
        assert_eq!(p.put_pass_overs(some, ns, now), ["none"; 4]);
        assert_eq!(puts(&p), BTreeSet::from([10, 11, 20, 21]));
        p.note_ineligible(ns, node(&20), now);
        let inel = "pair cached ineligible";
        assert_eq!(
            p.put_pass_overs(some, ns, now),
            ["none", "none", inel, inel]
        );
    }

    /// Item 3 + the lb owner's "prefer Active" (a): with one Active and one Joining node every new PutObject (both
    /// placement rules), CopyObject destination and read pick goes to the Active node; a CreateMultipartUpload stays on
    /// target 0 (its later steps follow it there), so it goes to target 0's node at either tier.
    #[test]
    fn s623_m5a_joining_is_routed_but_an_active_node_is_preferred() {
        let view = Arc::new(MembershipView::default());
        let p = pool(&view);
        apply(
            &view,
            &[(1, MemberState::Active, 1), (2, MemberState::Joining, 1)],
        );
        assert_eq!(
            puts(&p),
            BTreeSet::from([10, 11]),
            "PUTs on the Active node"
        );
        assert!([10, 11].contains(&*p.pick_create().unwrap()));
        for _ in 0..4 {
            assert!([10, 11].contains(&*p.pick()), "reads prefer Active");
        }
        assert!(
            p.pick_copy_writer(&20)
                .ok()
                .unwrap()
                .is_some_and(|w| [10, 11].contains(&*w))
        );
        assert!(
            p.pick_copy_writer(&10).ok().unwrap().is_none(),
            "read session kept"
        );
        // the rack-local preference too: own node 2 is Joining, so the PUT goes to Active node 1
        let local = pool(&view).with_put_local_preference(true);
        let own = |m: &u32| (*m >= 20).then(|| node(m));
        for _ in 0..4 {
            let placed = local.place_put([7; 16], own, |m| Some(node(m)), Instant::now());
            assert!([10, 11].contains(&*placed.picked));
        }
        // a Joining holder is still a GET's holder
        assert!([20, 21].contains(&*p.pick_where(|m| *m >= 20).unwrap()));
        // the other way round: target 0's node Joining, PUTs on Active node 2, a new upload on node 1 (Joining tier)
        apply(
            &view,
            &[(1, MemberState::Joining, 1), (2, MemberState::Active, 1)],
        );
        assert_eq!(puts(&p), BTreeSet::from([20, 21]));
        assert!([10, 11].contains(&*p.pick_create().unwrap()));
    }

    /// The lb owner's (b), the restart case: with only Joining nodes a new PutObject is routed to a Joining node (no
    /// lb-made 503) and its dispatch is sent, so the Joining storage's own M4 answer is what the client gets; a Fenced
    /// node's dispatch is refused here, a Reconcile still goes.
    #[test]
    fn s623_m5a_only_joining_nodes_take_a_new_put_and_storage_answers_it() {
        use nv_stx_rpc::exec::method;
        let view = Arc::new(MembershipView::default());
        let p = pool(&view);
        apply(
            &view,
            &[(1, MemberState::Joining, 1), (2, MemberState::Joining, 1)],
        );
        assert!(p.any_writable());
        assert_eq!(puts(&p), BTreeSet::from([10, 11, 20, 21]));
        assert!(p.pick_copy_writer(&20).ok().unwrap().is_none());
        for m in [method::RESERVE_CREDITS, method::DISPATCH] {
            assert!(
                super::unrouted_send(Some(&view), &[1; 16], m).is_none(),
                "sent"
            );
        }
        apply(
            &view,
            &[(1, MemberState::Joining, 1), (2, MemberState::Fenced, 1)],
        );
        assert_eq!(
            super::unrouted_send(Some(&view), &[2; 16], method::DISPATCH).map(|e| e.code),
            Some(nv_stx_errors::dep::DEP_NOT_READY)
        );
        assert!(super::unrouted_send(Some(&view), &[2; 16], method::RECONCILE).is_none());
        assert!(super::unrouted_send(None, &[2; 16], method::DISPATCH).is_none());
    }

    /// Item 4 (nv-stx): a CopyObject is a new write. Read on a Draining node, its destination is written on an Active
    /// node's session; with every node Draining it is the retryable 503 a PutObject gets; an UploadPartCopy of an
    /// existing upload still goes to the upload's (Draining) node.
    #[test]
    fn s623_m5a_copy_object_is_a_new_write_and_upload_part_copy_follows_its_upload() {
        let view = Arc::new(MembershipView::default());
        let p = pool(&view);
        apply(
            &view,
            &[(1, MemberState::Draining, 1), (2, MemberState::Active, 1)],
        );
        assert!(
            p.pick_copy_writer(&10)
                .ok()
                .unwrap()
                .is_some_and(|w| [20, 21].contains(&*w))
        );
        assert!(p.pick_copy_writer(&20).ok().unwrap().is_none());
        assert!([10, 11].contains(&*p.pick_upload_writer().unwrap().ok().unwrap()));
        apply(
            &view,
            &[(1, MemberState::Draining, 1), (2, MemberState::Draining, 1)],
        );
        assert_eq!(
            refused(p.pick_copy_writer(&10)),
            Some(nv_stx_errors::dep::DEP_NOT_READY)
        );
        assert!([10, 11].contains(&*p.pick_upload_writer().unwrap().ok().unwrap()));
        // PRESERVE: no membership, the read session writes
        let plain = ExecPool::with_targets(vec![(0, 10_u32), (1, 20)]).unwrap();
        assert!(plain.pick_copy_writer(&10).ok().unwrap().is_none());
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, reason = "test harness")]
mod get_out_tests {
    use std::pin::Pin;
    use std::sync::{Arc, Mutex as StdMutex};
    use std::task::{Context, Poll};

    use super::*;

    /// A client connection the test reads back while the writer holds it.
    #[derive(Clone, Default)]
    struct Tap(Arc<StdMutex<Vec<u8>>>);

    impl Tap {
        fn seen(&self) -> Vec<u8> {
            self.0.lock().expect("tap").clone()
        }
    }

    impl AsyncWrite for Tap {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.0.lock().expect("tap").extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Operator q44 R-E, the size band: storage's `Accepted.served_inline` turns a relay GET inline (the inline window
    /// path from then on); without it a relay GET stays relayed and an inline one inline. DENY: an inline plan that
    /// storage claims to decline is refused (no relay was offered, so the announcement is not storage's to make).
    #[test]
    fn served_inline_turns_a_relay_get_inline_and_is_refused_on_an_inline_plan() {
        assert!(!relay_after_accepted(true, true).expect("declined"));
        assert!(relay_after_accepted(true, false).expect("relayed"));
        assert!(!relay_after_accepted(false, false).expect("inline"));
        let e = relay_after_accepted(false, true).expect_err("no relay to decline");
        assert_eq!(e.code, err::ERR_INTERNAL);
    }

    /// ab23 (x86, 9 November 2026): every GET outside the size band failed on an lb with the 1 MiB slot default. Its plan
    /// named 1 MiB slots, storage declined the relay and served it inline in 1 MiB windows (the plan's), and the lb
    /// bounded those by the 256 KiB inline plan's window. PRESERVE: a declined relay plan's inline windows are bounded by
    /// the plan's own window, through both the borrowed and the decoded path. DENY: a byte past that window is refused,
    /// and an inline plan (no relay, or no bound pool) keeps the 256 KiB bound.
    #[test]
    fn a_declined_relay_gets_inline_windows_are_bounded_by_its_plans_window() {
        const MIB: u32 = 1024 * 1024;
        let posted = |len: u32| {
            event(px::stream_event::Event::WindowPosted(px::WindowPosted {
                seq: 3,
                logical_offset: 3 * u64::from(MIB),
                len,
                window: vec![0x5A; usize::try_from(len).expect("len")],
                ..Default::default()
            }))
            .encode_to_vec()
        };
        let window = plan_window(true, Some(MIB));
        assert_eq!(window, MIB, "a relay plan names its slot");
        // the decoded path (event_in) and the borrowed one (the shape rules on the borrowed fields)
        let body = posted(MIB);
        assert!(matches!(
            event_in(&body, window),
            Ok(px::stream_event::Event::WindowPosted(w)) if w.len == MIB
        ));
        let (w, at) = borrowed_window(&body).expect("borrowed");
        assert_eq!(at.len(), usize::try_from(MIB).expect("len"));
        assert!(
            exec::validate_event(&event(px::stream_event::Event::WindowPosted(w)), window).is_ok()
        );
        // DENY: one byte past the plan's window
        let e = event_in(&posted(MIB + 1), window).expect_err("past the plan's window");
        assert_eq!(e.code, err::ERR_MALFORMED_MESSAGE);
        // an inline plan keeps PLAN_WINDOW: its own windows pass, a 1 MiB one is refused
        assert_eq!(plan_window(false, Some(MIB)), PLAN_WINDOW);
        assert_eq!(plan_window(true, None), PLAN_WINDOW);
        assert!(event_in(&posted(PLAN_WINDOW), PLAN_WINDOW).is_ok());
        assert_eq!(
            event_in(&posted(MIB), PLAN_WINDOW)
                .expect_err("inline plan")
                .code,
            err::ERR_MALFORMED_MESSAGE
        );
    }

    /// #42 (XO ruling, 8 November 2026): where a GET's lb half ends. An inline plan closed it with the `Dispatch`; a GET
    /// storage relays keeps it for its grants to the StreamEnd; a declined GET ends it at `Accepted`, off its tail.
    /// DENY: a relayed GET never ends its half at `Accepted` (its regrants would have no half to ride), and a declined
    /// one never waits to the StreamEnd (the cost #42 measured).
    #[test]
    fn a_declined_get_ends_its_half_at_accepted_and_a_relayed_one_at_the_stream_end() {
        assert_eq!(
            half_end(true, relay_after_accepted(true, true).expect("declined")),
            HalfEnd::Accepted
        );
        assert_eq!(
            half_end(true, relay_after_accepted(true, false).expect("relayed")),
            HalfEnd::StreamEnd
        );
        assert_eq!(half_end(false, false), HalfEnd::Dispatch);
    }

    /// D36 (c): k is the windows the body needs, within the plan's credits and storage's cap; no cap (bit 20 not
    /// negotiated) or an empty body posts nothing early.
    #[test]
    fn early_windows_are_what_the_body_needs_within_the_credits_and_the_cap() {
        let w = INLINE_WINDOW as u64;
        assert_eq!(early_windows(0, 1 << 20), 0, "no cap: bitless");
        assert_eq!(early_windows(4, 0), 0, "an empty body");
        assert_eq!(early_windows(4, 1), 1);
        assert_eq!(early_windows(4, w), 1);
        assert_eq!(early_windows(4, w + 1), 2);
        assert_eq!(early_windows(4, 1 << 20), PLAN_CREDITS.min(4));
        assert_eq!(early_windows(2, 1 << 20), 2, "the cap");
        assert_eq!(
            early_windows(16, 1 << 30),
            PLAN_CREDITS,
            "the plan's credits"
        );
        assert_eq!(early_windows(16, u64::MAX), PLAN_CREDITS);
    }

    /// The borrowed decode against the oracle, prost's own: for every body storage's encoder (prost's) writes, the borrowed
    /// fields and window bytes are prost's decode of it; every other layout (reordered, repeated or unknown fields, another
    /// event, a short or long body, a value prost would truncate) is left to prost (`None`).
    #[test]
    fn a_borrowed_window_is_prosts_decode() {
        let event = |w: px::WindowPosted| px::StreamEvent {
            event: Some(px::stream_event::Event::WindowPosted(w)),
        };
        // (seq, logical_offset, window length, crc32c): a full window, a small one and the final short one; every field
        // at its default (prost omits it); multi-byte varints and the extremes
        let cases: [(u32, u64, usize, u32); 7] = [
            (0, 0, 61_440, 0x1234_5678),
            (1, 61_440, 100, 0x9ABC_DEF0),
            (1_093, 67_153_920, 26_624, 0xFFFF_FFFF),
            (0, 0, 0, 0),
            (u32::MAX, 1 << 40, 127, 128),
            (16_384, u64::MAX, 128, 1),
            (7, 7, 1, 0),
        ];
        for (seq, logical_offset, n, crc32c) in cases {
            let window: Vec<u8> = (0..n).map(|i| (i % 251) as u8 ^ seq as u8).collect();
            let len = u32::try_from(n).expect("len");
            let body = event(px::WindowPosted {
                seq,
                logical_offset,
                len,
                window: window.clone(),
                crc32c,
            })
            .encode_to_vec();
            let decoded = px::StreamEvent::decode(&body[..]).expect("prost decodes it");
            let Some(px::stream_event::Event::WindowPosted(want)) = decoded.event else {
                panic!("not a window");
            };
            let (got, at) = borrowed_window(&body).expect("storage's layout is read in place");
            assert_eq!(&body[at.clone()], &want.window[..], "case {seq}");
            assert_eq!(
                got,
                px::WindowPosted {
                    window: Vec::new(),
                    ..want
                },
                "case {seq}"
            );
        }
        // DENY (left to prost): layouts storage never writes, each still prost-decodable or prost-refused as before
        let w = |crc32c| px::WindowPosted {
            seq: 3,
            logical_offset: 9,
            len: 2,
            window: vec![0xAB, 0xCD],
            crc32c,
        };
        let good = event(w(5)).encode_to_vec();
        let mut others: Vec<Vec<u8>> = Vec::new();
        // crc32c (5) before window (4): reordered
        let mut m = vec![0x08, 3, 0x10, 9, 0x18, 2, 0x28, 5, 0x22, 2, 0xAB, 0xCD];
        others.push([vec![0x1A, m.len() as u8], m.clone()].concat());
        // seq twice: repeated
        m = vec![
            0x08, 3, 0x08, 4, 0x10, 9, 0x18, 2, 0x22, 2, 0xAB, 0xCD, 0x28, 5,
        ];
        others.push([vec![0x1A, m.len() as u8], m.clone()].concat());
        // an unknown field 6 after crc32c
        m = vec![
            0x08, 3, 0x10, 9, 0x18, 2, 0x22, 2, 0xAB, 0xCD, 0x28, 5, 0x30, 1,
        ];
        others.push([vec![0x1A, m.len() as u8], m.clone()].concat());
        // seq as a length-delimited field: wrong wire type
        m = vec![0x0A, 1, 3, 0x22, 2, 0xAB, 0xCD];
        others.push([vec![0x1A, m.len() as u8], m.clone()].concat());
        // seq past u32 (prost would truncate it): 2^32
        m = vec![0x08, 0x80, 0x80, 0x80, 0x80, 0x10, 0x22, 2, 0xAB, 0xCD];
        others.push([vec![0x1A, m.len() as u8], m.clone()].concat());
        // another event: StreamEnd
        others.push(
            px::StreamEvent {
                event: Some(px::stream_event::Event::StreamEnd(px::StreamEnd {
                    total_len: 2,
                })),
            }
            .encode_to_vec(),
        );
        // a truncated body, a body with a trailing byte, an empty body
        others.push(good[..good.len() - 1].to_vec());
        others.push([good.clone(), vec![0]].concat());
        others.push(Vec::new());
        for (i, o) in others.iter().enumerate() {
            assert!(
                borrowed_window(o).is_none(),
                "layout {i} is prost's to read"
            );
        }
        // the layouts prost does read decode as before (event_of's path, unchanged)
        assert!(px::StreamEvent::decode(&others[0][..]).is_ok());
        assert!(px::StreamEvent::decode(&others[6][..]).is_err());
    }

    /// A window borrowed from its frame is written as the frame's bytes in that range, held one window behind like an
    /// owned one.
    #[test]
    fn a_frame_window_is_written_from_its_frame() {
        crate::session::harness::rt().block_on(async {
            let tap = Tap::default();
            let mut conn = tap.clone();
            let mut out = GetOut::new(&mut conn, b"H|".to_vec());
            let frame = |s: &[u8]| {
                let mut b = crate::session::streams::Body::from(s.to_vec());
                b.payload();
                b
            };
            out.window(Window::Frame {
                body: frame(b"..w0.."),
                at: 2..4,
            })
            .await
            .expect("window");
            out.window(b"w1".to_vec()).await.expect("window");
            out.window(Window::Frame {
                body: frame(b"w2"),
                at: 0..2,
            })
            .await
            .expect("window");
            assert_eq!(tap.seen(), b"H|w0w1");
            out.finish().await.expect("finish");
            assert_eq!(tap.seen(), b"H|w0w1w2");
        });
    }

    /// D9-4d: a streamed GET stays one window behind storage. Nothing (not even the head) reaches the client before the
    /// first window, each window is written only when the next arrives, and the last only at `finish` (storage's
    /// accepted `Completed`). A GET that fails before `finish` has therefore never handed the client its whole body.
    #[test]
    fn a_streamed_body_stays_one_window_behind_and_its_last_window_waits_for_completed() {
        crate::session::harness::rt().block_on(async {
            let tap = Tap::default();
            let mut conn = tap.clone();
            let mut out = GetOut::new(&mut conn, b"HEAD\r\n\r\n".to_vec());
            assert!(!out.started());
            out.window(b"w0".to_vec()).await.expect("window");
            assert!(
                tap.seen().is_empty(),
                "the first window is held, and the head with it"
            );
            assert!(!out.started(), "an error now still renders");
            out.window(b"w1".to_vec()).await.expect("window");
            assert_eq!(tap.seen(), b"HEAD\r\n\r\nw0");
            assert!(out.started());
            out.window(b"w2".to_vec()).await.expect("window");
            assert_eq!(tap.seen(), b"HEAD\r\n\r\nw0w1", "w2 waits for Completed");
            out.finish().await.expect("finish");
            assert_eq!(tap.seen(), b"HEAD\r\n\r\nw0w1w2");
        });
    }

    /// R4 instrumented cell (lane nv-stx4, XO ruling of 8 November 2026): the RDMA write count is the oracle that a
    /// cuObject GET used RDMA. ALLOW: a direct GET's windows go to the client's region through the provider as it does
    /// them (`relay::direct_get`: a `GetOut` with an empty head over a `DirectSink`), each one `rdma.write` (three
    /// windows: `calls` 3), and its empty head is no reply write. DENY: the same windows streamed over the connection
    /// record no `rdma.write`; their head's write is the one `lb.reply_head`. The spans are the bed's (a product build
    /// records none, `crate::spans`).
    #[cfg(feature = "bed-file-identity")]
    #[test]
    fn a_direct_get_counts_its_rdma_writes_and_an_inline_get_none() {
        use nv_stx_transport::cuobject::{Descriptor, DirectClientWriter, WriteFuture};
        struct Landed(StdMutex<Vec<(u64, usize)>>);
        impl DirectClientWriter for Landed {
            fn write(&self, _: &Descriptor, offset: u64, bytes: Vec<u8>) -> WriteFuture {
                self.0.lock().expect("landed").push((offset, bytes.len()));
                Box::pin(async { Ok(()) })
            }
        }
        const TOKEN: &str =
            "00007f0000001000:00100000:0000abcd:0000:00012a:1:00000000000000000000ffffc0a86201";
        let windows = [&b"w0"[..], b"w1", b"w2"];
        crate::session::harness::rt().block_on(async {
            let landed = Arc::new(Landed(StdMutex::new(Vec::new())));
            let region = Descriptor::parse(TOKEN.as_bytes()).expect("descriptor");
            let writer: Arc<dyn DirectClientWriter> = landed.clone();
            let ((), direct) = crate::bed_spans::collect_open(async {
                let mut sink = super::super::direct::DirectSink::new(writer, region);
                let mut out = GetOut::new(&mut sink, Vec::new());
                for w in windows {
                    out.window(w.to_vec()).await.expect("window");
                }
                out.finish().await.expect("finish");
            })
            .await;
            assert_eq!(
                *landed.0.lock().expect("landed"),
                vec![(0, 2), (2, 2), (4, 2)],
                "harness: three writes landed"
            );
            let class = |v: &[crate::bed_spans::Child], op: &str| {
                v.iter().find(|c| c.op == op).map(|c| (c.calls, c.failed))
            };
            assert_eq!(class(&direct, "rdma.write"), Some((3, 0)), "{direct:?}");
            assert_eq!(class(&direct, "lb.reply_head"), None, "{direct:?}");

            let tap = Tap::default();
            let mut conn = tap.clone();
            let ((), inline) = crate::bed_spans::collect_open(async {
                let mut out = GetOut::new(&mut conn, b"HEAD\r\n\r\n".to_vec());
                for w in windows {
                    out.window(w.to_vec()).await.expect("window");
                }
                out.finish().await.expect("finish");
            })
            .await;
            assert_eq!(tap.seen(), b"HEAD\r\n\r\nw0w1w2");
            assert_eq!(class(&inline, "rdma.write"), None, "{inline:?}");
            assert_eq!(class(&inline, "lb.reply_head"), Some((1, 0)), "{inline:?}");
        });
    }

    /// The failure half: a GET that stops after its head (a late digest or read error, a lost session) is dropped
    /// without `finish`, and the client holds fewer bytes than the head's `Content-Length`.
    #[test]
    fn a_streamed_get_that_stops_before_completed_never_writes_its_last_window() {
        crate::session::harness::rt().block_on(async {
            let tap = Tap::default();
            let mut conn = tap.clone();
            let mut out = GetOut::new(&mut conn, b"H|".to_vec());
            for w in [&b"aa"[..], b"bb", b"cc"] {
                out.window(w.to_vec()).await.expect("window");
            }
            assert!(out.started());
            drop(out);
            assert_eq!(tap.seen(), b"H|aabb", "the last window never left");
        });
        // a one-window object: the whole response waits for Completed, so a failure renders a plain error
        crate::session::harness::rt().block_on(async {
            let tap = Tap::default();
            let mut conn = tap.clone();
            let mut out = GetOut::new(&mut conn, b"H|".to_vec());
            out.window(b"only".to_vec()).await.expect("window");
            assert!(!out.started());
            drop(out);
            assert!(tap.seen().is_empty());
        });
    }

    /// D9-4e, both halves of the body's idle bound on the client side (a 300 ms stand-in for `BODY_IDLE`):
    /// - ALLOW: a client that keeps reading, slowly, takes a body whose total time is well past the bound: the bound is
    ///   per write, with no total limit (SEAM-20 §3.13).
    /// - DENY: a client that stops reading is cut one bound after its buffer fills: `TimedOut`, which `client_gone`
    ///   renders as the deadline (the relay then aborts the connection and frees the exec session).
    #[test]
    fn a_slow_reader_is_never_cut_but_a_stalled_one_is_cut_at_the_idle_bound() {
        use tokio::io::AsyncReadExt as _;
        let idle = Duration::from_millis(300);
        let window = vec![7u8; 32];
        crate::session::harness::rt().block_on(async {
            // a 64-byte pipe drained every 25 ms: each write waits at most one drain
            let (mut conn, mut client) = tokio::io::duplex(64);
            let reader = tokio::spawn(async move {
                let mut got = 0usize;
                let mut buf = [0u8; 64];
                loop {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    match client.read(&mut buf).await {
                        Ok(0) | Err(_) => return got,
                        Ok(n) => got += n,
                    }
                }
            });
            let started = Instant::now();
            let mut out = GetOut::with_idle(&mut conn, b"H|".to_vec(), idle);
            for _ in 0..40 {
                out.window(window.clone())
                    .await
                    .expect("a slow reader is not cut");
            }
            out.finish().await.expect("finish");
            drop(out);
            drop(conn);
            let total = started.elapsed();
            assert!(
                total > idle,
                "the body took {total:?}, past the per-write bound"
            );
            assert_eq!(reader.await.expect("reader"), 2 + 40 * 32);
        });
        crate::session::harness::rt().block_on(async {
            // a client that never reads: the pipe holds two windows, the third write stalls
            let (mut conn, _client) = tokio::io::duplex(64);
            let mut out = GetOut::with_idle(&mut conn, b"H|".to_vec(), idle);
            let started = Instant::now();
            let mut res = Ok(());
            for _ in 0..8 {
                res = out.window(window.clone()).await.map(drop);
                if res.is_err() {
                    break;
                }
            }
            let e = res.expect_err("a stalled reader is cut");
            assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
            assert!(started.elapsed() >= idle);
            assert_eq!(client_gone(e).code, err::ERR_DEADLINE_EXCEEDED);
        });
    }
}

#[cfg(test)]
mod peer_fail_tests {
    use nv_stx_errors::NvStxError;
    use nv_stx_errors::map::s3::{S3Resource, to_s3};

    use super::*;

    fn carried(code: u32) -> Option<proto::errors::ErrorStatus> {
        Some(proto::errors::ErrorStatus {
            code,
            ..Default::default()
        })
    }

    fn s3(code: ErrorCode) -> (&'static str, u16) {
        let m = to_s3(&NvStxError::builder(code).build(), S3Resource::Object);
        (m.code, m.http)
    }

    /// XO (7 November 2026): storage with no open pool declines every Dispatch carrying `ERR_NOT_AVAILABLE`; the lb
    /// keeps that code, so the client gets its S3 answer, not reserve exhaustion's.
    #[test]
    fn a_decline_keeps_storages_carried_code() {
        for status in [RpcStatus::DeclinedOverload, RpcStatus::DeclinedIneligible] {
            let f = peer_fail(status, carried(err::ERR_NOT_AVAILABLE.get()), "declined");
            assert_eq!(f.code, err::ERR_NOT_AVAILABLE, "{status:?}");
        }
        assert_ne!(
            s3(err::ERR_NOT_AVAILABLE),
            s3(err::ERR_RESERVE_EXHAUSTED),
            "the two codes render different S3 answers, so the client can tell them apart"
        );
    }

    /// A decline that carries no code, or one the registry cannot classify, keeps the old answer.
    #[test]
    fn a_decline_without_a_classifiable_code_is_reserve_exhaustion() {
        for status in [RpcStatus::DeclinedOverload, RpcStatus::DeclinedIneligible] {
            assert_eq!(
                peer_fail(status, None, "declined").code,
                err::ERR_RESERVE_EXHAUSTED
            );
            assert_eq!(
                peer_fail(status, carried(u32::MAX), "declined").code,
                err::ERR_RESERVE_EXHAUSTED
            );
        }
    }

    /// S2.7 card step B (10 November 2026): storage refused a PUT with `FAILED` carrying `EXT_HOOK_DENIED` (its
    /// `put.admit` gate's veto) and the client saw `403 AccessDenied` with no `x-nv-stx-error-code`. The lb keeps the
    /// carried code, so CP-021 renders it (its exposed list, `ct_s3_49_error_code_header_names_only_exposed_codes`):
    /// the code is the gate's, and its S3 answer is the authorization denial's 403 without being that code.
    #[test]
    fn a_gate_veto_keeps_ext_hook_denied() {
        let f = peer_fail(
            RpcStatus::Failed,
            carried(nv_stx_errors::ext::EXT_HOOK_DENIED.get()),
            "refused",
        );
        assert_eq!(f.code, nv_stx_errors::ext::EXT_HOOK_DENIED);
        assert_eq!(s3(f.code), (s3(nv_stx_errors::auz::AUZ_DENIED).0, 403));
    }
}

#[cfg(test)]
mod required_tests {
    use super::*;

    fn put_with(alg: u32) -> proto::envelope::Body {
        proto::envelope::Body::Dispatch(px::Dispatch {
            target: Some(px::TargetIdentity {
                kind: Some(px::target_identity::Kind::Put(px::PutTarget::default())),
            }),
            transport: Some(px::TransportPlan {
                digest_alg: alg,
                ..px::TransportPlan::default()
            }),
            ..px::Dispatch::default()
        })
    }

    /// SEAM-08 INV-RPC-05, bit 18 (P2 review H2). PRESERVE: a CRC-32C PUT Dispatch requires `CORE_V1` and
    /// `permit.crc32c`, and the lb offers bit 18 at HELLO, so a session with a storage that offers it negotiates it
    /// and the worker's `validate_envelope` accepts that `required` set. DENY: a SHA-256 PUT requires `CORE_V1` only,
    /// so it never needs the bit.
    #[test]
    fn a_crc32c_put_requires_bit_18_and_a_sha256_put_does_not() {
        let all = FeatureSet::EMPTY.with(Feature::RECONCILE_FENCE);
        let crc = required_features(&put_with(exec::DIGEST_CRC32C), all);
        assert_eq!(
            crc,
            FeatureSet::EMPTY
                .with(Feature::CORE_V1)
                .with(Feature::PERMIT_CRC32C)
        );
        let offer = crate::session::local_hello(crate::session::SessionKind::Exec).expect("offer");
        assert!(offer.offer.supported().contains(Feature::PERMIT_CRC32C));
        assert_eq!(
            required_features(&put_with(exec::DIGEST_SHA256), all),
            FeatureSet::EMPTY.with(Feature::CORE_V1)
        );
    }
}

/// Operator q44 R-D (7 November 2026 20:07): the GET window checks by hop.
#[cfg(test)]
#[allow(clippy::expect_used, clippy::indexing_slicing, reason = "test harness")]
mod window_check_tests {
    use super::*;

    fn window(bytes: &[u8], crc32c: u32) -> px::WindowPosted {
        px::WindowPosted {
            seq: 0,
            logical_offset: 0,
            len: u32::try_from(bytes.len()).unwrap_or(u32::MAX),
            window: bytes.to_vec(),
            crc32c,
        }
    }

    /// DENY, cross-machine: a window whose bytes do not match their CRC-32C (a flipped byte, a forged CRC) is refused,
    /// whether borrowed from the frame or decoded. ALLOW: the same window with its true CRC passes.
    #[test]
    fn a_cross_machine_hop_still_refuses_a_corrupt_window() {
        let bytes: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        let crc = Crc32c.crc32c(&bytes);
        let mut flipped = bytes.clone();
        flipped[1234] ^= 0x01;
        for (w, b) in [
            (window(&bytes, crc ^ 1), bytes.clone()),
            (window(&flipped, crc), flipped.clone()),
        ] {
            let e = check_window_bytes(&w, &b, Hop::CrossMachine).expect_err("refused");
            assert_eq!(e.code, err::ERR_MALFORMED_MESSAGE);
            assert!(check_window(&w, Hop::CrossMachine).is_err());
        }
        assert!(check_window_bytes(&window(&bytes, crc), &bytes, Hop::CrossMachine).is_ok());
        assert!(check_window(&window(&bytes, crc), Hop::CrossMachine).is_ok());
    }

    /// The same-machine hop. ALLOW: a window is passed on without the lb recomputing its CRC (storage verified it
    /// against the stored record before posting), so even a CRC that would not match is not re-checked here. DENY: the
    /// check that remains, the window's length against its bytes, still refuses a short, long or missing window.
    #[test]
    fn the_same_machine_hop_skips_only_the_crc() {
        let bytes = vec![0xAB; 1000];
        let crc = Crc32c.crc32c(&bytes);
        assert!(check_window_bytes(&window(&bytes, crc), &bytes, Hop::SameMachine).is_ok());
        assert!(
            check_window_bytes(&window(&bytes, crc ^ 0xFFFF), &bytes, Hop::SameMachine).is_ok()
        );
        let w = window(&bytes, crc);
        for b in [&bytes[..999], &[0xAB; 1001][..], &[][..]] {
            let e = check_window_bytes(&w, b, Hop::SameMachine).expect_err("length refused");
            assert_eq!(e.code, err::ERR_MALFORMED_MESSAGE);
        }
        assert!(!Hop::SameMachine.verifies_window_crc());
        assert!(Hop::CrossMachine.verifies_window_crc());
    }
}

/// WP-D1-07 slice 2 part B: a CopyObject under the `COPY` directive dispatches the source version's stored metadata.
#[cfg(test)]
mod copy_metadata_tests {
    use super::*;
    use nv_stx_metadata::lb_adapter::UserMetadataEntry;

    fn entry(n: &str, v: &str) -> UserMetadataEntry {
        UserMetadataEntry {
            name: n.as_bytes().to_vec(),
            value: v.as_bytes().to_vec(),
        }
    }

    /// ALLOW: the source's Content-Type and entries reach `PutTarget` 5 and 6 unchanged, sorted by name (the one wire
    /// encoding storage's `validate_target` accepts). PRESERVE: a source with none dispatches neither (empty fields,
    /// zero wire bytes).
    #[test]
    fn a_copy_carries_the_source_versions_metadata() {
        let m = PutMetadata::from_stored(
            b"image/jpeg",
            &[entry("color", "blue sky"), entry("camera", "x100v")],
            &[nv_stx_metadata::lb_adapter::TagEntry {
                key: b"env".to_vec(),
                value: b"prod".to_vec(),
            }],
        );
        // S4.6: the source's tag set reaches PutTarget 7 unchanged
        assert_eq!(
            m.tags,
            [px::Tag {
                key: b"env".to_vec(),
                value: b"prod".to_vec()
            }]
        );
        assert_eq!(m.content_type, b"image/jpeg");
        let pairs: Vec<_> = m
            .user_metadata
            .iter()
            .map(|e| (e.name.as_slice(), e.value.as_slice()))
            .collect();
        assert_eq!(
            pairs,
            [
                (&b"camera"[..], &b"x100v"[..]),
                (&b"color"[..], &b"blue sky"[..])
            ]
        );
        let none = PutMetadata::from_stored(b"", &[], &[]);
        assert!(
            none.content_type.is_empty() && none.user_metadata.is_empty() && none.tags.is_empty()
        );
    }
}

#[cfg(all(test, feature = "bed-file-identity"))]
#[allow(clippy::expect_used, reason = "test harness")]
mod abandoned_stream_slot_tests {
    use super::*;
    use crate::session::streams;
    use crate::session::tests::acceptor::{Answer, Script};
    use crate::session::tests::{case, lookup_envelope, with_streams};
    use crate::session::{Held, SessionError};

    /// A wait for the slot that finds no release within it ends in `ERR_DEADLINE_EXCEEDED`.
    const SHORT: Duration = Duration::from_millis(150);

    /// S6.29 rt=4 (XO, 12 November 2026): an operation that gives up before storage has ended its stream (a client
    /// abort) keeps the session's exec slot until storage's terminal frame, since storage refuses any other request on
    /// the session while that stream is open (`DeclinedOverload`, a client 503). Before the fix the slot was free at once
    /// and the next relay's Dispatch was refused.
    #[test]
    fn an_abandoned_streams_slot_stays_taken_until_storage_ends_the_stream() {
        let (c, storage) = case("slot-held");
        let (release, held_answer) = std::sync::mpsc::channel();
        let mut script = Script::meta(
            &storage,
            vec![Answer::Golden("meta-response-credential-answer")],
        );
        script.release = Some(held_answer);
        let ((before, after), held, _) =
            with_streams(&c, storage, script, async |client: streams::Client| {
                let one = ExecSlot::default();
                let slot = one.take(SHORT, None).await.expect("the free slot");
                let s = client.open(lookup_envelope(1), false).await.expect("open");
                let sent = s
                    .queue_event(Zeroizing::new(vec![0xD0, 0x01]), true)
                    .await
                    .expect("queued");
                sent.sent().await.expect("sent");
                // the operation gives up while storage's half is still open
                drop(Owned(s, None, Some(slot.link())));
                drop(slot);
                let before = one.take(SHORT, None).await.is_ok();
                release.send(()).expect("release the answer");
                let after = one.take(Duration::from_secs(5), None).await.is_ok();
                (before, after)
            });
        assert!(
            !before,
            "DENY: the slot stays the abandoned stream's while storage's half is open"
        );
        assert!(after, "ALLOW: the slot is free at storage's terminal frame");
        assert_eq!(
            held,
            Held::Stopped,
            "a stream storage ended keeps its session"
        );
    }

    /// The drain is bounded (XO, 12 November 2026): a stream storage never ends releases the slot after the drain's
    /// idle bound, and its session is retired (lost, so `main` re-establishes it), never left with a hung stream.
    #[test]
    fn a_stream_storage_never_ends_frees_its_slot_at_the_bound_and_retires_the_session() {
        let (c, storage) = case("slot-bound");
        let script = Script::meta(&storage, vec![Answer::Never]);
        let ((freed, waited, reopened), held, _) =
            with_streams(&c, storage, script, async |client: streams::Client| {
                let one = ExecSlot::default();
                let slot = one.take(SHORT, None).await.expect("the free slot");
                let s = client.open(lookup_envelope(1), false).await.expect("open");
                let mut link = slot.link();
                link.drain_idle = SHORT;
                let start = Instant::now();
                drop(Owned(s, None, Some(link)));
                drop(slot);
                let freed = one.take(Duration::from_secs(5), None).await.is_ok();
                let waited = start.elapsed();
                let reopened = client.open(lookup_envelope(2), false).await.is_ok();
                (freed, waited, reopened)
            });
        assert!(freed, "ALLOW: the slot is released at the drain's bound");
        assert!(waited >= SHORT, "DENY: not before the bound ({waited:?})");
        assert!(
            !reopened,
            "DENY: the retired session opens no further stream"
        );
        assert!(
            matches!(held, Held::Lost(SessionError::Local(_))),
            "the session was retired: {held:?}"
        );
    }
}

#[cfg(test)]
mod put_pin_tests {
    use super::*;
    use nv_stx_metadata::lb_adapter::EvaluatedSelection;
    use px::put_target::ExpectedHead;

    /// (S4.7 folder ACL slice B) Both halves of `PutTarget.expected_head`:
    /// - ALLOW: no pin is no field, on either session (byte-identical to before); a version pin is its 16 bytes and "no
    ///   version" is `expected_none = true` on a session with bit 25;
    /// - DENY: a pin on a session without bit 25 is the retryable `AUZ_DEPENDENCY_UNAVAILABLE`, never sent unpinned.
    #[test]
    fn s47_folder_put_the_pin_is_carried_only_where_negotiated() {
        let g =
            nv_stx_types::id::InternalGenerationId::from_bytes([0x5A; 16]).expect("a generation");
        for negotiated in [true, false] {
            assert_eq!(put_pin(None, negotiated).expect("no pin"), None);
        }
        assert_eq!(
            put_pin(Some(EvaluatedSelection::Version(g)), true).expect("pinned"),
            Some(ExpectedHead::ExpectedGeneration(vec![0x5A; 16]))
        );
        assert_eq!(
            put_pin(Some(EvaluatedSelection::NoVersion), true).expect("pinned"),
            Some(ExpectedHead::ExpectedNone(true))
        );
        for pin in [
            EvaluatedSelection::Version(g),
            EvaluatedSelection::NoVersion,
        ] {
            let refused = put_pin(Some(pin), false).expect_err("never sent unpinned");
            assert_eq!(refused.code, nv_stx_errors::auz::AUZ_DEPENDENCY_UNAVAILABLE);
            assert_eq!(refused.rule, PUT_PIN_UNNEGOTIATED);
            // CompleteTarget's pin by the same rules (bit 25 carries both)
            let refused = complete_pin(Some(pin), false).expect_err("never sent unpinned");
            assert_eq!(refused.code, nv_stx_errors::auz::AUZ_DEPENDENCY_UNAVAILABLE);
        }
        use px::complete_target::ExpectedHead as Complete;
        assert_eq!(complete_pin(None, false).expect("no pin"), None);
        assert_eq!(
            complete_pin(Some(EvaluatedSelection::Version(g)), true).expect("pinned"),
            Some(Complete::ExpectedGeneration(vec![0x5A; 16]))
        );
        assert_eq!(
            complete_pin(Some(EvaluatedSelection::NoVersion), true).expect("pinned"),
            Some(Complete::ExpectedNone(true))
        );
    }
}

// CT-RPC-14 and CT-S3-33 (unit part): S1.16 G4 PR-1, the reconcile of a PutObject's uncertain ending
#[cfg(test)]
#[path = "reconcile_tests.rs"]
mod reconcile_tests;
