//! The Ready session as a stream multiplexer (WP-D0-16 P5-3d-1; plan
//! `PLANS/implementation/notes/WP-D0-16-P5-3d-s3-pipeline.md` §3 P5-3d-1).
//!
//! One task owns the socket and `machine::Session`; callers hold a [`Client`] and talk to the task over a bounded
//! command queue. Every §3.6 rule 8-12 decision stays the machine's (`open_stream`, `local_end`, `grant_credit`,
//! `on_frame`, `poll`, `start_drain`); this module only executes its actions and routes each stream frame it accepted:
//!
//! - **Open.** [`Client::open`] sends one `REQUEST` (an encoded `Envelope`) on a stream the machine opened. A refusal
//!   of the machine (`TooManyStreams`, `NotReady`, `IdsExhausted`) or a body over the agreed `max_frame_body` refuses the
//!   call before any byte is sent. With `end_stream` the lb's half closes on that frame (`local_end`): a unary META call.
//! - **Route.** A `RESPONSE`, `EVENT` or `CANCEL` the machine accepted goes to its stream's own bounded queue
//!   (`initial_event_credits` + 1). The bound is exact (#652 review LOW-1): the machine admits an EVENT only against
//!   the peer's allowance, which starts at `initial_event_credits` and grows only by the credits [`Stream::recv`]
//!   returns, one per EVENT already taken off this queue; so the queue never holds more than `initial_event_credits`
//!   EVENTs, plus the one terminal frame. A frame of a stream whose caller has gone is dropped; a full queue fails that
//!   stream, never grows (SEAM-08 INV-RPC-16).
//! - **Overdue (P5-3d-2).** A unary call opened with [`Client::open_unary`] carries its forwarded budget; storage must
//!   end the stream within it (INV-RPC-27). A caller that times out leaves the stream to storage's late answer, which
//!   releases the slot; a stream still held [`ANSWER_GRACE`] past its budget ends the session (`overdue`).
//! - **Credit.** [`Stream::recv`] returns one control-event credit for every `EVENT` it hands over, in batches of
//!   `machine::credit_batch` (half the agreed window), so the peer's allowance follows what the caller has consumed
//!   (§3.12) and a small operation's events cost no `STREAM_CREDIT`.
//! - **Ends.** A stream the machine hands back (`Unprocessed` after storage's GOAWAY, `Abandoned` at the drain budget or
//!   a SESSION_ERROR) fails with that [`Ending`]; when the session is lost, every open stream's queue is dropped
//!   ([`Ending::Lost`]) and the task returns [`Held::Lost`] (exit 75, P5-3c §0; P5-3d-4 replaces the exit with in-place
//!   re-establishment).
//!
//! The task waits only on cancel-safe futures (the storage socket's receive, the command queue, a tick interval and the stop
//! future) and runs each step to completion, so no machine action is ever cut short. Frame bodies travel in
//! [`Zeroizing`] buffers (a `CredentialAnswer` holds the scoped signing key, SEAM-08 INV-RPC-19); the session's own
//! frame buffer is wiped after every frame. The one exception is a PUT window the lb posts ([`EventBody::payload`]):
//! object bytes, not wiped per frame (lane nv-stx's ruling). Nothing here logs a body.

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use nv_stx_identity::evidence::IdCode;
use nv_stx_rpc::features::FeatureSet;
use nv_stx_rpc::frame::{END_STREAM, FrameHeader, FrameType, HEADER_LEN};
use nv_stx_rpc::machine::{GoAwayReason, LocalError, Phase};
use nv_stx_rpc::status::RpcStatus;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, oneshot};
use zeroize::{Zeroize as _, Zeroizing};

use super::{Conn, Held, Live, RecvPool, Rx, SessionError, TICK};

/// Commands queued between the callers and the session task (SEAM-08 INV-RPC-16: bounded; a full queue makes the caller
/// wait, it never drops a command).
pub(crate) const COMMAND_QUEUE: usize = 64;

/// Why a stream ended without its terminal frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ending {
    /// The session was lost (or the task stopped): storage may or may not have processed the request.
    Lost,
    /// Storage's GOAWAY named it unprocessed: execution never started, safe to reselect (§3.17, §3.22).
    Unprocessed,
    /// The drain budget ran out, or storage ended the session with a SESSION_ERROR, with it open (§3.22).
    Abandoned,
}

/// Why [`Client::open`] refused before sending anything (`Lost` excepted: the session ended meanwhile).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OpenError {
    /// The session is not Ready (draining after a GOAWAY either way).
    NotReady,
    /// The negotiated `max_streams` of the lb's own streams are open (SEAM-08 §3.6 rule 9).
    TooManyStreams,
    /// The lb's stream-id space is spent; the session must be replaced.
    IdsExhausted,
    /// The envelope is over the agreed `max_frame_body`.
    TooLarge,
    /// The session ended before the request was sent.
    Lost,
    /// (WP-D3-17 L2b) Storage's admission decision of this session is revoked by the feed ([`super::PeerGate`]):
    /// nothing was sent.
    NotAdmitted,
}

impl OpenError {
    fn from_machine(e: LocalError) -> OpenError {
        match e {
            LocalError::TooManyStreams => OpenError::TooManyStreams,
            LocalError::IdsExhausted => OpenError::IdsExhausted,
            _ => OpenError::NotReady,
        }
    }
}

/// One stream frame from storage.
pub(crate) enum Inbound {
    /// A `RESPONSE` (`end`: it carried END_STREAM).
    Response { body: Body, end: bool },
    /// An `EVENT`; its credit is returned as it is handed over.
    Event { body: Body, end: bool },
    /// A `CANCEL`.
    Cancel { body: Body, end: bool },
}

/// One received stream frame's body: the packet the session's reader received, moved here whole (never copied).
///
/// SEAM-08 INV-RPC-19: a frame may carry a secret (a RESPONSE a CredentialAnswer's signing key, an `Accepted` the
/// payload-channel token), so the frame is wiped once, when it is dropped, unless its consumer decoded it as a
/// `WindowPosted` ([`Body::payload`]): the object bytes the lb relays to its client, which no rule makes secret. The
/// split is by frame type and event kind, never by size (the rule storage's send side follows too, agreed with lane
/// nv-stx6, 7 November 2026).
pub(crate) struct Body {
    frame: Vec<u8>,
    start: usize,
    payload: bool,
    /// Where the frame's buffer goes once dropped (the session reader's pool), after the wipe.
    pool: Option<Arc<RecvPool>>,
}

impl Body {
    /// The body of `frame` from `start` (the frame header's length).
    pub(crate) fn of_frame(frame: Vec<u8>, start: usize) -> Body {
        Body {
            frame,
            start,
            payload: false,
            pool: None,
        }
    }

    /// As [`of_frame`](Self::of_frame), with the frame's buffer handed back to `pool` when the body is dropped.
    pub(crate) fn pooled(frame: Vec<u8>, start: usize, pool: Arc<RecvPool>) -> Body {
        Body {
            frame,
            start,
            payload: false,
            pool: Some(pool),
        }
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        self.frame.get(self.start..).unwrap_or_default()
    }

    /// Its consumer decoded it as a `WindowPosted`: object payload, dropped without the wipe.
    #[cfg_attr(
        not(feature = "provider-cp-021"),
        allow(
            dead_code,
            reason = "the S3 front end's GET decodes windows; CP-021 builds only"
        )
    )]
    pub(crate) fn payload(&mut self) {
        self.payload = true;
    }

    /// The one wipe rule, run by `Drop`: the frame's bytes are zeroed in place (its length kept) unless its consumer
    /// marked it payload. A pooled buffer's spare capacity holds only bytes an earlier frame left after this same
    /// rule (wiped, or payload), and the reader exposes only what the next packet writes.
    fn release(&mut self) {
        if !self.payload {
            self.frame.as_mut_slice().zeroize();
        }
    }
}

#[cfg(test)]
thread_local! {
    /// The frame the last `Body` dropped on this thread left behind, exactly as `Drop` left it, so a test reads what
    /// the real drop did (removing the wipe from `release`, or `release` from `Drop`, fails it).
    pub(crate) static DROPPED: std::cell::RefCell<Option<Vec<u8>>> = const { std::cell::RefCell::new(None) };
}

impl From<Vec<u8>> for Body {
    /// A bare body (no frame header), as a test double hands it over.
    fn from(body: Vec<u8>) -> Body {
        Body::of_frame(body, 0)
    }
}

impl core::ops::Deref for Body {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl Drop for Body {
    fn drop(&mut self) {
        self.release();
        match self.pool.take() {
            Some(pool) => {
                // the test hook sees what the pool would be handed (after the wipe), as a copy
                #[cfg(test)]
                DROPPED.with(|d| *d.borrow_mut() = Some(self.frame.clone()));
                pool.give(std::mem::take(&mut self.frame))
            }
            #[cfg(test)]
            None => DROPPED.with(|d| *d.borrow_mut() = Some(std::mem::take(&mut self.frame))),
            #[cfg(not(test))]
            None => {}
        }
    }
}

impl core::fmt::Debug for Inbound {
    // SEAM-08 INV-RPC-19: a body may hold a CredentialAnswer's signing key; lengths only
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (kind, body, end) = match self {
            Inbound::Response { body, end } => ("Response", body, end),
            Inbound::Event { body, end } => ("Event", body, end),
            Inbound::Cancel { body, end } => ("Cancel", body, end),
        };
        f.debug_struct(kind)
            .field("len", &body.len())
            .field("end", end)
            .finish()
    }
}

/// What a stream's queue carries.
enum Item {
    Frame(Inbound),
    End(Ending),
}

enum Command {
    Open {
        envelope: Zeroizing<Vec<u8>>,
        end_stream: bool,
        /// (P5-3d-2) A unary call's forwarded budget: storage must end the stream within it plus [`ANSWER_GRACE`].
        answer_within: Option<Duration>,
        /// A Dispatch's stream: storage's answer is due soon, so the session polls for it after the REQUEST.
        poll: bool,
        reply: oneshot::Sender<Result<(u64, mpsc::Receiver<Item>), OpenError>>,
    },
    Credit {
        stream: u64,
        events: u32,
    },
    /// (pilot, goal 1) One EVENT of the lb's on an exec stream it opened; with `end` the lb's half closes on it.
    Event {
        stream: u64,
        body: EventBody,
        end: bool,
        reply: oneshot::Sender<Result<(), EventError>>,
    },
    /// (pilot, goal 1; review H2) The caller gave up on an exec stream: while the lb's half is open, a CANCEL (`body`,
    /// an encoded `Cancel`) with END_STREAM closes it, so storage ends its half and the stream's slot is freed.
    Abandon {
        stream: u64,
        body: Zeroizing<Vec<u8>>,
    },
    /// An abandoned stream's drain gave up waiting for storage to end it ([`Stream::abandon_within`]): storage serves
    /// one exec per session and refuses every other request while that stream is open, so the session is retired (its
    /// task ends as lost) rather than kept for requests it would refuse.
    Retire,
}

/// One EVENT body of the lb's, in a class its caller picks by type, never inferred from the bytes (SEAM-08
/// INV-RPC-19, lane nv-stx's ruling). Cloning shares one allocation: a resend after `NoCredit` copies nothing, and a
/// secret body is wiped exactly once, when its last handle drops.
#[derive(Clone)]
pub(crate) struct EventBody(Class);

#[derive(Clone)]
enum Class {
    /// Every envelope, grant, permit, CANCEL and control event: wiped when the last handle drops.
    Secret(Arc<Zeroizing<Vec<u8>>>),
    /// A PUT window's encoded `WindowPosted` only: a plain allocation, freed when the last handle drops, never pooled
    /// or reused for another stream, request or namespace, and not wiped per frame.
    #[cfg_attr(
        not(feature = "provider-cp-021"),
        allow(
            dead_code,
            reason = "the S3 front end's PUT posts windows; CP-021 builds only"
        )
    )]
    Payload(Arc<Vec<u8>>),
}

impl EventBody {
    /// A PUT window's encoded `WindowPosted`: object payload bytes only, never an envelope, a permit, a grant or any
    /// other control event (those come through `From<Zeroizing<Vec<u8>>>`, which is always secret). Called only by
    /// `PutStream::post`.
    #[cfg_attr(
        not(feature = "provider-cp-021"),
        allow(
            dead_code,
            reason = "the S3 front end's PUT posts windows; CP-021 builds only"
        )
    )]
    pub(crate) fn payload(window_event: Vec<u8>) -> EventBody {
        EventBody(Class::Payload(Arc::new(window_event)))
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        match &self.0 {
            Class::Secret(b) => b.as_slice(),
            Class::Payload(b) => b.as_slice(),
        }
    }

    /// The payload class: the frame's packet is a plain allocation too.
    pub(crate) fn is_payload(&self) -> bool {
        matches!(self.0, Class::Payload(_))
    }
}

impl From<Zeroizing<Vec<u8>>> for EventBody {
    /// Always the secret class: a caller that hands over a wiping buffer gets a wiped frame.
    fn from(body: Zeroizing<Vec<u8>>) -> EventBody {
        EventBody(Class::Secret(Arc::new(body)))
    }
}

/// An EVENT queued by [`Stream::queue_event`], not yet confirmed by the session task.
pub(crate) struct EventSent(oneshot::Receiver<Result<(), EventError>>);

impl EventSent {
    /// The session task's answer: the frame was sent, or why nothing was.
    ///
    /// # Errors
    /// [`EventError`]; `NoCredit` sent nothing and the EVENT may be queued again.
    pub(crate) async fn sent(self) -> Result<(), EventError> {
        self.0.await.map_err(|_| EventError::Lost)?
    }
}

/// Why [`Stream::send_event`] sent nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EventError {
    /// No control-event credit left on the stream: storage has not yet returned one (SEAM-08 §3.12). Retry.
    NoCredit,
    /// The stream is gone, or the lb's half of it is closed.
    NoStream,
    /// The body is over the agreed `max_frame_body`.
    TooLarge,
    /// The session ended.
    Lost,
}

/// A handle on the session task. Cloning it is cheap; every clone feeds the same bounded command queue.
#[derive(Clone)]
pub(crate) struct Client {
    commands: mpsc::Sender<Command>,
    features: FeatureSet,
    /// The largest REQUEST body this session can send: the agreed `max_frame_body` and the kernel's packet bound.
    request_cap: u32,
    /// How many consumed events' credits a [`Stream`] gathers before it returns them (`machine::credit_batch` of the
    /// agreed `initial_event_credits`).
    credit_batch: u32,
    /// (WP-D3-17 L2b) The revocation check of storage's decision, run before every request is sent (with a feed).
    gate: Option<Arc<super::PeerGate>>,
}

impl core::fmt::Debug for Client {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Client")
            .field("features", &self.features)
            .finish_non_exhaustive()
    }
}

// Until P5-3d-2 hands the client to the `lb.s3` pipeline, only the META client and the tests open streams.
#[allow(
    dead_code,
    reason = "called by the lb.s3 pipeline from WP-D0-16 P5-3d-2; exercised by the session and META tests"
)]
impl Client {
    /// The session's negotiated feature set.
    pub(crate) fn features(&self) -> FeatureSet {
        self.features
    }

    /// The largest REQUEST envelope [`Client::open`] can send on this session: the agreed `max_frame_body` and the
    /// kernel's one-packet bound, whichever is lower (a CompleteMultipartUpload checks its part list against it before
    /// anything is sent; every other envelope is held to 64 KiB by SEAM-08 §3.3 anyway).
    pub(crate) fn request_cap(&self) -> u32 {
        self.request_cap
    }

    /// Opens a stream and sends `envelope` (an encoded `Envelope`) as its `REQUEST`; with `end_stream` the lb's half
    /// closes on it. Returns once the frame is sent, or the refusal. This is a Dispatch's open: after the REQUEST the
    /// session polls briefly for storage's answer (`Sock::arm_poll`), which a META call ([`Client::open_unary`]) does
    /// not.
    ///
    /// # Errors
    /// [`OpenError`]: the machine's refusal, an envelope over `max_frame_body`, or a session that ended.
    pub(crate) async fn open(
        &self,
        envelope: Zeroizing<Vec<u8>>,
        end_stream: bool,
    ) -> Result<Stream, OpenError> {
        self.open_within(envelope, end_stream, None, true).await
    }

    /// (P5-3d-2) A unary call ([`Client::open`] with `end_stream`) whose forwarded budget is `budget`: storage must end
    /// the stream within it (SEAM-08 INV-RPC-27), plus [`ANSWER_GRACE`]. The caller may stop waiting at the budget; the
    /// stream's slot is then released by storage's late answer, and a stream storage still holds past the grace ends
    /// the session (module documentation, "Overdue").
    ///
    /// # Errors
    /// As [`Client::open`].
    pub(crate) async fn open_unary(
        &self,
        envelope: Zeroizing<Vec<u8>>,
        budget: Duration,
    ) -> Result<Stream, OpenError> {
        self.open_within(envelope, true, Some(budget), false).await
    }

    async fn open_within(
        &self,
        envelope: Zeroizing<Vec<u8>>,
        end_stream: bool,
        answer_within: Option<Duration>,
        poll: bool,
    ) -> Result<Stream, OpenError> {
        // SEAM-13 INV-ID-11: (WP-D3-17 L2b) the lb checks its storage peer before it dispatches; O(1), no I/O
        if self.gate.as_ref().is_some_and(|g| g.check().is_err()) {
            return Err(OpenError::NotAdmitted);
        }
        let (reply, answer) = oneshot::channel();
        self.commands
            .send(Command::Open {
                envelope,
                end_stream,
                answer_within,
                poll,
                reply,
            })
            .await
            .map_err(|_| OpenError::Lost)?;
        let (id, frames) = answer.await.map_err(|_| OpenError::Lost)??;
        Ok(Stream {
            id,
            frames,
            commands: self.commands.clone(),
            owed: 0,
            batch: self.credit_batch,
        })
    }
}

// the bed's session and META tests (their harness is the bed's)
#[cfg(all(test, feature = "bed-file-identity"))]
impl Client {
    /// Resolves once the session task has ended (its command queue is gone). Lets a test hold every credit back
    /// until the session has acted on all of storage's frames.
    pub(crate) async fn closed(&self) {
        self.commands.closed().await;
    }

    /// (P5-3d-2) A client on a session task that never runs: its command queue is held open and never read, so
    /// [`Client::open`] waits forever. The META deadline test uses it to prove the deadline covers the open (#652 review
    /// MED-1). The returned guard keeps the queue open.
    pub(crate) fn stalled(features: FeatureSet) -> (Client, Box<dyn core::any::Any + Send>) {
        let (commands, queue) = mpsc::channel(COMMAND_QUEUE);
        let request_cap = nv_stx_rpc::exec::FRAME_BODY_MAX;
        (
            Client {
                commands,
                features,
                request_cap,
                credit_batch: 1,
                gate: None,
            },
            Box::new(queue),
        )
    }

    /// Whether `other` is a handle on the same session task.
    pub(crate) fn same(&self, other: &Client) -> bool {
        self.commands.same_channel(&other.commands)
    }

    /// D503: a client on a session whose storage node is down, as the lb sees it before anything is marked: every open
    /// is dropped unanswered, so it fails `Lost` before any answer. The count is the opens it saw. Spawns its drain, so
    /// it needs a runtime.
    pub(crate) fn lost(features: FeatureSet) -> (Client, Arc<std::sync::atomic::AtomicUsize>) {
        let (commands, mut queue) = mpsc::channel::<Command>(COMMAND_QUEUE);
        let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let n = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Some(c) = queue.recv().await {
                n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                drop(c);
            }
        });
        (
            Client {
                commands,
                features,
                request_cap: nv_stx_rpc::exec::FRAME_BODY_MAX,
                credit_batch: 1,
                gate: None,
            },
            seen,
        )
    }
}

/// WP-D3-17 L2b (MED 2): a client held to `gate` on a session task the test plays ([`GatedQueue`]), for the product
/// build's session tests.
#[cfg(all(test, not(feature = "bed-file-identity")))]
impl Client {
    pub(crate) fn test_gated(gate: Arc<super::PeerGate>) -> (Client, GatedQueue) {
        let (commands, queue) = mpsc::channel(COMMAND_QUEUE);
        (
            Client {
                commands,
                features: FeatureSet::default(),
                request_cap: nv_stx_rpc::exec::FRAME_BODY_MAX,
                credit_batch: 1,
                gate: Some(gate),
            },
            GatedQueue(queue),
        )
    }
}

/// The session task's end of [`Client::test_gated`]: what reached it.
#[cfg(all(test, not(feature = "bed-file-identity")))]
pub(crate) struct GatedQueue(mpsc::Receiver<Command>);

#[cfg(all(test, not(feature = "bed-file-identity")))]
impl GatedQueue {
    /// Whether a request reached the session task within 10 s (it is answered `Lost`, so the open returns).
    pub(crate) async fn opened(&mut self) -> bool {
        match tokio::time::timeout(Duration::from_secs(10), self.0.recv()).await {
            Ok(Some(Command::Open { reply, .. })) => {
                let _ = reply.send(Err(OpenError::Lost));
                true
            }
            _ => false,
        }
    }

    /// Whether nothing reached the session task.
    pub(crate) fn nothing_sent(&mut self) -> bool {
        self.0.try_recv().is_err()
    }
}

/// One of the lb's open streams: its frames, in order.
pub(crate) struct Stream {
    id: u64,
    frames: mpsc::Receiver<Item>,
    commands: mpsc::Sender<Command>,
    /// Credits for events already handed over, returned before the next wait once they reach `batch`.
    owed: u32,
    /// The session's `credit_batch` (at least 1).
    batch: u32,
}

impl core::fmt::Debug for Stream {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Stream")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

#[allow(
    dead_code,
    reason = "called by the lb.s3 pipeline from WP-D0-16 P5-3d-2; exercised by the session and META tests"
)]
impl Stream {
    /// The stream id.
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    /// The next frame of this stream. Every `EVENT` handed over earns storage one control-event credit back, returned
    /// before this call waits for the next frame (§3.12) once `credit_batch` of them are owed, so storage's allowance
    /// follows what the caller has consumed and never drops below `initial - batch + 1` while the caller waits; a
    /// small operation's events cost no STREAM_CREDIT. Cancel-safe: a cancelled call loses neither a frame nor a credit.
    ///
    /// # Errors
    /// The [`Ending`] of a stream that ended without its terminal frame.
    pub(crate) async fn recv(&mut self) -> Result<Inbound, Ending> {
        if self.owed >= self.batch {
            // SEAM-08 INV-RPC-16: the credit goes back only once the caller has taken the event; a session that is gone
            // takes none, and the wait below reports it
            if let Ok(permit) = self.commands.reserve().await {
                permit.send(Command::Credit {
                    stream: self.id,
                    events: self.owed,
                });
            }
            self.owed = 0;
        }
        match self.frames.recv().await {
            Some(Item::Frame(f)) => {
                if let Inbound::Event { end: false, .. } = f {
                    self.owed = self.owed.saturating_add(1);
                }
                Ok(f)
            }
            Some(Item::End(e)) => Err(e),
            None => Err(Ending::Lost),
        }
    }

    /// (pilot, goal 1) Sends `body` (one encoded `StreamEvent`) as an EVENT of the lb's on this stream, spending one of
    /// the lb's control-event credits; with `end` the lb's half closes on it. Returns once the frame is sent.
    ///
    /// # Errors
    /// [`EventError`]; `NoCredit` sends nothing and may be retried once storage returns a credit.
    pub(crate) async fn send_event(
        &self,
        body: impl Into<EventBody>,
        end: bool,
    ) -> Result<(), EventError> {
        self.queue_event(body, end).await?.sent().await
    }

    /// [`Stream::send_event`] without the wait: the EVENT is queued on the session task, in order after every command
    /// queued before it, and [`EventSent::sent`] gives the session task's answer later. A PUT posts its next window
    /// while the previous one is being sent (b1, 64 MiB at c1: the wait was 40 of the body's 230 ms).
    ///
    /// # Errors
    /// [`EventError::Lost`] when the session ended; every other refusal comes from [`EventSent::sent`].
    pub(crate) async fn queue_event(
        &self,
        body: impl Into<EventBody>,
        end: bool,
    ) -> Result<EventSent, EventError> {
        let (reply, answer) = oneshot::channel();
        self.commands
            .send(Command::Event {
                stream: self.id,
                body: body.into(),
                end,
                reply,
            })
            .await
            .map_err(|_| EventError::Lost)?;
        Ok(EventSent(answer))
    }

    /// (pilot, goal 1; review H2) Gives this stream up: the lb's half, if still open, is closed by a CANCEL (`cancel`,
    /// an encoded `Cancel`) with END_STREAM, and the rest of storage's frames are drained, each EVENT's credit
    /// returned, until storage ends its half. Either way the session frees the stream (SEAM-08 §3.17), so an abandoned
    /// operation never holds a slot of the session's `rpc.max_streams_per_session`. A stream already ended is left as
    /// it is. Never blocks: the work runs on its own task (callable from `Drop`); outside a runtime it sends the CANCEL
    /// only, best effort.
    pub(crate) fn abandon(&mut self, cancel: Zeroizing<Vec<u8>>) {
        self.abandon_then(cancel, || {});
    }

    /// [`Self::abandon`], then `on_end` once the drain reaches the frame that ends storage's half: storage sends nothing
    /// on this stream after it (operator q44 R-E: a relay GET's slots go back to the pool there). If that frame never
    /// comes (the session ends, or no runtime runs the drain), `on_end` is dropped uncalled.
    pub(crate) fn abandon_then(
        &mut self,
        cancel: Zeroizing<Vec<u8>>,
        on_end: impl FnOnce() + Send + 'static,
    ) {
        self.abandon_within(cancel, None, on_end);
    }

    /// Whether storage's half of this stream has ended and every frame of it was taken: nothing more comes on it.
    pub(crate) fn is_ended(&self) -> bool {
        self.frames.is_closed() && self.frames.is_empty()
    }

    /// [`Self::abandon_then`] with the drain bounded: when `idle` passes with no frame from storage on this stream (it
    /// hung, its terminal frame never coming), the session is retired ([`Command::Retire`]: its task ends as lost, so
    /// `main` marks its place lost and re-establishes it) and `on_end` is dropped uncalled, so whatever it holds is
    /// released, never kept for good by a stream storage does not end. `None`: unbounded, as `abandon_then`.
    pub(crate) fn abandon_within(
        &mut self,
        cancel: Zeroizing<Vec<u8>>,
        idle: Option<Duration>,
        on_end: impl FnOnce() + Send + 'static,
    ) {
        let stream = self.id;
        let commands = self.commands.clone();
        let owed = core::mem::take(&mut self.owed);
        // the stream's queue moves to the drainer; this handle keeps a closed one
        let (_closed, empty) = mpsc::channel(1);
        let mut frames = core::mem::replace(&mut self.frames, empty);
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            let _ = commands.try_send(Command::Abandon {
                stream,
                body: cancel,
            });
            return;
        };
        rt.spawn(async move {
            if commands
                .send(Command::Abandon {
                    stream,
                    body: cancel,
                })
                .await
                .is_err()
            {
                return;
            }
            let credit = |events| Command::Credit { stream, events };
            if owed > 0 && commands.send(credit(owed)).await.is_err() {
                return;
            }
            // SEAM-08 INV-RPC-16: the drained events' credits go back, so storage can reach its terminal frame
            loop {
                let next = match idle {
                    None => frames.recv().await,
                    Some(idle) => match tokio::time::timeout(idle, frames.recv()).await {
                        Ok(next) => next,
                        Err(_) => {
                            tracing::warn!(
                                stream,
                                idle_ms = u64::try_from(idle.as_millis()).unwrap_or(u64::MAX),
                                "lb: storage did not end an abandoned exec stream within its bound; the session is retired"
                            );
                            // the retirement is queued ahead of anything a waiter for `on_end`'s release sends next
                            let _ = commands.send(Command::Retire).await;
                            return;
                        }
                    },
                };
                let Some(Item::Frame(f)) = next else {
                    return;
                };
                match f {
                    Inbound::Event { end: false, .. } => {
                        if commands.send(credit(1)).await.is_err() {
                            return;
                        }
                    }
                    Inbound::Event { end: true, .. }
                    | Inbound::Response { end: true, .. }
                    | Inbound::Cancel { end: true, .. } => {
                        on_end();
                        return;
                    }
                    Inbound::Response { .. } | Inbound::Cancel { .. } => {}
                }
            }
        });
    }
}

/// [`super::serve`].
pub(crate) fn serve(
    r: Live,
    stop: impl Future<Output = ()>,
) -> (Client, impl Future<Output = Held>) {
    serve_draining(r, stop, std::future::pending())
}

/// [`serve`], also draining on `drain` (WP-D3-17 L2a review M1, a session replaced make-before-break): once `drain`
/// resolves to a deadline, the session waits until no caller holds it (the pool and the META client hold its
/// successor, so it takes no new request) and no stream is open, then sends its GOAWAY (no open streams: it closes `OK`)
/// and ends [`Held::Stopped`]. Its open streams run to their own ends meanwhile, however long, never cut by a timer;
/// the deadline (the old decision's `not_after`, after which storage refuses its dispatches) bounds the drain, as
/// `stop` does: GOAWAY, and every stream still open ends [`Ending::Lost`].
pub(crate) fn serve_draining(
    r: Live,
    stop: impl Future<Output = ()>,
    drain: impl Future<Output = tokio::time::Instant>,
) -> (Client, impl Future<Output = Held>) {
    let (commands, queue) = mpsc::channel(COMMAND_QUEUE);
    let client = Client {
        commands,
        features: r.negotiated.features,
        request_cap: r.request_cap(),
        credit_batch: nv_stx_rpc::machine::credit_batch(r.negotiated.limits.initial_event_credits),
        gate: r.gate.clone(),
    };
    (client, run(r, queue, stop, drain))
}

/// What woke the task.
enum Wake {
    Stop,
    /// The drain began (`serve_draining`), bounded by this deadline.
    Drain(tokio::time::Instant),
    Command(Option<Command>),
    Frame(Rx),
    Tick,
}

/// The routes of the lb's open streams, by id.
type Routes = HashMap<u64, mpsc::Sender<Item>>;

/// Sends the session's GOAWAY (`DRAIN`) when it is Ready or already draining.
async fn goaway(conn: &mut Conn) {
    let phase = conn.session.phase();
    if phase == Phase::Ready || phase == Phase::Draining {
        let now = conn.now();
        let goaway = conn.session.start_drain(GoAwayReason::Drain, now);
        let _ = conn.run_actions(goaway).await;
    }
}

async fn run(
    mut r: Live,
    mut queue: mpsc::Receiver<Command>,
    stop: impl Future<Output = ()>,
    drain: impl Future<Output = tokio::time::Instant>,
) -> Held {
    let mut stop = std::pin::pin!(stop);
    let mut drain = std::pin::pin!(drain);
    // WP-D3-17 L2a review M1: set once the drain began, its bound (the replaced session's decision's not_after)
    let mut drain_until: Option<tokio::time::Instant> = None;
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut routes = Routes::new();
    let mut dues = Dues::new();
    let mut callers = true;
    let mut heard = r.conn.sock.progress();
    // SEAM-08 INV-RPC-16: a stream's queue holds the events its credits allow plus its terminal frame
    let depth = usize::try_from(r.negotiated.limits.initial_event_credits)
        .unwrap_or(usize::MAX)
        .saturating_add(1);
    loop {
        // only cancel-safe waits here; the step below always runs to completion
        let bound = drain_until;
        let until = async move {
            match bound {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        let wake = tokio::select! {
            () = &mut stop => Wake::Stop,
            at = &mut drain, if drain_until.is_none() => Wake::Drain(at),
            // the drain's bound: as a stop (SEAM-13 INV-ID-09: never served past the old decision's not_after)
            () = until => Wake::Stop,
            c = queue.recv(), if callers => Wake::Command(c),
            p = r.conn.sock.recv() => Wake::Frame(p),
            _ = tick.tick() => Wake::Tick,
        };
        let step = match wake {
            Wake::Stop => {
                if drain_until.is_some() && !routes.is_empty() {
                    tracing::warn!(
                        open = routes.len(),
                        "lb: a replaced storage session reached its decision's not_after with streams open; GOAWAY, \
                         and they end as lost"
                    );
                }
                goaway(&mut r.conn).await;
                return Held::Stopped;
            }
            Wake::Drain(at) => {
                drain_until = Some(at);
                tracing::info!(
                    open = routes.len(),
                    bound_ms = u64::try_from(
                        at.saturating_duration_since(tokio::time::Instant::now())
                            .as_millis()
                    )
                    .unwrap_or(u64::MAX),
                    "lb: a replaced storage session drains: it takes no new request, its open streams run to their \
                     ends, then GOAWAY"
                );
                Ok(())
            }
            Wake::Command(None) => {
                // every handle is gone; the session is still held until it is lost or stopped
                callers = false;
                Ok(())
            }
            Wake::Command(Some(c)) => command(&mut r.conn, &mut routes, &mut dues, c, depth).await,
            Wake::Frame(p) => {
                let fed = frame(&mut r.conn, &mut routes, p).await;
                if fed.is_ok() {
                    // storage's next packet (a stream's next window) or the client's next request is likely soon: the
                    // receive polls briefly instead of parking, which keeps this worker out of C6 for either (the
                    // Dispatch window's tail, bounded the same way; ab36, XO 9 November 2026)
                    r.conn.sock.arm_tail();
                }
                fed
            }
            Wake::Tick => {
                // SEAM-13 INV-ID-11: (CT-ID-12) a storage the feed revoked is closed on its established session, open
                // streams and all, within one tick of the entry's apply (never only refused at its next request)
                if let Some(g) = r.gate.as_ref().filter(|g| g.check().is_err()).cloned() {
                    let open = routes.len();
                    let e = close_revoked(&mut r.conn, &g, open).await;
                    hand_back(&mut r.conn, &mut routes);
                    // every route is dropped with the task: each open stream's caller sees Ending::Lost
                    return Held::Lost(e);
                }
                let now = r.conn.now();
                // a packet received from storage since the last tick is a frame received for liveness, even
                // if it still waits in the queue (this task was held in a send to a full socket, or the tick won the
                // select): storage that is still sending is alive
                let p = r.conn.sock.progress();
                if p != heard {
                    heard = p;
                    r.conn.session.heard(now);
                }
                let actions = r.conn.session.poll(now);
                match r.conn.run_actions(actions).await {
                    Ok(()) => overdue(&mut r.conn, &mut dues).await,
                    Err(e) => Err(e),
                }
            }
        };
        hand_back(&mut r.conn, &mut routes);
        if let Err(e) = step {
            // every route is dropped with the task: each open stream's caller sees Ending::Lost
            return Held::Lost(e);
        }
        // WP-D3-17 L2a review M1: drained once no caller can open another stream on it (a request between its
        // ReserveCredits and its Dispatch still holds a handle) and every stream has ended; the GOAWAY then finds no
        // open stream and the session closes OK
        if drain_until.is_some()
            && !callers
            && routes.is_empty()
            && r.conn.session.open_streams().is_empty()
        {
            tracing::info!("lb: a replaced storage session drained; GOAWAY");
            goaway(&mut r.conn).await;
            return Held::Stopped;
        }
    }
}

// SEAM-13 INV-ID-11: (CT-ID-12) the session tick is the revocation check's period, so it must not exceed the close budget
const _: () = assert!(
    TICK.as_millis() <= nv_stx_identity::revocation::watch::WATCH_TICK.as_millis(),
    "the session tick bounds CT-ID-12's close: it must not exceed watch::WATCH_TICK"
);

/// SEAM-13 CT-ID-12 (INV-ID-10, INV-ID-11; §3.16 rule 2): an entry the revocation feed applied revokes storage's decision
/// of this Ready session ([`super::PeerGate`]), so the session is closed, not only refused at its next request. The
/// session task looks at the gate every [`TICK`] (250 ms), so the close follows the apply within one tick; the budget is
/// `watch::WATCH_TICK` (1 s; SEAM-13 and SEAM-08 name no detection budget, see its documentation), and the drain budget is
/// 0 (SEAM-08 §3.6 rule 11: `REVOKED` drains with none). The close is the existing wire: GOAWAY `REVOKED` (4), so storage
/// knows the lb's streams above the mark were never processed, then the SESSION_ERROR `FAILED` `ID_ADMISSION_REVOKED` the
/// lb sends a revoked storage at HELLO_ACK. The open streams end [`Ending::Lost`] with the task (a PUT reconciles, never
/// replays); the supervisor re-establishes the session, which HELLO_ACK refuses while the entry stands, and every later
/// open on this session's [`Client`] is `NotAdmitted` at the gate. Logged at warn with the side, storage's node and
/// decision (its admission id and generation) and the open stream count; never a key or the decision's bytes.
async fn close_revoked(conn: &mut Conn, gate: &super::PeerGate, open: usize) -> SessionError {
    let d = &gate.check.decision().common;
    tracing::warn!(
        side = "lb",
        peer = "storage",
        // INV-ID-11: the lb's own decision revoked closes it too (the lb fences itself)
        revoked = if gate.own_revoked() { "lb" } else { "storage" },
        peer_node = %super::hex(&d.node_id),
        peer_admission = %super::hex(&d.admission_id),
        peer_admission_generation = d.generation,
        open_streams = open,
        code = IdCode::AdmissionRevoked.as_str(),
        "storage's admission decision of this session is revoked by the feed: GOAWAY REVOKED and the session is closed \
         (CT-ID-12)"
    );
    let now = conn.now();
    let goaway = conn.session.start_drain(GoAwayReason::Revoked, now);
    let _ = conn.run_actions(goaway).await;
    conn.refuse_identity((
        gate.check()
            .err()
            .unwrap_or("storage's admission decision is revoked"),
        super::registered(IdCode::AdmissionRevoked),
    ))
    .await
}

/// Fails the callers of the streams the machine handed back.
fn hand_back(conn: &mut Conn, routes: &mut Routes) {
    for (id, ending) in conn.ended.drain(..) {
        if let Some(tx) = routes.remove(&id) {
            // a full queue cannot take the ending; dropping the route still ends the stream (Lost)
            let _ = tx.try_send(Item::End(ending));
        }
    }
}

/// (P5-3d-2) A unary stream past this long after its forwarded budget, still held open by storage, ends the session.
pub(crate) const ANSWER_GRACE: Duration = Duration::from_secs(1);

/// The instant by which storage must have ended each unary stream the lb opened, by id (bounded by `max_streams`:
/// an entry exists only for a stream the machine holds open).
type Dues = HashMap<u64, std::time::Instant>;

/// (P5-3d-2, #652 review: a timed-out META call must not hold its stream slot) Storage answers every META call within
/// the budget its envelope carries (SEAM-08 INV-RPC-27), so a call the lb stopped waiting for still ends, and its late
/// answer releases the machine's slot (`reap`). The lb cannot end its side early: its half closed with the REQUEST,
/// and SEAM-08 defines no cancel of a half-closed stream (#652 review MED-2, an open SEAM-08 item); releasing the slot
/// on its own would break storage's per-direction `max_streams` count (§3.6 rule 9). A stream storage still holds
/// [`ANSWER_GRACE`] past its budget is therefore a broken peer: the session ends with `DEADLINE_EXCEEDED`, never a
/// table that fills while PING keeps the session alive.
async fn overdue(conn: &mut Conn, dues: &mut Dues) -> Result<(), SessionError> {
    if dues.is_empty() {
        return Ok(());
    }
    let open = conn.session.open_streams();
    dues.retain(|id, _| open.contains(id));
    let now = std::time::Instant::now();
    let Some(&late) = dues.iter().find(|(_, due)| now > **due).map(|(id, _)| id) else {
        return Ok(());
    };
    tracing::error!(
        stream = late,
        "storage held a META stream past its budget and grace (SEAM-08 INV-RPC-27); the session ends"
    );
    let status = RpcStatus::DeadlineExceeded;
    let actions = conn
        .session
        .session_error(status, &nv_stx_rpc::machine::session_error_for(status));
    let _ = conn.run_actions(actions).await;
    Err(SessionError::Protocol {
        status,
        rule: "storage held a META stream past its budget",
    })
}

async fn command(
    conn: &mut Conn,
    routes: &mut Routes,
    dues: &mut Dues,
    c: Command,
    depth: usize,
) -> Result<(), SessionError> {
    match c {
        Command::Open {
            envelope,
            end_stream,
            answer_within,
            poll,
            reply,
        } => {
            let opened = open(conn, &envelope, end_stream).await?;
            if poll && opened.is_ok() {
                // a Dispatch went out: storage's answer is due, so the next receives spin briefly for it
                conn.sock.arm_poll();
            }
            let answer = opened.map(|id| {
                let (tx, rx) = mpsc::channel(depth);
                routes.insert(id, tx);
                if let Some(d) = answer_within {
                    let due = std::time::Instant::now()
                        .checked_add(d.saturating_add(ANSWER_GRACE))
                        .unwrap_or_else(std::time::Instant::now);
                    dues.insert(id, due);
                }
                (id, rx)
            });
            // a caller that has gone leaves the route closed; its frames are dropped on arrival
            let _ = reply.send(answer);
            Ok(())
        }
        Command::Credit { stream, events } => match conn.session.grant_credit(stream, events) {
            Ok(a) => conn.run_actions(vec![a]).await,
            // the stream ended (or storage's half closed): a credit for it is moot
            Err(_) => Ok(()),
        },
        Command::Event {
            stream,
            body,
            end,
            reply,
        } => {
            let sent = event(conn, stream, &body, end).await?;
            let _ = reply.send(sent);
            Ok(())
        }
        Command::Abandon { stream, body } => cancel(conn, stream, &body).await,
        Command::Retire => Err(SessionError::Local(
            "storage did not end an abandoned exec stream: the session is retired",
        )),
    }
}

/// (review H2) The lb's CANCEL with END_STREAM on `stream`, when its half is still open; nothing otherwise (a REQUEST
/// or EVENT already closed it, or the stream is gone). The error ends the session.
async fn cancel(conn: &mut Conn, stream: u64, body: &[u8]) -> Result<(), SessionError> {
    let limits = conn.session.decode_limits();
    let Some(len) = u32::try_from(body.len())
        .ok()
        .filter(|l| *l <= limits.body_bound())
        .filter(|_| nv_stx_rpc::exec::body_within_bound(FrameType::Cancel, body))
    else {
        return Ok(());
    };
    // SEAM-08 INV-RPC-16: the lb's half closes with the CANCEL and storage answers CANCELLED, so the stream's slot frees
    // (§3.17)
    if conn.session.local_end(stream).is_err() {
        return Ok(());
    }
    let header = FrameHeader::new(FrameType::Cancel, END_STREAM, stream, len, limits)
        .map_err(|_| SessionError::Local("a CANCEL header the session's limits refuse"))?;
    conn.send_frame(&header, body).await
}

/// Sends one EVENT of the lb's. The outer error ends the session; the inner one refuses the call only.
async fn event(
    conn: &mut Conn,
    stream: u64,
    event_body: &EventBody,
    end: bool,
) -> Result<Result<(), EventError>, SessionError> {
    let body = event_body.as_slice();
    let limits = conn.session.decode_limits();
    // SEAM-08 INV-RPC-28: an EVENT is held to 64 KiB whatever the session agreed (§3.3)
    let Some(len) = u32::try_from(body.len())
        .ok()
        .filter(|l| *l <= limits.body_bound())
        .filter(|_| nv_stx_rpc::exec::body_within_bound(FrameType::Event, body))
    else {
        return Ok(Err(EventError::TooLarge));
    };
    // SEAM-08 INV-RPC-16: the machine spends one of the lb's credits; none left refuses, it never sends past them
    match conn.session.send_event(stream) {
        Ok(()) => {}
        Err(LocalError::NoCredit) => return Ok(Err(EventError::NoCredit)),
        Err(_) => return Ok(Err(EventError::NoStream)),
    }
    let flags = if end { END_STREAM } else { 0 };
    let header = FrameHeader::new(FrameType::Event, flags, stream, len, limits)
        .map_err(|_| SessionError::Local("an EVENT header the session's limits refuse"))?;
    conn.send_event_frame(&header, event_body).await?;
    if end {
        conn.session
            .local_end(stream)
            .map_err(|_| SessionError::Local("local_end on a stream whose EVENT was just sent"))?;
    }
    Ok(Ok(()))
}

/// Opens one stream and sends its REQUEST. The outer error ends the session; the inner one refuses the call only.
async fn open(
    conn: &mut Conn,
    envelope: &[u8],
    end_stream: bool,
) -> Result<Result<u64, OpenError>, SessionError> {
    let limits = conn.session.decode_limits();
    // checked before the machine opens a stream, so a refused body never leaves a stream half open. SEAM-08
    // INV-RPC-28: within the agreed max_frame_body and the kernel's packet bound, and over 64 KiB only for a
    // CompleteMultipartUpload Dispatch (§3.3), the bound storage's machine holds the lb to
    let Some(len) = u32::try_from(envelope.len())
        .ok()
        .filter(|l| *l <= conn.request_cap())
        .filter(|_| nv_stx_rpc::exec::body_within_bound(FrameType::Request, envelope))
    else {
        return Ok(Err(OpenError::TooLarge));
    };
    // SEAM-08 INV-RPC-28: (S4.7) the stream's RESPONSE bound is chosen from this REQUEST's service and method (only a
    // META ReadPolicyState answer and, S3.5 slice 3b-i, a ResolveRead plan may pass 64 KiB), so the machine checks each
    // RESPONSE from its header alone. The lb
    // encodes every envelope itself; one that is not a field sequence is refused unsent, as an oversized one
    let Some((service, method)) = nv_stx_rpc::exec::request_kind(envelope) else {
        return Ok(Err(OpenError::TooLarge));
    };
    // SEAM-08 INV-RPC-16: the machine bounds the lb's open streams by the negotiated max_streams; a full table refuses
    // the call, it never evicts an open stream
    let id = match conn.session.open_stream_for(service, method) {
        Ok(id) => id,
        Err(e) => return Ok(Err(OpenError::from_machine(e))),
    };
    let flags = if end_stream { END_STREAM } else { 0 };
    let header = FrameHeader::new(FrameType::Request, flags, id, len, limits)
        .map_err(|_| SessionError::Local("a REQUEST header the session's limits refuse"))?;
    conn.send_frame(&header, envelope).await?;
    if end_stream {
        // the lb's half closed with the REQUEST (a unary call)
        conn.session
            .local_end(id)
            .map_err(|_| SessionError::Local("local_end on the stream just opened"))?;
    }
    Ok(Ok(id))
}

/// One received event: the frame is fed to the machine, then (if the machine accepted it and it is a stream frame of
/// the lb's) routed to its stream. The session's frame buffer is wiped either way.
async fn frame(conn: &mut Conn, routes: &mut Routes, got: Rx) -> Result<(), SessionError> {
    let (h, n) = conn.take(got).await?;
    let fed = conn.feed(h, n).await;
    if fed.is_ok() {
        route(conn, routes, h, n);
    }
    // a frame no stream took (a control frame, a refused one); a routed frame moved to its Body, which wipes it
    conn.wipe(n);
    fed
}

fn route(conn: &mut Conn, routes: &mut Routes, h: FrameHeader, n: usize) {
    let id = h.stream_id();
    let end = h.flags() & END_STREAM != 0;
    let make: fn(Body, bool) -> Inbound = match h.frame_type() {
        FrameType::Response => |body, end| Inbound::Response { body, end },
        FrameType::Event => |body, end| Inbound::Event { body, end },
        FrameType::Cancel => |body, end| Inbound::Cancel { body, end },
        _ => return,
    };
    // the machine accepted it, so it is an open stream; one the lb did not open (storage's own REQUEST) has no route
    let Some(tx) = routes.get(&id) else {
        return;
    };
    // the frame moves to its stream as it is (no copy); the session's buffer is left empty
    let mut frame = std::mem::take(&mut *conn.buf);
    frame.truncate(n);
    let body = Body::pooled(frame, HEADER_LEN, Arc::clone(conn.sock.pool()));
    match tx.try_send(Item::Frame(make(body, end))) {
        Ok(()) if end => {
            routes.remove(&id);
        }
        Ok(()) => {}
        Err(TrySendError::Closed(_)) => {
            routes.remove(&id);
        }
        Err(TrySendError::Full(_)) => {
            // SEAM-08 INV-RPC-16: a stream queue never grows past its bound; that stream fails (Lost), the others go on
            routes.remove(&id);
            tracing::warn!(
                stream = id,
                "a storage stream frame found its queue full; the stream is failed"
            );
        }
    }
}
