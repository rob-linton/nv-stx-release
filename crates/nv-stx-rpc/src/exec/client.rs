//! The lb's sans-I/O operation machine for one relayed GET or PUT (SEAM-08 0.6 §3.13, §3.14 "LB-side operation state
//! machine", §3.17, §3.19).
//!
//! The service selects the worker, owns the sockets and the window buffers, and feeds this machine each step and
//! each received exec message; the machine decides whether the step is allowed now and what follows. Window credits
//! (grant, post, release, stall) stay in `nv-stx-transport`'s `GrantLedger`/`SenderWindows` (SEAM-09 §3.9): this
//! machine owns the phase order, the stream's byte count, the single alternate, the permit and the Reconcile of an
//! uncertain outcome. Nothing here reads a clock or does I/O.

use crate::exec::{
    self, CANCEL_CLIENT_ABORT, CANCEL_DEADLINE, CANCEL_PAYLOAD_INVALID, ExecError, TargetKind,
};
use crate::permit::{self, PermitKey};
use crate::proto;
use crate::proto::exec as px;
use crate::status::RpcStatus;

/// The head the lb resolved through C2 `ResolveRead` (§3.13): the version a GET is pinned to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedHead {
    /// The internal generation (16 bytes).
    pub internal_generation: Vec<u8>,
    /// The object's length.
    pub length: u64,
    /// The object's ETag.
    pub etag: Vec<u8>,
}

/// Where the operation is (§3.14 diagram, plus `StreamEnded` for a GET and `Terminated` for a GET cut after the first
/// client byte).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Choosing a worker.
    Selecting,
    /// `ReserveCredits` sent.
    Reserving,
    /// `Dispatch` sent, no `Accepted` yet.
    Dispatched,
    /// `Accepted` received; payload windows flow.
    Streaming,
    /// GET: the worker's `StreamEnd` arrived; `Completed` is next.
    StreamEnded,
    /// PUT: `StreamEnd` and the permit sent; `Completed` is next.
    PermitSent,
    /// PUT: the session was lost or the deadline passed after the permit; a `Reconcile` decides.
    Uncertain,
    /// Terminal: the worker reported the outcome.
    Completed,
    /// Terminal: the operation failed.
    Failed,
    /// Terminal: declined twice; a retryable overload for the client (SEAM-07 `SlowDown`).
    Overloaded,
    /// Terminal: a GET whose response bytes had started was cut (no other version is spliced, §3.13).
    Terminated,
}

impl State {
    fn terminal(self) -> bool {
        matches!(
            self,
            State::Completed | State::Failed | State::Overloaded | State::Terminated
        )
    }
}

/// Why an operation failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The worker refused with this status before `Accepted`, or `Completed` never came for it.
    Status(RpcStatus),
    /// The client disconnected or aborted.
    ClientAbort,
    /// The upload body was invalid (signature, trailer, checksum or length).
    PayloadInvalid,
    /// GET: the worker's `HeadConfirm` is not the resolved head.
    HeadMismatch,
    /// PUT: the session was lost before the permit; the client retries as a new request (§3.19).
    SessionLostBeforePermit,
    /// The lb's deadline passed before the permit.
    Deadline,
    /// PUT: `Reconcile` fenced the commit; nothing was published.
    Fenced,
    /// Pilot multipart: the session was lost after a unary Create, Abort or Complete was dispatched. It may have
    /// committed, and re-sending it is not idempotent, so the outcome is unknown and it is never replayed.
    OutcomeUnknown,
}

/// A refused input: wrong order, or a message that fails its check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrderError {
    /// The input is not allowed in this state.
    NotNow {
        /// The input.
        input: &'static str,
        /// The state it arrived in.
        state: State,
    },
    /// The input is allowed, but its body fails its check.
    Invalid(ExecError),
    /// A byte count rule failed (offsets not contiguous, past the expected length, or a total that differs).
    Bytes {
        /// The rule.
        rule: &'static str,
    },
}

/// What the service does next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// Nothing to send; carry on.
    Continue,
    /// Select a worker and reserve again, with a new `route_attempt` (the single alternate is now used).
    Reselect,
    /// Send this `Dispatch` next (after a grant): the service builds it with the grant.
    Dispatch,
    /// GET: the `HeadConfirm` matched; the HTTP response headers may now be sent (§3.13).
    HeadersMayBeSent,
    /// Send these stream events, in order.
    Send(Vec<px::StreamEvent>),
    /// Send this `Cancel` on the stream, then report the failure.
    Cancel(px::Cancel, Failure),
    /// Send this `Reconcile` (EXEC method 4) to any storage worker of the namespace; never replay the body.
    Reconcile(px::Reconcile),
    /// Terminal: the worker's outcome.
    Done(px::outcome::Kind),
    /// Terminal: the operation failed.
    Fail(Failure),
    /// Terminal: declined twice; answer the client with a retryable overload.
    Overloaded,
    /// Terminal: cut the GET response (its bytes had started).
    Terminate,
}

#[derive(Clone, Debug)]
enum Kind {
    Read {
        /// The head the lb resolved; `None` (B3) until the worker's `HeadConfirm` names the version it resolved.
        head: Option<ResolvedHead>,
        /// The object offset of the first byte (SEAM-09 §3.9: `logical_offset` is the object's): 0 for a whole GET.
        start: u64,
        expected: u64,
        client_bytes_sent: bool,
    },
    /// A single-shot PUT, or (pilot multipart, `part` set) an UploadPart, which streams exactly as a PUT does.
    Put {
        stream_end_sent: bool,
        part: Option<PartOf>,
    },
    /// XO ruling R2: a unary key DELETE of the generation the lb resolved (`DeleteTarget.generation`): no `Accepted`,
    /// no stream event, then `Completed`.
    Delete { generation: Vec<u8> },
    /// (S4.6 tagging slice 2) A unary Put/DeleteObjectTagging of the generation the lb resolved
    /// (`MetadataTarget.generation`): no `Accepted`, no stream event, then `Completed`. Idempotent and generation-bound,
    /// so a lost session takes the single alternate as a DELETE does.
    Metadata { generation: Vec<u8> },
    /// Bucket ops: a unary CreateBucket or DeleteBucket (`TargetIdentity::Bucket`): no `Accepted`, no stream event,
    /// then `Completed` with `BucketDone`.
    Bucket,
    /// (S1.14 task 3, pilot) A unary CreateTenantPrincipal (`TargetIdentity::Principal`): no `Accepted`, no stream
    /// event, then `Completed` with `PrincipalDone`. Never re-sent once dispatched: storage mints new IDs each time, so
    /// a re-sent create could make a second principal.
    Principal,
    /// (S4.6 writer locks, pilot) A unary WriterLock Acquire, Heartbeat or Release (`TargetIdentity::WriterLock`): no
    /// `Accepted`, no stream event, then `Completed` with `WriterLockDone`. Never re-sent once dispatched: a re-sent
    /// acquire that had committed meets its own lock (`LK_LOCK_HELD`), and the token it minted would be lost.
    WriterLock,
    /// (S4.7, pilot) A unary Put/Get/Delete/ListIdentityMappings (`TargetIdentity::IdentityMapping`): no `Accepted`, no
    /// stream event, then `Completed` with `IdentityMappingDone`. Never re-sent once dispatched: a re-sent put or
    /// delete that had committed would answer as though it had not (a delete's second attempt finds no mapping).
    IdentityMapping,
    /// (S4.7, WP-D3-07, pilot) A unary Put/Get/DeleteFolderSecurity (`TargetIdentity::FolderSecurity`): no `Accepted`, no
    /// stream event, then `Completed` with `FolderSecurityDone`. Never re-sent once dispatched: a re-sent put or delete
    /// that had committed would answer as though it had not (a delete's second attempt finds no record).
    FolderSecurity,
    /// Pilot multipart: a unary Create or Abort of `upload_id`; its `Completed` is `Meta` naming it.
    Upload { upload_id: Vec<u8> },
    /// Pilot multipart: a unary CompleteMultipartUpload publishing `generation`; its `Completed` is `Committed`.
    Complete { generation: Vec<u8> },
}

/// The upload and part number an UploadPart is for.
#[derive(Clone, Debug)]
struct PartOf {
    upload_id: Vec<u8>,
    part_number: u32,
}

/// One relayed operation on the lb (§3.14).
#[derive(Clone, Debug)]
pub struct Operation {
    kind: Kind,
    state: State,
    scope: proto::EnvelopeScope,
    alternate_used: bool,
    /// The current attempt's `Dispatch` reserves its own credit (OD-RPC-15 (b)): its `DECLINED_OVERLOAD` is the
    /// reservation's decline.
    inline: bool,
    bytes: u64,
    accepted: Option<(px::ExecutionRef, Vec<u8>)>,
    /// (D36 (c), feature bit 20) The windows this PUT's `Dispatch` declared it posts before `Accepted` (k), and how
    /// many it has posted so far.
    early: u32,
    early_posted: u32,
}

impl Operation {
    /// A GET pinned to `head`. `expected_bytes` is the range length for a ranged GET, else `head.length`.
    pub fn read(scope: proto::EnvelopeScope, head: ResolvedHead, expected_bytes: u64) -> Self {
        Self::read_range(scope, head, 0, expected_bytes)
    }

    /// A ranged GET pinned to `head`: `expected_bytes` bytes from object offset `start`, so the first window's
    /// `logical_offset` is `start` (SEAM-09 §3.9: inside the authorised range).
    pub fn read_range(
        scope: proto::EnvelopeScope,
        head: ResolvedHead,
        start: u64,
        expected_bytes: u64,
    ) -> Self {
        Self::new(
            scope,
            Kind::Read {
                head: Some(head),
                start,
                expected: expected_bytes,
                client_bytes_sent: false,
            },
        )
    }

    /// B3: a GET of the current version that the lb did not resolve. The worker resolves it once; the operation adopts
    /// the `HeadConfirm` it answers with (generation, length, ETag) and its `served` range (else the whole object) as
    /// the bytes the stream must deliver, then checks every window against them as for a resolved GET.
    pub fn read_unresolved(scope: proto::EnvelopeScope) -> Self {
        Self::new(
            scope,
            Kind::Read {
                head: None,
                start: 0,
                expected: 0,
                client_bytes_sent: false,
            },
        )
    }

    /// A single-shot PUT.
    pub fn put(scope: proto::EnvelopeScope) -> Self {
        Self::new(
            scope,
            Kind::Put {
                stream_end_sent: false,
                part: None,
            },
        )
    }

    /// Pilot multipart: an UploadPart of part `part_number` of `upload_id`. It streams as a PUT does; its permit is a
    /// `PermitPart` naming the same upload and part, and its `Completed` is `PartStaged` naming them.
    pub fn part(scope: proto::EnvelopeScope, upload_id: Vec<u8>, part_number: u32) -> Self {
        Self::new(
            scope,
            Kind::Put {
                stream_end_sent: false,
                part: Some(PartOf {
                    upload_id,
                    part_number,
                }),
            },
        )
    }

    /// Pilot multipart: a unary CreateMultipartUpload or AbortMultipartUpload of `upload_id`. A lost session after
    /// its `Dispatch` is [`Failure::OutcomeUnknown`], never a replay.
    pub fn upload(scope: proto::EnvelopeScope, upload_id: Vec<u8>) -> Self {
        Self::new(scope, Kind::Upload { upload_id })
    }

    /// Pilot multipart: a unary CompleteMultipartUpload publishing `generation` (`CompleteTarget.generation`). A lost
    /// session after its `Dispatch` is [`Failure::OutcomeUnknown`], never a replay.
    pub fn complete(scope: proto::EnvelopeScope, generation: Vec<u8>) -> Self {
        Self::new(scope, Kind::Complete { generation })
    }

    /// A unary key DELETE of `generation`, the current version the lb resolved and the token binds (XO ruling R2). A
    /// lost session after its `Dispatch` reselects the same generation-bound DELETE (the single alternate), never a
    /// re-resolved one: storage commits it only while that generation is still current.
    pub fn delete(scope: proto::EnvelopeScope, generation: Vec<u8>) -> Self {
        Self::new(scope, Kind::Delete { generation })
    }

    /// (S4.6 tagging slice 2) A unary Put/DeleteObjectTagging of `generation`, the current version the lb resolved and
    /// the token binds; storage writes it only while that generation is still current.
    pub fn metadata(scope: proto::EnvelopeScope, generation: Vec<u8>) -> Self {
        Self::new(scope, Kind::Metadata { generation })
    }

    /// A unary bucket operation (bucket ops PR2b: CreateBucket).
    pub fn bucket(scope: proto::EnvelopeScope) -> Self {
        Self::new(scope, Kind::Bucket)
    }

    /// (S1.14 task 3) A unary CreateTenantPrincipal.
    pub fn principal(scope: proto::EnvelopeScope) -> Self {
        Self::new(scope, Kind::Principal)
    }

    /// (S4.6 writer locks) A unary WriterLock Acquire, Heartbeat or Release.
    pub fn writer_lock(scope: proto::EnvelopeScope) -> Self {
        Self::new(scope, Kind::WriterLock)
    }

    /// (S4.7) A unary Put/Get/Delete/ListIdentityMappings.
    pub fn identity_mapping(scope: proto::EnvelopeScope) -> Self {
        Self::new(scope, Kind::IdentityMapping)
    }

    /// (S4.7, WP-D3-07) A unary Put/Get/DeleteFolderSecurity.
    pub fn folder_security(scope: proto::EnvelopeScope) -> Self {
        Self::new(scope, Kind::FolderSecurity)
    }

    fn new(scope: proto::EnvelopeScope, kind: Kind) -> Self {
        Self {
            kind,
            state: State::Selecting,
            scope,
            alternate_used: false,
            inline: false,
            bytes: 0,
            accepted: None,
            early: 0,
            early_posted: 0,
        }
    }

    /// (D36 (c), feature bit 20) A single-shot PUT's `Dispatch` declares `early_windows` k: the service may post windows
    /// 0..k before `Accepted`, and `Accepted` must then carry `first_granted_seq` k. Before the `Dispatch` is sent
    /// (`Selecting` or `Reserving`, or `Dispatched` with nothing posted); k = 0 turns it off.
    pub fn early_windows(&mut self, k: u32) -> Result<(), OrderError> {
        self.expect(
            "early_windows",
            &[State::Selecting, State::Reserving, State::Dispatched],
        )?;
        if k != 0 && (self.target() != TargetKind::Put || k > crate::hello::MAX_EARLY_WINDOWS) {
            return Err(OrderError::NotNow {
                input: "early_windows (not a single-shot PUT, or above MAX_EARLY_WINDOWS)",
                state: self.state,
            });
        }
        if self.early_posted != 0 {
            return Err(OrderError::NotNow {
                input: "early_windows after an early window",
                state: self.state,
            });
        }
        self.early = k;
        Ok(())
    }

    /// Early windows already posted to this attempt's worker: they are never resent (D36 (c), nv-stx8 C4), so a
    /// rejection before `Accepted` ends the operation instead of reselecting.
    fn early_sent(&self) -> bool {
        self.early_posted != 0
    }

    /// The current state.
    pub fn state(&self) -> State {
        self.state
    }

    /// Payload bytes posted (PUT) or received (GET) so far.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// The commit ID `Accepted` allocated (PUT), once known.
    pub fn commit_id(&self) -> Option<&[u8]> {
        self.accepted.as_ref().map(|(_, c)| c.as_slice())
    }

    fn target(&self) -> TargetKind {
        match self.kind {
            Kind::Read { .. } => TargetKind::Read,
            Kind::Put { part: None, .. } => TargetKind::Put,
            Kind::Put { part: Some(_), .. } => TargetKind::Part,
            Kind::Delete { .. } => TargetKind::Delete,
            Kind::Metadata { .. } => TargetKind::Metadata,
            Kind::Bucket => TargetKind::Bucket,
            Kind::Principal => TargetKind::Principal,
            Kind::WriterLock => TargetKind::WriterLock,
            Kind::IdentityMapping => TargetKind::IdentityMapping,
            Kind::FolderSecurity => TargetKind::FolderSecurity,
            Kind::Upload { .. } => TargetKind::Upload,
            Kind::Complete { .. } => TargetKind::Complete,
        }
    }

    /// A unary operation: no `Accepted`, no stream event, its only answer `Completed`.
    fn unary(&self) -> bool {
        matches!(
            self.kind,
            Kind::Delete { .. }
                | Kind::Metadata { .. }
                | Kind::Bucket
                | Kind::Principal
                | Kind::WriterLock
                | Kind::IdentityMapping
                | Kind::FolderSecurity
                | Kind::Upload { .. }
                | Kind::Complete { .. }
        )
    }

    fn expect(&self, input: &'static str, ok: &[State]) -> Result<(), OrderError> {
        if ok.contains(&self.state) {
            Ok(())
        } else {
            Err(OrderError::NotNow {
                input,
                state: self.state,
            })
        }
    }

    fn finish(&mut self, state: State, step: Step) -> Step {
        self.state = state;
        step
    }

    // §3.19 rows 2-4: the single alternate. The first decline or pre-execution rejection reselects; the next one is a
    // retryable overload (bounded local admission belongs to the service).
    // SEAM-08 INV-RPC-08: after a decline at most one alternate is tried
    fn alternate(&mut self) -> Step {
        if self.alternate_used {
            self.finish(State::Overloaded, Step::Overloaded)
        } else {
            self.alternate_used = true;
            self.accepted = None;
            self.finish(State::Selecting, Step::Reselect)
        }
    }

    /// The service chose a worker and sends `ReserveCredits`.
    pub fn reserve(&mut self) -> Result<Step, OrderError> {
        self.expect("reserve", &[State::Selecting])?;
        self.inline = false;
        Ok(self.finish(State::Reserving, Step::Continue))
    }

    /// (OD-RPC-15 (b), feature bit 12) The service chose a worker and sends `Dispatch` with `ReserveInline`: the
    /// worker reserves at §3.8 check e, so no `ReserveCredits` round trip comes first. A `DECLINED_OVERLOAD` answer
    /// before `Accepted` is then the reservation's decline (§3.19 row 2).
    pub fn reserve_inline(&mut self) -> Result<Step, OrderError> {
        self.expect("reserve_inline", &[State::Selecting])?;
        self.inline = true;
        Ok(self.finish(State::Dispatched, Step::Dispatch))
    }

    /// The worker granted credits: the service sends `Dispatch` with this grant.
    pub fn credit_granted(&mut self, g: &px::CreditGrant) -> Result<Step, OrderError> {
        self.expect("credit_granted", &[State::Reserving])?;
        exec::validate_credit_grant(g).map_err(OrderError::Invalid)?;
        Ok(self.finish(State::Dispatched, Step::Dispatch))
    }

    /// The worker declined the reservation (§3.19 row 2).
    pub fn reserve_declined(&mut self, status: RpcStatus) -> Result<Step, OrderError> {
        self.expect("reserve_declined", &[State::Reserving])?;
        match status {
            RpcStatus::DeclinedOverload | RpcStatus::DeclinedIneligible => Ok(self.alternate()),
            other => Ok(self.finish(State::Failed, Step::Fail(Failure::Status(other)))),
        }
    }

    /// The worker answered the `Dispatch` with a non-OK status before `Accepted` (§3.19 row 3; §3.14 `Dispatched →
    /// Selecting | Failed`).
    pub fn rejected_before_accepted(&mut self, status: RpcStatus) -> Result<Step, OrderError> {
        self.expect("rejected_before_accepted", &[State::Dispatched])?;
        match status {
            RpcStatus::Ok => Err(OrderError::NotNow {
                input: "rejected_before_accepted(OK)",
                state: self.state,
            }),
            // D36 (c): the body's first windows went to this worker and are not resent: no alternate
            other if self.early_sent() => {
                Ok(self.finish(State::Failed, Step::Fail(Failure::Status(other))))
            }
            // Rejected before execution: reselect with a new route_attempt, using the single alternate.
            RpcStatus::StaleGeneration | RpcStatus::Draining | RpcStatus::DeclinedIneligible => {
                Ok(self.alternate())
            }
            // an inline reservation's decline, before any execution (§3.19 row 2, as `reserve_declined`)
            RpcStatus::DeclinedOverload if self.inline => Ok(self.alternate()),
            other => Ok(self.finish(State::Failed, Step::Fail(Failure::Status(other)))),
        }
    }

    /// No `Accepted` within the dispatch budget (§3.19 row 4): the service sends the returned `Cancel` on the stream,
    /// then follows the step (reselect with the alternate, or overload). The first worker's candidate, if any, is
    /// abandoned at its staging-lease expiry.
    pub fn dispatch_timeout(&mut self) -> Result<(px::Cancel, Step), OrderError> {
        self.expect("dispatch_timeout", &[State::Dispatched])?;
        // D36 (c): early windows are never resent, so no alternate after them
        let step = if self.early_sent() {
            self.finish(State::Failed, Step::Fail(Failure::Deadline))
        } else {
            self.alternate()
        };
        Ok((cancel(CANCEL_DEADLINE), step))
    }

    /// `Accepted` arrived (§3.9). For a GET the `HeadConfirm` must be the resolved head (§3.13); a mismatch cancels.
    pub fn on_accepted(&mut self, a: &px::Accepted) -> Result<Step, OrderError> {
        self.expect("on_accepted", &[State::Dispatched])?;
        exec::validate_accepted(a, self.target(), &self.scope).map_err(OrderError::Invalid)?;
        // D36 (c): the worker names the k early windows it holds, and grants only after them (nv-stx's item 4)
        if a.first_granted_seq != self.early || a.windows.iter().any(|w| w.window_seq < self.early)
        {
            return Err(OrderError::Invalid(ExecError::Inconsistent {
                rule: "Accepted.first_granted_seq is the Dispatch's early_windows, and no grant is below it",
            }));
        }
        let exec_ref = a
            .exec
            .clone()
            .ok_or(OrderError::Invalid(ExecError::Missing { field: "exec" }))?;
        self.accepted = Some((exec_ref, a.commit_id.clone()));
        match &mut self.kind {
            Kind::Read {
                head,
                start,
                expected,
                ..
            } => {
                let h = a
                    .head
                    .as_ref()
                    .ok_or(OrderError::Invalid(ExecError::Missing { field: "head" }))?;
                match head {
                    // SEAM-08 INV-RPC-14: the GET stays on the resolved version; headers only after a matching
                    // HeadConfirm
                    Some(head) => {
                        if h.internal_generation != head.internal_generation
                            || h.length != head.length
                            || h.etag != head.etag
                        {
                            let step =
                                Step::Cancel(cancel(CANCEL_CLIENT_ABORT), Failure::HeadMismatch);
                            return Ok(self.finish(State::Failed, step));
                        }
                    }
                    // B3: the worker resolved the version; its HeadConfirm (validate_accepted checked the generation and
                    // that `served` lies within the length) is the head every later window is checked against
                    None => {
                        let (s, e) = h
                            .served
                            .map_or((0, h.length), |r| (r.start, r.end_exclusive));
                        *expected = e.checked_sub(s).ok_or(OrderError::Invalid(
                            ExecError::Inconsistent {
                                rule: "head.served.start <= head.served.end_exclusive",
                            },
                        ))?;
                        *start = s;
                        *head = Some(ResolvedHead {
                            internal_generation: h.internal_generation.clone(),
                            length: h.length,
                            etag: h.etag.clone(),
                        });
                    }
                }
                Ok(self.finish(State::Streaming, Step::HeadersMayBeSent))
            }
            Kind::Put { .. } => Ok(self.finish(State::Streaming, Step::Continue)),
            // validate_accepted refuses every Accepted of a unary operation; never reached
            Kind::Delete { .. }
            | Kind::Metadata { .. }
            | Kind::Bucket
            | Kind::Principal
            | Kind::WriterLock
            | Kind::IdentityMapping
            | Kind::FolderSecurity
            | Kind::Upload { .. }
            | Kind::Complete { .. } => Err(OrderError::Invalid(ExecError::BodyMismatch)),
        }
    }

    /// A `WindowGrant` or `WindowReleased` arrived. Their credit accounting is the transport's; their order is the
    /// stream's: only while streaming (a grant only before `StreamEnd`).
    pub fn on_window_event(&mut self, e: &px::stream_event::Event) -> Result<Step, OrderError> {
        use px::stream_event::Event;
        match e {
            Event::WindowGrant(_) => {
                self.expect("WindowGrant", &[State::Streaming])?;
                if matches!(
                    self.kind,
                    Kind::Put {
                        stream_end_sent: true,
                        ..
                    }
                ) {
                    return Err(OrderError::NotNow {
                        input: "WindowGrant after StreamEnd",
                        state: self.state,
                    });
                }
            }
            Event::WindowReleased(_) => {
                self.expect(
                    "WindowReleased",
                    &[State::Streaming, State::StreamEnded, State::PermitSent],
                )?;
            }
            _ => {
                return Err(OrderError::NotNow {
                    input: "on_window_event(other event)",
                    state: self.state,
                });
            }
        }
        Ok(Step::Continue)
    }

    fn advance(&mut self, offset: u64, len: u32, limit: Option<u64>) -> Result<(), OrderError> {
        if offset != self.bytes {
            return Err(OrderError::Bytes {
                rule: "logical_offset continues the stream",
            });
        }
        let end = self
            .bytes
            .checked_add(u64::from(len))
            .ok_or(OrderError::Bytes {
                rule: "offset + len fits u64",
            })?;
        if limit.is_some_and(|l| end > l) {
            return Err(OrderError::Bytes {
                rule: "never past the expected length",
            });
        }
        self.bytes = end;
        Ok(())
    }

    /// PUT: the lb posted a window of `len` bytes at `offset` (its own `WindowPosted`, before `StreamEnd`).
    pub fn window_posted(&mut self, offset: u64, len: u32) -> Result<Step, OrderError> {
        // D36 (c): before Accepted, only the Dispatch's k early windows
        if self.state == State::Dispatched && self.early_posted < self.early {
            if len == 0 {
                return Err(OrderError::Bytes {
                    rule: "a window is never empty",
                });
            }
            self.advance(offset, len, None)?;
            // below `early`, a u32: never wraps
            self.early_posted = self.early_posted.saturating_add(1);
            return Ok(Step::Continue);
        }
        self.expect("window_posted", &[State::Streaming])?;
        if !matches!(
            self.kind,
            Kind::Put {
                stream_end_sent: false,
                ..
            }
        ) {
            return Err(OrderError::NotNow {
                input: "window_posted (GET, or after StreamEnd)",
                state: self.state,
            });
        }
        if len == 0 {
            return Err(OrderError::Bytes {
                rule: "a window is never empty",
            });
        }
        self.advance(offset, len, None)?;
        Ok(Step::Continue)
    }

    /// PUT: the body is fully validated. Sends `StreamEnd(total)` and the permit, signed under the session's permit
    /// key; `permit.actual_len` must be the bytes posted, and its `exec` and `commit_id` the `Accepted` ones (§3.14).
    pub fn finish_body(
        &mut self,
        mut permit: px::FinalValidationPermit,
        key: &PermitKey,
    ) -> Result<Step, OrderError> {
        self.expect("finish_body", &[State::Streaming])?;
        let Kind::Put { part, .. } = &self.kind else {
            return Err(OrderError::NotNow {
                input: "finish_body (GET)",
                state: self.state,
            });
        };
        // SEAM-08 INV-RPC-06: a PUT's permit is a PermitPut; a part's is a PermitPart naming its own upload and part
        let part = part.clone();
        let target = permit.target.as_ref().and_then(|t| t.kind.as_ref());
        let fits = match (&part, target) {
            (None, Some(px::permit_target::Kind::Put(_))) => true,
            (Some(p), Some(px::permit_target::Kind::Part(t))) => {
                t.upload_id == p.upload_id && t.part_number == p.part_number
            }
            _ => false,
        };
        if !fits {
            return Err(OrderError::Invalid(ExecError::PermitBinding {
                field: "target",
            }));
        }
        let (exec_ref, commit_id) = self.accepted.clone().ok_or(OrderError::NotNow {
            input: "finish_body before Accepted",
            state: self.state,
        })?;
        let total = self.bytes;
        // the lb signs as itself: the issuer it wrote is the one checked here (a missing issuer fails as `Missing`)
        let issuer = permit.issuer.clone().unwrap_or_default();
        let cx = exec::PermitContext {
            scope: &self.scope,
            exec: &exec_ref,
            commit_id: &commit_id,
            total_len: total,
            issuer: &issuer,
            // a self-check of the lb's own permit, as `issuer`: the worker holds the alg to its dispatch (bit 18)
            digest_alg: permit
                .digest
                .as_ref()
                .map_or(exec::DIGEST_SHA256, |d| d.alg),
        };
        // SEAM-08 INV-RPC-06: the permit binds the stream's namespace, commit, ExecutionRef and actual length
        permit::sign_permit(&mut permit, key).map_err(OrderError::Invalid)?;
        exec::validate_permit_binding(&permit, &cx).map_err(OrderError::Invalid)?;
        self.kind = Kind::Put {
            stream_end_sent: true,
            part,
        };
        let events = vec![
            event(px::stream_event::Event::StreamEnd(px::StreamEnd {
                total_len: total,
            })),
            event(px::stream_event::Event::FinalValidationPermit(permit)),
        ];
        Ok(self.finish(State::PermitSent, Step::Send(events)))
    }

    /// S1.16 (G4 PR-2): a gated Complete's one `Accepted` (bit 27, [`exec::complete_gated`]): its `ExecutionRef` and
    /// storage's CommitId, which its permit and any later `Reconcile` name. Only for a Complete, only once, before any
    /// permit; every other event on a Complete stays a protocol violation (the caller's).
    pub fn on_complete_accepted(&mut self, a: &px::Accepted) -> Result<Step, OrderError> {
        self.expect("on_complete_accepted", &[State::Dispatched])?;
        if !matches!(self.kind, Kind::Complete { .. }) {
            return Err(OrderError::Invalid(ExecError::BodyMismatch));
        }
        exec::validate_complete_accepted(a).map_err(OrderError::Invalid)?;
        let exec_ref = a
            .exec
            .clone()
            .ok_or(OrderError::Invalid(ExecError::Missing { field: "exec" }))?;
        self.accepted = Some((exec_ref, a.commit_id.clone()));
        Ok(self.finish(State::Streaming, Step::Continue))
    }

    /// S1.16 (G4 PR-2): a gated Complete's permit, signed under the session's permit key: a `PermitComplete` naming
    /// the `Accepted` commit, the dispatched generation and an upload, with the body-less terms
    /// ([`exec::validate_permit_complete`]). The returned event ends the lb's half of the stream.
    pub fn complete_permit(
        &mut self,
        mut permit: px::FinalValidationPermit,
        key: &PermitKey,
    ) -> Result<Step, OrderError> {
        self.expect("complete_permit", &[State::Streaming])?;
        let Kind::Complete { generation } = &self.kind else {
            return Err(OrderError::NotNow {
                input: "complete_permit (not a Complete)",
                state: self.state,
            });
        };
        let Some(px::permit_target::Kind::Complete(t)) =
            permit.target.as_ref().and_then(|t| t.kind.as_ref())
        else {
            return Err(OrderError::Invalid(ExecError::PermitBinding {
                field: "target",
            }));
        };
        // SEAM-08 INV-RPC-06: the permit binds the generation this Complete was dispatched for
        let target = px::CompleteTarget {
            upload_id: t.upload_id.clone(),
            generation: generation.clone(),
            ..px::CompleteTarget::default()
        };
        let (exec_ref, commit_id) = self.accepted.clone().ok_or(OrderError::NotNow {
            input: "complete_permit before Accepted",
            state: self.state,
        })?;
        let issuer = permit.issuer.clone().unwrap_or_default();
        let cx = exec::PermitContext {
            scope: &self.scope,
            exec: &exec_ref,
            commit_id: &commit_id,
            total_len: 0,
            issuer: &issuer,
            digest_alg: exec::DIGEST_SHA256,
        };
        permit::sign_permit(&mut permit, key).map_err(OrderError::Invalid)?;
        exec::validate_permit_binding(&permit, &cx).map_err(OrderError::Invalid)?;
        exec::validate_permit_complete(&permit, &target).map_err(OrderError::Invalid)?;
        let events = vec![event(px::stream_event::Event::FinalValidationPermit(
            permit,
        ))];
        Ok(self.finish(State::PermitSent, Step::Send(events)))
    }

    /// GET: the worker posted a window (contiguous, never past the expected bytes).
    pub fn on_window_posted(&mut self, w: &px::WindowPosted) -> Result<Step, OrderError> {
        self.expect("on_window_posted", &[State::Streaming])?;
        let Kind::Read {
            start, expected, ..
        } = self.kind
        else {
            return Err(OrderError::NotNow {
                input: "on_window_posted (PUT)",
                state: self.state,
            });
        };
        if w.len == 0 {
            return Err(OrderError::Bytes {
                rule: "a window is never empty",
            });
        }
        let offset = w
            .logical_offset
            .checked_sub(start)
            .ok_or(OrderError::Bytes {
                rule: "logical_offset continues the stream",
            })?;
        self.advance(offset, w.len, Some(expected))?;
        Ok(Step::Continue)
    }

    /// GET: the first response byte reached the client; from now a lost session cuts the response (§3.19 row 6).
    pub fn client_bytes_sent(&mut self) -> Result<Step, OrderError> {
        self.expect("client_bytes_sent", &[State::Streaming, State::StreamEnded])?;
        if let Kind::Read {
            client_bytes_sent, ..
        } = &mut self.kind
        {
            *client_bytes_sent = true;
            Ok(Step::Continue)
        } else {
            Err(OrderError::NotNow {
                input: "client_bytes_sent (PUT)",
                state: self.state,
            })
        }
    }

    /// GET: the worker's `StreamEnd`. Its total must equal the bytes received and the expected bytes.
    pub fn on_stream_end(&mut self, e: &px::StreamEnd) -> Result<Step, OrderError> {
        self.expect("on_stream_end", &[State::Streaming])?;
        let Kind::Read { expected, .. } = self.kind else {
            return Err(OrderError::NotNow {
                input: "on_stream_end (PUT)",
                state: self.state,
            });
        };
        if e.total_len != self.bytes || e.total_len != expected {
            return Err(OrderError::Bytes {
                rule: "StreamEnd.total_len equals the bytes received and expected",
            });
        }
        Ok(self.finish(State::StreamEnded, Step::Continue))
    }

    /// The worker's terminal `Completed` (§3.9): a PUT only after the permit, a GET only after `StreamEnd`.
    pub fn on_completed(&mut self, c: &px::Completed) -> Result<Step, OrderError> {
        let ready = match self.kind {
            Kind::Read { .. } => State::StreamEnded,
            Kind::Put { .. } => State::PermitSent,
            // unary: the terminal answer to the Dispatch itself
            Kind::Delete { .. }
            | Kind::Metadata { .. }
            | Kind::Bucket
            | Kind::Principal
            | Kind::WriterLock
            | Kind::IdentityMapping
            | Kind::FolderSecurity
            | Kind::Upload { .. } => State::Dispatched,
            // S1.16 (G4 PR-2): a gated Complete answers only after its permit
            Kind::Complete { .. } if self.accepted.is_some() => State::PermitSent,
            Kind::Complete { .. } => State::Dispatched,
        };
        self.expect("on_completed", &[ready])?;
        let commit_id = self.commit_id().unwrap_or_default().to_vec();
        exec::validate_completed(c, self.target(), &commit_id).map_err(OrderError::Invalid)?;
        // XO ruling R2: a DELETE removes exactly the generation it was dispatched for, and an unversioned bucket's
        // version is "null" (an empty public version ID)
        // S4.6 tagging slice 2: a Metadata write likewise names exactly the version it was dispatched for
        if let (
            Kind::Delete { generation } | Kind::Metadata { generation },
            Some(px::Outcome {
                kind: Some(px::outcome::Kind::Committed(o)),
            }),
        ) = (&self.kind, &c.outcome)
        {
            if o.internal_generation != *generation {
                return Err(OrderError::Invalid(ExecError::Inconsistent {
                    rule: "a DELETE's Completed names the generation it was dispatched for",
                }));
            }
            // S4.6 slice 2: a DELETE that wrote a delete marker names the marker's version, which must be SEAM-02 text
            // (`null` or `1` plus 26 digits), never rendered raw; one that removed a version names none
            let marker_version = core::str::from_utf8(&o.public_version_id)
                .ok()
                .and_then(|s| s.parse::<nv_stx_types::version::PublicVersionId>().ok());
            match (o.delete_marker, marker_version) {
                (false, _) if !o.public_version_id.is_empty() => {
                    return Err(OrderError::Invalid(ExecError::Inconsistent {
                        rule: "an unversioned DELETE's Completed names no public version",
                    }));
                }
                (true, None) => {
                    return Err(OrderError::Invalid(ExecError::Inconsistent {
                        rule: "a delete marker's Completed names its version in SEAM-02 text",
                    }));
                }
                _ => {}
            }
        }
        // S4.6 slice 2: only a DELETE writes a delete marker
        if let Some(px::Outcome {
            kind: Some(px::outcome::Kind::Committed(o)),
        }) = &c.outcome
            && o.delete_marker
            && !matches!(self.kind, Kind::Delete { .. })
        {
            return Err(OrderError::Invalid(ExecError::Inconsistent {
                rule: "only a DELETE's Completed names a delete marker",
            }));
        }
        if let (
            Kind::Read { .. },
            Some(px::Outcome {
                kind: Some(px::outcome::Kind::ReadDone(d)),
            }),
        ) = (&self.kind, &c.outcome)
            && d.bytes_sent != self.bytes
        {
            return Err(OrderError::Bytes {
                rule: "ReadDone.bytes_sent equals the bytes received",
            });
        }
        // pilot multipart: each answer names exactly what was dispatched (validate_completed checked the shape and a
        // part's commit)
        let named = match (&self.kind, c.outcome.as_ref().and_then(|o| o.kind.as_ref())) {
            (Kind::Put { part: Some(p), .. }, Some(px::outcome::Kind::PartStaged(s))) => {
                (s.upload_id == p.upload_id && s.part_number == p.part_number)
                    .then_some(())
                    .ok_or("a PartStaged names the upload and part dispatched")
            }
            (Kind::Upload { upload_id }, Some(px::outcome::Kind::Meta(m))) => (m.upload_id
                == *upload_id)
                .then_some(())
                .ok_or("a Meta names the upload dispatched"),
            // S4.6 Object Lock slice 1: a GetObjectLegalHold's answer names the version it was dispatched for
            (Kind::Metadata { generation }, Some(px::outcome::Kind::LegalHold(h))) => {
                (h.internal_generation == *generation)
                    .then_some(())
                    .ok_or("a LegalHoldDone names the generation dispatched")
            }
            // S4.6 Object Lock slice 2: a GetObjectRetention's answer names the version it was dispatched for
            (Kind::Metadata { generation }, Some(px::outcome::Kind::Retention(r))) => {
                (r.internal_generation == *generation)
                    .then_some(())
                    .ok_or("a RetentionDone names the generation dispatched")
            }
            (Kind::Complete { generation }, Some(px::outcome::Kind::Committed(o))) => {
                if o.internal_generation != *generation {
                    Err("a Complete's Completed names the generation it was dispatched for")
                } else if !o.public_version_id.is_empty() {
                    Err("an unversioned Complete's Completed names no public version")
                } else {
                    Ok(())
                }
            }
            _ => Ok(()),
        };
        named.map_err(|rule| OrderError::Invalid(ExecError::Inconsistent { rule }))?;
        let kind = c
            .outcome
            .as_ref()
            .and_then(|o| o.kind.clone())
            .ok_or(OrderError::Invalid(ExecError::Missing { field: "outcome" }))?;
        Ok(self.finish(State::Completed, Step::Done(kind)))
    }

    /// The client disconnected or aborted (§3.17 row 1). After the permit it changes nothing: the outcome is the
    /// worker's (a committed write stays committed).
    pub fn client_abort(&mut self) -> Result<Step, OrderError> {
        self.abort(CANCEL_CLIENT_ABORT, Failure::ClientAbort)
    }

    /// The upload body failed validation (§3.17 row 2): the worker abandons and never publishes.
    pub fn payload_invalid(&mut self) -> Result<Step, OrderError> {
        if matches!(self.kind, Kind::Read { .. }) || self.unary() {
            return Err(OrderError::NotNow {
                input: "payload_invalid (no upload body)",
                state: self.state,
            });
        }
        self.abort(CANCEL_PAYLOAD_INVALID, Failure::PayloadInvalid)
    }

    fn abort(&mut self, reason: u32, why: Failure) -> Result<Step, OrderError> {
        match self.state {
            State::Selecting | State::Reserving => Ok(self.finish(State::Failed, Step::Fail(why))),
            State::Dispatched | State::Streaming | State::StreamEnded => {
                Ok(self.finish(State::Failed, Step::Cancel(cancel(reason), why)))
            }
            // §3.17 row 4: after the permit the outcome is the worker's; the service still waits for it or
            // reconciles.
            State::PermitSent | State::Uncertain => Ok(Step::Continue),
            s => Err(OrderError::NotNow {
                input: "abort",
                state: s,
            }),
        }
    }

    /// The session to the worker was lost (§3.19).
    pub fn session_lost(&mut self) -> Result<Step, OrderError> {
        if self.state.terminal() {
            return Err(OrderError::NotNow {
                input: "session_lost",
                state: self.state,
            });
        }
        match (&self.kind, self.state) {
            // SEAM-08 INV-RPC-07: the permit was delivered, so the outcome is uncertain: reconcile, never replay
            // (§3.19 row 7)
            // S1.16 (G4 PR-2): so is a gated Complete's after its permit
            (Kind::Put { .. } | Kind::Complete { .. }, State::PermitSent | State::Uncertain) => {
                Ok(self.uncertain())
            }
            // S1.16 (G4 PR-2): a gated Complete before its permit published nothing (W6 waits for the permit)
            (Kind::Complete { .. }, State::Streaming) => {
                Ok(self.finish(State::Failed, Step::Fail(Failure::SessionLostBeforePermit)))
            }
            // Nothing was sent yet: selection simply continues.
            (_, State::Selecting) => Ok(Step::Continue),
            // Pilot multipart: a dispatched Create, Abort or Complete may have committed, and a second one is refused
            // (an existing upload, or NoSuchUpload once the first committed), so it is never re-sent
            (Kind::Upload { .. } | Kind::Complete { .. }, State::Dispatched) => {
                Ok(self.finish(State::Failed, Step::Fail(Failure::OutcomeUnknown)))
            }
            // S1.14 task 3: a dispatched CreateTenantPrincipal may have committed, and a re-sent one would mint a second
            // principal, so it is never re-sent; the outcome is unknown
            (Kind::Principal, State::Dispatched) => {
                Ok(self.finish(State::Failed, Step::Fail(Failure::OutcomeUnknown)))
            }
            // S4.6 writer locks: a dispatched lock operation may have committed (an acquire's token would be lost), so
            // it is never re-sent; the outcome is unknown
            (Kind::WriterLock, State::Dispatched) => {
                Ok(self.finish(State::Failed, Step::Fail(Failure::OutcomeUnknown)))
            }
            // S4.7: a dispatched identity-mapping operation may have committed, so it is never re-sent; the outcome is
            // unknown
            (Kind::IdentityMapping, State::Dispatched) => {
                Ok(self.finish(State::Failed, Step::Fail(Failure::OutcomeUnknown)))
            }
            // S4.7 (WP-D3-07): likewise a dispatched folder-security operation
            (Kind::FolderSecurity, State::Dispatched) => {
                Ok(self.finish(State::Failed, Step::Fail(Failure::OutcomeUnknown)))
            }
            // Before execution: reselect, using the alternate (rows 1, 4). A DELETE's Dispatch may have committed: the
            // alternate re-sends the same generation-bound target, which storage commits only while that generation is
            // current, so it never removes a version written after the resolution (XO ruling R2, nv-stx6 #739 MED-1)
            (_, State::Reserving | State::Dispatched) => Ok(self.alternate()),
            // A DELETE never leaves Dispatched but to a terminal state
            (Kind::Delete { .. } | Kind::Metadata { .. }, s) => Err(OrderError::NotNow {
                input: "session_lost (DELETE)",
                state: s,
            }),
            // A bucket operation likewise; a re-sent CreateBucket that had committed answers MD_BUCKET_OWNED
            (Kind::Bucket, s) => Err(OrderError::NotNow {
                input: "session_lost (bucket)",
                state: s,
            }),
            // A multipart unary operation likewise
            (
                Kind::Upload { .. }
                | Kind::Complete { .. }
                | Kind::Principal
                | Kind::WriterLock
                | Kind::IdentityMapping
                | Kind::FolderSecurity,
                s,
            ) => Err(OrderError::NotNow {
                input: "session_lost (unary)",
                state: s,
            }),
            // Row 6: payload windows sent and no permit: the lb never buffers the body to replay it.
            (Kind::Put { .. }, _) => {
                Ok(self.finish(State::Failed, Step::Fail(Failure::SessionLostBeforePermit)))
            }
            // Row 5: a GET whose response bytes have not started may reselect on the same pinned generation.
            (
                Kind::Read {
                    client_bytes_sent: false,
                    ..
                },
                _,
            ) => {
                self.bytes = 0;
                Ok(self.alternate())
            }
            // Row 6 (GET): bytes were sent, so the response is cut; no other version is spliced.
            (Kind::Read { .. }, _) => Ok(self.finish(State::Terminated, Step::Terminate)),
        }
    }

    /// The lb's deadline passed. After the permit it is uncertain (reconcile); before it the stream is cancelled.
    pub fn deadline(&mut self) -> Result<Step, OrderError> {
        match self.state {
            State::PermitSent => Ok(self.uncertain()),
            _ => self.abort(CANCEL_DEADLINE, Failure::Deadline),
        }
    }

    fn uncertain(&mut self) -> Step {
        let commit_id = self.commit_id().unwrap_or_default().to_vec();
        self.finish(
            State::Uncertain,
            // (S1.16) the caller fills bucket, key and generation from the stream's target before it sends this
            Step::Reconcile(px::Reconcile {
                commit_id,
                fence_if_unpublished: true,
                ..px::Reconcile::default()
            }),
        )
    }

    /// The `ReconcileResult` of the uncertain PUT's `Reconcile(commit_id, fence_if_unpublished = true)`.
    pub fn on_reconcile_result(&mut self, r: &px::ReconcileResult) -> Result<Step, OrderError> {
        use px::reconcile_result::Outcome;
        self.expect("on_reconcile_result", &[State::Uncertain])?;
        exec::validate_reconcile_result(r, true).map_err(OrderError::Invalid)?;
        match &r.outcome {
            Some(Outcome::Committed(o)) => {
                if Some(o.commit_id.as_slice()) != self.commit_id() {
                    return Err(OrderError::Invalid(ExecError::Inconsistent {
                        rule: "Reconcile answers the stream's commit_id",
                    }));
                }
                let kind = px::outcome::Kind::Committed(o.clone());
                Ok(self.finish(State::Completed, Step::Done(kind)))
            }
            Some(Outcome::Fenced(_)) => Ok(self.finish(State::Failed, Step::Fail(Failure::Fenced))),
            // validate_reconcile_result refuses Pending after a fence; nothing else remains
            _ => Err(OrderError::Invalid(ExecError::Missing { field: "outcome" })),
        }
    }
}

fn cancel(reason: u32) -> px::Cancel {
    px::Cancel {
        reason,
        transport_reason: None,
        fence_seq: 0,
        detail: String::new(),
    }
}

fn event(e: px::stream_event::Event) -> px::StreamEvent {
    px::StreamEvent { event: Some(e) }
}

#[cfg(test)]
mod tests;
