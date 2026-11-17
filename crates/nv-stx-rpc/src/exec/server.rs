//! The storage worker's sans-I/O stream machines for one relayed PUT and one relayed GET (SEAM-08 0.6 §3.13, §3.14
//! worker rules 1-6 and the worker-side write state machine, §3.17, §3.18).
//!
//! The worker's exec server (P5-4) owns the session, the engine and the staging buffers. It feeds this machine each
//! received exec message and each local fact (manifest staged, verdict persisted, publication result). The machine is
//! the INV-RPC-06 gate: nothing is ready to publish until the worker has matched its own received length and digest to
//! a permit verified under the session's permit key, and the verified verdict is durable (§3.6 rule 14 (a)). Window
//! credits stay in `nv-stx-transport`'s `GrantLedger` (SEAM-09 §3.9). Nothing here reads a clock or does I/O.

use crate::exec::{self, CANCEL_PAYLOAD_INVALID, ExecError, PermitContext, SHA256_LEN};
use crate::permit::{self, PermitKeys};
use crate::proto;
use crate::proto::exec as px;
use crate::status::RpcStatus;

/// SEAM-08 §3.18 exec timeouts, in milliseconds, each within its bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timeouts {
    exec_idle_ms: u32,
    permit_wait_ms: u32,
}

/// §3.18 "Exec stream idle": default 60 000.
pub const EXEC_IDLE_MS_DEFAULT: u32 = 60_000;
/// §3.18 bound of the exec stream idle timeout.
pub const EXEC_IDLE_MS_RANGE: (u32, u32) = (5_000, 600_000);
/// §3.18 "Permit wait after last window": default 30 000.
pub const PERMIT_WAIT_MS_DEFAULT: u32 = 30_000;
/// §3.18 bound of the permit wait.
pub const PERMIT_WAIT_MS_RANGE: (u32, u32) = (1_000, 300_000);

/// A timeout outside its §3.18 bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadTimeout {
    /// The tunable.
    pub field: &'static str,
}

impl Timeouts {
    /// The §3.18 values, each checked against its bound.
    pub fn new(exec_idle_ms: u32, permit_wait_ms: u32) -> Result<Self, BadTimeout> {
        let within = |v: u32, (lo, hi): (u32, u32)| (lo..=hi).contains(&v);
        if !within(exec_idle_ms, EXEC_IDLE_MS_RANGE) {
            return Err(BadTimeout {
                field: "exec_idle_ms",
            });
        }
        if !within(permit_wait_ms, PERMIT_WAIT_MS_RANGE) {
            return Err(BadTimeout {
                field: "permit_wait_ms",
            });
        }
        Ok(Self {
            exec_idle_ms,
            permit_wait_ms,
        })
    }
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            exec_idle_ms: EXEC_IDLE_MS_DEFAULT,
            permit_wait_ms: PERMIT_WAIT_MS_DEFAULT,
        }
    }
}

/// The worker PUT states of the §3.14 diagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PutState {
    /// `Accepted` sent; credits and staging held.
    Reserved,
    /// Windows arriving.
    Receiving,
    /// `StreamEnd` matched the bytes received; waiting for the permit and the staged manifest.
    BodyReceived,
    /// The staged manifest is persisted; no matched permit yet.
    ManifestStaged,
    /// The permit matched; the staged manifest is not yet persisted.
    PermitMatched,
    /// Manifest staged, permit matched and its verdict durable: publication may run.
    ReadyToPublish,
    /// Terminal: published.
    Committed,
    /// Terminal: abandoned; staged data is reclaimed (SEAM-05 CP-017).
    Abandoned,
}

/// Why a PUT was abandoned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AbandonReason {
    /// A window or the `StreamEnd` total broke the byte rules (§3.14 rule 3).
    PayloadInvalid,
    /// The permit failed: its check, its MAC, or the match to the worker's own length or digest (rule 1).
    PermitMismatch(PermitFailure),
    /// An exec event arrived out of order (for example a permit before `StreamEnd`).
    Order,
    /// The lb cancelled the stream (§3.17).
    Cancelled {
        /// The `CancelReason` code.
        reason: u32,
    },
    /// The session was lost before a matched permit (§3.14).
    SessionLost,
    /// No window, event or permit for `exec_idle_ms`.
    IdleTimeout,
    /// No permit within `permit_wait_ms` of `StreamEnd`.
    PermitTimeout,
    /// The publication guard failed, or `Reconcile` fenced the commit.
    Fenced,
}

impl AbandonReason {
    /// The status the worker reports to the lb for this abandonment, when the stream is still open.
    pub fn status(self) -> RpcStatus {
        match self {
            AbandonReason::PayloadInvalid => RpcStatus::PayloadInvalid,
            AbandonReason::PermitMismatch(_) => RpcStatus::PermitMismatch,
            AbandonReason::Order => RpcStatus::ProtocolViolation,
            AbandonReason::Cancelled { .. } => RpcStatus::Cancelled,
            AbandonReason::SessionLost => RpcStatus::Cancelled,
            AbandonReason::IdleTimeout | AbandonReason::PermitTimeout => {
                RpcStatus::DeadlineExceeded
            }
            AbandonReason::Fenced => RpcStatus::Conflict,
        }
    }
}

/// How a permit failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PermitFailure {
    /// `verify_permit` refused it: its binding (including `actual_len` against the bytes this worker received), its
    /// algorithm, its key or its tag.
    Refused(ExecError),
    /// `digest` is not this worker's own SHA-256 of the received bytes (or, alg 2, its own CRC-32C of them).
    Digest,
}

/// The verdict the worker persists in the staged candidate before any publication step (§3.6 rule 14 (a)): what it
/// verified, bound to the commit and the permit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPermit {
    /// The stream's commit ID.
    pub commit_id: Vec<u8>,
    /// The permit's `permit_id`.
    pub permit_id: Vec<u8>,
    /// The matched length.
    pub actual_len: u64,
    /// The digest the permit matched, in the permit's own algorithm (§3.14 rule 14 (a)): an alg-1 permit's SHA-256,
    /// an alg-2 permit's CRC-32C. A CRC-32C verdict is never relabelled or widened into a SHA-256 (q143).
    pub matched: MatchedDigest,
    /// The permit as received (persisted with the staged manifest, §3.14 rule 6).
    pub permit: px::FinalValidationPermit,
}

/// The digest a verified permit matched against the worker's own (§3.14 rule 14 (a)), kept in the permit's algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatchedDigest {
    /// Alg 1: the worker's own SHA-256 of the received bytes, equal to the permit's.
    Sha256([u8; SHA256_LEN]),
    /// Alg 2 (bit 18): the worker's own CRC-32C of the received bytes (the combine of its window CRCs), equal to the
    /// permit's.
    Crc32c(u32),
}

/// A refused local step (a service bug, not a peer fault): the step is not allowed in this state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotNow {
    /// The step.
    pub input: &'static str,
    /// The state it was tried in.
    pub state: PutState,
}

/// What the worker does after a received event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PutStep {
    /// Carry on.
    Continue,
    /// The permit matched: persist this verdict durably in the staged candidate, then call `verdict_persisted`.
    PersistVerdict(Box<VerifiedPermit>),
    /// Abandon the candidate (never publish) and report `reason.status()` if the stream is still open.
    Abandon(AbandonReason),
}

/// One relayed PUT on the worker (§3.14).
#[derive(Clone, Debug)]
pub struct WorkerPut {
    state: PutState,
    scope: proto::EnvelopeScope,
    exec: px::ExecutionRef,
    commit_id: Vec<u8>,
    peer: proto::InstanceRef,
    timeouts: Timeouts,
    received: u64,
    last_activity_ms: u64,
    stream_end_ms: Option<u64>,
    manifest_staged: bool,
    verdict: Option<VerifiedPermit>,
    verdict_persisted: bool,
    /// The dispatch's permit digest algorithm (`TransportPlan.digest_alg`); SHA-256 unless set.
    digest_alg: u32,
}

impl WorkerPut {
    /// The dispatch's `TransportPlan.digest_alg`, already checked by `validate_dispatch` (bit 18): the permit must
    /// carry it, and an alg-2 permit is matched with the worker's own CRC-32C ([`WorkerPut::on_permit_with_crc32c`]).
    #[must_use]
    pub fn with_digest_alg(mut self, alg: u32) -> Self {
        self.digest_alg = alg;
        self
    }

    /// After the worker sent `Accepted(exec, commit_id)` for this stream. `peer` is the session peer's verified HELLO
    /// `instance`, the only issuer a permit for this stream may name (§3.28).
    pub fn new(
        scope: proto::EnvelopeScope,
        exec: px::ExecutionRef,
        commit_id: Vec<u8>,
        peer: proto::InstanceRef,
        timeouts: Timeouts,
        now_ms: u64,
    ) -> Self {
        Self {
            state: PutState::Reserved,
            scope,
            exec,
            commit_id,
            peer,
            timeouts,
            received: 0,
            last_activity_ms: now_ms,
            stream_end_ms: None,
            manifest_staged: false,
            verdict: None,
            verdict_persisted: false,
            digest_alg: exec::DIGEST_SHA256,
        }
    }

    /// The current state.
    pub fn state(&self) -> PutState {
        self.state
    }

    /// Bytes received so far.
    pub fn received(&self) -> u64 {
        self.received
    }

    fn terminal(&self) -> bool {
        matches!(self.state, PutState::Committed | PutState::Abandoned)
    }

    fn abandon(&mut self, reason: AbandonReason) -> PutStep {
        self.state = PutState::Abandoned;
        PutStep::Abandon(reason)
    }

    /// A `WindowPosted` from the lb, after the transport's ledger accepted it. Offsets must continue the stream.
    pub fn on_window(&mut self, w: &px::WindowPosted, now_ms: u64) -> PutStep {
        if self.terminal() {
            return PutStep::Continue;
        }
        if !matches!(self.state, PutState::Reserved | PutState::Receiving) {
            return self.abandon(AbandonReason::Order);
        }
        self.last_activity_ms = now_ms;
        // SEAM-08 INV-RPC-06: the worker counts the bytes it received itself; the window count is not enough
        let end = match self.received.checked_add(u64::from(w.len)) {
            Some(end) if w.logical_offset == self.received && w.len > 0 => end,
            _ => return self.abandon(AbandonReason::PayloadInvalid),
        };
        self.received = end;
        self.state = PutState::Receiving;
        PutStep::Continue
    }

    /// Another stream event the worker only orders (a `WindowReleased` is the worker's own; a `WindowGrant` is the
    /// lb's on a GET): it refreshes the idle clock while receiving.
    pub fn on_activity(&mut self, now_ms: u64) {
        if !self.terminal() {
            self.last_activity_ms = now_ms;
        }
    }

    /// The lb's `StreamEnd`: its total must be the bytes received (§3.14 rule 3).
    pub fn on_stream_end(&mut self, e: &px::StreamEnd, now_ms: u64) -> PutStep {
        if self.terminal() {
            return PutStep::Continue;
        }
        if !matches!(self.state, PutState::Reserved | PutState::Receiving) {
            return self.abandon(AbandonReason::Order);
        }
        if e.total_len != self.received {
            return self.abandon(AbandonReason::PayloadInvalid);
        }
        self.last_activity_ms = now_ms;
        self.stream_end_ms = Some(now_ms);
        self.state = PutState::BodyReceived;
        PutStep::Continue
    }

    /// The lb's `FinalValidationPermit`, with the worker's own SHA-256 of the bytes it received. Only after
    /// `StreamEnd`; it must verify under the session's permit key (`keys`) and match the worker's own length and
    /// digest (§3.14 rule 1). On success the verdict must be persisted before publication.
    pub fn on_permit(
        &mut self,
        p: &px::FinalValidationPermit,
        own_digest: &[u8; SHA256_LEN],
        keys: &impl PermitKeys,
        now_ms: u64,
    ) -> PutStep {
        self.on_permit_with_crc32c(p, Some(own_digest), None, keys, now_ms)
    }

    /// [`WorkerPut::on_permit`] with the worker's own CRC-32C of the bytes it received (the combine of the window
    /// CRC-32Cs it verified), which an alg-2 permit is matched with (bit 18). The verdict records the digest in the
    /// permit's algorithm ([`MatchedDigest`]). `None` refuses an alg-2 permit as a digest mismatch.
    ///
    /// `own_digest` is `None` when the worker computed no SHA-256 (q143 = B): an alg-1 permit is then refused as a
    /// digest mismatch, never matched by skipping the comparison; an alg-2 permit is matched on its CRC-32C alone.
    pub fn on_permit_with_crc32c(
        &mut self,
        p: &px::FinalValidationPermit,
        own_digest: Option<&[u8; SHA256_LEN]>,
        own_crc32c: Option<u32>,
        keys: &impl PermitKeys,
        now_ms: u64,
    ) -> PutStep {
        if self.terminal() {
            return PutStep::Continue;
        }
        // One permit per stream, and only after StreamEnd; a second one is an order fault (fail closed).
        if !matches!(
            self.state,
            PutState::BodyReceived | PutState::ManifestStaged
        ) || self.verdict.is_some()
        {
            return self.abandon(AbandonReason::Order);
        }
        self.last_activity_ms = now_ms;
        let cx = PermitContext {
            scope: &self.scope,
            exec: &self.exec,
            commit_id: &self.commit_id,
            total_len: self.received,
            issuer: &self.peer,
            digest_alg: self.digest_alg,
        };
        // SEAM-08 INV-RPC-06: no publication without a permit verified under the session key and matched to the
        // worker's own length and digest
        // verify_permit's binding check also compares actual_len with the bytes this worker received (total_len).
        if let Err(e) = permit::verify_permit(p, &cx, keys) {
            return self.abandon(AbandonReason::PermitMismatch(PermitFailure::Refused(e)));
        }
        // verify_permit already held the alg to the dispatch's
        let matched = p.digest.as_ref().and_then(|d| match d.alg {
            // q143 = B: a SHA-256 permit against a worker that computed no SHA-256 is refused, never skipped
            exec::DIGEST_SHA256 => own_digest
                .filter(|o| d.value.as_slice() == o.as_slice())
                .map(|o| MatchedDigest::Sha256(*o)),
            exec::DIGEST_CRC32C => own_crc32c
                .filter(|c| d.value.as_slice() == c.to_be_bytes().as_slice())
                .map(MatchedDigest::Crc32c),
            _ => None,
        });
        let Some(matched) = matched else {
            return self.abandon(AbandonReason::PermitMismatch(PermitFailure::Digest));
        };
        let verdict = VerifiedPermit {
            commit_id: self.commit_id.clone(),
            permit_id: p.permit_id.clone(),
            actual_len: self.received,
            matched,
            permit: p.clone(),
        };
        self.verdict = Some(verdict.clone());
        self.state = if self.manifest_staged {
            PutState::ManifestStaged
        } else {
            PutState::PermitMatched
        };
        PutStep::PersistVerdict(Box::new(verdict))
    }

    /// Every required durability receipt is held and the staged manifest is persisted (MVP §9 step 4).
    pub fn manifest_staged(&mut self) -> Result<(), NotNow> {
        match self.state {
            PutState::BodyReceived => self.state = PutState::ManifestStaged,
            // Stays PermitMatched until the verdict is durable as well.
            PutState::PermitMatched => {}
            s => {
                return Err(NotNow {
                    input: "manifest_staged",
                    state: s,
                });
            }
        }
        self.manifest_staged = true;
        self.settle();
        Ok(())
    }

    /// The verified verdict is durable in the staged candidate, behind the records' `fdatasync` (§3.6 rule 14 (a)).
    pub fn verdict_persisted(&mut self) -> Result<(), NotNow> {
        if self.verdict.is_none() || self.terminal() {
            return Err(NotNow {
                input: "verdict_persisted",
                state: self.state,
            });
        }
        self.verdict_persisted = true;
        self.settle();
        Ok(())
    }

    // ReadyToPublish needs all three: the staged manifest, a matched permit and its durable verdict (§3.14 diagram).
    fn settle(&mut self) {
        if self.manifest_staged && self.verdict.is_some() && self.verdict_persisted {
            self.state = PutState::ReadyToPublish;
        }
    }

    /// Whether publication may run now.
    pub fn ready_to_publish(&self) -> bool {
        self.state == PutState::ReadyToPublish
    }

    /// The publication transaction committed: returns the terminal `Completed` body. Its commit ID must be the
    /// stream's.
    pub fn committed(
        &mut self,
        outcome: px::CommittedOutcome,
        audit: px::AuditEvidence,
    ) -> Result<px::Completed, NotNow> {
        if self.state != PutState::ReadyToPublish || outcome.commit_id != self.commit_id {
            return Err(NotNow {
                input: "committed",
                state: self.state,
            });
        }
        let c = px::Completed {
            outcome: Some(px::Outcome {
                kind: Some(px::outcome::Kind::Committed(outcome)),
            }),
            audit: Some(audit),
        };
        // The worker never sends a Completed the lb would refuse (no success without the audit evidence).
        exec::validate_completed(&c, exec::TargetKind::Put, &self.commit_id).map_err(|_| {
            NotNow {
                input: "committed (invalid outcome or audit)",
                state: self.state,
            }
        })?;
        self.state = PutState::Committed;
        Ok(c)
    }

    /// Pilot multipart: the part-commit transaction committed; returns the terminal `Completed` (`PartStaged`). As
    /// [`Self::committed`]: only from `ReadyToPublish`, and its commit ID must be the stream's.
    pub fn part_staged(
        &mut self,
        staged: px::PartStaged,
        audit: px::AuditEvidence,
    ) -> Result<px::Completed, NotNow> {
        if self.state != PutState::ReadyToPublish || staged.commit_id != self.commit_id {
            return Err(NotNow {
                input: "part_staged",
                state: self.state,
            });
        }
        let c = px::Completed {
            outcome: Some(px::Outcome {
                kind: Some(px::outcome::Kind::PartStaged(staged)),
            }),
            audit: Some(audit),
        };
        // SEAM-08 INV-RPC-06: part success only through the permit gate, with a Completed the lb accepts
        exec::validate_completed(&c, exec::TargetKind::Part, &self.commit_id).map_err(|_| {
            NotNow {
                input: "part_staged (invalid outcome or audit)",
                state: self.state,
            }
        })?;
        self.state = PutState::Committed;
        Ok(c)
    }

    /// The publication guard failed, or `Reconcile` fenced the commit first.
    pub fn fenced(&mut self) -> PutStep {
        if self.state == PutState::Committed {
            return PutStep::Continue;
        }
        self.abandon(AbandonReason::Fenced)
    }

    /// The lb's `Cancel` (§3.17): it abandons the stream in every state but `Committed`, where it has no effect.
    pub fn on_cancel(&mut self, c: &px::Cancel) -> PutStep {
        if self.terminal() {
            return PutStep::Continue;
        }
        if exec::validate_cancel(c).is_err() {
            return self.abandon(AbandonReason::Order);
        }
        let reason = if c.reason == CANCEL_PAYLOAD_INVALID {
            AbandonReason::PayloadInvalid
        } else {
            AbandonReason::Cancelled { reason: c.reason }
        };
        self.abandon(reason)
    }

    /// The session to the lb ended. Before a matched permit the stream is abandoned; after it, publication may still
    /// run, because the permit is proven and its verdict is (or will be) durable (§3.14 rule 6).
    pub fn session_lost(&mut self) -> PutStep {
        if self.terminal() || self.verdict.is_some() {
            return PutStep::Continue;
        }
        self.abandon(AbandonReason::SessionLost)
    }

    /// The timer (§3.18): idle while receiving, or no permit within the wait after `StreamEnd`.
    pub fn poll(&mut self, now_ms: u64) -> PutStep {
        if self.terminal() {
            return PutStep::Continue;
        }
        let since = |t: u64| now_ms.saturating_sub(t);
        match (self.state, self.stream_end_ms) {
            (PutState::Reserved | PutState::Receiving, _)
                if since(self.last_activity_ms) > u64::from(self.timeouts.exec_idle_ms) =>
            {
                self.abandon(AbandonReason::IdleTimeout)
            }
            (PutState::BodyReceived | PutState::ManifestStaged, Some(end))
                if self.verdict.is_none()
                    && since(end) > u64::from(self.timeouts.permit_wait_ms) =>
            {
                self.abandon(AbandonReason::PermitTimeout)
            }
            _ => PutStep::Continue,
        }
    }
}

/// The worker GET states (§3.13).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GetState {
    /// `Accepted(HeadConfirm)` sent; posting windows.
    Streaming,
    /// `StreamEnd` sent.
    StreamEnded,
    /// Terminal: `Completed(ReadDone)` sent.
    Completed,
    /// Terminal: cancelled or timed out.
    Cancelled,
}

/// One relayed GET on the worker. The version is fixed at `new`: a GET never splices another (§3.13, INV-RPC-14).
#[derive(Clone, Debug)]
pub struct WorkerGet {
    state: GetState,
    expected: u64,
    sent: u64,
    timeouts: Timeouts,
    last_activity_ms: u64,
}

/// A refused GET step: not allowed now, or a byte rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GetRefused {
    /// The rule or step.
    pub rule: &'static str,
    /// The state.
    pub state: GetState,
}

impl WorkerGet {
    /// After `Accepted` for a GET of `expected_bytes` (the range length, or the object length).
    pub fn new(expected_bytes: u64, timeouts: Timeouts, now_ms: u64) -> Self {
        Self {
            state: GetState::Streaming,
            expected: expected_bytes,
            sent: 0,
            timeouts,
            last_activity_ms: now_ms,
        }
    }

    /// The current state.
    pub fn state(&self) -> GetState {
        self.state
    }

    fn refuse(&self, rule: &'static str) -> GetRefused {
        GetRefused {
            rule,
            state: self.state,
        }
    }

    /// The worker posts a window of `len` bytes at `offset`: contiguous, non-empty, never past the expected bytes.
    pub fn window_posted(&mut self, offset: u64, len: u32, now_ms: u64) -> Result<(), GetRefused> {
        if self.state != GetState::Streaming {
            return Err(self.refuse("window_posted after StreamEnd or a terminal state"));
        }
        let end = self
            .sent
            .checked_add(u64::from(len))
            .filter(|end| offset == self.sent && len > 0 && *end <= self.expected)
            .ok_or_else(|| self.refuse("contiguous, non-empty, never past the expected bytes"))?;
        self.sent = end;
        self.last_activity_ms = now_ms;
        Ok(())
    }

    /// Activity on the stream (a `WindowGrant` or `WindowReleased` from the lb).
    pub fn on_activity(&mut self, now_ms: u64) {
        self.last_activity_ms = now_ms;
    }

    /// Every expected byte is posted: returns `StreamEnd`.
    pub fn stream_end(&mut self) -> Result<px::StreamEnd, GetRefused> {
        if self.state != GetState::Streaming || self.sent != self.expected {
            return Err(self.refuse("StreamEnd only at exactly the expected bytes"));
        }
        self.state = GetState::StreamEnded;
        Ok(px::StreamEnd {
            total_len: self.sent,
        })
    }

    /// After `StreamEnd`: returns the terminal `Completed(ReadDone)`.
    pub fn completed(
        &mut self,
        checksum_verified: bool,
        audit: px::AuditEvidence,
    ) -> Result<px::Completed, GetRefused> {
        if self.state != GetState::StreamEnded {
            return Err(self.refuse("Completed only after StreamEnd"));
        }
        let c = px::Completed {
            outcome: Some(px::Outcome {
                kind: Some(px::outcome::Kind::ReadDone(px::ReadDone {
                    bytes_sent: self.sent,
                    checksum_verified,
                })),
            }),
            audit: Some(audit),
        };
        exec::validate_completed(&c, exec::TargetKind::Read, &[])
            .map_err(|_| self.refuse("Completed with valid audit evidence"))?;
        self.state = GetState::Completed;
        Ok(c)
    }

    /// The lb's `Cancel`: the worker stops posting; window release and fencing stay with the transport (§3.17).
    pub fn on_cancel(&mut self, c: &px::Cancel) -> Result<(), GetRefused> {
        exec::validate_cancel(c).map_err(|_| self.refuse("a valid Cancel"))?;
        if matches!(self.state, GetState::Streaming | GetState::StreamEnded) {
            self.state = GetState::Cancelled;
        }
        Ok(())
    }

    /// The timer: an idle GET stream is cancelled after `exec_idle_ms` (§3.18).
    pub fn poll(&mut self, now_ms: u64) -> bool {
        if matches!(self.state, GetState::Streaming | GetState::StreamEnded)
            && now_ms.saturating_sub(self.last_activity_ms) > u64::from(self.timeouts.exec_idle_ms)
        {
            self.state = GetState::Cancelled;
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests;
