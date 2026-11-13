//! The sans-I/O `nvrpc/1` session state machine (SEAM-08 0.3 §3.6 rules 8-12, §3.12, §3.22).
//!
//! The caller owns the socket, decodes frame headers ([`crate::frame`]) and HELLO bodies ([`crate::hello`]), feeds
//! every received frame to [`Session::on_frame`] with a monotonic time in milliseconds, calls [`Session::poll`] on a
//! timer, and executes the [`Action`]s it gets back. The machine decides what is allowed in which state, answers PING,
//! tracks the stream table and the control-event credits, drives GOAWAY drain and liveness, and closes on the first
//! violation. Ready is reachable only after the SEAM-13 and SEAM-14 checks of the handshake (§3.6 rule 1: no
//! application work before the authenticated handshake). Since 0.9 (§3.6 rule 15) the handshake has three messages:
//! the initiator reaches Ready through [`Session::send_finish`] then [`Session::hello_verified`], the acceptor through
//! [`Session::hello_verified`] then, once the initiator's HELLO_FINISH has arrived and verified,
//! [`Session::finish_verified`].
//!
//! Every peer-driven piece of state is bounded: at most `max_streams` stream entries, one outstanding PING, and `u32`
//! credits. Nothing here reads a clock (INV-RPC-27).

use std::collections::BTreeMap;

use nv_stx_errors::map::rpc::{
    Call, DecodedStatus, decode_malformed, decode_missing, decode_status,
};
use nv_stx_errors::{NvStxError, err};
use prost::Message;

use crate::features::Feature;
use crate::frame::{DecodeLimits, END_STREAM, FrameHeader, FrameType};
use crate::hello::Negotiated;
use crate::proto;
use crate::session::{Side, StreamIds};
use crate::status::RpcStatus;

/// SEAM-08 §3.25 tunables the machine uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionConfig {
    /// `rpc.hello_timeout_ms`.
    pub hello_timeout_ms: u64,
    /// `rpc.ping_interval_ms`.
    pub ping_interval_ms: u64,
    /// `rpc.ping_miss_limit`.
    pub ping_miss_limit: u32,
    /// `rpc.session_drain_ms`.
    pub session_drain_ms: u32,
}

impl Default for SessionConfig {
    /// The §3.25 defaults: 5 000 ms, 5 000 ms, 3, 30 000 ms.
    fn default() -> SessionConfig {
        SessionConfig {
            hello_timeout_ms: 5_000,
            ping_interval_ms: 5_000,
            ping_miss_limit: 3,
            session_drain_ms: 30_000,
        }
    }
}

/// GOAWAY reason codes (`envelope.proto`, append-only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GoAwayReason {
    /// 1: storage or LB drain (§3.22).
    Drain,
    /// 2: admission refresh failed (§3.6 rule 4).
    AdmissionRefreshFailed,
    /// 3: capability key rotation (§3.6 rule 5).
    CapKeyRotation,
    /// 4: identity, admission or role authorization revoked.
    Revoked,
}

impl GoAwayReason {
    /// The wire code.
    pub fn code(self) -> u32 {
        match self {
            GoAwayReason::Drain => 1,
            GoAwayReason::AdmissionRefreshFailed => 2,
            GoAwayReason::CapKeyRotation => 3,
            GoAwayReason::Revoked => 4,
        }
    }

    /// Decodes a received code. 0 is invalid; a code this release does not know is read as `Drain`, since a newer
    /// peer's new reason still means drain (§5 staged rollout).
    pub fn from_wire(code: u32) -> Option<GoAwayReason> {
        match code {
            0 => None,
            2 => Some(GoAwayReason::AdmissionRefreshFailed),
            3 => Some(GoAwayReason::CapKeyRotation),
            4 => Some(GoAwayReason::Revoked),
            _ => Some(GoAwayReason::Drain),
        }
    }
}

/// The session's phase (§3.6 diagram).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Before Ready: waiting for the peer's HELLO (acceptor) or HELLO_ACK (initiator), then for `hello_verified`.
    Handshake,
    /// Application frames flow.
    Ready,
    /// A GOAWAY was sent or received; open streams finish within the drain budget.
    Draining,
    /// Ended; every input is ignored.
    Closed,
}

/// What the caller must do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Send this frame.
    Send {
        /// The header (already valid for the session's limits).
        header: FrameHeader,
        /// The encoded body.
        body: Vec<u8>,
    },
    /// After a received GOAWAY: our streams the peer never processed. Safe to reselect, since execution never started
    /// (§3.17, §3.22).
    Unprocessed(Vec<u64>),
    /// The drain budget ran out with these streams still open: the service cancels or reconciles each (§3.22).
    Abandoned(Vec<u64>),
    /// End the session with this status. For a non-OK status the service sends a SESSION_ERROR first, with
    /// [`Session::session_error`] (which returns this action itself) and its own error or [`session_error_for`].
    /// Every stream still open is ended; the service cancels or reconciles each it holds (§3.22).
    Close {
        /// `OK` after a clean drain, otherwise the reason.
        status: RpcStatus,
    },
    /// The peer ended the session with a SESSION_ERROR (§3.6 rule 8; SEAM-08 0.4). Its body classified by SEAM-20's
    /// decoder as a read, since a session-level refusal is not itself a mutation; never success.
    PeerError {
        /// The peer's `RpcStatus`; `None` for an unknown number or `OK` (a SESSION_ERROR is never OK).
        status: Option<RpcStatus>,
        /// The peer's `ErrorStatus`, decoded (`ERR_UNKNOWN_CODE` when absent, `ERR_MALFORMED_MESSAGE` when the body
        /// does not decode).
        error: DecodedStatus,
    },
}

/// The SEAM-20 code a sender uses for a session-level status when it has no more specific error (SEAM-08 0.4). The
/// machine and the frame decoder raise these; SEAM-08's own `RPC_*` codes are not registered yet (SEAM-20 §3.6).
pub fn session_error_for(status: RpcStatus) -> NvStxError {
    let code = match status {
        RpcStatus::ProtocolViolation => err::ERR_MALFORMED_MESSAGE,
        RpcStatus::DeadlineExceeded => err::ERR_DEADLINE_EXCEEDED,
        RpcStatus::VersionUnsupported | RpcStatus::RequiredFeatureUnknown => err::ERR_UNSUPPORTED,
        _ => err::ERR_INTERNAL,
    };
    NvStxError::builder(code).build()
}

/// How many control-event credits a receiver gathers before it returns them in one `STREAM_CREDIT`: half the agreed
/// `initial_event_credits`, at least 1. §3.6 rule 9 leaves the timing to the receiver ("as it frees queue space").
/// A receiver that holds back fewer than this many leaves its peer more than half the window, so a peer is never
/// stalled on credits the receiver holds; a small operation's events (a 64 KiB PUT's 4 and 5) fit in the first half
/// and cost no `STREAM_CREDIT` at all. The bound is unchanged: credits still return only for events taken.
pub const fn credit_batch(initial_event_credits: u32) -> u32 {
    let half = initial_event_credits / 2;
    if half == 0 { 1 } else { half }
}

/// Reads a received SESSION_ERROR body (SEAM-08 0.4, SEAM-20 §3.22).
fn peer_error(body: &[u8]) -> Action {
    match proto::SessionError::decode(body) {
        Ok(m) => {
            let status = RpcStatus::from_wire(m.status).filter(|s| *s != RpcStatus::Ok);
            let error = match m.error {
                Some(e) => {
                    let len = e.encoded_len();
                    decode_status(&e.into(), len, Call::Read)
                }
                None => decode_missing(Call::Read),
            };
            Action::PeerError { status, error }
        }
        Err(_) => Action::PeerError {
            status: None,
            error: decode_malformed(Call::Read),
        },
    }
}

/// A local call the machine refused. No frame was produced, and the session goes on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalError {
    /// The session is not Ready (handshake, draining after a GOAWAY either way, or closed).
    NotReady,
    /// `max_streams` streams are open.
    TooManyStreams,
    /// Our stream-ID space is exhausted; the session must be replaced.
    IdsExhausted,
    /// No such open stream, or our half of it is closed.
    NoStream,
    /// No control-event credit left on that stream: wait for the peer's STREAM_CREDIT.
    NoCredit,
    /// A credit grant of 0, or one that would overflow the peer's allowance.
    BadGrant,
    /// `hello_verified` without the peer's HELLO (or HELLO_ACK) received first.
    NoHello,
    /// (0.9) The initiator called `hello_verified` before [`Session::send_finish`]: Ready never precedes HELLO_FINISH.
    FinishNotSent,
    /// (0.9) The acceptor called `finish_verified` without a HELLO_FINISH received after `hello_verified`.
    NoFinish,
    /// (0.9) A handshake call made on the wrong side, twice, or out of order (`send_finish` on the acceptor or a
    /// second time, `finish_verified` on the initiator, a second `hello_verified`).
    HandshakeOrder,
    /// (0.9) A `send_finish` proof outside 1..=[`crate::hello::MAX_CHANNEL_BINDING_PROOF`] bytes.
    ProofLength,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StreamState {
    local_open: bool,
    peer_open: bool,
    /// EVENTs we may still send on this stream.
    our_credits: u32,
    /// EVENTs the peer may still send on this stream.
    peer_allowance: u32,
    /// (S4.7) The largest RESPONSE body this stream takes, chosen from its REQUEST's kind when it opened
    /// (`exec::response_body_max`); `exec::FRAME_BODY_MAX` unless that was META `ReadPolicyState`.
    response_max: u32,
}

/// One `nvrpc/1` session.
#[derive(Debug)]
pub struct Session {
    side: Side,
    config: SessionConfig,
    phase: Phase,
    created_ms: u64,
    hello_received: bool,
    /// (0.9) Initiator: HELLO_FINISH was built by `send_finish`. Acceptor: the peer's HELLO_FINISH has arrived.
    finish_done: bool,
    negotiated: Option<Negotiated>,
    ids: StreamIds,
    last_local: u64,
    streams: BTreeMap<u64, StreamState>,
    /// Streams in `streams` that we opened, and that the peer opened: `max_streams` bounds each (rule 9).
    ours_open: usize,
    theirs_open: usize,
    last_rx_ms: u64,
    next_nonce: u64,
    outstanding_ping: Option<(u64, u64)>,
    goaway_sent_last: Option<u64>,
    goaway_received_last: Option<u64>,
    drain_deadline_ms: Option<u64>,
}

impl Session {
    /// A new session at `now_ms`, before any frame.
    pub fn new(side: Side, config: SessionConfig, now_ms: u64) -> Session {
        Session {
            side,
            config,
            phase: Phase::Handshake,
            created_ms: now_ms,
            hello_received: false,
            finish_done: false,
            negotiated: None,
            ids: StreamIds::new(side),
            last_local: 0,
            streams: BTreeMap::new(),
            ours_open: 0,
            theirs_open: 0,
            last_rx_ms: now_ms,
            next_nonce: 1,
            outstanding_ping: None,
            goaway_sent_last: None,
            goaway_received_last: None,
            drain_deadline_ms: None,
        }
    }

    /// The phase.
    pub fn phase(&self) -> Phase {
        self.phase
    }

    /// The streams open now, ascending.
    pub fn open_streams(&self) -> Vec<u64> {
        self.streams.keys().copied().collect()
    }

    /// The frame-decoder limits for this session (nv-stx7's #432 advisory (c)). Before Ready these are
    /// `DecodeLimits::PRE_HELLO`; after, the agreed `max_frame_body`, with `INLINE_PAYLOAD` defined only when
    /// `inline.small-payload` is in the enabled set.
    pub fn decode_limits(&self) -> DecodeLimits {
        // §3.6 rule 8: PRE_HELLO until Ready (0.9: the acceptor is negotiated but not yet Ready while it waits for
        // HELLO_FINISH)
        if self.phase == Phase::Handshake {
            return DecodeLimits::PRE_HELLO;
        }
        match self.negotiated {
            None => DecodeLimits::PRE_HELLO,
            Some(n) => DecodeLimits {
                max_body: n.limits.max_frame_body,
                inline_payload: n.features.contains(Feature::INLINE_SMALL_PAYLOAD),
            },
        }
    }

    fn end(&mut self) {
        self.phase = Phase::Closed;
        self.streams.clear();
        self.ours_open = 0;
        self.theirs_open = 0;
    }

    fn close(&mut self, status: RpcStatus) -> Vec<Action> {
        self.end();
        vec![Action::Close { status }]
    }

    fn insert_stream(&mut self, id: u64, state: StreamState) {
        if self.streams.insert(id, state).is_none() {
            if self.side.opens(id) {
                self.ours_open = self.ours_open.saturating_add(1);
            } else {
                self.theirs_open = self.theirs_open.saturating_add(1);
            }
        }
    }

    fn remove_stream(&mut self, id: u64) {
        if self.streams.remove(&id).is_some() {
            if self.side.opens(id) {
                self.ours_open = self.ours_open.saturating_sub(1);
            } else {
                self.theirs_open = self.theirs_open.saturating_sub(1);
            }
        }
    }

    /// Whether `id` was never opened by either side (above the highest ID each side has used): a frame for it cannot
    /// refer to a stream that has just ended (rule 9; nv-stx7's #446 advisory A1).
    fn never_opened(&self, id: u64) -> bool {
        if self.side.opens(id) {
            id > self.last_local
        } else {
            id > self.ids.last_peer()
        }
    }

    fn violation(&mut self) -> Vec<Action> {
        self.close(RpcStatus::ProtocolViolation)
    }

    fn send(&self, t: FrameType, stream_id: u64, body: Vec<u8>) -> Option<Action> {
        let len = u32::try_from(body.len()).ok()?;
        let header = FrameHeader::new(t, 0, stream_id, len, self.decode_limits()).ok()?;
        Some(Action::Send { header, body })
    }

    /// Feeds one received frame (its header and body bytes) at `now_ms`.
    pub fn on_frame(&mut self, h: FrameHeader, body: &[u8], now_ms: u64) -> Vec<Action> {
        if self.phase == Phase::Closed {
            return Vec::new();
        }
        self.last_rx_ms = now_ms;
        // SESSION_ERROR: the peer ends the session, in any phase (it is how a peer refuses our HELLO). Streams still
        // open are handed over first, then the peer's error (SEAM-08 0.4).
        if h.frame_type() == FrameType::SessionError {
            let mut out = Vec::new();
            let open = self.open_streams();
            if !open.is_empty() {
                // SEAM-20 INV-ERR-13: an interrupted write is reconciled by its identity, never assumed failed.
                out.push(Action::Abandoned(open));
            }
            out.push(peer_error(body));
            self.end();
            return out;
        }
        let expected_hello = match self.side {
            Side::Acceptor => FrameType::Hello,
            Side::Initiator => FrameType::HelloAck,
        };
        if self.phase == Phase::Handshake {
            // SEAM-08 INV-RPC-18: no application work before the authenticated handshake completes (§3.6 rule 1).
            if h.frame_type() == expected_hello && !self.hello_received {
                self.hello_received = true;
                return Vec::new();
            }
            // SEAM-08 INV-RPC-18: the acceptor takes one HELLO_FINISH, and only after its own HELLO_ACK went out
            // (`hello_verified`); the initiator never takes one (0.9, §3.6 rules 8 and 15)
            if self.side == Side::Acceptor
                && h.frame_type() == FrameType::HelloFinish
                && self.negotiated.is_some()
                && !self.finish_done
            {
                self.finish_done = true;
                return Vec::new();
            }
            return self.violation();
        }
        // SEAM-08 INV-RPC-28: on a session that agreed a larger max_frame_body, only a CompleteMultipartUpload
        // Dispatch, a WindowPosted EVENT and (S4.7) a RESPONSE on a ReadPolicyState stream may exceed 64 KiB (§3.3);
        // any other frame over it ends the session, on either side. A RESPONSE's bound is its stream's, read from the
        // header alone (type, stream, body_len) before any body byte is looked at; a stream never opened is held to
        // 64 KiB here and refused below
        let within = if h.frame_type() == FrameType::Response {
            let bound = self
                .streams
                .get(&h.stream_id())
                .map_or(crate::exec::FRAME_BODY_MAX, |s| s.response_max);
            h.body_len() <= bound
        } else {
            crate::exec::body_within_bound(h.frame_type(), body)
        };
        if !within {
            return self.violation();
        }
        match h.frame_type() {
            FrameType::Hello | FrameType::HelloAck | FrameType::HelloFinish => self.violation(),
            FrameType::Ping => self.on_ping(body),
            FrameType::Pong => self.on_pong(body),
            FrameType::GoAway => self.on_goaway(body, now_ms),
            FrameType::StreamCredit => self.on_credit(h, body),
            FrameType::Request => self.on_request(h),
            FrameType::Response | FrameType::Event | FrameType::Cancel => self.on_stream_frame(h),
            FrameType::SessionError => Vec::new(), // handled above
        }
    }

    fn on_ping(&mut self, body: &[u8]) -> Vec<Action> {
        let Ok(p) = proto::Ping::decode(body) else {
            return self.violation();
        };
        let pong = proto::Ping { nonce: p.nonce }.encode_to_vec();
        self.send(FrameType::Pong, 0, pong).into_iter().collect()
    }

    fn on_pong(&mut self, body: &[u8]) -> Vec<Action> {
        let Ok(p) = proto::Ping::decode(body) else {
            return self.violation();
        };
        match self.outstanding_ping {
            Some((nonce, _)) if nonce == p.nonce => {
                self.outstanding_ping = None;
                Vec::new()
            }
            _ => self.violation(),
        }
    }

    fn on_goaway(&mut self, body: &[u8], now_ms: u64) -> Vec<Action> {
        let Ok(g) = proto::GoAway::decode(body) else {
            return self.violation();
        };
        let Some(reason) = GoAwayReason::from_wire(g.reason) else {
            return self.violation();
        };
        let last = g.last_accepted_stream;
        // It names one of our streams (or none), never one we have not opened yet.
        if last != 0 && (!self.side.opens(last) || last > self.last_local) {
            return self.violation();
        }
        // A later GOAWAY may lower the mark, never raise it.
        if self.goaway_received_last.is_some_and(|prev| last > prev) {
            return self.violation();
        }
        self.goaway_received_last = Some(last);
        let unprocessed: Vec<u64> = self
            .streams
            .keys()
            .copied()
            .filter(|id| self.side.opens(*id) && *id > last)
            .collect();
        for id in &unprocessed {
            self.remove_stream(*id);
        }
        // §3.6 rule 11 (0.15): REVOKED drains with budget 0 whatever drain_budget_ms the frame carries; the receiver
        // never relies on the sender's 0 (an in-flight re-run is SEAM-14 INV-AUZ-30's next revalidation and fails
        // closed). Every other reason keeps min(sent, rpc.session_drain_ms).
        let budget = if reason == GoAwayReason::Revoked {
            0
        } else {
            u64::from(g.drain_budget_ms.min(self.config.session_drain_ms))
        };
        let deadline = now_ms.saturating_add(budget);
        self.drain_deadline_ms = Some(self.drain_deadline_ms.map_or(deadline, |d| d.min(deadline)));
        self.phase = Phase::Draining;
        if unprocessed.is_empty() {
            Vec::new()
        } else {
            vec![Action::Unprocessed(unprocessed)]
        }
    }

    fn on_credit(&mut self, h: FrameHeader, body: &[u8]) -> Vec<Action> {
        // OD-RPC-20 default (a): no session-scoped credit is defined, so STREAM_CREDIT on stream 0 is refused.
        if h.stream_id() == 0 {
            return self.violation();
        }
        let Ok(c) = proto::Credit::decode(body) else {
            return self.violation();
        };
        if c.events == 0 {
            return self.violation();
        }
        // A credit for a stream that has just closed is not an error; one for a stream never opened is.
        if self.never_opened(h.stream_id()) {
            return self.violation();
        }
        let Some(s) = self.streams.get_mut(&h.stream_id()) else {
            return Vec::new();
        };
        match s.our_credits.checked_add(c.events) {
            Some(v) => {
                s.our_credits = v;
                Vec::new()
            }
            None => self.violation(),
        }
    }

    fn initial_credits(&self) -> u32 {
        self.negotiated
            .map_or(0, |n| n.limits.initial_event_credits)
    }

    /// `max_streams` bounds the streams each side has open of its own (rule 9, per direction: two conformant sides
    /// opening concurrently can never exceed it; nv-stx7's #446 F1).
    fn max_streams(&self) -> usize {
        self.negotiated.map_or(0, |n| {
            usize::try_from(n.limits.max_streams).unwrap_or(usize::MAX)
        })
    }

    fn on_request(&mut self, h: FrameHeader) -> Vec<Action> {
        let id = h.stream_id();
        if self.ids.accept_peer(id).is_err() {
            return self.violation();
        }
        // Rule 11: the GOAWAY sender opens no new stream; the transports are ordered, so any REQUEST it sent before its
        // GOAWAY arrived before it.
        if self.goaway_received_last.is_some() {
            return self.violation();
        }
        // After our GOAWAY, a stream above the mark we sent is never processed (§3.22).
        if self.goaway_sent_last.is_some_and(|mark| id > mark) {
            return Vec::new();
        }
        if self.theirs_open >= self.max_streams() {
            return self.violation();
        }
        let credits = self.initial_credits();
        self.insert_stream(
            id,
            StreamState {
                local_open: true,
                peer_open: h.flags() & END_STREAM == 0,
                our_credits: credits,
                peer_allowance: credits,
                // a peer's stream: we never take a RESPONSE on it (rule 9)
                response_max: crate::exec::FRAME_BODY_MAX,
            },
        );
        Vec::new()
    }

    fn on_stream_frame(&mut self, h: FrameHeader) -> Vec<Action> {
        let id = h.stream_id();
        // Frames on a peer stream we ignored after our GOAWAY are ignored with it; only a stream the peer did REQUEST.
        if !self.streams.contains_key(&id)
            && self.side.peer().opens(id)
            && !self.never_opened(id)
            && self.goaway_sent_last.is_some_and(|mark| id > mark)
        {
            return Vec::new();
        }
        // Rule 9: a RESPONSE comes only from the side that did not open the stream (nv-stx7's #446 F3).
        if h.frame_type() == FrameType::Response && self.side.peer().opens(id) {
            return self.violation();
        }
        let Some(s) = self.streams.get_mut(&id) else {
            return self.violation();
        };
        if !s.peer_open {
            return self.violation();
        }
        if h.frame_type() == FrameType::Event {
            // §3.12: control-event credits bound the events queued per stream.
            match s.peer_allowance.checked_sub(1) {
                Some(v) => s.peer_allowance = v,
                None => return self.violation(),
            }
        }
        if h.flags() & END_STREAM != 0 {
            s.peer_open = false;
        }
        self.reap(id);
        Vec::new()
    }

    fn reap(&mut self, id: u64) {
        if self
            .streams
            .get(&id)
            .is_some_and(|s| !s.local_open && !s.peer_open)
        {
            self.remove_stream(id);
        }
    }

    /// Records the negotiation after the service has verified the peer's HELLO (or HELLO_ACK) (SEAM-13/14 checks, then
    /// [`crate::hello::negotiate_hello`]). The caller calls it before it feeds the next frame: any frame other than
    /// SESSION_ERROR that arrives too early is a `PROTOCOL_VIOLATION`.
    ///
    /// 0.9 (§3.6 rule 15): on the **initiator** it moves to Ready, and only after [`Session::send_finish`] built the
    /// HELLO_FINISH (else [`LocalError::FinishNotSent`]). On the **acceptor** it does not: the session then waits for
    /// the initiator's HELLO_FINISH, and [`Session::finish_verified`] is the acceptor's only path to Ready.
    pub fn hello_verified(
        &mut self,
        negotiated: Negotiated,
        now_ms: u64,
    ) -> Result<(), LocalError> {
        if self.phase != Phase::Handshake {
            return Err(LocalError::NotReady);
        }
        if !self.hello_received {
            return Err(LocalError::NoHello);
        }
        if self.negotiated.is_some() {
            return Err(LocalError::HandshakeOrder);
        }
        // SEAM-08 INV-RPC-18: neither side is Ready before the initiator's proof exists (0.9, §3.6 rule 15)
        match self.side {
            Side::Initiator => {
                if !self.finish_done {
                    return Err(LocalError::FinishNotSent);
                }
                self.negotiated = Some(negotiated);
                self.phase = Phase::Ready;
            }
            Side::Acceptor => self.negotiated = Some(negotiated),
        }
        self.last_rx_ms = now_ms;
        Ok(())
    }

    /// (0.9, §3.6 rule 15) The initiator's HELLO_FINISH: after the HELLO_ACK has been received and verified (the
    /// acceptor's proof included), the caller passes its own SEAM-13 §3.14 proof (`signer_side` 1) and sends the
    /// returned frame, then calls [`Session::hello_verified`]. Once per session, initiator only, 1..=72 bytes.
    pub fn send_finish(&mut self, proof: Vec<u8>) -> Result<Action, LocalError> {
        if self.side != Side::Initiator || self.finish_done {
            return Err(LocalError::HandshakeOrder);
        }
        if self.phase != Phase::Handshake {
            return Err(LocalError::NotReady);
        }
        if !self.hello_received {
            return Err(LocalError::NoHello);
        }
        if proof.is_empty() || proof.len() > crate::hello::MAX_CHANNEL_BINDING_PROOF {
            return Err(LocalError::ProofLength);
        }
        let body = proto::HelloFinish {
            channel_binding_proof: proof,
        }
        .encode_to_vec();
        let action = self
            .send(FrameType::HelloFinish, 0, body)
            .ok_or(LocalError::ProofLength)?;
        self.finish_done = true;
        Ok(action)
    }

    /// (0.9, §3.6 rule 15) The acceptor's only path to Ready: after `hello_verified`, a HELLO_FINISH was received, and
    /// the service has checked it ([`crate::hello::validate_hello_finish`]) and verified its proof with SEAM-13. A
    /// failed verification is not reported here: the service ends the session (`ID_KEY_POSSESSION_FAILED`).
    pub fn finish_verified(&mut self, now_ms: u64) -> Result<(), LocalError> {
        if self.side != Side::Acceptor {
            return Err(LocalError::HandshakeOrder);
        }
        if self.phase != Phase::Handshake {
            return Err(LocalError::NotReady);
        }
        if self.negotiated.is_none() || !self.finish_done {
            return Err(LocalError::NoFinish);
        }
        self.phase = Phase::Ready;
        self.last_rx_ms = now_ms;
        Ok(())
    }

    /// Opens a stream of ours (the caller then sends its REQUEST). Ready only, and never after a GOAWAY either way. Its
    /// RESPONSE is held to `exec::FRAME_BODY_MAX`; [`Session::open_stream_for`] names the request's kind instead.
    pub fn open_stream(&mut self) -> Result<u64, LocalError> {
        self.open_stream_bounded(crate::exec::FRAME_BODY_MAX)
    }

    /// [`Session::open_stream`] for a REQUEST of `service` and `method`: its RESPONSE may reach
    /// `exec::response_body_max(service, method)` (S4.7: 128 KiB for META `ReadPolicyState` only), checked from each
    /// RESPONSE header before its body is read.
    pub fn open_stream_for(&mut self, service: u32, method: u32) -> Result<u64, LocalError> {
        self.open_stream_bounded(crate::exec::response_body_max(service, method))
    }

    fn open_stream_bounded(&mut self, response_max: u32) -> Result<u64, LocalError> {
        if self.phase != Phase::Ready {
            return Err(LocalError::NotReady);
        }
        if self.ours_open >= self.max_streams() {
            return Err(LocalError::TooManyStreams);
        }
        let id = self.ids.next_local().ok_or(LocalError::IdsExhausted)?;
        self.last_local = id;
        let credits = self.initial_credits();
        self.insert_stream(
            id,
            StreamState {
                local_open: true,
                peer_open: true,
                our_credits: credits,
                peer_allowance: credits,
                response_max,
            },
        );
        Ok(id)
    }

    /// Records that we sent END_STREAM on `stream_id`.
    pub fn local_end(&mut self, stream_id: u64) -> Result<(), LocalError> {
        let s = self
            .streams
            .get_mut(&stream_id)
            .filter(|s| s.local_open)
            .ok_or(LocalError::NoStream)?;
        s.local_open = false;
        self.reap(stream_id);
        Ok(())
    }

    /// Spends one of our control-event credits before the caller sends an EVENT on `stream_id`.
    pub fn send_event(&mut self, stream_id: u64) -> Result<(), LocalError> {
        let s = self
            .streams
            .get_mut(&stream_id)
            .filter(|s| s.local_open)
            .ok_or(LocalError::NoStream)?;
        s.our_credits = s.our_credits.checked_sub(1).ok_or(LocalError::NoCredit)?;
        Ok(())
    }

    /// [`credit_batch`] of this session's agreed `initial_event_credits` (1 before Ready).
    pub fn credit_batch(&self) -> u32 {
        credit_batch(self.initial_credits())
    }

    /// Returns `events` control-event credits to the peer on `stream_id`: the STREAM_CREDIT frame to send.
    pub fn grant_credit(&mut self, stream_id: u64, events: u32) -> Result<Action, LocalError> {
        if events == 0 {
            return Err(LocalError::BadGrant);
        }
        let limits = self.decode_limits();
        let s = self
            .streams
            .get_mut(&stream_id)
            .filter(|s| s.peer_open)
            .ok_or(LocalError::NoStream)?;
        s.peer_allowance = s
            .peer_allowance
            .checked_add(events)
            .ok_or(LocalError::BadGrant)?;
        let body = proto::Credit { events }.encode_to_vec();
        let len = u32::try_from(body.len()).map_err(|_| LocalError::BadGrant)?;
        let header = FrameHeader::new(FrameType::StreamCredit, 0, stream_id, len, limits)
            .map_err(|_| LocalError::BadGrant)?;
        Ok(Action::Send { header, body })
    }

    /// Ends the session with a SESSION_ERROR carrying `error` (SEAM-08 0.4): `[Send, Close { status }]`. Nothing for
    /// a status of `OK` (a SESSION_ERROR is always an error) or on a Closed session. Before Ready the peer is
    /// transport-authenticated but not yet admitted, so the guard, origin and vendor detail are not sent.
    pub fn session_error(&mut self, status: RpcStatus, error: &NvStxError) -> Vec<Action> {
        if self.phase == Phase::Closed || status == RpcStatus::Ok {
            return Vec::new();
        }
        let mut wire = error.to_status();
        if self.phase == Phase::Handshake {
            // SEAM-20 INV-ERR-05: operator detail never reaches a lower-trust audience; an unadmitted peer is one.
            wire.guard.clear();
            wire.origin.clear();
            wire.vendor.clear();
        }
        let body = proto::SessionError {
            status: status.to_wire(),
            error: Some(wire.into()),
        }
        .encode_to_vec();
        let mut out: Vec<Action> = self
            .send(FrameType::SessionError, 0, body)
            .into_iter()
            .collect();
        out.extend(self.close(status));
        out
    }

    /// Starts draining: sends GOAWAY with the highest peer stream we accepted and our drain budget.
    pub fn start_drain(&mut self, reason: GoAwayReason, now_ms: u64) -> Vec<Action> {
        if !matches!(self.phase, Phase::Ready | Phase::Draining) {
            return Vec::new();
        }
        // A later GOAWAY never raises the mark: encode the stored minimum, not the highest ID seen since (a REQUEST
        // ignored above the first mark still advances `last_peer`; nv-stx7's #446 F2).
        let last = self.ids.last_peer();
        let mark = self.goaway_sent_last.map_or(last, |m| m.min(last));
        self.goaway_sent_last = Some(mark);
        let deadline = now_ms.saturating_add(u64::from(self.config.session_drain_ms));
        self.drain_deadline_ms = Some(self.drain_deadline_ms.map_or(deadline, |d| d.min(deadline)));
        self.phase = Phase::Draining;
        let body = proto::GoAway {
            last_accepted_stream: mark,
            reason: reason.code(),
            drain_budget_ms: self.config.session_drain_ms,
        }
        .encode_to_vec();
        self.send(FrameType::GoAway, 0, body).into_iter().collect()
    }

    /// A frame from the peer arrived by `now_ms` and waits, not yet fed, in the caller's receive queue (a caller whose
    /// loop was held, for example by a send to a full socket). Liveness only: it counts as a frame received for rule 10
    /// and touches no handshake or stream state.
    pub fn heard(&mut self, now_ms: u64) {
        if self.phase != Phase::Closed {
            self.last_rx_ms = self.last_rx_ms.max(now_ms);
        }
    }

    /// The timer: the hello timeout, liveness and the drain budget (§3.6 rules 2-3, §3.22).
    pub fn poll(&mut self, now_ms: u64) -> Vec<Action> {
        match self.phase {
            Phase::Closed => Vec::new(),
            Phase::Handshake => {
                if now_ms.saturating_sub(self.created_ms) >= self.config.hello_timeout_ms {
                    self.close(RpcStatus::DeadlineExceeded)
                } else {
                    Vec::new()
                }
            }
            Phase::Ready | Phase::Draining => {
                if self.phase == Phase::Draining {
                    if self.streams.is_empty() {
                        return self.close(RpcStatus::Ok);
                    }
                    if self.drain_deadline_ms.is_some_and(|d| now_ms >= d) {
                        let open = self.open_streams();
                        let mut out = vec![Action::Abandoned(open)];
                        out.extend(self.close(RpcStatus::DeadlineExceeded));
                        return out;
                    }
                }
                self.liveness(now_ms)
            }
        }
    }

    fn liveness(&mut self, now_ms: u64) -> Vec<Action> {
        let interval = self.config.ping_interval_ms.max(1);
        match self.outstanding_ping {
            Some((_, sent_ms)) => {
                // Each full interval without the PONG is one miss; the outstanding PING is never replaced, so a late
                // PONG still matches. Misses count from the later of the PING and the last frame received (or
                // `heard`): a peer still sending is alive while its PONG waits behind a stall (XO order, 6 November
                // 2026, with the lb's progress-aware send), and a silent peer still closes ping_miss_limit intervals
                // after its PING, ping_miss_limit + 1 after its last frame.
                let misses = now_ms
                    .saturating_sub(sent_ms.max(self.last_rx_ms))
                    .checked_div(interval)
                    .unwrap_or(u64::MAX);
                if misses >= u64::from(self.config.ping_miss_limit) {
                    self.close(RpcStatus::DeadlineExceeded)
                } else {
                    Vec::new()
                }
            }
            None => {
                if now_ms.saturating_sub(self.last_rx_ms) < interval {
                    return Vec::new();
                }
                let nonce = self.next_nonce;
                self.next_nonce = self.next_nonce.wrapping_add(1);
                self.outstanding_ping = Some((nonce, now_ms));
                let body = proto::Ping { nonce }.encode_to_vec();
                self.send(FrameType::Ping, 0, body).into_iter().collect()
            }
        }
    }
}
