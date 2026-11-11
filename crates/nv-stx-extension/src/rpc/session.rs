//! The broker side of an `nvwk/1` session (SEAM-16 0.3 §3.12.2-§3.12.3).
//!
//! `BrokerSession::start` sends `LAUNCH` (in production the supervisor writes it before exec; WP-M0-15 slice 3), reads
//! the worker's `HELLO` within the §3.12.3 step 1 deadline, negotiates (`hello::negotiate`) and answers `HELLO_ACK`.
//! `invoke` runs one metadata gate and returns its outcome. Every worker frame is untrusted input. It is bounded
//! by `max_control_body`, checked against the §3.12.2 rules before its body is decoded, and any violation
//! closes the session. Every failure of a gate is an error, never `Continue` (INV-EXT-18). Bodies are read in place
//! from the receive buffer by `recv` (SEAM-16 0.13): no copy, no `extensions` map, and a body with more than
//! `recv::MAX_WORKER_EXTENSIONS` entries is a protocol violation (INV-EXT-76).
//!
//! [DESIGN] After a timeout or a violation the session is closed and every later `invoke` fails with
//! `EXT_WORKER_CRASHED`. The worker is replaced (supervisor, slice 3), so a late result can never be read as the
//! answer to a later invocation. Peer credentials (`SO_PASSCRED`/`SCM_CREDENTIALS`, §3.12.1 check 2) arrive with
//! spawn (slice 3).

use std::io;
use std::os::unix::net::UnixDatagram;
use std::time::{Duration, Instant};

use nv_stx_extension_api::dispatch::PrePublishOutcome;
use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::{BoundedReason, GateOutcome, HookId, callbacks};
use prost::Message;

use super::callback;
use super::frame::{
    END_STREAM, FrameError, FrameHeader, FrameType, HARD_MAX_BODY, HEADER_LEN, decode_header,
    encode_header,
};
use super::hello::{Agreed, BrokerOffer, HelloOffer, HelloRefusal, negotiate};
use super::proto;
use super::recv::{self, ReadError};
use crate::sandbox::peer::{ExpectedPeer, PeerCreds, enable_passcred, recv_with_creds};

/// Default `max_control_body` (SEAM-16 §3.12.3 step 5).
pub const DEFAULT_MAX_CONTROL_BODY: u32 = 64 * 1024;
/// Deadline for the worker's `HELLO` (§3.12.3 step 1).
pub const HELLO_DEADLINE: Duration = Duration::from_secs(2);

/// A message-oriented, connected socket: one frame per message, with the sender's kernel-attached credentials.
pub trait Transport {
    /// Sends one message.
    fn send_msg(&self, msg: &[u8]) -> io::Result<()>;
    /// Receives one message into `buf` with the sender's credentials; `Ok((0, _))` is end of file.
    fn recv_msg(&self, buf: &mut [u8]) -> io::Result<(usize, Option<PeerCreds>)>;
    /// Bounds the next receive (`None`: block).
    fn set_recv_timeout(&self, d: Option<Duration>) -> io::Result<()>;
    /// Makes the kernel attach the sender's credentials to every received message (`SO_PASSCRED`).
    fn enable_passcred(&self) -> io::Result<()>;
}

impl Transport for UnixDatagram {
    fn send_msg(&self, msg: &[u8]) -> io::Result<()> {
        let n = self.send(msg)?;
        if n == msg.len() {
            Ok(())
        } else {
            Err(io::Error::new(io::ErrorKind::WriteZero, "partial message"))
        }
    }

    fn recv_msg(&self, buf: &mut [u8]) -> io::Result<(usize, Option<PeerCreds>)> {
        recv_with_creds(self, buf)
    }

    fn set_recv_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        self.set_read_timeout(d)
    }

    fn enable_passcred(&self) -> io::Result<()> {
        enable_passcred(self)
    }
}

/// Why a session could not start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartFailure {
    /// No `HELLO` within the deadline.
    HelloTimeout,
    /// The socket failed or closed.
    Io(io::ErrorKind),
    /// The worker broke a §3.12.2 rule.
    Protocol(&'static str),
    /// `HELLO` was refused (§3.12.3).
    Refused(HelloRefusal),
}

impl StartFailure {
    /// The EXT code; the supervisor kills the worker in every case.
    pub fn ext_error(&self) -> ExtError {
        match self {
            StartFailure::Refused(r) => r.ext_error(),
            _ => ExtError::WorkerCrashed,
        }
    }
}

/// A live broker session with one worker.
pub struct BrokerSession<T: Transport> {
    t: T,
    agreed: Agreed,
    max_body: u32,
    buf: Vec<u8>,
    next_stream: u64,
    closed: bool,
    peer: ExpectedPeer,
}

enum Recv {
    /// The header and the message's length; the body is `buf[HEADER_LEN..len]`, read in place (INV-EXT-76).
    Frame(FrameHeader, usize),
    Timeout,
    Eof,
}

impl<T: Transport> BrokerSession<T> {
    /// Sends `LAUNCH`, reads `HELLO` within `hello_deadline`, negotiates and sends `HELLO_ACK`. Every worker
    /// message, `HELLO` first, must carry the kernel-attached credentials of `peer`: the pid `clone3` returned
    /// and the slot uid (SEAM-16 §3.12.1 check 2). There is no unchecked path. A test with an in-process worker
    /// builds the `ExpectedPeer` from its own pid and uid; the library offers no such constructor (SEAM-16 0.23).
    pub fn start(
        t: T,
        offer: &BrokerOffer,
        hello_deadline: Duration,
        peer: &ExpectedPeer,
    ) -> Result<BrokerSession<T>, StartFailure> {
        t.enable_passcred()
            .map_err(|e| StartFailure::Io(e.kind()))?;
        let mut s = BrokerSession {
            t,
            agreed: Agreed {
                rpc_version: 0,
                features: 0,
            },
            max_body: DEFAULT_MAX_CONTROL_BODY,
            buf: vec![0u8; HEADER_LEN + DEFAULT_MAX_CONTROL_BODY as usize + 1],
            next_stream: 1,
            closed: false,
            peer: *peer,
        };
        let launch = proto::Launch {
            spawn_nonce: offer.spawn_nonce.to_vec(),
            release_digest: offer.launched_digest.to_vec(),
            extensions: Default::default(),
        };
        s.send(FrameType::Launch, 0, &launch.encode_to_vec())
            .map_err(StartFailure::Io)?;
        let (h, n) = match s.recv_until(Instant::now() + hello_deadline) {
            Ok(Recv::Frame(h, n)) => (h, n),
            Ok(Recv::Timeout) => return Err(StartFailure::HelloTimeout),
            Ok(Recv::Eof) => return Err(StartFailure::Io(io::ErrorKind::UnexpectedEof)),
            Err(SessionFault::Io(k)) => return Err(StartFailure::Io(k)),
            Err(SessionFault::Protocol(why)) => return Err(StartFailure::Protocol(why)),
            Err(SessionFault::Peer) => {
                return Err(StartFailure::Refused(HelloRefusal::PeerMismatch));
            }
        };
        if h.frame_type != FrameType::Hello {
            return Err(StartFailure::Protocol(
                s.violation("first worker frame is not HELLO"),
            ));
        }
        // SEAM-16 INV-EXT-76: HELLO is read in place, and its extensions are counted against the cap, not decoded
        let w = match recv::read_hello(s.body(n)) {
            Ok(v) if !v.unknown_critical => hello_offer(&v).map_err(StartFailure::Refused),
            Err(ReadError::TooManyExtensions) => {
                return Err(StartFailure::Protocol(s.violation("too many extensions")));
            }
            Ok(_) | Err(ReadError::Malformed) => {
                return Err(StartFailure::Protocol(s.violation("undecodable HELLO")));
            }
        };
        let agreed = match w.and_then(|w| negotiate(&w, offer).map_err(StartFailure::Refused)) {
            Ok(a) => a,
            Err(e) => {
                let status = e.ext_error().code_name().to_owned();
                s.session_error(&status, "HELLO refused");
                return Err(e);
            }
        };
        s.agreed = agreed;
        let ack = proto::HelloAck {
            rpc_version: u32::from(agreed.rpc_version),
            features: agreed.features,
            limits: Some(proto::SessionLimits {
                max_control_body: DEFAULT_MAX_CONTROL_BODY,
                max_data_frame: HARD_MAX_BODY,
                max_inflight_invocations: 1,
                max_inflight_host_calls: 16,
            }),
            worker_instance: Vec::new(),
            allowlist_digest: Vec::new(),
            extensions: Default::default(),
        };
        s.send(FrameType::HelloAck, 0, &ack.encode_to_vec())
            .map_err(StartFailure::Io)?;
        Ok(s)
    }

    /// The negotiated parameters.
    pub fn agreed(&self) -> Agreed {
        self.agreed
    }

    /// Whether the session is closed (after a timeout, a violation or a crash).
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Runs one metadata gate with `deadline`. `Err` is a gate failure handled by the subscription's failure
    /// policy (fail closed): `EXT_HOOK_TIMEOUT`, `EXT_HOOK_ERROR` or `EXT_WORKER_CRASHED`.
    pub fn invoke(
        &mut self,
        hook: HookId,
        context: proto::InvocationContext,
        input: proto::MetadataInput,
        deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        let input = proto::hook_input::Input::Metadata(input);
        self.exchange(hook.code(), context, input, None, deadline, |r, _| {
            gate_outcome(r)
        })
    }

    /// Runs the worker's `config.options` callback on `query` (WP-D2-02 task 3; SEAM-16 §3.22.5, SEAM-17 §3.16.7),
    /// bound to the release the worker was launched from, within `deadline` cut to the 2 s callback wall time. `Ok` is a
    /// page within the bounds and the query's `page_size`; every other answer is an error the caller reports as an
    /// unavailable resolver (`EXT_HOOK_ERROR` for an author error, a non-page answer or a page out of bounds;
    /// `EXT_HOOK_TIMEOUT`; `EXT_WORKER_CRASHED`), never as an empty page.
    pub fn config_options(
        &mut self,
        context: proto::InvocationContext,
        query: &callback::OptionsQuery,
        release_digest: [u8; 32],
        deadline: Duration,
    ) -> Result<callback::OptionsPage, ExtError> {
        // SEAM-16 INV-EXT-47: the callback receives the broker's query alone; no host handle travels with it
        let input = proto::hook_input::Input::ConfigCallback(query.to_wire(release_digest));
        let page_size = query.page_size();
        self.exchange(
            callbacks::CONFIG_OPTIONS,
            context,
            input,
            None,
            deadline.min(callback::CALLBACK_WALL_TIME),
            |r, body| callback::accept_page(r, body, page_size),
        )
    }

    /// Runs the worker's `config.validate` callback on `query` (WP-D2-02 task 3; SEAM-16 §3.22.5, SEAM-17 §3.16.6
    /// step 8 and §3.16.7), bound to the release the worker was launched from, within `deadline` cut to the 2 s callback
    /// wall time. `Ok` is a verdict the worker stated explicitly: valid with no finding, or invalid with findings within
    /// the bounds. Every other answer is an error the caller reports as an unavailable validator (`EXT_HOOK_ERROR` for an
    /// author error, a missing, unknown or contradictory verdict, an answer of another kind or a finding out of bounds;
    /// `EXT_HOOK_TIMEOUT`; `EXT_WORKER_CRASHED`), never as valid.
    pub fn config_validate(
        &mut self,
        context: proto::InvocationContext,
        query: &callback::ValidateQuery,
        release_digest: [u8; 32],
        deadline: Duration,
    ) -> Result<callback::ValidateVerdict, ExtError> {
        // SEAM-16 INV-EXT-47: the callback receives the broker's query alone; no host handle travels with it
        let input = proto::hook_input::Input::ConfigCallback(query.to_wire(release_digest));
        self.exchange(
            callbacks::CONFIG_VALIDATE,
            context,
            input,
            None,
            deadline.min(callback::CALLBACK_WALL_TIME),
            callback::accept_verdict,
        )
    }

    /// Runs one `object.pre-publish` gate on the candidate with `deadline` (WP-D2-02 slice 2). `Ok` is the worker's
    /// answer: a proposal (unchecked; the caller rechecks it, SEAM-16 INV-EXT-26), a DENY or an INDETERMINATE. A typed
    /// author error, any other decision, an Ack, an empty result or a proposal with more entries than the reader keeps
    /// is `HookError`, and a timeout or crash fails as for a gate: never a publish (INV-EXT-18).
    pub fn pre_publish(
        &mut self,
        hook: HookId,
        context: proto::InvocationContext,
        input: proto::CandidateInput,
        deadline: Duration,
    ) -> Result<PrePublishOutcome, ExtError> {
        let input = proto::hook_input::Input::Candidate(input);
        self.exchange(hook.code(), context, input, None, deadline, |r, _| {
            prepublish_outcome(r)
        })
    }

    /// Runs one `put.inspect` gate on one window with `deadline` (WP-D2-03 task 3, M1 bounded inspection): `INVOKE`,
    /// then on its stream one `INVOKE_EVENT` carrying the window's place and `DATA` frames of at most the control-body
    /// bound carrying its bytes, `END_STREAM` on the last (SEAM-16 §3.12). The answer maps as a metadata gate's; a
    /// window whose length is not `window.len` is refused before anything is sent.
    pub fn inspect(
        &mut self,
        hook: HookId,
        context: proto::InvocationContext,
        input: proto::InspectInput,
        window: proto::StreamWindow,
        bytes: &[u8],
        deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        if u32::try_from(bytes.len()).ok() != Some(window.len) {
            return Err(ExtError::HookError);
        }
        let input = proto::hook_input::Input::Inspect(input);
        self.exchange(
            hook.code(),
            context,
            input,
            Some((window, bytes)),
            deadline,
            |r, _| gate_outcome(r),
        )
    }

    /// Runs one `multipart.part-ready` gate on one UploadPart with `deadline` (WP-D2-03 task 3; M1: no part bytes).
    /// The answer maps as a metadata gate's.
    pub fn part_ready(
        &mut self,
        hook: HookId,
        context: proto::InvocationContext,
        input: proto::PartInput,
        deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        let input = proto::hook_input::Input::Part(input);
        self.exchange(hook.code(), context, input, None, deadline, |r, _| {
            gate_outcome(r)
        })
    }

    /// Delivers one `object.committed` event with `deadline` (WP-D1-07 task 5). `Ok` is the worker's `Ack`; a typed
    /// author error, a decision or an empty result is `EXT_HOOK_ERROR`, and a timeout or crash fails as for a gate.
    /// SEAM-16 INV-EXT-24: the caller delivers after the PUT is acknowledged, so no outcome here can alter it.
    pub fn notify(
        &mut self,
        hook: HookId,
        context: proto::InvocationContext,
        input: proto::CommittedInput,
        deadline: Duration,
    ) -> Result<(), ExtError> {
        let input = proto::hook_input::Input::Committed(input);
        self.exchange(hook.code(), context, input, None, deadline, |r, _| {
            event_outcome(r)
        })
    }

    /// One `INVOKE` of the hook or callback `code` on a new odd stream (followed by `window`'s `INVOKE_EVENT` and
    /// `DATA` frames, for an inspector) and its `INVOKE_RESULT`, mapped by `map` (which gets the read result and the
    /// body it was read from).
    fn exchange<O>(
        &mut self,
        code: u16,
        mut context: proto::InvocationContext,
        input: proto::hook_input::Input,
        window: Option<(proto::StreamWindow, &[u8])>,
        deadline: Duration,
        map: impl FnOnce(&recv::InvokeResultView<'_>, &[u8]) -> Result<O, ExtError>,
    ) -> Result<O, ExtError> {
        if self.closed {
            return Err(ExtError::WorkerCrashed);
        }
        let stream = self.next_stream;
        self.next_stream = self.next_stream.saturating_add(2);
        context.hook = u32::from(code);
        context.deadline_ms = u32::try_from(deadline.as_millis()).unwrap_or(u32::MAX);
        let inv = proto::Invoke {
            context: Some(context),
            input: Some(proto::HookInput { input: Some(input) }),
            extensions: Default::default(),
        };
        if self
            .send(FrameType::Invoke, stream, &inv.encode_to_vec())
            .is_err()
            || window.is_some_and(|(w, bytes)| self.send_window(stream, &w, bytes).is_err())
        {
            self.closed = true;
            return Err(ExtError::WorkerCrashed);
        }
        let until = Instant::now() + deadline;
        loop {
            let (h, n) = match self.recv_until(until) {
                Ok(Recv::Frame(h, n)) => (h, n),
                Ok(Recv::Timeout) => {
                    // SEAM-16 INV-EXT-18: a timeout never passes a gate; the worker is cancelled and replaced.
                    self.cancel(stream);
                    self.closed = true;
                    return Err(ExtError::HookTimeout);
                }
                Err(SessionFault::Peer) => {
                    self.closed = true;
                    return Err(ExtError::WorkerUnauthenticated);
                }
                Ok(Recv::Eof) | Err(_) => {
                    self.closed = true;
                    return Err(ExtError::WorkerCrashed);
                }
            };
            match h.frame_type {
                FrameType::InvokeResult if h.stream_id == stream => {
                    return self.outcome(n, map);
                }
                FrameType::Pong | FrameType::Ping => {
                    // An unsolicited PONG (this session sends no PING yet) is harmless but must be well formed; a PING
                    // travels either way (§3.12.2) and is answered with its nonce while the result is awaited.
                    let nonce =
                        match read_checked(recv::read_ping(self.body(n)), |p| p.unknown_critical) {
                            Ok(p) => p.nonce,
                            Err(why) => {
                                self.violation(why);
                                return Err(ExtError::WorkerCrashed);
                            }
                        };
                    if h.frame_type == FrameType::Ping {
                        let pong = proto::Ping {
                            nonce,
                            extensions: Default::default(),
                        };
                        if self
                            .send(FrameType::Pong, 0, &pong.encode_to_vec())
                            .is_err()
                        {
                            self.closed = true;
                            return Err(ExtError::WorkerCrashed);
                        }
                    }
                }
                FrameType::SessionError => {
                    self.closed = true;
                    return Err(ExtError::WorkerCrashed);
                }
                _ => {
                    self.violation("unexpected worker frame during an invocation");
                    return Err(ExtError::WorkerCrashed);
                }
            }
        }
    }

    /// Ends the session with `GOAWAY`.
    pub fn goaway(&mut self, reason: &str) {
        let g = proto::GoAway {
            reason: reason.to_owned(),
            drain_ms: 0,
            extensions: Default::default(),
        };
        // The session ends either way; a closed socket already means the worker is gone.
        let _ = self.send(FrameType::GoAway, 0, &g.encode_to_vec());
        self.closed = true;
    }

    fn outcome<O>(
        &mut self,
        n: usize,
        map: impl FnOnce(&recv::InvokeResultView<'_>, &[u8]) -> Result<O, ExtError>,
    ) -> Result<O, ExtError> {
        let body = self.body(n);
        let read = read_checked(recv::read_invoke_result(body), |r| r.unknown_critical)
            .map(|r| map(&r, body));
        match read {
            Ok(outcome) => outcome,
            Err(why) => {
                self.violation(why);
                Err(ExtError::WorkerCrashed)
            }
        }
    }

    /// The body of a received message of length `n`, in the receive buffer.
    fn body(&self, n: usize) -> &[u8] {
        self.buf.get(HEADER_LEN..n).unwrap_or(&[])
    }

    fn cancel(&mut self, stream: u64) {
        let c = proto::Cancel {
            stream,
            reason: "deadline".to_owned(),
            grace_ms: 0,
            extensions: Default::default(),
        };
        // Best effort: the session closes after a timeout whether or not the worker hears it. CANCEL travels on
        // the stream it cancels (§3.12.2).
        let _ = self.send(FrameType::Cancel, stream, &c.encode_to_vec());
    }

    fn recv_until(&mut self, until: Instant) -> Result<Recv, SessionFault> {
        let now = Instant::now();
        if now >= until {
            return Ok(Recv::Timeout);
        }
        self.t
            .set_recv_timeout(Some((until - now).max(Duration::from_millis(1))))
            .map_err(|e| SessionFault::Io(e.kind()))?;
        let n = match self.t.recv_msg(&mut self.buf) {
            Ok((0, _)) => return Ok(Recv::Eof),
            // SEAM-16 INV-EXT-59: every message must come from the launched worker, by kernel-attached
            // credentials; a message from any other holder of the socket ends the session.
            Ok((_, creds)) if !self.peer.matches(creds) => {
                self.session_error("EXT_WORKER_UNAUTHENTICATED", "unexpected sender");
                return Err(SessionFault::Peer);
            }
            Ok((n, _)) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Ok(Recv::Timeout);
            }
            Err(e) => return Err(SessionFault::Io(e.kind())),
        };
        let h = match decode_header(&self.buf[..n], self.max_body) {
            Ok(h) => h,
            // Rule (SEAM-16 §3.12.2, header fields as SEAM-08 §3.3 L197): a magic mismatch closes without reply; the
            // sender is not speaking `nvwk/1`, so it gets no SESSION_ERROR
            Err(FrameError::BadMagic) => {
                self.closed = true;
                return Err(SessionFault::Protocol("bad magic"));
            }
            Err(_) => {
                return Err(SessionFault::Protocol(
                    self.violation("invalid frame header"),
                ));
            }
        };
        // One frame per message (§3.12.2); the extra buffer byte exposes a message the socket truncated.
        if n != HEADER_LEN + h.body_len as usize {
            return Err(SessionFault::Protocol(
                self.violation("message length differs from 24 + body_len"),
            ));
        }
        if !worker_may_send(h.frame_type) {
            return Err(SessionFault::Protocol(
                self.violation("frame type the worker may not send"),
            ));
        }
        if is_session_frame(h.frame_type) != (h.stream_id == 0) {
            return Err(SessionFault::Protocol(
                self.violation("frame on the wrong stream"),
            ));
        }
        // SEAM-16 INV-EXT-76: the body stays in the receive buffer and is read in place, never copied
        Ok(Recv::Frame(h, n))
    }

    /// A `put.inspect` window on `stream`: its `INVOKE_EVENT`, then its bytes in `DATA` frames of at most the
    /// control-body bound the worker was granted, `END_STREAM` on the last (one empty frame for an empty window).
    fn send_window(
        &self,
        stream: u64,
        w: &proto::StreamWindow,
        bytes: &[u8],
    ) -> Result<(), io::ErrorKind> {
        self.send(FrameType::InvokeEvent, stream, &w.encode_to_vec())?;
        let chunk = usize::try_from(self.max_body.max(1)).unwrap_or(usize::MAX);
        let mut parts = bytes.chunks(chunk).peekable();
        if parts.peek().is_none() {
            return self.send_flagged(FrameType::Data, END_STREAM, stream, &[]);
        }
        while let Some(part) = parts.next() {
            let flags = if parts.peek().is_none() {
                END_STREAM
            } else {
                0
            };
            self.send_flagged(FrameType::Data, flags, stream, part)?;
        }
        Ok(())
    }

    fn send(&self, t: FrameType, stream: u64, body: &[u8]) -> Result<(), io::ErrorKind> {
        self.send_flagged(t, 0, stream, body)
    }

    fn send_flagged(
        &self,
        t: FrameType,
        flags: u16,
        stream: u64,
        body: &[u8],
    ) -> Result<(), io::ErrorKind> {
        let body_len = u32::try_from(body.len())
            .ok()
            .filter(|l| *l <= HARD_MAX_BODY)
            .ok_or(io::ErrorKind::InvalidInput)?;
        let mut msg = Vec::with_capacity(HEADER_LEN + body.len());
        msg.extend_from_slice(&encode_header(&FrameHeader {
            frame_type: t,
            flags,
            stream_id: stream,
            body_len,
        }));
        msg.extend_from_slice(body);
        self.t.send_msg(&msg).map_err(|e| e.kind())
    }

    fn session_error(&mut self, status: &str, detail: &str) {
        let e = proto::SessionError {
            status: status.to_owned(),
            detail: detail.to_owned(),
            extensions: Default::default(),
        };
        // The session is ending; a failed send changes nothing.
        let _ = self.send(FrameType::SessionError, 0, &e.encode_to_vec());
        self.closed = true;
    }

    /// Answers a §3.12.2 violation with `SESSION_ERROR` and closes the session.
    fn violation(&mut self, why: &'static str) -> &'static str {
        self.session_error("protocol_violation", why);
        why
    }
}

#[derive(Debug)]
enum SessionFault {
    Io(io::ErrorKind),
    Protocol(&'static str),
    /// A message whose credentials are not the expected peer's.
    Peer,
}

/// Whether the worker may send this type (SEAM-16 §3.12.2 direction column).
fn worker_may_send(t: FrameType) -> bool {
    matches!(
        t,
        FrameType::Hello
            | FrameType::InvokeResult
            | FrameType::Data
            | FrameType::HostCall
            | FrameType::Credit
            | FrameType::Ping
            | FrameType::Pong
            | FrameType::SessionError
    )
}

/// Whether this type travels on stream 0.
fn is_session_frame(t: FrameType) -> bool {
    matches!(
        t,
        FrameType::Launch
            | FrameType::Hello
            | FrameType::HelloAck
            | FrameType::Ping
            | FrameType::Pong
            | FrameType::GoAway
            | FrameType::SessionError
    )
}

/// A read body, or the §3.12.2 violation it is. SEAM-16 INV-EXT-75: an unknown critical extension is never ignored;
/// INV-EXT-76: a body over the `extensions` cap is refused before anything is decoded from its 17th entry on.
fn read_checked<V>(
    read: Result<V, ReadError>,
    unknown_critical: impl Fn(&V) -> bool,
) -> Result<V, &'static str> {
    match read {
        Ok(v) if !unknown_critical(&v) => Ok(v),
        Ok(_) | Err(ReadError::Malformed) => Err("undecodable body or unknown critical extension"),
        Err(ReadError::TooManyExtensions) => Err("too many extensions"),
    }
}

/// The gate outcome of an `INVOKE_RESULT`.
fn gate_outcome(r: &recv::InvokeResultView<'_>) -> Result<GateOutcome, ExtError> {
    use proto::decision::Kind;
    match r.outcome.and_then(|o| o.result) {
        Some(recv::ResultView::Decision(d)) => {
            let reason = BoundedReason::new(d.reason);
            // SEAM-16 INV-EXT-18: an unset or unknown kind is Indeterminate, never Continue (nor a grant,
            // INV-EXT-16).
            Ok(match Kind::try_from(d.kind).unwrap_or(Kind::Unspecified) {
                Kind::Continue => GateOutcome::Continue,
                Kind::Deny => GateOutcome::Deny { reason },
                Kind::Restrict => GateOutcome::Restrict {
                    restriction: reason,
                },
                Kind::RequireProfile => GateOutcome::RequireProfile { profile: reason },
                Kind::Indeterminate | Kind::Unspecified => GateOutcome::Indeterminate { reason },
            })
        }
        // SEAM-16 INV-EXT-18: an observer's Ack answers no gate; it is never a pass
        Some(recv::ResultView::Ack) => Ok(GateOutcome::Indeterminate {
            reason: BoundedReason::new("an Ack is no gate decision"),
        }),
        // SEAM-16 INV-EXT-18: a pre-publish proposal answers no metadata gate either; it is never a pass
        Some(recv::ResultView::PrePublish(_)) => Ok(GateOutcome::Indeterminate {
            reason: BoundedReason::new("a pre-publish proposal is no gate decision"),
        }),
        // SEAM-16 INV-EXT-18: nor is a configuration callback's page of choices
        Some(recv::ResultView::ConfigCallback(_)) => Ok(GateOutcome::Indeterminate {
            reason: BoundedReason::new("a configuration callback page is no gate decision"),
        }),
        Some(recv::ResultView::Error(_)) => Err(ExtError::HookError),
        None => Ok(GateOutcome::Indeterminate {
            reason: BoundedReason::new("empty hook result"),
        }),
    }
}

/// The answer of an `object.pre-publish` gate: a proposal kept whole, a DENY, or an INDETERMINATE (an unset or unknown
/// kind too); everything else is `HookError`, never a publish (SEAM-16 INV-EXT-18).
fn prepublish_outcome(r: &recv::InvokeResultView<'_>) -> Result<PrePublishOutcome, ExtError> {
    use proto::decision::Kind;
    match r.outcome.and_then(|o| o.result) {
        Some(recv::ResultView::PrePublish(p)) if p.entries <= recv::MAX_KEPT_PROPOSALS => {
            Ok(PrePublishOutcome::Publish {
                metadata: p
                    .kept()
                    .iter()
                    .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec()))
                    .collect(),
            })
        }
        Some(recv::ResultView::Decision(d)) => {
            let reason = BoundedReason::new(d.reason);
            match Kind::try_from(d.kind).unwrap_or(Kind::Unspecified) {
                Kind::Deny => Ok(PrePublishOutcome::Deny { reason }),
                Kind::Indeterminate | Kind::Unspecified => {
                    Ok(PrePublishOutcome::Indeterminate { reason })
                }
                // a CONTINUE is no pre-publish answer (publishing is `PrePublish`), nor is a restriction or profile
                Kind::Continue | Kind::Restrict | Kind::RequireProfile => Err(ExtError::HookError),
            }
        }
        // a configuration callback's answer is no pre-publish answer either (SEAM-16 INV-EXT-18)
        Some(
            recv::ResultView::PrePublish(_)
            | recv::ResultView::Ack
            | recv::ResultView::ConfigCallback(_)
            | recv::ResultView::Error(_),
        )
        | None => Err(ExtError::HookError),
    }
}

/// The answer to an `object.committed` event: only an `Ack` is success.
fn event_outcome(r: &recv::InvokeResultView<'_>) -> Result<(), ExtError> {
    match r.outcome.and_then(|o| o.result) {
        Some(recv::ResultView::Ack) => Ok(()),
        Some(
            recv::ResultView::Decision(_)
            | recv::ResultView::PrePublish(_)
            | recv::ResultView::ConfigCallback(_)
            | recv::ResultView::Error(_),
        )
        | None => Err(ExtError::HookError),
    }
}

/// The negotiation input from a read `HELLO`; malformed fields are refusals.
fn hello_offer(h: &recv::HelloView<'_>) -> Result<HelloOffer, HelloRefusal> {
    let rpc_min = u16::try_from(h.rpc_min).map_err(|_| HelloRefusal::NoCommonVersion)?;
    let rpc_max = u16::try_from(h.rpc_max).map_err(|_| HelloRefusal::NoCommonVersion)?;
    let spawn_nonce: [u8; 32] = h
        .spawn_nonce
        .try_into()
        .map_err(|_| HelloRefusal::NonceMismatch)?;
    let release_digest: [u8; 32] = h
        .release_digest
        .try_into()
        .map_err(|_| HelloRefusal::DigestMismatch)?;
    Ok(HelloOffer {
        rpc_min,
        rpc_max,
        required_features: h.features_required,
        optional_features: h.features & !h.features_required,
        release_digest,
        spawn_nonce,
    })
}
