//! The broker side of an `nvwk/1` session (SEAM-16 0.3 §3.12.2-§3.12.3).
//!
//! `BrokerSession::start` sends `LAUNCH` (in production the supervisor writes it before exec; WP-M0-15 slice 3), reads
//! the worker's `HELLO` within the §3.12.3 step 1 deadline, negotiates (`hello::negotiate`) and answers `HELLO_ACK`,
//! which carries the binding's settings and their SHA-256 (WP-D2-02 slice 4; settings outside
//! `hello::BindingConfigOffer::check` do not start the session, and nothing is sent).
//! `invoke` runs one metadata gate and returns its outcome. Every worker frame is untrusted input. It is bounded
//! by `max_control_body`, checked against the §3.12.2 rules before its body is decoded, and any violation
//! closes the session. Every failure of a gate is an error, never `Continue` (INV-EXT-18). Bodies are read in place
//! from the receive buffer by `recv` (SEAM-16 0.13): no copy, no `extensions` map, and a body with more than
//! `recv::MAX_WORKER_EXTENSIONS` entries is a protocol violation (INV-EXT-76).
//!
//! While an invocation waits for its result, the worker may make host calls (WP-D2-02 slice 3): `HOST_CALL` on a new
//! even stream naming the invocation in flight, checked against the session's host policy (`set_host_policy`; the
//! default, an empty allowlist, denies every call) by a per-session `CallGate`, and answered with `HOST_RESULT`. The
//! third denied call in a session ends it. Only 0x000B `log` is implemented; an allowed method without an
//! implementation answers `EXT_UNSUPPORTED`. The invocation's deadline keeps running through its host calls.
//!
//! A `DENY` may carry a plugin code (WP-D2-02 slice 6): one of the package's declared codes (`set_declared_codes`)
//! reaches `GateOutcome::Deny` as `DenyCode::Declared`; any other code is `DenyCode::Undeclared`
//! (`ERR_PLUGIN_CODE_UNDECLARED`), and the decision stays a `Deny`.
//!
//! [DESIGN] After a timeout or a violation the session is closed and every later `invoke` fails with
//! `EXT_WORKER_CRASHED`. The worker is replaced (supervisor, slice 3), so a late result can never be read as the
//! answer to a later invocation. Peer credentials (`SO_PASSCRED`/`SCM_CREDENTIALS`, §3.12.1 check 2) arrive with
//! spawn (slice 3).

use std::io;
use std::os::unix::net::UnixDatagram;
use std::time::{Duration, Instant};

use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::{BoundedReason, DenyCode, GateOutcome, HookId};
use prost::Message;

use super::frame::{
    FrameError, FrameHeader, FrameType, HARD_MAX_BODY, HEADER_LEN, decode_header, encode_header,
};
use super::hello::{Agreed, BrokerOffer, ConfigRefusal, HelloOffer, HelloRefusal, negotiate};
use super::proto;
use super::recv::{self, ReadError};
use crate::broker::allowlist::{Allowlist, CallDecision, CallGate};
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
    /// The binding's settings are outside the broker's bounds (WP-D2-02 slice 4): refused before `LAUNCH`, so nothing
    /// was sent.
    Config(ConfigRefusal),
}

impl StartFailure {
    /// The EXT code; the supervisor kills the worker in every case.
    pub fn ext_error(&self) -> ExtError {
        match self {
            StartFailure::Refused(r) => r.ext_error(),
            StartFailure::Config(_) => ExtError::BindingInvalid,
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
    /// The methods the worker's host calls may use (SEAM-16 §3.12.4); empty by default: every call is denied.
    host_policy: Allowlist,
    /// Counts this session's denied host calls; the third ends the session.
    gate: CallGate,
    /// The last even (worker) stream a `HOST_CALL` opened.
    last_worker_stream: u64,
    /// `log` calls in the invocation in flight.
    host_logs: u32,
    /// The codes the package declares in its manifest `errors[]` (WP-D2-02 slice 6); empty by default, so every code a
    /// `Deny` carries is reported undeclared.
    declared_codes: Vec<String>,
}

/// What a host call may know of the invocation in flight.
struct InFlight {
    hook: HookId,
    invocation_id: Vec<u8>,
    binding_set_generation: u64,
}

/// How a host call that passed the stream and invocation checks is answered.
enum Answer {
    /// `HOST_RESULT` with this outcome (`Err` is its status).
    Reply(Result<(), ExtError>),
    /// `HOST_RESULT` with this status, then the session ends (the third denial).
    Terminate(ExtError),
}

/// Host method 0x000B `log` (SEAM-16 §3.12.4).
const METHOD_LOG: u16 = 0x000B;
/// The most an encoded `LogRecord` may be (§3.12.4: record ≤ 4 KiB).
const LOG_MAX_RECORD: usize = 4096;
/// The most bytes a log message may have.
const LOG_MAX_MESSAGE: usize = 1024;
/// The most fields a log record may carry.
const LOG_MAX_FIELDS: usize = 16;
/// The longest field key.
const LOG_MAX_KEY: usize = 32;
/// The most bytes a field value may have.
const LOG_MAX_VALUE: usize = 256;
/// The most `log` calls served per invocation (§3.12.4 "rate-limited").
pub const LOG_CALLS_PER_INVOCATION: u32 = 32;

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
        // WP-D2-02 slice 4 (the SEAM-16 owner's ruling, 10 November 2026): settings over 32 KiB, not UTF-8 or not an
        // object do not start the session, and are never truncated; checked before any frame is sent
        offer.config.check().map_err(StartFailure::Config)?;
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
            host_policy: Allowlist::default(),
            gate: CallGate::default(),
            last_worker_stream: 0,
            host_logs: 0,
            declared_codes: Vec::new(),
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
            // SEAM-16 INV-EXT-29: the worker serves this one binding generation, so its settings travel once, here
            config: Some(proto::BindingConfig {
                settings_json: offer.config.settings_json.clone(),
                config_digest: offer.config.digest().to_vec(),
                extensions: Default::default(),
            }),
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

    /// Sets the methods the worker's host calls may use: the allowlist of the `(binding generation, hook)` being
    /// invoked (`Allowlist::compute`, SEAM-16 §3.12.4). Until it is set the allowlist is empty and every host call is
    /// answered `EXT_CAPABILITY_DENIED`. The session's denial count is not reset.
    pub fn set_host_policy(&mut self, allow: Allowlist) {
        self.host_policy = allow;
    }

    /// Sets the codes the worker's package declares in its manifest `errors[]` (SEAM-16 §3.4.2, checked by V12 when the
    /// package was verified; WP-D2-02 slice 6). A `Deny` with one of them carries it as `DenyCode::Declared`; any other
    /// code, and every code while none is set, is `DenyCode::Undeclared` (SEAM-20 INV-ERR-46). The decision stays
    /// `Deny` either way.
    pub fn set_declared_codes(&mut self, codes: Vec<String>) {
        self.declared_codes = codes;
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
        self.exchange(hook, context, input, deadline, gate_outcome)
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
        self.exchange(hook, context, input, deadline, event_outcome)
    }

    /// One `INVOKE` on a new odd stream and its `INVOKE_RESULT`, mapped by `map`.
    fn exchange<O>(
        &mut self,
        hook: HookId,
        mut context: proto::InvocationContext,
        input: proto::hook_input::Input,
        deadline: Duration,
        map: fn(&recv::InvokeResultView<'_>, &[String]) -> Result<O, ExtError>,
    ) -> Result<O, ExtError> {
        if self.closed {
            return Err(ExtError::WorkerCrashed);
        }
        let stream = self.next_stream;
        self.next_stream = self.next_stream.saturating_add(2);
        context.hook = u32::from(hook.code());
        context.deadline_ms = u32::try_from(deadline.as_millis()).unwrap_or(u32::MAX);
        let inflight = InFlight {
            hook,
            invocation_id: context.invocation_id.clone(),
            binding_set_generation: context.binding_set_generation,
        };
        self.host_logs = 0;
        let inv = proto::Invoke {
            context: Some(context),
            input: Some(proto::HookInput { input: Some(input) }),
            extensions: Default::default(),
        };
        if self
            .send(FrameType::Invoke, stream, &inv.encode_to_vec())
            .is_err()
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
                // A host call of the running handler; the invocation's deadline keeps running
                FrameType::HostCall => self.host_call(h, n, &inflight)?,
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
        map: fn(&recv::InvokeResultView<'_>, &[String]) -> Result<O, ExtError>,
    ) -> Result<O, ExtError> {
        let read = read_checked(recv::read_invoke_result(self.body(n)), |r| {
            r.unknown_critical
        })
        .map(|r| map(&r, &self.declared_codes));
        match read {
            Ok(outcome) => outcome,
            Err(why) => {
                self.violation(why);
                Err(ExtError::WorkerCrashed)
            }
        }
    }

    /// Serves one `HOST_CALL` of the invocation in flight: stream and invocation checks, the allowlist, then the
    /// method. `Err` ends the invocation (the session is closed); a refused call is answered and the invocation goes
    /// on.
    fn host_call(&mut self, h: FrameHeader, n: usize, inv: &InFlight) -> Result<(), ExtError> {
        // §3.12.2: HOST_CALL opens a new even (worker) stream that no earlier frame of the session used
        if !h.stream_id.is_multiple_of(2) || h.stream_id <= self.last_worker_stream {
            self.violation("HOST_CALL stream is not a new even stream");
            return Err(ExtError::WorkerCrashed);
        }
        self.last_worker_stream = h.stream_id;
        let checked = {
            // SEAM-16 INV-EXT-76: read in place; `args` stays a borrowed slice of the receive buffer
            let body = self.buf.get(HEADER_LEN..n).unwrap_or(&[]);
            match read_checked(recv::read_host_call(body), |c| c.unknown_critical) {
                Err(why) => Err(why),
                // SEAM-16 INV-EXT-15: a call acts only for the invocation the broker started, never one the worker names
                Ok(c) if c.invocation_id.is_empty() || c.invocation_id != inv.invocation_id => {
                    Err("HOST_CALL names no invocation in flight")
                }
                Ok(c) => match u16::try_from(c.method) {
                    Err(_) => Err("HOST_CALL method outside the u16 range"),
                    // SEAM-16 INV-EXT-14: only methods the effective capability set allows are dispatched
                    Ok(m) => Ok(match self.gate.check(&self.host_policy, m, None) {
                        CallDecision::Allow => {
                            Answer::Reply(dispatch_host(m, c.args, inv, &mut self.host_logs))
                        }
                        CallDecision::Deny(e) => Answer::Reply(Err(e)),
                        CallDecision::Terminate(e) => Answer::Terminate(e),
                    }),
                },
            }
        };
        match checked {
            Err(why) => {
                self.violation(why);
                Err(ExtError::WorkerCrashed)
            }
            Ok(Answer::Reply(r)) => {
                let status = r.err().map(ExtError::code_name).unwrap_or_default();
                if self.host_result(h.stream_id, status).is_err() {
                    self.closed = true;
                    return Err(ExtError::WorkerCrashed);
                }
                Ok(())
            }
            Ok(Answer::Terminate(e)) => {
                // §3.12.4: the third call outside the allowlist in one session terminates the worker; the gate
                // fails closed and the worker is replaced
                let _ = self.host_result(h.stream_id, e.code_name());
                self.session_error(e.code_name(), "third host call outside the allowlist");
                Err(ExtError::WorkerCrashed)
            }
        }
    }

    fn host_result(&self, stream: u64, status: &str) -> Result<(), io::ErrorKind> {
        let r = proto::HostResult {
            status: status.to_owned(),
            value: Vec::new(),
            extensions: Default::default(),
        };
        self.send(FrameType::HostResult, stream, &r.encode_to_vec())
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

    fn send(&self, t: FrameType, stream: u64, body: &[u8]) -> Result<(), io::ErrorKind> {
        let body_len = u32::try_from(body.len())
            .ok()
            .filter(|l| *l <= HARD_MAX_BODY)
            .ok_or(io::ErrorKind::InvalidInput)?;
        let mut msg = Vec::with_capacity(HEADER_LEN + body.len());
        msg.extend_from_slice(&encode_header(&FrameHeader {
            frame_type: t,
            flags: 0,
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

/// Dispatches an allowed host call. Only `log` has an implementation in this slice; any other allowed method answers
/// `EXT_UNSUPPORTED`, never a fake success.
fn dispatch_host(method: u16, args: &[u8], inv: &InFlight, logs: &mut u32) -> Result<(), ExtError> {
    match method {
        METHOD_LOG => host_log(args, inv, logs),
        _ => Err(ExtError::Unsupported),
    }
}

/// A field key: `[a-z][a-z0-9_]{0,31}`.
fn log_key_ok(k: &str) -> bool {
    let mut b = k.bytes();
    b.next().is_some_and(|c| c.is_ascii_lowercase())
        && k.len() <= LOG_MAX_KEY
        && b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

/// Whether `s` holds a Unicode Cc (control) character.
fn has_control(s: &str) -> bool {
    s.chars().any(char::is_control)
}

/// Whether a decoded `LogRecord` keeps every bound of 0x000B (as built in WP-D2-02 slice 3). The worker is untrusted,
/// so the SDK's own check is never relied on.
fn log_record_ok(r: &proto::LogRecord) -> bool {
    (1..=4).contains(&r.level)
        && r.message.len() <= LOG_MAX_MESSAGE
        && !has_control(&r.message)
        && r.fields.len() <= LOG_MAX_FIELDS
        && r.fields
            .iter()
            .all(|(k, v)| log_key_ok(k) && v.len() <= LOG_MAX_VALUE && !has_control(v))
        && r.extensions.len() <= recv::MAX_WORKER_EXTENSIONS
        && !proto::has_unknown_critical(&r.extensions)
}

/// Lower-case hex of `b`.
fn hex(b: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(char::from(DIGITS[usize::from(x >> 4)]));
        s.push(char::from(DIGITS[usize::from(x & 0x0F)]));
    }
    s
}

/// Host method 0x000B `log`: at most [`LOG_CALLS_PER_INVOCATION`] calls per invocation, a record of at most 4 KiB
/// that keeps every bound, emitted as one `tracing` event with target `nvstx_plugin` at the record's level. A refused
/// record or a call past the rate is `EXT_WORKER_RESOURCE_EXCEEDED`, and nothing is emitted.
fn host_log(args: &[u8], inv: &InFlight, logs: &mut u32) -> Result<(), ExtError> {
    *logs = logs.saturating_add(1);
    if *logs > LOG_CALLS_PER_INVOCATION || args.len() > LOG_MAX_RECORD {
        return Err(ExtError::WorkerResourceExceeded);
    }
    // the record is bounded at 4 KiB above, so decoding it with prost allocates a bounded amount
    let record = match proto::LogRecord::decode(args) {
        Ok(r) if log_record_ok(&r) => r,
        Ok(_) | Err(_) => return Err(ExtError::WorkerResourceExceeded),
    };
    let invocation = hex(&inv.invocation_id);
    let message = record.message.as_str();
    let fields = &record.fields;
    // SEAM-16 INV-EXT-62: the record is untrusted plugin data; it is logged as data and acts on nothing.
    // SEAM-18 INV-TEL-37: plugin text is untrusted and bounded: the message is a field value, never a format string,
    // and the event is marked `plugin_untrusted`.
    macro_rules! emit {
        ($level:ident) => {
            tracing::$level!(
                target: "nvstx_plugin",
                hook = inv.hook.name(),
                invocation = invocation.as_str(),
                binding_set_generation = inv.binding_set_generation,
                plugin_untrusted = true,
                plugin_fields = ?fields,
                message = message
            )
        };
    }
    match record.level {
        1 => emit!(error),
        2 => emit!(warn),
        3 => emit!(info),
        _ => emit!(debug),
    }
    Ok(())
}

/// The gate outcome of an `INVOKE_RESULT`; `declared` are the package's declared error codes (WP-D2-02 slice 6).
fn gate_outcome(
    r: &recv::InvokeResultView<'_>,
    declared: &[String],
) -> Result<GateOutcome, ExtError> {
    use proto::decision::Kind;
    match r.outcome.and_then(|o| o.result) {
        Some(recv::ResultView::Decision(d)) => {
            let reason = BoundedReason::new(d.reason);
            // SEAM-16 INV-EXT-18: an unset or unknown kind is Indeterminate, never Continue (nor a grant,
            // INV-EXT-16).
            let kind = Kind::try_from(d.kind).unwrap_or(Kind::Unspecified);
            // only a DENY carries a code; on any other kind it changes nothing, and the plugin's string is not logged
            if kind != Kind::Deny && !d.code.is_empty() {
                tracing::warn!(
                    decision_kind = d.kind,
                    code_len = d.code.len(),
                    "nvwk/1: a decision code on a decision that is not DENY is ignored"
                );
            }
            Ok(match kind {
                Kind::Continue => GateOutcome::Continue,
                // SEAM-20 INV-ERR-46: an undeclared or malformed code is the undeclared marker, never the plugin's
                // string; the decision stays Deny (fail closed)
                Kind::Deny => GateOutcome::Deny {
                    reason,
                    code: DenyCode::resolve(d.code, declared),
                },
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
        Some(recv::ResultView::Error(_)) => Err(ExtError::HookError),
        None => Ok(GateOutcome::Indeterminate {
            reason: BoundedReason::new("empty hook result"),
        }),
    }
}

/// The answer to an `object.committed` event: only an `Ack` is success.
fn event_outcome(r: &recv::InvokeResultView<'_>, _declared: &[String]) -> Result<(), ExtError> {
    match r.outcome.and_then(|o| o.result) {
        Some(recv::ResultView::Ack) => Ok(()),
        Some(
            recv::ResultView::Decision(_)
            | recv::ResultView::PrePublish(_)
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
