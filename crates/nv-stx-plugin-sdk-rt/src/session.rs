//! The worker side of an `nvwk/1` session (SEAM-16 0.3 §3.12.2-§3.12.3).
//!
//! Single-threaded and blocking: `max_inflight_invocations` is 1 per worker (§3.12.3 step 5). The sequence is
//! `LAUNCH` → `HELLO` → `HELLO_ACK`, then `INVOKE` → `INVOKE_RESULT` on the invocation's stream, `PING` → `PONG`, until
//! `GOAWAY`, `SESSION_ERROR` or end of file. Every frame is checked against the §3.12.2 rules before its body is
//! decoded. A violation is answered with `SESSION_ERROR` and ends the session. `HELLO_ACK` carries the binding's
//! settings (WP-D2-02 slice 4, `crate::config`); one without them, or with settings that fail the checks, is a
//! violation.
//!
//! While a handler runs, it may make host calls (`crate::host`, WP-D2-02 slice 3): `HOST_CALL` on a new even stream,
//! answered by `HOST_RESULT` on that stream. The session's transport is shared with the handler's host link for that
//! one invocation; a frame read during a host call that ends the invocation or the session (`CANCEL`, `GOAWAY`,
//! `SESSION_ERROR`, end of file, a violation) ends it here exactly as it would between invocations. A configuration
//! callback (`config.options`, `config.validate`; WP-D2-02 task 3) runs with no host link at all (SEAM-16 INV-EXT-47).

use std::cell::{Cell, RefCell};
use std::io;
use std::os::unix::net::UnixDatagram;
use std::rc::Rc;
use std::sync::Arc;

use prost::Message;

use crate::config::BindingSettings;
use crate::frame::{
    DEFAULT_MAX_CONTROL_BODY, END_STREAM, FrameHeader, FrameType, HARD_MAX_BODY, HEADER_LEN,
    decode_header, encode_header,
};
use crate::host::{self, End};

/// The largest `put.inspect` window this runtime accepts (SEAM-16 §3.12 default window, 1 MiB); a longer
/// `StreamWindow` is a protocol violation, never a truncated window.
pub const MAX_INSPECT_WINDOW: u32 = 1 << 20;
use crate::proto::{self, has_unknown_critical};
use crate::{Handler, HookEntry, RPC_VERSION};

/// A message-oriented, connected socket: one frame per message.
pub trait Transport {
    /// Sends one message.
    fn send_msg(&self, msg: &[u8]) -> io::Result<()>;
    /// Receives one message into `buf`; `Ok(0)` is end of file.
    fn recv_msg(&self, buf: &mut [u8]) -> io::Result<usize>;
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

    fn recv_msg(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.recv(buf)
    }
}

/// What the worker reports in `HELLO`.
#[derive(Clone, Debug)]
pub struct WorkerConfig {
    /// SDK version string.
    pub sdk_version: String,
    /// Entry name.
    pub entry: String,
    /// Offered feature bits.
    pub features: u64,
    /// Required feature bits (⊆ `features`).
    pub features_required: u64,
}

/// How a session ended cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    /// The broker sent `GOAWAY`.
    GoAway,
    /// The broker closed its end.
    PeerClosed,
}

/// Why a session failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionFault {
    /// The socket failed.
    Io(io::ErrorKind),
    /// The broker broke a §3.12.2 rule; `SESSION_ERROR` was sent.
    Protocol(&'static str),
    /// The broker sent `SESSION_ERROR` with this status.
    PeerError(String),
}

/// Runs one worker session over `t` with the registered `hooks`. The session owns the transport, because a running
/// handler's host calls share it (`crate::host`).
pub fn run<T: Transport + 'static>(
    t: T,
    hooks: &[HookEntry],
    cfg: &WorkerConfig,
) -> Result<Exit, SessionFault> {
    let mut s = WorkerSession {
        wire: Rc::new(Wire {
            t,
            max_body: Cell::new(DEFAULT_MAX_CONTROL_BODY),
            buf: RefCell::new(vec![
                0u8;
                HEADER_LEN + DEFAULT_MAX_CONTROL_BODY as usize + 1
            ]),
            last_host_stream: Cell::new(0),
        }),
        last_stream: 0,
        settings: Arc::default(),
    };
    s.handshake(cfg)?;
    loop {
        let Some((h, body)) = s.wire.recv()? else {
            return Ok(Exit::PeerClosed);
        };
        match h.frame_type {
            FrameType::Invoke => {
                if let Some(exit) = s.invoke(h, &body, hooks)? {
                    return Ok(exit);
                }
            }
            FrameType::Ping => {
                let p = decode::<proto::Ping>(&*s.wire, &body)?;
                s.wire.send(FrameType::Pong, 0, &p.encode_to_vec())?;
            }
            FrameType::GoAway => {
                decode::<proto::GoAway>(&*s.wire, &body)?;
                return Ok(Exit::GoAway);
            }
            FrameType::SessionError => {
                let e = proto::SessionError::decode(body.as_slice()).unwrap_or_default();
                return Err(SessionFault::PeerError(e.status));
            }
            // Single-threaded with one invocation in flight: a CANCEL can only name a stream that has already
            // completed, so it needs no action.
            FrameType::Cancel => {
                decode::<proto::Cancel>(&*s.wire, &body)?;
            }
            FrameType::Launch | FrameType::HelloAck => {
                return Err(s.wire.violation("repeated session frame"));
            }
            // A HOST_RESULT is read only by the host call it answers (`crate::host`), while the call is in flight; one
            // arriving here answers no call. CREDIT is legal in nvwk/1 but not served by this runtime, and an
            // INVOKE_EVENT or DATA outside a put.inspect invocation (read by `read_window`) is refused.
            _ => {
                return Err(s
                    .wire
                    .violation("frame type not supported by this worker runtime"));
            }
        }
    }
}

/// The session's transport and receive state, shared with a running handler's host link.
pub(crate) trait Channel {
    /// Sends one frame.
    fn send(&self, t: FrameType, stream: u64, body: &[u8]) -> Result<(), SessionFault>;
    /// Receives one frame and checks it against the §3.12.2 rules. `None` is end of file.
    fn recv(&self) -> Result<Option<(FrameHeader, Vec<u8>)>, SessionFault>;
    /// Answers a violation with `SESSION_ERROR` (best effort: the session ends either way).
    fn violation(&self, why: &'static str) -> SessionFault;
    /// A new even (worker) stream for a `HOST_CALL`, above every one used before (§3.12.2).
    fn open_host_stream(&self) -> u64;
    /// The session's `max_control_body`: the largest body either side reads.
    fn max_body(&self) -> u32;
}

struct Wire<T: Transport> {
    t: T,
    max_body: Cell<u32>,
    buf: RefCell<Vec<u8>>,
    last_host_stream: Cell<u64>,
}

impl<T: Transport> Channel for Wire<T> {
    fn send(&self, t: FrameType, stream: u64, body: &[u8]) -> Result<(), SessionFault> {
        let body_len = u32::try_from(body.len())
            .ok()
            .filter(|l| *l <= HARD_MAX_BODY)
            .ok_or(SessionFault::Protocol("body too large to send"))?;
        let mut msg = Vec::with_capacity(HEADER_LEN + body.len());
        msg.extend_from_slice(&encode_header(&FrameHeader {
            frame_type: t,
            flags: 0,
            stream_id: stream,
            body_len,
        }));
        msg.extend_from_slice(body);
        self.t
            .send_msg(&msg)
            .map_err(|e| SessionFault::Io(e.kind()))
    }

    fn recv(&self) -> Result<Option<(FrameHeader, Vec<u8>)>, SessionFault> {
        let checked = {
            let mut buf = self.buf.borrow_mut();
            let n = self
                .t
                .recv_msg(&mut buf)
                .map_err(|e| SessionFault::Io(e.kind()))?;
            if n == 0 {
                return Ok(None);
            }
            match decode_header(&buf[..n], self.max_body.get()) {
                Err(_) => Err("invalid frame header"),
                // One frame per message (§3.12.2). The buffer is one byte longer than the largest allowed frame, so
                // a message the socket truncated arrives with a length that cannot match.
                Ok(h) if n != HEADER_LEN + h.body_len as usize => {
                    Err("message length differs from 24 + body_len")
                }
                Ok(h) if !h.frame_type.broker_may_send() => {
                    Err("frame type the broker may not send")
                }
                Ok(h) if h.frame_type.is_session_frame() != (h.stream_id == 0) => {
                    Err("frame on the wrong stream")
                }
                Ok(h) => Ok((h, buf[HEADER_LEN..n].to_vec())),
            }
        };
        match checked {
            Ok(frame) => Ok(Some(frame)),
            Err(why) => Err(self.violation(why)),
        }
    }

    fn violation(&self, why: &'static str) -> SessionFault {
        let e = proto::SessionError {
            status: "protocol_violation".to_owned(),
            detail: why.to_owned(),
            extensions: Default::default(),
        };
        // The session is ending because of the violation; a failed send changes nothing.
        let _ = self.send(FrameType::SessionError, 0, &e.encode_to_vec());
        SessionFault::Protocol(why)
    }

    fn open_host_stream(&self) -> u64 {
        let s = self.last_host_stream.get().saturating_add(2);
        self.last_host_stream.set(s);
        s
    }

    fn max_body(&self) -> u32 {
        self.max_body.get()
    }
}

struct WorkerSession<T: Transport> {
    wire: Rc<Wire<T>>,
    last_stream: u64,
    /// The binding's settings from `HELLO_ACK` (WP-D2-02 slice 4): the same for every invocation of the session.
    settings: Arc<BindingSettings>,
}

impl<T: Transport + 'static> WorkerSession<T> {
    fn handshake(&mut self, cfg: &WorkerConfig) -> Result<(), SessionFault> {
        // SEAM-16 INV-EXT-59: the session is bound to this launch: the worker echoes the LAUNCH nonce and the
        // supervisor's measured release digest, and learns neither from anywhere else.
        let (h, body) = self
            .wire
            .recv()?
            .ok_or(SessionFault::Io(io::ErrorKind::UnexpectedEof))?;
        if h.frame_type != FrameType::Launch {
            return Err(self.wire.violation("first frame is not LAUNCH"));
        }
        let launch = decode::<proto::Launch>(&*self.wire, &body)?;
        if launch.spawn_nonce.len() != 32 || launch.release_digest.len() != 32 {
            return Err(self
                .wire
                .violation("LAUNCH nonce or digest is not 32 bytes"));
        }
        let hello = proto::Hello {
            sdk_version: cfg.sdk_version.clone(),
            rpc_min: u32::from(RPC_VERSION),
            rpc_max: u32::from(RPC_VERSION),
            release_digest: launch.release_digest,
            entry: cfg.entry.clone(),
            features: cfg.features | cfg.features_required,
            features_required: cfg.features_required,
            spawn_nonce: launch.spawn_nonce,
            extensions: Default::default(),
        };
        self.wire
            .send(FrameType::Hello, 0, &hello.encode_to_vec())?;
        let (h, body) = self
            .wire
            .recv()?
            .ok_or(SessionFault::Io(io::ErrorKind::UnexpectedEof))?;
        match h.frame_type {
            FrameType::HelloAck => {}
            FrameType::SessionError => {
                let e = proto::SessionError::decode(body.as_slice()).unwrap_or_default();
                return Err(SessionFault::PeerError(e.status));
            }
            _ => return Err(self.wire.violation("expected HELLO_ACK")),
        }
        let ack = decode::<proto::HelloAck>(&*self.wire, &body)?;
        if ack.rpc_version != u32::from(RPC_VERSION) {
            return Err(self
                .wire
                .violation("HELLO_ACK version outside the offered range"));
        }
        if ack.features & !(cfg.features | cfg.features_required) != 0 {
            return Err(self
                .wire
                .violation("HELLO_ACK enables a feature the worker did not offer"));
        }
        let limit = ack
            .limits
            .map(|l| l.max_control_body)
            .filter(|m| *m > 0)
            .unwrap_or(DEFAULT_MAX_CONTROL_BODY)
            .min(HARD_MAX_BODY);
        // SEAM-16 INV-EXT-29: the worker serves one binding generation, so its settings arrive once, here. A config
        // that is absent or fails `BindingSettings::from_wire` is a violation; the digest is not recomputed (the SDK
        // has no SHA-256 edge), only its length is checked
        let settings =
            BindingSettings::from_wire(ack.config).map_err(|why| self.wire.violation(why))?;
        self.settings = Arc::new(settings);
        self.wire.max_body.set(limit);
        *self.wire.buf.borrow_mut() = vec![0u8; HEADER_LEN + limit as usize + 1];
        Ok(())
    }

    /// Runs one invocation. `Some` is a clean end of the session observed while the handler's host call waited.
    fn invoke(
        &mut self,
        h: FrameHeader,
        body: &[u8],
        hooks: &[HookEntry],
    ) -> Result<Option<Exit>, SessionFault> {
        // INVOKE opens a new odd (broker) stream that no earlier frame used (§3.12.2).
        if h.stream_id % 2 != 1 || h.stream_id <= self.last_stream {
            return Err(self.wire.violation("INVOKE stream is not a new odd stream"));
        }
        self.last_stream = h.stream_id;
        let inv = decode::<proto::Invoke>(&*self.wire, body)?;
        let context = inv.context.unwrap_or_default();
        let code = context.hook;
        let Some(input) = inv.input.and_then(|i| i.input) else {
            return Err(self.wire.violation("INVOKE without an input"));
        };
        // WP-D2-03 task 3: a put.inspect window follows its INVOKE on the same stream; it is read whole (and so
        // drained) before any answer, also when no handler takes it
        let window = match &input {
            proto::hook_input::Input::Inspect(_) => Some(self.read_window(h.stream_id)?),
            _ => None,
        };
        let refuse = |detail: &str| {
            proto::hook_result::Result::Error(proto::WorkerError {
                code: String::new(),
                detail: detail.to_owned(),
            })
        };
        let entry = hooks.iter().find(|e| u32::from(e.code) == code);
        let (outcome, end) = match &input {
            // SEAM-16 INV-EXT-47: a configuration callback answers the broker's query alone and is side-effect free:
            // it runs with NO host link, so a host call made while it runs is `NoInvocation` and sends nothing
            proto::hook_input::Input::ConfigCallback(r) => {
                let outcome = match entry.map(|e| e.handler) {
                    Some(Handler::Options(f)) if r.kind == proto::CallbackKind::Options as i32 => {
                        f(r)
                    }
                    Some(Handler::Options(_)) => {
                        refuse("the callback query is not of the options kind")
                    }
                    // likewise the validation callback, which answers a verdict only
                    Some(Handler::Validate(f))
                        if r.kind == proto::CallbackKind::Validate as i32 =>
                    {
                        f(r)
                    }
                    Some(Handler::Validate(_)) => {
                        refuse("the callback query is not of the validate kind")
                    }
                    None => refuse("no handler registered for this hook"),
                    // a hook's handler never answers a callback query
                    Some(
                        Handler::Gate(_)
                        | Handler::Event(_)
                        | Handler::Candidate(_)
                        | Handler::Inspect(_)
                        | Handler::Part(_),
                    ) => refuse("the input does not fit this hook's handler"),
                };
                (outcome, None)
            }
            _ => {
                // The handler's host link exists exactly while it runs, and names this invocation and its stream.
                let channel: Rc<dyn Channel> = self.wire.clone();
                let link = host::Link::new(
                    channel,
                    context.invocation_id,
                    h.stream_id,
                    Arc::clone(&self.settings),
                    context.correlation,
                );
                host::with_link(link, || match (entry.map(|e| e.handler), &input) {
                    (Some(Handler::Gate(f)), proto::hook_input::Input::Metadata(m)) => f(m),
                    (Some(Handler::Event(f)), proto::hook_input::Input::Committed(c)) => {
                        match f(c) {
                            Ok(()) => proto::hook_result::Result::Ack(proto::Ack {}),
                            Err(e) => proto::hook_result::Result::Error(e),
                        }
                    }
                    (Some(Handler::Candidate(f)), proto::hook_input::Input::Candidate(c)) => f(c),
                    (Some(Handler::Inspect(f)), proto::hook_input::Input::Inspect(i)) => {
                        match &window {
                            Some((w, bytes)) => {
                                proto::hook_result::Result::Decision(f(i, w, bytes))
                            }
                            None => refuse("no window"),
                        }
                    }
                    (Some(Handler::Part(f)), proto::hook_input::Input::Part(p)) => {
                        proto::hook_result::Result::Decision(f(p))
                    }
                    // A hook this worker did not register, or an input of the other kind (a callback's handler
                    // included): a typed error, which the broker never treats as success.
                    (None, _) => refuse("no handler registered for this hook"),
                    (Some(_), _) => refuse("the input does not fit this hook's handler"),
                })
            }
        };
        match end {
            None => {}
            // The broker cancelled this invocation while a host call waited: the stream is closed, so no result is
            // sent, and the session goes on as after any CANCEL.
            Some(End::Cancelled) => return Ok(None),
            Some(End::GoAway) => return Ok(Some(Exit::GoAway)),
            Some(End::PeerClosed) => return Ok(Some(Exit::PeerClosed)),
            Some(End::Fault(f)) => return Err(f),
        }
        let result = proto::InvokeResult {
            outcome: Some(proto::HookResult {
                result: Some(outcome),
            }),
            extensions: Default::default(),
        };
        self.wire
            .send(
                FrameType::InvokeResult,
                h.stream_id,
                &result.encode_to_vec(),
            )
            .map(|()| None)
    }

    /// Reads a `put.inspect` window on `stream`: one `INVOKE_EVENT` (`StreamWindow`), then `DATA` frames up to
    /// `END_STREAM` whose lengths sum to the window's. A `PING` meanwhile is answered; any other frame, a window over
    /// [`MAX_INSPECT_WINDOW`], or bytes beyond or short of its length is a violation.
    fn read_window(&mut self, stream: u64) -> Result<(proto::StreamWindow, Vec<u8>), SessionFault> {
        let (h, body) = self.recv_on(stream)?;
        if h.frame_type != FrameType::InvokeEvent {
            return Err(self
                .wire
                .violation("a put.inspect INVOKE is not followed by INVOKE_EVENT"));
        }
        let w = decode::<proto::StreamWindow>(&*self.wire, &body)?;
        if w.len > MAX_INSPECT_WINDOW {
            return Err(self
                .wire
                .violation("put.inspect window above the runtime's bound"));
        }
        let want = w.len as usize;
        let mut bytes = Vec::with_capacity(want);
        loop {
            let (h, body) = self.recv_on(stream)?;
            if h.frame_type != FrameType::Data {
                return Err(self.wire.violation("expected DATA in a put.inspect window"));
            }
            if bytes.len() + body.len() > want {
                return Err(self.wire.violation("DATA beyond the window's length"));
            }
            bytes.extend_from_slice(&body);
            if h.flags & END_STREAM != 0 {
                break;
            }
        }
        if bytes.len() != want {
            return Err(self.wire.violation("window shorter than its length"));
        }
        Ok((w, bytes))
    }

    /// The next frame on `stream`, answering `PING` meanwhile; end of file, a frame on another stream or any other
    /// session frame ends the session.
    fn recv_on(&mut self, stream: u64) -> Result<(FrameHeader, Vec<u8>), SessionFault> {
        loop {
            let (h, body) = self
                .wire
                .recv()?
                .ok_or(SessionFault::Io(io::ErrorKind::UnexpectedEof))?;
            match h.frame_type {
                FrameType::Ping => {
                    let p = decode::<proto::Ping>(&*self.wire, &body)?;
                    self.wire.send(FrameType::Pong, 0, &p.encode_to_vec())?;
                }
                FrameType::SessionError => {
                    let e = proto::SessionError::decode(body.as_slice()).unwrap_or_default();
                    return Err(SessionFault::PeerError(e.status));
                }
                _ if h.stream_id == stream => return Ok((h, body)),
                _ => {
                    return Err(self
                        .wire
                        .violation("frame outside the open put.inspect window"));
                }
            }
        }
    }
}

/// Decodes a body; an undecodable body or an unknown critical extension is a violation.
pub(crate) fn decode<M: Message + Default + HasExtensions>(
    ch: &dyn Channel,
    body: &[u8],
) -> Result<M, SessionFault> {
    match M::decode(body) {
        // SEAM-16 INV-EXT-75: an unknown critical extension is never ignored.
        Ok(m) if !m.has_unknown_critical() => Ok(m),
        Ok(_) => Err(ch.violation("unknown critical extension")),
        Err(_) => Err(ch.violation("undecodable body")),
    }
}

/// Frame bodies that carry an `extensions` map.
pub(crate) trait HasExtensions {
    fn has_unknown_critical(&self) -> bool;
}

macro_rules! with_extensions {
    ($($t:ty),*) => {$(
        impl HasExtensions for $t {
            fn has_unknown_critical(&self) -> bool {
                has_unknown_critical(&self.extensions)
            }
        }
    )*};
}

with_extensions!(
    proto::Launch,
    proto::HelloAck,
    proto::Invoke,
    proto::Cancel,
    proto::Ping,
    proto::GoAway,
    proto::HostResult,
    proto::StateGetValue,
    proto::StateCasValue,
    proto::PermittedMetadata,
    proto::ReadRangeValue,
    proto::StreamWindow,
    proto::BeginOutputValue,
    proto::WriteOutputValue,
    proto::FinishOutputValue,
    proto::EgressRequestValue,
    proto::ProposeMutationValue
);

// (S4.24 slice 1) a catalog page: its own map and every entry's
impl HasExtensions for proto::CatalogSnapshotValue {
    fn has_unknown_critical(&self) -> bool {
        has_unknown_critical(&self.extensions)
            || self
                .entries
                .iter()
                .any(|e| has_unknown_critical(&e.extensions))
    }
}
