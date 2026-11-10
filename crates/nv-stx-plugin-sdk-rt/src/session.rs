//! The worker side of an `nvwk/1` session (SEAM-16 0.3 §3.12.2-§3.12.3).
//!
//! Single-threaded and blocking: `max_inflight_invocations` is 1 per worker (§3.12.3 step 5). The sequence is
//! `LAUNCH` → `HELLO` → `HELLO_ACK`, then `INVOKE` → `INVOKE_RESULT` on the invocation's stream, `PING` → `PONG`, until
//! `GOAWAY`, `SESSION_ERROR` or end of file. Every frame is checked against the §3.12.2 rules before its body is
//! decoded. A violation is answered with `SESSION_ERROR` and ends the session.

use std::io;
use std::os::unix::net::UnixDatagram;

use prost::Message;

use crate::frame::{
    DEFAULT_MAX_CONTROL_BODY, FrameHeader, FrameType, HARD_MAX_BODY, HEADER_LEN, decode_header,
    encode_header,
};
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

/// Runs one worker session over `t` with the registered `hooks`.
pub fn run<T: Transport>(
    t: &T,
    hooks: &[HookEntry],
    cfg: &WorkerConfig,
) -> Result<Exit, SessionFault> {
    let mut s = WorkerSession {
        t,
        max_body: DEFAULT_MAX_CONTROL_BODY,
        buf: vec![0u8; HEADER_LEN + DEFAULT_MAX_CONTROL_BODY as usize + 1],
        last_stream: 0,
    };
    s.handshake(cfg)?;
    loop {
        let Some((h, body)) = s.recv()? else {
            return Ok(Exit::PeerClosed);
        };
        match h.frame_type {
            FrameType::Invoke => s.invoke(h, &body, hooks)?,
            FrameType::Ping => {
                let p = s.decode::<proto::Ping>(&body)?;
                s.send(FrameType::Pong, 0, &p.encode_to_vec())?;
            }
            FrameType::GoAway => {
                s.decode::<proto::GoAway>(&body)?;
                return Ok(Exit::GoAway);
            }
            FrameType::SessionError => {
                let e = proto::SessionError::decode(body.as_slice()).unwrap_or_default();
                return Err(SessionFault::PeerError(e.status));
            }
            // Single-threaded with one invocation in flight: a CANCEL can only name a stream that has already
            // completed, so it needs no action.
            FrameType::Cancel => {
                s.decode::<proto::Cancel>(&body)?;
            }
            FrameType::Launch | FrameType::HelloAck => {
                return Err(s.violation("repeated session frame"));
            }
            // Legal in nvwk/1 but not served by this runtime (DATA windows and host calls arrive with WP-D1-07).
            _ => return Err(s.violation("frame type not supported by this worker runtime")),
        }
    }
}

struct WorkerSession<'a, T: Transport> {
    t: &'a T,
    max_body: u32,
    buf: Vec<u8>,
    last_stream: u64,
}

impl<T: Transport> WorkerSession<'_, T> {
    fn handshake(&mut self, cfg: &WorkerConfig) -> Result<(), SessionFault> {
        // SEAM-16 INV-EXT-59: the session is bound to this launch: the worker echoes the LAUNCH nonce and the
        // supervisor's measured release digest, and learns neither from anywhere else.
        let (h, body) = self
            .recv()?
            .ok_or(SessionFault::Io(io::ErrorKind::UnexpectedEof))?;
        if h.frame_type != FrameType::Launch {
            return Err(self.violation("first frame is not LAUNCH"));
        }
        let launch = self.decode::<proto::Launch>(&body)?;
        if launch.spawn_nonce.len() != 32 || launch.release_digest.len() != 32 {
            return Err(self.violation("LAUNCH nonce or digest is not 32 bytes"));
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
        self.send(FrameType::Hello, 0, &hello.encode_to_vec())?;
        let (h, body) = self
            .recv()?
            .ok_or(SessionFault::Io(io::ErrorKind::UnexpectedEof))?;
        match h.frame_type {
            FrameType::HelloAck => {}
            FrameType::SessionError => {
                let e = proto::SessionError::decode(body.as_slice()).unwrap_or_default();
                return Err(SessionFault::PeerError(e.status));
            }
            _ => return Err(self.violation("expected HELLO_ACK")),
        }
        let ack = self.decode::<proto::HelloAck>(&body)?;
        if ack.rpc_version != u32::from(RPC_VERSION) {
            return Err(self.violation("HELLO_ACK version outside the offered range"));
        }
        if ack.features & !(cfg.features | cfg.features_required) != 0 {
            return Err(self.violation("HELLO_ACK enables a feature the worker did not offer"));
        }
        let limit = ack
            .limits
            .map(|l| l.max_control_body)
            .filter(|m| *m > 0)
            .unwrap_or(DEFAULT_MAX_CONTROL_BODY)
            .min(HARD_MAX_BODY);
        self.max_body = limit;
        self.buf = vec![0u8; HEADER_LEN + limit as usize + 1];
        Ok(())
    }

    fn invoke(
        &mut self,
        h: FrameHeader,
        body: &[u8],
        hooks: &[HookEntry],
    ) -> Result<(), SessionFault> {
        // INVOKE opens a new odd (broker) stream that no earlier frame used (§3.12.2).
        if h.stream_id % 2 != 1 || h.stream_id <= self.last_stream {
            return Err(self.violation("INVOKE stream is not a new odd stream"));
        }
        self.last_stream = h.stream_id;
        let inv = self.decode::<proto::Invoke>(body)?;
        let code = inv.context.as_ref().map(|c| c.hook).unwrap_or(0);
        let Some(input) = inv.input.and_then(|i| i.input) else {
            return Err(self.violation("INVOKE without an input"));
        };
        let refuse = |detail: &str| {
            proto::hook_result::Result::Error(proto::WorkerError {
                code: String::new(),
                detail: detail.to_owned(),
            })
        };
        let entry = hooks.iter().find(|e| u32::from(e.code) == code);
        let outcome = match (entry.map(|e| e.handler), &input) {
            (Some(Handler::Gate(f)), proto::hook_input::Input::Metadata(m)) => {
                proto::hook_result::Result::Decision(f(m))
            }
            (Some(Handler::Event(f)), proto::hook_input::Input::Committed(c)) => match f(c) {
                Ok(()) => proto::hook_result::Result::Ack(proto::Ack {}),
                Err(e) => proto::hook_result::Result::Error(e),
            },
            (Some(Handler::Candidate(f)), proto::hook_input::Input::Candidate(c)) => f(c),
            // SEAM-16 INV-EXT-47: a configuration callback answers the broker's query alone; it gets no host handle
            (Some(Handler::Options(f)), proto::hook_input::Input::ConfigCallback(r))
                if r.kind == proto::CallbackKind::Options as i32 =>
            {
                f(r)
            }
            (Some(Handler::Options(_)), proto::hook_input::Input::ConfigCallback(_)) => {
                refuse("the callback query is not of the options kind")
            }
            // SEAM-16 INV-EXT-47: likewise the validation callback, which answers a verdict only
            (Some(Handler::Validate(f)), proto::hook_input::Input::ConfigCallback(r))
                if r.kind == proto::CallbackKind::Validate as i32 =>
            {
                f(r)
            }
            (Some(Handler::Validate(_)), proto::hook_input::Input::ConfigCallback(_)) => {
                refuse("the callback query is not of the validate kind")
            }
            // A hook this worker did not register, or an input of the other kind: a typed error, which the broker
            // never treats as success.
            (None, _) => refuse("no handler registered for this hook"),
            (Some(_), _) => refuse("the input does not fit this hook's handler"),
        };
        let result = proto::InvokeResult {
            outcome: Some(proto::HookResult {
                result: Some(outcome),
            }),
            extensions: Default::default(),
        };
        self.send(
            FrameType::InvokeResult,
            h.stream_id,
            &result.encode_to_vec(),
        )
    }

    /// Receives one frame and checks it against the §3.12.2 rules. `None` is end of file.
    fn recv(&mut self) -> Result<Option<(FrameHeader, Vec<u8>)>, SessionFault> {
        let n = self
            .t
            .recv_msg(&mut self.buf)
            .map_err(|e| SessionFault::Io(e.kind()))?;
        if n == 0 {
            return Ok(None);
        }
        let h = match decode_header(&self.buf[..n], self.max_body) {
            Ok(h) => h,
            Err(_) => return Err(self.violation("invalid frame header")),
        };
        // One frame per message (§3.12.2). The buffer is one byte longer than the largest allowed frame, so
        // a message the socket truncated arrives with a length that cannot match.
        if n != HEADER_LEN + h.body_len as usize {
            return Err(self.violation("message length differs from 24 + body_len"));
        }
        if !h.frame_type.broker_may_send() {
            return Err(self.violation("frame type the broker may not send"));
        }
        if h.frame_type.is_session_frame() != (h.stream_id == 0) {
            return Err(self.violation("frame on the wrong stream"));
        }
        Ok(Some((h, self.buf[HEADER_LEN..n].to_vec())))
    }

    fn decode<M: Message + Default + HasExtensions>(
        &mut self,
        body: &[u8],
    ) -> Result<M, SessionFault> {
        match M::decode(body) {
            // SEAM-16 INV-EXT-75: an unknown critical extension is never ignored.
            Ok(m) if !m.has_unknown_critical() => Ok(m),
            Ok(_) => Err(self.violation("unknown critical extension")),
            Err(_) => Err(self.violation("undecodable body")),
        }
    }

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

    /// Answers a violation with `SESSION_ERROR` (best effort: the session ends either way).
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
    proto::GoAway
);
