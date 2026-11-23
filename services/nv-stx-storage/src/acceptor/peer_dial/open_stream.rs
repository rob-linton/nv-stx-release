//! Test only (S4.32 S2f round 2, item 5): drives a dialled C4 session frame by frame, so an end-to-end test through
//! the real acceptor can leave a REQUEST's stream open and exchange EVENTs on it. The product [`PeerConn::call`] ends
//! every REQUEST (END_STREAM); (S4.32 S5) the product windowed stage is [`PeerConn::call_windowed`], and this driver
//! stays the tests' frame-by-frame one. Every frame still goes
//! through this side's `machine::Session` (credits spent and returned), except [`PeerConn::send_raw`], which a DENY
//! test uses to send what a correct machine would refuse to.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::time::Duration;

use nv_stx_rpc::exec::service;
use nv_stx_rpc::frame::{END_STREAM, FrameHeader, FrameType};
use nv_stx_rpc::machine::LocalError;
use nv_stx_rpc::proto;
use nv_stx_rpc::proto::exec as px;
use prost::Message;

use super::{PeerConn, now_ms, recv, send};

/// One stream frame the acceptor sent, decoded.
#[derive(Debug)]
pub(crate) enum Got {
    Response {
        stream: u64,
        end: bool,
        resp: proto::ResponseEnvelope,
    },
    Event {
        stream: u64,
        end: bool,
        ev: px::StreamEvent,
    },
    /// The session ended (a SESSION_ERROR, a GOAWAY close or the socket closed).
    Closed,
}

impl PeerConn {
    /// Opens a PEER stream with `env` as its REQUEST, END_STREAM only with `end`. Returns the stream id.
    pub(crate) fn open_request(&mut self, env: &proto::Envelope, end: bool) -> u64 {
        let id = self
            .session
            .open_stream_for(service::PEER, env.method)
            .unwrap();
        let body = env.encode_to_vec();
        let flags = if end { END_STREAM } else { 0 };
        let h = FrameHeader::new(
            FrameType::Request,
            flags,
            id,
            u32::try_from(body.len()).unwrap(),
            self.session.decode_limits(),
        )
        .unwrap();
        send(&mut self.s, &h, &body).unwrap();
        if end {
            self.session.local_end(id).unwrap();
        }
        id
    }

    /// Sends `ev` on stream `id` (END_STREAM with `end`), spending one event credit; while none is left, the frames the
    /// acceptor sends meanwhile are taken and queued into `seen` (their credit returned).
    pub(crate) fn send_stream_event(
        &mut self,
        id: u64,
        ev: &px::StreamEvent,
        end: bool,
        seen: &mut Vec<Got>,
    ) {
        loop {
            match self.session.send_event(id) {
                Ok(()) => break,
                Err(LocalError::NoCredit) => seen.push(self.next(10_000)),
                Err(e) => panic!("the stream takes no event: {e:?}"),
            }
        }
        let body = ev.encode_to_vec();
        let flags = if end { END_STREAM } else { 0 };
        let h = FrameHeader::new(
            FrameType::Event,
            flags,
            id,
            u32::try_from(body.len()).unwrap(),
            self.session.decode_limits(),
        )
        .unwrap();
        send(&mut self.s, &h, &body).unwrap();
        if end {
            self.session.local_end(id).unwrap();
        }
    }

    /// Returns `events` event credits on stream `id` in one STREAM_CREDIT frame, and sends nothing else.
    pub(crate) fn send_credit(&mut self, id: u64, events: u32) {
        let a = self.session.grant_credit(id, events).unwrap();
        self.run(vec![a]).unwrap();
    }

    /// Sends one frame as given, bypassing this side's machine (a DENY test's malformed peer).
    pub(crate) fn send_raw(&mut self, h: &FrameHeader, body: &[u8]) {
        send(&mut self.s, h, body).unwrap();
    }

    /// The next RESPONSE or EVENT the acceptor sends (any stream), after feeding every frame to this side's machine;
    /// an EVENT's credit goes back unless it ended the stream. `Closed` when the session ends or `timeout_ms` passes.
    pub(crate) fn next(&mut self, timeout_ms: u64) -> Got {
        self.next_with(timeout_ms, true)
    }

    /// [`Self::next`], returning an EVENT's credit only with `credit` (a test that withholds it, then returns it with
    /// [`Self::send_credit`]).
    pub(crate) fn next_with(&mut self, timeout_ms: u64, credit: bool) -> Got {
        loop {
            self.s
                .sock
                .set_read_timeout(Some(Duration::from_millis(timeout_ms.max(1))))
                .unwrap();
            let Some((h, body)) = recv(&mut self.s, self.session.decode_limits()) else {
                return Got::Closed;
            };
            if h.frame_type() == FrameType::SessionError || h.frame_type() == FrameType::GoAway {
                return Got::Closed;
            }
            let actions = self.session.on_frame(h, &body, now_ms(self.started));
            if self.run(actions).is_err() {
                return Got::Closed;
            }
            let (stream, end) = (h.stream_id(), h.flags() & END_STREAM != 0);
            match h.frame_type() {
                FrameType::Response => {
                    return Got::Response {
                        stream,
                        end,
                        resp: proto::ResponseEnvelope::decode(body.as_slice()).unwrap(),
                    };
                }
                FrameType::Event => {
                    if credit && !end {
                        let a = self.session.grant_credit(stream, 1).unwrap();
                        self.run(vec![a]).unwrap();
                    }
                    return Got::Event {
                        stream,
                        end,
                        ev: px::StreamEvent::decode(body.as_slice()).unwrap(),
                    };
                }
                _ => {}
            }
        }
    }

    /// Whether stream `id` is still open at this side (either half).
    pub(crate) fn stream_open(&self, id: u64) -> bool {
        self.session.open_streams().contains(&id)
    }

    /// (S4.32 S5) Whether no stream of this session is open at this side (either half).
    pub(crate) fn session_streams_idle(&self) -> bool {
        self.session.open_streams().is_empty()
    }

    /// This side's decode limits (a raw frame's header).
    pub(crate) fn limits(&self) -> nv_stx_rpc::frame::DecodeLimits {
        self.session.decode_limits()
    }
}
