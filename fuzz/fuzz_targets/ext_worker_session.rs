//! SEAM-16 CT-EXT-19 (fuzz half; WP-M0-15 T1-03): the broker side of an `nvwk/1` session against untrusted worker
//! messages. A scripted `Transport` delivers the fuzz input as worker messages to `BrokerSession::start` and up to
//! three `invoke` calls. Properties, each a panic on violation:
//! - O1: no panic, overflow or out-of-bounds anywhere (built with debug assertions, the `cargo fuzz` default);
//! - O2: once the session is closed, every later `invoke` is `Err(WorkerCrashed)` (INV-EXT-18);
//! - O3: fail closed (INV-EXT-16, INV-EXT-18). `Ok(Continue)` only when the last message delivered for that invocation
//!   came from the expected peer, has a valid header with `len == 24 + body_len`, is an `INVOKE_RESULT` on that
//!   invocation's stream, and decodes, with no unknown critical extension, to a `Decision` of kind `Continue`.
//!   Computed from the scripted bytes, not from session state;
//! - O4: every frame the broker sends is well formed, a type the broker may send, on the right kind of stream.
//!
//! Input: worker messages, each `[c u8][len u24 BE][len bytes]` (the last one may be short). `c % 4` picks the
//! kernel-attached credentials: 0-1 the expected peer, 2 another pid, 3 none. After the last message the socket reads
//! end of file. Allocation bounds are proven in `crates/nv-stx-extension/tests/ct_ext_19_session_fuzz_classes.rs`,
//! which may take the test-only counting allocator (SEAM-01 CT-WS-56); this binary may not. Seeds: `fuzz/seeds.py`,
//! one per rejection class.
#![no_main]

use std::cell::RefCell;
use std::io;
use std::rc::Rc;
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use nv_stx_extension::rpc::frame::{FrameType, HARD_MAX_BODY, HEADER_LEN, decode_header};
use nv_stx_extension::rpc::hello::BrokerOffer;
use nv_stx_extension::rpc::proto::{self as bp, decision::Kind, has_unknown_critical, hook_result};
use nv_stx_extension::rpc::session::{BrokerSession, DEFAULT_MAX_CONTROL_BODY, Transport};
use nv_stx_extension::sandbox::peer::{ExpectedPeer, PeerCreds};
use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::{GateOutcome, HookId};
use prost::Message;

const NONCE: [u8; 32] = [0x11; 32];
const DIGEST: [u8; 32] = [0x22; 32];
/// A fixed expected peer: the scripted transport attaches credentials itself, so no real process is involved.
const PEER: ExpectedPeer = ExpectedPeer { pid: 4242, uid: 1000 };

#[derive(Default)]
struct Script {
    msgs: Vec<(u8, Vec<u8>)>,
    next: usize,
    /// Index of the last message handed to the broker.
    last: Option<usize>,
    sent: Vec<Vec<u8>>,
}

#[derive(Clone)]
struct Tx(Rc<RefCell<Script>>);

impl Transport for Tx {
    fn send_msg(&self, msg: &[u8]) -> io::Result<()> {
        self.0.borrow_mut().sent.push(msg.to_vec());
        Ok(())
    }

    fn recv_msg(&self, buf: &mut [u8]) -> io::Result<(usize, Option<PeerCreds>)> {
        let mut s = self.0.borrow_mut();
        let i = s.next;
        let Some((c, m)) = s.msgs.get(i) else {
            return Ok((0, None));
        };
        // a message socket truncates a message longer than the buffer
        let n = m.len().min(buf.len());
        buf[..n].copy_from_slice(&m[..n]);
        let creds = match c % 4 {
            0 | 1 => Some(PeerCreds { pid: PEER.pid, uid: PEER.uid, gid: 0 }),
            2 => Some(PeerCreds { pid: PEER.pid + 1, uid: PEER.uid, gid: 0 }),
            _ => None,
        };
        s.next = i + 1;
        s.last = Some(i);
        Ok((n, creds))
    }

    fn set_recv_timeout(&self, _d: Option<Duration>) -> io::Result<()> {
        Ok(())
    }

    fn enable_passcred(&self) -> io::Result<()> {
        Ok(())
    }
}

fn parse(mut data: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    while data.len() >= 4 {
        let c = data[0];
        // 24-bit length: a whole 64 KiB frame (24 + 65 536 bytes) and longer, truncated messages are expressible
        let len = usize::from(data[1]) << 16 | usize::from(data[2]) << 8 | usize::from(data[3]);
        let rest = &data[4..];
        let take = len.min(rest.len());
        out.push((c, rest[..take].to_vec()));
        data = &rest[take..];
    }
    out
}

fn offer() -> BrokerOffer {
    BrokerOffer {
        rpc_min: 1,
        rpc_max: 1,
        // the golden HELLO (`messages.v1/hello.hex`) requires feature 1; knowing it lets that HELLO reach `invoke`
        known_features: 1,
        required_features: 0,
        pinned_digest: DIGEST,
        launched_digest: DIGEST,
        spawn_nonce: NONCE,
    }
}

/// O3: whether message `m` (credentials byte `c`) is a valid `Continue` result for `stream`, read from the bytes.
fn is_valid_continue(c: u8, m: &[u8], stream: u64) -> bool {
    if c % 4 > 1 {
        return false;
    }
    let Ok(h) = decode_header(m, DEFAULT_MAX_CONTROL_BODY) else {
        return false;
    };
    if m.len() != HEADER_LEN + h.body_len as usize
        || h.frame_type != FrameType::InvokeResult
        || h.stream_id != stream
    {
        return false;
    }
    let Ok(r) = bp::InvokeResult::decode(&m[HEADER_LEN..]) else {
        return false;
    };
    if has_unknown_critical(&r.extensions) {
        return false;
    }
    matches!(
        r.outcome.and_then(|o| o.result),
        Some(hook_result::Result::Decision(d)) if Kind::try_from(d.kind) == Ok(Kind::Continue)
    )
}

/// O4: a frame the broker sent.
fn check_sent(m: &[u8]) {
    let h = decode_header(m, HARD_MAX_BODY).expect("O4: the broker sent an invalid header");
    assert_eq!(m.len(), HEADER_LEN + h.body_len as usize, "O4: broker frame length");
    let session_frame = matches!(
        h.frame_type,
        FrameType::Launch | FrameType::HelloAck | FrameType::Ping | FrameType::Pong | FrameType::GoAway | FrameType::SessionError
    );
    let broker_may_send = session_frame
        || matches!(
            h.frame_type,
            FrameType::Invoke | FrameType::InvokeEvent | FrameType::Data | FrameType::HostResult | FrameType::Cancel | FrameType::Credit
        );
    assert!(broker_may_send, "O4: the broker sent {:?}", h.frame_type);
    assert_eq!(session_frame, h.stream_id == 0, "O4: {:?} on stream {}", h.frame_type, h.stream_id);
}

fuzz_target!(|data: &[u8]| {
    let script = Rc::new(RefCell::new(Script { msgs: parse(data), ..Script::default() }));
    let tx = Tx(Rc::clone(&script));
    if let Ok(mut s) = BrokerSession::start(tx, &offer(), Duration::from_secs(5), &PEER) {
        let hook = HookId::from_name("put.admit").expect("a catalogue hook");
        for k in 0..3u64 {
            let was_closed = s.is_closed();
            let r = s.invoke(hook, bp::InvocationContext::default(), bp::MetadataInput::default(), Duration::from_secs(5));
            if was_closed {
                assert_eq!(r, Err(ExtError::WorkerCrashed), "O2: a closed session answered");
            }
            if r == Ok(GateOutcome::Continue) {
                let sc = script.borrow();
                let i = sc.last.expect("O3: Continue with no message delivered");
                let (c, m) = &sc.msgs[i];
                assert!(is_valid_continue(*c, m, 2 * k + 1), "O3: Continue from message {i} that is not a valid Continue result");
            }
        }
    }
    for m in &script.borrow().sent {
        check_sent(m);
    }
});
