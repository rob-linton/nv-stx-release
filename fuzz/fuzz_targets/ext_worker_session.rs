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
//! - O5 (SEAM-16 0.13, CT-EXT-84): the broker's allocation-free reader (`rpc::recv`) reads every worker body as prost
//!   does. If prost refuses a body, so does the reader. If prost reads it, the reader reads the same fields and
//!   critical flag, unless the body has more than 16 `extensions` entries on the wire (counted here with prost's own
//!   `decode_key`/`skip_field`), which the reader refuses as `TooManyExtensions`.
//!
//! Input, session mode: worker messages, each `[c u8][len u24 BE][len bytes]` (the last one may be short). `c % 4`
//! picks the kernel-attached credentials: 0-1 the expected peer, 2 another pid, 3 none. After the last message the
//! socket reads end of file. Every well-formed worker message is also run through O5. Body mode: `[0xFF][t][body]`
//! runs O5 alone on `body` as HELLO, INVOKE_RESULT, PING or SESSION_ERROR (`t % 4`). Allocation bounds are proven in
//! `crates/nv-stx-extension/tests/ct_ext_19_session_fuzz_classes.rs` and `ct_ext_84_extensions_cap.rs`, which may take
//! the test-only counting allocator (SEAM-01 CT-WS-56); this binary may not. Seeds: `fuzz/seeds.py`, one per
//! rejection class, plus body-mode seeds for the reader's decoding rules.
#![no_main]

use std::cell::RefCell;
use std::io;
use std::rc::Rc;
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use nv_stx_extension::rpc::frame::{FrameType, HARD_MAX_BODY, HEADER_LEN, decode_header};
use nv_stx_extension::rpc::hello::BrokerOffer;
use nv_stx_extension::rpc::proto::{self as bp, decision::Kind, has_unknown_critical, hook_result};
use nv_stx_extension::rpc::recv::{self, MAX_WORKER_EXTENSIONS, ReadError, ResultView};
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
        config: Default::default(),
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

/// The `extensions` entries (field 100) of a body that prost reads, counted with prost's own primitives the way its map
/// merge reads them (a length, whatever the wire type).
fn wire_extensions(mut b: &[u8]) -> Option<usize> {
    use prost::encoding::{DecodeContext, decode_key, decode_varint, skip_field};
    let mut n = 0;
    while !b.is_empty() {
        let (tag, wt) = decode_key(&mut b).ok()?;
        if tag == 100 {
            let len = usize::try_from(decode_varint(&mut b).ok()?).ok()?;
            b = b.get(len..)?;
            n += 1;
        } else {
            skip_field(wt, tag, &mut b, DecodeContext::default()).ok()?;
        }
    }
    Some(n)
}

/// O5 on one body: the reader against prost.
fn o5<'a, P: Message + Default + std::fmt::Debug, V: std::fmt::Debug>(
    what: &str,
    body: &'a [u8],
    read: impl Fn(&'a [u8]) -> Result<V, ReadError>,
    same: impl Fn(&P, &V) -> bool,
) {
    match (P::decode(body), read(body)) {
        (Err(_), Err(_)) => {}
        (Err(e), Ok(v)) => panic!("O5 {what}: prost refused ({e}), the reader read {v:?}"),
        (Ok(m), r) => {
            let entries = wire_extensions(body).expect("O5: a body prost reads has countable extensions");
            if entries > MAX_WORKER_EXTENSIONS {
                assert!(matches!(r, Err(ReadError::TooManyExtensions)), "O5 {what}: {entries} entries, reader {r:?}");
            } else {
                match r {
                    Ok(v) => assert!(same(&m, &v), "O5 {what}: prost {m:?}, reader {v:?}"),
                    Err(e) => panic!("O5 {what}: prost read {m:?}, the reader refused ({e:?})"),
                }
            }
        }
    }
}

fn o5_body(t: FrameType, body: &[u8]) {
    match t {
        FrameType::Hello => o5::<bp::Hello, _>("HELLO", body, recv::read_hello, |m, v| {
            (v.sdk_version, v.rpc_min, v.rpc_max, v.entry, v.features, v.features_required)
                == (m.sdk_version.as_str(), m.rpc_min, m.rpc_max, m.entry.as_str(), m.features, m.features_required)
                && v.release_digest == m.release_digest.as_slice()
                && v.spawn_nonce == m.spawn_nonce.as_slice()
                && v.unknown_critical == has_unknown_critical(&m.extensions)
        }),
        FrameType::InvokeResult => o5::<bp::InvokeResult, _>("INVOKE_RESULT", body, recv::read_invoke_result, |m, v| {
            let outcome = match (m.outcome.as_ref().map(|o| o.result.as_ref()), v.outcome.map(|o| o.result)) {
                (None, None) | (Some(None), Some(None)) => true,
                (Some(Some(hook_result::Result::Ack(_))), Some(Some(ResultView::Ack))) => true,
                (Some(Some(hook_result::Result::Prepublish(p))), Some(Some(ResultView::PrePublish(x)))) => {
                    p.metadata.len() == x.entries
                        && p.metadata.iter().take(16).map(|m| (m.name.as_str(), m.value.as_str())).eq(x.kept().iter().copied())
                }
                (Some(Some(hook_result::Result::Decision(d))), Some(Some(ResultView::Decision(x)))) => {
                    (d.kind, d.reason.as_str(), d.code.as_str()) == (x.kind, x.reason, x.code)
                }
                (Some(Some(hook_result::Result::Error(e))), Some(Some(ResultView::Error(x)))) => {
                    (e.code.as_str(), e.detail.as_str()) == (x.code, x.detail)
                }
                // WP-D2-02 task 3: the page's scalars and count, and the walk of its entries, against prost's
                (Some(Some(hook_result::Result::ConfigCallback(c))), Some(Some(ResultView::ConfigCallback(x)))) => {
                    let mut walked = Vec::new();
                    let ok = recv::read_config_options(body, |o| walked.push((o.value, o.label, o.available, o.reason)));
                    let want: Vec<_> = c
                        .options
                        .iter()
                        .map(|o| (o.value.as_str(), o.label.as_str(), o.available, o.reason.as_str()))
                        .collect();
                    // and the config.validate verdict and the walk of its findings
                    let mut found = Vec::new();
                    let ok_found = recv::read_config_field_errors(body, |e| found.push((e.field_id, e.code, e.message)));
                    let want_found: Vec<_> = c
                        .field_errors
                        .iter()
                        .map(|e| (e.field_id.as_str(), e.code.as_str(), e.message.as_str()))
                        .collect();
                    ok.is_ok()
                        && c.options.len() == x.options
                        && (c.next_cursor.as_str(), c.options_revision) == (x.next_cursor, x.options_revision)
                        && walked == want
                        && ok_found.is_ok()
                        && (c.field_errors.len(), c.verdict) == (x.field_errors, x.verdict)
                        && found == want_found
                }
                _ => false,
            };
            outcome && v.unknown_critical == has_unknown_critical(&m.extensions)
        }),
        FrameType::Ping | FrameType::Pong => o5::<bp::Ping, _>("PING", body, recv::read_ping, |m, v| {
            m.nonce == v.nonce && v.unknown_critical == has_unknown_critical(&m.extensions)
        }),
        FrameType::SessionError => o5::<bp::SessionError, _>("SESSION_ERROR", body, recv::read_session_error, |m, v| {
            (m.status.as_str(), m.detail.as_str()) == (v.status, v.detail)
                && v.unknown_critical == has_unknown_critical(&m.extensions)
        }),
        _ => {}
    }
}

fuzz_target!(|data: &[u8]| {
    if let [0xFF, t, body @ ..] = data {
        let t = [FrameType::Hello, FrameType::InvokeResult, FrameType::Ping, FrameType::SessionError][usize::from(t % 4)];
        o5_body(t, body);
        return;
    }
    for (_, m) in parse(data) {
        if let Ok(h) = decode_header(&m, HARD_MAX_BODY) {
            if m.len() == HEADER_LEN + h.body_len as usize {
                o5_body(h.frame_type, &m[HEADER_LEN..]);
            }
        }
    }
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
