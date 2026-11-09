//! CT-EXT-19 (unit half beside the `ext-worker-session` fuzz target; WP-M0-15 T1-03): every rejection class the fuzz
//! seeds name (`fuzz/seeds.py`, same names) gives its specified error, and a worker frame's decoding allocation is
//! bounded.
//!
//! - **Classes (DENY):** each class gives the error SEAM-16 §3.12.2-§3.12.3 specify and leaves the session closed.
//!   Every violation is answered with `SESSION_ERROR`, except a bad magic, which closes without reply (header fields
//!   as SEAM-08 §3.3 L197). An undecodable body or an unknown critical extension (INV-EXT-75) is never ignored.
//! - **Valid sequences (PRESERVE):** a golden HELLO opens the session; DENY, a PING in between and three CONTINUEs are
//!   all read as the worker sent them.
//! - **Allocation bound (INV-EXT-76, SEAM-16 0.13):** receiving and reading one worker frame allocates at most
//!   `24 + max_control_body` bytes beyond the session's receive buffer, the design note's "no allocation above the
//!   limit" (OP-4, closed by 0.13). It is asserted for every worst case: an `extensions` flood (refused at its 17th
//!   entry), 16 entries beside a body-filling string, a body-filling `bytes` field, and growing duplicate strings.
//!   The broker reads bodies in place (`rpc::recv`), so each frame should allocate nothing proportional to its body:
//!   that is asserted too, as at most 4 KiB (the fixed per-frame cost of the reply and a 256-byte reason), so a
//!   regression that copies a body fails. A positive control (a 4096-byte `Vec` counts) runs before and after each
//!   count. Under 0.12's prost decoding the flood allocated 19.81 × the limit (#434).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    clippy::indexing_slicing,
    clippy::cast_precision_loss
)] // an integration-test file; SEAM-01 §3.11

use std::cell::RefCell;
use std::io;
use std::path::Path;
use std::rc::Rc;
use std::time::Duration;

use nv_stx_alloc_count::{CountingAlloc, count};
use nv_stx_extension::rpc::frame::{FrameType, HARD_MAX_BODY, HEADER_LEN, decode_header};
use nv_stx_extension::rpc::hello::{BrokerOffer, HelloRefusal};
use nv_stx_extension::rpc::proto as bp;
use nv_stx_extension::rpc::session::{
    BrokerSession, DEFAULT_MAX_CONTROL_BODY, StartFailure, Transport,
};
use nv_stx_extension::sandbox::peer::{ExpectedPeer, PeerCreds};
use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::{BoundedReason, GateOutcome, HookId};

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

const NONCE: [u8; 32] = [0x11; 32];
const DIGEST: [u8; 32] = [0x22; 32];
const PEER: ExpectedPeer = ExpectedPeer {
    pid: 4242,
    uid: 1000,
};
/// The most one received frame may allocate when nothing proportional to its body is allocated: the fixed cost of the
/// broker's own messages around it (an encoded INVOKE or reply frame) and a reason bounded at 256 bytes.
const FIXED_PER_FRAME: u64 = 4096;

// ---- the scripted transport (the fuzz target's, copied: the target and this test are separate crates) ----

#[derive(Default)]
struct Script {
    msgs: Vec<(u8, Vec<u8>)>,
    next: usize,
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
        let n = m.len().min(buf.len());
        buf[..n].copy_from_slice(&m[..n]);
        let creds = match c {
            0 => Some(PeerCreds {
                pid: PEER.pid,
                uid: PEER.uid,
                gid: 0,
            }),
            2 => Some(PeerCreds {
                pid: PEER.pid + 1,
                uid: PEER.uid,
                gid: 0,
            }),
            _ => None,
        };
        s.next = i + 1;
        Ok((n, creds))
    }
    fn set_recv_timeout(&self, _d: Option<Duration>) -> io::Result<()> {
        Ok(())
    }
    fn enable_passcred(&self) -> io::Result<()> {
        Ok(())
    }
}

fn offer() -> BrokerOffer {
    BrokerOffer {
        rpc_min: 1,
        rpc_max: 1,
        known_features: 1, // the golden HELLO requires feature 1
        required_features: 0,
        pinned_digest: DIGEST,
        launched_digest: DIGEST,
        spawn_nonce: NONCE,
        config: Default::default(),
    }
}

fn start(
    msgs: Vec<(u8, Vec<u8>)>,
) -> (Result<BrokerSession<Tx>, StartFailure>, Rc<RefCell<Script>>) {
    let s = Rc::new(RefCell::new(Script {
        msgs,
        ..Script::default()
    }));
    (
        BrokerSession::start(Tx(Rc::clone(&s)), &offer(), Duration::from_secs(5), &PEER),
        s,
    )
}

fn invoke(s: &mut BrokerSession<Tx>) -> Result<GateOutcome, ExtError> {
    s.invoke(
        HookId::from_name("put.admit").unwrap(),
        bp::InvocationContext::default(),
        bp::MetadataInput::default(),
        Duration::from_secs(5),
    )
}

// ---- fixtures and frames ----

fn fixture(rel: &str) -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/rpc/fixtures/ext-worker")
        .join(rel);
    let mut out = Vec::new();
    for line in std::fs::read_to_string(&p).unwrap().lines() {
        if line.starts_with("# ") {
            continue;
        }
        let hex: String = line.split('#').next().unwrap().split_whitespace().collect();
        for i in (0..hex.len()).step_by(2) {
            out.push(u8::from_str_radix(&hex[i..i + 2], 16).unwrap());
        }
    }
    out
}

fn frame(t: u8, stream: u64, body: &[u8], body_len: usize) -> Vec<u8> {
    let mut v = b"NVWK".to_vec();
    v.extend_from_slice(&[1, t, 0, 0]);
    v.extend_from_slice(&stream.to_be_bytes());
    v.extend_from_slice(&u32::try_from(body_len).unwrap().to_be_bytes());
    v.extend_from_slice(&[0; 4]);
    v.extend_from_slice(body);
    v
}

fn f(t: u8, stream: u64, body: &[u8]) -> Vec<u8> {
    frame(t, stream, body, body.len())
}

const H: u8 = 0x01;
const R: u8 = 0x11;
const PING: u8 = 0x30;
const LAUNCH: u8 = 0x03;
const CONT: [u8; 6] = [0x0A, 0x04, 0x0A, 0x02, 0x08, 0x01];
const CRIT: [u8; 10] = [0xA2, 0x06, 0x07, 0x0A, 0x01, 0x78, 0x12, 0x02, 0x08, 0x01];

fn hello() -> Vec<u8> {
    fixture("messages.v1/hello.hex")
}
fn deny() -> Vec<u8> {
    fixture("messages.v1/invoke-result-deny.hex")
}
fn deny_outcome() -> GateOutcome {
    GateOutcome::Deny {
        reason: BoundedReason::new("dataset-id metadata is required"),
        code: None,
    }
}

/// The last frame the broker sent, if it is a SESSION_ERROR.
fn ended_with_session_error(s: &Rc<RefCell<Script>>) -> bool {
    s.borrow().sent.last().is_some_and(|m| {
        decode_header(m, HARD_MAX_BODY).unwrap().frame_type == FrameType::SessionError
    })
}

// ---- classes ----

#[test]
fn ct_ext_19_valid_sequences_are_read_as_sent() {
    // PRESERVE: the golden HELLO opens a session; a DENY is a Deny with its reason
    let (s, _) = start(vec![(0, f(H, 0, &hello())), (0, f(R, 1, &deny()))]);
    let mut s = s.unwrap();
    assert_eq!(invoke(&mut s), Ok(deny_outcome()));
    assert!(!s.is_closed());
    // a PING in between is answered with PONG and the result still read
    let (s, sc) = start(vec![
        (0, f(H, 0, &hello())),
        (0, f(PING, 0, &[])),
        (0, f(R, 1, &deny())),
    ]);
    let mut s = s.unwrap();
    assert_eq!(invoke(&mut s), Ok(deny_outcome()));
    assert!(
        sc.borrow()
            .sent
            .iter()
            .any(|m| { decode_header(m, HARD_MAX_BODY).unwrap().frame_type == FrameType::Pong })
    );
    // three invocations, each answered on its own stream (1, 3, 5)
    let (s, _) = start(vec![
        (0, f(H, 0, &hello())),
        (0, f(R, 1, &CONT)),
        (0, f(R, 3, &CONT)),
        (0, f(R, 5, &CONT)),
    ]);
    let mut s = s.unwrap();
    for _ in 0..3 {
        assert_eq!(invoke(&mut s), Ok(GateOutcome::Continue));
    }
    // and end of file afterwards is a crash, never a pass
    assert_eq!(invoke(&mut s), Err(ExtError::WorkerCrashed));
    assert!(s.is_closed());
    assert_eq!(invoke(&mut s), Err(ExtError::WorkerCrashed));
}

/// A start class: its name, the worker's messages, the specified result, and whether a SESSION_ERROR is sent.
type StartCase = (
    &'static str,
    Vec<(u8, Vec<u8>)>,
    Result<(), StartFailure>,
    bool,
);

#[test]
fn ct_ext_19_start_rejection_classes_give_their_specified_errors() {
    let hello = hello();
    let mut crit_hello = hello.clone();
    crit_hello.extend_from_slice(&CRIT);
    let p = |w: &'static str| Err::<(), _>(StartFailure::Protocol(w));
    let cases: Vec<StartCase> = vec![
        (
            "truncated-message",
            vec![(0, frame(H, 0, &hello[..10], hello.len()))],
            p("message length differs from 24 + body_len"),
            true,
        ),
        (
            "first-frame-not-hello",
            vec![(0, f(R, 1, &deny()))],
            p("first worker frame is not HELLO"),
            true,
        ),
        (
            "hello-on-stream-1",
            vec![(0, f(H, 1, &hello))],
            p("frame on the wrong stream"),
            true,
        ),
        (
            "hello-critical-extension",
            vec![(0, f(H, 0, &crit_hello))],
            p("undecodable HELLO"),
            true,
        ),
        (
            "foreign-sender",
            vec![(2, f(H, 0, &hello))],
            Err(StartFailure::Refused(HelloRefusal::PeerMismatch)),
            true,
        ),
        (
            "no-credentials",
            vec![(3, f(H, 0, &hello))],
            Err(StartFailure::Refused(HelloRefusal::PeerMismatch)),
            true,
        ),
    ];
    for (name, msgs, want, error_sent) in cases {
        let (got, sc) = start(msgs);
        assert_eq!(got.map(|_| ()), want, "{name}");
        assert_eq!(ended_with_session_error(&sc), error_sent, "{name}");
    }
}

#[test]
fn ct_ext_19_header_rejection_classes_close_the_session() {
    // the golden header fixtures as the worker's first message; a body is padded to its declared length
    for (name, want) in [
        ("bad-magic", "bad magic"),
        ("bad-version", "invalid frame header"),
        ("body-too-large", "invalid frame header"),
        ("reserved-nonzero", "invalid frame header"),
        ("short", "invalid frame header"),
        ("undefined-flags", "invalid frame header"),
        ("unknown-type", "invalid frame header"),
        ("end-stream-on-invoke", "invalid frame header"),
        ("valid-invoke", "frame type the worker may not send"),
        ("valid-launch", "frame type the worker may not send"),
    ] {
        let mut m = fixture(&format!("frame-header.v1/{name}.hex"));
        if m.len() >= HEADER_LEN {
            let n = u32::from_be_bytes(m[16..20].try_into().unwrap()) as usize;
            if m.len() - HEADER_LEN < n && n <= DEFAULT_MAX_CONTROL_BODY as usize {
                m.resize(HEADER_LEN + n, 0);
            }
        }
        let (got, sc) = start(vec![(0, m)]);
        assert_eq!(got.map(|_| ()), Err(StartFailure::Protocol(want)), "{name}");
        // a bad magic closes without reply (SEAM-08 §3.3 L197); every other violation is answered
        assert_eq!(ended_with_session_error(&sc), name != "bad-magic", "{name}");
    }
}

#[test]
fn ct_ext_19_invoke_rejection_classes_fail_closed() {
    let mut crit_deny = deny();
    crit_deny.extend_from_slice(&CRIT);
    for (name, after_hello) in [
        (
            "worker-sends-launch",
            f(LAUNCH, 0, &fixture("messages.v1/launch.hex")),
        ),
        ("result-on-wrong-stream", f(R, 3, &deny())),
        ("undecodable-result", f(R, 1, &[0x0A, 0x7F, 0x08])),
        ("result-critical-extension", f(R, 1, &crit_deny)),
    ] {
        let (s, sc) = start(vec![(0, f(H, 0, &hello())), (0, after_hello)]);
        let mut s = s.unwrap();
        // DENY: never a pass, and the session is over
        assert_eq!(invoke(&mut s), Err(ExtError::WorkerCrashed), "{name}");
        assert!(s.is_closed(), "{name}");
        assert!(ended_with_session_error(&sc), "{name}");
        assert_eq!(invoke(&mut s), Err(ExtError::WorkerCrashed), "{name}");
    }
}

// ---- allocation ----

/// The counter is live in this binary.
fn control() {
    let (v, s) = count(|| vec![0u8; 4096]);
    assert!(s.allocs >= 1 && s.bytes >= 4096, "counter not live: {s:?}");
    drop(v);
}

/// Appends as many distinct `extensions` entries (tag 100, value omitted) as fit in `max_control_body`: 1-byte keys
/// first (6 wire bytes each), then 2-byte keys (7). Every key is ASCII, so valid UTF-8.
fn flood(mut body: Vec<u8>) -> (Vec<u8>, usize) {
    let max = DEFAULT_MAX_CONTROL_BODY as usize;
    let keys = (0u8..0x80)
        .map(|a| vec![a])
        .chain((0u8..0x80).flat_map(|a| (0u8..0x80).map(move |b| vec![a, b])));
    let mut n = 0;
    for k in keys {
        let entry_len = 2 + k.len();
        if body.len() + 3 + entry_len > max {
            break;
        }
        body.extend_from_slice(&[0xA2, 0x06, u8::try_from(entry_len).unwrap(), 0x0A]);
        body.push(u8::try_from(k.len()).unwrap());
        body.extend_from_slice(&k);
        n += 1;
    }
    (body, n)
}

fn limit() -> u64 {
    (HEADER_LEN + DEFAULT_MAX_CONTROL_BODY as usize) as u64
}

/// A length-delimited field: `key`, the varint length, `data`.
fn ld(key: u8, data: &[u8]) -> Vec<u8> {
    let mut v = vec![key];
    let mut n = data.len();
    while n >= 0x80 {
        v.push(u8::try_from(n & 0x7F).unwrap() | 0x80);
        n >>= 7;
    }
    v.push(u8::try_from(n).unwrap());
    v.extend_from_slice(data);
    v
}

/// `n` distinct 1-byte-key `extensions` entries (6 wire bytes each, value omitted).
fn entries(n: u8) -> Vec<u8> {
    (0..n)
        .flat_map(|k| [0xA2, 0x06, 0x03, 0x0A, 0x01, b'a' + k])
        .collect()
}

/// `prefix ++ ld(key, filler)`, the filler as long as fits in `max_control_body`.
fn fill(prefix: &[u8], key: u8, byte: u8) -> Vec<u8> {
    let max = DEFAULT_MAX_CONTROL_BODY as usize;
    let mut len = max - prefix.len() - 4; // 1 key byte + 3 length bytes cover every length here
    loop {
        let mut b = prefix.to_vec();
        b.extend_from_slice(&ld(key, &vec![byte; len]));
        if b.len() <= max {
            return b;
        }
        len -= 1;
    }
}

/// Bytes the session allocated for one `start` (the receive buffer, LAUNCH, the HELLO, the reply). The scripted
/// worker message is built before counting: it is the test's allocation, not the broker's.
fn start_alloc(body: &[u8]) -> (bool, u64) {
    let msgs = vec![(0, f(H, 0, body))];
    control();
    let (r, s) = count(move || start(msgs));
    control();
    (r.0.is_ok(), s.bytes)
}

#[test]
fn ct_ext_19_a_worker_frame_allocates_a_bounded_amount() {
    let max = DEFAULT_MAX_CONTROL_BODY as usize;
    let (ok, base) = start_alloc(&hello());
    assert!(ok);
    println!(
        "start, golden HELLO: {base} bytes (the receive buffer is {} of them)",
        HEADER_LEN + max + 1
    );

    // HELLO worst cases, each against the golden HELLO's start: the extra a worse frame allocates
    let mut growing = Vec::new(); // duplicate sdk_version strings of growing length (8, 32, 72, ... bytes)
    for len in (1..).map(|i: usize| i * i * 8) {
        let field = ld(0x0A, &vec![b'v'; len]);
        if growing.len() + field.len() > max {
            break;
        }
        growing.extend_from_slice(&field);
    }
    let hellos: [(&str, Vec<u8>, bool); 4] = [
        ("an extensions flood", flood(hello()).0, false),
        (
            "16 entries beside a body-filling string",
            fill(&[hello(), entries(16)].concat(), 0x0A, b's'),
            true,
        ),
        (
            "a body-filling bytes field",
            fill(&hello(), 0x22, 0x22),
            false,
        ),
        (
            "growing duplicate strings",
            [hello(), growing].concat(),
            true,
        ),
    ];
    for (name, body, accepted) in hellos {
        assert!(body.len() <= max, "{name}");
        let (ok, bytes) = start_alloc(&body);
        assert_eq!(ok, accepted, "{name}");
        let extra = bytes.saturating_sub(base);
        println!(
            "start, HELLO with {name} ({} bytes): {bytes} bytes, {extra} more than the golden HELLO",
            body.len()
        );
        // SEAM-16 INV-EXT-76: at most the limit, and nothing proportional to the body
        assert!(extra <= limit(), "{name}: {extra} > {}", limit());
        assert!(
            extra <= FIXED_PER_FRAME,
            "{name}: {extra} bytes: a body was copied or decoded"
        );
    }

    // INVOKE_RESULT worst cases: the frame is read during `invoke`, with the receive buffer already allocated
    let reason_filled = {
        // outcome { decision { kind: DENY, reason: <as long as fits> } } beside 16 entries
        let mut len = max - 16 * 6 - 12;
        loop {
            let d = [vec![0x08, 0x02], ld(0x12, &vec![b'r'; len])].concat();
            let b = [ld(0x0A, &ld(0x0A, &d)), entries(16)].concat();
            if b.len() <= max {
                break b;
            }
            len -= 1;
        }
    };
    let results: [(&str, Vec<u8>, bool); 2] = [
        ("an extensions flood", flood(deny()).0, false),
        (
            "16 entries beside a body-filling reason",
            reason_filled,
            true,
        ),
    ];
    for (name, body, accepted) in results {
        assert!(body.len() <= max, "{name}");
        let (r, _) = start(vec![(0, f(H, 0, &hello())), (0, f(R, 1, &body))]);
        let mut sess = r.unwrap();
        control();
        let (out, s) = count(|| invoke(&mut sess));
        control();
        assert_eq!(
            matches!(out, Ok(GateOutcome::Deny { .. })),
            accepted,
            "{name}: {out:?}"
        );
        println!(
            "invoke, INVOKE_RESULT with {name} ({} bytes): {} bytes",
            body.len(),
            s.bytes
        );
        assert!(s.bytes <= limit(), "{name}: {s:?} > {}", limit());
        assert!(
            s.bytes <= FIXED_PER_FRAME,
            "{name}: {s:?}: a body was copied or decoded"
        );
    }
}
