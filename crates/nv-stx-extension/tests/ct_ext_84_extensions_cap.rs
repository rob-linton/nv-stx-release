//! CT-EXT-84 (SEAM-16 0.13 §3.12.2, INV-EXT-76; the design note's OP-4): a worker message carries at most 16
//! `extensions` entries, and the broker reads worker bodies without allocating.
//!
//! - **DENY:** a HELLO, an INVOKE_RESULT or a PING with 17 entries is refused as a protocol violation (SESSION_ERROR,
//!   session closed). Duplicate keys count, because the cap is on wire entries. The reader allocates nothing for it:
//!   the flood is refused before prost, or anything else, allocates.
//! - **PRESERVE:** the same messages with exactly 16 entries are read: the session opens, the DENY comes back with its
//!   reason, the PING is answered.
//! - **INV-EXT-75 within the cap:** one critical entry among 16 is still refused.
//! - **The reader is prost:** a table of crafted bodies covers every decoding rule the reader copies, comparing it
//!   field by field with `prost::Message::decode`: duplicate fields, a merged nested message, a replaced oneof, groups,
//!   the recursion limit, wrong wire types, field 0, invalid UTF-8, a map entry's missing key or value, last-wins
//!   duplicate keys, and prost's map read with any wire type. The fuzz target `ext-worker-session` (oracle O5) runs
//!   the same comparison on fuzzed bodies.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // an integration-test file; SEAM-01 §3.11

use std::cell::RefCell;
use std::io;
use std::rc::Rc;
use std::time::Duration;

use nv_stx_alloc_count::{CountingAlloc, count};
use nv_stx_extension::rpc::frame::{FrameType, HARD_MAX_BODY, decode_header};
use nv_stx_extension::rpc::hello::BrokerOffer;
use nv_stx_extension::rpc::proto::{self as bp, has_unknown_critical};
use nv_stx_extension::rpc::recv::{self, MAX_WORKER_EXTENSIONS, ReadError};
use nv_stx_extension::rpc::session::{BrokerSession, StartFailure, Transport};
use nv_stx_extension::sandbox::peer::{ExpectedPeer, PeerCreds};
use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::{BoundedReason, GateOutcome, HookId};
use prost::Message;

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

const PEER: ExpectedPeer = ExpectedPeer {
    pid: 4242,
    uid: 1000,
};

// ---- a scripted transport: worker messages in order, every one from the expected peer ----

#[derive(Default)]
struct Script {
    msgs: Vec<Vec<u8>>,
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
        let Some(m) = s.msgs.get(i) else {
            return Ok((0, None));
        };
        let n = m.len().min(buf.len());
        buf[..n].copy_from_slice(&m[..n]);
        s.next = i + 1;
        Ok((
            n,
            Some(PeerCreds {
                pid: PEER.pid,
                uid: PEER.uid,
                gid: 0,
            }),
        ))
    }
    fn set_recv_timeout(&self, _d: Option<Duration>) -> io::Result<()> {
        Ok(())
    }
    fn enable_passcred(&self) -> io::Result<()> {
        Ok(())
    }
}

fn start(msgs: Vec<Vec<u8>>) -> (Result<BrokerSession<Tx>, StartFailure>, Rc<RefCell<Script>>) {
    let s = Rc::new(RefCell::new(Script {
        msgs,
        ..Script::default()
    }));
    let offer = BrokerOffer {
        rpc_min: 1,
        rpc_max: 1,
        known_features: 0,
        required_features: 0,
        pinned_digest: [0x22; 32],
        launched_digest: [0x22; 32],
        spawn_nonce: [0x11; 32],
        config: Default::default(),
    };
    (
        BrokerSession::start(Tx(Rc::clone(&s)), &offer, Duration::from_secs(5), &PEER),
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

fn frame(t: FrameType, stream: u64, body: &[u8]) -> Vec<u8> {
    let mut v = b"NVWK".to_vec();
    v.extend_from_slice(&[1, t as u8, 0, 0]);
    v.extend_from_slice(&stream.to_be_bytes());
    v.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes());
    v.extend_from_slice(&[0; 4]);
    v.extend_from_slice(body);
    v
}

fn sent_types(s: &Rc<RefCell<Script>>) -> Vec<FrameType> {
    s.borrow()
        .sent
        .iter()
        .map(|m| decode_header(m, HARD_MAX_BODY).unwrap().frame_type)
        .collect()
}

// ---- bodies ----

/// `n` entries, keys "a", "b", ... (or all "a" when `same_key`), the `critical`-th one (if any) critical.
fn ext(n: usize, same_key: bool, critical: Option<usize>) -> BTreeLike {
    BTreeLike {
        n,
        same_key,
        critical,
    }
}

struct BTreeLike {
    n: usize,
    same_key: bool,
    critical: Option<usize>,
}

impl BTreeLike {
    fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for i in 0..self.n {
            let key = if self.same_key {
                b'a'
            } else {
                b'a' + u8::try_from(i).unwrap()
            };
            let mut entry = vec![0x0A, 0x01, key];
            if self.critical == Some(i) {
                entry.extend_from_slice(&[0x12, 0x02, 0x08, 0x01]); // value: Extension { critical: true }
            }
            out.extend_from_slice(&[0xA2, 0x06, u8::try_from(entry.len()).unwrap()]);
            out.extend_from_slice(&entry);
        }
        out
    }
}

fn hello(e: &BTreeLike) -> Vec<u8> {
    let mut m = bp::Hello {
        sdk_version: "0.1.0".into(),
        rpc_min: 1,
        rpc_max: 1,
        release_digest: vec![0x22; 32],
        entry: "dataset".into(),
        spawn_nonce: vec![0x11; 32],
        ..Default::default()
    }
    .encode_to_vec();
    m.extend_from_slice(&e.bytes());
    m
}

fn deny(e: &BTreeLike) -> Vec<u8> {
    let mut m = bp::InvokeResult {
        outcome: Some(bp::HookResult {
            result: Some(bp::hook_result::Result::Decision(bp::Decision {
                kind: bp::decision::Kind::Deny as i32,
                reason: "dataset-id metadata is required".into(),
                code: String::new(),
            })),
        }),
        extensions: Default::default(),
    }
    .encode_to_vec();
    m.extend_from_slice(&e.bytes());
    m
}

fn ping(e: &BTreeLike) -> Vec<u8> {
    let mut m = bp::Ping {
        nonce: 7,
        extensions: Default::default(),
    }
    .encode_to_vec();
    m.extend_from_slice(&e.bytes());
    m
}

const CAP: usize = MAX_WORKER_EXTENSIONS;

// ---- DENY and PRESERVE through the session ----

#[test]
fn ct_ext_84_a_worker_message_over_the_cap_is_refused() {
    // HELLO
    let (r, sc) = start(vec![frame(
        FrameType::Hello,
        0,
        &hello(&ext(CAP + 1, false, None)),
    )]);
    assert_eq!(
        r.map(|_| ()),
        Err(StartFailure::Protocol("too many extensions"))
    );
    assert_eq!(sent_types(&sc).last(), Some(&FrameType::SessionError));
    // duplicates count: 17 entries for one key
    let (r, _) = start(vec![frame(
        FrameType::Hello,
        0,
        &hello(&ext(CAP + 1, true, None)),
    )]);
    assert_eq!(
        r.map(|_| ()),
        Err(StartFailure::Protocol("too many extensions"))
    );
    // INVOKE_RESULT and PING during an invocation
    for (name, msg) in [
        (
            "INVOKE_RESULT",
            frame(
                FrameType::InvokeResult,
                1,
                &deny(&ext(CAP + 1, false, None)),
            ),
        ),
        (
            "PING",
            frame(FrameType::Ping, 0, &ping(&ext(CAP + 1, false, None))),
        ),
    ] {
        let (r, sc) = start(vec![
            frame(FrameType::Hello, 0, &hello(&ext(0, false, None))),
            msg,
        ]);
        let mut s = r.unwrap();
        assert_eq!(invoke(&mut s), Err(ExtError::WorkerCrashed), "{name}");
        assert!(s.is_closed(), "{name}");
        assert_eq!(
            sent_types(&sc).last(),
            Some(&FrameType::SessionError),
            "{name}"
        );
    }
}

#[test]
fn ct_ext_84_paired_positive_a_message_at_the_cap_is_read() {
    let (r, sc) = start(vec![
        frame(FrameType::Hello, 0, &hello(&ext(CAP, false, None))),
        frame(FrameType::Ping, 0, &ping(&ext(CAP, false, None))),
        frame(FrameType::InvokeResult, 1, &deny(&ext(CAP, false, None))),
    ]);
    let mut s = r.expect("a HELLO with 16 entries opens the session");
    assert_eq!(
        invoke(&mut s),
        Ok(GateOutcome::Deny {
            reason: BoundedReason::new("dataset-id metadata is required"),
            code: None
        })
    );
    assert!(!s.is_closed());
    // the PING was answered with its nonce
    let pong = sc
        .borrow()
        .sent
        .iter()
        .find(|m| decode_header(m, HARD_MAX_BODY).unwrap().frame_type == FrameType::Pong)
        .cloned()
        .expect("a PONG");
    assert_eq!(bp::Ping::decode(&pong[24..]).unwrap().nonce, 7);
}

#[test]
fn ct_ext_84_a_critical_entry_within_the_cap_is_still_refused() {
    // INV-EXT-75 still holds under the cap: the 9th of 16 entries is critical
    let (r, _) = start(vec![frame(
        FrameType::Hello,
        0,
        &hello(&ext(CAP, false, Some(8))),
    )]);
    assert_eq!(
        r.map(|_| ()),
        Err(StartFailure::Protocol("undecodable HELLO"))
    );
    let (r, _) = start(vec![
        frame(FrameType::Hello, 0, &hello(&ext(0, false, None))),
        frame(
            FrameType::InvokeResult,
            1,
            &deny(&ext(CAP, false, Some(15))),
        ),
    ]);
    let mut s = r.unwrap();
    assert_eq!(invoke(&mut s), Err(ExtError::WorkerCrashed));
    assert!(s.is_closed());
}

/// WP-D2-02 slice 3: a `HOST_CALL` is a worker message like the others. DENY: 17 entries are refused by the reader and,
/// during an invocation, as a protocol violation. PRESERVE: 16 entries are read, and the call is answered (here
/// `EXT_CAPABILITY_DENIED`, the default empty host policy) while the invocation goes on to its result.
#[test]
fn ct_ext_84_a_host_call_over_the_cap_is_refused() {
    let call = |e: &BTreeLike| {
        let mut m = bp::HostCall {
            invocation_id: vec![1, 2, 3, 4],
            method: 0x000B,
            args: Vec::new(),
            extensions: Default::default(),
        }
        .encode_to_vec();
        m.extend_from_slice(&e.bytes());
        m
    };
    assert_eq!(
        recv::read_host_call(&call(&ext(CAP + 1, false, None))),
        Err(ReadError::TooManyExtensions)
    );
    assert_eq!(
        recv::read_host_call(&call(&ext(CAP + 1, true, None))),
        Err(ReadError::TooManyExtensions)
    );
    let at_cap = call(&ext(CAP, false, None));
    let v = recv::read_host_call(&at_cap).unwrap();
    assert_eq!(
        (v.invocation_id, v.method, v.unknown_critical),
        (&[1u8, 2, 3, 4][..], 0x000B, false)
    );
    let ctx = || bp::InvocationContext {
        invocation_id: vec![1, 2, 3, 4],
        ..Default::default()
    };
    let md = HookId::from_name("put.admit").unwrap();
    // DENY through the session
    let (r, sc) = start(vec![
        frame(FrameType::Hello, 0, &hello(&ext(0, false, None))),
        frame(FrameType::HostCall, 2, &call(&ext(CAP + 1, false, None))),
    ]);
    let mut s = r.unwrap();
    let got = s.invoke(
        md,
        ctx(),
        bp::MetadataInput::default(),
        Duration::from_secs(5),
    );
    assert_eq!(got, Err(ExtError::WorkerCrashed));
    assert!(s.is_closed());
    assert_eq!(sent_types(&sc).last(), Some(&FrameType::SessionError));
    // PRESERVE: at the cap the call is answered and the invocation's DENY still arrives
    let (r, sc) = start(vec![
        frame(FrameType::Hello, 0, &hello(&ext(0, false, None))),
        frame(FrameType::HostCall, 2, &at_cap),
        frame(FrameType::InvokeResult, 1, &deny(&ext(0, false, None))),
    ]);
    let mut s = r.unwrap();
    let got = s.invoke(
        md,
        ctx(),
        bp::MetadataInput::default(),
        Duration::from_secs(5),
    );
    assert_eq!(
        got,
        Ok(GateOutcome::Deny {
            reason: BoundedReason::new("dataset-id metadata is required"),
            code: None
        })
    );
    assert!(sent_types(&sc).contains(&FrameType::HostResult));
}

#[test]
fn ct_ext_84_the_reader_allocates_nothing() {
    // a positive control first: the counter is live in this binary
    let (v, s) = count(|| vec![0u8; 4096]);
    assert!(s.allocs >= 1 && s.bytes >= 4096, "{s:?}");
    drop(v);
    let flood: Vec<u8> = (0..9000u16)
        .flat_map(|i| {
            [
                0xA2,
                0x06,
                0x04,
                0x0A,
                0x02,
                (i >> 7) as u8 & 0x7F,
                i as u8 & 0x7F,
            ]
        })
        .collect();
    let at_cap = hello(&ext(CAP, false, None));
    let bodies: [(&str, Vec<u8>); 4] = [
        (
            "a 9 000-entry flood",
            [hello(&ext(0, false, None)), flood].concat(),
        ),
        ("16 entries", at_cap),
        (
            "a 60 KiB bytes field",
            [vec![0x22, 0x80, 0xE0, 0x03], vec![0u8; 61440]].concat(),
        ),
        ("a result at the cap", deny(&ext(CAP, false, None))),
    ];
    for (name, b) in &bodies {
        let (h, s1) = count(|| recv::read_hello(b).map(|_| ()));
        let (r, s2) = count(|| recv::read_invoke_result(b).map(|_| ()));
        assert_eq!(
            (s1.allocs, s1.reallocs, s1.bytes),
            (0, 0, 0),
            "{name}: read_hello {h:?}"
        );
        assert_eq!(
            (s2.allocs, s2.reallocs, s2.bytes),
            (0, 0, 0),
            "{name}: read_invoke_result {r:?}"
        );
    }
    // and the flood is refused at its 17th entry
    assert_eq!(
        recv::read_hello(&bodies[0].1).map(|_| ()),
        Err(ReadError::TooManyExtensions)
    );
}

// ---- the reader is prost ----

/// The reader and prost on one HELLO body: both refuse, or both read the same fields and critical flag.
fn same_as_prost_hello(name: &str, b: &[u8]) {
    let p = bp::Hello::decode(b);
    let r = recv::read_hello(b);
    match (&p, &r) {
        (Err(_), Err(ReadError::Malformed)) => {}
        (Ok(m), Ok(v)) => {
            assert_eq!(
                (
                    v.sdk_version,
                    v.rpc_min,
                    v.rpc_max,
                    v.entry,
                    v.features,
                    v.features_required
                ),
                (
                    m.sdk_version.as_str(),
                    m.rpc_min,
                    m.rpc_max,
                    m.entry.as_str(),
                    m.features,
                    m.features_required
                ),
                "{name}"
            );
            assert_eq!(
                (v.release_digest, v.spawn_nonce),
                (&m.release_digest[..], &m.spawn_nonce[..]),
                "{name}"
            );
            assert_eq!(
                v.unknown_critical,
                has_unknown_critical(&m.extensions),
                "{name}"
            );
        }
        _ => panic!("{name}: prost {p:?}, reader {r:?}"),
    }
}

fn same_as_prost_result(name: &str, b: &[u8]) {
    let p = bp::InvokeResult::decode(b);
    let r = recv::read_invoke_result(b);
    match (&p, &r) {
        (Err(_), Err(ReadError::Malformed)) => {}
        (Ok(m), Ok(v)) => {
            assert_eq!(
                v.unknown_critical,
                has_unknown_critical(&m.extensions),
                "{name}"
            );
            use bp::hook_result::Result as R;
            match (
                m.outcome.clone().map(|o| o.result),
                v.outcome.map(|o| o.result),
            ) {
                (None, None)
                | (Some(None), Some(None))
                | (Some(Some(R::Ack(_))), Some(Some(recv::ResultView::Ack))) => {}
                (Some(Some(R::Decision(d))), Some(Some(recv::ResultView::Decision(x)))) => {
                    assert_eq!((d.kind, d.reason.as_str()), (x.kind, x.reason), "{name}");
                }
                (Some(Some(R::Prepublish(p))), Some(Some(recv::ResultView::PrePublish(x)))) => {
                    assert_eq!(p.metadata.len(), x.entries, "{name}");
                    let want: Vec<_> = p
                        .metadata
                        .iter()
                        .map(|m| (m.name.as_str(), m.value.as_str()))
                        .collect();
                    assert_eq!(x.kept(), want.as_slice(), "{name}");
                }
                (
                    Some(Some(R::ConfigCallback(c))),
                    Some(Some(recv::ResultView::ConfigCallback(x))),
                ) => {
                    assert_eq!(c.options.len(), x.options, "{name}");
                    assert_eq!(
                        (c.next_cursor.as_str(), c.options_revision),
                        (x.next_cursor, x.options_revision),
                        "{name}"
                    );
                    assert_eq!(
                        (c.field_errors.len(), c.verdict),
                        (x.field_errors, x.verdict),
                        "{name}"
                    );
                    // WP-D2-02 task 3: the in-place walk of the findings is prost's list, in order
                    let mut walked = Vec::new();
                    recv::read_config_field_errors(b, |e| {
                        walked.push((e.field_id, e.code, e.message))
                    })
                    .unwrap();
                    let want: Vec<_> = c
                        .field_errors
                        .iter()
                        .map(|e| (e.field_id.as_str(), e.code.as_str(), e.message.as_str()))
                        .collect();
                    assert_eq!(walked, want, "{name}");
                }
                (Some(Some(R::Error(e))), Some(Some(recv::ResultView::Error(x)))) => {
                    assert_eq!(
                        (e.code.as_str(), e.detail.as_str()),
                        (x.code, x.detail),
                        "{name}"
                    );
                }
                (a, b) => panic!("{name}: prost {a:?}, reader {b:?}"),
            }
        }
        _ => panic!("{name}: prost {p:?}, reader {r:?}"),
    }
}

#[test]
fn ct_ext_84_the_reader_reads_as_prost_does() {
    let base = hello(&ext(0, false, None));
    let hellos: Vec<(&str, Vec<u8>)> = vec![
        ("golden-shaped", base.clone()),
        (
            "duplicate string: last wins",
            [base.clone(), vec![0x0A, 0x01, b'x']].concat(),
        ),
        (
            "duplicate uint32: last wins",
            [base.clone(), vec![0x10, 0x05]].concat(),
        ),
        (
            "uint32 keeps the low 32 bits",
            [base.clone(), vec![0x10, 0x81, 0x80, 0x80, 0x80, 0x10]].concat(),
        ),
        (
            "unknown varint field skipped",
            [base.clone(), vec![0x48, 0x01]].concat(),
        ),
        (
            "unknown fixed64 and fixed32 skipped",
            [
                base.clone(),
                vec![0x49, 1, 2, 3, 4, 5, 6, 7, 8, 0x4D, 1, 2, 3, 4],
            ]
            .concat(),
        ),
        (
            "unknown group skipped",
            [base.clone(), vec![0x4B, 0x08, 0x01, 0x4C]].concat(),
        ),
        (
            "group closed by another tag",
            [base.clone(), vec![0x4B, 0x08, 0x01, 0x54]].concat(),
        ),
        ("end group alone", [base.clone(), vec![0x4C]].concat()),
        ("field number 0", [base.clone(), vec![0x00, 0x01]].concat()),
        ("wire type 6", [base.clone(), vec![0x4E]].concat()),
        (
            "known field, wrong wire type",
            [base.clone(), vec![0x08, 0x01]].concat(),
        ),
        (
            "string not UTF-8",
            [base.clone(), vec![0x0A, 0x01, 0xFF]].concat(),
        ),
        (
            "length past the end",
            [base.clone(), vec![0x0A, 0x05, b'a']].concat(),
        ),
        (
            "11-byte varint",
            [
                base.clone(),
                vec![
                    0x48, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01,
                ],
            ]
            .concat(),
        ),
        (
            "10th varint byte too large",
            [
                base.clone(),
                vec![
                    0x48, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02,
                ],
            ]
            .concat(),
        ),
        (
            "10th varint byte 1",
            [
                base.clone(),
                vec![
                    0x48, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01,
                ],
            ]
            .concat(),
        ),
        (
            "key above u32",
            [base.clone(), vec![0x80, 0x80, 0x80, 0x80, 0x10, 0x01]].concat(),
        ),
        (
            "map entry, no key",
            [base.clone(), vec![0xA2, 0x06, 0x00]].concat(),
        ),
        (
            "map entry, critical, no key",
            [base.clone(), vec![0xA2, 0x06, 0x04, 0x12, 0x02, 0x08, 0x01]].concat(),
        ),
        (
            "map key not UTF-8",
            [base.clone(), vec![0xA2, 0x06, 0x03, 0x0A, 0x01, 0xFF]].concat(),
        ),
        (
            "duplicate key: critical, then not",
            [
                base.clone(),
                ext(1, false, Some(0)).bytes(),
                ext(1, false, None).bytes(),
            ]
            .concat(),
        ),
        (
            "duplicate key: not, then critical",
            [
                base.clone(),
                ext(1, false, None).bytes(),
                ext(1, false, Some(0)).bytes(),
            ]
            .concat(),
        ),
        (
            "value merged: critical, then a second value without it",
            [
                base.clone(),
                vec![
                    0xA2, 0x06, 0x09, 0x0A, 0x01, b'k', 0x12, 0x02, 0x08, 0x01, 0x12, 0x00,
                ],
            ]
            .concat(),
        ),
        (
            "value: critical set then cleared",
            [
                base.clone(),
                vec![
                    0xA2, 0x06, 0x09, 0x0A, 0x01, b'k', 0x12, 0x04, 0x08, 0x01, 0x08, 0x00,
                ],
            ]
            .concat(),
        ),
        (
            "map field with wire type 0 (prost reads a length)",
            [base.clone(), vec![0xA0, 0x06, 0x03, 0x0A, 0x01, b'z']].concat(),
        ),
        (
            "map entry with an unknown field",
            [
                base.clone(),
                vec![0xA2, 0x06, 0x05, 0x0A, 0x01, b'k', 0x18, 0x01],
            ]
            .concat(),
        ),
        (
            "map value, wrong wire type",
            [
                base.clone(),
                vec![0xA2, 0x06, 0x05, 0x0A, 0x01, b'k', 0x10, 0x01],
            ]
            .concat(),
        ),
        ("16 entries", hello(&ext(16, false, None))),
    ];
    // nested groups 120 deep pass prost's recursion limit (100) and must be refused by both
    let groups = |depth: usize| {
        let mut b = base.clone();
        b.extend(std::iter::repeat_n(0x4B, depth));
        b.extend(std::iter::repeat_n(0x4C, depth));
        b
    };
    let (deep, shallow) = (groups(120), groups(50));
    for (name, b) in hellos
        .iter()
        .chain([("groups 120 deep", deep), ("groups 50 deep", shallow)].iter())
    {
        same_as_prost_hello(name, b);
    }

    let d = |kind: u8, reason: &[u8]| {
        [
            vec![0x08, kind, 0x12, u8::try_from(reason.len()).unwrap()],
            reason.to_vec(),
        ]
        .concat()
    };
    let outcome = |inner: Vec<u8>| [vec![0x0A, u8::try_from(inner.len()).unwrap()], inner].concat();
    let decision = |body: Vec<u8>| [vec![0x0A, u8::try_from(body.len()).unwrap()], body].concat();
    let error = |body: Vec<u8>| [vec![0x7A, u8::try_from(body.len()).unwrap()], body].concat();
    // HookResult field 3 (WP-D2-02 slice 1) and one MetadataProposal entry inside it
    let prepublish = |body: Vec<u8>| [vec![0x1A, u8::try_from(body.len()).unwrap()], body].concat();
    let entry = |name: &[u8], value: &[u8]| {
        let body = [
            vec![0x0A, u8::try_from(name.len()).unwrap()],
            name.to_vec(),
            vec![0x12, u8::try_from(value.len()).unwrap()],
            value.to_vec(),
        ]
        .concat();
        [vec![0x0A, u8::try_from(body.len()).unwrap()], body].concat()
    };
    // HookResult field 6 (WP-D2-02 task 3) and one config.validate FieldError (field 1) inside it
    let callback = |body: Vec<u8>| [vec![0x32, u8::try_from(body.len()).unwrap()], body].concat();
    let finding = |field: &[u8], code: &[u8], message: &[u8]| {
        let body = [
            vec![0x0A, u8::try_from(field.len()).unwrap()],
            field.to_vec(),
            vec![0x12, u8::try_from(code.len()).unwrap()],
            code.to_vec(),
            vec![0x1A, u8::try_from(message.len()).unwrap()],
            message.to_vec(),
        ]
        .concat();
        [vec![0x0A, u8::try_from(body.len()).unwrap()], body].concat()
    };
    let results: Vec<(&str, Vec<u8>)> = vec![
        ("verdict valid", outcome(callback(vec![0x10, 0x01]))),
        (
            "verdict invalid with a finding",
            outcome(callback(
                [finding(b"f", b"C", b"m"), vec![0x10, 0x02]].concat(),
            )),
        ),
        (
            "verdict: last wins",
            outcome(callback(vec![0x10, 0x01, 0x10, 0x02])),
        ),
        (
            "verdict keeps the low 32 bits",
            outcome(callback(vec![0x10, 0xFF, 0xFF, 0xFF, 0xFF, 0x0F])),
        ),
        (
            "findings merged across two responses",
            outcome(
                [
                    callback(finding(b"a", b"A", b"1")),
                    callback([finding(b"b", b"B", b"2"), vec![0x10, 0x02]].concat()),
                ]
                .concat(),
            ),
        ),
        (
            "response replaced by a decision, then a second response",
            outcome(
                [
                    callback(finding(b"a", b"A", b"1")),
                    decision(d(1, b"c")),
                    callback(finding(b"z", b"Z", b"9")),
                ]
                .concat(),
            ),
        ),
        (
            "finding: last string wins, unknown field skipped",
            outcome(callback({
                let mut f = finding(b"f", b"C", b"m");
                f[1] += 5;
                f.extend([0x0A, 0x01, b'g', 0x20, 0x01]);
                f
            })),
        ),
        (
            "finding not UTF-8",
            outcome(callback(finding(b"f", b"C", &[0xFF]))),
        ),
        (
            "finding, wrong wire type",
            outcome(callback(vec![0x08, 0x01])),
        ),
        (
            "verdict, wrong wire type",
            outcome(callback(vec![0x12, 0x00])),
        ),
        ("prepublish", outcome(prepublish(entry(b"k", b"v")))),
        ("empty prepublish", outcome(prepublish(vec![]))),
        (
            "prepublish merged within one outcome",
            outcome(
                [
                    prepublish(entry(b"a", b"1")),
                    prepublish([entry(b"b", b"2"), entry(b"b", b"3")].concat()),
                ]
                .concat(),
            ),
        ),
        (
            "decision replaced by a prepublish",
            outcome([decision(d(2, b"r")), prepublish(entry(b"k", b"v"))].concat()),
        ),
        (
            "prepublish replaced by a decision",
            outcome([prepublish(entry(b"k", b"v")), decision(d(2, b"r"))].concat()),
        ),
        (
            "unknown field in a proposal",
            outcome(prepublish([entry(b"k", b"v"), vec![0x10, 0x01]].concat())),
        ),
        (
            "proposal value not UTF-8",
            outcome(prepublish(entry(b"k", &[0xFF]))),
        ),
        (
            "proposal, wrong wire type",
            outcome(prepublish(vec![0x08, 0x01])),
        ),
        ("deny", outcome(decision(d(2, b"r")))),
        ("empty", vec![]),
        ("outcome without a result", outcome(vec![])),
        (
            "decision merged across two outcomes",
            [
                outcome(decision(d(2, b"first"))),
                outcome(decision(vec![0x08, 0x01])),
            ]
            .concat(),
        ),
        (
            "decision merged within one outcome",
            outcome([decision(d(2, b"r")), decision(vec![0x12, 0x01, b's'])].concat()),
        ),
        (
            "error replaced by a decision",
            outcome([error(vec![0x12, 0x01, b'e']), decision(d(1, b"c"))].concat()),
        ),
        (
            "decision replaced by an error",
            outcome([decision(d(1, b"c")), error(vec![0x0A, 0x01, b'x'])].concat()),
        ),
        (
            "enum keeps the low 32 bits",
            outcome(decision(vec![0x08, 0xFF, 0xFF, 0xFF, 0xFF, 0x0F])),
        ),
        (
            "unknown field in the decision",
            outcome(decision(vec![0x08, 0x01, 0x18, 0x05])),
        ),
        (
            "decision not UTF-8",
            outcome(decision(vec![0x12, 0x01, 0xFF])),
        ),
        ("outcome, wrong wire type", vec![0x08, 0x01]),
        (
            "decision length past its outcome",
            vec![0x0A, 0x02, 0x0A, 0x05, 0x08, 0x01],
        ),
        (
            "a critical extension",
            [
                outcome(decision(d(1, b"c"))),
                ext(1, false, Some(0)).bytes(),
            ]
            .concat(),
        ),
        ("16 entries", deny(&ext(16, false, None))),
    ];
    for (name, b) in &results {
        same_as_prost_result(name, b);
    }
    // and over the cap, where prost (with no cap) reads what the reader refuses
    let over = deny(&ext(CAP + 1, false, None));
    assert!(bp::InvokeResult::decode(over.as_slice()).is_ok());
    assert_eq!(
        recv::read_invoke_result(&over).map(|_| ()),
        Err(ReadError::TooManyExtensions)
    );
}

/// The args of `host-call-emit-metric.hex` (WP-D2-02 slice 7): the gauge `queue_depth`, -5, kind 2.
const EMIT_METRIC_GOLDEN: [u8; 17] = [
    0x0A, 0x0B, b'q', b'u', b'e', b'u', b'e', b'_', b'd', b'e', b'p', b't', b'h', 0x10, 0x09, 0x18,
    0x02,
];

/// WP-D2-02 slice 7: `EmitMetricArgs` is read in place as prost decodes it, and allocates nothing. The `sint64` value
/// is zigzag-decoded at its edges (0, -1, 1, i64::MIN, i64::MAX), and the reader refuses what prost refuses: a wrong
/// wire type, a name that is not UTF-8, a length past the end. A critical extension is read as prost reads it.
#[test]
fn ct_ext_84_emit_metric_args_read_as_prost_and_allocate_nothing() {
    let zz = |v: i64| -> Vec<u8> {
        let mut n = ((v << 1) ^ (v >> 63)) as u64;
        let mut out = vec![0x10];
        loop {
            let b = (n & 0x7F) as u8;
            n >>= 7;
            if n == 0 {
                out.push(b);
                return out;
            }
            out.push(b | 0x80);
        }
    };
    let mut bodies: Vec<(String, Vec<u8>)> =
        vec![("golden".to_owned(), EMIT_METRIC_GOLDEN.to_vec())];
    for v in [0, -1, 1, i64::MIN, i64::MAX, -5, 3] {
        bodies.push((
            format!("value {v}"),
            [vec![0x0A, 0x01, b'r'], zz(v), vec![0x18, 0x01]].concat(),
        ));
    }
    for (name, b) in [
        (
            "duplicate value: last wins",
            [EMIT_METRIC_GOLDEN.to_vec(), zz(7)].concat(),
        ),
        (
            "kind keeps the low 32 bits",
            [
                EMIT_METRIC_GOLDEN.to_vec(),
                vec![0x18, 0x81, 0x80, 0x80, 0x80, 0x10],
            ]
            .concat(),
        ),
        ("value with a wrong wire type", vec![0x12, 0x00]),
        ("name not UTF-8", vec![0x0A, 0x01, 0xFF]),
        ("length past the end", vec![0x0A, 0x05, b'a']),
        (
            "unknown field skipped",
            [EMIT_METRIC_GOLDEN.to_vec(), vec![0x48, 0x01]].concat(),
        ),
        (
            "a critical extension",
            [EMIT_METRIC_GOLDEN.to_vec(), ext(1, false, Some(0)).bytes()].concat(),
        ),
    ] {
        bodies.push((name.to_owned(), b));
    }
    for (name, b) in &bodies {
        let p = bp::EmitMetricArgs::decode(b.as_slice());
        let (r, s) = count(|| recv::read_emit_metric_args(b));
        assert_eq!((s.allocs, s.reallocs, s.bytes), (0, 0, 0), "{name}");
        match (&p, &r) {
            (Err(_), Err(ReadError::Malformed)) => {}
            (Ok(m), Ok(v)) => {
                assert_eq!(
                    (v.name, v.value, v.kind),
                    (m.name.as_str(), m.value, m.kind),
                    "{name}"
                );
                assert_eq!(
                    v.unknown_critical,
                    has_unknown_critical(&m.extensions),
                    "{name}"
                );
            }
            (p, r) => panic!("{name}: prost {p:?}, reader {r:?}"),
        }
    }
    // the golden and the edges read as their values (an oracle beside prost: the fixture's annotation)
    let g = recv::read_emit_metric_args(&EMIT_METRIC_GOLDEN).unwrap();
    assert_eq!(
        (g.name, g.value, g.kind, g.unknown_critical),
        ("queue_depth", -5, 2, false)
    );
    let min = recv::read_emit_metric_args(&bodies[4].1).unwrap();
    assert_eq!(min.value, i64::MIN, "{}", bodies[4].0);
}
