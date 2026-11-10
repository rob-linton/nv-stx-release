//! CT-EXT-21 (unit half, session layer): broker `BrokerSession` and the SDK worker loop over a real
//! `SOCK_SEQPACKET` socket pair (SEAM-16 0.3 §3.12.1-§3.12.3), with the `rust-multi-hook` template's hooks as the
//! worker. Every refusal is paired with the normal sequence succeeding. The session checks the kernel-attached
//! credentials of every worker message: the in-process worker threads are expected as `this_process()` (this file's
//! test helper; the library has no such constructor since SEAM-16 0.23), and `hello_from_unexpected_peer_is_refused`
//! shows the check refuses another pid.
//!
//! Not proven here: spawn and sandboxing of a real worker, and fd 3 adoption under a supervisor (`sandbox::spawn`
//! tests prove spawn and the per-process credential check; the full worker under every control is slice 4 on the
//! card).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::collections::BTreeMap;
use std::os::unix::net::UnixDatagram;
use std::thread;
use std::time::Duration;

use nv_stx_extension::rpc::callback as cb;
use nv_stx_extension::rpc::hello::{BrokerOffer, HelloRefusal};
use nv_stx_extension::rpc::proto as bp;
use nv_stx_extension::rpc::recv;
use nv_stx_extension::rpc::session::{BrokerSession, HELLO_DEADLINE, StartFailure};
use nv_stx_extension::sandbox::peer::ExpectedPeer;
use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::{BoundedReason, GateOutcome, HookId};
use nv_stx_plugin_sdk::prelude::*;
use nv_stx_plugin_sdk_rt::frame::{FrameHeader, FrameType, decode_header, encode_header};
use nv_stx_plugin_sdk_rt::proto as wp;
use nv_stx_plugin_sdk_rt::session::{self, Exit, SessionFault, WorkerConfig};
use prost::Message;
use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};

/// This process: the in-process worker threads send with the process's own pid and uid.
fn this_process() -> ExpectedPeer {
    ExpectedPeer {
        pid: rustix::process::getpid().as_raw_nonzero().get(),
        uid: rustix::process::getuid().as_raw(),
    }
}

/// The template's worker source, which is also the M0 sample validator.
#[allow(dead_code)] // `plugin!` generates a `main` that this test does not call
#[path = "../../../tools/nv-stx-plugin/templates/rust-multi-hook/src/main.rs"]
mod sample;

/// WP-D2-02 slice 1: a test plugin's `object.pre-publish` gate, written against the public SDK prelude only. It
/// proposes metadata for a candidate that carries `dataset-id`, denies one without it, and exercises the bounds and
/// the author-error path on two marker keys.
#[hook("object.pre-publish")]
fn stamp_schema(c: &CandidateContext) -> Result<PrePublish, Reason> {
    match c.user_metadata("dataset-id") {
        _ if c.key() == "fail" => Err(Reason::new("the author's own error")),
        _ if c.key() == "out-of-bounds" => Ok(PrePublish::metadata([("X-Amz-Meta-K", "v")])),
        Some(ds) if c.bucket() == "b1" && c.size() == 65_536 => Ok(PrePublish::metadata([
            ("schema-version", "3".to_owned()),
            ("dataset", ds.to_owned()),
        ])),
        Some(_) => Ok(PrePublish::indeterminate("unexpected candidate")),
        None => Ok(PrePublish::deny("dataset-id metadata is required")),
    }
}

/// WP-D2-02 task 3: a test plugin's `config.options` callback, written against the public SDK prelude only. It answers
/// `compression` with a page, echoes the query's dependency and search on `echo`, offers one choice more than the page
/// holds on `too-many`, and has no choices for any other field.
#[callback("config.options")]
fn choose(q: &OptionsQuery) -> Result<OptionsPage, Reason> {
    match q.field_id() {
        "compression" => Ok(OptionsPage::new([
            Choice::new("zstd", "Zstandard"),
            Choice::new("lz4", "LZ4").unavailable("not qualified"),
        ])
        .next_cursor("p2")
        .revision(3)),
        "echo" => Ok(OptionsPage::new([Choice::new(
            q.dependency("family").unwrap_or("-"),
            format!(
                "{}|{}",
                q.search().unwrap_or("-"),
                q.cursor().unwrap_or("-")
            ),
        )])),
        "too-many" => Ok(OptionsPage::new(
            (0..=q.page_size()).map(|i| Choice::new(format!("v{i}"), "a value")),
        )),
        _ => Err(Reason::new("no choices for this field")),
    }
}

/// A slow hook for the timeout test.
#[hook("get.admit")]
fn slow_get(_ctx: &MetadataContext) -> Decision {
    thread::sleep(Duration::from_millis(400));
    Decision::Continue
}

const NONCE: [u8; 32] = [0x11; 32];
const DIGEST: [u8; 32] = [0x22; 32];

fn pair() -> (UnixDatagram, UnixDatagram) {
    let (a, b) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    (UnixDatagram::from(a), UnixDatagram::from(b))
}

fn offer() -> BrokerOffer {
    BrokerOffer {
        rpc_min: 1,
        rpc_max: 1,
        known_features: 0,
        required_features: 0,
        pinned_digest: DIGEST,
        launched_digest: DIGEST,
        spawn_nonce: NONCE,
    }
}

fn cfg() -> WorkerConfig {
    WorkerConfig {
        sdk_version: "0.1.0".to_owned(),
        entry: "rust-multi-hook".to_owned(),
        features: 0,
        features_required: 0,
    }
}

fn hook(name: &str) -> HookId {
    HookId::from_name(name).unwrap()
}

fn ctx() -> bp::InvocationContext {
    bp::InvocationContext {
        invocation_id: vec![1, 2, 3, 4],
        hook: 0,
        binding_set_generation: 7,
        deadline_ms: 0,
    }
}

fn md(pairs: &[(&str, &str)]) -> bp::MetadataInput {
    bp::MetadataInput {
        user_metadata: pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect::<BTreeMap<_, _>>(),
        content_type: "text/csv".to_owned(),
    }
}

fn frame(t: FrameType, stream: u64, body: &[u8]) -> Vec<u8> {
    let mut m = encode_header(&FrameHeader {
        frame_type: t,
        flags: 0,
        stream_id: stream,
        body_len: u32::try_from(body.len()).unwrap(),
    })
    .to_vec();
    m.extend_from_slice(body);
    m
}

/// Reads one frame; `None` on end of file.
fn read(s: &UnixDatagram) -> Option<(FrameHeader, Vec<u8>)> {
    let mut buf = vec![0u8; 24 + (1 << 20) + 1];
    let n = s.recv(&mut buf).unwrap();
    if n == 0 {
        return None;
    }
    let h = decode_header(&buf[..n], 1 << 20).unwrap();
    Some((h, buf[24..n].to_vec()))
}

fn expect_session_error(s: &UnixDatagram) {
    let (h, body) = read(s).expect("a SESSION_ERROR before close");
    assert_eq!(h.frame_type, FrameType::SessionError);
    let e = wp::SessionError::decode(body.as_slice()).unwrap();
    assert!(!e.status.is_empty());
}

/// A fake worker that answers LAUNCH with this HELLO and then runs `then`.
fn fake_worker(
    s: UnixDatagram,
    hello: impl FnOnce(&wp::Launch) -> Vec<u8> + Send + 'static,
    then: impl FnOnce(&UnixDatagram) + Send + 'static,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let (h, body) = read(&s).unwrap();
        assert_eq!(h.frame_type, FrameType::Launch);
        let launch = wp::Launch::decode(body.as_slice()).unwrap();
        s.send(&hello(&launch)).unwrap();
        then(&s);
    })
}

/// An accepted fake worker reads `HELLO_ACK` before anything else.
fn consume_ack(s: &UnixDatagram) {
    let (h, _) = read(s).expect("HELLO_ACK");
    assert_eq!(h.frame_type, FrameType::HelloAck);
}

fn good_hello(l: &wp::Launch) -> Vec<u8> {
    let h = wp::Hello {
        sdk_version: "fake".to_owned(),
        rpc_min: 1,
        rpc_max: 1,
        release_digest: l.release_digest.clone(),
        entry: "fake".to_owned(),
        features: 0,
        features_required: 0,
        spawn_nonce: l.spawn_nonce.clone(),
        extensions: Default::default(),
    };
    frame(FrameType::Hello, 0, &h.encode_to_vec())
}

fn result_frame(stream: u64, r: wp::hook_result::Result) -> Vec<u8> {
    let body = wp::InvokeResult {
        outcome: Some(wp::HookResult { result: Some(r) }),
        extensions: Default::default(),
    };
    frame(FrameType::InvokeResult, stream, &body.encode_to_vec())
}

#[test]
fn ct_ext_21_session_end_to_end() {
    let (b, w) = pair();
    let worker = thread::spawn(move || {
        session::run(
            &w,
            &[
                sample::require_dataset_id::ENTRY,
                sample::hide_embargoed::ENTRY,
            ],
            &cfg(),
        )
    });
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    assert_eq!(s.agreed().rpc_version, 1);
    // SEAM-16 INV-EXT-18: the same worker denies the request without dataset-id ...
    assert_eq!(
        s.invoke(hook("put.admit"), ctx(), md(&[]), Duration::from_secs(2)),
        Ok(GateOutcome::Deny {
            reason: BoundedReason::new("dataset-id metadata is required")
        })
    );
    // ... and lets the request with it continue (the paired positive)
    assert_eq!(
        s.invoke(
            hook("put.admit"),
            ctx(),
            md(&[("dataset-id", "ds-42")]),
            Duration::from_secs(2)
        ),
        Ok(GateOutcome::Continue)
    );
    assert_eq!(
        s.invoke(hook("head.admit"), ctx(), md(&[]), Duration::from_secs(2)),
        Ok(GateOutcome::Continue)
    );
    // a hook this worker did not register is a typed error, never success
    assert_eq!(
        s.invoke(hook("list.admit"), ctx(), md(&[]), Duration::from_secs(2)),
        Err(ExtError::HookError)
    );
    s.goaway("test done");
    assert_eq!(worker.join().unwrap(), Ok(Exit::GoAway));
}

#[test]
fn ct_ext_21_launch_nonce_and_digest_mismatch() {
    for (case, want) in [
        ("nonce", HelloRefusal::NonceMismatch),
        ("digest", HelloRefusal::DigestMismatch),
    ] {
        let (b, w) = pair();
        let fake = fake_worker(
            w,
            move |l| {
                let mut h = wp::Hello::decode(&good_hello(l)[24..]).unwrap();
                match case {
                    "nonce" => h.spawn_nonce = vec![0x33; 32],
                    _ => h.release_digest = vec![0x44; 32],
                }
                frame(FrameType::Hello, 0, &h.encode_to_vec())
            },
            expect_session_error,
        );
        let err = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process())
            .err()
            .unwrap();
        assert_eq!(err, StartFailure::Refused(want), "{case}");
        assert_eq!(err.ext_error(), ExtError::WorkerUnauthenticated);
        fake.join().unwrap();
    }
    // paired positive: the echoing fake is accepted
    let (b, w) = pair();
    let fake = fake_worker(w, good_hello, consume_ack);
    assert!(BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).is_ok());
    fake.join().unwrap();
}

#[test]
fn ext_worker_crash_is_fail_closed() {
    let (b, w) = pair();
    let fake = fake_worker(w, good_hello, |s| {
        consume_ack(s);
        // answers the first invocation, then dies on the second
        let (h, _) = read(s).unwrap();
        let d = wp::Decision {
            kind: wp::decision::Kind::Continue as i32,
            reason: String::new(),
        };
        s.send(&result_frame(
            h.stream_id,
            wp::hook_result::Result::Decision(d),
        ))
        .unwrap();
        let _ = read(s).unwrap();
    });
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    assert_eq!(
        s.invoke(hook("put.admit"), ctx(), md(&[]), Duration::from_secs(2)),
        Ok(GateOutcome::Continue)
    );
    // the worker exits mid-invocation: SOCK_SEQPACKET reports end of file, and the gate fails closed
    assert_eq!(
        s.invoke(hook("put.admit"), ctx(), md(&[]), Duration::from_secs(2)),
        Err(ExtError::WorkerCrashed)
    );
    assert!(s.is_closed());
    fake.join().unwrap();
}

#[test]
fn ext_hook_timeout_is_fail_closed() {
    let (b, w) = pair();
    let worker = thread::spawn(move || {
        session::run(
            &w,
            &[sample::require_dataset_id::ENTRY, slow_get::ENTRY],
            &cfg(),
        )
    });
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    // paired positive: a fast hook meets its deadline
    assert_eq!(
        s.invoke(
            hook("put.admit"),
            ctx(),
            md(&[("dataset-id", "x")]),
            Duration::from_secs(2)
        ),
        Ok(GateOutcome::Continue)
    );
    assert_eq!(
        s.invoke(hook("get.admit"), ctx(), md(&[]), Duration::from_millis(50)),
        Err(ExtError::HookTimeout)
    );
    // the late result can never answer a later invocation: the session is closed
    assert!(s.is_closed());
    assert_eq!(
        s.invoke(
            hook("put.admit"),
            ctx(),
            md(&[("dataset-id", "x")]),
            Duration::from_secs(2)
        ),
        Err(ExtError::WorkerCrashed)
    );
    drop(s);
    // the worker finishes its slow handler after the broker is gone: either it sees end of file or its late reply
    // finds the socket closed; it never delivers the result to anyone
    let r = worker.join().unwrap();
    assert!(
        matches!(r, Ok(Exit::PeerClosed) | Err(SessionFault::Io(_))),
        "{r:?}"
    );
}

#[test]
fn unspecified_decision_is_indeterminate() {
    let (b, w) = pair();
    let fake = fake_worker(w, good_hello, |s| {
        use wp::hook_result::Result as R;
        consume_ack(s);
        let replies = [
            R::Decision(wp::Decision {
                kind: 1,
                reason: String::new(),
            }),
            R::Decision(wp::Decision {
                kind: 0,
                reason: "unset".to_owned(),
            }),
            R::Decision(wp::Decision {
                kind: 99,
                reason: "unknown".to_owned(),
            }),
            // a pre-publish proposal answering a metadata gate (WP-D2-02 slice 1)
            R::Prepublish(wp::PrePublish {
                metadata: vec![wp::MetadataProposal {
                    name: "k".to_owned(),
                    value: "v".to_owned(),
                }],
            }),
            R::Error(wp::WorkerError {
                code: String::new(),
                detail: "boom".to_owned(),
            }),
        ];
        for r in replies {
            let (h, _) = read(s).unwrap();
            s.send(&result_frame(h.stream_id, r)).unwrap();
        }
        // an empty result
        let (h, _) = read(s).unwrap();
        let empty = wp::InvokeResult::default();
        s.send(&frame(
            FrameType::InvokeResult,
            h.stream_id,
            &empty.encode_to_vec(),
        ))
        .unwrap();
    });
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    let mut go = || s.invoke(hook("put.admit"), ctx(), md(&[]), Duration::from_secs(2));
    assert_eq!(
        go(),
        Ok(GateOutcome::Continue),
        "CONTINUE is the paired positive"
    );
    assert_eq!(
        go(),
        Ok(GateOutcome::Indeterminate {
            reason: BoundedReason::new("unset")
        })
    );
    assert_eq!(
        go(),
        Ok(GateOutcome::Indeterminate {
            reason: BoundedReason::new("unknown")
        })
    );
    // SEAM-16 INV-EXT-18: a proposal is never a gate pass
    assert_eq!(
        go(),
        Ok(GateOutcome::Indeterminate {
            reason: BoundedReason::new("a pre-publish proposal is no gate decision")
        })
    );
    assert_eq!(go(), Err(ExtError::HookError));
    assert_eq!(
        go(),
        Ok(GateOutcome::Indeterminate {
            reason: BoundedReason::new("empty hook result")
        })
    );
    fake.join().unwrap();
}

/// Broker side: each worker-side violation gets SESSION_ERROR and fails the session or the gate closed.
#[test]
fn ct_ext_21_direction_and_stream_rules_broker() {
    type HelloFn = fn(&wp::Launch) -> Vec<u8>;
    let bad_hellos: [(&str, HelloFn); 4] = [
        ("HELLO_ACK from a worker", |_| {
            frame(
                FrameType::HelloAck,
                0,
                &wp::HelloAck::default().encode_to_vec(),
            )
        }),
        ("HELLO on stream 2", |l| {
            let mut f = good_hello(l);
            f[15] = 2;
            f
        }),
        ("one byte past body_len", |l| {
            let mut f = good_hello(l);
            f.push(0);
            f
        }),
        ("critical extension", |l| {
            let mut h = wp::Hello::decode(&good_hello(l)[24..]).unwrap();
            h.extensions.insert(
                "x".to_owned(),
                wp::Extension {
                    critical: true,
                    value: Vec::new(),
                },
            );
            frame(FrameType::Hello, 0, &h.encode_to_vec())
        }),
    ];
    for (case, hello) in bad_hellos {
        let (b, w) = pair();
        let fake = fake_worker(w, hello, expect_session_error);
        let err = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).err();
        assert!(
            matches!(err, Some(StartFailure::Protocol(_))),
            "{case}: {err:?}"
        );
        fake.join().unwrap();
    }
    // a result on the wrong stream during an invocation
    let (b, w) = pair();
    let fake = fake_worker(w, good_hello, |s| {
        consume_ack(s);
        let (h, _) = read(s).unwrap();
        let d = wp::Decision {
            kind: 1,
            reason: String::new(),
        };
        s.send(&result_frame(
            h.stream_id + 2,
            wp::hook_result::Result::Decision(d),
        ))
        .unwrap();
        expect_session_error(s);
    });
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    assert_eq!(
        s.invoke(hook("put.admit"), ctx(), md(&[]), Duration::from_secs(2)),
        Err(ExtError::WorkerCrashed)
    );
    fake.join().unwrap();
}

/// A fake broker that completes the handshake with the real worker loop.
fn handshake(b: &UnixDatagram) {
    let l = wp::Launch {
        spawn_nonce: NONCE.to_vec(),
        release_digest: DIGEST.to_vec(),
        extensions: Default::default(),
    };
    b.send(&frame(FrameType::Launch, 0, &l.encode_to_vec()))
        .unwrap();
    let (h, body) = read(b).unwrap();
    assert_eq!(h.frame_type, FrameType::Hello);
    let hello = wp::Hello::decode(body.as_slice()).unwrap();
    // the worker learns the nonce and digest only from LAUNCH (INV-EXT-59)
    assert_eq!(
        (hello.spawn_nonce, hello.release_digest),
        (NONCE.to_vec(), DIGEST.to_vec())
    );
    let ack = wp::HelloAck {
        rpc_version: 1,
        ..Default::default()
    };
    b.send(&frame(FrameType::HelloAck, 0, &ack.encode_to_vec()))
        .unwrap();
}

fn invoke_frame(stream: u64) -> Vec<u8> {
    let inv = wp::Invoke {
        context: Some(wp::InvocationContext {
            hook: 1,
            ..Default::default()
        }),
        input: Some(wp::HookInput {
            input: Some(wp::hook_input::Input::Metadata(wp::MetadataInput::default())),
        }),
        extensions: Default::default(),
    };
    frame(FrameType::Invoke, stream, &inv.encode_to_vec())
}

/// Worker side: each broker-side violation gets SESSION_ERROR and ends the session with a protocol fault.
#[test]
fn ct_ext_21_direction_and_stream_rules_worker() {
    type Script = fn(&UnixDatagram);
    let cases: [(&str, Script); 6] = [
        ("first frame is not LAUNCH", |b| {
            b.send(&frame(FrameType::HelloAck, 0, &[])).unwrap();
        }),
        ("INVOKE on an even stream", |b| {
            handshake(b);
            b.send(&invoke_frame(2)).unwrap();
        }),
        ("INVOKE reusing a stream", |b| {
            handshake(b);
            b.send(&invoke_frame(1)).unwrap();
            let _ = read(b).unwrap();
            b.send(&invoke_frame(1)).unwrap();
        }),
        ("HELLO from the broker", |b| {
            handshake(b);
            b.send(&frame(FrameType::Hello, 0, &[])).unwrap();
        }),
        ("one byte past body_len", |b| {
            handshake(b);
            let mut f = invoke_frame(3);
            f.push(0);
            b.send(&f).unwrap();
        }),
        ("critical extension in LAUNCH", |b| {
            let mut l = wp::Launch {
                spawn_nonce: NONCE.to_vec(),
                release_digest: DIGEST.to_vec(),
                extensions: Default::default(),
            };
            l.extensions.insert(
                "x".to_owned(),
                wp::Extension {
                    critical: true,
                    value: Vec::new(),
                },
            );
            b.send(&frame(FrameType::Launch, 0, &l.encode_to_vec()))
                .unwrap();
        }),
    ];
    for (case, script) in cases {
        let (b, w) = pair();
        let worker =
            thread::spawn(move || session::run(&w, &[sample::require_dataset_id::ENTRY], &cfg()));
        script(&b);
        expect_session_error(&b);
        let r = worker.join().unwrap();
        assert!(matches!(r, Err(SessionFault::Protocol(_))), "{case}: {r:?}");
    }
    // paired positive: the normal sequence on the same worker loop
    let (b, w) = pair();
    let worker =
        thread::spawn(move || session::run(&w, &[sample::require_dataset_id::ENTRY], &cfg()));
    handshake(&b);
    b.send(&invoke_frame(1)).unwrap();
    let (h, body) = read(&b).unwrap();
    assert_eq!((h.frame_type, h.stream_id), (FrameType::InvokeResult, 1));
    let r = wp::InvokeResult::decode(body.as_slice()).unwrap();
    assert!(matches!(
        r.outcome.and_then(|o| o.result),
        Some(wp::hook_result::Result::Decision(d)) if d.kind == wp::decision::Kind::Deny as i32
    ));
    drop(b);
    assert_eq!(worker.join().unwrap(), Ok(Exit::PeerClosed));
}

#[test]
fn worker_ping_is_answered_during_an_invocation() {
    let (b, w) = pair();
    let fake = fake_worker(w, good_hello, |s| {
        consume_ack(s);
        let (inv, _) = read(s).unwrap();
        let ping = wp::Ping {
            nonce: 42,
            extensions: Default::default(),
        };
        s.send(&frame(FrameType::Ping, 0, &ping.encode_to_vec()))
            .unwrap();
        let (h, body) = read(s).unwrap();
        assert_eq!(h.frame_type, FrameType::Pong);
        assert_eq!(wp::Ping::decode(body.as_slice()).unwrap().nonce, 42);
        let d = wp::Decision {
            kind: 1,
            reason: String::new(),
        };
        s.send(&result_frame(
            inv.stream_id,
            wp::hook_result::Result::Decision(d),
        ))
        .unwrap();
    });
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    // the PING does not end the invocation: the result that follows it is still delivered
    assert_eq!(
        s.invoke(hook("put.admit"), ctx(), md(&[]), Duration::from_secs(2)),
        Ok(GateOutcome::Continue)
    );
    fake.join().unwrap();
}

#[test]
fn hello_from_unexpected_peer_is_refused() {
    // the worker thread sends with this process's credentials, but the broker expects another pid
    let (b, w) = pair();
    let fake = fake_worker(w, good_hello, expect_session_error);
    let me = this_process();
    let other = ExpectedPeer {
        pid: me.pid + 1,
        ..me
    };
    let err = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &other).err();
    assert_eq!(err, Some(StartFailure::Refused(HelloRefusal::PeerMismatch)));
    assert_eq!(err.unwrap().ext_error(), ExtError::WorkerUnauthenticated);
    fake.join().unwrap();
    // paired positive: the same worker is accepted by a broker expecting this process
    let (b, w) = pair();
    let fake = fake_worker(w, good_hello, consume_ack);
    assert!(BrokerSession::start(b, &offer(), HELLO_DEADLINE, &me).is_ok());
    fake.join().unwrap();
}

/// One INVOKE of `hook` on `stream` with `input`, and the worker's result read twice: by prost, and by the broker's
/// in-place reader (`recv`, SEAM-16 0.13), which must agree.
fn call(
    b: &UnixDatagram,
    stream: u64,
    hook: u32,
    input: wp::hook_input::Input,
) -> (
    Option<wp::hook_result::Result>,
    Option<recv::ResultView<'static>>,
) {
    let inv = wp::Invoke {
        context: Some(wp::InvocationContext {
            invocation_id: vec![1, 2, 3, 4],
            hook,
            binding_set_generation: 7,
            deadline_ms: 2_000,
        }),
        input: Some(wp::HookInput { input: Some(input) }),
        extensions: Default::default(),
    };
    b.send(&frame(FrameType::Invoke, stream, &inv.encode_to_vec()))
        .unwrap();
    let (h, body) = read(b).unwrap();
    assert_eq!(
        (h.frame_type, h.stream_id),
        (FrameType::InvokeResult, stream)
    );
    let body: &'static [u8] = Box::leak(body.into_boxed_slice());
    let view = recv::read_invoke_result(body).unwrap();
    let prost = wp::InvokeResult::decode(body).unwrap();
    (
        prost.outcome.and_then(|o| o.result),
        view.outcome.and_then(|o| o.result),
    )
}

fn candidate(bucket: &str, key: &str, size: u64, meta: &[(&str, &str)]) -> wp::hook_input::Input {
    wp::hook_input::Input::Candidate(wp::CandidateInput {
        bucket: bucket.to_owned(),
        key: key.to_owned(),
        size,
        content_type: "text/csv".to_owned(),
        user_metadata: meta
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
    })
}

/// WP-D2-02 slice 1: a test plugin's `object.pre-publish` gate (`#[hook("object.pre-publish")]`, `&CandidateContext`,
/// `Result<PrePublish, Reason>`) served by the SDK worker loop over a real `SOCK_SEQPACKET` pair. Allow: a candidate
/// with `dataset-id` gets its proposal, in order, read alike by prost and the broker's reader. Refusals: no
/// `dataset-id` is a DENY, a proposal outside the SDK bounds and the author's own error are typed errors (never a
/// proposal), and an input of the other kind, either way round, is refused by the runtime.
#[test]
fn wp_d2_02_pre_publish_gate_end_to_end() {
    use wp::hook_result::Result as R;
    let (b, w) = pair();
    let worker = thread::spawn(move || {
        session::run(
            &w,
            &[stamp_schema::ENTRY, sample::require_dataset_id::ENTRY],
            &cfg(),
        )
    });
    handshake(&b);
    assert_eq!(stamp_schema::ENTRY.code, 0x0006);

    // allow: the proposal, checked and in order
    let (p, v) = call(
        &b,
        1,
        0x0006,
        candidate("b1", "k/1", 65_536, &[("dataset-id", "ds-42")]),
    );
    let Some(R::Prepublish(pp)) = p else {
        panic!("a proposal, got {p:?}")
    };
    let got: Vec<_> = pp
        .metadata
        .iter()
        .map(|m| (m.name.as_str(), m.value.as_str()))
        .collect();
    assert_eq!(got, [("schema-version", "3"), ("dataset", "ds-42")]);
    assert_eq!(
        v,
        Some(recv::ResultView::PrePublish(recv::PrePublishView {
            entries: 2
        }))
    );

    // deny: no dataset-id
    let (p, v) = call(&b, 3, 0x0006, candidate("b1", "k/1", 65_536, &[]));
    assert!(
        matches!(&p, Some(R::Decision(d)) if d.kind == wp::decision::Kind::Deny as i32
            && d.reason == "dataset-id metadata is required"),
        "{p:?}"
    );
    assert!(matches!(v, Some(recv::ResultView::Decision(d)) if d.kind == 2));

    // indeterminate: the handler's own "cannot decide"
    let (p, _) = call(
        &b,
        5,
        0x0006,
        candidate("b2", "k/1", 1, &[("dataset-id", "x")]),
    );
    assert!(
        matches!(&p, Some(R::Decision(d)) if d.kind == wp::decision::Kind::Indeterminate as i32),
        "{p:?}"
    );

    // a proposal outside the bounds leaves the worker as a typed error, never as a proposal
    let (p, v) = call(&b, 7, 0x0006, candidate("b1", "out-of-bounds", 1, &[]));
    assert!(
        matches!(&p, Some(R::Error(e)) if e.detail.starts_with("proposed metadata refused")),
        "{p:?}"
    );
    assert!(matches!(v, Some(recv::ResultView::Error(_))));

    // the author's own error
    let (p, _) = call(&b, 9, 0x0006, candidate("b1", "fail", 1, &[]));
    assert!(
        matches!(&p, Some(R::Error(e)) if e.detail == "the author's own error"),
        "{p:?}"
    );

    // the runtime refuses an input of the other kind, either way round
    let (p, _) = call(
        &b,
        11,
        0x0001,
        candidate("b1", "k/1", 1, &[("dataset-id", "ds")]),
    );
    assert!(
        matches!(&p, Some(R::Error(e)) if e.detail.contains("does not fit")),
        "{p:?}"
    );
    let (p, _) = call(
        &b,
        13,
        0x0006,
        wp::hook_input::Input::Metadata(wp::MetadataInput::default()),
    );
    assert!(
        matches!(&p, Some(R::Error(e)) if e.detail.contains("does not fit")),
        "{p:?}"
    );

    drop(b);
    assert_eq!(worker.join().unwrap(), Ok(Exit::PeerClosed));
}

fn options_query(field: &str, page_size: u16) -> cb::OptionsQuery {
    cb::OptionsQuery::new(field, page_size).unwrap()
}

/// WP-D2-02 task 3 (SEAM-16 §3.22.5, SEAM-17 §3.16.7): a test plugin's `#[callback("config.options")]` served by the SDK
/// worker loop over a real `SOCK_SEQPACKET` pair, asked by `BrokerSession::config_options`. Allow: a resolved field
/// gets its page in order, and the query's dependency, search and cursor reach the callback. Deny (fail closed, never an
/// empty page): a field the callback refuses, a page larger than `page_size` (refused by the SDK), and a worker with no
/// callback. The callback adds no effect: the same worker still answers its gate.
#[test]
fn wp_d2_02_config_options_callback_end_to_end() {
    assert_eq!(
        choose::ENTRY.code,
        nv_stx_extension_api::hooks::callbacks::CONFIG_OPTIONS
    );
    let (b, w) = pair();
    let worker = thread::spawn(move || {
        session::run(
            &w,
            &[choose::ENTRY, sample::require_dataset_id::ENTRY],
            &cfg(),
        )
    });
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    let two_s = Duration::from_secs(2);

    // allow: the page, in order, with its cursor and revision
    let page = s
        .config_options(ctx(), &options_query("compression", 5), DIGEST, two_s)
        .unwrap();
    assert_eq!(
        page,
        cb::OptionsPage {
            options: vec![
                cb::Choice {
                    value: "zstd".into(),
                    label: "Zstandard".into(),
                    available: true,
                    reason: String::new()
                },
                cb::Choice {
                    value: "lz4".into(),
                    label: "LZ4".into(),
                    available: false,
                    reason: "not qualified".into()
                },
            ],
            next_cursor: Some("p2".into()),
            options_revision: Some(3),
        }
    );
    // allow: the dependency, search and cursor the broker sent are what the callback sees
    let q = options_query("echo", 5)
        .dependency("family", "\"lossless\"")
        .unwrap()
        .search("zs")
        .unwrap()
        .cursor("p2")
        .unwrap();
    let page = s.config_options(ctx(), &q, DIGEST, two_s).unwrap();
    assert_eq!(
        page.options
            .iter()
            .map(|c| (c.value.as_str(), c.label.as_str()))
            .collect::<Vec<_>>(),
        [("\"lossless\"", "zs|p2")]
    );

    // deny: the callback has no choices for the field: an unavailable resolver, never an empty page
    assert_eq!(
        s.config_options(ctx(), &options_query("retention", 5), DIGEST, two_s),
        Err(ExtError::HookError)
    );
    // deny: one choice more than the page holds is refused by the SDK before it leaves the worker
    assert_eq!(
        s.config_options(ctx(), &options_query("too-many", 2), DIGEST, two_s),
        Err(ExtError::HookError)
    );
    // the session stays usable and the callback had no effect on the gate
    assert_eq!(
        s.invoke(
            hook("put.admit"),
            ctx(),
            md(&[("dataset-id", "ds-1")]),
            two_s
        ),
        Ok(GateOutcome::Continue)
    );
    assert!(!s.is_closed());
    s.goaway("test done");
    assert_eq!(worker.join().unwrap(), Ok(Exit::GoAway));

    // deny: a worker with no config.options callback answers a typed error, never an empty page
    let (b, w) = pair();
    let worker =
        thread::spawn(move || session::run(&w, &[sample::require_dataset_id::ENTRY], &cfg()));
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    assert_eq!(
        s.config_options(ctx(), &options_query("compression", 5), DIGEST, two_s),
        Err(ExtError::HookError)
    );
    s.goaway("test done");
    assert_eq!(worker.join().unwrap(), Ok(Exit::GoAway));
}

/// WP-D2-02 task 3: the worker side refuses a callback query on a hook handler and a hook input on the callback, and a
/// query of another kind; the callback's own wire answer is read alike by prost and the broker's reader.
#[test]
fn wp_d2_02_config_options_runtime_refusals() {
    use wp::hook_result::Result as R;
    let (b, w) = pair();
    let worker = thread::spawn(move || {
        session::run(
            &w,
            &[choose::ENTRY, sample::require_dataset_id::ENTRY],
            &cfg(),
        )
    });
    handshake(&b);
    let request = |kind: wp::CallbackKind| wp::ConfigCallbackRequest {
        kind: kind as i32,
        field_id: "compression".to_owned(),
        page_size: 5,
        ..Default::default()
    };
    let input = |kind| wp::hook_input::Input::ConfigCallback(request(kind));

    // the page, read alike by prost and the in-place reader
    let (p, v) = call(&b, 1, 0x0101, input(wp::CallbackKind::Options));
    let Some(R::ConfigCallback(page)) = p else {
        panic!("a page, got {p:?}")
    };
    assert_eq!(page.options.len(), 2);
    assert_eq!(
        v,
        Some(recv::ResultView::ConfigCallback(recv::ConfigCallbackView {
            options: 2,
            next_cursor: "p2",
            options_revision: 3
        }))
    );
    // a query of another kind, a callback query on a gate, and a gate input on the callback are refused
    for (stream, code, inp) in [
        (3, 0x0101, input(wp::CallbackKind::Validate)),
        (5, 0x0101, input(wp::CallbackKind::Unspecified)),
        (7, 0x0001, input(wp::CallbackKind::Options)),
        (
            9,
            0x0101,
            wp::hook_input::Input::Metadata(wp::MetadataInput::default()),
        ),
    ] {
        let (p, _) = call(&b, stream, code, inp);
        assert!(matches!(&p, Some(R::Error(_))), "{stream}: {p:?}");
    }
    drop(b);
    assert_eq!(worker.join().unwrap(), Ok(Exit::PeerClosed));
}

/// One `OptionItem`.
fn item(value: &str, label: &str) -> wp::OptionItem {
    wp::OptionItem {
        value: value.to_owned(),
        label: label.to_owned(),
        available: true,
        reason: String::new(),
    }
}

fn page_of(items: Vec<wp::OptionItem>) -> wp::hook_result::Result {
    wp::hook_result::Result::ConfigCallback(wp::ConfigCallbackResponse {
        options: items,
        next_cursor: String::new(),
        options_revision: 0,
    })
}

/// WP-D2-02 task 3, the broker's own check (SEAM-16 INV-EXT-18 spirit for callbacks: fail closed): a worker that
/// bypasses the SDK cannot make the broker accept a page over `page_size`, a duplicate or out-of-bounds value or
/// label, a bad cursor, or a non-page answer. Paired positive: a well-formed page from the same rogue worker is
/// accepted, and a response replaced by another result and followed by a second response yields only the second.
#[test]
fn wp_d2_02_config_options_page_from_a_rogue_worker_is_checked() {
    use wp::hook_result::Result as R;
    let decision = R::Decision(wp::Decision {
        kind: wp::decision::Kind::Continue as i32,
        reason: String::new(),
    });
    let cursor = |c: &str| {
        R::ConfigCallback(wp::ConfigCallbackResponse {
            options: vec![item("a", "A")],
            next_cursor: c.to_owned(),
            options_revision: 0,
        })
    };
    let refused: Vec<(&str, Vec<u8>)> = vec![
        (
            "over page_size",
            page_of(vec![item("a", "A"), item("b", "B"), item("c", "C")]).encode_body(),
        ),
        (
            "duplicate value",
            page_of(vec![item("a", "A"), item("a", "B")]).encode_body(),
        ),
        ("empty value", page_of(vec![item("", "A")]).encode_body()),
        (
            "long value",
            page_of(vec![item(&"v".repeat(257), "A")]).encode_body(),
        ),
        (
            "control label",
            page_of(vec![item("a", "A\u{1b}[31m")]).encode_body(),
        ),
        ("empty label", page_of(vec![item("a", "")]).encode_body()),
        ("bad cursor", cursor("tab\there").encode_body()),
        ("long cursor", cursor(&"c".repeat(513)).encode_body()),
        ("a decision", decision.clone().encode_body()),
        ("an ack", R::Ack(wp::Ack {}).encode_body()),
        (
            "an error",
            R::Error(wp::WorkerError {
                code: String::new(),
                detail: "x".into(),
            })
            .encode_body(),
        ),
    ];
    let mut bodies: Vec<Vec<u8>> = refused.iter().map(|(_, b)| b.clone()).collect();
    // paired positives: a good page; a response replaced by a decision and then a second response (prost keeps only
    // the second), as the reader and the walk must too
    bodies.push(page_of(vec![item("a", "A"), item("b", "B")]).encode_body());
    let mut merged = page_of(vec![item("x", "X")]).encode_body();
    merged.extend(decision.encode_body());
    merged.extend(page_of(vec![item("y", "Y")]).encode_body());
    merged.extend(page_of(vec![item("z", "Z")]).encode_body());
    bodies.push(merged);

    let (b, w) = pair();
    let script = bodies.clone();
    let fake = fake_worker(w, good_hello, move |s| {
        consume_ack(s);
        for body in script {
            let (h, _) = read(s).unwrap();
            assert_eq!(h.frame_type, FrameType::Invoke);
            s.send(&frame(FrameType::InvokeResult, h.stream_id, &body))
                .unwrap();
        }
        let _ = read(s);
    });
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    let ask = |s: &mut BrokerSession<UnixDatagram>| {
        s.config_options(
            ctx(),
            &options_query("f", 2),
            DIGEST,
            Duration::from_secs(2),
        )
    };
    for (why, _) in &refused {
        assert_eq!(ask(&mut s), Err(ExtError::HookError), "{why}");
    }
    let good = ask(&mut s).unwrap();
    assert_eq!(
        good.options
            .iter()
            .map(|c| c.value.as_str())
            .collect::<Vec<_>>(),
        ["a", "b"]
    );
    let last = ask(&mut s).unwrap();
    assert_eq!(
        last.options
            .iter()
            .map(|c| c.value.as_str())
            .collect::<Vec<_>>(),
        ["y", "z"]
    );
    s.goaway("test done");
    fake.join().unwrap();
}

/// The `INVOKE_RESULT` body carrying one result.
trait EncodeBody {
    fn encode_body(self) -> Vec<u8>;
}

impl EncodeBody for wp::hook_result::Result {
    fn encode_body(self) -> Vec<u8> {
        wp::InvokeResult {
            outcome: Some(wp::HookResult { result: Some(self) }),
            extensions: Default::default(),
        }
        .encode_to_vec()
    }
}

/// The SDK's page bounds are the broker's: a page the SDK sends is one the broker accepts, and the reverse.
#[test]
fn wp_d2_02_sdk_and_broker_page_bounds_agree() {
    use nv_stx_plugin_sdk::options as sdk;
    assert_eq!(sdk::MAX_PAGE_SIZE, cb::MAX_PAGE_SIZE);
    assert_eq!(sdk::MAX_VALUE_BYTES, cb::MAX_VALUE_BYTES);
    assert_eq!(sdk::MAX_LABEL_BYTES, cb::MAX_LABEL_BYTES);
    assert_eq!(sdk::MAX_CHOICE_REASON_BYTES, cb::MAX_CHOICE_REASON_BYTES);
    assert_eq!(sdk::MAX_CURSOR_BYTES, cb::MAX_CURSOR_BYTES);
    // the SDK's page budget fits the broker's default control body, inside SEAM-17's output budget (checked when this
    // test compiles)
    const {
        let body = nv_stx_extension::rpc::session::DEFAULT_MAX_CONTROL_BODY as usize;
        assert!(sdk::MAX_PAGE_BYTES < body && body <= cb::MAX_OUTPUT_BYTES);
    }
}
