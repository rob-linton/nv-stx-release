//! CT-EXT-21 (unit half, session layer): broker `BrokerSession` and the SDK worker loop over a real
//! `SOCK_SEQPACKET` socket pair (SEAM-16 0.3 §3.12.1-§3.12.3), with the `rust-multi-hook` template's hooks as the
//! worker. Every refusal is paired with the normal sequence succeeding. The session checks the kernel-attached
//! credentials of every worker message: the in-process worker threads are expected as `this_process()` (this file's
//! test helper; the library has no such constructor since SEAM-16 0.23), and `hello_from_unexpected_peer_is_refused`
//! shows the check refuses another pid.
//!
//! WP-D2-02 slice 3 adds the host calls (`inv_ext_14_*`; SEAM-16 §10 gives the host-call allowlist no CT of its own, so
//! they are named after INV-EXT-14): a handler's `log` through the real SDK worker is emitted only when the session's
//! host policy holds `log.emit`, a denial is answered `EXT_CAPABILITY_DENIED` and the third ends the session, and a
//! scripted peer's calls with a wrong invocation, a wrong stream or an out-of-bounds record are refused.
//!
//! WP-D2-02 slice 4 adds the binding's settings in `HELLO_ACK` (`wp_d2_02_*`): the real SDK worker's handler sees
//! exactly the offered settings and their SHA-256, settings outside the broker's bounds do not start the session, and
//! the broker's `HELLO_ACK` is the golden fixture `hello-ack-config.hex`.
//!
//! WP-D2-02 slice 6 adds a plugin-declared error code on a Deny (`wp_d2_02_*code*`): a declared code reaches
//! `GateOutcome::Deny`, an undeclared or malformed one is the `ERR_PLUGIN_CODE_UNDECLARED` marker, no code is `None`,
//! and the SDK's and broker's copies of V12's code rule agree with the shared vectors.
//!
//! WP-D2-02 slice 5 adds binding state (`wp_d2_02_state_*` and the rest after it): the real SDK worker's
//! `state_get`/`state_compare_exchange` against a `MemoryStateStore` (versions, mismatches, `state.private`, the
//! per-invocation and per-store limits), a scripted worker's out-of-bound calls, the per-hook allowlist of
//! `set_host_capabilities`, the golden exchange, and `InvocationContext.correlation` reaching `correlation_key()`.
//!
//! WP-D2-02 slice 7 adds plugin metrics (`wp_d2_02_*metric*`): the real SDK worker's `emit_counter`/`emit_metric`
//! emit one `nvstx.plugin.metric` event each with the declared name and the typed binding text; without `metric.emit`
//! they are denied and without an approved set unsupported; a scripted worker's undeclared names (the third ends the
//! session), kind mismatches, negative counter deltas and bound violations are refused and counted into the next event;
//! the 65th call of an invocation and the 257th event of a window are refused, and the drop is carried.
//!
//! WP-D2-02 task 3 adds the configuration callbacks (`wp_d2_02_config_*`): `#[callback("config.options")]` and
//! `#[callback("config.validate")]` through the real SDK worker, and a rogue worker's pages and verdicts checked by the
//! broker. With the host calls of slices 3-7, `inv_ext_47_*` holds SEAM-16 INV-EXT-47: a host call during a callback
//! is refused and serves nothing, while the same call during a gate is served.
//!
//! Not proven here: spawn and sandboxing of a real worker, and fd 3 adoption under a supervisor (`sandbox::spawn`
//! tests prove spawn and the per-process credential check; the full worker under every control is slice 4 on the
//! card).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::collections::BTreeMap;
use std::os::unix::net::UnixDatagram;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use nv_stx_extension::broker::allowlist::Allowlist;
use nv_stx_extension::broker::metrics::{
    DeclaredMetric, DeclaredMetrics, METRIC_TARGET, METRIC_WINDOW, MetricKind,
};
use nv_stx_extension::broker::state::{MEMORY_MAX_KEYS, MemoryStateStore, StateStore};
use nv_stx_extension::gate::{self, GateDecision};
use nv_stx_extension::rpc::callback as cb;
use nv_stx_extension::rpc::hello::{
    BindingConfigOffer, BrokerOffer, ConfigRefusal, HelloRefusal, MAX_SETTINGS_JSON,
};
use nv_stx_extension::rpc::proto as bp;
use nv_stx_extension::rpc::recv;
use nv_stx_extension::rpc::session::{BrokerSession, HELLO_DEADLINE, StartFailure};
use nv_stx_extension::sandbox::peer::ExpectedPeer;
use nv_stx_extension_api::capability::{CapabilityName, CapabilitySet};
use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::{
    BoundedReason, DenyCode, FailurePolicy, GateOutcome, HookId, PluginCode,
};
use nv_stx_plugin_sdk::prelude::*;
use nv_stx_plugin_sdk_rt::frame::{FrameHeader, FrameType, decode_header, encode_header};
use nv_stx_plugin_sdk_rt::proto as wp;
use nv_stx_plugin_sdk_rt::session::{self, Exit, SessionFault, WorkerConfig};
use nv_stx_types::id::BindingId;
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

/// WP-D2-02 task 3: a test plugin's `config.validate` callback, written against the public SDK prelude only. A `level`
/// of 1-9 is valid (at most 3 under the dependency `family` = "fast"), another number is one finding; `"echo"` reports
/// every value and the dependency back as findings; `"loud"` and `"none"` answer verdicts outside the SDK bounds (an
/// oversized message, an invalid verdict without a finding); no `level` or any other text is an author error.
#[callback("config.validate")]
fn judge(q: &ValidateQuery) -> Result<ValidateVerdict, Reason> {
    let level = q
        .value("level")
        .ok_or_else(|| Reason::new("the candidate has no level"))?;
    match level {
        "\"echo\"" => Ok(ValidateVerdict::invalid(
            q.values().map(|(f, v)| Finding::new(f, "SEEN", v)).chain(
                q.dependency("family")
                    .map(|v| Finding::new("family", "DEP", v)),
            ),
        )),
        "\"loud\"" => Ok(ValidateVerdict::invalid([Finding::new(
            "level",
            "TOO_LOUD",
            "m".repeat(257),
        )])),
        "\"none\"" => Ok(ValidateVerdict::Invalid(Vec::new())),
        n => match n.parse::<u32>() {
            Ok(4..=9) if q.dependency("family") == Some("\"fast\"") => {
                Ok(ValidateVerdict::invalid([Finding::new(
                    "level",
                    "TOO_SLOW_FOR_FAMILY",
                    "a fast family takes a level of 1-3",
                )]))
            }
            Ok(1..=9) => Ok(ValidateVerdict::Valid),
            Ok(_) => Ok(ValidateVerdict::invalid([Finding::new(
                "level",
                "OUT_OF_RANGE",
                "level is 1-9",
            )])),
            Err(_) => Err(Reason::new("level is not a number")),
        },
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
        config: Default::default(),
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
        correlation: Vec::new(),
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
            w,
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
            reason: BoundedReason::new("dataset-id metadata is required"),
            code: None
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
            ..Default::default()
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
            w,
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
                ..Default::default()
            }),
            R::Decision(wp::Decision {
                kind: 0,
                reason: "unset".to_owned(),
                ..Default::default()
            }),
            R::Decision(wp::Decision {
                kind: 99,
                reason: "unknown".to_owned(),
                ..Default::default()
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
            ..Default::default()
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
    // a configless binding's settings: since WP-D2-02 slice 4 the worker refuses a HELLO_ACK without them
    let ack = wp::HelloAck {
        rpc_version: 1,
        config: Some(wp::BindingConfig {
            settings_json: b"{}".to_vec(),
            config_digest: nv_stx_plugin_sdk_rt::config::EMPTY_SETTINGS_DIGEST.to_vec(),
            extensions: Default::default(),
        }),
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
            thread::spawn(move || session::run(w, &[sample::require_dataset_id::ENTRY], &cfg()));
        script(&b);
        expect_session_error(&b);
        let r = worker.join().unwrap();
        assert!(matches!(r, Err(SessionFault::Protocol(_))), "{case}: {r:?}");
    }
    // paired positive: the normal sequence on the same worker loop
    let (b, w) = pair();
    let worker =
        thread::spawn(move || session::run(w, &[sample::require_dataset_id::ENTRY], &cfg()));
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
            ..Default::default()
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
            correlation: Vec::new(),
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
        source_handle: Vec::new(),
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
            w,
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
    let Some(recv::ResultView::PrePublish(view)) = v else {
        panic!("the reader's view, got {v:?}")
    };
    assert_eq!(view.entries, 2);
    assert_eq!(view.kept(), [("schema-version", "3"), ("dataset", "ds-42")]);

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
            w,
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
        thread::spawn(move || session::run(w, &[sample::require_dataset_id::ENTRY], &cfg()));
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
            w,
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
            options_revision: 3,
            // no verdict and no finding in a page
            field_errors: 0,
            verdict: 0,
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
        ..Default::default()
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
        ..Default::default()
    });
    let cursor = |c: &str| {
        R::ConfigCallback(wp::ConfigCallbackResponse {
            options: vec![item("a", "A")],
            next_cursor: c.to_owned(),
            ..Default::default()
        })
    };
    // a page carrying what only a config.validate verdict carries is an answer of the other kind
    let with_verdict = |verdict: wp::Verdict, field_errors: Vec<wp::FieldError>| {
        R::ConfigCallback(wp::ConfigCallbackResponse {
            options: vec![item("a", "A")],
            field_errors,
            verdict: verdict as i32,
            ..Default::default()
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
        // WP-D2-02 task 3 (config.validate slice): a verdict or a finding makes it no page
        (
            "a page with a valid verdict",
            with_verdict(wp::Verdict::Valid, Vec::new()).encode_body(),
        ),
        (
            "a page with a finding",
            with_verdict(
                wp::Verdict::Unspecified,
                vec![wp::FieldError {
                    field_id: "f".into(),
                    code: "C".into(),
                    message: "m".into(),
                }],
            )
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

/// WP-D2-02 task 3: the SDK's verdict bounds are the broker's, and the largest verdict the SDK sends (every finding at
/// its bounds, with 16 bytes of framing each) fits the broker's default control body.
#[test]
fn wp_d2_02_sdk_and_broker_verdict_bounds_agree() {
    use nv_stx_plugin_sdk::validate as sdk;
    assert_eq!(sdk::MAX_FIELD_ERRORS, cb::MAX_FIELD_ERRORS);
    assert_eq!(sdk::MAX_FIELD_ID_BYTES, cb::MAX_FIELD_ID_BYTES);
    assert_eq!(sdk::MAX_FINDING_CODE_BYTES, cb::MAX_FINDING_CODE_BYTES);
    assert_eq!(
        sdk::MAX_FINDING_MESSAGE_BYTES,
        cb::MAX_FINDING_MESSAGE_BYTES
    );
    const {
        let body = nv_stx_extension::rpc::session::DEFAULT_MAX_CONTROL_BODY as usize;
        let largest = sdk::MAX_FIELD_ERRORS
            * (sdk::MAX_FIELD_ID_BYTES
                + sdk::MAX_FINDING_CODE_BYTES
                + sdk::MAX_FINDING_MESSAGE_BYTES
                + 16)
            + 16;
        assert!(largest < body && body <= cb::MAX_OUTPUT_BYTES);
    }
}

fn validate_query(pairs: &[(&str, &str)]) -> cb::ValidateQuery {
    let (first, rest) = pairs.split_first().unwrap();
    rest.iter().fold(
        cb::ValidateQuery::new(first.0, first.1).unwrap(),
        |q, (f, v)| q.value(f, v).unwrap(),
    )
}

fn finding(field_id: &str, code: &str, message: &str) -> cb::Finding {
    cb::Finding {
        field_id: field_id.into(),
        code: code.into(),
        message: message.into(),
    }
}

// ---- WP-D2-02 slice 3: host calls (HOST_CALL / HOST_RESULT, method 0x000B log) ----

/// A gate that logs once and reports the outcome as its decision: `Continue` when the log was accepted, otherwise a
/// DENY whose reason is the host error's code.
#[hook("mutation.admit")]
fn log_once(ctx: &MetadataContext) -> Decision {
    match ctx.log_fields(Level::Info, "row 7 accepted", &[("rows", "7")]) {
        Ok(()) => Decision::Continue,
        Err(e) => Decision::deny(e.code()),
    }
}

/// A gate that logs 40 times and reports the first refusal as "<index> <code>".
#[hook("list.admit")]
fn log_flood(ctx: &MetadataContext) -> Decision {
    for i in 0..40 {
        if let Err(e) = ctx.log(Level::Debug, &format!("line {i}")) {
            return Decision::deny(&format!("{i} {}", e.code()));
        }
    }
    Decision::Continue
}

/// An `object.committed` observer that logs a warning.
#[hook("object.committed")]
fn observe_logs(ev: &CommittedEvent) -> Result<(), Reason> {
    ev.log(Level::Warn, "seen a commit")
        .map_err(|e| Reason::new(e.code()))
}

/// One event the broker emitted.
#[derive(Clone, Debug)]
struct Captured {
    target: String,
    level: tracing::Level,
    fields: BTreeMap<String, String>,
}

/// A minimal `tracing` subscriber that keeps every event (this crate may not take `tracing-subscriber`).
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<Captured>>>);

impl Capture {
    fn plugin_events(&self) -> Vec<Captured> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.target == "nvstx_plugin")
            .cloned()
            .collect()
    }
}

struct Fields<'a>(&'a mut BTreeMap<String, String>);

impl tracing::field::Visit for Fields<'_> {
    fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
        self.0.insert(f.name().to_owned(), format!("{v:?}"));
    }
    fn record_str(&mut self, f: &tracing::field::Field, v: &str) {
        self.0.insert(f.name().to_owned(), v.to_owned());
    }
}

impl tracing::Subscriber for Capture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, e: &tracing::Event<'_>) {
        let mut fields = BTreeMap::new();
        e.record(&mut Fields(&mut fields));
        self.0.lock().unwrap().push(Captured {
            target: e.metadata().target().to_owned(),
            level: *e.metadata().level(),
            fields,
        });
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

fn grant(names: &[&str]) -> Allowlist {
    Allowlist::compute(
        &CapabilitySet::from_names(names.iter().map(|n| CapabilityName::new(n).unwrap())),
        false,
    )
}

fn deny_reason(r: &str) -> Result<GateOutcome, ExtError> {
    Ok(GateOutcome::Deny {
        reason: BoundedReason::new(r),
        code: None,
    })
}

/// WP-D2-02 task 3 (SEAM-16 §3.22.5, SEAM-17 §3.16.6 step 8 and §3.16.7): a test plugin's
/// `#[callback("config.validate")]` served by the SDK worker loop over a real `SOCK_SEQPACKET` pair, asked by
/// `BrokerSession::config_validate`. Allow: a valid candidate is `Valid`; an invalid one is `Invalid` with its
/// field-scoped findings in order; the candidate values and the dependency reach the callback. Deny (fail closed, never
/// valid): an author error, a verdict outside the SDK bounds (an oversized message, an invalid verdict without a
/// finding), and a worker with no validation callback. The callback adds no effect: the same worker still answers its
/// options callback and its gate.
#[test]
fn wp_d2_02_config_validate_callback_end_to_end() {
    assert_eq!(
        judge::ENTRY.code,
        nv_stx_extension_api::hooks::callbacks::CONFIG_VALIDATE
    );
    let (b, w) = pair();
    let worker = thread::spawn(move || {
        session::run(
            w,
            &[
                judge::ENTRY,
                choose::ENTRY,
                sample::require_dataset_id::ENTRY,
            ],
            &cfg(),
        )
    });
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    let two_s = Duration::from_secs(2);
    let mut ask = |q: &cb::ValidateQuery| s.config_validate(ctx(), q, DIGEST, two_s);

    // allow: valid, and invalid with the field-scoped finding
    assert_eq!(
        ask(&validate_query(&[("level", "5")])),
        Ok(cb::ValidateVerdict::Valid)
    );
    assert_eq!(
        ask(&validate_query(&[("level", "12")])),
        Ok(cb::ValidateVerdict::Invalid(vec![finding(
            "level",
            "OUT_OF_RANGE",
            "level is 1-9"
        )]))
    );
    // allow: the dependency reaches the callback and changes the verdict
    let fast = validate_query(&[("level", "5")])
        .dependency("family", "\"fast\"")
        .unwrap();
    assert_eq!(
        ask(&fast),
        Ok(cb::ValidateVerdict::Invalid(vec![finding(
            "level",
            "TOO_SLOW_FOR_FAMILY",
            "a fast family takes a level of 1-3"
        )]))
    );
    // allow: every candidate value and the dependency the broker sent are what the callback sees, in order
    let echo = validate_query(&[("level", "\"echo\""), ("mode", "\"small\"")])
        .dependency("family", "\"lossless\"")
        .unwrap();
    assert_eq!(
        ask(&echo),
        Ok(cb::ValidateVerdict::Invalid(vec![
            finding("level", "SEEN", "\"echo\""),
            finding("mode", "SEEN", "\"small\""),
            finding("family", "DEP", "\"lossless\""),
        ]))
    );

    // deny: an author error (no level, a level that is no number) is an unavailable validator, never valid
    for q in [
        validate_query(&[("mode", "\"small\"")]),
        validate_query(&[("level", "\"high\"")]),
    ] {
        assert_eq!(ask(&q), Err(ExtError::HookError), "{q:?}");
    }
    // deny: verdicts outside the SDK bounds never leave the worker as verdicts
    for level in ["\"loud\"", "\"none\""] {
        assert_eq!(
            ask(&validate_query(&[("level", level)])),
            Err(ExtError::HookError),
            "{level}"
        );
    }
    // the session stays usable, and neither the options callback nor the gate saw an effect
    assert_eq!(
        s.config_options(ctx(), &options_query("compression", 5), DIGEST, two_s)
            .map(|p| p.options.len()),
        Ok(2)
    );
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

    // deny: a worker with no config.validate callback (only config.options) answers a typed error, never valid
    let (b, w) = pair();
    let worker = thread::spawn(move || session::run(w, &[choose::ENTRY], &cfg()));
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    assert_eq!(
        s.config_validate(ctx(), &validate_query(&[("level", "5")]), DIGEST, two_s),
        Err(ExtError::HookError)
    );
    s.goaway("test done");
    assert_eq!(worker.join().unwrap(), Ok(Exit::GoAway));
}

/// WP-D2-02 task 3: the worker side refuses a query of another kind on the validation callback and a hook input on
/// it; its own wire verdict is read alike by prost and the broker's reader.
#[test]
fn wp_d2_02_config_validate_runtime_refusals() {
    use wp::hook_result::Result as R;
    let (b, w) = pair();
    let worker = thread::spawn(move || {
        session::run(
            w,
            &[judge::ENTRY, sample::require_dataset_id::ENTRY],
            &cfg(),
        )
    });
    handshake(&b);
    let request = |kind: wp::CallbackKind, level: &str| wp::ConfigCallbackRequest {
        kind: kind as i32,
        candidate_values: vec![wp::Dependency {
            field_id: "level".to_owned(),
            value_json: level.to_owned(),
        }],
        ..Default::default()
    };
    let input = |kind, level| wp::hook_input::Input::ConfigCallback(request(kind, level));

    // the verdicts, read alike by prost and the in-place reader
    let (p, v) = call(&b, 1, 0x0100, input(wp::CallbackKind::Validate, "12"));
    let Some(R::ConfigCallback(answer)) = p else {
        panic!("a verdict, got {p:?}")
    };
    assert_eq!(
        (answer.verdict, answer.field_errors.len()),
        (wp::Verdict::Invalid as i32, 1)
    );
    assert_eq!(
        v,
        Some(recv::ResultView::ConfigCallback(recv::ConfigCallbackView {
            field_errors: 1,
            verdict: wp::Verdict::Invalid as i32,
            ..Default::default()
        }))
    );
    let (_, v) = call(&b, 3, 0x0100, input(wp::CallbackKind::Validate, "5"));
    assert_eq!(
        v,
        Some(recv::ResultView::ConfigCallback(recv::ConfigCallbackView {
            verdict: wp::Verdict::Valid as i32,
            ..Default::default()
        }))
    );
    // a query of another kind, an options-kind query to an unregistered options code, a validate query on a gate, and
    // a gate input on the callback are refused
    for (stream, code, inp) in [
        (5, 0x0100, input(wp::CallbackKind::Options, "5")),
        (7, 0x0100, input(wp::CallbackKind::Unspecified, "5")),
        (9, 0x0101, input(wp::CallbackKind::Validate, "5")),
        (11, 0x0001, input(wp::CallbackKind::Validate, "5")),
        (
            13,
            0x0100,
            wp::hook_input::Input::Metadata(wp::MetadataInput::default()),
        ),
    ] {
        let (p, _) = call(&b, stream, code, inp);
        assert!(matches!(&p, Some(R::Error(_))), "{stream}: {p:?}");
    }
    drop(b);
    assert_eq!(worker.join().unwrap(), Ok(Exit::PeerClosed));
}

/// INV-EXT-14 ALLOW and DENY with the real SDK worker. Allow: with `log.emit` in the host policy the handler's `log`
/// is `Ok` and the broker emits exactly one `nvstx_plugin` event with the in-flight context, the untrusted marker and
/// the record. Deny: with the default (empty) policy the same call is `EXT_CAPABILITY_DENIED` and nothing is emitted;
/// denials count per session, and the third ends it (the gate fails closed, the worker is replaced).
#[test]
fn inv_ext_14_host_call_log_allowed_and_denied() {
    let cap = Capture::default();
    let (b, w) = pair();
    let worker = thread::spawn(move || {
        session::run(
            w,
            &[log_once::ENTRY, log_flood::ENTRY, observe_logs::ENTRY],
            &cfg(),
        )
    });
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    let ctx = || bp::InvocationContext {
        invocation_id: vec![0xDE, 0xAD, 0xBE, 0xEF],
        hook: 0,
        binding_set_generation: 7,
        deadline_ms: 0,
        correlation: Vec::new(),
    };
    let t = Duration::from_secs(2);
    tracing::subscriber::with_default(cap.clone(), || {
        // DENY first: the default policy is the empty allowlist (one denial)
        assert_eq!(
            s.invoke(hook("mutation.admit"), ctx(), md(&[]), t),
            deny_reason("EXT_CAPABILITY_DENIED")
        );
        assert!(cap.plugin_events().is_empty(), "a denied log emits nothing");
        // ALLOW: log.emit granted
        s.set_host_policy(grant(&["log.emit"]));
        assert_eq!(
            s.invoke(hook("mutation.admit"), ctx(), md(&[]), t),
            Ok(GateOutcome::Continue)
        );
        let ev = cap.plugin_events();
        assert_eq!(ev.len(), 1, "{ev:?}");
        let e = &ev[0];
        assert_eq!(e.level, tracing::Level::INFO);
        let f = |k: &str| e.fields.get(k).map(String::as_str);
        assert_eq!(f("message"), Some("row 7 accepted"));
        assert_eq!(f("hook"), Some("mutation.admit"));
        assert_eq!(f("invocation"), Some("deadbeef"));
        assert_eq!(f("binding_set_generation"), Some("7"));
        assert_eq!(f("plugin_untrusted"), Some("true"));
        assert_eq!(f("plugin_fields"), Some(r#"{"rows": "7"}"#));
        // the per-invocation rate: 32 calls are served, the 33rd is refused and emits nothing
        assert_eq!(
            s.invoke(hook("list.admit"), ctx(), md(&[]), t),
            deny_reason("32 EXT_WORKER_RESOURCE_EXCEEDED")
        );
        assert_eq!(cap.plugin_events().len(), 1 + 32);
        // the observer's context logs too, at its own level
        assert_eq!(
            s.notify(
                hook("object.committed"),
                ctx(),
                bp::CommittedInput::default(),
                t
            ),
            Ok(())
        );
        let last = cap.plugin_events().pop().unwrap();
        assert_eq!(
            (last.level, last.fields.get("message").map(String::as_str)),
            (tracing::Level::WARN, Some("seen a commit"))
        );
        // DENY again, with the policy withdrawn: the second denial is answered, the third ends the session
        s.set_host_policy(Allowlist::default());
        assert_eq!(
            s.invoke(hook("mutation.admit"), ctx(), md(&[]), t),
            deny_reason("EXT_CAPABILITY_DENIED")
        );
        assert!(!s.is_closed());
        assert_eq!(
            s.invoke(hook("mutation.admit"), ctx(), md(&[]), t),
            Err(ExtError::WorkerCrashed)
        );
        assert!(s.is_closed());
    });
    assert_eq!(
        cap.plugin_events().len(),
        1 + 32 + 1,
        "no denied call emitted"
    );
    drop(s);
    // the worker answered its handler, then read the broker's SESSION_ERROR (or found the socket gone)
    let r = worker.join().unwrap();
    assert!(
        matches!(r, Err(SessionFault::PeerError(_) | SessionFault::Io(_))),
        "{r:?}"
    );
}

/// Host calls a scripted worker sends: (stream, `HOST_CALL` body).
type Calls = Vec<(u64, Vec<u8>)>;

/// A scripted worker that sends `calls` (stream, HOST_CALL body) after the INVOKE and reads each HOST_RESULT's status
/// (`None` once the broker answers with SESSION_ERROR), then answers CONTINUE if the session is still open.
fn host_call_peer(calls: Calls) -> (UnixDatagram, thread::JoinHandle<Vec<Option<String>>>) {
    host_call_peer_with(calls, |body| wp::HostResult::decode(body).unwrap().status)
}

/// [`host_call_peer`], reading each HOST_RESULT body with `read_result` (WP-D2-02 slice 5: the state methods' values).
fn host_call_peer_with<T: Send + 'static>(
    calls: Calls,
    read_result: fn(&[u8]) -> T,
) -> (UnixDatagram, thread::JoinHandle<Vec<Option<T>>>) {
    let (b, w) = pair();
    let fake = thread::spawn(move || {
        let (h, body) = read(&w).unwrap();
        assert_eq!(h.frame_type, FrameType::Launch);
        let launch = wp::Launch::decode(body.as_slice()).unwrap();
        w.send(&good_hello(&launch)).unwrap();
        consume_ack(&w);
        let (inv, _) = read(&w).unwrap();
        let mut statuses = Vec::new();
        for (stream, call) in calls {
            w.send(&frame(FrameType::HostCall, stream, &call)).unwrap();
            let (h, body) = read(&w).unwrap();
            match h.frame_type {
                FrameType::HostResult => {
                    assert_eq!(h.stream_id, stream, "HOST_RESULT on the call's stream");
                    statuses.push(Some(read_result(&body)));
                }
                FrameType::SessionError => {
                    statuses.push(None);
                    return statuses;
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        let d = wp::Decision {
            kind: 1,
            ..Default::default()
        };
        w.send(&result_frame(
            inv.stream_id,
            wp::hook_result::Result::Decision(d),
        ))
        .unwrap();
        statuses
    });
    (b, fake)
}

fn host_call(id: &[u8], method: u32, args: Vec<u8>) -> Vec<u8> {
    wp::HostCall {
        invocation_id: id.to_vec(),
        method,
        args,
        extensions: Default::default(),
    }
    .encode_to_vec()
}

fn record(level: u32, message: &str, fields: &[(&str, &str)]) -> Vec<u8> {
    wp::LogRecord {
        level,
        message: message.to_owned(),
        fields: fields
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        extensions: Default::default(),
    }
    .encode_to_vec()
}

/// INV-EXT-14 with a scripted peer (the SDK refuses these records before sending, so only a hostile worker sends
/// them). Every record over a bound is refused `EXT_WORKER_RESOURCE_EXCEEDED` and emits nothing; an allowed method
/// with no implementation is `EXT_UNSUPPORTED`, never a fake success; a good record in the same invocation is still
/// emitted, and the invocation's result still counts.
#[test]
fn inv_ext_14_out_of_bounds_records_are_refused() {
    const ID: [u8; 4] = [1, 2, 3, 4];
    let mut crit = wp::LogRecord {
        level: 3,
        message: "x".to_owned(),
        ..Default::default()
    };
    crit.extensions.insert(
        "x".to_owned(),
        wp::Extension {
            critical: true,
            value: Vec::new(),
        },
    );
    let seventeen: Vec<(String, &str)> = (0..17).map(|i| (format!("k{i}"), "v")).collect();
    let seventeen: Vec<(&str, &str)> = seventeen.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    let big_value = "v".repeat(257);
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("over 4 KiB", vec![0x0A; 4097]),
        ("undecodable", vec![0x0A, 0x7F]),
        ("level 0", record(0, "x", &[])),
        ("level 5", record(5, "x", &[])),
        ("message over 1024 bytes", record(3, &"x".repeat(1025), &[])),
        ("control character", record(3, "a\u{1b}[2J", &[])),
        ("17 fields", record(3, "x", &seventeen)),
        ("upper-case key", record(3, "x", &[("Rows", "7")])),
        ("value over 256 bytes", record(3, "x", &[("k", &big_value)])),
        ("control in a value", record(3, "x", &[("k", "a\nb")])),
        ("critical extension", crit.encode_to_vec()),
    ];
    let mut calls: Calls = cases
        .iter()
        .enumerate()
        .map(|(i, (_, args))| (2 * (i as u64 + 1), host_call(&ID, 0x000B, args.clone())))
        .collect();
    let n = calls.len() as u64;
    // allowed by the policy (catalog.list), not implemented yet (0x0002 describe was, until S3.2 implemented it)
    calls.push((2 * (n + 1), host_call(&ID, 0x000F, Vec::new())));
    // paired positive: a record at every bound is emitted
    let key = format!("a{}", "b".repeat(31));
    calls.push((
        2 * (n + 2),
        host_call(
            &ID,
            0x000B,
            record(1, &"y".repeat(1024), &[(key.as_str(), "z")]),
        ),
    ));
    let (b, fake) = host_call_peer(calls);
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    s.set_host_policy(grant(&["log.emit", "catalog.list"]));
    let cap = Capture::default();
    let ctx = bp::InvocationContext {
        invocation_id: ID.to_vec(),
        ..ctx()
    };
    let got = tracing::subscriber::with_default(cap.clone(), || {
        s.invoke(hook("put.admit"), ctx, md(&[]), Duration::from_secs(2))
    });
    assert_eq!(got, Ok(GateOutcome::Continue));
    let statuses = fake.join().unwrap();
    for ((case, _), st) in cases.iter().zip(&statuses) {
        assert_eq!(
            st.as_deref(),
            Some("EXT_WORKER_RESOURCE_EXCEEDED"),
            "{case}"
        );
    }
    assert_eq!(
        statuses[cases.len()..],
        [Some("EXT_UNSUPPORTED".to_owned()), Some(String::new())]
    );
    let ev = cap.plugin_events();
    assert_eq!(ev.len(), 1, "only the record within its bounds: {ev:?}");
    assert_eq!(ev[0].level, tracing::Level::ERROR);
    assert!(!s.is_closed());
}

/// §3.12.2 stream and invocation rules for HOST_CALL: another invocation's id, an empty id, an odd stream, a reused
/// stream and a method outside the u16 range are each a protocol violation (SESSION_ERROR, session closed, the gate
/// fails closed). Paired positive: the same call on a new even stream with the in-flight id is answered.
#[test]
fn inv_ext_14_host_call_stream_and_invocation_rules() {
    const ID: [u8; 4] = [1, 2, 3, 4];
    let ok = || host_call(&ID, 0x000B, record(3, "x", &[]));
    let cases: Vec<(&str, Calls)> = vec![
        (
            "another invocation",
            vec![(2, host_call(&[9, 9, 9, 9], 0x000B, record(3, "x", &[])))],
        ),
        (
            "no invocation id",
            vec![(2, host_call(&[], 0x000B, record(3, "x", &[])))],
        ),
        ("odd stream", vec![(3, ok())]),
        ("reused stream", vec![(2, ok()), (2, ok())]),
        ("lower stream", vec![(4, ok()), (2, ok())]),
        (
            "method above u16",
            vec![(2, host_call(&ID, 0x1_000B, Vec::new()))],
        ),
    ];
    for (case, calls) in cases {
        let k = calls.len();
        let (b, fake) = host_call_peer(calls);
        let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
        s.set_host_policy(grant(&["log.emit"]));
        let ctx = bp::InvocationContext {
            invocation_id: ID.to_vec(),
            ..ctx()
        };
        assert_eq!(
            s.invoke(hook("put.admit"), ctx, md(&[]), Duration::from_secs(2)),
            Err(ExtError::WorkerCrashed),
            "{case}"
        );
        assert!(s.is_closed(), "{case}");
        let statuses = fake.join().unwrap();
        assert_eq!(statuses.len(), k, "{case}: {statuses:?}");
        assert_eq!(
            statuses.last(),
            Some(&None),
            "{case}: ends with SESSION_ERROR"
        );
    }
    // paired positive
    let (b, fake) = host_call_peer(vec![(2, ok()), (4, ok())]);
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    s.set_host_policy(grant(&["log.emit"]));
    let ctx = bp::InvocationContext {
        invocation_id: ID.to_vec(),
        ..ctx()
    };
    assert_eq!(
        s.invoke(hook("put.admit"), ctx, md(&[]), Duration::from_secs(2)),
        Ok(GateOutcome::Continue)
    );
    assert_eq!(
        fake.join().unwrap(),
        [Some(String::new()), Some(String::new())]
    );
}

// ---- WP-D2-02 slice 4: the binding's settings in HELLO_ACK ----

/// A gate that denies with its binding's settings as the reason (or their length, past the 256-byte reason bound).
#[hook("put.admit")]
fn echo_settings(ctx: &MetadataContext) -> Decision {
    match ctx.config_json() {
        j if j.len() <= 200 => Decision::deny(j),
        j => Decision::deny(&format!("len={}", j.len())),
    }
}

/// A gate that denies with its binding's settings digest, in lowercase hex.
#[hook("head.admit")]
fn echo_digest(ctx: &MetadataContext) -> Decision {
    let hex: String = ctx
        .config_digest()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Decision::deny(&hex)
}

/// `{"required":"dataset-id"}` and its SHA-256, computed outside the code under test
/// (`printf '{"required":"dataset-id"}' | sha256sum`; the golden fixture `hello-ack-config.hex` carries the same).
const SETTINGS: &[u8] = br#"{"required":"dataset-id"}"#;
const SETTINGS_SHA256: &str = "581cbb749034f3d0fed7046c6416a063256c198eebc0325e9a9edcc4b73d363b";
/// `printf '{}' | sha256sum`.
const EMPTY_SHA256: &str = "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";

fn configured(settings: &[u8]) -> BrokerOffer {
    BrokerOffer {
        config: BindingConfigOffer {
            settings_json: settings.to_vec(),
        },
        ..offer()
    }
}

/// The two echo gates' answers in one session with `offer`.
fn echoed(offer: &BrokerOffer) -> (Result<GateOutcome, ExtError>, Result<GateOutcome, ExtError>) {
    let (b, w) = pair();
    let worker =
        thread::spawn(move || session::run(w, &[echo_settings::ENTRY, echo_digest::ENTRY], &cfg()));
    let mut s = BrokerSession::start(b, offer, HELLO_DEADLINE, &this_process()).unwrap();
    let t = Duration::from_secs(2);
    let settings = s.invoke(hook("put.admit"), ctx(), md(&[]), t);
    let digest = s.invoke(hook("head.admit"), ctx(), md(&[]), t);
    drop(s);
    assert_eq!(worker.join().unwrap(), Ok(Exit::PeerClosed));
    (settings, digest)
}

/// ALLOW: the real SDK worker's handler sees exactly the offered settings and their SHA-256 (independent oracle:
/// sha256sum), in every invocation of the session; the default offer is a configless binding's `{}`, whose digest
/// the SDK's fixture constant and the broker agree on. Exactly 32 KiB is delivered whole.
#[test]
fn wp_d2_02_the_worker_sees_exactly_the_offered_settings() {
    assert_eq!(
        echoed(&configured(SETTINGS)),
        (
            deny_reason(std::str::from_utf8(SETTINGS).unwrap()),
            deny_reason(SETTINGS_SHA256)
        )
    );
    assert_eq!(
        echoed(&offer()),
        (deny_reason("{}"), deny_reason(EMPTY_SHA256))
    );
    assert_eq!(
        BindingConfigOffer::default().digest(),
        nv_stx_plugin_sdk_rt::config::EMPTY_SETTINGS_DIGEST
    );
    let mut full = vec![b' '; MAX_SETTINGS_JSON - 2];
    full.extend_from_slice(b"{}");
    let (settings, _) = echoed(&configured(&full));
    assert_eq!(settings, deny_reason(&format!("len={MAX_SETTINGS_JSON}")));
}

/// DENY: settings over 32 KiB, not UTF-8 or not a JSON object do not start the session (`EXT_BINDING_INVALID`), and
/// the broker sends nothing, not even `LAUNCH`: they are never truncated or passed on.
#[test]
fn wp_d2_02_settings_outside_the_bounds_do_not_start_the_session() {
    let mut over = vec![b' '; MAX_SETTINGS_JSON - 1];
    over.extend_from_slice(b"{}");
    for (case, settings, want) in [
        ("over 32 KiB", over, ConfigRefusal::TooLarge),
        (
            "not UTF-8",
            b"{\"\xff\":1}".to_vec(),
            ConfigRefusal::NotUtf8,
        ),
        ("an array", b"[1,2]".to_vec(), ConfigRefusal::NotAnObject),
    ] {
        let (b, w) = pair();
        let err = BrokerSession::start(b, &configured(&settings), HELLO_DEADLINE, &this_process())
            .err()
            .unwrap_or_else(|| panic!("{case}: the session started"));
        assert_eq!(err, StartFailure::Config(want), "{case}");
        assert_eq!(err.ext_error(), ExtError::BindingInvalid, "{case}");
        // the broker's end was dropped with the refused session: end of file, so nothing was sent
        assert!(read(&w).is_none(), "{case}: the broker sent a frame");
    }
}

/// The `HELLO_ACK` the broker sends for `{"required":"dataset-id"}` is the hand-assembled golden fixture
/// `hello-ack-config.hex`, byte for byte (F24: the fixture is independent of the codec, its digest from sha256sum).
#[test]
fn wp_d2_02_the_broker_hello_ack_is_the_golden_fixture() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/rpc/fixtures/ext-worker/messages.v1/hello-ack-config.hex");
    let golden: Vec<u8> = std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .flat_map(|l| l.split('#').next().unwrap_or("").split_whitespace())
        .map(|t| u8::from_str_radix(t, 16).unwrap())
        .collect();
    let (b, w) = pair();
    // the fixture agrees feature 1: the fake worker offers it and the broker knows it
    let hello = |l: &wp::Launch| {
        let h = wp::Hello {
            sdk_version: "fake".to_owned(),
            rpc_min: 1,
            rpc_max: 1,
            release_digest: l.release_digest.clone(),
            entry: "fake".to_owned(),
            features: 1,
            features_required: 0,
            spawn_nonce: l.spawn_nonce.clone(),
            extensions: Default::default(),
        };
        frame(FrameType::Hello, 0, &h.encode_to_vec())
    };
    let (tx, rx) = std::sync::mpsc::channel();
    let fake = fake_worker(w, hello, move |s| {
        let (h, body) = read(s).expect("HELLO_ACK");
        assert_eq!(h.frame_type, FrameType::HelloAck);
        tx.send(body).unwrap();
    });
    let offer = BrokerOffer {
        known_features: 1,
        ..configured(SETTINGS)
    };
    let s = BrokerSession::start(b, &offer, HELLO_DEADLINE, &this_process()).unwrap();
    fake.join().unwrap();
    assert_eq!(
        rx.recv().unwrap(),
        golden,
        "the broker's HELLO_ACK differs from hello-ack-config.hex"
    );
    drop(s);
}

// ---- WP-D2-02 slice 6: a plugin-declared error code on a Deny ----

/// A gate that denies naming the code in its `code` metadata, or denies without a code when there is none.
#[hook("get.prepare")]
fn deny_coded(ctx: &MetadataContext) -> Decision {
    match ctx.user_metadata("code") {
        Some(c) => Decision::deny_with_code(c, "dataset-id metadata is required"),
        None => Decision::deny("dataset-id metadata is required"),
    }
}

/// The package's declared codes in the slice 6 tests.
fn declared() -> Vec<String> {
    vec![
        "missing-dataset-id".to_owned(),
        "dataset.too-old".to_owned(),
    ]
}

fn deny_with(code: Option<DenyCode>) -> Result<GateOutcome, ExtError> {
    Ok(GateOutcome::Deny {
        reason: BoundedReason::new("dataset-id metadata is required"),
        code,
    })
}

/// WP-D2-02 slice 6 with the real SDK worker. ALLOW: a declared code reaches `GateOutcome::Deny` as written; a deny
/// without a code has none. DENY: a code the package does not declare is the undeclared marker
/// (`ERR_PLUGIN_CODE_UNDECLARED`), never the plugin's string, and the decision stays Deny; a code without V12's syntax
/// is still a Deny marked undeclared, never an author error, and it denies under every failure policy, required or
/// optional (SEAM-16 INV-EXT-18); a session with no declared codes reports every code undeclared.
#[test]
fn wp_d2_02_a_declared_deny_code_reaches_the_gate_outcome() {
    let (b, w) = pair();
    let worker = thread::spawn(move || session::run(w, &[deny_coded::ENTRY], &cfg()));
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    fn go(
        s: &mut BrokerSession<UnixDatagram>,
        code: Option<&str>,
    ) -> Result<GateOutcome, ExtError> {
        let meta: Vec<(&str, &str)> = code.map(|c| ("code", c)).into_iter().collect();
        s.invoke(
            hook("get.prepare"),
            ctx(),
            md(&meta),
            Duration::from_secs(2),
        )
    }
    // before the declared codes are set, a code is undeclared
    assert_eq!(
        go(&mut s, Some("missing-dataset-id")),
        deny_with(Some(DenyCode::Undeclared))
    );
    s.set_declared_codes(declared());
    for code in ["missing-dataset-id", "dataset.too-old"] {
        assert_eq!(
            go(&mut s, Some(code)),
            deny_with(PluginCode::new(code).map(DenyCode::Declared)),
            "{code}"
        );
    }
    assert_eq!(go(&mut s, None), deny_with(None));
    assert_eq!(
        go(&mut s, Some("other-code")),
        deny_with(Some(DenyCode::Undeclared))
    );
    // SEAM-16 INV-EXT-18: a code without V12's syntax still denies, marked undeclared (nv-stx6's HIGH on #1836). It is
    // never an author error (EXT_HOOK_ERROR), which an optional skip-on-timeout gate's failure policy would skip, so
    // the veto would fail open. DENY under every policy, required or optional, including skip-on-timeout.
    for bad in ["Missing-Dataset-Id", "x", "ERR_PLUGIN_CODE_UNDECLARED"] {
        let got = go(&mut s, Some(bad));
        assert_eq!(got, deny_with(Some(DenyCode::Undeclared)), "{bad}");
        for required in [true, false] {
            for policy in [
                FailurePolicy::Deny,
                FailurePolicy::Queue,
                FailurePolicy::SkipOnTimeout,
                FailurePolicy::RetryThenDeadLetter,
                FailurePolicy::BestEffort,
            ] {
                assert!(
                    matches!(
                        gate::decide(got.clone(), required, policy),
                        GateDecision::Deny {
                            code: ExtError::HookDenied,
                            ..
                        }
                    ),
                    "{bad} required={required} {policy:?}"
                );
            }
        }
    }
    // the session survives the refused codes
    assert_eq!(
        go(&mut s, Some("missing-dataset-id")),
        deny_with(PluginCode::new("missing-dataset-id").map(DenyCode::Declared))
    );
    drop(s);
    assert_eq!(worker.join().unwrap(), Ok(Exit::PeerClosed));
}

/// WP-D2-02 slice 6 with a scripted worker that bypasses the SDK. DENY: a code without V12's syntax on the wire, a
/// declared code with a trailing byte, and an over-long one are the undeclared marker (the decision stays Deny). A
/// code on any other kind is ignored: Continue stays Continue (never a veto, never a grant) and Indeterminate stays
/// Indeterminate. ALLOW: a declared code on the wire is carried.
#[test]
fn wp_d2_02_wire_codes_are_resolved_by_the_broker() {
    use wp::decision::Kind;
    let replies: Vec<(i32, String)> = vec![
        (Kind::Deny as i32, "missing-dataset-id".to_owned()),
        (Kind::Deny as i32, "Bad Code".to_owned()),
        (Kind::Deny as i32, "missing-dataset-id ".to_owned()),
        (Kind::Deny as i32, format!("a{}", "b".repeat(64))),
        (Kind::Continue as i32, "missing-dataset-id".to_owned()),
        (Kind::Indeterminate as i32, "missing-dataset-id".to_owned()),
    ];
    let n = replies.len();
    let (b, w) = pair();
    let fake = fake_worker(w, good_hello, move |s| {
        consume_ack(s);
        for (kind, code) in replies {
            let (h, _) = read(s).unwrap();
            let d = wp::Decision {
                kind,
                reason: "dataset-id metadata is required".to_owned(),
                code,
            };
            s.send(&result_frame(
                h.stream_id,
                wp::hook_result::Result::Decision(d),
            ))
            .unwrap();
        }
    });
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    s.set_declared_codes(declared());
    let got: Vec<_> = (0..n)
        .map(|_| s.invoke(hook("put.admit"), ctx(), md(&[]), Duration::from_secs(2)))
        .collect();
    fake.join().unwrap();
    assert_eq!(
        got,
        [
            deny_with(PluginCode::new("missing-dataset-id").map(DenyCode::Declared)),
            deny_with(Some(DenyCode::Undeclared)),
            deny_with(Some(DenyCode::Undeclared)),
            deny_with(Some(DenyCode::Undeclared)),
            Ok(GateOutcome::Continue),
            Ok(GateOutcome::Indeterminate {
                reason: BoundedReason::new("dataset-id metadata is required")
            }),
        ]
    );
}

/// The hand-written code-syntax vectors (`schemas/records/fixtures/ext/plugin-code-syntax.v1.txt`), which
/// `nv-stx-plugin`'s dev tests also hold V12 to.
fn code_vectors() -> Vec<(bool, String)> {
    include_str!("../../../schemas/records/fixtures/ext/plugin-code-syntax.v1.txt")
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let (verdict, quoted) = l.split_once(' ').unwrap();
            let code = quoted.strip_prefix('"').unwrap().strip_suffix('"').unwrap();
            (verdict == "valid", code.to_owned())
        })
        .collect()
}

/// WP-D2-02 slice 6: the SDK's copy of V12's code rule (`code_syntax_ok` and what `deny_with_code` puts on the wire)
/// and the broker's (`PluginCode`) agree with the hand-written vectors; V12 itself is held to the same file in
/// `nv-stx-plugin` (`v12_and_the_broker_agree_on_the_code_vectors`). Non-vacuous: both verdicts and both edges occur.
#[test]
fn wp_d2_02_the_sdk_and_broker_code_rules_agree_on_the_vectors() {
    use nv_stx_plugin_sdk::decision::code_syntax_ok;
    let vectors = code_vectors();
    assert!(vectors.iter().filter(|(v, _)| *v).count() >= 8);
    assert!(vectors.iter().filter(|(v, _)| !*v).count() >= 15);
    assert!(vectors.iter().any(|(v, c)| *v && c.len() == 64));
    assert!(vectors.iter().any(|(v, c)| !*v && c.len() == 65));
    let (b, w) = pair();
    let worker = thread::spawn(move || session::run(w, &[deny_coded::ENTRY], &cfg()));
    handshake(&b);
    let mut stream = 1;
    for (valid, code) in &vectors {
        assert_eq!(code_syntax_ok(code), *valid, "SDK on {code:?}");
        assert_eq!(
            PluginCode::new(code).is_some(),
            *valid,
            "broker on {code:?}"
        );
        // the SDK's wire answer is always DENY (SEAM-16 INV-EXT-18): the code itself when valid, the refused-code
        // marker otherwise, never an author error that a failure policy could skip; the broker then reads the marker
        // as undeclared
        let input = wp::hook_input::Input::Metadata(wp::MetadataInput {
            user_metadata: [("code".to_owned(), code.clone())].into_iter().collect(),
            content_type: String::new(),
        });
        let (p, _) = call(&b, stream, 0x000A, input);
        stream += 2;
        match p {
            Some(wp::hook_result::Result::Decision(d)) => {
                let want = if *valid { code.as_str() } else { "!" };
                assert_eq!(
                    (d.kind, d.code.as_str()),
                    (wp::decision::Kind::Deny as i32, want),
                    "SDK on {code:?}"
                );
                assert!(*valid || PluginCode::new(&d.code).is_none());
            }
            other => panic!("{code:?}: {other:?}"),
        }
    }
    drop(b);
    assert_eq!(worker.join().unwrap(), Ok(Exit::PeerClosed));
}

fn wire_finding(field_id: &str, code: &str, message: &str) -> wp::FieldError {
    wp::FieldError {
        field_id: field_id.to_owned(),
        code: code.to_owned(),
        message: message.to_owned(),
    }
}

fn verdict_of(verdict: i32, field_errors: Vec<wp::FieldError>) -> wp::hook_result::Result {
    wp::hook_result::Result::ConfigCallback(wp::ConfigCallbackResponse {
        field_errors,
        verdict,
        ..Default::default()
    })
}

/// WP-D2-02 task 3, the broker's own check (fail closed: SEAM-17 §3.16.6 step 8 "never accept"): a worker that
/// bypasses the SDK cannot make the broker accept a missing, unknown or contradictory verdict (a "valid" with extra
/// findings, sent whole or merged from two responses), an "invalid" without a finding or with too many, a finding out
/// of its bounds (an oversized message among them) or repeated, an options page in or instead of a verdict, or a non-
/// verdict answer. Each refusal is paired with an accepted verdict from the same rogue worker: valid, invalid with two
/// findings, invalid with 64 findings at every bound, and responses merged as prost merges them.
#[test]
fn wp_d2_02_config_validate_verdict_from_a_rogue_worker_is_checked() {
    use wp::hook_result::Result as R;
    let (valid, invalid) = (wp::Verdict::Valid as i32, wp::Verdict::Invalid as i32);
    let ok = || wire_finding("level", "OUT_OF_RANGE", "level is 1-9");
    let one = |f: wp::FieldError| verdict_of(invalid, vec![f]);
    let decision = R::Decision(wp::Decision {
        kind: wp::decision::Kind::Continue as i32,
        ..Default::default()
    });
    let with_page = |r: wp::ConfigCallbackResponse| R::ConfigCallback(r).encode_body();
    let refused: Vec<(&str, Vec<u8>)> = vec![
        ("no verdict", verdict_of(0, Vec::new()).encode_body()),
        (
            "no verdict, with a finding",
            verdict_of(0, vec![ok()]).encode_body(),
        ),
        (
            "an unknown verdict",
            verdict_of(3, Vec::new()).encode_body(),
        ),
        (
            "a valid verdict with an extra finding",
            verdict_of(valid, vec![ok()]).encode_body(),
        ),
        (
            "an invalid verdict without a finding",
            verdict_of(invalid, Vec::new()).encode_body(),
        ),
        (
            "65 findings",
            verdict_of(
                invalid,
                (0..65)
                    .map(|i| wire_finding(&format!("f{i}"), "C", "m"))
                    .collect(),
            )
            .encode_body(),
        ),
        (
            "an oversized finding message",
            one(wire_finding("level", "C", &"m".repeat(257))).encode_body(),
        ),
        (
            "an empty message",
            one(wire_finding("level", "C", "")).encode_body(),
        ),
        (
            "a control character in the message",
            one(wire_finding("level", "C", "red\u{1b}[31m")).encode_body(),
        ),
        (
            "an empty field",
            one(wire_finding("", "C", "m")).encode_body(),
        ),
        (
            "a long field",
            one(wire_finding(&"f".repeat(129), "C", "m")).encode_body(),
        ),
        (
            "an empty code",
            one(wire_finding("level", "", "m")).encode_body(),
        ),
        (
            "a long code",
            one(wire_finding("level", &"C".repeat(65), "m")).encode_body(),
        ),
        (
            "a code with a space",
            one(wire_finding("level", "OUT OF RANGE", "m")).encode_body(),
        ),
        (
            "a repeated (field, code)",
            verdict_of(
                invalid,
                vec![ok(), wire_finding("level", "OUT_OF_RANGE", "again")],
            )
            .encode_body(),
        ),
        (
            "a valid verdict carrying a choice",
            with_page(wp::ConfigCallbackResponse {
                verdict: valid,
                options: vec![item("a", "A")],
                ..Default::default()
            }),
        ),
        (
            "a valid verdict carrying a next cursor",
            with_page(wp::ConfigCallbackResponse {
                verdict: valid,
                next_cursor: "p2".into(),
                ..Default::default()
            }),
        ),
        (
            "a valid verdict carrying an options revision",
            with_page(wp::ConfigCallbackResponse {
                verdict: valid,
                options_revision: 1,
                ..Default::default()
            }),
        ),
        (
            "an options page",
            page_of(vec![item("a", "A")]).encode_body(),
        ),
        (
            "a valid verdict merged with a later finding",
            [
                verdict_of(valid, Vec::new()).encode_body(),
                verdict_of(0, vec![ok()]).encode_body(),
            ]
            .concat(),
        ),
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
    // paired positives
    let at_bounds: Vec<wp::FieldError> = (0..64)
        .map(|i| wire_finding(&format!("{i:0>128}"), &"C".repeat(64), &"m".repeat(256)))
        .collect();
    let accepted: Vec<(&str, Vec<u8>, cb::ValidateVerdict)> = vec![
        (
            "valid",
            verdict_of(valid, Vec::new()).encode_body(),
            cb::ValidateVerdict::Valid,
        ),
        (
            "invalid with two findings",
            verdict_of(
                invalid,
                vec![ok(), wire_finding("mode", "UNKNOWN_MODE", "fast or small")],
            )
            .encode_body(),
            cb::ValidateVerdict::Invalid(vec![
                finding("level", "OUT_OF_RANGE", "level is 1-9"),
                finding("mode", "UNKNOWN_MODE", "fast or small"),
            ]),
        ),
        (
            "64 findings at every bound",
            verdict_of(invalid, at_bounds.clone()).encode_body(),
            cb::ValidateVerdict::Invalid(
                at_bounds
                    .iter()
                    .map(|f| finding(&f.field_id, &f.code, &f.message))
                    .collect(),
            ),
        ),
        (
            "a response replaced by a decision, then two responses merged",
            [
                verdict_of(invalid, vec![wire_finding("x", "X", "dropped")]).encode_body(),
                decision.encode_body(),
                verdict_of(0, vec![wire_finding("y", "Y", "kept")]).encode_body(),
                verdict_of(invalid, vec![wire_finding("z", "Z", "kept too")]).encode_body(),
            ]
            .concat(),
            cb::ValidateVerdict::Invalid(vec![
                finding("y", "Y", "kept"),
                finding("z", "Z", "kept too"),
            ]),
        ),
    ];
    let mut bodies: Vec<Vec<u8>> = refused.iter().map(|(_, b)| b.clone()).collect();
    bodies.extend(accepted.iter().map(|(_, b, _)| b.clone()));

    let (b, w) = pair();
    let script = bodies;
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
    let query = validate_query(&[("level", "12")]);
    for (why, _) in &refused {
        assert_eq!(
            s.config_validate(ctx(), &query, DIGEST, Duration::from_secs(2)),
            Err(ExtError::HookError),
            "{why}"
        );
    }
    for (why, _, want) in accepted {
        assert_eq!(
            s.config_validate(ctx(), &query, DIGEST, Duration::from_secs(2)),
            Ok(want),
            "{why}"
        );
    }
    assert!(!s.is_closed());
    s.goaway("test done");
    fake.join().unwrap();
}

// ---- WP-D2-02 slice 5: binding state (0x0006 state_get, 0x0007 state_compare_exchange) and the correlation ----

/// What the state gate's last call answered, as text: "absent", "<version>:<value>", "ok <version>", "mismatch
/// <current>" or the host error's code.
fn state_text(r: Result<String, HostError>) -> String {
    match r {
        Ok(s) => s,
        Err(e) if e.is_version_mismatch() => format!("mismatch {:?}", e.current_version()),
        Err(e) => e.code().to_owned(),
    }
}

/// A gate driven by its metadata: `op` is `get`, `create:<value>`, `replace:<version>:<value>`, `flood` (65 gets,
/// reporting "<index> <code>" of the first refusal) or `corr` (the correlation key in hex, or "none"); `key` is the
/// binding key (default `counter`). It denies with the answer as the reason.
#[hook("put.admit")]
fn state_ops(ctx: &MetadataContext) -> Decision {
    let key = BindingKey::new(ctx.user_metadata("key").unwrap_or("counter")).unwrap();
    let op = ctx.user_metadata("op").unwrap_or("");
    let text = match op.split(':').collect::<Vec<_>>().as_slice() {
        ["get"] => state_text(ctx.state_get(&key).map(|v| match v {
            None => "absent".to_owned(),
            Some((version, value)) => format!("{version}:{}", String::from_utf8_lossy(&value)),
        })),
        ["create", value] => state_text(
            ctx.state_compare_exchange(&key, None, value.as_bytes())
                .map(|v| format!("ok {v}")),
        ),
        ["replace", version, value] => state_text(
            ctx.state_compare_exchange(&key, Some(version.parse().unwrap()), value.as_bytes())
                .map(|v| format!("ok {v}")),
        ),
        ["flood"] => {
            let mut t = "all served".to_owned();
            for i in 0..65 {
                if let Err(e) = ctx.state_get(&key) {
                    t = format!("{i} {}", e.code());
                    break;
                }
            }
            t
        }
        ["corr"] => ctx.correlation_key().map_or("none".to_owned(), |k| {
            k.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
        }),
        other => format!("unknown op {other:?}"),
    };
    Decision::deny(&text)
}

/// The same answers from an `object.committed` observer, which reports through its typed error (WP-D2-02 slice 5:
/// every context has the state methods).
#[hook("object.committed")]
fn state_observer(ev: &CommittedEvent) -> Result<(), Reason> {
    let key = BindingKey::new("seen").unwrap();
    let next = match ev.state_get(&key) {
        Ok(None) => ev.state_compare_exchange(&key, None, b"1"),
        Ok(Some((v, _))) => ev.state_compare_exchange(&key, Some(v), b"n"),
        Err(e) => Err(e),
    };
    match next {
        Ok(_) => Ok(()),
        Err(e) => Err(Reason::new(e.code())),
    }
}

fn caps(names: &[&str]) -> CapabilitySet {
    CapabilitySet::from_names(names.iter().map(|n| CapabilityName::new(n).unwrap()))
}

/// A session with the state gate and observer, `caps` as the binding generation's capabilities and `store` (if any) as
/// the binding's state.
fn state_session(
    caps_held: &[&str],
    store: Option<&MemoryStateStore>,
) -> (
    BrokerSession<UnixDatagram>,
    thread::JoinHandle<Result<Exit, SessionFault>>,
) {
    let (b, w) = pair();
    let worker =
        thread::spawn(move || session::run(w, &[state_ops::ENTRY, state_observer::ENTRY], &cfg()));
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    s.set_host_capabilities(caps(caps_held));
    if let Some(store) = store {
        s.set_state_store(Box::new(store.clone()));
    }
    (s, worker)
}

/// One `put.admit` of the state gate with `pairs` as metadata; the reason it denied with.
fn op(s: &mut BrokerSession<UnixDatagram>, pairs: &[(&str, &str)]) -> Result<String, ExtError> {
    op_with(s, pairs, ctx())
}

fn op_with(
    s: &mut BrokerSession<UnixDatagram>,
    pairs: &[(&str, &str)],
    context: bp::InvocationContext,
) -> Result<String, ExtError> {
    match s.invoke(
        hook("put.admit"),
        context,
        md(pairs),
        Duration::from_secs(5),
    )? {
        GateOutcome::Deny { reason, .. } => Ok(reason.as_str().to_owned()),
        other => panic!("the state gate always denies: {other:?}"),
    }
}

/// ALLOW (the plan's sequence, through the real SDK worker and broker): get on an absent key is `None`; create gives
/// version 1; get returns (1, value); a replace at 1 gives 2. DENY: a replace at the stale version 1 and a create on
/// the existing key are mismatches carrying the current version 2, and the stored value is unchanged (read back through
/// the store itself, an oracle outside the wire). The observer's context reaches the same binding's state.
#[test]
fn wp_d2_02_state_get_and_compare_exchange_allow_and_mismatch() {
    let store = MemoryStateStore::new();
    let (mut s, worker) = state_session(&["state.private"], Some(&store));
    assert_eq!(op(&mut s, &[("op", "get")]).unwrap(), "absent");
    assert_eq!(op(&mut s, &[("op", "create:a")]).unwrap(), "ok 1");
    assert_eq!(op(&mut s, &[("op", "get")]).unwrap(), "1:a");
    assert_eq!(op(&mut s, &[("op", "replace:1:b")]).unwrap(), "ok 2");
    // DENY: a stale version and "create only" on an existing key
    assert_eq!(
        op(&mut s, &[("op", "replace:1:stale")]).unwrap(),
        "mismatch Some(2)"
    );
    assert_eq!(
        op(&mut s, &[("op", "create:again")]).unwrap(),
        "mismatch Some(2)"
    );
    assert_eq!(
        op(&mut s, &[("op", "replace:1:x"), ("key", "never-made")]).unwrap(),
        "mismatch None",
        "a version for an absent key: the current version is none"
    );
    assert_eq!(op(&mut s, &[("op", "get")]).unwrap(), "2:b");
    assert_eq!(store.get(b"counter"), Ok(Some((2, b"b".to_vec()))));
    assert_eq!(store.get(b"never-made"), Ok(None));
    // the observer's context reads and writes the same binding's state, twice
    for _ in 0..2 {
        assert_eq!(
            s.notify(
                hook("object.committed"),
                ctx(),
                bp::CommittedInput::default(),
                Duration::from_secs(5)
            ),
            Ok(())
        );
    }
    assert_eq!(store.get(b"seen"), Ok(Some((2, b"n".to_vec()))));
    assert!(!s.is_closed());
    drop(s);
    assert_eq!(worker.join().unwrap(), Ok(Exit::PeerClosed));
}

/// DENY: without `state.private` (only `log.emit` granted) every state call is `EXT_CAPABILITY_DENIED`, nothing is
/// stored, and the third denial in the session ends it (the existing `CallGate`; the gate fails closed).
#[test]
fn wp_d2_02_state_without_state_private_is_denied_and_the_third_denial_ends_the_session() {
    let store = MemoryStateStore::new();
    let (mut s, worker) = state_session(&["log.emit"], Some(&store));
    assert_eq!(
        op(&mut s, &[("op", "get")]).unwrap(),
        "EXT_CAPABILITY_DENIED"
    );
    assert_eq!(
        op(&mut s, &[("op", "create:a")]).unwrap(),
        "EXT_CAPABILITY_DENIED"
    );
    assert!(!s.is_closed());
    assert_eq!(
        op(&mut s, &[("op", "create:a")]),
        Err(ExtError::WorkerCrashed)
    );
    assert!(s.is_closed());
    assert!(store.is_empty(), "a denied call stores nothing");
    drop(s);
    let r = worker.join().unwrap();
    assert!(
        matches!(r, Err(SessionFault::PeerError(_) | SessionFault::Io(_))),
        "{r:?}"
    );
}

/// S85 (the product binding store's hook path): a unit worker's host grant carries the binding's state store, and
/// installing the grant on the session is what the worker's state calls reach. ALLOW: a grant of `state.private` with
/// a store round-trips through the real SDK worker (create 1, read back, replace 2), the value read back through the
/// store itself. DENY: a store offered with a grant that lacks `state.private` is never installed: the state calls
/// are `EXT_CAPABILITY_DENIED` and the store stays empty; a name the unit does not implement is not granted.
#[test]
fn s85_a_unit_grant_installs_the_binding_state_store_the_worker_reaches() {
    use nv_stx_extension::sandbox::unit_launch::HostGrant;
    let store = MemoryStateStore::new();
    let (b, w) = pair();
    let worker =
        thread::spawn(move || session::run(w, &[state_ops::ENTRY, state_observer::ENTRY], &cfg()));
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    let grant = HostGrant::of(
        &["state.private".to_owned(), "native.map-window".to_owned()],
        None,
    )
    .with_state(Box::new(store.clone()));
    assert!(grant.state.is_some());
    assert!(!grant.capabilities.contains("native.map-window"));
    grant.install(&mut s);
    assert_eq!(op(&mut s, &[("op", "create:a")]).unwrap(), "ok 1");
    assert_eq!(op(&mut s, &[("op", "get")]).unwrap(), "1:a");
    assert_eq!(op(&mut s, &[("op", "replace:1:b")]).unwrap(), "ok 2");
    assert_eq!(store.get(b"counter"), Ok(Some((2, b"b".to_vec()))));
    drop(s);
    assert_eq!(worker.join().unwrap(), Ok(Exit::PeerClosed));
    // DENY: no state.private in the grant: the store is dropped, never installed
    let other = MemoryStateStore::new();
    let grant = HostGrant::of(&["log.emit".to_owned()], None).with_state(Box::new(other.clone()));
    assert!(grant.state.is_none());
    let (b, w) = pair();
    let worker =
        thread::spawn(move || session::run(w, &[state_ops::ENTRY, state_observer::ENTRY], &cfg()));
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    grant.install(&mut s);
    assert_eq!(
        op(&mut s, &[("op", "create:a")]).unwrap(),
        "EXT_CAPABILITY_DENIED"
    );
    assert!(other.is_empty(), "a denied call stores nothing");
    drop(s);
    let _ = worker.join().unwrap();
}

/// DENY: the 65th state call in one invocation is `EXT_WORKER_RESOURCE_EXCEEDED` (64 are served); the count is per
/// invocation, so the next invocation is served 64 again. Paired positive: the 64 before it were served.
#[test]
fn wp_d2_02_the_65th_state_call_in_an_invocation_is_refused() {
    let store = MemoryStateStore::new();
    let (mut s, worker) = state_session(&["state.private"], Some(&store));
    for _ in 0..2 {
        assert_eq!(
            op(&mut s, &[("op", "flood")]).unwrap(),
            "64 EXT_WORKER_RESOURCE_EXCEEDED"
        );
    }
    drop(s);
    assert_eq!(worker.join().unwrap(), Ok(Exit::PeerClosed));
}

/// DENY: with 1,024 keys stored, a new key is `EXT_WORKER_RESOURCE_EXCEEDED` and is not stored; paired positive: a
/// stored key can still be replaced.
#[test]
fn wp_d2_02_the_1025th_key_is_refused() {
    let store = MemoryStateStore::new();
    for i in 0..MEMORY_MAX_KEYS {
        store
            .compare_exchange(format!("k{i}").as_bytes(), None, b"")
            .unwrap();
    }
    let (mut s, worker) = state_session(&["state.private"], Some(&store));
    assert_eq!(
        op(&mut s, &[("op", "create:a")]).unwrap(),
        "EXT_WORKER_RESOURCE_EXCEEDED"
    );
    assert_eq!(store.get(b"counter"), Ok(None));
    assert_eq!(store.len(), MEMORY_MAX_KEYS);
    assert_eq!(
        op(&mut s, &[("op", "replace:1:v"), ("key", "k7")]).unwrap(),
        "ok 2"
    );
    drop(s);
    assert_eq!(worker.join().unwrap(), Ok(Exit::PeerClosed));
}

fn get_args(key: &[u8]) -> Vec<u8> {
    wp::StateGetArgs {
        key: key.to_vec(),
        extensions: Default::default(),
    }
    .encode_to_vec()
}

fn cas_args(key: &[u8], expected: Option<u64>, value: &[u8]) -> Vec<u8> {
    wp::StateCasArgs {
        key: key.to_vec(),
        has_expected: expected.is_some(),
        expected_version: expected.unwrap_or(0),
        value: value.to_vec(),
        extensions: Default::default(),
    }
    .encode_to_vec()
}

/// A session whose scripted worker sends `calls` in one `put.admit`, with `caps` and `store`; the HOST_RESULT bodies,
/// and the invocation's result.
fn scripted_state(
    calls: Calls,
    caps_held: &[&str],
    store: Option<&MemoryStateStore>,
    hook_name: &str,
) -> (Vec<Option<Vec<u8>>>, Result<GateOutcome, ExtError>, bool) {
    let (b, fake) = host_call_peer_with(calls, |body| body.to_vec());
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    s.set_host_capabilities(caps(caps_held));
    if let Some(store) = store {
        s.set_state_store(Box::new(store.clone()));
    }
    let r = s.invoke(hook(hook_name), ctx(), md(&[]), Duration::from_secs(5));
    let closed = s.is_closed();
    (fake.join().unwrap(), r, closed)
}

fn status(body: &Option<Vec<u8>>) -> Option<String> {
    body.as_ref()
        .map(|b| wp::HostResult::decode(b.as_slice()).unwrap().status)
}

/// DENY with a scripted (hostile) worker, which the SDK's own checks do not stop: a 257-byte or empty key, a
/// 257-byte key in an exchange, args with a critical extension and args that do not decode are each
/// `EXT_WORKER_RESOURCE_EXCEEDED`, and nothing is stored. PRESERVE in the same invocation: a 256-byte key with a value
/// of exactly the cap, 61,440 bytes (SEAM-16 §3.12.4, the owner's ruling of 10 November 2026), is stored.
#[test]
fn wp_d2_02_state_calls_over_a_bound_are_refused_and_store_nothing() {
    const ID: [u8; 4] = [1, 2, 3, 4];
    let long = vec![b'k'; 257];
    let max_key = vec![b'k'; 256];
    let mut critical = wp::StateCasArgs {
        key: b"counter".to_vec(),
        value: b"v".to_vec(),
        ..Default::default()
    };
    critical.extensions.insert(
        "x".to_owned(),
        wp::Extension {
            critical: true,
            value: Vec::new(),
        },
    );
    let refused: Vec<(&str, u32, Vec<u8>)> = vec![
        ("get, 257-byte key", 0x0006, get_args(&long)),
        ("get, empty key", 0x0006, get_args(b"")),
        (
            "exchange, 257-byte key",
            0x0007,
            cas_args(&long, None, b"v"),
        ),
        ("exchange, empty key", 0x0007, cas_args(b"", None, b"v")),
        ("critical extension", 0x0007, critical.encode_to_vec()),
        ("undecodable", 0x0006, vec![0x0A, 0x7F]),
    ];
    let mut calls: Calls = refused
        .iter()
        .enumerate()
        .map(|(i, (_, m, a))| (2 * (i as u64 + 1), host_call(&ID, *m, a.clone())))
        .collect();
    let n = calls.len() as u64;
    calls.push((
        2 * (n + 1),
        host_call(
            &ID,
            0x0007,
            cas_args(
                &max_key,
                None,
                &vec![7; nv_stx_extension_api::nvwk::STATE_VALUE_MAX],
            ),
        ),
    ));
    let store = MemoryStateStore::new();
    let (bodies, r, closed) = scripted_state(calls, &["state.private"], Some(&store), "put.admit");
    assert_eq!(r, Ok(GateOutcome::Continue));
    assert!(!closed);
    for ((case, ..), b) in refused.iter().zip(&bodies) {
        assert_eq!(
            status(b).as_deref(),
            Some("EXT_WORKER_RESOURCE_EXCEEDED"),
            "{case}"
        );
    }
    let last = wp::HostResult::decode(bodies[refused.len()].as_ref().unwrap().as_slice()).unwrap();
    assert_eq!(last.status, "");
    let v = wp::StateCasValue::decode(last.value.as_slice()).unwrap();
    assert_eq!((v.swapped, v.version), (true, 1));
    assert_eq!(store.len(), 1, "only the call within its bounds stored");
    assert_eq!(
        store.get(&max_key).unwrap().map(|(v, b)| (v, b.len())),
        Some((1, nv_stx_extension_api::nvwk::STATE_VALUE_MAX))
    );
}

/// SEAM-16 §3.12.4 (owner's ruling, 10 November 2026: value ≤ 61,440 B). DENY over the wire, from a hostile worker the
/// SDK's own check does not stop: a 61,441-byte value (the cap + 1) with the longest key fits one control frame, so the
/// broker reads it and refuses it itself, `EXT_WORKER_RESOURCE_EXCEEDED`. The session stays open, and nothing is
/// stored.
#[test]
fn wp_d2_02_a_value_one_over_the_cap_is_refused_by_the_broker_and_stores_nothing() {
    const ID: [u8; 4] = [1, 2, 3, 4];
    let max_key = vec![b'k'; 256];
    let calls: Calls = vec![(
        2,
        host_call(
            &ID,
            0x0007,
            cas_args(
                &max_key,
                None,
                &vec![7; nv_stx_extension_api::nvwk::STATE_VALUE_MAX + 1],
            ),
        ),
    )];
    let store = MemoryStateStore::new();
    let (bodies, r, closed) = scripted_state(calls, &["state.private"], Some(&store), "put.admit");
    assert_eq!(r, Ok(GateOutcome::Continue));
    assert!(!closed, "a refused call keeps the session");
    assert_eq!(
        status(&bodies[0]).as_deref(),
        Some("EXT_WORKER_RESOURCE_EXCEEDED")
    );
    assert!(store.is_empty());
}

/// DENY: a HOST_CALL over the session's 64 KiB `max_control_body` (here a 65,600-byte value) cannot travel at all: it
/// is a §3.12.2 violation that ends the session (the gate fails closed), and nothing is stored.
#[test]
fn wp_d2_02_a_host_call_over_one_control_frame_ends_the_session_and_stores_nothing() {
    const ID: [u8; 4] = [1, 2, 3, 4];
    let calls: Calls = vec![(
        2,
        host_call(&ID, 0x0007, cas_args(b"counter", None, &vec![7; 65_600])),
    )];
    let store = MemoryStateStore::new();
    let (bodies, r, closed) = scripted_state(calls, &["state.private"], Some(&store), "put.admit");
    assert_eq!(r, Err(ExtError::WorkerCrashed));
    assert!(closed);
    assert_eq!(bodies, [None], "answered with SESSION_ERROR");
    assert!(store.is_empty());
}

/// DENY: with `state.private` granted but no store the state methods are `EXT_UNSUPPORTED`, never a fake success.
/// Paired positive: the same calls with a store are answered OK.
#[test]
fn wp_d2_02_without_a_store_the_state_methods_are_unsupported() {
    const ID: [u8; 4] = [1, 2, 3, 4];
    let calls = || -> Calls {
        vec![
            (2, host_call(&ID, 0x0006, get_args(b"counter"))),
            (4, host_call(&ID, 0x0007, cas_args(b"counter", None, b"v"))),
        ]
    };
    let (bodies, r, _) = scripted_state(calls(), &["state.private"], None, "put.admit");
    assert_eq!(r, Ok(GateOutcome::Continue));
    assert_eq!(
        bodies.iter().map(status).collect::<Vec<_>>(),
        [
            Some("EXT_UNSUPPORTED".to_owned()),
            Some("EXT_UNSUPPORTED".to_owned())
        ]
    );
    let store = MemoryStateStore::new();
    let (bodies, _, _) = scripted_state(calls(), &["state.private"], Some(&store), "put.admit");
    assert_eq!(
        bodies.iter().map(status).collect::<Vec<_>>(),
        [Some(String::new()), Some(String::new())]
    );
    assert_eq!(store.get(b"counter"), Ok(Some((1, b"v".to_vec()))));
}

/// INV-EXT-14/INV-EXT-32 with `set_host_capabilities` (the review's M1: the allowlist is per (binding generation,
/// hook), computed per exchange): with `source.read` and `state.private` held, a `put.admit` (no byte access) may call
/// state_get but not read_range (`EXT_CAPABILITY_DENIED`, masked away); a `put.inspect` (byte hook) may call read_range
/// (allowed past the allowlist, then `EXT_HANDLE_INVALID`: the call names no handle, and S3.2 issues Source handles to
/// `object.committed` and `object.pre-publish` only).
#[test]
fn wp_d2_02_host_capabilities_are_masked_for_each_hook() {
    const ID: [u8; 4] = [1, 2, 3, 4];
    let store = MemoryStateStore::new();
    let held = ["source.read", "state.private"];
    let (bodies, _, _) = scripted_state(
        vec![
            (2, host_call(&ID, 0x0001, Vec::new())),
            (4, host_call(&ID, 0x0006, get_args(b"counter"))),
        ],
        &held,
        Some(&store),
        "put.admit",
    );
    assert_eq!(
        bodies.iter().map(status).collect::<Vec<_>>(),
        [
            Some("EXT_CAPABILITY_DENIED".to_owned()),
            Some(String::new())
        ]
    );
    let (bodies, _, _) = scripted_state(
        vec![(2, host_call(&ID, 0x0001, Vec::new()))],
        &held,
        Some(&store),
        "put.inspect",
    );
    assert_eq!(
        bodies.iter().map(status).collect::<Vec<_>>(),
        [Some("EXT_HANDLE_INVALID".to_owned())]
    );
}

/// The golden pair: with `counter` at version 1, the broker answers `host-call-state-cas.hex` (sent by the scripted
/// worker for the invocation DE AD BE EF) with exactly `host-result-state-cas.hex`, and the store holds version 2.
#[test]
fn wp_d2_02_the_state_exchange_answer_is_the_golden_host_result() {
    let fixture = |name: &str| -> Vec<u8> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../schemas/rpc/fixtures/ext-worker/messages.v1")
            .join(name);
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .flat_map(|l| l.split('#').next().unwrap_or("").split_whitespace())
            .map(|t| u8::from_str_radix(t, 16).unwrap())
            .collect()
    };
    let store = MemoryStateStore::new();
    store.compare_exchange(b"counter", None, b"1").unwrap();
    let (b, fake) = host_call_peer_with(vec![(2, fixture("host-call-state-cas.hex"))], |body| {
        body.to_vec()
    });
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    s.set_host_capabilities(caps(&["state.private"]));
    s.set_state_store(Box::new(store.clone()));
    let context = bp::InvocationContext {
        invocation_id: vec![0xDE, 0xAD, 0xBE, 0xEF],
        ..ctx()
    };
    assert_eq!(
        s.invoke(hook("put.admit"), context, md(&[]), Duration::from_secs(5)),
        Ok(GateOutcome::Continue)
    );
    assert_eq!(
        fake.join().unwrap(),
        [Some(fixture("host-result-state-cas.hex"))]
    );
    assert_eq!(store.get(b"counter"), Ok(Some((2, b"2".to_vec()))));
}

/// ALLOW: a 16-byte correlation reaches the handler's `correlation_key()`; an empty one is `None`. DENY: the broker
/// refuses to send a correlation of 15 or 17 bytes, or 16 zero bytes (`EXT_HOOK_ERROR`, nothing sent, the session
/// stays open), and the next invocation is answered as usual.
#[test]
fn wp_d2_02_the_correlation_reaches_correlation_key() {
    let (mut s, worker) = state_session(&["state.private"], None);
    let with = |c: Vec<u8>| bp::InvocationContext {
        correlation: c,
        ..ctx()
    };
    let id: Vec<u8> = (0x10..0x20).collect();
    assert_eq!(
        op_with(&mut s, &[("op", "corr")], with(id)).unwrap(),
        "101112131415161718191a1b1c1d1e1f"
    );
    assert_eq!(
        op_with(&mut s, &[("op", "corr")], with(Vec::new())).unwrap(),
        "none"
    );
    for bad in [vec![0x10; 15], vec![0x10; 17], vec![0; 16]] {
        let n = bad.len();
        assert_eq!(
            op_with(&mut s, &[("op", "corr")], with(bad)),
            Err(ExtError::HookError),
            "{n} bytes"
        );
        assert!(!s.is_closed(), "{n} bytes: nothing was sent");
    }
    let mut one = vec![0u8; 16];
    one[0] = 1;
    assert_eq!(
        op_with(&mut s, &[("op", "corr")], with(one)).unwrap(),
        "01000000000000000000000000000000"
    );
    drop(s);
    assert_eq!(worker.join().unwrap(), Ok(Exit::PeerClosed));
}

// ---- WP-D2-02 slice 7: plugin metrics, host method 0x000A emit_metric ----

/// The binding the metric tests serve: 16 bytes of 0x5A. Its SEAM-02 text form, computed outside the code under test
/// (Crockford base32 of the 130-bit value, by hand in Python), is [`METRIC_BINDING_TEXT`].
const METRIC_BINDING: [u8; 16] = [0x5A; 16];
const METRIC_BINDING_TEXT: &str = "bd_2tb9d5mpjtb9d5mpjtb9d5mpjt";

/// The approved set: the counter `rows_seen` and the gauge `queue_depth`.
fn metric_set() -> DeclaredMetrics {
    DeclaredMetrics::new(
        BindingId::from_bytes(METRIC_BINDING).unwrap(),
        vec![
            DeclaredMetric {
                name: "rows_seen".to_owned(),
                kind: MetricKind::Counter,
            },
            DeclaredMetric {
                name: "queue_depth".to_owned(),
                kind: MetricKind::Gauge,
            },
        ],
    )
    .unwrap()
}

/// A gate that adds 3 to the counter and sets the gauge to -5, and denies with "<first> <second>", each "ok" or the
/// host error's code.
#[hook("head.admit")]
fn metric_pair(ctx: &MetadataContext) -> Decision {
    let r = |x: Result<(), HostError>| x.map_or_else(|e| e.code().to_owned(), |()| "ok".to_owned());
    let a = r(ctx.emit_counter("rows_seen", 3));
    let b = r(ctx.emit_metric("queue_depth", -5));
    Decision::deny(&format!("{a} {b}"))
}

/// A gate that adds 1 to the counter 64 times (the per-invocation cap) and denies with "<index> <code>" at the first
/// refusal, or continues.
#[hook("put.admit")]
fn metric_burst(ctx: &MetadataContext) -> Decision {
    for i in 0..64 {
        if let Err(e) = ctx.emit_counter("rows_seen", 1) {
            return Decision::deny(&format!("{i} {}", e.code()));
        }
    }
    Decision::Continue
}

impl Capture {
    /// The metric events (target `nvstx.plugin.metric`), in order.
    fn metric_events(&self) -> Vec<Captured> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.target == METRIC_TARGET)
            .cloned()
            .collect()
    }
}

/// A session serving the metric gates, with `caps_held` and, when `with_set`, the approved set.
fn metric_session(
    caps_held: &[&str],
    with_set: bool,
) -> (
    BrokerSession<UnixDatagram>,
    thread::JoinHandle<Result<Exit, SessionFault>>,
) {
    let (b, w) = pair();
    let worker =
        thread::spawn(move || session::run(w, &[metric_pair::ENTRY, metric_burst::ENTRY], &cfg()));
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    s.set_host_capabilities(caps(caps_held));
    if with_set {
        s.set_metrics(metric_set());
    }
    (s, worker)
}

fn metric_gate(s: &mut BrokerSession<UnixDatagram>, h: &str) -> Result<GateOutcome, ExtError> {
    s.invoke(hook(h), ctx(), md(&[]), Duration::from_secs(5))
}

/// ALLOW (the real SDK worker): with `metric.emit` and the approved set, a counter delta of 3 and a gauge of -5 are
/// answered OK and emit exactly one `nvstx.plugin.metric` event each, at INFO, with the DECLARED name, the kind, the
/// value, the typed binding text, zero dropped and refused counts and the untrusted marker; no `help` and no hook or
/// invocation field. DENY: without `metric.emit` both calls are `EXT_CAPABILITY_DENIED` and nothing is emitted; with
/// `metric.emit` but no approved set both are `EXT_UNSUPPORTED` and nothing is emitted.
#[test]
fn wp_d2_02_declared_metrics_are_emitted_with_the_declared_name_and_the_binding() {
    let cap = Capture::default();
    let (mut s, worker) = metric_session(&["metric.emit"], true);
    let got = tracing::subscriber::with_default(cap.clone(), || metric_gate(&mut s, "head.admit"));
    assert_eq!(got, deny_reason("ok ok"));
    let ev = cap.metric_events();
    assert_eq!(ev.len(), 2, "{ev:?}");
    for (e, (name, kind, value)) in ev.iter().zip([
        ("rows_seen", "counter", "3"),
        ("queue_depth", "gauge", "-5"),
    ]) {
        assert_eq!(e.level, tracing::Level::INFO);
        let want: BTreeMap<String, String> = [
            ("name", name),
            ("kind", kind),
            ("value", value),
            ("binding", METRIC_BINDING_TEXT),
            ("dropped", "0"),
            ("refused", "0"),
            ("plugin_untrusted", "true"),
        ]
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
        assert_eq!(e.fields, want, "exactly these fields");
    }
    drop(s);
    assert_eq!(worker.join().unwrap(), Ok(Exit::PeerClosed));
    // DENY: no metric.emit (two denials; the session stays open)
    let cap = Capture::default();
    let (mut s, worker) = metric_session(&[], true);
    let got = tracing::subscriber::with_default(cap.clone(), || metric_gate(&mut s, "head.admit"));
    assert_eq!(
        got,
        deny_reason("EXT_CAPABILITY_DENIED EXT_CAPABILITY_DENIED")
    );
    assert!(!s.is_closed());
    assert!(cap.metric_events().is_empty());
    drop(s);
    assert_eq!(worker.join().unwrap(), Ok(Exit::PeerClosed));
    // DENY: metric.emit, but no approved set
    let cap = Capture::default();
    let (mut s, worker) = metric_session(&["metric.emit"], false);
    let got = tracing::subscriber::with_default(cap.clone(), || metric_gate(&mut s, "head.admit"));
    assert_eq!(got, deny_reason("EXT_UNSUPPORTED EXT_UNSUPPORTED"));
    assert!(cap.metric_events().is_empty());
    drop(s);
    assert_eq!(worker.join().unwrap(), Ok(Exit::PeerClosed));
}

fn emit_args(name: &str, value: i64, kind: u32) -> Vec<u8> {
    wp::EmitMetricArgs {
        name: name.to_owned(),
        value,
        kind,
        extensions: Default::default(),
    }
    .encode_to_vec()
}

/// What [`scripted_metrics`] observed: the statuses (`None` once the session ended), the outcome, the metric events,
/// and whether the session is closed.
type Scripted = (
    Vec<Option<String>>,
    Result<GateOutcome, ExtError>,
    Vec<Captured>,
    bool,
);

/// One invocation of a scripted worker's metric calls (the SDK refuses most of these before sending, so only a hostile
/// worker sends them), with `metric.emit` and the approved set.
fn scripted_metrics(args: Vec<Vec<u8>>) -> Scripted {
    const ID: [u8; 4] = [1, 2, 3, 4];
    let calls: Calls = args
        .into_iter()
        .enumerate()
        .map(|(i, a)| (2 * (i as u64 + 1), host_call(&ID, 0x000A, a)))
        .collect();
    let (b, fake) = host_call_peer(calls);
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    s.set_host_capabilities(caps(&["metric.emit"]));
    s.set_metrics(metric_set());
    let cap = Capture::default();
    let context = bp::InvocationContext {
        invocation_id: ID.to_vec(),
        ..ctx()
    };
    let got = tracing::subscriber::with_default(cap.clone(), || {
        s.invoke(hook("put.admit"), context, md(&[]), Duration::from_secs(5))
    });
    let statuses = fake.join().unwrap();
    (statuses, got, cap.metric_events(), s.is_closed())
}

/// The SEAM-18 owner's conditions. DENY, each refused with no event of its own: an undeclared name
/// (`EXT_CAPABILITY_DENIED`), a counter sent as a gauge and a negative counter delta (`EXT_WORKER_RESOURCE_EXCEEDED`, not
/// denials). ALLOW: the next accepted call emits one event with the declared name and `refused = 3`; after two more
/// bound refusals (args over 128 bytes, refused before they are read; a critical extension) the next event carries
/// `refused = 2`. The session stays open, and no event names the undeclared string.
#[test]
fn wp_d2_02_refused_metric_calls_are_counted_into_the_next_event() {
    let mut crit = wp::EmitMetricArgs {
        name: "rows_seen".to_owned(),
        value: 1,
        kind: 1,
        ..Default::default()
    };
    crit.extensions.insert(
        "x".to_owned(),
        wp::Extension {
            critical: true,
            value: Vec::new(),
        },
    );
    let (statuses, got, ev, closed) = scripted_metrics(vec![
        emit_args("not_declared", 1, 1),
        emit_args("rows_seen", 1, 2),
        emit_args("rows_seen", -1, 1),
        emit_args("queue_depth", 7, 2),
        vec![0x0A; 129],
        crit.encode_to_vec(),
        emit_args("rows_seen", 1, 1),
    ]);
    let s = |x: &str| Some(x.to_owned());
    assert_eq!(
        statuses,
        [
            s("EXT_CAPABILITY_DENIED"),
            s("EXT_WORKER_RESOURCE_EXCEEDED"),
            s("EXT_WORKER_RESOURCE_EXCEEDED"),
            s(""),
            s("EXT_WORKER_RESOURCE_EXCEEDED"),
            s("EXT_WORKER_RESOURCE_EXCEEDED"),
            s(""),
        ]
    );
    assert_eq!(got, Ok(GateOutcome::Continue));
    assert!(!closed);
    let f = |e: &Captured, k: &str| e.fields.get(k).cloned().unwrap_or_default();
    assert_eq!(ev.len(), 2, "{ev:?}");
    assert_eq!(
        (
            f(&ev[0], "name"),
            f(&ev[0], "value"),
            f(&ev[0], "refused"),
            f(&ev[0], "dropped")
        ),
        (
            "queue_depth".to_owned(),
            "7".to_owned(),
            "3".to_owned(),
            "0".to_owned()
        )
    );
    assert_eq!(
        (f(&ev[1], "name"), f(&ev[1], "refused")),
        ("rows_seen".to_owned(), "2".to_owned())
    );
    assert!(
        ev.iter()
            .all(|e| !format!("{:?}", e.fields).contains("not_declared"))
    );
}

/// DENY: three undeclared names in one session: the first two are `EXT_CAPABILITY_DENIED` and the session goes on, the
/// third is answered and ends the session (the gate fails closed, the worker is replaced); nothing is emitted.
#[test]
fn wp_d2_02_the_third_undeclared_metric_name_ends_the_session() {
    let (statuses, got, ev, closed) = scripted_metrics(vec![
        emit_args("a", 1, 1),
        emit_args("b", 1, 1),
        emit_args("nvstx_rows", 1, 1),
    ]);
    assert_eq!(statuses, vec![Some("EXT_CAPABILITY_DENIED".to_owned()); 3]);
    assert_eq!(got, Err(ExtError::WorkerCrashed));
    assert!(closed);
    assert!(ev.is_empty());
}

/// DENY: the 65th metric call of one invocation is `EXT_WORKER_RESOURCE_EXCEEDED`; PRESERVE: the 64 before it each
/// emitted one event, and the session stays open.
#[test]
fn wp_d2_02_the_65th_metric_call_in_an_invocation_is_refused() {
    let (statuses, got, ev, closed) =
        scripted_metrics((0..65).map(|_| emit_args("rows_seen", 1, 1)).collect());
    assert_eq!(statuses.len(), 65);
    assert!(statuses[..64].iter().all(|x| x.as_deref() == Some("")));
    assert_eq!(
        statuses[64].as_deref(),
        Some("EXT_WORKER_RESOURCE_EXCEEDED")
    );
    assert_eq!(got, Ok(GateOutcome::Continue));
    assert!(!closed);
    assert_eq!(ev.len(), 64);
}

/// The SEAM-16 owner's clarification (10 November 2026), with the real SDK worker: four invocations of 64 counter calls
/// are 256 events in one window; the 257th call, in the fifth invocation, is answered `EXT_WORKER_RESOURCE_EXCEEDED` and
/// the session stays open (not a denial; nothing logged for it). After the window, the next event carries
/// `dropped = 1`.
#[test]
fn wp_d2_02_the_257th_metric_event_in_a_window_is_refused_and_counted() {
    let cap = Capture::default();
    let (mut s, worker) = metric_session(&["metric.emit"], true);
    tracing::subscriber::with_default(cap.clone(), || {
        let start = std::time::Instant::now();
        for _ in 0..4 {
            assert_eq!(metric_gate(&mut s, "put.admit"), Ok(GateOutcome::Continue));
        }
        assert_eq!(
            metric_gate(&mut s, "put.admit"),
            deny_reason("0 EXT_WORKER_RESOURCE_EXCEEDED")
        );
        let took = start.elapsed();
        assert!(
            took < METRIC_WINDOW,
            "harness: 257 calls took {took:?}, longer than the window (NO DATA, not a verdict)"
        );
        assert!(!s.is_closed());
        assert_eq!(cap.metric_events().len(), 256);
        thread::sleep(METRIC_WINDOW + Duration::from_millis(50));
        assert_eq!(metric_gate(&mut s, "put.admit"), Ok(GateOutcome::Continue));
    });
    let ev = cap.metric_events();
    assert_eq!(ev.len(), 256 + 64);
    let f = |e: &Captured, k: &str| e.fields.get(k).cloned().unwrap_or_default();
    assert!(ev[..256].iter().all(|e| f(e, "dropped") == "0"));
    assert_eq!(
        (f(&ev[256], "dropped"), f(&ev[256], "refused")),
        ("1".to_owned(), "0".to_owned())
    );
    assert_eq!(f(&ev[257], "dropped"), "0", "carried once");
    drop(s);
    assert_eq!(worker.join().unwrap(), Ok(Exit::PeerClosed));
}

// ---- WP-D2-02 task 3 with slices 3-7: a configuration callback makes no host call (SEAM-16 INV-EXT-47) ----

/// Which exchange a scripted worker's host call arrives in.
#[derive(Clone, Copy, Debug)]
enum Exchange {
    /// A `put.admit` gate invocation.
    Gate,
    /// A `config.options` callback.
    Options,
    /// A `config.validate` callback.
    Validate,
}

/// Every implemented host method, each call well formed and within its bounds: `log`, `state_get`,
/// `state_compare_exchange` and `emit_metric` (a declared counter).
fn every_host_call() -> Vec<(&'static str, u32, Vec<u8>)> {
    vec![
        ("log", 0x000B, record(3, "from a callback", &[])),
        ("state_get", 0x0006, get_args(b"counter")),
        (
            "state_compare_exchange",
            0x0007,
            cas_args(b"counter", None, b"v"),
        ),
        ("emit_metric", 0x000A, emit_args("rows_seen", 1, 1)),
    ]
}

/// What one exchange observed when its scripted worker made one host call.
struct HostCallSeen {
    /// The exchange's result: a gate's outcome, `None` for a callback's answer, or the error.
    outcome: Result<Option<GateOutcome>, ExtError>,
    /// The HOST_RESULT statuses; `None` once the broker answered SESSION_ERROR instead.
    statuses: Vec<Option<String>>,
    /// Plugin log events (`nvstx_plugin`) the broker emitted.
    logs: usize,
    /// Plugin metric events (`nvstx.plugin.metric`) the broker emitted.
    metrics: usize,
    /// Keys in the binding's state store afterwards (an oracle outside the wire).
    stored: usize,
    closed: bool,
}

/// One `exchange` whose scripted worker makes the host call `method(args)` in it. The session holds every capability
/// the call needs (`log.emit`, `state.private`, `metric.emit`), a state store and the approved metric set, so nothing
/// but the kind of exchange decides whether the call is served.
fn host_call_during(exchange: Exchange, method: u32, args: Vec<u8>) -> HostCallSeen {
    const ID: [u8; 4] = [1, 2, 3, 4];
    let (b, fake) = host_call_peer(vec![(2, host_call(&ID, method, args))]);
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    s.set_host_policy(grant(&["log.emit", "state.private", "metric.emit"]));
    let store = MemoryStateStore::new();
    s.set_state_store(Box::new(store.clone()));
    s.set_metrics(metric_set());
    let cap = Capture::default();
    let context = bp::InvocationContext {
        invocation_id: ID.to_vec(),
        ..ctx()
    };
    let t = Duration::from_secs(2);
    let outcome = tracing::subscriber::with_default(cap.clone(), || match exchange {
        Exchange::Gate => s.invoke(hook("put.admit"), context, md(&[]), t).map(Some),
        Exchange::Options => s
            .config_options(context, &options_query("region", 10), DIGEST, t)
            .map(|_| None),
        Exchange::Validate => s
            .config_validate(context, &validate_query(&[("level", "5")]), DIGEST, t)
            .map(|_| None),
    });
    let statuses = fake.join().unwrap();
    HostCallSeen {
        outcome,
        statuses,
        logs: cap.plugin_events().len(),
        metrics: cap.metric_events().len(),
        stored: store.len(),
        closed: s.is_closed(),
    }
}

/// SEAM-16 INV-EXT-47 DENY: a configuration callback gets no host handle and is side-effect free, so a worker that
/// bypasses the SDK and makes a host call during `config.options` or `config.validate` is refused as a §3.12.2
/// violation before the call is read: SESSION_ERROR and never a HOST_RESULT, the session ends, the callback fails
/// `EXT_WORKER_CRASHED` (an unavailable resolver or validator, never a page or "valid"), and nothing is served: no log
/// event, no metric event, no state read answered and no key stored, although every capability is held.
#[test]
fn inv_ext_47_a_host_call_during_a_configuration_callback_is_refused_and_serves_nothing() {
    for exchange in [Exchange::Options, Exchange::Validate] {
        for (name, method, args) in every_host_call() {
            let seen = host_call_during(exchange, method, args);
            let case = format!("{exchange:?} {name}");
            assert_eq!(seen.outcome, Err(ExtError::WorkerCrashed), "{case}");
            assert!(seen.closed, "{case}: the session ends");
            assert_eq!(
                seen.statuses,
                [None],
                "{case}: answered SESSION_ERROR, never a HOST_RESULT"
            );
            assert_eq!(
                (seen.logs, seen.metrics, seen.stored),
                (0, 0, 0),
                "{case}: nothing served"
            );
        }
    }
}

/// SEAM-16 INV-EXT-47 ALLOW twin: the same host calls, from the same scripted worker with the same capabilities, store
/// and metric set, are served during a gate invocation (WP-D2-02 slices 3, 5 and 7): each is answered OK, the log and
/// the metric are emitted once, the exchange stores its key, and the gate's own answer still counts.
#[test]
fn inv_ext_47_the_same_host_calls_during_a_gate_are_served() {
    for (name, method, args) in every_host_call() {
        let seen = host_call_during(Exchange::Gate, method, args);
        assert_eq!(seen.outcome, Ok(Some(GateOutcome::Continue)), "{name}");
        assert!(!seen.closed, "{name}");
        assert_eq!(seen.statuses, [Some(String::new())], "{name}: served OK");
        let served = match method {
            0x000B => (1, 0, 0),
            0x000A => (0, 1, 0),
            0x0007 => (0, 0, 1),
            _ => (0, 0, 0),
        };
        assert_eq!((seen.logs, seen.metrics, seen.stored), served, "{name}");
    }
}
