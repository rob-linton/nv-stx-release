//! S3.2 (WP-D2-02) `describe`, host method 0x0002 (capability `metadata.read`; SEAM-16 §3.12.4, §3.14.3 handles), at
//! the grant boundary, through the real broker `BrokerSession` over a `SOCK_SEQPACKET` pair. CT-EXT-37's handle rule
//! for `describe`: forged, foreign, expired and revoked handles fail.
//!
//! ALLOW: a hook reads the metadata of the object it was invoked on, through its own handle (the real SDK worker, and
//! a scripted worker for `object.committed`).
//! DENY, each refused `EXT_HANDLE_INVALID` with an empty value (nothing of any object revealed), the session staying
//! open: the handle of an object in another bucket or another namespace (issued by another session, which is another
//! binding), a handle of an earlier invocation (revoked when it ended; kept by a real SDK plugin), and forged handles
//! (another slot, generation, kind, length or session tag). Without `metadata.read` no handle is issued, a handle the
//! caller put in the input is not forwarded, and a call is `EXT_CAPABILITY_DENIED`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::collections::BTreeMap;
use std::os::unix::net::UnixDatagram;
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use nv_stx_extension::rpc::hello::BrokerOffer;
use nv_stx_extension::rpc::proto as bp;
use nv_stx_extension::rpc::session::{BrokerSession, HELLO_DEADLINE};
use nv_stx_extension::sandbox::peer::ExpectedPeer;
use nv_stx_extension_api::capability::{CapabilityName, CapabilitySet};
use nv_stx_extension_api::dispatch::PrePublishOutcome;
use nv_stx_extension_api::hooks::HookId;
use nv_stx_plugin_sdk::prelude::*;
use nv_stx_plugin_sdk_rt::frame::{FrameHeader, FrameType, decode_header, encode_header};
use nv_stx_plugin_sdk_rt::proto as wp;
use nv_stx_plugin_sdk_rt::session::{self, Exit, WorkerConfig};
use prost::Message;
use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};

const NONCE: [u8; 32] = [0x11; 32];
const DIGEST: [u8; 32] = [0x22; 32];
const ID: [u8; 4] = [1, 2, 3, 4];

fn this_process() -> ExpectedPeer {
    ExpectedPeer {
        pid: rustix::process::getpid().as_raw_nonzero().get(),
        uid: rustix::process::getuid().as_raw(),
    }
}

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
        entry: "describe-test".to_owned(),
        features: 0,
        features_required: 0,
    }
}

fn caps(names: &[&str]) -> CapabilitySet {
    CapabilitySet::from_names(names.iter().map(|n| CapabilityName::new(n).unwrap()))
}

fn hook(name: &str) -> HookId {
    HookId::from_name(name).unwrap()
}

fn ctx() -> bp::InvocationContext {
    bp::InvocationContext {
        invocation_id: ID.to_vec(),
        hook: 0,
        binding_set_generation: 7,
        deadline_ms: 0,
        correlation: Vec::new(),
    }
}

fn meta(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn candidate(bucket: &str, key: &str, size: u64, ds: &str) -> bp::CandidateInput {
    bp::CandidateInput {
        bucket: bucket.to_owned(),
        key: key.to_owned(),
        size,
        content_type: "text/csv".to_owned(),
        user_metadata: meta(&[("dataset-id", ds)]),
        source_handle: Vec::new(),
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

fn read(s: &UnixDatagram) -> Option<(FrameHeader, Vec<u8>)> {
    let mut buf = vec![0u8; 24 + (1 << 20) + 1];
    let n = s.recv(&mut buf).unwrap();
    if n == 0 {
        return None;
    }
    let h = decode_header(&buf[..n], 1 << 20).unwrap();
    Some((h, buf[24..n].to_vec()))
}

// ---- the real SDK worker ----

/// A handle a plugin keeps past its invocation (the stale-handle case).
static KEPT: Mutex<Option<SourceHandle>> = Mutex::new(None);

/// A test plugin's `object.pre-publish` gate, written against the public SDK prelude only: on key `describe` it
/// proposes what `describe` answered for its own handle (or `none` without one, or the error code); on `keep` it keeps
/// its handle; on `stale` it describes the kept handle of an earlier invocation.
#[hook("object.pre-publish")]
fn described(c: &CandidateContext) -> Result<PrePublish, Reason> {
    let shown = |r: Result<PermittedMetadata, HostError>| match r {
        Ok(m) => format!(
            "{};{};{};{};{}",
            m.bucket,
            m.key,
            m.size,
            m.content_type,
            m.user_metadata
                .get("dataset-id")
                .map_or("-", String::as_str)
        ),
        Err(e) => format!("err {}", e.code()),
    };
    let v = match (c.key(), c.source()) {
        ("keep", Some(h)) => {
            *KEPT.lock().unwrap() = Some(h.clone());
            "kept".to_owned()
        }
        ("stale", Some(_)) => match KEPT.lock().unwrap().as_ref() {
            Some(old) => shown(c.describe(old)),
            None => "nothing kept".to_owned(),
        },
        (_, Some(h)) => shown(c.describe(h)),
        (_, None) => "none".to_owned(),
    };
    Ok(PrePublish::metadata([("described", v)]))
}

fn sdk_session(
    held: &[&str],
) -> (
    BrokerSession<UnixDatagram>,
    thread::JoinHandle<Result<Exit, session::SessionFault>>,
) {
    let (b, w) = pair();
    let worker = thread::spawn(move || session::run(w, &[described::ENTRY], &cfg()));
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    s.set_host_capabilities(caps(held));
    (s, worker)
}

/// The value the gate proposed for `described`.
fn proposed(s: &mut BrokerSession<UnixDatagram>, input: bp::CandidateInput) -> String {
    match s
        .pre_publish(
            hook("object.pre-publish"),
            ctx(),
            input,
            Duration::from_secs(5),
        )
        .unwrap()
    {
        PrePublishOutcome::Publish { metadata } => {
            assert_eq!(metadata.len(), 1, "{metadata:?}");
            assert_eq!(metadata[0].0, b"described");
            String::from_utf8(metadata[0].1.clone()).unwrap()
        }
        other => panic!("the gate always proposes: {other:?}"),
    }
}

/// ALLOW through the real SDK worker: with `metadata.read`, the gate's own handle describes exactly the candidate it
/// was invoked on, for each invocation. DENY: the handle a plugin kept from an earlier invocation is
/// `EXT_HANDLE_INVALID` (revoked when that invocation ended), and the session stays open; the next invocation's own
/// handle still works.
#[test]
fn s32_describe_answers_the_granted_object_and_refuses_a_kept_handle() {
    let (mut s, worker) = sdk_session(&["metadata.read"]);
    assert_eq!(
        proposed(&mut s, candidate("b1", "describe", 65_536, "ds-1")),
        "b1;describe;65536;text/csv;ds-1"
    );
    assert_eq!(
        proposed(&mut s, candidate("b2", "describe", 7, "ds-2")),
        "b2;describe;7;text/csv;ds-2"
    );
    assert_eq!(proposed(&mut s, candidate("b1", "keep", 1, "a")), "kept");
    assert_eq!(
        proposed(&mut s, candidate("b1", "stale", 1, "b")),
        "err EXT_HANDLE_INVALID"
    );
    assert!(!s.is_closed());
    assert_eq!(
        proposed(&mut s, candidate("b3", "describe", 3, "ds-3")),
        "b3;describe;3;text/csv;ds-3"
    );
    drop(s);
    assert_eq!(worker.join().unwrap(), Ok(Exit::PeerClosed));
}

/// DENY through the real SDK worker: without `metadata.read` the gate is given no handle, even when the caller's input
/// carries one, so it cannot call `describe` at all.
#[test]
fn s32_without_metadata_read_no_handle_is_given() {
    let (mut s, worker) = sdk_session(&["log.emit"]);
    let mut input = candidate("b1", "describe", 1, "ds");
    input.source_handle = vec![1; 17];
    assert_eq!(proposed(&mut s, input), "none");
    drop(s);
    assert_eq!(worker.join().unwrap(), Ok(Exit::PeerClosed));
}

// ---- a scripted (hostile) worker, which can send any bytes as a handle ----

/// What a scripted invocation saw: its own handle, and each describe call's (status, value).
struct Seen {
    own: Vec<u8>,
    answers: Vec<(String, Vec<u8>)>,
}

/// A scripted worker for one invocation: it reads the `INVOKE`, takes its input's `source_handle`, sends a describe
/// call for each handle `handles(own)` returns (in order, on new even streams), reads each `HOST_RESULT`, and answers
/// `result`.
fn scripted(
    handles: impl FnOnce(&[u8]) -> Vec<Vec<u8>> + Send + 'static,
    result: wp::hook_result::Result,
) -> (UnixDatagram, thread::JoinHandle<Seen>) {
    let (b, w) = pair();
    let fake = thread::spawn(move || {
        let (h, body) = read(&w).unwrap();
        assert_eq!(h.frame_type, FrameType::Launch);
        let launch = wp::Launch::decode(body.as_slice()).unwrap();
        let hello = wp::Hello {
            sdk_version: "fake".to_owned(),
            rpc_min: 1,
            rpc_max: 1,
            release_digest: launch.release_digest.clone(),
            entry: "fake".to_owned(),
            features: 0,
            features_required: 0,
            spawn_nonce: launch.spawn_nonce.clone(),
            extensions: Default::default(),
        };
        w.send(&frame(FrameType::Hello, 0, &hello.encode_to_vec()))
            .unwrap();
        let (h, _) = read(&w).unwrap();
        assert_eq!(h.frame_type, FrameType::HelloAck);
        let (h, body) = read(&w).unwrap();
        assert_eq!(h.frame_type, FrameType::Invoke);
        let inv = wp::Invoke::decode(body.as_slice()).unwrap();
        let own = match inv.input.and_then(|i| i.input) {
            Some(wp::hook_input::Input::Candidate(c)) => c.source_handle,
            Some(wp::hook_input::Input::Committed(c)) => c.source_handle,
            other => panic!("an object input, got {other:?}"),
        };
        let mut answers = Vec::new();
        for (i, handle) in handles(&own).into_iter().enumerate() {
            let stream = 2 * (u64::try_from(i).unwrap() + 1);
            let args = wp::DescribeArgs {
                source_handle: handle,
                extensions: Default::default(),
            }
            .encode_to_vec();
            let call = wp::HostCall {
                invocation_id: ID.to_vec(),
                method: 0x0002,
                args,
                extensions: Default::default(),
            };
            w.send(&frame(FrameType::HostCall, stream, &call.encode_to_vec()))
                .unwrap();
            let (rh, rb) = read(&w).unwrap();
            assert_eq!(
                (rh.frame_type, rh.stream_id),
                (FrameType::HostResult, stream)
            );
            let r = wp::HostResult::decode(rb.as_slice()).unwrap();
            answers.push((r.status, r.value));
        }
        let body = wp::InvokeResult {
            outcome: Some(wp::HookResult {
                result: Some(result),
            }),
            extensions: Default::default(),
        };
        w.send(&frame(
            FrameType::InvokeResult,
            h.stream_id,
            &body.encode_to_vec(),
        ))
        .unwrap();
        Seen { own, answers }
    });
    (b, fake)
}

fn indeterminate() -> wp::hook_result::Result {
    wp::hook_result::Result::Decision(wp::Decision {
        kind: wp::decision::Kind::Unspecified as i32,
        ..Default::default()
    })
}

/// One `object.pre-publish` of `input` in a new session (one binding) holding `held`, against a scripted worker.
fn scripted_pre_publish(
    held: &[&str],
    input: bp::CandidateInput,
    handles: impl FnOnce(&[u8]) -> Vec<Vec<u8>> + Send + 'static,
) -> Seen {
    let (b, fake) = scripted(handles, indeterminate());
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    s.set_host_capabilities(caps(held));
    let _ = s.pre_publish(
        hook("object.pre-publish"),
        ctx(),
        input,
        Duration::from_secs(5),
    );
    assert!(!s.is_closed(), "no describe refusal ends the session");
    fake.join().unwrap()
}

fn described_as(value: &[u8]) -> (String, String, u64, String, BTreeMap<String, String>) {
    let m = wp::PermittedMetadata::decode(value).unwrap();
    (m.bucket, m.key, m.size, m.content_type, m.user_metadata)
}

/// DENY at the grant boundary with a hostile worker: the handle of an object in another bucket, and of an object in
/// another namespace (each issued by another session, that is another binding), is `EXT_HANDLE_INVALID` with an empty
/// value; so is every forged form of the worker's own handle (another slot, generation, kind, session tag, length, or
/// none). PRESERVE in the same invocation: the worker's own handle answers its own object, so the refusals are the
/// handle checks, not a broken method.
#[test]
fn s32_a_handle_of_another_bucket_or_namespace_or_a_forged_one_reveals_nothing() {
    // the other binding's sessions: an object in bucket "other" of this namespace, and one in another namespace's
    // bucket; each worker reads its own object through its own handle
    let foreign: Vec<Vec<u8>> = [("other", "secret/1"), ("ns2-bucket", "secret/2")]
        .into_iter()
        .map(|(bucket, key)| {
            let seen =
                scripted_pre_publish(&["metadata.read"], candidate(bucket, key, 9, "x"), |own| {
                    vec![own.to_vec()]
                });
            assert_eq!(seen.answers.len(), 1);
            assert_eq!(seen.answers[0].0, "", "its own handle is answered");
            assert_eq!(described_as(&seen.answers[0].1).0, bucket);
            seen.own
        })
        .collect();
    let seen = scripted_pre_publish(
        &["metadata.read"],
        candidate("mine", "k/1", 42, "ds"),
        move |own| {
            assert_eq!(own.len(), 17, "a HandleRef");
            let forged = |at: usize, delta: u8| {
                let mut h = own.to_vec();
                h[at] = h[at].wrapping_add(delta);
                h
            };
            let mut calls = foreign.clone();
            calls.extend([
                forged(4, 1),  // another slot
                forged(8, 1),  // another generation
                forged(0, 1),  // another kind
                forged(16, 1), // another session tag
                own[..16].to_vec(),
                [own, &[0][..]].concat(),
                Vec::new(),
                own.to_vec(),
            ]);
            calls
        },
    );
    let (last, refused) = seen.answers.split_last().unwrap();
    assert_eq!(refused.len(), 9);
    for (i, (status, value)) in refused.iter().enumerate() {
        assert_eq!(
            (status.as_str(), value.len()),
            ("EXT_HANDLE_INVALID", 0),
            "call {i}"
        );
    }
    assert_eq!(last.0, "");
    assert_eq!(
        described_as(&last.1),
        (
            "mine".to_owned(),
            "k/1".to_owned(),
            42,
            "text/csv".to_owned(),
            meta(&[("dataset-id", "ds")])
        )
    );
}

/// DENY with a hostile worker: without `metadata.read` its input carries no handle (not even the caller's), and a
/// describe call is `EXT_CAPABILITY_DENIED` with an empty value. ALLOW: an `object.committed` observer holding
/// `metadata.read` reads the committed object through its handle.
#[test]
fn s32_describe_needs_metadata_read_and_serves_the_committed_object() {
    let mut input = candidate("mine", "k/1", 42, "ds");
    input.source_handle = vec![1; 17];
    let seen = scripted_pre_publish(&["log.emit"], input, |own| {
        assert!(own.is_empty(), "no handle without metadata.read");
        vec![vec![1; 17]]
    });
    assert_eq!(
        (seen.answers[0].0.as_str(), seen.answers[0].1.len()),
        ("EXT_CAPABILITY_DENIED", 0)
    );

    let (b, fake) = scripted(
        |own| vec![own.to_vec()],
        wp::hook_result::Result::Ack(wp::Ack::default()),
    );
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    s.set_host_capabilities(caps(&["metadata.read"]));
    let committed = bp::CommittedInput {
        bucket: "logs".to_owned(),
        key: "2026/11/12".to_owned(),
        size: 5,
        content_type: "text/plain".to_owned(),
        user_metadata: BTreeMap::new(),
        source_handle: Vec::new(),
        job_handle: Vec::new(),
        output_grant: Vec::new(),
        version_seq: 0,
        version_kind: 0,
    };
    assert_eq!(
        s.notify(
            hook("object.committed"),
            ctx(),
            committed,
            Duration::from_secs(5)
        ),
        Ok(())
    );
    let seen = fake.join().unwrap();
    assert_eq!(seen.answers[0].0, "");
    assert_eq!(
        described_as(&seen.answers[0].1),
        (
            "logs".to_owned(),
            "2026/11/12".to_owned(),
            5,
            "text/plain".to_owned(),
            BTreeMap::new()
        )
    );
}
