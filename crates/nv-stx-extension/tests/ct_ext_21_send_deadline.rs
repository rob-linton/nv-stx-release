//! SEAM-16 INV-EXT-18 (nvwk/1 §3.12): a worker is untrusted, so one that stops reading its socket never holds a broker
//! thread. Every send of an invocation (`INVOKE`, a `put.inspect` window's `DATA`, a `HOST_RESULT`, `read_range`'s
//! `DATA`) is bounded by the invocation's deadline; a send that runs out of it ends that session with
//! `EXT_HOOK_TIMEOUT` (the gate fails closed, the worker is replaced), and another binding's session keeps working.
//! Through the real broker `BrokerSession` over a `SOCK_SEQPACKET` pair, against hostile scripted workers.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::collections::BTreeMap;
use std::os::unix::net::UnixDatagram;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use nv_stx_extension::broker::handles::MemorySource;
use nv_stx_extension::rpc::hello::BrokerOffer;
use nv_stx_extension::rpc::proto as bp;
use nv_stx_extension::rpc::session::{BrokerSession, HELLO_DEADLINE};
use nv_stx_extension::sandbox::peer::ExpectedPeer;
use nv_stx_extension_api::capability::{CapabilityName, CapabilitySet};
use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::HookId;
use nv_stx_plugin_sdk_rt::frame::{
    END_STREAM, FrameHeader, FrameType, decode_header, encode_header,
};
use nv_stx_plugin_sdk_rt::proto as wp;
use prost::Message;
use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};

const NONCE: [u8; 32] = [0x11; 32];
const DIGEST: [u8; 32] = [0x22; 32];
const MIB: usize = 1 << 20;
/// The invocation deadline the hostile cases run with.
const DEADLINE: Duration = Duration::from_millis(300);
/// How long a broker call may take past its deadline before the test calls the thread held.
const BOUND: Duration = Duration::from_secs(3);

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

fn caps(names: &[&str]) -> CapabilitySet {
    CapabilitySet::from_names(names.iter().map(|n| CapabilityName::new(n).unwrap()))
}

fn hook(name: &str) -> HookId {
    HookId::from_name(name).unwrap()
}
fn ctx(id: u8) -> bp::InvocationContext {
    bp::InvocationContext {
        invocation_id: vec![id; 4],
        hook: 0,
        binding_set_generation: 7,
        deadline_ms: 0,
        correlation: Vec::new(),
    }
}
fn committed(bucket: &str, key: &str, size: u64) -> bp::CommittedInput {
    bp::CommittedInput {
        bucket: bucket.to_owned(),
        key: key.to_owned(),
        size,
        content_type: "text/plain".to_owned(),
        user_metadata: BTreeMap::new(),
        source_handle: Vec::new(),
        job_handle: Vec::new(),
        output_grant: Vec::new(),
        version_seq: 0,
        version_kind: 0,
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

/// The worker's side of the handshake: `LAUNCH` in, `HELLO` out, `HELLO_ACK` in.
fn hello(w: &UnixDatagram) {
    let (h, body) = read(w).unwrap();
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
    let (h, _) = read(w).unwrap();
    assert_eq!(h.frame_type, FrameType::HelloAck);
}

/// Reads the `INVOKE` of an `object.committed` invocation: its stream, invocation ID and Source handle.
fn invoked(w: &UnixDatagram) -> (u64, Vec<u8>, Vec<u8>) {
    let (h, body) = read(w).unwrap();
    assert_eq!(h.frame_type, FrameType::Invoke);
    let inv = wp::Invoke::decode(body.as_slice()).unwrap();
    let id = inv.context.unwrap().invocation_id;
    let own = match inv.input.and_then(|i| i.input) {
        Some(wp::hook_input::Input::Committed(c)) => c.source_handle,
        other => panic!("a committed input, got {other:?}"),
    };
    (h.stream_id, id, own)
}

fn read_range_call(w: &UnixDatagram, id: &[u8], own: &[u8], len: u32) {
    let call = wp::HostCall {
        invocation_id: id.to_vec(),
        method: 0x0001,
        args: wp::ReadRangeArgs {
            source_handle: own.to_vec(),
            offset: 0,
            len,
            extensions: Default::default(),
        }
        .encode_to_vec(),
        extensions: Default::default(),
    };
    w.send(&frame(FrameType::HostCall, 2, &call.encode_to_vec()))
        .unwrap();
}

/// A session with a worker that behaves: it reads its whole 5-byte object and acknowledges. `Ok` within the deadline.
fn healthy_session() {
    let (b, w) = pair();
    let worker = thread::spawn(move || {
        hello(&w);
        let (stream, id, own) = invoked(&w);
        read_range_call(&w, &id, &own, 64);
        let (h, body) = read(&w).unwrap();
        assert_eq!(h.frame_type, FrameType::HostResult);
        assert_eq!(wp::HostResult::decode(body.as_slice()).unwrap().status, "");
        let (h, data) = read(&w).unwrap();
        assert_eq!(
            (h.frame_type, h.flags & END_STREAM),
            (FrameType::Data, END_STREAM)
        );
        assert_eq!(data, b"fresh");
        let r = wp::InvokeResult {
            outcome: Some(wp::HookResult {
                result: Some(wp::hook_result::Result::Ack(wp::Ack::default())),
            }),
            extensions: Default::default(),
        };
        w.send(&frame(FrameType::InvokeResult, stream, &r.encode_to_vec()))
            .unwrap();
        w
    });
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    s.set_host_capabilities(caps(&["source.read"]));
    s.set_source_bytes(Box::new(MemorySource::new("logs", "a", b"fresh".to_vec())));
    assert_eq!(
        s.notify(
            hook("object.committed"),
            ctx(1),
            committed("logs", "a", 5),
            Duration::from_secs(5)
        ),
        Ok(()),
        "PRESERVE: another binding's session keeps working"
    );
    assert!(!s.is_closed());
    drop(worker.join().unwrap());
}

/// Runs `call` on a broker session against `hostile`, a worker that stops reading after it signals. While the
/// broker's thread is in that call, another binding's session completes; then the call must have returned within
/// the bound, as `EXT_HOOK_TIMEOUT`, with its session closed.
fn hostile_case(
    hostile: impl FnOnce(UnixDatagram, mpsc::Sender<()>) -> UnixDatagram + Send + 'static,
    call: impl FnOnce(&mut BrokerSession<UnixDatagram>) -> Result<(), ExtError> + Send + 'static,
) {
    let (b, w) = pair();
    let (ready_tx, ready_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let worker = thread::spawn(move || {
        let w = hostile(w, ready_tx);
        // never reads again, and keeps its end open until the test is done
        let _ = release_rx.recv();
        drop(w);
    });
    let (done_tx, done_rx) = mpsc::channel();
    let _broker = thread::spawn(move || {
        let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
        let t = Instant::now();
        let r = call(&mut s);
        let _ = done_tx.send((r, t.elapsed(), s.is_closed()));
    });
    ready_rx
        .recv_timeout(BOUND)
        .expect("harness: the hostile worker is in place");
    healthy_session();
    let (r, took, closed) = done_rx
        .recv_timeout(DEADLINE + BOUND)
        .expect("DENY: the broker thread returns within the bound; a blocked send would hold it");
    assert_eq!(
        r,
        Err(ExtError::HookTimeout),
        "a timed-out send fails closed"
    );
    assert!(closed, "the hostile session ends (its worker is replaced)");
    assert!(took < DEADLINE + BOUND, "took {took:?}");
    let _ = release_tx.send(());
    worker.join().unwrap();
}

/// `read_range`: the worker asks for 1 MiB of its object and stops reading; the broker's `DATA` fills the socket.
#[test]
fn a_worker_that_stops_reading_read_range_data_never_holds_the_broker() {
    hostile_case(
        |w, ready| {
            hello(&w);
            let (_, id, own) = invoked(&w);
            read_range_call(&w, &id, &own, u32::try_from(MIB).unwrap());
            ready.send(()).unwrap();
            w
        },
        |s| {
            s.set_host_capabilities(caps(&["source.read"]));
            s.set_source_bytes(Box::new(MemorySource::new("big", "obj", vec![7; MIB])));
            s.notify(
                hook("object.committed"),
                ctx(1),
                committed("big", "obj", MIB as u64),
                DEADLINE,
            )
        },
    );
}

/// `put.inspect`: the worker never reads its 4 MiB window; the broker's `INVOKE_EVENT` and `DATA` fill the socket.
#[test]
fn a_worker_that_never_reads_its_inspect_window_never_holds_the_broker() {
    hostile_case(
        |w, ready| {
            hello(&w);
            ready.send(()).unwrap();
            w
        },
        |s| {
            let bytes = vec![0u8; 4 * MIB];
            let input = bp::InspectInput {
                bucket: "big".to_owned(),
                key: "obj".to_owned(),
                size: bytes.len() as u64,
                content_type: "application/octet-stream".to_owned(),
                user_metadata: BTreeMap::new(),
            };
            let window = bp::StreamWindow {
                offset: 0,
                len: u32::try_from(bytes.len()).unwrap(),
                eos: true,
                extensions: Default::default(),
            };
            s.inspect(hook("put.inspect"), ctx(1), input, window, &bytes, DEADLINE)
                .map(|_| ())
        },
    );
}
