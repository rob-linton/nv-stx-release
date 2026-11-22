//! S3.2 (WP-D2-02) `read_range`, host method 0x0001 (capability `source.read`; SEAM-16 §3.12.4, §3.14.3 handles), at
//! the grant boundary, through the real broker `BrokerSession` over a `SOCK_SEQPACKET` pair, against a scripted
//! (hostile) worker that can send any bytes as a handle, offset and length. CT-EXT-37's handle rule for `read_range`.
//!
//! ALLOW: an `object.committed` observer holding `source.read` reads its own object through its own handle,
//! sequentially, in chunks: each OK `HOST_RESULT` carries `ReadRangeValue {len, eof}` and is followed on the call's
//! stream by `DATA` frames of exactly `len` bytes ending in `END_STREAM`; the read at the end is `len` 0 with `eof`.
//! DENY, each with no `DATA` on the stream, the session staying open: the handle of an object of another binding
//! (another session), a handle of an earlier invocation, and forged handles are `EXT_HANDLE_INVALID`; any offset but
//! the bytes already read is `EXT_CAPABILITY_DENIED` (`source.read` is sequential); a length over 1 MiB is
//! `EXT_WORKER_RESOURCE_EXCEEDED`; without `source.read` (with `metadata.read`, so a handle is issued) and on
//! `object.pre-publish` (no byte access, the hook mask) the read is `EXT_CAPABILITY_DENIED`; with no host bytes for
//! the object it is `EXT_UNSUPPORTED`, never a fake read.
//!
//! S3.9 slice 3 (a job reads its committed source version through its lease, `JobLease::read_source`): ALLOW, in an
//! `object.committed` job holding `source.read`, the reads are answered by the lease (the committed generation the job
//! names), never by the session's own bytes, at exactly the offsets and lengths the broker checked; a lease that cannot
//! read sources (`EXT_UNSUPPORTED`) falls back to the session's bytes. DENY: without `source.read` (with
//! `metadata.read`, so a handle is issued) the read is `EXT_CAPABILITY_DENIED` and the lease is never asked; a hostile
//! handle or a random offset is refused before the lease is asked; a lease answering short is
//! `EXT_DEPENDENCY_UNAVAILABLE`, with no `DATA`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::collections::BTreeMap;
use std::os::unix::net::UnixDatagram;
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use nv_stx_extension::broker::handles::MemorySource;
use nv_stx_extension::broker::job::JobLease;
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
const MIB: u32 = 1 << 20;
const BODY: &[u8] = b"hello world";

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

/// One `read_range` call: the handle, offset and length a worker sends.
type Call = (Vec<u8>, u64, u32);

/// Per invocation of a session, its own handle and its calls' answers.
type Seen = Vec<(Vec<u8>, Vec<Answer>)>;

/// One call's answer as the worker received it: the status, and for an OK the value's `(len, eof)` and the `DATA`
/// bytes that followed on the call's stream.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Answer {
    Refused(String),
    Read { len: u32, eof: bool, data: Vec<u8> },
}

fn refused(code: &str) -> Answer {
    Answer::Refused(code.to_owned())
}

fn read_ok(data: &[u8], eof: bool) -> Answer {
    Answer::Read {
        len: u32::try_from(data.len()).unwrap(),
        eof,
        data: data.to_vec(),
    }
}

/// A scripted worker for `n` invocations of one session. For invocation `i` it takes its input's `source_handle`
/// (`own`), sends a `read_range` for each call `plan(i, own, earlier)` returns (in order, on new even streams; `earlier`
/// are the handles of the session's earlier invocations), reads each answer, and answers `result`. Any frame but the
/// call's `HOST_RESULT`, then (after an OK only) its `DATA` to `END_STREAM`, fails the script: a refusal followed by
/// `DATA` shows up as the next call's answer out of place.
fn scripted(
    n: usize,
    result: wp::hook_result::Result,
    mut plan: impl FnMut(usize, &[u8], &[Vec<u8>]) -> Vec<Call> + Send + 'static,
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
        let (mut stream, mut owns, mut seen) = (0u64, Vec::<Vec<u8>>::new(), Vec::new());
        for i in 0..n {
            let (h, body) = read(&w).unwrap();
            assert_eq!(h.frame_type, FrameType::Invoke);
            let inv = wp::Invoke::decode(body.as_slice()).unwrap();
            let invocation_id = inv.context.as_ref().unwrap().invocation_id.clone();
            let own = match inv.input.and_then(|i| i.input) {
                Some(wp::hook_input::Input::Candidate(c)) => c.source_handle,
                Some(wp::hook_input::Input::Committed(c)) => c.source_handle,
                other => panic!("an object input, got {other:?}"),
            };
            let mut answers = Vec::new();
            for (handle, offset, len) in plan(i, &own, &owns) {
                stream += 2;
                let args = wp::ReadRangeArgs {
                    source_handle: handle,
                    offset,
                    len,
                    extensions: Default::default(),
                }
                .encode_to_vec();
                let call = wp::HostCall {
                    invocation_id: invocation_id.clone(),
                    method: 0x0001,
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
                if !r.status.is_empty() {
                    assert!(r.value.is_empty(), "a refusal carries no value");
                    answers.push(Answer::Refused(r.status));
                    continue;
                }
                let v = wp::ReadRangeValue::decode(r.value.as_slice()).unwrap();
                let mut data = Vec::new();
                loop {
                    let (dh, db) = read(&w).unwrap();
                    assert_eq!((dh.frame_type, dh.stream_id), (FrameType::Data, stream));
                    data.extend_from_slice(&db);
                    if dh.flags & END_STREAM != 0 {
                        break;
                    }
                }
                answers.push(Answer::Read {
                    len: v.len,
                    eof: v.eof,
                    data,
                });
            }
            let body = wp::InvokeResult {
                outcome: Some(wp::HookResult {
                    result: Some(result.clone()),
                }),
                extensions: Default::default(),
            };
            w.send(&frame(
                FrameType::InvokeResult,
                h.stream_id,
                &body.encode_to_vec(),
            ))
            .unwrap();
            owns.push(own.clone());
            seen.push((own, answers));
        }
        seen
    });
    (b, fake)
}

/// `n` `object.committed` invocations of `input` in a new session (one binding) holding `held`, with `source` as the
/// host's bytes, against a scripted worker. Each invocation is acknowledged and the session stays open.
fn committed_session(
    held: &[&str],
    input: &bp::CommittedInput,
    source: Option<MemorySource>,
    n: usize,
    plan: impl FnMut(usize, &[u8], &[Vec<u8>]) -> Vec<Call> + Send + 'static,
) -> Seen {
    let (b, fake) = scripted(n, wp::hook_result::Result::Ack(wp::Ack::default()), plan);
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    s.set_host_capabilities(caps(held));
    if let Some(src) = source {
        s.set_source_bytes(Box::new(src));
    }
    for i in 0..n {
        let id = u8::try_from(i + 1).unwrap();
        assert_eq!(
            s.notify(
                hook("object.committed"),
                ctx(id),
                input.clone(),
                Duration::from_secs(5)
            ),
            Ok(())
        );
        assert!(!s.is_closed(), "no read_range refusal ends the session");
    }
    fake.join().unwrap()
}

/// ALLOW and DENY in one invocation of an observer holding `source.read`: every hostile call is refused with no `DATA`,
/// and in the same invocation its own handle reads exactly its own object, sequentially, to `eof`, so the refusals are
/// the checks, not a broken method.
#[test]
fn s32_read_range_reads_the_own_object_sequentially_and_refuses_every_other_handle() {
    // another binding's session: its observer reads its own object ("secret/1") through its own handle
    let other = committed_session(
        &["source.read"],
        &committed("other", "secret/1", 6),
        Some(MemorySource::new("other", "secret/1", b"SECRET".to_vec())),
        1,
        |_, own, _| vec![(own.to_vec(), 0, 64)],
    );
    let foreign = other[0].0.clone();
    assert_eq!(other[0].1, vec![read_ok(b"SECRET", true)]);

    let seen = committed_session(
        &["source.read"],
        &committed("logs", "2026/11/12", 11),
        Some(MemorySource::new("logs", "2026/11/12", BODY.to_vec())),
        2,
        move |i, own, earlier| {
            assert_eq!(own.len(), 17, "a HandleRef");
            let forged = |at: usize, delta: u8| {
                let mut h = own.to_vec();
                h[at] = h[at].wrapping_add(delta);
                h
            };
            let mine = || own.to_vec();
            if i == 0 {
                vec![
                    (foreign.clone(), 0, 64),
                    (forged(4, 1), 0, 64),  // another slot
                    (forged(8, 1), 0, 64),  // another generation
                    (forged(0, 1), 0, 64),  // another kind
                    (forged(16, 1), 0, 64), // another session tag
                    (own[..16].to_vec(), 0, 64),
                    (Vec::new(), 0, 64),
                    (mine(), 0, MIB + 1), // over 1 MiB
                    (mine(), 4, 4),       // not the bytes already read
                    (mine(), 0, 4),
                    (mine(), 4, 4),
                    (mine(), 8, 64), // the rest: 3 bytes, eof
                    (mine(), 11, 4), // at the end: nothing, eof
                ]
            } else {
                // the next invocation: the first one's handle is revoked; its own reads from 0 again
                vec![(earlier[0].clone(), 0, 4), (mine(), 0, MIB)]
            }
        },
    );
    let (first, second) = (&seen[0].1, &seen[1].1);
    let mut want = vec![refused("EXT_HANDLE_INVALID"); 7];
    want.extend([
        refused("EXT_WORKER_RESOURCE_EXCEEDED"),
        refused("EXT_CAPABILITY_DENIED"),
        read_ok(b"hell", false),
        read_ok(b"o wo", false),
        read_ok(b"rld", true),
        read_ok(b"", true),
    ]);
    assert_eq!(first, &want);
    assert_ne!(seen[0].0, seen[1].0, "each invocation has its own handle");
    assert_eq!(
        second,
        &vec![refused("EXT_HANDLE_INVALID"), read_ok(BODY, true)]
    );
}

/// DENY without byte access: with `metadata.read` but not `source.read` the observer is given a handle, and a read
/// through it is `EXT_CAPABILITY_DENIED`; on `object.pre-publish`, which has no byte access, holding both, the read is
/// `EXT_CAPABILITY_DENIED` too (the hook mask). And with `source.read` but no host bytes the read is `EXT_UNSUPPORTED`.
#[test]
fn s32_read_range_needs_source_read_byte_access_and_host_bytes() {
    let input = committed("logs", "a", 11);
    let src = || Some(MemorySource::new("logs", "a", BODY.to_vec()));
    let seen = committed_session(&["metadata.read"], &input, src(), 1, |_, own, _| {
        assert_eq!(own.len(), 17, "metadata.read issues the handle");
        vec![(own.to_vec(), 0, 4)]
    });
    assert_eq!(seen[0].1, vec![refused("EXT_CAPABILITY_DENIED")]);

    let seen = committed_session(&["source.read"], &input, None, 1, |_, own, _| {
        vec![(own.to_vec(), 0, 4)]
    });
    assert_eq!(seen[0].1, vec![refused("EXT_UNSUPPORTED")]);

    // object.pre-publish: the candidate has a handle (metadata.read), never its bytes
    // an indeterminate decision: the gate's answer does not matter here
    let indeterminate = wp::hook_result::Result::Decision(wp::Decision {
        kind: wp::decision::Kind::Unspecified as i32,
        ..Default::default()
    });
    let (b, fake) = scripted(1, indeterminate, |_, own, _| {
        assert_eq!(own.len(), 17);
        vec![(own.to_vec(), 0, 4)]
    });
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    s.set_host_capabilities(caps(&["metadata.read", "source.read"]));
    s.set_source_bytes(Box::new(MemorySource::new("logs", "a", BODY.to_vec())));
    let candidate = bp::CandidateInput {
        bucket: "logs".to_owned(),
        key: "a".to_owned(),
        size: 11,
        content_type: "text/plain".to_owned(),
        user_metadata: BTreeMap::new(),
        source_handle: Vec::new(),
    };
    let _ = s.pre_publish(
        hook("object.pre-publish"),
        ctx(1),
        candidate,
        Duration::from_secs(5),
    );
    assert!(!s.is_closed());
    let seen = fake.join().unwrap();
    assert_eq!(seen[0].1, vec![refused("EXT_CAPABILITY_DENIED")]);
}

/// (S3.9 slice 3) A job's lease as the host's source reader: it answers reads from `body` (`None`: it cannot read
/// sources, `EXT_UNSUPPORTED`), one byte short when `short`, and records every read it is asked for.
struct LeaseSource {
    body: Option<Vec<u8>>,
    short: bool,
    asked: Mutex<Vec<(u64, u32)>>,
}

impl LeaseSource {
    fn new(body: Option<&[u8]>, short: bool) -> LeaseSource {
        LeaseSource {
            body: body.map(<[u8]>::to_vec),
            short,
            asked: Mutex::new(Vec::new()),
        }
    }

    fn asked(&self) -> Vec<(u64, u32)> {
        self.asked.lock().unwrap().clone()
    }
}

impl JobLease for LeaseSource {
    fn heartbeat(&self) -> Result<(), ExtError> {
        Ok(())
    }

    fn checkpoint(&self, _: &[u8]) -> Result<(), ExtError> {
        Ok(())
    }

    fn read_source(&self, offset: u64, len: u32) -> Result<Vec<u8>, ExtError> {
        self.asked.lock().unwrap().push((offset, len));
        let body = self.body.as_ref().ok_or(ExtError::Unsupported)?;
        let start = usize::try_from(offset).unwrap();
        let mut end = start + usize::try_from(len).unwrap();
        if self.short {
            end -= 1;
        }
        Ok(body[start..end].to_vec())
    }
}

/// One `object.committed` job invocation of `input` under `lease` in a new session holding `held`, with `source` as
/// the session's own bytes, against a scripted worker. The job is acknowledged and the session stays open.
fn job_session(
    held: &[&str],
    input: &bp::CommittedInput,
    lease: &LeaseSource,
    source: Option<MemorySource>,
    plan: impl FnMut(usize, &[u8], &[Vec<u8>]) -> Vec<Call> + Send + 'static,
) -> Vec<Answer> {
    let (b, fake) = scripted(1, wp::hook_result::Result::Ack(wp::Ack::default()), plan);
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    s.set_host_capabilities(caps(held));
    if let Some(src) = source {
        s.set_source_bytes(Box::new(src));
    }
    assert_eq!(
        s.notify_job(
            hook("object.committed"),
            ctx(1),
            input.clone(),
            Duration::from_secs(5),
            lease,
        ),
        Ok(())
    );
    assert!(!s.is_closed(), "no read_range refusal ends the session");
    fake.join().unwrap().remove(0).1
}

/// ALLOW (S3.9 slice 3): in a job holding `source.read`, `read_range` reads through the lease, the committed generation
/// the job names, and never the session's own bytes (here another object's, which must never be answered); the lease
/// is asked exactly the checked offsets and clamped lengths. DENY in the same invocation: a forged handle and a random
/// offset are refused before the lease is asked. And a lease that cannot read sources falls back to the session's bytes.
#[test]
fn s39_a_jobs_read_range_reads_through_its_lease_after_every_check() {
    let input = committed("logs", "a", 11);
    let lease = LeaseSource::new(Some(BODY), false);
    let seen = job_session(
        &["source.read"],
        &input,
        &lease,
        Some(MemorySource::new("logs", "a", b"WRONGBYTES!".to_vec())),
        |_, own, _| {
            let mut forged = own.to_vec();
            forged[4] = forged[4].wrapping_add(1);
            vec![
                (forged, 0, 4),
                (own.to_vec(), 4, 4), // not the bytes already read
                (own.to_vec(), 0, 4),
                (own.to_vec(), 4, 64), // the rest, clamped to 7 bytes
                (own.to_vec(), 11, 4), // at the end: nothing, the lease not asked
            ]
        },
    );
    assert_eq!(
        seen,
        vec![
            refused("EXT_HANDLE_INVALID"),
            refused("EXT_CAPABILITY_DENIED"),
            read_ok(b"hell", false),
            read_ok(b"o world", true),
            read_ok(b"", true),
        ]
    );
    assert_eq!(
        lease.asked(),
        vec![(0, 4), (4, 7)],
        "only the checked reads"
    );

    // a lease that reads no sources: the session's own bytes answer (local development)
    let unsupported = LeaseSource::new(None, false);
    let seen = job_session(
        &["source.read"],
        &input,
        &unsupported,
        Some(MemorySource::new("logs", "a", BODY.to_vec())),
        |_, own, _| vec![(own.to_vec(), 0, 64)],
    );
    assert_eq!(seen, vec![read_ok(BODY, true)]);
    assert_eq!(unsupported.asked(), vec![(0, 11)]);
}

/// DENY (S3.9 slice 3; the XO's condition: no read without `source.read`): a job holding `metadata.read` but not
/// `source.read` is given a handle, and its `read_range` is `EXT_CAPABILITY_DENIED` with no bytes; the lease's
/// `read_source` is never asked (count 0), so no GET is ever issued. A lease that answers one byte short is
/// `EXT_DEPENDENCY_UNAVAILABLE`, with no `DATA`.
#[test]
fn s39_without_source_read_a_jobs_lease_is_never_asked_and_a_short_answer_is_refused() {
    let input = committed("logs", "a", 11);
    let lease = LeaseSource::new(Some(BODY), false);
    let seen = job_session(&["metadata.read"], &input, &lease, None, |_, own, _| {
        assert_eq!(own.len(), 17, "metadata.read issues the handle");
        vec![(own.to_vec(), 0, 4), (own.to_vec(), 0, 64)]
    });
    assert_eq!(seen, vec![refused("EXT_CAPABILITY_DENIED"); 2]);
    assert_eq!(lease.asked().len(), 0, "the lease is never asked");

    let short = LeaseSource::new(Some(BODY), true);
    let seen = job_session(&["source.read"], &input, &short, None, |_, own, _| {
        vec![(own.to_vec(), 0, 4)]
    });
    assert_eq!(seen, vec![refused("EXT_DEPENDENCY_UNAVAILABLE")]);
    assert_eq!(short.asked(), vec![(0, 4)]);
}
