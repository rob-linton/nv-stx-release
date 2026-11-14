//! CT-EXT-101's channel half (SEAM-16 §3.19.5 "Host method `metadata.dispatch`", rules 1-3): a provider's `REQUEST`
//! inside an open `DISPATCH`, through [`HostSession::dispatch_serving`], against a scripted provider on a socket pair.
//! PRESERVE: a `REQUEST` with the open `DISPATCH`'s correlation reaches the serve function with its body, a deadline
//! capped at the `DISPATCH`'s, and its answer goes back as `RESPONSE`; two in sequence are both served. DENY, each never
//! served: another correlation and an unlisted method (`ERR_UNSUPPORTED`, the dispatch goes on); a second `REQUEST`
//! before the first one's `RESPONSE`, and a serve function that reports a violation (`SESSION_ERROR`
//! `protocol_violation`, the dispatch fails with effect unknown); and a plain `dispatch` still refuses any `REQUEST`.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::io::Write as _;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use prost::Message;

use super::*;
use crate::provider_channel::{read_frame, write_frame};

const MGMT: &str = "nv-stx.mgmt-handler.v1";
const METHOD: u16 = 0x0101;
const R: ReconcileRef = ReconcileRef::Operation { operation_id: 11 };

fn ids() -> DispatchIds {
    DispatchIds::new(R, [3; 32]).unwrap()
}

fn expect() -> ProviderExpectation {
    ProviderExpectation {
        admitted_digest: [5; 32],
        families: vec![FamilyRef {
            id: MGMT.to_owned(),
            major: 1,
        }],
        peer_uid: None,
    }
}

/// One `REQUEST` frame's bytes on provider stream `stream_id`.
fn request_frame(
    stream_id: u64,
    method: u16,
    correlation: &[u8],
    body: &[u8],
    deadline_ms: u32,
) -> Vec<u8> {
    let msg = Dispatch {
        family: 0,
        method: u32::from(method),
        request_id: stream_id,
        deadline_ms,
        correlation: correlation.to_vec(),
        trace: vec![0; 32],
        body_total: body.len() as u64,
        body: body.to_vec(),
        extensions: Default::default(),
    }
    .encode_to_vec();
    let mut out = Vec::new();
    write_frame(&mut out, FrameType::Request, 0, stream_id, &msg).unwrap();
    out
}

fn result_frame(stream_id: u64, body: &[u8]) -> Vec<u8> {
    let msg = DispatchResult {
        status: String::new(),
        body_total: body.len() as u64,
        body: body.to_vec(),
        extensions: Default::default(),
    }
    .encode_to_vec();
    let mut out = Vec::new();
    write_frame(&mut out, FrameType::DispatchResult, 0, stream_id, &msg).unwrap();
    out
}

/// What the scripted provider read back after its `DISPATCH`: each frame's type and its decoded result status/body.
type Seen = Vec<(FrameType, String, Vec<u8>)>;

/// A provider that negotiates, reads one `DISPATCH`, and runs `script` with the stream, the `DISPATCH` and its stream
/// id; `script` returns the frames it read.
fn provider(
    script: impl FnOnce(&mut UnixStream, &Dispatch, u64) -> Seen + Send + 'static,
) -> (UnixStream, std::thread::JoinHandle<Seen>) {
    let (host, mut prov) = UnixStream::pair().unwrap();
    let t = std::thread::spawn(move || {
        let hello = Hello {
            release_digest: vec![5; 32],
            families: vec![proto::FamilyOffer {
                id: MGMT.to_owned(),
                major: 1,
                minor: 0,
            }],
            service_identity_ref: String::new(),
            abi_min: 1,
            abi_max: 1,
            features_required: 0,
            features_optional: 0,
            extensions: Default::default(),
        };
        write_frame(&mut prov, FrameType::Hello, 0, 0, &hello.encode_to_vec()).unwrap();
        let (h, _) = read_frame(&mut prov, frame::HELLO_MAX).unwrap();
        assert_eq!(h.frame_type, FrameType::HelloAck);
        let (d, body) = read_frame(&mut prov, frame::DEFAULT_MAX_BODY).unwrap();
        assert_eq!(d.frame_type, FrameType::Dispatch);
        let dispatch = Dispatch::decode(body.as_slice()).unwrap();
        script(&mut prov, &dispatch, d.stream_id)
    });
    (host, t)
}

/// Reads one frame and records it (a `RESPONSE`'s status and body, a `SESSION_ERROR`'s status).
fn read_one(prov: &mut UnixStream, seen: &mut Seen) {
    let (h, body) = read_frame(prov, frame::DEFAULT_MAX_BODY).unwrap();
    match h.frame_type {
        FrameType::Response => {
            let r = DispatchResult::decode(body.as_slice()).unwrap();
            seen.push((h.frame_type, r.status, r.body));
        }
        FrameType::SessionError => {
            let e = SessionError::decode(body.as_slice()).unwrap();
            seen.push((h.frame_type, e.status, Vec::new()));
        }
        other => seen.push((other, String::new(), Vec::new())),
    }
}

/// The one host method these tests serve.
fn hm<'f>(serve: &'f mut dyn FnMut(NestedRequest<'_>) -> NestedAnswer) -> HostMethods<'static, 'f> {
    HostMethods {
        methods: &[(0, METHOD)],
        serve,
    }
}

fn session(host: UnixStream) -> HostSession {
    HostSession::handshake(host, &expect(), Timeouts::default()).unwrap()
}

#[test]
fn ct_ext_101_a_request_inside_the_open_dispatch_is_served_and_answered() {
    let (host, prov) = provider(|prov, d, sid| {
        let mut seen = Vec::new();
        // two in sequence, each after the previous answer: both are served (one outstanding at a time)
        for (i, body) in [b"first".as_slice(), b"second".as_slice()]
            .into_iter()
            .enumerate()
        {
            let rq = request_frame(2 + 2 * i as u64, METHOD, &d.correlation, body, 600_000);
            prov.write_all(&rq).unwrap();
            read_one(prov, &mut seen);
        }
        prov.write_all(&result_frame(sid, b"done")).unwrap();
        seen
    });
    let mut s = session(host);
    let mut served = Vec::new();
    let deadline = Duration::from_secs(5);
    let reply = s
        .dispatch_serving(
            0,
            1,
            b"outer",
            deadline,
            &ids(),
            hm(&mut |rq| {
                served.push((rq.method, rq.body.to_vec(), rq.deadline, rq.ids));
                NestedAnswer::Respond(Ok([b"re:".as_slice(), rq.body].concat()))
            }),
        )
        .unwrap();
    assert_eq!(reply.body, b"done");
    let seen = prov.join().unwrap();
    assert_eq!(
        seen,
        vec![
            (FrameType::Response, String::new(), b"re:first".to_vec()),
            (FrameType::Response, String::new(), b"re:second".to_vec()),
        ]
    );
    assert_eq!(served.len(), 2);
    for (method, _, deadline_cap, open) in &served {
        assert_eq!(*method, METHOD);
        // the provider asked for 600 s; it gets at most what remains of the open DISPATCH's 5 s
        assert!(*deadline_cap <= deadline, "{deadline_cap:?}");
        assert_eq!(*open, ids());
    }
    assert_eq!(served[0].1, b"first");
}

#[test]
fn ct_ext_101_another_correlation_or_an_unlisted_method_is_unsupported_and_never_served() {
    let (host, prov) = provider(|prov, d, sid| {
        let mut seen = Vec::new();
        prov.write_all(&request_frame(2, METHOD, &[9; 16], b"x", 1000))
            .unwrap();
        read_one(prov, &mut seen);
        prov.write_all(&request_frame(4, 0x0102, &d.correlation, b"y", 1000))
            .unwrap();
        read_one(prov, &mut seen);
        prov.write_all(&result_frame(sid, b"done")).unwrap();
        seen
    });
    let mut s = session(host);
    let mut served = 0;
    let reply = s
        .dispatch_serving(
            0,
            1,
            b"outer",
            Duration::from_secs(5),
            &ids(),
            hm(&mut |_| {
                served += 1;
                NestedAnswer::Respond(Ok(Vec::new()))
            }),
        )
        .unwrap();
    assert_eq!(reply.body, b"done");
    assert_eq!(served, 0);
    let seen = prov.join().unwrap();
    assert_eq!(seen.len(), 2);
    assert!(
        seen.iter()
            .all(|(t, status, _)| *t == FrameType::Response && status == STATUS_UNSUPPORTED)
    );
}

#[test]
fn ct_ext_101_a_second_request_before_the_first_ones_response_closes_the_session_unserved() {
    let (host, prov) = provider(|prov, d, _| {
        // both REQUESTs in one write, so the second is on the socket before the host answers the first
        let mut two = request_frame(2, METHOD, &d.correlation, b"a", 1000);
        two.extend(request_frame(4, METHOD, &d.correlation, b"b", 1000));
        prov.write_all(&two).unwrap();
        let mut seen = Vec::new();
        read_one(prov, &mut seen);
        seen
    });
    let mut s = session(host);
    let mut served = 0;
    let e = s
        .dispatch_serving(
            0,
            1,
            b"outer",
            Duration::from_secs(5),
            &ids(),
            hm(&mut |_| {
                served += 1;
                NestedAnswer::Respond(Ok(Vec::new()))
            }),
        )
        .unwrap_err();
    assert_eq!(served, 0, "nothing of the first REQUEST may be served");
    assert!(e.effect_unknown(), "{e:?}");
    assert_eq!(e.sent_ids(), Some(&ids()));
    let seen = prov.join().unwrap();
    assert_eq!(
        seen,
        vec![(
            FrameType::SessionError,
            "protocol_violation".to_owned(),
            Vec::new()
        )]
    );
    assert!(matches!(
        s.dispatch(0, 1, b"again", Duration::from_secs(1), &ids()),
        Err(ChannelError::Unavailable(d)) if d.contains("session closed")
    ));
}

#[test]
fn ct_ext_101_a_violation_from_the_serve_function_closes_the_session() {
    let (host, prov) = provider(|prov, d, _| {
        prov.write_all(&request_frame(2, METHOD, &d.correlation, b"bad", 1000))
            .unwrap();
        let mut seen = Vec::new();
        read_one(prov, &mut seen);
        seen
    });
    let mut s = session(host);
    let e = s
        .dispatch_serving(
            0,
            1,
            b"outer",
            Duration::from_secs(5),
            &ids(),
            hm(&mut |_| NestedAnswer::Violation("fields 4/9 differ")),
        )
        .unwrap_err();
    assert!(e.effect_unknown(), "{e:?}");
    let seen = prov.join().unwrap();
    assert_eq!(
        seen,
        vec![(
            FrameType::SessionError,
            "protocol_violation".to_owned(),
            Vec::new()
        )]
    );
}

#[test]
fn ct_ext_101_a_plain_dispatch_still_refuses_any_request() {
    let (host, prov) = provider(|prov, d, _| {
        prov.write_all(&request_frame(2, METHOD, &d.correlation, b"x", 1000))
            .unwrap();
        let mut seen = Vec::new();
        read_one(prov, &mut seen);
        seen
    });
    let mut s = session(host);
    let e = s
        .dispatch(0, 1, b"outer", Duration::from_secs(5), &ids())
        .unwrap_err();
    assert!(e.effect_unknown(), "{e:?}");
    let seen = prov.join().unwrap();
    assert_eq!(
        seen,
        vec![(
            FrameType::SessionError,
            "protocol_violation".to_owned(),
            Vec::new()
        )]
    );
}

/// A negotiated session with nothing in flight, and the provider's end of it.
fn idle_session() -> (HostSession, UnixStream) {
    let (host, mut prov) = UnixStream::pair().unwrap();
    let t = std::thread::spawn(move || {
        let hello = Hello {
            release_digest: vec![5; 32],
            families: vec![proto::FamilyOffer {
                id: MGMT.to_owned(),
                major: 1,
                minor: 0,
            }],
            service_identity_ref: String::new(),
            abi_min: 1,
            abi_max: 1,
            features_required: 0,
            features_optional: 0,
            extensions: Default::default(),
        };
        write_frame(&mut prov, FrameType::Hello, 0, 0, &hello.encode_to_vec()).unwrap();
        let (h, _) = read_frame(&mut prov, frame::HELLO_MAX).unwrap();
        assert_eq!(h.frame_type, FrameType::HelloAck);
        prov
    });
    let s = HostSession::handshake(host, &expect(), Timeouts::default()).unwrap();
    (s, t.join().unwrap())
}

/// KMS 2e (ii-a2): the agent's watch of an idle CP-023 session (the supervisor holds it exclusively, so nothing is in
/// flight). ALLOW: nothing waiting is sound, again and again (the peek never consumes). DENY: end of file, and any
/// byte the provider sends unasked, end the session; the stray frame is answered `SESSION_ERROR` protocol_violation,
/// and a closed session stays closed.
#[test]
fn kms2e_ii_a2_idle_check_sees_end_of_file_and_unsolicited_frames_without_reading() {
    let (mut s, prov) = idle_session();
    s.idle_check().unwrap();
    s.idle_check().unwrap();
    drop(prov);
    assert!(matches!(s.idle_check(), Err(ChannelError::Unavailable(_))));

    let (mut s, mut prov) = idle_session();
    s.idle_check().unwrap();
    prov.write_all(&[0x4E]).unwrap();
    assert!(matches!(s.idle_check(), Err(ChannelError::Unavailable(_))));
    let (h, body) = read_frame(&mut prov, frame::DEFAULT_MAX_BODY).unwrap();
    assert_eq!(h.frame_type, FrameType::SessionError);
    assert_eq!(
        SessionError::decode(body.as_slice()).unwrap().status,
        "protocol_violation"
    );
    assert!(s.idle_check().is_err());
}
