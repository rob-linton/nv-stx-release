//! The `nvrpc/1` session machine (SEAM-08 0.4 §3.6 rules 8-13, §3.12, §3.22), through its public API only. Every
//! refusal is paired with the permitted case on the same session.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use nv_stx_errors::map::rpc::PeerDefect;
use nv_stx_errors::{Effect, GuardId, NvStxError, ReconcileRef, RetryClass, err};
use nv_stx_rpc::features::{Feature, FeatureSet};
use nv_stx_rpc::frame::{DecodeLimits, END_STREAM, FrameHeader, FrameType, INLINE_PAYLOAD};
use nv_stx_rpc::hello::Negotiated;
use nv_stx_rpc::machine::{
    Action, GoAwayReason, LocalError, Phase, Session, SessionConfig, credit_batch,
    session_error_for,
};

/// The receiver's credit batch: half the agreed window, never 0, so a batched receiver always leaves its peer at least
/// `initial - batch + 1` credits. DENY: the machine's bound is unchanged; a peer that sends past the allowance a
/// batching receiver left it is still refused.
#[test]
fn credit_batch_is_half_the_window_and_never_zero() {
    for (initial, batch) in [
        (0, 1),
        (1, 1),
        (2, 1),
        (3, 1),
        (16, 8),
        (17, 8),
        (u32::MAX, u32::MAX / 2),
    ] {
        assert_eq!(credit_batch(initial), batch, "initial {initial}");
        assert!(batch >= 1 && (initial == 0 || batch <= initial));
    }
    let mut s = ready(8, 16);
    assert_eq!(s.credit_batch(), 8);
    frame(&mut s, FrameType::Request, 0, 1, b"", 3);
    // no credit returned: the 16 initial credits are the whole allowance
    for _ in 0..16 {
        assert!(frame(&mut s, FrameType::Event, 0, 1, b"", 4).is_empty());
    }
    assert!(
        closed_with(
            &frame(&mut s, FrameType::Event, 0, 1, b"", 4),
            RpcStatus::ProtocolViolation
        ),
        "the 17th event without a credit is refused"
    );
}
use nv_stx_rpc::proto;
use nv_stx_rpc::session::{Limits, Side};
use nv_stx_rpc::status::RpcStatus;
use prost::Message;

const CFG: SessionConfig = SessionConfig {
    hello_timeout_ms: 5_000,
    ping_interval_ms: 1_000,
    ping_miss_limit: 3,
    session_drain_ms: 30_000,
};

fn limits() -> DecodeLimits {
    DecodeLimits {
        max_body: 1 << 20,
        inline_payload: true,
    }
}

fn hdr(t: FrameType, flags: u16, sid: u64, len: usize) -> FrameHeader {
    FrameHeader::new(t, flags, sid, u32::try_from(len).unwrap(), limits()).unwrap()
}

fn frame(
    s: &mut Session,
    t: FrameType,
    flags: u16,
    sid: u64,
    body: &[u8],
    now: u64,
) -> Vec<Action> {
    s.on_frame(hdr(t, flags, sid, body.len()), body, now)
}

fn negotiated(max_streams: u32, credits: u32, features: FeatureSet) -> Negotiated {
    Negotiated {
        major: 1,
        features,
        limits: Limits {
            max_frame_body: 65_536,
            max_streams,
            initial_event_credits: credits,
        },
    }
}

/// An acceptor (storage) session in Ready.
fn ready(max_streams: u32, credits: u32) -> Session {
    let mut s = Session::new(Side::Acceptor, CFG, 0);
    assert!(frame(&mut s, FrameType::Hello, 0, 0, b"", 1).is_empty());
    s.hello_verified(negotiated(max_streams, credits, FeatureSet::EMPTY), 2)
        .unwrap();
    // 0.9: the acceptor is Ready only once the initiator's HELLO_FINISH has arrived and verified
    assert!(frame(&mut s, FrameType::HelloFinish, 0, 0, b"", 2).is_empty());
    s.finish_verified(2).unwrap();
    assert_eq!(s.phase(), Phase::Ready);
    s
}

fn closed_with(actions: &[Action], status: RpcStatus) -> bool {
    actions == [Action::Close { status }]
}

fn sent(actions: &[Action]) -> Vec<(FrameType, u64, Vec<u8>)> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Send { header, body } => {
                Some((header.frame_type(), header.stream_id(), body.clone()))
            }
            _ => None,
        })
        .collect()
}

#[test]
fn handshake_gate() {
    // Permitted: the acceptor takes one HELLO, then (0.9) one HELLO_FINISH, and is Ready only through
    // hello_verified then finish_verified.
    let mut s = Session::new(Side::Acceptor, CFG, 0);
    assert_eq!(
        s.hello_verified(negotiated(8, 4, FeatureSet::EMPTY), 0),
        Err(LocalError::NoHello)
    );
    assert!(frame(&mut s, FrameType::Hello, 0, 0, b"", 1).is_empty());
    assert_eq!(s.open_stream(), Err(LocalError::NotReady), "not Ready yet");
    s.hello_verified(negotiated(8, 4, FeatureSet::EMPTY), 2)
        .unwrap();
    assert_eq!(
        s.phase(),
        Phase::Handshake,
        "0.9: not Ready before HELLO_FINISH"
    );
    assert_eq!(s.open_stream(), Err(LocalError::NotReady));
    assert!(frame(&mut s, FrameType::HelloFinish, 0, 0, b"", 2).is_empty());
    s.finish_verified(3).unwrap();
    assert_eq!(s.phase(), Phase::Ready);
    // Refused: a REQUEST before Ready, on both sides.
    for side in [Side::Acceptor, Side::Initiator] {
        let mut s = Session::new(side, CFG, 0);
        let id = if side == Side::Acceptor { 1 } else { 2 };
        let a = frame(&mut s, FrameType::Request, 0, id, b"", 1);
        assert!(closed_with(&a, RpcStatus::ProtocolViolation), "{side:?}");
        assert_eq!(s.phase(), Phase::Closed);
    }
    // Refused: a second HELLO; the wrong handshake frame for the side; a PING before Ready.
    let mut s = Session::new(Side::Acceptor, CFG, 0);
    frame(&mut s, FrameType::Hello, 0, 0, b"", 1);
    assert!(closed_with(
        &frame(&mut s, FrameType::Hello, 0, 0, b"", 2),
        RpcStatus::ProtocolViolation
    ));
    let mut s = Session::new(Side::Initiator, CFG, 0);
    assert!(closed_with(
        &frame(&mut s, FrameType::Hello, 0, 0, b"", 1),
        RpcStatus::ProtocolViolation
    ));
    let mut s = Session::new(Side::Initiator, CFG, 0);
    assert!(
        frame(&mut s, FrameType::HelloAck, 0, 0, b"", 1).is_empty(),
        "the initiator takes HELLO_ACK"
    );
    let mut s = Session::new(Side::Acceptor, CFG, 0);
    let ping = proto::Ping { nonce: 1 }.encode_to_vec();
    assert!(closed_with(
        &frame(&mut s, FrameType::Ping, 0, 0, &ping, 1),
        RpcStatus::ProtocolViolation
    ));
    // HELLO after Ready is refused.
    let mut s = ready(8, 4);
    assert!(closed_with(
        &frame(&mut s, FrameType::Hello, 0, 0, b"", 3),
        RpcStatus::ProtocolViolation
    ));
    // A SESSION_ERROR ends the session in any phase without a violation of our own; an empty body is a peer error
    // with no status and no ErrorStatus (SEAM-08 0.4).
    let mut s = Session::new(Side::Initiator, CFG, 0);
    let a = frame(&mut s, FrameType::SessionError, 0, 0, b"", 1);
    assert!(
        matches!(&a[..], [Action::PeerError { status: None, error }] if error.code == err::ERR_UNKNOWN_CODE),
        "{a:?}"
    );
    assert_eq!(s.phase(), Phase::Closed);
}

#[test]
fn hello_timeout_closes() {
    let mut s = Session::new(Side::Acceptor, CFG, 1_000);
    assert!(s.poll(5_999).is_empty(), "within the timeout");
    assert!(closed_with(&s.poll(6_000), RpcStatus::DeadlineExceeded));
    // Ready before the timeout: no close.
    let mut s = ready(8, 4);
    assert!(
        s.poll(5_500)
            .iter()
            .all(|a| !matches!(a, Action::Close { .. }))
    );
}

#[test]
fn stream_lifecycle_and_limits() {
    let mut s = ready(3, 4);
    // Peer streams: odd IDs (we are the acceptor), strictly increasing.
    assert!(frame(&mut s, FrameType::Request, 0, 1, b"", 3).is_empty());
    assert!(frame(&mut s, FrameType::Request, END_STREAM, 3, b"", 3).is_empty());
    assert_eq!(s.open_stream(), Ok(2), "our first stream is even");
    assert_eq!(s.open_streams(), vec![1, 2, 3]);
    // max_streams bounds each side's own streams: three of ours, whatever the peer holds; a fourth is refused.
    assert_eq!(s.open_stream(), Ok(4));
    assert_eq!(s.open_stream(), Ok(6));
    assert_eq!(s.open_stream(), Err(LocalError::TooManyStreams));
    // Half-close and full close: stream 3's peer half is closed; closing ours removes it.
    s.local_end(3).unwrap();
    assert_eq!(s.open_streams(), vec![1, 2, 4, 6]);
    // A frame on stream 1 after its peer half closes is refused; before, it is fine.
    assert!(frame(&mut s, FrameType::Event, END_STREAM, 1, b"", 4).is_empty());
    assert!(closed_with(
        &frame(&mut s, FrameType::Event, 0, 1, b"", 5),
        RpcStatus::ProtocolViolation
    ));
    // An unknown stream, a reused ID and the wrong parity are refused.
    let mut s = ready(8, 4);
    frame(&mut s, FrameType::Request, 0, 5, b"", 3);
    assert!(closed_with(
        &frame(&mut s, FrameType::Event, 0, 7, b"", 4),
        RpcStatus::ProtocolViolation
    ));
    let mut s = ready(8, 4);
    frame(&mut s, FrameType::Request, 0, 5, b"", 3);
    assert!(closed_with(
        &frame(&mut s, FrameType::Request, 0, 5, b"", 4),
        RpcStatus::ProtocolViolation
    ));
    let mut s = ready(8, 4);
    assert!(closed_with(
        &frame(&mut s, FrameType::Request, 0, 2, b"", 3),
        RpcStatus::ProtocolViolation
    ));
    // The peer opening past max_streams is refused.
    let mut s = ready(2, 4);
    frame(&mut s, FrameType::Request, 0, 1, b"", 3);
    frame(&mut s, FrameType::Request, 0, 3, b"", 3);
    assert!(closed_with(
        &frame(&mut s, FrameType::Request, 0, 5, b"", 3),
        RpcStatus::ProtocolViolation
    ));
}

#[test]
fn event_credits() {
    let mut s = ready(8, 2);
    frame(&mut s, FrameType::Request, 0, 1, b"", 3);
    // The peer's allowance: 2 EVENTs, then refused.
    assert!(frame(&mut s, FrameType::Event, 0, 1, b"", 4).is_empty());
    assert!(frame(&mut s, FrameType::Event, 0, 1, b"", 4).is_empty());
    // grant_credit restores it and emits STREAM_CREDIT { events: 1 }.
    let a = s.grant_credit(1, 1).unwrap();
    assert_eq!(
        sent(&[a]),
        vec![(
            FrameType::StreamCredit,
            1,
            proto::Credit { events: 1 }.encode_to_vec()
        )]
    );
    assert!(frame(&mut s, FrameType::Event, 0, 1, b"", 5).is_empty());
    assert!(closed_with(
        &frame(&mut s, FrameType::Event, 0, 1, b"", 5),
        RpcStatus::ProtocolViolation
    ));
    // Our credits: send_event spends them; NoCredit at 0; a received STREAM_CREDIT restores.
    let mut s = ready(8, 1);
    let id = s.open_stream().unwrap();
    s.send_event(id).unwrap();
    assert_eq!(s.send_event(id), Err(LocalError::NoCredit));
    let c = proto::Credit { events: 3 }.encode_to_vec();
    assert!(frame(&mut s, FrameType::StreamCredit, 0, id, &c, 3).is_empty());
    for _ in 0..3 {
        s.send_event(id).unwrap();
    }
    assert_eq!(s.send_event(id), Err(LocalError::NoCredit));
    assert_eq!(s.grant_credit(id, 0), Err(LocalError::BadGrant));
    // A credit for a stream that has just ended is ignored; events 0 and stream 0 (OD-RPC-20) are refused; overflow is
    // refused. (A credit for a stream never opened is refused: `frames_on_never_opened_streams`.)
    s.local_end(id).unwrap();
    assert!(frame(&mut s, FrameType::Response, END_STREAM, id, b"", 3).is_empty());
    assert!(s.open_streams().is_empty(), "both halves ended");
    assert!(frame(&mut s, FrameType::StreamCredit, 0, id, &c, 3).is_empty());
    assert_eq!(s.phase(), Phase::Ready);
    let zero = proto::Credit { events: 0 }.encode_to_vec();
    let mut t = ready(8, 1);
    let tid = t.open_stream().unwrap();
    assert!(closed_with(
        &frame(&mut t, FrameType::StreamCredit, 0, tid, &zero, 3),
        RpcStatus::ProtocolViolation
    ));
    let mut t = ready(8, 1);
    assert!(closed_with(
        &frame(&mut t, FrameType::StreamCredit, 0, 0, &c, 3),
        RpcStatus::ProtocolViolation
    ));
    let mut t = ready(8, 1);
    let tid = t.open_stream().unwrap();
    let max = proto::Credit { events: u32::MAX }.encode_to_vec();
    assert!(closed_with(
        &frame(&mut t, FrameType::StreamCredit, 0, tid, &max, 3),
        RpcStatus::ProtocolViolation
    ));
}

#[test]
fn ping_pong_liveness() {
    let mut s = ready(8, 4); // last receive at 2
    assert!(s.poll(1_001).is_empty(), "idle for less than the interval");
    let a = s.poll(1_002);
    let p = sent(&a);
    assert_eq!(p.len(), 1);
    assert_eq!((p[0].0, p[0].1), (FrameType::Ping, 0));
    let nonce = proto::Ping::decode(p[0].2.as_slice()).unwrap().nonce;
    // No second PING while one is outstanding, even after another idle interval; a late PONG still matches.
    assert!(s.poll(2_500).is_empty());
    let pong = proto::Ping { nonce }.encode_to_vec();
    assert!(frame(&mut s, FrameType::Pong, 0, 0, &pong, 2_600).is_empty());
    assert_eq!(s.phase(), Phase::Ready);
    // A PONG with no PING outstanding, or the wrong nonce, is refused.
    assert!(closed_with(
        &frame(&mut s, FrameType::Pong, 0, 0, &pong, 2_700),
        RpcStatus::ProtocolViolation
    ));
    let mut s = ready(8, 4);
    s.poll(1_002);
    let wrong = proto::Ping {
        nonce: nonce.wrapping_add(7),
    }
    .encode_to_vec();
    assert!(closed_with(
        &frame(&mut s, FrameType::Pong, 0, 0, &wrong, 1_100),
        RpcStatus::ProtocolViolation
    ));
    // ping_miss_limit full intervals without a PONG close the session; one less does not.
    let mut s = ready(8, 4);
    s.poll(1_002);
    assert!(s.poll(1_002 + 2_999).is_empty());
    assert!(closed_with(
        &s.poll(1_002 + 3_000),
        RpcStatus::DeadlineExceeded
    ));
    // Traffic from the peer keeps the session idle-free: no PING while frames arrive.
    let mut s = ready(8, 4);
    frame(&mut s, FrameType::Request, 0, 1, b"", 900);
    assert!(s.poll(1_500).is_empty(), "the last frame arrived at 900");
    // A received PING is answered with the same nonce.
    let ping = proto::Ping { nonce: 0xFEED }.encode_to_vec();
    assert_eq!(
        sent(&frame(&mut s, FrameType::Ping, 0, 0, &ping, 1_600)),
        vec![(FrameType::Pong, 0, ping.clone())]
    );
}

/// A Ready acceptor session on the §3.25 defaults (PING after 5 s idle, three missed 5 s intervals), last frame at 2.
fn ready_defaults() -> Session {
    let mut s = Session::new(Side::Acceptor, SessionConfig::default(), 0);
    assert!(frame(&mut s, FrameType::Hello, 0, 0, b"", 1).is_empty());
    s.hello_verified(negotiated(8, 4, FeatureSet::EMPTY), 2)
        .unwrap();
    assert!(frame(&mut s, FrameType::HelloFinish, 0, 0, b"", 2).is_empty());
    s.finish_verified(2).unwrap();
    s
}

#[test]
fn a_peer_still_sending_outlives_a_long_unanswered_ping_and_a_silent_one_does_not() {
    // XO order (6 November 2026): a peer whose PONG waits behind a stall but which is still sending survives a stall
    // longer than 20 s; a silent peer still ends inside the 60 s idle budget. Default config, virtual time.
    let mut s = ready_defaults();
    let a = s.poll(5_002);
    assert_eq!(sent(&a).first().map(|p| p.0), Some(FrameType::Ping));
    let ping = proto::Ping { nonce: 0xD0 }.encode_to_vec();
    // 30 s of frames every 4 s from the peer (its own PINGs, each answered), never the PONG: the session stays Ready,
    // where counting from the PING alone would have closed it at 20_002
    let mut t = 5_002;
    while t < 35_002 {
        t += 4_000;
        assert_eq!(
            sent(&frame(&mut s, FrameType::Ping, 0, 0, &ping, t)),
            vec![(FrameType::Pong, 0, ping.clone())]
        );
        assert!(s.poll(t + 3_999).is_empty(), "frames keep arriving at {t}");
        assert_eq!(s.phase(), Phase::Ready);
    }
    // then silence: three full intervals after the last frame close it, one millisecond less does not
    assert!(s.poll(t + 14_999).is_empty());
    assert!(closed_with(
        &s.poll(t + 15_000),
        RpcStatus::DeadlineExceeded
    ));

    // a peer silent from the start: PING 5 s after its last frame, closed 20 s after it, inside 60 s
    let mut s = ready_defaults();
    assert!(!s.poll(5_002).is_empty());
    assert!(s.poll(20_001).is_empty());
    assert!(closed_with(&s.poll(20_002), RpcStatus::DeadlineExceeded));
}

#[test]
fn heard_counts_a_queued_frame_for_liveness_only() {
    // a caller held in a send reports the frames its reader queued (heard): liveness counts them like fed frames
    let mut s = ready_defaults();
    assert!(!s.poll(5_002).is_empty());
    s.heard(19_000);
    assert!(s.poll(33_999).is_empty(), "heard at 19 000");
    assert!(closed_with(&s.poll(34_000), RpcStatus::DeadlineExceeded));
    // with nothing heard the same session would have closed at 20 002; heard on a closed session changes nothing
    let mut s = ready_defaults();
    assert!(!s.poll(5_002).is_empty());
    assert!(closed_with(&s.poll(20_002), RpcStatus::DeadlineExceeded));
    s.heard(20_003);
    assert_eq!(s.phase(), Phase::Closed);
    assert!(s.poll(20_004).is_empty());
}

#[test]
fn goaway_both_directions() {
    // Received: our streams above the mark are unprocessed; no new streams; the budget is the minimum.
    let mut s = ready(8, 4);
    let a = s.open_stream().unwrap(); // 2
    let b = s.open_stream().unwrap(); // 4
    let c = s.open_stream().unwrap(); // 6
    let g = proto::GoAway {
        last_accepted_stream: a,
        reason: GoAwayReason::Drain.code(),
        drain_budget_ms: 10_000,
    }
    .encode_to_vec();
    assert_eq!(
        frame(&mut s, FrameType::GoAway, 0, 0, &g, 100),
        vec![Action::Unprocessed(vec![b, c])]
    );
    assert_eq!(s.phase(), Phase::Draining);
    assert_eq!(s.open_stream(), Err(LocalError::NotReady));
    // A later GOAWAY may lower the mark but never raise it.
    let raise = proto::GoAway {
        last_accepted_stream: c,
        reason: 1,
        drain_budget_ms: 10_000,
    }
    .encode_to_vec();
    let mut t = ready(8, 4);
    for _ in 0..3 {
        t.open_stream().unwrap();
    }
    let lower = proto::GoAway {
        last_accepted_stream: 0,
        reason: 1,
        drain_budget_ms: 10_000,
    }
    .encode_to_vec();
    assert_eq!(
        frame(&mut t, FrameType::GoAway, 0, 0, &g, 10),
        vec![Action::Unprocessed(vec![4, 6])]
    );
    assert_eq!(
        frame(&mut t, FrameType::GoAway, 0, 0, &lower, 11),
        vec![Action::Unprocessed(vec![2])]
    );
    // Stream 6 is one we opened, so only the never-raise rule refuses this mark.
    assert!(closed_with(
        &frame(&mut t, FrameType::GoAway, 0, 0, &raise, 12),
        RpcStatus::ProtocolViolation
    ));
    // The drain budget: min(peer's 10 000, our 30 000) from 100; stream 2 still open.
    assert!(
        s.poll(10_099)
            .iter()
            .all(|a| !matches!(a, Action::Close { .. }))
    );
    let end = s.poll(10_100);
    assert_eq!(
        end,
        vec![
            Action::Abandoned(vec![a]),
            Action::Close {
                status: RpcStatus::DeadlineExceeded
            }
        ]
    );
    // A drain that empties closes OK.
    let mut s = ready(8, 4);
    let id = s.open_stream().unwrap();
    frame(&mut s, FrameType::GoAway, 0, 0, &g, 100);
    s.local_end(id).unwrap();
    frame(&mut s, FrameType::Response, END_STREAM, id, b"", 200);
    assert!(closed_with(&s.poll(300), RpcStatus::Ok));
    // Refused: reason 0; a mark naming a stream we never opened or with the peer's parity. An unknown reason drains.
    for (last, reason) in [(0u64, 0u32), (8, 1), (1, 1)] {
        let mut s = ready(8, 4);
        s.open_stream().unwrap();
        let bad = proto::GoAway {
            last_accepted_stream: last,
            reason,
            drain_budget_ms: 1,
        }
        .encode_to_vec();
        assert!(
            closed_with(
                &frame(&mut s, FrameType::GoAway, 0, 0, &bad, 10),
                RpcStatus::ProtocolViolation
            ),
            "{last} {reason}"
        );
    }
    let mut s = ready(8, 4);
    let unknown = proto::GoAway {
        last_accepted_stream: 0,
        reason: 77,
        drain_budget_ms: 1,
    }
    .encode_to_vec();
    assert!(frame(&mut s, FrameType::GoAway, 0, 0, &unknown, 10).is_empty());
    assert_eq!(s.phase(), Phase::Draining);
    // Sent: GOAWAY names the highest peer stream accepted; later peer streams are ignored, with their frames.
    let mut s = ready(8, 4);
    frame(&mut s, FrameType::Request, 0, 1, b"", 3);
    frame(&mut s, FrameType::Request, 0, 3, b"", 3);
    let out = sent(&s.start_drain(GoAwayReason::CapKeyRotation, 50));
    assert_eq!(out.len(), 1);
    assert_eq!((out[0].0, out[0].1), (FrameType::GoAway, 0));
    let g = proto::GoAway::decode(out[0].2.as_slice()).unwrap();
    assert_eq!(
        (g.last_accepted_stream, g.reason, g.drain_budget_ms),
        (3, 3, 30_000)
    );
    assert!(frame(&mut s, FrameType::Request, 0, 5, b"", 60).is_empty());
    assert!(
        frame(&mut s, FrameType::Event, 0, 5, b"", 61).is_empty(),
        "frames on an ignored stream"
    );
    assert_eq!(s.open_streams(), vec![1, 3]);
    assert_eq!(s.phase(), Phase::Draining);
}

#[test]
fn decode_limits_follow_the_negotiated_session() {
    let mut s = Session::new(Side::Acceptor, CFG, 0);
    assert_eq!(s.decode_limits(), DecodeLimits::PRE_HELLO);
    frame(&mut s, FrameType::Hello, 0, 0, b"", 1);
    s.hello_verified(negotiated(8, 4, FeatureSet::EMPTY), 2)
        .unwrap();
    // §3.6 rule 8: PRE_HELLO until Ready, so also while the acceptor waits for HELLO_FINISH (0.9)
    assert_eq!(s.decode_limits(), DecodeLimits::PRE_HELLO);
    frame(&mut s, FrameType::HelloFinish, 0, 0, b"", 2);
    s.finish_verified(2).unwrap();
    let l = s.decode_limits();
    assert_eq!((l.max_body, l.inline_payload), (65_536, false));
    // INLINE_PAYLOAD is defined only when inline.small-payload was enabled (nv-stx7's #432 advisory (c)).
    let raw = |l: DecodeLimits| {
        let h = FrameHeader::new(FrameType::Request, 0, 1, 4, limits())
            .unwrap()
            .encode();
        let mut b = h;
        b[7] |= u8::try_from(INLINE_PAYLOAD).unwrap();
        FrameHeader::decode(&b, l).map(|_| ())
    };
    assert!(raw(l).is_err());
    let mut s = Session::new(Side::Acceptor, CFG, 0);
    frame(&mut s, FrameType::Hello, 0, 0, b"", 1);
    let with = FeatureSet::EMPTY.with(Feature::INLINE_SMALL_PAYLOAD);
    s.hello_verified(negotiated(8, 4, with), 2).unwrap();
    // While the acceptor waits for HELLO_FINISH the limits stay PRE_HELLO even though inline was negotiated (§3.6 rule
    // 8, 0.9): INLINE_PAYLOAD is not yet defined.
    assert_eq!(s.decode_limits(), DecodeLimits::PRE_HELLO);
    assert!(raw(s.decode_limits()).is_err());
    frame(&mut s, FrameType::HelloFinish, 0, 0, b"", 2);
    s.finish_verified(2).unwrap();
    assert!(s.decode_limits().inline_payload);
    assert!(raw(s.decode_limits()).is_ok());
}

#[test]
fn closed_is_sticky() {
    let mut s = ready(8, 4);
    assert!(closed_with(
        &frame(&mut s, FrameType::Hello, 0, 0, b"", 3),
        RpcStatus::ProtocolViolation
    ));
    let ping = proto::Ping { nonce: 1 }.encode_to_vec();
    assert!(frame(&mut s, FrameType::Ping, 0, 0, &ping, 4).is_empty());
    assert!(frame(&mut s, FrameType::Request, 0, 1, b"", 4).is_empty());
    assert!(s.poll(1_000_000).is_empty());
    assert!(s.start_drain(GoAwayReason::Drain, 5).is_empty());
    assert_eq!(s.open_stream(), Err(LocalError::NotReady));
    assert_eq!(s.phase(), Phase::Closed);
}

// nv-stx7's #446 review (rules 9 and 11). Each test pairs the refusal with the permitted case; the probes of the review
// are adopted here.

/// A session on either side in Ready.
fn ready_as(side: Side, max_streams: u32) -> Session {
    let mut s = Session::new(side, CFG, 0);
    let hello = match side {
        Side::Acceptor => FrameType::Hello,
        Side::Initiator => FrameType::HelloAck,
    };
    assert!(frame(&mut s, hello, 0, 0, b"", 1).is_empty());
    // 0.9 (§3.6 rule 15): the initiator builds HELLO_FINISH before it may be Ready; the acceptor waits for it
    if side == Side::Initiator {
        s.send_finish(vec![0x30; 72]).unwrap();
    }
    s.hello_verified(negotiated(max_streams, 4, FeatureSet::EMPTY), 2)
        .unwrap();
    if side == Side::Acceptor {
        assert!(frame(&mut s, FrameType::HelloFinish, 0, 0, b"", 2).is_empty());
        s.finish_verified(2).unwrap();
    }
    assert_eq!(s.phase(), Phase::Ready);
    s
}

// SEAM-08 INV-RPC-18: HELLO_FINISH, both sides and both halves (0.9, §3.6 rules 8 and 15)
#[test]
fn hello_finish_gate() {
    let fin = |s: &mut Session, now| frame(s, FrameType::HelloFinish, 0, 0, b"", now);
    // DENY (acceptor): a REQUEST after hello_verified and before finish_verified; the 0.8 shortcut (Ready at
    // hello_verified) is gone.
    let mut s = Session::new(Side::Acceptor, CFG, 0);
    frame(&mut s, FrameType::Hello, 0, 0, b"", 1);
    s.hello_verified(negotiated(8, 4, FeatureSet::EMPTY), 2)
        .unwrap();
    assert_eq!(s.phase(), Phase::Handshake);
    assert!(closed_with(
        &frame(&mut s, FrameType::Request, 0, 1, b"", 3),
        RpcStatus::ProtocolViolation
    ));
    // DENY (acceptor): HELLO_FINISH before its HELLO_ACK went out (no hello_verified yet).
    let mut s = Session::new(Side::Acceptor, CFG, 0);
    frame(&mut s, FrameType::Hello, 0, 0, b"", 1);
    assert!(closed_with(&fin(&mut s, 2), RpcStatus::ProtocolViolation));
    // DENY (acceptor): a second HELLO_FINISH; finish_verified without one; finish_verified twice.
    let mut s = Session::new(Side::Acceptor, CFG, 0);
    frame(&mut s, FrameType::Hello, 0, 0, b"", 1);
    s.hello_verified(negotiated(8, 4, FeatureSet::EMPTY), 2)
        .unwrap();
    assert_eq!(s.finish_verified(2), Err(LocalError::NoFinish));
    assert!(fin(&mut s, 3).is_empty());
    assert!(closed_with(&fin(&mut s, 4), RpcStatus::ProtocolViolation));
    let mut s = ready_as(Side::Acceptor, 8);
    assert_eq!(s.finish_verified(5), Err(LocalError::NotReady));
    // DENY: HELLO_FINISH after Ready, on the acceptor.
    assert!(closed_with(&fin(&mut s, 6), RpcStatus::ProtocolViolation));
    // DENY (initiator): it never receives a HELLO_FINISH, before or after HELLO_ACK.
    let mut s = Session::new(Side::Initiator, CFG, 0);
    assert!(closed_with(&fin(&mut s, 1), RpcStatus::ProtocolViolation));
    let mut s = Session::new(Side::Initiator, CFG, 0);
    frame(&mut s, FrameType::HelloAck, 0, 0, b"", 1);
    assert!(closed_with(&fin(&mut s, 2), RpcStatus::ProtocolViolation));
    // DENY (initiator): Ready without send_finish; send_finish before HELLO_ACK, empty, 73 bytes, twice; the acceptor
    // never sends one; finish_verified on the initiator.
    let mut s = Session::new(Side::Initiator, CFG, 0);
    assert_eq!(s.send_finish(vec![0x30; 72]), Err(LocalError::NoHello));
    frame(&mut s, FrameType::HelloAck, 0, 0, b"", 1);
    assert_eq!(
        s.hello_verified(negotiated(8, 4, FeatureSet::EMPTY), 2),
        Err(LocalError::FinishNotSent)
    );
    assert_eq!(s.send_finish(vec![]), Err(LocalError::ProofLength));
    assert_eq!(s.send_finish(vec![0x30; 73]), Err(LocalError::ProofLength));
    assert_eq!(s.finish_verified(2), Err(LocalError::HandshakeOrder));
    // PRESERVE (initiator): the frame is built on stream 0 with the proof, then Ready, then a stream opens.
    let Ok(Action::Send { header, body }) = s.send_finish(vec![0x30; 72]) else {
        panic!("send_finish builds the frame");
    };
    assert_eq!(
        (header.frame_type(), header.stream_id()),
        (FrameType::HelloFinish, 0)
    );
    assert_eq!(
        proto::HelloFinish::decode(body.as_slice())
            .unwrap()
            .channel_binding_proof,
        vec![0x30; 72]
    );
    assert_eq!(
        s.send_finish(vec![0x30; 72]),
        Err(LocalError::HandshakeOrder)
    );
    s.hello_verified(negotiated(8, 4, FeatureSet::EMPTY), 2)
        .unwrap();
    assert_eq!(s.phase(), Phase::Ready);
    assert!(s.open_stream().is_ok());
    let mut a = Session::new(Side::Acceptor, CFG, 0);
    assert_eq!(
        a.send_finish(vec![0x30; 72]),
        Err(LocalError::HandshakeOrder)
    );
    // PRESERVE (acceptor): Ready after HELLO_FINISH and finish_verified, and a REQUEST is then taken.
    let mut s = ready_as(Side::Acceptor, 8);
    assert!(frame(&mut s, FrameType::Request, 0, 1, b"", 7).is_empty());
    assert_eq!(s.open_streams(), vec![1]);
    // The hello timeout covers the wait for HELLO_FINISH.
    let mut s = Session::new(Side::Acceptor, CFG, 0);
    frame(&mut s, FrameType::Hello, 0, 0, b"", 1);
    s.hello_verified(negotiated(8, 4, FeatureSet::EMPTY), 2)
        .unwrap();
    assert!(s.poll(4_999).is_empty());
    assert!(closed_with(&s.poll(5_000), RpcStatus::DeadlineExceeded));
}

fn violated(a: &[Action]) -> bool {
    a.contains(&Action::Close {
        status: RpcStatus::ProtocolViolation,
    })
}

fn goaway_of(a: &[Action]) -> proto::GoAway {
    let (t, _, body) = sent(a).into_iter().next().expect("a frame was sent");
    assert_eq!(t, FrameType::GoAway);
    proto::GoAway::decode(body.as_slice()).unwrap()
}

/// Rule 11: the GOAWAY sender opens no new stream. Its pre-GOAWAY stream keeps working (preserve); a new REQUEST after
/// its GOAWAY is a violation (deny).
#[test]
fn goaway_sender_opens_no_new_stream() {
    let mut s = ready(8, 4);
    assert!(frame(&mut s, FrameType::Request, 0, 1, b"", 10).is_empty());
    let g = proto::GoAway {
        last_accepted_stream: 0,
        reason: GoAwayReason::Drain.code(),
        drain_budget_ms: 30_000,
    }
    .encode_to_vec();
    assert!(frame(&mut s, FrameType::GoAway, 0, 0, &g, 11).is_empty());
    assert!(frame(&mut s, FrameType::Event, 0, 1, b"", 12).is_empty());
    assert_eq!(s.open_streams(), vec![1]);
    let a = frame(&mut s, FrameType::Request, 0, 3, b"", 13);
    assert!(closed_with(&a, RpcStatus::ProtocolViolation), "{a:?}");
}

/// Rule 9: `max_streams` bounds each side's own streams, so two conformant sides opening concurrently at the limit
/// both stay up (preserve); a side opening past its own limit is still refused (deny).
#[test]
fn max_streams_counts_each_direction() {
    let mut a = ready_as(Side::Initiator, 2);
    let mut b = ready_as(Side::Acceptor, 2);
    let a1 = a.open_stream().unwrap();
    let b1 = b.open_stream().unwrap();
    assert!(frame(&mut b, FrameType::Request, 0, a1, b"", 10).is_empty());
    assert!(frame(&mut a, FrameType::Request, 0, b1, b"", 10).is_empty());
    let a2 = a.open_stream().unwrap();
    let b2 = b.open_stream().unwrap();
    let at_b = frame(&mut b, FrameType::Request, 0, a2, b"", 11);
    let at_a = frame(&mut a, FrameType::Request, 0, b2, b"", 11);
    assert!(at_b.is_empty() && at_a.is_empty(), "{at_b:?} {at_a:?}");
    assert_eq!((a.phase(), b.phase()), (Phase::Ready, Phase::Ready));
    // Each side now holds two of its own: a third is refused locally.
    assert_eq!(a.open_stream(), Err(LocalError::TooManyStreams));
    // A fully ended stream frees its slot on both sides (the counts never leak).
    a.local_end(a1).unwrap();
    assert!(frame(&mut a, FrameType::Response, END_STREAM, a1, b"", 12).is_empty());
    b.local_end(a1).unwrap();
    assert!(frame(&mut b, FrameType::Event, END_STREAM, a1, b"", 12).is_empty());
    assert!(!a.open_streams().contains(&a1) && !b.open_streams().contains(&a1));
    let a3 = a.open_stream().unwrap();
    assert!(frame(&mut b, FrameType::Request, 0, a3, b"", 13).is_empty());
    b.local_end(b1).unwrap();
    assert!(frame(&mut b, FrameType::Response, END_STREAM, b1, b"", 13).is_empty());
    assert!(b.open_stream().is_ok(), "our own slot is freed too");
    // A REQUEST taking the peer beyond its own limit is a violation.
    let over = a3 + 2;
    assert!(closed_with(
        &frame(&mut b, FrameType::Request, 0, over, b"", 14),
        RpcStatus::ProtocolViolation
    ));
}

/// Rule 11: a second GOAWAY sends the stored minimum mark, even after a REQUEST ignored above the first mark (deny the
/// raise); the peer machine takes both GOAWAYs (preserve).
#[test]
fn second_goaway_never_raises_the_sent_mark() {
    let mut storage = ready_as(Side::Acceptor, 8);
    let mut lb = ready_as(Side::Initiator, 8);
    let r1 = lb.open_stream().unwrap();
    assert!(frame(&mut storage, FrameType::Request, 0, r1, b"", 10).is_empty());
    let g1 = goaway_of(&storage.start_drain(GoAwayReason::Drain, 11));
    let r2 = lb.open_stream().unwrap();
    assert!(frame(&mut storage, FrameType::Request, 0, r2, b"", 12).is_empty());
    let g2 = goaway_of(&storage.start_drain(GoAwayReason::AdmissionRefreshFailed, 13));
    assert_eq!((g1.last_accepted_stream, g2.last_accepted_stream), (r1, r1));
    assert_eq!(
        frame(&mut lb, FrameType::GoAway, 0, 0, &g1.encode_to_vec(), 14),
        vec![Action::Unprocessed(vec![r2])]
    );
    let x2 = frame(&mut lb, FrameType::GoAway, 0, 0, &g2.encode_to_vec(), 15);
    assert!(!violated(&x2), "{x2:?}");
    assert_eq!(lb.phase(), Phase::Draining);
}

/// Rule 9: a RESPONSE comes only from the side that did not open the stream. The peer's RESPONSE on our stream is
/// accepted, and so is its EVENT on its own stream (preserve); its RESPONSE on its own stream is a violation (deny).
#[test]
fn response_only_from_the_side_that_did_not_open() {
    let mut s = ready(8, 4);
    let ours = s.open_stream().unwrap();
    assert!(frame(&mut s, FrameType::Response, 0, ours, b"", 10).is_empty());
    assert!(frame(&mut s, FrameType::Request, 0, 1, b"", 10).is_empty());
    assert!(frame(&mut s, FrameType::Event, 0, 1, b"", 11).is_empty());
    assert!(closed_with(
        &frame(&mut s, FrameType::Response, 0, 1, b"", 12),
        RpcStatus::ProtocolViolation
    ));
}

/// Rule 9: a credit or stream frame for a stream that was never opened is a violation (deny); after our GOAWAY, frames
/// on a peer stream we ignored above the mark are ignored (preserve), but a peer ID it never REQUESTed is not.
#[test]
fn frames_on_never_opened_streams() {
    let c = proto::Credit { events: 1 }.encode_to_vec();
    let mut s = ready(8, 4);
    assert!(closed_with(
        &frame(&mut s, FrameType::StreamCredit, 0, 1001, &c, 10),
        RpcStatus::ProtocolViolation
    ));
    let mut s = ready(8, 4);
    assert!(closed_with(
        &frame(&mut s, FrameType::StreamCredit, 0, 2, &c, 10),
        RpcStatus::ProtocolViolation
    ));
    let mut s = ready(8, 4);
    assert!(frame(&mut s, FrameType::Request, 0, 1, b"", 10).is_empty());
    s.start_drain(GoAwayReason::Drain, 11);
    assert!(frame(&mut s, FrameType::Request, 0, 3, b"", 12).is_empty());
    assert!(frame(&mut s, FrameType::Event, 0, 3, b"", 13).is_empty());
    assert!(frame(&mut s, FrameType::StreamCredit, 0, 3, &c, 13).is_empty());
    assert_eq!(s.phase(), Phase::Draining);
    assert!(closed_with(
        &frame(&mut s, FrameType::Event, 0, 5, b"", 14),
        RpcStatus::ProtocolViolation
    ));
}

/// Rule 11: `drain_budget_ms` 0 means "no drain time": the open streams are handed over at the next tick (the
/// receiver's own budget does not lengthen it); a positive budget still waits. (0.15: `DRAIN`, since `REVOKED` drains
/// with budget 0 whatever the frame carries, so it would no longer exercise the sent budget.)
#[test]
fn zero_drain_budget_drains_at_the_next_tick() {
    let zero = proto::GoAway {
        last_accepted_stream: 2,
        reason: GoAwayReason::Drain.code(),
        drain_budget_ms: 0,
    }
    .encode_to_vec();
    let mut s = ready(8, 4);
    let id = s.open_stream().unwrap();
    assert!(frame(&mut s, FrameType::GoAway, 0, 0, &zero, 100).is_empty());
    assert_eq!(
        s.poll(100),
        vec![
            Action::Abandoned(vec![id]),
            Action::Close {
                status: RpcStatus::DeadlineExceeded
            }
        ]
    );
    let one = proto::GoAway {
        last_accepted_stream: 2,
        reason: GoAwayReason::Drain.code(),
        drain_budget_ms: 1,
    }
    .encode_to_vec();
    let mut s = ready(8, 4);
    s.open_stream().unwrap();
    assert!(frame(&mut s, FrameType::GoAway, 0, 0, &one, 100).is_empty());
    assert!(s.poll(100).is_empty());
    assert_eq!(s.phase(), Phase::Draining);
}

/// Rule 11 (0.15; nv-stx owner ruling, 6 November 2026): `REVOKED` drains with budget 0, enforced by the receiver
/// whatever `drain_budget_ms` the frame carries. The drain deadline is the GOAWAY's own tick.
#[test]
fn revoked_goaway_drains_with_budget_zero_whatever_it_carries() {
    let revoked = proto::GoAway {
        last_accepted_stream: 2,
        reason: GoAwayReason::Revoked.code(),
        drain_budget_ms: 30_000,
    }
    .encode_to_vec();
    let mut s = ready(8, 4);
    let id = s.open_stream().unwrap();
    assert!(frame(&mut s, FrameType::GoAway, 0, 0, &revoked, 100).is_empty());
    assert_eq!(s.phase(), Phase::Draining);
    // the deadline is exactly 100: one tick earlier nothing closes, at 100 the open stream is handed over
    assert!(
        s.poll(99)
            .iter()
            .all(|a| !matches!(a, Action::Close { .. } | Action::Abandoned(_)))
    );
    assert_eq!(
        s.poll(100),
        vec![
            Action::Abandoned(vec![id]),
            Action::Close {
                status: RpcStatus::DeadlineExceeded
            }
        ]
    );
}

/// PRESERVE pair of the above: `DRAIN`, the other known reasons and an unknown reason (read as `DRAIN`) with the same
/// 30 000 ms keep min(sent, `rpc.session_drain_ms`); with a sent 10 000 below the configured 30 000 the minimum is the
/// sender's.
#[test]
fn non_revoked_goaway_keeps_the_minimum_budget() {
    for reason in [
        GoAwayReason::Drain.code(),
        GoAwayReason::AdmissionRefreshFailed.code(),
        GoAwayReason::CapKeyRotation.code(),
        99,
    ] {
        for (sent, deadline) in [(30_000u32, 30_100u64), (10_000, 10_100)] {
            let g = proto::GoAway {
                last_accepted_stream: 2,
                reason,
                drain_budget_ms: sent,
            }
            .encode_to_vec();
            let mut s = ready(8, 4);
            let id = s.open_stream().unwrap();
            assert!(frame(&mut s, FrameType::GoAway, 0, 0, &g, 100).is_empty());
            for t in [100, deadline - 1] {
                assert!(
                    s.poll(t)
                        .iter()
                        .all(|a| !matches!(a, Action::Close { .. } | Action::Abandoned(_))),
                    "reason {reason} sent {sent} at {t}"
                );
            }
            assert_eq!(
                s.poll(deadline),
                vec![
                    Action::Abandoned(vec![id]),
                    Action::Close {
                        status: RpcStatus::DeadlineExceeded
                    }
                ],
                "reason {reason} sent {sent}"
            );
        }
    }
}

// The SESSION_ERROR body (§3.6 rule 13, SEAM-08 0.4).

/// Delivers the frame of a `Send` action to `to`.
fn deliver(to: &mut Session, a: &Action, now: u64) -> Vec<Action> {
    let Action::Send { header, body } = a else {
        panic!("expected a Send action, got {a:?}");
    };
    assert_eq!(header.frame_type(), FrameType::SessionError);
    to.on_frame(*header, body, now)
}

fn peer_error(a: &[Action]) -> (Option<RpcStatus>, nv_stx_errors::map::rpc::DecodedStatus) {
    match a.last() {
        Some(Action::PeerError { status, error }) => (*status, error.clone()),
        other => panic!("no PeerError: {other:?}"),
    }
}

#[test]
fn session_error_round_trip() {
    let r = ReconcileRef::Commit { commit_id: 42 };
    let e = NvStxError::builder(err::ERR_DEADLINE_EXCEEDED)
        .retry(RetryClass::Reconcile)
        .effect(Effect::Unknown)
        .reconcile(r)
        .guard(GuardId::new("rpc.liveness").unwrap())
        .origin("nv-stx-storage/rpc.session")
        .retry_after(100)
        .build();
    // PRESERVE: after Ready the sender's whole error reaches the peer, and both sides end Closed.
    let mut lb = ready_as(Side::Initiator, 8);
    let mut storage = ready_as(Side::Acceptor, 8);
    let out = storage.session_error(RpcStatus::DeadlineExceeded, &e);
    assert_eq!(out.len(), 2);
    assert_eq!(
        out[1],
        Action::Close {
            status: RpcStatus::DeadlineExceeded
        }
    );
    assert_eq!(storage.phase(), Phase::Closed);
    let (status, d) = peer_error(&deliver(&mut lb, &out[0], 10));
    assert_eq!(status, Some(RpcStatus::DeadlineExceeded));
    assert_eq!(d.code, err::ERR_DEADLINE_EXCEEDED);
    assert_eq!(d.guard.as_deref(), Some("rpc.liveness"));
    assert_eq!(d.origin.as_deref(), Some("nv-stx-storage/rpc.session"));
    assert_eq!(d.retry_after.map(|x| x.as_millis()), Some(100));
    assert_eq!(
        d.effect,
        Effect::None,
        "a session-level refusal is classified as a read"
    );
    assert!(d.defects.is_empty(), "{:?}", d.defects);
    assert_eq!(lb.phase(), Phase::Closed);
    // DENY: OK is never a SESSION_ERROR, and a Closed session sends nothing.
    let mut s = ready_as(Side::Acceptor, 8);
    assert!(s.session_error(RpcStatus::Ok, &e).is_empty());
    assert_eq!(s.phase(), Phase::Ready);
    assert_eq!(s.session_error(RpcStatus::Internal, &e).len(), 2);
    assert!(s.session_error(RpcStatus::Internal, &e).is_empty());
}

#[test]
fn session_error_before_ready_strips_operator_fields() {
    let e = NvStxError::builder(err::ERR_UNSUPPORTED)
        .guard(GuardId::new("rpc.hello").unwrap())
        .origin("nv-stx-storage/rpc.hello")
        .build();
    // DENY: in the Handshake phase the peer is not yet admitted; no guard or origin is sent.
    let mut acceptor = Session::new(Side::Acceptor, CFG, 0);
    assert!(frame(&mut acceptor, FrameType::Hello, 0, 0, b"", 1).is_empty());
    let out = acceptor.session_error(RpcStatus::RequiredFeatureUnknown, &e);
    let Action::Send { body, .. } = &out[0] else {
        panic!("{out:?}");
    };
    let wire = proto::SessionError::decode(body.as_slice()).unwrap();
    let es = wire.error.unwrap();
    assert!(es.guard.is_empty() && es.origin.is_empty() && es.vendor.is_empty());
    // PRESERVE: the classification still reaches the peer.
    let mut initiator = Session::new(Side::Initiator, CFG, 0);
    let (status, d) = peer_error(&deliver(&mut initiator, &out[0], 2));
    assert_eq!(status, Some(RpcStatus::RequiredFeatureUnknown));
    assert_eq!(d.code, err::ERR_UNSUPPORTED);
    assert!(d.guard.is_none() && d.defects.is_empty());
    // After Ready the same error carries its guard.
    let mut s = ready_as(Side::Acceptor, 8);
    let out = s.session_error(RpcStatus::Internal, &e);
    let Action::Send { body, .. } = &out[0] else {
        panic!("{out:?}");
    };
    let es = proto::SessionError::decode(body.as_slice())
        .unwrap()
        .error
        .unwrap();
    assert_eq!(es.guard, "rpc.hello");
}

#[test]
fn session_error_body_faults() {
    // A missing ErrorStatus: ERR_UNKNOWN_CODE with MissingStatus.
    let none = proto::SessionError {
        status: RpcStatus::Internal.to_wire(),
        error: None,
    }
    .encode_to_vec();
    let mut s = ready(8, 4);
    let (status, d) = peer_error(&frame(&mut s, FrameType::SessionError, 0, 0, &none, 3));
    assert_eq!(status, Some(RpcStatus::Internal));
    assert_eq!(d.code, err::ERR_UNKNOWN_CODE);
    assert!(d.defects.contains(&PeerDefect::MissingStatus));
    // Garbage: ERR_MALFORMED_MESSAGE with Malformed, no status.
    let mut s = ready(8, 4);
    let (status, d) = peer_error(&frame(&mut s, FrameType::SessionError, 0, 0, &[0xFF; 3], 3));
    assert_eq!(status, None);
    assert_eq!(d.code, err::ERR_MALFORMED_MESSAGE);
    assert!(d.defects.contains(&PeerDefect::Malformed));
    // An unknown status number, and OK, are no status; the error is still decoded.
    for bad in [99, RpcStatus::Ok.to_wire()] {
        let body = proto::SessionError {
            status: bad,
            error: Some(session_error_for(RpcStatus::Internal).to_status().into()),
        }
        .encode_to_vec();
        let mut s = ready(8, 4);
        let (status, d) = peer_error(&frame(&mut s, FrameType::SessionError, 0, 0, &body, 3));
        assert_eq!(status, None, "{bad}");
        assert_eq!(d.code, err::ERR_INTERNAL);
    }
}

#[test]
fn session_error_abandons_open_streams() {
    let body = proto::SessionError {
        status: RpcStatus::Draining.to_wire(),
        error: Some(session_error_for(RpcStatus::Internal).to_status().into()),
    }
    .encode_to_vec();
    // With streams open: Abandoned(ids), then PeerError.
    let mut s = ready(8, 4);
    let ours = s.open_stream().unwrap();
    assert!(frame(&mut s, FrameType::Request, 0, 1, b"", 3).is_empty());
    let a = frame(&mut s, FrameType::SessionError, 0, 0, &body, 4);
    assert_eq!(a.len(), 2, "{a:?}");
    assert_eq!(a[0], Action::Abandoned(vec![1, ours]));
    assert!(matches!(a[1], Action::PeerError { .. }));
    assert_eq!(s.phase(), Phase::Closed);
    // With none: only PeerError.
    let mut s = ready(8, 4);
    let a = frame(&mut s, FrameType::SessionError, 0, 0, &body, 4);
    assert_eq!(a.len(), 1);
    assert!(matches!(a[0], Action::PeerError { .. }));
}

#[test]
fn session_error_for_table() {
    for (status, code) in [
        (RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE),
        (RpcStatus::DeadlineExceeded, err::ERR_DEADLINE_EXCEEDED),
        (RpcStatus::VersionUnsupported, err::ERR_UNSUPPORTED),
        (RpcStatus::RequiredFeatureUnknown, err::ERR_UNSUPPORTED),
        (RpcStatus::Internal, err::ERR_INTERNAL),
        (RpcStatus::Draining, err::ERR_INTERNAL),
    ] {
        assert_eq!(session_error_for(status).code(), code, "{status:?}");
    }
}

/// A Dispatch envelope whose target is `kind` and whose `op` carries `op_len` bytes (decode only: the bound never
/// validates the body).
fn dispatch_with(kind: proto::exec::target_identity::Kind, op_len: usize) -> Vec<u8> {
    proto::Envelope {
        service: nv_stx_rpc::exec::service::EXEC,
        method: nv_stx_rpc::exec::method::DISPATCH,
        body: Some(proto::envelope::Body::Dispatch(proto::exec::Dispatch {
            op: vec![7; op_len],
            target: Some(proto::exec::TargetIdentity { kind: Some(kind) }),
            ..Default::default()
        })),
        ..Default::default()
    }
    .encode_to_vec()
}

/// `n` parts, each with a quoted 32-hex ETag and a 32-byte part checksum: the longest a part the lb sends can be.
fn complete_parts(n: u32) -> proto::exec::target_identity::Kind {
    proto::exec::target_identity::Kind::Complete(proto::exec::CompleteTarget {
        bucket: vec![0x66; 16],
        key: vec![b'k'; 1024],
        upload_id: vec![0xAB; 16],
        generation: vec![0x5B; 16],
        parts: (1..=n)
            .map(|p| proto::exec::CompletedPart {
                part_number: p,
                etag: b"\"0123456789abcdef0123456789abcdef\"".to_vec(),
                checksum_alg: 3,
                checksum: vec![0xC5; 32],
            })
            .collect(),
        continued: false,
        expected_head: None,
        if_none_match_any: false,
        lock_token: Vec::new(),
    })
}

/// SEAM-08 §3.3 (clarified in place at 1.0, 7 November 2026), INV-RPC-28. On a Ready session that agreed a 1 MiB
/// `max_frame_body`: ALLOW, a CompleteMultipartUpload Dispatch of 10,000 worst-case parts (over 64 KiB) opens its
/// stream. DENY: any other frame over 64 KiB ends the session PROTOCOL_VIOLATION (a Dispatch of another target, an
/// EVENT); a Complete over the 1 MiB bound is out of bound too (no frame header can carry it); a Dispatch of exactly
/// 64 KiB is taken.
#[test]
fn only_a_complete_dispatch_may_exceed_64_kib() {
    use nv_stx_rpc::exec::{COMPLETE_BODY_MAX, FRAME_BODY_MAX, body_within_bound};
    let big = || {
        let mut s = Session::new(Side::Acceptor, CFG, 0);
        assert!(frame(&mut s, FrameType::Hello, 0, 0, b"", 1).is_empty());
        let mut n = negotiated(8, 4, FeatureSet::EMPTY);
        n.limits.max_frame_body = 1 << 20;
        s.hello_verified(n, 2).unwrap();
        assert!(frame(&mut s, FrameType::HelloFinish, 0, 0, b"", 2).is_empty());
        s.finish_verified(2).unwrap();
        s
    };
    let fmax = usize::try_from(FRAME_BODY_MAX).unwrap();
    let cmax = usize::try_from(COMPLETE_BODY_MAX).unwrap();
    let complete = dispatch_with(complete_parts(10_000), 16);
    let n = complete.len();
    assert!(n > fmax && n < cmax, "{n}");
    assert!(body_within_bound(FrameType::Request, &complete));
    let mut s = big();
    assert!(frame(&mut s, FrameType::Request, 0, 1, &complete, 3).is_empty());
    assert_eq!(s.open_streams(), vec![1]);

    let put = proto::exec::target_identity::Kind::Put(proto::exec::PutTarget::default());
    // the same Dispatch at the bound is taken, one byte of op over it is not
    // grow op until the envelope is exactly 64 KiB (each length prefix it crosses grows too)
    let base = dispatch_with(put.clone(), 0).len();
    let at = (fmax - base - 8..fmax - base)
        .map(|l| dispatch_with(put.clone(), l))
        .find(|e| e.len() == fmax)
        .expect("an op length that makes the envelope exactly 64 KiB");
    let over = dispatch_with(put, fmax);
    assert!(body_within_bound(FrameType::Request, &at));
    assert!(!body_within_bound(FrameType::Request, &over));
    assert!(frame(&mut s, FrameType::Request, 0, 3, &at, 4).is_empty());
    assert!(closed_with(
        &frame(&mut s, FrameType::Request, 0, 5, &over, 5),
        RpcStatus::ProtocolViolation
    ));
    // an EVENT carrying the Complete's bytes is not a REQUEST
    let mut s = big();
    assert!(frame(&mut s, FrameType::Request, 0, 1, b"", 3).is_empty());
    assert!(!body_within_bound(FrameType::Event, &complete));
    assert!(closed_with(
        &frame(&mut s, FrameType::Event, 0, 1, &complete, 4),
        RpcStatus::ProtocolViolation
    ));
    // a Complete over the 1 MiB bound
    let huge = dispatch_with(complete_parts(1), cmax);
    assert!(huge.len() > cmax);
    assert!(!body_within_bound(FrameType::Request, &huge));
}

/// S4.7's third exception, shape (B) (the SEAM-03/SEAM-08 owners' ruling of 13 November 2026): only the RESPONSE on a
/// stream opened for META `ReadPolicyState` (its `PolicyStateAnswer`) may pass 64 KiB, up to 128 KiB. The bound is the
/// stream's, chosen from the REQUEST's service and method when it opened, and checked from the RESPONSE header alone.
/// ALLOW: the 87,903-byte worst-case answer (nv-stx-lb's `s47_the_worst_case_policy_state_request_and_answer_fit_one_frame`
/// feeds the real one) and an answer at exactly 128 KiB; a 64 KiB answer on any stream. DENY, each refused from the
/// header with no body byte handed over: 128 KiB + 1 on a `ReadPolicyState` stream; 64 KiB + 1 on a stream opened for
/// another META method, for EXEC, or by `open_stream`; and with real bytes too. DENY: a `ReadPolicyState` REQUEST over
/// 64 KiB (the request exception is gone), and `body_within_bound` refuses every RESPONSE over 64 KiB.
#[test]
fn only_a_policy_state_answer_may_exceed_64_kib() {
    use nv_stx_rpc::exec::{
        FRAME_BODY_MAX, POLICY_STATE_BODY_MAX, body_within_bound, method, request_kind,
        response_body_max, service,
    };
    use nv_stx_rpc::meta::method as meta_method;
    use proto::{envelope, response_envelope};
    // the lb's side: an initiator that agreed the hard cap, so the frame header decode never refuses first
    let ready = || {
        let mut s = Session::new(Side::Initiator, CFG, 0);
        assert!(frame(&mut s, FrameType::HelloAck, 0, 0, b"", 1).is_empty());
        s.send_finish(vec![0x30; 72]).unwrap();
        let mut n = negotiated(8, 4, FeatureSet::EMPTY);
        n.limits.max_frame_body = 1 << 20;
        s.hello_verified(n, 2).unwrap();
        assert_eq!(s.phase(), Phase::Ready);
        s
    };
    let resp = |body: response_envelope::Body| {
        proto::ResponseEnvelope {
            status: RpcStatus::Ok.to_wire(),
            error: None,
            required: None,
            body: Some(body),
        }
        .encode_to_vec()
    };
    let psa = |n: usize| resp(response_envelope::Body::PolicyStateAnswer(vec![0x5A; n]));
    let loa = |n: usize| resp(response_envelope::Body::ListObjectsAnswer(vec![0x5A; n]));
    let max = usize::try_from(POLICY_STATE_BODY_MAX).unwrap();
    let at_max = (max - 16..max)
        .map(psa)
        .find(|e| e.len() == max)
        .expect("an answer envelope of exactly 128 KiB");
    let rps_stream = |s: &mut Session| {
        s.open_stream_for(service::META, meta_method::READ_POLICY_STATE)
            .unwrap()
    };
    assert_eq!(
        response_body_max(service::META, meta_method::READ_POLICY_STATE),
        POLICY_STATE_BODY_MAX
    );
    // ALLOW: the worst-case answer and one at the bound, each on its ReadPolicyState stream
    for (what, body) in [("worst case", psa(87_903)), ("at 128 KiB", at_max)] {
        assert!(body.len() > 65_536, "{what}");
        let mut s = ready();
        let id = rps_stream(&mut s);
        let got = frame(&mut s, FrameType::Response, END_STREAM, id, &body, 3);
        assert!(got.is_empty(), "ALLOW {what}: {got:?}");
        assert_eq!(s.phase(), Phase::Ready, "{what}");
    }
    // the header alone decides: no body byte is handed over (`body` is empty while `body_len` names the size)
    let header_only = |s: &mut Session, id: u64, len: u32| {
        let h = FrameHeader::new(FrameType::Response, END_STREAM, id, len, s.decode_limits())
            .expect("within the agreed 1 MiB");
        s.on_frame(h, &[], 3)
    };
    // DENY: 128 KiB + 1 on a ReadPolicyState stream
    let mut s = ready();
    let id = rps_stream(&mut s);
    assert!(closed_with(
        &header_only(&mut s, id, POLICY_STATE_BODY_MAX + 1),
        RpcStatus::ProtocolViolation
    ));
    // DENY: 64 KiB + 1 on every other kind of stream; ALLOW: 64 KiB on each
    type Open = fn(&mut Session) -> u64;
    let others: [(&str, Open); 3] = [
        ("META ListObjects", |s| {
            s.open_stream_for(service::META, meta_method::LIST_OBJECTS)
                .unwrap()
        }),
        ("EXEC Dispatch", |s| {
            s.open_stream_for(service::EXEC, method::DISPATCH).unwrap()
        }),
        ("open_stream", |s| s.open_stream().unwrap()),
    ];
    for (what, open) in others {
        let mut s = ready();
        let id = open(&mut s);
        assert!(
            closed_with(
                &header_only(&mut s, id, FRAME_BODY_MAX + 1),
                RpcStatus::ProtocolViolation
            ),
            "DENY {what}"
        );
        let mut s = ready();
        let id = open(&mut s);
        assert!(
            header_only(&mut s, id, FRAME_BODY_MAX).is_empty(),
            "ALLOW 64 KiB on {what}"
        );
    }
    // DENY with real bytes: another answer kind over 64 KiB, even one naming PolicyStateAnswer, on a ListObjects stream
    for body in [loa(70_000), psa(70_000)] {
        let mut s = ready();
        let id = s
            .open_stream_for(service::META, meta_method::LIST_OBJECTS)
            .unwrap();
        assert!(closed_with(
            &frame(&mut s, FrameType::Response, END_STREAM, id, &body, 3),
            RpcStatus::ProtocolViolation
        ));
    }
    // DENY: no RESPONSE passes 64 KiB on its bytes alone; the request exception is gone
    assert!(!body_within_bound(FrameType::Response, &psa(87_903)));
    let rps = proto::Envelope {
        service: service::META,
        method: meta_method::READ_POLICY_STATE,
        body: Some(envelope::Body::ReadPolicyState(vec![0x5A; 70_000])),
        ..Default::default()
    }
    .encode_to_vec();
    assert!(!body_within_bound(FrameType::Request, &rps));
    let mut s = ready_as(Side::Acceptor, 8);
    assert!(closed_with(
        &frame(&mut s, FrameType::Request, 0, 1, &rps, 3),
        RpcStatus::ProtocolViolation
    ));
    // the request's kind, read from its keys without decoding the body
    assert_eq!(
        request_kind(&rps),
        Some((service::META, meta_method::READ_POLICY_STATE))
    );
    assert_eq!(request_kind(&[]), Some((0, 0)));
    assert_eq!(
        request_kind(&[0x0A, 0x05, 0x00]),
        None,
        "a length past the end"
    );
}

/// S3.5 slice 3b-i (SEAM-08 §3.3, SEAM-16 INV-EXT-27): a `ResolveRead` stream's RESPONSE may reach 128 KiB, so a
/// derived version's `LbReadPlan` with its 64 lineage sources (103,655 bytes in the worst case, CT-MD-65) fits one
/// frame. ALLOW: the worst case and exactly 128 KiB on a `ResolveRead` stream. DENY, from the header alone: 128 KiB + 1
/// there, and the same 103,655-byte plan on a `ListObjects` stream (the allowance is the stream's request kind, never
/// the body's); and on a session that agreed only a 64 KiB `max_frame_body`, any `ResolveRead` response over 64 KiB
/// (its header refused by the session's decode limits; exactly 64 KiB is taken).
#[test]
fn a_resolve_read_plan_may_reach_128_kib_and_no_further() {
    use nv_stx_rpc::exec::{FRAME_BODY_MAX, RESOLVE_READ_BODY_MAX, response_body_max, service};
    use nv_stx_rpc::meta::method as meta_method;
    use proto::response_envelope;
    assert_eq!(
        response_body_max(service::META, meta_method::RESOLVE_READ),
        RESOLVE_READ_BODY_MAX
    );
    assert_eq!(RESOLVE_READ_BODY_MAX, 128 * 1024);
    assert_eq!(
        response_body_max(service::EXEC, meta_method::RESOLVE_READ),
        FRAME_BODY_MAX,
        "the same method number on another service"
    );
    let ready = || {
        let mut s = Session::new(Side::Initiator, CFG, 0);
        assert!(frame(&mut s, FrameType::HelloAck, 0, 0, b"", 1).is_empty());
        s.send_finish(vec![0x30; 72]).unwrap();
        let mut n = negotiated(8, 4, FeatureSet::EMPTY);
        n.limits.max_frame_body = 1 << 20;
        s.hello_verified(n, 2).unwrap();
        assert_eq!(s.phase(), Phase::Ready);
        s
    };
    let plan = |n: usize| {
        proto::ResponseEnvelope {
            status: RpcStatus::Ok.to_wire(),
            error: None,
            required: None,
            body: Some(response_envelope::Body::LbReadPlan(vec![0x5A; n])),
        }
        .encode_to_vec()
    };
    let max = usize::try_from(RESOLVE_READ_BODY_MAX).unwrap();
    let at_max = (max - 16..max)
        .map(plan)
        .find(|e| e.len() == max)
        .expect("a plan envelope of exactly 128 KiB");
    let rr = |s: &mut Session| {
        s.open_stream_for(service::META, meta_method::RESOLVE_READ)
            .unwrap()
    };
    for (what, body) in [("worst case", plan(103_655)), ("at 128 KiB", at_max)] {
        let mut s = ready();
        let id = rr(&mut s);
        let got = frame(&mut s, FrameType::Response, END_STREAM, id, &body, 3);
        assert!(got.is_empty(), "ALLOW {what}: {got:?}");
        assert_eq!(s.phase(), Phase::Ready, "{what}");
    }
    let mut s = ready();
    let id = rr(&mut s);
    let h = FrameHeader::new(
        FrameType::Response,
        END_STREAM,
        id,
        RESOLVE_READ_BODY_MAX + 1,
        s.decode_limits(),
    )
    .expect("within the agreed 1 MiB");
    assert!(closed_with(
        &s.on_frame(h, &[], 3),
        RpcStatus::ProtocolViolation
    ));
    let mut s = ready();
    let id = s
        .open_stream_for(service::META, meta_method::LIST_OBJECTS)
        .unwrap();
    assert!(closed_with(
        &frame(
            &mut s,
            FrameType::Response,
            END_STREAM,
            id,
            &plan(103_655),
            3
        ),
        RpcStatus::ProtocolViolation
    ));
    // DENY (SEAM-08 owner's condition, 14 November 2026): a session that agreed only 64 KiB takes no ResolveRead
    // response over 64 KiB. The allowance raises the stream's bound, never the agreed max_frame_body: the header is
    // refused by the session's own decode limits (what the lb's reader decodes with) before any body byte
    let ready_64k = || {
        let mut s = Session::new(Side::Initiator, CFG, 0);
        assert!(frame(&mut s, FrameType::HelloAck, 0, 0, b"", 1).is_empty());
        s.send_finish(vec![0x30; 72]).unwrap();
        let mut n = negotiated(8, 4, FeatureSet::EMPTY);
        n.limits.max_frame_body = FRAME_BODY_MAX;
        s.hello_verified(n, 2).unwrap();
        assert_eq!(s.phase(), Phase::Ready);
        s
    };
    let at_64k = (65_536 - 16..=65_536)
        .map(plan)
        .find(|e| e.len() == 65_536)
        .expect("a plan envelope of exactly 64 KiB");
    let mut s = ready_64k();
    let id = rr(&mut s);
    let limits = s.decode_limits();
    // PRESERVE: exactly 64 KiB is taken
    let h = FrameHeader::new(FrameType::Response, END_STREAM, id, 65_536, limits)
        .expect("64 KiB within the agreed 64 KiB");
    assert!(s.on_frame(h, &at_64k, 3).is_empty(), "ALLOW at 64 KiB");
    for len in [65_537, 103_655, RESOLVE_READ_BODY_MAX] {
        let mut s = ready_64k();
        let id = rr(&mut s);
        assert!(
            FrameHeader::new(FrameType::Response, END_STREAM, id, len, s.decode_limits()).is_err(),
            "DENY a {len}-byte ResolveRead response on a 64 KiB session"
        );
    }
}

/// A GET window event of `len` bytes, encoded as storage sends it.
fn window_event(len: usize) -> Vec<u8> {
    proto::exec::StreamEvent {
        event: Some(proto::exec::stream_event::Event::WindowPosted(
            proto::exec::WindowPosted {
                seq: 7,
                logical_offset: 1 << 40,
                len: u32::try_from(len).unwrap(),
                window: vec![0x5A; len],
                crc32c: 0xDEAD_BEEF,
            },
        )),
    }
    .encode_to_vec()
}

/// SEAM-08 §3.3's second exception (stage 1, XO GO of 7 November 2026). ALLOW: on a session that agreed 1 MiB, a
/// `WindowPosted` EVENT of a 256 KiB window (the lb's plan window) is taken and its stream stays open. DENY: the same
/// event followed by a second member (which would replace it on decode) ends the session; a `WindowPosted` over the
/// 1 MiB hard cap is out of bound; and 64 KiB decode limits still refuse the window frame's header.
#[test]
fn a_get_window_event_may_exceed_64_kib() {
    use nv_stx_rpc::exec::{FRAME_BODY_MAX, WINDOW_BODY_MAX, body_within_bound};
    let ready = |max_frame_body: u32| {
        let mut s = Session::new(Side::Acceptor, CFG, 0);
        assert!(frame(&mut s, FrameType::Hello, 0, 0, b"", 1).is_empty());
        let mut n = negotiated(8, 4, FeatureSet::EMPTY);
        n.limits.max_frame_body = max_frame_body;
        s.hello_verified(n, 2).unwrap();
        assert!(frame(&mut s, FrameType::HelloFinish, 0, 0, b"", 2).is_empty());
        s.finish_verified(2).unwrap();
        assert!(frame(&mut s, FrameType::Request, 0, 1, b"", 3).is_empty());
        s
    };
    let window = window_event(256 * 1024);
    assert!(window.len() > usize::try_from(FRAME_BODY_MAX).unwrap());
    assert!(body_within_bound(FrameType::Event, &window));
    let mut s = ready(1 << 20);
    let taken = frame(&mut s, FrameType::Event, 0, 1, &window, 4);
    assert!(
        !closed_with(&taken, RpcStatus::ProtocolViolation),
        "{taken:?}"
    );
    assert_eq!(s.open_streams(), vec![1]);

    // a trailing member: the first key's length no longer spans the body
    let mut two = window.clone();
    two.extend_from_slice(
        &proto::exec::StreamEvent {
            event: Some(proto::exec::stream_event::Event::StreamEnd(
                proto::exec::StreamEnd { total_len: 1 },
            )),
        }
        .encode_to_vec(),
    );
    assert!(!body_within_bound(FrameType::Event, &two));
    let mut s = ready(1 << 20);
    assert!(closed_with(
        &frame(&mut s, FrameType::Event, 0, 1, &two, 4),
        RpcStatus::ProtocolViolation
    ));
    // an EVENT over 64 KiB that is not a WindowPosted (a CompleteParts continuation) ends the session
    let parts = proto::exec::StreamEvent {
        event: Some(proto::exec::stream_event::Event::CompleteParts(
            proto::exec::CompleteParts {
                parts: (1..=2_000)
                    .map(|n| proto::exec::CompletedPart {
                        part_number: n,
                        etag: format!("\"{n:032x}\"").into_bytes(),
                        checksum_alg: 3,
                        checksum: vec![0xC5; 32],
                    })
                    .collect(),
                last: true,
            },
        )),
    }
    .encode_to_vec();
    assert!(parts.len() > usize::try_from(FRAME_BODY_MAX).unwrap());
    assert!(!body_within_bound(FrameType::Event, &parts));
    let mut s = ready(1 << 20);
    assert!(closed_with(
        &frame(&mut s, FrameType::Event, 0, 1, &parts, 4),
        RpcStatus::ProtocolViolation
    ));
    // the same window bytes as a REQUEST are not a window
    assert!(!body_within_bound(FrameType::Request, &window));
    // a META request over 64 KiB ends the session (only a Complete Dispatch may exceed it)
    let meta = proto::Envelope {
        service: nv_stx_rpc::exec::service::META,
        method: 8,
        body: Some(proto::envelope::Body::ReadPolicyState(vec![7; 70_000])),
        ..Default::default()
    }
    .encode_to_vec();
    assert!(!body_within_bound(FrameType::Request, &meta));
    let mut s = ready(1 << 20);
    assert!(closed_with(
        &frame(&mut s, FrameType::Request, 0, 3, &meta, 4),
        RpcStatus::ProtocolViolation
    ));
    // over the hard cap
    let huge = window_event(usize::try_from(WINDOW_BODY_MAX).unwrap());
    assert!(!body_within_bound(FrameType::Event, &huge));
    // 64 KiB limits (a META session, or before HELLO): the frame header itself is refused
    let len = u32::try_from(window.len()).unwrap();
    assert!(FrameHeader::new(FrameType::Event, 0, 1, len, DecodeLimits::PRE_HELLO).is_err());
}
