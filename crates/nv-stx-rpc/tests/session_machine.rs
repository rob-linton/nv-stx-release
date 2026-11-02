//! The `nvrpc/1` session machine (SEAM-08 0.3 §3.6 rules 8-12, §3.12, §3.22), through its public API only. Every
//! refusal is paired with the permitted case on the same session.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use nv_stx_rpc::features::{Feature, FeatureSet};
use nv_stx_rpc::frame::{DecodeLimits, END_STREAM, FrameHeader, FrameType, INLINE_PAYLOAD};
use nv_stx_rpc::hello::Negotiated;
use nv_stx_rpc::machine::{Action, GoAwayReason, LocalError, Phase, Session, SessionConfig};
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
    // Permitted: the acceptor takes one HELLO, then Ready only through hello_verified.
    let mut s = Session::new(Side::Acceptor, CFG, 0);
    assert_eq!(
        s.hello_verified(negotiated(8, 4, FeatureSet::EMPTY), 0),
        Err(LocalError::NoHello)
    );
    assert!(frame(&mut s, FrameType::Hello, 0, 0, b"", 1).is_empty());
    assert_eq!(s.open_stream(), Err(LocalError::NotReady), "not Ready yet");
    s.hello_verified(negotiated(8, 4, FeatureSet::EMPTY), 2)
        .unwrap();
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
    // A SESSION_ERROR ends the session in any phase without a violation of our own.
    let mut s = Session::new(Side::Initiator, CFG, 0);
    assert!(frame(&mut s, FrameType::SessionError, 0, 0, b"", 1).is_empty());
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
    // max_streams counts both sides' streams.
    assert_eq!(s.open_stream(), Err(LocalError::TooManyStreams));
    // Half-close and full close: stream 3's peer half is closed; closing ours removes it.
    s.local_end(3).unwrap();
    assert_eq!(s.open_streams(), vec![1, 2]);
    // A frame on stream 1 after its peer half closes is refused; before, it is fine.
    assert!(frame(&mut s, FrameType::Response, END_STREAM, 1, b"", 4).is_empty());
    assert!(closed_with(
        &frame(&mut s, FrameType::Response, 0, 1, b"", 5),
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
    // A credit for an unknown stream is ignored; events 0 and stream 0 (OD-RPC-20) are refused; overflow is refused.
    assert!(frame(&mut s, FrameType::StreamCredit, 0, 99, &c, 3).is_empty());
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
