//! S4.32 S2f round 2 (item 5): the C4 PEER EVENT routing through the REAL `storage.rpc` acceptor
//! ([`crate::acceptor::storage_peer`]), dialled over loopback mTLS by the real initiator, with a C4 target over a real
//! CP-014 pool behind it. The coordinator side is the test driver over the dialled session
//! ([`crate::acceptor::peer_dial::open_stream`]), which leaves a REQUEST's stream open (the product `PeerConn::call`
//! ends every REQUEST; (S4.32 S5) the product dialler's windowed stage, `PeerConn::call_windowed`, is tested at the
//! end of this file).
//!
//! - ALLOW: a windowed `StageProtected` of one record over the inline bound (2 MiB + 17 bytes) end to end:
//!   `StageAccepted` with the stream left open, the windows, the releases and grants, `StreamEnd`, and the terminal
//!   `StageReceipt` whose digests are the payload's; then a `StageStatus` on the same session answers terminal as
//!   before (the existing methods are unchanged).
//! - ALLOW: a 4 MiB `FetchSource` end to end: `FetchAccepted` with the stream left open, one grant per credit round, the 5
//!   posts (each at most `MAX_WINDOW_POST`), the releases (END_STREAM on the last) and the holder's `StreamEnd` (END_STREAM); the bytes are the bytes
//!   written. The windowed time of each is logged with `tracing::info!`.
//! - DENY: an EVENT on another stream of the session (one whose REQUEST was answered) and an EVENT on a stream of
//!   another session are refused with nothing applied (the fetch's next window is the one its own grant asks for, and
//!   it completes byte-exact); an EVENT on a stream the session never opened ends that session in the machine, and the
//!   other session's fetch goes on.
#![allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]

use std::collections::VecDeque;
use std::time::Instant;

use nv_stx_rpc::frame::{FrameHeader, FrameType};
use nv_stx_rpc::peer::{
    PEER_WINDOW, PEER_WINDOW_CREDITS, StageWindow, stage_window, validate_fetch_accepted,
};
use nv_stx_rpc::proto::exec as px;
use nv_stx_transport::window::GrantLedger;
use prost::Message;

use super::*;
use crate::acceptor::peer_dial::open_stream::Got;
use crate::exec::serve::drive_tests::peer_stage_tests::acceptor_kit::{
    PooledTarget, WINDOW_POST, check_stage_receipt, fetch_envelope, payload, pooled_target,
    record_id, stage_parts, target_node, windowed_stage_envelope,
};

fn post(seq: u32, offset: u64, bytes: &[u8]) -> px::StreamEvent {
    px::StreamEvent {
        event: Some(px::stream_event::Event::WindowPosted(px::WindowPosted {
            seq,
            logical_offset: offset,
            len: bytes.len() as u32,
            window: bytes.to_vec(),
            crc32c: nv_stx_format::crc32c::crc32c(bytes),
        })),
    }
}

fn grant(seqs: &[u32]) -> px::StreamEvent {
    px::StreamEvent {
        event: Some(px::stream_event::Event::WindowGrant(px::WindowGrant {
            grants: seqs
                .iter()
                .map(|s| px::WindowGrantEntry {
                    window_seq: *s,
                    remote_window: Vec::new(),
                })
                .collect(),
        })),
    }
}

fn release(seq: u32) -> px::StreamEvent {
    px::StreamEvent {
        event: Some(px::stream_event::Event::WindowReleased(
            px::WindowReleased { seq },
        )),
    }
}

fn stream_end(total_len: u64) -> px::StreamEvent {
    px::StreamEvent {
        event: Some(px::stream_event::Event::StreamEnd(px::StreamEnd {
            total_len,
        })),
    }
}

/// A test world: the acceptor with `t` behind it, admitting [`PEER_NODE`], and a dialler for that peer.
fn world(tag: &str, t: &PooledTarget) -> (World, TcpAcceptor, std::net::SocketAddr, DialIdentity) {
    let w = World::new_tls(tag);
    let (acc, addr) = acceptor_target(&w, Some((vec![PEER_NODE], Arc::clone(&t.target))));
    let p = peer(&w, tag, PEER_NODE, "storage", STORAGE_ROLE);
    let me = dial_identity(&w, &p);
    (w, acc, addr, me)
}

/// The next frame of `conn`, which must be on `sid`.
fn next_on(conn: &mut PeerConn, sid: u64) -> Got {
    let g = conn.next(10_000);
    match &g {
        Got::Response { stream, .. } | Got::Event { stream, .. } => {
            assert_eq!(*stream, sid, "a frame on another stream: {g:?}")
        }
        Got::Closed => panic!("the session ended"),
    }
    g
}

/// The coordinator's fetch after its `FetchAccepted` on `sid`: grants from its own `GrantLedger` (`first` windows at
/// first, then as releases free credits), each post checked and released (END_STREAM on the last), then the holder's
/// `StreamEnd`. Returns the bytes and the number of windows.
fn drive_fetch(conn: &mut PeerConn, sid: u64, total: u64, first: Option<u32>) -> (Vec<u8>, usize) {
    let mut ledger = GrantLedger::new(PEER_WINDOW, PEER_WINDOW_CREDITS).unwrap();
    let mut bytes = Vec::with_capacity(total as usize);
    let (mut unposted, mut windows) = (0u64, 0usize);
    let mut seen = Vec::new();
    let mut limit = first;
    loop {
        let mut seqs = Vec::new();
        while bytes.len() as u64 + unposted < total && limit.is_none_or(|l| seqs.len() < l as usize)
        {
            let Ok(seq) = ledger.grant() else { break };
            unposted += 1;
            seqs.push(seq);
        }
        limit = None;
        if !seqs.is_empty() {
            conn.send_stream_event(sid, &grant(&seqs), false, &mut seen);
        }
        let n = seqs.len();
        for _ in 0..n {
            let Got::Event { ev, end: false, .. } = next_on(conn, sid) else {
                panic!("a post")
            };
            let StageWindow::Posted {
                seq,
                offset,
                bytes: b,
                crc32c,
            } = stage_window(&ev).unwrap()
            else {
                panic!("a post")
            };
            assert_eq!(nv_stx_format::crc32c::crc32c(b), crc32c);
            assert_eq!(offset, bytes.len() as u64, "posted at the next offset");
            ledger.posted(seq, offset, b.len() as u32).unwrap();
            bytes.extend_from_slice(b);
            unposted -= 1;
            windows += 1;
            ledger.released(seq).unwrap();
            let last = bytes.len() as u64 == total;
            conn.send_stream_event(sid, &release(seq), last, &mut seen);
            if last {
                let Got::Event { ev, end: true, .. } = next_on(conn, sid) else {
                    panic!("the holder's END_STREAM StreamEnd")
                };
                assert!(
                    matches!(stage_window(&ev).unwrap(), StageWindow::End { total_len } if total_len == total),
                    "the holder's StreamEnd names the total"
                );
                assert!(seen.is_empty(), "{seen:?}");
                return (bytes, windows);
            }
        }
    }
}

/// Opens a fetch of the target's records on `conn`; its stream and total stored bytes after `FetchAccepted`, which is
/// sent with the stream left open.
fn open_fetch(conn: &mut PeerConn, t: &PooledTarget) -> (u64, u64) {
    let recs: Vec<(u8, &[u8])> = t
        .locators
        .iter()
        .enumerate()
        .map(|(i, l)| (i as u8 + 1, l.as_slice()))
        .collect();
    let env = fetch_envelope(conn.cap_key(), &recs);
    let sid = conn.open_request(&env, false);
    let got = next_on(conn, sid);
    let Got::Response {
        end: false,
        resp:
            proto::ResponseEnvelope {
                body: Some(Resp::FetchAccepted(ref acc)),
                ..
            },
        ..
    } = got
    else {
        panic!("a non-terminal FetchAccepted")
    };
    let acc = acc.clone();
    let asked: Vec<[u8; 16]> = (1..=recs.len() as u8).map(record_id).collect();
    (sid, validate_fetch_accepted(&acc, &asked).unwrap())
}

/// ALLOW: a windowed stage of a record over the inline bound, end to end through the real acceptor; the existing
/// StageStatus answers terminal on the same session afterwards.
#[test]
fn s432_s2f_r2_allow_a_windowed_stage_through_the_real_acceptor() {
    // this thread's subscriber only: a global one would break the crate's log-capture harness (`exec::tests::captured`)
    let _log = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_test_writer()
            .with_max_level(tracing::Level::INFO)
            .finish(),
    );
    let rt = rt();
    let t = pooled_target("r2-acc-stage", [0xE1; 16], &rt, &[]);
    let (w, acc, addr, me) = world("r2-acc-stage", &t);
    let mut conn = dial_at(&me, node(STORAGE_NODE), addr).expect("a Ready C4 session");
    let p = payload((2 << 20) + 17, 5);
    let recs: [(u8, &[u8]); 1] = [(1, &p)];
    let env = windowed_stage_envelope(conn.cap_key(), 0x61, &recs);
    let t0 = Instant::now();
    let sid = conn.open_request(&env, false);
    let got = next_on(&mut conn, sid);
    let Got::Response {
        end: false,
        resp:
            proto::ResponseEnvelope {
                body: Some(Resp::StageAccepted(ref accepted)),
                ..
            },
        ..
    } = got
    else {
        panic!("a non-terminal StageAccepted")
    };
    let accepted = accepted.clone();
    let mut grants: VecDeque<u32> = accepted.windows.iter().map(|g| g.window_seq).collect();
    let mut seen = Vec::new();
    let (mut offset, mut windows) = (0u64, 0usize);
    for chunk in p.chunks(WINDOW_POST) {
        while grants.is_empty() {
            let Got::Event { ev, end: false, .. } = next_on(&mut conn, sid) else {
                panic!("a grant")
            };
            match ev.event {
                Some(px::stream_event::Event::WindowGrant(g)) => {
                    grants.extend(g.grants.iter().map(|x| x.window_seq));
                }
                other => panic!("{other:?}"),
            }
        }
        let seq = grants.pop_front().unwrap();
        conn.send_stream_event(sid, &post(seq, offset, chunk), false, &mut seen);
        offset += chunk.len() as u64;
        windows += 1;
        // the target releases each window once read, and may grant the next
        loop {
            let Got::Event { ev, end: false, .. } = next_on(&mut conn, sid) else {
                panic!("a release")
            };
            match ev.event {
                Some(px::stream_event::Event::WindowReleased(r)) => {
                    assert_eq!(r.seq, seq);
                    break;
                }
                Some(px::stream_event::Event::WindowGrant(g)) => {
                    grants.extend(g.grants.iter().map(|x| x.window_seq));
                }
                other => panic!("{other:?}"),
            }
        }
    }
    conn.send_stream_event(sid, &stream_end(p.len() as u64), true, &mut seen);
    // a grant sent after the last release may still be queued before the receipt
    let receipt = loop {
        match next_on(&mut conn, sid) {
            Got::Response { end, resp, .. } => {
                assert!(end, "the receipt is terminal");
                break resp;
            }
            Got::Event { ev, end: false, .. } => assert!(matches!(
                ev.event,
                Some(px::stream_event::Event::WindowGrant(_))
            )),
            other => panic!("{other:?}"),
        }
    };
    let elapsed = t0.elapsed();
    assert!(seen.is_empty(), "{seen:?}");
    assert_eq!(receipt.status, RpcStatus::Ok.to_wire(), "{receipt:?}");
    check_stage_receipt(&receipt, 0x61, &recs);
    assert!(!conn.stream_open(sid), "the stream is closed on both ends");
    tracing::info!(
        bytes = p.len(),
        windows,
        elapsed_us = elapsed.as_micros() as u64,
        "S2f r2: windowed stage through the real storage.rpc acceptor"
    );
    // PRESERVE: the existing methods answer terminal as before, on the same session
    let st = envelope(
        &scope(),
        method::STAGE_STATUS,
        5_000,
        Req::StageStatus(pp::StageStatus {}),
    );
    let r = conn.call(&st, 5_000).unwrap();
    let Some(Resp::StageStatusAnswer(ref a)) = r.body else {
        panic!("{r:?}")
    };
    assert!(
        a.stages
            .iter()
            .any(|s| s.stage_id == [0x61; 16] && s.state == nv_stx_rpc::peer::state::DURABLE),
        "{a:?}"
    );
    drop(conn);
    drop(acc);
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// ALLOW: a 4 MiB fetch end to end through the real acceptor; the bytes are the bytes written.
#[test]
fn s432_s2f_r2_allow_a_4_mib_fetch_through_the_real_acceptor() {
    // this thread's subscriber only: a global one would break the crate's log-capture harness (`exec::tests::captured`)
    let _log = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_test_writer()
            .with_max_level(tracing::Level::INFO)
            .finish(),
    );
    let rt = rt();
    let p = payload(4 << 20, 7);
    let t = pooled_target("r2-acc-fetch", [0xE2; 16], &rt, &[(1, &p)]);
    let (w, acc, addr, me) = world("r2-acc-fetch", &t);
    let mut conn = dial_at(&me, node(STORAGE_NODE), addr).expect("a Ready C4 session");
    let t0 = Instant::now();
    let (sid, total) = open_fetch(&mut conn, &t);
    assert_eq!(total, p.len() as u64);
    let (bytes, windows) = drive_fetch(&mut conn, sid, total, None);
    let elapsed = t0.elapsed();
    assert!(bytes == p, "the fetched bytes are the record written");
    assert_eq!(
        windows,
        p.len().div_ceil(WINDOW_POST),
        "4 MiB in posts of at most MAX_WINDOW_POST"
    );
    assert!(!conn.stream_open(sid), "the stream is closed on both ends");
    tracing::info!(
        bytes = bytes.len(),
        windows,
        elapsed_us = elapsed.as_micros() as u64,
        "S2f r2: 4 MiB fetch through the real storage.rpc acceptor"
    );
    drop(conn);
    drop(acc);
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// DENY: an EVENT on another stream of the session, and on a stream of another session, is refused with nothing
/// applied; an EVENT on a stream never opened ends its own session; ALLOW beside them: the fetch they aimed at
/// completes with exactly its own windows, byte-exact.
#[test]
fn s432_s2f_r2_deny_an_event_for_another_stream_session_or_an_unknown_stream() {
    let rt = rt();
    let p = payload(4 << 20, 9);
    let t = pooled_target("r2-acc-deny", [0xE3; 16], &rt, &[(1, &p)]);
    let (w, acc, addr, me) = world("r2-acc-deny", &t);
    let mut a = dial_at(&me, node(STORAGE_NODE), addr).expect("session A");
    let mut c = dial_at(&me, node(STORAGE_NODE), addr).expect("session C");
    let (sid, total) = open_fetch(&mut a, &t);
    let st = envelope(
        &scope(),
        method::STAGE_STATUS,
        5_000,
        Req::StageStatus(pp::StageStatus {}),
    );
    let mut seen = Vec::new();
    // another stream of A: its REQUEST answered terminal (unchanged), its own half left open
    let other = a.open_request(&st, false);
    let Got::Response { end: true, .. } = next_on(&mut a, other) else {
        panic!("StageStatus answers terminal as before")
    };
    // the grant the fetch's own ledger would send first, on the wrong stream: refused, nothing applied
    a.send_stream_event(other, &grant(&[0]), false, &mut seen);
    // a stream of session C: the same grant, refused there
    let on_c = c.open_request(&st, false);
    let Got::Response { end: true, .. } = next_on(&mut c, on_c) else {
        panic!("StageStatus answers terminal as before")
    };
    c.send_stream_event(on_c, &grant(&[0, 1]), false, &mut seen);
    // a stream C never opened: the machine ends session C
    let body = grant(&[2]).encode_to_vec();
    let h = FrameHeader::new(FrameType::Event, 0, 1001, body.len() as u32, c.limits()).unwrap();
    c.send_raw(&h, &body);
    assert!(matches!(c.next(5_000), Got::Closed), "session C ended");
    // ALLOW: the fetch on A takes its own first grant of one window (seq 0: a grant that had been applied from the
    // other stream or session would make this one a duplicate, and the holder would refuse the fetch), then the rest
    let (bytes, windows) = drive_fetch(&mut a, sid, total, Some(1));
    assert!(bytes == p, "the fetch completes byte-exact");
    assert_eq!(
        windows,
        p.len().div_ceil(WINDOW_POST),
        "exactly the fetch's own windows"
    );
    assert!(seen.is_empty(), "{seen:?}");
    // nothing was ever sent on the other stream (its local half closed with its answer)
    drop(a);
    drop(acc);
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// ALLOW (review M1): the coordinator withholds event credit, so the holder spends its initial credits on posts and
/// its next post queues on `NoCredit`; one bare STREAM_CREDIT, with no further EVENT or REQUEST, lets it go. The wait
/// is bounded, so a queue that only flushes on an EVENT or REQUEST fails here rather than hanging.
#[test]
fn s432_s2f_r2_allow_a_bare_stream_credit_flushes_a_queued_event() {
    let rt = rt();
    let credits = crate::acceptor::INITIAL_EVENT_CREDITS as usize;
    // five 4 MiB records: 25 posts (none spans two records), more than the holder's event credits
    let ps: Vec<Vec<u8>> = (0..5u8).map(|i| payload(4 << 20, 20 + i)).collect();
    let recs: Vec<(u8, &[u8])> = ps
        .iter()
        .enumerate()
        .map(|(i, p)| (i as u8 + 1, p.as_slice()))
        .collect();
    let t = pooled_target("r2-acc-credit", [0xE4; 16], &rt, &recs);
    let (w, acc, addr, me) = world("r2-acc-credit", &t);
    let mut conn = dial_at(&me, node(STORAGE_NODE), addr).expect("a Ready C4 session");
    let (sid, total) = open_fetch(&mut conn, &t);
    assert!(
        total > (credits * WINDOW_POST) as u64,
        "more posts than credits"
    );
    let all: Vec<u8> = ps.concat();
    let mut ledger = GrantLedger::new(PEER_WINDOW, PEER_WINDOW_CREDITS).unwrap();
    let mut seen = Vec::new();
    let mut offset = 0u64;
    // the next post on `sid`, its credit withheld: checked against the records written, then released
    let mut take =
        |conn: &mut PeerConn, ledger: &mut GrantLedger, timeout_ms: u64| -> Option<u32> {
            let Got::Event {
                stream,
                ev,
                end: false,
            } = conn.next_with(timeout_ms, false)
            else {
                return None;
            };
            assert_eq!(stream, sid);
            let StageWindow::Posted {
                seq,
                offset: at,
                bytes,
                crc32c,
            } = stage_window(&ev).unwrap()
            else {
                panic!("a post")
            };
            assert_eq!(nv_stx_format::crc32c::crc32c(bytes), crc32c);
            assert_eq!(at, offset, "posted at the next offset");
            assert!(
                bytes == &all[at as usize..at as usize + bytes.len()],
                "the bytes written"
            );
            ledger.posted(seq, at, bytes.len() as u32).unwrap();
            ledger.released(seq).unwrap();
            offset += bytes.len() as u64;
            Some(seq)
        };
    // the holder spends every initial credit on posts; none goes back (the coordinator's releases still flow)
    let mut posted = 0usize;
    while posted < credits {
        let n = (credits - posted).min(usize::from(PEER_WINDOW_CREDITS));
        let seqs: Vec<u32> = (0..n).map(|_| ledger.grant().unwrap()).collect();
        conn.send_stream_event(sid, &grant(&seqs), false, &mut seen);
        for _ in 0..n {
            let seq =
                take(&mut conn, &mut ledger, 10_000).expect("a post within the holder's credits");
            conn.send_stream_event(sid, &release(seq), false, &mut seen);
        }
        posted += n;
    }
    // one more window: the holder has the bytes but no event credit, so its post queues
    let next = ledger.grant().unwrap();
    conn.send_stream_event(sid, &grant(&[next]), false, &mut seen);
    assert!(
        take(&mut conn, &mut ledger, 500).is_none(),
        "the post waits for event credit"
    );
    // a bare STREAM_CREDIT and nothing else: the queued post arrives
    conn.send_credit(sid, 1);
    assert_eq!(
        take(&mut conn, &mut ledger, 2_000),
        Some(next),
        "the queued post went out on the STREAM_CREDIT alone"
    );
    assert!(seen.is_empty(), "{seen:?}");
    drop(conn);
    drop(acc);
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// The stage `stage`'s state in a `StageStatus` on `conn`.
fn stage_state_on(conn: &mut PeerConn, stage: u8) -> Option<u32> {
    let st = envelope(
        &scope(),
        method::STAGE_STATUS,
        5_000,
        Req::StageStatus(pp::StageStatus {}),
    );
    let r = conn.call(&st, 5_000).unwrap();
    let Some(Resp::StageStatusAnswer(ref a)) = r.body else {
        panic!("{r:?}")
    };
    a.stages
        .iter()
        .find(|s| s.stage_id == [stage; 16])
        .map(|s| s.state)
}

/// Opens windowed stage `stage` of one 2 MiB + 17 byte record on `conn`; its stream and its first grants.
fn open_windowed(conn: &mut PeerConn, stage: u8, p: &[u8]) -> (u64, VecDeque<u32>) {
    let recs: [(u8, &[u8]); 1] = [(1, p)];
    let env = windowed_stage_envelope(conn.cap_key(), stage, &recs);
    let sid = conn.open_request(&env, false);
    let Got::Response {
        end: false,
        resp:
            proto::ResponseEnvelope {
                body: Some(Resp::StageAccepted(ref accepted)),
                ..
            },
        ..
    } = next_on(conn, sid)
    else {
        panic!("a non-terminal StageAccepted")
    };
    (sid, accepted.windows.iter().map(|g| g.window_seq).collect())
}

/// S4.32 S5 (#3900 L4; nv-stx8's design-accepted choice (a)), DENY through the REAL acceptor: a windowed stage whose
/// coordinator posts nothing is released by the stall bound when the acceptor's receive loop wakes, and the stage's
/// still-open stream gets the typed terminal `DEADLINE_EXCEEDED` RESPONSE (never a receipt); the stage is Abandoned.
#[test]
fn s432_s5_the_stall_wake_answers_deadline_exceeded_on_the_open_stage_stream() {
    let rt = rt();
    let t = pooled_target("s5-acc-stall", [0xE4; 16], &rt, &[]);
    let (w, acc, addr, me) = world("s5-acc-stall", &t);
    let mut conn = dial_at(&me, node(STORAGE_NODE), addr).expect("a Ready C4 session");
    let p = payload((2 << 20) + 17, 9);
    let (sid, _grants) = open_windowed(&mut conn, 0x63, &p);
    let t0 = Instant::now();
    // nothing is posted: the acceptor's wake answers within the bound plus a receive slice
    let bound = u64::from(crate::exec::peer_stage::PEER_STAGE_STALL_MS);
    let resp = loop {
        match conn.next(bound + 5_000) {
            Got::Response { stream, end, resp } => {
                assert_eq!(stream, sid);
                assert!(end, "terminal");
                break resp;
            }
            Got::Event { .. } => {}
            Got::Closed => panic!("the session ended instead"),
        }
    };
    assert!(
        t0.elapsed() >= Duration::from_millis(bound / 2),
        "answered by the stall bound, not at once"
    );
    assert_eq!(
        resp.status,
        RpcStatus::DeadlineExceeded.to_wire(),
        "{resp:?}"
    );
    assert!(resp.body.is_none(), "never a receipt");
    assert_eq!(
        stage_state_on(&mut conn, 0x63),
        Some(nv_stx_rpc::peer::state::ABANDONED)
    );
    drop(conn);
    drop(acc);
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// S4.32 S5 (#3900 L2/L4; nv-stx8's design-accepted choice (b)), DENY through the REAL acceptor: the coordinator
/// half-closes the stage's stream with a window EVENT that does not complete the stage (END_STREAM, no `StreamEnd`).
/// The window is fed to the stage first (#3900 L2: `on_event` before `half_close`), then the stage is released and the
/// stream answered as a short stream (`PAYLOAD_INVALID`, terminal), and the window's queued release and grant are
/// dropped, never sent; the stage is Abandoned. PRESERVE: the stage's earlier window got its release as usual.
#[test]
fn s432_s5_an_end_stream_event_that_does_not_complete_the_stage_is_a_short_stream() {
    let rt = rt();
    let t = pooled_target("s5-acc-half", [0xE5; 16], &rt, &[]);
    let (w, acc, addr, me) = world("s5-acc-half", &t);
    let mut conn = dial_at(&me, node(STORAGE_NODE), addr).expect("a Ready C4 session");
    let p = payload((2 << 20) + 17, 11);
    let (sid, mut grants) = open_windowed(&mut conn, 0x64, &p);
    let mut seen = Vec::new();
    // PRESERVE: the first window is released as usual
    let first = grants.pop_front().unwrap();
    conn.send_stream_event(sid, &post(first, 0, &p[..WINDOW_POST]), false, &mut seen);
    loop {
        let Got::Event { ev, end: false, .. } = next_on(&mut conn, sid) else {
            panic!("a release")
        };
        match ev.event {
            Some(px::stream_event::Event::WindowReleased(r)) => {
                assert_eq!(r.seq, first);
                break;
            }
            Some(px::stream_event::Event::WindowGrant(g)) => {
                grants.extend(g.grants.iter().map(|x| x.window_seq));
            }
            other => panic!("{other:?}"),
        }
    }
    // DENY: the second window carries END_STREAM and the stage is not complete
    let second = grants.pop_front().unwrap();
    conn.send_stream_event(
        sid,
        &post(second, WINDOW_POST as u64, &p[WINDOW_POST..2 * WINDOW_POST]),
        true,
        &mut seen,
    );
    let resp = loop {
        match next_on(&mut conn, sid) {
            Got::Response { end, resp, .. } => {
                assert!(end, "terminal");
                break resp;
            }
            Got::Event { ev, .. } => assert!(
                !matches!(
                    ev.event,
                    Some(px::stream_event::Event::WindowReleased(ref r)) if r.seq == second
                ),
                "the half-closing window's release is dropped, never sent: {ev:?}"
            ),
            Got::Closed => panic!("the session ended"),
        }
    };
    assert_eq!(resp.status, RpcStatus::PayloadInvalid.to_wire(), "{resp:?}");
    assert!(resp.body.is_none(), "never a receipt");
    assert!(seen.is_empty(), "{seen:?}");
    assert_eq!(
        stage_state_on(&mut conn, 0x64),
        Some(nv_stx_rpc::peer::state::ABANDONED)
    );
    drop(conn);
    drop(acc);
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// Harness only: `conn` with its peer node read as the pooled target's bed node ([`target_node`]), which the target's
/// receipts name; the acceptor's TLS identity is another node in this world. Every call goes to `conn` unchanged.
struct AsTarget<'a>(&'a mut PeerConn);

impl PeerCall for AsTarget<'_> {
    fn peer_node(&self) -> nv_stx_types::id::NodeId {
        target_node()
    }
    fn cap_key(&self) -> &SessionCapKey {
        self.0.cap_key()
    }
    fn negotiated(&self) -> nv_stx_rpc::features::FeatureSet {
        self.0.negotiated()
    }
    fn call(
        &mut self,
        env: &proto::Envelope,
        deadline_ms: u64,
    ) -> Result<proto::ResponseEnvelope, crate::exec::peer_client::CallError> {
        self.0.call(env, deadline_ms)
    }
    fn carries_windows(&self) -> bool {
        self.0.carries_windows()
    }
    fn call_windowed(
        &mut self,
        env: &proto::Envelope,
        payloads: &[&[u8]],
        deadline_ms: u64,
    ) -> Result<proto::ResponseEnvelope, crate::exec::peer_client::CallError> {
        self.0.call_windowed(env, payloads, deadline_ms)
    }
}

/// `stage_once` of `body` (its records inline, as the coordinator holds them) under `sc` on `conn`.
fn stage_body(
    conn: &mut PeerConn,
    sc: &PeerScope,
    body: &pp::StageProtected,
) -> Result<pp::StageReceipt, StageError> {
    let input = StageInput {
        scope: sc,
        stage_id: <[u8; 16]>::try_from(body.stage_id.as_slice()).unwrap(),
        allocation: <[u8; 16]>::try_from(body.allocation.as_slice()).unwrap(),
        role: body.role,
        index: body.index,
        placement_generation: body.placement_generation,
        topology_generation: body.topology_generation,
        capability: body.capability.clone(),
        records: &body.records,
    };
    stage_once(&mut AsTarget(conn), &input, 20_000)
}

/// S4.32 S5 (TODO 2, S2b over the real C4 session) ALLOW: the PRODUCT dialler's `stage_once` sends a stage whose record
/// is over the inline bound windowed (2 MiB + 17 bytes, and a 1,000-byte record after it in the same stage), end to
/// end through the real acceptor: the receipt holds both records' synced digests. PRESERVE on the same session: a
/// stage that fits inline is still sent inline and receipted, and `StageStatus` shows both stages durable.
#[test]
fn s432_s5_the_dialler_stages_a_record_over_the_inline_bound_windowed() {
    let rt = rt();
    let t = pooled_target("s5-dial-win", [0xE5; 16], &rt, &[]);
    let (w, acc, addr, me) = world("s5-dial-win", &t);
    let mut conn = dial_at(&me, node(STORAGE_NODE), addr).expect("a Ready C4 session");
    assert!(conn.carries_windows());
    let big = payload((2 << 20) + 17, 11);
    let small = payload(1_000, 12);
    assert!(big.len() > nv_stx_rpc::peer::MAX_STAGED_PAYLOAD);
    let recs: [(u8, &[u8]); 2] = [(1, &big), (2, &small)];
    let (sc, body) = stage_parts(conn.cap_key(), 0x71, &recs);
    let t0 = Instant::now();
    let rc = stage_body(&mut conn, &sc, &body).expect("a receipt for the windowed stage");
    let elapsed = t0.elapsed();
    let as_resp = |rc: pp::StageReceipt| proto::ResponseEnvelope {
        status: RpcStatus::Ok.to_wire(),
        body: Some(Resp::StageReceipt(rc)),
        ..Default::default()
    };
    check_stage_receipt(&as_resp(rc), 0x71, &recs);
    assert!(
        conn.session_streams_idle(),
        "no stream left open after the stage"
    );
    tracing::info!(
        bytes = big.len() + small.len(),
        elapsed_us = elapsed.as_micros() as u64,
        "S5: windowed stage through the product dialler"
    );
    // PRESERVE: an inline stage on the same session
    let inline: [(u8, &[u8]); 1] = [(3, &small)];
    let (sc3, body3) = stage_parts(conn.cap_key(), 0x72, &inline);
    let rc = stage_body(&mut conn, &sc3, &body3).expect("a receipt for the inline stage");
    check_stage_receipt(&as_resp(rc), 0x72, &inline);
    assert_eq!(
        stage_state_on(&mut conn, 0x71),
        Some(nv_stx_rpc::peer::state::DURABLE)
    );
    assert_eq!(
        stage_state_on(&mut conn, 0x72),
        Some(nv_stx_rpc::peer::state::DURABLE)
    );
    drop(conn);
    drop(acc);
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// S4.32 S5 (TODO 2) DENY: windows whose bytes are not the declared digest's get no receipt (the target's
/// `PAYLOAD_INVALID`), the stage is abandoned, this side's half of the stream is closed (no stream left open), and the
/// session still serves the next windowed stage, which is receipted.
#[test]
fn s432_s5_windowed_bytes_off_the_declared_digest_get_no_receipt() {
    let rt = rt();
    let t = pooled_target("s5-dial-deny", [0xE6; 16], &rt, &[]);
    let (w, acc, addr, me) = world("s5-dial-deny", &t);
    let mut conn = dial_at(&me, node(STORAGE_NODE), addr).expect("a Ready C4 session");
    let p = payload((1 << 20) + 5, 21);
    let mut forged = p.clone();
    forged[700_000] ^= 0x01;
    let recs: [(u8, &[u8]); 1] = [(1, &p)];
    let env = windowed_stage_envelope(conn.cap_key(), 0x73, &recs);
    let r = conn
        .call_windowed(&env, &[&forged], 20_000)
        .expect("an answer");
    assert_eq!(r.status, RpcStatus::PayloadInvalid.to_wire(), "{r:?}");
    assert_eq!(
        r.error.as_ref().map(|e| e.code),
        Some(nv_stx_errors::io::IO_INTEGRITY_FAILURE.get()),
        "{r:?}"
    );
    assert!(!matches!(r.body, Some(Resp::StageReceipt(_))), "no receipt");
    assert!(
        conn.session_streams_idle(),
        "no stream left open after the refusal"
    );
    assert_eq!(
        stage_state_on(&mut conn, 0x73),
        Some(nv_stx_rpc::peer::state::ABANDONED)
    );
    // ALLOW after it: the same session, the right bytes, a receipt
    let recs2: [(u8, &[u8]); 1] = [(2, &p)];
    let env2 = windowed_stage_envelope(conn.cap_key(), 0x74, &recs2);
    let r2 = conn.call_windowed(&env2, &[&p], 20_000).expect("an answer");
    assert_eq!(r2.status, RpcStatus::Ok.to_wire(), "{r2:?}");
    check_stage_receipt(&r2, 0x74, &recs2);
    drop(conn);
    drop(acc);
    let _ = std::fs::remove_dir_all(&w.dir);
}
