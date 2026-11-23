//! S4.32 slice S2b: the windowed C4 stage, through two real `nv_stx_rpc::machine::Session`s (the coordinator the
//! initiator, the target the acceptor; every frame header encoded, decoded under the receiver's limits and fed to its
//! machine, every EVENT spending and returning control-event credits), over a real CP-014 pool.
//!
//! - ALLOW: records of 64 KiB + 1, 1 MiB, 4 MiB and 16 MiB ride `WindowPosted` EVENTs after `StageAccepted`, each
//!   giving a `StageReceipt` whose digest is the payload's (the coordinator's own check passes).
//! - PRESERVE: an inline stage (the whole REQUEST ≤ 64 KiB) behaves as in S2: one REQUEST, one terminal
//!   `StageReceipt`, no `StageAccepted`, no reservation. DENY (as today): an inline REQUEST over 64 KiB ends the session
//!   with PROTOCOL_VIOLATION.
//! - DENY: a window for another stage or session; a window past a record's declared range; a short stream at FIN; a
//!   digest (and a CRC-32C) mismatch; a window after AbandonStage (buffers freed); a stage over the node-total bound or
//!   beside a stage in flight on the session (DECLINED_OVERLOAD before Accepted).
//! - C1 window credits (the ingress lease pool) and C1 execution credits are unchanged while a C4 stage holds all 8 of
//!   its window credits.

use std::time::Instant;

use nv_stx_rpc::exec::FRAME_BODY_MAX;
use nv_stx_rpc::frame::{DecodeLimits, END_STREAM, FrameHeader, FrameType};
use nv_stx_rpc::hello::Negotiated;
use nv_stx_rpc::machine::{Action, Phase, Session, SessionConfig};
use nv_stx_rpc::peer::{MAX_WINDOW_POST, PEER_WINDOW_CREDITS};
use nv_stx_rpc::proto::exec as px;
use nv_stx_rpc::session::{Limits, Side};
use prost::Message;

use super::*;
use crate::exec::credits::{CreditClass, GrantFor, WorkerCredits};
use crate::exec::peer_stage::StageStep;
use crate::windows::{LeasePools, WindowBudget};

/// The C4 session's agreed limits: a 1 MiB `max_frame_body` (so a `WindowPosted` may use INV-RPC-28's existing window
/// exception) and 16 control-event credits per stream.
fn agreed() -> Negotiated {
    Negotiated {
        major: 1,
        features: negotiated(),
        limits: Limits {
            max_frame_body: 1 << 20,
            max_streams: 8,
            initial_event_credits: 16,
        },
    }
}

/// The two ends of one C4 session.
pub(super) struct Wire {
    pub(super) c: Session,
    pub(super) t: Session,
}

/// Feeds one frame to `to`: its header encoded, then decoded under `to`'s own limits, then its machine.
pub(super) fn feed(to: &mut Session, h: FrameHeader, body: &[u8]) -> Vec<Action> {
    match FrameHeader::decode(&h.encode(), to.decode_limits()) {
        Ok(h) => to.on_frame(h, body, 10),
        Err(e) => panic!("the receiver's decoder refused the header: {e:?}"),
    }
}

pub(super) fn sends(actions: Vec<Action>) -> Vec<(FrameHeader, Vec<u8>)> {
    actions
        .into_iter()
        .map(|a| match a {
            Action::Send { header, body } => (header, body),
            other => panic!("unexpected {other:?}"),
        })
        .collect()
}

impl Wire {
    /// Both machines through HELLO, HELLO_ACK and HELLO_FINISH to Ready.
    pub(super) fn ready() -> Self {
        let mut c = Session::new(Side::Initiator, SessionConfig::default(), 0);
        let mut t = Session::new(Side::Acceptor, SessionConfig::default(), 0);
        let pre = |ty| FrameHeader::new(ty, 0, 0, 0, DecodeLimits::PRE_HELLO).unwrap();
        assert!(feed(&mut t, pre(FrameType::Hello), b"").is_empty());
        t.hello_verified(agreed(), 1).unwrap();
        assert!(feed(&mut c, pre(FrameType::HelloAck), b"").is_empty());
        let Action::Send { header, body } = c.send_finish(vec![0x5F; 32]).unwrap() else {
            panic!("HELLO_FINISH");
        };
        c.hello_verified(agreed(), 1).unwrap();
        assert!(feed(&mut t, header, &body).is_empty());
        t.finish_verified(1).unwrap();
        assert_eq!((c.phase(), t.phase()), (Phase::Ready, Phase::Ready));
        Self { c, t }
    }

    /// The coordinator opens a stream with `env`; the target's machine takes it (its actions are returned).
    pub(super) fn request(&mut self, env: &proto::Envelope, end: bool) -> (u64, Vec<Action>) {
        let sid = self.c.open_stream_for(service::PEER, env.method).unwrap();
        let body = env.encode_to_vec();
        let flags = if end { END_STREAM } else { 0 };
        let h = FrameHeader::new(
            FrameType::Request,
            flags,
            sid,
            u32::try_from(body.len()).unwrap(),
            self.c.decode_limits(),
        )
        .unwrap();
        if end {
            self.c.local_end(sid).unwrap();
        }
        let a = feed(&mut self.t, h, &body);
        (sid, a)
    }

    /// The coordinator sends one EVENT; the target's machine takes it and returns the credit.
    pub(super) fn coord_event(&mut self, sid: u64, ev: &px::StreamEvent, end: bool) {
        self.c.send_event(sid).unwrap();
        let body = ev.encode_to_vec();
        let flags = if end { END_STREAM } else { 0 };
        let h = FrameHeader::new(
            FrameType::Event,
            flags,
            sid,
            u32::try_from(body.len()).unwrap(),
            self.c.decode_limits(),
        )
        .unwrap();
        if end {
            self.c.local_end(sid).unwrap();
        }
        assert!(
            feed(&mut self.t, h, &body).is_empty(),
            "the target's machine took the event"
        );
        if !end {
            let credit = sends(vec![self.t.grant_credit(sid, 1).unwrap()]);
            for (h, b) in credit {
                assert!(feed(&mut self.c, h, &b).is_empty());
            }
        }
    }

    /// The target sends one EVENT; the coordinator's machine takes it and returns the credit. Returns it decoded.
    pub(super) fn target_event(&mut self, sid: u64, ev: &px::StreamEvent) -> px::StreamEvent {
        self.t.send_event(sid).unwrap();
        let body = ev.encode_to_vec();
        let h = FrameHeader::new(
            FrameType::Event,
            0,
            sid,
            u32::try_from(body.len()).unwrap(),
            self.t.decode_limits(),
        )
        .unwrap();
        assert!(feed(&mut self.c, h, &body).is_empty());
        for (h, b) in sends(vec![self.c.grant_credit(sid, 1).unwrap()]) {
            assert!(feed(&mut self.t, h, &b).is_empty());
        }
        px::StreamEvent::decode(body.as_slice()).unwrap()
    }

    /// The target sends a RESPONSE (terminal when `end`); the coordinator's machine takes it. Returns it decoded.
    pub(super) fn respond(
        &mut self,
        sid: u64,
        r: &proto::ResponseEnvelope,
        end: bool,
    ) -> proto::ResponseEnvelope {
        let body = r.encode_to_vec();
        let flags = if end { END_STREAM } else { 0 };
        let h = FrameHeader::new(
            FrameType::Response,
            flags,
            sid,
            u32::try_from(body.len()).unwrap(),
            self.t.decode_limits(),
        )
        .unwrap();
        if end {
            self.t.local_end(sid).unwrap();
        }
        assert!(
            feed(&mut self.c, h, &body).is_empty(),
            "the coordinator's machine took the response"
        );
        proto::ResponseEnvelope::decode(body.as_slice()).unwrap()
    }
}

pub(super) fn payload_of(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| {
            (i as u8)
                .wrapping_mul(13)
                .wrapping_add(seed ^ (i >> 16) as u8)
        })
        .collect()
}

/// A token from the coordinator kernel's issuer for these records of [`COMMIT`] to [`ALLOC`] on [`NODE`].
fn token_for(ids: &[u8]) -> Vec<u8> {
    token_for_under(ids, &key())
}

/// [`token_for`] under the C4 session key `key`.
pub(super) fn token_for_under(ids: &[u8], key: &SessionCapKey) -> Vec<u8> {
    let service = me();
    let ids: Vec<RecordId> = ids
        .iter()
        .map(|n| RecordId::from_bytes(record_id(*n)).unwrap())
        .collect();
    let c = write_ctx();
    issue_replica_write(
        &ReplicaWriteIssue {
            ctx: &c,
            commit_id: CommitId::from_bytes(COMMIT).unwrap(),
            allocation: nv_stx_auth::capability::ReplicaAllocation::Named(
                AllocationId::from_bytes(ALLOC).unwrap(),
            ),
            placement: pg(1),
            record_ids: &ids,
            target: ReplicaTarget {
                instance: instance(),
                service,
                admission: AdmissionRef {
                    service,
                    ..admission()
                },
                device_context_digest: DEVICE,
            },
            issuer: InstanceRef {
                id: tid(0x42),
                generation: InstanceGeneration::new(1).unwrap(),
            },
            issued_at_ms: 0,
            ttl_ms: None,
        },
        tid(0x99),
        key,
    )
    .unwrap()
    .token()
    .to_vec()
}

/// A windowed record: its length and digest declared, no bytes.
fn declared(n: u8, p: &[u8]) -> pp::StagedRecord {
    pp::StagedRecord {
        payload: Vec::new(),
        payload_len: p.len() as u64,
        payload_sha256: sha(p),
        logical_length: p.len() as u64,
        ..staged(n)
    }
}

/// A windowed stage `stage` of records `n` with payloads `ps`.
fn windowed_body(stage: u8, recs: &[(u8, &[u8])]) -> pp::StageProtected {
    windowed_body_under(stage, recs, &key())
}

/// [`windowed_body`] with its token under the C4 session key `key`.
pub(super) fn windowed_body_under(
    stage: u8,
    recs: &[(u8, &[u8])],
    key: &SessionCapKey,
) -> pp::StageProtected {
    let ids: Vec<u8> = recs.iter().map(|(n, _)| *n).collect();
    pp::StageProtected {
        stage_id: [stage; 16].to_vec(),
        records: recs.iter().map(|(n, p)| declared(*n, p)).collect(),
        ..stage_body(token_for_under(&ids, key), ALLOC, 1)
    }
}

fn post(seq: u32, offset: u64, bytes: &[u8]) -> px::StreamEvent {
    px::StreamEvent {
        event: Some(px::stream_event::Event::WindowPosted(px::WindowPosted {
            seq,
            logical_offset: offset,
            len: u32::try_from(bytes.len()).unwrap(),
            window: bytes.to_vec(),
            crc32c: nv_stx_format::crc32c::crc32c(bytes),
        })),
    }
}

fn stream_end(total_len: u64) -> px::StreamEvent {
    px::StreamEvent {
        event: Some(px::stream_event::Event::StreamEnd(px::StreamEnd {
            total_len,
        })),
    }
}

/// An open windowed stage at the coordinator: its stream, its granted windows not yet used, and the next offset.
struct Open {
    sid: u64,
    grants: std::collections::VecDeque<u32>,
    offset: u64,
}

/// Opens `body` on the wire: the REQUEST, the target's answer. `Ok` with the stage on a `StageAccepted` (sent
/// non-terminal); `Err` with the terminal answer otherwise.
async fn open(
    b: &Bed,
    w: &mut Wire,
    s: &mut PeerSession,
    body: pp::StageProtected,
) -> Result<Open, Box<proto::ResponseEnvelope>> {
    let env = stage_env(body);
    let (sid, a) = w.request(&env, false);
    assert!(a.is_empty(), "{a:?}");
    let r = b.target.serve_on(s, sid, &env).await;
    let accepted = matches!(r.body, Some(Resp::StageAccepted(_)));
    let got = w.respond(sid, &r, !accepted);
    match got.body {
        Some(Resp::StageAccepted(ref acc)) => {
            assert!(acc.payload_bind.is_none());
            Ok(Open {
                sid,
                grants: acc.windows.iter().map(|g| g.window_seq).collect(),
                offset: 0,
            })
        }
        _ => Err(Box::new(got)),
    }
}

/// Posts `bytes` as one window of the open stage. `Ok` while the stage goes on (the coordinator takes the target's
/// releases and grants); `Err` with the target's terminal answer.
async fn send_window(
    b: &Bed,
    w: &mut Wire,
    s: &mut PeerSession,
    o: &mut Open,
    bytes: &[u8],
) -> Result<(), Box<proto::ResponseEnvelope>> {
    let seq = o
        .grants
        .pop_front()
        .expect("a granted window (the target never stalls a declared byte)");
    let ev = post(seq, o.offset, bytes);
    w.coord_event(o.sid, &ev, false);
    o.offset += bytes.len() as u64;
    match b.target.on_event(s, o.sid, &ev).await {
        StageStep::Events(evs) => {
            let mut released = false;
            for e in &evs {
                match w.target_event(o.sid, e).event {
                    Some(px::stream_event::Event::WindowReleased(r)) => {
                        assert_eq!(r.seq, seq);
                        released = true;
                    }
                    Some(px::stream_event::Event::WindowGrant(g)) => {
                        o.grants.extend(g.grants.iter().map(|x| x.window_seq));
                    }
                    other => panic!("{other:?}"),
                }
            }
            assert!(released, "each window is released once read");
            Ok(())
        }
        StageStep::Done(r) => Err(Box::new(w.respond(o.sid, &r, true))),
    }
}

/// Ends the open stage (StreamEnd, END_STREAM): the target's terminal answer.
async fn finish(
    b: &Bed,
    w: &mut Wire,
    s: &mut PeerSession,
    o: &Open,
    total_len: u64,
) -> proto::ResponseEnvelope {
    let ev = stream_end(total_len);
    w.coord_event(o.sid, &ev, true);
    match b.target.on_event(s, o.sid, &ev).await {
        StageStep::Done(r) => w.respond(o.sid, &r, true),
        StageStep::Events(e) => panic!("StreamEnd is terminal: {e:?}"),
    }
}

/// The whole coordinator: open, every record cut into windows of at most [`MAX_WINDOW_POST`] (never spanning two
/// records), then StreamEnd. The target's terminal answer.
async fn stage_windowed(
    b: &Bed,
    w: &mut Wire,
    s: &mut PeerSession,
    stage: u8,
    recs: &[(u8, &[u8])],
) -> proto::ResponseEnvelope {
    let mut o = match open(b, w, s, windowed_body(stage, recs)).await {
        Ok(o) => o,
        Err(r) => return *r,
    };
    for (_, p) in recs {
        for chunk in p.chunks(MAX_WINDOW_POST as usize) {
            if let Err(r) = send_window(b, w, s, &mut o, chunk).await {
                return *r;
            }
        }
    }
    let total = recs.iter().map(|(_, p)| p.len() as u64).sum();
    finish(b, w, s, &o, total).await
}

pub(super) fn check_receipt(r: &proto::ResponseEnvelope, stage: u8, recs: &[(u8, &[u8])]) {
    let Some(Resp::StageReceipt(rc)) = &r.body else {
        panic!("a receipt: {r:?}");
    };
    let expect: Vec<([u8; 16], [u8; 32])> = recs
        .iter()
        .map(|(n, p)| (record_id(*n), <[u8; 32]>::try_from(sha(p)).unwrap()))
        .collect();
    validate_stage_receipt(
        rc,
        &ReceiptExpect {
            stage_id: &[stage; 16],
            target_node: &NODE,
            placement_generation: 1,
            topology_generation: 1,
            records: &expect,
        },
    )
    .unwrap();
}

fn state_of(states: &[(Vec<u8>, u32)], stage: u8) -> Option<u32> {
    states
        .iter()
        .find(|(id, _)| *id == [stage; 16])
        .map(|(_, st)| *st)
}

/// ALLOW: records of 64 KiB + 1, 1 MiB, 4 MiB and 16 MiB, each its own stage on one C4 session through the real
/// session machines, each with a receipt whose synced digest is the payload's; the node's staged bytes return to 0
/// after every stage, and the record reads back byte-equal from the target's own allocation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2b_allow_windowed_records_through_the_session_machine() {
    let b = bed("s2b-allow", [0xF1; 16]);
    let mut w = Wire::ready();
    let mut s = session(ServiceRole::Storage, COORD);
    for (i, len) in [64 * 1024 + 1, 1 << 20, 4 << 20, 16 << 20]
        .into_iter()
        .enumerate()
    {
        let n = u8::try_from(i).unwrap() + 1;
        let p = payload_of(len, n);
        let stage = 0x60 + n;
        let r = stage_windowed(&b, &mut w, &mut s, stage, &[(n, &p)]).await;
        check_receipt(&r, stage, &[(n, &p)]);
        assert_eq!(
            b.target.staged_bytes(),
            0,
            "{len}: the reservation is freed"
        );
        assert_eq!(
            state_of(&stage_state(&b, &mut s).await, stage),
            Some(state::DURABLE)
        );
        // the copy reads back from the target's allocation
        let Some(Resp::StageReceipt(rc)) = &r.body else {
            unreachable!()
        };
        let loc = decode_locator(&rc.receipts[0].locator).unwrap();
        assert_eq!(loc.pool_id, b.pool);
        let scope = StoreScope {
            capability: tid(0x99),
            tenant: ctx().scope().tenant,
            namespace: ctx().scope().namespace,
            allocation: AllocationId::from_bytes(ALLOC).unwrap(),
            allocation_generation: 1,
            ops: StoreOps::READ,
            writer_epoch: None,
        };
        let mut buf = vec![0u8; rc.receipts[0].stored_length as usize + 4096];
        let got = b
            .set
            .read_record(
                &scope,
                ReadRequest {
                    record_id: RecordId::from_bytes(record_id(n)).unwrap(),
                    security_domain: SecurityDomainId::from_bytes([0x0F; 16]).unwrap(),
                    locator: loc,
                    range: None,
                },
                &mut buf,
            )
            .await
            .unwrap();
        assert_eq!(
            sha(&got.payload[..p.len()]),
            sha(&p),
            "{len}: byte-equal read-back"
        );
    }
    // two records in one stage: a window never spans them
    let (p1, p2) = (payload_of(64 * 1024 + 1, 9), payload_of(1 << 20, 10));
    let r = stage_windowed(&b, &mut w, &mut s, 0x6F, &[(9, &p1), (10, &p2)]).await;
    check_receipt(&r, 0x6F, &[(9, &p1), (10, &p2)]);
}

/// PRESERVE: an inline stage on the same machines is as in S2: one REQUEST with END_STREAM, one terminal
/// `StageReceipt`, no `StageAccepted` and no reservation. DENY (as today): an inline REQUEST whose body passes 64 KiB
/// ends the session with PROTOCOL_VIOLATION at the target's machine, before the peer target sees it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2b_preserve_inline_stage_and_deny_an_inline_request_over_64_kib() {
    let b = bed("s2b-inline", [0xF2; 16]);
    let mut w = Wire::ready();
    let mut s = session(ServiceRole::Storage, COORD);
    let env = stage_env(stage_body(token(&Grant::ok()), ALLOC, 1));
    assert!(env.encoded_len() <= FRAME_BODY_MAX as usize);
    let (sid, a) = w.request(&env, true);
    assert!(a.is_empty());
    let r = b.target.serve_on(&mut s, sid, &env).await;
    assert_eq!(
        b.target.staged_bytes(),
        0,
        "an inline stage reserves nothing"
    );
    let r = w.respond(sid, &r, true);
    let (p1, p2) = (payload(1), payload(2));
    check_receipt(&r, STAGE[0], &[(1, &p1), (2, &p2)]);
    assert_eq!(w.c.open_streams(), Vec::<u64>::new());

    // DENY: the same records with 40 KiB each inline: a REQUEST of more than 64 KiB
    let mut big = stage_body(token(&Grant::ok()), ALLOC, 1);
    big.stage_id = [0x52; 16].to_vec();
    for r in &mut big.records {
        r.payload = vec![7; 40 * 1024];
        r.payload_sha256 = sha(&r.payload);
    }
    let env = stage_env(big);
    assert!(env.encoded_len() > FRAME_BODY_MAX as usize);
    let (_, a) = w.request(&env, true);
    assert_eq!(
        a,
        vec![Action::Close {
            status: RpcStatus::ProtocolViolation
        }]
    );
    assert_eq!(w.t.phase(), Phase::Closed);
}

/// DENY: a window for another stage (a stream of this session carrying no windowed stage) or another session (a
/// second C4 session's stream, the same stream ID) is refused there and never reaches the stage; the stage then
/// completes with its receipt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2b_deny_a_window_for_another_stage_or_session() {
    let b = bed("s2b-other", [0xF3; 16]);
    let mut w = Wire::ready();
    let mut s = session(ServiceRole::Storage, COORD);
    let p = payload_of(2 << 20, 3);
    let mut o = open(&b, &mut w, &mut s, windowed_body(0x71, &[(1, &p)]))
        .await
        .unwrap();
    let held = b.target.staged_bytes();
    assert_eq!(held, 2 << 20);
    send_window(&b, &mut w, &mut s, &mut o, &p[..1 << 19])
        .await
        .unwrap();

    // another stream of this session (a StageStatus REQUEST, left open): its window is refused
    let status = envelope(
        method::STAGE_STATUS,
        Req::StageStatus(pp::StageStatus {}),
        own_namespace(),
    );
    let (other, a) = w.request(&status, false);
    assert!(a.is_empty());
    let stray = post(0, 1 << 19, &p[1 << 19..1 << 20]);
    w.coord_event(other, &stray, false);
    let StageStep::Done(r) = b.target.on_event(&mut s, other, &stray).await else {
        panic!("refused");
    };
    let r = w.respond(other, &r, true);
    assert_eq!(
        refusal(&r),
        (
            RpcStatus::ProtocolViolation,
            code(err::ERR_MALFORMED_MESSAGE)
        )
    );

    // another C4 session of the same coordinator node: the same stream ID finds no stage of ITS session
    let mut w2 = Wire::ready();
    let mut s2 = session(ServiceRole::Storage, COORD);
    let (sid2, a) = w2.request(&status, false);
    assert!(a.is_empty());
    assert_eq!(sid2, o.sid, "the same stream ID on the other session");
    let stray = post(1, 1 << 19, &p[1 << 19..1 << 20]);
    w2.coord_event(sid2, &stray, false);
    let StageStep::Done(r) = b.target.on_event(&mut s2, sid2, &stray).await else {
        panic!("refused");
    };
    assert_eq!(
        refusal(&r),
        (
            RpcStatus::ProtocolViolation,
            code(err::ERR_MALFORMED_MESSAGE)
        )
    );

    // the stage is untouched: its own windows finish it, with the right digest
    assert_eq!(b.target.staged_bytes(), held);
    for chunk in p[1 << 19..].chunks(MAX_WINDOW_POST as usize) {
        send_window(&b, &mut w, &mut s, &mut o, chunk)
            .await
            .unwrap();
    }
    let r = finish(&b, &mut w, &mut s, &o, p.len() as u64).await;
    check_receipt(&r, 0x71, &[(1, &p)]);
    assert_eq!(b.target.staged_bytes(), 0);
}

/// Opens a 64 KiB + 1 stage `stage` of record 1 (and a 1 MiB record 2): the refusal the target answers when `bytes`
/// is posted first.
async fn first_window_refused(
    tag: &str,
    stage: u8,
    bytes: Vec<u8>,
    crc_ok: bool,
) -> (RpcStatus, u32) {
    let b = bed(tag, [0xF4; 16]);
    let mut w = Wire::ready();
    let mut s = session(ServiceRole::Storage, COORD);
    let (p1, p2) = (payload_of(64 * 1024 + 1, 1), payload_of(1 << 20, 2));
    let mut o = open(
        &b,
        &mut w,
        &mut s,
        windowed_body(stage, &[(1, &p1), (2, &p2)]),
    )
    .await
    .unwrap();
    assert_eq!(b.target.staged_bytes(), 2 << 20);
    let mut ev = post(o.grants.pop_front().unwrap(), 0, &bytes);
    if !crc_ok && let Some(px::stream_event::Event::WindowPosted(p)) = ev.event.as_mut() {
        p.crc32c ^= 1;
    }
    w.coord_event(o.sid, &ev, false);
    let StageStep::Done(r) = b.target.on_event(&mut s, o.sid, &ev).await else {
        panic!("refused");
    };
    let r = w.respond(o.sid, &r, true);
    // no receipt, the stage abandoned, its buffers and reservation freed
    assert_eq!(b.target.staged_bytes(), 0);
    assert_eq!(
        state_of(&stage_state(&b, &mut s).await, stage),
        Some(state::ABANDONED)
    );
    // and a later window on its stream finds nothing
    let late = post(1, bytes.len() as u64, &[1]);
    let StageStep::Done(r2) = b.target.on_event(&mut s, o.sid, &late).await else {
        panic!("refused");
    };
    assert!(r2.body.is_none());
    o.grants.clear();
    refusal(&r)
}

/// DENY: a window past a record's declared range (longer than the record, or spanning into the next record), and a
/// window whose CRC-32C does not match its bytes: no receipt, buffers freed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2b_deny_a_window_past_the_declared_length() {
    let past = (RpcStatus::PayloadInvalid, code(io::IO_INTEGRITY_FAILURE));
    // record 1 is 64 KiB + 1: 64 KiB + 2 bytes run past it into record 2's range
    assert_eq!(
        first_window_refused("s2b-past", 0x72, payload_of(64 * 1024 + 2, 1), true).await,
        past
    );
    // a one-record stage: a window past the whole declared length
    let b = bed("s2b-past-total", [0xF5; 16]);
    let mut w = Wire::ready();
    let mut s = session(ServiceRole::Storage, COORD);
    let p = payload_of(64 * 1024 + 1, 4);
    let mut o = open(&b, &mut w, &mut s, windowed_body(0x73, &[(1, &p)]))
        .await
        .unwrap();
    let r = send_window(&b, &mut w, &mut s, &mut o, &payload_of(64 * 1024 + 2, 4))
        .await
        .unwrap_err();
    assert_eq!(refusal(&r), past);
    assert_eq!(b.target.staged_bytes(), 0);
    // a CRC-32C that is not its bytes'
    assert_eq!(
        first_window_refused("s2b-crc", 0x74, payload_of(1024, 1), false).await,
        past
    );
}

/// DENY: a short stream at FIN (StreamEnd before every declared byte, or a `total_len` other than the declared total)
/// gives no receipt and frees the buffers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2b_deny_a_short_stream_at_fin() {
    let b = bed("s2b-short", [0xF6; 16]);
    let mut w = Wire::ready();
    let mut s = session(ServiceRole::Storage, COORD);
    let p = payload_of(1 << 20, 5);
    let mut o = open(&b, &mut w, &mut s, windowed_body(0x75, &[(1, &p)]))
        .await
        .unwrap();
    for chunk in p[..(1 << 20) - 1].chunks(MAX_WINDOW_POST as usize) {
        send_window(&b, &mut w, &mut s, &mut o, chunk)
            .await
            .unwrap();
    }
    // the stream claims the declared total, one byte short of it
    let r = finish(&b, &mut w, &mut s, &o, p.len() as u64).await;
    assert_eq!(
        refusal(&r),
        (RpcStatus::PayloadInvalid, code(io::IO_INTEGRITY_FAILURE))
    );
    assert_eq!(b.target.staged_bytes(), 0);
    assert_eq!(
        state_of(&stage_state(&b, &mut s).await, 0x75),
        Some(state::ABANDONED)
    );
}

/// DENY: every byte arrives, but the record's SHA-256 is not the declared digest: no write, no receipt, buffers freed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2b_deny_a_digest_mismatch() {
    let b = bed("s2b-digest", [0xF7; 16]);
    let mut w = Wire::ready();
    let mut s = session(ServiceRole::Storage, COORD);
    let p = payload_of(1 << 20, 6);
    let mut body = windowed_body(0x76, &[(1, &p)]);
    body.records[0].payload_sha256 = sha(&payload_of(1 << 20, 7));
    let mut o = open(&b, &mut w, &mut s, body).await.unwrap();
    for chunk in p.chunks(MAX_WINDOW_POST as usize) {
        send_window(&b, &mut w, &mut s, &mut o, chunk)
            .await
            .unwrap();
    }
    let r = finish(&b, &mut w, &mut s, &o, p.len() as u64).await;
    assert_eq!(
        refusal(&r),
        (RpcStatus::PayloadInvalid, code(io::IO_INTEGRITY_FAILURE))
    );
    assert_eq!(b.target.staged_bytes(), 0);
    assert_eq!(
        state_of(&stage_state(&b, &mut s).await, 0x76),
        Some(state::ABANDONED)
    );
}

/// DENY: after AbandonStage (on another stream of the session) the stage's buffers and reservation are freed at once,
/// and a later window on its stream is refused with no receipt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2b_deny_a_window_after_abandon_stage() {
    let b = bed("s2b-abandon", [0xF8; 16]);
    let mut w = Wire::ready();
    let mut s = session(ServiceRole::Storage, COORD);
    let p = payload_of(4 << 20, 8);
    let mut o = open(&b, &mut w, &mut s, windowed_body(0x77, &[(1, &p)]))
        .await
        .unwrap();
    send_window(&b, &mut w, &mut s, &mut o, &p[..MAX_WINDOW_POST as usize])
        .await
        .unwrap();
    assert_eq!(b.target.staged_bytes(), 4 << 20);

    let abandon = envelope(
        method::ABANDON_STAGE,
        Req::AbandonStage(pp::AbandonStage {
            stage_id: [0x77; 16].to_vec(),
        }),
        own_namespace(),
    );
    let (sid, a) = w.request(&abandon, true);
    assert!(a.is_empty());
    let r = b.target.serve_on(&mut s, sid, &abandon).await;
    let r = w.respond(sid, &r, true);
    assert_eq!(
        r.body,
        Some(Resp::StageAbandoned(pp::StageAbandoned { abandoned: 1 }))
    );
    assert_eq!(
        b.target.staged_bytes(),
        0,
        "the buffers are freed at AbandonStage"
    );

    let at = MAX_WINDOW_POST as usize;
    let r = send_window(&b, &mut w, &mut s, &mut o, &p[at..2 * at])
        .await
        .unwrap_err();
    assert!(r.body.is_none(), "no receipt: {r:?}");
    assert_eq!(
        state_of(&stage_state(&b, &mut s).await, 0x77),
        Some(state::ABANDONED)
    );
}

/// DENY: a stage whose declared bytes would pass the node's staged-byte bound is DECLINED_OVERLOAD before any
/// StageAccepted (it opens nothing and reserves nothing), and so is a second windowed stage beside one in flight on the
/// same session (the session's credits are held). ALLOW: once the first stage ends, the declined one goes through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2b_deny_over_the_node_bound_before_accepted() {
    let mut b = bed("s2b-node", [0xF9; 16]);
    b.target = b.target.with_node_staged_bytes(4 << 20);
    let mut w = Wire::ready();
    let mut s = session(ServiceRole::Storage, COORD);
    let p1 = payload_of(3 << 20, 1);
    let p2 = payload_of((1 << 20) + 1, 2);
    let mut o = open(&b, &mut w, &mut s, windowed_body(0x81, &[(1, &p1)]))
        .await
        .unwrap();
    assert_eq!(b.target.staged_bytes(), 3 << 20);
    let overload = (
        RpcStatus::DeclinedOverload,
        code(err::ERR_RESERVE_EXHAUSTED),
    );

    // another session: 3 MiB + 2 MiB (1 MiB + 1 rounded up) passes 4 MiB
    let mut w2 = Wire::ready();
    let mut s2 = session(ServiceRole::Storage, COORD);
    let r = open(&b, &mut w2, &mut s2, windowed_body(0x82, &[(2, &p2)]))
        .await
        .err()
        .unwrap();
    assert_eq!(refusal(&r), overload);
    assert_eq!(b.target.staged_bytes(), 3 << 20, "nothing reserved");
    assert_eq!(
        state_of(&stage_state(&b, &mut s2).await, 0x82),
        None,
        "nothing opened"
    );

    // the same session, while its stage holds the session's credits: declined too, whatever the bound
    let tiny = payload_of(10, 3);
    let r = open(&b, &mut w, &mut s, windowed_body(0x83, &[(3, &tiny)]))
        .await
        .err()
        .unwrap();
    assert_eq!(refusal(&r), overload);

    // ALLOW: the first stage completes, then the declined one is accepted and completes
    for chunk in p1.chunks(MAX_WINDOW_POST as usize) {
        send_window(&b, &mut w, &mut s, &mut o, chunk)
            .await
            .unwrap();
    }
    let r = finish(&b, &mut w, &mut s, &o, p1.len() as u64).await;
    check_receipt(&r, 0x81, &[(1, &p1)]);
    let r = stage_windowed(&b, &mut w2, &mut s2, 0x84, &[(2, &p2)]).await;
    check_receipt(&r, 0x84, &[(2, &p2)]);
    assert_eq!(b.target.staged_bytes(), 0);
}

/// While a C4 stage holds all 8 of its window credits (granted, none posted), the C1 resources are unchanged: the
/// ingress lease pool's free windows, the worker's live execution grants, and a C1 Write reservation still succeeds.
/// The C4 credits are the session's own ledger of 8 × 1 MiB (SEAM-09 OD-TR-02).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2b_c1_window_credits_unchanged_while_a_c4_stage_holds_all_its_credits() {
    let pools = LeasePools::new(WindowBudget::default(), WindowBudget::default()).unwrap();
    let credits = WorkerCredits::standard();
    let c1 = credits.open_session().unwrap();
    let now = Instant::now();
    let want = |n: u8| GrantFor {
        scope: *ctx().scope(),
        class: CreditClass::Write,
        request_id: [n; 16],
        route_attempt: 1,
    };
    credits.reserve(c1, want(1), now).unwrap();
    let (free, live) = (pools.ingress.available(), credits.live(now));

    let b = bed("s2b-c1", [0xFA; 16]);
    let mut w = Wire::ready();
    let mut s = session(ServiceRole::Storage, COORD);
    let p = payload_of(16 << 20, 9);
    let mut o = open(&b, &mut w, &mut s, windowed_body(0x91, &[(1, &p)]))
        .await
        .unwrap();
    assert_eq!(
        o.grants.len(),
        usize::from(PEER_WINDOW_CREDITS),
        "all 8 credits granted"
    );
    assert_eq!(
        o.grants,
        (0..8u32).collect::<std::collections::VecDeque<_>>()
    );

    assert_eq!(
        pools.ingress.available(),
        free,
        "C1 ingress windows unchanged"
    );
    assert_eq!(credits.live(now), live, "C1 execution grants unchanged");
    credits.reserve(c1, want(2), now).unwrap();
    assert_eq!(credits.live(now), live + 1);

    // and the stage completes
    for chunk in p.chunks(MAX_WINDOW_POST as usize) {
        send_window(&b, &mut w, &mut s, &mut o, chunk)
            .await
            .unwrap();
    }
    let r = finish(&b, &mut w, &mut s, &o, p.len() as u64).await;
    check_receipt(&r, 0x91, &[(1, &p)]);
}

/// The session's end abandons its windowed stage in flight and frees its buffers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2b_a_session_end_frees_its_stage() {
    let b = bed("s2b-end", [0xFB; 16]);
    let mut w = Wire::ready();
    let mut s = session(ServiceRole::Storage, COORD);
    let p = payload_of(1 << 20, 1);
    let _o = open(&b, &mut w, &mut s, windowed_body(0x92, &[(1, &p)]))
        .await
        .unwrap();
    assert_eq!(b.target.staged_bytes(), 1 << 20);
    b.target.end_session(&mut s);
    assert_eq!(b.target.staged_bytes(), 0);
    assert_eq!(
        state_of(&stage_state(&b, &mut s).await, 0x92),
        Some(state::ABANDONED)
    );
}

/// The C4 acceptor arm's session end (`PeerServe::end`, called when `serve_peer` returns for any reason) releases a
/// windowed stage the peer left in flight: its buffers and its node-budget reservation are freed at once, so a new stage
/// on another session takes the budget immediately (it would otherwise be declined: 3 MiB + 3 MiB over a 4 MiB bound).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2b_peer_session_end_releases_a_windowed_stage_in_flight() {
    use crate::acceptor::storage_peer::{BlockingTarget, PeerServe};
    let mut b = bed("s2b-peer-end", [0xFA; 16]);
    b.target = b.target.with_node_staged_bytes(4 << 20);
    let mut w = Wire::ready();
    let mut s = session(ServiceRole::Storage, COORD);
    let p1 = payload_of(3 << 20, 1);
    let o = open(&b, &mut w, &mut s, windowed_body(0x91, &[(1, &p1)]))
        .await
        .unwrap();
    assert!(!o.grants.is_empty());
    assert_eq!(
        b.target.staged_bytes(),
        3 << 20,
        "the stage holds its reservation"
    );

    // the session ends with the stage in flight (no window posted): the acceptor arm's end hook
    let blocking = BlockingTarget {
        target: b.target,
        rt: tokio::runtime::Handle::current(),
    };
    PeerServe::end(&blocking, &mut s);
    b.target = blocking.target;
    assert_eq!(b.target.staged_bytes(), 0, "buffers and reservation freed");
    assert_eq!(
        state_of(&stage_state(&b, &mut s).await, 0x91),
        Some(state::ABANDONED),
        "the stage is abandoned, never received"
    );

    // ALLOW: a new 3 MiB stage on another session is accepted at once and completes
    let mut w2 = Wire::ready();
    let mut s2 = session(ServiceRole::Storage, COORD);
    let p2 = payload_of(3 << 20, 2);
    let r = stage_windowed(&b, &mut w2, &mut s2, 0x92, &[(2, &p2)]).await;
    check_receipt(&r, 0x92, &[(2, &p2)]);
    assert_eq!(b.target.staged_bytes(), 0);
}

// ---- S4.32 S5 prerequisite (the S2b review MED): the stall bound; CANCEL, half-close and session end release ----

/// A bed whose node budget holds one 3 MiB stage but not two (4 MiB), and a stage of `stage` (3 MiB, seed `seed`) open
/// on a new session with its first window posted: the stage holds 3 MiB of the node budget.
async fn holding(tag: &str, stage: u8, seed: u8) -> (Bed, Wire, PeerSession, Open, Vec<u8>) {
    let mut b = bed(tag, [stage; 16]);
    b.target = b.target.with_node_staged_bytes(4 << 20);
    let mut w = Wire::ready();
    let mut s = session(ServiceRole::Storage, COORD);
    let p = payload_of(3 << 20, seed);
    let mut o = open(&b, &mut w, &mut s, windowed_body(stage, &[(1, &p)]))
        .await
        .unwrap();
    send_window(&b, &mut w, &mut s, &mut o, &p[..MAX_WINDOW_POST as usize])
        .await
        .unwrap();
    assert_eq!(
        b.target.staged_bytes(),
        3 << 20,
        "harness: the stage holds its reservation"
    );
    (b, w, s, o, p)
}

/// ALLOW after a release: the node budget takes a new 3 MiB stage at once and it completes (beside the old stage it
/// would be declined: 3 + 3 MiB over the 4 MiB bound).
async fn budget_is_free(b: &Bed, stage: u8) {
    let mut w = Wire::ready();
    let mut s = session(ServiceRole::Storage, COORD);
    let p = payload_of(3 << 20, stage);
    let r = stage_windowed(b, &mut w, &mut s, stage, &[(2, &p)]).await;
    check_receipt(&r, stage, &[(2, &p)]);
    assert_eq!(b.target.staged_bytes(), 0);
}

/// DENY (SEAM-09 INV-TR-15): a windowed stage that makes no window progress for `PEER_STAGE_STALL_MS` is aborted by
/// the stall bound on the session's own clock: abandoned, its buffers and node-budget reservation freed, its stream
/// answered `DEADLINE_EXCEEDED` (`ERR_DEADLINE_EXCEEDED`), a late window refused with no receipt, and the budget taken
/// by a new stage at once. A stage whose next window arrives after the bound is aborted by that window the same way.
/// PRESERVE: progress inside the bound (each window re-arms it) keeps the stage and its reservation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2b_stalled_stage_releases_budget() {
    use crate::exec::peer_stage::PEER_STAGE_STALL_MS;
    let bound = u64::from(PEER_STAGE_STALL_MS);
    let (b, mut w, mut s, mut o, p) = holding("s2b-stall", 0x93, 3).await;
    let stall = s.stall();
    let post_len = MAX_WINDOW_POST as usize;

    // PRESERVE: a window inside the bound is progress, and the bound counts again from it (a whole bound has passed
    // since the stage's first window by the second check, half of one since its last)
    stall.advance(bound / 2);
    assert!(
        b.target.expire_stalled(&mut s).is_none(),
        "PRESERVE inside the bound"
    );
    send_window(&b, &mut w, &mut s, &mut o, &p[post_len..2 * post_len])
        .await
        .unwrap();
    stall.advance(bound / 2 + 1);
    assert!(
        b.target.expire_stalled(&mut s).is_none(),
        "PRESERVE: the bound counts from the last window"
    );
    assert_eq!(b.target.staged_bytes(), 3 << 20);

    // DENY: the bound passes with no window
    stall.advance(bound / 2);
    let (sid, r) = b
        .target
        .expire_stalled(&mut s)
        .expect("DENY: the stalled stage is aborted");
    assert_eq!(sid, o.sid, "the answer is for the stage's own stream");
    assert_eq!(
        refusal(&r),
        (
            RpcStatus::DeadlineExceeded,
            code(err::ERR_DEADLINE_EXCEEDED)
        ),
        "the typed answer, never a receipt"
    );
    assert_eq!(
        b.target.staged_bytes(),
        0,
        "its buffers and node-budget reservation are freed"
    );
    assert_eq!(
        state_of(&stage_state(&b, &mut s).await, 0x93),
        Some(state::ABANDONED)
    );
    assert!(
        b.target.expire_stalled(&mut s).is_none(),
        "aborted once, the clock disarmed"
    );
    let late = post(
        o.grants.front().copied().unwrap_or(0),
        o.offset,
        &p[2 * post_len..3 * post_len],
    );
    let StageStep::Done(r) = b.target.on_event(&mut s, o.sid, &late).await else {
        panic!("a late window is refused");
    };
    assert_eq!(
        refusal(&r).0,
        RpcStatus::ProtocolViolation,
        "no stage, no receipt"
    );
    budget_is_free(&b, 0x94).await;

    // DENY, the late-window path: the next window arrives after the bound and aborts the stage itself
    let mut w3 = Wire::ready();
    let mut s3 = session(ServiceRole::Storage, COORD);
    let p3 = payload_of(3 << 20, 5);
    let mut o3 = open(&b, &mut w3, &mut s3, windowed_body(0x95, &[(1, &p3)]))
        .await
        .unwrap();
    s3.stall().advance(bound);
    let seq = o3.grants.pop_front().unwrap();
    let ev = post(seq, 0, &p3[..post_len]);
    let StageStep::Done(r) = b.target.on_event(&mut s3, o3.sid, &ev).await else {
        panic!("the window after the bound is refused");
    };
    assert_eq!(
        refusal(&r),
        (
            RpcStatus::DeadlineExceeded,
            code(err::ERR_DEADLINE_EXCEEDED)
        )
    );
    assert_eq!(b.target.staged_bytes(), 0);
    assert_eq!(
        state_of(&stage_state(&b, &mut s3).await, 0x95),
        Some(state::ABANDONED)
    );
}

/// DENY (S4.32 S5, #3900 L3): a windowed stage never outlives its StageProtected REQUEST's `budget_ms` (5 s here),
/// even while each window re-arms the stall bound: tiny windows cannot hold the node budget past the coordinator's own
/// deadline. The stage is aborted (abandoned, freed) and answered `DEADLINE_EXCEEDED`; PRESERVE: before the lifetime,
/// with progress inside the bound, it is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s5_a_windowed_stage_is_capped_by_its_request_budget() {
    use crate::exec::peer_stage::PEER_STAGE_STALL_MS;
    let bound = u64::from(PEER_STAGE_STALL_MS);
    let (b, mut w, mut s, mut o, p) = holding("s5-lifetime", 0x9A, 10).await;
    let stall = s.stall();
    let post_len = MAX_WINDOW_POST as usize;
    // progress at 3 s: the stall point moves to 7 s, past the 5 s lifetime
    stall.advance(3_000);
    send_window(&b, &mut w, &mut s, &mut o, &p[post_len..2 * post_len])
        .await
        .unwrap();
    assert!(
        bound > 2_000,
        "harness: the stall point is past the lifetime"
    );
    // margins of 500 ms for the real time the harness spends (the session clock is real time plus the advances)
    stall.advance(1_500);
    assert!(
        b.target.expire_stalled(&mut s).is_none(),
        "PRESERVE: inside its lifetime and its stall bound"
    );
    stall.advance(600);
    let (sid, r) = b
        .target
        .expire_stalled(&mut s)
        .expect("DENY: past its REQUEST's budget");
    assert_eq!(sid, o.sid);
    assert_eq!(
        refusal(&r),
        (
            RpcStatus::DeadlineExceeded,
            code(err::ERR_DEADLINE_EXCEEDED)
        )
    );
    assert_eq!(b.target.staged_bytes(), 0, "freed");
    assert_eq!(
        state_of(&stage_state(&b, &mut s).await, 0x9A),
        Some(state::ABANDONED)
    );
}

/// DENY: the coordinator's CANCEL on the stage's stream abandons it and frees its buffers and node-budget reservation
/// at once, and the budget takes a new stage. PRESERVE: a CANCEL on another stream of the session releases nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2b_cancel_releases_budget() {
    let (b, _w, mut s, o, _p) = holding("s2b-cancel", 0x96, 6).await;
    assert!(
        !b.target.on_cancel(&mut s, o.sid + 2),
        "PRESERVE: another stream's CANCEL"
    );
    assert_eq!(b.target.staged_bytes(), 3 << 20);
    assert!(b.target.on_cancel(&mut s, o.sid), "the stage's own CANCEL");
    assert_eq!(b.target.staged_bytes(), 0, "freed at once");
    assert_eq!(
        state_of(&stage_state(&b, &mut s).await, 0x96),
        Some(state::ABANDONED)
    );
    assert!(!b.target.on_cancel(&mut s, o.sid), "once");
    budget_is_free(&b, 0x97).await;
}

/// DENY: the coordinator half-closes the stage's stream (END_STREAM) before every declared byte arrived: no window can
/// follow, so the stage is abandoned and freed and answered as a short stream at FIN (`PAYLOAD_INVALID`,
/// `IO_INTEGRITY_FAILURE`, no receipt); the same for a windowed REQUEST that itself carried END_STREAM, which is never
/// left holding the budget behind its `StageAccepted`. PRESERVE: a complete stage whose `StreamEnd` carries END_STREAM
/// gets its receipt, and the half-close after it finds nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2b_half_close_releases_budget() {
    let (b, _w, mut s, o, _p) = holding("s2b-half", 0x98, 8).await;
    let r = b
        .target
        .on_half_close(&mut s, o.sid)
        .expect("DENY: the half-closed stage is answered");
    assert_eq!(
        refusal(&r),
        (RpcStatus::PayloadInvalid, code(io::IO_INTEGRITY_FAILURE))
    );
    assert_eq!(b.target.staged_bytes(), 0, "freed at once");
    assert_eq!(
        state_of(&stage_state(&b, &mut s).await, 0x98),
        Some(state::ABANDONED)
    );

    // a windowed REQUEST that half-closed its own stream
    let mut s2 = session(ServiceRole::Storage, COORD);
    let p2 = payload_of(3 << 20, 9);
    let r = b
        .target
        .serve_on(&mut s2, 1, &stage_env(windowed_body(0x99, &[(1, &p2)])))
        .await;
    assert!(
        matches!(r.body, Some(Resp::StageAccepted(_))),
        "harness: accepted"
    );
    assert_eq!(b.target.staged_bytes(), 3 << 20);
    assert!(
        b.target.on_half_close(&mut s2, 1).is_some(),
        "DENY: refused"
    );
    assert_eq!(b.target.staged_bytes(), 0);

    // PRESERVE: a complete stage ends at its StreamEnd (END_STREAM): the receipt, then nothing left to release
    let mut w3 = Wire::ready();
    let mut s3 = session(ServiceRole::Storage, COORD);
    let p3 = payload_of(1 << 20, 10);
    let mut o3 = open(&b, &mut w3, &mut s3, windowed_body(0x9A, &[(3, &p3)]))
        .await
        .unwrap();
    for chunk in p3.chunks(MAX_WINDOW_POST as usize) {
        send_window(&b, &mut w3, &mut s3, &mut o3, chunk)
            .await
            .unwrap();
    }
    let r = finish(&b, &mut w3, &mut s3, &o3, p3.len() as u64).await;
    check_receipt(&r, 0x9A, &[(3, &p3)]);
    assert!(
        b.target.on_half_close(&mut s3, o3.sid).is_none(),
        "PRESERVE: a finished stage is not touched"
    );
    assert_eq!(b.target.staged_bytes(), 0);
}

/// DENY: the session ends (the acceptor arm's `PeerServe::end`, whatever ended it) with a stage in flight: abandoned,
/// buffers and node-budget reservation freed, and its stall clock disarmed (nothing is left for the bound to abort);
/// the budget takes a new stage at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2b_session_end_releases_budget() {
    use crate::acceptor::storage_peer::{BlockingTarget, PeerServe};
    use crate::exec::peer_stage::PEER_STAGE_STALL_MS;
    let (mut b, _w, mut s, _o, _p) = holding("s2b-end2", 0x9B, 11).await;
    let blocking = BlockingTarget {
        target: b.target,
        rt: tokio::runtime::Handle::current(),
    };
    PeerServe::end(&blocking, &mut s);
    b.target = blocking.target;
    assert_eq!(b.target.staged_bytes(), 0, "freed at session end");
    assert_eq!(
        state_of(&stage_state(&b, &mut s).await, 0x9B),
        Some(state::ABANDONED)
    );
    s.stall().advance(u64::from(PEER_STAGE_STALL_MS));
    assert!(!s.stall().due(), "the stall clock is disarmed");
    assert!(b.target.expire_stalled(&mut s).is_none());
    budget_is_free(&b, 0x9C).await;
}

/// S4.32 S6r M1 (nv-stx's S6e question, 23 Nov 2026: an EC rebuild of a large piece can stage for longer than the pin's
/// time). ALLOW: a stage keeps its pin while it makes progress: with the pin aged to 1 s left before each window, every
/// accepted window renews it to [`STAGE_PIN_TTL`], the stage turning durable renews it again, and the coordinator's
/// probe answers `Durable`. DENY: a pin whose time ended is never revived by a later window: the stage still completes,
/// but the probe answers it `Abandoned`, so its coordinator commits nothing.
///
/// Falsifier: without the renewal the pins stay at 1 s left (the `> renewed` checks fail).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s6r_m1_an_accepted_window_renews_the_stage_pin_an_ended_one_stays_ended() {
    use crate::exec::peer_stage::STAGE_PIN_TTL;
    use std::time::Duration;
    let live = Arc::new(nv_stx_object_io::pipeline::reclaim::LiveLeases::default());
    let mut b = bed("s6r-m1-renew", [0xF3; 16]);
    b.target = b.target.with_pins(live.stage_pins());
    let mut w = Wire::ready();
    let mut s = session(ServiceRole::Storage, COORD);
    let renewed = STAGE_PIN_TTL - Duration::from_secs(60);
    let win = MAX_WINDOW_POST as usize;

    // ALLOW: three windows, each after the pin was aged to 1 s left
    let p = payload_of(3 * win, 1);
    let mut o = open(&b, &mut w, &mut s, windowed_body(0x71, &[(1, &p)]))
        .await
        .unwrap();
    assert_eq!(b.target.pins_left().len(), 1, "pinned at open");
    for chunk in p.chunks(win) {
        b.target.age_pins(Duration::from_secs(1));
        send_window(&b, &mut w, &mut s, &mut o, chunk)
            .await
            .unwrap();
        let left = b.target.pins_left();
        assert!(
            left.iter().all(|l| *l > renewed),
            "renewed by the window: {left:?}"
        );
    }
    b.target.age_pins(Duration::from_secs(1));
    let r = finish(&b, &mut w, &mut s, &o, p.len() as u64).await;
    check_receipt(&r, 0x71, &[(1, &p)]);
    let left = b.target.pins_left();
    assert!(
        left.iter().all(|l| *l > renewed),
        "renewed when durable: {left:?}"
    );
    assert_eq!(
        state_of(&stage_state(&b, &mut s).await, 0x71),
        Some(state::DURABLE),
        "the probe finds the pin holding"
    );

    // DENY: the pin's time ends mid-stage; later windows do not revive it
    let p = payload_of(2 * win, 2);
    let mut o = open(&b, &mut w, &mut s, windowed_body(0x72, &[(2, &p)]))
        .await
        .unwrap();
    b.target.age_pins(Duration::ZERO);
    for chunk in p.chunks(win) {
        send_window(&b, &mut w, &mut s, &mut o, chunk)
            .await
            .unwrap();
    }
    let r = finish(&b, &mut w, &mut s, &o, p.len() as u64).await;
    check_receipt(&r, 0x72, &[(2, &p)]);
    assert_eq!(
        b.target.pins_left(),
        vec![Duration::ZERO],
        "an ended pin stays ended"
    );
    assert_eq!(
        state_of(&stage_state(&b, &mut s).await, 0x72),
        Some(state::ABANDONED),
        "the probe answers a stage whose pin ended Abandoned"
    );
}
