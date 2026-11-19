//! Replication over `nvkms-peer/1` (SEAM-22 §3.13; S5.7 slice 3). Codec and link cases are unit level; the cluster
//! cases are engine harness level: three members in one process over loopback links, **never quorum or HA
//! evidence** (SEAM-22). A wait that stalls is NoData ("harness unhealthy"), never a result.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId, Raft, ServerState, Vote};

use super::*;
use crate::consensus::adapter::{
    ELECTION_TIMEOUT_MAX_MS, KmsCommand, RedbLogStore, RedbStateMachine, kms_config,
};
use crate::consensus::engine::{ConsensusEngine, EngineError, OpenraftEngine};
use crate::consensus::harness_tests::{TempDir, wait_progress};
use crate::consensus::peer::AdmissionFloorRead;

// ---- fixtures -----------------------------------------------------------------------------------------------------

fn byte(n: u64) -> u8 {
    u8::try_from(n).unwrap()
}

fn mid(n: u64) -> KmsMemberId {
    KmsMemberId::from_bytes([0x30 + byte(n); 16]).unwrap()
}

fn spki(n: u64) -> [u8; 32] {
    [0xc0 + byte(n); 32]
}

fn hardening(n: u64) -> [u8; 32] {
    [0xd0 + byte(n); 32]
}

fn admission_id(n: u64) -> [u8; 16] {
    [0xa0 + byte(n); 16]
}

fn hello(n: u64) -> PeerHelloView {
    PeerHelloView {
        authority_id: KeyAuthorityId::from_bytes([0x0a; 16]).unwrap(),
        epoch: 4,
        member_id: mid(n),
        trust_domain: TrustDomain::production(),
        admission_result: vec![],
    }
}

/// Member `n`'s view: the committed membership `ids`, each member running as consensus node `n`.
fn ctx(n: u64, ids: &[u64]) -> PeerMemberContext {
    PeerMemberContext {
        hello: hello(n),
        committed: ids
            .iter()
            .map(|&i| PeerMemberView {
                member_id: mid(i),
                kms_cert_spki_sha256: spki(i),
                hardening_digest: Some(hardening(i)),
                admission_id: admission_id(i),
            })
            .collect(),
        pending_joins: vec![],
        removed: vec![],
        node_ids: ids.iter().map(|&i| (mid(i), i)).collect(),
    }
}

/// What a TLS session reports about member `n` at the far end; `bad` gives it a hardening digest its record does not
/// name (check 8 fails).
fn tls_about(n: u64, bad: bool) -> PeerTlsFacts {
    PeerTlsFacts {
        chain_valid: true,
        peer_spki_sha256: spki(n),
        admission: Some(PeerAdmissionDecision {
            role_kms: true,
            current: true,
            admission_id: admission_id(n),
            subject_spki_sha256: spki(n),
            floor: AdmissionFloorRead::Clear,
        }),
        tls_profile_verified: true,
        presented_hardening_digest: Some(if bad { [0xee; 32] } else { hardening(n) }),
    }
}

fn vote(term: u64, node: u64) -> Vote<u64> {
    Vote::new(term, node)
}

fn log_id(term: u64, node: u64, index: u64) -> LogId<u64> {
    LogId::new(CommittedLeaderId::new(term, node), index)
}

fn entry(index: u64, cmd: &[u8]) -> Entry<C> {
    Entry {
        log_id: log_id(2, 1, index),
        payload: EntryPayload::Normal(KmsCommand(cmd.to_vec())),
    }
}

fn roundtrip(m: &ConsensusMsg) -> Vec<u8> {
    let b = encode_msg(m).unwrap();
    assert_eq!(encode_msg(&decode_msg(&b).unwrap()).unwrap(), b);
    b
}

// ---- codecs (unit) ------------------------------------------------------------------------------------------------

#[test]
fn hello_round_trips_and_malformed_hellos_are_refused() {
    let h = hello(1);
    let b = encode_hello(&h).unwrap();
    assert_eq!(decode_hello(&b).unwrap(), h);
    // the layout, byte for byte: authority ‖ epoch ‖ member ‖ td_len ‖ "prod" ‖ adm_len 0
    let mut want = vec![0x0a; 16];
    want.extend_from_slice(&4u32.to_be_bytes());
    want.extend_from_slice(&[0x31; 16]);
    want.push(4);
    want.extend_from_slice(b"prod");
    want.extend_from_slice(&[0, 0]);
    assert_eq!(b, want);
    let dev = PeerHelloView {
        trust_domain: TrustDomain::new("dev-a1").unwrap(),
        admission_result: vec![0xd8, 0x12, 0x84],
        ..hello(2)
    };
    let db = encode_hello(&dev).unwrap();
    assert_eq!(&db[db.len() - 5..], &[0, 3, 0xd8, 0x12, 0x84]);
    assert_eq!(decode_hello(&db).unwrap(), dev);
    // the largest admission_result round-trips; one byte more is refused on both sides
    let max = PeerHelloView {
        admission_result: vec![7; HELLO_ADMISSION_RESULT_MAX],
        ..hello(3)
    };
    assert_eq!(decode_hello(&encode_hello(&max).unwrap()).unwrap(), max);
    let over = PeerHelloView {
        admission_result: vec![7; HELLO_ADMISSION_RESULT_MAX + 1],
        ..hello(3)
    };
    assert!(encode_hello(&over).is_err());
    let mut forged = encode_hello(&hello(3)).unwrap();
    let n = forged.len();
    forged[n - 2..].copy_from_slice(&4097u16.to_be_bytes());
    forged.extend_from_slice(&[7; HELLO_ADMISSION_RESULT_MAX + 1]);
    assert!(decode_hello(&forged).is_err(), "oversize admission_result");
    // short, long, an admission_result length beyond the body, an invalid trust domain, a zero member ID
    assert!(decode_hello(&b[..b.len() - 1]).is_err());
    let mut long = b.clone();
    long.push(b'x');
    assert!(decode_hello(&long).is_err());
    let mut adm = db.clone();
    adm.pop();
    assert!(decode_hello(&adm).is_err());
    let mut td = b.clone();
    td[37] = b'Q';
    assert!(decode_hello(&td).is_err());
    let mut zero = b;
    zero[20..36].fill(0);
    assert!(decode_hello(&zero).is_err());
}

#[test]
fn consensus_messages_round_trip_and_malformed_bodies_are_refused() {
    let append = ConsensusMsg::AppendReq(AppendEntriesRequest {
        vote: vote(2, 1),
        prev_log_id: Some(log_id(2, 1, 4)),
        leader_commit: Some(log_id(2, 1, 3)),
        entries: vec![
            entry(5, b"lease-record"),
            Entry {
                log_id: log_id(2, 1, 6),
                payload: EntryPayload::Blank,
            },
        ],
    });
    let b = roundtrip(&append);
    for m in [
        ConsensusMsg::AppendResp(AppendEntriesResponse::Success),
        ConsensusMsg::AppendResp(AppendEntriesResponse::PartialSuccess(Some(log_id(2, 1, 5)))),
        ConsensusMsg::AppendResp(AppendEntriesResponse::Conflict),
        ConsensusMsg::AppendResp(AppendEntriesResponse::HigherVote(vote(3, 2))),
        ConsensusMsg::VoteReq(VoteRequest {
            vote: vote(3, 2),
            last_log_id: None,
        }),
        ConsensusMsg::VoteResp(VoteResponse {
            vote: vote(3, 2),
            vote_granted: true,
            last_log_id: Some(log_id(2, 1, 6)),
        }),
        ConsensusMsg::Failed,
    ] {
        roundtrip(&m);
    }
    // trailing byte, truncation, unknown kind, an entry count beyond the body
    let mut t = b.clone();
    t.push(0);
    assert_eq!(
        decode_msg(&t).err(),
        Some(PeerNetError::Body("trailing bytes"))
    );
    assert!(decode_msg(&b[..b.len() - 1]).is_err());
    assert_eq!(
        decode_msg(&[9]).err(),
        Some(PeerNetError::Body("message kind"))
    );
    let empty = encode_msg(&ConsensusMsg::AppendReq(AppendEntriesRequest {
        vote: vote(2, 1),
        prev_log_id: None,
        leader_commit: None,
        entries: vec![],
    }))
    .unwrap();
    let mut huge = empty.clone();
    let n = huge.len();
    huge[n - 4..].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(decode_msg(&huge).err(), Some(PeerNetError::Body("entries")));
}

/// Keys (INV-KMS-09): an admitted peer speaks only for itself. Deny a vote or append in another member's name and an
/// answer sent as a request; allow the peer's own.
#[test]
fn deny_a_request_in_another_members_name_allow_the_peers_own() {
    let append = |node| {
        ConsensusMsg::AppendReq(AppendEntriesRequest {
            vote: vote(2, node),
            prev_log_id: None,
            leader_commit: None,
            entries: vec![],
        })
    };
    let ask = |node| {
        ConsensusMsg::VoteReq(VoteRequest {
            vote: vote(3, node),
            last_log_id: None,
        })
    };
    assert_eq!(
        check_sender(1, &append(2)),
        Err(PeerNetError::Impersonation)
    );
    assert_eq!(check_sender(1, &ask(3)), Err(PeerNetError::Impersonation));
    assert_eq!(
        check_sender(1, &ConsensusMsg::AppendResp(AppendEntriesResponse::Success)),
        Err(PeerNetError::UnexpectedFrame(PeerFrameType::Consensus))
    );
    assert_eq!(check_sender(1, &append(1)), Ok(()));
    assert_eq!(check_sender(1, &ask(1)), Ok(()));
}

// ---- link handshake (unit) ----------------------------------------------------------------------------------------

/// Keys (INV-KMS-09): a session opens only when both ends pass the §3.13 checks. Deny a far end that fails one, in
/// either role (the refusing end closes and sends nothing more); deny an admitted member that is not the dialled
/// target; allow two honest members.
#[tokio::test]
async fn deny_a_far_end_that_fails_admission_either_way_allow_honest_members() {
    let ids = [1, 2, 3];
    // allow
    let (a, b) = peer_link();
    let (c1, c2) = (ctx(1, &ids), ctx(2, &ids));
    let r = tokio::spawn(async move { respond(b, &c2, &tls_about(1, false)).await });
    let i = initiate(a, &c1, &tls_about(2, false), 2).await.unwrap();
    assert_eq!(i.peer(), 2);
    assert_eq!(r.await.unwrap().unwrap().peer(), 1);

    // deny: the initiator refuses a responder whose hardening digest is not its record's
    let (a, b) = peer_link();
    let (c1, c3) = (ctx(1, &ids), ctx(3, &ids));
    let r = tokio::spawn(async move { respond(b, &c3, &tls_about(1, false)).await });
    assert_eq!(
        initiate(a, &c1, &tls_about(3, true), 3).await.err(),
        Some(PeerNetError::Refused(
            crate::consensus::peer::PeerAdmissionRefusal::HardeningMismatch
        ))
    );
    // the responder admitted member 1, but its session gets no frame: the initiator dropped the link
    let mut resp = r.await.unwrap().unwrap();
    assert_eq!(resp.recv().await.err(), Some(PeerNetError::LinkClosed));

    // deny: the responder refuses an initiator that fails a check, and sends nothing more
    let (a, b) = peer_link();
    let (c3, c1) = (ctx(3, &ids), ctx(1, &ids));
    let r = tokio::spawn(async move { respond(b, &c1, &tls_about(3, true)).await });
    let i = initiate(a, &c3, &tls_about(1, false), 1).await;
    assert_eq!(
        r.await.unwrap().err(),
        Some(PeerNetError::Refused(
            crate::consensus::peer::PeerAdmissionRefusal::HardeningMismatch
        ))
    );
    // the initiator admitted member 1 from its ack, but the next frame finds the link gone
    let mut i = i.unwrap();
    i.send(
        PeerFrameType::Consensus,
        &encode_msg(&ConsensusMsg::Failed).unwrap(),
    )
    .await
    .ok();
    assert_eq!(i.recv().await.err(), Some(PeerNetError::LinkClosed));

    // deny: an honest, admitted member that is not the target dialled
    let (a, b) = peer_link();
    let (c1, c2) = (ctx(1, &ids), ctx(2, &ids));
    tokio::spawn(async move { respond(b, &c2, &tls_about(1, false)).await });
    assert_eq!(
        initiate(a, &c1, &tls_about(2, false), 3).await.err(),
        Some(PeerNetError::WrongPeer)
    );
}

/// A far end (member 2) that answers each vote request with a vote echoing its term, the first answer late.
struct SlowVoter;

impl PeerDialer for SlowVoter {
    fn dial(&self, from: u64, _target: u64) -> Option<(PeerLinkEnd, PeerTlsFacts)> {
        let (a, b) = peer_link();
        tokio::spawn(async move {
            let ids = [1, 2, 3];
            let Ok(mut conn) = respond(b, &ctx(2, &ids), &tls_about(from, false)).await else {
                return;
            };
            let mut first = true;
            while let Ok((_, body)) = conn.recv().await {
                let ConsensusMsg::VoteReq(r) = decode_msg(&body).unwrap() else {
                    return;
                };
                if first {
                    first = false;
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
                let answer = ConsensusMsg::VoteResp(VoteResponse {
                    vote: r.vote,
                    vote_granted: true,
                    last_log_id: None,
                });
                if conn
                    .send(PeerFrameType::Consensus, &encode_msg(&answer).unwrap())
                    .await
                    .is_err()
                {
                    return;
                }
            }
        });
        Some((a, tls_about(2, false)))
    }
}

/// Review HIGH: a call openraft cancels between send and receive (its per-RPC deadline) must not leave its answer
/// for the next call on the same link: the next call gets its own answer, never the cancelled one's.
#[tokio::test]
async fn a_cancelled_call_never_leaves_its_answer_for_the_next_one() {
    let mut net = PeerNetwork {
        from: 1,
        target: 2,
        ctx: Arc::new(ctx(1, &[1, 2, 3])),
        dialer: Arc::new(SlowVoter),
        conn: None,
    };
    let ask = |term| {
        encode_msg(&ConsensusMsg::VoteReq(VoteRequest {
            vote: vote(term, 1),
            last_log_id: None,
        }))
        .unwrap()
    };
    let any = |_: &ConsensusMsg| true;
    let (first, second) = (ask(5), ask(6));
    let cancelled = tokio::time::timeout(Duration::from_millis(50), net.call(&first, any)).await;
    assert!(cancelled.is_err(), "the first call was not cancelled");
    // let the late answer to the cancelled call arrive on the old link
    tokio::time::sleep(Duration::from_millis(400)).await;
    match net.call(&second, any).await.unwrap() {
        ConsensusMsg::VoteResp(r) => assert_eq!(r.vote, vote(6, 1), "read a stale answer"),
        other => panic!("unexpected answer {other:?}"),
    }
    // a whole exchange keeps the session for the next call
    assert!(net.conn.is_some());
}

// ---- cluster over peer links (engine harness) -------------------------------------------------------------------

#[derive(Default)]
struct HubInner {
    members: BTreeMap<u64, (Raft<C>, Arc<PeerMemberContext>)>,
    /// Members whose admission evidence their peers refuse (hardening digest not the record's).
    bad: HashSet<u64>,
}

#[derive(Clone, Default)]
struct Hub(Arc<Mutex<HubInner>>);

impl PeerDialer for Hub {
    fn dial(&self, from: u64, target: u64) -> Option<(PeerLinkEnd, PeerTlsFacts)> {
        let g = self.0.lock().unwrap();
        let (raft, ctx) = g.members.get(&target).cloned()?;
        let about_from = tls_about(from, g.bad.contains(&from));
        let about_target = tls_about(target, g.bad.contains(&target));
        drop(g);
        let (a, b) = peer_link();
        tokio::spawn(async move {
            if let Ok(conn) = respond(b, &ctx, &about_from).await {
                let _ = serve(conn, raft).await;
            }
        });
        Some((a, about_target))
    }
}

struct PeerCluster {
    hub: Hub,
    ids: Vec<u64>,
    dirs: BTreeMap<u64, TempDir>,
    rafts: BTreeMap<u64, Raft<C>>,
    sms: BTreeMap<u64, RedbStateMachine>,
}

impl PeerCluster {
    fn new(ids: &[u64]) -> PeerCluster {
        PeerCluster {
            hub: Hub::default(),
            ids: ids.to_vec(),
            dirs: ids
                .iter()
                .map(|&i| (i, TempDir::new(&format!("peer-m{i}"))))
                .collect(),
            rafts: BTreeMap::new(),
            sms: BTreeMap::new(),
        }
    }

    async fn start(&mut self, id: u64, sealed: bool) {
        let dir = self.dirs[&id].path();
        let log = RedbLogStore::open(&dir.join("log.redb")).unwrap();
        let sm = RedbStateMachine::open(&dir.join("sm")).unwrap();
        let ctx = Arc::new(ctx(id, &self.ids));
        let net = PeerNetworkFactory::new(id, Arc::clone(&ctx), Arc::new(self.hub.clone()));
        let cfg = Arc::new(kms_config(sealed).unwrap());
        let raft = Raft::new(id, cfg, net, log, sm.clone()).await.unwrap();
        self.hub
            .0
            .lock()
            .unwrap()
            .members
            .insert(id, (raft.clone(), ctx));
        self.rafts.insert(id, raft);
        self.sms.insert(id, sm);
    }

    async fn stop(&mut self, id: u64) {
        self.hub.0.lock().unwrap().members.remove(&id);
        if let Some(r) = self.rafts.remove(&id) {
            r.shutdown().await.unwrap();
        }
    }

    async fn initialize(&self, id: u64) {
        let ids: BTreeSet<u64> = self.ids.iter().copied().collect();
        self.rafts[&id].initialize(ids).await.unwrap();
    }

    fn handles(&self, among: &[u64]) -> Vec<(u64, Raft<C>)> {
        among.iter().map(|i| (*i, self.rafts[i].clone())).collect()
    }

    fn engine(&self, id: u64) -> OpenraftEngine {
        OpenraftEngine::new(self.rafts[&id].clone())
    }

    /// Converged leader among `among`: all report the same leader, it is in state `Leader`, all applied its log.
    async fn leader(&self, among: &[u64]) -> u64 {
        wait_progress(
            &self.handles(among),
            "converged leader over peer links",
            |ms| {
                let l = ms.first()?.1.current_leader?;
                if !ms.iter().all(|(_, m)| m.current_leader == Some(l)) {
                    return None;
                }
                let lm = &ms.iter().find(|(i, _)| *i == l)?.1;
                if lm.state != ServerState::Leader {
                    return None;
                }
                let last = lm.last_log_index?;
                ms.iter()
                    .all(|(_, m)| m.last_applied.map(|a| a.index) >= Some(last))
                    .then_some(l)
            },
        )
        .await
    }

    async fn wait_applied(&self, id: u64, cmd: &[u8]) {
        let sm = self.sms[&id].clone();
        wait_progress(&self.handles(&[id]), "applied over peer links", |_| {
            sm.applied_commands()
                .unwrap()
                .values()
                .any(|c| c == cmd)
                .then_some(())
        })
        .await;
    }
}

/// OD-KMS-06 (a) and OD-KEY-10 over the peer protocol: a record proposed on the leader commits by quorum and is
/// applied on every member over admitted `nvkms-peer/1` sessions; a follower refuses a proposal with the leader's
/// ID (`KMS_NOT_LEADER` / `NOT_AUTHORITATIVE {leader_hint}` at the client wire).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn records_replicate_over_admitted_peer_sessions_and_a_follower_names_the_leader() {
    let mut c = PeerCluster::new(&[1, 2, 3]);
    for id in [1, 2, 3] {
        c.start(id, false).await;
    }
    c.initialize(1).await;
    let l = c.leader(&[1, 2, 3]).await;
    let mut idx = None;
    for _ in 0..100 {
        let l = c.leader(&[1, 2, 3]).await;
        match c.engine(l).propose(b"lease-record-1".to_vec()).await {
            Ok(i) => {
                idx = Some(i);
                break;
            }
            Err(EngineError::NotLeader(_)) => continue,
            Err(e) => panic!("proposal failed on leader {l}: {e}"),
        }
    }
    assert!(idx.expect("harness unhealthy (NoData): no stable leader") > 0);
    for id in [1, 2, 3] {
        c.wait_applied(id, b"lease-record-1").await;
    }
    let l2 = c.leader(&[1, 2, 3]).await;
    let follower = [1, 2, 3].into_iter().find(|&i| i != l2).unwrap();
    match c.engine(follower).propose(b"at-a-follower".to_vec()).await {
        Err(EngineError::NotLeader(Some(h))) => assert_ne!(h, follower),
        other => panic!("follower {follower} answered {other:?} (leader was {l}, then {l2})"),
    }
    for id in [1, 2, 3] {
        c.stop(id).await;
    }
}

/// Keys (INV-KMS-09): a member whose admission evidence fails a §3.13 check gets no `CONSENSUS` frame either way:
/// the leader never replicates to it and it never learns of a leader, while the two admitted members commit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deny_replication_to_a_member_failing_admission_allow_the_admitted_quorum() {
    let mut c = PeerCluster::new(&[1, 2, 3]);
    c.hub.0.lock().unwrap().bad.insert(3);
    for id in [1, 2, 3] {
        c.start(id, false).await;
    }
    c.initialize(1).await;
    // allow: 1 and 2 elect and commit over their admitted session
    let l = c.leader(&[1, 2]).await;
    c.engine(l)
        .propose(b"quorum-of-two".to_vec())
        .await
        .unwrap();
    for id in [1, 2] {
        c.wait_applied(id, b"quorum-of-two").await;
    }
    // deny: give member 3 several election timeouts; it receives nothing
    tokio::time::sleep(Duration::from_millis(5 * ELECTION_TIMEOUT_MAX_MS)).await;
    let m3 = c.rafts[&3].metrics().borrow().clone();
    assert_eq!(m3.current_leader, None, "member 3 heard from a leader");
    assert!(
        m3.last_log_index.is_none_or(|i| i == 0) && m3.last_applied.is_none(),
        "member 3 received entries: {:?} / {:?}",
        m3.last_log_index,
        m3.last_applied
    );
    let l = c.leader(&[1, 2]).await;
    let lm = c.rafts[&l].metrics().borrow().clone();
    let rep = lm.replication.expect("leader has replication metrics");
    let other = if l == 1 { 2 } else { 1 };
    assert!(rep.get(&other).cloned().flatten().is_some());
    assert_eq!(
        rep.get(&3).cloned().flatten(),
        None,
        "leader matched a log on member 3"
    );
    for id in [1, 2, 3] {
        c.stop(id).await;
    }
}

/// OD-KMS-16 (a) over the peer protocol: with the only unsealed member gone, sealed members never campaign; once
/// one is unsealed (campaign enabled) it leads and commits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sealed_members_over_peer_links_never_campaign_until_enabled() {
    let mut c = PeerCluster::new(&[1, 2, 3]);
    c.start(1, false).await;
    c.start(2, true).await;
    c.start(3, true).await;
    c.initialize(1).await;
    assert_eq!(c.leader(&[1, 2, 3]).await, 1);
    c.stop(1).await;
    let terms: Vec<u64> = [2, 3]
        .iter()
        .map(|i| c.rafts[i].metrics().borrow().current_term)
        .collect();
    tokio::time::sleep(Duration::from_millis(10 * ELECTION_TIMEOUT_MAX_MS + 500)).await;
    for (k, id) in [2u64, 3].iter().enumerate() {
        let m = c.rafts[id].metrics().borrow().clone();
        assert_eq!(
            m.state,
            ServerState::Follower,
            "sealed member {id} campaigned"
        );
        assert_eq!(
            m.current_term, terms[k],
            "sealed member {id} advanced its term"
        );
    }
    c.engine(2).set_campaign(true);
    wait_progress(&c.handles(&[2]), "unsealed member leads", |ms| {
        (ms[0].1.state == ServerState::Leader).then_some(())
    })
    .await;
    c.engine(2).propose(b"after-unseal".to_vec()).await.unwrap();
    for id in [2, 3] {
        c.stop(id).await;
    }
}
