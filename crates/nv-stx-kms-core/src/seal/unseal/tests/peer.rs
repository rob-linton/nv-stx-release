//! U1 peer unseal (SEAM-22 §3.13-§3.14, OD-KMS-05 (a); WP-D4-07 S5.7 slice 4; XO ruling of 18 November 2026). Keys,
//! so every refusal is paired with the allowed case. Engine-harness level: two members' stores in one process, never
//! quorum or HA evidence (INV-KMS-25).
//!
//! - ALLOW: member B (sealed, a copy of the authority's store) is unsealed by member A (unsealed under
//!   `peer_unseal = true`, holding ARR) over an admitted session of committed member 0x31: request, transfer, B's store
//!   opens at A's applied stamp, and the bytes B read are wiped.
//! - DENY at A: policy off, no ARR held, a request naming another member, another recovery generation.
//! - DENY at the session gate: an unadmitted peer, an approved pending join, an unsolicited transfer.
//! - DENY at B: a transfer that does not echo the nonce, a malformed one, another recovery generation, an ARR that fails
//!   B's own `arr_commitment`, a SEK that differs from the one B's escrow opens to.
//! - MEMORY: under `peer_unseal = false` ARR is gone before `open_store` returns (the 10 November guarantee); under
//!   `true` it is in exactly one place, its locked slot, until `HeldArr` drops.

use super::*;
use crate::consensus::peer::tests::{World, after_hello, member_31, mid};
use crate::consensus::peer::{PeerFrameType, PeerGateError, PeerSession};
use crate::seal::peer_unseal::{
    PeerUnsealError, PeerUnsealPolicy, TransferBody, UnsealRefused, UnsealRequest, answer_request,
    receive_transfer,
};
use crate::seal::unseal::{HeldArr, PeerArr, open_store_from_peer, open_store_keep_arr};

/// A copy of `g`'s store directory: the sealed member B's replicated state.
fn copy_store(g: &Genesis, tag: &str) -> TempDir {
    fn copy(from: &Path, to: &Path) {
        for e in std::fs::read_dir(from).unwrap() {
            let e = e.unwrap();
            let dest = to.join(e.file_name());
            if e.file_type().unwrap().is_dir() {
                std::fs::create_dir_all(&dest).unwrap();
                copy(&e.path(), &dest);
            } else {
                std::fs::copy(e.path(), dest).unwrap();
            }
        }
    }
    let d = TempDir::new(tag);
    copy(g.dir.path(), d.path());
    d
}

fn nonce() -> [u8; 32] {
    let mut n = [0u8; 32];
    SystemRandom::new().fill(&mut n).unwrap();
    n
}

/// Member 0x31's request for `g`'s recovery generation.
fn request(g: &Genesis) -> UnsealRequest {
    UnsealRequest {
        member_id: mid(0x31),
        recovery_generation_known: g.manifest.recovery_generation,
        sek_generation_known: 1,
        nonce: nonce(),
    }
}

/// The giver's end of a session on which committed member 0x31 was admitted and its `UNSEAL_REQUEST` received.
fn asked() -> PeerSession {
    let (mut sealed, mut giver) = after_hello();
    sealed.admit(&World::ok().facts()).unwrap();
    giver.admit(&World::ok().facts()).unwrap();
    sealed.send(PeerFrameType::UnsealRequest).unwrap();
    giver.receive(PeerFrameType::UnsealRequest).unwrap();
    giver
}

/// A unsealed with `peer_unseal = true`, and the transfer body it builds for `req` (as wire bytes).
fn a_transfer(g: &Genesis, req: &UnsealRequest) -> (UnsealedStore, HeldArr, Vec<u8>) {
    let (a, held) =
        open_store_keep_arr(g.dir.path(), &g.opts, &[g.pinned()], &g.manifest, &g.shares).unwrap();
    let body = answer_request(PeerUnsealPolicy::default(), &asked(), req, Some(&held)).unwrap();
    let wire = body.expose(<[u8]>::to_vec).unwrap();
    (a, held, wire)
}

/// `wire` read into a locked body, as the transport does ([`TransferBody::locked`], then [`TransferBody::fill`]).
fn locked(wire: &[u8]) -> TransferBody {
    let mut body = TransferBody::locked(wire.len()).unwrap();
    body.fill(|d| d.copy_from_slice(wire)).unwrap();
    body
}

/// [`receive_transfer`] on `wire` in a locked body; the body's slot is wiped afterwards, whatever the outcome.
fn receive_wiped(wire: &[u8], n: &[u8; 32]) -> Result<PeerArr, PeerUnsealError> {
    let body = locked(wire);
    let (arena, i) = body.arena_slot();
    let r = receive_transfer(body, n);
    assert!(
        arena.raw_slot(i).iter().all(|b| *b == 0),
        "the received bytes are wiped"
    );
    r
}

fn b_open(g: &Genesis, b: &TempDir, wire: Vec<u8>, n: &[u8; 32]) -> Result<UnsealedStore, String> {
    let t = receive_wiped(&wire, n).map_err(|e| format!("receive: {e:?}"))?;
    open_store_from_peer(b.path(), &g.opts, &[g.pinned()], &g.manifest, t, true)
        .map(|(s, held)| {
            assert!(held.is_some(), "peer_unseal = true keeps ARR on B too");
            s
        })
        .map_err(|e| format!("{e:?}"))
}

#[test]
fn u1_allow_a_committed_member_is_unsealed_by_an_admitted_peer() {
    let g = genesis("u1-allow");
    let b = copy_store(&g, "u1-allow-b");
    let c = copy_store(&g, "u1-allow-c");
    let req = request(&g);
    // the session: both ends admitted, 0x31 a committed member
    let (mut sealed, mut giver) = after_hello();
    sealed.admit(&World::ok().facts()).unwrap();
    let admitted = giver.admit(&World::ok().facts()).unwrap();
    assert!(!admitted.pending_join);
    sealed.send(PeerFrameType::UnsealRequest).unwrap();
    let wire_req = req.encode();
    giver.receive(PeerFrameType::UnsealRequest).unwrap();
    let got = UnsealRequest::decode(&wire_req).unwrap();
    assert_eq!(got, req);
    let (a, held) =
        open_store_keep_arr(g.dir.path(), &g.opts, &[g.pinned()], &g.manifest, &g.shares).unwrap();
    let body = answer_request(PeerUnsealPolicy::default(), &giver, &got, Some(&held)).unwrap();
    giver.send(PeerFrameType::UnsealTransfer).unwrap();
    let wire = body.expose(<[u8]>::to_vec).unwrap();
    sealed.receive(PeerFrameType::UnsealTransfer).unwrap();
    let t = receive_wiped(&wire, &req.nonce).unwrap();
    let (opened, held_b) =
        open_store_from_peer(b.path(), &g.opts, &[g.pinned()], &g.manifest, t, true).unwrap();
    assert_eq!(opened.applied, a.applied, "B opens at A's applied stamp");
    assert_eq!(
        held_b.map(|h| h.recovery_generation()),
        Some(g.manifest.recovery_generation)
    );
    // under peer_unseal = false a member unseals the same way and keeps no ARR
    let req2 = request(&g);
    let body = answer_request(PeerUnsealPolicy::default(), &asked(), &req2, Some(&held)).unwrap();
    let wire = body.expose(<[u8]>::to_vec).unwrap();
    let t = receive_wiped(&wire, &req2.nonce).unwrap();
    let (_, none) =
        open_store_from_peer(c.path(), &g.opts, &[g.pinned()], &g.manifest, t, false).unwrap();
    assert!(none.is_none());
}

#[test]
fn u1_deny_at_the_giver_policy_off_no_arr_other_member_other_generation() {
    let g = genesis("u1-giver");
    let req = request(&g);
    let (_a, held) =
        open_store_keep_arr(g.dir.path(), &g.opts, &[g.pinned()], &g.manifest, &g.shares).unwrap();
    let off = PeerUnsealPolicy { peer_unseal: false };
    assert!(matches!(
        answer_request(off, &asked(), &req, Some(&held)),
        Err(UnsealRefused::PolicyOff)
    ));
    assert!(matches!(
        answer_request(PeerUnsealPolicy::default(), &asked(), &req, None),
        Err(UnsealRefused::NoArr)
    ));
    // the session admitted 0x31; a request naming 0x32 on it is not 0x32's
    let for_another = UnsealRequest {
        member_id: mid(0x32),
        ..req
    };
    assert!(matches!(
        answer_request(
            PeerUnsealPolicy::default(),
            &asked(),
            &for_another,
            Some(&held)
        ),
        Err(UnsealRefused::OtherMember)
    ));
    let other_generation = UnsealRequest {
        recovery_generation_known: g.manifest.recovery_generation + 1,
        ..req
    };
    assert!(matches!(
        answer_request(
            PeerUnsealPolicy::default(),
            &asked(),
            &other_generation,
            Some(&held)
        ),
        Err(UnsealRefused::RecoveryGeneration)
    ));
    // allow: the same request from the peer itself
    assert!(answer_request(PeerUnsealPolicy::default(), &asked(), &req, Some(&held)).is_ok());
}

/// The XO's MAJOR on #3058 (review M1): who receives ARR comes only from the session, never from a member ID the
/// caller names. DENY: no transfer is built on a session whose peer was never admitted, was admitted as an approved
/// pending join, was admitted but sent no request, whose request was already answered, or that is closed. ALLOW: the
/// admitted committed member's outstanding request.
#[test]
fn u1_deny_an_answer_on_a_session_without_an_admitted_committed_request() {
    let g = genesis("u1-session");
    let req = request(&g);
    let (_a, held) =
        open_store_keep_arr(g.dir.path(), &g.opts, &[g.pinned()], &g.manifest, &g.shares).unwrap();
    let answer = |s: &PeerSession| {
        answer_request(PeerUnsealPolicy::default(), s, &req, Some(&held)).map(|_| ())
    };
    let refused = |s: &PeerSession, why: &str| {
        assert!(
            matches!(answer(s), Err(UnsealRefused::NotAdmitted)),
            "{why}: {:?}",
            answer(s)
        );
    };
    // never admitted (the hello exchange only)
    let (_, giver) = after_hello();
    refused(&giver, "unadmitted");
    // an approved pending join
    let mut join = World::ok();
    join.committed.retain(|m| m.member_id != mid(0x31));
    join.pending_joins.push(member_31());
    let (_, mut giver) = after_hello();
    giver.admit(&join.facts()).unwrap();
    refused(&giver, "pending join");
    // admitted and committed, but no request received
    let (_, mut giver) = after_hello();
    giver.admit(&World::ok().facts()).unwrap();
    refused(&giver, "no request");
    // the request was already answered once
    let mut giver = asked();
    giver.send(PeerFrameType::UnsealTransfer).unwrap();
    refused(&giver, "answered");
    // closed while the request was outstanding
    let mut giver = asked();
    giver.close();
    refused(&giver, "closed");
    // allow
    assert!(answer(&asked()).is_ok());
}

#[test]
fn u1_deny_at_the_gate_unadmitted_pending_join_unsolicited() {
    // an unadmitted peer: its request is refused before anything reads it
    let (_, mut giver) = after_hello();
    assert_eq!(
        giver.receive(PeerFrameType::UnsealRequest),
        Err(PeerGateError::NotAdmitted(PeerFrameType::UnsealRequest))
    );
    // an approved pending join, not in committed membership
    let mut join = World::ok();
    join.committed.retain(|m| m.member_id != mid(0x31));
    join.pending_joins.push(member_31());
    let (_, mut giver) = after_hello();
    assert!(giver.admit(&join.facts()).unwrap().pending_join);
    assert_eq!(
        giver.receive(PeerFrameType::UnsealRequest),
        Err(PeerGateError::NotCommitted(PeerFrameType::UnsealRequest))
    );
    // a transfer nobody asked for, both ways
    let (mut sealed, mut giver) = after_hello();
    sealed.admit(&World::ok().facts()).unwrap();
    giver.admit(&World::ok().facts()).unwrap();
    assert_eq!(
        giver.send(PeerFrameType::UnsealTransfer),
        Err(PeerGateError::UnsolicitedTransfer)
    );
    assert_eq!(
        sealed.receive(PeerFrameType::UnsealTransfer),
        Err(PeerGateError::UnsolicitedTransfer)
    );
    // allow: the committed member's own request, answered once
    let (mut sealed, mut giver) = after_hello();
    sealed.admit(&World::ok().facts()).unwrap();
    giver.admit(&World::ok().facts()).unwrap();
    sealed.send(PeerFrameType::UnsealRequest).unwrap();
    giver.receive(PeerFrameType::UnsealRequest).unwrap();
    giver.send(PeerFrameType::UnsealTransfer).unwrap();
    sealed.receive(PeerFrameType::UnsealTransfer).unwrap();
}

#[test]
fn u1_deny_at_the_receiver_nonce_malformed_generation_arr_sek() {
    let g = genesis("u1-recv");
    let b = copy_store(&g, "u1-recv-b");
    let req = request(&g);
    let (a, _held, wire) = a_transfer(&g, &req);
    // offsets in the body: arr 0..32, recovery_generation 32..40, count 40..42, first SEK's generation 42..46, key 46..
    let flip = |at: usize| {
        let mut w = wire.clone();
        w[at] ^= 1;
        w
    };
    // the nonce of another request
    // (receive_wiped asserts the body is wiped on refusal too)
    assert!(matches!(
        receive_wiped(&wire, &nonce()),
        Err(PeerUnsealError::NonceMismatch)
    ));
    // truncated
    assert!(matches!(
        receive_wiped(&wire[..wire.len() - 1], &req.nonce),
        Err(PeerUnsealError::Malformed(_))
    ));
    // a received body of no bytes or over the largest transfer has no locked slot at all
    assert!(matches!(
        TransferBody::locked(0),
        Err(PeerUnsealError::Malformed(_))
    ));
    assert!(matches!(
        TransferBody::locked(crate::seal::peer_unseal::UNSEAL_TRANSFER_MAX + 1),
        Err(PeerUnsealError::Malformed(_))
    ));
    // another recovery generation
    assert!(
        b_open(&g, &b, flip(39), &req.nonce)
            .unwrap_err()
            .contains("PeerGeneration")
    );
    // an ARR that fails B's own arr_commitment
    assert!(
        b_open(&g, &b, flip(0), &req.nonce)
            .unwrap_err()
            .contains("PeerArr")
    );
    // a SEK that differs from the one B's escrow opens to
    assert!(
        b_open(&g, &b, flip(46), &req.nonce)
            .unwrap_err()
            .contains("PeerSek")
    );
    // a SEK generation B's escrows do not hold
    assert!(
        b_open(&g, &b, flip(45), &req.nonce)
            .unwrap_err()
            .contains("PeerSek")
    );
    // allow: the honest transfer still opens B after every refusal
    let opened = b_open(&g, &b, wire, &req.nonce).unwrap();
    assert_eq!(opened.applied, a.applied);
}

#[test]
fn arr_is_dropped_under_peer_unseal_false_and_held_only_in_its_slot_under_true() {
    let mut arr_inv = Vec::new();
    // 2-of-3, so no share is ARR itself (under the development 1-of-1 split the one share is)
    let params = ShamirParams::production(2, 3).expect("HARNESS: 2-of-3");
    let g = genesis_hook("u1-mem", params, |_, _, arr| {
        arr_inv = arr.iter().map(|b| !b).collect();
    });
    assert!(
        scan(&arr_inv, &[]).hits.is_empty(),
        "HARNESS: ARR is nowhere before unseal"
    );
    // peer_unseal = false: ARR is gone before open_store returns (XO ruling of 10 November 2026)
    let opened = g.open().unwrap();
    assert!(
        scan(&arr_inv, &[]).hits.is_empty(),
        "ARR outlived open_store under peer_unseal = false"
    );
    drop(opened);
    // peer_unseal = true: in exactly one place, inside HeldArr's locked arena, until it drops
    let (opened, held) =
        open_store_keep_arr(g.dir.path(), &g.opts, &[g.pinned()], &g.manifest, &g.shares).unwrap();
    let (arena, _) = held.arena_slot();
    let (lo, hi) = arena.range();
    let hits = scan(&arr_inv, &[]).hits;
    assert_eq!(hits.len(), 1, "ARR held once: {hits:x?}");
    assert!(
        hits.iter().all(|h| (lo..hi).contains(h)),
        "ARR outside its slot [{lo:#x}, {hi:#x}): {hits:x?}"
    );
    drop(arena);
    drop(held);
    assert!(scan(&arr_inv, &[]).hits.is_empty(), "ARR outlived HeldArr");
    drop(opened);
}
