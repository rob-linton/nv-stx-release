//! The restart read's rules (SEAM-13 §3.3 item 8, r10/r11). Every DENY has its ALLOW in the same test.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

use super::{QuorumRead, Voter};
use crate::revocation::{
    FeedError, REASON_SUPERSEDED, RevocationEntry, RevocationFeed, RevocationView, Subject,
    sign_feed,
};

const TD: &str = "dev-0123456789abcdef";
const CL: [u8; 16] = [0xC1; 16];
const NOW: u64 = 10_000_000;
const STALE_MS: u64 = 120_000;
const SKEW_MS: u64 = 5_000;

struct Member(EcdsaKeyPair, [u8; 16]);

impl Member {
    fn new(id: u8) -> Self {
        Member(
            EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap(),
            [id; 16],
        )
    }
    fn voter(&self) -> Voter {
        Voter {
            member_id: self.1,
            public_key: self.0.public_key().as_ref().to_vec(),
        }
    }
    fn sign(&self, f: &RevocationFeed) -> Vec<u8> {
        sign_feed(f, |tbs| {
            self.0
                .sign(&SystemRandom::new(), tbs)
                .ok()
                .map(|s| s.as_ref().to_vec())
        })
        .unwrap()
    }
}

fn entry(id: u8) -> RevocationEntry {
    RevocationEntry {
        id: [id; 16],
        subject: Subject::Node {
            node_id: [id; 16],
            below_key_epoch: None,
        },
        reason: REASON_SUPERSEDED,
        effective_generation: 1,
        effective_from_ms: 1_000,
        issued_by: [0x4D; 16],
    }
}

fn snapshot(generation: u64, issued_at_ms: u64, entries: Vec<RevocationEntry>) -> RevocationFeed {
    RevocationFeed {
        cluster_id: CL,
        trust_domain: TD.to_owned(),
        generation,
        base_generation: 0,
        issued_at_ms,
        heartbeat: entries.is_empty(),
        entries,
        trust_bundle_generation: 1,
    }
}

fn read(members: &[&Member]) -> QuorumRead {
    QuorumRead::new(
        members.iter().map(|m| m.voter()).collect(),
        TD,
        CL,
        1,
        STALE_MS,
        SKEW_MS,
    )
    .unwrap()
}

/// ALLOW: one voter (the development case) completes on its one fresh answer, exactly as one snapshot did before.
#[test]
fn one_voter_completes_on_its_fresh_snapshot() {
    let a = Member::new(1);
    let mut q = read(&[&a]);
    assert_eq!(q.quorum(), 1);
    assert!(q.complete(NOW).is_none());
    q.offer(0, &a.sign(&snapshot(7, NOW - 10, vec![entry(9)])), NOW)
        .unwrap();
    let s = q.complete(NOW).expect("one of one is the quorum");
    assert_eq!((s.generation(), s.issued_at_ms()), (7, NOW - 10));
    let mut view = RevocationView::new(TD, CL);
    assert_eq!(view.install_quorum(&s).unwrap(), 7);
    assert!(view.is_fresh(NOW, STALE_MS));
    assert_eq!(view.entries().len(), 1);
}

/// DENY: below the quorum nothing installs: no generation, no freshness, though the answer's entries are enforced at
/// once. ALLOW: the second of three completes, with the union, the highest generation and the oldest date; a lagging
/// voter's snapshot without an entry does not drop it.
#[test]
fn below_quorum_nothing_installs_and_the_quorum_takes_the_union() {
    let (a, b, c) = (Member::new(1), Member::new(2), Member::new(3));
    let mut q = read(&[&a, &b, &c]);
    assert_eq!(q.quorum(), 2);
    let mut view = RevocationView::new(TD, CL);
    // the up-to-date voter holds entry 9 at generation 8
    let got = q
        .offer(0, &a.sign(&snapshot(8, NOW - 50, vec![entry(9)])), NOW)
        .unwrap();
    view.enforce(&got).unwrap();
    assert!(
        q.complete(NOW).is_none(),
        "one of three is below the quorum"
    );
    assert_eq!(view.generation(), None);
    assert!(!view.is_fresh(NOW, STALE_MS));
    assert_eq!(view.entries().len(), 1, "enforced on receipt");
    // the lagging voter answers without entry 9, at generation 7
    q.offer(1, &b.sign(&snapshot(7, NOW - 20, vec![entry(5)])), NOW)
        .unwrap();
    let s = q.complete(NOW).expect("two of three");
    assert_eq!((s.generation(), s.issued_at_ms()), (8, NOW - 50));
    let ids: Vec<u8> = s.entries().iter().map(|e| e.id[0]).collect();
    assert_eq!(
        ids,
        vec![9, 5],
        "the union keeps the up-to-date voter's entry"
    );
    view.install_quorum(&s).unwrap();
    assert!(view.is_fresh(NOW, STALE_MS));
}

/// DENY: an answer under another voter's key, or under a key no voter holds, is refused over this voter's session;
/// one voter answering twice counts once. ALLOW: the second distinct voter completes the read.
#[test]
fn another_voters_key_is_refused_and_one_voter_counts_once() {
    let (a, b, c) = (Member::new(1), Member::new(2), Member::new(3));
    let stranger = Member::new(4);
    let mut q = read(&[&a, &b, &c]);
    let by_b = b.sign(&snapshot(3, NOW - 5, vec![]));
    assert_eq!(q.offer(0, &by_b, NOW), Err(FeedError::UnknownSigner));
    assert_eq!(
        q.offer(0, &stranger.sign(&snapshot(3, NOW - 5, vec![])), NOW),
        Err(FeedError::UnknownSigner)
    );
    assert_eq!(q.answered(NOW), 0);
    q.offer(0, &a.sign(&snapshot(3, NOW - 5, vec![])), NOW)
        .unwrap();
    q.offer(0, &a.sign(&snapshot(4, NOW - 4, vec![])), NOW)
        .unwrap();
    assert_eq!(q.answered(NOW), 1, "a second answer replaces the first");
    assert!(q.complete(NOW).is_none());
    q.offer(1, &by_b, NOW).unwrap();
    assert!(q.complete(NOW).is_some());
}

/// DENY: a member or a key named twice is refused at construction (each counts once); no voter is refused.
#[test]
fn a_member_or_key_named_twice_is_refused() {
    let (a, b) = (Member::new(1), Member::new(2));
    let same_key = Voter {
        member_id: [0x77; 16],
        public_key: a.voter().public_key,
    };
    for voters in [
        vec![a.voter(), a.voter()],
        vec![a.voter(), same_key],
        vec![],
    ] {
        assert!(QuorumRead::new(voters, TD, CL, 1, STALE_MS, SKEW_MS).is_err());
    }
    assert!(QuorumRead::new(vec![a.voter(), b.voter()], TD, CL, 1, STALE_MS, SKEW_MS).is_ok());
}

/// DENY: a stale answer and a future-dated one do not count; an answer that ages out stops counting. ALLOW: fresh
/// answers inside both bounds count.
#[test]
fn a_stale_or_future_answer_does_not_count() {
    let (a, b) = (Member::new(1), Member::new(2));
    let mut q = read(&[&a, &b]);
    assert_eq!(q.quorum(), 2);
    assert_eq!(
        q.offer(0, &a.sign(&snapshot(2, NOW - STALE_MS - 1, vec![])), NOW),
        Err(FeedError::Stale)
    );
    assert_eq!(
        q.offer(0, &a.sign(&snapshot(2, NOW + SKEW_MS + 1, vec![])), NOW),
        Err(FeedError::FutureDated)
    );
    q.offer(0, &a.sign(&snapshot(2, NOW - STALE_MS, vec![])), NOW)
        .unwrap();
    q.offer(1, &b.sign(&snapshot(2, NOW + SKEW_MS, vec![])), NOW)
        .unwrap();
    assert!(q.complete(NOW).is_some());
    // a moment later the first answer is past the bound: one of two counts
    assert!(q.complete(NOW + 1).is_none());
}

/// DENY: an answer announcing a newer trust bundle keeps the read from completing (phase 1, fail closed), even with
/// every voter answering; a delta is no restart answer; another feed's snapshot is refused. ALLOW: the same answers at
/// the configured bundle generation complete.
#[test]
fn a_newer_bundle_announcement_fails_closed() {
    let (a, b) = (Member::new(1), Member::new(2));
    let mut q = read(&[&a, &b]);
    let mut newer = snapshot(2, NOW - 1, vec![]);
    newer.trust_bundle_generation = 2;
    q.offer(0, &a.sign(&newer), NOW).unwrap();
    q.offer(1, &b.sign(&snapshot(2, NOW - 1, vec![])), NOW)
        .unwrap();
    assert_eq!(q.announced(), Some(2));
    assert!(
        q.complete(NOW).is_none(),
        "fail closed until the bundle is known"
    );

    let mut q = read(&[&a, &b]);
    let mut delta = snapshot(3, NOW - 1, vec![]);
    delta.base_generation = 2;
    assert_eq!(
        q.offer(0, &a.sign(&delta), NOW),
        Err(FeedError::NotASnapshot)
    );
    let mut other = snapshot(3, NOW - 1, vec![]);
    other.cluster_id = [0xC2; 16];
    assert_eq!(
        q.offer(0, &a.sign(&other), NOW),
        Err(FeedError::TrustDomainMismatch)
    );
    q.offer(0, &a.sign(&snapshot(2, NOW - 1, vec![])), NOW)
        .unwrap();
    q.offer(1, &b.sign(&snapshot(2, NOW - 1, vec![])), NOW)
        .unwrap();
    assert!(q.complete(NOW).is_some());
}

/// DENY (pilot review HIGH of 1eb2a2a7f): a compromised voter that answers first with a decoy reusing a real
/// revocation's `id` (another subject) hides nothing: the honest entry is enforced on receipt, is in the union and is
/// installed, and a later delta carrying it is not skipped either. ALLOW: the read still completes.
#[test]
fn a_decoy_reusing_an_id_does_not_hide_the_real_revocation() {
    let (a, b, c) = (Member::new(1), Member::new(2), Member::new(3));
    let mut q = read(&[&a, &b, &c]);
    let honest = entry(9);
    let mut decoy = entry(9);
    decoy.subject = Subject::Node {
        node_id: [0xEE; 16],
        below_key_epoch: None,
    };
    let mut view = RevocationView::new(TD, CL);
    let got = q
        .offer(0, &a.sign(&snapshot(8, NOW - 5, vec![decoy.clone()])), NOW)
        .unwrap();
    view.enforce(&got).unwrap();
    let got = q
        .offer(1, &b.sign(&snapshot(8, NOW - 5, vec![honest.clone()])), NOW)
        .unwrap();
    view.enforce(&got).unwrap();
    assert!(view.entries().contains(&honest), "enforced on receipt");
    let s = q.complete(NOW).expect("two of three");
    assert!(s.entries().contains(&honest) && s.entries().contains(&decoy));
    view.install_quorum(&s).unwrap();
    assert!(view.entries().contains(&honest));

    // the running phase: a view that holds only the decoy still takes the honest entry from a delta
    let mut only_decoy = RevocationView::new(TD, CL);
    only_decoy
        .apply(&a.sign(&snapshot(8, NOW - 5, vec![decoy])), &[a.key()])
        .unwrap();
    let mut delta = snapshot(9, NOW - 4, vec![honest.clone()]);
    delta.base_generation = 8;
    only_decoy
        .apply(&b.sign(&delta), &[a.key(), b.key()])
        .unwrap();
    assert!(only_decoy.entries().contains(&honest));
}

impl Member {
    fn key(&self) -> crate::decision::MemberKey<'_> {
        crate::decision::MemberKey {
            member_id: self.1,
            public_key: self.0.public_key().as_ref(),
        }
    }
}
