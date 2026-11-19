//! S5.4 P1: verifier member admission and replacement on the replicated journal (SEAM-13 INV-ID-40, INV-ID-13; the
//! code halves of CT-ID-29 and CT-ID-30).
//!
//! The group cases run several members in this one process over the in-memory network of [`super::tests`]. **Engine
//! evidence only, never quorum, HA or multi-card evidence** (one host, one clock, one disk): multi-card admission and
//! the ceremony across cards are release-gate evidence (D24). A wait that does not converge within the harness cap
//! panics with "harness unhealthy (NoData)", never a result.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test module; SEAM-01 §3.11

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::member_approval::{
    MemberApproval, MemberApprovalError, VerifiedMemberApproval, sign_member_approval,
    verify_member_approval,
};
use openraft::network::{RPCOption, RaftNetwork as _};
use openraft::raft::{AppendEntriesRequest, VoteRequest};
use openraft::{ServerState, Vote};

use super::members::{
    MemberInfo, MemberRecord, REASON_REPLACED, RecordError, Refusal, Registry, check_admission,
};
use super::tests::{CAP, CL, Group, Net, POLL, Scratch, TD, entry};
use super::*;

const NOW: u64 = 5_000_000;

fn mid(n: u8) -> [u8; 16] {
    [n; 16]
}

fn key(n: u8) -> [u8; 32] {
    [0x80 | n; 32]
}

struct Admin {
    key: EcdsaKeyPair,
    rng: SystemRandom,
}

impl Admin {
    fn new() -> Admin {
        Admin {
            key: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap(),
            rng: SystemRandom::new(),
        }
    }

    fn public(&self) -> Vec<u8> {
        self.key.public_key().as_ref().to_vec()
    }

    fn sign(&self, a: &MemberApproval) -> Vec<u8> {
        sign_member_approval(a, |tbs| {
            self.key
                .sign(&self.rng, tbs)
                .ok()
                .map(|s| s.as_ref().to_vec())
        })
        .unwrap()
    }

    /// A verified approval of candidate `n` (member ID `[n; 16]`, raft node `n`, key `key(n)`) sponsored by `sponsor`.
    fn approve(&self, n: u8, sponsor: u8, replaces: Option<u8>) -> VerifiedMemberApproval {
        self.approve_with(approval(n, sponsor, replaces))
    }

    fn approve_with(&self, a: MemberApproval) -> VerifiedMemberApproval {
        verify_member_approval(&self.sign(&a), &self.public(), TD, CL, NOW).unwrap()
    }
}

fn approval(n: u8, sponsor: u8, replaces: Option<u8>) -> MemberApproval {
    MemberApproval {
        trust_domain: TD.to_owned(),
        cluster_id: CL,
        member_id: mid(n),
        member_key_spki_sha256: key(n),
        raft_node: u64::from(n),
        sponsor_member_id: mid(sponsor),
        replaces: replaces.map(mid),
        issued_at_ms: NOW - 1_000,
        not_after_ms: NOW + 60_000,
    }
}

fn refused(r: Result<Admitted, MemberError>) -> Refusal {
    match r {
        Err(MemberError::Refused(x)) => x,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

// -------------------------------------------------------------------------------------------------------------
// (a) golden record bytes: the expected values were computed from the layout in members.rs's module docs with an
// independent SHA-256 (Python hashlib), never from this codec

const FOUNDED_HEX: &str = "564a4d310101111111111111111111111111111111110000000000000001a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1b178335d30a6bbd51f08d06812a780f9";
const ADMITTED_HEX: &str = "564a4d310102222222222222222222222222222222220000000000000002a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a211111111111111111111111111111111d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d22a09b81ed53241fcd7c215bccbe7afd1";
const REMOVED_HEX: &str =
    "564a4d31010333333333333333333333333333333333016fc1370abeb22438d8eae19a2dd8f343";

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Golden: each member record kind encodes to its pinned bytes and decodes back. DENY: a truncated record, trailing
/// bytes, an unknown kind, version or reason, a flipped check byte and another magic are refused, never guessed.
#[test]
fn s54_p1_member_records_match_their_golden_bytes_and_refuse_malformed_ones() {
    let founded = MemberRecord::Founded {
        member_id: [0x11; 16],
        raft_node: 1,
        key: [0xA1; 32],
    };
    let admitted = MemberRecord::Admitted {
        member_id: [0x22; 16],
        raft_node: 2,
        key: [0xA2; 32],
        sponsor: [0x11; 16],
        approval: [0xD2; 32],
    };
    let removed = MemberRecord::Removed {
        member_id: [0x33; 16],
        reason: REASON_REPLACED,
    };
    for (rec, hex) in [
        (founded, FOUNDED_HEX),
        (admitted, ADMITTED_HEX),
        (removed, REMOVED_HEX),
    ] {
        let want = unhex(hex);
        assert_eq!(rec.encode(), want, "{rec:?}");
        assert_eq!(MemberRecord::decode(&want), Ok(rec));
        assert!(members::is_member_record(&want));
        // DENY: truncated, trailing bytes
        assert_eq!(
            MemberRecord::decode(&want[..want.len() - 1]),
            Err(RecordError::Length)
        );
        let mut long = want.clone();
        long.push(0);
        assert_eq!(MemberRecord::decode(&long), Err(RecordError::Length));
        // DENY: a flipped check byte
        let mut bad = want.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(MemberRecord::decode(&bad), Err(RecordError::BadCheck));
    }
    let want = unhex(ADMITTED_HEX);
    // DENY: an unknown kind or version
    let mut kind = want.clone();
    kind[5] = 9;
    assert_eq!(
        MemberRecord::decode(&kind),
        Err(RecordError::UnknownKind(9))
    );
    let mut version = want.clone();
    version[4] = 2;
    assert_eq!(
        MemberRecord::decode(&version),
        Err(RecordError::UnknownVersion(2))
    );
    // DENY: an unknown removal reason (a well-formed frame with a valid check)
    let mut reason = unhex(REMOVED_HEX)[..6 + 17].to_vec();
    reason[6 + 16] = 7;
    let c = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &reason);
    reason.extend_from_slice(&c.as_ref()[..16]);
    assert_eq!(
        MemberRecord::decode(&reason),
        Err(RecordError::UnknownReason(7))
    );
    // DENY: another magic (the codec's own, VJR1) is not a member record
    let mut magic = want.clone();
    magic[2] = b'R';
    assert!(!members::is_member_record(&magic));
    assert_eq!(MemberRecord::decode(&magic), Err(RecordError::BadMagic));
}

// -------------------------------------------------------------------------------------------------------------
// (b) the pure rule (members::check_admission), one DENY per rule, each with its §6.1 code

/// A registry of voter 1 (founded), member 2 admitted by 1 and promoted, member 3 admitted but not a voter, and member
/// 4 removed; the voters are 1 and 2.
fn registry() -> (Registry, BTreeSet<u64>) {
    let mut reg = Registry::default();
    let voters = BTreeSet::from([1]);
    reg.apply(
        &MemberRecord::Founded {
            member_id: mid(1),
            raft_node: 1,
            key: key(1),
        },
        Some(&voters),
    )
    .unwrap();
    for (n, approval) in [(2, [2; 32]), (3, [3; 32]), (4, [4; 32])] {
        reg.apply(
            &MemberRecord::Admitted {
                member_id: mid(n),
                raft_node: u64::from(n),
                key: key(n),
                sponsor: mid(1),
                approval,
            },
            Some(&voters),
        )
        .unwrap();
    }
    reg.apply(
        &MemberRecord::Removed {
            member_id: mid(4),
            reason: REASON_REPLACED,
        },
        None,
    )
    .unwrap();
    (reg, BTreeSet::from([1, 2]))
}

fn check(a: &MemberApproval, digest: [u8; 32]) -> Result<(), Refusal> {
    let (reg, voters) = registry();
    check_admission(a, &digest, &reg, &voters)
}

/// ALLOW: a new candidate sponsored by a voter (the founder, and member 2, itself admitted and promoted) passes.
#[test]
fn s54_p1_allow_a_new_candidate_sponsored_by_a_voter() {
    assert_eq!(check(&approval(5, 1, None), [9; 32]), Ok(()));
    assert_eq!(check(&approval(5, 2, None), [9; 32]), Ok(()));
    assert_eq!(check(&approval(5, 1, Some(2)), [9; 32]), Ok(()));
}

/// DENY (INV-ID-40, CT-ID-30's unit half): a sponsor that is a member but not a voter (member 3, newly admitted),
/// removed (4) or unknown (9) sponsors nobody, so two new members cannot admit each other: `ID_ROLE_MISMATCH`.
#[test]
fn s54_p1_deny_a_sponsor_that_is_a_learner_or_newly_admitted() {
    for sponsor in [3, 4, 9] {
        let r = check(&approval(5, sponsor, None), [9; 32]).unwrap_err();
        assert_eq!(r, Refusal::SponsorNotVoter, "sponsor {sponsor}");
        assert_eq!(r.code(), IdCode::RoleMismatch);
    }
    // the rule is the applied voters', not the registry's: the same sponsor 2 without its voter step is refused
    let (reg, _) = registry();
    let r = check_admission(&approval(5, 2, None), &[9; 32], &reg, &BTreeSet::from([1]));
    assert_eq!(r, Err(Refusal::SponsorNotVoter));
}

/// DENY: a candidate equal to its sponsor: `ID_SELF_APPROVAL_FORBIDDEN`.
#[test]
fn s54_p1_deny_a_candidate_equal_to_its_sponsor() {
    let r = check(&approval(1, 1, None), [9; 32]).unwrap_err();
    assert_eq!(r, Refusal::SelfSponsored);
    assert_eq!(r.code(), IdCode::SelfApprovalForbidden);
}

/// DENY (CT-ID-29's code half): a removed member's ID or raft node is never admitted again: `ID_ADMISSION_REVOKED`;
/// a current member's ID or node is `ID_DEVICE_ASSOCIATION_MISMATCH`.
#[test]
fn s54_p1_deny_a_removed_member_id_or_node() {
    let fresh_key = MemberApproval {
        member_key_spki_sha256: [0x55; 32],
        ..approval(4, 1, None)
    };
    let r = check(&fresh_key, [9; 32]).unwrap_err();
    assert_eq!(r, Refusal::RemovedMember);
    assert_eq!(r.code(), IdCode::AdmissionRevoked);
    let old_node = MemberApproval {
        raft_node: 4,
        ..approval(5, 1, None)
    };
    assert_eq!(check(&old_node, [9; 32]), Err(Refusal::RemovedMember));
    for current in [
        approval(3, 1, None),
        MemberApproval {
            raft_node: 2,
            ..approval(5, 1, None)
        },
    ] {
        let r = check(&current, [9; 32]).unwrap_err();
        assert_eq!(r, Refusal::AlreadyMember);
        assert_eq!(r.code(), IdCode::DeviceAssociationMismatch);
    }
}

/// DENY: a candidate key equal to a current member's (`ID_DEVICE_ASSOCIATION_MISMATCH`) or a removed member's
/// (`ID_ADMISSION_REVOKED`, the old fingerprint is rejected).
#[test]
fn s54_p1_deny_a_candidate_key_of_an_existing_or_removed_member() {
    for (k, want, code) in [
        (key(2), Refusal::KeyInUse, IdCode::DeviceAssociationMismatch),
        (key(4), Refusal::KeyRemoved, IdCode::AdmissionRevoked),
    ] {
        let a = MemberApproval {
            member_key_spki_sha256: k,
            ..approval(5, 1, None)
        };
        let r = check(&a, [9; 32]).unwrap_err();
        assert_eq!((r, r.code()), (want, code));
    }
}

/// DENY: one approval is applied once (`ID_EVIDENCE_REPLAY`), and a replacement must name a current member other than
/// the candidate (`ID_ADMISSION_MISSING`). Founding: only into an empty registry whose voters are the founder alone;
/// removal: never the last member.
#[test]
fn s54_p1_deny_a_reused_approval_a_bad_replacement_and_bad_founding_or_removal() {
    let r = check(&approval(5, 1, None), [2; 32]).unwrap_err();
    assert_eq!(
        (r, r.code()),
        (Refusal::ApprovalReused, IdCode::EvidenceReplay)
    );
    for old in [4, 9, 5] {
        let r = check(&approval(5, 1, Some(old)), [9; 32]).unwrap_err();
        assert_eq!(
            (r, r.code()),
            (Refusal::NotAMember, IdCode::AdmissionMissing),
            "{old}"
        );
    }
    let (mut reg, voters) = registry();
    let found = MemberRecord::Founded {
        member_id: mid(7),
        raft_node: 7,
        key: key(7),
    };
    assert_eq!(reg.apply(&found, Some(&voters)), Err(Refusal::NotFounding));
    let mut empty = Registry::default();
    assert_eq!(
        empty.apply(&found, Some(&BTreeSet::from([1, 7]))),
        Err(Refusal::NotFounding),
        "a founder that is not the only voter"
    );
    assert_eq!(empty.apply(&found, Some(&BTreeSet::from([7]))), Ok(()));
    let remove = |n| MemberRecord::Removed {
        member_id: mid(n),
        reason: REASON_REPLACED,
    };
    assert_eq!(empty.apply(&remove(7), None), Err(Refusal::LastMember));
    assert_eq!(reg.apply(&remove(4), None), Err(Refusal::NotAMember));
    assert_eq!(
        reg.current.get(&mid(1)),
        Some(&MemberInfo {
            raft_node: 1,
            key: key(1)
        })
    );
}

/// DENY: no administrator approval verifies: garbage, an approval signed by another key (a member key, say), and one
/// for another trust domain or cluster or outside its window. Each is refused before the journal sees anything, with
/// `ID_POLICY_UNAUTHORIZED`, `ID_TRUST_DOMAIN_MISMATCH` or `ID_ADMISSION_EXPIRED`.
#[test]
fn s54_p1_deny_no_approval_a_bad_signature_another_domain_or_cluster_or_expired() {
    let admin = Admin::new();
    let other = Admin::new();
    let pk = admin.public();
    let verify =
        |b: &[u8], td: &str, cl: [u8; 16], now: u64| verify_member_approval(b, &pk, td, cl, now);
    let good = admin.sign(&approval(5, 1, None));
    assert!(verify(&good, TD, CL, NOW).is_ok(), "control");
    for (what, bytes) in [
        ("no approval", Vec::new()),
        ("garbage", b"not an approval".to_vec()),
        ("another key", other.sign(&approval(5, 1, None))),
    ] {
        let e = verify(&bytes, TD, CL, NOW).unwrap_err();
        assert_eq!(e.code(), IdCode::PolicyUnauthorized, "{what}: {e:?}");
    }
    let e = verify(&good, "dev-other", CL, NOW).unwrap_err();
    assert_eq!(e, MemberApprovalError::TrustDomainMismatch);
    assert_eq!(e.code(), IdCode::TrustDomainMismatch);
    let e = verify(&good, TD, [0xC2; 16], NOW).unwrap_err();
    assert_eq!(e.code(), IdCode::TrustDomainMismatch);
    let e = verify(&good, TD, CL, NOW + 60_000).unwrap_err();
    assert_eq!(e, MemberApprovalError::Expired);
    assert_eq!(e.code(), IdCode::AdmissionExpired);
}

// -------------------------------------------------------------------------------------------------------------
// (c) one member (development): the admission commits, the voter step stays pending; the rule holds at apply

/// ALLOW: the founder admits member 2 with an approval: `MemberAdmitted` commits and the voter step stays pending (no
/// peer transport); the registry survives a restart and the founder is still the journal's member. DENY: a journal
/// opened by another member key (a copied journal inherits no trust); member 2, admitted but not a voter, sponsors
/// nobody, through the flow and at apply (CT-ID-30's unit half), and a candidate sponsored by a non-member neither.
#[test]
fn s54_p1_one_member_admission_stays_pending_and_new_members_cannot_admit_each_other() {
    let s = Scratch::new("p1-single");
    let d = s.member(1);
    let admin = Admin::new();
    let (j, _) = ReplicatedJournal::open(&d, TD, CL).unwrap();
    let c = j.members().unwrap();
    c.found(mid(1), key(1)).unwrap();
    c.found(mid(1), key(1)).unwrap();
    assert_eq!(
        c.found(mid(9), key(9)),
        Err(MemberError::Refused(Refusal::NotAMember)),
        "another member key over this journal"
    );
    assert_eq!(c.admit(&admin.approve(2, 1, None)), Ok(Admitted::Pending));
    let reg = c.registry();
    assert!(reg.current.contains_key(&mid(2)));
    assert_eq!(c.voters().unwrap(), BTreeSet::from([1]));
    // DENY: the newly admitted member sponsors nobody, through the flow (the single-member gate lifted, so the rule
    // behind it is reached; with the gate on, the gate refuses first: s54_p1_the_single_member_gate_*)
    let lifted = c.clone().with_multi_member_gate_lifted();
    let r = refused(lifted.admit(&admin.approve(3, 2, None)));
    assert_eq!(
        (r, r.code()),
        (Refusal::SponsorNotVoter, IdCode::RoleMismatch)
    );
    // DENY: nor a candidate sponsored by one that is not a member at all (3 admitting 2', 2' admitting 3)
    let r = refused(lifted.admit(&admin.approve(5, 3, None)));
    assert_eq!(r, Refusal::SponsorNotVoter);
    drop(lifted);
    // DENY: the same rule at apply, on every member alike: a raw admission record naming sponsor 2 is refused
    assert_eq!(
        c.propose(MemberRecord::Admitted {
            member_id: mid(3),
            raft_node: 3,
            key: key(3),
            sponsor: mid(2),
            approval: [7; 32],
        }),
        Err(MemberError::Refused(Refusal::SponsorNotVoter))
    );
    assert_eq!(c.registry(), reg, "nothing applied");
    // the feed is untouched by member records, and keeps working
    j.append(&entry(1)).unwrap();
    assert_eq!(j.committed().unwrap(), vec![entry(1)]);
    // the handle shares the state machine's database: released before the close waits for it
    drop(c);
    j.close().unwrap();
    // restart: the registry is rebuilt from the records; the founder is still the member; another key is refused
    let (j, got) = ReplicatedJournal::open(&d, TD, CL).unwrap();
    assert_eq!(got, vec![entry(1)]);
    let c = j.members().unwrap();
    assert_eq!(c.registry(), reg);
    c.found(mid(1), key(1)).unwrap();
    assert!(c.found(mid(9), key(9)).is_err());
    // the approval applied before resumes: still pending
    assert_eq!(c.admit(&admin.approve(2, 1, None)), Ok(Admitted::Pending));
    drop(c);
    j.close().unwrap();
}

fn last_index(c: &MemberControl) -> Option<u64> {
    c.raft.metrics().borrow().last_log_index
}

/// The single-member gate (XO ruling on #3143), on by default in a handle built the production way
/// (`ReplicatedJournal::open`, no peer transport). ALLOW: founding, and the one-member admission of member 2 (commit,
/// voter step pending). DENY: with member 2 in the registry, the next admission (sponsored by the founder, a voter, so
/// every journal rule holds) is refused with `MultiMemberNeedsVerifiedRecord` (`ID_POLICY_UNAUTHORIZED`) and nothing is
/// committed: the registry and the log index are unchanged.
#[test]
fn s54_p1_the_single_member_gate_is_on_by_default_and_refuses_a_second_admission() {
    let s = Scratch::new("p1-gate");
    let admin = Admin::new();
    let (j, _) = ReplicatedJournal::open(&s.member(1), TD, CL).unwrap();
    let c = j.members().unwrap();
    c.found(mid(1), key(1)).unwrap();
    assert_eq!(c.admit(&admin.approve(2, 1, None)), Ok(Admitted::Pending));
    let (reg, index) = (c.registry(), last_index(&c));
    let r = refused(c.admit(&admin.approve(3, 1, None)));
    assert_eq!(
        (r, r.code()),
        (
            Refusal::MultiMemberNeedsVerifiedRecord,
            IdCode::PolicyUnauthorized
        )
    );
    assert_eq!(c.registry(), reg, "nothing applied");
    assert_eq!(last_index(&c), index, "nothing proposed");
    // the rule it guards holds behind it: lifted (test only), the same approval is admitted
    let lifted = c.clone().with_multi_member_gate_lifted();
    assert_eq!(
        lifted.admit(&admin.approve(3, 1, None)),
        Ok(Admitted::Pending)
    );
    drop((c, lifted));
    j.close().unwrap();
}

/// The single-member gate with a peer transport. DENY: in a group whose members talk over the network (the founder
/// alone in the registry, a second member started), an admission is refused with `MultiMemberNeedsVerifiedRecord` and
/// nothing is committed: no member record, the log index unchanged, the candidate not a learner. ALLOW (control): the
/// same approval through the test-only lifted handle is admitted to a voter.
#[test]
fn s54_p1_the_single_member_gate_refuses_admission_with_a_peer_transport() {
    let g = founded(&[1, 2]);
    let admin = Admin::new();
    let c = g.journal(1, APPEND_TIMEOUT).members().unwrap();
    let (reg, index) = (c.registry(), last_index(&c));
    let r = refused(c.admit(&admin.approve(2, 1, None)));
    assert_eq!(
        (r, r.code()),
        (
            Refusal::MultiMemberNeedsVerifiedRecord,
            IdCode::PolicyUnauthorized
        )
    );
    assert_eq!(c.registry(), reg, "nothing applied");
    assert_eq!(last_index(&c), index, "nothing proposed");
    assert_eq!(
        c.sm.nodes().unwrap(),
        BTreeSet::from([1]),
        "no learner added"
    );
    assert_eq!(
        control(&g, 1).admit(&admin.approve(2, 1, None)),
        Ok(Admitted::Voter)
    );
}

// -------------------------------------------------------------------------------------------------------------
// (d) several members in one process (engine evidence only; the single-member gate lifted, test only)

/// Members `ids` started; the first initialized alone and founding the registry.
fn founded(ids: &[u64]) -> Group {
    let g = Group::started(ids);
    let first = g.members[&ids[0]].raft.clone();
    g.rt.block_on(first.initialize(BTreeSet::from([ids[0]])))
        .unwrap();
    leader_among(&g, &ids[..1]);
    control(&g, ids[0]).found(mid(1), key(1)).unwrap();
    g
}

/// Member `id`'s handle with the single-member gate lifted (test only), so the multi-member flow is exercised.
fn control(g: &Group, id: u64) -> MemberControl {
    g.journal(id, APPEND_TIMEOUT)
        .members()
        .unwrap()
        .with_multi_member_gate_lifted()
}

/// The leader the members `ids` agree on, once each has applied its log.
fn leader_among(g: &Group, ids: &[u64]) -> u64 {
    g.wait("a converged leader among the voters", |ms| {
        let ms: Vec<_> = ms.iter().filter(|(i, _)| ids.contains(i)).collect();
        let l = ms.first()?.1.current_leader?;
        let lm = &ms.iter().find(|(i, _)| *i == l)?.1;
        if lm.state != ServerState::Leader || !ms.iter().all(|(_, m)| m.current_leader == Some(l)) {
            return None;
        }
        let last = lm.last_log_index?;
        ms.iter()
            .all(|(_, m)| m.last_applied.map(|a| a.index) >= Some(last))
            .then_some(l)
    })
}

fn wait_registry(g: &Group, ids: &[u64], want: &Registry) {
    let start = Instant::now();
    while !ids.iter().all(|i| g.members[i].sm.registry() == *want) {
        assert!(
            start.elapsed() < CAP,
            "harness unhealthy (NoData): the registry did not converge"
        );
        std::thread::sleep(POLL);
    }
}

/// ALLOW: member 2 is admitted by the founder plus an approval, member 3 by member 2 (an admitted voter) plus an
/// approval; each becomes a voter, every member holds the same registry, and an entry appended through the leader is
/// applied on all three. Applying an approval again changes nothing.
#[test]
fn s54_p1_a_third_member_admitted_by_an_admitted_voter_becomes_a_voter_and_replicates() {
    let g = founded(&[1, 2, 3]);
    let admin = Admin::new();
    let c = control(&g, 1);
    assert_eq!(c.admit(&admin.approve(2, 1, None)), Ok(Admitted::Voter));
    let a3 = admin.approve(3, 2, None);
    let l = leader_among(&g, &[1, 2]);
    assert_eq!(control(&g, l).admit(&a3), Ok(Admitted::Voter));
    let l = leader_among(&g, &[1, 2, 3]);
    assert_eq!(control(&g, l).voters().unwrap(), BTreeSet::from([1, 2, 3]));
    let reg = control(&g, l).registry();
    assert_eq!(
        reg.current.keys().copied().collect::<Vec<_>>(),
        vec![mid(1), mid(2), mid(3)]
    );
    wait_registry(&g, &[1, 2, 3], &reg);
    g.journal(l, APPEND_TIMEOUT).append(&entry(1)).unwrap();
    for id in [1, 2, 3] {
        g.wait_applied(id, &[entry(1)]);
    }
    // the same approval again: already a voter, nothing new
    assert_eq!(control(&g, l).admit(&a3), Ok(Admitted::Voter));
    assert_eq!(control(&g, l).registry(), reg);
}

fn vote_from(g: &Group, from: u64, to: u64) -> bool {
    let mut n = Net {
        from,
        to,
        router: g.router.clone(),
    };
    // a stale term: a current member's request is answered (and changes nothing), a removed member's is refused
    let req = VoteRequest::new(Vote::new(0, from), None);
    g.rt.block_on(n.vote(req, RPCOption::new(Duration::from_secs(1))))
        .is_ok()
}

fn append_from(g: &Group, from: u64, to: u64) -> bool {
    let mut n = Net {
        from,
        to,
        router: g.router.clone(),
    };
    let req = AppendEntriesRequest::<VerifierRaft> {
        vote: Vote::new_committed(0, from),
        prev_log_id: None,
        entries: Vec::new(),
        leader_commit: None,
    };
    g.rt.block_on(n.append_entries(req, RPCOption::new(Duration::from_secs(1))))
        .is_ok()
}

/// Replacement (CT-ID-29's code half). ALLOW: member 4 (a new member ID, node and key) replaces member 3 under an
/// approval naming it: 4 becomes a voter, `MemberRemoved(3)` commits and 3 leaves the membership; the group keeps
/// committing without it. DENY: the old member, returning, has its votes and appends refused by every current member
/// (a current member's same request is answered), and is never admitted again under its ID, its node or its key.
#[test]
fn s54_p1_a_replacement_removes_the_old_member_and_refuses_its_rpcs_and_its_return() {
    let mut g = founded(&[1, 2, 3, 4]);
    let admin = Admin::new();
    let c = control(&g, 1);
    assert_eq!(c.admit(&admin.approve(2, 1, None)), Ok(Admitted::Voter));
    assert_eq!(c.admit(&admin.approve(3, 1, None)), Ok(Admitted::Voter));
    let l = leader_among(&g, &[1, 2, 3]);
    assert_eq!(
        control(&g, l).admit(&admin.approve(4, 1, Some(3))),
        Ok(Admitted::Voter)
    );
    let l = leader_among(&g, &[1, 2, 4]);
    let c = control(&g, l);
    assert_eq!(c.voters().unwrap(), BTreeSet::from([1, 2, 4]));
    let reg = c.registry();
    assert!(reg.removed.contains_key(&mid(3)) && !reg.current.contains_key(&mid(3)));
    wait_registry(&g, &[1, 2, 4], &reg);
    // the old member returns: every current member refuses its votes and appends
    g.stop(3);
    for to in [1, 2, 4] {
        assert!(!vote_from(&g, 3, to), "vote 3 -> {to}");
        assert!(!append_from(&g, 3, to), "append 3 -> {to}");
        // ALLOW (control): the same requests from a current member are answered
        assert!(vote_from(&g, 2, to), "vote 2 -> {to}");
    }
    assert!(append_from(&g, 2, 4), "append 2 -> 4");
    // DENY: never again under its ID (with a fresh node and key), its node or its key
    let l = leader_among(&g, &[1, 2, 4]);
    let c = control(&g, l);
    for (what, a, want) in [
        (
            "its ID",
            MemberApproval {
                raft_node: 5,
                member_key_spki_sha256: key(5),
                ..approval(3, 1, None)
            },
            Refusal::RemovedMember,
        ),
        (
            "its node",
            MemberApproval {
                raft_node: 3,
                ..approval(5, 1, None)
            },
            Refusal::RemovedMember,
        ),
        (
            "its key",
            MemberApproval {
                member_key_spki_sha256: key(3),
                ..approval(5, 1, None)
            },
            Refusal::KeyRemoved,
        ),
    ] {
        let r = refused(c.admit(&admin.approve_with(a)));
        assert_eq!(r, want, "{what}");
        assert_eq!(r.code(), IdCode::AdmissionRevoked, "{what}");
    }
    assert_eq!(c.registry(), reg, "nothing applied");
    // PRESERVE: the group commits without the old member
    g.journal(l, APPEND_TIMEOUT).append(&entry(2)).unwrap();
    for id in [1, 2, 4] {
        g.wait_applied(id, &[entry(2)]);
    }
}
