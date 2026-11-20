//! S5.4 P1 and P3: verifier member admission, the bootstrap ceremony and replacement on the replicated journal (SEAM-13
//! INV-ID-40, INV-ID-41, INV-ID-13; the code halves of CT-ID-29 and CT-ID-30).
//!
//! The group cases run several members in this one process over the in-memory network of [`super::tests`]. **Engine
//! evidence only, never quorum, HA or multi-card evidence** (one host, one clock, one disk): multi-card admission and
//! the ceremony across cards are release-gate evidence (D24). A wait that does not converge within the harness cap
//! panics with "harness unhealthy (NoData)", never a result. Every root and administrator key is generated in the test
//! and never leaves it.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test module; SEAM-01 §3.11

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use nv_stx_identity::cert::bed_pki::BedRoot;
use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::member_approval::{
    MemberApproval, MemberApprovalError, VerifiedMemberApproval, sign_member_approval,
    verify_member_approval,
};
use nv_stx_identity::verifier_bootstrap::{
    VerifiedVerifierBootstrap, VerifierBootstrap, sign_verifier_bootstrap,
    verify_verifier_bootstrap_record,
};
use openraft::network::{RPCOption, RaftNetwork as _};
use openraft::raft::{AppendEntriesRequest, VoteRequest};
use openraft::{ServerState, Vote};

use super::members::{
    MemberInfo, MemberRecord, Membership, REASON_REPLACED, RecordError, Refusal, Registry, Scope,
    check_admission,
};
use super::tests::{CAP, CL, Group, Net, POLL, Scratch, TD, entry};
use super::*;

const NOW: u64 = 5_000_000;
const SCOPE: Scope<'static> = Scope {
    trust_domain: TD,
    cluster_id: CL,
};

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

    fn point(&self) -> [u8; 65] {
        self.key.public_key().as_ref().try_into().unwrap()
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

/// The root-signed bootstrap artefact of member 1 (raft node 1, key `key(1)`) pinning `admin`'s approval key, under
/// the test root `root`, verified as the journal does (no window).
fn ceremony(root: &BedRoot, admin: &Admin) -> VerifiedVerifierBootstrap {
    let b = VerifierBootstrap {
        trust_domain: TD.to_owned(),
        cluster_id: CL,
        node_id: [0x11; 16],
        member_id: mid(1),
        member_key_spki_sha256: key(1),
        raft_node: 1,
        admin_approval_key: admin.point(),
        issued_at_ms: NOW - 1_000,
        not_after_ms: NOW + 3_600_000,
        listener_leaf_spki_sha256: [0xB1; 32],
    };
    let bytes = sign_verifier_bootstrap(&b, root.cert_der(), |tbs| root.sign(tbs)).unwrap();
    verify_verifier_bootstrap_record(&bytes, &root.pin(), TD, CL).unwrap()
}

fn ceremony_record(v: &VerifiedVerifierBootstrap) -> MemberRecord {
    MemberRecord::Ceremony {
        root_pin: v.root_pin(),
        artefact: v.cose_bytes().to_vec(),
    }
}

fn v2(a: &VerifiedMemberApproval) -> MemberRecord {
    MemberRecord::AdmittedV2 {
        approval: a.payload_digest(),
        cose: a.cose_bytes().to_vec(),
    }
}

fn v1(n: u8, sponsor: u8, approval: [u8; 32]) -> MemberRecord {
    MemberRecord::Admitted {
        member_id: mid(n),
        raft_node: u64::from(n),
        key: key(n),
        sponsor: mid(sponsor),
        approval,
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
/// (P3) kind 4: root pin `[0xE4; 32]`, artefact `01 02 03`.
const CEREMONY_HEX: &str = "564a4d310104e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e400030102039391e3c471a7cabbf81cbc2c7403f71f";
/// (P3) kind 5: approval digest `[0xD5; 32]`, COSE `aa bb`.
const ADMITTED_V2_HEX: &str = "564a4d310105d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d50002aabbc9382619a3b2f8aef6eb4f1bfb47ece1";

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Re-seals `body` (everything before the check) with a valid check, so a refusal is the codec's rule, not the check.
fn sealed(mut body: Vec<u8>) -> Vec<u8> {
    let c = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &body);
    body.extend_from_slice(&c.as_ref()[..16]);
    body
}

/// Golden: each member record kind encodes to its pinned bytes and decodes back. DENY: a truncated record, trailing
/// bytes, an unknown kind, version or reason, a flipped check byte, another magic and (P3) a byte string of length 0
/// or over its cap are refused, never guessed.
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
    let ceremony = MemberRecord::Ceremony {
        root_pin: [0xE4; 32],
        artefact: vec![1, 2, 3],
    };
    let admitted_v2 = MemberRecord::AdmittedV2 {
        approval: [0xD5; 32],
        cose: vec![0xAA, 0xBB],
    };
    for (rec, hex) in [
        (founded, FOUNDED_HEX),
        (admitted, ADMITTED_HEX),
        (removed, REMOVED_HEX),
        (ceremony, CEREMONY_HEX),
        (admitted_v2, ADMITTED_V2_HEX),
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
    assert_eq!(
        MemberRecord::decode(&sealed(reason)),
        Err(RecordError::UnknownReason(7))
    );
    // DENY (P3): a zero-length byte string, and one over the cap, each sealed with a valid check
    for (kind, cap) in [(4u8, 4096usize), (5, 2048)] {
        for len in [0, cap + 1] {
            let mut b = b"VJM1".to_vec();
            b.extend_from_slice(&[1, kind]);
            b.extend_from_slice(&[0x55; 32]);
            b.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
            b.extend(std::iter::repeat_n(0x01, len));
            assert_eq!(
                MemberRecord::decode(&sealed(b)),
                Err(RecordError::Length),
                "kind {kind} length {len}"
            );
        }
    }
    // DENY: another magic (the codec's own, VJR1) is not a member record
    let mut magic = want.clone();
    magic[2] = b'R';
    assert!(!members::is_member_record(&magic));
    assert_eq!(MemberRecord::decode(&magic), Err(RecordError::BadMagic));
}

// -------------------------------------------------------------------------------------------------------------
// (b) the pure rules (members::check_admission, Registry::apply), one DENY per rule, each with its §6.1 code

/// A registry of voter 1 (the founder), member 2 admitted and promoted, member 3 admitted but not a voter, and member
/// 4 removed; the voters are 1 and 2. Built field by field: the journal-state rules are what is under test.
fn registry() -> (Registry, BTreeSet<u64>) {
    let mut reg = Registry::default();
    for n in [1, 2, 3] {
        reg.current.insert(
            mid(n),
            MemberInfo {
                raft_node: u64::from(n),
                key: key(n),
            },
        );
    }
    reg.removed.insert(
        mid(4),
        MemberInfo {
            raft_node: 4,
            key: key(4),
        },
    );
    reg.approvals.extend([[2; 32], [3; 32], [4; 32]]);
    (reg, BTreeSet::from([1, 2]))
}

fn check(a: &MemberApproval, digest: [u8; 32]) -> Result<(), Refusal> {
    let (reg, voters) = registry();
    check_admission(a, &digest, &reg, &voters)
}

fn at(voters: &BTreeSet<u64>) -> Membership<'_> {
    Membership {
        voters,
        nodes: voters,
    }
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
    assert_eq!(
        reg.apply(&found, &SCOPE, Some(&at(&voters))),
        Err(Refusal::NotFounding)
    );
    let mut empty = Registry::default();
    assert_eq!(
        empty.apply(&found, &SCOPE, Some(&at(&BTreeSet::from([1, 7])))),
        Err(Refusal::NotFounding),
        "a founder that is not the only voter"
    );
    assert_eq!(
        empty.apply(&found, &SCOPE, Some(&at(&BTreeSet::from([7])))),
        Ok(())
    );
    let remove = |n| MemberRecord::Removed {
        member_id: mid(n),
        reason: REASON_REPLACED,
    };
    assert_eq!(
        empty.apply(&remove(7), &SCOPE, None),
        Err(Refusal::LastMember)
    );
    assert_eq!(
        reg.apply(&remove(4), &SCOPE, None),
        Err(Refusal::NotAMember)
    );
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

/// S5.4 P3, the ceremony and admission rules at apply, pure (the same fold every member and every rebuild runs).
/// ALLOW: the ceremony founds an empty registry (or certifies the founder's own), pinning the artefact's approval key;
/// a v2 admission whose COSE bytes verify under the pinned key applies, records the second member as the issuer of the
/// founder's replacement artefacts, and a third does not move that; the rebuild path (no membership) folds the same.
/// DENY (`ID_POLICY_UNAUTHORIZED` unless named): a ceremony under another root pin, for another domain, a second one,
/// one onto a registry with another member (`NotFounding`); a v2 before the ceremony (`NoCeremony`); a v2 signed by
/// another key, one whose digest is not its payload's, one for another domain (`ApprovalUnverified`, on the apply and
/// the rebuild path alike); a v1 after the ceremony, or with another member, or with a learner beside the sponsor
/// (`V1AdmissionUnverifiable`). Nothing changes on a refusal.
#[test]
fn s54_p3_the_ceremony_and_v2_admission_rules_at_apply() {
    let (root, admin, other) = (BedRoot::new().unwrap(), Admin::new(), Admin::new());
    let c = ceremony(&root, &admin);
    let one = BTreeSet::from([1]);
    // DENY: another root pin; another trust domain's journal
    let mut reg = Registry::default();
    let forged_pin = MemberRecord::Ceremony {
        root_pin: BedRoot::new().unwrap().pin(),
        artefact: c.cose_bytes().to_vec(),
    };
    let r = reg.apply(&forged_pin, &SCOPE, Some(&at(&one))).unwrap_err();
    assert_eq!(
        (r, r.code()),
        (Refusal::CeremonyUnverified, IdCode::PolicyUnauthorized)
    );
    let elsewhere = Scope {
        trust_domain: "dev-elsewhere",
        cluster_id: CL,
    };
    assert_eq!(
        reg.apply(&ceremony_record(&c), &elsewhere, Some(&at(&one))),
        Err(Refusal::CeremonyUnverified)
    );
    // DENY: a v2 before any ceremony
    assert_eq!(
        reg.apply(&v2(&admin.approve(2, 1, None)), &SCOPE, Some(&at(&one))),
        Err(Refusal::NoCeremony)
    );
    // DENY: a ceremony whose voters are not the founder alone
    assert_eq!(
        reg.apply(
            &ceremony_record(&c),
            &SCOPE,
            Some(&at(&BTreeSet::from([1, 2])))
        ),
        Err(Refusal::NotFounding)
    );
    assert_eq!(reg, Registry::default(), "nothing applied");
    // ALLOW: the ceremony founds the empty registry and pins the approval key
    reg.apply(&ceremony_record(&c), &SCOPE, Some(&at(&one)))
        .unwrap();
    let pinned = reg.ceremony.unwrap();
    assert_eq!(pinned.admin_key, admin.point());
    assert_eq!(
        pinned.admin_key_spki_sha256,
        c.bootstrap().admin_approval_key_spki_sha256()
    );
    assert_eq!(
        (pinned.founder, pinned.root_pin, pinned.replacement_issuer),
        (mid(1), root.pin(), None)
    );
    assert_eq!(reg.current.keys().copied().collect::<Vec<_>>(), [mid(1)]);
    // DENY: a second ceremony
    assert_eq!(
        reg.apply(&ceremony_record(&c), &SCOPE, Some(&at(&one))),
        Err(Refusal::NotFounding)
    );
    // ALLOW: the ceremony certifies a registry its founder founded alone; DENY onto one with another member
    let mut founded = Registry::default();
    let founder = MemberRecord::Founded {
        member_id: mid(1),
        raft_node: 1,
        key: key(1),
    };
    founded.apply(&founder, &SCOPE, Some(&at(&one))).unwrap();
    let mut crowded = founded.clone();
    founded
        .apply(&ceremony_record(&c), &SCOPE, Some(&at(&one)))
        .unwrap();
    assert_eq!(founded, reg);
    crowded.apply(&v1(2, 1, [2; 32]), &SCOPE, None).unwrap();
    assert_eq!(
        crowded.apply(&ceremony_record(&c), &SCOPE, None),
        Err(Refusal::NotFounding)
    );
    let before = reg.clone();
    // DENY: a v2 signed by another key; one whose digest is not its payload's; one for another domain
    let forged = other.approve(2, 1, None);
    let mislabelled = MemberRecord::AdmittedV2 {
        approval: [0x77; 32],
        cose: admin.approve(2, 1, None).cose_bytes().to_vec(),
    };
    let foreign = admin.sign(&MemberApproval {
        trust_domain: "dev-elsewhere".to_owned(),
        ..approval(2, 1, None)
    });
    let foreign = MemberRecord::AdmittedV2 {
        approval: [0x78; 32],
        cose: foreign,
    };
    for (what, rec) in [
        ("another key", v2(&forged)),
        ("a wrong digest", mislabelled),
        ("another domain", foreign),
    ] {
        for members in [Some(at(&one)), None] {
            let r = reg.apply(&rec, &SCOPE, members.as_ref()).unwrap_err();
            assert_eq!(
                (r, r.code()),
                (Refusal::ApprovalUnverified, IdCode::PolicyUnauthorized),
                "{what}"
            );
        }
    }
    // DENY: a v1 after the ceremony
    assert_eq!(
        reg.apply(&v1(2, 1, [2; 32]), &SCOPE, Some(&at(&one))),
        Err(Refusal::V1AdmissionUnverifiable)
    );
    assert_eq!(reg, before, "nothing applied");
    // ALLOW: a valid v2, on the apply path; the second member is the replacement issuer; a third leaves it
    let a2 = admin.approve(2, 1, None);
    reg.apply(&v2(&a2), &SCOPE, Some(&at(&one))).unwrap();
    assert_eq!(reg.ceremony.unwrap().replacement_issuer, Some(mid(2)));
    reg.apply(&v2(&admin.approve(3, 1, None)), &SCOPE, None)
        .unwrap();
    assert_eq!(reg.ceremony.unwrap().replacement_issuer, Some(mid(2)));
    assert_eq!(
        reg.apply(&v2(&a2), &SCOPE, None),
        Err(Refusal::ApprovalReused)
    );
    // DENY: a v1 with peers before any ceremony: a learner beside the sponsor, or another member in the registry
    let mut pre = Registry::default();
    pre.apply(&founder, &SCOPE, Some(&at(&one))).unwrap();
    let with_learner = Membership {
        voters: &one,
        nodes: &BTreeSet::from([1, 2]),
    };
    assert_eq!(
        pre.apply(&v1(2, 1, [2; 32]), &SCOPE, Some(&with_learner)),
        Err(Refusal::V1AdmissionUnverifiable)
    );
    // ALLOW: P1's one-member case (the sponsor alone, no peer); DENY: the next one, with member 2 in the registry
    pre.apply(&v1(2, 1, [2; 32]), &SCOPE, Some(&at(&one)))
        .unwrap();
    let r = pre
        .apply(&v1(3, 1, [3; 32]), &SCOPE, Some(&at(&one)))
        .unwrap_err();
    assert_eq!(
        (r, r.code()),
        (Refusal::V1AdmissionUnverifiable, IdCode::PolicyUnauthorized)
    );
}

// -------------------------------------------------------------------------------------------------------------
// (c) one member (development): the admission commits, the voter step stays pending; the rule holds at apply

/// ALLOW (P1, before any ceremony): the founder admits member 2 with an approval: the v1 `MemberAdmitted` commits and
/// the voter step stays pending (no peer transport); the registry survives a restart and the founder is still the
/// journal's member. DENY: a journal opened by another member key (a copied journal inherits no trust); with member 2
/// in the registry and no ceremony, the next admission is refused before anything is proposed (`NoCeremony`); and at
/// apply, on every member alike, a raw record naming member 2 (admitted, not a voter) as sponsor is refused
/// (CT-ID-30's unit half), and a raw v1 sponsored by the founder too (`V1AdmissionUnverifiable`).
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
    let index = last_index(&c);
    // DENY: no ceremony pinned a key and member 2 is in the registry: refused, nothing proposed
    let r = refused(c.admit(&admin.approve(3, 2, None)));
    assert_eq!(
        (r, r.code()),
        (Refusal::NoCeremony, IdCode::PolicyUnauthorized)
    );
    assert_eq!(last_index(&c), index, "nothing proposed");
    // DENY at apply: sponsor 2 is no voter; a v1 sponsored by the founder is no longer the one-member case
    assert_eq!(
        c.propose(v1(3, 2, [7; 32])),
        Err(MemberError::Refused(Refusal::SponsorNotVoter))
    );
    assert_eq!(
        c.propose(v1(3, 1, [7; 32])),
        Err(MemberError::Refused(Refusal::V1AdmissionUnverifiable))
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

/// S5.4 P3 on one member (the production `serve`'s group). ALLOW: the ceremony record founds the registry on the
/// root-signed artefact; the founder admits member 2 through a v2 record (voter step pending), which records member 2
/// as the replacement issuer; the registry, the ceremony included, is rebuilt the same after a restart (the signatures
/// re-verified). DENY: an artefact naming another member key; another artefact once one is recorded; an approval the
/// leader verified under a key other than the pinned one (its own `--admin-approval-key`, say) is refused before
/// anything is proposed; member 2, admitted but not a voter, sponsors nobody (CT-ID-30's unit half, now on the real
/// path).
#[test]
fn s54_p3_one_member_ceremony_then_v2_admission_and_new_members_cannot_admit_each_other() {
    let s = Scratch::new("p3-single");
    let d = s.member(1);
    let (root, admin) = (BedRoot::new().unwrap(), Admin::new());
    let art = ceremony(&root, &admin);
    let (j, _) = ReplicatedJournal::open(&d, TD, CL).unwrap();
    let c = j.members().unwrap();
    // DENY: the artefact is member 1's, never another member key's
    assert_eq!(
        c.record_ceremony(mid(1), key(9), &art),
        Err(MemberError::Refused(Refusal::CeremonyForAnotherMember))
    );
    assert_eq!(c.registry(), Registry::default());
    // ALLOW: the ceremony founds the registry; found() then sees this member current
    assert_eq!(
        c.record_ceremony(mid(1), key(1), &art),
        Ok(CeremonyRecorded::New)
    );
    c.found(mid(1), key(1)).unwrap();
    assert_eq!(
        c.record_ceremony(mid(1), key(1), &art),
        Ok(CeremonyRecorded::Already)
    );
    // DENY: another artefact once one is recorded
    let again = ceremony(&root, &Admin::new());
    assert_eq!(
        c.record_ceremony(mid(1), key(1), &again),
        Err(MemberError::Refused(Refusal::NotFounding))
    );
    // DENY: an approval under another key than the pinned one, refused before anything is proposed
    let index = last_index(&c);
    let r = refused(c.admit(&Admin::new().approve(2, 1, None)));
    assert_eq!(
        (r, r.code()),
        (Refusal::ApprovalUnverified, IdCode::PolicyUnauthorized)
    );
    assert_eq!(last_index(&c), index, "nothing proposed");
    // ALLOW: v2 admission of member 2, pending
    assert_eq!(c.admit(&admin.approve(2, 1, None)), Ok(Admitted::Pending));
    let reg = c.registry();
    assert!(reg.current.contains_key(&mid(2)));
    assert_eq!(reg.ceremony.unwrap().replacement_issuer, Some(mid(2)));
    // DENY: member 2 sponsors nobody: two new members cannot admit each other
    let r = refused(c.admit(&admin.approve(3, 2, None)));
    assert_eq!(
        (r, r.code()),
        (Refusal::SponsorNotVoter, IdCode::RoleMismatch)
    );
    assert_eq!(c.registry(), reg, "nothing applied");
    drop(c);
    j.close().unwrap();
    // restart: the same registry, the ceremony included
    let (j, _) = ReplicatedJournal::open(&d, TD, CL).unwrap();
    let c = j.members().unwrap();
    assert_eq!(c.registry(), reg);
    assert_eq!(c.ceremony(), reg.ceremony);
    drop(c);
    j.close().unwrap();
}

/// Copies every file of the closed journal directory `from` to a new private directory `to` (0700; `fs::copy` keeps
/// the 0600 modes), as an operator restoring a host backup onto another card would.
fn copy_journal(from: &std::path::Path, to: &std::path::Path) {
    use std::os::unix::fs::DirBuilderExt as _;
    std::fs::DirBuilder::new().mode(0o700).create(to).unwrap();
    for f in std::fs::read_dir(from).unwrap() {
        let f = f.unwrap();
        assert!(
            f.file_type().unwrap().is_file(),
            "harness: a flat journal directory"
        );
        std::fs::copy(f.path(), to.join(f.file_name())).unwrap();
    }
}

/// S5.4 P4 (WP-D4-04 task 6; SEAM-13 INV-ID-13, CT-ID-29's "a copied journal inherits no trust", unit half). The
/// founder's journal (ceremony recorded, one entry) is closed and its directory copied. The copy is a well-formed
/// journal, so it opens, but no member acts on it under another identity. DENY: the copy under a new member key
/// (`NotAMember`, `ID_ADMISSION_MISSING`); the copy under the founder's member key on another card (the ceremony binds
/// the founder to its card: `CeremonyForAnotherMember`, `ID_DEVICE_ASSOCIATION_MISMATCH`). ALLOW: the original member
/// reopens its own journal on its own card, with its entry; PRESERVE: a member the ceremony does not name is not
/// card-bound by it.
#[test]
fn s54_p4_a_copied_journal_inherits_no_trust() {
    let s = Scratch::new("p4-copy");
    let (d, copy) = (s.member(1), s.0.join("copied"));
    let (root, admin) = (BedRoot::new().unwrap(), Admin::new());
    let art = ceremony(&root, &admin);
    let (card, other_card) = ([0x11; 16], [0x12; 16]);
    let (j, _) = ReplicatedJournal::open(&d, TD, CL).unwrap();
    let c = j.members().unwrap();
    assert_eq!(
        c.record_ceremony(mid(1), key(1), &art),
        Ok(CeremonyRecorded::New)
    );
    c.found(mid(1), key(1)).unwrap();
    c.check_card(mid(1), card).unwrap();
    j.append(&entry(1)).unwrap();
    drop(c);
    j.close().unwrap();
    copy_journal(&d, &copy);

    let (j, got) = ReplicatedJournal::open(&copy, TD, CL).unwrap();
    assert_eq!(got, vec![entry(1)], "the copy is a well-formed journal");
    let c = j.members().unwrap();
    // DENY: a new member key over the copied journal
    let r = c.found(mid(9), key(9));
    assert_eq!(r, Err(MemberError::Refused(Refusal::NotAMember)));
    assert_eq!(Refusal::NotAMember.code(), IdCode::AdmissionMissing);
    // DENY: the founder's member key copied too, on another card
    c.found(mid(1), key(1)).unwrap();
    let r = c.check_card(mid(1), other_card);
    assert_eq!(
        r,
        Err(MemberError::Refused(Refusal::CeremonyForAnotherMember))
    );
    assert_eq!(
        Refusal::CeremonyForAnotherMember.code(),
        IdCode::DeviceAssociationMismatch
    );
    drop(c);
    j.close().unwrap();

    // ALLOW: the original member on its own card reopens its journal, entry and ceremony intact
    let (j, got) = ReplicatedJournal::open(&d, TD, CL).unwrap();
    assert_eq!(got, vec![entry(1)]);
    let c = j.members().unwrap();
    c.found(mid(1), key(1)).unwrap();
    c.check_card(mid(1), card).unwrap();
    assert_eq!(c.ceremony().map(|x| x.founder_node_id), Some(card));
    // PRESERVE: the ceremony binds only its own member to a card
    c.check_card(mid(2), other_card).unwrap();
    drop(c);
    j.close().unwrap();
}

/// S5.4 P3, before the ceremony on one member. DENY: with member 2 in the registry (P1's pending admission), the next
/// admission (sponsored by the founder, a voter, so every journal rule holds) is refused with `NoCeremony`
/// (`ID_POLICY_UNAUTHORIZED`) and nothing is committed; and such a journal can never take a ceremony (its registry is
/// no longer the founder alone).
#[test]
fn s54_p3_before_the_ceremony_a_second_admission_is_refused() {
    let s = Scratch::new("p3-gate");
    let (root, admin) = (BedRoot::new().unwrap(), Admin::new());
    let (j, _) = ReplicatedJournal::open(&s.member(1), TD, CL).unwrap();
    let c = j.members().unwrap();
    c.found(mid(1), key(1)).unwrap();
    assert_eq!(c.admit(&admin.approve(2, 1, None)), Ok(Admitted::Pending));
    let (reg, index) = (c.registry(), last_index(&c));
    let r = refused(c.admit(&admin.approve(3, 1, None)));
    assert_eq!(
        (r, r.code()),
        (Refusal::NoCeremony, IdCode::PolicyUnauthorized)
    );
    assert_eq!(c.registry(), reg, "nothing applied");
    assert_eq!(last_index(&c), index, "nothing proposed");
    assert_eq!(
        c.record_ceremony(mid(1), key(1), &ceremony(&root, &admin)),
        Err(MemberError::Refused(Refusal::NotFounding))
    );
    assert_eq!(c.registry(), reg, "nothing applied");
    drop(c);
    j.close().unwrap();
}

// -------------------------------------------------------------------------------------------------------------
// (d) several members in one process (engine evidence only), on the real path: the ceremony, then v2 admissions

/// Members `ids` started; the first initialized alone and founding the registry with P1's `MemberFounded` (no
/// ceremony).
fn founded_without_ceremony(ids: &[u64]) -> Group {
    let g = Group::started(ids);
    let first = g.members[&ids[0]].raft.clone();
    g.rt.block_on(first.initialize(BTreeSet::from([ids[0]])))
        .unwrap();
    leader_among(&g, &ids[..1]);
    control(&g, ids[0]).found(mid(1), key(1)).unwrap();
    g
}

/// Members `ids` started; the first initialized alone, founding the registry on the ceremony record under a fresh
/// test root, pinning the returned administrator's approval key.
fn founded(ids: &[u64]) -> (Group, Admin) {
    let g = Group::started(ids);
    let first = g.members[&ids[0]].raft.clone();
    g.rt.block_on(first.initialize(BTreeSet::from([ids[0]])))
        .unwrap();
    leader_among(&g, &ids[..1]);
    let (root, admin) = (BedRoot::new().unwrap(), Admin::new());
    assert_eq!(
        control(&g, ids[0]).record_ceremony(mid(1), key(1), &ceremony(&root, &admin)),
        Ok(CeremonyRecorded::New)
    );
    (g, admin)
}

/// Member `id`'s member handle.
fn control(g: &Group, id: u64) -> MemberControl {
    g.journal(id, APPEND_TIMEOUT).members().unwrap()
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

/// Waits until every member of `ids` has applied log index `index`.
fn wait_index(g: &Group, ids: &[u64], index: u64) {
    g.wait("every member applied the index", |ms| {
        ms.iter()
            .filter(|(i, _)| ids.contains(i))
            .all(|(_, m)| m.last_applied.map(|a| a.index) >= Some(index))
            .then_some(())
    });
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

/// DENY (P3, no ceremony): in a group whose members talk over the network (the founder alone in the registry, a
/// second member started), an admission is refused with `NoCeremony` and nothing is committed: no member record, the
/// log index unchanged, the candidate not a learner. DENY (b) at apply: with a learner beside the founder, a raw v1
/// record (the only kind a pre-ceremony leader could write) is refused on every member and the registry is unchanged.
/// ALLOW (control): after the ceremony, the same approval is admitted to a voter.
#[test]
fn s54_p3_without_the_ceremony_no_admission_with_a_peer_transport() {
    let g = founded_without_ceremony(&[1, 2]);
    let admin = Admin::new();
    let c = control(&g, 1);
    let (reg, index) = (c.registry(), last_index(&c));
    let r = refused(c.admit(&admin.approve(2, 1, None)));
    assert_eq!(
        (r, r.code()),
        (Refusal::NoCeremony, IdCode::PolicyUnauthorized)
    );
    assert_eq!(c.registry(), reg, "nothing applied");
    assert_eq!(last_index(&c), index, "nothing proposed");
    assert_eq!(
        c.sm.nodes().unwrap(),
        BTreeSet::from([1]),
        "no learner added"
    );
    // DENY (b): member 2 as a learner (a peer replicating the log), then a raw v1 admission of member 3
    let raft = c.raft.clone();
    g.rt.block_on(raft.add_learner(2, openraft::EmptyNode {}, true))
        .unwrap();
    assert_eq!(
        c.propose(v1(3, 1, [3; 32])),
        Err(MemberError::Refused(Refusal::V1AdmissionUnverifiable))
    );
    let at_index = last_index(&c).unwrap();
    wait_index(&g, &[1, 2], at_index);
    wait_registry(&g, &[1, 2], &reg);
}

/// ALLOW (a, P3): member 2 is admitted by the founder plus an approval, member 3 by member 2 (an admitted voter) plus
/// an approval, each through a v2 record every member verifies under the pinned key; each becomes a voter, every member
/// holds the same registry (member 2 the replacement issuer), and an entry appended through the leader is applied on
/// all three. Applying an approval again changes nothing.
#[test]
fn s54_p1_a_third_member_admitted_by_an_admitted_voter_becomes_a_voter_and_replicates() {
    let (g, admin) = founded(&[1, 2, 3]);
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
    assert_eq!(reg.ceremony.unwrap().replacement_issuer, Some(mid(2)));
    wait_registry(&g, &[1, 2, 3], &reg);
    g.journal(l, APPEND_TIMEOUT).append(&entry(1)).unwrap();
    for id in [1, 2, 3] {
        g.wait_applied(id, &[entry(1)]);
    }
    // the same approval again: already a voter, nothing new
    assert_eq!(control(&g, l).admit(&a3), Ok(Admitted::Voter));
    assert_eq!(control(&g, l).registry(), reg);
}

/// DENY (a, P3, M1): a "leader" that bypasses the admission flow and commits a v2 record whose COSE bytes another key
/// signed (a compromised leader's own approval key), or the pinned key's approval under a digest that is not its
/// payload's, or a v1 record with peers (b): each record commits in the log, and every member, followers included,
/// refuses it when it applies, so the registry is unchanged on every member. The leader's own pre-check refuses the
/// forged approval through the flow too, before anything is proposed.
#[test]
fn s54_p3_a_forged_admission_is_refused_at_apply_on_every_member() {
    let (g, admin) = founded(&[1, 2, 3]);
    let c = control(&g, 1);
    assert_eq!(c.admit(&admin.approve(2, 1, None)), Ok(Admitted::Voter));
    let l = leader_among(&g, &[1, 2]);
    assert_eq!(
        control(&g, l).admit(&admin.approve(3, 1, None)),
        Ok(Admitted::Voter)
    );
    let l = leader_among(&g, &[1, 2, 3]);
    let leader = control(&g, l);
    let reg = leader.registry();
    wait_registry(&g, &[1, 2, 3], &reg);
    let forger = Admin::new();
    // through the flow: the leader's pre-check under the pinned key refuses it, nothing proposed
    let index = last_index(&leader);
    let r = refused(leader.admit(&forger.approve(4, 1, None)));
    assert_eq!(r, Refusal::ApprovalUnverified);
    assert_eq!(last_index(&leader), index, "nothing proposed");
    // around the flow: the raw records commit, and apply refuses them on every member
    let mislabelled = MemberRecord::AdmittedV2 {
        approval: [0x77; 32],
        cose: admin.approve(4, 1, None).cose_bytes().to_vec(),
    };
    for (what, rec, want) in [
        (
            "another key",
            v2(&forger.approve(4, 1, None)),
            Refusal::ApprovalUnverified,
        ),
        ("a wrong digest", mislabelled, Refusal::ApprovalUnverified),
        (
            "a v1 with peers",
            v1(4, 1, [4; 32]),
            Refusal::V1AdmissionUnverifiable,
        ),
    ] {
        let r = leader.propose(rec);
        assert_eq!(r, Err(MemberError::Refused(want)), "{what}");
        let committed = last_index(&leader).unwrap();
        wait_index(&g, &[1, 2, 3], committed);
        for id in [1, 2, 3] {
            assert_eq!(g.members[&id].sm.registry(), reg, "{what} on member {id}");
        }
    }
    // PRESERVE: the group keeps committing
    g.journal(l, APPEND_TIMEOUT).append(&entry(3)).unwrap();
    for id in [1, 2, 3] {
        g.wait_applied(id, &[entry(3)]);
    }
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

/// Replacement (CT-ID-29's code half), on the real path. ALLOW: member 4 (a new member ID, node and key) replaces
/// member 3 under an approval naming it: 4 becomes a voter, `MemberRemoved(3)` commits and 3 leaves the membership; the
/// group keeps committing without it. DENY: the old member, returning, has its votes and appends refused by every
/// current member (a current member's same request is answered), and is never admitted again under its ID, its node or
/// its key.
#[test]
fn s54_p1_a_replacement_removes_the_old_member_and_refuses_its_rpcs_and_its_return() {
    let (mut g, admin) = founded(&[1, 2, 3, 4]);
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

// -------------------------------------------------------------------------------------------------------------
// (e) snapshots (P3 review MED): an install never swaps the ceremony a member holds, and never carries a forged record

/// A one-member journal in `dir` on the ceremony of `root` pinning `admin`, with each of `members` admitted through a
/// v2 record signed by `admin` (sponsor 1), and the snapshot built from it.
fn snapshot_after_ceremony(
    dir: &std::path::Path,
    root: &BedRoot,
    admin: &Admin,
    members: &[u8],
    rt: &tokio::runtime::Runtime,
) -> openraft::Snapshot<VerifierRaft> {
    use openraft::RaftSnapshotBuilder as _;
    use openraft::storage::RaftStateMachine as _;
    let (j, _) = ReplicatedJournal::open(dir, TD, CL).unwrap();
    let c = j.members().unwrap();
    c.record_ceremony(mid(1), key(1), &ceremony(root, admin))
        .unwrap();
    for n in members {
        assert_eq!(c.admit(&admin.approve(*n, 1, None)), Ok(Admitted::Pending));
    }
    let mut sm = j.member().unwrap().sm.clone();
    let snap = rt
        .block_on(async { sm.get_snapshot_builder().await.build_snapshot().await })
        .unwrap();
    drop((c, sm));
    j.close().unwrap();
    snap
}

/// S5.4 P3 (pilot review MED, store.rs `check_image`). ALLOW: a member with no ceremony installs a snapshot carrying
/// one, and a member holding that ceremony installs a later snapshot with the same one (its new admission included).
/// DENY, each refused as damage with the target's records and registry unchanged: a snapshot whose ceremony is another
/// root's and another approval key's (a malicious leader's own ceremony, with v2 admissions signed by its own key); a
/// snapshot with no ceremony at all; and (review LOW) the member's own snapshot carrying a forged kind-5 record (a v2
/// admission another key signed) or its kind-4 record re-pinned to another root.
#[test]
fn s54_p3_a_snapshot_never_swaps_the_ceremony_a_member_holds() {
    use openraft::storage::RaftStateMachine as _;
    let s = Scratch::new("p3-snap");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (root, admin) = (BedRoot::new().unwrap(), Admin::new());
    let first = snapshot_after_ceremony(&s.member(1), &root, &admin, &[2], &rt);
    let later = snapshot_after_ceremony(&s.member(2), &root, &admin, &[2, 3], &rt);
    let (evil_root, evil_admin) = (BedRoot::new().unwrap(), Admin::new());
    let evil = snapshot_after_ceremony(&s.member(3), &evil_root, &evil_admin, &[2, 4], &rt);
    let bare = {
        use openraft::RaftSnapshotBuilder as _;
        let (j, _) = ReplicatedJournal::open(&s.member(4), TD, CL).unwrap();
        let c = j.members().unwrap();
        c.found(mid(1), key(1)).unwrap();
        let mut sm = j.member().unwrap().sm.clone();
        let snap = rt
            .block_on(async { sm.get_snapshot_builder().await.build_snapshot().await })
            .unwrap();
        drop((c, sm));
        j.close().unwrap();
        snap
    };
    let target = s.member(5);
    prepare_dir(&target).unwrap();
    let mut sm = store::RedbStateMachine::open(&target, TD, CL).unwrap();
    // ALLOW: no ceremony held yet: the snapshot's is installed and pinned
    rt.block_on(sm.install_snapshot(&first.meta, first.snapshot.clone()))
        .unwrap();
    let pinned = sm.registry().ceremony.unwrap();
    assert_eq!(
        (pinned.root_pin, pinned.admin_key),
        (root.pin(), admin.point())
    );
    // ALLOW: the same ceremony, a later snapshot
    rt.block_on(sm.install_snapshot(&later.meta, later.snapshot.clone()))
        .unwrap();
    let (records, reg) = (sm.records().unwrap(), sm.registry());
    assert!(reg.current.contains_key(&mid(3)));
    assert_eq!(reg.ceremony, Some(pinned));
    // DENY: another ceremony; no ceremony
    for (what, snap) in [("another ceremony", &evil), ("no ceremony", &bare)] {
        assert!(
            rt.block_on(sm.install_snapshot(&snap.meta, snap.snapshot.clone()))
                .is_err(),
            "{what}"
        );
        assert_eq!(sm.records().unwrap(), records, "{what}: records unchanged");
        assert_eq!(sm.registry(), reg, "{what}: registry unchanged");
    }
    // DENY (review LOW): the held ceremony's own snapshot with a forged v2, or its ceremony re-pinned to another root
    let img = codec::decode_snapshot(later.snapshot.get_ref()).unwrap();
    let ceremony_at = img
        .applied
        .iter()
        .find_map(|(i, r)| {
            matches!(MemberRecord::decode(r), Ok(MemberRecord::Ceremony { .. })).then_some(*i)
        })
        .unwrap();
    let mut forged_v2 = img.clone();
    forged_v2
        .applied
        .insert(999, v2(&Admin::new().approve(5, 1, None)).encode());
    let mut repinned = img.clone();
    repinned.applied.insert(
        ceremony_at,
        MemberRecord::Ceremony {
            root_pin: evil_root.pin(),
            artefact: ceremony(&root, &admin).cose_bytes().to_vec(),
        }
        .encode(),
    );
    for (what, bad) in [
        ("a forged kind 5", forged_v2),
        ("a re-pinned kind 4", repinned),
    ] {
        let bytes = Box::new(std::io::Cursor::new(codec::encode_snapshot(&bad)));
        assert!(
            rt.block_on(sm.install_snapshot(&later.meta, bytes))
                .is_err(),
            "{what}"
        );
        assert_eq!(sm.records().unwrap(), records, "{what}: records unchanged");
        assert_eq!(sm.registry(), reg, "{what}: registry unchanged");
    }
    // the reopened member keeps the held ceremony
    drop(sm);
    let sm = store::RedbStateMachine::open(&target, TD, CL).unwrap();
    assert_eq!(sm.registry(), reg);
}
