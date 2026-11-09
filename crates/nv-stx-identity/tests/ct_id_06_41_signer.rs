//! SEAM-13 CT-ID-06 and CT-ID-41 (WP-M0-17 task 5): the admission signer prototype refuses its own node and its own
//! requester, and each refusal is paired in the same run with a signature for another node and requester that a
//! consumer verifies (F61).
//!
//! Oracles: the decisions are the independent reference vectors (`tests/vectors/admission-decision-v1.txt`, written by
//! `tools/fixture-ref/admission_decision_ref.py`), and a signature counts only when the consumer path
//! `verify_decision` accepts it under the member's public key.
#![cfg(feature = "verifier")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_identity::decision::codec::decode_payload;
use nv_stx_identity::decision::signer::{AdmissionSigner, SignRefusal};
use nv_stx_identity::decision::{
    AdmissionDecision, DecisionKind, MemberKey, SelfApprovalGuard, VerifyContext, verify_decision,
};
use nv_stx_identity::evidence::{DeploymentProfile, IdCode, IdentityTypes};

const VECTORS: &str = include_str!("vectors/admission-decision-v1.txt");
const HOST: [u8; 16] = [0x11; 16];
const OTHER: [u8; 16] = [0x22; 16];
const THIRD: [u8; 16] = [0x33; 16];
const MEMBER: [u8; 16] = [0xA1; 16];

/// Node IDs as SEAM-02 bytes; a requester is `(node, role)`, role `"verifier"` being the verifier service.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Ty;

type Req = ([u8; 16], &'static str);

impl IdentityTypes for Ty {
    type NodeId = [u8; 16];
    type ChallengeId = u64;
    type EvidenceId = u64;
    type VerifierMemberId = [u8; 16];
    type KeyEpoch = u32;
    type PolicyGeneration = u64;
    type HardwareClass = String;
    type Requester = Req;

    fn is_verifier_on(requester: &Req, node: &[u8; 16]) -> bool {
        requester.0 == *node && requester.1 == "verifier"
    }

    fn class_profile(_: &String) -> DeploymentProfile {
        DeploymentProfile::Bluefield
    }
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The payload of reference case `name`, decoded.
fn reference(name: &str) -> AdmissionDecision {
    let mut in_case = false;
    for line in VECTORS.lines() {
        if let Some(n) = line
            .strip_prefix("[case ")
            .and_then(|l| l.strip_suffix(']'))
        {
            in_case = n == name;
        } else if in_case && let Some(h) = line.strip_prefix("payload=") {
            return decode_payload(&nv_stx_dcbor::decode(&unhex(h), 4096).unwrap()).unwrap();
        }
    }
    panic!("harness: case {name} has no payload in the vectors (NO DATA)");
}

/// The reference BF3 device decision for `node`, naming this member.
fn device(node: [u8; 16]) -> AdmissionDecision {
    let mut d = reference("v-device-bf3");
    d.common.node_id = node;
    d.common.verifier.0 = MEMBER;
    d
}

fn never_revoked(_: &[u8; 16], _: u64) -> bool {
    false
}

#[test]
fn ct_id_06_41_signer_refuses_self_approval_and_signs_for_others() {
    let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let public = key.public_key().as_ref().to_vec();
    let own: Req = (HOST, "signer");
    let worker: Req = (HOST, "worker");
    let signer = AdmissionSigner::<Ty>::new(SelfApprovalGuard::new(HOST, own, worker), MEMBER, key);
    let agent: Req = (OTHER, "agent");

    let members = [MemberKey {
        member_id: MEMBER,
        public_key: &public,
    }];
    let allowed = device(OTHER);
    let ctx = VerifyContext {
        trust_domain: &allowed.common.trust_domain,
        cluster_id: allowed.common.cluster_id,
        audience: &allowed.common.audience[0],
        expected_kind: DecisionKind::Device,
        now_ms: allowed.common.issued_at_ms + 1,
        member_keys: &members,
        require_production: false,
        is_revoked: &never_revoked,
        presented_spki_sha256: None,
    };

    // ALLOW: another node, requested by that node's agent, verdict from this member's worker; the consumer accepts it
    let bytes = signer.sign_device(&allowed, &agent, &worker).unwrap();
    let v = verify_decision(&bytes, &ctx).expect("a consumer verifies the signed decision");
    assert_eq!(v.signer, MEMBER);
    assert_eq!(v.decision, allowed);
    // ALLOW: the verifier role of a third node may request it
    assert!(
        signer
            .sign_device(&allowed, &(THIRD, "verifier"), &worker)
            .is_ok()
    );

    // DENY CT-ID-06 and CT-ID-41 (its device-decision half): the device decision for the member's own node
    let e = signer
        .sign_device(&device(HOST), &agent, &worker)
        .unwrap_err();
    assert_eq!(e, SignRefusal::SelfApproval);
    assert_eq!(e.code(), IdCode::SelfApprovalForbidden);
    // DENY CT-ID-06: requested by the signer itself
    assert_eq!(
        signer.sign_device(&allowed, &own, &worker),
        Err(SignRefusal::SelfApproval)
    );
    // DENY: requested by the subject's own verifier role
    assert_eq!(
        signer.sign_device(&allowed, &(OTHER, "verifier"), &worker),
        Err(SignRefusal::SelfApproval)
    );
    // DENY: a verdict that did not come from this member's worker
    assert_eq!(
        signer.sign_device(&allowed, &agent, &(THIRD, "worker")),
        Err(SignRefusal::SelfApproval)
    );
    // DENY: a decision naming another member in key 16
    let mut other_member = allowed.clone();
    other_member.common.verifier.0 = [0xB2; 16];
    assert_eq!(
        signer.sign_device(&other_member, &agent, &worker),
        Err(SignRefusal::NotThisMember)
    );
    // DENY: a service decision, even for another node
    let mut service = reference("v-service-generic-tpm");
    service.common.node_id = OTHER;
    service.common.verifier.0 = MEMBER;
    assert_eq!(
        signer.sign_device(&service, &agent, &worker),
        Err(SignRefusal::NotDevice)
    );

    // PRESERVE after the refusals: the same request still signs and verifies
    let again = signer.sign_device(&allowed, &agent, &worker).unwrap();
    assert_eq!(verify_decision(&again, &ctx).unwrap().decision, allowed);
}

/// The reference service decision for `node`, naming this member.
fn service(node: [u8; 16]) -> AdmissionDecision {
    let mut d = reference("v-service-generic-tpm");
    d.common.node_id = node;
    d.common.verifier.0 = MEMBER;
    d
}

/// CT-ID-06 and CT-ID-41 on the service path (WP-D3-17 slice 2's `RequestServiceAdmission`; review M2 on #1385). The
/// development verifier can hold no device decision for its own node (the device path above refuses it), so the
/// service path's own-node refusal is the signer's guard, tested here. ALLOW: another node's service decision, requested
/// by that node's agent, verdict from this member's worker, verifies as a service decision bound to its key. DENY: the
/// member's own node; requested by the signer itself; a verdict from elsewhere; a device decision on the service door.
#[test]
fn ct_id_06_41_signer_refuses_a_service_decision_for_its_own_node() {
    let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let public = key.public_key().as_ref().to_vec();
    let own: Req = (HOST, "signer");
    let worker: Req = (HOST, "worker");
    let signer = AdmissionSigner::<Ty>::new(SelfApprovalGuard::new(HOST, own, worker), MEMBER, key);
    let agent: Req = (OTHER, "agent");
    let members = [MemberKey {
        member_id: MEMBER,
        public_key: &public,
    }];

    // ALLOW
    let allowed = service(OTHER);
    let spki = allowed.service.as_ref().unwrap().service_key_spki_sha256;
    let ctx = VerifyContext {
        trust_domain: &allowed.common.trust_domain,
        cluster_id: allowed.common.cluster_id,
        audience: &allowed.common.audience[0],
        expected_kind: DecisionKind::Service,
        now_ms: allowed.common.issued_at_ms + 1,
        member_keys: &members,
        require_production: false,
        is_revoked: &never_revoked,
        presented_spki_sha256: Some(spki),
    };
    let bytes = signer.sign_service(&allowed, &agent, &worker).unwrap();
    assert_eq!(verify_decision(&bytes, &ctx).unwrap().decision, allowed);

    // DENY: a service decision for the member's own node, even requested by that node's agent
    let e = signer
        .sign_service(&service(HOST), &(HOST, "agent"), &worker)
        .unwrap_err();
    assert_eq!(e, SignRefusal::SelfApproval);
    assert_eq!(e.code(), IdCode::SelfApprovalForbidden);
    // DENY: requested by the signer itself
    assert_eq!(
        signer.sign_service(&allowed, &own, &worker),
        Err(SignRefusal::SelfApproval)
    );
    // DENY: a verdict that did not come from this member's worker
    assert_eq!(
        signer.sign_service(&allowed, &agent, &(THIRD, "worker")),
        Err(SignRefusal::SelfApproval)
    );
    // DENY: a device decision through the service door
    assert_eq!(
        signer.sign_service(&device(OTHER), &agent, &worker),
        Err(SignRefusal::NotService)
    );
    // PRESERVE after the refusals
    assert!(signer.sign_service(&allowed, &agent, &worker).is_ok());
}
