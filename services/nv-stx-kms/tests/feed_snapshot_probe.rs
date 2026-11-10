//! Probe (WP-D3-14 task 6 slice 3b, before any serve test relies on it): a test can sign a fresh SEAM-13 §3.16
//! revocation-feed snapshot with the dev-only `nv-stx-identity/verifier` edge, write it to a file, rewrite the file
//! with a later snapshot, and the consumer's `RevocationView::apply_at` accepts each read back from disk and reports
//! the feed fresh at the later time (and stale 120 s after its `issued_at_ms`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_identity::decision::signer::AdmissionSigner;
use nv_stx_identity::decision::{MemberKey, SelfApprovalGuard};
use nv_stx_identity::evidence::{DeploymentProfile, IdentityTypes};
use nv_stx_identity::revocation::{RevocationFeed, RevocationView};

const HOST: [u8; 16] = [0x51; 16];
const MEMBER: [u8; 16] = [0xA7; 16];
const CLUSTER: [u8; 16] = [0x0c; 16];
const STALE_MS: u64 = 120_000;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Ty;

impl IdentityTypes for Ty {
    type NodeId = [u8; 16];
    type ChallengeId = u64;
    type EvidenceId = u64;
    type VerifierMemberId = [u8; 16];
    type KeyEpoch = u32;
    type PolicyGeneration = u64;
    type HardwareClass = String;
    type Requester = ([u8; 16], &'static str);

    fn is_verifier_on(requester: &Self::Requester, node: &[u8; 16]) -> bool {
        requester.0 == *node && requester.1 == "verifier"
    }

    fn class_profile(_: &String) -> DeploymentProfile {
        DeploymentProfile::Bluefield
    }
}

fn snapshot(generation: u64, issued_at_ms: u64) -> RevocationFeed {
    RevocationFeed {
        cluster_id: CLUSTER,
        trust_domain: "dev-probe".to_owned(),
        generation,
        base_generation: 0,
        issued_at_ms,
        entries: Vec::new(),
        trust_bundle_generation: 1,
        heartbeat: true,
    }
}

#[test]
fn a_test_signs_and_rewrites_a_feed_file_that_the_consumer_view_accepts() {
    let pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
            .unwrap();
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
    let public = key.public_key().as_ref().to_vec();
    let signer: AdmissionSigner<Ty> = AdmissionSigner::new(
        SelfApprovalGuard::new(HOST, (HOST, "verifier"), (HOST, "worker")),
        MEMBER,
        key,
    );
    let members = [MemberKey {
        member_id: MEMBER,
        public_key: &public,
    }];
    let dir: PathBuf = std::env::temp_dir().join(format!("kms-feed-probe-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("feed.v1");
    let t0 = 1_793_577_600_000u64;

    std::fs::write(&file, signer.sign_feed(&snapshot(1, t0)).unwrap()).unwrap();
    let mut view = RevocationView::new("dev-probe", CLUSTER);
    assert_eq!(
        view.apply_at(&std::fs::read(&file).unwrap(), &members, t0, 5_000)
            .unwrap(),
        1
    );
    assert!(view.is_fresh(t0 + STALE_MS, STALE_MS));
    assert!(
        !view.is_fresh(t0 + STALE_MS + 1, STALE_MS),
        "stale past 120 s"
    );

    // the rewrite: a later snapshot replaces the file and refreshes the same view
    let t1 = t0 + 100_000;
    std::fs::write(&file, signer.sign_feed(&snapshot(2, t1)).unwrap()).unwrap();
    assert_eq!(
        view.apply_at(&std::fs::read(&file).unwrap(), &members, t1, 5_000)
            .unwrap(),
        2
    );
    assert!(view.is_fresh(t1 + STALE_MS, STALE_MS));

    // another member's key never verifies the file
    let other =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
            .unwrap();
    let other = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, other.as_ref()).unwrap();
    let other_pub = other.public_key().as_ref().to_vec();
    let mut fresh = RevocationView::new("dev-probe", CLUSTER);
    assert!(
        fresh
            .apply_at(
                &std::fs::read(&file).unwrap(),
                &[MemberKey {
                    member_id: MEMBER,
                    public_key: &other_pub
                }],
                t1,
                5_000
            )
            .is_err()
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
