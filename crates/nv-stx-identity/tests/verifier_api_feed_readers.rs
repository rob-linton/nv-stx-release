//! `MkPinnedClientVerifier::caller` (SEAM-13 INV-ID-44): which development-root `svc` leaf may open a `verifier.api`
//! session, and as what. nv-stx-kms reads the revocation feed with its `svc` leaf of role `kms` (SEAM-13 §2, SEAM-12
//! E-19; WP-D3-14 task 6 slice 3c), so `kms` is a feed reader beside `lb` and `storage`; every other role but `agent`
//! is refused.
//!
//! The expected caller of every role the development root issues is written out below by hand, never read from
//! `FEED_READER_ROLES`, so a wrong edit to that list fails here.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use rustls::pki_types::{CertificateDer, UnixTime};

use nv_stx_identity::cert::IssueTime;
use nv_stx_identity::cert::dev_root::{DEV_ROOT_ROLES, DevRoot, pop_message};
use nv_stx_identity::node::NodeFingerprint;
use nv_stx_identity::tls::mgmt::MgmtPin;
use nv_stx_identity::tls::verifier_api::{MkPinnedClientVerifier, VerifierCaller};
use nv_stx_types::ServiceRole;
use nv_stx_types::id::NodeId;

struct Tmp(PathBuf);
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn tmp() -> Tmp {
    static N: AtomicU32 = AtomicU32::new(0);
    let base = std::env::temp_dir().join(format!(
        "nvstx-feed-readers-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    Tmp(base)
}

#[allow(
    clippy::disallowed_methods,
    reason = "the leaves must be valid on the clock the verifier judges them with (UnixTime::now)"
)]
fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn node(b: u8) -> NodeId {
    NodeId::from_bytes([b; 16]).unwrap()
}

fn leaf(root: &DevRoot, node: &NodeId, role: ServiceRole) -> CertificateDer<'static> {
    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, doc.as_ref()).unwrap();
    let nonce = root.nonce().unwrap();
    let pop = key
        .sign(&rng, &pop_message(root.trust_domain(), node, role, &nonce))
        .unwrap();
    root.issue(
        key.public_key().as_ref(),
        pop.as_ref(),
        node,
        role,
        &nonce,
        IssueTime(now_s() - 60),
    )
    .unwrap()
    .cert_der
}

/// ALLOW: an associated node's `kms` leaf is a feed reader (as `lb` and `storage` are), its `agent` leaf the agent.
/// DENY: every other role of the same root and node, and a `kms` leaf of a node with no association.
#[test]
fn a_kms_svc_leaf_reads_the_feed_and_no_other_role_is_added() {
    let t = tmp();
    let root = DevRoot::create(&t.0.join("dev-identity"), IssueTime(now_s() - 3_600)).unwrap();
    let (a, b) = (node(0x0a), node(0x0b));
    let pin = MgmtPin {
        node_id: a,
        fingerprint: NodeFingerprint::compute(a.as_bytes(), b"test mk spki").unwrap(),
    };
    let verifier = MkPinnedClientVerifier::new(vec![pin])
        .with_agent_root(&root.certificate(), root.trust_domain())
        .unwrap();
    let now = UnixTime::now();
    let expected = |role: ServiceRole| match role {
        ServiceRole::Agent => Some(VerifierCaller::Agent(a)),
        ServiceRole::Lb | ServiceRole::Storage | ServiceRole::Kms => {
            Some(VerifierCaller::FeedReader(a, role))
        }
        _ => None,
    };
    assert!(
        DEV_ROOT_ROLES.contains(&ServiceRole::Kms),
        "harness: the development root issues kms leaves"
    );
    for role in DEV_ROOT_ROLES {
        let got = verifier.caller(&[leaf(&root, &a, role)], now);
        assert_eq!(got, expected(role), "{role:?}");
    }
    // DENY: the same role on a node the administrator never associated
    assert_eq!(
        verifier.caller(&[leaf(&root, &b, ServiceRole::Kms)], now),
        None
    );
}
