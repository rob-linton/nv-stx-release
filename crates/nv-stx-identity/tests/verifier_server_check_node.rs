//! `VerifierServerCheck::for_node` (SEAM-13 §3.3 item 8, r11): a restart-read answer counts for voter M only over a
//! session whose server leaf names M's node. DENY: the right root, role and domain but another node; a non-verifier
//! leaf of M's node. ALLOW: M's own verifier leaf, and the unbound check (`new`) still accepts any verifier node.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};

use nv_stx_identity::cert::IssueTime;
use nv_stx_identity::cert::dev_root::{DevRoot, pop_message};
use nv_stx_identity::tls::verifier_api::VerifierServerCheck;
use nv_stx_types::ServiceRole;
use nv_stx_types::id::NodeId;

struct Tmp(PathBuf);
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[allow(
    clippy::disallowed_methods,
    reason = "the leaves must be valid on the clock the check judges them with (UnixTime::now)"
)]
fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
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

#[test]
fn a_member_bound_check_accepts_only_that_members_verifier_leaf() {
    static N: AtomicU32 = AtomicU32::new(0);
    let t = Tmp(std::env::temp_dir().join(format!(
        "nvstx-vsc-node-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    )));
    let _ = fs::remove_dir_all(&t.0);
    fs::create_dir_all(&t.0).unwrap();
    let root = DevRoot::create(&t.0.join("dev-identity"), IssueTime(now_s() - 3_600)).unwrap();
    let root_cert = root.certificate();
    let anchors = vec![
        webpki::anchor_from_trusted_cert(&root_cert)
            .unwrap()
            .to_owned(),
    ];
    let (m, other) = (
        NodeId::from_bytes([0x0a; 16]).unwrap(),
        NodeId::from_bytes([0x0b; 16]).unwrap(),
    );
    let td = root.trust_domain().to_owned();
    let bound = VerifierServerCheck::for_node(anchors.clone(), &td, m);
    let unbound = VerifierServerCheck::new(anchors, &td);
    let name = ServerName::try_from("verifier.invalid").unwrap();
    let check = |c: &VerifierServerCheck, l: &CertificateDer<'_>| {
        c.verify_server_cert(l, &[], &name, &[], UnixTime::now())
            .is_ok()
    };
    let own = leaf(&root, &m, ServiceRole::Verifier);
    let others = leaf(&root, &other, ServiceRole::Verifier);
    let not_verifier = leaf(&root, &m, ServiceRole::Storage);
    // ALLOW
    assert!(check(&bound, &own), "M's own verifier leaf");
    assert!(check(&unbound, &others), "the unbound check names no node");
    // DENY
    assert!(!check(&bound, &others), "another member's node");
    assert!(!check(&bound, &not_verifier), "not a verifier leaf");
}
