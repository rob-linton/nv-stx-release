//! P3a of the product data path: storage's [`Identity`] from the product `identity.store` (the signed SEAM-13 §3.4
//! trust bundle) and the lb checks on it, at an injected clock (SEAM-06 trusted time is P8). Every DENY departs from
//! its ALLOW by one input.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

#[path = "../../../../crates/nv-stx-identity/tests/support/cluster_pki.rs"]
mod pki;

use std::fs;
use std::path::PathBuf;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_identity::cert::UnixTime;
use nv_stx_identity::decision::codec::{NamespaceScope, Separation, ServiceScope, ServiceTerms};
use nv_stx_identity::decision::{AdmissionDecision, DecisionCommon, DecisionMode, sign_decision};
use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
use nv_stx_identity::peer_binding::leaf_spki_sha256;
use nv_stx_identity::trust::{
    BundleMember, Capability, Plane, TrustBundleContent, cert_spki_sha256,
};
use nv_stx_types::id::{ClusterId, NodeId};

use super::{Identity, KEY_NAME, verify_lb_credentials};
use crate::config::IdentityStore;

const NOW_S: u64 = 1_800_000_000;
const NOW_MS: u64 = NOW_S * 1000;
const CLUSTER: [u8; 16] = [0x5C; 16];
const STORAGE_NODE: [u8; 16] = [0x3A; 16];
const LB_NODE: [u8; 16] = [0x3B; 16];
const MEMBER_ID: [u8; 16] = [0x4D; 16];
const TD: &str = "prod";

fn at_now() -> (u64, UnixTime) {
    (
        NOW_MS,
        UnixTime::since_unix_epoch(core::time::Duration::from_millis(NOW_MS)),
    )
}

/// Two days on: every decision here has expired (they last one day).
fn two_days_on() -> (u64, UnixTime) {
    let ms = NOW_MS + 2 * 86_400_000;
    (
        ms,
        UnixTime::since_unix_epoch(core::time::Duration::from_millis(ms)),
    )
}

fn uri(node: [u8; 16], role: &str) -> String {
    let cluster = ClusterId::from_bytes(CLUSTER).unwrap().to_text();
    let node = NodeId::from_bytes(node).unwrap().to_text();
    format!("nvstx://{TD}/{cluster}/node/{node}/role/{role}")
}

/// One provisioned cluster: its root, svc CA, a second svc CA (`next`), the admission member and its key.
struct World {
    root: pki::Ca,
    svc_ca: pki::Ca,
    next_ca: pki::Ca,
    member: EcdsaKeyPair,
    member_cert: Vec<u8>,
    dir: PathBuf,
}

impl World {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("nvstx-p3a-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let root = pki::new_root(NOW_S - 3600, NOW_S + 86_400 * 365).unwrap();
        let svc_ca = root
            .issue_ca(pki::SVC_CA_CN, NOW_S - 3600, NOW_S + 86_400 * 30)
            .unwrap();
        let next_ca = root
            .issue_ca("svc-next", NOW_S - 3600, NOW_S + 86_400 * 30)
            .unwrap();
        let member = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let member_cert = root
            .issue_leaf(
                member.public_key().as_ref(),
                "member",
                None,
                NOW_S - 3600,
                NOW_S + 86_400 * 30,
            )
            .unwrap();
        Self {
            root,
            svc_ca,
            next_ca,
            member,
            member_cert,
            dir,
        }
    }

    /// Both svc CAs, nothing retired, one member signing decisions and the feed.
    fn content(&self) -> TrustBundleContent {
        TrustBundleContent {
            trust_domain: TD.to_owned(),
            cluster_id: CLUSTER,
            generation: 3,
            issued_at_ms: NOW_MS,
            planes: vec![(
                Plane::Svc,
                vec![
                    self.svc_ca.cert_der().to_vec(),
                    self.next_ca.cert_der().to_vec(),
                ],
            )],
            members: vec![BundleMember {
                id: MEMBER_ID,
                node: [0x11; 16],
                cert: self.member_cert.clone(),
                capabilities: vec![Capability::AdmissionSign, Capability::FeedSign],
            }],
            feed_signers: vec![cert_spki_sha256(&self.member_cert).unwrap()],
            retired: Vec::new(),
            min_peer_bundle: 1,
            nvidia_roots: Vec::new(),
        }
    }

    fn decision(
        &self,
        role: u16,
        spki: [u8; 32],
        node: [u8; 16],
        mode: DecisionMode,
    ) -> AdmissionDecision {
        AdmissionDecision {
            common: DecisionCommon {
                admission_id: [0xA1; 16],
                generation: 1,
                trust_domain: TD.to_owned(),
                cluster_id: CLUSTER,
                node_id: node,
                key_epoch: 1,
                hardware_class: "generic-host".to_owned(),
                evidence_digest: [0; 32],
                challenge_id: [0xC2; 16],
                claims: Vec::new(),
                policy: ([0xB1; 16], 1),
                reference_set: ([0xB2; 16], 1),
                collateral_generation: 1,
                verifier: (MEMBER_ID, "provision".to_owned()),
                issued_at_ms: NOW_MS - 1000,
                not_after_ms: NOW_MS + 86_400_000,
                audience: vec!["peers".to_owned()],
                mode,
                extensions: Vec::new(),
                separation: Separation::Host,
                trust_root: None,
            },
            service: Some(ServiceTerms {
                device_decision: ([0xD1; 16], 1),
                role: u64::from(role),
                qualifier: None,
                service_key_spki_sha256: spki,
                cert_serial: Vec::new(),
                software: Vec::new(),
                scope: ServiceScope {
                    pools: Vec::new(),
                    namespaces: NamespaceScope::Pool,
                    scope_generation: 1,
                },
                config_generation: 1,
                development_epoch: 1,
            }),
        }
    }

    fn sign(&self, key: &EcdsaKeyPair, d: &AdmissionDecision) -> Vec<u8> {
        sign_decision(d, |tbs| {
            key.sign(&SystemRandom::new(), tbs)
                .ok()
                .map(|s| s.as_ref().to_vec())
        })
        .unwrap()
    }

    /// Storage's `identity.store`, provisioned as the provisioning example does, under bundle `content`.
    fn storage(&self, content: &TrustBundleContent) -> IdentityStore {
        let store_dir = self.dir.join("keys");
        let store = FileKeyStore::create(&store_dir).unwrap();
        let spki = store.generate(KEY_NAME).unwrap();
        let point = pki::p256_point(&spki).unwrap().to_vec();
        let leaf = self
            .svc_ca
            .issue_leaf(
                &point,
                "storage",
                Some(&uri(STORAGE_NODE, "storage")),
                NOW_S - 300,
                NOW_S + 86_400,
            )
            .unwrap();
        let s = IdentityStore {
            root_spki_sha256: self.root.pin().unwrap(),
            trust_bundle: self.dir.join("bundle"),
            service_cert_chain: self.dir.join("chain.pem"),
            key_store: store_dir,
            admission_result: self.dir.join("decision"),
        };
        fs::write(&s.trust_bundle, self.root.sign_bundle(content).unwrap()).unwrap();
        fs::write(&s.service_cert_chain, pki::cert_pem(&leaf)).unwrap();
        let d = self.decision(
            super::STORAGE_ROLE,
            leaf_spki_sha256(&leaf).unwrap(),
            STORAGE_NODE,
            DecisionMode::Production,
        );
        fs::write(&s.admission_result, self.sign(&self.member, &d)).unwrap();
        s
    }

    /// An lb's chain (from `ca`) and its decision for `role`, signed by `signer` in `mode`.
    fn lb(
        &self,
        ca: &pki::Ca,
        role: u16,
        signer: &EcdsaKeyPair,
        mode: DecisionMode,
    ) -> (Vec<Vec<u8>>, Vec<u8>) {
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let leaf = ca
            .issue_leaf(
                key.public_key().as_ref(),
                "lb",
                Some(&uri(LB_NODE, "lb")),
                NOW_S - 300,
                NOW_S + 86_400,
            )
            .unwrap();
        let d = self.decision(role, leaf_spki_sha256(&leaf).unwrap(), LB_NODE, mode);
        (vec![leaf], self.sign(signer, &d))
    }
}

fn id_code(
    r: Result<(Vec<u8>, nv_stx_identity::decision::VerifiedDecision), super::Refusal>,
) -> String {
    match r {
        Ok(_) => "accepted".to_owned(),
        Err((_, e)) => format!("{:?}", e.code()),
    }
}

fn code(c: IdCode) -> String {
    format!("{:?}", super::id_refusal(c).1.code())
}

/// ALLOW: storage's provisioned product identity loads at the injected time, takes the bundle's generation, and its own
/// admission verifies again now (M4). DENY: the same store at a clock past its decision, and an lb identity's store
/// loaded as storage.
#[test]
fn product_identity_loads_at_the_injected_time_only() {
    let w = World::new("load");
    let s = w.storage(&w.content());
    let ident = Identity::load_product(&s, at_now, "test").unwrap();
    assert_eq!(ident.bundle_generation, 3);
    assert!(ident.peers.require_production);
    let own = ident.own_admission().admitted_now().unwrap();
    assert_eq!(own.admission.as_bytes(), &[0xA1; 16]);
    assert_eq!(own.service.node.as_bytes(), &STORAGE_NODE);

    let late = Identity::load_product(&s, two_days_on, "test").unwrap_err();
    assert!(
        late.0.starts_with("identity.store.service_cert_chain"),
        "{late}"
    );

    // an lb's decision in storage's admission file
    let (chain, lb_decision) = w.lb(
        &w.svc_ca,
        super::LB_ROLE,
        &w.member,
        DecisionMode::Production,
    );
    drop(chain);
    fs::write(&s.admission_result, lb_decision).unwrap();
    let other = Identity::load_product(&s, at_now, "test").unwrap_err();
    assert!(
        other.0.starts_with("identity.store.admission_result"),
        "{other}"
    );
}

/// #1745 M4: DENY, an admission that has expired since the load refuses the recovery mint (the clock moves on the same
/// identity). ALLOW is [`product_identity_loads_at_the_injected_time_only`]'s `admitted_now`.
#[test]
fn the_own_admission_probe_refuses_an_expired_admission() {
    let w = World::new("m4");
    let s = w.storage(&w.content());
    let mut ident = Identity::load_product(&s, at_now, "test").unwrap();
    assert!(ident.own_admission().admitted_now().is_ok());
    ident.clock = two_days_on;
    assert_eq!(
        ident.own_admission().admitted_now(),
        Err(crate::own_admission::NotAdmitted::Expired)
    );
}

/// The lb checks on a product identity. ALLOW: an lb chain under the svc plane with a member's production decision.
/// DENY, one input each: an lb leaf from a retired svc CA, a decision signed by a non-member, a development decision in
/// a production domain, and a Storage decision presented by the lb.
#[test]
fn lb_checks_on_the_product_identity() {
    let w = World::new("peers");
    let mut content = w.content();
    let s = w.storage(&content);
    let ident = Identity::load_product(&s, at_now, "test").unwrap();
    let prod = DecisionMode::Production;

    let (chain, d) = w.lb(&w.next_ca, super::LB_ROLE, &w.member, prod);
    assert_eq!(
        id_code(verify_lb_credentials(&ident, &chain, &d)),
        "accepted"
    );

    // the bundle retires next_ca: storage reloads, and the same lb is refused
    content.retired = vec![cert_spki_sha256(w.next_ca.cert_der()).unwrap()];
    fs::write(&s.trust_bundle, w.root.sign_bundle(&content).unwrap()).unwrap();
    let retired = Identity::load_product(&s, at_now, "test").unwrap();
    assert_eq!(
        id_code(verify_lb_credentials(&retired, &chain, &d)),
        code(IdCode::CertChainInvalid)
    );

    let rogue = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let (chain, d) = w.lb(&w.svc_ca, super::LB_ROLE, &rogue, prod);
    assert_ne!(
        id_code(verify_lb_credentials(&ident, &chain, &d)),
        "accepted"
    );

    let (chain, d) = w.lb(
        &w.svc_ca,
        super::LB_ROLE,
        &w.member,
        DecisionMode::Development,
    );
    assert_ne!(
        id_code(verify_lb_credentials(&ident, &chain, &d)),
        "accepted"
    );

    let (chain, d) = w.lb(&w.svc_ca, super::STORAGE_ROLE, &w.member, prod);
    assert_eq!(
        id_code(verify_lb_credentials(&ident, &chain, &d)),
        format!("{:?}", super::role_mismatch().1.code())
    );
}
