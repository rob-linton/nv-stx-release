//! The product identity source (SEAM-13 §3.4 trust bundle and `service_identity::load`; P2 of the product data path).
//! Every DENY has its ALLOW: [`allow_the_provisioned_identity_loads`] is the legitimate case each refusal departs from by
//! one input.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

#[path = "support/cluster_pki.rs"]
mod pki;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_identity::decision::codec::{NamespaceScope, Separation, ServiceScope, ServiceTerms};
use nv_stx_identity::decision::{AdmissionDecision, DecisionCommon, DecisionMode, sign_decision};
use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
use nv_stx_identity::peer_binding::leaf_spki_sha256;
use nv_stx_identity::service_identity::{ServiceIdentitySource, load};
use nv_stx_identity::trust::{
    BundleMember, Capability, Plane, TrustBundleContent, TrustBundleError, cert_spki_sha256,
    verify_trust_bundle,
};
use nv_stx_types::ServiceRole;
use nv_stx_types::id::{ClusterId, NodeId};

const NOW_S: u64 = 1_800_000_000;
const NOW_MS: u64 = NOW_S * 1000;
const CLUSTER: [u8; 16] = [0x5C; 16];
const NODE: [u8; 16] = [0x3A; 16];
const MEMBER_ID: [u8; 16] = [0x4D; 16];
const KEY: &str = "svc";

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nvstx-product-id-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn uri(td: &str, node: [u8; 16], role: &str) -> String {
    let cluster = ClusterId::from_bytes(CLUSTER).unwrap().to_text();
    let node = NodeId::from_bytes(node).unwrap().to_text();
    format!("nvstx://{td}/{cluster}/node/{node}/role/{role}")
}

/// One provisioned cluster and one service identity, with every knob a test turns.
struct World {
    td: String,
    root: pki::Ca,
    svc_ca: pki::Ca,
    member: EcdsaKeyPair,
    member_cert: Vec<u8>,
    dir: PathBuf,
}

impl World {
    fn new(tag: &str, td: &str) -> Self {
        let root = pki::new_root(NOW_S - 3600, NOW_S + 86_400 * 365).unwrap();
        let svc_ca = root
            .issue_ca(pki::SVC_CA_CN, NOW_S - 3600, NOW_S + 86_400 * 30)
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
            td: td.to_owned(),
            root,
            svc_ca,
            member,
            member_cert,
            dir: scratch(tag),
        }
    }

    fn content(&self) -> TrustBundleContent {
        let member_spki = cert_spki_sha256(&self.member_cert).unwrap();
        TrustBundleContent {
            trust_domain: self.td.clone(),
            cluster_id: CLUSTER,
            generation: 3,
            issued_at_ms: NOW_MS,
            planes: vec![(Plane::Svc, vec![self.svc_ca.cert_der().to_vec()])],
            members: vec![BundleMember {
                id: MEMBER_ID,
                node: [0x11; 16],
                cert: self.member_cert.clone(),
                capabilities: vec![Capability::AdmissionSign, Capability::FeedSign],
            }],
            feed_signers: vec![member_spki],
            retired: Vec::new(),
            min_peer_bundle: 1,
            nvidia_roots: Vec::new(),
        }
    }

    fn decision(&self, role: ServiceRole, spki: [u8; 32], node: [u8; 16]) -> AdmissionDecision {
        AdmissionDecision {
            common: DecisionCommon {
                admission_id: [0xA1; 16],
                generation: 1,
                trust_domain: self.td.clone(),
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
                mode: if self.td.starts_with("dev-") {
                    DecisionMode::Development
                } else {
                    DecisionMode::Production
                },
                extensions: Vec::new(),
                separation: Separation::Host,
                trust_root: None,
            },
            service: Some(ServiceTerms {
                device_decision: ([0xD1; 16], 1),
                role: u64::from(role.code()),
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

    /// Provisions `role` exactly as the example does: key in the store, leaf from the svc CA, bundle, decision.
    fn provision(&self, role: ServiceRole, token: &str) -> ServiceIdentitySource {
        let store_dir = self.dir.join(format!("keys-{token}"));
        let store = FileKeyStore::create(&store_dir).unwrap();
        let spki = store.generate(KEY).unwrap();
        let point = pki::p256_point(&spki).unwrap().to_vec();
        let leaf = self
            .svc_ca
            .issue_leaf(
                &point,
                token,
                Some(&uri(&self.td, NODE, token)),
                NOW_S - 300,
                NOW_S + 86_400,
            )
            .unwrap();
        let src = ServiceIdentitySource {
            root_spki_sha256: self.root.pin().unwrap(),
            trust_bundle: self.dir.join(format!("bundle-{token}")),
            service_cert_chain: self.dir.join(format!("chain-{token}.pem")),
            key_store: store_dir,
            key_name: KEY.to_owned(),
            admission_result: self.dir.join(format!("decision-{token}")),
            min_bundle_generation: 0,
        };
        fs::write(
            &src.trust_bundle,
            self.root.sign_bundle(&self.content()).unwrap(),
        )
        .unwrap();
        fs::write(&src.service_cert_chain, pki::cert_pem(&leaf)).unwrap();
        let d = self.decision(role, leaf_spki_sha256(&leaf).unwrap(), NODE);
        fs::write(&src.admission_result, self.sign(&self.member, &d)).unwrap();
        src
    }
}

fn code_of(src: &ServiceIdentitySource, role: ServiceRole) -> (&'static str, IdCode) {
    let e = load(src, role, NOW_MS).expect_err("must be refused");
    (e.input, e.code)
}

/// ALLOW: a provisioned storage identity loads in `prod` and in a `dev-*` domain, with the bundle's generation, the
/// leaf's node, and the key in the role store.
#[test]
fn allow_the_provisioned_identity_loads() {
    for (tag, td) in [
        ("allow-prod", "prod"),
        ("allow-dev", "dev-0123456789abcdef"),
    ] {
        let w = World::new(tag, td);
        let src = w.provision(ServiceRole::Storage, "storage");
        let id = load(&src, ServiceRole::Storage, NOW_MS).unwrap();
        assert_eq!(id.bundle().generation(), 3);
        assert_eq!(id.bundle().trust_domain(), td);
        assert_eq!(*id.node_id().as_bytes(), NODE);
        assert_eq!(id.key_name(), KEY);
        assert_eq!(id.chain().len(), 1);
        assert!(!format!("{id:?}").contains("PRIVATE"));
    }
}

/// DENY: a bundle under another root (the pin is the only trust), a tampered bundle, a symlinked bundle and a bundle
/// below the held generation are refused. ALLOW: the same bundle at the held generation loads.
#[test]
fn deny_a_bundle_not_under_the_pinned_root_or_rolled_back() {
    let w = World::new("bundle", "prod");
    let mut src = w.provision(ServiceRole::Storage, "storage");
    let other = pki::new_root(NOW_S - 3600, NOW_S + 86_400).unwrap();
    let good = fs::read(&src.trust_bundle).unwrap();

    // another root signs the same content
    fs::write(&src.trust_bundle, other.sign_bundle(&w.content()).unwrap()).unwrap();
    assert_eq!(
        code_of(&src, ServiceRole::Storage),
        ("trust_bundle", IdCode::CertChainInvalid)
    );

    // one payload byte flipped under the right root
    let mut bad = good.clone();
    let at = bad.len() - 120;
    bad[at] ^= 0x01;
    fs::write(&src.trust_bundle, &bad).unwrap();
    assert_eq!(code_of(&src, ServiceRole::Storage).0, "trust_bundle");

    // a symlink to the good bundle
    let real = w.dir.join("real-bundle");
    fs::write(&real, &good).unwrap();
    fs::remove_file(&src.trust_bundle).unwrap();
    std::os::unix::fs::symlink(&real, &src.trust_bundle).unwrap();
    assert_eq!(code_of(&src, ServiceRole::Storage).0, "trust_bundle");
    fs::remove_file(&src.trust_bundle).unwrap();
    fs::write(&src.trust_bundle, &good).unwrap();

    // held generation 4 > the bundle's 3
    src.min_bundle_generation = 4;
    assert_eq!(
        code_of(&src, ServiceRole::Storage),
        ("trust_bundle", IdCode::FloorRollback)
    );
    src.min_bundle_generation = 3;
    load(&src, ServiceRole::Storage, NOW_MS).unwrap();
}

/// DENY: a chain from a CA outside the bundle's svc plane, and a leaf naming another trust domain. ALLOW is the
/// provisioned chain ([`allow_the_provisioned_identity_loads`]).
#[test]
fn deny_a_chain_outside_the_svc_plane_or_domain() {
    let w = World::new("chain", "prod");
    let src = w.provision(ServiceRole::Storage, "storage");
    let store = FileKeyStore::open(&src.key_store).unwrap();
    let point = pki::p256_point(&store.public_key_spki(KEY).unwrap())
        .unwrap()
        .to_vec();
    let rogue_ca = w
        .root
        .issue_ca("rogue", NOW_S - 3600, NOW_S + 86_400)
        .unwrap();
    let rogue = rogue_ca
        .issue_leaf(
            &point,
            "storage",
            Some(&uri("prod", NODE, "storage")),
            NOW_S - 300,
            NOW_S + 86_400,
        )
        .unwrap();
    fs::write(&src.service_cert_chain, pki::cert_pem(&rogue)).unwrap();
    assert_eq!(
        code_of(&src, ServiceRole::Storage),
        ("service_cert_chain", IdCode::CertChainInvalid)
    );

    let other_domain = w
        .svc_ca
        .issue_leaf(
            &point,
            "storage",
            Some(&uri("dev-0123456789abcdef", NODE, "storage")),
            NOW_S - 300,
            NOW_S + 86_400,
        )
        .unwrap();
    fs::write(&src.service_cert_chain, pki::cert_pem(&other_domain)).unwrap();
    assert_eq!(
        code_of(&src, ServiceRole::Storage),
        ("service_cert_chain", IdCode::TrustDomainMismatch)
    );
}

/// DENY: the key store's key is not the leaf's key (A4). ALLOW is the provisioned store.
#[test]
fn deny_a_key_that_is_not_the_leafs() {
    let w = World::new("key", "prod");
    let src = w.provision(ServiceRole::Storage, "storage");
    let other = w.provision(ServiceRole::Storage, "other");
    let mut swapped = src.clone();
    swapped.key_store = other.key_store.clone();
    assert_eq!(
        code_of(&swapped, ServiceRole::Storage),
        ("key_store", IdCode::KeyPossessionFailed)
    );
    // and a store that is group-readable is refused by the store itself
    let mut loose = src.clone();
    fs::set_permissions(&loose.key_store, fs::Permissions::from_mode(0o750)).unwrap();
    assert_eq!(code_of(&loose, ServiceRole::Storage).0, "key_store");
    fs::set_permissions(&loose.key_store, fs::Permissions::from_mode(0o700)).unwrap();
    loose.min_bundle_generation = 0;
    load(&loose, ServiceRole::Storage, NOW_MS).unwrap();
}

/// DENY: a decision signed by a key no bundle member holds; one for another role (the leaf and decision both say lb
/// while storage loads); one bound to another leaf; one naming another node; a development decision under `prod`.
#[test]
fn deny_a_decision_the_bundle_does_not_admit_for_this_service() {
    let w = World::new("decision", "prod");
    let src = w.provision(ServiceRole::Storage, "storage");
    let leaf = fs::read(&src.service_cert_chain).unwrap();
    let leaf = nv_stx_identity::cert::pem_certificates(&leaf).unwrap()[0]
        .as_ref()
        .to_vec();
    let spki = leaf_spki_sha256(&leaf).unwrap();
    let put = |d: &AdmissionDecision, key: &EcdsaKeyPair| {
        fs::write(&src.admission_result, w.sign(key, d)).unwrap()
    };

    let stranger = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    put(&w.decision(ServiceRole::Storage, spki, NODE), &stranger);
    assert_eq!(
        code_of(&src, ServiceRole::Storage),
        ("admission_result", IdCode::AdmissionMissing)
    );

    put(&w.decision(ServiceRole::Lb, spki, NODE), &w.member);
    assert_eq!(
        code_of(&src, ServiceRole::Storage),
        ("admission_result", IdCode::RoleMismatch)
    );

    put(
        &w.decision(ServiceRole::Storage, [0xEE; 32], NODE),
        &w.member,
    );
    assert_eq!(code_of(&src, ServiceRole::Storage).0, "admission_result");

    put(
        &w.decision(ServiceRole::Storage, spki, [0x77; 16]),
        &w.member,
    );
    assert_eq!(
        code_of(&src, ServiceRole::Storage),
        ("admission_result", IdCode::DeviceAssociationMismatch)
    );

    let mut dev = w.decision(ServiceRole::Storage, spki, NODE);
    dev.common.mode = DecisionMode::Development;
    put(&dev, &w.member);
    assert_eq!(
        code_of(&src, ServiceRole::Storage),
        ("admission_result", IdCode::DevelopmentModeForbidden)
    );

    // ALLOW: the right decision again
    put(&w.decision(ServiceRole::Storage, spki, NODE), &w.member);
    load(&src, ServiceRole::Storage, NOW_MS).unwrap();
}

/// DENY: a leaf naming lb loaded as storage. ALLOW: the same files load as lb.
#[test]
fn deny_another_roles_identity() {
    let w = World::new("role", "prod");
    let src = w.provision(ServiceRole::Lb, "lb");
    assert_eq!(
        code_of(&src, ServiceRole::Storage),
        ("service_cert_chain", IdCode::RoleMismatch)
    );
    load(&src, ServiceRole::Lb, NOW_MS).unwrap();
}

fn verify(
    w: &World,
    c: &TrustBundleContent,
) -> Result<nv_stx_identity::trust::VerifiedTrustBundle, TrustBundleError> {
    let bytes = w.root.sign_bundle(c)?;
    verify_trust_bundle(&bytes, &w.root.pin().unwrap())
}

/// The bundle's member rules. DENY: a member named twice, an empty member list, an unknown capability by schema; a
/// retired member and a feed-sign member outside `feed_signers` give no usable key. ALLOW: the plain bundle's member
/// signs decisions and the feed.
#[test]
fn bundle_member_keys_follow_capabilities_retired_and_feed_signers() {
    let w = World::new("members", "prod");
    let ok = verify(&w, &w.content()).unwrap();
    assert_eq!(ok.member_keys(Capability::AdmissionSign).len(), 1);
    assert_eq!(ok.member_keys(Capability::FeedSign).len(), 1);
    assert_eq!(ok.member_keys(Capability::IssueSvc).len(), 0);

    let mut twice = w.content();
    twice.members.push(twice.members[0].clone());
    assert_eq!(
        verify(&w, &twice).unwrap_err(),
        TrustBundleError::Malformed("member named twice")
    );

    let mut none = w.content();
    none.members.clear();
    assert!(verify(&w, &none).is_err());

    let mut retired = w.content();
    retired.retired = retired.feed_signers.clone();
    let r = verify(&w, &retired).unwrap();
    assert!(r.member_keys(Capability::AdmissionSign).is_empty());
    assert!(r.member_keys(Capability::FeedSign).is_empty());

    let mut unlisted = w.content();
    unlisted.feed_signers.clear();
    let u = verify(&w, &unlisted).unwrap();
    assert_eq!(u.member_keys(Capability::AdmissionSign).len(), 1);
    assert!(u.member_keys(Capability::FeedSign).is_empty());
}

/// DENY: a bundle signed ES256 by a P-256 "root", or carrying no root in x5chain, never verifies. ALLOW: the P-384 root.
#[test]
fn bundle_must_be_es384_under_the_root() {
    let w = World::new("alg", "prod");
    let p256_root = w.root.issue_ca("p256", NOW_S - 10, NOW_S + 10).unwrap();
    let pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &p256_root.pkcs8()).unwrap();
    let r = nv_stx_identity::trust::sign_trust_bundle(&w.content(), p256_root.cert_der(), |tbs| {
        pair.sign(&SystemRandom::new(), tbs)
            .ok()
            .map(|s| s.as_ref().to_vec())
    });
    assert!(r.is_err(), "an ES256 signature is not the ES384 v1 form");
    assert!(verify(&w, &w.content()).is_ok());
}
