//! P5 of the product data path: `meta_identity::load`, storage's CP-019 meta-plane credential checked against P2's
//! signed bundle (SEAM-13 §3.1 `meta` plane, §3.15a product form, INV-ID-25, INV-ID-57, INV-ID-58).
//!
//! Each DENY is paired with the ALLOW of the same world: the provisioned meta credential loads.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

#[path = "support/cluster_pki.rs"]
mod pki;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
};
use nv_stx_identity::decision::codec::{NamespaceScope, Separation, ServiceScope, ServiceTerms};
use nv_stx_identity::decision::{AdmissionDecision, DecisionCommon, DecisionMode, sign_decision};
use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
use nv_stx_identity::meta_identity::{self, MetaIdentitySource};
use nv_stx_identity::peer_binding::leaf_spki_sha256;
use nv_stx_identity::service_identity::{self, ServiceIdentity, ServiceIdentitySource};
use nv_stx_identity::trust::{
    BundleMember, Capability, Plane, TrustBundleContent, cert_spki_sha256,
};
use nv_stx_types::ServiceRole;
use nv_stx_types::id::{ClusterId, NodeId};

const NOW_S: u64 = 1_800_000_000;
const NOW_MS: u64 = NOW_S * 1000;
const CLUSTER: [u8; 16] = [0x5C; 16];
const NODE: [u8; 16] = [0x3A; 16];
const OTHER_NODE: [u8; 16] = [0x3B; 16];
const MEMBER_ID: [u8; 16] = [0x4D; 16];
const TD: &str = "prod";

fn uri(td: &str, node: [u8; 16], role_q: &str) -> String {
    let cluster = ClusterId::from_bytes(CLUSTER).unwrap().to_text();
    let node = NodeId::from_bytes(node).unwrap().to_text();
    format!("nvstx://{td}/{cluster}/node/{node}/role/{role_q}")
}

fn key_pem(pkcs8_der: &[u8]) -> String {
    pki::cert_pem(pkcs8_der).replace("CERTIFICATE", "PRIVATE KEY")
}

struct World {
    root: pki::Ca,
    svc_ca: pki::Ca,
    meta_ca: pki::Ca,
    member: EcdsaKeyPair,
    member_cert: Vec<u8>,
    dir: PathBuf,
}

impl World {
    fn new(tag: &str) -> Self {
        let root = pki::new_root(NOW_S - 3600, NOW_S + 86_400 * 365).unwrap();
        let svc_ca = root
            .issue_ca(pki::SVC_CA_CN, NOW_S - 3600, NOW_S + 86_400 * 30)
            .unwrap();
        let meta_ca = root
            .issue_ca("nv-stx meta issuing CA", NOW_S - 3600, NOW_S + 86_400 * 30)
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
        let dir = std::env::temp_dir().join(format!("nvstx-meta-id-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self {
            root,
            svc_ca,
            meta_ca,
            member,
            member_cert,
            dir,
        }
    }

    fn content(&self, meta: bool) -> TrustBundleContent {
        let mut planes = vec![(Plane::Svc, vec![self.svc_ca.cert_der().to_vec()])];
        if meta {
            planes.push((Plane::Meta, vec![self.meta_ca.cert_der().to_vec()]));
        }
        TrustBundleContent {
            trust_domain: TD.to_owned(),
            cluster_id: CLUSTER,
            generation: 3,
            issued_at_ms: NOW_MS,
            planes,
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

    fn decision(&self, spki: [u8; 32]) -> AdmissionDecision {
        AdmissionDecision {
            common: DecisionCommon {
                admission_id: [0xA1; 16],
                generation: 1,
                trust_domain: TD.to_owned(),
                cluster_id: CLUSTER,
                node_id: NODE,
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
                mode: DecisionMode::Production,
                extensions: Vec::new(),
                separation: Separation::Host,
                trust_root: None,
            },
            service: Some(ServiceTerms {
                device_decision: ([0xD1; 16], 1),
                role: u64::from(ServiceRole::Storage.code()),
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
                instance_id: None,
            }),
        }
    }

    /// P2's storage identity under a bundle with (`meta`) or without a meta plane.
    fn service(&self, meta: bool) -> ServiceIdentity {
        let store_dir = self.dir.join(format!("svc-keys-{meta}"));
        let store = FileKeyStore::create(&store_dir).unwrap();
        let spki = store.generate("svc").unwrap();
        let leaf = self
            .svc_ca
            .issue_leaf(
                pki::p256_point(&spki).unwrap(),
                "storage",
                Some(&uri(TD, NODE, "storage")),
                NOW_S - 300,
                NOW_S + 86_400,
            )
            .unwrap();
        let src = ServiceIdentitySource {
            root_spki_sha256: self.root.pin().unwrap(),
            trust_bundle: self.dir.join(format!("bundle-{meta}")),
            service_cert_chain: self.dir.join(format!("svc-chain-{meta}.pem")),
            key_store: store_dir,
            key_name: "svc".to_owned(),
            admission_result: self.dir.join(format!("decision-{meta}")),
            min_bundle_generation: 0,
        };
        fs::write(
            &src.trust_bundle,
            self.root.sign_bundle(&self.content(meta)).unwrap(),
        )
        .unwrap();
        fs::write(&src.service_cert_chain, pki::cert_pem(&leaf)).unwrap();
        let d = self.decision(leaf_spki_sha256(&leaf).unwrap());
        let signed = sign_decision(&d, |tbs| {
            self.member
                .sign(&SystemRandom::new(), tbs)
                .ok()
                .map(|s| s.as_ref().to_vec())
        })
        .unwrap();
        fs::write(&src.admission_result, signed).unwrap();
        service_identity::load(&src, ServiceRole::Storage, NOW_MS).unwrap()
    }

    /// A fresh P-256 key, written as a 0600 PKCS#8 PEM file `name`; returns (path, public point).
    fn key(&self, name: &str) -> (PathBuf, Vec<u8>) {
        let doc =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
                .unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, doc.as_ref()).unwrap();
        let path = self.dir.join(name);
        fs::write(&path, key_pem(doc.as_ref())).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        (path, pair.public_key().as_ref().to_vec())
    }

    /// The provisioned meta credential: the meta plane's CA file, a `storage/q/cp-019` leaf from the meta CA and its key.
    fn meta(&self, tag: &str) -> MetaIdentitySource {
        let (key, point) = self.key(&format!("meta-{tag}.key"));
        let leaf = self
            .meta_ca
            .issue_leaf(
                &point,
                "storage-meta",
                Some(&uri(TD, NODE, "storage/q/cp-019")),
                NOW_S - 300,
                NOW_S + 86_400,
            )
            .unwrap();
        let src = MetaIdentitySource {
            ca: self.dir.join(format!("meta-ca-{tag}.pem")),
            cert_chain: self.dir.join(format!("meta-chain-{tag}.pem")),
            key,
        };
        fs::write(&src.ca, pki::cert_pem(self.meta_ca.cert_der())).unwrap();
        fs::write(&src.cert_chain, pki::cert_pem(&leaf)).unwrap();
        src
    }

    /// A leaf from `ca` for `point` naming `node` and `role_q`.
    fn leaf(&self, ca: &pki::Ca, point: &[u8], td: &str, node: [u8; 16], role_q: &str) -> Vec<u8> {
        ca.issue_leaf(
            point,
            "x",
            Some(&uri(td, node, role_q)),
            NOW_S - 300,
            NOW_S + 86_400,
        )
        .unwrap()
    }
}

fn code_of(src: &MetaIdentitySource, svc: &ServiceIdentity) -> (&'static str, IdCode) {
    let e =
        meta_identity::load(src, svc, ServiceRole::Storage, NOW_MS).expect_err("must be refused");
    (e.input, e.code)
}

fn key_point(src: &MetaIdentitySource) -> Vec<u8> {
    let pem = fs::read(&src.key).unwrap();
    let der = rustls::pki_types::PrivatePkcs8KeyDer::from_pem_slice(&pem).unwrap();
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, der.secret_pkcs8_der())
        .unwrap()
        .public_key()
        .as_ref()
        .to_vec()
}

use rustls::pki_types::pem::PemObject;

/// ALLOW: the provisioned meta credential loads, and its CA file is the bundle's meta plane only (never the svc plane).
#[test]
fn allow_the_provisioned_meta_credential_loads() {
    let w = World::new("allow");
    let svc = w.service(true);
    let src = w.meta("ok");
    let m = meta_identity::load(&src, &svc, ServiceRole::Storage, NOW_MS).unwrap();
    assert_eq!(m.ca(), src.ca.as_path());
    assert_eq!(m.cert_chain(), src.cert_chain.as_path());
    assert_eq!(m.key(), src.key.as_path());
    assert_eq!(
        svc.bundle().plane(Plane::Meta),
        [w.meta_ca.cert_der().to_vec()]
    );
}

/// DENY: a bundle with no meta plane; a CA file that is the svc plane, or the meta plane plus an extra CA.
#[test]
fn deny_a_ca_file_that_is_not_exactly_the_meta_plane() {
    let w = World::new("ca");
    let src = w.meta("ca");
    let no_meta = w.service(false);
    assert_eq!(
        code_of(&src, &no_meta),
        ("trust_bundle", IdCode::CertChainInvalid)
    );

    let svc = w.service(true);
    fs::write(&src.ca, pki::cert_pem(w.svc_ca.cert_der())).unwrap();
    assert_eq!(code_of(&src, &svc), ("ca", IdCode::CertChainInvalid));
    let both = pki::cert_pem(w.meta_ca.cert_der()) + &pki::cert_pem(w.svc_ca.cert_der());
    fs::write(&src.ca, both).unwrap();
    assert_eq!(code_of(&src, &svc), ("ca", IdCode::CertChainInvalid));

    fs::write(&src.ca, pki::cert_pem(w.meta_ca.cert_der())).unwrap();
    meta_identity::load(&src, &svc, ServiceRole::Storage, NOW_MS).unwrap();
}

/// DENY: a meta chain from the svc CA (INV-ID-25: the planes never cross); an expired one; another trust domain;
/// another node; a plain storage leaf with no `cp-019` qualifier; an lb meta leaf.
#[test]
fn deny_a_chain_outside_the_meta_plane_or_this_client() {
    let w = World::new("chain");
    let svc = w.service(true);
    let src = w.meta("chain");
    let point = key_point(&src);

    let cases: [(Vec<u8>, &str, IdCode); 5] = [
        (
            w.leaf(&w.svc_ca, &point, TD, NODE, "storage/q/cp-019"),
            "svc-plane CA",
            IdCode::CertChainInvalid,
        ),
        (
            w.leaf(
                &w.meta_ca,
                &point,
                "dev-0123456789abcdef",
                NODE,
                "storage/q/cp-019",
            ),
            "dev trust domain",
            IdCode::TrustDomainMismatch,
        ),
        (
            w.leaf(&w.meta_ca, &point, TD, OTHER_NODE, "storage/q/cp-019"),
            "another node",
            IdCode::RoleMismatch,
        ),
        (
            w.leaf(&w.meta_ca, &point, TD, NODE, "storage"),
            "no qualifier",
            IdCode::RoleMismatch,
        ),
        (
            w.leaf(&w.meta_ca, &point, TD, NODE, "lb/q/cp-019"),
            "lb role",
            IdCode::RoleMismatch,
        ),
    ];
    for (leaf, what, code) in cases {
        fs::write(&src.cert_chain, pki::cert_pem(&leaf)).unwrap();
        assert_eq!(code_of(&src, &svc), ("cert_chain", code), "{what}");
    }

    let expired = w
        .meta_ca
        .issue_leaf(
            &point,
            "x",
            Some(&uri(TD, NODE, "storage/q/cp-019")),
            NOW_S - 86_400,
            NOW_S - 3600,
        )
        .unwrap();
    fs::write(&src.cert_chain, pki::cert_pem(&expired)).unwrap();
    assert_eq!(code_of(&src, &svc), ("cert_chain", IdCode::CertExpired));

    let good = w.leaf(&w.meta_ca, &point, TD, NODE, "storage/q/cp-019");
    fs::write(&src.cert_chain, pki::cert_pem(&good)).unwrap();
    meta_identity::load(&src, &svc, ServiceRole::Storage, NOW_MS).unwrap();
}

/// DENY: a key that is not the meta leaf's (A4); a group-readable key file; a symlinked key file; a key file with no
/// `PRIVATE KEY` section.
#[test]
fn deny_a_key_file_that_is_not_the_leafs_or_not_private() {
    let w = World::new("key");
    let svc = w.service(true);
    let src = w.meta("key");
    let good = fs::read(&src.key).unwrap();

    let (other, _) = w.key("other.key");
    let mut swapped = src.clone();
    swapped.key = other;
    assert_eq!(
        code_of(&swapped, &svc),
        ("key", IdCode::KeyPossessionFailed)
    );

    fs::set_permissions(&src.key, fs::Permissions::from_mode(0o640)).unwrap();
    assert_eq!(code_of(&src, &svc), ("key", IdCode::KeyPossessionFailed));
    fs::set_permissions(&src.key, fs::Permissions::from_mode(0o600)).unwrap();

    let real = w.dir.join("real.key");
    fs::write(&real, &good).unwrap();
    fs::set_permissions(&real, fs::Permissions::from_mode(0o600)).unwrap();
    let mut linked = src.clone();
    linked.key = w.dir.join("linked.key");
    std::os::unix::fs::symlink(&real, &linked.key).unwrap();
    assert_eq!(code_of(&linked, &svc), ("key", IdCode::KeyPossessionFailed));

    let mut no_key = src.clone();
    no_key.key = w.dir.join("cert-only.key");
    fs::write(&no_key.key, pki::cert_pem(w.meta_ca.cert_der())).unwrap();
    fs::set_permissions(&no_key.key, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(code_of(&no_key, &svc), ("key", IdCode::KeyPossessionFailed));

    meta_identity::load(&src, &svc, ServiceRole::Storage, NOW_MS).unwrap();
}

/// The FileKeyStore's own key is not usable as the meta key file (it is DER, not PEM): a product store key is never
/// handed to CP-019 by mistake.
#[test]
fn deny_a_key_store_file_as_the_meta_key() {
    let w = World::new("store");
    let svc = w.service(true);
    let src = w.meta("store");
    let store = FileKeyStore::create(w.dir.join("ks")).unwrap();
    let _ = store.generate("meta").unwrap();
    let mut p8 = src.clone();
    p8.key = nv_stx_identity::keystore::key_path(&store, "meta");
    assert_eq!(code_of(&p8, &svc), ("key", IdCode::KeyPossessionFailed));
}
