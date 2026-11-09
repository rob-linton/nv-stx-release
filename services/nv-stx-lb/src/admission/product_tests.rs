//! P3a of the product data path: the lb's [`Identity`] from the product `identity.store` (the signed SEAM-13 §3.4 trust
//! bundle), at an injected clock (SEAM-06 trusted time is P8). The [`World`] is shared with the session's product tests.
//! Every DENY departs from its ALLOW by one input.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

#[path = "../../../../crates/nv-stx-identity/tests/support/cluster_pki.rs"]
pub(crate) mod pki;

use std::fs;
use std::path::PathBuf;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_identity::cert::UnixTime;
use nv_stx_identity::decision::codec::{NamespaceScope, Separation, ServiceScope, ServiceTerms};
use nv_stx_identity::decision::{AdmissionDecision, DecisionCommon, DecisionMode, sign_decision};
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
use nv_stx_identity::peer_binding::leaf_spki_sha256;
use nv_stx_identity::trust::{
    BundleMember, Capability, Plane, TrustBundleContent, cert_spki_sha256,
};
use nv_stx_types::id::{ClusterId, NodeId};
use nv_stx_types::topology::ServiceRole;

use super::{SERVICE_KEY_NAME, load_product};
use crate::config::IdentityStore;

pub(crate) const NOW_S: u64 = 1_800_000_000;
pub(crate) const NOW_MS: u64 = NOW_S * 1000;
const CLUSTER: [u8; 16] = [0x5C; 16];
const LB_NODE: [u8; 16] = [0x3B; 16];
const STORAGE_NODE: [u8; 16] = [0x3A; 16];
const MEMBER_ID: [u8; 16] = [0x4D; 16];
const TD: &str = "prod";

pub(crate) fn at_now() -> Option<(u64, UnixTime)> {
    Some((
        NOW_MS,
        UnixTime::since_unix_epoch(core::time::Duration::from_millis(NOW_MS)),
    ))
}

/// Two days on: every leaf and decision here has expired (they last one day).
pub(crate) fn two_days_on() -> Option<(u64, UnixTime)> {
    let ms = NOW_MS + 2 * 86_400_000;
    Some((
        ms,
        UnixTime::since_unix_epoch(core::time::Duration::from_millis(ms)),
    ))
}

fn uri(node: [u8; 16], role: &str) -> String {
    let cluster = ClusterId::from_bytes(CLUSTER).unwrap().to_text();
    let node = NodeId::from_bytes(node).unwrap().to_text();
    format!("nvstx://{TD}/{cluster}/node/{node}/role/{role}")
}

/// One provisioned cluster: its root, svc CA, a second svc CA (`next_ca`), the admission member and its key.
pub(crate) struct World {
    pub(crate) root: pki::Ca,
    pub(crate) svc_ca: pki::Ca,
    pub(crate) next_ca: pki::Ca,
    pub(crate) member: EcdsaKeyPair,
    member_cert: Vec<u8>,
    dir: PathBuf,
}

impl World {
    pub(crate) fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("nvlb-p3a-{}-{tag}", std::process::id()));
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
    pub(crate) fn content(&self) -> TrustBundleContent {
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
        role: ServiceRole,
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

    /// The lb's `identity.store`, provisioned as the provisioning example does, under bundle `content`, its decision
    /// for `role`.
    pub(crate) fn lb_store(
        &self,
        content: &TrustBundleContent,
        role: ServiceRole,
    ) -> IdentityStore {
        let store_dir = self.dir.join("keys");
        let _ = fs::remove_dir_all(&store_dir);
        let store = FileKeyStore::create(&store_dir).unwrap();
        let spki = store.generate(SERVICE_KEY_NAME).unwrap();
        let point = pki::p256_point(&spki).unwrap().to_vec();
        let leaf = self
            .svc_ca
            .issue_leaf(
                &point,
                "lb",
                Some(&uri(LB_NODE, "lb")),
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
        self.write_bundle(&s, content);
        fs::write(&s.service_cert_chain, pki::cert_pem(&leaf)).unwrap();
        let d = self.decision(
            role,
            leaf_spki_sha256(&leaf).unwrap(),
            LB_NODE,
            DecisionMode::Production,
        );
        fs::write(&s.admission_result, self.sign(&self.member, &d)).unwrap();
        s
    }

    /// Rewrites `s`'s bundle as `content`, signed by the root.
    pub(crate) fn write_bundle(&self, s: &IdentityStore, content: &TrustBundleContent) {
        fs::write(&s.trust_bundle, self.root.sign_bundle(content).unwrap()).unwrap();
    }

    /// A storage chain (from `ca`) and its decision for `role`, signed by `signer` in `mode`.
    pub(crate) fn storage(
        &self,
        ca: &pki::Ca,
        role: ServiceRole,
        signer: &EcdsaKeyPair,
        mode: DecisionMode,
    ) -> (Vec<Vec<u8>>, Vec<u8>) {
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let leaf = ca
            .issue_leaf(
                key.public_key().as_ref(),
                "storage",
                Some(&uri(STORAGE_NODE, "storage")),
                NOW_S - 300,
                NOW_S + 86_400,
            )
            .unwrap();
        let d = self.decision(role, leaf_spki_sha256(&leaf).unwrap(), STORAGE_NODE, mode);
        (vec![leaf], self.sign(signer, &d))
    }
}

/// ALLOW: the lb's provisioned product identity loads at the injected time, takes the bundle's generation and
/// production rule, and gives the svc anchors. DENY: the same store at a clock past its leaf and decision, and a
/// Storage decision in the lb's admission file.
#[test]
fn product_identity_loads_at_the_injected_time_only() {
    let w = World::new("load");
    let s = w.lb_store(&w.content(), ServiceRole::Lb);
    let (id, anchors) = load_product(&s, at_now, "test").unwrap();
    assert_eq!(id.bundle_generation, 3);
    assert!(id.peers.require_production);
    assert_eq!(id.admission_ref.service.role, ServiceRole::Lb);
    assert_eq!(anchors.len(), 2);

    let late = load_product(&s, two_days_on, "test").unwrap_err();
    assert!(
        late.to_string()
            .contains("identity.store.service_cert_chain"),
        "{late}"
    );

    let other = w.lb_store(&w.content(), ServiceRole::Storage);
    let e = load_product(&other, at_now, "test").unwrap_err();
    assert!(
        e.to_string().contains("identity.store.admission_result"),
        "{e}"
    );
}
