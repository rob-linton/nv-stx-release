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

use super::{SERVICE_KEY_NAME, load_endpoint, load_product};
use crate::config::{EndpointStore, IdentityStore};

pub(crate) const NOW_S: u64 = 1_800_000_000;
pub(crate) const NOW_MS: u64 = NOW_S * 1000;
const CLUSTER: [u8; 16] = [0x5C; 16];
pub(crate) const LB_NODE: [u8; 16] = [0x3B; 16];
const STORAGE_NODE: [u8; 16] = [0x3A; 16];
const MEMBER_ID: [u8; 16] = [0x4D; 16];
const TD: &str = "prod";
/// P4b: the namespace endpoint alias `lb.s3` serves.
pub(crate) const ALIAS: &str = "ns-a.s3.example.test";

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
                instance_id: None,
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
            endpoint: None,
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

    /// P4b: `s` with an `lb.s3` endpoint certificate for `ALIAS`, as `provision-identity endpoint` provisions it: a
    /// fresh endpoint CA outside the cluster root, key `endpoint` in the lb's key store, a serverAuth leaf. Gives the
    /// store and the endpoint CA's DER.
    pub(crate) fn with_endpoint(&self, mut s: IdentityStore) -> (IdentityStore, Vec<u8>) {
        let ca = pki::new_endpoint_ca(NOW_S - 3600, NOW_S + 86_400 * 30).unwrap();
        let store = FileKeyStore::open(&s.key_store).unwrap();
        let spki = store.generate("endpoint").unwrap();
        let leaf = ca
            .issue_endpoint_leaf(
                pki::p256_point(&spki).unwrap(),
                ALIAS,
                NOW_S - 300,
                NOW_S + 86_400,
            )
            .unwrap();
        let ep = EndpointStore {
            ca_spki_sha256: cert_spki_sha256(ca.cert_der()).unwrap(),
            ca: self.dir.join("endpoint-ca.pem"),
            cert_chain: self.dir.join("endpoint-chain.pem"),
            key_name: "endpoint".to_owned(),
            alias: ALIAS.to_owned(),
        };
        fs::write(&ep.ca, pki::cert_pem(ca.cert_der())).unwrap();
        fs::write(&ep.cert_chain, pki::cert_pem(&leaf)).unwrap();
        s.endpoint = Some(ep);
        (s, ca.cert_der().to_vec())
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

    /// (WP-D3-17 L2b coverage) [`World::storage`]'s member-signed production Storage chain and decision from the svc CA,
    /// the decision changed by `f` before it is signed (a lifetime shorter than its leaf's, for an expiry case).
    #[cfg(not(feature = "bed-file-identity"))]
    pub(crate) fn storage_with(
        &self,
        f: impl FnOnce(&mut AdmissionDecision),
    ) -> (Vec<Vec<u8>>, Vec<u8>) {
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let leaf = self
            .svc_ca
            .issue_leaf(
                key.public_key().as_ref(),
                "storage",
                Some(&uri(STORAGE_NODE, "storage")),
                NOW_S - 300,
                NOW_S + 86_400,
            )
            .unwrap();
        let mut d = self.decision(
            ServiceRole::Storage,
            leaf_spki_sha256(&leaf).unwrap(),
            STORAGE_NODE,
            DecisionMode::Production,
        );
        f(&mut d);
        (vec![leaf], self.sign(&self.member, &d))
    }

    /// WP-D3-17 L2: a decision as the agent serves it for the lb store `s`'s leaf: by default the member's production
    /// Lb decision for the lb's node, generation 2, issued a second before [`NOW_MS`] and valid ten minutes past it;
    /// `f` changes it before it is signed by `signer` (the member when `None`).
    pub(crate) fn served_with(
        &self,
        s: &IdentityStore,
        signer: Option<&EcdsaKeyPair>,
        f: impl FnOnce(&mut AdmissionDecision),
    ) -> Vec<u8> {
        let pem = fs::read(&s.service_cert_chain).unwrap();
        let chain = nv_stx_identity::cert::pem_certificates(&pem).unwrap();
        let mut d = self.decision(
            ServiceRole::Lb,
            leaf_spki_sha256(chain[0].as_ref()).unwrap(),
            LB_NODE,
            DecisionMode::Production,
        );
        d.common.generation = 2;
        d.common.issued_at_ms = NOW_MS - 1000;
        d.common.not_after_ms = NOW_MS + 600_000;
        f(&mut d);
        self.sign(signer.unwrap_or(&self.member), &d)
    }

    /// S1.23: storage's identity for the in-process session acceptor (`session/acceptor.rs`): a leaf from the svc CA
    /// for the P-256 `point` (the acceptor's own key), and the member's production Storage decision bound to it, naming
    /// the acceptor's `node`, `admission_id` and `generation` (its HELLO_ACK `admission_ref`).
    #[cfg(not(feature = "bed-file-identity"))]
    pub(crate) fn storage_session(
        &self,
        point: &[u8],
        node: [u8; 16],
        admission_id: [u8; 16],
        generation: u64,
    ) -> (Vec<u8>, Vec<u8>) {
        let leaf = self
            .svc_ca
            .issue_leaf(
                point,
                "storage",
                Some(&uri(node, "storage")),
                NOW_S - 300,
                NOW_S + 86_400,
            )
            .unwrap();
        let mut d = self.decision(
            ServiceRole::Storage,
            leaf_spki_sha256(&leaf).unwrap(),
            node,
            DecisionMode::Production,
        );
        d.common.admission_id = admission_id;
        d.common.generation = generation;
        (leaf, self.sign(&self.member, &d))
    }

    /// S5.6-3a: storage's `storage.rpc` identity for the in-process acceptor: a §3.12 `svc` leaf from `ca` for the P-256
    /// `point`, its identity URI naming `leaf_node` and `role`, its admission URI naming `admission_id`; valid from
    /// [`TLS_NB`] (rustls judges validity at the system clock, the session at [`NOW_S`]). Its production decision, signed
    /// by `signer`, is bound to that leaf and names the acceptor's `node`, `admission_id` and `generation`, and (slice 1c)
    /// carries key 39 `instance` when given.
    #[cfg(not(feature = "bed-file-identity"))]
    #[allow(
        clippy::too_many_arguments,
        reason = "test fixture: one input each departs from the ALLOW"
    )]
    pub(crate) fn storage_rpc_session(
        &self,
        ca: &pki::Ca,
        signer: &EcdsaKeyPair,
        point: &[u8],
        leaf_name: ([u8; 16], &str),
        node: [u8; 16],
        admission_id: [u8; 16],
        generation: u64,
        instance: Option<[u8; 16]>,
    ) -> (Vec<u8>, Vec<u8>) {
        self.storage_rpc_session_uris(
            ca,
            signer,
            point,
            leaf_name,
            (node, admission_id, generation),
            instance,
            true,
        )
    }

    /// [`Self::storage_rpc_session`], with the leaf's admission URI (SAN URI 2) only when `admission_uri` (S6.29 H2:
    /// the DENY of a leaf that names no admission, as provision-identity issued before H2).
    #[cfg(not(feature = "bed-file-identity"))]
    #[allow(
        clippy::too_many_arguments,
        reason = "test fixture: one input each departs from the ALLOW"
    )]
    pub(crate) fn storage_rpc_session_uris(
        &self,
        ca: &pki::Ca,
        signer: &EcdsaKeyPair,
        point: &[u8],
        (leaf_node, role): ([u8; 16], &str),
        (node, admission_id, generation): ([u8; 16], [u8; 16], u64),
        instance: Option<[u8; 16]>,
        admission_uri: bool,
    ) -> (Vec<u8>, Vec<u8>) {
        let admission = format!(
            "nvstx://{TD}/{}/admission/{}",
            ClusterId::from_bytes(CLUSTER).unwrap().to_text(),
            nv_stx_types::id::AdmissionId::from_bytes(admission_id)
                .unwrap()
                .to_text()
        );
        let identity = uri(leaf_node, role);
        let uris: Vec<&str> = if admission_uri {
            vec![&identity, &admission]
        } else {
            vec![&identity]
        };
        let leaf = ca
            .issue_leaf_with_uris(point, "storage", &uris, (TLS_NB, NOW_S + 86_400))
            .unwrap();
        let mut d = self.decision(
            ServiceRole::Storage,
            leaf_spki_sha256(&leaf).unwrap(),
            node,
            DecisionMode::Production,
        );
        d.common.admission_id = admission_id;
        d.common.generation = generation;
        if let Some(s) = d.service.as_mut() {
            s.instance_id = instance;
        }
        (leaf, self.sign(signer, &d))
    }
}

/// S5.6-3a: the start of a `storage.rpc` leaf's validity, in 2023: rustls judges certificate validity at the system
/// clock during the TLS handshake, the nvrpc/1 handshake at the identity's injected [`NOW_S`]; these leaves are valid at
/// both.
#[cfg(not(feature = "bed-file-identity"))]
pub(crate) const TLS_NB: u64 = 1_700_000_000;

/// ALLOW: the lb's provisioned product identity loads at the injected time, takes the bundle's generation and
/// production rule, and gives the svc anchors. DENY: the same store at a clock past its leaf and decision, and a
/// Storage decision in the lb's admission file.
#[test]
fn product_identity_loads_at_the_injected_time_only() {
    let w = World::new("load");
    let s = w.lb_store(&w.content(), ServiceRole::Lb);
    let (id, anchors, _) = load_product(&s, at_now, "test").unwrap();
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

/// The test client's clock: the injected [`NOW_S`].
#[derive(Debug)]
struct Fixed;

impl rustls::time_provider::TimeProvider for Fixed {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(core::time::Duration::from_secs(
            NOW_S,
        )))
    }
}

/// An in-memory TLS 1.3 handshake: a client trusting `ca` dials `sni` against `server`. Ok when both sides finish.
fn handshake(server: rustls::ServerConfig, ca: &[u8], sni: &str) -> Result<(), rustls::Error> {
    use rustls::pki_types::{CertificateDer, ServerName};
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca.to_vec())).unwrap();
    let mut cfg = rustls::ClientConfig::builder_with_details(
        std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        std::sync::Arc::new(Fixed),
    )
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let mut client = rustls::ClientConnection::new(
        std::sync::Arc::new(cfg),
        ServerName::try_from(sni.to_owned()).unwrap(),
    )
    .unwrap();
    let mut srv = rustls::ServerConnection::new(std::sync::Arc::new(server)).unwrap();
    for _ in 0..10 {
        let mut buf = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut buf).unwrap();
        }
        if !buf.is_empty() {
            srv.read_tls(&mut buf.as_slice()).unwrap();
            srv.process_new_packets()?;
        }
        let mut buf = Vec::new();
        while srv.wants_write() {
            srv.write_tls(&mut buf).unwrap();
        }
        if !buf.is_empty() {
            client.read_tls(&mut buf.as_slice()).unwrap();
            client.process_new_packets()?;
        }
        if !client.is_handshaking() && !srv.is_handshaking() {
            return Ok(());
        }
    }
    Err(rustls::Error::General("handshake did not finish".into()))
}

/// The `tls.s3` configuration the lb serves for `s`'s endpoint (nv-stx-net's, unchanged).
fn s3_config(s: &IdentityStore) -> rustls::ServerConfig {
    let r = load_endpoint(s, at_now).unwrap().expect("an endpoint");
    nv_stx_net::tls::server_config(
        nv_stx_net::tls::TlsPolicyId::S3,
        nv_stx_net::tls::ServerIdentity::Endpoints(std::sync::Arc::new(r)),
    )
    .unwrap()
}

/// P4b ALLOW: the lb's `[identity.store]` endpoint keys load the pinned endpoint certificate, which serves a TLS 1.3
/// handshake for its alias through the `tls.s3` configuration; another alias gets no certificate (INV-NET-25). A store
/// naming no endpoint loads none.
#[test]
fn the_configured_endpoint_certificate_serves_tls_for_its_alias() {
    let w = World::new("ep-allow");
    let base = w.lb_store(&w.content(), ServiceRole::Lb);
    assert!(load_endpoint(&base, at_now).unwrap().is_none());
    let (s, ca) = w.with_endpoint(base);
    handshake(s3_config(&s), &ca, ALIAS).unwrap();
    assert!(handshake(s3_config(&s), &ca, "ns-b.s3.example.test").is_err());
}

/// P4b DENY: a wrong endpoint CA pin, and a key name the key store does not hold, each refuse at load naming the
/// `identity.store.*` key; so does a clock past the leaf.
#[test]
fn deny_a_wrong_endpoint_ca_pin_or_a_missing_endpoint_key() {
    let w = World::new("ep-deny");
    let (s, _) = w.with_endpoint(w.lb_store(&w.content(), ServiceRole::Lb));

    let mut pin = s.clone();
    pin.endpoint.as_mut().unwrap().ca_spki_sha256[0] ^= 1;
    let e = load_endpoint(&pin, at_now).unwrap_err();
    assert!(e.to_string().contains("identity.store.endpoint_ca"), "{e}");

    let mut key = s.clone();
    key.endpoint.as_mut().unwrap().key_name = "absent".to_owned();
    let e = load_endpoint(&key, at_now).unwrap_err();
    assert!(e.to_string().contains("identity.store.key_store"), "{e}");

    let e = load_endpoint(&s, two_days_on).unwrap_err();
    assert!(
        e.to_string().contains("identity.store.endpoint_cert_chain"),
        "{e}"
    );
}

/// WP-D3-17 L2, an agent-served refresh (`Identity::adopt`), unit level. ALLOW: a good decision becomes the identity
/// (its bytes sent verbatim at the next HELLO, its generation, issued_at and not_after), the key and the chain shared;
/// PRESERVE: a `not_after` exactly at TTL_MAX + 5 s ahead is taken. DENY, each one input off the ALLOW, never adopted
/// and the current identity unchanged: a Storage role, another node, another key (SPKI), another signer, a development
/// decision in the `prod` domain, an expired decision, and a `not_after` one millisecond past the XO's skew cap.
#[test]
fn l2_adopt_takes_a_good_refresh_and_never_a_wrong_role_node_spki_signer_or_cap() {
    use nv_stx_identity::svcadmit::{SERVICE_TTL_MAX_MS, SERVICE_TTL_SKEW_SLACK_MS};
    let w = World::new("l2-adopt");
    let s = w.lb_store(&w.content(), ServiceRole::Lb);
    let (id, _, _) = load_product(&s, at_now, "test").unwrap();
    let good = w.served_with(&s, None, |_| {});
    let next = id.adopt(&good, NOW_MS).expect("ALLOW: a good refresh");
    assert_eq!(
        next.admission_result, good,
        "the HELLO bytes are the served decision"
    );
    assert_eq!(next.admission_ref.generation.get(), 2);
    assert_eq!(next.not_after_ms, NOW_MS + 600_000);
    assert_eq!(next.issued_at_ms, NOW_MS - 1000);
    assert!(std::sync::Arc::ptr_eq(&next.service_key, &id.service_key));
    assert_eq!(next.service_cert_chain, id.service_cert_chain);
    assert_eq!(next.admission_ref.service, id.admission_ref.service);
    let cap = NOW_MS + SERVICE_TTL_MAX_MS + SERVICE_TTL_SKEW_SLACK_MS;
    let at_cap = w.served_with(&s, None, |d| d.common.not_after_ms = cap);
    assert!(id.adopt(&at_cap, NOW_MS).is_ok(), "PRESERVE: at the cap");
    let other = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let denies: [(&str, Vec<u8>); 7] = [
        (
            "Storage role",
            w.served_with(&s, None, |d| {
                d.service.as_mut().unwrap().role = u64::from(ServiceRole::Storage.code());
            }),
        ),
        (
            "another node",
            w.served_with(&s, None, |d| d.common.node_id = [0x77; 16]),
        ),
        (
            "another key",
            w.served_with(&s, None, |d| {
                d.service.as_mut().unwrap().service_key_spki_sha256 = [9; 32];
            }),
        ),
        ("another signer", w.served_with(&s, Some(&other), |_| {})),
        (
            "development in prod",
            w.served_with(&s, None, |d| d.common.mode = DecisionMode::Development),
        ),
        (
            "expired",
            w.served_with(&s, None, |d| d.common.not_after_ms = NOW_MS - 1),
        ),
        (
            "past the skew cap",
            w.served_with(&s, None, |d| d.common.not_after_ms = cap + 1),
        ),
    ];
    for (what, bytes) in denies {
        let e = id.adopt(&bytes, NOW_MS).err();
        assert!(e.is_some(), "DENY {what}: adopted");
    }
    assert_eq!(
        id.admission_ref.generation.get(),
        1,
        "the current identity is unchanged"
    );
}

/// WP-D3-17 L2, a product start's agent path, unit level. ALLOW: with no decision file at all (the file path refuses),
/// the identity apart from its decision loads (`load_product_base`: a `prod` bundle, so the file fallback is not
/// allowed there) and a served production decision makes the lb's identity (production required, the bundle's
/// generation). DENY: a served development decision, and a served Storage decision, make none.
#[test]
fn l2_the_product_base_takes_a_served_prod_decision_without_a_decision_file() {
    use super::load_product_base;
    let w = World::new("l2-base");
    let s = w.lb_store(&w.content(), ServiceRole::Lb);
    fs::remove_file(&s.admission_result).unwrap();
    assert!(
        load_product(&s, at_now, "test").is_err(),
        "the file path needs its file"
    );
    let (base, anchors, bundle) = load_product_base(&s, at_now, "test").unwrap();
    assert!(!base.is_dev(), "a prod bundle allows no file fallback");
    assert_eq!(base.trust_domain(), TD);
    assert!(
        super::service_point(&*base.service_key()).is_some(),
        "the agent proof's key is the store's P-256 key"
    );
    assert!(!anchors.is_empty());
    assert_eq!(bundle.generation(), 3);
    let id = base
        .identity(&w.served_with(&s, None, |_| {}), NOW_MS)
        .expect("ALLOW: a served production decision");
    assert!(id.peers.require_production);
    assert_eq!(id.bundle_generation, 3);
    assert_eq!(id.admission_ref.service.role, ServiceRole::Lb);
    let dev = w.served_with(&s, None, |d| d.common.mode = DecisionMode::Development);
    assert!(
        base.identity(&dev, NOW_MS).is_err(),
        "DENY: development in prod"
    );
    let storage = w.served_with(&s, None, |d| {
        d.service.as_mut().unwrap().role = u64::from(ServiceRole::Storage.code());
    });
    assert!(
        base.identity(&storage, NOW_MS).is_err(),
        "DENY: a Storage decision"
    );
}
