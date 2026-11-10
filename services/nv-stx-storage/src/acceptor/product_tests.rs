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
            meta: None,
            secret_rings: None,
            ring_key: crate::config::DEFAULT_RING_KEY.to_owned(),
            bootstrap_statement: None,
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
    assert!(ident.own_admission().admitted_now().is_some());
    ident.clock = two_days_on;
    assert!(ident.own_admission().admitted_now().is_none());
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

// ---- S1.23 P9 integration: the product start's rings and bootstrap statement (`crate::product_start::check`) ----

use nv_stx_identity::bootstrap::{TenantBootstrap, sign_bootstrap};
use nv_stx_identity::keystore::Zeroizing;
use nv_stx_identity::secrets::{
    RingKey, RingKeyState, RingPurpose, RingScope, ServiceSecretRing, seal_ring,
};

use crate::config::SecretRings;
use crate::product_start::check;

const BOOT_MEMBER_ID: [u8; 16] = [0x4E; 16];

fn sign_with(key: &EcdsaKeyPair) -> impl FnOnce(&[u8]) -> Option<Vec<u8>> + '_ {
    move |tbs: &[u8]| {
        key.sign(&SystemRandom::new(), tbs)
            .ok()
            .map(|s| s.as_ref().to_vec())
    }
}

/// [`World::content`] plus one tenant-bootstrap member holding `boot`'s key.
fn with_boot_member(w: &World, boot: &EcdsaKeyPair) -> TrustBundleContent {
    let cert = w
        .root
        .issue_leaf(
            boot.public_key().as_ref(),
            "bootstrap",
            None,
            NOW_S - 3600,
            NOW_S + 86_400 * 30,
        )
        .unwrap();
    let mut c = w.content();
    c.members.push(BundleMember {
        id: BOOT_MEMBER_ID,
        node: [0x12; 16],
        cert,
        capabilities: vec![Capability::TenantBootstrap],
    });
    c
}

fn statement() -> TenantBootstrap {
    TenantBootstrap {
        trust_domain: TD.to_owned(),
        cluster_id: CLUSTER,
        tenant_name: "acme".to_owned(),
        namespace_name: "acme-ns".to_owned(),
        principal_name: "acme-root".to_owned(),
        bucket_name: "acme-data".to_owned(),
        nonce: [0x5A; 16],
        issued_at_ms: NOW_MS - 1000,
        not_after_ms: NOW_MS + 600_000,
    }
}

/// Storage's store under `content`, with its ring-recipient key, both cluster rings sealed to it by the admission
/// member, and a bootstrap statement signed by `boot_signer`.
fn p9_store(w: &World, content: &TrustBundleContent, boot_signer: &EcdsaKeyPair) -> IdentityStore {
    let mut s = w.storage(content);
    let spki = FileKeyStore::open(&s.key_store)
        .unwrap()
        .generate(crate::config::DEFAULT_RING_KEY)
        .unwrap();
    let (_, si) = Identity::load_product_with_source(&s, at_now, "test").unwrap();
    let serial = si.leaf_serial().to_vec();
    let mut paths = Vec::new();
    for (purpose, name) in [
        (RingPurpose::S3CredentialSeal, "ring-s3"),
        (RingPurpose::Cp019TokenRoot, "ring-cp019"),
    ] {
        let ring = ServiceSecretRing {
            purpose,
            scope: RingScope::Cluster,
            generation: 1,
            keys: vec![RingKey {
                key_id: 1,
                state: RingKeyState::Active,
                not_after_ms: NOW_MS + 7 * 86_400_000,
                secret: Zeroizing::new([0x11; 32]),
            }],
        };
        let p = w.dir.join(name);
        fs::write(
            &p,
            seal_ring(&ring, &spki, &serial, sign_with(&w.member)).unwrap(),
        )
        .unwrap();
        paths.push(p);
    }
    s.secret_rings = Some(SecretRings {
        s3_credential_seal: paths[0].clone(),
        cp019_token_root: paths[1].clone(),
    });
    let b = w.dir.join("bootstrap");
    fs::write(
        &b,
        sign_bootstrap(&statement(), sign_with(boot_signer)).unwrap(),
    )
    .unwrap();
    s.bootstrap_statement = Some(b);
    s
}

fn unsynced() -> (u64, UnixTime) {
    (0, UnixTime::since_unix_epoch(core::time::Duration::ZERO))
}

/// ALLOW: a signed bootstrap statement and both delivered rings: the product start passes, holding both rings and the
/// verified statement (its signer the tenant-bootstrap member).
#[test]
fn p9_a_signed_bootstrap_and_delivered_rings_start() {
    let w = World::new("p9-allow");
    let boot = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let s = p9_store(&w, &with_boot_member(&w, &boot), &boot);
    let p = check(&s, None, at_now).unwrap();
    assert_eq!(p.rings.len(), 2);
    assert_eq!(p.rings[0].ring().purpose, RingPurpose::S3CredentialSeal);
    assert_eq!(p.rings[1].ring().purpose, RingPurpose::Cp019TokenRoot);
    let v = p.bootstrap.expect("statement held");
    assert_eq!(v.statement().tenant_name, "acme");
    // a restart with the same rings is Unchanged, and still starts
    assert!(check(&s, None, at_now).is_ok());
    // no statement configured: the rings alone start (the statement is only for a first-tenant bootstrap)
    let mut no_stmt = s.clone();
    no_stmt.bootstrap_statement = None;
    assert!(check(&no_stmt, None, at_now).unwrap().bootstrap.is_none());
}

/// DENY, one input each from the ALLOW: no ring configured, a ring file missing, an unsigned (corrupt) statement, a
/// statement signed by a key outside the bundle's tenant-bootstrap members (the admission member; another root's
/// member), and an unsynchronised clock. Each refuses the start (78).
#[test]
fn p9_a_missing_ring_or_an_unsigned_or_foreign_bootstrap_refuses_the_start() {
    let w = World::new("p9-deny");
    let boot = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let content = with_boot_member(&w, &boot);
    let s = p9_store(&w, &content, &boot);

    let mut none = s.clone();
    none.secret_rings = None;
    let e = check(&none, None, at_now).err().unwrap();
    assert!(e.starts_with("identity.store.secret_rings"), "{e}");

    let mut missing = s.clone();
    missing.secret_rings = Some(SecretRings {
        s3_credential_seal: s.secret_rings.as_ref().unwrap().s3_credential_seal.clone(),
        cp019_token_root: w.dir.join("no-such-ring"),
    });
    let e = check(&missing, None, at_now).err().unwrap();
    assert!(
        e.starts_with("identity.store.secret_rings.cp019_token_root"),
        "{e}"
    );

    let stmt = s.bootstrap_statement.clone().unwrap();
    let good = fs::read(&stmt).unwrap();
    let mut corrupt = good.clone();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 0x01;
    fs::write(&stmt, &corrupt).unwrap();
    let e = check(&s, None, at_now).err().unwrap();
    assert!(e.starts_with("identity.store.bootstrap_statement"), "{e}");

    // signed, but by the admission-sign member: not a tenant-bootstrap member
    fs::write(
        &stmt,
        sign_bootstrap(&statement(), sign_with(&w.member)).unwrap(),
    )
    .unwrap();
    let e = check(&s, None, at_now).err().unwrap();
    assert!(e.starts_with("identity.store.bootstrap_statement"), "{e}");

    // signed by another cluster root's tenant-bootstrap member
    let other = World::new("p9-other");
    let other_boot = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    drop(with_boot_member(&other, &other_boot));
    fs::write(
        &stmt,
        sign_bootstrap(&statement(), sign_with(&other_boot)).unwrap(),
    )
    .unwrap();
    let e = check(&s, None, at_now).err().unwrap();
    assert!(e.starts_with("identity.store.bootstrap_statement"), "{e}");

    fs::write(&stmt, &good).unwrap();
    assert!(
        check(&s, None, at_now).is_ok(),
        "the restored statement starts"
    );
    // an unsynchronised clock is the restartable refusal (75); every other refusal above is 78
    let e = check(&s, None, unsynced).err().unwrap();
    assert!(e.contains("unsynchronised"), "{e}");
    assert!(
        matches!(e, crate::product_start::Refused::Unsynced(_)),
        "{e}"
    );
    let mut none = s.clone();
    none.secret_rings = None;
    assert!(matches!(
        check(&none, None, at_now).err().unwrap(),
        crate::product_start::Refused::Config(_)
    ));
}

// ---- S1.23 P7b: the product start's catalog (step 5) and the pools' rows from it ----------------------------------

/// A complete v1 catalog of `w`'s trust domain and cluster: storage's node holds one pool at `/srv/pool-a`.
#[cfg(all(feature = "provider-cp-019", feature = "provider-cp-014"))]
fn p7b_catalog_doc() -> Vec<u8> {
    use nv_stx_types::id::{
        EndpointId, InstanceId, NamespaceId, NamespaceProfileId, PoolId, PrincipalId, TenantId,
    };
    let tenant = TenantId::from_bytes([0x11; 16]).unwrap().to_text();
    let namespace = NamespaceId::from_bytes([0x22; 16]).unwrap().to_text();
    let node = NodeId::from_bytes(STORAGE_NODE).unwrap().to_text();
    serde_json::to_vec(&serde_json::json!({
        "schema": nv_stx_cp_019_tikv_metadata::catalog::SCHEMA,
        "trust_domain": TD,
        "cluster": ClusterId::from_bytes(CLUSTER).unwrap().to_text(),
        "endpoints": [{
            "endpoint": EndpointId::from_bytes([0x45; 16]).unwrap().to_text(),
            "generation": 7,
            "tenant": tenant,
            "namespace": namespace,
        }],
        "assignments": [{ "node": node, "tenant": tenant, "namespace": namespace }],
        "namespaces": [{
            "tenant": tenant,
            "namespace": namespace,
            "tenant_mirror": 2,
            "owner": PrincipalId::from_bytes([0x5B; 16]).unwrap().to_text(),
            "default_bucket_profile": "none",
            "namespace_authority": {
                "profile_id": NamespaceProfileId::from_bytes([0x60; 16]).unwrap().to_text(),
                "profile_version": 2,
                "trust_class": "trusted-infrastructure",
                "namespace_epoch": 3,
                "storage_format_version": 1,
                "authz_selection": "0001",
                "read_audit": "not-required",
                "storage_provider_profile_generation": 5,
            },
        }],
        "holders": [{
            "node": node,
            "instance": InstanceId::from_bytes([0x49; 16]).unwrap().to_text(),
            "instance_generation": 1,
        }],
        "pools": [{
            "node": node,
            "mount": "/srv/pool-a",
            "pool": PoolId::from_bytes([0x50; 16]).unwrap().to_text(),
            "fs_uuid": "51515151-5151-5151-5151-515151515151",
            "attachment": "dpu-pcie",
        }],
    }))
    .unwrap()
}

/// `[metadata] catalog` for a catalog file signed by `signer`, its floor file beside it.
#[cfg(all(feature = "provider-cp-019", feature = "provider-cp-014"))]
fn p7b_catalog_cfg(w: &World, signer: &pki::Ca, tag: &str) -> crate::config::CatalogConfig {
    let path = w.dir.join(format!("catalog-{tag}.cbor"));
    fs::write(&path, signer.sign_catalog(4, &p7b_catalog_doc()).unwrap()).unwrap();
    crate::config::CatalogConfig {
        path,
        min_generation: core::num::NonZeroU64::new(1).unwrap(),
        floor: w.dir.join(format!("catalog-{tag}.floor")),
    }
}

/// P7b ALLOW: a catalog the cluster root signed loads at start, its floor file is raised to its generation, and the
/// pools' rows are its row under its cluster, on storage's own node.
#[cfg(all(feature = "provider-cp-019", feature = "provider-cp-014"))]
#[test]
fn p7b_a_root_signed_catalog_loads_at_start_and_gives_the_pool_rows() {
    use crate::pools::{CatalogPoolRows, PoolRowSource};
    use nv_stx_cp_019_tikv_metadata::catalog::ProductStandIns;
    let w = World::new("p7b-allow");
    let boot = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let s = p9_store(&w, &with_boot_member(&w, &boot), &boot);
    let c = p7b_catalog_cfg(&w, &w.root, "allow");
    let p = check(&s, Some(&c), at_now).unwrap();
    assert!(matches!(p.catalog, ProductStandIns::Catalog(_)));
    assert_eq!(fs::read(&c.floor).unwrap(), b"4\n");
    let rows = CatalogPoolRows::of(&p.catalog).rows().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].mount, PathBuf::from("/srv/pool-a"));
    assert_eq!(rows[0].node_id, p.identity.node_id());
    assert_eq!((rows[0].cluster_id, rows[0].pool_id), (CLUSTER, [0x50; 16]));
}

/// P7b DENY (SEAM-03 OD-MD-36 C1): a catalog signed by another root is no stand-in, never a start refusal: the start
/// passes, the floor file is not written and the pools' rows refuse (`DEP_CONFIG_INVALID`); no catalog configured is
/// the same.
#[cfg(all(feature = "provider-cp-019", feature = "provider-cp-014"))]
#[test]
fn p7b_a_catalog_under_another_root_holds_no_rows_and_raises_no_floor() {
    use crate::pools::{CatalogPoolRows, PoolRowSource};
    use nv_stx_cp_019_tikv_metadata::catalog::ProductStandIns;
    let w = World::new("p7b-deny");
    let boot = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let s = p9_store(&w, &with_boot_member(&w, &boot), &boot);
    let other = pki::new_root(NOW_S - 3600, NOW_S + 86_400 * 365).unwrap();
    let c = p7b_catalog_cfg(&w, &other, "deny");
    let p = check(&s, Some(&c), at_now).unwrap();
    assert!(matches!(p.catalog, ProductStandIns::None));
    assert!(!c.floor.exists());
    assert_eq!(
        CatalogPoolRows::of(&p.catalog).rows().err(),
        Some("DEP_CONFIG_INVALID")
    );
    let none = check(&s, None, at_now).unwrap();
    assert!(matches!(none.catalog, ProductStandIns::None));
}
