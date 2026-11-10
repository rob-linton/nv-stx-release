//! S1.23 P5b, both halves of the product META host: a provisioned cluster (SEAM-13's test PKI: a P-384 root signing the
//! trust bundle with `svc` and `meta` planes, the admission member, storage's key store, chain and decision, its
//! meta-plane leaf and key) and a catalog the same root signs. The store is CP-019's in-memory `MemPolicyStore`
//! (test-doubles, dev edge only) holding namespace A's policy stripe 0, so the adapter's acceptance rule, stand-ins and
//! snapshot run unchanged and the snapshot count is the independent oracle of "no read". Every DENY departs from the
//! ALLOW by one input.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

// the acceptor's product tests load the same SEAM-13 test PKI file; each test module keeps its own copy
#[allow(
    clippy::duplicate_mod,
    reason = "test support shared with acceptor::product_tests"
)]
#[path = "../../../../crates/nv-stx-identity/tests/support/cluster_pki.rs"]
mod pki;

use std::fs;
use std::num::NonZeroU64;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
};
use nv_stx_cp_019_tikv_metadata::catalog::SCHEMA;
use nv_stx_cp_019_tikv_metadata::lb_adapter::GuardStandIns;
use nv_stx_cp_019_tikv_metadata::record_value::encode_owned;
use nv_stx_cp_019_tikv_metadata::test_doubles::MemPolicyStore;
use nv_stx_identity::decision::codec::{
    NamespaceScope as DecisionNs, Separation, ServiceScope, ServiceTerms,
};
use nv_stx_identity::decision::{AdmissionDecision, DecisionCommon, DecisionMode, sign_decision};
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
use nv_stx_identity::peer_binding::leaf_spki_sha256;
use nv_stx_identity::trust::{
    BundleMember, Capability, Plane, TrustBundleContent, cert_spki_sha256,
};
use nv_stx_metadata::authority::{NamespaceKey, PolicyStripeKey, StripeScope};
use nv_stx_metadata::lb_adapter::ReadPolicyState;
use nv_stx_metadata::lb_adapter::wire::{decode_policy_state_answer, encode_read_policy_state};
use nv_stx_metadata::records::publication::PolicyStripe;
use nv_stx_types::generation::{CredentialGeneration, EndpointGeneration, PolicyGeneration};
use nv_stx_types::id::{
    EndpointId, NamespaceId, NamespaceProfileId, NodeId, PrincipalId, TenantId,
};
use nv_stx_types::{CredentialRef, PolicyGuardKey, ServiceInstanceRef};

use super::*;
use crate::config::{CatalogConfig, MetaStore};

const NOW_S: u64 = 1_800_000_000;
const NOW_MS: u64 = NOW_S * 1000;
const CLUSTER: [u8; 16] = [0x5C; 16];
const NODE: [u8; 16] = [0x3A; 16];
const LB_NODE: [u8; 16] = [0x4C; 16];
const MEMBER_ID: [u8; 16] = [0x4D; 16];
const TD: &str = "prod";

fn uri(node: [u8; 16], role_q: &str) -> String {
    let cluster = ClusterId::from_bytes(CLUSTER).unwrap().to_text();
    let node = NodeId::from_bytes(node).unwrap().to_text();
    format!("nvstx://{TD}/{cluster}/node/{node}/role/{role_q}")
}

fn scope() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x22; 16]).unwrap(),
    }
}

/// One provisioned cluster: its root, svc and meta CAs, and the admission member.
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
        let dir = std::env::temp_dir().join(format!("nvstx-p5b-{}-{tag}", std::process::id()));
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
                    namespaces: DecisionNs::Pool,
                    scope_generation: 1,
                },
                config_generation: 1,
                development_epoch: 1,
            }),
        }
    }

    /// Storage's `identity.store` under a bundle with (`meta_plane`) or without a meta plane, with its meta-plane
    /// credential: the CA file (the meta plane), a `storage/q/cp-019` leaf from `leaf_ca` and its 0600 key.
    fn store(&self, tag: &str, meta_plane: bool, leaf_ca: &pki::Ca) -> IdentityStore {
        let key_store = self.dir.join(format!("keys-{tag}"));
        let ks = FileKeyStore::create(&key_store).unwrap();
        let spki = ks.generate(KEY_NAME).unwrap();
        let leaf = self
            .svc_ca
            .issue_leaf(
                pki::p256_point(&spki).unwrap(),
                "storage",
                Some(&uri(NODE, "storage")),
                NOW_S - 300,
                NOW_S + 86_400,
            )
            .unwrap();
        let s = IdentityStore {
            root_spki_sha256: self.root.pin().unwrap(),
            trust_bundle: self.dir.join(format!("bundle-{tag}")),
            service_cert_chain: self.dir.join(format!("chain-{tag}.pem")),
            key_store,
            admission_result: self.dir.join(format!("decision-{tag}")),
            secret_rings: None,
            ring_key: crate::config::DEFAULT_RING_KEY.to_owned(),
            bootstrap_statement: None,
            meta: Some(MetaStore {
                ca: self.dir.join(format!("meta-ca-{tag}.pem")),
                cert_chain: self.dir.join(format!("meta-chain-{tag}.pem")),
                key: self.dir.join(format!("meta-key-{tag}.pem")),
            }),
        };
        fs::write(
            &s.trust_bundle,
            self.root.sign_bundle(&self.content(meta_plane)).unwrap(),
        )
        .unwrap();
        fs::write(&s.service_cert_chain, pki::cert_pem(&leaf)).unwrap();
        let signed = sign_decision(&self.decision(leaf_spki_sha256(&leaf).unwrap()), |tbs| {
            self.member
                .sign(&SystemRandom::new(), tbs)
                .ok()
                .map(|s| s.as_ref().to_vec())
        })
        .unwrap();
        fs::write(&s.admission_result, signed).unwrap();
        let m = s.meta.as_ref().unwrap();
        let doc =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
                .unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, doc.as_ref()).unwrap();
        fs::write(
            &m.key,
            pki::cert_pem(doc.as_ref()).replace("CERTIFICATE", "PRIVATE KEY"),
        )
        .unwrap();
        fs::set_permissions(&m.key, fs::Permissions::from_mode(0o600)).unwrap();
        let meta_leaf = leaf_ca
            .issue_leaf(
                pair.public_key().as_ref(),
                "storage-meta",
                Some(&uri(NODE, "storage/q/cp-019")),
                NOW_S - 300,
                NOW_S + 86_400,
            )
            .unwrap();
        fs::write(&m.ca, pki::cert_pem(self.meta_ca.cert_der())).unwrap();
        fs::write(&m.cert_chain, pki::cert_pem(&meta_leaf)).unwrap();
        s
    }

    /// A configuration whose `[metadata] catalog` is `signed` (at minimum generation 1), or none.
    fn config(&self, tag: &str, signed: Option<Vec<u8>>) -> StorageConfig {
        let mut cfg = crate::config::tests::valid_config(&format!("p5b-{tag}"));
        cfg.catalog = signed.map(|bytes| {
            let c = CatalogConfig {
                path: self.dir.join(format!("catalog-{tag}.cbor")),
                min_generation: NonZeroU64::new(1).unwrap(),
                floor: self.dir.join(format!("catalog-{tag}.floor")),
            };
            fs::write(&c.path, bytes).unwrap();
            c
        });
        cfg
    }
}

/// A v1 catalog of the bundle's domain and cluster: endpoint 0x45 at generation 7 is namespace A, the lb on node 0x4C
/// is assigned to it, and A's namespace authority names profile 0x60.
fn doc() -> Vec<u8> {
    let s = scope();
    serde_json::to_vec(&serde_json::json!({
        "schema": SCHEMA,
        "trust_domain": TD,
        "cluster": ClusterId::from_bytes(CLUSTER).unwrap().to_text(),
        "endpoints": [{
            "endpoint": EndpointId::from_bytes([0x45; 16]).unwrap().to_text(),
            "generation": 7,
            "tenant": s.tenant.to_text(),
            "namespace": s.namespace.to_text(),
        }],
        "assignments": [{
            "node": NodeId::from_bytes(LB_NODE).unwrap().to_text(),
            "tenant": s.tenant.to_text(),
            "namespace": s.namespace.to_text(),
        }],
        "namespaces": [{
            "tenant": s.tenant.to_text(),
            "namespace": s.namespace.to_text(),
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
    }))
    .unwrap()
}

/// Namespace A's policy stripe 0 at generation 4, the one record `ReadPolicyState` reads here.
fn store_of_a() -> MemPolicyStore {
    let mut m = MemPolicyStore::default();
    let key = PolicyStripeKey {
        scope: StripeScope::Namespace,
        stripe: 0,
    }
    .encode_in(&scope())
    .unwrap();
    let value = encode_owned(
        &scope(),
        &key,
        &PolicyStripe {
            policy_generation: 4,
        },
    )
    .unwrap();
    m.insert(key, value);
    m
}

fn request() -> ReadPolicyState {
    ReadPolicyState {
        endpoint: EndpointId::from_bytes([0x45; 16]).unwrap(),
        endpoint_generation: EndpointGeneration::new(7).unwrap(),
        credential: CredentialRef {
            id: CredentialId::from_bytes([0x43; 16]).unwrap(),
            generation: CredentialGeneration::new(3).unwrap(),
        },
        guard_keys: vec![PolicyGuardKey::NsPolicy { stripe: 0 }],
        bucket: None,
    }
}

fn lb() -> ServiceInstanceRef {
    ServiceInstanceRef {
        node: NodeId::from_bytes(LB_NODE).unwrap(),
        role: ServiceRole::Lb,
    }
}

fn block<F: core::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

/// What a product start holds before [`build`]: the identity half and the one stand-in value it loads from that
/// identity's bundle.
#[derive(Debug)]
struct ProductSource {
    meta: MetaIdentity,
    stand_ins: ProductStandIns,
    cluster: ClusterId,
}

/// The start's order: [`identity`], then the catalog once under its bundle ([`crate::catalog_source::stand_ins`]).
fn source(
    cfg: &StorageConfig,
    store: &IdentityStore,
    now_ms: u64,
) -> Result<ProductSource, ProductRefused> {
    let id = identity(store, now_ms)?;
    let stand_ins = crate::catalog_source::stand_ins(cfg.catalog.as_ref(), id.service.bundle());
    Ok(ProductSource {
        meta: id.meta,
        stand_ins,
        cluster: id.cluster,
    })
}

/// One `ReadPolicyState` through the product adapter of `s` over namespace A's store, and the store's snapshot count.
fn read_policy_state(s: ProductSource) -> (Result<Vec<u8>, nv_stx_errors::NvStxError>, usize) {
    let a = adapter(s.stand_ins, store_of_a(), s.cluster);
    let bytes = encode_read_policy_state(&request()).unwrap();
    let r = block(a.read_policy_state(&lb(), &bytes));
    (r, a.ports().store.snapshots())
}

/// ALLOW: a generic storage's provisioned identity and meta-plane credential load at the injected time, the
/// root-signed catalog is its stand-in source, and `ReadPolicyState` is served from it: the answer's
/// `namespace_authority` is the catalog's row (profile 0x60) at the stripe's policy generation, from one snapshot.
#[test]
fn allow_a_generic_storage_serves_meta_from_the_catalog() {
    let w = World::new("allow");
    let store = w.store("allow", true, &w.meta_ca);
    let cfg = w.config("allow", Some(w.root.sign_catalog(1, &doc()).unwrap()));
    let s = source(&cfg, &store, NOW_MS).unwrap();
    assert_eq!(s.meta.ca(), store.meta.as_ref().unwrap().ca.as_path());
    assert_eq!(s.cluster, ClusterId::from_bytes(CLUSTER).unwrap());
    let want = s
        .stand_ins
        .namespace_authority(&scope())
        .expect("the catalog's row")
        .view(PolicyGeneration::new(4).unwrap());
    assert_eq!(
        want.profile_id,
        NamespaceProfileId::from_bytes([0x60; 16]).unwrap()
    );
    let (r, snapshots) = read_policy_state(s);
    let ans = decode_policy_state_answer(&r.unwrap(), &request()).unwrap();
    assert_eq!(ans.namespace_authority, want);
    assert_eq!(snapshots, 1, "one snapshot");
    let _ = fs::remove_dir_all(&w.dir);
}

/// DENY: no catalog, a catalog another root signed, and one below its durable floor each leave the stand-ins empty
/// (OD-MD-36 C1), never another source. Every port is then empty, the endpoint directory included, so the adapter's
/// acceptance rule refuses first with its uniform `AUZ_SERVICE_NOT_ASSIGNED`, before any snapshot (with the endpoint
/// known, the guard stand-ins' refusal is `MD_VALUE_MALFORMED`: CP-019's
/// `p6_product_stand_ins_refuse_without_a_catalog_and_answer_with_one`).
#[test]
fn deny_no_catalog_or_a_bad_one_refuses_before_any_snapshot() {
    let w = World::new("bad-catalog");
    let store = w.store("bad", true, &w.meta_ca);
    let other = pki::new_root(NOW_S - 3600, NOW_S + 86_400).unwrap();
    let older = w.config("older", Some(w.root.sign_catalog(2, &doc()).unwrap()));
    fs::write(&older.catalog.as_ref().unwrap().floor, b"3\n").unwrap();
    for (what, cfg) in [
        ("no catalog", w.config("none", None)),
        (
            "another root",
            w.config("other", Some(other.sign_catalog(1, &doc()).unwrap())),
        ),
        ("below the floor", older),
    ] {
        let s = source(&cfg, &store, NOW_MS).expect(what);
        assert!(matches!(s.stand_ins, ProductStandIns::None), "{what}");
        let (r, snapshots) = read_policy_state(s);
        assert_eq!(
            r.expect_err(what).code(),
            nv_stx_errors::auz::AUZ_SERVICE_NOT_ASSIGNED,
            "{what}"
        );
        assert_eq!(snapshots, 0, "{what}: no read");
    }
    let _ = fs::remove_dir_all(&w.dir);
}

/// DENY: a wrong meta plane builds no host: a bundle with no meta plane, a meta leaf issued by the svc CA (another
/// plane), a CA file that is the svc plane, and no meta-plane keys at all. Each is a configuration refusal (78).
#[test]
fn deny_a_wrong_meta_plane() {
    let w = World::new("plane");
    let cfg = w.config("plane", Some(w.root.sign_catalog(1, &doc()).unwrap()));
    let refused = |store: &IdentityStore| match source(&cfg, store, NOW_MS) {
        Err(ProductRefused::Config(why)) => why,
        other => panic!("not refused: {other:?}"),
    };
    let why = refused(&w.store("no-plane", false, &w.meta_ca));
    assert!(why.starts_with("identity.store.metadata"), "{why}");
    let why = refused(&w.store("svc-leaf", true, &w.svc_ca));
    assert!(why.starts_with("identity.store.metadata"), "{why}");
    let svc_ca_file = w.store("svc-ca", true, &w.meta_ca);
    fs::write(
        &svc_ca_file.meta.as_ref().unwrap().ca,
        pki::cert_pem(w.svc_ca.cert_der()),
    )
    .unwrap();
    let why = refused(&svc_ca_file);
    assert!(why.starts_with("identity.store.metadata"), "{why}");
    let mut no_keys = w.store("no-keys", true, &w.meta_ca);
    no_keys.meta = None;
    assert!(refused(&no_keys).starts_with("identity.store.metadata_trust_bundle"));
    // PRESERVE pair: the same world's own meta plane loads
    assert!(source(&cfg, &w.store("ok", true, &w.meta_ca), NOW_MS).is_ok());
    let _ = fs::remove_dir_all(&w.dir);
}
