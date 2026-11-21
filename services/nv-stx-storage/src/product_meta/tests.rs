//! S1.23 P5b, both halves of the product META host: a provisioned cluster (SEAM-13's test PKI: a P-384 root signing the
//! trust bundle with `svc` and `meta` planes, the admission member, storage's key store, chain and decision, its
//! meta-plane leaf and key) and a catalog the same root signs. The store is CP-019's in-memory `MemPolicyStore`
//! (test-doubles, dev edge only) holding namespace A's policy stripe 0, so the adapter's acceptance rule, stand-ins and
//! snapshot run unchanged and the snapshot count is the independent oracle of "no read". Every DENY departs from the
//! ALLOW by one input.
//!
//! P3b-2 S3: the delivered rings and the R-A clock. `LookupCredential` runs through the same product adapter over the
//! signed catalog, with a credential record sealed under the `s3-credential-seal` member and an injected kernel clock
//! reading; its independent oracle is SEAM-14's SigV4 derivation of the secret. The ring tests drive the product
//! rings directly against nv-stx-auth's seal and CP-019's `TokenSealer`.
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

// S4.21 5a: method 7 through the product wiring over the assignment records (the in-memory authority is data-path's)
#[cfg(feature = "data-path")]
#[path = "tests_meter.rs"]
mod meter;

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
    BucketId, CredentialId, EndpointId, NamespaceId, NamespaceProfileId, NodeId, PrincipalId,
    TenantId,
};
use nv_stx_types::{CredentialRef, NamespaceScope, PolicyGuardKey, ServiceInstanceRef};

use nv_stx_auth::AuthError;
use nv_stx_auth::s3cred::seal::seal_secret;
use nv_stx_auth::s3cred::{
    CredentialKind, CredentialState, S3CredentialRecord, SECRET_LEN, SecretOpener, SecretSealer,
    date_start_ms, sigv4_signing_key,
};
use nv_stx_cp_019_tikv_metadata::record_value::credential_rows;
use nv_stx_cp_019_tikv_metadata::token_seal::{Expect, TokenRootRing, TokenSealer};
use nv_stx_identity::secrets::{
    RingInstall, RingKey as IdRingKey, RingKeyState as IdState, RingPurpose as IdPurpose,
    RingScope as IdScope, ServiceSecretRing,
};
use nv_stx_kernel_clock::KernelClockReading;
use nv_stx_metadata::lb_adapter::LookupCredential;
use nv_stx_metadata::lb_adapter::wire::{decode_credential_answer, encode_lookup_credential};
use nv_stx_types::principal::AuthorityScope;
use nv_stx_types::token::{TokenHeader, TokenKind};

use super::*;
use crate::acceptor::KEY_NAME;
use crate::config::{CatalogConfig, IdentityStore, MetaStore};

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
                instance_id: None,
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
/// is assigned to it, and A's namespace authority names profile 0x60. P3b-2 S5: storage's node holds records as
/// instance [`HOLDER_INSTANCE`] (its `holders[]` row, the product exec server's instance).
fn doc() -> Vec<u8> {
    doc_holding(Some(NODE))
}

/// The instance the catalog's `holders[]` row names for storage's node.
const HOLDER_INSTANCE: [u8; 16] = [0x49; 16];

/// [`doc`] whose one `holders[]` row names `holder` (none: no row).
fn doc_holding(holder: Option<[u8; 16]>) -> Vec<u8> {
    let s = scope();
    let holders: Vec<serde_json::Value> = holder
        .iter()
        .map(|n| {
            serde_json::json!({
                "node": NodeId::from_bytes(*n).unwrap().to_text(),
                "instance": nv_stx_types::id::InstanceId::from_bytes(HOLDER_INSTANCE).unwrap().to_text(),
                "instance_generation": 3,
            })
        })
        .collect();
    serde_json::to_vec(&serde_json::json!({
        "holders": holders,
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
            // P3b-2 S3: the credential's principal, whose facts LookupCredential answers
            "principal_mirrors": [{
                "principal": principal().to_text(),
                "generation": 4,
                "kind": "local-user",
                "home": format!("tenant:{}", s.tenant.to_text()),
                "membership": "active",
            }],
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
        folder_chain: nv_stx_metadata::lb_adapter::FolderChain::default(),
        version_id: None,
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
    // the start's step 2 (`product_start::check`): the one ServiceIdentity, whose refusal names its key
    let at = || {
        (
            NOW_MS,
            nv_stx_identity::cert::UnixTime::since_unix_epoch(core::time::Duration::from_millis(
                NOW_MS,
            )),
        )
    };
    let (_, service) = crate::acceptor::Identity::load_product_with_source(store, at, "test")
        .map_err(|e| ProductRefused::Config(e.0))?;
    // step 6 needs the credential; a store without one builds no host
    let meta = store.meta.as_ref().ok_or_else(|| {
        ProductRefused::Config(
            "identity.store.metadata_trust_bundle: no meta-plane credential, so no META host"
                .to_owned(),
        )
    })?;
    let id = identity(service, meta, now_ms)?;
    let stand_ins = crate::catalog_source::stand_ins(cfg.catalog.as_ref(), id.service.bundle());
    Ok(ProductSource {
        meta: id.meta,
        stand_ins,
        cluster: id.cluster,
    })
}

/// One `ReadPolicyState` through the product adapter of `s` over namespace A's store, and the store's snapshot count.
fn read_policy_state(s: ProductSource) -> (Result<Vec<u8>, nv_stx_errors::NvStxError>, usize) {
    let a = adapter(
        s.stand_ins,
        store_of_a(),
        s.cluster,
        std::sync::Arc::new(delivered()),
        SyncedUpper::new(synced),
    );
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

/// What [`settle`] sets, in place of CP-019's authority (which needs a PD to exist).
#[derive(Default)]
struct Settled {
    lease: bool,
    time_writer: Option<NodeId>,
}

impl StartSettings for Settled {
    fn with_gc_lease(mut self, _: Arc<BrokerLease>) -> Self {
        self.lease = true;
        self
    }
    fn with_time_writer(mut self, node: &NodeId) -> Self {
        self.time_writer = Some(*node);
        self
    }
}

/// The product start's authority certifies time as storage's own verified node (cds-reh r6 and s118-b2: without it
/// every product frontier CAS was `MD_SCOPE_VIOLATION`, `time_state.rs` "no time writer node on this authority").
/// ALLOW: [`settle`] over the start's [`ProductIdentity`] sets the lease and the writer, which is the leaf's node and
/// the node the product sampler certifies frontiers as (the acceptor identity's, `serve::product_exec_inputs`).
/// DENY: an authority the start did not settle has no writer, the state CP-019 refuses every frontier and
/// NodeTimeStatus write in (fail closed); and a store that does not verify builds no identity, so nothing to settle.
#[test]
fn product_authority_certifies_time_as_the_verified_node() {
    let w = World::new("time-writer");
    let at = || {
        (
            NOW_MS,
            nv_stx_identity::cert::UnixTime::since_unix_epoch(core::time::Duration::from_millis(
                NOW_MS,
            )),
        )
    };
    let store = w.store("ok", true, &w.meta_ca);
    let (acceptor, service) =
        crate::acceptor::Identity::load_product_with_source(&store, at, "test").unwrap();
    let id = identity(service, store.meta.as_ref().unwrap(), NOW_MS).unwrap();
    let lease = BrokerLease::new(GcConfig::default()).unwrap();
    let s = settle(Settled::default(), lease, &id);
    assert!(s.lease);
    assert_eq!(s.time_writer, Some(NodeId::from_bytes(NODE).unwrap()));
    assert_eq!(
        s.time_writer.map(|n| *n.as_bytes()),
        Some(acceptor.node_id())
    );
    // DENY: no settle, no writer
    assert_eq!(Settled::default().time_writer, None);
    // DENY: a meta leaf from another plane verifies no identity
    let other = w.store("svc-leaf", true, &w.svc_ca);
    let (_, service) =
        crate::acceptor::Identity::load_product_with_source(&other, at, "test").unwrap();
    assert!(identity(service, other.meta.as_ref().unwrap(), NOW_MS).is_err());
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

// ---- P3b-2 S3: the delivered rings and the R-A clock ------------------------------------------------------------------

const DATE: [u8; 8] = *b"20261103";
const REGION: &str = "us-east-1";
const AKID: &str = "NXAAAAAAAAAAAAAAAAAA";
/// The `s3-credential-seal` member 1's key, the `cp019-token-root` member 1's, and any second member's.
const SEAL_KEY: [u8; 32] = [0x6B; 32];
const TOKEN_KEY: [u8; 32] = [0x7C; 32];
const OTHER_KEY: [u8; 32] = [0x2D; 32];

fn principal() -> PrincipalId {
    PrincipalId::from_bytes([0x50; 16]).unwrap()
}

fn credential_id() -> CredentialId {
    CredentialId::from_bytes([0x43; 16]).unwrap()
}

fn secret() -> [u8; SECRET_LEN] {
    [0x5A; SECRET_LEN]
}

/// One hour into `DATE`, in Unix nanoseconds.
fn at_date_ns() -> i128 {
    i128::from(date_start_ms(DATE).unwrap() + 3_600_000) * 1_000_000
}

/// An injected kernel clock reading at one hour into `DATE`: synchronised with a 2 ms error.
fn synced() -> std::io::Result<KernelClockReading> {
    Ok(KernelClockReading {
        realtime_ns: at_date_ns(),
        state: 0,
        status: 0,
        max_error_us: 2_000,
        est_error_us: 0,
    })
}

/// The same reading with the kernel's unsynchronised flag set.
fn unsynced() -> std::io::Result<KernelClockReading> {
    let mut r = synced()?;
    r.status = nv_stx_kernel_clock::STA_UNSYNC;
    Ok(r)
}

/// The same reading with a maximum error just over the 5 s bound.
fn wide_error() -> std::io::Result<KernelClockReading> {
    let mut r = synced()?;
    r.max_error_us = crate::product_start::SYNC_MAX_ERROR_US + 1;
    Ok(r)
}

fn member(key_id: u32, state: IdState, key: [u8; 32]) -> IdRingKey {
    IdRingKey {
        key_id,
        state,
        not_after_ms: u64::MAX,
        secret: zeroize::Zeroizing::new(key),
    }
}

/// The product rings of a P9 delivery whose `s3-credential-seal` holds `seal` and `cp019-token-root` holds `token`.
fn rings(seal: Vec<IdRingKey>, token: Vec<IdRingKey>) -> ProductRings {
    let ring = |purpose, keys| {
        RingInstall::Advanced(ServiceSecretRing {
            purpose,
            scope: IdScope::Cluster,
            generation: 1,
            keys,
        })
    };
    ProductRings::from_installed(vec![
        ring(IdPurpose::S3CredentialSeal, seal),
        ring(IdPurpose::Cp019TokenRoot, token),
    ])
    .unwrap()
}

/// A delivery with one Active member in each ring (key ID 1).
fn delivered() -> ProductRings {
    rings(
        vec![member(1, IdState::Active, SEAL_KEY)],
        vec![member(1, IdState::Active, TOKEN_KEY)],
    )
}

/// Namespace A's store plus the credential's two rows (`0x08` and its `0x45` index), its secret sealed under
/// `s3-credential-seal` member 1.
fn store_with_credential() -> MemPolicyStore {
    let mut m = store_of_a();
    let rec = S3CredentialRecord {
        credential_id: credential_id(),
        access_key_id: AKID.to_owned(),
        scope: scope(),
        principal_id: principal(),
        kind: CredentialKind::Permanent,
        restriction: None,
        sealed_secret: seal_secret(
            &SEAL_KEY,
            1,
            scope(),
            credential_id(),
            &secret(),
            &SystemRandom::new(),
        )
        .unwrap(),
        state: CredentialState::Active,
        credential_generation: CredentialGeneration::new(3).unwrap(),
        created_at_ms: 1,
        expires_at_ms: None,
    };
    for (k, v) in credential_rows(&rec).unwrap() {
        m.insert(k, v);
    }
    m
}

/// One `LookupCredential` for `AKID` on endpoint 0x45 at generation 7 through the product adapter over the signed
/// catalog of world `tag`, with the delivered rings, on the kernel clock reading `read`.
fn lookup(
    tag: &str,
    read: crate::stamp::ReadKernelClock,
) -> Result<zeroize::Zeroizing<Vec<u8>>, nv_stx_errors::NvStxError> {
    let w = World::new(tag);
    let store = w.store(tag, true, &w.meta_ca);
    let cfg = w.config(tag, Some(w.root.sign_catalog(1, &doc()).unwrap()));
    let s = source(&cfg, &store, NOW_MS).unwrap();
    let a = adapter(
        s.stand_ins,
        store_with_credential(),
        s.cluster,
        std::sync::Arc::new(delivered()),
        SyncedUpper::new(read),
    );
    let req = encode_lookup_credential(&LookupCredential {
        endpoint: EndpointId::from_bytes([0x45; 16]).unwrap(),
        endpoint_generation: EndpointGeneration::new(7).unwrap(),
        access_key_id: AKID.as_bytes().to_vec(),
        date: DATE,
        region: REGION.to_owned(),
    })
    .unwrap();
    let r = block(a.lookup_credential(&lb(), &req));
    let _ = fs::remove_dir_all(&w.dir);
    r
}

/// A read-plan token header of namespace A, valid 30 s past `now_ms`.
fn plan_header(now_ms: u64) -> TokenHeader {
    TokenHeader {
        kind: TokenKind::ReadPlan,
        authority: AuthorityScope::Cluster(ClusterId::from_bytes(CLUSTER).unwrap()),
        scope: scope(),
        bucket: Some(BucketId::from_bytes([0x42; 16]).unwrap()),
        scope_generation: 7,
        expires_at_ms: NonZeroU64::new(now_ms + 30_000).unwrap(),
        sealing_key_id: 0,
    }
}

fn plan_expect(now_ms: u64) -> Expect {
    let h = plan_header(now_ms);
    Expect {
        kind: h.kind,
        authority: h.authority,
        scope: h.scope,
        bucket: h.bucket,
        scope_generation: h.scope_generation,
        now_ms,
    }
}

/// ALLOW (SEAM-14 §3.8, R-A): with the delivered `s3-credential-seal` ring and a synchronised kernel clock, the product
/// adapter derives the date-scoped key: it equals SEAM-14's SigV4 derivation of the secret, for the catalog's principal.
#[test]
fn product_meta_lookup_derives_with_the_delivered_seal_ring() {
    let bytes = lookup("lookup-allow", synced).expect("derived");
    let ans = decode_credential_answer(&bytes, &scope().namespace).unwrap();
    assert_eq!(
        ans.k_signing.expose(),
        &*sigv4_signing_key(&secret(), DATE, REGION)
    );
    assert_eq!(ans.principal, principal());
    assert_eq!(ans.credential.id, credential_id());
}

/// DENY (SEAM-14 OD-AUZ-05, R-A): the same lookup on an unsynchronised kernel clock, or one whose maximum error is over
/// 5 s, has no trusted time: `AUZ_TIME_UNTRUSTED`, no key. Never the system clock.
#[test]
fn product_meta_lookup_refuses_time_untrusted_when_unsynced() {
    for (what, read) in [
        ("unsynced", unsynced as crate::stamp::ReadKernelClock),
        ("wide error", wide_error),
    ] {
        assert_eq!(SyncedUpper::new(read).now_ms(), None, "{what}");
        let r = lookup(&format!("lookup-{}", what.replace(' ', "-")), read);
        assert_eq!(
            r.expect_err(what).code(),
            nv_stx_errors::auz::AUZ_TIME_UNTRUSTED,
            "{what}"
        );
    }
    // the R-A reading is the upper bound: point + ceil(2 ms) + 1 ms
    assert_eq!(
        SyncedUpper::new(synced).now_ms(),
        Some(u64::try_from(at_date_ns() / 1_000_000).unwrap() + 3)
    );
}

/// DENY (SEAM-14 INV-AUZ-42, SEAM-03 §3.10): with no Active member, nothing is sealed: the credential sealer refuses
/// and the token root names no sealing member, so CP-019's `TokenSealer` refuses, though the VerifyOnly members still
/// open. PRESERVE pair: with member 2 Active beside them, both seal under member 2 and the results open.
#[test]
fn product_rings_seal_only_with_the_active_member() {
    let now = NOW_MS;
    let tokens = TokenSealer::new();
    let none = rings(
        vec![member(1, IdState::VerifyOnly, SEAL_KEY)],
        vec![member(1, IdState::VerifyOnly, TOKEN_KEY)],
    );
    assert!(none.seal.holds_ring(scope()), "VerifyOnly still opens");
    assert_eq!(
        none.seal
            .seal_active(scope(), credential_id(), &secret())
            .unwrap_err(),
        AuthError::DependencyUnavailable
    );
    assert_eq!(none.token_root.active(), None);
    assert_eq!(
        tokens
            .seal(&none.token_root, &plan_header(now), b"plan", now)
            .unwrap_err()
            .code(),
        nv_stx_errors::err::ERR_INTERNAL
    );
    // PRESERVE
    let two = rings(
        vec![
            member(1, IdState::VerifyOnly, SEAL_KEY),
            member(2, IdState::Active, OTHER_KEY),
        ],
        vec![
            member(1, IdState::VerifyOnly, TOKEN_KEY),
            member(2, IdState::Active, OTHER_KEY),
        ],
    );
    let sealed = two
        .seal
        .seal_active(scope(), credential_id(), &secret())
        .unwrap();
    assert_eq!(sealed.key_id, 2);
    assert_eq!(
        *two.seal.open(scope(), credential_id(), &sealed).unwrap(),
        secret()
    );
    assert_eq!(two.token_root.active(), Some(2));
    let t = tokens
        .seal(&two.token_root, &plan_header(now), b"plan", now)
        .unwrap();
    assert_eq!(
        nv_stx_types::token::split(&t)
            .unwrap()
            .header
            .sealing_key_id,
        2
    );
    assert_eq!(
        tokens
            .open(&two.token_root, &t, &plan_expect(now))
            .unwrap()
            .as_slice(),
        b"plan"
    );
}

/// DENY (SEAM-13 §3.19): a Retired member opens nothing: a credential secret sealed under member 1 is refused once
/// member 1 is Retired (and a ring of Retired members only holds no ring, so every key answers 503 alike), and a plan
/// token sealed under member 1 no longer opens (`MD_TOKEN_INVALID`). PRESERVE pair: member 1 VerifyOnly opens both.
#[test]
fn a_retired_member_opens_nothing() {
    let now = NOW_MS;
    let tokens = TokenSealer::new();
    let sealed = seal_secret(
        &SEAL_KEY,
        1,
        scope(),
        credential_id(),
        &secret(),
        &SystemRandom::new(),
    )
    .unwrap();
    let t = tokens
        .seal(&delivered().token_root, &plan_header(now), b"plan", now)
        .unwrap();
    let with_1 = |state| {
        rings(
            vec![
                member(1, state, SEAL_KEY),
                member(2, IdState::Active, OTHER_KEY),
            ],
            vec![
                member(1, state, TOKEN_KEY),
                member(2, IdState::Active, OTHER_KEY),
            ],
        )
    };
    let retired = with_1(IdState::Retired);
    assert!(
        retired
            .seal
            .open(scope(), credential_id(), &sealed)
            .is_err(),
        "a Retired member opened a secret"
    );
    assert_eq!(
        tokens
            .open(&retired.token_root, &t, &plan_expect(now))
            .unwrap_err()
            .code(),
        nv_stx_errors::md::MD_TOKEN_INVALID
    );
    let only_retired = rings(
        vec![member(1, IdState::Retired, SEAL_KEY)],
        vec![member(1, IdState::Active, TOKEN_KEY)],
    );
    assert!(!only_retired.seal.holds_ring(scope()));
    // PRESERVE
    let verify = with_1(IdState::VerifyOnly);
    assert_eq!(
        *verify.seal.open(scope(), credential_id(), &sealed).unwrap(),
        secret()
    );
    assert_eq!(
        tokens
            .open(&verify.token_root, &t, &plan_expect(now))
            .unwrap()
            .as_slice(),
        b"plan"
    );
}

// ---- S1.23 P3b: the product start's order (`serve::product_prestart`) -------------------------------------------------

#[cfg(not(feature = "bed-file-identity"))]
mod start_order {
    use super::*;
    use crate::serve::{StartError, product_prestart};
    use nv_stx_identity::keystore::Zeroizing;
    use nv_stx_identity::secrets::{
        RingKey, RingKeyState, RingPurpose, RingScope, ServiceSecretRing, seal_ring,
    };

    fn at_now() -> (u64, nv_stx_identity::cert::UnixTime) {
        (
            NOW_MS,
            nv_stx_identity::cert::UnixTime::since_unix_epoch(core::time::Duration::from_millis(
                NOW_MS,
            )),
        )
    }

    /// An lb account uid that is never this process's own.
    fn lb_account(_: &str) -> Result<u32, nv_stx_net::proc_ids::AccountRefusal> {
        Ok(u32::MAX - 7)
    }

    fn no_account(_: &str) -> Result<u32, nv_stx_net::proc_ids::AccountRefusal> {
        Err(nv_stx_net::proc_ids::AccountRefusal::Absent)
    }

    /// This process's own uid as the lb account's (the distinct-uid rule refuses it).
    fn own_account(_: &str) -> Result<u32, nv_stx_net::proc_ids::AccountRefusal> {
        Ok(nv_stx_net::proc_ids::current().unwrap().euid)
    }

    /// `store` with both cluster rings sealed to its ring-recipient key by the admission member (P9's step 3).
    fn with_rings(w: &World, mut s: IdentityStore, tag: &str) -> IdentityStore {
        let spki = FileKeyStore::open(&s.key_store)
            .unwrap()
            .generate(crate::config::DEFAULT_RING_KEY)
            .unwrap();
        let (_, si) =
            crate::acceptor::Identity::load_product_with_source(&s, at_now, "test").unwrap();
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
            let p = w.dir.join(format!("{name}-{tag}"));
            let sealed = seal_ring(&ring, &spki, &serial, |tbs: &[u8]| {
                w.member
                    .sign(&SystemRandom::new(), tbs)
                    .ok()
                    .map(|s| s.as_ref().to_vec())
            })
            .unwrap();
            fs::write(&p, sealed).unwrap();
            paths.push(p);
        }
        s.secret_rings = Some(crate::config::SecretRings {
            s3_credential_seal: paths[0].clone(),
            cp019_token_root: paths[1].clone(),
        });
        s
    }

    /// A start configuration of `w` whose runtime directory is its own scratch (it must stay empty), with topology
    /// labels, a signed catalog, and PD on a loopback port where nothing listens.
    fn start_cfg(w: &World, tag: &str) -> StorageConfig {
        start_cfg_of(w, tag, &doc())
    }

    /// [`start_cfg`] over the catalog document `catalog`.
    fn start_cfg_of(w: &World, tag: &str, catalog: &[u8]) -> StorageConfig {
        let mut cfg = w.config(tag, Some(w.root.sign_catalog(1, catalog).unwrap()));
        cfg.runtime_dir = w.dir.join(format!("run-{tag}"));
        fs::create_dir_all(&cfg.runtime_dir).unwrap();
        cfg.topology = Some(crate::config::TopologyValues {
            site: "s1".into(),
            rack: "r1".into(),
            server: "storage-0".into(),
        });
        // 127.0.0.1 port 9 (discard): nothing listens on a CI host; plaintext is allowed for a loopback PD only
        cfg.pd_endpoints = vec!["127.0.0.1:9".parse().unwrap()];
        cfg.tikv_loopback_plaintext = true;
        // WP-D3-17 L2b (the SEAM-19 key owner's condition (b)): a `prod` start needs `[identity.feed]`, parsed by the
        // real parser: the world's one feed-sign member (node 0x11..) at a loopback port where nothing listens
        cfg.identity_feed = crate::config::tests::product_config(
            serde_json::json!({ "feed": crate::config::tests::feed_values(
                MEMBER_ID,
                &NodeId::from_bytes([0x11; 16]).unwrap().to_text(),
                CLUSTER,
            ) }),
            serde_json::json!({ "site": "s1", "rack": "r1", "server": "storage-0" }),
        )
        .unwrap()
        .identity_feed;
        cfg
    }

    /// WP-D3-17 L2: storage's decision as the agent serves it for `store`: the store's production decision re-signed by
    /// the member with a 10-minute lifetime (within the service TTL cap), bound to the store's leaf.
    fn served_for(w: &World, store: &IdentityStore) -> Vec<u8> {
        served_until(w, store, TD, NOW_MS + 600_000)
    }

    /// L2a review M3: a decision the agent serves that product start refuses for its TTL cap alone: valid in every other
    /// check, its `not_after` 1 ms past `SERVICE_TTL_MAX_MS` + `SERVICE_TTL_SKEW_SLACK_MS` ahead of the start's clock
    /// (the cap is 3 days, so a day-long decision is within it).
    fn served_over_cap(w: &World, store: &IdentityStore, td: &str) -> Vec<u8> {
        use nv_stx_identity::decision::ttl::{SERVICE_TTL_MAX_MS, SERVICE_TTL_SKEW_SLACK_MS};
        served_until(
            w,
            store,
            td,
            NOW_MS + SERVICE_TTL_MAX_MS + SERVICE_TTL_SKEW_SLACK_MS + 1,
        )
    }

    /// Storage's production decision in trust domain `td`, bound to `store`'s leaf, issued 1 s before `NOW_MS` and valid
    /// until `not_after_ms`, signed by the member.
    fn served_until(w: &World, store: &IdentityStore, td: &str, not_after_ms: u64) -> Vec<u8> {
        let pem = fs::read(&store.service_cert_chain).unwrap();
        let leaf = nv_stx_identity::cert::pem_certificates(&pem).unwrap()[0]
            .as_ref()
            .to_vec();
        let mut d = w.decision(leaf_spki_sha256(&leaf).unwrap());
        d.common.trust_domain = td.to_owned();
        if nv_stx_identity::names::is_dev_trust_domain(td) {
            // a dev-* domain carries development decisions only (the codec refuses a production one there)
            d.common.mode = DecisionMode::Development;
        }
        d.common.issued_at_ms = NOW_MS - 1000;
        d.common.not_after_ms = not_after_ms;
        sign_decision(&d, |tbs| {
            w.member
                .sign(&SystemRandom::new(), tbs)
                .ok()
                .map(|s| s.as_ref().to_vec())
        })
        .unwrap()
    }

    /// The product prestart of `cfg` over `store` (a `prod` domain), with storage's decision delivered by a fake agent
    /// serving `served` on a socket outside `cfg.runtime_dir` (WP-D3-17 L2: in a non-dev domain the decision comes from
    /// the agent; the provisioned file is the fallback in a dev-* domain only).
    fn prestart(
        cfg: &StorageConfig,
        store: &IdentityStore,
        account: fn(&str) -> Result<u32, nv_stx_net::proc_ids::AccountRefusal>,
        served: Vec<u8>,
    ) -> Result<crate::serve::ProductReady, StartError> {
        let dir = store.key_store.parent().unwrap();
        let agent = crate::svcadmit_client::fake::FakeAgent::start(
            dir,
            "agent.sock",
            TD,
            NodeId::from_bytes(NODE).unwrap(),
            [0xD1; 16],
            Ok(served),
        );
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
            .block_on(product_prestart(
                cfg,
                store,
                at_now,
                account,
                &std::sync::Arc::new(crate::time_status::TimeStatus::new(String::new())),
                Some(&agent.socket),
                None,
            ))
    }

    fn empty(dir: &std::path::Path) -> bool {
        fs::read_dir(dir).unwrap().next().is_none()
    }

    /// S1.23 P3b, DENY: an identity refusal is 78 and writes nothing: storage's service certificate chain replaced by
    /// garbage (beside a usable agent-served decision) refuses at `product_start::check` step 2, before the catalog (its
    /// floor file is never created) and before any socket file (the runtime directory stays empty); a refused start
    /// never reaches READY, which follows the bind. A garbage decision served by the agent refuses at the same step
    /// and writes nothing either, but as 75 (L2a review M3: a refused served decision is retryable, never 78). The same
    /// holds for a missing `[topology]`, a missing lb account and an lb account that is storage's own uid, each refused
    /// (78) after the identity check and before the META host is dialled.
    #[test]
    fn p3b_an_identity_refusal_is_78_and_writes_nothing() {
        let w = World::new("p3b-id");
        let store = with_rings(&w, w.store("id", true, &w.meta_ca), "id");
        let cfg = start_cfg(&w, "id");
        let floor = cfg.catalog.as_ref().unwrap().floor.clone();
        let mut bad = store.clone();
        bad.service_cert_chain = w.dir.join("garbage-chain.pem");
        fs::write(&bad.service_cert_chain, b"not a chain").unwrap();
        let e = prestart(&cfg, &bad, lb_account, served_for(&w, &store))
            .err()
            .expect("refused");
        assert_eq!(e.exit_code(), 78, "{e}");
        assert!(e.to_string().contains("product identity refused"), "{e}");
        assert!(e.to_string().contains("service_cert_chain"), "{e}");
        assert!(!floor.exists(), "the catalog floor was written");
        assert!(empty(&cfg.runtime_dir), "something was written");
        // WP-D3-17 L2: the agent serves garbage (in a prod domain the decision comes from the agent): 75, nothing written
        let mut bad = store.clone();
        bad.admission_result = w.dir.join("garbage-decision");
        fs::write(&bad.admission_result, b"not a decision").unwrap();
        let e = prestart(&cfg, &bad, lb_account, b"not a decision".to_vec())
            .err()
            .expect("refused");
        assert!(matches!(e, StartError::AdmissionMissing(_)), "{e}");
        assert_eq!(e.exit_code(), 75, "{e}");
        assert!(e.to_string().contains("product identity refused"), "{e}");
        assert!(!floor.exists(), "the catalog floor was written");
        assert!(empty(&cfg.runtime_dir), "something was written");
        let mut no_topology = cfg.clone();
        no_topology.topology = None;
        for (what, c, account) in [
            ("topology", &no_topology, lb_account as fn(&str) -> _),
            ("no account", &cfg, no_account),
            ("own uid", &cfg, own_account),
        ] {
            let e = prestart(c, &store, account, served_for(&w, &store))
                .err()
                .expect(what);
            assert_eq!(e.exit_code(), 78, "{what}: {e}");
            assert!(empty(&c.runtime_dir), "{what}: something was written");
        }
        let _ = fs::remove_dir_all(&w.dir);
    }

    /// S1.23 P3b: an unreachable PD is 70 (a restart may fix it), never READY: the identity, rings, catalog, META
    /// identity, topology and lb account all pass, and the META host's dial to a loopback port where nothing listens
    /// fails within the connect bound; nothing is bound, so the runtime directory stays empty. PRESERVE pair: the same
    /// store's identity half passes `product_start::check` (step 6 holds the META identity).
    #[test]
    fn p3b_an_unreachable_pd_is_70_and_never_ready() {
        let w = World::new("p3b-pd");
        let store = with_rings(&w, w.store("pd", true, &w.meta_ca), "pd");
        let cfg = start_cfg(&w, "pd");
        let p = crate::product_start::check(&store, cfg.catalog.as_ref(), at_now).unwrap();
        assert!(p.meta.is_some(), "step 6 holds the META identity");
        let e = prestart(&cfg, &store, lb_account, served_for(&w, &store))
            .err()
            .expect("refused");
        assert_eq!(e.exit_code(), 70, "{e}");
        assert!(e.to_string().starts_with("META host"), "{e}");
        assert!(empty(&cfg.runtime_dir), "something was written");
        let _ = fs::remove_dir_all(&w.dir);
    }

    /// S1.23 P3b, #1845 review MED-3: the META credential is checked again immediately before the dial. DENY: a CA file
    /// that gained a second CA after step 6 refuses (78), never a dial. PRESERVE pair: `p3b_an_unreachable_pd_...`, where
    /// the unchanged file passes the re-check and the dial is reached (70).
    #[test]
    fn p3b_a_meta_ca_file_changed_after_the_check_refuses_before_the_dial() {
        let w = World::new("p3b-med3");
        let store = with_rings(&w, w.store("m3", true, &w.meta_ca), "m3");
        let cfg = start_cfg(&w, "m3");
        let p = crate::product_start::check(&store, cfg.catalog.as_ref(), at_now).unwrap();
        let id = p.meta.expect("META identity");
        let m = store.meta.as_ref().unwrap();
        let extra = pki::new_root(NOW_S - 3600, NOW_S + 86_400).unwrap();
        let mut pem = fs::read_to_string(&m.ca).unwrap();
        pem.push_str(&pki::cert_pem(extra.cert_der()));
        fs::write(&m.ca, pem).unwrap();
        let rings = ProductRings::from_installed(p.rings).unwrap();
        // no metadata-value key source (S4.15 MV-c): this test refuses before any dial
        let r = block(build(
            &cfg,
            &id,
            p.catalog,
            std::sync::Arc::new(rings),
            None,
        ));
        match r {
            Err(ProductRefused::Config(why)) => {
                assert!(why.starts_with("identity.store.metadata"), "{why}");
            }
            Err(other) => panic!("not the re-check's refusal: {other}"),
            Ok(_) => panic!("built over a changed CA file"),
        }
        let _ = fs::remove_dir_all(&w.dir);
    }

    /// S1.23 P3b-2 S5, DENY: a product start whose signed catalog has no `holders[]` row for storage's own verified
    /// node has no instance for its exec server (ResolveRead's candidate could never reach it), so it is refused 78
    /// before the META host is dialled, and nothing is written. One input each: a catalog with no `holders[]` row, one
    /// whose row names another node, and no catalog at all. ALLOW pair: the same start whose catalog names this node
    /// passes the check and reaches the dial (70 on the loopback port where nothing listens), as
    /// `p3b_an_unreachable_pd_is_70_and_never_ready`.
    #[cfg(feature = "data-path")]
    #[test]
    fn product_start_without_a_holders_row_refuses_78() {
        let w = World::new("s5-holders");
        let store = with_rings(&w, w.store("h", true, &w.meta_ca), "h");
        let mut no_catalog = start_cfg(&w, "h-none");
        no_catalog.catalog = None;
        for (what, cfg) in [
            (
                "no holders row",
                start_cfg_of(&w, "h-empty", &doc_holding(None)),
            ),
            (
                "another node's row",
                start_cfg_of(&w, "h-other", &doc_holding(Some([0x3C; 16]))),
            ),
            ("no catalog", no_catalog),
        ] {
            let e = prestart(&cfg, &store, lb_account, served_for(&w, &store))
                .err()
                .expect(what);
            assert_eq!(e.exit_code(), 78, "{what}: {e}");
            assert!(e.to_string().contains("holders[]"), "{what}: {e}");
            assert!(empty(&cfg.runtime_dir), "{what}: something was written");
        }
        // ALLOW: this node's row passes the check; the start goes on to the dial
        let cfg = start_cfg(&w, "h-row");
        let e = prestart(&cfg, &store, lb_account, served_for(&w, &store))
            .err()
            .expect("no PD");
        assert_eq!(e.exit_code(), 70, "{e}");
        assert!(e.to_string().starts_with("META host"), "{e}");
        let _ = fs::remove_dir_all(&w.dir);
    }

    /// The product prestart of `cfg` over `store` with the agent's socket at `agent` (where nothing may listen).
    fn prestart_on(
        cfg: &StorageConfig,
        store: &IdentityStore,
        agent: Option<&std::path::Path>,
    ) -> Result<crate::serve::ProductReady, StartError> {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
            .block_on(product_prestart(
                cfg,
                store,
                at_now,
                lb_account,
                &std::sync::Arc::new(crate::time_status::TimeStatus::new(String::new())),
                agent,
                None,
            ))
    }

    /// WP-D3-17 L2, the XO's condition (a provisioned `admission_result` bypasses the agent's revocation-checked renewal,
    /// so it is never a production source). DENY: a `prod` bundle with its provisioned Production decision and no agent
    /// answering (a socket where nothing listens, and no socket at all) is refused 75 naming
    /// `service_admission_storage_missing`, before anything is written; so is an agent-served decision whose
    /// `not_after` is past the TTL cap (1 ms past it: 75 with the same readiness reason, L2a review M3, never the
    /// unrestarted 78). ALLOW: the
    /// same start with the agent serving a 10-minute decision passes the identity step and reaches the dial (70), and the
    /// identity holds the agent's decision, not the file's.
    #[test]
    fn l2_a_prod_start_takes_its_decision_from_the_agent_never_the_file() {
        let w = World::new("l2-gate");
        let store = with_rings(&w, w.store("g", true, &w.meta_ca), "g");
        let cfg = start_cfg(&w, "g");
        let nowhere = w.dir.join("no-agent.sock");
        for agent in [Some(nowhere.as_path()), None] {
            let e = prestart_on(&cfg, &store, agent)
                .err()
                .expect("no agent, prod");
            assert!(matches!(e, StartError::AdmissionMissing(_)), "{e}");
            assert_eq!(e.exit_code(), 75, "{e}");
            assert!(
                e.to_string()
                    .contains(crate::serve::ADMISSION_MISSING_REASON),
                "{e}"
            );
            assert!(empty(&cfg.runtime_dir), "something was written");
        }
        let over_cap = served_over_cap(&w, &store, TD);
        let e = prestart(&cfg, &store, lb_account, over_cap)
            .err()
            .expect("over the cap");
        assert!(matches!(e, StartError::AdmissionMissing(_)), "{e}");
        assert_eq!(e.exit_code(), 75, "{e}");
        assert!(e.to_string().contains("TTL cap"), "{e}");
        assert!(empty(&cfg.runtime_dir), "something was written");
        // ALLOW
        let served = served_for(&w, &store);
        let e = prestart(&cfg, &store, lb_account, served.clone())
            .err()
            .expect("no PD");
        assert_eq!(e.exit_code(), 70, "{e}");
        assert!(e.to_string().starts_with("META host"), "{e}");
        let start =
            crate::product_start::check_with(&store, cfg.catalog.as_ref(), at_now, Some(&served))
                .unwrap();
        let held = start.identity.held().current();
        assert!(held.served(), "the agent's decision is held");
        assert_eq!(held.not_after_ms(), NOW_MS + 600_000);
        let _ = fs::remove_dir_all(&w.dir);
    }

    /// WP-D3-17 L2, the rule itself (`serve::product_served`). DENY: a `prod` bundle with no agent is refused. ALLOW: the
    /// same store under a `dev-*` bundle uses its provisioned file (`None`: the identity load reads the file), with or
    /// without an agent socket configured.
    #[test]
    fn l2_the_provisioned_file_is_a_source_only_in_a_dev_domain() {
        let w = World::new("l2-dev");
        let store = w.store("d", true, &w.meta_ca);
        let nowhere = w.dir.join("no-agent.sock");
        assert!(matches!(
            crate::serve::product_served(&store, Some(&nowhere)),
            Err(StartError::AdmissionMissing(_))
        ));
        let mut dev = w.content(true);
        dev.trust_domain = "dev-0123456789abcdef".to_owned();
        fs::write(&store.trust_bundle, w.root.sign_bundle(&dev).unwrap()).unwrap();
        assert!(matches!(
            crate::serve::product_served(&store, Some(&nowhere)),
            Ok(None)
        ));
        assert!(matches!(
            crate::serve::product_served(&store, None),
            Ok(None)
        ));
        let _ = fs::remove_dir_all(&w.dir);
    }

    /// `store` moved into the `dev-*` trust domain `td`: its bundle, its leaf (re-issued for the same key with a `td`
    /// URI) and its provisioned decision (re-signed by the member), with no meta-plane credential (the meta leaf names
    /// the `prod` domain), so a start that passes the identity step returns before any dial.
    fn into_dev(w: &World, mut s: IdentityStore, td: &str) -> IdentityStore {
        let mut content = w.content(true);
        content.trust_domain = td.to_owned();
        fs::write(&s.trust_bundle, w.root.sign_bundle(&content).unwrap()).unwrap();
        let spki = FileKeyStore::open(&s.key_store)
            .unwrap()
            .public_key_spki(KEY_NAME)
            .unwrap();
        let cluster = ClusterId::from_bytes(CLUSTER).unwrap().to_text();
        let node = NodeId::from_bytes(NODE).unwrap().to_text();
        let leaf = w
            .svc_ca
            .issue_leaf(
                pki::p256_point(&spki).unwrap(),
                "storage",
                Some(&format!("nvstx://{td}/{cluster}/node/{node}/role/storage")),
                NOW_S - 300,
                NOW_S + 86_400,
            )
            .unwrap();
        fs::write(&s.service_cert_chain, pki::cert_pem(&leaf)).unwrap();
        let mut d = w.decision(leaf_spki_sha256(&leaf).unwrap());
        d.common.trust_domain = td.to_owned();
        // a dev-* domain carries development decisions only (the codec refuses a production one there)
        d.common.mode = DecisionMode::Development;
        let signed = sign_decision(&d, |tbs| {
            w.member
                .sign(&SystemRandom::new(), tbs)
                .ok()
                .map(|s| s.as_ref().to_vec())
        })
        .unwrap();
        fs::write(&s.admission_result, signed).unwrap();
        s.meta = None;
        s
    }

    /// The product prestart of `cfg` over `store` with a fake agent for domain `td` serving `served`, and how many
    /// exchanges the agent answered (so a test knows the served path ran).
    fn prestart_served(
        cfg: &StorageConfig,
        store: &IdentityStore,
        td: &str,
        served: Vec<u8>,
    ) -> (Result<crate::serve::ProductReady, StartError>, usize) {
        let dir = store.key_store.parent().unwrap();
        let agent = crate::svcadmit_client::fake::FakeAgent::start(
            dir,
            "agent-m3.sock",
            td,
            NodeId::from_bytes(NODE).unwrap(),
            [0xD1; 16],
            Ok(served),
        );
        let r = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
            .block_on(product_prestart(
                cfg,
                store,
                at_now,
                lb_account,
                &std::sync::Arc::new(crate::time_status::TimeStatus::new(String::new())),
                Some(&agent.socket),
                None,
            ));
        // the agent counts an exchange before its answer is written; the bounded wait stays as a guard only
        let until = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while agent.served() == 0 && std::time::Instant::now() < until {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        (r, agent.served())
    }

    /// L2a review M3: a served decision that product start refuses (here one whose `not_after` is 1 ms past the TTL cap,
    /// valid in every other check) is never the unrestarted 78. DENY: in a `prod` domain it is 75 naming
    /// `service_admission_storage_missing`, and nothing is written. PRESERVE: a usable served decision beside another
    /// input's refusal (no secret rings) is still 78, so a configuration error does not restart forever. ALLOW: in a
    /// `dev-*` domain the same refused decision falls back to the provisioned file and the start passes (the held
    /// decision is the file's, not served).
    #[test]
    fn l2_m3_a_refused_served_decision_is_75_in_prod_and_the_file_in_dev() {
        let w = World::new("l2-m3");
        // DENY: prod
        let store = with_rings(&w, w.store("p", true, &w.meta_ca), "p");
        let cfg = start_cfg(&w, "p");
        let over_cap = served_over_cap(&w, &store, TD);
        let (r, n) = prestart_served(&cfg, &store, TD, over_cap);
        assert!(n >= 1, "the agent served the decision");
        let e = r.err().expect("a refused served decision in prod");
        assert!(matches!(e, StartError::AdmissionMissing(_)), "{e}");
        assert_eq!(e.exit_code(), 75, "{e}");
        assert_ne!(e.exit_code(), 78, "{e}");
        assert!(
            e.to_string()
                .contains(crate::serve::ADMISSION_MISSING_REASON),
            "{e}"
        );
        assert!(e.to_string().contains("TTL cap"), "{e}");
        assert!(empty(&cfg.runtime_dir), "something was written");
        // PRESERVE: a configuration refusal beside a usable served decision stays 78
        let bare = w.store("c", true, &w.meta_ca);
        let cfg_c = start_cfg(&w, "c");
        let (r, n) = prestart_served(&cfg_c, &bare, TD, served_for(&w, &bare));
        assert!(n >= 1, "the agent served the decision");
        let e = r.err().expect("no rings");
        assert!(matches!(e, StartError::Config(_)), "{e}");
        assert_eq!(e.exit_code(), 78, "{e}");
        assert!(e.to_string().contains("secret_rings"), "{e}");
        // ALLOW: dev-*
        let td = "dev-0123456789abcdef";
        let dev = with_rings(&w, into_dev(&w, w.store("d", true, &w.meta_ca), td), "d");
        let cfg_d = start_cfg(&w, "d");
        let (r, n) = prestart_served(&cfg_d, &dev, td, served_over_cap(&w, &dev, td));
        assert!(n >= 1, "the agent served the decision");
        let ready = match r {
            Ok(ready) => ready,
            Err(e) => panic!("dev fallback refused: {e} ({})", e.exit_code()),
        };
        let held = ready.start.identity.held().current();
        assert!(
            !held.served(),
            "the provisioned file is held, not the served decision"
        );
        assert_eq!(held.not_after_ms(), NOW_MS + 86_400_000);
        let _ = fs::remove_dir_all(&w.dir);
    }
}

/// S6.23 L1: C2 `ReadClusterMembership` (method 14) through a product-typed META host (the product adapter over the
/// stand-ins, as `serve` builds it), in a product build. The read is a counting double of the start's
/// `meta_serve::membership_read`; the lb's own codec (`decode_cluster_membership`) is the oracle for the answer.
mod cluster_membership {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use nv_stx_metadata::records::cluster_membership::{
        ClusterMembership, Member, cluster_membership_key, decode_cluster_membership,
    };
    use nv_stx_rpc::meta::method::READ_CLUSTER_MEMBERSHIP;

    use super::*;
    use crate::acceptor::{MetaFailure, MetaServe};
    use crate::meta_serve::MembershipRead;

    fn record() -> ClusterMembership {
        ClusterMembership {
            cluster_epoch: 3,
            protocol_floor: 1,
            created_on_empty: false,
            members: vec![Member::seeded([0x11; 16]), Member::seeded([0x22; 16])],
        }
    }

    /// A read answering `answer` (`None`: no record) and counting its calls.
    fn read_of(
        answer: Option<(ClusterMembership, u64)>,
        reads: &Arc<AtomicUsize>,
    ) -> MembershipRead {
        let reads = Arc::clone(reads);
        Arc::new(move || {
            reads.fetch_add(1, Ordering::SeqCst);
            let answer = answer.clone();
            Box::pin(async move { Ok(answer) })
        })
    }

    fn host(
        rt: &tokio::runtime::Runtime,
    ) -> crate::meta_serve::MetaHost<
        ProductStandIns,
        ProductStandIns,
        MemPolicyStore,
        ProductStandIns,
        SharedRings,
        SyncedUpper,
        SharedRings,
        ProductStandIns,
    > {
        crate::meta_serve::MetaHost::from_adapter(
            adapter(
                ProductStandIns::None,
                MemPolicyStore::default(),
                ClusterId::from_bytes(CLUSTER).unwrap(),
                Arc::new(delivered()),
                SyncedUpper::new(synced),
            ),
            rt.handle().clone(),
        )
    }

    fn method() -> u16 {
        u16::try_from(READ_CLUSTER_MEMBERSHIP).unwrap()
    }

    /// ALLOW: with the read set (as `serve` sets it), the exact key is answered with the record at its revision, which
    /// the lb's codec decodes back to the same record; no record is answered empty. DENY: a body other than the key
    /// (one byte changed, a byte more, empty) is `MD_KEY_MALFORMED` and the record is never read.
    #[test]
    fn s623_l1_a_product_meta_host_serves_method_14_and_refuses_a_wrong_key_unread() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let key = cluster_membership_key().unwrap();
        let reads = Arc::new(AtomicUsize::new(0));
        let h = host(&rt);
        h.set_membership(read_of(Some((record(), 9)), &reads));
        let mut changed = key.clone();
        *changed.last_mut().unwrap() ^= 0x01;
        let mut longer = key.clone();
        longer.push(0);
        for body in [changed, longer, Vec::new()] {
            match h.serve_meta(&lb(), method(), &body, Duration::from_secs(5)) {
                Err(MetaFailure::Failed(e)) => {
                    assert_eq!(e.code(), nv_stx_errors::md::MD_KEY_MALFORMED);
                }
                other => panic!("not a key refusal: {:?}", other.map(|b| b.len())),
            }
        }
        assert_eq!(reads.load(Ordering::SeqCst), 0, "no read for a wrong key");
        let Ok(answer) = h.serve_meta(&lb(), method(), &key, Duration::from_secs(5)) else {
            panic!("method 14 was not answered");
        };
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        assert_eq!(
            decode_cluster_membership(&key, &answer).unwrap(),
            (record(), 9),
            "the lb decodes the record at its revision"
        );
        let none = host(&rt);
        none.set_membership(read_of(None, &reads));
        let Ok(empty) = none.serve_meta(&lb(), method(), &key, Duration::from_secs(5)) else {
            panic!("method 14 was not answered");
        };
        assert!(empty.is_empty(), "no record: an empty answer");
    }

    /// PRESERVE: a host whose start set no read answers method 14 `METHOD_UNSUPPORTED` (an older storage's answer, which
    /// the lb treats as a failed read and keeps its last view).
    #[test]
    fn s623_l1_a_meta_host_without_the_read_answers_method_unsupported() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let key = cluster_membership_key().unwrap();
        assert!(matches!(
            host(&rt).serve_meta(&lb(), method(), &key, Duration::from_secs(5)),
            Err(MetaFailure::MethodUnsupported)
        ));
    }
}
