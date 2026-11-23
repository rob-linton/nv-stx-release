//! P3a of the product data path: storage's [`Identity`] from the product `identity.store` (the signed SEAM-13 §3.4
//! trust bundle) and the lb checks on it, at an injected clock (SEAM-06 trusted time is P8). Every DENY departs from
//! its ALLOW by one input.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

#[path = "../../../../crates/nv-stx-identity/tests/support/cluster_pki.rs"]
mod pki;

// S4.32 slice S4: the Storage-role HELLO admission and the C4 initiator over the real storage.rpc acceptor
#[cfg(test)]
pub(crate) mod storage_peer_tests;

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
        root_login: "acme-admin".to_owned(),
        root_password_phc: root_phc(),
    }
}

/// (P9 root login) The statement's root verifier: nv-stx-auth's own hash at the policy floor (the cheapest admitted
/// parameters), computed once.
fn root_phc() -> String {
    static PHC: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PHC.get_or_init(|| {
        nv_stx_auth::local::PasswordPolicy::FLOOR
            .hash(
                &nv_stx_auth::local::SecretBytes::new_password(b"correct-horse-battery-staple")
                    .unwrap(),
            )
            .unwrap()
            .as_str()
            .to_owned()
    })
    .clone()
}

/// Storage's store under `content`, with its ring-recipient key, both cluster rings sealed to it by the admission
/// member, and a bootstrap statement signed by `boot_signer`.
fn p9_store(w: &World, content: &TrustBundleContent, boot_signer: &EcdsaKeyPair) -> IdentityStore {
    p9_store_with(w, content, boot_signer, &statement())
}

/// [`p9_store`] with the bootstrap statement `st`.
fn p9_store_with(
    w: &World,
    content: &TrustBundleContent,
    boot_signer: &EcdsaKeyPair,
    st: &TenantBootstrap,
) -> IdentityStore {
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
    fs::write(&b, sign_bootstrap(st, sign_with(boot_signer)).unwrap()).unwrap();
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
    let Some(crate::product_start::Checked::Current(v)) = p.bootstrap else {
        panic!("a statement in its window is held verified")
    };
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

// ---- S1.23 P6 wiring: the product start's first-tenant step and `check-front`, on one store ----

/// The product start's checked statement and storage's product identity (whose own-admission probe the start asks at
/// the claim) from the same store, and the admission `check-front` reads as.
#[cfg(all(feature = "first-tenant", feature = "bed-config-source"))]
fn p6_bed(
    name: &str,
) -> (
    World,
    crate::product_start::Checked,
    Identity,
    nv_stx_types::context::AdmissionRef,
) {
    p6_bed_with(name, &statement())
}

/// [`p6_bed`] with the bootstrap statement `st`.
#[cfg(all(feature = "first-tenant", feature = "bed-config-source"))]
fn p6_bed_with(
    name: &str,
    st: &TenantBootstrap,
) -> (
    World,
    crate::product_start::Checked,
    Identity,
    nv_stx_types::context::AdmissionRef,
) {
    let w = World::new(name);
    let boot = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let s = p9_store_with(&w, &with_boot_member(&w, &boot), &boot, st);
    let checked = check(&s, None, at_now).unwrap().bootstrap.unwrap();
    let (ident, si) = Identity::load_product_with_source(&s, at_now, "test").unwrap();
    let admission = crate::first_tenant::own_admission(&si).unwrap();
    (w, checked, ident, admission)
}

/// ALLOW over the in-memory metadata double (TEST-ONLY, never integration evidence; a fresh bed's store): the start
/// claims the latch once, writing the latch row and T1's three tenant rows (P9 9b-3); a restart with the same statement (another CommitId) and one with the
/// statement since expired both answer the latched pair and write nothing; `check-front` for that pair exits 0.
#[cfg(all(feature = "first-tenant", feature = "bed-config-source"))]
#[test]
fn p6_a_fresh_bed_latches_the_pair_once_and_check_front_exits_0_for_it() {
    use crate::exec::audit_sealer::run_tests::{Mem, block_on};
    use crate::first_tenant::{front, front_report, start};
    use crate::product_start::Checked;
    use nv_stx_cp_019_tikv_metadata::first_tenant::StartOutcome;

    let (_w, checked, ident, admission) = p6_bed("p6-allow");
    let own = ident.own_admission();
    let probe = || own.admitted_now().ok();
    let mem = Mem::default();
    // read-latch (nv-stx8's launcher contract) on a fresh store: nothing latched, 3
    assert_eq!(
        crate::first_tenant::latch_report(&block_on(crate::first_tenant::latched(
            &mem, admission, &checked
        ))),
        ("latch: none".to_owned(), 3)
    );
    assert!(matches!(
        block_on(start(&mem, &probe, &checked)).unwrap(),
        StartOutcome::Claimed
    ));
    assert_eq!(
        mem.rows.lock().unwrap().len(),
        P6_CLAIM_ROWS,
        "the latch row, T1's three tenant rows (P9 9b-3), the realm row (9b-3b), the root account's two (root login) and T1s's four (S4.2-D)"
    );
    let after_claim = mem.rows.lock().unwrap().clone();
    let StartOutcome::Resumed { tenant, namespace } =
        block_on(start(&mem, &probe, &checked)).unwrap()
    else {
        panic!("a restart resumes the latched pair")
    };
    let records = mem.rows_of::<nv_stx_metadata::records::tenant_record::TenantRecord>();
    assert_eq!(records.len(), 1, "one TenantRecord");
    assert_eq!(records[0].tenant_id, tenant.as_bytes().to_vec());
    let expired = Checked::Expired(checked.digest());
    assert_eq!(
        block_on(start(&mem, &probe, &expired)).unwrap(),
        StartOutcome::AlreadyLatched { tenant, namespace }
    );
    assert_eq!(
        *mem.rows.lock().unwrap(),
        after_claim,
        "nothing more written"
    );
    assert_eq!(
        front_report(&block_on(front(
            &mem, admission, &checked, tenant, namespace
        ))),
        ("front: ok".to_owned(), 0)
    );
    // read-latch after the claim: the latched pair the start resumed, 0, and still nothing written
    assert_eq!(
        crate::first_tenant::latch_report(&block_on(crate::first_tenant::latched(
            &mem, admission, &checked
        ))),
        (format!("latch: {tenant} {namespace}"), 0)
    );
    assert_eq!(
        *mem.rows.lock().unwrap(),
        after_claim,
        "read-latch writes nothing"
    );
}

/// What a fresh bed's claim writes: the 0x2B latch and T1's three tenant rows, 0x01 TenantRecord, 0x02
/// TenantNameIndex and the 0x04 root PrincipalRecord (P9 9b-3, `first_tenant::write_tenant_rows`), (P9 9b-3b) the
/// first ProductRealm 0x03, (P9 root login) the root's PrincipalByLoginName 0x05 and LocalCredential 0x25, and
/// (S4.2-D) T1s's four: the SystemRoot 0x2D and the system root's system-home 0x04, its 0x05 at the derived login and
/// its own 0x25.
#[cfg(all(feature = "first-tenant", feature = "bed-config-source"))]
const P6_CLAIM_ROWS: usize = 11;

/// (S4.2-D) The rows T1s writes, by key: `01 20 00 2D`, the system-home `01 20 00 04 …` and `01 20 00 25 …`, and the
/// `0x05` whose entry has an empty (System) home. The tenant root's rows are under `01 20 01 ‖ tenant` or have a
/// tenant home.
#[cfg(all(feature = "first-tenant", feature = "bed-config-source"))]
fn s42d_t1s_keys(mem: &crate::exec::audit_sealer::run_tests::Mem) -> Vec<Vec<u8>> {
    use nv_stx_metadata::authority::Record as _;
    use nv_stx_metadata::records::local_account::LoginNameEntry;
    mem.rows
        .lock()
        .unwrap()
        .iter()
        .filter(|(k, (_, b))| match k.as_slice() {
            [0x01, 0x20, 0x00, 0x2D]
            | [0x01, 0x20, 0x00, 0x04, ..]
            | [0x01, 0x20, 0x00, 0x25, ..] => true,
            [0x01, 0x20, 0x00, 0x05, ..] => LoginNameEntry::decode_body(b, 1)
                .unwrap()
                .home_tenant_id
                .is_empty(),
            _ => false,
        })
        .map(|(k, _)| k.clone())
        .collect()
}

/// (S4.2-D) ALLOW through the product start: the claim writes T1s after T1, and the system root CP-019's read answers
/// under this statement's scope is the one the derived login's System `0x05` names. A restart after a crash between
/// T1's commit and T1s (T1s's four rows gone, everything else in place) completes T1s; the rows then are a full
/// claim's again, and a further restart writes nothing.
#[cfg(all(feature = "first-tenant", feature = "bed-config-source"))]
#[test]
fn s42d_the_start_writes_t1s_and_a_restart_after_a_crash_before_it_completes_it() {
    use crate::exec::audit_sealer::run_tests::{Mem, block_on};
    use crate::first_tenant::{read_system_root_now, start};
    use nv_stx_cp_019_tikv_metadata::first_tenant::StartOutcome;
    use nv_stx_metadata::authority::Record as _;
    use nv_stx_metadata::records::local_account::LoginNameEntry;

    let (_w, checked, ident, admission) = p6_bed("s42d-t1s");
    let own = ident.own_admission();
    let probe = || own.admitted_now().ok();
    let mem = Mem::default();
    let read = |mem: &Mem| {
        let (local, live) = crate::first_tenant::as_admitted(admission);
        block_on(read_system_root_now(
            mem,
            &live,
            &local,
            checked.digest(),
            nv_stx_errors::Deadline::after(
                std::time::Instant::now(),
                std::time::Duration::from_secs(10),
            ),
        ))
        .unwrap()
    };
    assert_eq!(read(&mem), None, "no system root before the start");
    assert_eq!(
        block_on(start(&mem, &probe, &checked)).unwrap(),
        StartOutcome::Claimed
    );
    assert_eq!(mem.rows.lock().unwrap().len(), P6_CLAIM_ROWS);
    let root = read(&mem).expect("T1s wrote the SystemRoot record");
    assert_eq!(root.statement_digest, checked.digest());
    let t1s = s42d_t1s_keys(&mem);
    assert_eq!(
        t1s.len(),
        4,
        "0x2D, the system-home 0x04 and 0x25, the System 0x05"
    );
    let login = t1s
        .iter()
        .find(|k| k.starts_with(&[0x01, 0x20, 0x00, 0x05]))
        .unwrap();
    let entry = LoginNameEntry::decode_body(&mem.rows.lock().unwrap()[login].1, 1).unwrap();
    assert_eq!(entry.principal_id, root.principal.as_bytes().to_vec());
    assert!(
        login.windows(17).any(|w| w == b"acme-admin.system"),
        "the derived login keys the System 0x05"
    );

    // the crash: T1 committed, T1s not
    let full = mem.rows.lock().unwrap().clone();
    mem.rows.lock().unwrap().retain(|k, _| !t1s.contains(k));
    assert_eq!(read(&mem), None);
    assert!(matches!(
        block_on(start(&mem, &probe, &checked)).unwrap(),
        StartOutcome::Resumed { .. }
    ));
    assert_eq!(mem.rows.lock().unwrap().len(), full.len());
    let resumed = read(&mem).expect("the restart completed T1s");
    assert_eq!(resumed.statement_digest, checked.digest());
    let after = mem.rows.lock().unwrap().clone();
    block_on(start(&mem, &probe, &checked)).unwrap();
    assert_eq!(
        *mem.rows.lock().unwrap(),
        after,
        "a further restart writes nothing"
    );
}

/// (S4.2-D, the XO's ruling) DENY through the product start: a signed, verified statement whose root login is 58 bytes
/// gives a 65-byte system login, outside the SEAM-14 §3.3 grammar: refused 78 (`Config`) before the latch, nothing
/// written. ALLOW: a 57-byte root login (a 64-byte system login) claims and writes T1s. (A collision with the statement's
/// one login cannot be signed into a v1 statement: the derived name is 7 bytes longer; `first_tenant`'s
/// `system_root_tests` covers that refusal.)
#[cfg(all(feature = "first-tenant", feature = "bed-config-source"))]
#[test]
fn s42d_a_statement_whose_system_login_breaks_the_grammar_latches_nothing() {
    use crate::exec::audit_sealer::run_tests::{Mem, block_on};
    use crate::first_tenant::{StartRefused, start};
    use nv_stx_cp_019_tikv_metadata::first_tenant::StartOutcome;

    let mut long = statement();
    long.root_login = "a".repeat(58);
    let (_w, checked, ident, _) = p6_bed_with("s42d-long-login", &long);
    let own = ident.own_admission();
    let mem = Mem::default();
    let r = block_on(start(&mem, &|| own.admitted_now().ok(), &checked));
    assert!(
        matches!(&r, Err(StartRefused::Config(m)) if m.contains("system root login")),
        "{r:?}"
    );
    assert!(mem.rows.lock().unwrap().is_empty(), "no latch row");

    let mut fits = statement();
    fits.root_login = "a".repeat(57);
    let (_w, checked, ident, _) = p6_bed_with("s42d-fit-login", &fits);
    let own = ident.own_admission();
    let mem = Mem::default();
    assert_eq!(
        block_on(start(&mem, &|| own.admitted_now().ok(), &checked)).unwrap(),
        StartOutcome::Claimed
    );
    assert_eq!(mem.rows.lock().unwrap().len(), P6_CLAIM_ROWS);
    assert_eq!(s42d_t1s_keys(&mem).len(), 4);
}

/// DENY, one input each from the ALLOW: `check-front` before the latch exits 3, and for another `tn_` after it exits 4
/// (another `ns_` 5); an expired statement on a fresh bed claims nothing, and after the claim a statement the latch
/// does not record is refused 78 (`MD_CONFLICT`: no restart changes it; #1834 parses the start's exit).
#[cfg(all(feature = "first-tenant", feature = "bed-config-source"))]
#[test]
fn p6_check_front_refuses_before_the_latch_and_for_another_tenant() {
    use crate::exec::audit_sealer::run_tests::{Mem, block_on};
    use crate::first_tenant::{StartRefused, front, front_report, start};
    use crate::product_start::Checked;
    use nv_stx_cp_019_tikv_metadata::first_tenant::StartOutcome;
    use nv_stx_types::id::{NamespaceId, TenantId};

    let (_w, checked, ident, admission) = p6_bed("p6-deny");
    let own = ident.own_admission();
    let probe = || own.admitted_now().ok();
    let mem = Mem::default();
    let other_t = TenantId::from_bytes([0x0D; 16]).unwrap();
    let other_n = NamespaceId::from_bytes([0x0C; 16]).unwrap();
    assert_eq!(
        front_report(&block_on(front(
            &mem, admission, &checked, other_t, other_n
        ))),
        ("front: refused NotLatched".to_owned(), 3)
    );
    assert!(
        matches!(
            block_on(start(&mem, &probe, &Checked::Expired(checked.digest()))),
            Err(StartRefused::Config(_))
        ),
        "an expired statement never claims (78)"
    );
    assert!(mem.rows.lock().unwrap().is_empty());
    block_on(start(&mem, &probe, &checked)).unwrap();
    let after_claim = mem.rows.lock().unwrap().clone();
    let StartOutcome::Resumed { tenant, namespace } =
        block_on(start(&mem, &probe, &checked)).unwrap()
    else {
        panic!("the latched pair")
    };
    assert!(
        matches!(
            block_on(start(&mem, &probe, &Checked::Expired([0xEE; 32]))),
            Err(StartRefused::Config(_))
        ),
        "another statement's digest against the latch is MD_CONFLICT: 78"
    );
    assert_eq!(
        *mem.rows.lock().unwrap(),
        after_claim,
        "the latch and T1's rows unchanged"
    );
    assert_ne!(tenant, other_t);
    assert_eq!(
        front_report(&block_on(front(
            &mem, admission, &checked, other_t, namespace
        ))),
        ("front: refused OtherTenant".to_owned(), 4)
    );
    assert_eq!(
        front_report(&block_on(front(&mem, admission, &checked, tenant, other_n))),
        ("front: refused OtherNamespace".to_owned(), 5)
    );
}

/// MED-1 (XO ruling): the latch write is irreversible, so the start re-verifies its own admission immediately before
/// the claim. DENY: the start's decision revoked since the identity check (the revocation source covers exactly this
/// admission and generation), or expired since it (the identity's clock two days on), refuses the claim 78 and writes
/// no latch row. PRESERVE: the same decision under a revocation source that covers it not claims, writing the latch and T1's three rows.
#[cfg(all(feature = "first-tenant", feature = "bed-config-source"))]
#[test]
fn p6_an_admission_no_longer_held_at_the_claim_writes_no_latch() {
    use crate::exec::audit_sealer::run_tests::{Mem, block_on};
    use crate::first_tenant::{StartRefused, start};
    use crate::own_admission::{OwnInputs, Revocation, admitted_at};
    use nv_stx_cp_019_tikv_metadata::first_tenant::StartOutcome;

    let (_w, checked, ident, _) = p6_bed("p6-revoked");
    let own = ident.own_admission();
    let target = {
        let d = ident.held.current();
        (d.admission_id, d.generation)
    };
    // the probe's own check (`admitted_at` over the start's decision and inputs) under revocation source `revoked`
    let probe_under = |revoked: &dyn Fn(&[u8; 16], u64) -> bool| {
        let keys = own.peers.member_keys();
        let inputs = OwnInputs {
            trust_domain: &own.peers.trust_domain,
            cluster_id: own.peers.cluster_id,
            member_keys: &keys,
            require_production: own.peers.require_production,
            presented_spki_sha256: own.presented_spki_sha256,
        };
        admitted_at(
            &own.held.current().bytes,
            &inputs,
            NOW_MS,
            Revocation::ById(revoked),
        )
        .ok()
    };
    let covers_it = |id: &[u8; 16], g: u64| (*id, g) == target;
    let mem = Mem::default();
    assert!(
        matches!(
            block_on(start(&mem, &|| probe_under(&covers_it), &checked)),
            Err(StartRefused::Config(_))
        ),
        "revoked since the start: 78"
    );
    assert!(mem.rows.lock().unwrap().is_empty(), "no latch row");

    let mut expired_ident = ident;
    expired_ident.clock = two_days_on;
    let expired = expired_ident.own_admission();
    assert!(
        matches!(
            block_on(start(&mem, &|| expired.admitted_now().ok(), &checked)),
            Err(StartRefused::Config(_))
        ),
        "expired since the start: 78"
    );
    assert!(mem.rows.lock().unwrap().is_empty(), "no latch row");

    let covers_none = |_: &[u8; 16], _: u64| false;
    assert_eq!(
        block_on(start(&mem, &|| probe_under(&covers_none), &checked)).unwrap(),
        StartOutcome::Claimed
    );
    assert_eq!(mem.rows.lock().unwrap().len(), P6_CLAIM_ROWS);
}

/// (P9 root login) DENY through the product start: a signed, verified statement whose root verifier is not an Argon2id
/// PHC within the SEAM-14 §3.4 bounds (here below the floor), or whose root login is outside the §3.3 grammar, is
/// refused 78 (`Config`) before the latch, and nothing is written. ALLOW is
/// [`p6_a_fresh_bed_latches_the_pair_once_and_check_front_exits_0_for_it`] (its claim writes the account).
#[cfg(all(feature = "first-tenant", feature = "bed-config-source"))]
#[test]
fn p6_a_statement_with_a_bad_root_verifier_or_login_latches_nothing() {
    use crate::exec::audit_sealer::run_tests::{Mem, block_on};
    use crate::first_tenant::{StartRefused, start};

    let mut weak = statement();
    weak.root_password_phc = weak.root_password_phc.replace("m=19456", "m=1024");
    let mut bad_login = statement();
    bad_login.root_login = "Acme-Admin".to_owned();
    for (tag, st) in [("p6-weak-phc", weak), ("p6-bad-login", bad_login)] {
        let (_w, checked, ident, _) = p6_bed_with(tag, &st);
        let own = ident.own_admission();
        let probe = || own.admitted_now().ok();
        let mem = Mem::default();
        let r = block_on(start(&mem, &probe, &checked));
        assert!(matches!(r, Err(StartRefused::Config(_))), "{tag}: {r:?}");
        assert!(mem.rows.lock().unwrap().is_empty(), "{tag}: no latch row");
    }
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

// ---- S1.23 P3b: the product acceptor's peer rule and an in-process product HELLO ------------------------------------

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use nv_stx_auth::capability::CapKeyShare;
use nv_stx_identity::cert::{CertificateDer, KeyUsage, trust_anchors, verify_chain_to_bundle};
use nv_stx_identity::decision::{DecisionKind, MemberKey, VerifyContext, verify_decision};
use nv_stx_identity::peer_binding::{
    self, Endpoint, SignerSide, TranscriptFields, Transport as BindingTransport,
};
use nv_stx_net::proc_ids::ProcessIds;
use nv_stx_rpc::frame::{DecodeLimits, END_STREAM, FrameHeader, FrameType, decode_datagram};
use nv_stx_rpc::{hello, proto};
use nv_stx_transport::local_ipc::peer::PeerCred;
use nv_stx_transport::local_ipc::seqpacket::{SeqpacketListener, SeqpacketSocket, connect};
use nv_stx_types::topology::ServiceRole;
use prost::Message;

use super::{PeerRefusal, PeerRule, ProcessCtx, admit_peer};
use crate::config::TopologyValues;

/// S1.23 P3b, a product build's `SO_PEERCRED` rule ([`PeerRule::Account`], SEAM-09 OD-TR-05) through the real
/// [`admit_peer`]. ALLOW: the peer runs as the `nvstx-lb` account's uid. DENY: another uid; storage's own uid (the bed's
/// same-uid rule is bed-only), even when the account lookup named it; a peer whose uid is the overflow uid, even when
/// listed; storage's own uid unmapped; a pid that does not convert.
#[test]
fn the_product_peer_rule_admits_the_lb_account_only() {
    const LB: u32 = 4_242;
    const STORAGE: u32 = 4_243;
    const OVERFLOW: u32 = 65_534;
    let own = ProcessIds {
        euid: STORAGE,
        overflow: OVERFLOW,
    };
    let peer = |uid, pid| PeerCred { pid, uid, gid: 5 };
    let lb = PeerRule::Account { lb: LB };

    // ALLOW
    assert_eq!(admit_peer(own, peer(LB, 77), lb), Ok(77));

    // DENY
    assert_eq!(
        admit_peer(own, peer(LB + 7, 77), lb),
        Err(PeerRefusal::OtherUid)
    );
    assert_eq!(
        admit_peer(own, peer(0, 77), lb),
        Err(PeerRefusal::OtherUid),
        "root is not the lb account"
    );
    assert_eq!(
        admit_peer(own, peer(STORAGE, 77), lb),
        Err(PeerRefusal::OtherUid),
        "storage's own uid is never the lb's"
    );
    assert_eq!(
        admit_peer(own, peer(STORAGE, 77), PeerRule::Account { lb: STORAGE }),
        Err(PeerRefusal::OwnUid),
        "distinct uids even if the lookup names storage's own"
    );
    assert_eq!(
        admit_peer(own, peer(OVERFLOW, 77), PeerRule::Account { lb: OVERFLOW }),
        Err(PeerRefusal::UnmappedPeer),
        "an unmapped peer names no account"
    );
    let unmapped = ProcessIds {
        euid: OVERFLOW,
        overflow: OVERFLOW,
    };
    assert_eq!(
        admit_peer(unmapped, peer(LB, 77), lb),
        Err(PeerRefusal::Unmapped)
    );
    assert_eq!(admit_peer(own, peer(LB, -1), lb), Err(PeerRefusal::BadPid));
}

/// The lb's key name in its test key store.
const LB_KEY: &str = "lb-service";

/// An lb provisioned in `w`'s product world: a `FileKeyStore` key, a clientAuth leaf for it from `ca` naming the lb
/// node, and a decision for `role` by the member.
struct ProductLb {
    store: FileKeyStore,
    chain: Vec<Vec<u8>>,
    decision: Vec<u8>,
    /// The decision's generation, which the HELLO `admission_ref` names (1; WP-D3-17 L2b: a refreshed lb's is higher).
    generation: u64,
}

impl World {
    fn product_lb(&self, tag: &str, ca: &pki::Ca, role: u16) -> ProductLb {
        let store = FileKeyStore::create(self.dir.join(format!("lb-keys-{tag}"))).unwrap();
        let spki = store.generate(LB_KEY).unwrap();
        let leaf = ca
            .issue_leaf(
                pki::p256_point(&spki).unwrap(),
                "lb",
                Some(&uri(LB_NODE, "lb")),
                NOW_S - 300,
                NOW_S + 86_400,
            )
            .unwrap();
        let d = self.decision(
            role,
            leaf_spki_sha256(&leaf).unwrap(),
            LB_NODE,
            DecisionMode::Production,
        );
        ProductLb {
            store,
            chain: vec![leaf],
            decision: self.sign(&self.member, &d),
            generation: 1,
        }
    }

    /// (WP-D3-17 L2b coverage) `lb`, made by [`World::product_lb`] with `tag`, re-admitted at `generation` (the lb's
    /// L2a refresh, on which it re-forms its sessions): the same key and leaf, a new decision.
    #[cfg(not(feature = "bed-file-identity"))]
    fn product_lb_refreshed(&self, tag: &str, lb: &ProductLb, generation: u64) -> ProductLb {
        let store = FileKeyStore::open(self.dir.join(format!("lb-keys-{tag}"))).unwrap();
        let mut d = self.decision(
            super::LB_ROLE,
            leaf_spki_sha256(&lb.chain[0]).unwrap(),
            LB_NODE,
            DecisionMode::Production,
        );
        d.common.generation = generation;
        ProductLb {
            store,
            chain: lb.chain.clone(),
            decision: self.sign(&self.member, &d),
            generation,
        }
    }
}

fn send(sock: &SeqpacketSocket, t: FrameType, flags: u16, stream: u64, body: &[u8]) {
    let h = FrameHeader::new(
        t,
        flags,
        stream,
        u32::try_from(body.len()).unwrap(),
        DecodeLimits::PRE_HELLO,
    )
    .unwrap();
    let mut p = h.encode().to_vec();
    p.extend_from_slice(body);
    sock.send(&p).unwrap();
}

/// The next frame within 10 s; `None` when the peer closed (or nothing came).
fn recv(sock: &SeqpacketSocket) -> Option<(FrameHeader, Vec<u8>)> {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        if !matches!(super::poll_in(sock, 200), Ok(true)) {
            continue;
        }
        let mut buf = vec![0u8; 1 << 21];
        let n = sock.recv(&mut buf).ok()?;
        if n == 0 {
            return None;
        }
        let (h, body) = decode_datagram(
            &buf[..n],
            DecodeLimits {
                max_body: 1 << 20,
                inline_payload: false,
            },
        )
        .unwrap();
        return Some((h, body.to_vec()));
    }
    None
}

fn topology() -> TopologyValues {
    TopologyValues {
        site: "s1".into(),
        rack: "r1".into(),
        server: "storage-0".into(),
    }
}

/// Storage's product acceptor context on `path`, its identity from `w`'s product store.
fn product_ctx(w: &World, path: &std::path::Path, rule: PeerRule) -> ProcessCtx {
    let ident = Identity::load_product(&w.storage(&w.content()), at_now, "test").unwrap();
    ProcessCtx::new(ident, path, topology(), None, rule).unwrap()
}

/// What the lb saw of the handshake.
#[derive(Debug, PartialEq, Eq)]
enum Saw {
    /// Ready: a PING was answered and each REQUEST answered, in order, with these statuses.
    Ready { statuses: Vec<u32> },
    /// One SESSION_ERROR with this SEAM-20 code, then the close.
    Refused(u32),
}

/// The lb's half of one product handshake on `sock` (dialled at `path`): HELLO with `lb`'s chain and decision; the
/// HELLO_ACK checked as the lb checks it (storage's chain to the svc CA, serverAuth; its production decision under the
/// bundle's member bound to that leaf with role Storage; its proof with the acceptor's side over storage's
/// `SO_PEERCRED`); HELLO_FINISH with the lb's proof; then a PING and each of `requests` on its own stream, one at a
/// time, each answer awaited (P3b-2 S5: each within 5 s, a prompt answer, never a hang).
#[cfg_attr(
    feature = "bed-file-identity",
    allow(dead_code, reason = "its callers are the product-identity tests")
)]
fn lb_handshake(
    w: &World,
    lb: &ProductLb,
    sock: &SeqpacketSocket,
    path: &std::path::Path,
    requests: &[proto::Envelope],
) -> Saw {
    lb_handshake_then(w, lb, sock, path, |sock| ready_requests(sock, requests))
}

/// [`lb_handshake`] up to Ready (the PING answered), then `ready` drives the session.
fn lb_handshake_then(
    w: &World,
    lb: &ProductLb,
    sock: &SeqpacketSocket,
    path: &std::path::Path,
    ready: impl FnOnce(&SeqpacketSocket) -> Saw,
) -> Saw {
    use std::os::unix::ffi::OsStrExt;
    let share = CapKeyShare::generate().unwrap();
    let share_pub = share.public_share();
    let nonce = [0x6E; 32];
    let hello_body = proto::Hello {
        protocol_major_min: 1,
        protocol_major_max: 1,
        protocol_minor: 0,
        schema_bundle_digest: vec![0u8; 32],
        features_supported: Some(
            nv_stx_rpc::features::FeatureSet::EMPTY
                .with(nv_stx_rpc::features::Feature::CORE_V1)
                .with(nv_stx_rpc::features::Feature::TRANSPORT_LOCAL_OWNED)
                .with(nv_stx_rpc::features::Feature::PERMIT_SHA256)
                .into(),
        ),
        features_required: Some(
            nv_stx_rpc::features::FeatureSet::EMPTY
                .with(nv_stx_rpc::features::Feature::CORE_V1)
                .into(),
        ),
        role: u32::from(super::LB_ROLE),
        instance: Some(proto::InstanceRef {
            instance_id: vec![0x1C; 16],
            generation: 1,
        }),
        topology: Some(proto::Topology {
            site: "s1".into(),
            rack: "r1".into(),
            server: "lb-0".into(),
            topology_generation: 1,
        }),
        admission_result: lb.decision.clone(),
        admission_ref: Some(proto::AdmissionRef {
            admission_id: vec![0xA1; 16],
            generation: lb.generation,
            service: Some(proto::ServiceInstanceRef {
                node_id: LB_NODE.to_vec(),
                role: u32::from(super::LB_ROLE),
            }),
        }),
        authorized_namespaces_generation: 1,
        max_frame_body: 65_536,
        max_streams: 64,
        initial_event_credits: 16,
        payload_transports: vec![1],
        nonce: nonce.to_vec(),
        channel_binding_proof: Vec::new(),
        trust_bundle_generation: 3,
        service_cert_chain: lb.chain.clone(),
        cap_key_share: share_pub.to_vec(),
        max_early_windows: 0,
    }
    .encode_to_vec();
    send(sock, FrameType::Hello, 0, 0, &hello_body);
    let (h, body) = recv(sock).expect("an answer to the HELLO");
    if h.frame_type() == FrameType::SessionError {
        let e = proto::SessionError::decode(body.as_slice()).unwrap();
        assert!(recv(sock).is_none(), "closed after the SESSION_ERROR");
        return Saw::Refused(e.error.map_or(0, |s| s.code));
    }
    assert_eq!(h.frame_type(), FrameType::HelloAck);
    let ack = hello::validate_hello_ack(
        hello::decode_hello_ack(&body).unwrap(),
        hello::Transport::Uds,
        ServiceRole::Lb,
    )
    .expect("a valid HELLO_ACK");
    assert!(
        ack.permit_key.is_some(),
        "storage's ack to an lb carries the permit key"
    );
    let a = &ack.hello;
    assert_eq!(a.role, ServiceRole::Storage);
    // CT-RPC-40 (unit part, one source): the HELLO_ACK names the worker's one topology generation, the one its placement
    // snapshot holds and its Dispatch topology pins must match
    assert_eq!(a.topology.generation, crate::exec::topology_generation());
    // the lb's half (SEAM-13 §3.15a): storage's chain, decision and proof on the product bundle
    let anchors = trust_anchors(pki::cert_pem(w.svc_ca.cert_der()).as_bytes()).unwrap();
    let chain: Vec<CertificateDer<'_>> = a
        .service_cert_chain
        .iter()
        .map(|c| CertificateDer::from(c.as_slice()))
        .collect();
    let leaf = verify_chain_to_bundle(&chain, &anchors, at_now().1, KeyUsage::server_auth())
        .expect("storage's chain verifies to the svc CA");
    let member_point = w.member.public_key().as_ref().to_vec();
    let keys = [MemberKey {
        member_id: MEMBER_ID,
        public_key: &member_point,
    }];
    let never = |_: &[u8; 16], _: u64| false;
    let v = verify_decision(
        &a.admission_result,
        &VerifyContext {
            trust_domain: TD,
            cluster_id: CLUSTER,
            audience: "peers",
            expected_kind: DecisionKind::Service,
            now_ms: NOW_MS,
            member_keys: &keys,
            require_production: true,
            is_revoked: &never,
            presented_spki_sha256: peer_binding::leaf_spki_sha256(leaf.as_ref()),
        },
    )
    .expect("storage's production decision verifies bound to its leaf");
    assert_eq!(
        v.decision.service.as_ref().unwrap().role,
        u64::from(super::STORAGE_ROLE)
    );
    assert_eq!(v.decision.common.node_id, STORAGE_NODE);
    let storage = sock.peer_cred().unwrap();
    let path_bytes = path.as_os_str().as_bytes();
    let mut fields = TranscriptFields {
        transport: BindingTransport::UnixSeqpacket,
        initiator: Endpoint {
            node_id: LB_NODE,
            role: super::LB_ROLE,
            instance_generation: 1,
        },
        acceptor: Endpoint {
            node_id: STORAGE_NODE,
            role: super::STORAGE_ROLE,
            instance_generation: a.instance.generation.get(),
        },
        initiator_nonce: nonce,
        acceptor_nonce: a.nonce,
        transport_binding: peer_binding::unix_transport_binding(
            path_bytes,
            storage.uid,
            storage.gid,
            u32::try_from(storage.pid).unwrap(),
        ),
        cap_key_shares_digest: peer_binding::cap_key_shares_digest(&share_pub, &a.cap_key_share)
            .unwrap(),
    };
    peer_binding::verify_proof(
        &peer_binding::leaf_spki(leaf.as_ref()).unwrap(),
        &fields,
        SignerSide::Acceptor,
        a.trust_bundle_generation.get(),
        &a.channel_binding_proof,
    )
    .expect("storage's proof verifies as the acceptor's");
    // the lb signs over its own SO_PEERCRED values on the path it dialled (SEAM-13 §3.14)
    fields.transport_binding = peer_binding::unix_transport_binding(
        path_bytes,
        rustix::process::geteuid().as_raw(),
        rustix::process::getegid().as_raw(),
        u32::try_from(rustix::process::getpid().as_raw_nonzero().get()).unwrap(),
    );
    let proof =
        peer_binding::sign_proof(&lb.store, LB_KEY, &fields, SignerSide::Initiator, 3).unwrap();
    send(
        sock,
        FrameType::HelloFinish,
        0,
        0,
        &proto::HelloFinish {
            channel_binding_proof: proof,
        }
        .encode_to_vec(),
    );
    // Ready: a PING is answered (storage's own liveness PING, if any, is answered and skipped)
    send(
        sock,
        FrameType::Ping,
        0,
        0,
        &proto::Ping { nonce: 9 }.encode_to_vec(),
    );
    loop {
        let (h, body) = recv(sock).expect("a PONG");
        match h.frame_type() {
            FrameType::Pong => break,
            FrameType::Ping => send(sock, FrameType::Pong, 0, 0, &body),
            t => panic!("expected PONG, got {t:?}"),
        }
    }
    ready(sock)
}

/// Each of `requests` on its own stream, one at a time, each answer awaited within 5 s.
fn ready_requests(sock: &SeqpacketSocket, requests: &[proto::Envelope]) -> Saw {
    let mut statuses = Vec::new();
    for (stream, env) in (1u64..).step_by(2).zip(requests) {
        send(
            sock,
            FrameType::Request,
            END_STREAM,
            stream,
            &env.encode_to_vec(),
        );
        let asked = std::time::Instant::now();
        let (h, body) = loop {
            let (h, body) = recv(sock).expect("an answer to the REQUEST");
            if h.frame_type() == FrameType::Ping {
                send(sock, FrameType::Pong, 0, 0, &body);
                continue;
            }
            break (h, body);
        };
        assert!(
            asked.elapsed() < Duration::from_secs(5),
            "stream {stream}: no prompt answer"
        );
        assert_eq!(h.frame_type(), FrameType::Response);
        assert_eq!(h.stream_id(), stream);
        statuses.push(
            proto::ResponseEnvelope::decode(body.as_slice())
                .unwrap()
                .status,
        );
    }
    Saw::Ready { statuses }
}

/// Runs one connection: storage's acceptor half on a thread through [`super::serve_admitted`] (the connection after
/// [`admit_peer`], whose rule `the_product_peer_rule_admits_the_lb_account_only` proves: in-process both ends share one
/// uid, which the product rule refuses by design), the lb's half here.
fn one_session(tag: &str, foreign_ca: bool, lb_role: u16) -> Saw {
    one_session_with(
        tag,
        foreign_ca,
        lb_role,
        |w, path| product_ctx(w, path, PeerRule::Account { lb: u32::MAX - 1 }),
        &[proto::Envelope::default()],
    )
}

/// [`one_session`] over the acceptor context `ctx` builds, sending `requests` once Ready.
fn one_session_with(
    tag: &str,
    foreign_ca: bool,
    lb_role: u16,
    ctx: impl FnOnce(&World, &std::path::Path) -> ProcessCtx,
    requests: &[proto::Envelope],
) -> Saw {
    one_session_then(tag, foreign_ca, lb_role, ctx, |sock| {
        ready_requests(sock, requests)
    })
}

/// [`one_session_with`] with `ready` driving the session once Ready.
fn one_session_then(
    tag: &str,
    foreign_ca: bool,
    lb_role: u16,
    ctx: impl FnOnce(&World, &std::path::Path) -> ProcessCtx,
    ready: impl FnOnce(&SeqpacketSocket) -> Saw,
) -> Saw {
    let w = World::new(tag);
    let path = w.dir.join("rpc.sock");
    let listener = SeqpacketListener::bind(&path, 0o660).unwrap();
    let ctx = Arc::new(ctx(&w, &path));
    let stop = Arc::new(AtomicBool::new(false));
    let lb_sock = connect(&path).unwrap();
    let server = listener.accept().unwrap();
    let (c, st) = (Arc::clone(&ctx), Arc::clone(&stop));
    let t = std::thread::spawn(move || {
        let cred = server.peer_cred().unwrap();
        let pid = u32::try_from(cred.pid).unwrap();
        super::serve_admitted(server, cred, pid, &c, &st);
    });
    let foreign = pki::new_root(NOW_S - 3600, NOW_S + 86_400)
        .unwrap()
        .issue_ca("foreign svc", NOW_S - 3600, NOW_S + 86_400)
        .unwrap();
    let ca = if foreign_ca { &foreign } else { &w.svc_ca };
    let lb = w.product_lb(tag, ca, lb_role);
    let saw = lb_handshake_then(&w, &lb, &lb_sock, &path, ready);
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    drop(lb_sock);
    t.join().unwrap();
    let _ = fs::remove_dir_all(&w.dir);
    saw
}

/// S1.23 P3b, storage's counterpart of the lb's product ALLOW start test: a product-identity lb completes HELLO,
/// HELLO_ACK and HELLO_FINISH against the product acceptor (its identity from `identity.store`, its topology from the
/// product `[topology]`), each side verifying the other on the signed bundle; the session is Ready (a PING is answered)
/// and, with no exec server in this context, a REQUEST of no served service is answered `METHOD_UNSUPPORTED` (8), never
/// OK.
/// DENY, one input each: an lb leaf from a CA outside the bundle, and an lb presenting a Storage decision: one
/// SESSION_ERROR, never Ready.
#[test]
fn a_product_lb_completes_hello_against_the_product_acceptor() {
    assert_eq!(
        one_session("hello-ok", false, super::LB_ROLE),
        Saw::Ready {
            statuses: vec![nv_stx_rpc::status::RpcStatus::MethodUnsupported.to_wire()]
        }
    );
    assert!(matches!(
        one_session("hello-foreign", true, super::LB_ROLE),
        Saw::Refused(_)
    ));
    assert_eq!(
        one_session("hello-role", false, super::STORAGE_ROLE),
        Saw::Refused(nv_stx_errors::id::ID_ROLE_MISMATCH.get())
    );
}

/// S1.23 P3b, DENY end to end: the real product acceptor ([`super::Acceptor`], `SO_PEERCRED` through [`admit_peer`]
/// with the product rule) closes an in-process peer with no bytes, since it runs as storage's own uid, and does so
/// even when the account rule names that uid. PRESERVE pair: [`a_product_lb_completes_hello_against_the_product_acceptor`].
#[test]
fn the_product_acceptor_closes_a_peer_of_storages_own_uid() {
    let own = nv_stx_net::proc_ids::current().unwrap().euid;
    for (tag, lb) in [("own-uid", own.wrapping_add(1)), ("own-uid-listed", own)] {
        let w = World::new(tag);
        let path = w.dir.join("rpc.sock");
        let listener = Arc::new(SeqpacketListener::bind(&path, 0o660).unwrap());
        let ctx = Arc::new(product_ctx(&w, &path, PeerRule::Account { lb }));
        let acceptor = super::Acceptor::spawn(listener, ctx).unwrap();
        let sock = connect(&path).unwrap();
        // the HELLO is never read: the connection is closed before any byte, never answered. The oracle that it was
        // closed (not merely never accepted, which `recv` would also report after its 10 s wait) is the time taken
        let at = std::time::Instant::now();
        let _ = sock.send(b"x");
        assert!(
            recv(&sock).is_none(),
            "{tag}: storage answered a peer of its own uid"
        );
        assert!(
            at.elapsed() < Duration::from_secs(5),
            "{tag}: the connection was not closed (NO DATA: never accepted?)"
        );
        drop(acceptor);
        let _ = fs::remove_dir_all(&w.dir);
    }
}

// ---- S1.23 P3b-2 S5: the product acceptor's EXEC and META arms as `serve::product_process_ctx` wires them -----------

/// One C2 META REQUEST (`LookupCredential`, method 4, with a body the adapter would decode).
fn meta_request() -> proto::Envelope {
    proto::Envelope {
        service: nv_stx_rpc::exec::service::META,
        method: 4,
        budget_ms: 2_000,
        ..proto::Envelope::default()
    }
}

/// The product acceptor context `serve::product_process_ctx` builds for a product start with no META credential: no
/// META host and (P3b-2 S5) no exec server, admitting the lb account only.
fn product_ctx_without_meta(w: &World, path: &std::path::Path) -> ProcessCtx {
    let ident = Identity::load_product(&w.storage(&w.content()), at_now, "test").unwrap();
    crate::serve::product_process_ctx(
        ident,
        path,
        topology(),
        None,
        u32::MAX - 1,
        #[cfg(feature = "data-path")]
        None,
    )
    .unwrap()
}

/// S1.23 P3b-2 S5, DENY (nv-stx6's LOW-b on S5): a product start without a META credential builds no META host and no
/// exec server, and its acceptor still answers every request promptly with `METHOD_UNSUPPORTED` (8): an EXEC Dispatch,
/// a C2 META `LookupCredential` (never a hang or a silent close: each within 5 s, the session still Ready for the next
/// request), and a request of no service. ALLOW pair: the same product lb's HELLO completes and the session is Ready
/// (`a_product_lb_completes_hello_against_the_product_acceptor`); with an exec server the Dispatch is served
/// (`product_acceptor_routes_exec_to_its_exec_host`).
#[test]
fn product_acceptor_without_meta_credential_still_answers_exec_8() {
    let exec = crate::exec::tests::get(0x02, "token-get-a", 7);
    let unsupported = nv_stx_rpc::status::RpcStatus::MethodUnsupported.to_wire();
    assert_eq!(
        one_session_with(
            "s5-no-meta",
            false,
            super::LB_ROLE,
            product_ctx_without_meta,
            &[
                exec.clone(),
                meta_request(),
                proto::Envelope::default(),
                exec
            ],
        ),
        Saw::Ready {
            statuses: vec![unsupported; 4]
        }
    );
}

/// What the fake exec server saw: the instance each session opened as, and the Dispatches it answered.
#[cfg(feature = "data-path")]
#[derive(Default)]
struct ExecSeen {
    opened: std::sync::Mutex<Vec<([u8; 16], u64)>>,
    dispatched: std::sync::atomic::AtomicUsize,
}

/// A fake exec server: every session opens; every Dispatch is answered OK (no body), counted; ReserveCredits is never
/// expected.
#[cfg(feature = "data-path")]
struct FakeExec(Arc<ExecSeen>);

#[cfg(feature = "data-path")]
struct FakeConn(Arc<ExecSeen>);

#[cfg(feature = "data-path")]
impl super::ExecServe for FakeExec {
    fn open(
        self: Arc<Self>,
        _lb: super::LbExecPeer,
        _cap_key: nv_stx_auth::capability::SessionCapKey,
        _permit_key: nv_stx_rpc::permit::PermitKey,
        instance: ([u8; 16], u64),
        _own: Option<(nv_stx_kernel::authority::LocalService, [u8; 16])>,
    ) -> Option<Box<dyn super::ExecConn>> {
        self.0.opened.lock().unwrap().push(instance);
        Some(Box::new(FakeConn(Arc::clone(&self.0))))
    }
}

#[cfg(feature = "data-path")]
impl super::ExecConn for FakeConn {
    fn reserve(
        &mut self,
        _env: &proto::Envelope,
        _r: &nv_stx_rpc::proto::exec::ReserveCredits,
    ) -> proto::ResponseEnvelope {
        panic!("no ReserveCredits is sent");
    }

    fn dispatch(
        &mut self,
        _env: &proto::Envelope,
        _d: &nv_stx_rpc::proto::exec::Dispatch,
        _kind: nv_stx_rpc::exec::TargetKind,
        _io: &mut dyn crate::exec::route_put::StreamIo,
    ) -> proto::ResponseEnvelope {
        self.0
            .dispatched
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        proto::ResponseEnvelope {
            status: nv_stx_rpc::status::RpcStatus::Ok.to_wire(),
            error: None,
            required: None,
            body: None,
        }
    }
}

/// S1.23 P3b-2 S5, ALLOW: the product acceptor context a start with an exec server builds
/// (`serve::product_process_ctx`, as `ProductReady::into_acceptor` calls it) routes an EXEC Dispatch to that exec
/// server, which answers it (OK), and its session opens as the instance the catalog's `holders[]` row names for this
/// node (`with_instance`: ResolveRead's candidate). DENY pair, one input each on the same session: a C2 META request
/// with no META host, and a request of no service, are still `METHOD_UNSUPPORTED` (8) and never reach the exec server.
#[cfg(feature = "data-path")]
#[test]
fn product_acceptor_routes_exec_to_its_exec_host() {
    let seen = Arc::new(ExecSeen::default());
    let instance = nv_stx_types::topology::InstanceRef {
        id: nv_stx_types::id::InstanceId::from_bytes([0x49; 16]).unwrap(),
        generation: nv_stx_types::generation::InstanceGeneration::new(3).unwrap(),
    };
    let fake = Arc::new(FakeExec(Arc::clone(&seen)));
    let ctx = |w: &World, path: &std::path::Path| {
        let ident = Identity::load_product(&w.storage(&w.content()), at_now, "test").unwrap();
        crate::serve::product_process_ctx(
            ident,
            path,
            topology(),
            None,
            u32::MAX - 1,
            Some((fake as Arc<dyn super::ExecServe>, instance)),
        )
        .unwrap()
    };
    let ok = nv_stx_rpc::status::RpcStatus::Ok.to_wire();
    let unsupported = nv_stx_rpc::status::RpcStatus::MethodUnsupported.to_wire();
    assert_eq!(
        one_session_with(
            "s5-exec",
            false,
            super::LB_ROLE,
            ctx,
            &[
                crate::exec::tests::get(0x02, "token-get-a", 7),
                meta_request(),
                proto::Envelope::default(),
            ],
        ),
        Saw::Ready {
            statuses: vec![ok, unsupported, unsupported]
        }
    );
    assert_eq!(
        seen.dispatched.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "only the Dispatch reached the exec server"
    );
    assert_eq!(
        *seen.opened.lock().unwrap(),
        vec![([0x49; 16], 3)],
        "the session opened as the holders[] row's instance"
    );
}

/// A fake exec server whose every Dispatch runs a [`SLOW_DISPATCH`] resolve before it answers OK, as a 6158-part GET's
/// resolve held storage's session thread for 19-21 s (card row 45b). The resolve runs as the GET's does, through
/// `exec::serve::resolve_off_session`.
#[cfg(feature = "data-path")]
struct SlowExec;

#[cfg(feature = "data-path")]
struct SlowConn;

/// How long [`SlowExec`]'s Dispatch runs.
#[cfg(feature = "data-path")]
const SLOW_DISPATCH: Duration = Duration::from_secs(3);

#[cfg(feature = "data-path")]
impl super::ExecServe for SlowExec {
    fn open(
        self: Arc<Self>,
        _lb: super::LbExecPeer,
        _cap_key: nv_stx_auth::capability::SessionCapKey,
        _permit_key: nv_stx_rpc::permit::PermitKey,
        _instance: ([u8; 16], u64),
        _own: Option<(nv_stx_kernel::authority::LocalService, [u8; 16])>,
    ) -> Option<Box<dyn super::ExecConn>> {
        Some(Box::new(SlowConn))
    }
}

#[cfg(feature = "data-path")]
impl super::ExecConn for SlowConn {
    fn reserve(
        &mut self,
        _env: &proto::Envelope,
        _r: &nv_stx_rpc::proto::exec::ReserveCredits,
    ) -> proto::ResponseEnvelope {
        panic!("no ReserveCredits is sent");
    }

    fn dispatch(
        &mut self,
        _env: &proto::Envelope,
        _d: &nv_stx_rpc::proto::exec::Dispatch,
        _kind: nv_stx_rpc::exec::TargetKind,
        io: &mut dyn crate::exec::route_put::StreamIo,
    ) -> proto::ResponseEnvelope {
        crate::exec::serve::resolve_off_session(io, || std::thread::sleep(SLOW_DISPATCH))
            .expect("the resolve ran");
        proto::ResponseEnvelope {
            status: nv_stx_rpc::status::RpcStatus::Ok.to_wire(),
            error: None,
            required: None,
            body: None,
        }
    }
}

/// S4.3 max-object GET (MAJOR, XO 20 Nov; card row 45b: the lb closed whole storage sessions while a 6158-part GET's
/// resolve ran, its PINGs unanswered for ~17.5 s). RED until fixed: a session's liveness does not depend on how long
/// one request runs. The lb sends a Dispatch that runs [`SLOW_DISPATCH`], then a PING: the PONG comes back within 1 s,
/// before the Dispatch's RESPONSE. PRESERVE: the Dispatch is still answered OK on its stream.
#[cfg(feature = "data-path")]
#[test]
fn red_a_ping_is_answered_while_a_long_exec_dispatch_runs() {
    let instance = nv_stx_types::topology::InstanceRef {
        id: nv_stx_types::id::InstanceId::from_bytes([0x4A; 16]).unwrap(),
        generation: nv_stx_types::generation::InstanceGeneration::new(3).unwrap(),
    };
    let ctx = |w: &World, path: &std::path::Path| {
        let ident = Identity::load_product(&w.storage(&w.content()), at_now, "test").unwrap();
        crate::serve::product_process_ctx(
            ident,
            path,
            topology(),
            None,
            u32::MAX - 1,
            Some((Arc::new(SlowExec) as Arc<dyn super::ExecServe>, instance)),
        )
        .unwrap()
    };
    // (frame, ms since the Dispatch was sent), in arrival order
    let mut order: Vec<(&'static str, u128)> = Vec::new();
    let saw = one_session_then("s43-ping-exec", false, super::LB_ROLE, ctx, |sock| {
        let env = crate::exec::tests::get(0x02, "token-get-a", 7);
        send(
            sock,
            FrameType::Request,
            END_STREAM,
            1,
            &env.encode_to_vec(),
        );
        let sent = std::time::Instant::now();
        // the lb's next liveness PING, while the Dispatch runs
        std::thread::sleep(Duration::from_millis(200));
        send(
            sock,
            FrameType::Ping,
            0,
            0,
            &proto::Ping { nonce: 45 }.encode_to_vec(),
        );
        let mut statuses = Vec::new();
        while statuses.is_empty() || !order.iter().any(|(f, _)| *f == "pong") {
            let (h, body) = recv(sock).expect("a PONG and the RESPONSE");
            let at = sent.elapsed().as_millis();
            match h.frame_type() {
                // storage's own liveness PING is answered and skipped
                FrameType::Ping => send(sock, FrameType::Pong, 0, 0, &body),
                FrameType::Pong => order.push(("pong", at)),
                FrameType::Response => {
                    assert_eq!(h.stream_id(), 1);
                    order.push(("response", at));
                    statuses.push(
                        proto::ResponseEnvelope::decode(body.as_slice())
                            .unwrap()
                            .status,
                    );
                }
                t => panic!("unexpected {t:?}"),
            }
        }
        Saw::Ready { statuses }
    });
    assert_eq!(
        saw,
        Saw::Ready {
            statuses: vec![nv_stx_rpc::status::RpcStatus::Ok.to_wire()]
        },
        "the Dispatch is answered OK"
    );
    let pong = order.iter().find(|(f, _)| *f == "pong").map(|&(_, at)| at);
    assert!(
        order.first().map(|&(f, _)| f) == Some("pong") && pong.is_some_and(|ms| ms < 1_200),
        "the PING waited for the {} ms Dispatch: {order:?} (frame, ms after the Dispatch was sent)",
        SLOW_DISPATCH.as_millis()
    );
}

/// S4.32 slice S2 (SEAM-08 §3.1 C4), DENY through the acceptor's serve dispatch: on a real product session (HELLO
/// verified, the peer's admission decision role `Lb`, an exec server present so every envelope is decoded and routed),
/// a C4 PEER `StageProtected` request, with feature bit 6 (`peer.protect-v1`) required, is answered
/// `METHOD_UNSUPPORTED` (8) and never reaches the exec server. PRESERVE on the same session: an EXEC Dispatch between
/// the two PEER requests is still routed to the exec server and served OK.
#[cfg(feature = "data-path")]
#[test]
fn s432_s2_an_lb_session_sending_peer_is_refused_by_the_serve_dispatch() {
    let seen = Arc::new(ExecSeen::default());
    let instance = nv_stx_types::topology::InstanceRef {
        id: nv_stx_types::id::InstanceId::from_bytes([0x49; 16]).unwrap(),
        generation: nv_stx_types::generation::InstanceGeneration::new(3).unwrap(),
    };
    let fake = Arc::new(FakeExec(Arc::clone(&seen)));
    let ctx = |w: &World, path: &std::path::Path| {
        let ident = Identity::load_product(&w.storage(&w.content()), at_now, "test").unwrap();
        crate::serve::product_process_ctx(
            ident,
            path,
            topology(),
            None,
            u32::MAX - 1,
            Some((fake as Arc<dyn super::ExecServe>, instance)),
        )
        .unwrap()
    };
    let peer = proto::Envelope {
        service: nv_stx_rpc::exec::service::PEER,
        method: nv_stx_rpc::peer::method::STAGE_PROTECTED,
        budget_ms: 2_000,
        required: Some(
            nv_stx_rpc::features::FeatureSet::EMPTY
                .with(nv_stx_rpc::features::Feature::PEER_PROTECT_V1)
                .into(),
        ),
        body: Some(proto::envelope::Body::StageProtected(
            nv_stx_rpc::proto::peer::StageProtected {
                stage_id: vec![0x51; 16],
                capability: vec![0xCA; 64],
                ..Default::default()
            },
        )),
        ..proto::Envelope::default()
    };
    let ok = nv_stx_rpc::status::RpcStatus::Ok.to_wire();
    let unsupported = nv_stx_rpc::status::RpcStatus::MethodUnsupported.to_wire();
    assert_eq!(
        one_session_with(
            "s432s2-peer-on-lb",
            false,
            super::LB_ROLE,
            ctx,
            &[
                peer.clone(),
                crate::exec::tests::get(0x02, "token-get-a", 7),
                peer
            ],
        ),
        Saw::Ready {
            statuses: vec![unsupported, ok, unsupported]
        }
    );
    assert_eq!(
        seen.dispatched.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "only the EXEC Dispatch reached the exec server; neither PEER request did"
    );
}

/// P3b-2 S5: for the crash replay's product test (`exec::bench_replay_tests`): storage's product exec service (its
/// `LocalService`, from the product identity's verified decision) and its own admission probe (`OwnAdmission`, what
/// `serve::product_prestart` hands `ExecHost::product`), once at the injected time and once two days on (the decision
/// expired).
#[cfg(feature = "data-path")]
pub(crate) fn product_replay_admission(
    tag: &str,
) -> (
    nv_stx_kernel::authority::LocalService,
    super::OwnAdmission,
    super::OwnAdmission,
) {
    let w = World::new(tag);
    let s = w.storage(&w.content());
    let mut ident = Identity::load_product(&s, at_now, "test").unwrap();
    let (local, _) = ident.exec_service().unwrap();
    let current = ident.own_admission();
    ident.clock = two_days_on;
    let expired = ident.own_admission();
    let _ = fs::remove_dir_all(&w.dir);
    (local, current, expired)
}

// ---- WP-D3-17 L2a: storage's agent-served decision, its reload, and its expiry bound (scaled to seconds) -------------

/// The scaled service TTL of the bound tests: 2 s.
const L2_TTL_MS: u64 = 2_000;

/// Three seconds on: past [`L2_TTL_MS`], well inside every certificate and the day-long provisioned decisions.
fn three_s_on() -> (u64, UnixTime) {
    let ms = NOW_MS + 3_000;
    (
        ms,
        UnixTime::since_unix_epoch(core::time::Duration::from_millis(ms)),
    )
}

/// Storage's leaf in `s`'s chain file, DER.
fn storage_leaf(s: &IdentityStore) -> Vec<u8> {
    let pem = fs::read(&s.service_cert_chain).unwrap();
    nv_stx_identity::cert::pem_certificates(&pem).unwrap()[0]
        .as_ref()
        .to_vec()
}

/// A served decision for storage's store `s`: its production decision with admission `[0xA2; 16]`, generation 2, valid
/// from one second before `NOW_MS` for 10 minutes, then `edit`, signed by `signer`.
fn served_for(
    w: &World,
    s: &IdentityStore,
    signer: &EcdsaKeyPair,
    edit: impl FnOnce(&mut AdmissionDecision),
) -> Vec<u8> {
    let mut d = w.decision(
        super::STORAGE_ROLE,
        leaf_spki_sha256(&storage_leaf(s)).unwrap(),
        STORAGE_NODE,
        DecisionMode::Production,
    );
    d.common.admission_id = [0xA2; 16];
    d.common.generation = 2;
    d.common.issued_at_ms = NOW_MS - 1_000;
    d.common.not_after_ms = NOW_MS + 600_000;
    edit(&mut d);
    w.sign(signer, &d)
}

/// WP-D3-17 L2, storage's reload (the lead's ruling 3). ALLOW: storage, started on its provisioned decision (generation
/// 1), takes the agent's decision (generation 2) without a restart: the current copy, the `not_after` the per-Dispatch
/// check reads, the HELLO `admission_ref` and the own-admission probe all name generation 2. DENY, one input each, every
/// one keeping generation 2 exactly as it was: a decision signed by a key outside the bundle, one for role `Lb`, one
/// naming another node, one bound to another key, one whose `not_after` is 1 ms past the TTL cap (`SERVICE_TTL_MAX_MS` +
/// `SERVICE_TTL_SKEW_SLACK_MS` ahead of the identity's clock), and bytes that are no decision. PRESERVE: a decision at
/// exactly the cap is taken.
#[test]
fn l2_reload_swaps_in_only_a_decision_that_passes_the_full_check() {
    use nv_stx_identity::svcadmit::{SERVICE_TTL_MAX_MS, SERVICE_TTL_SKEW_SLACK_MS};
    let w = World::new("l2-reload");
    let s = w.storage(&w.content());
    let ident = Identity::load_product(&s, at_now, "test").unwrap();
    assert_eq!(ident.held.current().generation, 1);
    assert!(
        !ident.held.current().served,
        "the provisioned file at start"
    );
    // ALLOW
    let good = served_for(&w, &s, &w.member, |_| {});
    assert_eq!(ident.accept_served(&good), Ok(2));
    let cur = ident.held.current();
    assert!(cur.served);
    assert_eq!(cur.bytes, good);
    assert_eq!(ident.held.not_after_ms(), NOW_MS + 600_000);
    let hello = ident.admission_ref(&cur);
    assert_eq!(
        (hello.admission_id.as_slice(), hello.generation),
        (&[0xA2; 16][..], 2)
    );
    let own = ident.own_admission().admitted_now().unwrap();
    assert_eq!(
        (own.admission.as_bytes(), own.generation.get()),
        (&[0xA2; 16], 2)
    );
    // DENY, one input each
    let stranger = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let cap = NOW_MS + SERVICE_TTL_MAX_MS + SERVICE_TTL_SKEW_SLACK_MS;
    let bad: [(&str, Vec<u8>); 6] = [
        (
            "a signer outside the bundle",
            served_for(&w, &s, &stranger, |d| d.common.generation = 3),
        ),
        (
            "role lb",
            served_for(&w, &s, &w.member, |d| {
                d.common.generation = 3;
                d.service.as_mut().unwrap().role = u64::from(super::LB_ROLE);
            }),
        ),
        (
            "another node",
            served_for(&w, &s, &w.member, |d| {
                d.common.generation = 3;
                d.common.node_id = LB_NODE;
            }),
        ),
        (
            "another key",
            served_for(&w, &s, &w.member, |d| {
                d.common.generation = 3;
                d.service.as_mut().unwrap().service_key_spki_sha256 = [0x77; 32];
            }),
        ),
        (
            "past the TTL cap",
            served_for(&w, &s, &w.member, |d| {
                d.common.generation = 3;
                d.common.not_after_ms = cap + 1;
            }),
        ),
        ("no decision", b"not a decision".to_vec()),
    ];
    for (what, bytes) in bad {
        assert!(ident.accept_served(&bytes).is_err(), "{what}: taken");
        let cur = ident.held.current();
        assert_eq!(cur.generation, 2, "{what}");
        assert_eq!(cur.bytes, good, "{what}");
        assert_eq!(ident.held.not_after_ms(), NOW_MS + 600_000, "{what}");
        assert_eq!(
            ident
                .own_admission()
                .admitted_now()
                .unwrap()
                .generation
                .get(),
            2,
            "{what}"
        );
    }
    // PRESERVE: exactly at the cap
    let edge = served_for(&w, &s, &w.member, |d| {
        d.common.generation = 4;
        d.common.not_after_ms = cap;
    });
    assert_eq!(ident.accept_served(&edge), Ok(4));
    let _ = fs::remove_dir_all(&w.dir);
}

/// WP-D3-17 L2, the reload over the agent's socket (`acceptor::refresh_once` on a fake agent). ALLOW: the agent's
/// decision is fetched (the role's proof verifies over the agent's parameters) and swapped in; the same bytes again
/// change nothing. DENY: an agent answering `ID_ADMISSION_REVOKED`, then one that is gone, serves nothing: storage keeps
/// its current decision, which then expires on its own (the provisioned file is never read again).
#[test]
fn l2_reload_through_the_agent_socket_and_a_stopped_delivery() {
    use crate::svcadmit_client::fake::FakeAgent;
    use crate::svcadmit_client::{Fetched, Fetcher};
    use nv_stx_identity::svcadmit::RefusalCode;
    let w = World::new("l2-sock");
    let s = w.storage(&w.content());
    let ident = Identity::load_product(&s, at_now, "test").unwrap();
    let good = served_for(&w, &s, &w.member, |_| {});
    let agent = FakeAgent::start(
        &w.dir,
        "agent.sock",
        TD,
        NodeId::from_bytes(STORAGE_NODE).unwrap(),
        [0xD1; 16],
        Ok(good.clone()),
    );
    let spki = nv_stx_identity::peer_binding::leaf_spki(&storage_leaf(&s)).unwrap();
    let fetcher = Fetcher::new(agent.socket.clone(), &spki).unwrap();
    assert_eq!(
        super::refresh_once(&ident, &fetcher),
        Fetched::Decision(good.clone())
    );
    assert_eq!(ident.held.current().generation, 2);
    assert!(ident.held.current().served);
    assert_eq!(
        super::refresh_once(&ident, &fetcher),
        Fetched::Decision(good.clone())
    );
    assert_eq!(agent.served(), 2);
    // DENY: delivery stops (revoked), then the agent is gone; the current decision stays, unextended
    agent.set(Err(RefusalCode::AdmissionRevoked));
    assert_eq!(
        super::refresh_once(&ident, &fetcher),
        Fetched::Refused(RefusalCode::AdmissionRevoked)
    );
    let socket = agent.socket.clone();
    drop(agent);
    let gone = Fetcher::new(socket, &spki).unwrap();
    assert_eq!(super::refresh_once(&ident, &gone), Fetched::NoAgent);
    let cur = ident.held.current();
    assert_eq!((cur.generation, cur.bytes.clone()), (2, good));
    assert_eq!(ident.held.not_after_ms(), NOW_MS + 600_000);
    let _ = fs::remove_dir_all(&w.dir);
}

/// WP-D3-17 L2, the bound's storage-start piece (TTL scaled to [`L2_TTL_MS`]): a revoked card's last agent-served
/// decision. ALLOW: inside its lifetime storage starts on it. DENY: past its `not_after` the start is refused, and the
/// own-admission probe of a storage started inside it refuses once it has passed.
#[test]
fn l2_bound_storage_start_refuses_an_expired_decision() {
    let w = World::new("l2-start");
    let s = w.storage(&w.content());
    let last = served_for(&w, &s, &w.member, |d| {
        d.common.not_after_ms = NOW_MS + L2_TTL_MS;
    });
    let (mut ident, _) = Identity::load_product_from(&s, at_now, "test", Some(&last)).unwrap();
    assert!(ident.held.current().served);
    assert!(ident.own_admission().admitted_now().is_ok());
    let late = Identity::load_product_from(&s, three_s_on, "test", Some(&last)).unwrap_err();
    assert!(
        late.0
            .starts_with("identity.store.admission_result (agent-served)"),
        "{late}"
    );
    ident.clock = three_s_on;
    assert_eq!(
        ident.own_admission().admitted_now(),
        Err(crate::own_admission::NotAdmitted::Expired)
    );
    let _ = fs::remove_dir_all(&w.dir);
}

/// WP-D3-17 L2, the bound's storage-peer-HELLO piece (TTL scaled): the HELLO check of a peer whose last decision came
/// from a revoked card. ALLOW: inside its lifetime the peer's decision is accepted. DENY: past its `not_after` the same
/// HELLO is refused `ID_ADMISSION_EXPIRED`.
#[test]
fn l2_bound_the_storage_peer_hello_refuses_an_expired_peer_decision() {
    let w = World::new("l2-peer");
    let s = w.storage(&w.content());
    let mut ident = Identity::load_product(&s, at_now, "test").unwrap();
    let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let leaf = w
        .svc_ca
        .issue_leaf(
            key.public_key().as_ref(),
            "lb",
            Some(&uri(LB_NODE, "lb")),
            NOW_S - 300,
            NOW_S + 86_400,
        )
        .unwrap();
    let mut d = w.decision(
        super::LB_ROLE,
        leaf_spki_sha256(&leaf).unwrap(),
        LB_NODE,
        DecisionMode::Production,
    );
    d.common.not_after_ms = NOW_MS + L2_TTL_MS;
    let peer = w.sign(&w.member, &d);
    let chain = vec![leaf];
    assert_eq!(
        id_code(verify_lb_credentials(&ident, &chain, &peer)),
        "accepted"
    );
    ident.clock = three_s_on;
    assert_eq!(
        id_code(verify_lb_credentials(&ident, &chain, &peer)),
        code(IdCode::AdmissionExpired)
    );
    let _ = fs::remove_dir_all(&w.dir);
}

/// WP-D3-17 L2a, the per-Dispatch check (SEAM-13 INV-ID-31: one load and a clock read). ALLOW: 1 ms before storage's
/// own `not_after`. DENY: at it (its decision stopped refreshing) and past it. The lb-peer half is L2b's (the lead's
/// L2a ruling).
#[test]
fn l2_bound_the_per_dispatch_check_refuses_an_expired_own_decision() {
    use super::{ExecExpired, exec_admitted_at};
    let own = NOW_MS + L2_TTL_MS;
    assert_eq!(exec_admitted_at(own, own - 1), Ok(()));
    assert_eq!(exec_admitted_at(own, own), Err(ExecExpired::Own));
    assert_eq!(exec_admitted_at(own, u64::MAX), Err(ExecExpired::Own));
}

/// WP-D3-17 L2b, the lb peer's half of the per-Dispatch check (deferred from L2a, now that the lb re-forms its sessions
/// on a refreshed decision). ALLOW: 1 ms before the lb's `not_after`, not revoked. DENY: at and past its `not_after`
/// (`ID_ADMISSION_EXPIRED`); revoked by an entry the feed applied (`ID_ADMISSION_REVOKED`), however far its
/// `not_after`. The revocation callback is asked only for an unexpired decision (no feed read for an expired one).
#[test]
fn l2b_the_per_dispatch_check_refuses_an_expired_or_revoked_lb() {
    use super::{ExecExpired, exec_peer_admitted_at};
    let peer = NOW_MS + L2_TTL_MS;
    assert_eq!(exec_peer_admitted_at(peer, peer - 1, || false), Ok(()));
    assert_eq!(
        exec_peer_admitted_at(peer, peer, || panic!("expired: no feed read")),
        Err(ExecExpired::Peer)
    );
    assert_eq!(
        exec_peer_admitted_at(peer, u64::MAX, || false),
        Err(ExecExpired::Peer)
    );
    assert_eq!(
        exec_peer_admitted_at(u64::MAX, NOW_MS, || true),
        Err(ExecExpired::PeerRevoked)
    );
    assert_eq!(ExecExpired::Peer.code(), IdCode::AdmissionExpired);
    assert_eq!(ExecExpired::PeerRevoked.code(), IdCode::AdmissionRevoked);
}

/// L2a review M2 (fail closed), the per-Dispatch check on the identity's clock (`ExecAdmission::check`, the call
/// `answer_exec` makes) over storage's real verified own decision (valid from `NOW_MS` for a day). DENY: the product
/// clock's unsynchronised answer (0, `product_start::synced_clock`) is no trusted time and refuses, though the
/// decision is otherwise valid, with `ID_TIME_UNTRUSTED`; the same for a decision that never expires. ALLOW: a synced
/// clock before `not_after` is accepted. A check that ever passed at 0 (`0 < not_after`) fails the DENY half.
#[test]
fn l2_m2_the_per_dispatch_check_refuses_an_unsynchronised_clock() {
    use super::{ExecAdmission, ExecExpired, exec_admitted_at};
    let w = World::new("l2-m2-unsynced");
    let s = w.storage(&w.content());
    let ident = Identity::load_product(&s, at_now, "test").unwrap();
    assert!(
        ident.held.not_after_ms() > NOW_MS,
        "an otherwise valid decision"
    );
    let with = |clock: super::Clock| ExecAdmission {
        own: Arc::clone(&ident.held),
        clock,
        peer_not_after_ms: u64::MAX,
        peer_revocation: None,
    };
    // DENY
    assert_eq!(with(unsynced).check(), Err(ExecExpired::NoTrustedTime));
    assert_eq!(
        ExecExpired::NoTrustedTime.code(),
        IdCode::TimeUntrusted,
        "the registered retryable code, never a pass"
    );
    assert_eq!(
        exec_admitted_at(u64::MAX, 0),
        Err(ExecExpired::NoTrustedTime)
    );
    // ALLOW
    assert_eq!(with(at_now).check(), Ok(()));
    assert_eq!(exec_admitted_at(u64::MAX, 1), Ok(()));
    let _ = fs::remove_dir_all(&w.dir);
}

/// WP-D3-17 L2, the bound's lb-storage.rpc piece end to end on the product acceptor (TTL scaled): the lb's session is
/// established on a storage whose last agent-served decision lasts [`L2_TTL_MS`]. DENY: once that decision passed its
/// `not_after` (the identity's clock three seconds on), the Dispatch on the established session is refused `FAILED`
/// and never reaches the exec server. ALLOW, the same session flow: a refreshed decision (taken by `accept_served`
/// without a restart) keeps storage.rpc served, and the session presents it in HELLO_ACK (the lb verifies it).
#[cfg(feature = "data-path")]
#[test]
fn l2_bound_storage_rpc_on_an_established_session_follows_storage_s_decision() {
    let run = |tag: &str, refresh: bool| {
        let seen = Arc::new(ExecSeen::default());
        let fake = Arc::new(FakeExec(Arc::clone(&seen)));
        let instance = nv_stx_types::topology::InstanceRef {
            id: nv_stx_types::id::InstanceId::from_bytes([0x49; 16]).unwrap(),
            generation: nv_stx_types::generation::InstanceGeneration::new(3).unwrap(),
        };
        let ctx = |w: &World, path: &std::path::Path| {
            let s = w.storage(&w.content());
            let last = served_for(w, &s, &w.member, |d| {
                d.common.not_after_ms = NOW_MS + L2_TTL_MS;
            });
            let (mut ident, _) =
                Identity::load_product_from(&s, at_now, "test", Some(&last)).unwrap();
            ident.clock = three_s_on;
            if refresh {
                let fresh = served_for(w, &s, &w.member, |d| d.common.generation = 3);
                assert_eq!(ident.accept_served(&fresh), Ok(3));
            }
            crate::serve::product_process_ctx(
                ident,
                path,
                topology(),
                None,
                u32::MAX - 1,
                Some((fake as Arc<dyn super::ExecServe>, instance)),
            )
            .unwrap()
        };
        let saw = one_session_with(
            tag,
            false,
            super::LB_ROLE,
            ctx,
            &[crate::exec::tests::get(0x02, "token-get-a", 7)],
        );
        (
            saw,
            seen.dispatched.load(std::sync::atomic::Ordering::SeqCst),
        )
    };
    let failed = nv_stx_rpc::status::RpcStatus::Failed.to_wire();
    let ok = nv_stx_rpc::status::RpcStatus::Ok.to_wire();
    assert_eq!(
        run("l2-rpc-expired", false),
        (
            Saw::Ready {
                statuses: vec![failed]
            },
            0
        ),
        "an expired own decision refuses the Dispatch"
    );
    assert_eq!(
        run("l2-rpc-fresh", true),
        (Saw::Ready { statuses: vec![ok] }, 1),
        "a refreshed decision keeps it served"
    );
}

// ---- WP-D3-17 L2b HIGH fix round: the feed watch on the product path (the XO's HIGH 2; SEAM-19 conditions (b), (d)) --

/// The feed's test clock: the identity's injected time.
fn feed_now() -> u64 {
    NOW_MS
}

/// A feed entry revoking every decision of `node` (SEAM-13 §3.16 subject `Node`, no key-epoch bound).
#[cfg(not(feature = "bed-file-identity"))]
fn revoke_node(node: [u8; 16]) -> nv_stx_identity::revocation::RevocationEntry {
    nv_stx_identity::revocation::RevocationEntry {
        id: [0xE6; 16],
        subject: nv_stx_identity::revocation::Subject::Node {
            node_id: node,
            below_key_epoch: None,
        },
        reason: 1,
        effective_generation: 1,
        effective_from_ms: NOW_MS - 1,
        issued_by: MEMBER_ID,
    }
}

/// `s` as the product `[identity.store]` table (the paths the test world wrote).
#[cfg(not(feature = "bed-file-identity"))]
fn store_table(s: &IdentityStore) -> serde_json::Value {
    let hex: String = s
        .root_spki_sha256
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let p = |p: &std::path::Path| p.to_str().unwrap().to_owned();
    serde_json::json!({
        "root_spki_sha256": hex,
        "trust_bundle": p(&s.trust_bundle),
        "service_cert_chain": p(&s.service_cert_chain),
        "key_store": p(&s.key_store),
        "admission_result": p(&s.admission_result),
    })
}

/// WP-D3-17 L2b, the SEAM-19 key owner's condition (b) (absence is explicit), on the product identity in every build.
/// DENY: no `[identity.feed]` with a production identity (its verified bundle's domain `prod`) refuses, naming
/// `identity.feed`, and raises no advisory. ALLOW, one input departing (the admitted identity's trust domain, a `dev-*`
/// one): the start goes on with no feed and the advisory `revocation_feed_unconfigured`, an advisory never a reason
/// (`STATUS=` names it under "advisories").
#[test]
fn l2b_no_feed_refuses_a_production_identity_and_advises_a_dev_one() {
    use nv_stx_config::readiness::AdvisoryCode;
    let w = World::new("l2b-absent");
    let s = w.storage(&w.content());
    // DENY
    let mut prod = Identity::load_product(&s, at_now, "test").unwrap();
    let e = prod.configure_feed(None, feed_now).unwrap_err();
    assert!(e.0.starts_with("identity.feed"), "{e}");
    assert!(prod.feed.is_none());
    assert!(prod.feed_state().advisories().is_empty());
    // ALLOW
    let mut dev = Identity::load_product(&s, at_now, "test").unwrap();
    dev.peers.trust_domain = "dev-0123456789abcdef".to_owned();
    dev.configure_feed(None, feed_now).unwrap();
    assert!(dev.feed.is_none());
    assert_eq!(
        dev.feed_state().advisories(),
        vec![AdvisoryCode::RevocationFeedUnconfigured]
    );
    assert_eq!(
        super::feed_status(&dev.feed_state()),
        "; advisories: revocation_feed_unconfigured"
    );
    // S4.17: the STATUS= line as serve.rs sends it (time part, feed part, then engines::status_text's "; data=..."
    // verdict) reads back to the advisories in the agent, and a line without the part reads none
    let line = format!(
        "serving; t2 ok{}; data=ready",
        super::feed_status(&dev.feed_state())
    );
    assert_eq!(
        AdvisoryCode::from_status(&line),
        vec![AdvisoryCode::RevocationFeedUnconfigured]
    );
    let line = format!(
        "serving; t2 ok{}; data=not_ready (pools_not_open)",
        super::feed_status(&prod.feed_state())
    );
    assert!(AdvisoryCode::from_status(&line).is_empty());
    // The SEAM-18 §3.7 "Failure" row: an S1 spool that did not open joins the same one `advisories:` part, in ALL
    // order, and reads back in the agent; without it the part is the feed's alone
    assert_eq!(
        super::advisory_status(&dev.feed_state(), true, false),
        "; advisories: revocation_feed_unconfigured, audit_spool_unavailable"
    );
    assert_eq!(
        super::advisory_status(&prod.feed_state(), true, false),
        "; advisories: audit_spool_unavailable"
    );
    assert_eq!(super::advisory_status(&prod.feed_state(), false, false), "");
    let line = format!(
        "serving; t2 ok{}; data=ready",
        super::advisory_status(&dev.feed_state(), true, false)
    );
    assert_eq!(
        AdvisoryCode::from_status(&line),
        vec![
            AdvisoryCode::RevocationFeedUnconfigured,
            AdvisoryCode::AuditSpoolUnavailable
        ]
    );
    // S4.32 S6r: the lost-rows census's advisory joins the same part, last in ALL order, and reads back
    assert_eq!(
        super::advisory_status(&dev.feed_state(), true, true),
        "; advisories: revocation_feed_unconfigured, audit_spool_unavailable, protection_rows_lost"
    );
    assert_eq!(
        super::advisory_status(&prod.feed_state(), false, true),
        "; advisories: protection_rows_lost"
    );
    let _ = fs::remove_dir_all(&w.dir);
}

/// WP-D3-17 L2b, the SEAM-19 key owner's condition (b), B1 (nv-stx): the dev/prod decision is the admitted identity's,
/// never a free-text configuration value. DENY: a production-admitted node (bundle domain `prod`) whose product
/// `node.toml` is full of dev-looking strings (every `identity.store` path under a `dev-0123456789abcdef` directory,
/// `dev-*` topology labels) and has no `[identity.feed]` is still refused with exit 78, through the product start's own
/// step (`serve::product_feed`).
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn l2b_a_production_node_with_dev_looking_config_still_refuses_without_the_feed() {
    let w = World::new("dev-0123456789abcdef");
    let s = w.storage(&w.content());
    let cfg = crate::config::tests::product_config(
        serde_json::json!({ "store": store_table(&s) }),
        serde_json::json!({
            "site": "dev-0123456789abcdef",
            "rack": "dev-bed",
            "server": "dev-storage-0"
        }),
    )
    .unwrap();
    assert!(cfg.identity_feed.is_none());
    assert!(
        cfg.identity_store
            .as_ref()
            .unwrap()
            .trust_bundle
            .to_str()
            .unwrap()
            .contains("dev-0123456789abcdef")
    );
    let mut ident = Identity::load_product(&s, at_now, "test").unwrap();
    let e = crate::serve::product_feed(&mut ident, &cfg, feed_now).unwrap_err();
    assert_eq!(e.exit_code(), 78, "{e}");
    assert!(e.to_string().contains("identity.feed"), "{e}");
    let _ = fs::remove_dir_all(&w.dir);
}

/// WP-D3-17 L2b, the SEAM-19 key owner's condition (d): a product-feature build (no bed feature) parses
/// `[identity.feed]` from its product configuration, starts the watch on the product identity (the bundle's feed-sign
/// member as the voter's key, storage's product leaf and key store for the client; the voter never answers, so the
/// feed stays never-read: the advisory `revocation_feed_stale`, never a refusal), and refuses a revoked peer. ALLOW: an
/// unrevoked lb's decision passes the HELLO check and the per-request checks (Dispatch's and META/`BindRelayPool`'s) on
/// the stale feed. DENY, after an entry revoking the lb's node is applied to that running feed: the same decision at
/// HELLO is `ID_ADMISSION_REVOKED`, and the per-request checks of the session formed before it refuse (`PeerRevoked`).
/// DENY: a feed whose `cluster_id` is not the verified bundle's is refused at start.
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn l2b_product_build_parses_the_feed_starts_the_watch_and_refuses_a_revoked_lb() {
    use super::{ExecAdmission, ExecExpired, RevocationCheck};
    use nv_stx_config::readiness::AdvisoryCode;
    let w = World::new("l2b-product-feed");
    let s = w.storage(&w.content());
    let voter = NodeId::from_bytes([0x11; 16]).unwrap().to_text();
    let topology = serde_json::json!({ "site": "s1", "rack": "r1", "server": "storage-0" });
    let cfg = crate::config::tests::product_config(
        serde_json::json!({
            "store": store_table(&s),
            "feed": crate::config::tests::feed_values(MEMBER_ID, &voter, CLUSTER),
        }),
        topology.clone(),
    )
    .unwrap();
    assert!(cfg.identity_feed.is_some(), "parsed in a product build");
    let mut ident = Identity::load_product(&s, at_now, "test").unwrap();
    crate::serve::product_feed(&mut ident, &cfg, feed_now).unwrap();
    assert!(ident.feed.is_some(), "the watch runs");
    assert_eq!(
        ident.feed_state().advisories(),
        vec![AdvisoryCode::RevocationFeedStale],
        "never read yet: stale, an advisory"
    );
    // ALLOW: an unrevoked lb on the stale feed
    let (chain, d) = w.lb(
        &w.svc_ca,
        super::LB_ROLE,
        &w.member,
        DecisionMode::Production,
    );
    let (_, v) = verify_lb_credentials(&ident, &chain, &d).expect("admitted on a stale feed");
    let admitted = ExecAdmission {
        own: Arc::clone(&ident.held),
        clock: at_now,
        peer_not_after_ms: v.decision.common.not_after_ms,
        peer_revocation: ident.feed.as_ref().map(|f| {
            (
                Arc::clone(f),
                Arc::new(RevocationCheck::new(v.decision.clone())),
            )
        }),
    };
    assert_eq!(admitted.check(), Ok(()));
    assert_eq!(admitted.check_peer(), Ok(()));
    // the lb is revoked: an entry the running feed applied
    ident
        .feed_client()
        .unwrap()
        .test_enforce(&[revoke_node(LB_NODE)])
        .unwrap();
    // DENY
    assert_eq!(
        id_code(verify_lb_credentials(&ident, &chain, &d)),
        code(IdCode::AdmissionRevoked)
    );
    assert_eq!(admitted.check(), Err(ExecExpired::PeerRevoked));
    assert_eq!(admitted.check_peer(), Err(ExecExpired::PeerRevoked));
    assert_eq!(ExecExpired::PeerRevoked.code(), IdCode::AdmissionRevoked);
    // DENY: another cluster's feed
    let other = crate::config::tests::product_config(
        serde_json::json!({
            "store": store_table(&s),
            "feed": crate::config::tests::feed_values(MEMBER_ID, &voter, [0x5D; 16]),
        }),
        topology,
    )
    .unwrap();
    let mut ident = Identity::load_product(&s, at_now, "test").unwrap();
    let e = crate::serve::product_feed(&mut ident, &other, feed_now).unwrap_err();
    assert!(e.to_string().contains("identity.feed.cluster_id"), "{e}");
    let _ = fs::remove_dir_all(&w.dir);
}

// ---- S5.6-3a slice 1a: storage.rpc (SEAM-12 0x0020) over TCP and tls.service mTLS ------------------------------------

use std::io::{Read as _, Write as _};

use nv_stx_identity::service_peer::{
    DEFAULT_MAX_STALENESS_MS, NVRPC_ALPN, ServicePeerPolicy, ServicePeerServerVerifier,
    service_peer_client_config,
};
use nv_stx_identity::tls::mgmt::KeyStoreTlsKey;
use nv_stx_rpc::features::{Feature, FeatureSet};
use nv_stx_types::id::AdmissionId;

/// Valid from 2023 on: rustls judges certificate validity at the system clock during the TLS handshake, the nvrpc/1
/// handshake at the identity's injected `NOW_S`; these certificates are valid at both.
const TLS_NB: u64 = 1_700_000_000;
/// The admission every decision here names (`World::decision`'s key 3).
const ADMISSION: [u8; 16] = [0xA1; 16];

fn adm_uri() -> String {
    format!(
        "nvstx://{TD}/{}/admission/{}",
        ClusterId::from_bytes(CLUSTER).unwrap().to_text(),
        AdmissionId::from_bytes(ADMISSION).unwrap().to_text()
    )
}

/// An lb for `storage.rpc`: its key-store key, a §3.12 leaf (identity and admission URIs) and its decision.
struct TlsLb {
    store: Arc<FileKeyStore>,
    chain: Vec<Vec<u8>>,
    decision: Vec<u8>,
    /// The decision's generation, which the HELLO `admission_ref` names (1; WP-D3-17 L2b: a refreshed lb's is higher).
    generation: u64,
}

impl World {
    /// [`World::new`] with every certificate valid from [`TLS_NB`].
    fn new_tls(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("nvstx-tcp-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let root = pki::new_root(TLS_NB, NOW_S + 86_400 * 365).unwrap();
        let svc_ca = root
            .issue_ca(pki::SVC_CA_CN, TLS_NB, NOW_S + 86_400 * 30)
            .unwrap();
        let next_ca = root
            .issue_ca("svc-next", TLS_NB, NOW_S + 86_400 * 30)
            .unwrap();
        let member = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let member_cert = root
            .issue_leaf(
                member.public_key().as_ref(),
                "member",
                None,
                TLS_NB,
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

    /// [`World::storage`] with a §3.12 leaf: the identity URI and the admission URI the decision names.
    fn storage_tls(&self, content: &TrustBundleContent) -> IdentityStore {
        let s = self.storage(content);
        let store = FileKeyStore::open(&s.key_store).unwrap();
        let spki = store.public_key_spki(KEY_NAME).unwrap();
        let point = pki::p256_point(&spki).unwrap().to_vec();
        let leaf = self
            .svc_ca
            .issue_leaf_with_uris(
                &point,
                "storage",
                &[&uri(STORAGE_NODE, "storage"), &adm_uri()],
                (TLS_NB, NOW_S + 86_400),
            )
            .unwrap();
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

    /// An lb whose leaf (from `ca`) names `leaf_node` as `leaf_role`, with a decision for `decision_role` naming
    /// `LB_NODE`, signed by `signer`.
    fn lb_tls(
        &self,
        tag: &str,
        ca: &pki::Ca,
        (leaf_node, leaf_role): ([u8; 16], &str),
        decision_role: u16,
        signer: &EcdsaKeyPair,
    ) -> TlsLb {
        let store = FileKeyStore::create(self.dir.join(format!("lb-keys-{tag}"))).unwrap();
        let spki = store.generate(LB_KEY).unwrap();
        let leaf = ca
            .issue_leaf_with_uris(
                pki::p256_point(&spki).unwrap(),
                "lb",
                &[&uri(leaf_node, leaf_role), &adm_uri()],
                (TLS_NB, NOW_S + 86_400),
            )
            .unwrap();
        let d = self.decision(
            decision_role,
            leaf_spki_sha256(&leaf).unwrap(),
            LB_NODE,
            DecisionMode::Production,
        );
        TlsLb {
            store: Arc::new(store),
            chain: vec![leaf],
            decision: self.sign(signer, &d),
            generation: 1,
        }
    }

    /// (WP-D3-17 L2b coverage) `lb` re-admitted by the member at `generation` (the lb's L2a refresh, on which it
    /// re-forms its sessions): the same key and leaf (its admission URI names the same admission), a new decision.
    #[cfg(not(feature = "bed-file-identity"))]
    fn lb_tls_refreshed(&self, lb: &TlsLb, generation: u64) -> TlsLb {
        let mut d = self.decision(
            super::LB_ROLE,
            leaf_spki_sha256(&lb.chain[0]).unwrap(),
            LB_NODE,
            DecisionMode::Production,
        );
        d.common.generation = generation;
        TlsLb {
            store: Arc::clone(&lb.store),
            chain: lb.chain.clone(),
            decision: self.sign(&self.member, &d),
            generation,
        }
    }

    /// The lb's client configuration: its leaf, storage judged by nv-stx-identity's `ServicePeerServerVerifier`
    /// (svc CA, `prod`, the cluster, role Storage), early data offered when `early_data` (CT-NET-13's client).
    fn lb_client(&self, lb: &TlsLb, early_data: bool) -> Arc<rustls::ClientConfig> {
        let key = KeyStoreTlsKey::new(
            Arc::clone(&lb.store) as Arc<dyn ServiceKeyStore + Send + Sync>,
            LB_KEY,
        )
        .unwrap();
        let certs = lb
            .chain
            .iter()
            .map(|c| CertificateDer::from(c.clone()))
            .collect();
        let leaf = Arc::new(rustls::sign::CertifiedKey::new(certs, Arc::new(key)));
        let cluster = ClusterId::from_bytes(CLUSTER).unwrap();
        let point = self.member.public_key().as_ref().to_vec();
        let policy = ServicePeerPolicy::new(
            TD,
            cluster,
            cluster,
            vec![CertificateDer::from(self.svc_ca.cert_der().to_vec())],
            &[MemberKey {
                member_id: MEMBER_ID,
                public_key: &point,
            }],
            vec![(ServiceRole::Storage, None)],
            DEFAULT_MAX_STALENESS_MS,
        )
        .unwrap();
        let mut cfg = service_peer_client_config(
            leaf,
            Arc::new(ServicePeerServerVerifier::new(Arc::new(policy))),
            NVRPC_ALPN,
        )
        .unwrap();
        if early_data {
            cfg.enable_early_data = true;
            cfg.resumption = rustls::client::Resumption::in_memory_sessions(8);
        }
        Arc::new(cfg)
    }
}

type TlsStream = rustls::StreamOwned<rustls::ClientConnection, std::net::TcpStream>;

/// A TLS client connection to `addr`, its handshake driven to the end (the client's end: a refusal of its certificate
/// arrives after, as a close).
fn dial(addr: std::net::SocketAddr, cfg: Arc<rustls::ClientConfig>) -> Option<TlsStream> {
    let tcp = std::net::TcpStream::connect(addr).ok()?;
    tcp.set_read_timeout(Some(Duration::from_secs(10))).ok()?;
    let name = rustls::pki_types::ServerName::IpAddress(addr.ip().into());
    let conn = rustls::ClientConnection::new(cfg, name).ok()?;
    let mut s = rustls::StreamOwned::new(conn, tcp);
    while s.conn.is_handshaking() {
        s.conn.complete_io(&mut s.sock).ok()?;
    }
    Some(s)
}

fn tsend(s: &mut TlsStream, t: FrameType, flags: u16, stream: u64, body: &[u8]) {
    let h = FrameHeader::new(
        t,
        flags,
        stream,
        u32::try_from(body.len()).unwrap(),
        DecodeLimits::PRE_HELLO,
    )
    .unwrap();
    let mut p = h.encode().to_vec();
    p.extend_from_slice(body);
    // a write to a peer that already closed fails; the next read reports the close
    let _ = s.write_all(&p).and_then(|()| s.flush());
}

/// The next frame (header, then exactly its body); `None` when the peer closed.
fn trecv(s: &mut TlsStream) -> Option<(FrameHeader, Vec<u8>)> {
    let mut head = [0u8; nv_stx_rpc::frame::HEADER_LEN];
    s.read_exact(&mut head).ok()?;
    let h = FrameHeader::decode(
        &head,
        DecodeLimits {
            max_body: 1 << 20,
            inline_payload: true,
        },
    )
    .ok()?;
    let mut body = vec![0u8; usize::try_from(h.body_len()).unwrap()];
    s.read_exact(&mut body).ok()?;
    Some((h, body))
}

/// What the lb saw of one `storage.rpc` session.
#[derive(Debug, PartialEq, Eq)]
enum TcpSaw {
    /// Ready: each REQUEST answered with these statuses; storage offered neither bit 19 nor a payload transport.
    Ready { statuses: Vec<u32> },
    /// One SESSION_ERROR with this code, then the close.
    Refused(u32),
    /// Closed with no nvrpc/1 byte (the TLS handshake refused the lb's certificate).
    Closed,
}

/// The lb's half of one `storage.rpc` session at `addr`: TLS with `lb`'s leaf, then HELLO (no chain, no key share),
/// HELLO_ACK checked as the lb checks it over mTLS (storage's TLS leaf, its decision bound to that leaf, its proof over
/// this TLS session's peer-binding exporter), HELLO_FINISH with the lb's proof over `finish_binding` (this session's
/// exporter when `None`), a PING and one REQUEST.
fn tcp_session(
    w: &World,
    lb: &TlsLb,
    addr: std::net::SocketAddr,
    finish_binding: Option<[u8; 32]>,
) -> TcpSaw {
    let Some(mut s) = dial(addr, w.lb_client(lb, false)) else {
        return TcpSaw::Closed;
    };
    let binding = peer_binding::mtls_transport_binding(&*s.conn).unwrap();
    let nonce = [0x6E; 32];
    let hello_body = proto::Hello {
        protocol_major_min: 1,
        protocol_major_max: 1,
        protocol_minor: 0,
        schema_bundle_digest: vec![0u8; 32],
        features_supported: Some(
            FeatureSet::EMPTY
                .with(Feature::CORE_V1)
                .with(Feature::TRANSPORT_LOCAL_OWNED)
                .with(Feature::PERMIT_SHA256)
                // offered by the lb: storage must never agree to it over TCP
                .with(Feature::TRANSPORT_LOCAL_RELAY)
                .into(),
        ),
        features_required: Some(FeatureSet::EMPTY.with(Feature::CORE_V1).into()),
        role: u32::from(super::LB_ROLE),
        instance: Some(proto::InstanceRef {
            instance_id: vec![0x1C; 16],
            generation: 1,
        }),
        topology: Some(proto::Topology {
            site: "s1".into(),
            rack: "r1".into(),
            server: "lb-0".into(),
            topology_generation: 1,
        }),
        admission_result: lb.decision.clone(),
        admission_ref: Some(proto::AdmissionRef {
            admission_id: ADMISSION.to_vec(),
            generation: lb.generation,
            service: Some(proto::ServiceInstanceRef {
                node_id: LB_NODE.to_vec(),
                role: u32::from(super::LB_ROLE),
            }),
        }),
        authorized_namespaces_generation: 1,
        max_frame_body: 65_536,
        max_streams: 64,
        initial_event_credits: 16,
        payload_transports: Vec::new(),
        nonce: nonce.to_vec(),
        channel_binding_proof: Vec::new(),
        trust_bundle_generation: 3,
        service_cert_chain: Vec::new(),
        cap_key_share: Vec::new(),
        max_early_windows: 0,
    }
    .encode_to_vec();
    tsend(&mut s, FrameType::Hello, 0, 0, &hello_body);
    let Some((h, body)) = trecv(&mut s) else {
        return TcpSaw::Closed;
    };
    if h.frame_type() == FrameType::SessionError {
        let e = proto::SessionError::decode(body.as_slice()).unwrap();
        assert!(trecv(&mut s).is_none(), "closed after the SESSION_ERROR");
        return TcpSaw::Refused(e.error.map_or(0, |s| s.code));
    }
    assert_eq!(h.frame_type(), FrameType::HelloAck);
    let ack = hello::validate_hello_ack(
        hello::decode_hello_ack(&body).unwrap(),
        hello::Transport::Mtls,
        ServiceRole::Lb,
    )
    .expect("a valid mTLS HELLO_ACK (no chain, no key share)");
    let a = &ack.hello;
    assert!(
        !a.features_supported
            .contains(Feature::TRANSPORT_LOCAL_RELAY),
        "storage offered bit 19 over TCP"
    );
    assert!(a.payload_transports.is_empty());
    // the lb's half: storage's TLS leaf, its decision bound to it, its proof over this TLS session's exporter
    let leaf = s.conn.peer_certificates().unwrap()[0].as_ref().to_vec();
    let member_point = w.member.public_key().as_ref().to_vec();
    let keys = [MemberKey {
        member_id: MEMBER_ID,
        public_key: &member_point,
    }];
    let never = |_: &[u8; 16], _: u64| false;
    let v = verify_decision(
        &a.admission_result,
        &VerifyContext {
            trust_domain: TD,
            cluster_id: CLUSTER,
            audience: "peers",
            expected_kind: DecisionKind::Service,
            now_ms: NOW_MS,
            member_keys: &keys,
            require_production: true,
            is_revoked: &never,
            presented_spki_sha256: peer_binding::leaf_spki_sha256(&leaf),
        },
    )
    .expect("storage's decision verifies bound to its TLS leaf");
    assert_eq!(v.decision.common.node_id, STORAGE_NODE);
    let mut fields = TranscriptFields {
        transport: BindingTransport::Mtls,
        initiator: Endpoint {
            node_id: LB_NODE,
            role: super::LB_ROLE,
            instance_generation: 1,
        },
        acceptor: Endpoint {
            node_id: STORAGE_NODE,
            role: super::STORAGE_ROLE,
            instance_generation: a.instance.generation.get(),
        },
        initiator_nonce: nonce,
        acceptor_nonce: a.nonce,
        transport_binding: binding,
        cap_key_shares_digest: peer_binding::MTLS_CAP_KEY_SHARES_DIGEST,
    };
    peer_binding::verify_proof(
        &peer_binding::leaf_spki(&leaf).unwrap(),
        &fields,
        SignerSide::Acceptor,
        a.trust_bundle_generation.get(),
        &a.channel_binding_proof,
    )
    .expect("storage's proof verifies over this TLS session's peer-binding exporter");
    fields.transport_binding = finish_binding.unwrap_or(binding);
    let proof =
        peer_binding::sign_proof(&*lb.store, LB_KEY, &fields, SignerSide::Initiator, 3).unwrap();
    tsend(
        &mut s,
        FrameType::HelloFinish,
        0,
        0,
        &proto::HelloFinish {
            channel_binding_proof: proof,
        }
        .encode_to_vec(),
    );
    tsend(
        &mut s,
        FrameType::Ping,
        0,
        0,
        &proto::Ping { nonce: 9 }.encode_to_vec(),
    );
    loop {
        let Some((h, body)) = trecv(&mut s) else {
            return TcpSaw::Closed;
        };
        match h.frame_type() {
            FrameType::Pong => break,
            FrameType::Ping => tsend(&mut s, FrameType::Pong, 0, 0, &body),
            FrameType::SessionError => {
                let e = proto::SessionError::decode(body.as_slice()).unwrap();
                return TcpSaw::Refused(e.error.map_or(0, |s| s.code));
            }
            t => panic!("expected PONG, got {t:?}"),
        }
    }
    tsend(
        &mut s,
        FrameType::Request,
        END_STREAM,
        1,
        &proto::Envelope::default().encode_to_vec(),
    );
    let (h, body) = loop {
        let (h, body) = trecv(&mut s).expect("an answer to the REQUEST");
        if h.frame_type() == FrameType::Ping {
            tsend(&mut s, FrameType::Pong, 0, 0, &body);
            continue;
        }
        break (h, body);
    };
    assert_eq!(h.frame_type(), FrameType::Response);
    TcpSaw::Ready {
        statuses: vec![
            proto::ResponseEnvelope::decode(body.as_slice())
                .unwrap()
                .status,
        ],
    }
}

/// Storage's `storage.rpc` acceptor on 127.0.0.1 (an ephemeral port: the plan's port rule is `plan`'s test), its
/// identity from `w`'s product store with the §3.12 leaf, the compat profile declared when `declared`.
fn tcp_acceptor(w: &World, declared: bool) -> (super::tcp::TcpAcceptor, std::net::SocketAddr) {
    let ident = Identity::load_product(&w.storage_tls(&w.content()), at_now, "test").unwrap();
    let cfg = ident.rpc_tls_config().unwrap();
    let path = w.dir.join("rpc.sock");
    let ctx = Arc::new(product_ctx_from(ident, &path));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let a = super::tcp::TcpAcceptor::spawn(listener, ctx, cfg, declared).unwrap();
    (a, addr)
}

fn product_ctx_from(ident: Identity, path: &std::path::Path) -> ProcessCtx {
    ProcessCtx::new(
        ident,
        path,
        topology(),
        None,
        PeerRule::Account { lb: u32::MAX - 1 },
    )
    .unwrap()
}

/// S5.6-3a slice 1a, ALLOW: an admitted lb completes the nvrpc/1 handshake with the real `storage.rpc` acceptor over
/// loopback TCP and `tls.service` mTLS: no chain or key share in the HELLOs, each side's proof over this TLS session's
/// `EXPORTER-nv-stx-peer-binding-v1`, storage's decision bound to its TLS leaf, no bit 19 and no payload transport
/// offered (the declared compat profile); Ready, and a REQUEST of no served service answered `METHOD_UNSUPPORTED`.
/// The bed's `rpc.sock` path is `a_product_lb_completes_hello_against_the_product_acceptor` (PRESERVE).
#[test]
fn an_admitted_lb_completes_hello_over_storage_rpc_mtls() {
    let w = World::new_tls("tcp-ok");
    let (acceptor, addr) = tcp_acceptor(&w, true);
    let lb = w.lb_tls("ok", &w.svc_ca, (LB_NODE, "lb"), super::LB_ROLE, &w.member);
    assert_eq!(
        tcp_session(&w, &lb, addr, None),
        TcpSaw::Ready {
            statuses: vec![nv_stx_rpc::status::RpcStatus::MethodUnsupported.to_wire()]
        }
    );
    drop(acceptor);
    let _ = fs::remove_dir_all(&w.dir);
}

/// S5.6-3a slice 1a, DENY, one input each from the ALLOW above:
/// * the lb's TLS leaf names another node than its decision (a certificate for the wrong node identity): refused at
///   HELLO, `ID_ADMISSION_MISSING`, never Ready;
/// * a leaf of role `agent` or `kms` (not lb or storage, SEAM-12 §3.3 row 0x0020): the TLS handshake refuses it, closed
///   with no nvrpc/1 byte;
/// * a decision signed by a key outside the bundle's admission members (a peer not in the admitted record): refused;
/// * an lb leaf from a CA outside the bundle: TLS refuses it, closed;
/// * a HELLO_FINISH proof made over another connection's exporter (a replayed channel binding): `ID_KEY_POSSESSION_FAILED`.
#[test]
fn storage_rpc_refuses_a_wrong_node_role_member_ca_or_replayed_binding() {
    let w = World::new_tls("tcp-deny");
    let (acceptor, addr) = tcp_acceptor(&w, true);
    let other_node = [0x3C; 16];
    let wrong_node = w.lb_tls(
        "node",
        &w.svc_ca,
        (other_node, "lb"),
        super::LB_ROLE,
        &w.member,
    );
    assert_eq!(
        tcp_session(&w, &wrong_node, addr, None),
        TcpSaw::Refused(nv_stx_errors::id::ID_ADMISSION_MISSING.get())
    );
    for role in ["agent", "kms"] {
        let r = w.lb_tls(role, &w.svc_ca, (LB_NODE, role), super::LB_ROLE, &w.member);
        assert_eq!(tcp_session(&w, &r, addr, None), TcpSaw::Closed, "{role}");
    }
    let stranger = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let not_member = w.lb_tls(
        "member",
        &w.svc_ca,
        (LB_NODE, "lb"),
        super::LB_ROLE,
        &stranger,
    );
    assert!(matches!(
        tcp_session(&w, &not_member, addr, None),
        TcpSaw::Refused(_)
    ));
    let foreign = pki::new_root(TLS_NB, NOW_S + 86_400)
        .unwrap()
        .issue_ca("foreign svc", TLS_NB, NOW_S + 86_400)
        .unwrap();
    let foreign_lb = w.lb_tls(
        "foreign",
        &foreign,
        (LB_NODE, "lb"),
        super::LB_ROLE,
        &w.member,
    );
    assert_eq!(tcp_session(&w, &foreign_lb, addr, None), TcpSaw::Closed);
    // the replay: a binding from a completed TLS session of its own, then used on another connection
    let lb = w.lb_tls(
        "replay",
        &w.svc_ca,
        (LB_NODE, "lb"),
        super::LB_ROLE,
        &w.member,
    );
    let earlier = dial(addr, w.lb_client(&lb, false)).unwrap();
    let replayed = peer_binding::mtls_transport_binding(&*earlier.conn).unwrap();
    drop(earlier);
    assert_eq!(
        tcp_session(&w, &lb, addr, Some(replayed)),
        TcpSaw::Refused(nv_stx_errors::id::ID_KEY_POSSESSION_FAILED.get())
    );
    // PRESERVE: the same lb with its own session's binding is served
    assert!(matches!(
        tcp_session(&w, &lb, addr, None),
        TcpSaw::Ready { .. }
    ));
    drop(acceptor);
    let _ = fs::remove_dir_all(&w.dir);
}

/// S5.6-3a slice 1a, DENY (XO ruling Q1): a storage that has not declared the compat profile refuses every TCP
/// session, before the lb's HELLO is acted on (`RPC_DECLINED_INELIGIBLE`), never a silent inline fallback. PRESERVE:
/// [`an_admitted_lb_completes_hello_over_storage_rpc_mtls`] (declared).
#[test]
fn storage_rpc_without_the_declared_profile_refuses_the_session() {
    let w = World::new_tls("tcp-undeclared");
    let (acceptor, addr) = tcp_acceptor(&w, false);
    let lb = w.lb_tls(
        "undeclared",
        &w.svc_ca,
        (LB_NODE, "lb"),
        super::LB_ROLE,
        &w.member,
    );
    assert_eq!(
        tcp_session(&w, &lb, addr, None),
        TcpSaw::Refused(nv_stx_errors::rpc::RPC_DECLINED_INELIGIBLE.get())
    );
    drop(acceptor);
    let _ = fs::remove_dir_all(&w.dir);
}

/// CT-NET-13 (`storage.rpc` case), DENY: 0-RTT is never accepted. Storage's `tls.service` configuration takes no early
/// data and issues no ticket, and a client that offers early data with a session cache gets no resumption to offer it
/// on: its second connection is a full handshake with early data not accepted. ALLOW: both connections complete.
#[test]
fn ct_net_13_storage_rpc_refuses_0_rtt() {
    let c = World::new_tls("tcp-0rtt-cfg");
    let ident = Identity::load_product(&c.storage_tls(&c.content()), at_now, "test").unwrap();
    let cfg = ident.rpc_tls_config().unwrap();
    assert_eq!(cfg.max_early_data_size, 0);
    assert_eq!(cfg.send_tls13_tickets, 0);
    assert_eq!(cfg.alpn_protocols, vec![b"nvrpc/1".to_vec()]);
    drop(ident);
    let _ = fs::remove_dir_all(&c.dir);
    let w = World::new_tls("tcp-0rtt");
    let (acceptor, addr) = tcp_acceptor(&w, true);
    let lb = w.lb_tls(
        "0rtt",
        &w.svc_ca,
        (LB_NODE, "lb"),
        super::LB_ROLE,
        &w.member,
    );
    let client = w.lb_client(&lb, true);
    let first = dial(addr, Arc::clone(&client)).expect("first handshake");
    drop(first);
    let mut second = dial(addr, client).expect("second handshake");
    assert!(!second.conn.is_early_data_accepted());
    assert_eq!(
        second.conn.handshake_kind(),
        Some(rustls::HandshakeKind::Full)
    );
    let _ = second.flush();
    drop(acceptor);
    let _ = fs::remove_dir_all(&w.dir);
}

/// S5.6-3a slice 1a: `storage.rpc`'s bind plan is SEAM-12 `plan_bind` on row 0x0020. ALLOW: the Control-plane address
/// at 7450, or the override port. DENY: a wildcard address, and a Platform (`tmfifo_net*`) interface.
#[test]
fn the_storage_rpc_plan_binds_the_control_address_only() {
    use crate::config::RpcTcp;
    use nv_stx_net::plane::{IfName, NetProfile};
    let node = NodeId::from_bytes(STORAGE_NODE).unwrap();
    let rpc = |i: &str, a: &str, port| RpcTcp {
        interface: IfName::new(i).unwrap(),
        address: a.parse().unwrap(),
        port,
    };
    let plan = |r: &RpcTcp| super::tcp::plan(r, node, NetProfile::Production);
    assert_eq!(
        plan(&rpc("eth1", "10.0.0.5", None)),
        Ok("10.0.0.5:7450".parse().unwrap())
    );
    assert_eq!(
        plan(&rpc("eth1", "10.0.0.5", Some(17450))),
        Ok("10.0.0.5:17450".parse().unwrap())
    );
    assert!(plan(&rpc("eth1", "0.0.0.0", None)).is_err());
    assert!(plan(&rpc("eth1", "::", None)).is_err());
    assert!(plan(&rpc("tmfifo_net0", "192.168.100.2", None)).is_err());
}

// ---- WP-D3-17 L2b coverage (the XO's cells before the PR): a stale feed alerts and never refuses; revoked and expired
// ---- are refused on every path

/// `ident`'s feed over `[identity.feed]` beside its store `s`, started by the product start's own step
/// (`serve::product_feed`): the world's one feed-sign member as the voter, at a loopback port nothing answers on, so the
/// feed stays never read: stale, the advisory `revocation_feed_stale`.
#[cfg(not(feature = "bed-file-identity"))]
fn l2b_stale_feed(ident: &mut Identity, s: &IdentityStore) -> Arc<super::RunningFeed> {
    use nv_stx_config::readiness::AdvisoryCode;
    let voter = NodeId::from_bytes([0x11; 16]).unwrap().to_text();
    let cfg = crate::config::tests::product_config(
        serde_json::json!({
            "store": store_table(s),
            "feed": crate::config::tests::feed_values(MEMBER_ID, &voter, CLUSTER),
        }),
        serde_json::json!({ "site": "s1", "rack": "r1", "server": "storage-0" }),
    )
    .unwrap();
    crate::serve::product_feed(ident, &cfg, feed_now).unwrap();
    let feed = Arc::clone(ident.feed.as_ref().expect("harness: the watch runs"));
    assert!(feed.client.is_stale(), "harness: never read, stale");
    assert!(
        feed.advisories()
            .contains(&AdvisoryCode::RevocationFeedStale),
        "harness: the stale alert is an advisory"
    );
    feed
}

/// One Unix session on `listener` (at `path`) against the acceptor context `ctx`: storage's half on a thread through
/// [`super::serve_admitted`] (as [`one_session_with`]), the lb's half here as `lb`, one REQUEST once Ready.
#[cfg(not(feature = "bed-file-identity"))]
fn l2b_unix_session(
    w: &World,
    path: &std::path::Path,
    listener: &SeqpacketListener,
    ctx: &Arc<ProcessCtx>,
    lb: &ProductLb,
) -> Saw {
    let stop = Arc::new(AtomicBool::new(false));
    let lb_sock = connect(path).unwrap();
    let server = listener.accept().unwrap();
    let (c, st) = (Arc::clone(ctx), Arc::clone(&stop));
    let t = std::thread::spawn(move || {
        let cred = server.peer_cred().unwrap();
        let pid = u32::try_from(cred.pid).unwrap();
        super::serve_admitted(server, cred, pid, &c, &st);
    });
    let saw = lb_handshake(w, lb, &lb_sock, path, &[proto::Envelope::default()]);
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    drop(lb_sock);
    t.join().unwrap();
    saw
}

/// WP-D3-17 L2b coverage, storage refusing a revoked lb over Unix (`rpc.sock`), end to end through the product
/// acceptor's real HELLO on one identity whose feed is STALE throughout (never read). Storage has no notion of an initial
/// or a re-established session: each is a new HELLO from the lb, so both are one row; a re-formed session (the lb's L2a
/// refresh) is a new HELLO with the lb's refreshed decision (generation 2, same key and leaf).
/// - ALLOW: a new session and a re-formed one are Ready (a REQUEST answered): a stale feed never refuses.
/// - DENY, once the running feed applied an entry revoking the lb's node (still stale): a new (initial or
///   re-established) session and a re-formed one are each refused at HELLO with `ID_ADMISSION_REVOKED`, never Ready.
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn l2b_stale_feed_a_revoked_lb_is_refused_at_every_unix_hello_and_a_valid_one_is_served() {
    use nv_stx_config::readiness::AdvisoryCode;
    let w = World::new("l2b-unix-cells");
    let s = w.storage(&w.content());
    let mut ident = Identity::load_product(&s, at_now, "test").unwrap();
    let feed = l2b_stale_feed(&mut ident, &s);
    let path = w.dir.join("rpc.sock");
    let listener = SeqpacketListener::bind(&path, 0o660).unwrap();
    let ctx = Arc::new(
        ProcessCtx::new(
            ident,
            &path,
            topology(),
            None,
            PeerRule::Account { lb: u32::MAX - 1 },
        )
        .unwrap(),
    );
    let lb = w.product_lb("l2b-unix", &w.svc_ca, super::LB_ROLE);
    let reformed = w.product_lb_refreshed("l2b-unix", &lb, 2);
    let served = Saw::Ready {
        statuses: vec![nv_stx_rpc::status::RpcStatus::MethodUnsupported.to_wire()],
    };
    // ALLOW, stale
    for (phase, who) in [("new", &lb), ("re-formed", &reformed)] {
        assert_eq!(
            l2b_unix_session(&w, &path, &listener, &ctx, who),
            served,
            "ALLOW {phase}"
        );
    }
    // the lb's node revoked by an entry the running feed applied; the feed stays stale
    feed.client.test_enforce(&[revoke_node(LB_NODE)]).unwrap();
    assert!(feed.client.is_stale());
    assert_eq!(feed.advisories(), vec![AdvisoryCode::RevocationFeedStale]);
    // DENY
    let revoked = Saw::Refused(nv_stx_errors::id::ID_ADMISSION_REVOKED.get());
    for (phase, who) in [
        ("new (initial or re-established)", &lb),
        ("re-formed", &reformed),
    ] {
        assert_eq!(
            l2b_unix_session(&w, &path, &listener, &ctx, who),
            revoked,
            "DENY {phase}"
        );
    }
    let _ = fs::remove_dir_all(&w.dir);
}

/// WP-D3-17 L2b coverage, storage refusing a revoked lb over `storage.rpc` (loopback TCP and `tls.service` mTLS, the
/// real TCP acceptor), its identity's feed STALE throughout (never read).
/// - ALLOW: a new session and a re-formed one (the lb's refreshed decision, generation 2) are Ready (a REQUEST
///   answered `METHOD_UNSUPPORTED`): a stale feed never refuses.
/// - DENY, once the running feed applied an entry revoking the lb's node (still stale): a new (initial or
///   re-established) session and a re-formed one are each refused at HELLO with `ID_ADMISSION_REVOKED`, never Ready.
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn l2b_stale_feed_a_revoked_lb_is_refused_at_every_storage_rpc_hello_and_a_valid_one_is_served() {
    use nv_stx_config::readiness::AdvisoryCode;
    let w = World::new_tls("l2b-tcp-cells");
    let s = w.storage_tls(&w.content());
    let mut ident = Identity::load_product(&s, at_now, "test").unwrap();
    let feed = l2b_stale_feed(&mut ident, &s);
    let tls = ident.rpc_tls_config().unwrap();
    let ctx = Arc::new(product_ctx_from(ident, &w.dir.join("rpc.sock")));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = super::tcp::TcpAcceptor::spawn(listener, ctx, tls, true).unwrap();
    let lb = w.lb_tls("l2b", &w.svc_ca, (LB_NODE, "lb"), super::LB_ROLE, &w.member);
    let reformed = w.lb_tls_refreshed(&lb, 2);
    let served = TcpSaw::Ready {
        statuses: vec![nv_stx_rpc::status::RpcStatus::MethodUnsupported.to_wire()],
    };
    // ALLOW, stale
    for (phase, who) in [("new", &lb), ("re-formed", &reformed)] {
        assert_eq!(tcp_session(&w, who, addr, None), served, "ALLOW {phase}");
    }
    // the lb's node revoked by an entry the running feed applied; the feed stays stale
    feed.client.test_enforce(&[revoke_node(LB_NODE)]).unwrap();
    assert!(feed.client.is_stale());
    assert_eq!(feed.advisories(), vec![AdvisoryCode::RevocationFeedStale]);
    // DENY
    let revoked = TcpSaw::Refused(nv_stx_errors::id::ID_ADMISSION_REVOKED.get());
    for (phase, who) in [
        ("new (initial or re-established)", &lb),
        ("re-formed", &reformed),
    ] {
        assert_eq!(tcp_session(&w, who, addr, None), revoked, "DENY {phase}");
    }
    drop(acceptor);
    let _ = fs::remove_dir_all(&w.dir);
}

/// WP-D3-17 L2b coverage: a stale feed never extends an expired decision on storage's side, and storage's own admission
/// (the input of `scc_metadata::ProductHandler::live`, `admitted_now().ok()`) follows the applied entries on it. One
/// product identity started on a short-lived agent-served decision ([`L2_TTL_MS`]), its feed stale throughout.
/// - ALLOW, inside both lifetimes: the lb's decision passes HELLO, the per-Dispatch check passes, and storage's own
///   admission is admitted (so `live()` carries it and the grant can be minted).
/// - DENY, three seconds on: the lb's HELLO is `ID_ADMISSION_EXPIRED`; storage's own admission is `Expired` (`live()`
///   gives no admission); the per-Dispatch check refuses for storage's own expiry (`ExecExpired::Own`); once storage's
///   own decision is refreshed, the lb's expired decision alone refuses the Dispatch and the META/`BindRelayPool` check
///   (`ExecExpired::Peer`), while storage's own refreshed admission is admitted again (ALLOW).
/// - DENY: an entry revoking storage's own node, applied on the stale feed, refuses its own admission (`Revoked`).
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn l2b_stale_feed_never_extends_an_expired_decision_and_the_own_admission_follows_its_entries() {
    use super::{ExecAdmission, ExecExpired, RevocationCheck};
    use crate::own_admission::NotAdmitted;
    use nv_stx_config::readiness::AdvisoryCode;
    let w = World::new("l2b-stale-expired");
    let s = w.storage(&w.content());
    let last = served_for(&w, &s, &w.member, |d| {
        d.common.not_after_ms = NOW_MS + L2_TTL_MS;
    });
    let (mut ident, _) = Identity::load_product_from(&s, at_now, "test", Some(&last)).unwrap();
    let feed = l2b_stale_feed(&mut ident, &s);
    // the own decision lives L2_TTL_MS, not above the 120 s threshold: the lifetime check's advisory beside the stale one
    assert_eq!(
        feed.advisories(),
        vec![
            AdvisoryCode::RevocationFeedStale,
            AdvisoryCode::RevocationFeedStalenessNotBelowAdmissionLifetime
        ]
    );
    // the lb: a leaf for a day, a decision for L2_TTL_MS
    let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let leaf = w
        .svc_ca
        .issue_leaf(
            key.public_key().as_ref(),
            "lb",
            Some(&uri(LB_NODE, "lb")),
            NOW_S - 300,
            NOW_S + 86_400,
        )
        .unwrap();
    let mut d = w.decision(
        super::LB_ROLE,
        leaf_spki_sha256(&leaf).unwrap(),
        LB_NODE,
        DecisionMode::Production,
    );
    d.common.not_after_ms = NOW_MS + L2_TTL_MS;
    let peer = w.sign(&w.member, &d);
    let chain = vec![leaf];
    let (_, v) = verify_lb_credentials(&ident, &chain, &peer).expect("ALLOW: admitted, stale feed");
    let held = Arc::clone(&ident.held);
    let admitted = |clock: super::Clock| ExecAdmission {
        own: Arc::clone(&held),
        clock,
        peer_not_after_ms: v.decision.common.not_after_ms,
        peer_revocation: Some((
            Arc::clone(&feed),
            Arc::new(RevocationCheck::new(v.decision.clone())),
        )),
    };
    // ALLOW
    assert_eq!(admitted(at_now).check(), Ok(()));
    assert!(ident.own_admission().admitted_now().is_ok());
    // DENY: expired, the feed still stale
    ident.clock = three_s_on;
    assert_eq!(
        id_code(verify_lb_credentials(&ident, &chain, &peer)),
        code(IdCode::AdmissionExpired)
    );
    assert_eq!(
        ident.own_admission().admitted_now(),
        Err(NotAdmitted::Expired)
    );
    assert_eq!(admitted(three_s_on).check(), Err(ExecExpired::Own));
    let fresh = served_for(&w, &s, &w.member, |d| d.common.generation = 3);
    assert_eq!(ident.accept_served(&fresh), Ok(3));
    assert_eq!(admitted(three_s_on).check(), Err(ExecExpired::Peer));
    assert_eq!(admitted(three_s_on).check_peer(), Err(ExecExpired::Peer));
    // ALLOW: storage's own refreshed admission on the stale feed
    assert!(ident.own_admission().admitted_now().is_ok());
    // DENY: storage's own node revoked by an applied entry, the feed still stale
    feed.client
        .test_enforce(&[revoke_node(STORAGE_NODE)])
        .unwrap();
    assert_eq!(
        ident.own_admission().admitted_now(),
        Err(NotAdmitted::Revoked)
    );
    assert!(feed.client.is_stale());
    // the refreshed own decision lives 10 min: the lifetime advisory cleared, the stale one stays
    assert_eq!(feed.advisories(), vec![AdvisoryCode::RevocationFeedStale]);
    let _ = fs::remove_dir_all(&w.dir);
}

/// q122 at the SCC session (XO, 14 Nov 2026): `internal.auz.session_resolve`'s live view
/// (`scc_metadata::session_live`, the whole of `ProductHandler::live`) over storage's shared own admission, its feed
/// stale (never read) throughout.
/// - ALLOW: the view carries storage's admission, and the same shared feed carries the `revocation_feed_stale` alert:
///   a stale feed alerts and never refuses.
/// - DENY: an entry revoking storage's own node, applied on the still-stale feed, leaves the view with no admission
///   (the kernel refuses the grant), the alert still raised.
#[cfg(all(
    not(feature = "bed-file-identity"),
    feature = "provider-cp-019",
    feature = "data-path"
))]
#[test]
fn q122_stale_feed_the_scc_session_live_view_keeps_the_admission_and_the_feed_alerts() {
    use nv_stx_config::readiness::AdvisoryCode;
    use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};
    let w = World::new("q122-scc-live");
    let s = w.storage(&w.content());
    let mut ident = Identity::load_product(&s, at_now, "test").unwrap();
    let feed = l2b_stale_feed(&mut ident, &s);
    let own = ident.own_admission();
    let admitted = own
        .admitted_now()
        .expect("harness: storage's own decision is current");
    let issuer = ServiceInstanceRef {
        node: NodeId::from_bytes(STORAGE_NODE).unwrap(),
        role: ServiceRole::Storage,
    };
    let local = nv_stx_kernel::authority::LocalService {
        issuer,
        admission: admitted,
    };
    // ALLOW: admitted on the stale feed, and the shared feed alerts
    let live = crate::scc_metadata::session_live(&own, local);
    assert_eq!(live.admission, Some(admitted));
    assert!(feed.client.is_stale());
    assert!(
        feed.advisories()
            .contains(&AdvisoryCode::RevocationFeedStale)
    );
    // DENY: storage's own node revoked by an applied entry, the feed still stale and still alerting
    feed.client
        .test_enforce(&[revoke_node(STORAGE_NODE)])
        .unwrap();
    assert_eq!(
        crate::scc_metadata::session_live(&own, local).admission,
        None
    );
    assert!(feed.client.is_stale());
    assert!(
        feed.advisories()
            .contains(&AdvisoryCode::RevocationFeedStale)
    );
    let _ = fs::remove_dir_all(&w.dir);
}

// ---- SEAM-13 CT-ID-12, storage's half (S5.4 P7): a revocation applied mid-session closes the live lb session --------

/// One live Unix session for CT-ID-12: storage's product acceptor (its identity's feed STALE, never read, so only the
/// entries a test applies count) with [`Ct12Exec`], on a thread through [`super::serve_admitted`] (storage's real Ready
/// loop); the lb's half here, Ready after one Dispatch that the exec server answered OK.
#[cfg(all(feature = "data-path", not(feature = "bed-file-identity")))]
struct Ct12Live {
    w: World,
    lb_sock: SeqpacketSocket,
    storage: std::thread::JoinHandle<()>,
    stop: Arc<AtomicBool>,
    feed: Arc<super::RunningFeed>,
    seen: Arc<ExecSeen>,
    /// Set by [`Ct12Exec`] once a later Dispatch waits on the lb, and once that wait ended with the session.
    waiting: Arc<AtomicBool>,
    cut: Arc<AtomicBool>,
    /// With [`Ct12Exec::local`]: set by the test to let the held Dispatch answer.
    release: Arc<AtomicBool>,
}

/// CT-ID-12's exec server: every Dispatch is counted and answered OK; with `wait`, every Dispatch after the first one
/// first waits on the lb for one of its stream's events (`StreamIo::recv_event`, the wait a PUT takes for its windows),
/// noting that it waits and whether the wait ended with the session instead. With `local`, every Dispatch after the first
/// one instead works locally, never reading from the lb (a long CompleteMultipartUpload), until `release` is set.
#[cfg(all(feature = "data-path", not(feature = "bed-file-identity")))]
#[derive(Clone)]
struct Ct12Exec {
    seen: Arc<ExecSeen>,
    wait: bool,
    local: bool,
    waiting: Arc<AtomicBool>,
    cut: Arc<AtomicBool>,
    release: Arc<AtomicBool>,
}

#[cfg(all(feature = "data-path", not(feature = "bed-file-identity")))]
impl super::ExecServe for Ct12Exec {
    fn open(
        self: Arc<Self>,
        _lb: super::LbExecPeer,
        _cap_key: nv_stx_auth::capability::SessionCapKey,
        _permit_key: nv_stx_rpc::permit::PermitKey,
        _instance: ([u8; 16], u64),
        _own: Option<(nv_stx_kernel::authority::LocalService, [u8; 16])>,
    ) -> Option<Box<dyn super::ExecConn>> {
        Some(Box::new((*self).clone()))
    }
}

#[cfg(all(feature = "data-path", not(feature = "bed-file-identity")))]
impl super::ExecConn for Ct12Exec {
    fn reserve(
        &mut self,
        _env: &proto::Envelope,
        _r: &nv_stx_rpc::proto::exec::ReserveCredits,
    ) -> proto::ResponseEnvelope {
        panic!("no ReserveCredits is sent");
    }

    fn dispatch(
        &mut self,
        _env: &proto::Envelope,
        _d: &nv_stx_rpc::proto::exec::Dispatch,
        _kind: nv_stx_rpc::exec::TargetKind,
        io: &mut dyn crate::exec::route_put::StreamIo,
    ) -> proto::ResponseEnvelope {
        use std::sync::atomic::Ordering::SeqCst;
        let later = self.seen.dispatched.fetch_add(1, SeqCst) > 0;
        if later && self.wait {
            self.waiting.store(true, SeqCst);
            if io.recv_event().is_err() {
                self.cut.store(true, SeqCst);
            }
        }
        if later && self.local {
            self.waiting.store(true, SeqCst);
            // bounded: a test that never releases fails on its own wait, never hangs here
            let until = std::time::Instant::now() + Duration::from_secs(10);
            while !self.release.load(SeqCst) && std::time::Instant::now() < until {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        proto::ResponseEnvelope {
            status: nv_stx_rpc::status::RpcStatus::Ok.to_wire(),
            error: None,
            required: None,
            body: None,
        }
    }
}

/// The Dispatch each CT-ID-12 request sends (the exec server answers it OK).
#[cfg(all(feature = "data-path", not(feature = "bed-file-identity")))]
fn ct_id_12_dispatch() -> proto::Envelope {
    crate::exec::tests::get(0x02, "token-get-a", 7)
}

#[cfg(all(feature = "data-path", not(feature = "bed-file-identity")))]
fn ct_id_12_live(tag: &str, wait: bool) -> Ct12Live {
    ct_id_12_live_with(tag, wait, false)
}

#[cfg(all(feature = "data-path", not(feature = "bed-file-identity")))]
fn ct_id_12_live_with(tag: &str, wait: bool, local: bool) -> Ct12Live {
    let w = World::new(tag);
    let s = w.storage(&w.content());
    let mut ident = Identity::load_product(&s, at_now, "test").unwrap();
    let feed = l2b_stale_feed(&mut ident, &s);
    let path = w.dir.join("rpc.sock");
    let listener = SeqpacketListener::bind(&path, 0o660).unwrap();
    let seen = Arc::new(ExecSeen::default());
    let instance = nv_stx_types::topology::InstanceRef {
        id: nv_stx_types::id::InstanceId::from_bytes([0x49; 16]).unwrap(),
        generation: nv_stx_types::generation::InstanceGeneration::new(3).unwrap(),
    };
    let exec = Ct12Exec {
        seen: Arc::clone(&seen),
        wait,
        local,
        waiting: Arc::new(AtomicBool::new(false)),
        cut: Arc::new(AtomicBool::new(false)),
        release: Arc::new(AtomicBool::new(false)),
    };
    let (waiting, cut, release) = (
        Arc::clone(&exec.waiting),
        Arc::clone(&exec.cut),
        Arc::clone(&exec.release),
    );
    let ctx = Arc::new(
        crate::serve::product_process_ctx(
            ident,
            &path,
            topology(),
            None,
            u32::MAX - 1,
            Some((Arc::new(exec) as Arc<dyn super::ExecServe>, instance)),
        )
        .unwrap(),
    );
    let stop = Arc::new(AtomicBool::new(false));
    let lb_sock = connect(&path).unwrap();
    let server = listener.accept().unwrap();
    let (c, st) = (Arc::clone(&ctx), Arc::clone(&stop));
    let storage = std::thread::spawn(move || {
        let cred = server.peer_cred().unwrap();
        let pid = u32::try_from(cred.pid).unwrap();
        super::serve_admitted(server, cred, pid, &c, &st);
    });
    let lb = w.product_lb(tag, &w.svc_ca, super::LB_ROLE);
    // the live session: Ready, its first Dispatch (stream 1) served
    assert_eq!(
        lb_handshake(&w, &lb, &lb_sock, &path, &[ct_id_12_dispatch()]),
        Saw::Ready {
            statuses: vec![nv_stx_rpc::status::RpcStatus::Ok.to_wire()]
        },
        "harness: a live session"
    );
    assert_eq!(seen.dispatched.load(std::sync::atomic::Ordering::SeqCst), 1);
    Ct12Live {
        w,
        lb_sock,
        storage,
        stop,
        feed,
        seen,
        waiting,
        cut,
        release,
    }
}

/// The next frame storage sends the lb (its liveness PINGs answered and skipped); `None` once storage closed, or when
/// none but PINGs came for about 10 s.
#[cfg(all(feature = "data-path", not(feature = "bed-file-identity")))]
fn ct_id_12_next(sock: &SeqpacketSocket) -> Option<(FrameHeader, Vec<u8>)> {
    // an overall bound: a live session that never closes (its PINGs answered) fails the wait instead of hanging it
    let until = std::time::Instant::now() + Duration::from_secs(10);
    while std::time::Instant::now() < until {
        let (h, body) = recv(sock)?;
        if h.frame_type() == FrameType::Ping {
            send(sock, FrameType::Pong, 0, 0, &body);
            continue;
        }
        return Some((h, body));
    }
    None
}

/// Whether storage's session thread ends on its own within `d` (no stop signalled).
#[cfg(all(feature = "data-path", not(feature = "bed-file-identity")))]
fn ct_id_12_ended_within(t: &std::thread::JoinHandle<()>, d: Duration) -> bool {
    let until = std::time::Instant::now() + d;
    while std::time::Instant::now() < until {
        if t.is_finished() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    t.is_finished()
}

/// SEAM-13 CT-ID-12 (storage's half; INV-ID-10, INV-ID-11), DENY: a live, established lb session whose lb decision is
/// revoked by a feed entry applied mid-session (the lb's node, the feed still stale) is closed by storage within the
/// budget `watch::WATCH_TICK`, with no request of the lb to trigger it: GOAWAY `REVOKED` (4) naming stream 1 as the last
/// accepted, then SESSION_ERROR `FAILED` `ID_ADMISSION_REVOKED`, then EOF, and storage's session thread ends on its own.
/// The lb's next request on it is refused: it reaches no exec server (only the first Dispatch was ever served) and is
/// never answered. The pair: `ct_id_12_storage_keeps_a_live_session_the_entry_does_not_cover`.
#[cfg(all(feature = "data-path", not(feature = "bed-file-identity")))]
#[test]
fn ct_id_12_storage_closes_a_live_session_whose_lb_decision_is_revoked() {
    use nv_stx_identity::revocation::watch::WATCH_TICK;
    let live = ct_id_12_live("ct-id-12-deny", false);
    let applied = std::time::Instant::now();
    live.feed
        .client
        .test_enforce(&[revoke_node(LB_NODE)])
        .unwrap();
    // the close, unprompted: GOAWAY REVOKED, then the SESSION_ERROR a revoked lb gets
    let (h, body) = ct_id_12_next(&live.lb_sock).expect("DENY: a GOAWAY");
    assert_eq!(h.frame_type(), FrameType::GoAway, "DENY: GOAWAY first");
    let g = proto::GoAway::decode(body.as_slice()).unwrap();
    assert_eq!(g.reason, 4, "DENY: SEAM-08 GOAWAY reason 4 REVOKED");
    assert_eq!(
        g.last_accepted_stream, 1,
        "DENY: stream 1 was the last accepted"
    );
    let (h, body) = ct_id_12_next(&live.lb_sock).expect("DENY: a SESSION_ERROR");
    let took = applied.elapsed();
    assert_eq!(h.frame_type(), FrameType::SessionError);
    let e = proto::SessionError::decode(body.as_slice()).unwrap();
    assert_eq!(e.status, nv_stx_rpc::status::RpcStatus::Failed.to_wire());
    assert_eq!(
        e.error.map_or(0, |s| s.code),
        nv_stx_errors::id::ID_ADMISSION_REVOKED.get(),
        "DENY: the revoked code"
    );
    assert!(
        took <= WATCH_TICK,
        "DENY: closed within the budget ({took:?} > {WATCH_TICK:?})"
    );
    assert!(
        ct_id_12_next(&live.lb_sock).is_none(),
        "DENY: EOF after the SESSION_ERROR"
    );
    assert!(
        ct_id_12_ended_within(&live.storage, Duration::from_secs(5)),
        "DENY: storage's session ended on its own"
    );
    // the next request on the closed session is refused: never served, never answered
    let bytes = ct_id_12_dispatch().encode_to_vec();
    let h = FrameHeader::new(
        FrameType::Request,
        END_STREAM,
        3,
        u32::try_from(bytes.len()).unwrap(),
        DecodeLimits::PRE_HELLO,
    )
    .unwrap();
    let _ = live.lb_sock.send(&[&h.encode()[..], &bytes[..]].concat());
    assert!(
        ct_id_12_next(&live.lb_sock).is_none(),
        "DENY: no answer to a request after the close"
    );
    assert_eq!(
        live.seen
            .dispatched
            .load(std::sync::atomic::Ordering::SeqCst),
        1,
        "DENY: nothing after the revocation reached the exec server"
    );
    live.storage.join().unwrap();
    let _ = fs::remove_dir_all(&live.w.dir);
}

/// SEAM-13 CT-ID-12 (storage's half), DENY with a Dispatch in flight: the lb's second Dispatch (stream 3) is accepted
/// and waits on the lb for its stream's next event (as a PUT waits for its windows) when an entry revoking the lb's node
/// is applied. Storage cuts it with the session within the budget `watch::WATCH_TICK`: GOAWAY `REVOKED` (4) naming
/// stream 3 as the last accepted, SESSION_ERROR `FAILED` `ID_ADMISSION_REVOKED`, then EOF: the Dispatch's wait ends
/// with the session, and its RESPONSE is never sent (a closed session answers nothing more). The ALLOW pair is
/// `ct_id_12_storage_keeps_a_live_session_the_entry_does_not_cover` (the same Dispatch answered OK).
#[cfg(all(feature = "data-path", not(feature = "bed-file-identity")))]
#[test]
fn ct_id_12_storage_cuts_a_dispatch_in_flight_when_its_lb_is_revoked() {
    use nv_stx_identity::revocation::watch::WATCH_TICK;
    use std::sync::atomic::Ordering::SeqCst;
    let live = ct_id_12_live("ct-id-12-cut", true);
    send(
        &live.lb_sock,
        FrameType::Request,
        END_STREAM,
        3,
        &ct_id_12_dispatch().encode_to_vec(),
    );
    let until = std::time::Instant::now() + Duration::from_secs(5);
    while !live.waiting.load(SeqCst) && std::time::Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        live.waiting.load(SeqCst),
        "harness: the Dispatch waits on the lb"
    );
    let applied = std::time::Instant::now();
    live.feed
        .client
        .test_enforce(&[revoke_node(LB_NODE)])
        .unwrap();
    let (h, body) = ct_id_12_next(&live.lb_sock).expect("DENY: a GOAWAY");
    assert_eq!(h.frame_type(), FrameType::GoAway, "DENY: GOAWAY first");
    let g = proto::GoAway::decode(body.as_slice()).unwrap();
    assert_eq!(g.reason, 4, "DENY: SEAM-08 GOAWAY reason 4 REVOKED");
    assert_eq!(
        g.last_accepted_stream, 3,
        "DENY: the Dispatch's stream was accepted"
    );
    let (h, body) = ct_id_12_next(&live.lb_sock).expect("DENY: a SESSION_ERROR");
    let took = applied.elapsed();
    assert_eq!(
        h.frame_type(),
        FrameType::SessionError,
        "DENY: never the RESPONSE"
    );
    let e = proto::SessionError::decode(body.as_slice()).unwrap();
    assert_eq!(e.status, nv_stx_rpc::status::RpcStatus::Failed.to_wire());
    assert_eq!(
        e.error.map_or(0, |s| s.code),
        nv_stx_errors::id::ID_ADMISSION_REVOKED.get(),
        "DENY: the revoked code"
    );
    assert!(
        took <= WATCH_TICK,
        "DENY: closed within the budget ({took:?} > {WATCH_TICK:?})"
    );
    assert!(
        ct_id_12_next(&live.lb_sock).is_none(),
        "DENY: no RESPONSE for the cut Dispatch, EOF"
    );
    assert!(
        ct_id_12_ended_within(&live.storage, Duration::from_secs(5)),
        "DENY: storage's session ended on its own"
    );
    assert!(
        live.cut.load(SeqCst),
        "DENY: the Dispatch's wait ended with the session"
    );
    live.storage.join().unwrap();
    let _ = fs::remove_dir_all(&live.w.dir);
}

/// Reads the revocation close CT-ID-12 expects on `sock`: GOAWAY `REVOKED` (4) naming `last` as the last accepted
/// stream, SESSION_ERROR `FAILED` `ID_ADMISSION_REVOKED` (never a RESPONSE), then EOF.
#[cfg(all(feature = "data-path", not(feature = "bed-file-identity")))]
fn ct_id_12_expect_close(sock: &SeqpacketSocket, last: u64, what: &str) {
    let (h, body) = ct_id_12_next(sock).unwrap_or_else(|| panic!("{what}: a GOAWAY"));
    assert_eq!(h.frame_type(), FrameType::GoAway, "{what}: GOAWAY first");
    let g = proto::GoAway::decode(body.as_slice()).unwrap();
    assert_eq!(g.reason, 4, "{what}: SEAM-08 GOAWAY reason 4 REVOKED");
    assert_eq!(g.last_accepted_stream, last, "{what}: the last accepted");
    let (h, body) = ct_id_12_next(sock).unwrap_or_else(|| panic!("{what}: a SESSION_ERROR"));
    assert_eq!(
        h.frame_type(),
        FrameType::SessionError,
        "{what}: never the RESPONSE"
    );
    let e = proto::SessionError::decode(body.as_slice()).unwrap();
    assert_eq!(e.status, nv_stx_rpc::status::RpcStatus::Failed.to_wire());
    assert_eq!(
        e.error.map_or(0, |s| s.code),
        nv_stx_errors::id::ID_ADMISSION_REVOKED.get(),
        "{what}: the revoked code"
    );
    assert!(ct_id_12_next(sock).is_none(), "{what}: EOF");
}

/// SEAM-13 CT-ID-12 (storage's half; INV-ID-11, review MED 2), DENY: an entry revoking storage's OWN node, applied by
/// storage's feed mid-session, closes the live lb session within the budget `watch::WATCH_TICK` with no request of the
/// lb to trigger it (storage fences itself; the lb's feed never applied the entry), and nothing more reaches the exec
/// server. The ALLOW pair is `ct_id_12_storage_keeps_a_live_session_the_entry_does_not_cover` (another node's entry).
#[cfg(all(feature = "data-path", not(feature = "bed-file-identity")))]
#[test]
fn ct_id_12_storage_closes_its_live_sessions_when_its_own_decision_is_revoked() {
    use nv_stx_identity::revocation::watch::WATCH_TICK;
    let live = ct_id_12_live("ct-id-12-own", false);
    let applied = std::time::Instant::now();
    live.feed
        .client
        .test_enforce(&[revoke_node(STORAGE_NODE)])
        .unwrap();
    ct_id_12_expect_close(&live.lb_sock, 1, "DENY own");
    // measured after the EOF too (the helper reads it), which follows the SESSION_ERROR at once
    let took = applied.elapsed();
    assert!(
        took <= WATCH_TICK,
        "DENY own: closed within the budget ({took:?} > {WATCH_TICK:?})"
    );
    assert!(
        ct_id_12_ended_within(&live.storage, Duration::from_secs(5)),
        "DENY own: storage's session ended on its own"
    );
    assert_eq!(
        live.seen
            .dispatched
            .load(std::sync::atomic::Ordering::SeqCst),
        1,
        "DENY own: nothing after the revocation reached the exec server"
    );
    live.storage.join().unwrap();
    let _ = fs::remove_dir_all(&live.w.dir);
}

/// SEAM-13 CT-ID-12 (storage's half; review MED 1), DENY with a Dispatch that never waits on the lb: the lb's second
/// Dispatch (stream 3) works locally (a long CompleteMultipartUpload) when an entry revoking the lb's node is applied;
/// once its work ends, its OK answer is never sent: the session closes at the answer instead (GOAWAY `REVOKED` naming
/// stream 3, SESSION_ERROR `ID_ADMISSION_REVOKED`, EOF). The ALLOW pair is
/// `ct_id_12_storage_keeps_a_live_session_the_entry_does_not_cover` (the same Dispatch answered OK).
#[cfg(all(feature = "data-path", not(feature = "bed-file-identity")))]
#[test]
fn ct_id_12_storage_never_answers_a_local_dispatch_after_its_lb_is_revoked() {
    use std::sync::atomic::Ordering::SeqCst;
    let live = ct_id_12_live_with("ct-id-12-local", false, true);
    send(
        &live.lb_sock,
        FrameType::Request,
        END_STREAM,
        3,
        &ct_id_12_dispatch().encode_to_vec(),
    );
    let until = std::time::Instant::now() + Duration::from_secs(5);
    while !live.waiting.load(SeqCst) && std::time::Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        live.waiting.load(SeqCst),
        "harness: the Dispatch works locally"
    );
    live.feed
        .client
        .test_enforce(&[revoke_node(LB_NODE)])
        .unwrap();
    live.release.store(true, SeqCst);
    ct_id_12_expect_close(&live.lb_sock, 3, "DENY local");
    assert!(
        ct_id_12_ended_within(&live.storage, Duration::from_secs(5)),
        "DENY local: storage's session ended on its own"
    );
    assert_eq!(live.seen.dispatched.load(SeqCst), 2);
    live.storage.join().unwrap();
    let _ = fs::remove_dir_all(&live.w.dir);
}

/// SEAM-13 CT-ID-12 (storage's half), ALLOW, one input departing from the DENY (the entry's subject): an entry revoking
/// another node, applied mid-session, leaves the live session open past the budget (no GOAWAY, no SESSION_ERROR, the
/// thread still serving), and the lb's next request on it succeeds: the Dispatch reaches the exec server and is
/// answered OK.
#[cfg(all(feature = "data-path", not(feature = "bed-file-identity")))]
#[test]
fn ct_id_12_storage_keeps_a_live_session_the_entry_does_not_cover() {
    use nv_stx_identity::revocation::watch::WATCH_TICK;
    let live = ct_id_12_live("ct-id-12-allow", false);
    live.feed
        .client
        .test_enforce(&[revoke_node([0x77; 16])])
        .unwrap();
    std::thread::sleep(WATCH_TICK + Duration::from_millis(300));
    assert!(
        !live.storage.is_finished(),
        "ALLOW: the session is still live past the budget"
    );
    send(
        &live.lb_sock,
        FrameType::Request,
        END_STREAM,
        3,
        &ct_id_12_dispatch().encode_to_vec(),
    );
    let (h, body) = ct_id_12_next(&live.lb_sock).expect("ALLOW: an answer");
    assert_eq!(
        h.frame_type(),
        FrameType::Response,
        "ALLOW: answered, never closed"
    );
    assert_eq!(h.stream_id(), 3);
    assert_eq!(
        proto::ResponseEnvelope::decode(body.as_slice())
            .unwrap()
            .status,
        nv_stx_rpc::status::RpcStatus::Ok.to_wire(),
        "ALLOW: the next request succeeds"
    );
    assert_eq!(
        live.seen
            .dispatched
            .load(std::sync::atomic::Ordering::SeqCst),
        2,
        "ALLOW: it reached the exec server"
    );
    live.stop.store(true, std::sync::atomic::Ordering::Relaxed);
    drop(live.lb_sock);
    live.storage.join().unwrap();
    let _ = fs::remove_dir_all(&live.w.dir);
}

// ---- S4.18 F1: storage's backup development switch reads its current own decision ---------------------------------

/// The `dev-*` trust domain [`F1Identity`]'s served decisions name.
const F1_DEV_TD: &str = "dev-0123456789abcdef";

/// S4.18 F1 (nv-stx3's SEAM-19 ruling, 21 November 2026; borrowed by the backup-policy and repository-read tests): a
/// product identity started on its provisioned production decision (generation 1, not agent-served), then held to a
/// `dev-*` domain's trust so that a development decision verifies, and the agent's next served decisions through the
/// real refresh path ([`Identity::accept_served`], which swaps the decision every reader shares).
pub(crate) struct F1Identity {
    pub(crate) ident: Identity,
    w: World,
    s: IdentityStore,
}

impl F1Identity {
    pub(crate) fn new(tag: &str) -> Self {
        let w = World::new(&format!("s418-f1-{tag}"));
        let s = w.storage(&w.content());
        let mut ident = Identity::load_product(&s, at_now, "test").unwrap();
        ident.peers.trust_domain = F1_DEV_TD.to_owned();
        ident.peers.require_production = false;
        assert!(
            !ident.held.current().served,
            "harness: the provisioned file at start"
        );
        Self { ident, w, s }
    }

    /// The agent serves storage a development decision at `generation` and `epoch`, through the real refresh path; gives
    /// what it answers.
    pub(crate) fn serve_development(
        &self,
        epoch: u64,
        generation: u64,
    ) -> Result<u64, &'static str> {
        let bytes = served_for(&self.w, &self.s, &self.w.member, |d| {
            d.common.trust_domain = F1_DEV_TD.to_owned();
            d.common.generation = generation;
            d.common.mode = DecisionMode::Development;
            d.service.as_mut().unwrap().development_epoch = epoch;
        });
        self.ident.accept_served(&bytes)
    }

    /// A refresh into production at `generation`: an agent-served production decision becomes the current one. The
    /// decision codec refuses to sign a production decision in a `dev-*` domain ("production mode in a dev trust
    /// domain"), so no such bytes verify here; this is the swap [`Identity::accept_served`] makes once its check passed,
    /// over the current decision with its mode set to production. Gives `generation`.
    pub(crate) fn refresh_into_production(&self, generation: u64) -> u64 {
        let mut d = (*self.ident.held.current()).clone();
        d.decision_mode = DecisionMode::Production;
        d.generation = generation;
        d.served = true;
        self.ident.held.swap(d);
        generation
    }

    /// The decision of [`Self::ident`] with its clock, as `scc_metadata::backup_policy::backup_development` takes them.
    pub(crate) fn decision(&self) -> Option<(std::sync::Arc<super::HeldDecision>, super::Clock)> {
        Some((std::sync::Arc::clone(&self.ident.held), self.ident.clock))
    }

    /// A clock two days on: every decision here has expired (they last at most one day).
    pub(crate) fn expired_clock() -> super::Clock {
        two_days_on
    }

    /// A clock that reads 0 (no trusted time).
    pub(crate) fn zero_clock() -> super::Clock {
        || (0, UnixTime::since_unix_epoch(core::time::Duration::ZERO))
    }

    /// A provisioned (never agent-served) development decision at epoch 1, as a `dev-*` start may load from its file.
    pub(crate) fn provisioned_development() -> std::sync::Arc<super::HeldDecision> {
        std::sync::Arc::new(super::HeldDecision::new(super::OwnDecision {
            bytes: Vec::new(),
            admission_id: [0xA1; 16],
            generation: 1,
            node_id: STORAGE_NODE,
            device_admission: [0xD1; 16],
            service_key_spki_sha256: [0; 32],
            decision_mode: DecisionMode::Development,
            development_epoch: 1,
            issued_at_ms: NOW_MS - 1_000,
            not_after_ms: NOW_MS + 600_000,
            served: false,
            revocation: super::OwnRevocation(None),
        }))
    }
}

impl Drop for F1Identity {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.w.dir);
    }
}

/// S4.18 F1, the decision's half: [`super::OwnDecision::backup_development`] holds only for an agent-served,
/// unexpired development decision at an epoch above 0. DENY: the provisioned production decision at start, a
/// provisioned development one, a served production one, a served development one at epoch 0, and (R10a part B) the
/// served development one read at or past its `not_after`, or on a 0 clock. ALLOW: a served development one at epoch 1
/// before its `not_after`. FLIP: a later refresh into production, or to a development decision at epoch 0, turns it off
/// on the same shared decision.
#[test]
fn s418_f1_only_a_served_development_decision_at_a_live_epoch_is_backup_development() {
    let f1 = F1Identity::new("predicate");
    let held = std::sync::Arc::clone(f1.ident.held());
    let on = || held.current().backup_development(NOW_MS);
    assert!(!on(), "provisioned production");
    assert!(
        !F1Identity::provisioned_development()
            .current()
            .backup_development(NOW_MS),
        "provisioned development"
    );
    assert_eq!(f1.refresh_into_production(2), 2);
    assert!(!on(), "served production");
    assert_eq!(f1.serve_development(0, 3), Ok(3));
    assert!(!on(), "served development, epoch 0");
    // ALLOW
    assert_eq!(f1.serve_development(1, 4), Ok(4));
    assert!(held.current().served && on());
    // DENY (R10a B): the same decision once expired (`served_for`: valid until NOW_MS + 600 s), and with no time
    let not_after = NOW_MS + 600_000;
    assert!(held.current().backup_development(not_after - 1));
    assert!(
        !held.current().backup_development(not_after),
        "at not_after"
    );
    assert!(!held.current().backup_development(not_after + 1), "expired");
    assert!(!held.current().backup_development(0), "no time");
    // FLIP: into production, and (the verified path) into a development decision at epoch 0
    assert_eq!(f1.refresh_into_production(5), 5);
    assert!(!on(), "refreshed into production");
    assert_eq!(f1.serve_development(1, 6), Ok(6));
    assert!(on());
    assert_eq!(f1.serve_development(0, 7), Ok(7));
    assert!(!on(), "refreshed to epoch 0");
}
