//! The product catalog door (S1.23 P6), both halves. A run-scoped cluster PKI (rcgen): a self-signed P-384 root, a
//! P-256 `svc` CA and a P-256 verifier member, a trust bundle signed by the root with SEAM-13's `sign_trust_bundle` and
//! verified under the root's pin, and catalogs signed with `trust::sign_catalog`. Every DENY departs from the ALLOW by
//! one input.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use super::*;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair};
use nv_stx_identity::trust::{
    BundleMember, Capability, Plane, TrustBundleContent, cert_spki_sha256, sign_catalog,
    sign_trust_bundle, verify_trust_bundle,
};
use nv_stx_types::id::{ClusterId, NamespaceId, NamespaceProfileId, TenantId};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType, IsCa, KeyPair,
    KeyUsagePurpose,
};

const CLUSTER: [u8; 16] = [0x31; 16];

/// A cluster root and the trust bundle a node verified under its pin.
struct Cluster {
    root_der: Vec<u8>,
    root_key: EcdsaKeyPair,
    pin: [u8; 32],
    bundle: VerifiedTrustBundle,
    bundle_bytes: Vec<u8>,
}

impl Cluster {
    fn sign_catalog(&self, generation: u64, document: &[u8]) -> Vec<u8> {
        sign_catalog(generation, document, &self.root_der, |tbs| {
            self.root_key
                .sign(&SystemRandom::new(), tbs)
                .ok()
                .map(|s| s.as_ref().to_vec())
        })
        .unwrap()
    }
}

/// A self-signed certificate (DER) named `cn` over a fresh key of `alg`, a CA when `ca`, and the key's PKCS#8 DER.
fn cert(cn: &str, alg: &'static rcgen::SignatureAlgorithm, ca: bool) -> (Vec<u8>, Vec<u8>) {
    let key = KeyPair::generate_for(alg).unwrap();
    let pkcs8 = key.serialize_der();
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    p.distinguished_name = dn;
    if ca {
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    }
    let issuer = CertifiedIssuer::self_signed(p, key).unwrap();
    (issuer.der().to_vec(), pkcs8)
}

fn cluster(td: &str) -> Cluster {
    let (root_der, root_pkcs8) = cert(
        "nv-stx cluster identity root",
        &rcgen::PKCS_ECDSA_P384_SHA384,
        true,
    );
    let (svc_ca, _) = cert(
        "nv-stx svc issuing CA",
        &rcgen::PKCS_ECDSA_P256_SHA256,
        true,
    );
    let (member_cert, _) = cert("member", &rcgen::PKCS_ECDSA_P256_SHA256, false);
    let root_key = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &root_pkcs8).unwrap();
    let content = TrustBundleContent {
        trust_domain: td.to_owned(),
        cluster_id: CLUSTER,
        generation: 1,
        issued_at_ms: 1_800_000_000_000,
        planes: vec![(Plane::Svc, vec![svc_ca])],
        members: vec![BundleMember {
            id: [0x4D; 16],
            node: [0x11; 16],
            cert: member_cert.clone(),
            capabilities: vec![Capability::AdmissionSign, Capability::FeedSign],
        }],
        feed_signers: vec![cert_spki_sha256(&member_cert).unwrap()],
        retired: Vec::new(),
        min_peer_bundle: 1,
        nvidia_roots: Vec::new(),
    };
    let pin = cert_spki_sha256(&root_der).unwrap();
    let bundle_bytes = sign_trust_bundle(&content, &root_der, |tbs| {
        root_key
            .sign(&SystemRandom::new(), tbs)
            .ok()
            .map(|s| s.as_ref().to_vec())
    })
    .unwrap();
    let bundle = verify_trust_bundle(&bundle_bytes, &pin).unwrap();
    Cluster {
        root_der,
        root_key,
        pin,
        bundle,
        bundle_bytes,
    }
}

fn tn() -> TenantId {
    TenantId::from_bytes([0x11; 16]).unwrap()
}
fn scope() -> NamespaceScope {
    NamespaceScope {
        tenant: tn(),
        namespace: NamespaceId::from_bytes([0x22; 16]).unwrap(),
    }
}
fn endpoint() -> EndpointId {
    EndpointId::from_bytes([0x45; 16]).unwrap()
}

/// A complete v1 document of trust domain `td` and cluster `cl`, with no ring rows.
fn doc(td: &str, cl: [u8; 16]) -> serde_json::Value {
    let s = scope();
    serde_json::json!({
        "schema": SCHEMA,
        "trust_domain": td,
        "cluster": ClusterId::from_bytes(cl).unwrap().to_text(),
        "endpoints": [{
            "endpoint": endpoint().to_text(),
            "generation": 7,
            "tenant": s.tenant.to_text(),
            "namespace": s.namespace.to_text(),
        }],
        "assignments": [{
            "node": NodeId::from_bytes([0x4C; 16]).unwrap().to_text(),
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
    })
}

fn bytes(v: &serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}

/// The generation every test catalog is signed at, and the floor the tests load under unless they test the floor.
const GENERATION: u64 = 5;

fn signed(c: &Cluster, v: &serde_json::Value) -> Vec<u8> {
    c.sign_catalog(GENERATION, &bytes(v))
}

fn refused(c: &Cluster, signed: &[u8]) -> SourceError {
    Catalog::from_signed(signed, &c.bundle, GENERATION).unwrap_err()
}

/// ALLOW: the root-signed catalog of the bundle's domain and cluster loads (from bytes and from a file), and CP-019's
/// endpoint directory resolves its endpoint row to the row's namespace; the guard stand-ins answer from the same rows.
#[test]
fn allow_the_signed_catalog_loads_and_resolves_an_endpoint_row() {
    let c = cluster("prod");
    let cat =
        Catalog::from_signed(&signed(&c, &doc("prod", CLUSTER)), &c.bundle, GENERATION).unwrap();
    assert_eq!(cat.generation(), Some(GENERATION));
    let g7 = EndpointGeneration::new(7).unwrap();
    assert_eq!(cat.namespace_of(&endpoint(), g7), Some(scope()));
    // PRESERVE pair: another generation of the same endpoint resolves to nothing
    assert_eq!(
        cat.namespace_of(&endpoint(), EndpointGeneration::new(8).unwrap()),
        None
    );
    assert_eq!(cat.endpoints_of(&scope()), vec![(endpoint(), g7)]);
    assert_eq!(cat.tenant_mirror(&scope()), NonZeroU64::new(2));
    assert!(cat.namespace_authority(&scope()).is_some());
    assert_eq!(cat.trust_domain(), "prod");
    assert_eq!(cat.cluster().as_bytes(), &CLUSTER);

    let dir = std::env::temp_dir().join(format!("nvstx-catalog-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("catalog.cbor");
    std::fs::write(&path, signed(&c, &doc("prod", CLUSTER))).unwrap();
    let from_file = Catalog::load_signed(&path, &c.bundle, GENERATION).unwrap();
    assert_eq!(from_file.namespace_of(&endpoint(), g7), Some(scope()));
    let _ = std::fs::remove_dir_all(&dir);
}

/// DENY: the same document unsigned (the bed's plain JSON) is refused as not reaching the root.
#[test]
fn deny_an_unsigned_catalog() {
    let c = cluster("prod");
    assert_eq!(
        refused(&c, &bytes(&doc("prod", CLUSTER))),
        SourceError::Identity(IdCode::CertChainInvalid)
    );
}

/// DENY: one flipped byte anywhere in the signed form refuses it; a byte of the document itself is refused at the
/// signature, never parsed.
#[test]
fn deny_a_tampered_byte() {
    let c = cluster("prod");
    let good = signed(&c, &doc("prod", CLUSTER));
    for i in 0..good.len() {
        let mut t = good.clone();
        t[i] ^= 0x01;
        assert!(
            Catalog::from_signed(&t, &c.bundle, GENERATION).is_err(),
            "byte {i}"
        );
    }
    let at = good
        .windows(SCHEMA.len())
        .position(|w| w == SCHEMA.as_bytes())
        .unwrap();
    let mut t = good.clone();
    t[at] ^= 0x01;
    assert_eq!(
        refused(&c, &t),
        SourceError::Identity(IdCode::CertChainInvalid)
    );
}

/// DENY: a catalog naming another trust domain, signed by the same root, never loads (the bundle's domain is the
/// gate); and a catalog of another cluster.
#[test]
fn deny_a_wrong_trust_domain_or_cluster() {
    let c = cluster("prod");
    assert_eq!(
        refused(&c, &signed(&c, &doc("dev-t1", CLUSTER))),
        SourceError::Identity(IdCode::TrustDomainMismatch)
    );
    assert_eq!(
        refused(&c, &signed(&c, &doc("prod", [0x32; 16]))),
        SourceError::Field {
            key: "cluster",
            rule: "differs from the trust bundle's cluster",
        }
    );
}

/// DENY: a catalog signed by another root, and the node's own trust bundle presented as a catalog (its content type is
/// the bundle's).
#[test]
fn deny_another_root_or_a_bundle_as_catalog() {
    let c = cluster("prod");
    let other = cluster("prod");
    assert_eq!(
        refused(&c, &signed(&other, &doc("prod", CLUSTER))),
        SourceError::Identity(IdCode::CertChainInvalid)
    );
    // PRESERVE pair: the bundle bytes are the ones the node verified (so only the content type refuses them here)
    assert!(verify_trust_bundle(&c.bundle_bytes, &c.pin).is_ok());
    assert_eq!(
        refused(&c, &c.bundle_bytes),
        SourceError::Identity(IdCode::CertChainInvalid)
    );
}

/// DENY: a signed catalog with ring rows (a key file path, or an active member) is refused: product rings come from
/// SEAM-13 §3.19 delivery, never a file.
#[test]
fn deny_ring_rows_in_a_signed_catalog() {
    let c = cluster("prod");
    let mut with_ring = doc("prod", CLUSTER);
    with_ring["token_root_active"] = serde_json::json!(1);
    assert!(matches!(
        refused(&c, &signed(&c, &with_ring)),
        SourceError::Field {
            key: "token_root",
            ..
        }
    ));
    let mut with_seal = doc("prod", CLUSTER);
    with_seal["s3_credential_seal"] = serde_json::json!([{ "key_id": 1, "key_file": "/k" }]);
    assert!(matches!(
        refused(&c, &signed(&c, &with_seal)),
        SourceError::Field {
            key: "token_root",
            ..
        }
    ));
}

/// (slice 2, nv-stx's M2 and nv-stx8's condition 2) DENY: a catalog signed by the same root at a generation below the
/// floor is a rollback, and a floor of 0 is refused, never read as "no floor". ALLOW: the generation equal to the floor
/// (a restart reloading the accepted catalog) and above it.
#[test]
fn deny_an_older_generation_below_the_floor() {
    let c = cluster("prod");
    let v = bytes(&doc("prod", CLUSTER));
    let at = |g| c.sign_catalog(g, &v);
    assert_eq!(
        Catalog::from_signed(&at(4), &c.bundle, 5).unwrap_err(),
        SourceError::Identity(IdCode::FloorRollback)
    );
    assert_eq!(
        Catalog::from_signed(&at(4), &c.bundle, 0).unwrap_err(),
        SourceError::Identity(IdCode::FloorRollback)
    );
    assert_eq!(
        Catalog::from_signed(&at(5), &c.bundle, 5)
            .unwrap()
            .generation(),
        Some(5)
    );
    assert_eq!(
        Catalog::from_signed(&at(9), &c.bundle, 5)
            .unwrap()
            .generation(),
        Some(9)
    );
}

/// (slice 2, nv-stx's M1) The pin is the bundle's own: a catalog signed by another root never loads under this
/// bundle, while the same document signed by this bundle's root does.
#[test]
fn the_pin_is_the_bundles_own() {
    let c = cluster("prod");
    let other = cluster("prod");
    let v = bytes(&doc("prod", CLUSTER));
    assert_eq!(c.bundle.root_pin(), &c.pin);
    assert_eq!(
        Catalog::from_signed(&other.sign_catalog(GENERATION, &v), &c.bundle, GENERATION)
            .unwrap_err(),
        SourceError::Identity(IdCode::CertChainInvalid)
    );
    assert!(
        Catalog::from_signed(
            &other.sign_catalog(GENERATION, &v),
            &other.bundle,
            GENERATION
        )
        .is_ok()
    );
}

/// (nv-stx8's condition 1) `ProductStandIns::None` holds nothing on any port, as `NoStandIns`; a loaded catalog answers.
#[test]
fn product_stand_ins_none_holds_nothing_and_a_catalog_answers() {
    let c = cluster("prod");
    let g7 = EndpointGeneration::new(7).unwrap();
    let none = ProductStandIns::None;
    assert_eq!(none.namespace_of(&endpoint(), g7), None);
    assert!(none.namespace_authority(&scope()).is_none());
    assert!(none.tenant_mirror(&scope()).is_none());
    assert!(none.endpoints_of(&scope()).is_empty());
    let cat =
        Catalog::from_signed(&signed(&c, &doc("prod", CLUSTER)), &c.bundle, GENERATION).unwrap();
    let some = ProductStandIns::Catalog(std::sync::Arc::new(cat));
    assert_eq!(some.namespace_of(&endpoint(), g7), Some(scope()));
    assert!(some.namespace_authority(&scope()).is_some());
}
