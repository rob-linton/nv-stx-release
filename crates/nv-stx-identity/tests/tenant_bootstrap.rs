//! The first-tenant bootstrap statement (P9 9a; `nv_stx_identity::bootstrap`). Every DENY departs from the legitimate
//! case by one input, and ends with that case still verifying on the same setup.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

#[path = "support/cluster_pki.rs"]
mod pki;

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_dcbor::DValue;
use nv_stx_dcbor::cose::{CoseAlg, Sign1Header, sign1};
use nv_stx_identity::bootstrap::{
    BootstrapError, CONTENT_TYPE, MAX_LIFETIME_MS, TenantBootstrap, sign_bootstrap,
    verify_bootstrap, verify_bootstrap_digest,
};
use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::trust::{
    BundleMember, Capability, Plane, TrustBundleContent, VerifiedTrustBundle, cert_spki_sha256,
    verify_trust_bundle,
};

const NOW_S: u64 = 1_800_000_000;
const NOW_MS: u64 = NOW_S * 1000;
const CLUSTER: [u8; 16] = [0x5C; 16];
const BOOT_ID: [u8; 16] = [0x4B; 16];
const ADM_ID: [u8; 16] = [0x4D; 16];

fn key() -> EcdsaKeyPair {
    EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap()
}

fn signer(k: &EcdsaKeyPair) -> impl FnOnce(&[u8]) -> Option<Vec<u8>> + '_ {
    move |tbs: &[u8]| {
        k.sign(&SystemRandom::new(), tbs)
            .ok()
            .map(|s| s.as_ref().to_vec())
    }
}

/// One cluster: the root, a member holding `tenant-bootstrap` and a member holding only `admission-sign`.
struct World {
    root: pki::Ca,
    svc_ca: pki::Ca,
    boot: EcdsaKeyPair,
    boot_cert: Vec<u8>,
    adm: EcdsaKeyPair,
    adm_cert: Vec<u8>,
}

impl World {
    fn new() -> Self {
        let root = pki::new_root(NOW_S - 3600, NOW_S + 86_400 * 365).unwrap();
        let svc_ca = root
            .issue_ca(pki::SVC_CA_CN, NOW_S - 3600, NOW_S + 86_400 * 30)
            .unwrap();
        let leaf = |k: &EcdsaKeyPair, cn: &str| {
            root.issue_leaf(
                k.public_key().as_ref(),
                cn,
                None,
                NOW_S - 3600,
                NOW_S + 86_400 * 30,
            )
            .unwrap()
        };
        let boot = key();
        let boot_cert = leaf(&boot, "bootstrap member");
        let adm = key();
        let adm_cert = leaf(&adm, "admission member");
        Self {
            root,
            svc_ca,
            boot,
            boot_cert,
            adm,
            adm_cert,
        }
    }

    fn content(&self) -> TrustBundleContent {
        TrustBundleContent {
            trust_domain: "prod".to_owned(),
            cluster_id: CLUSTER,
            generation: 3,
            issued_at_ms: NOW_MS,
            planes: vec![(Plane::Svc, vec![self.svc_ca.cert_der().to_vec()])],
            members: vec![
                BundleMember {
                    id: BOOT_ID,
                    node: [0x11; 16],
                    cert: self.boot_cert.clone(),
                    capabilities: vec![Capability::TenantBootstrap],
                },
                BundleMember {
                    id: ADM_ID,
                    node: [0x12; 16],
                    cert: self.adm_cert.clone(),
                    capabilities: vec![Capability::AdmissionSign],
                },
            ],
            feed_signers: Vec::new(),
            retired: Vec::new(),
            min_peer_bundle: 1,
            nvidia_roots: Vec::new(),
        }
    }

    fn bundle_of(&self, c: &TrustBundleContent) -> VerifiedTrustBundle {
        let bytes = self.root.sign_bundle(c).unwrap();
        verify_trust_bundle(&bytes, &self.root.pin().unwrap()).unwrap()
    }

    fn bundle(&self) -> VerifiedTrustBundle {
        self.bundle_of(&self.content())
    }
}

fn statement() -> TenantBootstrap {
    TenantBootstrap {
        trust_domain: "prod".to_owned(),
        cluster_id: CLUSTER,
        tenant_name: "acme".to_owned(),
        namespace_name: "acme-ns".to_owned(),
        principal_name: "root".to_owned(),
        bucket_name: "first-bucket".to_owned(),
        nonce: [0x9E; 16],
        issued_at_ms: NOW_MS - 60_000,
        not_after_ms: NOW_MS + 600_000,
        root_login: "acme-admin".to_owned(),
        root_password_phc: PHC.to_owned(),
    }
}

/// A test-only Argon2id PHC verifier (the default policy's parameters). The codec bounds its length only; the policy
/// check is storage's.
const PHC: &str = "$argon2id$v=19$m=65536,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// A statement built by hand, past `sign_bootstrap`'s checks: `extra` adds payload entries, `content_type` replaces the
/// header's.
fn raw(
    s: &TenantBootstrap,
    extra: &[(u64, DValue)],
    content_type: &str,
    k: &EcdsaKeyPair,
) -> Vec<u8> {
    let mut h = Sign1Header::new(CoseAlg::Es256);
    h.content_type = Some(content_type.to_owned());
    sign1(&h, &payload(s, extra), b"", signer(k)).unwrap()
}

/// The payload map of `s`, plus `extra` entries.
fn payload(s: &TenantBootstrap, extra: &[(u64, DValue)]) -> DValue {
    let t = |x: &str| DValue::Text(x.to_owned());
    let mut m = vec![
        (DValue::Uint(1), DValue::Uint(1)),
        (DValue::Uint(2), t(&s.trust_domain)),
        (DValue::Uint(3), DValue::Bytes(s.cluster_id.to_vec())),
        (DValue::Uint(4), t(&s.tenant_name)),
        (DValue::Uint(5), t(&s.namespace_name)),
        (DValue::Uint(6), t(&s.principal_name)),
        (DValue::Uint(7), t(&s.bucket_name)),
        (DValue::Uint(8), DValue::Bytes(s.nonce.to_vec())),
        (DValue::Uint(9), DValue::Uint(s.issued_at_ms)),
        (DValue::Uint(10), DValue::Uint(s.not_after_ms)),
        (DValue::Uint(11), t(&s.root_login)),
        (DValue::Uint(12), t(&s.root_password_phc)),
    ];
    m.extend(extra.iter().map(|(n, v)| (DValue::Uint(*n), v.clone())));
    DValue::Map(m)
}

/// ALLOW: a statement signed by the bundle's tenant-bootstrap member verifies, names that member, and its payload
/// digest is SHA-256 of the canonical payload bytes (the value storage's latch records). A re-signed copy (a fresh
/// ECDSA nonce, so other bytes) has the same payload digest, so a resume after a crash finds the latch it wrote; one
/// changed field (the nonce) gives another digest.
#[test]
fn allow_a_statement_from_the_bootstrap_member() {
    let w = World::new();
    let b = w.bundle();
    let bytes = sign_bootstrap(&statement(), signer(&w.boot)).unwrap();
    let v = verify_bootstrap(&bytes, &b, NOW_MS).unwrap();
    assert_eq!(v.statement(), &statement());
    assert_eq!(v.signer(), BOOT_ID);
    let canonical = nv_stx_dcbor::encode(&payload(&statement(), &[])).unwrap();
    assert_eq!(
        v.payload_digest().as_slice(),
        digest(&SHA256, &canonical).as_ref()
    );
    assert_ne!(
        v.payload_digest().as_slice(),
        digest(&SHA256, &bytes).as_ref()
    );

    let resigned = sign_bootstrap(&statement(), signer(&w.boot)).unwrap();
    assert_ne!(resigned, bytes);
    assert_eq!(
        verify_bootstrap(&resigned, &b, NOW_MS)
            .unwrap()
            .payload_digest(),
        v.payload_digest()
    );
    let mut other = statement();
    other.nonce = [0x9F; 16];
    let o = verify_bootstrap(
        &sign_bootstrap(&other, signer(&w.boot)).unwrap(),
        &b,
        NOW_MS,
    )
    .unwrap();
    assert_ne!(o.payload_digest(), v.payload_digest());

    // The raw form with the right content type is the same statement.
    let r = raw(&statement(), &[], CONTENT_TYPE, &w.boot);
    assert_eq!(
        verify_bootstrap(&r, &b, NOW_MS).unwrap().statement(),
        &statement()
    );
}

/// DENY: a protected `x5chain` (here the bootstrap member's own certificate) refuses the statement: the header holds
/// the algorithm and the content type only (nv-stx7).
#[test]
fn deny_a_protected_x5chain() {
    let w = World::new();
    let b = w.bundle();
    let mut h = Sign1Header::new(CoseAlg::Es256);
    h.content_type = Some(CONTENT_TYPE.to_owned());
    h.x5chain = vec![w.boot_cert.clone()];
    let with_chain = sign1(&h, &payload(&statement(), &[]), b"", signer(&w.boot)).unwrap();
    let e = verify_bootstrap(&with_chain, &b, NOW_MS).unwrap_err();
    assert_eq!(e, BootstrapError::HeaderNotAllowed);
    assert_eq!(e.code(), IdCode::CertChainInvalid);
    let ok = raw(&statement(), &[], CONTENT_TYPE, &w.boot);
    verify_bootstrap(&ok, &b, NOW_MS).unwrap();
}

/// DENY: a member without the capability (the admission signer) and a key outside the bundle are unknown signers;
/// the cluster root is never a member, so it can never sign one.
#[test]
fn deny_a_signer_without_the_capability_or_outside_the_bundle() {
    let w = World::new();
    let b = w.bundle();
    let by_adm = sign_bootstrap(&statement(), signer(&w.adm)).unwrap();
    let e = verify_bootstrap(&by_adm, &b, NOW_MS).unwrap_err();
    assert_eq!(e, BootstrapError::UnknownSigner);
    assert_eq!(e.code(), IdCode::CertChainInvalid);

    let stranger = key();
    let by_stranger = sign_bootstrap(&statement(), signer(&stranger)).unwrap();
    assert_eq!(
        verify_bootstrap(&by_stranger, &b, NOW_MS).unwrap_err(),
        BootstrapError::UnknownSigner
    );
    // A bundle with no tenant-bootstrap member at all refuses every statement.
    let mut none = w.content();
    none.members[0].capabilities = vec![Capability::IssueSvc];
    let ok = sign_bootstrap(&statement(), signer(&w.boot)).unwrap();
    assert_eq!(
        verify_bootstrap(&ok, &w.bundle_of(&none), NOW_MS).unwrap_err(),
        BootstrapError::UnknownSigner
    );
    verify_bootstrap(&ok, &b, NOW_MS).unwrap();
}

/// DENY: the bootstrap member's key once retired in the bundle signs nothing.
#[test]
fn deny_a_retired_bootstrap_member() {
    let w = World::new();
    let mut retired = w.content();
    retired.retired = vec![cert_spki_sha256(&w.boot_cert).unwrap()];
    let bytes = sign_bootstrap(&statement(), signer(&w.boot)).unwrap();
    assert_eq!(
        verify_bootstrap(&bytes, &w.bundle_of(&retired), NOW_MS).unwrap_err(),
        BootstrapError::UnknownSigner
    );
    verify_bootstrap(&bytes, &w.bundle(), NOW_MS).unwrap();
}

/// DENY: another trust domain or another cluster than the bundle's.
#[test]
fn deny_another_domain_or_cluster() {
    let w = World::new();
    let b = w.bundle();
    let mut dev = statement();
    dev.trust_domain = "dev-lab".to_owned();
    let e =
        verify_bootstrap(&sign_bootstrap(&dev, signer(&w.boot)).unwrap(), &b, NOW_MS).unwrap_err();
    assert_eq!(e, BootstrapError::TrustDomainMismatch);
    assert_eq!(e.code(), IdCode::TrustDomainMismatch);

    let mut other = statement();
    other.cluster_id = [0x5D; 16];
    assert_eq!(
        verify_bootstrap(
            &sign_bootstrap(&other, signer(&w.boot)).unwrap(),
            &b,
            NOW_MS
        )
        .unwrap_err(),
        BootstrapError::TrustDomainMismatch
    );
    verify_bootstrap(
        &sign_bootstrap(&statement(), signer(&w.boot)).unwrap(),
        &b,
        NOW_MS,
    )
    .unwrap();
}

/// DENY: outside the window (at `not_after`, before `issued_at`), and a window longer than the maximum, whether built
/// by `sign_bootstrap` (refused there) or by hand (refused by the verifier).
#[test]
fn deny_outside_the_window_or_too_long() {
    let w = World::new();
    let b = w.bundle();
    let s = statement();
    let bytes = sign_bootstrap(&s, signer(&w.boot)).unwrap();
    let e = verify_bootstrap(&bytes, &b, s.not_after_ms).unwrap_err();
    assert_eq!(e, BootstrapError::Expired);
    assert_eq!(e.code(), IdCode::AdmissionExpired);
    assert_eq!(
        verify_bootstrap(&bytes, &b, s.issued_at_ms - 1).unwrap_err(),
        BootstrapError::NotYetValid
    );

    let mut long = statement();
    long.not_after_ms = long.issued_at_ms + MAX_LIFETIME_MS + 1;
    assert_eq!(
        sign_bootstrap(&long, signer(&w.boot)).unwrap_err(),
        BootstrapError::LifetimeTooLong
    );
    let by_hand = raw(&long, &[], CONTENT_TYPE, &w.boot);
    assert_eq!(
        verify_bootstrap(&by_hand, &b, NOW_MS).unwrap_err(),
        BootstrapError::LifetimeTooLong
    );
    verify_bootstrap(&bytes, &b, s.not_after_ms - 1).unwrap();
    verify_bootstrap(&bytes, &b, s.issued_at_ms).unwrap();
}

/// (P9 9b-2) ALLOW: an expired statement's digest still comes back from `verify_bootstrap_digest`, equal to the
/// in-window digest (the latch it may match). DENY: every other check still holds there: another signer, another
/// domain and a changed byte refuse.
#[test]
fn the_window_free_digest_keeps_every_other_check() {
    let w = World::new();
    let b = w.bundle();
    let s = statement();
    let bytes = sign_bootstrap(&s, signer(&w.boot)).unwrap();
    let in_window = verify_bootstrap(&bytes, &b, NOW_MS)
        .unwrap()
        .payload_digest();
    assert_eq!(
        verify_bootstrap(&bytes, &b, s.not_after_ms).unwrap_err(),
        BootstrapError::Expired
    );
    assert_eq!(verify_bootstrap_digest(&bytes, &b).unwrap(), in_window);

    let by_adm = sign_bootstrap(&s, signer(&w.adm)).unwrap();
    assert_eq!(
        verify_bootstrap_digest(&by_adm, &b).unwrap_err(),
        BootstrapError::UnknownSigner
    );
    let mut dev = statement();
    dev.trust_domain = "dev-lab".to_owned();
    assert_eq!(
        verify_bootstrap_digest(&sign_bootstrap(&dev, signer(&w.boot)).unwrap(), &b).unwrap_err(),
        BootstrapError::TrustDomainMismatch
    );
    let mut flipped = bytes.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 0x01;
    assert!(verify_bootstrap_digest(&flipped, &b).is_err());
}

/// DENY: the same payload and key under an admission decision's content type (a decision's bytes are never a
/// statement), an unknown payload key, and a changed byte.
#[test]
fn deny_a_decision_content_type_an_unknown_key_or_a_changed_byte() {
    let w = World::new();
    let b = w.bundle();
    let as_decision = raw(
        &statement(),
        &[],
        nv_stx_identity::decision::codec::CONTENT_TYPE,
        &w.boot,
    );
    assert_eq!(
        verify_bootstrap(&as_decision, &b, NOW_MS).unwrap_err(),
        BootstrapError::WrongContentType
    );

    let extra = raw(
        &statement(),
        &[(13, DValue::Uint(1))],
        CONTENT_TYPE,
        &w.boot,
    );
    assert_eq!(
        verify_bootstrap(&extra, &b, NOW_MS).unwrap_err(),
        BootstrapError::UnknownKey
    );

    let mut flipped = sign_bootstrap(&statement(), signer(&w.boot)).unwrap();
    let last = flipped.len() - 1;
    flipped[last] ^= 0x01;
    assert!(verify_bootstrap(&flipped, &b, NOW_MS).is_err());

    let ok = raw(&statement(), &[], CONTENT_TYPE, &w.boot);
    verify_bootstrap(&ok, &b, NOW_MS).unwrap();
}

/// P9 9b-3b: the first realm's id is SHA-256("nv-stx/bootstrap/realm/v1" ‖ digest)[..16]. The expected bytes come from
/// Python's hashlib (an independent oracle), never from the function itself: same digest, same realm across starts;
/// another digest, another realm; and never the digest's own bytes.
#[test]
fn bootstrap_realm_id_is_the_pinned_domain_separated_hash() {
    let hex = |s: &str| -> [u8; 16] {
        let mut b = [0u8; 16];
        for (i, out) in b.iter_mut().enumerate() {
            *out = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        b
    };
    let a = nv_stx_identity::bootstrap::bootstrap_realm_id(&[0x11; 32]).unwrap();
    assert_eq!(a.as_bytes(), &hex("510cbda80ce7feac5055a0293dae46ee"));
    assert_eq!(
        nv_stx_identity::bootstrap::bootstrap_realm_id(&[0x11; 32]).unwrap(),
        a
    );
    let b = nv_stx_identity::bootstrap::bootstrap_realm_id(&[0x22; 32]).unwrap();
    assert_eq!(b.as_bytes(), &hex("a529d97a9b68ede821c735e0a4d4b073"));
    assert_ne!(a, b);
    assert_ne!(a.as_bytes(), &[0x11; 16]);
}

/// (P9 root login) DENY: keys 11 `root_login` and 12 `root_password_phc` are required, text, and bounded (a missing key,
/// a wrong type, an empty or over-long value refuses the whole statement), and `Debug` never prints either. ALLOW: the
/// statement with both round-trips (see [`allow_a_statement_from_the_bootstrap_member`]).
#[test]
fn deny_a_statement_without_a_root_login_or_verifier() {
    let w = World::new();
    let b = w.bundle();
    let without = |drop: u64| {
        let DValue::Map(m) = payload(&statement(), &[]) else {
            unreachable!()
        };
        let m = m
            .into_iter()
            .filter(|(k, _)| *k != DValue::Uint(drop))
            .collect();
        let mut h = Sign1Header::new(CoseAlg::Es256);
        h.content_type = Some(CONTENT_TYPE.to_owned());
        sign1(&h, &DValue::Map(m), b"", signer(&w.boot)).unwrap()
    };
    for drop in [11, 12] {
        assert_eq!(
            verify_bootstrap(&without(drop), &b, NOW_MS).unwrap_err(),
            BootstrapError::Malformed("required key missing"),
            "key {drop} missing"
        );
    }
    let mut empty = statement();
    empty.root_password_phc = String::new();
    assert!(matches!(
        sign_bootstrap(&empty, signer(&w.boot)).unwrap_err(),
        BootstrapError::Malformed(_)
    ));
    let mut long = statement();
    long.root_password_phc = "$".repeat(nv_stx_identity::bootstrap::MAX_PHC_LEN + 1);
    assert!(matches!(
        sign_bootstrap(&long, signer(&w.boot)).unwrap_err(),
        BootstrapError::Malformed(_)
    ));
    let mut no_login = statement();
    no_login.root_login = String::new();
    assert!(matches!(
        sign_bootstrap(&no_login, signer(&w.boot)).unwrap_err(),
        BootstrapError::Malformed(_)
    ));
    // a verifier given as bytes, not text
    let DValue::Map(mut m) = payload(&statement(), &[]) else {
        unreachable!()
    };
    for e in &mut m {
        if e.0 == DValue::Uint(12) {
            e.1 = DValue::Bytes(PHC.as_bytes().to_vec());
        }
    }
    let mut h = Sign1Header::new(CoseAlg::Es256);
    h.content_type = Some(CONTENT_TYPE.to_owned());
    let bytes = sign1(&h, &DValue::Map(m), b"", signer(&w.boot)).unwrap();
    assert_eq!(
        verify_bootstrap(&bytes, &b, NOW_MS).unwrap_err(),
        BootstrapError::Malformed("expected text")
    );
    // never printed
    let shown = format!("{:?}", statement());
    assert!(
        !shown.contains("argon2id") && !shown.contains("acme-admin"),
        "{shown}"
    );
}
