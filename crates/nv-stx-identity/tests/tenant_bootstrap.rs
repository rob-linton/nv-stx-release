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
    BootstrapError, CONTENT_TYPE, CONTENT_TYPE_V2, MAX_LIFETIME_MS, TenantBootstrap,
    sign_bootstrap, verify_bootstrap, verify_bootstrap_digest,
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
        owner_recipient: None,
    }
}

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
        &[(11, DValue::Uint(1))],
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

// ---- R-CRED: statement v2, key 11 `owner_recipient` (nv-stx7's SEAM-13 ruling of 10 November 2026, A1 and A4) ----

/// The DER prefix of a P-256 SubjectPublicKeyInfo (id-ecPublicKey, prime256v1, a 66-byte BIT STRING).
const SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

fn spki_of(point: &[u8]) -> Vec<u8> {
    let mut v = SPKI_PREFIX.to_vec();
    v.extend_from_slice(point);
    v
}

fn v2(owner: &EcdsaKeyPair) -> TenantBootstrap {
    TenantBootstrap {
        owner_recipient: Some(spki_of(owner.public_key().as_ref())),
        ..statement()
    }
}

/// The payload of a v2 statement built by hand: `version` at key 1, `recipient` (when given) at key 11, plus `extra`.
fn raw_v(
    s: &TenantBootstrap,
    version: u64,
    recipient: Option<&[u8]>,
    extra: &[(u64, DValue)],
    content_type: &str,
    k: &EcdsaKeyPair,
) -> Vec<u8> {
    let DValue::Map(mut m) = payload(s, extra) else {
        unreachable!()
    };
    m[0].1 = DValue::Uint(version);
    if let Some(r) = recipient {
        m.push((DValue::Uint(11), DValue::Bytes(r.to_vec())));
    }
    m.sort_by_key(|(k, _)| match k {
        DValue::Uint(n) => *n,
        _ => u64::MAX,
    });
    let mut h = Sign1Header::new(CoseAlg::Es256);
    h.content_type = Some(content_type.to_owned());
    sign1(&h, &DValue::Map(m), b"", signer(k)).unwrap()
}

/// ALLOW: a v2 statement signs and verifies with its recipient and the v2 content type; key 11 is in the payload
/// digest (another recipient, another digest); a v1 statement still verifies, with no recipient.
#[test]
fn allow_a_v2_statement_with_an_owner_recipient() {
    let w = World::new();
    let b = w.bundle();
    let owner = key();
    let s = v2(&owner);
    assert_eq!(s.version(), 2);
    let bytes = sign_bootstrap(&s, signer(&w.boot)).unwrap();
    let v = verify_bootstrap(&bytes, &b, NOW_MS).unwrap();
    assert_eq!(v.statement(), &s);
    assert_eq!(
        v.statement().owner_recipient.as_deref(),
        Some(spki_of(owner.public_key().as_ref()).as_slice())
    );
    let by_hand = raw_v(
        &statement(),
        2,
        s.owner_recipient.as_deref(),
        &[],
        CONTENT_TYPE_V2,
        &w.boot,
    );
    assert_eq!(
        verify_bootstrap(&by_hand, &b, NOW_MS)
            .unwrap()
            .payload_digest(),
        v.payload_digest()
    );
    let other = v2(&key());
    let o = verify_bootstrap(
        &sign_bootstrap(&other, signer(&w.boot)).unwrap(),
        &b,
        NOW_MS,
    )
    .unwrap();
    assert_ne!(o.payload_digest(), v.payload_digest());

    let v1 = verify_bootstrap(
        &sign_bootstrap(&statement(), signer(&w.boot)).unwrap(),
        &b,
        NOW_MS,
    )
    .unwrap();
    assert_eq!(v1.statement().owner_recipient, None);
    assert_eq!(v1.statement().version(), 1);
}

/// DENY: v1 and v2 never cross: a v2 payload under `;v=1` (key 11 unknown there), a v1 payload under `;v=2`, a v2
/// payload with no key 11, and an extra key 12 in v2. The legitimate v2 statement still verifies.
#[test]
fn deny_v1_v2_crossings_a_missing_key_11_and_key_12() {
    let w = World::new();
    let b = w.bundle();
    let owner = key();
    let r = spki_of(owner.public_key().as_ref());
    let v2_under_v1 = raw_v(&statement(), 2, Some(&r), &[], CONTENT_TYPE, &w.boot);
    assert_eq!(
        verify_bootstrap(&v2_under_v1, &b, NOW_MS).unwrap_err(),
        BootstrapError::UnknownKey
    );
    let v1_under_v2 = raw(&statement(), &[], CONTENT_TYPE_V2, &w.boot);
    assert_eq!(
        verify_bootstrap(&v1_under_v2, &b, NOW_MS).unwrap_err(),
        BootstrapError::UnsupportedVersion
    );
    let no_key_11 = raw_v(&statement(), 2, None, &[], CONTENT_TYPE_V2, &w.boot);
    assert!(matches!(
        verify_bootstrap(&no_key_11, &b, NOW_MS).unwrap_err(),
        BootstrapError::Malformed(_)
    ));
    let key_12 = raw_v(
        &statement(),
        2,
        Some(&r),
        &[(12, DValue::Uint(1))],
        CONTENT_TYPE_V2,
        &w.boot,
    );
    assert_eq!(
        verify_bootstrap(&key_12, &b, NOW_MS).unwrap_err(),
        BootstrapError::UnknownKey
    );
    let ok = raw_v(&statement(), 2, Some(&r), &[], CONTENT_TYPE_V2, &w.boot);
    verify_bootstrap(&ok, &b, NOW_MS).unwrap();
}

/// DENY: a recipient that is not the 91-byte P-256 form, an off-curve point, a non-uncompressed point, and the
/// tenant-bootstrap member's own key are refused, at `sign_bootstrap` and (built by hand) at verify.
#[test]
fn deny_a_bad_or_self_owner_recipient() {
    let w = World::new();
    let b = w.bundle();
    let good = spki_of(key().public_key().as_ref());
    let mut short = good.clone();
    short.pop();
    let mut off_curve = SPKI_PREFIX.to_vec();
    off_curve.push(0x04);
    off_curve.extend_from_slice(&[0x01; 64]);
    let mut compressed_tag = good.clone();
    compressed_tag[SPKI_PREFIX.len()] = 0x02;
    let own = spki_of(w.boot.public_key().as_ref());
    for bad in [&short, &off_curve, &compressed_tag] {
        let s = TenantBootstrap {
            owner_recipient: Some(bad.clone()),
            ..statement()
        };
        assert_eq!(
            sign_bootstrap(&s, signer(&w.boot)).unwrap_err(),
            BootstrapError::BadOwnerRecipient
        );
        let by_hand = raw_v(&statement(), 2, Some(bad), &[], CONTENT_TYPE_V2, &w.boot);
        let e = verify_bootstrap(&by_hand, &b, NOW_MS).unwrap_err();
        assert_eq!(e, BootstrapError::BadOwnerRecipient);
        assert_eq!(e.code(), IdCode::CertChainInvalid);
    }
    let selfish = sign_bootstrap(
        &TenantBootstrap {
            owner_recipient: Some(own),
            ..statement()
        },
        signer(&w.boot),
    )
    .unwrap();
    assert_eq!(
        verify_bootstrap(&selfish, &b, NOW_MS).unwrap_err(),
        BootstrapError::BadOwnerRecipient
    );
    let ok = raw_v(&statement(), 2, Some(&good), &[], CONTENT_TYPE_V2, &w.boot);
    verify_bootstrap(&ok, &b, NOW_MS).unwrap();
}
