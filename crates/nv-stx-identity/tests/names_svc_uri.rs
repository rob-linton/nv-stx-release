//! SEAM-13 §3.12 / §3.15 checks 1-3: `names::svc_uri_of`, `names::VerifiedLeaf::verify` and `names::require_dev` on
//! certificates built here with rcgen (aws_lc_rs), both halves. Every refusal asserts its exact `IdCode`.
//!
//! The independent oracle for the SAN read is x509-parser (`oracle_x509_parser_reads_the_same_uris`): it parses the
//! same DER with its own ASN.1 code, so a webpki-side misread of the URIs would show as a mismatch.
//!
//! Time is fixed ([`NOW_S`]): nothing here reads a clock (SEAM-06), and every certificate is dated from that instant.
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code; clippy.toml's allow-in-tests covers only #[test] bodies

use std::time::Duration;

use rcgen::string::Ia5String;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType, SignatureAlgorithm,
};
use rustls::pki_types::{CertificateDer, UnixTime};
use x509_parser::extensions::GeneralName;

use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::names::{
    LeafUsage, SvcUri, VerifiedLeaf, parse_svc_uri, require_dev, svc_uri_of,
};
use nv_stx_types::ServiceRole;
use nv_stx_types::id::{AdmissionId, ClusterId, NodeId};

/// The verification instant (2027-01-15T08:00:00Z), Unix seconds.
const NOW_S: u64 = 1_800_000_000;
const DAY: u64 = 86_400;

fn now() -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(NOW_S))
}

fn cl() -> String {
    ClusterId::from_bytes([0x31; 16]).unwrap().to_text()
}

fn nd() -> String {
    NodeId::from_bytes([0x42; 16]).unwrap().to_text()
}

fn ad() -> String {
    AdmissionId::from_bytes([0x53; 16]).unwrap().to_text()
}

fn identity_uri(domain: &str) -> String {
    format!(
        "nvstx://{domain}/{}/node/{}/role/storage/q/cp-019.t1",
        cl(),
        nd()
    )
}

fn admission_uri(domain: &str) -> String {
    format!("nvstx://{domain}/{}/admission/{}", cl(), ad())
}

fn set_validity(p: &mut CertificateParams, not_before: u64, not_after: u64) {
    let epoch = rcgen::date_time_ymd(1970, 1, 1);
    let at = |s: u64| {
        Duration::from_secs(s)
            .try_into()
            .ok()
            .and_then(|d| epoch.checked_add(d))
            .unwrap()
    };
    p.not_before = at(not_before);
    p.not_after = at(not_after);
}

fn dn(cn: &str) -> DistinguishedName {
    let mut d = DistinguishedName::new();
    d.push(DnType::CommonName, cn);
    d
}

/// A self-signed issuing CA (§3.12: the plane's issuing CA), valid for a year around [`NOW_S`].
fn ca(cn: &str, alg: &'static SignatureAlgorithm) -> CertifiedIssuer<'static, KeyPair> {
    let key = KeyPair::generate_for(alg).unwrap();
    let mut p = CertificateParams::default();
    p.distinguished_name = dn(cn);
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    set_validity(&mut p, NOW_S - 180 * DAY, NOW_S + 180 * DAY);
    CertifiedIssuer::self_signed(p, key).unwrap()
}

struct LeafSpec<'a> {
    uris: Vec<String>,
    alg: &'static SignatureAlgorithm,
    validity: (u64, u64),
    ekus: Vec<ExtendedKeyUsagePurpose>,
    issuer: &'a CertifiedIssuer<'static, KeyPair>,
}

impl<'a> LeafSpec<'a> {
    /// The §3.12 `svc` leaf profile: digitalSignature, serverAuth + clientAuth, issue − 300 s to issue + 24 h.
    fn svc(issuer: &'a CertifiedIssuer<'static, KeyPair>, uris: Vec<String>) -> Self {
        Self {
            uris,
            alg: &rcgen::PKCS_ECDSA_P256_SHA256,
            validity: (NOW_S - 300, NOW_S + DAY),
            ekus: vec![
                ExtendedKeyUsagePurpose::ServerAuth,
                ExtendedKeyUsagePurpose::ClientAuth,
            ],
            issuer,
        }
    }

    fn build(self) -> CertificateDer<'static> {
        let key = KeyPair::generate_for(self.alg).unwrap();
        let mut p = CertificateParams::default();
        p.distinguished_name = dn("storage.test"); // informational only (§3.12 L1063)
        p.subject_alt_names = self
            .uris
            .into_iter()
            .map(|u| SanType::URI(Ia5String::try_from(u).unwrap()))
            .collect();
        p.is_ca = IsCa::ExplicitNoCa;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = self.ekus;
        p.use_authority_key_identifier_extension = true;
        set_validity(&mut p, self.validity.0, self.validity.1);
        let issuer: &Issuer<'_, KeyPair> = self.issuer;
        let cert = p.signed_by(&key, issuer).unwrap();
        CertificateDer::from(cert.der().to_vec())
    }
}

fn anchor(ca: &CertifiedIssuer<'static, KeyPair>) -> CertificateDer<'static> {
    CertificateDer::from(ca.der().to_vec())
}

fn verify(
    leaf: &CertificateDer<'static>,
    ca: &CertifiedIssuer<'static, KeyPair>,
) -> Result<VerifiedLeaf, IdCode> {
    VerifiedLeaf::verify(
        std::slice::from_ref(leaf),
        &[anchor(ca)],
        now(),
        LeafUsage::ClientAuth,
    )
}

fn verified_in(domain: &str, ca: &CertifiedIssuer<'static, KeyPair>) -> VerifiedLeaf {
    let leaf = LeafSpec::svc(ca, vec![identity_uri(domain), admission_uri(domain)]).build();
    verify(&leaf, ca).unwrap()
}

/// PRESERVE: a P-256 CA and a §3.12 leaf with SAN URI 1 (identity, with `/q/cp-019.t1`) and SAN URI 2 (admission
/// lineage) verify for either usage; the parsed identity is the URI the leaf carries, and the domain is `dev-t1`.
#[test]
fn p256_chain_with_identity_and_admission_uris_verifies() {
    let ca = ca("svc-issuing-test", &rcgen::PKCS_ECDSA_P256_SHA256);
    let leaf = LeafSpec::svc(&ca, vec![identity_uri("dev-t1"), admission_uri("dev-t1")]).build();
    for usage in [LeafUsage::ClientAuth, LeafUsage::ServerAuth] {
        let v = VerifiedLeaf::verify(std::slice::from_ref(&leaf), &[anchor(&ca)], now(), usage)
            .unwrap_or_else(|e| panic!("{usage:?}: {e}"));
        assert_eq!(v.trust_domain(), "dev-t1");
        assert_eq!(v.uri().to_string(), identity_uri("dev-t1"));
        assert_eq!(v.uri().role(), ServiceRole::Storage);
        assert_eq!(v.uri().qualifier(), Some("cp-019.t1"));
        assert_eq!(v.uri().node().to_text(), nd());
        assert_eq!(v.uri().cluster().to_text(), cl());
        assert!(v.uri().is_dev());
    }
    // svc_uri_of alone gives the same identity
    assert_eq!(
        svc_uri_of(leaf.as_ref()).unwrap(),
        parse_svc_uri(&identity_uri("dev-t1")).unwrap()
    );
}

/// PRESERVE: the §3.12 shape, a P-384 issuing CA over a P-256 leaf, verifies, and so does an all-P-384 chain.
#[test]
fn p384_chains_verify() {
    let ca = ca("svc-issuing-p384", &rcgen::PKCS_ECDSA_P384_SHA384);
    for leaf_alg in [
        &rcgen::PKCS_ECDSA_P256_SHA256,
        &rcgen::PKCS_ECDSA_P384_SHA384,
    ] {
        let mut spec = LeafSpec::svc(&ca, vec![identity_uri("prod")]);
        spec.alg = leaf_alg;
        let v = verify(&spec.build(), &ca).unwrap();
        assert_eq!(v.trust_domain(), "prod");
        assert!(v.uri().is_prod());
    }
}

/// DENY: a leaf without any URI SAN is not a §3.12 leaf: `ID_CERT_CHAIN_INVALID` (from both entry points). A leaf
/// with only an admission URI, or only a URI of another scheme, has no identity either.
#[test]
fn no_identity_uri_is_chain_invalid() {
    let ca = ca("svc-issuing-test", &rcgen::PKCS_ECDSA_P256_SHA256);
    for uris in [
        vec![],
        vec![admission_uri("dev-t1")],
        vec!["https://example.test/x".to_owned()],
    ] {
        let leaf = LeafSpec::svc(&ca, uris.clone()).build();
        assert_eq!(
            svc_uri_of(leaf.as_ref()),
            Err(IdCode::CertChainInvalid),
            "{uris:?}"
        );
        assert_eq!(
            verify(&leaf, &ca),
            Err(IdCode::CertChainInvalid),
            "{uris:?}"
        );
    }
}

/// DENY: two identity URIs (even both well-formed, even in one domain) make the identity ambiguous:
/// `ID_CERT_CHAIN_INVALID`.
#[test]
fn two_identity_uris_are_chain_invalid() {
    let ca = ca("svc-issuing-test", &rcgen::PKCS_ECDSA_P256_SHA256);
    let other = format!("nvstx://dev-t1/{}/node/{}/role/lb", cl(), nd());
    let leaf = LeafSpec::svc(
        &ca,
        vec![identity_uri("dev-t1"), other, admission_uri("dev-t1")],
    )
    .build();
    assert_eq!(svc_uri_of(leaf.as_ref()), Err(IdCode::CertChainInvalid));
    assert_eq!(verify(&leaf, &ca), Err(IdCode::CertChainInvalid));
    let twice = LeafSpec::svc(&ca, vec![identity_uri("dev-t1"), identity_uri("dev-t1")]).build();
    assert_eq!(svc_uri_of(twice.as_ref()), Err(IdCode::CertChainInvalid));
}

/// DENY: a leaf chained to another CA fails check 1 (`ID_CERT_CHAIN_INVALID`); the same leaf passes under its own CA
/// (paired positive). An empty chain or anchor list, and an anchor that is not a certificate, also fail.
#[test]
fn leaf_of_another_ca_is_chain_invalid() {
    let ours = ca("svc-issuing-ours", &rcgen::PKCS_ECDSA_P256_SHA256);
    let theirs = ca("svc-issuing-theirs", &rcgen::PKCS_ECDSA_P256_SHA256);
    let leaf = LeafSpec::svc(&theirs, vec![identity_uri("dev-t1")]).build();
    assert!(verify(&leaf, &theirs).is_ok());
    assert_eq!(verify(&leaf, &ours), Err(IdCode::CertChainInvalid));
    assert_eq!(
        VerifiedLeaf::verify(&[], &[anchor(&theirs)], now(), LeafUsage::ClientAuth),
        Err(IdCode::CertChainInvalid)
    );
    assert_eq!(
        VerifiedLeaf::verify(
            std::slice::from_ref(&leaf),
            &[],
            now(),
            LeafUsage::ClientAuth
        ),
        Err(IdCode::CertChainInvalid)
    );
    assert_eq!(
        VerifiedLeaf::verify(
            std::slice::from_ref(&leaf),
            &[CertificateDer::from(vec![0x30, 0x00])],
            now(),
            LeafUsage::ClientAuth
        ),
        Err(IdCode::CertChainInvalid)
    );
    // garbage instead of a leaf
    assert_eq!(
        svc_uri_of(&[0x30, 0x03, 0x02, 0x01, 0x00]),
        Err(IdCode::CertChainInvalid)
    );
}

/// DENY: an expired leaf is `ID_CERT_EXPIRED` and a not-yet-valid one `ID_TIME_UNTRUSTED` (check 2; the XO's SEAM-13
/// ruling of 14 November 2026: this clock is behind); the same profile dated around [`NOW_S`] passes (paired positive in
/// the PRESERVE tests).
#[test]
fn expired_leaf_is_cert_expired() {
    let ca = ca("svc-issuing-test", &rcgen::PKCS_ECDSA_P256_SHA256);
    let mut expired = LeafSpec::svc(&ca, vec![identity_uri("dev-t1")]);
    expired.validity = (NOW_S - 2 * DAY, NOW_S - 1);
    assert_eq!(verify(&expired.build(), &ca), Err(IdCode::CertExpired));
    let mut early = LeafSpec::svc(&ca, vec![identity_uri("dev-t1")]);
    early.validity = (NOW_S + 301, NOW_S + DAY);
    assert_eq!(verify(&early.build(), &ca), Err(IdCode::TimeUntrusted));
}

/// DENY: a leaf whose identity URI names the bare `nvstx://dev/...` domain does not parse: `ID_TRUST_DOMAIN_MISMATCH`
/// (§3.15 check 3), from both entry points, even with a valid chain. So does an uppercase-scheme identity beside a
/// valid one, and an admission URI in another domain than the identity.
#[test]
fn malformed_identity_uri_is_trust_domain_mismatch() {
    let ca = ca("svc-issuing-test", &rcgen::PKCS_ECDSA_P256_SHA256);
    let bare_dev = format!("nvstx://dev/{}/node/{}/role/storage", cl(), nd());
    let upper = identity_uri("dev-t1").replacen("nvstx://", "NVSTX://", 1);
    for uris in [
        vec![bare_dev.clone()],
        vec![bare_dev, admission_uri("dev-t1")],
        vec![identity_uri("dev-t1"), upper],
        vec![identity_uri("dev-t1"), admission_uri("dev-t2")],
        vec![identity_uri("dev-t1"), admission_uri("prod")],
    ] {
        let leaf = LeafSpec::svc(&ca, uris.clone()).build();
        assert_eq!(
            svc_uri_of(leaf.as_ref()),
            Err(IdCode::TrustDomainMismatch),
            "{uris:?}"
        );
        assert_eq!(
            verify(&leaf, &ca),
            Err(IdCode::TrustDomainMismatch),
            "{uris:?}"
        );
    }
}

/// DENY: a leaf without the required EKU fails check 1; PRESERVE: a clientAuth-only (`frontend-client-v1`) leaf verifies
/// for client auth.
#[test]
fn usage_is_enforced() {
    let ca = ca("svc-issuing-test", &rcgen::PKCS_ECDSA_P256_SHA256);
    let mut client_only = LeafSpec::svc(&ca, vec![identity_uri("prod")]);
    client_only.ekus = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let leaf = client_only.build();
    assert!(
        VerifiedLeaf::verify(
            std::slice::from_ref(&leaf),
            &[anchor(&ca)],
            now(),
            LeafUsage::ClientAuth
        )
        .is_ok()
    );
    assert_eq!(
        VerifiedLeaf::verify(
            std::slice::from_ref(&leaf),
            &[anchor(&ca)],
            now(),
            LeafUsage::ServerAuth
        ),
        Err(IdCode::CertChainInvalid)
    );
    let mut none = LeafSpec::svc(&ca, vec![identity_uri("prod")]);
    none.ekus = vec![];
    assert_eq!(verify(&none.build(), &ca), Err(IdCode::CertChainInvalid));
}

/// `require_dev`, both halves: a dev leaf (or several in one domain) passes and returns the domain; a prod leaf, a
/// dev-a/dev-b mix (in either order) and an empty slice fail with their exact codes.
#[test]
fn require_dev_both_halves() {
    let ca = ca("svc-issuing-test", &rcgen::PKCS_ECDSA_P256_SHA256);
    let a = verified_in("dev-a", &ca);
    let a2 = verified_in("dev-a", &ca);
    let b = verified_in("dev-b", &ca);
    let prod = verified_in("prod", &ca);
    assert_eq!(require_dev(&[&a]), Ok("dev-a".to_owned()));
    assert_eq!(require_dev(&[&a, &a2]), Ok("dev-a".to_owned()));
    assert_eq!(require_dev(&[&prod]), Err(IdCode::TrustDomainMismatch));
    assert_eq!(require_dev(&[&a, &prod]), Err(IdCode::TrustDomainMismatch));
    assert_eq!(require_dev(&[&prod, &a]), Err(IdCode::TrustDomainMismatch));
    assert_eq!(require_dev(&[&a, &b]), Err(IdCode::TrustDomainMismatch));
    assert_eq!(require_dev(&[&b, &a]), Err(IdCode::TrustDomainMismatch));
    assert_eq!(require_dev(&[]), Err(IdCode::CertChainInvalid));
}

/// Independent oracle: x509-parser reads the SAN URIs of the same DER with its own ASN.1 decoder. The URIs it finds
/// are exactly the ones written, and the one identity URI among them equals what `svc_uri_of` parsed (rendered back
/// byte for byte).
#[test]
fn oracle_x509_parser_reads_the_same_uris() {
    let ca = ca("svc-issuing-test", &rcgen::PKCS_ECDSA_P384_SHA384);
    let written = vec![admission_uri("dev-t1"), identity_uri("dev-t1")];
    let leaf = LeafSpec::svc(&ca, written.clone()).build();

    let (rest, x) = x509_parser::parse_x509_certificate(leaf.as_ref()).unwrap();
    assert!(rest.is_empty());
    let san = x.subject_alternative_name().unwrap().expect("SAN").value;
    let read: Vec<String> = san
        .general_names
        .iter()
        .filter_map(|g| match g {
            GeneralName::URI(u) => Some((*u).to_owned()),
            _ => None,
        })
        .collect();
    assert_eq!(read, written, "x509-parser sees exactly the written URIs");

    let parsed: SvcUri = svc_uri_of(leaf.as_ref()).unwrap();
    let identities: Vec<&String> = read.iter().filter(|u| u.contains("/role/")).collect();
    assert_eq!(identities.len(), 1);
    assert_eq!(&parsed.to_string(), identities[0]);
    assert_eq!(parsed.trust_domain(), "dev-t1");
}
