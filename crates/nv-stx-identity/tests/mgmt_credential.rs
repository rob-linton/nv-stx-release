//! WP-D0-09 slice 3, PR 3a: the SEAM-13 §3.6 card management credential (`cert::credential`) and SEAM-23 §3.4.4's
//! redeem digest (`cert::redeem_digest`), both halves. Unit level, in memory; nothing reads a clock (fixed [`NOW`]).
//!
//! Oracles independent of the code under test:
//! * `x509-parser` reads every profile field of a fresh issuance (the issuer is rcgen; the checker is webpki);
//! * a CA and leaves built here with rcgen's own key pairs, not through the issuer, drive the checker's EKU, SAN and
//!   signature refusals, each with an ALLOW built the same way;
//! * `tools/fixture-ref/con_redeem_ref.py` (pyca/cryptography) wrote `tests/vectors/con-redeem-v1.txt` (the digest and
//!   the SAN string) and parses `tests/vectors/con-mgmt-credential-v1.txt`, which this crate's issuer produced
//!   (`crypto-probe mgmt-credential-fixture`); the checker must accept that same committed DER.
//!
//! Every DENY is paired with an ALLOW on the same chain or the same construction.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PublicKeyData, SanType,
    SignatureAlgorithm,
};
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::X509Certificate;

use nv_stx_identity::cert::{
    CertError, CertificateDer, CredentialRefusal, CredentialRequest, IssueTime,
    MGMT_CREDENTIAL_TTL_S, MgmtCredential, SKEW_S, check_mgmt_credential, issue_device_mgmt_ca,
    issue_mgmt_credential, mgmt_credential_uri, mgmt_credential_validity, redeem_digest,
    renew_digest, renew_operation_key,
};
use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
use nv_stx_types::id::{ConsoleBindingId, ConsoleId, NodeId};

/// The issue instant (2026-10-26T…Z), Unix seconds.
const NOW: u64 = 1_793_000_000;
const IDENTITY: &str = "console.example";
const G: u64 = 4;
const INVALID: CredentialRefusal = CredentialRefusal::Id(IdCode::CertChainInvalid);

struct TmpDir(PathBuf);
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A console key store with a card `MK` and a device-management CA key, and the CA certificate.
struct Fx {
    _dir: TmpDir,
    keys: FileKeyStore,
    mk: Vec<u8>,
    console: ConsoleId,
    node: NodeId,
    ca: CertificateDer<'static>,
}

fn fx(tag: &str) -> Fx {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "nvstx-mgmt-credential-{}-{}-{tag}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let keys = FileKeyStore::create(dir.join("keys")).unwrap();
    let mk = keys.generate("mk").unwrap();
    keys.generate("ca").unwrap();
    let console = ConsoleId::from_bytes([0x40; 16]).unwrap();
    let ca = issue_device_mgmt_ca(&keys, "ca", &console, IssueTime(NOW)).unwrap();
    Fx {
        _dir: TmpDir(dir),
        keys,
        mk,
        console,
        node: NodeId::from_bytes([0x42; 16]).unwrap(),
        ca,
    }
}

impl Fx {
    fn request(&self) -> CredentialRequest<'_> {
        CredentialRequest {
            mk_spki: &self.mk,
            console_identity: IDENTITY,
            node_id: &self.node,
            binding_generation: G,
        }
    }

    fn issue(&self) -> MgmtCredential {
        issue_mgmt_credential(
            &self.keys,
            "ca",
            &self.ca,
            &self.console,
            &self.request(),
            IssueTime(NOW),
        )
        .unwrap()
    }

    fn check(
        &self,
        chain: &[CertificateDer<'_>],
        g: u64,
        now: u64,
    ) -> Result<nv_stx_identity::cert::MgmtCredentialFacts, CredentialRefusal> {
        check_mgmt_credential(chain, &self.mk, IDENTITY, &self.node, g, now)
    }
}

fn parse<'a>(der: &'a CertificateDer<'_>) -> X509Certificate<'a> {
    let (rest, c) = x509_parser::parse_x509_certificate(der.as_ref()).unwrap();
    assert!(rest.is_empty(), "no trailing bytes");
    c
}

fn key_id(c: &X509Certificate<'_>, authority: bool) -> Option<Vec<u8>> {
    c.extensions()
        .iter()
        .find_map(|e| match e.parsed_extension() {
            ParsedExtension::SubjectKeyIdentifier(k) if !authority => Some(k.0.to_vec()),
            ParsedExtension::AuthorityKeyIdentifier(a) if authority => {
                a.key_identifier.as_ref().map(|k| k.0.to_vec())
            }
            _ => None,
        })
}

#[test]
fn a_credential_issued_over_mk_passes_the_card_check_until_its_not_after() {
    let f = fx("allow");
    let cred = f.issue();
    assert_eq!(cred.chain.len(), 2);
    assert_eq!(cred.not_after, NOW + MGMT_CREDENTIAL_TTL_S);
    for now in [NOW, NOW + 1, NOW + MGMT_CREDENTIAL_TTL_S] {
        let facts = f.check(&cred.chain, G, now).unwrap();
        assert_eq!(facts.not_after, NOW + MGMT_CREDENTIAL_TTL_S, "at {now}");
        assert_eq!(facts.leaf_sha256, cred.leaf_sha256);
    }
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, cred.chain[0].as_ref());
    assert_eq!(&cred.leaf_sha256[..], d.as_ref());
    // DENY: one second past notAfter
    assert_eq!(
        f.check(&cred.chain, G, NOW + MGMT_CREDENTIAL_TTL_S + 1),
        Err(CredentialRefusal::Id(IdCode::CertExpired))
    );
}

/// The profile, read by x509-parser (independent of rcgen and webpki).
#[test]
fn x509_parser_reads_every_profile_field() {
    let f = fx("profile");
    let cred = f.issue();
    let leaf = parse(&cred.chain[0]);
    let ca = parse(&cred.chain[1]);

    assert_eq!(leaf.version().0, 2, "X.509 v3");
    assert_eq!(leaf.subject().iter().count(), 0, "empty subject");
    assert_eq!(
        leaf.public_key().raw,
        f.mk.as_slice(),
        "the subject key is MK"
    );
    let san = leaf.subject_alternative_name().unwrap().expect("SAN");
    assert!(san.critical, "critical with an empty subject");
    let want = mgmt_credential_uri(IDENTITY, &f.node, G);
    assert_eq!(san.value.general_names, [GeneralName::URI(want.as_str())]);
    assert_eq!(
        want,
        format!(
            "nvstx://mgmt/console/{IDENTITY}/node/{}/binding/{G}",
            f.node.to_text()
        )
    );
    let eku = leaf.extended_key_usage().unwrap().expect("EKU").value;
    assert!(eku.client_auth && !eku.server_auth && !eku.any && eku.other.is_empty());
    let ku = leaf.key_usage().unwrap().expect("keyUsage").value;
    assert!(ku.digital_signature() && !ku.key_cert_sign());
    let bc = leaf.basic_constraints().unwrap().expect("basicConstraints");
    assert!(!bc.value.ca);
    assert_eq!(leaf.validity().not_before.timestamp(), NOW as i64);
    assert_eq!(
        leaf.validity().not_after.timestamp(),
        (NOW + MGMT_CREDENTIAL_TTL_S) as i64
    );
    assert_eq!(leaf.issuer(), ca.subject());
    assert_eq!(key_id(&leaf, true), key_id(&ca, false), "AKI names the CA");
    assert_eq!(leaf.raw_serial().len(), 16);
    assert_eq!(leaf.raw_serial()[0] & 0x80, 0);
    assert_eq!(
        leaf.signature_algorithm.algorithm.to_id_string(),
        "1.2.840.10045.4.3.2",
        "ecdsa-with-SHA256"
    );

    assert_eq!(
        ca.subject().to_string(),
        format!("CN=device-mgmt-ca.{}", f.console.to_text())
    );
    assert_eq!(ca.issuer(), ca.subject());
    let bc = ca.basic_constraints().unwrap().expect("basicConstraints");
    assert!(bc.critical && bc.value.ca && bc.value.path_len_constraint == Some(0));
    let ku = ca.key_usage().unwrap().expect("keyUsage").value;
    assert!(ku.key_cert_sign() && !ku.digital_signature());
    assert_eq!(
        ca.public_key().raw,
        f.keys.public_key_spki("ca").unwrap().as_slice()
    );
    assert_ne!(ca.public_key().raw, f.mk.as_slice());
    assert_eq!(ca.validity().not_before.timestamp(), (NOW - SKEW_S) as i64);
    assert_eq!(ca.validity().not_after.timestamp(), 253_402_300_799);
}

#[test]
fn a_credential_for_another_mk_is_refused() {
    let f = fx("spki");
    let other = fx("spki-other");
    let cred = f.issue();
    // ALLOW: this card's MK
    assert!(f.check(&cred.chain, G, NOW).is_ok());
    // DENY: another card's MK
    assert_eq!(
        check_mgmt_credential(&cred.chain, &other.mk, IDENTITY, &f.node, G, NOW),
        Err(INVALID)
    );
}

#[test]
fn the_san_binding_console_and_node_are_checked() {
    let f = fx("san");
    let cred = f.issue();
    // ALLOW: at g
    assert!(f.check(&cred.chain, G, NOW).is_ok());
    // DENY: another binding generation is CON_OWNER_CONFLICT
    for g in [G - 1, G + 1, 1, u64::MAX] {
        let r = f.check(&cred.chain, g, NOW);
        assert_eq!(r, Err(CredentialRefusal::BindingGeneration), "g {g}");
        assert_eq!(r.unwrap_err().code(), "CON_OWNER_CONFLICT");
    }
    // DENY: another console or node is CON_WRONG_CONSOLE
    let r = check_mgmt_credential(&cred.chain, &f.mk, "console.other", &f.node, G, NOW);
    assert_eq!(r, Err(CredentialRefusal::ConsoleOrNode));
    assert_eq!(r.unwrap_err().code(), "CON_WRONG_CONSOLE");
    let r = check_mgmt_credential(&cred.chain, &f.mk, "console.exampl", &f.node, G, NOW);
    assert_eq!(
        r,
        Err(CredentialRefusal::ConsoleOrNode),
        "a prefix of the identity"
    );
    let other = NodeId::from_bytes([0x43; 16]).unwrap();
    let r = check_mgmt_credential(&cred.chain, &f.mk, IDENTITY, &other, G, NOW);
    assert_eq!(r, Err(CredentialRefusal::ConsoleOrNode));
}

#[test]
fn a_leaf_the_delivered_ca_did_not_sign_is_refused() {
    let f = fx("signer");
    let other = fx("signer-other");
    let cred = f.issue();
    // ALLOW: [leaf, its CA]
    assert!(f.check(&cred.chain, G, NOW).is_ok());
    // DENY: [leaf, a CA of another console key with the same name], at the card's clock and with the clock behind
    let swapped = [cred.chain[0].clone(), other.ca.clone()];
    assert_eq!(f.check(&swapped, G, NOW), Err(INVALID));
    assert_eq!(f.check(&swapped, G, NOW - 3600), Err(INVALID));
    // DENY: a flipped signature byte
    let mut tampered = cred.chain[0].as_ref().to_vec();
    let n = tampered.len();
    tampered[n - 2] ^= 0x01;
    assert_eq!(
        f.check(
            &[CertificateDer::from(tampered), cred.chain[1].clone()],
            G,
            NOW
        ),
        Err(INVALID)
    );
}

#[test]
fn the_chain_is_exactly_leaf_then_ca() {
    let f = fx("shape");
    let cred = f.issue();
    let (leaf, ca) = (cred.chain[0].clone(), cred.chain[1].clone());
    // ALLOW
    assert!(f.check(&[leaf.clone(), ca.clone()], G, NOW).is_ok());
    // DENY: reversed, length 0, 1 and 3
    assert_eq!(f.check(&[ca.clone(), leaf.clone()], G, NOW), Err(INVALID));
    assert_eq!(f.check(&[], G, NOW), Err(INVALID));
    assert_eq!(f.check(std::slice::from_ref(&leaf), G, NOW), Err(INVALID));
    assert_eq!(f.check(&[leaf, ca.clone(), ca], G, NOW), Err(INVALID));
}

#[test]
fn an_expired_leaf_is_refused_and_a_card_clock_behind_the_console_is_not() {
    let f = fx("time");
    let cred = f.issue();
    // DENY: past notAfter
    assert_eq!(
        f.check(&cred.chain, G, NOW + MGMT_CREDENTIAL_TTL_S + 1),
        Err(CredentialRefusal::Id(IdCode::CertExpired))
    );
    assert_eq!(
        f.check(&cred.chain, G, u64::MAX).unwrap_err().code(),
        "ID_CERT_EXPIRED"
    );
    // ALLOW: at notAfter, and with the card's clock an hour (or a year) behind the console's (OQ-14)
    for now in [NOW + MGMT_CREDENTIAL_TTL_S, NOW - 3600, NOW - 365 * 86_400] {
        let facts = f.check(&cred.chain, G, now).unwrap();
        assert_eq!(facts.not_after, NOW + MGMT_CREDENTIAL_TTL_S, "at {now}");
    }
}

/// The card's MK as rcgen's subject key, for leaves built here outside the issuer.
struct Mk(Vec<u8>);
impl PublicKeyData for Mk {
    fn der_bytes(&self) -> &[u8] {
        &self.0[26..]
    }
    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

/// A CA and a leaf over `mk` built here with rcgen key pairs: `eku` and `sans` vary; the leaf is CA:false; validity
/// NOW .. NOW + 7 d.
fn foreign_chain(
    mk: &[u8],
    eku: Vec<ExtendedKeyUsagePurpose>,
    sans: Vec<String>,
) -> Vec<CertificateDer<'static>> {
    foreign_chain_ca(mk, eku, sans, IsCa::ExplicitNoCa)
}

/// [`foreign_chain`] with the leaf's basicConstraints `leaf_ca`.
fn foreign_chain_ca(
    mk: &[u8],
    eku: Vec<ExtendedKeyUsagePurpose>,
    sans: Vec<String>,
    leaf_ca: IsCa,
) -> Vec<CertificateDer<'static>> {
    let epoch = rcgen::date_time_ymd(1970, 1, 1);
    let at = |s: u64| {
        epoch
            .checked_add(std::time::Duration::from_secs(s).try_into().unwrap())
            .unwrap()
    };
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "test-ca");
    ca_p.distinguished_name = dn;
    ca_p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    ca_p.not_before = at(NOW - 300);
    ca_p.not_after = at(NOW + 10 * MGMT_CREDENTIAL_TTL_S);
    let ca_cert = ca_p.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_p, ca_key);
    let mut p = CertificateParams::default();
    p.distinguished_name = DistinguishedName::new();
    p.is_ca = leaf_ca;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = eku;
    p.subject_alt_names = sans
        .into_iter()
        .map(|s| SanType::URI(s.try_into().unwrap()))
        .collect();
    p.not_before = at(NOW);
    p.not_after = at(NOW + MGMT_CREDENTIAL_TTL_S);
    let leaf = p.signed_by(&Mk(mk.to_vec()), &issuer).unwrap();
    vec![leaf.into(), ca_cert.into()]
}

#[test]
fn eku_and_san_shape_are_checked_on_leaves_built_outside_the_issuer() {
    let f = fx("foreign");
    let uri = mgmt_credential_uri(IDENTITY, &f.node, G);
    // ALLOW: a clientAuth leaf with exactly the URI, from a CA built here
    let ok = foreign_chain(
        &f.mk,
        vec![ExtendedKeyUsagePurpose::ClientAuth],
        vec![uri.clone()],
    );
    assert_eq!(
        f.check(&ok, G, NOW).unwrap().not_after,
        NOW + MGMT_CREDENTIAL_TTL_S
    );
    // DENY (nv-stx7's SEAM-13 ruling): an EKU that is not clientAuth, another purpose only (serverAuth, codeSigning)
    // or missing, is ID_CERT_CHAIN_INVALID
    let server = foreign_chain(
        &f.mk,
        vec![ExtendedKeyUsagePurpose::ServerAuth],
        vec![uri.clone()],
    );
    assert_eq!(f.check(&server, G, NOW), Err(INVALID));
    let code_signing = foreign_chain(
        &f.mk,
        vec![ExtendedKeyUsagePurpose::CodeSigning],
        vec![uri.clone()],
    );
    assert_eq!(f.check(&code_signing, G, NOW), Err(INVALID));
    let none = foreign_chain(&f.mk, Vec::new(), vec![uri.clone()]);
    assert_eq!(f.check(&none, G, NOW), Err(INVALID));
    // DENY (nv-stx7's SEAM-13 ruling): a leaf with basicConstraints CA:true, otherwise the ALLOW leaf above, is
    // ID_CERT_CHAIN_INVALID
    for ca in [
        IsCa::Ca(BasicConstraints::Unconstrained),
        IsCa::Ca(BasicConstraints::Constrained(0)),
    ] {
        let ca_leaf = foreign_chain_ca(
            &f.mk,
            vec![ExtendedKeyUsagePurpose::ClientAuth],
            vec![uri.clone()],
            ca,
        );
        assert_eq!(f.check(&ca_leaf, G, NOW), Err(INVALID));
    }
    // DENY: no URI, two URIs
    let client = || vec![ExtendedKeyUsagePurpose::ClientAuth];
    let no_uri = foreign_chain(&f.mk, client(), Vec::new());
    assert_eq!(
        f.check(&no_uri, G, NOW),
        Err(CredentialRefusal::ConsoleOrNode)
    );
    let two = foreign_chain(&f.mk, client(), vec![uri.clone(), uri]);
    assert_eq!(f.check(&two, G, NOW), Err(CredentialRefusal::ConsoleOrNode));
}

#[test]
fn the_issuer_refuses_requests_outside_the_profile() {
    let f = fx("issuer");
    let other = fx("issuer-other");
    // ALLOW
    assert!(f.issue().chain.len() == 2);
    let issue = |r: &CredentialRequest<'_>, ca: &CertificateDer<'_>| {
        issue_mgmt_credential(&f.keys, "ca", ca, &f.console, r, IssueTime(NOW))
    };
    // DENY: generation 0, identities the URI segment cannot carry, a key that is not a P-256 SPKI
    for (tag, r) in [
        (
            "g0",
            CredentialRequest {
                binding_generation: 0,
                ..f.request()
            },
        ),
        (
            "empty",
            CredentialRequest {
                console_identity: "",
                ..f.request()
            },
        ),
        (
            "slash",
            CredentialRequest {
                console_identity: "a/b",
                ..f.request()
            },
        ),
        (
            "space",
            CredentialRequest {
                console_identity: "a b",
                ..f.request()
            },
        ),
        (
            "query",
            CredentialRequest {
                console_identity: "a?b",
                ..f.request()
            },
        ),
    ] {
        assert!(
            matches!(issue(&r, &f.ca), Err(CertError::Encode(_))),
            "{tag}"
        );
    }
    let short = &f.mk[..f.mk.len() - 1];
    assert!(matches!(
        issue(
            &CredentialRequest {
                mk_spki: short,
                ..f.request()
            },
            &f.ca
        ),
        Err(CertError::BadSpki)
    ));
    // DENY: a CA certificate that is not this CA key's: the issuer's own check refuses its output
    assert!(matches!(
        issue(&f.request(), &other.ca),
        Err(CertError::Encode(_))
    ));
    // DENY: a CA key the store does not hold
    assert!(matches!(
        issue_mgmt_credential(
            &f.keys,
            "absent",
            &f.ca,
            &f.console,
            &f.request(),
            IssueTime(NOW)
        ),
        Err(CertError::KeyStore(_))
    ));
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// `tools/fixture-ref/con_redeem_ref.py` vectors: the redeem digest and the SAN string.
#[test]
fn the_redeem_digest_and_the_san_equal_the_reference_vectors() {
    let text = include_str!("vectors/con-redeem-v1.txt");
    let (mut redeems, mut sans) = (0, 0);
    for line in text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let f: Vec<&str> = line.split(' ').collect();
        match f[0] {
            "redeem" => {
                let dz: [u8; 16] = unhex(f[1]).try_into().unwrap();
                let nonce: [u8; 32] = unhex(f[2]).try_into().unwrap();
                let seq: u64 = f[3].parse().unwrap();
                assert_eq!(
                    redeem_digest(&dz, &nonce, seq).to_vec(),
                    unhex(f[4]),
                    "{line}"
                );
                // DENY: the neighbouring poll_seq gives another digest
                assert_ne!(redeem_digest(&dz, &nonce, seq ^ 1).to_vec(), unhex(f[4]));
                redeems += 1;
            }
            "san" => {
                let node = NodeId::from_bytes(unhex(f[2]).try_into().unwrap()).unwrap();
                let g: u64 = f[3].parse().unwrap();
                assert_eq!(mgmt_credential_uri(f[1], &node, g), f[4], "{line}");
                sans += 1;
            }
            other => panic!("unknown vector line {other}"),
        }
    }
    assert_eq!((redeems, sans), (5, 3));
}

/// `tools/fixture-ref/con_channel_ref.py --print-renew` vectors (hashlib, written from SEAM-23 §3.6.1 and owner
/// rulings RN-2/RN-3): the renew proof digest and the renew `operation_key`.
#[test]
fn the_renew_digest_and_operation_key_equal_the_reference_vectors() {
    let text = include_str!("vectors/con-renew-v1.txt");
    let (mut digests, mut keys) = (0, 0);
    for line in text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let f: Vec<&str> = line.split(' ').collect();
        match f[0] {
            "renew-digest" => {
                let node: [u8; 16] = unhex(f[1]).try_into().unwrap();
                let session: [u8; 16] = unhex(f[2]).try_into().unwrap();
                let nonce: [u8; 32] = unhex(f[3]).try_into().unwrap();
                let g: u64 = f[4].parse().unwrap();
                assert_eq!(
                    renew_digest(&node, &session, &nonce, g).to_vec(),
                    unhex(f[5]),
                    "{line}"
                );
                // DENY: each input is bound; changing one byte of any of them changes the digest
                assert_ne!(
                    renew_digest(&node, &session, &nonce, g ^ 1).to_vec(),
                    unhex(f[5])
                );
                assert_ne!(
                    renew_digest(&session, &node, &nonce, g).to_vec(),
                    unhex(f[5])
                );
                let mut other = nonce;
                other[31] ^= 1;
                assert_ne!(
                    renew_digest(&node, &session, &other, g).to_vec(),
                    unhex(f[5])
                );
                // the redeem digest of the same bytes is domain-separated from it
                assert_ne!(redeem_digest(&node, &nonce, g).to_vec(), unhex(f[5]));
                digests += 1;
            }
            "renew-okey" => {
                let binding =
                    ConsoleBindingId::from_bytes(unhex(f[1]).try_into().unwrap()).unwrap();
                let g: u64 = f[2].parse().unwrap();
                let key = renew_operation_key(&binding, g);
                assert_eq!(key, f[3], "{line}");
                // a retry of the same renewal reuses the key; the next generation gets another
                assert_eq!(renew_operation_key(&binding, g), key);
                assert_ne!(renew_operation_key(&binding, g.wrapping_add(1)), key);
                keys += 1;
            }
            other => panic!("unknown vector line {other}"),
        }
    }
    assert_eq!((digests, keys), (4, 3));
}

/// The committed credential this crate's issuer produced (`crypto-probe mgmt-credential-fixture`), which the pyca
/// reference parses: the card check accepts it at its issue time and refuses it past its notAfter.
#[test]
fn the_committed_rust_issued_credential_passes_the_card_check() {
    let text = include_str!("vectors/con-mgmt-credential-v1.txt");
    let field = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(&format!("{k} ")))
            .unwrap_or_else(|| panic!("fixture field {k}"))
            .to_owned()
    };
    let node = NodeId::from_bytes(unhex(&field("node_id")).try_into().unwrap()).unwrap();
    let g: u64 = field("binding_generation").parse().unwrap();
    let issued: u64 = field("issued_at").parse().unwrap();
    let mk = unhex(&field("mk_spki"));
    let chain = [
        CertificateDer::from(unhex(&field("leaf"))),
        CertificateDer::from(unhex(&field("ca"))),
    ];
    let ci = field("console_identity");
    // ALLOW
    let facts = check_mgmt_credential(&chain, &mk, &ci, &node, g, issued).unwrap();
    assert_eq!(facts.not_after, issued + MGMT_CREDENTIAL_TTL_S);
    // DENY: past notAfter; another generation
    assert_eq!(
        check_mgmt_credential(
            &chain,
            &mk,
            &ci,
            &node,
            g,
            issued + MGMT_CREDENTIAL_TTL_S + 1
        ),
        Err(CredentialRefusal::Id(IdCode::CertExpired))
    );
    assert_eq!(
        check_mgmt_credential(&chain, &mk, &ci, &node, g + 1, issued),
        Err(CredentialRefusal::BindingGeneration)
    );
    // the fixture's CA key is recorded and is not MK
    let ca_spki = unhex(&field("ca_spki"));
    assert_ne!(ca_spki, mk);
    assert!(
        chain[1]
            .as_ref()
            .windows(ca_spki.len())
            .any(|w| w == ca_spki)
    );
}

/// SEAM-23 RN-7's accessor: the leaf's own window, as issued, and as x509-parser (independent of webpki) reads it;
/// no window for a chain that is not `[leaf, its CA]`.
#[test]
fn the_credential_validity_is_the_leaf_s_own_window() {
    let f = fx("validity");
    let other = fx("validity-other");
    let cred = f.issue();
    let (leaf, ca) = (cred.chain[0].clone(), cred.chain[1].clone());
    let x = parse(&leaf);
    let window = (
        u64::try_from(x.validity().not_before.timestamp()).unwrap(),
        u64::try_from(x.validity().not_after.timestamp()).unwrap(),
    );
    assert_eq!(window, (NOW, NOW + MGMT_CREDENTIAL_TTL_S));
    assert_eq!(mgmt_credential_validity(&cred.chain), Some(window));
    // none: reversed, a lone leaf, three entries, another console key's CA, a flipped signature byte
    assert_eq!(mgmt_credential_validity(&[ca.clone(), leaf.clone()]), None);
    assert_eq!(mgmt_credential_validity(std::slice::from_ref(&leaf)), None);
    assert_eq!(
        mgmt_credential_validity(&[leaf.clone(), ca.clone(), ca.clone()]),
        None
    );
    assert_eq!(
        mgmt_credential_validity(&[leaf.clone(), other.ca.clone()]),
        None
    );
    let mut tampered = leaf.as_ref().to_vec();
    let n = tampered.len();
    tampered[n - 2] ^= 0x01;
    assert_eq!(
        mgmt_credential_validity(&[CertificateDer::from(tampered), ca]),
        None
    );
}
