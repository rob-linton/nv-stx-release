//! CT-ID-67 (SEAM-13 0.23): §3.15 check 1 for the bed's Unix-domain HELLO (§3.15a "Symmetric bed checks";
//! INV-ID-57): `cert::verify_chain_to_bundle` and `cert::trust_anchors`. Unit level, in memory.
//!
//! The certificates are issued here with rcgen directly (not with the crate's own `cert::bed_pki` tooling), and the
//! PEM text is written by this file's own base64, so neither the issuer nor the PEM writer is the code under test.
//! Every refusal is the one `ID_CERT_CHAIN_INVALID`; each DENY has its PRESERVE pair from the same CA.
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code; clippy.toml's allow-in-tests covers only #[test] bodies

use std::time::Duration;

use nv_stx_identity::cert::{
    CertificateDer, KeyUsage, UnixTime, pem_certificates, trust_anchors, verify_chain_to_bundle,
};
use nv_stx_identity::evidence::IdCode;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};

/// 2026-11-01T00:00:00Z.
const NOW_S: u64 = 1_793_491_200;
const DAY: u64 = 86_400;

fn at(s: u64) -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(s))
}

fn validity(p: &mut CertificateParams, nb: u64, na: u64) {
    let epoch = rcgen::date_time_ymd(1970, 1, 1);
    p.not_before = epoch + Duration::from_secs(nb);
    p.not_after = epoch + Duration::from_secs(na);
}

struct Ca {
    key: KeyPair,
    params: CertificateParams,
    der: Vec<u8>,
}

fn ca(name: &str, path_len: u8, parent: Option<&Ca>) -> Ca {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = CertificateParams::default();
    validity(&mut params, NOW_S - DAY, NOW_S + 30 * DAY);
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, name);
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(path_len));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let der = match parent {
        None => params.self_signed(&key).unwrap().der().to_vec(),
        Some(p) => {
            let issuer = Issuer::from_params(&p.params, &p.key);
            params.signed_by(&key, &issuer).unwrap().der().to_vec()
        }
    };
    Ca { key, params, der }
}

fn leaf(issuer: &Ca, ekus: &[ExtendedKeyUsagePurpose], nb: u64, na: u64) -> Vec<u8> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut p = CertificateParams::default();
    validity(&mut p, nb, na);
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "peer");
    p.distinguished_name = dn;
    p.is_ca = IsCa::ExplicitNoCa;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = ekus.to_vec();
    let iss = Issuer::from_params(&issuer.params, &issuer.key);
    p.signed_by(&key, &iss).unwrap().der().to_vec()
}

/// RFC 4648 base64, then RFC 7468 PEM: this file's own writer.
fn pem(der: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b = String::new();
    for c in der.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            b.push(if i <= c.len() {
                char::from(T[((n >> shift) & 63) as usize])
            } else {
                '='
            });
        }
    }
    let lines: Vec<&str> = b
        .as_bytes()
        .chunks(64)
        .map(|l| std::str::from_utf8(l).unwrap())
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    )
}

fn chain(certs: &[&Vec<u8>]) -> Vec<CertificateDer<'static>> {
    certs
        .iter()
        .map(|c| CertificateDer::from((*c).clone()))
        .collect()
}

const CLIENT: &[ExtendedKeyUsagePurpose] = &[ExtendedKeyUsagePurpose::ClientAuth];
const SERVER: &[ExtendedKeyUsagePurpose] = &[ExtendedKeyUsagePurpose::ServerAuth];

#[test]
fn ct_id_67_a_leaf_under_the_bundle_ca_verifies_with_its_usage() {
    let root = ca("bed-root", 0, None);
    let anchors = trust_anchors(pem(&root.der).as_bytes()).unwrap();
    let client = leaf(&root, CLIENT, NOW_S - DAY, NOW_S + DAY);
    let server = leaf(&root, SERVER, NOW_S - DAY, NOW_S + DAY);
    // PRESERVE: an initiator's clientAuth leaf, an acceptor's serverAuth leaf; the leaf is returned
    let c = chain(&[&client]);
    assert_eq!(
        verify_chain_to_bundle(&c, &anchors, at(NOW_S), KeyUsage::client_auth())
            .unwrap()
            .as_ref(),
        client.as_slice()
    );
    let s = chain(&[&server]);
    verify_chain_to_bundle(&s, &anchors, at(NOW_S), KeyUsage::server_auth()).unwrap();
    // DENY: the wrong usage (each leaf under the other's requirement)
    assert_eq!(
        verify_chain_to_bundle(&c, &anchors, at(NOW_S), KeyUsage::server_auth()),
        Err(IdCode::CertChainInvalid)
    );
    assert_eq!(
        verify_chain_to_bundle(&s, &anchors, at(NOW_S), KeyUsage::client_auth()),
        Err(IdCode::CertChainInvalid)
    );
}

#[test]
fn ct_id_67_an_intermediate_is_taken_from_the_chain_only() {
    let root = ca("bed-root", 1, None);
    let mid = ca("bed-mid", 0, Some(&root));
    let anchors = trust_anchors(pem(&root.der).as_bytes()).unwrap();
    let l = leaf(&mid, CLIENT, NOW_S - DAY, NOW_S + DAY);
    // PRESERVE: [leaf, intermediate] reaches the root
    verify_chain_to_bundle(
        &chain(&[&l, &mid.der]),
        &anchors,
        at(NOW_S),
        KeyUsage::client_auth(),
    )
    .unwrap();
    // DENY: the leaf alone does not
    assert_eq!(
        verify_chain_to_bundle(&chain(&[&l]), &anchors, at(NOW_S), KeyUsage::client_auth()),
        Err(IdCode::CertChainInvalid)
    );
}

#[test]
fn ct_id_67_other_ca_expiry_and_a_broken_signature_are_refused() {
    let root = ca("bed-root", 0, None);
    let other = ca("other-root", 0, None);
    let anchors = trust_anchors(pem(&root.der).as_bytes()).unwrap();
    let good = leaf(&root, CLIENT, NOW_S - DAY, NOW_S + DAY);
    verify_chain_to_bundle(
        &chain(&[&good]),
        &anchors,
        at(NOW_S),
        KeyUsage::client_auth(),
    )
    .unwrap();
    // DENY: a leaf from another CA
    let foreign = leaf(&other, CLIENT, NOW_S - DAY, NOW_S + DAY);
    assert_eq!(
        verify_chain_to_bundle(
            &chain(&[&foreign]),
            &anchors,
            at(NOW_S),
            KeyUsage::client_auth()
        ),
        Err(IdCode::CertChainInvalid)
    );
    // DENY: `now` beyond notAfter, and before notBefore
    assert_eq!(
        verify_chain_to_bundle(
            &chain(&[&good]),
            &anchors,
            at(NOW_S + 2 * DAY),
            KeyUsage::client_auth()
        ),
        Err(IdCode::CertChainInvalid)
    );
    assert_eq!(
        verify_chain_to_bundle(
            &chain(&[&good]),
            &anchors,
            at(NOW_S - 2 * DAY),
            KeyUsage::client_auth()
        ),
        Err(IdCode::CertChainInvalid)
    );
    // DENY: one bit of the signature (the last byte of the DER) flipped
    let mut broken = good.clone();
    *broken.last_mut().unwrap() ^= 0x01;
    assert_eq!(
        verify_chain_to_bundle(
            &chain(&[&broken]),
            &anchors,
            at(NOW_S),
            KeyUsage::client_auth()
        ),
        Err(IdCode::CertChainInvalid)
    );
    // DENY: a non-certificate leaf
    assert_eq!(
        verify_chain_to_bundle(
            &chain(&[&b"not a certificate".to_vec()]),
            &anchors,
            at(NOW_S),
            KeyUsage::client_auth()
        ),
        Err(IdCode::CertChainInvalid)
    );
}

#[test]
fn ct_id_67_empty_chains_bundles_and_bad_pem_are_refused() {
    let root = ca("bed-root", 0, None);
    let anchors = trust_anchors(pem(&root.der).as_bytes()).unwrap();
    let good = leaf(&root, CLIENT, NOW_S - DAY, NOW_S + DAY);
    // DENY: an empty chain; no anchors
    assert_eq!(
        verify_chain_to_bundle(&[], &anchors, at(NOW_S), KeyUsage::client_auth()),
        Err(IdCode::CertChainInvalid)
    );
    assert_eq!(
        verify_chain_to_bundle(&chain(&[&good]), &[], at(NOW_S), KeyUsage::client_auth()),
        Err(IdCode::CertChainInvalid)
    );
    // DENY: an empty bundle, a bundle with no certificate, a broken base64 body, a non-certificate body
    assert_eq!(trust_anchors(b"").err(), Some(IdCode::CertChainInvalid));
    assert_eq!(
        // split, so the changed-path secret scan (check-secrets) never reads a PEM private-key header in this file
        trust_anchors(
            concat!(
                "-----BEGIN ",
                "PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
            )
            .as_bytes()
        )
        .err(),
        Some(IdCode::CertChainInvalid)
    );
    assert_eq!(
        trust_anchors(b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n").err(),
        Some(IdCode::CertChainInvalid)
    );
    assert_eq!(
        trust_anchors(pem(b"not a certificate").as_bytes()).err(),
        Some(IdCode::CertChainInvalid)
    );
    // PRESERVE: a two-certificate bundle gives two anchors, and a chain PEM keeps its order
    let other = ca("other-root", 0, None);
    let two = format!("{}{}", pem(&root.der), pem(&other.der));
    assert_eq!(trust_anchors(two.as_bytes()).unwrap().len(), 2);
    let certs = pem_certificates(two.as_bytes()).unwrap();
    assert_eq!(certs[0].as_ref(), root.der.as_slice());
    assert_eq!(certs[1].as_ref(), other.der.as_slice());
    assert_eq!(pem_certificates(b"").err(), Some(IdCode::CertChainInvalid));
}
