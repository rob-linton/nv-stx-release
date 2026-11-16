//! S4.18 B3a, the trust_anchor ruling (nv-stx3, 15 November 2026). Every key is generated at test time; no key text is
//! committed. ALLOW: a P-256 SPKI's canonical padded base64 parses, and its fingerprint is the SHA-256 of the DER.
//! DENY (each refused): a PKCS#8 private-key document, a PEM block, a bare point, URL-safe base64, a non-canonical
//! text (non-zero pad bits), another curve's OID, a compressed point, a point off the curve, and every length but 124.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_backup::verify::P256_SPKI_PREFIX;

use super::*;

fn spki(kp: &EcdsaKeyPair) -> Vec<u8> {
    let mut der = P256_SPKI_PREFIX.to_vec();
    der.extend_from_slice(kp.public_key().as_ref());
    der
}

fn key() -> EcdsaKeyPair {
    EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap()
}

#[test]
fn allow_a_generated_p256_spki_parses_and_names_its_fingerprint() {
    let kp = key();
    let der = spki(&kp);
    let text = encode(&der);
    assert_eq!(text.len(), ANCHOR_TEXT_LEN);
    assert_eq!(ANCHOR_TEXT_LEN, 124);
    let a = Anchor::parse(&text).unwrap();
    assert_eq!(a.trust_anchor().spki_der(), der.as_slice());
    let want: String = AwsLc
        .sha256(&der)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(a.fingerprint_hex(), want);
    assert!(!a.fingerprint_hex().contains(&text));
}

#[test]
fn deny_private_key_pem_raw_and_url_safe_forms() {
    let kp = key();
    let der = spki(&kp);
    // a private key's PKCS#8 document, base64 as the route would carry it
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
        .unwrap();
    assert!(Anchor::parse(&encode(pkcs8.as_ref())).is_err());
    // the same SPKI as a PEM block
    let pem = format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        encode(&der)
    );
    assert_eq!(Anchor::parse(&pem), Err(AnchorRefused::Length));
    // the bare uncompressed point
    assert_eq!(
        Anchor::parse(&encode(kp.public_key().as_ref())),
        Err(AnchorRefused::Length)
    );
    // URL-safe alphabet: forced by swapping the first '+' or '/' if any, else appending is a length refusal anyway
    let text = encode(&der);
    let url = text.replace('+', "-").replace('/', "_");
    if url != text {
        assert_eq!(Anchor::parse(&url), Err(AnchorRefused::Base64));
    }
    for n in [0usize, 123, 125, 128] {
        let t: String = "A".repeat(n);
        assert!(Anchor::parse(&t).is_err(), "{n}");
    }
}

#[test]
fn deny_a_non_canonical_text_another_curve_a_compressed_or_off_curve_point() {
    let der = spki(&key());
    let text = encode(&der);
    // the last data character before "==" carries 4 pad bits; setting one keeps the bytes but not the text
    let mut b = text.clone().into_bytes();
    let i = b.len() - 3;
    let six = ALPHABET.iter().position(|c| *c == b[i]).unwrap();
    b[i] = ALPHABET[six | 1];
    let non_canonical = String::from_utf8(b).unwrap();
    assert_ne!(non_canonical, text);
    assert_eq!(Anchor::parse(&non_canonical), Err(AnchorRefused::Base64));
    // prime256v1's last OID byte (0x07, DER offset 22) changed: another curve
    let mut other_curve = der.clone();
    assert_eq!(other_curve[22], 0x07);
    other_curve[22] ^= 0x01;
    assert_eq!(
        Anchor::parse(&encode(&other_curve)),
        Err(AnchorRefused::NotP256Spki)
    );
    // a compressed point marker
    let mut compressed = der.clone();
    compressed[P256_SPKI_PREFIX.len()] = 0x02;
    assert_eq!(
        Anchor::parse(&encode(&compressed)),
        Err(AnchorRefused::NotP256Spki)
    );
    // a point off the curve: y changed
    let mut off = der;
    let last = off.len() - 1;
    off[last] ^= 0x01;
    assert_eq!(Anchor::parse(&encode(&off)), Err(AnchorRefused::NotOnCurve));
}
