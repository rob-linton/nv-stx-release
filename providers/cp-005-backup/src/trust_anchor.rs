//! S4.18 B3a: the verify route's `trust_anchor`, in one place so its form can change in one place (nv-stx3's SEAM-17
//! ruling, 15 November 2026).
//!
//! The form: an ECDSA P-256 public key as the **standard, padded base64 of its DER SubjectPublicKeyInfo**, exactly
//! [`ANCHOR_TEXT_LEN`] characters. The parse is strict, and anything else is refused (the route answers 400):
//! - the text is exactly 124 characters of the standard alphabet, padding only at the end, and **canonical**: the
//!   decoded bytes re-encode to the same text (no non-zero pad bits);
//! - the DER is exactly `id-ecPublicKey` + `prime256v1` with an uncompressed point and no trailing byte
//!   ([`nv_stx_backup::verify::TrustAnchor::from_spki_der`]);
//! - the point is on the curve (aws-lc-rs parses it as a P-256 public key).
//!
//! There is no PKCS#8, PEM or raw-point fallback: a private key's document, a PEM block and a bare point all have
//! another length or another prefix and are refused. Only the SHA-256 fingerprint of the SPKI DER ([`Anchor::fingerprint_hex`])
//! is ever logged, audited or answered, never the key.

use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, ParsedPublicKey, UnparsedPublicKey};
use nv_stx_backup::verify::{P256_SPKI_LEN, TrailerCrypto, TrustAnchor};

/// The text length of one anchor: the padded base64 of the 91-byte P-256 SPKI DER.
pub const ANCHOR_TEXT_LEN: usize = P256_SPKI_LEN.div_ceil(3) * 4;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Why an anchor text was refused (the route answers 400; the reason is never shown with the text).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorRefused {
    /// Not exactly [`ANCHOR_TEXT_LEN`] characters.
    Length,
    /// Not canonical standard padded base64.
    Base64,
    /// Not an ECDSA P-256 SPKI with an uncompressed point and no trailing byte.
    NotP256Spki,
    /// The point is not on the curve.
    NotOnCurve,
}

/// One parsed anchor: the trust anchor `nv_stx_backup::verify` takes, and its SPKI fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    anchor: TrustAnchor,
    fingerprint: [u8; 32],
}

impl Anchor {
    /// The anchor from its route text (module docs).
    ///
    /// # Errors
    /// [`AnchorRefused`], the first rule the text breaks.
    pub fn parse(text: &str) -> Result<Self, AnchorRefused> {
        if text.len() != ANCHOR_TEXT_LEN {
            return Err(AnchorRefused::Length);
        }
        let der = decode(text).ok_or(AnchorRefused::Base64)?;
        // canonical: one text per key, so the fingerprint names one input
        if encode(&der) != text {
            return Err(AnchorRefused::Base64);
        }
        let anchor = TrustAnchor::from_spki_der(&der).map_err(|_| AnchorRefused::NotP256Spki)?;
        // SEAM-24 INV-BAK-24: a point off the curve is never an anchor
        ParsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, anchor.point())
            .map_err(|_| AnchorRefused::NotOnCurve)?;
        let fingerprint = AwsLc.sha256(anchor.spki_der());
        Ok(Self {
            anchor,
            fingerprint,
        })
    }

    /// The trust anchor.
    #[must_use]
    pub const fn trust_anchor(&self) -> &TrustAnchor {
        &self.anchor
    }

    /// The SHA-256 of the SPKI DER as lowercase hex: the only form of the anchor that is logged or answered.
    #[must_use]
    pub fn fingerprint_hex(&self) -> String {
        self.fingerprint
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
}

/// Standard padded base64 of `b`.
#[must_use]
pub fn encode(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let at = |i: usize| u32::from(c.get(i).copied().unwrap_or(0));
        let n = (at(0) << 16) | (at(1) << 8) | at(2);
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            if i <= c.len() {
                let six = usize::try_from((n >> shift) & 63).unwrap_or(0);
                s.push(char::from(ALPHABET.get(six).copied().unwrap_or(b'A')));
            } else {
                s.push('=');
            }
        }
    }
    s
}

/// The bytes of standard padded base64 `text`, or `None` for anything else (pad bits are checked by the caller's
/// re-encode).
fn decode(text: &str) -> Option<Vec<u8>> {
    let t = text.as_bytes();
    if t.is_empty() || !t.len().is_multiple_of(4) {
        return None;
    }
    let pad = t.iter().rev().take_while(|c| **c == b'=').count();
    if pad > 2 {
        return None;
    }
    let body = t.get(..t.len() - pad)?;
    let mut bits = 0u32;
    let mut n = 0u32;
    let mut out = Vec::with_capacity(t.len() / 4 * 3);
    for c in body {
        let v = ALPHABET.iter().position(|a| a == c)?;
        bits = (bits << 6) | u32::try_from(v).ok()?;
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push(u8::try_from((bits >> n) & 0xff).ok()?);
        }
    }
    Some(out)
}

/// The workspace crypto provider (aws-lc-rs) behind [`nv_stx_backup::verify`], as `nv-stxctl backup verify-object`
/// supplies it.
pub struct AwsLc;

impl TrailerCrypto for AwsLc {
    fn sha256(&self, b: &[u8]) -> [u8; 32] {
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
        let mut out = [0u8; 32];
        out.copy_from_slice(d.as_ref());
        out
    }
    fn verify_es256(&self, point: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
            .verify(msg, sig)
            .is_ok()
    }
}

#[cfg(test)]
#[path = "trust_anchor_tests.rs"]
mod tests;
