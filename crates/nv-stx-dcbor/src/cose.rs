//! The COSE_Sign1 subset of `nvstx-dcbor-v1` (SEAM-02 §3.16b "COSE_Sign1 profile"), over `coset`.
//!
//! - Untagged COSE_Sign1 (RFC 9052 §4.2); the tag 18 form is refused by the strict pass (D3).
//! - Protected header: `alg` (1) = ES256 (-7) or ES384 (-35), required; optionally `content type` (3) as text and
//!   `x5chain` (33) as one bstr or an array of two or more (RFC 9360 §2). No other label.
//! - Unprotected header: an empty map.
//! - Payload embedded (never detached or nil), itself a `nvstx-dcbor-v1` item.
//! - Signature: the fixed-length `r || s` of RFC 9053 §2.1, 64 bytes for ES256 and 96 for ES384; DER is refused.
//! - Verification order: strict decode of the whole object, header checks, signature length, signature, and only
//!   then the strict decode of the payload.
//!
//! The crate holds no key and does no cryptography: the caller's closures sign and verify the Sig_structure bytes
//! (`["Signature1", protected, external_aad, payload]`, RFC 9052 §4.4) that `coset` builds.

use coset::cbor::value::Value;
use coset::{CborSerializable, CoseSign1, Header, ProtectedHeader};

use crate::{DValue, DcborError, MAX_CAP, decode, encode};

/// The signature algorithms of the profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoseAlg {
    /// ECDSA P-256 with SHA-256, COSE `alg` -7.
    Es256,
    /// ECDSA P-384 with SHA-384, COSE `alg` -35.
    Es384,
}

impl CoseAlg {
    /// The COSE `alg` value as the CBOR negative argument `n` of `-1 - n` (-7 is 6, -35 is 34).
    fn nint(self) -> u64 {
        match self {
            CoseAlg::Es256 => 6,
            CoseAlg::Es384 => 34,
        }
    }

    fn from_nint(n: u64) -> Option<Self> {
        match n {
            6 => Some(CoseAlg::Es256),
            34 => Some(CoseAlg::Es384),
            _ => None,
        }
    }

    /// The fixed signature length `r || s` (RFC 9053 §2.1).
    pub fn signature_len(self) -> usize {
        match self {
            CoseAlg::Es256 => 64,
            CoseAlg::Es384 => 96,
        }
    }
}

/// The protected header of a profile COSE_Sign1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sign1Header {
    /// `alg` (label 1).
    pub alg: CoseAlg,
    /// `content type` (label 3), text only in v1.
    pub content_type: Option<String>,
    /// `x5chain` (label 33): DER certificates, leaf first. Empty means absent.
    pub x5chain: Vec<Vec<u8>>,
}

impl Sign1Header {
    /// A header with only `alg`.
    pub fn new(alg: CoseAlg) -> Self {
        Sign1Header {
            alg,
            content_type: None,
            x5chain: Vec::new(),
        }
    }

    fn to_value(&self) -> DValue {
        let mut entries = vec![(DValue::Uint(1), DValue::Nint(self.alg.nint()))];
        if let Some(ct) = &self.content_type {
            entries.push((DValue::Uint(3), DValue::Text(ct.clone())));
        }
        match self.x5chain.as_slice() {
            [] => {}
            [one] => entries.push((DValue::Uint(33), DValue::Bytes(one.clone()))),
            many => entries.push((
                DValue::Uint(33),
                DValue::Array(many.iter().map(|c| DValue::Bytes(c.clone())).collect()),
            )),
        }
        DValue::Map(entries)
    }

    fn from_value(v: &DValue) -> Result<Self, Sign1Error> {
        let DValue::Map(entries) = v else {
            return Err(Sign1Error::ProtectedHeader);
        };
        let mut alg = None;
        let mut content_type = None;
        let mut x5chain = Vec::new();
        for (k, val) in entries {
            match (k, val) {
                (DValue::Uint(1), DValue::Nint(n)) => {
                    alg = Some(CoseAlg::from_nint(*n).ok_or(Sign1Error::UnknownAlg)?);
                }
                (DValue::Uint(1), _) => return Err(Sign1Error::UnknownAlg),
                (DValue::Uint(3), DValue::Text(t)) => content_type = Some(t.clone()),
                (DValue::Uint(33), DValue::Bytes(c)) => x5chain = vec![c.clone()],
                (DValue::Uint(33), DValue::Array(certs)) if certs.len() >= 2 => {
                    for c in certs {
                        let DValue::Bytes(c) = c else {
                            return Err(Sign1Error::ProtectedHeader);
                        };
                        x5chain.push(c.clone());
                    }
                }
                _ => return Err(Sign1Error::ProtectedHeader),
            }
        }
        let alg = alg.ok_or(Sign1Error::UnknownAlg)?;
        Ok(Sign1Header {
            alg,
            content_type,
            x5chain,
        })
    }
}

/// A verified COSE_Sign1: its protected header and its strictly decoded payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified1 {
    /// The protected header the signature covers.
    pub header: Sign1Header,
    /// The payload, decoded under `nvstx-dcbor-v1`.
    pub payload: DValue,
}

/// Why a COSE_Sign1 was refused or could not be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sign1Error {
    /// The whole object is not a `nvstx-dcbor-v1` item (including the tagged form, `Forbidden(Tag)`).
    Encoding(DcborError),
    /// Not a four-element array of bstr, map, bstr, bstr.
    Shape,
    /// The payload is nil (detached), which v1 refuses.
    DetachedPayload,
    /// The protected header is not a strict map of the allowed labels and value types.
    ProtectedHeader,
    /// `alg` is absent or is not ES256 or ES384.
    UnknownAlg,
    /// The unprotected header is not empty.
    UnprotectedNotEmpty,
    /// The signature is not the fixed `r || s` length of its algorithm (a DER signature lands here).
    SignatureLength,
    /// The verifier closure rejected the signature.
    BadSignature,
    /// The signature verified but the payload is not a `nvstx-dcbor-v1` item.
    Payload(DcborError),
    /// The signer closure failed.
    SignerFailed,
    /// `coset` could not build or parse the structure.
    Coset,
}

impl std::fmt::Display for Sign1Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "nvstx-dcbor-v1 COSE_Sign1: {self:?}")
    }
}

impl std::error::Error for Sign1Error {}

/// Build an untagged COSE_Sign1 over `payload` with `header`, signing the Sig_structure with `sign`.
///
/// `sign` receives the Sig_structure bytes and returns the fixed-length `r || s` signature, or `None` on failure.
///
/// # Errors
/// [`Sign1Error::Encoding`] if the payload or header cannot be encoded, [`Sign1Error::SignerFailed`] if `sign`
/// fails, and [`Sign1Error::SignatureLength`] if it returns a signature of the wrong length (for example DER), so
/// this crate never emits an object its own [`verify1`] refuses.
pub fn sign1(
    header: &Sign1Header,
    payload: &DValue,
    external_aad: &[u8],
    sign: impl FnOnce(&[u8]) -> Option<Vec<u8>>,
) -> Result<Vec<u8>, Sign1Error> {
    let protected_bytes = encode(&header.to_value()).map_err(Sign1Error::Encoding)?;
    let payload_bytes = encode(payload).map_err(Sign1Error::Encoding)?;
    // The protected header keeps our deterministic bytes as `original_data`, so the Sig_structure and the output
    // carry exactly them.
    let protected = ProtectedHeader::from_cbor_bstr(Value::Bytes(protected_bytes))
        .map_err(|_| Sign1Error::Coset)?;
    let mut cose = CoseSign1 {
        protected,
        unprotected: Header::default(),
        payload: Some(payload_bytes),
        signature: Vec::new(),
    };
    let tbs = cose.tbs_data(external_aad);
    let signature = sign(&tbs).ok_or(Sign1Error::SignerFailed)?;
    if signature.len() != header.alg.signature_len() {
        return Err(Sign1Error::SignatureLength);
    }
    cose.signature = signature;
    let out = cose.to_vec().map_err(|_| Sign1Error::Coset)?;
    // Self-check: what we emit is itself a strict item.
    decode(&out, MAX_CAP).map_err(Sign1Error::Encoding)?;
    Ok(out)
}

/// Verify an untagged COSE_Sign1 of at most `cap` bytes and return its header and strictly decoded payload.
///
/// `verify` receives the protected header (so the caller can pick the key, for example from `x5chain`), the
/// Sig_structure bytes and the fixed-length signature, and returns whether the signature is valid. The header is
/// still unauthenticated when `verify` runs: a key taken from `x5chain` must first be validated against the
/// caller's own trust anchors (for example a SEAM-13 trust bundle), never trusted because the object names it.
///
/// # Errors
/// The first [`Sign1Error`] in the verification order of the module documentation.
pub fn verify1(
    bytes: &[u8],
    cap: usize,
    external_aad: &[u8],
    verify: impl FnOnce(&Sign1Header, &[u8], &[u8]) -> bool,
) -> Result<Verified1, Sign1Error> {
    // SEAM-02 INV-DM-45: the whole object passes the strict decode before coset sees it (refuses tag 18,
    // non-shortest heads, unsorted maps, trailing bytes).
    let outer = decode(bytes, cap).map_err(Sign1Error::Encoding)?;
    let DValue::Array(parts) = &outer else {
        return Err(Sign1Error::Shape);
    };
    let [
        DValue::Bytes(protected),
        DValue::Map(unprotected),
        payload,
        DValue::Bytes(signature),
    ] = parts.as_slice()
    else {
        return Err(Sign1Error::Shape);
    };
    let payload_bytes = match payload {
        DValue::Bytes(b) => b,
        DValue::Null => return Err(Sign1Error::DetachedPayload),
        _ => return Err(Sign1Error::Shape),
    };
    // SEAM-02 INV-DM-45: the protected header is itself strict and holds only alg, content type and x5chain.
    let header_value = decode(protected, cap).map_err(|_| Sign1Error::ProtectedHeader)?;
    let header = Sign1Header::from_value(&header_value)?;
    // SEAM-02 INV-DM-45: nothing outside the signature's protection in v1.
    if !unprotected.is_empty() {
        return Err(Sign1Error::UnprotectedNotEmpty);
    }
    // SEAM-02 INV-DM-45: the fixed r || s length of the algorithm; DER is refused before any verification.
    if signature.len() != header.alg.signature_len() {
        return Err(Sign1Error::SignatureLength);
    }
    let cose = CoseSign1::from_slice(bytes).map_err(|_| Sign1Error::Coset)?;
    let tbs = cose.tbs_data(external_aad);
    if !verify(&header, &tbs, signature) {
        return Err(Sign1Error::BadSignature);
    }
    // SEAM-02 INV-DM-45: the payload is decoded only after its signature verified.
    let payload = decode(payload_bytes, cap).map_err(Sign1Error::Payload)?;
    Ok(Verified1 { header, payload })
}
