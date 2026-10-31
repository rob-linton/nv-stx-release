//! DSSE v1 envelopes (SEAM-19 §3.15; `schemas/formats/dsse-artifact-statement.v1.schema.json`): strict base64, the
//! pre-authentication encoding, signature verification through `aws-lc-rs`, and the statement payloads.

use crate::manifest::{ArtifactKind, key_id_ok};
use crate::trust::{SigAlg, TrustKeyRef};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};

/// Release-statement payload type.
pub const RELEASE_STATEMENT_TYPE: &str = "application/vnd.nv-stx.release-statement.v1+json";
/// Build-provenance payload type (in-toto Statement v1).
pub const PROVENANCE_TYPE: &str = "application/vnd.in-toto+json";

/// One signature of an envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeSignature {
    pub keyid: String,
    pub sig: String,
}

/// A DSSE envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    pub payload: String,
    pub signatures: Vec<EnvelopeSignature>,
}

impl Envelope {
    /// Shape rules of the envelope schema (type, base64 fields, 1..=8 signatures, key IDs).
    pub fn validate_shape(&self) -> Result<(), String> {
        if self.payload_type != RELEASE_STATEMENT_TYPE && self.payload_type != PROVENANCE_TYPE {
            return Err(format!("payloadType {:?} not allowed", self.payload_type));
        }
        if self.payload.len() > 65_536 || b64_decode(&self.payload).is_none() {
            return Err("payload is not standard base64".into());
        }
        if self.signatures.is_empty() || self.signatures.len() > 8 {
            return Err("1..=8 signatures required".into());
        }
        for s in &self.signatures {
            if !key_id_ok(&s.keyid) || s.sig.len() > 65_536 || b64_decode(&s.sig).is_none() {
                return Err("malformed signature entry".into());
            }
        }
        Ok(())
    }

    /// The decoded payload (shape already validated).
    pub fn payload_bytes(&self) -> Option<Vec<u8>> {
        b64_decode(&self.payload)
    }
}

/// `PAE(type, body) = "DSSEv1" SP LEN(type) SP type SP LEN(body) SP body`.
pub fn pae(payload_type: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

/// Verifies `sig` over `msg` with `key`. ML-DSA-65 keys are never admitted in this version (SEAM-19 §3.15), so they
/// return `None` (not admitted), which is distinct from `Some(false)` (a bad signature).
pub fn verify_signature(key: &TrustKeyRef, msg: &[u8], sig: &[u8]) -> Option<bool> {
    let alg: &dyn aws_lc_rs::signature::VerificationAlgorithm = match key.alg {
        SigAlg::Ed25519 => &ED25519,
        SigAlg::EcdsaP256Sha256 => &ECDSA_P256_SHA256_ASN1,
        SigAlg::MlDsa65 => return None,
    };
    Some(
        UnparsedPublicKey::new(alg, &key.public_key)
            .verify(msg, sig)
            .is_ok(),
    )
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding, no whitespace (the schemas' pattern).
pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(4) {
        return None;
    }
    let val = |c: u8| -> Option<u32> {
        B64.iter()
            .position(|&a| a == c)
            .and_then(|p| u32::try_from(p).ok())
    };
    let mut out = Vec::new();
    let chunks = b.as_chunks::<4>().0;
    let last_index = chunks.len().checked_sub(1);
    for (i, q) in chunks.iter().enumerate() {
        let last = Some(i) == last_index;
        let pad = q.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return None;
        }
        let data_chars = 4usize.saturating_sub(pad);
        let mut acc: u32 = 0;
        for (j, &c) in q.iter().enumerate() {
            let v = if j >= data_chars { 0 } else { val(c)? };
            acc = (acc << 6) | v;
        }
        let bytes = acc.to_be_bytes();
        let end = 4usize.saturating_sub(pad); // bytes 1..end are the 3 - pad decoded bytes
        out.extend_from_slice(bytes.get(1..end)?);
    }
    Some(out)
}

/// Standard base64 with padding.
pub fn b64_encode(data: &[u8]) -> String {
    let sym = |i: u32| {
        char::from(
            B64.get(usize::try_from(i & 63).unwrap_or(0))
                .copied()
                .unwrap_or(b'A'),
        )
    };
    let mut s = String::new();
    for c in data.chunks(3) {
        let b0 = u32::from(c.first().copied().unwrap_or(0));
        let b1 = u32::from(c.get(1).copied().unwrap_or(0));
        let b2 = u32::from(c.get(2).copied().unwrap_or(0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        s.push(sym(n >> 18));
        s.push(sym(n >> 12));
        s.push(if c.len() > 1 { sym(n >> 6) } else { '=' });
        s.push(if c.len() > 2 { sym(n) } else { '=' });
    }
    s
}

/// The release-statement payload (its JCS bytes are what the publisher signs).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseStatement {
    pub schema: String,
    pub artifact_digest: String,
    pub artifact_kind: ArtifactKind,
    pub name: String,
    pub version: String,
    pub security_version: u32,
    pub release_id: String,
}

/// Release-statement schema tag.
pub const RELEASE_STATEMENT_SCHEMA: &str = "nv-stx.release-statement.v1";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pae_matches_the_dsse_example() {
        assert_eq!(
            pae("http://example.com/HelloWorld", b"hello world"),
            b"DSSEv1 29 http://example.com/HelloWorld 11 hello world"
        );
    }

    #[test]
    fn base64_round_trip_and_strictness() {
        for data in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
            assert_eq!(b64_decode(&b64_encode(data)).as_deref(), Some(data));
        }
        assert_eq!(b64_encode(b"foobar"), "Zm9vYmFy");
        for bad in ["Zm9", "Zm9v YmFy", "Zm=9", "Z===", "Zm9v\n", "Zg==Zg=="] {
            assert!(b64_decode(bad).is_none(), "{bad:?}");
        }
    }
}
