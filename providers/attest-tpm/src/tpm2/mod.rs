//! `Tpm20QuoteV1` evidence (SEAM-13 §3.27.1 item 1, 0.13; format code 4): the verifier-side parser of a TPM 2.0
//! (or AWS NitroTPM) `TPM2_Quote` carried in the v1 `vendor_evidence` container. Moved verbatim from
//! `nv-stx-identity::tpm2` (feature `verify-tpm`) to this provider in SEAM-13 0.25 (SEAM-16 INV-EXT-82); only the
//! imports, `format()` and the decode-only `selector_task` changed.
//!
//! The parser only locates fields; `nv_stx_identity::attest::verify_evidence` runs the §3.8 checks over what it
//! returns (nonce, AK signature, PCR selection, reference values, firmware floor). It runs only inside the verifier
//! worker (INV-ID-32), after the pipeline's 256 KiB bound, with a checked cursor: every length is validated before use
//! and no allocation is sized from an unchecked field. Anything the v1 rules do not name is [`ParseError::Malformed`];
//! the parser never answers `NotQualified`, because qualification is the admission table's job: no `HardwareClass` row
//! admits this format until its qualification row exists (§3.27.1).
//!
//! Container v1 (all integers big-endian, as the TPM marshals them, TPM 2.0 Library Specification Part 2):
//! `u16` length ‖ `TPMS_ATTEST` ‖ `u16` length ‖ `TPMT_SIGNATURE` ‖ `u8` count ‖ count × (`u8` PCR index ‖ 32-byte
//! SHA-256 value), nothing after.

use aws_lc_rs::digest::{SHA256, digest};

use nv_stx_identity::attest::{
    EvidenceParser, ParseError, ParsedEvidence, SigAlg, SignerKey, TaskCorrelation,
};
use nv_stx_identity::evidence::EvidenceFormat;
use nv_stx_identity::policy::Measurement;

use crate::selection::{PcrSelection, pcr_target};

/// `TPM_ALG_SHA256`, also the measurement algorithm code of a PCR [`Measurement`]; defined beside the challenge
/// selector's `PcrSelection` (SEAM-13 0.16).
pub use crate::selection::TPM_ALG_SHA256;
/// The check-6 task identifier of a TPM quote (SEAM-13 §3.27.1 0.13); defined beside the selector (0.16).
pub use crate::selection::TPM2_QUOTE_TASK_ID as QUOTE_TASK_ID;

/// `TPM_GENERATED_VALUE`: every TPM-produced attestation structure starts with it.
pub const TPM_GENERATED_VALUE: u32 = 0xFF54_4347;
/// `TPM_ST_ATTEST_QUOTE`.
pub const TPM_ST_ATTEST_QUOTE: u16 = 0x8018;
/// `TPM_ALG_ECDSA`.
pub const TPM_ALG_ECDSA: u16 = 0x0018;

/// `sizeof(TPMU_NAME)`: the largest `TPM2B_NAME` body.
const MAX_NAME: usize = 68;
const NONCE_LEN: usize = 32;
const SHA256_LEN: usize = 32;
/// v1 selects PCRs 0-23 in one SHA-256 bank: a 3-byte bitmap.
const PCR_SELECT_BYTES: u8 = 3;
/// The largest P-256 scalar, the bound of `r` and `s`.
const MAX_ECC_PARAMETER: usize = 32;

/// The `Tpm20QuoteV1` parser (SEAM-13 §3.27.1 item 1, 0.13).
#[derive(Debug, Default, Clone, Copy)]
pub struct Tpm20QuoteV1Parser;

impl EvidenceParser for Tpm20QuoteV1Parser {
    fn format(&self) -> EvidenceFormat {
        crate::FORMAT
    }

    fn parse(&self, vendor_evidence: &[u8]) -> Result<ParsedEvidence, ParseError> {
        let mut c = Cursor::new(vendor_evidence);
        let attest = c.sized_u16()?;
        let signature = c.sized_u16()?;
        let count = c.u8()?;
        let mut pcrs: Vec<(u8, &[u8])> = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let index = c.u8()?;
            let value = c.take(SHA256_LEN)?;
            pcrs.push((index, value));
        }
        c.finish()?;

        let quote = parse_attest(attest)?;
        // Strictly ascending, and exactly the PCRs the quote selected.
        let listed: Vec<u8> = pcrs.iter().map(|(i, _)| *i).collect();
        if listed != quote.selected {
            return Err(ParseError::Malformed);
        }
        // The unsigned values must be the ones the AK signed: SHA-256 over them in index order equals `pcrDigest`.
        let mut concat = Vec::with_capacity(pcrs.len().saturating_mul(SHA256_LEN));
        for (_, v) in &pcrs {
            concat.extend_from_slice(v);
        }
        if digest(&SHA256, &concat).as_ref() != quote.pcr_digest {
            return Err(ParseError::Malformed);
        }
        let der = parse_signature(signature)?;

        Ok(ParsedEvidence {
            signed_bytes: attest.to_vec(),
            nonce_offset: quote.nonce_offset,
            signature: der,
            signature_alg: SigAlg::EcdsaP256Sha256,
            task: requested_task(&quote.selected),
            measurements: pcrs
                .iter()
                .map(|(i, v)| Measurement {
                    index: u32::from(*i),
                    alg: TPM_ALG_SHA256,
                    digest: v.to_vec(),
                })
                .collect(),
            security_version: quote.firmware_version,
            signer_name: Some(quote.signer.to_vec()),
        })
    }

    /// The AK public area v1 (SEAM-13 §3.27.1 item 1, 0.15): its TPM name and its P-256 point (INV-ID-53).
    fn signer_key(&self, public_area: &[u8]) -> Result<SignerKey, ParseError> {
        let ak = AkPublic::parse(public_area)?;
        Ok(SignerKey {
            name: ak.name().to_vec(),
            sec1_point: ak.sec1_point().to_vec(),
        })
    }

    /// Decode the challenge's selector, the `TPMS_PCR_SELECTION` this provider built (SEAM-13 §3.8 row 6, 0.25):
    /// task `tpm2-quote`, target `sha256:<ascending indices>`. Decode only: the core pipeline compares it with the
    /// quote's own selection. A selector that is not a v1 selection (another bank, `sizeofSelect` ≠ 3, empty, not 6
    /// bytes) is refused, which row 6 reports as `ID_EVIDENCE_TASK_MISMATCH`.
    fn selector_task(&self, selector: &[u8]) -> Result<TaskCorrelation, ParseError> {
        let selection = PcrSelection::from_tpms(selector).map_err(|_| ParseError::Malformed)?;
        Ok(requested_task(&selection.indices()))
    }
}

/// The check-6 correlation for a quote over `selected` SHA-256 PCRs (ascending indices): `tpm2-quote` and
/// `sha256:<comma-separated indices>`. The parser reports the selection the quote actually covers with it; since 0.16
/// check 6 builds the requested side from the challenge's selection with the same formatting, so a different
/// selection fails check 6.
pub fn requested_task(selected: &[u8]) -> TaskCorrelation {
    TaskCorrelation {
        task_id: QUOTE_TASK_ID.to_owned(),
        target: pcr_target(selected),
    }
}

/// What the parser takes from `TPMS_ATTEST`.
struct Quote<'a> {
    signer: &'a [u8],
    nonce_offset: usize,
    firmware_version: u64,
    selected: Vec<u8>,
    pcr_digest: &'a [u8],
}

fn parse_attest(attest: &[u8]) -> Result<Quote<'_>, ParseError> {
    let mut c = Cursor::new(attest);
    if c.u32()? != TPM_GENERATED_VALUE || c.u16()? != TPM_ST_ATTEST_QUOTE {
        return Err(ParseError::Malformed);
    }
    // qualifiedSigner: TPM2B_NAME, bounded; the pipeline requires it to equal the verifying AK's name (INV-ID-53).
    let signer_len = usize::from(c.u16()?);
    if signer_len > MAX_NAME {
        return Err(ParseError::Malformed);
    }
    let signer = c.take(signer_len)?;
    // extraData: exactly the verifier's 32-byte nonce; its offset is reported so check 3 reads it from the signed
    // bytes themselves.
    if usize::from(c.u16()?) != NONCE_LEN {
        return Err(ParseError::Malformed);
    }
    let nonce_offset = c.position();
    c.take(NONCE_LEN)?;
    // clockInfo: clock u64, resetCount u32, restartCount u32, safe (TPMI_YES_NO).
    c.u64()?;
    c.u32()?;
    c.u32()?;
    if c.u8()? > 1 {
        return Err(ParseError::Malformed);
    }
    let firmware_version = c.u64()?;
    // attested: TPMS_QUOTE_INFO = TPML_PCR_SELECTION (exactly one SHA-256 bank of PCRs 0-23) ‖ pcrDigest.
    if c.u32()? != 1 || c.u16()? != TPM_ALG_SHA256 || c.u8()? != PCR_SELECT_BYTES {
        return Err(ParseError::Malformed);
    }
    let bitmap = c.take(usize::from(PCR_SELECT_BYTES))?;
    let mut selected = Vec::new();
    for (byte_index, byte) in (0u8..).zip(bitmap.iter()) {
        for bit in 0u8..8 {
            if byte & (1u8 << bit) != 0 {
                // byte_index < 3 and bit < 8, so the index is at most 23.
                selected.push(byte_index.saturating_mul(8).saturating_add(bit));
            }
        }
    }
    if selected.is_empty() {
        return Err(ParseError::Malformed);
    }
    if usize::from(c.u16()?) != SHA256_LEN {
        return Err(ParseError::Malformed);
    }
    let pcr_digest = c.take(SHA256_LEN)?;
    c.finish()?;
    Ok(Quote {
        signer,
        nonce_offset,
        firmware_version,
        selected,
        pcr_digest,
    })
}

/// `TPMT_SIGNATURE` with `TPM_ALG_ECDSA` and `TPM_ALG_SHA256` → an ASN.1 DER `ECDSA-Sig-Value` for
/// `ECDSA_P256_SHA256_ASN1`. Any other algorithm is malformed for v1, never handed to another check.
fn parse_signature(sig: &[u8]) -> Result<Vec<u8>, ParseError> {
    let mut c = Cursor::new(sig);
    if c.u16()? != TPM_ALG_ECDSA || c.u16()? != TPM_ALG_SHA256 {
        return Err(ParseError::Malformed);
    }
    let r = ecc_parameter(&mut c)?;
    let s = ecc_parameter(&mut c)?;
    c.finish()?;
    let r = der_integer(r);
    let s = der_integer(s);
    let body_len = r.len().saturating_add(s.len());
    // Each integer is at most 2 + 33 bytes, so the sequence body fits a one-byte DER length.
    let body_len = u8::try_from(body_len).map_err(|_| ParseError::Malformed)?;
    let mut der = Vec::with_capacity(usize::from(body_len).saturating_add(2));
    der.push(0x30);
    der.push(body_len);
    der.extend_from_slice(&r);
    der.extend_from_slice(&s);
    Ok(der)
}

fn ecc_parameter<'a>(c: &mut Cursor<'a>) -> Result<&'a [u8], ParseError> {
    let len = usize::from(c.u16()?);
    if len == 0 || len > MAX_ECC_PARAMETER {
        return Err(ParseError::Malformed);
    }
    c.take(len)
}

/// A DER `INTEGER` of the unsigned big-endian `value`: leading zero bytes stripped (keeping one), then a `0x00`
/// prefix when the high bit is set so the value stays positive.
fn der_integer(value: &[u8]) -> Vec<u8> {
    let first_nonzero = value.iter().position(|b| *b != 0).unwrap_or(value.len());
    let trimmed = value.get(first_nonzero..).unwrap_or_default();
    let trimmed: &[u8] = if trimmed.is_empty() { &[0] } else { trimmed };
    let pad = trimmed.first().is_some_and(|b| b & 0x80 != 0);
    let len = trimmed.len().saturating_add(usize::from(pad));
    let mut out = Vec::with_capacity(len.saturating_add(2));
    out.push(0x02);
    // At most 33 bytes (a 32-byte parameter plus the sign pad), so the length fits one byte.
    out.push(u8::try_from(len).unwrap_or(u8::MAX));
    if pad {
        out.push(0);
    }
    out.extend_from_slice(trimmed);
    out
}

/// `TPM_ALG_ECC`.
pub const TPM_ALG_ECC: u16 = 0x0023;
/// `TPM_ALG_NULL`.
pub const TPM_ALG_NULL: u16 = 0x0010;
/// `TPM_ECC_NIST_P256`.
pub const TPM_ECC_NIST_P256: u16 = 0x0003;

/// `TPMA_OBJECT` bits of the AK public area v1 (TPM 2.0 Part 2): set, and set to zero.
const ATTR_FIXED_TPM: u32 = 1 << 1;
const ATTR_FIXED_PARENT: u32 = 1 << 4;
const ATTR_SENSITIVE_DATA_ORIGIN: u32 = 1 << 5;
const ATTR_RESTRICTED: u32 = 1 << 16;
const ATTR_DECRYPT: u32 = 1 << 17;
const ATTR_SIGN: u32 = 1 << 18;
const AK_REQUIRED_ATTRS: u32 =
    ATTR_FIXED_TPM | ATTR_FIXED_PARENT | ATTR_SENSITIVE_DATA_ORIGIN | ATTR_RESTRICTED | ATTR_SIGN;

/// The length of a SHA-256 TPM name: `nameAlg` (2 bytes) ‖ SHA-256 digest.
pub const AK_NAME_LEN: usize = 2 + SHA256_LEN;

/// An attestation key's public area, AK public area v1 (SEAM-13 §3.27.1 item 1, 0.15): a restricted, fixedTPM,
/// fixedParent, sensitiveDataOrigin, non-decrypting ECDSA P-256 / SHA-256 signing key.
///
/// Why restricted matters: a restricted signing key signs only digests the TPM itself produced, so no caller can
/// have it sign bytes that merely look like a `TPMS_ATTEST` beginning with `TPM_GENERATED_VALUE`. Whether the key
/// really lives in the TPM that holds the endorsement key is the chain step's to prove (EK chain and credential
/// activation, qualify in M0); this type only reads the public area that step hands over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AkPublic {
    name: [u8; AK_NAME_LEN],
    point: [u8; 65],
}

impl AkPublic {
    /// Parse a marshalled `TPMT_PUBLIC`; anything outside the v1 rules is [`ParseError::Malformed`].
    pub fn parse(tpmt_public: &[u8]) -> Result<AkPublic, ParseError> {
        let mut c = Cursor::new(tpmt_public);
        if c.u16()? != TPM_ALG_ECC || c.u16()? != TPM_ALG_SHA256 {
            return Err(ParseError::Malformed);
        }
        let attrs = c.u32()?;
        if attrs & AK_REQUIRED_ATTRS != AK_REQUIRED_ATTRS || attrs & ATTR_DECRYPT != 0 {
            return Err(ParseError::Malformed);
        }
        // authPolicy: empty, or one SHA-256 digest.
        let policy_len = usize::from(c.u16()?);
        if policy_len != 0 && policy_len != SHA256_LEN {
            return Err(ParseError::Malformed);
        }
        c.take(policy_len)?;
        // TPMS_ECC_PARMS: symmetric NULL, scheme ECDSA with SHA-256, curve NIST P-256, kdf NULL.
        if c.u16()? != TPM_ALG_NULL
            || c.u16()? != TPM_ALG_ECDSA
            || c.u16()? != TPM_ALG_SHA256
            || c.u16()? != TPM_ECC_NIST_P256
            || c.u16()? != TPM_ALG_NULL
        {
            return Err(ParseError::Malformed);
        }
        // unique: TPMS_ECC_POINT, x and y as TPM2B_ECC_PARAMETER (left-padded to 32 bytes in the SEC 1 point).
        let x = ecc_parameter(&mut c)?;
        let y = ecc_parameter(&mut c)?;
        c.finish()?;
        let mut point = [0u8; 65];
        let (tag, coords) = point.split_at_mut(1);
        tag.copy_from_slice(&[0x04]);
        let (xs, ys) = coords.split_at_mut(32);
        left_pad_into(xs, x)?;
        left_pad_into(ys, y)?;
        let mut name = [0u8; AK_NAME_LEN];
        let (alg, hash) = name.split_at_mut(2);
        alg.copy_from_slice(&TPM_ALG_SHA256.to_be_bytes());
        hash.copy_from_slice(digest(&SHA256, tpmt_public).as_ref());
        Ok(AkPublic { name, point })
    }

    /// The TPM name: `TPM_ALG_SHA256` ‖ SHA-256 of the marshalled `TPMT_PUBLIC`, as the quote's `qualifiedSigner`
    /// carries it.
    pub fn name(&self) -> &[u8; AK_NAME_LEN] {
        &self.name
    }

    /// The verifying key as an uncompressed SEC 1 point.
    pub fn sec1_point(&self) -> &[u8; 65] {
        &self.point
    }
}

/// Copy `value` (1-32 bytes) right-aligned into the 32-byte `dst`.
fn left_pad_into(dst: &mut [u8], value: &[u8]) -> Result<(), ParseError> {
    let start = dst
        .len()
        .checked_sub(value.len())
        .ok_or(ParseError::Malformed)?;
    dst.get_mut(start..)
        .ok_or(ParseError::Malformed)?
        .copy_from_slice(value);
    Ok(())
}

/// A bounds-checked big-endian reader; every failure is [`ParseError::Malformed`].
struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn position(&self) -> usize {
        self.pos
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], ParseError> {
        let end = self.pos.checked_add(n).ok_or(ParseError::Malformed)?;
        let out = self.buf.get(self.pos..end).ok_or(ParseError::Malformed)?;
        self.pos = end;
        Ok(out)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], ParseError> {
        self.take(N)?.try_into().map_err(|_| ParseError::Malformed)
    }

    fn u8(&mut self) -> Result<u8, ParseError> {
        Ok(u8::from_be_bytes(self.array()?))
    }

    fn u16(&mut self) -> Result<u16, ParseError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, ParseError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, ParseError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// A `u16` length, then that many bytes.
    fn sized_u16(&mut self) -> Result<&'a [u8], ParseError> {
        let n = usize::from(self.u16()?);
        self.take(n)
    }

    fn finish(&self) -> Result<(), ParseError> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(ParseError::Malformed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_integer_strips_leading_zeros_and_pads_the_sign_bit() {
        assert_eq!(der_integer(&[0x00, 0x00, 0x7f]), vec![0x02, 0x01, 0x7f]);
        assert_eq!(der_integer(&[0x00, 0x80]), vec![0x02, 0x02, 0x00, 0x80]);
        assert_eq!(
            der_integer(&[0x80, 0x01]),
            vec![0x02, 0x03, 0x00, 0x80, 0x01]
        );
        assert_eq!(der_integer(&[0x00, 0x00]), vec![0x02, 0x01, 0x00]);
    }

    #[test]
    fn requested_task_lists_the_selection() {
        let t = requested_task(&[0, 1, 7, 23]);
        assert_eq!(t.task_id, "tpm2-quote");
        assert_eq!(t.target, "sha256:0,1,7,23");
    }
}
