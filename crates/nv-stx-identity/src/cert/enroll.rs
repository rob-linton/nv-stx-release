//! The enrollment CSR (SEAM-13 §3.6 `csr` and `binding_floor` rows; SEAM-23 §3.4.2 `csr_der_b64`): the PKCS#10
//! request a card sends in its device-authorization create, its one builder ([`enrollment_csr`], signed by `MK`
//! through [`ServiceKeyStore::sign`]) and its one verifier ([`verify_enrollment_csr`]), shared by the card's own
//! tests, the console and the verifier.
//!
//! The profile (nv-stx7's G1 ruling of 7 November 2026, SEAM-13 owner):
//! - an empty subject;
//! - one `extensionRequest` attribute (1.2.840.113549.1.9.14) holding exactly two extensions: the subject alternative
//!   name, exactly one URI `nvstx://mgmt/node/<node_id>` (critical, as RFC 5280 §4.2.1.6 requires with an empty
//!   subject), and the non-critical [`ENROLL_REQUEST_DIGEST`] extension whose `extnValue` is the DER of an OCTET
//!   STRING of exactly 32 bytes (`04 20 ‖ digest`);
//! - the digest is [`enroll_request_digest`]: SHA-256(`"nv-stx/con/enroll-request/v1"` ‖ 0x00 ‖ `request_nonce`(32) ‖
//!   be64(`binding_floor`)), so the `MK` proof covers the floor too (SEAM-23 §3.4.2, OD-CON-29);
//! - ECDSA P-256 SHA-256 over the `CertificationRequestInfo`.
//!
//! An issued certificate never copies the digest extension (the device-management CA in [`super::credential`] issues
//! the management credential over the CSR's key alone).
//!
//! [`redeem_digest`] is SEAM-23 §3.4.4's proof-of-possession digest of the redeem, kept beside the request digest so
//! the card and the console call one implementation.
//!
//! **Why a first-party DER encoder and reader here.** rcgen writes custom extensions through yasna's
//! `ObjectIdentifier`, whose arcs are `u64`; the nv-stx root arc 2.25.214929816631461517084417385560174063206 is a
//! 128-bit UUID arc, so rcgen cannot encode the extension (the concrete failure SEAM-01 §3.14's rcgen row names as the
//! condition for first-party DER). rcgen still writes and signs the request; this module writes only the
//! `extensionRequest` attribute value, and reads only this one fixed profile, strictly (definite short or one-/two-byte
//! lengths, minimal, no trailing bytes). No other ASN.1 is parsed here.
// Parsers of untrusted bytes must not panic (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use rcgen::{Attribute, CertificateParams, DistinguishedName};

use super::{CertError, KeyStoreSigner, P256_SPKI_LEN, P256_SPKI_PREFIX};
use crate::evidence::IdCode;
use crate::keystore::ServiceKeyStore;
use crate::node::MK_KEY_NAME;
use nv_stx_types::id::NodeId;

/// The nv-stx object-identifier root arc (G1 ruling, 7 November 2026). Every nv-stx OID is `root.<seam>.<n>`.
pub const NVSTX_OID_ROOT: &str = "2.25.214929816631461517084417385560174063206";

/// The DER content octets of [`NVSTX_OID_ROOT`].
pub const NVSTX_OID_ROOT_DER: [u8; 20] = [
    0x69, 0x82, 0xc3, 0xb1, 0xfd, 0x86, 0xe9, 0xf6, 0x92, 0x82, 0xfd, 0x9d, 0xdf, 0xa3, 0x9c, 0xae,
    0xdb, 0xf5, 0xdc, 0x66,
];

/// The enrollment-request digest extension: `root.13.1` (SEAM-13, item 1).
pub const ENROLL_REQUEST_DIGEST: &str = "2.25.214929816631461517084417385560174063206.13.1";

/// The DER content octets of [`ENROLL_REQUEST_DIGEST`]: [`NVSTX_OID_ROOT_DER`] then the arcs 13 and 1.
pub const ENROLL_REQUEST_DIGEST_DER: [u8; 22] = [
    0x69, 0x82, 0xc3, 0xb1, 0xfd, 0x86, 0xe9, 0xf6, 0x92, 0x82, 0xfd, 0x9d, 0xdf, 0xa3, 0x9c, 0xae,
    0xdb, 0xf5, 0xdc, 0x66, 0x0d, 0x01,
];

/// The domain label of [`enroll_request_digest`] (SEAM-23 §3.4.2).
pub const ENROLL_REQUEST_LABEL: &[u8] = b"nv-stx/con/enroll-request/v1";

/// The largest CSR accepted, in bytes (SEAM-23 §3.4.2: `csr_der_b64` ≤ 4 KiB decoded).
pub const MAX_CSR_DER: usize = 4096;

/// The URI prefix of the CSR's one subject alternative name (SEAM-13 §3.6 `csr` row).
pub const CSR_SAN_PREFIX: &str = "nvstx://mgmt/node/";

/// `extensionRequest` (1.2.840.113549.1.9.14) as rcgen's attribute arcs.
const EXTENSION_REQUEST_ARCS: &[u64] = &[1, 2, 840, 113_549, 1, 9, 14];
/// `extensionRequest`, DER content octets.
const EXTENSION_REQUEST_DER: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e];
/// `subjectAltName` (2.5.29.17), DER content octets.
const SUBJECT_ALT_NAME_DER: [u8; 3] = [0x55, 0x1d, 0x11];
/// The `AlgorithmIdentifier` content of `ecdsa-with-SHA256` (1.2.840.10045.4.3.2, parameters absent).
const ECDSA_SHA256_ALG: [u8; 10] = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];

const TAG_BOOLEAN: u8 = 0x01;
const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;
const TAG_URI: u8 = 0x86;
const TAG_ATTRIBUTES: u8 = 0xa0;

/// SEAM-23 §3.4.2's request digest: SHA-256(`"nv-stx/con/enroll-request/v1"` ‖ 0x00 ‖ `nonce`(32) ‖
/// be64(`binding_floor`)). The console recomputes it from the create body's `request_nonce_b64` and `binding_floor`.
pub fn enroll_request_digest(nonce: &[u8; 32], binding_floor: u64) -> [u8; 32] {
    let mut m = Vec::with_capacity(ENROLL_REQUEST_LABEL.len().saturating_add(41));
    m.extend_from_slice(ENROLL_REQUEST_LABEL);
    m.push(0);
    m.extend_from_slice(nonce);
    m.extend_from_slice(&binding_floor.to_be_bytes());
    let d = digest(&SHA256, &m);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// The domain label of [`redeem_digest`] (SEAM-23 §3.4.4).
pub const REDEEM_LABEL: &[u8] = b"nv-stx/con/redeem/v1";

/// SEAM-23 §3.4.4's redeem digest: SHA-256(`"nv-stx/con/redeem/v1"` ‖ 0x00 ‖ `dz`(16) ‖ `request_nonce`(32) ‖
/// be64(`poll_seq`)). The card signs it with `MK` (ECDSA P-256 SHA-256) and the console verifies the proof over its
/// own recomputation; this is the one implementation both sides call.
pub fn redeem_digest(dz: &[u8; 16], request_nonce: &[u8; 32], poll_seq: u64) -> [u8; 32] {
    let mut m = Vec::with_capacity(REDEEM_LABEL.len().saturating_add(57));
    m.extend_from_slice(REDEEM_LABEL);
    m.push(0);
    m.extend_from_slice(dz);
    m.extend_from_slice(request_nonce);
    m.extend_from_slice(&poll_seq.to_be_bytes());
    let d = digest(&SHA256, &m);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// The domain label of [`renew_digest`] (SEAM-23 §3.6.1).
pub const RENEW_LABEL: &[u8] = b"nv-stx/con/renew/v1";

/// SEAM-23 §3.6.1's renewal proof digest (owner ruling RN-3): SHA-256(`"nv-stx/con/renew/v1"` ‖ 0x00 ‖ `node_id`(16) ‖
/// `session_id`(16) ‖ `renew_nonce`(32) ‖ be64(`credential_generation`)). The card signs it with `MK` (ECDSA P-256
/// SHA-256, DER) as the renew body's `pop_sig`; the console verifies over its own recomputation from its record and the
/// session. This is the one implementation both sides call.
pub fn renew_digest(
    node_id: &[u8; 16],
    session_id: &[u8; 16],
    renew_nonce: &[u8; 32],
    credential_generation: u64,
) -> [u8; 32] {
    let mut m = Vec::with_capacity(RENEW_LABEL.len().saturating_add(73));
    m.extend_from_slice(RENEW_LABEL);
    m.push(0);
    m.extend_from_slice(node_id);
    m.extend_from_slice(session_id);
    m.extend_from_slice(renew_nonce);
    m.extend_from_slice(&credential_generation.to_be_bytes());
    let d = digest(&SHA256, &m);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// SEAM-23 owner ruling RN-2: the `operation_key` of a renewal, `"con-renew-"` plus the lowercase hex of
/// SHA-256(`binding_id`(16) ‖ be64(`credential_generation`)) truncated to 32 hex digits. A retry of the same renewal
/// computes the same key. It lives here, beside [`renew_digest`], because SHA-256 comes from aws-lc-rs and the codec
/// crate `nv-stx-console-proto` holds no crypto (SEAM-01 §3.14); that crate checks the shape
/// (`envelope::is_renew_operation_key`).
pub fn renew_operation_key(
    binding_id: &nv_stx_types::id::ConsoleBindingId,
    credential_generation: u64,
) -> String {
    let mut m = Vec::with_capacity(24);
    m.extend_from_slice(binding_id.as_bytes());
    m.extend_from_slice(&credential_generation.to_be_bytes());
    let d = digest(&SHA256, &m);
    let mut out = String::from("con-renew-");
    // char::from_digit writes lowercase hex; every nibble is < 16, so none is dropped
    out.extend(
        d.as_ref()
            .iter()
            .take(16)
            .flat_map(|b| [b >> 4, b & 0x0f])
            .filter_map(|n| char::from_digit(u32::from(n), 16)),
    );
    out
}

/// One DER TLV with a definite length (short form, or one or two length bytes).
fn tlv(tag: u8, content: &[u8]) -> Result<Vec<u8>, CertError> {
    let len = content.len();
    let mut out = Vec::with_capacity(len.saturating_add(4));
    out.push(tag);
    if len < 0x80 {
        out.push(u8::try_from(len).map_err(|_| CertError::Encode("length".into()))?);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(u8::try_from(len).map_err(|_| CertError::Encode("length".into()))?);
    } else {
        let l = u16::try_from(len).map_err(|_| CertError::Encode("length".into()))?;
        out.push(0x82);
        out.extend_from_slice(&l.to_be_bytes());
    }
    out.extend_from_slice(content);
    Ok(out)
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.iter().flat_map(|p| p.iter().copied()).collect()
}

/// The CSR's subject alternative name extension: critical, exactly one URI `nvstx://mgmt/node/<node_id>`.
fn san_extension(node_id: &NodeId) -> Result<Vec<u8>, CertError> {
    let uri = format!("{CSR_SAN_PREFIX}{}", node_id.to_text());
    let names = tlv(TAG_SEQUENCE, &tlv(TAG_URI, uri.as_bytes())?)?;
    tlv(
        TAG_SEQUENCE,
        &cat(&[
            &tlv(TAG_OID, &SUBJECT_ALT_NAME_DER)?,
            &[TAG_BOOLEAN, 0x01, 0xff],
            &tlv(TAG_OCTET_STRING, &names)?,
        ]),
    )
}

/// The [`ENROLL_REQUEST_DIGEST`] extension over `value` (non-critical; `extnValue` = OCTET STRING(`value`)).
fn digest_extension(value: &[u8]) -> Result<Vec<u8>, CertError> {
    tlv(
        TAG_SEQUENCE,
        &cat(&[
            &tlv(TAG_OID, &ENROLL_REQUEST_DIGEST_DER)?,
            &tlv(TAG_OCTET_STRING, &tlv(TAG_OCTET_STRING, value)?)?,
        ]),
    )
}

/// A CSR over `mk_name` in `store` with `subject` (empty in the profile) and one `extensionRequest` holding
/// `extensions` (each a DER `Extension`), in order.
fn csr_with_extensions<S: ServiceKeyStore + ?Sized>(
    store: &S,
    mk_name: &str,
    subject: DistinguishedName,
    extensions: &[Vec<u8>],
) -> Result<Vec<u8>, CertError> {
    let signer = KeyStoreSigner::new(store, mk_name)?;
    let mut params = CertificateParams::default();
    params.distinguished_name = subject;
    let exts: Vec<u8> = extensions.iter().flatten().copied().collect();
    let values = tlv(TAG_SET, &tlv(TAG_SEQUENCE, &exts)?)?;
    let csr = params
        .serialize_request_with_attributes(
            &signer,
            vec![Attribute {
                oid: EXTENSION_REQUEST_ARCS,
                values,
            }],
        )
        .map_err(|e| CertError::Encode(e.to_string()))?;
    Ok(csr.der().as_ref().to_vec())
}

/// The enrollment CSR of `node_id`, signed by `MK` ([`MK_KEY_NAME`] in `store`, through [`ServiceKeyStore::sign`]; no
/// key byte leaves the store, SEAM-13 INV-ID-14), carrying `digest` ([`enroll_request_digest`]).
///
/// # Errors
/// [`CertError`]: the store refused, its key is not P-256, or the encoder failed.
pub fn enrollment_csr<S: ServiceKeyStore + ?Sized>(
    store: &S,
    node_id: &NodeId,
    digest: &[u8; 32],
) -> Result<Vec<u8>, CertError> {
    csr_with_extensions(
        store,
        MK_KEY_NAME,
        DistinguishedName::new(),
        &[san_extension(node_id)?, digest_extension(digest)?],
    )
}

/// A strict DER reader over one byte string.
struct Der<'a> {
    rest: &'a [u8],
}

impl<'a> Der<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { rest: b }
    }

    fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    fn peek(&self) -> Option<u8> {
        self.rest.first().copied()
    }

    /// The next TLV: its tag, its content and the whole TLV. Minimal definite lengths only.
    fn read(&mut self) -> Option<(u8, &'a [u8], &'a [u8])> {
        let start = self.rest;
        let (&tag, r) = start.split_first()?;
        // single-byte tags only (no high-tag-number form)
        if tag & 0x1f == 0x1f {
            return None;
        }
        let (&l0, r) = r.split_first()?;
        let (len, r) = match l0 {
            0..=0x7f => (usize::from(l0), r),
            0x81 => {
                let (&l1, r) = r.split_first()?;
                if l1 < 0x80 {
                    return None;
                }
                (usize::from(l1), r)
            }
            0x82 => {
                let (&hi, r) = r.split_first()?;
                let (&lo, r) = r.split_first()?;
                let l = usize::from(u16::from_be_bytes([hi, lo]));
                if l < 0x100 {
                    return None;
                }
                (l, r)
            }
            _ => return None,
        };
        let content = r.get(..len)?;
        let after = r.get(len..)?;
        let whole = start.get(..start.len().checked_sub(after.len())?)?;
        self.rest = after;
        Some((tag, content, whole))
    }

    /// The next TLV, which must carry `tag`: its content and the whole TLV.
    fn expect(&mut self, tag: u8) -> Option<(&'a [u8], &'a [u8])> {
        let (t, c, w) = self.read()?;
        (t == tag).then_some((c, w))
    }
}

/// The parts of one parsed CSR.
struct Parsed<'a> {
    info: &'a [u8],
    spki: &'a [u8],
    signature: &'a [u8],
    extensions: &'a [u8],
}

/// Parses the fixed profile's structure (module doc); `None` on any deviation.
fn parse(der: &[u8]) -> Option<Parsed<'_>> {
    let mut outer = Der::new(der);
    let (body, _) = outer.expect(TAG_SEQUENCE)?;
    if !outer.is_empty() {
        return None;
    }
    let mut b = Der::new(body);
    let (info_content, info) = b.expect(TAG_SEQUENCE)?;
    let (alg, _) = b.expect(TAG_SEQUENCE)?;
    let (bits, _) = b.expect(TAG_BIT_STRING)?;
    if !b.is_empty() || alg != ECDSA_SHA256_ALG {
        return None;
    }
    let (&unused, signature) = bits.split_first()?;
    if unused != 0 {
        return None;
    }
    let mut i = Der::new(info_content);
    let (version, _) = i.expect(TAG_INTEGER)?;
    let (subject, _) = i.expect(TAG_SEQUENCE)?;
    let (_, spki) = i.expect(TAG_SEQUENCE)?;
    let (attrs, _) = i.expect(TAG_ATTRIBUTES)?;
    // version 0 and an empty subject (G1 item 2)
    if !i.is_empty() || version != [0] || !subject.is_empty() {
        return None;
    }
    // exactly one attribute: extensionRequest, with exactly one value
    let mut a = Der::new(attrs);
    let (attr, _) = a.expect(TAG_SEQUENCE)?;
    if !a.is_empty() {
        return None;
    }
    let mut at = Der::new(attr);
    let (oid, _) = at.expect(TAG_OID)?;
    let (set, _) = at.expect(TAG_SET)?;
    if !at.is_empty() || oid != EXTENSION_REQUEST_DER {
        return None;
    }
    let mut s = Der::new(set);
    let (extensions, _) = s.expect(TAG_SEQUENCE)?;
    if !s.is_empty() {
        return None;
    }
    Some(Parsed {
        info,
        spki,
        signature,
        extensions,
    })
}

/// The SAN extension value and the digest extension value of `extensions`; `None` for a missing or duplicated
/// extension, a critical digest extension, an unknown critical extension, or a malformed one.
fn extension_values(extensions: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut seen: Vec<&[u8]> = Vec::new();
    let mut san = None;
    let mut dig = None;
    let mut e = Der::new(extensions);
    while !e.is_empty() {
        let (ext, _) = e.expect(TAG_SEQUENCE)?;
        let mut x = Der::new(ext);
        let (oid, _) = x.expect(TAG_OID)?;
        let critical = if x.peek() == Some(TAG_BOOLEAN) {
            let (b, _) = x.expect(TAG_BOOLEAN)?;
            // DER: the DEFAULT FALSE is never encoded, so a present BOOLEAN is TRUE
            if b != [0xff] {
                return None;
            }
            true
        } else {
            false
        };
        let (value, _) = x.expect(TAG_OCTET_STRING)?;
        if !x.is_empty() || seen.contains(&oid) {
            return None;
        }
        seen.push(oid);
        if oid == SUBJECT_ALT_NAME_DER {
            san = Some(value);
        } else if oid == ENROLL_REQUEST_DIGEST_DER {
            // the digest extension is non-critical (G1 item 2)
            if critical {
                return None;
            }
            dig = Some(value);
        } else if critical {
            // an unknown critical extension is refused (RFC 5280 §4.2)
            return None;
        }
    }
    Some((san?, dig?))
}

/// The one URI of a SAN extension value; `None` unless it is exactly one URI general name.
fn san_uri(value: &[u8]) -> Option<&[u8]> {
    let mut v = Der::new(value);
    let (names, _) = v.expect(TAG_SEQUENCE)?;
    if !v.is_empty() {
        return None;
    }
    let mut n = Der::new(names);
    let (uri, _) = n.expect(TAG_URI)?;
    n.is_empty().then_some(uri)
}

/// The 32 digest bytes of the digest extension value (`OCTET STRING` of exactly 32 bytes).
fn digest_value(value: &[u8]) -> Option<&[u8]> {
    let mut v = Der::new(value);
    let (d, _) = v.expect(TAG_OCTET_STRING)?;
    (v.is_empty() && d.len() == 32).then_some(d)
}

/// The SubjectPublicKeyInfo an enrollment CSR of this module's profile carries, unverified: a console's candidate `MK`
/// key, which it then passes to [`verify_enrollment_csr`] as `expected_spki` (the signature must verify under it) and
/// binds through the fingerprint it recomputes. `None` over [`MAX_CSR_DER`] or outside the profile.
#[must_use]
pub fn enrollment_csr_spki(der: &[u8]) -> Option<&[u8]> {
    if der.len() > MAX_CSR_DER {
        return None;
    }
    parse(der).map(|p| p.spki)
}

/// Verifies an enrollment CSR against the create it came with (G1 item 3; SEAM-13 §3.6 `csr` row, SEAM-23 §3.4.2):
/// `der` must be this module's profile, signed by its own SubjectPublicKeyInfo, that SPKI must be `expected_spki`
/// (`MK`'s), the subject empty, the SAN exactly `nvstx://mgmt/node/<node_id>`, and the digest extension
/// [`enroll_request_digest`]`(nonce, binding_floor)` (compared in constant time).
///
/// # Errors
/// `ID_KEY_POSSESSION_FAILED` for every refusal, uniformly: a size over [`MAX_CSR_DER`], a structure outside the
/// profile, the digest extension missing, duplicated, of the wrong length or not an OCTET STRING, an unknown critical
/// extension, a non-empty subject, a SAN that is not exactly that one URI, a digest mismatch, a signature that does
/// not verify, or an SPKI that is not `expected_spki`.
pub fn verify_enrollment_csr(
    der: &[u8],
    node_id: &NodeId,
    nonce: &[u8; 32],
    binding_floor: u64,
    expected_spki: &[u8],
) -> Result<(), IdCode> {
    let refuse = IdCode::KeyPossessionFailed;
    if der.len() > MAX_CSR_DER {
        return Err(refuse);
    }
    let p = parse(der).ok_or(refuse)?;
    // the PKCS#10 signature under the CSR's own key (P-256 only)
    if p.spki.len() != P256_SPKI_LEN {
        return Err(refuse);
    }
    let point = p
        .spki
        .strip_prefix(P256_SPKI_PREFIX.as_slice())
        .ok_or(refuse)?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
        .verify(p.info, p.signature)
        .map_err(|_| refuse)?;
    // SEAM-13 INV-ID-15: the CSR key is MK, the key the fingerprint names
    verify_slices_are_equal(p.spki, expected_spki).map_err(|_| refuse)?;
    let (san, dig) = extension_values(p.extensions).ok_or(refuse)?;
    let want_uri = format!("{CSR_SAN_PREFIX}{}", node_id.to_text());
    if san_uri(san).ok_or(refuse)? != want_uri.as_bytes() {
        return Err(refuse);
    }
    let presented = digest_value(dig).ok_or(refuse)?;
    let want = enroll_request_digest(nonce, binding_floor);
    // SEAM-23 INV-CON-03: the MK proof covers the nonce and the floor (§3.4.2); constant time
    verify_slices_are_equal(presented, &want).map_err(|_| refuse)
}

#[cfg(test)]
mod tests;
