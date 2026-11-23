//! EC fragment records (SEAM-04 §3.12; S4.12b C0, the SEAM-04 owner's q125 rulings and the format-advance ruling of
//! 15 November 2026): the `EC_FRAGMENT` TLV of a kind-3 record and the `EC_ESCROW` TLV a parity record of a sealed
//! stripe carries. Pure, field by field, little-endian (§3.1); no I/O.
//!
//! A kind-3 record of this build is a **parity** fragment: raw, uncompressed, never sealed (parity is computed over the
//! members' ciphertext, so it needs no key of its own; INV-PF-05). The data members of a coded stripe stay kind-1
//! records. A parity fragment of a stripe whose data members are sealed carries `EC_ESCROW`: per data member, its
//! record ID, its encryption code and version, and every sealing and IN_AAD TLV of its header in header order
//! (PROFILE_CONTEXT, KEY_CONTEXT, AEAD_PARAMS, WRAPPED_DEK, ...). A rebuilt member's ciphertext is framed with that
//! header and opened by the ordinary AEAD path, which authenticates the escrow too: the context TLVs are in the AAD
//! and AEAD_PARAMS holds the tag, so a tampered or swapped escrow fails the open and releases nothing.
//!
//! Writing kind 3 is gated by the namespace's `storage_format_version` ≥ [`STORAGE_FORMAT_V2`]; this module only
//! reads and encodes the bytes.

use crate::error::FormatError;
pub use crate::record::TLV_EC_ESCROW;
use crate::record::{
    ENCRYPTION_NONE, MAX_TLVS, TLV_AEAD_PARAMS, TLV_CRITICAL, TLV_EC_FRAGMENT, TLV_IN_AAD,
    TLV_KEY_CONTEXT, TLV_PROFILE_CONTEXT, TLV_SEGMENT_BINDING, TLV_WRAPPED_DEK, Tlv, malformed,
    pad8, zero,
};
use crate::stripe::{
    CODING_MATRIX_VERSION_1, CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL, MAX_STRIPE_MEMBERS,
};
/// The `EC_FRAGMENT` value length (§3.12).
pub const EC_FRAGMENT_LEN: usize = 56;
/// The one `EC_ESCROW` value version.
pub const ESCROW_VERSION_1: u8 = 1;
/// `version u8 ‖ member_count u8 ‖ reserved[6]`.
pub const ESCROW_HEADER_LEN: usize = 8;
/// Per member: `record_id[16] ‖ encryption_code u16 ‖ encryption_version u16 ‖ tlv_len u32`, then `tlv_len` bytes of
/// §3.9-encoded TLVs.
pub const ESCROW_ENTRY_FIXED_LEN: usize = 24;
/// SEAM-04 §5 `StorageFormatVersion` 2 (the SEAM-04 owner's format-advance ruling, 15 November 2026): the v1 set plus
/// record kind 3, `EC_FRAGMENT` and `REQ_EC_FRAGMENT` on kind 3, and `EC_ESCROW`. A namespace writes kind-3 records
/// only at this version or above; the registry row is the owner's docs change.
pub const STORAGE_FORMAT_V2: u16 = 2;

/// The `EC_FRAGMENT` TLV value (§3.12, 56 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EcFragment {
    pub stripe_id: [u8; 16],
    pub coding_scheme: u16,
    pub coding_matrix_version: u16,
    pub k: u8,
    pub m: u8,
    /// The fragment's place in the stripe; a kind-3 record is a parity fragment, so `k ≤ fragment_index < k + m`.
    pub fragment_index: u8,
    pub stripe_data_length: u64,
    pub fragment_length: u64,
    pub stripe_generation: u64,
    pub topology_generation: u64,
}

impl EcFragment {
    /// The 56-byte value.
    ///
    /// # Errors
    /// Any rule [`EcFragment::decode`] would refuse.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        self.check()?;
        let mut v = Vec::with_capacity(EC_FRAGMENT_LEN);
        v.extend_from_slice(&self.stripe_id);
        v.extend_from_slice(&self.coding_scheme.to_le_bytes());
        v.extend_from_slice(&self.coding_matrix_version.to_le_bytes());
        v.extend_from_slice(&[self.k, self.m, self.fragment_index, 0]);
        for x in [
            self.stripe_data_length,
            self.fragment_length,
            self.stripe_generation,
            self.topology_generation,
        ] {
            v.extend_from_slice(&x.to_le_bytes());
        }
        Ok(v)
    }

    /// Decodes and checks a value from a CRC-verified header, so every broken rule is `PF_FORMAT_UNSUPPORTED`.
    ///
    /// # Errors
    /// `Unsupported` for a wrong length, a reserved byte set, an unknown coding scheme, or a field rule broken.
    pub fn decode(v: &[u8]) -> Result<Self, FormatError> {
        if v.len() != EC_FRAGMENT_LEN {
            return Err(malformed("EC_FRAGMENT length is not 56"));
        }
        let mut c = Rd { b: v, at: 0 };
        let stripe_id = c.arr::<16>()?;
        let coding_scheme = c.u16()?;
        let coding_matrix_version = c.u16()?;
        let [k, m, fragment_index, reserved] = c.arr::<4>()?;
        if reserved != 0 {
            return Err(malformed("EC_FRAGMENT reserved byte set"));
        }
        let f = Self {
            stripe_id,
            coding_scheme,
            coding_matrix_version,
            k,
            m,
            fragment_index,
            stripe_data_length: c.u64()?,
            fragment_length: c.u64()?,
            stripe_generation: c.u64()?,
            topology_generation: c.u64()?,
        };
        f.check()?;
        Ok(f)
    }

    fn check(&self) -> Result<(), FormatError> {
        // SEAM-04 INV-PF-34: no writer issues a zero stripe ID
        if zero(&self.stripe_id) {
            return Err(malformed("EC_FRAGMENT stripe_id zero"));
        }
        // SEAM-04 INV-PF-04: an unknown coding scheme is never read with a default (0x8001 v1 only, registered by
        // the SEAM-04 owner's ruling of 21 Nov)
        if self.coding_scheme != CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL
            || self.coding_matrix_version != CODING_MATRIX_VERSION_1
        {
            return Err(FormatError::Unsupported("EC_FRAGMENT coding scheme"));
        }
        let (k, m, i) = (
            usize::from(self.k),
            usize::from(self.m),
            usize::from(self.fragment_index),
        );
        let n = k.checked_add(m).ok_or(malformed("EC_FRAGMENT k + m"))?;
        if k == 0 || m == 0 || n > MAX_STRIPE_MEMBERS {
            return Err(malformed("EC_FRAGMENT k or m out of range"));
        }
        if i < k || i >= n {
            return Err(malformed(
                "EC_FRAGMENT fragment_index is not a parity index",
            ));
        }
        let cap = self.fragment_length.checked_mul(u64::from(self.k)).ok_or(
            FormatError::LengthOverflow("EC_FRAGMENT k x fragment_length"),
        )?;
        if self.fragment_length == 0
            || self.stripe_data_length == 0
            || self.stripe_data_length > cap
        {
            return Err(malformed("EC_FRAGMENT lengths inconsistent"));
        }
        Ok(())
    }
}

/// One data member's escrowed header (an `EC_ESCROW` entry).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EscrowEntry {
    /// The data member's record ID; a reader checks it against the stripe descriptor's member before any key call.
    pub record_id: [u8; 16],
    pub encryption_code: u16,
    pub encryption_version: u16,
    /// The member's sealing and IN_AAD TLVs, in its header order.
    pub tlvs: Vec<Tlv>,
}

/// The `EC_ESCROW` value for `entries` (the stripe's data members, in member order).
///
/// # Errors
/// Any rule [`decode_escrow`] would refuse, or `LengthOverflow` past the value's length fields.
pub fn encode_escrow(entries: &[EscrowEntry]) -> Result<Vec<u8>, FormatError> {
    let count = u8::try_from(entries.len())
        .map_err(|_| FormatError::LengthOverflow("EC_ESCROW member count"))?;
    let mut v = Vec::new();
    v.push(ESCROW_VERSION_1);
    v.push(count);
    v.extend_from_slice(&[0; 6]);
    for e in entries {
        let mut area = Vec::new();
        for t in &e.tlvs {
            let len = u32::try_from(t.value.len())
                .map_err(|_| FormatError::LengthOverflow("EC_ESCROW TLV"))?;
            area.extend_from_slice(&t.typ.to_le_bytes());
            area.extend_from_slice(&t.flags.to_le_bytes());
            area.extend_from_slice(&len.to_le_bytes());
            area.extend_from_slice(&t.value);
            area.resize(pad8(area.len())?, 0);
        }
        let tlv_len = u32::try_from(area.len())
            .map_err(|_| FormatError::LengthOverflow("EC_ESCROW tlv_len"))?;
        v.extend_from_slice(&e.record_id);
        v.extend_from_slice(&e.encryption_code.to_le_bytes());
        v.extend_from_slice(&e.encryption_version.to_le_bytes());
        v.extend_from_slice(&tlv_len.to_le_bytes());
        v.extend_from_slice(&area);
    }
    // a writer can never produce an escrow the reader refuses
    decode_escrow(&v)?;
    Ok(v)
}

/// Decodes and checks an `EC_ESCROW` value from a CRC-verified header: every broken rule is `PF_FORMAT_UNSUPPORTED`.
///
/// # Errors
/// `Unsupported` for an unknown version, no member, reserved bytes set, a zero or repeated record ID, an unencrypted
/// member, a TLV area that does not parse, a TLV outside the escrowable set, or a sealing TLV missing or repeated.
pub fn decode_escrow(v: &[u8]) -> Result<Vec<EscrowEntry>, FormatError> {
    let mut c = Rd { b: v, at: 0 };
    let version = c.u8()?;
    if version != ESCROW_VERSION_1 {
        return Err(FormatError::Unsupported("unknown EC_ESCROW version"));
    }
    let count = c.u8()?;
    if count == 0 {
        return Err(malformed("EC_ESCROW has no member"));
    }
    if c.take(6)?.iter().any(|b| *b != 0) {
        return Err(malformed("EC_ESCROW reserved bytes set"));
    }
    let mut out: Vec<EscrowEntry> = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let record_id: [u8; 16] = c
            .take(16)?
            .try_into()
            .map_err(|_| malformed("EC_ESCROW record_id"))?;
        // SEAM-04 INV-PF-34: no writer issues a zero record ID; a repeated one would escrow one member twice
        if zero(&record_id) || out.iter().any(|e| e.record_id == record_id) {
            return Err(malformed("EC_ESCROW record_id zero or repeated"));
        }
        let encryption_code = c.u16()?;
        let encryption_version = c.u16()?;
        // SEAM-04 INV-PF-02: an escrowed member is sealed: its code is a non-zero SEAM-02 encryption code, never none
        let [family, low] = encryption_code.to_be_bytes();
        if encryption_code == ENCRYPTION_NONE || family != 0x02 || low == 0 {
            return Err(malformed("EC_ESCROW member is not encrypted"));
        }
        let tlv_len =
            usize::try_from(c.u32()?).map_err(|_| FormatError::LengthOverflow("EC_ESCROW"))?;
        let area = c.take(tlv_len)?;
        let tlvs = escrowed_tlvs(area)?;
        out.push(EscrowEntry {
            record_id,
            encryption_code,
            encryption_version,
            tlvs,
        });
    }
    if c.at != v.len() {
        return Err(malformed("EC_ESCROW bytes after the last member"));
    }
    Ok(out)
}

/// The escrowed TLVs of one member: §3.9-encoded, each padded to 8 with zeros, only the sealing TLVs and IN_AAD TLVs,
/// with PROFILE_CONTEXT, KEY_CONTEXT, AEAD_PARAMS and WRAPPED_DEK each exactly once and in their §3.9 shape.
fn escrowed_tlvs(area: &[u8]) -> Result<Vec<Tlv>, FormatError> {
    let mut c = Rd { b: area, at: 0 };
    let mut tlvs: Vec<Tlv> = Vec::new();
    while c.at < area.len() {
        if tlvs.len() == MAX_TLVS {
            return Err(FormatError::LengthOverflow(
                "EC_ESCROW member: more than 32 TLVs",
            ));
        }
        let typ = c.u16()?;
        let flags = c.u16()?;
        let len = usize::try_from(c.u32()?).map_err(|_| FormatError::LengthOverflow("TLV"))?;
        let value = c.take(len)?.to_vec();
        let padded = pad8(len)?;
        let pad = padded.checked_sub(len).ok_or(malformed("TLV pad"))?;
        if c.take(pad)?.iter().any(|b| *b != 0) {
            return Err(malformed("EC_ESCROW non-zero TLV padding"));
        }
        if flags & !(TLV_CRITICAL | TLV_IN_AAD) != 0 {
            return Err(malformed("EC_ESCROW TLV reserved flag bits set"));
        }
        let sealing = match typ {
            TLV_PROFILE_CONTEXT | TLV_KEY_CONTEXT => {
                Some((TLV_CRITICAL | TLV_IN_AAD, value.len() == 40))
            }
            TLV_AEAD_PARAMS => Some((TLV_CRITICAL, value.len() == 32)),
            TLV_WRAPPED_DEK => Some((TLV_CRITICAL, value.len() >= 32)),
            _ => None,
        };
        match sealing {
            Some((want_flags, len_ok)) => {
                if flags != want_flags || !len_ok {
                    return Err(malformed(
                        "EC_ESCROW sealing TLV with wrong flags or length",
                    ));
                }
                if tlvs.iter().any(|t| t.typ == typ) {
                    return Err(malformed("EC_ESCROW sealing TLV repeated"));
                }
            }
            // only what the member's AAD needs is escrowed: an IN_AAD TLV, never a physical or EC one
            None if typ == 0
                || typ == TLV_EC_FRAGMENT
                || typ == TLV_EC_ESCROW
                || typ == TLV_SEGMENT_BINDING
                || flags & TLV_IN_AAD == 0 =>
            {
                return Err(malformed("EC_ESCROW TLV outside the escrowable set"));
            }
            None => {}
        }
        tlvs.push(Tlv { typ, flags, value });
    }
    for typ in [
        TLV_PROFILE_CONTEXT,
        TLV_KEY_CONTEXT,
        TLV_AEAD_PARAMS,
        TLV_WRAPPED_DEK,
    ] {
        if !tlvs.iter().any(|t| t.typ == typ) {
            return Err(malformed("EC_ESCROW member lacks a sealing TLV"));
        }
    }
    // SEAM-04 INV-PF-25: the escrowed sealing TLVs pass the record header's own §3.9 field rules (the same decoders),
    // so the recovery scan refuses a bad escrow, not only the rebuild that would frame it (SEAM-04 owner, #2508)
    for t in &tlvs {
        match t.typ {
            TLV_PROFILE_CONTEXT => crate::record::check_profile_context(&t.value)?,
            TLV_AEAD_PARAMS => crate::record::check_aead_params(&t.value)?,
            _ => {}
        }
    }
    Ok(tlvs)
}

/// A bounded reader over a CRC-verified value: running short is a broken rule (unsupported), never a torn write.
struct Rd<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], FormatError> {
        let end = self
            .at
            .checked_add(n)
            .ok_or(FormatError::LengthOverflow("EC_ESCROW offset"))?;
        let s = self
            .b
            .get(self.at..end)
            .ok_or(malformed("EC_ESCROW value truncated"))?;
        self.at = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, FormatError> {
        let [x] = self.arr::<1>()?;
        Ok(x)
    }

    fn u16(&mut self) -> Result<u16, FormatError> {
        Ok(u16::from_le_bytes(self.arr()?))
    }

    fn u32(&mut self) -> Result<u32, FormatError> {
        Ok(u32::from_le_bytes(self.arr()?))
    }

    fn u64(&mut self) -> Result<u64, FormatError> {
        Ok(u64::from_le_bytes(self.arr()?))
    }

    fn arr<const N: usize>(&mut self) -> Result<[u8; N], FormatError> {
        self.take(N)?
            .try_into()
            .map_err(|_| malformed("EC_ESCROW value truncated"))
    }
}
