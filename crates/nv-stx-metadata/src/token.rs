//! The MD payload of a continuation token (SEAM-03 §3.10 payload v1, 0.2): what CP-019 seals inside the SEAM-02
//! §3.14 envelope for list continuations (`token_kind` 1), search cursors (6) and catalog snapshot cursors (7).
//!
//! Pure and crypto-free (INV-MD-59): the envelope, its AEAD and the per-namespace key belong to SEAM-02 and CP-019, and
//! `principal_hash` and `query_fingerprint` are SHA-256 values CP-019 computes. This module only encodes, decodes and
//! compares them. Every failure is `MD_TOKEN_INVALID`; the reason travels only as the never-rendered source, so a
//! caller cannot tell which check failed (§3.10).

use crate::error::MdCodecError;

/// Largest payload, in bytes (§3.10).
pub const MAX_PAYLOAD: usize = 2048;
/// Fixed part of every payload: `sub_kind` 1, `principal_hash` 32, `query_fingerprint` 32, `resume_len` 2,
/// `resume_flags` 1, `policy_generation` 8.
pub const FIXED_LEN: usize = 76;
/// `snapshot_lease_id`, present exactly for `token_kind` 7.
pub const LEASE_LEN: usize = 16;

/// The SEAM-02 §3.14 `token_kind`s that carry an MD payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TokenKind {
    ListContinuation = 1,
    SearchCursor = 6,
    CatalogSnapshot = 7,
}

impl TokenKind {
    /// The envelope byte; any other value is not an MD payload.
    pub fn from_code(c: u8) -> Result<Self, MdCodecError> {
        match c {
            1 => Ok(Self::ListContinuation),
            6 => Ok(Self::SearchCursor),
            7 => Ok(Self::CatalogSnapshot),
            _ => Err(invalid("token_kind does not carry an MD payload")),
        }
    }
}

/// `sub_kind` of a list continuation (`token_kind` 1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ListSubKind {
    ListObjectsV2 = 1,
    ListObjectsV1 = 2,
    ListVersions = 3,
    ListUploads = 4,
    ListParts = 5,
}

impl ListSubKind {
    fn from_code(c: u8) -> Option<Self> {
        match c {
            1 => Some(Self::ListObjectsV2),
            2 => Some(Self::ListObjectsV1),
            3 => Some(Self::ListVersions),
            4 => Some(Self::ListUploads),
            5 => Some(Self::ListParts),
            _ => None,
        }
    }
}

/// `resume_flags` (§3.10, 0.2): bit 0 exclusive, bit 1 after-common-prefix; other bits zero.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ResumeFlags {
    /// Resume strictly after `resume`.
    pub exclusive: bool,
    /// `resume` ends a common prefix the previous page emitted: seek past every key starting with it.
    pub after_common_prefix: bool,
}

const FLAG_EXCLUSIVE: u8 = 0x01;
const FLAG_AFTER_COMMON_PREFIX: u8 = 0x02;

impl ResumeFlags {
    fn to_byte(self) -> u8 {
        (if self.exclusive { FLAG_EXCLUSIVE } else { 0 })
            | (if self.after_common_prefix {
                FLAG_AFTER_COMMON_PREFIX
            } else {
                0
            })
    }

    fn from_byte(b: u8) -> Result<Self, MdCodecError> {
        // SEAM-03 INV-MD-27: an undefined bit is never ignored; the token is refused
        if b & !(FLAG_EXCLUSIVE | FLAG_AFTER_COMMON_PREFIX) != 0 {
            return Err(invalid("undefined resume_flags bit"));
        }
        Ok(Self {
            exclusive: b & FLAG_EXCLUSIVE != 0,
            after_common_prefix: b & FLAG_AFTER_COMMON_PREFIX != 0,
        })
    }
}

/// A decoded payload v1.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContinuationPayload {
    /// `Some` exactly for `token_kind` 1 (wire `sub_kind` 1-5); `None` for kinds 6 and 7 (wire `sub_kind` 0).
    pub sub_kind: Option<ListSubKind>,
    pub principal_hash: [u8; 32],
    pub query_fingerprint: [u8; 32],
    /// The encoded key suffix after the family header.
    // SEAM-03 INV-MD-02: the payload carries no tenant, namespace or family; the broker prefixes `resume` with the
    // scope it derived from verified authority, so a token can never select a scope
    pub resume: Vec<u8>,
    pub resume_flags: ResumeFlags,
    /// SEAM-02 `PolicyGeneration` at issue, carried as its `u64` value; never 0.
    pub policy_generation: u64,
    /// `Some` exactly for `token_kind` 7 (`MvccLeaseId`, never all zero).
    pub snapshot_lease_id: Option<[u8; 16]>,
}

fn invalid(why: &'static str) -> MdCodecError {
    MdCodecError::TokenInvalid(why)
}

/// The `sub_kind` and lease shape `kind` requires, and the DM value rules, checked on encode and decode alike.
fn check_fields(kind: TokenKind, p: &ContinuationPayload) -> Result<(), MdCodecError> {
    let list = kind == TokenKind::ListContinuation;
    if p.sub_kind.is_some() != list {
        return Err(invalid("sub_kind does not match token_kind"));
    }
    if p.snapshot_lease_id.is_some() != (kind == TokenKind::CatalogSnapshot) {
        return Err(invalid(
            "snapshot_lease_id presence does not match token_kind",
        ));
    }
    // SEAM-03 INV-MD-27: the payload carries SEAM-02 values, so their own validity rules apply: a DM generation is
    // never 0 (INV-DM-22) and a TypedId is never all zero (INV-DM-24)
    if p.policy_generation == 0 {
        return Err(invalid("policy_generation 0"));
    }
    if p.snapshot_lease_id == Some([0; LEASE_LEN]) {
        return Err(invalid("all-zero snapshot_lease_id"));
    }
    Ok(())
}

/// Encodes a payload for `kind`, refusing anything decode would refuse.
pub fn encode_payload(kind: TokenKind, p: &ContinuationPayload) -> Result<Vec<u8>, MdCodecError> {
    check_fields(kind, p)?;
    let resume_len = u16::try_from(p.resume.len()).map_err(|_| invalid("resume too long"))?;
    let lease = if p.snapshot_lease_id.is_some() {
        LEASE_LEN
    } else {
        0
    };
    let total = FIXED_LEN
        .checked_add(p.resume.len())
        .and_then(|n| n.checked_add(lease))
        .ok_or(invalid("payload length overflow"))?;
    if total > MAX_PAYLOAD {
        return Err(invalid("payload above 2048 bytes"));
    }
    let mut out = Vec::with_capacity(total);
    out.push(p.sub_kind.map_or(0, |s| s as u8));
    out.extend_from_slice(&p.principal_hash);
    out.extend_from_slice(&p.query_fingerprint);
    out.extend_from_slice(&resume_len.to_be_bytes());
    out.extend_from_slice(&p.resume);
    out.push(p.resume_flags.to_byte());
    out.extend_from_slice(&p.policy_generation.to_be_bytes());
    if let Some(l) = &p.snapshot_lease_id {
        out.extend_from_slice(l);
    }
    Ok(out)
}

struct Cur<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], MdCodecError> {
        let end = self.at.checked_add(n).ok_or(invalid("length overflow"))?;
        let s = self
            .b
            .get(self.at..end)
            .ok_or(invalid("payload truncated"))?;
        self.at = end;
        Ok(s)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], MdCodecError> {
        <[u8; N]>::try_from(self.take(N)?).map_err(|_| invalid("payload truncated"))
    }
    fn u8(&mut self) -> Result<u8, MdCodecError> {
        Ok(u8::from_be_bytes(self.array::<1>()?))
    }
}

/// Decodes a payload that arrived under `kind` (§3.10 payload v1, 0.2).
pub fn decode_payload(kind: TokenKind, bytes: &[u8]) -> Result<ContinuationPayload, MdCodecError> {
    if bytes.len() > MAX_PAYLOAD {
        return Err(invalid("payload above 2048 bytes"));
    }
    let mut c = Cur { b: bytes, at: 0 };
    let sub = c.u8()?;
    let sub_kind = match kind {
        TokenKind::ListContinuation => {
            Some(ListSubKind::from_code(sub).ok_or(invalid("sub_kind not 1-5 for token_kind 1"))?)
        }
        TokenKind::SearchCursor | TokenKind::CatalogSnapshot => {
            if sub != 0 {
                return Err(invalid("sub_kind not 0 for token_kind 6 or 7"));
            }
            None
        }
    };
    let principal_hash = c.array::<32>()?;
    let query_fingerprint = c.array::<32>()?;
    let resume_len = usize::from(u16::from_be_bytes(c.array::<2>()?));
    let resume = c.take(resume_len)?.to_vec();
    let resume_flags = ResumeFlags::from_byte(c.u8()?)?;
    let policy_generation = u64::from_be_bytes(c.array::<8>()?);
    let snapshot_lease_id = match kind {
        TokenKind::CatalogSnapshot => Some(c.array::<16>()?),
        _ => None,
    };
    if c.at != bytes.len() {
        return Err(invalid("trailing bytes after the payload"));
    }
    let p = ContinuationPayload {
        sub_kind,
        principal_hash,
        query_fingerprint,
        resume,
        resume_flags,
        policy_generation,
        snapshot_lease_id,
    };
    check_fields(kind, &p)?;
    Ok(p)
}

/// What the current request must match.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Expected {
    pub sub_kind: Option<ListSubKind>,
    pub principal_hash: [u8; 32],
    pub query_fingerprint: [u8; 32],
}

/// The payload checks of §3.10, in order: `sub_kind`, `principal_hash`, `query_fingerprint`. The envelope checks
/// (kind against the route, scope, expiry, `scope_generation`) precede them in CP-019.
pub fn check_payload(p: &ContinuationPayload, want: &Expected) -> Result<(), MdCodecError> {
    // SEAM-03 INV-MD-27: a token is bound to its list kind, principal and query; any mismatch is the same refusal
    if p.sub_kind != want.sub_kind {
        return Err(invalid("sub_kind mismatch"));
    }
    if p.principal_hash != want.principal_hash {
        return Err(invalid("principal mismatch"));
    }
    if p.query_fingerprint != want.query_fingerprint {
        return Err(invalid("query mismatch"));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn flags_round_trip_and_undefined_bits_refused() {
        for b in 0u8..=3 {
            assert_eq!(ResumeFlags::from_byte(b).unwrap().to_byte(), b);
        }
        for b in [4u8, 0x80, 0xFF] {
            assert!(ResumeFlags::from_byte(b).is_err());
        }
    }

    #[test]
    fn token_kind_codes() {
        assert_eq!(
            TokenKind::from_code(1).unwrap(),
            TokenKind::ListContinuation
        );
        assert_eq!(TokenKind::from_code(6).unwrap(), TokenKind::SearchCursor);
        assert_eq!(TokenKind::from_code(7).unwrap(), TokenKind::CatalogSnapshot);
        for c in [0u8, 2, 3, 4, 5, 8, 255] {
            assert!(TokenKind::from_code(c).is_err(), "{c}");
        }
    }
}
