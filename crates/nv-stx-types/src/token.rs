//! The namespace-bound scoped-token envelope (SEAM-02 §3.14, §3.18 module `token`): the byte layout of the 93-byte
//! header, and the split of a sealed token into header, associated data, ciphertext, nonce and tag.
//!
//! Crypto-free like the rest of this crate: the AEAD, the sealing keys and the per-kind derivation belong to the issuing
//! seam (SEAM-02 OD-DM-08 (d); for kinds 1, 6, 7 and 8 CP-019, SEAM-03 §3.10). Every structural failure is the one
//! [`DomainError::TokenInvalid`], whatever the cause, so nothing about another scope is disclosed (INV-DM-19).
//!
//! Layout (big-endian): `envelope_version` 1, `token_kind` 1, `flags` 2 (bit 0 has-bucket, others zero),
//! `authority_scope` 1, `authority_id` 16, `tenant_id` 16, `namespace_id` 16, `bucket_id` 16 (zero exactly when bit 0
//! is clear), `scope_generation` 8, `expires_at_ms` 8 (never zero), `sealing_key_id` 4, `payload_len` 4 (≤ 2,048), then
//! the payload (ciphertext), the 12-byte nonce and the 16-byte tag. The header is the AEAD associated data.

use crate::error::DomainError;
use crate::id::{BucketId, ClusterId, ConsoleId, NamespaceId, NodeId, TenantId};
use crate::principal::AuthorityScope;
use crate::scope::NamespaceScope;

use core::num::NonZeroU64;

/// `envelope_version` of this layout.
pub const ENVELOPE_VERSION: u8 = 1;
/// Header length: bytes `0..93`, the AEAD associated data.
pub const HEADER_LEN: usize = 93;
/// The largest payload.
pub const PAYLOAD_MAX: usize = 2048;
/// AEAD nonce length.
pub const NONCE_LEN: usize = 12;
/// AEAD tag length.
pub const TAG_LEN: usize = 16;
/// The largest sealed token.
pub const TOKEN_MAX: usize = HEADER_LEN + PAYLOAD_MAX + NONCE_LEN + TAG_LEN;

const FLAG_HAS_BUCKET: u16 = 0x0001;

/// `token_kind` (SEAM-02 §3.14). 0 is invalid; 9-255 are reserved and refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TokenKind {
    /// 1: list continuation (MD/S3).
    ListContinuation = 1,
    /// 2: object reference (MGT).
    ObjectReference = 2,
    /// 3: writer-lock token (LK).
    WriterLock = 3,
    /// 4: restore handle (BAK).
    RestoreHandle = 4,
    /// 5: management cursor (MGT).
    ManagementCursor = 5,
    /// 6: search cursor (MD).
    SearchCursor = 6,
    /// 7: catalog snapshot cursor (MD `ScopedCatalog`).
    CatalogSnapshotCursor = 7,
    /// 8: read plan (MD, the SEAM-03 §3.16 `ReadPlanToken`; SEAM-02 0.8).
    ReadPlan = 8,
}

impl TokenKind {
    /// The registered code.
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// The kind of a registered code.
    ///
    /// # Errors
    /// [`DomainError::TokenInvalid`] for 0 or a reserved code.
    pub const fn from_code(code: u8) -> Result<Self, DomainError> {
        Ok(match code {
            1 => Self::ListContinuation,
            2 => Self::ObjectReference,
            3 => Self::WriterLock,
            4 => Self::RestoreHandle,
            5 => Self::ManagementCursor,
            6 => Self::SearchCursor,
            7 => Self::CatalogSnapshotCursor,
            8 => Self::ReadPlan,
            _ => return Err(DomainError::TokenInvalid),
        })
    }
}

/// The envelope header (bytes `0..93` without `envelope_version` and `payload_len`, which the codec writes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TokenHeader {
    pub kind: TokenKind,
    /// The issuing authority: its scope code and ID (`authority_scope`, `authority_id`).
    pub authority: AuthorityScope,
    /// `tenant_id` and `namespace_id`.
    pub scope: NamespaceScope,
    /// `Some` exactly when flags bit 0 is set; `bucket_id` is all zero otherwise.
    pub bucket: Option<BucketId>,
    /// The `EndpointGeneration` (data tokens) or `PolicyGeneration` (management) at issue.
    pub scope_generation: u64,
    /// In the authority's time policy; never zero.
    pub expires_at_ms: NonZeroU64,
    /// The SEAM-13 §3.19 ring `key_id` (OD-DM-08).
    pub sealing_key_id: u32,
}

impl TokenHeader {
    /// The 93 header bytes for a payload of `payload_len` bytes: the associated data the issuer authenticates.
    ///
    /// # Errors
    /// [`DomainError::TokenInvalid`] when `payload_len` is above [`PAYLOAD_MAX`]: an issuer never builds a token a
    /// verifier refuses.
    pub fn encode(&self, payload_len: usize) -> Result<[u8; HEADER_LEN], DomainError> {
        // SEAM-02 INV-DM-19: a writer never builds what a reader refuses
        if payload_len > PAYLOAD_MAX {
            return Err(DomainError::TokenInvalid);
        }
        let len = u32::try_from(payload_len).map_err(|_| DomainError::TokenInvalid)?;
        let mut h = [0u8; HEADER_LEN];
        h[0] = ENVELOPE_VERSION;
        h[1] = self.kind.code();
        let flags = if self.bucket.is_some() {
            FLAG_HAS_BUCKET
        } else {
            0
        };
        h[2..4].copy_from_slice(&flags.to_be_bytes());
        let (code, id) = authority_parts(&self.authority);
        h[4] = code;
        h[5..21].copy_from_slice(&id);
        h[21..37].copy_from_slice(self.scope.tenant.as_bytes());
        h[37..53].copy_from_slice(self.scope.namespace.as_bytes());
        if let Some(b) = &self.bucket {
            h[53..69].copy_from_slice(b.as_bytes());
        }
        h[69..77].copy_from_slice(&self.scope_generation.to_be_bytes());
        h[77..85].copy_from_slice(&self.expires_at_ms.get().to_be_bytes());
        h[85..89].copy_from_slice(&self.sealing_key_id.to_be_bytes());
        h[89..93].copy_from_slice(&len.to_be_bytes());
        Ok(h)
    }
}

/// A sealed token split by its structure: nothing in it has been authenticated yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SplitToken<'a> {
    /// The parsed header.
    pub header: TokenHeader,
    /// Bytes `0..93`, the associated data.
    pub aad: &'a [u8],
    /// The encrypted payload, `payload_len` bytes.
    pub ciphertext: &'a [u8],
    /// The 12-byte nonce.
    pub nonce: &'a [u8; NONCE_LEN],
    /// The 16-byte tag.
    pub tag: &'a [u8; TAG_LEN],
}

/// Splits a sealed token and checks every structural rule of SEAM-02 §3.14. The caller authenticates it next.
///
/// # Errors
/// [`DomainError::TokenInvalid`] for any violation: a length other than `93 + payload_len + 28`, `envelope_version`
/// other than 1, an unregistered `token_kind`, a flag other than bit 0, bit 0 disagreeing with `bucket_id`, an
/// `authority_scope` outside 1..=3, an all-zero `authority_id`, `tenant_id` or `namespace_id`, a zero `expires_at_ms`,
/// or `payload_len` above 2,048.
pub fn split(bytes: &[u8]) -> Result<SplitToken<'_>, DomainError> {
    let bad = DomainError::TokenInvalid;
    // SEAM-02 INV-DM-19: every length is checked before any slice, and the total is exact
    if bytes.len() < HEADER_LEN + NONCE_LEN + TAG_LEN || bytes.len() > TOKEN_MAX {
        return Err(bad);
    }
    let (aad, rest) = bytes.split_at(HEADER_LEN);
    let field = |at: usize, n: usize| aad.get(at..at + n).ok_or(bad);
    let u16_at = |at| -> Result<u16, DomainError> {
        Ok(u16::from_be_bytes(
            field(at, 2)?.try_into().map_err(|_| bad)?,
        ))
    };
    let u32_at = |at| -> Result<u32, DomainError> {
        Ok(u32::from_be_bytes(
            field(at, 4)?.try_into().map_err(|_| bad)?,
        ))
    };
    let u64_at = |at| -> Result<u64, DomainError> {
        Ok(u64::from_be_bytes(
            field(at, 8)?.try_into().map_err(|_| bad)?,
        ))
    };
    let id_at =
        |at| -> Result<[u8; 16], DomainError> { field(at, 16)?.try_into().map_err(|_| bad) };

    let payload_len = usize::try_from(u32_at(89)?).map_err(|_| bad)?;
    if payload_len > PAYLOAD_MAX {
        return Err(bad);
    }
    let want = payload_len
        .checked_add(HEADER_LEN + NONCE_LEN + TAG_LEN)
        .ok_or(bad)?;
    if bytes.len() != want {
        return Err(bad);
    }
    if field(0, 1)? != [ENVELOPE_VERSION] {
        return Err(bad);
    }
    let kind = TokenKind::from_code(*aad.get(1).ok_or(bad)?)?;
    let flags = u16_at(2)?;
    if flags & !FLAG_HAS_BUCKET != 0 {
        return Err(bad);
    }
    let authority = authority_from(*aad.get(4).ok_or(bad)?, id_at(5)?)?;
    let tenant = TenantId::from_bytes(id_at(21)?).map_err(|_| bad)?;
    let namespace = NamespaceId::from_bytes(id_at(37)?).map_err(|_| bad)?;
    let bucket_raw = id_at(53)?;
    let bucket = match (flags & FLAG_HAS_BUCKET != 0, bucket_raw == [0u8; 16]) {
        (true, false) => Some(BucketId::from_bytes(bucket_raw).map_err(|_| bad)?),
        (false, true) => None,
        // bit 0 must agree with the bucket field: set with a zero bucket, or clear with a non-zero one, is refused
        _ => return Err(bad),
    };
    let header = TokenHeader {
        kind,
        authority,
        scope: NamespaceScope { tenant, namespace },
        bucket,
        scope_generation: u64_at(69)?,
        expires_at_ms: NonZeroU64::new(u64_at(77)?).ok_or(bad)?,
        sealing_key_id: u32_at(85)?,
    };
    let (ciphertext, rest) = rest.split_at(payload_len);
    let (nonce, tag) = rest.split_at(NONCE_LEN);
    Ok(SplitToken {
        header,
        aad,
        ciphertext,
        nonce: nonce.try_into().map_err(|_| bad)?,
        tag: tag.try_into().map_err(|_| bad)?,
    })
}

fn authority_parts(a: &AuthorityScope) -> (u8, [u8; 16]) {
    match a {
        AuthorityScope::Node(id) => (1, *id.as_bytes()),
        AuthorityScope::Cluster(id) => (2, *id.as_bytes()),
        AuthorityScope::Console(id) => (3, *id.as_bytes()),
    }
}

fn authority_from(code: u8, id: [u8; 16]) -> Result<AuthorityScope, DomainError> {
    let bad = |_| DomainError::TokenInvalid;
    Ok(match code {
        1 => AuthorityScope::Node(NodeId::from_bytes(id).map_err(bad)?),
        2 => AuthorityScope::Cluster(ClusterId::from_bytes(id).map_err(bad)?),
        3 => AuthorityScope::Console(ConsoleId::from_bytes(id).map_err(bad)?),
        _ => return Err(DomainError::TokenInvalid),
    })
}

#[cfg(test)]
#[path = "token_tests.rs"]
mod tests;
