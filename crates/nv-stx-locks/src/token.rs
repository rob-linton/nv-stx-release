//! The writer-lock token `x-nv-stx-lock-token` (SEAM-06 §3.8, layout `schemas/formats/lk/lock-token.v1.md`).
//!
//! A lock token is a SEAM-02 §3.14 scoped-token envelope ([`nv_stx_types::token`]) with `token_kind` 3, the has-bucket
//! flag, `authority_scope` 2 (cluster) and an 89-byte AES-256-GCM payload: 93 + 89 + 12 + 16 = 210 bytes, written as
//! exactly 280 base64url characters without padding or prefix. The header bytes `0..93` are the associated data.
//!
//! - [`check_plaintext`]: §3.8 steps 2-3, no key (nv-stx-lb, and the management host on lock routes).
//! - [`open`]: step 5 with the ring key the caller selected by `sealing_key_id` (step 4 is the caller's ring lookup).
//! - [`seal`]: the issuer side, with an explicit nonce; production callers pass a fresh random nonce.
//!
//! Every failure is the one [`LockTokenInvalid`] value (`LK_TOKEN_INVALID`), whatever the cause, so a foreign-namespace
//! token is indistinguishable from a malformed one (SEAM-20 §3.9). No type here prints token bytes: `Debug` shows
//! `lock_token_fp` (the first 8 bytes of SHA-256 over the 210 token bytes) or nothing at all.

use core::fmt;
use core::num::NonZeroU64;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::digest::{SHA256, digest};
use nv_stx_errors::ErrorCode;
use nv_stx_types::generation::{FencingCounter, LockTokenKeyGeneration, NamespaceEpoch};
use nv_stx_types::id::{BucketId, ClusterId, LockSessionId, PrincipalId};
use nv_stx_types::principal::AuthorityScope;
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::token::{
    self as envelope, HEADER_LEN, NONCE_LEN, TAG_LEN, TokenHeader, TokenKind,
};

use crate::identity::LockIdentity;
use crate::time::{QualifiedNow, UnixMillis};

/// Payload length of lock-token v1 (`payload_len`).
pub const PAYLOAD_LEN: usize = 89;
/// The sealed token: header, payload, nonce and tag.
pub const TOKEN_LEN: usize = HEADER_LEN + PAYLOAD_LEN + NONCE_LEN + TAG_LEN;
/// The text form: base64url without padding.
pub const TOKEN_TEXT_LEN: usize = 280;
/// Payload `flags` bit 0: the token belongs to a workflow lock.
const PAYLOAD_FLAG_WORKFLOW: u8 = 0x01;

/// Every lock-token failure (SEAM-06 §3.8 steps 1-5): one value with no detail, rendered as `LK_TOKEN_INVALID`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct LockTokenInvalid;

impl LockTokenInvalid {
    /// The registered code (SEAM-06 §6.2; kind `invalid_argument`, 400 `InvalidArgument` for every cause).
    pub const CODE: ErrorCode = nv_stx_errors::lk::LK_TOKEN_INVALID;
}

impl fmt::Debug for LockTokenInvalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LK_TOKEN_INVALID")
    }
}

impl fmt::Display for LockTokenInvalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the lock token is not valid")
    }
}

impl std::error::Error for LockTokenInvalid {}

/// The lock-token header fields an issuer chooses (the rest are fixed by §3.8: version 1, kind 3, has-bucket, cluster
/// authority, `payload_len` 89).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockTokenHeader {
    /// `authority_id`: the cluster whose storage and management hosts open the token.
    pub cluster: ClusterId,
    /// `tenant_id` and `namespace_id` of the lock identity.
    pub scope: NamespaceScope,
    /// `bucket_id` of the lock identity.
    pub bucket: BucketId,
    /// `scope_generation`: the namespace epoch at issue (OD-LK-23); equals the payload `namespace_epoch`.
    pub scope_generation: NamespaceEpoch,
    /// `expires_at_ms`; `u64::MAX` when issued without qualified time. Never zero.
    pub expires_at_ms: NonZeroU64,
    /// `sealing_key_id`: the namespace `lock-token` ring key ID.
    pub sealing_key_id: LockTokenKeyGeneration,
}

impl LockTokenHeader {
    fn envelope(&self) -> TokenHeader {
        TokenHeader {
            kind: TokenKind::WriterLock,
            authority: AuthorityScope::Cluster(self.cluster),
            scope: self.scope,
            bucket: Some(self.bucket),
            scope_generation: self.scope_generation.get(),
            expires_at_ms: self.expires_at_ms,
            sealing_key_id: self.sealing_key_id.get(),
        }
    }

    /// The 93 header bytes, the AEAD associated data.
    ///
    /// # Errors
    /// Never in practice ([`PAYLOAD_LEN`] is within the envelope bound); [`LockTokenInvalid`] otherwise.
    pub fn encode(&self) -> Result<[u8; HEADER_LEN], LockTokenInvalid> {
        self.envelope()
            .encode(PAYLOAD_LEN)
            .map_err(|_| LockTokenInvalid)
    }

    /// The lock-token rules on top of the SEAM-02 structure rules (`split` already checked those).
    fn from_envelope(h: &TokenHeader) -> Result<Self, LockTokenInvalid> {
        if h.kind != TokenKind::WriterLock {
            return Err(LockTokenInvalid);
        }
        let AuthorityScope::Cluster(cluster) = h.authority else {
            return Err(LockTokenInvalid);
        };
        // flags exactly has-bucket: split refuses every other bit, so a bucket is the whole rule
        let bucket = h.bucket.ok_or(LockTokenInvalid)?;
        // SEAM-06 INV-LK-37: a zero epoch or ring key ID is not a value; it rejects, never defaults
        let scope_generation = NamespaceEpoch::new(h.scope_generation).ok_or(LockTokenInvalid)?;
        let sealing_key_id =
            LockTokenKeyGeneration::new(h.sealing_key_id).ok_or(LockTokenInvalid)?;
        Ok(Self {
            cluster,
            scope: h.scope,
            bucket,
            scope_generation,
            expires_at_ms: h.expires_at_ms,
            sealing_key_id,
        })
    }
}

/// The encrypted payload v1 (SEAM-06 §3.8), 89 bytes big-endian.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LockTokenPayload {
    /// `flags` bit 0: the token belongs to a workflow lock.
    pub workflow: bool,
    /// The §3.5 digest of the full lock identity.
    pub identity_digest: [u8; 32],
    /// The namespace epoch at issue; must equal the header `scope_generation`.
    pub namespace_epoch: NamespaceEpoch,
    /// The fencing counter at issue.
    pub fencing_counter: FencingCounter,
    /// The lock session at issue.
    pub lock_session_id: LockSessionId,
    /// The owner principal at issue.
    pub owner_principal_id: PrincipalId,
    /// Informational; never a safety input.
    pub issued_at_ms: u64,
}

impl LockTokenPayload {
    /// The 89 payload bytes.
    pub fn encode(&self) -> [u8; PAYLOAD_LEN] {
        let mut p = [0u8; PAYLOAD_LEN];
        p[0] = if self.workflow {
            PAYLOAD_FLAG_WORKFLOW
        } else {
            0
        };
        p[1..33].copy_from_slice(&self.identity_digest);
        p[33..41].copy_from_slice(&self.namespace_epoch.get().to_be_bytes());
        p[41..49].copy_from_slice(&self.fencing_counter.get().to_be_bytes());
        p[49..65].copy_from_slice(self.lock_session_id.as_bytes());
        p[65..81].copy_from_slice(self.owner_principal_id.as_bytes());
        p[81..89].copy_from_slice(&self.issued_at_ms.to_be_bytes());
        p
    }

    /// Decodes the 89 payload bytes, enforcing every payload rule except the header-epoch equality, which [`open`]
    /// checks because it needs the header.
    ///
    /// # Errors
    /// [`LockTokenInvalid`] for a length other than 89, a flag other than bit 0, a zero epoch or counter, or an
    /// all-zero session or principal.
    pub fn decode(b: &[u8]) -> Result<Self, LockTokenInvalid> {
        let b: &[u8; PAYLOAD_LEN] = b.try_into().map_err(|_| LockTokenInvalid)?;
        let flags = b[0];
        // SEAM-06 INV-LK-47: an unknown payload flag is a newer format; reject, never ignore
        if flags & !PAYLOAD_FLAG_WORKFLOW != 0 {
            return Err(LockTokenInvalid);
        }
        let u64_at = |at: usize| -> Result<u64, LockTokenInvalid> {
            let s: [u8; 8] = b
                .get(at..at + 8)
                .and_then(|s| s.try_into().ok())
                .ok_or(LockTokenInvalid)?;
            Ok(u64::from_be_bytes(s))
        };
        let id_at = |at: usize| -> Result<[u8; 16], LockTokenInvalid> {
            b.get(at..at + 16)
                .and_then(|s| s.try_into().ok())
                .ok_or(LockTokenInvalid)
        };
        let mut identity_digest = [0u8; 32];
        identity_digest.copy_from_slice(&b[1..33]);
        // SEAM-06 INV-LK-37: zero epochs, counters and IDs are never values; a missing value rejects
        Ok(Self {
            workflow: flags & PAYLOAD_FLAG_WORKFLOW != 0,
            identity_digest,
            namespace_epoch: NamespaceEpoch::new(u64_at(33)?).ok_or(LockTokenInvalid)?,
            fencing_counter: FencingCounter::new(u64_at(41)?).ok_or(LockTokenInvalid)?,
            lock_session_id: LockSessionId::from_bytes(id_at(49)?).map_err(|_| LockTokenInvalid)?,
            owner_principal_id: PrincipalId::from_bytes(id_at(65)?)
                .map_err(|_| LockTokenInvalid)?,
            issued_at_ms: u64_at(81)?,
        })
    }
}

impl fmt::Debug for LockTokenPayload {
    /// The epoch, counter and workflow flag only: no session, principal or digest bytes (INV-LK-40).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockTokenPayload")
            .field("workflow", &self.workflow)
            .field("namespace_epoch", &self.namespace_epoch)
            .field("fencing_counter", &self.fencing_counter)
            .finish_non_exhaustive()
    }
}

/// A sealed lock token: the 210 envelope bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct LockToken([u8; TOKEN_LEN]);

impl LockToken {
    /// The 210 bytes.
    pub fn as_bytes(&self) -> &[u8; TOKEN_LEN] {
        &self.0
    }

    /// Wraps 210 token bytes, unchecked (the lb rendering the token storage sealed for an acquire; nothing is
    /// verified or opened, so a wrong value is only a token the next request refuses).
    pub fn from_bytes(bytes: [u8; TOKEN_LEN]) -> Self {
        Self(bytes)
    }

    /// The text form: 280 base64url characters, no padding, no prefix.
    pub fn to_text(&self) -> String {
        b64url::encode(&self.0)
    }

    /// The log form of `lock_token_fp`: the first 8 bytes of [`lock_token_fp`], lowercase hex (§3.8). The only form of
    /// a token that may reach a log, trace or audit record (INV-LK-40).
    pub fn fingerprint(&self) -> String {
        lock_token_fp(&self.0)
            .iter()
            .take(8)
            .fold(String::with_capacity(16), |mut s, b| {
                use fmt::Write;
                let _ = write!(s, "{b:02x}");
                s
            })
    }
}

impl fmt::Debug for LockToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-06 INV-LK-40: a token is logged only as its fingerprint
        write!(f, "LockToken(fp={})", self.fingerprint())
    }
}

/// `lock_token_fp` (§3.8): SHA-256 over the raw sealed token bytes (210 for a well-formed token). The one definition
/// nv-stx-lb and nv-stx-storage both call; never re-derive it elsewhere. Logs show the first 8 bytes as hex
/// ([`LockToken::fingerprint`]).
pub fn lock_token_fp(token: &[u8]) -> [u8; 32] {
    let d = digest(&SHA256, token);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Strictly decodes the text form to the 210 token bytes: exactly 280 base64url characters, no padding, whitespace,
/// prefix or other alphabet. No header rule is checked (that is [`check_plaintext`]); this lets nv-stx-lb fingerprint
/// what a client sent.
///
/// # Errors
/// [`LockTokenInvalid`] for any other text.
pub fn decode_text(text: &str) -> Result<[u8; TOKEN_LEN], LockTokenInvalid> {
    b64url::decode_token(text).ok_or(LockTokenInvalid)
}

/// A token that passed §3.8 steps 2-3; it has not been authenticated yet.
#[derive(Clone, PartialEq, Eq)]
pub struct CheckedLockToken {
    header: LockTokenHeader,
    token: LockToken,
}

impl CheckedLockToken {
    /// The plaintext header (bytes `0..93`, not yet authenticated).
    pub fn header(&self) -> &LockTokenHeader {
        &self.header
    }

    /// The token bytes, to forward or open.
    pub fn token(&self) -> &LockToken {
        &self.token
    }

    /// Whether the token has expired by qualified time: `qualified.lower >= expires_at_ms` (§3.8 Expiry). An unbounded
    /// token (`expires_at_ms` above `i64::MAX`, e.g. `2^64 − 1`) never expires here. A caller without qualified time
    /// makes no expiry comparison and calls nothing.
    pub fn is_expired(&self, now: &QualifiedNow) -> bool {
        match i64::try_from(self.header.expires_at_ms.get()) {
            // SEAM-06 INV-LK-35: expiry uses the qualified lower bound
            Ok(ms) => now.definitely_reached(UnixMillis::from_millis(ms)),
            Err(_) => false,
        }
    }
}

impl fmt::Debug for CheckedLockToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CheckedLockToken")
            .field("header", &self.header)
            .field("token", &self.token)
            .finish()
    }
}

/// §3.8 steps 2-3 on the header text, with no key: strict base64url without padding, exactly 280 characters, 210
/// bytes; `envelope_version` 1; `token_kind` 3; `flags` exactly has-bucket; `authority_scope` 2 with `authority_id`
/// = `cluster`; `payload_len` 89; `expires_at_ms` ≠ 0; non-zero `scope_generation` and `sealing_key_id`; header
/// tenant and namespace equal to the endpoint scope.
///
/// # Errors
/// [`LockTokenInvalid`] for every failure, a foreign-namespace token included (INV-LK-17).
pub fn check_plaintext(
    text: &str,
    cluster: ClusterId,
    endpoint: &NamespaceScope,
) -> Result<CheckedLockToken, LockTokenInvalid> {
    // SEAM-06 INV-LK-17: every cause below returns the same value, so no answer tells a foreign token from a broken one
    check_bytes(&decode_text(text)?, cluster, endpoint)
}

/// [`check_plaintext`]'s steps on the raw 210 bytes (nv-stx-storage, which receives the token the lb forwarded in its
/// EXEC target): every check after the text decode, in the same order, with the same single refusal.
///
/// # Errors
/// [`LockTokenInvalid`] for every failure, a wrong length and a foreign-namespace token included (INV-LK-17).
pub fn check_bytes(
    raw: &[u8],
    cluster: ClusterId,
    endpoint: &NamespaceScope,
) -> Result<CheckedLockToken, LockTokenInvalid> {
    let bytes: [u8; TOKEN_LEN] = raw.try_into().map_err(|_| LockTokenInvalid)?;
    let header = parse_header(&bytes)?;
    if header.cluster != cluster {
        return Err(LockTokenInvalid);
    }
    // SEAM-06 INV-LK-17: a token never crosses its namespace (MVP §6 L450)
    if header.scope != *endpoint {
        return Err(LockTokenInvalid);
    }
    Ok(CheckedLockToken {
        header,
        token: LockToken(bytes),
    })
}

fn parse_header(bytes: &[u8; TOKEN_LEN]) -> Result<LockTokenHeader, LockTokenInvalid> {
    // The SEAM-02 structure rules first (version, kind registered, flag bits, authority code, zero IDs, expires ≠ 0, exact
    // length for payload_len); a 210-byte token that splits has payload_len 89
    let split = envelope::split(bytes).map_err(|_| LockTokenInvalid)?;
    if split.ciphertext.len() != PAYLOAD_LEN {
        return Err(LockTokenInvalid);
    }
    LockTokenHeader::from_envelope(&split.header)
}

/// Seals a lock token (the issuer side: the management host on acquire, reconcile, transfer and heartbeat re-issue).
///
/// `nonce` must be fresh for `key` (a CSPRNG draw in production; fixed only in golden vectors).
///
/// # Errors
/// [`LockTokenInvalid`] when the payload epoch differs from the header `scope_generation` (an issuer never builds what
/// a verifier refuses) or the AEAD refuses.
pub fn seal(
    header: &LockTokenHeader,
    payload: &LockTokenPayload,
    key: &[u8; 32],
    nonce: [u8; NONCE_LEN],
) -> Result<LockToken, LockTokenInvalid> {
    if payload.namespace_epoch != header.scope_generation {
        return Err(LockTokenInvalid);
    }
    let aad = header.encode()?;
    let mut ct = payload.encode();
    let k = aead_key(key)?;
    let tag = k
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&aad[..]),
            &mut ct,
        )
        .map_err(|_| LockTokenInvalid)?;
    let mut out = [0u8; TOKEN_LEN];
    out[..HEADER_LEN].copy_from_slice(&aad);
    out[HEADER_LEN..HEADER_LEN + PAYLOAD_LEN].copy_from_slice(&ct);
    out[HEADER_LEN + PAYLOAD_LEN..HEADER_LEN + PAYLOAD_LEN + NONCE_LEN].copy_from_slice(&nonce);
    out[HEADER_LEN + PAYLOAD_LEN + NONCE_LEN..].copy_from_slice(tag.as_ref());
    Ok(LockToken(out))
}

/// §3.8 step 5: AES-256-GCM open with the ring key the caller chose by `sealing_key_id` (step 4), header bytes `0..93`
/// as associated data; then the payload rules and payload `namespace_epoch` = header `scope_generation`.
///
/// Expiry is a separate, time-dependent check ([`CheckedLockToken::is_expired`]); step 6, whether the token is for the
/// target identity, is [`applies_to`].
///
/// # Errors
/// [`LockTokenInvalid`] for every failure (wrong key, tampered bytes, bad payload, epoch mismatch).
pub fn open(
    token: &CheckedLockToken,
    key: &[u8; 32],
) -> Result<LockTokenPayload, LockTokenInvalid> {
    let b = token.token.as_bytes();
    let (aad, rest) = b.split_at(HEADER_LEN);
    let (ct, rest) = rest.split_at(PAYLOAD_LEN);
    let (nonce, tag) = rest.split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| LockTokenInvalid)?;
    let mut in_out = [0u8; PAYLOAD_LEN + TAG_LEN];
    in_out[..PAYLOAD_LEN].copy_from_slice(ct);
    in_out[PAYLOAD_LEN..].copy_from_slice(tag);
    let k = aead_key(key)?;
    let plain = k
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            &mut in_out,
        )
        .map_err(|_| LockTokenInvalid)?;
    let payload = LockTokenPayload::decode(plain)?;
    if payload.namespace_epoch != token.header.scope_generation {
        return Err(LockTokenInvalid);
    }
    Ok(payload)
}

/// §3.8 step 6: the opened token is for `identity` (header tenant, namespace and bucket, and the payload digest). A
/// token for another identity is ignored for this one, not an error.
pub fn applies_to(
    token: &CheckedLockToken,
    payload: &LockTokenPayload,
    identity: &LockIdentity,
) -> bool {
    // SEAM-06 INV-LK-01: the identity is the full (tenant, namespace, bucket-id, exact key) tuple
    token.header.scope == identity.scope()
        && token.header.bucket == identity.bucket
        && payload.identity_digest == identity.digest()
}

fn aead_key(key: &[u8; 32]) -> Result<LessSafeKey, LockTokenInvalid> {
    UnboundKey::new(&AES_256_GCM, key)
        .map(LessSafeKey::new)
        .map_err(|_| LockTokenInvalid)
}

/// Strict base64url without padding, for the one length a lock token has (210 bytes = 280 characters, no partial
/// group, so there are no non-canonical trailing bits to refuse).
mod b64url {
    use super::{TOKEN_LEN, TOKEN_TEXT_LEN};

    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    pub(super) fn encode(b: &[u8]) -> String {
        let mut out = String::with_capacity(b.len().div_ceil(3) * 4);
        for chunk in b.chunks(3) {
            let n = chunk
                .iter()
                .enumerate()
                .fold(0u32, |n, (i, &v)| n | (u32::from(v) << (16 - 8 * i)));
            let chars = chunk.len() + 1;
            for i in 0..chars {
                let idx = (n >> (18 - 6 * i)) & 0x3F;
                out.push(char::from(ALPHABET[idx as usize]));
            }
        }
        out
    }

    fn value(c: u8) -> Option<u32> {
        Some(u32::from(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            // padding, whitespace, '+', '/' and everything else
            _ => return None,
        }))
    }

    /// The 210 bytes of an exactly-280-character token text, or `None`.
    pub(super) fn decode_token(text: &str) -> Option<[u8; TOKEN_LEN]> {
        let t = text.as_bytes();
        if t.len() != TOKEN_TEXT_LEN {
            return None;
        }
        let mut out = [0u8; TOKEN_LEN];
        // 280 = 70 × 4 and 210 = 70 × 3: both remainders are empty
        for (quad, dst) in t.as_chunks::<4>().0.iter().zip(out.as_chunks_mut::<3>().0) {
            let mut n = 0u32;
            for &c in quad {
                n = (n << 6) | value(c)?;
            }
            dst.copy_from_slice(&n.to_be_bytes()[1..]);
        }
        Some(out)
    }
}
