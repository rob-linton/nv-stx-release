//! SEAM-24 §3.3 `restore_handle`: sealing and opening the kind-4 scoped token (S4.18 T4-3c; the SEAM-13 owner's
//! ruling, binding). A codec only: T4-3d wires it to the restore routes and sets the TTL.
//!
//! - Envelope: the SEAM-02 §3.14 token ([`nv_stx_types::token`]) with `token_kind = 4`, `authority_scope` Cluster (the
//!   cluster ID), the namespace scope of the restore, no bucket, `scope_generation` = the payload's `stage_generation`,
//!   the caller's `expires_at_ms` and the ring `sealing_key_id`.
//! - Payload, 56 bytes ([`StageFence::handle_payload`]): `restore_id` at 0..16, `plan_digest` at 16..48,
//!   `stage_generation` (u64 big-endian) at 48..56. A sealed handle is [`RESTORE_HANDLE_LEN`] = 93 + 56 + 12 + 16 =
//!   177 bytes: header 0..93, ciphertext 93..149, nonce 149..161, tag 161..177.
//! - AEAD: AES-256-GCM, a fresh random 96-bit nonce per handle, the 93 header bytes as associated data (as
//!   `nv_stx_locks::token::seal`/`open`, which is lock-token typed and so mirrored here, not reused).
//! - Key: HKDF-SHA-256 (empty salt) of the `cp019-token-root` ring member named by `sealing_key_id`, info
//!   [`RESTORE_HANDLE_KEY_LABEL`] ‖ cluster ID: cluster-scoped, and never the lock-token or list-token key. The ring is
//!   reached through [`HandleKeyRing`], so this crate depends on no service.
//! - Seal takes the ring's `Active` member; open takes any `Active` or `VerifyOnly` member by `sealing_key_id`.
//! - Open refuses every failure with the one [`RestoreHandleInvalid`] (`BAK_RESTORE_HANDLE_INVALID`): tag, kind,
//!   structure, expiry, cluster, namespace scope, `key_id` and untrusted time alike. The cause is logged at debug only.
//! - Time: expiry is judged against kernel trusted time ([`QualifiedNow`]) only. No trusted time refuses; this module
//!   never reads a local clock.

use core::num::NonZeroU64;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::hkdf::{HKDF_SHA256, Salt};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_errors::{ErrorCode, bak, err};
use nv_stx_locks::time::{QualifiedNow, UnixMillis};
use nv_stx_types::id::ClusterId;
use nv_stx_types::principal::AuthorityScope;
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::token::{self, HEADER_LEN, NONCE_LEN, TAG_LEN, TokenHeader, TokenKind};

use crate::restore::{STAGE_FENCE_PAYLOAD_LEN, StageFence};

/// The HKDF info label of the restore-handle key, followed by the 16 cluster ID bytes. It differs from the lock-token
/// and list-token labels, so a handle key is never another kind's key.
pub const RESTORE_HANDLE_KEY_LABEL: &[u8] = b"nv-stx/SEAM-24/restore-handle/v1";

/// The length of a sealed restore handle: header 93 ‖ payload 56 ‖ nonce 12 ‖ tag 16.
pub const RESTORE_HANDLE_LEN: usize = HEADER_LEN + STAGE_FENCE_PAYLOAD_LEN + NONCE_LEN + TAG_LEN;

/// What the codec asks the ring a member for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyUse {
    /// Sealing a new handle: only an `Active` member (within its lifetime) answers.
    Seal,
    /// Opening a presented handle: an `Active` or `VerifyOnly` member answers.
    Open,
}

/// The `cp019-token-root` ring as the restore-handle codec sees it (the adapter over storage's `TokenRootRing` is
/// T4-3d's, on the `lock_token_key` pattern). An implementation answers by the member's SEAM-13 §3.19 state:
/// [`KeyUse::Seal`] only for an `Active` member, [`KeyUse::Open`] for an `Active` or `VerifyOnly` one, and `None` for
/// a `Retired` or absent one.
pub trait HandleKeyRing {
    /// The `key_id` new handles are sealed under (the ring's `Active` member), if any.
    fn active_key_id(&self) -> Option<u32>;
    /// The root key bytes of member `key_id` for `key_use`, or `None` when the ring holds no such member or its state
    /// does not admit `key_use`.
    fn root_key(&self, key_id: u32, key_use: KeyUse) -> Option<&[u8; 32]>;
}

/// What a presented handle must match: the cluster that issued it and the namespace of the request path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandleScope {
    /// This cluster (the handle's `authority_id`, and the key derivation's info).
    pub cluster: ClusterId,
    /// The caller's tenant and namespace.
    pub scope: NamespaceScope,
}

/// The one refusal of [`open`], whatever the cause (`BAK_RESTORE_HANDLE_INVALID`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestoreHandleInvalid;

impl RestoreHandleInvalid {
    /// The registered SEAM-24 §6.1 code.
    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        bak::BAK_RESTORE_HANDLE_INVALID
    }
}

impl core::fmt::Display for RestoreHandleInvalid {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("BAK_RESTORE_HANDLE_INVALID")
    }
}

impl std::error::Error for RestoreHandleInvalid {}

/// An issuer-side refusal of [`seal`]: the client presented nothing, so it is `ERR_INTERNAL`, never
/// `BAK_RESTORE_HANDLE_INVALID`. [`Self::reason`] names the cause class only (no key bytes, no scope).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandleSealRefused(&'static str);

impl HandleSealRefused {
    /// The registered code a caller raises.
    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        err::ERR_INTERNAL
    }

    /// The cause class.
    #[must_use]
    pub const fn reason(&self) -> &'static str {
        self.0
    }
}

impl core::fmt::Display for HandleSealRefused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "restore handle seal refused: {}", self.0)
    }
}

impl std::error::Error for HandleSealRefused {}

/// The cluster-scoped restore-handle key of ring root `root` (HKDF-SHA-256, empty salt, info label ‖ cluster ID),
/// straight into an AES-256-GCM key so no derived key bytes are held.
fn handle_key(root: &[u8; 32], cluster: &ClusterId) -> Option<LessSafeKey> {
    // SEAM-02 OD-DM-08: stopgap, kind 4 has no cluster ring yet (SEAM-13 §3.19)
    let info: [&[u8]; 2] = [RESTORE_HANDLE_KEY_LABEL, cluster.as_bytes()];
    let prk = Salt::new(HKDF_SHA256, &[]).extract(root);
    let okm = prk.expand(&info, &AES_256_GCM).ok()?;
    Some(LessSafeKey::new(UnboundKey::from(okm)))
}

fn seal_refused(key_id: Option<u32>, cause: &'static str) -> HandleSealRefused {
    tracing::error!(sealing_key_id = ?key_id, cause, "restore handle seal refused");
    HandleSealRefused(cause)
}

/// Seals the handle of `fence` for `handle` (cluster and namespace), expiring at `expires_at_ms` (the caller's
/// trusted now plus the TTL T4-3d sets), under the ring's `Active` member.
///
/// # Errors
/// [`HandleSealRefused`] (`ERR_INTERNAL`) when the ring has no `Active` member or will not seal with it, when
/// `expires_at_ms` is above `i64::MAX` (a verifier could not compare it), or when the random source or the AEAD fails.
pub fn seal<R: HandleKeyRing + ?Sized>(
    ring: &R,
    handle: &HandleScope,
    fence: &StageFence,
    expires_at_ms: NonZeroU64,
) -> Result<Vec<u8>, HandleSealRefused> {
    let mut nonce = [0u8; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| seal_refused(ring.active_key_id(), "random source"))?;
    seal_with_nonce(ring, handle, fence, expires_at_ms, nonce)
}

pub(crate) fn seal_with_nonce<R: HandleKeyRing + ?Sized>(
    ring: &R,
    handle: &HandleScope,
    fence: &StageFence,
    expires_at_ms: NonZeroU64,
    nonce: [u8; NONCE_LEN],
) -> Result<Vec<u8>, HandleSealRefused> {
    let key_id = ring
        .active_key_id()
        .ok_or_else(|| seal_refused(None, "no active key"))?;
    // SEAM-02 INV-DM-19: an issuer never builds what a verifier refuses
    if i64::try_from(expires_at_ms.get()).is_err() {
        return Err(seal_refused(Some(key_id), "expires_at_ms above i64::MAX"));
    }
    let root = ring
        .root_key(key_id, KeyUse::Seal)
        .ok_or_else(|| seal_refused(Some(key_id), "active key does not seal"))?;
    let header = TokenHeader {
        kind: TokenKind::RestoreHandle,
        authority: AuthorityScope::Cluster(handle.cluster),
        scope: handle.scope,
        bucket: None,
        scope_generation: fence.generation.get(),
        expires_at_ms,
        sealing_key_id: key_id,
    };
    let key = handle_key(root, &handle.cluster)
        .ok_or_else(|| seal_refused(Some(key_id), "key derivation"))?;
    seal_envelope(&header, &fence.handle_payload(), &key, nonce)
        .map_err(|cause| seal_refused(Some(key_id), cause))
}

/// The SEAM-02 §3.14 envelope of `payload` under `header`, sealed with `key`.
fn seal_envelope(
    header: &TokenHeader,
    payload: &[u8],
    key: &LessSafeKey,
    nonce: [u8; NONCE_LEN],
) -> Result<Vec<u8>, &'static str> {
    let aad = header.encode(payload.len()).map_err(|_| "header")?;
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len() + NONCE_LEN + TAG_LEN);
    out.extend_from_slice(&aad);
    out.extend_from_slice(payload);
    let tag = key
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            out.get_mut(HEADER_LEN..).ok_or("buffer")?,
        )
        .map_err(|_| "aead")?;
    out.extend_from_slice(&nonce);
    out.extend_from_slice(tag.as_ref());
    Ok(out)
}

fn refuse(cause: &'static str) -> RestoreHandleInvalid {
    // SEAM-02 INV-DM-19: the cause goes to a debug log only; the caller sees the one uniform refusal
    tracing::debug!(cause, "restore handle refused");
    RestoreHandleInvalid
}

/// Opens a presented restore handle and returns its stage fence, after every check against `expect`.
///
/// `trusted_now` is the kernel's qualified time; `None` (no trusted time) refuses. A handle that may have reached its
/// `expires_at_ms` (the qualified upper bound at or past it) is refused.
///
/// # Errors
/// [`RestoreHandleInvalid`] for every failure: no trusted time, a structure the envelope refuses, a kind other than 4,
/// another cluster, a bucket, another tenant or namespace, an expired handle, a `sealing_key_id` the ring will not
/// open with, a tag that does not verify, a payload that is not one stage fence, or a payload generation other than
/// the header's `scope_generation`.
pub fn open<R: HandleKeyRing + ?Sized>(
    ring: &R,
    bytes: &[u8],
    expect: &HandleScope,
    trusted_now: Option<&QualifiedNow>,
) -> Result<StageFence, RestoreHandleInvalid> {
    // SEAM-06 INV-LK-35: expiry is judged on qualified time only; without it nothing is compared and the handle refused
    let now = trusted_now.ok_or_else(|| refuse("no trusted time"))?;
    if bytes.len() != RESTORE_HANDLE_LEN {
        return Err(refuse("length"));
    }
    let s = token::split(bytes).map_err(|_| refuse("envelope structure"))?;
    let h = &s.header;
    // SEAM-02 INV-DM-19: scope fields are checked before any key work, the same refusal as a bad tag
    if h.kind != TokenKind::RestoreHandle {
        return Err(refuse("token kind"));
    }
    if h.authority != AuthorityScope::Cluster(expect.cluster) {
        return Err(refuse("authority"));
    }
    if h.scope != expect.scope {
        return Err(refuse("namespace scope"));
    }
    if h.bucket.is_some() {
        return Err(refuse("bucket"));
    }
    let expires = i64::try_from(h.expires_at_ms.get()).map_err(|_| refuse("expiry range"))?;
    // A restore handle is a bearer authority and fails closed: valid only while the qualified UPPER bound is before
    // expiry (SEAM-13 owner, 23 Nov 2026); INV-LK-35's lower bound answers whether a lease may still be held, not this
    if now.possibly_reached(UnixMillis::from_millis(expires)) {
        return Err(refuse("expired"));
    }
    let root = ring
        .root_key(h.sealing_key_id, KeyUse::Open)
        .ok_or_else(|| refuse("sealing key"))?;
    let key = handle_key(root, &expect.cluster).ok_or_else(|| refuse("key derivation"))?;
    let mut buf = s.ciphertext.to_vec();
    key.open_in_place_separate_tag(
        Nonce::assume_unique_for_key(*s.nonce),
        Aad::from(s.aad),
        s.tag,
        &mut buf[..],
    )
    .map_err(|_| refuse("tag"))?;
    let fence = StageFence::from_payload(&buf).map_err(|_| refuse("payload"))?;
    if fence.generation.get() != h.scope_generation {
        return Err(refuse("generation"));
    }
    Ok(fence)
}

#[cfg(test)]
#[path = "restore_handle_tests.rs"]
mod tests;
