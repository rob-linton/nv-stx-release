//! Sealing and opening of the scoped-token envelope for the kinds CP-019 issues (1, 6, 7 and the §3.16 kind-8
//! `ReadPlanToken`): SEAM-03 §3.10 "Sealing in code" (0.19) over SEAM-02 §3.14 (`nv_stx_types::token`).
//!
//! - The per-namespace key is HKDF-SHA-256 of the `cp019-token-root` ring key named by `sealing_key_id`, with an empty
//!   salt and info `tenant_id ‖ namespace_id ‖ "list-token"`; it goes straight into an AES-256-GCM key, so no raw
//!   derived key bytes are held.
//! - AES-256-GCM, a fresh 96-bit random nonce per token, the 93-byte header as associated data.
//! - Only an `Active` ring key within its `not_after_ms` seals; `Active` and `VerifyOnly` keys open.
//! - Every open failure is `MD_TOKEN_INVALID`, the same for every cause; every seal failure is `ERR_INTERNAL` (the
//!   client sent no token), logged with the key ID and the cause class only.
//! - A per-member seal counter per derived key alarms once at 2^31 seals.
//!
//! The ring is reached through [`TokenRootRing`]; in the skeleton only the sealed test-doubles fixture implements it
//! (SEAM-03 OD-MD-29), until SEAM-13 §3.19 delivers the ring to the CP-019 identity.

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::hkdf::{HKDF_SHA256, Salt};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_errors::{NvStxError, err, md};
use nv_stx_metadata::authority::MdError;
use nv_stx_types::id::BucketId;
use nv_stx_types::principal::AuthorityScope;
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::token::{
    self, HEADER_LEN, NONCE_LEN, PAYLOAD_MAX, TAG_LEN, TokenHeader, TokenKind,
};
use zeroize::Zeroizing;

use std::collections::HashMap;
use std::sync::Mutex;

/// The seal count per derived key at which CP-019 alarms (SEAM-03 §3.10), well below the 2^32 random-nonce bound.
pub const SEAL_ALARM_AT: u64 = 1 << 31;

/// A `cp019-token-root` ring member's state (a mirror of SEAM-13 §3.19 `ServiceSecretRing.keys[].state`).
// SEAM-03 OD-MD-29: stand-in until SEAM-13 ring delivery publishes the type; then this becomes a conversion
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RingKeyState {
    /// Seals and opens.
    Active,
    /// Opens only (the previous key, kept for at least one token lifetime).
    VerifyOnly,
    /// Neither.
    Retired,
}

/// One ring member as the sealer sees it. `Debug` is not derived: the secret is never rendered.
pub struct RingKey<'a> {
    pub secret: &'a Zeroizing<[u8; 32]>,
    pub state: RingKeyState,
    /// The member's `not_after_ms` (SEAM-13 §3.19): sealing stops at it; opening is governed by `state` alone.
    pub not_after_ms: u64,
}

/// The `cp019-token-root` ring (SEAM-13 §3.19), delivered only to the CP-019 identity.
// SEAM-03 OD-MD-29: a skeleton port (OD-MD-18 custody); its only implementation is the sealed test-doubles fixture
pub trait TokenRootRing: Send + Sync {
    /// The member with this `key_id`, if the ring holds one.
    fn key(&self, key_id: u32) -> Option<RingKey<'_>>;
    /// The `key_id` new tokens are sealed under, if the ring has one.
    fn active(&self) -> Option<u32>;
}

/// What a token must match to open (SEAM-02 §3.14 verification; SEAM-03 §3.10).
#[derive(Clone, Copy, Debug)]
pub struct Expect {
    pub kind: TokenKind,
    pub authority: AuthorityScope,
    pub scope: NamespaceScope,
    /// `Some` for a bucket-bound token: the bucket it must name.
    pub bucket: Option<BucketId>,
    /// The current `EndpointGeneration` (data tokens).
    pub scope_generation: u64,
    /// Trusted time (SEAM-06), Unix milliseconds.
    pub now_ms: u64,
}

/// Seals per derived key, keyed by `(sealing_key_id, tenant, namespace)`.
type SealCounts = HashMap<(u32, [u8; 16], [u8; 16]), u64>;

/// The count map is pruned of keys out of the ring or Retired when a new derived key would take it to this size.
pub const PRUNE_AT: usize = 4_096;

/// Seals and opens CP-019's tokens, with the per-member seal counter of SEAM-03 §3.10.
pub struct TokenSealer {
    alarm_at: u64,
    /// Seals per derived key `(sealing_key_id, tenant, namespace)`. Bounded by the ring's live keys times the
    /// namespaces this member serves; a rotated-out key's entries stop growing.
    counts: Mutex<SealCounts>,
}

impl Default for TokenSealer {
    fn default() -> Self {
        Self::new()
    }
}

fn token_invalid() -> MdError {
    NvStxError::builder(md::MD_TOKEN_INVALID).build()
}

/// The kinds CP-019 issues from the `cp019-token-root` ring (SEAM-02 OD-DM-08 (d)); every other kind has its own ring.
fn cp019_kind(kind: TokenKind) -> bool {
    matches!(
        kind,
        TokenKind::ListContinuation
            | TokenKind::SearchCursor
            | TokenKind::CatalogSnapshotCursor
            | TokenKind::ReadPlan
    )
}

fn seal_failed(key_id: Option<u32>, cause: &'static str) -> MdError {
    // SEAM-03 INV-MD-27 OD-MD-18: an issuer-side failure is internal and names the key ID and the cause class only
    // (never key bytes or the payload); the client sent no token and is never blamed with MD_TOKEN_INVALID
    tracing::error!(sealing_key_id = ?key_id, cause, "CP-019 token seal refused");
    NvStxError::builder(err::ERR_INTERNAL).build()
}

/// The per-namespace AES-256-GCM key (SEAM-03 §3.10): HKDF-SHA-256, empty salt, info tenant ‖ namespace ‖ "list-token".
fn namespace_key(ring_key: &[u8; 32], scope: &NamespaceScope) -> Option<LessSafeKey> {
    let info: [&[u8]; 3] = [
        scope.tenant.as_bytes(),
        scope.namespace.as_bytes(),
        b"list-token",
    ];
    let prk = Salt::new(HKDF_SHA256, &[]).extract(ring_key);
    let okm = prk.expand(&info, &AES_256_GCM).ok()?;
    Some(LessSafeKey::new(UnboundKey::from(okm)))
}

impl TokenSealer {
    pub fn new() -> Self {
        Self::with_alarm_at(SEAL_ALARM_AT)
    }

    /// A sealer that alarms at `alarm_at` seals per derived key (tests drive it with a small value).
    pub fn with_alarm_at(alarm_at: u64) -> Self {
        Self {
            alarm_at,
            counts: Mutex::new(HashMap::new()),
        }
    }

    /// Seals `payload` under `header` with the ring's `Active` key; `header.sealing_key_id` is replaced by that key's
    /// ID.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the ring has no usable `Active` key (none, unknown to `key()`, not `Active`, past its
    /// `not_after_ms`), the payload is above 2,048 bytes, or the random source fails.
    pub fn seal<R: TokenRootRing + ?Sized>(
        &self,
        ring: &R,
        header: &TokenHeader,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<Vec<u8>, MdError> {
        let mut nonce = [0u8; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| seal_failed(ring.active(), "random source"))?;
        self.seal_with_nonce(ring, header, payload, now_ms, nonce)
    }

    fn seal_with_nonce<R: TokenRootRing + ?Sized>(
        &self,
        ring: &R,
        header: &TokenHeader,
        payload: &[u8],
        now_ms: u64,
        nonce: [u8; NONCE_LEN],
    ) -> Result<Vec<u8>, MdError> {
        // SEAM-03 INV-MD-27 OD-MD-18: CP-019 seals only its own kinds with this ring
        if !cp019_kind(header.kind) {
            return Err(seal_failed(
                ring.active(),
                "token kind not issued by CP-019",
            ));
        }
        // SEAM-03 INV-MD-27: a kind-8 read plan is always bucket-bound (§3.16 "flags bit 0 always set")
        if header.kind == TokenKind::ReadPlan && header.bucket.is_none() {
            return Err(seal_failed(ring.active(), "read plan without a bucket"));
        }
        let key_id = ring
            .active()
            .ok_or_else(|| seal_failed(None, "no active key"))?;
        let member = ring
            .key(key_id)
            .ok_or_else(|| seal_failed(Some(key_id), "active key unknown"))?;
        // SEAM-03 OD-MD-18: only an Active member within its lifetime seals
        if member.state != RingKeyState::Active {
            return Err(seal_failed(Some(key_id), "active key not Active"));
        }
        if now_ms >= member.not_after_ms {
            return Err(seal_failed(Some(key_id), "active key past not_after"));
        }
        if payload.len() > PAYLOAD_MAX {
            return Err(seal_failed(Some(key_id), "payload above 2048 bytes"));
        }
        let header = TokenHeader {
            sealing_key_id: key_id,
            ..*header
        };
        let aad = header
            .encode(payload.len())
            .map_err(|_| seal_failed(Some(key_id), "header"))?;
        let key = namespace_key(member.secret, &header.scope)
            .ok_or_else(|| seal_failed(Some(key_id), "key derivation"))?;
        let mut out = Vec::with_capacity(HEADER_LEN + payload.len() + NONCE_LEN + TAG_LEN);
        out.extend_from_slice(&aad);
        out.extend_from_slice(payload);
        let tag = key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                out.get_mut(HEADER_LEN..)
                    .ok_or_else(|| seal_failed(Some(key_id), "buffer"))?,
            )
            .map_err(|_| seal_failed(Some(key_id), "aead"))?;
        out.extend_from_slice(&nonce);
        out.extend_from_slice(tag.as_ref());
        self.count(ring, key_id, &header.scope);
        Ok(out)
    }

    /// Derived keys counted so far (the size of the count map; lane nv-stx's A1 on #565 bounds it).
    pub fn counted_keys(&self) -> usize {
        match self.counts.lock() {
            Ok(g) => g.len(),
            Err(p) => p.into_inner().len(),
        }
    }

    fn count<R: TokenRootRing + ?Sized>(&self, ring: &R, key_id: u32, scope: &NamespaceScope) {
        let k = (
            key_id,
            *scope.tenant.as_bytes(),
            *scope.namespace.as_bytes(),
        );
        // a poisoned counter map is recovered: the counter is an alarm, never a reason to stop sealing
        let mut counts = match self.counts.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        // lane nv-stx's A1 on #565: past PRUNE_AT entries, drop the counts of keys out of the ring or Retired. A
        // VerifyOnly key keeps its count (it no longer seals, but the ring still lists it for opening). Only on growth,
        // never on every seal (the GET path seals under this lock)
        if counts.len() >= PRUNE_AT && !counts.contains_key(&k) {
            counts.retain(|(id, _, _), _| {
                ring.key(*id)
                    .is_some_and(|m| m.state != RingKeyState::Retired)
            });
        }
        let n = counts.entry(k).or_insert(0);
        *n = n.saturating_add(1);
        if *n == self.alarm_at {
            // SEAM-03 INV-MD-27 OD-MD-18: the early-rotation signal, once per derived key
            tracing::error!(
                sealing_key_id = key_id,
                tenant = ?scope.tenant,
                namespace = ?scope.namespace,
                seals = *n,
                "CP-019 token seal counter reached the alarm threshold; rotate the cp019-token-root ring"
            );
        }
    }

    /// Opens a token and returns its payload, after every SEAM-02 §3.14 check against `expect`.
    ///
    /// # Errors
    /// `MD_TOKEN_INVALID` for every failure, whatever the cause.
    pub fn open<R: TokenRootRing + ?Sized>(
        &self,
        ring: &R,
        bytes: &[u8],
        expect: &Expect,
    ) -> Result<Zeroizing<Vec<u8>>, MdError> {
        // SEAM-03 INV-MD-02: the structure and every scope field are checked before any key work, and a mismatch is
        // the same refusal as a bad tag, so nothing about another scope is disclosed (SEAM-02 INV-DM-19)
        if !cp019_kind(expect.kind) {
            return Err(token_invalid());
        }
        let s = token::split(bytes).map_err(|_| token_invalid())?;
        let h = &s.header;
        if h.kind != expect.kind
            || (h.kind == TokenKind::ReadPlan && h.bucket.is_none())
            || h.authority != expect.authority
            || h.scope != expect.scope
            || h.bucket != expect.bucket
            || h.scope_generation != expect.scope_generation
            || h.expires_at_ms.get() <= expect.now_ms
        {
            return Err(token_invalid());
        }
        let member = ring.key(h.sealing_key_id).ok_or_else(token_invalid)?;
        if !matches!(
            member.state,
            RingKeyState::Active | RingKeyState::VerifyOnly
        ) {
            return Err(token_invalid());
        }
        let key = namespace_key(member.secret, &h.scope).ok_or_else(token_invalid)?;
        let mut buf = Zeroizing::new(s.ciphertext.to_vec());
        key.open_in_place_separate_tag(
            Nonce::assume_unique_for_key(*s.nonce),
            Aad::from(s.aad),
            s.tag,
            &mut buf[..],
        )
        .map_err(|_| token_invalid())?;
        Ok(buf)
    }
}

#[cfg(test)]
#[path = "token_seal_tests.rs"]
mod tests;
