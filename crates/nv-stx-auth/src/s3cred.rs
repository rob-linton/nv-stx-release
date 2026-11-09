//! S3 credentials and SigV4 signing-key derivation (SEAM-14 §3.8, `s3cred.rs`).
//!
//! The `CredentialAuthority` runs in nv-stx-storage beside the CP-019 broker (OD-AUZ-01 (d)). Only date-scoped derived
//! keys leave it; nv-stx-lb caches them (the SEAM-07 grant cache, 65,536 entries, LRU, namespace-keyed) so the derive
//! runs once per (namespace, access key, date, region) cache miss, never per request. The credential sealing key comes
//! from the SEAM-13 §3.19 ring `s3-credential-seal` (OD-AUZ-02 (a)), never from the data KMS: no KMS call exists on
//! this path (D36).
//!
//! Inputs are plain values with the SEAM-07 §3.6.4 bounds; this crate names no nv-stx-s3 type (SEAM-01 §3.3). Stores
//! are traits the services implement, so the crate does no I/O.

use aws_lc_rs::hmac;
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{BucketId, CredentialId, NamespaceId, PrincipalId};
use nv_stx_types::{CredentialRef, NamespaceScope, ServiceInstanceRef, ServiceRole};
use zeroize::Zeroizing;

use crate::action::ActionId;
pub use crate::error::AuthError;

pub mod seal;

/// Most buckets or actions a restriction may list (SEAM-14 record table).
pub const RESTRICTION_MAX: usize = 64;
/// SEAM-07 §3.6.4: the access key ID is at most 128 ASCII bytes.
pub const ACCESS_KEY_ID_MAX: usize = 128;
/// SEAM-07 §3.6.4: the signing region is at most 32 ASCII bytes.
pub const REGION_MAX: usize = 32;
/// The signing scope's validity after the end of its date: 7 days and 15 minutes (SEAM-14 §3.8).
pub const SCOPE_GRACE_MS: u64 = (7 * 24 * 60 + 15) * 60 * 1000;
/// Length of the raw secret (SEAM-14: 30 bytes; text form 40 base64 characters).
pub const SECRET_LEN: usize = 30;

const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// A credential's lifecycle state (`Revoked` is terminal).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialState {
    /// Usable.
    Active,
    /// Temporarily unusable.
    Disabled,
    /// Permanently unusable.
    Revoked,
    /// Past its expiry.
    Expired,
}

/// The credential kind. `Temporary` is reserved for FF-001 and refused until qualified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialKind {
    /// A permanent access key.
    Permanent,
    /// Reserved: a temporary credential under a parent session.
    Temporary {
        /// The parent session.
        parent_session: CredentialId,
    },
}

/// Narrows a credential; never wider than its principal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialRestriction {
    buckets: Vec<BucketId>,
    actions: Vec<ActionId>,
}

impl CredentialRestriction {
    /// A restriction of at most [`RESTRICTION_MAX`] buckets and actions.
    ///
    /// # Errors
    /// [`AuthError::InvalidInput`] beyond the limit.
    pub fn new(buckets: Vec<BucketId>, actions: Vec<ActionId>) -> Result<Self, AuthError> {
        if buckets.len() > RESTRICTION_MAX || actions.len() > RESTRICTION_MAX {
            return Err(AuthError::InvalidInput);
        }
        Ok(Self { buckets, actions })
    }
    /// The allowed buckets.
    pub fn buckets(&self) -> &[BucketId] {
        &self.buckets
    }
    /// The allowed actions.
    pub fn actions(&self) -> &[ActionId] {
        &self.actions
    }
}

/// The AEAD-sealed 30-byte secret (sealed under the credential sealing key, OD-AUZ-02).
#[derive(Clone, PartialEq, Eq)]
pub struct SealedSecret {
    /// Sealing key ID in the ring.
    pub key_id: u32,
    /// AEAD nonce.
    pub nonce: [u8; 12],
    /// Ciphertext of the 30-byte secret.
    pub ct: [u8; SECRET_LEN],
    /// AEAD tag.
    pub tag: [u8; 16],
}

impl core::fmt::Debug for SealedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SealedSecret {{ key_id: {}, .. }}", self.key_id)
    }
}

// SEAM-18 INV-TEL-07: the sealed S3 secret (nonce, ciphertext, tag) has no telemetry form
impl nv_stx_telemetry::scope::NeverEmit for SealedSecret {}

/// An S3 credential record, stored in its namespace's policy domain (SEAM-14 §3.8).
#[derive(Debug, Clone)]
pub struct S3CredentialRecord {
    /// The credential.
    pub credential_id: CredentialId,
    /// 20 ASCII characters, `NX` and 18 base32 (`A-Z2-7`).
    pub access_key_id: String,
    /// The immutable tenant and namespace binding.
    pub scope: NamespaceScope,
    /// The principal.
    pub principal_id: PrincipalId,
    /// The kind.
    pub kind: CredentialKind,
    /// An optional narrowing.
    pub restriction: Option<CredentialRestriction>,
    /// The sealed secret.
    pub sealed_secret: SealedSecret,
    /// The state.
    pub state: CredentialState,
    /// The guard-key generation.
    pub credential_generation: CredentialGeneration,
    /// Creation time.
    pub created_at_ms: u64,
    /// Optional expiry.
    pub expires_at_ms: Option<u64>,
}

/// A record's access key ID is `NX` followed by 18 RFC 4648 base32 characters.
pub fn is_record_access_key_id(akid: &str) -> bool {
    let b = akid.as_bytes();
    b.len() == 20
        && b.starts_with(b"NX")
        && b.iter()
            .skip(2)
            .all(|c| c.is_ascii_uppercase() || (b'2'..=b'7').contains(c))
}

/// The date-scoped signing key and its binding (the SEAM-07 §3.6.4 `SigningKeyGrant` fields).
pub struct DerivedSigningKey {
    /// `kSigning`; never logged.
    pub k_signing: Zeroizing<[u8; 32]>,
    /// The credential and its generation.
    pub credential: CredentialRef,
    /// The principal.
    pub principal: PrincipalId,
    /// The namespace the key is bound to.
    pub namespace_id: NamespaceId,
    /// The credential's restriction.
    pub restriction: Option<CredentialRestriction>,
    /// min(credential expiry, end of the scope date + 7 days + 15 min): a validity bound, not a deadline.
    pub not_after_ms: u64,
}

impl core::fmt::Debug for DerivedSigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DerivedSigningKey")
            .field("k_signing", &"<redacted>")
            .field("credential", &self.credential)
            .field("namespace_id", &self.namespace_id)
            .field("not_after_ms", &self.not_after_ms)
            .finish_non_exhaustive()
    }
}

// SEAM-18 INV-TEL-07: kSigning is key material; the grant has no telemetry form
impl nv_stx_telemetry::scope::NeverEmit for DerivedSigningKey {}

/// Runs in nv-stx-storage beside the CP-019 broker and serves C2 `LookupCredential` (SEAM-03 §3.16).
pub trait CredentialAuthority: Send + Sync {
    /// Derive the date-scoped signing key for `access_key_id` under `scope`.
    ///
    /// # Errors
    /// [`AuthError`] as documented on each variant.
    fn derive(
        &self,
        scope: NamespaceScope,
        access_key_id: &[u8],
        date: [u8; 8],
        region: &str,
        caller: &ServiceInstanceRef,
    ) -> Result<DerivedSigningKey, AuthError>;
}

/// Finds a record by `(tenant, namespace, access key)`; implemented over CP-019 (SEAM-03).
pub trait RecordLookup: Send + Sync {
    /// The record under exactly this scope, or `None`.
    fn lookup(&self, scope: NamespaceScope, access_key_id: &str) -> Option<S3CredentialRecord>;
}

/// Opens a sealed secret with the SEAM-13 `s3-credential-seal` ring (never the data KMS). The AEAD binds the record's
/// tenant, namespace and credential (see [`seal`]), so a secret moved to another record does not open.
pub trait SecretOpener: Send + Sync {
    /// (0.28, §3.8 `derive` step 3a) True iff this opener holds every `s3-credential-seal` ring that may seal a record
    /// of `scope`: the cluster ring and, where the namespace's policy requires one, its `Namespace` ring (SEAM-13 §3.19).
    /// False after a restart and before re-delivery.
    ///
    /// Required, with no default: a default of `true` would let a wrapper that forgets to forward it fail open. An
    /// implementation that can swap its ring answers this and the following [`SecretOpener::open`] of one `derive`
    /// from one snapshot of the ring, so a ring dropped between the two calls never becomes a per-key step-7 answer.
    fn holds_ring(&self, scope: NamespaceScope) -> bool;

    /// The raw 30-byte secret.
    ///
    /// # Errors
    /// - [`AuthError::DependencyUnavailable`]: the held ring lacks the member the record's `key_id` names (the
    ///   generation-skew residual, §3.8), or the ring is not held.
    /// - [`AuthError::SealIntegrity`] (0.28): the member is held but the AEAD does not open (corruption, tampering, a
    ///   record moved to another scope, wrong key bytes under a held `key_id`).
    fn open(
        &self,
        scope: NamespaceScope,
        credential_id: CredentialId,
        sealed: &SealedSecret,
    ) -> Result<Zeroizing<[u8; SECRET_LEN]>, AuthError>;
}

/// Seals a new record's secret with the `s3-credential-seal` ring's `Active` member (the counterpart of
/// [`SecretOpener`]). The implementation picks the member itself, so a caller never holds or chooses a raw ring key.
pub trait SecretSealer: Send + Sync {
    /// The secret sealed for the record `(scope, credential_id)` under the ring's `Active` member, with a fresh nonce.
    ///
    /// # Errors
    /// [`AuthError::DependencyUnavailable`]: no `Active` member is held (never a fallback to a `VerifyOnly` one), or the
    /// key or the random source fails.
    fn seal_active(
        &self,
        scope: NamespaceScope,
        credential_id: CredentialId,
        secret: &[u8; SECRET_LEN],
    ) -> Result<SealedSecret, AuthError>;
}

/// Trusted time for expiry checks (SEAM-06 `TrustedClock` in production; never the local wall clock), Unix
/// milliseconds.
pub trait Clock: Send + Sync {
    /// Now, in Unix milliseconds, or `None` when trusted time is unavailable.
    fn now_ms(&self) -> Option<u64>;
}

/// The `CredentialAuthority` over a record lookup, a secret opener and a clock.
pub struct RecordCredentialAuthority<L, O, C> {
    lookup: L,
    opener: O,
    clock: C,
}

impl<L, O, C> RecordCredentialAuthority<L, O, C> {
    /// Compose the authority.
    pub fn new(lookup: L, opener: O, clock: C) -> Self {
        Self {
            lookup,
            opener,
            clock,
        }
    }
}

impl<L: RecordLookup, O: SecretOpener, C: Clock> CredentialAuthority
    for RecordCredentialAuthority<L, O, C>
{
    fn derive(
        &self,
        scope: NamespaceScope,
        access_key_id: &[u8],
        date: [u8; 8],
        region: &str,
        caller: &ServiceInstanceRef,
    ) -> Result<DerivedSigningKey, AuthError> {
        // SEAM-14 INV-AUZ-19: only nv-stx-lb receives date-scoped signing keys; workers and every other role receive
        // none. Checked before the lookup, so a refused caller learns nothing about the key.
        if caller.role != ServiceRole::Lb {
            return Err(AuthError::ServiceNotAssigned);
        }
        let date_start = date_start_ms(date)?;
        validate_region(region)?;
        // SEAM-14 OD-AUZ-05: cluster expiry needs trusted time; never the local wall clock. Checked before the lookup,
        // so a time outage answers the same for every key.
        let now = self.clock.now_ms().ok_or(AuthError::TimeUntrusted)?;
        // SEAM-14 INV-AUZ-41 OD-AUZ-29: (0.28, step 3a, option (r2)) no ring held for the endpoint's scope is a
        // key-independent outage: one answer for every key, before the key is validated or looked up, so step 7's 503
        // can never tell an Active key from an unknown one while the ring is not delivered
        if !self.opener.holds_ring(scope) {
            return Err(AuthError::DependencyUnavailable);
        }
        // A malformed access key ID cannot name a record: the same answer as any unknown key (binding check 1).
        let akid = validate_access_key_id(access_key_id).ok_or(AuthError::CredentialUnknown)?;
        // SEAM-14 INV-AUZ-18: the lookup is under the endpoint's namespace only; a key of another namespace is unknown
        // here, with the same answer as a key that exists nowhere (credential binding check 1).
        let rec = self
            .lookup
            .lookup(scope, akid)
            .ok_or(AuthError::CredentialUnknown)?;
        if rec.scope != scope || rec.access_key_id != akid {
            return Err(AuthError::CredentialUnknown);
        }
        let expired = rec.expires_at_ms.is_some_and(|e| e <= now);
        if rec.state != CredentialState::Active || expired || rec.kind != CredentialKind::Permanent
        {
            return Err(AuthError::CredentialRevoked);
        }
        let scope_end = date_start
            .checked_add(DAY_MS)
            .and_then(|v| v.checked_add(SCOPE_GRACE_MS));
        let scope_end = scope_end.ok_or(AuthError::InvalidInput)?;
        let not_after_ms = rec.expires_at_ms.map_or(scope_end, |e| e.min(scope_end));
        if not_after_ms <= now {
            return Err(AuthError::InvalidInput);
        }
        // SEAM-14 INV-AUZ-19: only the date-scoped derived key leaves; the raw secret stays in this process.
        // (0.28, step 7) A held ring that does not open the record answers `SealIntegrity`, passed through unchanged:
        // its code is the unknown key's, and the host, not this crate, raises the integrity alarm. A member the ring
        // lacks stays `DependencyUnavailable` (the generation-skew residual).
        let secret = self
            .opener
            .open(scope, rec.credential_id, &rec.sealed_secret)?;
        let k_signing = sigv4_signing_key(&secret, date, region);
        Ok(DerivedSigningKey {
            k_signing,
            credential: CredentialRef {
                id: rec.credential_id,
                generation: rec.credential_generation,
            },
            principal: rec.principal_id,
            namespace_id: rec.scope.namespace,
            restriction: rec.restriction,
            not_after_ms,
        })
    }
}

fn validate_access_key_id(akid: &[u8]) -> Option<&str> {
    if akid.is_empty()
        || akid.len() > ACCESS_KEY_ID_MAX
        || !akid.iter().all(|c| c.is_ascii_graphic())
    {
        return None;
    }
    core::str::from_utf8(akid).ok()
}

/// SEAM-07 §3.6.4 `SigningRegion`: ASCII, at most 32 bytes. Printable and without `/`, because the region is one
/// field of the `/`-separated credential scope; the bound is no narrower than SEAM-07's for any scope that parses.
fn validate_region(region: &str) -> Result<(), AuthError> {
    let ok = !region.is_empty()
        && region.len() <= REGION_MAX
        && region.bytes().all(|c| c.is_ascii_graphic() && c != b'/');
    if ok {
        Ok(())
    } else {
        Err(AuthError::InvalidInput)
    }
}

/// Unix milliseconds at the start (00:00 UTC) of an ASCII `yyyymmdd` date (1970 or later).
///
/// # Errors
/// [`AuthError::InvalidInput`] for a malformed or impossible date.
pub fn date_start_ms(date: [u8; 8]) -> Result<u64, AuthError> {
    let mut v = [0i64; 8];
    for (slot, c) in v.iter_mut().zip(date) {
        if !c.is_ascii_digit() {
            return Err(AuthError::InvalidInput);
        }
        *slot = i64::from(c - b'0');
    }
    let [y0, y1, y2, y3, m0, m1, d0, d1] = v;
    let year = y0 * 1000 + y1 * 100 + y2 * 10 + y3;
    let month = m0 * 10 + m1;
    let day = d0 * 10 + d1;
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let dim = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return Err(AuthError::InvalidInput),
    };
    if year < 1970 || day == 0 || day > dim {
        return Err(AuthError::InvalidInput);
    }
    // days since 1970-01-01 (H. Hinnant's days_from_civil; year >= 1970 so every term is non-negative)
    let (y, m) = if month <= 2 {
        (year - 1, month + 9)
    } else {
        (year, month - 3)
    };
    let era = y / 400;
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let days = u64::try_from(days).map_err(|_| AuthError::InvalidInput)?;
    days.checked_mul(DAY_MS).ok_or(AuthError::InvalidInput)
}

/// RFC 4648 §4 base64 of the 30-byte secret: exactly 40 characters, no padding (the secret's text form).
pub fn secret_text(secret: &[u8; SECRET_LEN]) -> Zeroizing<[u8; 40]> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Zeroizing::new([0u8; 40]);
    let (groups, _) = secret.as_chunks::<3>();
    let (cells, _) = out.as_chunks_mut::<4>();
    for (&[a, b, c], dst) in groups.iter().zip(cells.iter_mut()) {
        let n = (u32::from(a) << 16) | (u32::from(b) << 8) | u32::from(c);
        for (i, d) in dst.iter_mut().enumerate() {
            let shift = 18 - 6 * i;
            *d = ALPHABET[((n >> shift) & 0x3f) as usize];
        }
    }
    out
}

/// The SigV4 signing key for service `s3`:
/// `HMAC(HMAC(HMAC(HMAC("AWS4" ‖ secret_text, date), region), "s3"), "aws4_request")`.
pub fn sigv4_signing_key(
    secret: &[u8; SECRET_LEN],
    date: [u8; 8],
    region: &str,
) -> Zeroizing<[u8; 32]> {
    let text = secret_text(secret);
    sigv4_signing_key_for(&text[..], &date, region, "s3")
}

/// The SigV4 derivation for any secret text and service (the tests check it against the published example).
pub fn sigv4_signing_key_for(
    secret_text: &[u8],
    date: &[u8],
    region: &str,
    service: &str,
) -> Zeroizing<[u8; 32]> {
    let mut k_secret = Zeroizing::new(Vec::with_capacity(4 + secret_text.len()));
    k_secret.extend_from_slice(b"AWS4");
    k_secret.extend_from_slice(secret_text);
    let step = |key: &[u8], msg: &[u8]| -> Zeroizing<[u8; 32]> {
        // SEAM-15 OD-KEY-23: the HMAC key state lives in aws-lc's heap, outside any locked arena.
        let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), msg);
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(tag.as_ref());
        out
    };
    let k_date = step(&k_secret, date);
    let k_region = step(&k_date[..], region.as_bytes());
    let k_service = step(&k_region[..], service.as_bytes());
    step(&k_service[..], b"aws4_request")
}
