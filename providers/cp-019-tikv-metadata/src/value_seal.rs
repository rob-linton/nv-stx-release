//! Metadata-value sealing (S4.15 MV-c; SEAM-03 §3.22, `value_protection = 0x02`): the body of a value of a namespace
//! that selected `Sealed` on its NamespaceSecurityProfile `0xC0` is sealed under that namespace's `metadata-value`
//! working key, leased from the data-KMS (SEAM-15 §3.6 mode 1, `leased-working-key`).
//!
//! **Sealed body v1** (OD-KEY-14 interim construction; SEAM-03 owns these bytes):
//! `0x01 ‖ key_id[16] ‖ key_version u64 BE ‖ salt[16] ‖ nonce[12] ‖ ct ‖ tag[16]`.
//! - subkey = HKDF-SHA-384(salt, working key, info `"nvstx-seal-v1" ‖ purpose 0x0004 (u16 BE) ‖ tenant ‖ namespace`),
//!   used as an AES-256-GCM key; the salt is random per sealer instance (per process) and replaced after 2^32 seals;
//!   the nonce is random per seal.
//! - AAD = `u16 BE key length ‖ encoded MD key ‖ the value header's fixed part (domain, family, protection 0x02,
//!   schema_id, schema_version, flags, owner_tenant, owner_namespace, record_revision) ‖ 0x01 ‖ key_id ‖ key_version`,
//!   so a sealed body copied under another key, into another namespace, or under a changed header field fails to open.
//!
//! Reads decide from each value's own header byte (nv-stx5 ruling (b)): `0x01` values pass through untouched with no
//! key call; a `0x02` value is opened, or refused when no sealer is wired. Opening re-encodes the value as the `0x01`
//! value it was before sealing, at the one read choke point (`head_place::PlacedTxn` / `PlacedSnap`), so every typed
//! reader above it is unchanged; a `0x02` value that reaches `authority::decode_record` is refused there.
//!
//! The working key leaves its locked arena slot only through `WorkingKeyLease::expose_to` into the HKDF of one seal or
//! open; leases are cached per (namespace, key ID, version) until shortly before their `local_deadline` and leased
//! again after it. A lease is taken on tokio's blocking pool (`spawn_blocking`), never on a runtime worker, and never
//! under a lock another caller needs.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::hkdf::{HKDF_SHA384, Salt};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_kms_client::secret::KeyImportSink;
use nv_stx_kms_client::working::{WorkingKeyLease, WorkingKeySource};
use nv_stx_kms_proto::keyref::KeyVersion;
use nv_stx_kms_proto::lease_types::KeySelector;
use nv_stx_kms_proto::registry::{KeyOps, KeyPurpose};
use nv_stx_locks::MonotonicClock;
use nv_stx_metadata::authority::FAMILY_NAMESPACE_SECURITY_PROFILE;
use nv_stx_metadata::key::DomainClass;
use nv_stx_metadata::value::{ValueHeader, ValueProtection, decode_value, encode_value};
use nv_stx_types::id::{KeyId, NamespaceId, TenantId};
use nv_stx_types::scope::NamespaceScope;

/// The sealed body's format byte (v1).
pub const SEALED_BODY_V1: u8 = 0x01;
/// HKDF info label of the OD-KEY-14 interim construction.
pub const SEAL_INFO_LABEL: &[u8] = b"nvstx-seal-v1";
/// Seals one salt may take before the sealer draws a fresh one (OD-KEY-14: ≤ 2^32 per salt).
pub const SEALS_PER_SALT: u64 = 1 << 32;
/// `0x01 ‖ key_id ‖ key_version ‖ salt ‖ nonce` before the ciphertext.
pub const SEALED_PREFIX_LEN: usize = 1 + 16 + 8 + 16 + NONCE_LEN;
/// The AES-GCM tag after the ciphertext.
pub const TAG_LEN: usize = 16;
/// What sealing adds to a body.
pub const SEAL_OVERHEAD: usize = SEALED_PREFIX_LEN + TAG_LEN;
/// A cached lease is leased again this long before its `local_deadline`.
const RELEASE_MARGIN_NS: u64 = 5_000_000_000;
/// Cached leases above which expired ones are pruned.
const CACHE_PRUNE_AT: usize = 4_096;

/// Why a seal or an open failed. The broker maps `Malformed` to `MD_VALUE_MALFORMED` and every other cause to
/// `MD_AUTHORITY_UNAVAILABLE`; none of them ever yields plaintext or a `0x01` write in place of a sealed one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealError {
    /// A sealed value was read, or a sealed namespace written, with no sealer wired.
    NotWired,
    /// The working key could not be leased (the KMS refused or is unreachable, no key authority is configured).
    KeyUnavailable,
    /// The sealed body does not parse or does not authenticate (another key, namespace or header, or tampered bytes).
    Malformed,
    /// The random source or the crypto library failed.
    Internal,
}

/// Whether a value with `header` is sealed when its namespace selected `Sealed`: every Namespace-domain value written
/// through the commit loop except the NamespaceSecurityProfile `0xC0` itself (which carries the selection and must be
/// readable to find it). Deployment, Infrastructure, Administrative and NamespaceStaging values never are.
#[must_use]
pub fn seals(header: &ValueHeader) -> bool {
    header.domain == DomainClass::Namespace
        && header.family != FAMILY_NAMESPACE_SECURITY_PROFILE
        && header.protection == ValueProtection::None
        && header.owner_namespace != [0u8; 16]
}

/// Whether stored `bytes` claim `value_protection = 0x02` (a cheap look at the §3.5 fixed bytes, no decode): the read
/// path's one test on every value, so a `0x01` value costs nothing more.
#[must_use]
pub fn is_sealed(bytes: &[u8]) -> bool {
    bytes.len() > 5 && bytes[0] == 0x4D && bytes[1] == 0x44 && bytes[2] == 1 && bytes[5] == 0x02
}

/// The salt sealing uses now, and how many seals it has taken.
struct SaltState {
    salt: [u8; 16],
    used: u64,
}

/// Cached working-key leases: the current one per namespace (to seal), and each exact version (to open).
#[derive(Default)]
struct Cache {
    current: BTreeMap<NamespaceScope, Arc<WorkingKeyLease>>,
    exact: BTreeMap<(NamespaceScope, [u8; 16], u64), Arc<WorkingKeyLease>>,
}

/// Seals and opens metadata values under leased `metadata-value` working keys (module docs).
pub struct ValueSealer {
    source: Arc<dyn WorkingKeySource>,
    clock: Arc<dyn MonotonicClock + Send + Sync>,
    salt: Mutex<SaltState>,
    cache: Mutex<Cache>,
}

impl core::fmt::Debug for ValueSealer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ValueSealer").finish_non_exhaustive()
    }
}

fn random<const N: usize>() -> Result<[u8; N], SealError> {
    let mut b = [0u8; N];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| SealError::Internal)?;
    Ok(b)
}

fn scope_of(header: &ValueHeader) -> Result<NamespaceScope, SealError> {
    Ok(NamespaceScope {
        tenant: TenantId::from_bytes(header.owner_tenant).map_err(|_| SealError::Malformed)?,
        namespace: NamespaceId::from_bytes(header.owner_namespace)
            .map_err(|_| SealError::Malformed)?,
    })
}

/// The AAD of a sealed body (module docs).
fn aad_of(key: &[u8], h: &ValueHeader, key_id: &[u8; 16], key_version: u64) -> Vec<u8> {
    let mut a = Vec::with_capacity(2 + key.len() + 49 + 25);
    a.extend_from_slice(&u16::try_from(key.len()).unwrap_or(u16::MAX).to_be_bytes());
    a.extend_from_slice(key);
    a.push(h.domain.byte());
    a.push(h.family);
    a.push(0x02);
    a.extend_from_slice(&h.schema_id.to_be_bytes());
    a.extend_from_slice(&h.schema_version.to_be_bytes());
    a.extend_from_slice(&h.flags.to_be_bytes());
    a.extend_from_slice(&h.owner_tenant);
    a.extend_from_slice(&h.owner_namespace);
    a.extend_from_slice(&h.record_revision.to_be_bytes());
    a.push(SEALED_BODY_V1);
    a.extend_from_slice(key_id);
    a.extend_from_slice(&key_version.to_be_bytes());
    a
}

/// The AES-256-GCM subkey of `salt` and `scope` from the working key the sink is lent.
struct Subkey<'a> {
    salt: &'a [u8; 16],
    scope: &'a NamespaceScope,
    out: Option<LessSafeKey>,
}

impl KeyImportSink for Subkey<'_> {
    fn import(&mut self, working_key: &[u8]) {
        self.out = subkey(working_key, self.salt, self.scope);
    }
}

fn subkey(working_key: &[u8], salt: &[u8; 16], scope: &NamespaceScope) -> Option<LessSafeKey> {
    let purpose = KeyPurpose::MetadataValue.code().to_be_bytes();
    let info: [&[u8]; 4] = [
        SEAL_INFO_LABEL,
        &purpose,
        scope.tenant.as_bytes(),
        scope.namespace.as_bytes(),
    ];
    // SEAM-15 OD-KEY-23: the HKDF-SHA-384 pseudo-random key is aws-lc state in its own heap, outside the locked arena
    let prk = Salt::new(HKDF_SHA384, salt).extract(working_key);
    let okm = prk.expand(&info, &AES_256_GCM).ok()?;
    // SEAM-15 OD-KEY-23: the AES-256-GCM key schedule lives in aws-lc's heap; it is dropped after this one seal or open
    Some(LessSafeKey::new(UnboundKey::from(okm)))
}

/// The fixed fields of a sealed body before its ciphertext.
#[derive(Clone, Copy)]
struct Prefix {
    key_id: [u8; 16],
    key_version: u64,
    salt: [u8; 16],
    nonce: [u8; NONCE_LEN],
}

/// Seals `body` with `aead` (pure: the golden's entry point).
fn seal_body(
    aead: &LessSafeKey,
    key: &[u8],
    header: &ValueHeader,
    p: Prefix,
    body: &[u8],
) -> Result<Vec<u8>, SealError> {
    let aad = aad_of(key, header, &p.key_id, p.key_version);
    let mut out = Vec::with_capacity(SEAL_OVERHEAD + body.len());
    out.push(SEALED_BODY_V1);
    out.extend_from_slice(&p.key_id);
    out.extend_from_slice(&p.key_version.to_be_bytes());
    out.extend_from_slice(&p.salt);
    out.extend_from_slice(&p.nonce);
    let mut ct = body.to_vec();
    aead.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(p.nonce),
        Aad::from(&aad),
        &mut ct,
    )
    .map_err(|_| SealError::Internal)?;
    out.extend_from_slice(&ct);
    Ok(out)
}

fn parse_sealed(b: &[u8]) -> Result<(Prefix, &[u8]), SealError> {
    if b.len() < SEAL_OVERHEAD || b[0] != SEALED_BODY_V1 {
        return Err(SealError::Malformed);
    }
    let arr = |r: core::ops::Range<usize>| b.get(r).ok_or(SealError::Malformed);
    let p = Prefix {
        key_id: arr(1..17)?.try_into().map_err(|_| SealError::Malformed)?,
        key_version: u64::from_be_bytes(arr(17..25)?.try_into().map_err(|_| SealError::Malformed)?),
        salt: arr(25..41)?.try_into().map_err(|_| SealError::Malformed)?,
        nonce: arr(41..SEALED_PREFIX_LEN)?
            .try_into()
            .map_err(|_| SealError::Malformed)?,
    };
    Ok((p, arr(SEALED_PREFIX_LEN..b.len())?))
}

fn open_body(
    aead: &LessSafeKey,
    key: &[u8],
    header: &ValueHeader,
    p: &Prefix,
    ct_tag: &[u8],
) -> Result<Vec<u8>, SealError> {
    let aad = aad_of(key, header, &p.key_id, p.key_version);
    let mut buf = ct_tag.to_vec();
    let n = aead
        .open_in_place(
            Nonce::assume_unique_for_key(p.nonce),
            Aad::from(&aad),
            &mut buf,
        )
        .map_err(|_| SealError::Malformed)?
        .len();
    buf.truncate(n);
    Ok(buf)
}

impl ValueSealer {
    /// A sealer over `source`, whose lease deadlines are read on `clock` (CLOCK_BOOTTIME, SEAM-15 INV-KEY-30). Its
    /// salt is drawn here, once per instance.
    ///
    /// # Errors
    /// [`SealError::Internal`] when the random source fails.
    pub fn new(
        source: Arc<dyn WorkingKeySource>,
        clock: Arc<dyn MonotonicClock + Send + Sync>,
    ) -> Result<Self, SealError> {
        Ok(Self {
            source,
            clock,
            salt: Mutex::new(SaltState {
                salt: random()?,
                used: 0,
            }),
            cache: Mutex::new(Cache::default()),
        })
    }

    fn live(&self, l: &WorkingKeyLease) -> bool {
        l.deadline().as_nanos() > self.clock.boottime_ns().saturating_add(RELEASE_MARGIN_NS)
    }

    fn cached(
        &self,
        scope: &NamespaceScope,
        selector: &KeySelector,
    ) -> Option<Arc<WorkingKeyLease>> {
        let c = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        let got = match selector {
            KeySelector::CurrentForWrite => c.current.get(scope),
            KeySelector::Exact { key_id, version } => {
                c.exact.get(&(*scope, *key_id.as_bytes(), version.get()))
            }
        };
        got.filter(|l| self.live(l)).cloned()
    }

    /// The working-key lease of `scope` for `selector`: from the cache while it is live, else leased on tokio's
    /// blocking pool (the KMS call blocks on its socket) with no lock held, then cached.
    async fn lease(
        &self,
        scope: NamespaceScope,
        selector: KeySelector,
    ) -> Result<Arc<WorkingKeyLease>, SealError> {
        if let Some(l) = self.cached(&scope, &selector) {
            return Ok(l);
        }
        let ops = match selector {
            KeySelector::CurrentForWrite => KeyOps::SEAL.union(KeyOps::OPEN),
            KeySelector::Exact { .. } => KeyOps::OPEN,
        };
        let (source, clock) = (Arc::clone(&self.source), Arc::clone(&self.clock));
        let got = tokio::task::spawn_blocking(move || {
            source.lease_working_key(
                &scope,
                KeyPurpose::MetadataValue,
                ops,
                selector,
                [0u8; 32],
                &*clock,
            )
        })
        .await
        .map_err(|_| SealError::Internal)?;
        let lease = match got {
            Ok(l) => Arc::new(l),
            Err(e) => {
                // SEAM-03 INV-MD-41: the cause class only, never key bytes or the namespace's names
                tracing::warn!(error = ?e, "cp-019: a metadata-value working key could not be leased");
                return Err(SealError::KeyUnavailable);
            }
        };
        let mut c = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if c.current.len() + c.exact.len() > CACHE_PRUNE_AT {
            let clock = &*self.clock;
            let now = clock.boottime_ns();
            c.current.retain(|_, l| l.deadline().as_nanos() > now);
            c.exact.retain(|_, l| l.deadline().as_nanos() > now);
        }
        let k = lease.key();
        c.exact.insert(
            (scope, *k.key_id().as_bytes(), k.version().get()),
            Arc::clone(&lease),
        );
        if matches!(selector, KeySelector::CurrentForWrite) {
            c.current.insert(scope, Arc::clone(&lease));
        }
        Ok(lease)
    }

    /// The current working key of `scope`, for the seals of one commit.
    ///
    /// # Errors
    /// [`SealError::KeyUnavailable`] when the lease fails.
    pub async fn write_key(
        &self,
        scope: NamespaceScope,
    ) -> Result<Arc<WorkingKeyLease>, SealError> {
        self.lease(scope, KeySelector::CurrentForWrite).await
    }

    fn next_salt(&self) -> Result<[u8; 16], SealError> {
        let mut s = self.salt.lock().unwrap_or_else(PoisonError::into_inner);
        if s.used >= SEALS_PER_SALT {
            *s = SaltState {
                salt: random()?,
                used: 0,
            };
        }
        s.used += 1;
        Ok(s.salt)
    }

    /// Seals `body` of a value with `header` (its revision already assigned) at `key` under `lease`; the caller sets
    /// the header's protection to `Sealed` and encodes the value with the returned body.
    ///
    /// # Errors
    /// [`SealError::KeyUnavailable`] for a lease past its deadline or of another namespace; [`SealError::Internal`]
    /// when the random source or the cipher fails.
    pub fn seal(
        &self,
        lease: &WorkingKeyLease,
        key: &[u8],
        header: &ValueHeader,
        body: &[u8],
    ) -> Result<Vec<u8>, SealError> {
        let scope = scope_of(header)?;
        if lease.key().domain().scope() != &scope {
            return Err(SealError::KeyUnavailable);
        }
        let salt = self.next_salt()?;
        let mut sink = Subkey {
            salt: &salt,
            scope: &scope,
            out: None,
        };
        lease
            .expose_to(&*self.clock, &mut sink)
            .map_err(|_| SealError::KeyUnavailable)?;
        let aead = sink.out.ok_or(SealError::Internal)?;
        let k = lease.key();
        let prefix = Prefix {
            key_id: *k.key_id().as_bytes(),
            key_version: k.version().get(),
            salt,
            nonce: random()?,
        };
        seal_body(&aead, key, header, prefix, body)
    }

    /// Opens the stored value `bytes` of `key` (protection `0x02`) into the `0x01` value it was before sealing.
    ///
    /// # Errors
    /// [`SealError::Malformed`] for a value or sealed body that does not decode or authenticate;
    /// [`SealError::KeyUnavailable`] when the version it names cannot be leased.
    pub async fn open_value(&self, key: &[u8], bytes: &[u8]) -> Result<Vec<u8>, SealError> {
        let (kh, _) =
            nv_stx_metadata::families::validate_key(key).map_err(|_| SealError::Malformed)?;
        // SEAM-03 INV-MD-05: the owner stamp is checked against the key before anything is opened
        let v = decode_value(&kh, bytes, crate::authority::KNOWN_CAPS)
            .map_err(|_| SealError::Malformed)?;
        if v.header.protection != ValueProtection::Sealed {
            return Err(SealError::Malformed);
        }
        let scope = scope_of(&v.header)?;
        let (p, ct_tag) = parse_sealed(&v.body)?;
        let selector = KeySelector::Exact {
            key_id: KeyId::from_bytes(p.key_id).map_err(|_| SealError::Malformed)?,
            version: KeyVersion::new(p.key_version).map_err(|_| SealError::Malformed)?,
        };
        let lease = self.lease(scope, selector).await?;
        let mut sink = Subkey {
            salt: &p.salt,
            scope: &scope,
            out: None,
        };
        lease
            .expose_to(&*self.clock, &mut sink)
            .map_err(|_| SealError::KeyUnavailable)?;
        let aead = sink.out.ok_or(SealError::Internal)?;
        let plain = open_body(&aead, key, &v.header, &p, ct_tag)?;
        let mut header = v.header;
        header.protection = ValueProtection::None;
        encode_value(&kh, &header, &plain).map_err(|_| SealError::Malformed)
    }
}

/// The read choke point's step for one stored value (module docs): a `0x01` value is returned as it is, with no call;
/// a `0x02` value is opened with `sealer`, or refused when none is wired.
///
/// # Errors
/// As [`ValueSealer::open_value`]; [`SealError::NotWired`] for a sealed value and no sealer.
pub async fn open_stored(
    sealer: Option<&ValueSealer>,
    key: &[u8],
    bytes: Vec<u8>,
) -> Result<Vec<u8>, SealError> {
    if !is_sealed(&bytes) {
        return Ok(bytes);
    }
    match sealer {
        // per SEAM-03 §3.22 (nv-stx5 ruling (b)): a sealed value with no sealer is refused, never read as plaintext
        None => Err(SealError::NotWired),
        Some(s) => s.open_value(key, &bytes).await,
    }
}

/// The marker a read choke point's refusal carries through the TiKV client's error type (`StringError`), which
/// `authority::map_client_error` turns back into its MD code.
pub(crate) const MALFORMED_MARKER: &str = "cp-019 sealed metadata value refused: malformed";
/// As [`MALFORMED_MARKER`], for every other open failure (no sealer, no key): `MD_AUTHORITY_UNAVAILABLE`.
pub(crate) const UNAVAILABLE_MARKER: &str = "cp-019 sealed metadata value refused: no key";

/// A refusal as the TiKV client error the placed reads return.
pub(crate) fn as_client_error(e: SealError) -> tikv_client::Error {
    tracing::warn!(cause = ?e, "cp-019: a sealed metadata value was refused on read");
    tikv_client::Error::StringError(
        match e {
            SealError::Malformed => MALFORMED_MARKER,
            _ => UNAVAILABLE_MARKER,
        }
        .to_owned(),
    )
}

/// A refusal as its MD error (writes).
pub(crate) fn as_md_error(e: SealError) -> nv_stx_metadata::authority::MdError {
    let code = match e {
        SealError::Malformed => nv_stx_errors::md::MD_VALUE_MALFORMED,
        _ => nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE,
    };
    nv_stx_errors::NvStxError::builder(code).build()
}

#[cfg(test)]
#[path = "value_seal_tests.rs"]
mod tests;
