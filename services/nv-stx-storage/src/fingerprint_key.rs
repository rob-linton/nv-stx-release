//! S4.9 slice 1: storage's keyed CP-009 fingerprint (object-io `RecordFingerprinter`) over the data-KMS working-key
//! lease of the namespace's `fingerprint` key (SEAM-15 §3.4: `Storage` may hold `fingerprint` `FINGERPRINT`, release
//! mode 1; namespace-wide, so the key domain names no security domain).
//!
//! - **One function.** Every fingerprint is [`keyed_fingerprint`]: HMAC-SHA-256 under the leased key over CP-009's
//!   fingerprint input. Nothing else in nv-stx makes a fingerprint, and CP-009 holds no key (SEAM-15 §3.4).
//! - **Current lease only** (nv-stx7's SEAM-15 ruling (b)): a fingerprint is made only under the version the current
//!   `CurrentForWrite` lease names; an old, retired or revoked version is never leased to re-derive one, so a record
//!   fingerprinted under another version never matches (a missed dedup, never a wrong match).
//! - **Leases.** Each lease and its key are held while the lease is live and dropped (the key zeroized) when it is
//!   not: a renewal is a new `AcquireLease`, never an extension (SEAM-15 INV-KEY-07). The cache key is the namespace
//!   (INV-KEY-11).
//! - **Fail closed.** A refused (`KeyUnavailable` when the namespace has no fingerprint version yet, a foreign scope,
//!   a restoring key domain) or unreachable lease is `ERR_DEPENDENCY_UNAVAILABLE`, asked when the PUT's session
//!   begins, so nothing is written (nv-stx7's ruling (a)).

use std::sync::{Arc, Mutex, PoisonError};

use nv_stx_errors::{NvStxError, err};
use nv_stx_kms_client::lease::{KeyOps, KeySelector, Lease, LeaseRequest, ReleaseMode};
use nv_stx_kms_client::pool::KeyDomain;
use nv_stx_kms_client::provider::{KeyPurpose, KmsProvider};
use nv_stx_kms_client::secret::{KeyImportSink, WorkingKey};
use nv_stx_kms_client::session::ClientError;
use nv_stx_object_io::pipeline::dedup::{FINGERPRINT_LEN, Fingerprint, RecordFingerprinter};
use nv_stx_types::id::SecurityDomainId;
use nv_stx_types::scope::NamespaceScope;

use crate::cp011::BoottimeClock;

/// The lease asked for (the SEAM-15 §3.11.3 `standard` default, 600 s; the KMS may grant less).
const LEASE_TTL_MS: u32 = 600_000;
/// Namespaces whose current lease is held at once; the oldest goes first beyond this.
const MAX_HELD: usize = 64;
/// No trace context yet (as `cp011`): the KMS checks only its length.
const NO_TRACE: [u8; 32] = [0; 32];

/// SEAM-15 INV-KEY-41: the one keyed fingerprint of nv-stx, HMAC-SHA-256 under the namespace's `fingerprint` key over
/// CP-009's fixed input prefix then the chunk's logical bytes. No DEK, nonce or other key is ever derived from its
/// output, and the output is never logged, emitted as a metric or sent to the lb or a plugin (SEAM-16 INV-EXT-74).
pub(crate) fn keyed_fingerprint(
    key: &[u8],
    security_domain: &SecurityDomainId,
    chunk: &[u8],
) -> Result<[u8; FINGERPRINT_LEN], NvStxError> {
    let prefix = nv_stx_cp_009_dedup::fingerprint_prefix(
        security_domain.as_bytes(),
        u64::try_from(chunk.len()).unwrap_or(u64::MAX),
    );
    // SEAM-15 OD-KEY-23: the HMAC key state lives in aws-lc's heap for the call
    let k = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, key);
    let mut ctx = aws_lc_rs::hmac::Context::with_key(&k);
    ctx.update(&prefix);
    ctx.update(chunk);
    let tag = ctx.sign();
    <[u8; FINGERPRINT_LEN]>::try_from(tag.as_ref())
        .map_err(|_| NvStxError::builder(err::ERR_INTERNAL).build())
}

/// The sink that MACs one chunk under the key lent to it.
struct Mac<'a> {
    security_domain: &'a SecurityDomainId,
    chunk: &'a [u8],
    out: Option<Result<[u8; FINGERPRINT_LEN], NvStxError>>,
}

impl KeyImportSink for Mac<'_> {
    fn import(&mut self, key: &[u8]) {
        self.out = Some(keyed_fingerprint(key, self.security_domain, self.chunk));
    }
}

/// A live current lease of one namespace's fingerprint key.
struct Held {
    scope: NamespaceScope,
    version: u64,
    lease: Lease,
    key: WorkingKey,
}

/// Storage's `RecordFingerprinter` over the data-KMS (module doc).
pub(crate) struct KmsFingerprinter {
    provider: Arc<KmsProvider>,
    clock: BoottimeClock,
    held: Mutex<Vec<Arc<Held>>>,
}

fn unavailable() -> NvStxError {
    NvStxError::builder(err::ERR_DEPENDENCY_UNAVAILABLE).build()
}

/// The fingerprinter of `keys`: over a `Present` provider, `None` without one (a node with no KMS refuses every dedup
/// PUT with `ERR_FEATURE_NOT_INSTALLED`).
pub(crate) fn for_keys(
    keys: &nv_stx_kms_client::KeyProviderHandle,
) -> Option<Arc<dyn RecordFingerprinter>> {
    match keys {
        nv_stx_kms_client::KeyProviderHandle::Present(p) => {
            let f: Arc<dyn RecordFingerprinter> = Arc::new(KmsFingerprinter::new(Arc::clone(p)));
            Some(f)
        }
        _ => None,
    }
}

impl KmsFingerprinter {
    pub(crate) fn new(provider: Arc<KmsProvider>) -> Self {
        Self {
            provider,
            clock: BoottimeClock,
            held: Mutex::new(Vec::new()),
        }
    }

    /// The live current lease of `scope`, leased now if none is held. The cache lock covers only the lookup and the
    /// insert; a miss's KMS round trip runs with no lock held.
    ///
    /// # Errors
    /// `ERR_DEPENDENCY_UNAVAILABLE` for a refused or failed lease; `ERR_INTERNAL` for an unbuildable request.
    fn current(&self, scope: &NamespaceScope) -> Result<Arc<Held>, NvStxError> {
        let found = {
            let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
            // SEAM-15 INV-KEY-07: a lease past its local deadline is dropped, never used or extended
            held.retain(|h| h.lease.check_live_on(&self.clock).is_ok());
            held.iter().find(|h| h.scope == *scope).map(Arc::clone)
        };
        if let Some(h) = found {
            return Ok(h);
        }
        let domain = KeyDomain::new(*scope, None, KeyPurpose::Fingerprint)
            .map_err(|_| NvStxError::builder(err::ERR_INTERNAL).build())?;
        let mut req = LeaseRequest::new(
            domain,
            KeySelector::CurrentForWrite,
            KeyOps::FINGERPRINT,
            ReleaseMode::LeasedWorkingKey,
            LEASE_TTL_MS,
        )
        .map_err(|_| unavailable())?;
        let (lease, key) =
            match self
                .provider
                .acquire_working_key(scope, &mut req, NO_TRACE, &self.clock)
            {
                Ok(r) => r,
                // nv-stx7's ruling (a): KeyUnavailable (no fingerprint version) and every other refusal fail the
                // PUT before any byte, never a plain or unkeyed fingerprint
                Err(ClientError::Refused { status, .. }) => {
                    tracing::warn!(
                        ?status,
                        "storage: the fingerprint working-key lease was refused"
                    );
                    return Err(unavailable());
                }
                Err(e) => {
                    tracing::warn!(error = ?e, "storage: no fingerprint working-key lease");
                    return Err(unavailable());
                }
            };
        let h = Arc::new(Held {
            scope: *scope,
            version: lease.key().version().get(),
            lease,
            key,
        });
        {
            let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
            held.retain(|o| o.scope != *scope);
            if held.len() >= MAX_HELD {
                held.remove(0);
            }
            held.push(Arc::clone(&h));
        }
        Ok(h)
    }
}

impl RecordFingerprinter for KmsFingerprinter {
    fn current_key_version(&self, scope: &NamespaceScope) -> Result<u64, NvStxError> {
        self.current(scope).map(|h| h.version)
    }

    fn fingerprint(
        &self,
        scope: &NamespaceScope,
        security_domain: SecurityDomainId,
        chunk: &[u8],
    ) -> Result<Fingerprint, NvStxError> {
        let h = self.current(scope)?;
        let mut sink = Mac {
            security_domain: &security_domain,
            chunk,
            out: None,
        };
        h.key
            .expose_to(&mut sink)
            .map_err(|_| NvStxError::builder(err::ERR_INTERNAL).build())?;
        let bytes = sink
            .out
            .ok_or_else(|| NvStxError::builder(err::ERR_INTERNAL).build())??;
        Fingerprint::new(bytes, h.version)
    }

    fn tlv_value(&self, fp: &Fingerprint) -> Vec<u8> {
        nv_stx_cp_009_dedup::tlv_value(fp.bytes()).to_vec()
    }
}

/// A fingerprinter over a fixed test key (tests only): the same [`keyed_fingerprint`], a key the test chooses, and a
/// version it may move, so a key-version change is observable without a KMS.
#[cfg(test)]
pub(crate) struct TestFingerprinter {
    pub(crate) key: [u8; 32],
    pub(crate) version: std::sync::atomic::AtomicU64,
    /// When set, every call is refused as a refused lease is.
    pub(crate) refuse: std::sync::atomic::AtomicBool,
    pub(crate) calls: std::sync::atomic::AtomicU64,
}

#[cfg(test)]
impl TestFingerprinter {
    pub(crate) fn new(key: [u8; 32], version: u64) -> Self {
        Self {
            key,
            version: std::sync::atomic::AtomicU64::new(version),
            refuse: std::sync::atomic::AtomicBool::new(false),
            calls: std::sync::atomic::AtomicU64::new(0),
        }
    }
}

#[cfg(test)]
impl RecordFingerprinter for TestFingerprinter {
    fn current_key_version(&self, _scope: &NamespaceScope) -> Result<u64, NvStxError> {
        use std::sync::atomic::Ordering;
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.refuse.load(Ordering::SeqCst) {
            return Err(unavailable());
        }
        Ok(self.version.load(Ordering::SeqCst))
    }
    fn fingerprint(
        &self,
        scope: &NamespaceScope,
        security_domain: SecurityDomainId,
        chunk: &[u8],
    ) -> Result<Fingerprint, NvStxError> {
        let v = self.current_key_version(scope)?;
        Fingerprint::new(keyed_fingerprint(&self.key, &security_domain, chunk)?, v)
    }
    fn tlv_value(&self, fp: &Fingerprint) -> Vec<u8> {
        nv_stx_cp_009_dedup::tlv_value(fp.bytes()).to_vec()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use aws_lc_rs::digest::{SHA256, digest};

    /// CT-KEY-43 / nv-stx6's condition (CT-EXT-77): the same content under two keys gives two fingerprints, and a
    /// fingerprint is never the plain SHA-256 of the content (nor of CP-009's input); PRESERVE: one key, one content,
    /// one fingerprint; the security domain is bound in.
    #[test]
    fn keyed_fingerprint_depends_on_the_key_and_is_never_a_plain_hash() {
        let sd = SecurityDomainId::from_bytes([0x5D; 16]).unwrap();
        let other_sd = SecurityDomainId::from_bytes([0x5E; 16]).unwrap();
        let content = b"the same content, twice".repeat(100);
        let a = keyed_fingerprint(&[0x11; 32], &sd, &content).unwrap();
        let b = keyed_fingerprint(&[0x22; 32], &sd, &content).unwrap();
        assert_ne!(a, b, "two keys, two fingerprints");
        assert_eq!(a, keyed_fingerprint(&[0x11; 32], &sd, &content).unwrap());
        assert_ne!(
            a,
            keyed_fingerprint(&[0x11; 32], &other_sd, &content).unwrap()
        );
        assert_ne!(a.as_slice(), digest(&SHA256, &content).as_ref());
        let mut input = nv_stx_cp_009_dedup::fingerprint_prefix(
            sd.as_bytes(),
            u64::try_from(content.len()).unwrap(),
        )
        .to_vec();
        input.extend_from_slice(&content);
        assert_ne!(a.as_slice(), digest(&SHA256, &input).as_ref());
        // the independent oracle: HMAC-SHA-256 laid out by hand from the SHA-256 primitive (RFC 2104)
        let key = [0x11u8; 32];
        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        for i in 0..32 {
            ipad[i] ^= key[i];
            opad[i] ^= key[i];
        }
        let mut inner = ipad.to_vec();
        inner.extend_from_slice(&input);
        let inner = digest(&SHA256, &inner);
        let mut outer = opad.to_vec();
        outer.extend_from_slice(inner.as_ref());
        assert_eq!(a.as_slice(), digest(&SHA256, &outer).as_ref());
    }
}
