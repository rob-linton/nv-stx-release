//! S4.12b C2b-2: storage's manifest-auth stripe-descriptor authenticator (object-io `DescriptorAuth`) over the
//! data-KMS working-key lease (SEAM-15 §3.4: `Storage` may hold `manifest-auth` `MAC`/`MAC_VERIFY`, release mode 1).
//!
//! - **One per host.** Every call names the descriptor whose tenant, namespace and security domain scope the key
//!   (SEAM-22 §3.4: one working key per (namespace, domain, purpose)); nothing else chooses a key.
//! - **Leases.** A tag is made under the domain's current key (`CurrentForWrite`) and checked under the exact key and
//!   version the descriptor names (`Exact`). Each lease and its key are held while the lease is live and are
//!   dropped (the key zeroized) when it is not: a renewal is a new `AcquireLease`, never an extension (SEAM-15
//!   INV-KEY-07). The cache key is the full identity: scope, security domain, key ID and version (INV-KEY-11).
//! - **Fail closed.** No lease, no tag: a PUT of a sealed stripe is refused and publishes nothing. A read whose key the
//!   KMS answers revoked is an unverified tag, so its stripe is an integrity failure before any byte; any other key
//!   failure is the read's key error, never "verified".

use std::sync::{Arc, Mutex, PoisonError};

use nv_stx_errors::{NvStxError, err};
use nv_stx_format::stripe::{STRIPE_AUTH_TAG_LEN, StripeAuthKey, StripeDescriptorV1};
use nv_stx_kms_client::lease::{KeyOps, KeySelector, KeyVersion, Lease, LeaseRequest, ReleaseMode};
use nv_stx_kms_client::pool::KeyDomain;
use nv_stx_kms_client::provider::{KeyPurpose, KeyStatus, KmsProvider};
use nv_stx_kms_client::secret::{KeyImportSink, WorkingKey};
use nv_stx_kms_client::session::ClientError;
use nv_stx_object_io::pipeline::stripe_auth::DescriptorAuth;
use nv_stx_types::id::{KeyId, NamespaceId, SecurityDomainId, TenantId};
use nv_stx_types::scope::NamespaceScope;

use crate::cp011::{BoottimeClock, key_refusal, note_refusal};

/// The lease asked for (the SEAM-15 §3.11.3 `standard` default, 600 s; the KMS may grant less).
const LEASE_TTL_MS: u32 = 600_000;
/// Leases held at once (one per domain and key version in use); the oldest goes first beyond this.
const MAX_HELD: usize = 64;
/// No trace context yet (as `cp011`): the KMS checks only its length.
const NO_TRACE: [u8; 32] = [0; 32];

/// A live lease, its key and the identity it is cached under.
struct Held {
    scope: NamespaceScope,
    security_domain: SecurityDomainId,
    key_id: KeyId,
    version: KeyVersion,
    /// Whether it was leased as the domain's current key (a tag is made only under one).
    current: bool,
    lease: Lease,
    key: WorkingKey,
}

/// Storage's `DescriptorAuth` over the data-KMS (module doc).
pub(crate) struct KmsDescriptorAuth {
    provider: Arc<KmsProvider>,
    clock: BoottimeClock,
    held: Mutex<Vec<Arc<Held>>>,
}

/// Which key a call needs.
#[derive(Clone, Copy)]
enum Want {
    Current,
    Exact(KeyId, KeyVersion),
}

/// The refusal of a key path that has no key: the key authority unavailable (never a raw or untagged fallback).
fn unavailable() -> NvStxError {
    NvStxError::builder(err::ERR_DEPENDENCY_UNAVAILABLE).build()
}

fn internal() -> NvStxError {
    NvStxError::builder(err::ERR_INTERNAL).build()
}

/// The scope and security domain `d` names (its owner, as the descriptor says: the GET compares it with the request only
/// after the tag check, so a tampered row may make this lease another domain's key; the read is still refused).
fn owner(d: &StripeDescriptorV1) -> Result<(NamespaceScope, SecurityDomainId), NvStxError> {
    let scope = NamespaceScope {
        tenant: TenantId::from_bytes(d.tenant_id).map_err(|_| internal())?,
        namespace: NamespaceId::from_bytes(d.namespace_id).map_err(|_| internal())?,
    };
    let sd = SecurityDomainId::from_bytes(d.security_domain_id).map_err(|_| internal())?;
    Ok((scope, sd))
}

/// A key as the descriptor format names it.
fn stripe_key(key_id: &KeyId, version: KeyVersion) -> Result<StripeAuthKey, NvStxError> {
    Ok(StripeAuthKey {
        key_id: *key_id.as_bytes(),
        key_version: u32::try_from(version.get()).map_err(|_| internal())?,
    })
}

/// HMAC-SHA-384 of `input` under the key lent to the sink.
struct Sign<'a> {
    input: &'a [u8],
    tag: Option<[u8; STRIPE_AUTH_TAG_LEN]>,
}

impl KeyImportSink for Sign<'_> {
    fn import(&mut self, key: &[u8]) {
        // SEAM-15 OD-KEY-23: the HMAC key state lives in aws-lc's heap for the call
        let k = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA384, key);
        let t = aws_lc_rs::hmac::sign(&k, self.input);
        let mut out = [0u8; STRIPE_AUTH_TAG_LEN];
        if t.as_ref().len() == STRIPE_AUTH_TAG_LEN {
            out.copy_from_slice(t.as_ref());
            self.tag = Some(out);
        }
    }
}

/// Whether `tag` is the HMAC-SHA-384 of `input` under the key lent to the sink (aws-lc compares in constant time).
struct Check<'a> {
    input: &'a [u8],
    tag: &'a [u8; STRIPE_AUTH_TAG_LEN],
    ok: bool,
}

impl KeyImportSink for Check<'_> {
    fn import(&mut self, key: &[u8]) {
        // SEAM-15 OD-KEY-23: the HMAC key state lives in aws-lc's heap for the call
        let k = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA384, key);
        self.ok = aws_lc_rs::hmac::verify(&k, self.input, self.tag).is_ok();
    }
}

/// The host's authenticator for `keys` (the one [`crate::exec::serve::ExecHost::with_keys`] holds and injects into the
/// GET engine and each coded PUT): over a `Present` provider, none without one.
pub(crate) fn for_keys(
    keys: &nv_stx_kms_client::KeyProviderHandle,
) -> Option<Arc<dyn DescriptorAuth>> {
    match keys {
        nv_stx_kms_client::KeyProviderHandle::Present(p) => {
            let auth: Arc<dyn DescriptorAuth> = Arc::new(KmsDescriptorAuth::new(Arc::clone(p)));
            Some(auth)
        }
        _ => None,
    }
}

impl KmsDescriptorAuth {
    /// The authenticator of `provider`'s data-KMS.
    pub(crate) fn new(provider: Arc<KmsProvider>) -> Self {
        Self {
            provider,
            clock: BoottimeClock,
            held: Mutex::new(Vec::new()),
        }
    }

    /// Runs `f` with the live lease `want` names for `d`'s domain, leasing it first if none is held. The cache lock
    /// covers only the lookup and the insert: `f` (the HMAC) runs on a shared handle, and a miss's KMS round trip runs
    /// with no lock held, so one domain's lease never stalls another's tags or checks.
    ///
    /// # Errors
    /// The KMS's refusal or unavailability, as `Err((status, refusal))`: the refusal's `KeyStatus` (`None` for anything
    /// but a KMS refusal) and the caller's error, cp011's [`key_refusal`] (S4.10e: a policy deny is the concealed,
    /// non-retryable `ERR_CONCEALED_DENIED`, anything else the key authority unavailable); a lease for another key than
    /// the one asked for is `(None, unavailable)`.
    fn with_key<R>(
        &self,
        d: &StripeDescriptorV1,
        want: Want,
        f: impl FnOnce(&Held) -> R,
    ) -> Result<Result<R, (Option<KeyStatus>, NvStxError)>, NvStxError> {
        let (scope, sd) = owner(d)?;
        let matches = |h: &Held| {
            h.scope == scope
                && h.security_domain == sd
                && match want {
                    Want::Current => h.current,
                    Want::Exact(id, v) => h.key_id == id && h.version == v,
                }
        };
        let found = {
            let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
            // SEAM-15 INV-KEY-07: a lease past its local deadline is dropped (its key zeroized once no call still
            // holds it), never used or extended
            held.retain(|h| h.lease.check_live_on(&self.clock).is_ok());
            held.iter().find(|h| matches(h)).map(Arc::clone)
        };
        if let Some(h) = found {
            return Ok(Ok(f(&h)));
        }
        let domain =
            KeyDomain::new(scope, Some(sd), KeyPurpose::ManifestAuth).map_err(|_| internal())?;
        let selector = match want {
            Want::Current => KeySelector::CurrentForWrite,
            Want::Exact(key_id, version) => KeySelector::Exact { key_id, version },
        };
        let mut req = LeaseRequest::new(
            domain,
            selector,
            KeyOps::MAC.union(KeyOps::MAC_VERIFY),
            ReleaseMode::LeasedWorkingKey,
            LEASE_TTL_MS,
        )
        .map_err(|_| unavailable())?;
        let (lease, key) =
            match self
                .provider
                .acquire_working_key(&scope, &mut req, NO_TRACE, &self.clock)
            {
                Ok(r) => r,
                Err(e) => {
                    // one classification for every key path (cp011), logged once per (namespace, status)
                    let refusal = key_refusal(&e);
                    note_refusal(&scope, "AcquireLease (manifest-auth)", &e, &refusal);
                    let status = match e {
                        ClientError::Refused { status, .. } => Some(status),
                        _ => None,
                    };
                    return Ok(Err((status, refusal)));
                }
            };
        let (key_id, version) = (*lease.key().key_id(), lease.key().version());
        // SEAM-15 INV-KEY-10: an exact lease is for the key and version asked for, or it is not used
        if let Want::Exact(id, v) = want
            && (id != key_id || v != version)
        {
            return Ok(Err((None, unavailable())));
        }
        let h = Arc::new(Held {
            scope,
            security_domain: sd,
            key_id,
            version,
            current: matches!(want, Want::Current),
            lease,
            key,
        });
        {
            let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
            // a concurrent miss may have leased the same key: the newer lease replaces it
            held.retain(|o| !matches(o));
            if held.len() >= MAX_HELD {
                held.remove(0);
            }
            held.push(Arc::clone(&h));
        }
        Ok(Ok(f(&h)))
    }

    /// The key ID and version of a [`StripeAuthKey`].
    fn exact(key: &StripeAuthKey) -> Result<Want, NvStxError> {
        let id = KeyId::from_bytes(key.key_id).map_err(|_| internal())?;
        let v = KeyVersion::new(u64::from(key.key_version)).map_err(|_| internal())?;
        Ok(Want::Exact(id, v))
    }
}

impl DescriptorAuth for KmsDescriptorAuth {
    fn signing_key(&self, d: &StripeDescriptorV1) -> Result<StripeAuthKey, NvStxError> {
        match self.with_key(d, Want::Current, |h| stripe_key(&h.key_id, h.version))? {
            Ok(k) => k,
            Err((_, refusal)) => Err(refusal),
        }
    }

    fn mac(
        &self,
        d: &StripeDescriptorV1,
        key: &StripeAuthKey,
        input: &[u8],
    ) -> Result<[u8; STRIPE_AUTH_TAG_LEN], NvStxError> {
        let mut sink = Sign { input, tag: None };
        match self.with_key(d, Self::exact(key)?, |h| h.key.expose_to(&mut sink))? {
            Ok(Ok(())) => sink.tag.ok_or_else(internal),
            Ok(Err(_)) => Err(internal()),
            Err((_, refusal)) => Err(refusal),
        }
    }

    fn verify(
        &self,
        d: &StripeDescriptorV1,
        key: &StripeAuthKey,
        input: &[u8],
        tag: &[u8; STRIPE_AUTH_TAG_LEN],
    ) -> Result<bool, NvStxError> {
        let mut sink = Check {
            input,
            tag,
            ok: false,
        };
        match self.with_key(d, Self::exact(key)?, |h| h.key.expose_to(&mut sink))? {
            Ok(Ok(())) => Ok(sink.ok),
            Ok(Err(_)) => Err(internal()),
            // a tag made under a revoked key is not a verified tag: the stripe is an integrity failure
            Err((Some(KeyStatus::KeyRevoked), _)) => Ok(false),
            Err((_, refusal)) => Err(refusal),
        }
    }
}
