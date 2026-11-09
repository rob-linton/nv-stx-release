//! `local-software` custody on `aws-lc-rs` (SEAM-22 §3.17 provider-class table, default in M1).
//!
//! Each namespace session owns its own locked, non-dumpable arena (one mapping per namespace, never shared) and holds
//! its KEKs in slots of it. KEKs are generated independently from the OS-backed `SystemRandom`; wrap and unwrap use
//! kms-core's `kms-kwp-ctx-v1` through the `custody` re-exports, and an unwrapped secret is returned in a slot of the
//! session's arena. Software custody makes no hardware non-exportability claim against the trusted OS
//! (`non_exportable_roots = false`).
//!
//! Sessions are in memory only: encrypted private persistence lands with the store wiring.

use std::collections::HashMap;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_kms_core::custody::{
    CustodyCall, CustodyCapabilities, CustodyDescriptor, CustodyError, CustodyProvider,
    CustodyProviderId, KEY_LEN, KMS_KWP_CTX_V1, KeyId, KeyRef, KeyVersion, NamespaceScope,
    ProviderClass, ProviderCredentialRef, ProviderOperation, ProviderResult, ProviderSession,
    SecretArena, SecretSlot, WorkingKeyWrapContext, kwp_ctx_v1_unwrap, kwp_ctx_v1_wrap,
};

/// Default locked memory per namespace session: one page of [`KEY_LEN`]-byte slots (KEKs plus unwrapped secrets).
pub const DEFAULT_SESSION_ARENA_BYTES: usize = 4096;

/// The `local-software` custody provider.
#[derive(Debug)]
pub struct LocalSoftwareProvider {
    descriptor: CustodyDescriptor,
    capabilities: CustodyCapabilities,
    session_arena_bytes: usize,
}

impl LocalSoftwareProvider {
    /// A provider whose sessions each lock [`DEFAULT_SESSION_ARENA_BYTES`].
    pub fn new(id: CustodyProviderId) -> Self {
        Self::with_session_arena(id, DEFAULT_SESSION_ARENA_BYTES)
    }

    /// A provider whose sessions each lock `bytes` of secret memory (rounded up to pages by the arena).
    pub fn with_session_arena(id: CustodyProviderId, bytes: usize) -> Self {
        Self {
            descriptor: CustodyDescriptor {
                id,
                class: ProviderClass::LocalSoftware,
                version: env!("CARGO_PKG_VERSION"),
            },
            capabilities: CustodyCapabilities {
                wrap_algs: vec![KMS_KWP_CTX_V1],
                sig_algs: Vec::new(),
                non_exportable_roots: false,
            },
            session_arena_bytes: bytes,
        }
    }
}

impl CustodyProvider for LocalSoftwareProvider {
    fn descriptor(&self) -> &CustodyDescriptor {
        &self.descriptor
    }

    fn capabilities(&self) -> &CustodyCapabilities {
        &self.capabilities
    }

    fn open_namespace(
        &self,
        _call: &CustodyCall,
        scope: &NamespaceScope,
        creds: &ProviderCredentialRef,
    ) -> Result<Box<dyn ProviderSession>, CustodyError> {
        match creds {
            ProviderCredentialRef::None => {}
            _ => return Err(CustodyError::Unsupported),
        }
        // SEAM-22 INV-KMS-31: every key of this namespace lives in its own locked, non-dumpable arena; an arena that
        // cannot be locked or excluded from dumps refuses the session (fail closed, no unlocked fallback).
        let arena = SecretArena::new(self.session_arena_bytes, KEY_LEN)?;
        Ok(Box::new(SoftwareSession {
            scope: *scope,
            arena,
            keks: HashMap::new(),
            rng: SystemRandom::new(),
        }))
    }
}

struct Kek {
    key: KeyRef,
    slot: SecretSlot,
}

struct SoftwareSession {
    scope: NamespaceScope,
    arena: SecretArena,
    keks: HashMap<(KeyId, KeyVersion), Kek>,
    rng: SystemRandom,
}

impl SoftwareSession {
    /// The KEK held under `key`'s ID and version, only if every field of the held `KeyRef` equals `key`.
    fn kek(&self, key: &KeyRef) -> Result<&Kek, CustodyError> {
        // SEAM-22 INV-KMS-17: a caller-supplied key ID is never trusted without the namespace and purpose check.
        if key.domain().scope() != &self.scope {
            return Err(CustodyError::NamespaceMismatch);
        }
        let kek = self
            .keks
            .get(&(*key.key_id(), key.version()))
            .ok_or(CustodyError::KeyUnknown)?;
        if kek.key != *key {
            return Err(CustodyError::DomainMismatch);
        }
        Ok(kek)
    }

    fn generate_kek(&mut self, key: KeyRef) -> Result<ProviderResult, CustodyError> {
        if key.domain().scope() != &self.scope {
            return Err(CustodyError::NamespaceMismatch);
        }
        let id = (*key.key_id(), key.version());
        if self.keks.contains_key(&id) {
            return Err(CustodyError::KeyExists);
        }
        let mut slot = self.arena.alloc()?;
        // SEAM-22 INV-KMS-04: every KEK is generated independently from the OS-backed generator, never derived.
        slot.fill(|b| self.rng.fill(b))
            .ok_or(CustodyError::Crypto)?
            .map_err(|_| CustodyError::Crypto)?;
        self.keks.insert(id, Kek { key, slot });
        Ok(ProviderResult::KekGenerated { key })
    }

    fn wrap(
        &self,
        wrapping: KeyRef,
        ctx: &WorkingKeyWrapContext,
        secret: &SecretSlot,
    ) -> Result<ProviderResult, CustodyError> {
        let kek = self.kek(&wrapping)?;
        let blob = secret
            .expose(|s| {
                if s.len() != KEY_LEN {
                    return Err(CustodyError::BadSecretLength);
                }
                with_kek(kek, |k| {
                    kwp_ctx_v1_wrap(k, ctx, s).map_err(|_| CustodyError::Crypto)
                })
            })
            .ok_or(CustodyError::BadSecretLength)??;
        Ok(ProviderResult::Wrapped { wrapping, blob })
    }

    fn unwrap(
        &self,
        wrapping: KeyRef,
        ctx: &WorkingKeyWrapContext,
        blob: &[u8],
    ) -> Result<ProviderResult, CustodyError> {
        let kek = self.kek(&wrapping)?;
        // SEAM-15 OD-KEY-23: the unwrapped bytes pass through kms-core's zeroize-on-drop KWP output buffer (and the
        // derived AES key schedule through aws-lc's heap) before they land in the locked slot.
        let plain = with_kek(kek, |k| {
            kwp_ctx_v1_unwrap(k, ctx, blob).map_err(|_| CustodyError::UnwrapFailed)
        })?;
        if plain.len() != KEY_LEN {
            return Err(CustodyError::UnwrapFailed);
        }
        let mut secret = self.arena.alloc()?;
        secret
            .fill(|b| b.copy_from_slice(&plain))
            .ok_or(CustodyError::BadSecretLength)?;
        Ok(ProviderResult::Unwrapped { wrapping, secret })
    }
}

/// Runs `f` on the KEK's 32 bytes, read in place from its locked slot.
fn with_kek<R>(
    kek: &Kek,
    f: impl FnOnce(&[u8; KEY_LEN]) -> Result<R, CustodyError>,
) -> Result<R, CustodyError> {
    kek.slot
        .expose(|b| {
            <&[u8; KEY_LEN]>::try_from(b)
                .map_err(|_| CustodyError::BadSecretLength)
                .and_then(f)
        })
        .ok_or(CustodyError::BadSecretLength)?
}

impl ProviderSession for SoftwareSession {
    fn perform(
        &mut self,
        _call: &CustodyCall,
        op: ProviderOperation<'_>,
    ) -> Result<ProviderResult, CustodyError> {
        match op {
            ProviderOperation::GenerateKek { key } => self.generate_kek(key),
            ProviderOperation::Wrap {
                wrapping,
                ctx,
                secret,
            } => self.wrap(wrapping, &ctx, secret),
            ProviderOperation::Unwrap {
                wrapping,
                ctx,
                blob,
            } => self.unwrap(wrapping, &ctx, &blob),
            _ => Err(CustodyError::Unsupported),
        }
    }
}
