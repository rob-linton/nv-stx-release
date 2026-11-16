//! `local-software` custody on `aws-lc-rs` (SEAM-22 §3.17 provider-class table, default in M1).
//!
//! Each namespace session owns its own locked, non-dumpable arena (one mapping per namespace, never shared) and holds
//! its KEKs in slots of it. KEKs are generated independently from the OS-backed `SystemRandom`; wrap and unwrap use
//! kms-core's `kms-kwp-ctx-v1` through the `custody` re-exports, and an unwrapped secret is returned in a slot of the
//! session's arena. Software custody makes no hardware non-exportability claim against the trusted OS
//! (`non_exportable_roots = false`).
//!
//! A KEK's persistence form is `kms-kwp-ctx-v1(NRK, KekWrapContext, KEK)` from `GenerateKekUnderRoot` (S4.14 CP-022
//! slice 2): the caller stores it in the KEK version's `Software` material; the NRK is lent for the call from the
//! unsealed member's locked slot. Sessions themselves are in memory only.

use std::collections::HashMap;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_kms_core::custody::{
    CustodyCall, CustodyCapabilities, CustodyDescriptor, CustodyError, CustodyProvider,
    CustodyProviderId, KEY_LEN, KMS_KWP_CTX_V1, KekWrapContext, KeyId, KeyRef, KeyVersion,
    NamespaceScope, PoolDek, PoolKek, ProviderClass, ProviderCredentialRef, ProviderOperation,
    ProviderResult, ProviderSession, SecretArena, SecretSlot, WorkingKeyWrapContext, WrapContext,
    key_wrap_v1_unwrap_into, key_wrap_v1_wrap, kwp_ctx_v1_unwrap, kwp_ctx_v1_unwrap_into,
    kwp_ctx_v1_wrap, working_key_len,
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

    /// [`SoftwareSession::generate_kek`], then the KEK's persistence form under the NRK, read in place from the
    /// caller's locked slot. If the wrap fails, the KEK is removed again (nothing half-made stays in the session).
    fn generate_kek_under_root(
        &mut self,
        key: KeyRef,
        nrk: &SecretSlot,
        ctx: &KekWrapContext,
    ) -> Result<ProviderResult, CustodyError> {
        self.generate_kek(key)?;
        let id = (*key.key_id(), key.version());
        let wrapped = self
            .keks
            .get(&id)
            .ok_or(CustodyError::KeyUnknown)
            .and_then(|kek| {
                nrk.expose(|n| {
                    let n =
                        <&[u8; KEY_LEN]>::try_from(n).map_err(|_| CustodyError::BadSecretLength)?;
                    // SEAM-22 INV-KMS-03: a software KEK is persisted only wrapped under its NRK (§3.4)
                    with_kek(kek, |k| {
                        kwp_ctx_v1_wrap(n, ctx, k).map_err(|_| CustodyError::Crypto)
                    })
                })
                .ok_or(CustodyError::BadSecretLength)?
            });
        match wrapped {
            Ok(blob) => Ok(ProviderResult::KekWrapped { key, blob }),
            Err(e) => {
                self.keks.remove(&id);
                Err(e)
            }
        }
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

    /// The pool KEK, opened from its persistence form under the NRK (read in place from the caller's locked slot)
    /// straight into a slot of this session's arena; the slot is wiped when the caller drops it.
    fn open_pool_kek(&self, k: &PoolKek<'_>) -> Result<SecretSlot, CustodyError> {
        let mut slot = self.arena.alloc()?;
        let opened = k
            .nrk
            .expose(|n| {
                let n = <&[u8; KEY_LEN]>::try_from(n).map_err(|_| CustodyError::BadSecretLength)?;
                slot.fill(|out| kwp_ctx_v1_unwrap_into(n, &k.kek_ctx, k.kek_blob, out))
                    .ok_or(CustodyError::BadSecretLength)?
                    .map_err(|_| CustodyError::UnwrapFailed)
            })
            .ok_or(CustodyError::BadSecretLength)??;
        if opened != KEY_LEN {
            return Err(CustodyError::UnwrapFailed);
        }
        Ok(slot)
    }

    /// `count` fresh DEKs, each in a slot of the batch's own locked arena, wrapped under the KEK with
    /// `aes256-kwp-ctx-v1` and `wrap_ctx`.
    fn issue_pool_deks(
        &self,
        k: &PoolKek<'_>,
        wrap_ctx: &WrapContext,
        count: u16,
    ) -> Result<ProviderResult, CustodyError> {
        let kek = self.open_pool_kek(k)?;
        // SEAM-22 INV-KMS-31: the batch's DEKs live in their own locked, non-dumpable arena (no unlocked fallback)
        let arena = SecretArena::new(
            usize::from(count)
                .checked_mul(KEY_LEN)
                .ok_or(CustodyError::BadSecretLength)?,
            KEY_LEN,
        )?;
        let mut deks = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let mut dek = arena.alloc()?;
            // SEAM-15 INV-KEY-13: every pool DEK is fresh from the OS-backed generator, single use
            dek.fill(|b| self.rng.fill(b))
                .ok_or(CustodyError::BadSecretLength)?
                .map_err(|_| CustodyError::Crypto)?;
            // SEAM-15 OD-KEY-23: the KWP key schedule derived from the KEK lives in aws-lc's memory for the call
            let wrapped = kek
                .expose(|kk| {
                    let kk = <&[u8; KEY_LEN]>::try_from(kk)
                        .map_err(|_| CustodyError::BadSecretLength)?;
                    dek.expose(|d| {
                        let d = <&[u8; KEY_LEN]>::try_from(d)
                            .map_err(|_| CustodyError::BadSecretLength)?;
                        key_wrap_v1_wrap(kk, wrap_ctx, d).map_err(|_| CustodyError::Crypto)
                    })
                    .ok_or(CustodyError::BadSecretLength)?
                })
                .ok_or(CustodyError::BadSecretLength)??;
            deks.push(PoolDek { dek, wrapped });
        }
        Ok(ProviderResult::PoolDeks { kek: k.kek, deks })
    }

    /// One pool DEK unwrapped under the KEK with `aes256-kwp-ctx-v1` and `wrap_ctx`, straight into a slot of this
    /// session's arena.
    fn unwrap_pool_dek(
        &self,
        k: &PoolKek<'_>,
        wrap_ctx: &WrapContext,
        wrapped: &[u8],
    ) -> Result<ProviderResult, CustodyError> {
        let kek = self.open_pool_kek(k)?;
        let mut secret = self.arena.alloc()?;
        // SEAM-15 OD-KEY-23: as for the wrap; a failure wipes the slot (no partial key bytes, OD-KEY-02 C4)
        kek.expose(|kk| {
            let kk = <&[u8; KEY_LEN]>::try_from(kk).map_err(|_| CustodyError::BadSecretLength)?;
            secret
                .fill(|out| key_wrap_v1_unwrap_into(kk, wrap_ctx, wrapped, out))
                .ok_or(CustodyError::BadSecretLength)?
                .map_err(|_| CustodyError::UnwrapFailed)
        })
        .ok_or(CustodyError::BadSecretLength)??;
        Ok(ProviderResult::Unwrapped {
            wrapping: k.kek,
            secret,
        })
    }

    /// One working key unwrapped under the KEK with `kms-kwp-ctx-v1` and its `NXK1` 0x0302 context, straight into a
    /// slot of its own one-slot locked arena of exactly the purpose's length (a MAC working key is 48 bytes, wider
    /// than the session arena's slots).
    fn unwrap_working_key(
        &self,
        k: &PoolKek<'_>,
        ctx: &WorkingKeyWrapContext,
        blob: &[u8],
    ) -> Result<ProviderResult, CustodyError> {
        let len = working_key_len(k.kek.domain().purpose()).ok_or(CustodyError::BadSecretLength)?;
        let kek = self.open_pool_kek(k)?;
        // SEAM-22 INV-KMS-31: the working key lives in a locked, non-dumpable arena (no unlocked fallback)
        let arena = SecretArena::new(len, len)?;
        let mut secret = arena.alloc()?;
        // SEAM-15 OD-KEY-23: the KWP key schedule derived from the KEK lives in aws-lc's memory for the call; a
        // failure wipes the slot (no partial key bytes, OD-KEY-02 C4)
        let opened = kek
            .expose(|kk| {
                let kk =
                    <&[u8; KEY_LEN]>::try_from(kk).map_err(|_| CustodyError::BadSecretLength)?;
                secret
                    .fill(|out| kwp_ctx_v1_unwrap_into(kk, ctx, blob, out))
                    .ok_or(CustodyError::BadSecretLength)?
                    .map_err(|_| CustodyError::UnwrapFailed)
            })
            .ok_or(CustodyError::BadSecretLength)??;
        if opened != len {
            return Err(CustodyError::UnwrapFailed);
        }
        Ok(ProviderResult::Unwrapped {
            wrapping: k.kek,
            secret,
        })
    }

    /// One pool DEK moved from the source KEK to the target KEK (SEAM-22 §3.10 "Same-profile rewrap" row 13): opened
    /// under the source with `source_ctx` into a slot of this session's arena, wrapped under the target with
    /// `target_ctx`, and wiped when the slot drops on return.
    fn rewrap_pool_dek(
        &self,
        source: &PoolKek<'_>,
        source_ctx: &WrapContext,
        wrapped: &[u8],
        target: &PoolKek<'_>,
        target_ctx: &WrapContext,
    ) -> Result<ProviderResult, CustodyError> {
        // SEAM-22 INV-KMS-03: (and SEAM-15 INV-KEY-12) the DEK exists only in a locked slot of this session for the
        // call; no intermediate is returned or exported, only the target wrap
        let ProviderResult::Unwrapped { secret: dek, .. } =
            self.unwrap_pool_dek(source, source_ctx, wrapped)?
        else {
            return Err(CustodyError::ResultMismatch);
        };
        let kek = self.open_pool_kek(target)?;
        // SEAM-15 OD-KEY-23: the KWP key schedule derived from the target KEK lives in aws-lc's memory for the call
        let out = kek
            .expose(|kk| {
                let kk =
                    <&[u8; KEY_LEN]>::try_from(kk).map_err(|_| CustodyError::BadSecretLength)?;
                dek.expose(|d| {
                    let d =
                        <&[u8; KEY_LEN]>::try_from(d).map_err(|_| CustodyError::BadSecretLength)?;
                    key_wrap_v1_wrap(kk, target_ctx, d).map_err(|_| CustodyError::Crypto)
                })
                .ok_or(CustodyError::BadSecretLength)?
            })
            .ok_or(CustodyError::BadSecretLength)??;
        Ok(ProviderResult::PoolRewrapped {
            kek: target.kek,
            wrapped: out,
        })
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
            ProviderOperation::GenerateKekUnderRoot { key, nrk, ctx, .. } => {
                self.generate_kek_under_root(key, nrk, &ctx)
            }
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
            ProviderOperation::IssuePoolDeks(k, wrap_ctx, count) => {
                self.issue_pool_deks(&k, &wrap_ctx, count)
            }
            ProviderOperation::UnwrapPoolDek(k, wrap_ctx, wrapped) => {
                self.unwrap_pool_dek(&k, &wrap_ctx, wrapped)
            }
            ProviderOperation::UnwrapWorkingKey(k, ctx, blob) => {
                self.unwrap_working_key(&k, &ctx, blob)
            }
            ProviderOperation::RewrapPoolDek {
                source,
                source_ctx,
                wrapped,
                target,
                target_ctx,
            } => self.rewrap_pool_dek(&source, &source_ctx, wrapped, &target, &target_ctx),
            _ => Err(CustodyError::Unsupported),
        }
    }
}
