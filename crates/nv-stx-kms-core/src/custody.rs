//! KMS adapter custody contract (SEAM-22 §3.17): [`CustodyProvider`], [`ProviderOperation`], [`CustodyCapabilities`]
//! and the per-namespace [`NamespaceSession`].
//!
//! This is the only module `nv-stx-cp-022-kms-adapters` may use through the `layers.toml` `[kms-providers]` edge
//! (SEAM-01 §3.3, CT-WS-37). It holds the types of the §3.17 sketch and re-exports every other type their signatures
//! name (SEAM-15 `KeyRef`, `KeyDomain`, `KeyPurpose`, `KeyStatus`; SEAM-02 IDs and `NamespaceScope`; the
//! `kms-kwp-ctx-v1` construction and its `NXK1` context from `hierarchy`; the locked arena from `nv-stx-secret-mem`). It
//! exposes nothing from `policy`, `revocation`, `state`, `consensus`, `seal`, `admin`, `destroy` or `backup`: an
//! adapter performs custody operations and creates no release policy (MVP §20 L1477, L1501).
//!
//! Differences from the §3.17 sketch in this first slice (WP-D3-14 task 4):
//!
//! * The trait is synchronous: `nv-stx-kms-core` has no async runtime of its own, and the software provider does no
//!   I/O. The service runs a call on a blocking thread where it needs to.
//! * `execute` is [`NamespaceSession::execute`], an inherent method of this crate, not a provider method: the
//!   namespace re-check before and after the provider call (§3.17 first rule, INV-KMS-17) runs here, for every
//!   provider, and no caller can skip it: the provider methods take a [`CustodyCall`] only this module can make. A
//!   provider supplies only the [`ProviderSession`] half, and
//!   [`NamespaceSession::open`] binds it to the scope the KMS asked for, so a provider cannot mislabel a session.
//! * [`ProviderOperation`] has only the variants built so far (`GenerateKek`, `GenerateKekUnderRoot`, `Wrap`,
//!   `Unwrap`, (WP-M0-20 task 4c slice 2a) `IssuePoolDeks` and `UnwrapPoolDek`, and (S4.3) `RewrapPoolDek`, whose KEK
//!   (both KEKs, for a rewrap) is lent for the call
//!   as a [`PoolKek`]: its persistence form under the NRK and the NRK's locked slot, opened by the provider and dropped
//!   on return; the DEK wrap is SEAM-15 `aes256-kwp-ctx-v1` with a typed `WrapContext v1`); the wrap contexts are typed (`KekWrapContext` `NXK1` 0x0301, NRK → KEK; `WorkingKeyWrapContext`
//!   0x0302, KEK → working key), not raw context bytes. `GenerateKek` names no NRK parent; `GenerateKekUnderRoot`
//!   (S4.14 CP-022 slice 2) is lent the NRK's locked slot for the one call and returns the KEK's persistence form. Root, working-key, pool-DEK, signing and destroy operations, `health` and the
//!   capability fields they need arrive with their slices.
//! * Sessions are in memory only: encrypted private persistence lands with the store wiring.

use core::fmt;

pub use nv_stx_kms_proto::keyref::{KeyDomain, KeyRef, KeyVersion};
pub use nv_stx_kms_proto::registry::{KeyPurpose, KeyStatus};
pub use nv_stx_types::id::{
    CustodyProviderId, KeyAuthorityId, KeyId, NamespaceId, SecurityDomainId, TenantId,
};
pub use nv_stx_types::scope::NamespaceScope;

pub use crate::hierarchy::{
    HierarchyError, Id16, KEY_LEN, KEY_WRAP_V1_WRAPPED_LEN, KekWrapContext, WorkingKeyWrapContext,
    key_wrap_v1_unwrap_into, key_wrap_v1_wrap, kwp_ctx_v1_unwrap, kwp_ctx_v1_unwrap_into,
    kwp_ctx_v1_wrap,
};
pub use nv_stx_kms_proto::wrap_context::{WrapAlg, WrapContext};
pub use nv_stx_secret_mem::{ArenaError, SecretArena, SecretSlot};

/// `wrap_alg` code of `kms-kwp-ctx-v1` in the KMS-internal registry (SEAM-22 §3.7 `KeyVersionRecord.wrap_alg`).
pub const KMS_KWP_CTX_V1: u16 = 0x0101;

/// Provider classes of SEAM-22 §3.17 that this build implements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProviderClass {
    /// `local-software`: `cp-022-kms-adapters::software` on `aws-lc-rs` (default, M1).
    LocalSoftware,
}

impl ProviderClass {
    /// The class name of the §3.17 provider-class table.
    pub const fn as_str(self) -> &'static str {
        match self {
            ProviderClass::LocalSoftware => "local-software",
        }
    }
}

/// What a provider is (§3.17 `descriptor`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodyDescriptor {
    /// The provider's ID (SEAM-02 kind `kv`).
    pub id: CustodyProviderId,
    /// The provider class.
    pub class: ProviderClass,
    /// The provider's version string.
    pub version: &'static str,
}

/// What a provider can do, enumerated at admission and every start (§3.17 `capabilities`). Only the fields this slice
/// fills; the others of the sketch arrive with the operations that need them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodyCapabilities {
    /// Wrap constructions, KMS-internal registry codes (for example [`KMS_KWP_CTX_V1`]).
    pub wrap_algs: Vec<u16>,
    /// Signature algorithms (SEAM-15 `SigAlg` codes); empty when the provider signs nothing.
    pub sig_algs: Vec<u16>,
    /// Whether roots are non-exportable in hardware. Always `false` for `local-software`: software custody makes no
    /// hardware non-exportability claim against the trusted OS (§3.17 rule, MVP §10 L680, L736).
    pub non_exportable_roots: bool,
}

/// A protected reference to a namespace's provider credential (HSM PIN, client key, API token); never the credential
/// bytes, which are never read back (§3.17 rule, INV-KMS-40).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProviderCredentialRef {
    /// No downstream credential: `local-software` authenticates to nothing. Named secret references arrive with the
    /// first provider that needs one (`pkcs11`, `kmip`).
    None,
}

/// One custody operation. Every variant carries the `KeyRef` it acts on, which [`NamespaceSession::execute`] checks
/// against the session's namespace before and after the provider call.
// Built once per custody call and consumed by it (`RewrapPoolDek` carries two lent KEKs and two contexts); boxing would
// only add an allocation per call.
#[derive(Debug)]
#[non_exhaustive]
#[allow(clippy::large_enum_variant)]
pub enum ProviderOperation<'a> {
    /// Generate a KEK, independently, from the OS-backed generator; it stays in custody.
    GenerateKek {
        /// The KEK version to create.
        key: KeyRef,
    },
    /// Generate a KEK as [`ProviderOperation::GenerateKek`] does (it stays in the session) and return its persistence
    /// form, `kms-kwp-ctx-v1(NRK, KekWrapContext, KEK)` (SEAM-22 §3.4: a software KEK is wrapped under its NRK; S4.14
    /// CP-022 slice 2). The NRK is read in place from its locked slot and never copied into the session.
    GenerateKekUnderRoot {
        /// The KEK version to create.
        key: KeyRef,
        /// The namespace's NRK version (the domain record's `nrk`).
        root: KeyRef,
        /// The NRK, in the unsealed member's locked slot.
        nrk: &'a SecretSlot,
        /// The `NXK1` 0x0301 context; it must bind `key` and `root`'s version.
        ctx: KekWrapContext,
    },
    /// Wrap a 32-byte secret under a KEK with `kms-kwp-ctx-v1`.
    Wrap {
        /// The wrapping KEK.
        wrapping: KeyRef,
        /// The `NXK1` context; its namespace, domain, purpose and KEK fields must equal `wrapping`'s.
        ctx: WorkingKeyWrapContext,
        /// The secret, read in place from its locked slot.
        secret: &'a SecretSlot,
    },
    /// Unwrap a `kms-kwp-ctx-v1` blob; the result lands in a locked arena slot of the session.
    Unwrap {
        /// The wrapping KEK.
        wrapping: KeyRef,
        /// The `NXK1` context; its namespace, domain, purpose and KEK fields must equal `wrapping`'s.
        ctx: WorkingKeyWrapContext,
        /// The wrapped bytes (not secret).
        blob: Vec<u8>,
    },
    /// Generate `count` pool DEKs from the OS-backed generator and wrap each under the KEK with SEAM-15
    /// `aes256-kwp-ctx-v1` and `wrap_ctx` (SEAM-22 §3.17 `IssuePoolDeks`, §3.10 "Pool batches"). The KEK is opened for
    /// the call from its persistence form under the NRK (as [`ProviderOperation::GenerateKekUnderRoot`] made it),
    /// read in place from the NRK's locked slot, and dropped when the call returns. Each DEK lands in a locked slot.
    IssuePoolDeks(PoolKek<'a>, WrapContext, u16),
    /// Unwrap one pool DEK wrapped with `aes256-kwp-ctx-v1` under the KEK, `wrap_ctx` and the wrapped bytes (SEAM-22
    /// §3.17 `UnwrapPoolDek`, §3.10 "Remote unwrap" row 13); the KEK is opened for the call as for
    /// [`ProviderOperation::IssuePoolDeks`], and the DEK lands in a locked slot.
    UnwrapPoolDek(PoolKek<'a>, WrapContext, &'a [u8]),
    /// Open one working key (S4.15 MV-a: the `metadata-value` lease, SEAM-15 mode `leased-working-key`) from its
    /// persistence form `kms-kwp-ctx-v1(KEK, WorkingKeyWrapContext, working key)`; the KEK is opened for the call as
    /// for [`ProviderOperation::IssuePoolDeks`] and dropped when the call returns, and the working key lands in a
    /// locked slot of the session.
    UnwrapWorkingKey {
        /// The KEK the working key is wrapped under, lent for the call.
        kek: PoolKek<'a>,
        /// The working key version; same authority and key domain as `kek.kek`.
        working: KeyRef,
        /// The `NXK1` 0x0302 context; it must bind `working` and `kek.kek`.
        ctx: WorkingKeyWrapContext,
        /// The version's `Software` material (not secret).
        blob: &'a [u8],
    },
    /// Move one pool DEK from `source` to `target`, a later version of the same key (SEAM-22 §3.10 "Same-profile
    /// rewrap" row 13, SEAM-15 `RewrapEnvelopes`): the DEK is unwrapped under `source` with `source_ctx` into a locked
    /// slot of the session, wrapped under `target` with `target_ctx`, and dropped; only the new wrap leaves. Both KEKs
    /// are opened for the call as for [`ProviderOperation::IssuePoolDeks`].
    RewrapPoolDek {
        /// The `DecryptOnly` version the DEK is wrapped under now.
        source: PoolKek<'a>,
        /// The source's `WrapContext v1`.
        source_ctx: WrapContext,
        /// The wrapped DEK (not secret).
        wrapped: &'a [u8],
        /// The `Active` version of the same key it moves to.
        target: PoolKek<'a>,
        /// The target's `WrapContext v1`.
        target_ctx: WrapContext,
    },
}

/// The KEK of a pool operation, lent for one call: its `KeyRef`, the namespace's NRK (version and locked slot), the
/// KEK's persistence form under the NRK (the version's `Software` material, not secret) and its `NXK1` 0x0301 context.
#[derive(Debug)]
pub struct PoolKek<'a> {
    /// The KEK version (the pool wrapping key, SEAM-15 mode 2).
    pub kek: KeyRef,
    /// The namespace's NRK version (the domain record's `nrk`).
    pub root: KeyRef,
    /// The NRK, in the unsealed member's locked slot.
    pub nrk: &'a SecretSlot,
    /// `kms-kwp-ctx-v1(NRK, kek_ctx, KEK)`.
    pub kek_blob: &'a [u8],
    /// The context of the KEK's wrap under the NRK; it must bind `kek` and `root`'s version.
    pub kek_ctx: KekWrapContext,
}

/// One issued pool DEK: the plaintext in a locked slot and its `aes256-kwp-ctx-v1` wrap (not secret).
#[derive(Debug)]
pub struct PoolDek {
    /// The DEK.
    pub dek: SecretSlot,
    /// `aes256-kwp-ctx-v1(KEK, wrap_ctx, dek)`.
    pub wrapped: [u8; KEY_WRAP_V1_WRAPPED_LEN],
}

impl ProviderOperation<'_> {
    /// The `KeyRef` the operation acts on.
    pub const fn key(&self) -> &KeyRef {
        match self {
            ProviderOperation::GenerateKek { key }
            | ProviderOperation::GenerateKekUnderRoot { key, .. } => key,
            ProviderOperation::Wrap { wrapping, .. }
            | ProviderOperation::Unwrap { wrapping, .. } => wrapping,
            ProviderOperation::IssuePoolDeks(k, ..) | ProviderOperation::UnwrapPoolDek(k, ..) => {
                &k.kek
            }
            ProviderOperation::RewrapPoolDek { target, .. } => &target.kek,
            ProviderOperation::UnwrapWorkingKey { working, .. } => working,
        }
    }
}

/// The outcome of one operation; each variant names the `KeyRef` it was produced for.
#[derive(Debug)]
#[non_exhaustive]
pub enum ProviderResult {
    /// The KEK exists in custody; no key bytes leave it.
    KekGenerated {
        /// The KEK.
        key: KeyRef,
    },
    /// The KEK exists in custody and `blob` is its persistence form under the NRK (not secret).
    KekWrapped {
        /// The KEK.
        key: KeyRef,
        /// `kms-kwp-ctx-v1(NRK, KekWrapContext, KEK)`.
        blob: Vec<u8>,
    },
    /// The wrapped bytes.
    Wrapped {
        /// The wrapping KEK.
        wrapping: KeyRef,
        /// `kms-kwp-ctx-v1` output.
        blob: Vec<u8>,
    },
    /// The unwrapped secret, in a locked, non-dumpable slot (never a plain buffer).
    Unwrapped {
        /// The wrapping KEK.
        wrapping: KeyRef,
        /// The secret.
        secret: SecretSlot,
    },
    /// The pool DEKs of [`ProviderOperation::IssuePoolDeks`], in order.
    PoolDeks {
        /// The wrapping KEK.
        kek: KeyRef,
        /// The DEKs and their wraps.
        deks: Vec<PoolDek>,
    },
    /// The new wrap of [`ProviderOperation::RewrapPoolDek`] (not secret).
    PoolRewrapped {
        /// The target KEK.
        kek: KeyRef,
        /// `aes256-kwp-ctx-v1(target KEK, target_ctx, dek)`.
        wrapped: [u8; KEY_WRAP_V1_WRAPPED_LEN],
    },
    /// The working key of [`ProviderOperation::UnwrapWorkingKey`], in a locked, non-dumpable slot.
    WorkingKey {
        /// The working key version.
        key: KeyRef,
        /// The working key.
        secret: SecretSlot,
    },
}

impl ProviderResult {
    /// The `KeyRef` the result was produced for.
    pub const fn key(&self) -> &KeyRef {
        match self {
            ProviderResult::KekGenerated { key } | ProviderResult::KekWrapped { key, .. } => key,
            ProviderResult::Wrapped { wrapping, .. }
            | ProviderResult::Unwrapped { wrapping, .. } => wrapping,
            ProviderResult::PoolDeks { kek, .. } | ProviderResult::PoolRewrapped { kek, .. } => kek,
            ProviderResult::WorkingKey { key, .. } => key,
        }
    }

    fn answers(&self, op: OpKind) -> bool {
        match (self, op) {
            (ProviderResult::PoolDeks { deks, .. }, OpKind::IssuePoolDeks(count)) => {
                deks.len() == usize::from(count)
            }
            (ProviderResult::Unwrapped { secret, .. }, OpKind::UnwrapPoolDek)
            | (ProviderResult::WorkingKey { secret, .. }, OpKind::UnwrapWorkingKey) => {
                secret.expose(<[u8]>::len) == Some(KEY_LEN)
            }
            _ => matches!(
                (self, op),
                (ProviderResult::KekGenerated { .. }, OpKind::GenerateKek)
                    | (
                        ProviderResult::KekWrapped { .. },
                        OpKind::GenerateKekUnderRoot
                    )
                    | (ProviderResult::Wrapped { .. }, OpKind::Wrap)
                    | (ProviderResult::Unwrapped { .. }, OpKind::Unwrap)
                    | (ProviderResult::PoolRewrapped { .. }, OpKind::RewrapPoolDek)
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpKind {
    GenerateKek,
    GenerateKekUnderRoot,
    Wrap,
    Unwrap,
    IssuePoolDeks(u16),
    UnwrapPoolDek,
    RewrapPoolDek,
    UnwrapWorkingKey,
}

/// Custody errors. None carries key material, context bytes or credentials. [`CustodyError::key_status`] gives the
/// SEAM-15 wire status a client sees; SEAM-22 §6 `KMS_*` codes are not registered yet (no `schemas/errors/kms.v1.toml`),
/// so none is assigned here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CustodyError {
    /// A `KeyRef` or context names another tenant or namespace than the session's.
    NamespaceMismatch,
    /// The `KeyRef`'s security domain, purpose or authority differ from the key held under that key ID and version.
    DomainMismatch,
    /// The wrap context does not bind the wrapping `KeyRef` (authority, domain, purpose, KEK ID or version).
    ContextMismatch,
    /// No key with that key ID and version exists in this session.
    KeyUnknown,
    /// A key with that key ID and version already exists in this session.
    KeyExists,
    /// The blob did not authenticate under this KEK and context.
    UnwrapFailed,
    /// The secret is not a [`KEY_LEN`]-byte slot.
    BadSecretLength,
    /// The provider's result does not answer the operation, or names another key or namespace (after-call check).
    ResultMismatch,
    /// The provider does not implement this operation or credential kind.
    Unsupported,
    /// The locked arena refused (cannot lock, cannot exclude from dumps, exhausted): fail closed.
    SecretMemory(ArenaError),
    /// The crypto library or generator failed on valid input.
    Crypto,
}

impl CustodyError {
    /// The SEAM-15 `KeyStatus` a client receives for this error.
    pub const fn key_status(self) -> KeyStatus {
        match self {
            CustodyError::NamespaceMismatch => KeyStatus::NamespaceMismatch,
            CustodyError::DomainMismatch => KeyStatus::DeniedPolicy,
            CustodyError::ContextMismatch | CustodyError::UnwrapFailed => {
                KeyStatus::EnvelopeInvalid
            }
            CustodyError::KeyExists | CustodyError::BadSecretLength => KeyStatus::ProtocolViolation,
            CustodyError::Unsupported => KeyStatus::ProfileUnsupported,
            CustodyError::KeyUnknown
            | CustodyError::ResultMismatch
            | CustodyError::SecretMemory(_)
            | CustodyError::Crypto => KeyStatus::KeyUnavailable,
        }
    }
}

impl fmt::Display for CustodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CustodyError::NamespaceMismatch => f.write_str("custody: key of another namespace"),
            CustodyError::DomainMismatch => {
                f.write_str("custody: key domain or purpose differs from the held key")
            }
            CustodyError::ContextMismatch => {
                f.write_str("custody: wrap context does not bind the wrapping key")
            }
            CustodyError::KeyUnknown => f.write_str("custody: no such key in this session"),
            CustodyError::KeyExists => f.write_str("custody: key already exists in this session"),
            CustodyError::UnwrapFailed => f.write_str("custody: unwrap failed"),
            CustodyError::BadSecretLength => f.write_str("custody: secret is not a 32-byte slot"),
            CustodyError::ResultMismatch => {
                f.write_str("custody: provider result does not answer the operation")
            }
            CustodyError::Unsupported => f.write_str("custody: operation not supported"),
            CustodyError::SecretMemory(e) => write!(f, "custody: {e}"),
            CustodyError::Crypto => f.write_str("custody: crypto library error"),
        }
    }
}

impl std::error::Error for CustodyError {}

impl From<ArenaError> for CustodyError {
    fn from(e: ArenaError) -> Self {
        CustodyError::SecretMemory(e)
    }
}

/// The call token: the first argument of [`CustodyProvider::open_namespace`] and [`ProviderSession::perform`]. Only
/// this module can make one (its field is private, and it is not `Clone`, `Copy` or `Default`), and providers receive
/// it only by reference for the length of one call. So no code outside `custody` can call either method: every
/// session goes through [`NamespaceSession::open`] and every operation through [`NamespaceSession::execute`] and its
/// namespace re-check (SEAM-22 §3.17).
///
/// The type is nameable from outside (this compiles), so the check below fails for the private field and nothing else:
///
/// ```
/// let _none: Option<nv_stx_kms_core::custody::CustodyCall> = None;
/// ```
///
/// ```compile_fail,E0423
/// // outside nv-stx-kms-core the token cannot be built, so a provider method cannot be called directly
/// let _call = nv_stx_kms_core::custody::CustodyCall(());
/// ```
pub struct CustodyCall(());

/// A custody provider (SEAM-22 §3.17). Synchronous; see the module documentation.
pub trait CustodyProvider: Send + Sync + 'static {
    /// Identity, class and version.
    fn descriptor(&self) -> &CustodyDescriptor;
    /// Enumerated capabilities.
    fn capabilities(&self) -> &CustodyCapabilities;
    /// Opens the provider half of one namespace's session: its own credentials, handles, caches and locked memory,
    /// never shared with another namespace. Callable only through [`NamespaceSession::open`] (the [`CustodyCall`]).
    ///
    /// # Errors
    /// A [`CustodyError`]; the provider fails closed (for example [`CustodyError::SecretMemory`]).
    fn open_namespace(
        &self,
        call: &CustodyCall,
        scope: &NamespaceScope,
        creds: &ProviderCredentialRef,
    ) -> Result<Box<dyn ProviderSession>, CustodyError>;
}

/// The provider half of a namespace session: performs one operation whose keys [`NamespaceSession::execute`] has
/// already checked against the namespace.
pub trait ProviderSession: Send {
    /// Performs `op`. Callable only through [`NamespaceSession::execute`] (the [`CustodyCall`]).
    ///
    /// # Errors
    /// A [`CustodyError`].
    fn perform(
        &mut self,
        call: &CustodyCall,
        op: ProviderOperation<'_>,
    ) -> Result<ProviderResult, CustodyError>;
}

/// One namespace's custody session: bound to one [`NamespaceScope`] at [`NamespaceSession::open`], opened per
/// namespace and never shared (`!Clone`).
pub struct NamespaceSession {
    scope: NamespaceScope,
    provider: CustodyProviderId,
    inner: Box<dyn ProviderSession>,
}

impl fmt::Debug for NamespaceSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NamespaceSession")
            .field("scope", &self.scope)
            .field("provider", &self.provider)
            .finish_non_exhaustive()
    }
}

impl NamespaceSession {
    /// Opens `provider`'s session for `scope`. The scope is recorded here, not by the provider.
    ///
    /// # Errors
    /// The provider's [`CustodyError`].
    pub fn open(
        provider: &dyn CustodyProvider,
        scope: &NamespaceScope,
        creds: &ProviderCredentialRef,
    ) -> Result<NamespaceSession, CustodyError> {
        let inner = provider.open_namespace(&CustodyCall(()), scope, creds)?;
        Ok(NamespaceSession {
            scope: *scope,
            provider: provider.descriptor().id,
            inner,
        })
    }

    /// The namespace this session is bound to.
    pub const fn scope(&self) -> &NamespaceScope {
        &self.scope
    }

    /// The provider that serves this session.
    pub const fn provider(&self) -> CustodyProviderId {
        self.provider
    }

    /// Executes `op` with the §3.17 namespace re-check before and after the provider call.
    ///
    /// # Errors
    /// [`CustodyError::NamespaceMismatch`] or [`CustodyError::ContextMismatch`] before the call;
    /// [`CustodyError::ResultMismatch`] after it (the result, and any secret slot in it, is dropped and zeroized);
    /// otherwise the provider's error.
    pub fn execute(&mut self, op: ProviderOperation<'_>) -> Result<ProviderResult, CustodyError> {
        // SEAM-22 INV-KMS-17: namespace, domain and purpose are checked before the provider sees the operation.
        check_operation(&self.scope, &op)?;
        let expected = *op.key();
        let kind = match op {
            ProviderOperation::GenerateKek { .. } => OpKind::GenerateKek,
            ProviderOperation::GenerateKekUnderRoot { .. } => OpKind::GenerateKekUnderRoot,
            ProviderOperation::Wrap { .. } => OpKind::Wrap,
            ProviderOperation::Unwrap { .. } => OpKind::Unwrap,
            ProviderOperation::IssuePoolDeks(_, _, count) => OpKind::IssuePoolDeks(count),
            ProviderOperation::UnwrapPoolDek(..) => OpKind::UnwrapPoolDek,
            ProviderOperation::RewrapPoolDek { .. } => OpKind::RewrapPoolDek,
            ProviderOperation::UnwrapWorkingKey { .. } => OpKind::UnwrapWorkingKey,
        };
        let result = self.inner.perform(&CustodyCall(()), op)?;
        // SEAM-22 INV-KMS-17: and again on the completion; a result for another key or namespace never leaves.
        if !result.answers(kind)
            || *result.key() != expected
            || result.key().domain().scope() != &self.scope
        {
            return Err(CustodyError::ResultMismatch);
        }
        Ok(result)
    }
}

/// The before-call check: the operation's `KeyRef` is of the session's namespace (its domain and purpose are then
/// those of the session's namespace by construction of `KeyDomain`, SEAM-15 §3.4), and a wrap context binds exactly
/// that `KeyRef`.
fn check_operation(scope: &NamespaceScope, op: &ProviderOperation<'_>) -> Result<(), CustodyError> {
    let key = op.key();
    if key.domain().scope() != scope {
        return Err(CustodyError::NamespaceMismatch);
    }
    match op {
        ProviderOperation::GenerateKek { .. } => Ok(()),
        ProviderOperation::GenerateKekUnderRoot { key, root, ctx, .. } => {
            kek_context_binds(scope, key, root, ctx)
        }
        ProviderOperation::Wrap { wrapping, ctx, .. }
        | ProviderOperation::Unwrap { wrapping, ctx, .. } => context_binds(scope, wrapping, ctx),
        ProviderOperation::IssuePoolDeks(k, wrap_ctx, count) => {
            if *count == 0 || *count > MAX_POOL_DEKS {
                return Err(CustodyError::BadSecretLength);
            }
            pool_binds(scope, k, wrap_ctx)
        }
        ProviderOperation::UnwrapPoolDek(k, wrap_ctx, _) => pool_binds(scope, k, wrap_ctx),
        ProviderOperation::RewrapPoolDek {
            source,
            source_ctx,
            target,
            target_ctx,
            ..
        } => {
            pool_binds(scope, source, source_ctx)?;
            pool_binds(scope, target, target_ctx)?;
            // SEAM-15 INV-KEY-32: (SEAM-22 §3.10 "Same-profile rewrap" (i)) one lineage, forward only: the target is a
            // later version of the source's key (same authority, domain and key ID), so the DEK never moves to
            // another key, purpose or namespace
            let (s, t) = (&source.kek, &target.kek);
            if s.authority() == t.authority()
                && s.domain() == t.domain()
                && s.key_id() == t.key_id()
                && t.version() > s.version()
            {
                Ok(())
            } else {
                Err(CustodyError::ContextMismatch)
            }
        }
        ProviderOperation::UnwrapWorkingKey {
            kek, working, ctx, ..
        } => {
            kek_context_binds(scope, &kek.kek, &kek.root, &kek.kek_ctx)?;
            // SEAM-22 INV-KMS-04: a working key opens only under a KEK of its own authority and key domain, with the
            // 0x0302 context binding both versions
            if working.authority() != kek.kek.authority() || working.domain() != kek.kek.domain() {
                return Err(CustodyError::DomainMismatch);
            }
            context_binds(scope, &kek.kek, ctx)?;
            if ctx.working_key_id.0 == *working.key_id().as_bytes()
                && ctx.working_version == working.version().get()
            {
                Ok(())
            } else {
                Err(CustodyError::ContextMismatch)
            }
        }
    }
}

/// The `NXK1` 0x0302 context of working key version `working` wrapped under KEK version `kek` (SEAM-22 §3.4): the one
/// [`ProviderOperation::UnwrapWorkingKey`] accepts for them.
pub fn working_key_wrap_context(working: &KeyRef, kek: &KeyRef) -> WorkingKeyWrapContext {
    let domain = working.domain();
    WorkingKeyWrapContext {
        authority_id: Id16(*working.authority().as_bytes()),
        tenant_id: Id16(*domain.scope().tenant.as_bytes()),
        namespace_id: Id16(*domain.scope().namespace.as_bytes()),
        security_domain_id: domain
            .security_domain()
            .map_or(Id16::ZERO, |d| Id16(*d.as_bytes())),
        purpose: domain.purpose().code(),
        working_key_id: Id16(*working.key_id().as_bytes()),
        working_version: working.version().get(),
        kek_key_id: Id16(*kek.key_id().as_bytes()),
        kek_version: kek.version().get(),
    }
}

/// The most DEKs one [`ProviderOperation::IssuePoolDeks`] makes (SEAM-15 §3.13 `IssueDekBatch`, count ≤ 256).
pub const MAX_POOL_DEKS: u16 = 256;

/// A pool operation's KEK context binds the KEK and NRK ([`kek_context_binds`]), and its `WrapContext v1` binds the
/// KEK: the session's namespace, the KEK's security domain, purpose, key ID and version, and the
/// `aes256-kwp-ctx-v1` construction (SEAM-15 INV-KEY-14, INV-KEY-38: a pool DEK is wrapped only under its own
/// namespace's KEK).
fn pool_binds(
    scope: &NamespaceScope,
    k: &PoolKek<'_>,
    wrap_ctx: &WrapContext,
) -> Result<(), CustodyError> {
    kek_context_binds(scope, &k.kek, &k.root, &k.kek_ctx)?;
    if wrap_ctx.scope() != scope {
        return Err(CustodyError::NamespaceMismatch);
    }
    let domain = k.kek.domain();
    let binds = wrap_ctx.security_domain() == domain.security_domain()
        && wrap_ctx.purpose() == domain.purpose()
        && wrap_ctx.key_id() == *k.kek.key_id()
        && wrap_ctx.key_version() == k.kek.version()
        && wrap_ctx.wrap_alg() == WrapAlg::Aes256KwpCtxV1;
    if binds {
        Ok(())
    } else {
        Err(CustodyError::ContextMismatch)
    }
}

/// The `NXK1` 0x0301 context of KEK version `key` wrapped under NRK version `root` (SEAM-22 §3.4): the one
/// [`ProviderOperation::GenerateKekUnderRoot`] accepts for them.
pub fn kek_wrap_context(key: &KeyRef, root: &KeyRef) -> KekWrapContext {
    let domain = key.domain();
    KekWrapContext {
        authority_id: Id16(*key.authority().as_bytes()),
        tenant_id: Id16(*domain.scope().tenant.as_bytes()),
        namespace_id: Id16(*domain.scope().namespace.as_bytes()),
        security_domain_id: domain
            .security_domain()
            .map_or(Id16::ZERO, |d| Id16(*d.as_bytes())),
        purpose: domain.purpose().code(),
        kek_key_id: Id16(*key.key_id().as_bytes()),
        kek_version: key.version().get(),
        nrk_version: root.version().get(),
    }
}

/// A KEK's wrap context binds exactly the KEK's `KeyRef` and the NRK version, and the NRK is of the same namespace
/// and authority (SEAM-22 INV-KMS-04: a KEK is bound to one namespace, domain and purpose).
fn kek_context_binds(
    scope: &NamespaceScope,
    key: &KeyRef,
    root: &KeyRef,
    ctx: &KekWrapContext,
) -> Result<(), CustodyError> {
    if root.domain().scope() != scope
        || ctx.tenant_id.0 != *scope.tenant.as_bytes()
        || ctx.namespace_id.0 != *scope.namespace.as_bytes()
    {
        return Err(CustodyError::NamespaceMismatch);
    }
    let domain = key.domain();
    let sd = domain
        .security_domain()
        .map_or(Id16::ZERO, |d| Id16(*d.as_bytes()));
    let binds = root.authority() == key.authority()
        && ctx.authority_id.0 == *key.authority().as_bytes()
        && ctx.security_domain_id == sd
        && ctx.purpose == domain.purpose().code()
        && ctx.kek_key_id.0 == *key.key_id().as_bytes()
        && ctx.kek_version == key.version().get()
        && ctx.nrk_version == root.version().get();
    if binds {
        Ok(())
    } else {
        Err(CustodyError::ContextMismatch)
    }
}

fn context_binds(
    scope: &NamespaceScope,
    key: &KeyRef,
    ctx: &WorkingKeyWrapContext,
) -> Result<(), CustodyError> {
    if ctx.tenant_id.0 != *scope.tenant.as_bytes()
        || ctx.namespace_id.0 != *scope.namespace.as_bytes()
    {
        return Err(CustodyError::NamespaceMismatch);
    }
    let domain = key.domain();
    let sd = domain
        .security_domain()
        .map_or(Id16::ZERO, |d| Id16(*d.as_bytes()));
    let binds = ctx.authority_id.0 == *key.authority().as_bytes()
        && ctx.security_domain_id == sd
        && ctx.purpose == domain.purpose().code()
        && ctx.kek_key_id.0 == *key.key_id().as_bytes()
        && ctx.kek_version == key.version().get();
    if binds {
        Ok(())
    } else {
        Err(CustodyError::ContextMismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id16(b: u8) -> [u8; 16] {
        let mut a = [0u8; 16];
        a[15] = b;
        a[0] = 0x01;
        a
    }

    fn scope(n: u8) -> NamespaceScope {
        NamespaceScope {
            tenant: TenantId::from_bytes(id16(0x70)).unwrap(),
            namespace: NamespaceId::from_bytes(id16(n)).unwrap(),
        }
    }

    fn key(s: NamespaceScope, kid: u8) -> KeyRef {
        KeyRef::new(
            KeyAuthorityId::from_bytes(id16(0x0a)).unwrap(),
            KeyDomain::new(s, None, KeyPurpose::MetadataValue).unwrap(),
            KeyId::from_bytes(id16(kid)).unwrap(),
            KeyVersion::new(1).unwrap(),
        )
    }

    /// A provider whose session answers every operation with a fixed (possibly wrong) key.
    struct Fixed {
        d: CustodyDescriptor,
        c: CustodyCapabilities,
        answer: KeyRef,
    }

    struct FixedSession {
        answer: KeyRef,
        arena: SecretArena,
    }

    impl CustodyProvider for Fixed {
        fn descriptor(&self) -> &CustodyDescriptor {
            &self.d
        }
        fn capabilities(&self) -> &CustodyCapabilities {
            &self.c
        }
        fn open_namespace(
            &self,
            _call: &CustodyCall,
            _scope: &NamespaceScope,
            _creds: &ProviderCredentialRef,
        ) -> Result<Box<dyn ProviderSession>, CustodyError> {
            Ok(Box::new(FixedSession {
                answer: self.answer,
                arena: SecretArena::new(4096, KEY_LEN)?,
            }))
        }
    }

    impl ProviderSession for FixedSession {
        fn perform(
            &mut self,
            _call: &CustodyCall,
            op: ProviderOperation<'_>,
        ) -> Result<ProviderResult, CustodyError> {
            Ok(match op {
                ProviderOperation::GenerateKek { .. } => {
                    ProviderResult::KekGenerated { key: self.answer }
                }
                ProviderOperation::GenerateKekUnderRoot { .. } => ProviderResult::KekWrapped {
                    key: self.answer,
                    blob: vec![0; 40],
                },
                ProviderOperation::Wrap { .. } => ProviderResult::Wrapped {
                    wrapping: self.answer,
                    blob: vec![0; 40],
                },
                ProviderOperation::Unwrap { .. } | ProviderOperation::UnwrapPoolDek(..) => {
                    let mut secret = self.arena.alloc()?;
                    secret.fill(|b| b.fill(0x5a)).ok_or(CustodyError::Crypto)?;
                    ProviderResult::Unwrapped {
                        wrapping: self.answer,
                        secret,
                    }
                }
                ProviderOperation::IssuePoolDeks(..) => ProviderResult::PoolDeks {
                    kek: self.answer,
                    deks: Vec::new(),
                },
                ProviderOperation::RewrapPoolDek { .. } => ProviderResult::PoolRewrapped {
                    kek: self.answer,
                    wrapped: [0; KEY_WRAP_V1_WRAPPED_LEN],
                },
                ProviderOperation::UnwrapWorkingKey { .. } => {
                    let mut secret = self.arena.alloc()?;
                    secret.fill(|b| b.fill(0x5a)).ok_or(CustodyError::Crypto)?;
                    ProviderResult::WorkingKey {
                        key: self.answer,
                        secret,
                    }
                }
            })
        }
    }

    fn provider(answer: KeyRef) -> Fixed {
        Fixed {
            d: CustodyDescriptor {
                id: CustodyProviderId::from_bytes(id16(0x22)).unwrap(),
                class: ProviderClass::LocalSoftware,
                version: "test",
            },
            c: CustodyCapabilities {
                wrap_algs: vec![KMS_KWP_CTX_V1],
                sig_algs: Vec::new(),
                non_exportable_roots: false,
            },
            answer,
        }
    }

    fn ctx_for(k: &KeyRef) -> WorkingKeyWrapContext {
        WorkingKeyWrapContext {
            authority_id: Id16(*k.authority().as_bytes()),
            tenant_id: Id16(*k.domain().scope().tenant.as_bytes()),
            namespace_id: Id16(*k.domain().scope().namespace.as_bytes()),
            security_domain_id: Id16::ZERO,
            purpose: k.domain().purpose().code(),
            working_key_id: Id16(id16(0x99)),
            working_version: 1,
            kek_key_id: Id16(*k.key_id().as_bytes()),
            kek_version: k.version().get(),
        }
    }

    #[test]
    fn ct_kms_17_session_is_bound_to_the_requested_scope() {
        let a = scope(1);
        let p = provider(key(a, 1));
        let s = NamespaceSession::open(&p, &a, &ProviderCredentialRef::None).unwrap();
        assert_eq!(s.scope(), &a);
        assert_eq!(s.provider(), p.descriptor().id);
        assert!(!format!("{s:?}").is_empty());
    }

    #[test]
    fn ct_kms_17_before_call_refuses_other_namespace_key_and_unbound_context() {
        let (a, b) = (scope(1), scope(2));
        let p = provider(key(a, 1));
        let mut s = NamespaceSession::open(&p, &a, &ProviderCredentialRef::None).unwrap();
        // DENY: a KeyRef of namespace B on A's session never reaches the provider.
        let r = s.execute(ProviderOperation::GenerateKek { key: key(b, 1) });
        assert_eq!(r.map(|_| ()).unwrap_err(), CustodyError::NamespaceMismatch);
        // DENY: an A KeyRef with a context naming namespace B.
        let mut ctx = ctx_for(&key(a, 1));
        ctx.namespace_id = Id16(*b.namespace.as_bytes());
        let r = s.execute(ProviderOperation::Unwrap {
            wrapping: key(a, 1),
            ctx,
            blob: vec![0; 40],
        });
        assert_eq!(r.map(|_| ()).unwrap_err(), CustodyError::NamespaceMismatch);
        // DENY: a context whose purpose is not the KeyRef's.
        let mut ctx = ctx_for(&key(a, 1));
        ctx.purpose = KeyPurpose::BackupWrap.code();
        let r = s.execute(ProviderOperation::Unwrap {
            wrapping: key(a, 1),
            ctx,
            blob: vec![0; 40],
        });
        assert_eq!(r.map(|_| ()).unwrap_err(), CustodyError::ContextMismatch);
        // ALLOW: the same operation with the bound context reaches the provider and returns.
        let r = s.execute(ProviderOperation::Unwrap {
            wrapping: key(a, 1),
            ctx: ctx_for(&key(a, 1)),
            blob: vec![0; 40],
        });
        assert!(matches!(r, Ok(ProviderResult::Unwrapped { .. })));
    }

    #[test]
    fn ct_kms_17_after_call_refuses_result_for_another_key_or_namespace() {
        let (a, b) = (scope(1), scope(2));
        // DENY: the provider answers with namespace B's key; the secret slot it allocated is dropped (zeroized).
        let p = provider(key(b, 1));
        let mut s = NamespaceSession::open(&p, &a, &ProviderCredentialRef::None).unwrap();
        let r = s.execute(ProviderOperation::Unwrap {
            wrapping: key(a, 1),
            ctx: ctx_for(&key(a, 1)),
            blob: vec![0; 40],
        });
        assert_eq!(r.map(|_| ()).unwrap_err(), CustodyError::ResultMismatch);
        // DENY: same namespace, another key ID.
        let p = provider(key(a, 2));
        let mut s = NamespaceSession::open(&p, &a, &ProviderCredentialRef::None).unwrap();
        let r = s.execute(ProviderOperation::GenerateKek { key: key(a, 1) });
        assert_eq!(r.map(|_| ()).unwrap_err(), CustodyError::ResultMismatch);
        // ALLOW: the provider answers with the operation's own key.
        let p = provider(key(a, 1));
        let mut s = NamespaceSession::open(&p, &a, &ProviderCredentialRef::None).unwrap();
        let r = s.execute(ProviderOperation::GenerateKek { key: key(a, 1) });
        assert!(matches!(r, Ok(ProviderResult::KekGenerated { key: k }) if k == key(a, 1)));
    }

    fn wrap_ctx_for(k: &KeyRef, version: u64) -> WrapContext {
        WrapContext::new(nv_stx_kms_proto::wrap_context::WrapContextFields {
            scope: *k.domain().scope(),
            bep: nv_stx_types::id::BucketEncryptionProfileId::from_bytes(id16(0xbe)).unwrap(),
            security_domain: k.domain().security_domain(),
            purpose: k.domain().purpose(),
            key_version: KeyVersion::new(version).unwrap(),
            key_id: *k.key_id(),
            suite_code: 0x0202,
            suite_version: 1,
            wrap_alg: WrapAlg::Aes256KwpCtxV1,
        })
        .unwrap()
    }

    fn pool_kek<'a>(k: &KeyRef, nrk: &'a SecretSlot) -> PoolKek<'a> {
        let root = KeyRef::new(
            *k.authority(),
            *k.domain(),
            KeyId::from_bytes(id16(0x77)).unwrap(),
            KeyVersion::new(1).unwrap(),
        );
        PoolKek {
            kek: *k,
            root,
            nrk,
            kek_blob: &[0; 40],
            kek_ctx: kek_wrap_context(k, &root),
        }
    }

    /// SEAM-15 INV-KEY-38, SEAM-22 INV-KMS-17: a pool operation is checked before the provider sees it. DENY: a KEK of
    /// namespace B on A's session; A's KEK with a `WrapContext v1` naming B's namespace, another key version or the
    /// GCM construction; a batch of 0 or more than 256. DENY after the call: a provider answering a batch of 3 with
    /// another number of DEKs. ALLOW: the bound unwrap reaches the provider and returns its locked slot.
    #[test]
    fn pool_operations_bind_namespace_kek_and_wrap_context() {
        let (a, b) = (scope(1), scope(2));
        let arena = SecretArena::new(4096, KEY_LEN).unwrap();
        let nrk = arena.alloc().unwrap();
        let p = provider(key(a, 1));
        let mut s = NamespaceSession::open(&p, &a, &ProviderCredentialRef::None).unwrap();
        let err = |r: Result<ProviderResult, CustodyError>| r.map(|_| ()).unwrap_err();
        let w = [0u8; 40];

        let kb = key(b, 1);
        let r = s.execute(ProviderOperation::UnwrapPoolDek(
            pool_kek(&kb, &nrk),
            wrap_ctx_for(&kb, 1),
            &w,
        ));
        assert_eq!(err(r), CustodyError::NamespaceMismatch);
        let ka = key(a, 1);
        let r = s.execute(ProviderOperation::UnwrapPoolDek(
            pool_kek(&ka, &nrk),
            wrap_ctx_for(&key(b, 1), 1),
            &w,
        ));
        assert_eq!(err(r), CustodyError::NamespaceMismatch);
        let r = s.execute(ProviderOperation::UnwrapPoolDek(
            pool_kek(&ka, &nrk),
            wrap_ctx_for(&ka, 2),
            &w,
        ));
        assert_eq!(err(r), CustodyError::ContextMismatch);
        let mut gcm = wrap_ctx_for(&ka, 1).to_bytes();
        gcm[101] = 0x02;
        let gcm = WrapContext::from_bytes(&gcm).unwrap();
        let r = s.execute(ProviderOperation::IssuePoolDeks(
            pool_kek(&ka, &nrk),
            gcm,
            1,
        ));
        assert_eq!(err(r), CustodyError::ContextMismatch);
        for count in [0, MAX_POOL_DEKS + 1] {
            let r = s.execute(ProviderOperation::IssuePoolDeks(
                pool_kek(&ka, &nrk),
                wrap_ctx_for(&ka, 1),
                count,
            ));
            assert_eq!(err(r), CustodyError::BadSecretLength, "count {count}");
        }
        // the stub answers every batch with no DEK: refused after the call
        let r = s.execute(ProviderOperation::IssuePoolDeks(
            pool_kek(&ka, &nrk),
            wrap_ctx_for(&ka, 1),
            3,
        ));
        assert_eq!(err(r), CustodyError::ResultMismatch);

        let r = s.execute(ProviderOperation::UnwrapPoolDek(
            pool_kek(&ka, &nrk),
            wrap_ctx_for(&ka, 1),
            &w,
        ));
        assert!(matches!(r, Ok(ProviderResult::Unwrapped { wrapping, .. }) if wrapping == ka));
    }

    /// SEAM-22 §3.10 "Same-profile rewrap" (i), SEAM-15 INV-KEY-32, SEAM-22 INV-KMS-17: a rewrap is checked before the
    /// provider sees it. DENY: a target of another key ID, the same version, an earlier version, a source of another
    /// namespace, and a source context naming another version than the source KEK. ALLOW: version 1 to version 2 of
    /// the same key, each with its own bound context, reaches the provider and returns the target's new wrap.
    #[test]
    fn a_pool_rewrap_moves_forward_within_one_lineage() {
        let (a, b) = (scope(1), scope(2));
        let arena = SecretArena::new(4096, KEY_LEN).unwrap();
        let nrk = arena.alloc().unwrap();
        let at = |k: KeyRef, v: u64| {
            KeyRef::new(
                *k.authority(),
                *k.domain(),
                *k.key_id(),
                KeyVersion::new(v).unwrap(),
            )
        };
        let (v1, v2) = (key(a, 1), at(key(a, 1), 2));
        let p = provider(v2);
        let mut s = NamespaceSession::open(&p, &a, &ProviderCredentialRef::None).unwrap();
        let w = [0u8; 40];
        let rewrap = |s: &mut NamespaceSession, src: KeyRef, src_v: u64, dst: KeyRef| {
            s.execute(ProviderOperation::RewrapPoolDek {
                source: pool_kek(&src, &nrk),
                source_ctx: wrap_ctx_for(&src, src_v),
                wrapped: &w,
                target: pool_kek(&dst, &nrk),
                target_ctx: wrap_ctx_for(&dst, dst.version().get()),
            })
            .map(|_| ())
        };
        let other_key = at(key(a, 2), 2);
        assert_eq!(
            rewrap(&mut s, v1, 1, other_key),
            Err(CustodyError::ContextMismatch),
            "another key"
        );
        assert_eq!(
            rewrap(&mut s, v1, 1, v1),
            Err(CustodyError::ContextMismatch),
            "the same version"
        );
        assert_eq!(
            rewrap(&mut s, v2, 2, v1),
            Err(CustodyError::ContextMismatch),
            "backwards"
        );
        assert_eq!(
            rewrap(&mut s, key(b, 1), 1, v2),
            Err(CustodyError::NamespaceMismatch),
            "a source of another namespace"
        );
        assert_eq!(
            rewrap(&mut s, v1, 2, v2),
            Err(CustodyError::ContextMismatch),
            "a source context of another version"
        );
        // ALLOW
        let r = s.execute(ProviderOperation::RewrapPoolDek {
            source: pool_kek(&v1, &nrk),
            source_ctx: wrap_ctx_for(&v1, 1),
            wrapped: &w,
            target: pool_kek(&v2, &nrk),
            target_ctx: wrap_ctx_for(&v2, 2),
        });
        assert!(matches!(r, Ok(ProviderResult::PoolRewrapped { kek, .. }) if kek == v2));
    }

    #[test]
    fn errors_map_to_registered_key_status() {
        assert_eq!(
            CustodyError::NamespaceMismatch.key_status(),
            KeyStatus::NamespaceMismatch
        );
        assert_eq!(
            CustodyError::SecretMemory(ArenaError::LockFailed).key_status(),
            KeyStatus::KeyUnavailable
        );
        assert_eq!(
            CustodyError::UnwrapFailed.key_status(),
            KeyStatus::EnvelopeInvalid
        );
        assert!(!CustodyError::Crypto.to_string().is_empty());
    }
}
