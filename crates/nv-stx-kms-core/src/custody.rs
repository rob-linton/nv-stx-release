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
//!   `Unwrap`); the wrap contexts are typed (`KekWrapContext` `NXK1` 0x0301, NRK → KEK; `WorkingKeyWrapContext`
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
    HierarchyError, Id16, KEY_LEN, KekWrapContext, WorkingKeyWrapContext, kwp_ctx_v1_unwrap,
    kwp_ctx_v1_wrap,
};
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
#[derive(Debug)]
#[non_exhaustive]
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
}

impl ProviderOperation<'_> {
    /// The `KeyRef` the operation acts on.
    pub const fn key(&self) -> &KeyRef {
        match self {
            ProviderOperation::GenerateKek { key }
            | ProviderOperation::GenerateKekUnderRoot { key, .. } => key,
            ProviderOperation::Wrap { wrapping, .. }
            | ProviderOperation::Unwrap { wrapping, .. } => wrapping,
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
}

impl ProviderResult {
    /// The `KeyRef` the result was produced for.
    pub const fn key(&self) -> &KeyRef {
        match self {
            ProviderResult::KekGenerated { key } | ProviderResult::KekWrapped { key, .. } => key,
            ProviderResult::Wrapped { wrapping, .. }
            | ProviderResult::Unwrapped { wrapping, .. } => wrapping,
        }
    }

    const fn answers(&self, op: OpKind) -> bool {
        matches!(
            (self, op),
            (ProviderResult::KekGenerated { .. }, OpKind::GenerateKek)
                | (
                    ProviderResult::KekWrapped { .. },
                    OpKind::GenerateKekUnderRoot
                )
                | (ProviderResult::Wrapped { .. }, OpKind::Wrap)
                | (ProviderResult::Unwrapped { .. }, OpKind::Unwrap)
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpKind {
    GenerateKek,
    GenerateKekUnderRoot,
    Wrap,
    Unwrap,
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
                ProviderOperation::Unwrap { .. } => {
                    let mut secret = self.arena.alloc()?;
                    secret.fill(|b| b.fill(0x5a)).ok_or(CustodyError::Crypto)?;
                    ProviderResult::Unwrapped {
                        wrapping: self.answer,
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
