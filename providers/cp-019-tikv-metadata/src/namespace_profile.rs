//! KMS slice 2e (ii-a1, ii-a2): a namespace's next NamespaceSecurityProfile `0xC0` version, written for a
//! `metadata.namespace_security_profile.update` dispatch that CP-023 forwarded over the supervisor channel (SEAM-17
//! §3.2.1; nv-stx5's SEAM-03 ruling of 13 November 2026), with its idempotency record and T1 audit row in the same
//! transaction (ii-a2; XO ruling of 13 November 2026, SEAM-17 §3.6 "Storage": cluster authority writes the idempotency
//! record "in the same transaction as the mutation and its audit/outbox"; nv-stx3's SEAM-18 ruling: T1).
//!
//! - **Scope.** Only a `NamespaceProfileAdmin` scope, built from a kernel-minted `NamespaceProfileGrant`, self-marked
//!   with the dispatch's CommitId and naming the dispatch's principal as its actor
//!   (`MetadataScope::for_namespace_profile`). The store's gate admits under it only this namespace's `0xC0` rows, the
//!   actor's Idempotency `0x0B` rows and outbox partition 0, plus the owner check's two exact administrative rows
//!   (`nv_stx_metadata::scope_gate`).
//! - **Owner check, first** (SEAM-14 §3.11.1 rule 3, OD-AUZ-30, INV-AUZ-62: owner-only with no provider; nv-stx7's
//!   interim authority and nv-stx5's rulings B and C of 14 November 2026). In the same transaction, before anything
//!   else is read: the scope's tenant's TenantRecord `0x01` and the actor's Principal `0x04` under that tenant, both
//!   with locking reads (a concurrent root transfer, suspension or generation move conflicts with this commit). The
//!   update proceeds only if the tenant is Active, its `root_principal` is the actor, and the actor's row is Active at
//!   the `principal_state_generation` its cluster session was verified at. A missing row, any other state, a row that
//!   does not decode, another root or a moved generation are all the same `AUZ_DENIED`, never a 5xx or an MD code
//!   that tells them apart. A store failure stays the store's (retryable). A `principal_state_generation` of 0 is
//!   refused before the transaction opens.
//! - **One transaction.** Then the actor's `0x0B` record for the key fingerprint is read: present with the same
//!   binding digest, the stored outcome is answered and nothing is written (a replay); present with another digest,
//!   `ERR_IDEMPOTENCY_KEY_REUSED` and nothing is written. Absent, the highest stored version is read (absent: version
//!   0, a namespace created before slice 2e), compared with the caller's `If-Match`, and `If-Match + 1` is inserted if
//!   absent; then the caller's `audit.required` event is emitted (§3.12, partition 0) and the `0x0B` record of the
//!   outcome is inserted if absent, naming that event's position. All of it commits together or not at all: a stale
//!   `If-Match`, a refused audit event or any write error leaves nothing (no version, no audit row, no record). Two
//!   writers that both read version `v` both try to insert `v + 1`: one commits, the other conflicts (`MD_CONFLICT`).
//!   A version is never overwritten or deleted (§3.6 L688).
//! - **Metadata-value protection** (S4.15 MV-b; owner rulings of nv-stx, SEAM-02, and nv-stx5, SEAM-03, 16 November
//!   2026). Every version written carries it explicitly (1 none, 2 sealed). It is fixed by the namespace's first
//!   profile: a write that changes it is refused (`DM_IMMUTABLE`), and sealing under the confidential trust class is
//!   refused (`DM_PROFILE_UNSUPPORTED`, SEAM-03 §3.22 row 6), both before anything is written ([`next_protection`]).
//!   [`namespace_value_protection`] reads a namespace's selection once.
//! - **Fail closed.** The new body passes the record's own checks (`Body::check`, and the encryption default's
//!   decode) before anything is written; a stored row that does not decode, is stamped for another namespace or names
//!   another version or key than its own fails the read, never reads as absent.
//! - **Compression default** (S4.8 task 3; owner rulings R1-R3 of nv-stx, SEAM-02/SEAM-03, and nv-stx6, SEAM-16, 19
//!   November 2026). An update that names one writes it explicitly (NamespaceDefaults field 2); one that names none
//!   keeps the stored profile's (SEAM-17 INV-MGT-20). A named selection is admitted only if it is the one release the
//!   host links statically ([`admit_compression`]: `EXT_PROVIDER_MISSING` for any other provider, `ERR_UNSUPPORTED`
//!   for another codec of it), and a version selecting both compression and encryption is refused `ERR_UNSUPPORTED`;
//!   both before anything is written.
//! - **Dedup default** (S4.9 slice 1; owner ruling of nv-stx, SEAM-02/SEAM-03, 22 November 2026). The same rules for
//!   NamespaceDefaults field 3: named, written explicitly; not named, the stored one kept (SEAM-17 INV-MGT-20); a
//!   named selection admitted only as the built-in CP-009 with fixed-size v1 ([`admit_dedup`]); a version selecting
//!   dedup together with compression or encryption refused `ERR_UNSUPPORTED` (slice 1). S4.8 R1-R3 old-writer rule: a
//!   binary that does not know field 3 cannot turn dedup on, and a bucket keeps the selection it was created with.
//! - **Encryption default** (S4.10b; the owners' M2 met by S4.10a's `0xC1` row). A selected encryption default is
//!   admitted only if it is the release of CP-011 the host links statically, with AES-256-GCM v1 and no settings
//!   ([`admit_encryption`]: `EXT_PROVIDER_MISSING` for any other provider, `ERR_UNSUPPORTED` for another suite or
//!   settings), before anything is written. Registering its security domain with the KMS is not done here.
//! - **Registration binding** (S4.10b2-2; design §3). A selected default is bound to its security domain's
//!   SecurityDomainRegistration `0xC3` ([`bind_registration`]), read by exact key in the update's own transaction: no
//!   row is `ERR_FAILED_PREREQUISITE`; a body key authority or suite other than the row's is `MGT_FIELD_INVALID`
//!   naming the field; an absent key authority is filled from the row. The stored `0xC0` body always carries the
//!   registration's key authority, so its decoder stays strict.

use nv_stx_errors::{ErrorCode, NvStxError, auz, err, ext, md, mgt};
use nv_stx_metadata::authority::{
    GuardedTxn, IdempotencyRecordKey, MdError, MetadataAuthority, MetadataScope,
    NamespaceSecurityProfileKey, OutboxEventDraft, OutboxPosition, PrincipalKey, ScopePurpose,
    SecurityDomainRegistrationKey, TenantRecordKey, TxnOptions,
};
use nv_stx_metadata::records::cluster_session::{PRINCIPAL_ACTIVE, PrincipalRecord};
use nv_stx_metadata::records::idempotency::{IdempotencyRecord, idem_key_of};
use nv_stx_metadata::records::namespace_security_profile::{
    DefaultsUpdate, NamespaceSecurityProfile, RequestedEncryption,
};
use nv_stx_metadata::records::security_domain_registration::SecurityDomainRegistration;
use nv_stx_metadata::records::tenant_record::{TENANT_ACTIVE, TenantRecord};
use nv_stx_types::error::DomainError;
use nv_stx_types::id::PrincipalId;
use nv_stx_types::profile::{
    BUILTIN_CP009_CHUNKING, BUILTIN_CP009_PROVIDER, BUILTIN_CP010_CODEC, BUILTIN_CP010_PROVIDER,
    BUILTIN_CP011_PROVIDER, BUILTIN_CP011_SETTINGS_DIGEST, CodecSelection, DedupSelection,
    EncryptionDefault, MetadataValueProtection, Selection, TrustClass,
};
use nv_stx_types::repr::ENCRYPTION_AES_256_GCM;

/// (S4.8 task 3) Whether a namespace may name `selection` as its compression default: `none` always; a selected codec
/// only if it is the release of CP-010 the host links statically, writing the codec it writes.
///
/// [DESIGN] interim (owner ruling R2, 19 November 2026): the namespace's admission set (0xC0 field 11, `providers`) is
/// not written yet, so the admission check against it is deferred; until it exists the allowlist is this one built-in
/// reference, which no package can claim (SEAM-16, nv-stx6's R1: reserved to the host's static table).
/// Storage also refuses it in a build that does not link CP-010 (`scc_metadata`), and its write path checks the
/// bucket's selection against the same constants again before compressing a record.
///
/// # Errors
/// `EXT_PROVIDER_MISSING` for any other provider release; `ERR_UNSUPPORTED` for the built-in release with another
/// codec.
pub fn admit_compression(selection: &Selection<CodecSelection>) -> Result<(), MdError> {
    let Selection::Selected(c) = selection else {
        return Ok(());
    };
    // SEAM-02 INV-DM-16: a selected provider that is not installed is refused, never written as if it were
    if c.provider() != &BUILTIN_CP010_PROVIDER {
        tracing::info!(
            "namespace profile write refused: the compression provider is not installed"
        );
        return Err(NvStxError::builder(ext::EXT_PROVIDER_MISSING).build());
    }
    if c.codec() != BUILTIN_CP010_CODEC {
        tracing::info!(
            codec = c.codec().code,
            version = c.codec().version,
            "namespace profile write refused: the built-in compression provider does not write this codec"
        );
        return Err(NvStxError::builder(err::ERR_UNSUPPORTED).build());
    }
    Ok(())
}

/// (S4.9 slice 1) Whether a namespace may name `selection` as its dedup default: `none` always; a selected pipeline
/// only if it is the release of CP-009 the host links statically, applying the chunking it applies (fixed-size v1).
///
/// [DESIGN] interim, as [`admit_compression`]: until the admission set (0xC0 field 11) is written the allowlist is
/// this one built-in reference. Storage also refuses it in a build that does not link CP-009 (`scc_metadata`), and its
/// write path checks the bucket's selection against the same constants again before fingerprinting a record.
///
/// # Errors
/// `EXT_PROVIDER_MISSING` for any other provider release; `ERR_UNSUPPORTED` for the built-in release with another
/// chunking.
pub fn admit_dedup(selection: &Selection<DedupSelection>) -> Result<(), MdError> {
    let Selection::Selected(d) = selection else {
        return Ok(());
    };
    // SEAM-02 INV-DM-16: a selected provider that is not installed is refused, never written as if it were
    if d.provider() != &BUILTIN_CP009_PROVIDER {
        tracing::info!("namespace profile write refused: the dedup provider is not installed");
        return Err(NvStxError::builder(ext::EXT_PROVIDER_MISSING).build());
    }
    if d.chunking() != BUILTIN_CP009_CHUNKING {
        tracing::info!(
            chunking = d.chunking().code,
            version = d.chunking().version,
            "namespace profile write refused: the built-in dedup provider does not apply this chunking"
        );
        return Err(NvStxError::builder(err::ERR_UNSUPPORTED).build());
    }
    Ok(())
}

/// (S4.10b) Whether a namespace may name `default` as its encryption default: `none` always; a selected profile only if
/// its provider is the release of CP-011 the host links statically, with the suite it seals (AES-256-GCM v1) and its
/// settings (none: empty, with their digest). The interim of [`admit_compression`], for the same reason: no admission
/// set (0xC0 field 11) is written yet. Storage also refuses it in a build that does not link CP-011 (`scc_metadata`).
///
/// # Errors
/// `EXT_PROVIDER_MISSING` for any other provider release; `ERR_UNSUPPORTED` for the built-in release with another suite
/// or with settings.
pub fn admit_encryption(default: &EncryptionDefault) -> Result<(), MdError> {
    let EncryptionDefault::Selected(p) = default else {
        return Ok(());
    };
    admit_selected(&p.provider, p.suite, &p.settings, &p.settings_digest)
}

/// (S4.10b2-2) [`admit_encryption`] for a forwarded selected default, whose key authority may still be unbound: the
/// same rules over the same fields.
///
/// # Errors
/// As [`admit_encryption`].
pub fn admit_requested(r: &RequestedEncryption) -> Result<(), MdError> {
    admit_selected(&r.provider, r.suite, &r.settings, &r.settings_digest)
}

fn admit_selected(
    provider: &nv_stx_types::ProviderRef,
    suite: nv_stx_types::PayloadSuite,
    settings: &nv_stx_types::profile::CanonicalSettings,
    settings_digest: &[u8; 32],
) -> Result<(), MdError> {
    // SEAM-02 INV-DM-16: a selected provider that is not installed is refused, never written as if it were
    if *provider != BUILTIN_CP011_PROVIDER {
        tracing::info!("namespace profile write refused: the encryption provider is not installed");
        return Err(NvStxError::builder(ext::EXT_PROVIDER_MISSING).build());
    }
    let suite = suite.tag();
    if suite.code != ENCRYPTION_AES_256_GCM
        || suite.version != 1
        || !settings.as_bytes().is_empty()
        || *settings_digest != BUILTIN_CP011_SETTINGS_DIGEST
    {
        tracing::info!(
            code = suite.code,
            version = suite.version,
            "namespace profile write refused: the built-in encryption provider does not take this suite or settings"
        );
        return Err(NvStxError::builder(err::ERR_UNSUPPORTED).build());
    }
    Ok(())
}

/// (S4.10b2-2) The `params.field` of a binding refusal: the body field that differs from the namespace's
/// SecurityDomainRegistration `0xC3`.
pub const FIELD_KEY_AUTHORITY: &str = "encryption_default.key_authority";
/// (S4.10b2-2) The `params.field` of a suite that differs from the registration's.
pub const FIELD_SUITE: &str = "encryption_default.suite";

/// (S4.10b2-2; nv-stx3's SEAM-17 ruling Q5 (a)) The field a `MGT_FIELD_INVALID` binding refusal names, carried as the
/// error's in-process source ([`field_of`]) so the dispatch answer can name it in `params.field`; never a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldInvalid(pub &'static str);

impl core::fmt::Display for FieldInvalid {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "the field {} differs from the registration", self.0)
    }
}

impl std::error::Error for FieldInvalid {}

/// (S4.10b2-2) The field `e` names, when it is a binding refusal ([`FieldInvalid`]).
#[must_use]
pub fn field_of(e: &MdError) -> Option<&'static str> {
    std::error::Error::source(e)
        .and_then(|s| s.downcast_ref::<FieldInvalid>())
        .map(|f| f.0)
}

fn field_invalid(field: &'static str) -> MdError {
    NvStxError::builder(mgt::MGT_FIELD_INVALID)
        .source(FieldInvalid(field))
        .build()
}

/// (S4.10b2-2; design §3, nv-stx3's SEAM-17 rulings Q5 (a) and (c)) Binds a selected encryption default to the
/// namespace's SecurityDomainRegistration `0xC3` of its security domain, read in the update's own transaction by exact
/// key: the stored default always carries the registration's key authority, never a caller-chosen one. A `none` default
/// reads nothing and is returned as it is. The admission ([`admit_requested`]) runs first, so an uninstalled provider
/// is `EXT_PROVIDER_MISSING` whatever is registered.
///
/// # Errors
/// [`admit_requested`]'s; `ERR_FAILED_PREREQUISITE` when the security domain has no registration; `MGT_FIELD_INVALID`
/// ([`FIELD_SUITE`]) for a suite other than the registration's and ([`FIELD_KEY_AUTHORITY`]) for a body key authority
/// other than the registration's; `MD_VALUE_MALFORMED` for a body or a stored row its codec refuses; the store's. The
/// caller writes nothing on any of them.
pub async fn bind_registration<T: GuardedTxn>(
    txn: &mut T,
    defaults: DefaultsUpdate,
) -> Result<DefaultsUpdate, MdError> {
    let Some(asked) = defaults.encryption.requested().map_err(MdError::from)? else {
        return Ok(defaults);
    };
    admit_requested(&asked)?;
    // SEAM-03 INV-MD-02: the scope's own namespace's row by exact key (the gate pins both); a get, never a range read
    let Some(row) = txn
        .get::<SecurityDomainRegistration>(&SecurityDomainRegistrationKey {
            security_domain: asked.security_domain,
        })
        .await?
    else {
        tracing::info!(
            "namespace profile write refused: the selected security domain has no registration"
        );
        return Err(NvStxError::builder(err::ERR_FAILED_PREREQUISITE).build());
    };
    let registered = row.record;
    let authority = registered.key_authority_ref().map_err(MdError::from)?;
    // SEAM-15 INV-KEY-03: the domain's keys are the registered suite's; a default naming another is refused, never
    // stored beside a registration it does not match
    if registered.suite().map_err(MdError::from)? != asked.suite.tag() {
        tracing::info!("namespace profile write refused: the suite is not the registration's");
        return Err(field_invalid(FIELD_SUITE));
    }
    // SEAM-15 INV-KEY-10: a caller-named key authority is checked against the registration (storage's own KMS
    // client's) before use; the stored one is always the registration's
    if asked
        .key_authority
        .as_ref()
        .is_some_and(|k| *k != authority)
    {
        tracing::info!(
            "namespace profile write refused: the key authority is not the registration's"
        );
        return Err(field_invalid(FIELD_KEY_AUTHORITY));
    }
    Ok(DefaultsUpdate {
        encryption: defaults.encryption.with_key_authority(&authority),
        compression: defaults.compression,
        dedup: defaults.dedup,
    })
}

use crate::bucket_admin::BucketAdminTxn;

/// The route's idempotency binding as the agent filled it (SEAM-17 §3.2.1 fields 4 and 9): never the key itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileIdempotency {
    /// The dispatch's principal; equal to the scope's profile actor.
    pub actor: PrincipalId,
    /// The SEAM-20 8-byte key fingerprint.
    pub key_fingerprint: [u8; 8],
    /// The SEAM-20 binding digest a replay compares.
    pub binding_digest: [u8; 32],
    /// The committed operation, recorded with the outcome.
    pub operation: String,
    /// When the writer commits it (advisory), Unix ms, > 0.
    pub committed_unix_ms: i64,
    /// (KMS 2e (ii-a2), dispatch field 14) The actor's Principal `0x04` `state_generation` its cluster session was
    /// verified at; the owner check requires the row to be at exactly this generation. 0 is refused.
    pub principal_state_generation: u64,
}

/// The committed outcome: the version, and where its T1 audit row sits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProfileUpdated {
    /// The version written (or, for a replay, the one the first request wrote).
    pub version: u64,
    /// The audit row's outbox position.
    pub audit: OutboxPosition,
    /// The audit event's SEAM-18 event ID (16 bytes).
    pub audit_event_id: [u8; 16],
    /// `true`: a replay of a committed request under the same key and digest; nothing was written now.
    pub replayed: bool,
}

/// (S4.15 MV-b) What a profile write asks of the namespace's metadata-value protection (owner rulings of nv-stx,
/// SEAM-02, and nv-stx5, SEAM-03, 16 November 2026: fixed at creation, never sealed for the confidential class).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtectionRequest {
    /// Keep the stored profile's protection: the update route, which forwards no selection. A namespace with no stored
    /// profile gets explicit none.
    Keep,
    /// Select `protection` for a namespace of `trust_class`: for a namespace that has a stored profile it must equal
    /// that profile's protection (immutable); the class must admit it.
    Select {
        /// The selection.
        protection: MetadataValueProtection,
        /// The namespace's trust class (SEAM-02 §3.9, immutable).
        trust_class: TrustClass,
    },
}

/// The protection the next profile version of a namespace writes, explicitly, given its stored profile `current`
/// (`None`: no profile row) and the caller's request.
///
/// # Errors
/// - `DM_IMMUTABLE`: a selection that differs from the stored profile's protection.
/// - `DM_PROFILE_UNSUPPORTED`: sealing selected for the confidential-namespace class (SEAM-03 §3.22 row 6).
/// - `MD_VALUE_MALFORMED`: the stored profile's protection code is not 1 or 2.
pub fn next_protection(
    current: Option<&NamespaceSecurityProfile>,
    request: ProtectionRequest,
) -> Result<MetadataValueProtection, MdError> {
    let stored = current
        .map(NamespaceSecurityProfile::value_protection_selection)
        .transpose()
        .map_err(MdError::from)?;
    match (stored, request) {
        (Some(s), ProtectionRequest::Keep) => Ok(s),
        // per SEAM-02 explicit-none rule (owner ruling 16 Nov): no profile row only on namespaces created before KMS slice 2e, whose values are all plaintext; SEAM-05 INV-IO-08
        (None, ProtectionRequest::Keep) => Ok(MetadataValueProtection::None),
        (
            stored,
            ProtectionRequest::Select {
                protection,
                trust_class,
            },
        ) => {
            // SEAM-02 INV-DM-12: (S4.15 MV-b) fixed at the namespace's first profile; changing it would need every
            // value sealed or opened again, which SEAM-03 §3.22 does not provide
            if stored.is_some_and(|s| s != protection) {
                tracing::info!(
                    "namespace profile write refused: it changes the metadata-value protection"
                );
                return Err(NvStxError::from(DomainError::ProfileDowngradeForbidden));
            }
            // SEAM-02 INV-DM-11: value-only sealing is refused for the confidential class (SEAM-03 §3.22 row 6)
            protection.admitted_for(trust_class).map_err(|e| {
                tracing::info!(
                    "namespace profile write refused: value-only sealing under the confidential class"
                );
                NvStxError::from(e)
            })?;
            Ok(protection)
        }
    }
}

/// (S4.15 MV-b) The metadata-value protection of the transaction's namespace, from one read of its current profile
/// (the namespace's selection for writes; immutable, so a caller may cache it per namespace). Reads of a value decide
/// from that value's own header byte, never from this.
///
/// # Errors
/// `MD_VALUE_MALFORMED` / `MD_OWNERSHIP_MISMATCH` for a stored row that fails its read (never none in place of a bad
/// row); the gate's refusal for a scope that may not read `0xC0`; the store's failure class.
pub async fn namespace_value_protection<T: BucketAdminTxn>(
    txn: &mut T,
) -> Result<MetadataValueProtection, MdError> {
    let current = txn.current_namespace_profile().await?;
    next_protection(current.as_ref(), ProtectionRequest::Keep)
}

/// The caller's T1 audit event of one version change `(from, to)`: the `audit.required` outbox draft (partition 0)
/// carrying the encoded SEAM-18 event, and that event's 16-byte event ID. A refusal (the codec refusing the event) is
/// returned as is, and nothing commits.
pub trait ProfileAudit:
    FnOnce(u64, u64) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send
{
}
impl<F: FnOnce(u64, u64) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send> ProfileAudit
    for F
{
}

/// Appends `defaults` (an encryption default, or an encryption and a compression default) as the namespace's next
/// profile version when the highest stored one is `if_match`, with its T1 audit row and `idem`'s idempotency record, or
/// answers the stored outcome of an earlier commit under the same key and digest (module docs).
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: the scope is not a self-marked `NamespaceProfileAdmin` scope whose actor is `idem.actor`,
///   before anything is read.
/// - `ERR_MALFORMED_MESSAGE`: `principal_state_generation` is 0, before anything is read.
/// - `AUZ_DENIED`: the owner check failed (module docs); nothing is written.
/// - `ERR_IDEMPOTENCY_KEY_REUSED`: the key fingerprint's record holds another binding digest; nothing is written.
/// - `ERR_REVISION_CONFLICT`: the highest stored version is not `if_match`; nothing is written.
/// - `MD_VALUE_MALFORMED`: `defaults` fails the record's checks, or a stored row fails its read; nothing is written.
/// - (S4.8 task 3, [`admit_compression`]) `EXT_PROVIDER_MISSING` / `ERR_UNSUPPORTED` for a compression selection the
///   host does not link; `ERR_UNSUPPORTED` for a version selecting compression and encryption; nothing is written.
/// - (S4.9 slice 1, [`admit_dedup`]) the same for a dedup selection; `ERR_UNSUPPORTED` for a version selecting dedup
///   with compression or encryption; nothing is written.
/// - (S4.10b, [`admit_encryption`]) `EXT_PROVIDER_MISSING` / `ERR_UNSUPPORTED` for an encryption selection the host does
///   not link; nothing is written.
/// - (S4.10b2-2, [`bind_registration`]) `ERR_FAILED_PREREQUISITE` for a selected default whose security domain has no
///   SecurityDomainRegistration `0xC3`; `MGT_FIELD_INVALID` (its [`field_of`]) for a key authority or suite other than
///   the registration's; nothing is written. An absent key authority is filled from the registration.
/// - (S4.15 MV-b, [`next_protection`]) `DM_IMMUTABLE` for a `protection` selection that changes the stored one;
///   `DM_PROFILE_UNSUPPORTED` for sealing under the confidential class; nothing is written.
/// - the audit closure's refusal; `emit`'s (`MD_KEY_MALFORMED` for a partition outside the scope's); nothing written.
/// - `MD_CONFLICT` (a concurrent append of the same version or record), `MD_AMBIGUOUS_COMMIT` with the scope's
///   CommitId, or the store's failure class.
///
/// The version written carries its metadata-value protection explicitly (S4.15 MV-b): the stored profile's for
/// [`ProtectionRequest::Keep`], which is what the forwarded update passes.
pub async fn update_namespace_profile<A, F>(
    authority: &A,
    scope: &MetadataScope,
    if_match: u64,
    defaults: impl Into<DefaultsUpdate>,
    protection: ProtectionRequest,
    idem: &ProfileIdempotency,
    audit: F,
) -> Result<ProfileUpdated, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
    F: ProfileAudit,
{
    // SEAM-03 INV-MD-02: only the grant's scope, with its own reconcile identity and the dispatch's actor, appends a
    // profile version or writes that actor's idempotency record
    if scope.purpose() != ScopePurpose::NamespaceProfileAdmin
        || scope.self_marked_commit().is_none()
        || scope.profile_actor() != Some(&idem.actor)
    {
        return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
    }
    // SEAM-14 INV-AUZ-62: (nv-stx's ruling D) the owner check needs the generation the session was verified at; 0 names
    // none, so the route fails closed before any read
    if idem.principal_state_generation == 0 {
        return Err(NvStxError::builder(err::ERR_MALFORMED_MESSAGE).build());
    }
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let next = NextProfile {
        if_match,
        defaults: defaults.into(),
        protection,
    };
    match stage(&mut txn, scope, next, idem, audit).await {
        // the commit is self-marked (the scope's CommitId): no marker row
        Ok(u) if !u.replayed => txn.commit(None).await.map(|_| u),
        // a replay wrote nothing: the transaction is let go
        Ok(u) => {
            let _ = txn.rollback().await;
            Ok(u)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

fn malformed(why: &'static str) -> MdError {
    MdError::from(nv_stx_metadata::error::MdCodecError::ValueMalformed(why))
}

/// The one refusal of the owner check, whatever failed (module docs "Owner check").
fn denied() -> MdError {
    NvStxError::builder(auz::AUZ_DENIED).build()
}

/// Whether a read failed on the record itself (it does not decode, is stamped for another owner, needs a capability or
/// schema this reader lacks, or sits under a key it does not name), as opposed to the store: such a fault is answered
/// as the owner check's denial, never as a code that tells it apart (nv-stx7's ruling C).
pub(crate) fn record_fault(e: &MdError) -> bool {
    const FAULTS: [ErrorCode; 5] = [
        md::MD_VALUE_MALFORMED,
        md::MD_OWNERSHIP_MISMATCH,
        md::MD_UNKNOWN_REQUIRED_CAPABILITY,
        md::MD_SCHEMA_TOO_NEW,
        md::MD_KEY_MALFORMED,
    ];
    FAULTS.contains(&e.code())
}

/// The owner check (module docs "Owner check"): the scope's tenant's TenantRecord `0x01` and the actor's Principal
/// `0x04` under it, read with locks in this transaction, before anything else.
///
/// (S4.18 B4) The backup-policy create makes the same check ([`crate::backup_policy`]).
///
/// # Errors
/// `AUZ_DENIED` for every way the check fails; a store failure as the store's own error.
pub(crate) async fn owner_check<T: BucketAdminTxn>(
    txn: &mut T,
    scope: &MetadataScope,
    idem: &ProfileIdempotency,
) -> Result<(), MdError> {
    owner_check_for(
        txn,
        scope,
        idem,
        nv_stx_auth::catalogue::ACTION_NAMESPACE_SECURITY_PROFILE_UPDATE,
    )
    .await
}

/// [`owner_check`] for the route whose catalogue action is `action`: the tenant's Active root, or an Active member at
/// its session's generation granted `action` by a role binding of the scope's namespace, read locked in `txn`. The
/// tenant's Active root passes it for every action.
///
/// (S3.9 slice 5b review HIGH, nv-stx7's SEAM-14 ruling of 19 November 2026) The job request decides
/// `mgmt:namespaces.jobs.create` here ([`crate::jobs_admin`]); (S4.3) the key-rewrap step decides its own action.
///
/// # Errors
/// `AUZ_DENIED` for every way the check fails; a store failure as the store's own error.
pub(crate) async fn owner_check_for<T: GuardedTxn>(
    txn: &mut T,
    scope: &MetadataScope,
    idem: &ProfileIdempotency,
    action: &str,
) -> Result<(), MdError> {
    // SEAM-03 INV-MD-02: the tenant comes from the verified scope, never the request (nv-stx5's ruling B)
    let tenant = scope
        .tenant_id()
        .ok_or_else(|| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
    let fault = |e: MdError| if record_fault(&e) { denied() } else { e };
    // SEAM-14 INV-AUZ-62: locked reads, so a concurrent root transfer, suspension or generation move conflicts with
    // this commit instead of racing it (nv-stx5's ruling C; 0x04 locked too, the same write-skew reason)
    let t = txn
        .get_for_update::<TenantRecord>(&TenantRecordKey { tenant })
        .await
        .map_err(fault)?;
    let p = txn
        .get_for_update::<PrincipalRecord>(&PrincipalKey {
            home: Some(tenant),
            principal: idem.actor,
        })
        .await
        .map_err(fault)?;
    let actor = idem.actor.as_bytes().as_slice();
    // SEAM-14 INV-AUZ-62 OD-AUZ-30: owner-only with no provider: the Active tenant's root, Active at the generation its
    // session was verified at, homed in that tenant; nothing else grants
    let owner = matches!((&t, &p), (Some(t), Some(p))
        if t.record.state == TENANT_ACTIVE
            && t.record.root_principal.as_slice() == actor
            && p.record.state == PRINCIPAL_ACTIVE
            && p.record.state_generation == idem.principal_state_generation
            && p.record.principal_id.as_slice() == actor
            && p.record.home_tenant_id.as_slice() == tenant.as_bytes().as_slice());
    if owner {
        return Ok(());
    }
    // (S4.7) a member who is not the root: Active in this tenant at its session's generation, in an Active tenant,
    // granted the update by a role binding of this namespace (namespace.key-admin, §3.9 row 13)
    let member = matches!((&t, &p), (Some(t), Some(p))
        if t.record.state == TENANT_ACTIVE
            && p.record.state == PRINCIPAL_ACTIVE
            && p.record.state_generation == idem.principal_state_generation
            && p.record.principal_id.as_slice() == actor
            && p.record.home_tenant_id.as_slice() == tenant.as_bytes().as_slice());
    if member
        && role_grants(txn, scope, tenant, idem.actor, action)
            .await
            .map_err(fault)?
    {
        return Ok(());
    }
    tracing::info!(
        action,
        "namespace admin refused: the caller is neither this tenant's active root nor granted the action"
    );
    Err(denied())
}

/// The owner-only check of `actor` at the session's `principal_state_generation` (the tenant's active root; no role
/// binding grants), for a caller with no idempotency binding (WP-D3-19 task 2: the `/limits` reads, XO ruling of
/// 14 November 2026). It does not take [`owner_check`]'s role-binding path, which is the profile update's alone.
///
/// # Errors
/// `AUZ_DENIED` for every way the check fails; a store failure as the store's own error.
pub(crate) async fn owner_check_as<T: BucketAdminTxn>(
    txn: &mut T,
    scope: &MetadataScope,
    actor_id: PrincipalId,
    principal_state_generation: u64,
) -> Result<(), MdError> {
    // SEAM-03 INV-MD-02: the tenant comes from the verified scope, never the request (nv-stx5's ruling B)
    let tenant = scope
        .tenant_id()
        .ok_or_else(|| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
    let fault = |e: MdError| if record_fault(&e) { denied() } else { e };
    // SEAM-14 INV-AUZ-62: locked reads, so a concurrent root transfer, suspension or generation move conflicts with
    // this commit instead of racing it (nv-stx5's ruling C; 0x04 locked too, the same write-skew reason)
    let t = txn
        .get_for_update::<TenantRecord>(&TenantRecordKey { tenant })
        .await
        .map_err(fault)?;
    let p = txn
        .get_for_update::<PrincipalRecord>(&PrincipalKey {
            home: Some(tenant),
            principal: actor_id,
        })
        .await
        .map_err(fault)?;
    let actor = actor_id.as_bytes().as_slice();
    // SEAM-14 INV-AUZ-62 OD-AUZ-30: owner-only with no provider: the Active tenant's root, Active at the generation its
    // session was verified at, homed in that tenant; nothing else grants
    let owner = matches!((&t, &p), (Some(t), Some(p))
        if t.record.state == TENANT_ACTIVE
            && t.record.root_principal.as_slice() == actor
            && p.record.state == PRINCIPAL_ACTIVE
            && p.record.state_generation == principal_state_generation
            && p.record.principal_id.as_slice() == actor
            && p.record.home_tenant_id.as_slice() == tenant.as_bytes().as_slice());
    if owner {
        Ok(())
    } else {
        tracing::info!(
            purpose = ?scope.purpose(),
            "owner check refused: the caller is not this tenant's active root"
        );
        Err(denied())
    }
}

/// The most of a namespace's `0x43` rows the grant check reads: a family at or over it grants nothing (refused, never
/// truncated).
const BINDINGS_SCANNED_MAX: u32 = nv_stx_metadata::authority::MAX_SCAN_READ;
/// The most of the caller's own `Active` bindings the grant check locks: over it, nothing is granted.
const OWN_BINDINGS_MAX: usize = 32;

/// Whether a role binding of `scope`'s namespace grants `actor` the SEAM-14 `action` (the profile update's, (S4.3) the
/// key-rewrap step's, or (S4.19 T3) the bucket ownership transfer's), by SEAM-14's
/// [`effective_permission`](nv_stx_auth::rbac::effective_permission). Reads this namespace's `0x43` rows in the
/// write's own transaction and re-reads the caller's own `Active` ones locked, so a concurrent revoke conflicts with
/// this commit instead of racing it. No trusted time reaches this check, so a time-bound binding grants nothing.
pub(crate) async fn role_grants<T: GuardedTxn>(
    txn: &mut T,
    scope: &MetadataScope,
    tenant: nv_stx_types::id::TenantId,
    actor: PrincipalId,
    action: &str,
) -> Result<bool, MdError> {
    use nv_stx_auth::rbac::{AuthzTarget, Permission, PrincipalView, effective_permission};
    use nv_stx_metadata::authority::ScopedRange;
    use nv_stx_metadata::records::role_binding::{
        BindingBody as _, NamespaceRoleBinding, RoleBindingState, binding_subject::Subject,
    };
    let Some(namespace) = scope.namespace_id() else {
        return Ok(false);
    };
    let own = |b: &NamespaceRoleBinding| {
        b.binding_state() == Some(RoleBindingState::Active)
            && matches!(b.subject(), Some(Subject::PrincipalId(p)) if p.as_slice() == actor.as_bytes().as_slice())
    };
    let rows = txn
        .scan(
            &ScopedRange::<NamespaceRoleBinding>::family(),
            BINDINGS_SCANNED_MAX,
        )
        .await?;
    if u32::try_from(rows.len()).unwrap_or(u32::MAX) >= BINDINGS_SCANNED_MAX {
        tracing::warn!(
            limit = BINDINGS_SCANNED_MAX,
            "namespace profile update: the namespace's role bindings reach the scan bound; none grants"
        );
        return Ok(false);
    }
    let keys: Vec<_> = rows
        .into_iter()
        .filter(|(_, v)| own(&v.record))
        .map(|(k, _)| k)
        .collect();
    if keys.len() > OWN_BINDINGS_MAX {
        tracing::warn!(
            limit = OWN_BINDINGS_MAX,
            "namespace profile update: the caller holds more role bindings than the bound; none grants"
        );
        return Ok(false);
    }
    let mut held = Vec::with_capacity(keys.len());
    for k in &keys {
        // SEAM-14 INV-AUZ-62: locked, so a revoke committed after this read conflicts with the update
        if let Some(v) = txn.get_for_update::<NamespaceRoleBinding>(k).await?
            && own(&v.record)
            && let Some(h) = held_binding(&v.record, actor, tenant, namespace)
        {
            held.push(h);
        }
    }
    let view = PrincipalView {
        id: actor,
        home: nv_stx_types::principal::PrincipalHome::Tenant(tenant),
        active: true,
        assurance: 1,
        active_tenant_root_of: None,
    };
    let Ok(action) = action.parse() else {
        return Ok(false);
    };
    let target = AuthzTarget {
        action,
        tenant,
        namespace,
        reason_given: false,
    };
    Ok(matches!(
        effective_permission(&view, &target, &held, 0),
        Permission::Allow(_)
    ))
}

/// `b` as the evaluator reads it: a namespace-scope binding of `tenant`/`namespace` with no time bound and only
/// conditions the evaluator decides without a clock; anything else (another scope or namespace, an expiry, a
/// `NotBefore`/`NotAfter`, a field that does not parse) is `None` and grants nothing.
fn held_binding(
    b: &nv_stx_metadata::records::role_binding::NamespaceRoleBinding,
    actor: PrincipalId,
    tenant: nv_stx_types::id::TenantId,
    namespace: nv_stx_types::id::NamespaceId,
) -> Option<nv_stx_auth::rbac::HeldBinding> {
    use nv_stx_auth::rbac::{Condition, HeldBinding, ResourceScope};
    use nv_stx_metadata::records::role_binding::{
        BindingBody as _, BindingScopeKind, binding_condition::Condition as C,
    };
    use nv_stx_types::id::{RoleBindingId, RoleId};
    let s = b.scope()?;
    let in_ns = BindingScopeKind::try_from(s.kind).ok()? == BindingScopeKind::Namespace
        && s.tenant_id.as_slice() == tenant.as_bytes().as_slice()
        && s.namespace_id.as_slice() == namespace.as_bytes().as_slice();
    if !in_ns || b.not_after_ns.is_some() {
        return None;
    }
    let conditions = b
        .conditions()
        .iter()
        .map(|c| match c.condition? {
            C::MinAssurance(v) => Some(Condition::MinAssurance(u8::try_from(v).ok()?)),
            C::RequireReason(_) => Some(Condition::RequireReason),
            C::NotBeforeMs(_) | C::NotAfterMs(_) => None,
        })
        .collect::<Option<Vec<_>>>()?;
    Some(HeldBinding {
        binding: RoleBindingId::from_bytes(b.binding_id().try_into().ok()?).ok()?,
        principal: actor,
        role: RoleId::from_bytes(b.role_id().try_into().ok()?).ok()?,
        scope: ResourceScope::Namespace(tenant, namespace),
        conditions,
        active: true,
        not_after_ns: None,
    })
}

/// What the caller asks the next version to be.
struct NextProfile {
    if_match: u64,
    defaults: DefaultsUpdate,
    protection: ProtectionRequest,
}

/// (S4.8 task 3) The next version's body: `defaults`' encryption, its compression or (`None`) the stored profile's, and
/// `protection`. A named compression selection must pass [`admit_compression`], the encryption default
/// [`admit_encryption`] (S4.10b); a body selecting both compression and encryption is refused; the body passes the
/// record's own rules. All before anything is written. (S4.9 slice 1) Likewise its dedup default or (`None`) the stored
/// profile's: a named selection must pass [`admit_dedup`], and a body selecting dedup together with compression or with
/// encryption is refused.
///
/// # Errors
/// [`admit_compression`]'s, [`admit_encryption`]'s and [`admit_dedup`]'s; `ERR_UNSUPPORTED` for compression with
/// encryption, or dedup with either; `MD_VALUE_MALFORMED` for a body the record's rules refuse.
pub fn next_profile(
    stored: Option<&NamespaceSecurityProfile>,
    version: u64,
    defaults: DefaultsUpdate,
    protection: MetadataValueProtection,
) -> Result<NamespaceSecurityProfile, MdError> {
    let DefaultsUpdate {
        encryption,
        compression,
        dedup,
    } = defaults;
    if let Some(c) = &compression {
        admit_compression(&c.selection().map_err(MdError::from)?)?;
    }
    if let Some(d) = &dedup {
        admit_dedup(&d.selection().map_err(MdError::from)?)?;
    }
    // SEAM-17 INV-MGT-20: a PATCH keeps what it omits; a profile written before the field keeps it absent (none)
    let compression = compression.or_else(|| {
        stored
            .and_then(|p| p.defaults.as_ref())
            .and_then(|d| d.compression.clone())
    });
    // SEAM-17 INV-MGT-20: (S4.9 slice 1) the same for the dedup default
    let dedup = dedup.or_else(|| {
        stored
            .and_then(|p| p.defaults.as_ref())
            .and_then(|d| d.dedup.clone())
    });
    let row = NamespaceSecurityProfile::new(version, Some(encryption), protection)
        .with_compression(compression)
        .with_dedup(dedup);
    // fail closed before any write: the defaults must decode as the record's reader will (nv-stx5 condition 7)
    let (encryption, _) = row.encryption_default().map_err(MdError::from)?;
    // (S4.10b) the default named is always this update's own (no keep): admitted like a compression selection
    admit_encryption(&encryption)?;
    let compression = row.compression_default().map_err(MdError::from)?;
    let dedup = row.dedup_default().map_err(MdError::from)?;
    // SEAM-05 INV-IO-09: no write path compresses an encrypted bucket's records yet, so no default selects both
    if matches!(compression, Selection::Selected(_))
        && !matches!(encryption, EncryptionDefault::None)
    {
        tracing::info!(
            "namespace profile write refused: compression and encryption are selected together"
        );
        return Err(NvStxError::builder(err::ERR_UNSUPPORTED).build());
    }
    // SEAM-05 INV-IO-09: (S4.9 slice 1) no write path deduplicates a compressed or an encrypted bucket's records yet
    // (slices 3), so no default selects dedup with either; kept defaults count as much as named ones
    if matches!(dedup, Selection::Selected(_))
        && (matches!(compression, Selection::Selected(_))
            || !matches!(encryption, EncryptionDefault::None))
    {
        tracing::info!(
            "namespace profile write refused: dedup is selected together with compression or encryption"
        );
        return Err(NvStxError::builder(err::ERR_UNSUPPORTED).build());
    }
    Ok(row)
}

async fn stage<T: BucketAdminTxn, F: ProfileAudit>(
    txn: &mut T,
    scope: &MetadataScope,
    req: NextProfile,
    idem: &ProfileIdempotency,
    audit: F,
) -> Result<ProfileUpdated, MdError> {
    let NextProfile {
        if_match,
        defaults,
        protection,
    } = req;
    // SEAM-14 INV-AUZ-62: the owner check runs first, in this transaction (module docs)
    owner_check(txn, scope, idem).await?;
    let key = IdempotencyRecordKey {
        actor_id: *idem.actor.as_bytes(),
        idem_key: idem_key_of(&idem.key_fingerprint),
    };
    // SEAM-20 INV-ERR-24: a key already used answers its first outcome, or refuses a changed request, before anything
    // else is read or written
    if let Some(prior) = txn.get::<IdempotencyRecord>(&key).await? {
        let r = prior.record;
        if r.binding_digest.as_slice() != idem.binding_digest {
            return Err(NvStxError::builder(err::ERR_IDEMPOTENCY_KEY_REUSED).build());
        }
        let (Some(version), Ok(audit_event_id), Ok(partition)) = (
            r.etag_revision,
            <[u8; 16]>::try_from(r.audit_event_id.as_slice()),
            u16::try_from(r.audit_partition),
        ) else {
            return Err(malformed("idempotency record names no outcome"));
        };
        return Ok(ProfileUpdated {
            version,
            audit: OutboxPosition {
                partition,
                commit_order: r.audit_commit_order,
            },
            audit_event_id,
            replayed: true,
        });
    }
    let stored = txn.current_namespace_profile().await?;
    let current = stored.as_ref().map_or(0, |p| p.profile_version);
    if current != if_match {
        return Err(NvStxError::builder(err::ERR_REVISION_CONFLICT).build());
    }
    let next = current
        .checked_add(1)
        .ok_or_else(|| malformed("the namespace profile version is exhausted"))?;
    // SEAM-02 INV-DM-12: (S4.15 MV-b) the protection is written explicitly and never changes (next_protection)
    let protection = next_protection(stored.as_ref(), protection)?;
    // (S4.10b2-2) a selected default is bound to its security domain's registration, read in this transaction
    let defaults = bind_registration(txn, defaults).await?;
    // fail closed before any write: the admission, the combination and the record's own rules (next_profile)
    let row = next_profile(stored.as_ref(), next, defaults, protection)?;
    // SEAM-03 INV-MD-12: insert-if-absent; a profile version is appended, never overwritten (§3.6 L688)
    txn.put_if_revision(
        &NamespaceSecurityProfileKey {
            profile_version: next,
        },
        &row,
        None,
    )?;
    // SEAM-18 INV-TEL-02: the change's T1 audit row commits with it or not at all (SEAM-17 §3.6 "Storage")
    let (draft, audit_event_id) = audit(current, next)?;
    let at = txn.emit(draft).await?;
    let commit = scope
        .self_marked_commit()
        .ok_or_else(|| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
    // SEAM-20 INV-ERR-24: the outcome's idempotency record, in the same transaction; insert-if-absent, so a concurrent
    // first request under the same key conflicts instead of overwriting
    txn.put_if_revision(
        &key,
        &IdempotencyRecord {
            actor_id: idem.actor.as_bytes().to_vec(),
            key_fingerprint: idem.key_fingerprint.to_vec(),
            binding_digest: idem.binding_digest.to_vec(),
            operation: idem.operation.clone(),
            status: 200,
            etag_revision: Some(next),
            commit_id: commit.as_bytes().to_vec(),
            audit_event_id: audit_event_id.to_vec(),
            audit_partition: u32::from(at.partition),
            audit_commit_order: at.commit_order,
            committed_unix_ms: idem.committed_unix_ms,
            resource_id: Vec::new(),
            answer: Vec::new(),
        },
        None,
    )?;
    Ok(ProfileUpdated {
        version: next,
        audit: at,
        audit_event_id,
        replayed: false,
    })
}
