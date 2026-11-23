//! The member's state store (SEAM-22 §3.12) on redb: one file under a caller-given directory (the product uses the
//! SEAM-19 state path, `/var/lib/nv-stx/dev/kms` in the development profile; this module never names a path), one
//! table per family, keys in the §3.12 encoding, every write one transaction with `Durability::Immediate`.
//!
//! - **Values** are DM-CBE/1 records sealed with `kms-store-gcm-v1` under the current SEK and bound to their
//!   family, key, struct code and schema version (`StoreValueContext`), so the store file holds no plaintext record
//!   and a value moved to another key does not open. Meta (`0x7F`) stays plaintext for the pre-unseal format guard;
//!   the lease-expiry index holds empty values.
//! - **Meta signature** (SEAM-22 §3.12 "plaintext, signed by AuSK"): every write of `Meta/store` signs
//!   `"nvstx-kms-store-meta-v1" ‖ store_format ‖ Meta/store` with the injected [`AuthoritySigner`] and writes the
//!   signature list (`Meta/store_sig`) in the same transaction. [`Store::open`] (and [`Store::verify_sealed`], which a
//!   sealed member runs) verifies it against the pinned AuSK keys before reading anything else and without the SEK;
//!   every write and [`Store::verify_records`] verify it again. A raised `applied` stamp or a lowered `min_software`
//!   written into the file is refused ([`StoreError::MetaSignature`]).
//! - **AuSK**: its private key is the SEK-sealed [`AuskRecord`] at `01 ‖ "ausk" ‖ key_id` ([`Store::put_ausk`]);
//!   [`Store::unseal_ausk`] opens it into the locked arena after unseal.
//! - **Format guard** (SEAM-22 INV-KMS-29): [`Store::open`] refuses an unknown or older store format, a binary below
//!   the stored `min_software`, and a store older than the stamp committed peer state says this member persisted.
//!   Each refusal is the verdict [`StoreError::Quarantine`]; nothing is moved or repaired.
//! - **Reads** at an entry's log position go through [`StoreView`], which implements
//!   [`StateView`](crate::policy::StateView), so `decide_lease` runs on persisted state.
//! - **Leases** live in family `0x20` keyed by `(scope, lease_id)`, with an expiry index (`0x23`) so removal is a range
//!   scan; a hard cap ([`MAX_LIVE_LEASES`]) refuses a new lease record instead of growing without bound.
//!
//! Consensus apply (openraft), snapshots and the remaining families come with later WP-D3-14 tasks.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aws_lc_rs::digest;
use aws_lc_rs::rand::SystemRandom;
use nv_stx_kms_proto::keyref::{KeyDomain, KeyRef, KeyVersion};
use nv_stx_kms_proto::lease_types::AuthorityStamp;
use nv_stx_kms_proto::registry::SigAlg;
use nv_stx_kms_proto::registry::{KeyPurpose, KeyStatus};
use nv_stx_locks::{QualifiedNow, UnixMillis};
use nv_stx_types::id::{
    AdmissionId, BucketEncryptionProfileId, CustodyProviderId, InstanceId, KeyAuthorityId, KeyId,
    LeaseId, NodeId, PrincipalId,
};
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::ServiceRole;
use redb::{
    Database, Durability, ReadTransaction, ReadableDatabase, ReadableTable, ReadableTableMetadata,
    Table, TableDefinition, WriteTransaction,
};
use zeroize::Zeroizing;

use crate::backup::layout::RecordBytes;
use crate::hierarchy::{
    Id16, KEY_LEN, StoreGcmError, StoreValueContext, store_open, store_seal,
    store_value_generation, store_value_nonce,
};
use crate::policy::{
    AuditIndex, AuditReserveTier, BepView, DomainView, KeyVersionState, LeaseRecord, PolicyView,
    Recipient, RevocationSeq, StateView, VersionView,
};
use crate::seal::manifest::{P384_SEC1_LEN, PinnedKey, ReleaseFloor};
use crate::secret_memory::SecretArena;
use crate::state::ausk::{
    AuskRecord, AuskSigner, AuthoritySigner, MetaSigFault, SignerError, ausk_seal_context,
    sign_meta, verify_meta,
};
use crate::state::codec::Record;
use crate::state::families::{
    ADMIN_NONCE_KEY_LEN, Family, META_REVOCATION_FLOOR, META_STORE, META_STORE_FORMAT,
    META_STORE_SIG, admin_nonce_key, admin_replay_mark_key, admission_feed_key,
    admission_floor_key, assignment_key, assignment_prefix, ausk_key, authority_key, bep_key,
    domain_key, i64_from_ordered, lease_expiry_key, lease_key, lease_prefix, lineage_key,
    lineage_prefix, meta_key, policy_key, request_dedup_key, revocation_key, seal_log_key,
    version_key,
};
use crate::state::records::{
    AdminDedupOutcome, AdminDedupRecord, AdminNonceRecord, AdminReplayMark, AdmissionFeedRecord,
    AdmissionFloorRecord, AssignmentRecord, AuthorityRecord, BepRecord, DestroyIntent,
    DestroyStage, KeyClass, KeyLineageRecord, KeyMaterialRef, KeyPolicyRecord, KeyVersionRecord,
    MAX_DESTROY_APPROVERS, NamespaceKeyDomainRecord, RevocationFloorRecord, RevocationReason,
    RevocationRecord, StoreMetaRecord, VersionSealLog,
};

mod fingerprint;
mod roots;
mod security_domain;
pub use fingerprint::{
    FirstFingerprintKeys, FirstFingerprintMaterial, FirstUseFingerprint, WithFirstUseFingerprint,
    first_use_fingerprint_policy,
};
pub use roots::{DomainCustody, NamespaceRoots, RUNTIME_ROOTS_REFUSAL};
pub use security_domain::{
    FirstKeyMaterial, FirstUseBep, NO_FIRST_KEY, Registered, STRICT_NAMESPACE_REFUSAL,
    SecurityDomainRegistration, WithFirstUseBep, registered_pool_policy,
};

/// The store file inside the caller's directory.
pub const STORE_FILE: &str = "kms-state.redb";
/// `Meta/store_format` this binary writes and reads (SEAM-22 §5: `store_format u16 = 1`).
pub const STORE_FORMAT: u16 = 1;
/// Hard cap on lease records per store (possibly live leases plus expired ones awaiting removal).
///
/// 2^18: one record is about 0.5 KiB sealed, so the family stays near 128 MiB on the state device and the
/// worst-case removal sweep is bounded; it covers one working-key lease per (instance, namespace, purpose) for 64
/// cards × 4 instances × 256 namespaces × 4 purposes. Renewals reuse their record. To be measured in M0.
pub const MAX_LIVE_LEASES: u64 = 1 << 18;
/// A lease record is removed this long after its liveness bound (SEAM-22 §3.10 "Records are removed 1 hour after
/// that bound").
pub const LEASE_RECORD_RETENTION_MS: u64 = 3_600_000;
/// Most expired lease records one lease write removes before it checks the cap (bounds the write's latency;
/// [`Store::sweep_leases`] removes every one).
pub const PRUNE_PER_WRITE: usize = 256;
/// Most admissions one feed ingestion may floor.
pub const MAX_FLOORS_PER_INGEST: usize = 1024;

const fn table(f: Family) -> TableDefinition<'static, &'static [u8], &'static [u8]> {
    TableDefinition::new(f.table_name())
}

/// The SEK generations this member holds (the locked arena in production; SEAM-22 INV-KMS-31).
///
/// Closure access only: a key is lent to `f` for the call and never returned, so an arena-backed source never hands
/// out a reference that outlives the slot access ([`with_current_sek`] and [`with_sek_generation`] give results).
pub trait SekSource: Send + Sync {
    /// Runs `f` once with the current generation and its key (every new value is sealed under it); `false` when the
    /// key could not be reached and `f` did not run.
    fn with_current(&self, f: &mut dyn FnMut(u32, &[u8; KEY_LEN])) -> bool;
    /// Runs `f` once with the key of `generation`; `false` when this member does not hold it and `f` did not run.
    fn with_generation(&self, generation: u32, f: &mut dyn FnMut(&[u8; KEY_LEN])) -> bool;
}

/// [`SekSource::with_current`] with a result: `None` when the key could not be reached.
pub fn with_current_sek<R>(
    keys: &dyn SekSource,
    f: impl FnOnce(u32, &[u8; KEY_LEN]) -> R,
) -> Option<R> {
    let mut f = Some(f);
    let mut out = None;
    keys.with_current(&mut |generation, key| {
        if let Some(f) = f.take() {
            out = Some(f(generation, key));
        }
    });
    out
}

/// [`SekSource::with_generation`] with a result: `None` when this member does not hold `generation`.
pub fn with_sek_generation<R>(
    keys: &dyn SekSource,
    generation: u32,
    f: impl FnOnce(&[u8; KEY_LEN]) -> R,
) -> Option<R> {
    let mut f = Some(f);
    let mut out = None;
    keys.with_generation(generation, &mut |key| {
        if let Some(f) = f.take() {
            out = Some(f(key));
        }
    });
    out
}

/// How [`Store::open`] opens a store.
#[derive(Debug, Clone)]
pub struct OpenOptions {
    /// This member's authority (bound into every value's context).
    pub authority_id: KeyAuthorityId,
    /// This binary's SEAM-19 artifact name and `security_version`; written as `min_software` into a new store.
    pub software: ReleaseFloor,
    /// The highest entry stamp committed peer state records as persisted by this member (its match index), if
    /// known: a store whose last applied stamp is lower is an older image.
    pub persisted_floor: Option<AuthorityStamp>,
    /// Lease cap, `1..=MAX_LIVE_LEASES`.
    pub max_live_leases: u64,
}

impl OpenOptions {
    /// Options with no peer floor and the full lease cap.
    pub fn new(authority_id: KeyAuthorityId, software: ReleaseFloor) -> Self {
        OpenOptions {
            authority_id,
            software,
            persisted_floor: None,
            max_live_leases: MAX_LIVE_LEASES,
        }
    }
}

/// Why the format guard refused a store (SEAM-22 INV-KMS-29).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormatRefusal {
    /// `store_format` newer than (or invalid for) this binary.
    FormatUnknown {
        /// The value found.
        found: u16,
    },
    /// `store_format` older than this binary reads.
    FormatOlder {
        /// The value found.
        found: u16,
    },
    /// A store with data but no readable `store_format`.
    FormatMissing,
    /// `Meta/store` missing or undecodable.
    MetaInvalid,
    /// `min_software` names another artifact than this binary.
    ArtifactMismatch,
    /// This binary is below `min_software`.
    BinaryBelowFloor {
        /// The stored floor.
        floor: u32,
        /// This binary.
        ours: u32,
    },
    /// The store's last applied stamp is below what peers say this member persisted.
    StoreBehindPeers,
    /// A value of the family does not decode under its v1 record rules, or has an unknown value version.
    RecordRefused {
        /// The family.
        family: u8,
    },
}

impl FormatRefusal {
    /// The SEAM-22 §6 code.
    pub fn code(&self) -> &'static str {
        match self {
            FormatRefusal::FormatUnknown { .. }
            | FormatRefusal::FormatOlder { .. }
            | FormatRefusal::FormatMissing
            | FormatRefusal::MetaInvalid
            | FormatRefusal::ArtifactMismatch
            | FormatRefusal::RecordRefused { .. } => "KMS_STATE_FORMAT_UNKNOWN",
            FormatRefusal::BinaryBelowFloor { .. } | FormatRefusal::StoreBehindPeers => {
                "KMS_ROLLBACK_DETECTED"
            }
        }
    }
}

/// Errors of the state store. They carry no key material and no record plaintext.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StoreError {
    /// Verdict: refuse and quarantine this member's store (SEAM-22 INV-KMS-29).
    Quarantine(FormatRefusal),
    /// Meta is not authenticated by an AuSK signature under a pinned key (`KMS_STATE_CORRUPT`; quarantine): the file
    /// was written outside the store (a raised `applied` stamp, a lowered `min_software`), the signature is missing,
    /// or its signer is not pinned.
    MetaSignature(MetaSigFault),
    /// The AuSK signer failed (no arena slot, a refused key, the library refused to sign).
    Signer(SignerError),
    /// A value does not authenticate under the SEK and its context (`KMS_STATE_CORRUPT`; quarantine).
    Corrupt {
        /// The family.
        family: u8,
    },
    /// redb I/O or transaction failure (message only).
    Io(String),
    /// `kms-store-gcm-v1` could not seal (crypto library or random generator).
    Crypto,
    /// A value breaks a record rule at encode time.
    Record(crate::state::codec::RecordError),
    /// [`Store::open`] found no store in the directory, or an empty one (`KMS_STATE_CORRUPT`; quarantine): a member's
    /// state is created only by [`Store::genesis`], so a deleted or emptied store never re-initialises with its
    /// revocations, leases and floor gone.
    Uninitialized,
    /// A required record is missing.
    NotFound(&'static str),
    /// The record already exists with other content.
    AlreadyExists(&'static str),
    /// The write conflicts with stored state.
    Conflict(&'static str),
    /// The write breaks a store rule.
    Invalid(&'static str),
    /// A key-version transition the §3.7 state machine does not have (`KMS_STATE_CONFLICT`).
    IllegalTransition {
        /// Current state.
        from: KeyVersionState,
        /// Requested state.
        to: KeyVersionState,
    },
    /// Not implemented in this slice (named).
    Unsupported(&'static str),
    /// The entry's stamp is below the last applied one.
    StaleEntry,
    /// The lease cap is reached: a new lease record is refused.
    LeaseCapReached {
        /// The cap.
        cap: u64,
    },
}

impl StoreError {
    /// The SEAM-22 §6 code, where one applies.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            StoreError::Quarantine(r) => Some(r.code()),
            StoreError::Corrupt { .. }
            | StoreError::MetaSignature(_)
            | StoreError::Uninitialized => Some("KMS_STATE_CORRUPT"),
            StoreError::IllegalTransition { .. } => Some("KMS_STATE_CONFLICT"),
            StoreError::StaleEntry => Some("KMS_ROLLBACK_DETECTED"),
            _ => None,
        }
    }

    /// The wire status a client sees when a grant fails on this error, where one applies.
    pub fn key_status(&self) -> Option<KeyStatus> {
        match self {
            StoreError::LeaseCapReached { .. } => Some(KeyStatus::Overloaded),
            _ => None,
        }
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "kms state store: {self:?}")
    }
}

impl std::error::Error for StoreError {}

fn io<E: fmt::Display>(e: E) -> StoreError {
    StoreError::Io(e.to_string())
}

/// The entry a write applies (SEAM-22 §3.12 `Entry`): its stamp, its K1 audit index and the leader's time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryContext {
    /// The entry's authority stamp.
    pub stamp: AuthorityStamp,
    /// The entry's K1 audit index.
    pub audit: AuditIndex,
    /// The leader's qualified time in the entry; used only to expire, never to extend.
    pub now: QualifiedNow,
}

/// What a [`StoreView`] adds to the entry: the K1 audit reserve tier (computed by the audit families' owner).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewContext {
    /// The applying entry.
    pub entry: EntryContext,
    /// K1 audit reserve tier (SEAM-18 §3.9).
    pub audit_tier: AuditReserveTier,
}

/// A new lineage (SEAM-22 §3.7 `CreateLineage`): the store sets `current_active = None`, `next_version = 1` and
/// `created` from the entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineageCreate {
    /// The lineage.
    pub key_id: KeyId,
    /// Its domain.
    pub domain: KeyDomain,
    /// Its class.
    pub class: KeyClass,
    /// The KEK lineage of a working key.
    pub parent: Option<KeyId>,
    /// Custody provider.
    pub provider: CustodyProviderId,
    /// Rotation period (ms).
    pub rotation: Option<u64>,
}

/// A new version (SEAM-22 §3.7 `GenerateKey`/`RotateKey`): created `Active` at the lineage's next version; the
/// previous `Active` version becomes `DecryptOnly`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionCreate {
    /// Material reference (never `Destroyed`).
    pub material: KeyMaterialRef,
    /// Wrap construction.
    pub wrap_alg: u16,
    /// The version it is wrapped under.
    pub wrapped_under: Option<KeyRef>,
    /// May be leased as a working key.
    pub export_permitted: bool,
}

/// One member's state store.
pub struct Store {
    db: Database,
    /// The store file (read raw only by [`Store::compact_and_scan`]).
    path: PathBuf,
    authority: KeyAuthorityId,
    keys: Arc<dyn SekSource>,
    signer: Arc<dyn AuthoritySigner>,
    pinned: Vec<OwnedPinnedKey>,
    max_live_leases: u64,
    rng: SystemRandom,
}

/// A pinned AuSK public key the store keeps for the lifetime of the open store.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OwnedPinnedKey {
    sig_alg: SigAlg,
    signer_key_id: Id16,
    public_key: Vec<u8>,
}

fn own_pinned(pinned: &[PinnedKey<'_>]) -> Vec<OwnedPinnedKey> {
    pinned
        .iter()
        .map(|p| OwnedPinnedKey {
            sig_alg: p.sig_alg,
            signer_key_id: p.signer_key_id,
            public_key: p.public_key.to_vec(),
        })
        .collect()
}

/// Whether `pinned` holds the ECDSA P-384 key `key_id` with exactly `public_key`.
fn is_pinned(pinned: &[PinnedKey<'_>], key_id: Id16, public_key: &[u8]) -> bool {
    pinned.iter().any(|p| {
        p.sig_alg == SigAlg::EcdsaP384Sha384
            && p.signer_key_id == key_id
            && p.public_key == public_key
    })
}

/// The argument checks [`Store::open`] and [`Store::genesis`] share, before any file is touched.
fn check_open_args(
    opts: &OpenOptions,
    pinned: &[PinnedKey<'_>],
    signer: &dyn AuthoritySigner,
) -> Result<(), StoreError> {
    if opts.max_live_leases == 0 || opts.max_live_leases > MAX_LIVE_LEASES {
        return Err(StoreError::Invalid("max_live_leases"));
    }
    // SEAM-22 INV-KMS-29: an empty pinned set authenticates no Meta, so nothing opens.
    if pinned.is_empty() {
        return Err(StoreError::MetaSignature(MetaSigFault::NotPinned));
    }
    // A signer outside the pinned set would write Meta that the next open refuses.
    if !is_pinned(pinned, signer.key_id(), signer.public_key()) {
        return Err(StoreError::Invalid("signer"));
    }
    Ok(())
}

/// Reads a Meta value of the open table or transaction.
type MetaGet<'g> = dyn Fn(&[u8]) -> Result<Option<Vec<u8>>, StoreError> + 'g;

/// Reads `Meta` through `get` and authenticates it: the format (an unknown one is refused before anything else is
/// read, since its Meta may have another layout), then the AuSK signature over format and record against `pinned`,
/// then the record's decoding. Needs no SEK. `Ok(None)` when no `store_format` is stored.
fn verified_meta(
    get: &MetaGet<'_>,
    pinned: &[PinnedKey<'_>],
) -> Result<Option<StoreMetaRecord>, StoreError> {
    let Some(format) = get(&meta_key(META_STORE_FORMAT))? else {
        return Ok(None);
    };
    let found = <[u8; 2]>::try_from(format.as_slice())
        .map(u16::from_be_bytes)
        .map_err(|_| StoreError::Quarantine(FormatRefusal::FormatMissing))?;
    if found != STORE_FORMAT {
        let refusal = if found == 0 || found > STORE_FORMAT {
            FormatRefusal::FormatUnknown { found }
        } else {
            FormatRefusal::FormatOlder { found }
        };
        return Err(StoreError::Quarantine(refusal));
    }
    let plain =
        get(&meta_key(META_STORE))?.ok_or(StoreError::Quarantine(FormatRefusal::MetaInvalid))?;
    let sig = get(&meta_key(META_STORE_SIG))?;
    // SEAM-22 INV-KMS-29: the floor and stamp below are plaintext a file writer could raise or lower; they are read
    // only once a pinned AuSK signature covers them, before unseal (no SEK is used here).
    verify_meta(found, &plain, sig.as_deref(), pinned).map_err(StoreError::MetaSignature)?;
    StoreMetaRecord::from_record_bytes(&plain)
        .map(Some)
        .map_err(|_| StoreError::Quarantine(FormatRefusal::MetaInvalid))
}

/// The format guard's checks on an authenticated Meta record (SEAM-22 INV-KMS-29).
fn check_floor(meta: &StoreMetaRecord, opts: &OpenOptions) -> Result<(), StoreError> {
    if meta.min_software.artifact_name != opts.software.artifact_name {
        return Err(StoreError::Quarantine(FormatRefusal::ArtifactMismatch));
    }
    if opts.software.security_version < meta.min_software.security_version {
        return Err(StoreError::Quarantine(FormatRefusal::BinaryBelowFloor {
            floor: meta.min_software.security_version,
            ours: opts.software.security_version,
        }));
    }
    if let Some(floor) = opts.persisted_floor
        && meta.applied.is_none_or(|a| a < floor)
    {
        return Err(StoreError::Quarantine(FormatRefusal::StoreBehindPeers));
    }
    Ok(())
}

/// The format guard over a read transaction: `Ok(None)` for an empty store (no format, no data).
fn guard_meta(
    rtx: &ReadTransaction,
    opts: &OpenOptions,
    pinned: &[PinnedKey<'_>],
) -> Result<Option<StoreMetaRecord>, StoreError> {
    let get = |k: &[u8]| read_raw(rtx, Family::Meta, k);
    match verified_meta(&get, pinned)? {
        Some(meta) => {
            check_floor(&meta, opts)?;
            Ok(Some(meta))
        }
        None => {
            for f in Family::ALL {
                match rtx.open_table(table(f)) {
                    Ok(t) if t.len().map_err(io)? > 0 => {
                        return Err(StoreError::Quarantine(FormatRefusal::FormatMissing));
                    }
                    Ok(_) | Err(redb::TableError::TableDoesNotExist(_)) => {}
                    Err(e) => return Err(io(e)),
                }
            }
            Ok(None)
        }
    }
}

/// The `StoreValueContext` of a value of `R` at `key` in `authority`'s store, as this binary writes it.
fn value_context<R: Record>(authority: &KeyAuthorityId, key: &[u8]) -> StoreValueContext {
    value_context_at::<R>(authority, key, R::SCHEMA_VERSION)
}

/// The `StoreValueContext` of a value of `R` at `key` written under schema version `schema`.
pub(crate) fn value_context_at<R: Record>(
    authority: &KeyAuthorityId,
    key: &[u8],
    schema: u16,
) -> StoreValueContext {
    let mut storage_key_sha256 = [0u8; 32];
    storage_key_sha256.copy_from_slice(digest::digest(&digest::SHA256, key).as_ref());
    StoreValueContext {
        authority_id: Id16(*authority.as_bytes()),
        family: R::FAMILY.code(),
        storage_key_sha256,
        record_struct_code: R::STRUCT_CODE,
        record_schema_version: schema,
    }
}

/// Opens and decodes one stored value of `R` at `key`.
pub(crate) fn open_value_with<R: Record>(
    authority: &KeyAuthorityId,
    keys: &dyn SekSource,
    key: &[u8],
    value: &[u8],
) -> Result<R, StoreError> {
    let family = R::FAMILY.code();
    let plain = if R::FAMILY.sealed() {
        // a value authenticates under the context of the schema it was written with: each schema this binary reads is
        // tried, newest first, and the decoded header must name the schema that authenticated it
        let mut opened = Err(StoreError::Corrupt { family });
        for &schema in R::READ_SCHEMA_VERSIONS.iter().rev() {
            let ctx = value_context_at::<R>(authority, key, schema);
            // the generation is read (with store_open's own version and length checks) before the SEK is lent
            let attempt = store_value_generation(value)
                .and_then(|g| {
                    with_sek_generation(keys, g, |sek| store_open(|_| Some(sek), &ctx, value))
                        .unwrap_or(Err(StoreGcmError::UnknownSekGeneration(g)))
                })
                .map_err(|e| match e {
                    StoreGcmError::UnknownVersion(_) => {
                        StoreError::Quarantine(FormatRefusal::RecordRefused { family })
                    }
                    _ => StoreError::Corrupt { family },
                });
            match attempt {
                Ok(plain) => {
                    if plain.get(2..4) != Some(&schema.to_be_bytes()[..]) {
                        return Err(StoreError::Corrupt { family });
                    }
                    opened = Ok(plain);
                    break;
                }
                Err(e @ StoreError::Quarantine(_)) => return Err(e),
                Err(e) => opened = Err(e),
            }
        }
        opened?
    } else {
        Zeroizing::new(value.to_vec())
    };
    R::from_record_bytes(&plain)
        .map_err(|_| StoreError::Quarantine(FormatRefusal::RecordRefused { family }))
}

impl fmt::Debug for Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Store")
            .field("authority", &self.authority)
            .field("max_live_leases", &self.max_live_leases)
            .finish_non_exhaustive()
    }
}

// SEAM-18 INV-TEL-07: the store holds the SEK source and the AuSK signer (S5); Debug shows the authority and the lease
// bound only
impl nv_stx_telemetry::scope::NeverEmit for Store {}

fn read_raw(rtx: &ReadTransaction, f: Family, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
    let t = match rtx.open_table(table(f)) {
        Ok(t) => t,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
        Err(e) => return Err(io(e)),
    };
    Ok(t.get(key).map_err(io)?.map(|v| v.value().to_vec()))
}

/// The time after which a lease is certainly not live: `issued_at.upper + ttl` (SEAM-22 §3.10); `None` on
/// overflow, read as "never".
fn lease_bound(l: &LeaseRecord) -> Option<UnixMillis> {
    l.issued_at.upper().checked_add_ms(u64::from(l.ttl_ms))
}

/// When the record of a lease is removed: its bound plus [`LEASE_RECORD_RETENTION_MS`].
fn lease_remove_at(l: &LeaseRecord) -> UnixMillis {
    lease_bound(l)
        .and_then(|b| b.checked_add_ms(LEASE_RECORD_RETENTION_MS))
        .unwrap_or(UnixMillis::from_millis(i64::MAX))
}

impl Store {
    /// Opens the existing store in `dir`, then runs the format guard. The Meta signature is verified against `pinned`
    /// first, without the SEK (`keys` is used only by later reads and writes); every write is signed by `signer`.
    /// It never creates a store: that is [`Store::genesis`] alone.
    ///
    /// # Errors
    /// [`StoreError::Uninitialized`] when `dir` holds no store or an empty one; [`StoreError::MetaSignature`] when
    /// `pinned` is empty or Meta's AuSK signature is missing, malformed, from an unpinned key or invalid;
    /// [`StoreError::Quarantine`] when the guard refuses; `Invalid("signer")` when `signer` is not a pinned ECDSA
    /// P-384 key; `Io` when redb fails; `Invalid` for a lease cap outside `1..=MAX_LIVE_LEASES`.
    pub fn open(
        dir: &Path,
        opts: &OpenOptions,
        pinned: &[PinnedKey<'_>],
        keys: Arc<dyn SekSource>,
        signer: Arc<dyn AuthoritySigner>,
    ) -> Result<Store, StoreError> {
        check_open_args(opts, pinned, signer.as_ref())?;
        let path = dir.join(STORE_FILE);
        // SEAM-22 INV-KMS-06: a deleted store is refused, never re-created; a new store would hold no revocation.
        if !path.exists() {
            return Err(StoreError::Uninitialized);
        }
        let db = Database::open(&path).map_err(io)?;
        let store = Store::with_db(db, path, opts, pinned, keys, signer);
        let rtx = store.db.begin_read().map_err(io)?;
        // SEAM-22 INV-KMS-06: an emptied store is refused like a deleted one; it would hold no revocation either.
        if guard_meta(&rtx, opts, &store.pinned_keys())?.is_none() {
            return Err(StoreError::Uninitialized);
        }
        drop(rtx);
        Ok(store)
    }

    /// Creates a new store in `dir` (which must exist and hold no store file) and opens it: the explicit genesis of a
    /// member's state. Meta is signed by `signer`.
    ///
    /// # Errors
    /// `AlreadyExists("store")` when `dir` already holds a store file, empty or not (leftover state is never
    /// re-initialised); otherwise as [`Store::open`].
    pub fn genesis(
        dir: &Path,
        opts: &OpenOptions,
        pinned: &[PinnedKey<'_>],
        keys: Arc<dyn SekSource>,
        signer: Arc<dyn AuthoritySigner>,
    ) -> Result<Store, StoreError> {
        check_open_args(opts, pinned, signer.as_ref())?;
        // `create_new` refuses an existing file atomically, so a store appearing beside this call is never reused.
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(dir.join(STORE_FILE))
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::AlreadyExists => StoreError::AlreadyExists("store"),
                _ => io(e),
            })?;
        let db = Database::builder().create_file(file).map_err(io)?;
        let store = Store::with_db(db, dir.join(STORE_FILE), opts, pinned, keys, signer);
        store.initialize(opts)?;
        let rtx = store.db.begin_read().map_err(io)?;
        guard_meta(&rtx, opts, &store.pinned_keys())?.ok_or(StoreError::Uninitialized)?;
        drop(rtx);
        Ok(store)
    }

    fn with_db(
        db: Database,
        path: PathBuf,
        opts: &OpenOptions,
        pinned: &[PinnedKey<'_>],
        keys: Arc<dyn SekSource>,
        signer: Arc<dyn AuthoritySigner>,
    ) -> Store {
        Store {
            db,
            path,
            authority: opts.authority_id,
            keys,
            signer,
            pinned: own_pinned(pinned),
            max_live_leases: opts.max_live_leases,
            rng: SystemRandom::new(),
        }
    }

    /// The pre-unseal format guard of an existing store (SEAM-22 INV-KMS-29): verifies Meta's AuSK signature against
    /// `pinned`, then the format, `min_software` and peer floor, with no SEK and no signer. Returns the authenticated
    /// Meta record.
    ///
    /// # Errors
    /// As [`Store::open`]; `NotFound("store")` when `dir` holds no store or an empty one.
    pub fn verify_sealed(
        dir: &Path,
        opts: &OpenOptions,
        pinned: &[PinnedKey<'_>],
    ) -> Result<StoreMetaRecord, StoreError> {
        if pinned.is_empty() {
            return Err(StoreError::MetaSignature(MetaSigFault::NotPinned));
        }
        let path = dir.join(STORE_FILE);
        if !path.exists() {
            return Err(StoreError::NotFound("store"));
        }
        let db = Database::open(path).map_err(io)?;
        let rtx = db.begin_read().map_err(io)?;
        guard_meta(&rtx, opts, pinned)?.ok_or(StoreError::NotFound("store"))
    }

    /// Opens the sealed AuSK of a pinned ECDSA P-384 key from the store in `dir` into a slot of `arena`, after the
    /// pre-unseal guard ([`Store::verify_sealed`]); the caller then injects it into [`Store::open`]. The first pinned
    /// key with a stored record is used.
    ///
    /// # Errors
    /// As [`Store::verify_sealed`]; `NotFound("ausk")` when no pinned key has a record; `Corrupt { family: 0x01 }` when
    /// the record does not open under the SEK or holds another key than the pinned one; [`StoreError::Signer`] when
    /// the arena has no slot.
    pub fn unseal_ausk(
        dir: &Path,
        opts: &OpenOptions,
        pinned: &[PinnedKey<'_>],
        keys: &dyn SekSource,
        arena: &SecretArena,
    ) -> Result<AuskSigner, StoreError> {
        if pinned.is_empty() {
            return Err(StoreError::MetaSignature(MetaSigFault::NotPinned));
        }
        let path = dir.join(STORE_FILE);
        if !path.exists() {
            return Err(StoreError::NotFound("store"));
        }
        let db = Database::open(path).map_err(io)?;
        let rtx = db.begin_read().map_err(io)?;
        guard_meta(&rtx, opts, pinned)?.ok_or(StoreError::NotFound("store"))?;
        unseal_ausk_in(&rtx, opts, pinned, keys, arena)
    }

    /// The SEC1 public key of the SEK-sealed AuSK record `key_id` in the store in `dir`, for a caller that holds the
    /// SEK (opened from the unseal manifest's escrow under ARR rebuilt from k officer shares) but no pinned AuSK key
    /// yet: `nv-stx-kms backup export` (S4.14 slice 2). The record authenticates under the SEK and its
    /// `StoreValueContext` (authority, family, storage key), so the key it names is this authority's own; Meta is not
    /// read here. The caller pins the key and then runs the format guard ([`Store::read_for_backup`]). Opens the file
    /// read-only.
    ///
    /// # Errors
    /// [`StoreError::Uninitialized`] when `dir` holds no store file; `NotFound("ausk")` when the store holds no record
    /// of `key_id`; `Corrupt { family: 0x01 }` when it does not open under `keys` or names another key; `Io`.
    pub fn sealed_ausk_public(
        dir: &Path,
        authority_id: &KeyAuthorityId,
        keys: &dyn SekSource,
        key_id: Id16,
    ) -> Result<Vec<u8>, StoreError> {
        let db = open_read_only(dir)?;
        let rtx = db.begin_read().map_err(io)?;
        let key = ausk_key(&key_id);
        let v = read_raw(&rtx, Family::Authority, &key)?.ok_or(StoreError::NotFound("ausk"))?;
        let rec: AuskRecord =
            open_value_with(authority_id, keys, &key, &v).map_err(|_| StoreError::Corrupt {
                family: Family::Authority.code(),
            })?;
        if rec.key_id != key_id
            || rec.sig_alg != SigAlg::EcdsaP384Sha384
            || rec.public_key.len() != P384_SEC1_LEN
        {
            return Err(StoreError::Corrupt {
                family: Family::Authority.code(),
            });
        }
        Ok(rec.public_key)
    }

    /// What a backup export carries from the store in `dir` (SEAM-22 §3.21; S4.14 slice 2), and the unsealed AuSK
    /// that signs it, in one read-only open and one read transaction: the pre-unseal format guard
    /// ([`Store::verify_sealed`]: Meta's AuSK signature under `pinned`, format, `min_software`), the AuSK opened into
    /// `arena` (as [`Store::unseal_ausk`]), then one consistent snapshot. Every value must authenticate and decode: a
    /// failed read is an error, never a stand-in answer, so an export never omits state it could not read.
    ///
    /// The file is opened with redb's read-only handle, so the export neither writes a record nor rewrites the file
    /// (a read-write `Database` rewrites its allocator state when it closes). A store another process holds open, or
    /// one not shut down cleanly, is refused as `Io`.
    ///
    /// # Errors
    /// As [`Store::verify_sealed`] and [`Store::unseal_ausk`]; [`StoreError::Uninitialized`] for no store or an empty
    /// one; `NotFound("authority")` before genesis wrote the authority record; `Corrupt` for a missing version of a
    /// lineage or a domain stored under another key.
    pub fn read_for_backup(
        dir: &Path,
        opts: &OpenOptions,
        pinned: &[PinnedKey<'_>],
        keys: &dyn SekSource,
        arena: &SecretArena,
    ) -> Result<(AuskSigner, BackupSnapshot), StoreError> {
        if pinned.is_empty() {
            return Err(StoreError::MetaSignature(MetaSigFault::NotPinned));
        }
        let db = open_read_only(dir)?;
        let rtx = db.begin_read().map_err(io)?;
        let meta = guard_meta(&rtx, opts, pinned)?.ok_or(StoreError::Uninitialized)?;
        let signer = unseal_ausk_in(&rtx, opts, pinned, keys, arena)?;
        let snap = snapshot_in(&rtx, &opts.authority_id, keys, meta)?;
        Ok((signer, snap))
    }

    /// The authority this store belongs to.
    pub fn authority(&self) -> KeyAuthorityId {
        self.authority
    }

    /// The pinned keys as the verifier takes them.
    fn pinned_keys(&self) -> Vec<PinnedKey<'_>> {
        self.pinned
            .iter()
            .map(|p| PinnedKey {
                sig_alg: p.sig_alg,
                signer_key_id: p.signer_key_id,
                public_key: &p.public_key,
            })
            .collect()
    }

    /// Writes `Meta/store` and its AuSK signature into the open Meta table (one transaction, so they never diverge).
    fn put_meta(
        &self,
        meta: &mut Table<'_, &'static [u8], &'static [u8]>,
        rec: &StoreMetaRecord,
    ) -> Result<(), StoreError> {
        let plain = rec.to_record_bytes().map_err(StoreError::Record)?;
        // SEAM-22 INV-KMS-29: every Meta write is signed by the AuSK in its own transaction, so the next open can
        // authenticate the floor and stamp before unseal.
        let sig =
            sign_meta(self.signer.as_ref(), STORE_FORMAT, &plain).map_err(StoreError::Signer)?;
        meta.insert(meta_key(META_STORE).as_slice(), plain.as_slice())
            .map_err(io)?;
        meta.insert(meta_key(META_STORE_SIG).as_slice(), sig.as_slice())
            .map_err(io)?;
        Ok(())
    }

    /// Reads `Meta/store` from the open Meta table, authenticated by its AuSK signature under a pinned key.
    fn authenticated_meta(
        &self,
        meta: &impl ReadableTable<&'static [u8], &'static [u8]>,
    ) -> Result<StoreMetaRecord, StoreError> {
        let get = |k: &[u8]| -> Result<Option<Vec<u8>>, StoreError> {
            Ok(meta.get(k).map_err(io)?.map(|v| v.value().to_vec()))
        };
        verified_meta(&get, &self.pinned_keys())?
            .ok_or(StoreError::Quarantine(FormatRefusal::FormatMissing))
    }

    /// A new store: every family table, `store_format` and `Meta/store`.
    fn initialize(&self, opts: &OpenOptions) -> Result<(), StoreError> {
        let mut txn = self.db.begin_write().map_err(io)?;
        txn.set_durability(Durability::Immediate).map_err(io)?;
        for f in Family::ALL {
            txn.open_table(table(f)).map_err(io)?;
        }
        {
            let mut meta = txn.open_table(table(Family::Meta)).map_err(io)?;
            let format = STORE_FORMAT.to_be_bytes();
            meta.insert(meta_key(META_STORE_FORMAT).as_slice(), format.as_slice())
                .map_err(io)?;
            let rec = StoreMetaRecord {
                min_software: opts.software.clone(),
                applied: None,
            };
            self.put_meta(&mut meta, &rec)?;
        }
        txn.commit().map_err(io)
    }

    // ---- value sealing ------------------------------------------------------------------------------------------

    fn context<R: Record>(&self, key: &[u8]) -> StoreValueContext {
        value_context::<R>(&self.authority, key)
    }

    // State values are sealed under the SEK (SEAM-22 §3.12), so the store file holds no plaintext record.
    fn seal<R: Record>(&self, key: &[u8], rec: &R) -> Result<Vec<u8>, StoreError> {
        let plain = Zeroizing::new(rec.to_record_bytes().map_err(StoreError::Record)?);
        if !R::FAMILY.sealed() {
            return Ok(plain.to_vec());
        }
        let ctx = self.context::<R>(key);
        with_current_sek(self.keys.as_ref(), |generation, sek| {
            store_seal(sek, generation, &ctx, &plain, &self.rng)
        })
        .ok_or(StoreError::Crypto)?
        .map_err(|_| StoreError::Crypto)
    }

    fn open_value<R: Record>(&self, key: &[u8], value: &[u8]) -> Result<R, StoreError> {
        open_value_with::<R>(&self.authority, self.keys.as_ref(), key, value)
    }

    fn get_in<R: Record>(
        &self,
        t: &impl ReadableTable<&'static [u8], &'static [u8]>,
        key: &[u8],
    ) -> Result<Option<R>, StoreError> {
        match t.get(key).map_err(io)? {
            None => Ok(None),
            Some(v) => self.open_value::<R>(key, v.value()).map(Some),
        }
    }

    fn put_in<R: Record>(
        &self,
        t: &mut Table<'_, &'static [u8], &'static [u8]>,
        key: &[u8],
        rec: &R,
    ) -> Result<(), StoreError> {
        let v = self.seal(key, rec)?;
        t.insert(key, v.as_slice()).map_err(io)?;
        Ok(())
    }

    fn open_table<'t>(
        txn: &'t WriteTransaction,
        f: Family,
    ) -> Result<Table<'t, &'static [u8], &'static [u8]>, StoreError> {
        txn.open_table(table(f)).map_err(io)
    }

    /// One write: one redb transaction with `Durability::Immediate`, committed before returning. It first advances
    /// the last applied stamp, refusing an entry below it.
    fn write<T>(
        &self,
        e: &EntryContext,
        f: impl FnOnce(&WriteTransaction) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        self.write_or(e, f)
    }

    /// [`Store::write`] with the caller's error type: an `Err` from `f` drops the transaction, so nothing of it
    /// (the applied stamp included) is written.
    fn write_or<T, E: From<StoreError>>(
        &self,
        e: &EntryContext,
        f: impl FnOnce(&WriteTransaction) -> Result<T, E>,
    ) -> Result<T, E> {
        let mut txn = self.db.begin_write().map_err(io)?;
        txn.set_durability(Durability::Immediate).map_err(io)?;
        {
            let mut meta = Self::open_table(&txn, Family::Meta)?;
            let mut rec = self.authenticated_meta(&meta)?;
            // SEAM-22 INV-KMS-06: entries apply in log order; an older entry never rewrites newer state.
            if rec.applied.is_some_and(|a| e.stamp < a) {
                return Err(StoreError::StaleEntry.into());
            }
            rec.applied = Some(e.stamp);
            self.put_meta(&mut meta, &rec)?;
        }
        let out = f(&txn)?;
        txn.commit().map_err(io)?;
        Ok(out)
    }

    /// The guard inputs of one version, read inside `txn` (SEAM-22 §3.20).
    fn destroy_read(
        &self,
        txn: &WriteTransaction,
        record: KeyVersionRecord,
    ) -> Result<DestroyRead, StoreError> {
        let pt = Self::open_table(txn, Family::Policy)?;
        let destroy_approvals = self
            .get_in::<KeyPolicyRecord>(&pt, &policy_key(record.key.domain()))?
            .map(|p| p.destroy_approvals);
        let lt = Self::open_table(txn, Family::Lease)?;
        let prefix = lease_prefix(record.key.domain().scope());
        let mut live: Option<UnixMillis> = None;
        for item in lt.range(prefix.as_slice()..).map_err(io)? {
            let (k, v) = item.map_err(io)?;
            if !k.value().starts_with(&prefix) {
                break;
            }
            let l: LeaseRecord = self.open_value(k.value(), v.value())?;
            if l.key != record.key {
                continue;
            }
            // SEAM-22 INV-KMS-19: guard 4 reads an overflowing bound as "never certainly over", so it stays live.
            let bound = lease_bound(&l).unwrap_or(UnixMillis::from_millis(i64::MAX));
            live = Some(live.map_or(bound, |b| b.max(bound)));
        }
        Ok(DestroyRead {
            record,
            destroy_approvals,
            leases_possibly_live_until: live,
        })
    }

    /// One destruction step (SEAM-22 §3.7, §3.19, §3.20) in one write transaction: reads the version at `(scope,
    /// key_id, version)` (only under `scope`), its key policy's `destroy_approvals` and its lease bound, hands them to
    /// `decide` (`None` when no such version exists in `scope`), and applies the [`DestroyStep`] it returns, re-checking
    /// the record's state and intent against the step. `decide` runs inside the transaction, so the guards it evaluates
    /// see exactly the state the step writes over. An `Err` from `decide`, or a refused step, writes nothing.
    ///
    /// # Errors
    /// `decide`'s error; [`StoreError::IllegalTransition`] or `Conflict` when the step does not fit the stored record;
    /// `Unsupported` to complete provider-held material (CP-022 `ProviderOperation::Destroy`, a later slice).
    ///
    /// `nonce` is the admitted assertion's nonce (SEAM-14 owner decision, 9 Nov 2026, amended): when `decide` admits
    /// the op, it is written in this same transaction ([`Store::put_admin_nonce`]); a failure to write it is
    /// [`NonceWriteFailed`] and nothing of the op commits. When `decide` refuses, nothing is written here: the caller
    /// writes the nonce in one separate transaction ([`Store::record_admin_nonce`]).
    pub(crate) fn destroy_step<T, E: From<StoreError> + From<NonceWriteFailed>>(
        &self,
        e: &EntryContext,
        scope: &NamespaceScope,
        key_id: &KeyId,
        version: KeyVersion,
        nonce: &AdmittedNonce,
        decide: impl FnOnce(Option<&DestroyRead>) -> Result<(Option<DestroyStep>, T), E>,
    ) -> Result<T, E> {
        self.write_or(e, |txn| {
            let vkey = version_key(scope, key_id, version.get());
            let found = {
                let vt = Self::open_table(txn, Family::Version)?;
                self.get_in::<KeyVersionRecord>(&vt, &vkey)?
            };
            let read = match found {
                Some(rec) => Some(self.destroy_read(txn, rec)?),
                None => None,
            };
            let (step, out) = decide(read.as_ref())?;
            if let (Some(step), Some(read)) = (step, read) {
                let rec = apply_destroy_step(read.record, step, e)?;
                let mut vt = Self::open_table(txn, Family::Version)?;
                self.put_version(txn, &mut vt, scope, key_id, version.get(), &rec, false)?;
            }
            // SEAM-14 OD-AUZ-27: the nonce the op was admitted with commits with the op, never after it
            self.put_admin_nonce(txn, nonce)
                .map_err(|_| NonceWriteFailed)?;
            Ok(out)
        })
    }

    /// Records an admitted `KmsAdminAssertion` nonce in one transaction of its own at entry `e` (the handler refused
    /// the op, so no op transaction carries it). The write is the same whatever the refusal was.
    ///
    /// # Errors
    /// The store's refusal (a stale entry, I/O, sealing); the caller answers `AUZ_DEPENDENCY_UNAVAILABLE`.
    pub(crate) fn record_admin_nonce(
        &self,
        e: &EntryContext,
        nonce: &AdmittedNonce,
    ) -> Result<(), StoreError> {
        self.write(e, |txn| self.put_admin_nonce(txn, nonce))
    }

    /// Inside `txn`: the committed outcome of the request `d` under `scope` while its `RequestDedup` row is live (on
    /// trusted time's lower bound, so a row is kept, never dropped, early) and holds the same body digest; `None` when
    /// there is no row or it expired.
    ///
    /// # Errors
    /// `Conflict(`[`DEDUP_MISMATCH`]`)` for a live row of another digest; the store's own refusals.
    fn dedup_lookup(
        &self,
        txn: &WriteTransaction,
        e: &EntryContext,
        scope: &NamespaceScope,
        d: &AdminDedup,
    ) -> Result<Option<AdminDedupOutcome>, StoreError> {
        let t = Self::open_table(txn, Family::RequestDedup)?;
        let Some(rec) =
            self.get_in::<AdminDedupRecord>(&t, &request_dedup_key(scope, &d.request_id))?
        else {
            return Ok(None);
        };
        let lower = u64::try_from(e.now.lower().as_millis()).unwrap_or(u64::MAX);
        if rec.until_ms <= lower {
            return Ok(None);
        }
        if rec.body_digest != d.body_digest {
            return Err(StoreError::Conflict(DEDUP_MISMATCH));
        }
        Ok(Some(rec.outcome))
    }

    /// Inside `txn`: the `RequestDedup` row of the request `d` that is committing `outcome`, live for
    /// [`ADMIN_DEDUP_TTL_MS`] past trusted time's upper bound.
    fn dedup_put(
        &self,
        txn: &WriteTransaction,
        e: &EntryContext,
        scope: &NamespaceScope,
        d: &AdminDedup,
        outcome: AdminDedupOutcome,
    ) -> Result<(), StoreError> {
        let mut t = Self::open_table(txn, Family::RequestDedup)?;
        let upper = u64::try_from(e.now.upper().as_millis()).unwrap_or(u64::MAX);
        let rec = AdminDedupRecord {
            body_digest: d.body_digest,
            until_ms: upper.saturating_add(ADMIN_DEDUP_TTL_MS),
            outcome,
        };
        self.put_in(&mut t, &request_dedup_key(scope, &d.request_id), &rec)
    }

    /// Inside `txn`: writes the nonce until its expiry, raises the stored high-water time to the verification's (it
    /// never decreases), and removes every nonce whose expiry is at or before the new high-water time (a key-ordered
    /// prefix range: the family is keyed by expiry). The persisted set therefore stays within the in-memory replay
    /// cache's bound, which refused anything beyond it before this write.
    fn put_admin_nonce(&self, txn: &WriteTransaction, n: &AdmittedNonce) -> Result<(), StoreError> {
        let mut t = Self::open_table(txn, Family::AdminNonce)?;
        let mark_key = admin_replay_mark_key();
        let stored = self
            .get_in::<AdminReplayMark>(&t, &mark_key)?
            .map_or(0, |m| m.high_water_ms);
        let high_water_ms = stored.max(n.high_water_ms);
        // every nonce key with expires_ms <= high_water_ms (the mark key `41` sorts before `first`)
        let first = admin_nonce_key(0, &[0u8; 16]);
        let last = admin_nonce_key(high_water_ms, &[0xffu8; 16]);
        let dead: Vec<Vec<u8>> = t
            .range(first.as_slice()..=last.as_slice())
            .map_err(io)?
            .map(|item| item.map(|(k, _)| k.value().to_vec()).map_err(io))
            .collect::<Result<_, _>>()?;
        for k in dead {
            t.remove(k.as_slice()).map_err(io)?;
        }
        if n.expires_ms > high_water_ms {
            let rec = AdminNonceRecord {
                nonce: n.nonce,
                expires_ms: n.expires_ms,
            };
            self.put_in(&mut t, &admin_nonce_key(n.expires_ms, &n.nonce), &rec)?;
        }
        self.put_in(&mut t, &mark_key, &AdminReplayMark { high_water_ms })
    }

    /// The persisted admin replay state: the high-water time (0 when none was written) and every nonce live at it, in
    /// expiry order. A store written before family 0x41 existed has none of either.
    ///
    /// # Errors
    /// `Io`, or `Corrupt` for a record that does not authenticate or does not match its key.
    pub(crate) fn admin_replay_state(&self) -> Result<AdminReplayState, StoreError> {
        let rtx = self.db.begin_read().map_err(io)?;
        let t = match rtx.open_table(table(Family::AdminNonce)) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok((0, Vec::new())),
            Err(e) => return Err(io(e)),
        };
        let mut high_water_ms = 0;
        let mut live = Vec::new();
        for item in t.iter().map_err(io)? {
            let (k, v) = item.map_err(io)?;
            let k = k.value();
            if k.len() == 1 {
                let m: AdminReplayMark = self.open_value(k, v.value())?;
                high_water_ms = m.high_water_ms;
                continue;
            }
            let r: AdminNonceRecord = self.open_value(k, v.value())?;
            if admin_nonce_key(r.expires_ms, &r.nonce).as_slice() != k {
                return Err(StoreError::Corrupt {
                    family: Family::AdminNonce.code(),
                });
            }
            live.push((r.nonce, r.expires_ms));
        }
        live.retain(|(_, exp)| *exp > high_water_ms);
        Ok((high_water_ms, live))
    }

    /// Writes a version record. When the record holds key material (anything but `Destroyed`), the
    /// `kms-store-gcm-v1` nonce of this very write is appended to the version's [`VersionSealLog`] in the same
    /// transaction, so every sealed copy of the material the store ever wrote can be searched for later. `created`
    /// starts a complete log; a version without a log (written before the log existed) gets an incomplete one.
    #[allow(clippy::too_many_arguments)]
    fn put_version(
        &self,
        txn: &WriteTransaction,
        vt: &mut Table<'_, &'static [u8], &'static [u8]>,
        scope: &NamespaceScope,
        key_id: &KeyId,
        version: u64,
        rec: &KeyVersionRecord,
        created: bool,
    ) -> Result<(), StoreError> {
        let vkey = version_key(scope, key_id, version);
        let sealed = self.seal(&vkey, rec)?;
        vt.insert(vkey.as_slice(), sealed.as_slice()).map_err(io)?;
        if matches!(rec.material, KeyMaterialRef::Destroyed { .. }) {
            return Ok(());
        }
        // SEAM-22 INV-KMS-19: (§3.20 erasure_state) every sealed copy of the material is accounted for by its nonce.
        let nonce = store_value_nonce(&sealed).ok_or(StoreError::Crypto)?;
        let mut lt = Self::open_table(txn, Family::VersionSealLog)?;
        let lkey = seal_log_key(scope, key_id, version);
        let mut log = if created {
            VersionSealLog::created()
        } else {
            self.get_in::<VersionSealLog>(&lt, &lkey)?
                .unwrap_or_else(VersionSealLog::legacy)
        };
        log.record(nonce);
        self.put_in(&mut lt, &lkey, &log)
    }

    /// Whether the destroyed version's key material is proven gone from the store file. Compacts the database (redb
    /// `Database::compact`, which needs no live transaction: `&mut self` proves none is open through this store),
    /// then searches the raw file for every nonce in the version's [`VersionSealLog`]. `Ok(true)` only when the
    /// version is `Destroyed`, its log is complete (it lists every write since the version was created) and no logged
    /// nonce is found; it can be called again later to re-check.
    ///
    /// # Errors
    /// `Io` when the compaction or the file read fails (the caller then reports the erasure as not proven).
    pub(crate) fn prove_erased(
        &mut self,
        scope: &NamespaceScope,
        key_id: &KeyId,
        version: KeyVersion,
    ) -> Result<bool, StoreError> {
        let (destroyed, log) = {
            let rtx = self.db.begin_read().map_err(io)?;
            let vkey = version_key(scope, key_id, version.get());
            let rec = match read_raw(&rtx, Family::Version, &vkey)? {
                Some(v) => Some(self.open_value::<KeyVersionRecord>(&vkey, &v)?),
                None => None,
            };
            let lkey = seal_log_key(scope, key_id, version.get());
            let log = match read_raw(&rtx, Family::VersionSealLog, &lkey)? {
                Some(v) => Some(self.open_value::<VersionSealLog>(&lkey, &v)?),
                None => None,
            };
            (
                rec.is_some_and(|r| r.state == KeyVersionState::Destroyed),
                log,
            )
        };
        self.db.compact().map_err(io)?;
        let Some(log) = log.filter(|l| l.complete && destroyed) else {
            return Ok(false);
        };
        for nonce in &log.nonces {
            if file_contains(&self.path, nonce).map_err(io)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The seal-nonce log of a version (tests).
    #[cfg(test)]
    pub(crate) fn seal_log(
        &self,
        scope: &NamespaceScope,
        key_id: &KeyId,
        version: KeyVersion,
    ) -> Option<VersionSealLog> {
        let rtx = self.db.begin_read().ok()?;
        let lkey = seal_log_key(scope, key_id, version.get());
        let v = read_raw(&rtx, Family::VersionSealLog, &lkey).ok()??;
        self.open_value(&lkey, &v).ok()
    }

    /// Replaces (`Some`) or removes (`None`) the seal-nonce log of a version (tests: a pre-log version, an overflow).
    #[cfg(test)]
    pub(crate) fn set_seal_log(
        &self,
        e: &EntryContext,
        scope: &NamespaceScope,
        key_id: &KeyId,
        version: KeyVersion,
        log: Option<&VersionSealLog>,
    ) -> Result<(), StoreError> {
        self.write(e, |txn| {
            let mut lt = Self::open_table(txn, Family::VersionSealLog)?;
            let lkey = seal_log_key(scope, key_id, version.get());
            match log {
                Some(l) => self.put_in(&mut lt, &lkey, l),
                None => lt.remove(lkey.as_slice()).map(|_| ()).map_err(io),
            }
        })
    }

    /// Replaces the admin replay mark with bytes that do not authenticate (tests: a nonce write that fails).
    #[cfg(test)]
    pub(crate) fn corrupt_admin_replay_mark(&self, e: &EntryContext) -> Result<(), StoreError> {
        self.write(e, |txn| {
            let mut t = Self::open_table(txn, Family::AdminNonce)?;
            t.insert(admin_replay_mark_key().as_slice(), [0u8; 8].as_slice())
                .map_err(io)?;
            Ok(())
        })
    }

    fn require_domain(
        &self,
        txn: &WriteTransaction,
        scope: &NamespaceScope,
        security_domain: Option<nv_stx_types::id::SecurityDomainId>,
    ) -> Result<NamespaceKeyDomainRecord, StoreError> {
        let t = Self::open_table(txn, Family::Domain)?;
        let d: NamespaceKeyDomainRecord = self
            .get_in(&t, &domain_key(scope))?
            .ok_or(StoreError::NotFound("domain"))?;
        if let Some(sd) = security_domain
            && !d.security_domains.contains(&sd)
        {
            return Err(StoreError::Invalid("security_domain"));
        }
        Ok(d)
    }

    fn next_revocation_seq(t: &Table<'_, &'static [u8], &'static [u8]>) -> Result<u64, StoreError> {
        let last = match t.last().map_err(io)? {
            None => 0,
            Some((k, _)) => seq_from_key(k.value())?,
        };
        last.checked_add(1)
            .ok_or(StoreError::Invalid("revocation_seq"))
    }

    /// The next `RevocationSeq` inside `txn`: above the last record and above a restore's floor.
    fn next_revocation_seq_floored(
        &self,
        txn: &WriteTransaction,
        t: &Table<'_, &'static [u8], &'static [u8]>,
    ) -> Result<u64, StoreError> {
        let next = Self::next_revocation_seq(t)?;
        let floor = {
            let meta = Self::open_table(txn, Family::Meta)?;
            self.revocation_floor_in(&meta)?
        };
        // SEAM-22 INV-KMS-32: a restored authority's revocations sort above every one issued before the loss
        let above = floor
            .checked_add(1)
            .ok_or(StoreError::Invalid("revocation_seq"))?;
        Ok(next.max(above))
    }

    /// The revocation floor in `meta` (0 when the store was not restored).
    fn revocation_floor_in(
        &self,
        meta: &impl ReadableTable<&'static [u8], &'static [u8]>,
    ) -> Result<u64, StoreError> {
        Ok(self
            .get_in::<RevocationFloorRecord>(meta, &meta_key(META_REVOCATION_FLOOR))?
            .map_or(0, |r| r.floor))
    }

    // ---- write API (each call: one transaction, Durability::Immediate) -------------------------------------------

    /// Writes the authority record at genesis and raises `Meta/store.min_software` to its `min_software`.
    ///
    /// # Errors
    /// `Invalid` for another authority or a lower or foreign `min_software`; `AlreadyExists` if one is stored.
    pub fn init_authority(
        &self,
        e: &EntryContext,
        rec: &AuthorityRecord,
    ) -> Result<(), StoreError> {
        if rec.authority_id != self.authority {
            return Err(StoreError::Invalid("authority_id"));
        }
        self.write(e, |txn| {
            {
                let mut t = Self::open_table(txn, Family::Authority)?;
                if t.get(authority_key().as_slice()).map_err(io)?.is_some() {
                    return Err(StoreError::AlreadyExists("authority"));
                }
                self.put_in(&mut t, &authority_key(), rec)?;
            }
            let mut meta = Self::open_table(txn, Family::Meta)?;
            let mut m = self.authenticated_meta(&meta)?;
            // SEAM-22 INV-KMS-29: the floor only rises, and only for this artifact.
            if rec.min_software.artifact_name != m.min_software.artifact_name
                || rec.min_software.security_version < m.min_software.security_version
            {
                return Err(StoreError::Invalid("min_software"));
            }
            m.min_software = rec.min_software.clone();
            self.put_meta(&mut meta, &m)
        })
    }

    /// Stores the AuSK's private key as the SEK-sealed [`AuskRecord`] at `01 ‖ "ausk" ‖ key_id` (genesis or a new
    /// AuSK): `kms-kwp-ctx-v1` under the current SEK and [`ausk_seal_context`], inside a `kms-store-gcm-v1` value.
    /// Idempotent: a record of the same key is `Ok(false)`.
    ///
    /// # Errors
    /// `Invalid("ausk")` when the key is not pinned; `AlreadyExists("ausk")` for another key under that `key_id`;
    /// `Crypto` when the wrap fails.
    pub fn put_ausk(&self, e: &EntryContext, ausk: &AuskSigner) -> Result<bool, StoreError> {
        let key_id = ausk.key_id();
        if !is_pinned(&self.pinned_keys(), key_id, ausk.public_key()) {
            return Err(StoreError::Invalid("ausk"));
        }
        self.write(e, |txn| {
            let mut t = Self::open_table(txn, Family::Authority)?;
            let key = ausk_key(&key_id);
            if let Some(old) = self.get_in::<AuskRecord>(&t, &key)? {
                return if old.public_key == ausk.public_key() {
                    Ok(false)
                } else {
                    Err(StoreError::AlreadyExists("ausk"))
                };
            }
            let ctx = ausk_seal_context(Id16(*self.authority.as_bytes()), key_id);
            // SEAM-22 INV-KMS-03: the AuSK private key is stored only sealed under the SEK, never in plaintext.
            let (generation, wrapped) = with_current_sek(self.keys.as_ref(), |generation, sek| {
                ausk.seal(sek, &ctx).map(|w| (generation, w))
            })
            .ok_or(StoreError::Crypto)?
            .map_err(|_| StoreError::Crypto)?;
            let rec = AuskRecord {
                key_id,
                sig_alg: SigAlg::EcdsaP384Sha384,
                sek_generation: generation,
                public_key: ausk.public_key().to_vec(),
                wrapped,
            };
            self.put_in(&mut t, &key, &rec)?;
            Ok(true)
        })
    }

    /// Writes a restored authority's revocation floor (S4.14 slice 3; SEAM-22 §3.11 "Restore jump", INV-KMS-32):
    /// every later `RevocationSeq` is above `floor`. Only at a restore's genesis: refused once a floor or any
    /// revocation is stored, and for a zero floor.
    ///
    /// # Errors
    /// `Invalid("floor")` for zero; `AlreadyExists("revocation_floor")` when a floor or a revocation is stored.
    pub fn init_revocation_floor(&self, e: &EntryContext, floor: u64) -> Result<(), StoreError> {
        if floor == 0 {
            return Err(StoreError::Invalid("floor"));
        }
        self.write(e, |txn| {
            let revocations = Self::open_table(txn, Family::Revocation)?;
            if revocations.last().map_err(io)?.is_some() {
                return Err(StoreError::AlreadyExists("revocation_floor"));
            }
            drop(revocations);
            let mut meta = Self::open_table(txn, Family::Meta)?;
            let key = meta_key(META_REVOCATION_FLOOR);
            if meta.get(key.as_slice()).map_err(io)?.is_some() {
                return Err(StoreError::AlreadyExists("revocation_floor"));
            }
            self.put_in(&mut meta, &key, &RevocationFloorRecord { floor })
        })
    }

    /// S4.14 slice 4 (SEAM-22 §3.21 R3, layout 2): writes one namespace's records from a verified bundle section, as
    /// exported, re-sealed under this store's SEK in one entry. Every record must be of a
    /// [`BACKUP_NAMESPACE_FAMILIES`] family, keyed under `scope`, decode as its family's record, sit at the key its
    /// own fields derive (domain, security-domain default, policy, lineage, version) and name this authority in every
    /// key reference; exactly
    /// one is the namespace's domain; none may exist already. A version's seal-nonce log starts afresh. Returns the
    /// number of versions written.
    ///
    /// # Errors
    /// `Invalid` naming the first record that breaks a rule; `AlreadyExists` for a stored key.
    pub fn restore_records(
        &self,
        e: &EntryContext,
        scope: &NamespaceScope,
        records: &[RecordBytes],
    ) -> Result<usize, StoreError> {
        let mut domains = 0usize;
        for r in records {
            let family = BACKUP_NAMESPACE_FAMILIES
                .iter()
                .find(|f| f.code() == r.family)
                .ok_or(StoreError::Invalid("restore record family"))?;
            if !r.key.starts_with(&scope_prefix(*family, scope)) {
                return Err(StoreError::Invalid("restore record outside its namespace"));
            }
            let ok = match family {
                Family::Domain => {
                    let d = NamespaceKeyDomainRecord::from_record_bytes(&r.value)
                        .map_err(StoreError::Record)?;
                    domains += 1;
                    domain_key(&d.scope) == r.key
                        && *d.nrk.authority() == self.authority
                        && *d.nrsk.authority() == self.authority
                }
                Family::SecurityDomain => {
                    let s =
                        crate::state::records::SecurityDomainRecord::from_record_bytes(&r.value)
                            .map_err(StoreError::Record)?;
                    crate::state::families::security_domain_key(scope, &s.security_domain) == r.key
                }
                Family::Policy => {
                    let p =
                        KeyPolicyRecord::from_record_bytes(&r.value).map_err(StoreError::Record)?;
                    policy_key(&p.domain) == r.key && p.domain.scope() == scope
                }
                Family::Lineage => {
                    let l = KeyLineageRecord::from_record_bytes(&r.value)
                        .map_err(StoreError::Record)?;
                    lineage_key(scope, &l.key_id) == r.key && l.domain.scope() == scope
                }
                Family::Version => {
                    let v = KeyVersionRecord::from_record_bytes(&r.value)
                        .map_err(StoreError::Record)?;
                    version_key(scope, v.key.key_id(), v.key.version().get()) == r.key
                        && v.key.domain().scope() == scope
                        && *v.key.authority() == self.authority
                        && v.wrapped_under
                            .as_ref()
                            .is_none_or(|w| *w.authority() == self.authority)
                }
                Family::NamespaceEscrow => {
                    let n =
                        crate::state::records::NamespaceRootsRecord::from_record_bytes(&r.value)
                            .map_err(StoreError::Record)?;
                    crate::state::families::namespace_escrow_key(scope, n.nsk.recovery_generation)
                        == r.key
                        && n.nrk.domain().scope() == scope
                        && *n.nrk.authority() == self.authority
                }
                Family::BucketProfile => BepRecord::from_record_bytes(&r.value)
                    .map(|_| true)
                    .map_err(StoreError::Record)?,
                Family::Assignment => AssignmentRecord::from_record_bytes(&r.value)
                    .map(|_| true)
                    .map_err(StoreError::Record)?,
                _ => false,
            };
            if !ok {
                return Err(StoreError::Invalid("restore record key or authority"));
            }
        }
        if domains != 1 {
            return Err(StoreError::Invalid("restore namespace domain"));
        }
        self.write(e, |txn| {
            let mut versions = 0usize;
            for r in records {
                let family = BACKUP_NAMESPACE_FAMILIES
                    .iter()
                    .find(|f| f.code() == r.family)
                    .copied()
                    .ok_or(StoreError::Invalid("restore record family"))?;
                let mut t = Self::open_table(txn, family)?;
                if t.get(r.key.as_slice()).map_err(io)?.is_some() {
                    return Err(StoreError::AlreadyExists("restore record"));
                }
                // decoded again inside the entry: the value sealed is the value checked
                match family {
                    Family::Domain => self.put_in(
                        &mut t,
                        &r.key,
                        &NamespaceKeyDomainRecord::from_record_bytes(&r.value)
                            .map_err(StoreError::Record)?,
                    )?,
                    Family::SecurityDomain => self.put_in(
                        &mut t,
                        &r.key,
                        &crate::state::records::SecurityDomainRecord::from_record_bytes(&r.value)
                            .map_err(StoreError::Record)?,
                    )?,
                    Family::Policy => self.put_in(
                        &mut t,
                        &r.key,
                        &KeyPolicyRecord::from_record_bytes(&r.value)
                            .map_err(StoreError::Record)?,
                    )?,
                    Family::Lineage => self.put_in(
                        &mut t,
                        &r.key,
                        &KeyLineageRecord::from_record_bytes(&r.value)
                            .map_err(StoreError::Record)?,
                    )?,
                    Family::Version => {
                        let v = KeyVersionRecord::from_record_bytes(&r.value)
                            .map_err(StoreError::Record)?;
                        // SEAM-22 INV-KMS-19: the restored copy's seal nonce starts the version's log
                        self.put_version(
                            txn,
                            &mut t,
                            scope,
                            v.key.key_id(),
                            v.key.version().get(),
                            &v,
                            true,
                        )?;
                        versions += 1;
                    }
                    Family::NamespaceEscrow => self.put_in(
                        &mut t,
                        &r.key,
                        &crate::state::records::NamespaceRootsRecord::from_record_bytes(&r.value)
                            .map_err(StoreError::Record)?,
                    )?,
                    Family::BucketProfile => self.put_in(
                        &mut t,
                        &r.key,
                        &BepRecord::from_record_bytes(&r.value).map_err(StoreError::Record)?,
                    )?,
                    Family::Assignment => self.put_in(
                        &mut t,
                        &r.key,
                        &AssignmentRecord::from_record_bytes(&r.value)
                            .map_err(StoreError::Record)?,
                    )?,
                    _ => return Err(StoreError::Invalid("restore record family")),
                }
            }
            Ok(versions)
        })
    }

    /// `EnsureKeyDomain` with no root material ([`DomainCustody::DecisionOnly`]): creates the namespace's key domain
    /// (`Active`, or `Restoring`/`Staging`). Idempotent: an equal record is `Ok(false)`. A `local-software` domain
    /// goes through [`Store::ensure_key_domain`], which creates its roots or refuses.
    ///
    /// # Errors
    /// `NotFound("authority")`; `Invalid` for a foreign key reference or a creation state; `AlreadyExists` for a
    /// different stored record.
    pub fn ensure_domain(
        &self,
        e: &EntryContext,
        rec: &NamespaceKeyDomainRecord,
    ) -> Result<bool, StoreError> {
        self.check_new_domain(rec)?;
        self.write(e, |txn| self.ensure_domain_in(txn, rec))
    }

    /// [`Store::ensure_domain`]'s checks before its transaction.
    fn check_new_domain(&self, rec: &NamespaceKeyDomainRecord) -> Result<(), StoreError> {
        if *rec.nrk.authority() != self.authority || *rec.nrsk.authority() != self.authority {
            return Err(StoreError::Invalid("authority"));
        }
        let creatable = match (rec.state, rec.restore) {
            (crate::policy::DomainState::Active, None) => true,
            (crate::policy::DomainState::Restoring, Some((_, phase))) => {
                phase == crate::policy::RestorePhase::Staging
            }
            _ => false,
        };
        if !creatable {
            return Err(StoreError::Invalid("state"));
        }
        Ok(())
    }

    /// [`Store::ensure_domain`]'s transaction step: `true` when it wrote the record.
    fn ensure_domain_in(
        &self,
        txn: &WriteTransaction,
        rec: &NamespaceKeyDomainRecord,
    ) -> Result<bool, StoreError> {
        let a = Self::open_table(txn, Family::Authority)?;
        if a.get(authority_key().as_slice()).map_err(io)?.is_none() {
            return Err(StoreError::NotFound("authority"));
        }
        let mut t = Self::open_table(txn, Family::Domain)?;
        let key = domain_key(&rec.scope);
        match self.get_in::<NamespaceKeyDomainRecord>(&t, &key)? {
            Some(existing) if existing == *rec => Ok(false),
            Some(_) => Err(StoreError::AlreadyExists("domain")),
            None => {
                self.put_in(&mut t, &key, rec)?;
                Ok(true)
            }
        }
    }

    /// `PutPolicy`: stores the key policy of its domain; `policy_generation` strictly increases.
    ///
    /// # Errors
    /// `NotFound("domain")`; `Invalid` for a security domain outside the namespace or a generation not above the
    /// stored one.
    pub fn put_policy(&self, e: &EntryContext, rec: &KeyPolicyRecord) -> Result<(), StoreError> {
        self.write(e, |txn| {
            self.require_domain(txn, rec.domain.scope(), rec.domain.security_domain())?;
            let mut t = Self::open_table(txn, Family::Policy)?;
            let key = policy_key(&rec.domain);
            // Policy generations strictly increase (SEAM-22 §3.9); replay and rollback are rejected.
            if let Some(old) = self.get_in::<KeyPolicyRecord>(&t, &key)?
                && old.policy_generation >= rec.policy_generation
            {
                return Err(StoreError::Invalid("policy_generation"));
            }
            self.put_in(&mut t, &key, rec)
        })
    }

    /// Stores a BEP projection of the namespace. A BEP never changes (SEAM-02 INV-DM-13): an equal record is a
    /// no-op, a different one a conflict.
    ///
    /// # Errors
    /// `NotFound("domain")`; `Invalid` for a security domain outside the namespace; `Conflict`.
    pub fn put_bep(
        &self,
        e: &EntryContext,
        scope: &NamespaceScope,
        bep: &BucketEncryptionProfileId,
        rec: &BepRecord,
    ) -> Result<(), StoreError> {
        self.write(e, |txn| {
            self.require_domain(txn, scope, Some(rec.security_domain))?;
            let mut t = Self::open_table(txn, Family::BucketProfile)?;
            let key = bep_key(scope, bep);
            match self.get_in::<BepRecord>(&t, &key)? {
                Some(old) if old == *rec => Ok(()),
                Some(_) => Err(StoreError::Conflict("bep")),
                None => self.put_in(&mut t, &key, rec),
            }
        })
    }

    /// Records (or replaces) an instance's assignment to the namespace, from the agent descriptor.
    ///
    /// # Errors
    /// `NotFound("domain")`.
    pub fn put_assignment(
        &self,
        e: &EntryContext,
        scope: &NamespaceScope,
        node: &NodeId,
        instance: &InstanceId,
        rec: &AssignmentRecord,
    ) -> Result<(), StoreError> {
        self.write(e, |txn| {
            self.require_domain(txn, scope, None)?;
            let mut t = Self::open_table(txn, Family::Assignment)?;
            self.put_in(&mut t, &assignment_key(scope, node, instance), rec)
        })
    }

    /// Removes an instance's assignment (no-op when absent).
    ///
    /// # Errors
    /// `Io`.
    pub fn remove_assignment(
        &self,
        e: &EntryContext,
        scope: &NamespaceScope,
        node: &NodeId,
        instance: &InstanceId,
    ) -> Result<(), StoreError> {
        self.write(e, |txn| {
            let mut t = Self::open_table(txn, Family::Assignment)?;
            t.remove(assignment_key(scope, node, instance).as_slice())
                .map_err(io)?;
            Ok(())
        })
    }

    /// `IngestAdmissionRevocations`: advances the verifier-feed watermark and floors the given admissions, each with
    /// a `RevocationRecord` (SEAM-22 §3.11). Returns the revocation sequence after the entry.
    ///
    /// # Errors
    /// `Invalid` for a feed generation below the stored one or more than [`MAX_FLOORS_PER_INGEST`] floors.
    pub fn ingest_admission_feed(
        &self,
        e: &EntryContext,
        feed: &AdmissionFeedRecord,
        floors: &[(AdmissionId, RevocationReason)],
    ) -> Result<RevocationSeq, StoreError> {
        if floors.len() > MAX_FLOORS_PER_INGEST {
            return Err(StoreError::Invalid("floors"));
        }
        self.write(e, |txn| {
            let mut f31 = Self::open_table(txn, Family::AdmissionFloor)?;
            let mut f30 = Self::open_table(txn, Family::Revocation)?;
            let feed_key = admission_feed_key();
            if let Some(old) = self.get_in::<AdmissionFeedRecord>(&f31, &feed_key)?
                && old.feed_generation > feed.feed_generation
            {
                return Err(StoreError::Invalid("feed_generation"));
            }
            let mut seq = self
                .next_revocation_seq_floored(txn, &f30)?
                .saturating_sub(1);
            for (admission, reason) in floors {
                let key = admission_floor_key(admission);
                if f31.get(key.as_slice()).map_err(io)?.is_some() {
                    continue;
                }
                let floor = AdmissionFloorRecord {
                    reason: *reason,
                    feed_generation: feed.feed_generation,
                };
                self.put_in(&mut f31, &key, &floor)?;
                // SEAM-22 INV-KMS-06: a floored admission is a revocation; every later grant sees it.
                seq = seq
                    .checked_add(1)
                    .ok_or(StoreError::Invalid("revocation_seq"))?;
                let rev = RevocationRecord {
                    revocation_seq: seq,
                    reason: *reason,
                    scope: None,
                    lease_ids: BTreeSet::new(),
                    key: None,
                    purpose: None,
                    admission_id: Some(*admission),
                    recipient: None,
                };
                self.put_in(&mut f30, &revocation_key(seq), &rev)?;
            }
            self.put_in(&mut f31, &feed_key, feed)?;
            Ok(RevocationSeq(seq))
        })
    }

    /// `CreateLineage`: one lineage per key domain, except that a domain's KEK lineage may have one working-key
    /// lineage below it (SEAM-22 §3.4: a working key is per (namespace, domain, purpose) and wrapped under that
    /// purpose's KEK). The domain's current version is unambiguous: the working key's when the domain has one
    /// (a mode-1 lease releases it), otherwise the KEK's.
    ///
    /// # Errors
    /// `NotFound("domain")` or `NotFound("parent")` (a working key's parent must be its own domain's KEK lineage);
    /// `Invalid`; `AlreadyExists("lineage")`; `Conflict` when the domain already has a lineage other than its KEK
    /// under a new working key.
    pub fn create_lineage(&self, e: &EntryContext, c: &LineageCreate) -> Result<(), StoreError> {
        self.write(e, |txn| self.create_lineage_in(txn, e, c))
    }

    /// The body of [`Store::create_lineage`] inside `txn`.
    fn create_lineage_in(
        &self,
        txn: &WriteTransaction,
        e: &EntryContext,
        c: &LineageCreate,
    ) -> Result<(), StoreError> {
        let rec = KeyLineageRecord {
            key_id: c.key_id,
            domain: c.domain,
            class: c.class,
            parent: c.parent,
            provider: c.provider,
            current_active: None,
            next_version: KeyVersion::new(1).map_err(|_| StoreError::Invalid("next_version"))?,
            rotation: c.rotation,
            created: e.audit,
        };
        let scope = *c.domain.scope();
        self.require_domain(txn, &scope, c.domain.security_domain())?;
        let mut t = Self::open_table(txn, Family::Lineage)?;
        let key = lineage_key(&scope, &c.key_id);
        if t.get(key.as_slice()).map_err(io)?.is_some() {
            return Err(StoreError::AlreadyExists("lineage"));
        }
        let prefix = lineage_prefix(&scope);
        let mut parent_ok = c.parent.is_none();
        for item in t.range(prefix.as_slice()..).map_err(io)? {
            let (k, v) = item.map_err(io)?;
            if !k.value().starts_with(&prefix) {
                break;
            }
            let other: KeyLineageRecord = self.open_value(k.value(), v.value())?;
            let parent = other.domain == c.domain
                && other.class == KeyClass::Kek
                && c.class == KeyClass::WorkingKey
                && Some(other.key_id) == c.parent;
            if parent {
                parent_ok = true;
            } else if other.domain == c.domain {
                return Err(StoreError::Conflict("one lineage per key domain"));
            }
        }
        if !parent_ok {
            return Err(StoreError::NotFound("parent"));
        }
        self.put_in(&mut t, &key, &rec)
    }

    /// `AddVersion` (generate or rotate): the lineage's next version, `Active`; the previous `Active` version
    /// becomes `DecryptOnly` in the same transaction. Returns the new version's reference.
    ///
    /// # Errors
    /// `NotFound("lineage")`; `Invalid` for destroyed material or an exhausted version counter.
    pub fn add_version(
        &self,
        e: &EntryContext,
        scope: &NamespaceScope,
        key_id: &KeyId,
        c: &VersionCreate,
    ) -> Result<KeyRef, StoreError> {
        self.write(e, |txn| self.add_version_in(txn, e, scope, key_id, c))
    }

    /// `ListKeys` through `KmsAdmin` (SEAM-22 §3.19 op 0x0228, read-only), in one write transaction that changes no key
    /// state: reads the lineages of `scope` only (the family's key is `13 ‖ tenant ‖ namespace ‖ key_id`, so the range
    /// never leaves the prefix) after `after` (`None`: from the first), at most `limit` of them in `KeyId` byte order,
    /// then persists the admitted `nonce` (SEAM-14 OD-AUZ-27). A namespace without lineages lists none.
    ///
    /// # Errors
    /// `Corrupt` for a record whose key ID does not match its key; [`NonceWriteFailed`]. On any `Err` nothing is
    /// written.
    pub(crate) fn list_keys_admitted<E: From<StoreError> + From<NonceWriteFailed>>(
        &self,
        e: &EntryContext,
        scope: &NamespaceScope,
        after: Option<&KeyId>,
        limit: usize,
        nonce: &AdmittedNonce,
    ) -> Result<KeyListRead, E> {
        self.write_or(e, |txn| {
            let read = {
                let lt = Self::open_table(txn, Family::Lineage)?;
                let prefix = lineage_prefix(scope);
                let start = after.map_or_else(|| prefix.clone(), |k| lineage_key(scope, k));
                let mut lineages = Vec::new();
                let mut more = false;
                for item in lt.range(start.as_slice()..).map_err(io)? {
                    let (k, v) = item.map_err(io)?;
                    let k = k.value();
                    if !k.starts_with(&prefix) {
                        break;
                    }
                    // the cursor itself is not listed again
                    if after.is_some() && k == start.as_slice() {
                        continue;
                    }
                    if lineages.len() == limit {
                        more = true;
                        break;
                    }
                    let rec: KeyLineageRecord = self.open_value(k, v.value())?;
                    if lineage_key(scope, &rec.key_id).as_slice() != k {
                        return Err(StoreError::Corrupt {
                            family: Family::Lineage.code(),
                        }
                        .into());
                    }
                    lineages.push(rec);
                }
                KeyListRead { lineages, more }
            };
            // SEAM-14 OD-AUZ-27: the nonce the op was admitted with commits before its answer leaves
            self.put_admin_nonce(txn, nonce)
                .map_err(|_| NonceWriteFailed)?;
            Ok(read)
        })
    }

    /// `GetKey` through `KmsAdmin` (SEAM-22 §3.19 op 0x0228, read-only), in one write transaction that changes no key
    /// state: reads the lineage under `scope` (another namespace's lineage is `NotFound("lineage")`, like an unknown
    /// one) and its versions above `after`, at most `limit` of them in version order, then persists the admitted `nonce`
    /// (SEAM-14 OD-AUZ-27), so no answer is given for a nonce that is not on disk.
    ///
    /// # Errors
    /// `NotFound("lineage")`; `Corrupt` for a version below `next_version` with no record; [`NonceWriteFailed`]. On any
    /// `Err` nothing is written.
    pub(crate) fn read_key_admitted<E: From<StoreError> + From<NonceWriteFailed>>(
        &self,
        e: &EntryContext,
        scope: &NamespaceScope,
        key_id: &KeyId,
        after: u64,
        limit: usize,
        nonce: &AdmittedNonce,
    ) -> Result<KeyRead, E> {
        self.write_or(e, |txn| {
            let read = {
                let lt = Self::open_table(txn, Family::Lineage)?;
                let lineage: KeyLineageRecord = self
                    .get_in(&lt, &lineage_key(scope, key_id))?
                    .ok_or(StoreError::NotFound("lineage"))?;
                let vt = Self::open_table(txn, Family::Version)?;
                let end = lineage.next_version.get();
                let mut versions = Vec::new();
                let mut v = after.saturating_add(1);
                while v < end && versions.len() < limit {
                    let rec: KeyVersionRecord = self
                        .get_in(&vt, &version_key(scope, key_id, v))?
                        .ok_or(StoreError::Corrupt {
                        family: Family::Version.code(),
                    })?;
                    versions.push(rec);
                    v = v.saturating_add(1);
                }
                KeyRead {
                    lineage,
                    versions,
                    more: v < end,
                }
            };
            // SEAM-14 OD-AUZ-27: the nonce the op was admitted with commits before its answer leaves
            self.put_admin_nonce(txn, nonce)
                .map_err(|_| NonceWriteFailed)?;
            Ok(read)
        })
    }

    /// `RotateKey` through `KmsAdmin` (SEAM-22 §3.7 "Generate / Rotate", op 0x0220), in one write transaction: reads
    /// the lineage under `scope` (another namespace's lineage is `NotFound("lineage")`, like an unknown one), requires
    /// a current `Active` version, asks `material` for the next version's [`VersionCreate`] given that version's
    /// record, then [`Store::add_version`]'s step (the previous version becomes `DecryptOnly`, INV-KMS-20) and the
    /// admitted `nonce`. Returns the new version's reference and the previous version.
    ///
    /// With `dedup` (the request's `request_id` and body digest, family 0x22): a live row of the same digest answers
    /// the rotation it committed and writes only the nonce (no second rotation); the committing rotation writes its
    /// row in the same transaction.
    ///
    /// # Errors
    /// `NotFound("lineage")`; `Conflict("no Active version")`; `Conflict(`[`DEDUP_MISMATCH`]`)`; `material`'s error
    /// (nothing is written); [`Store::add_version`]'s; [`NonceWriteFailed`], and then nothing commits. On any `Err`
    /// nothing is written.
    pub(crate) fn rotate_admitted<E: From<StoreError> + From<NonceWriteFailed>>(
        &self,
        e: &EntryContext,
        scope: &NamespaceScope,
        key_id: &KeyId,
        nonce: &AdmittedNonce,
        dedup: Option<&AdminDedup>,
        material: impl FnOnce(&KeyVersionRecord, &KeyRef) -> Result<VersionCreate, StoreError>,
    ) -> Result<(KeyRef, KeyVersion), E> {
        self.write_or(e, |txn| {
            if let Some(d) = dedup {
                match self.dedup_lookup(txn, e, scope, d)? {
                    None => {}
                    Some(AdminDedupOutcome::Rotated { active, previous }) => {
                        self.put_admin_nonce(txn, nonce)
                            .map_err(|_| NonceWriteFailed)?;
                        return Ok((active, previous));
                    }
                    // the digest covers the op code, so a row of another op never matches it
                    Some(_) => return Err(StoreError::Conflict(DEDUP_MISMATCH).into()),
                }
            }
            let (current, next) = {
                let lt = Self::open_table(txn, Family::Lineage)?;
                let lineage: KeyLineageRecord = self
                    .get_in(&lt, &lineage_key(scope, key_id))?
                    .ok_or(StoreError::NotFound("lineage"))?;
                let v = lineage
                    .current_active
                    .ok_or(StoreError::Conflict("no Active version"))?;
                let vt = Self::open_table(txn, Family::Version)?;
                let rec: KeyVersionRecord = self
                    .get_in(&vt, &version_key(scope, key_id, v.get()))?
                    .ok_or(StoreError::NotFound("current version"))?;
                // the successor's reference, which a custody rule binds into its material's wrap context
                let next = KeyRef::new(
                    self.authority,
                    lineage.domain,
                    *key_id,
                    lineage.next_version,
                );
                ((v, rec), next)
            };
            let c = material(&current.1, &next)?;
            let key = self.add_version_in(txn, e, scope, key_id, &c)?;
            if key != next {
                return Err(StoreError::Invalid("successor reference").into());
            }
            if let Some(d) = dedup {
                let outcome = AdminDedupOutcome::Rotated {
                    active: key,
                    previous: current.0,
                };
                self.dedup_put(txn, e, scope, d, outcome)?;
            }
            // SEAM-14 OD-AUZ-27: the nonce the op was admitted with commits with the op, never after it
            self.put_admin_nonce(txn, nonce)
                .map_err(|_| NonceWriteFailed)?;
            Ok((key, current.0))
        })
    }

    /// The body of [`Store::add_version`] inside `txn`.
    fn add_version_in(
        &self,
        txn: &WriteTransaction,
        e: &EntryContext,
        scope: &NamespaceScope,
        key_id: &KeyId,
        c: &VersionCreate,
    ) -> Result<KeyRef, StoreError> {
        if matches!(c.material, KeyMaterialRef::Destroyed { .. }) {
            return Err(StoreError::Invalid("material"));
        }
        {
            let mut lt = Self::open_table(txn, Family::Lineage)?;
            let mut vt = Self::open_table(txn, Family::Version)?;
            let lkey = lineage_key(scope, key_id);
            let mut lineage: KeyLineageRecord = self
                .get_in(&lt, &lkey)?
                .ok_or(StoreError::NotFound("lineage"))?;
            let v = lineage.next_version;
            let next = v
                .get()
                .checked_add(1)
                .and_then(|n| KeyVersion::new(n).ok())
                .ok_or(StoreError::Invalid("next_version"))?;
            if let Some(prev) = lineage.current_active {
                let pkey = version_key(scope, key_id, prev.get());
                let mut p: KeyVersionRecord = self
                    .get_in(&vt, &pkey)?
                    .ok_or(StoreError::NotFound("current version"))?;
                if p.state != KeyVersionState::Active {
                    return Err(StoreError::Conflict("current version not Active"));
                }
                // SEAM-22 INV-KMS-20: rotation keeps the old version readable (DecryptOnly).
                p.state = KeyVersionState::DecryptOnly;
                // S4.3 C1 (SEAM-22 owner ruling, 16 Nov 2026): the stop time is the entry's qualified time, written
                // with the transition and kept if one is already recorded (the earliest stop wins)
                if p.decrypt_only_since_ms.is_none() {
                    let since = u64::try_from(e.now.upper().as_millis())
                        .ok()
                        .filter(|&ms| ms != 0)
                        .ok_or(StoreError::Invalid("qualified time"))?;
                    p.decrypt_only_since_ms = Some(since);
                }
                p.state_generation = p
                    .state_generation
                    .checked_add(1)
                    .ok_or(StoreError::Invalid("state_generation"))?;
                p.state_stamp = e.stamp;
                self.put_version(txn, &mut vt, scope, key_id, prev.get(), &p, false)?;
            }
            let key = KeyRef::new(self.authority, lineage.domain, *key_id, v);
            let rec = KeyVersionRecord {
                key,
                state: KeyVersionState::Active,
                state_generation: 1,
                material: c.material.clone(),
                wrap_alg: c.wrap_alg,
                wrapped_under: c.wrapped_under,
                created_stamp: e.stamp,
                state_stamp: e.stamp,
                export_permitted: c.export_permitted,
                backup_coverage: None,
                destroy: None,
                decrypt_only_since_ms: None,
            };
            self.put_version(txn, &mut vt, scope, key_id, v.get(), &rec, true)?;
            lineage.current_active = Some(v);
            lineage.next_version = next;
            self.put_in(&mut lt, &lkey, &lineage)?;
            Ok(key)
        }
    }

    /// `TransitionVersion` (SEAM-22 §3.7). Revoke (`Active`/`DecryptOnly` → `Revoked`, with a reason) commits a
    /// `RevocationRecord` at `RevocationSeq + 1` in the same transaction and returns the new sequence; retire and
    /// recover (`DecryptOnly` ↔ `Retired`) return `None`. Reinstatement (dual approval) is refused as `Unsupported`
    /// in this slice, and the destruction states as `Unsupported` here (they move only through
    /// [`Store::destroy_step`], which runs the guards); `Active` → `DecryptOnly` happens only by rotation.
    ///
    /// # Errors
    /// `NotFound("version")`; `IllegalTransition`; `Unsupported`; `Invalid("reason")` for a revoke without one;
    /// `Conflict("destroy intent")` while a destruction is awaiting approvals (cancel it first).
    pub fn transition_version(
        &self,
        e: &EntryContext,
        scope: &NamespaceScope,
        key_id: &KeyId,
        version: KeyVersion,
        to: KeyVersionState,
        reason: Option<RevocationReason>,
    ) -> Result<Option<RevocationSeq>, StoreError> {
        self.write(e, |txn| {
            self.transition_in(txn, e, scope, key_id, version, to, reason)
        })
    }

    /// `RevokeKey` through `KmsAdmin` (SEAM-22 §3.7 "Revoke", op 0x0222): [`Store::transition_version`] to `Revoked`
    /// with `reason`, and the admitted assertion's `nonce`, in one write transaction. The version is read only under
    /// `scope` (another namespace's version is `NotFound("version")`, like an unknown one). With `dedup`, as
    /// [`Store::rotate_admitted`]: a live row of the same digest answers the committed `RevocationSeq` and writes only
    /// the nonce.
    ///
    /// # Errors
    /// `Conflict(`[`DEDUP_MISMATCH`]`)`; [`Store::transition_version`]'s; [`NonceWriteFailed`] when the nonce cannot
    /// be written, and then nothing of the revocation commits (SEAM-14 OD-AUZ-27). On any `Err` nothing is written:
    /// the caller writes the nonce in a transaction of its own ([`Store::record_admin_nonce`]).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn revoke_admitted<E: From<StoreError> + From<NonceWriteFailed>>(
        &self,
        e: &EntryContext,
        scope: &NamespaceScope,
        key_id: &KeyId,
        version: KeyVersion,
        reason: RevocationReason,
        nonce: &AdmittedNonce,
        dedup: Option<&AdminDedup>,
    ) -> Result<RevocationSeq, E> {
        self.write_or(e, |txn| {
            if let Some(d) = dedup {
                match self.dedup_lookup(txn, e, scope, d)? {
                    None => {}
                    Some(AdminDedupOutcome::Revoked { revocation_seq }) => {
                        self.put_admin_nonce(txn, nonce)
                            .map_err(|_| NonceWriteFailed)?;
                        return Ok(RevocationSeq(revocation_seq));
                    }
                    // the digest covers the op code, so a row of another op never matches it
                    Some(_) => return Err(StoreError::Conflict(DEDUP_MISMATCH).into()),
                }
            }
            let seq = self
                .transition_in(
                    txn,
                    e,
                    scope,
                    key_id,
                    version,
                    KeyVersionState::Revoked,
                    Some(reason),
                )?
                .ok_or(StoreError::Invalid("revoke"))?;
            if let Some(d) = dedup {
                let outcome = AdminDedupOutcome::Revoked {
                    revocation_seq: seq.0,
                };
                self.dedup_put(txn, e, scope, d, outcome)?;
            }
            // SEAM-14 OD-AUZ-27: the nonce the op was admitted with commits with the op, never after it
            self.put_admin_nonce(txn, nonce)
                .map_err(|_| NonceWriteFailed)?;
            Ok(seq)
        })
    }

    /// `RetireKey` through `KmsAdmin` (SEAM-22 §3.7 "Retire", op 0x0223): [`Store::transition_version`] to `Retired`
    /// and the admitted assertion's `nonce`, in one write transaction. Only a `DecryptOnly` version retires (the
    /// transition table refuses every other source); it is read only under `scope`.
    ///
    /// # Errors
    /// [`Store::transition_version`]'s; [`NonceWriteFailed`] when the nonce cannot be written, and then nothing
    /// commits. On any `Err` nothing is written.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn retire_admitted<E: From<StoreError> + From<NonceWriteFailed>>(
        &self,
        e: &EntryContext,
        scope: &NamespaceScope,
        key_id: &KeyId,
        version: KeyVersion,
        nonce: &AdmittedNonce,
        quiet: impl FnOnce(Option<u64>) -> bool,
        not_quiet: E,
    ) -> Result<(), E> {
        self.write_or(e, |txn| {
            // only DecryptOnly retires: the table also takes DestroyPending -> Retired (a cancelled destruction)
            let (from, since) = {
                let vt = Self::open_table(txn, Family::Version)?;
                let rec: KeyVersionRecord = self
                    .get_in(&vt, &version_key(scope, key_id, version.get()))?
                    .ok_or(StoreError::NotFound("version"))?;
                (rec.state, rec.decrypt_only_since_ms)
            };
            if from != KeyVersionState::DecryptOnly {
                return Err(StoreError::IllegalTransition {
                    from,
                    to: KeyVersionState::Retired,
                }
                .into());
            }
            // S4.3 C1: the caller's census must post-date every seal the version could still make
            if !quiet(since) {
                return Err(not_quiet);
            }
            self.transition_in(
                txn,
                e,
                scope,
                key_id,
                version,
                KeyVersionState::Retired,
                None,
            )?;
            self.put_admin_nonce(txn, nonce)
                .map_err(|_| NonceWriteFailed)?;
            Ok(())
        })
    }

    /// The body of [`Store::transition_version`] inside `txn`.
    #[allow(clippy::too_many_arguments)]
    fn transition_in(
        &self,
        txn: &WriteTransaction,
        e: &EntryContext,
        scope: &NamespaceScope,
        key_id: &KeyId,
        version: KeyVersion,
        to: KeyVersionState,
        reason: Option<RevocationReason>,
    ) -> Result<Option<RevocationSeq>, StoreError> {
        use KeyVersionState::{Active, DecryptOnly, DestroyPending, Destroyed, Retired, Revoked};
        {
            let mut vt = Self::open_table(txn, Family::Version)?;
            let vkey = version_key(scope, key_id, version.get());
            let mut rec: KeyVersionRecord = self
                .get_in(&vt, &vkey)?
                .ok_or(StoreError::NotFound("version"))?;
            let from = rec.state;
            let revoke = match (from, to) {
                (Active | DecryptOnly, Revoked) => true,
                (DecryptOnly, Retired) | (Retired, DecryptOnly) => false,
                (Revoked, DecryptOnly) => {
                    return Err(StoreError::Unsupported(
                        "reinstate (dual approval, new RevocationSeq): WP-D3-14 task 5",
                    ));
                }
                (Retired | Revoked, DestroyPending)
                | (DestroyPending, Retired)
                | (DestroyPending, Destroyed) => {
                    return Err(StoreError::Unsupported(
                        "destruction runs its guards through Store::destroy_step",
                    ));
                }
                _ => return Err(StoreError::IllegalTransition { from, to }),
            };
            // SEAM-22 INV-KMS-19: a version awaiting destruction approvals changes state only by its cancel.
            if rec.destroy.is_some() {
                return Err(StoreError::Conflict("destroy intent"));
            }
            rec.state = to;
            rec.state_generation = rec
                .state_generation
                .checked_add(1)
                .ok_or(StoreError::Invalid("state_generation"))?;
            rec.state_stamp = e.stamp;
            self.put_version(txn, &mut vt, scope, key_id, version.get(), &rec, false)?;
            if from == Active {
                let mut lt = Self::open_table(txn, Family::Lineage)?;
                let lkey = lineage_key(scope, key_id);
                let mut lineage: KeyLineageRecord = self
                    .get_in(&lt, &lkey)?
                    .ok_or(StoreError::NotFound("lineage"))?;
                if lineage.current_active == Some(version) {
                    lineage.current_active = None;
                    self.put_in(&mut lt, &lkey, &lineage)?;
                }
            }
            if !revoke {
                return Ok(None);
            }
            let reason = reason.ok_or(StoreError::Invalid("reason"))?;
            let mut rt = Self::open_table(txn, Family::Revocation)?;
            let seq = self.next_revocation_seq_floored(txn, &rt)?;
            let rev = RevocationRecord {
                revocation_seq: seq,
                reason,
                scope: Some(*scope),
                lease_ids: BTreeSet::new(),
                key: Some(rec.key),
                purpose: None,
                admission_id: None,
                recipient: None,
            };
            // The version change and its RevocationSeq + 1 commit in one transaction (SEAM-22 §3.7, §3.11).
            self.put_in(&mut rt, &revocation_key(seq), &rev)?;
            Ok(Some(RevocationSeq(seq)))
        }
    }

    /// Records a granted (or renewed) lease, keyed by `(scope, lease_id)`. First removes up to
    /// [`PRUNE_PER_WRITE`] lease records past their removal time (by the entry's time); a lease ID not stored yet is
    /// refused at the cap.
    ///
    /// # Errors
    /// `Invalid` for another authority's key; [`StoreError::LeaseCapReached`] at the cap.
    pub fn record_lease(&self, e: &EntryContext, rec: &LeaseRecord) -> Result<(), StoreError> {
        if *rec.key.authority() != self.authority {
            return Err(StoreError::Invalid("lease.key.authority"));
        }
        self.write(e, |txn| self.record_lease_in(txn, e, rec))
    }

    /// [`Store::record_lease`]'s transaction step (the authority check is the caller's).
    fn record_lease_in(
        &self,
        txn: &WriteTransaction,
        e: &EntryContext,
        rec: &LeaseRecord,
    ) -> Result<(), StoreError> {
        let scope = *rec.key.domain().scope();
        let mut leases = Self::open_table(txn, Family::Lease)?;
        let mut index = Self::open_table(txn, Family::LeaseExpiry)?;
        self.prune(&mut leases, &mut index, &e.now, PRUNE_PER_WRITE)?;
        let key = lease_key(&scope, &rec.lease_id);
        match self.get_in::<LeaseRecord>(&leases, &key)? {
            Some(prior) => {
                let old = lease_expiry_key(lease_remove_at(&prior), &scope, &rec.lease_id);
                index.remove(old.as_slice()).map_err(io)?;
            }
            None => {
                // The lease family never grows past the cap; the refusal is typed, never silent.
                if leases.len().map_err(io)? >= self.max_live_leases {
                    return Err(StoreError::LeaseCapReached {
                        cap: self.max_live_leases,
                    });
                }
            }
        }
        self.put_in(&mut leases, &key, rec)?;
        let idx = lease_expiry_key(lease_remove_at(rec), &scope, &rec.lease_id);
        let empty: &[u8] = &[];
        index.insert(idx.as_slice(), empty).map_err(io)?;
        Ok(())
    }

    /// Removes every lease record past its removal time at the entry's time. Returns how many were removed.
    ///
    /// # Errors
    /// `Io`.
    pub fn sweep_leases(&self, e: &EntryContext) -> Result<u64, StoreError> {
        self.write(e, |txn| {
            let mut leases = Self::open_table(txn, Family::Lease)?;
            let mut index = Self::open_table(txn, Family::LeaseExpiry)?;
            self.prune(&mut leases, &mut index, &e.now, usize::MAX)
        })
    }

    fn prune(
        &self,
        leases: &mut Table<'_, &'static [u8], &'static [u8]>,
        index: &mut Table<'_, &'static [u8], &'static [u8]>,
        now: &QualifiedNow,
        limit: usize,
    ) -> Result<u64, StoreError> {
        let mut doomed: Vec<Vec<u8>> = Vec::new();
        for item in index.iter().map_err(io)? {
            if doomed.len() >= limit {
                break;
            }
            let (k, _) = item.map_err(io)?;
            let k = k.value();
            let at = k
                .get(1..9)
                .and_then(|b| <[u8; 8]>::try_from(b).ok())
                .map(i64_from_ordered)
                .ok_or(StoreError::Corrupt {
                    family: Family::LeaseExpiry.code(),
                })?;
            // Removal only once the qualified lower bound is past the removal time: time can only remove late.
            if !now.definitely_after(UnixMillis::from_millis(at)) {
                break;
            }
            doomed.push(k.to_vec());
        }
        let mut removed = 0u64;
        for k in doomed {
            let tail = k.get(9..).ok_or(StoreError::Corrupt {
                family: Family::LeaseExpiry.code(),
            })?;
            let mut lk = Vec::with_capacity(1 + tail.len());
            lk.push(Family::Lease.code());
            lk.extend_from_slice(tail);
            index.remove(k.as_slice()).map_err(io)?;
            if leases.remove(lk.as_slice()).map_err(io)?.is_some() {
                removed = removed.saturating_add(1);
            }
        }
        Ok(removed)
    }

    // ---- reads ---------------------------------------------------------------------------------------------------

    /// A read snapshot at an entry's log position, for `decide_lease`.
    ///
    /// # Errors
    /// `Io`.
    pub fn view(&self, ctx: ViewContext) -> Result<StoreView<'_>, StoreError> {
        Ok(StoreView {
            store: self,
            rtx: self.db.begin_read().map_err(io)?,
            ctx,
            fault: RefCell::new(None),
            #[cfg(test)]
            inject: None,
        })
    }

    /// Number of stored lease records.
    ///
    /// # Errors
    /// `Io`.
    pub fn lease_count(&self) -> Result<u64, StoreError> {
        let rtx = self.db.begin_read().map_err(io)?;
        rtx.open_table(table(Family::Lease))
            .map_err(io)?
            .len()
            .map_err(io)
    }

    /// Opens and decodes every stored value (SEAM-22 INV-KMS-29: a value of an unknown struct or schema, or one that
    /// does not authenticate, refuses unseal). Returns the number of values checked.
    ///
    /// # Errors
    /// The first [`StoreError::Quarantine`] or [`StoreError::Corrupt`].
    pub fn verify_records(&self) -> Result<u64, StoreError> {
        let rtx = self.db.begin_read().map_err(io)?;
        let mut n = 0u64;
        n = n.saturating_add(self.check_family::<AuthorityRecord>(&rtx, |k| k.len() == 1)?);
        // Every other family-0x01 key is a sealed AuSK whose record names that key.
        let authority = rtx.open_table(table(Family::Authority)).map_err(io)?;
        for item in authority.iter().map_err(io)? {
            let (k, v) = item.map_err(io)?;
            if k.value().len() == 1 {
                continue;
            }
            let rec: AuskRecord = self.open_value(k.value(), v.value())?;
            if ausk_key(&rec.key_id).as_slice() != k.value() {
                return Err(StoreError::Quarantine(FormatRefusal::RecordRefused {
                    family: Family::Authority.code(),
                }));
            }
            n = n.saturating_add(1);
        }
        n = n.saturating_add(self.check_family::<NamespaceKeyDomainRecord>(&rtx, |_| true)?);
        // Family 0x11 is new in WP-M0-20 task 4c slice 2c: a store created before it has no such table. A record must
        // name its own key's security domain.
        n = n.saturating_add(self.verify_security_domains(&rtx)?);
        n = n.saturating_add(self.check_family::<KeyPolicyRecord>(&rtx, |_| true)?);
        n = n.saturating_add(self.check_family::<KeyLineageRecord>(&rtx, |_| true)?);
        n = n.saturating_add(self.check_family::<KeyVersionRecord>(&rtx, |_| true)?);
        // Family 0x1A is new in WP-D3-14 task 6: a store created before it has no such table, which is not an error.
        match rtx.open_table(table(Family::VersionSealLog)) {
            Err(redb::TableError::TableDoesNotExist(_)) => {}
            _ => {
                n = n.saturating_add(self.check_family::<VersionSealLog>(&rtx, |_| true)?);
            }
        }
        // Family 0x15 is new in S4.14 CP-022 slice 1: a store created before it has no such table.
        match rtx.open_table(table(Family::NamespaceEscrow)) {
            Err(redb::TableError::TableDoesNotExist(_)) => {}
            _ => {
                n = n.saturating_add(
                    self.check_family::<crate::state::records::NamespaceRootsRecord>(&rtx, |_| {
                        true
                    })?,
                );
            }
        }
        n = n.saturating_add(self.check_family::<BepRecord>(&rtx, |_| true)?);
        n = n.saturating_add(self.check_family::<AssignmentRecord>(&rtx, |_| true)?);
        n = n.saturating_add(self.check_family::<LeaseRecord>(&rtx, |_| true)?);
        n = n.saturating_add(self.check_family::<RevocationRecord>(&rtx, |_| true)?);
        n = n.saturating_add(self.check_family::<AdmissionFloorRecord>(&rtx, |k| k.len() > 1)?);
        n = n.saturating_add(self.check_family::<AdmissionFeedRecord>(&rtx, |k| k.len() == 1)?);
        // Family 0x41 is new in WP-D3-14 task 6 slice 3b: a store created before it has no such table. Every other
        // key length is refused, and a nonce record must name its own key.
        match rtx.open_table(table(Family::AdminNonce)) {
            Err(redb::TableError::TableDoesNotExist(_)) => {}
            Err(e) => return Err(io(e)),
            Ok(t) => {
                for item in t.iter().map_err(io)? {
                    let (k, v) = item.map_err(io)?;
                    let k = k.value();
                    let ok = match k.len() {
                        1 => {
                            self.open_value::<AdminReplayMark>(k, v.value())?;
                            true
                        }
                        ADMIN_NONCE_KEY_LEN => {
                            let r: AdminNonceRecord = self.open_value(k, v.value())?;
                            admin_nonce_key(r.expires_ms, &r.nonce).as_slice() == k
                        }
                        _ => false,
                    };
                    if !ok {
                        return Err(StoreError::Quarantine(FormatRefusal::RecordRefused {
                            family: Family::AdminNonce.code(),
                        }));
                    }
                    n = n.saturating_add(1);
                }
            }
        }
        // Family 0x22 is new in S4.14 (admin request dedup): a store created before it has no such table.
        match rtx.open_table(table(Family::RequestDedup)) {
            Err(redb::TableError::TableDoesNotExist(_)) => {}
            _ => {
                n = n.saturating_add(self.check_family::<AdminDedupRecord>(&rtx, |_| true)?);
            }
        }
        let idx = rtx.open_table(table(Family::LeaseExpiry)).map_err(io)?;
        for item in idx.iter().map_err(io)? {
            let (k, v) = item.map_err(io)?;
            if k.value().len() != 57 || !v.value().is_empty() {
                return Err(StoreError::Quarantine(FormatRefusal::RecordRefused {
                    family: Family::LeaseExpiry.code(),
                }));
            }
            n = n.saturating_add(1);
        }
        let meta = rtx.open_table(table(Family::Meta)).map_err(io)?;
        self.authenticated_meta(&meta)?;
        for item in meta.iter().map_err(io)? {
            let (k, _) = item.map_err(io)?;
            let floor = k.value() == meta_key(META_REVOCATION_FLOOR).as_slice();
            let known = floor
                || k.value() == meta_key(META_STORE_FORMAT).as_slice()
                || k.value() == meta_key(META_STORE).as_slice()
                || k.value() == meta_key(META_STORE_SIG).as_slice();
            if floor {
                self.revocation_floor_in(&meta)?;
            }
            if !known {
                return Err(StoreError::Quarantine(FormatRefusal::RecordRefused {
                    family: Family::Meta.code(),
                }));
            }
            n = n.saturating_add(1);
        }
        Ok(n)
    }

    fn check_family<R: Record>(
        &self,
        rtx: &ReadTransaction,
        mine: impl Fn(&[u8]) -> bool,
    ) -> Result<u64, StoreError> {
        let t = rtx.open_table(table(R::FAMILY)).map_err(io)?;
        let mut n = 0u64;
        for item in t.iter().map_err(io)? {
            let (k, v) = item.map_err(io)?;
            if mine(k.value()) {
                self.open_value::<R>(k.value(), v.value())?;
                n = n.saturating_add(1);
            }
        }
        Ok(n)
    }
}

/// How long a committed `KmsAdmin` request deduplicates its retries: SEAM-22 §3.10's `RequestDedup` retention.
pub(crate) const ADMIN_DEDUP_TTL_MS: u64 = 10 * 60 * 1000;

/// The conflict of a `request_id` already committed under the same scope with another op or op body.
pub(crate) const DEDUP_MISMATCH: &str = "request_id reused with another op body";

/// A verified `KmsAdmin` request's identity for `RequestDedup` (family 0x22): its `request_id` and the SHA-256 of its
/// op code and op body. Crate-private: only `admin::verify_admin_request` makes one, like [`AdmittedNonce`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AdminDedup {
    /// `KmsAdminRequest.request_id` (16 bytes, never all zero).
    pub request_id: [u8; 16],
    /// SHA-256(op u16 big-endian ‖ op_body).
    pub body_digest: [u8; 32],
}

/// A `KmsAdminAssertion` nonce that passed verification, as the store persists it (family 0x41). Crate-private: only
/// `admin::verify_admin_request` makes one, inside the sealed `VerifiedAdminRequest`, so nothing outside the admin path
/// writes the family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AdmittedNonce {
    /// The assertion's nonce.
    pub nonce: [u8; 16],
    /// Its `issued_at_ms + ttl_ms`.
    pub expires_ms: u64,
    /// The replay cache's high-water time after the verification.
    pub high_water_ms: u64,
}

/// The persisted admin replay state ([`Store::admin_replay_state`]): the high-water time and every live
/// `(nonce, expires_ms)`.
pub(crate) type AdminReplayState = (u64, Vec<([u8; 16], u64)>);

/// The admitted op's nonce could not be written in its transaction: nothing of the op commits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NonceWriteFailed;

/// What op 0x0228 `GetKey` reads ([`Store::read_key_admitted`]): the lineage and one page of its versions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeyRead {
    /// The lineage record.
    pub(crate) lineage: KeyLineageRecord,
    /// Its versions above the asked one, ascending.
    pub(crate) versions: Vec<KeyVersionRecord>,
    /// Versions above the last one listed exist.
    pub(crate) more: bool,
}

/// What op 0x0228 `ListKeys` reads ([`Store::list_keys_admitted`]): one page of a namespace's lineages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeyListRead {
    /// The lineages after the cursor, in `KeyId` byte order.
    pub(crate) lineages: Vec<KeyLineageRecord>,
    /// Lineages after the last one listed exist.
    pub(crate) more: bool,
}

/// What a destruction step reads inside its write transaction (SEAM-22 §3.20).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DestroyRead {
    /// The version record.
    pub record: KeyVersionRecord,
    /// The `destroy_approvals` of the version's key policy; `None` when its key domain has no policy.
    pub destroy_approvals: Option<u8>,
    /// Guard 4's bound from the lease family: the latest `issued_at.upper + ttl` over the namespace's lease records
    /// of this exact version (an overflowing bound reads as `i64::MAX`); `None` when no record names it. Records are
    /// removed only an hour after their bound, so a removed one was certainly not live.
    pub leases_possibly_live_until: Option<UnixMillis>,
}

/// One destruction write (SEAM-22 §3.7 transitions, §3.19 approvals, §3.20 completion). Crate-private: the only
/// public path is `admin::handle_destroy`, which evaluates the guards before choosing a step; the store re-checks
/// state and stage only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DestroyStep {
    /// A `Retired`/`Revoked` version with no intent gets an `AwaitingApprovals` intent; its state is unchanged.
    Await(DestroyIntent),
    /// Records a key admin's approval of the `AwaitingApprovals` intent, or refreshes its expired one.
    Approve {
        /// The approver.
        approver: PrincipalId,
        /// The trusted-time lower bound of the approving entry.
        approved_at: UnixMillis,
    },
    /// `RequestKeyDestruction` executes: `Retired`/`Revoked` → `DestroyPending`, the intent `Cooling` from
    /// `requested_at`, keeping only the `counted` approvals (frozen; they no longer expire).
    Commit {
        /// The trusted-time upper bound of the committing entry.
        requested_at: UnixMillis,
        /// The approvers whose approvals counted at the commit.
        counted: BTreeSet<PrincipalId>,
    },
    /// `CancelKeyDestruction`: an `AwaitingApprovals` intent is dropped (state unchanged); a `Cooling` one returns the
    /// version to its prior state (`Retired` or `Revoked`).
    Cancel,
    /// Completion: `DestroyPending` → `Destroyed`, software material replaced by
    /// [`KeyMaterialRef::Destroyed`] with [`destroy_commitment`], the intent cleared.
    Complete,
}

/// Read size of [`file_contains`].
const SCAN_CHUNK: usize = 1 << 20;

/// Whether the file at `path` holds `needle` anywhere: a raw read in [`SCAN_CHUNK`] pieces, each searched together with
/// the last `needle.len() - 1` bytes of the one before, so no occurrence across a boundary is missed. An empty needle
/// is "present" (nothing proves its absence).
fn file_contains(path: &Path, needle: &[u8]) -> std::io::Result<bool> {
    use std::io::Read;
    let Some(keep) = needle.len().checked_sub(1) else {
        return Ok(true);
    };
    let mut file = std::fs::File::open(path)?;
    let mut chunk = vec![0u8; SCAN_CHUNK];
    let mut window: Vec<u8> = Vec::with_capacity(SCAN_CHUNK + keep);
    loop {
        let n = file.read(&mut chunk)?;
        if n == 0 {
            return Ok(false);
        }
        window.extend_from_slice(chunk.get(..n).unwrap_or(&[]));
        if window.windows(needle.len()).any(|w| w == needle) {
            return Ok(true);
        }
        let consumed = window.len().saturating_sub(keep);
        window.drain(..consumed);
    }
}

/// Domain label of [`destroy_commitment`].
pub const DESTROY_COMMITMENT_LABEL: &[u8] = b"nvstx-kms-destroy-commitment-v1";

/// The commitment a destroyed version keeps (SEAM-22 §3.7 `KeyMaterialRef::Destroyed`; construction chosen here):
/// SHA-256 over `"nvstx-kms-destroy-commitment-v1" ‖ KeyRef v1 bytes ‖ the kms-kwp-ctx-v1 blob`. It is a digest of the
/// wrapped material, never the material, and binds the exact version.
pub fn destroy_commitment(key: &KeyRef, blob: &[u8]) -> [u8; 32] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(DESTROY_COMMITMENT_LABEL);
    ctx.update(&key.to_bytes());
    ctx.update(blob);
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

fn next_generation(rec: &mut KeyVersionRecord, e: &EntryContext) -> Result<(), StoreError> {
    rec.state_generation = rec
        .state_generation
        .checked_add(1)
        .ok_or(StoreError::Invalid("state_generation"))?;
    rec.state_stamp = e.stamp;
    Ok(())
}

/// Applies `step` to the stored record, refusing a step the record's state and intent do not allow.
fn apply_destroy_step(
    mut rec: KeyVersionRecord,
    step: DestroyStep,
    e: &EntryContext,
) -> Result<KeyVersionRecord, StoreError> {
    use KeyVersionState::{DestroyPending, Destroyed, Retired, Revoked};
    let from = rec.state;
    match step {
        DestroyStep::Await(intent) => {
            if !matches!(from, Retired | Revoked) {
                return Err(StoreError::IllegalTransition {
                    from,
                    to: DestroyPending,
                });
            }
            if rec.destroy.is_some() || intent.stage != DestroyStage::AwaitingApprovals {
                return Err(StoreError::Conflict("destroy intent"));
            }
            rec.destroy = Some(intent);
        }
        DestroyStep::Approve {
            approver,
            approved_at,
        } => match rec.destroy.as_mut() {
            Some(i) if i.stage == DestroyStage::AwaitingApprovals => {
                // SEAM-22 INV-KMS-22: an approver differs from the requester (the handler answers KMS_APPROVAL_SELF).
                if approver == i.requester {
                    return Err(StoreError::Invalid("approver"));
                }
                if !i.approvers.contains_key(&approver)
                    && i.approvers.len() >= MAX_DESTROY_APPROVERS
                {
                    return Err(StoreError::Invalid("approvers"));
                }
                // A new approval, or the refresh of an expired one (never deleted, only renewed).
                i.approvers.insert(approver, approved_at);
            }
            _ => return Err(StoreError::Conflict("no destroy intent awaiting approvals")),
        },
        DestroyStep::Commit {
            requested_at,
            counted,
        } => match rec.destroy.as_mut() {
            Some(i)
                if i.stage == DestroyStage::AwaitingApprovals
                    && matches!(from, Retired | Revoked)
                    && counted.iter().all(|a| i.approvers.contains_key(a)) =>
            {
                // SEAM-22 INV-KMS-19: only the approvals that counted at the commit are frozen into the intent.
                i.approvers.retain(|a, _| counted.contains(a));
                i.stage = DestroyStage::Cooling {
                    prior: from,
                    requested_at,
                };
                rec.state = DestroyPending;
                next_generation(&mut rec, e)?;
            }
            _ => {
                return Err(StoreError::IllegalTransition {
                    from,
                    to: DestroyPending,
                });
            }
        },
        DestroyStep::Cancel => match rec.destroy.as_ref().map(|i| i.stage) {
            Some(DestroyStage::AwaitingApprovals) => rec.destroy = None,
            Some(DestroyStage::Cooling { prior, .. }) if from == DestroyPending => {
                // SEAM-22 INV-KMS-19: (§3.7) a cancelled destruction returns to the state it left; a
                // Revoked version stays Revoked (Retired would let RecoverKey bypass ReinstateKey).
                rec.state = prior;
                rec.destroy = None;
                next_generation(&mut rec, e)?;
            }
            _ => return Err(StoreError::Conflict("no destroy intent")),
        },
        DestroyStep::Complete => {
            let cooling = matches!(
                rec.destroy.as_ref().map(|i| i.stage),
                Some(DestroyStage::Cooling { .. })
            );
            if from != DestroyPending || !cooling {
                return Err(StoreError::IllegalTransition {
                    from,
                    to: Destroyed,
                });
            }
            let commitment = match &rec.material {
                KeyMaterialRef::Software { blob } => destroy_commitment(&rec.key, blob),
                KeyMaterialRef::Provider { .. } => {
                    return Err(StoreError::Unsupported(
                        "provider-held material: ProviderOperation::Destroy (CP-022), a later slice",
                    ));
                }
                KeyMaterialRef::Destroyed { .. } => {
                    return Err(StoreError::Conflict("material already destroyed"));
                }
            };
            let old =
                std::mem::replace(&mut rec.material, KeyMaterialRef::Destroyed { commitment });
            if let KeyMaterialRef::Software { blob } = old {
                // SEAM-22 INV-KMS-31: (§3.20) the software blob is replaced by the commitment and its bytes zeroized.
                drop(Zeroizing::new(blob));
            }
            rec.state = Destroyed;
            rec.destroy = None;
            next_generation(&mut rec, e)?;
        }
    }
    Ok(rec)
}

fn seq_from_key(k: &[u8]) -> Result<u64, StoreError> {
    k.get(1..9)
        .and_then(|b| <[u8; 8]>::try_from(b).ok())
        .map(u64::from_be_bytes)
        .ok_or(StoreError::Corrupt {
            family: Family::Revocation.code(),
        })
}

/// Opens the store file in `dir` with redb's read-only handle (no write, no allocator-state rewrite on close).
fn open_read_only(dir: &Path) -> Result<redb::ReadOnlyDatabase, StoreError> {
    let path = dir.join(STORE_FILE);
    // SEAM-22 INV-KMS-06: a deleted store is never mistaken for an empty one.
    if !path.exists() {
        return Err(StoreError::Uninitialized);
    }
    redb::ReadOnlyDatabase::open(path).map_err(io)
}

/// The sealed AuSK of the first pinned ECDSA P-384 key with a stored record, opened into `arena` (after the caller's
/// format guard on the same transaction).
fn unseal_ausk_in(
    rtx: &ReadTransaction,
    opts: &OpenOptions,
    pinned: &[PinnedKey<'_>],
    keys: &dyn SekSource,
    arena: &SecretArena,
) -> Result<AuskSigner, StoreError> {
    let corrupt = StoreError::Corrupt {
        family: Family::Authority.code(),
    };
    for p in pinned
        .iter()
        .filter(|p| p.sig_alg == SigAlg::EcdsaP384Sha384)
    {
        let key = ausk_key(&p.signer_key_id);
        let Some(v) = read_raw(rtx, Family::Authority, &key)? else {
            continue;
        };
        let rec: AuskRecord = open_value_with(&opts.authority_id, keys, &key, &v)?;
        if rec.key_id != p.signer_key_id
            || rec.sig_alg != SigAlg::EcdsaP384Sha384
            || rec.public_key != p.public_key
        {
            return Err(corrupt);
        }
        let ctx = ausk_seal_context(Id16(*opts.authority_id.as_bytes()), rec.key_id);
        let signer = with_sek_generation(keys, rec.sek_generation, |sek| {
            AuskSigner::unseal(arena, rec.key_id, sek, &ctx, &rec.wrapped)
        })
        .ok_or(corrupt.clone())?
        .map_err(|e| e.map_or(corrupt.clone(), StoreError::Signer))?;
        // The unwrapped key must be the pinned one, or its signatures would not verify.
        if signer.public_key() != p.public_key {
            return Err(corrupt);
        }
        return Ok(signer);
    }
    Err(StoreError::NotFound("ausk"))
}

/// One stored value of `R` at `key` in the open table, authenticated and decoded.
fn get_with<R: Record>(
    t: &impl ReadableTable<&'static [u8], &'static [u8]>,
    authority: &KeyAuthorityId,
    keys: &dyn SekSource,
    key: &[u8],
) -> Result<Option<R>, StoreError> {
    match t.get(key).map_err(io)? {
        None => Ok(None),
        Some(v) => open_value_with::<R>(authority, keys, key, v.value()).map(Some),
    }
}

/// The [`BackupSnapshot`] of one read transaction (`meta` already authenticated by the caller's format guard).
/// `family ‖ tenant ‖ namespace`: the key prefix of a namespace's records in every namespace-scoped family.
fn scope_prefix(family: Family, scope: &NamespaceScope) -> Vec<u8> {
    let mut k = domain_key(scope);
    if let Some(b) = k.first_mut() {
        *b = family.code();
    }
    k
}

/// The namespace families a layout-2 section carries and a restore re-seals (S4.14 slice 4). The seal-nonce log
/// (`0x1A`) is rebuilt by the restore; leases (`0x20`, `0x23`) are never exported (`backup-bundle.v1.md` §5).
/// The namespace roots (`0x15`, S4.14 CP-022) travel too: without them a restored `local-software` KEK has no NRK to
/// open under. Their NSK escrow is re-wrapped for the restored epoch by the restore before it reaches the store.
/// The security domains' registered default suites (`0x11`, WP-M0-20 task 4c slice 2c) travel too: without them a
/// restored security domain could be registered again under another suite, and records written under the first would
/// no longer match it (one suite per security domain; XO, 13 Nov 2026).
pub(crate) const BACKUP_NAMESPACE_FAMILIES: [Family; 8] = [
    Family::Domain,
    Family::SecurityDomain,
    Family::Policy,
    Family::Lineage,
    Family::Version,
    Family::NamespaceEscrow,
    Family::BucketProfile,
    Family::Assignment,
];

/// Appends every record of `R`'s family under `scope` (key order) as its DM-CBE plaintext: each is opened and decoded
/// (a value that does not open fails the export), then encoded again, so only a record this release reads leaves.
fn raw_family<R: Record>(
    t: &impl ReadableTable<&'static [u8], &'static [u8]>,
    authority: &KeyAuthorityId,
    keys: &dyn SekSource,
    scope: &NamespaceScope,
    out: &mut Vec<RecordBytes>,
) -> Result<(), StoreError> {
    let prefix = scope_prefix(R::FAMILY, scope);
    for item in t.range(prefix.as_slice()..).map_err(io)? {
        let (k, v) = item.map_err(io)?;
        if !k.value().starts_with(&prefix) {
            break;
        }
        let rec: R = open_value_with(authority, keys, k.value(), v.value())?;
        out.push(RecordBytes {
            family: R::FAMILY.code(),
            key: k.value().to_vec(),
            value: Zeroizing::new(rec.to_record_bytes().map_err(StoreError::Record)?),
        });
    }
    Ok(())
}

fn snapshot_in(
    rtx: &ReadTransaction,
    authority: &KeyAuthorityId,
    keys: &dyn SekSource,
    meta: StoreMetaRecord,
) -> Result<BackupSnapshot, StoreError> {
    let open = |f: Family| rtx.open_table(table(f)).map_err(io);
    let authority_rec =
        get_with::<AuthorityRecord>(&open(Family::Authority)?, authority, keys, &authority_key())?
            .ok_or(StoreError::NotFound("authority"))?;
    let revocation_seq = match open(Family::Revocation)?.last().map_err(io)? {
        None => 0,
        Some((k, _)) => seq_from_key(k.value())?,
    };
    // SEAM-22 INV-KMS-32: a restored store's floor travels in its next bundle
    let floor = get_with::<RevocationFloorRecord>(
        &open(Family::Meta)?,
        authority,
        keys,
        &meta_key(META_REVOCATION_FLOOR),
    )?
    .map_or(0, |r| r.floor);
    let revocation_seq = revocation_seq.max(floor);
    let domains = open(Family::Domain)?;
    let lineages = open(Family::Lineage)?;
    let versions = open(Family::Version)?;
    let mut namespaces = Vec::new();
    // Family 0x10 keys are `10 ‖ tenant ‖ namespace`, so this is (tenant, namespace) ascending.
    for item in domains.iter().map_err(io)? {
        let (k, v) = item.map_err(io)?;
        let domain: NamespaceKeyDomainRecord =
            open_value_with(authority, keys, k.value(), v.value())?;
        if domain_key(&domain.scope).as_slice() != k.value() {
            return Err(StoreError::Corrupt {
                family: Family::Domain.code(),
            });
        }
        let prefix = lineage_prefix(&domain.scope);
        let mut of_ns = Vec::new();
        for item in lineages.range(prefix.as_slice()..).map_err(io)? {
            let (lk, lv) = item.map_err(io)?;
            if !lk.value().starts_with(&prefix) {
                break;
            }
            let lineage: KeyLineageRecord =
                open_value_with(authority, keys, lk.value(), lv.value())?;
            let mut vs = Vec::new();
            // Versions are created 1, 2, ... (Store::add_version) and never removed in this slice.
            for n in 1..lineage.next_version.get() {
                let vk = version_key(&domain.scope, &lineage.key_id, n);
                let rec = get_with::<KeyVersionRecord>(&versions, authority, keys, &vk)?.ok_or(
                    StoreError::Corrupt {
                        family: Family::Version.code(),
                    },
                )?;
                vs.push(rec);
            }
            of_ns.push((lineage, vs));
        }
        let mut records = Vec::new();
        let scope = domain.scope;
        raw_family::<NamespaceKeyDomainRecord>(&domains, authority, keys, &scope, &mut records)?;
        // slice 2c: the registered default suites (a store from before family 0x11 has none)
        match rtx.open_table(table(Family::SecurityDomain)) {
            Err(redb::TableError::TableDoesNotExist(_)) => {}
            t => raw_family::<crate::state::records::SecurityDomainRecord>(
                &t.map_err(io)?,
                authority,
                keys,
                &scope,
                &mut records,
            )?,
        }
        raw_family::<KeyPolicyRecord>(
            &open(Family::Policy)?,
            authority,
            keys,
            &scope,
            &mut records,
        )?;
        raw_family::<KeyLineageRecord>(&lineages, authority, keys, &scope, &mut records)?;
        raw_family::<KeyVersionRecord>(&versions, authority, keys, &scope, &mut records)?;
        // S4.14 CP-022: the namespace roots, so a restored KEK still unwraps (a store from before family 0x15 has none)
        match rtx.open_table(table(Family::NamespaceEscrow)) {
            Err(redb::TableError::TableDoesNotExist(_)) => {}
            t => raw_family::<crate::state::records::NamespaceRootsRecord>(
                &t.map_err(io)?,
                authority,
                keys,
                &scope,
                &mut records,
            )?,
        }
        raw_family::<BepRecord>(
            &open(Family::BucketProfile)?,
            authority,
            keys,
            &scope,
            &mut records,
        )?;
        raw_family::<AssignmentRecord>(
            &open(Family::Assignment)?,
            authority,
            keys,
            &scope,
            &mut records,
        )?;
        namespaces.push(NamespaceSnapshot {
            domain,
            lineages: of_ns,
            records,
        });
    }
    Ok(BackupSnapshot {
        applied: meta.applied,
        meta_min_software: meta.min_software,
        authority: authority_rec,
        revocation_seq,
        namespaces,
    })
}

/// The store state a backup export carries ([`Store::read_for_backup`]). Holds sealed and wrapped material only as
/// stored (no unwrapped key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupSnapshot {
    /// The last applied entry stamp (Meta, authenticated by its AuSK signature); `None` before the first entry.
    pub applied: Option<AuthorityStamp>,
    /// The store's release floor (`Meta/store.min_software`, authenticated by its AuSK signature; INV-KMS-29).
    pub meta_min_software: ReleaseFloor,
    /// The authority record.
    pub authority: AuthorityRecord,
    /// The highest committed `RevocationSeq` (`0` before the first revocation).
    pub revocation_seq: u64,
    /// Every namespace key domain, (tenant, namespace) ascending.
    pub namespaces: Vec<NamespaceSnapshot>,
}

/// One namespace of a [`BackupSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamespaceSnapshot {
    /// Its key-domain record.
    pub domain: NamespaceKeyDomainRecord,
    /// Every lineage of the namespace, `key_id` ascending, each with its versions `1..next_version` in order.
    pub lineages: Vec<(KeyLineageRecord, Vec<KeyVersionRecord>)>,
    /// Every record of the namespace in [`BACKUP_NAMESPACE_FAMILIES`], family then key order (layout 2's tail).
    pub records: Vec<RecordBytes>,
}

/// A read snapshot of the store at one entry's log position: [`StateView`] over persisted state.
///
/// A read that fails (I/O, a value that does not open) is kept in [`StoreView::fault`] and makes
/// [`StateView::read_fault`] true, so `decide_lease` refuses the entry (`KMS_STATE_CORRUPT`) whatever the read
/// answered; the member is then quarantined. The stand-in answers ("absent", "floored", "stale") lean towards refusal
/// where one exists, but no stand-in is relied on: "absent" is what lets an Acquire pass its duplicate check.
pub struct StoreView<'s> {
    store: &'s Store,
    rtx: ReadTransaction,
    ctx: ViewContext,
    fault: RefCell<Option<StoreError>>,
    /// Test-only fault hook: every read of this family fails as an I/O error.
    #[cfg(test)]
    inject: Option<Family>,
}

impl fmt::Debug for StoreView<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoreView")
            .field("ctx", &self.ctx)
            .finish_non_exhaustive()
    }
}

impl StoreView<'_> {
    /// The first read failure of this view, if any.
    pub fn fault(&self) -> Option<StoreError> {
        self.fault.borrow().clone()
    }

    fn note<T>(&self, r: Result<T, StoreError>, deny: T) -> T {
        match r {
            Ok(v) => v,
            Err(e) => {
                let mut f = self.fault.borrow_mut();
                if f.is_none() {
                    *f = Some(e);
                }
                deny
            }
        }
    }

    /// Test-only: every later read of `family` through this view fails as an injected I/O error.
    #[cfg(test)]
    pub(crate) fn inject_read_fault(&mut self, family: Family) {
        self.inject = Some(family);
    }

    /// Every read of the view opens its family's table here.
    fn read_table(
        &self,
        f: Family,
    ) -> Result<redb::ReadOnlyTable<&'static [u8], &'static [u8]>, StoreError> {
        #[cfg(test)]
        if self.inject == Some(f) {
            return Err(StoreError::Io(format!(
                "injected read fault, family {:#04x}",
                f.code()
            )));
        }
        self.rtx.open_table(table(f)).map_err(io)
    }

    fn get<R: Record>(&self, key: &[u8]) -> Result<Option<R>, StoreError> {
        let t = self.read_table(R::FAMILY)?;
        self.store.get_in(&t, key)
    }

    /// The authority record.
    ///
    /// # Errors
    /// `Io`, `Corrupt` or `Quarantine`.
    pub fn authority_record(&self) -> Result<Option<AuthorityRecord>, StoreError> {
        self.get(&authority_key())
    }

    /// A namespace's key-domain record.
    ///
    /// # Errors
    /// As [`StoreView::authority_record`].
    pub fn domain_record(
        &self,
        scope: &NamespaceScope,
    ) -> Result<Option<NamespaceKeyDomainRecord>, StoreError> {
        self.get(&domain_key(scope))
    }

    /// A lineage.
    ///
    /// # Errors
    /// As [`StoreView::authority_record`].
    pub fn lineage(
        &self,
        scope: &NamespaceScope,
        key_id: &KeyId,
    ) -> Result<Option<KeyLineageRecord>, StoreError> {
        self.get(&lineage_key(scope, key_id))
    }

    /// A version record.
    ///
    /// # Errors
    /// As [`StoreView::authority_record`].
    pub fn version_record(
        &self,
        scope: &NamespaceScope,
        key_id: &KeyId,
        version: KeyVersion,
    ) -> Result<Option<KeyVersionRecord>, StoreError> {
        self.get(&version_key(scope, key_id, version.get()))
    }

    /// The revocation record of a sequence number.
    ///
    /// # Errors
    /// As [`StoreView::authority_record`].
    pub fn revocation(&self, seq: u64) -> Result<Option<RevocationRecord>, StoreError> {
        self.get(&revocation_key(seq))
    }

    fn last_revocation_seq(&self) -> Result<u64, StoreError> {
        let t = self.read_table(Family::Revocation)?;
        let last = match t.last().map_err(io)? {
            None => 0,
            Some((k, _)) => seq_from_key(k.value())?,
        };
        let meta = self.read_table(Family::Meta)?;
        // SEAM-22 INV-KMS-32: a restored authority reports at least its floor
        Ok(last.max(self.store.revocation_floor_in(&meta)?))
    }

    fn current_version_of(&self, domain: &KeyDomain) -> Result<Option<VersionView>, StoreError> {
        let scope = domain.scope();
        let prefix = lineage_prefix(scope);
        let t = self.read_table(Family::Lineage)?;
        let mut found: Option<KeyLineageRecord> = None;
        for item in t.range(prefix.as_slice()..).map_err(io)? {
            let (k, v) = item.map_err(io)?;
            if !k.value().starts_with(&prefix) {
                break;
            }
            let lineage: KeyLineageRecord = self.store.open_value(k.value(), v.value())?;
            // A domain has one lineage, or its KEK and one working key below it (Store::create_lineage): the
            // working key's lineage is the domain's current one.
            if lineage.domain == *domain {
                let working = lineage.class == KeyClass::WorkingKey;
                if found.is_none() || working {
                    found = Some(lineage);
                }
                if working {
                    break;
                }
            }
        }
        match found.and_then(|l| l.current_active.map(|cur| (l.key_id, cur))) {
            None => Ok(None),
            Some((key_id, cur)) => Ok(self
                .version_record(scope, &key_id, cur)?
                .map(|r| version_view(&r))),
        }
    }

    fn lb_purposes(&self, scope: &NamespaceScope) -> Result<Vec<KeyPurpose>, StoreError> {
        let prefix = assignment_prefix(scope);
        let t = self.read_table(Family::Assignment)?;
        let mut out = BTreeSet::new();
        for item in t.range(prefix.as_slice()..).map_err(io)? {
            let (k, v) = item.map_err(io)?;
            if !k.value().starts_with(&prefix) {
                break;
            }
            let a: AssignmentRecord = self.store.open_value(k.value(), v.value())?;
            if a.admitted_role == ServiceRole::Lb {
                out.extend(a.lb_purposes);
            }
        }
        Ok(out.into_iter().collect())
    }
}

/// The projection of a key policy that `decide_lease` reads.
fn policy_view(p: KeyPolicyRecord) -> PolicyView {
    PolicyView {
        policy_generation: p.policy_generation,
        allowed_roles: p.allowed_roles,
        modes: p.modes,
        export_permitted: p.export_permitted,
        max_ttl_ms: p.max_ttl_ms,
        required_transport: p.required_transport,
        pool_max_batch: p.pool.max_batch,
    }
}

fn version_view(r: &KeyVersionRecord) -> VersionView {
    VersionView {
        key: r.key,
        state: r.state,
        export_permitted: r.export_permitted,
    }
}

impl StateView for StoreView<'_> {
    fn authority_id(&self) -> KeyAuthorityId {
        self.store.authority
    }

    fn applying(&self) -> (AuthorityStamp, AuditIndex) {
        (self.ctx.entry.stamp, self.ctx.entry.audit)
    }

    fn revocation_seq(&self) -> RevocationSeq {
        // Stand-in 0 on a fault: every revocation counts as later than the issue (u64::MAX would exempt the lease from
        // all of them). decide_lease refuses a faulted view anyway (read_fault).
        RevocationSeq(self.note(self.last_revocation_seq(), 0))
    }

    fn audit_tier(&self) -> AuditReserveTier {
        self.ctx.audit_tier
    }

    fn admission_floored(&self, admission: AdmissionId) -> bool {
        let r = self.read_table(Family::AdmissionFloor).and_then(|t| {
            t.get(admission_floor_key(&admission).as_slice())
                .map(|v| v.is_some())
                .map_err(io)
        });
        self.note(r, true)
    }

    fn admission_feed_valid_until(&self) -> Option<UnixMillis> {
        let r = self.get::<AdmissionFeedRecord>(&admission_feed_key());
        self.note(r, None).map(|f| f.valid_until)
    }

    fn domain(&self, scope: &NamespaceScope) -> Option<DomainView> {
        let d = self.note(self.domain_record(scope), None)?;
        Some(DomainView {
            state: d.state,
            restore_phase: d.restore.map(|(_, phase)| phase),
            security_domains: d.security_domains,
            required_transport: d.required_transport,
        })
    }

    fn policy(&self, domain: &KeyDomain) -> Option<PolicyView> {
        let p = self.note(self.get::<KeyPolicyRecord>(&policy_key(domain)), None)?;
        Some(policy_view(p))
    }

    fn current_version(&self, domain: &KeyDomain) -> Option<VersionView> {
        self.note(self.current_version_of(domain), None)
    }

    fn version(
        &self,
        scope: &NamespaceScope,
        key_id: KeyId,
        version: KeyVersion,
    ) -> Option<VersionView> {
        // SEAM-15 INV-KEY-10: the key is looked up only under the session's namespace prefix.
        let r = self.note(self.version_record(scope, &key_id, version), None)?;
        Some(version_view(&r))
    }

    fn lease(&self, scope: &NamespaceScope, lease_id: LeaseId) -> Option<LeaseRecord> {
        let l = self.note(self.get::<LeaseRecord>(&lease_key(scope, &lease_id)), None)?;
        // A lease is possibly live until the entry's lower bound passes issued_at.upper + ttl (SEAM-22 §3.10); a
        // lease certainly past that is not returned, though its record stays until removal.
        match lease_bound(&l) {
            Some(b) if self.ctx.entry.now.definitely_after(b) => None,
            _ => Some(l),
        }
    }

    fn instance_assigned(&self, scope: &NamespaceScope, recipient: &Recipient) -> bool {
        let key = assignment_key(scope, &recipient.node_id, &recipient.instance_id);
        self.note(self.get::<AssignmentRecord>(&key), None)
            .is_some_and(|a| a.admitted_role == recipient.admitted_role)
    }

    fn lb_configured(&self, scope: &NamespaceScope) -> Vec<KeyPurpose> {
        self.note(self.lb_purposes(scope), Vec::new())
    }

    fn is_restore_target(&self, _scope: &NamespaceScope, _recipient: &Recipient) -> bool {
        // The admitted restore target (SEAM-24 V6) is not stored in this slice (WP-D3-14 task 7): no staging lease.
        false
    }

    fn bep(&self, scope: &NamespaceScope, bep: BucketEncryptionProfileId) -> Option<BepView> {
        let b = self.note(self.get::<BepRecord>(&bep_key(scope, &bep)), None)?;
        Some(BepView {
            security_domain: b.security_domain,
            suite_code: b.suite_code,
            suite_version: b.suite_version,
        })
    }

    fn read_fault(&self) -> bool {
        // SEAM-22 INV-KMS-05: any failed read of this view refuses the entry it decides (`decide_lease`).
        self.fault.borrow().is_some()
    }
}
