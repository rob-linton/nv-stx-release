//! State-store records (SEAM-22 §3.7-§3.12) and their DM-CBE/1 bytes: the plaintext before `kms-store-gcm-v1`.
//!
//! Each record decodes only to a value its rules accept (enum codes, non-zero IDs and generations, bounded counts,
//! sorted sets, the per-record consistency rules below), and every value has exactly one encoding. Where SEAM-22
//! names a field whose own type is not specified yet (`AuthorityPolicy`, `KmsBackupPolicy`, `DestroyIntent`,
//! `ProviderHandleRef`, `RotationSchedule`), this slice's choice is stated at the field and listed for the docs PR.

use std::collections::{BTreeMap, BTreeSet};

use nv_stx_kms_proto::keyref::{KEYREF_LEN, KeyDomain, KeyRef, KeyVersion};
use nv_stx_kms_proto::lease_types::AuthorityStamp;
use nv_stx_kms_proto::registry::{KeyOps, KeyPurpose, KmsClientRole, ReleaseMode};
use nv_stx_locks::UnixMillis;
use nv_stx_types::canon::{Cbe, Reader, Writer};
use nv_stx_types::generation::{KeyPolicyGeneration, RecoveryGeneration};
use nv_stx_types::id::{
    AdmissionId, CustodyProviderId, InstanceId, KeyAuthorityId, KeyHierarchyId, KeyId,
    KmsApprovalId, KmsBackupId, LeaseId, NodeId, PrincipalId, RestoreId, SecurityDomainId,
};
use nv_stx_types::profile::ProfileRef;
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::ServiceRole;

use crate::lease_cbe::LEASE_RECORD_STRUCT_CODE;
use crate::policy::{AuditIndex, DomainState, KeyVersionState, LeaseRecord, RestorePhase};
use crate::seal::manifest::{ReleaseFloor, artifact_name_ok};
use crate::state::codec::{
    Code, Record, RecordError, SCHEMA_V1, SCHEMA_V2, enc, finish, prim, read_seq, reader_for,
    reader_for_versions, seq_len, value, writer_for,
};
use crate::state::families::Family;

/// `AuthorityStamp.term = (authority_epoch << 40) | raft_term` needs `authority_epoch < 2^24` (SEAM-22 §3.11).
pub const AUTHORITY_EPOCH_LIMIT: u32 = 1 << 24;
/// Most shares of an officer set (`shamir-gf256-v1`: `n ≤ 16`).
pub const MAX_OFFICERS: u8 = 16;
/// Most transport profiles an authority admits (chosen: three are registered).
pub const MAX_ADMITTED_TRANSPORT: usize = 8;
/// Most pinned AuSK public keys (chosen: one per algorithm, plus one rollover each).
pub const MAX_AUSK_PUBLIC: u32 = 4;
/// Most security domains of one namespace (chosen).
pub const MAX_SECURITY_DOMAINS: usize = 256;
/// Most role entries of one key policy (one per `KmsClientRole`).
pub const MAX_POLICY_ROLES: u32 = 16;
/// Most signatures on one key policy (ECDSA P-384 in M1, plus ML-DSA-65 in M2).
pub const MAX_POLICY_SIGNATURES: u32 = 2;
/// Most lease IDs one `RevocationRecord` names (chosen).
pub const MAX_REVOKED_LEASES: usize = 1024;
/// Most LB ingress purposes on one assignment (chosen).
pub const MAX_LB_PURPOSES: usize = 16;
/// `kms-kwp-ctx-v1` in the KMS-internal wrap registry (SEAM-22 §3.7); the only `wrap_alg` this slice accepts.
pub const WRAP_ALG_KMS_KWP_CTX_V1: u16 = 0x0101;
/// Largest `pool.max_batch` (SEAM-15 `IssueDekBatch`, count ≤ 256).
pub const MAX_POOL_BATCH: u16 = 256;

// ---------------------------------------------------------------------------------------------------------------
// Enum codes (u16 on the wire, code 0 and unlisted codes refused)

impl Code for DomainState {
    const KIND: &'static str = "DomainState";
    fn code(self) -> u16 {
        u16::from(self as u8)
    }
    fn from_code(code: u16) -> Option<Self> {
        Some(match code {
            1 => DomainState::Active,
            2 => DomainState::Suspended,
            3 => DomainState::Deleting,
            4 => DomainState::Restoring,
            5 => DomainState::Tombstoned,
            _ => return None,
        })
    }
}

impl Code for RestorePhase {
    const KIND: &'static str = "RestorePhase";
    fn code(self) -> u16 {
        u16::from(self as u8)
    }
    fn from_code(code: u16) -> Option<Self> {
        Some(match code {
            1 => RestorePhase::Staging,
            2 => RestorePhase::Promoting,
            _ => return None,
        })
    }
}

impl Code for KeyVersionState {
    const KIND: &'static str = "KeyVersionState";
    fn code(self) -> u16 {
        u16::from(self as u8)
    }
    fn from_code(code: u16) -> Option<Self> {
        Some(match code {
            1 => KeyVersionState::Active,
            2 => KeyVersionState::DecryptOnly,
            3 => KeyVersionState::Retired,
            4 => KeyVersionState::Revoked,
            5 => KeyVersionState::DestroyPending,
            6 => KeyVersionState::Destroyed,
            _ => return None,
        })
    }
}

/// Key class of a lineage (SEAM-22 §3.7).
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyClass {
    /// A key-encryption key (parent: the NRK).
    Kek = 1,
    /// A working key (parent: a KEK lineage).
    WorkingKey = 2,
    /// The namespace root key.
    NamespaceRoot = 3,
    /// The namespace seal key.
    NamespaceSeal = 4,
    /// The namespace record-signing key.
    RecordSigning = 5,
}

impl Code for KeyClass {
    const KIND: &'static str = "KeyClass";
    fn code(self) -> u16 {
        self as u16
    }
    fn from_code(code: u16) -> Option<Self> {
        Some(match code {
            1 => KeyClass::Kek,
            2 => KeyClass::WorkingKey,
            3 => KeyClass::NamespaceRoot,
            4 => KeyClass::NamespaceSeal,
            5 => KeyClass::RecordSigning,
            _ => return None,
        })
    }
}

/// Revocation class of a namespace or policy (SEAM-15 §3.11.3).
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RevocationClass {
    /// `standard`.
    Standard = 1,
    /// `strict`: `confirm_within_ms > 0`.
    Strict = 2,
}

impl Code for RevocationClass {
    const KIND: &'static str = "RevocationClass";
    fn code(self) -> u16 {
        self as u16
    }
    fn from_code(code: u16) -> Option<Self> {
        Some(match code {
            1 => RevocationClass::Standard,
            2 => RevocationClass::Strict,
            _ => return None,
        })
    }
}

/// Why something was revoked (SEAM-22 §3.11). Billing and licence have no code, so they cannot be stored
/// (ADMIN §7 L239; MKT L669).
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RevocationReason {
    /// `security_incident`.
    SecurityIncident = 1,
    /// `key_compromised`.
    KeyCompromised = 2,
    /// `admission_revoked`.
    AdmissionRevoked = 3,
    /// `namespace_suspended`.
    NamespaceSuspended = 4,
    /// `member_removed`.
    MemberRemoved = 5,
    /// `policy_change`.
    PolicyChange = 6,
    /// `operator_request`.
    OperatorRequest = 7,
}

impl Code for RevocationReason {
    const KIND: &'static str = "RevocationReason";
    fn code(self) -> u16 {
        self as u16
    }
    fn from_code(code: u16) -> Option<Self> {
        Some(match code {
            1 => RevocationReason::SecurityIncident,
            2 => RevocationReason::KeyCompromised,
            3 => RevocationReason::AdmissionRevoked,
            4 => RevocationReason::NamespaceSuspended,
            5 => RevocationReason::MemberRemoved,
            6 => RevocationReason::PolicyChange,
            7 => RevocationReason::OperatorRequest,
            _ => return None,
        })
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Shared embedded forms

fn write_keyref(w: &mut Writer, k: &KeyRef) {
    w.raw(&k.to_bytes());
}

fn read_keyref(r: &mut Reader<'_>, field: &'static str) -> Result<KeyRef, RecordError> {
    KeyRef::from_bytes(prim(r.take(KEYREF_LEN))?).map_err(|_| RecordError::Invalid(field))
}

fn write_opt_keyref(w: &mut Writer, k: Option<&KeyRef>) {
    match k {
        None => w.u8(0),
        Some(k) => {
            w.u8(1);
            write_keyref(w, k);
        }
    }
}

fn read_tag(r: &mut Reader<'_>) -> Result<bool, RecordError> {
    match prim(r.u8())? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(RecordError::Malformed),
    }
}

fn read_opt_keyref(r: &mut Reader<'_>, field: &'static str) -> Result<Option<KeyRef>, RecordError> {
    if read_tag(r)? {
        Ok(Some(read_keyref(r, field)?))
    } else {
        Ok(None)
    }
}

fn read_opt<T: Cbe>(r: &mut Reader<'_>, field: &'static str) -> Result<Option<T>, RecordError> {
    if read_tag(r)? {
        Ok(Some(value::<T>(r, field)?))
    } else {
        Ok(None)
    }
}

fn read_version(r: &mut Reader<'_>, field: &'static str) -> Result<KeyVersion, RecordError> {
    KeyVersion::new(prim(r.u64())?).map_err(|_| RecordError::Invalid(field))
}

fn write_release_floor(w: &mut Writer, f: &ReleaseFloor) -> Result<(), RecordError> {
    if !artifact_name_ok(&f.artifact_name) {
        return Err(RecordError::Invalid("min_software.artifact_name"));
    }
    enc(
        w.name8(f.artifact_name.as_bytes()),
        "min_software.artifact_name",
    )?;
    w.u32(f.security_version);
    Ok(())
}

// SEAM-22 INV-KMS-29: `min_software` is the SEAM-19 anti-rollback pair, refused unless its name is well formed.
fn read_release_floor(r: &mut Reader<'_>) -> Result<ReleaseFloor, RecordError> {
    let name = std::str::from_utf8(prim(r.name8())?)
        .ok()
        .filter(|s| artifact_name_ok(s))
        .ok_or(RecordError::Invalid("min_software.artifact_name"))?
        .to_owned();
    Ok(ReleaseFloor {
        artifact_name: name,
        security_version: prim(r.u32())?,
    })
}

fn write_set<'a, T: Cbe + 'a>(
    w: &mut Writer,
    items: impl IntoIterator<Item = &'a T>,
    field: &'static str,
) -> Result<(), RecordError> {
    enc(w.set(items), field)
}

fn read_set<T: Cbe>(r: &mut Reader<'_>, max: usize) -> Result<Vec<T>, RecordError> {
    let v = prim(r.set::<T>())?;
    if v.len() > max {
        return Err(RecordError::Malformed);
    }
    Ok(v)
}

// ---------------------------------------------------------------------------------------------------------------
// 0x2201 AuthorityRecord (family 0x01)

/// The authority's trust domain (SEAM-13): `prod`, or `dev-<id>` with `<id>` of 1-60 bytes `[a-z0-9-]`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TrustDomain(String);

impl TrustDomain {
    /// The production trust domain.
    pub fn production() -> Self {
        TrustDomain("prod".to_owned())
    }

    /// A trust domain from its text.
    ///
    /// # Errors
    /// `Invalid("trust_domain")` for any other spelling.
    pub fn new(s: &str) -> Result<Self, RecordError> {
        let ok = s == "prod"
            || s.strip_prefix("dev-").is_some_and(|id| {
                (1..=60).contains(&id.len())
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            });
        if ok {
            Ok(TrustDomain(s.to_owned()))
        } else {
            Err(RecordError::Invalid("trust_domain"))
        }
    }

    /// The text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The officer set an authority's ARR is split for (SEAM-22 §3.14).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfficerPolicy {
    /// n.
    pub share_count: u8,
    /// k, `1 ≤ k ≤ n ≤ 16` (production `k ≥ 2`, `n ≥ 3` is checked at genesis, not by the codec).
    pub threshold: u8,
    /// The ARR generation the shares belong to.
    pub recovery_generation: RecoveryGeneration,
}

/// `AuthorityRecord` (struct 0x2201, family 0x01; SEAM-22 §3.8).
///
/// v1 carries every §3.8 field whose type SEAM-22 fixes. `defaults` (`AuthorityPolicy`) and `backup`
/// (`KmsBackupPolicy`) have no defined bytes yet and are not in v1; they arrive as schema 2 with §3.9/§3.21.
/// `ausk_public` entries are opaque SPKI DER here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityRecord {
    /// This authority.
    pub authority_id: KeyAuthorityId,
    /// `AuthorityEpoch`, below 2^24.
    pub epoch: u32,
    /// `prod` or `dev-<id>`.
    pub trust_domain: TrustDomain,
    /// Custody profile (§3.2).
    pub custody: ProfileRef,
    /// Admitted client transport profiles, at most 8.
    pub admitted_transport: BTreeSet<ProfileRef>,
    /// Officer set.
    pub officers: OfficerPolicy,
    /// Current `SekGeneration` (non-zero).
    pub sek_generation: u32,
    /// Refuse unseal on an older signed release.
    pub min_software: ReleaseFloor,
    /// Pinned AuSK trust anchors (SPKI DER, each 1..=65 535 bytes), at most 4.
    pub ausk_public: Vec<Vec<u8>>,
    /// The genesis approval.
    pub genesis_approval: KmsApprovalId,
}

impl Record for AuthorityRecord {
    const FAMILY: Family = Family::Authority;
    const STRUCT_CODE: u16 = 0x2201;

    fn to_record_bytes(&self) -> Result<Vec<u8>, RecordError> {
        self.check()?;
        let mut w = writer_for::<Self>();
        self.authority_id.encode(&mut w);
        w.u32(self.epoch);
        enc(w.name8(self.trust_domain.0.as_bytes()), "trust_domain")?;
        self.custody.encode(&mut w);
        write_set(&mut w, &self.admitted_transport, "admitted_transport")?;
        w.u8(self.officers.share_count);
        w.u8(self.officers.threshold);
        self.officers.recovery_generation.encode(&mut w);
        w.u32(self.sek_generation);
        write_release_floor(&mut w, &self.min_software)?;
        w.u32(seq_len(
            self.ausk_public.len(),
            MAX_AUSK_PUBLIC,
            "ausk_public",
        )?);
        for k in &self.ausk_public {
            enc(w.bytes16(k), "ausk_public")?;
        }
        self.genesis_approval.encode(&mut w);
        Ok(w.into_bytes())
    }

    fn from_record_bytes(bytes: &[u8]) -> Result<Self, RecordError> {
        let mut r = reader_for::<Self>(bytes)?;
        let authority_id = value(&mut r, "authority_id")?;
        let epoch = prim(r.u32())?;
        let td = std::str::from_utf8(prim(r.name8())?)
            .map_err(|_| RecordError::Invalid("trust_domain"))?;
        let trust_domain = TrustDomain::new(td)?;
        let custody = value(&mut r, "custody")?;
        let admitted_transport = read_set::<ProfileRef>(&mut r, MAX_ADMITTED_TRANSPORT)?
            .into_iter()
            .collect();
        let officers = OfficerPolicy {
            share_count: prim(r.u8())?,
            threshold: prim(r.u8())?,
            recovery_generation: value(&mut r, "officers.recovery_generation")?,
        };
        let sek_generation = prim(r.u32())?;
        let min_software = read_release_floor(&mut r)?;
        let ausk_public = read_seq(&mut r, MAX_AUSK_PUBLIC, 2, |r| {
            Ok(prim(r.bytes16())?.to_vec())
        })?;
        let genesis_approval = value(&mut r, "genesis_approval")?;
        finish(&r)?;
        let rec = AuthorityRecord {
            authority_id,
            epoch,
            trust_domain,
            custody,
            admitted_transport,
            officers,
            sek_generation,
            min_software,
            ausk_public,
            genesis_approval,
        };
        rec.check()?;
        Ok(rec)
    }
}

impl AuthorityRecord {
    fn check(&self) -> Result<(), RecordError> {
        if self.epoch >= AUTHORITY_EPOCH_LIMIT {
            return Err(RecordError::Invalid("epoch"));
        }
        if self.admitted_transport.len() > MAX_ADMITTED_TRANSPORT {
            return Err(RecordError::Invalid("admitted_transport"));
        }
        let o = &self.officers;
        if o.threshold == 0 || o.threshold > o.share_count || o.share_count > MAX_OFFICERS {
            return Err(RecordError::Invalid("officers"));
        }
        if self.sek_generation == 0 {
            return Err(RecordError::Invalid("sek_generation"));
        }
        if self.ausk_public.iter().any(Vec::is_empty) {
            return Err(RecordError::Invalid("ausk_public"));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 0x2210 NamespaceKeyDomainRecord (family 0x10)

/// `NamespaceKeyDomainRecord` (struct 0x2210, family 0x10; SEAM-22 §3.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamespaceKeyDomainRecord {
    /// Tenant and namespace.
    pub scope: NamespaceScope,
    /// SEAM-03 `encryption_hierarchy_ref`.
    pub hierarchy_id: KeyHierarchyId,
    /// Domain state.
    pub state: DomainState,
    /// Custody profile.
    pub custody: ProfileRef,
    /// Transport profile the namespace requires.
    pub required_transport: ProfileRef,
    /// `standard` or `strict`.
    pub revocation_class: RevocationClass,
    /// The namespace's recovery generation.
    pub recovery_generation: RecoveryGeneration,
    /// The namespace root key (in this scope).
    pub nrk: KeyRef,
    /// The namespace record-signing key (in this scope).
    pub nrsk: KeyRef,
    /// The namespace's security domains, at most 256.
    pub security_domains: BTreeSet<SecurityDomainId>,
    /// Custody provider.
    pub provider: CustodyProviderId,
    /// SEAM-24 restore; `Some` exactly while `Restoring`.
    pub restore: Option<(RestoreId, RestorePhase)>,
    /// K1 index of creation.
    pub created: AuditIndex,
    /// The entry of the last state change.
    pub state_stamp: AuthorityStamp,
}

impl NamespaceKeyDomainRecord {
    fn check(&self) -> Result<(), RecordError> {
        if (self.state == DomainState::Restoring) != self.restore.is_some() {
            return Err(RecordError::Invalid("restore"));
        }
        if *self.nrk.domain().scope() != self.scope {
            return Err(RecordError::Invalid("nrk"));
        }
        if *self.nrsk.domain().scope() != self.scope {
            return Err(RecordError::Invalid("nrsk"));
        }
        if self.security_domains.len() > MAX_SECURITY_DOMAINS {
            return Err(RecordError::Invalid("security_domains"));
        }
        Ok(())
    }
}

impl Record for NamespaceKeyDomainRecord {
    const FAMILY: Family = Family::Domain;
    const STRUCT_CODE: u16 = 0x2210;

    fn to_record_bytes(&self) -> Result<Vec<u8>, RecordError> {
        self.check()?;
        let mut w = writer_for::<Self>();
        self.scope.encode(&mut w);
        self.hierarchy_id.encode(&mut w);
        self.state.write(&mut w);
        self.custody.encode(&mut w);
        self.required_transport.encode(&mut w);
        self.revocation_class.write(&mut w);
        self.recovery_generation.encode(&mut w);
        write_keyref(&mut w, &self.nrk);
        write_keyref(&mut w, &self.nrsk);
        write_set(&mut w, &self.security_domains, "security_domains")?;
        self.provider.encode(&mut w);
        match &self.restore {
            None => w.u8(0),
            Some((id, phase)) => {
                w.u8(1);
                id.encode(&mut w);
                phase.write(&mut w);
            }
        }
        w.u64(self.created.0);
        self.state_stamp.encode(&mut w);
        Ok(w.into_bytes())
    }

    fn from_record_bytes(bytes: &[u8]) -> Result<Self, RecordError> {
        let mut r = reader_for::<Self>(bytes)?;
        let scope = value(&mut r, "scope")?;
        let hierarchy_id = value(&mut r, "hierarchy_id")?;
        let state = DomainState::read(&mut r)?;
        let custody = value(&mut r, "custody")?;
        let required_transport = value(&mut r, "required_transport")?;
        let revocation_class = RevocationClass::read(&mut r)?;
        let recovery_generation = value(&mut r, "recovery_generation")?;
        let nrk = read_keyref(&mut r, "nrk")?;
        let nrsk = read_keyref(&mut r, "nrsk")?;
        let security_domains = read_set::<SecurityDomainId>(&mut r, MAX_SECURITY_DOMAINS)?
            .into_iter()
            .collect();
        let provider = value(&mut r, "provider")?;
        let restore = if read_tag(&mut r)? {
            let id = value::<RestoreId>(&mut r, "restore.restore_id")?;
            Some((id, RestorePhase::read(&mut r)?))
        } else {
            None
        };
        let created = AuditIndex(prim(r.u64())?);
        let state_stamp = value(&mut r, "state_stamp")?;
        finish(&r)?;
        let rec = NamespaceKeyDomainRecord {
            scope,
            hierarchy_id,
            state,
            custody,
            required_transport,
            revocation_class,
            recovery_generation,
            nrk,
            nrsk,
            security_domains,
            provider,
            restore,
            created,
            state_stamp,
        };
        rec.check()?;
        Ok(rec)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 0x2212 key policy (family 0x12)

/// The per-namespace rate limits of a policy (SEAM-22 §3.9 `rate`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyRate {
    /// Leases per second.
    pub leases_per_s: u32,
    /// Remote unwraps per second.
    pub unwraps_per_s: u32,
    /// Burst.
    pub burst: u32,
}

/// The pool parameters of a policy (SEAM-22 §3.9 `pool`, mode 2 only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyPool {
    /// Target pool size.
    pub target: u16,
    /// Refill threshold.
    pub refill_at: u16,
    /// Largest batch, at most 256.
    pub max_batch: u16,
}

/// One signature on a key policy (the SEAM-15 §3.18 entry form).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySignature {
    /// SEAM-15 `SigAlg` code.
    pub sig_alg: u16,
    /// The NRSK key ID.
    pub signer_key_id: KeyId,
    /// The signature bytes (non-empty; verified by the client, opaque here).
    pub signature: Vec<u8>,
}

/// The key policy of one (namespace, security domain, purpose) (struct 0x2212 `SignedKeyPolicy`, family 0x12;
/// SEAM-22 §3.9). `signatures` may be empty until NRSK signing lands (WP-D3-14 task 1); the store reads only the
/// policy fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPolicyRecord {
    /// (scope, security domain or none, purpose).
    pub domain: KeyDomain,
    /// Strictly increasing.
    pub policy_generation: KeyPolicyGeneration,
    /// Client roles with the operations each may request; one entry per role, ascending role code.
    pub allowed_roles: Vec<(KmsClientRole, KeyOps)>,
    /// Release modes.
    pub modes: Vec<ReleaseMode>,
    /// Whether a working key may leave custody (mode 1).
    pub export_permitted: bool,
    /// Every secret in the HSM.
    pub all_secrets_in_hsm: bool,
    /// Longest lease.
    pub max_ttl_ms: u32,
    /// `standard` or `strict`.
    pub revocation_class: RevocationClass,
    /// `strict` requires a value above 0.
    pub confirm_within_ms: u32,
    /// Rate limits.
    pub rate: PolicyRate,
    /// Pool parameters.
    pub pool: PolicyPool,
    /// Transport profile the policy requires.
    pub required_transport: ProfileRef,
    /// SEAM-15 wrap algorithm codes.
    pub wrap_algs: BTreeSet<u16>,
    /// Destroy approvals.
    pub destroy_approvals: u8,
    /// Validity start.
    pub not_before: UnixMillis,
    /// Validity end (not before `not_before`).
    pub not_after: UnixMillis,
    /// NRSK signatures, at most 2.
    pub signatures: Vec<PolicySignature>,
}

impl KeyPolicyRecord {
    fn check(&self) -> Result<(), RecordError> {
        let ascending = self
            .allowed_roles
            .windows(2)
            .all(|w| matches!(w, [a, b] if a.0.code() < b.0.code()));
        if !ascending {
            return Err(RecordError::Invalid("allowed_roles"));
        }
        // `leased-working-key` only if `export_permitted` (SEAM-22 §3.9; [ARCH] MVP §10 L736).
        if self.modes.contains(&ReleaseMode::LeasedWorkingKey) && !self.export_permitted {
            return Err(RecordError::Invalid("modes"));
        }
        if self.revocation_class == RevocationClass::Strict && self.confirm_within_ms == 0 {
            return Err(RecordError::Invalid("confirm_within_ms"));
        }
        if self.pool.max_batch > MAX_POOL_BATCH {
            return Err(RecordError::Invalid("pool.max_batch"));
        }
        if self.not_before > self.not_after {
            return Err(RecordError::Invalid("not_after"));
        }
        if self.signatures.iter().any(|s| s.signature.is_empty()) {
            return Err(RecordError::Invalid("signatures"));
        }
        Ok(())
    }
}

impl Record for KeyPolicyRecord {
    const FAMILY: Family = Family::Policy;
    const STRUCT_CODE: u16 = 0x2212;

    fn to_record_bytes(&self) -> Result<Vec<u8>, RecordError> {
        self.check()?;
        let mut w = writer_for::<Self>();
        self.domain.encode(&mut w);
        self.policy_generation.encode(&mut w);
        w.u32(seq_len(
            self.allowed_roles.len(),
            MAX_POLICY_ROLES,
            "allowed_roles",
        )?);
        for (role, ops) in &self.allowed_roles {
            role.encode(&mut w);
            ops.encode(&mut w);
        }
        write_set(&mut w, &self.modes, "modes")?;
        w.bool(self.export_permitted);
        w.bool(self.all_secrets_in_hsm);
        w.u32(self.max_ttl_ms);
        self.revocation_class.write(&mut w);
        w.u32(self.confirm_within_ms);
        w.u32(self.rate.leases_per_s);
        w.u32(self.rate.unwraps_per_s);
        w.u32(self.rate.burst);
        w.u16(self.pool.target);
        w.u16(self.pool.refill_at);
        w.u16(self.pool.max_batch);
        self.required_transport.encode(&mut w);
        write_set(&mut w, &self.wrap_algs, "wrap_algs")?;
        w.u8(self.destroy_approvals);
        self.not_before.encode(&mut w);
        self.not_after.encode(&mut w);
        w.u32(seq_len(
            self.signatures.len(),
            MAX_POLICY_SIGNATURES,
            "signatures",
        )?);
        for s in &self.signatures {
            w.u16(s.sig_alg);
            s.signer_key_id.encode(&mut w);
            enc(w.bytes16(&s.signature), "signatures")?;
        }
        Ok(w.into_bytes())
    }

    fn from_record_bytes(bytes: &[u8]) -> Result<Self, RecordError> {
        let mut r = reader_for::<Self>(bytes)?;
        let domain = value(&mut r, "domain")?;
        let policy_generation = value(&mut r, "policy_generation")?;
        let allowed_roles = read_seq(&mut r, MAX_POLICY_ROLES, 4, |r| {
            Ok((
                value::<KmsClientRole>(r, "allowed_roles")?,
                value::<KeyOps>(r, "allowed_roles")?,
            ))
        })?;
        let modes = read_set::<ReleaseMode>(&mut r, 3)?;
        let export_permitted = prim(r.bool())?;
        let all_secrets_in_hsm = prim(r.bool())?;
        let max_ttl_ms = prim(r.u32())?;
        let revocation_class = RevocationClass::read(&mut r)?;
        let confirm_within_ms = prim(r.u32())?;
        let rate = PolicyRate {
            leases_per_s: prim(r.u32())?,
            unwraps_per_s: prim(r.u32())?,
            burst: prim(r.u32())?,
        };
        let pool = PolicyPool {
            target: prim(r.u16())?,
            refill_at: prim(r.u16())?,
            max_batch: prim(r.u16())?,
        };
        let required_transport = value(&mut r, "required_transport")?;
        let wrap_algs = read_set::<u16>(&mut r, 16)?.into_iter().collect();
        let destroy_approvals = prim(r.u8())?;
        let not_before = value(&mut r, "not_before")?;
        let not_after = value(&mut r, "not_after")?;
        let signatures = read_seq(&mut r, MAX_POLICY_SIGNATURES, 20, |r| {
            Ok(PolicySignature {
                sig_alg: prim(r.u16())?,
                signer_key_id: value(r, "signatures.signer_key_id")?,
                signature: prim(r.bytes16())?.to_vec(),
            })
        })?;
        finish(&r)?;
        let rec = KeyPolicyRecord {
            domain,
            policy_generation,
            allowed_roles,
            modes,
            export_permitted,
            all_secrets_in_hsm,
            max_ttl_ms,
            revocation_class,
            confirm_within_ms,
            rate,
            pool,
            required_transport,
            wrap_algs,
            destroy_approvals,
            not_before,
            not_after,
            signatures,
        };
        rec.check()?;
        Ok(rec)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 0x2213 KeyLineageRecord (family 0x13)

/// `KeyLineageRecord` (struct 0x2213, family 0x13; SEAM-22 §3.7). `rotation` (`RotationSchedule`, not yet
/// specified) is a period in milliseconds here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyLineageRecord {
    /// The lineage.
    pub key_id: KeyId,
    /// Its domain; never changes.
    pub domain: KeyDomain,
    /// Its class.
    pub class: KeyClass,
    /// The KEK lineage of a working key; `None` for every other class.
    pub parent: Option<KeyId>,
    /// Custody provider; never changes.
    pub provider: CustodyProviderId,
    /// The one `Active` version, if any.
    pub current_active: Option<KeyVersion>,
    /// The next version to create (above every existing one).
    pub next_version: KeyVersion,
    /// Automatic rotation period (ms, non-zero).
    pub rotation: Option<u64>,
    /// K1 index of creation.
    pub created: AuditIndex,
}

impl KeyLineageRecord {
    fn check(&self) -> Result<(), RecordError> {
        if self.parent.is_some() != (self.class == KeyClass::WorkingKey) {
            return Err(RecordError::Invalid("parent"));
        }
        if self.current_active.is_some_and(|v| v >= self.next_version) {
            return Err(RecordError::Invalid("current_active"));
        }
        if self.rotation == Some(0) {
            return Err(RecordError::Invalid("rotation"));
        }
        Ok(())
    }
}

impl Record for KeyLineageRecord {
    const FAMILY: Family = Family::Lineage;
    const STRUCT_CODE: u16 = 0x2213;

    fn to_record_bytes(&self) -> Result<Vec<u8>, RecordError> {
        self.check()?;
        let mut w = writer_for::<Self>();
        self.key_id.encode(&mut w);
        self.domain.encode(&mut w);
        self.class.write(&mut w);
        w.option(self.parent.as_ref());
        self.provider.encode(&mut w);
        w.option(self.current_active.map(KeyVersion::get).as_ref());
        w.u64(self.next_version.get());
        w.option(self.rotation.as_ref());
        w.u64(self.created.0);
        Ok(w.into_bytes())
    }

    fn from_record_bytes(bytes: &[u8]) -> Result<Self, RecordError> {
        let mut r = reader_for::<Self>(bytes)?;
        let key_id = value(&mut r, "key_id")?;
        let domain = value(&mut r, "domain")?;
        let class = KeyClass::read(&mut r)?;
        let parent = read_opt::<KeyId>(&mut r, "parent")?;
        let provider = value(&mut r, "provider")?;
        let current_active = if read_tag(&mut r)? {
            Some(read_version(&mut r, "current_active")?)
        } else {
            None
        };
        let next_version = read_version(&mut r, "next_version")?;
        let rotation = read_opt::<u64>(&mut r, "rotation")?;
        let created = AuditIndex(prim(r.u64())?);
        finish(&r)?;
        let rec = KeyLineageRecord {
            key_id,
            domain,
            class,
            parent,
            provider,
            current_active,
            next_version,
            rotation,
            created,
        };
        rec.check()?;
        Ok(rec)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 0x2214 KeyVersionRecord (family 0x14)

/// Where a version's key material is (SEAM-22 §3.7 `KeyMaterialRef`; codes 1-3 chosen here).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyMaterialRef {
    /// 1: the `kms-kwp-ctx-v1` output (non-empty); the whole value is SEK-sealed besides.
    Software {
        /// Wrapped key bytes.
        blob: Vec<u8>,
    },
    /// 2: a provider handle reference, never key bytes (HSM profile). `handle` is opaque (non-empty) until
    /// `ProviderHandleRef` is specified with CP-022.
    Provider {
        /// The provider.
        provider: CustodyProviderId,
        /// The handle reference.
        handle: Vec<u8>,
    },
    /// 3: tombstone after destruction.
    Destroyed {
        /// Commitment to the destroyed material.
        commitment: [u8; 32],
    },
}

/// Most approvers one [`DestroyIntent`] records (`destroy_approvals` is a `u8`).
pub const MAX_DESTROY_APPROVERS: usize = u8::MAX as usize;

/// Where a destruction stands (SEAM-22 §3.19, §3.20; WP-D3-14 task 6 slice 2, chosen here: SEAM-22 gives
/// `DestroyIntent` no fields).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestroyStage {
    /// 1: `RequestKeyDestruction` found every guard but guard 5 passing; approvals are being collected for this exact
    /// request. The version stays `Retired` or `Revoked` (its prior state is the record's own state).
    AwaitingApprovals,
    /// 2: the intent committed with every guard passing; the version is `DestroyPending` and the cooling period runs.
    Cooling {
        /// The state a cancel returns to: `Retired` or `Revoked`.
        prior: KeyVersionState,
        /// The trusted-time upper bound of the committing entry's `QualifiedNow`, so cooling never ends early.
        requested_at: UnixMillis,
    },
}

const STAGE_AWAITING_APPROVALS: u16 = 1;
const STAGE_COOLING: u16 = 2;

/// `DestroyIntent` (SEAM-22 §3.7 `KeyVersionRecord.destroy`, §3.20): what the guards re-read at every later phase.
///
/// DM-CBE/1, embedded after the `Option` tag `0x01`, in this order: `requester` (16), `reason` (u16, a §3.11
/// [`RevocationReason`] code; billing and licensing have no code, so they can never be stored), `cooling_days` (u32,
/// 1-90), `approvers` (u32 count ≤ 255, then per approver its `PrincipalId` (16) and `approved_at` (i64
/// `UnixMillis`), strictly ascending by ID, never the requester), `stage` (u16: 1 `AwaitingApprovals`; 2 `Cooling`,
/// then `prior` (u16 `KeyVersionState` code, 3 or 4) and `requested_at` (i64 `UnixMillis`)). Unknown codes are refused
/// at decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestroyIntent {
    /// The key admin that requested the destruction.
    pub requester: PrincipalId,
    /// The stated reason (§3.11; guard 8).
    pub reason: RevocationReason,
    /// The cooling period in days (§3.24: 1-90).
    pub cooling_days: u32,
    /// The distinct key admins, other than the requester, that approved this exact request (guard 5), each with the
    /// trusted-time lower bound of its approving entry. While `AwaitingApprovals` an approval counts only until it
    /// expires (§3.19); at the commit the approvals that counted are frozen here for the `Cooling` stage.
    pub approvers: BTreeMap<PrincipalId, UnixMillis>,
    /// Where the destruction stands.
    pub stage: DestroyStage,
}

/// Bytes of one approver entry: the ID and `approved_at`.
const APPROVER_ENTRY_LEN: usize = 16 + 8;

impl DestroyIntent {
    fn check(&self) -> Result<(), RecordError> {
        if !(crate::destroy::COOLING_DAYS_MIN..=crate::destroy::COOLING_DAYS_MAX)
            .contains(&self.cooling_days)
        {
            return Err(RecordError::Invalid("destroy.cooling_days"));
        }
        // SEAM-22 INV-KMS-22: the requester is never one of its own approvers.
        if self.approvers.len() > MAX_DESTROY_APPROVERS
            || self.approvers.contains_key(&self.requester)
        {
            return Err(RecordError::Invalid("destroy.approvers"));
        }
        if let DestroyStage::Cooling { prior, .. } = self.stage
            && !matches!(prior, KeyVersionState::Retired | KeyVersionState::Revoked)
        {
            return Err(RecordError::Invalid("destroy.prior"));
        }
        Ok(())
    }

    fn write(&self, w: &mut Writer) -> Result<(), RecordError> {
        self.check()?;
        self.requester.encode(w);
        self.reason.write(w);
        w.u32(self.cooling_days);
        // A BTreeMap iterates in `PrincipalId` order, which is the byte order of the IDs (SEAM-02 §3.2).
        let count = u32::try_from(self.approvers.len())
            .map_err(|_| RecordError::Invalid("destroy.approvers"))?;
        w.u32(count);
        for (approver, approved_at) in &self.approvers {
            approver.encode(w);
            approved_at.encode(w);
        }
        match self.stage {
            DestroyStage::AwaitingApprovals => w.u16(STAGE_AWAITING_APPROVALS),
            DestroyStage::Cooling {
                prior,
                requested_at,
            } => {
                w.u16(STAGE_COOLING);
                prior.write(w);
                requested_at.encode(w);
            }
        }
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, RecordError> {
        let requester = value(r, "destroy.requester")?;
        let reason = RevocationReason::read(r)?;
        let cooling_days = prim(r.u32())?;
        let max = u32::try_from(MAX_DESTROY_APPROVERS).map_err(|_| RecordError::Malformed)?;
        let entries = read_seq(r, max, APPROVER_ENTRY_LEN, |r| {
            Ok((
                value::<PrincipalId>(r, "destroy.approvers")?,
                value::<UnixMillis>(r, "destroy.approved_at")?,
            ))
        })?;
        // One encoding per value: strictly ascending IDs, so no duplicate and no reordering.
        if entries.windows(2).any(|p| match p {
            [a, b] => a.0 >= b.0,
            _ => false,
        }) {
            return Err(RecordError::Malformed);
        }
        let approvers: BTreeMap<PrincipalId, UnixMillis> = entries.into_iter().collect();
        let stage = match prim(r.u16())? {
            STAGE_AWAITING_APPROVALS => DestroyStage::AwaitingApprovals,
            STAGE_COOLING => DestroyStage::Cooling {
                prior: KeyVersionState::read(r)?,
                requested_at: value(r, "destroy.requested_at")?,
            },
            code => {
                return Err(RecordError::UnknownVariant {
                    kind: "DestroyStage",
                    code,
                });
            }
        };
        let intent = DestroyIntent {
            requester,
            reason,
            cooling_days,
            approvers,
            stage,
        };
        intent.check()?;
        Ok(intent)
    }
}

/// `KeyVersionRecord` (struct 0x2214, family 0x14; SEAM-22 §3.7).
///
/// `destroy` is the [`DestroyIntent`] (`Option` tag, then its bytes). A record is consistent only when `Cooling` ⇔
/// `DestroyPending`, `AwaitingApprovals` ⇒ `Retired` or `Revoked`, and `Destroyed` carries no intent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyVersionRecord {
    /// SEAM-15 `KeyRef v1`.
    pub key: KeyRef,
    /// State.
    pub state: KeyVersionState,
    /// +1 on every transition; starts at 1.
    pub state_generation: u64,
    /// Material reference.
    pub material: KeyMaterialRef,
    /// KMS-internal wrap algorithm (`kms-kwp-ctx-v1` = 0x0101 only).
    pub wrap_alg: u16,
    /// KEK version for a working key; NRK version for a KEK.
    pub wrapped_under: Option<KeyRef>,
    /// The entry that created it.
    pub created_stamp: AuthorityStamp,
    /// The entry of the last transition.
    pub state_stamp: AuthorityStamp,
    /// May be leased as a working key (mode 1).
    pub export_permitted: bool,
    /// First completed KMS backup containing this version (§3.21).
    pub backup_coverage: Option<KmsBackupId>,
    /// The destruction in progress (§3.20), if any.
    pub destroy: Option<DestroyIntent>,
    /// The KMS's qualified trusted time (Unix ms, the interval's upper bound) of the version's `Active` →
    /// `DecryptOnly` transition, written in that transition's transaction and never moved after it (`Recover` and
    /// `Reinstate` keep it: the earliest stop wins). `None` for a version that never made that transition, and for one
    /// read from schema version 1, which did not record it (S4.3 C1, SEAM-22 owner ruling of 16 Nov 2026).
    pub decrypt_only_since_ms: Option<u64>,
}

const MATERIAL_SOFTWARE: u16 = 1;
const MATERIAL_PROVIDER: u16 = 2;
const MATERIAL_DESTROYED: u16 = 3;

impl KeyVersionRecord {
    fn check(&self) -> Result<(), RecordError> {
        if self.state_generation == 0 {
            return Err(RecordError::Invalid("state_generation"));
        }
        let destroyed = matches!(self.material, KeyMaterialRef::Destroyed { .. });
        if destroyed != (self.state == KeyVersionState::Destroyed) {
            return Err(RecordError::Invalid("material"));
        }
        match &self.material {
            KeyMaterialRef::Software { blob } if blob.is_empty() => {
                return Err(RecordError::Invalid("material"));
            }
            KeyMaterialRef::Provider { handle, .. } if handle.is_empty() => {
                return Err(RecordError::Invalid("material"));
            }
            _ => {}
        }
        // SEAM-22 INV-KMS-34: an unknown wrap construction is refused, never guessed.
        if self.wrap_alg != WRAP_ALG_KMS_KWP_CTX_V1 {
            return Err(RecordError::Invalid("wrap_alg"));
        }
        // an Active version has not stopped issuing; a stop at time 0 is no recorded time
        if self.decrypt_only_since_ms == Some(0)
            || (self.state == KeyVersionState::Active && self.decrypt_only_since_ms.is_some())
        {
            return Err(RecordError::Invalid("decrypt_only_since_ms"));
        }
        // SEAM-22 INV-KMS-19: DestroyPending exists only with a committed (Cooling) intent, and an intent only on a
        // version the §3.7 machine lets it describe.
        let consistent = match (&self.destroy, self.state) {
            (None, s) => s != KeyVersionState::DestroyPending,
            (Some(i), KeyVersionState::DestroyPending) => {
                matches!(i.stage, DestroyStage::Cooling { .. })
            }
            (Some(i), KeyVersionState::Retired | KeyVersionState::Revoked) => {
                i.stage == DestroyStage::AwaitingApprovals
            }
            (Some(_), _) => false,
        };
        if !consistent {
            return Err(RecordError::Invalid("destroy"));
        }
        Ok(())
    }
}

impl Record for KeyVersionRecord {
    const FAMILY: Family = Family::Version;
    const STRUCT_CODE: u16 = 0x2214;
    // schema 2 appends `decrypt_only_since_ms`; a schema-1 value still reads, with no stop time
    const SCHEMA_VERSION: u16 = SCHEMA_V2;
    const READ_SCHEMA_VERSIONS: &'static [u16] = &[SCHEMA_V1, SCHEMA_V2];

    fn to_record_bytes(&self) -> Result<Vec<u8>, RecordError> {
        self.check()?;
        let mut w = writer_for::<Self>();
        write_keyref(&mut w, &self.key);
        self.state.write(&mut w);
        w.u64(self.state_generation);
        match &self.material {
            KeyMaterialRef::Software { blob } => {
                w.u16(MATERIAL_SOFTWARE);
                enc(w.bytes16(blob), "material")?;
            }
            KeyMaterialRef::Provider { provider, handle } => {
                w.u16(MATERIAL_PROVIDER);
                provider.encode(&mut w);
                enc(w.bytes16(handle), "material")?;
            }
            KeyMaterialRef::Destroyed { commitment } => {
                w.u16(MATERIAL_DESTROYED);
                w.raw(commitment);
            }
        }
        w.u16(self.wrap_alg);
        write_opt_keyref(&mut w, self.wrapped_under.as_ref());
        self.created_stamp.encode(&mut w);
        self.state_stamp.encode(&mut w);
        w.bool(self.export_permitted);
        w.option(self.backup_coverage.as_ref());
        match &self.destroy {
            None => w.u8(0),
            Some(intent) => {
                w.u8(1);
                intent.write(&mut w)?;
            }
        }
        match self.decrypt_only_since_ms {
            None => w.u8(0),
            Some(ms) => {
                w.u8(1);
                w.u64(ms);
            }
        }
        Ok(w.into_bytes())
    }

    fn from_record_bytes(bytes: &[u8]) -> Result<Self, RecordError> {
        let (mut r, schema) = reader_for_versions::<Self>(bytes)?;
        let key = read_keyref(&mut r, "key")?;
        let state = KeyVersionState::read(&mut r)?;
        let state_generation = prim(r.u64())?;
        let material = match prim(r.u16())? {
            MATERIAL_SOFTWARE => KeyMaterialRef::Software {
                blob: prim(r.bytes16())?.to_vec(),
            },
            MATERIAL_PROVIDER => KeyMaterialRef::Provider {
                provider: value(&mut r, "material.provider")?,
                handle: prim(r.bytes16())?.to_vec(),
            },
            MATERIAL_DESTROYED => KeyMaterialRef::Destroyed {
                commitment: prim(r.array())?,
            },
            code => {
                return Err(RecordError::UnknownVariant {
                    kind: "KeyMaterialRef",
                    code,
                });
            }
        };
        let wrap_alg = prim(r.u16())?;
        let wrapped_under = read_opt_keyref(&mut r, "wrapped_under")?;
        let created_stamp = value(&mut r, "created_stamp")?;
        let state_stamp = value(&mut r, "state_stamp")?;
        let export_permitted = prim(r.bool())?;
        let backup_coverage = read_opt::<KmsBackupId>(&mut r, "backup_coverage")?;
        let destroy = if read_tag(&mut r)? {
            Some(DestroyIntent::read(&mut r)?)
        } else {
            None
        };
        let decrypt_only_since_ms = if schema >= SCHEMA_V2 && read_tag(&mut r)? {
            Some(prim(r.u64())?)
        } else {
            None
        };
        finish(&r)?;
        let rec = KeyVersionRecord {
            key,
            state,
            state_generation,
            material,
            wrap_alg,
            wrapped_under,
            created_stamp,
            state_stamp,
            export_permitted,
            backup_coverage,
            destroy,
            decrypt_only_since_ms,
        };
        rec.check()?;
        Ok(rec)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 0x2215 NamespaceRootsRecord (family 0x15): chosen here (S4.14 CP-022 slice 1)

/// A namespace's software-custody roots under one ARR generation (struct 0x2215, family 0x15; chosen here, SEAM-22
/// §3.4 hierarchy table): the NSK escrowed under ARR and the NRK sealed under the NSK. Neither secret is readable
/// with the SEK alone (SEAM-22 INV-KMS-36): the NSK needs ARR, which only genesis and unseal hold, and the NRK needs
/// the NSK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamespaceRootsRecord {
    /// `EscrowRecord` (0x2205): scope `Namespace`, kind NSK, `kms-kwp-ctx-v1(ARR, EscrowContext{Nsk}, NSK)`.
    pub nsk: crate::seal::manifest::EscrowRecord,
    /// The NRK version these bytes seal: the domain record's `nrk`.
    pub nrk: KeyRef,
    /// `kms-kwp-ctx-v1(NSK, SealContext{key_class NamespaceRoot (3), nrk, hierarchy, recovery_generation}, NRK)`.
    pub nrk_sealed: [u8; crate::seal::manifest::WRAPPED_LEN],
    /// `HMAC-SHA-256(NRK, "nvstx-kms-commit-v1" ‖ SealContext)`: checked after every unseal.
    pub nrk_commitment: [u8; 32],
}

impl NamespaceRootsRecord {
    fn check(&self) -> Result<(), RecordError> {
        use crate::seal::manifest::{EscrowScope, SecretKind};
        // SEAM-22 INV-KMS-04: the escrow and the sealed NRK name one namespace, the NSK's own
        match (self.nsk.secret_kind, self.nsk.scope) {
            (SecretKind::Nsk, EscrowScope::Namespace(s)) if s == *self.nrk.domain().scope() => {
                Ok(())
            }
            _ => Err(RecordError::Invalid("nsk")),
        }
    }
}

impl Record for NamespaceRootsRecord {
    const FAMILY: Family = Family::NamespaceEscrow;
    const STRUCT_CODE: u16 = 0x2215;

    fn to_record_bytes(&self) -> Result<Vec<u8>, RecordError> {
        self.check()?;
        let nsk = self
            .nsk
            .to_cbe_bytes()
            .map_err(|_| RecordError::Invalid("nsk"))?;
        let mut w = writer_for::<Self>();
        enc(w.bytes16(&nsk), "nsk")?;
        write_keyref(&mut w, &self.nrk);
        w.raw(&self.nrk_sealed);
        w.raw(&self.nrk_commitment);
        Ok(w.into_bytes())
    }

    fn from_record_bytes(bytes: &[u8]) -> Result<Self, RecordError> {
        let mut r = reader_for::<Self>(bytes)?;
        let nsk = crate::seal::manifest::EscrowRecord::from_cbe_bytes(prim(r.bytes16())?)
            .map_err(|_| RecordError::Invalid("nsk"))?;
        let nrk = read_keyref(&mut r, "nrk")?;
        let nrk_sealed = prim(r.array())?;
        let nrk_commitment = prim(r.array())?;
        finish(&r)?;
        let rec = NamespaceRootsRecord {
            nsk,
            nrk,
            nrk_sealed,
            nrk_commitment,
        };
        rec.check()?;
        Ok(rec)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 0x221A VersionSealLog (family 0x1A): chosen here

/// Most seal nonces one [`VersionSealLog`] holds; a write beyond it marks the log incomplete.
pub const MAX_SEAL_NONCES: usize = 1024;

/// The `kms-store-gcm-v1` nonces of every write of one version's record while it held key material (struct 0x221A,
/// family 0x1A; chosen here, WP-D3-14 task 6). A destruction reports the material erased only when the log is complete
/// and none of these nonces is left in the store file (SEAM-22 §3.20 `erasure_state`). It holds only nonces: no
/// ciphertext and nothing derived from a key. Its own value is SEK-sealed, so the nonces never appear in the clear.
///
/// DM-CBE/1: `complete` (bool), then a u32 count ≤ [`MAX_SEAL_NONCES`] and the 12-byte nonces in write order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionSealLog {
    /// Every write of the version's record since it was created is listed. False for a version created before the
    /// log existed (its log starts at its first later write) and after an overflow.
    pub complete: bool,
    /// The nonces, in write order.
    pub nonces: Vec<[u8; 12]>,
}

impl VersionSealLog {
    /// The log of a version created now: complete and empty.
    pub fn created() -> Self {
        VersionSealLog {
            complete: true,
            nonces: Vec::new(),
        }
    }

    /// The log of a version written before the log existed: its earlier writes are unknown, so it is incomplete.
    pub fn legacy() -> Self {
        VersionSealLog {
            complete: false,
            nonces: Vec::new(),
        }
    }

    /// Records the nonce of one write. At [`MAX_SEAL_NONCES`] the log is marked incomplete instead: an entry is never
    /// dropped silently.
    pub fn record(&mut self, nonce: [u8; 12]) {
        if self.nonces.len() >= MAX_SEAL_NONCES {
            self.complete = false;
        } else {
            self.nonces.push(nonce);
        }
    }
}

impl Record for VersionSealLog {
    const FAMILY: Family = Family::VersionSealLog;
    const STRUCT_CODE: u16 = 0x221A;

    fn to_record_bytes(&self) -> Result<Vec<u8>, RecordError> {
        let count = seq_len(
            self.nonces.len(),
            u32::try_from(MAX_SEAL_NONCES).unwrap_or(u32::MAX),
            "nonces",
        )?;
        let mut w = writer_for::<Self>();
        w.bool(self.complete);
        w.u32(count);
        for n in &self.nonces {
            w.raw(n);
        }
        Ok(w.into_bytes())
    }

    fn from_record_bytes(bytes: &[u8]) -> Result<Self, RecordError> {
        let mut r = reader_for::<Self>(bytes)?;
        let complete = prim(r.bool())?;
        let max = u32::try_from(MAX_SEAL_NONCES).map_err(|_| RecordError::Malformed)?;
        let nonces = read_seq(&mut r, max, 12, |r| prim(r.array::<12>()))?;
        finish(&r)?;
        Ok(VersionSealLog { complete, nonces })
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 0x2218 BEP projection (family 0x18) and 0x2219 assignment (family 0x19): chosen here

/// The `BucketEncryptionProfile` projection (SEAM-02 §3.10) pool batches and remote unwraps are checked against
/// (struct 0x2218, family 0x18; chosen here). The BEP ID is the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BepRecord {
    /// The security domain the profile is bound to.
    pub security_domain: SecurityDomainId,
    /// Record encryption suite code (`ReprTag.code`; 0x0000 refused, `none` 0x0201 stored and refused by
    /// `decide_lease`).
    pub suite_code: u16,
    /// Record encryption suite version (`ReprTag.version`).
    pub suite_version: u16,
}

impl Record for BepRecord {
    const FAMILY: Family = Family::BucketProfile;
    const STRUCT_CODE: u16 = 0x2218;

    fn to_record_bytes(&self) -> Result<Vec<u8>, RecordError> {
        // SEAM-02 INV-DM-14: representation code 0x0000 is invalid in every family.
        if self.suite_code == 0 {
            return Err(RecordError::Invalid("suite_code"));
        }
        let mut w = writer_for::<Self>();
        self.security_domain.encode(&mut w);
        w.u16(self.suite_code);
        w.u16(self.suite_version);
        Ok(w.into_bytes())
    }

    fn from_record_bytes(bytes: &[u8]) -> Result<Self, RecordError> {
        let mut r = reader_for::<Self>(bytes)?;
        let security_domain = value(&mut r, "security_domain")?;
        let suite_code = prim(r.u16())?;
        let suite_version = prim(r.u16())?;
        finish(&r)?;
        if suite_code == 0 {
            return Err(RecordError::Invalid("suite_code"));
        }
        Ok(BepRecord {
            security_domain,
            suite_code,
            suite_version,
        })
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 0x2211 SecurityDomainRecord (family 0x11): SEAM-22 §3.12 names the family and struct; the value is chosen here

/// The `ReprTag` code of the record encryption suite `none` (SEAM-02 §3.11).
const SUITE_NONE: u16 = 0x0201;

/// One security domain of a namespace and its registered default suite (struct 0x2211, family 0x11; WP-M0-20 task 4c
/// slice 2c). Written only by `KmsAdmin` op 0x0201; never changed once written (a different suite is a conflict). A
/// first-use BEP is created only at this suite, for this security domain, in this namespace.
///
/// DM-CBE/1: the security domain (it repeats the key's, and a value under another key is refused), then the suite code
/// and version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityDomainRecord {
    /// The security domain.
    pub security_domain: SecurityDomainId,
    /// The registered default record encryption suite (`ReprTag.code`): never 0x0000 or `none` (0x0201).
    pub suite_code: u16,
    /// Its version (`ReprTag.version`).
    pub suite_version: u16,
}

impl SecurityDomainRecord {
    fn check(&self) -> Result<(), RecordError> {
        // SEAM-02 INV-DM-14: 0x0000 is invalid in every family; SEAM-15 INV-KEY-01: `none` is never a key-using default
        if matches!(self.suite_code, 0 | SUITE_NONE) {
            return Err(RecordError::Invalid("suite_code"));
        }
        Ok(())
    }
}

impl Record for SecurityDomainRecord {
    const FAMILY: Family = Family::SecurityDomain;
    const STRUCT_CODE: u16 = 0x2211;

    fn to_record_bytes(&self) -> Result<Vec<u8>, RecordError> {
        self.check()?;
        let mut w = writer_for::<Self>();
        self.security_domain.encode(&mut w);
        w.u16(self.suite_code);
        w.u16(self.suite_version);
        Ok(w.into_bytes())
    }

    fn from_record_bytes(bytes: &[u8]) -> Result<Self, RecordError> {
        let mut r = reader_for::<Self>(bytes)?;
        let security_domain = value(&mut r, "security_domain")?;
        let suite_code = prim(r.u16())?;
        let suite_version = prim(r.u16())?;
        finish(&r)?;
        let rec = SecurityDomainRecord {
            security_domain,
            suite_code,
            suite_version,
        };
        rec.check()?;
        Ok(rec)
    }
}

/// An instance assigned to a namespace, from the agent descriptor (SEAM-22 §3.10 row 4; struct 0x2219, family 0x19;
/// chosen here). The node and instance IDs are the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssignmentRecord {
    /// The SEAM-02 role the instance runs as.
    pub admitted_role: ServiceRole,
    /// The LB's configured ingress purposes (SEAM-15 §3.20); empty for every other role.
    pub lb_purposes: BTreeSet<KeyPurpose>,
}

impl Record for AssignmentRecord {
    const FAMILY: Family = Family::Assignment;
    const STRUCT_CODE: u16 = 0x2219;

    fn to_record_bytes(&self) -> Result<Vec<u8>, RecordError> {
        self.check()?;
        let mut w = writer_for::<Self>();
        self.admitted_role.encode(&mut w);
        write_set(&mut w, &self.lb_purposes, "lb_purposes")?;
        Ok(w.into_bytes())
    }

    fn from_record_bytes(bytes: &[u8]) -> Result<Self, RecordError> {
        let mut r = reader_for::<Self>(bytes)?;
        let admitted_role = value(&mut r, "admitted_role")?;
        let lb_purposes = read_set::<KeyPurpose>(&mut r, MAX_LB_PURPOSES)?
            .into_iter()
            .collect();
        finish(&r)?;
        let rec = AssignmentRecord {
            admitted_role,
            lb_purposes,
        };
        rec.check()?;
        Ok(rec)
    }
}

impl AssignmentRecord {
    fn check(&self) -> Result<(), RecordError> {
        // SEAM-15 INV-KEY-09: only an LB instance carries ingress purposes.
        if !self.lb_purposes.is_empty() && self.admitted_role != ServiceRole::Lb {
            return Err(RecordError::Invalid("lb_purposes"));
        }
        if self.lb_purposes.len() > MAX_LB_PURPOSES {
            return Err(RecordError::Invalid("lb_purposes"));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 0x2220 LeaseRecord (family 0x20): the lease_cbe bytes

impl Record for LeaseRecord {
    const FAMILY: Family = Family::Lease;
    const STRUCT_CODE: u16 = LEASE_RECORD_STRUCT_CODE;

    fn to_record_bytes(&self) -> Result<Vec<u8>, RecordError> {
        Ok(self.to_cbe_bytes())
    }

    fn from_record_bytes(bytes: &[u8]) -> Result<Self, RecordError> {
        Ok(LeaseRecord::from_cbe_bytes(bytes)?)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 0x2230 RevocationRecord (family 0x30)

/// `RevocationRecord` (struct 0x2230, family 0x30; SEAM-22 §3.11): commits `RevocationSeq + 1` and names what it
/// revokes. At least one target is present; `lease_ids` need `scope`, and `key` lies in `scope`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationRecord {
    /// The sequence this record commits (non-zero; the key).
    pub revocation_seq: u64,
    /// Why.
    pub reason: RevocationReason,
    /// The namespace.
    pub scope: Option<NamespaceScope>,
    /// Leases revoked, at most 1024.
    pub lease_ids: BTreeSet<LeaseId>,
    /// A key version revoked.
    pub key: Option<KeyRef>,
    /// A purpose revoked.
    pub purpose: Option<KeyPurpose>,
    /// An admission revoked.
    pub admission_id: Option<AdmissionId>,
    /// A recipient instance revoked.
    pub recipient: Option<(NodeId, InstanceId)>,
}

impl RevocationRecord {
    fn check(&self) -> Result<(), RecordError> {
        if self.revocation_seq == 0 {
            return Err(RecordError::Invalid("revocation_seq"));
        }
        if self.lease_ids.len() > MAX_REVOKED_LEASES {
            return Err(RecordError::Invalid("lease_ids"));
        }
        if !self.lease_ids.is_empty() && self.scope.is_none() {
            return Err(RecordError::Invalid("lease_ids"));
        }
        if let (Some(k), Some(s)) = (&self.key, &self.scope)
            && k.domain().scope() != s
        {
            return Err(RecordError::Invalid("key"));
        }
        let any = self.scope.is_some()
            || self.key.is_some()
            || self.admission_id.is_some()
            || self.recipient.is_some();
        if !any {
            return Err(RecordError::Invalid("target"));
        }
        Ok(())
    }
}

impl Record for RevocationRecord {
    const FAMILY: Family = Family::Revocation;
    const STRUCT_CODE: u16 = 0x2230;

    fn to_record_bytes(&self) -> Result<Vec<u8>, RecordError> {
        self.check()?;
        let mut w = writer_for::<Self>();
        w.u64(self.revocation_seq);
        self.reason.write(&mut w);
        w.option(self.scope.as_ref());
        write_set(&mut w, &self.lease_ids, "lease_ids")?;
        write_opt_keyref(&mut w, self.key.as_ref());
        w.option(self.purpose.as_ref());
        w.option(self.admission_id.as_ref());
        match &self.recipient {
            None => w.u8(0),
            Some((node, instance)) => {
                w.u8(1);
                node.encode(&mut w);
                instance.encode(&mut w);
            }
        }
        Ok(w.into_bytes())
    }

    fn from_record_bytes(bytes: &[u8]) -> Result<Self, RecordError> {
        let mut r = reader_for::<Self>(bytes)?;
        let revocation_seq = prim(r.u64())?;
        let reason = RevocationReason::read(&mut r)?;
        let scope = read_opt::<NamespaceScope>(&mut r, "scope")?;
        let lease_ids = read_set::<LeaseId>(&mut r, MAX_REVOKED_LEASES)?
            .into_iter()
            .collect();
        let key = read_opt_keyref(&mut r, "key")?;
        let purpose = read_opt::<KeyPurpose>(&mut r, "purpose")?;
        let admission_id = read_opt::<AdmissionId>(&mut r, "admission_id")?;
        let recipient = if read_tag(&mut r)? {
            Some((
                value::<NodeId>(&mut r, "recipient.node_id")?,
                value::<InstanceId>(&mut r, "recipient.instance_id")?,
            ))
        } else {
            None
        };
        finish(&r)?;
        let rec = RevocationRecord {
            revocation_seq,
            reason,
            scope,
            lease_ids,
            key,
            purpose,
            admission_id,
            recipient,
        };
        rec.check()?;
        Ok(rec)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 0x2231 AdmissionFloor and 0x2232 feed watermark (family 0x31)

/// An admission in `AdmissionFloor` (struct 0x2231, family 0x31; SEAM-22 §3.11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdmissionFloorRecord {
    /// Why.
    pub reason: RevocationReason,
    /// The verifier feed generation that floored it.
    pub feed_generation: u64,
}

impl Record for AdmissionFloorRecord {
    const FAMILY: Family = Family::AdmissionFloor;
    const STRUCT_CODE: u16 = 0x2231;

    fn to_record_bytes(&self) -> Result<Vec<u8>, RecordError> {
        let mut w = writer_for::<Self>();
        self.reason.write(&mut w);
        w.u64(self.feed_generation);
        Ok(w.into_bytes())
    }

    fn from_record_bytes(bytes: &[u8]) -> Result<Self, RecordError> {
        let mut r = reader_for::<Self>(bytes)?;
        let reason = RevocationReason::read(&mut r)?;
        let feed_generation = prim(r.u64())?;
        finish(&r)?;
        Ok(AdmissionFloorRecord {
            reason,
            feed_generation,
        })
    }
}

/// The verifier-feed watermark (struct 0x2232, key `31`; chosen here): the last ingested feed generation and the
/// time until which the feed counts as fresh (last ingest + `max_feed_staleness`, SEAM-13 default 120 s).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdmissionFeedRecord {
    /// Last ingested feed generation; never decreases.
    pub feed_generation: u64,
    /// Fresh until (the leader's time of the ingesting entry plus the staleness bound).
    pub valid_until: UnixMillis,
}

impl Record for AdmissionFeedRecord {
    const FAMILY: Family = Family::AdmissionFloor;
    const STRUCT_CODE: u16 = 0x2232;

    fn to_record_bytes(&self) -> Result<Vec<u8>, RecordError> {
        let mut w = writer_for::<Self>();
        w.u64(self.feed_generation);
        self.valid_until.encode(&mut w);
        Ok(w.into_bytes())
    }

    fn from_record_bytes(bytes: &[u8]) -> Result<Self, RecordError> {
        let mut r = reader_for::<Self>(bytes)?;
        let feed_generation = prim(r.u64())?;
        let valid_until = value(&mut r, "valid_until")?;
        finish(&r)?;
        Ok(AdmissionFeedRecord {
            feed_generation,
            valid_until,
        })
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 0x2241 AdminNonceRecord and 0x2242 AdminReplayMark (family 0x41): chosen here (WP-D3-14 task 6 slice 3b)

/// One `KmsAdminAssertion` nonce that passed verification (struct 0x2241, key `41 ‖ expires_ms ‖ nonce`; SEAM-14 owner
/// decision, 9 Nov 2026): the KMS refuses it again until `expires_ms`, across a restart. It names no principal, key or
/// namespace, so the record is the same whatever the admitted op was or how its handler answered.
///
/// DM-CBE/1: `nonce` (16 bytes), then `expires_ms` u64; both must equal the key's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminNonceRecord {
    /// The assertion's `nonce` (key 12).
    pub nonce: [u8; 16],
    /// The assertion's `issued_at_ms + ttl_ms`, Unix milliseconds.
    pub expires_ms: u64,
}

impl Record for AdminNonceRecord {
    const FAMILY: Family = Family::AdminNonce;
    const STRUCT_CODE: u16 = 0x2241;

    fn to_record_bytes(&self) -> Result<Vec<u8>, RecordError> {
        let mut w = writer_for::<Self>();
        w.raw(&self.nonce);
        w.u64(self.expires_ms);
        Ok(w.into_bytes())
    }

    fn from_record_bytes(bytes: &[u8]) -> Result<Self, RecordError> {
        let mut r = reader_for::<Self>(bytes)?;
        let nonce = prim(r.array::<16>())?;
        let expires_ms = prim(r.u64())?;
        finish(&r)?;
        Ok(AdminNonceRecord { nonce, expires_ms })
    }
}

/// The admin replay set's monotonic high-water time (struct 0x2242, key `41`; chosen here): the latest trusted time a
/// `KmsAdmin` verification was judged at. It never decreases, so a clock that is behind after a restart cannot reopen
/// the window of a nonce already pruned as expired.
///
/// DM-CBE/1: `high_water_ms` u64.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminReplayMark {
    /// Unix milliseconds.
    pub high_water_ms: u64,
}

impl Record for AdminReplayMark {
    const FAMILY: Family = Family::AdminNonce;
    const STRUCT_CODE: u16 = 0x2242;

    fn to_record_bytes(&self) -> Result<Vec<u8>, RecordError> {
        let mut w = writer_for::<Self>();
        w.u64(self.high_water_ms);
        Ok(w.into_bytes())
    }

    fn from_record_bytes(bytes: &[u8]) -> Result<Self, RecordError> {
        let mut r = reader_for::<Self>(bytes)?;
        let high_water_ms = prim(r.u64())?;
        finish(&r)?;
        Ok(AdminReplayMark { high_water_ms })
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 0x2223 AdminDedupRecord (family 0x22 RequestDedup, sealed; chosen here, S4.14, a SEAM-22 additive record)

/// What a deduplicated `KmsAdmin` request committed: the answer a retry with the same `request_id` and op body gets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminDedupOutcome {
    /// Op `0x0222`: the `RevocationSeq` its `RevocationRecord` committed at (tag 1).
    Revoked {
        /// The authority's `RevocationSeq` after that revocation.
        revocation_seq: u64,
    },
    /// Op `0x0220`: the new `Active` version and the one that became `DecryptOnly` (tag 2).
    Rotated {
        /// The new version's reference.
        active: KeyRef,
        /// The version that was `Active` before.
        previous: KeyVersion,
    },
}

/// One `KmsAdmin` request that committed (struct 0x2223, key `22 ‖ tenant ‖ namespace ‖ request_id`; SEAM-22 §3.10
/// "Idempotency" `RequestDedup`, chosen here for the admin path): until `until_ms` a request under the same scope and
/// `request_id` with the same `body_digest` answers `outcome` and changes nothing; another digest is a conflict.
///
/// DM-CBE/1: `body_digest` (32 bytes), `until_ms` u64, then the outcome's tag u8 and its fields (`Revoked`:
/// `revocation_seq` u64; `Rotated`: `KeyRef v1` (96 bytes), `previous` u64).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminDedupRecord {
    /// SHA-256 over the op code (u16, big-endian) and the op body exactly as received.
    pub body_digest: [u8; 32],
    /// Unix milliseconds (trusted time) after which the row no longer deduplicates.
    pub until_ms: u64,
    /// What the request committed.
    pub outcome: AdminDedupOutcome,
}

impl Record for AdminDedupRecord {
    const FAMILY: Family = Family::RequestDedup;
    const STRUCT_CODE: u16 = 0x2223;

    fn to_record_bytes(&self) -> Result<Vec<u8>, RecordError> {
        let mut w = writer_for::<Self>();
        w.raw(&self.body_digest);
        w.u64(self.until_ms);
        match &self.outcome {
            AdminDedupOutcome::Revoked { revocation_seq } => {
                w.u8(1);
                w.u64(*revocation_seq);
            }
            AdminDedupOutcome::Rotated { active, previous } => {
                w.u8(2);
                write_keyref(&mut w, active);
                w.u64(previous.get());
            }
        }
        Ok(w.into_bytes())
    }

    fn from_record_bytes(bytes: &[u8]) -> Result<Self, RecordError> {
        let mut r = reader_for::<Self>(bytes)?;
        let body_digest = prim(r.array::<32>())?;
        let until_ms = prim(r.u64())?;
        let outcome = match prim(r.u8())? {
            1 => AdminDedupOutcome::Revoked {
                revocation_seq: prim(r.u64())?,
            },
            2 => {
                let active = read_keyref(&mut r, "active")?;
                let previous = KeyVersion::new(prim(r.u64())?)
                    .map_err(|_| RecordError::Invalid("previous"))?;
                AdminDedupOutcome::Rotated { active, previous }
            }
            _ => return Err(RecordError::Malformed),
        };
        finish(&r)?;
        Ok(AdminDedupRecord {
            body_digest,
            until_ms,
            outcome,
        })
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 0x227E RevocationFloorRecord (family 0x7F, sealed; S4.14 slice 3, a SEAM-22 additive record)

/// The revocation floor of a restored authority (struct 0x227E, key `7F ‖ "revocation_floor"`; chosen here): every
/// `RevocationSeq` this store assigns or reports is above `floor`, the bundle's revocation floor plus 2^32 (SEAM-22
/// §3.11 "Restore jump", INV-KMS-32). Written once, by a restore, before any revocation; sealed under the SEK like the
/// other families' records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevocationFloorRecord {
    /// The floor (non-zero).
    pub floor: u64,
}

impl Record for RevocationFloorRecord {
    const FAMILY: Family = Family::Meta;
    const STRUCT_CODE: u16 = 0x227E;

    fn to_record_bytes(&self) -> Result<Vec<u8>, RecordError> {
        if self.floor == 0 {
            return Err(RecordError::Invalid("floor"));
        }
        let mut w = writer_for::<Self>();
        w.u64(self.floor);
        Ok(w.into_bytes())
    }

    fn from_record_bytes(bytes: &[u8]) -> Result<Self, RecordError> {
        let mut r = reader_for::<Self>(bytes)?;
        let floor = prim(r.u64())?;
        finish(&r)?;
        if floor == 0 {
            return Err(RecordError::Invalid("floor"));
        }
        Ok(RevocationFloorRecord { floor })
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 0x227F StoreMetaRecord (family 0x7F, plaintext)

/// Plaintext store metadata (struct 0x227F, key `7F ‖ "store"`; chosen here), read by the format guard before
/// unseal. The format version itself is the bare u16 at `7F ‖ "store_format"`, so every format can read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreMetaRecord {
    /// A binary below this release refuses to open the store (SEAM-22 INV-KMS-29).
    pub min_software: ReleaseFloor,
    /// The highest entry stamp this store has applied.
    pub applied: Option<AuthorityStamp>,
}

impl Record for StoreMetaRecord {
    const FAMILY: Family = Family::Meta;
    const STRUCT_CODE: u16 = 0x227F;

    fn to_record_bytes(&self) -> Result<Vec<u8>, RecordError> {
        let mut w = writer_for::<Self>();
        write_release_floor(&mut w, &self.min_software)?;
        w.option(self.applied.as_ref());
        Ok(w.into_bytes())
    }

    fn from_record_bytes(bytes: &[u8]) -> Result<Self, RecordError> {
        let mut r = reader_for::<Self>(bytes)?;
        let min_software = read_release_floor(&mut r)?;
        let applied = read_opt::<AuthorityStamp>(&mut r, "applied")?;
        finish(&r)?;
        Ok(StoreMetaRecord {
            min_software,
            applied,
        })
    }
}
