//! SEAM-24 §3.14: the restore state machine and the pure planning check (S4.18 T4-1a).
//!
//! - [`RestoreState`] is the §3.14.2 diagram; [`RestoreState::check_transition`] admits exactly its edges.
//! - [`check_plan`] judges the three repository objects a restore plan reads (the seal at [`verify::seal_key`], the
//!   manifest it seals at [`verify::manifest_key`], the `repository` descriptor) against the operator's
//!   [`TrustAnchor`], the target tenant and namespace of the request path and the policy's repository, with no I/O.
//!   It runs §3.14.3 V1 (`BAK_REPOSITORY_INTEGRITY`), V2 (`BAK_SCOPE_MISMATCH`) and V4 (`BAK_SCHEMA_UNSUPPORTED`)
//!   over the checks of [`crate::verify`], so an object the repository verify job refuses is never planned.
//! - [`plan_digest`] binds one restore to the plan it validated (§3.14.2 `plan_digest`).
//! - (S4.18 T4-2) [`check_validation`] runs §3.14.3 V3 (`BAK_TRUST_CLASS_MISMATCH`), V5 (vacuous: V4 refuses every key
//!   dependency, so no KMS call) and V6 (`BAK_TARGET_NOT_ADMITTED`, storage's own admission) over a plan [`check_plan`]
//!   accepted again. [`StageFence`] is the §3.3 `restore_handle` payload codec and the stale-generation rule every
//!   staging writer is held to (the handle's sealing is T4-3's).
//!
//! T4-1 restores sealed `Full` checkpoints of unencrypted namespaces with no key dependencies only: an incremental
//! chain, an encrypted backup and a key dependency are each reported as unsupported (V4), never read past. V7, V8
//! and V5's KMS path are later slices'.

use core::num::NonZeroU64;

use nv_stx_types::DomainError;
use nv_stx_types::id::{CheckpointId, Id128, NamespaceId, RepositoryId, RestoreId, TenantId};

use crate::container::{ContainerError, ENCRYPTION_NONE};
use crate::families;
use crate::verify::{
    self, ObjectRefused, Refused, RepositoryScope, Sealed, TrailerCrypto, TrustAnchor,
};

/// The state of one restore (§3.14.2 diagram).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RestoreState {
    /// The plan is being built (never durable in T4-1: planning writes `Planned` or `Failed` in one transaction).
    Planning,
    /// The plan is built and the repository chain verified.
    Planned,
    /// The kernel validation passed (§3.14.3).
    Validated,
    /// Staging writes into domain `0x31` under the `restore_id`.
    Staging,
    /// Every metadata row and record is staged.
    Staged,
    /// Checksums, inventory, ACL parse and ownership passed.
    Verified,
    /// Promotion batches run (forward-only after the first batch).
    Promoting,
    /// The epoch advanced and writes were re-enabled.
    Completed,
    /// Planning, validation or staging failed.
    Failed,
    /// Aborted by the operator before promotion.
    Aborted,
}

/// A state change the §3.14.2 diagram has no edge for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IllegalTransition {
    /// The current state.
    pub from: RestoreState,
    /// The refused next state.
    pub to: RestoreState,
}

impl RestoreState {
    /// Whether an abort is admitted: every state before `Promoting` that is not terminal (promotion is forward-only).
    #[must_use]
    pub const fn can_abort(self) -> bool {
        matches!(
            self,
            Self::Planning
                | Self::Planned
                | Self::Validated
                | Self::Staging
                | Self::Staged
                | Self::Verified
        )
    }

    /// Whether the restore is over: `Failed`, `Aborted`, or `Completed` (whose only edge, reconcile-protection, adds
    /// protection and changes no state).
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        // SEAM-24 INV-BAK-12: a non-terminal restore holds the namespace's one open-restore slot
        matches!(self, Self::Completed | Self::Failed | Self::Aborted)
    }

    /// Whether `self → to` is an edge of the §3.14.2 diagram.
    ///
    /// # Errors
    /// [`IllegalTransition`] for any other pair, including leaving `Failed` or `Aborted` and aborting `Promoting`.
    pub const fn check_transition(self, to: Self) -> Result<(), IllegalTransition> {
        use RestoreState as S;
        let ok = match (self, to) {
            (S::Planning, S::Planned | S::Failed)
            | (S::Planned, S::Validated | S::Failed)
            | (S::Validated, S::Staging)
            // (T4-2, the SEAM-24 owner's ruling R-a) a resume: Staging(g) -> Staging(g + 1)
            | (S::Staging, S::Staging | S::Staged | S::Failed)
            | (S::Staged, S::Verified | S::Failed)
            | (S::Verified, S::Promoting)
            | (S::Promoting, S::Promoting | S::Completed)
            | (S::Completed, S::Completed) => true,
            (from, S::Aborted) => from.can_abort(),
            _ => false,
        };
        if ok {
            Ok(())
        } else {
            Err(IllegalTransition { from: self, to })
        }
    }
}

/// Which checkpoint a restore names (§3.14.2 `source.selector`; `AtOrBefore` is refused before planning in T4-1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Selector {
    /// The latest accepted checkpoint of the policy.
    Latest,
    /// The accepted checkpoint at this sequence.
    Seq(u64),
}

/// How promotion treats the live namespace (§3.14.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetMode {
    /// The namespace has no live records; the staged state becomes the namespace.
    Replace,
    /// Same cluster, live namespace; protected live versions are carried forward unchanged.
    Rollback,
}

impl TargetMode {
    /// The byte [`plan_digest`] encodes: 1 `Replace`, 2 `Rollback`.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Replace => 1,
            Self::Rollback => 2,
        }
    }
}

/// The §6.1 code a plan refusal raises (registered in `schemas/errors/bak.v1.toml` by a later slice).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanCode {
    /// V1: an object is missing, does not verify under the anchor, or is not the sealed `Full` it must be.
    RepositoryIntegrity,
    /// V2: the repository is another tenant's, namespace's or policy's (uniform, no disclosure).
    ScopeMismatch,
    /// V4: a format, capability, family or feature this release does not restore.
    SchemaUnsupported,
}

impl PlanCode {
    /// The registered code name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RepositoryIntegrity => "BAK_REPOSITORY_INTEGRITY",
            Self::ScopeMismatch => "BAK_SCOPE_MISMATCH",
            Self::SchemaUnsupported => "BAK_SCHEMA_UNSUPPORTED",
        }
    }
}

/// One of the three objects a plan reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RepositoryObject {
    /// `ckpt/<seq>.seal`.
    Seal,
    /// `ckpt/<seq>-<ck>.mf`.
    Manifest,
    /// `repository`.
    Descriptor,
}

/// The one reason every V2 refusal carries: it never says whether the tenant, the namespace, the repository or the
/// descriptor differed (§6.1 `BAK_SCOPE_MISMATCH` "uniform, no disclosure").
pub const SCOPE_MISMATCH_REASON: &str = "the repository does not belong to this namespace";

/// Why a plan was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanRefusal {
    /// The §6.1 code.
    pub code: PlanCode,
    /// A short fixed reason; for [`PlanCode::ScopeMismatch`] always [`SCOPE_MISMATCH_REASON`].
    pub reason: &'static str,
    /// The object the refusal is about; `None` for a scope mismatch (no disclosure) and for content checks.
    pub object: Option<RepositoryObject>,
    /// For [`PlanCode::SchemaUnsupported`], each unsupported item (§3.14.2 `dependencies.unsupported_schemas`);
    /// empty otherwise.
    pub unsupported: Vec<String>,
}

impl PlanRefusal {
    pub(crate) fn integrity(reason: &'static str, object: Option<RepositoryObject>) -> Self {
        Self {
            code: PlanCode::RepositoryIntegrity,
            reason,
            object,
            unsupported: Vec::new(),
        }
    }

    fn scope_mismatch() -> Self {
        Self {
            code: PlanCode::ScopeMismatch,
            reason: SCOPE_MISMATCH_REASON,
            object: None,
            unsupported: Vec::new(),
        }
    }

    pub(crate) fn unsupported(object: Option<RepositoryObject>, unsupported: Vec<String>) -> Self {
        Self {
            code: PlanCode::SchemaUnsupported,
            reason: "the checkpoint uses formats or features this release does not restore",
            object,
            unsupported,
        }
    }
}

/// What [`check_plan`] judges. The caller reads the objects (each `None` when absent) and resolves `seq` from the
/// selector; the manifest it reads is the one at [`verify::manifest_key`] of the checkpoint [`read_seal`] names.
#[derive(Clone, Copy)]
pub struct PlanInput<'a> {
    /// The resolved checkpoint sequence.
    pub seq: u64,
    /// The seal at [`verify::seal_key`]`(seq)`.
    pub seal: Option<&'a [u8]>,
    /// The manifest at [`verify::manifest_key`]`(seq, sealed checkpoint)`.
    pub manifest: Option<&'a [u8]>,
    /// The `repository` descriptor.
    pub descriptor: Option<&'a [u8]>,
    /// The operator-supplied trust anchor (never one the repository names).
    pub anchor: &'a TrustAnchor,
    /// The target tenant (the request path's).
    pub tenant: TenantId,
    /// The target namespace (the request path's).
    pub namespace: NamespaceId,
    /// The repository of the policy the request names.
    pub repository: RepositoryId,
    /// SHA-256 and ES256 from the caller's crypto provider.
    pub crypto: &'a dyn TrailerCrypto,
}

/// A plan [`check_plan`] accepted: the sealed `Full` checkpoint a restore will stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    /// The checkpoint sequence.
    pub seq: u64,
    /// The accepted checkpoint attempt the seal names.
    pub checkpoint_id: CheckpointId,
    /// The acceptance's manifest digest ([`crate::manifest::commitment`] of the stripped manifest).
    pub manifest_digest: [u8; 32],
    /// The manifest's `base_seq` (equal to `seq`: a `Full`).
    pub base_seq: u64,
    /// (T4-2) The manifest's `profile_version`, the source namespace profile V3 compares with the target's.
    pub profile_version: u64,
    /// (T4-2) How many key dependencies the manifest lists (0: V4 refuses any; V5 checks it again).
    pub key_dependencies: u32,
    /// (T4-3f, V7) The manifest's `inventory.stored_bytes` (0 when it has no inventory): the estimate the restore's start
    /// reserves (RestoreRecord field 31). The manifest digest, which the plan digest binds, commits to it.
    pub stored_bytes: u64,
}

/// The V4 item an unknown container field is, or `None` when the error is corruption or a broken rule (V1).
fn unsupported_container(e: ContainerError) -> Option<String> {
    // SEAM-24 INV-BAK-09: an unknown required format, capability or code is unsupported, never read as none
    match e {
        ContainerError::UnknownKind(k) => Some(format!("object kind {k}")),
        ContainerError::UnsupportedFormat { major, minor } => {
            Some(format!("format {major}.{minor}"))
        }
        ContainerError::UnknownSignatureAlg(a) => Some(format!("signature algorithm {a}")),
        ContainerError::UnknownEncryption(c) => Some(format!("encryption 0x{c:04x}")),
        ContainerError::UnknownCapability(c) => Some(format!("required capability 0x{c:04x}")),
        ContainerError::ConfidentialTlv(t) => Some(format!("confidential tlv 0x{t:04x}")),
        ContainerError::UnknownTlv(t) => Some(format!("tlv 0x{t:04x}")),
        ContainerError::Truncated
        | ContainerError::BadMagic
        | ContainerError::BadHeaderLen(_)
        | ContainerError::BadFlags(_)
        | ContainerError::TrailerRequired
        | ContainerError::BadTrailer
        | ContainerError::ZeroId
        | ContainerError::BadExt
        | ContainerError::HeaderCrc
        | ContainerError::ObjectDigest
        | ContainerError::TooLarge
        | ContainerError::BodyMismatch => None,
    }
}

/// The plan refusal of one object [`crate::verify`] refused.
fn refusal_of(r: ObjectRefused, object: RepositoryObject) -> PlanRefusal {
    let o = Some(object);
    match r {
        // SEAM-24 INV-BAK-07: an object of another tenant, namespace or repository is never part of this restore
        ObjectRefused::ForeignScope => PlanRefusal::scope_mismatch(),
        ObjectRefused::Object(Refused::Container(e)) => match unsupported_container(e) {
            Some(item) => PlanRefusal::unsupported(o, vec![item]),
            None => PlanRefusal::integrity("the object does not decode", o),
        },
        ObjectRefused::Object(Refused::NotTheAnchor) => PlanRefusal::integrity(
            "the object is signed by a key other than the trust anchor",
            o,
        ),
        ObjectRefused::Object(Refused::BadSignature) => {
            PlanRefusal::integrity("the signature does not verify under the trust anchor", o)
        }
        ObjectRefused::UnknownKey | ObjectRefused::KindMismatch | ObjectRefused::SeqMismatch => {
            PlanRefusal::integrity("the object is not the one its key names", o)
        }
        ObjectRefused::SealInvalid => {
            PlanRefusal::integrity("the seal is not one signed checkpoint acceptance", o)
        }
        ObjectRefused::CheckpointMismatch | ObjectRefused::NotSealed => {
            PlanRefusal::integrity("the manifest is not the one the seal accepted", o)
        }
    }
}

/// Verifies the seal of `seq` under `anchor` and returns what it accepted: the caller reads the manifest at
/// [`verify::manifest_key`]`(seq, &sealed.checkpoint)` next. [`check_plan`] repeats this check.
///
/// # Errors
/// [`PlanRefusal`]: V1 for a seal that does not verify, V4 for an unknown format.
pub fn read_seal(
    seq: u64,
    seal: &[u8],
    anchor: &TrustAnchor,
    crypto: &dyn TrailerCrypto,
) -> Result<Sealed, PlanRefusal> {
    // SEAM-24 INV-BAK-24 OD-BAK-11: only a seal under the operator's anchor names the checkpoint (sealed only in T4-1)
    verify::seal(&verify::seal_key(seq), seal, anchor, crypto)
        .map_err(|r| refusal_of(r, RepositoryObject::Seal))
}

/// The pure §3.14.3 V1/V2/V4 check of one restore plan (module doc). Checks run seal, manifest, descriptor, then the
/// manifest's content; the first refusal is returned, except that V4 lists every unsupported item of the manifest.
///
/// # Errors
/// [`PlanRefusal`] with [`PlanCode::RepositoryIntegrity`], [`PlanCode::ScopeMismatch`] or
/// [`PlanCode::SchemaUnsupported`].
pub fn check_plan(input: PlanInput<'_>) -> Result<Plan, PlanRefusal> {
    checked_plan(input).map(|(plan, _)| plan)
}

/// (S4.18 T4-3d, T4-3f-2a) [`check_plan`], then what staging reads from the verified manifest (ruling Q-1 (B)): the
/// snapshot parts, part `i` at exactly [`verify::snapshot_part_key`]`(seq, checkpoint, i)`, and the record plan of its
/// inventory ([`crate::restore_records::record_plan`]), inventory part `i` at exactly [`verify::inventory_part_key`];
/// each part with a 32-byte SHA-256 and a size of 1 to [`crate::restore_stage::PART_READ_MAX`] bytes.
///
/// # Errors
/// [`check_plan`]'s refusals, then [`PlanCode::RepositoryIntegrity`] for a part entry that breaks a rule above.
pub fn check_stage_plan(
    input: PlanInput<'_>,
) -> Result<
    (
        Plan,
        Vec<crate::restore_stage::StagePart>,
        crate::restore_records::RecordPlan,
    ),
    PlanRefusal,
> {
    let (plan, m) = checked_plan(input)?;
    let parts = listed_parts(
        &m.snapshot_parts,
        &|i| verify::snapshot_part_key(plan.seq, &plan.checkpoint_id, i),
        "the manifest lists a snapshot part staging cannot read",
    )?;
    let records = crate::restore_records::record_plan(&plan, m.inventory.as_ref())?;
    Ok((plan, parts, records))
}

/// The parts `refs` a verified manifest lists, part `i` at exactly `key(i)` with a 32-byte SHA-256 and a size of 1 to
/// [`crate::restore_stage::PART_READ_MAX`] bytes; `why` names the refusal.
pub(crate) fn listed_parts(
    refs: &[crate::wire::Receipt],
    key: &dyn Fn(u32) -> String,
    why: &'static str,
) -> Result<Vec<crate::restore_stage::StagePart>, PlanRefusal> {
    let bad = || PlanRefusal::integrity(why, Some(RepositoryObject::Manifest));
    let mut parts = Vec::with_capacity(refs.len());
    for (i, r) in refs.iter().enumerate() {
        let index = u32::try_from(i).map_err(|_| bad())?;
        // SEAM-24 INV-BAK-07: only the parts the sealed manifest lists, each by its exact key (nv-stx7's Q-6)
        if r.key != key(index) || r.size == 0 || r.size > crate::restore_stage::PART_READ_MAX as u64
        {
            return Err(bad());
        }
        let sha256 = <[u8; 32]>::try_from(r.sha256.as_slice()).map_err(|_| bad())?;
        parts.push(crate::restore_stage::StagePart {
            index,
            key: r.key.clone(),
            size: r.size,
            sha256,
        });
    }
    Ok(parts)
}

/// [`check_plan`] with the verified manifest body.
fn checked_plan(input: PlanInput<'_>) -> Result<(Plan, crate::wire::Manifest), PlanRefusal> {
    let PlanInput {
        seq,
        seal,
        manifest,
        descriptor,
        anchor,
        tenant,
        namespace,
        repository,
        crypto,
    } = input;
    let missing = |o| PlanRefusal::integrity("a repository object is missing", Some(o));
    let seal = seal.ok_or_else(|| missing(RepositoryObject::Seal))?;
    let manifest = manifest.ok_or_else(|| missing(RepositoryObject::Manifest))?;
    let descriptor = descriptor.ok_or_else(|| missing(RepositoryObject::Descriptor))?;

    // V1: the seal under the anchor names the accepted checkpoint and its manifest digest
    let sealed = read_seal(seq, seal, anchor, crypto)?;
    let repository_id =
        Id128::from_bytes(*repository.as_bytes()).map_err(|_| PlanRefusal::scope_mismatch())?;
    // SEAM-24 INV-BAK-27: every object must name the path's one tenant and namespace and the policy's repository
    // SEAM-24 INV-BAK-21: one namespace's own repository is read, never a whole shared-database snapshot
    let scope = RepositoryScope {
        tenant,
        namespace,
        repository: repository_id,
    };
    // V1/V2: the manifest is the sealed one, signed under the anchor, of this scope
    let (_, m) = verify::sealed_manifest(
        &verify::manifest_key(seq, &sealed.checkpoint),
        manifest,
        &scope,
        &sealed,
        anchor,
        crypto,
    )
    .map_err(|r| refusal_of(r, RepositoryObject::Manifest))?;
    // V2: the descriptor binds the repository to this namespace
    verify::repository_object("repository", descriptor, &scope, anchor, crypto)
        .map_err(|r| refusal_of(r, RepositoryObject::Descriptor))?;

    // SEAM-24 INV-BAK-07: the signed body names this namespace and repository (the header check, again on the body)
    if m.tenant.as_slice() != tenant.as_bytes().as_slice()
        || m.namespace.as_slice() != namespace.as_bytes().as_slice()
        || m.repository.as_slice() != repository.as_bytes().as_slice()
    {
        return Err(PlanRefusal::scope_mismatch());
    }
    if m.seq != seq {
        return Err(PlanRefusal::integrity(
            "the manifest names another sequence",
            Some(RepositoryObject::Manifest),
        ));
    }
    // (S4.18 T4-3f, the SEAM-24 owner's Q-3) `stored_bytes` is the sum of the listed records' stored lengths (A13), so
    // an inventory whose records and stored bytes disagree is not one an accepted checkpoint signed; the start reserves
    // `stored_bytes` (RestoreRecord field 31), so an explicit 0 there always means no records
    // SEAM-24 INV-BAK-01: a manifest whose inventory contradicts itself is refused, never planned or reserved from
    let (records, stored_bytes) = m
        .inventory
        .as_ref()
        .map_or((0, 0), |i| (i.records, i.stored_bytes));
    if (records == 0) != (stored_bytes == 0) {
        return Err(PlanRefusal::integrity(
            "the inventory's records and stored bytes disagree",
            Some(RepositoryObject::Manifest),
        ));
    }

    // V4: every unsupported item is listed (§3.14.2 dependencies.unsupported_schemas)
    let mut unsupported = Vec::new();
    match m.kind {
        1 if m.base_seq != seq => {
            return Err(PlanRefusal::integrity(
                "a full checkpoint's base is not itself",
                Some(RepositoryObject::Manifest),
            ));
        }
        1 => {}
        2 => unsupported.push("checkpoint kind incremental".to_owned()),
        k => unsupported.push(format!("checkpoint kind {k}")),
    }
    // SEAM-24 INV-BAK-09: explicit none only; an absent or other code is never read as none
    match &m.encryption {
        Some(e) if e.code == u32::from(ENCRYPTION_NONE) => {}
        Some(e) => unsupported.push(format!("backup encryption 0x{:04x}", e.code)),
        None => unsupported.push("backup encryption absent".to_owned()),
    }
    if !m.key_dependencies.is_empty() {
        unsupported.push(format!("key dependencies ({})", m.key_dependencies.len()));
    }
    // SEAM-24 INV-BAK-29: (S4.18 T4-3b, ruling Q10; T4-3f-2a) data records are restored only once record staging
    // writes their bytes, so until then a checkpoint whose inventory lists any is refused before anything is staged
    unsupported.extend(crate::restore_records::v4_record_items(
        m.inventory.as_ref(),
        m.key_dependencies.len(),
        m.envelopes.as_ref(),
        crate::restore_records::RECORD_STAGING,
    ));
    // SEAM-24 INV-BAK-09: a family outside the §3.7.4 table is unsupported, never restored (CT-BAK-46)
    for f in &m.families {
        if !u8::try_from(*f).is_ok_and(families::in_snapshot) {
            unsupported.push(format!("md family 0x{f:02x}"));
        }
    }
    if !unsupported.is_empty() {
        return Err(PlanRefusal::unsupported(None, unsupported));
    }
    let plan = Plan {
        seq,
        checkpoint_id: sealed.checkpoint,
        manifest_digest: sealed.manifest_digest,
        base_seq: m.base_seq,
        profile_version: m.profile_version,
        key_dependencies: u32::try_from(m.key_dependencies.len()).unwrap_or(u32::MAX),
        stored_bytes,
    };
    Ok((plan, m))
}

/// The §6.1 code a validation refusal raises (S4.18 T4-2; §3.14.3 V3, V5 and V6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValidationCode {
    /// V3: the backup's profile version is not the target's, or the target is not a baseline (TrustedInfrastructure)
    /// namespace.
    TrustClassMismatch,
    /// V6: nv-stx-storage itself lacks current admission.
    TargetNotAdmitted,
    /// V5, defense in depth: the plan lists a key dependency (V4 already refuses one; T4-2 makes no KMS call).
    SchemaUnsupported,
}

impl ValidationCode {
    /// The registered code name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TrustClassMismatch => "BAK_TRUST_CLASS_MISMATCH",
            Self::TargetNotAdmitted => "BAK_TARGET_NOT_ADMITTED",
            Self::SchemaUnsupported => "BAK_SCHEMA_UNSUPPORTED",
        }
    }
}

/// What [`check_validation`] judges: a plan [`check_plan`] accepted again under current floors, and the target's
/// current facts.
#[derive(Clone, Copy, Debug)]
pub struct ValidationInput {
    /// The re-checked plan.
    pub plan: Plan,
    /// The target namespace's current `profile_version`.
    pub target_profile_version: u64,
    /// Whether the target namespace's trust class is TrustedInfrastructure (the baseline).
    pub target_baseline: bool,
    /// Whether nv-stx-storage is currently admitted (its own `admitted_now()`).
    pub storage_admitted: bool,
}

/// The pure §3.14.3 V3, V5 and V6 checks of a restore's validation, in that order (S4.18 T4-2; the SEAM-24 owner's
/// rulings R-b and R-d of 22 November 2026). V1, V2 and V4 are [`check_plan`]'s; V7 and V8 are later slices'.
///
/// # Errors
/// The first [`ValidationCode`] that fails.
pub const fn check_validation(input: ValidationInput) -> Result<(), ValidationCode> {
    // SEAM-24 INV-BAK-19: (R-b) the baseline restores only a backup of its own profile version into a
    // TrustedInfrastructure namespace; any trust-class or profile transition is refused
    if input.plan.profile_version != input.target_profile_version || !input.target_baseline {
        return Err(ValidationCode::TrustClassMismatch);
    }
    // SEAM-24 INV-BAK-10: V5 has no key to recover in T4-2 (V4 refused every key dependency), so no KMS call is made
    if input.plan.key_dependencies != 0 {
        return Err(ValidationCode::SchemaUnsupported);
    }
    // SEAM-24 INV-BAK-24: (R-d) V6 is storage's own current admission; CP-005's comes through its session in T4-3
    if !input.storage_admitted {
        return Err(ValidationCode::TargetNotAdmitted);
    }
    Ok(())
}

/// The stage generation a restore `start` writes after `current` (0 for a `Validated` restore, `g` for `Staging(g)`).
///
/// # Errors
/// [`DomainError::GenerationOverflow`] at `u64::MAX`: the generation never wraps.
// SEAM-24 INV-BAK-12: (ruling R-a) every resume moves to a fresh generation, so a writer holding the old one is fenced
pub fn next_stage_generation(current: u64) -> Result<NonZeroU64, DomainError> {
    current
        .checked_add(1)
        .and_then(NonZeroU64::new)
        .ok_or(DomainError::GenerationOverflow)
}

/// The length of [`StageFence::handle_payload`]: `restore_id` 16 ‖ `plan_digest` 32 ‖ `stage_generation` 8.
pub const STAGE_FENCE_PAYLOAD_LEN: usize = 16 + 32 + 8;

/// The fence every staging write carries (§3.3 `restore_handle` payload; §3.14.2 `stage_generation`): a writer holding
/// generation `g` stops once the restore record moves to `g + 1`. A codec only: sealing the kind-4 handle is T4-3's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StageFence {
    /// The restore.
    pub restore: RestoreId,
    /// The plan the restore validated.
    pub plan_digest: [u8; 32],
    /// The stage generation the writer holds (never 0).
    pub generation: NonZeroU64,
}

/// A [`StageFence::from_payload`] input that is not one fence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StageFenceError {
    /// The payload is not [`STAGE_FENCE_PAYLOAD_LEN`] bytes.
    Length,
    /// The restore ID is all zeros.
    ZeroId,
    /// The stage generation is 0.
    ZeroGeneration,
}

impl StageFence {
    /// The §3.3 payload: `restore_id` ‖ `plan_digest[32]` ‖ `stage_generation:u64` big-endian.
    #[must_use]
    pub fn handle_payload(&self) -> [u8; STAGE_FENCE_PAYLOAD_LEN] {
        let mut out = [0u8; STAGE_FENCE_PAYLOAD_LEN];
        out[..16].copy_from_slice(self.restore.as_bytes());
        out[16..48].copy_from_slice(&self.plan_digest);
        out[48..].copy_from_slice(&self.generation.get().to_be_bytes());
        out
    }

    /// Decodes [`Self::handle_payload`].
    ///
    /// # Errors
    /// [`StageFenceError`] for a wrong length, a zero restore ID or generation 0.
    pub fn from_payload(b: &[u8]) -> Result<Self, StageFenceError> {
        let b: &[u8; STAGE_FENCE_PAYLOAD_LEN] =
            b.try_into().map_err(|_| StageFenceError::Length)?;
        let mut id = [0u8; 16];
        id.copy_from_slice(&b[..16]);
        let restore = RestoreId::from_bytes(id).map_err(|_| StageFenceError::ZeroId)?;
        let mut plan_digest = [0u8; 32];
        plan_digest.copy_from_slice(&b[16..48]);
        let mut g = [0u8; 8];
        g.copy_from_slice(&b[48..]);
        let generation =
            NonZeroU64::new(u64::from_be_bytes(g)).ok_or(StageFenceError::ZeroGeneration)?;
        Ok(Self {
            restore,
            plan_digest,
            generation,
        })
    }

    /// Whether this fence is current for a restore record in `Staging` at `generation` bound to `plan_digest`.
    #[must_use]
    pub fn is_current(&self, state: RestoreState, generation: u64, plan_digest: &[u8; 32]) -> bool {
        // SEAM-24 INV-BAK-12: (R-c) a stale writer stops, never refreshes: only the record's own generation is current
        matches!(state, RestoreState::Staging)
            && self.generation.get() == generation
            && self.plan_digest == *plan_digest
    }
}

/// The domain tag of [`plan_digest_input`].
pub const PLAN_DIGEST_TAG: &[u8] = b"nv-stx restore-plan v1";

/// The length of [`plan_digest_input`]: the tag, `restore_id` 16, `seq` 8, `checkpoint_id` 16, `manifest_digest` 32,
/// the mode 1 and the anchor digest 32.
pub const PLAN_DIGEST_INPUT_LEN: usize = PLAN_DIGEST_TAG.len() + 16 + 8 + 16 + 32 + 1 + 32;

/// What [`plan_digest`] hashes, every field fixed-width: [`PLAN_DIGEST_TAG`] ‖ `restore_id` (16 bytes) ‖ `plan.seq`
/// (u64 big-endian) ‖ `plan.checkpoint_id` (16) ‖ `plan.manifest_digest` (32) ‖ [`TargetMode::code`] (1) ‖
/// `anchor_sha256` (32, the SHA-256 of the trust anchor's DER SubjectPublicKeyInfo).
#[must_use]
pub fn plan_digest_input(
    restore_id: &RestoreId,
    plan: &Plan,
    mode: TargetMode,
    anchor_sha256: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(PLAN_DIGEST_INPUT_LEN);
    out.extend_from_slice(PLAN_DIGEST_TAG);
    out.extend_from_slice(restore_id.as_bytes());
    out.extend_from_slice(&plan.seq.to_be_bytes());
    out.extend_from_slice(plan.checkpoint_id.as_bytes());
    out.extend_from_slice(&plan.manifest_digest);
    out.push(mode.code());
    out.extend_from_slice(anchor_sha256);
    out
}

/// The §3.14.2 `plan_digest`: SHA-256 (`sha256`, the caller's provider) of [`plan_digest_input`]. Validation and
/// promotion bind to it, so a restore never stages or promotes a plan other than the one it validated.
#[must_use]
pub fn plan_digest(
    restore_id: &RestoreId,
    plan: &Plan,
    mode: TargetMode,
    anchor_sha256: &[u8; 32],
    sha256: &dyn Fn(&[u8]) -> [u8; 32],
) -> [u8; 32] {
    sha256(&plan_digest_input(restore_id, plan, mode, anchor_sha256))
}

#[cfg(test)]
#[path = "restore_tests.rs"]
mod tests;
