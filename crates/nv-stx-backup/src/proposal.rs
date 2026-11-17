//! SEAM-24 §3.7.2 `CheckpointTicket`, §3.8 `CheckpointProposal` and the pure acceptance function [`validate`]: checks
//! A1..A13 in table order, the first failure wins, and each refusal names its check and its §6.1 code. No I/O, no
//! clock, no metadata read: the kernel (`kernel::protection::recovery`, S4.18 T2-1b) reads everything inside its one
//! namespace-scoped MD transaction and passes it in [`AcceptanceInputs`].
//!
//! S4.18 T2-1 scope (XO rulings R5-R7, 16 November 2026): `Full` checkpoints of inline, unencrypted namespaces. A6 is
//! "no segments" (a T2-1 `Full` carries none), A10 passes only with `sync_scope = None` (there is no protection
//! generation yet, so the ledger is none), A12 requires the policy `Active`. An `Incremental` kind (A4), segments
//! (A6) or an encrypted policy (A11) is refused [`BakCode::FeaturePlanned`]: SEAM-20 `ERR_FEATURE_PLANNED`, the honest
//! code for a contract this build does not run yet, never a `BAK_*` integrity code for a proposal that may be right.
//!
//! Codes: the §6.1 `BAK_*` codes A1..A13 raise are not registered yet (`bak.v1.toml` lands in T2-1d), so
//! [`BakCode`] is a local enum whose [`BakCode::name`] is the §6.1 name; T2-1d maps it to the generated constants.

use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::id::{
    BackupAttemptId, BackupPolicyId, CheckpointId, MvccLeaseId, NamespaceId, RepositoryId, TenantId,
};

use crate::barrier::BarrierVector;
use crate::destination::DurabilityClass;
use crate::envelope::EnvelopeCommitment;
use crate::inventory::{self, Entry, ServedSet};
use crate::manifest;
use crate::receipt::{ObjectReceipt, ReceiptMac, ReceiptScope, mac_input, mac_matches};
use crate::wire;

/// `Full` or `Incremental` (§3.7.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckpointKind {
    /// Every backed-up record at the barrier.
    Full,
    /// The touched keys since the previous barrier.
    Incremental,
}

/// The backup's encryption (§3.5.1 `backup_encryption`): an explicit none, or a SEAM-02 §3.11 suite and key version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackupEncryption {
    /// Explicit `none` (code `0x0201`); never implies the source is plaintext.
    None,
    /// A selected suite (`0x0203`) and the `backup-wrap` key version.
    Encrypted {
        /// SEAM-02 §3.11 encryption code.
        code: u16,
        /// Key version.
        key_version: u64,
    },
}

/// §3.5.1 `sync_scope`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncScope {
    /// Asynchronous checkpoints only.
    None,
    /// The synchronous protection ledger.
    ProtectionOnly,
    /// Synchronous remote commit.
    All,
}

/// One key version a checkpoint depends on (§3.11 `KeyDependency`; S4.18 T2-1e-2, the SEAM-24 owner's ruling of 17
/// November 2026: all seven fields). The kernel takes each from a served record's header, never from a lease or a
/// KMS call: KEY_CONTEXT gives `bep`, `purpose` and `provider`, WRAPPED_DEK `key_id`, `key_version` and `wrap_alg`.
/// The field order is the canonical sort order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyDependency {
    /// The security domain.
    pub security_domain: [u8; 16],
    /// The writer's bucket encryption profile (SEAM-15 KEY_CONTEXT).
    pub bep: [u8; 16],
    /// SEAM-15 key purpose.
    pub purpose: u16,
    /// The key.
    pub key_id: [u8; 16],
    /// Its version.
    pub key_version: u64,
    /// The key authority that issued it (SEAM-15 `key_provider_id`).
    pub provider: [u8; 16],
    /// SEAM-15 §3.7.3 wrap algorithm.
    pub wrap_alg: u16,
}

/// One stream segment (§3.8); none in a T2-1 `Full`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SegmentReceipt {
    /// Partition.
    pub partition: u16,
    /// Exclusive lower `commit_order`.
    pub from_exclusive: u64,
    /// Inclusive upper `commit_order`.
    pub to_inclusive: u64,
    /// Events in the segment.
    pub events: u32,
    /// The stored segment object.
    pub object: ObjectReceipt,
}

/// CP-005's re-read of the stored manifest (§3.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestReadback {
    /// The manifest's key.
    pub key: String,
    /// SHA-256 of the bytes re-read.
    pub sha256: [u8; 32],
    /// Their length.
    pub size: u64,
    /// The version re-read.
    pub dest_version_id: Option<String>,
    /// Index of the last other receipt the readback follows.
    pub read_after_receipt_index: u32,
    /// The kernel's MAC, as for an [`ObjectReceipt`].
    pub binding_mac: [u8; 32],
}

/// §3.8 `InventoryCommitment`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InventoryCommitment {
    /// §3.10.3 tree over the sorted entries.
    pub merkle_root: [u8; 32],
    /// Records at the barrier (`Full`).
    pub records: u64,
    /// Their stored bytes (`Full`).
    pub stored_bytes: u64,
    /// `Incremental` only; 0 for `Full`.
    pub added: u64,
    /// `Incremental` only; 0 for `Full`.
    pub removed: u64,
    /// The `inv/<seq>/` objects.
    pub parts: Vec<ObjectReceipt>,
}

/// §3.8 `ReceiptCommitment` over new `rec/` objects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceiptCommitment {
    /// Merkle root.
    pub merkle_root: [u8; 32],
    /// Objects.
    pub objects: u64,
    /// Bytes.
    pub bytes: u64,
}

/// §3.8 `ProtectionCommitment`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtectionCommitment {
    /// Highest `protection_generation` included (SEAM-06).
    pub generation_watermark: u64,
    /// SHA-256 over the sorted protection state.
    pub state_digest: [u8; 32],
    /// Last ledger entry covered, when `sync_scope ≥ ProtectionOnly`.
    pub ledger_frontier: Option<u64>,
}

/// The accepted predecessor (§3.7.2 `AcceptedRef`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceptedRef {
    /// Its seq.
    pub seq: u64,
    /// Its barrier.
    pub barrier: BarrierVector,
    /// Its manifest digest ([`manifest::commitment`]).
    pub manifest_digest: [u8; 32],
}

/// The ticket the kernel issues at `OpenCheckpoint` and keeps in `BackupState.open` (§3.7.2). `profile_version` and
/// `provider_profile_generation` are the generations at open, which A3 compares with the current ones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointTicket {
    /// The attempt (`bt`), kernel-issued.
    pub attempt: BackupAttemptId,
    /// The checkpoint (`ck`), kernel-issued.
    pub checkpoint_id: CheckpointId,
    /// Source tenant.
    pub tenant: TenantId,
    /// Source namespace.
    pub namespace: NamespaceId,
    /// The policy.
    pub policy: BackupPolicyId,
    /// `BackupPolicy.generation` at open.
    pub policy_generation: u64,
    /// The policy's repository.
    pub repository: RepositoryId,
    /// `accepted_seq + 1`.
    pub seq: u64,
    /// Kind.
    pub kind: CheckpointKind,
    /// The chain's `Full` seq (`== seq` for `Full`).
    pub base_seq: u64,
    /// The kernel's barrier.
    pub barrier: BarrierVector,
    /// The accepted predecessor.
    pub prev: Option<AcceptedRef>,
    /// The `BackupReader` lease at `barrier_ts`.
    pub snapshot_lease: MvccLeaseId,
    /// `BackupState.builder_fence` at open.
    pub builder_fence: u64,
    /// The policy's encryption at open.
    pub encryption: BackupEncryption,
    /// Expiry, PD TSO milliseconds.
    pub expires_at_tso_ms: u64,
    /// The namespace profile version at open.
    pub profile_version: u64,
    /// The provider-profile generation at open.
    pub provider_profile_generation: u64,
}

/// CP-005's proposal (§3.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointProposal {
    /// The ticket's attempt.
    pub attempt: BackupAttemptId,
    /// The ticket's checkpoint.
    pub checkpoint_id: CheckpointId,
    /// Namespace.
    pub namespace: NamespaceId,
    /// Policy.
    pub policy: BackupPolicyId,
    /// Policy generation.
    pub policy_generation: u64,
    /// Repository.
    pub repository: RepositoryId,
    /// Builder fence.
    pub builder_fence: u64,
    /// CP-005's release digest.
    pub provider_release: ArtifactDigest,
    /// Seq.
    pub seq: u64,
    /// Kind.
    pub kind: CheckpointKind,
    /// Chain base.
    pub base_seq: u64,
    /// Must equal the ticket's barrier digest.
    pub barrier_digest: [u8; 32],
    /// The predecessor's manifest digest.
    pub prev_manifest_digest: Option<[u8; 32]>,
    /// The manifest object.
    pub manifest: ObjectReceipt,
    /// CP-005's re-read of it.
    pub manifest_readback: ManifestReadback,
    /// Per-partition segments (none in T2-1).
    pub segments: Vec<SegmentReceipt>,
    /// The snapshot parts.
    pub snapshot_parts: Vec<ObjectReceipt>,
    /// Inventory.
    pub inventory: InventoryCommitment,
    /// New data objects.
    pub data: ReceiptCommitment,
    /// Protection.
    pub protection: ProtectionCommitment,
    /// SHA-256 over the canonical [`Self::key_dependencies`] ([`key_dependencies_digest`]).
    pub key_dependencies_digest: [u8; 32],
    /// Sorted, unique, one per `(key_id, key_version)`.
    pub key_dependencies: Vec<KeyDependency>,
    /// (S4.18 T2-1e-2) `KeyDependencies.envelopes`: the encrypted records' envelopes and their `env/` parts.
    pub envelopes: EnvelopeCommitment,
    /// Extension state.
    pub extension_state_digest: [u8; 32],
    /// Encryption.
    pub encryption: BackupEncryption,
}

/// The `0xB0` BackupState the kernel read in the acceptance transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupState {
    /// The current builder fence.
    pub builder_fence: u64,
    /// The last accepted checkpoint.
    pub accepted: Option<AcceptedRef>,
    /// The open ticket.
    pub open: Option<CheckpointTicket>,
}

/// The policy row (`0xB0` kind `0x01`) and its destination, as read in the same transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyView {
    /// Policy.
    pub policy: BackupPolicyId,
    /// Current generation.
    pub generation: u64,
    /// Its repository.
    pub repository: RepositoryId,
    /// The namespace the repository descriptor binds.
    pub repository_namespace: NamespaceId,
    /// `state == Active`.
    pub active: bool,
    /// Sync scope.
    pub sync_scope: SyncScope,
    /// `backup_encryption`.
    pub encryption: BackupEncryption,
    /// The destination profile's receipt durability class.
    pub durability: DurabilityClass,
}

/// The kernel's recount of reachable records at `barrier_ts` (A13).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Recount {
    /// Records.
    pub records: u64,
    /// Stored bytes.
    pub stored_bytes: u64,
}

/// The manifest as the kernel itself read it back from the repository (A9): the SHA-256 of the stored object bytes
/// and its decoded body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestRead {
    /// SHA-256 of the stored bytes the kernel read.
    pub sha256: [u8; 32],
    /// The decoded `NXBK` kind-2 body.
    pub body: wire::Manifest,
}

/// Everything [`validate`] checks a proposal against, read by the kernel in its one transaction.
pub struct AcceptanceInputs<'a> {
    /// A1: the proposal came on the admitted CP-005 session.
    pub admitted_session: bool,
    /// A1: that session's admitted release digest.
    pub admitted_release: ArtifactDigest,
    /// A2: the session ticket's scope.
    pub tenant: TenantId,
    /// A2: the session ticket's scope.
    pub namespace: NamespaceId,
    /// The `BackupState` row.
    pub state: &'a BackupState,
    /// The policy row.
    pub policy: &'a PolicyView,
    /// A3: the current namespace profile version.
    pub profile_version: u64,
    /// A3: the current provider-profile generation.
    pub provider_profile_generation: u64,
    /// A4: the ticket's snapshot lease is `Active`.
    pub lease_active: bool,
    /// A10: the namespace protection generation at `barrier_ts` (none in T2-1).
    pub protection_generation_at_barrier: Option<u64>,
    /// A9: the kernel's own readback (`None`: nothing could be read).
    pub manifest: Option<&'a ManifestRead>,
    /// A13: the recount.
    pub recount: Recount,
    /// A13: every key version a counted record needs.
    pub needed_keys: &'a [KeyDependency],
    /// A13 (S4.18 T2-1e, ruling R-e5): what the kernel served and stored for this attempt. `None` only for a caller
    /// that hosts no `FetchRecords` (a test double); storage's kernel always passes it, an empty set included.
    pub served: Option<&'a ServedSet<'a>>,
    /// A8: the receipt MAC.
    pub mac: &'a dyn ReceiptMac,
    /// SHA-256, from the caller's provider.
    pub sha256: &'a dyn Fn(&[u8]) -> [u8; 32],
}

/// (S4.18 T2-1b) The [`AcceptanceInputs`] CP-019 reads from MD inside the acceptance transaction and hands to the
/// kernel's `accept_checkpoint`: everything but the session's facts (A1, A2's scope, A8's MAC and A9's readback).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MdReads {
    /// The `BackupState` row (read for update).
    pub state: BackupState,
    /// The policy row and its destination.
    pub policy: PolicyView,
    /// A3: the current namespace profile version.
    pub profile_version: u64,
    /// A3: the current provider-profile generation.
    pub provider_profile_generation: u64,
    /// A4: the ticket's snapshot lease is `Active` and unexpired at the transaction's timestamp.
    pub lease_active: bool,
    /// A13: the recount at `barrier_ts`.
    pub recount: Recount,
    /// A13: every key version the snapshot's metadata needs beyond the served records' (none read yet).
    pub needed_keys: Vec<KeyDependency>,
    /// A13 (S4.18 T2-1e-2b): the non-empty SEAM-03 `key_ref` (SEAM-15 `KeyRef v1`, 96 bytes) of every live
    /// RecordDirectory `0x22` row at `barrier_ts`, sorted and without duplicates, verbatim. CP-019 does not parse them
    /// (it has no SEAM-15 codec); the kernel parses each through the session's [`KeyRefParse`] and requires its key
    /// version among the ones the proposal must list.
    pub key_refs: Vec<Vec<u8>>,
}

/// (S4.18 T2-1e-2b) What a SEAM-03 `key_ref` (SEAM-15 `KeyRef v1`) names: every [`KeyDependency`] field but the two
/// only the sealed header carries (`bep` from KEY_CONTEXT, `wrap_alg` from WRAPPED_DEK).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NeededKey {
    /// The KeyRef's tenant.
    pub tenant: TenantId,
    /// The KeyRef's namespace.
    pub namespace: NamespaceId,
    /// The KeyRef's security domain; `None` for a namespace-wide purpose (SEAM-15 §3.4).
    pub security_domain: Option<[u8; 16]>,
    /// SEAM-15 key purpose.
    pub purpose: u16,
    /// The key.
    pub key_id: [u8; 16],
    /// Its version.
    pub key_version: u64,
    /// The key authority (`authority_id`).
    pub provider: [u8; 16],
}

impl NeededKey {
    /// Whether `k` is this key version, agreeing on every field the KeyRef names.
    #[must_use]
    pub fn is_met_by(&self, k: &KeyDependency) -> bool {
        self.security_domain.is_none_or(|d| d == k.security_domain)
            && self.purpose == k.purpose
            && self.key_id == k.key_id
            && self.key_version == k.key_version
            && self.provider == k.provider
    }
}

/// (S4.18 T2-1e-2b) The session's strict SEAM-15 `KeyRef v1` parser (storage's `nv-stx-kms-proto`; the kernel and
/// this crate link no SEAM-15 codec): `None` for bytes the parser refuses.
pub type KeyRefParse<'a> = &'a dyn Fn(&[u8]) -> Option<NeededKey>;

/// The §3.8 acceptance check that refused (the table's numbers).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    A1,
    A2,
    A3,
    A4,
    A5,
    A6,
    A7,
    A8,
    A9,
    A10,
    A11,
    A12,
    A13,
}

/// The refusal's code: the §6.1 code its check names, or [`BakCode::FeaturePlanned`] (module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BakCode {
    /// `BAK_PROPOSAL_FENCED`.
    ProposalFenced,
    /// `BAK_SCOPE_MISMATCH` (uniform, discloses nothing).
    ScopeMismatch,
    /// `BAK_PROPOSAL_STALE`.
    ProposalStale,
    /// `BAK_SNAPSHOT_FENCED`.
    SnapshotFenced,
    /// `BAK_BARRIER_INVALID`.
    BarrierInvalid,
    /// `BAK_PROPOSAL_GAP`.
    ProposalGap,
    /// `BAK_CHAIN_BROKEN`.
    ChainBroken,
    /// `BAK_RECEIPT_INVALID`.
    ReceiptInvalid,
    /// `BAK_CHECKPOINT_NOT_DURABLE`.
    CheckpointNotDurable,
    /// `BAK_PROTECTION_INCOMPLETE`.
    ProtectionIncomplete,
    /// `BAK_POLICY_PAUSED`.
    PolicyPaused,
    /// SEAM-20 `ERR_FEATURE_PLANNED` (registered): incremental, segments or encryption in T2-1.
    FeaturePlanned,
}

impl BakCode {
    /// The code's name (§6.1, or SEAM-20 for `FeaturePlanned`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ProposalFenced => "BAK_PROPOSAL_FENCED",
            Self::ScopeMismatch => "BAK_SCOPE_MISMATCH",
            Self::ProposalStale => "BAK_PROPOSAL_STALE",
            Self::SnapshotFenced => "BAK_SNAPSHOT_FENCED",
            Self::BarrierInvalid => "BAK_BARRIER_INVALID",
            Self::ProposalGap => "BAK_PROPOSAL_GAP",
            Self::ChainBroken => "BAK_CHAIN_BROKEN",
            Self::ReceiptInvalid => "BAK_RECEIPT_INVALID",
            Self::CheckpointNotDurable => "BAK_CHECKPOINT_NOT_DURABLE",
            Self::ProtectionIncomplete => "BAK_PROTECTION_INCOMPLETE",
            Self::PolicyPaused => "BAK_POLICY_PAUSED",
            Self::FeaturePlanned => "ERR_FEATURE_PLANNED",
        }
    }
}

/// Why a proposal was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BakRefusal {
    /// The first check that failed.
    pub check: Check,
    /// Its code.
    pub code: BakCode,
}

fn refuse(ok: bool, check: Check, code: BakCode) -> Result<(), BakRefusal> {
    if ok {
        Ok(())
    } else {
        Err(BakRefusal { check, code })
    }
}

/// The prefix of the key-dependency digest v2.
pub const KEY_DIGEST_V2: &[u8] = b"NXBK-keys-v2";
/// One digest entry's length: 16 + 16 + 2 + 16 + 8 + 16 + 2.
pub const KEY_DIGEST_ENTRY_LEN: usize = 76;

/// Whether `deps` is a canonical key-dependency list: strictly ascending (sorted, no duplicate) and one entry per
/// `(key_id, key_version)` (nv-stx7's SEAM-15 P6: two entries naming one key version with other fields disagree).
#[must_use]
pub fn canonical_keys(deps: &[KeyDependency]) -> bool {
    let mut versions: Vec<([u8; 16], u64)> =
        deps.iter().map(|k| (k.key_id, k.key_version)).collect();
    versions.sort_unstable();
    deps.windows(2).all(|w| w[0] < w[1]) && versions.windows(2).all(|w| w[0] != w[1])
}

/// `deps` sorted, duplicates removed (the kernel's union).
#[must_use]
pub fn key_union(deps: impl IntoIterator<Item = KeyDependency>) -> Vec<KeyDependency> {
    let mut v: Vec<KeyDependency> = deps.into_iter().collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// The key-dependency digest v2 (S4.18 T2-1e-2): SHA-256 of [`KEY_DIGEST_V2`] ‖ count u32 ‖ each entry
/// (security_domain [16] ‖ bep [16] ‖ purpose u16 ‖ key_id [16] ‖ key_version u64 ‖ provider [16] ‖ wrap_alg u16),
/// big-endian; `None` unless `deps` is [`canonical_keys`].
#[must_use]
pub fn key_dependencies_digest(
    deps: &[KeyDependency],
    sha256: &dyn Fn(&[u8]) -> [u8; 32],
) -> Option<[u8; 32]> {
    if !canonical_keys(deps) {
        return None;
    }
    let mut b = Vec::with_capacity(16 + KEY_DIGEST_ENTRY_LEN * deps.len());
    b.extend_from_slice(KEY_DIGEST_V2);
    b.extend_from_slice(&u32::try_from(deps.len()).ok()?.to_be_bytes());
    for k in deps {
        b.extend_from_slice(&k.security_domain);
        b.extend_from_slice(&k.bep);
        b.extend_from_slice(&k.purpose.to_be_bytes());
        b.extend_from_slice(&k.key_id);
        b.extend_from_slice(&k.key_version.to_be_bytes());
        b.extend_from_slice(&k.provider);
        b.extend_from_slice(&k.wrap_alg.to_be_bytes());
    }
    Some(sha256(&b))
}

/// Runs A1..A13 (§3.8) on `p` against `i`, in table order; the first failure is the refusal.
///
/// # Errors
/// [`BakRefusal`] naming the failed check and its code.
pub fn validate(p: &CheckpointProposal, i: &AcceptanceInputs<'_>) -> Result<(), BakRefusal> {
    use BakCode as C;
    use Check::*;
    let ticket = i.state.open.as_ref();
    let accepted = i.state.accepted.as_ref();
    // SEAM-24 INV-BAK-01: only the admitted CP-005 session at the current builder fence may propose
    refuse(
        i.admitted_session
            && p.builder_fence == i.state.builder_fence
            && p.provider_release == i.admitted_release,
        A1,
        C::ProposalFenced,
    )?;
    // SEAM-24 INV-BAK-07: the exact namespace, policy and repository, and a repository bound to this namespace
    refuse(
        p.namespace == i.namespace
            && p.policy == i.policy.policy
            && p.repository == i.policy.repository
            && i.policy.repository_namespace == i.namespace
            && ticket.is_none_or(|t| {
                t.tenant == i.tenant
                    && t.namespace == p.namespace
                    && t.policy == p.policy
                    && t.repository == p.repository
            }),
        A2,
        C::ScopeMismatch,
    )?;
    refuse(
        p.policy_generation == i.policy.generation
            && ticket.is_none_or(|t| {
                t.policy_generation == i.policy.generation
                    && t.profile_version == i.profile_version
                    && t.provider_profile_generation == i.provider_profile_generation
            }),
        A3,
        C::ProposalStale,
    )?;
    // SEAM-24 INV-BAK-03: the kernel's own open ticket, barrier and seq; CP-005 chooses none of them
    let Some(t) = ticket else {
        return Err(BakRefusal {
            check: A4,
            code: C::ProposalStale,
        });
    };
    let next_seq = accepted.map_or(1, |a| a.seq.saturating_add(1));
    refuse(
        p.attempt == t.attempt
            && p.checkpoint_id == t.checkpoint_id
            && p.seq == t.seq
            && p.seq == next_seq
            && p.kind == t.kind
            && p.base_seq == t.base_seq
            && p.barrier_digest == t.barrier.digest(i.sha256),
        A4,
        C::ProposalStale,
    )?;
    // SEAM-24 INV-BAK-05: an expired or released snapshot lease fails the attempt; it never continues on a newer one
    refuse(i.lease_active, A4, C::SnapshotFenced)?;
    refuse(p.kind == CheckpointKind::Full, A4, C::FeaturePlanned)?;
    refuse(
        t.barrier.is_well_formed() && accepted.is_none_or(|a| t.barrier.dominates(&a.barrier)),
        A5,
        C::BarrierInvalid,
    )?;
    // ruling R5: a T2-1 Full carries no segments; segment coverage (the real A6) arrives with incrementals
    refuse(p.segments.is_empty(), A6, C::FeaturePlanned)?;
    refuse(
        p.prev_manifest_digest == accepted.map(|a| a.manifest_digest)
            && (p.kind != CheckpointKind::Full || p.base_seq == p.seq),
        A7,
        C::ChainBroken,
    )?;
    a8_receipts(p, i)?;
    a9_readback(p, t, i)?;
    // ruling R5/A10: no protection generation exists yet, so only sync_scope None can be complete
    refuse(
        i.policy.sync_scope == SyncScope::None
            && i.protection_generation_at_barrier
                .is_none_or(|g| p.protection.generation_watermark >= g),
        A10,
        C::ProtectionIncomplete,
    )?;
    refuse(
        i.policy.encryption == BackupEncryption::None,
        A11,
        C::FeaturePlanned,
    )?;
    refuse(
        p.encryption == i.policy.encryption && t.encryption == i.policy.encryption,
        A11,
        C::ProposalStale,
    )?;
    // SEAM-24 INV-BAK-02: a paused policy never accepts (pause never manufactures a checkpoint)
    refuse(i.policy.active, A12, C::PolicyPaused)?;
    // SEAM-24 INV-BAK-28: (T2-1e-2, the owner's ruling) the key versions listed are EXACTLY the ones the served
    // records and the snapshot need: none missing (a key retired under a retained backup), none extra or forged
    let needed = key_union(
        i.needed_keys.iter().copied().chain(
            i.served
                .iter()
                .flat_map(|s| s.records.iter().filter_map(|r| r.key)),
        ),
    );
    refuse(
        p.inventory.records == i.recount.records
            && p.inventory.stored_bytes == i.recount.stored_bytes
            && p.inventory.added == 0
            && p.inventory.removed == 0
            && key_dependencies_digest(&p.key_dependencies, i.sha256)
                == Some(p.key_dependencies_digest)
            && p.key_dependencies == needed
            && i.served.is_none_or(|s| served_matches(p, s, i.sha256)),
        A13,
        C::ProposalGap,
    )
}

/// A13 (S4.18 T2-1e, ruling R-e5): the proposal's inventory is exactly the records the kernel served, each whole and
/// with every one of its `rec/` parts put; and its data commitment is exactly the kernel's own over those puts.
fn served_matches(
    p: &CheckpointProposal,
    s: &ServedSet<'_>,
    sha256: &dyn Fn(&[u8]) -> [u8; 32],
) -> bool {
    // SEAM-24 INV-BAK-01: no record counts as backed up unless the kernel served all of it and stored every part
    let stored = |rid: &[u8; 16], part: u32| {
        let key = crate::verify::data_record_key(rid, part);
        s.rec.binary_search_by(|o| o.0.as_str().cmp(&key)).is_ok()
    };
    let whole = s
        .records
        .iter()
        .all(|r| r.complete && r.parts > 0 && (0..r.parts).all(|i| stored(&r.entry.record_id, i)));
    let entries: Vec<Entry> = s.records.iter().map(|r| r.entry).collect();
    let stored_bytes = entries
        .iter()
        .try_fold(0u64, |a, e| a.checked_add(e.stored_len));
    let inventory_ok = inventory::merkle_root(&entries, sha256)
        .is_ok_and(|root| root == p.inventory.merkle_root)
        && u64::try_from(entries.len()).is_ok_and(|n| n == p.inventory.records)
        && stored_bytes == Some(p.inventory.stored_bytes);
    let data_ok = inventory::data_commitment(s.rec, sha256).is_ok_and(|d| d == p.data);
    whole && inventory_ok && data_ok && envelopes_match(p, s, sha256)
}

/// A13 (S4.18 T2-1e-2, the owner's ruling): the envelope commitment is exactly the kernel's served envelopes (every
/// encrypted record's, none other; their root and count), and its parts are exactly the `env/` parts the kernel stored
/// for this attempt, which between them hold every served envelope once (each part's body was the served envelopes at
/// its put). A plaintext checkpoint commits to the empty root, no record and no part.
fn envelopes_match(
    p: &CheckpointProposal,
    s: &ServedSet<'_>,
    sha256: &dyn Fn(&[u8]) -> [u8; 32],
) -> bool {
    // SEAM-24 INV-BAK-10: no unwrapped key reaches the repository; the envelopes are the stored wrapped DEKs, verbatim
    let sealed: Vec<&inventory::ServedRecord> =
        s.records.iter().filter(|r| r.envelope.is_some()).collect();
    let leaves: Vec<[u8; 32]> = sealed.iter().filter_map(|r| r.envelope).collect();
    let root = crate::container::merkle_root_of_leaf_hashes(&leaves, sha256);
    let mut held: Vec<[u8; 16]> = s
        .env
        .iter()
        .flat_map(|o| o.records.iter().copied())
        .collect();
    held.sort_unstable();
    let sealed_ids: Vec<[u8; 16]> = sealed.iter().map(|r| r.entry.record_id).collect();
    let mut keys: Vec<(&str, [u8; 32], u64)> = p
        .envelopes
        .parts
        .iter()
        .map(|r| (r.key.as_str(), r.sha256, r.size))
        .collect();
    keys.sort_unstable();
    let stored: Vec<(&str, [u8; 32], u64)> = s
        .env
        .iter()
        .map(|o| (o.key.as_str(), o.sha256, o.size))
        .collect();
    // every record a key was served for carries its envelope, and the reverse
    let paired = s
        .records
        .iter()
        .all(|r| r.key.is_some() == r.envelope.is_some());
    paired
        && p.envelopes.merkle_root == root
        && u64::try_from(sealed.len()).is_ok_and(|n| n == p.envelopes.records)
        && held == sealed_ids
        && keys == stored
}

/// A8: every receipt's durability is the destination's, and its MAC is the kernel's for this scope.
fn a8_receipts(p: &CheckpointProposal, i: &AcceptanceInputs<'_>) -> Result<(), BakRefusal> {
    let scope = ReceiptScope {
        namespace: p.namespace,
        repository: p.repository,
        attempt: p.attempt,
        seq: p.seq,
    };
    let rb = &p.manifest_readback;
    let readback_ok = mac_matches(
        i.mac,
        &mac_input(
            &scope,
            &rb.key,
            rb.size,
            &rb.sha256,
            rb.dest_version_id.as_deref(),
        ),
        &rb.binding_mac,
    );
    // SEAM-24 INV-BAK-07: a receipt cannot move between namespaces, repositories, attempts or checkpoints
    refuse(
        readback_ok
            && receipts(p)
                .all(|r| r.durability == i.policy.durability && r.mac_valid(&scope, i.mac)),
        Check::A8,
        BakCode::ReceiptInvalid,
    )
}

/// Every receipt the proposal carries but the readback.
fn receipts(p: &CheckpointProposal) -> impl Iterator<Item = &ObjectReceipt> {
    std::iter::once(&p.manifest)
        .chain(&p.snapshot_parts)
        .chain(&p.inventory.parts)
        .chain(&p.envelopes.parts)
        .chain(p.segments.iter().map(|s| &s.object))
}

/// A9: the readback re-read the manifest after every other object, the kernel's own read has the same bytes, and the
/// body commits to exactly what the proposal says.
fn a9_readback(
    p: &CheckpointProposal,
    t: &CheckpointTicket,
    i: &AcceptanceInputs<'_>,
) -> Result<(), BakRefusal> {
    let rb = &p.manifest_readback;
    let others = p.snapshot_parts.len()
        + p.inventory.parts.len()
        + p.envelopes.parts.len()
        + p.segments.len();
    let after_all =
        usize::try_from(rb.read_after_receipt_index).is_ok_and(|n| n.saturating_add(1) >= others);
    let body_ok = i.manifest.is_some_and(|m| {
        m.sha256 == p.manifest.sha256
            && manifest::strip(&m.body) == manifest::strip(&manifest::body(t, p, 0))
    });
    refuse(
        rb.key == p.manifest.key
            && rb.sha256 == p.manifest.sha256
            && rb.size == p.manifest.size
            && rb.dest_version_id == p.manifest.dest_version_id
            && after_all
            && body_ok,
        Check::A9,
        BakCode::CheckpointNotDurable,
    )
}

#[cfg(test)]
#[path = "proposal_tests.rs"]
mod tests;
