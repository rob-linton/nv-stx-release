//! SEAM-03 §3.6 / SEAM-24 §3.14.2 (S4.18 T4-1b): the BackupRecord `0xB0` kind `0x06` RestoreRecord body v1
//! (`schema_id` 0x034F) keyed `(kind 0x06, restore_id)`, and kind `0x0D` RestoreHead (0x0350) keyed `(kind 0x0D, id =
//! the namespace's own NamespaceId)`; pilot allocations in MD's `0x03xx` range (the SEAM-24/SEAM-03 owner nv-stx5's
//! ruling R4 of 21 November 2026, both checked free against main and every open `origin/PR/*` branch), the hand-written
//! prost mirror of `schemas/records/md/restore.v1.proto`.
//!
//! The T4-1 subset: a record is stored `Planned`, `Failed` or `Aborted` only. `Planning` is never durable (planning
//! writes the record already `Planned` or `Failed` in one transaction, ruling R8), and the later states arrive with
//! their slices. S4.18 T4-2 adds `Validated` and `Staging` (without a `schema_version` bump, the SEAM-24 owner's ruling
//! R-f of 22 November 2026: no T4-1 binary is deployed elsewhere) and the stage generation: 0 while `Planned` or
//! `Validated`, ≥ 1 while `Staging`, any value once `Failed` or `Aborted`. S4.18 T4-3a adds `Staged` (generation ≥ 1)
//! and the staging cursor, fields 25-29, still `schema_version` 1 (the SEAM-24 owner's ruling Q3): batches, rows, the
//! stage chain and the last batch digest are zero or empty before `Staging`, the two digests are 32 bytes exactly when a
//! batch was staged, `Staged` needs one, and `discard_pending` is set only on a `Failed` or `Aborted` restore whose
//! `0x31` rows are not yet deleted. S4.18 T4-3b adds `Verified` (held to `Staged`'s rules) and field 24
//! `restored_levels`, still `schema_version` 1 (ruling Q3: 24 and its name were T4-1 placeholders that never carried
//! data): empty unless `Verified`, `Failed` or `Aborted`, non-zero bucket IDs strictly ascending, at most
//! [`MAX_RESTORED_LEVELS`]. S4.18 T4-3e adds field 30 `reservation_id` (V7), still `schema_version` 1: empty or a
//! 16-byte non-zero id, never set before `Staging`. S4.18 T4-3f adds field 31 `reserve_estimate` (V7), still
//! `schema_version` 1: present only with a plan. S4.18 T4-3f-2a adds field 32 `record_lease`, still `schema_version` 1:
//! empty or a 16-byte non-zero id, never set before `Staging`. S4.18 T4-3f-2b adds field 33 `driver_node`, still
//! `schema_version` 1: empty or a 16-byte non-zero NodeId, never set before `Staging` ([`RestoreRecord::driven_by`]);
//! CP-019's start always writes it, and a `Staging` or `Staged` record without it is unowned. Only a sealed (`allow_unsealed` false), namespace-scope restore is stored. The body refuses what v1 does not run rather than store a value nobody enforces.
//! The tenant and namespace are the value header's (INV-MD-05). Only CP-019's restore create, abort, validate and start
//! transactions write either row (`ScopePurpose::RestoreAdmin`), and (S4.18 T4-3a) its staging transactions
//! (`ScopePurpose::RestoreStage`).

use super::backup_state::MAX_CODE_LEN;
use super::publication::{Body, bad, id};
use crate::error::MdCodecError;

/// `schema_id` of [`RestoreRecord`] (pilot allocation).
pub const RESTORE_RECORD_SCHEMA_ID: u16 = 0x034F;
/// `schema_id` of [`RestoreHead`] (pilot allocation).
pub const RESTORE_HEAD_SCHEMA_ID: u16 = 0x0350;
/// `schema_version` of both bodies.
pub const RESTORE_SCHEMA_VERSION: u16 = 1;

/// Selector kind `Latest`.
pub const SELECTOR_LATEST: u32 = 1;
/// Selector kind `Seq`.
pub const SELECTOR_SEQ: u32 = 2;
/// Target mode `Replace` (`nv_stx_backup::restore::TargetMode::code`).
pub const TARGET_REPLACE: u32 = 1;
/// Target mode `Rollback`.
pub const TARGET_ROLLBACK: u32 = 2;
/// Scope `Namespace` (bucket scope reserved, SEAM-24 OD-BAK-08).
pub const SCOPE_NAMESPACE: u32 = 1;
/// The longest trust anchor (DER SubjectPublicKeyInfo) a record stores.
pub const MAX_ANCHOR_LEN: usize = 2048;
/// The most entries of each dependency list.
pub const MAX_DEPENDENCIES: usize = 64;
/// The longest dependency entry.
pub const MAX_DEPENDENCY_LEN: usize = 128;
/// (S4.18 T4-3b) The most `restored_levels` entries a record stores (SEAM-24 ruling Q-C; the record stays under the
/// 64 KiB value bound).
pub const MAX_RESTORED_LEVELS: usize = 1_024;

/// A restore's state (SEAM-24 §3.14.2, in the diagram's order). 0 is invalid. v1 stores `Planned`, `Validated`,
/// `Staging`, `Staged`, `Verified`, `Failed` and `Aborted` only ([`RestoreRecordState::stored_in_v1`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, ::prost::Enumeration)]
#[repr(i32)]
pub enum RestoreRecordState {
    Unspecified = 0,
    Planning = 1,
    Planned = 2,
    Validated = 3,
    Staging = 4,
    Staged = 5,
    Verified = 6,
    Promoting = 7,
    Completed = 8,
    Failed = 9,
    Aborted = 10,
}

impl RestoreRecordState {
    /// Whether v1 stores this state.
    #[must_use]
    pub const fn stored_in_v1(self) -> bool {
        matches!(
            self,
            Self::Planned
                | Self::Validated
                | Self::Staging
                | Self::Staged
                | Self::Verified
                | Self::Failed
                | Self::Aborted
        )
    }

    /// Whether the restore is over (`Completed`, `Failed`, `Aborted`): it no longer holds the namespace's open slot.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        // SEAM-24 INV-BAK-12: a non-terminal restore holds the namespace's one open-restore slot
        matches!(self, Self::Completed | Self::Failed | Self::Aborted)
    }
}

/// SEAM-24 §3.14.2 `source.selector`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RestoreSelectorBody {
    /// [`SELECTOR_LATEST`] or [`SELECTOR_SEQ`].
    #[prost(uint32, tag = "1")]
    pub kind: u32,
    /// ≥ 1 exactly when `kind` is [`SELECTOR_SEQ`], else 0.
    #[prost(uint64, tag = "2")]
    pub requested_seq: u64,
}

/// SEAM-24 §3.14.2 `dependencies`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RestoreDependenciesBody {
    #[prost(string, repeated, tag = "1")]
    pub missing_plugins: Vec<String>,
    #[prost(string, repeated, tag = "2")]
    pub missing_keys: Vec<String>,
    #[prost(string, repeated, tag = "3")]
    pub unsupported_schemas: Vec<String>,
}

/// (S4.18 T4-3b) SEAM-24 §3.14.2 `restored_levels` entry: one bucket's restored levels.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RestoredLevelBody {
    /// The `BucketId`, 16 B, never all zero.
    #[prost(bytes = "vec", tag = "1")]
    pub bucket_id: Vec<u8>,
    /// Σ `logical_length` of the bucket's restored Object versions, current and noncurrent (SEAM-21 dimension
    /// `0x0004` `logical_total_bytes`).
    #[prost(uint64, tag = "2")]
    pub logical_total_bytes: u64,
    /// The bucket's restored ObjectVersion rows, delete markers included.
    #[prost(uint64, tag = "3")]
    pub versions: u64,
}

/// RestoreRecord v1 (`0x034F`), family `0xB0` kind `0x06`, keyed `(kind 0x06, restore_id)`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RestoreRecord {
    /// `RestoreId` (`rd`), 16 B, kernel-issued; equal to the key's.
    #[prost(bytes = "vec", tag = "1")]
    pub restore_id: Vec<u8>,
    /// Empty in v1.
    #[prost(bytes = "vec", tag = "2")]
    pub operation_id: Vec<u8>,
    /// The BackupPolicy the request names, 16 B.
    #[prost(bytes = "vec", tag = "3")]
    pub policy_id: Vec<u8>,
    /// The policy's Destination, 16 B.
    #[prost(bytes = "vec", tag = "4")]
    pub dest_id: Vec<u8>,
    /// The policy's `RepositoryId`, 16 B.
    #[prost(bytes = "vec", tag = "5")]
    pub repository_id: Vec<u8>,
    /// Required.
    #[prost(message, optional, tag = "6")]
    pub selector: Option<RestoreSelectorBody>,
    /// ≥ 1.
    #[prost(uint64, tag = "7")]
    pub resolved_seq: u64,
    /// `false` only (OD-BAK-11 default).
    #[prost(bool, tag = "8")]
    pub allow_unsealed: bool,
    /// [`TARGET_REPLACE`] or [`TARGET_ROLLBACK`].
    #[prost(uint32, tag = "9")]
    pub target_mode: u32,
    /// [`SCOPE_NAMESPACE`].
    #[prost(uint32, tag = "10")]
    pub scope: u32,
    /// The operator's trust anchor, DER SubjectPublicKeyInfo, 1..=[`MAX_ANCHOR_LEN`] B.
    #[prost(bytes = "vec", tag = "11")]
    pub trust_anchor_spki: Vec<u8>,
    /// SHA-256 of `trust_anchor_spki`, 32 B (the caller's provider computes it; MD has no crypto).
    #[prost(bytes = "vec", tag = "12")]
    pub trust_anchor_sha256: Vec<u8>,
    /// `CheckpointId`, 16 B: required when `Planned`, empty or 16 B otherwise.
    #[prost(bytes = "vec", tag = "13")]
    pub checkpoint_id: Vec<u8>,
    /// The acceptance's manifest commitment, 32 B: required when `Planned`, empty or 32 B otherwise.
    #[prost(bytes = "vec", tag = "14")]
    pub manifest_digest: Vec<u8>,
    /// `== resolved_seq` when `Planned` (a `Full`).
    #[prost(uint64, tag = "15")]
    pub base_seq: u64,
    /// 32 B: required when `Planned`, empty or 32 B otherwise.
    #[prost(bytes = "vec", tag = "16")]
    pub plan_digest: Vec<u8>,
    /// 0 while `Planned` or `Validated`, ≥ 1 while `Staging` (each `start` moves it to the next generation), any value
    /// once `Failed` or `Aborted`.
    #[prost(uint64, tag = "17")]
    pub stage_generation: u64,
    #[prost(enumeration = "RestoreRecordState", tag = "18")]
    pub state: i32,
    /// A SEAM-20 code name exactly when `Failed`.
    #[prost(string, tag = "19")]
    pub failure_code: String,
    /// Required (may be empty).
    #[prost(message, optional, tag = "20")]
    pub dependencies: Option<RestoreDependenciesBody>,
    /// The caller's `PrincipalId`, 16 B.
    #[prost(bytes = "vec", tag = "21")]
    pub requested_by: Vec<u8>,
    /// (S4.18 T4-3b) The per-bucket restored levels, computed at `Staged → Verified`: empty unless `Verified`, `Failed`
    /// or `Aborted`; strictly ascending by bucket, at most [`MAX_RESTORED_LEVELS`].
    #[prost(message, repeated, tag = "24")]
    pub restored_levels: Vec<RestoredLevelBody>,
    /// (S4.18 T4-3a) Batches staged into domain `0x31` (0 before `Staging`; ≥ 1 when `Staged`).
    #[prost(uint32, tag = "25")]
    pub staged_batches: u32,
    /// (S4.18 T4-3a) Rows staged.
    #[prost(uint64, tag = "26")]
    pub staged_rows: u64,
    /// (S4.18 T4-3a) The stage chain, 32 B exactly when `staged_batches` ≥ 1, else empty.
    #[prost(bytes = "vec", tag = "27")]
    pub stage_chain: Vec<u8>,
    /// (S4.18 T4-3a) The last batch's content digest, 32 B exactly when `staged_batches` ≥ 1, else empty.
    #[prost(bytes = "vec", tag = "28")]
    pub last_batch_digest: Vec<u8>,
    /// (S4.18 T4-3a) `0x31` rows are left to delete; only when `Failed` or `Aborted` (the head is kept until drained).
    #[prost(bool, tag = "29")]
    pub discard_pending: bool,
    /// (S4.18 T4-3e, V7) The `ReservationId` (16 B, never all zero) of the restore's kind-12 QuotaReservation `0x60`,
    /// taken at `Validated → Staging` when the namespace has a `Max` grant; empty before `Staging`, when nothing was
    /// reserved and once it is released. Empty on a `Staging`-or-later restore does NOT mean none: a reader looks the
    /// reservation up by its anchor (the `restore_id`).
    #[prost(bytes = "vec", tag = "30")]
    pub reservation_id: Vec<u8>,
    /// (S4.18 T4-3f, V7) The verified manifest's `inventory.stored_bytes`, written with the plan and never changed: the
    /// estimate the `Validated → Staging` start reserves. `Some` exactly when a plan was recorded (an explicit 0 is a
    /// plan whose inventory lists no records); `None` on a record written before this field, whose start CP-019
    /// refuses rather than reserve 0.
    #[prost(uint64, optional, tag = "31")]
    pub reserve_estimate: Option<u64>,
    /// (S4.18 T4-3f-2a, SEAM-24 owner's Q-S03-1, XO-confirmed field 32) The `StagingLeaseId` (16 B, never all zero) the
    /// restored records are written under, minted by the `Validated → Staging` start when absent and kept across every
    /// later start (`g → g + 1`); empty before `Staging`. The reclaimer honours it only while the namespace's head names
    /// this restore and the restore's driver holds it (SEAM-05 INV-IO-23, nv-stx's condition (a)).
    #[prost(bytes = "vec", tag = "32")]
    pub record_lease: Vec<u8>,
    /// (S4.18 T4-3f-2b) The `NodeId` (16 B, never all zero) of the storage node that drives the restore's staging:
    /// written by every start (`Validated → Staging` and `g → g + 1`) from the starting node's admitted identity (its
    /// scope's grant), carried unchanged by every later write; empty before `Staging`. A `Staging` or `Staged` record
    /// with it empty (written before this field) is unowned: CP-019 writes none without it, and no node resumes it.
    #[prost(bytes = "vec", tag = "33")]
    pub driver_node: Vec<u8>,
}

/// RestoreHead v1 (`0x0350`), family `0xB0` kind `0x0D`, keyed `(kind 0x0D, id = the namespace's own NamespaceId)`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RestoreHead {
    /// The `RestoreId` of the namespace's non-terminal restore, 16 B; `None` when none is open.
    #[prost(bytes = "vec", optional, tag = "1")]
    pub open: Option<Vec<u8>>,
}

/// Whether `code` has the SEAM-20 code-name shape `[A-Z][A-Z0-9_]{0,63}`.
fn code_shape(code: &str) -> bool {
    let b = code.as_bytes();
    b.first().is_some_and(u8::is_ascii_uppercase)
        && b.len() <= MAX_CODE_LEN
        && b.iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_')
}

/// Empty, or exactly `len` bytes.
fn empty_or(b: &[u8], len: usize, what: &'static str) -> Result<(), MdCodecError> {
    if b.is_empty() || b.len() == len {
        Ok(())
    } else {
        Err(bad(what))
    }
}

impl RestoreSelectorBody {
    fn check(&self) -> Result<(), MdCodecError> {
        let ok = match self.kind {
            SELECTOR_LATEST => self.requested_seq == 0,
            SELECTOR_SEQ => self.requested_seq >= 1,
            _ => false,
        };
        if ok {
            Ok(())
        } else {
            Err(bad("restore selector is not Latest or Seq(n >= 1)"))
        }
    }
}

impl RestoreDependenciesBody {
    fn check(&self) -> Result<(), MdCodecError> {
        for list in [
            &self.missing_plugins,
            &self.missing_keys,
            &self.unsupported_schemas,
        ] {
            if list.len() > MAX_DEPENDENCIES
                || list
                    .iter()
                    .any(|e| e.is_empty() || e.len() > MAX_DEPENDENCY_LEN)
            {
                return Err(bad("restore dependencies exceed their bounds"));
            }
        }
        Ok(())
    }
}

impl RestoreRecord {
    /// (S4.18 T4-3f-2b) Whether `node` (16 B) is the node this restore's staging is driven by: false for an unowned
    /// record (`driver_node` empty) and for every other node.
    #[must_use]
    pub fn driven_by(&self, node: &[u8; 16]) -> bool {
        self.driver_node.as_slice() == node.as_slice()
    }

    /// (S4.18 T4-3a) The staging cursor's rules for a record in `state` (module docs).
    fn check_cursor(&self, state: RestoreRecordState) -> Result<(), MdCodecError> {
        let staged = self.staged_batches >= 1;
        // SEAM-24 INV-BAK-12: the chain and last digest exist exactly when a batch was staged; rows only with batches
        let shape = if staged {
            self.stage_chain.len() == 32 && self.last_batch_digest.len() == 32
        } else {
            self.stage_chain.is_empty()
                && self.last_batch_digest.is_empty()
                && self.staged_rows == 0
        };
        if !shape {
            return Err(bad(
                "restore stage_chain or last_batch_digest is not 32 bytes exactly when a batch is staged",
            ));
        }
        let ok = match state {
            // nothing is staged before Staging
            RestoreRecordState::Planned | RestoreRecordState::Validated => !staged,
            // SEAM-24 INV-BAK-12: a Staged (and, T4-3b, a Verified) restore counted at least one batch
            RestoreRecordState::Staged | RestoreRecordState::Verified => staged,
            _ => true,
        };
        // SEAM-24 INV-BAK-12: (ruling Q5) a discard is owed only by a restore that is over
        let discard_ok = !self.discard_pending
            || matches!(
                state,
                RestoreRecordState::Failed | RestoreRecordState::Aborted
            );
        if ok && discard_ok {
            Ok(())
        } else {
            Err(bad(
                "restore staging cursor is set before Staging, empty when Staged, or a discard is pending while live",
            ))
        }
    }

    /// (S4.18 T4-3b) The `restored_levels` rules for a record in `state` (module docs).
    fn check_levels(&self, state: RestoreRecordState) -> Result<(), MdCodecError> {
        if self.restored_levels.is_empty() {
            return Ok(());
        }
        // SEAM-24 INV-BAK-12: levels exist only once verification computed them (and survive a later fail or abort)
        if !matches!(
            state,
            RestoreRecordState::Verified | RestoreRecordState::Failed | RestoreRecordState::Aborted
        ) {
            return Err(bad("restore restored_levels set before Verified"));
        }
        if self.restored_levels.len() > MAX_RESTORED_LEVELS {
            return Err(bad("restore restored_levels above 1,024 entries"));
        }
        let mut prev: Option<&[u8]> = None;
        for l in &self.restored_levels {
            id(
                &l.bucket_id,
                "restore restored_levels bucket_id is not a 16-byte non-zero id",
            )?;
            if prev.is_some_and(|p| p >= l.bucket_id.as_slice()) {
                return Err(bad(
                    "restore restored_levels are not strictly ascending by bucket_id",
                ));
            }
            prev = Some(&l.bucket_id);
        }
        Ok(())
    }
}

impl Body for RestoreRecord {
    const SCHEMA_ID: u16 = RESTORE_RECORD_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(&self.restore_id, "restore_id is not a 16-byte non-zero id")?;
        id(
            &self.policy_id,
            "restore policy_id is not a 16-byte non-zero id",
        )?;
        id(
            &self.dest_id,
            "restore dest_id is not a 16-byte non-zero id",
        )?;
        id(
            &self.repository_id,
            "restore repository_id is not a 16-byte non-zero id",
        )?;
        id(
            &self.requested_by,
            "restore requested_by is not a 16-byte non-zero id",
        )?;
        if !self.operation_id.is_empty() {
            return Err(bad("restore operation_id is not empty (v1)"));
        }
        self.selector
            .as_ref()
            .ok_or_else(|| bad("restore selector absent"))?
            .check()?;
        self.dependencies
            .as_ref()
            .ok_or_else(|| bad("restore dependencies absent"))?
            .check()?;
        if self.resolved_seq == 0 {
            return Err(bad("restore resolved_seq is 0"));
        }
        // SEAM-24 INV-BAK-24 OD-BAK-11: only a sealed checkpoint is restored in v1
        if self.allow_unsealed {
            return Err(bad(
                "restore allow_unsealed is true (v1 restores sealed only)",
            ));
        }
        if !matches!(self.target_mode, TARGET_REPLACE | TARGET_ROLLBACK)
            || self.scope != SCOPE_NAMESPACE
        {
            return Err(bad("restore target_mode or scope unknown"));
        }
        if self.trust_anchor_spki.is_empty() || self.trust_anchor_spki.len() > MAX_ANCHOR_LEN {
            return Err(bad("restore trust_anchor_spki is empty or too long"));
        }
        if self.trust_anchor_sha256.len() != 32 {
            return Err(bad("restore trust_anchor_sha256 is not 32 bytes"));
        }
        let state = RestoreRecordState::try_from(self.state)
            .ok()
            .filter(|s| s.stored_in_v1())
            .ok_or_else(|| {
                bad(
                    "restore state is not Planned, Validated, Staging, Staged, Verified, Failed or Aborted (v1)",
                )
            })?;
        // SEAM-24 INV-BAK-12: (T4-2, ruling R-a) only a Staging (and, T4-3a, a Staged; T4-3b, a Verified) restore has
        // a live stage generation, and it is never 0
        let generation_ok = match state {
            RestoreRecordState::Planned | RestoreRecordState::Validated => {
                self.stage_generation == 0
            }
            RestoreRecordState::Staging
            | RestoreRecordState::Staged
            | RestoreRecordState::Verified => self.stage_generation >= 1,
            _ => true,
        };
        if !generation_ok {
            return Err(bad(
                "restore stage_generation is not 0 before Staging or is 0 while Staging",
            ));
        }
        empty_or(
            &self.checkpoint_id,
            16,
            "restore checkpoint_id is not 16 bytes",
        )?;
        if !self.checkpoint_id.is_empty() {
            id(&self.checkpoint_id, "restore checkpoint_id is all zero")?;
        }
        empty_or(
            &self.manifest_digest,
            32,
            "restore manifest_digest is not 32 bytes",
        )?;
        empty_or(&self.plan_digest, 32, "restore plan_digest is not 32 bytes")?;
        // SEAM-24 INV-BAK-07: a planned, validated or staging restore names the one sealed Full checkpoint its plan
        // digest binds
        if matches!(
            state,
            RestoreRecordState::Planned
                | RestoreRecordState::Validated
                | RestoreRecordState::Staging
                | RestoreRecordState::Staged
                | RestoreRecordState::Verified
        ) && (self.checkpoint_id.is_empty()
            || self.manifest_digest.is_empty()
            || self.plan_digest.is_empty()
            || self.base_seq != self.resolved_seq)
        {
            return Err(bad(
                "a Planned, Validated, Staging, Staged or Verified restore lacks its checkpoint, manifest digest, plan digest or Full base",
            ));
        }
        self.check_cursor(state)?;
        self.check_levels(state)?;
        // SEAM-24 INV-BAK-12: (S4.18 T4-3e) a restore reserves at Validated -> Staging, never before
        if !self.reservation_id.is_empty() {
            id(
                &self.reservation_id,
                "restore reservation_id is not a 16-byte non-zero id",
            )?;
            if matches!(
                state,
                RestoreRecordState::Planned | RestoreRecordState::Validated
            ) {
                return Err(bad("restore reservation_id set before Staging"));
            }
        }
        // SEAM-24 INV-BAK-12: (S4.18 T4-3f) the start's estimate comes only from a recorded plan
        if self.reserve_estimate.is_some() && self.plan_digest.is_empty() {
            return Err(bad("restore reserve_estimate set without a plan"));
        }
        // SEAM-24 INV-BAK-29: (S4.18 T4-3f-2a) the restored records' staging lease is minted at Validated -> Staging
        if !self.record_lease.is_empty() {
            id(
                &self.record_lease,
                "restore record_lease is not a 16-byte non-zero id",
            )?;
            if matches!(
                state,
                RestoreRecordState::Planned | RestoreRecordState::Validated
            ) {
                return Err(bad("restore record_lease set before Staging"));
            }
        }
        // SEAM-24 INV-BAK-12: (S4.18 T4-3f-2b) the driving node is named by a start, never before Staging
        if !self.driver_node.is_empty() {
            id(
                &self.driver_node,
                "restore driver_node is not a 16-byte non-zero id",
            )?;
            if matches!(
                state,
                RestoreRecordState::Planned | RestoreRecordState::Validated
            ) {
                return Err(bad("restore driver_node set before Staging"));
            }
        }
        let failed = state == RestoreRecordState::Failed;
        if failed != !self.failure_code.is_empty() || (failed && !code_shape(&self.failure_code)) {
            return Err(bad(
                "restore failure_code is not a code name exactly when Failed",
            ));
        }
        Ok(())
    }
}

impl Body for RestoreHead {
    const SCHEMA_ID: u16 = RESTORE_HEAD_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        if let Some(open) = &self.open {
            id(open, "restore head open is not a 16-byte non-zero id")?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "restore_tests.rs"]
mod tests;
