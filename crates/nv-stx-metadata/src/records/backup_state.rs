//! SEAM-03 §3.6 / SEAM-24 §3.3 (S4.18 T2-1b): the BackupRecord `0xB0` kind `0x03` BackupState body v1 (`schema_id`
//! 0x0341) keyed `(kind 0x03, policy_id)`, and kind `0x04` Checkpoint (0x0342) keyed `(kind 0x04, checkpoint_id)`; pilot
//! allocations in MD's `0x03xx` range, the hand-written prost mirror of `schemas/records/md/backup-state.v1.proto`.
//!
//! The T2-1 subset (XO rulings R5-R7, 16 November 2026): `Full` checkpoints only, the explicit `none` backup encryption
//! only, and of §3.3's BackupState fields only `accepted {seq, barrier, manifest_digest}`, `open` (the ticket) and
//! `builder_fence`. The body refuses what v1 does not run (an `Incremental` kind, another encryption code) rather than
//! store a value nobody enforces. The tenant and namespace are the value header's (INV-MD-05). Only CP-019's ticket and
//! acceptance transactions write either row (`ScopePurpose::BackupTicket`).

use super::publication::{Body, bad, id};
use crate::error::MdCodecError;

/// `schema_id` of [`BackupState`] (pilot allocation).
pub const BACKUP_STATE_SCHEMA_ID: u16 = 0x0341;
/// `schema_id` of [`Checkpoint`] (pilot allocation).
pub const CHECKPOINT_SCHEMA_ID: u16 = 0x0342;
/// `schema_version` of both bodies.
pub const BACKUP_STATE_SCHEMA_VERSION: u16 = 1;
/// The `kind` code `Full` (the only one v1 stores).
pub const KIND_FULL: u32 = 1;
/// SEAM-02 family `0x02` code `0x0201`, the explicit `none` encryption (the only one v1 stores).
pub const ENCRYPTION_NONE: u32 = 0x0201;
/// The most partitions a barrier names (SEAM-03 §3.12 Frontier v1).
pub const MAX_PARTITIONS: u32 = 256;
/// The longest `code` (a SEAM-20 code name, `[A-Z][A-Z0-9_]{0,63}`).
pub const MAX_CODE_LEN: usize = 64;

/// A checkpoint's state (SEAM-24 §3.3 kind `0x04`). 0 is invalid.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ::prost::Enumeration)]
#[repr(i32)]
pub enum CheckpointState {
    Unspecified = 0,
    /// The ticket is open; CP-005 is building.
    Open = 1,
    /// The kernel's A-commit accepted it.
    Accepted = 2,
    /// A proposal for it was refused; `code` names why.
    Rejected = 3,
    /// Its snapshot lease expired or it was abandoned; `code` names why.
    Abandoned = 4,
}

/// SEAM-24 §3.7.2 `BarrierVector`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct BarrierBody {
    /// PD TSO of the protected snapshot, > 0.
    #[prost(uint64, tag = "1")]
    pub barrier_ts: u64,
    /// P, 1..=[`MAX_PARTITIONS`].
    #[prost(uint32, tag = "2")]
    pub partitions: u32,
    /// Exactly `partitions` entries (0: no event yet in that partition).
    #[prost(uint64, repeated, tag = "3")]
    pub last_order: Vec<u64>,
}

/// SEAM-24 §3.7.2 `AcceptedRef`: the last accepted checkpoint.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AcceptedRefBody {
    /// ≥ 1.
    #[prost(uint64, tag = "1")]
    pub seq: u64,
    /// Required.
    #[prost(message, optional, tag = "2")]
    pub barrier: Option<BarrierBody>,
    /// The manifest commitment, 32 bytes.
    #[prost(bytes = "vec", tag = "3")]
    pub manifest_digest: Vec<u8>,
    /// The A-commit transaction's start TSO, ≥ 1 (the SEAM-24 owner's ruling of 17 November 2026).
    #[prost(uint64, tag = "4")]
    pub accepted_commit_ts: u64,
}

/// SEAM-24 §3.7.2 `CheckpointTicket`, less its tenant and namespace (the value header's).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct TicketBody {
    /// `BackupAttemptId` (`bt`), 16 B, kernel-issued.
    #[prost(bytes = "vec", tag = "1")]
    pub attempt: Vec<u8>,
    /// `CheckpointId` (`ck`), 16 B, kernel-issued.
    #[prost(bytes = "vec", tag = "2")]
    pub checkpoint_id: Vec<u8>,
    /// `BackupPolicy.generation` at open, ≥ 1.
    #[prost(uint64, tag = "3")]
    pub policy_generation: u64,
    /// The policy's `RepositoryId`, 16 B.
    #[prost(bytes = "vec", tag = "4")]
    pub repository_id: Vec<u8>,
    /// `accepted.seq + 1` (1 with nothing accepted).
    #[prost(uint64, tag = "5")]
    pub seq: u64,
    /// [`KIND_FULL`].
    #[prost(uint32, tag = "6")]
    pub kind: u32,
    /// `== seq` for `Full`.
    #[prost(uint64, tag = "7")]
    pub base_seq: u64,
    /// Required.
    #[prost(message, optional, tag = "8")]
    pub barrier: Option<BarrierBody>,
    /// Equal to the state's `accepted` (absent with nothing accepted).
    #[prost(message, optional, tag = "9")]
    pub prev: Option<AcceptedRefBody>,
    /// The `BackupReader` ProtectedTimestampLease (`MvccLeaseId`), 16 B.
    #[prost(bytes = "vec", tag = "10")]
    pub snapshot_lease: Vec<u8>,
    /// `BackupState.builder_fence` at open.
    #[prost(uint64, tag = "11")]
    pub builder_fence: u64,
    /// [`ENCRYPTION_NONE`].
    #[prost(uint32, tag = "12")]
    pub encryption: u32,
    /// The lease's expiry, PD TSO physical milliseconds, > 0.
    #[prost(uint64, tag = "13")]
    pub expires_at_tso_ms: u64,
    /// The namespace profile version at open (0: the namespace has none).
    #[prost(uint64, tag = "14")]
    pub profile_version: u64,
    /// The provider-profile generation at open (0: none recorded in MD yet).
    #[prost(uint64, tag = "15")]
    pub provider_profile_generation: u64,
}

/// BackupState v1 (`0x0341`), family `0xB0` kind `0x03`, keyed `(kind 0x03, policy_id)`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct BackupState {
    /// `BackupPolicyId`, 16 B; equal to the key's.
    #[prost(bytes = "vec", tag = "1")]
    pub policy_id: Vec<u8>,
    /// The last accepted checkpoint; changed only by the A-commit.
    #[prost(message, optional, tag = "2")]
    pub accepted: Option<AcceptedRefBody>,
    /// The open ticket: at most one per policy.
    #[prost(message, optional, tag = "3")]
    pub open: Option<TicketBody>,
    /// The builder fence.
    #[prost(uint64, tag = "4")]
    pub builder_fence: u64,
}

/// Checkpoint v1 (`0x0342`), family `0xB0` kind `0x04`, keyed `(kind 0x04, checkpoint_id)`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Checkpoint {
    /// `CheckpointId`, 16 B; equal to the key's.
    #[prost(bytes = "vec", tag = "1")]
    pub checkpoint_id: Vec<u8>,
    /// The ticket's `BackupAttemptId`, 16 B.
    #[prost(bytes = "vec", tag = "2")]
    pub attempt: Vec<u8>,
    /// The policy, 16 B.
    #[prost(bytes = "vec", tag = "3")]
    pub policy_id: Vec<u8>,
    /// ≥ 1.
    #[prost(uint64, tag = "4")]
    pub seq: u64,
    /// [`KIND_FULL`].
    #[prost(uint32, tag = "5")]
    pub kind: u32,
    /// `== seq` for `Full`.
    #[prost(uint64, tag = "6")]
    pub base_seq: u64,
    /// Required.
    #[prost(message, optional, tag = "7")]
    pub barrier: Option<BarrierBody>,
    /// The manifest commitment, 32 B: present exactly when `Accepted`.
    #[prost(bytes = "vec", optional, tag = "8")]
    pub manifest_digest: Option<Vec<u8>>,
    #[prost(enumeration = "CheckpointState", tag = "9")]
    pub state: i32,
    /// The refusal's code name (SEAM-20 shape): present exactly when `Rejected` or `Abandoned`.
    #[prost(string, tag = "10")]
    pub code: String,
    /// The repository bytes the checkpoint wrote: present exactly when `Accepted`.
    #[prost(uint64, optional, tag = "11")]
    pub bytes: Option<u64>,
    /// The A-commit transaction's start TSO, ≥ 1: present exactly when `Accepted`.
    #[prost(uint64, optional, tag = "12")]
    pub accepted_commit_ts: Option<u64>,
}

impl BarrierBody {
    fn check(&self) -> Result<(), MdCodecError> {
        let ok = self.barrier_ts > 0
            && (1..=MAX_PARTITIONS).contains(&self.partitions)
            && usize::try_from(self.partitions).is_ok_and(|p| p == self.last_order.len());
        if ok {
            Ok(())
        } else {
            Err(bad("barrier is not a well-formed vector"))
        }
    }
}

fn barrier(b: Option<&BarrierBody>) -> Result<(), MdCodecError> {
    b.ok_or_else(|| bad("barrier absent"))?.check()
}

fn digest(d: &[u8], what: &'static str) -> Result<(), MdCodecError> {
    if d.len() == 32 {
        Ok(())
    } else {
        Err(bad(what))
    }
}

impl AcceptedRefBody {
    fn check(&self) -> Result<(), MdCodecError> {
        if self.seq == 0 {
            return Err(bad("accepted seq is 0"));
        }
        barrier(self.barrier.as_ref())?;
        // SEAM-24 INV-BAK-04: the A-commit's start TSO, never 0 (the owner's ruling: never 0 or a wall clock)
        if self.accepted_commit_ts == 0 {
            return Err(bad("accepted accepted_commit_ts is 0"));
        }
        digest(
            &self.manifest_digest,
            "accepted manifest_digest is not 32 bytes",
        )
    }
}

/// A `Full` checkpoint's position: `seq ≥ 1`, kind [`KIND_FULL`], `base_seq == seq` (v1 stores no incremental).
fn full(seq: u64, kind: u32, base_seq: u64) -> Result<(), MdCodecError> {
    if seq == 0 || kind != KIND_FULL || base_seq != seq {
        return Err(bad(
            "not a Full checkpoint at seq >= 1 (v1 stores Full only)",
        ));
    }
    Ok(())
}

impl TicketBody {
    fn check(&self, accepted: Option<&AcceptedRefBody>) -> Result<(), MdCodecError> {
        id(&self.attempt, "ticket attempt is not a 16-byte non-zero id")?;
        id(
            &self.checkpoint_id,
            "ticket checkpoint_id is not a 16-byte non-zero id",
        )?;
        id(
            &self.repository_id,
            "ticket repository_id is not a 16-byte non-zero id",
        )?;
        id(
            &self.snapshot_lease,
            "ticket snapshot_lease is not a 16-byte non-zero id",
        )?;
        if self.policy_generation == 0 || self.expires_at_tso_ms == 0 {
            return Err(bad("ticket policy_generation or expiry is 0"));
        }
        full(self.seq, self.kind, self.base_seq)?;
        barrier(self.barrier.as_ref())?;
        // SEAM-24 INV-BAK-08: v1 stores only the explicit none code; it never implies a plaintext source
        if self.encryption != ENCRYPTION_NONE {
            return Err(bad("ticket encryption is not the explicit none code"));
        }
        // SEAM-24 INV-BAK-03: the ticket's predecessor is the state's accepted checkpoint and its seq the next one
        let next = accepted.map_or(Some(1), |a| a.seq.checked_add(1));
        if self.prev.as_ref() != accepted || next != Some(self.seq) {
            return Err(bad(
                "ticket prev or seq does not follow the accepted checkpoint",
            ));
        }
        Ok(())
    }
}

impl Body for BackupState {
    const SCHEMA_ID: u16 = BACKUP_STATE_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(
            &self.policy_id,
            "state policy_id is not a 16-byte non-zero id",
        )?;
        if let Some(a) = &self.accepted {
            a.check()?;
        }
        if let Some(t) = &self.open {
            t.check(self.accepted.as_ref())?;
        }
        Ok(())
    }
}

/// Whether `code` has the SEAM-20 code-name shape `[A-Z][A-Z0-9_]{0,63}`.
fn code_shape(code: &str) -> bool {
    let b = code.as_bytes();
    b.first().is_some_and(u8::is_ascii_uppercase)
        && b.len() <= MAX_CODE_LEN
        && b.iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_')
}

impl Body for Checkpoint {
    const SCHEMA_ID: u16 = CHECKPOINT_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(
            &self.checkpoint_id,
            "checkpoint_id is not a 16-byte non-zero id",
        )?;
        id(
            &self.attempt,
            "checkpoint attempt is not a 16-byte non-zero id",
        )?;
        id(
            &self.policy_id,
            "checkpoint policy_id is not a 16-byte non-zero id",
        )?;
        full(self.seq, self.kind, self.base_seq)?;
        barrier(self.barrier.as_ref())?;
        let state = CheckpointState::try_from(self.state)
            .ok()
            .filter(|s| *s != CheckpointState::Unspecified)
            .ok_or_else(|| bad("checkpoint state unspecified or unknown"))?;
        let accepted = state == CheckpointState::Accepted;
        let refused = matches!(
            state,
            CheckpointState::Rejected | CheckpointState::Abandoned
        );
        // SEAM-24 INV-BAK-01: a digest and bytes exist only for an accepted checkpoint, a code only for a refused one
        if self.manifest_digest.is_some() != accepted
            || self.bytes.is_some() != accepted
            || self.accepted_commit_ts.is_some() != accepted
        {
            return Err(bad(
                "checkpoint digest, bytes and accepted_commit_ts present exactly when Accepted",
            ));
        }
        if self.accepted_commit_ts == Some(0) {
            return Err(bad("checkpoint accepted_commit_ts is 0"));
        }
        if let Some(d) = &self.manifest_digest {
            digest(d, "checkpoint manifest_digest is not 32 bytes")?;
        }
        if refused != !self.code.is_empty() || (refused && !code_shape(&self.code)) {
            return Err(bad(
                "checkpoint code is not a code name exactly when Rejected or Abandoned",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "backup_state_tests.rs"]
mod tests;
