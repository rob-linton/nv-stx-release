//! The job context behind host methods 0x0009 `heartbeat` and 0x0008 `checkpoint` (SEAM-16 §3.12.4 "job context",
//! §3.18; S3.4 / WP-D2-04 slice 1).
//!
//! A [`JobLease`] is the coordinator's lease of the one job an invocation delivers. The host passes it to
//! `BrokerSession::notify_job` for that one invocation; the broker then issues the invocation one Job handle and
//! answers the worker's heartbeats and checkpoints through the port. The port answers from the coordinator's durable
//! job record, which checks the holder, fence and lease on every step (`EXT_LEASE_FENCED` once they no longer match),
//! so the worker's refusal only mirrors that record: the coordinator still refuses the attempt's `finish` on its own,
//! whether or not the worker ever called (owner constraint of 12 November 2026). [DESIGN] interim: the M1 subset of
//! §3.13's `JobContext` (heartbeat and checkpoint, no progress read-back, no dependencies or outputs yet).

use nv_stx_extension_api::errors::ExtError;

/// The largest checkpoint (§3.18.1: at most 4 KiB), checked by the broker before the port is asked. Equal to the job
/// record's `MAX_JOB_PROGRESS_LEN` (SEAM-03), which storage's tests hold it to.
pub const MAX_CHECKPOINT: usize = 4096;

/// The lease of the job one invocation delivers (module docs).
pub trait JobLease: Send + Sync {
    /// The worker is still working: renew the lease. `Err(EXT_LEASE_FENCED)` when the coordinator's record no longer
    /// names this lease; any other `Err` is the coordinator's own failure (`EXT_DEPENDENCY_UNAVAILABLE`).
    fn heartbeat(&self) -> Result<(), ExtError>;

    /// Record `progress` (at most [`MAX_CHECKPOINT`] bytes) as the job's checkpoint, under the lease. Errors as for
    /// [`Self::heartbeat`].
    fn checkpoint(&self, progress: &[u8]) -> Result<(), ExtError>;
}
