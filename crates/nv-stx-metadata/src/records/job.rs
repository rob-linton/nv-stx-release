//! SEAM-03 §3.6 / SEAM-16 §3.18 (WP-D2-04 task 2, slice 1): the bodies v1 of Job `0x82` (`schema_id` 0x031E) and
//! its JobQueueIndex `0x83` entry (0x031F), the hand-written prost mirror of `schemas/records/md/job.v1.proto`.
//!
//! Decoding and encoding use [`super::publication::decode_body`] / [`super::publication::encode_body`]: wire decode,
//! the canonical re-encode check (R4), then [`Body::check`] (R1, R2). Every refusal is `MD_VALUE_MALFORMED`. The
//! job's `job_id` repeats its key; the writer builds both from one ID.

use super::publication::{Body, at_most, bad, id, opt_id};
use crate::error::MdCodecError;

/// `schema_id` of the Job body.
pub const JOB_SCHEMA_ID: u16 = 0x031E;
/// `schema_id` of the JobQueueIndex entry body.
pub const JOB_QUEUE_ENTRY_SCHEMA_ID: u16 = 0x031F;
/// (Slice 5) `schema_id` of the JobIdempotencyIndex entry body. 0x0323, not 0x0321: #1655 took DestinationGrant's
/// 0x0321 (#1669) and `tests/md_schema_id_unique.rs` now refuses any shared ID.
pub const JOB_IDEMPOTENCY_ENTRY_SCHEMA_ID: u16 = 0x0323;
/// `schema_version` of the job bodies.
pub const JOB_SCHEMA_VERSION: u16 = 1;
/// `job.v1.proto`: a checkpoint is at most 4 KiB (SEAM-16 §3.18.1 `progress`).
pub const MAX_JOB_PROGRESS_LEN: usize = 4096;
/// `job.v1.proto`: a HookDelivery hook name is 1..=64 bytes.
pub const MAX_JOB_HOOK_LEN: usize = 64;
/// `job.v1.proto`: an outcome code is at most 64 bytes.
pub const MAX_JOB_OUTCOME_LEN: usize = 64;
/// `job.v1.proto`: (S4.25 sweep) a delete cursor is at most 1024 bytes, an S3 object key's bound.
pub const MAX_JOB_DELETE_CURSOR_LEN: usize = 1024;
/// `job.v1.proto` `kind` 1: HookDelivery (SEAM-16 §3.18.1 `JobKind`), the only kind v1 holds.
pub const JOB_KIND_HOOK_DELIVERY: u32 = 1;

/// SEAM-16 §3.18.1 `JobState`, as `job.v1.proto` codes it (append-only; an unknown code never decodes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum JobState {
    Queued = 1,
    Leased = 2,
    Running = 3,
    StagedOutput = 4,
    Succeeded = 5,
    Retryable = 6,
    Indeterminate = 7,
    DeadLetter = 8,
    Cancelled = 9,
}

impl JobState {
    /// The state `code` names; `None` for any other value.
    #[must_use]
    pub const fn from_code(code: u32) -> Option<Self> {
        Some(match code {
            1 => Self::Queued,
            2 => Self::Leased,
            3 => Self::Running,
            4 => Self::StagedOutput,
            5 => Self::Succeeded,
            6 => Self::Retryable,
            7 => Self::Indeterminate,
            8 => Self::DeadLetter,
            9 => Self::Cancelled,
            _ => return None,
        })
    }

    /// The state's code.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// The SEAM-16 §3.18.1 state name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Leased => "leased",
            Self::Running => "running",
            Self::StagedOutput => "staged-output",
            Self::Succeeded => "succeeded",
            Self::Retryable => "retryable",
            Self::Indeterminate => "indeterminate",
            Self::DeadLetter => "dead-letter",
            Self::Cancelled => "cancelled",
        }
    }
}

/// Job body, family `0x82`, keyed `(job_id)`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Job {
    /// JobId (SEAM-02 0x0045), 16 B; equal to the key's `job_id`.
    #[prost(bytes = "vec", tag = "1")]
    pub job_id: Vec<u8>,
    /// [`JOB_KIND_HOOK_DELIVERY`].
    #[prost(uint32, tag = "2")]
    pub kind: u32,
    #[prost(string, tag = "3")]
    pub hook: String,
    /// A [`JobState`] code.
    #[prost(uint32, tag = "4")]
    pub state: u32,
    #[prost(uint64, tag = "5")]
    pub fence: u64,
    /// Empty or 16 B.
    #[prost(bytes = "vec", tag = "6")]
    pub lease_holder: Vec<u8>,
    #[prost(uint64, tag = "7")]
    pub lease_expires_ms: u64,
    #[prost(uint32, tag = "8")]
    pub attempts: u32,
    #[prost(uint64, tag = "9")]
    pub next_due_ms: u64,
    /// At most [`MAX_JOB_PROGRESS_LEN`] bytes.
    #[prost(bytes = "vec", tag = "10")]
    pub progress: Vec<u8>,
    #[prost(uint32, tag = "11")]
    pub input_partition: u32,
    #[prost(uint64, tag = "12")]
    pub input_order: u64,
    /// CommitId, 16 B, or empty.
    #[prost(bytes = "vec", tag = "13")]
    pub input_commit_id: Vec<u8>,
    #[prost(int64, tag = "14")]
    pub updated_ns: i64,
    /// (Slice 4) The registered code of the last failed attempt, or of the refusal that ended the job; at most
    /// [`MAX_JOB_OUTCOME_LEN`] bytes of `[A-Z0-9_]`, empty when none.
    #[prost(string, tag = "15")]
    pub outcome: String,
    /// (Slice 5) SEAM-16 §3.18.3 `IdempotencyKey`: 32 B, or empty for a job written before slice 5.
    #[prost(bytes = "vec", tag = "16")]
    pub idempotency_key: Vec<u8>,
    /// (Slice 5) Dead-lettered because its attempts were spent, never for a refusal; only such a job is replayed
    /// automatically.
    #[prost(bool, tag = "17")]
    pub exhausted: bool,
    /// (Slice 5) Dead-letter replays so far.
    #[prost(uint32, tag = "18")]
    pub replays: u32,
    /// (WP-D2-05 slice 1) The derived output's InternalGenerationId, 16 B, written in its publication's own
    /// transaction; empty until then. A job that carries one never publishes again (MKT §10 L499).
    #[prost(bytes = "vec", tag = "19")]
    pub output_generation: Vec<u8>,
    /// (WP-D2-04 S3.4 slice 4, CT-EXT-34) The PluginBindingId the job delivers for, 16 B, or empty on a feed with no
    /// PluginBinding record.
    #[prost(bytes = "vec", tag = "20")]
    pub binding_id: Vec<u8>,
    /// (Slice 4) The binding generation the job runs under, at least 1; 0 exactly when `binding_id` is empty.
    #[prost(uint64, tag = "21")]
    pub binding_generation: u64,
    /// (S4.25 sweep) The highest object key this job deleted, at most [`MAX_JOB_DELETE_CURSOR_LEN`] bytes, written in
    /// the delete's own transaction on the locked row at the lease's fence; kept on takeover; empty = none. A proposal
    /// for a key at or below it (raw byte order) deletes nothing.
    #[prost(bytes = "vec", tag = "22")]
    pub delete_cursor: Vec<u8>,
}

impl Job {
    /// The body's [`JobState`] (`check` has refused every other code).
    #[must_use]
    pub fn job_state(&self) -> Option<JobState> {
        JobState::from_code(self.state)
    }
}

impl Body for Job {
    const SCHEMA_ID: u16 = JOB_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(&self.job_id, "job_id is not a 16-byte non-zero id")?;
        if self.kind != JOB_KIND_HOOK_DELIVERY {
            return Err(bad("job kind is not HookDelivery"));
        }
        if self.hook.is_empty() || self.hook.len() > MAX_JOB_HOOK_LEN {
            return Err(bad("job hook is not 1..=64 bytes"));
        }
        if JobState::from_code(self.state).is_none() {
            return Err(bad("job state is not a JobState code"));
        }
        // a lease holder comes with a lease grant (fence >= 1), and only then
        opt_id(
            &self.lease_holder,
            "job lease_holder is not a 16-byte non-zero token",
        )?;
        if self.lease_holder.is_empty() != (self.fence == 0) {
            return Err(bad("job lease_holder and fence disagree"));
        }
        at_most(
            &self.progress,
            MAX_JOB_PROGRESS_LEN,
            "job progress exceeds 4 KiB",
        )?;
        if self.input_order == 0 {
            return Err(bad("job input_order is 0"));
        }
        if self.input_partition > u32::from(u16::MAX) {
            return Err(bad("job input_partition exceeds u16"));
        }
        if self.outcome.len() > MAX_JOB_OUTCOME_LEN
            || !self
                .outcome
                .bytes()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
        {
            return Err(bad("job outcome is not a registered code name"));
        }
        if !self.idempotency_key.is_empty() && self.idempotency_key.len() != 32 {
            return Err(bad("job idempotency_key is not 32 bytes"));
        }
        // only a dead-letter job is exhausted
        if self.exhausted && self.state != u32::from(JobState::DeadLetter.code()) {
            return Err(bad("job is exhausted but not dead-letter"));
        }
        opt_id(
            &self.output_generation,
            "job output_generation is not a 16-byte non-zero id",
        )?;
        // slice 4: a binding comes with its generation (>= 1), and only then
        opt_id(
            &self.binding_id,
            "job binding_id is not a 16-byte non-zero id",
        )?;
        if self.binding_id.is_empty() != (self.binding_generation == 0) {
            return Err(bad("job binding_id and binding_generation disagree"));
        }
        at_most(
            &self.delete_cursor,
            MAX_JOB_DELETE_CURSOR_LEN,
            "job delete_cursor exceeds 1024 bytes",
        )?;
        opt_id(
            &self.input_commit_id,
            "job input_commit_id is not a 16-byte non-zero id",
        )
    }
}

/// JobQueueIndex entry body, family `0x83`, keyed `(state:u8, due_ns:u64, job_id)`.
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct JobQueueEntry {
    #[prost(uint64, tag = "1")]
    pub fence: u64,
}

impl Body for JobQueueEntry {
    const SCHEMA_ID: u16 = JOB_QUEUE_ENTRY_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        Ok(())
    }
}

/// (Slice 5) JobIdempotencyIndex entry body, family `0x86`, keyed `(idem_key:digest)`: the job holding the key.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct JobIdempotencyEntry {
    /// JobId, 16 B.
    #[prost(bytes = "vec", tag = "1")]
    pub job_id: Vec<u8>,
}

impl Body for JobIdempotencyEntry {
    const SCHEMA_ID: u16 = JOB_IDEMPOTENCY_ENTRY_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(
            &self.job_id,
            "job idempotency entry job_id is not a 16-byte non-zero id",
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::super::publication::{decode_body, encode_body};
    use super::*;

    fn leased() -> Job {
        Job {
            job_id: vec![0x45; 16],
            kind: JOB_KIND_HOOK_DELIVERY,
            hook: "object.committed".into(),
            state: u32::from(JobState::Leased.code()),
            fence: 1,
            lease_holder: vec![0xA1; 16],
            lease_expires_ms: 60_000,
            attempts: 1,
            next_due_ms: 0,
            progress: Vec::new(),
            input_partition: 9,
            input_order: 3,
            input_commit_id: vec![0x21; 16],
            updated_ns: 1,
            outcome: "EXT_PROVIDER_UNAVAILABLE".into(),
            idempotency_key: vec![0x1D; 32],
            exhausted: false,
            replays: 0,
            output_generation: Vec::new(),
            binding_id: Vec::new(),
            binding_generation: 0,
            delete_cursor: Vec::new(),
        }
    }

    /// (S4.25 sweep) Job field 22 `delete_cursor`. ALLOW: a cursor of up to 1024 bytes round-trips. DENY: a body whose
    /// cursor exceeds 1024 bytes does not decode (`MD_VALUE_MALFORMED`) and is never encoded.
    #[test]
    fn s425_a_delete_cursor_round_trips_and_one_over_1024_bytes_is_refused() {
        use prost::Message as _;
        for len in [1, MAX_JOB_DELETE_CURSOR_LEN] {
            let mut j = leased();
            j.delete_cursor = vec![b'k'; len];
            assert_eq!(decode_body::<Job>(&encode_body(&j).unwrap()).unwrap(), j);
        }
        let mut over = leased();
        over.delete_cursor = vec![b'k'; MAX_JOB_DELETE_CURSOR_LEN + 1];
        let e = decode_body::<Job>(&over.encode_to_vec()).unwrap_err();
        assert_eq!(e.code(), "MD_VALUE_MALFORMED");
        assert_eq!(encode_body(&over).unwrap_err().code(), "MD_VALUE_MALFORMED");
    }

    /// ALLOW: a leased job round-trips; DENY: each rule break is refused `MD_VALUE_MALFORMED`.
    #[test]
    fn a_job_body_round_trips_and_each_rule_break_is_refused() {
        let j = leased();
        assert_eq!(decode_body::<Job>(&encode_body(&j).unwrap()).unwrap(), j);
        // WP-D2-05 slice 1: a recorded output generation round-trips
        let mut out = leased();
        out.output_generation = vec![0x6E; 16];
        assert_eq!(
            decode_body::<Job>(&encode_body(&out).unwrap()).unwrap(),
            out
        );
        // S3.4 slice 4: a job on a binding round-trips with its generation
        let mut bound = leased();
        bound.binding_id = vec![0xB1; 16];
        bound.binding_generation = 3;
        assert_eq!(
            decode_body::<Job>(&encode_body(&bound).unwrap()).unwrap(),
            bound
        );
        let breaks: [fn(&mut Job); 18] = [
            |j| j.binding_id = vec![0xB1; 16],
            |j| j.binding_generation = 1,
            |j| j.binding_id = vec![0xB1; 15],
            |j| j.binding_id = vec![0; 16],
            |j| j.output_generation = vec![0x6E; 15],
            |j| j.output_generation = vec![0; 16],
            |j| j.idempotency_key = vec![1; 31],
            |j| j.exhausted = true,
            |j| j.outcome = "ext_provider".into(),
            |j| j.outcome = "A".repeat(MAX_JOB_OUTCOME_LEN + 1),
            |j| j.job_id = vec![0; 16],
            |j| j.kind = 2,
            |j| j.hook = String::new(),
            |j| j.state = 10,
            |j| j.lease_holder = Vec::new(),
            |j| j.progress = vec![0; MAX_JOB_PROGRESS_LEN + 1],
            |j| j.input_order = 0,
            |j| j.input_partition = 70_000,
        ];
        for f in breaks {
            let mut b = leased();
            f(&mut b);
            assert!(b.check().is_err(), "{b:?}");
        }
        // a queued job holds no lease: no holder with fence 0
        let mut q = leased();
        q.fence = 0;
        q.lease_holder.clear();
        q.state = u32::from(JobState::Queued.code());
        assert!(q.check().is_ok());
        q.lease_holder = vec![0xA1; 16];
        assert!(q.check().is_err());
    }
}
