//! The job context behind host methods 0x0009 `heartbeat` and 0x0008 `checkpoint` (SEAM-16 §3.12.4 "job context",
//! §3.18; S3.4 / WP-D2-04 slice 1), and the derived output a job stages through 0x0003 `begin_output`, 0x0004
//! `write_output` and 0x0005 `finish_output` (S3.2 output methods), and (S4.24 slice 1) the catalog snapshot of the
//! job's own bucket behind 0x0010 `catalog_snapshot`.
//!
//! A [`JobLease`] is the coordinator's lease of the one job an invocation delivers. The host passes it to
//! `BrokerSession::notify_job` for that one invocation; the broker then issues the invocation one Job handle and
//! answers the worker's heartbeats and checkpoints through the port. The port answers from the coordinator's durable
//! job record, which checks the holder, fence and lease on every step (`EXT_LEASE_FENCED` once they no longer match),
//! so the worker's refusal only mirrors that record: the coordinator still refuses the attempt's `finish` on its own,
//! whether or not the worker ever called (owner constraint of 12 November 2026). [DESIGN] interim: the M1 subset of
//! §3.13's `JobContext` (heartbeat, checkpoint and one staged output; no progress read-back or dependencies).
//!
//! A staged output is a proposal only (SEAM-16 §3.15, INV-EXT-26): the host publishes it through its
//! `PublicationSink`, which rechecks the destination grant, authority and the job fence in the publication
//! transaction. The default lease names no grant and stages nothing, so a host that does not publish outputs answers
//! `begin_output` with `EXT_UNSUPPORTED`, never a fake success.

use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::publication::DerivedOutput;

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

    /// (S3.2 output methods) The `DestinationGrantId` bytes the host publishes this job's derived output under, or
    /// `None` when it publishes none (the default). The worker's `begin_output` must name exactly this grant: a worker
    /// never picks its grant (SEAM-14 INV-AUZ-36).
    fn output_grant(&self) -> Option<[u8; 16]> {
        None
    }

    /// (S3.2 output methods; SEAM-16 owner's rulings Q1, Q3 and Q4 of 16 November 2026) The output port's check at
    /// `begin_output`, after the broker has matched `grant` to [`Self::output_grant`]: the host reads the grant's
    /// record and refuses (`EXT_CAPABILITY_DENIED`, nothing opened) unless it covers this job's output now, with `key`
    /// inside the grant's folder prefix whenever the grant names one. `Ok` is the most bytes the output may have:
    /// the host's share of min(sink inline bound, 1 MiB, max_output_ratio × the source's length), which the broker
    /// clamps to `MAX_OUTPUT_BODY` again and enforces before any chunk past it is kept. The host remembers what it
    /// read, so [`Self::stage_output`] can recheck the grant at finish. The default opens nothing and answers
    /// `EXT_UNSUPPORTED`.
    fn open_output(
        &self,
        grant: [u8; 16],
        key: &[u8],
        content_type: &[u8],
    ) -> Result<usize, ExtError> {
        let _ = (grant, key, content_type);
        Err(ExtError::Unsupported)
    }

    /// (S3.2 output methods) Stages `out`, already checked by the broker against `DerivedOutput::check`, as this job's
    /// derived output: a proposal the host publishes after the job's answer (INV-EXT-26). Before staging, the host
    /// rechecks the grant it read at [`Self::open_output`] (SEAM-16 owner's ruling Q1): still live, the same generation
    /// and the same binding, else `EXT_CAPABILITY_DENIED` and nothing is staged. The default stages nothing and
    /// answers `EXT_UNSUPPORTED`.
    fn stage_output(&self, out: DerivedOutput) -> Result<(), ExtError> {
        let _ = out;
        Err(ExtError::Unsupported)
    }

    /// (S3.9 slice 3) `len` bytes at `offset` of the committed source version this job was enqueued for: the exact
    /// generation its event names, in the event's own bucket, read under a context the host mints for this job, never
    /// the key's current version (SEAM-16 INV-EXT-32/33). The broker asks only after its own `read_range` checks passed
    /// (`source.read` in the invocation's allowlist, the invocation's own Source handle, the sequential offset and
    /// `offset + len` within the object's length), and refuses any answer other than exactly `len` bytes
    /// (`EXT_DEPENDENCY_UNAVAILABLE`). A host that cannot read a source answers `EXT_UNSUPPORTED` (the default), and
    /// the broker then reads the session's own source bytes, if any (local development).
    fn read_source(&self, offset: u64, len: u32) -> Result<Vec<u8>, ExtError> {
        let _ = (offset, len);
        Err(ExtError::Unsupported)
    }

    /// (S4.24 slice 1) Opens the job's catalog snapshot: the host pins one metadata timestamp of the job's own bucket
    /// (its context minted for the job, never named by the worker) and answers how long the snapshot may be read: at
    /// most the metadata hold and never past the job's lease as the coordinator's record names it now. The broker
    /// refuses every scan once that time has passed (`ERR_SNAPSHOT_EXPIRED`). A host with no catalog answers
    /// `EXT_UNSUPPORTED` (the default).
    fn catalog_open(&self) -> Result<std::time::Duration, ExtError> {
        Err(ExtError::Unsupported)
    }

    /// (S4.24 slice 1) The next page of the snapshot [`Self::catalog_open`] pinned: the job's bucket's current objects
    /// in key order strictly after `after` (`None`: from the first; always the last key an earlier page of this
    /// snapshot answered, or its [`CatalogPage::resume`], which the broker keeps), at most `limit` (1..=[`MAX_CATALOG_ROWS`]) rows and `max_bytes` of rows
    /// ([`CatalogRow::size`]); `done` when no row follows. The host checks the job's lease and the snapshot's hold
    /// before it reads, and answers `ERR_SNAPSHOT_EXPIRED` past either, never a short or empty page. The default
    /// answers `EXT_UNSUPPORTED`.
    fn catalog_scan(
        &self,
        after: Option<&[u8]>,
        limit: u32,
        max_bytes: usize,
    ) -> Result<CatalogPage, ExtError> {
        let _ = (after, limit, max_bytes);
        Err(ExtError::Unsupported)
    }

    /// (S4.24 slice 1) The snapshot is closed (by the worker, or when its invocation ends): the host drops what it
    /// pinned. The default holds nothing.
    fn catalog_close(&self) {}

    /// (S4.25 task 2; SEAM-16 §3.12.4 0x000E `propose_mutation`, `mutation.propose:delete`) Proposes deleting `key` of
    /// the job's own bucket as the open catalog snapshot sees it: the host resolves the version the key had at the
    /// snapshot's timestamp and applies the delete only after every apply-time recheck passes (INV-EXT-26). The broker
    /// has checked the job and snapshot handles and the key's bounds. `Err(DependencyUnavailable)` is a deferral (a
    /// recheck the host could not evaluate now; nothing deleted), `Err(LeaseFenced)` a lost lease,
    /// `Err(SnapshotExpired)` a snapshot past its lease or with no page read yet. The default applies nothing.
    fn propose_delete(&self, key: &[u8]) -> Result<ProposalAnswer, ExtError> {
        let _ = key;
        Err(ExtError::Unsupported)
    }
}

/// (S4.25 task 2) A proposal's answer when the host decided it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProposalAnswer {
    /// Applied: the version is deleted.
    Applied,
    /// Nothing to delete: no current object at the snapshot, or the version is gone (a replay).
    Absent,
    /// Refused for good, nothing deleted, with the refusal's registered code name.
    Refused(&'static str),
}

/// (S4.25 task 2) The longest key a proposal may name: an S3 object key's bound.
pub const MAX_PROPOSAL_KEY: usize = 1024;

/// (S4.24 slice 1) The most rows one catalog page may hold (SEAM-03 `MAX_SCAN_READ`).
pub const MAX_CATALOG_ROWS: u32 = 256;

/// (S4.24 slice 1) One current object of the job's bucket: exactly the fields SEAM-03 owner's condition C6 allows (no
/// version-internal ID, owner, principal, locator or key reference).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogRow {
    /// The object key.
    pub key: Vec<u8>,
    /// Its current version's length.
    pub logical_length: u64,
    /// Its ETag, at most 64 bytes.
    pub etag: Vec<u8>,
    /// Its last-modified time, Unix nanoseconds.
    pub last_modified_ns: i64,
    /// Its storage class.
    pub storage_class: u32,
}

impl CatalogRow {
    /// The bytes the row counts against a page's budget: its key and etag, and 48 for the other fields and the encoding.
    #[must_use]
    pub fn size(&self) -> usize {
        self.key
            .len()
            .saturating_add(self.etag.len())
            .saturating_add(48)
    }
}

/// (S4.24 slice 1) One page of a catalog snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CatalogPage {
    /// The rows, in key order.
    pub rows: Vec<CatalogRow>,
    /// No row follows this page.
    pub done: bool,
    /// (S4.24 slice 2) The key the next page resumes strictly after, when this page ended past its last row: the host
    /// scans at most [`MAX_CATALOG_ROWS`] heads per page, delete markers and cleared heads included, so a page over a
    /// marker-dense range may end on a head it did not answer (SEAM-03 owner's ruling of 19 November 2026). The broker
    /// keeps it as the snapshot's cursor (never the worker's bytes) and refuses one that is not strictly after the
    /// page's last row, or its cursor when it has none. `None`: the next page resumes after the last row.
    pub resume: Option<Vec<u8>>,
}

/// (S4.24 slice 2) The longest resume key a host page may carry: an S3 object key's bound.
pub const MAX_CATALOG_KEY: usize = 1024;
