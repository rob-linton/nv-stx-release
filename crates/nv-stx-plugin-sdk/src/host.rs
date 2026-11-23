//! Host calls a handler makes through its context (SEAM-16 §3.12.4, §3.13): `log` (0x000B, WP-D2-02 slice 3), the
//! binding's private state, `state_get` (0x0006) and `state_compare_exchange` (0x0007), keyed by a [`BindingKey`]
//! (slice 5), and plugin metrics, `emit_metric`/`emit_gauge`/`emit_counter` (0x000A, slice 7).
//!
//! [DESIGN] interim: §3.13 sketches an `async` `Host` trait. The worker is single-threaded with one invocation in
//! flight, so the SDK's facade is a synchronous round trip on the same wire (the design note's gap G5). §3.13's state
//! values are `Bytes`; the SDK takes no dependency, so they are `Vec<u8>` here.

use std::fmt;

use nv_stx_plugin_sdk_rt::host as rt;

/// A log record's level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// Error.
    Error,
    /// Warning.
    Warn,
    /// Information.
    Info,
    /// Debugging detail.
    Debug,
}

impl Level {
    fn wire(self) -> u32 {
        match self {
            Level::Error => 1,
            Level::Warn => 2,
            Level::Info => 3,
            Level::Debug => 4,
        }
    }
}

/// The code of a [`HostError`] from `state_compare_exchange` that stored nothing because the key's version was not the
/// expected one; [`HostError::current_version`] then holds the key's current version.
pub const STATE_VERSION_MISMATCH: &str = "state_version_mismatch";

/// A key of this binding's private state: 1 to 256 bytes, checked when it is made. The state is the binding's own (a
/// key names nothing outside it), so the same key in another binding is another entry.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BindingKey(Vec<u8>);

impl BindingKey {
    /// The most bytes a key may have.
    pub const MAX_LEN: usize = rt::STATE_MAX_KEY;

    /// A key from `bytes`: `Err` (code `EXT_WORKER_RESOURCE_EXCEEDED`) when it is empty or over 256 bytes.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<BindingKey, HostError> {
        let bytes = bytes.into();
        if bytes.is_empty() || bytes.len() > Self::MAX_LEN {
            return Err(HostError::from_rt(rt::HostError::Refused(
                "a binding key is 1 to 256 bytes",
            )));
        }
        Ok(BindingKey(bytes))
    }

    /// The key's bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Why a host call failed.
///
/// `code()` is the host's `EXT_*` answer (`EXT_CAPABILITY_DENIED` when the binding did not grant the call's capability
/// or a metric name is not one the package declared, `EXT_WORKER_RESOURCE_EXCEEDED` for a record, state or metric call
/// over a bound, past the per-invocation rate, past the binding's state limits or past its metric rate,
/// `EXT_UNSUPPORTED` when the host keeps no state, or no declared metric, for this binding) or a local code:
/// `no_invocation` (called outside a running handler, for example on a context built with `::new` in a unit test),
/// `session_ended` (the invocation was cancelled or the session ended), [`STATE_VERSION_MISMATCH`] (a compare-exchange
/// found another version; see [`HostError::current_version`]), or `EXT_WORKER_RESOURCE_EXCEEDED` with a detail naming
/// the bound when the SDK refused the call before sending it. In every local case but the mismatch nothing was sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostError {
    code: String,
    detail: String,
    current: Option<u64>,
}

impl HostError {
    /// The code: an `EXT_*` code name or a local code.
    pub fn code(&self) -> &str {
        &self.code
    }

    /// A short explanation.
    pub fn detail(&self) -> &str {
        &self.detail
    }

    /// Whether this is a compare-exchange that stored nothing because the version did not match.
    pub fn is_version_mismatch(&self) -> bool {
        self.code == STATE_VERSION_MISMATCH
    }

    /// For a version mismatch, the key's current version: `None` when the key is absent. `None` for every other error.
    pub fn current_version(&self) -> Option<u64> {
        self.current
    }

    fn from_rt(e: rt::HostError) -> HostError {
        if let rt::HostError::VersionMismatch(current) = e {
            return HostError {
                code: STATE_VERSION_MISMATCH.to_owned(),
                detail: match current {
                    Some(v) => format!("the key is at version {v}; nothing was stored"),
                    None => "the key is absent; nothing was stored".to_owned(),
                },
                current,
            };
        }
        let (code, detail) = match e {
            rt::HostError::NoInvocation => (
                "no_invocation".to_owned(),
                "called outside a running handler; nothing was sent".to_owned(),
            ),
            rt::HostError::Status(s) => (s, "answered by the host".to_owned()),
            rt::HostError::SessionEnded => (
                "session_ended".to_owned(),
                "the invocation was cancelled or the session ended".to_owned(),
            ),
            rt::HostError::Refused(why) => (
                "EXT_WORKER_RESOURCE_EXCEEDED".to_owned(),
                format!("{why}; refused by the SDK, nothing was sent"),
            ),
            rt::HostError::VersionMismatch(_) => (
                STATE_VERSION_MISMATCH.to_owned(),
                "the version did not match; nothing was stored".to_owned(),
            ),
        };
        HostError {
            code,
            detail,
            current: None,
        }
    }
}

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for HostError {}

/// Sends one log record (the contexts' `log` and `log_fields`). The message and fields are data, never a format
/// string; bounds: message ≤ 1024 bytes, ≤ 16 fields, key `[a-z][a-z0-9_]{0,31}`, value ≤ 256 bytes, no control
/// characters, record ≤ 4 KiB, ≤ 32 calls per invocation.
pub(crate) fn log(level: Level, message: &str, fields: &[(&str, &str)]) -> Result<(), HostError> {
    rt::log(level.wire(), message, fields).map_err(HostError::from_rt)
}

/// The opaque handle of the object a hook is invoked on (S3.2; SEAM-16 §3.14.3), given by the host when the binding
/// holds `metadata.read` or `source.read`. It means something only during the invocation that received it; an author cannot build one,
/// and a handle kept past its invocation is refused (`EXT_HANDLE_INVALID`).
#[derive(Clone, PartialEq, Eq)]
pub struct SourceHandle(Vec<u8>);

impl SourceHandle {
    pub(crate) fn from_wire(bytes: &[u8]) -> Option<SourceHandle> {
        (!bytes.is_empty()).then(|| SourceHandle(bytes.to_vec()))
    }
}

impl fmt::Debug for SourceHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SourceHandle(..)")
    }
}

/// The handle of the job an `object.committed` delivery runs as (S3.4; SEAM-16 §3.12.4 job context, §3.18): given by
/// the host when the event is delivered as a job, through [`CommittedEvent::job`](crate::CommittedEvent::job). It means
/// something only during the invocation that received it; an author cannot build one.
///
/// [DESIGN] interim: the M1 subset of SEAM-16 §3.13's `JobContext` (heartbeat, checkpoint and one derived output).
#[derive(Clone, PartialEq, Eq)]
pub struct JobHandle(Vec<u8>);

/// The largest checkpoint: 4 KiB.
pub const CHECKPOINT_MAX: usize = rt::CHECKPOINT_MAX;

/// A suggested heartbeat interval: a quarter of the host's 60 s job lease (SEAM-16 §3.12.4: at least every lease/4).
pub const HEARTBEAT_INTERVAL: std::time::Duration = std::time::Duration::from_secs(15);

impl JobHandle {
    pub(crate) fn from_wire(bytes: &[u8]) -> Option<JobHandle> {
        (!bytes.is_empty()).then(|| JobHandle(bytes.to_vec()))
    }

    /// Tells the host the job is still being worked on, which renews its lease (method 0x0009). Call it at least every
    /// [`HEARTBEAT_INTERVAL`] during long work. `Err` with code `EXT_LEASE_FENCED` means the host no longer holds the
    /// job for this attempt (it was cancelled, or another worker took it over): stop and return; whatever this attempt
    /// still answers is refused. `EXT_HANDLE_INVALID` for a handle kept past its invocation; `no_invocation` outside a
    /// running handler.
    pub fn heartbeat(&self) -> Result<(), HostError> {
        rt::heartbeat(&self.0).map_err(HostError::from_rt)
    }

    /// Records `progress` (at most [`CHECKPOINT_MAX`] bytes, refused before sending otherwise) as the job's checkpoint
    /// (method 0x0008), replacing the last one. Errors as for [`Self::heartbeat`]. The host writes at most one checkpoint
    /// per job attempt per second; a sooner one is refused (`EXT_DEPENDENCY_UNAVAILABLE`) and not recorded.
    pub fn checkpoint(&self, progress: &[u8]) -> Result<(), HostError> {
        rt::checkpoint(&self.0, progress).map_err(HostError::from_rt)
    }

    /// (S3.2 output methods, capability `derived.create`) Opens this job invocation's one derived output at `key`
    /// (under `.nvstx-derived/`, never the source object's own key) with `content_type` (at most 256 printable ASCII
    /// bytes; empty for none), under the destination grant the host names (method 0x0003). `idempotency_key` is
    /// yours: calling again with the same key, grant, key and content type in this invocation answers the same output
    /// and opens nothing (a retry is safe); it never names the published object, whose key the host derives. `Err`
    /// with code `EXT_CAPABILITY_DENIED` for any other grant, or one the host no longer holds (nothing is opened),
    /// `EXT_UNSUPPORTED` when the host publishes no derived output, `EXT_WORKER_RESOURCE_EXCEEDED` for a second,
    /// distinct output in the invocation; otherwise as [`Self::heartbeat`].
    ///
    /// [DESIGN] interim: one output per invocation; the host publishes it after the handler returns (a proposal only,
    /// SEAM-16 §3.15), and only if the handler succeeded.
    pub fn begin_output(
        &self,
        destination_grant: &[u8; 16],
        key: &[u8],
        content_type: &str,
        idempotency_key: &[u8; 32],
    ) -> Result<OutputHandle, HostError> {
        rt::begin_output(
            &self.0,
            destination_grant,
            key,
            content_type,
            idempotency_key,
        )
        .map(OutputHandle)
        .map_err(HostError::from_rt)
    }

    /// Appends `data` to the open `output` (method 0x0004) and returns the output's length before it. At most
    /// [`OUTPUT_MAX`] bytes in all: a chunk over it is refused before sending, and the host refuses a total past it
    /// (`EXT_WORKER_RESOURCE_EXCEEDED`). `EXT_HANDLE_INVALID` for an output that is not open.
    pub fn write_output(&self, output: &OutputHandle, data: &[u8]) -> Result<u64, HostError> {
        rt::write_output(&output.0, data).map_err(HostError::from_rt)
    }

    /// Closes `output` with the SHA-256 of every byte written and stages it (method 0x0005); returns its length. The
    /// output closes whatever this answers: `EXT_HOOK_ERROR` for a digest that does not match, and a refusal for a key
    /// or content type outside the bounds of [`Self::begin_output`].
    pub fn finish_output(
        &self,
        output: &OutputHandle,
        sha256: &[u8; 32],
    ) -> Result<u64, HostError> {
        rt::finish_output(&output.0, sha256).map_err(HostError::from_rt)
    }

    /// (S4.24 slice 1, capability `catalog.snapshot`) Opens a snapshot of this job's own bucket's current objects
    /// (method 0x0010): one point in time, read in key order with [`CatalogSnapshot::scan`]. The bucket is the job's;
    /// you never name it. The snapshot may be read for [`CatalogSnapshot::expires_in`] (at most 300 s, and never past
    /// the job's lease); past it a scan fails with code `ERR_SNAPSHOT_EXPIRED`: open a new snapshot. `Err` with code
    /// `EXT_WORKER_RESOURCE_EXCEEDED` while another snapshot is open, `EXT_UNSUPPORTED` when the host has no catalog,
    /// `EXT_CAPABILITY_DENIED` without the capability; otherwise as [`Self::heartbeat`].
    pub fn catalog_open(&self) -> Result<CatalogSnapshot, HostError> {
        let (handle, ms) = rt::catalog_open(&self.0).map_err(HostError::from_rt)?;
        Ok(CatalogSnapshot {
            job: self.0.clone(),
            handle,
            expires_in: std::time::Duration::from_millis(ms),
        })
    }
}

/// The most rows [`CatalogSnapshot::scan`] may ask for.
pub const CATALOG_ROWS_MAX: u32 = rt::CATALOG_ROWS_MAX;

/// One current object of a catalog snapshot (S4.24 slice 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogEntry {
    /// The object key.
    pub key: Vec<u8>,
    /// Its current version's length in bytes.
    pub size: u64,
    /// Its ETag.
    pub etag: Vec<u8>,
    /// Its last-modified time, Unix nanoseconds.
    pub last_modified_ns: i64,
    /// Its storage class.
    pub storage_class: u32,
}

/// What the host made of a [`CatalogSnapshot::propose_delete`] (S4.25 task 2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Proposal {
    /// The version is deleted.
    Applied,
    /// Nothing to delete: the key had no current object at the snapshot, or that version is already gone.
    Absent,
    /// Refused for good, nothing deleted, with the refusal's code (for example `IO_PRECONDITION_FAILED`: the key was
    /// written since the snapshot; `LK_LEGAL_HOLD_ACTIVE`; `LK_RETENTION_ACTIVE`; `EXT_CAPABILITY_DENIED`).
    Refused(String),
}

/// An open snapshot of the job's bucket ([`JobHandle::catalog_open`]). It means something only during the invocation
/// that opened it; an author cannot build one.
pub struct CatalogSnapshot {
    job: Vec<u8>,
    handle: Vec<u8>,
    expires_in: std::time::Duration,
}

impl CatalogSnapshot {
    /// How long, from its open, the snapshot may be read.
    #[must_use]
    pub fn expires_in(&self) -> std::time::Duration {
        self.expires_in
    }

    /// The next page, at most `limit` (1..=[`CATALOG_ROWS_MAX`], refused before sending otherwise) objects in key
    /// order after the last one the previous page returned, and whether the snapshot is exhausted. A page may hold
    /// fewer rows than `limit` before the end (the host bounds each page's bytes). `Err` with code
    /// `ERR_SNAPSHOT_EXPIRED` past the snapshot's lease (the snapshot is closed).
    pub fn scan(&self, limit: u32) -> Result<(Vec<CatalogEntry>, bool), HostError> {
        let (rows, done) =
            rt::catalog_scan(&self.job, &self.handle, limit).map_err(HostError::from_rt)?;
        let rows = rows
            .into_iter()
            .map(|e| CatalogEntry {
                key: e.key,
                size: e.logical_length,
                etag: e.etag,
                last_modified_ns: e.last_modified_ns,
                storage_class: e.storage_class,
            })
            .collect();
        Ok((rows, done))
    }

    /// (S4.25 task 2, capability `mutation.propose:delete`) Proposes deleting the object `key` (method 0x000E). The
    /// host deletes, in a bucket that never kept versions, the job's event's own object (the version the event names)
    /// or a key this snapshot served (the version the page showed); any other key is [`Proposal::Absent`], and so is a
    /// key at or below the highest key this job already deleted (propose in ascending key order). A versioned bucket
    /// is [`Proposal::Refused`] with `EXT_UNSUPPORTED`. It deletes
    /// permanently, only while that version is still the key's current one, and after rechecking, at that moment, legal
    /// hold, retention, the job's fence, its grant (which must name `nvstx:mutation.delete`) and your binding's rights.
    /// Scan at least one page first (`ERR_SNAPSHOT_EXPIRED` before that, and past the
    /// snapshot's lease). [`Proposal::Applied`]: deleted; [`Proposal::Absent`]: nothing to delete (also the answer when a
    /// redelivered job proposes again); [`Proposal::Refused`]: nothing deleted, with the reason's code. `Err` with code
    /// `EXT_DEPENDENCY_UNAVAILABLE` when the host cannot decide now: nothing was deleted and the job is delivered again
    /// later, whatever your handler returns. `EXT_CAPABILITY_DENIED` without the capability; a key outside 1..=1024
    /// bytes is refused before sending.
    pub fn propose_delete(&self, key: &[u8]) -> Result<Proposal, HostError> {
        match rt::propose_delete(&self.job, &self.handle, key).map_err(HostError::from_rt)? {
            rt::Proposal::Applied => Ok(Proposal::Applied),
            rt::Proposal::Absent => Ok(Proposal::Absent),
            rt::Proposal::Refused(code) => Ok(Proposal::Refused(code)),
        }
    }

    /// Closes the snapshot (the host drops it). A snapshot still open when the handler returns is closed by the host.
    pub fn close(self) -> Result<(), HostError> {
        rt::catalog_close(&self.job, &self.handle).map_err(HostError::from_rt)
    }
}

impl fmt::Debug for CatalogSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CatalogSnapshot(..)")
    }
}

impl fmt::Debug for JobHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JobHandle(..)")
    }
}

/// The largest derived output: 1 MiB (S3.2 output methods).
pub const OUTPUT_MAX: usize = rt::OUTPUT_MAX;

/// The opaque handle of a derived output [`JobHandle::begin_output`] opened (S3.2 output methods). It means something
/// only during the invocation that opened it; an author cannot build one.
#[derive(Clone, PartialEq, Eq)]
pub struct OutputHandle(Vec<u8>);

impl fmt::Debug for OutputHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OutputHandle(..)")
    }
}

/// What `describe` answers for a [`SourceHandle`] (SEAM-16 §3.12.4 `PermittedMetadata`): the object's bucket, key,
/// length, content type and user metadata, as the host keeps them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PermittedMetadata {
    /// The bucket name.
    pub bucket: String,
    /// The object key.
    pub key: String,
    /// The length in bytes.
    pub size: u64,
    /// The content type.
    pub content_type: String,
    /// The user metadata.
    pub user_metadata: std::collections::BTreeMap<String, String>,
}

/// The metadata of the object `src` names (the contexts' `describe`; S3.2).
pub(crate) fn describe(src: &SourceHandle) -> Result<PermittedMetadata, HostError> {
    let m = rt::describe(&src.0).map_err(HostError::from_rt)?;
    Ok(PermittedMetadata {
        bucket: m.bucket,
        key: m.key,
        size: m.size,
        content_type: m.content_type,
        user_metadata: m.user_metadata,
    })
}

/// The most bytes one [`read_range`](crate::CommittedEvent::read_range) returns: 1 MiB.
pub const READ_MAX_LEN: u32 = rt::READ_MAX_LEN;

/// What one `read_range` answers (S3.2): the bytes read, at most the length asked for, and whether they end the object.
#[derive(Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReadChunk {
    /// The bytes read.
    pub bytes: Vec<u8>,
    /// Whether these bytes end the object (the next offset is its length).
    pub eof: bool,
}

impl fmt::Debug for ReadChunk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadChunk")
            .field("len", &self.bytes.len())
            .field("eof", &self.eof)
            .finish()
    }
}

/// Up to `len` bytes of the object `src` names from `offset` (the contexts' `read_range`; S3.2).
pub(crate) fn read_range(
    src: &SourceHandle,
    offset: u64,
    len: u32,
) -> Result<ReadChunk, HostError> {
    let (bytes, eof) = rt::read_range(&src.0, offset, len).map_err(HostError::from_rt)?;
    Ok(ReadChunk { bytes, eof })
}

/// This binding's version and value of `key` (the contexts' `state_get`).
pub(crate) fn state_get(key: &BindingKey) -> Result<Option<(u64, Vec<u8>)>, HostError> {
    rt::state_get(key.as_bytes()).map_err(HostError::from_rt)
}

/// Stores `value` under `key` if its version is `expected` (the contexts' `state_compare_exchange`).
pub(crate) fn state_compare_exchange(
    key: &BindingKey,
    expected: Option<u64>,
    value: &[u8],
) -> Result<u64, HostError> {
    rt::state_compare_exchange(key.as_bytes(), expected, value).map_err(HostError::from_rt)
}

/// One value of the declared gauge `name` (the contexts' `emit_metric` and `emit_gauge`; WP-D2-02 slice 7).
pub(crate) fn emit_gauge(name: &str, value: i64) -> Result<(), HostError> {
    rt::emit_metric(name, value, rt::METRIC_KIND_GAUGE).map_err(HostError::from_rt)
}

/// One delta of the declared counter `name` (the contexts' `emit_counter`; WP-D2-02 slice 7). The wire value is an
/// i64, so a delta over `i64::MAX` is refused before sending.
pub(crate) fn emit_counter(name: &str, delta: u64) -> Result<(), HostError> {
    let delta = i64::try_from(delta).map_err(|_| {
        HostError::from_rt(rt::HostError::Refused(
            "a counter's delta is at most i64::MAX",
        ))
    })?;
    rt::emit_metric(name, delta, rt::METRIC_KIND_COUNTER).map_err(HostError::from_rt)
}

/// One signed POST to a configured webhook destination (the contexts' `webhook`; S4.23 slice 2 piece A).
pub(crate) fn webhook(destination: &str, delivery_id: &str, body: &[u8]) -> Result<u16, HostError> {
    rt::webhook(destination, delivery_id, body).map_err(HostError::from_rt)
}

/// The running invocation's correlation as a key (the contexts' `correlation_key`).
pub(crate) fn correlation_key(c: Option<[u8; rt::CORRELATION_LEN]>) -> Option<BindingKey> {
    c.map(|b| BindingKey(b.to_vec()))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::{CandidateContext, CommittedEvent, MetadataContext};

    /// A context a unit test builds has no link: `log` is `Err(no_invocation)` and sends nothing; a record the SDK
    /// refuses is `Err` with the bound before any link is needed.
    #[test]
    fn fixture_contexts_have_no_host_link() {
        let m = MetadataContext::new("put.admit", BTreeMap::new(), "text/csv");
        let c = CandidateContext::new("b", "k", 1, BTreeMap::new(), "text/csv");
        let e = CommittedEvent::new("b", "k", 1, BTreeMap::new(), "text/csv");
        for r in [
            m.log(Level::Info, "x"),
            c.log_fields(Level::Warn, "x", &[("rows", "7")]),
            e.log(Level::Debug, "x"),
        ] {
            assert_eq!(r.as_ref().map_err(HostError::code), Err("no_invocation"));
        }
        let refused = m.log(Level::Error, "a\u{1b}[31m");
        assert_eq!(
            refused.as_ref().map_err(HostError::code),
            Err("EXT_WORKER_RESOURCE_EXCEEDED")
        );
        assert!(
            refused
                .as_ref()
                .is_err_and(|e| e.detail().contains("control character"))
        );
    }

    /// WP-D2-02 slice 5. DENY: an empty or 257-byte key cannot be made; ALLOW: 1 and 256 bytes can. A fixture context's
    /// state calls are `no_invocation` and its correlation key is `None`.
    #[test]
    fn binding_keys_are_bounded_and_fixture_contexts_have_no_state() {
        for bad in [Vec::new(), vec![b'k'; 257]] {
            let e = BindingKey::new(bad).unwrap_err();
            assert_eq!(e.code(), "EXT_WORKER_RESOURCE_EXCEEDED");
            assert!(e.detail().contains("1 to 256 bytes"), "{}", e.detail());
        }
        assert_eq!(BindingKey::new("k").map(|k| k.as_bytes().len()), Ok(1));
        assert_eq!(
            BindingKey::new(vec![b'k'; 256]).map(|k| k.as_bytes().len()),
            Ok(256)
        );
        let key = BindingKey::new("counter").unwrap();
        let m = MetadataContext::new("put.admit", BTreeMap::new(), "text/csv");
        let c = CandidateContext::new("b", "k", 1, BTreeMap::new(), "text/csv");
        let e = CommittedEvent::new("b", "k", 1, BTreeMap::new(), "text/csv");
        assert_eq!(
            m.state_get(&key).map_err(|e| e.code().to_owned()),
            Err("no_invocation".to_owned())
        );
        assert_eq!(
            c.state_compare_exchange(&key, None, b"1")
                .map_err(|e| e.code().to_owned()),
            Err("no_invocation".to_owned())
        );
        assert_eq!(
            e.state_compare_exchange(&key, Some(1), b"1")
                .map_err(|e| e.code().to_owned()),
            Err("no_invocation".to_owned())
        );
        assert_eq!(
            (
                m.correlation_key(),
                c.correlation_key(),
                e.correlation_key()
            ),
            (None, None, None)
        );
    }

    /// WP-D2-02 slice 7. DENY before sending: a counter delta over `i64::MAX` and a name outside the manifest syntax
    /// (or with `nvstx_`) are `EXT_WORKER_RESOURCE_EXCEEDED` naming the bound. ALLOW twins: a delta of exactly
    /// `i64::MAX` and a valid name reach the link, which a fixture context does not have (`no_invocation`).
    #[test]
    fn metric_calls_are_bounded_before_sending() {
        let m = MetadataContext::new("put.admit", BTreeMap::new(), "text/csv");
        let over = m.emit_counter("rows", u64::MAX).unwrap_err();
        assert_eq!(over.code(), "EXT_WORKER_RESOURCE_EXCEEDED");
        assert!(over.detail().contains("i64::MAX"), "{}", over.detail());
        let over = m.emit_counter("rows", 1 << 63).unwrap_err();
        assert_eq!(over.code(), "EXT_WORKER_RESOURCE_EXCEEDED");
        for bad in ["Rows", "nvstx_rows", "rows-seen", ""] {
            let e = m.emit_metric(bad, 1).unwrap_err();
            assert_eq!(e.code(), "EXT_WORKER_RESOURCE_EXCEEDED", "{bad:?}");
            assert!(e.detail().contains("metric name"), "{}", e.detail());
        }
        let c = CandidateContext::new("b", "k", 1, BTreeMap::new(), "text/csv");
        let e = CommittedEvent::new("b", "k", 1, BTreeMap::new(), "text/csv");
        for r in [
            m.emit_counter("rows", i64::MAX as u64),
            c.emit_gauge("depth", i64::MIN),
            e.emit_metric("depth", -5),
        ] {
            assert_eq!(
                r.map_err(|e| e.code().to_owned()),
                Err("no_invocation".to_owned())
            );
        }
    }

    /// A version mismatch is its own code, with the current version (`None`: the key is absent); no other error has one.
    #[test]
    fn a_version_mismatch_carries_the_current_version() {
        let at = HostError::from_rt(rt::HostError::VersionMismatch(Some(3)));
        assert!(at.is_version_mismatch());
        assert_eq!(
            (at.code(), at.current_version()),
            (STATE_VERSION_MISMATCH, Some(3))
        );
        let absent = HostError::from_rt(rt::HostError::VersionMismatch(None));
        assert!(absent.is_version_mismatch() && absent.current_version().is_none());
        let denied = HostError::from_rt(rt::HostError::Status("EXT_CAPABILITY_DENIED".to_owned()));
        assert!(!denied.is_version_mismatch());
        assert_eq!(denied.current_version(), None);
    }

    /// S3.2 output methods. DENY before sending: a chunk over [`OUTPUT_MAX`] is refused by the SDK even outside a
    /// handler. Outside a handler every output call is `no_invocation` and sends nothing (the wire half is
    /// `nv-stx-plugin-sdk-rt`'s `output_calls_are_the_golden_host_calls_and_are_answered`).
    #[test]
    fn output_calls_outside_a_handler_send_nothing() {
        let job = JobHandle::from_wire(&[3; 17]).unwrap();
        let out = OutputHandle(vec![0x0F; 16]);
        assert_eq!(
            job.write_output(&out, &vec![0; OUTPUT_MAX + 1])
                .map_err(|e| e.code().to_owned()),
            Err("EXT_WORKER_RESOURCE_EXCEEDED".to_owned())
        );
        assert_eq!(
            job.begin_output(
                &[0xD8; 16],
                b".nvstx-derived/a.txt",
                "text/plain",
                &[0x1D; 32]
            )
            .map_err(|e| e.code().to_owned()),
            Err("no_invocation".to_owned())
        );
        assert_eq!(
            job.write_output(&out, b"x")
                .map_err(|e| e.code().to_owned()),
            Err("no_invocation".to_owned())
        );
        assert_eq!(
            job.finish_output(&out, &[0; 32])
                .map_err(|e| e.code().to_owned()),
            Err("no_invocation".to_owned())
        );
    }
}
