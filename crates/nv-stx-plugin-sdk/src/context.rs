//! What a metadata gate and an `object.committed` observer see (SEAM-16 §3.9 "Input"; INV-EXT-32: no body handle).

use std::collections::BTreeMap;
use std::sync::Arc;

use nv_stx_plugin_sdk_rt::config::{self as rt_config, BindingSettings};
use nv_stx_plugin_sdk_rt::host::{self as rt_host, CORRELATION_LEN};
use nv_stx_plugin_sdk_rt::proto;

use crate::host::{
    self, BindingKey, HostError, JobHandle, Level, PermittedMetadata, ReadChunk, SourceHandle,
};

/// The binding's settings every context offers (WP-D2-02 slice 4; SEAM-16 §3.13, §3.16, INV-EXT-45). The runtime
/// fills them from the session's `HELLO_ACK`; a context built with `::new` (a unit-test fixture) has `{}` and the
/// SHA-256 of `{}`.
macro_rules! config_methods {
    () => {
        /// The binding's validated settings as canonical JSON (RFC 8785, JCS), or `{}` for a configless package.
        /// Read them typed with [`Self::config`].
        pub fn config_json(&self) -> &str {
            self.config.json()
        }

        /// SHA-256 of [`Self::config_json`]'s bytes: the `config_digest` the broker's receipts carry.
        pub fn config_digest(&self) -> [u8; 32] {
            self.config.digest()
        }

        /// (WP-D1-08 task 2, slice C2) The binding's settings as the `#[config]` struct `T`, read from
        /// [`Self::config_json`] and checked against the constraints `T`'s schema states.
        ///
        /// # Errors
        /// The field and the constraint it broke; never the value.
        pub fn config<T: crate::Config>(&self) -> Result<T, crate::ConfigError> {
            T::from_config_json(self.config_json())
        }
    };
}

/// The host methods every context offers (SEAM-16 §3.12.4; WP-D2-02 slice 3: `log`; slice 5: binding state and the
/// correlation key; slice 7: metrics). They reach the host only while the runtime runs this handler; on a context built
/// with `::new` (a
/// unit-test fixture) they return `Err` with code `no_invocation` and send nothing.
macro_rules! host_methods {
    () => {
        /// This binding's version and value of `key` (method 0x0006, capability `state.private`), or `None` when the
        /// key is absent. Versions start at 1 and grow by 1 on each successful exchange. `Err` when the binding does
        /// not grant `state.private` (`EXT_CAPABILITY_DENIED`), past 64 state calls in this invocation
        /// (`EXT_WORKER_RESOURCE_EXCEEDED`), when the host keeps no state for this binding (`EXT_UNSUPPORTED`), or
        /// outside a running handler (`no_invocation`).
        pub fn state_get(&self, key: &BindingKey) -> Result<Option<(u64, Vec<u8>)>, HostError> {
            host::state_get(key)
        }

        /// The metadata of the object `src` names (method 0x0002, capability `metadata.read`; S3.2): its bucket, key,
        /// length, content type and user metadata. `src` is this invocation's own handle (`source()` of an
        /// `object.pre-publish` or `object.committed` context); the host answers for no other object. `Err` when the
        /// binding does not grant `metadata.read` (`EXT_CAPABILITY_DENIED`), for a handle of another invocation
        /// (`EXT_HANDLE_INVALID`), past 64 calls in this invocation (`EXT_WORKER_RESOURCE_EXCEEDED`), or outside a
        /// running handler (`no_invocation`).
        pub fn describe(&self, src: &SourceHandle) -> Result<PermittedMetadata, HostError> {
            host::describe(src)
        }

        /// Up to `len` bytes (at most [`crate::host::READ_MAX_LEN`], 1 MiB) of the object `src` names, from `offset`
        /// (method 0x0001, capability `source.read`; S3.2), with whether they end the object. Reads are sequential:
        /// `offset` is the bytes this invocation has already read, starting at 0, so a whole object is read by calling
        /// until `eof`. `src` is this invocation's own handle (`source()` of an `object.committed` context). `Err` when
        /// the binding does not grant `source.read` or the hook has no byte access, as `object.pre-publish`, or for any
        /// other `offset` (`EXT_CAPABILITY_DENIED`); for a handle of another invocation (`EXT_HANDLE_INVALID`); for a
        /// `len` over 1 MiB (refused before sending) or past 4,096 calls in this invocation
        /// (`EXT_WORKER_RESOURCE_EXCEEDED`); or outside a running handler (`no_invocation`).
        pub fn read_range(
            &self,
            src: &SourceHandle,
            offset: u64,
            len: u32,
        ) -> Result<ReadChunk, HostError> {
            host::read_range(src, offset, len)
        }

        /// Stores `value` (at most 61,440 bytes, 60 KiB) under `key` if the key's current version is `expected`, where `None` means
        /// "only if the key is absent" (method 0x0007, capability `state.private`), and returns the new version: 1 for
        /// a created key, the old version + 1 otherwise. When the version does not match, nothing is stored and the
        /// error is [`crate::host::STATE_VERSION_MISMATCH`] with [`HostError::current_version`]. The other errors are
        /// as for `state_get`, plus `EXT_WORKER_RESOURCE_EXCEEDED` for a value over 61,440 bytes or a new key past the
        /// binding's state limits. A call at the value cap with a 256-byte key fits one control frame.
        pub fn state_compare_exchange(
            &self,
            key: &BindingKey,
            expected: Option<u64>,
            value: &[u8],
        ) -> Result<u64, HostError> {
            host::state_compare_exchange(key, expected, value)
        }

        /// The key of the operation this invocation gates (WP-D2-02 slice 5): 16 bytes naming it (on storage's gated
        /// requests, S3.8: the request's ID, which its `put.admit` and `object.pre-publish` share), or `None` when the
        /// host sent none (and on a context built with `::new`). It is a reconcile key, never a deduplication key, so
        /// state stored under it collects what one operation's hooks saw: storage keeps that key as the request's
        /// context (SEAM-16 §3.11), dropped when the request's last hook ends. It is scoped to this binding.
        pub fn correlation_key(&self) -> Option<BindingKey> {
            host::correlation_key(self.correlation)
        }

        /// Logs `message` at `level` through the host (method 0x000B, capability `log.emit`). The message is data,
        /// never a format string, and is shown as untrusted plugin output. `Err` when the binding does not grant
        /// `log.emit` (`EXT_CAPABILITY_DENIED`), when the record is over a bound or past 32 calls in this invocation
        /// (`EXT_WORKER_RESOURCE_EXCEEDED`), or outside a running handler (`no_invocation`).
        pub fn log(&self, level: Level, message: &str) -> Result<(), HostError> {
            host::log(level, message, &[])
        }

        /// As [`Self::log`], with up to 16 `(key, value)` fields: key `[a-z][a-z0-9_]{0,31}`, value at most 256
        /// bytes, no control characters, the whole record at most 4 KiB.
        pub fn log_fields(
            &self,
            level: Level,
            message: &str,
            fields: &[(&str, &str)],
        ) -> Result<(), HostError> {
            host::log(level, message, fields)
        }

        /// Emits `value` for the metric `name` (method 0x000A, capability `metric.emit`; SEAM-16 §3.13's
        /// `emit_metric`). It sends a gauge value, so `name` must be declared `kind = "gauge"` in the package's
        /// `[[metrics]]`; use [`Self::emit_counter`] for a counter. Metrics are observability only: never billing,
        /// never a decision. `Err` when the binding does not grant `metric.emit` or `name` is not declared
        /// (`EXT_CAPABILITY_DENIED`), when the declaration's kind differs, past 64 metric calls in this invocation or
        /// past the binding's 256 events per second (`EXT_WORKER_RESOURCE_EXCEEDED`), when the package declares no
        /// metric (`EXT_UNSUPPORTED`), or outside a running handler (`no_invocation`). A name outside
        /// `[a-z][a-z0-9_]{0,47}`, or starting with `nvstx_`, is refused before sending.
        pub fn emit_metric(&self, name: &str, value: i64) -> Result<(), HostError> {
            host::emit_gauge(name, value)
        }

        /// Sets the declared gauge `name` to `value` (any i64); the same call as [`Self::emit_metric`].
        pub fn emit_gauge(&self, name: &str, value: i64) -> Result<(), HostError> {
            host::emit_gauge(name, value)
        }

        /// Adds `delta` to the declared counter `name` (`kind = "counter"`). A delta over `i64::MAX` is refused before
        /// sending; the other errors are [`Self::emit_metric`]'s.
        pub fn emit_counter(&self, name: &str, delta: u64) -> Result<(), HostError> {
            host::emit_counter(name, delta)
        }

        /// POSTs `body` (JSON, at most 32 KiB) to the webhook destination the operator configured as `destination` for
        /// this binding's namespace (method 0x0011 `egress_request`, capability `egress:https-webhook-v1`; S4.23). The
        /// host signs it with the destination's key under the `webhook-id` `delivery_id` (Standard Webhooks v1: keep
        /// the id the same on a retry of one delivery) and answers the destination's HTTP status: 2xx is delivered, a
        /// 3xx is never followed. The plugin never sees the URL or the key. `Err` when the binding does not grant the
        /// capability or may not use the destination (`EXT_CAPABILITY_DENIED`), when the host gives this worker no
        /// egress (`EXT_UNSUPPORTED`), past 4 calls in this invocation (`EXT_WORKER_RESOURCE_EXCEEDED`), when the
        /// destination did not answer (`EXT_DEPENDENCY_UNAVAILABLE`), or outside a running handler (`no_invocation`).
        /// A destination outside `[a-z0-9][a-z0-9._-]{0,63}`, an id outside `[A-Za-z0-9_-]{1,128}` or a larger body is
        /// refused before sending. In an `object.committed` observer, any outcome but a 2xx (an `Err` included) makes
        /// the host deliver the event again later, whatever the observer answers, and give up after its job's attempts
        /// (S4.23 piece C): the observer needs no retry of its own.
        pub fn webhook(
            &self,
            destination: &str,
            delivery_id: &str,
            body: &[u8],
        ) -> Result<u16, HostError> {
            host::webhook(destination, delivery_id, body)
        }
    };
}

/// Read-only request metadata given to a metadata gate. It holds no handle to object bytes.
///
/// [DESIGN] interim: SEAM-16 §3.13 sketches `MetadataContext<Settings>` passed by value with typed configuration.
/// Typed configuration (`#[config]`, PCFG) is not here yet, so the context has no settings parameter; since WP-D2-02
/// slice 4 the settings are offered as canonical JSON (`config_json`, `config_digest`). A defaulted type parameter
/// can add the typed form without breaking authors (Gate B2 SDK freeze).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MetadataContext {
    hook: String,
    user_metadata: BTreeMap<String, String>,
    content_type: String,
    config: Arc<BindingSettings>,
    correlation: Option<[u8; CORRELATION_LEN]>,
}

impl MetadataContext {
    /// Builds a context (the runtime builds it from `INVOKE`; tests build it directly, with settings `{}`).
    pub fn new(
        hook: &str,
        user_metadata: BTreeMap<String, String>,
        content_type: &str,
    ) -> MetadataContext {
        MetadataContext {
            hook: hook.to_owned(),
            user_metadata,
            content_type: content_type.to_owned(),
            config: Arc::default(),
            correlation: None,
        }
    }

    pub(crate) fn from_input(hook: &str, input: &proto::MetadataInput) -> MetadataContext {
        MetadataContext {
            config: rt_config::current(),
            correlation: rt_host::correlation(),
            ..MetadataContext::new(hook, input.user_metadata.clone(), &input.content_type)
        }
    }

    /// The hook being run, for example `put.admit`.
    pub fn hook(&self) -> &str {
        &self.hook
    }

    /// One user metadata value.
    pub fn user_metadata(&self, key: &str) -> Option<&str> {
        self.user_metadata.get(key).map(String::as_str)
    }

    /// Every user metadata key, in order.
    pub fn user_metadata_keys(&self) -> impl Iterator<Item = &str> {
        self.user_metadata.keys().map(String::as_str)
    }

    /// The content type.
    pub fn content_type(&self) -> &str {
        &self.content_type
    }

    host_methods!();
    config_methods!();
}

/// What an `object.pre-publish` gate sees of the exact candidate (SEAM-16 §3.9 0x0006, W5 before the commit
/// transaction): its bucket, key and length, and the request's content type and user metadata. It holds no handle to
/// object bytes (the hook's byte access is none, INV-EXT-32).
///
/// [DESIGN] interim (WP-D2-02 slice 1): SEAM-16 §3.13 sketches `CandidateContext<Settings>` by value with binding
/// state and the candidate's validation receipts; the state calls arrived in slice 5 (`state_get`,
/// `state_compare_exchange`, `correlation_key`), and the receipts arrive with WP-D2-03.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CandidateContext {
    bucket: String,
    key: String,
    size: u64,
    user_metadata: BTreeMap<String, String>,
    content_type: String,
    config: Arc<BindingSettings>,
    correlation: Option<[u8; CORRELATION_LEN]>,
    source: Option<SourceHandle>,
}

impl CandidateContext {
    /// Builds a context (the runtime builds it from `INVOKE`; tests build it directly, with settings `{}`).
    pub fn new(
        bucket: &str,
        key: &str,
        size: u64,
        user_metadata: BTreeMap<String, String>,
        content_type: &str,
    ) -> CandidateContext {
        CandidateContext {
            bucket: bucket.to_owned(),
            key: key.to_owned(),
            size,
            user_metadata,
            content_type: content_type.to_owned(),
            config: Arc::default(),
            correlation: None,
            source: None,
        }
    }

    pub(crate) fn from_input(input: &proto::CandidateInput) -> CandidateContext {
        CandidateContext {
            config: rt_config::current(),
            correlation: rt_host::correlation(),
            source: SourceHandle::from_wire(&input.source_handle),
            ..CandidateContext::new(
                &input.bucket,
                &input.key,
                input.size,
                input.user_metadata.clone(),
                &input.content_type,
            )
        }
    }

    /// The bucket name.
    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    /// The object key.
    pub fn key(&self) -> &str {
        &self.key
    }

    /// The candidate's length in bytes.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// One user metadata value.
    pub fn user_metadata(&self, key: &str) -> Option<&str> {
        self.user_metadata.get(key).map(String::as_str)
    }

    /// Every user metadata key, in order.
    pub fn user_metadata_keys(&self) -> impl Iterator<Item = &str> {
        self.user_metadata.keys().map(String::as_str)
    }

    /// The content type.
    pub fn content_type(&self) -> &str {
        &self.content_type
    }

    /// The handle of this object for [`Self::describe`] (S3.2), given by the host when the binding holds
    /// `metadata.read`; `None` otherwise, and on a context built with `::new`.
    pub fn source(&self) -> Option<&SourceHandle> {
        self.source.as_ref()
    }

    host_methods!();
    config_methods!();
}

/// What a `put.inspect` gate sees (SEAM-16 §3.9 0x0002, WP-D2-03 task 3): the PUT's identity, declared length and
/// request metadata, and one window of its body with its place in the object.
///
/// [DESIGN] interim (M1 bounded inspection): the gate is shown the first window only, so a `Decision::Continue` is no
/// verdict over the bytes after it ([`WindowContext::eos`] says whether the window ends the object; §3.9 "no final
/// clean verdict without coverage"). Full streaming inspection with checkpoints is M2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowContext<'a> {
    bucket: String,
    key: String,
    size: u64,
    user_metadata: BTreeMap<String, String>,
    content_type: String,
    offset: u64,
    eos: bool,
    bytes: &'a [u8],
    /// (S3.8 slice 8) The binding's settings, as every gate's context carries them.
    config: Arc<BindingSettings>,
}

impl<'a> WindowContext<'a> {
    /// Builds a context (the runtime builds it from `INVOKE` and the window; tests build it directly).
    pub fn new(
        candidate: &CandidateContext,
        offset: u64,
        eos: bool,
        bytes: &'a [u8],
    ) -> WindowContext<'a> {
        WindowContext {
            bucket: candidate.bucket.clone(),
            key: candidate.key.clone(),
            size: candidate.size,
            user_metadata: candidate.user_metadata.clone(),
            content_type: candidate.content_type.clone(),
            offset,
            eos,
            bytes,
            config: candidate.config.clone(),
        }
    }

    pub(crate) fn from_input(
        input: &proto::InspectInput,
        window: &proto::StreamWindow,
        bytes: &'a [u8],
    ) -> WindowContext<'a> {
        WindowContext {
            bucket: input.bucket.clone(),
            key: input.key.clone(),
            size: input.size,
            user_metadata: input.user_metadata.clone(),
            content_type: input.content_type.clone(),
            offset: window.offset,
            eos: window.eos,
            bytes,
            config: rt_config::current(),
        }
    }

    /// The bucket name.
    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    /// The object key.
    pub fn key(&self) -> &str {
        &self.key
    }

    /// The object's declared length in bytes (the window may cover less).
    pub fn size(&self) -> u64 {
        self.size
    }

    /// One user metadata value.
    pub fn user_metadata(&self, key: &str) -> Option<&str> {
        self.user_metadata.get(key).map(String::as_str)
    }

    /// The content type.
    pub fn content_type(&self) -> &str {
        &self.content_type
    }

    /// The window's logical byte offset in the object.
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// Whether this window ends the object (the gate has then seen every byte from `offset`).
    pub fn eos(&self) -> bool {
        self.eos
    }

    /// The window's bytes.
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    config_methods!();
}

/// What a `multipart.part-ready` gate sees of one UploadPart (SEAM-16 §3.9 0x0004, WP-D2-03 task 3): the upload's
/// bucket, key and ID, the part number and its length. It runs after the part's bytes are durable and before the part
/// is committed, so a veto refuses the part. M1 declares no byte access: the gate holds no handle to part bytes, and
/// its answer on one part never covers the assembled object (SEAM-05 INV-IO-24).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PartContext {
    bucket: String,
    key: String,
    upload_id: String,
    part_number: u32,
    size: u64,
}

impl PartContext {
    /// Builds a context (the runtime builds it from `INVOKE`; tests build it directly).
    pub fn new(
        bucket: &str,
        key: &str,
        upload_id: &str,
        part_number: u32,
        size: u64,
    ) -> PartContext {
        PartContext {
            bucket: bucket.to_owned(),
            key: key.to_owned(),
            upload_id: upload_id.to_owned(),
            part_number,
            size,
        }
    }

    pub(crate) fn from_input(input: &proto::PartInput) -> PartContext {
        PartContext::new(
            &input.bucket,
            &input.key,
            &input.upload_id,
            input.part_number,
            input.size,
        )
    }

    /// The bucket, as storage names it (its canonical ID text in M1).
    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    /// The object key the upload targets.
    pub fn key(&self) -> &str {
        &self.key
    }

    /// The multipart upload's ID text.
    pub fn upload_id(&self) -> &str {
        &self.upload_id
    }

    /// The part number, 1..=10000.
    pub fn part_number(&self) -> u32 {
        self.part_number
    }

    /// The part's length in bytes.
    pub fn size(&self) -> u64 {
        self.size
    }
}

/// What an `object.committed` observer sees of a committed PutObject (SEAM-16 §3.9 0x0008): the object's bucket,
/// key and length, and the request's content type and user metadata. It runs after the PUT is acknowledged, so its
/// answer never changes that PUT (INV-EXT-24), and it holds no handle to object bytes.
///
/// [DESIGN] interim (WP-D1-07 task 5 slice 1; S3.4): SEAM-16 §3.13 sketches `JobContext<Settings>` with a version
/// reference and host calls. The M1 subset is here: when the host delivers the event as a job, [`Self::job`] gives its
/// [`JobHandle`] (heartbeat and checkpoint); the version reference arrives later.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CommittedEvent {
    bucket: String,
    key: String,
    size: u64,
    user_metadata: BTreeMap<String, String>,
    content_type: String,
    config: Arc<BindingSettings>,
    correlation: Option<[u8; CORRELATION_LEN]>,
    source: Option<SourceHandle>,
    job: Option<JobHandle>,
    output_grant: Option<[u8; 16]>,
    version: Option<(u64, VersionKind)>,
}

/// (S3.9 slice 2) A committed version's public kind (SEAM-03 `PublicVersionKind`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VersionKind {
    /// The key's null version (an unversioned or suspended bucket's PUT).
    Null,
    /// A versioned PUT's own version.
    Versioned,
}

impl VersionKind {
    /// The kind as the summary text a reader sees: `null` or `versioned`.
    pub fn as_str(self) -> &'static str {
        match self {
            VersionKind::Null => "null",
            VersionKind::Versioned => "versioned",
        }
    }
}

impl CommittedEvent {
    /// Builds an event (the runtime builds it from `INVOKE`; tests build it directly, with settings `{}`).
    pub fn new(
        bucket: &str,
        key: &str,
        size: u64,
        user_metadata: BTreeMap<String, String>,
        content_type: &str,
    ) -> CommittedEvent {
        CommittedEvent {
            bucket: bucket.to_owned(),
            key: key.to_owned(),
            size,
            user_metadata,
            content_type: content_type.to_owned(),
            config: Arc::default(),
            correlation: None,
            source: None,
            job: None,
            output_grant: None,
            version: None,
        }
    }

    /// (S3.9 slice 2) This event as the committed version `seq` (its place in its key's version order, from 1) of
    /// `kind`, as the host names it in a delivery; for unit tests, which otherwise build an event of no known version.
    #[must_use]
    pub fn with_version(mut self, seq: u64, kind: VersionKind) -> CommittedEvent {
        self.version = (seq > 0).then_some((seq, kind));
        self
    }

    pub(crate) fn from_input(input: &proto::CommittedInput) -> CommittedEvent {
        let kind = match input.version_kind {
            1 => Some(VersionKind::Null),
            2 => Some(VersionKind::Versioned),
            _ => None,
        };
        CommittedEvent {
            config: rt_config::current(),
            correlation: rt_host::correlation(),
            source: SourceHandle::from_wire(&input.source_handle),
            job: JobHandle::from_wire(&input.job_handle),
            // a value that is not 16 bytes names no grant
            output_grant: input.output_grant.as_slice().try_into().ok(),
            // both or neither: a sequence without its kind (or 0) is no known version
            version: kind
                .filter(|_| input.version_seq > 0)
                .map(|k| (input.version_seq, k)),
            ..CommittedEvent::new(
                &input.bucket,
                &input.key,
                input.size,
                input.user_metadata.clone(),
                &input.content_type,
            )
        }
    }

    /// The bucket name.
    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    /// The object key.
    pub fn key(&self) -> &str {
        &self.key
    }

    /// The object's length in bytes.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// One user metadata value.
    pub fn user_metadata(&self, key: &str) -> Option<&str> {
        self.user_metadata.get(key).map(String::as_str)
    }

    /// Every user metadata key, in order.
    pub fn user_metadata_keys(&self) -> impl Iterator<Item = &str> {
        self.user_metadata.keys().map(String::as_str)
    }

    /// The content type.
    pub fn content_type(&self) -> &str {
        &self.content_type
    }

    /// The handle of this object for [`Self::describe`] and `read_range` (S3.2), given by the host when the binding
    /// holds `metadata.read` or `source.read`; `None` otherwise, and on a context built with `::new`. (S3.9 slice 3) In
    /// a job, `read_range` through it reads exactly the committed version this event names.
    pub fn source(&self) -> Option<&SourceHandle> {
        self.source.as_ref()
    }

    /// The handle of the job this delivery runs as (S3.4), given by the host when it delivers the event as a job;
    /// `None` otherwise, and on a context built with `::new`. A long observer heartbeats through it at least every
    /// [`crate::host::HEARTBEAT_INTERVAL`] and stops when a heartbeat answers `EXT_LEASE_FENCED`.
    pub fn job(&self) -> Option<&JobHandle> {
        self.job.as_ref()
    }

    /// (S3.9) The destination grant this job's [`JobHandle::begin_output`] must name: the host names it from the job's
    /// lease, and the worker never picks one. `None` when the delivery is not a job, its lease publishes no derived
    /// output, and on a context built with `::new`.
    pub fn output_grant(&self) -> Option<&[u8; 16]> {
        self.output_grant.as_ref()
    }

    /// (S3.9 slice 2) The committed version: its place in its key's version order (from 1, the order the key's
    /// versions were published in, never event arrival) and its public kind, as the host names it. `None` when the
    /// host names no version, and on a context built with `::new` (see [`Self::with_version`]).
    pub fn version(&self) -> Option<(u64, VersionKind)> {
        self.version
    }

    host_methods!();
    config_methods!();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A context built with `::new` (a unit-test fixture) has the configless settings `{}` and their SHA-256; so does
    /// one the runtime builds outside a session (the runtime fills the session's settings while a handler runs:
    /// `nv-stx-plugin-sdk-rt` and `ct_ext_21_session` test that half).
    #[test]
    fn fixture_contexts_have_the_empty_settings() {
        // printf '{}' | sha256sum
        const EMPTY: &str = "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";
        let hex = |d: [u8; 32]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let m = MetadataContext::new("put.admit", BTreeMap::new(), "text/csv");
        let c = CandidateContext::new("b", "k", 1, BTreeMap::new(), "text/csv");
        let e = CommittedEvent::new("b", "k", 1, BTreeMap::new(), "text/csv");
        let r = MetadataContext::from_input("put.admit", &proto::MetadataInput::default());
        for (json, digest) in [
            (m.config_json(), m.config_digest()),
            (c.config_json(), c.config_digest()),
            (e.config_json(), e.config_digest()),
            (r.config_json(), r.config_digest()),
        ] {
            assert_eq!((json, hex(digest).as_str()), ("{}", EMPTY));
        }
    }
}
