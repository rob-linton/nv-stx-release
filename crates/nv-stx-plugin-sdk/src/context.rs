//! What a metadata gate and an `object.committed` observer see (SEAM-16 §3.9 "Input"; INV-EXT-32: no body handle).

use std::collections::BTreeMap;

use nv_stx_plugin_sdk_rt::proto;

use crate::host::{self, HostError, Level};

/// The host methods every context offers (SEAM-16 §3.12.4; WP-D2-02 slice 3: `log`). They reach the host only while
/// the runtime runs this handler; on a context built with `::new` (a unit-test fixture) they return `Err` with code
/// `no_invocation` and send nothing.
macro_rules! host_methods {
    () => {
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
    };
}

/// Read-only request metadata given to a metadata gate. It holds no handle to object bytes.
///
/// [DESIGN] interim: SEAM-16 §3.13 sketches `MetadataContext<Settings>` passed by value with typed configuration.
/// Configuration (`#[config]`, PCFG) is not in WP-M0-15 slice 2, so the context has no settings parameter yet; a
/// defaulted type parameter can add it without breaking authors (Gate B2 SDK freeze).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MetadataContext {
    hook: String,
    user_metadata: BTreeMap<String, String>,
    content_type: String,
}

impl MetadataContext {
    /// Builds a context (the runtime builds it from `INVOKE`; tests build it directly).
    pub fn new(
        hook: &str,
        user_metadata: BTreeMap<String, String>,
        content_type: &str,
    ) -> MetadataContext {
        MetadataContext {
            hook: hook.to_owned(),
            user_metadata,
            content_type: content_type.to_owned(),
        }
    }

    pub(crate) fn from_input(hook: &str, input: &proto::MetadataInput) -> MetadataContext {
        MetadataContext::new(hook, input.user_metadata.clone(), &input.content_type)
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
}

/// What an `object.pre-publish` gate sees of the exact candidate (SEAM-16 §3.9 0x0006, W5 before the commit
/// transaction): its bucket, key and length, and the request's content type and user metadata. It holds no handle to
/// object bytes (the hook's byte access is none, INV-EXT-32).
///
/// [DESIGN] interim (WP-D2-02 slice 1): SEAM-16 §3.13 sketches `CandidateContext<Settings>` by value with binding
/// state and the candidate's validation receipts; state calls (`state_get`, §3.12.4 0x0006) and receipts arrive with
/// the host-call runtime and WP-D2-03.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CandidateContext {
    bucket: String,
    key: String,
    size: u64,
    user_metadata: BTreeMap<String, String>,
    content_type: String,
}

impl CandidateContext {
    /// Builds a context (the runtime builds it from `INVOKE`; tests build it directly).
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
        }
    }

    pub(crate) fn from_input(input: &proto::CandidateInput) -> CandidateContext {
        CandidateContext::new(
            &input.bucket,
            &input.key,
            input.size,
            input.user_metadata.clone(),
            &input.content_type,
        )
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

    host_methods!();
}

/// What an `object.committed` observer sees of a committed PutObject (SEAM-16 §3.9 0x0008): the object's bucket,
/// key and length, and the request's content type and user metadata. It runs after the PUT is acknowledged, so its
/// answer never changes that PUT (INV-EXT-24), and it holds no handle to object bytes.
///
/// [DESIGN] interim (WP-D1-07 task 5 slice 1): SEAM-16 §3.13 sketches `JobContext<Settings>` with a version
/// reference and host calls; those arrive with the outbox consumer and the job runtime.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CommittedEvent {
    bucket: String,
    key: String,
    size: u64,
    user_metadata: BTreeMap<String, String>,
    content_type: String,
}

impl CommittedEvent {
    /// Builds an event (the runtime builds it from `INVOKE`; tests build it directly).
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
        }
    }

    pub(crate) fn from_input(input: &proto::CommittedInput) -> CommittedEvent {
        CommittedEvent::new(
            &input.bucket,
            &input.key,
            input.size,
            input.user_metadata.clone(),
            &input.content_type,
        )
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

    host_methods!();
}
