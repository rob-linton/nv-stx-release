//! What a metadata gate and an `object.committed` observer see (SEAM-16 §3.9 "Input"; INV-EXT-32: no body handle).

use std::collections::BTreeMap;

use nv_stx_plugin_sdk_rt::proto;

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
}
