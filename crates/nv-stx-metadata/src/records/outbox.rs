//! SEAM-03 §3.6.6 / §3.6.11 (WP-D0-11 (e)): the bodies v1 of OutboxEvent `0x70` (`schema_id` 0x030F) and
//! OutboxPartitionHead `0x71` (0x0310), the hand-written prost mirror of `schemas/records/md/outbox.v1.proto`.
//!
//! Decoding and encoding use [`super::publication::decode_body`] / [`super::publication::encode_body`]: wire decode,
//! the canonical re-encode check (R4), then [`Body::check`] (R1, R2). Every refusal is `MD_VALUE_MALFORMED`. The
//! event's `id`, `partition` and `commit_order` repeat its key; the key/body equality is the writer's
//! ([`crate::authority::GuardedTxn::emit`] builds both from one draft).

use core::fmt;

use super::publication::{Body, at_most, bad, id, opt_id};
use crate::error::MdCodecError;
use crate::outbox::EventClass;

/// `schema_id` of the OutboxEvent body.
pub const OUTBOX_EVENT_SCHEMA_ID: u16 = 0x030F;
/// `schema_id` of the OutboxPartitionHead body.
pub const OUTBOX_HEAD_SCHEMA_ID: u16 = 0x0310;
/// `schema_version` of both outbox bodies.
pub const OUTBOX_SCHEMA_VERSION: u16 = 1;
/// §3.6.6: an event's `data` is at most 16 KiB.
pub const MAX_OUTBOX_DATA_LEN: usize = 16 * 1024;

/// The §3.6.6 `type` of `class`: `nvstx.<class>.v1`.
pub fn event_type(class: EventClass) -> String {
    format!("nvstx.{}.v1", class.as_str())
}

/// The class a §3.6.6 `type` names; anything but `nvstx.<registered class>.v1` is `None`.
pub fn class_of(event_type: &str) -> Option<EventClass> {
    event_type
        .strip_prefix("nvstx.")
        .and_then(|s| s.strip_suffix(".v1"))
        .and_then(EventClass::parse)
}

/// OutboxEvent body, family `0x70`, keyed `(partition:u16, commit_order:u64, event_id)`.
#[derive(Clone, PartialEq, ::prost::Message)]
#[prost(skip_debug)]
pub struct OutboxEvent {
    /// OutboxEventId (SEAM-02 0x0022), 16 B; equal to the key's `event_id`.
    #[prost(bytes = "vec", tag = "1")]
    pub id: Vec<u8>,
    /// `nvstx.<class>.v1`.
    #[prost(string, tag = "2")]
    pub r#type: String,
    /// Advisory; ordering uses `commit_order`.
    #[prost(int64, tag = "3")]
    pub time_ns: i64,
    #[prost(uint32, tag = "4")]
    pub partition: u32,
    #[prost(uint64, tag = "5")]
    pub commit_order: u64,
    /// CommitId, 16 B, or empty.
    #[prost(bytes = "vec", tag = "6")]
    pub commit_id: Vec<u8>,
    #[prost(uint64, tag = "7")]
    pub policy_generation: u64,
    /// Empty or 16 B.
    #[prost(bytes = "vec", tag = "8")]
    pub trace_id: Vec<u8>,
    /// The class's payload, at most 16 KiB, namespace-private.
    #[prost(bytes = "vec", tag = "10")]
    pub data: Vec<u8>,
}

impl fmt::Debug for OutboxEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // the payload may carry exact keys (§3.6.6): only its length is rendered
        f.debug_struct("OutboxEvent")
            .field("type", &self.r#type)
            .field("partition", &self.partition)
            .field("commit_order", &self.commit_order)
            .field("data_len", &self.data.len())
            .finish_non_exhaustive()
    }
}

impl Body for OutboxEvent {
    const SCHEMA_ID: u16 = OUTBOX_EVENT_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        // SEAM-03 INV-MD-38: R1, R2 over the §3.6.6 fields
        id(&self.id, "outbox event id is not a 16-byte non-zero id")?;
        if class_of(&self.r#type).is_none() {
            return Err(bad("outbox event type is not nvstx.<registered class>.v1"));
        }
        if self.partition > u32::from(u16::MAX) {
            return Err(bad("outbox partition is not a u16"));
        }
        // SEAM-03 INV-MD-31: commit_order starts at 1 (§3.12)
        if self.commit_order == 0 {
            return Err(bad("outbox commit_order is 0"));
        }
        opt_id(
            &self.commit_id,
            "outbox commit_id is not empty or a 16-byte non-zero id",
        )?;
        if self.policy_generation == 0 {
            return Err(bad("outbox policy_generation is 0"));
        }
        if !(self.trace_id.is_empty() || self.trace_id.len() == 16) {
            return Err(bad("outbox trace_id is not empty or 16 bytes"));
        }
        at_most(
            &self.data,
            MAX_OUTBOX_DATA_LEN,
            "outbox data exceeds 16 KiB",
        )
    }
}

/// OutboxPartitionHead body, family `0x71`, keyed `(partition:u16)`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct OutboxPartitionHead {
    /// The `commit_order` the partition's next event takes (§3.12: starts at 1).
    #[prost(uint64, tag = "1")]
    pub next_order: u64,
    /// The event at `next_order - 1`; empty only while `next_order` is 1.
    #[prost(bytes = "vec", tag = "2")]
    pub last_event_id: Vec<u8>,
}

impl Body for OutboxPartitionHead {
    const SCHEMA_ID: u16 = OUTBOX_HEAD_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        // SEAM-03 INV-MD-38, INV-MD-31: a head names the event before next_order, or none while next_order is 1
        match self.next_order {
            0 => Err(bad("outbox head next_order is 0")),
            1 if self.last_event_id.is_empty() => Ok(()),
            1 => Err(bad("outbox head at next_order 1 names an event")),
            _ => id(
                &self.last_event_id,
                "outbox head last_event_id is not a 16-byte non-zero id",
            ),
        }
    }
}
