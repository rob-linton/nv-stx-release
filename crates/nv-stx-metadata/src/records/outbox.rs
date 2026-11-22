//! SEAM-03 §3.6.6 / §3.6.11 (WP-D0-11 (e)): the bodies v1 of OutboxEvent `0x70` (`schema_id` 0x030F),
//! OutboxPartitionHead `0x71` (0x0310) and OutboxConsumer `0x72` (0x0311, slice 2c), the hand-written prost mirror of
//! `schemas/records/md/outbox.v1.proto`.
//!
//! Decoding and encoding use [`super::publication::decode_body`] / [`super::publication::encode_body`]: wire decode,
//! the canonical re-encode check (R4), then [`Body::check`] (R1, R2). Every refusal is `MD_VALUE_MALFORMED`. The
//! event's `id`, `partition` and `commit_order` repeat its key; the key/body equality is the writer's
//! ([`crate::authority::GuardedTxn::emit`] builds both from one draft). A consumer's `consumer_id` repeats its key's
//! (the partition is only in the key); its writer builds both from one name.

use core::fmt;

use super::publication::{Body, at_most, bad, id, opt_id};
use crate::error::MdCodecError;
use crate::outbox::EventClass;

/// `schema_id` of the OutboxEvent body.
pub const OUTBOX_EVENT_SCHEMA_ID: u16 = 0x030F;
/// `schema_id` of the OutboxPartitionHead body.
pub const OUTBOX_HEAD_SCHEMA_ID: u16 = 0x0310;
/// `schema_id` of the OutboxConsumer body.
pub const OUTBOX_CONSUMER_SCHEMA_ID: u16 = 0x0311;
/// `schema_version` of the outbox bodies.
pub const OUTBOX_SCHEMA_VERSION: u16 = 1;
/// `outbox.v1.proto`: a consumer ID is 1..=64 bytes of printable ASCII.
pub const MAX_CONSUMER_ID_LEN: usize = 64;

/// Whether `id` is a well-formed consumer ID: 1..=64 bytes of printable ASCII, no space.
pub fn consumer_id_ok(id: &str) -> bool {
    (1..=MAX_CONSUMER_ID_LEN).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_graphic())
}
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

/// The longest class name a well-formed `type` carries (every registered name is far shorter).
pub const MAX_CLASS_NAME_LEN: usize = 64;

/// (S3.9 slice 5a, SEAM-03 owner ruling (ii), 18 November 2026) What a §3.6.6 `type` names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutboxType<'a> {
    /// A class this binary registers.
    Registered(EventClass),
    /// A well-formed `nvstx.<name>.v1` whose class this binary does not register: a class appended by a later release,
    /// met during a rolling upgrade. Decoded, never delivered, never matched by a class filter, never streamed to the
    /// LB; trimmed by the same retention floor as every other row.
    Unknown(&'a str),
}

/// What `event_type` names: `None` unless it is a well-formed `nvstx.<name>.v1`, `<name>` 1..=[`MAX_CLASS_NAME_LEN`]
/// bytes of lower-case ASCII letters, digits, `.` and `-`, starting and ending with a letter or digit (every
/// registered name has this form).
pub fn type_of(event_type: &str) -> Option<OutboxType<'_>> {
    let name = event_type
        .strip_prefix("nvstx.")
        .and_then(|s| s.strip_suffix(".v1"))?;
    let edge = |b: Option<&u8>| b.is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let well_formed = name.len() <= MAX_CLASS_NAME_LEN
        && edge(name.as_bytes().first())
        && edge(name.as_bytes().last())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-');
    if !well_formed {
        return None;
    }
    Some(match EventClass::parse(name) {
        Some(c) => OutboxType::Registered(c),
        None => OutboxType::Unknown(name),
    })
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
    /// Outbox byte budget: the partition head's `bytes_emitted` after this event (≥ 1); `None` for an event emitted
    /// before the head counted bytes.
    #[prost(uint64, optional, tag = "11")]
    pub bytes_through: Option<u64>,
}

/// Outbox byte budget: the bytes one event counts for, the one measure the head's `bytes_emitted`, each event's
/// `bytes_through` and so each consumer's `bytes_acked` are built from. It is the encoded body length with
/// `bytes_through` cleared, so the counter does not count itself.
#[must_use]
pub fn event_bytes(e: &OutboxEvent) -> u64 {
    let own = e.bytes_through.map_or(0, |b| {
        ::prost::encoding::encoded_len_varint(b).saturating_add(1)
    });
    u64::try_from(::prost::Message::encoded_len(e).saturating_sub(own)).unwrap_or(u64::MAX)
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
        // (S3.9 slice 5a, SEAM-03 owner ruling (ii)) a well-formed type of a class this binary does not register decodes
        // as `OutboxType::Unknown` (a later release's class during a rolling upgrade); a malformed one is refused
        if type_of(&self.r#type).is_none() {
            return Err(bad(
                "outbox event type is not a well-formed nvstx.<class>.v1",
            ));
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
        if self.bytes_through == Some(0) {
            return Err(bad("outbox bytes_through is 0"));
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
    /// Outbox byte budget: the [`event_bytes`] of every event emitted since the head began counting (≥ 1); `None`
    /// before its first counted emit.
    #[prost(uint64, optional, tag = "3")]
    pub bytes_emitted: Option<u64>,
}

impl Body for OutboxPartitionHead {
    const SCHEMA_ID: u16 = OUTBOX_HEAD_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        if self.bytes_emitted == Some(0) {
            return Err(bad("outbox head bytes_emitted is 0"));
        }
        // SEAM-03 INV-MD-31: a head names the event before next_order, or none while next_order is 1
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

/// OutboxConsumer body, family `0x72`, keyed `(consumer_id:esc, partition:u16)` (§3.6.6; WP-D0-11 (e) slice 2c): a
/// consumer's cursor in one partition.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct OutboxConsumer {
    /// 1..=64 B printable ASCII, equal to the key's `consumer_id` (e.g. `audit-sealer`).
    #[prost(string, tag = "1")]
    pub consumer_id: String,
    #[prost(bool, tag = "2")]
    pub mandatory: bool,
    /// §3.6.6 registry names, sorted, no duplicates; empty = every class the consumer is authorized for.
    #[prost(string, repeated, tag = "3")]
    pub class_filter: Vec<String>,
    /// At most `0xFFFF`; 0 = not applicable.
    #[prost(uint32, tag = "4")]
    pub max_evidence_version: u32,
    /// The last `commit_order` consumed in this partition; 0 = nothing consumed.
    #[prost(uint64, tag = "5")]
    pub acked_order: u64,
    /// At least 1: a consumer instance writes only under the fence it holds.
    #[prost(uint64, tag = "6")]
    pub consumer_fence: u64,
    /// Advisory wall clock of the last write.
    #[prost(int64, tag = "7")]
    pub updated_ns: i64,
    /// Outbox byte budget: the `bytes_through` of the event at `acked_order` (≥ 1); `None` = unknown (that event
    /// carries none, or the consumer counts no bytes, as optional consumers do).
    #[prost(uint64, optional, tag = "8")]
    pub bytes_acked: Option<u64>,
}

impl Body for OutboxConsumer {
    const SCHEMA_ID: u16 = OUTBOX_CONSUMER_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        // SEAM-03 INV-MD-38: the outbox.v1.proto field rules (R1, R2)
        if !consumer_id_ok(&self.consumer_id) {
            return Err(bad(
                "outbox consumer_id is not 1..=64 printable ASCII bytes",
            ));
        }
        let mut prev: Option<&str> = None;
        for c in &self.class_filter {
            if EventClass::parse(c).is_none() {
                return Err(bad("outbox class_filter names an unregistered class"));
            }
            if prev.is_some_and(|p| p >= c.as_str()) {
                return Err(bad("outbox class_filter is not sorted without duplicates"));
            }
            prev = Some(c);
        }
        if self.max_evidence_version > u32::from(u16::MAX) {
            return Err(bad("outbox max_evidence_version is not a u16"));
        }
        if self.consumer_fence == 0 {
            return Err(bad("outbox consumer_fence is 0"));
        }
        if self.bytes_acked == Some(0) {
            return Err(bad("outbox consumer bytes_acked is 0"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // test code; SEAM-01 §3.11 allows unwrap in tests
    use super::*;
    use crate::records::publication::{decode_body, encode_body};

    fn event(ty: &str) -> OutboxEvent {
        OutboxEvent {
            id: vec![7; 16],
            r#type: ty.to_owned(),
            time_ns: 1,
            partition: 3,
            commit_order: 9,
            commit_id: Vec::new(),
            policy_generation: 1,
            trace_id: Vec::new(),
            data: Vec::new(),
            bytes_through: None,
        }
    }

    /// (S3.9 slice 5a, SEAM-03 owner ruling (ii) point 4) A well-formed row of a class this binary does not register (a
    /// later release's class met during a rolling upgrade) decodes, as `OutboxType::Unknown`, so a read of a range
    /// holding it never fails; the class filter skips it (`authority_tests`). Every other field rule stays strict.
    #[test]
    fn an_unregistered_class_decodes_as_unknown_and_is_skipped() {
        let later = event("nvstx.some-later-class.v1");
        let bytes = prost::Message::encode_to_vec(&later);
        let got = decode_body::<OutboxEvent>(&bytes).unwrap();
        assert_eq!(got, later);
        assert_eq!(
            type_of(&got.r#type),
            Some(OutboxType::Unknown("some-later-class"))
        );
        assert_eq!(class_of(&got.r#type), None, "no class: nothing matches it");
        // the other field rules still refuse such a row
        for broken in [
            OutboxEvent {
                id: vec![0; 16],
                ..later.clone()
            },
            OutboxEvent {
                commit_order: 0,
                ..later.clone()
            },
            OutboxEvent {
                policy_generation: 0,
                ..later.clone()
            },
        ] {
            assert!(decode_body::<OutboxEvent>(&prost::Message::encode_to_vec(&broken)).is_err());
        }
        let requested = event(&event_type(EventClass::JobRequested));
        let bytes = encode_body(&requested).unwrap();
        assert_eq!(decode_body::<OutboxEvent>(&bytes).unwrap(), requested);
        assert_eq!(
            type_of(&requested.r#type),
            Some(OutboxType::Registered(EventClass::JobRequested))
        );
    }

    /// (S3.9 slice 5a, ruling (ii) point 4) DENY: a malformed `type` is still refused at decode (`MD_VALUE_MALFORMED`):
    /// empty, no prefix or version, another version, an empty or over-long name, upper case, a space, a leading or
    /// trailing separator.
    #[test]
    fn a_malformed_type_is_still_refused() {
        let long = format!("nvstx.{}.v1", "a".repeat(MAX_CLASS_NAME_LEN + 1));
        for ty in [
            "",
            "gc.handoff",
            "nvstx.gc.handoff",
            "nvstx.gc.handoff.v2",
            "nvstx..v1",
            "nvstx.Gc.handoff.v1",
            "nvstx.gc handoff.v1",
            "nvstx.-gc.v1",
            "nvstx.gc..v1",
            "nvstx.gc_handoff.v1",
            long.as_str(),
        ] {
            assert_eq!(type_of(ty), None, "{ty:?}");
            let e = event(ty);
            let err = decode_body::<OutboxEvent>(&prost::Message::encode_to_vec(&e)).unwrap_err();
            assert_eq!(err.code(), "MD_VALUE_MALFORMED", "{ty:?}");
        }
        let at_cap = format!("nvstx.{}.v1", "a".repeat(MAX_CLASS_NAME_LEN));
        assert!(matches!(type_of(&at_cap), Some(OutboxType::Unknown(_))));
    }
}
