//! The infrastructure TelemetryAssignment `0x11` body (S4.21 task 5, slice 5a): one record per (site/rack, shard),
//! keyed `(site_rack:esc, shard_id:id128)` (SEAM-03 §3.4.5; SEAM-18 §3.19, OD-TEL-20 (a): the 16-byte SEAM-02 ShardId).
//! It stores the SEAM-18 §3.18 producer mapping: for each expected producer, its `(node, ProducerKind, index)` and the
//! `ProducerId` the management authority minted when it first recorded that producer. The adapter's acceptance rule
//! (§3.16) reads it: an `AppendMeterCheckpoint`'s `producer_id` must be the one recorded for (the authenticated peer's
//! node, LbRelay, `producer_index`).
//!
//! - **Key**: `site_rack` is 1..=[`MAX_SITE_RACK_LEN`] bytes (escaped in the key); the shard is 16 bytes, non-zero.
//! - **Body**: `{assignment_generation ≥ 1, producers[]}`, at most [`MAX_PRODUCERS`] producers. Each producer: a
//!   16-byte non-zero node, a ProducerKind code in [`PRODUCER_KINDS`] (SEAM-18 §3.18: 1 LbRelay, 2 StorageWorker,
//!   6 ExtensionHost; 0 and every other code refused, never mapped), an index ≤ `0xFFFF`, and a 16-byte non-zero
//!   ProducerId. The list is disjoint (SEAM-18 "disjoint across shards", within the record here): a repeated
//!   `(node, kind, index)` or a repeated `producer_id` is refused. The value header's `record_revision` equals
//!   `assignment_generation`. `nv-stx-metadata` has no `nv-stx-telemetry` edge, so the kind is the plain code (§3.2).
//!
//! Access: CP-019's `infra_assign::put_telemetry_assignment` writes it (one transaction, generation CAS) and its
//! `RecordAcceptance` reads it by a bounded prefix scan of the family. The body has no `Record` impl, so no tenant or
//! namespace `MetadataScope` reaches the family.
//!
//! Pilot status: `0x0344` is this pilot's allocation in MD's `0x03xx` range (checked as `0x0343`'s, see
//! `service_assignment`). The §3.6.11 row and the `key-layout.v1.toml` `schemas` entry follow in the daily docs PR;
//! until then `schemas/records/md/telemetry-assignment.v1.proto` and this file define the bytes.

use std::collections::BTreeSet;

use nv_stx_types::id::{NodeId, ProducerId, ShardId};

use super::publication::{Body, bad, decode_body, encode_body, id};
use crate::error::MdCodecError;
use crate::key::{DomainClass, KeyBuf, KeyHeader, read_header};
use crate::value::{ValueHeader, ValueProtection, decode_value, encode_value};

/// The infrastructure family tag of TelemetryAssignment.
pub const FAMILY_TELEMETRY_ASSIGNMENT: u8 = 0x11;
/// `schema_id` of [`TelemetryAssignment`] (pilot allocation, see the module note).
pub const TELEMETRY_ASSIGNMENT_SCHEMA_ID: u16 = 0x0344;
/// `schema_version` of [`TelemetryAssignment`].
pub const TELEMETRY_ASSIGNMENT_SCHEMA_VERSION: u16 = 1;
/// The most producers one record carries (a rack's lb, storage and extension-host producers, with ample room).
pub const MAX_PRODUCERS: usize = 4096;
/// The longest `site_rack` key component, in bytes.
pub const MAX_SITE_RACK_LEN: usize = 128;
/// The SEAM-18 §3.18 `ProducerKind` codes a record may carry: LbRelay (1), StorageWorker (2), ExtensionHost (6).
pub const PRODUCER_KINDS: [u32; 3] = [1, 2, 6];

/// One expected producer and its minted ProducerId.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Producer {
    /// The producer's 16-byte NodeId.
    #[prost(bytes = "vec", tag = "1")]
    pub node_id: Vec<u8>,
    /// The SEAM-18 `ProducerKind` code (one of [`PRODUCER_KINDS`]).
    #[prost(uint32, tag = "2")]
    pub producer_kind: u32,
    /// The producer's index on its node, ≤ `0xFFFF`.
    #[prost(uint32, tag = "3")]
    pub producer_index: u32,
    /// The minted 16-byte ProducerId (SEAM-02 kind `0x00A0`).
    #[prost(bytes = "vec", tag = "4")]
    pub producer_id: Vec<u8>,
}

/// The TelemetryAssignment body v1 (pilot `0x0344`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct TelemetryAssignment {
    /// ≥ 1: 1 when created, + 1 per write.
    #[prost(uint64, tag = "1")]
    pub assignment_generation: u64,
    /// The expected producers, at most [`MAX_PRODUCERS`], disjoint.
    #[prost(message, repeated, tag = "2")]
    pub producers: Vec<Producer>,
}

impl Body for TelemetryAssignment {
    const SCHEMA_ID: u16 = TELEMETRY_ASSIGNMENT_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        if self.assignment_generation == 0 {
            return Err(bad("assignment_generation is 0"));
        }
        if self.producers.len() > MAX_PRODUCERS {
            return Err(bad("more than 4096 producers"));
        }
        let mut seen = BTreeSet::new();
        let mut ids = BTreeSet::new();
        for p in &self.producers {
            id(&p.node_id, "producer node_id is not a 16-byte non-zero id")?;
            id(&p.producer_id, "producer_id is not a 16-byte non-zero id")?;
            // (SEAM-18 §3.18) only a registered producer kind counts; 0 and unknown codes are refused, never mapped
            if !PRODUCER_KINDS.contains(&p.producer_kind) {
                return Err(bad(
                    "producer_kind is not LbRelay, StorageWorker or ExtensionHost",
                ));
            }
            if p.producer_index > u32::from(u16::MAX) {
                return Err(bad("producer_index above 0xFFFF"));
            }
            // SEAM-03 INV-MD-61: (SEAM-18 §3.18 "disjoint") one ProducerId per (node, kind, index) and one (node,
            // kind, index) per ProducerId; a record that repeats either is refused, never read first-match
            if !seen.insert((p.node_id.as_slice(), p.producer_kind, p.producer_index)) {
                return Err(bad("a (node, kind, index) recorded twice"));
            }
            if !ids.insert(p.producer_id.as_slice()) {
                return Err(bad("a producer_id recorded twice"));
            }
        }
        Ok(())
    }
}

impl Producer {
    /// The checked producer of `(node, kind, index)` with ID `producer`.
    #[must_use]
    pub fn new(node: &NodeId, kind: u8, index: u16, producer: &ProducerId) -> Self {
        Self {
            node_id: node.as_bytes().to_vec(),
            producer_kind: u32::from(kind),
            producer_index: u32::from(index),
            producer_id: producer.as_bytes().to_vec(),
        }
    }

    /// `(node, kind, index, producer)` of a producer of a checked body (`None` only for one `check` refuses).
    #[must_use]
    pub fn parts(&self) -> Option<(NodeId, u8, u16, ProducerId)> {
        let node = NodeId::from_bytes(self.node_id.as_slice().try_into().ok()?).ok()?;
        let producer = ProducerId::from_bytes(self.producer_id.as_slice().try_into().ok()?).ok()?;
        Some((
            node,
            u8::try_from(self.producer_kind).ok()?,
            u16::try_from(self.producer_index).ok()?,
            producer,
        ))
    }
}

/// The identity a TelemetryAssignment record is stored under: its site/rack and shard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TelemetryAssignmentKey {
    /// The site/rack the shard serves (1..=[`MAX_SITE_RACK_LEN`] bytes).
    pub site_rack: Vec<u8>,
    /// The shard.
    pub shard: ShardId,
}

impl TelemetryAssignmentKey {
    /// The key `<infrastructure> 11 esc(<site_rack>) <shard_id>`.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for an empty or over-long `site_rack`; the key codec's.
    pub fn encode(&self) -> Result<Vec<u8>, MdCodecError> {
        check_site_rack(&self.site_rack)?;
        let mut k = KeyBuf::infrastructure(FAMILY_TELEMETRY_ASSIGNMENT);
        k.esc(&self.site_rack).id(self.shard.as_bytes())?;
        k.finish()
    }

    /// The key's identity, checked: the family, the site/rack's length, a non-zero shard, no trailing byte.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for a key outside the family or a refused component.
    pub fn decode(key: &[u8]) -> Result<Self, MdCodecError> {
        let (kh, mut r) = read_header(key)?;
        check_family(&kh)?;
        let site_rack = r.esc()?;
        let shard = r.id()?;
        r.finish()?;
        check_site_rack(&site_rack)?;
        let shard = ShardId::from_bytes(shard)
            .map_err(|_| bad("a TelemetryAssignment key with a zero shard"))?;
        Ok(Self { site_rack, shard })
    }
}

fn check_site_rack(s: &[u8]) -> Result<(), MdCodecError> {
    if s.is_empty() || s.len() > MAX_SITE_RACK_LEN {
        return Err(bad("site_rack is empty or longer than 128 bytes"));
    }
    Ok(())
}

fn check_family(kh: &KeyHeader) -> Result<(), MdCodecError> {
    if kh.domain != DomainClass::Infrastructure || kh.family != FAMILY_TELEMETRY_ASSIGNMENT {
        return Err(bad("a key outside the TelemetryAssignment family"));
    }
    Ok(())
}

/// The family's key prefix `<infrastructure> 11`: every TelemetryAssignment key starts with it and no other key does.
#[must_use]
pub fn telemetry_assignment_prefix() -> Vec<u8> {
    KeyBuf::infrastructure(FAMILY_TELEMETRY_ASSIGNMENT)
        .as_bytes()
        .to_vec()
}

/// The stored value of `body` at `key`: the §3.5 header (infrastructure domain, no owner stamp, no protection, no
/// flags, `record_revision` = `body.assignment_generation`) and the checked body.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a key outside the family or a body that breaks a rule.
pub fn encode_telemetry_assignment(
    key: &[u8],
    body: &TelemetryAssignment,
) -> Result<Vec<u8>, MdCodecError> {
    TelemetryAssignmentKey::decode(key)?;
    let (kh, _) = read_header(key)?;
    let h = ValueHeader {
        domain: DomainClass::Infrastructure,
        family: FAMILY_TELEMETRY_ASSIGNMENT,
        protection: ValueProtection::None,
        schema_id: TELEMETRY_ASSIGNMENT_SCHEMA_ID,
        schema_version: TELEMETRY_ASSIGNMENT_SCHEMA_VERSION,
        flags: 0,
        owner_tenant: [0; 16],
        owner_namespace: [0; 16],
        record_revision: body.assignment_generation,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    encode_value(&kh, &h, &encode_body(body)?)
}

/// The key's identity and the body of the stored `bytes` at `key` (header, schema, version, protection and flags
/// checked, then the body rules, then `record_revision` = `assignment_generation`).
///
/// # Errors
/// `MD_VALUE_MALFORMED`.
pub fn decode_telemetry_assignment(
    key: &[u8],
    bytes: &[u8],
) -> Result<(TelemetryAssignmentKey, TelemetryAssignment), MdCodecError> {
    let id = TelemetryAssignmentKey::decode(key)?;
    let (kh, _) = read_header(key)?;
    let v = decode_value(&kh, bytes, &[])?;
    if v.header.schema_id != TELEMETRY_ASSIGNMENT_SCHEMA_ID
        || v.header.schema_version != TELEMETRY_ASSIGNMENT_SCHEMA_VERSION
        || v.header.protection != ValueProtection::None
        || v.header.flags != 0
    {
        return Err(bad(
            "a telemetry assignment with another schema, protection or flags",
        ));
    }
    let body: TelemetryAssignment = decode_body(&v.body)?;
    // SEAM-03 INV-MD-16: the record's generation is the one its compare-and-set wrote, in the header and the body alike
    if body.assignment_generation != v.header.record_revision {
        return Err(bad(
            "assignment_generation differs from the record revision",
        ));
    }
    Ok((id, body))
}

#[cfg(test)]
#[path = "telemetry_assignment_tests.rs"]
mod tests;
