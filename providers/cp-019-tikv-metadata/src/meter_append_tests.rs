//! S4.20 slice 1: the meter append transaction over CP-019's TEST-ONLY in-memory `MetadataAuthority` (the bucket-admin
//! double; never integration evidence, INV-MD-46). Its gate check is CP-019's family rule; the full key rules of the
//! `LbAdapter` scope are `nv_stx_metadata::scope_gate`'s own tests.
//!
//! - ALLOW: a two-part checkpoint commits two `metering.evidence` events at consecutive orders on partition 0, the head
//!   moved, and one `0x0B` record of the producer naming the first order; a second checkpoint continues the orders.
//! - DUPLICATE: the same request again answers `Duplicate` with the first order and writes nothing.
//! - DENY: the same `(producer, boot_epoch, seq)` with other bytes is `BIL_EVIDENCE_REJECTED`, nothing written; a part
//!   of another producer, epoch, seq, index, position or count, or one that is not a counter checkpoint, is
//!   `BIL_EVIDENCE_REJECTED` before any transaction; another producer's or namespace's scope, or a non-meter scope, is
//!   `MD_SCOPE_VIOLATION` before any transaction; no part is `ERR_MALFORMED_MESSAGE`; no stripe 0 is malformed state.
//! - BOUND: 52 parts of exactly 16 KiB commit in one transaction, inside §3.7's 256 mutations and 1 MiB.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use crate::bucket_admin::tests::{Mem, block_on, code, commit, scope};
use core::time::Duration;
use nv_stx_billing::evidence::{
    CounterCheckpoint, MAX_EVIDENCE_BYTES, MAX_SERIES_PER_PART, MeteringEvidence, SCHEMA_VERSION,
    SeriesDelta,
};
use nv_stx_errors::{Deadline, ErrorCode};
use nv_stx_metadata::authority::{
    MAX_MUTATIONS, MAX_WRITE_BYTES, OutboxEventKey, OutboxPartitionHeadKey, Record, RecordKey,
};
use nv_stx_metadata::records::outbox::{OutboxEvent, OutboxPartitionHead, event_type};
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{NamespaceId, ProducerId, TenantId};
use std::collections::BTreeMap;
use std::time::Instant;

const NS: u8 = 0x22;
const EPOCH: u64 = (5 << 32) | 0x1234_ABCD;
const NOW_MS: i64 = 1_800_000_000_000;

fn producer(b: u8) -> ProducerId {
    ProducerId::from_bytes([b; 16]).unwrap()
}

fn meter_scope(ns: u8, who: u8, c: u8) -> MetadataScope {
    MetadataScope::for_lb_meter_append(
        NamespaceScope {
            tenant: TenantId::from_bytes([1; 16]).unwrap(),
            namespace: NamespaceId::from_bytes([ns; 16]).unwrap(),
        },
        producer(who),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        commit(c),
    )
}

/// One counter checkpoint part of producer `who` at `(epoch, seq)`, part `part` of `parts`, with `series` series.
fn part(who: u8, index: u32, seq: u64, part: u32, parts: u32, series: usize) -> CounterCheckpoint {
    CounterCheckpoint {
        producer_id: vec![who; 16],
        producer_kind: 1,
        producer_index: index,
        boot_epoch: EPOCH,
        seq,
        interval_start_ms: NOW_MS - 60_000,
        interval_end_ms: NOW_MS,
        monotonic_elapsed_ms: 60_000,
        time_quality: 3,
        r#final: false,
        part,
        parts,
        topology_generation: 0,
        series: (0..series)
            .map(|i| SeriesDelta {
                bucket_id: vec![0x33; 16],
                principal_id: vec![0x50; 16],
                principal_kind: 1,
                binding_id: Vec::new(),
                binding_generation: 0,
                meter_ordinal: 0x10,
                delta: 3 + i as u64,
                cumulative: 3 + i as u64,
            })
            .collect(),
    }
}

fn encoded(c: CounterCheckpoint) -> Vec<u8> {
    evidence::encode(&MeteringEvidence {
        schema_version: SCHEMA_VERSION,
        body: Some(Body::Counter(c)),
    })
    .unwrap()
}

fn request(who: u8, seq: u64, parts: Vec<Vec<u8>>) -> AppendMeterCheckpoint {
    AppendMeterCheckpoint {
        namespace: NamespaceId::from_bytes([NS; 16]).unwrap(),
        producer_id: producer(who),
        producer_kind: 1,
        producer_index: 0,
        boot_epoch: EPOCH,
        seq,
        parts,
    }
}

/// A conforming `n`-part checkpoint of producer `who` at `seq`.
fn checkpoint(who: u8, seq: u64, n: u32) -> AppendMeterCheckpoint {
    request(
        who,
        seq,
        (0..n)
            .map(|i| encoded(part(who, 0, seq, i, n, 1)))
            .collect(),
    )
}

fn events(n: usize, salt: u8) -> Vec<OutboxEventId> {
    (0..n)
        .map(|i| {
            OutboxEventId::from_bytes([
                salt,
                u8::try_from(i + 1).unwrap(),
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                9,
            ])
            .unwrap()
        })
        .collect()
}

/// NsPolicy stripe 0 of namespace `ns` at `generation`, stored as CP-019 writes it.
fn plant_stripe(mem: &Mem, ns: u8, generation: u64) {
    let s = scope(ns, 1, None);
    let key = PolicyStripeKey {
        scope: StripeScope::Namespace,
        stripe: 0,
    }
    .encode(&s)
    .unwrap();
    let header = ValueHeader {
        domain: <PolicyStripe as Record>::DOMAIN,
        family: <PolicyStripe as Record>::FAMILY,
        protection: ValueProtection::None,
        schema_id: <PolicyStripe as Record>::SCHEMA_ID,
        schema_version: <PolicyStripe as Record>::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: *s.tenant_id().unwrap().as_bytes(),
        owner_namespace: *s.namespace_id().unwrap().as_bytes(),
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let mut body = Vec::new();
    PolicyStripe {
        policy_generation: generation,
    }
    .encode_body(&mut body)
    .unwrap();
    let (kh, _) = nv_stx_metadata::families::validate_key(&key).unwrap();
    mem.insert_value(key, encode_value(&kh, &header, &body).unwrap());
}

fn store() -> Mem {
    let mem = Mem::default();
    plant_stripe(&mem, NS, 4);
    mem
}

fn append(
    mem: &Mem,
    s: &MetadataScope,
    req: &AppendMeterCheckpoint,
    salt: u8,
) -> Result<AppendMeterCheckpointResult, MdError> {
    block_on(append_meter_checkpoint(
        mem,
        s,
        req,
        &events(req.parts.len(), salt),
        NOW_MS,
    ))
}

fn idem_key(who: u8, seq: u64) -> IdempotencyRecordKey {
    IdempotencyRecordKey {
        actor_id: [who; 16],
        idem_key: meter_idem_key_of(&checkpoint_digest(EPOCH, seq)),
    }
}

/// Rows added by `after` over `before`: keys and their value bytes.
fn added(before: &BTreeMap<Vec<u8>, Vec<u8>>, after: &BTreeMap<Vec<u8>, Vec<u8>>) -> usize {
    after.keys().filter(|k| !before.contains_key(*k)).count()
}

#[test]
fn s420_allow_a_checkpoint_commits_its_parts_in_order_with_one_0x0b_record() {
    let mem = store();
    let s = meter_scope(NS, 0x4D, 0x61);
    let req = checkpoint(0x4D, 9, 2);
    let before = mem.snapshot();
    assert_eq!(
        append(&mem, &s, &req, 0xE1).unwrap(),
        AppendMeterCheckpointResult::Committed { commit_order: 1 }
    );
    // two events, the head and the record: nothing else
    assert_eq!(added(&before, &mem.snapshot()), 4);
    let ids = events(2, 0xE1);
    for (i, id) in ids.iter().enumerate() {
        let ev = mem
            .get::<OutboxEvent>(
                &s,
                &OutboxEventKey {
                    partition: 0,
                    commit_order: i as u64 + 1,
                    event: *id,
                },
            )
            .unwrap()
            .record;
        assert_eq!(ev.r#type, event_type(EventClass::MeteringEvidence));
        assert_eq!(ev.partition, 0);
        assert_eq!(ev.commit_order, i as u64 + 1);
        assert_eq!(ev.policy_generation, 4, "stripe 0's generation");
        assert_eq!(ev.commit_id, commit(0x61).as_bytes().to_vec());
        assert_eq!(ev.data, req.parts[i], "the part as sent");
    }
    let head = mem
        .get::<OutboxPartitionHead>(&s, &OutboxPartitionHeadKey { partition: 0 })
        .unwrap()
        .record;
    assert_eq!(head.next_order, 3);
    let rec = mem
        .get::<IdempotencyRecord>(&s, &idem_key(0x4D, 9))
        .unwrap()
        .record;
    assert_eq!(rec.operation, METER_CHECKPOINT_OPERATION);
    assert_eq!(rec.key_fingerprint, checkpoint_digest(EPOCH, 9).to_vec());
    assert_eq!(rec.binding_digest, binding_digest(&req).to_vec());
    assert_eq!((rec.audit_partition, rec.audit_commit_order), (0, 1));
    assert_eq!(rec.audit_event_id, ids[0].as_bytes().to_vec());
    assert_eq!(rec.commit_id, commit(0x61).as_bytes().to_vec());
    // the next checkpoint continues the partition's orders
    let next = checkpoint(0x4D, 10, 1);
    assert_eq!(
        append(&mem, &meter_scope(NS, 0x4D, 0x62), &next, 0xE2).unwrap(),
        AppendMeterCheckpointResult::Committed { commit_order: 3 }
    );
}

#[test]
fn s420_a_resend_is_a_duplicate_of_the_first_order_and_writes_nothing() {
    let mem = store();
    let req = checkpoint(0x4D, 9, 2);
    append(&mem, &meter_scope(NS, 0x4D, 0x61), &req, 0xE1).unwrap();
    let before = mem.snapshot();
    // a resend under a new CommitId and new event IDs, as a retrying producer would send it
    assert_eq!(
        append(&mem, &meter_scope(NS, 0x4D, 0x63), &req, 0xE3).unwrap(),
        AppendMeterCheckpointResult::Duplicate { commit_order: 1 }
    );
    assert_eq!(mem.snapshot(), before, "a duplicate writes nothing");
}

#[test]
fn s420_deny_the_same_checkpoint_with_other_bytes_writes_nothing() {
    let mem = store();
    append(
        &mem,
        &meter_scope(NS, 0x4D, 0x61),
        &checkpoint(0x4D, 9, 2),
        0xE1,
    )
    .unwrap();
    let before = mem.snapshot();
    // same (producer, epoch, seq), another body: one part, then a series more
    let one = checkpoint(0x4D, 9, 1);
    let more = request(
        0x4D,
        9,
        vec![
            encoded(part(0x4D, 0, 9, 0, 2, 2)),
            encoded(part(0x4D, 0, 9, 1, 2, 1)),
        ],
    );
    for other in [one, more] {
        assert_eq!(
            code(append(&mem, &meter_scope(NS, 0x4D, 0x64), &other, 0xE4)),
            bil::BIL_EVIDENCE_REJECTED
        );
        assert_eq!(mem.snapshot(), before, "a refused resend writes nothing");
    }
}

#[test]
fn s420_deny_a_part_whose_header_is_not_the_requests() {
    let mem = store();
    let s = meter_scope(NS, 0x4D, 0x61);
    let mismatched: Vec<(&str, Vec<u8>)> = vec![
        ("another producer", encoded(part(0x4E, 0, 9, 0, 1, 1))),
        ("another index", encoded(part(0x4D, 7, 9, 0, 1, 1))),
        ("another seq", encoded(part(0x4D, 0, 8, 0, 1, 1))),
        (
            "another epoch",
            encoded(CounterCheckpoint {
                boot_epoch: EPOCH + 1,
                ..part(0x4D, 0, 9, 0, 1, 1)
            }),
        ),
        (
            "another kind",
            encoded(CounterCheckpoint {
                producer_kind: 2,
                ..part(0x4D, 0, 9, 0, 1, 1)
            }),
        ),
        ("another part count", encoded(part(0x4D, 0, 9, 0, 2, 1))),
        ("not protobuf", vec![0xFF, 0xFF]),
        // schema_version 1 and no body
        ("not a counter checkpoint", vec![0x08, 0x01]),
    ];
    for (what, p) in mismatched {
        assert_eq!(
            code(append(&mem, &s, &request(0x4D, 9, vec![p]), 0xE1)),
            bil::BIL_EVIDENCE_REJECTED,
            "{what}"
        );
    }
    // parts out of position
    let swapped = request(
        0x4D,
        9,
        vec![
            encoded(part(0x4D, 0, 9, 1, 2, 1)),
            encoded(part(0x4D, 0, 9, 0, 2, 1)),
        ],
    );
    assert_eq!(
        code(append(&mem, &s, &swapped, 0xE1)),
        bil::BIL_EVIDENCE_REJECTED
    );
    // a kind other than LbRelay in the request itself
    let mut kind = checkpoint(0x4D, 9, 1);
    kind.producer_kind = 2;
    assert_eq!(
        code(append(&mem, &s, &kind, 0xE1)),
        bil::BIL_EVIDENCE_REJECTED
    );
    assert_eq!(mem.begins(), 0, "every refusal comes before a transaction");
}

#[test]
fn s420_deny_any_scope_but_the_requests_own_before_a_transaction() {
    let mem = store();
    let req = checkpoint(0x4D, 9, 1);
    let deny: [(&str, MetadataScope); 3] = [
        ("another producer", meter_scope(NS, 0x4E, 0x61)),
        ("another namespace", meter_scope(0x23, 0x4D, 0x61)),
        ("not the meter scope", scope(NS, 1, None)),
    ];
    for (what, s) in deny {
        assert_eq!(
            code(append(&mem, &s, &req, 0xE1)),
            md::MD_SCOPE_VIOLATION,
            "{what}"
        );
    }
    assert_eq!(mem.begins(), 0);
}

#[test]
fn s420_deny_no_part_wrong_ids_and_no_stripe_0() {
    let mem = store();
    let s = meter_scope(NS, 0x4D, 0x61);
    assert_eq!(
        code(append(&mem, &s, &request(0x4D, 9, Vec::new()), 0xE1)),
        err::ERR_MALFORMED_MESSAGE
    );
    let req = checkpoint(0x4D, 9, 2);
    let short: ErrorCode = code(block_on(append_meter_checkpoint(
        &mem,
        &s,
        &req,
        &events(1, 0xE1),
        NOW_MS,
    )));
    assert_eq!(short, err::ERR_INTERNAL);
    assert_eq!(mem.begins(), 0);
    // a namespace with no stripe 0 is malformed state, never a default generation
    let bare = Mem::default();
    assert_eq!(code(append(&bare, &s, &req, 0xE1)), md::MD_VALUE_MALFORMED);
    assert!(bare.snapshot().is_empty(), "nothing written");
    // (a stripe at generation 0 cannot be stored: the record's own check refuses it, so it is not planted here)
}

/// A part of exactly `MAX_EVIDENCE_BYTES`: 160 series, then an unknown top-level field (prost skips it) for the rest.
fn full_part(i: u32) -> Vec<u8> {
    let mut c = part(0x4D, 0, 9, i, 52, MAX_SERIES_PER_PART);
    for s in &mut c.series {
        s.delta = u64::MAX;
        s.cumulative = u64::MAX;
    }
    let mut bytes = encoded(c);
    let room = MAX_EVIDENCE_BYTES - bytes.len();
    // field 15, length-delimited (0x7A), with a two-byte length
    let len = room - 3;
    assert!((128..16_384).contains(&len));
    bytes.push(0x7A);
    bytes.push(u8::try_from(len & 0x7F).unwrap() | 0x80);
    bytes.push(u8::try_from(len >> 7).unwrap());
    bytes.extend(std::iter::repeat_n(0xAB, len));
    assert_eq!(bytes.len(), MAX_EVIDENCE_BYTES);
    bytes
}

#[test]
fn s420_bound_52_parts_of_16_kib_commit_in_one_transaction() {
    let mem = store();
    let s = meter_scope(NS, 0x4D, 0x61);
    let req = request(0x4D, 9, (0..52).map(full_part).collect());
    let before = mem.snapshot();
    assert_eq!(
        append(&mem, &s, &req, 0xE1).unwrap(),
        AppendMeterCheckpointResult::Committed { commit_order: 1 }
    );
    let after = mem.snapshot();
    let rows: Vec<_> = after
        .iter()
        .filter(|(k, _)| !before.contains_key(*k))
        .collect();
    // 52 events, the head and the record
    assert_eq!(rows.len(), 54);
    let bytes: usize = rows.iter().map(|(k, v)| k.len() + v.len()).sum();
    assert!(rows.len() <= usize::from(MAX_MUTATIONS));
    assert!(
        bytes <= usize::try_from(MAX_WRITE_BYTES).unwrap(),
        "{bytes} bytes"
    );
    let last = mem
        .get::<OutboxEvent>(
            &s,
            &OutboxEventKey {
                partition: 0,
                commit_order: 52,
                event: events(52, 0xE1)[51],
            },
        )
        .unwrap()
        .record;
    assert_eq!(last.data, req.parts[51]);
}
