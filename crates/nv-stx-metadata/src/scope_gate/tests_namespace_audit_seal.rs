//! (B5-18 M1, design S1; SEAM-03 owner nv-stx5's yes and conditions of 17 November 2026; SEAM-14 owner nv-stx7's
//! condition 3) The `NamespaceAuditSeal` gate: its table written out by hand (family codes as literals, never derived
//! from the gate's own table), ALLOW for each of the seal transaction's own store calls, and DENY for each way out:
//! another family (an ObjectHead, a `0x16` marker, AuditStreamHead `0x91`), every delete, another namespace's key, a
//! range across two partitions or unbounded, a batch overwrite, a cursor write that is not a compare-and-set at the
//! revision read, and a purpose/operation pair the kernel never mints.

use super::*;
use crate::authority::{
    AuditBatchKey, OP_AUDIT_SEAL, OP_PARITY_SCRUB, audit_batch_range, outbox_after_range,
};
use crate::records::audit_batch::AuditBatchBody;
use nv_stx_types::context::OperationCode;
use nv_stx_types::id::CommitId;

/// NamespaceAuditSeal: OutboxEvent 0x70 range read, OutboxConsumer 0x72 get and put (compare-and-set), AuditBatch 0x90
/// range read and put (insert-if-absent). Nothing else in any domain: no 0x91, no 0x16, no delete.
const NAMESPACE_AUDIT_SEAL_ALLOWS: &[(u8, FamilyOp)] = &[
    (0x70, Scan),
    (0x72, Get),
    (0x72, Put),
    (0x90, Scan),
    (0x90, Put),
];

/// The SEAM-03 §3.12 consumer ID, as a literal (the gate's constant is checked against it).
const SEALER: &str = "audit-sealer";

fn sealer(n: u8) -> MetadataScope {
    scope(ScopePurpose::NamespaceAuditSeal, n)
}
fn batch_key(s: &MetadataScope, partition: u16, batch_seq: u64) -> Vec<u8> {
    AuditBatchKey {
        stream_kind: 1,
        partition,
        batch_seq,
    }
    .encode(s)
    .unwrap()
}
fn batch() -> AuditBatchBody {
    AuditBatchBody::new(vec![0x0A; 32]).unwrap()
}
fn paired(purpose: ScopePurpose, op: Option<OperationCode>) -> MetadataScope {
    MetadataScope::for_test_paired(
        purpose,
        op,
        tenant(),
        ns(2),
        CommitId::from_bytes([0xC5; 16]).unwrap(),
        deadline(),
    )
}

/// A test-only record of the AuditStreamHead `0x91` family (the crate defines no body for it), so the gate's typed put
/// and get can be asked about it.
struct StreamHead;

impl Record for StreamHead {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = 0x91;
    // An alias, never a literal: this test record claims no schema ID of its own (md_registry `schema_id_dups`).
    const SCHEMA_ID: u16 = <AuditBatchBody as Record>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = 1;
    type Key = AuditBatchKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.push(1);
        Ok(())
    }
    fn decode_body(_body: &[u8], _schema_version: u16) -> Result<Self, MdError> {
        Ok(Self)
    }
}

/// The AuditStreamHead `0x91` key `(stream_kind T1, partition 0)` of namespace `n`.
fn stream_head_key(n: u8) -> Vec<u8> {
    let mut k = crate::key::KeyBuf::namespace(tenant().as_bytes(), ns(n).as_bytes(), 0x91).unwrap();
    k.u8(1).u16(0);
    k.finish().unwrap()
}

/// The table: exactly the ruled (family, op) pairs of the namespace domain, nothing in any other domain.
#[test]
fn b518_namespace_audit_seal_table_is_the_ruled_set() {
    let purpose = ScopePurpose::NamespaceAuditSeal;
    assert_eq!(purpose as u8, 33);
    assert!(restricts(purpose));
    assert_eq!(AUDIT_SEALER_CONSUMER, SEALER);
    let mut admitted = 0usize;
    for domain in DOMAINS {
        for family in 0..=u8::MAX {
            for op in OPS {
                let want = domain == DomainClass::Namespace
                    && NAMESPACE_AUDIT_SEAL_ALLOWS.contains(&(family, op));
                assert_eq!(
                    family_admitted(purpose, domain, family, op),
                    want,
                    "{domain:?} family {family:#04x} {op:?}"
                );
                admitted += usize::from(want);
            }
        }
    }
    assert_eq!(admitted, NAMESPACE_AUDIT_SEAL_ALLOWS.len());
    // DENY, named (nv-stx5's condition on 0x91: the sealer neither reads nor writes it, so no 0x91 access at all):
    // 0x91, the head 0x10, the marker 0x16, the partition head 0x71, and a 0x70 point read
    for op in OPS {
        for f in [0x91, 0x10, 0x16, 0x71] {
            assert!(
                !family_admitted(purpose, DomainClass::Namespace, f, op),
                "{f:#04x} {op:?}"
            );
        }
    }
    assert!(!family_admitted(purpose, DomainClass::Namespace, 0x70, Get));
}

/// ALLOW: each of the seal transaction's store calls (`queue_seal`): the T1 source range read of one partition, the
/// newest batch's reverse read of one (T1, partition), the cursor's read, its compare-and-set forward (from absent, and
/// from a stored revision), and the batch insert in its own namespace.
#[test]
fn b518_the_seal_transactions_own_calls_pass() {
    let s = sealer(2);
    let mut g = ScopeGate::new(&s).unwrap();
    for p in [0u16, 7, 255] {
        g.scan(0x70).unwrap();
        g.scan_range::<OutboxEvent>(&outbox_after_range(&s, p, 0).unwrap())
            .unwrap();
        g.scan_range::<OutboxEvent>(&outbox_after_range(&s, p, 41).unwrap())
            .unwrap();
        g.scan(0x90).unwrap();
        g.scan_range::<AuditBatchBody>(&audit_batch_range(&s, 1, p).unwrap())
            .unwrap();
    }
    // the cursor of partition 5, absent: inserted at acked 3
    let ck = cursor_key(SEALER, 5).encode(&s).unwrap();
    g.get::<OutboxConsumer>(&ck).unwrap();
    g.read::<OutboxConsumer>(&ck, None);
    g.put(&ck, &cursor(SEALER, 3), Some(None)).unwrap();
    // the cursor of partition 6 at revision 4 (acked 2): moved to acked 9 at that revision
    let ck6 = cursor_key(SEALER, 6).encode(&s).unwrap();
    g.get::<OutboxConsumer>(&ck6).unwrap();
    g.read::<OutboxConsumer>(
        &ck6,
        Some(&Versioned {
            record: cursor(SEALER, 2),
            revision: 4,
        }),
    );
    g.put(&ck6, &cursor(SEALER, 9), Some(Some(4))).unwrap();
    // the brief's gate ALLOW: a 0x90 insert in its own namespace
    g.put(&batch_key(&s, 5, 1), &batch(), Some(None)).unwrap();
    g.put(&batch_key(&s, 255, 9), &batch(), Some(None)).unwrap();
}

/// DENY (the design's list): an ObjectHead put, a `0x16` marker (the commit's own and a typed put), a delete of every
/// family the scope reaches, another namespace's `0x90` key, and a range across two partitions; plus an unbounded
/// family range, a typed scan, the unchecked operations and a read snapshot.
#[test]
fn b518_denies_head_marker_delete_foreign_namespace_and_cross_partition() {
    let s = sealer(2);
    let mut g = ScopeGate::new(&s).unwrap();
    let head = ObjectHeadKey {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"k").unwrap(),
    }
    .encode(&s)
    .unwrap();
    for exp in [None, Some(None), Some(Some(1))] {
        scope_violation(g.put(&head, &ObjectHead::default(), exp), "ObjectHead put");
    }
    scope_violation(g.get::<ObjectHead>(&head), "ObjectHead get");
    // the marker: the commit's own (standalone and object-grouped) and a typed 0x16 put
    scope_violation(g.marker(&standalone()), "a standalone marker");
    scope_violation(g.marker(&object_marker()), "an object marker");
    let m = standalone().key().encode(&s).unwrap();
    for exp in [None, Some(None)] {
        scope_violation(g.put(&m, &marker_body(), exp), "a typed 0x16 put");
    }
    // every delete
    let ck = cursor_key(SEALER, 0).encode(&s).unwrap();
    scope_violation(
        g.delete::<AuditBatchBody>(&batch_key(&s, 0, 1)),
        "0x90 delete",
    );
    scope_violation(g.delete::<OutboxConsumer>(&ck), "0x72 delete");
    let ev = OutboxEventKey {
        partition: 0,
        commit_order: 1,
        event: OutboxEventId::from_bytes([9; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(g.delete::<OutboxEvent>(&ev), "0x70 delete");
    scope_violation(g.delete::<ObjectHead>(&head), "0x10 delete");
    // a 0x70 point read or write
    scope_violation(g.get::<OutboxEvent>(&ev), "0x70 point read");
    scope_violation(
        g.put(&ev, &OutboxEvent::default(), Some(None)),
        "0x70 write",
    );
    // another namespace's 0x90 key, cursor and ranges, handed to this scope's gate
    let other = sealer(3);
    scope_violation(
        g.put(&batch_key(&other, 0, 1), &batch(), Some(None)),
        "namespace 3's 0x90 insert",
    );
    let ock = cursor_key(SEALER, 0).encode(&other).unwrap();
    scope_violation(g.get::<OutboxConsumer>(&ock), "namespace 3's cursor read");
    scope_violation(
        g.put(&ock, &cursor(SEALER, 1), Some(None)),
        "namespace 3's cursor write",
    );
    scope_violation(
        g.scan_range::<OutboxEvent>(&outbox_after_range(&other, 0, 0).unwrap()),
        "namespace 3's 0x70 range",
    );
    scope_violation(
        g.scan_range::<AuditBatchBody>(&audit_batch_range(&other, 1, 0).unwrap()),
        "namespace 3's 0x90 range",
    );
    // a range across two partitions: 0x70 partitions 0 and 1, 0x90 (T1, 0) and (T1, 1)
    let range = |start: Vec<u8>, end: Vec<u8>| crate::key::KeyRange { start, end };
    let p0 = outbox_after_range(&s, 0, 0).unwrap();
    let p1 = outbox_after_range(&s, 1, 0).unwrap();
    scope_violation(
        g.scan_range::<OutboxEvent>(&range(p0.start.clone(), p1.end.clone())),
        "0x70 across partitions 0 and 1",
    );
    let b0 = audit_batch_range(&s, 1, 0).unwrap();
    let b1 = audit_batch_range(&s, 1, 1).unwrap();
    scope_violation(
        g.scan_range::<AuditBatchBody>(&range(b0.start.clone(), b1.end.clone())),
        "0x90 across partitions 0 and 1",
    );
    // unbounded: the whole family, the whole namespace, an empty range
    let fam = p0.start[..p0.start.len() - 10].to_vec();
    scope_violation(
        g.scan_range::<OutboxEvent>(&range(fam.clone(), crate::key::strinc(&fam).unwrap())),
        "the whole 0x70 family",
    );
    let header = fam[..fam.len() - 1].to_vec();
    scope_violation(
        g.scan_range::<OutboxEvent>(&range(header.clone(), crate::key::strinc(&header).unwrap())),
        "the whole namespace",
    );
    scope_violation(
        g.scan_range::<OutboxEvent>(&range(p0.start.clone(), p0.start.clone())),
        "empty",
    );
    // another family's range typed as 0x70, another stream's batches, a partition past OUTBOX_PARTITIONS
    scope_violation(g.scan_range::<OutboxEvent>(&b0), "a 0x90 range as 0x70");
    scope_violation(
        g.scan_range::<AuditBatchBody>(&audit_batch_range(&s, 2, 0).unwrap()),
        "stream 2's batches",
    );
    let mut past = fam.clone();
    past.extend_from_slice(&256u16.to_be_bytes());
    scope_violation(
        g.scan_range::<OutboxEvent>(&range(past.clone(), crate::key::strinc(&past).unwrap())),
        "partition 256",
    );
    // a typed scan (its bounds are not checked by the gate), the unchecked operations, a read snapshot
    scope_violation(g.scan_of::<OutboxEvent>(), "a typed 0x70 scan");
    scope_violation(g.scan_of::<AuditBatchBody>(), "a typed 0x90 scan");
    scope_violation(g.unchecked(), "lock ahead / guard / fenced read");
    scope_violation(refuse_grant_scope(&s), "resolve / read snapshot");
}

/// DENY (SEAM-03 co-owner nv-stx's conditions 2 and 4): a range whose start lies in the partition but whose end bound
/// leaves it (one byte past the partition's exact prefix bound, into the next partition, to the end of the family) is
/// refused, for the T1 rows and for the batches. ALLOW pair: both bounds on the partition's exact prefix bound.
#[test]
fn b518_a_range_whose_end_bound_leaves_the_partition_is_refused() {
    let s = sealer(2);
    let g = ScopeGate::new(&s).unwrap();
    let range = |start: Vec<u8>, end: Vec<u8>| crate::key::KeyRange { start, end };
    for (r, part_bytes) in [
        (outbox_after_range(&s, 4, 9).unwrap(), 2usize),
        (audit_batch_range(&s, 1, 4).unwrap(), 3usize),
    ] {
        let is_batch = part_bytes == 3;
        let check = |kr: &crate::key::KeyRange| {
            if is_batch {
                g.scan_range::<AuditBatchBody>(kr)
            } else {
                g.scan_range::<OutboxEvent>(kr)
            }
        };
        // the partition's exact prefix P = header ‖ family ‖ partition bytes, and its bound strinc(P)
        // a T1 row range starts at P ‖ u64(after + 1); a batch range starts at P itself
        let prefix = if is_batch {
            r.start.clone()
        } else {
            r.start[..r.start.len() - 8].to_vec()
        };
        let header_len = prefix.len() - part_bytes;
        let bound = crate::key::strinc(&prefix).unwrap();
        assert_eq!(
            r.end, bound,
            "the codec's end is the partition's exact bound"
        );
        check(&r).unwrap();
        check(&range(prefix.clone(), bound.clone())).unwrap();
        let mut past = bound.clone();
        past.push(0x00);
        scope_violation(
            check(&range(r.start.clone(), past)),
            "one byte past the bound",
        );
        let fam = prefix[..header_len].to_vec();
        scope_violation(
            check(&range(r.start.clone(), crate::key::strinc(&fam).unwrap())),
            "to the end of the family",
        );
        let mut next = bound.clone();
        next.extend_from_slice(&[0xFF; 8]);
        scope_violation(
            check(&range(r.start.clone(), next)),
            "into the next partition",
        );
    }
}

/// DENY (nv-stx5's condition on 0x90): a batch is inserted only if absent: a plain put and a put with an expected
/// revision (an overwrite) are refused; another stream's batch key and a forged partition are refused too.
#[test]
fn b518_a_batch_is_insert_if_absent_only() {
    let s = sealer(2);
    let mut g = ScopeGate::new(&s).unwrap();
    let k = batch_key(&s, 0, 1);
    scope_violation(g.put(&k, &batch(), None), "0x90 plain put");
    scope_violation(g.put(&k, &batch(), Some(Some(1))), "0x90 overwrite");
    let other_stream = AuditBatchKey {
        stream_kind: 2,
        partition: 0,
        batch_seq: 1,
    }
    .encode(&s)
    .unwrap();
    scope_violation(
        g.put(&other_stream, &batch(), Some(None)),
        "stream 2's batch",
    );
    let mut forged = k[..k.len() - 10].to_vec();
    forged.extend_from_slice(&256u16.to_be_bytes());
    forged.extend_from_slice(&1u64.to_be_bytes());
    scope_violation(g.put(&forged, &batch(), Some(None)), "partition 256");
    let mut trailing = k.clone();
    trailing.push(0);
    scope_violation(g.put(&trailing, &batch(), Some(None)), "a trailing byte");
    // PRESERVE on the same gate: the insert
    g.put(&k, &batch(), Some(None)).unwrap();
}

/// DENY (nv-stx5's condition on AuditStreamHead 0x91, Get only at most; the sealer reads none, so the gate admits
/// none): every 0x91 put (plain, insert-if-absent, a compare-and-set) and its read. And (the same rule on the cursor the
/// sealer does write, OutboxConsumer 0x72): a plain put, a write at a stale revision, one with no read before it, a
/// backward move, and another consumer's cursor. PRESERVE: the compare-and-set at the revision read.
#[test]
fn b518_stream_head_is_untouched_and_the_cursor_moves_only_by_compare_and_set() {
    let s = sealer(2);
    let mut g = ScopeGate::new(&s).unwrap();
    let sh = stream_head_key(2);
    for exp in [None, Some(None), Some(Some(1))] {
        scope_violation(g.put(&sh, &StreamHead, exp), "a 0x91 put");
    }
    scope_violation(g.get::<StreamHead>(&sh), "a 0x91 read");
    scope_violation(g.delete::<StreamHead>(&sh), "a 0x91 delete");

    let ck = cursor_key(SEALER, 1).encode(&s).unwrap();
    // no read in this transaction: no base, refused
    scope_violation(
        g.put(&ck, &cursor(SEALER, 5), Some(Some(3))),
        "a cursor write with no read",
    );
    g.read::<OutboxConsumer>(
        &ck,
        Some(&Versioned {
            record: cursor(SEALER, 4),
            revision: 3,
        }),
    );
    scope_violation(g.put(&ck, &cursor(SEALER, 5), None), "a plain cursor put");
    scope_violation(
        g.put(&ck, &cursor(SEALER, 5), Some(Some(2))),
        "a cursor write at a stale revision",
    );
    scope_violation(
        g.put(&ck, &cursor(SEALER, 5), Some(None)),
        "an insert over a present cursor",
    );
    scope_violation(
        g.put(&ck, &cursor(SEALER, 4), Some(Some(3))),
        "a cursor that does not move forward",
    );
    scope_violation(
        g.put(&ck, &cursor(SEALER, 1), Some(Some(3))),
        "a cursor moved backward",
    );
    // another consumer's cursor (the committed feed's) is never read or written
    let feed = cursor_key(OWN, 1).encode(&s).unwrap();
    scope_violation(g.get::<OutboxConsumer>(&feed), "another consumer's read");
    scope_violation(
        g.put(&feed, &cursor(OWN, 5), Some(None)),
        "another consumer's write",
    );
    // PRESERVE on the same gate: the compare-and-set at the revision read, forward
    g.put(&ck, &cursor(SEALER, 5), Some(Some(3))).unwrap();
}

/// DENY (SEAM-14 owner nv-stx7's condition 3, both directions): NamespaceAuditSeal never opens for another operation
/// (none, PutObject, the scrub's), and an OP_AUDIT_SEAL scope opens no other purpose (the maintenance one, a request
/// one, the scrub's, the feed's). PRESERVE: the pair the kernel mints, and the other purposes with their own operations.
#[test]
fn b518_the_purpose_and_the_audit_seal_operation_are_paired_both_ways() {
    let audit_seal = OperationCode(0x7F02);
    assert_eq!(OP_AUDIT_SEAL, audit_seal);
    for op in [None, Some(OperationCode(20)), Some(OP_PARITY_SCRUB)] {
        scope_violation(
            ScopeGate::new(&paired(ScopePurpose::NamespaceAuditSeal, op)).map(|_| ()),
            &format!("NamespaceAuditSeal under {op:?}"),
        );
    }
    for p in [
        ScopePurpose::GcPlanning,
        ScopePurpose::ObjectIo,
        ScopePurpose::ParityScrub,
        ScopePurpose::OutboxScan,
        ScopePurpose::BucketAdmin,
    ] {
        scope_violation(
            ScopeGate::new(&paired(p, Some(audit_seal))).map(|_| ()),
            &format!("{p:?} under OP_AUDIT_SEAL"),
        );
    }
    // PRESERVE
    ScopeGate::new(&paired(ScopePurpose::NamespaceAuditSeal, Some(audit_seal))).unwrap();
    ScopeGate::new(&paired(ScopePurpose::GcPlanning, Some(OperationCode(20)))).unwrap();
    ScopeGate::new(&paired(ScopePurpose::ParityScrub, Some(OP_PARITY_SCRUB))).unwrap();
}

/// nv-stx5's SEAM-03 conditions of 19 November 2026 on the merge with main's `scan_range` -> `scan_of` check: the
/// store's typed scan reaches the gate only through `scan_range`, and the sealer's typed scan is bound-checked there,
/// not refused outright. DENY through that path: another family (the cursor 0x72, which the sealer only point-reads),
/// another namespace's 0x70 partition, and a 0x70 range across two partitions. ALLOW: one of its own partitions.
/// A direct `scan_of` call still refuses the sealer (the unchecked typed scan).
#[test]
fn b518_the_sealers_typed_scan_is_bound_checked_by_scan_range() {
    let s = sealer(2);
    let other = sealer(3);
    let g = ScopeGate::new(&s).unwrap();
    let range = |start: Vec<u8>, end: Vec<u8>| crate::key::KeyRange { start, end };
    // DENY: another family, under its own namespace header
    let ck = cursor_key(SEALER, 0).encode(&s).unwrap();
    scope_violation(
        g.scan_range::<OutboxConsumer>(&range(ck.clone(), crate::key::strinc(&ck).unwrap())),
        "a typed 0x72 scan",
    );
    // DENY: another namespace's partition
    scope_violation(
        g.scan_range::<OutboxEvent>(&outbox_after_range(&other, 4, 0).unwrap()),
        "a typed 0x70 scan of namespace 3",
    );
    // DENY: across two of its own partitions
    let p4 = outbox_after_range(&s, 4, 0).unwrap();
    let p5 = outbox_after_range(&s, 5, 0).unwrap();
    scope_violation(
        g.scan_range::<OutboxEvent>(&range(p4.start.clone(), p5.end.clone())),
        "a typed 0x70 scan across partitions 4 and 5",
    );
    // the unchecked typed scan, asked directly, is still refused
    scope_violation(g.scan_of::<OutboxEvent>(), "a direct 0x70 scan_of");
    // ALLOW: one of its own partitions
    g.scan_range::<OutboxEvent>(&p4).unwrap();
}
