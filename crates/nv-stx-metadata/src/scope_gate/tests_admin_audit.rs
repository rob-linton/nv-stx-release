//! (S1.18 (C) slice 1; SEAM-03 owner nv-stx5's yes of 14 November 2026) The `AdminAudit` and `AdminAuditSeal` gate:
//! the tables written out by hand (family codes as literals, never derived from the gate's own table), ALLOW for each
//! ruled right, and DENY for each way out: another family or domain, a write the purpose lacks, an overwrite where only
//! insert-if-absent is ruled, another tenant's or the system's rows (and the reverse), a range outside the scope's
//! partition prefix, a marker and the unchecked operations.

use super::*;
use crate::admin_audit::{
    AdminAuditBatchKey, AdminAuditEventKey, AdminAuditHeadKey, admin_audit_batch_range,
    admin_audit_event_range,
};
use crate::records::admin_audit::{AdminAuditBatch, AdminAuditEvent, AdminAuditHead};
use crate::records::audit_batch::AuditBatchBody;
use crate::records::cluster_bootstrap::ClusterBootstrap;
use crate::records::cluster_session::PrincipalRecord;
use nv_stx_types::id::CommitId;

const TA: [u8; 16] = [0xA1; 16];
const TB: [u8; 16] = [0xB2; 16];

/// AdminAudit: AuditEvent 0x20 put (insert-if-absent), AuditHead 0x21 get and put, AuditBatch 0x22 range read. Nothing
/// else in any domain.
const ADMIN_AUDIT_ALLOWS: &[(u8, FamilyOp)] =
    &[(0x20, Put), (0x21, Get), (0x21, Put), (0x22, Scan)];
/// AdminAuditSeal: AuditEvent 0x20 range read, AuditBatch 0x22 get, put (insert-if-absent) and (slice 2, nv-stx5's
/// ruling of 14 November 2026) range read (the reverse read of the newest batch). No 0x21 at all.
const ADMIN_AUDIT_SEAL_ALLOWS: &[(u8, FamilyOp)] =
    &[(0x20, Scan), (0x22, Get), (0x22, Put), (0x22, Scan)];

fn commit() -> CommitId {
    CommitId::from_bytes([0xC7; 16]).unwrap()
}
fn tid(t: [u8; 16]) -> TenantId {
    TenantId::from_bytes(t).unwrap()
}
fn audit(t: Option<[u8; 16]>) -> MetadataScope {
    MetadataScope::for_test_admin_audit(t.map(tid), commit(), deadline())
}
fn sealer(t: Option<[u8; 16]>) -> MetadataScope {
    MetadataScope::for_test_admin_audit_seal(t.map(tid), commit(), deadline())
}
fn ev_key(s: &MetadataScope, seq: u64) -> Vec<u8> {
    AdminAuditEventKey { partition: 0, seq }.encode(s).unwrap()
}
fn head_key(s: &MetadataScope) -> Vec<u8> {
    AdminAuditHeadKey { partition: 0 }.encode(s).unwrap()
}
fn batch_key(s: &MetadataScope, batch_seq: u64) -> Vec<u8> {
    AdminAuditBatchKey {
        partition: 0,
        batch_seq,
    }
    .encode(s)
    .unwrap()
}
fn event() -> AdminAuditEvent {
    AdminAuditEvent::new(vec![0x5E; 32]).unwrap()
}
fn head(n: u64) -> AdminAuditHead {
    AdminAuditHead { next_seq: n }
}
fn batch() -> AdminAuditBatch {
    AdminAuditBatch(AuditBatchBody::new(vec![0x0A; 32]).unwrap())
}

/// The two tables: exactly the ruled (family, op) pairs of the Administrative domain, nothing in any other domain.
#[test]
fn t2_admin_audit_tables_are_the_ruled_sets() {
    for (purpose, allows) in [
        (ScopePurpose::AdminAudit, ADMIN_AUDIT_ALLOWS),
        (ScopePurpose::AdminAuditSeal, ADMIN_AUDIT_SEAL_ALLOWS),
    ] {
        let mut admitted = 0usize;
        for domain in DOMAINS {
            for family in 0..=u8::MAX {
                for op in OPS {
                    let want =
                        domain == DomainClass::Administrative && allows.contains(&(family, op));
                    assert_eq!(
                        family_admitted(purpose, domain, family, op),
                        want,
                        "{purpose:?} {domain:?} family {family:#04x} {op:?}"
                    );
                    admitted += usize::from(want);
                }
            }
        }
        assert_eq!(admitted, allows.len(), "{purpose:?}");
        assert!(restricts(purpose));
    }
    // DENY, named: AdminAudit on the other Administrative families the brief names (0x0B AdminIdempotency, 0x23 Group),
    // on the same codes in the namespace domain (0x20 ManifestPage, 0x21 FingerprintIndex, 0x22 RecordDirectory) and
    // on the infrastructure domain
    for op in OPS {
        for f in [0x0B, 0x23, 0x2B, 0x04] {
            assert!(!family_admitted(
                ScopePurpose::AdminAudit,
                DomainClass::Administrative,
                f,
                op
            ));
            assert!(!family_admitted(
                ScopePurpose::AdminAuditSeal,
                DomainClass::Administrative,
                f,
                op
            ));
        }
        for d in [DomainClass::Namespace, DomainClass::Infrastructure] {
            for f in [0x20, 0x21, 0x22] {
                assert!(!family_admitted(ScopePurpose::AdminAudit, d, f, op));
                assert!(!family_admitted(ScopePurpose::AdminAuditSeal, d, f, op));
            }
        }
    }
}

/// ALLOW: the mutator's head update (get for update, then put, plain or compare-and-set), its event insert and its
/// reverse read of the newest batch; the sealer's event range read, its batch get and its `batch_seq + 1` insert. Under
/// a tenant's scope and the system's.
#[test]
fn t2_admin_audit_allows_each_ruled_right() {
    for t in [Some(TA), None] {
        let s = audit(t);
        let mut g = ScopeGate::new(&s).unwrap();
        g.get::<AdminAuditHead>(&head_key(&s)).unwrap();
        g.put(&head_key(&s), &head(5), None).unwrap();
        g.put(&head_key(&s), &head(5), Some(Some(4))).unwrap();
        g.put(&head_key(&s), &head(1), Some(None)).unwrap();
        g.put(&ev_key(&s, 4), &event(), Some(None)).unwrap();
        g.scan_range::<AdminAuditBatch>(&admin_audit_batch_range(&s, 0).unwrap())
            .unwrap();
        let s = sealer(t);
        let mut g = ScopeGate::new(&s).unwrap();
        g.scan_range::<AdminAuditEvent>(&admin_audit_event_range(&s, 0, 0).unwrap())
            .unwrap();
        g.scan_range::<AdminAuditEvent>(&admin_audit_event_range(&s, 0, 77).unwrap())
            .unwrap();
        g.get::<AdminAuditBatch>(&batch_key(&s, 3)).unwrap();
        g.put(&batch_key(&s, 4), &batch(), Some(None)).unwrap();
        // (slice 2) the sealer's reverse read of its newest batch, over its own partition
        g.scan_range::<AdminAuditBatch>(&admin_audit_batch_range(&s, 0).unwrap())
            .unwrap();
    }
}

/// (Slice 2, nv-stx5's ruling of 14 November 2026) The sealer's `0x22` range read is bounded exactly as the append's:
/// DENY a range outside its own partition prefix (two partitions, the whole family, to the family's end, an empty
/// range, the event family's range typed as a batch range, the bare Administrative header), another tenant's prefix
/// and the system's (and the system sealer on a tenant's). ALLOW pair: its own partitions 0 and 1.
#[test]
fn t2_seal_batch_range_read_is_bounded_to_its_own_partition_prefix() {
    let s = sealer(Some(TA));
    let g = ScopeGate::new(&s).unwrap();
    let own = admin_audit_batch_range(&s, 0).unwrap();
    g.scan_range::<AdminAuditBatch>(&own).unwrap();
    g.scan_range::<AdminAuditBatch>(&admin_audit_batch_range(&s, 1).unwrap())
        .unwrap();
    let fam = own.start[..own.start.len() - 2].to_vec();
    let header = fam[..fam.len() - 1].to_vec();
    let range = |start: Vec<u8>, end: Vec<u8>| crate::key::KeyRange { start, end };
    let mut end1 = fam.clone();
    end1.extend_from_slice(&[0x00, 0x02]);
    let outside = [
        (range(own.start.clone(), end1), "two partitions"),
        (
            range(fam.clone(), crate::key::strinc(&fam).unwrap()),
            "the family, no partition",
        ),
        (
            range(own.start.clone(), crate::key::strinc(&fam).unwrap()),
            "to the end of the family",
        ),
        (range(own.start.clone(), own.start.clone()), "empty"),
        (
            admin_audit_event_range(&s, 0, 0).unwrap(),
            "0x20 range as 0x22",
        ),
        (
            range(header.clone(), crate::key::strinc(&header).unwrap()),
            "the whole Administrative scope",
        ),
    ];
    for (r, what) in outside {
        scope_violation(g.scan_range::<AdminAuditBatch>(&r), what);
    }
    for (own, other) in [(Some(TA), Some(TB)), (Some(TA), None), (None, Some(TA))] {
        let g = ScopeGate::new(&sealer(own)).unwrap();
        for p in [0, 1] {
            scope_violation(
                g.scan_range::<AdminAuditBatch>(
                    &admin_audit_batch_range(&sealer(other), p).unwrap(),
                ),
                &format!("AdminAuditSeal {own:?} on {other:?}'s 0x22 partition {p}"),
            );
        }
    }
}

/// (Slice 2) DENY: the new range read gives the sealer nothing on the head: no `0x21` get, get for update, put of any
/// kind, range read or delete, under a tenant's scope or the system's.
#[test]
fn t2_seal_has_no_head_access_at_all() {
    for t in [Some(TA), None] {
        let s = sealer(t);
        let mut g = ScopeGate::new(&s).unwrap();
        let what = format!("AdminAuditSeal {t:?} 0x21");
        scope_violation(g.get::<AdminAuditHead>(&head_key(&s)), &what);
        for exp in [None, Some(None), Some(Some(1))] {
            scope_violation(g.put(&head_key(&s), &head(2), exp), &what);
        }
        scope_violation(g.delete::<AdminAuditHead>(&head_key(&s)), &what);
        let mut p = crate::key::KeyBuf::administrative(
            t.map_or(AdminScope::System, AdminScope::Tenant),
            0x21,
        )
        .unwrap();
        p.u16(0);
        let start = p.finish().unwrap();
        let end = crate::key::strinc(&start).unwrap();
        scope_violation(
            g.scan_range::<AdminAuditHead>(&crate::key::KeyRange { start, end }),
            &what,
        );
        for op in OPS {
            assert!(!family_admitted(
                ScopePurpose::AdminAuditSeal,
                DomainClass::Administrative,
                0x21,
                op
            ));
        }
    }
}

/// DENY: AdminAudit never writes, reads by key or deletes a batch, never reads an event by key or range, never deletes;
/// AdminAuditSeal never touches the head, never writes or reads an event by key, never deletes.
#[test]
fn t2_admin_audit_denies_writes_the_purpose_lacks() {
    let s = audit(Some(TA));
    let mut g = ScopeGate::new(&s).unwrap();
    for exp in [None, Some(None), Some(Some(1))] {
        scope_violation(
            g.put(&batch_key(&s, 1), &batch(), exp),
            "AdminAudit 0x22 put",
        );
    }
    scope_violation(
        g.get::<AdminAuditBatch>(&batch_key(&s, 1)),
        "AdminAudit 0x22 get",
    );
    scope_violation(
        g.get::<AdminAuditEvent>(&ev_key(&s, 1)),
        "AdminAudit 0x20 get",
    );
    scope_violation(
        g.scan_range::<AdminAuditEvent>(&admin_audit_event_range(&s, 0, 0).unwrap()),
        "AdminAudit 0x20 range read",
    );
    scope_violation(
        g.delete::<AdminAuditEvent>(&ev_key(&s, 1)),
        "AdminAudit 0x20 delete",
    );
    scope_violation(
        g.delete::<AdminAuditHead>(&head_key(&s)),
        "AdminAudit 0x21 delete",
    );
    scope_violation(
        g.delete::<AdminAuditBatch>(&batch_key(&s, 1)),
        "AdminAudit 0x22 delete",
    );

    let s = sealer(Some(TA));
    let mut g = ScopeGate::new(&s).unwrap();
    scope_violation(
        g.get::<AdminAuditHead>(&head_key(&s)),
        "AdminAuditSeal 0x21 get",
    );
    for exp in [None, Some(None), Some(Some(1))] {
        scope_violation(
            g.put(&head_key(&s), &head(2), exp),
            "AdminAuditSeal 0x21 put",
        );
        scope_violation(
            g.put(&ev_key(&s, 1), &event(), exp),
            "AdminAuditSeal 0x20 put",
        );
    }
    scope_violation(
        g.get::<AdminAuditEvent>(&ev_key(&s, 1)),
        "AdminAuditSeal 0x20 get",
    );
    scope_violation(
        g.delete::<AdminAuditBatch>(&batch_key(&s, 1)),
        "AdminAuditSeal 0x22 delete",
    );
    scope_violation(
        g.delete::<AdminAuditEvent>(&ev_key(&s, 1)),
        "AdminAuditSeal 0x20 delete",
    );
}

/// DENY (nv-stx5's condition 3): an event and a batch are inserted only if absent, never by a plain put or a
/// compare-and-set on a revision (an overwrite).
#[test]
fn t2_events_and_batches_are_insert_if_absent_only() {
    let s = audit(Some(TA));
    let mut g = ScopeGate::new(&s).unwrap();
    scope_violation(g.put(&ev_key(&s, 1), &event(), None), "0x20 plain put");
    scope_violation(
        g.put(&ev_key(&s, 1), &event(), Some(Some(1))),
        "0x20 overwrite",
    );
    let s = sealer(Some(TA));
    let mut g = ScopeGate::new(&s).unwrap();
    scope_violation(g.put(&batch_key(&s, 1), &batch(), None), "0x22 plain put");
    scope_violation(
        g.put(&batch_key(&s, 1), &batch(), Some(Some(1))),
        "0x22 overwrite",
    );
}

/// DENY (nv-stx5's condition 2): tenant A's scopes never reach tenant B's rows or the system's; the system's scopes
/// never reach a tenant's. Each key is the other scope's exact key, handed to this scope's gate.
#[test]
fn t2_audit_scopes_never_reach_another_administrative_scope() {
    let pairs = [(Some(TA), Some(TB)), (Some(TA), None), (None, Some(TA))];
    for (own, other) in pairs {
        let (a, o) = (audit(own), audit(other));
        let mut g = ScopeGate::new(&a).unwrap();
        let what = format!("AdminAudit {own:?} on {other:?}");
        scope_violation(g.get::<AdminAuditHead>(&head_key(&o)), &what);
        scope_violation(g.put(&head_key(&o), &head(2), None), &what);
        scope_violation(g.put(&ev_key(&o, 1), &event(), Some(None)), &what);
        scope_violation(
            g.scan_range::<AdminAuditBatch>(&admin_audit_batch_range(&o, 0).unwrap()),
            &what,
        );
        let (a, o) = (sealer(own), sealer(other));
        let mut g = ScopeGate::new(&a).unwrap();
        let what = format!("AdminAuditSeal {own:?} on {other:?}");
        scope_violation(g.get::<AdminAuditBatch>(&batch_key(&o, 1)), &what);
        scope_violation(g.put(&batch_key(&o, 1), &batch(), Some(None)), &what);
        scope_violation(
            g.scan_range::<AdminAuditEvent>(&admin_audit_event_range(&o, 0, 0).unwrap()),
            &what,
        );
    }
}

/// DENY (nv-stx5's condition 1): a range read outside one partition of the family under the scope's own header (one
/// spanning partitions, one reaching past the family, an empty one, one that starts above its partition prefix's
/// family, one shorter than a partition prefix, another family's range typed as this one) never reaches the store.
/// ALLOW pair: a whole partition, and one starting inside it.
#[test]
fn t2_a_range_outside_the_partition_prefix_is_refused() {
    let s = audit(Some(TA));
    let g = ScopeGate::new(&s).unwrap();
    let own = admin_audit_batch_range(&s, 0).unwrap();
    g.scan_range::<AdminAuditBatch>(&own).unwrap();
    g.scan_range::<AdminAuditBatch>(&admin_audit_batch_range(&s, 1).unwrap())
        .unwrap();
    let fam = own.start[..own.start.len() - 2].to_vec();
    let range = |start: Vec<u8>, end: Vec<u8>| crate::key::KeyRange { start, end };
    // spanning partitions 0 and 1
    let mut end1 = fam.clone();
    end1.extend_from_slice(&[0x00, 0x02]);
    scope_violation(
        g.scan_range::<AdminAuditBatch>(&range(own.start.clone(), end1)),
        "two partitions",
    );
    // the whole family, and past it
    scope_violation(
        g.scan_range::<AdminAuditBatch>(&range(fam.clone(), crate::key::strinc(&fam).unwrap())),
        "the family, no partition",
    );
    scope_violation(
        g.scan_range::<AdminAuditBatch>(&range(
            own.start.clone(),
            crate::key::strinc(&fam).unwrap(),
        )),
        "to the end of the family",
    );
    // empty
    scope_violation(
        g.scan_range::<AdminAuditBatch>(&range(own.start.clone(), own.start.clone())),
        "empty",
    );
    // another family's prefix under the right header, typed as 0x22
    let ev = admin_audit_event_range(&sealer(Some(TA)), 0, 0).unwrap();
    scope_violation(g.scan_range::<AdminAuditBatch>(&ev), "0x20 range as 0x22");
    // the bare header
    let header = fam[..fam.len() - 1].to_vec();
    scope_violation(
        g.scan_range::<AdminAuditBatch>(&range(
            header.clone(),
            crate::key::strinc(&header).unwrap(),
        )),
        "the whole Administrative scope",
    );
    // the sealer's event range: one partition only, too
    let sl = sealer(Some(TA));
    let gs = ScopeGate::new(&sl).unwrap();
    let r = admin_audit_event_range(&sl, 0, 5).unwrap();
    gs.scan_range::<AdminAuditEvent>(&r).unwrap();
    scope_violation(
        gs.scan_range::<AdminAuditEvent>(&range(
            r.start.clone(),
            crate::key::strinc(&r.start[..r.start.len() - 10]).unwrap(),
        )),
        "sealer: past the partition",
    );
}

/// DENY: no audit scope writes a marker (both are self-marked), takes an unchecked operation, opens a read snapshot or
/// reaches another family by a typed key (a system ClusterBootstrap latch, a Principal row), whatever its scope.
#[test]
fn t2_audit_scopes_refuse_markers_unchecked_and_other_records() {
    for s in [audit(Some(TA)), audit(None), sealer(Some(TA)), sealer(None)] {
        let mut g = ScopeGate::new(&s).unwrap();
        let what = format!("{:?}", s.purpose());
        scope_violation(g.marker(&standalone()), &what);
        scope_violation(g.unchecked(), &what);
        scope_violation(refuse_grant_scope(&s), &what);
        let latch = crate::key::KeyBuf::administrative(AdminScope::System, 0x2B)
            .unwrap()
            .finish()
            .unwrap();
        scope_violation(g.get::<ClusterBootstrap>(&latch), &what);
        scope_violation(
            g.put(&latch, &ClusterBootstrap::default(), Some(None)),
            &what,
        );
        let mut p = crate::key::KeyBuf::administrative(AdminScope::System, 0x04).unwrap();
        p.id(&[4; 16]).unwrap();
        scope_violation(g.get::<PrincipalRecord>(&p.finish().unwrap()), &what);
        scope_violation(g.scan(0x70), &what);
    }
}

/// DENY: an audit purpose on a namespace-domain scope builds no key and reaches no row: its gate has no header.
#[test]
fn t2_an_audit_purpose_on_a_namespace_scope_reaches_nothing() {
    let owner = audit(Some(TA));
    for p in [ScopePurpose::AdminAudit, ScopePurpose::AdminAuditSeal] {
        let s = scope(p, 2);
        let mut g = ScopeGate::new(&s).unwrap();
        scope_violation(
            AdminAuditHeadKey { partition: 0 }.encode(&s).map(|_| ()),
            "key under a namespace scope",
        );
        scope_violation(g.get::<AdminAuditHead>(&head_key(&owner)), "head");
        scope_violation(g.get::<AdminAuditBatch>(&batch_key(&owner, 1)), "batch");
        scope_violation(g.put(&ev_key(&owner, 1), &event(), Some(None)), "event");
        scope_violation(
            g.scan_range::<AdminAuditBatch>(&admin_audit_batch_range(&owner, 0).unwrap()),
            "range",
        );
    }
}
