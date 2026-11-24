//! S4.20 P5a c3 (SEAM-25 §3.11, §3.13, INV-BIL-12, OD-BIL-24; CT-BIL-41 intake half; XO ruling 24 Nov (0x009A tick
//! lend, ≤4)): the intake turns each SEAM-21 `ReconcileDelta` into one Reconciliation document (BillingDocument `0x1E`
//! doc_kind 4) under a lent ReconciliationId, in the commit of the cursor that applies it, with no level change and no
//! `0x1B` row; at most 4 per tick, the rest the next tick; the partition never stalls; a replay writes nothing new.
//! Over the parent's fake storage.

use nv_stx_billing::evidence::ReconcileDelta;
use nv_stx_billing::records::{BillingDocument, GapRecord};

use super::*;

const GEN: u64 = 5;
const SOURCE: [u8; 16] = [0xB2; 16];
const TICK_ACTOR: [u8; 16] = [0x71; 16];
const STAGED: u32 = 2; // storage.staged

/// A reconcile body of BUCKET at `effective_ms`, generation `generation`, drifting `drift` (meter ordinal, δ).
fn reconcile_at(effective_ms: i64, generation: u64, drift: &[(u32, i64)]) -> Vec<u8> {
    encode(&MeteringEvidence {
        schema_version: 1,
        body: Some(Body::Reconcile(ReconcileDelta {
            bucket_id: BUCKET.to_vec(),
            owner_principal: OWNER.to_vec(),
            reconciliation_id: SOURCE.to_vec(),
            reconciliation_generation: generation,
            effective_ms,
            time_quality: 1,
            drift: drift
                .iter()
                .map(|(m, d)| LevelDelta {
                    meter_ordinal: *m,
                    delta: *d,
                })
                .collect(),
        })),
    })
    .unwrap()
}

fn reconcile(generation: u64) -> Vec<u8> {
    reconcile_at(T0 + 1_000, generation, &[(STORAGE, -4096), (STAGED, 512)])
}

/// `n` lent ReconciliationIds of tick `tick_no`, distinct across ticks.
fn rec_ids(tick_no: u8, n: usize) -> Vec<[u8; 16]> {
    (0..n)
        .map(|i| {
            let mut id = [0x9A; 16];
            id[0] = tick_no;
            id[1] = u8::try_from(i).unwrap();
            id
        })
        .collect()
}

/// The tick body lending `gaps` GapRecordIds and `recs` ReconciliationIds, the tick's own principal named.
fn tick_lending(gaps: &[[u8; 16]], recs: &[[u8; 16]]) -> DispatchRequest {
    let lent = |kind: u16, ids: &[[u8; 16]]| LentIds {
        kind,
        ids: ids.iter().map(|i| hex(i)).collect(),
    };
    let body = TickBody {
        lent_ids: vec![lent(0x009B, gaps), lent(0x009A, recs)],
    };
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: dispatch::OPERATION_PROVIDER_TICK.to_owned(),
        principal: Some(dispatch::PrincipalContext {
            principal_id: TICK_ACTOR.to_vec(),
            ..dispatch::PrincipalContext::default()
        }),
        body: serde_json::to_vec(&body).unwrap(),
        deadline_unix_ms: dispatch::DEADLINE_NO_WALL_CLOCK,
        ..DispatchRequest::default()
    }
}

fn run_recs(f: &Fake, i: &mut Intake, tick_no: u8, recs: usize) -> TickReport {
    tick(
        i,
        &tick_lending(&lent(tick_no, 16), &rec_ids(tick_no, recs)),
        f,
    )
}

/// The stored reconciliations, by key.
fn docs(f: &Fake) -> Vec<BillingDocument> {
    f.m.borrow()
        .family(0x1E)
        .into_iter()
        .map(|(_, (b, _))| records::decode_billing_document(b).unwrap())
        .collect()
}

/// (meter ordinal, δ, interval start, ledger level, ADM level) of each proposal of `d`.
fn proposals(d: &BillingDocument) -> Vec<(u32, i64, u64, i64, i64)> {
    d.reconciliation
        .as_ref()
        .unwrap()
        .proposals
        .iter()
        .map(|p| {
            assert_eq!(p.bucket_id, BUCKET.to_vec());
            (
                p.meter_ordinal,
                p.delta,
                p.interval_start_ms,
                p.ledger_level,
                p.adm_level,
            )
        })
        .collect()
}

/// (S4.20 P5a c3) The `0x1E` rows (whole key, body) the real intake writes for `(tenant, ns)` from one reconcile body
/// at `effective_ms` drifting `drift`, under the lent `id`: the accept test's input (the document route's tests).
pub(crate) fn intake_reconciliation_rows(
    tenant: [u8; 16],
    ns: [u8; 16],
    effective_ms: i64,
    drift: &[(u32, i64)],
    id: [u8; 16],
) -> Vec<(Vec<u8>, Vec<u8>)> {
    let f = fake_with(&[(tenant, ns)]);
    f.m.borrow_mut()
        .push(ns, 1, reconcile_at(effective_ms, GEN, drift));
    let r = tick(&mut intake(), &tick_lending(&[], &[id]), &f);
    assert_eq!((r.conflicts, r.reconciliations), (0, 1));
    f.m.borrow()
        .family(0x1E)
        .into_iter()
        .map(|(k, (b, _))| (k.clone(), b.clone()))
        .collect()
}

/// CT-BIL-41 (intake half) ALLOW: a ReconcileDelta between two lifecycle deltas of one partition becomes one
/// Reconciliation document under the lent ID (doc_kind 4, its namespace, its source recorded, one drift proposal per
/// meter at the interval holding effective_ms, no level, no idempotency key, the tick as actor, the correction sequence
/// as its commit leaves it), the partition's later lifecycle delta is applied in the same tick (no stall), the levels are
/// exactly those without the reconcile body, no `0x1B` row is written and the cursor and ack move past all three.
#[test]
fn s420p5a_c3_ct_bil_41_a_reconcile_delta_becomes_a_reconciliation_proposal() {
    let f = fake_with(&[(TA, NA)]);
    {
        let mut m = f.m.borrow_mut();
        m.push(NA, 1, lifecycle(100));
        m.push(NA, 1, reconcile(GEN));
        m.push(NA, 1, lifecycle(50));
    }
    let r = run_recs(&f, &mut intake(), 1, 4);
    assert_eq!(
        (r.conflicts, r.deferred, r.stopped, r.reconciliations),
        (0, 0, 0, 1)
    );
    let d = docs(&f);
    assert_eq!(d.len(), 1);
    let doc = &d[0];
    assert_eq!(doc.doc_kind, records::DOC_KIND_RECONCILIATION);
    assert_eq!(
        (doc.tenant_id.clone(), doc.namespace_id.clone()),
        (TA.to_vec(), NA.to_vec())
    );
    assert_eq!(doc.doc_id, rec_ids(1, 1)[0].to_vec(), "the first lent ID");
    assert_eq!(doc.actor, TICK_ACTOR.to_vec());
    assert!(doc.idempotency_key.is_empty());
    let b = doc.reconciliation.as_ref().unwrap();
    assert_eq!(
        (
            b.source_reconciliation_id.clone(),
            b.source_generation,
            b.source_effective_ms,
            b.source_bucket_id.clone()
        ),
        (SOURCE.to_vec(), GEN, T0 + 1_000, BUCKET.to_vec())
    );
    let start = u64::try_from(T0).unwrap();
    assert_eq!(
        (b.interval_start_ms, b.interval_end_ms, b.buckets_compared),
        (start, start + 60_000, 1)
    );
    assert_eq!(
        b.corrections_seq, 0,
        "no correction stored or in its commit"
    );
    assert_eq!(
        proposals(doc),
        vec![(STORAGE, -4096, start, 0, 0), (STAGED, 512, start, 0, 0)]
    );
    let m = f.m.borrow();
    // no level change and no correction: the levels are the two lifecycle deltas' alone
    assert!(m.family(0x1B).is_empty(), "no UsageCorrection");
    assert_eq!(m.total(STORAGE), (100 + 50) * 59_000);
    assert_eq!(m.cursor(TA, NA, 1), Some(3));
    assert_eq!(m.acked.get(&(NA, 1)), Some(&3));
    // the document rides the commit of the partition cursor's CAS and the ack
    let carrying: Vec<_> = m
        .commits
        .iter()
        .filter(|c| c.writes.iter().any(|w| w.family == 0x1E))
        .collect();
    assert_eq!(carrying.len(), 1);
    assert!(carrying[0].ack.is_some());
    assert!(carrying[0].writes.iter().any(|w| w.family == 0x14));
}

/// ALLOW (XO ruling 24 Nov (0x009A tick lend, ≤4)): five reconcile bodies in one batch: four documents now (one per lent
/// ID), the fifth and the evidence after it held at the cursor (deferred, one INFO), and taken by the next tick with
/// fresh IDs; never a stall: the second tick applies the trailing lifecycle delta.
#[test]
fn s420p5a_c3_five_reconcile_bodies_write_four_now_and_one_next_tick() {
    let f = fake_with(&[(TA, NA)]);
    {
        let mut m = f.m.borrow_mut();
        for g in 1..=5 {
            m.push(NA, 1, reconcile(g));
        }
        m.push(NA, 1, lifecycle(100));
    }
    let mut i = intake();
    let r = run_recs(&f, &mut i, 1, 4);
    assert_eq!((r.conflicts, r.deferred, r.reconciliations), (0, 1, 4));
    assert_eq!(docs(&f).len(), 4);
    assert_eq!(
        f.m.borrow().cursor(TA, NA, 1),
        Some(4),
        "cut before the fifth"
    );
    assert_eq!(f.m.borrow().total(STORAGE), 0, "the trailing delta waits");
    let r = run_recs(&f, &mut i, 2, 4);
    assert_eq!((r.conflicts, r.deferred, r.reconciliations), (0, 0, 1));
    let d = docs(&f);
    assert_eq!(d.len(), 5);
    let gens: BTreeSet<u64> = d
        .iter()
        .map(|x| x.reconciliation.as_ref().unwrap().source_generation)
        .collect();
    assert_eq!(gens, (1..=5).collect());
    // the fifth took tick 2's first lent ID
    assert!(d.iter().any(|x| x.doc_id == rec_ids(2, 1)[0].to_vec()));
    assert_eq!(f.m.borrow().cursor(TA, NA, 1), Some(6));
    assert_eq!(f.m.borrow().total(STORAGE), 100 * 59_000);
}

/// DENY (exactly once, INV-BIL-03): a replay of an applied batch (the outbox redelivers it from order 1) writes no new
/// document or commit, and a tick lent no ReconciliationId writes none and holds the body (never derives an ID).
#[test]
fn s420p5a_c3_a_replayed_batch_writes_nothing_new() {
    let f = fake_with(&[(TA, NA)]);
    f.m.borrow_mut().push(NA, 1, reconcile(GEN));
    let mut i = intake();
    let r = run_recs(&f, &mut i, 1, 4);
    assert_eq!(r.reconciliations, 1);
    let rows = f.m.borrow().rows.clone();
    let commits = f.m.borrow().commits.len();
    // the redelivery: the ack lost, the cursor stored
    f.m.borrow_mut().acked.clear();
    let r = run_recs(&f, &mut i, 2, 4);
    assert_eq!((r.conflicts, r.reconciliations), (0, 0));
    assert_eq!(f.m.borrow().rows, rows, "nothing new written");
    assert!(
        f.m.borrow().commits[commits..]
            .iter()
            .all(|c| c.writes.iter().all(|w| w.family != 0x1E)),
        "no document in a later commit"
    );
    // no lent ReconciliationId: the body waits, nothing written for it
    let g = fake_with(&[(TA, NA)]);
    g.m.borrow_mut().push(NA, 1, reconcile(GEN));
    let r = run_recs(&g, &mut intake(), 1, 0);
    assert_eq!((r.deferred, r.reconciliations), (1, 0));
    assert!(docs(&g).is_empty());
    assert_eq!(g.m.borrow().cursor(TA, NA, 1), None);
}

/// SEAM-25 OD-BIL-24 (b): a ReconcileDelta whose snapshot precedes a stored restore-rebaseline gap (one starting after
/// its effective_ms) is kept as a document with its source and no proposal; one after the gap's start still proposes;
/// drift entries of one meter sum, and a meter whose drift sums to zero proposes nothing.
#[test]
fn s420p5a_c3_od_bil_24_a_delta_before_a_restore_rebaseline_keeps_no_proposal() {
    let f = fake_with(&[(TA, NA)]);
    let restore_at = T0 + 30_000;
    {
        let mut m = f.m.borrow_mut();
        let mut k = KeyBuf::administrative(AdminScope::Tenant(TA), 0x1A).unwrap();
        k.id(&NA).unwrap().id(&[0x6B; 16]).unwrap();
        m.revision += 1;
        let rev = m.revision;
        m.rows.insert(
            k.finish().unwrap(),
            (
                records::encode_gap_record(&GapRecord {
                    reason: records::gap_reason::RESTORE_REBASELINE,
                    from_ms: restore_at,
                    to_ms: 0,
                    reset_seen: false,
                    producer_id: Vec::new(),
                    boot_epoch: 0,
                })
                .unwrap(),
                rev,
            ),
        );
        m.push(NA, 1, reconcile_at(T0 + 1_000, 1, &[(STORAGE, -4096)]));
        m.push(
            NA,
            1,
            reconcile_at(
                restore_at + 1_000,
                2,
                &[(STORAGE, 10), (STORAGE, 5), (STAGED, 7), (STAGED, -7)],
            ),
        );
    }
    let r = run_recs(&f, &mut intake(), 1, 4);
    assert_eq!((r.conflicts, r.reconciliations), (0, 2));
    let d = docs(&f);
    let of = |g: u64| {
        d.iter()
            .find(|x| x.reconciliation.as_ref().unwrap().source_generation == g)
            .unwrap()
    };
    let before = of(1);
    assert!(proposals(before).is_empty(), "kept without a proposal");
    assert_eq!(
        before.reconciliation.as_ref().unwrap().source_effective_ms,
        T0 + 1_000
    );
    let after = of(2);
    let start = u64::try_from(T0).unwrap();
    assert_eq!(proposals(after), vec![(STORAGE, 15, start, 0, 0)]);
}
