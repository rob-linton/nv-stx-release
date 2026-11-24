//! S4.20 P5a (XO M2 of #4107; XO G1, G2 and the interim ruling of 24 November 2026): the reconciliation's ledger level
//! is the carry through the range's last interval plus every UsageCorrection of the namespace past that carry's fold
//! (`LevelCarry.corrections_seq`), read through the correction index, so drift an accept already corrected is never
//! proposed again; a create records the namespace's correction sequence, and an accept compare-and-sets the sequence
//! from exactly that value, so a stale or concurrent second accept is refused with nothing written. The accept itself is
//! disabled until the M1 barrier read: the tests past that refusal hold the test seam (`AcceptOn`), and one pins the
//! refusal. Over the parent's stand-in storage (which applies storage's sequence rules); every DENY is paired with the
//! ALLOW it must not disturb.

use nv_stx_billing::ledger::PRINCIPAL_KIND_ANONYMOUS;
use nv_stx_billing::records::{
    BILLING_SYSTEM_KIND_CORRECTION_INDEX, BILLING_SYSTEM_KIND_INVOICE_NUMBER, BillingSystem,
    CURSOR_KIND_PARTITION, CorrectionIndexEntry, UsageCorrection, correction_index_key,
    correction_sequence_key,
};

use super::*;

const LR: &str = "storage.logical_retained";

/// One production-closed hour of NS3 at `start`.
fn close_production(s: &Stand, start: i64) {
    let mut st = status(NS3, start);
    st.development_clock = false;
    s.put(
        key(AdminScope::Tenant(TA), FAMILY_STATUS, |b| {
            b.id(&NS3).unwrap().u64(u64::try_from(start).unwrap());
        }),
        records::encode_interval_status(&st).unwrap(),
    );
}

/// The ledger's closing level `level` of `meter_id` in `bucket` (NS3), carried through `through`, folding the
/// namespace's corrections through seq `folded`.
fn carry_folded(s: &Stand, bucket: u8, meter_id: &str, level: i64, through: i64, folded: u64) {
    let k = key(AdminScope::Tenant(TA), FAMILY_CARRY, |b| {
        b.id(&NS3)
            .unwrap()
            .id_or_zero(Some(&[bucket; 16]))
            .unwrap()
            .id_or_zero(None)
            .unwrap()
            .u16(ordinal(meter_id));
    });
    s.put(
        k,
        records::encode_level_carry(&LevelCarry {
            level,
            principal_kind: PRINCIPAL_KIND_ANONYMOUS,
            through_interval_start_ms: u64::try_from(through).unwrap(),
            namespace_id: NS3.to_vec(),
            corrections_seq: folded,
        })
        .unwrap(),
    );
}

/// [`carry_folded`] with no correction folded (the closer has not yet seen one).
fn carry_through(s: &Stand, bucket: u8, meter_id: &str, level: i64, through: i64) {
    carry_folded(s, bucket, meter_id, level, through, 0);
}

/// NS3's correction sequence key (BillingSystem kind 1 `TA ‖ "INV-UC" ‖ NS3`).
fn sequence_key() -> Vec<u8> {
    key(AdminScope::System, FAMILY_SYSTEM, |b| {
        b.u8(1).esc(&correction_sequence_key(&TA, &NS3));
    })
}

/// NS3's stored correction sequence (0 when absent).
fn sequence_at(s: &Stand) -> u64 {
    s.snapshot().get(&sequence_key()).map_or(0, |(b, _)| {
        records::decode_billing_system(b).unwrap().last_number
    })
}

/// NS3's stored correction sequence set to `n` (at the stand's next revision).
fn put_sequence(s: &Stand, n: u64) {
    let body = records::encode_billing_system(&BillingSystem {
        kind: BILLING_SYSTEM_KIND_INVOICE_NUMBER,
        key: correction_sequence_key(&TA, &NS3),
        last_number: n,
        tenant_id: TA.to_vec(),
        correction: None,
    })
    .unwrap();
    let k = sequence_key();
    let mut rows = s.rows.lock().unwrap();
    let rev = rows.get(&k).map_or(1, |(_, r)| r + 1);
    rows.insert(k, (body, rev));
}

/// NS3's index row at `seq` naming correction `id` of `bucket`'s `meter_id` at `interval` with level δ `delta`.
fn put_index(
    s: &Stand,
    seq: u64,
    id: [u8; 16],
    bucket: u8,
    meter_id: &str,
    delta: i64,
    interval: i64,
) {
    let k = key(AdminScope::System, FAMILY_SYSTEM, |b| {
        b.u8(2).esc(&correction_index_key(&TA, &NS3, seq));
    });
    let body = records::encode_billing_system(&BillingSystem {
        kind: BILLING_SYSTEM_KIND_CORRECTION_INDEX,
        key: correction_index_key(&TA, &NS3, seq),
        last_number: seq,
        tenant_id: TA.to_vec(),
        correction: Some(CorrectionIndexEntry {
            interval_start_ms: u64::try_from(interval).unwrap(),
            correction_id: id.to_vec(),
            meter_ordinal: u32::from(ordinal(meter_id)),
            bucket_id: vec![bucket; 16],
            level_delta: delta,
        }),
    })
    .unwrap();
    s.put(k, body);
}

/// The tick path's commit of one UsageCorrection of NS3 (an intake's late counter evidence of `requests.read`: no
/// level), as the intake's writer lays it out (`intake::tests` pins that): the correction, its index row at the next
/// seq, and the sequence moved by one.
fn tick_correction(s: &Stand, interval: i64, id: [u8; 16]) {
    let at = u64::try_from(interval).unwrap();
    let k = key(AdminScope::Tenant(TA), FAMILY_CORRECTION, |b| {
        b.id(&NS3).unwrap().u64(at);
        b.id(&id).unwrap();
    });
    let c = UsageCorrection {
        namespace_id: NS3.to_vec(),
        interval_start_ms: at,
        correction_id: id.to_vec(),
        meter_ordinal: u32::from(ordinal("requests.read")),
        bucket_id: vec![0xB1; 16],
        principal_kind: PRINCIPAL_KIND_ANONYMOUS,
        principal_id: Vec::new(),
        quantity: "3".into(),
        level_delta: 0,
        source_cursor_kind: CURSOR_KIND_PARTITION,
        producer_id: Vec::new(),
        boot_epoch: 0,
        seq: 9,
        partition: 0,
        development_interval: false,
        reconciliation_id: Vec::new(),
    };
    s.put(k, records::encode_usage_correction(&c).unwrap());
    let next = sequence_at(s) + 1;
    put_index(s, next, id, 0xB1, "requests.read", 0, interval);
    put_sequence(s, next);
}

/// The stored reconciliation `id`'s recorded correction sequence.
fn recorded_seq(s: &Stand, id: [u8; 16]) -> u64 {
    let k = key(AdminScope::Tenant(TA), FAMILY_DOCUMENT, |b| {
        b.u8(4);
        b.id(&NS3).unwrap().id(&id).unwrap();
    });
    let (body, _) = s.snapshot().get(&k).cloned().unwrap();
    records::decode_billing_document(&body)
        .unwrap()
        .reconciliation
        .unwrap()
        .corrections_seq
}

/// A create over `[start, start + H)` of NS3 under key `fp`, lent `id`.
fn create_over(fp: u8, id: [u8; 16], start: i64) -> DispatchRequest {
    let mut r = rec_create(fp, id);
    r.body = serde_json::to_vec(&serde_json::json!({
        "namespace_id": ns_text(NS3),
        "interval_start_ms": start.to_string(),
        "interval_end_ms": (start + H).to_string(),
    }))
    .unwrap();
    r
}

/// The proposals' `(meter, delta, ledger_level, adm_level)`.
fn proposals(r: &DispatchResponse) -> Vec<(String, String, String, String)> {
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    json(r)["proposals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            (
                p["meter"].as_str().unwrap().to_owned(),
                p["delta"].as_str().unwrap().to_owned(),
                p["ledger_level"].as_str().unwrap().to_owned(),
                p["adm_level"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

fn accept_rid(fp: u8) -> [u8; 16] {
    [0x7E, fp, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
}

/// NS3 with one production-closed hour at P0, B1's `storage.logical_retained` carried at 1000 and ADM at 1100: δ = +100.
fn drifted() -> Stand {
    let s = Stand::default();
    *s.read_time.lock().unwrap() = Some(rt(NOW));
    close_production(&s, P0);
    carry_through(&s, 0xB1, LR, 1000, P0);
    *s.levels.lock().unwrap() = levels(&[(0xB1, 1100, 0)]);
    s
}

/// DENY (the XO's interim ruling; INV-BIL-12): until the M1 barrier read the accept refuses first:
/// `ERR_FAILED_PREREQUISITE`, nothing read, nothing written, no commit. ALLOW: the create it would accept still answers
/// its advisory proposal (and the test seam, not the shipped build, lets the remaining tests past the refusal).
#[test]
fn s420p5a_deny_the_accept_is_disabled_until_the_barrier_read() {
    const { assert!(reconcile_route::ACCEPT_DISABLED) };
    let s = drifted();
    let c = run(&s, &rec_create(0x60, rn(1)));
    assert_eq!(
        proposals(&c),
        vec![(LR.to_owned(), "100".into(), "1000".into(), "1100".into())]
    );
    let before = s.snapshot();
    s.clear_log();
    let r = run(&s, &accept_req(0x61, rn(1), 1));
    refused_nothing_written(
        &s,
        &r,
        err::ERR_FAILED_PREREQUISITE,
        &before,
        "the accept before the barrier read",
    );
    assert!(s.calls().is_empty(), "nothing read or committed");
}

/// DENY (the XO's ruling of 24 November 2026, M1 Step 0; INV-BIL-12): while the mapped ADM dimensions `0x0001`-`0x0003`
/// are not maintained the create refuses first: `ERR_FAILED_PREREQUISITE`, nothing read, nothing written, no commit, so
/// no `δ = −ledger` document is ever stored. ALLOW: with the create past its refusal (the test seam's default, not the
/// shipped build) the same request answers its proposal.
#[test]
fn s420p5a_deny_the_create_is_disabled_while_adm_0x0001_3_are_not_maintained() {
    const { assert!(reconcile_route::CREATE_DISABLED) };
    let s = drifted();
    let before = s.snapshot();
    s.clear_log();
    {
        let _off = reconcile_route::test_seam::CreateOff::new();
        let r = run(&s, &rec_create(0x60, rn(1)));
        refused_nothing_written(
            &s,
            &r,
            err::ERR_FAILED_PREREQUISITE,
            &before,
            "the create while ADM 0x0001-3 are not maintained",
        );
        assert!(s.calls().is_empty(), "nothing read or committed");
    }
    let c = run(&s, &rec_create(0x60, rn(1)));
    assert_eq!(
        proposals(&c),
        vec![(LR.to_owned(), "100".into(), "1000".into(), "1100".into())]
    );
}

/// DENY (XO M2, INV-BIL-12): drift an accept already corrected is not proposed again: create (δ = +100), accept, then
/// create again over the same range with ADM unchanged answers no proposal and no discrepancy (its ledger level is the
/// carry plus the accepted correction, read through the index), and writes only its document.
#[test]
fn s420p5a_deny_drift_already_corrected_is_not_proposed_again() {
    let _accept = reconcile_route::test_seam::AcceptOn::new();
    let s = drifted();
    let c = run(&s, &rec_create(0x60, rn(1)));
    assert_eq!(
        proposals(&c),
        vec![(LR.to_owned(), "100".into(), "1000".into(), "1100".into())]
    );
    let a = run(&s, &accept_req(0x61, rn(1), 1));
    assert_eq!(a.status, 200, "{}", String::from_utf8_lossy(&a.body));
    // the same drift, ADM unchanged
    let again = run(&s, &rec_create(0x62, rn(2)));
    assert!(proposals(&again).is_empty());
    assert_eq!(json(&again)["discrepancy"], false);
    let w = s.writing_commits([0x7C, 0x62, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    assert_eq!(w.len(), 1);
    assert!(
        w[0].writes.iter().all(|x| x.family == FAMILY_DOCUMENT),
        "no correction from a create"
    );
}

/// DENY (XO G1, INV-BIL-12): two reconciliations of the same drift (each δ = +100, both recording sequence 0); the
/// first's accept lands (sequence 0 → 1), and the second's accept is then stale: `ERR_FAILED_PREREQUISITE`, nothing
/// written, no commit (a second accept would double-correct). Likewise a reconciliation made stale by a correction the
/// tick path appended after its create. ALLOW: a reconciliation created after the accept proposes nothing, and one
/// created after the tick's correction records the new sequence and accepts.
#[test]
fn s420p5a_deny_a_stale_accept_after_another_correction_writes_nothing() {
    let _accept = reconcile_route::test_seam::AcceptOn::new();
    let s = drifted();
    for (fp, id) in [(0x60, rn(1)), (0x62, rn(2))] {
        let c = run(&s, &rec_create(fp, id));
        assert_eq!(proposals(&c).len(), 1);
        assert_eq!(recorded_seq(&s, id), 0);
    }
    let a = run(&s, &accept_req(0x61, rn(1), 1));
    assert_eq!(a.status, 200, "{}", String::from_utf8_lossy(&a.body));
    assert_eq!(
        sequence_at(&s),
        1,
        "the accept moved the sequence by its one correction"
    );
    let before = s.snapshot();
    let r = run(&s, &accept_req(0x70, rn(2), 1));
    refused_nothing_written(
        &s,
        &r,
        err::ERR_FAILED_PREREQUISITE,
        &before,
        "a reconciliation another accept made stale",
    );
    assert!(s.writing_commits(accept_rid(0x70)).is_empty());
    // the stale one stays unaccepted
    let get = DispatchRequest {
        path_params: vec![PathParam {
            name: reconcile_route::PARAM_RECONCILIATION_ID.to_owned(),
            value: ReconciliationId::from_bytes(rn(2)).unwrap().to_text(),
        }],
        ..base(reconcile_route::RECONCILIATION_GET, [0x7B; 16], TA, NS3)
    };
    assert_eq!(json(&run(&s, &get))["accepted"], false);
    // ALLOW: a fresh reconciliation of the same range sees the drift corrected
    assert!(proposals(&run(&s, &rec_create(0x63, rn(3)))).is_empty());
    // DENY: a correction the tick path appended after a create makes it stale too
    *s.levels.lock().unwrap() = levels(&[(0xB1, 1150, 0)]);
    let c = run(&s, &rec_create(0x64, rn(4)));
    assert_eq!(
        proposals(&c),
        vec![(LR.to_owned(), "50".into(), "1100".into(), "1150".into())]
    );
    tick_correction(&s, P0, uc(0xE0));
    let before = s.snapshot();
    let r = run(&s, &accept_req(0x65, rn(4), 1));
    refused_nothing_written(
        &s,
        &r,
        err::ERR_FAILED_PREREQUISITE,
        &before,
        "a reconciliation a tick correction made stale",
    );
    // ALLOW: create, the tick's correction, create again: the second create sees the new sequence and accepts
    let c = run(&s, &rec_create(0x66, rn(5)));
    assert_eq!(proposals(&c).len(), 1);
    assert_eq!(recorded_seq(&s, rn(5)), 2);
    tick_correction(&s, P0, uc(0xE1));
    let c = run(&s, &rec_create(0x68, rn(6)));
    assert_eq!(proposals(&c).len(), 1);
    assert_eq!(
        recorded_seq(&s, rn(6)),
        3,
        "the create sees the tick's correction"
    );
    let a = run(&s, &accept_req(0x67, rn(6), 1));
    assert_eq!(a.status, 200, "{}", String::from_utf8_lossy(&a.body));
    let w = s.writing_commits(accept_rid(0x67));
    assert_eq!(w.len(), 1);
    assert_eq!(
        w[0].writes.len(),
        4,
        "one correction, its index row, the sequence and the marker"
    );
    assert_eq!(sequence_at(&s), 4);
}

/// DENY (XO G1): two concurrent accepts of two reconciliations of the same drift, both created at sequence 0: the
/// second runs to completion between the first's reads and its commit (the stand's hook). Exactly one commits: the
/// first loses the sequence's compare-and-set (`MD_CONFLICT` from storage, answered `ERR_FAILED_PREREQUISITE`) with
/// nothing of its applied; one correction and the sequence at 1 are stored.
#[test]
fn s420p5a_deny_two_concurrent_accepts_exactly_one_commits() {
    let _accept = reconcile_route::test_seam::AcceptOn::new();
    let s = drifted();
    for (fp, id) in [(0x60, rn(1)), (0x62, rn(2))] {
        assert_eq!(proposals(&run(&s, &rec_create(fp, id))).len(), 1);
    }
    s.set_hook(Box::new(|s: &Stand| {
        let r = run(s, &accept_req(0x71, rn(2), 1));
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    }));
    let r = run(&s, &accept_req(0x70, rn(1), 1));
    assert_refused(
        &r,
        err::ERR_FAILED_PREREQUISITE,
        "the accept that lost the race",
    );
    assert_eq!(
        s.writing_commits(accept_rid(0x70)).len(),
        1,
        "it tried once"
    );
    assert_eq!(s.writing_commits(accept_rid(0x71)).len(), 1);
    let corrections: Vec<records::UsageCorrection> = s
        .snapshot()
        .iter()
        .filter(|(k, _)| validate_key(k).unwrap().0.family == FAMILY_CORRECTION)
        .map(|(_, (b, _))| records::decode_usage_correction(b).unwrap())
        .collect();
    assert_eq!(corrections.len(), 1, "exactly one accept's correction");
    assert_eq!(corrections[0].reconciliation_id, rn(2).to_vec());
    assert_eq!(sequence_at(&s), 1);
}

/// ALLOW (XO M2): an accept followed by new activity counts it once. Drift δ = +100 at P0 is created and accepted;
/// then 500 bytes are published in the next hour, moving ADM (1100 → 1600) and the ledger (the closer carries 1000 +
/// 500 = 1500 through P0 + H, the correction not yet folded) equally. A reconciliation over the next closed hour
/// proposes nothing: 1500 + 100 = 1600. Folded into the carry (1600, `corrections_seq` 1), it is not added twice.
#[test]
fn s420p5a_allow_an_accept_then_new_activity_is_counted_once() {
    let _accept = reconcile_route::test_seam::AcceptOn::new();
    let s = drifted();
    let c = run(&s, &rec_create(0x60, rn(1)));
    assert_eq!(proposals(&c).len(), 1);
    let a = run(&s, &accept_req(0x61, rn(1), 1));
    assert_eq!(a.status, 200, "{}", String::from_utf8_lossy(&a.body));
    close_production(&s, P0 + H);
    carry_through(&s, 0xB1, LR, 1500, P0 + H);
    *s.levels.lock().unwrap() = levels(&[(0xB1, 1600, 0)]);
    let next = run(&s, &create_over(0x62, rn(2), P0 + H));
    assert!(proposals(&next).is_empty());
    assert_eq!(json(&next)["discrepancy"], false);
    // DENY pair: with ADM 1700 (100 more than the ledger moved), exactly that 100 is proposed, against 1600
    *s.levels.lock().unwrap() = levels(&[(0xB1, 1700, 0)]);
    let more = run(&s, &create_over(0x63, rn(3), P0 + H));
    assert_eq!(
        proposals(&more),
        vec![(LR.to_owned(), "100".into(), "1600".into(), "1700".into())]
    );
    // the closer folded it: the carry holds 1600 through seq 1, and the index row is not added again
    carry_folded(&s, 0xB1, LR, 1600, P0 + H, 1);
    assert_eq!(
        proposals(&run(&s, &create_over(0x64, rn(4), P0 + H))),
        vec![(LR.to_owned(), "100".into(), "1600".into(), "1700".into())]
    );
}

/// The stand with 20,000 historical corrections of B1's `storage.logical_retained` (each δ = +1, seqs 1..=20,000),
/// one more of δ = +40 at seq 20,001, the sequence at 20,001, and the carry (level 1000) folding through `folded`.
fn historical(folded: u64) -> Stand {
    let s = drifted();
    for seq in 1..=20_000u64 {
        let n = u16::try_from(seq % 65_536).unwrap().to_be_bytes();
        let hi = u8::try_from(seq >> 16).unwrap();
        put_index(
            &s,
            seq,
            [0x0D, hi, n[0], n[1], 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1],
            0xB1,
            LR,
            1,
            P0,
        );
    }
    put_index(&s, 20_001, [0x0E; 16], 0xB1, LR, 40, P0);
    put_sequence(&s, 20_001);
    carry_folded(&s, 0xB1, LR, 1000, P0, folded);
    s
}

/// ALLOW (XO G2): a namespace with more than 16,384 historical corrections reconciles once the closer folded them: the
/// carry folds through seq 20,000, so only seq 20,001 (δ = +40) is read past it: ledger 1040 against ADM 1100, δ = +60,
/// and the create records sequence 20,001.
#[test]
fn s420p5a_allow_more_than_16384_historical_corrections_reconcile_after_a_fold() {
    let s = historical(20_000);
    let c = run(&s, &rec_create(0x60, rn(1)));
    assert_eq!(
        proposals(&c),
        vec![(LR.to_owned(), "60".into(), "1040".into(), "1100".into())]
    );
    assert_eq!(recorded_seq(&s, rn(1)), 20_001);
}

/// DENY (the bound): more unfolded corrections than one reconciliation reads (64 pages of 256 = 16,384) is
/// `ERR_LIMIT_EXCEEDED` with nothing written, never a fold of part of them (the carry folding nothing: 20,001
/// unfolded). ALLOW: at exactly the bound (the carry through 3,617: 16,384 unfolded) it reads them all: ledger 1000 +
/// 16,383 + 40 = 17,423 against ADM 20,000.
#[test]
fn s420p5a_deny_more_unfolded_corrections_than_the_bound_is_limit_exceeded() {
    assert_eq!(reconcile_route::MAX_UNFOLDED_CORRECTIONS, 16_384);
    let s = historical(0);
    let before = s.snapshot();
    let r = run(&s, &rec_create(0x60, rn(1)));
    refused_nothing_written(
        &s,
        &r,
        err::ERR_LIMIT_EXCEEDED,
        &before,
        "more unfolded corrections than one reconciliation reads",
    );
    let s = historical(20_001 - 16_384);
    *s.levels.lock().unwrap() = levels(&[(0xB1, 20_000, 0)]);
    let c = run(&s, &rec_create(0x61, rn(2)));
    assert_eq!(
        proposals(&c),
        vec![(LR.to_owned(), "2577".into(), "17423".into(), "20000".into())]
    );
}

/// (S4.20 P5a c3, CT-BIL-41; SEAM-25 INV-BIL-12) An INTAKE-made reconciliation (the real intake's rows for one
/// ReconcileDelta of bucket B1 drifting `storage.logical_retained` by -4096 and `storage.staged` by +512, at P0 + 1 s)
/// goes through the same accept as a route-created one. DENY: the shipped interim refusal holds for it too,
/// `ERR_FAILED_PREREQUISITE`, nothing written. ALLOW (past it, the test seam): the accept writes exactly its two
/// proposals as UsageCorrections (level only, no quantity, source kind 4, its reconciliation named, at P0), their index
/// rows, the sequence move and the marker, in one commit, and the get answers it accepted.
#[test]
fn s420p5a_c3_an_intake_reconciliation_is_accepted_through_the_same_path() {
    let s = Stand::default();
    *s.read_time.lock().unwrap() = Some(rt(NOW));
    close_production(&s, P0);
    let id = rn(9);
    let rows = crate::billing::intake::tests::intake_reconciliation_rows(
        TA,
        NS3,
        P0 + 1_000,
        &[(1, -4096), (2, 512)],
        id,
    );
    assert_eq!(rows.len(), 1);
    for (k, b) in rows {
        s.put(k, b);
    }
    let before = s.snapshot();
    let r = run(&s, &accept_req(0x90, id, 1));
    refused_nothing_written(
        &s,
        &r,
        err::ERR_FAILED_PREREQUISITE,
        &before,
        "the interim refusal",
    );
    let _accept = reconcile_route::test_seam::AcceptOn::new();
    let a = run(&s, &accept_req(0x91, id, 1));
    assert_eq!(a.status, 200, "{}", String::from_utf8_lossy(&a.body));
    assert_eq!(json(&a)["accepted"], true);
    let w = s.writing_commits(accept_rid(0x91));
    assert_eq!(w.len(), 1, "one commit");
    /// meter, bucket, level delta, quantity, source cursor kind, reconciliation ID, interval start.
    type Written = (u32, Vec<u8>, i64, String, u32, Vec<u8>, u64);
    let got: Vec<Written> = w[0]
        .writes
        .iter()
        .filter(|x| x.family == FAMILY_CORRECTION)
        .map(|x| {
            let key = unhex(&x.key).unwrap();
            let (kh, _) = validate_key(&key).unwrap();
            let v = decode_value(&kh, &unhex(&x.value).unwrap(), &[]).unwrap();
            let c = records::decode_usage_correction(&v.body).unwrap();
            (
                c.meter_ordinal,
                c.bucket_id,
                c.level_delta,
                c.quantity,
                c.source_cursor_kind,
                c.reconciliation_id,
                c.interval_start_ms,
            )
        })
        .collect();
    let p0 = u64::try_from(P0).unwrap();
    assert_eq!(
        got,
        vec![
            (
                1,
                vec![0xB1; 16],
                -4096,
                "0".to_owned(),
                records::CORRECTION_SOURCE_RECONCILIATION,
                id.to_vec(),
                p0
            ),
            (
                2,
                vec![0xB1; 16],
                512,
                "0".to_owned(),
                records::CORRECTION_SOURCE_RECONCILIATION,
                id.to_vec(),
                p0
            ),
        ]
    );
    assert_eq!(
        w[0].writes.len(),
        6,
        "two corrections, their index rows, the sequence and the marker"
    );
}
