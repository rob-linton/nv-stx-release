//! S4.20 P5a (XO M2 of #4107): the reconciliation's ledger level is the carry through the range's last interval plus
//! every stored UsageCorrection `0x1B` of the namespace for that (bucket, meter) linked at or before it, so drift an
//! accept already corrected is never proposed again; and an accept whose create's fold no longer matches the stored
//! corrections (another accept, or the intake, appended one since) is refused with nothing written. Over the parent's
//! stand-in storage; every DENY is paired with the ALLOW it must not disturb.

use nv_stx_billing::ledger::PRINCIPAL_KIND_ANONYMOUS;
use nv_stx_billing::records::{CURSOR_KIND_PARTITION, UsageCorrection};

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

/// The ledger's closing level `level` of `meter_id` in `bucket` (NS3), carried through `through` (the closer's carry
/// never includes a correction).
fn carry_through(s: &Stand, bucket: u8, meter_id: &str, level: i64, through: i64) {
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
        })
        .unwrap(),
    );
}

/// A stored UsageCorrection `0x1B` of NS3 (an intake's late counter evidence: no level), linked to `interval`.
fn put_correction(s: &Stand, interval: i64, id: [u8; 16]) {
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

/// NS3 with one production-closed hour at P0, B1's `storage.logical_retained` carried at 1000 and ADM at 1100: δ = +100.
fn drifted() -> Stand {
    let s = Stand::default();
    *s.read_time.lock().unwrap() = Some(rt(NOW));
    close_production(&s, P0);
    carry_through(&s, 0xB1, LR, 1000, P0);
    *s.levels.lock().unwrap() = levels(&[(0xB1, 1100, 0)]);
    s
}

/// DENY (XO M2, INV-BIL-12): drift an accept already corrected is not proposed again: create (δ = +100), accept, then
/// create again over the same range with ADM unchanged answers no proposal and no discrepancy (its ledger level is the
/// carry plus the accepted correction), and writes only its document.
#[test]
fn s420p5a_deny_drift_already_corrected_is_not_proposed_again() {
    let s = drifted();
    let c = run(&s, &rec_create(0x60, rn(1)));
    assert_eq!(c.status, 200, "{}", String::from_utf8_lossy(&c.body));
    assert_eq!(
        proposals(&c),
        vec![(LR.to_owned(), "100".into(), "1000".into(), "1100".into())]
    );
    let a = run(&s, &accept_req(0x61, rn(1), 1));
    assert_eq!(a.status, 200, "{}", String::from_utf8_lossy(&a.body));
    // the same drift, ADM unchanged
    let again = run(&s, &rec_create(0x62, rn(2)));
    assert_eq!(
        again.status,
        200,
        "{}",
        String::from_utf8_lossy(&again.body)
    );
    let v = json(&again);
    assert_eq!(v["discrepancy"], false, "{v}");
    assert!(v["proposals"].as_array().unwrap().is_empty());
    let w = s.writing_commits([0x7C, 0x62, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    assert_eq!(w.len(), 1);
    assert!(
        w[0].writes.iter().all(|x| x.family == FAMILY_DOCUMENT),
        "no correction from a create"
    );
}

/// DENY (XO M2, INV-BIL-12): two reconciliations of the same drift (each δ = +100); the first's accept lands, and the
/// second's accept is then stale: `ERR_FAILED_PREREQUISITE`, nothing written, no correction committed (a second accept
/// would double-correct). Likewise a reconciliation made stale by an intake correction appended after its create. ALLOW:
/// a reconciliation created after the accept proposes nothing, and one created after the intake's correction accepts.
#[test]
fn s420p5a_deny_an_accept_made_stale_by_another_accepted_one_writes_nothing() {
    let s = drifted();
    for (fp, id) in [(0x60, rn(1)), (0x62, rn(2))] {
        let c = run(&s, &rec_create(fp, id));
        assert_eq!(c.status, 200, "{}", String::from_utf8_lossy(&c.body));
        assert_eq!(proposals(&c).len(), 1);
    }
    let a = run(&s, &accept_req(0x61, rn(1), 1));
    assert_eq!(a.status, 200, "{}", String::from_utf8_lossy(&a.body));
    let before = s.snapshot();
    let r = run(&s, &accept_req(0x70, rn(2), 1));
    refused_nothing_written(
        &s,
        &r,
        err::ERR_FAILED_PREREQUISITE,
        &before,
        "a reconciliation another accept made stale",
    );
    assert!(
        s.writing_commits([0x7E, 0x70, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
            .is_empty()
    );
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
    let fresh = run(&s, &rec_create(0x63, rn(3)));
    assert_eq!(
        fresh.status,
        200,
        "{}",
        String::from_utf8_lossy(&fresh.body)
    );
    assert!(proposals(&fresh).is_empty());
    // DENY: an intake correction appended after a create makes it stale too
    *s.levels.lock().unwrap() = levels(&[(0xB1, 1150, 0)]);
    let c = run(&s, &rec_create(0x64, rn(4)));
    assert_eq!(
        proposals(&c),
        vec![(LR.to_owned(), "50".into(), "1100".into(), "1150".into())]
    );
    put_correction(&s, P0, uc(0xE0));
    let before = s.snapshot();
    let r = run(&s, &accept_req(0x65, rn(4), 1));
    refused_nothing_written(
        &s,
        &r,
        err::ERR_FAILED_PREREQUISITE,
        &before,
        "a reconciliation an intake correction made stale",
    );
    // ALLOW: re-created after it, the same δ accepts, and its rows are the reconciliation's
    let c = run(&s, &rec_create(0x66, rn(5)));
    assert_eq!(proposals(&c).len(), 1);
    let a = run(&s, &accept_req(0x67, rn(5), 1));
    assert_eq!(a.status, 200, "{}", String::from_utf8_lossy(&a.body));
    let w = s.writing_commits([0x7E, 0x67, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    assert_eq!(w.len(), 1);
    assert_eq!(w[0].writes.len(), 2, "one correction and the marker");
}

/// ALLOW (XO M2): an accept followed by new activity counts it once. Drift δ = +100 at P0 is created and accepted;
/// then 500 bytes are published in the next hour, moving ADM (1100 → 1600) and the ledger (the closer carries 1000 +
/// 500 = 1500 through P0 + H, without the correction) equally. A reconciliation over the next closed hour proposes
/// nothing: 1500 + 100 = 1600.
#[test]
fn s420p5a_allow_an_accept_then_new_activity_is_counted_once() {
    let s = drifted();
    let c = run(&s, &rec_create(0x60, rn(1)));
    assert_eq!(proposals(&c).len(), 1);
    let a = run(&s, &accept_req(0x61, rn(1), 1));
    assert_eq!(a.status, 200, "{}", String::from_utf8_lossy(&a.body));
    close_production(&s, P0 + H);
    carry_through(&s, 0xB1, LR, 1500, P0 + H);
    *s.levels.lock().unwrap() = levels(&[(0xB1, 1600, 0)]);
    let next = run(&s, &create_over(0x62, rn(2), P0 + H));
    assert_eq!(next.status, 200, "{}", String::from_utf8_lossy(&next.body));
    let v = json(&next);
    assert_eq!(v["discrepancy"], false, "{v}");
    // DENY pair: with ADM 1700 (100 more than the ledger moved), exactly that 100 is proposed, against 1600
    *s.levels.lock().unwrap() = levels(&[(0xB1, 1700, 0)]);
    let more = run(&s, &create_over(0x63, rn(3), P0 + H));
    assert_eq!(
        proposals(&more),
        vec![(LR.to_owned(), "100".into(), "1600".into(), "1700".into())]
    );
}

/// DENY (the M2 bound): a namespace with more UsageCorrection rows than one reconciliation reads (64 pages of 256) is
/// `ERR_LIMIT_EXCEEDED` with nothing written, never a fold of part of them. ALLOW: at exactly the bound, it folds.
#[test]
fn s420p5a_deny_more_corrections_than_the_bound_is_limit_exceeded() {
    let cap = reconcile_route::MAX_CORRECTION_READS * 256;
    let s = drifted();
    for i in 0..cap {
        let n = u16::try_from(i).unwrap().to_be_bytes();
        put_correction(
            &s,
            P0,
            [0x0D, n[0], n[1], 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1],
        );
    }
    let c = run(&s, &rec_create(0x60, rn(1)));
    assert_eq!(c.status, 200, "{}", String::from_utf8_lossy(&c.body));
    put_correction(&s, P0, [0x0E; 16]);
    let before = s.snapshot();
    let r = run(&s, &rec_create(0x61, rn(2)));
    refused_nothing_written(
        &s,
        &r,
        err::ERR_LIMIT_EXCEEDED,
        &before,
        "more corrections than one reconciliation reads",
    );
}
