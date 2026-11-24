//! S4.20 P5a (XO G1 and G2 of 24 November 2026; SEAM-25 §3.12.3, §3.24; INV-BIL-32, INV-BIL-39), over the same
//! in-memory store with the real `ScopeGate`: storage holds a namespace's UsageCorrection sequence (BillingSystem `0x1F`
//! kind 1 `tenant ‖ "INV-UC" ‖ namespace`), its index rows (kind 2 `tenant ‖ namespace ‖ seq`) and the carries' fold
//! (`LevelCarry.corrections_seq`) for every CP-023 commit (`correction_seq`). Security-relevant (a correction counted
//! twice, or never): every refusal writes nothing and is paired with the allowed case.

use nv_stx_billing::records::{
    BILLING_SYSTEM_KIND_INVOICE_NUMBER, BILLING_SYSTEM_SCHEMA_ID, BillingSystem,
    CorrectionIndexEntry, LEVEL_CARRY_SCHEMA_ID, LevelCarry, USAGE_CORRECTION_SCHEMA_ID,
    correction_sequence_key, decode_usage_correction, encode_billing_system, encode_level_carry,
};

use super::p2_5::{
    index_body, index_key, index_write, seq_body, seq_key, seq_write, sequenced, uc_body, uc_key,
};
use super::p3::{fresh, seed_raw, val};
use super::p4a::{commit_in, refused_unwritten, snapshot};
use super::*;

const INTERVAL: u64 = 3_600_000;

type Snapshot = std::collections::BTreeMap<Vec<u8>, Row>;

fn tick_commit(d: &Deps, writes: Vec<serde_json::Value>) -> DispatchResponse {
    call(
        d,
        &cp023(),
        OP_RECORDS_COMMIT,
        ns(),
        &commit_body(writes, None),
    )
}

/// A tick commit refused (`MD_SCOPE_VIOLATION`, or `MD_CONFLICT` where `code` says) with nothing written.
fn refused_as(d: &Deps, r: &DispatchResponse, before: &Snapshot, code: &str, what: &str) {
    assert_eq!(
        detail_code(r),
        code,
        "{what}: {}",
        String::from_utf8_lossy(&r.body)
    );
    assert_eq!(&snapshot(d), before, "{what}: nothing written");
}

fn refused(d: &Deps, r: &DispatchResponse, before: &Snapshot, what: &str) {
    refused_as(d, r, before, "MD_SCOPE_VIOLATION", what);
}

fn allowed(r: &DispatchResponse, what: &str) {
    assert_eq!(
        r.status,
        200,
        "{what}: {}",
        String::from_utf8_lossy(&r.body)
    );
}

/// The own namespace's correction `[id; 16]` at `INTERVAL`: (key, body).
fn uc(id: u8) -> (Vec<u8>, Vec<u8>) {
    (
        uc_key(ns(), INTERVAL, id),
        uc_body(&ns().namespace, INTERVAL, id),
    )
}

/// (S4.20 P5a c4) The own namespace's LEVEL correction `[id; 16]` at `INTERVAL` (`storage.logical_retained`, δ 3, no
/// quantity), the only kind with an index row: (key, body).
fn lc(id: u8) -> (Vec<u8>, Vec<u8>) {
    let mut c = decode_usage_correction(&uc_body(&ns().namespace, INTERVAL, id)).unwrap();
    c.meter_ordinal = 0x0001;
    c.quantity = "0".into();
    c.level_delta = 3;
    (
        uc_key(ns(), INTERVAL, id),
        nv_stx_billing::records::encode_usage_correction(&c).unwrap(),
    )
}

fn uc_write(c: &(Vec<u8>, Vec<u8>)) -> serde_json::Value {
    write(
        0x1B,
        &c.0,
        &value(&c.0, USAGE_CORRECTION_SCHEMA_ID, &c.1),
        "insert",
        None,
    )
}

fn entry_of(c: &(Vec<u8>, Vec<u8>)) -> CorrectionIndexEntry {
    CorrectionIndexEntry::of(&decode_usage_correction(&c.1).unwrap())
}

/// An index row of `scope` at `seq` naming `e`, written as `kind` at `rev`.
fn index_row(
    scope: NamespaceScope,
    seq: u64,
    e: CorrectionIndexEntry,
    kind: &str,
    rev: Option<u64>,
) -> serde_json::Value {
    let k = index_key(scope, seq);
    write(
        0x1F,
        &k,
        &val(&k, BILLING_SYSTEM_SCHEMA_ID, &index_body(scope, seq, e)),
        kind,
        rev,
    )
}

fn seed_seq(d: &Deps, n: u64, revision: u64) {
    seed_raw(d, &seq_key(ns()), seq_body(ns(), n), revision);
}

/// The own namespace's anonymous carry key of meter `meter` (no bucket).
fn carry_key(meter: u16) -> Vec<u8> {
    let mut k = KeyBuf::administrative(AdminScope::Tenant(*ns().tenant.as_bytes()), 0x18).unwrap();
    k.id(ns().namespace.as_bytes())
        .unwrap()
        .id_or_zero(None)
        .unwrap()
        .id_or_zero(None)
        .unwrap()
        .u16(meter);
    k.finish().unwrap()
}

fn carry_body(corrections_seq: u64) -> Vec<u8> {
    encode_level_carry(&LevelCarry {
        level: 5,
        principal_kind: nv_stx_billing::ledger::PRINCIPAL_KIND_ANONYMOUS,
        through_interval_start_ms: 0,
        namespace_id: ns().namespace.as_bytes().to_vec(),
        corrections_seq,
    })
    .unwrap()
}

fn carry_write(meter: u16, corrections_seq: u64, rev: Option<u64>) -> serde_json::Value {
    let k = carry_key(meter);
    write(
        0x18,
        &k,
        &value(&k, LEVEL_CARRY_SCHEMA_ID, &carry_body(corrections_seq)),
        if rev.is_some() { "replace" } else { "insert" },
        rev,
    )
}

/// DENY (XO G1): a sequence move that is not the commit's insert count: an insert at 2 for one correction; from the
/// stored 5, a compare-and-set to 7 for one correction and to 6 for two. A compare-and-set at a revision the counter
/// no longer has is `MD_CONFLICT`. Nothing is written. ALLOW: the first insert at 1, and 5 to 6 for one correction at
/// the stored revision (the counter, the correction and its index row at 6 all written). (c4) Level corrections, the
/// kind with an index row.
#[test]
fn s420p5a_storage_refuses_a_sequence_move_that_is_not_the_insert_count() {
    let d = Deps::new();
    let before = snapshot(&d);
    let r = tick_commit(&d, sequenced(ns(), &[lc(1)], 2, None));
    refused(&d, &r, &before, "an insert at 2 for one correction");
    allowed(
        &tick_commit(&d, sequenced(ns(), &[lc(1)], 1, None)),
        "the first insert at 1",
    );
    let d = Deps::new();
    seed_seq(&d, 5, 3);
    let before = snapshot(&d);
    let r = tick_commit(&d, sequenced(ns(), &[lc(1)], 7, Some(3)));
    refused(&d, &r, &before, "5 to 7 for one correction");
    let r = tick_commit(&d, sequenced(ns(), &[lc(1), lc(2)], 6, Some(3)));
    refused(&d, &r, &before, "5 to 6 for two corrections");
    let r = tick_commit(&d, sequenced(ns(), &[lc(1)], 6, Some(2)));
    refused_as(&d, &r, &before, "MD_CONFLICT", "a stale revision");
    allowed(
        &tick_commit(&d, sequenced(ns(), &[lc(1)], 6, Some(3))),
        "5 to 6 at the stored revision",
    );
    assert_eq!(
        d.raw(&seq_key(ns())).map(|(b, _)| b),
        Some(seq_body(ns(), 6))
    );
    assert!(d.raw(&index_key(ns(), 6)).is_some(), "its index row");
    assert!(d.raw(&lc(1).0).is_some(), "its correction");
}

/// DENY (XO G1/G2): corrections without the move, and a move or an index row without corrections: a correction alone,
/// with its index row only, with the move only; the move alone (the tick, and a route inside the accept); an index row
/// alone. Nothing is written. ALLOW: the correction, its index row and the move together. (c4) A level correction, the
/// kind with an index row.
#[test]
fn s420p5a_storage_refuses_corrections_without_the_move_and_a_move_without_corrections() {
    let d = Deps::new();
    let before = snapshot(&d);
    let c = lc(1);
    for (w, what) in [
        (vec![uc_write(&c)], "a correction alone"),
        (
            vec![uc_write(&c), index_write(ns(), 1, &c.1)],
            "a correction and its index row, no move",
        ),
        (
            vec![uc_write(&c), seq_write(ns(), 1, None)],
            "a correction and the move, no index row",
        ),
        (vec![seq_write(ns(), 1, None)], "the move alone"),
        (vec![index_write(ns(), 1, &c.1)], "an index row alone"),
    ] {
        let r = tick_commit(&d, w);
        refused(&d, &r, &before, what);
    }
    let r = commit_in(
        &d,
        Some(route_audit::RECONCILIATION_ACCEPT_OPERATION),
        fresh(),
        vec![seq_write(ns(), 1, None)],
    );
    refused_unwritten(&d, &r, &before, "a route's move alone");
    allowed(
        &tick_commit(&d, sequenced(ns(), &[c], 1, None)),
        "the correction, its index row and the move",
    );
}

/// DENY (XO G2): an index row that does not match its correction: another δ, correction ID, bucket or interval; the
/// wrong seq; a replace of an index row; two index rows naming one of two corrections; another namespace's index row.
/// Nothing is written. ALLOW: the matching row. (c4) Level corrections, the kind with an index row.
#[test]
fn s420p5a_storage_refuses_an_index_row_that_does_not_match_its_correction() {
    let d = Deps::new();
    let before = snapshot(&d);
    let c = lc(1);
    let e = entry_of(&c);
    let mut delta = e.clone();
    delta.level_delta += 1;
    let mut id = e.clone();
    id.correction_id = vec![0x77; 16];
    let mut bucket = e.clone();
    bucket.bucket_id = vec![0xB2; 16];
    let mut interval = e.clone();
    interval.interval_start_ms += INTERVAL;
    for (row, what) in [
        (index_row(ns(), 1, delta, "insert", None), "another delta"),
        (
            index_row(ns(), 1, id, "insert", None),
            "another correction id",
        ),
        (index_row(ns(), 1, bucket, "insert", None), "another bucket"),
        (
            index_row(ns(), 1, interval, "insert", None),
            "another interval",
        ),
        (
            index_row(ns(), 2, e.clone(), "insert", None),
            "seq 2 for the first correction",
        ),
        (
            index_row(ns(), 1, e.clone(), "replace", Some(1)),
            "a replace",
        ),
        (
            index_row(other_ns(), 1, e.clone(), "insert", None),
            "another namespace's index row",
        ),
    ] {
        let r = tick_commit(&d, vec![uc_write(&c), row, seq_write(ns(), 1, None)]);
        refused(&d, &r, &before, what);
    }
    let c2 = lc(2);
    let r = tick_commit(
        &d,
        vec![
            uc_write(&c),
            uc_write(&c2),
            index_row(ns(), 1, e.clone(), "insert", None),
            index_row(ns(), 2, e.clone(), "insert", None),
            seq_write(ns(), 2, None),
        ],
    );
    refused(&d, &r, &before, "two index rows naming one correction");
    allowed(
        &tick_commit(
            &d,
            vec![
                uc_write(&c),
                index_row(ns(), 1, e, "insert", None),
                seq_write(ns(), 1, None),
            ],
        ),
        "the matching row",
    );
}

/// DENY (XO G2): a carry whose fold goes backwards (stored 8, written 7) or past the sequence (10, written 11, by
/// compare-and-set and by insert). Nothing is written. ALLOW: the fold forward to the sequence (10), and to 11 in the
/// commit that inserts the eleventh correction.
#[test]
fn s420p5a_storage_refuses_a_carry_fold_that_goes_backwards_or_past_the_sequence() {
    let d = Deps::new();
    seed_seq(&d, 10, 4);
    seed_raw(&d, &carry_key(1), carry_body(8), 2);
    let before = snapshot(&d);
    for (w, what) in [
        (carry_write(1, 7, Some(2)), "backwards, 8 to 7"),
        (carry_write(1, 11, Some(2)), "past the sequence, 10, by CAS"),
        (carry_write(2, 11, None), "past the sequence, 10, by insert"),
    ] {
        let r = tick_commit(&d, vec![w]);
        refused(&d, &r, &before, what);
    }
    allowed(
        &tick_commit(&d, vec![carry_write(1, 10, Some(2))]),
        "forward to the sequence",
    );
    let rev = d.raw(&carry_key(1)).unwrap().1;
    let mut w = sequenced(ns(), &[uc(1)], 11, Some(4));
    w.push(carry_write(1, 11, Some(rev)));
    allowed(&tick_commit(&d, w), "to 11 beside the eleventh correction");
    assert_eq!(d.raw(&carry_key(1)).map(|(b, _)| b), Some(carry_body(11)));
}

/// DENY (XO G1; SEAM-03 INV-MD-02): another namespace's sequence beside the own namespace's correction; a kind-1 row
/// of the sequence prefix in another shape (a byte past the namespace). Nothing is written. ALLOW: the own sequence.
/// (c4) A level correction, so its index row is well-formed and only the sequence row is the defect.
#[test]
fn s420p5a_storage_refuses_another_namespaces_or_a_malformed_sequence_row() {
    let d = Deps::new();
    let before = snapshot(&d);
    let c = lc(1);
    let r = tick_commit(
        &d,
        vec![
            uc_write(&c),
            index_write(ns(), 1, &c.1),
            seq_write(other_ns(), 1, None),
        ],
    );
    refused(&d, &r, &before, "another namespace's sequence");
    let long = [
        correction_sequence_key(ns().tenant.as_bytes(), ns().namespace.as_bytes()),
        vec![0],
    ]
    .concat();
    let mut k = KeyBuf::administrative(AdminScope::System, 0x1F).unwrap();
    k.u8(1).esc(&long);
    let k = k.finish().unwrap();
    let body = encode_billing_system(&BillingSystem {
        kind: BILLING_SYSTEM_KIND_INVOICE_NUMBER,
        key: long,
        last_number: 1,
        tenant_id: ns().tenant.as_bytes().to_vec(),
        correction: None,
    })
    .unwrap();
    let r = tick_commit(
        &d,
        vec![
            uc_write(&c),
            index_write(ns(), 1, &c.1),
            seq_write(ns(), 1, None),
            write(
                0x1F,
                &k,
                &val(&k, BILLING_SYSTEM_SCHEMA_ID, &body),
                "insert",
                None,
            ),
        ],
    );
    refused(&d, &r, &before, "a sequence-prefix row of another shape");
    allowed(
        &tick_commit(&d, sequenced(ns(), &[c], 1, None)),
        "the own sequence",
    );
}

/// (S4.20 P5a c4, review MED-1) DENY: an index row for a counter-only correction (the tick's late evidence), alone and
/// beside a level correction at its own seq; and a level correction's row at the counter-only correction's seq. Nothing
/// is written. ALLOW: the counter-only correction with the move and no index row (the sequence still counts it), and
/// `[counter-only, level]` with the level one's row at seq 2, none at seq 1.
#[test]
fn s420p5a_c4_deny_an_index_row_for_a_counter_only_correction() {
    let d = Deps::new();
    let before = snapshot(&d);
    let (u, l) = (uc(1), lc(2));
    for (w, what) in [
        (
            vec![
                uc_write(&u),
                index_write(ns(), 1, &u.1),
                seq_write(ns(), 1, None),
            ],
            "a counter-only correction's index row",
        ),
        (
            vec![
                uc_write(&u),
                uc_write(&l),
                index_write(ns(), 1, &u.1),
                index_write(ns(), 2, &l.1),
                seq_write(ns(), 2, None),
            ],
            "a counter-only correction's index row beside a level one's",
        ),
        (
            vec![
                uc_write(&u),
                uc_write(&l),
                index_write(ns(), 1, &l.1),
                seq_write(ns(), 2, None),
            ],
            "the level correction's row at the counter-only one's seq",
        ),
    ] {
        let r = tick_commit(&d, w);
        refused(&d, &r, &before, what);
    }
    allowed(
        &tick_commit(&d, vec![uc_write(&u), seq_write(ns(), 1, None)]),
        "a counter-only correction with the move, no index row",
    );
    assert_eq!(
        d.raw(&seq_key(ns())).map(|(b, _)| b),
        Some(seq_body(ns(), 1)),
        "the sequence counts it"
    );
    assert!(d.raw(&index_key(ns(), 1)).is_none(), "no index row");
    let d = Deps::new();
    allowed(
        &tick_commit(&d, sequenced(ns(), &[u, l], 2, None)),
        "[counter-only, level], the level one indexed at 2",
    );
    assert!(d.raw(&index_key(ns(), 1)).is_none(), "none at 1");
    assert!(d.raw(&index_key(ns(), 2)).is_some(), "the level one's at 2");
}

/// (S4.20 P5a c4, review MED-1) DENY: a level correction without its index row, alone and after a counter-only one.
/// Nothing is written. ALLOW: the level correction with its index row and the move.
#[test]
fn s420p5a_c4_deny_a_level_correction_without_its_index_row() {
    let d = Deps::new();
    let before = snapshot(&d);
    let (u, l) = (uc(1), lc(2));
    for (w, what) in [
        (
            vec![uc_write(&l), seq_write(ns(), 1, None)],
            "a level correction with the move, no index row",
        ),
        (
            vec![uc_write(&u), uc_write(&l), seq_write(ns(), 2, None)],
            "a counter-only and a level correction, no index row",
        ),
    ] {
        let r = tick_commit(&d, w);
        refused(&d, &r, &before, what);
    }
    allowed(
        &tick_commit(
            &d,
            vec![
                uc_write(&l),
                index_write(ns(), 1, &l.1),
                seq_write(ns(), 1, None),
            ],
        ),
        "the level correction with its index row",
    );
    assert!(d.raw(&index_key(ns(), 1)).is_some());
}

/// The BillingSystem `0x1F` key suffix (after `system header ‖ 0x1F`) of whole key `k`, hex.
fn system_suffix(k: &[u8]) -> String {
    let hl = KeyBuf::administrative(AdminScope::System, 0x1F)
        .unwrap()
        .as_bytes()
        .len();
    nv_stx_mgmt_api::provider_records::hex(&k[hl..])
}

fn index_read(prefix: &[u8], after: Option<String>) -> serde_json::Value {
    let mut b = serde_json::json!({"family": 0x1F, "namespace_id": nv_stx_mgmt_api::provider_records::hex(ns().namespace.as_bytes()), "prefix": nv_stx_mgmt_api::provider_records::hex(prefix), "limit": 256});
    if let Some(a) = after {
        b["after"] = serde_json::Value::String(a);
    }
    b
}

fn read_index_rows(d: &Deps, req: &DispatchRequest) -> DispatchResponse {
    answer_records_read(d, &cp023(), &RID, req, clock(T0, 0))
}

/// (S4.20 P5a c4, review MED-1) The sparse index's one range. ALLOW: the tick and the route read exactly the own
/// namespace's index prefix (`nv_stx_metadata::authority::correction_index_prefix`, checked against keys built from
/// `nv_stx_billing::records::correction_index_key`, an independent source): the own rows at seqs 3 and 7 in seq order,
/// not another namespace's at 5 nor the sequence counter; and past seq 3's key, only seq 7. DENY (before any read):
/// another namespace's index prefix, a shorter one (the kind byte alone), the sequence counter's kind, and a cursor of
/// another namespace's index row: the tick `MD_SCOPE_VIOLATION`, the route the concealed not-found.
#[test]
fn s420p5a_c4_the_index_is_read_only_as_its_own_namespaces_range() {
    let d = Deps::new();
    let e = entry_of(&lc(1));
    for (scope, seq) in [(ns(), 3), (ns(), 7), (other_ns(), 5)] {
        seed_raw(
            &d,
            &index_key(scope, seq),
            index_body(scope, seq, e.clone()),
            2,
        );
    }
    seed_seq(&d, 9, 4);
    let own = nv_stx_metadata::authority::correction_index_prefix(
        ns().tenant.as_bytes(),
        ns().namespace.as_bytes(),
    );
    let tick = |b: &serde_json::Value| request(OP_RECORDS_READ, ns(), b);
    let home = Some(*ns().tenant.as_bytes());
    for (after, want) in [
        (None, vec![3, 7]),
        (Some(system_suffix(&index_key(ns(), 3))), vec![7]),
    ] {
        let body = index_read(&own, after);
        for req in [tick(&body), as_route(tick(&body), home)] {
            let r = read_index_rows(&d, &req);
            assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
            let a: nv_stx_mgmt_api::provider_records::RecordsReadAnswer =
                serde_json::from_slice(&r.body).unwrap();
            let got: Vec<String> = a.rows.iter().map(|r| r.key.clone()).collect();
            let want: Vec<String> = want
                .iter()
                .map(|s| system_suffix(&index_key(ns(), *s)))
                .collect();
            assert_eq!(got, want);
            assert_eq!(a.next, None);
        }
    }
    let foreign = nv_stx_metadata::authority::correction_index_prefix(
        other_ns().tenant.as_bytes(),
        other_ns().namespace.as_bytes(),
    );
    let mut counter = own.clone();
    counter[0] = 1;
    let before = d.counts();
    for (i, body) in [
        index_read(&foreign, None),
        index_read(&own[..1], None),
        index_read(&counter, None),
        index_read(&own, Some(system_suffix(&index_key(other_ns(), 5)))),
    ]
    .iter()
    .enumerate()
    {
        let r = read_index_rows(&d, &tick(body));
        assert_eq!(detail_code(&r), "MD_SCOPE_VIOLATION", "tick case {i}");
        assert_eq!(
            read_index_rows(&d, &as_route(tick(body), home)),
            concealed(),
            "route case {i}"
        );
    }
    assert_eq!(d.counts(), before, "no grant, no read");
}
