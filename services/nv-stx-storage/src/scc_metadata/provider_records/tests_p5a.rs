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
/// the stored revision (the counter, the correction and its index row at 6 all written).
#[test]
fn s420p5a_storage_refuses_a_sequence_move_that_is_not_the_insert_count() {
    let d = Deps::new();
    let before = snapshot(&d);
    let r = tick_commit(&d, sequenced(ns(), &[uc(1)], 2, None));
    refused(&d, &r, &before, "an insert at 2 for one correction");
    allowed(
        &tick_commit(&d, sequenced(ns(), &[uc(1)], 1, None)),
        "the first insert at 1",
    );
    let d = Deps::new();
    seed_seq(&d, 5, 3);
    let before = snapshot(&d);
    let r = tick_commit(&d, sequenced(ns(), &[uc(1)], 7, Some(3)));
    refused(&d, &r, &before, "5 to 7 for one correction");
    let r = tick_commit(&d, sequenced(ns(), &[uc(1), uc(2)], 6, Some(3)));
    refused(&d, &r, &before, "5 to 6 for two corrections");
    let r = tick_commit(&d, sequenced(ns(), &[uc(1)], 6, Some(2)));
    refused_as(&d, &r, &before, "MD_CONFLICT", "a stale revision");
    allowed(
        &tick_commit(&d, sequenced(ns(), &[uc(1)], 6, Some(3))),
        "5 to 6 at the stored revision",
    );
    assert_eq!(
        d.raw(&seq_key(ns())).map(|(b, _)| b),
        Some(seq_body(ns(), 6))
    );
    assert!(d.raw(&index_key(ns(), 6)).is_some(), "its index row");
    assert!(d.raw(&uc(1).0).is_some(), "its correction");
}

/// DENY (XO G1/G2): corrections without the move, and a move or an index row without corrections: a correction alone,
/// with its index row only, with the move only; the move alone (the tick, and a route inside the accept); an index row
/// alone. Nothing is written. ALLOW: the correction, its index row and the move together.
#[test]
fn s420p5a_storage_refuses_corrections_without_the_move_and_a_move_without_corrections() {
    let d = Deps::new();
    let before = snapshot(&d);
    let c = uc(1);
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
/// Nothing is written. ALLOW: the matching row.
#[test]
fn s420p5a_storage_refuses_an_index_row_that_does_not_match_its_correction() {
    let d = Deps::new();
    let before = snapshot(&d);
    let c = uc(1);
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
    let c2 = uc(2);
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
#[test]
fn s420p5a_storage_refuses_another_namespaces_or_a_malformed_sequence_row() {
    let d = Deps::new();
    let before = snapshot(&d);
    let c = uc(1);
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
