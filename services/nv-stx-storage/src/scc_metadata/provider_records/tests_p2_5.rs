//! S4.20 P2-5 (SEAM-03 owner nv-stx5's Q4 of 19 November 2026), over the same in-memory store with the real `ScopeGate`
//! and the kernel's real mints: the ADMINISTRATIVE UsageCorrection `0x1B` (not the namespace-domain `0x1B` NodeWindow).
//! Security-relevant (which caller writes and reads which tenant's corrections): every refusal is paired with the
//! allowed case it must not break.
//!
//! - Writes: ALLOW an insert whose value names its key. DENY a second insert under the same key (`MD_CONFLICT`, the
//!   stored row unchanged), a replace, a delete and a plain put; a value naming another namespace, interval or
//!   correction ID than its key; a key naming another namespace than the dispatch's.
//! - Reads: ALLOW the tick's and the route's read of exactly `namespace_id ‖ interval_start_ms` (that interval's rows
//!   only). DENY a wider (namespace only) or longer prefix, a point read and an `after`, for both callers; a foreign
//!   namespace's prefix on the route answered exactly as an empty own one, unread; another tenant through the chain
//!   concealed; a stored row whose value names another key never released.

use nv_stx_billing::records::{
    BILLING_SYSTEM_KIND_CORRECTION_INDEX, BILLING_SYSTEM_KIND_INVOICE_NUMBER,
    BILLING_SYSTEM_SCHEMA_ID, BillingSystem, CURSOR_KIND_PRODUCER, CorrectionIndexEntry,
    USAGE_CORRECTION_SCHEMA_ID, UsageCorrection, correction_index_key, correction_sequence_key,
    decode_usage_correction, encode_billing_system, encode_usage_correction,
};
use nv_stx_metadata::records::provider_owned::{ProviderOwnedBody, ProviderOwnedKey};
use nv_stx_mgmt_api::provider_records::{RecordsReadAnswer, hex};
use nv_stx_types::id::TenantId;

use super::*;

type CorrectionRow = ProviderOwnedBody<0x1B, USAGE_CORRECTION_SCHEMA_ID>;

const INTERVAL: u64 = 3_600_000;

fn header_len() -> usize {
    KeyBuf::administrative(AdminScope::Tenant(*ns().tenant.as_bytes()), 0x1B)
        .unwrap()
        .as_bytes()
        .len()
}

/// A UsageCorrection key of `scope` at `interval` with correction ID `[id; 16]`.
pub(super) fn uc_key(scope: NamespaceScope, interval: u64, id: u8) -> Vec<u8> {
    let mut k = KeyBuf::administrative(AdminScope::Tenant(*scope.tenant.as_bytes()), 0x1B).unwrap();
    k.id(scope.namespace.as_bytes()).unwrap().u64(interval);
    k.id(&[id; 16]).unwrap();
    k.finish().unwrap()
}

/// A correction body naming `namespace`, `interval` and `[id; 16]`.
pub(super) fn uc_body(namespace: &NamespaceId, interval: u64, id: u8) -> Vec<u8> {
    encode_usage_correction(&UsageCorrection {
        namespace_id: namespace.as_bytes().to_vec(),
        interval_start_ms: interval,
        correction_id: vec![id; 16],
        meter_ordinal: 0x10,
        bucket_id: vec![0xB1; 16],
        principal_kind: nv_stx_billing::ledger::PRINCIPAL_KIND_PRINCIPAL,
        principal_id: vec![0xAC; 16],
        quantity: "4".into(),
        level_delta: 0,
        source_cursor_kind: CURSOR_KIND_PRODUCER,
        producer_id: vec![0x9D; 16],
        boot_epoch: (1 << 32) | 1,
        seq: 2,
        partition: 0,
        development_interval: false,
        reconciliation_id: Vec::new(),
    })
    .unwrap()
}

fn suffix(key: &[u8]) -> String {
    hex(&key[header_len()..])
}

/// `namespace_id ‖ interval_start_ms` of `scope`.
fn exact(scope: NamespaceScope, interval: u64) -> Vec<u8> {
    let mut p = scope.namespace.as_bytes().to_vec();
    p.extend_from_slice(&interval.to_be_bytes());
    p
}

fn prefix_body(prefix: &[u8], after: Option<String>) -> serde_json::Value {
    let mut b = serde_json::json!({"family": 0x1B, "namespace_id": hex(ns().namespace.as_bytes()), "prefix": hex(prefix), "limit": 256});
    if let Some(a) = after {
        b["after"] = serde_json::Value::String(a);
    }
    b
}

fn keys_body(keys: &[String]) -> serde_json::Value {
    serde_json::json!({"family": 0x1B, "namespace_id": hex(ns().namespace.as_bytes()), "keys": keys, "limit": 256})
}

fn records_read(d: &Deps, req: &DispatchRequest) -> DispatchResponse {
    answer_records_read(d, &cp023(), &RID, req, clock(T0, 0))
}

fn read_answer(r: &DispatchResponse) -> RecordsReadAnswer {
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    serde_json::from_slice(&r.body).unwrap()
}

fn commit(d: &Deps, writes: Vec<serde_json::Value>) -> DispatchResponse {
    call(
        d,
        &cp023(),
        OP_RECORDS_COMMIT,
        ns(),
        &commit_body(writes, None),
    )
}

/// (S4.20 P5a, XO G1) `scope`'s correction sequence key: BillingSystem `0x1F` kind 1 `tenant ‖ "INV-UC" ‖ namespace`,
/// SYSTEM scope.
pub(super) fn seq_key(scope: NamespaceScope) -> Vec<u8> {
    let mut k = KeyBuf::administrative(AdminScope::System, 0x1F).unwrap();
    k.u8(1).esc(&correction_sequence_key(
        scope.tenant.as_bytes(),
        scope.namespace.as_bytes(),
    ));
    k.finish().unwrap()
}

/// (S4.20 P5a, XO G1) `scope`'s sequence counter body at `n`.
pub(super) fn seq_body(scope: NamespaceScope, n: u64) -> Vec<u8> {
    encode_billing_system(&BillingSystem {
        kind: BILLING_SYSTEM_KIND_INVOICE_NUMBER,
        key: correction_sequence_key(scope.tenant.as_bytes(), scope.namespace.as_bytes()),
        last_number: n,
        tenant_id: scope.tenant.as_bytes().to_vec(),
        correction: None,
    })
    .unwrap()
}

/// (S4.20 P5a, XO G1) The move of `scope`'s sequence to `to`: an insert (`rev` none) or a compare-and-set at `rev`.
pub(super) fn seq_write(scope: NamespaceScope, to: u64, rev: Option<u64>) -> serde_json::Value {
    let k = seq_key(scope);
    write(
        0x1F,
        &k,
        &super::p3::val(&k, BILLING_SYSTEM_SCHEMA_ID, &seq_body(scope, to)),
        if rev.is_some() { "replace" } else { "insert" },
        rev,
    )
}

/// (S4.20 P5a, XO G2) `scope`'s correction index key at `seq`: BillingSystem `0x1F` kind 2 `tenant ‖ namespace ‖ seq`.
pub(super) fn index_key(scope: NamespaceScope, seq: u64) -> Vec<u8> {
    let mut k = KeyBuf::administrative(AdminScope::System, 0x1F).unwrap();
    k.u8(2).esc(&correction_index_key(
        scope.tenant.as_bytes(),
        scope.namespace.as_bytes(),
        seq,
    ));
    k.finish().unwrap()
}

/// (S4.20 P5a, XO G2) The index row body of `scope` at `seq` naming `entry`.
pub(super) fn index_body(scope: NamespaceScope, seq: u64, entry: CorrectionIndexEntry) -> Vec<u8> {
    encode_billing_system(&BillingSystem {
        kind: BILLING_SYSTEM_KIND_CORRECTION_INDEX,
        key: correction_index_key(scope.tenant.as_bytes(), scope.namespace.as_bytes(), seq),
        last_number: seq,
        tenant_id: scope.tenant.as_bytes().to_vec(),
        correction: Some(entry),
    })
    .unwrap()
}

/// (S4.20 P5a, XO G2) The insert of `scope`'s index row at `seq` naming the correction encoded in `correction`.
pub(super) fn index_write(scope: NamespaceScope, seq: u64, correction: &[u8]) -> serde_json::Value {
    let entry = CorrectionIndexEntry::of(&decode_usage_correction(correction).unwrap());
    let k = index_key(scope, seq);
    write(
        0x1F,
        &k,
        &super::p3::val(&k, BILLING_SYSTEM_SCHEMA_ID, &index_body(scope, seq, entry)),
        "insert",
        None,
    )
}

/// (S4.20 P5a, XO G1/G2) The writes of `scope`'s correction inserts `(key, body)`, as CP-023's one writer makes them:
/// each insert, the i-th at seq to − n + i, (c4, review MED-1) with its index row there only when it is a level
/// correction (nonzero `level_delta`), and the sequence's move to `to` (an insert at n when `rev` is none, else a CAS
/// at `rev`).
pub(super) fn sequenced(
    scope: NamespaceScope,
    corrections: &[(Vec<u8>, Vec<u8>)],
    to: u64,
    rev: Option<u64>,
) -> Vec<serde_json::Value> {
    let n = u64::try_from(corrections.len()).unwrap();
    let mut w = Vec::new();
    for (i, (k, body)) in corrections.iter().enumerate() {
        let v = value(k, USAGE_CORRECTION_SCHEMA_ID, body);
        w.push(write(0x1B, k, &v, "insert", None));
        if decode_usage_correction(body).unwrap().level_delta != 0 {
            w.push(index_write(
                scope,
                to - n + 1 + u64::try_from(i).unwrap(),
                body,
            ));
        }
    }
    w.push(seq_write(scope, to, rev));
    w
}

/// Seeds `key` with `body` at `revision`, as a committed row.
fn seed(d: &Deps, key: &[u8], body: Vec<u8>, revision: u64) {
    d.put_row(
        &ProviderOwnedKey::<0x1B>::new(key.to_vec()),
        &CorrectionRow::new(body),
        revision,
    );
}

// ---- records.commit --------------------------------------------------------------------------------------------------

/// ALLOW (nv-stx5's Q4 (1), (2)): an insert-if-absent whose value names its whole key is written, (S4.20 P5a) with
/// its index row and the sequence's move (XO G1/G2).
#[test]
fn s420_p2_5_allow_a_correction_insert() {
    let d = Deps::new();
    let k = uc_key(ns(), INTERVAL, 1);
    let body = uc_body(&ns().namespace, INTERVAL, 1);
    let r = commit(&d, sequenced(ns(), &[(k.clone(), body.clone())], 1, None));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(d.raw(&k), Some((body, 1)));
}

/// DENY (nv-stx5's Q4 (1)): INSERT-ONLY. A second insert under the same key is `MD_CONFLICT` and never overwrites; a
/// replace, a delete and a plain put are refused before the store. The stored row is unchanged throughout.
#[test]
fn s420_p2_5_deny_a_second_insert_a_replace_and_a_delete() {
    let d = Deps::new();
    let k = uc_key(ns(), INTERVAL, 1);
    let first = uc_body(&ns().namespace, INTERVAL, 1);
    assert_eq!(
        commit(&d, sequenced(ns(), &[(k.clone(), first.clone())], 1, None)).status,
        200
    );
    // the same key again, with another delta: refused, never overwritten ((S4.20 P5a) with a well-formed sequence move
    // from the stored counter, so the store's insert-if-absent is what refuses it)
    let mut other = nv_stx_billing::records::decode_usage_correction(&first).unwrap();
    other.quantity = "9".into();
    let other = encode_usage_correction(&other).unwrap();
    let v2 = value(&k, USAGE_CORRECTION_SCHEMA_ID, &other);
    let r = commit(
        &d,
        sequenced(ns(), &[(k.clone(), other.clone())], 2, Some(1)),
    );
    assert_eq!(detail_code(&r), "MD_CONFLICT", "a second insert");
    for (kind, rev) in [
        ("replace", Some(1)),
        ("delete", None),
        ("delete", Some(1)),
        ("put", None),
    ] {
        let r = commit(&d, vec![write(0x1B, &k, &v2, kind, rev)]);
        assert_ne!(r.status, 200, "{kind} {rev:?}");
    }
    assert_eq!(d.raw(&k), Some((first, 1)), "unchanged");
    assert_eq!(d.counts().2, 1, "only the first insert committed");
}

/// DENY (nv-stx5's Q4 (2)): ownership and the link in key and value. A value naming another namespace, interval or
/// correction ID than its key is `MD_OWNERSHIP_MISMATCH`; a key naming another namespace than the dispatch's is
/// `MD_SCOPE_VIOLATION`. Nothing is written. ALLOW: the matching value under the same key still writes.
#[test]
fn s420_p2_5_deny_a_correction_off_its_key_or_namespace() {
    let d = Deps::new();
    let k = uc_key(ns(), INTERVAL, 1);
    // (S4.20 P5a) each with its index row and sequence move, so the key/value link is the only defect
    for (why, body) in [
        ("namespace", uc_body(&other_ns().namespace, INTERVAL, 1)),
        ("interval", uc_body(&ns().namespace, INTERVAL * 2, 1)),
        ("correction id", uc_body(&ns().namespace, INTERVAL, 2)),
    ] {
        let r = commit(&d, sequenced(ns(), &[(k.clone(), body)], 1, None));
        assert_eq!(detail_code(&r), "MD_OWNERSHIP_MISMATCH", "another {why}");
    }
    let foreign = uc_key(other_ns(), INTERVAL, 1);
    let r = commit(
        &d,
        sequenced(
            ns(),
            &[(foreign.clone(), uc_body(&other_ns().namespace, INTERVAL, 1))],
            1,
            None,
        ),
    );
    assert_eq!(
        detail_code(&r),
        "MD_SCOPE_VIOLATION",
        "a key off the dispatch"
    );
    assert_eq!(d.counts().2, 0);
    assert_eq!((d.raw(&k), d.raw(&foreign)), (None, None));
    assert_eq!(
        commit(
            &d,
            sequenced(
                ns(),
                &[(k.clone(), uc_body(&ns().namespace, INTERVAL, 1))],
                1,
                None
            )
        )
        .status,
        200
    );
}

// ---- records.read ----------------------------------------------------------------------------------------------------

/// Three corrections: two of `ns()`'s interval `INTERVAL`, one of its next interval.
fn seeded() -> (Deps, [Vec<u8>; 3]) {
    let d = Deps::new();
    let keys = [
        uc_key(ns(), INTERVAL, 1),
        uc_key(ns(), INTERVAL, 2),
        uc_key(ns(), INTERVAL * 2, 3),
    ];
    for (k, (iv, id)) in keys
        .iter()
        .zip([(INTERVAL, 1), (INTERVAL, 2), (INTERVAL * 2, 3)])
    {
        seed(&d, k, uc_body(&ns().namespace, iv, id), 5);
    }
    (d, keys)
}

/// ALLOW (nv-stx5's Q4 (4)): the tick and the route (its own tenant's caller, and a system-homed one) read exactly
/// `namespace_id ‖ interval_start_ms`: that interval's corrections, none of the next interval's.
#[test]
fn s420_p2_5_allow_the_exact_correction_prefix_for_tick_and_route() {
    let (d, keys) = seeded();
    let body = prefix_body(&exact(ns(), INTERVAL), None);
    let tick = request(OP_RECORDS_READ, ns(), &body);
    let mut reqs = vec![tick.clone()];
    for home in [Some(*ns().tenant.as_bytes()), None] {
        reqs.push(as_route(tick.clone(), home));
    }
    for req in &reqs {
        let a = read_answer(&records_read(&d, req));
        let got: Vec<&str> = a.rows.iter().map(|r| r.key.as_str()).collect();
        assert_eq!(got, [suffix(&keys[0]).as_str(), suffix(&keys[1]).as_str()]);
        assert!(a.rows.iter().all(|r| r.revision == 5 && !r.absent));
        assert_eq!(a.next, None);
    }
}

/// DENY (nv-stx5's Q4 (4)): for the tick and the route, a prefix of the namespace alone (wider), one byte short of the
/// interval, one byte past it, a point read, and the exact prefix with an `after` are refused before any read: the
/// tick `MD_SCOPE_VIOLATION`, the route the concealed not-found.
#[test]
fn s420_p2_5_deny_a_wider_longer_point_or_cursor_correction_read() {
    let (d, keys) = seeded();
    let e = exact(ns(), INTERVAL);
    let mut longer = e.clone();
    longer.push(0);
    let cases = [
        prefix_body(&e[..16], None),
        prefix_body(&e[..23], None),
        prefix_body(&longer, None),
        keys_body(&[suffix(&keys[0])]),
        prefix_body(&e, Some(suffix(&keys[0]))),
    ];
    let before = d.counts();
    for (i, body) in cases.iter().enumerate() {
        let tick = request(OP_RECORDS_READ, ns(), body);
        let r = records_read(&d, &tick);
        assert_eq!(detail_code(&r), "MD_SCOPE_VIOLATION", "tick case {i}");
        let route = as_route(tick, Some(*ns().tenant.as_bytes()));
        assert_eq!(records_read(&d, &route), concealed(), "route case {i}");
    }
    assert_eq!(d.counts(), before, "no grant, no read");
}

/// DENY (nv-stx5's Q4 (4)): foreign = absent. On the route, a prefix naming another namespace (a stored correction
/// there) answers exactly as an own interval with no correction, and the foreign row is never read; another tenant
/// through the chain, or a caller homed elsewhere, gets the concealed not-found. The tick naming another namespace is
/// refused. A stored row whose value names another key is never released.
#[test]
fn s420_p2_5_deny_a_foreign_correction_as_absent() {
    let (d, _) = seeded();
    let home = Some(*ns().tenant.as_bytes());
    let foreign = uc_key(other_ns(), INTERVAL, 7);
    d.store.rows.lock().unwrap().insert(
        foreign.clone(),
        (uc_body(&other_ns().namespace, INTERVAL, 7), 4),
    );
    let route = |prefix: &[u8], scope: NamespaceScope, home: Option<[u8; 16]>| {
        let mut body = prefix_body(prefix, None);
        body["namespace_id"] = serde_json::Value::String(hex(scope.namespace.as_bytes()));
        records_read(&d, &as_route(request(OP_RECORDS_READ, scope, &body), home))
    };
    let foreign_answer = route(&exact(other_ns(), INTERVAL), ns(), home);
    let empty_own = route(&exact(ns(), INTERVAL * 9), ns(), home);
    assert_eq!(foreign_answer.status, 200);
    assert_eq!(
        foreign_answer, empty_own,
        "a foreign prefix answers as an empty own one"
    );
    assert!(read_answer(&foreign_answer).rows.is_empty());
    // another tenant: through the chain, or a caller homed elsewhere
    let other_tenant = NamespaceScope {
        tenant: TenantId::from_bytes([0x99; 16]).unwrap(),
        namespace: ns().namespace,
    };
    assert_eq!(
        route(&exact(other_tenant, INTERVAL), other_tenant, None),
        concealed(),
        "a namespace not of the chain's tenant"
    );
    assert_eq!(
        route(&exact(ns(), INTERVAL), ns(), Some([0x99; 16])),
        concealed(),
        "a caller of another tenant"
    );
    // the tick never names another namespace
    let tick = request(
        OP_RECORDS_READ,
        ns(),
        &prefix_body(&exact(other_ns(), INTERVAL), None),
    );
    assert_eq!(detail_code(&records_read(&d, &tick)), "MD_SCOPE_VIOLATION");
    assert_eq!(d.raw(&foreign).unwrap().1, 4, "unread and unchanged");
    // a stored row of the own interval whose value names another correction ID fails the read
    let bad = uc_key(ns(), INTERVAL * 3, 8);
    seed(&d, &bad, uc_body(&ns().namespace, INTERVAL * 3, 9), 1);
    let r = records_read(
        &d,
        &request(
            OP_RECORDS_READ,
            ns(),
            &prefix_body(&exact(ns(), INTERVAL * 3), None),
        ),
    );
    assert_eq!(detail_code(&r), "MD_OWNERSHIP_MISMATCH");
}
