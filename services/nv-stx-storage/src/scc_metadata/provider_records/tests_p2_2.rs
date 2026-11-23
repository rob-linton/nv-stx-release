//! S4.20 P2-2 (SEAM-03 owner nv-stx5's Q1-Q3, SEAM-06 owner nv-stx8's Q5, SEAM-16 owner nv-stx6's Q7 of 19 November
//! 2026), over the same in-memory store with the real `ScopeGate` and the kernel's real mints. Security-relevant (which
//! caller reads and writes which closure rows of which namespace, and what time a read carries): every refusal is
//! paired with the allowed case it must not break.
//!
//! - `read_time`: present for Qualified time, decoding through `ReadTime::from_wire` to storage's own sample; absent
//!   for unqualified or unavailable time and for the test clock without the development flag; sampled before the read's
//!   transaction (snapshot) begins; a tampered quality code refused at decode.
//! - Writes: ALLOW a 0x17 insert and its compare-and-set replace, a 0x18 insert of an anonymous, bucketless series.
//!   DENY a 0x17 write whose key names another namespace than the dispatch's, a 0x17 or 0x18 value naming another
//!   namespace than its key, a delete and a plain put of either.
//! - Reads: DENY a tick 0x16 prefix other than exactly `interval ‖ meter ‖ namespace`, and any 0x16 `after`; ALLOW the
//!   exact prefix; ALLOW tick reads of 0x17, 0x18 and 0x1A in any shape; DENY a row whose value names another
//!   namespace; ALLOW a route read of its own tenant's 0x17 by key; DENY a foreign 0x17 on the route (concealed,
//!   identical to absent), a route 0x17 prefix and a route 0x18 read.

use nv_stx_billing::records::{
    INTERVAL_STATUS_SCHEMA_ID, INTERVAL_USAGE_SCHEMA_ID, IntervalStatus, LEVEL_CARRY_SCHEMA_ID,
    LevelCarry, encode_interval_status, encode_level_carry,
};
use nv_stx_locks::time::{
    QualifiedNow, ReadTime, ReadTimeRefusal, TimeEvidenceId, TimeQuality, UnixMillis,
};
use nv_stx_metadata::records::provider_owned::{ProviderOwnedBody, ProviderOwnedKey};
use nv_stx_mgmt_api::provider_records::{RecordsReadAnswer, hex, unhex};
use nv_stx_types::generation::TimePolicyGeneration;
use nv_stx_types::id::{NodeId, TenantId};

use super::*;

type UsageRow = ProviderOwnedBody<0x16, INTERVAL_USAGE_SCHEMA_ID>;
type StatusRow = ProviderOwnedBody<0x17, INTERVAL_STATUS_SCHEMA_ID>;

const INTERVAL: u64 = 3_600_000;

fn qn(lower: i64, upper: i64) -> QualifiedNow {
    QualifiedNow::new(
        UnixMillis::from_millis(lower),
        UnixMillis::from_millis(upper),
        TimePolicyGeneration::new(3).unwrap(),
        TimeEvidenceId::new(9).unwrap(),
        NodeId::from_bytes([0x1E; 16]).unwrap(),
    )
    .unwrap()
}

/// `header ‖ family`'s length.
fn header_len(family: u8) -> usize {
    KeyBuf::administrative(AdminScope::Tenant(*ns().tenant.as_bytes()), family)
        .unwrap()
        .as_bytes()
        .len()
}

/// The family-relative suffix of `key`, hex.
fn suffix(family: u8, key: &[u8]) -> String {
    hex(&key[header_len(family)..])
}

/// An IntervalStatus `0x17` key under `tenant`'s header naming namespace `namespace` at `interval`.
fn status_key_in(tenant: &TenantId, namespace: &NamespaceId, interval: u64) -> Vec<u8> {
    let mut k = KeyBuf::administrative(AdminScope::Tenant(*tenant.as_bytes()), 0x17).unwrap();
    k.id(namespace.as_bytes()).unwrap().u64(interval);
    k.finish().unwrap()
}

fn status_key(scope: NamespaceScope, interval: u64) -> Vec<u8> {
    status_key_in(&scope.tenant, &scope.namespace, interval)
}

/// An Open IntervalStatus body naming `namespace`.
fn status_body(namespace: &NamespaceId) -> Vec<u8> {
    encode_interval_status(&IntervalStatus {
        state: nv_stx_billing::records::interval_state::OPEN,
        namespace_id: namespace.as_bytes().to_vec(),
        ..IntervalStatus::default()
    })
    .unwrap()
}

/// A LevelCarry `0x18` key of `scope`: no bucket, the anonymous principal, meter 1.
fn carry_key(scope: NamespaceScope) -> Vec<u8> {
    let mut k = KeyBuf::administrative(AdminScope::Tenant(*scope.tenant.as_bytes()), 0x18).unwrap();
    k.id(scope.namespace.as_bytes())
        .unwrap()
        .id_or_zero(None)
        .unwrap()
        .id_or_zero(None)
        .unwrap()
        .u16(1);
    k.finish().unwrap()
}

fn carry_body(namespace: &NamespaceId) -> Vec<u8> {
    encode_level_carry(&LevelCarry {
        level: 5,
        principal_kind: nv_stx_billing::ledger::PRINCIPAL_KIND_ANONYMOUS,
        through_interval_start_ms: 0,
        namespace_id: namespace.as_bytes().to_vec(),
        corrections_seq: 0,
    })
    .unwrap()
}

/// An IntervalUsage `0x16` key of `scope` at `interval`, meter 1, in `bucket` (none: zero), the anonymous principal.
fn usage_key(scope: NamespaceScope, interval: u64, bucket: Option<&[u8; 16]>) -> Vec<u8> {
    let mut k = KeyBuf::administrative(AdminScope::Tenant(*scope.tenant.as_bytes()), 0x16).unwrap();
    k.u64(interval).u16(1);
    k.id(scope.namespace.as_bytes())
        .unwrap()
        .id_or_zero(bucket)
        .unwrap()
        .u8(2)
        .id_or_zero(None)
        .unwrap();
    k.finish().unwrap()
}

fn usage_body() -> Vec<u8> {
    prost::Message::encode_to_vec(&nv_stx_billing::records::IntervalUsage {
        quantity: "0".into(),
        level_delta: 3,
    })
}

/// `interval_start_ms ‖ meter_ordinal ‖ namespace_id` of `ns()`: the one 0x16 prefix the tick reads.
fn exact_usage_prefix(interval: u64) -> Vec<u8> {
    let mut p = interval.to_be_bytes().to_vec();
    p.extend_from_slice(&1u16.to_be_bytes());
    p.extend_from_slice(ns().namespace.as_bytes());
    p
}

fn records_read(d: &Deps, req: &DispatchRequest) -> DispatchResponse {
    answer_records_read(d, &cp023(), &RID, req, clock(T0, 0))
}

fn read_answer(r: &DispatchResponse) -> RecordsReadAnswer {
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    serde_json::from_slice(&r.body).unwrap()
}

fn keys_body(family: u8, scope: NamespaceScope, keys: &[String]) -> serde_json::Value {
    serde_json::json!({"family": family, "namespace_id": hex(scope.namespace.as_bytes()), "keys": keys, "limit": 256})
}

fn prefix_body(family: u8, prefix: &[u8], after: Option<String>) -> serde_json::Value {
    let mut b = serde_json::json!({"family": family, "namespace_id": hex(ns().namespace.as_bytes()), "prefix": hex(prefix), "limit": 256});
    if let Some(a) = after {
        b["after"] = serde_json::Value::String(a);
    }
    b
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

// ---- read_time ------------------------------------------------------------------------------------------------------

/// ALLOW (nv-stx8's Q5 (a), (e)): Qualified time answers `read_time`, the DM-CBE QualifiedNow of storage's own sample,
/// quality 1 and the development flag, decoding through `ReadTime::from_wire` to that same sample. DENY (INV-LK-51) at
/// decode: the same answer with its quality code tampered to 4, 0 or 2 is refused, never defaulted.
#[test]
fn s420_p2_2_read_time_present_when_qualified_and_decodes_to_the_sample() {
    let mut d = Deps::new();
    let sample = qn(1_800_000_000_000, 1_800_000_000_250);
    d.time = Ok((sample, TimeQuality::Qualified));
    let r = call(&d, &cp023(), OP_CONSUMER_READ, ns(), &read_body(&[], 100));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let a: ConsumerReadAnswer = serde_json::from_slice(&r.body).unwrap();
    let rt = a.read_time.expect("qualified time is carried");
    assert_eq!((rt.quality, rt.development), (1, false));
    let bytes = unhex(&rt.qualified_now).unwrap();
    assert_eq!(bytes.len(), 48);
    let decoded = ReadTime::from_wire(&bytes, rt.quality, rt.development).unwrap();
    assert_eq!(*decoded.now(), sample);
    assert_eq!(decoded.quality(), TimeQuality::Qualified);
    for bad in [4u8, 0, 2] {
        assert!(
            ReadTime::from_wire(&bytes, bad, rt.development).is_err(),
            "quality {bad}"
        );
    }
    assert_eq!(
        ReadTime::from_wire(&bytes, 4, false),
        Err(ReadTimeRefusal::UnknownQuality)
    );
    // the events are the read's as before: the time is beside them, nothing else changed
    assert_eq!(a.partitions[0].events.len(), 2);
    // on a development node the flag is carried with qualified time; the test clock is carried only there
    d.development = true;
    let r = call(&d, &cp023(), OP_CONSUMER_READ, ns(), &read_body(&[], 100));
    let a: ConsumerReadAnswer = serde_json::from_slice(&r.body).unwrap();
    assert!(a.read_time.unwrap().development);
    d.time = Ok((sample, TimeQuality::TestClock));
    let r = call(&d, &cp023(), OP_CONSUMER_READ, ns(), &read_body(&[], 100));
    let a: ConsumerReadAnswer = serde_json::from_slice(&r.body).unwrap();
    let rt = a.read_time.unwrap();
    assert_eq!((rt.quality, rt.development), (3, true));
}

/// DENY (nv-stx6's Q7 (2)): no qualified time (the evaluator's unqualified or blocked states) answers no `read_time`
/// at all, never the wall clock; nor does the test clock without the development flag. The read itself is unchanged.
#[test]
fn s420_p2_2_read_time_absent_when_unqualified_or_unavailable() {
    let mut d = Deps::new();
    for state in [
        nv_stx_locks::time::TimeState::Unqualified,
        nv_stx_locks::time::TimeState::Qualifying,
        nv_stx_locks::time::TimeState::Degraded,
        nv_stx_locks::time::TimeState::Blocked(nv_stx_locks::time::BlockReason::Rollback),
    ] {
        d.time = Err(nv_stx_locks::time::TimeUnavailable { state });
        let r = call(&d, &cp023(), OP_CONSUMER_READ, ns(), &read_body(&[], 100));
        assert_eq!(r.status, 200);
        assert!(
            !String::from_utf8_lossy(&r.body).contains("read_time"),
            "{state:?}"
        );
        let a: ConsumerReadAnswer = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(a.read_time, None);
        assert_eq!(a.partitions[0].events.len(), 2);
    }
    d.time = Ok((qn(10, 20), TimeQuality::TestClock));
    d.development = false;
    let r = call(&d, &cp023(), OP_CONSUMER_READ, ns(), &read_body(&[], 100));
    let a: ConsumerReadAnswer = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(a.read_time, None, "the test clock outside development");
    // the pure rule: Unqualified quality is never carried either
    assert_eq!(
        read_time_of(Ok((qn(10, 20), TimeQuality::Unqualified)), true),
        None
    );
}

/// nv-stx6's Q7 (1): storage samples its time BEFORE the read's transaction (its snapshot) begins: the harness's time
/// handle records the store's `begin` count at the sample, 0, and the read then begins exactly one transaction.
#[test]
fn s420_p2_2_read_time_is_sampled_before_the_snapshot() {
    let mut d = Deps::new();
    d.time = Ok((qn(1_000, 1_100), TimeQuality::Qualified));
    let before = d.counts().1;
    let r = call(&d, &cp023(), OP_CONSUMER_READ, ns(), &read_body(&[], 100));
    assert_eq!(r.status, 200);
    assert_eq!(*d.sampled_at.lock().unwrap(), vec![before]);
    assert_eq!(
        d.counts().1,
        before + 1,
        "one transaction, after the sample"
    );
}

// ---- 0x17 and 0x18 writes -------------------------------------------------------------------------------------------

/// ALLOW (nv-stx5's Q2): a 0x17 insert-if-absent and its compare-and-set replace at the read revision; a 0x18 insert of
/// an anonymous series with no bucket. Each value names its key's namespace.
#[test]
fn s420_p2_2_allow_closure_row_insert_and_replace() {
    let d = Deps::new();
    let k = status_key(ns(), INTERVAL);
    let v = value(&k, INTERVAL_STATUS_SCHEMA_ID, &status_body(&ns().namespace));
    let r = commit(&d, vec![write(0x17, &k, &v, "insert", None)]);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(d.raw(&k), Some((status_body(&ns().namespace), 1)));
    let r = commit(&d, vec![write(0x17, &k, &v, "replace", Some(1))]);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(d.raw(&k).unwrap().1, 2);
    let c = carry_key(ns());
    let cv = value(&c, LEVEL_CARRY_SCHEMA_ID, &carry_body(&ns().namespace));
    let r = commit(&d, vec![write(0x18, &c, &cv, "insert", None)]);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(d.raw(&c), Some((carry_body(&ns().namespace), 1)));
}

/// DENY (nv-stx5's Q2): a 0x17 write whose key names another namespace than the dispatch's (the caller's authority);
/// a 0x17 or 0x18 value naming another namespace than its key; a delete and a plain put of either. Nothing is written.
#[test]
fn s420_p2_2_deny_closure_rows_off_their_namespace_or_deleted() {
    let d = Deps::new();
    let other = other_ns().namespace;
    let foreign_key = status_key(other_ns(), INTERVAL);
    let fv = value(
        &foreign_key,
        INTERVAL_STATUS_SCHEMA_ID,
        &status_body(&other),
    );
    let r = commit(&d, vec![write(0x17, &foreign_key, &fv, "insert", None)]);
    assert_eq!(
        detail_code(&r),
        "MD_SCOPE_VIOLATION",
        "a key off the authority's namespace"
    );
    let k = status_key(ns(), INTERVAL);
    let wrong = value(&k, INTERVAL_STATUS_SCHEMA_ID, &status_body(&other));
    let r = commit(&d, vec![write(0x17, &k, &wrong, "insert", None)]);
    assert_eq!(
        detail_code(&r),
        "MD_OWNERSHIP_MISMATCH",
        "a 0x17 value naming another namespace"
    );
    let c = carry_key(ns());
    let wrong = value(&c, LEVEL_CARRY_SCHEMA_ID, &carry_body(&other));
    let r = commit(&d, vec![write(0x18, &c, &wrong, "insert", None)]);
    assert_eq!(
        detail_code(&r),
        "MD_OWNERSHIP_MISMATCH",
        "a 0x18 value naming another namespace"
    );
    assert_eq!(d.counts().2, 0, "nothing committed");
    assert_eq!(
        (d.raw(&foreign_key), d.raw(&k), d.raw(&c)),
        (None, None, None)
    );
    // seed both rows, then neither a delete nor a plain put touches them
    let v = value(&k, INTERVAL_STATUS_SCHEMA_ID, &status_body(&ns().namespace));
    let cv = value(&c, LEVEL_CARRY_SCHEMA_ID, &carry_body(&ns().namespace));
    let r = commit(
        &d,
        vec![
            write(0x17, &k, &v, "insert", None),
            write(0x18, &c, &cv, "insert", None),
        ],
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    for (family, key, val) in [(0x17u8, &k, &v), (0x18, &c, &cv)] {
        for kind in ["delete", "put"] {
            let r = commit(&d, vec![write(family, key, val, kind, None)]);
            assert_ne!(r.status, 200, "{family:#04x} {kind}");
            let r = commit(&d, vec![write(family, key, val, kind, Some(1))]);
            assert_ne!(r.status, 200, "{family:#04x} {kind} at a revision");
        }
        assert_eq!(d.raw(key).unwrap().1, 1, "{family:#04x} unchanged");
    }
    assert_eq!(d.counts().2, 1, "only the seeding commit");
}

// ---- records.read: the TICK -----------------------------------------------------------------------------------------

/// DENY (nv-stx5's Q3): the tick's 0x16 prefix must be exactly `interval ‖ meter ‖ namespace`: the interval alone, the
/// interval and meter, one byte past the namespace, and the exact prefix with an `after` are all refused
/// `MD_SCOPE_VIOLATION` before any read. Point reads by key stay allowed.
#[test]
fn s420_p2_2_deny_a_wider_or_longer_tick_interval_usage_prefix() {
    let d = Deps::new();
    let exact = exact_usage_prefix(INTERVAL);
    let mut longer = exact.clone();
    longer.push(0);
    let key = usage_key(ns(), INTERVAL, None);
    let cases = [
        prefix_body(0x16, &exact[..8], None),
        prefix_body(0x16, &exact[..10], None),
        prefix_body(0x16, &exact[..25], None),
        prefix_body(0x16, &longer, None),
        prefix_body(0x16, &exact, Some(suffix(0x16, &key))),
    ];
    for (i, body) in cases.iter().enumerate() {
        let r = records_read(&d, &request(OP_RECORDS_READ, ns(), body));
        assert_eq!(detail_code(&r), "MD_SCOPE_VIOLATION", "case {i}");
    }
    assert_eq!(d.counts(), (0, 0, 0), "no grant, no read");
    let r = records_read(
        &d,
        &request(
            OP_RECORDS_READ,
            ns(),
            &keys_body(0x16, ns(), &[suffix(0x16, &key)]),
        ),
    );
    assert_eq!(read_answer(&r).rows.len(), 1, "a point read: an absent row");
}

/// ALLOW (nv-stx5's Q3): the tick's exact 0x16 prefix answers every level series of that interval, meter and
/// namespace (two buckets), none of another interval.
#[test]
fn s420_p2_2_allow_the_exact_tick_interval_usage_prefix() {
    let d = Deps::new();
    let keys = [
        usage_key(ns(), INTERVAL, None),
        usage_key(ns(), INTERVAL, Some(&[0x0B; 16])),
        usage_key(ns(), INTERVAL * 2, None),
    ];
    for k in &keys {
        d.put_row(
            &ProviderOwnedKey::<0x16>::new(k.clone()),
            &UsageRow::new(usage_body()),
            4,
        );
    }
    let r = records_read(
        &d,
        &request(
            OP_RECORDS_READ,
            ns(),
            &prefix_body(0x16, &exact_usage_prefix(INTERVAL), None),
        ),
    );
    let a = read_answer(&r);
    let got: Vec<&str> = a.rows.iter().map(|r| r.key.as_str()).collect();
    assert_eq!(
        got,
        [
            suffix(0x16, &keys[0]).as_str(),
            suffix(0x16, &keys[1]).as_str()
        ]
    );
    assert_eq!(a.next, None);
}

/// ALLOW (nv-stx5's Q3): the tick reads 0x17 by key (present, and absent as an explicit absent row) and by its
/// namespace's range, 0x18 and 0x1A by their namespace's range. DENY (nv-stx5's Q2) on read: a stored 0x17 row whose
/// value names another namespace fails the read `MD_OWNERSHIP_MISMATCH`.
#[test]
fn s420_p2_2_allow_tick_reads_of_closure_rows_and_gaps() {
    let d = Deps::new();
    let s = status_key(ns(), INTERVAL);
    d.put_row(
        &ProviderOwnedKey::<0x17>::new(s.clone()),
        &StatusRow::new(status_body(&ns().namespace)),
        6,
    );
    let c = carry_key(ns());
    d.put_row(
        &ProviderOwnedKey::<0x18>::new(c.clone()),
        &ProviderOwnedBody::<0x18, LEVEL_CARRY_SCHEMA_ID>::new(carry_body(&ns().namespace)),
        2,
    );
    let g = gap_key(7);
    d.put_row(
        &ProviderOwnedKey::<0x1A>::new(g.clone()),
        &ProviderOwnedBody::<0x1A, { nv_stx_billing::records::GAP_RECORD_SCHEMA_ID }>::new(
            gap_body(),
        ),
        3,
    );
    let absent = status_key(ns(), INTERVAL * 2);
    let a = read_answer(&records_read(
        &d,
        &request(
            OP_RECORDS_READ,
            ns(),
            &keys_body(0x17, ns(), &[suffix(0x17, &s), suffix(0x17, &absent)]),
        ),
    ));
    assert_eq!(
        a.rows
            .iter()
            .map(|r| (r.revision, r.absent))
            .collect::<Vec<_>>(),
        [(6, false), (0, true)]
    );
    assert_eq!(a.rows[0].value, hex(&status_body(&ns().namespace)));
    for (family, key, revision) in [(0x17u8, &s, 6u64), (0x18, &c, 2), (0x1A, &g, 3)] {
        let a = read_answer(&records_read(
            &d,
            &request(
                OP_RECORDS_READ,
                ns(),
                &prefix_body(family, ns().namespace.as_bytes(), None),
            ),
        ));
        assert_eq!(a.rows.len(), 1, "{family:#04x}");
        assert_eq!(
            (a.rows[0].key.as_str(), a.rows[0].revision),
            (suffix(family, key).as_str(), revision)
        );
    }
    // a row whose value names another namespace than its key is never released
    let bad = status_key(ns(), INTERVAL * 3);
    d.put_row(
        &ProviderOwnedKey::<0x17>::new(bad.clone()),
        &StatusRow::new(status_body(&other_ns().namespace)),
        1,
    );
    let r = records_read(
        &d,
        &request(
            OP_RECORDS_READ,
            ns(),
            &keys_body(0x17, ns(), &[suffix(0x17, &bad)]),
        ),
    );
    assert_eq!(detail_code(&r), "MD_OWNERSHIP_MISMATCH");
}

// ---- records.read: the ROUTE ----------------------------------------------------------------------------------------

/// ALLOW (nv-stx5's Q3): the route owner reads its own tenant's 0x17 rows by key (its home tenant, and a system-homed
/// caller); an absent key is skipped, as on every route read.
#[test]
fn s420_p2_2_allow_the_route_owners_interval_status_by_key() {
    let d = Deps::new();
    let s = status_key(ns(), INTERVAL);
    d.put_row(
        &ProviderOwnedKey::<0x17>::new(s.clone()),
        &StatusRow::new(status_body(&ns().namespace)),
        6,
    );
    let absent = status_key(ns(), INTERVAL * 2);
    for home in [Some(*ns().tenant.as_bytes()), None] {
        let req = as_route(
            request(
                OP_RECORDS_READ,
                ns(),
                &keys_body(0x17, ns(), &[suffix(0x17, &s), suffix(0x17, &absent)]),
            ),
            home,
        );
        let a = read_answer(&records_read(&d, &req));
        assert_eq!(a.rows.len(), 1, "{home:?}");
        assert_eq!(
            (a.rows[0].revision, a.rows[0].absent),
            (6, false),
            "{home:?}"
        );
    }
}

/// DENY (nv-stx5's Q3): a foreign 0x17 row on the route answers exactly as an absent one.
/// - A key of another namespace inside the caller's own call (a stored row there): the same bytes as the answer for an
///   absent own key, and never read.
/// - Another tenant's namespace through the chain, by a caller homed elsewhere or through a chain whose namespace is
///   not its tenant's: the concealed not-found an unknown namespace answers, byte for byte.
/// - A route prefix read of 0x17 (keys only): concealed. (S4.20 P4b2) A route read of another namespace's 0x18 carry
///   (0x18 is now in its row): concealed; the own namespace's key reads.
#[test]
fn s420_p2_2_deny_a_foreign_interval_status_on_the_route_as_absent() {
    let d = Deps::new();
    let home = Some(*ns().tenant.as_bytes());
    // a stored row of another namespace, at the key the crafted suffix names
    let foreign = status_key(other_ns(), INTERVAL);
    d.store
        .rows
        .lock()
        .unwrap()
        .insert(foreign.clone(), (status_body(&other_ns().namespace), 4));
    let absent = status_key(ns(), INTERVAL);
    let route = |keys: &[String], scope: NamespaceScope, home: Option<[u8; 16]>| {
        records_read(
            &d,
            &as_route(
                request(OP_RECORDS_READ, scope, &keys_body(0x17, scope, keys)),
                home,
            ),
        )
    };
    let foreign_answer = route(&[suffix(0x17, &foreign)], ns(), home);
    let absent_answer = route(&[suffix(0x17, &absent)], ns(), home);
    assert_eq!(foreign_answer.status, 200);
    assert_eq!(
        foreign_answer, absent_answer,
        "a foreign key answers exactly as an absent one"
    );
    assert!(read_answer(&foreign_answer).rows.is_empty());
    // another tenant: homed elsewhere, or a chain naming another tenant's namespace; an unknown namespace for reference
    let unknown = route(
        &[suffix(0x17, &status_key(unknown_ns(), INTERVAL))],
        unknown_ns(),
        home,
    );
    assert_eq!(unknown, concealed());
    let other_home = route(&[suffix(0x17, &absent)], ns(), Some([0x99; 16]));
    assert_eq!(other_home, unknown, "a caller of another tenant");
    let other_tenant = NamespaceScope {
        tenant: TenantId::from_bytes([0x99; 16]).unwrap(),
        namespace: ns().namespace,
    };
    let foreign_tenant_key = status_key(other_tenant, INTERVAL);
    let r = route(&[suffix(0x17, &foreign_tenant_key)], other_tenant, None);
    assert_eq!(r, unknown, "a namespace not of the chain's tenant");
    // keys only on the route, and no 0x18 at all
    let prefix = as_route(
        request(
            OP_RECORDS_READ,
            ns(),
            &prefix_body(0x17, ns().namespace.as_bytes(), None),
        ),
        home,
    );
    assert_eq!(
        records_read(&d, &prefix),
        concealed(),
        "a route 0x17 prefix"
    );
    // (S4.20 P4b2) the route now reads 0x18 (a reconciliation create's closing ledger levels), so the deny is a foreign
    // carry: another namespace's stored LevelCarry inside the own call is the concealed not-found, never read; the own
    // namespace's key reads (an absent row: no rows)
    let foreign_carry = carry_key(other_ns());
    d.store.rows.lock().unwrap().insert(
        foreign_carry.clone(),
        (carry_body(&other_ns().namespace), 3),
    );
    let carry = |key: &[u8]| {
        records_read(
            &d,
            &as_route(
                request(
                    OP_RECORDS_READ,
                    ns(),
                    &keys_body(0x18, ns(), &[suffix(0x18, key)]),
                ),
                home,
            ),
        )
    };
    let foreign_read = carry(&foreign_carry);
    assert_eq!(foreign_read, concealed(), "a foreign route 0x18 read");
    let own_read = carry(&carry_key(ns()));
    assert_eq!(own_read.status, 200, "an own route 0x18 read");
    assert!(read_answer(&own_read).rows.is_empty());
    // the foreign rows are still there, unread and unchanged
    assert_eq!(d.raw(&foreign).unwrap().1, 4);
    assert_eq!(d.raw(&foreign_carry).unwrap().1, 3);
}
