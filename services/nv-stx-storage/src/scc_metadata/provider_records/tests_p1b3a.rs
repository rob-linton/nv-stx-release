//! S4.20 P1b-3a (SEAM-03 owner nv-stx5's C1-C6 of 19 November 2026): `records.read` under purpose 50, over the same
//! in-memory store with the real `ScopeGate` and the kernel's real mint. Security-relevant (which caller reads which
//! provider-owned rows of which namespace): every refusal is paired with the allowed case it must not break.
//!
//! - DENY: another provider; a family outside the (provider, caller) row (the tick reading 0x15, a route reading
//!   0x14); (P1b-3b2, the C1 amendment) a tick prefix read of 0x16; a prefix off its namespace lead; a crafted key suffix or `after` stepping into another namespace; a suffix
//!   that does not decode; a route read of another tenant's namespace (concealed); a tick read outside the served set
//!   (concealed); an undecodable row (`MD_VALUE_MALFORMED`); a request with neither caller; (the lead's addendum) the
//!   tick's operations under a route caller (concealed). A write under purpose 50 is the gate's test
//!   (`scope_gate::provider_owned_read::p1b3a_every_write_is_refused`).
//! - ALLOW: the tick's 0x14 cursor read with its revision; the route owner's 0x16 IntervalUsage read; paging, limit 1
//!   over three rows: three pages, then no `next`; (P1b-3b2) the tick's 0x16 point read of a present key with its
//!   revision and an absent key as an explicit absent row.

use nv_stx_billing::records::{INTAKE_CURSOR_SCHEMA_ID, INTERVAL_USAGE_SCHEMA_ID};
use nv_stx_metadata::records::provider_owned::{ProviderOwnedBody, ProviderOwnedKey};
use nv_stx_mgmt_api::provider_records::{RecordsReadAnswer, hex};
use nv_stx_types::id::TenantId;

use super::*;

type CursorRow = ProviderOwnedBody<0x14, INTAKE_CURSOR_SCHEMA_ID>;
type UsageRow = ProviderOwnedBody<0x16, INTERVAL_USAGE_SCHEMA_ID>;

/// `header ‖ family`'s length under `ns()`'s tenant.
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

/// An IntervalUsage `0x16` key of `scope` (interval 7, meter 1, no bucket, the anonymous principal).
fn usage_key(scope: NamespaceScope) -> Vec<u8> {
    let mut k = KeyBuf::administrative(AdminScope::Tenant(*scope.tenant.as_bytes()), 0x16).unwrap();
    k.u64(7).u16(1);
    k.id(scope.namespace.as_bytes())
        .unwrap()
        .id_or_zero(None)
        .unwrap()
        .u8(0)
        .id_or_zero(None)
        .unwrap();
    k.finish().unwrap()
}

fn usage_body() -> Vec<u8> {
    prost::Message::encode_to_vec(&nv_stx_billing::records::IntervalUsage {
        quantity: "5".into(),
        level_delta: 0,
    })
}

fn seed_cursor(d: &Deps, name: &[u8], body: Vec<u8>, revision: u64) -> Vec<u8> {
    let key = cursor_key(ns(), name);
    d.put_row(
        &ProviderOwnedKey::<0x14>::new(key.clone()),
        &CursorRow::new(body),
        revision,
    );
    key
}

fn read_req(body: &serde_json::Value, scope: NamespaceScope) -> DispatchRequest {
    request(OP_RECORDS_READ, scope, body)
}

fn read(d: &Deps, origin: &Origin, req: &DispatchRequest) -> DispatchResponse {
    answer_records_read(d, origin, &RID, req, clock(T0, 0))
}

fn answer(r: &DispatchResponse) -> RecordsReadAnswer {
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    serde_json::from_slice(&r.body).unwrap()
}

fn keys_body(family: u8, scope: NamespaceScope, keys: &[String]) -> serde_json::Value {
    serde_json::json!({"family": family, "namespace_id": hex(scope.namespace.as_bytes()), "keys": keys, "limit": 256})
}

fn prefix_body(prefix: &[u8], after: Option<&str>, limit: u32) -> serde_json::Value {
    let mut b = serde_json::json!({"family": 0x14, "namespace_id": hex(ns().namespace.as_bytes()), "prefix": hex(prefix), "limit": limit});
    if let Some(a) = after {
        b["after"] = serde_json::Value::String(a.to_owned());
    }
    b
}

/// ALLOW (C1, C4): the tick's IntakeCursor read by key and by its namespace's range, each row with its revision and
/// its typed-decoded body.
#[test]
fn p1b3a_the_tick_reads_its_cursor_with_its_revision() {
    let d = Deps::new();
    let key = seed_cursor(&d, b"p3", cursor_body(4), 11);
    let r = read(
        &d,
        &cp023(),
        &read_req(&keys_body(0x14, ns(), &[suffix(0x14, &key)]), ns()),
    );
    let a = answer(&r);
    assert_eq!(a.rows.len(), 1);
    assert_eq!(
        (&a.rows[0].key, &a.rows[0].value, a.rows[0].revision),
        (&suffix(0x14, &key), &hex(&cursor_body(4)), 11)
    );
    assert_eq!(a.next, None);
    let r = read(
        &d,
        &cp023(),
        &read_req(&prefix_body(ns().namespace.as_bytes(), None, 256), ns()),
    );
    assert_eq!(answer(&r).rows[0].revision, 11);
}

/// ALLOW (C1, C5): the route owner reads its namespace's IntervalUsage; a system-homed caller too.
#[test]
fn p1b3a_the_route_owner_reads_interval_usage() {
    let d = Deps::new();
    let key = usage_key(ns());
    d.put_row(
        &ProviderOwnedKey::<0x16>::new(key.clone()),
        &UsageRow::new(usage_body()),
        5,
    );
    for home in [Some(*ns().tenant.as_bytes()), None] {
        let req = as_route(
            read_req(&keys_body(0x16, ns(), &[suffix(0x16, &key)]), ns()),
            home,
        );
        let a = answer(&read(&d, &cp023(), &req));
        assert_eq!(a.rows.len(), 1, "{home:?}");
        assert_eq!(
            (a.rows[0].revision, &a.rows[0].value),
            (5, &hex(&usage_body()))
        );
    }
}

/// C3 paging: limit 1 over three rows gives three pages, each resumed after the previous `next`, then no `next`.
#[test]
fn p1b3a_limit_one_over_three_rows_pages_three_times() {
    let d = Deps::new();
    let keys: Vec<_> = [b"a", b"b", b"c"]
        .iter()
        .map(|n| seed_cursor(&d, *n, cursor_body(1), 2))
        .collect();
    let mut after: Option<String> = None;
    for (i, key) in keys.iter().enumerate() {
        let r = read(
            &d,
            &cp023(),
            &read_req(
                &prefix_body(ns().namespace.as_bytes(), after.as_deref(), 1),
                ns(),
            ),
        );
        let a = answer(&r);
        assert_eq!(a.rows.len(), 1, "page {i}");
        assert_eq!(a.rows[0].key, suffix(0x14, key), "page {i}");
        if i < 2 {
            assert_eq!(
                a.next.as_deref(),
                Some(suffix(0x14, key).as_str()),
                "page {i}"
            );
        } else {
            assert_eq!(a.next, None, "the last page");
        }
        after = a.next;
    }
}

/// DENY (C1): another provider (the allowlist, and the handler reached anyway), and a family outside the (provider,
/// caller) row: the tick reading 0x15 (since the C1 amendment the tick reads 0x16 by key: the P1b-3b2 tests below; since
/// S4.20 P2-2 it reads 0x1A too, nv-stx5's Q3), a route reading 0x14 (concealed). None reaches the store.
#[test]
fn p1b3a_another_provider_or_family_is_refused_before_any_read() {
    let d = Deps::new();
    let key = seed_cursor(&d, b"p3", cursor_body(4), 11);
    let other = provider(HOST_METHOD_METADATA_DISPATCH, "cp-005");
    assert!(allowed(&cp023(), OP_RECORDS_READ));
    assert!(!allowed(&other, OP_RECORDS_READ));
    assert!(!allowed(&Origin::Host, OP_RECORDS_READ));
    let body = keys_body(0x14, ns(), &[suffix(0x14, &key)]);
    let r = read(&d, &other, &read_req(&body, ns()));
    assert_eq!(detail_code(&r), "MD_SCOPE_VIOLATION");
    let batches = serde_json::json!({"family": 0x15, "namespace_id": hex(ns().namespace.as_bytes()), "prefix": hex(ns().namespace.as_bytes()), "limit": 1});
    let r = read(&d, &cp023(), &read_req(&batches, ns()));
    assert_eq!(
        detail_code(&r),
        "MD_SCOPE_VIOLATION",
        "the tick reading 0x15"
    );
    let r = read(
        &d,
        &cp023(),
        &as_route(read_req(&body, ns()), Some(*ns().tenant.as_bytes())),
    );
    assert_eq!(r, concealed(), "a route reading 0x14");
    assert_eq!(d.counts(), (0, 0, 0));
}

/// DENY (C2): a prefix off its namespace lead, a crafted key suffix of another namespace, an `after` stepping into
/// another namespace or out of the prefix, a suffix that does not decode, whole key bytes as a suffix; the concealed
/// not-found under a route. None reaches the store.
#[test]
fn p1b3a_a_suffix_or_bound_off_its_namespace_is_refused_before_any_read() {
    let d = Deps::new();
    let own = cursor_key(ns(), b"p3");
    let foreign = cursor_key(other_ns(), b"p3");
    let mut ns_and_one = ns().namespace.as_bytes().to_vec();
    ns_and_one.push(1);
    // an own row of cursor kind 2: a whole key, but outside the prefix `ns ‖ 1`
    let kind_two = {
        let mut k =
            KeyBuf::administrative(AdminScope::Tenant(*ns().tenant.as_bytes()), 0x14).unwrap();
        k.id(ns().namespace.as_bytes()).unwrap().u8(2).esc(b"x");
        k.finish().unwrap()
    };
    let cases = [
        prefix_body(&[], None, 1),
        prefix_body(&ns().namespace.as_bytes()[..15], None, 1),
        prefix_body(other_ns().namespace.as_bytes(), None, 1),
        prefix_body(ns().namespace.as_bytes(), Some(&suffix(0x14, &foreign)), 1),
        // an `after` that is no whole key (the namespace and the kind only)
        prefix_body(&ns_and_one, Some(&hex(&ns_and_one)), 1),
        prefix_body(&ns_and_one, Some(&suffix(0x14, &kind_two)), 1),
        keys_body(0x14, ns(), &[suffix(0x14, &foreign)]),
        keys_body(0x14, ns(), &["01".into()]),
        keys_body(0x14, ns(), &[hex(&own)]),
    ];
    for (i, body) in cases.iter().enumerate() {
        let r = read(&d, &cp023(), &read_req(body, ns()));
        assert_eq!(detail_code(&r), "MD_SCOPE_VIOLATION", "case {i}");
    }
    let tenant_body = serde_json::json!({"family": 0x16, "namespace_id": hex(ns().namespace.as_bytes()), "prefix": "", "limit": 1});
    let r = read(&d, &cp023(), &as_route(read_req(&tenant_body, ns()), None));
    assert_eq!(r, concealed(), "a route's bound off its lead");
    assert_eq!(d.counts(), (0, 0, 0));
}

/// DENY (C5): a route read of another tenant's namespace, by a caller homed elsewhere or through a chain whose
/// namespace is not its tenant's; a tick read outside its served set. All concealed, none reaching a family read.
#[test]
fn p1b3a_another_tenant_or_an_unserved_namespace_is_concealed() {
    let d = Deps::new();
    let body = keys_body(0x16, ns(), &[suffix(0x16, &usage_key(ns()))]);
    let r = read(
        &d,
        &cp023(),
        &as_route(read_req(&body, ns()), Some([0x99; 16])),
    );
    assert_eq!(r, concealed(), "a caller of another tenant");
    let foreign = NamespaceScope {
        tenant: TenantId::from_bytes([0x99; 16]).unwrap(),
        namespace: ns().namespace,
    };
    let fbody = serde_json::json!({"family": 0x16, "namespace_id": hex(foreign.namespace.as_bytes()), "keys": [suffix(0x16, &usage_key(foreign))], "limit": 1});
    let r = read(&d, &cp023(), &as_route(read_req(&fbody, foreign), None));
    assert_eq!(r, concealed(), "a namespace not of the chain's tenant");
    assert_eq!(d.counts().1, 0, "no family read");
    let d = Deps::new().serving(&[ns()]);
    let key = cursor_key(other_ns(), b"p3");
    let r = read(
        &d,
        &cp023(),
        &read_req(
            &keys_body(0x14, other_ns(), &[suffix(0x14, &key)]),
            other_ns(),
        ),
    );
    assert_eq!(r, concealed(), "a tick read outside its served set");
    assert_eq!(d.counts(), (0, 0, 0));
}

/// DENY (C4): one undecodable row fails the whole call with `MD_VALUE_MALFORMED`, by key and by range.
#[test]
fn p1b3a_an_undecodable_row_fails_the_whole_read() {
    let d = Deps::new();
    let good = seed_cursor(&d, b"a", cursor_body(1), 2);
    let bad = seed_cursor(&d, b"b", vec![0xFF, 0xFF, 0xFF], 3);
    let r = read(
        &d,
        &cp023(),
        &read_req(
            &keys_body(0x14, ns(), &[suffix(0x14, &good), suffix(0x14, &bad)]),
            ns(),
        ),
    );
    assert_eq!(detail_code(&r), "MD_VALUE_MALFORMED");
    let r = read(
        &d,
        &cp023(),
        &read_req(&prefix_body(ns().namespace.as_bytes(), None, 256), ns()),
    );
    assert_eq!(detail_code(&r), "MD_VALUE_MALFORMED");
}

/// DENY (the lead's addendum): the tick's operations under a route caller, and every operation with neither caller,
/// are the concealed not-found a wrong origin answers; the cursor does not move. ALLOW: the same ack as the tick.
#[test]
fn p1b3a_the_ticks_operations_refuse_a_route_caller() {
    let d = Deps::new();
    let ack = request(OP_CONSUMER_ACK, ns(), &ack_body(CONSUMER, ACKED + 1));
    let before = d.cursor(CONSUMER);
    for home in [Some(*ns().tenant.as_bytes()), None] {
        let r = answer_commit(
            &d,
            &cp023(),
            None,
            &RID,
            &as_route(ack.clone(), home),
            clock(T0, 0),
        );
        assert_eq!(r, concealed(), "{home:?}");
    }
    let read_events = as_route(request(OP_CONSUMER_READ, ns(), &read_body(&[], 10)), None);
    assert_eq!(
        answer_read(&d, &cp023(), &RID, &read_events, clock(T0, 0)),
        concealed()
    );
    let mut list = request(
        OP_CONSUMER_NAMESPACES,
        ns(),
        &serde_json::json!({"consumer": CONSUMER, "limit": 1}),
    );
    list.target_chain.clear();
    assert_eq!(
        answer_namespaces(d.served(), &cp023(), &RID, &as_route(list, None)),
        concealed()
    );
    let mut none = ack.clone();
    none.principal = None;
    assert_eq!(
        answer_commit(&d, &cp023(), None, &RID, &none, clock(T0, 0)),
        concealed()
    );
    let mut none = read_req(&prefix_body(ns().namespace.as_bytes(), None, 1), ns());
    none.principal = None;
    assert_eq!(read(&d, &cp023(), &none), concealed());
    assert_eq!(d.cursor(CONSUMER), before);
    let r = answer_commit(&d, &cp023(), None, &RID, &ack, clock(T0, 0));
    assert_eq!(r.status, 200, "the tick's own ack");
    assert_eq!(d.cursor(CONSUMER).0, ACKED + 1);
}

/// An IntervalUsage `0x16` key of `scope` at interval `interval` (meter 1, no bucket, the anonymous principal).
fn usage_key_at(scope: NamespaceScope, interval: u64) -> Vec<u8> {
    let mut k = KeyBuf::administrative(AdminScope::Tenant(*scope.tenant.as_bytes()), 0x16).unwrap();
    k.u64(interval).u16(1);
    k.id(scope.namespace.as_bytes())
        .unwrap()
        .id_or_zero(None)
        .unwrap()
        .u8(0)
        .id_or_zero(None)
        .unwrap();
    k.finish().unwrap()
}

/// DENY (S4.20 P1b-3b2, nv-stx5's C1 amendment): the tick reads 0x16 by key (and, since S4.20 P2-2, by exactly the
/// `interval ‖ meter ‖ namespace` prefix only: `tests_p2_2.rs`): a wider prefix read, and a prefix read with `after`,
/// are refused `MD_SCOPE_VIOLATION` before any read. None reaches the store.
#[test]
fn p1b3b2_a_tick_prefix_read_of_interval_usage_is_refused() {
    let d = Deps::new();
    let key = usage_key(ns());
    d.put_row(
        &ProviderOwnedKey::<0x16>::new(key.clone()),
        &UsageRow::new(usage_body()),
        5,
    );
    let prefix = serde_json::json!({"family": 0x16, "namespace_id": hex(ns().namespace.as_bytes()), "prefix": hex(&7u64.to_be_bytes()), "limit": 1});
    let mut after = prefix.clone();
    after["after"] = serde_json::Value::String(suffix(0x16, &key));
    for (i, body) in [prefix, after].iter().enumerate() {
        let r = read(&d, &cp023(), &read_req(body, ns()));
        assert_eq!(detail_code(&r), "MD_SCOPE_VIOLATION", "case {i}");
    }
    assert_eq!(d.counts(), (0, 0, 0));
}

/// ALLOW (S4.20 P1b-3b2, nv-stx5's C1 amendment): the tick's point read of one present 0x16 key answers it with its
/// revision and value, and of one absent key an explicit absent row (revision 0, no value), in `keys` order, never an
/// error and never dropped. The same absent key under a route is skipped, as before (the ROUTE row is unchanged).
#[test]
fn p1b3b2_a_tick_point_read_answers_a_present_and_an_absent_key() {
    let d = Deps::new();
    let present = usage_key(ns());
    let absent = usage_key_at(ns(), 8);
    d.put_row(
        &ProviderOwnedKey::<0x16>::new(present.clone()),
        &UsageRow::new(usage_body()),
        5,
    );
    let body = keys_body(0x16, ns(), &[suffix(0x16, &absent), suffix(0x16, &present)]);
    let a = answer(&read(&d, &cp023(), &read_req(&body, ns())));
    assert_eq!(a.rows.len(), 2);
    assert_eq!(
        (
            &a.rows[0].key,
            a.rows[0].value.as_str(),
            a.rows[0].revision,
            a.rows[0].absent
        ),
        (&suffix(0x16, &absent), "", 0, true)
    );
    assert_eq!(
        (
            &a.rows[1].key,
            &a.rows[1].value,
            a.rows[1].revision,
            a.rows[1].absent
        ),
        (&suffix(0x16, &present), &hex(&usage_body()), 5, false)
    );
    assert_eq!(a.next, None);
    let route = as_route(read_req(&body, ns()), Some(*ns().tenant.as_bytes()));
    let a = answer(&read(&d, &cp023(), &route));
    assert_eq!(a.rows.len(), 1, "a route skips the absent key");
    assert!(!a.rows[0].absent);
}
