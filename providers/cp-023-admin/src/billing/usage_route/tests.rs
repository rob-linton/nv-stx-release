//! S4.20 P1b-3c1: the billing usage route over the rows the intake really writes (`intake::tests::intake_written`),
//! served by a stand-in storage behind the agent's relay: the relay's own checks (the open dispatch's request ID,
//! fields 4 and 14 and chain, no field 3 or 9), storage's grant (a namespace of another tenant is concealed before any
//! read), CP-019's owner check on `metadata.namespace_limits.get` (the tenant's Active root only) and `records.read`'s
//! ROUTE row (0x16 and 0x1A by prefix; P2-2: 0x17 by key only, another namespace's key answered as absent).
//!
//! - ALLOW: the tenant root reads the intake's IntervalUsage rows and GapRecords; `limit 1` over three rows gives
//!   exactly three pages.
//! - DENY (tenancy): another tenant's principal and a system principal (nothing sent), a principal of the tenant that is
//!   not its root (refused by CP-019, nothing read), another tenant's namespace under the caller's own tenant (the
//!   concealed not-found, no row of it answered).
//! - The query rules of the SEAM-25 owner's ruling 1, each refused with nothing sent.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use nv_stx_billing::records::UsageCorrection;
use nv_stx_metadata::families::{tuple_id, validate_key};
use nv_stx_mgmt_api::dispatch::{ScopeKind, ScopeRef};
use nv_stx_types::id::UsageCorrectionId;

use super::*;
use crate::billing::intake::tests::{
    StoredRows, closer_steps, corrections_written, intake_written,
};

const RID: [u8; 16] = [0x41; 16];
const CLUSTER: [u8; 16] = [0x0c; 16];
/// The tenant root of the intake's tenant.
const ROOT: [u8; 16] = [0x5a; 16];
/// Another principal of the same tenant.
const MEMBER: [u8; 16] = [0x5b; 16];
/// Another tenant and its namespace.
const OTHER_T: [u8; 16] = [0x7c; 16];
const OTHER_NS: [u8; 16] = [0x4c; 16];
const PSG: u64 = 7;
/// The intake fixture's hour-aligned T0 (2026-10-01T00:00Z) and its 60 s development interval.
const T0: u64 = 1_790_812_800_000;
const MINUTE: u64 = 60_000;

/// What the stand-in storage holds and saw.
struct Store {
    /// Whole key -> (body, revision): the intake's rows.
    rows: StoredRows,
    /// Namespace -> its tenant.
    owner: BTreeMap<[u8; 16], [u8; 16]>,
    /// The tenants' Active roots.
    roots: BTreeSet<[u8; 16]>,
    /// The open dispatch the relay compares each nested request with.
    outer: DispatchRequest,
    /// Each nested operation, in order.
    calls: RefCell<Vec<String>>,
    /// (P2-6) Every 0x17 key suffix a read named.
    status_keys: RefCell<Vec<Vec<u8>>>,
    /// (P2-5) Every 0x1B prefix a read named.
    correction_prefixes: RefCell<Vec<Vec<u8>>>,
}

fn answered(body: Vec<u8>) -> Forwarded {
    Forwarded::Answered(DispatchResponse {
        status: 200,
        body,
        etag_revision: None,
        audit_ref: Vec::new(),
    })
}

fn refused(code: ErrorCode) -> Forwarded {
    Forwarded::Answered(dispatch::problem_response(code, &RID).unwrap())
}

impl MetadataForward for Store {
    fn forward(&self, r: &DispatchRequest) -> Forwarded {
        // the agent's relay: the open dispatch's request ID, fields 4 and 14 and chain, byte for byte; no field 3 or 9
        assert_eq!(r.request_id, self.outer.request_id);
        assert_eq!(r.principal, self.outer.principal);
        assert_eq!(r.principal_state_generation, PSG);
        assert_eq!(r.target_chain, self.outer.target_chain);
        assert!(r.authority.is_none() && r.idempotency.is_none());
        self.calls.borrow_mut().push(r.operation.clone());
        let t: [u8; 16] = r.target_chain[0].id.clone().try_into().unwrap();
        let n: [u8; 16] = r.target_chain[1].id.clone().try_into().unwrap();
        // storage's grant: a namespace of another tenant is concealed before anything is read
        if self.owner.get(&n) != Some(&t) {
            return refused(err::ERR_CONCEALED_NOT_FOUND);
        }
        match r.operation.as_str() {
            // CP-019's owner check: the tenant's Active root only
            limits::INNER_NAMESPACE_GET => {
                let p: [u8; 16] = r
                    .principal
                    .as_ref()
                    .unwrap()
                    .principal_id
                    .clone()
                    .try_into()
                    .unwrap();
                if self.roots.contains(&p) {
                    answered(br#"{"configured_generation":"0"}"#.to_vec())
                } else {
                    refused(nv_stx_errors::auz::AUZ_DENIED)
                }
            }
            OPERATION_RECORDS_READ => answered(self.read(t, n, r)),
            other => panic!("an operation outside the route's: {other}"),
        }
    }
}

impl Store {
    /// `records.read` under the ROUTE row: 0x16 and 0x1A by prefix, resumed after `after`; (P2-2) 0x17 by key only, an
    /// absent key skipped and a key naming another namespace answered exactly as an absent one, unread.
    fn read(&self, t: [u8; 16], n: [u8; 16], r: &DispatchRequest) -> Vec<u8> {
        let b: RecordsRead = serde_json::from_slice(&r.body).unwrap();
        assert!(matches!(
            b.family,
            FAMILY_USAGE | FAMILY_GAP | FAMILY_STATUS | FAMILY_CORRECTION
        ));
        assert_eq!(unhex(&b.namespace_id).unwrap(), n);
        assert!((1..=MAX_LIMIT).contains(&b.limit));
        let header = KeyBuf::administrative(AdminScope::Tenant(t), b.family)
            .unwrap()
            .as_bytes()
            .to_vec();
        let whole = |s: &str| [header.clone(), unhex(s).unwrap()].concat();
        if b.family == FAMILY_CORRECTION {
            // (P2-5) storage's ROUTE row for 0x1B: the exact namespace ‖ interval prefix only, never keys or a resume;
            // another namespace's prefix answers empty, unread
            let prefix = unhex(b.prefix.as_deref().unwrap()).unwrap();
            assert!(b.keys.is_none() && b.after.is_none());
            assert_eq!(prefix.len(), UsageCorrectionKey::PREFIX_LEN);
            self.correction_prefixes.borrow_mut().push(prefix.clone());
            if !prefix.starts_with(&n) {
                return serde_json::to_vec(&RecordsReadAnswer {
                    rows: Vec::new(),
                    next: None,
                    read_time: None,
                })
                .unwrap();
            }
        }
        if b.family == FAMILY_STATUS {
            let keys = b.keys.unwrap();
            assert!(
                b.prefix.is_none()
                    && b.after.is_none()
                    && keys.len() <= usize::try_from(b.limit).unwrap()
            );
            self.status_keys
                .borrow_mut()
                .extend(keys.iter().map(|s| unhex(s).unwrap()));
            let rows: Vec<RecordRow> = keys
                .iter()
                .filter(|s| unhex(s).unwrap().starts_with(&n))
                .filter_map(|s| {
                    self.rows.get(&whole(s)).map(|(body, rev)| RecordRow {
                        key: s.clone(),
                        value: hex(body),
                        revision: *rev,
                        absent: false,
                    })
                })
                .collect();
            return serde_json::to_vec(&RecordsReadAnswer {
                rows,
                next: None,
                read_time: None,
            })
            .unwrap();
        }
        assert!(b.keys.is_none());
        let prefix = whole(&b.prefix.unwrap());
        let after = b.after.map(|a| whole(&a));
        let limit = usize::try_from(b.limit).unwrap();
        let all: Vec<_> = self
            .rows
            .iter()
            .filter(|(k, _)| k.starts_with(&prefix) && after.as_ref().is_none_or(|a| *k > a))
            .collect();
        let rows: Vec<RecordRow> = all
            .iter()
            .take(limit)
            .map(|(k, (body, rev))| RecordRow {
                key: hex(&k[header.len()..]),
                value: hex(body),
                revision: *rev,
                absent: false,
            })
            .collect();
        let next = (all.len() > limit).then(|| rows.last().unwrap().key.clone());
        serde_json::to_vec(&RecordsReadAnswer {
            rows,
            next,
            read_time: None,
        })
        .unwrap()
    }

    fn reads(&self) -> usize {
        self.calls
            .borrow()
            .iter()
            .filter(|c| *c == OPERATION_RECORDS_READ)
            .count()
    }
}

/// Field 4 as the agent fills it: `who`, homed in `home` (empty: the system home), at cluster authority.
fn principal(who: [u8; 16], home: &[u8]) -> dispatch::PrincipalContext {
    let cluster = dispatch::AuthorityScope {
        kind: dispatch::AuthorityKind::Cluster as i32,
        id: CLUSTER.to_vec(),
    };
    dispatch::PrincipalContext {
        principal_id: who.to_vec(),
        kind: dispatch::PrincipalKind::LocalUser as i32,
        home_tenant_id: home.to_vec(),
        credential_id: vec![0x6c; 16],
        credential_generation: 1,
        authority: Some(cluster),
    }
}

/// The route's dispatch as the agent builds it: chain `[tenant, ns]`, field 7 `query`, no If-Match or key.
fn request(tenant: [u8; 16], ns: [u8; 16], query: &[(&str, String)]) -> DispatchRequest {
    let sref = |kind: ScopeKind, id: [u8; 16]| ScopeRef {
        kind: kind as i32,
        id: id.to_vec(),
    };
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: OPERATION.into(),
        target_chain: vec![
            sref(ScopeKind::Tenant, tenant),
            sref(ScopeKind::Namespace, ns),
        ],
        deadline_unix_ms: dispatch::DEADLINE_NO_WALL_CLOCK,
        authority: Some(dispatch::AuthorityScope {
            kind: dispatch::AuthorityKind::Cluster as i32,
            id: CLUSTER.to_vec(),
        }),
        principal: Some(principal(ROOT, &tenant)),
        principal_state_generation: PSG,
        query: query
            .iter()
            .map(|(n, v)| dispatch::PathParam {
                name: (*n).to_owned(),
                value: v.clone(),
            })
            .collect(),
        ..DispatchRequest::default()
    }
}

/// The window `[T0, T0 + 4 min)` and `extra` words.
fn window<'a>(extra: &[(&'a str, &str)]) -> Vec<(&'a str, String)> {
    let mut q = vec![
        ("from", T0.to_string()),
        ("to", (T0 + 4 * MINUTE).to_string()),
    ];
    q.extend(extra.iter().map(|(n, v)| (*n, (*v).to_owned())));
    q
}

/// The intake's rows behind a stand-in storage, the route's dispatch `outer` open.
fn store(outer: &DispatchRequest) -> Store {
    store_over(outer, intake_written())
}

/// `written`'s rows (and their copy under another tenant's namespace) behind a stand-in storage, `outer` open.
fn store_over(
    outer: &DispatchRequest,
    (rows, tenant, ns): (StoredRows, [u8; 16], [u8; 16]),
) -> Store {
    // another tenant's namespace holding the same rows, re-keyed under its own tenant
    let mut all = rows.clone();
    for (k, v) in &rows {
        let family = validate_key(k).unwrap().0.family;
        // (S4.20 P5a) the correction sequence and index rows (BillingSystem 0x1F) are SYSTEM-scoped, not tenant-keyed,
        // and the usage route never reads them: kept as written, not re-keyed
        if family == 0x1F {
            continue;
        }
        let mut other = KeyBuf::administrative(AdminScope::Tenant(OTHER_T), family)
            .unwrap()
            .as_bytes()
            .to_vec();
        let header_len = KeyBuf::administrative(AdminScope::Tenant(tenant), family)
            .unwrap()
            .as_bytes()
            .len();
        let suffix: Vec<u8> = k[header_len..].to_vec();
        let ns_at = suffix.windows(16).position(|w| w == ns).unwrap();
        let mut suffix = suffix;
        suffix[ns_at..ns_at + 16].copy_from_slice(&OTHER_NS);
        other.extend_from_slice(&suffix);
        all.insert(other, v.clone());
    }
    Store {
        rows: all,
        owner: BTreeMap::from([(ns, tenant), (OTHER_NS, OTHER_T)]),
        roots: BTreeSet::from([ROOT]),
        outer: outer.clone(),
        calls: RefCell::new(Vec::new()),
        status_keys: RefCell::new(Vec::new()),
        correction_prefixes: RefCell::new(Vec::new()),
    }
}

fn run(req: &DispatchRequest) -> (DispatchResponse, Store) {
    let s = store(req);
    let r = route(req, &s, LedgerInterval::DEVELOPMENT);
    (r, s)
}

fn json(r: &DispatchResponse) -> serde_json::Value {
    serde_json::from_slice(&r.body).unwrap()
}

fn detail_code(r: &DispatchResponse) -> String {
    json(r)["detail_code"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// The oracle: the intake's IntervalUsage rows of `(tenant, ns)`, decoded straight from the stored keys and bodies,
/// as `(interval_start_ms, meter ordinal, quantity)` in key order.
fn stored_usage(rows: &StoredRows, ns: [u8; 16]) -> Vec<(u64, u16, String)> {
    rows.iter()
        .filter(|(k, _)| validate_key(k).unwrap().0.family == FAMILY_USAGE)
        .filter(|(k, _)| tuple_id(k, "namespace_id").unwrap() == Some(ns))
        .map(|(k, (body, _))| {
            let (_, mut r) = read_header(k).unwrap();
            let start = r.u64().unwrap();
            let meter = r.u16().unwrap();
            let q = records::decode_interval_usage(body).unwrap().quantity;
            (start, meter, q)
        })
        .collect()
}

/// The answer's usage rows as `(interval_start_ms, meter ordinal, quantity)`.
fn answered_usage(v: &serde_json::Value) -> Vec<(u64, u16, String)> {
    v["usage"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| {
            (
                u["interval_start_ms"].as_u64().unwrap(),
                meter::by_id(u["meter"].as_str().unwrap())
                    .unwrap()
                    .ordinal
                    .0,
                u["quantity"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

/// ALLOW (CT-BIL-08/09 read side): the tenant root reads the namespace's IntervalUsage rows the intake wrote, every one
/// in key order with its exact quantity, attribution and meter ID, and every GapRecord of the window under its lent ID
/// with its record's fields; the answer is provisional and has no `next`. The owner check runs before any read.
#[test]
fn s420c1_allow_the_root_reads_the_intakes_usage_and_gaps() {
    let (rows, tenant, ns) = intake_written();
    let req = request(tenant, ns, &window(&[]));
    let (r, s) = run(&req);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let v = json(&r);
    assert_eq!(
        v["tenant_id"],
        TenantId::from_bytes(tenant).unwrap().to_text()
    );
    assert_eq!(
        v["namespace_id"],
        NamespaceId::from_bytes(ns).unwrap().to_text()
    );
    assert_eq!(
        (
            v["interval_ms"].as_u64(),
            v["from_ms"].as_u64(),
            v["to_ms"].as_u64()
        ),
        (Some(MINUTE), Some(T0), Some(T0 + 4 * MINUTE))
    );
    assert_eq!(v["provisional"], true);
    // P2-6: the intake's rows are Open, so no watermark
    assert!(v.get("next").is_none() && v.get("watermark_ms").is_none());
    let want = stored_usage(&rows, ns);
    assert_eq!(want.len(), 3, "the fixture's three IntervalUsage rows");
    assert_eq!(answered_usage(&v), want);
    // the fixture's numbers: requests.read 5 + 11 in minute 1 and 7 in minute 3; storage 100 B for 59 s from T0 + 1 s
    let reads = meter::by_id("requests.read").unwrap().ordinal.0;
    let storage = meter::by_id("storage.logical_retained").unwrap().ordinal.0;
    assert_eq!(
        answered_usage(&v),
        [
            (T0, storage, (100 * 59_000).to_string()),
            (T0 + MINUTE, reads, "16".to_owned()),
            (T0 + 3 * MINUTE, reads, "7".to_owned()),
        ]
    );
    let u = &v["usage"][1];
    assert_eq!(
        u["bucket_id"],
        BucketId::from_bytes([0xB1; 16]).unwrap().to_text()
    );
    assert_eq!(
        (u["principal_kind"].as_str(), u["principal_id"].as_str()),
        (
            Some("principal"),
            Some(
                PrincipalId::from_bytes([0xAC; 16])
                    .unwrap()
                    .to_text()
                    .as_str()
            )
        )
    );
    // every GapRecord of the namespace that overlaps the window, with its record's own fields
    let stored_gaps: BTreeMap<String, records::GapRecord> = rows
        .iter()
        .filter(|(k, _)| validate_key(k).unwrap().0.family == FAMILY_GAP)
        .map(|(k, (body, _))| {
            let id = tuple_id(k, "gap_id").unwrap().unwrap();
            (
                GapRecordId::from_bytes(id).unwrap().to_text(),
                records::decode_gap_record(body).unwrap(),
            )
        })
        .filter(|(_, g)| {
            g.from_ms < i64::try_from(T0 + 4 * MINUTE).unwrap()
                && (g.to_ms == 0 || g.to_ms > i64::try_from(T0).unwrap())
        })
        .collect();
    assert!(
        !stored_gaps.is_empty(),
        "the fixture's skipped seq gives gaps"
    );
    let gaps = v["gaps"].as_array().unwrap();
    assert_eq!(gaps.len(), stored_gaps.len());
    assert_eq!(v["gaps_truncated"], false);
    for g in gaps {
        let want = &stored_gaps[g["gap_id"].as_str().unwrap()];
        assert_eq!(g["reason"], "producer-restart");
        assert_eq!(g["from_ms"].as_i64(), Some(want.from_ms));
        assert_eq!(g["reset_seen"].as_bool(), Some(want.reset_seen));
        assert_eq!(
            g["producer_id"].as_str(),
            Some(
                ProducerId::from_bytes([0x9D; 16])
                    .unwrap()
                    .to_text()
                    .as_str()
            )
        );
        assert_eq!(
            g["boot_epoch"].as_str(),
            Some(want.boot_epoch.to_string().as_str())
        );
    }
    let calls = s.calls.borrow();
    assert_eq!(
        calls[0],
        limits::INNER_NAMESPACE_GET,
        "the owner check first"
    );
    assert!(calls[1..].iter().all(|c| c == OPERATION_RECORDS_READ));
    assert!(s.reads() <= MAX_CELL_READS + MAX_GAP_READS);
    // a meter filter reads that meter's cells only
    let req = request(tenant, ns, &window(&[("meter", "requests.read")]));
    let (r, s) = run(&req);
    let v = json(&r);
    assert_eq!(answered_usage(&v).len(), 2);
    assert_eq!(
        s.reads(),
        1 + 1 + 4,
        "(P2-6) the interval states, the gaps, then one cell per interval"
    );
}

/// Paging (ruling 1): `limit 1` over the three rows gives exactly three pages, the rows in the unpaged order, the
/// GapRecords on the first page only, and no page past the last.
#[test]
fn s420c1_limit_1_over_3_rows_gives_three_pages() {
    let (rows, tenant, ns) = intake_written();
    let mut after: Option<String> = None;
    let mut got = Vec::new();
    let mut pages = 0;
    loop {
        let mut extra = vec![("limit", "1")];
        if let Some(a) = &after {
            extra.push(("after", a.as_str()));
        }
        let req = request(tenant, ns, &window(&extra));
        let (r, s) = run(&req);
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        assert!(s.reads() <= MAX_CELL_READS + MAX_GAP_READS);
        let v = json(&r);
        pages += 1;
        assert_eq!(v["usage"].as_array().unwrap().len(), 1, "page {pages}");
        assert_eq!(v["gaps"].as_array().unwrap().is_empty(), pages > 1);
        got.extend(answered_usage(&v));
        match v.get("next").and_then(serde_json::Value::as_str) {
            Some(n) => after = Some(n.to_owned()),
            None => break,
        }
        assert!(pages < 10, "the pages end");
    }
    assert_eq!(pages, 3);
    assert_eq!(got, stored_usage(&rows, ns));
}

/// DENY (tenancy, nothing sent): a principal of another tenant and a system principal are `AUZ_DENIED` before any
/// nested call (the agent refuses another tenant's ID before this, cluster_dispatch_tests).
#[test]
fn s420c1_deny_another_tenants_principal_before_anything_is_sent() {
    let (_, tenant, ns) = intake_written();
    for home in [&OTHER_T[..], &[]] {
        let mut req = request(tenant, ns, &window(&[]));
        req.principal = Some(principal(ROOT, home));
        let (r, s) = run(&req);
        assert_eq!(detail_code(&r), "AUZ_DENIED", "{home:?}");
        assert!(s.calls.borrow().is_empty(), "nothing sent");
    }
}

/// DENY ("a principal without the action", ruling 2): a principal of the tenant that is not its Active root is refused
/// by CP-019's owner check, passed through, and no usage or gap row is read.
#[test]
fn s420c1_deny_a_tenant_principal_that_is_not_the_root() {
    let (_, tenant, ns) = intake_written();
    let mut req = request(tenant, ns, &window(&[]));
    req.principal = Some(principal(MEMBER, &tenant));
    let (r, s) = run(&req);
    assert_eq!(r.status, 403);
    assert_eq!(detail_code(&r), "AUZ_DENIED");
    assert_eq!(*s.calls.borrow(), [limits::INNER_NAMESPACE_GET]);
    assert_eq!(s.reads(), 0);
}

/// DENY (tenancy): another tenant's namespace under the caller's own tenant path is the concealed not-found, with no
/// row of it answered, though that namespace holds rows; PRESERVE: the same caller's own namespace still answers.
#[test]
fn s420c1_deny_another_tenants_namespace_under_your_path_is_concealed() {
    let (_, tenant, ns) = intake_written();
    let req = request(tenant, OTHER_NS, &window(&[]));
    let (r, s) = run(&req);
    // storage's concealed not-found, passed through as it came (a missing namespace's answer)
    assert_eq!(r.status, 404);
    assert_eq!(
        r,
        dispatch::problem_response(err::ERR_CONCEALED_NOT_FOUND, &RID).unwrap()
    );
    assert!(json(&r).get("usage").is_none());
    assert!(
        s.rows
            .keys()
            .any(|k| tuple_id(k, "namespace_id").ok().flatten() == Some(OTHER_NS)),
        "the other namespace holds rows"
    );
    assert_eq!(s.reads(), 0, "nothing read");
    let (r, _) = run(&request(tenant, ns, &window(&[])));
    assert_eq!(r.status, 200);
}

/// Ruling 1's query rules, each refused before anything is sent: `from`/`to` required canonical decimals, at most 24
/// intervals, `to` after `from`; `meter` a catalogue ID; `limit` 1..=256; any other word or a repeated one
/// `MGT_FIELD_INVALID`; `bucket_id`, `principal_id`, `granularity` and `state` `ERR_FEATURE_PLANNED`; a cursor of
/// another window, meter or namespace, or one that is not hex, `MGT_INVALID_CURSOR`.
#[test]
fn s420c1_query_rules_refuse_before_anything_is_sent() {
    let (_, tenant, ns) = intake_written();
    let at = |ms: u64| ms.to_string();
    let base = |extra: Vec<(&'static str, String)>| {
        let mut q = vec![("from", at(T0)), ("to", at(T0 + 4 * MINUTE))];
        q.extend(extra);
        q
    };
    let cases: Vec<(Vec<(&str, String)>, &str)> = vec![
        (vec![("to", at(T0 + MINUTE))], "MGT_FIELD_INVALID"),
        (vec![("from", at(T0))], "MGT_FIELD_INVALID"),
        (
            vec![("from", "01".into()), ("to", at(T0))],
            "MGT_FIELD_INVALID",
        ),
        (vec![("from", at(T0)), ("to", at(T0))], "MGT_FIELD_INVALID"),
        (
            vec![("from", at(T0)), ("to", at(T0 + 24 * MINUTE + 1))],
            "MGT_FIELD_INVALID",
        ),
        (
            base(vec![("meter", "no.such.meter".into())]),
            "MGT_FIELD_INVALID",
        ),
        (base(vec![("limit", "0".into())]), "MGT_FIELD_INVALID"),
        (base(vec![("limit", "257".into())]), "MGT_FIELD_INVALID"),
        (
            base(vec![("limit", "1".into()), ("limit", "2".into())]),
            "MGT_FIELD_INVALID",
        ),
        (base(vec![("colour", "red".into())]), "MGT_FIELD_INVALID"),
        (
            base(vec![("namespace_id", "x".into())]),
            "MGT_FIELD_INVALID",
        ),
        (base(vec![("bucket_id", "x".into())]), "ERR_FEATURE_PLANNED"),
        (
            base(vec![("principal_id", "x".into())]),
            "ERR_FEATURE_PLANNED",
        ),
        (
            base(vec![("granularity", "day".into())]),
            "ERR_FEATURE_PLANNED",
        ),
        (
            base(vec![("state", "closed".into())]),
            "ERR_FEATURE_PLANNED",
        ),
        (base(vec![("after", "zz".into())]), "MGT_INVALID_CURSOR"),
        (base(vec![("after", "01".into())]), "MGT_INVALID_CURSOR"),
    ];
    for (q, code) in cases {
        let (r, s) = run(&request(tenant, ns, &q));
        assert_eq!(detail_code(&r), code, "{q:?}");
        assert!(s.calls.borrow().is_empty(), "{q:?}: nothing sent");
    }
    // 24 intervals exactly is served; a from inside an interval is floored
    let q = vec![("from", at(T0 + 1)), ("to", at(T0 + 24 * MINUTE))];
    let (r, _) = run(&request(tenant, ns, &q));
    assert_eq!(r.status, 200);
    assert_eq!(json(&r)["from_ms"].as_u64(), Some(T0));
    // a cursor is bound to its window, meter filter and namespace
    let (r, _) = run(&request(tenant, ns, &window(&[("limit", "1")])));
    let next = json(&r)["next"].as_str().unwrap().to_owned();
    let mut other_window = window(&[("after", next.as_str())]);
    other_window[1].1 = at(T0 + 5 * MINUTE);
    for q in [
        other_window,
        window(&[("after", next.as_str()), ("meter", "requests.read")]),
    ] {
        let (r, s) = run(&request(tenant, ns, &q));
        assert_eq!(detail_code(&r), "MGT_INVALID_CURSOR", "{q:?}");
        assert!(s.calls.borrow().is_empty());
    }
    let (r, _) = run(&request(
        tenant,
        OTHER_NS,
        &window(&[("after", next.as_str())]),
    ));
    assert_eq!(detail_code(&r), "MGT_INVALID_CURSOR");
}

/// The provider's route table sends the operation here.
#[test]
fn s420c1_the_providers_route_table_serves_the_usage_read() {
    let (_, tenant, ns) = intake_written();
    let req = request(tenant, ns, &window(&[]));
    let s = store(&req);
    let body = prost::Message::encode_to_vec(&req);
    let out = crate::provider::route(0, dispatch::METHOD_ROUTE, &body, &s).unwrap();
    let r = dispatch::decode_response(&out).unwrap();
    assert_eq!(r.status, 200);
    // the product intake's interval, one hour (Intake::new)
    assert_eq!(json(&r)["interval_ms"].as_u64(), Some(3_600_000));
}

// ---- P2-6: interval state, provisional, labels and the watermark (SEAM-17 co-owner nv-stx's Q9 conditions) ----------

/// The window's interval starts.
const STARTS: [u64; 4] = [T0, T0 + MINUTE, T0 + 2 * MINUTE, T0 + 3 * MINUTE];

/// The 0x17 whole key of `(tenant, ns, start)`.
fn status_key(tenant: [u8; 16], ns: [u8; 16], start: u64) -> Vec<u8> {
    let mut k = KeyBuf::administrative(AdminScope::Tenant(tenant), FAMILY_STATUS).unwrap();
    k.id(&ns).unwrap().u64(start);
    k.as_bytes().to_vec()
}

/// An IntervalStatus of `ns`: closed states carry `closed_at_ms` = `at`; a development-clock one is on the test clock.
fn status(state: u32, reasons: &[u32], dev_clock: bool, ns: [u8; 16], at: i64) -> IntervalStatus {
    let closed = matches!(
        state,
        interval_state::CLOSED | interval_state::CLOSED_WITH_GAPS
    );
    IntervalStatus {
        state,
        reasons: reasons.to_vec(),
        barrier_time_ms: if closed { at } else { 0 },
        time_quality: match (closed, dev_clock) {
            (false, _) => 0,
            (true, false) => 1,
            (true, true) => 3,
        },
        evidence_unqualified: reasons.contains(&close_reason::TIME_UNQUALIFIED),
        development_clock: dev_clock,
        development_interval: dev_clock,
        closed_at_ms: if closed { at } else { 0 },
        namespace_id: ns.to_vec(),
    }
}

/// The P2 production close: ClosedWithGaps `reconciliation-not-run` (owner ruling R2).
fn closed(ns: [u8; 16]) -> IntervalStatus {
    status(
        interval_state::CLOSED_WITH_GAPS,
        &[close_reason::RECONCILIATION_NOT_RUN],
        false,
        ns,
        i64::try_from(T0 + 10 * MINUTE).unwrap(),
    )
}

fn put_status(
    rows: &mut StoredRows,
    tenant: [u8; 16],
    ns: [u8; 16],
    start: u64,
    s: &IntervalStatus,
) {
    rows.insert(
        status_key(tenant, ns, start),
        (records::encode_interval_status(s).unwrap(), 9),
    );
}

/// The route over the intake's rows after `edit`.
fn run_with(
    req: &DispatchRequest,
    edit: impl FnOnce(&mut StoredRows),
) -> (DispatchResponse, Store) {
    let mut s = store(req);
    edit(&mut s.rows);
    let r = route(req, &s, LedgerInterval::DEVELOPMENT);
    (r, s)
}

/// Each usage row's `(interval_start_ms, interval_state, provisional)`.
fn row_states(v: &serde_json::Value) -> Vec<(u64, String, bool)> {
    v["usage"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| {
            (
                u["interval_start_ms"].as_u64().unwrap(),
                u["interval_state"].as_str().unwrap().to_owned(),
                u["provisional"].as_bool().unwrap(),
            )
        })
        .collect()
}

/// The labels of the usage row of `start`.
fn labels_at(v: &serde_json::Value, start: u64) -> Vec<serde_json::Value> {
    v["usage"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["interval_start_ms"].as_u64() == Some(start))
        .unwrap()["labels"]
        .as_array()
        .unwrap()
        .clone()
}

/// Condition 6 (old fields unchanged): with the new fields removed, the answer decodes exactly as a P1 answer (no
/// other field, the P1 types), and its P1 fields are equal whether the intervals are open or closed, but for the view's
/// `provisional`, which only closure turns false.
#[test]
fn s420p26_p1_answer_fields_are_unchanged_and_the_new_ones_additive() {
    #[derive(serde::Deserialize, PartialEq, Debug)]
    #[serde(deny_unknown_fields)]
    struct P1Row {
        interval_start_ms: u64,
        meter: String,
        bucket_id: Option<String>,
        principal_kind: String,
        principal_id: Option<String>,
        quantity: String,
    }
    #[derive(serde::Deserialize, PartialEq, Debug)]
    #[serde(deny_unknown_fields)]
    struct P1View {
        tenant_id: String,
        namespace_id: String,
        interval_ms: u64,
        from_ms: u64,
        to_ms: u64,
        provisional: bool,
        usage: Vec<P1Row>,
        gaps: Vec<serde_json::Value>,
        gaps_truncated: bool,
        next: Option<String>,
    }
    let p1 = |mut v: serde_json::Value| -> P1View {
        v.as_object_mut().unwrap().remove("watermark_ms");
        for u in v["usage"].as_array_mut().unwrap() {
            let u = u.as_object_mut().unwrap();
            for k in ["interval_state", "provisional", "labels"] {
                assert!(u.remove(k).is_some(), "{k} on every row");
            }
        }
        serde_json::from_value(v).unwrap()
    };
    let (_, tenant, ns) = intake_written();
    let req = request(tenant, ns, &window(&[]));
    let (open, _) = run(&req);
    let (shut, _) = run_with(&req, |rows| {
        for s in STARTS {
            put_status(rows, tenant, ns, s, &closed(ns));
        }
    });
    let (open, shut) = (p1(json(&open)), p1(json(&shut)));
    assert!(open.provisional && !shut.provisional);
    assert_eq!(open.usage.len(), 3);
    assert_eq!(
        P1View {
            provisional: true,
            ..shut
        },
        open
    );
}

/// Conditions 3-5: every interval production-closed → the view and each row are final, the watermark is the window's
/// end; one Closing or open (absent) interval makes the view provisional and stops the watermark before it; a Closed
/// row is final too; a closure on unqualified evidence time stays provisional (labelled time-unqualified).
#[test]
fn s420p26_all_closed_is_final_and_any_open_or_closing_interval_is_provisional() {
    let (_, tenant, ns) = intake_written();
    let req = request(tenant, ns, &window(&[]));
    let all = |rows: &mut StoredRows| {
        for s in STARTS {
            put_status(rows, tenant, ns, s, &closed(ns));
        }
    };
    let (r, _) = run_with(&req, all);
    let v = json(&r);
    assert_eq!(r.status, 200);
    assert_eq!(v["provisional"], false);
    assert_eq!(v["watermark_ms"].as_u64(), Some(T0 + 4 * MINUTE));
    for (_, state, prov) in row_states(&v) {
        assert_eq!((state.as_str(), prov), ("closed_with_gaps", false));
    }
    assert_eq!(
        labels_at(&v, T0),
        [serde_json::json!({"label": "reconciliation-not-run"})]
    );
    // a Closing interval (no usage row of its own) makes the view provisional and stops the watermark before it
    let (r, _) = run_with(&req, |rows| {
        all(rows);
        let closing = status(interval_state::CLOSING, &[], false, ns, 0);
        put_status(rows, tenant, ns, T0 + 2 * MINUTE, &closing);
    });
    let v = json(&r);
    assert_eq!(v["provisional"], true);
    assert_eq!(v["watermark_ms"].as_u64(), Some(T0 + 2 * MINUTE));
    // an absent row reads open; the row in it is open and provisional
    let (r, _) = run_with(&req, |rows| {
        all(rows);
        rows.remove(&status_key(tenant, ns, T0 + MINUTE));
    });
    let v = json(&r);
    assert_eq!(v["provisional"], true);
    assert_eq!(v["watermark_ms"].as_u64(), Some(T0 + MINUTE));
    assert_eq!(
        row_states(&v),
        [
            (T0, "closed_with_gaps".to_owned(), false),
            (T0 + MINUTE, "open".to_owned(), true),
            (T0 + 3 * MINUTE, "closed_with_gaps".to_owned(), false),
        ]
    );
    assert!(labels_at(&v, T0 + MINUTE).is_empty());
    // Closed (no reasons) is final
    let (r, _) = run_with(&req, |rows| {
        for s in STARTS {
            let c = status(interval_state::CLOSED, &[], false, ns, 5);
            put_status(rows, tenant, ns, s, &c);
        }
    });
    let v = json(&r);
    assert_eq!(v["provisional"], false);
    assert!(row_states(&v).iter().all(|(_, s, p)| s == "closed" && !p));
    // a closure on unqualified evidence time is never final, though the closer has passed it
    let (r, _) = run_with(&req, |rows| {
        all(rows);
        let reasons = [
            close_reason::RECONCILIATION_NOT_RUN,
            close_reason::TIME_UNQUALIFIED,
        ];
        let c = status(interval_state::CLOSED_WITH_GAPS, &reasons, false, ns, 5);
        put_status(rows, tenant, ns, T0 + MINUTE, &c);
    });
    let v = json(&r);
    assert_eq!(v["provisional"], true);
    assert_eq!(v["watermark_ms"].as_u64(), Some(T0 + 4 * MINUTE));
    assert_eq!(
        row_states(&v)[1],
        (T0 + MINUTE, "closed_with_gaps".to_owned(), true)
    );
    assert_eq!(
        labels_at(&v, T0 + MINUTE),
        [
            serde_json::json!({"label": "reconciliation-not-run"}),
            serde_json::json!({"label": "time-unqualified"})
        ]
    );
}

/// nv-stx5 (b), route half, and condition 3: a development-clock closure is never served as non-provisional; it is
/// labelled, the view stays provisional and the watermark (the closer cursor, which such a closure never moves) stops
/// before it. A window of development-clock closures only has no watermark.
#[test]
fn s420p26_a_development_clock_closure_is_never_served_final() {
    let (_, tenant, ns) = intake_written();
    let req = request(tenant, ns, &window(&[]));
    let dev = status(
        interval_state::CLOSED_WITH_GAPS,
        &[close_reason::RECONCILIATION_NOT_RUN],
        true,
        ns,
        5,
    );
    let (r, _) = run_with(&req, |rows| {
        for s in STARTS {
            put_status(rows, tenant, ns, s, &closed(ns));
        }
        put_status(rows, tenant, ns, T0 + MINUTE, &dev);
    });
    let v = json(&r);
    assert_eq!(v["provisional"], true);
    assert_eq!(v["watermark_ms"].as_u64(), Some(T0 + MINUTE));
    assert_eq!(
        row_states(&v)[1],
        (T0 + MINUTE, "closed_with_gaps".to_owned(), true)
    );
    assert!(!row_states(&v)[2].2, "a production closure after it");
    assert_eq!(
        labels_at(&v, T0 + MINUTE),
        [
            serde_json::json!({"label": "reconciliation-not-run"}),
            serde_json::json!({"label": "development_clock"})
        ]
    );
    let (r, _) = run_with(&req, |rows| {
        for s in STARTS {
            put_status(rows, tenant, ns, s, &dev);
        }
    });
    let v = json(&r);
    assert_eq!(v["provisional"], true);
    assert!(v.get("watermark_ms").is_none());
    assert!(row_states(&v).iter().all(|(_, _, p)| *p));
}

/// Condition 5: the watermark is the end of the closed rows, never a clock: closure times and a request deadline far
/// ahead (a fake clock in 2200) give the same value as near ones.
#[test]
fn s420p26_the_watermark_comes_from_the_closed_rows_not_a_clock() {
    const FAR: u64 = 7_258_118_400_000;
    let (_, tenant, ns) = intake_written();
    let mut marks = Vec::new();
    for (at, deadline) in [
        (T0 + 10 * MINUTE, dispatch::DEADLINE_NO_WALL_CLOCK),
        (FAR, FAR),
    ] {
        let mut req = request(tenant, ns, &window(&[]));
        req.deadline_unix_ms = deadline;
        let (r, _) = run_with(&req, |rows| {
            for s in &STARTS[..2] {
                let c = status(
                    interval_state::CLOSED_WITH_GAPS,
                    &[close_reason::RECONCILIATION_NOT_RUN],
                    false,
                    ns,
                    i64::try_from(at).unwrap(),
                );
                put_status(rows, tenant, ns, *s, &c);
            }
        });
        assert_eq!(r.status, 200);
        marks.push(json(&r)["watermark_ms"].as_u64());
    }
    assert_eq!(marks, [Some(T0 + 2 * MINUTE); 2]);
}

/// The SEAM-17 co-owner nv-stx's oracle condition 1 (CT-BIL-10 read side): the closer itself is the oracle. Over the
/// rows the closer really wrote, step by step (`intake::tests::closer_steps`: first interval not closed;
/// development_clock closures from the window start; in-order closes; a producer-silent closed_with_gaps close;
/// development_clock closures past production ones; the production re-close), every window's `watermark_ms` equals the
/// 0x14 closer cursor's `closed_through_ms` (capped at the window's end), and is absent exactly when the cursor has not
/// passed the window's start.
#[test]
fn s420p26_watermark_equals_the_closer_cursor() {
    let (steps, tenant, ns) = closer_steps();
    let mut seen = BTreeSet::new();
    for step in &steps {
        for from in [T0, T0 + MINUTE, T0 + 3 * MINUTE, T0 + 4 * MINUTE] {
            let to = from + 6 * MINUTE;
            let req = request(
                tenant,
                ns,
                &[("from", from.to_string()), ("to", to.to_string())],
            );
            let s = Store {
                rows: step.rows.clone(),
                owner: BTreeMap::from([(ns, tenant)]),
                roots: BTreeSet::from([ROOT]),
                outer: req.clone(),
                calls: RefCell::new(Vec::new()),
                status_keys: RefCell::new(Vec::new()),
                correction_prefixes: RefCell::new(Vec::new()),
            };
            let r = route(&req, &s, LedgerInterval::DEVELOPMENT);
            assert_eq!(
                r.status,
                200,
                "{}: {}",
                step.name,
                String::from_utf8_lossy(&r.body)
            );
            let expect = step
                .closed_through_ms
                .filter(|c| *c > from)
                .map(|c| c.min(to));
            assert_eq!(
                json(&r)["watermark_ms"].as_u64(),
                expect,
                "{} from {from}: cursor {:?}",
                step.name,
                step.closed_through_ms
            );
            seen.insert(expect.is_some());
        }
    }
    assert_eq!(
        seen.len(),
        2,
        "present and absent watermarks both exercised"
    );
}

/// Condition 3: a gap-labelled interval carries its count (the GapRecords of that kind overlapping it, by the
/// closer's rule) on every page, the first and the later ones alike.
#[test]
fn s420p26_gap_labels_carry_their_counts_on_every_page() {
    let (_, tenant, ns) = intake_written();
    let silence = |rows: &mut StoredRows| {
        // beside the fixture's restart gaps, a producer-silent gap inside [T0, T0 + 1 min), as the closer writes one
        let mut k = KeyBuf::administrative(AdminScope::Tenant(tenant), FAMILY_GAP).unwrap();
        k.id(&ns).unwrap().id(&[0xEE; 16]).unwrap();
        let g = records::GapRecord {
            reason: gap_reason::PRODUCER_SILENT,
            from_ms: i64::try_from(T0 + 30_000).unwrap(),
            to_ms: i64::try_from(T0 + MINUTE).unwrap(),
            reset_seen: false,
            producer_id: vec![0x9D; 16],
            boot_epoch: 1,
        };
        rows.insert(
            k.as_bytes().to_vec(),
            (records::encode_gap_record(&g).unwrap(), 3),
        );
        let reasons = [
            close_reason::GAP,
            close_reason::PRODUCER_SILENT,
            close_reason::RECONCILIATION_NOT_RUN,
        ];
        for s in STARTS {
            let c = status(interval_state::CLOSED_WITH_GAPS, &reasons, false, ns, 5);
            put_status(rows, tenant, ns, s, &c);
        }
    };
    // the oracle: the stored GapRecords of ns, decoded straight from the rows
    let mut probe = store(&request(tenant, ns, &window(&[])));
    silence(&mut probe.rows);
    let oracle = |start: u64| -> (u64, u64) {
        let (t0, t1) = (
            i64::try_from(start).unwrap(),
            i64::try_from(start + MINUTE).unwrap(),
        );
        let mut c = (0, 0);
        for (k, (body, _)) in &probe.rows {
            if validate_key(k).unwrap().0.family != FAMILY_GAP
                || tuple_id(k, "namespace_id").unwrap() != Some(ns)
            {
                continue;
            }
            let g = records::decode_gap_record(body).unwrap();
            if overlaps(&g, t0, t1) {
                if g.reason == gap_reason::PRODUCER_SILENT {
                    c.1 += 1;
                } else {
                    c.0 += 1;
                }
            }
        }
        c
    };
    assert_eq!(oracle(T0).1, 1, "the silent gap is in the first interval");
    assert!(
        STARTS.iter().any(|s| oracle(*s).0 > 0),
        "the fixture's restart gaps count"
    );
    let mut after: Option<String> = None;
    let mut pages = 0;
    loop {
        let mut extra = vec![("limit", "1")];
        if let Some(a) = &after {
            extra.push(("after", a.as_str()));
        }
        let (r, s) = run_with(&request(tenant, ns, &window(&extra)), silence);
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        assert!(s.reads() <= MAX_CELL_READS + MAX_GAP_READS);
        let v = json(&r);
        pages += 1;
        for (start, _, prov) in row_states(&v) {
            assert!(!prov);
            let (gap, silent) = oracle(start);
            assert_eq!(
                labels_at(&v, start),
                [
                    serde_json::json!({"label": "gap", "count": gap, "count_complete": true}),
                    serde_json::json!({"label": "producer-silent", "count": silent, "count_complete": true}),
                    serde_json::json!({"label": "reconciliation-not-run"}),
                ],
                "page {pages}"
            );
        }
        match v.get("next").and_then(serde_json::Value::as_str) {
            Some(n) => after = Some(n.to_owned()),
            None => break,
        }
    }
    assert_eq!(pages, 3);
}

/// DENY (no data leak) / ALLOW: another tenant's namespace holding closed 0x17 rows for the same intervals leaks
/// nothing: the caller's intervals (no rows of their own) read open, with no watermark, and every 0x17 key the route
/// names is its own namespace's; the caller's own closed rows are still served.
#[test]
fn s420p26_another_tenants_interval_status_reads_as_absent() {
    let (_, tenant, ns) = intake_written();
    let req = request(tenant, ns, &window(&[]));
    let (r, s) = run_with(&req, |rows| {
        for st in STARTS {
            rows.remove(&status_key(tenant, ns, st));
            put_status(rows, OTHER_T, OTHER_NS, st, &closed(OTHER_NS));
            // under the caller's own tenant header too, naming the other namespace
            put_status(rows, tenant, OTHER_NS, st, &closed(OTHER_NS));
        }
    });
    let v = json(&r);
    assert_eq!(r.status, 200);
    assert_eq!(v["provisional"], true);
    assert!(v.get("watermark_ms").is_none());
    assert!(row_states(&v).iter().all(|(_, st, p)| st == "open" && *p));
    let asked = s.status_keys.borrow();
    assert_eq!(asked.len(), STARTS.len());
    assert!(asked.iter().all(|k| k.starts_with(&ns)));
    // ALLOW: the caller's own closed rows
    let (r, _) = run_with(&req, |rows| {
        for st in STARTS {
            put_status(rows, tenant, ns, st, &closed(ns));
        }
    });
    assert_eq!(json(&r)["provisional"], false);
}

/// Condition 4's empty window: a window with no row at all is provisional with no watermark; the pure rules agree (no
/// interval: provisional, no watermark; an absent row: open and provisional).
#[test]
fn s420p26_an_empty_window_is_provisional() {
    let (_, tenant, ns) = intake_written();
    let q = vec![
        ("from", (T0 + 60 * MINUTE).to_string()),
        ("to", (T0 + 64 * MINUTE).to_string()),
    ];
    let (r, _) = run(&request(tenant, ns, &q));
    let v = json(&r);
    assert_eq!(r.status, 200);
    assert!(v["usage"].as_array().unwrap().is_empty());
    assert_eq!(v["provisional"], true);
    assert!(v.get("watermark_ms").is_none());
    let none = BTreeMap::new();
    assert!(view_provisional(&none));
    assert_eq!(watermark(&none, MINUTE), None);
    let Ok(open) = interval_info(None, (0, 0), true) else {
        panic!("an absent row is open")
    };
    assert_eq!((open.state, open.provisional), ("open", true));
}

// ---- P2-5: corrections[] (the SEAM-17 co-owner nv-stx's corrections[] conditions 1-5) --------------------------------

/// The production-closed interval [`corrections_written`]'s one correction links to.
const CORRECTED: u64 = T0 + MINUTE;
/// A second namespace of the intake's tenant.
const NS2: [u8; 16] = [0x4d; 16];

/// The 0x1B whole key of `(tenant, ns, start, id)`.
fn correction_key(tenant: [u8; 16], ns: [u8; 16], start: u64, id: [u8; 16]) -> Vec<u8> {
    let k = UsageCorrectionKey {
        namespace: NamespaceId::from_bytes(ns).unwrap(),
        interval_start_ms: start,
        correction_id: UsageCorrectionId::from_bytes(id).unwrap(),
    };
    [
        KeyBuf::administrative(AdminScope::Tenant(tenant), FAMILY_CORRECTION)
            .unwrap()
            .as_bytes()
            .to_vec(),
        k.to_tuple().to_vec(),
    ]
    .concat()
}

/// The oracle: `(tenant, ns)`'s stored UsageCorrections, decoded straight from the stored bodies, in key order.
fn stored_corrections(rows: &StoredRows, tenant: [u8; 16], ns: [u8; 16]) -> Vec<UsageCorrection> {
    let header = KeyBuf::administrative(AdminScope::Tenant(tenant), FAMILY_CORRECTION)
        .unwrap()
        .as_bytes()
        .to_vec();
    rows.iter()
        .filter(|(k, _)| k.starts_with(&header) && k[header.len()..].starts_with(&ns))
        .map(|(_, (b, _))| records::decode_usage_correction(b).unwrap())
        .collect()
}

/// A correction's ID in its SEAM-02 text form.
fn id_text(c: &UsageCorrection) -> String {
    UsageCorrectionId::from_bytes(c.correction_id.clone().try_into().unwrap())
        .unwrap()
        .to_text()
}

/// `n` more corrections of `ns`'s interval `start`, each `like` under its own ID (`tag` keeps the sets apart).
fn add_corrections(
    rows: &mut StoredRows,
    tenant: [u8; 16],
    ns: [u8; 16],
    start: u64,
    like: &UsageCorrection,
    tag: u8,
    n: usize,
) {
    for i in 0..n {
        let mut id = [tag; 16];
        id[1..3].copy_from_slice(&u16::try_from(i).unwrap().to_be_bytes());
        let mut c = like.clone();
        c.namespace_id = ns.to_vec();
        c.interval_start_ms = start;
        c.correction_id = id.to_vec();
        rows.insert(
            correction_key(tenant, ns, start, id),
            (records::encode_usage_correction(&c).unwrap(), 9),
        );
    }
}

/// The answer's correction IDs (none when the optional field is absent).
fn answered_ids(v: &serde_json::Value) -> Vec<String> {
    v.get("corrections").map_or_else(Vec::new, |c| {
        c.as_array()
            .unwrap()
            .iter()
            .map(|c| c["correction_id"].as_str().unwrap().to_owned())
            .collect()
    })
}

/// One page: its usage rows, its correction IDs and whether `corrections_truncated` was answered.
type Page = (Vec<(u64, u16, String)>, Vec<String>, bool);

/// Every page of `req`'s window from `store`: each page's usage rows and correction IDs, and its `corrections_truncated`.
fn all_pages(
    tenant: [u8; 16],
    ns: [u8; 16],
    extra: &[(&str, &str)],
    store: impl Fn(&DispatchRequest) -> Store,
) -> Vec<Page> {
    let mut after: Option<String> = None;
    let mut pages = Vec::new();
    loop {
        let mut words = extra.to_vec();
        if let Some(a) = &after {
            words.push(("after", a.as_str()));
        }
        let req = request(tenant, ns, &window(&words));
        let s = store(&req);
        let r = route(&req, &s, LedgerInterval::DEVELOPMENT);
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        assert!(s.reads() <= MAX_CELL_READS + MAX_GAP_READS);
        let v = json(&r);
        pages.push((
            answered_usage(&v),
            answered_ids(&v),
            v.get("corrections_truncated").is_some(),
        ));
        match v.get("next").and_then(serde_json::Value::as_str) {
            Some(n) => after = Some(n.to_owned()),
            None => return pages,
        }
        assert!(pages.len() < 20, "the pages end");
    }
}

/// ALLOW (conditions 2 and 4; CT-BIL-11 read side): the tenant root reads the correction the intake really wrote for
/// late evidence after a production close: one item linked to the closed interval, with its stored series, delta and
/// lent ID in the `uc_` text form, read by one exact `namespace ‖ interval` prefix; the corrected interval's row stays
/// closed and final with its stored quantity (never edited). The meter filter applies. An interval that is not
/// production-closed (open, closing, development-clock-closed) has no correction read at all.
#[test]
fn s420_p2_5_allow_the_corrected_interval_carries_its_linked_correction_and_stays_closed() {
    let written = corrections_written();
    let (rows, tenant, ns) = written.clone();
    let want = stored_corrections(&rows, tenant, ns);
    assert_eq!(want.len(), 1, "the intake wrote one correction (harness)");
    let c = &want[0];
    let req = request(tenant, ns, &window(&[]));
    let s = store_over(&req, written.clone());
    let r = route(&req, &s, LedgerInterval::DEVELOPMENT);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let v = json(&r);
    let got = v["corrections"].as_array().unwrap();
    assert_eq!(got.len(), 1);
    let g = &got[0];
    // condition 4: the SEAM-02 text form, never hex
    let text = id_text(c);
    assert_eq!(g["correction_id"], text.as_str());
    assert!(text.starts_with("uc_") && text.len() == 29, "{text}");
    assert_eq!(
        UsageCorrectionId::parse_text(&text)
            .unwrap()
            .as_bytes()
            .to_vec(),
        c.correction_id
    );
    let m = meter::by_ordinal(MeterOrdinal(u16::try_from(c.meter_ordinal).unwrap())).unwrap();
    assert_eq!(g["interval_start_ms"].as_u64(), Some(CORRECTED));
    assert_eq!(c.interval_start_ms, CORRECTED, "the link (harness)");
    assert_eq!(g["meter"], m.id.as_str());
    assert_eq!(
        g["bucket_id"],
        BucketId::from_bytes(c.bucket_id.clone().try_into().unwrap())
            .unwrap()
            .to_text()
    );
    assert_eq!(g["principal_kind"], "principal");
    assert_eq!(
        g["principal_id"],
        PrincipalId::from_bytes(c.principal_id.clone().try_into().unwrap())
            .unwrap()
            .to_text()
    );
    assert_eq!(g["quantity"], c.quantity.as_str());
    assert!(v.get("corrections_truncated").is_none());
    // the corrected interval stays closed and final, its row as stored (the correction is not folded in)
    assert_eq!(answered_usage(&v), stored_usage(&rows, ns));
    assert!(
        row_states(&v)
            .iter()
            .any(|(st, state, p)| *st == CORRECTED && state == "closed_with_gaps" && !p)
    );
    // one 0x1B read, by the exact prefix of the window's one production-closed interval
    let nsid = NamespaceId::from_bytes(ns).unwrap();
    assert_eq!(
        *s.correction_prefixes.borrow(),
        vec![UsageCorrectionKey::prefix(&nsid, CORRECTED).to_vec()]
    );
    // the meter filter applies to corrections as to rows
    let other = CATALOGUE_V1
        .iter()
        .find(|r| r.ordinal != m.ordinal)
        .unwrap()
        .id
        .as_str();
    for (filter, n) in [(m.id.as_str(), 1), (other, 0)] {
        let req = request(tenant, ns, &window(&[("meter", filter)]));
        let s = store_over(&req, written.clone());
        let v = json(&route(&req, &s, LedgerInterval::DEVELOPMENT));
        assert_eq!(answered_ids(&v).len(), n, "{filter}");
    }
    // not production-closed: no correction read, the field absent
    let at = i64::try_from(T0 + 10 * MINUTE).unwrap();
    let not_closed = [
        ("open (no row)", None),
        (
            "closing",
            Some(status(interval_state::CLOSING, &[], false, ns, at)),
        ),
        (
            "development_clock",
            Some(status(
                interval_state::CLOSED_WITH_GAPS,
                &[close_reason::RECONCILIATION_NOT_RUN],
                true,
                ns,
                at,
            )),
        ),
    ];
    for (name, row) in not_closed {
        let mut s = store_over(&req, written.clone());
        match row {
            Some(st) => put_status(&mut s.rows, tenant, ns, CORRECTED, &st),
            None => {
                s.rows.remove(&status_key(tenant, ns, CORRECTED));
            }
        }
        let r = route(&req, &s, LedgerInterval::DEVELOPMENT);
        assert_eq!(r.status, 200, "{name}");
        let v = json(&r);
        assert!(v.get("corrections").is_none(), "{name}");
        assert!(s.correction_prefixes.borrow().is_empty(), "{name}");
    }
}

/// DENY (condition 2): another namespace's correction is never returned. A second namespace of the same tenant holds
/// its own correction of the same interval: each namespace's answer carries its own ID only, never the other's, and
/// every 0x1B prefix read names the dispatch's namespace; a stored row under this namespace's prefix whose value names
/// the other namespace fails the read (`ERR_INTERNAL`), never answered. (Another tenant's namespace is the concealed
/// not-found before any read: `s420c1_deny_another_tenants_namespace_under_your_path_is_concealed`.)
#[test]
fn s420_p2_5_deny_another_namespaces_correction_is_never_returned() {
    let written = corrections_written();
    let (rows, tenant, ns) = written.clone();
    let c = stored_corrections(&rows, tenant, ns).remove(0);
    let theirs_id = {
        let mut id = [0xEB; 16];
        id[1..3].copy_from_slice(&[0, 0]);
        id
    };
    let with_ns2 = |s: &mut Store| {
        s.owner.insert(NS2, tenant);
        put_status(&mut s.rows, tenant, NS2, CORRECTED, &closed(NS2));
        add_corrections(&mut s.rows, tenant, NS2, CORRECTED, &c, 0xEB, 1);
    };
    let mut theirs = c.clone();
    theirs.namespace_id = NS2.to_vec();
    theirs.correction_id = theirs_id.to_vec();
    for (own, mine, other) in [(ns, &c, &theirs), (NS2, &theirs, &c)] {
        let req = request(tenant, own, &window(&[]));
        let mut s = store_over(&req, written.clone());
        with_ns2(&mut s);
        let r = route(&req, &s, LedgerInterval::DEVELOPMENT);
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        assert_eq!(answered_ids(&json(&r)), vec![id_text(mine)]);
        assert!(!String::from_utf8_lossy(&r.body).contains(&id_text(other)));
        assert!(
            s.correction_prefixes
                .borrow()
                .iter()
                .all(|p| p.starts_with(&own))
        );
    }
    // a row misfiled under this namespace's prefix whose value names the other namespace: refused, never answered
    let req = request(tenant, ns, &window(&[]));
    let mut s = store_over(&req, written);
    with_ns2(&mut s);
    s.rows.insert(
        correction_key(tenant, ns, CORRECTED, theirs_id),
        (records::encode_usage_correction(&theirs).unwrap(), 9),
    );
    let r = route(&req, &s, LedgerInterval::DEVELOPMENT);
    assert_eq!((r.status, detail_code(&r).as_str()), (500, "ERR_INTERNAL"));
    assert!(!String::from_utf8_lossy(&r.body).contains(&id_text(&theirs)));
}

/// Condition 1: corrections ride the page that enters their interval, never a page of their own, and paging is
/// unchanged: `limit 1` gives the same pages of usage rows with and without the correction, the correction comes once,
/// on the page that carries the corrected interval's row, and no earlier page holds a later interval's row.
#[test]
fn s420_p2_5_corrections_ride_the_page_that_enters_their_interval() {
    let written = corrections_written();
    let (rows, tenant, ns) = written.clone();
    let text = id_text(&stored_corrections(&rows, tenant, ns)[0]);
    let with = all_pages(tenant, ns, &[("limit", "1")], |req| {
        store_over(req, written.clone())
    });
    let without = all_pages(tenant, ns, &[("limit", "1")], |req| {
        let mut s = store_over(req, written.clone());
        let header = KeyBuf::administrative(AdminScope::Tenant(tenant), FAMILY_CORRECTION)
            .unwrap()
            .as_bytes()
            .to_vec();
        s.rows.retain(|k, _| !k.starts_with(&header));
        s
    });
    let usage = |p: &[Page]| p.iter().map(|(u, _, _)| u.clone()).collect::<Vec<_>>();
    assert_eq!(usage(&with), usage(&without), "the pages of rows unchanged");
    assert!(without.iter().all(|(_, ids, t)| ids.is_empty() && !t));
    let carrying: Vec<_> = with.iter().filter(|(_, ids, _)| !ids.is_empty()).collect();
    assert_eq!(carrying.len(), 1, "the correction comes once");
    assert_eq!(carrying[0].1, vec![text]);
    assert!(
        carrying[0].0.iter().any(|(s, _, _)| *s == CORRECTED),
        "on the page of the corrected interval's row"
    );
    assert!(with.iter().all(|(_, _, t)| !t));
}

/// Condition 3: the per-page bound. One interval holding more than [`MAX_CORRECTIONS`] answers exactly that many,
/// `corrections_truncated`; exactly the bound answers all, untruncated; two intervals of 200 each: the first page
/// carries the first interval's whole set and ends before the second, the next page carries the second's: none lost,
/// none repeated, nothing truncated, and every page within the read budget.
#[test]
fn s420_p2_5_corrections_are_bounded_per_page_and_never_split() {
    let written = corrections_written();
    let (rows, tenant, ns) = written.clone();
    let c = stored_corrections(&rows, tenant, ns).remove(0);
    let req = request(tenant, ns, &window(&[]));
    for (extra, answered, truncated) in [
        (MAX_CORRECTIONS, MAX_CORRECTIONS, true),
        (MAX_CORRECTIONS - 1, MAX_CORRECTIONS, false),
    ] {
        let mut s = store_over(&req, written.clone());
        add_corrections(&mut s.rows, tenant, ns, CORRECTED, &c, 0xD1, extra);
        let r = route(&req, &s, LedgerInterval::DEVELOPMENT);
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        assert!(s.reads() <= MAX_CELL_READS + MAX_GAP_READS);
        let v = json(&r);
        let ids = answered_ids(&v);
        assert_eq!(ids.len(), answered, "{extra}");
        assert_eq!(ids.iter().collect::<BTreeSet<_>>().len(), answered);
        assert_eq!(
            v.get("corrections_truncated").is_some(),
            truncated,
            "{extra}"
        );
    }
    let second = T0 + 2 * MINUTE;
    let two = |req: &DispatchRequest| {
        let mut s = store_over(req, written.clone());
        add_corrections(&mut s.rows, tenant, ns, CORRECTED, &c, 0xD2, 199);
        put_status(&mut s.rows, tenant, ns, second, &closed(ns));
        add_corrections(&mut s.rows, tenant, ns, second, &c, 0xD3, 200);
        s
    };
    let pages = all_pages(tenant, ns, &[], two);
    assert_eq!(pages.len(), 2, "the second interval's set moves whole");
    assert_eq!(pages[0].1.len(), 200);
    assert_eq!(pages[1].1.len(), 200);
    assert!(pages.iter().all(|(_, _, t)| !t));
    let stored: BTreeSet<String> = {
        let s = two(&req);
        stored_corrections(&s.rows, tenant, ns)
            .iter()
            .map(id_text)
            .collect()
    };
    let got: Vec<String> = pages.iter().flat_map(|(_, ids, _)| ids.clone()).collect();
    assert_eq!(got.len(), 400, "none repeated");
    assert_eq!(got.into_iter().collect::<BTreeSet<_>>(), stored);
    let rows_paged: Vec<_> = pages.iter().flat_map(|(u, _, _)| u.clone()).collect();
    assert_eq!(rows_paged, stored_usage(&rows, ns), "the rows unchanged");
}
