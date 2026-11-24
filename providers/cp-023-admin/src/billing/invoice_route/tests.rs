//! S4.20 P3: the invoice routes over a stand-in storage (module docs of `invoice_route`), unit parts of CT-BIL-17
//! (preconditions refused with their codes, and met), CT-BIL-18 (same-key replays, gap-free numbers under a refused and
//! a concurrent finalize), CT-BIL-42 (a development-labelled invoice is refused production finalization) and the
//! INV-BIL-08/-09/-17, INV-AUZ-17 and INV-ERR-24 deny and allow pairs.
//!
//! The stand-in emulates storage's ROUTE rows (`services/nv-stx-storage/src/scc_metadata/provider_records.rs` and
//! `route_audit.rs`): `records.read` by key (absent keys skipped, or answered as explicit absent rows) and by prefix in
//! key order with `next`; `records.commit` reads the actor's idempotency record of the key fingerprint first (the same
//! binding digest and route replays the stored outcome writing nothing, another is `ERR_IDEMPOTENCY_KEY_REUSED`), a
//! commit of no writes is the replay probe, and otherwise every write applies atomically (insert: absent; replace: at
//! the stored revision; else `MD_CONFLICT`, nothing applied), with storage's transition check (one Invoice write: a
//! Draft insert at revision 1, or a compare-and-set to Finalized whose record is this dispatch's actor and key). Every
//! nested request is checked against the open dispatch, as the agent's inner-hop check does.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::sync::Mutex;

use nv_stx_billing::records::{
    GapRecord, IntervalUsage, close_reason, gap_reason, interval_state, invoice_state,
};
use nv_stx_billing::{Money, ledger::CLOSING_GRACE_MS};
use nv_stx_locks::time::{QualifiedNow, TimeEvidenceId, UnixMillis};
use nv_stx_metadata::records::idempotency::idem_key_of;
use nv_stx_metadata::value::decode_value;
use nv_stx_mgmt_api::dispatch::{
    IdempotencyBinding, LentIds, PrincipalContext, ScopeKind, ScopeRef,
};
use nv_stx_mgmt_api::provider_records::RecordRow;
use nv_stx_types::generation::TimePolicyGeneration;
use nv_stx_types::id::{AdjustmentId, NodeId};

use super::*;
use crate::billing::model::rating::interface::AdjustmentInput;

const H: i64 = LEDGER_INTERVAL_MS;
/// 1 October 2026 00:00 UTC, hour-aligned.
const P0: i64 = 1_790_812_800_000;
/// The storage read time of a finalize: 1 October 2026 03:00 UTC.
const NOW: i64 = P0 + 3 * H;
/// Tenant A, its namespace and a second namespace of it; tenant B.
const TA: [u8; 16] = [0x11; 16];
const NS: [u8; 16] = [0x3A; 16];
const NS2: [u8; 16] = [0x3B; 16];
const TB: [u8; 16] = [0x22; 16];
/// The super administrator (system home).
const SUPER: [u8; 16] = [0x9A; 16];
const CLUSTER: [u8; 16] = [0x0C; 16];
const PSG: u64 = 7;
const DEV_EPOCH: u64 = 3;
const DEADLINE: u64 = 1_900_000_000_000;
/// Invoice IDs the agent lends.
const IA: [u8; 16] = [0xA1; 16];
const IB: [u8; 16] = [0xB2; 16];
const IC: [u8; 16] = [0xC3; 16];
/// Request IDs.
const RID: [u8; 16] = [0x41; 16];
const RID_B: [u8; 16] = [0x42; 16];
/// (S4.20 P4a) The BillingDocument family a finalized invoice's get scans.
const FAMILY_DOCUMENT: u8 = 0x1E;

thread_local! {
    /// (S4.20 P4b1) The rate version `builtin_rate_version` answers on this test thread (`None`: the built-in one), so
    /// a test can rate a draft to more lines than the one built-in price gives.
    pub(super) static RATE_VERSION: std::cell::RefCell<Option<RatePlanVersion>> =
        const { std::cell::RefCell::new(None) };
}

// ---- the stand-in storage -----------------------------------------------------------------------------------------

/// The actor's idempotency record of one key fingerprint (storage's namespace `0x0B` row).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Idem {
    digest: Vec<u8>,
    operation: &'static str,
    invoice: Vec<u8>,
    audit: Vec<u8>,
}

/// One nested call the stand-in saw.
#[derive(Clone, Debug)]
struct Call {
    request_id: Vec<u8>,
    operation: String,
    body: Vec<u8>,
}

type Hook = Box<dyn FnOnce(&Stand)>;

/// Whole key -> (body, revision).
type Rows = BTreeMap<Vec<u8>, (Vec<u8>, u64)>;
/// (actor, key fingerprint) -> record.
type IdemRecords = BTreeMap<(Vec<u8>, [u8; 8]), Idem>;
/// One `fn` setting up a refusal case.
type Setup = fn(&Stand);

#[derive(Default)]
struct Stand {
    /// Whole key -> (body, revision).
    rows: Mutex<Rows>,
    /// (actor, key fingerprint) -> record.
    idem: Mutex<IdemRecords>,
    /// Every nested call, in order.
    log: Mutex<Vec<Call>>,
    /// The open dispatches (the innermost last): what each nested call must carry.
    outer: Mutex<Vec<DispatchRequest>>,
    /// The read time every read answers.
    read_time: Mutex<Option<ConsumerReadTime>>,
    /// Point reads answer explicit absent rows (storage's C1 amendment form) instead of skipping absent keys.
    absent_rows: bool,
    /// Run once before the next commit with writes is applied (a concurrent dispatch).
    hook: Mutex<Option<Hook>>,
    audits: Mutex<u8>,
}

fn ok_json<T: Serialize>(v: &T) -> Forwarded {
    Forwarded::Answered(DispatchResponse {
        status: 200,
        body: serde_json::to_vec(v).unwrap(),
        etag_revision: None,
        audit_ref: Vec::new(),
    })
}

fn refused(code: ErrorCode, rid: &[u8]) -> Forwarded {
    let rid = <[u8; 16]>::try_from(rid).unwrap();
    Forwarded::Answered(dispatch::problem_response(code, &rid).unwrap())
}

/// The administrative header of `family` read on tenant `t`'s chain (BillingSystem is system-scoped).
fn header(t: [u8; 16], family: u8) -> Vec<u8> {
    let scope = if family == FAMILY_SYSTEM {
        AdminScope::System
    } else {
        AdminScope::Tenant(t)
    };
    KeyBuf::administrative(scope, family)
        .unwrap()
        .as_bytes()
        .to_vec()
}

impl MetadataForward for Stand {
    fn forward(&self, r: &DispatchRequest) -> Forwarded {
        let outer = self
            .outer
            .lock()
            .unwrap()
            .last()
            .cloned()
            .expect("a nested call outside any dispatch");
        // the agent's inner-hop check: the open dispatch's request ID, fields 4, 9, 14, chain and deadline; no field 3,
        // 8, 13 or 16
        assert_eq!(r.request_id, outer.request_id, "the dispatch's request ID");
        assert_eq!(r.principal, outer.principal, "field 4");
        assert_eq!(r.idempotency, outer.idempotency, "field 9");
        assert_eq!(r.principal_state_generation, PSG, "field 14");
        assert_eq!(r.target_chain, outer.target_chain, "the chain");
        assert_eq!(r.deadline_unix_ms, outer.deadline_unix_ms, "the deadline");
        assert!(r.authority.is_none(), "no field 3 on an inner hop");
        assert!(r.lent_ids.is_empty(), "no field 16 on an inner hop");
        assert!(r.if_match.is_none() && r.development_epoch == 0 && r.path_params.is_empty());
        assert!(r.kms_admin.is_none() && r.query.is_empty());
        self.log.lock().unwrap().push(Call {
            request_id: r.request_id.clone(),
            operation: r.operation.clone(),
            body: r.body.clone(),
        });
        let t: [u8; 16] = r.target_chain[0].id.clone().try_into().unwrap();
        let n: [u8; 16] = r.target_chain[1].id.clone().try_into().unwrap();
        match r.operation.as_str() {
            OPERATION_RECORDS_READ => ok_json(&self.read(t, n, r)),
            OPERATION_RECORDS_COMMIT => self.commit(t, n, r),
            other => panic!("an operation outside the invoice routes': {other}"),
        }
    }
}

impl Stand {
    fn new() -> Self {
        Self::default()
    }

    fn read(&self, t: [u8; 16], n: [u8; 16], r: &DispatchRequest) -> RecordsReadAnswer {
        let b: RecordsRead = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(unhex(&b.namespace_id).unwrap(), n, "the chain's namespace");
        assert!(b.limit >= 1);
        let h = header(t, b.family);
        let rows = self.rows.lock().unwrap();
        let read_time = self.read_time.lock().unwrap().clone();
        if let Some(keys) = b.keys {
            assert!(
                matches!(
                    b.family,
                    FAMILY_INVOICE | FAMILY_SYSTEM | FAMILY_STATUS | FAMILY_PAGE
                ),
                "a point read of family {:#x}",
                b.family
            );
            // storage's MAX_RECORDS_READ
            assert!(keys.len() <= 256, "a point read of more than 256 keys");
            assert!(b.prefix.is_none() && b.after.is_none());
            assert!(keys.len() <= usize::try_from(b.limit).unwrap());
            let mut out = Vec::new();
            for s in &keys {
                let whole = [h.clone(), unhex(s).unwrap()].concat();
                match rows.get(&whole) {
                    Some((body, rev)) => out.push(RecordRow {
                        key: s.clone(),
                        value: hex(body),
                        revision: *rev,
                        absent: false,
                    }),
                    None if self.absent_rows => out.push(RecordRow {
                        key: s.clone(),
                        value: String::new(),
                        revision: 0,
                        absent: true,
                    }),
                    None => {}
                }
            }
            return RecordsReadAnswer {
                rows: out,
                next: None,
                read_time,
            };
        }
        // (S4.20 P4a) the get of a finalized invoice scans its BillingDocuments: (S4.20 P4b1) the invoice's own prefix
        // `doc_kind ‖ invoice_id` (storage's rule for 0x1E)
        // (S4.20 P4b2) kind 1 too: a draft's re-rating reads its adjustments
        let doc_prefix = |p: &[u8]| p.len() == 17 && matches!(p[0], 1..=3) && p[1..] != [0; 16];
        assert!(
            matches!(b.family, FAMILY_USAGE | FAMILY_GAP)
                || (b.family == FAMILY_DOCUMENT
                    && doc_prefix(&unhex(b.prefix.as_deref().unwrap()).unwrap())),
            "a prefix read of family {:#x}",
            b.family
        );
        let prefix = [h.clone(), unhex(b.prefix.as_deref().unwrap()).unwrap()].concat();
        let after = b.after.map(|a| [h.clone(), unhex(&a).unwrap()].concat());
        let limit = usize::try_from(b.limit).unwrap();
        let all: Vec<_> = rows
            .iter()
            .filter(|(k, _)| k.starts_with(&prefix) && after.as_ref().is_none_or(|a| *k > a))
            .collect();
        let out: Vec<RecordRow> = all
            .iter()
            .take(limit)
            .map(|(k, (body, rev))| RecordRow {
                key: hex(&k[h.len()..]),
                value: hex(body),
                revision: *rev,
                absent: false,
            })
            .collect();
        let next = (all.len() > limit).then(|| out.last().unwrap().key.clone());
        RecordsReadAnswer {
            rows: out,
            next,
            read_time,
        }
    }

    fn commit(&self, t: [u8; 16], n: [u8; 16], r: &DispatchRequest) -> Forwarded {
        let c: RecordsCommit = serde_json::from_slice(&r.body).unwrap();
        assert!(c.ack.is_none(), "a route commit carries no ack");
        // nothing a route writes goes unaudited: fields 4 and 9 are required
        let binding = r
            .idempotency
            .as_ref()
            .expect("a route commit carries field 9");
        let fp = binding.fingerprint().expect("a well-formed binding");
        let actor = r.principal.as_ref().unwrap().principal_id.clone();
        // every write: a whole key of its family and scope, a whole SEAM-03 value of the family's schema
        let mut writes = Vec::new();
        for w in &c.writes {
            let key = unhex(&w.key).unwrap();
            let (kh, _) = validate_key(&key).unwrap();
            assert_eq!(kh.family, w.family);
            let want_scope = if w.family == FAMILY_SYSTEM {
                AdminScope::System
            } else {
                AdminScope::Tenant(t)
            };
            assert_eq!(kh.admin_scope, Some(want_scope), "the write's key scope");
            let v = decode_value(&kh, &unhex(&w.value).unwrap(), &[]).unwrap();
            let schema = match w.family {
                FAMILY_INVOICE => INVOICE_SCHEMA_ID,
                FAMILY_SYSTEM => BILLING_SYSTEM_SCHEMA_ID,
                FAMILY_PAGE => INVOICE_INPUT_PAGE_SCHEMA_ID,
                f => panic!("a route write of family {f:#x}"),
            };
            assert_eq!(v.header.schema_id, schema);
            writes.push((key, v.body, w.kind, w.expected_revision));
        }
        let pages: Vec<_> = writes
            .iter()
            .filter(|w| validate_key(&w.0).unwrap().0.family == FAMILY_PAGE)
            .collect();
        // storage's transition check (route_audit::check_route_commit)
        let invoices: Vec<_> = writes
            .iter()
            .filter(|w| validate_key(&w.0).unwrap().0.family == FAMILY_INVOICE)
            .collect();
        let counters: Vec<_> = writes
            .iter()
            .filter(|w| validate_key(&w.0).unwrap().0.family == FAMILY_SYSTEM)
            .collect();
        assert!(
            writes.is_empty() || invoices.len() == 1,
            "a route commit names exactly one Invoice write"
        );
        // a replay probe (no writes) is the outer route's own
        let outer_op = match self
            .outer
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .operation
            .as_str()
        {
            CREATE_OPERATION => CREATE_OPERATION,
            DISCARD_OPERATION => DISCARD_OPERATION,
            _ => FINALIZE_OPERATION,
        };
        let (operation, invoice_id) = match invoices.first() {
            None => (outer_op, Vec::new()),
            Some((_, body, kind, _)) => {
                let inv = records::decode_invoice(body).unwrap();
                assert_eq!(
                    inv.namespace().unwrap(),
                    Some(n),
                    "the invoice names the chain's namespace"
                );
                assert_eq!(inv.tenant_id, t.to_vec());
                match (kind, inv.state) {
                    (WriteKind::Insert, invoice_state::DRAFT) => {
                        assert!(inv.revision == 1 && inv.finalization.is_none());
                        assert!(
                            inv.period_end_ms > inv.period_start_ms && inv.period_start_ms >= 0
                        );
                        assert!(
                            counters.is_empty() && pages.is_empty(),
                            "a Drafted commit carries no 0x1F or 0x1D write"
                        );
                        (CREATE_OPERATION, inv.invoice_id)
                    }
                    // (S4.20 P4b1) storage's Discarded transition: a compare-and-set of a draft, nothing else
                    (WriteKind::Replace, invoice_state::DISCARDED) => {
                        assert!(inv.revision >= 2 && inv.finalization.is_none());
                        assert!(
                            writes.len() == 1,
                            "a Discarded commit carries the invoice only"
                        );
                        (DISCARD_OPERATION, inv.invoice_id)
                    }
                    (WriteKind::Replace, invoice_state::FINALIZED) => {
                        let f = inv.finalization.as_ref().unwrap();
                        assert!(inv.revision >= 2);
                        assert!(f.seq >= 1 && (1..=64).contains(&f.number.len()));
                        assert_eq!(f.inputs_digest.len(), 32);
                        // the number's counter, in the same transaction
                        assert_eq!(
                            counters.len(),
                            1,
                            "a Finalized commit carries one 0x1F write"
                        );
                        let c = records::decode_billing_system(&counters[0].1).unwrap();
                        assert_eq!(c.key, [&t[..], f.prefix.as_bytes()].concat());
                        assert_eq!(c.last_number, f.seq, "the counter is the number's");
                        assert_eq!(
                            f.actor, actor,
                            "the FinalizationRecord's actor is this dispatch's"
                        );
                        assert_eq!(
                            f.idempotency_key,
                            idem_key_of(&fp),
                            "the FinalizationRecord's key is this dispatch's fingerprint"
                        );
                        // (S4.20 P4b1) storage's page bound: exactly input_pages inserts of this invoice, pages
                        // 0..input_pages each once, each body its key's and at most 60 KiB
                        assert_eq!(
                            pages.len(),
                            usize::try_from(f.input_pages).unwrap(),
                            "the finalization's pages"
                        );
                        assert!(f.input_pages >= 1, "every finalize writes a page");
                        let mut seen = Vec::new();
                        for (key, body, kind, expected) in &pages {
                            assert!(
                                *kind == WriteKind::Insert && expected.is_none(),
                                "insert-only"
                            );
                            assert!(body.len() <= records::MAX_INPUT_PAGE_BYTES);
                            let p = records::decode_invoice_input_page(body).unwrap();
                            assert_eq!(p.tenant_id, t.to_vec());
                            assert_eq!(p.invoice_id, inv.invoice_id);
                            let k = page_key_of(
                                t,
                                inv.invoice_id.as_slice().try_into().unwrap(),
                                p.page,
                            );
                            assert_eq!(*key, k, "the body names its key");
                            seen.push(p.page);
                        }
                        seen.sort_unstable();
                        assert_eq!(
                            seen,
                            (0..f.input_pages).collect::<Vec<_>>(),
                            "contiguous from 0"
                        );
                        (FINALIZE_OPERATION, inv.invoice_id)
                    }
                    other => panic!("an unaudited transition {other:?}"),
                }
            }
        };
        if !writes.is_empty() {
            let hook = self.hook.lock().unwrap().take();
            if let Some(h) = hook {
                h(self);
            }
        }
        // SEAM-20 INV-ERR-24: the actor's record under the key first; a replay writes nothing
        let mut idem = self.idem.lock().unwrap();
        if let Some(rec) = idem.get(&(actor.clone(), fp)) {
            if rec.digest != binding.binding_digest || rec.operation != operation {
                return refused(err::ERR_IDEMPOTENCY_KEY_REUSED, &r.request_id);
            }
            return ok_json(&CommitAnswer {
                written: 0,
                acked_order: None,
                audit_ref: Some(hex(&rec.audit)),
                replayed_resource: Some(hex(&rec.invoice)),
            });
        }
        if writes.is_empty() {
            return ok_json(&CommitAnswer {
                written: 0,
                acked_order: None,
                audit_ref: None,
                replayed_resource: None,
            });
        }
        let mut rows = self.rows.lock().unwrap();
        for (key, _, kind, expected) in &writes {
            let fine = match kind {
                WriteKind::Insert => expected.is_none() && !rows.contains_key(key),
                WriteKind::Replace => {
                    rows.get(key).map(|(_, rev)| *rev) == *expected && expected.is_some()
                }
                WriteKind::Put => panic!("an unconditional put"),
            };
            if !fine {
                return refused(nv_stx_errors::md::MD_CONFLICT, &r.request_id);
            }
        }
        for (key, body, _, _) in &writes {
            let rev = rows.get(key).map_or(1, |(_, rev)| rev + 1);
            rows.insert(key.clone(), (body.clone(), rev));
        }
        let mut n_audit = self.audits.lock().unwrap();
        *n_audit += 1;
        let audit = vec![0xAD, *n_audit, 0x5E, 0x18];
        idem.insert(
            (actor, fp),
            Idem {
                digest: binding.binding_digest.clone(),
                operation,
                invoice: invoice_id,
                audit: audit.clone(),
            },
        );
        ok_json(&CommitAnswer {
            written: u32::try_from(writes.len()).unwrap(),
            acked_order: None,
            audit_ref: Some(hex(&audit)),
            replayed_resource: None,
        })
    }

    fn snapshot(&self) -> Rows {
        self.rows.lock().unwrap().clone()
    }

    fn calls(&self) -> Vec<Call> {
        self.log.lock().unwrap().clone()
    }

    fn clear_log(&self) {
        self.log.lock().unwrap().clear();
    }

    /// The commits of request `rid`, decoded.
    fn commits(&self, rid: [u8; 16]) -> Vec<RecordsCommit> {
        self.calls()
            .iter()
            .filter(|c| c.operation == OPERATION_RECORDS_COMMIT && c.request_id == rid)
            .map(|c| serde_json::from_slice(&c.body).unwrap())
            .collect()
    }

    fn set_time(&self, t: Option<ConsumerReadTime>) {
        *self.read_time.lock().unwrap() = t;
    }

    fn put(&self, key: Vec<u8>, body: Vec<u8>) {
        self.rows.lock().unwrap().insert(key, (body, 1));
    }
}

/// The dispatch's answer over `s`, with `req` the open dispatch its nested calls are checked against.
fn run(s: &Stand, req: &DispatchRequest) -> DispatchResponse {
    s.outer.lock().unwrap().push(req.clone());
    let r = route(req, s);
    s.outer.lock().unwrap().pop();
    r
}

// ---- fixtures -----------------------------------------------------------------------------------------------------

fn key(scope: AdminScope, family: u8, build: impl FnOnce(&mut KeyBuf)) -> Vec<u8> {
    let mut k = KeyBuf::administrative(scope, family).unwrap();
    build(&mut k);
    k.as_bytes().to_vec()
}

fn status_key(ns: [u8; 16], start: i64) -> Vec<u8> {
    key(AdminScope::Tenant(TA), FAMILY_STATUS, |k| {
        k.id(&ns).unwrap().u64(u64::try_from(start).unwrap());
    })
}

fn invoice_key_of(t: [u8; 16], id: [u8; 16]) -> Vec<u8> {
    key(AdminScope::Tenant(t), FAMILY_INVOICE, |k| {
        k.id(&id).unwrap();
    })
}

/// (S4.20 P4b1) An input page's key: tenant header ‖ 0x1D ‖ invoice ‖ page:u32.
fn page_key_of(t: [u8; 16], id: [u8; 16], page: u32) -> Vec<u8> {
    key(AdminScope::Tenant(t), FAMILY_PAGE, |k| {
        k.id(&id).unwrap().u32(page);
    })
}

/// The tenant's counter key: System header ‖ 0x1F ‖ kind 1 ‖ esc(tenant ‖ "INV").
fn counter_key_of(t: [u8; 16]) -> Vec<u8> {
    key(AdminScope::System, FAMILY_SYSTEM, |k| {
        k.u8(1).esc(&[&t[..], b"INV"].concat());
    })
}

fn reads_ordinal() -> u16 {
    meter::by_id("requests.read").unwrap().ordinal.0
}

/// An IntervalStatus row of `ns` for the hour at `start` in `state` (time quality 3 TestClock with the development
/// clock label, or 1 Qualified).
fn status(ns: [u8; 16], start: i64, state: u32, development: bool) -> IntervalStatus {
    let closed = matches!(
        state,
        interval_state::CLOSED | interval_state::CLOSED_WITH_GAPS
    );
    IntervalStatus {
        state,
        reasons: if state == interval_state::CLOSED_WITH_GAPS {
            vec![close_reason::GAP]
        } else {
            Vec::new()
        },
        barrier_time_ms: start + H + CLOSING_GRACE_MS,
        time_quality: if development { 3 } else { 1 },
        evidence_unqualified: false,
        development_clock: development,
        development_interval: false,
        closed_at_ms: if closed {
            start + H + CLOSING_GRACE_MS + 1
        } else {
            0
        },
        namespace_id: ns.to_vec(),
    }
}

fn put_status(s: &Stand, ns: [u8; 16], st: &IntervalStatus, start: i64) {
    s.put(
        status_key(ns, start),
        records::encode_interval_status(st).unwrap(),
    );
}

/// An IntervalUsage row of `requests.read` in the hour at `start`, attributed to `bucket`.
fn put_usage(s: &Stand, ns: [u8; 16], start: i64, bucket: u8, quantity: i128) {
    let k = key(AdminScope::Tenant(TA), FAMILY_USAGE, |k| {
        k.u64(u64::try_from(start).unwrap()).u16(reads_ordinal());
        k.id(&ns)
            .unwrap()
            .id_or_zero(Some(&[bucket; 16]))
            .unwrap()
            .u8(0)
            .id_or_zero(None)
            .unwrap();
    });
    let body = records::encode_interval_usage(&IntervalUsage {
        quantity: quantity.to_string(),
        level_delta: 0,
    })
    .unwrap();
    s.put(k, body);
}

/// A GapRecord of `ns` (metering disabled) from `from_ms` to `to_ms`.
fn put_gap(s: &Stand, ns: [u8; 16], id: u8, from_ms: i64, to_ms: i64) {
    let k = key(AdminScope::Tenant(TA), FAMILY_GAP, |k| {
        k.id(&ns).unwrap().id(&[id; 16]).unwrap();
    });
    let body = records::encode_gap_record(&GapRecord {
        reason: gap_reason::METERING_DISABLED,
        from_ms,
        to_ms,
        reset_seen: false,
        producer_id: Vec::new(),
        boot_epoch: 0,
    })
    .unwrap();
    s.put(k, body);
}

/// Two closed hours from P0 of 1,000,000 reads (two buckets, 600,000 + 400,000) and 500,000 reads, in `ns`.
fn seed_closed(s: &Stand, ns: [u8; 16], development: bool) {
    for k in 0..2 {
        put_status(
            s,
            ns,
            &status(ns, P0 + k * H, interval_state::CLOSED, development),
            P0 + k * H,
        );
    }
    put_usage(s, ns, P0, 0xB1, 600_000);
    put_usage(s, ns, P0, 0xB2, 400_000);
    put_usage(s, ns, P0 + H, 0xB1, 500_000);
}

/// The storage read time at `lower` (upper 250 ms later), as a ROUTE read carries it.
fn rt(lower: i64, quality: TimeQuality, development: bool) -> ConsumerReadTime {
    let now = QualifiedNow::new(
        UnixMillis::from_millis(lower),
        UnixMillis::from_millis(lower + 250),
        TimePolicyGeneration::new(1).unwrap(),
        TimeEvidenceId::new(1).unwrap(),
        NodeId::from_bytes([0x5C; 16]).unwrap(),
    )
    .unwrap();
    let (bytes, code, dev) = ReadTime::sampled(now, quality, development)
        .unwrap()
        .to_wire();
    ConsumerReadTime {
        qualified_now: hex(&bytes),
        quality: code,
        development: dev,
    }
}

fn test_clock(s: &Stand) {
    s.set_time(Some(rt(NOW, TimeQuality::TestClock, true)));
}

fn principal(home: &[u8]) -> PrincipalContext {
    PrincipalContext {
        principal_id: SUPER.to_vec(),
        kind: dispatch::PrincipalKind::LocalUser as i32,
        home_tenant_id: home.to_vec(),
        credential_id: vec![0x6C; 16],
        credential_generation: 1,
        authority: Some(dispatch::AuthorityScope {
            kind: dispatch::AuthorityKind::Cluster as i32,
            id: CLUSTER.to_vec(),
        }),
    }
}

/// An idempotency binding: fingerprint `fp` repeated, digest `digest` repeated.
fn binding(fp: u8, digest: u8) -> IdempotencyBinding {
    IdempotencyBinding {
        key_fingerprint: vec![fp; 8],
        binding_digest: vec![digest; 32],
        actor_key_digest: vec![0xAC; 32],
    }
}

/// The route's dispatch as the agent builds it for a super administrator: chain `[t, n]`, field 3, 4, 13 and 14.
fn base(op: &str, rid: [u8; 16], t: [u8; 16], n: [u8; 16]) -> DispatchRequest {
    let sref = |kind: ScopeKind, id: [u8; 16]| ScopeRef {
        kind: kind as i32,
        id: id.to_vec(),
    };
    DispatchRequest {
        request_id: rid.to_vec(),
        operation: op.to_owned(),
        target_chain: vec![sref(ScopeKind::Tenant, t), sref(ScopeKind::Namespace, n)],
        deadline_unix_ms: DEADLINE,
        authority: Some(dispatch::AuthorityScope {
            kind: dispatch::AuthorityKind::Cluster as i32,
            id: CLUSTER.to_vec(),
        }),
        principal: Some(principal(&[])),
        principal_state_generation: PSG,
        development_epoch: DEV_EPOCH,
        ..DispatchRequest::default()
    }
}

fn draft_body(ns: [u8; 16], p0: i64, p1: i64) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "namespace_id": NamespaceId::from_bytes(ns).unwrap().to_text(),
        "period_start_ms": p0.to_string(),
        "period_end_ms": p1.to_string(),
    }))
    .unwrap()
}

/// A draft over the two hours from P0, lent `lent`, under key `(fp, digest)`.
fn create_req(t: [u8; 16], n: [u8; 16], lent: [u8; 16], fp: u8, digest: u8) -> DispatchRequest {
    DispatchRequest {
        body: draft_body(n, P0, P0 + 2 * H),
        idempotency: Some(binding(fp, digest)),
        lent_ids: vec![LentIds {
            kind: u32::from(<InvoiceKind as IdKind>::KIND_CODE),
            ids: vec![lent.to_vec()],
        }],
        ..base(CREATE_OPERATION, RID, t, n)
    }
}

fn param(id: [u8; 16]) -> Vec<dispatch::PathParam> {
    vec![dispatch::PathParam {
        name: PARAM_INVOICE_ID.to_owned(),
        value: InvoiceId::from_bytes(id).unwrap().to_text(),
    }]
}

fn get_req(t: [u8; 16], n: [u8; 16], id: [u8; 16]) -> DispatchRequest {
    DispatchRequest {
        path_params: param(id),
        ..base(GET_OPERATION, RID, t, n)
    }
}

fn finalize_req(
    t: [u8; 16],
    n: [u8; 16],
    id: [u8; 16],
    if_match: Option<u64>,
    fp: u8,
    digest: u8,
) -> DispatchRequest {
    DispatchRequest {
        body: b"{}".to_vec(),
        path_params: param(id),
        if_match,
        idempotency: Some(binding(fp, digest)),
        ..base(FINALIZE_OPERATION, RID, t, n)
    }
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

/// `r` refuses with `code`, at the status the registry gives the code.
fn assert_refused(r: &DispatchResponse, code: ErrorCode, what: &str) {
    let want = dispatch::problem_response(code, &RID).unwrap();
    assert_eq!(
        r.status,
        want.status,
        "{what}: {}",
        String::from_utf8_lossy(&r.body)
    );
    assert_eq!(json(r)["code"], json(&want)["code"], "{what}");
    assert_eq!(json(r)["detail_code"], json(&want)["detail_code"], "{what}");
    assert!(
        r.etag_revision.is_none() && r.audit_ref.is_empty(),
        "{what}"
    );
}

/// `r` is the concealed not-found (no detail code).
fn assert_concealed(r: &DispatchResponse, what: &str) {
    assert_eq!(
        r.status,
        404,
        "{what}: {}",
        String::from_utf8_lossy(&r.body)
    );
    assert!(
        json(r).get("detail_code").is_none(),
        "{what}: a concealed refusal never names itself"
    );
}

fn commit_count(s: &Stand) -> usize {
    s.calls()
        .iter()
        .filter(|c| c.operation == OPERATION_RECORDS_COMMIT)
        .count()
}

/// Drafts invoice `lent` over the closed fixture under key `fp` (digest `fp`) and returns the 201.
fn drafted(s: &Stand, lent: [u8; 16], fp: u8) -> DispatchResponse {
    let r = run(s, &create_req(TA, NS, lent, fp, fp));
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    r
}

/// The stored invoice `id` of tenant A, decoded.
fn stored(s: &Stand, id: [u8; 16]) -> (records::Invoice, u64) {
    let (body, rev) = s.rows.lock().unwrap()[&invoice_key_of(TA, id)].clone();
    (records::decode_invoice(&body).unwrap(), rev)
}

fn stored_counter(s: &Stand) -> Option<(BillingSystem, u64)> {
    s.rows
        .lock()
        .unwrap()
        .get(&counter_key_of(TA))
        .map(|(b, rev)| (records::decode_billing_system(b).unwrap(), *rev))
}

/// Rewrites the stored invoice `id`'s body with `edit`.
fn edit_stored(s: &Stand, id: [u8; 16], edit: impl FnOnce(&mut records::Invoice)) {
    let k = invoice_key_of(TA, id);
    let mut rows = s.rows.lock().unwrap();
    let (body, rev) = rows[&k].clone();
    let mut inv = records::decode_invoice(&body).unwrap();
    edit(&mut inv);
    rows.insert(k, (records::encode_invoice(&inv).unwrap(), rev));
}

// ---- ALLOW --------------------------------------------------------------------------------------------------------

/// ALLOW 1 (CT-BIL-17 draft, INV-BIL-09): a super administrator drafts over two closed development-clock hours; the
/// answer is the BillingInvoiceView at revision 1 under the lent ID, priced from the built-in version (1,500,000
/// `requests.read` at 0.0004 USD per pricing unit of 1,000 reads = 0.6 USD, as model/invoice/tests.rs computes), with
/// the ETag and the commit's AuditRef; the one commit is one 0x1C insert keyed by the lent ID.
#[test]
fn s420p3_allow_a_super_admin_drafts_over_closed_intervals() {
    let s = Stand::new();
    seed_closed(&s, NS, true);
    let r = drafted(&s, IA, 1);
    let v = json(&r);
    assert_eq!(v["state"], "draft");
    assert_eq!(v["revision"], "1");
    assert_eq!(
        v["invoice_id"],
        InvoiceId::from_bytes(IA).unwrap().to_text()
    );
    assert_eq!(v["tenant_id"], TenantId::from_bytes(TA).unwrap().to_text());
    assert_eq!(
        v["namespace_id"],
        NamespaceId::from_bytes(NS).unwrap().to_text()
    );
    assert_eq!(
        (v["period_start_ms"].as_str(), v["period_end_ms"].as_str()),
        (
            Some(P0.to_string().as_str()),
            Some((P0 + 2 * H).to_string().as_str())
        )
    );
    assert_eq!(v["currency"], "USD");
    assert_eq!(
        v["labels"]["development_clock"], true,
        "a test-clock closure labels the invoice"
    );
    assert!(v.get("finalization").is_none());
    let lines = v["lines"].as_array().unwrap();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["kind"], "usage");
    assert_eq!(lines[0]["meter"], "requests.read");
    assert_eq!(lines[0]["quantity_base_units"], "1500000");
    assert_eq!(lines[0]["unit_price"], "0.0004");
    assert_eq!(lines[0]["amount"], "0.6");
    assert_eq!(
        (v["subtotal"].as_str(), v["total"].as_str()),
        (Some("0.6"), Some("0.6"))
    );
    assert_eq!(r.etag_revision, Some(1));
    assert!(
        !r.audit_ref.is_empty(),
        "acknowledged after storage's audit row"
    );
    let commits = s.commits(RID);
    assert_eq!(commits.len(), 1);
    let w = &commits[0].writes;
    assert_eq!(w.len(), 1);
    assert_eq!(
        (w[0].family, w[0].kind, w[0].expected_revision),
        (FAMILY_INVOICE, WriteKind::Insert, None)
    );
    assert_eq!(
        unhex(&w[0].key).unwrap(),
        invoice_key_of(TA, IA),
        "the lent ID's key"
    );
    let (inv, rev) = stored(&s, IA);
    assert_eq!(
        (inv.invoice_id, inv.state, rev),
        (IA.to_vec(), invoice_state::DRAFT, 1)
    );
}

/// ALLOW 2 and 3 (CT-BIL-17/18): the GET answers the create's bytes; a finalize at If-Match 1 in development mode on the
/// test clock numbers the invoice INV-2026-000001 in ONE commit (the 0x1C compare-and-set at the stored revision and the
/// counter's insert, last_number 1); the GET afterwards answers the finalize's bytes.
#[test]
fn s420p3_allow_get_reads_back_and_finalize_numbers_the_first_invoice() {
    let s = Stand::new();
    seed_closed(&s, NS, true);
    let created = drafted(&s, IA, 1);
    s.clear_log();
    let g = run(&s, &get_req(TA, NS, IA));
    assert_eq!(g.status, 200, "{}", String::from_utf8_lossy(&g.body));
    assert_eq!(
        g.body, created.body,
        "the stored record answers the create's bytes"
    );
    assert_eq!(g.etag_revision, Some(1));
    assert!(g.audit_ref.is_empty(), "a read has no audit reference");
    assert_eq!(commit_count(&s), 0);

    test_clock(&s);
    s.clear_log();
    let f = run(&s, &finalize_req(TA, NS, IA, Some(1), 2, 2));
    assert_eq!(f.status, 200, "{}", String::from_utf8_lossy(&f.body));
    let v = json(&f);
    assert_eq!(v["state"], "finalized");
    assert_eq!(v["revision"], "2");
    assert_eq!(v["finalization"]["number"], "INV-2026-000001");
    assert_eq!(v["finalization"]["seq"], "1");
    assert_eq!(v["finalization"]["finalized_at_ms"], NOW.to_string());
    assert_eq!(v["finalization"]["time_quality"], "test_clock");
    assert_eq!(v["total"], "0.6");
    assert_eq!(f.etag_revision, Some(2));
    assert!(!f.audit_ref.is_empty());
    let commits = s.commits(RID);
    assert_eq!(commits.len(), 1, "one transaction");
    let w = &commits[0].writes;
    // (S4.20 P4b1) and its one input page (the roll-ups and interval digests), insert-only in the same commit
    assert_eq!(w.len(), 3);
    assert_eq!(
        (w[0].family, w[0].kind, w[0].expected_revision),
        (FAMILY_INVOICE, WriteKind::Replace, Some(1))
    );
    assert_eq!(unhex(&w[0].key).unwrap(), invoice_key_of(TA, IA));
    assert_eq!(
        (w[1].family, w[1].kind, w[1].expected_revision),
        (FAMILY_SYSTEM, WriteKind::Insert, None)
    );
    assert_eq!(unhex(&w[1].key).unwrap(), counter_key_of(TA));
    assert_eq!(
        (w[2].family, w[2].kind, w[2].expected_revision),
        (FAMILY_PAGE, WriteKind::Insert, None)
    );
    assert_eq!(unhex(&w[2].key).unwrap(), page_key_of(TA, IA, 0));
    assert_eq!(v["finalization"]["input_pages"], "1");
    assert_eq!(v["line_count"], "1");
    let (c, crev) = stored_counter(&s).unwrap();
    assert_eq!(
        (
            c.kind,
            c.key.clone(),
            c.last_number,
            c.tenant_id.clone(),
            crev
        ),
        (1, [&TA[..], b"INV"].concat(), 1, TA.to_vec(), 1)
    );
    let (inv, rev) = stored(&s, IA);
    assert_eq!(
        (inv.state, inv.revision, rev),
        (invoice_state::FINALIZED, 2, 2)
    );
    let fr = inv.finalization.unwrap();
    assert_eq!(
        (fr.actor, fr.idempotency_key),
        (SUPER.to_vec(), idem_key_of(&[2; 8]))
    );
    assert_eq!(fr.operation, RID.to_vec(), "the dispatch's operation");

    let g = run(&s, &get_req(TA, NS, IA));
    assert_eq!(g.status, 200);
    // (S4.20 P4a) the get of a finalized invoice is the finalize's bytes plus the derived amount_due and
    // payment_status (registry: "byte-identical ... except that the get of a finalized invoice adds" them)
    let mut gv = json(&g);
    let gm = gv.as_object_mut().unwrap();
    assert_eq!(gm.remove("amount_due"), Some(serde_json::json!("0.6")));
    assert_eq!(
        gm.remove("payment_status"),
        Some(serde_json::json!("unpaid"))
    );
    assert_eq!(gv, json(&f), "the GET answers the finalize's fields");
    assert!(
        json(&f).get("amount_due").is_none(),
        "the finalize answers no settlement"
    );
    assert_eq!(g.etag_revision, Some(2));
}

/// ALLOW 4 (CT-BIL-18, INV-ERR-24): a same-key replay of the finalize answers the identical body with the original
/// AuditRef and writes nothing: its only commit is a zero-write probe; ALLOW 5: a second invoice of the tenant takes
/// INV-2026-000002 (gap-free).
#[test]
fn s420p3_allow_a_finalize_replay_writes_nothing_and_the_next_invoice_is_000002() {
    let s = Stand::new();
    seed_closed(&s, NS, true);
    drafted(&s, IA, 1);
    test_clock(&s);
    let first = run(&s, &finalize_req(TA, NS, IA, Some(1), 2, 2));
    assert_eq!(first.status, 200);
    let before = s.snapshot();
    s.clear_log();
    let again = run(&s, &finalize_req(TA, NS, IA, Some(1), 2, 2));
    assert_eq!(
        again.status,
        200,
        "{}",
        String::from_utf8_lossy(&again.body)
    );
    assert_eq!(again.body, first.body);
    assert_eq!(again.audit_ref, first.audit_ref, "the original AuditRef");
    assert_eq!(again.etag_revision, Some(2));
    assert_eq!(s.snapshot(), before, "nothing written");
    let commits = s.commits(RID);
    assert_eq!(commits.len(), 1);
    assert!(
        commits[0].writes.is_empty(),
        "the replay probe writes nothing"
    );

    drafted(&s, IB, 3);
    let second = run(&s, &finalize_req(TA, NS, IB, Some(1), 4, 4));
    assert_eq!(
        second.status,
        200,
        "{}",
        String::from_utf8_lossy(&second.body)
    );
    assert_eq!(json(&second)["finalization"]["number"], "INV-2026-000002");
    let (c, crev) = stored_counter(&s).unwrap();
    assert_eq!(
        (c.last_number, crev),
        (2, 2),
        "the counter's compare-and-set"
    );
}

/// ALLOW 6 (INV-ERR-24): a create replay (same fingerprint and digest, another lent ID) answers the FIRST invoice, 201,
/// byte for byte, and nothing new is written.
#[test]
fn s420p3_allow_a_create_replay_answers_the_first_invoice() {
    let s = Stand::new();
    seed_closed(&s, NS, true);
    let first = drafted(&s, IA, 1);
    let before = s.snapshot();
    let again = run(&s, &create_req(TA, NS, IB, 1, 1));
    assert_eq!(
        again.status,
        201,
        "{}",
        String::from_utf8_lossy(&again.body)
    );
    assert_eq!(again.body, first.body);
    assert_eq!(again.audit_ref, first.audit_ref);
    assert_eq!(
        json(&again)["invoice_id"],
        InvoiceId::from_bytes(IA).unwrap().to_text()
    );
    assert_eq!(s.snapshot(), before, "nothing new written");
    assert!(!s.rows.lock().unwrap().contains_key(&invoice_key_of(TA, IB)));
}

/// ALLOW (CT-BIL-17 precondition 5, the production pair of CT-BIL-42): an invoice closed on qualified time finalizes in
/// production (development epoch 0) on qualified storage time, unlabelled.
#[test]
fn s420p3_allow_a_production_invoice_finalizes_on_qualified_time() {
    let s = Stand::new();
    seed_closed(&s, NS, false);
    let d = drafted(&s, IA, 1);
    assert_eq!(json(&d)["labels"]["development_clock"], false);
    s.set_time(Some(rt(NOW, TimeQuality::Qualified, false)));
    let mut req = finalize_req(TA, NS, IA, Some(1), 2, 2);
    req.development_epoch = 0;
    let f = run(&s, &req);
    assert_eq!(f.status, 200, "{}", String::from_utf8_lossy(&f.body));
    assert_eq!(json(&f)["finalization"]["time_quality"], "qualified");
    assert_eq!(json(&f)["finalization"]["number"], "INV-2026-000001");
}

/// ALLOW (storage's explicit absent rows): the routes read a point answer of absent rows as no row: the counter's
/// first insert, and an absent invoice concealed.
#[test]
fn s420p3_allow_explicit_absent_rows_read_as_none() {
    let s = Stand {
        absent_rows: true,
        ..Stand::new()
    };
    seed_closed(&s, NS, true);
    drafted(&s, IA, 1);
    test_clock(&s);
    let f = run(&s, &finalize_req(TA, NS, IA, Some(1), 2, 2));
    assert_eq!(f.status, 200, "{}", String::from_utf8_lossy(&f.body));
    assert_eq!(json(&f)["finalization"]["number"], "INV-2026-000001");
    assert_concealed(&run(&s, &get_req(TA, NS, IC)), "an absent invoice");
}

// ---- DENY ---------------------------------------------------------------------------------------------------------

/// DENY 7 (INV-AUZ-17, INV-BIL-17): a tenant-home principal of tenant B on tenant A's path is the concealed not-found
/// on all three routes, and tenant A's own home principal is AUZ_DENIED; nothing is read or written either way. The
/// ALLOW pair: the system-home super administrator on the same requests.
#[test]
fn s420p3_deny_tenant_home_principals_nothing_sent() {
    let s = Stand::new();
    seed_closed(&s, NS, true);
    drafted(&s, IA, 1);
    test_clock(&s);
    let before = s.snapshot();
    let reqs = [
        create_req(TA, NS, IB, 5, 5),
        get_req(TA, NS, IA),
        finalize_req(TA, NS, IA, Some(1), 6, 6),
    ];
    for req in &reqs {
        s.clear_log();
        let mut other = req.clone();
        other.principal = Some(principal(&TB));
        assert_concealed(
            &run(&s, &other),
            &format!("tenant B's principal on {}", req.operation),
        );
        assert!(s.calls().is_empty(), "nothing read or written");
        let mut own = req.clone();
        own.principal = Some(principal(&TA));
        let r = run(&s, &own);
        assert_eq!(r.status, 403, "{}", req.operation);
        assert_eq!(detail_code(&r), "AUZ_DENIED");
        assert!(s.calls().is_empty(), "nothing read or written");
    }
    assert_eq!(s.snapshot(), before);
    // the system-home principal on the same requests
    assert_eq!(run(&s, &reqs[1]).status, 200);
    assert_eq!(run(&s, &reqs[2]).status, 200);
}

/// DENY 8 (INV-BIL-17, INV-MD-05): an invoice read through another namespace's chain of the same tenant, a row whose
/// body names another namespace, and a row whose body names another tenant are each the concealed not-found on GET and
/// finalize, with nothing written; the ALLOW pair: the invoice's own chain reads it.
#[test]
fn s420p3_deny_an_invoice_of_another_namespace_or_tenant_is_concealed() {
    let s = Stand::new();
    seed_closed(&s, NS, true);
    seed_closed(&s, NS2, true);
    drafted(&s, IA, 1);
    test_clock(&s);
    let before = s.snapshot();
    s.clear_log();
    // another namespace's chain of the same tenant
    assert_concealed(&run(&s, &get_req(TA, NS2, IA)), "GET through NS2");
    assert_concealed(
        &run(&s, &finalize_req(TA, NS2, IA, Some(1), 2, 2)),
        "finalize through NS2",
    );
    assert_eq!(commit_count(&s), 0);
    assert_eq!(s.snapshot(), before);
    // ALLOW pair
    assert_eq!(run(&s, &get_req(TA, NS, IA)).status, 200);

    // a row whose body names another namespace
    edit_stored(&s, IA, |i| i.namespace_id = NS2.to_vec());
    let before = s.snapshot();
    s.clear_log();
    assert_concealed(&run(&s, &get_req(TA, NS, IA)), "a body of NS2, GET");
    assert_concealed(
        &run(&s, &finalize_req(TA, NS, IA, Some(1), 2, 2)),
        "a body of NS2, finalize",
    );
    assert_eq!(commit_count(&s), 0);
    assert_eq!(s.snapshot(), before);

    // a row whose body names another tenant
    edit_stored(&s, IA, |i| {
        i.namespace_id = NS.to_vec();
        i.tenant_id = TB.to_vec();
    });
    let before = s.snapshot();
    s.clear_log();
    assert_concealed(&run(&s, &get_req(TA, NS, IA)), "a body of tenant B, GET");
    assert_concealed(
        &run(&s, &finalize_req(TA, NS, IA, Some(1), 2, 2)),
        "a body of tenant B, finalize",
    );
    assert_eq!(commit_count(&s), 0);
    assert_eq!(s.snapshot(), before);

    // tenant B's own key of the same ID is never read on tenant A's chain
    let s = Stand::new();
    seed_closed(&s, NS, true);
    drafted(&s, IA, 1);
    let body = s.rows.lock().unwrap()[&invoice_key_of(TA, IA)].0.clone();
    s.rows.lock().unwrap().clear();
    s.put(invoice_key_of(TB, IA), body);
    assert_concealed(&run(&s, &get_req(TA, NS, IA)), "tenant B's key");
}

/// DENY 9 (INV-BIL-08, INV-BIL-10): a finalized invoice refuses a finalize under another key (BIL_INVOICE_FINALIZED,
/// pointing to a credit note), with the store and counter unchanged; the model refuses its recalculation and
/// adjustment the same way. The ALLOW pair is the same-key replay of s420p3_allow_a_finalize_replay_….
#[test]
fn s420p3_deny_a_finalized_invoice_is_never_changed() {
    let s = Stand::new();
    seed_closed(&s, NS, true);
    drafted(&s, IA, 1);
    test_clock(&s);
    assert_eq!(
        run(&s, &finalize_req(TA, NS, IA, Some(1), 2, 2)).status,
        200
    );
    let before = s.snapshot();
    s.clear_log();
    let r = run(&s, &finalize_req(TA, NS, IA, Some(2), 7, 7));
    assert_eq!(r.status, 409, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(detail_code(&r), "BIL_INVOICE_FINALIZED");
    let detail = json(&r)["detail"].as_str().unwrap().to_owned();
    assert!(detail.contains("credit note"), "{detail}");
    assert_eq!(commit_count(&s), 0, "nothing committed");
    assert_eq!(s.snapshot(), before, "store and counter unchanged");

    // the model: recalculate and adjust refuse the stored invoice
    let (rec, _) = stored(&s, IA);
    let inv = from_record(&rec).unwrap();
    let tenant = TenantId::from_bytes(TA).unwrap();
    let outer = get_req(TA, NS, IA);
    s.outer.lock().unwrap().push(outer.clone());
    let run_ = Run {
        request: &outer,
        forward: &s,
        tenant: TA,
        namespace: NS,
    };
    let Ok(inputs) = run_.draft_inputs(inv.id, inv.period) else {
        panic!("the draft's inputs read again");
    };
    s.outer.lock().unwrap().pop();
    let e = model::invoice::recalculate(&tenant, &inv, &inputs).unwrap_err();
    assert_eq!(
        (e, e.code()),
        (InvoiceError::Finalized, "BIL_INVOICE_FINALIZED")
    );
    let adj = AdjustmentInput {
        id: AdjustmentId::from_bytes([0xAD; 16]).unwrap(),
        amount: Money::parse_amount(inv.currency, "-0.1").unwrap(),
        estimate: false,
    };
    let e = model::invoice::adjust(&tenant, &inv, &inputs, adj).unwrap_err();
    assert_eq!(
        (e, e.code()),
        (InvoiceError::Finalized, "BIL_INVOICE_FINALIZED")
    );
    assert!(e.hint().unwrap().contains("credit note"));
}

/// DENY 10 (CT-BIL-17 preconditions 3 and 4, INV-BIL-09): an hour with no IntervalStatus row, or one OPEN, refuses the
/// draft BIL_INTERVAL_NOT_CLOSED, nothing written; (S4.20 P4b2) a GapRecord overlapping the period (with its interval
/// CLOSED_WITH_GAPS, or CLOSED) no longer refuses the draft, which an `estimate` or `accept_gap` adjustment then
/// resolves: the draft is written and its FINALIZE refuses BIL_UNRESOLVED_GAP with nothing written (precondition 4
/// moved to the finalize). The ALLOW pair: a gap outside the period drafts and finalizes.
#[test]
fn s420p3_deny_an_open_interval_or_an_unresolved_gap_refuses_the_draft() {
    // (S4.20 P4b2) the gap cases: the draft lands, the finalize refuses and writes nothing
    let gaps: [(&str, Setup); 2] = [
        ("a CLOSED_WITH_GAPS interval with its gap", |s| {
            put_status(
                s,
                NS,
                &status(NS, P0, interval_state::CLOSED_WITH_GAPS, true),
                P0,
            );
            put_gap(s, NS, 0x61, P0 + 600_000, P0 + 1_200_000);
        }),
        ("an open-ended gap overlapping the period", |s| {
            put_gap(s, NS, 0x62, P0 + H + 1, 0)
        }),
    ];
    for (what, setup) in gaps {
        let s = Stand::new();
        seed_closed(&s, NS, true);
        setup(&s);
        drafted(&s, IA, 1);
        test_clock(&s);
        s.clear_log();
        let before = s.snapshot();
        let f = run(&s, &finalize_req(TA, NS, IA, Some(1), 2, 2));
        assert_eq!(
            f.status,
            409,
            "{what}: {}",
            String::from_utf8_lossy(&f.body)
        );
        assert_eq!(detail_code(&f), "BIL_UNRESOLVED_GAP", "{what}");
        assert_eq!(commit_count(&s), 0, "{what}: nothing committed");
        assert_eq!(s.snapshot(), before, "{what}");
    }
    let cases: [(&str, Setup, &str); 2] = [
        (
            "no IntervalStatus row",
            |s| {
                s.rows.lock().unwrap().remove(&status_key(NS, P0 + H));
            },
            "BIL_INTERVAL_NOT_CLOSED",
        ),
        (
            "an OPEN interval",
            |s| {
                put_status(
                    s,
                    NS,
                    &status(NS, P0 + H, interval_state::OPEN, true),
                    P0 + H,
                )
            },
            "BIL_INTERVAL_NOT_CLOSED",
        ),
    ];
    for (what, setup, code) in cases {
        let s = Stand::new();
        seed_closed(&s, NS, true);
        setup(&s);
        let before = s.snapshot();
        let r = run(&s, &create_req(TA, NS, IA, 1, 1));
        assert_eq!(
            r.status,
            409,
            "{what}: {}",
            String::from_utf8_lossy(&r.body)
        );
        assert_eq!(detail_code(&r), code, "{what}");
        assert_eq!(commit_count(&s), 0, "{what}: nothing committed");
        assert_eq!(s.snapshot(), before, "{what}");
    }
    // ALLOW pair: a gap that ends before the period and one of another namespace leave the draft alone
    let s = Stand::new();
    seed_closed(&s, NS, true);
    put_gap(&s, NS, 0x63, P0 - 2 * H, P0 - H);
    put_gap(&s, NS2, 0x64, P0, 0);
    assert_eq!(run(&s, &create_req(TA, NS, IA, 1, 1)).status, 201);
    test_clock(&s);
    let f = run(&s, &finalize_req(TA, NS, IA, Some(1), 2, 2));
    assert_eq!(f.status, 200, "{}", String::from_utf8_lossy(&f.body));
}

/// DENY 11 (CT-BIL-18 concurrency, OD-BIL-10): A's finalize loses its first commit to B's, which finalizes completely
/// in between and takes INV-2026-000001; A's commit is MD_CONFLICT with nothing applied, A reads again and takes
/// INV-2026-000002 in exactly two commits; the counter ends at 2 and the numbers are distinct and gap-free.
#[test]
fn s420p3_deny_a_lost_race_consumes_no_number_and_retries() {
    let s = Stand::new();
    seed_closed(&s, NS, true);
    drafted(&s, IA, 1);
    drafted(&s, IB, 2);
    test_clock(&s);
    let b_answer: std::rc::Rc<std::cell::RefCell<Option<DispatchResponse>>> =
        std::rc::Rc::default();
    let out = b_answer.clone();
    *s.hook.lock().unwrap() = Some(Box::new(move |s: &Stand| {
        let b = DispatchRequest {
            request_id: RID_B.to_vec(),
            ..finalize_req(TA, NS, IB, Some(1), 4, 4)
        };
        *out.borrow_mut() = Some(run(s, &b));
    }));
    s.clear_log();
    let a = run(&s, &finalize_req(TA, NS, IA, Some(1), 3, 3));
    let b = b_answer
        .borrow_mut()
        .take()
        .expect("B ran inside A's first commit");
    assert_eq!(b.status, 200, "{}", String::from_utf8_lossy(&b.body));
    assert_eq!(a.status, 200, "{}", String::from_utf8_lossy(&a.body));
    let (na, nb) = (
        json(&a)["finalization"]["number"].clone(),
        json(&b)["finalization"]["number"].clone(),
    );
    assert_eq!(nb, "INV-2026-000001");
    assert_eq!(na, "INV-2026-000002");
    assert_eq!(s.commits(RID).len(), 2, "A's lost commit and its retry");
    assert_eq!(s.commits(RID_B).len(), 1);
    let a_commits = s.commits(RID);
    assert_eq!(
        a_commits[0].writes[1].kind,
        WriteKind::Insert,
        "A first read no counter"
    );
    assert_eq!(
        (
            a_commits[1].writes[1].kind,
            a_commits[1].writes[1].expected_revision
        ),
        (WriteKind::Replace, Some(1)),
        "A's retry compare-and-sets B's counter"
    );
    let (c, _) = stored_counter(&s).unwrap();
    assert_eq!(c.last_number, 2);
    let seqs: Vec<u64> = [IA, IB]
        .iter()
        .map(|id| stored(&s, *id).0.finalization.unwrap().seq)
        .collect();
    assert_eq!(seqs, [2, 1]);
}

/// DENY 12 (CT-BIL-17 precondition 2): a stale If-Match (0 or 5) is ERR_REVISION_CONFLICT with nothing written and no
/// number consumed: the correct If-Match afterwards takes INV-2026-000001.
#[test]
fn s420p3_deny_a_stale_if_match_consumes_no_number() {
    let s = Stand::new();
    seed_closed(&s, NS, true);
    drafted(&s, IA, 1);
    test_clock(&s);
    let before = s.snapshot();
    for stale in [0, 5] {
        s.clear_log();
        let r = run(&s, &finalize_req(TA, NS, IA, Some(stale), 2, 2));
        assert_refused(&r, err::ERR_REVISION_CONFLICT, &format!("If-Match {stale}"));
        assert_eq!(r.status, 412);
        assert_eq!(commit_count(&s), 0);
        assert_eq!(s.snapshot(), before);
    }
    let f = run(&s, &finalize_req(TA, NS, IA, Some(1), 2, 2));
    assert_eq!(f.status, 200, "{}", String::from_utf8_lossy(&f.body));
    assert_eq!(json(&f)["finalization"]["number"], "INV-2026-000001");
}

/// DENY 13 (the request's form): no lent ID is ERR_INTERNAL (500); a draft body with another field is 400; a period not
/// aligned, empty, reversed, non-canonical or over 24 intervals is MGT_FIELD_INVALID (422); a finalize body other than
/// `{}` is 400 and one without If-Match 428; nothing is sent for any. The ALLOW pair: exactly 24 intervals.
#[test]
fn s420p3_deny_malformed_requests_send_nothing() {
    let s = Stand::new();
    seed_closed(&s, NS, true);
    let mut no_lent = create_req(TA, NS, IA, 1, 1);
    no_lent.lent_ids.clear();
    let mut two_lent = create_req(TA, NS, IA, 1, 1);
    two_lent.lent_ids[0].ids.push(IB.to_vec());
    let mut extra = create_req(TA, NS, IA, 1, 1);
    let mut v: serde_json::Value = serde_json::from_slice(&extra.body).unwrap();
    v["currency"] = "USD".into();
    extra.body = serde_json::to_vec(&v).unwrap();
    let period = |p0: &str, p1: &str| {
        let mut r = create_req(TA, NS, IA, 1, 1);
        let mut v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        v["period_start_ms"] = p0.into();
        v["period_end_ms"] = p1.into();
        r.body = serde_json::to_vec(&v).unwrap();
        r
    };
    let p = |t: i64| t.to_string();
    let mut fin_body = finalize_req(TA, NS, IA, Some(1), 2, 2);
    fin_body.body = br#"{"force":true}"#.to_vec();
    let fin_no_if_match = finalize_req(TA, NS, IA, None, 2, 2);
    let cases: Vec<(&str, DispatchRequest, ErrorCode, u32)> = vec![
        ("no lent ID", no_lent, err::ERR_INTERNAL, 500),
        ("two lent IDs", two_lent, err::ERR_INTERNAL, 500),
        ("an extra field", extra, err::ERR_MALFORMED_MESSAGE, 400),
        (
            "not aligned",
            period(&p(P0 + 1), &p(P0 + H + 1)),
            mgt::MGT_FIELD_INVALID,
            422,
        ),
        ("empty", period(&p(P0), &p(P0)), mgt::MGT_FIELD_INVALID, 422),
        (
            "reversed",
            period(&p(P0 + H), &p(P0)),
            mgt::MGT_FIELD_INVALID,
            422,
        ),
        (
            "a leading zero",
            period(&format!("0{P0}"), &p(P0 + H)),
            mgt::MGT_FIELD_INVALID,
            422,
        ),
        (
            // (S4.20 P4b1) the cap moved from 24 to MAX_INTERVALS (744, one month of hours); its +1 is still refused
            "745 intervals",
            period(&p(P0), &p(P0 + (MAX_INTERVALS + 1) * H)),
            mgt::MGT_FIELD_INVALID,
            422,
        ),
        (
            "a finalize body not {}",
            fin_body,
            err::ERR_MALFORMED_MESSAGE,
            400,
        ),
        (
            "no If-Match",
            fin_no_if_match,
            err::ERR_PRECONDITION_REQUIRED,
            428,
        ),
    ];
    for (what, req, code, status) in cases {
        s.clear_log();
        let before = s.snapshot();
        let r = run(&s, &req);
        assert_refused(&r, code, what);
        assert_eq!(r.status, status, "{what}");
        assert!(s.calls().is_empty(), "{what}: nothing sent");
        assert_eq!(s.snapshot(), before);
    }
    // ALLOW pair: 24 closed intervals draft
    let s = Stand::new();
    for k in 0..24 {
        put_status(
            &s,
            NS,
            &status(NS, P0 + k * H, interval_state::CLOSED, true),
            P0 + k * H,
        );
    }
    put_usage(&s, NS, P0 + 23 * H, 0xB1, 1_000_000);
    let r = run(&s, &period(&p(P0), &p(P0 + 24 * H)));
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    // 1,000,000 reads at 0.0004 USD per 1,000
    assert_eq!(json(&r)["total"], "0.4");
}

/// DENY 14 (CT-BIL-17 precondition 5, CT-BIL-42): a finalize whose storage read carries no trusted time is
/// BIL_TIME_UNQUALIFIED, and so is a development-labelled invoice finalized with development epoch 0 (production) on
/// the test clock; nothing is written and no number consumed. The ALLOW pair: the same invoice in development mode.
#[test]
fn s420p3_deny_unqualified_time_or_a_development_invoice_in_production() {
    let s = Stand::new();
    seed_closed(&s, NS, true);
    drafted(&s, IA, 1);
    let before = s.snapshot();
    s.set_time(None);
    s.clear_log();
    let r = run(&s, &finalize_req(TA, NS, IA, Some(1), 2, 2));
    assert_refused(&r, nv_stx_errors::bil::BIL_TIME_UNQUALIFIED, "no read time");
    // the registry's kind freshness_unavailable (SEAM-20 §3.21: 503)
    assert_eq!(r.status, 503);
    assert_eq!(commit_count(&s), 0);
    assert_eq!(s.snapshot(), before);

    test_clock(&s);
    let mut prod = finalize_req(TA, NS, IA, Some(1), 2, 2);
    prod.development_epoch = 0;
    s.clear_log();
    let r = run(&s, &prod);
    assert_refused(
        &r,
        nv_stx_errors::bil::BIL_TIME_UNQUALIFIED,
        "a development invoice in production",
    );
    assert_eq!(r.status, 503);
    assert_eq!(commit_count(&s), 0);
    assert_eq!(s.snapshot(), before);

    // ALLOW pair
    let f = run(&s, &finalize_req(TA, NS, IA, Some(1), 2, 2));
    assert_eq!(f.status, 200, "{}", String::from_utf8_lossy(&f.body));
    assert_eq!(json(&f)["finalization"]["number"], "INV-2026-000001");
}

/// DENY (INV-ERR-24): a finalize key reused with another binding digest on a finalized invoice of its own key is
/// storage's ERR_IDEMPOTENCY_KEY_REUSED, passed through, nothing written.
#[test]
fn s420p3_deny_a_finalize_key_reused_with_another_digest() {
    let s = Stand::new();
    seed_closed(&s, NS, true);
    drafted(&s, IA, 1);
    test_clock(&s);
    assert_eq!(
        run(&s, &finalize_req(TA, NS, IA, Some(1), 2, 2)).status,
        200
    );
    let before = s.snapshot();
    let r = run(&s, &finalize_req(TA, NS, IA, Some(1), 2, 9));
    assert_refused(&r, err::ERR_IDEMPOTENCY_KEY_REUSED, "another digest");
    assert_eq!(s.snapshot(), before);
}

/// (S4.20 P4b1) Input pages, the folded ETag and discard.
mod p4b1;
