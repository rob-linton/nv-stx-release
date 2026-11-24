//! S4.20 P4a: the credit-note and payment-record routes over a stand-in storage (module docs of `document_route`),
//! with the invoice routes producing the finalized invoices they act on: unit parts of CT-BIL-19 (credit limit, gap-free
//! credit-note numbers under concurrency), CT-BIL-20 (payment status derived on read), CT-BIL-21 (card-data screen)
//! and the INV-BIL-10/-14/-15/-17 and INV-ERR-24 deny and allow pairs.
//!
//! The stand-in emulates (a) the agent's route relay: every nested call carries the open dispatch's request ID and
//! fields 4, 9, 14, chain and deadline, and no field 16; an insert of family 0x1C or 0x1E names an ID the dispatch was
//! lent, never one an earlier relayed commit of the dispatch carried (`EXT_CAPABILITY_DENIED`, nothing forwarded; an ID
//! is consumed by the first commit relayed with it, whatever its outcome); and the relay names the outer route; and (b)
//! storage's ROUTE rows (`provider_records.rs`, `route_audit.rs`): `records.read` by key (absent keys skipped) and by
//! prefix (0x1E only with one invoice's 17-byte prefix `doc_kind ‖ invoice_id`, S4.20 P4b1; 0x1C only with an empty
//! one; never 0x17, 0x1D or 0x1F) in key order with `next`; `records.commit` checks the transition against
//! the outer route (one credit note insert with its `INV-CN` counter at its seq, one payment insert, a draft, a
//! finalization), reads the actor's idempotency record first (the same binding and route replays writing nothing,
//! another is `ERR_IDEMPOTENCY_KEY_REUSED`), re-reads the stored rows (a document's invoice Finalized in this namespace
//! and currency, a reversal's target a payment of the invoice, the counter moving by one; else refused), then applies
//! every write atomically (insert: absent; replace: at the stored revision; else `MD_CONFLICT`, nothing applied).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use nv_stx_billing::family::LEDGER_INTERVAL_MS;
use nv_stx_billing::ledger::CLOSING_GRACE_MS;
use nv_stx_billing::meter;
use nv_stx_billing::records::{
    INVOICE_SCHEMA_ID, IntervalStatus, IntervalUsage, interval_state, invoice_state,
};
use nv_stx_errors::{ErrorCode, auz, ext, md};
use nv_stx_locks::time::{QualifiedNow, TimeEvidenceId, TimeQuality, UnixMillis};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::key::KeyBuf;
use nv_stx_metadata::records::idempotency::idem_key_of;
use nv_stx_metadata::value::decode_value;
use nv_stx_mgmt_api::dispatch::{
    IdempotencyBinding, LentIds, PathParam, PrincipalContext, ScopeKind, ScopeRef,
};
use nv_stx_mgmt_api::provider_records::{
    OPERATION_RECORDS_COMMIT, OPERATION_RECORDS_READ, RecordRow, RecordsCommit, RecordsRead,
    RecordsReadAnswer,
};
use nv_stx_types::generation::TimePolicyGeneration;
use nv_stx_types::id::{InvoiceKind, NodeId};

use super::*;
use crate::security_profile::Forwarded;

const H: i64 = LEDGER_INTERVAL_MS;
/// 1 October 2026 00:00 UTC, hour-aligned.
const P0: i64 = 1_790_812_800_000;
/// Storage's read time: 1 October 2026 03:00 UTC.
const NOW: i64 = P0 + 3 * H;
const TA: [u8; 16] = [0x11; 16];
const TB: [u8; 16] = [0x22; 16];
const NS: [u8; 16] = [0x3A; 16];
const NS2: [u8; 16] = [0x3B; 16];
const SUPER: [u8; 16] = [0x9A; 16];
const CLUSTER: [u8; 16] = [0x0C; 16];
const PSG: u64 = 7;
const DEV_EPOCH: u64 = 3;
const DEADLINE: u64 = 1_900_000_000_000;
/// Invoices: IA finalized in NS, IB finalized in NS2, IC a draft in NS.
const IA: [u8; 16] = [0xA1; 16];
const IB: [u8; 16] = [0xB2; 16];
const IC: [u8; 16] = [0xC3; 16];
/// Request IDs: the dispatch under test and a concurrent one.
const RID: [u8; 16] = [0x41; 16];
const RID_B: [u8; 16] = [0x42; 16];
const FAMILY_INVOICE: u8 = 0x1C;
const FAMILY_PAGE: u8 = 0x1D;
const FAMILY_STATUS: u8 = 0x17;
const FAMILY_USAGE: u8 = 0x16;
/// (S4.20 P4b2) The ADMINISTRATIVE UsageCorrection an accept inserts.
const FAMILY_CORRECTION: u8 = 0x1B;
use super::super::{adjustment_route, reconcile_route};

/// A credit-note ID the agent lends (`n` distinct per call site).
fn cn_id(n: u8) -> [u8; 16] {
    [0xC0, n, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
}

/// A payment-record ID the agent lends.
fn py_id(n: u8) -> [u8; 16] {
    [0xD0, n, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
}

// ---- the stand-in -------------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Idem {
    digest: Vec<u8>,
    operation: String,
    resource: Vec<u8>,
    audit: Vec<u8>,
}

#[derive(Clone, Debug)]
struct Call {
    request_id: Vec<u8>,
    operation: String,
    body: Vec<u8>,
}

type Hook = Box<dyn FnOnce(&Stand)>;
type Rows = BTreeMap<Vec<u8>, (Vec<u8>, u64)>;
/// (actor, key fingerprint) -> record.
type IdemRecords = BTreeMap<(Vec<u8>, [u8; 8]), Idem>;

#[derive(Default)]
struct Stand {
    rows: Mutex<Rows>,
    idem: Mutex<IdemRecords>,
    log: Mutex<Vec<Call>>,
    outer: Mutex<Vec<DispatchRequest>>,
    /// (request ID, lent ID) consumed by a relayed commit of that dispatch.
    consumed: Mutex<BTreeSet<(Vec<u8>, [u8; 16])>>,
    read_time: Mutex<Option<ConsumerReadTime>>,
    /// Run once before the next commit with writes is applied (a concurrent dispatch).
    hook: Mutex<Option<Hook>>,
    audits: Mutex<u8>,
    /// (S4.20 P4b2) Storage's mapped ADM levels `records.metering_levels` answers (the reconciliation create only).
    levels: Mutex<Vec<nv_stx_mgmt_api::provider_records::BucketLevelsRow>>,
}

fn ok_json<T: Serialize>(v: &T) -> Forwarded {
    Forwarded::Answered(DispatchResponse {
        status: 200,
        body: serde_json::to_vec(v).unwrap(),
        etag_revision: None,
        audit_ref: Vec::new(),
    })
}

fn refused_with(code: ErrorCode, rid: &[u8]) -> Forwarded {
    let rid = <[u8; 16]>::try_from(rid).unwrap();
    Forwarded::Answered(dispatch::problem_response(code, &rid).unwrap())
}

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
        // the agent's inner-hop check
        assert_eq!(r.request_id, outer.request_id, "the dispatch's request ID");
        assert_eq!(r.principal, outer.principal, "field 4");
        assert_eq!(r.idempotency, outer.idempotency, "field 9");
        assert_eq!(r.principal_state_generation, PSG, "field 14");
        assert_eq!(r.target_chain, outer.target_chain, "the chain");
        assert_eq!(r.deadline_unix_ms, outer.deadline_unix_ms, "the deadline");
        assert!(r.authority.is_none(), "no field 3 on an inner hop");
        assert!(r.lent_ids.is_empty(), "no field 16 on an inner hop");
        assert!(r.if_match.is_none() && r.development_epoch == 0 && r.path_params.is_empty());
        self.log.lock().unwrap().push(Call {
            request_id: r.request_id.clone(),
            operation: r.operation.clone(),
            body: r.body.clone(),
        });
        let t: [u8; 16] = r.target_chain[0].id.clone().try_into().unwrap();
        let n: [u8; 16] = r.target_chain[1].id.clone().try_into().unwrap();
        match r.operation.as_str() {
            OPERATION_RECORDS_READ => ok_json(&self.read(t, n, r)),
            OPERATION_RECORDS_COMMIT => self.commit(t, n, r, &outer),
            // (S4.20 P4b2) storage answers it inside the reconciliation create only
            nv_stx_mgmt_api::provider_records::OPERATION_METERING_LEVELS => {
                assert_eq!(
                    outer.operation,
                    super::super::reconcile_route::RECONCILIATION_CREATE
                );
                assert_eq!(r.body, b"{}");
                ok_json(&nv_stx_mgmt_api::provider_records::MeteringLevelsAnswer {
                    buckets: self.levels.lock().unwrap().clone(),
                })
            }
            other => panic!("an operation outside the billing routes': {other}"),
        }
    }
}

/// The whole kind-1 BillingSystem key of counter `body_key` (System header ‖ 0x1F ‖ 1 ‖ esc(body_key)); `t` unused
/// (a system key) but named for the reader.
fn marker_key(_t: [u8; 16], body_key: &[u8]) -> Vec<u8> {
    let mut k = KeyBuf::administrative(AdminScope::System, FAMILY_SYSTEM).unwrap();
    k.u8(1).esc(body_key);
    k.as_bytes().to_vec()
}

/// (S4.20 P5a) A commit's BillingSystem writes split as storage judges them: the namespace `n`'s correction sequence
/// counter (`t ‖ "INV-UC" ‖ n`), its index rows (kind 2), and every other row (number counters and markers).
fn split_system<'a>(
    t: [u8; 16],
    n: [u8; 16],
    rows: &[&'a W],
) -> (Vec<&'a W>, Vec<&'a W>, Vec<&'a W>) {
    let seq_key = records::correction_sequence_key(&t, &n);
    let (mut seq, mut index, mut other) = (Vec::new(), Vec::new(), Vec::new());
    for w in rows {
        let b = records::decode_billing_system(&w.body).unwrap();
        if b.kind == records::BILLING_SYSTEM_KIND_CORRECTION_INDEX {
            index.push(*w);
        } else if b.key == seq_key {
            seq.push(*w);
        } else {
            other.push(*w);
        }
    }
    (seq, index, other)
}

/// One decoded write of a commit.
struct W {
    key: Vec<u8>,
    family: u8,
    body: Vec<u8>,
    kind: WriteKind,
    expected: Option<u64>,
}

impl Stand {
    fn read(&self, t: [u8; 16], n: [u8; 16], r: &DispatchRequest) -> RecordsReadAnswer {
        let b: RecordsRead = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(unhex(&b.namespace_id).unwrap(), n, "the chain's namespace");
        assert!((1..=256).contains(&b.limit), "1..=MAX_RECORDS_READ");
        let h = header(t, b.family);
        let rows = self.rows.lock().unwrap();
        let read_time = self.read_time.lock().unwrap().clone();
        if let Some(keys) = b.keys {
            assert!(b.prefix.is_none() && b.after.is_none());
            let mut out = Vec::new();
            for s in &keys {
                let whole = [h.clone(), unhex(s).unwrap()].concat();
                if let Some((body, rev)) = rows.get(&whole) {
                    out.push(RecordRow {
                        key: s.clone(),
                        value: hex(body),
                        revision: *rev,
                        absent: false,
                    });
                }
            }
            return RecordsReadAnswer {
                rows: out,
                next: None,
                read_time,
            };
        }
        let prefix_suffix = unhex(b.prefix.as_deref().unwrap()).unwrap();
        // (S4.20 P5a c4) storage: BillingSystem's one range is exactly the namespace's correction index
        let index_range = b.family == FAMILY_SYSTEM
            && prefix_suffix == nv_stx_metadata::authority::correction_index_prefix(&t, &n);
        assert!(
            index_range
                || (b.family != FAMILY_SYSTEM
                    && b.family != FAMILY_STATUS
                    && b.family != FAMILY_PAGE),
            "a keys-only family read by prefix"
        );
        if b.family == FAMILY_INVOICE {
            // storage: a tenant-scope family is listed under exactly the tenant's header ‖ family
            assert!(
                prefix_suffix.is_empty(),
                "a 0x1C range read names an empty prefix"
            );
        }
        if b.family == FAMILY_DOCUMENT {
            // (S4.20 P4b1) storage: a 0x1E range read names one invoice's prefix `doc_kind ‖ invoice_id` (kind 2 or 3;
            // (S4.20 P4b2) or 1, an invoice's adjustments)
            assert!(
                prefix_suffix.len() == 17
                    && matches!(prefix_suffix[0], 1..=3)
                    && prefix_suffix[1..] != [0; 16],
                "a 0x1E range read names one invoice's prefix"
            );
        }
        let prefix = [h.clone(), prefix_suffix].concat();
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

    /// The agent's lend check of one commit (module docs (a)): `Err` refuses it, nothing forwarded.
    fn lend(&self, writes: &[W], outer: &DispatchRequest) -> Result<(), ()> {
        let lent: BTreeSet<Vec<u8>> = outer
            .lent_ids
            .iter()
            .flat_map(|l| l.ids.iter().cloned())
            .collect();
        let mut used = Vec::new();
        for w in writes {
            if w.kind != WriteKind::Insert {
                continue;
            }
            let id = match w.family {
                FAMILY_INVOICE => records::decode_invoice(&w.body).unwrap().invoice_id,
                FAMILY_DOCUMENT => records::decode_billing_document(&w.body).unwrap().doc_id,
                // (S4.20 P4b2) an accept's corrections, under its lent UsageCorrectionIds
                FAMILY_CORRECTION => {
                    records::decode_usage_correction(&w.body)
                        .unwrap()
                        .correction_id
                }
                _ => continue,
            };
            let id: [u8; 16] = id.try_into().unwrap();
            let k = (outer.request_id.clone(), id);
            if !lent.contains(id.as_slice())
                || self.consumed.lock().unwrap().contains(&k)
                || used.contains(&k)
            {
                return Err(());
            }
            used.push(k);
        }
        self.consumed.lock().unwrap().extend(used);
        Ok(())
    }

    /// Storage's transition check against the outer route (route_audit::check_route_commit): a violation is a defect
    /// of the code under test, so it panics.
    fn transition(
        &self,
        t: [u8; 16],
        n: [u8; 16],
        writes: &[W],
        outer: &DispatchRequest,
    ) -> Vec<u8> {
        let fp = outer.idempotency.as_ref().unwrap().fingerprint().unwrap();
        let actor = outer.principal.as_ref().unwrap().principal_id.clone();
        let docs: Vec<&W> = writes
            .iter()
            .filter(|w| w.family == FAMILY_DOCUMENT)
            .collect();
        let invoices: Vec<&W> = writes
            .iter()
            .filter(|w| w.family == FAMILY_INVOICE)
            .collect();
        let counters: Vec<&W> = writes
            .iter()
            .filter(|w| w.family == FAMILY_SYSTEM)
            .collect();
        match outer.operation.as_str() {
            CREDIT_NOTE_CREATE | PAYMENT_CREATE => {
                assert!(invoices.is_empty() && docs.len() == 1, "one document write");
                let w = docs[0];
                assert!(
                    w.kind == WriteKind::Insert && w.expected.is_none(),
                    "insert-only"
                );
                let d = records::decode_billing_document(&w.body).unwrap();
                assert_eq!(d.namespace_id, n.to_vec(), "the chain's namespace");
                assert_eq!(d.tenant_id, t.to_vec());
                assert_eq!(d.actor, actor, "the dispatch's principal");
                assert_eq!(d.idempotency_key, idem_key_of(&fp), "the dispatch's key");
                let want_key = [
                    header(t, FAMILY_DOCUMENT),
                    d.key().unwrap().to_tuple().to_vec(),
                ]
                .concat();
                assert_eq!(w.key, want_key, "the body names its key");
                if outer.operation == CREDIT_NOTE_CREATE {
                    assert_eq!(d.doc_kind, DOC_KIND_CREDIT_NOTE);
                    let c = d.credit_note.as_ref().unwrap();
                    assert_eq!(counters.len(), 1, "a credit note moves its counter");
                    let s = records::decode_billing_system(&counters[0].body).unwrap();
                    assert_eq!(s.key, [&t[..], b"INV-CN"].concat());
                    assert_eq!(s.last_number, c.seq, "the counter is the note's");
                    assert_eq!(
                        counters[0].key,
                        [header(t, FAMILY_SYSTEM), {
                            let mut k =
                                KeyBuf::administrative(AdminScope::System, FAMILY_SYSTEM).unwrap();
                            let h = k.as_bytes().len();
                            k.u8(1).esc(&[&t[..], b"INV-CN"].concat());
                            k.as_bytes()[h..].to_vec()
                        }]
                        .concat()
                    );
                } else {
                    assert_eq!(d.doc_kind, DOC_KIND_PAYMENT_RECORD);
                    let p = d.payment.as_ref().unwrap();
                    if p.kind == payment_kind::REVERSAL {
                        // storage: a reversal carries exactly one marker insert `tenant ‖ "INV-RV" ‖ reverses` at 1
                        assert_eq!(counters.len(), 1, "a reversal carries its marker");
                        let m = counters[0];
                        assert!(
                            m.kind == WriteKind::Insert && m.expected.is_none(),
                            "insert-if-absent"
                        );
                        let s = records::decode_billing_system(&m.body).unwrap();
                        let want = [&t[..], b"INV-RV", &p.reverses[..]].concat();
                        assert_eq!(want.len(), 38);
                        assert_eq!((s.key.clone(), s.last_number, s.kind), (want.clone(), 1, 1));
                        assert_eq!(m.key, marker_key(t, &want), "the marker's key");
                    } else {
                        assert!(counters.is_empty(), "a payment moves no counter");
                    }
                }
                d.doc_id
            }
            inv::CREATE_OPERATION | inv::FINALIZE_OPERATION | inv::DISCARD_OPERATION => {
                // (S4.20 P4b1) a finalize also inserts its input pages (family 0x1D)
                assert!(docs.is_empty() && invoices.len() == 1);
                assert!(
                    outer.operation == inv::FINALIZE_OPERATION
                        || writes.iter().all(|w| w.family != FAMILY_PAGE),
                    "pages only inside a finalize"
                );
                records::decode_invoice(&invoices[0].body)
                    .unwrap()
                    .invoice_id
            }
            // (S4.20 P4b2) an adjustment: its insert and its draft's compare-and-set Draft to Draft, of its invoice; a
            // reversal its `INV-RJ` marker
            adjustment_route::ADJUSTMENT_CREATE => {
                assert!(docs.len() == 1 && invoices.len() == 1, "{}", writes.len());
                let d = records::decode_billing_document(&docs[0].body).unwrap();
                assert_eq!(d.doc_kind, records::DOC_KIND_ADJUSTMENT);
                assert!(docs[0].kind == WriteKind::Insert && docs[0].expected.is_none());
                assert_eq!(d.actor, actor);
                assert_eq!(d.idempotency_key, idem_key_of(&fp));
                let i = records::decode_invoice(&invoices[0].body).unwrap();
                assert_eq!(i.invoice_id, d.invoice_id, "its own draft");
                assert_eq!(i.state, invoice_state::DRAFT);
                assert_eq!(invoices[0].kind, WriteKind::Replace);
                let a = d.adjustment.as_ref().unwrap();
                if a.kind == records::adjustment_kind::REVERSAL {
                    assert_eq!(counters.len(), 1, "a reversal carries its marker");
                    let s = records::decode_billing_system(&counters[0].body).unwrap();
                    assert_eq!(s.key, [&t[..], b"INV-RJ", &a.reverses[..]].concat());
                } else {
                    assert!(counters.is_empty());
                }
                d.doc_id
            }
            // (S4.20 P4b2) a reconciliation: its insert only, keyed `4 ‖ namespace ‖ id`
            reconcile_route::RECONCILIATION_CREATE => {
                assert!(docs.len() == 1 && writes.len() == 1);
                let d = records::decode_billing_document(&docs[0].body).unwrap();
                assert_eq!(d.doc_kind, records::DOC_KIND_RECONCILIATION);
                assert_eq!(d.namespace_id, n.to_vec());
                d.doc_id
            }
            // (S4.20 P4b2) an accept: corrections and its marker only, at most 16; (S4.20 P5a, XO G1/G2) each correction
            // with its index row, and the namespace's sequence moved once
            reconcile_route::RECONCILIATION_ACCEPT => {
                assert!(docs.is_empty() && invoices.is_empty());
                let all: Vec<records::UsageCorrection> = writes
                    .iter()
                    .filter(|w| w.family == FAMILY_CORRECTION)
                    .map(|w| records::decode_usage_correction(&w.body).unwrap())
                    .collect();
                let corrections = all.len();
                // (S4.20 P5a c4) an index row per level correction only
                let levels = all.iter().filter(|c| c.level_delta != 0).count();
                let (seq, index, markers) = split_system(t, n, &counters);
                assert_eq!(markers.len(), 1, "the accept marker");
                assert_eq!(seq.len(), 1, "the sequence moved once");
                assert_eq!(index.len(), levels, "one index row per level correction");
                assert_eq!(corrections + levels + 2, writes.len());
                assert!(corrections <= 16);
                let s = records::decode_billing_system(&markers[0].body).unwrap();
                assert_eq!(&s.key[..22], [&t[..], b"INV-RA"].concat().as_slice());
                s.key[22..].to_vec()
            }
            other => panic!("a commit inside {other}"),
        }
    }

    /// Storage's stored-row rules (route_audit::stored_rules): `false` refuses the commit, nothing written.
    fn stored_ok(&self, t: [u8; 16], n: [u8; 16], writes: &[W], rows: &Rows) -> bool {
        // (S4.20 P5a, XO G1/G2) storage's correction_seq: the sequence moves by exactly the commit's corrections (an
        // insert at n, or n past the stored value), each correction has its index row at (old, new], field for field
        let corrections: Vec<records::UsageCorrection> = writes
            .iter()
            .filter(|w| w.family == FAMILY_CORRECTION)
            .map(|w| records::decode_usage_correction(&w.body).unwrap())
            .collect();
        let systems: Vec<&W> = writes
            .iter()
            .filter(|w| w.family == FAMILY_SYSTEM)
            .collect();
        let (seq, index, _) = split_system(t, n, &systems);
        let n_corr = u64::try_from(corrections.len()).unwrap();
        match seq.as_slice() {
            [] if n_corr == 0 && index.is_empty() => {}
            [s] if n_corr > 0 => {
                let to = records::decode_billing_system(&s.body).unwrap().last_number;
                let from = match (s.expected, rows.get(&s.key)) {
                    (None, None) => 0,
                    (Some(e), Some((body, rev))) if e == *rev => {
                        records::decode_billing_system(body).unwrap().last_number
                    }
                    // a stale or absent expectation: the store's MD_CONFLICT below
                    _ => to - n_corr,
                };
                // (S4.20 P5a c4, review MED-1) the i-th correction is seq from + i; a level correction has its one
                // index row there, naming it, and a counter-only one none
                let mut want: BTreeMap<u64, records::CorrectionIndexEntry> = ((from + 1)..=to)
                    .zip(&corrections)
                    .filter(|(_, c)| c.level_delta != 0)
                    .map(|(s, c)| (s, records::CorrectionIndexEntry::of(c)))
                    .collect();
                if from + n_corr != to || index.len() != want.len() {
                    return false;
                }
                for i in &index {
                    let b = records::decode_billing_system(&i.body).unwrap();
                    if i.expected.is_some()
                        || want.remove(&b.last_number).as_ref() != b.correction.as_ref()
                        || b.correction.is_none()
                    {
                        return false;
                    }
                }
            }
            _ => return false,
        }
        for w in writes {
            match w.family {
                FAMILY_SYSTEM if !split_system(t, n, &[w]).2.is_empty() => {
                    let new = records::decode_billing_system(&w.body).unwrap();
                    let ok = match (w.expected, rows.get(&w.key)) {
                        (None, None) => new.last_number == 1,
                        (Some(e), Some((body, rev))) if e == *rev => {
                            records::decode_billing_system(body).unwrap().last_number + 1
                                == new.last_number
                        }
                        _ => true,
                    };
                    if !ok {
                        return false;
                    }
                }
                // (S4.20 P4b2) an accept's corrections are exactly its stored reconciliation's proposals
                FAMILY_CORRECTION => {
                    let c = records::decode_usage_correction(&w.body).unwrap();
                    let rk = [
                        header(t, FAMILY_DOCUMENT),
                        vec![4],
                        n.to_vec(),
                        c.reconciliation_id.clone(),
                    ]
                    .concat();
                    let Some((body, _)) = rows.get(&rk) else {
                        return false;
                    };
                    let r = records::decode_billing_document(body).unwrap();
                    let props = r.reconciliation.unwrap().proposals;
                    let n_corr = writes
                        .iter()
                        .filter(|w| w.family == FAMILY_CORRECTION)
                        .count();
                    let one = props.iter().any(|p| {
                        p.meter_ordinal == c.meter_ordinal
                            && p.bucket_id == c.bucket_id
                            && p.interval_start_ms == c.interval_start_ms
                            && p.delta == c.level_delta
                    });
                    if n_corr != props.len() || !one || c.quantity != "0" {
                        return false;
                    }
                }
                FAMILY_DOCUMENT
                    if records::decode_billing_document(&w.body).unwrap().doc_kind
                        == records::DOC_KIND_RECONCILIATION => {}
                // (S4.20 P4b2) an adjustment's invoice is a stored Draft of this namespace and currency; a reversal's
                // target a stored non-reversal adjustment of it
                FAMILY_DOCUMENT
                    if records::decode_billing_document(&w.body).unwrap().doc_kind
                        == records::DOC_KIND_ADJUSTMENT =>
                {
                    let d = records::decode_billing_document(&w.body).unwrap();
                    let ik = [header(t, FAMILY_INVOICE), d.invoice_id.clone()].concat();
                    let Some((body, _)) = rows.get(&ik) else {
                        return false;
                    };
                    let i = records::decode_invoice(body).unwrap();
                    if i.state != invoice_state::DRAFT
                        || i.namespace().unwrap() != Some(n)
                        || i.currency != d.currency
                    {
                        return false;
                    }
                    let a = d.adjustment.unwrap();
                    if a.kind == records::adjustment_kind::REVERSAL {
                        let tk = [
                            header(t, FAMILY_DOCUMENT),
                            vec![1],
                            d.invoice_id.clone(),
                            a.reverses.clone(),
                        ]
                        .concat();
                        let ok = rows.get(&tk).is_some_and(|(b, _)| {
                            records::decode_billing_document(b)
                                .unwrap()
                                .adjustment
                                .is_some_and(|x| x.kind != records::adjustment_kind::REVERSAL)
                        });
                        if !ok {
                            return false;
                        }
                    }
                }
                FAMILY_DOCUMENT => {
                    let d = records::decode_billing_document(&w.body).unwrap();
                    let ik = [header(t, FAMILY_INVOICE), d.invoice_id.clone()].concat();
                    let Some((body, _)) = rows.get(&ik) else {
                        return false;
                    };
                    let i = records::decode_invoice(body).unwrap();
                    if i.state != invoice_state::FINALIZED
                        || i.namespace().unwrap() != Some(n)
                        || i.currency != d.currency
                    {
                        return false;
                    }
                    // (S4.20 P4b2, #4091 L2) a credit note's lines are below the invoice's line count
                    let count = i.line_count.max(u32::try_from(i.lines.len()).unwrap());
                    if d.credit_note
                        .as_ref()
                        .is_some_and(|c| c.lines.iter().any(|l| l.invoice_line >= count))
                    {
                        return false;
                    }
                    if let Some(p) = d
                        .payment
                        .as_ref()
                        .filter(|p| p.kind == payment_kind::REVERSAL)
                    {
                        // (S4.20 P4b1) the target is keyed under its (this) invoice
                        let tk = [
                            header(t, FAMILY_DOCUMENT),
                            vec![3],
                            d.invoice_id.clone(),
                            p.reverses.clone(),
                        ]
                        .concat();
                        let Some((body, _)) = rows.get(&tk) else {
                            return false;
                        };
                        let r = records::decode_billing_document(body).unwrap();
                        let q = r.payment.unwrap();
                        if !matches!(q.kind, 1 | 2)
                            || r.invoice_id != d.invoice_id
                            || r.namespace_id != d.namespace_id
                        {
                            return false;
                        }
                    }
                }
                _ => {}
            }
        }
        true
    }

    fn commit(
        &self,
        t: [u8; 16],
        n: [u8; 16],
        r: &DispatchRequest,
        outer: &DispatchRequest,
    ) -> Forwarded {
        let c: RecordsCommit = serde_json::from_slice(&r.body).unwrap();
        assert!(c.ack.is_none());
        let binding = r
            .idempotency
            .as_ref()
            .expect("a route commit carries field 9");
        let fp = binding.fingerprint().unwrap();
        let actor = r.principal.as_ref().unwrap().principal_id.clone();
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
                FAMILY_DOCUMENT => BILLING_DOCUMENT_SCHEMA_ID,
                FAMILY_SYSTEM => BILLING_SYSTEM_SCHEMA_ID,
                FAMILY_PAGE => records::INVOICE_INPUT_PAGE_SCHEMA_ID,
                FAMILY_CORRECTION => records::USAGE_CORRECTION_SCHEMA_ID,
                f => panic!("a route write of family {f:#x}"),
            };
            assert_eq!(v.header.schema_id, schema);
            writes.push(W {
                key,
                family: w.family,
                body: v.body,
                kind: w.kind,
                expected: w.expected_revision,
            });
        }
        // (a) the agent's relay: the lend check, before anything is forwarded
        if self.lend(&writes, outer).is_err() {
            return refused_with(ext::EXT_CAPABILITY_DENIED, &r.request_id);
        }
        let resource = if writes.is_empty() {
            Vec::new()
        } else {
            self.transition(t, n, &writes, outer)
        };
        if !writes.is_empty() {
            let hook = self.hook.lock().unwrap().take();
            if let Some(h) = hook {
                h(self);
            }
        }
        // SEAM-20 INV-ERR-24: the actor's record first; a replay writes nothing
        let mut idem = self.idem.lock().unwrap();
        if let Some(rec) = idem.get(&(actor.clone(), fp)) {
            if rec.digest != binding.binding_digest || rec.operation != outer.operation {
                return refused_with(err::ERR_IDEMPOTENCY_KEY_REUSED, &r.request_id);
            }
            return ok_json(&CommitAnswer {
                written: 0,
                acked_order: None,
                audit_ref: Some(hex(&rec.audit)),
                replayed_resource: Some(hex(&rec.resource)),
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
        if !self.stored_ok(t, n, &writes, &rows) {
            return refused_with(md::MD_SCOPE_VIOLATION, &r.request_id);
        }
        for w in &writes {
            let fine = match w.kind {
                WriteKind::Insert => w.expected.is_none() && !rows.contains_key(&w.key),
                WriteKind::Replace => {
                    w.expected.is_some() && rows.get(&w.key).map(|(_, rev)| *rev) == w.expected
                }
                WriteKind::Put => panic!("an unconditional put"),
            };
            if !fine {
                return refused_with(md::MD_CONFLICT, &r.request_id);
            }
        }
        for w in &writes {
            let rev = rows.get(&w.key).map_or(1, |(_, rev)| rev + 1);
            rows.insert(w.key.clone(), (w.body.clone(), rev));
        }
        let mut n_audit = self.audits.lock().unwrap();
        *n_audit += 1;
        let audit = vec![0xAD, *n_audit, 0x5E, 0x18];
        idem.insert(
            (actor, fp),
            Idem {
                digest: binding.binding_digest.clone(),
                operation: outer.operation.clone(),
                resource,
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

    /// The commits of request `rid` that carried writes.
    fn writing_commits(&self, rid: [u8; 16]) -> Vec<RecordsCommit> {
        self.calls()
            .iter()
            .filter(|c| c.operation == OPERATION_RECORDS_COMMIT && c.request_id == rid)
            .map(|c| serde_json::from_slice::<RecordsCommit>(&c.body).unwrap())
            .filter(|c| !c.writes.is_empty())
            .collect()
    }

    fn put(&self, key: Vec<u8>, body: Vec<u8>) {
        self.rows.lock().unwrap().insert(key, (body, 1));
    }

    fn set_hook(&self, h: Hook) {
        *self.hook.lock().unwrap() = Some(h);
    }
}

/// The dispatch's answer over `s` (the invoice or the document routes), with `req` the open dispatch.
fn run(s: &Stand, req: &DispatchRequest) -> DispatchResponse {
    s.outer.lock().unwrap().push(req.clone());
    let r = if serves(&req.operation) {
        route(req, s)
    } else if adjustment_route::serves(&req.operation) {
        // (S4.20 P4b2)
        adjustment_route::route(req, s)
    } else if reconcile_route::serves(&req.operation) {
        reconcile_route::route(req, s)
    } else {
        inv::route(req, s)
    };
    s.outer.lock().unwrap().pop();
    r
}

// ---- fixtures -----------------------------------------------------------------------------------------------------

fn key(scope: AdminScope, family: u8, build: impl FnOnce(&mut KeyBuf)) -> Vec<u8> {
    let mut k = KeyBuf::administrative(scope, family).unwrap();
    build(&mut k);
    k.as_bytes().to_vec()
}

fn status(ns: [u8; 16], start: i64) -> IntervalStatus {
    IntervalStatus {
        state: interval_state::CLOSED,
        reasons: Vec::new(),
        barrier_time_ms: start + H + CLOSING_GRACE_MS,
        time_quality: 3,
        evidence_unqualified: false,
        development_clock: true,
        development_interval: false,
        closed_at_ms: start + H + CLOSING_GRACE_MS + 1,
        namespace_id: ns.to_vec(),
    }
}

/// Two closed development-clock hours from P0 in `ns` of 1,500,000 `requests.read`: an invoice total of 0.6 USD.
fn seed_closed(s: &Stand, ns: [u8; 16]) {
    let ordinal = meter::by_id("requests.read").unwrap().ordinal.0;
    for k in 0..2 {
        let start = P0 + k * H;
        s.put(
            key(AdminScope::Tenant(TA), FAMILY_STATUS, |b| {
                b.id(&ns).unwrap().u64(u64::try_from(start).unwrap());
            }),
            records::encode_interval_status(&status(ns, start)).unwrap(),
        );
    }
    for (start, bucket, q) in [
        (P0, 0xB1u8, 600_000i128),
        (P0, 0xB2, 400_000),
        (P0 + H, 0xB1, 500_000),
    ] {
        let k = key(AdminScope::Tenant(TA), FAMILY_USAGE, |b| {
            b.u64(u64::try_from(start).unwrap()).u16(ordinal);
            b.id(&ns)
                .unwrap()
                .id_or_zero(Some(&[bucket; 16]))
                .unwrap()
                .u8(0)
                .id_or_zero(None)
                .unwrap();
        });
        s.put(
            k,
            records::encode_interval_usage(&IntervalUsage {
                quantity: q.to_string(),
                level_delta: 0,
            })
            .unwrap(),
        );
    }
}

fn rt(lower: i64) -> ConsumerReadTime {
    let now = QualifiedNow::new(
        UnixMillis::from_millis(lower),
        UnixMillis::from_millis(lower + 250),
        TimePolicyGeneration::new(1).unwrap(),
        TimeEvidenceId::new(1).unwrap(),
        NodeId::from_bytes([0x5C; 16]).unwrap(),
    )
    .unwrap();
    let (bytes, code, dev) = ReadTime::sampled(now, TimeQuality::TestClock, true)
        .unwrap()
        .to_wire();
    ConsumerReadTime {
        qualified_now: hex(&bytes),
        quality: code,
        development: dev,
    }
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

fn binding(fp: u8, digest: u8) -> IdempotencyBinding {
    IdempotencyBinding {
        key_fingerprint: vec![fp; 8],
        binding_digest: vec![digest; 32],
        actor_key_digest: vec![0xAC; 32],
    }
}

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

fn ns_text(n: [u8; 16]) -> String {
    NamespaceId::from_bytes(n).unwrap().to_text()
}

fn ix_text(i: [u8; 16]) -> String {
    InvoiceId::from_bytes(i).unwrap().to_text()
}

fn py_text(i: [u8; 16]) -> String {
    PaymentRecordId::from_bytes(i).unwrap().to_text()
}

/// Drafts invoice `id` of `ns` (key fingerprint `fp`) and, when `finalize`, finalizes it.
fn invoice(s: &Stand, ns: [u8; 16], id: [u8; 16], fp: u8, finalize: bool) {
    let draft = DispatchRequest {
        body: serde_json::to_vec(&serde_json::json!({
            "namespace_id": ns_text(ns),
            "period_start_ms": P0.to_string(),
            "period_end_ms": (P0 + 2 * H).to_string(),
        }))
        .unwrap(),
        idempotency: Some(binding(fp, fp)),
        lent_ids: vec![LentIds {
            kind: u32::from(<InvoiceKind as IdKind>::KIND_CODE),
            ids: vec![id.to_vec()],
        }],
        ..base(
            inv::CREATE_OPERATION,
            [0x70, fp, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            TA,
            ns,
        )
    };
    let r = run(s, &draft);
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    if finalize {
        let f = DispatchRequest {
            body: b"{}".to_vec(),
            path_params: vec![PathParam {
                name: inv::PARAM_INVOICE_ID.to_owned(),
                value: ix_text(id),
            }],
            if_match: Some(1),
            idempotency: Some(binding(fp + 1, fp + 1)),
            ..base(
                inv::FINALIZE_OPERATION,
                [0x71, fp, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                TA,
                ns,
            )
        };
        let r = run(s, &f);
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    }
}

/// The stand-in with IA (0.6 USD) finalized in NS, IB finalized in NS2 and IC a draft in NS, at storage time NOW.
fn setup() -> Stand {
    let s = Stand::default();
    *s.read_time.lock().unwrap() = Some(rt(NOW));
    seed_closed(&s, NS);
    seed_closed(&s, NS2);
    invoice(&s, NS, IA, 0x10, true);
    invoice(&s, NS2, IB, 0x20, true);
    invoice(&s, NS, IC, 0x30, false);
    s.clear_log();
    s
}

/// A credit note against `inv_id` of `lines` (`(invoice_line, amount)`) in `currency`, under key `(fp, digest)`, lent
/// `lent`.
#[allow(clippy::too_many_arguments)]
fn cn_req(
    rid: [u8; 16],
    t: [u8; 16],
    n: [u8; 16],
    inv_id: [u8; 16],
    lines: &[(&str, &str)],
    currency: &str,
    (fp, digest): (u8, u8),
    lent: &[[u8; 16]],
) -> DispatchRequest {
    let lines: Vec<_> = lines
        .iter()
        .map(|(l, a)| serde_json::json!({"invoice_line": l, "amount": a}))
        .collect();
    DispatchRequest {
        body: serde_json::to_vec(&serde_json::json!({
            "namespace_id": ns_text(n),
            "invoice_id": ix_text(inv_id),
            "currency": currency,
            "reason_code": "service_credit",
            "lines": lines,
        }))
        .unwrap(),
        idempotency: Some(binding(fp, digest)),
        lent_ids: vec![LentIds {
            kind: u32::from(<CreditNoteKind as IdKind>::KIND_CODE),
            ids: lent.iter().map(|i| i.to_vec()).collect(),
        }],
        ..base(CREDIT_NOTE_CREATE, rid, t, n)
    }
}

/// The usual credit note: one line on invoice line 0 of IA, in USD.
fn cn(amount: &str, fp: u8, lent: [u8; 16]) -> DispatchRequest {
    cn_req(RID, TA, NS, IA, &[("0", amount)], "USD", (fp, fp), &[lent])
}

/// A payment against `inv_id` with the body's other members `extra`.
#[allow(clippy::too_many_arguments)]
fn pay_req(
    rid: [u8; 16],
    n: [u8; 16],
    inv_id: [u8; 16],
    kind: &str,
    amount: &str,
    extra: &serde_json::Value,
    fp: u8,
    lent: [u8; 16],
) -> DispatchRequest {
    let mut body = serde_json::json!({
        "namespace_id": ns_text(n),
        "invoice_id": ix_text(inv_id),
        "kind": kind,
        "currency": "USD",
        "amount": amount,
        "received_at_ms": (NOW - 1000).to_string(),
    });
    for (k, v) in extra.as_object().unwrap() {
        body[k] = v.clone();
    }
    DispatchRequest {
        body: serde_json::to_vec(&body).unwrap(),
        idempotency: Some(binding(fp, fp)),
        lent_ids: vec![LentIds {
            kind: u32::from(<PaymentRecordKind as IdKind>::KIND_CODE),
            ids: vec![lent.to_vec()],
        }],
        ..base(PAYMENT_CREATE, rid, TA, n)
    }
}

/// An external-reference payment of `amount` against IA.
fn pay(kind: &str, amount: &str, fp: u8, lent: [u8; 16]) -> DispatchRequest {
    pay_req(
        RID,
        NS,
        IA,
        kind,
        amount,
        &serde_json::json!({"external_reference": "wire 2026-10-01 #88342"}),
        fp,
        lent,
    )
}

fn reversal(of: [u8; 16], amount: &str, fp: u8, lent: [u8; 16]) -> DispatchRequest {
    pay_req(
        RID,
        NS,
        IA,
        "reversal",
        amount,
        &serde_json::json!({"reverses": py_text(of)}),
        fp,
        lent,
    )
}

/// A GET of `op`; (S4.20 P4b1) a document get names its invoice IA as the query word `invoice_id` (field 7).
fn get_doc(op: &str, param: &str, text: String, n: [u8; 16]) -> DispatchRequest {
    let mut r = get_doc_of(op, param, text, n, IA);
    if op == inv::GET_OPERATION {
        r.query.clear();
    }
    r
}

/// A document GET of `op` naming invoice `invoice` (field 7).
fn get_doc_of(
    op: &str,
    param: &str,
    text: String,
    n: [u8; 16],
    invoice: [u8; 16],
) -> DispatchRequest {
    DispatchRequest {
        path_params: vec![PathParam {
            name: param.to_owned(),
            value: text,
        }],
        query: vec![PathParam {
            name: QUERY_INVOICE_ID.to_owned(),
            value: ix_text(invoice),
        }],
        ..base(op, RID, TA, n)
    }
}

fn get_invoice(n: [u8; 16], id: [u8; 16]) -> DispatchRequest {
    get_doc(inv::GET_OPERATION, inv::PARAM_INVOICE_ID, ix_text(id), n)
}

fn json(r: &DispatchResponse) -> serde_json::Value {
    serde_json::from_slice(&r.body).unwrap()
}

fn created(s: &Stand, req: &DispatchRequest) -> DispatchResponse {
    let r = run(s, req);
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    assert!(
        !r.audit_ref.is_empty(),
        "acknowledged after storage's audit row"
    );
    assert!(r.etag_revision.is_none(), "a document carries no ETag");
    r
}

/// The invoice IA's `(amount_due, payment_status)` from its GET.
fn due(s: &Stand) -> (String, String) {
    let r = run(s, &get_invoice(NS, IA));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let v = json(&r);
    (
        v["amount_due"].as_str().unwrap().to_owned(),
        v["payment_status"].as_str().unwrap().to_owned(),
    )
}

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

/// `req` is refused with `code` and nothing is written.
fn refused_unwritten(s: &Stand, req: &DispatchRequest, code: ErrorCode, what: &str) {
    let before = s.snapshot();
    s.clear_log();
    let r = run(s, req);
    assert_refused(&r, code, what);
    assert_eq!(s.snapshot(), before, "{what}: nothing written");
    assert!(
        s.writing_commits(<[u8; 16]>::try_from(req.request_id.as_slice()).unwrap())
            .is_empty(),
        "{what}: no commit with writes reached storage"
    );
}

fn counter(s: &Stand) -> Option<(u64, u64)> {
    let k = key(AdminScope::System, FAMILY_SYSTEM, |b| {
        b.u8(1).esc(&[&TA[..], b"INV-CN"].concat());
    });
    s.rows
        .lock()
        .unwrap()
        .get(&k)
        .map(|(b, rev)| (records::decode_billing_system(b).unwrap().last_number, *rev))
}

// ---- ALLOW --------------------------------------------------------------------------------------------------------

/// ALLOW (CT-BIL-19/20, INV-BIL-10/-14): a super administrator issues a credit note against the finalized 0.6 USD
/// invoice (its first number, INV-CN-2026-000001, in ONE commit: the 0x1E insert under the lent ID and the counter's
/// insert at 1), then records payments; the invoice GET derives amount_due and payment_status after each: unpaid 0.6
/// → unpaid 0.5 → partially_paid 0.3 → paid 0. The document GETs answer the creates' bytes, with no ETag.
#[test]
fn s420p4a_allow_issue_a_credit_note_and_record_payments_status_moves_to_paid() {
    let s = setup();
    assert_eq!(due(&s), ("0.6".to_owned(), "unpaid".to_owned()));

    s.clear_log();
    let c = created(&s, &cn("-0.1", 1, cn_id(1)));
    let v = json(&c);
    assert_eq!(
        v["credit_note_id"],
        CreditNoteId::from_bytes(cn_id(1)).unwrap().to_text()
    );
    assert_eq!(v["tenant_id"], TenantId::from_bytes(TA).unwrap().to_text());
    assert_eq!(v["namespace_id"], ns_text(NS));
    assert_eq!(v["invoice_id"], ix_text(IA));
    assert_eq!(v["number"], "INV-CN-2026-000001");
    assert_eq!(v["seq"], "1");
    assert_eq!(v["currency"], "USD");
    assert_eq!(v["reason_code"], "service_credit");
    assert_eq!(
        v["lines"],
        serde_json::json!([{"invoice_line": "0", "amount": "-0.1"}])
    );
    assert_eq!(v["total"], "-0.1");
    assert_eq!(v["issued_at_ms"], NOW.to_string());
    let commits = s.writing_commits(RID);
    assert_eq!(commits.len(), 1, "one transaction");
    let w = &commits[0].writes;
    assert_eq!(w.len(), 2);
    assert_eq!(
        (w[0].family, w[0].kind, w[0].expected_revision),
        (FAMILY_DOCUMENT, WriteKind::Insert, None)
    );
    assert_eq!(
        (w[1].family, w[1].kind, w[1].expected_revision),
        (FAMILY_SYSTEM, WriteKind::Insert, None)
    );
    assert_eq!(counter(&s), Some((1, 1)));
    let stored = {
        // (S4.20 P4b1) keyed `2 ‖ invoice ‖ id`
        let k = key(AdminScope::Tenant(TA), FAMILY_DOCUMENT, |b| {
            b.u8(2).id(&IA).unwrap().id(&cn_id(1)).unwrap();
        });
        records::decode_billing_document(&s.rows.lock().unwrap()[&k].0).unwrap()
    };
    assert_eq!(stored.actor, SUPER.to_vec());
    assert_eq!(stored.idempotency_key, idem_key_of(&[1; 8]));
    assert_eq!(
        stored.credit_note.as_ref().unwrap().total_minor,
        "-10",
        "minor units"
    );
    let g = run(
        &s,
        &get_doc(
            CREDIT_NOTE_GET,
            PARAM_CREDIT_NOTE_ID,
            CreditNoteId::from_bytes(cn_id(1)).unwrap().to_text(),
            NS,
        ),
    );
    assert_eq!(g.status, 200);
    assert_eq!(g.body, c.body, "the get answers the create's bytes");
    assert!(g.etag_revision.is_none() && g.audit_ref.is_empty());
    assert_eq!(due(&s), ("0.5".to_owned(), "unpaid".to_owned()));

    let p = created(&s, &pay("external_reference", "0.2", 2, py_id(1)));
    let v = json(&p);
    assert_eq!(v["payment_record_id"], py_text(py_id(1)));
    assert_eq!(v["kind"], "external_reference");
    assert_eq!(v["amount"], "0.2");
    assert_eq!(v["external_reference"], "wire 2026-10-01 #88342");
    assert_eq!(v["received_at_ms"], (NOW - 1000).to_string());
    assert_eq!(v["recorded_at_ms"], NOW.to_string());
    assert!(v.get("reverses").is_none());
    let g = run(
        &s,
        &get_doc(PAYMENT_GET, PARAM_PAYMENT_RECORD_ID, py_text(py_id(1)), NS),
    );
    assert_eq!(
        (g.status, &g.body),
        (200, &p.body),
        "the get answers the create's bytes"
    );
    assert_eq!(due(&s), ("0.3".to_owned(), "partially_paid".to_owned()));

    created(&s, &pay("manual_entry", "0.3", 3, py_id(2)));
    assert_eq!(due(&s), ("0".to_owned(), "paid".to_owned()));
    assert_eq!(counter(&s), Some((1, 1)), "a payment moves no counter");
}

/// ALLOW (CT-BIL-20): overpaid, then a refund and a reversal raise amount_due again (paid → overpaid → paid →
/// unpaid); a reversal names its target and has no external reference.
#[test]
fn s420p4a_allow_overpaid_then_refund_and_reversal_raise_amount_due() {
    let s = setup();
    created(&s, &pay("external_reference", "0.6", 1, py_id(1)));
    assert_eq!(due(&s), ("0".to_owned(), "paid".to_owned()));
    created(&s, &pay("manual_entry", "0.1", 2, py_id(2)));
    assert_eq!(due(&s), ("-0.1".to_owned(), "overpaid".to_owned()));
    created(&s, &pay("refund", "0.1", 3, py_id(3)));
    assert_eq!(due(&s), ("0".to_owned(), "paid".to_owned()));
    let r = created(&s, &reversal(py_id(1), "0.6", 4, py_id(4)));
    let v = json(&r);
    assert_eq!(v["kind"], "reversal");
    assert_eq!(v["reverses"], py_text(py_id(1)));
    assert!(v.get("external_reference").is_none());
    assert_eq!(due(&s), ("0.6".to_owned(), "unpaid".to_owned()));
}

/// ALLOW (INV-BIL-14): a draft's GET shows neither amount_due nor payment_status and reads no document.
#[test]
fn s420p4a_allow_a_draft_get_shows_no_settlement() {
    let s = setup();
    let r = run(&s, &get_invoice(NS, IC));
    assert_eq!(r.status, 200);
    let v = json(&r);
    assert_eq!(v["state"], "draft");
    assert!(v.get("amount_due").is_none() && v.get("payment_status").is_none());
    assert!(
        !s.calls()
            .iter()
            .any(|c| c.operation == OPERATION_RECORDS_READ
                && serde_json::from_slice::<RecordsRead>(&c.body)
                    .unwrap()
                    .family
                    == FAMILY_DOCUMENT),
        "a draft's get scans nothing"
    );
}

/// ALLOW twin of the secret screen (INV-BIL-15): an ordinary reference holding a non-Luhn 16-digit run is recorded.
#[test]
fn s420p4a_allow_a_non_luhn_reference_is_recorded() {
    let s = setup();
    let r = created(
        &s,
        &pay_req(
            RID,
            NS,
            IA,
            "external_reference",
            "0.1",
            &serde_json::json!({"external_reference": "SEPA 4111111111111112"}),
            1,
            py_id(1),
        ),
    );
    assert_eq!(json(&r)["external_reference"], "SEPA 4111111111111112");
}

// ---- DENY ---------------------------------------------------------------------------------------------------------

/// DENY (INV-BIL-10): a credit note or a payment against a draft is ERR_FAILED_PREREQUISITE, nothing written.
#[test]
fn s420p4a_deny_documents_against_a_draft() {
    let s = setup();
    refused_unwritten(
        &s,
        &cn_req(
            RID,
            TA,
            NS,
            IC,
            &[("0", "-0.1")],
            "USD",
            (1, 1),
            &[cn_id(1)],
        ),
        err::ERR_FAILED_PREREQUISITE,
        "a credit note on a draft",
    );
    refused_unwritten(
        &s,
        &pay_req(
            RID,
            NS,
            IC,
            "manual_entry",
            "0.1",
            &serde_json::json!({}),
            2,
            py_id(1),
        ),
        err::ERR_FAILED_PREREQUISITE,
        "a payment on a draft",
    );
    assert_eq!(counter(&s), None);
}

/// DENY (CT-BIL-19, INV-BIL-10): a credit over what remains is BIL_CREDIT_EXCEEDS_INVOICE and uses no number: the
/// next note that fits is 000002.
#[test]
fn s420p4a_deny_credit_over_the_remaining_total_uses_no_number() {
    let s = setup();
    created(&s, &cn("-0.5", 1, cn_id(1)));
    refused_unwritten(
        &s,
        &cn("-0.2", 2, cn_id(2)),
        bil::BIL_CREDIT_EXCEEDS_INVOICE,
        "0.5 + 0.2 > 0.6",
    );
    assert_eq!(counter(&s), Some((1, 1)), "no number used");
    let r = created(&s, &cn("-0.1", 3, cn_id(3)));
    assert_eq!(json(&r)["number"], "INV-CN-2026-000002");
    refused_unwritten(
        &s,
        &cn("-0.01", 4, cn_id(4)),
        bil::BIL_CREDIT_EXCEEDS_INVOICE,
        "fully credited",
    );
    assert_eq!(due(&s), ("0".to_owned(), "paid".to_owned()));
}

/// DENY: a currency other than the invoice's is BIL_CURRENCY_MISMATCH; a line the invoice lacks, a duplicate line, a
/// non-negative credit or a non-positive payment is MGT_FIELD_INVALID; nothing written.
#[test]
fn s420p4a_deny_currency_mismatch_and_invalid_lines_and_amounts() {
    let s = setup();
    refused_unwritten(
        &s,
        &cn_req(
            RID,
            TA,
            NS,
            IA,
            &[("0", "-0.1")],
            "EUR",
            (1, 1),
            &[cn_id(1)],
        ),
        bil::BIL_CURRENCY_MISMATCH,
        "a EUR note on a USD invoice",
    );
    let mut p = pay("manual_entry", "0.1", 2, py_id(1));
    let mut b: serde_json::Value = serde_json::from_slice(&p.body).unwrap();
    b["currency"] = "EUR".into();
    p.body = serde_json::to_vec(&b).unwrap();
    refused_unwritten(
        &s,
        &p,
        bil::BIL_CURRENCY_MISMATCH,
        "a EUR payment on a USD invoice",
    );
    for (lines, what) in [
        (&[("1", "-0.1")][..], "an invoice line the invoice lacks"),
        (&[("0", "-0.1"), ("0", "-0.1")][..], "a line credited twice"),
        (&[("0", "0.1")][..], "a positive credit"),
        (&[("0", "0")][..], "a zero credit"),
        (&[("00", "-0.1")][..], "a non-canonical line index"),
    ] {
        refused_unwritten(
            &s,
            &cn_req(RID, TA, NS, IA, lines, "USD", (3, 3), &[cn_id(3)]),
            mgt::MGT_FIELD_INVALID,
            what,
        );
    }
    refused_unwritten(
        &s,
        &cn("-0.001", 4, cn_id(4)),
        bil::BIL_PRECISION_EXCEEDED,
        "more decimals than USD has",
    );
    refused_unwritten(
        &s,
        &pay("manual_entry", "0", 5, py_id(5)),
        mgt::MGT_FIELD_INVALID,
        "a zero payment",
    );
    refused_unwritten(
        &s,
        &pay("manual_entry", "-0.1", 6, py_id(6)),
        mgt::MGT_FIELD_INVALID,
        "a negative payment",
    );
    assert_eq!(counter(&s), None);
}

/// DENY (CT-BIL-21, INV-BIL-15): a card number (Luhn), a CVV-like field or a track marker in external_reference is
/// BIL_PAYMENT_SECRET_REJECTED before anything is read or written: no nested call reached the stand-in.
#[test]
fn s420p4a_deny_card_data_in_the_reference_nothing_read_or_written() {
    let s = setup();
    for (i, reference) in [
        "card 4111 1111 1111 1111",
        "4111-1111-1111-1111",
        "exp 12/28 CVV: 123",
        "cvc2=999",
        "%B4111111111111111^DOE/J",
        ";4111111111111111=2812",
    ]
    .into_iter()
    .enumerate()
    {
        let n = u8::try_from(i).unwrap() + 1;
        let before = s.snapshot();
        s.clear_log();
        let r = run(
            &s,
            &pay_req(
                RID,
                NS,
                IA,
                "external_reference",
                "0.1",
                &serde_json::json!({"external_reference": reference}),
                n,
                py_id(n),
            ),
        );
        assert_refused(&r, bil::BIL_PAYMENT_SECRET_REJECTED, "card data");
        assert!(
            !String::from_utf8_lossy(&r.body).contains(reference),
            "the refusal never echoes the value"
        );
        assert!(
            s.calls().is_empty(),
            "nothing read or written before the screen"
        );
        assert_eq!(s.snapshot(), before);
    }
    // the screen applies to every kind that carries a reference, a refund included
    s.clear_log();
    let r = run(
        &s,
        &pay_req(
            RID,
            NS,
            IA,
            "refund",
            "0.1",
            &serde_json::json!({"external_reference": "4111111111111111"}),
            9,
            py_id(9),
        ),
    );
    assert_refused(
        &r,
        bil::BIL_PAYMENT_SECRET_REJECTED,
        "a refund's card number",
    );
    assert!(s.calls().is_empty());
    // the bound: 257 bytes is MGT_FIELD_INVALID, 256 is recorded
    refused_unwritten(
        &s,
        &pay_req(
            RID,
            NS,
            IA,
            "manual_entry",
            "0.1",
            &serde_json::json!({"external_reference": "x".repeat(257)}),
            10,
            py_id(10),
        ),
        mgt::MGT_FIELD_INVALID,
        "a reference over 256 bytes",
    );
    created(
        &s,
        &pay_req(
            RID,
            NS,
            IA,
            "manual_entry",
            "0.1",
            &serde_json::json!({"external_reference": "x".repeat(256)}),
            11,
            py_id(11),
        ),
    );
}

/// DENY (INV-BIL-10): a reversal of a missing record, of another namespace's record, of a refund, or for another
/// amount is MGT_FIELD_INVALID; a second reversal of one record is ERR_FAILED_PREREQUISITE; a reversal without
/// `reverses`, or `reverses` on another kind, is MGT_FIELD_INVALID.
#[test]
fn s420p4a_deny_reversals_of_missing_foreign_wrong_kind_or_reversed_records() {
    let s = setup();
    created(&s, &pay("external_reference", "0.4", 1, py_id(1)));
    created(&s, &pay("refund", "0.1", 2, py_id(2)));
    // a payment of NS2's invoice IB, recorded through NS2's chain
    created(
        &s,
        &pay_req(
            RID,
            NS2,
            IB,
            "manual_entry",
            "0.2",
            &serde_json::json!({}),
            3,
            py_id(3),
        ),
    );
    refused_unwritten(
        &s,
        &reversal(py_id(0x77), "0.4", 4, py_id(4)),
        mgt::MGT_FIELD_INVALID,
        "a missing record",
    );
    refused_unwritten(
        &s,
        &reversal(py_id(3), "0.2", 5, py_id(5)),
        mgt::MGT_FIELD_INVALID,
        "another namespace's record",
    );
    refused_unwritten(
        &s,
        &reversal(py_id(2), "0.1", 6, py_id(6)),
        mgt::MGT_FIELD_INVALID,
        "a refund",
    );
    refused_unwritten(
        &s,
        &reversal(py_id(1), "0.3", 7, py_id(7)),
        mgt::MGT_FIELD_INVALID,
        "another amount",
    );
    refused_unwritten(
        &s,
        &pay_req(
            RID,
            NS,
            IA,
            "reversal",
            "0.4",
            &serde_json::json!({}),
            8,
            py_id(8),
        ),
        mgt::MGT_FIELD_INVALID,
        "a reversal naming nothing",
    );
    refused_unwritten(
        &s,
        &pay_req(
            RID,
            NS,
            IA,
            "manual_entry",
            "0.4",
            &serde_json::json!({"reverses": py_text(py_id(1))}),
            9,
            py_id(9),
        ),
        mgt::MGT_FIELD_INVALID,
        "reverses on a manual entry",
    );
    s.clear_log();
    created(&s, &reversal(py_id(1), "0.4", 10, py_id(10)));
    // the reversal's one commit: its 0x1E insert and its marker insert `tenant ‖ "INV-RV" ‖ reverses` at 1
    let commits = s.writing_commits(RID);
    assert_eq!(commits.len(), 1);
    let w = &commits[0].writes;
    assert_eq!(w.len(), 2, "the document and its marker");
    assert_eq!(
        (w[0].family, w[0].kind),
        (FAMILY_DOCUMENT, WriteKind::Insert)
    );
    assert_eq!(
        (w[1].family, w[1].kind, w[1].expected_revision),
        (FAMILY_SYSTEM, WriteKind::Insert, None)
    );
    let marker = [&TA[..], b"INV-RV", &py_id(1)[..]].concat();
    assert_eq!(unhex(&w[1].key).unwrap(), marker_key(TA, &marker));
    refused_unwritten(
        &s,
        &reversal(py_id(1), "0.4", 11, py_id(11)),
        err::ERR_FAILED_PREREQUISITE,
        "a double reversal",
    );
    // a payment of another kind writes no marker
    s.clear_log();
    created(&s, &pay("manual_entry", "0.1", 12, py_id(12)));
    assert_eq!(s.writing_commits(RID)[0].writes.len(), 1, "no 0x1F row");
}

/// CONCURRENCY (INV-BIL-10): two reversals of one payment interleave: both pass the scan, B commits first, A's marker
/// insert collides (MD_CONFLICT, nothing applied); A reads again with no further write and is ERR_FAILED_PREREQUISITE:
/// exactly one reversal lands.
#[test]
fn s420p4a_concurrency_two_reversals_of_one_payment_exactly_one_lands() {
    let s = setup();
    created(&s, &pay("external_reference", "0.6", 1, py_id(1)));
    s.set_hook(Box::new(|s: &Stand| {
        let mut b = reversal(py_id(1), "0.6", 9, py_id(0xB1));
        b.request_id = RID_B.to_vec();
        let r = run(s, &b);
        assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    }));
    let before_a = s.snapshot().len();
    s.clear_log();
    let r = run(&s, &reversal(py_id(1), "0.6", 8, py_id(0xA1)));
    assert_refused(
        &r,
        err::ERR_FAILED_PREREQUISITE,
        "the second of two reversals",
    );
    assert_eq!(
        s.writing_commits(RID).len(),
        1,
        "one lost commit, no second write"
    );
    assert_eq!(
        s.snapshot().len(),
        before_a + 2,
        "only B's reversal and its marker"
    );
    let reversals = s
        .snapshot()
        .values()
        .filter_map(|(b, _)| records::decode_billing_document(b).ok())
        .filter(|d| {
            d.payment
                .as_ref()
                .is_some_and(|p| p.kind == payment_kind::REVERSAL)
        })
        .count();
    assert_eq!(reversals, 1, "exactly one reversal landed");
    assert_eq!(due(&s), ("0.6".to_owned(), "unpaid".to_owned()));
}

/// The payment-record document `id` of `ns`'s invoice `inv_id`, as stored.
fn foreign_payment(ns: [u8; 16], inv_id: [u8; 16], id: [u8; 16]) -> (Vec<u8>, Vec<u8>) {
    let d = BillingDocument {
        doc_kind: DOC_KIND_PAYMENT_RECORD,
        tenant_id: TA.to_vec(),
        doc_id: id.to_vec(),
        namespace_id: ns.to_vec(),
        invoice_id: inv_id.to_vec(),
        currency: "USD".into(),
        actor: SUPER.to_vec(),
        idempotency_key: "00000000000000aa".into(),
        credit_note: None,
        payment: Some(PaymentRecordBody {
            kind: payment_kind::MANUAL_ENTRY,
            amount_minor: "1".into(),
            external_reference: String::new(),
            received_at_ms: 0,
            recorded_at_ms: NOW,
            reverses: Vec::new(),
        }),
        adjustment: None,
        reconciliation: None,
    };
    (
        key(AdminScope::Tenant(TA), FAMILY_DOCUMENT, |b| {
            b.u8(3).id(&inv_id).unwrap().id(&id).unwrap();
        }),
        records::encode_billing_document(&d).unwrap(),
    )
}

/// IA's own payment-record document `id` of `kind` and 1 minor unit, written straight to the store.
fn own_payment(kind: u32, id: [u8; 16]) -> (Vec<u8>, Vec<u8>) {
    let (k, _) = foreign_payment(NS, IA, id);
    let (_, b) = foreign_payment(NS, IA, id);
    let mut d = records::decode_billing_document(&b).unwrap();
    d.payment.as_mut().unwrap().kind = kind;
    (k, records::encode_billing_document(&d).unwrap())
}

/// DENY (and its allow twin): (S4.20 P4b1) the scan reads at most MAX_INVOICE_DOCUMENTS = 16 × 256 = 4096 of the
/// invoice's own documents: at the cap the issue and the invoice GET work; one more document is ERR_LIMIT_EXCEEDED for
/// both, nothing written. (Changed from P4a's tenant-wide cap: the documents filling it are IA's own now, since another
/// invoice's are never scanned.)
#[test]
fn s420p4a_deny_a_scan_past_the_cap_is_limit_exceeded() {
    let s = setup();
    let cap = MAX_INVOICE_DOCUMENTS;
    assert_eq!(cap, MAX_DOC_PAGES * 256);
    // IA's own documents: payments and refunds of 1 minor in pairs, one payment over: due 0.59
    for i in 0..cap - 1 {
        let b = u16::try_from(i).unwrap().to_be_bytes();
        let id = [0xE0, b[0], b[1], 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1];
        let kind = if i % 2 == 0 {
            payment_kind::MANUAL_ENTRY
        } else {
            payment_kind::REFUND
        };
        let (k, b) = own_payment(kind, id);
        s.put(k, b);
    }
    assert_eq!(
        due(&s),
        ("0.59".to_owned(), "partially_paid".to_owned()),
        "4095 documents"
    );
    created(&s, &cn("-0.1", 1, cn_id(1)));
    assert_eq!(
        due(&s),
        ("0.49".to_owned(), "partially_paid".to_owned()),
        "exactly 4096 documents"
    );
    let (k, b) = own_payment(payment_kind::MANUAL_ENTRY, [0xEF; 16]);
    s.put(k, b);
    let r = run(&s, &get_invoice(NS, IA));
    assert_refused(&r, err::ERR_LIMIT_EXCEEDED, "a GET past the scan");
    refused_unwritten(
        &s,
        &cn("-0.1", 2, cn_id(2)),
        err::ERR_LIMIT_EXCEEDED,
        "an issue past the scan",
    );
    assert_eq!(counter(&s), Some((1, 1)));
}

/// ALLOW (S4.20 P4b1, the per-invoice key): a tenant with more than 4,096 documents across many other invoices
/// (written straight to the store, in both namespaces) still has IA's GET, a credit-note issue and a reversal on IA:
/// the scan reads only IA's own prefixes.
#[test]
fn s420p4b1_allow_documents_of_other_invoices_never_count_against_one_invoice() {
    let s = setup();
    let many = MAX_INVOICE_DOCUMENTS + 200;
    for i in 0..many {
        let b = u16::try_from(i).unwrap().to_be_bytes();
        let id = [0xE0, b[0], b[1], 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2];
        // 43 other invoices (IB among them): 100 documents each
        let other = if i < 100 {
            IB
        } else {
            [
                0xF0,
                u8::try_from(i / 100).unwrap(),
                3,
                3,
                3,
                3,
                3,
                3,
                3,
                3,
                3,
                3,
                3,
                3,
                3,
                3,
            ]
        };
        let ns = if i % 2 == 0 { NS } else { NS2 };
        let (k, b) = foreign_payment(ns, other, id);
        s.put(k, b);
    }
    assert_eq!(due(&s), ("0.6".to_owned(), "unpaid".to_owned()), "IA's GET");
    created(&s, &cn("-0.1", 1, cn_id(1)));
    created(&s, &pay("external_reference", "0.2", 2, py_id(1)));
    created(&s, &reversal(py_id(1), "0.2", 3, py_id(2)));
    assert_eq!(due(&s), ("0.5".to_owned(), "unpaid".to_owned()));
    // the document gets name IA (field 7): the reversal reads back
    let g = run(
        &s,
        &get_doc(PAYMENT_GET, PARAM_PAYMENT_RECORD_ID, py_text(py_id(2)), NS),
    );
    assert_eq!(g.status, 200, "{}", String::from_utf8_lossy(&g.body));
    assert_eq!(json(&g)["reverses"], py_text(py_id(1)));
    // DENY twin: the same document through another invoice's ID (another key) is the concealed not-found
    assert_concealed(
        &run(
            &s,
            &get_doc_of(
                PAYMENT_GET,
                PARAM_PAYMENT_RECORD_ID,
                py_text(py_id(2)),
                NS,
                IC,
            ),
        ),
        "IA's record named under IC",
    );
}

/// DENY (S4.20 P4b1, §3.17): a discarded invoice is never credited or paid: after IC (a draft) is discarded, a credit
/// note and a payment record against it are ERR_FAILED_PREREQUISITE, nothing written; the ALLOW twin is IA, finalized.
#[test]
fn s420p4b1_deny_a_discarded_invoice_is_never_credited_or_paid() {
    let s = setup();
    let discard = DispatchRequest {
        body: b"{}".to_vec(),
        path_params: vec![PathParam {
            name: inv::PARAM_INVOICE_ID.to_owned(),
            value: ix_text(IC),
        }],
        if_match: Some(1),
        idempotency: Some(binding(0x31, 0x31)),
        ..base(inv::DISCARD_OPERATION, RID_B, TA, NS)
    };
    let d = run(&s, &discard);
    assert_eq!(d.status, 200, "{}", String::from_utf8_lossy(&d.body));
    assert_eq!(json(&d)["state"], "discarded");
    refused_unwritten(
        &s,
        &cn_req(
            RID,
            TA,
            NS,
            IC,
            &[("0", "-0.1")],
            "USD",
            (1, 1),
            &[cn_id(1)],
        ),
        err::ERR_FAILED_PREREQUISITE,
        "a credit note on a discarded invoice",
    );
    refused_unwritten(
        &s,
        &pay_req(
            RID,
            NS,
            IC,
            "manual_entry",
            "0.1",
            &serde_json::json!({}),
            2,
            py_id(1),
        ),
        err::ERR_FAILED_PREREQUISITE,
        "a payment on a discarded invoice",
    );
    // ALLOW twin
    created(&s, &cn("-0.1", 3, cn_id(3)));
}

/// DENY (S4.20 P4b1): a document get without its `invoice_id` query word, with another word, or with it repeated is
/// malformed (the agent always sends it once); one whose text is no InvoiceId is the concealed not-found. Nothing is
/// written.
#[test]
fn s420p4b1_deny_a_document_get_without_its_invoice_word() {
    let s = setup();
    created(&s, &cn("-0.1", 1, cn_id(1)));
    let cn_text = CreditNoteId::from_bytes(cn_id(1)).unwrap().to_text();
    let ok = get_doc(CREDIT_NOTE_GET, PARAM_CREDIT_NOTE_ID, cn_text.clone(), NS);
    assert_eq!(run(&s, &ok).status, 200, "the allow twin");
    let before = s.snapshot();
    let mut none = ok.clone();
    none.query.clear();
    assert_refused(
        &run(&s, &none),
        err::ERR_MALFORMED_MESSAGE,
        "no invoice word",
    );
    let mut other = ok.clone();
    other.query[0].name = "page".into();
    assert_refused(&run(&s, &other), err::ERR_MALFORMED_MESSAGE, "another word");
    let mut twice = ok.clone();
    twice.query.push(twice.query[0].clone());
    assert_refused(
        &run(&s, &twice),
        err::ERR_MALFORMED_MESSAGE,
        "a repeated word",
    );
    let mut bad = ok;
    bad.query[0].value = "ix_bad".into();
    assert_concealed(&run(&s, &bad), "a word that is no InvoiceId");
    assert_eq!(s.snapshot(), before, "nothing written");
}

/// DENY (INV-BIL-17): another namespace's invoice or document, another tenant's, an unparseable ID and an absent one
/// are the concealed not-found; a tenant-home principal is AUZ_DENIED on its own tenant.
#[test]
fn s420p4a_deny_another_namespaces_or_tenants_invoice_or_document_is_concealed() {
    let s = setup();
    let c = created(&s, &cn("-0.1", 1, cn_id(1)));
    created(&s, &pay("manual_entry", "0.1", 2, py_id(1)));
    // IB is NS2's: a note on it through NS's chain is concealed, nothing written
    let before = s.snapshot();
    assert_concealed(
        &run(
            &s,
            &cn_req(
                RID,
                TA,
                NS,
                IB,
                &[("0", "-0.1")],
                "USD",
                (3, 3),
                &[cn_id(3)],
            ),
        ),
        "NS2's invoice through NS",
    );
    assert_concealed(
        &run(
            &s,
            &pay_req(
                RID,
                NS,
                IB,
                "manual_entry",
                "0.1",
                &serde_json::json!({}),
                4,
                py_id(4),
            ),
        ),
        "a payment on NS2's invoice through NS",
    );
    // tenant B's chain names no invoice of A
    assert_concealed(
        &run(
            &s,
            &cn_req(
                RID,
                TB,
                NS,
                IA,
                &[("0", "-0.1")],
                "USD",
                (5, 5),
                &[cn_id(5)],
            ),
        ),
        "tenant A's invoice through tenant B",
    );
    assert_eq!(s.snapshot(), before, "nothing written");
    let cn_text = CreditNoteId::from_bytes(cn_id(1)).unwrap().to_text();
    assert_concealed(
        &run(
            &s,
            &get_doc(CREDIT_NOTE_GET, PARAM_CREDIT_NOTE_ID, cn_text.clone(), NS2),
        ),
        "NS's note through NS2",
    );
    let mut tb = get_doc(CREDIT_NOTE_GET, PARAM_CREDIT_NOTE_ID, cn_text.clone(), NS);
    tb.target_chain[0].id = TB.to_vec();
    assert_concealed(&run(&s, &tb), "A's note through tenant B");
    assert_concealed(
        &run(
            &s,
            &get_doc(PAYMENT_GET, PARAM_PAYMENT_RECORD_ID, py_text(py_id(1)), NS2),
        ),
        "NS's payment through NS2",
    );
    assert_concealed(
        &run(
            &s,
            &get_doc(
                CREDIT_NOTE_GET,
                PARAM_CREDIT_NOTE_ID,
                CreditNoteId::from_bytes(cn_id(9)).unwrap().to_text(),
                NS,
            ),
        ),
        "an absent note",
    );
    assert_concealed(
        &run(
            &s,
            &get_doc(CREDIT_NOTE_GET, PARAM_CREDIT_NOTE_ID, "cd_bad".into(), NS),
        ),
        "an unparseable ID",
    );
    // a payment record's ID on the credit-note get names no credit note
    assert_concealed(
        &run(
            &s,
            &get_doc(CREDIT_NOTE_GET, PARAM_CREDIT_NOTE_ID, py_text(py_id(1)), NS),
        ),
        "a payment ID as a credit note",
    );
    // the allow twin: the own namespace's note
    let g = run(
        &s,
        &get_doc(CREDIT_NOTE_GET, PARAM_CREDIT_NOTE_ID, cn_text, NS),
    );
    assert_eq!((g.status, &g.body), (200, &c.body));
    // SEAM-14 INV-AUZ-17: a tenant-home principal
    let mut home = cn("-0.1", 6, cn_id(6));
    home.principal = Some(principal(&TA));
    s.clear_log();
    assert_refused(&run(&s, &home), auz::AUZ_DENIED, "a tenant-home principal");
    home.principal = Some(principal(&TB));
    assert_concealed(&run(&s, &home), "another tenant's home principal");
    assert!(
        s.calls().is_empty(),
        "nothing sent for a tenant-home principal"
    );
}

// ---- CONCURRENCY --------------------------------------------------------------------------------------------------

/// CONCURRENCY (CT-BIL-19, OD-BIL-10): two notes of 0.4 on the 0.6 invoice interleave: both read, B commits first,
/// A's commit loses the counter's compare-and-set (MD_CONFLICT, nothing applied); A reads and scans again with its next
/// lent ID, sees B's 0.4 and is BIL_CREDIT_EXCEEDS_INVOICE: exactly one lands, the counter at 1.
#[test]
fn s420p4a_concurrency_two_issues_over_the_total_exactly_one_lands() {
    let s = setup();
    s.set_hook(Box::new(|s: &Stand| {
        let b = cn_req(
            RID_B,
            TA,
            NS,
            IA,
            &[("0", "-0.4")],
            "USD",
            (9, 9),
            &[cn_id(0xB1)],
        );
        let r = run(s, &b);
        assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
        assert_eq!(json(&r)["number"], "INV-CN-2026-000001");
    }));
    let a = cn_req(
        RID,
        TA,
        NS,
        IA,
        &[("0", "-0.4")],
        "USD",
        (8, 8),
        &[cn_id(0xA1), cn_id(0xA2), cn_id(0xA3)],
    );
    let r = run(&s, &a);
    assert_refused(
        &r,
        bil::BIL_CREDIT_EXCEEDS_INVOICE,
        "the second of two 0.4 notes",
    );
    assert_eq!(
        s.writing_commits(RID).len(),
        1,
        "one lost commit, then the refusal"
    );
    assert_eq!(counter(&s), Some((1, 1)), "exactly one note landed");
    assert_eq!(due(&s), ("0.2".to_owned(), "unpaid".to_owned()));
}

/// CONCURRENCY (CT-BIL-19, OD-BIL-10): when both fit, the numbers are 000001 (B) and 000002 (A, on its retry with its
/// second lent ID): no gap and no duplicate; the first lent ID was consumed by the lost commit and never reused.
#[test]
fn s420p4a_concurrency_two_issues_that_fit_take_consecutive_numbers() {
    let s = setup();
    s.set_hook(Box::new(|s: &Stand| {
        let b = cn_req(
            RID_B,
            TA,
            NS,
            IA,
            &[("0", "-0.1")],
            "USD",
            (9, 9),
            &[cn_id(0xB1)],
        );
        assert_eq!(json(&run(s, &b))["number"], "INV-CN-2026-000001");
    }));
    let a = cn_req(
        RID,
        TA,
        NS,
        IA,
        &[("0", "-0.1")],
        "USD",
        (8, 8),
        &[cn_id(0xA1), cn_id(0xA2), cn_id(0xA3)],
    );
    let r = run(&s, &a);
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    let v = json(&r);
    assert_eq!(
        (v["number"].as_str(), v["seq"].as_str()),
        (Some("INV-CN-2026-000002"), Some("2"))
    );
    assert_eq!(
        v["credit_note_id"],
        CreditNoteId::from_bytes(cn_id(0xA2)).unwrap().to_text()
    );
    let commits = s.writing_commits(RID);
    assert_eq!(commits.len(), 2, "the lost commit and the retry");
    assert_eq!(
        commits[1].writes[1].kind,
        WriteKind::Replace,
        "the retry's counter compare-and-set"
    );
    assert_eq!(commits[1].writes[1].expected_revision, Some(1));
    assert_eq!(counter(&s), Some((2, 2)));
    assert_eq!(due(&s), ("0.4".to_owned(), "unpaid".to_owned()));
}

/// CONCURRENCY with the agent's lend of ONE CreditNoteId per dispatch: the loser cannot retry (its only ID was consumed
/// by the lost commit), so it answers storage's MD_CONFLICT with nothing applied and no number used; the client's
/// retry (a new dispatch, a fresh ID) then takes 000002.
#[test]
fn s420p4a_concurrency_with_one_lent_id_the_loser_answers_md_conflict() {
    let s = setup();
    s.set_hook(Box::new(|s: &Stand| {
        let b = cn_req(
            RID_B,
            TA,
            NS,
            IA,
            &[("0", "-0.1")],
            "USD",
            (9, 9),
            &[cn_id(0xB1)],
        );
        assert_eq!(run(s, &b).status, 201);
    }));
    let r = run(&s, &cn("-0.1", 8, cn_id(0xA1)));
    assert_refused(&r, md::MD_CONFLICT, "the lost race with no ID left");
    assert_eq!(counter(&s), Some((1, 1)));
    let r = created(&s, &cn("-0.1", 8, cn_id(0xA4)));
    assert_eq!(json(&r)["number"], "INV-CN-2026-000002");
}

// ---- REPLAY -------------------------------------------------------------------------------------------------------

/// REPLAY (INV-ERR-24): the same key and body answers the stored note (same bytes, same AuditRef) without a second
/// write, even once the invoice is fully credited (the probe runs before the limit); the same key under another body,
/// or on the payment route, is ERR_IDEMPOTENCY_KEY_REUSED, nothing written.
#[test]
fn s420p4a_replay_answers_the_stored_outcome_and_a_reused_key_is_refused() {
    let s = setup();
    let first = created(&s, &cn("-0.6", 1, cn_id(1)));
    s.clear_log();
    // the agent lends a fresh ID to every dispatch
    let again = run(&s, &cn("-0.6", 1, cn_id(2)));
    assert_eq!(
        again.status,
        201,
        "{}",
        String::from_utf8_lossy(&again.body)
    );
    assert_eq!(again.body, first.body, "the stored note's bytes");
    assert_eq!(again.audit_ref, first.audit_ref, "the original AuditRef");
    assert!(
        s.writing_commits(RID).is_empty(),
        "the replay wrote nothing"
    );
    assert_eq!(counter(&s), Some((1, 1)));
    // another body under the key
    refused_unwritten(
        &s,
        &cn_req(
            RID,
            TA,
            NS,
            IA,
            &[("0", "-0.5")],
            "USD",
            (1, 2),
            &[cn_id(3)],
        ),
        err::ERR_IDEMPOTENCY_KEY_REUSED,
        "the key under another body",
    );
    // the key on another route
    let mut p = pay("manual_entry", "0.1", 1, py_id(1));
    p.idempotency = Some(binding(1, 1));
    refused_unwritten(
        &s,
        &p,
        err::ERR_IDEMPOTENCY_KEY_REUSED,
        "the note's key on the payment route",
    );

    // a payment replay likewise
    let first = created(&s, &pay("manual_entry", "0.1", 7, py_id(7)));
    s.clear_log();
    let again = run(&s, &pay("manual_entry", "0.1", 7, py_id(8)));
    assert_eq!(
        (again.status, &again.body, &again.audit_ref),
        (201, &first.body, &first.audit_ref)
    );
    assert!(s.writing_commits(RID).is_empty());
    // a reversal replayed after it landed is answered, not refused as a double reversal
    created(&s, &pay("external_reference", "0.2", 20, py_id(20)));
    let rv = created(&s, &reversal(py_id(20), "0.2", 21, py_id(21)));
    let again = run(&s, &reversal(py_id(20), "0.2", 21, py_id(22)));
    assert_eq!((again.status, &again.body), (201, &rv.body));
}

/// A create without an idempotency binding is ERR_IDEMPOTENCY_KEY_REQUIRED, nothing sent; a dispatch lent no ID is
/// ERR_INTERNAL, nothing sent.
#[test]
fn s420p4a_deny_a_create_without_a_key_or_a_lent_id() {
    let s = setup();
    let mut r = cn("-0.1", 1, cn_id(1));
    r.idempotency = None;
    s.clear_log();
    assert_refused(&run(&s, &r), err::ERR_IDEMPOTENCY_KEY_REQUIRED, "no key");
    let mut r = cn("-0.1", 1, cn_id(1));
    r.lent_ids.clear();
    assert_refused(&run(&s, &r), err::ERR_INTERNAL, "no lent ID");
    assert!(s.calls().is_empty());
}

// (S4.20 P4b2) the adjustment and reconciliation routes over this stand-in
mod p4b2;
