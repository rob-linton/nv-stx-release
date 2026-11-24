//! S4.20 P5a c3 (XO ruling 24 Nov (0x009A tick lend, ≤4); SEAM-25 §3.11, §3.13, INV-BIL-12; CT-BIL-41 intake half),
//! over the same in-memory store with the real `ScopeGate`: a CP-023 TICK commit inserts an intake-made reconciliation
//! (BillingDocument `0x1E` doc_kind 4) of the chain's namespace only (`tick_reconciliation`, and the kernel gate's tick
//! rule). Whether its ID was lent to the tick is the agent's relay's check (the agent's tests), not storage's.
//! Security-relevant: every refusal writes nothing and is paired with the allowed case.

use nv_stx_billing::records::{
    BILLING_DOCUMENT_SCHEMA_ID, BillingDocument, DOC_KIND_CREDIT_NOTE, DOC_KIND_RECONCILIATION,
    ProposedCorrection, ReconciliationBody, encode_billing_document,
};

use super::p3::{committed, fresh, own, seed_raw, val};
use super::p4a::{commit_in, refused_unwritten, snapshot};
use super::*;

/// The reconciled hour (1 October 2026 00:00 UTC).
const I0: u64 = 1_790_812_800_000;
const BUCKET: [u8; 16] = [0xB1; 16];

type Snapshot = std::collections::BTreeMap<Vec<u8>, Row>;

/// The key of reconciliation `[rid; 16]` keyed by namespace `scope`: `4 ‖ namespace_id ‖ rid`.
fn rec_key_in(scope: NamespaceScope, kind: u8, rid: u8) -> Vec<u8> {
    let mut k = KeyBuf::administrative(AdminScope::Tenant(own()), 0x1E).unwrap();
    k.u8(kind)
        .id(scope.namespace.as_bytes())
        .unwrap()
        .id(&[rid; 16])
        .unwrap();
    k.finish().unwrap()
}

/// The intake-made reconciliation `[rid; 16]` of `scope`'s namespace: the ReconcileDelta `[0xB2; 16]` of [`BUCKET`]
/// drifting both reconciled meters.
fn intake_doc(scope: NamespaceScope, rid: u8) -> BillingDocument {
    let p = |meter: u32, delta: i64| ProposedCorrection {
        meter_ordinal: meter,
        bucket_id: BUCKET.to_vec(),
        interval_start_ms: I0,
        delta,
        ledger_level: 0,
        adm_level: 0,
    };
    BillingDocument {
        doc_kind: DOC_KIND_RECONCILIATION,
        tenant_id: own().to_vec(),
        doc_id: vec![rid; 16],
        namespace_id: scope.namespace.as_bytes().to_vec(),
        actor: vec![0x71; 16],
        idempotency_key: String::new(),
        reconciliation: Some(ReconciliationBody {
            interval_start_ms: I0,
            interval_end_ms: I0 + 3_600_000,
            buckets_compared: 1,
            proposals: vec![p(1, -4096), p(2, 512)],
            created_at_ms: 0,
            corrections_seq: 0,
            source_reconciliation_id: vec![0xB2; 16],
            source_generation: 5,
            source_effective_ms: i64::try_from(I0).unwrap() + 1_000,
            source_bucket_id: BUCKET.to_vec(),
        }),
        ..BillingDocument::default()
    }
}

fn doc_write_at(
    key: &[u8],
    d: &BillingDocument,
    kind: &str,
    rev: Option<u64>,
) -> serde_json::Value {
    let body = encode_billing_document(d).unwrap();
    write(
        0x1E,
        key,
        &val(key, BILLING_DOCUMENT_SCHEMA_ID, &body),
        kind,
        rev,
    )
}

fn rec_write(d: &BillingDocument) -> serde_json::Value {
    let ns_id = NamespaceScope {
        tenant: ns().tenant,
        namespace: NamespaceId::from_bytes(d.namespace_id.clone().try_into().unwrap()).unwrap(),
    };
    let kind = u8::try_from(d.doc_kind).unwrap();
    doc_write_at(&rec_key_in(ns_id, kind, d.doc_id[0]), d, "insert", None)
}

fn tick_commit(d: &Deps, writes: Vec<serde_json::Value>) -> DispatchResponse {
    call(
        d,
        &cp023(),
        OP_RECORDS_COMMIT,
        ns(),
        &commit_body(writes, None),
    )
}

/// A tick commit refused with `code` and nothing written.
fn refused_as(d: &Deps, r: &DispatchResponse, before: &Snapshot, code: &str, what: &str) {
    assert_eq!(
        detail_code(r),
        code,
        "{what}: {}",
        String::from_utf8_lossy(&r.body)
    );
    assert_eq!(&snapshot(d), before, "{what}: nothing written");
}

/// ALLOW (CT-BIL-41 intake half, storage part): a tick commit inserts its namespace's intake-made reconciliation, and
/// four of them in one commit. DENY (MD_SCOPE_VIOLATION, nothing written): a reconciliation keyed by and naming another
/// namespace; a route-shaped body (no ReconcileDelta source, a key fingerprint) from the tick; a doc_kind 2 (a credit
/// note) from the tick; five in one commit (past the 4 a tick is lent); a Replace of a stored one. And the body codec
/// refuses a proposal of another bucket (MD_VALUE_MALFORMED).
#[test]
fn s420p5a_c3_a_tick_inserts_only_its_namespaces_intake_reconciliation() {
    let d = Deps::new();
    let before = snapshot(&d);
    // another namespace's reconciliation, keyed and named alike
    let r = tick_commit(&d, vec![rec_write(&intake_doc(other_ns(), 0x51))]);
    refused_as(&d, &r, &before, "MD_SCOPE_VIOLATION", "another namespace");
    // a route-shaped body: no source, a key fingerprint
    let mut route_shaped = intake_doc(ns(), 0x52);
    route_shaped.idempotency_key = "0011223344556677".into();
    if let Some(b) = route_shaped.reconciliation.as_mut() {
        b.source_reconciliation_id = Vec::new();
        b.source_generation = 0;
        b.source_effective_ms = 0;
        b.source_bucket_id = Vec::new();
        b.buckets_compared = 2;
        for p in &mut b.proposals {
            p.ledger_level = 100;
            p.adm_level = 100 + p.delta;
        }
    }
    let r = tick_commit(&d, vec![rec_write(&route_shaped)]);
    refused_as(
        &d,
        &r,
        &before,
        "MD_SCOPE_VIOLATION",
        "a body without a source",
    );
    // a credit note keyed like a reconciliation of the own namespace (doc_kind 2 names an invoice there)
    let mut cn = intake_doc(ns(), 0x53);
    cn.doc_kind = DOC_KIND_CREDIT_NOTE;
    cn.reconciliation = None;
    cn.invoice_id = ns().namespace.as_bytes().to_vec();
    cn.currency = "USD".into();
    cn.idempotency_key = "0011223344556677".into();
    cn.credit_note = Some(nv_stx_billing::records::CreditNoteBody {
        prefix: nv_stx_billing::records::CREDIT_NOTE_PREFIX.into(),
        seq: 1,
        number: "INV-CN-2026-000001".into(),
        lines: vec![nv_stx_billing::records::CreditLineRecord {
            invoice_line: 0,
            amount_minor: "-5".into(),
        }],
        total_minor: "-5".into(),
        reason_code: 1,
        issued_at_ms: 0,
    });
    let r = tick_commit(&d, vec![rec_write(&cn)]);
    refused_as(&d, &r, &before, "MD_SCOPE_VIOLATION", "a tick credit note");
    // five in one commit
    let five: Vec<_> = (0x60..0x65u8)
        .map(|i| rec_write(&intake_doc(ns(), i)))
        .collect();
    let r = tick_commit(&d, five);
    refused_as(&d, &r, &before, "MD_SCOPE_VIOLATION", "five in one commit");
    // the codec: a proposal of another bucket
    let mut other_bucket = intake_doc(ns(), 0x54);
    if let Some(b) = other_bucket.reconciliation.as_mut() {
        b.proposals[1].bucket_id = vec![0xB9; 16];
    }
    let key = rec_key_in(ns(), 4, 0x54);
    let forged = write(
        0x1E,
        &key,
        &val(
            &key,
            BILLING_DOCUMENT_SCHEMA_ID,
            &prost::Message::encode_to_vec(&other_bucket),
        ),
        "insert",
        None,
    );
    let r = tick_commit(&d, vec![forged]);
    refused_as(
        &d,
        &r,
        &before,
        "MD_VALUE_MALFORMED",
        "a proposal of another bucket",
    );
    // ALLOW: one, then four in one commit
    let a = committed(&tick_commit(&d, vec![rec_write(&intake_doc(ns(), 0x55))]));
    assert_eq!(a.written, 1);
    let four: Vec<_> = (0x70..0x74u8)
        .map(|i| rec_write(&intake_doc(ns(), i)))
        .collect();
    let a = committed(&tick_commit(&d, four));
    assert_eq!(a.written, 4);
    let rows = snapshot(&d);
    assert!(rows.contains_key(&rec_key_in(ns(), 4, 0x55)));
    assert!(rows.contains_key(&rec_key_in(ns(), 4, 0x73)));
    // DENY: a Replace of a stored one (insert only)
    let stored = rec_key_in(ns(), 4, 0x56);
    seed_raw(
        &d,
        &stored,
        encode_billing_document(&intake_doc(ns(), 0x56)).unwrap(),
        1,
    );
    let before = snapshot(&d);
    let r = tick_commit(
        &d,
        vec![doc_write_at(
            &stored,
            &intake_doc(ns(), 0x56),
            "replace",
            Some(1),
        )],
    );
    refused_as(&d, &r, &before, "MD_SCOPE_VIOLATION", "a tick Replace");
}

/// DENY (route-created reconciliations keep their rule): an intake-made body (no key fingerprint) inside the
/// reconciliation create ROUTE is refused, concealed, nothing written; the tick's ALLOW stands beside it.
#[test]
fn s420p5a_c3_an_intake_body_does_not_ride_the_create_route() {
    let d = Deps::new();
    let before = snapshot(&d);
    let r = commit_in(
        &d,
        Some(route_audit::RECONCILIATION_CREATE_OPERATION),
        fresh(),
        vec![rec_write(&intake_doc(ns(), 0x57))],
    );
    refused_unwritten(&d, &r, &before, "an intake body in the create route");
    committed(&tick_commit(&d, vec![rec_write(&intake_doc(ns(), 0x57))]));
}
