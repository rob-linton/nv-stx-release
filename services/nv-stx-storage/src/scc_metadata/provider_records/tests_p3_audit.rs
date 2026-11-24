//! S4.20 P3 (SEAM-18 INV-TEL-02, SEAM-20 INV-ERR-24, SEAM-25 INV-BIL-35, INV-BIL-08), over the same in-memory store with
//! the real `ScopeGate` and the kernel's real mints: a ROUTE `records.commit` is one audited invoice transition
//! ([`route_audit`]). Its T1 `audit.required` event (partition 0) and the actor's Idempotency `0x0B` record commit
//! with the invoice in one transaction or not at all; a replay or a probe under the same key fingerprint and binding
//! answers the stored outcome and writes nothing. Security-relevant (audit before acknowledgement, a replay key bound
//! to one request, a FinalizationRecord bound to its dispatch): every refusal is paired with the allowed case.
//!
//! - ALLOW: a Draft insert (`bil.invoice.drafted`, 201) and a finalization (`bil.invoice.finalized`, 200) each write
//!   the invoice, exactly one event decoding to the transition, and the `0x0B` record; the answer's `AuditRef` names
//!   that event and its outbox position; a replay (even naming another invoice) and a probe answer the stored outcome
//!   and write nothing; a probe of an unknown key answers nothing and writes nothing.
//! - DENY: a key fingerprint reused with another binding digest or for another route is `ERR_IDEMPOTENCY_KEY_REUSED`;
//!   a commit without its principal or a well-formed binding, a Draft of another namespace, a Finalized body not bound
//!   to this dispatch's principal and fingerprint, two invoice writes, a Draft at revision 2 or another transition, a
//!   counter write not bound to its finalization (on a draft, missing, doubled, at another sequence or of another
//!   prefix), and an event field the SEAM-18 codec would refuse are concealed before any transaction; the tick still
//!   writes no invoice. Nothing is written by any of them.

use nv_stx_billing::records::{Invoice, invoice_state};
use nv_stx_metadata::authority::FAMILY_IDEMPOTENCY;
use nv_stx_metadata::records::idempotency::IdempotencyRecord;
use nv_stx_mgmt_api::provider_records::hex;
use nv_stx_telemetry::audit::proto::{
    AuditEvent, AuditRef, OutboxPosition, actor::Actor as ActorForm, audit_details::Details,
    audit_ref::Position,
};
use prost::Message as _;

use super::p3::{
    ACTOR_KEY_DIGEST, Binding, PERIOD, PRINCIPAL, committed, ctr_body, ctr_key, ctr_key_in,
    ctr_write, draft_of, enc, fin_body, finalized_of, fresh, ix_body, ix_key, ix_write, own,
    own_prefix, page0_write, prefix_of, route_commit, route_commit_b, route_request, send,
};
use super::*;

/// The store's rows (keys and (body, revision)): equal before and after a call that writes nothing.
fn rows(d: &Deps) -> BTreeMap<Vec<u8>, Row> {
    d.store.rows.lock().unwrap().clone()
}

/// The rows of `family` in `ns()`'s namespace keyspace, in key order.
fn ns_rows(d: &Deps, family: u8) -> Vec<(Vec<u8>, Row)> {
    d.store
        .rows
        .lock()
        .unwrap()
        .iter()
        .filter(|(k, _)| {
            nv_stx_metadata::families::validate_key(k).is_ok_and(|(h, _)| {
                h.family == family && h.namespace == Some(*ns().namespace.as_bytes())
            })
        })
        .map(|(k, r)| (k.clone(), r.clone()))
        .collect()
}

/// The namespace's outbox events `0x70` the commits wrote (the seeded partition-3 events live outside the rows).
fn events(d: &Deps) -> Vec<OutboxEvent> {
    ns_rows(d, FAMILY_OUTBOX_EVENT)
        .iter()
        .map(|(_, (b, _))| OutboxEvent::decode_body(b, OutboxEvent::SCHEMA_VERSION).unwrap())
        .collect()
}

/// The namespace's Idempotency `0x0B` records (key, record).
fn idem_rows(d: &Deps) -> Vec<(Vec<u8>, IdempotencyRecord)> {
    ns_rows(d, FAMILY_IDEMPOTENCY)
        .into_iter()
        .map(|(k, (b, _))| {
            (
                k,
                IdempotencyRecord::decode_body(&b, IdempotencyRecord::SCHEMA_VERSION).unwrap(),
            )
        })
        .collect()
}

/// The event `e` carries, decoded by the SEAM-18 codec.
fn audit_of(e: &OutboxEvent) -> AuditEvent {
    nv_stx_telemetry::audit::decode(&e.data)
        .unwrap()
        .event()
        .clone()
}

/// The answer's `AuditRef`, decoded from its hex.
fn audit_ref(a: &CommitAnswer) -> AuditRef {
    let bytes = unhex(a.audit_ref.as_deref().expect("an audit_ref")).unwrap();
    AuditRef::decode(bytes.as_slice()).unwrap()
}

fn principal_of(e: &AuditEvent) -> Vec<u8> {
    match e.actor.as_ref().and_then(|a| a.actor.as_ref()) {
        Some(ActorForm::Principal(p)) => p.principal_id.clone(),
        other => panic!("not a principal actor: {other:?}"),
    }
}

/// `key` contains `needle`.
fn contains(key: &[u8], needle: &[u8]) -> bool {
    key.windows(needle.len()).any(|w| w == needle)
}

/// A route commit of `writes` under the own tenant's caller with `b` (`None`: no field 9).
fn route_commit_opt(
    d: &Deps,
    b: Option<Binding>,
    writes: Vec<serde_json::Value>,
) -> DispatchResponse {
    send(
        d,
        &cp023(),
        &route_request(ns(), Some(own()), &commit_body(writes, None), b),
    )
}

/// The own draft `id`'s insert.
fn draft_write(id: u8) -> serde_json::Value {
    ix_write(&ix_key(own(), id), &ix_body(own(), id), "insert", None)
}

/// The own draft `id` finalized under `b` at sequence `seq`, with the counter's write at `seq`: the first number an
/// insert, a later one a compare-and-set of the previous revision.
fn finalize_writes(id: u8, b: &Binding, seq: u64) -> Vec<serde_json::Value> {
    let ctr = if seq == 1 {
        ctr_write(&ctr_key(), &ctr_body(&own_prefix(), 1), "insert", None)
    } else {
        ctr_write(
            &ctr_key(),
            &ctr_body(&own_prefix(), seq),
            "replace",
            Some(seq - 1),
        )
    };
    vec![
        ix_write(
            &ix_key(own(), id),
            &fin_body(own(), id, b, seq),
            "replace",
            Some(1),
        ),
        ctr,
        // (S4.20 P4b2, #4091 M1) and its one input page
        page0_write(id),
    ]
}

/// ALLOW: a Draft insert writes the invoice, exactly one `audit.required` event on partition 0 that decodes to
/// `bil.invoice.drafted` (action 164) by the dispatch's principal on that invoice, with its details, and the actor's
/// `0x0B` record (201); the answer's `AuditRef` names that event and its outbox position.
#[test]
fn s420p3_allow_a_draft_insert_writes_the_invoice_its_audit_event_and_idempotency_record() {
    let d = Deps::new();
    let ix = ix_key(own(), 0x11);
    let body = ix_body(own(), 0x11);
    let b = fresh();
    let before = d.counts().2;
    let a = committed(&route_commit_b(
        &d,
        b,
        vec![ix_write(&ix, &body, "insert", None)],
    ));
    assert_eq!(d.counts().2, before + 1, "one transaction");
    assert_eq!((a.written, a.acked_order), (1, None));
    assert_eq!(a.replayed_resource, None);
    assert_eq!(d.raw(&ix), Some((body, 1)));
    // the T1 event
    let evs = events(&d);
    assert_eq!(evs.len(), 1, "exactly one event");
    let e = &evs[0];
    assert_eq!((e.partition, e.commit_order), (0, 1));
    assert_eq!(e.r#type, "nvstx.audit.required.v1");
    assert_eq!(e.commit_id, commit_id().as_bytes().to_vec());
    let ae = audit_of(e);
    assert_eq!(ae.kind_code, 0x0007_0026, "bil.invoice.drafted");
    assert_eq!(
        ae.kind_code,
        nv_stx_telemetry::audit::kinds::BIL_INVOICE_DRAFTED
    );
    assert_eq!(ae.action, 164);
    assert_eq!(principal_of(&ae), PRINCIPAL.to_vec());
    let target = ae.target.as_ref().unwrap();
    assert_eq!(target.resource_kind, "invoice");
    assert_eq!(target.resource_id, vec![0x11; 16]);
    assert_eq!(ae.request_id, RID.to_vec());
    assert_eq!(ae.idempotency_digest, ACTOR_KEY_DIGEST.to_vec());
    match ae.details.as_ref().and_then(|x| x.details.as_ref()) {
        Some(Details::BilInvoiceDrafted(m)) => {
            assert_eq!(m.namespace_id, ns().namespace.as_bytes().to_vec());
            assert_eq!(m.invoice_id, vec![0x11; 16]);
            assert_eq!(m.revision, 1);
            assert_eq!((m.period_start_ms, m.period_end_ms), PERIOD);
            assert_eq!(m.key_fingerprint, b.fp.to_vec());
            assert_eq!(
                m.common.as_ref().unwrap().operation_name,
                "tenants.billing.invoices.create"
            );
        }
        other => panic!("not BilInvoiceDrafted: {other:?}"),
    }
    // the 0x0B record, under the actor and the fingerprint's hex
    let idem = idem_rows(&d);
    assert_eq!(idem.len(), 1);
    let (k, r) = &idem[0];
    assert!(contains(k, &PRINCIPAL) && contains(k, b.key_hex().as_bytes()));
    assert_eq!(r.actor_id, PRINCIPAL.to_vec());
    assert_eq!(r.key_fingerprint, b.fp.to_vec());
    assert_eq!(r.binding_digest, b.digest.to_vec());
    assert_eq!(r.operation, "tenants.billing.invoices.create");
    assert_eq!(r.status, 201);
    assert_eq!(r.etag_revision, Some(1));
    assert_eq!(r.resource_id, vec![0x11; 16]);
    assert_eq!(r.audit_event_id, ae.event_id);
    assert_eq!((r.audit_partition, r.audit_commit_order), (0, 1));
    // the answer's AuditRef: that event at that position
    let ar = audit_ref(&a);
    assert_eq!(ar.event_id, ae.event_id);
    assert_eq!(ar.stream, ae.stream);
    assert_eq!(
        ar.position,
        Some(Position::Outbox(OutboxPosition {
            partition: 0,
            commit_order: e.commit_order,
        }))
    );
}

/// ALLOW: a finalization (the invoice's CAS to Finalized and the counter's first number in one commit) writes both,
/// one more event decoding to `bil.invoice.finalized` (action 165) with the FinalizationRecord's number, sequence and
/// digest, and its own `0x0B` record (200, the finalized revision).
#[test]
fn s420p3_allow_a_finalize_writes_the_invoice_cas_counter_event_and_record() {
    let d = Deps::new();
    let ix = ix_key(own(), 0x11);
    committed(&route_commit(&d, vec![draft_write(0x11)]));
    let b = fresh();
    let before = d.counts().2;
    let a = committed(&route_commit_b(&d, b, finalize_writes(0x11, &b, 1)));
    assert_eq!(d.counts().2, before + 1, "one transaction");
    // (S4.20 P4b2, #4091 M1) the invoice, the counter and its one input page
    assert_eq!(a.written, 3);
    assert_eq!(a.replayed_resource, None);
    assert_eq!(d.raw(&ix), Some((fin_body(own(), 0x11, &b, 1), 2)));
    assert_eq!(d.raw(&ctr_key()), Some((ctr_body(&own_prefix(), 1), 1)));
    let evs = events(&d);
    assert_eq!(evs.len(), 2, "the draft's event and the finalization's");
    let e = &evs[1];
    assert_eq!((e.partition, e.commit_order), (0, 2));
    let ae = audit_of(e);
    assert_eq!(ae.kind_code, 0x0007_0027, "bil.invoice.finalized");
    assert_eq!(
        ae.kind_code,
        nv_stx_telemetry::audit::kinds::BIL_INVOICE_FINALIZED
    );
    assert_eq!(ae.action, 165);
    assert_eq!(principal_of(&ae), PRINCIPAL.to_vec());
    assert_eq!(ae.target.as_ref().unwrap().resource_id, vec![0x11; 16]);
    match ae.details.as_ref().and_then(|x| x.details.as_ref()) {
        Some(Details::BilInvoiceFinalized(m)) => {
            assert_eq!(m.namespace_id, ns().namespace.as_bytes().to_vec());
            assert_eq!(m.invoice_id, vec![0x11; 16]);
            assert_eq!(m.revision, 2);
            assert_eq!((m.number.as_str(), m.seq), ("INV-2026-000001", 1));
            assert_eq!(m.inputs_digest, vec![0x5D; 32]);
            assert_eq!(m.key_fingerprint, b.fp.to_vec());
            assert_eq!(
                m.common.as_ref().unwrap().operation_name,
                "tenants.billing.invoices.finalize"
            );
        }
        other => panic!("not BilInvoiceFinalized: {other:?}"),
    }
    let idem = idem_rows(&d);
    assert_eq!(idem.len(), 2);
    let (_, r) = idem
        .iter()
        .find(|(_, r)| r.key_fingerprint == b.fp.to_vec())
        .expect("the finalization's record");
    assert_eq!(r.operation, "tenants.billing.invoices.finalize");
    assert_eq!(r.status, 200);
    assert_eq!(r.etag_revision, Some(2));
    assert_eq!(r.resource_id, vec![0x11; 16]);
    assert_eq!(r.audit_event_id, ae.event_id);
    assert_eq!((r.audit_partition, r.audit_commit_order), (0, 2));
    let ar = audit_ref(&a);
    assert_eq!(ar.event_id, ae.event_id);
    assert_eq!(
        ar.position,
        Some(Position::Outbox(OutboxPosition {
            partition: 0,
            commit_order: 2,
        }))
    );
}

/// ALLOW: the same commit again under the same fingerprint and digest writes nothing (no row, revision or event
/// changes) and answers the first commit's invoice and `AuditRef`, also when it names another (fresh) invoice; the same
/// holds for a finalization.
#[test]
fn s420p3_allow_a_replay_writes_nothing_and_answers_the_stored_outcome() {
    let d = Deps::new();
    let b = fresh();
    let first = committed(&route_commit_b(&d, b, vec![draft_write(0x11)]));
    let (stored, commits) = (rows(&d), d.counts().2);
    for (writes, what) in [
        (vec![draft_write(0x11)], "the same draft"),
        (vec![draft_write(0x12)], "a draft of another invoice"),
    ] {
        let a = committed(&route_commit_b(&d, b, writes));
        assert_eq!(a.written, 0, "{what}");
        assert_eq!(a.replayed_resource, Some(hex(&[0x11; 16])), "{what}");
        assert_eq!(a.audit_ref, first.audit_ref, "{what}");
        assert_eq!(rows(&d), stored, "{what}: nothing written");
        assert_eq!(d.counts().2, commits, "{what}: nothing committed");
    }
    assert_eq!(d.raw(&ix_key(own(), 0x12)), None);
    assert_eq!(events(&d).len(), 1);
    // a finalization's replay, also naming another invoice
    let b2 = fresh();
    let fin = committed(&route_commit_b(&d, b2, finalize_writes(0x11, &b2, 1)));
    let (stored, commits) = (rows(&d), d.counts().2);
    for (writes, what) in [
        (finalize_writes(0x11, &b2, 1), "the same finalization"),
        (
            finalize_writes(0x12, &b2, 1),
            "a finalization of another invoice",
        ),
    ] {
        let a = committed(&route_commit_b(&d, b2, writes));
        assert_eq!(a.written, 0, "{what}");
        assert_eq!(a.replayed_resource, Some(hex(&[0x11; 16])), "{what}");
        assert_eq!(a.audit_ref, fin.audit_ref, "{what}");
        assert_eq!(rows(&d), stored, "{what}: nothing written");
        assert_eq!(d.counts().2, commits, "{what}: nothing committed");
    }
    assert_eq!(events(&d).len(), 2);
    assert_ne!(first.audit_ref, fin.audit_ref);
}

/// ALLOW: a route commit of no writes is the finalize replay probe: under the finalization's binding it answers the
/// stored invoice and `AuditRef`; under an unknown fingerprint it answers nothing. Neither writes. DENY: a probe under
/// the create's binding is another route's key (`ERR_IDEMPOTENCY_KEY_REUSED`); the tick has no probe.
#[test]
fn s420p3_allow_a_probe_answers_the_stored_outcome_or_nothing() {
    let d = Deps::new();
    let created = fresh();
    committed(&route_commit_b(&d, created, vec![draft_write(0x11)]));
    let b = fresh();
    let fin = committed(&route_commit_b(&d, b, finalize_writes(0x11, &b, 1)));
    let (stored, commits) = (rows(&d), d.counts().2);
    let a = committed(&route_commit_b(&d, b, Vec::new()));
    assert_eq!(a.written, 0);
    assert_eq!(a.replayed_resource, Some(hex(&[0x11; 16])));
    assert_eq!(a.audit_ref, fin.audit_ref);
    assert!(a.audit_ref.is_some());
    let a = committed(&route_commit_b(&d, fresh(), Vec::new()));
    assert_eq!(
        a,
        CommitAnswer {
            written: 0,
            acked_order: None,
            audit_ref: None,
            replayed_resource: None,
        },
        "an unknown key"
    );
    let r = route_commit_b(&d, created, Vec::new());
    assert_eq!(
        detail_code(&r),
        "ERR_IDEMPOTENCY_KEY_REUSED",
        "the create's key"
    );
    let r = call(
        &d,
        &cp023(),
        OP_RECORDS_COMMIT,
        ns(),
        &commit_body(Vec::new(), None),
    );
    assert_ne!(r.status, 200, "a tick commit of no writes");
    assert_eq!(rows(&d), stored, "nothing written");
    assert_eq!(d.counts().2, commits, "nothing committed");
}

/// DENY: a key fingerprint already bound to one request, reused with another binding digest or for the other route,
/// is `ERR_IDEMPOTENCY_KEY_REUSED`, and nothing is written. ALLOW: a fresh key commits the same writes.
#[test]
fn s420p3_deny_a_key_reused_with_another_binding_digest() {
    let d = Deps::new();
    let b = fresh();
    committed(&route_commit_b(&d, b, vec![draft_write(0x11)]));
    let (stored, commits) = (rows(&d), d.counts().2);
    let r = route_commit_b(&d, b.other_digest(), vec![draft_write(0x12)]);
    assert_eq!(
        detail_code(&r),
        "ERR_IDEMPOTENCY_KEY_REUSED",
        "another digest"
    );
    let r = route_commit_b(&d, b.other_digest(), vec![draft_write(0x11)]);
    assert_eq!(
        detail_code(&r),
        "ERR_IDEMPOTENCY_KEY_REUSED",
        "another digest, the same writes"
    );
    // the create's key on the finalize route (a FinalizationRecord bound to that key)
    let r = route_commit_b(&d, b, finalize_writes(0x11, &b, 1));
    assert_eq!(
        detail_code(&r),
        "ERR_IDEMPOTENCY_KEY_REUSED",
        "another route"
    );
    assert_eq!(rows(&d), stored, "nothing written");
    assert_eq!(d.counts().2, commits, "nothing committed");
    assert_eq!(d.raw(&ix_key(own(), 0x12)), None);
    // ALLOW
    committed(&route_commit(&d, vec![draft_write(0x12)]));
    let b2 = fresh();
    committed(&route_commit_b(&d, b2, finalize_writes(0x11, &b2, 1)));
}

/// DENY: a route commit without field 9, with a malformed binding (an all-zero digest, a fingerprint not 8 bytes, an
/// actor key digest neither empty nor 32 bytes), or with a principal that is no SEAM-02 principal context (no
/// authority) is concealed before any transaction and writes nothing; also a probe without field 9. ALLOW: the same
/// draft with a well-formed binding commits.
#[test]
fn s420p3_deny_a_route_commit_without_its_principal_or_binding() {
    let d = Deps::new();
    let begins = d.counts().1;
    let stored = rows(&d);
    assert_eq!(
        route_commit_opt(&d, None, vec![draft_write(0x11)]),
        concealed(),
        "no field 9"
    );
    assert_eq!(
        route_commit_opt(&d, None, Vec::new()),
        concealed(),
        "a probe with no field 9"
    );
    let body = commit_body(vec![draft_write(0x11)], None);
    let b = fresh();
    let mut cases: Vec<(DispatchRequest, &str)> = Vec::new();
    let mut r = route_request(ns(), Some(own()), &body, Some(b));
    r.idempotency.as_mut().unwrap().binding_digest = vec![0; 32];
    cases.push((r, "an all-zero binding digest"));
    let mut r = route_request(ns(), Some(own()), &body, Some(b));
    r.idempotency.as_mut().unwrap().key_fingerprint = vec![0x01; 7];
    cases.push((r, "a 7-byte fingerprint"));
    let mut r = route_request(ns(), Some(own()), &body, Some(b));
    r.idempotency.as_mut().unwrap().binding_digest = vec![0xD1; 31];
    cases.push((r, "a 31-byte binding digest"));
    let mut r = route_request(ns(), Some(own()), &body, Some(b));
    r.idempotency.as_mut().unwrap().actor_key_digest = vec![0xA7; 5];
    cases.push((r, "a 5-byte actor key digest"));
    let mut r = route_request(ns(), Some(own()), &body, Some(b));
    r.principal.as_mut().unwrap().authority = None;
    cases.push((r, "a principal with no authority"));
    for (req, what) in &cases {
        assert_eq!(send(&d, &cp023(), req), concealed(), "{what}");
    }
    assert_eq!(d.counts().1, begins, "no transaction reached the store");
    assert_eq!(rows(&d), stored, "nothing written");
    // ALLOW
    committed(&route_commit_b(&d, b, vec![draft_write(0x11)]));
    assert_eq!(events(&d).len(), 1);
}

/// DENY: a Draft naming another namespace of the tenant, or none, is refused (concealed) and writes nothing. ALLOW: the
/// chain namespace's draft commits.
#[test]
fn s420p3_deny_a_draft_naming_another_namespace() {
    let d = Deps::new();
    let ix = ix_key(own(), 0x11);
    let begins = d.counts().1;
    let stored = rows(&d);
    for (namespace_id, what) in [
        (
            other_ns().namespace.as_bytes().to_vec(),
            "another namespace",
        ),
        (Vec::new(), "no namespace"),
    ] {
        let body = enc(&Invoice {
            namespace_id,
            ..draft_of(own(), 0x11)
        });
        let r = route_commit(&d, vec![ix_write(&ix, &body, "insert", None)]);
        assert_eq!(r, concealed(), "{what}");
    }
    assert_eq!(d.counts().1, begins, "no transaction reached the store");
    assert_eq!(rows(&d), stored, "nothing written");
    committed(&route_commit(&d, vec![draft_write(0x11)]));
}

/// DENY (SEAM-25 INV-BIL-08): a Finalized body whose FinalizationRecord names another actor or another key fingerprint
/// (or this one's hex in upper case), that has none, that is at revision 1, or that names another namespace is
/// refused (concealed) and writes nothing. ALLOW: the bound finalization commits.
#[test]
fn s420p3_deny_a_finalized_body_not_bound_to_this_dispatch() {
    let d = Deps::new();
    let ix = ix_key(own(), 0x11);
    committed(&route_commit(&d, vec![draft_write(0x11)]));
    let begins = d.counts().1;
    let stored = rows(&d);
    let b = fresh();
    // the upper-case case below names another key only when the hex has letters
    assert_ne!(b.key_hex().to_uppercase(), b.key_hex());
    let bound = finalized_of(own(), 0x11, &b, 1);
    let with = |f: &dyn Fn(&mut Invoice)| {
        let mut i = bound.clone();
        f(&mut i);
        enc(&i)
    };
    let cases = [
        (
            with(&|i| i.finalization.as_mut().unwrap().actor = vec![0x55; 16]),
            "another actor",
        ),
        (
            with(&|i| i.finalization.as_mut().unwrap().idempotency_key = fresh().key_hex()),
            "another fingerprint",
        ),
        (
            with(&|i| {
                i.finalization.as_mut().unwrap().idempotency_key = b.key_hex().to_uppercase();
            }),
            "the fingerprint's upper-case hex",
        ),
        (with(&|i| i.finalization = None), "no FinalizationRecord"),
        (with(&|i| i.revision = 1), "revision 1"),
        (
            with(&|i| i.namespace_id = other_ns().namespace.as_bytes().to_vec()),
            "another namespace",
        ),
    ];
    for (body, what) in &cases {
        let r = route_commit_b(
            &d,
            b,
            vec![
                ix_write(&ix, body, "replace", Some(1)),
                ctr_write(&ctr_key(), &ctr_body(&own_prefix(), 1), "insert", None),
                // (S4.20 P4b2, #4091 M1) its one input page, so only the named fault is wrong
                page0_write(0x11),
            ],
        );
        assert_eq!(r, concealed(), "{what}");
    }
    assert_eq!(d.counts().1, begins, "no transaction reached the store");
    assert_eq!(rows(&d), stored, "nothing written");
    committed(&route_commit_b(&d, b, finalize_writes(0x11, &b, 1)));
    assert_eq!(d.raw(&ix), Some((enc(&bound), 2)));
}

/// DENY: two invoice writes in one commit, a Draft insert at revision 2, an insert of a Finalized body, a
/// compare-and-set to Draft or to Discarded, and a counter write with no invoice write are no audited transition:
/// concealed before any transaction, nothing written. ALLOW: the single Draft insert commits.
#[test]
fn s420p3_deny_two_invoice_writes_or_another_transition() {
    let d = Deps::new();
    committed(&route_commit(&d, vec![draft_write(0x22)]));
    let begins = d.counts().1;
    let stored = rows(&d);
    let ix = ix_key(own(), 0x11);
    let ix2 = ix_key(own(), 0x22);
    let b = fresh();
    let cases: Vec<(Vec<serde_json::Value>, &str)> = vec![
        (vec![draft_write(0x11), draft_write(0x33)], "two drafts"),
        (
            vec![
                draft_write(0x11),
                ix_write(&ix2, &fin_body(own(), 0x22, &b, 1), "replace", Some(1)),
            ],
            "a draft and a finalization",
        ),
        (
            vec![ix_write(
                &ix,
                &enc(&Invoice {
                    revision: 2,
                    ..draft_of(own(), 0x11)
                }),
                "insert",
                None,
            )],
            "a draft insert at revision 2",
        ),
        (
            vec![ix_write(&ix, &fin_body(own(), 0x11, &b, 1), "insert", None)],
            "an insert of a Finalized body",
        ),
        (
            vec![ix_write(
                &ix2,
                &enc(&Invoice {
                    revision: 2,
                    ..draft_of(own(), 0x22)
                }),
                "replace",
                Some(1),
            )],
            "a compare-and-set to Draft",
        ),
        (
            vec![ix_write(
                &ix2,
                &enc(&Invoice {
                    state: invoice_state::DISCARDED,
                    revision: 2,
                    ..draft_of(own(), 0x22)
                }),
                "replace",
                Some(1),
            )],
            "a compare-and-set to Discarded",
        ),
        (
            vec![ctr_write(
                &ctr_key(),
                &ctr_body(&own_prefix(), 1),
                "insert",
                None,
            )],
            "a counter write alone",
        ),
    ];
    for (writes, what) in cases {
        assert_eq!(route_commit_b(&d, b, writes), concealed(), "{what}");
    }
    assert_eq!(d.counts().1, begins, "no transaction reached the store");
    assert_eq!(rows(&d), stored, "nothing written");
    committed(&route_commit(&d, vec![draft_write(0x11)]));
}

/// DENY: the tick's commit of an Invoice (a draft or a finalization) is still `MD_SCOPE_VIOLATION`: no invoice, event
/// or record is written. ALLOW: the tick's own family still commits.
#[test]
fn s420p3_deny_a_tick_commit_of_an_invoice() {
    let d = Deps::new();
    let b = fresh();
    for (writes, what) in [
        (vec![draft_write(0x11)], "a tick draft"),
        (finalize_writes(0x11, &b, 1), "a tick finalization"),
    ] {
        let r = call(
            &d,
            &cp023(),
            OP_RECORDS_COMMIT,
            ns(),
            &commit_body(writes, None),
        );
        assert_eq!(detail_code(&r), "MD_SCOPE_VIOLATION", "{what}");
    }
    assert_eq!(d.counts().2, 0, "nothing committed");
    assert_eq!(d.raw(&ix_key(own(), 0x11)), None);
    assert!(events(&d).is_empty() && idem_rows(&d).is_empty());
    let r = call(
        &d,
        &cp023(),
        OP_RECORDS_COMMIT,
        ns(),
        &commit_body(vec![insert_cursor(b"tick", 1)], None),
    );
    assert_eq!(r.status, 200, "the tick's own family");
    assert!(events(&d).is_empty() && idem_rows(&d).is_empty());
}

/// DENY (SEAM-25 OD-BIL-10, INV-BIL-09): the number counter moves only with a finalization, to exactly its number. A
/// draft carrying a counter write, a finalization with no counter write, with two, with the counter at another sequence
/// (either way) or with the counter of another number prefix, and a no-invoice commit carrying a counter write (no
/// probe), are each concealed before any transaction and write nothing. ALLOW: the finalization with its own counter
/// at its sequence commits.
#[test]
fn s420p3_deny_a_counter_write_not_bound_to_its_finalization() {
    let d = Deps::new();
    committed(&route_commit(&d, vec![draft_write(0x11)]));
    let begins = d.counts().1;
    let stored = rows(&d);
    let ix = ix_key(own(), 0x11);
    let b = fresh();
    let fin = |seq: u64| ix_write(&ix, &fin_body(own(), 0x11, &b, seq), "replace", Some(1));
    let own_ctr = |seq: u64| ctr_write(&ctr_key(), &ctr_body(&own_prefix(), seq), "insert", None);
    // the own tenant's counter of number prefix INX, under its own key (well formed and tenant-bound)
    let inx = prefix_of(own(), b"INX");
    let inx_ctr = ctr_write(
        &ctr_key_in(AdminScope::System, &inx),
        &ctr_body(&inx, 1),
        "insert",
        None,
    );
    let cases: Vec<(Vec<serde_json::Value>, &str)> = vec![
        (
            vec![draft_write(0x22), own_ctr(1)],
            "a draft carrying a counter write",
        ),
        // (S4.20 P4b2, #4091 M1) each finalization carries its one input page, so only the counter fault is wrong
        (
            vec![fin(1), page0_write(0x11)],
            "a finalization with no counter write",
        ),
        (
            vec![fin(1), own_ctr(1), inx_ctr.clone(), page0_write(0x11)],
            "a finalization with two counter writes",
        ),
        (
            vec![fin(1), own_ctr(2), page0_write(0x11)],
            "the counter past the finalization's sequence",
        ),
        (
            vec![fin(2), own_ctr(1), page0_write(0x11)],
            "the counter before the finalization's sequence",
        ),
        (
            vec![fin(1), inx_ctr, page0_write(0x11)],
            "the counter of another number prefix",
        ),
        (vec![own_ctr(1)], "a counter write with no invoice write"),
    ];
    for (writes, what) in cases {
        assert_eq!(route_commit_b(&d, b, writes), concealed(), "{what}");
    }
    assert_eq!(d.counts().1, begins, "no transaction reached the store");
    assert_eq!(rows(&d), stored, "nothing written");
    assert_eq!(d.raw(&ctr_key()), None);
    // ALLOW: the same finalization with its own counter at its sequence
    committed(&route_commit_b(&d, b, finalize_writes(0x11, &b, 1)));
    assert_eq!(d.raw(&ctr_key()), Some((ctr_body(&own_prefix(), 1), 1)));
}

/// DENY (SEAM-18 INV-TEL-02): a transition whose audit event the SEAM-18 codec would refuse is refused before any
/// transaction (the begin count unchanged), concealed, nothing written: a Draft whose period starts before 0, or ends
/// at or before its start; a Finalized body of sequence 0, of an empty or 65-byte number, or of an inputs digest not 32
/// bytes. ALLOW: the well-formed draft and finalization commit.
#[test]
fn s420p3_deny_an_audit_field_the_codec_refuses_before_any_transaction() {
    let d = Deps::new();
    committed(&route_commit(&d, vec![draft_write(0x11)]));
    let begins = d.counts().1;
    let stored = rows(&d);
    let ix2 = ix_key(own(), 0x22);
    for ((start, end), what) in [
        ((-1, PERIOD.1), "a period starting before 0"),
        ((PERIOD.0, PERIOD.0), "a period ending at its start"),
        ((PERIOD.0, PERIOD.0 - 1), "a period ending before its start"),
    ] {
        let body = enc(&Invoice {
            period_start_ms: start,
            period_end_ms: end,
            ..draft_of(own(), 0x22)
        });
        let r = route_commit(&d, vec![ix_write(&ix2, &body, "insert", None)]);
        assert_eq!(r, concealed(), "{what}");
    }
    let ix = ix_key(own(), 0x11);
    let b = fresh();
    let with = |f: &dyn Fn(&mut nv_stx_billing::records::InvoiceFinalization)| {
        let mut i = finalized_of(own(), 0x11, &b, 1);
        f(i.finalization.as_mut().unwrap());
        enc(&i)
    };
    for (body, what) in [
        (with(&|f| f.seq = 0), "sequence 0"),
        (with(&|f| f.number = String::new()), "an empty number"),
        (with(&|f| f.number = "N".repeat(65)), "a 65-byte number"),
        (
            with(&|f| f.inputs_digest = vec![0x5D; 31]),
            "a 31-byte inputs digest",
        ),
        (with(&|f| f.inputs_digest = Vec::new()), "no inputs digest"),
    ] {
        // the counter at sequence 1 (a counter row of number 0 is malformed on its own)
        let r = route_commit_b(
            &d,
            b,
            vec![
                ix_write(&ix, &body, "replace", Some(1)),
                ctr_write(&ctr_key(), &ctr_body(&own_prefix(), 1), "insert", None),
                // (S4.20 P4b2, #4091 M1) its one input page, so only the named field is wrong
                page0_write(0x11),
            ],
        );
        assert_eq!(r, concealed(), "{what}");
    }
    assert_eq!(d.counts().1, begins, "no transaction reached the store");
    assert_eq!(rows(&d), stored, "nothing written");
    // ALLOW: the boundary that stays allowed (a period starting at 0) and the well-formed finalization
    let body = enc(&Invoice {
        period_start_ms: 0,
        period_end_ms: 1,
        ..draft_of(own(), 0x22)
    });
    committed(&route_commit(
        &d,
        vec![ix_write(&ix2, &body, "insert", None)],
    ));
    committed(&route_commit_b(&d, b, finalize_writes(0x11, &b, 1)));
    assert_eq!(events(&d).len(), 3);
}
