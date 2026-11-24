//! (S4.20 P4b2; XO ruling 24 Nov (mint 0x0096/0x009A/0x009C route)) The tenant's adjustment and reconciliation rows at
//! the agent's dispatch core, over the parent module's stand-ins: `tenants.billing.adjustments.{create,get}` and
//! `tenants.billing.reconciliations.{create,get,accept}` for a super administrator only (storage's System `ALLOW`),
//! each create's lend of one AdjustmentId (0x0096) or ReconciliationId (0x009A), the accept's lend of sixteen
//! UsageCorrectionIds (0x009C), and the relay's lend check: the accept's corrections all in its one commit, never a
//! seventeenth, never outside the accept; no provider asks for an ID (a nested request carrying field 16 is a
//! violation, and no tick ceiling lends either new kind). Every DENY is paired with the ALLOW it must not disturb.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test module; SEAM-01 §3.11

use nv_stx_auth::catalogue::{
    ACTION_TENANTS_BILLING_ADJUSTMENTS_CREATE, ACTION_TENANTS_BILLING_ADJUSTMENTS_GET,
    ACTION_TENANTS_BILLING_RECONCILIATIONS_ACCEPT, ACTION_TENANTS_BILLING_RECONCILIATIONS_CREATE,
    ACTION_TENANTS_BILLING_RECONCILIATIONS_GET,
};
use nv_stx_mgmt_api::dispatch::LentIds;
use nv_stx_types::id::{AdjustmentId, ReconciliationId};

use super::super::super::super::provider_tick::{self, os_lend};
use super::super::super::ACCEPT_CORRECTIONS;
use super::super::{
    OP_TENANT_BILLING_ADJUSTMENTS_CREATE, OP_TENANT_BILLING_ADJUSTMENTS_GET,
    OP_TENANT_BILLING_RECONCILIATIONS_ACCEPT, OP_TENANT_BILLING_RECONCILIATIONS_CREATE,
    OP_TENANT_BILLING_RECONCILIATIONS_GET, PARAM_ADJUSTMENT_ID, PARAM_RECONCILIATION_ID,
};
use super::*;

/// SEAM-02's AdjustmentId, ReconciliationId and UsageCorrectionId kind codes, written out as independent oracles.
const ADJUSTMENT_KIND: u16 = 0x0096;
const RECONCILIATION_KIND: u16 = 0x009A;
const CORRECTION_KIND: u16 = 0x009C;
/// The ADMINISTRATIVE UsageCorrection family (SEAM-03 0x1B).
const FAMILY_CORRECTION: u8 = 0x1B;
/// The BillingDocument doc kinds (SEAM-25 §3.24): 1 an adjustment, 4 a reconciliation.
const DOC_ADJUSTMENT: u8 = 1;
const DOC_RECONCILIATION: u8 = 4;
/// The most UsageCorrectionIds one accept is lent (the XO's ruling), written out.
const ACCEPT_LEND: usize = 16;

fn aj_text() -> String {
    AdjustmentId::from_bytes(DOC).unwrap().to_text()
}

fn rn_text() -> String {
    ReconciliationId::from_bytes(DOC).unwrap().to_text()
}

fn accept_path(t: &str) -> String {
    format!(
        "/v1/tenants/{t}/billing/reconciliations/{}/accept",
        rn_text()
    )
}

/// One run of `method path?query` with `if_match` for `session` against storage answering `script`, CP-023 relaying
/// `plan` (the parent's `run`, with a revision).
#[allow(clippy::too_many_arguments)]
fn run_with(
    session: &VerifiedClusterSession,
    method: &str,
    path: &str,
    query: Option<&str>,
    if_match: Option<&str>,
    body: &[u8],
    script: Vec<SystemAnswer>,
    plan: Vec<Build>,
) -> Run {
    let (row, params) = nv_stx_mgmt_api::route::resolve(method, path).unwrap();
    let input = RouteInput {
        row,
        path,
        params: &params,
        if_match: Ok(if_match),
        idempotency_key: Ok((method == "POST").then_some(KEY)),
        body,
        query,
    };
    let h = Arc::new(Cp023 {
        plan,
        ..Cp023::default()
    });
    let s = Arc::new(Storage {
        script,
        asked: Mutex::new(Vec::new()),
        forwards: Mutex::new(Vec::new()),
    });
    let d = ClusterDispatch::new(
        Arc::clone(&h) as Arc<dyn RouteHandler>,
        Arc::clone(&s) as Arc<dyn StorageScc>,
    );
    let r = d.run(session, never, &input, &rid());
    Run { r, h, s }
}

/// The accept of [`DOC`] by `session` (its namespace in the query, If-Match revision 1).
fn accept(session: &VerifiedClusterSession, script: Vec<SystemAnswer>, plan: Vec<Build>) -> Run {
    let q = ns_query();
    run_with(
        session,
        "POST",
        &accept_path(&tn(TENANT_A)),
        Some(&q),
        Some("\"r1\""),
        b"{}",
        script,
        plan,
    )
}

/// The whole administrative key of tenant A's UsageCorrection `(NS, interval, id)` (family 0x1B), hex.
fn correction_key(id: &[u8; 16]) -> String {
    let mut k = KeyBuf::administrative(AdminScope::Tenant(TENANT_A), FAMILY_CORRECTION).unwrap();
    k.id(&NS).unwrap().u64(1_790_812_800_000);
    k.id(id).unwrap();
    hex(&k.finish().unwrap())
}

/// A `records.commit` body of 0x1B inserts, one per ID (the value need not be valid for the agent's check).
fn correction_body(ids: &[[u8; 16]]) -> Vec<u8> {
    serde_json::to_vec(&RecordsCommit {
        writes: ids
            .iter()
            .map(|id| RecordWrite {
                family: FAMILY_CORRECTION,
                key: correction_key(id),
                value: "00".to_owned(),
                kind: WriteKind::Insert,
                expected_revision: None,
            })
            .collect(),
        ack: None,
    })
    .unwrap()
}

/// A nested commit of 0x1B inserts, `ids` choosing them from the outer.
fn corrections_of(
    ids: impl Fn(&DispatchRequest) -> Vec<[u8; 16]> + Send + Sync + 'static,
) -> Build {
    Box::new(move |o| nested(o, OPERATION_RECORDS_COMMIT, correction_body(&ids(o))))
}

/// The accept's lent UsageCorrectionIds.
fn lent_corrections(o: &DispatchRequest) -> Vec<[u8; 16]> {
    lent_ids(o, u32::from(CORRECTION_KIND))
}

// ---- the rows and the lend table (unit) ----

/// The five rows are system-principal billing tenant rows, each mapped to its own catalogue action (the registry
/// row's); the two creates alone take their namespace from the body; the agent's names are CP-023's.
#[test]
fn s420p4b2_the_rows_map_to_their_catalogue_actions_and_cp023s_names() {
    let a = tn(TENANT_A);
    let rows = [
        (
            "POST",
            format!("/v1/tenants/{a}/billing/adjustments"),
            ACTION_TENANTS_BILLING_ADJUSTMENTS_CREATE,
            "mgmt:tenants.billing.adjustments.create",
            true,
        ),
        (
            "GET",
            format!("/v1/tenants/{a}/billing/adjustments/{}", aj_text()),
            ACTION_TENANTS_BILLING_ADJUSTMENTS_GET,
            "mgmt:tenants.billing.adjustments.get",
            false,
        ),
        (
            "POST",
            format!("/v1/tenants/{a}/billing/reconciliations"),
            ACTION_TENANTS_BILLING_RECONCILIATIONS_CREATE,
            "mgmt:tenants.billing.reconciliations.create",
            true,
        ),
        (
            "GET",
            format!("/v1/tenants/{a}/billing/reconciliations/{}", rn_text()),
            ACTION_TENANTS_BILLING_RECONCILIATIONS_GET,
            "mgmt:tenants.billing.reconciliations.get",
            false,
        ),
        (
            "POST",
            accept_path(&a),
            ACTION_TENANTS_BILLING_RECONCILIATIONS_ACCEPT,
            "mgmt:tenants.billing.reconciliations.accept",
            false,
        ),
    ];
    for (method, path, action, spelled, create) in rows {
        let (row, _) = nv_stx_mgmt_api::route::resolve(method, &path).unwrap();
        let op = row.operation.0;
        assert_eq!(format!("mgmt:{op}"), spelled, "{path}");
        assert!(super::super::is_system_tenant_row(row), "{op}");
        assert!(super::super::is_billing_row(row), "{op}");
        assert_eq!(super::super::is_billing_create(row), create, "{op}");
        assert!(!super::super::is_invoice_row(row), "{op}");
        assert_eq!(
            super::super::system_tenant_action(row),
            Some(action),
            "{op}"
        );
        assert_eq!(action, spelled);
    }
    use nv_stx_cp_023_admin::billing::{adjustment_route, reconcile_route};
    assert_eq!(
        OP_TENANT_BILLING_ADJUSTMENTS_CREATE,
        adjustment_route::ADJUSTMENT_CREATE
    );
    assert_eq!(
        OP_TENANT_BILLING_ADJUSTMENTS_GET,
        adjustment_route::ADJUSTMENT_GET
    );
    assert_eq!(
        OP_TENANT_BILLING_RECONCILIATIONS_CREATE,
        reconcile_route::RECONCILIATION_CREATE
    );
    assert_eq!(
        OP_TENANT_BILLING_RECONCILIATIONS_GET,
        reconcile_route::RECONCILIATION_GET
    );
    assert_eq!(
        OP_TENANT_BILLING_RECONCILIATIONS_ACCEPT,
        reconcile_route::RECONCILIATION_ACCEPT
    );
    assert_eq!(PARAM_ADJUSTMENT_ID, adjustment_route::PARAM_ADJUSTMENT_ID);
    assert_eq!(
        PARAM_RECONCILIATION_ID,
        reconcile_route::PARAM_RECONCILIATION_ID
    );
    // the accept's lend is CP-023's bound, and the XO's
    assert_eq!(ACCEPT_CORRECTIONS, reconcile_route::MAX_ACCEPT_CORRECTIONS);
    assert_eq!(ACCEPT_CORRECTIONS, ACCEPT_LEND);
}

/// The static lend table: the adjustment create lends one 0x0096 and the reconciliation create one 0x009A, each for
/// family 0x1E's `doc_id`; the accept lends sixteen 0x009C for family 0x1B's `correction_id`; no get lends anything. The
/// production draw serves both new kinds with fresh non-zero IDs. DENY: the draw serves no other BIL kind (here
/// 0x0090 `BillingAccountId` and 0x0099 `BillingExportId`), and the provider tick ceiling never lends an adjustment
/// ID, and lends a reconciliation ID only on the CP-023 row, once, at most 4, for family 0x1E's `doc_id` (S4.20 P5a
/// c3, XO ruling 24 Nov (0x009A tick lend, ≤4); before it no tick was lent 0x009A at all).
#[test]
fn s420p4b2_the_route_lend_table_lends_each_create_one_id_and_the_accept_sixteen() {
    for (op, kind, count, family, component) in [
        (
            OP_TENANT_BILLING_ADJUSTMENTS_CREATE,
            ADJUSTMENT_KIND,
            1,
            FAMILY,
            "doc_id",
        ),
        (
            OP_TENANT_BILLING_RECONCILIATIONS_CREATE,
            RECONCILIATION_KIND,
            1,
            FAMILY,
            "doc_id",
        ),
        (
            OP_TENANT_BILLING_RECONCILIATIONS_ACCEPT,
            CORRECTION_KIND,
            ACCEPT_LEND,
            FAMILY_CORRECTION,
            "correction_id",
        ),
    ] {
        let rows: Vec<_> = ROUTE_LEND.iter().filter(|(o, _)| *o == op).collect();
        let [(_, lend)] = rows.as_slice() else {
            panic!("{op}: {} lend rows", rows.len())
        };
        assert_eq!(
            (lend.kind, lend.count, lend.family, lend.component),
            (kind, count, family, component),
            "{op}"
        );
    }
    for get in [
        OP_TENANT_BILLING_ADJUSTMENTS_GET,
        OP_TENANT_BILLING_RECONCILIATIONS_GET,
    ] {
        assert!(!ROUTE_LEND.iter().any(|(op, _)| *op == get), "{get}");
    }
    for kind in [ADJUSTMENT_KIND, RECONCILIATION_KIND] {
        let a = os_lend(kind).unwrap();
        let b = os_lend(kind).unwrap();
        assert_ne!(a, [0; 16]);
        assert_ne!(a, b);
    }
    assert_eq!(os_lend(0x0090), None, "BillingAccountId is never lent");
    assert_eq!(os_lend(0x0099), None, "BillingExportId is never lent");
    for row in &provider_tick::TICK_CEILING {
        assert!(
            row.lend.iter().all(|l| l.kind != ADJUSTMENT_KIND),
            "{}: a tick is never lent an adjustment ID",
            row.instance
        );
        let recs: Vec<_> = row
            .lend
            .iter()
            .filter(|l| l.kind == RECONCILIATION_KIND)
            .map(|l| (l.count, l.family, l.component))
            .collect();
        let expected: &[(usize, u8, &str)] = if row.instance == "cp-023" {
            &[(4, FAMILY, "doc_id")]
        } else {
            &[]
        };
        assert_eq!(
            recs.as_slice(),
            expected,
            "{}: a reconciliation ID is lent only to CP-023's tick, at most 4, for 0x1E doc_id",
            row.instance
        );
    }
}

// ---- ALLOW: the lend on the creates and the accept ----

/// SEAM-14 INV-AUZ-22 ALLOW: a super administrator's adjustment and reconciliation creates reach CP-023 with the chain
/// `[Tenant(path), Namespace(body)]` and exactly one `LentIds` of one ID of the row's own kind; the accept reaches it
/// with its namespace from the query, the reconciliation's canonical ID as its one path parameter, If-Match 1, field 9,
/// and sixteen distinct non-zero UsageCorrectionIds. Storage was asked for the row's own action each time.
#[test]
fn s420p4b2_allow_a_super_admins_creates_and_accept_are_lent_their_ids() {
    let body = create_body();
    let a = tn(TENANT_A);
    for (path, op, kind) in [
        (
            format!("/v1/tenants/{a}/billing/adjustments"),
            OP_TENANT_BILLING_ADJUSTMENTS_CREATE,
            ADJUSTMENT_KIND,
        ),
        (
            format!("/v1/tenants/{a}/billing/reconciliations"),
            OP_TENANT_BILLING_RECONCILIATIONS_CREATE,
            RECONCILIATION_KIND,
        ),
    ] {
        let r = run_with(
            &system_session(),
            "POST",
            &path,
            None,
            None,
            &body,
            vec![allow()],
            Vec::new(),
        );
        assert!(r.r.is_ok(), "{op}: {:?}", r.r);
        let o = r.outer();
        assert_eq!(o.operation, op);
        assert_chain(&o);
        let [l] = o.lent_ids.as_slice() else {
            panic!("{op}: {} lent kinds", o.lent_ids.len())
        };
        assert_eq!((l.kind, l.ids.len()), (u32::from(kind), 1), "{op}");
        assert_ne!(l.ids[0].as_slice(), [0u8; 16].as_slice());
        assert_eq!(r.asked_actions(), vec![format!("mgmt:{op}")]);
    }
    let r = accept(&system_session(), vec![allow()], Vec::new());
    assert!(r.r.is_ok(), "{:?}", r.r);
    let o = r.outer();
    assert_eq!(o.operation, OP_TENANT_BILLING_RECONCILIATIONS_ACCEPT);
    assert_chain(&o);
    assert_eq!(o.if_match, Some(1));
    assert!(o.idempotency.is_some(), "field 9 is set");
    let params: Vec<(&str, &str)> = o
        .path_params
        .iter()
        .map(|p| (p.name.as_str(), p.value.as_str()))
        .collect();
    assert_eq!(params, vec![(PARAM_RECONCILIATION_ID, rn_text().as_str())]);
    let [l] = o.lent_ids.as_slice() else {
        panic!("{} lent kinds", o.lent_ids.len())
    };
    assert_eq!(l.kind, u32::from(CORRECTION_KIND));
    let distinct: std::collections::BTreeSet<&Vec<u8>> = l.ids.iter().collect();
    assert_eq!((l.ids.len(), distinct.len()), (ACCEPT_LEND, ACCEPT_LEND));
    assert!(
        l.ids
            .iter()
            .all(|id| id.len() == 16 && id != &vec![0u8; 16])
    );
    assert!(dispatch::check_request(&o).is_ok());
    assert_eq!(
        r.asked_actions(),
        vec![format!("mgmt:{OP_TENANT_BILLING_RECONCILIATIONS_ACCEPT}")]
    );
}

// ---- the relay ----

/// SEAM-16 INV-EXT-14 ALLOW/DENY inside one accept: one nested commit inserting all sixteen lent corrections is
/// forwarded once, byte for byte, its origin naming the accept; the same sixteen again (spent) and a foreign ID are
/// each `EXT_CAPABILITY_DENIED`, nothing forwarded.
#[test]
fn s420p4b2_relay_admits_the_accepts_sixteen_corrections_in_one_commit_once() {
    let plan = vec![
        corrections_of(lent_corrections),
        corrections_of(lent_corrections),
        corrections_of(|_| vec![FOREIGN]),
    ];
    let r = accept(&system_session(), vec![allow()], plan);
    assert!(r.r.is_ok(), "{:?}", r.r);
    let o = r.outer();
    let relayed = r.h.relayed.lock().unwrap();
    assert!(is_forwarded(&relayed[0]), "{:?}", relayed[0]);
    assert!(is_capability_denied(&relayed[1]), "{:?}", relayed[1]);
    assert!(is_capability_denied(&relayed[2]), "{:?}", relayed[2]);
    let fwd = r.s.forwarded();
    let [(f, origin)] = fwd.as_slice() else {
        panic!("{} forwarded", fwd.len())
    };
    assert_eq!(f.body, correction_body(&lent_corrections(&o)));
    assert_eq!(
        origin.route_operation,
        OP_TENANT_BILLING_RECONCILIATIONS_ACCEPT
    );
}

/// SEAM-16 INV-EXT-14 DENY (the XO's ruling: an accept needing more than 16 corrections is refused with nothing
/// written): a commit of the sixteen lent corrections plus a seventeenth (a fresh draw never lent, or a lent one
/// twice) is `EXT_CAPABILITY_DENIED`, nothing forwarded, and consumes none of them. ALLOW (the twin): the sixteen alone
/// are then forwarded.
#[test]
fn s420p4b2_deny_an_accept_of_seventeen_corrections_nothing_forwarded() {
    let extra = os_lend(CORRECTION_KIND).unwrap();
    let plan = vec![
        corrections_of(move |o| {
            let mut ids = lent_corrections(o);
            ids.push(extra);
            ids
        }),
        corrections_of(|o| {
            let mut ids = lent_corrections(o);
            ids.push(ids[0]);
            ids
        }),
        corrections_of(lent_corrections),
    ];
    let r = accept(&system_session(), vec![allow()], plan);
    let o = r.outer();
    assert!(!lent_corrections(&o).contains(&extra));
    let relayed = r.h.relayed.lock().unwrap();
    assert!(is_capability_denied(&relayed[0]), "{:?}", relayed[0]);
    assert!(is_capability_denied(&relayed[1]), "{:?}", relayed[1]);
    assert!(is_forwarded(&relayed[2]), "{:?}", relayed[2]);
    let fwd = r.s.forwarded();
    assert_eq!(fwd.len(), 1, "only the sixteen");
    assert_eq!(fwd[0].0.body, correction_body(&lent_corrections(&o)));
}

/// SEAM-16 INV-EXT-14 DENY: a lent ID serves only its own route and family. Inside a reconciliation create, a 0x1B
/// correction insert (no correction is lent there) and an adjustment-kind document keyed by an AdjustmentId drawn for
/// another dispatch are refused; inside an adjustment create, a document keyed by a ReconciliationId drawn elsewhere and
/// a correction insert are refused; inside the accept, a document insert keyed by one of its own lent correction IDs is
/// refused. ALLOW (each twin): the dispatch's own lent ID in its own family is forwarded.
#[test]
fn s420p4b2_deny_a_correction_outside_the_accept_and_ids_lent_elsewhere() {
    let body = create_body();
    let a = tn(TENANT_A);
    let other_aj = os_lend(ADJUSTMENT_KIND).unwrap();
    let other_rn = os_lend(RECONCILIATION_KIND).unwrap();
    let uc = os_lend(CORRECTION_KIND).unwrap();
    for (path, op, own_doc, own_kind, foreign_doc) in [
        (
            format!("/v1/tenants/{a}/billing/reconciliations"),
            OP_TENANT_BILLING_RECONCILIATIONS_CREATE,
            DOC_RECONCILIATION,
            RECONCILIATION_KIND,
            (DOC_ADJUSTMENT, other_aj),
        ),
        (
            format!("/v1/tenants/{a}/billing/adjustments"),
            OP_TENANT_BILLING_ADJUSTMENTS_CREATE,
            DOC_ADJUSTMENT,
            ADJUSTMENT_KIND,
            (DOC_RECONCILIATION, other_rn),
        ),
    ] {
        let kind = u32::from(own_kind);
        let plan = vec![
            corrections_of(move |_| vec![uc]),
            commit_of(foreign_doc.0, move |_| {
                vec![(foreign_doc.1, WriteKind::Insert)]
            }),
            commit_of(own_doc, move |o| {
                vec![(lent_ids(o, kind)[0], WriteKind::Insert)]
            }),
        ];
        let r = run_with(
            &system_session(),
            "POST",
            &path,
            None,
            None,
            &body,
            vec![allow()],
            plan,
        );
        assert!(r.r.is_ok(), "{op}: {:?}", r.r);
        let relayed = r.h.relayed.lock().unwrap();
        assert!(
            is_capability_denied(&relayed[0]),
            "{op}: a correction insert: {:?}",
            relayed[0]
        );
        assert!(
            is_capability_denied(&relayed[1]),
            "{op}: an ID lent elsewhere: {:?}",
            relayed[1]
        );
        assert!(is_forwarded(&relayed[2]), "{op}: {:?}", relayed[2]);
        let fwd = r.s.forwarded();
        let [(f, origin)] = fwd.as_slice() else {
            panic!("{op}: {} forwarded", fwd.len())
        };
        assert_eq!(
            f.body,
            commit_body(
                own_doc,
                &[(lent_ids(&r.outer(), kind)[0], WriteKind::Insert)]
            )
        );
        assert_eq!(origin.route_operation, op);
    }
    // inside the accept: no document is lent
    let plan = vec![
        commit_of(DOC_RECONCILIATION, |o| {
            vec![(lent_corrections(o)[0], WriteKind::Insert)]
        }),
        corrections_of(|o| vec![lent_corrections(o)[0]]),
    ];
    let r = accept(&system_session(), vec![allow()], plan);
    let relayed = r.h.relayed.lock().unwrap();
    assert!(is_capability_denied(&relayed[0]), "{:?}", relayed[0]);
    assert!(is_forwarded(&relayed[1]), "{:?}", relayed[1]);
    assert_eq!(r.s.forwarded().len(), 1);
}

/// SEAM-16 INV-EXT-14 DENY (no provider minting): CP-023 asking for IDs itself, a nested commit carrying field 16 with
/// an AdjustmentId, ReconciliationId or UsageCorrectionId, is a protocol violation and nothing is forwarded. ALLOW (the
/// twin): the same commit without field 16, keyed by the dispatch's own lent ID, is forwarded.
#[test]
fn s420p4b2_deny_a_provider_asking_for_ids_is_a_violation() {
    let body = create_body();
    let a = tn(TENANT_A);
    for (path, op, doc, kind) in [
        (
            format!("/v1/tenants/{a}/billing/adjustments"),
            OP_TENANT_BILLING_ADJUSTMENTS_CREATE,
            DOC_ADJUSTMENT,
            ADJUSTMENT_KIND,
        ),
        (
            format!("/v1/tenants/{a}/billing/reconciliations"),
            OP_TENANT_BILLING_RECONCILIATIONS_CREATE,
            DOC_RECONCILIATION,
            RECONCILIATION_KIND,
        ),
    ] {
        let k = u32::from(kind);
        let asking: Build = Box::new(move |o| {
            let id = lent_ids(o, k)[0];
            DispatchRequest {
                lent_ids: vec![LentIds {
                    kind: k,
                    ids: vec![id.to_vec()],
                }],
                ..nested(
                    o,
                    OPERATION_RECORDS_COMMIT,
                    commit_body(doc, &[(id, WriteKind::Insert)]),
                )
            }
        });
        let plan = vec![
            asking,
            commit_of(doc, move |o| vec![(lent_ids(o, k)[0], WriteKind::Insert)]),
        ];
        let r = run_with(
            &system_session(),
            "POST",
            &path,
            None,
            None,
            &body,
            vec![allow()],
            plan,
        );
        let relayed = r.h.relayed.lock().unwrap();
        assert!(
            matches!(relayed[0], NestedAnswer::Violation(_)),
            "{op}: {:?}",
            relayed[0]
        );
        let fwd = r.s.forwarded();
        assert!(
            fwd.iter().all(|(f, _)| f.lent_ids.is_empty()),
            "{op}: no forward carries field 16"
        );
    }
    // the accept the same, with a UsageCorrectionId
    let asking: Build = Box::new(|o| {
        let ids = lent_corrections(o);
        DispatchRequest {
            lent_ids: vec![LentIds {
                kind: u32::from(CORRECTION_KIND),
                ids: vec![ids[0].to_vec()],
            }],
            ..nested(o, OPERATION_RECORDS_COMMIT, correction_body(&ids))
        }
    });
    let r = accept(&system_session(), vec![allow()], vec![asking]);
    let relayed = r.h.relayed.lock().unwrap();
    assert!(
        matches!(relayed[0], NestedAnswer::Violation(_)),
        "{:?}",
        relayed[0]
    );
    assert!(r.s.forwarded().is_empty(), "nothing forwarded");
}

// ---- who may act ----

/// SEAM-14 INV-AUZ-17 / INV-AUZ-22 DENY (every route super-admin only): a system principal whose evaluate answers
/// CONCEALED gets `AUZ_DENIED` on all five rows, nothing sent to CP-023, nothing lent or forwarded; a tenant-home
/// principal of tenant A is `AUZ_DENIED` on tenant A's path and the concealed not-found on tenant B's, storage never
/// asked. ALLOW (the twin): the super administrator's accept above.
#[test]
fn s420p4b2_deny_any_principal_but_a_super_admin_on_every_row() {
    let body = create_body();
    let q = ns_query();
    let doc_q = doc_query();
    let rows = |t: &str| {
        vec![
            (
                "POST",
                format!("/v1/tenants/{t}/billing/adjustments"),
                None,
                None,
                body.clone(),
            ),
            (
                "GET",
                format!("/v1/tenants/{t}/billing/adjustments/{}", aj_text()),
                Some(doc_q.clone()),
                None,
                Vec::new(),
            ),
            (
                "POST",
                format!("/v1/tenants/{t}/billing/reconciliations"),
                None,
                None,
                body.clone(),
            ),
            (
                "GET",
                format!("/v1/tenants/{t}/billing/reconciliations/{}", rn_text()),
                Some(q.clone()),
                None,
                Vec::new(),
            ),
            (
                "POST",
                accept_path(t),
                Some(q.clone()),
                Some("\"r1\""),
                b"{}".to_vec(),
            ),
        ]
    };
    for (method, path, query, if_match, b) in rows(&tn(TENANT_A)) {
        let r = run_with(
            &system_session(),
            method,
            &path,
            query.as_deref(),
            if_match,
            &b,
            vec![SystemAnswer::Concealed],
            vec![corrections_of(|_| vec![FOREIGN])],
        );
        assert_eq!(
            r.r.as_ref().unwrap_err(),
            &Refused::Code(auz::AUZ_DENIED),
            "{path}"
        );
        assert_eq!(r.s.asks(), 1, "{path}");
        assert!(r.seen().is_empty(), "{path}: nothing sent");
        assert!(r.s.forwarded().is_empty(), "{path}");
    }
    for (tenant, want) in [
        (TENANT_A, Refused::Code(auz::AUZ_DENIED)),
        (TENANT_B, Refused::Code(err::ERR_CONCEALED_NOT_FOUND)),
    ] {
        for (method, path, query, if_match, b) in rows(&tn(tenant)) {
            let r = run_with(
                &tenant_session(TENANT_A),
                method,
                &path,
                query.as_deref(),
                if_match,
                &b,
                vec![allow()],
                Vec::new(),
            );
            assert_eq!(r.r.as_ref().unwrap_err(), &want, "{path}");
            assert_eq!(r.s.asks(), 0, "{path}: storage never asked");
            assert!(r.seen().is_empty(), "{path}: nothing sent");
        }
    }
}

/// (S4.20 P5a, nv-stx6's LOW on #4107) The relay's per-commit exception is keyed on the accept route's lend row, not on
/// the UsageCorrectionId kind. ALLOW: the accept's row lets all sixteen ride one commit. DENY: a row lending the same
/// kind (0x009C) that is not the accept's (another count, family or key component), and every other route's row, let
/// one per commit.
#[test]
fn s420p5a_the_per_commit_exception_is_the_accept_rows_not_the_kinds() {
    use super::super::super::per_commit;
    let accept = ROUTE_LEND
        .iter()
        .find(|(op, _)| *op == OP_TENANT_BILLING_RECONCILIATIONS_ACCEPT)
        .unwrap()
        .1;
    assert_eq!(accept.kind, CORRECTION_KIND);
    assert_eq!(per_commit(&accept), ACCEPT_LEND);
    for (other, what) in [
        (provider_tick::Lend { count: 4, ..accept }, "another count"),
        (
            provider_tick::Lend {
                family: 0x1E,
                ..accept
            },
            "another family",
        ),
        (
            provider_tick::Lend {
                component: "doc_id",
                ..accept
            },
            "another component",
        ),
    ] {
        assert_eq!(other.kind, CORRECTION_KIND, "{what}: the same kind");
        assert_eq!(per_commit(&other), 1, "{what}");
    }
    for (op, row) in ROUTE_LEND
        .iter()
        .filter(|(op, _)| *op != OP_TENANT_BILLING_RECONCILIATIONS_ACCEPT)
    {
        assert_eq!(per_commit(row), 1, "{op}");
    }
}
