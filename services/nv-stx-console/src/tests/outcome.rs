//! `ERR_OUTCOME_UNKNOWN` from a console store write (SEAM-20 INV-ERR-13; the SEAM-20 owner ruling of 8 November 2026
//! on `reconcile: {kind: request}`), end to end over loopback TLS with the store's fault hook (a batch written, then
//! its `fdatasync` failed).
//!
//! - ALLOW: a device-group create (through `store_answer`), a password change and a sign-out (which answered 503
//!   `AUZ_DEPENDENCY_UNAVAILABLE`, "not written", before), whose batches carry a C1 record,
//!   answer a 500 problem document (`code` `outcome_unknown`, `detail_code` `ERR_OUTCOME_UNKNOWN`) with `reconcile`
//!   `{kind: request, id: <the document's request_id>}`, never a dropped connection; after a restart the batch's C1
//!   record holds that same request ID.
//! - DENY: a batch that carries no C1 record of the request (none at all, or another request's) never marks it, so no
//!   `request` reconcile is ever issued for it.
//! - An administrator role change (`PATCH /v1/system/console-administrators/{id}`, authz-relevant), whose batch now
//!   carries its C1 `con.admin.role_changed` record: ALLOW without the fault it is 200 and its record holds a request
//!   ID; with the fault it is the same 500 problem with `reconcile: {kind: request}`, and after a restart its record
//!   holds that request ID and the role it set. DENY: a read-only administrator's role change is still 403
//!   `AUZ_DENIED`, with nothing written. CHAIN: each change's record is the next C1 record (index + 1, `prev` the
//!   SHA-256 of the previous payload), before and after a reopen, and the next C1 record chains onto it.

use nv_stx_auth::local::PasswordPolicy;
use nv_stx_types::id::{PrincipalId, RequestId};

use super::enroll::{post, val};
use super::{PASSWORD, ask, client, code, login};
use crate::api::admins::ADMINISTRATORS_PATH;
use crate::api::audit;
use crate::api::groups::DEVICE_GROUPS_PATH;
use crate::store::set_boot_id_for_test;
use crate::store::tests::{BOOT_A, BOOT_B, c1_view, scratch};
use crate::store::{C1Record, ConsoleRole, ConsoleStore, Enrollment, JOURNAL_FILE, Rec};
use crate::{TLS_CERT_FILE, init, prepare};

/// The problem document's (status, `code`, `detail_code`, `request_id`, `reconcile`).
fn unknown(st: u16, body: &str) -> (u16, String, String, String, serde_json::Value) {
    let v = val(body);
    (
        st,
        v["code"].as_str().unwrap_or_default().to_owned(),
        v["detail_code"].as_str().unwrap_or_default().to_owned(),
        v["request_id"].as_str().unwrap_or_default().to_owned(),
        v["reconcile"].clone(),
    )
}

/// The request ID (text) of the reopened store's one C1 record of `kind`.
fn recorded(d: &std::path::Path, kind: &str) -> String {
    let s = ConsoleStore::open(d).unwrap();
    let r: Vec<_> = s
        .read(c1_view)
        .unwrap()
        .into_iter()
        .filter(|a| a.kind == kind)
        .collect();
    assert_eq!(r.len(), 1, "{r:?}");
    let rq =
        <[u8; 16]>::try_from(&r[0].event.request_id[..]).expect("the record holds a request ID");
    RequestId::from_bytes(rq).unwrap().to_text()
}

fn check(st: u16, body: &str) -> String {
    let (st, code, detail, rq, reconcile) = unknown(st, body);
    assert_eq!(
        (st, code.as_str(), detail.as_str()),
        (500, "outcome_unknown", "ERR_OUTCOME_UNKNOWN"),
        "{body}"
    );
    assert!(RequestId::parse_text(&rq).is_ok(), "{body}");
    assert_eq!(
        reconcile,
        serde_json::json!({"kind": "request", "id": rq}),
        "{body}"
    );
    rq
}

#[test]
fn an_unknown_store_outcome_answers_a_problem_with_the_recorded_request_id() {
    for route in ["group", "password", "logout"] {
        let d = scratch("outcome");
        set_boot_id_for_test(&d, BOOT_A);
        init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let rq = rt.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (console, cfg) = prepare(&d, addr, None, PasswordPolicy::FLOOR).unwrap();
            let held = std::sync::Arc::clone(&console);
            let server = tokio::spawn(crate::api::serve(
                listener,
                tokio_rustls::TlsAcceptor::from(cfg),
                console,
            ));
            let cert = std::fs::read(d.join(TLS_CERT_FILE)).unwrap();
            let c = client(&cert, &[&rustls::version::TLS13]);
            let (st, body) = ask(&c, addr, login("root-admin", PASSWORD)).await.unwrap();
            assert_eq!(st, 201, "{body}");
            let token = val(&body)["access_token"].as_str().unwrap().to_owned();
            held.store().fail_syncs();
            let req = if route == "group" {
                post(
                    DEVICE_GROUPS_PATH,
                    Some(&token),
                    &serde_json::json!({"name": "lab"}),
                )
            } else if route == "logout" {
                format!(
                    "DELETE /v1/auth/sessions/current HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\ncontent-length: 0\r\n\r\n"
                )
            } else {
                post(
                    "/v1/me/login-credentials",
                    Some(&token),
                    &serde_json::json!({
                        "current_password": PASSWORD,
                        "new_password": "a brand new passphrase, long enough",
                    }),
                )
            };
            // never a dropped connection
            let (st, body) = ask(&c, addr, req)
                .await
                .unwrap_or_else(|| panic!("{route}: the connection closed without an answer"));
            let rq = check(st, &body);
            server.abort();
            rq
        });
        let kind = match route {
            "group" => "con.device_group.changed",
            "logout" => "mgt.session.revoked",
            _ => "mgt.credential.rotated",
        };
        // the reconcile id is the one the batch recorded: its C1 record, durable after all, holds it (read after a
        // reboot: a same-boot reopen is refused by the poison marker)
        set_boot_id_for_test(&d, BOOT_B);
        assert_eq!(recorded(&d, kind), rq, "{route}");
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// The request IDs (text) of `s`'s C1 `con.admin.role_changed` records, in order.
fn role_changes(s: &ConsoleStore) -> Vec<String> {
    s.read(c1_view)
        .unwrap()
        .into_iter()
        .filter(|a| a.kind == "con.admin.role_changed")
        .map(|a| {
            let rq = <[u8; 16]>::try_from(&a.event.request_id[..])
                .expect("the record holds a request ID");
            RequestId::from_bytes(rq).unwrap().to_text()
        })
        .collect()
}

/// The last C1 record of `s` (before `after` more records) is a `con.admin.role_changed` record chained onto the one
/// before it: its index is the previous index + 1 and its `prev` the SHA-256 of the previous record's payload
/// (computed here, not taken from the store's own link). Returns it.
fn chained_role_change(s: &ConsoleStore, after: usize) -> C1Record {
    let (chain, view) = s.read(|e| (e.c1.clone(), c1_view(e))).unwrap();
    let n = chain.len() - after;
    assert!(n >= 2, "a role change follows an earlier C1 record");
    assert_eq!(view[n - 1].kind, "con.admin.role_changed");
    let (prev, last) = (&chain[n - 2], &chain[n - 1]);
    assert_eq!(last.index, prev.index + 1, "the next index");
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &prev.payload());
    assert_eq!(
        &last.prev[..],
        digest.as_ref(),
        "the link to the previous record"
    );
    last.clone()
}

fn patch(path: &str, auth: &str, body: &serde_json::Value) -> String {
    let body = body.to_string();
    format!(
        "PATCH {path} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {auth}\r\ncontent-type: application/json\r\n\
         content-length: {}\r\n\r\n{body}",
        body.len()
    )
}

#[test]
#[allow(clippy::too_many_lines)]
fn an_unknown_role_change_outcome_reconciles_by_the_recorded_request_id() {
    const B_PASSWORD: &str = "a different long passphrase";
    let d = scratch("outcome-role");
    set_boot_id_for_test(&d, BOOT_A);
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let (b_id, rq, first) = rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (console, cfg) = prepare(&d, addr, None, PasswordPolicy::FLOOR).unwrap();
        let held = std::sync::Arc::clone(&console);
        let server = tokio::spawn(crate::api::serve(
            listener,
            tokio_rustls::TlsAcceptor::from(cfg),
            console,
        ));
        let cert = std::fs::read(d.join(TLS_CERT_FILE)).unwrap();
        let c = client(&cert, &[&rustls::version::TLS13]);
        let ask = |req: String| ask(&c, addr, req);
        let journal = || std::fs::read(d.join(JOURNAL_FILE)).unwrap().len();
        let (st, body) = ask(login("root-admin", PASSWORD)).await.unwrap();
        assert_eq!(st, 201, "{body}");
        let a_token = val(&body)["access_token"].as_str().unwrap().to_owned();
        let a_id = val(&body)["session"]["principal"]["principal_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let item = |id: &str| format!("{ADMINISTRATORS_PATH}/{id}");
        let role = |r: &str| serde_json::json!({ "role": r });

        // a read-only administrator B with a full session
        let (st, body) = ask(post(
            ADMINISTRATORS_PATH,
            Some(&a_token),
            &serde_json::json!({"login": "b-reader", "password": B_PASSWORD, "role": "console.read-only"}),
        ))
        .await
        .unwrap();
        assert_eq!(st, 201, "{body}");
        let b_id = val(&body)["principal_id"].as_str().unwrap().to_owned();
        held.store()
            .set_must_change(PrincipalId::parse_text(&b_id).unwrap(), false)
            .unwrap();
        let (st, body) = ask(login("b-reader", B_PASSWORD)).await.unwrap();
        assert_eq!(st, 201, "{body}");
        let b_token = val(&body)["access_token"].as_str().unwrap().to_owned();
        let created = role_changes(held.store());
        assert_eq!(created.len(), 1, "the create's record");

        // DENY: the read-only administrator's role change is refused, and nothing is written
        let before = journal();
        let (st, body) = ask(patch(&item(&a_id), &b_token, &role("console.read-only")))
            .await
            .unwrap();
        assert_eq!((st, code(&body).as_str()), (403, "AUZ_DENIED"), "{body}");
        assert_eq!(journal(), before, "a refused change writes nothing");
        assert_eq!(role_changes(held.store()), created);

        // ALLOW: without the fault the change is 200 and its own record holds a request ID of its own
        let (st, body) = ask(patch(&item(&b_id), &a_token, &role("console.admin")))
            .await
            .unwrap();
        assert_eq!(st, 200, "{body}");
        assert_eq!(val(&body)["role"], "console.admin");
        let allowed = role_changes(held.store());
        assert_eq!(allowed.len(), 2, "{allowed:?}");
        assert!(RequestId::parse_text(&allowed[1]).is_ok());
        assert_ne!(allowed[1], allowed[0], "one request ID per request");
        // CHAIN: the change's record is the next C1 record, linked to the one before it
        let first = chained_role_change(held.store(), 0);

        // the change whose fdatasync fails: a problem document, never a dropped connection
        held.store().fail_syncs();
        let (st, body) = ask(patch(&item(&b_id), &a_token, &role("console.read-only")))
            .await
            .unwrap_or_else(|| panic!("role change: the connection closed without an answer"));
        let rq = check(st, &body);
        assert!(!allowed.contains(&rq));
        server.abort();
        (b_id, rq, first)
    });
    // after a restart the batch's record, durable after all, holds the reconcile id, beside the role it set (a restart
    // in the next boot: a same-boot reopen is refused by the poison marker)
    set_boot_id_for_test(&d, BOOT_B);
    let s = ConsoleStore::open(&d).unwrap();
    let after = role_changes(&s);
    assert_eq!(after.len(), 3, "{after:?}");
    assert_eq!(after[2], rq);
    assert_eq!(
        s.admin_role(PrincipalId::parse_text(&b_id).unwrap())
            .unwrap(),
        Some(ConsoleRole::ReadOnly)
    );
    // CHAIN after the reopen: the faulted change's record follows the allowed one's, linked to it, and the reopened
    // chain still holds the allowed one unchanged
    let changed = chained_role_change(&s, 1);
    assert_eq!(changed.index, first.index + 1);
    assert!(s.read(|e| e.c1.contains(&first)).unwrap());
    // ... the reboot's recovery (the poison marker of the faulted batch) is the next C1 record, chained onto it
    let (last, kind) = s
        .read(|e| {
            (
                e.c1.last().cloned().unwrap(),
                c1_view(e).pop().unwrap().kind,
            )
        })
        .unwrap();
    assert_eq!(kind, "con.store.recovered");
    assert_eq!(last.index, changed.index + 1);
    assert_eq!(last.prev, changed.digest());
    // ... and the next C1 record (a sign-in's) chains onto that
    let draft = audit::session_created(
        *PrincipalId::from_bytes([3; 16]).unwrap().as_bytes(),
        [4; 16],
    );
    s.transact(|e| {
        audit::record(e, s.console_id_bytes(), 1_700_000_000_000, &draft).map(|r| (vec![r], ()))
    })
    .unwrap();
    let next = s.read(|e| e.c1.last().cloned()).unwrap().unwrap();
    assert_eq!(next.index, last.index + 1);
    assert_eq!(next.prev, last.digest());
    drop(s);
    let s = ConsoleStore::open(&d).unwrap();
    assert_eq!(s.read(|e| e.c1.last().cloned()).unwrap(), Some(next));
    drop(s);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_batch_without_a_c1_record_of_the_request_never_marks_it() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    rt.block_on(async {
        let mint = || RequestId::generate(&mut crate::api::entropy()).unwrap();
        let draft = audit::session_created(
            *PrincipalId::from_bytes([3; 16]).unwrap().as_bytes(),
            [4; 16],
        );
        let e = Enrollment::default();
        let (this, other) = (
            audit::RequestScope::new(mint()),
            audit::RequestScope::new(mint()),
        );
        // a C1 record built in another request's scope holds that request's ID
        let foreign = audit::scoped(std::sync::Arc::clone(&other), async {
            audit::record(&e, [1; 16], 1_700_000_000_000, &draft).unwrap()
        })
        .await;
        // DENY: no C1 record at all, or another request's: not marked
        audit::scoped(std::sync::Arc::clone(&this), async {
            audit::note_unknown(&[]);
            audit::note_unknown(std::slice::from_ref(&foreign));
        })
        .await;
        assert!(!this.audited_unknown());
        // DENY: outside any request nothing is stamped or marked
        let bare = audit::record(&e, [1; 16], 1_700_000_000_000, &draft).unwrap();
        let Rec::C1(c) = &bare else {
            panic!("a C1 record")
        };
        let ev = nv_stx_telemetry::audit::decode(&c.event).unwrap();
        assert!(ev.event().request_id.is_empty());
        // ALLOW: a record built in this request's scope (also on a blocking thread) marks it
        let own = audit::scoped(std::sync::Arc::clone(&this), async {
            audit::blocking(move || {
                audit::record(&Enrollment::default(), [1; 16], 1_700_000_000_000, &draft)
            })
            .await
            .unwrap()
            .unwrap()
        })
        .await;
        audit::scoped(std::sync::Arc::clone(&this), async {
            audit::note_unknown(std::slice::from_ref(&own));
        })
        .await;
        assert!(this.audited_unknown());
        assert!(!other.audited_unknown());
    });
}
