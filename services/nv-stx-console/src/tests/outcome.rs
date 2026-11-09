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

use nv_stx_auth::local::PasswordPolicy;
use nv_stx_types::id::{PrincipalId, RequestId};

use super::enroll::{post, val};
use super::{PASSWORD, ask, client, login};
use crate::api::audit;
use crate::api::groups::DEVICE_GROUPS_PATH;
use crate::store::tests::{c1_view, scratch};
use crate::store::{ConsoleStore, Enrollment, Rec};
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
        // the reconcile id is the one the batch recorded: its C1 record, durable after all, holds it
        assert_eq!(recorded(&d, kind), rq, "{route}");
        let _ = std::fs::remove_dir_all(&d);
    }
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
