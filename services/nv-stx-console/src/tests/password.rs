//! WP-D1-01 C1c, end to end over loopback TLS: the console administrator's own password change
//! (`POST /v1/me/login-credentials`, SEAM-14 §3.4 "Own change") and `must_change` enforcement, audited on C1 as
//! `mgt.credential.rotated` (nv-stx7's ruling as SEAM-14 owner, the code and action nv-stx3's, 8 November 2026).
//!
//! - DENY: a session under `must_change` is refused (403 `AUZ_DENIED`) on every route but the change and its sign-out;
//!   a wrong current password (`AUZ_LOGIN_FAILED`, as a sign-in), the same password again or a too-short one (422
//!   `MGT_FIELD_INVALID`) change nothing and write no record; after the change the old password and every session of
//!   the principal (the changing one included) are refused.
//! - ALLOW: under `must_change` the sign-out still works; the change answers 204 with one `mgt.credential.rotated`
//!   record (the administrator and its session, the credential, action 20) in the same batch; a sign-in with the new
//!   password has full access (`must_change` cleared, the generation advanced, both durable).
//! - Never a password in a C1 event or the journal (read as bytes after the server stops).

use nv_stx_auth::local::PasswordPolicy;

use super::enroll::{contains, get, post};
use super::{PASSWORD, ask, client, code, login};
use crate::api::grants::ENROLLMENT_GRANTS_PATH;
use crate::store::tests::{C1View, c1_view, scratch};
use crate::store::{ConsoleStore, JOURNAL_FILE};
use crate::{TLS_CERT_FILE, init, prepare};

const CHANGE: &str = "/v1/me/login-credentials";
const NEW: &str = "a brand new passphrase, long enough";
const WRONG: &str = "not the current password at all";

fn change(token: &str, current: &str, new: &str) -> String {
    post(
        CHANGE,
        Some(token),
        &serde_json::json!({"current_password": current, "new_password": new}),
    )
}

fn logout(token: &str) -> String {
    format!(
        "DELETE /v1/auth/sessions/current HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\ncontent-length: 0\r\n\r\n"
    )
}

#[test]
fn own_password_change_clears_must_change_and_is_recorded_once() {
    let d = scratch("password");
    let (_, principal) =
        init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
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
        let sign_in = |pw: &'static str| {
            let c = c.clone();
            async move {
                let (st, body) = ask(&c, addr, login("root-admin", pw)).await.unwrap();
                (st, body)
            }
        };
        let token = |body: &str| {
            let v: serde_json::Value = serde_json::from_str(body).unwrap();
            (
                v["access_token"].as_str().unwrap().to_owned(),
                v["session"]["session_id"].as_str().unwrap().to_owned(),
            )
        };
        let rotated = || -> Vec<C1View> {
            held.store()
                .read(c1_view)
                .unwrap()
                .into_iter()
                .filter(|x| x.kind == "mgt.credential.rotated")
                .collect()
        };

        let (st, body) = sign_in(PASSWORD).await;
        assert_eq!(st, 201, "{body}");
        let (a, a_sid) = token(&body);
        let (_, body) = sign_in(PASSWORD).await;
        let (b, _) = token(&body);
        held.store().set_must_change(principal, true).unwrap();

        // DENY: under must_change every other route is refused
        for req in [
            get("/v1/me", Some(&a)),
            get(ENROLLMENT_GRANTS_PATH, Some(&a)),
            get("/v1/system/registered-devices?state=pending", Some(&a)),
        ] {
            let (st, body) = ask(&c, addr, req.clone()).await.unwrap();
            assert_eq!(
                (st, code(&body).as_str()),
                (403, "AUZ_DENIED"),
                "{req}: {body}"
            );
        }
        // ALLOW: ... but its sign-out is not
        let (st, _) = ask(&c, addr, logout(&b)).await.unwrap();
        assert_eq!(st, 204);

        // DENY: a wrong current password, the same password again, a too-short new one: nothing changes
        let (st, body) = ask(&c, addr, change(&a, WRONG, NEW)).await.unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (401, "AUZ_LOGIN_FAILED"),
            "{body}"
        );
        let (st, body) = ask(&c, addr, change(&a, PASSWORD, PASSWORD)).await.unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (422, "MGT_FIELD_INVALID"),
            "{body}"
        );
        let (st, body) = ask(&c, addr, change(&a, PASSWORD, "too short"))
            .await
            .unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (422, "MGT_FIELD_INVALID"),
            "{body}"
        );
        assert!(rotated().is_empty());
        assert_eq!(
            held.store().admin_must_change(principal).unwrap(),
            Some(true)
        );

        // ALLOW: the change, one record in its batch
        let (st, body) = ask(&c, addr, change(&a, PASSWORD, NEW)).await.unwrap();
        assert_eq!((st, body.as_str()), (204, ""));
        let r = rotated();
        assert_eq!(r.len(), 1, "{r:?}");
        assert_eq!(
            (r[0].action, r[0].resource_kind.as_str()),
            (20, "console_credential")
        );
        assert_eq!(
            r[0].principal.as_deref(),
            Some(principal.to_text().as_str())
        );
        assert_eq!(r[0].session.as_deref(), Some(a_sid.as_str()));
        assert_eq!(
            held.store().admin_must_change(principal).unwrap(),
            Some(false)
        );

        // DENY: the changing session and the old password are refused; a repeat change writes nothing
        let (st, body) = ask(&c, addr, get("/v1/me", Some(&a))).await.unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (401, "AUZ_SESSION_REVOKED"),
            "{body}"
        );
        let (st, body) = ask(&c, addr, change(&a, PASSWORD, NEW)).await.unwrap();
        assert_eq!(st, 401, "{body}");
        let (st, body) = sign_in(PASSWORD).await;
        assert_eq!(
            (st, code(&body).as_str()),
            (401, "AUZ_LOGIN_FAILED"),
            "{body}"
        );
        assert_eq!(rotated().len(), 1);

        // ALLOW: the new password signs in with full access
        let (st, body) = sign_in(NEW).await;
        assert_eq!(st, 201, "{body}");
        let (n, _) = token(&body);
        for req in [
            get("/v1/me", Some(&n)),
            get(ENROLLMENT_GRANTS_PATH, Some(&n)),
        ] {
            let (st, body) = ask(&c, addr, req.clone()).await.unwrap();
            assert_eq!(st, 200, "{req}: {body}");
        }
        let events = held
            .store()
            .read(|e| {
                e.c1.iter()
                    .flat_map(|r| r.event.clone())
                    .collect::<Vec<u8>>()
            })
            .unwrap();
        for s in [PASSWORD, NEW, WRONG] {
            assert!(!contains(&events, s.as_bytes()), "{s} in a C1 event");
        }
        server.abort();
    });
    // durable: the reopened store has the new generation, must_change cleared; no password in the journal bytes
    let s = ConsoleStore::open(&d).unwrap();
    assert_eq!(
        s.active_admin(principal).unwrap().map(|(_, g)| g.get()),
        Some(2)
    );
    assert_eq!(s.admin_must_change(principal).unwrap(), Some(false));
    drop(s);
    let journal = std::fs::read(d.join(JOURNAL_FILE)).unwrap();
    for s in [PASSWORD, NEW, WRONG] {
        assert!(!contains(&journal, s.as_bytes()), "{s} in the journal");
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// The C1c follow-up (the XO's order on #1264 review M1): a refused password change is a credential-guessing signal
/// from a live session, recorded through the sign-in's fold and cap. DENY: wrong current passwords give one
/// `mgt.session.login_failed` record per source window naming the operation, the administrator and its session
/// (action 20), the rest folded and carried with the right count; past the throttle one `_login_throttled` record;
/// N rotating sources stay within the per-window cap. ALLOW: a correct change still answers 204 with its
/// `mgt.credential.rotated` record.
#[test]
fn refused_password_changes_are_recorded_through_the_fold_and_cap() {
    use std::sync::atomic::Ordering;

    use nv_stx_telemetry::audit::proto::audit_details::Details;

    use crate::api::audit::{FOLD_KEYS, LoginRefusal, Verifying};

    let d = scratch("password-refused");
    let (_, principal) =
        init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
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
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        let a = v["access_token"].as_str().unwrap().to_owned();
        let a_sid = v["session"]["session_id"].as_str().unwrap().to_owned();
        // the refused-change records of `kind`: (session, suppressed), operation me.login_credentials.change only
        let of = |kind: &str| -> Vec<(Option<String>, u32)> {
            held.store()
                .read(c1_view)
                .unwrap()
                .into_iter()
                .filter(|x| x.kind == kind)
                .filter_map(|x| {
                    let m = match x.event.details.clone()?.details? {
                        Details::MgtSessionLoginFailed(m)
                        | Details::MgtSessionLoginThrottled(m) => m,
                        _ => return None,
                    };
                    (m.common?.operation_name == "me.login_credentials.change").then(|| {
                        assert_eq!(
                            (x.action, x.principal.as_deref()),
                            (20, Some(principal.to_text().as_str()))
                        );
                        (x.session.clone(), m.suppressed)
                    })
                })
                .collect()
        };
        let from = [127, 0, 0, 2];

        // DENY: three wrong current passwords: three AUZ_LOGIN_FAILED answers, one record (the session's), two folded
        for _ in 0..3 {
            let (st, body) = super::signin::ask_from(&c, from, addr, change(&a, WRONG, NEW)).await;
            assert_eq!(
                (st, code(&body).as_str()),
                (401, "AUZ_LOGIN_FAILED"),
                "{body}"
            );
        }
        assert_eq!(of("mgt.session.login_failed"), [(Some(a_sid.clone()), 0)]);
        // ... past the throttle (5 failures of the pair) a refusal is throttled: one record however many
        let mut throttled = 0;
        for _ in 0..6 {
            let (st, body) = super::signin::ask_from(&c, from, addr, change(&a, WRONG, NEW)).await;
            if st == 429 {
                assert_eq!(code(&body), "AUZ_RATE_LIMITED");
                throttled += 1;
            } else {
                assert_eq!(code(&body), "AUZ_LOGIN_FAILED", "{body}");
            }
        }
        assert!(throttled >= 2, "the throttle engaged: {throttled}");
        assert_eq!(of("mgt.session.login_throttled").len(), 1);
        assert_eq!(of("mgt.session.login_failed").len(), 1);
        // the next window's record carries the 4 failures folded into the first (5 failures before the throttle)
        let change_of = Verifying::CredentialChange {
            principal: *principal.as_bytes(),
            session: crate::store::tests::credential_bytes(&a_sid),
        };
        held.skew_ms.store(61_000, Ordering::SeqCst);
        held.verification_refused(LoginRefusal::Failed, change_of, &[4, 127, 0, 0, 2]);
        assert_eq!(of("mgt.session.login_failed").last().unwrap().1, 4);
        // N rotating sources in one window: at most FOLD_KEYS + 1 more records
        held.skew_ms.store(122_000, Ordering::SeqCst);
        for i in 0..500u16 {
            let [hi, lo] = i.to_be_bytes();
            held.verification_refused(LoginRefusal::Failed, change_of, &[4, 10, 1, hi, lo]);
        }
        assert_eq!(of("mgt.session.login_failed").len(), 2 + FOLD_KEYS + 1);
        // the sign-in's folds are untouched: no refused sign-in was recorded
        let sign_ins = held
            .store()
            .read(c1_view)
            .unwrap()
            .into_iter()
            .filter(|x| x.kind == "mgt.session.login_failed" && x.action == 8)
            .count();
        assert_eq!(sign_ins, 0);

        // ALLOW: the correct change still succeeds, with its record
        let (st, body) = ask(&c, addr, change(&a, PASSWORD, NEW)).await.unwrap();
        assert_eq!((st, body.as_str()), (204, ""));
        let rotated = held
            .store()
            .read(c1_view)
            .unwrap()
            .into_iter()
            .filter(|x| x.kind == "mgt.credential.rotated")
            .count();
        assert_eq!(rotated, 1);
        server.abort();
    });
    let _ = std::fs::remove_dir_all(&d);
}
