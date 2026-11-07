//! WP-D1-01 C1b, end to end over loopback TLS: the console's sign-out and session expiry on its C1 stream (SEAM-18 path
//! C1; nv-stx3's ruling Q4 and the action-19 ruling, 8 November 2026).
//!
//! - ALLOW: `DELETE /v1/auth/sessions/current` ends the presented session (204) with one `mgt.session.revoked` record
//!   (the administrator and its session, action 9) written before the answer; another session of the same
//!   administrator still works.
//! - DENY: the ended session's token is refused; no credential or a node's token cannot sign out (401) and records
//!   nothing; a repeat sign-out is refused and records nothing.
//! - Expiry: a session past its idle deadline is refused at its first use and recorded once as `mgt.session.expired`
//!   (actor system "console", action 19); a session whose access token alone lapsed is refused but not expired; the
//!   sweep records nothing twice. A crash between the expiry's record and its mark, then a reopen and a sweep, leaves
//!   exactly one record per session.

use std::sync::atomic::Ordering;

use nv_stx_auth::local::PasswordPolicy;
use nv_stx_types::id::CredentialId;

use super::{PASSWORD, ask, client, code, login, me, node_token};
use crate::store::ConsoleStore;
use crate::store::tests::{C1View, c1_view, scratch};
use crate::{TLS_CERT_FILE, init, prepare};

const MIN: u64 = 60_000;

fn logout(authorization: Option<&str>) -> String {
    let auth = authorization.map_or_else(String::new, |a| format!("authorization: {a}\r\n"));
    format!(
        "DELETE /v1/auth/sessions/current HTTP/1.1\r\nhost: localhost\r\n{auth}content-length: 0\r\n\r\n"
    )
}

fn of(all: &[C1View], kind: &str) -> Vec<C1View> {
    all.iter().filter(|x| x.kind == kind).cloned().collect()
}

#[test]
fn sign_out_and_expiry_are_recorded_once_on_c1() {
    let d = scratch("signout");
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
        let sign_in = || async {
            let (st, body) = ask(&c, addr, login("root-admin", PASSWORD)).await.unwrap();
            assert_eq!(st, 201, "{body}");
            let v: serde_json::Value = serde_json::from_str(&body).unwrap();
            (
                format!("Bearer {}", v["access_token"].as_str().unwrap()),
                v["session"]["session_id"].as_str().unwrap().to_owned(),
            )
        };
        let c1 = || held.store().read(c1_view).unwrap();

        // ALLOW: sign out of A; B still works
        let (a, a_sid) = sign_in().await;
        let (b, _) = sign_in().await;
        let (st, body) = ask(&c, addr, logout(Some(&a))).await.unwrap();
        assert_eq!((st, body.as_str()), (204, ""));
        let revoked = of(&c1(), "mgt.session.revoked");
        assert_eq!(revoked.len(), 1, "{revoked:?}");
        let r = &revoked[0];
        assert_eq!(
            (r.action, r.principal.as_deref()),
            (9, Some(principal.to_text().as_str()))
        );
        assert_eq!(
            (r.session.as_deref(), r.resource_kind.as_str()),
            (Some(a_sid.as_str()), "console_session")
        );
        assert_eq!(
            r.resource_id,
            CredentialId::parse_text(&a_sid)
                .unwrap()
                .as_bytes()
                .to_vec()
        );
        let (st, _) = ask(&c, addr, me(Some(&b))).await.unwrap();
        assert_eq!(st, 200);
        // DENY: A's token is ended; a repeat sign-out, no credential and a node's token record nothing
        let (st, body) = ask(&c, addr, me(Some(&a))).await.unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (401, "AUZ_SESSION_REVOKED"),
            "{body}"
        );
        for auth in [
            Some(a.clone()),
            None,
            Some(format!("Bearer {}", node_token())),
        ] {
            let (st, body) = ask(&c, addr, logout(auth.as_deref())).await.unwrap();
            assert_eq!(st, 401, "{auth:?}: {body}");
        }
        assert_eq!(of(&c1(), "mgt.session.revoked").len(), 1);

        // at +20 min B's access token alone has lapsed: refused, still live, nothing expired
        held.skew_ms.store(20 * MIN, Ordering::SeqCst);
        let (st, body) = ask(&c, addr, me(Some(&b))).await.unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (401, "AUZ_TOKEN_EXPIRED"),
            "{body}"
        );
        assert!(of(&c1(), "mgt.session.expired").is_empty());
        // at +31 min B's idle deadline has passed: its first use records the expiry, once
        held.skew_ms.store(31 * MIN, Ordering::SeqCst);
        let (st, body) = ask(&c, addr, me(Some(&b))).await.unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (401, "AUZ_TOKEN_EXPIRED"),
            "{body}"
        );
        let (st, _) = ask(&c, addr, me(Some(&b))).await.unwrap();
        assert_eq!(st, 401);
        assert_eq!(held.expire_due(), 0, "the sweep finds nothing left");
        let expired = of(&c1(), "mgt.session.expired");
        assert_eq!(expired.len(), 1, "{expired:?}");
        let x = &expired[0];
        assert_eq!(
            (x.action, x.principal.as_deref(), x.resource_kind.as_str()),
            (19, None, "console_session")
        );
        assert!(matches!(
            x.event.actor.as_ref().and_then(|a| a.actor.as_ref()),
            Some(nv_stx_telemetry::audit::proto::actor::Actor::System(s)) if s.service == "console"
        ));
        // A, ended by its sign-out, is never expired
        assert!(
            expired
                .iter()
                .all(|x| x.resource_id != CredentialId::parse_text(&a_sid).unwrap().as_bytes())
        );

        // a crash between the expiry's record and its mark: the record is durable, the session still due
        let (c_tok, c_sid) = sign_in().await;
        held.skew_ms.store(62 * MIN + 1, Ordering::SeqCst);
        held.crash_after_expiry_record.store(true, Ordering::SeqCst);
        assert_eq!(held.expire_due(), 0, "the crash marked nothing");
        let c_bytes = CredentialId::parse_text(&c_sid)
            .unwrap()
            .as_bytes()
            .to_vec();
        let named = |all: Vec<C1View>| {
            of(&all, "mgt.session.expired")
                .iter()
                .filter(|x| x.resource_id == c_bytes)
                .count()
        };
        assert_eq!(named(c1()), 1);
        // a reopen rebuilds the set from C1 ...
        let reopened = ConsoleStore::open(&d).unwrap();
        assert!(
            reopened
                .read(|e| e
                    .expired_sessions
                    .contains(&<[u8; 16]>::try_from(&c_bytes[..]).unwrap()))
                .unwrap()
        );
        assert_eq!(named(reopened.read(c1_view).unwrap()), 1);
        drop(reopened);
        // ... and the next sweep marks the session without a second record
        assert_eq!(held.expire_due(), 1);
        assert_eq!(named(c1()), 1);
        let (st, _) = ask(&c, addr, me(Some(&c_tok))).await.unwrap();
        assert_eq!(st, 401);
        assert_eq!(named(c1()), 1);

        // every record once, chained from 1
        let all = c1();
        assert!(
            all.iter().enumerate().all(|(i, x)| x.index == i as u64 + 1),
            "{all:?}"
        );
        server.abort();
    });
    let _ = std::fs::remove_dir_all(&d);
}
