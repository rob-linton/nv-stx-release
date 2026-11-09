//! WP-D1-01 T3, second slice, end to end over loopback TLS: `/v1/system/console-administrators` (nv-stx3's SEAM-23 and
//! nv-stx7's SEAM-14 rulings, 8 November 2026).
//!
//! - ALLOW: `console.admin` creates a read-only and an admin administrator (201, `must_change`, audited from `none`),
//!   promotes and demotes; a promotion or demotion applies to the target's next request.
//! - DENY:
//!   - the last active `console.admin` cannot be demoted (`CON_LAST_ADMIN`, 409), with nothing written; on a two-admin
//!     console the first demotion passes and the second is refused; a `console.admin` still under `must_change` does
//!     not count as another administrator;
//!   - a login already held is `CON_LOGIN_TAKEN` (409); a role outside the two presets is 400;
//!   - a read-only administrator can neither create nor change roles (`AUZ_DENIED`, 403).
//! - AUDIT: one `con.admin.role_changed` (action 25) per write, naming the actor and target only; refusals write none;
//!   the password appears in no response and no audit record.

use std::net::SocketAddr;

use nv_stx_auth::local::PasswordPolicy;
use nv_stx_types::id::PrincipalId;

use super::enroll::{get, post, val};
use super::{PASSWORD, ask, client, code, login};
use crate::api::admins::{ADMINISTRATORS_PATH, AUDIT_ROLE_CHANGED};
use crate::store::JOURNAL_FILE;
use crate::store::tests::scratch;
use crate::{TLS_CERT_FILE, init, prepare};

const DEVICES: &str = "/v1/system/registered-devices";
const B_PASSWORD: &str = "a different long passphrase";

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
fn administrators_are_created_and_changed_by_console_admin_only_and_the_last_admin_stays() {
    let d = scratch("admins");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let (console, cfg) = prepare(&d, addr, None, PasswordPolicy::FLOOR).unwrap();
        let held = std::sync::Arc::clone(&console);
        let server = tokio::spawn(crate::api::serve(
            listener,
            tokio_rustls::TlsAcceptor::from(cfg),
            console,
        ));
        let c = client(
            &std::fs::read(d.join(TLS_CERT_FILE)).unwrap(),
            &[&rustls::version::TLS13],
        );
        let ask = |req: String| ask(&c, addr, req);
        let mut bodies = Vec::new();
        let (_, body) = ask(login("root-admin", PASSWORD)).await.unwrap();
        let a_token = val(&body)["access_token"].as_str().unwrap().to_owned();
        let a_id = val(&body)["session"]["principal"]["principal_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let item = |id: &str| format!("{ADMINISTRATORS_PATH}/{id}");
        let role = |r: &str| serde_json::json!({ "role": r });
        let journal = || std::fs::read(d.join(JOURNAL_FILE)).unwrap().len();

        // DENY: the only console.admin cannot demote itself; nothing is written
        let before = journal();
        let (st, body) = ask(patch(&item(&a_id), &a_token, &role("console.read-only")))
            .await
            .unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (409, "CON_LAST_ADMIN"),
            "{body}"
        );
        assert_eq!(journal(), before, "a refused change writes nothing");

        // ALLOW: create B read-only and C admin; each must change the password it was given
        let create =
            |l: &str, r: &str| serde_json::json!({"login": l, "password": B_PASSWORD, "role": r});
        let (st, body) = ask(post(
            ADMINISTRATORS_PATH,
            Some(&a_token),
            &create("b-reader", "console.read-only"),
        ))
        .await
        .unwrap();
        assert_eq!(st, 201, "{body}");
        let b = val(&body);
        assert_eq!(b["role"], "console.read-only");
        assert_eq!(b["must_change"], true);
        let b_id = b["principal_id"].as_str().unwrap().to_owned();
        bodies.push(body);
        let (st, body) = ask(post(
            ADMINISTRATORS_PATH,
            Some(&a_token),
            &create("c-admin", "console.admin"),
        ))
        .await
        .unwrap();
        assert_eq!(st, 201, "{body}");
        let c_id = val(&body)["principal_id"].as_str().unwrap().to_owned();
        bodies.push(body);
        // DENY: a taken login, and a role outside the two presets
        let before = journal();
        let (st, body) = ask(post(
            ADMINISTRATORS_PATH,
            Some(&a_token),
            &create("b-reader", "console.admin"),
        ))
        .await
        .unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (409, "CON_LOGIN_TAKEN"),
            "{body}"
        );
        for bad in ["console.operator", "unknown", ""] {
            let (st, _) = ask(post(
                ADMINISTRATORS_PATH,
                Some(&a_token),
                &create("d-other", bad),
            ))
            .await
            .unwrap();
            assert_eq!(st, 400, "{bad}");
        }
        assert_eq!(journal(), before);

        // DENY: the read-only B, signed in, can neither change a role nor create an administrator
        let (st, body) = ask(login("b-reader", B_PASSWORD)).await.unwrap();
        assert_eq!(st, 201, "{body}");
        let b_token = val(&body)["access_token"].as_str().unwrap().to_owned();
        let (st, body) = ask(patch(&item(&a_id), &b_token, &role("console.read-only")))
            .await
            .unwrap();
        assert_eq!((st, code(&body).as_str()), (403, "AUZ_DENIED"), "{body}");
        let (st, body) = ask(post(
            ADMINISTRATORS_PATH,
            Some(&b_token),
            &create("e-other", "console.admin"),
        ))
        .await
        .unwrap();
        assert_eq!((st, code(&body).as_str()), (403, "AUZ_DENIED"), "{body}");

        // two admins (A, C): the first demotion passes, the second would leave none and is refused
        let (st, body) = ask(patch(&item(&c_id), &a_token, &role("console.read-only")))
            .await
            .unwrap();
        assert_eq!(st, 200, "{body}");
        bodies.push(body);
        let (st, body) = ask(patch(&item(&a_id), &a_token, &role("console.read-only")))
            .await
            .unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (409, "CON_LAST_ADMIN"),
            "{body}"
        );

        // ALLOW: promote B; B's next request sees it, and the same role again writes nothing
        let (st, body) = ask(patch(&item(&b_id), &a_token, &role("console.admin")))
            .await
            .unwrap();
        assert_eq!(
            (st, val(&body)["role"].clone()),
            (200, serde_json::json!("console.admin")),
            "{body}"
        );
        bodies.push(body);
        let before = journal();
        let (st, _) = ask(patch(&item(&b_id), &a_token, &role("console.admin")))
            .await
            .unwrap();
        assert_eq!((st, journal()), (200, before));

        // DENY (review HIGH): B is console.admin but still under must_change, so it cannot administer and A stays the
        // last one who can; nothing is written
        let before = journal();
        let (st, body) = ask(patch(&item(&a_id), &a_token, &role("console.read-only")))
            .await
            .unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (409, "CON_LAST_ADMIN"),
            "{body}"
        );
        assert_eq!(journal(), before);
        // B changes its password (no route on this branch; the store flag as that change would leave it)
        held.store()
            .set_must_change(PrincipalId::parse_text(&b_id).unwrap(), false)
            .unwrap();
        // B's first request it may make (C1c: a must_change session reaches only the password change and its sign-out)
        // sees the promotion: the role applies to the next request
        let (st, body) = ask(get("/v1/me", Some(&b_token))).await.unwrap();
        assert_eq!(st, 200, "{body}");
        assert_eq!(val(&body)["roles"], serde_json::json!(["console.admin"]));

        // ALLOW: with B an admin who can administer, A may demote itself; its next write is refused, its reads pass
        let (st, body) = ask(patch(&item(&a_id), &a_token, &role("console.read-only")))
            .await
            .unwrap();
        assert_eq!(st, 200, "{body}");
        bodies.push(body);
        let (st, body) = ask(post(
            ADMINISTRATORS_PATH,
            Some(&a_token),
            &create("f-other", "console.admin"),
        ))
        .await
        .unwrap();
        assert_eq!((st, code(&body).as_str()), (403, "AUZ_DENIED"), "{body}");
        let (st, _) = ask(get(DEVICES, Some(&a_token))).await.unwrap();
        assert_eq!(st, 200);

        // AUDIT: two creates and three changes, actor and target only; never the password or a login
        let audit: Vec<_> = held
            .store()
            .read(|e| e.audit.clone())
            .unwrap()
            .into_iter()
            .filter(|r| r.kind == AUDIT_ROLE_CHANGED)
            .collect();
        let rows: Vec<_> = audit
            .iter()
            .map(|r| {
                (
                    r.principal.clone().unwrap(),
                    r.target_principal.clone().unwrap(),
                    r.outcome.clone(),
                    r.action,
                )
            })
            .collect();
        let row = |t: &str, o: &str| (a_id.clone(), t.to_owned(), o.to_owned(), Some(25));
        assert_eq!(
            rows,
            vec![
                row(&b_id, "none->console.read-only"),
                row(&c_id, "none->console.admin"),
                row(&c_id, "console.admin->console.read-only"),
                row(&b_id, "console.read-only->console.admin"),
                row(&a_id, "console.admin->console.read-only"),
            ]
        );
        let text = format!("{audit:?}{}", bodies.concat());
        assert!(!text.contains(B_PASSWORD), "the password leaked");
        assert!(
            !format!("{audit:?}").contains("b-reader"),
            "a login in the audit"
        );
        server.abort();
    });
    let _ = std::fs::remove_dir_all(&d);
}
