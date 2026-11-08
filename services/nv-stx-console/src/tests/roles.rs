//! WP-D1-01 T3 end to end over loopback TLS: the console's action gate (SEAM-23 §11 presets; nv-stx7's SEAM-14 and
//! nv-stx3's SEAM-23 conditions, 8 November 2026). One administrator's session throughout; its role is changed in the
//! store between requests (no role-change route exists yet), and the gate reads it at each request.
//!
//! - ALLOW: as `console.admin` it writes (mints an enrollment grant, 201). As `console.read-only` the same session
//!   reads the registered devices and the pending authorizations (200) and `GET /v1/me` names its role.
//! - DENY: as `console.read-only` a write (a grant mint), an approve-level `GET` (the grant list) and a `user_code`
//!   lookup are 403 `AUZ_DENIED`; with an unknown role code even the reads are, while `/v1/me` still answers.
//! - Promoted back to `console.admin`, the next request writes again.

use std::net::SocketAddr;

use nv_stx_auth::local::PasswordPolicy;
use nv_stx_types::id::PrincipalId;

use super::enroll::{Card, get, post, val};
use super::{PASSWORD, ask, client, code, login, me};
use crate::store::ConsoleRole;
use crate::store::tests::scratch;
use crate::{TLS_CERT_FILE, init, prepare};

const GRANTS: &str = "/v1/system/enrollment-grants";
const DEVICES: &str = "/v1/system/registered-devices";
const PENDING: &str = "/v1/system/device-authorizations?state=pending";
const BY_CODE: &str = "/v1/system/device-authorizations?user_code=ABCD-EFGH";

#[test]
fn a_read_only_administrator_reads_and_is_refused_every_write_and_console_admin_writes() {
    let d = scratch("roles");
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
        let (_, body) = ask(login("root-admin", PASSWORD)).await.unwrap();
        let token = val(&body)["access_token"].as_str().unwrap().to_owned();
        let principal = PrincipalId::parse_text(
            val(&body)["session"]["principal"]["principal_id"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let bearer = format!("Bearer {token}");
        let grant = serde_json::json!({
            "allowed_fingerprints": [Card::new().fingerprint()],
            "delegated_actions": ["dev"],
            "ttl_s": 600
        });
        let roles = |body: &str| val(body)["roles"].clone();

        // ALLOW: console.admin (init's administrator) writes and reads
        let (st, body) = ask(me(Some(&bearer))).await.unwrap();
        assert_eq!(
            (st, roles(&body)),
            (200, serde_json::json!(["console.admin"]))
        );
        let (st, body) = ask(post(GRANTS, Some(&token), &grant)).await.unwrap();
        assert_eq!(st, 201, "{body}");

        // the same session, demoted to console.read-only: applies to the next request
        held.store()
            .set_role(principal, ConsoleRole::ReadOnly)
            .unwrap();
        // ALLOW: the §11 read rows, and its own account
        for target in [DEVICES, PENDING] {
            let (st, body) = ask(get(target, Some(&token))).await.unwrap();
            assert_eq!(st, 200, "{target}: {body}");
        }
        let (st, body) = ask(me(Some(&bearer))).await.unwrap();
        assert_eq!(
            (st, roles(&body)),
            (200, serde_json::json!(["console.read-only"]))
        );
        // DENY: a write, an approve-level GET and a user_code lookup, each AUZ_DENIED before any handler
        let (st, body) = ask(post(GRANTS, Some(&token), &grant)).await.unwrap();
        assert_eq!((st, code(&body).as_str()), (403, "AUZ_DENIED"), "{body}");
        for target in [GRANTS, BY_CODE, "/dev/v1/sessions/ds_x/bundles"] {
            let (st, body) = ask(get(target, Some(&token))).await.unwrap();
            assert_eq!(
                (st, code(&body).as_str()),
                (403, "AUZ_DENIED"),
                "{target}: {body}"
            );
        }

        // DENY: an unknown role code holds nothing, not even the reads; its own account still answers
        held.store()
            .set_role(principal, ConsoleRole::Unknown(9))
            .unwrap();
        let (st, body) = ask(get(DEVICES, Some(&token))).await.unwrap();
        assert_eq!((st, code(&body).as_str()), (403, "AUZ_DENIED"), "{body}");
        let (st, body) = ask(me(Some(&bearer))).await.unwrap();
        assert_eq!((st, roles(&body)), (200, serde_json::json!(["unknown"])));

        // ALLOW: promoted back, the next request writes
        held.store()
            .set_role(principal, ConsoleRole::Admin)
            .unwrap();
        let (st, body) = ask(post(GRANTS, Some(&token), &grant)).await.unwrap();
        assert_eq!(st, 201, "{body}");
        server.abort();
    });
    let _ = std::fs::remove_dir_all(&d);
}
