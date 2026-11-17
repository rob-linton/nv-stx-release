//! The node realm's session routes (SEAM-17 §3.10.1; SEAM-14 §3.4, §3.7): login, `GET /v1/me`, logout, and the
//! listener-authority hook. Every DENY is paired with an ALLOW on the same fixture.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test module; SEAM-01 §3.11

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};

use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{CredentialId, NodeId, PrincipalId};

use nv_stx_mgmt_api::auth::{CURRENT_SESSION_PATH, ME_PATH};
use nv_stx_mgmt_api::discovery::{
    CAPABILITIES_PATH, Capabilities, FeatureState, OPENAPI_PATH, READINESS_PATH, Readiness,
};
use nv_stx_mgmt_api::health::HEALTH_PATH;

use super::*;
use crate::bootstrap_store::Journal;
use crate::journal::store::Store;
use crate::mgmt::local;

// S1.6 part 3: POST /v1/system/config/apply and what GET /v1/system/config and its export show after it
mod config_apply;

/// S1.18 step 6: the cluster session check of `agent.mgmt.cluster` against a stand-in storage SCC role.
mod cluster;
/// S1.6 task 5: the node diagnostics, the facts the other routes report in one bounded list (SEAM-17 §3.12).
mod diagnostics;
/// S1.6 task 5: the node storage discoveries over the storage SCC.
mod discoveries;
/// S1.6 task 5 group 1: node reservations, the agent's log and the event stream (SEAM-17 owner rulings G1-R1..R9).
mod g1;
/// S1.6 task 5 group 2: the node inventory and the support bundle (SEAM-17 owner rulings G2-R1..R5).
mod g2;
/// S1.6 task 5: the node platform baseline from the admitted preset (SEAM-26 §3.10).
mod platform_baseline;

const PW: &str = "correct horse battery staple";
const SOURCE: [u8; 5] = [4, 192, 0, 2, 7];

struct TmpDir(PathBuf);
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn tmp(tag: &str) -> TmpDir {
    static N: AtomicU32 = AtomicU32::new(0);
    let p = std::env::temp_dir().join(format!(
        "nvstx-node-session-{}-{}-{tag}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&p);
    TmpDir(p)
}

fn node(last: u8) -> NodeId {
    let mut b = [0u8; 16];
    b[0] = 0x40;
    b[15] = last;
    NodeId::from_bytes(b).unwrap()
}

/// A host for node `last` over a fresh journal under `d`.
fn host(d: &Path, last: u8) -> Arc<ClaimHost> {
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(d, *node(last).as_bytes()).unwrap(),
    ));
    Arc::new(ClaimHost::open(j, node(last), 1_762_400_000_000).unwrap().0)
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// The status, the head and the body of one answer from `serve` on a duplex.
async fn exchange<F, Fut>(request: &[u8], serve: F) -> (u16, String, String)
where
    F: FnOnce(tokio::io::DuplexStream) -> Fut,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let (mut client, server) = tokio::io::duplex(256 * 1024);
    let task = tokio::spawn(serve(server));
    client.write_all(request).await.unwrap();
    let mut out = Vec::new();
    client.read_to_end(&mut out).await.unwrap();
    task.await.unwrap();
    let text = String::from_utf8(out).unwrap();
    if text.is_empty() {
        return (0, String::new(), String::new());
    }
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    (
        text[9..12].parse().unwrap(),
        head.to_owned(),
        body.to_owned(),
    )
}

/// One `agent.mgmt` request.
fn ask(h: &Arc<ClaimHost>, request: &[u8]) -> (u16, String, String) {
    ask_on(h, Authority::Node, request)
}

/// One request on a listener of `authority`.
fn ask_on(h: &Arc<ClaimHost>, authority: Authority, request: &[u8]) -> (u16, String, String) {
    let h = Arc::clone(h);
    rt().block_on(exchange(request, move |mut s| async move {
        respond(&mut s, SOURCE.to_vec(), &h, authority).await;
    }))
}

/// The local claim by uid 0 (PR-2's route): the restricted session's access token.
fn claim(h: &Arc<ClaimHost>, admin: &str) -> String {
    let body = format!(r#"{{"admin":"{admin}","password":"{PW}"}}"#);
    let req = format!(
        "POST /local/v1/node/claim HTTP/1.1\r\nidempotency-key: ik_0123456789ABCDEFGHJKMNPQRS\r\n\
         content-length: {}\r\n\r\n{body}",
        body.len()
    );
    let h = Arc::clone(h);
    let (status, _, body) = rt().block_on(exchange(req.as_bytes(), move |mut s| async move {
        local::respond(&mut s, 0, &h).await;
    }));
    assert_eq!(status, 201, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    v["session"]["access_token"].as_str().unwrap().to_owned()
}

fn login_request(mechanism: &str, user: &str, password: &str) -> Vec<u8> {
    let body =
        format!(r#"{{"mechanism":"{mechanism}","username":"{user}","password":"{password}"}}"#);
    format!(
        "POST /v1/auth/sessions HTTP/1.1\r\nhost: node\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn with_auth(method: &str, target: &str, authorization: Option<&str>) -> Vec<u8> {
    let auth = authorization.map_or_else(String::new, |a| format!("authorization: {a}\r\n"));
    format!("{method} {target} HTTP/1.1\r\nhost: node\r\n{auth}\r\n").into_bytes()
}

fn json(body: &str) -> serde_json::Value {
    serde_json::from_str(body).unwrap()
}

/// The problem's `detail_code`, or its kind for a concealed refusal (SEAM-20 INV-ERR-06).
fn detail(body: &str) -> String {
    let v = json(body);
    v["detail_code"]
        .as_str()
        .or_else(|| v["code"].as_str())
        .unwrap()
        .to_owned()
}

/// A successful login's access token.
fn login(h: &Arc<ClaimHost>, user: &str) -> String {
    let (status, _, body) = ask(h, &login_request("local", user, PW));
    assert_eq!(status, 201, "{body}");
    json(&body)["access_token"].as_str().unwrap().to_owned()
}

/// The problem body without its per-request ID.
/// Reserves (`reserve(n)`), sends and completes a one-byte upload as `bearer`: the operation ID the 202 names.
fn complete_one_byte(
    h: &Arc<ClaimHost>,
    bearer: &str,
    reserve: &dyn Fn(u32) -> Vec<u8>,
    n: u32,
) -> String {
    let (s, _, b) = ask(h, &reserve(n));
    assert_eq!(s, 201, "{b}");
    let id = json(&b)["upload_id"].as_str().unwrap().to_owned();
    let digest: String = nv_stx_package::sha256(b"x")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let put = format!(
        "PUT {UPLOADS_PATH}/{id}/chunks/0 HTTP/1.1\r\nhost: node\r\nauthorization: {bearer}\r\n\
         idempotency-key: ik_ct35pt{n:018}\r\n{}: {digest}\r\ncontent-length: 1\r\n\r\nx",
        nv_stx_mgmt_api::package::CHUNK_SHA256_HEADER
    );
    let (s, _, b) = ask(h, put.as_bytes());
    assert_eq!(s, 200, "{b}");
    let complete = format!(
        "POST {UPLOADS_PATH}/{id}/complete HTTP/1.1\r\nhost: node\r\nauthorization: {bearer}\r\n\
         idempotency-key: ik_ct35op{n:018}\r\ncontent-length: 0\r\n\r\n"
    );
    let (s, _, b) = ask(h, complete.as_bytes());
    assert_eq!(s, 202, "{b}");
    json(&b)["operation_id"].as_str().unwrap().to_owned()
}

fn without_request_id(body: &str) -> serde_json::Value {
    let mut v = json(body);
    v.as_object_mut().unwrap().remove("request_id");
    v
}

/// CT-AUZ-38 (unit half; SEAM-14 INV-AUZ-41): a wrong password for the real administrator and any password for an
/// unknown name get the same status and body (apart from the request ID) after exactly one hash computation each.
/// PRESERVE: the right password logs in with one computation and gets an unrestricted password session.
#[test]
fn ct_auz_38_unknown_user_and_wrong_password_are_one_answer_after_one_hash() {
    let d = tmp("ct38");
    let h = host(&d.0, 9);
    claim(&h, "admin");

    let before = h.node_login.computed();
    let (s_wrong, _, b_wrong) = ask(
        &h,
        &login_request("local", "admin", "not the password at all"),
    );
    let after_wrong = h.node_login.computed();
    let (s_unknown, _, b_unknown) = ask(&h, &login_request("local", "nobody", PW));
    let after_unknown = h.node_login.computed();
    assert_eq!((s_wrong, s_unknown), (401, 401), "{b_wrong} / {b_unknown}");
    assert_eq!(detail(&b_wrong), "AUZ_LOGIN_FAILED");
    assert_eq!(without_request_id(&b_wrong), without_request_id(&b_unknown));
    assert_eq!(
        after_wrong - before,
        1,
        "one computation for the known account"
    );
    assert_eq!(
        after_unknown - after_wrong,
        1,
        "one (dummy) computation for the unknown name"
    );

    // ALLOW
    let (status, _, body) = ask(&h, &login_request("local", "admin", PW));
    assert_eq!(status, 201, "{body}");
    assert_eq!(h.node_login.computed() - after_unknown, 1);
    let v = json(&body);
    assert!(v["access_token"].as_str().unwrap().starts_with("nvx1a_"));
    assert!(v["refresh_token"].as_str().unwrap().starts_with("nvx1r_"));
    assert_eq!(v["session"]["restricted_host_maintenance"], false, "S4-14");
    assert_eq!(v["session"]["assurance"], serde_json::json!(["password"]));
    assert!(!body.contains(PW), "the password is never echoed");
}

/// CT-AUZ-46 (unit half; SEAM-14 INV-AUZ-49): node A's token presented to node B is AUZ_TOKEN_INVALID. PRESERVE: the
/// same token on node A answers `GET /v1/me`, and so does the claim's restricted session (self-service, OD-AUZ-35 (a)).
#[test]
fn ct_auz_46_another_nodes_token_is_refused_by_audience() {
    let (da, db) = (tmp("ct46a"), tmp("ct46b"));
    let (a, b) = (host(&da.0, 9), host(&db.0, 10));
    let restricted = claim(&a, "admin");
    claim(&b, "admin");
    let token = login(&a, "admin");

    // DENY: A's token at B
    let (status, head, body) = ask(
        &b,
        &with_auth("GET", ME_PATH, Some(&format!("Bearer {token}"))),
    );
    assert_eq!(status, 401, "{body}");
    assert_eq!(detail(&body), "AUZ_TOKEN_INVALID");
    assert!(head.contains("www-authenticate: Bearer"));

    // ALLOW: the same token at A
    let (status, _, body) = ask(
        &a,
        &with_auth("GET", ME_PATH, Some(&format!("Bearer {token}"))),
    );
    assert_eq!(status, 200, "{body}");
    let v = json(&body);
    assert_eq!(v["login"], "admin");
    assert_eq!(v["roles"], serde_json::json!(["node.admin"]));
    assert_eq!(v["audience"], Audience::NodeMgmt(node(9)).text());
    assert_eq!(v["session"]["restricted_host_maintenance"], false);
    assert!(!body.contains("nvx1"), "no token in /v1/me");

    // ALLOW: the restricted claim session's self-service
    let (status, _, body) = ask(
        &a,
        &with_auth("GET", ME_PATH, Some(&format!("Bearer {restricted}"))),
    );
    assert_eq!(status, 200, "{body}");
    let v = json(&body);
    assert_eq!(v["session"]["restricted_host_maintenance"], true);
    assert_eq!(v["session"]["assurance"], serde_json::json!(["local_peer"]));
}

/// CT-AUZ-12 (management half; SEAM-14 INV-AUZ-14): an S3 SigV4 `Authorization`, a missing header and a malformed
/// bearer all get the §3.8 401, and a verified caller on an unknown route the concealed 404. PRESERVE: a management
/// bearer token is accepted on the same route.
#[test]
fn ct_auz_12_an_s3_signature_is_not_a_management_credential() {
    let d = tmp("ct12");
    let h = host(&d.0, 9);
    claim(&h, "admin");
    let token = login(&h, "admin");
    let sigv4 = "AWS4-HMAC-SHA256 Credential=NXAAAAAAAAAAAAAAAAAA/20261106/us-east-1/s3/aws4_request, \
                 SignedHeaders=host;x-amz-date, Signature=0123456789abcdef";
    for auth in [
        Some(sigv4),
        None,
        Some("Bearer"),
        Some("Basic YWRtaW46cHc="),
        Some("Bearer nvx1a_x"),
    ] {
        let (status, head, body) = ask(&h, &with_auth("GET", ME_PATH, auth));
        assert_eq!(status, 401, "{auth:?}: {body}");
        assert_eq!(detail(&body), "AUZ_TOKEN_INVALID", "{auth:?}");
        assert!(head.contains("www-authenticate: Bearer"), "{auth:?}");
    }
    let (status, _, body) = ask(&h, &with_auth("GET", "/v1/health", None));
    assert_eq!(
        (status, detail(&body)),
        (401, "AUZ_TOKEN_INVALID".to_owned()),
        "CT-MGT-70"
    );

    // ALLOW
    let bearer = format!("Bearer {token}");
    let (status, _, body) = ask(&h, &with_auth("GET", ME_PATH, Some(&bearer)));
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = ask(&h, &with_auth("GET", "/v1/nothing-here", Some(&bearer)));
    assert_eq!(status, 404, "{body}");
    assert!(json(&body).get("detail_code").is_none(), "concealed");
}

/// WP-D1-04 task 6 (SEAM-17 §3.1: the development enable and disable are `agent.admin.local`'s only). DENY: on
/// `agent.mgmt` an unauthenticated enable or disable (no bearer, a bad bearer) gets the 401 and writes no
/// `dev.mode.refused` record. ALLOW: a verified caller gets the concealed 404 a path no row names gets (equal but for
/// its request ID) after exactly one `dev.mode.refused` record per request: `Denied` `MGT_LOCAL_ONLY_OPERATION`,
/// action 5 or 6, actor the caller's principal and session. The mode and its `0x8050` records are unchanged.
#[test]
fn a_development_route_on_agent_mgmt_is_concealed_and_audited_for_a_verified_caller_only() {
    use nv_stx_telemetry::audit::kinds::DEV_MODE_REFUSED;
    use nv_stx_telemetry::audit::proto::{actor::Actor as ActorForm, audit_outcome::Outcome};

    let d = tmp("dev-mgmt");
    let card = crate::devmode::tests::dev_card(&d.0.join("dev"), false);
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(&d.0.join("j"), *node(21).as_bytes()).unwrap(),
    ));
    let h = Arc::new(
        ClaimHost::open(j, node(21), 1_762_400_000_000)
            .unwrap()
            .0
            .with_devmode(Some(Arc::clone(&card.dev))),
    );
    claim(&h, "admin");
    let token = login(&h, "admin");
    let before = (card.dev.state(), card.mode_frames());
    let refused = || {
        card.frames()
            .iter()
            .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
            .map(|f| {
                nv_stx_telemetry::audit::decode(&f.payload)
                    .unwrap()
                    .event()
                    .clone()
            })
            .filter(|e| e.kind_code == DEV_MODE_REFUSED)
            .collect::<Vec<_>>()
    };
    let post = |target: &str, auth: Option<&str>| {
        let auth = auth.map_or_else(String::new, |a| format!("authorization: {a}\r\n"));
        format!("POST {target} HTTP/1.1\r\nhost: node\r\n{auth}content-length: 2\r\n\r\n{{}}")
            .into_bytes()
    };
    let routes = [
        ("/local/v1/development/enable", 5u32),
        ("/local/v1/development/disable", 6u32),
    ];

    // DENY
    for (path, _) in routes {
        for auth in [None, Some("Bearer nvx1a_x")] {
            let (status, _, body) = ask(&h, &post(path, auth));
            assert_eq!(
                (status, detail(&body)),
                (401, "AUZ_TOKEN_INVALID".to_owned()),
                "{path} {auth:?}"
            );
        }
    }
    assert!(
        refused().is_empty(),
        "an unauthenticated request writes no record"
    );

    // ALLOW
    let bearer = format!("Bearer {token}");
    let (_, _, me) = ask(&h, &with_auth("GET", ME_PATH, Some(&bearer)));
    let me = json(&me);
    let principal = PrincipalId::parse_text(me["principal_id"].as_str().unwrap()).unwrap();
    let session = CredentialId::parse_text(me["session"]["session_id"].as_str().unwrap()).unwrap();
    let (s, _, unknown) = ask(&h, &post("/v1/nothing-here", Some(&bearer)));
    assert_eq!(s, 404, "{unknown}");
    for (n, (path, action)) in routes.into_iter().enumerate() {
        let (status, _, body) = ask(&h, &post(path, Some(&bearer)));
        assert_eq!(status, 404, "{path}: {body}");
        assert_eq!(
            without_request_id(&body),
            without_request_id(&unknown),
            "{path}"
        );
        let events = refused();
        assert_eq!(events.len(), n + 1, "{path}: one record per request");
        let e = events.last().unwrap();
        assert_eq!(e.action, action, "{path}");
        let Some(Outcome::Denied(denied)) = e.outcome.as_ref().and_then(|o| o.outcome.as_ref())
        else {
            panic!("{path}: not denied");
        };
        assert_eq!(denied.reason, "MGT_LOCAL_ONLY_OPERATION", "{path}");
        let Some(ActorForm::Principal(p)) = e.actor.as_ref().and_then(|a| a.actor.as_ref()) else {
            panic!("{path}: the actor is not the principal");
        };
        assert_eq!(p.principal_id, principal.as_bytes().to_vec(), "{path}");
        assert_eq!(p.session_id, session.as_bytes().to_vec(), "{path}");
    }
    assert_eq!(
        (card.dev.state(), card.mode_frames()),
        before,
        "no mode change"
    );
}

/// DENY (WP-D1-04 task 6, rest): on `agent.mgmt` a verified caller's PATCH, PUT, DELETE or GET on the development enable
/// or disable gets the concealed 404 a path no row names gets (equal but for its request ID), after exactly one
/// `dev.mode.refused` record per request: `Denied` `MGT_LOCAL_ONLY_OPERATION`, action 5 (enable path) or 6 (disable
/// path), actor the caller's principal and session. PRESERVE: an unauthenticated PATCH still gets the 401 and no record
/// (as #1421 decided), and the mode and its `0x8050` records are unchanged after every attempt.
#[test]
fn a_development_route_by_another_method_on_agent_mgmt_is_concealed_and_audited() {
    use nv_stx_telemetry::audit::kinds::DEV_MODE_REFUSED;
    use nv_stx_telemetry::audit::proto::{actor::Actor as ActorForm, audit_outcome::Outcome};

    let d = tmp("dev-mgmt-methods");
    let card = crate::devmode::tests::dev_card(&d.0.join("dev"), false);
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(&d.0.join("j"), *node(22).as_bytes()).unwrap(),
    ));
    let h = Arc::new(
        ClaimHost::open(j, node(22), 1_762_400_000_000)
            .unwrap()
            .0
            .with_devmode(Some(Arc::clone(&card.dev))),
    );
    claim(&h, "admin");
    let token = login(&h, "admin");
    let bearer = format!("Bearer {token}");
    let before = (card.dev.state(), card.mode_frames());
    let refused = || {
        card.frames()
            .iter()
            .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
            .map(|f| {
                nv_stx_telemetry::audit::decode(&f.payload)
                    .unwrap()
                    .event()
                    .clone()
            })
            .filter(|e| e.kind_code == DEV_MODE_REFUSED)
            .collect::<Vec<_>>()
    };
    let with_body = |method: &str, target: &str, auth: Option<&str>| {
        let auth = auth.map_or_else(String::new, |a| format!("authorization: {a}\r\n"));
        format!("{method} {target} HTTP/1.1\r\nhost: node\r\n{auth}content-length: 2\r\n\r\n{{}}")
            .into_bytes()
    };
    let routes = [
        ("/local/v1/development/enable", 5u32),
        ("/local/v1/development/disable", 6u32),
    ];

    // PRESERVE: unauthenticated, another method: 401 and no record
    for (path, _) in routes {
        let (status, _, body) = ask(&h, &with_body("PATCH", path, None));
        assert_eq!(
            (status, detail(&body)),
            (401, "AUZ_TOKEN_INVALID".to_owned()),
            "{path}"
        );
    }
    assert!(
        refused().is_empty(),
        "an unauthenticated request writes no record"
    );

    let (_, _, me) = ask(&h, &with_auth("GET", ME_PATH, Some(&bearer)));
    let me = json(&me);
    let principal = PrincipalId::parse_text(me["principal_id"].as_str().unwrap()).unwrap();
    let session = CredentialId::parse_text(me["session"]["session_id"].as_str().unwrap()).unwrap();
    let mut n = 0usize;
    for method in ["PATCH", "PUT", "DELETE", "GET"] {
        let req = |target: &str| {
            if method == "GET" {
                with_auth(method, target, Some(&bearer))
            } else {
                with_body(method, target, Some(&bearer))
            }
        };
        let (s, _, unknown) = ask(&h, &req("/v1/nothing-here"));
        assert_eq!(s, 404, "{method}: {unknown}");
        for (path, action) in routes {
            // DENY
            let (status, _, body) = ask(&h, &req(path));
            assert_eq!(status, 404, "{method} {path}: {body}");
            assert_eq!(
                without_request_id(&body),
                without_request_id(&unknown),
                "{method} {path}"
            );
            n += 1;
            let events = refused();
            assert_eq!(events.len(), n, "{method} {path}: one record per request");
            let e = events.last().unwrap();
            assert_eq!(e.action, action, "{method} {path}");
            let Some(Outcome::Denied(denied)) = e.outcome.as_ref().and_then(|o| o.outcome.as_ref())
            else {
                panic!("{method} {path}: not denied");
            };
            assert_eq!(denied.reason, "MGT_LOCAL_ONLY_OPERATION", "{method} {path}");
            let Some(ActorForm::Principal(p)) = e.actor.as_ref().and_then(|a| a.actor.as_ref())
            else {
                panic!("{method} {path}: the actor is not the principal");
            };
            assert_eq!(
                p.principal_id,
                principal.as_bytes().to_vec(),
                "{method} {path}"
            );
            assert_eq!(p.session_id, session.as_bytes().to_vec(), "{method} {path}");
            // PRESERVE
            assert_eq!(
                (card.dev.state(), card.mode_frames()),
                before,
                "{method} {path}: no mode change"
            );
        }
    }
    assert_eq!(n, 8);
}

/// Logout (SEAM-14 §3.7): after `DELETE /v1/auth/sessions/current` the token is AUZ_SESSION_REVOKED. PRESERVE: another
/// session of the same account keeps working, and a fresh login works.
#[test]
fn logout_revokes_only_the_presented_session() {
    let d = tmp("logout");
    let h = host(&d.0, 9);
    claim(&h, "admin");
    let (one, two) = (login(&h, "admin"), login(&h, "admin"));
    let (b1, b2) = (format!("Bearer {one}"), format!("Bearer {two}"));

    let (status, _, body) = ask(&h, &with_auth("DELETE", CURRENT_SESSION_PATH, Some(&b1)));
    assert_eq!(status, 204, "{body}");
    assert!(body.is_empty());

    // DENY
    let (status, _, body) = ask(&h, &with_auth("GET", ME_PATH, Some(&b1)));
    assert_eq!(status, 401, "{body}");
    assert_eq!(detail(&body), "AUZ_SESSION_REVOKED");
    let (status, _, body) = ask(&h, &with_auth("DELETE", CURRENT_SESSION_PATH, Some(&b1)));
    assert_eq!(
        (status, detail(&body)),
        (401, "AUZ_SESSION_REVOKED".to_owned())
    );

    // ALLOW
    let (status, _, body) = ask(&h, &with_auth("GET", ME_PATH, Some(&b2)));
    assert_eq!(status, 200, "{body}");
    let three = login(&h, "admin");
    let (status, _, _) = ask(
        &h,
        &with_auth("GET", ME_PATH, Some(&format!("Bearer {three}"))),
    );
    assert_eq!(status, 200);
}

/// The listener-authority hook (agreed with S1.17 task 4): `Cluster` is AUZ_DEPENDENCY_UNAVAILABLE with nothing
/// computed and no fall back to the node realm; `Node` is the node realm's login.
#[test]
fn authenticator_for_cluster_is_unavailable_and_never_the_node_realm() {
    let d = tmp("authority");
    let h = host(&d.0, 9);
    claim(&h, "admin");
    let before = h.node_login.computed();
    assert!(matches!(
        authenticator_for(&h, Authority::Cluster),
        Err(AuthError::DependencyUnavailable)
    ));
    assert_eq!(h.node_login.computed(), before, "nothing computed");

    let name = LoginName::new("admin").unwrap();
    let node_realm = authenticator_for(&h, Authority::Node).unwrap();
    let v = node_realm
        .login(&name, &SecretBytes::submitted(PW.as_bytes()), &SOURCE)
        .unwrap();
    assert_eq!(h.node_login.computed() - before, 1);
    assert!(matches!(
        h.store.active_account_of(v.principal_id),
        Ok(Some(_))
    ));
}

/// The product realm double: answers every login with `answer` and counts the calls.
struct ProductRealm {
    answer: fn() -> Result<LocalVerified, AuthError>,
    calls: AtomicU32,
}

impl LocalLogin for ProductRealm {
    fn login(&self, _: &LoginName, _: &SecretBytes, _: &[u8]) -> Result<LocalVerified, AuthError> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        (self.answer)()
    }
}

/// A host for node `last` whose product realm is `product` (`None`: no product realm).
fn host_with_product(d: &Path, last: u8, product: Option<Arc<ProductRealm>>) -> Arc<ClaimHost> {
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(d, *node(last).as_bytes()).unwrap(),
    ));
    let mut h = ClaimHost::open(j, node(last), 1_762_400_000_000).unwrap().0;
    h.product_login = super::ProductLoginSlot::attached(product.map(|p| p as Arc<dyn LocalLogin>));
    Arc::new(h)
}

/// Every file under `d` with its bytes: the host journal as it is on disk.
fn journal_bytes(d: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut dirs = vec![d.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for e in std::fs::read_dir(&dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                dirs.push(p);
            } else {
                out.push((p.clone(), std::fs::read(&p).unwrap()));
            }
        }
    }
    out.sort();
    out
}

/// S1.17 task 4 (SEAM-14 INV-AUZ-03, INV-AUZ-04; the unit half of CT-AUZ-03). DENY: a login on a `Cluster` listener with
/// no product realm, a product realm that is unavailable, or one that verifies gets 503 `AUZ_DEPENDENCY_UNAVAILABLE`. That
/// holds even when the request carries the node administrator's real password. No node hash is computed, the host
/// journal's bytes are unchanged, no session is issued, and the node token is refused on the `Cluster` listener.
/// PRESERVE: on the same host, the node login on `agent.mgmt` still issues a session that `GET /v1/me` accepts.
#[test]
fn product_realm_login_fails_closed_and_node_login_still_works() {
    let unavailable: fn() -> Result<LocalVerified, AuthError> =
        || Err(AuthError::DependencyUnavailable);
    let verifies: fn() -> Result<LocalVerified, AuthError> = || {
        Ok(LocalVerified {
            principal_id: PrincipalId::from_bytes(*node(0x11).as_bytes()).unwrap(),
            credential_id: CredentialId::from_bytes(*node(0x22).as_bytes()).unwrap(),
            generation: CredentialGeneration::new(1).unwrap(),
            must_change: false,
        })
    };
    for (tag, answer) in [
        ("none", None),
        ("unavailable", Some(unavailable)),
        ("verifies", Some(verifies)),
    ] {
        let d = tmp(tag);
        let product = answer.map(|answer| {
            Arc::new(ProductRealm {
                answer,
                calls: AtomicU32::new(0),
            })
        });
        let h = host_with_product(&d.0, 9, product.clone());
        claim(&h, "admin");
        let journal = journal_bytes(&d.0);
        let sessions = h.sessions.count().unwrap();
        let hashes = h.node_login.computed();

        let (status, _, body) =
            ask_on(&h, Authority::Cluster, &login_request("local", "admin", PW));
        assert_eq!(status, 503, "{tag}: {body}");
        assert_eq!(detail(&body), "AUZ_DEPENDENCY_UNAVAILABLE", "{tag}");
        assert!(!body.contains("access_token"), "{tag}: {body}");
        assert_eq!(h.node_login.computed(), hashes, "{tag}: no node hash");
        assert_eq!(h.sessions.count().unwrap(), sessions, "{tag}: no session");
        assert_eq!(journal_bytes(&d.0), journal, "{tag}: journal unchanged");
        if let Some(p) = &product {
            assert_eq!(
                p.calls.load(Ordering::Relaxed),
                1,
                "{tag}: product realm asked once"
            );
        }

        // PRESERVE: the node login and its session still work on agent.mgmt
        let token = login(&h, "admin");
        assert_eq!(h.node_login.computed() - hashes, 1, "{tag}");
        let me = with_auth("GET", ME_PATH, Some(&format!("Bearer {token}")));
        let (status, _, body) = ask(&h, &me);
        assert_eq!(status, 200, "{tag}: {body}");
        // DENY: a node session is no credential on the Cluster listener
        let (status, _, body) = ask_on(&h, Authority::Cluster, &me);
        assert_eq!(status, 503, "{tag}: {body}");
        assert_eq!(detail(&body), "AUZ_DEPENDENCY_UNAVAILABLE", "{tag}");
    }
}

/// Login request refusals: another mechanism is 422 on `mechanism`; the array form and an unknown member are
/// malformed; none of them hashes. PRESERVE: the well-formed request logs in.
#[test]
fn login_refuses_malformed_requests_before_any_hash() {
    let d = tmp("malformed");
    let h = host(&d.0, 9);
    claim(&h, "admin");
    let before = h.node_login.computed();
    let (status, _, body) = ask(&h, &login_request("oidc", "admin", PW));
    assert_eq!(status, 422, "{body}");
    assert_eq!(detail(&body), "MGT_FIELD_INVALID");
    assert_eq!(json(&body)["field_errors"][0]["field_id"], "mechanism");
    for raw in [
        r#"["local","admin","correct horse battery staple"]"#,
        r#"{"mechanism":"local","username":"admin","password":"correct horse battery staple","realm":"x"}"#,
    ] {
        let req = format!(
            "POST /v1/auth/sessions HTTP/1.1\r\ncontent-length: {}\r\n\r\n{raw}",
            raw.len()
        );
        let (status, _, body) = ask(&h, req.as_bytes());
        assert_eq!(
            (status, detail(&body)),
            (400, "ERR_MALFORMED_MESSAGE".to_owned()),
            "{raw}"
        );
    }
    assert_eq!(
        h.node_login.computed(),
        before,
        "no hash for a refused request"
    );
    login(&h, "admin");
}

/// A claim host with a real packages store and a console-binding store over one journal, so every served registry
/// row reaches its handler (CT-MGT-35, the roles test). The runtime is the console poller's: bind it first, so it
/// drops last.
fn served_host(
    d: &Path,
) -> (
    tokio::runtime::Runtime,
    Arc<ClaimHost>,
    Arc<Mutex<dyn Journal>>,
) {
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(&d.join("journal"), *node(11).as_bytes()).unwrap(),
    ));
    served_host_on(d, j)
}

/// [`served_host`] over a journal the caller already holds: a restart of the same host, which folds whatever the
/// journal holds by now.
fn served_host_on(
    d: &Path,
    j: Arc<Mutex<dyn Journal>>,
) -> (
    tokio::runtime::Runtime,
    Arc<ClaimHost>,
    Arc<Mutex<dyn Journal>>,
) {
    // the upload routes answer from a real packages store, so a documented upload operation is served, not the 503
    // of a host without one
    let packages = d.join("packages");
    std::fs::create_dir_all(&packages).unwrap();
    let facts = nv_stx_package::PlatformFacts {
        deployment_profile: nv_stx_package::DeploymentProfile::GenericHost,
        host_class: Some("generic-x86_64-nvme".to_owned()),
        triple: "x86_64-unknown-linux-gnu".to_owned(),
        cpu_features: Vec::new(),
        glibc: "2.35".to_owned(),
        kernel: "6.8".to_owned(),
        os: "ubuntu-22.04".to_owned(),
        bsp: String::new(),
        doca: None,
        card: String::new(),
        installed_abis: std::collections::BTreeMap::new(),
        installed_dependencies: Vec::new(),
        vendor_linked_dependencies: Vec::new(),
    };
    // the packages store journals its upload sessions in the claim host's own journal (0x0031)
    let store = super::super::package::PackageHost::open(
        &packages,
        d.join("no-trust-policy.json"),
        facts,
        1_762_400_000_000,
        Arc::clone(&j),
    )
    .unwrap();
    // and the console-binding store its registrations (0x8021, 0x8023)
    // (a poller that never polls within the test: the first poll waits an hour per unit; the runtime outlives it)
    let poll_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    // a fresh key store per open (`mk_store` creates its directory; a restart has no binding that needs the old MK)
    let keys = (0..)
        .map(|n| d.join(format!("keys-{n}")))
        .find(|k| !k.exists())
        .unwrap();
    let console = super::super::console::ConsoleHost::open(
        Arc::clone(&j),
        super::super::console_double::mk_store(&keys),
        Arc::new(super::super::console_double::FixedEpoch(1)),
        1_762_400_000_000,
        poll_rt.handle().clone(),
        super::super::console_poll::PollTiming {
            unit: std::time::Duration::from_secs(3600),
            grace: std::time::Duration::from_secs(600),
        },
    )
    .unwrap();
    let journal = Arc::clone(&j);
    // S4.22 S1: the configuration routes answer from a store folded from the same journal, not the 503 of a host
    // without one
    let observability = super::super::observability_store::ObservabilityHost::open(
        Arc::clone(&j),
        1_762_400_000_000,
    )
    .unwrap();
    let h = Arc::new(
        ClaimHost::open(j, node(11), 1_762_400_000_000)
            .unwrap()
            .0
            .with_packages(Some(Arc::new(store)))
            .with_observability(Some(Arc::new(observability)))
            .with_console(Some(Arc::new(console)))
            // an accepted GET /v1/events stream ends within a quarter second, so a test reading to the end returns
            .with_event_timing(FAST_EVENTS)
            // the metrics route answers its documented 200 from a wired source, not the 503 of a host without one
            .with_metrics(Some(Arc::new(
                super::super::metrics_read::HostMetrics::new(SmapsText(SMAPS_BOTH)),
            ))),
    );
    (poll_rt, h, journal)
}

/// Event-stream clocks short enough for a test to read a stream to its end.
const FAST_EVENTS: super::super::events::StreamTiming = super::super::events::StreamTiming {
    poll: std::time::Duration::from_millis(20),
    heartbeat: std::time::Duration::from_millis(100),
    max: std::time::Duration::from_millis(250),
};

/// CT-MGT-35 (SEAM-17 §3.26 rule 3): every row of the compiled route registry (`nv_stx_mgmt_api::ROUTES`, the
/// source the OpenAPI document is generated from) that has a handler today reaches it, never the concealed 404 an
/// unrouted path gets, and answers a status the generated document lists. The independent side is the router itself,
/// which still dispatches by hand (S6a): a registry row the agent does not serve fails here, whatever the registry or
/// `coverage-manifest.json` says. The three discovery rows and the two Reserved rows have no handler until S1.6 S6b
/// (discovery bodies; `ERR_FEATURE_PLANNED` for Reserved, INV-MGT-34), so they must still give the concealed 404.
/// A ProductDispatch row has no handler on this host yet (KMS 2e (ii-a2)): like a Recovery row it is routed by the
/// router's own answer, at each authority a status the document lists (421 off its authority, 501 planned at it).
/// PRESERVE: a path no row names is the concealed 404 for the same verified caller, so the check can tell routed from
/// unrouted.
#[test]
fn ct_mgt_35_every_documented_operation_is_routed() {
    let doc: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../schemas/openapi/nv-stx-management.v1.openapi.json"
    ))
    .unwrap();
    let (d, d2) = (tmp("ct35"), tmp("ct35-fresh"));
    let (_poll_rt, h, journal) = served_host(&d.0);
    claim(&h, "admin");
    let bearer = format!("Bearer {}", login(&h, "admin"));
    let mut ops: Vec<(String, String)> = Vec::new();
    let mut reserved: Vec<(String, String)> = Vec::new();
    // a LocalOnly row is served on agent.mgmt.local only: the network document has no path for it, so its statuses
    // come from the route registry's row (its `openapi.success` and `openapi.problems`)
    let registry: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../schemas/openapi/route-registry.v1.json"
    ))
    .unwrap();
    let mut local_only: std::collections::BTreeMap<(String, String), Vec<u16>> =
        std::collections::BTreeMap::new();
    let documented_ops: Vec<&str> = doc["paths"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|item| item.as_object().unwrap().values())
        .filter_map(|op| op["operationId"].as_str())
        .collect();
    let mut recovery: Vec<(String, String)> = Vec::new();
    let mut dispatch: Vec<(String, String, nv_stx_mgmt_api::route::AuthoritySet)> = Vec::new();
    let mut kms_card_only: Vec<(String, String)> = Vec::new();
    for r in nv_stx_mgmt_api::ROUTES {
        let (method, path) = (r.method.as_str(), r.path_template);
        if matches!(r.class, nv_stx_mgmt_api::route::RouteClass::Recovery { .. }) {
            // agent.recovery.local's: ABSENT from the network document, under its path and its operation name
            assert!(doc["paths"].get(path).is_none(), "{method} {path}");
            assert!(
                !documented_ops.contains(&r.operation.0),
                "{}",
                r.operation.0
            );
            recovery.push((method.to_owned(), path.to_owned()));
            continue;
        }
        if matches!(r.class, nv_stx_mgmt_api::route::RouteClass::LocalOnly) {
            // ABSENT from the network document, under its path's method and under its operation name (the path itself
            // may carry a network row of another method: the console-binding item's GET beside the local DELETE)
            assert!(
                doc["paths"][path].get(method.to_lowercase()).is_none(),
                "{method} {path}"
            );
            if path.starts_with("/local/") {
                assert!(doc["paths"].get(path).is_none(), "{method} {path}");
            }
            assert!(
                !documented_ops.contains(&r.operation.0),
                "{}",
                r.operation.0
            );
            let row = registry["routes"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["operation"] == r.operation.0)
                .unwrap_or_else(|| panic!("{} has no registry row", r.operation.0));
            assert_eq!(
                (row["method"].as_str(), row["path_template"].as_str()),
                (Some(method), Some(path))
            );
            assert_eq!(row["class"]["kind"], "local_only");
            let mut statuses: Vec<u16> =
                vec![u16::try_from(row["openapi"]["success"]["status"].as_u64().unwrap()).unwrap()];
            for p in row["openapi"]["problems"].as_array().unwrap() {
                let s = p.as_u64().or_else(|| p["status"].as_u64()).unwrap();
                statuses.push(u16::try_from(s).unwrap());
            }
            local_only.insert((method.to_owned(), path.to_owned()), statuses);
            ops.push((method.to_owned(), path.to_owned()));
            continue;
        }
        // the generated document carries every other row under its operation name
        assert_eq!(
            doc["paths"][path][method.to_lowercase()]["operationId"],
            r.operation.0,
            "{method} {path}"
        );
        // The KMS relay hop (SEAM-17 §3.21.3) is served on a KMS card only, to CP-023's svc leaf (its own tests are
        // crate::mgmt::kms_relay's); this host runs no KMS role, so the route is absent here (checked below)
        if (method, path) == ("POST", crate::mgmt::kms_relay::ADMIN_REQUESTS_PATH) {
            kms_card_only.push((method.to_owned(), path.to_owned()));
            continue;
        }
        if matches!(r.class, nv_stx_mgmt_api::route::RouteClass::Reserved { .. }) {
            reserved.push((method.to_owned(), path.to_owned()));
        } else if matches!(
            r.class,
            nv_stx_mgmt_api::route::RouteClass::ProductDispatch { .. }
        ) {
            // KMS 2e (ii-a2): no handler on this host yet; checked below at both authorities
            dispatch.push((method.to_owned(), path.to_owned(), r.authorities));
        } else {
            ops.push((method.to_owned(), path.to_owned()));
        }
    }
    // 48 = S1.6 task 5's six (42 + 6): POST /v1/system/config/export, group 2's inventory and support bundle, group 1's
    // reservations, logs and events
    // 41 and 3 LocalOnly = WP-D1-18 slice 1a's POST and GET /local/v1/recovery/policy (39 + 2) beside local.node.claim
    // 36 = S1.7 PR-2's POST /v1/system/plugin-installations (35 + 1; without a key it answers its documented 400)
    // beside WP-D3-22 task 3's POST /v1/system/observability/config/validate (34 + 1) beside S4.22 step 2's GET
    // /v1/system/metrics (33 + 1) beside WP-D1-03 T6a's core-upgrade plan, view and start (30 + 3) beside S4.2 c's POST /v1/search (30), S5c's GET
    // /v1/system/config (29), S6m's GET /v1/system/audit (28), S6l's resource-policy (27), S6k's topology (26), S6j's
    // resource-ownership (25) and S6h's PUT /v1/system/trust (24)
    // 39 = S0.7 WP-M0-07 task 7's three account routes (36 + 3) beside them
    // 42 (before S4.2 g's +1) = WP-D1-18 slice 1a's LocalOnly POST and GET /local/v1/recovery/policy and WP-D1-01 S2.1's LocalOnly
    // DELETE /v1/system/console-bindings/{binding_id} (39 + 3)
    // 44 = S2.2 task 5b's PATCH and GET /v1/system/plugin-installations/{installation_id} (42 + 2)
    // 45 = S2.2 task 5c's DELETE /v1/system/plugin-packages/staged/{artifact_digest} (44 + 1)
    // 46 = S2.2 task 5d-a's DELETE /v1/system/plugin-installations/{installation_id} (45 + 1)
    // 47 = the revoke writer's POST /v1/system/plugin-installations/{installation_id}/revoke (46 + 1)
    // 53 = S1.6 task 5's six routes (47 + 6)
    // 55 = WP-D3-07 slice 4b's POST /v1/auth/challenges and its complete (53 + 2)
    // 57 = S4.22 S1's GET and PUT /v1/system/observability/config (55 + 2)
    // 58 = S4.22 S6's GET /v1/system/observability/alerts (57 + 1)
    // 59 = S4.2 g's GET B/metadata-indexes index status route (58 + 1)
    // 62 = S2.2 task 7b's native-dependency service-upgrade plan, view and start (59 + 3)
    // 63 = S4.2 C2's GET B/version-counts (62 + 1)
    // 64 = S5.5 slice 2's LocalOnly POST /v1/system/console-bindings/{binding_id}/credentials/renew (63 + 1)
    // 65 = S1.6 part 3's POST /v1/system/config/apply (64 + 1)
    // 66 = S1.6 task 5's GET /v1/system/nodes/{node_id}/capabilities (65 + 1, ruling R24)
    // 67 = S1.6 task 5's POST /v1/system/config/validate (66 + 1)
    // 68 = S1.6 task 5's GET /v1/system/nodes/{node_id}/storage-discoveries (67 + 1)
    // 69 = S1.6 task 5's GET /v1/system/nodes/{node_id}/platform-baseline (68 + 1)
    // 70 = S1.6 task 5's GET /v1/system/diagnostics (69 + 1)
    assert_eq!(ops.len(), 70, "the routes this host serves: {ops:?}");
    // 3 Reserved = GET /v1/system/upgrades and the /v1/system/service-upgrades list and cancel (S2.2 task 7 reserved
    // five; task 7b serves three)
    assert_eq!(reserved.len(), 3, "the Reserved rows: {reserved:?}");
    // 5 = the console renew beside the unregister, the two recovery-policy rows and the node claim (S5.5 slice 2)
    assert_eq!(local_only.len(), 5, "the LocalOnly rows: {local_only:?}");
    // 9 Recovery = WP-D1-18 slice 1b's GET /v1/recovery, the two login POSTs and the six other §3.19 rows (slice 2 made
    // GET /v1/recovery/evidence live; five stay reserved: the tally counts the class, not the stage). Each is
    // agent.recovery.local's, so a node session asking for it here gets 421 MGT_AUTHORITY_MISMATCH (SEAM-17 INV-MGT-03)
    assert_eq!(recovery.len(), 9, "the Recovery rows: {recovery:?}");
    // 1 KMS-card-only row (WP-M0-20 task 4c slice 2d): absent on this host, the concealed 404 for a verified caller, a
    // status its document lists
    assert_eq!(kms_card_only.len(), 1, "{kms_card_only:?}");
    for (method, path) in &kms_card_only {
        let req = format!(
            "{method} {path} HTTP/1.1\r\nhost: node\r\nauthorization: {bearer}\r\ncontent-length: 0\r\n\r\n"
        );
        let (status, _, body) = ask(&h, req.as_bytes());
        assert_eq!(status, 404, "{method} {path}: {body}");
        assert!(
            json(&body).get("detail_code").is_none(),
            "concealed: {body}"
        );
        let documented = &doc["paths"][path.as_str()][method.to_lowercase()]["responses"];
        assert!(documented.get("404").is_some(), "{method} {path}");
    }
    for (method, path) in &recovery {
        let req = format!(
            "{method} {path} HTTP/1.1\r\nhost: node\r\nauthorization: {bearer}\r\ncontent-length: 0\r\n\r\n"
        );
        let (status, _, body) = ask(&h, req.as_bytes());
        assert_eq!(status, 421, "{method} {path}: {body}");
        assert_eq!(
            json(&body)["detail_code"],
            "MGT_AUTHORITY_MISMATCH",
            "{body}"
        );
    }
    // ProductDispatch = KMS 2e (ii-a2)'s PATCH /v1/namespaces/{namespace_id}/security-profile, WP-D3-19 task 2's
    // GET and PATCH of /v1/tenants/{tenant_id}/limits and /v1/namespaces/{namespace_id}/limits, and S4.19 slice (c)'s
    // GET /v1/namespaces/{namespace_id}/usage and /v1/tenants/{tenant_id}/usage. Each is in the network
    // document, and routed at both authorities with a status the document lists: on agent.mgmt (node authority, which
    // it lacks) 421 MGT_AUTHORITY_MISMATCH (INV-MGT-03), on agent.mgmt.cluster the realm's 503
    // AUZ_DEPENDENCY_UNAVAILABLE before any routing, until a cluster verifier exists (OD-MGT-27: no route answers
    // before authentication). 9 with S4.7 slice 5's role-binding create and revoke rows, the same shape; 10 since
    // S4.21: GET N/observability/racks/snapshot, ProductDispatch(RackTelemetry), the same cluster-only shape
    // 11 since S4.18 B4: POST /v1/namespaces/{namespace_id}/backup-policies (ProductDispatch(Backup), CP-005), the same
    // expectations
    // 12 with S4.18 B3a's POST /v1/namespaces/{namespace_id}/backup-policies/{policy_id}/verify (the interim verify route,
    // ruled 15 November 2026: 421 MGT_AUTHORITY_MISMATCH on the node listener before any handler), the same (11 + 1)
    // 13 with S4.21's SSE twin GET N/observability/racks/stream (RackTelemetry), the same cluster-only shape
    // 15 since S5.8 slice 1: GET S/ingress-groups/{ingress_group_id} and its /frontend-config, ProductDispatch(ProductAdmin),
    // the same cluster-only shape
    assert_eq!(dispatch.len(), 15, "the ProductDispatch rows: {dispatch:?}");
    for (method, path, authorities) in &dispatch {
        assert!(
            authorities.cluster && !authorities.node,
            "{method} {path}: a node-authority ProductDispatch row needs its own expectation here"
        );
        let documented = &doc["paths"][path.as_str()][method.to_lowercase()]["responses"];
        let req = format!(
            "{method} {path} HTTP/1.1\r\nhost: node\r\nauthorization: {bearer}\r\ncontent-length: 0\r\n\r\n"
        );
        for (authority, want) in [
            (Authority::Node, (421, "MGT_AUTHORITY_MISMATCH")),
            (Authority::Cluster, (503, "AUZ_DEPENDENCY_UNAVAILABLE")),
        ] {
            let (status, _, body) = ask_on(&h, authority, req.as_bytes());
            assert_eq!(
                (status, detail(&body).as_str()),
                want,
                "{method} {path} {authority:?}: {body}"
            );
            assert!(
                documented.get(status.to_string()).is_some(),
                "{method} {path} answered {status}, which the document does not list"
            );
        }
    }
    // logout revokes the bearer, so it runs last
    ops.sort_by_key(|(m, p)| (m.as_str(), p.as_str()) == ("DELETE", CURRENT_SESSION_PATH));
    let mut uploads = 0u32;
    // a fresh one-byte session per templated operation, so each answers on an id this caller owns
    let reserve = |key: u32| {
        let body = br#"{"artifact_kind":"plugin","release":{"package_id":"p","release_id":"r","version":"1.0.0"},"expected_digest":"sha256:2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881","total_size":1}"#;
        let mut req = format!(
            "POST {UPLOADS_PATH} HTTP/1.1\r\nhost: node\r\nauthorization: {bearer}\r\n\
             idempotency-key: ik_ct35{key:020}\r\ncontent-length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        req.extend_from_slice(body);
        req
    };
    for (method, path) in &ops {
        let (status, _, body) = if path.contains("{upload_id}") {
            uploads += 1;
            let n = uploads;
            let (s, _, b) = ask(&h, &reserve(n));
            assert_eq!(s, 201, "{b}");
            let id = json(&b)["upload_id"].as_str().unwrap().to_owned();
            let target = path.replace("{upload_id}", &id).replace("{offset}", "0");
            let mut req = format!(
                "{method} {target} HTTP/1.1\r\nhost: node\r\nauthorization: {bearer}\r\n\
                 idempotency-key: ik_ct35op{n:018}\r\n"
            );
            let payload: &[u8] = if target.contains("/chunks/") {
                let digest: String = nv_stx_package::sha256(b"x")
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                req.push_str(&format!(
                    "{}: {digest}\r\n",
                    nv_stx_mgmt_api::package::CHUNK_SHA256_HEADER
                ));
                b"x"
            } else {
                b""
            };
            let mut req = format!("{req}content-length: {}\r\n\r\n", payload.len()).into_bytes();
            req.extend_from_slice(payload);
            ask(&h, &req)
        } else if (method.as_str(), path.as_str()) == ("POST", UPLOADS_PATH) {
            ask(&h, &reserve(0))
        } else if (method.as_str(), path.as_str()) == ("POST", CONSOLE_BINDINGS_PATH) {
            let body =
                r#"{"console_url":"https://console.example.com/enroll","expected_trust":{}}"#;
            let req = format!(
                "POST {path} HTTP/1.1\r\nhost: node\r\nauthorization: {bearer}\r\n\
                 idempotency-key: ik_ct35console0000000000\r\ncontent-length: {}\r\n\r\n{body}",
                body.len()
            );
            ask(&h, req.as_bytes())
        } else if path.starts_with("/v1/system/service-upgrades/{upgrade_id}") {
            // S2.2 task 7b: a planned native-dependency service upgrade (its 0x0040 operation) in the journal, so the
            // view answers 200 (an unknown ID is the concealed 404) and the start reaches its own checks (here: no
            // Idempotency-Key, 400)
            use nv_stx_mgmt_api::operation as mop;
            let id: nv_stx_types::id::OperationId =
                "op_01h00000000000000000000036".parse().unwrap();
            let r = mop::OperationRecord {
                operation_id: id,
                kind: mop::OperationKind::ServiceUpgrade,
                state: mop::OperationState::Queued,
                target: format!(
                    "/v1/system/plugin-packages/staged/sha256:{}",
                    "09".repeat(32)
                ),
                initiated_by: PrincipalId::from_bytes([0x36; 16]).unwrap(),
                origin: mop::Origin::HttpNode,
                idempotency_key: None,
                development_epoch: nv_stx_types::generation::DevelopmentEpoch::new(1).unwrap(),
                accepted_unix_ms: 1_762_400_000_000,
                finished_unix_ms: None,
                error_detail_code: None,
                rev: 1,
            };
            if method == "GET" {
                journal
                    .lock()
                    .unwrap()
                    .append_batch(&[(
                        mop::RECORD_TYPE,
                        mop::PAYLOAD_VERSION,
                        mop::encode_operation_record(&r).unwrap(),
                    )])
                    .unwrap();
            }
            let target = path.replace("{upgrade_id}", &id.to_text());
            ask(&h, &with_auth(method, &target, Some(&bearer)))
        } else if path.contains("{upgrade_id}") {
            // WP-D1-03 T6a: a planned core upgrade in the journal, so the view answers 200 (an unknown ID is the
            // concealed 404) and the start reaches its own checks (here: no Idempotency-Key, 400)
            use nv_stx_config::upgrade_record as urec;
            let id: nv_stx_types::id::OperationId =
                "op_01h00000000000000000000035".parse().unwrap();
            let r = urec::CoreUpgradeRecord {
                upgrade_id: id,
                to_digest: [9; 32],
                from_digest: [0; 32],
                expected_core_generation: 0,
                expected_config_generation: 0,
                expected_development_epoch: std::num::NonZeroU64::MIN,
                state: urec::StateCode::Planned,
                dep_code: None,
                drain: urec::Drain::NotRequired,
                checks: std::array::from_fn(|_| urec::PlanCheckRecord {
                    result: urec::CheckResult::Pass,
                    detail: None,
                }),
                loaded_digest_after_restart: None,
            };
            journal
                .lock()
                .unwrap()
                .append_batch(&[(
                    urec::RECORD_TYPE,
                    urec::PAYLOAD_VERSION,
                    urec::encode(&r).unwrap(),
                )])
                .unwrap();
            let target = path.replace("{upgrade_id}", &id.to_text());
            ask(&h, &with_auth(method, &target, Some(&bearer)))
        } else if path.contains("{binding_id}") {
            // a pending binding in the journal, so the item view answers 200 (an unknown ID is the concealed 404)
            use nv_stx_console_proto::binding::{self, ConsolePin, PendingTarget, TrustRef};
            let id = nv_stx_types::id::ConsoleBindingId::from_bytes([
                0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x35,
            ])
            .unwrap();
            let target = PendingTarget {
                console_url: "https://console.example.com".to_owned(),
                console_identity: "console.example.com".to_owned(),
                console_pin: ConsolePin {
                    trust: TrustRef::CaSha256([7; 32]),
                    spki_sha256: None,
                },
                card_ceiling: nv_stx_console_proto::action_groups::ActionGroup::DEFAULT_CEILING
                    .to_vec(),
                channel_enabled: true,
            };
            let b = binding::pending_binding(id, target, 1000, Vec::new()).unwrap();
            journal
                .lock()
                .unwrap()
                .append_batch(&[(
                    binding::BINDING_RECORD_TYPE,
                    binding::PAYLOAD_VERSION,
                    binding::encode_binding(&b).unwrap(),
                )])
                .unwrap();
            let target = path.replace("{binding_id}", &id.to_text());
            if local_only.contains_key(&(method.clone(), path.clone())) {
                // the LocalOnly unregister: node-root on agent.mgmt.local, which refuses a pending binding (409)
                let req = format!("{method} {target} HTTP/1.1\r\ncontent-length: 0\r\n\r\n");
                let lh = Arc::clone(&h);
                let answer = rt().block_on(exchange(req.as_bytes(), move |mut s| async move {
                    local::respond(&mut s, 0, &lh).await;
                }));
                // and the network listener conceals it from the same verified caller (no detail_code)
                let (s, _, b) = ask(&h, &with_auth(method, &target, Some(&bearer)));
                assert_eq!(s, 404, "{method} {target} on agent.mgmt: {b}");
                assert!(json(&b).get("detail_code").is_none(), "concealed: {b}");
                answer
            } else {
                let answer = ask(&h, &with_auth(method, &target, Some(&bearer)));
                // a query string is not part of the bound parameter: the same handler gives the same answer
                let queried = ask(
                    &h,
                    &with_auth(method, &format!("{target}?x=1"), Some(&bearer)),
                );
                assert_eq!(
                    (queried.0, &queried.2),
                    (answer.0, &answer.2),
                    "{target}?x=1"
                );
                answer
            }
        } else if path.contains("{installation_id}") {
            // S2.2 task 5b: an installation in the journal, so the view answers 200 (an unknown ID is the concealed 404)
            // and the update reaches its own checks (here: no Idempotency-Key, 400)
            use nv_stx_config::installation_record as irec;
            let id: nv_stx_types::id::InstallationId =
                "in_01h00000000000000000000035".parse().unwrap();
            if method == "GET" {
                let r = irec::InstallationRecord {
                    installation_id: id,
                    instance: irec::Instance::Hosted("cp-023".parse().unwrap()),
                    artifact: [9; 32],
                    generation: 1,
                    state: irec::InstallationState::Active,
                    dep_code: None,
                    floor: None,
                    desired: irec::DesiredState::Enabled,
                    removal: None,
                    reason: None,
                };
                journal
                    .lock()
                    .unwrap()
                    .append_batch(&[(
                        irec::RECORD_TYPE,
                        r.payload_version(),
                        irec::encode(&r).unwrap(),
                    )])
                    .unwrap();
            }
            let target = path.replace("{installation_id}", &id.to_text());
            ask(&h, &with_auth(method, &target, Some(&bearer)))
        } else if path.contains("{operation_id}") {
            // a completed one-byte upload mints an operation this caller initiated (an unknown ID is the concealed 404)
            let op = complete_one_byte(&h, &bearer, &reserve, 900);
            ask(
                &h,
                &with_auth(method, &path.replace("{operation_id}", &op), Some(&bearer)),
            )
        } else if path.contains("{node_id}") {
            // the node view is self only: this host's own ID answers (another node's is the concealed 404)
            let target = path.replace("{node_id}", &node(11).to_text());
            ask(&h, &with_auth(method, &target, Some(&bearer)))
        } else if path.starts_with("/local/") {
            // on a fresh, unclaimed host, so the documented 201 is what comes back
            let body = format!(r#"{{"admin":"admin","password":"{PW}"}}"#);
            let req = format!(
                "{method} {path} HTTP/1.1\r\nidempotency-key: ik_0123456789ABCDEFGHJKMNPQRT\r\n\
                 content-length: {}\r\n\r\n{body}",
                body.len()
            );
            let fresh = host(&d2.0, 12);
            rt().block_on(exchange(req.as_bytes(), move |mut s| async move {
                local::respond(&mut s, 0, &fresh).await;
            }))
        } else if (method.as_str(), path.as_str()) == ("POST", SESSIONS_PATH) {
            ask(&h, &login_request("local", "admin", PW))
        } else {
            ask(&h, &with_auth(method, path, Some(&bearer)))
        };
        // the router's refusal is the concealed 404, which carries no detail_code (a handler's 404 names its code)
        let unrouted = status == 404 && json(&body).get("detail_code").is_none();
        assert!(
            status != 0 && !unrouted,
            "{method} {path} is documented but not routed: {status} {body}"
        );
        if let Some(statuses) = local_only.get(&(method.clone(), path.clone())) {
            assert!(
                statuses.contains(&status),
                "{method} {path} answered {status}, which its registry row does not list ({statuses:?}): {body}"
            );
            continue;
        }
        let documented = &doc["paths"][path.as_str()][method.to_lowercase()]["responses"];
        assert!(
            documented.get(status.to_string()).is_some(),
            "{method} {path} answered {status}, which the document does not list: {body}"
        );
    }
    let bearer = format!("Bearer {}", login(&h, "admin"));
    // the Reserved rows: compiled, documented, and answering planned (INV-MGT-34), a status the document lists
    for (method, path) in &reserved {
        let (status, _, body) = ask(&h, &with_auth(method, path, Some(&bearer)));
        assert_eq!(
            (status, detail(&body)),
            (501, "ERR_FEATURE_PLANNED".to_owned()),
            "{method} {path}: {body}"
        );
        let documented = &doc["paths"][path.as_str()][method.to_lowercase()]["responses"];
        assert!(documented.get("501").is_some(), "{method} {path}");
    }
    // PRESERVE: a fresh verified caller on a path no row names
    let unnamed = "/v1/no-such-route";
    assert!(nv_stx_mgmt_api::route::resolve("GET", unnamed).is_none());
    assert!(doc["paths"].get(unnamed).is_none());
    let (status, _, body) = ask(&h, &with_auth("GET", unnamed, Some(&bearer)));
    assert_eq!(status, 404, "{body}");
    assert!(json(&body).get("detail_code").is_none(), "concealed");
}

/// Appends a `0x8060` account for `login` with `roles` beside the claimed administrator: the administrator's record with
/// a new login, credential and principal (same realm and verifier, so it logs in with [`PW`]). No route creates an
/// account yet; a host opened on the journal afterwards folds it as a restart would.
fn seed_account(j: &Arc<Mutex<dyn Journal>>, login: &str, roles: &[&str], tag: u8) {
    use nv_stx_auth::node::journal::{
        ACCOUNT_RECORD_TYPE, PAYLOAD_VERSION, decode_account, encode_account,
    };
    let mut j = j.lock().unwrap();
    let admin = j
        .frames()
        .iter()
        .find(|f| f.record_type == ACCOUNT_RECORD_TYPE)
        .map(|f| decode_account(&f.payload, f.payload_version).unwrap())
        .expect("the claim wrote the administrator");
    let mut a = admin;
    a.login = nv_stx_auth::local::LoginName::new(login).unwrap();
    a.record.credential_id = CredentialId::from_bytes([tag; 16]).unwrap();
    a.record.principal_id = PrincipalId::from_bytes([tag.wrapping_add(1); 16]).unwrap();
    a.roles = roles.iter().map(|r| (*r).to_owned()).collect();
    j.append_batch(&[(
        ACCOUNT_RECORD_TYPE,
        PAYLOAD_VERSION,
        encode_account(&a).unwrap(),
    )])
    .unwrap();
}

/// WP-M0-07 task 7: the `roles` column of the compiled registry (`RouteSpec::roles`, `x-nv-stx-roles` in the
/// generated document) agrees with the gate the agent applies. On a served row the independent side is the handlers'
/// own hand-written `require_node_admin` calls: a row the registry marks `node.admin` that the agent serves to a caller
/// without it, or a row marked `[]` that the agent refuses, fails here whatever the registry says. A Reserved row has no
/// handler, so there the gate is the registry's own column (`session::require_roles`), applied before the planned 501.
/// DENY: on every gated row, served or Reserved, 403 `AUZ_DENIED` for the claim's restricted host-maintenance session
/// and for a full session of an account whose roles the row does not list (S0.7 WP-M0-07 task 7: a `node.read-only` and
/// a `node.operator` account created through `system.accounts.create`, and an account holding every node-local role
/// but `node.admin`).
/// ALLOW: on every `[]` row neither is refused for its role nor unauthenticated, and the administrator's full session
/// is never `AUZ_DENIED` anywhere (a Reserved row still answers it 501 `ERR_FEATURE_PLANNED`). A `[]` row whose own data
/// rule refuses the restricted session (SEAM-14 INV-AUZ-13: it reaches no tenant data) is named in
/// `RESTRICTED_REFUSED_BY_RULE` and must refuse that session only: it needs no node role, so `node.admin` would be wrong.
#[test]
fn every_served_row_enforces_the_roles_it_declares() {
    use nv_stx_auth::node::journal::{NODE_ADMIN_ROLE, NODE_LOCAL_ROLES};
    use nv_stx_mgmt_api::route::{RouteClass, RouteSpec};
    const RESTRICTED_REFUSED_BY_RULE: &[&str] = &[
        "search.query",
        "namespaces.buckets.metadata_indexes.list",
        "namespaces.buckets.version_counts.get",
    ];
    let doc: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../schemas/openapi/nv-stx-management.v1.openapi.json"
    ))
    .unwrap();
    let mut rows: Vec<&RouteSpec> = nv_stx_mgmt_api::ROUTES
        .iter()
        .filter(|r| {
            // reached at node authority by a verified session: not the login entry point, not a LocalOnly row (uid 0
            // on agent.mgmt.local, no session), not a Recovery row (agent.recovery.local's, off the network document;
            // a node session gets 421 MGT_AUTHORITY_MISMATCH, checked in ct_mgt_35_every_documented_operation_is_routed)
            r.class != RouteClass::LocalOnly
                && !matches!(r.class, RouteClass::Recovery { .. })
                && (r.method.as_str(), r.path_template) != ("POST", SESSIONS_PATH)
                // WP-D3-07 slice 4b: the challenge login's two entry points take no session either
                && !(r.method.as_str() == "POST" && crate::mgmt::authn::is_route(r.path_template))
        })
        .collect();
    // logout revokes the bearer, so it runs last
    rows.sort_by_key(|r| (r.method.as_str(), r.path_template) == ("DELETE", CURRENT_SESSION_PATH));
    let mut gated = 0;
    for r in &rows {
        assert!(
            r.roles
                .iter()
                .all(|role| [NODE_ADMIN_ROLE, "node.operator", "node.read-only"].contains(role)),
            "{}: a role the agent has no gate for: {:?}",
            r.operation.0,
            r.roles
        );
        // the generated document carries the same column
        let (method, path) = (r.method.as_str(), r.path_template);
        assert_eq!(
            doc["paths"][path][method.to_lowercase()]["x-nv-stx-roles"],
            serde_json::json!(r.roles),
            "{method} {path}"
        );
        if !r.roles.is_empty() {
            gated += 1;
        }
    }
    assert!(gated > 0, "no gated row: the test proves nothing");
    assert!(
        rows.iter()
            .any(|r| matches!(r.class, RouteClass::Reserved { .. }) && !r.roles.is_empty()),
        "no gated Reserved row: the Reserved half proves nothing"
    );
    let request = |r: &RouteSpec, bearer: &str, n: usize| {
        // the node view is self only, so the admin's answer is the handler's; any other parameter is a placeholder
        // (the role gate runs before the lookup)
        let target = r
            .path_template
            .replace("{node_id}", &node(11).to_text())
            .replace("{offset}", "0")
            .split('/')
            .map(|s| if s.starts_with('{') { "x" } else { s })
            .collect::<Vec<_>>()
            .join("/");
        format!(
            "{} {target} HTTP/1.1\r\nhost: node\r\nauthorization: {bearer}\r\n\
             idempotency-key: ik_roles{n:019}\r\ncontent-length: 0\r\n\r\n",
            r.method.as_str()
        )
        .into_bytes()
    };
    // `held`: the node roles the caller's full session holds (none for the restricted session, whatever its account's)
    let check = |h: &Arc<ClaimHost>, who: &str, bearer: &str, held: &[&str]| {
        for (n, r) in rows.iter().enumerate() {
            let (status, _, body) = ask(h, &request(r, bearer, n));
            let code = serde_json::from_str::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v["detail_code"].as_str().map(str::to_owned));
            let denied = (status, code.as_deref()) == (403, Some("AUZ_DENIED"));
            let op = r.operation.0;
            let by_rule =
                who == "the restricted session" && RESTRICTED_REFUSED_BY_RULE.contains(&op);
            let holds = r.roles.iter().any(|role| held.contains(role));
            if (!holds && !r.roles.is_empty()) || by_rule {
                // DENY: a role the row does not list is refused (a read-only account on a write route, an operator
                // on node configuration)
                assert!(denied, "{op}: {who} got {status} {body}");
            } else {
                assert!(!denied, "{op}: {who} refused for its role: {body}");
                assert_ne!(status, 401, "{op}: {who} not authenticated: {body}");
                if matches!(r.class, RouteClass::Reserved { .. }) {
                    assert_eq!(
                        (status, code.as_deref()),
                        (501, Some("ERR_FEATURE_PLANNED")),
                        "{op}: {who}: {body}"
                    );
                }
            }
        }
    };
    let d = tmp("roles");
    let (rt, h, journal) = served_host(&d.0);
    let restricted = format!("Bearer {}", claim(&h, "admin"));
    check(&h, "the restricted session", &restricted, &[]);
    // S0.7 WP-M0-07 task 7: one account per grantable role, created through the route by the administrator
    let admin = format!("Bearer {}", login(&h, "admin"));
    let (_, read_only) = new_account_session(&h, &admin, 900, "ro", r#"["node.read-only"]"#);
    let (_, op_only) = new_account_session(&h, &admin, 901, "op", r#"["node.operator"]"#);
    check(&h, "node.read-only", &read_only, &["node.read-only"]);
    check(&h, "node.operator", &op_only, &["node.operator"]);
    // every node-local role but node.admin
    let others: Vec<&str> = NODE_LOCAL_ROLES
        .iter()
        .copied()
        .filter(|r| *r != NODE_ADMIN_ROLE)
        .collect();
    assert!(!others.is_empty());
    seed_account(&journal, "operator", &others, 0x51);
    // the restart folds the new account
    drop(h);
    let (_poll_rt, h, _journal) = served_host_on(&d.0, journal);
    drop(rt);
    let operator = format!("Bearer {}", login(&h, "operator"));
    check(&h, "the operator", &operator, &others);
    let admin = format!("Bearer {}", login(&h, "admin"));
    check(&h, "the administrator", &admin, &[NODE_ADMIN_ROLE]);
}

/// `GET /v1/health` (SEAM-17 §3.11, OD-MGT-27 (b); CT-MGT-70), sent as `nv-stxctl health show` sends it
/// (`nv_stx_mgmt_api::health::get_request`, the builder the CLI uses). DENY: no token, another node's token and a
/// logged-out token get the §3.8 401 with no verdict. ALLOW: the admin's session and the restricted claim session get
/// `200 {"status":"pass"}`.
/// Footprint inputs that read nothing: every file, the `systemctl` child and the walk fail, the clocks answer. The
/// report still builds, each field `unavailable` with its reason, so the route's answer is the report, never a 0.
struct NoHostSources;

impl crate::footprint::FootprintSources for NoHostSources {
    fn read_file(&self, _: &Path) -> std::io::Result<String> {
        Err(std::io::Error::from(std::io::ErrorKind::NotFound))
    }
    fn systemctl_show(&self, _: &str, _: &[&str]) -> std::io::Result<String> {
        Err(std::io::Error::from(std::io::ErrorKind::NotFound))
    }
    fn dir_apparent_size(&self, _: &Path) -> Result<u64, &'static str> {
        Err("missing")
    }
    fn monotonic_ms(&self) -> Option<u64> {
        Some(5_000)
    }
    fn wall_unix_millis(&self) -> Option<u64> {
        Some(1_762_300_000_000)
    }
    fn path_exists(&self, _: &Path) -> bool {
        false
    }
}

/// `GET /v1/system/footprint` (EX-D0-11). DENY: no session is 401; the claim's restricted host-maintenance session is
/// 403 `AUZ_DENIED` with no report; a host without a footprint host is 503, never an empty report. ALLOW: the
/// node.admin session gets the footprint-report.v1 record (`nv-stxctl node footprint`'s request).
#[test]
fn footprint_needs_node_admin_and_serves_the_report() {
    use nv_stx_mgmt_api::footprint::FOOTPRINT_PATH;
    use nv_stx_mgmt_api::health::get_request;
    let (d, d2) = (tmp("fp"), tmp("fp-none"));
    let facts = nv_stx_package::PlatformFacts {
        deployment_profile: nv_stx_package::DeploymentProfile::GenericHost,
        host_class: Some("generic-x86_64-nvme".to_owned()),
        triple: "x86_64-unknown-linux-gnu".to_owned(),
        cpu_features: Vec::new(),
        glibc: "2.35".to_owned(),
        kernel: "6.8".to_owned(),
        os: "ubuntu-22.04".to_owned(),
        bsp: String::new(),
        doca: None,
        card: String::new(),
        installed_abis: std::collections::BTreeMap::new(),
        installed_dependencies: Vec::new(),
        vendor_linked_dependencies: Vec::new(),
    };
    let fp = crate::footprint::FootprintHost::start(Arc::new(NoHostSources), facts);
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(&d.0, *node(21).as_bytes()).unwrap(),
    ));
    let h = Arc::new(
        ClaimHost::open(j, node(21), 1_762_400_000_000)
            .unwrap()
            .0
            .with_footprint(Some(Arc::new(fp))),
    );
    let restricted = claim(&h, "admin");
    let token = login(&h, "admin");
    let ctl =
        |t: Option<&str>| get_request(FOOTPRINT_PATH, "node:7443", t, "nv-stxctl/test").unwrap();

    // DENY: no session
    let (status, _, body) = ask(&h, ctl(None).as_bytes());
    assert_eq!(
        (status, detail(&body)),
        (401, "AUZ_TOKEN_INVALID".to_owned())
    );
    // DENY: the restricted claim session
    let (status, _, body) = ask(&h, ctl(Some(&restricted)).as_bytes());
    assert_eq!(
        (status, detail(&body)),
        (403, "AUZ_DENIED".to_owned()),
        "{body}"
    );
    assert!(!body.contains("rss_bytes"), "no report: {body}");

    // ALLOW: node.admin gets the report
    let (status, head, body) = ask(&h, ctl(Some(&token)).as_bytes());
    assert_eq!(status, 200, "{body}");
    assert!(head.contains("content-type: application/json"), "{head}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["state"], "active_management", "{body}");
    assert_eq!(v["platform"]["os"], "ubuntu-22.04", "{body}");
    assert_eq!(v["rss_bytes"]["status"], "unavailable", "{body}");
    assert!(
        v["rss_bytes"]["reason"]
            .as_str()
            .is_some_and(|r| !r.is_empty()),
        "{body}"
    );

    // DENY: a host with no footprint host answers 503, never an empty report
    let bare = host(&d2.0, 22);
    claim(&bare, "admin");
    let t2 = login(&bare, "admin");
    let (status, _, body) = ask(&bare, ctl(Some(&t2)).as_bytes());
    assert_eq!(
        (status, detail(&body)),
        (503, "ERR_DEPENDENCY_UNAVAILABLE".to_owned()),
        "{body}"
    );
}

/// `GET /v1/system/nodes/{node_id}` (S1.6 S6-R7, self only). DENY: no session is 401; the claim's restricted
/// host-maintenance session is 403 `AUZ_DENIED` with no view; another node's ID, and a malformed one, are the router's
/// concealed 404 (no `detail_code`), the same answer as an unknown route, for the admin and the restricted session
/// alike. ALLOW: node.admin on this node's own ID gets the view, with the platform facts the packages store holds, or
/// `platform: null` and the reason on a host without them (`nv-stxctl node show`'s request).
#[test]
fn the_node_view_is_self_only_and_needs_node_admin() {
    use nv_stx_mgmt_api::health::get_request;
    use nv_stx_mgmt_api::node::{NODES_PATH, NodeView, PLATFORM_FACTS_UNAVAILABLE};
    let (d, d2) = (tmp("nodeview"), tmp("nodeview-bare"));
    let packages = d.0.join("packages");
    std::fs::create_dir_all(&packages).unwrap();
    let facts = nv_stx_package::PlatformFacts {
        deployment_profile: nv_stx_package::DeploymentProfile::GenericHost,
        host_class: Some("generic-x86_64-nvme".to_owned()),
        triple: "x86_64-unknown-linux-gnu".to_owned(),
        cpu_features: vec!["sse4_2".to_owned()],
        glibc: "2.35".to_owned(),
        kernel: "6.8".to_owned(),
        os: "ubuntu-22.04".to_owned(),
        bsp: String::new(),
        doca: None,
        card: String::new(),
        installed_abis: std::collections::BTreeMap::new(),
        installed_dependencies: Vec::new(),
        vendor_linked_dependencies: Vec::new(),
    };
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(&d.0.join("journal"), *node(31).as_bytes()).unwrap(),
    ));
    let store = super::super::package::PackageHost::open(
        &packages,
        d.0.join("no-trust-policy.json"),
        facts,
        1_762_400_000_000,
        Arc::clone(&j),
    )
    .unwrap();
    let h = Arc::new(
        ClaimHost::open(j, node(31), 1_762_400_000_000)
            .unwrap()
            .0
            .with_packages(Some(Arc::new(store))),
    );
    let restricted = claim(&h, "admin");
    let token = login(&h, "admin");
    let item = |id: &str| format!("{NODES_PATH}/{id}");
    let ctl = |target: &str, t: Option<&str>| {
        get_request(target, "node:7443", t, "nv-stxctl/test").unwrap()
    };
    let own = item(&node(31).to_text());

    // DENY: no session
    let (status, _, body) = ask(&h, ctl(&own, None).as_bytes());
    assert_eq!(
        (status, detail(&body)),
        (401, "AUZ_TOKEN_INVALID".to_owned())
    );
    // DENY: the restricted claim session on this node's own ID
    let (status, _, body) = ask(&h, ctl(&own, Some(&restricted)).as_bytes());
    assert_eq!(
        (status, detail(&body)),
        (403, "AUZ_DENIED".to_owned()),
        "{body}"
    );
    assert!(!body.contains("source_revision"), "no view: {body}");
    // DENY: another node's ID and a malformed one are the concealed 404, exactly an unknown route's answer
    let (unknown_status, _, unknown_body) =
        ask(&h, ctl("/v1/system/no-such-route", Some(&token)).as_bytes());
    assert_eq!(unknown_status, 404, "{unknown_body}");
    for other in [node(32).to_text(), "nd_".to_owned(), "x".to_owned()] {
        for t in [&token, &restricted] {
            let (status, _, body) = ask(&h, ctl(&item(&other), Some(t)).as_bytes());
            assert_eq!(status, 404, "{other}: {body}");
            assert!(json(&body).get("detail_code").is_none(), "{body}");
            assert_eq!(
                without_request_id(&body),
                without_request_id(&unknown_body),
                "{other}"
            );
        }
    }

    // ALLOW: node.admin on its own ID
    let (status, head, body) = ask(&h, ctl(&own, Some(&token)).as_bytes());
    assert_eq!(status, 200, "{body}");
    assert!(head.contains("content-type: application/json"), "{head}");
    let v: NodeView = serde_json::from_str(&body).unwrap();
    assert_eq!(v.node_id, node(31).to_text());
    assert_eq!(json(&body)["authority_scope"], "node");
    assert_eq!(v.core.version, env!("CARGO_PKG_VERSION"));
    assert_eq!(v.core.source_revision, crate::build_info::SOURCE_REVISION);
    assert_eq!(v.core.build_profile, crate::build_info::BUILD_PROFILE);
    let p = v.platform.as_ref().expect("the packages store's facts");
    assert_eq!(
        (
            p.deployment_profile.as_str(),
            p.host_class.as_deref(),
            p.triple.as_str(),
            p.os.as_str(),
            p.kernel.as_str(),
            p.glibc.as_str()
        ),
        (
            "generic-host",
            Some("generic-x86_64-nvme"),
            "x86_64-unknown-linux-gnu",
            "ubuntu-22.04",
            "6.8",
            "2.35"
        )
    );
    assert_eq!((&p.card, &p.bsp, &p.doca), (&None, &None, &None));
    assert!(!body.contains("sse4_2"), "no CPU features: {body}");
    assert_eq!(v.platform_unavailable_reason, None);
    assert_eq!(
        (
            v.development.mode.as_str(),
            v.development.development_epoch.as_str()
        ),
        ("production", "1")
    );
    let roles: Vec<_> = v
        .roles
        .iter()
        .map(|r| (r.role.as_str(), r.assigned))
        .collect();
    assert_eq!(roles, [("lb", false), ("storage", false), ("kms", false)]);
    assert_eq!(v.installed_count, 0);
    assert_eq!(v.links.footprint, "/v1/system/footprint");

    // ALLOW: a host without platform facts says so, never an invented platform
    let bare = host(&d2.0, 33);
    claim(&bare, "admin");
    let t2 = login(&bare, "admin");
    let (status, _, body) = ask(&bare, ctl(&item(&node(33).to_text()), Some(&t2)).as_bytes());
    assert_eq!(status, 200, "{body}");
    let v: NodeView = serde_json::from_str(&body).unwrap();
    assert!(
        v.platform.is_none() && json(&body)["platform"].is_null(),
        "{body}"
    );
    assert_eq!(
        v.platform_unavailable_reason.as_deref(),
        Some(PLATFORM_FACTS_UNAVAILABLE)
    );
}

/// `GET /v1/system/nodes/{node_id}/resource-ownership` (SEAM-17 §3.12, SEAM-26 §3.26 view v1, self only), as
/// `nv-stxctl node ownership list` sends it. DENY: no session is 401; the claim's restricted session is 403
/// `AUZ_DENIED` (the roles route's code) with no body; another node's ID and a malformed one are the concealed 404,
/// body-equal to an unknown route's; a host with no registry is 503, never an empty list. ALLOW: node.admin on this
/// node's own ID gets exactly the M0 baseline's view with `ETag: "<registry_generation>"`.
#[test]
fn the_node_resource_ownership_is_self_only_and_needs_node_admin() {
    use nv_stx_mgmt_api::health::get_request;
    use nv_stx_mgmt_api::ownership::resource_ownership_path;
    use nv_stx_platform::ownership::{Registry, RegistryGuard, m0_baseline};
    let (d, d2) = (tmp("ownership"), tmp("ownership-none"));
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(&d.0, *node(43).as_bytes()).unwrap(),
    ));
    let registry = Arc::new(RegistryGuard::new(Registry::with_records(m0_baseline())));
    let h = Arc::new(
        ClaimHost::open(j, node(43), 1_762_400_000_000)
            .unwrap()
            .0
            .with_ownership(Some(Arc::clone(&registry))),
    );
    let restricted = claim(&h, "admin");
    let token = login(&h, "admin");
    let ctl = |target: &str, t: Option<&str>| {
        get_request(target, "node:7443", t, "nv-stxctl/test").unwrap()
    };
    let (unknown_status, _, unknown_body) =
        ask(&h, ctl("/v1/system/no-such-route", Some(&token)).as_bytes());
    assert_eq!(unknown_status, 404, "{unknown_body}");
    let own = node(43).to_text();
    let path = resource_ownership_path(&own);

    // DENY: no session
    let (status, _, body) = ask(&h, ctl(&path, None).as_bytes());
    assert_eq!(
        (status, detail(&body)),
        (401, "AUZ_TOKEN_INVALID".to_owned())
    );
    // DENY: the restricted claim session on this node's own ID, the code the roles route gives
    let (status, _, body) = ask(&h, ctl(&path, Some(&restricted)).as_bytes());
    assert_eq!(
        (status, detail(&body)),
        (403, "AUZ_DENIED".to_owned()),
        "{body}"
    );
    assert!(!body.contains("clock-servo"), "no body: {body}");
    // DENY: another node's ID and a malformed one are the concealed 404, for either session
    for other in [node(44).to_text(), "nd_".to_owned(), "x".to_owned()] {
        for t in [&token, &restricted] {
            let target = resource_ownership_path(&other);
            let (status, _, body) = ask(&h, ctl(&target, Some(t)).as_bytes());
            assert_eq!(status, 404, "{other}: {body}");
            assert!(json(&body).get("detail_code").is_none(), "{body}");
            assert_eq!(
                without_request_id(&body),
                without_request_id(&unknown_body),
                "{other}"
            );
        }
    }

    // ALLOW: node.admin on its own ID gets the M0 baseline, exactly, with the generation as the entity tag
    let (status, head, body) = ask(&h, ctl(&path, Some(&token)).as_bytes());
    assert_eq!(status, 200, "{body}");
    assert!(head.contains("content-type: application/json"), "{head}");
    let generation = registry.snapshot().registry_generation;
    assert_eq!(generation, 1);
    assert!(head.contains("etag: \"1\"\r\n"), "{head}");
    assert_eq!(
        json(&body),
        serde_json::json!({
            "node_id": own,
            "registry_generation": "1",
            "owners": [{"owner_id": "1", "name": "nv-stx"}, {"owner_id": "3", "name": "platform-os"}],
            "records": [{
                "kind": "clock-servo",
                "resource": "system",
                "generation": "1",
                "state": "assigned",
                "owner_id": "3",
                "delegations": [{"delegate_id": "1", "rights": "observe", "active": true}]
            }]
        })
    );

    // DENY: a host with no registry answers 503, never an empty list
    let bare = host(&d2.0, 45);
    claim(&bare, "admin");
    let t2 = login(&bare, "admin");
    let bare_path = resource_ownership_path(&node(45).to_text());
    let (status, _, body) = ask(&bare, ctl(&bare_path, Some(&t2)).as_bytes());
    assert_eq!(
        (status, detail(&body)),
        (503, "ERR_DEPENDENCY_UNAVAILABLE".to_owned()),
        "{body}"
    );
    assert!(!body.contains("records"), "{body}");
}

/// The ownership view v1's wire words are pinned (a rename fails here), and the view orders records by the wire text,
/// lists every owner a record or a delegation names by number, never 0, and names only the well-known owners.
#[test]
fn the_ownership_view_words_and_order_are_pinned() {
    use nv_stx_mgmt_api::ownership::{RIGHTS_WORDS, STATE_WORDS};
    use nv_stx_platform::ownership::{
        DelegatedRights as R, Delegation, OwnerId, OwnershipState as S, PlatformResourceKind as K,
        RegistrySnapshot, ResourceId, ResourceOwnershipRecord,
    };
    let states = [
        S::Unassigned,
        S::Assigned,
        S::Disputed,
        S::OwnerUnavailable,
        S::Releasing,
        S::Retired,
    ]
    .map(super::ownership_state_word);
    assert_eq!(
        states,
        [
            "unassigned",
            "assigned",
            "disputed",
            "owner_unavailable",
            "releasing",
            "retired"
        ]
    );
    assert_eq!(states, STATE_WORDS);
    let rights = [R::Observe, R::Use, R::Own].map(super::delegated_rights_word);
    assert_eq!(rights, ["observe", "use", "own"]);
    assert_eq!(rights, RIGHTS_WORDS);

    let rec = |kind, res: &str, state, owner, delegations| ResourceOwnershipRecord {
        kind,
        resource: ResourceId::new(res).unwrap(),
        generation: 3,
        state,
        owner,
        delegations,
        qualification_eligible: true,
    };
    let snap = RegistrySnapshot {
        registry_generation: 18_446_744_073_709_551_615,
        // deliberately out of wire order
        records: vec![
            rec(K::WritableDisk, "nvme1n1", S::Assigned, OwnerId(10), vec![]),
            rec(
                K::WritableDisk,
                "nvme0n1",
                S::Unassigned,
                OwnerId::NONE,
                vec![],
            ),
            rec(
                K::StorageController,
                "nvme0",
                S::Assigned,
                OwnerId(9),
                vec![Delegation {
                    delegate: OwnerId::NVSTX,
                    rights: R::Use,
                    active: false,
                }],
            ),
        ],
    };
    let v = super::ownership_view("nd_x".to_owned(), &snap);
    assert_eq!(v.registry_generation, "18446744073709551615");
    let order: Vec<_> = v
        .records
        .iter()
        .map(|r| (r.kind.as_str(), r.resource.as_str(), r.owner_id.as_str()))
        .collect();
    assert_eq!(
        order,
        [
            ("storage-controller", "nvme0", "9"),
            ("writable-disk", "nvme0n1", "0"),
            ("writable-disk", "nvme1n1", "10")
        ]
    );
    let owners: Vec<_> = v
        .owners
        .iter()
        .map(|o| (o.owner_id.as_str(), o.name.as_deref()))
        .collect();
    // ascending by number (9 before 10), 0 never listed, unknown owners unnamed
    assert_eq!(owners, [("1", Some("nv-stx")), ("9", None), ("10", None)]);
    assert_eq!(
        serde_json::to_value(&v.records[0].delegations).unwrap(),
        serde_json::json!([{"delegate_id": "1", "rights": "use", "active": false}])
    );
}

/// The member names of the JSON object `v`, sorted, and `members` sorted: a set-equality pair.
fn member_sets(v: &serde_json::Value, members: &[&str]) -> (Vec<String>, Vec<String>) {
    let mut got: Vec<String> = v
        .as_object()
        .unwrap_or_else(|| panic!("not an object: {v}"))
        .keys()
        .cloned()
        .collect();
    got.sort_unstable();
    let mut want: Vec<String> = members.iter().map(|m| (*m).to_owned()).collect();
    want.sort_unstable();
    (got, want)
}

/// The ownership view the agent emits has exactly the v1 members of `nv_stx_mgmt_api::ownership`, at every level
/// (top, every owner, every record, every delegation): nothing extra, nothing missing.
#[test]
fn the_ownership_view_emits_exactly_its_members() {
    use nv_stx_mgmt_api::ownership::{DELEGATION_MEMBERS, MEMBERS, OWNER_MEMBERS, RECORD_MEMBERS};
    use nv_stx_platform::ownership::{
        DelegatedRights as R, Delegation, OwnerId, OwnershipState as S, PlatformResourceKind as K,
        RegistrySnapshot, ResourceId, ResourceOwnershipRecord,
    };
    let snap = RegistrySnapshot {
        registry_generation: 5,
        records: vec![
            ResourceOwnershipRecord {
                kind: K::StorageController,
                resource: ResourceId::new("nvme0").unwrap(),
                generation: 3,
                state: S::Assigned,
                owner: OwnerId(9),
                delegations: vec![Delegation {
                    delegate: OwnerId::NVSTX,
                    rights: R::Observe,
                    active: true,
                }],
                qualification_eligible: true,
            },
            ResourceOwnershipRecord {
                kind: K::WritableDisk,
                resource: ResourceId::new("nvme0n1").unwrap(),
                generation: 1,
                state: S::Unassigned,
                owner: OwnerId::NONE,
                delegations: vec![],
                qualification_eligible: false,
            },
        ],
    };
    let v = serde_json::to_value(super::ownership_view("nd_x".to_owned(), &snap)).unwrap();
    let (got, want) = member_sets(&v, &MEMBERS);
    assert_eq!(got, want, "exactly the v1 members");
    let owners = v["owners"].as_array().unwrap();
    let records = v["records"].as_array().unwrap();
    assert!(!owners.is_empty() && records.len() == 2, "{v}");
    for o in owners {
        let (got, want) = member_sets(o, &OWNER_MEMBERS);
        assert_eq!(got, want, "exactly the owner members");
    }
    let mut delegations = 0;
    for r in records {
        let (got, want) = member_sets(r, &RECORD_MEMBERS);
        assert_eq!(got, want, "exactly the record members");
        for d in r["delegations"].as_array().unwrap() {
            delegations += 1;
            let (got, want) = member_sets(d, &DELEGATION_MEMBERS);
            assert_eq!(got, want, "exactly the delegation members");
        }
    }
    assert_eq!(delegations, 1, "{v}");
}

/// node.toml's `[topology]` with the given tags set (melbourne-dc1, rack-07, storage-server-012, feed-a-b).
fn topology_source(site: bool, rack: bool, server: bool, power: bool) -> local::NodeTopologySource {
    let s = |on: bool, v: &str| on.then(|| v.to_owned());
    local::NodeTopologySource {
        instance_label: "bf-instance-017".to_owned(),
        deployment_profile: nv_stx_package::DeploymentProfile::Bluefield,
        tags: nv_stx_config::bootstrap::Topology {
            site: s(site, "melbourne-dc1"),
            rack: s(rack, "rack-07"),
            server: s(server, "storage-server-012"),
            power_domain: s(power, "feed-a-b"),
        },
    }
}

/// `GET /v1/system/nodes/{node_id}/topology` (SEAM-17 §3.12, SEAM-11 §3.6 view v1, self only), as `nv-stxctl node
/// topology show` sends it. DENY: no session is 401; the claim's restricted session is 403 `AUZ_DENIED` with no body;
/// another node's ID, `nd_` and `x` are the concealed 404, body-equal to an unknown route's; a host with no node
/// configuration is 503, never invented tags. ALLOW: node.admin on this node's own ID gets exactly node.toml's label and
/// tags, with no entity tag: all four tags unvalidated; rack and power_domain unset missing `["rack"]`; only
/// power_domain unset still unvalidated.
#[test]
fn the_node_topology_is_self_only_and_needs_node_admin() {
    use nv_stx_mgmt_api::health::get_request;
    use nv_stx_mgmt_api::topology::topology_path;
    let (d, d2) = (tmp("topology"), tmp("topology-none"));
    let open = |dir: &std::path::Path, n: u8, src: Option<local::NodeTopologySource>| {
        let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
            Store::open_settled(dir, *node(n).as_bytes()).unwrap(),
        ));
        Arc::new(
            ClaimHost::open(j, node(n), 1_762_400_000_000)
                .unwrap()
                .0
                .with_topology(src),
        )
    };
    let ctl = |target: &str, t: Option<&str>| {
        get_request(target, "node:7443", t, "nv-stxctl/test").unwrap()
    };
    let expect = |own: &str, rack: Option<&str>, power: Option<&str>, status: serde_json::Value| {
        serde_json::json!({
            "node_id": own,
            "authority_scope": "node",
            "instance_label": "bf-instance-017",
            "deployment_profile": "bluefield",
            "tags": {"site": "melbourne-dc1", "rack": rack, "server": "storage-server-012", "power_domain": power},
            "tag_status": status,
            "tag_source": "node_config"
        })
    };
    let h = open(&d.0, 46, Some(topology_source(true, true, true, true)));
    let restricted = claim(&h, "admin");
    let token = login(&h, "admin");
    let (unknown_status, _, unknown_body) =
        ask(&h, ctl("/v1/system/no-such-route", Some(&token)).as_bytes());
    assert_eq!(unknown_status, 404, "{unknown_body}");
    let own = node(46).to_text();
    let path = topology_path(&own);

    // DENY: no session
    let (status, _, body) = ask(&h, ctl(&path, None).as_bytes());
    assert_eq!(
        (status, detail(&body)),
        (401, "AUZ_TOKEN_INVALID".to_owned())
    );
    // DENY: the restricted claim session on this node's own ID
    let (status, _, body) = ask(&h, ctl(&path, Some(&restricted)).as_bytes());
    assert_eq!(
        (status, detail(&body)),
        (403, "AUZ_DENIED".to_owned()),
        "{body}"
    );
    assert!(!body.contains("melbourne"), "no body: {body}");
    // DENY: another node's ID and malformed ones are the concealed 404, for either session
    for other in [node(47).to_text(), "nd_".to_owned(), "x".to_owned()] {
        for t in [&token, &restricted] {
            let (status, _, body) = ask(&h, ctl(&topology_path(&other), Some(t)).as_bytes());
            assert_eq!(status, 404, "{other}: {body}");
            assert!(json(&body).get("detail_code").is_none(), "{body}");
            assert_eq!(
                without_request_id(&body),
                without_request_id(&unknown_body),
                "{other}"
            );
        }
    }

    // ALLOW (a): all four tags set, unvalidated, no entity tag
    let (status, head, body) = ask(&h, ctl(&path, Some(&token)).as_bytes());
    assert_eq!(status, 200, "{body}");
    assert!(head.contains("content-type: application/json"), "{head}");
    assert!(!head.contains("etag:"), "{head}");
    assert_eq!(
        json(&body),
        expect(
            &own,
            Some("rack-07"),
            Some("feed-a-b"),
            serde_json::json!({"state": "unvalidated"})
        )
    );

    // ALLOW (b): rack and power_domain unset: missing ["rack"], power_domain null
    // ALLOW (c): only power_domain unset: still unvalidated (§3.6 step 1 is site, rack and server)
    for (n, src, rack, status_json) in [
        (
            48,
            topology_source(true, false, true, false),
            None,
            serde_json::json!({"state": "missing", "fields": ["rack"]}),
        ),
        (
            49,
            topology_source(true, true, true, false),
            Some("rack-07"),
            serde_json::json!({"state": "unvalidated"}),
        ),
    ] {
        let dir = tmp(&format!("topology-{n}"));
        let hn = open(&dir.0, n, Some(src));
        claim(&hn, "admin");
        let tn = login(&hn, "admin");
        let own_n = node(n).to_text();
        let (status, _, body) = ask(&hn, ctl(&topology_path(&own_n), Some(&tn)).as_bytes());
        assert_eq!(status, 200, "{body}");
        assert_eq!(json(&body), expect(&own_n, rack, None, status_json));
    }

    // DENY: a host with no node configuration answers 503, never invented tags
    let bare = open(&d2.0, 45, None);
    claim(&bare, "admin");
    let t2 = login(&bare, "admin");
    let (status, _, body) = ask(
        &bare,
        ctl(&topology_path(&node(45).to_text()), Some(&t2)).as_bytes(),
    );
    assert_eq!(
        (status, detail(&body)),
        (503, "ERR_DEPENDENCY_UNAVAILABLE".to_owned()),
        "{body}"
    );
    assert!(!body.contains("tags"), "{body}");
}

/// The topology view v1's words are pinned (a rename fails here): the emitted and reserved state words, the emitted
/// and reserved source words, and the order `fields` lists the unset tags in.
#[test]
fn the_topology_words_and_field_order_are_pinned() {
    use nv_stx_mgmt_api::topology::{
        EMITTED_STATE_WORDS, REQUIRED_TAG_FIELDS, RESERVED_SOURCE_WORDS, RESERVED_STATE_WORDS,
        SOURCE_NODE_CONFIG,
    };
    assert_eq!(EMITTED_STATE_WORDS, ["missing", "unvalidated"]);
    assert_eq!(RESERVED_STATE_WORDS, ["valid", "conflicting"]);
    assert_eq!(SOURCE_NODE_CONFIG, "node_config");
    assert_eq!(
        RESERVED_SOURCE_WORDS,
        [
            "operator_edit",
            "operator_inventory",
            "enrollment",
            "fleet_advice"
        ]
    );
    assert_eq!(REQUIRED_TAG_FIELDS, ["site", "rack", "server"]);
    let view = |s| serde_json::to_value(super::topology_view("nd_x".to_owned(), &s)).unwrap();
    let none = view(topology_source(false, false, false, false));
    assert_eq!(
        none["tag_status"],
        serde_json::json!({"state": "missing", "fields": ["site", "rack", "server"]})
    );
    assert_eq!(none["tag_source"], "node_config");
    assert_eq!(
        none["tags"],
        serde_json::json!({"site": null, "rack": null, "server": null, "power_domain": null})
    );
    let mut generic = topology_source(true, true, false, true);
    generic.deployment_profile = nv_stx_package::DeploymentProfile::GenericHost;
    let v = view(generic);
    assert_eq!(v["deployment_profile"], "generic-host");
    assert_eq!(
        v["tag_status"],
        serde_json::json!({"state": "missing", "fields": ["server"]})
    );
    // the reserved words are never emitted
    for word in RESERVED_STATE_WORDS.iter().chain(&RESERVED_SOURCE_WORDS) {
        assert!(!v.to_string().contains(&format!("\"{word}\"")), "{word}");
        assert!(!none.to_string().contains(&format!("\"{word}\"")), "{word}");
    }
}

/// The topology view the agent emits has exactly the v1 members of `nv_stx_mgmt_api::topology`, at every level: the
/// top, `tags` (every tag present, null when unset) and `tag_status` (`fields` only when tags are missing).
#[test]
fn the_topology_view_emits_exactly_its_members() {
    use nv_stx_mgmt_api::topology::{MEMBERS, TAG_STATUS_MEMBERS, TAGS_MEMBERS};
    let view = |s| serde_json::to_value(super::topology_view("nd_x".to_owned(), &s)).unwrap();
    for (src, status_members) in [
        (
            topology_source(true, true, true, true),
            &TAG_STATUS_MEMBERS[..1],
        ),
        (
            topology_source(false, false, false, false),
            &TAG_STATUS_MEMBERS[..],
        ),
        (
            topology_source(true, false, true, false),
            &TAG_STATUS_MEMBERS[..],
        ),
    ] {
        let v = view(src);
        let (got, want) = member_sets(&v, &MEMBERS);
        assert_eq!(got, want, "exactly the v1 members: {v}");
        let (got, want) = member_sets(&v["tags"], &TAGS_MEMBERS);
        assert_eq!(got, want, "exactly the tags members: {v}");
        let (got, want) = member_sets(&v["tag_status"], status_members);
        assert_eq!(got, want, "exactly the tag_status members: {v}");
    }
}

/// node.toml's `[resources]`: `<preset>@<revision>` and the two budgets in bytes.
fn resources(
    preset: &str,
    revision: u32,
    state: u64,
    staging: u64,
) -> nv_stx_config::bootstrap::Resources {
    nv_stx_config::bootstrap::Resources {
        preset: nv_stx_config::bootstrap::PresetRef {
            name: preset.to_owned(),
            revision: std::num::NonZeroU32::new(revision).unwrap(),
        },
        state_budget_bytes: std::num::NonZeroU64::new(state).unwrap(),
        staging_budget_bytes: std::num::NonZeroU64::new(staging).unwrap(),
    }
}

/// `GET /v1/system/nodes/{node_id}/resource-policy` (SEAM-17 §3.12, SEAM-19 §3.10 view v1, self only), as `nv-stxctl
/// node resource-policy get` sends it. DENY: no session is 401; the claim's restricted session is 403 `AUZ_DENIED` with
/// no body; another node's ID, `nd_` and `x` are the concealed 404, body-equal to an unknown route's. Guard order: on a
/// host with no node configuration the restricted session is still 403 and a foreign ID still 404, never 503, so the
/// 503 tells only node.admin that configuration is missing. ALLOW: node.admin on this node's own ID gets exactly the
/// preset and budgets, with `policy_revision` null and no entity tag. No configuration: 503.
#[test]
fn the_node_resource_policy_is_self_only_and_needs_node_admin() {
    use nv_stx_mgmt_api::health::get_request;
    use nv_stx_mgmt_api::resource_policy::resource_policy_path;
    let (d, d2) = (tmp("rpol"), tmp("rpol-none"));
    let open = |dir: &std::path::Path, n: u8, r: Option<nv_stx_config::bootstrap::Resources>| {
        let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
            Store::open_settled(dir, *node(n).as_bytes()).unwrap(),
        ));
        Arc::new(
            ClaimHost::open(j, node(n), 1_762_400_000_000)
                .unwrap()
                .0
                .with_resource_policy(r),
        )
    };
    let ctl = |target: &str, t: Option<&str>| {
        get_request(target, "node:7443", t, "nv-stxctl/test").unwrap()
    };
    let h = open(
        &d.0,
        46,
        Some(resources("empty-core", 2, 1_073_741_824, 4_294_967_296)),
    );
    let restricted = claim(&h, "admin");
    let token = login(&h, "admin");
    let (unknown_status, _, unknown_body) =
        ask(&h, ctl("/v1/system/no-such-route", Some(&token)).as_bytes());
    assert_eq!(unknown_status, 404, "{unknown_body}");
    let own = node(46).to_text();
    let path = resource_policy_path(&own);

    // DENY: no session
    let (status, _, body) = ask(&h, ctl(&path, None).as_bytes());
    assert_eq!(
        (status, detail(&body)),
        (401, "AUZ_TOKEN_INVALID".to_owned())
    );
    // DENY: the restricted claim session on this node's own ID
    let (status, _, body) = ask(&h, ctl(&path, Some(&restricted)).as_bytes());
    assert_eq!(
        (status, detail(&body)),
        (403, "AUZ_DENIED".to_owned()),
        "{body}"
    );
    assert!(!body.contains("empty-core"), "no body: {body}");
    // DENY: another node's ID and malformed ones are the concealed 404, for either session
    for other in [node(47).to_text(), "nd_".to_owned(), "x".to_owned()] {
        for t in [&token, &restricted] {
            let (status, _, body) = ask(&h, ctl(&resource_policy_path(&other), Some(t)).as_bytes());
            assert_eq!(status, 404, "{other}: {body}");
            assert!(json(&body).get("detail_code").is_none(), "{body}");
            assert_eq!(
                without_request_id(&body),
                without_request_id(&unknown_body),
                "{other}"
            );
        }
    }

    // ALLOW: exactly the v1 members, policy_revision null, no entity tag; the declared 4 GiB at top level, the 2 GiB
    // the agent enforces under `enforced`, and the state budget not enforced (null)
    let (status, head, body) = ask(&h, ctl(&path, Some(&token)).as_bytes());
    assert_eq!(status, 200, "{body}");
    assert!(head.contains("content-type: application/json"), "{head}");
    assert!(!head.to_ascii_lowercase().contains("etag"), "{head}");
    assert_eq!(
        json(&body),
        serde_json::json!({
            "node_id": own,
            "authority_scope": "node",
            "source": "node_config",
            "policy_revision": null,
            "preset": "empty-core@2",
            "state_budget_bytes": "1073741824",
            "staging_budget_bytes": "4294967296",
            "enforced": {
                "staging_budget_bytes": "2147483648",
                "state_budget_bytes": null
            }
        })
    );

    // a host with no node configuration: the guards still run first, then 503 for node.admin only
    let bare = open(&d2.0, 45, None);
    let bare_restricted = claim(&bare, "admin");
    let t2 = login(&bare, "admin");
    let bare_path = resource_policy_path(&node(45).to_text());
    let (status, _, body) = ask(&bare, ctl(&bare_path, Some(&bare_restricted)).as_bytes());
    assert_eq!(
        (status, detail(&body)),
        (403, "AUZ_DENIED".to_owned()),
        "never 503 before node.admin: {body}"
    );
    for other in [node(47).to_text(), "nd_".to_owned(), "x".to_owned()] {
        for t in [&t2, &bare_restricted] {
            let (status, _, body) = ask(
                &bare,
                ctl(&resource_policy_path(&other), Some(t)).as_bytes(),
            );
            assert_eq!(status, 404, "never 503 for a foreign ID: {other}: {body}");
        }
    }
    let (status, _, body) = ask(&bare, ctl(&bare_path, Some(&t2)).as_bytes());
    assert_eq!(
        (status, detail(&body)),
        (503, "ERR_DEPENDENCY_UNAVAILABLE".to_owned()),
        "{body}"
    );
    assert!(!body.contains("budget"), "{body}");
}

/// The resource policy view v1's words and exact member set are pinned (a rename fails here), the budgets are exact
/// decimal integers, and the reserved source `journal` is never emitted.
#[test]
fn the_resource_policy_words_and_members_are_pinned() {
    use nv_stx_mgmt_api::resource_policy::{MEMBERS, RESERVED_SOURCE_WORDS, SOURCE_NODE_CONFIG};
    assert_eq!(SOURCE_NODE_CONFIG, "node_config");
    assert_eq!(RESERVED_SOURCE_WORDS, ["journal"]);
    assert_eq!(
        MEMBERS,
        [
            "node_id",
            "authority_scope",
            "source",
            "policy_revision",
            "preset",
            "state_budget_bytes",
            "staging_budget_bytes",
            "enforced"
        ]
    );
    let v = serde_json::to_value(super::resource_policy_view(
        "nd_x".to_owned(),
        &resources("rack-dense", 7, 1, u64::MAX),
    ))
    .unwrap();
    let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    let mut want = MEMBERS.to_vec();
    want.sort_unstable();
    assert_eq!(keys, want, "exactly the v1 members");
    assert_eq!(v["preset"], "rack-dense@7");
    assert_eq!(v["state_budget_bytes"], "1");
    assert_eq!(v["staging_budget_bytes"], "18446744073709551615");
    assert_eq!(v["enforced"]["staging_budget_bytes"], "2147483648");
    assert!(v["policy_revision"].is_null());
    for word in RESERVED_SOURCE_WORDS {
        assert!(!v.to_string().contains(&format!("\"{word}\"")), "{word}");
    }
}

/// The view's top level is the declared node.toml budget and `enforced.staging_budget_bytes` is exactly
/// `package::effective_staging_budget` of it, the function upload create, the reservation sum and `DirSink` use: a
/// declared 4 GiB shows 4 GiB at top level and 2 GiB enforced; at or under 2 GiB the two agree. The state budget is not
/// enforced: `enforced.state_budget_bytes` is present and JSON null, never omitted.
#[test]
fn the_resource_policy_reports_declared_and_enforced_budgets() {
    use std::num::NonZeroU64;
    const MIB: u64 = 1024 * 1024;
    for (configured, enforced) in [
        (4 * 1024 * MIB, 2 * 1024 * MIB),
        (2 * 1024 * MIB + 1, 2 * 1024 * MIB),
        (2 * 1024 * MIB, 2 * 1024 * MIB),
        (MIB, MIB),
    ] {
        let v = serde_json::to_value(super::resource_policy_view(
            "nd_x".to_owned(),
            &resources("empty-core", 2, 16 * MIB, configured),
        ))
        .unwrap();
        // pin (i): declared at top level, the enforcing function's value under `enforced`
        assert_eq!(v["staging_budget_bytes"], configured.to_string());
        assert_eq!(
            v["enforced"]["staging_budget_bytes"],
            super::super::package::effective_staging_budget(NonZeroU64::new(configured).unwrap())
                .to_string(),
            "{configured}"
        );
        assert_eq!(
            v["enforced"]["staging_budget_bytes"],
            enforced.to_string(),
            "{configured}"
        );
        // pin (ii): the state budget is not enforced, null and present
        assert_eq!(v["state_budget_bytes"], (16 * MIB).to_string());
        let e = v["enforced"].as_object().unwrap();
        assert!(e.contains_key("state_budget_bytes"), "{v}");
        assert!(e["state_budget_bytes"].is_null(), "{v}");
        assert!(
            v.to_string().contains(r#""state_budget_bytes":null"#),
            "{v}"
        );
    }
}

/// The view serves the values the agent applies: a node.toml without `[resources]` budget keys, parsed through the real
/// `nv_stx_config::bootstrap` path, gives the parser's L0 defaults (`bootstrap::DEFAULT_STATE_BUDGET_BYTES`, 16 MiB,
/// and `bootstrap::DEFAULT_STAGING_BUDGET_BYTES`, 2 GiB; SEAM-19 §3.10) and its default preset `empty-core@2`, never
/// `0` and never an absent member. A file that sets them is served as written.
#[test]
fn the_resource_policy_serves_the_parser_defaults() {
    use nv_stx_config::bootstrap::{
        DEFAULT_STAGING_BUDGET_BYTES, DEFAULT_STATE_BUDGET_BYTES, NodeBootstrap,
    };
    let base = "schema = \"nv-stx.node-bootstrap.v1\"\ninstance_id = \"bf-1\"\n\
                [management]\nbind = [\"10.9.1.2:7443\"]\ninterface = \"oob_net0\"\n";
    let view = |text: &str| {
        let parsed = NodeBootstrap::parse(text).unwrap();
        serde_json::to_value(super::resource_policy_view(
            "nd_x".to_owned(),
            &parsed.resources,
        ))
        .unwrap()
    };
    for text in [base.to_owned(), format!("{base}[resources]\n")] {
        let v = view(&text);
        assert_eq!(v["preset"], "empty-core@2", "{text}");
        assert_eq!(
            v["state_budget_bytes"],
            DEFAULT_STATE_BUDGET_BYTES.to_string(),
            "{text}"
        );
        assert_eq!(
            v["staging_budget_bytes"],
            DEFAULT_STAGING_BUDGET_BYTES.to_string(),
            "{text}"
        );
        assert_eq!(v["state_budget_bytes"], "16777216");
        assert_eq!(v["staging_budget_bytes"], "2147483648");
    }
    let set = view(&format!(
        "{base}[resources]\nstate_budget_bytes = 1073741824\nstaging_budget_bytes = 4294967296\n"
    ));
    assert_eq!(set["state_budget_bytes"], "1073741824");
    assert_eq!(set["staging_budget_bytes"], "4294967296");
}

/// `GET /v1/system/nodes/{node_id}/roles` and `.../services` (S1.6 S6-R11, self only), each as `nv-stxctl node roles`
/// and `node services` send it. DENY: no session is 401; the claim's restricted session is 403 `AUZ_DENIED` with no
/// body; another node's ID and a malformed one are the concealed 404, body-equal to an unknown route's, for the admin
/// and the restricted session alike. ALLOW: node.admin on this node's own ID gets the roles (lb, storage, kms
/// unassigned and not ready, exactly readiness's list) and the services (the agent running, the role services not
/// installed, each with its unit).
#[test]
fn the_node_roles_and_services_are_self_only_and_need_node_admin() {
    use nv_stx_mgmt_api::health::get_request;
    use nv_stx_mgmt_api::node::{NodeRoles, NodeServices, roles_path, services_path};
    let d = tmp("noderoles");
    let h = host(&d.0, 41);
    let restricted = claim(&h, "admin");
    let token = login(&h, "admin");
    let ctl = |target: &str, t: Option<&str>| {
        get_request(target, "node:7443", t, "nv-stxctl/test").unwrap()
    };
    let (unknown_status, _, unknown_body) =
        ask(&h, ctl("/v1/system/no-such-route", Some(&token)).as_bytes());
    assert_eq!(unknown_status, 404, "{unknown_body}");
    let own = node(41).to_text();
    for (path, leak) in [
        (roles_path as fn(&str) -> String, "\"roles\""),
        (services_path, "\"services\""),
    ] {
        // DENY: no session
        let (status, _, body) = ask(&h, ctl(&path(&own), None).as_bytes());
        assert_eq!(
            (status, detail(&body)),
            (401, "AUZ_TOKEN_INVALID".to_owned()),
            "{}",
            path(&own)
        );
        // DENY: the restricted claim session on this node's own ID
        let (status, _, body) = ask(&h, ctl(&path(&own), Some(&restricted)).as_bytes());
        assert_eq!(
            (status, detail(&body)),
            (403, "AUZ_DENIED".to_owned()),
            "{body}"
        );
        assert!(!body.contains(leak), "no body: {body}");
        // DENY: another node's ID and a malformed one are the concealed 404
        for other in [node(42).to_text(), "nd_".to_owned(), "x".to_owned()] {
            for t in [&token, &restricted] {
                let (status, _, body) = ask(&h, ctl(&path(&other), Some(t)).as_bytes());
                assert_eq!(status, 404, "{other}: {body}");
                assert!(json(&body).get("detail_code").is_none(), "{body}");
                assert_eq!(
                    without_request_id(&body),
                    without_request_id(&unknown_body),
                    "{other}"
                );
            }
        }
    }

    // ALLOW: node.admin on its own ID
    let (status, head, body) = ask(&h, ctl(&roles_path(&own), Some(&token)).as_bytes());
    assert_eq!(status, 200, "{body}");
    assert!(head.contains("content-type: application/json"), "{head}");
    let roles: NodeRoles = serde_json::from_str(&body).unwrap();
    assert_eq!(roles.node_id, own);
    let got: Vec<_> = roles
        .roles
        .iter()
        .map(|r| (r.role.as_str(), r.assigned, r.ready))
        .collect();
    assert_eq!(
        got,
        [
            ("lb", false, false),
            ("storage", false, false),
            ("kms", false, false)
        ]
    );
    // the same list readiness reports (one source)
    let (_, _, ready) = ask(&h, ctl(READINESS_PATH, Some(&token)).as_bytes());
    assert_eq!(json(&ready)["roles"], json(&body)["roles"]);

    let (status, _, body) = ask(&h, ctl(&services_path(&own), Some(&token)).as_bytes());
    assert_eq!(status, 200, "{body}");
    let services: NodeServices = serde_json::from_str(&body).unwrap();
    assert_eq!(services.node_id, own);
    let got: Vec<_> = services
        .services
        .iter()
        .map(|s| (s.service.as_str(), s.unit.as_str(), s.state.as_str()))
        .collect();
    assert_eq!(
        got,
        [
            ("nv-stx-agent", "nv-stx-agent.service", "running"),
            ("nv-stx-lb", "nv-stx-lb.service", "not_installed"),
            ("nv-stx-storage", "nv-stx-storage.service", "not_installed"),
            ("nv-stx-kms", "nv-stx-kms.service", "not_installed"),
            // S1.18 slice 1: nothing hosted on this host, so the provider process is not installed
            (
                "nv-stx-provider@cp-023",
                "nv-stx-provider@cp-023.service",
                "not_installed"
            ),
            // WP-D3-21 slice 3: nor is CP-020's management session
            (
                "nv-stx-provider@cp-020",
                "nv-stx-provider@cp-020.service",
                "not_installed"
            ),
            // S4.22 S2a: nor CP-006
            (
                "nv-stx-provider@cp-006",
                "nv-stx-provider@cp-006.service",
                "not_installed"
            )
        ]
    );
}

/// Ruling R24: `GET /v1/system/nodes/{node_id}/capabilities` is self only and needs a node role. DENY: no session is
/// 401; the claim's restricted session (no node role) is 403 `AUZ_DENIED` with no body; another node's ID and a
/// malformed one are the concealed 404 an unknown route gets, for every session. ALLOW: node.admin, node.operator and
/// node.read-only each get 200 with no ETag: the node's ID, `production`/`1` (no development state machine), no
/// re-entry requirement and no integration.
#[test]
fn the_node_capabilities_are_self_only_and_need_a_node_role() {
    use nv_stx_mgmt_api::node::{NodeCapabilities, capabilities_path};
    let d = tmp("nodecaps");
    let h = host_with_packages(&d.0, 44);
    let restricted = format!("Bearer {}", claim(&h, "admin"));
    let admin = format!("Bearer {}", login(&h, "admin"));
    let (_, read_only) = new_account_session(&h, &admin, 910, "ro", r#"["node.read-only"]"#);
    let (_, operator) = new_account_session(&h, &admin, 911, "op", r#"["node.operator"]"#);
    let get = |path: &str, auth: Option<&str>| ask(&h, &with_auth("GET", path, auth));
    let (unknown_status, _, unknown_body) = get("/v1/system/no-such-route", Some(&admin));
    assert_eq!(unknown_status, 404, "{unknown_body}");
    let own = node(44).to_text();
    let path = capabilities_path(&own);

    // DENY: no session
    let (status, _, body) = get(&path, None);
    assert_eq!(
        (status, detail(&body)),
        (401, "AUZ_TOKEN_INVALID".to_owned()),
        "{body}"
    );
    // DENY: the restricted claim session holds no node role
    let (status, _, body) = get(&path, Some(&restricted));
    assert_eq!(
        (status, detail(&body)),
        (403, "AUZ_DENIED".to_owned()),
        "{body}"
    );
    assert!(!body.contains("\"integrations\""), "no body: {body}");
    // DENY: another node's ID and a malformed one are the concealed 404
    for other in [node(45).to_text(), "nd_".to_owned(), "x".to_owned()] {
        for t in [&admin, &operator, &read_only, &restricted] {
            let (status, _, body) = get(&capabilities_path(&other), Some(t));
            assert_eq!(status, 404, "{other}: {body}");
            assert!(json(&body).get("detail_code").is_none(), "{body}");
            assert_eq!(
                without_request_id(&body),
                without_request_id(&unknown_body),
                "{other}"
            );
        }
    }

    // ALLOW: each of the row's roles on its own ID
    for (who, t) in [
        ("node.admin", &admin),
        ("node.operator", &operator),
        ("node.read-only", &read_only),
    ] {
        let (status, head, body) = get(&path, Some(t));
        assert_eq!(status, 200, "{who}: {body}");
        assert!(head.contains("content-type: application/json"), "{head}");
        assert!(!head.to_ascii_lowercase().contains("etag"), "{head}");
        assert_eq!(
            json(&body),
            serde_json::json!({
                "node_id": own,
                "development": {"mode": "production", "development_epoch": "1"},
                "production_reentry": [],
                "integrations": []
            }),
            "{who}"
        );
        let caps: NodeCapabilities = serde_json::from_str(&body).unwrap();
        assert_eq!(caps.node_id, own);
    }
}

/// Ruling R24 (amended): the capabilities' development projection is the state machine's, and its re-entry list is
/// exactly the local development view's `reentry_requirements` (one source, `reentry_states`; SEAM-17 §3.18.3).
/// ALLOW: before the enable `production` with none; in development all four requirements owed (`pending`), the same as
/// the local view; after the disable `production_ineligible` at the disable's epoch with the local view's list; each
/// `development` equals readiness's.
#[test]
fn the_node_capabilities_reentry_is_the_local_views() {
    use nv_stx_mgmt_api::node::capabilities_path;
    let d = tmp("nodecaps-dev");
    let card = crate::devmode::tests::dev_card(&d.0.join("dev"), true);
    let h = host_with_packages_and_devmode(&d.0.join("a"), 46, Some(Arc::clone(&card.dev)));
    claim(&h, "admin");
    let bearer = format!("Bearer {}", login(&h, "admin"));
    let path = capabilities_path(&node(46).to_text());
    let caps = || {
        let (status, _, body) = ask(&h, &with_auth("GET", &path, Some(&bearer)));
        assert_eq!(status, 200, "{body}");
        let (_, _, ready) = ask(&h, &with_auth("GET", READINESS_PATH, Some(&bearer)));
        let v = json(&body);
        assert_eq!(v["development"], json(&ready)["development"]);
        v
    };
    // the local development view's re-entry list, as the capabilities body carries it
    let local = || {
        let view = card.dev.view().unwrap();
        serde_json::Value::Array(
            view.reentry_requirements
                .iter()
                .map(|r| serde_json::json!({"requirement": r.requirement, "state": r.state}))
                .collect(),
        )
    };
    let v = caps();
    assert_eq!(v["development"]["mode"], "production");
    assert_eq!(v["production_reentry"], serde_json::json!([]));
    assert_eq!(v["production_reentry"], local());

    card.dev
        .enable(
            crate::devmode::tests::ROOT,
            &crate::devmode::tests::request(Some("area")),
        )
        .unwrap();
    let v = caps();
    assert_eq!(v["development"]["mode"], "development");
    // a development node owes all four, remotely as locally (never `[]`)
    assert_eq!(
        v["production_reentry"],
        serde_json::json!([
            {"requirement": "verified_core_restored", "state": "pending"},
            {"requirement": "unsigned_artifacts_removed", "state": "pending"},
            {"requirement": "credentials_rotated", "state": "pending"},
            {"requirement": "fresh_admission", "state": "pending"}
        ])
    );
    assert_eq!(v["production_reentry"], local());

    let after = card
        .dev
        .disable(crate::devmode::tests::ROOT, "done")
        .unwrap();
    assert_eq!(
        after.mode,
        nv_stx_config::devmode::NodeMode::ProductionIneligible
    );
    let v = caps();
    assert_eq!(
        v["development"],
        serde_json::json!({
            "mode": "production_ineligible",
            "development_epoch": after.epoch.get().to_string()
        })
    );
    assert_eq!(v["production_reentry"], local());
    assert_eq!(
        v["production_reentry"].as_array().map(Vec::len),
        Some(4),
        "{v}"
    );
    assert_eq!(v["integrations"], serde_json::json!([]));
}

/// S4.28 slice 1 (SEAM-26 §3.12, §3.26): node `/capabilities` `integrations[]`. DENY: with no installation record of
/// the DTS adapter the list is `[]` even while its supervisor reports a session and a report is kept (nothing is
/// fabricated). ALLOW: with its active `0x8032` record, a session up and a fresh report, the one entry shows every facet
/// with its source, observation time and freshness, decoded by the strict SEAM-17 type; it is not effective (not
/// admitted, not qualified). Two reads give the same body: reading calls nothing.
#[test]
fn the_node_capabilities_show_the_installed_dts_integration() {
    use super::super::providers::{IntegrationContext, ProviderState, ProviderStatus};
    use nv_stx_config::installation_record::{
        self as irec, DesiredState, InstallationRecord, InstallationState, Instance,
    };
    use nv_stx_mgmt_api::node::{IntegrationEntry, capabilities_path};
    use nv_stx_platform::status::{FamilyObservation, Observation, ObservationReport};
    let d = tmp("nodecaps-nvi06");
    let (h, j) = packages_host(&d.0, 49, None);
    let ctx = Arc::new(IntegrationContext::default());
    let h = Arc::new(h.with_nvi06(
        ProviderStatus::fixed(ProviderState::Running),
        Arc::clone(&ctx),
    ));
    claim(&h, "admin");
    let bearer = format!("Bearer {}", login(&h, "admin"));
    let path = capabilities_path(&node(49).to_text());
    let get = || {
        let (status, _, body) = ask(&h, &with_auth("GET", &path, Some(&bearer)));
        assert_eq!(status, 200, "{body}");
        json(&body)
    };
    ctx.set_up(Some(std::time::Instant::now()));
    ctx.keep(ObservationReport {
        integration: "nvi-06-dts".to_owned(),
        declared_cadence_ms: 10_000,
        measured_cadence_ms: Some(10_003),
        last_success_age_ms: Some(20),
        reads_ok: 5,
        reads_failed: 1,
        counter_resets: 1,
        latest: Observation::Observed {
            families: vec![FamilyObservation {
                name: "fixture_rx_total".to_owned(),
                series: 2,
                resets: 1,
                update_interval_ms: Some(10_000),
            }],
            missing: Vec::new(),
        },
        inventory: None,
    });
    // DENY: not installed is no entry
    assert_eq!(get()["integrations"], serde_json::json!([]));

    let rec = InstallationRecord {
        installation_id: nv_stx_types::id::InstallationId::from_bytes([0x16; 16]).unwrap(),
        instance: Instance::Hosted("nvi-06-dts".parse().unwrap()),
        artifact: [0x5a; 32],
        generation: 1,
        state: InstallationState::Active,
        dep_code: None,
        floor: None,
        desired: DesiredState::Enabled,
        removal: None,
        reason: None,
    };
    j.lock()
        .unwrap()
        .append_batch(&[(
            irec::RECORD_TYPE,
            rec.payload_version(),
            irec::encode(&rec).unwrap(),
        )])
        .unwrap();
    // ALLOW: the installed adapter's entry
    let v = get();
    let list = v["integrations"].as_array().unwrap();
    assert_eq!(list.len(), 1, "{v}");
    let e: IntegrationEntry = serde_json::from_value(list[0].clone()).unwrap();
    assert_eq!(e.integration, "nvi-06-dts");
    assert_eq!(
        e.installation.as_deref(),
        Some(rec.installation_id.to_text().as_str())
    );
    for (name, f, source) in [
        ("available", &e.available, "journal"),
        ("installed", &e.installed, "journal"),
        ("running", &e.running, "agent"),
        ("admitted", &e.admitted, "journal"),
        ("qualified", &e.qualified, "agent"),
        ("healthy", &e.healthy, "adapter"),
        ("ownership", &e.ownership, "agent"),
    ] {
        assert_eq!(f.source, source, "{name}");
        assert!(
            ["fresh", "stale", "static", "unknown"].contains(&f.freshness.as_str()),
            "{name}"
        );
    }
    assert_eq!(e.installed.detail["generation"], "1");
    assert_eq!(e.running.state, "running");
    assert_eq!(
        (e.healthy.state.as_str(), e.healthy.freshness.as_str()),
        ("healthy", "fresh")
    );
    assert!(e.healthy.observed_boottime_ns.is_some());
    assert_eq!(e.admitted.state, "not_admitted");
    assert_eq!(e.qualified.state, "unqualified");
    assert_eq!(e.effective, "not_effective");
    assert_eq!(e.blocking, ["admitted", "qualified"]);
    assert!(e.supported_operations.is_empty());
    // reading calls nothing: a second read is the same entry but for the clock-derived members
    let again: IntegrationEntry = serde_json::from_value(get()["integrations"][0].clone()).unwrap();
    assert_eq!(
        (again.healthy.state, again.effective, again.blocking),
        (e.healthy.state, e.effective, e.blocking)
    );
}

/// S4.28 R2 (operator q147 option A; SEAM-26 §3.12, §3.16 `inventory.read`): node `/capabilities` shows the hosted
/// BMC inventory adapter with its inventory summary. The report enters through the host method's own handler
/// (`integration_answer`, the supervisor's path). DENY: with no installation record of `nvi-11-bmc` there is no
/// entry although a report is kept; the DTS adapter, not installed, has none either. ALLOW: with its active `0x8032`
/// record, a session up and a report kept, the one entry is `nvi-11-bmc` with every facet and the summary (model,
/// power state, firmware names and versions, the BMC's firmware) decoded by the strict SEAM-17 type, and no serial or
/// MAC. DENY: the next report, a poll stopped by a 401, shows `unhealthy` with the status code only (never a body),
/// and the last complete inventory stays.
#[test]
fn the_node_capabilities_show_the_installed_bmc_integration_and_its_inventory() {
    use super::super::providers::{
        IntegrationContext, NVI11BMC, ProviderState, ProviderStatus, integration_answer,
    };
    use nv_stx_config::installation_record::{
        self as irec, DesiredState, InstallationRecord, InstallationState, Instance,
    };
    use nv_stx_mgmt_api::node::{IntegrationEntry, IntegrationFirmware, capabilities_path};
    use nv_stx_platform::status::{
        FirmwareVersion, InventorySummary, Observation, ObservationReport,
    };
    let d = tmp("nodecaps-nvi11");
    let (h, j) = packages_host(&d.0, 50, None);
    let ctx = Arc::new(IntegrationContext::default());
    let h = Arc::new(h.with_nvi11(
        ProviderStatus::fixed(ProviderState::Running),
        Arc::clone(&ctx),
    ));
    claim(&h, "admin");
    let bearer = format!("Bearer {}", login(&h, "admin"));
    let path = capabilities_path(&node(50).to_text());
    let get = || {
        let (status, _, body) = ask(&h, &with_auth("GET", &path, Some(&bearer)));
        assert_eq!(status, 200, "{body}");
        body
    };
    let fw = |n: &str, v: &str| FirmwareVersion {
        name: n.to_owned(),
        version: Some(v.to_owned()),
    };
    let report = |latest: Observation, ok: u64, failed: u64| ObservationReport {
        integration: "nvi-11-bmc".to_owned(),
        declared_cadence_ms: 60_000,
        measured_cadence_ms: Some(60_004),
        last_success_age_ms: Some(30),
        reads_ok: ok,
        reads_failed: failed,
        counter_resets: 0,
        latest,
        inventory: Some(InventorySummary {
            system_model: Some("BlueField-3 DPU".to_owned()),
            power_state: Some("On".to_owned()),
            firmware: vec![
                fw("BMC_Firmware", "BF-24.04-5"),
                fw("Bluefield_FW_ERoT", "00.02.0182.0000_n02"),
            ],
            manager_firmware: vec![fw("Bluefield_BMC", "BF-24.04-5")],
            truncated: false,
            firmware_total: 2,
        }),
    };
    ctx.set_up(Some(std::time::Instant::now()));
    let first = report(
        Observation::Observed {
            families: Vec::new(),
            missing: Vec::new(),
        },
        2,
        0,
    );
    assert_eq!(
        integration_answer(&NVI11BMC, &ctx, &first.encode().unwrap()),
        Ok(Vec::new())
    );
    // DENY: not installed is no entry, whatever report is kept
    assert_eq!(json(&get())["integrations"], serde_json::json!([]));

    let rec = InstallationRecord {
        installation_id: nv_stx_types::id::InstallationId::from_bytes([0x11; 16]).unwrap(),
        instance: Instance::Hosted("nvi-11-bmc".parse().unwrap()),
        artifact: [0x5b; 32],
        generation: 1,
        state: InstallationState::Active,
        dep_code: None,
        floor: None,
        desired: DesiredState::Enabled,
        removal: None,
        reason: None,
    };
    j.lock()
        .unwrap()
        .append_batch(&[(
            irec::RECORD_TYPE,
            rec.payload_version(),
            irec::encode(&rec).unwrap(),
        )])
        .unwrap();
    // ALLOW: the installed adapter's entry with its inventory summary
    let body = get();
    let v = json(&body);
    let list = v["integrations"].as_array().unwrap();
    assert_eq!(list.len(), 1, "only the installed adapter: {v}");
    let e: IntegrationEntry = serde_json::from_value(list[0].clone()).unwrap();
    assert_eq!(e.integration, "nvi-11-bmc");
    assert_eq!(
        e.installation.as_deref(),
        Some(rec.installation_id.to_text().as_str())
    );
    for (name, f, source) in [
        ("available", &e.available, "journal"),
        ("installed", &e.installed, "journal"),
        ("running", &e.running, "agent"),
        ("admitted", &e.admitted, "journal"),
        ("qualified", &e.qualified, "agent"),
        ("healthy", &e.healthy, "adapter"),
        ("ownership", &e.ownership, "agent"),
    ] {
        assert_eq!(f.source, source, "{name}");
    }
    assert_eq!(
        (e.running.state.as_str(), e.healthy.state.as_str()),
        ("running", "healthy")
    );
    assert_eq!(e.blocking, ["admitted", "qualified"]);
    assert!(e.supported_operations.is_empty());
    let inv = e.inventory.clone().expect("the inventory summary");
    let wfw = |n: &str, v: &str| IntegrationFirmware {
        name: n.to_owned(),
        version: Some(v.to_owned()),
    };
    assert_eq!(inv.system_model.as_deref(), Some("BlueField-3 DPU"));
    assert_eq!(inv.power_state.as_deref(), Some("On"));
    assert_eq!(
        inv.firmware,
        [
            wfw("BMC_Firmware", "BF-24.04-5"),
            wfw("Bluefield_FW_ERoT", "00.02.0182.0000_n02")
        ]
    );
    assert_eq!(inv.manager_firmware, [wfw("Bluefield_BMC", "BF-24.04-5")]);
    // S4.28 R2b: a small inventory is whole, with its total
    assert!(!inv.truncated);
    assert_eq!(inv.firmware_total, 2);
    let age: u64 = inv.age_ms.as_deref().unwrap().parse().unwrap();
    assert!(age >= 30, "{age}");
    // the summary's members are exactly these seven, and none of its texts has an identifier's shape
    let shown = &v["integrations"][0]["inventory"];
    let mut keys: Vec<&str> = shown
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "age_ms",
            "firmware",
            "firmware_total",
            "manager_firmware",
            "power_state",
            "system_model",
            "truncated"
        ]
    );
    let texts = shown.to_string();
    assert!(!texts.to_ascii_lowercase().contains("serial"), "{texts}");
    for t in texts.split('"') {
        assert!(!nv_stx_platform::status::looks_like_hardware_id(t), "{t}");
    }
    // DENY: a poll stopped by a 401 is shown by its status code only; the last complete inventory stays
    let stopped = report(
        Observation::Unavailable {
            reason: "system: http_status: 401".to_owned(),
        },
        2,
        1,
    );
    assert_eq!(
        integration_answer(&NVI11BMC, &ctx, &stopped.encode().unwrap()),
        Ok(Vec::new())
    );
    let body = get();
    let e: IntegrationEntry =
        serde_json::from_value(json(&body)["integrations"][0].clone()).unwrap();
    assert_eq!(e.healthy.state, "unhealthy");
    assert_eq!(
        e.healthy.reasons,
        ["source_unavailable: system: http_status: 401"]
    );
    assert_eq!(e.inventory.map(|i| i.firmware.len()), Some(2));
    // S4.28 R2b (XO ruling): an oversize BMC (300 firmware items with long names) reaches the host as the capped
    // summary, whose report fits REPORT_MAX, and /capabilities shows the first items, truncated, with the total 300
    let long = |i: usize| fw(&format!("FW_{i}_{}", "n".repeat(56)), "1.0");
    let mut big = report(
        Observation::Observed {
            families: Vec::new(),
            missing: Vec::new(),
        },
        3,
        1,
    );
    big.inventory = Some(InventorySummary::capped(
        Some("BlueField-3 DPU".to_owned()),
        Some("On".to_owned()),
        (0..300).map(long).collect(),
        300,
        vec![fw("Bluefield_BMC", "BF-24.04-5")],
    ));
    let body = big.encode().unwrap();
    assert!(body.len() <= nv_stx_platform::status::REPORT_MAX);
    assert_eq!(integration_answer(&NVI11BMC, &ctx, &body), Ok(Vec::new()));
    let e: IntegrationEntry =
        serde_json::from_value(json(&get())["integrations"][0].clone()).unwrap();
    let inv = e.inventory.expect("the inventory summary");
    assert!(inv.truncated);
    assert_eq!(inv.firmware_total, 300);
    assert_eq!(
        inv.firmware.len(),
        nv_stx_platform::status::INVENTORY_FIRMWARE_MAX
    );
    assert_eq!(inv.firmware[0].name, long(0).name);
    assert_eq!(inv.firmware.last().unwrap().name, long(31).name);
}

/// Ruling R24: without a packages store the integration list is unavailable, never empty (SEAM-17 INV-MGT-04), and
/// the guards run first. DENY: no session 401; the restricted session 403, never 503; another node's or a malformed ID
/// the concealed 404 for every session, never 503. Then node.admin on its own ID gets 503
/// `ERR_DEPENDENCY_UNAVAILABLE` with no body member.
#[test]
fn the_node_capabilities_without_a_packages_store_are_503_after_the_guards() {
    use nv_stx_mgmt_api::node::capabilities_path;
    let d = tmp("nodecaps-bare");
    let h = host(&d.0, 47);
    let restricted = format!("Bearer {}", claim(&h, "admin"));
    let admin = format!("Bearer {}", login(&h, "admin"));
    let get = |path: &str, auth: Option<&str>| ask(&h, &with_auth("GET", path, auth));
    let path = capabilities_path(&node(47).to_text());
    let (status, _, body) = get(&path, None);
    assert_eq!(
        (status, detail(&body)),
        (401, "AUZ_TOKEN_INVALID".to_owned()),
        "{body}"
    );
    let (status, _, body) = get(&path, Some(&restricted));
    assert_eq!(
        (status, detail(&body)),
        (403, "AUZ_DENIED".to_owned()),
        "never 503 before the role check: {body}"
    );
    for other in [node(48).to_text(), "nd_".to_owned(), "x".to_owned()] {
        for t in [&admin, &restricted] {
            let (status, _, body) = get(&capabilities_path(&other), Some(t));
            assert_eq!(status, 404, "never 503 for a foreign ID: {other}: {body}");
        }
    }
    let (status, _, body) = get(&path, Some(&admin));
    assert_eq!(
        (status, detail(&body)),
        (503, "ERR_DEPENDENCY_UNAVAILABLE".to_owned()),
        "{body}"
    );
    assert!(!body.contains("integrations"), "{body}");
}

/// S1.18 slice 1 (R4): the CP-023 entry of `/services` and `/v1/system/health` follows the supervisor's state, from
/// the one list both routes use. ALLOW: a session up is `running` and the health component passes. DENY: hosted
/// without a session is `unavailable`, never `running`, and its health component fails; the built-in routes keep
/// answering 200 during the outage (INV-MGT-06).
#[test]
fn the_cp023_service_entry_follows_the_supervisor_and_builtins_answer_in_an_outage() {
    use crate::mgmt::providers::{ProviderState, ProviderStatus};
    use nv_stx_mgmt_api::discovery::{READINESS_PATH, SYSTEM_HEALTH_PATH};
    use nv_stx_mgmt_api::health::{HEALTH_PATH, get_request};
    use nv_stx_mgmt_api::node::{NodeServices, services_path};
    let ctl = |target: &str, t: Option<&str>| {
        get_request(target, "node:7443", t, "nv-stxctl/test").unwrap()
    };
    for (state, word, component) in [
        (ProviderState::Running, "running", "pass"),
        (ProviderState::Unavailable, "unavailable", "fail"),
    ] {
        let d = tmp("cp023svc");
        let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
            Store::open_settled(&d.0, *node(43).as_bytes()).unwrap(),
        ));
        let h = Arc::new(
            ClaimHost::open(j, node(43), 1_762_400_000_000)
                .unwrap()
                .0
                .with_provider(ProviderStatus::fixed(state)),
        );
        let _restricted = claim(&h, "admin");
        let token = login(&h, "admin");
        let own = node(43).to_text();
        let (status, _, body) = ask(&h, ctl(&services_path(&own), Some(&token)).as_bytes());
        assert_eq!(status, 200, "{body}");
        let services: NodeServices = serde_json::from_str(&body).unwrap();
        let cp023: Vec<_> = services
            .services
            .iter()
            .filter(|s| s.service == "nv-stx-provider@cp-023")
            .map(|s| (s.unit.as_str(), s.state.as_str()))
            .collect();
        assert_eq!(cp023, [("nv-stx-provider@cp-023.service", word)]);
        // the health components derive from the same list; the built-in route answers 200 either way
        let (status, _, body) = ask(&h, ctl(SYSTEM_HEALTH_PATH, Some(&token)).as_bytes());
        assert_eq!(status, 200, "{body}");
        let health = json(&body);
        let comp: Vec<_> = health["components"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["name"] == "nv-stx-provider@cp-023")
            .map(|c| (c["kind"].clone(), c["status"].clone()))
            .collect();
        assert_eq!(comp, [("service".into(), component.into())], "{body}");
        assert_eq!(health["status"], component, "{body}");
        // INV-MGT-06: a provider outage fails only the provider's own entry; /v1/health and readiness still answer
        let (status, _, body) = ask(&h, ctl(HEALTH_PATH, Some(&token)).as_bytes());
        assert_eq!(status, 200, "{body}");
        let (status, _, body) = ask(&h, ctl(READINESS_PATH, Some(&token)).as_bytes());
        assert_eq!(status, 200, "{body}");
    }
}

/// WP-D3-21 slice 3: the two provider entries of `/services` and `/v1/system/health` follow their own supervisors.
/// Over every pair of states: each entry carries its own state; a hosted entry's health component passes only when
/// `running` (an `unavailable` one fails only its own component, INV-MGT-06); a not-installed entry has no component;
/// the overall status fails only when a hosted entry is down. With CP-020 not hosted, the CP-023 entry, the health
/// components and status are exactly those of a host where CP-020's status was never attached (cp-023 unchanged).
#[test]
fn each_provider_entry_follows_its_own_supervisor() {
    use crate::mgmt::providers::{ProviderState, ProviderStatus};
    use nv_stx_mgmt_api::discovery::SYSTEM_HEALTH_PATH;
    use nv_stx_mgmt_api::health::get_request;
    use nv_stx_mgmt_api::node::{NodeServices, services_path};
    const STATES: [ProviderState; 3] = [
        ProviderState::NotInstalled,
        ProviderState::Unavailable,
        ProviderState::Running,
    ];
    let ctl = |target: &str, t: Option<&str>| {
        get_request(target, "node:7443", t, "nv-stxctl/test").unwrap()
    };
    // (services, health components, health status) of a host with these statuses (None: CP-020 never attached)
    let observe = |s23: ProviderState, s20: Option<ProviderState>| {
        let d = tmp("twoproviders");
        let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
            Store::open_settled(&d.0, *node(44).as_bytes()).unwrap(),
        ));
        let mut h = ClaimHost::open(j, node(44), 1_762_400_000_000)
            .unwrap()
            .0
            .with_provider(ProviderStatus::fixed(s23));
        if let Some(s20) = s20 {
            h = h.with_cp020_provider(ProviderStatus::fixed(s20));
        }
        let h = Arc::new(h);
        let _restricted = claim(&h, "admin");
        let token = login(&h, "admin");
        let own = node(44).to_text();
        let (status, _, body) = ask(&h, ctl(&services_path(&own), Some(&token)).as_bytes());
        assert_eq!(status, 200, "{body}");
        let services: NodeServices = serde_json::from_str(&body).unwrap();
        let (status, _, body) = ask(&h, ctl(SYSTEM_HEALTH_PATH, Some(&token)).as_bytes());
        assert_eq!(status, 200, "{body}");
        let health = json(&body);
        (
            services.services,
            health["components"].clone(),
            health["status"].clone(),
        )
    };
    let entry = |services: &[nv_stx_mgmt_api::node::NodeService], name: &str| {
        services
            .iter()
            .filter(|s| s.service == name)
            .map(|s| (s.unit.clone(), s.state.clone()))
            .collect::<Vec<_>>()
    };
    let component = |components: &serde_json::Value, name: &str| {
        components
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["name"] == name)
            .map(|c| c["status"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    let want_component = |s: ProviderState| match s {
        ProviderState::NotInstalled => vec![],
        ProviderState::Unavailable => vec!["fail".to_owned()],
        ProviderState::Running => vec!["pass".to_owned()],
    };
    for s23 in STATES {
        let (base_services, base_components, base_status) = observe(s23, None);
        for s20 in STATES {
            let (services, components, status) = observe(s23, Some(s20));
            assert_eq!(
                entry(&services, "nv-stx-provider@cp-023"),
                [(
                    "nv-stx-provider@cp-023.service".to_owned(),
                    s23.as_str().to_owned()
                )],
                "{s23:?}/{s20:?}"
            );
            assert_eq!(
                entry(&services, "nv-stx-provider@cp-020"),
                [(
                    "nv-stx-provider@cp-020.service".to_owned(),
                    s20.as_str().to_owned()
                )],
                "{s23:?}/{s20:?}"
            );
            assert_eq!(
                component(&components, "nv-stx-provider@cp-023"),
                want_component(s23)
            );
            assert_eq!(
                component(&components, "nv-stx-provider@cp-020"),
                want_component(s20)
            );
            let down = [s23, s20].contains(&ProviderState::Unavailable);
            assert_eq!(
                status,
                if down { "fail" } else { "pass" },
                "{s23:?}/{s20:?}"
            );
            // every other entry is the base host's
            let others = |v: &[nv_stx_mgmt_api::node::NodeService]| {
                v.iter()
                    .filter(|s| s.service != "nv-stx-provider@cp-020")
                    .cloned()
                    .collect::<Vec<_>>()
            };
            assert_eq!(others(&services), others(&base_services), "{s23:?}/{s20:?}");
            if s20 == ProviderState::NotInstalled {
                // cp-023 unchanged: CP-020 not hosted is the host without CP-020's status at all
                assert_eq!(services, base_services);
                assert_eq!(components, base_components);
                assert_eq!(status, base_status);
            }
        }
    }
}

/// S4.22 S2a: CP-006's state, from its own supervisor, is one word in three places: its `/services` entry, its health
/// component, and the observability view's `provider` member (`GET /v1/system/observability/config`, before and after a
/// configuration is stored, and the PUT's answer). For every state of CP-006, with CP-023 and CP-020 held `running`:
/// the CP-006 entry and `provider.state` are that state's word, every other entry is the host's without a CP-006
/// supervisor, and the health status fails only while CP-006 is `unavailable`. Not attached at all is `not_installed`
/// everywhere (the host of `system_observability_config_needs_node_admin`).
#[test]
fn the_cp006_state_is_one_word_in_services_health_and_the_observability_view() {
    use crate::mgmt::providers::{ProviderState, ProviderStatus};
    use nv_stx_mgmt_api::discovery::SYSTEM_HEALTH_PATH;
    use nv_stx_mgmt_api::health::get_request;
    use nv_stx_mgmt_api::node::{NodeServices, services_path};
    let ctl = |target: &str, t: Option<&str>| {
        get_request(target, "node:7443", t, "nv-stxctl/test").unwrap()
    };
    let others = |v: &[nv_stx_mgmt_api::node::NodeService]| {
        v.iter()
            .filter(|s| s.service != "nv-stx-provider@cp-006")
            .cloned()
            .collect::<Vec<_>>()
    };
    let mut base: Option<Vec<nv_stx_mgmt_api::node::NodeService>> = None;
    for (i, s06) in [
        None,
        Some(ProviderState::NotInstalled),
        Some(ProviderState::Unavailable),
        Some(ProviderState::Running),
    ]
    .into_iter()
    .enumerate()
    {
        let n = 90 + u8::try_from(i).unwrap();
        let d = tmp("cp006-state");
        let j = Arc::new(Mutex::new(
            Store::open_settled(&d.0, *node(n).as_bytes()).unwrap(),
        ));
        let dj: Arc<Mutex<dyn Journal>> = j.clone();
        let store = super::super::observability_store::ObservabilityHost::open(
            Arc::clone(&dj),
            1_762_400_000_000,
        )
        .unwrap();
        let mut h = ClaimHost::open(dj, node(n), 1_762_400_000_000)
            .unwrap()
            .0
            .with_observability(Some(Arc::new(store)))
            .with_provider(ProviderStatus::fixed(ProviderState::Running))
            .with_cp020_provider(ProviderStatus::fixed(ProviderState::Running));
        if let Some(s06) = s06 {
            h = h.with_cp006_provider(ProviderStatus::fixed(s06));
        }
        let h = Arc::new(h);
        let _restricted = claim(&h, "admin");
        let token = login(&h, "admin");
        let word = s06.unwrap_or(ProviderState::NotInstalled).as_str();
        let what = format!("{s06:?}");
        // /services: the CP-006 entry is the state's word, the rest is the host's without a CP-006 supervisor
        let own = node(n).to_text();
        let (status, _, body) = ask(&h, ctl(&services_path(&own), Some(&token)).as_bytes());
        assert_eq!(status, 200, "{what}: {body}");
        let services = serde_json::from_str::<NodeServices>(&body)
            .unwrap()
            .services;
        let cp006: Vec<_> = services
            .iter()
            .filter(|s| s.service == "nv-stx-provider@cp-006")
            .map(|s| (s.unit.as_str(), s.state.as_str()))
            .collect();
        assert_eq!(cp006, [("nv-stx-provider@cp-006.service", word)], "{what}");
        match &base {
            None => base = Some(others(&services)),
            Some(b) => assert_eq!(&others(&services), b, "{what}"),
        }
        // health: a component only once installed; it fails only while unavailable
        let (status, _, body) = ask(&h, ctl(SYSTEM_HEALTH_PATH, Some(&token)).as_bytes());
        assert_eq!(status, 200, "{what}: {body}");
        let health = json(&body);
        let component: Vec<_> = health["components"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["name"] == "nv-stx-provider@cp-006")
            .map(|c| c["status"].as_str().unwrap().to_owned())
            .collect();
        let (want_component, want_status): (&[&str], &str) = match word {
            "not_installed" => (&[], "pass"),
            "unavailable" => (&["fail"], "fail"),
            _ => (&["pass"], "pass"),
        };
        assert_eq!(component, want_component, "{what}");
        assert_eq!(health["status"], want_status, "{what}");
        // the observability view: provider is {cp-006, the same word}, with and without a stored configuration
        let want_provider = serde_json::json!({"instance": "cp-006", "state": word});
        let (status, _, body) = config_get(&h, Some(&token));
        assert_eq!(status, 200, "{what}: {body}");
        assert_eq!(json(&body)["provider"], want_provider, "{what}");
        assert_eq!(json(&body)["generation"], "0", "{what}");
        let doc = sinks_doc(&[sink_json("otel", "otlp", SINK_URL, &["metrics"], "none")]);
        let (status, _, body) = config_put(&h, Some(&token), None, "obs-cp006-state-0001", &doc);
        assert_eq!(status, 200, "{what}: {body}");
        assert_eq!(json(&body)["provider"], want_provider, "{what}");
        let (status, _, body) = config_get(&h, Some(&token));
        assert_eq!(status, 200, "{what}: {body}");
        assert_eq!(json(&body)["provider"], want_provider, "{what}");
        assert_eq!(json(&body)["generation"], "1", "{what}");
    }
}

/// `GET /v1/system/health` (S1.6 S6-R10), as `nv-stxctl system health show` sends it. DENY: no session and a token
/// that is no session are 401 with no health body. ALLOW: the admin and the restricted claim session get 200: node
/// authority, this node's ID, status `pass` on the empty host, the agent service passing, the three roles
/// `not_assigned` and the cluster `not_associated`.
#[test]
fn system_health_needs_a_session_and_passes_on_an_empty_host() {
    use nv_stx_mgmt_api::discovery::{SYSTEM_HEALTH_PATH, SystemHealth};
    use nv_stx_mgmt_api::health::get_request;
    let d = tmp("syshealth");
    let h = host(&d.0, 43);
    let restricted = claim(&h, "admin");
    let token = login(&h, "admin");
    let ctl = |t: Option<&str>| {
        get_request(SYSTEM_HEALTH_PATH, "node:7443", t, "nv-stxctl/test").unwrap()
    };
    for t in [None, Some("nvx1a_not-a-session")] {
        let (status, _, body) = ask(&h, ctl(t).as_bytes());
        assert_eq!(
            (status, detail(&body)),
            (401, "AUZ_TOKEN_INVALID".to_owned()),
            "{t:?}"
        );
        assert!(!body.contains("components"), "no body: {body}");
    }
    for t in [&token, &restricted] {
        let (status, head, body) = ask(&h, ctl(Some(t)).as_bytes());
        assert_eq!(status, 200, "{body}");
        assert!(head.contains("content-type: application/json"), "{head}");
        let v: SystemHealth = serde_json::from_str(&body).unwrap();
        assert_eq!(v.status, "pass", "{body}");
        assert_eq!(v.node_id, node(43).to_text());
        assert_eq!(json(&body)["authority_scope"], "node");
        let comps: Vec<_> = v
            .components
            .iter()
            .map(|c| (c.name.as_str(), c.kind.as_str(), c.status.as_str()))
            .collect();
        assert_eq!(
            comps,
            [
                ("nv-stx-agent", "service", "pass"),
                ("lb", "role", "not_assigned"),
                ("storage", "role", "not_assigned"),
                ("kms", "role", "not_assigned")
            ]
        );
        let deps: Vec<_> = v
            .dependencies
            .iter()
            .map(|x| (x.name.as_str(), x.status.as_str()))
            .collect();
        assert_eq!(deps, [("cluster", "not_associated")]);
    }
}

/// The agent's `STATUS=` text (lifecycle::serve::STATUS_STARTED; XO, 7 November 2026) is true of what agent.mgmt
/// serves, checked against an oracle independent of both the literal and the session code: the documented operations
/// of `nv-stx-management.v1.openapi.json`. ALLOW: local password login at POST /v1/auth/sessions issues a session.
/// DENY: every other documented operation, and an undocumented path, answered without a bearer (and with a bearer that
/// is not a valid session) is 401 `AUZ_TOKEN_INVALID` with `www-authenticate: Bearer`, before any handler.
#[test]
fn status_started_says_what_agent_mgmt_serves() {
    use crate::lifecycle::serve::STATUS_STARTED;
    let login_route = "POST /v1/auth/sessions";
    assert!(
        STATUS_STARTED.contains(&format!("local password login at {login_route}")),
        "{STATUS_STARTED}"
    );
    assert!(
        STATUS_STARTED.contains("provider-mechanism login at POST /v1/auth/challenges"),
        "{STATUS_STARTED}"
    );
    assert!(
        STATUS_STARTED
            .contains("any other well-formed request without a valid session bearer is 401"),
        "{STATUS_STARTED}"
    );
    let doc: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../schemas/openapi/nv-stx-management.v1.openapi.json"
    ))
    .unwrap();
    let d = tmp("status-text");
    let h = host(&d.0, 15);
    claim(&h, "admin");
    // ALLOW: the login the text names
    let token = login(&h, "admin");
    assert!(!token.is_empty());
    let mut others: Vec<(String, String)> = Vec::new();
    for (path, item) in doc["paths"].as_object().unwrap() {
        for method in item.as_object().unwrap().keys() {
            if method == "parameters" {
                continue;
            }
            let m = method.to_uppercase();
            // WP-D3-07 slice 4b: the challenge login's two entry points take no bearer (their own tests)
            if m == "POST" && crate::mgmt::authn::is_route(path) {
                continue;
            }
            if format!("{m} {path}") != login_route {
                // a templated segment gets a placeholder: authentication comes before any path parameter
                let p: String = path
                    .split('/')
                    .map(|s| if s.starts_with('{') { "x" } else { s })
                    .collect::<Vec<_>>()
                    .join("/");
                others.push((m, p));
            }
        }
    }
    assert!(others.len() >= 10, "the documented operations: {others:?}");
    others.push(("GET".to_owned(), "/v1/no-such-route".to_owned()));
    for (m, p) in &others {
        for auth in [None, Some("Bearer nvx1a_not-a-session")] {
            let auth_line = auth.map_or_else(String::new, |a| format!("authorization: {a}\r\n"));
            let req =
                format!("{m} {p} HTTP/1.1\r\nhost: node\r\n{auth_line}content-length: 0\r\n\r\n");
            let (status, head, body) = ask(&h, req.as_bytes());
            assert_eq!(
                (status, detail(&body)),
                (401, "AUZ_TOKEN_INVALID".to_owned()),
                "{m} {p} {auth:?}: {body}"
            );
            assert!(head.contains("www-authenticate: Bearer"), "{m} {p}: {head}");
        }
    }
}

#[test]
fn ct_mgt_70_health_needs_a_session_and_answers_pass() {
    use nv_stx_mgmt_api::health::get_request;
    let (da, db) = (tmp("h70a"), tmp("h70b"));
    let (a, b) = (host(&da.0, 13), host(&db.0, 14));
    let restricted = claim(&a, "admin");
    claim(&b, "admin");
    let token = login(&a, "admin");
    let other = login(&b, "admin");
    let ctl = |t: Option<&str>| get_request(HEALTH_PATH, "node:7443", t, "nv-stxctl/test").unwrap();

    // DENY: no session, and another node's session
    for (h, t) in [(&a, None), (&a, Some(other.as_str()))] {
        let (status, head, body) = ask(h, ctl(t).as_bytes());
        assert_eq!(
            (status, detail(&body)),
            (401, "AUZ_TOKEN_INVALID".to_owned()),
            "{t:?}"
        );
        assert!(head.contains("www-authenticate: Bearer"));
        assert!(
            !body.contains("\"pass\"") && !body.contains("\"fail\""),
            "no verdict: {body}"
        );
    }

    // ALLOW: the admin's session and the restricted claim session
    for t in [&token, &restricted] {
        let (status, head, body) = ask(&a, ctl(Some(t)).as_bytes());
        assert_eq!(status, 200, "{body}");
        assert!(head.contains("content-type: application/json"), "{head}");
        let v: HealthView = serde_json::from_str(&body).unwrap();
        assert_eq!(v.status, HealthStatus::Pass);
    }

    // DENY: the same token after logout
    let (status, _, _) = ask(
        &a,
        &with_auth(
            "DELETE",
            CURRENT_SESSION_PATH,
            Some(&format!("Bearer {token}")),
        ),
    );
    assert_eq!(status, 204);
    let (status, _, body) = ask(&a, ctl(Some(&token)).as_bytes());
    assert_eq!(status, 401, "{body}");
}

/// The discovery routes (SEAM-17 §3.11, OD-MGT-27 (b); S6-R4), sent as `nv-stxctl` sends them (`get_request`).
/// DENY: without a session, and with a token that is no session, each of `/v1/capabilities`, `/v1/readiness` and
/// `/v1/openapi.json` is the §3.8 401 `AUZ_TOKEN_INVALID` with no body of its own. ALLOW: the admin's session gets
/// 200 and the body; the restricted claim session too (discovery is not permission to invoke, ADMIN §3 L95).
#[test]
fn discovery_routes_need_a_session_and_answer() {
    use nv_stx_mgmt_api::health::get_request;
    let d = tmp("disc");
    let h = host(&d.0, 16);
    let restricted = claim(&h, "admin");
    let token = login(&h, "admin");
    let ctl = |p: &str, t: Option<&str>| get_request(p, "node:7443", t, "nv-stxctl/test").unwrap();
    for path in [CAPABILITIES_PATH, READINESS_PATH, OPENAPI_PATH] {
        // DENY
        for t in [None, Some("nvx1a_not-a-session")] {
            let (status, head, body) = ask(&h, ctl(path, t).as_bytes());
            assert_eq!(
                (status, detail(&body)),
                (401, "AUZ_TOKEN_INVALID".to_owned()),
                "{path} {t:?}"
            );
            assert!(head.contains("www-authenticate: Bearer"), "{path}");
            for leak in ["registry_version", "\"management\"", "\"paths\""] {
                assert!(!body.contains(leak), "{path}: no body without a session");
            }
        }
        // ALLOW
        for t in [&token, &restricted] {
            let (status, head, body) = ask(&h, ctl(path, Some(t)).as_bytes());
            assert_eq!(status, 200, "{path}: {body}");
            assert!(head.contains("content-type: application/json"), "{head}");
        }
    }
}

/// `GET /v1/capabilities` (S6-R4): node authority, this node's ID, `registry_version` = the compiled
/// `REGISTRY_VERSION`, API-B24 `implemented-unqualified` (its rows are served) and API-B28 `planned` (its only rows
/// are Reserved); a manifest feature with no registry row is not reported.
#[test]
fn capabilities_reports_the_compiled_features() {
    let d = tmp("caps");
    let h = host(&d.0, 17);
    claim(&h, "admin");
    let bearer = format!("Bearer {}", login(&h, "admin"));
    let (status, _, body) = ask(&h, &with_auth("GET", CAPABILITIES_PATH, Some(&bearer)));
    assert_eq!(status, 200, "{body}");
    let c: Capabilities = serde_json::from_str(&body).unwrap();
    assert_eq!(c.registry_version, nv_stx_mgmt_api::REGISTRY_VERSION);
    assert_eq!(c.authority_id, node(17).to_text());
    assert_eq!(c.api_versions, vec!["v1".to_owned()]);
    let state = |id: &str| {
        c.features
            .iter()
            .find(|f| f.feature_id == id)
            .map(|f| f.state)
    };
    assert_eq!(state("API-B24"), Some(FeatureState::ImplementedUnqualified));
    // WP-D1-03 T6a: the plan, view and start rows are served (the list stays Reserved)
    assert_eq!(state("API-B28"), Some(FeatureState::ImplementedUnqualified));
    // S6-R7: API-B01's node view row is served
    assert_eq!(state("API-B01"), Some(FeatureState::ImplementedUnqualified));
    assert_eq!(state("API-B02"), None, "no registry row, not reported");
    assert_eq!(json(&body)["authority_scope"], "node");
}

/// A host for node `last` under `d` with a packages store (S1.7 PR-1), journalled in its own journal.
fn host_with_packages(d: &Path, last: u8) -> Arc<ClaimHost> {
    host_with_packages_and_devmode(d, last, None)
}

/// [`host_with_packages`] with the development-mode state machine `dev`.
fn host_with_packages_and_devmode(
    d: &Path,
    last: u8,
    dev: Option<Arc<crate::devmode::DevMode>>,
) -> Arc<ClaimHost> {
    Arc::new(packages_host(d, last, dev).0)
}

/// [`host_with_packages_and_devmode`]'s host before it is shared, with its host journal (S4.28: a test appends
/// installation records to it).
fn packages_host(
    d: &Path,
    last: u8,
    dev: Option<Arc<crate::devmode::DevMode>>,
) -> (ClaimHost, Arc<Mutex<dyn Journal>>) {
    let packages = d.join("packages");
    std::fs::create_dir_all(&packages).unwrap();
    let facts = nv_stx_package::PlatformFacts {
        deployment_profile: nv_stx_package::DeploymentProfile::GenericHost,
        host_class: Some("generic-x86_64-nvme".to_owned()),
        triple: "x86_64-unknown-linux-gnu".to_owned(),
        cpu_features: Vec::new(),
        glibc: "2.35".to_owned(),
        kernel: "6.8".to_owned(),
        os: "ubuntu-22.04".to_owned(),
        bsp: String::new(),
        doca: None,
        card: String::new(),
        installed_abis: std::collections::BTreeMap::new(),
        installed_dependencies: Vec::new(),
        vendor_linked_dependencies: Vec::new(),
    };
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(&d.join("journal"), *node(last).as_bytes()).unwrap(),
    ));
    let store = super::super::package::PackageHost::open(
        &packages,
        d.join("no-trust-policy.json"),
        facts,
        1_762_400_000_000,
        Arc::clone(&j),
    )
    .unwrap();
    (
        ClaimHost::open(Arc::clone(&j), node(last), 1_762_400_000_000)
            .unwrap()
            .0
            .with_packages(Some(Arc::new(store)))
            .with_devmode(dev),
        j,
    )
}

/// S1.6 task 4 (S4-R2, S4-R4): without a packages store the features of the store-backed rows
/// (`discovery::row_dependency`) are `unavailable` / `dependency_unavailable` / `missing [{dependency: packages_store}]`;
/// with one they are `implemented-unqualified`. API-B04 (owner product_admin) is `feature_not_installed` on both: the
/// zero-plugin host installs no provider. The body decodes strictly (`FeatureStatus::check`).
#[test]
fn capabilities_report_unavailable_features_by_cause() {
    use nv_stx_mgmt_api::discovery::{FeatureStatus, row_dependency};
    let d = tmp("caps-states");
    let bare = host(&d.0.join("bare"), 21);
    let with_store = host_with_packages(&d.0.join("store"), 22);
    let affected: std::collections::BTreeSet<&str> = nv_stx_mgmt_api::ROUTES
        .iter()
        .filter(|r| row_dependency(r.operation.0).is_some())
        .map(|r| r.feature)
        .collect();
    assert_eq!(affected, std::collections::BTreeSet::from(["API-B29"]));
    for (h, store) in [(&bare, false), (&with_store, true)] {
        claim(h, "admin");
        let bearer = format!("Bearer {}", login(h, "admin"));
        let (status, _, body) = ask(h, &with_auth("GET", CAPABILITIES_PATH, Some(&bearer)));
        assert_eq!(status, 200, "{body}");
        let c: Capabilities = serde_json::from_str(&body).unwrap();
        let find = |id: &str| -> FeatureStatus {
            c.features
                .iter()
                .find(|f| f.feature_id == id)
                .cloned()
                .unwrap()
        };
        let v = json(&body);
        let wire = |id: &str| {
            v["features"]
                .as_array()
                .unwrap()
                .iter()
                .find(|f| f["feature_id"] == id)
                .cloned()
                .unwrap()
        };
        for id in affected.iter().copied() {
            if store {
                assert_eq!(find(id).state, FeatureState::ImplementedUnqualified, "{id}");
                // no code and no missing member on the wire
                assert_eq!(
                    wire(id),
                    serde_json::json!({"feature_id": id, "state": "implemented-unqualified", "stage": "M0"})
                );
            } else {
                assert_eq!(
                    wire(id),
                    serde_json::json!({"feature_id": id, "state": "unavailable", "stage": "M0",
                        "code": "dependency_unavailable", "missing": [{"dependency": "packages_store"}]})
                );
            }
        }
        assert_eq!(
            wire("API-B04"),
            serde_json::json!({"feature_id": "API-B04", "state": "unavailable", "stage": "M1",
                "code": "feature_not_installed", "missing": [{"provider_role": "product_admin"}]})
        );
        // a feature with no store-backed row keeps its row state either way
        assert_eq!(find("API-B24").state, FeatureState::ImplementedUnqualified);
        assert!(find("API-B24").missing.is_empty());
    }
}

/// S1.18 follow-up (SEAM-17 §3.8, #1345's precedence): API-B04's member of `/v1/capabilities` follows the CP-023
/// supervisor's state through the real router. Not hosted: `feature_not_installed`. DENY: hosted but down is
/// `provider_unavailable` naming `product_admin`, never served and never "not installed". ALLOW (paired): hosted and
/// running is the row's own state, `planned` (API-B04 has no rows yet), with no code and no missing member.
#[test]
fn api_b04_follows_the_cp023_provider_state() {
    use crate::mgmt::providers::{ProviderState, ProviderStatus};
    let cases = [
        (
            ProviderState::NotInstalled,
            serde_json::json!({"feature_id": "API-B04", "state": "unavailable", "stage": "M1",
                "code": "feature_not_installed", "missing": [{"provider_role": "product_admin"}]}),
        ),
        (
            ProviderState::Unavailable,
            serde_json::json!({"feature_id": "API-B04", "state": "unavailable", "stage": "M1",
                "code": "provider_unavailable", "missing": [{"provider_role": "product_admin"}]}),
        ),
        (
            ProviderState::Running,
            serde_json::json!({"feature_id": "API-B04", "state": "planned", "stage": "M1"}),
        ),
    ];
    for (n, (state, want)) in cases.into_iter().enumerate() {
        let d = tmp("b04-provider");
        let last = 60 + u8::try_from(n).unwrap();
        let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
            Store::open_settled(&d.0, *node(last).as_bytes()).unwrap(),
        ));
        let h = Arc::new(
            ClaimHost::open(j, node(last), 1_762_400_000_000)
                .unwrap()
                .0
                .with_provider(ProviderStatus::fixed(state)),
        );
        claim(&h, "admin");
        let bearer = format!("Bearer {}", login(&h, "admin"));
        let (status, _, body) = ask(&h, &with_auth("GET", CAPABILITIES_PATH, Some(&bearer)));
        assert_eq!(status, 200, "{body}");
        let v = json(&body);
        let b04 = v["features"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["feature_id"] == "API-B04")
            .cloned()
            .unwrap();
        assert_eq!(b04, want, "{state:?}");
    }
}

/// WP-D3-21 slice 3 (H5'): CP-020 feeds no discovery fact. For each CP-023 state, every CP-020 state leaves the whole
/// `/v1/capabilities` body byte-equal to the host's without CP-020's status, so API-B04 still follows CP-023 alone.
#[test]
fn the_cp020_state_never_changes_capabilities() {
    use crate::mgmt::providers::{ProviderState, ProviderStatus};
    const STATES: [ProviderState; 3] = [
        ProviderState::NotInstalled,
        ProviderState::Unavailable,
        ProviderState::Running,
    ];
    let body_of = |s23: ProviderState, s20: Option<ProviderState>| {
        let d = tmp("caps-cp020");
        let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
            Store::open_settled(&d.0, *node(70).as_bytes()).unwrap(),
        ));
        let mut h = ClaimHost::open(j, node(70), 1_762_400_000_000)
            .unwrap()
            .0
            .with_provider(ProviderStatus::fixed(s23));
        if let Some(s20) = s20 {
            h = h.with_cp020_provider(ProviderStatus::fixed(s20));
        }
        let h = Arc::new(h);
        claim(&h, "admin");
        let bearer = format!("Bearer {}", login(&h, "admin"));
        let (status, _, body) = ask(&h, &with_auth("GET", CAPABILITIES_PATH, Some(&bearer)));
        assert_eq!(status, 200, "{body}");
        body
    };
    for s23 in STATES {
        let base = body_of(s23, None);
        for s20 in STATES {
            assert_eq!(body_of(s23, Some(s20)), base, "{s23:?}/{s20:?}");
        }
    }
    // not vacuous: the same body does change with the CP-023 state
    assert_ne!(
        body_of(ProviderState::NotInstalled, None),
        body_of(ProviderState::Running, None)
    );
}

/// The independent oracle of S4-R4: with no packages store, every operation `discovery::row_dependency` names answers
/// 503 `dependency_unavailable` through the real router (a table entry whose handler does not need the store fails
/// here); and a served operation of the same feature that is not in the table (`system.trust.get`) does not.
#[test]
fn every_store_backed_row_answers_dependency_unavailable_without_the_store() {
    use nv_stx_mgmt_api::discovery::row_dependency;
    let d = tmp("dep-oracle");
    let h = host(&d.0, 23);
    claim(&h, "admin");
    let token = login(&h, "admin");
    let concrete = |template: &str| {
        template
            .split('/')
            .map(|s| match s {
                "{offset}" => "0".to_owned(),
                s if s.starts_with('{') => "pu_00000000000000000000000001".to_owned(),
                s => s.to_owned(),
            })
            .collect::<Vec<_>>()
            .join("/")
    };
    let request = |method: &str, target: &str| {
        let body = if method == "PUT" && target.contains("/chunks/") {
            "x"
        } else {
            "{}"
        };
        format!(
            "{method} {target} HTTP/1.1\r\nhost: node\r\nauthorization: Bearer {token}\r\n\
             idempotency-key: ik_0123456789ABCDEFGHJKMNPQRS\r\nif-match: \"1\"\r\n\
             content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    };
    let mut table = Vec::new();
    let mut others = Vec::new();
    for r in nv_stx_mgmt_api::ROUTES {
        if matches!(r.class, nv_stx_mgmt_api::route::RouteClass::Reserved { .. }) {
            continue;
        }
        if row_dependency(r.operation.0).is_some() {
            table.push(r);
        } else if r.feature == "API-B29" {
            others.push(r);
        }
    }
    // 7: S1.7 PR-2's installation create needs the packages store too
    // 8 and 9: S2.2 task 5b's installation update (PATCH) and view (GET) need it as well
    // 10: S2.2 task 5c's staged-artifact removal
    // 11: S2.2 task 5d-a's installation removal
    // 12: the revoke writer's installation revoke
    assert_eq!(table.len(), 12);
    for r in table {
        let (status, _, body) = ask(&h, &request(r.method.as_str(), &concrete(r.path_template)));
        assert_eq!(status, 503, "{}: {body}", r.operation.0);
        assert_eq!(
            json(&body)["code"],
            "dependency_unavailable",
            "{}",
            r.operation.0
        );
    }
    // the feature's served row outside the table answers, never the 503
    assert_eq!(
        others.iter().map(|r| r.operation.0).collect::<Vec<_>>(),
        ["system.trust.get"]
    );
    let bearer = format!("Bearer {token}");
    for r in others {
        let (status, _, body) = ask(
            &h,
            &with_auth(r.method.as_str(), &concrete(r.path_template), Some(&bearer)),
        );
        assert_eq!(status, 200, "{}: {body}", r.operation.0);
    }
}

/// A host with a footprint host over [`NoHostSources`] and, when given, a development-mode state machine (S5c).
fn config_host(d: &Path, last: u8, dev: Option<Arc<crate::devmode::DevMode>>) -> Arc<ClaimHost> {
    let facts = nv_stx_package::PlatformFacts {
        deployment_profile: nv_stx_package::DeploymentProfile::GenericHost,
        host_class: Some("generic-x86_64-nvme".to_owned()),
        triple: "x86_64-unknown-linux-gnu".to_owned(),
        cpu_features: Vec::new(),
        glibc: "2.35".to_owned(),
        kernel: "6.8".to_owned(),
        os: "ubuntu-22.04".to_owned(),
        bsp: String::new(),
        doca: None,
        card: String::new(),
        installed_abis: std::collections::BTreeMap::new(),
        installed_dependencies: Vec::new(),
        vendor_linked_dependencies: Vec::new(),
    };
    let fp = crate::footprint::FootprintHost::start(Arc::new(NoHostSources), facts);
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(d, *node(last).as_bytes()).unwrap(),
    ));
    Arc::new(
        ClaimHost::open(j, node(last), 1_762_400_000_000)
            .unwrap()
            .0
            .with_footprint(Some(Arc::new(fp)))
            .with_devmode(dev),
    )
}

/// A footprint body with every measured value masked (`value`, `interval_s`, `as_of`), so two reports taken one
/// after the other compare on everything that is not time-varying.
fn mask_measured(v: &mut serde_json::Value) {
    match v {
        serde_json::Value::Object(m) => {
            if m.get("status").and_then(|s| s.as_str()) == Some("measured") {
                for k in ["value", "interval_s", "as_of"] {
                    if let Some(x) = m.get_mut(k) {
                        *x = serde_json::Value::Null;
                    }
                }
            }
            m.values_mut().for_each(mask_measured);
        }
        serde_json::Value::Array(a) => a.iter_mut().for_each(mask_measured),
        _ => {}
    }
}

/// `GET /v1/system/config` (S5c; SEAM-17 §3.22). DENY: no session is 401; the claim's restricted session gets the
/// very refusal `GET /v1/system/footprint` gives it (403 `AUZ_DENIED`) with no view; a host without a footprint host
/// answers as the footprint route does (503), never a view with a fabricated footprint. ALLOW: node.admin gets 200
/// with the pinned body: generation `"0"`, desired `null`, readiness's development, `production_signed`, and a
/// footprint equal to a `GET /v1/system/footprint` taken in the same test (measured values masked).
#[test]
fn the_system_config_needs_node_admin_and_serves_the_view() {
    use nv_stx_mgmt_api::config::{CONFIG_PATH, NodeConfigView};
    use nv_stx_mgmt_api::footprint::FOOTPRINT_PATH;
    let d = tmp("cfg");
    let h = config_host(&d.0.join("a"), 23, None);
    let restricted = claim(&h, "admin");
    let admin = login(&h, "admin");
    let get = |path: &str, t: Option<&str>| {
        ask(
            &h,
            &with_auth("GET", path, t.map(|t| format!("Bearer {t}")).as_deref()),
        )
    };

    // DENY: no session
    let (status, _, body) = get(CONFIG_PATH, None);
    assert_eq!(
        (status, detail(&body)),
        (401, "AUZ_TOKEN_INVALID".to_owned())
    );
    // DENY: the restricted claim session, refused exactly as the footprint route refuses it
    let (status, _, body) = get(CONFIG_PATH, Some(&restricted));
    assert_eq!(
        (status, detail(&body)),
        (403, "AUZ_DENIED".to_owned()),
        "{body}"
    );
    assert!(!body.contains("verification_policy"), "no view: {body}");
    let (fs, _, fbody) = get(FOOTPRINT_PATH, Some(&restricted));
    assert_eq!((status, detail(&body)), (fs, detail(&fbody)));

    // ALLOW: node.admin
    let (status, _, body) = get(CONFIG_PATH, Some(&admin));
    assert_eq!(status, 200, "{body}");
    let typed: NodeConfigView = serde_json::from_str(&body).expect("the strict decode");
    assert_eq!(typed.generation.get(), 0);
    let mut v = json(&body);
    let mut footprint = v
        .as_object_mut()
        .unwrap()
        .remove("footprint")
        .expect("footprint is present");
    assert_eq!(
        v,
        serde_json::json!({
            "node_id": node(23).to_text(),
            "authority_scope": "node",
            "generation": "0",
            "desired": null,
            "development": {"mode": "production", "development_epoch": "1"},
            "verification_policy": {"mode": "production_signed"},
        })
    );
    assert!(
        body.contains(r#""desired":null"#),
        "desired is sent: {body}"
    );
    // development is readiness's
    let (status, _, ready) = get(READINESS_PATH, Some(&admin));
    assert_eq!(status, 200, "{ready}");
    assert_eq!(v["development"], json(&ready)["development"]);
    // footprint is the footprint route's body
    let (status, _, fbody) = get(FOOTPRINT_PATH, Some(&admin));
    assert_eq!(status, 200, "{fbody}");
    let mut want = json(&fbody);
    mask_measured(&mut footprint);
    mask_measured(&mut want);
    assert_eq!(footprint, want);

    // a host without a footprint host: the config route answers as the footprint route does, never a view
    let plain = host(&d.0.join("b"), 24);
    claim(&plain, "admin");
    let bearer = format!("Bearer {}", login(&plain, "admin"));
    let (cs, _, cbody) = ask(&plain, &with_auth("GET", CONFIG_PATH, Some(&bearer)));
    let (fs, _, fbody) = ask(&plain, &with_auth("GET", FOOTPRINT_PATH, Some(&bearer)));
    assert_eq!(cs, 503, "{cbody}");
    assert_eq!((cs, detail(&cbody)), (fs, detail(&fbody)));
    assert!(!cbody.contains("verification_policy"), "{cbody}");
}

/// `GET /v1/system/config` on a development bed (S5c-R3): `verification_policy` is the package verifier's own
/// admission mode. Before the enable `production_signed`; after it `development_unsigned_allowed` with the state
/// machine's epoch, and `development` still equals readiness's.
#[test]
fn the_system_config_reports_the_development_policy() {
    use nv_stx_mgmt_api::config::CONFIG_PATH;
    use nv_stx_package::verify::AdmissionMode;
    let d = tmp("cfg-dev");
    let card = crate::devmode::tests::dev_card(&d.0.join("dev"), true);
    let h = config_host(&d.0.join("a"), 25, Some(Arc::clone(&card.dev)));
    claim(&h, "admin");
    let bearer = format!("Bearer {}", login(&h, "admin"));
    let get = |path: &str| ask(&h, &with_auth("GET", path, Some(&bearer)));

    let (status, _, body) = get(CONFIG_PATH);
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        json(&body)["verification_policy"],
        serde_json::json!({"mode": "production_signed"})
    );

    card.dev
        .enable(
            crate::devmode::tests::ROOT,
            &crate::devmode::tests::request(Some("area")),
        )
        .unwrap();
    let s = card.dev.state();
    let AdmissionMode::Development { epoch } = super::package::admission_mode(Some(&*card.dev))
    else {
        panic!("the enabled card admits unsigned code");
    };
    assert_eq!(epoch.get(), s.epoch.get());
    let (status, _, body) = get(CONFIG_PATH);
    assert_eq!(status, 200, "{body}");
    let v = json(&body);
    assert_eq!(
        v["verification_policy"],
        serde_json::json!({
            "mode": "development_unsigned_allowed",
            "development_epoch": s.epoch.get().to_string(),
        })
    );
    assert_eq!(v["development"]["mode"], "development");
    let (_, _, ready) = get(READINESS_PATH);
    assert_eq!(v["development"], json(&ready)["development"]);
    assert_eq!(v["generation"], "0");
    assert!(v["desired"].is_null());
}

/// `POST /v1/system/config/export` (SEAM-17 §3.22, export v1), sent as `nv-stxctl config export` sends it
/// (`config::export_request`). DENY: no session is 401; the claim's restricted session and a full session of a
/// `node.read-only` account get the refusal `GET /v1/system/config` gives them (403 `AUZ_DENIED`) with no document;
/// a body with a member is 422 `MGT_FIELD_INVALID`; a GET of the export path is the router's concealed 404. ALLOW:
/// node.admin gets 200 and the body decodes strictly as `NodeConfigExport` with this node's ID, generation `"0"` and
/// document `null`, the same for `{}`, and the export changes nothing (a second export is byte-equal).
#[test]
fn the_config_export_needs_node_admin_and_serves_the_redacted_document() {
    use nv_stx_mgmt_api::config::{
        CONFIG_EXPORT_PATH, CONFIG_PATH, NodeConfigExport, export_request,
    };
    let d = tmp("cfg-export");
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(&d.0, *node(26).as_bytes()).unwrap(),
    ));
    let h = Arc::new(
        ClaimHost::open(Arc::clone(&j), node(26), 1_762_400_000_000)
            .unwrap()
            .0,
    );
    let export = |h: &Arc<ClaimHost>, t: Option<&str>| {
        ask(h, export_request("node", t, "t/1").unwrap().as_bytes())
    };
    // a refusal with no document, the same one GET /v1/system/config gives
    let refused = |h: &Arc<ClaimHost>, who: &str, t: &str| {
        let (status, _, body) = export(h, Some(t));
        assert_eq!(status, 403, "{who}: {body}");
        assert_eq!(
            (status, detail(&body)),
            (403, "AUZ_DENIED".to_owned()),
            "{who}: {body}"
        );
        assert!(!body.contains("document"), "{who}: no document: {body}");
        let (gs, _, gbody) = ask(
            h,
            &with_auth("GET", CONFIG_PATH, Some(&format!("Bearer {t}"))),
        );
        assert_eq!((status, detail(&body)), (gs, detail(&gbody)), "{who}");
    };

    // DENY: no session
    let (status, _, body) = export(&h, None);
    assert_eq!(
        (status, detail(&body)),
        (401, "AUZ_TOKEN_INVALID".to_owned())
    );
    // DENY: the claim's restricted session
    let restricted = claim(&h, "admin");
    refused(&h, "the restricted session", &restricted);
    // DENY: a full session of a node.read-only account
    seed_account(&j, "reader", &["node.read-only"], 0x61);
    // the restart folds the new account
    drop(h);
    let h = Arc::new(
        ClaimHost::open(Arc::clone(&j), node(26), 1_762_400_000_000)
            .unwrap()
            .0,
    );
    let reader = login(&h, "reader");
    refused(&h, "node.read-only", &reader);

    let admin = login(&h, "admin");
    let export_with = |body: &str| {
        let req = format!(
            "POST {CONFIG_EXPORT_PATH} HTTP/1.1\r\nhost: node\r\nauthorization: Bearer {admin}\r\n\
             content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        );
        ask(&h, req.as_bytes())
    };
    // DENY: the export takes no member
    let (status, _, body) = export_with(r#"{"include_secrets":true}"#);
    assert_eq!(
        (status, detail(&body)),
        (422, "MGT_FIELD_INVALID".to_owned()),
        "{body}"
    );
    // DENY: a GET of the export path has no registry row: the router's concealed not_found
    let (status, _, body) = ask(
        &h,
        &with_auth("GET", CONFIG_EXPORT_PATH, Some(&format!("Bearer {admin}"))),
    );
    assert_eq!(status, 404, "{body}");
    assert!(json(&body).get("detail_code").is_none(), "concealed");

    // ALLOW: node.admin, an empty body
    let (status, _, body) = export(&h, Some(&admin));
    assert_eq!(status, 200, "{body}");
    let typed: NodeConfigExport = serde_json::from_str(&body).expect("the strict decode");
    assert_eq!(typed.generation.get(), 0);
    assert_eq!(
        json(&body),
        serde_json::json!({
            "node_id": node(26).to_text(),
            "authority_scope": "node",
            "generation": "0",
            "document": null,
        })
    );
    assert!(
        body.contains(r#""document":null"#),
        "document is sent: {body}"
    );
    // ALLOW: `{}` is no member too; no side effect, so the answer is the same
    let (status, _, again) = export_with("{}");
    assert_eq!((status, &again), (200, &body));
}

/// `GET /v1/readiness` (S6-R4; INV-MGT-02): management ready, data not ready and unconfigured, the three roles
/// unassigned, nothing installed. Without a development state machine the mode reads `production`/`1`; with one it
/// is that machine's mode and epoch, and `agent.admin.local` is listed.
#[test]
fn readiness_is_the_empty_host_with_the_development_mode() {
    let d = tmp("ready");
    let card = crate::devmode::tests::dev_card(&d.0.join("dev"), false);
    let plain = host(&d.0.join("a"), 18);
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(&d.0.join("b"), *node(19).as_bytes()).unwrap(),
    ));
    let with_dev = Arc::new(
        ClaimHost::open(j, node(19), 1_762_400_000_000)
            .unwrap()
            .0
            .with_devmode(Some(Arc::clone(&card.dev))),
    );
    let s = card.dev.state();
    for (h, mode, epoch, admin) in [
        (&plain, "production".to_owned(), "1".to_owned(), false),
        (
            &with_dev,
            s.mode.as_str().to_owned(),
            s.epoch.get().to_string(),
            true,
        ),
    ] {
        claim(h, "admin");
        let bearer = format!("Bearer {}", login(h, "admin"));
        let (status, _, body) = ask(h, &with_auth("GET", READINESS_PATH, Some(&bearer)));
        assert_eq!(status, 200, "{body}");
        let r: Readiness = serde_json::from_str(&body).unwrap();
        assert!(r.management.ready);
        assert!(!r.data.ready);
        assert_eq!(r.data.state, "unconfigured");
        assert_eq!(r.roles.len(), 3);
        for (role, want) in r.roles.iter().zip(["lb", "storage", "kms"]) {
            assert_eq!(role.role, want);
            assert!(!role.assigned && !role.ready, "{want}");
        }
        assert_eq!(r.installed_count, 0);
        assert_eq!(
            (
                r.development.mode.as_str(),
                r.development.development_epoch.as_str()
            ),
            (mode.as_str(), epoch.as_str())
        );
        assert_eq!(
            r.management
                .listeners
                .iter()
                .any(|l| l == "agent.admin.local"),
            admin
        );
        assert!(r.as_of.as_str().starts_with("2025-"), "{:?}", r.as_of);
    }
}

/// S4.17, the q122 follow-up: the lb's and storage's feed advisories (the data-stack sample's `STATUS=` read) appear in
/// `GET /v1/readiness` `data.advisories`, an alert that never decides readiness.
/// - ALLOW: data stack up, a stale feed on a role: `data` stays ready with no reason and lists `revocation_feed_stale`.
/// - DENY (no masking either way): data stack down with the same advisory: still not ready, the advisory still shown;
///   and an up stack whose roles name none lists none.
#[test]
fn s4_17_role_feed_advisories_show_in_readiness_and_never_decide_it() {
    use crate::mgmt::data_stack::DataStack;
    use nv_stx_config::readiness::AdvisoryCode;
    let d = tmp("ready-adv");
    for (i, (up, named)) in [
        (true, vec![AdvisoryCode::RevocationFeedStale]),
        (false, vec![AdvisoryCode::RevocationFeedStale]),
        (true, vec![]),
    ]
    .into_iter()
    .enumerate()
    {
        let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
            Store::open_settled(&d.0.join(format!("h{i}")), *node(30).as_bytes()).unwrap(),
        ));
        let named2 = named.clone();
        let ds = DataStack::with_advisories(Arc::new(move || up), Arc::new(move || named2.clone()));
        ds.sample();
        let h = Arc::new(
            ClaimHost::open(j, node(30), 1_762_400_000_000)
                .unwrap()
                .0
                .with_data_stack(Some(ds)),
        );
        claim(&h, "admin");
        let bearer = format!("Bearer {}", login(&h, "admin"));
        let (status, _, body) = ask(&h, &with_auth("GET", READINESS_PATH, Some(&bearer)));
        assert_eq!(status, 200, "{body}");
        let r: Readiness = serde_json::from_str(&body).unwrap();
        assert_eq!(r.data.ready, up, "{body}");
        // an advisory never becomes a reason: an up stack has none, a down one only the empty host's own
        if up {
            assert!(r.data.reasons.is_empty(), "{body}");
        }
        assert!(
            !r.data
                .reasons
                .iter()
                .any(|x| x.starts_with("revocation_feed")),
            "{body}"
        );
        assert_eq!(r.data.advisories, named, "{body}");
    }
}

/// `GET /v1/readiness` lists `agent.recovery.local` only once the recovery socket is bound (WP-D1-18 slice 1b):
/// DENY: before the bind (or when it failed: no group) it is absent; ALLOW: after `set_bound` it is listed, and the
/// other listeners are unchanged.
#[test]
fn readiness_lists_the_recovery_socket_only_once_it_is_bound() {
    let d = tmp("ready-rec");
    let h = host(&d.0, 21);
    claim(&h, "admin");
    let bearer = format!("Bearer {}", login(&h, "admin"));
    let listeners = |h: &Arc<ClaimHost>| {
        let (status, _, body) = ask(h, &with_auth("GET", READINESS_PATH, Some(&bearer)));
        assert_eq!(status, 200, "{body}");
        serde_json::from_str::<Readiness>(&body)
            .unwrap()
            .management
            .listeners
    };
    let before = listeners(&h);
    assert!(
        !before.iter().any(|l| l == "agent.recovery.local"),
        "{before:?}"
    );
    h.recovery.login.set_bound();
    let after = listeners(&h);
    assert!(
        after.iter().any(|l| l == "agent.recovery.local"),
        "{after:?}"
    );
    assert_eq!(
        after
            .iter()
            .filter(|l| *l != "agent.recovery.local")
            .collect::<Vec<_>>(),
        before.iter().collect::<Vec<_>>()
    );
}

/// `GET /v1/openapi.json` (§3.25 "Served document"): every served network registry row's operation is in it, and no
/// Reserved or (while the agent has no dispatch) ProductDispatch row's operation is (nor a path left with none). A LocalOnly row is served on `agent.mgmt.local` only, so
/// neither its operation nor any `/local/v1` path is in the network document.
#[test]
fn openapi_json_serves_only_the_non_planned_operations() {
    let d = tmp("oas");
    let h = host(&d.0, 20);
    claim(&h, "admin");
    let bearer = format!("Bearer {}", login(&h, "admin"));
    let (status, _, body) = ask(&h, &with_auth("GET", OPENAPI_PATH, Some(&bearer)));
    assert_eq!(status, 200, "{body}");
    let doc = json(&body);
    let mut local_only = 0;
    for r in nv_stx_mgmt_api::ROUTES {
        let op = &doc["paths"][r.path_template][r.method.as_str().to_lowercase()];
        if matches!(r.class, RouteClass::Reserved { .. }) {
            assert!(op.is_null(), "{} is Reserved but served", r.operation.0);
            assert!(!body.contains(r.operation.0), "{}", r.operation.0);
        } else if matches!(r.class, RouteClass::ProductDispatch { .. }) {
            // KMS 2e (ii-a2): not served on this host until the agent's dispatch exists (planned, INV-MGT-34; the first
            // row is cluster authority only, 421 here), so it is left out like a Reserved row
            assert!(
                op.is_null(),
                "{} is ProductDispatch but served",
                r.operation.0
            );
            assert!(!body.contains(r.operation.0), "{}", r.operation.0);
        } else if matches!(r.class, RouteClass::LocalOnly | RouteClass::Recovery { .. }) {
            local_only += 1;
            // no operation under its path and method (the path may carry a network row of another method: the
            // console-binding item's GET beside the local DELETE); its operation name is checked below
            assert!(
                op.is_null(),
                "{} is LocalOnly or Recovery but in the network document",
                r.operation.0
            );
            assert!(!body.contains(r.operation.0), "{}", r.operation.0);
        } else {
            assert_eq!(op["operationId"], r.operation.0);
        }
    }
    assert!(local_only >= 1, "the registry has a LocalOnly row");
    let paths = doc["paths"].as_object().unwrap();
    assert!(!paths.is_empty());
    let local: Vec<&String> = paths.keys().filter(|p| p.starts_with("/local/")).collect();
    assert!(local.is_empty(), "{local:?}");
    assert!(!body.contains("/local/v1"), "{body}");
}

/// A Reserved row (`GET /v1/system/upgrades`, INV-MGT-34; `GET /v1/operations` is served since S6e-2). DENY: without a
/// session it is the 401, before the planned answer. ALLOW: with one it is 501 `ERR_FEATURE_PLANNED`, never the
/// concealed 404.
#[test]
fn a_reserved_row_answers_planned_only_to_a_session() {
    let d = tmp("reserved");
    let h = host(&d.0, 21);
    claim(&h, "admin");
    let bearer = format!("Bearer {}", login(&h, "admin"));
    let (status, _, body) = ask(&h, &with_auth("GET", "/v1/system/upgrades", None));
    assert_eq!(
        (status, detail(&body)),
        (401, "AUZ_TOKEN_INVALID".to_owned())
    );
    let (status, _, body) = ask(&h, &with_auth("GET", "/v1/system/upgrades", Some(&bearer)));
    assert_eq!(
        (status, detail(&body)),
        (501, "ERR_FEATURE_PLANNED".to_owned()),
        "{body}"
    );
}

/// WP-D1-02 S2.2 task 7 (XO cut (a)) reserved five `/v1/system/service-upgrades` rows (SEAM-17 §3.12); task 7b serves
/// the native-dependency plan, view and start, and the list and `/cancel` stay Reserved, so each answers planned and
/// serves nothing (INV-MGT-34). DENY: without a session each is the 401, before the planned answer. ALLOW: with the
/// administrator's session each is 501 `ERR_FEATURE_PLANNED` (`unsupported_feature`), never the concealed 404 or a
/// silent success.
#[test]
fn the_service_upgrade_rows_answer_planned_only_to_a_session() {
    let d = tmp("service-upgrades");
    let h = host(&d.0, 21);
    claim(&h, "admin");
    let bearer = format!("Bearer {}", login(&h, "admin"));
    let id = "op_00000000000000000000000000";
    let rows = [
        ("GET", "/v1/system/service-upgrades".to_owned()),
        ("POST", format!("/v1/system/service-upgrades/{id}/cancel")),
    ];
    for (method, path) in &rows {
        let (row, _) = nv_stx_mgmt_api::route::resolve(method, path).expect("a registry row");
        assert!(
            row.operation.0.starts_with("system.service_upgrades."),
            "{method} {path}"
        );
        assert_eq!(
            row.class,
            nv_stx_mgmt_api::route::RouteClass::Reserved { stage: "D1" }
        );
        let (status, _, body) = ask(&h, &with_auth(method, path, None));
        assert_eq!(
            (status, detail(&body)),
            (401, "AUZ_TOKEN_INVALID".to_owned()),
            "{method} {path}"
        );
        let (status, _, body) = ask(&h, &with_auth(method, path, Some(&bearer)));
        assert_eq!(
            (status, detail(&body)),
            (501, "ERR_FEATURE_PLANNED".to_owned()),
            "{method} {path}: {body}"
        );
        assert_eq!(json(&body)["code"], "unsupported_feature", "{body}");
    }
}

/// The J1 `mgt.session.*` events in the journal, in order: (kind, action, actor principal, target session ID).
fn session_events(store: &Arc<Mutex<Store>>) -> Vec<(u32, u32, Vec<u8>, Vec<u8>)> {
    use nv_stx_telemetry::audit::proto::actor::Actor as A;
    let s = store.lock().unwrap();
    s.frames()
        .iter()
        .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
        .map(|f| {
            nv_stx_telemetry::audit::decode(&f.payload)
                .unwrap()
                .event()
                .clone()
        })
        .filter(|ev| ev.kind_code >> 16 == 0x0007 && (4..=5).contains(&(ev.kind_code & 0xFFFF)))
        .map(|ev| {
            let Some(A::Principal(a)) = ev.actor.as_ref().unwrap().actor.clone() else {
                panic!("actor {:?}", ev.actor);
            };
            assert_eq!(a.realm, "local");
            let t = ev.target.as_ref().unwrap();
            assert_eq!(t.resource_kind, "node_session");
            (
                ev.kind_code,
                ev.action,
                a.principal_id,
                t.resource_id.clone(),
            )
        })
        .collect()
}

/// WP-D0-11 (S1.11): a login writes `mgt.session.created` (action 8) and a logout `mgt.session.revoked` (action 9)
/// before the answer, naming the session's principal and the session; a refused login or logout writes neither.
#[test]
fn login_and_logout_write_their_session_audit_records() {
    use nv_stx_telemetry::audit::kinds::{MGT_SESSION_CREATED, MGT_SESSION_REVOKED};
    let d = tmp("session-audit");
    let store = Arc::new(Mutex::new(
        Store::open_settled(&d.0, *node(9).as_bytes()).unwrap(),
    ));
    let j: Arc<Mutex<dyn Journal>> = store.clone();
    let h = Arc::new(ClaimHost::open(j, node(9), 1_762_400_000_000).unwrap().0);
    claim(&h, "admin");
    // the claim's restricted session is audited in the claim (action 2 local.node.claim)
    let got = session_events(&store);
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!((got[0].0, got[0].1), (MGT_SESSION_CREATED, 2));
    let principal = got[0].2.clone();
    assert_eq!(principal.len(), 16);

    // ALLOW: a login is audited with its session
    let (status, _, body) = ask(&h, &login_request("local", "admin", PW));
    assert_eq!(status, 201, "{body}");
    let v = json(&body);
    let sid = CredentialId::parse_text(v["session"]["session_id"].as_str().unwrap()).unwrap();
    let token = v["access_token"].as_str().unwrap().to_owned();
    let got = session_events(&store);
    assert_eq!(got.len(), 2, "{got:?}");
    assert_ne!(
        got[0].3,
        sid.as_bytes().to_vec(),
        "the claim's session is another session"
    );
    assert_eq!(
        got[1],
        (
            MGT_SESSION_CREATED,
            8,
            principal.clone(),
            sid.as_bytes().to_vec()
        )
    );

    // DENY: a wrong password issues nothing and records no session event
    let (status, _, body) = ask(&h, &login_request("local", "admin", "wrong"));
    assert_eq!(status, 401, "{body}");
    assert_eq!(session_events(&store).len(), 2);

    // ALLOW: the logout is audited with the same session
    let bearer = format!("Bearer {token}");
    let (status, _, body) = ask(
        &h,
        &with_auth("DELETE", CURRENT_SESSION_PATH, Some(&bearer)),
    );
    assert_eq!(status, 204, "{body}");
    let got = session_events(&store);
    assert_eq!(
        got[2..],
        [(MGT_SESSION_REVOKED, 9, principal, sid.as_bytes().to_vec())]
    );

    // DENY: a second logout of the revoked session is refused and records nothing
    let (status, _, body) = ask(
        &h,
        &with_auth("DELETE", CURRENT_SESSION_PATH, Some(&bearer)),
    );
    assert_eq!(
        (status, detail(&body)),
        (401, "AUZ_SESSION_REVOKED".to_owned())
    );
    assert_eq!(session_events(&store).len(), 3);
}

/// The J1 refused-login events in the journal, in order: (kind, denial reason, source key, suppressed). Each is
/// anonymous, targets the node with action 8 and carries `MgtLoginRefused`.
fn login_refusals(store: &Arc<Mutex<Store>>) -> Vec<(u32, String, Vec<u8>, u32)> {
    use nv_stx_telemetry::audit::kinds::{MGT_SESSION_LOGIN_FAILED, MGT_SESSION_LOGIN_THROTTLED};
    use nv_stx_telemetry::audit::proto::actor::Actor as A;
    use nv_stx_telemetry::audit::proto::audit_details::Details as D;
    use nv_stx_telemetry::audit::proto::audit_outcome::Outcome as O;
    let s = store.lock().unwrap();
    s.frames()
        .iter()
        .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
        .map(|f| {
            nv_stx_telemetry::audit::decode(&f.payload)
                .unwrap()
                .event()
                .clone()
        })
        .filter(|ev| {
            ev.kind_code == MGT_SESSION_LOGIN_FAILED || ev.kind_code == MGT_SESSION_LOGIN_THROTTLED
        })
        .map(|ev| {
            assert!(matches!(
                ev.actor.as_ref().unwrap().actor,
                Some(A::Anonymous(_))
            ));
            assert_eq!(ev.action, 8);
            let t = ev.target.as_ref().unwrap();
            assert!(t.resource_kind.is_empty() && t.resource_id.is_empty());
            let Some(O::Denied(d)) = ev.outcome.as_ref().unwrap().outcome.clone() else {
                panic!("outcome {:?}", ev.outcome);
            };
            let m = match ev.details.as_ref().unwrap().details.clone() {
                Some(D::MgtSessionLoginFailed(m) | D::MgtSessionLoginThrottled(m)) => m,
                other => panic!("details {other:?}"),
            };
            (ev.kind_code, d.reason, m.source_key, m.suppressed)
        })
        .collect()
}

/// WP-D0-11 (S1.11 item 4): refused logins are folded per source and kind. Guessing buys one `login_failed` record per
/// source per window, not one `fdatasync` per attempt, and the throttle's refusals one `login_throttled`; the folded
/// count is written at a clean stop. A correct login is still audited as a session.
#[test]
fn refused_logins_are_folded_per_source_and_flushed_at_stop() {
    use nv_stx_auth::local::limiter::PAIR_FREE;
    use nv_stx_telemetry::audit::kinds::{MGT_SESSION_LOGIN_FAILED, MGT_SESSION_LOGIN_THROTTLED};
    let d = tmp("login-fold");
    let store = Arc::new(Mutex::new(
        Store::open_settled(&d.0, *node(9).as_bytes()).unwrap(),
    ));
    let j: Arc<Mutex<dyn Journal>> = store.clone();
    let h = Arc::new(ClaimHost::open(j, node(9), 1_762_400_000_000).unwrap().0);
    claim(&h, "admin");

    // ALLOW: a correct login writes its session record and no refusal
    let (status, _, body) = ask(&h, &login_request("local", "admin", PW));
    assert_eq!(status, 201, "{body}");
    assert!(login_refusals(&store).is_empty());
    assert_eq!(session_events(&store).len(), 2);

    // DENY: PAIR_FREE wrong passwords from one source are PAIR_FREE 401s and one record, the window's first
    for _ in 0..PAIR_FREE {
        let (status, _, body) = ask(&h, &login_request("local", "admin", "wrong"));
        assert_eq!(
            (status, detail(&body)),
            (401, "AUZ_LOGIN_FAILED".to_owned())
        );
    }
    let frames = store.lock().unwrap().frames().len();
    assert_eq!(
        login_refusals(&store),
        [(
            MGT_SESSION_LOGIN_FAILED,
            "AUZ_LOGIN_FAILED".to_owned(),
            SOURCE.to_vec(),
            0
        )]
    );
    // DENY: the throttle's refusals write one login_throttled record, then fold
    for _ in 0..3 {
        let (status, _, body) = ask(&h, &login_request("local", "admin", "wrong"));
        assert_eq!(
            (status, detail(&body)),
            (429, "AUZ_RATE_LIMITED".to_owned())
        );
    }
    let got = login_refusals(&store);
    assert_eq!(got.len(), 2, "{got:?}");
    assert_eq!(
        got[1],
        (
            MGT_SESSION_LOGIN_THROTTLED,
            "AUZ_RATE_LIMITED".to_owned(),
            SOURCE.to_vec(),
            0
        )
    );
    assert_eq!(
        store.lock().unwrap().frames().len(),
        frames + 1,
        "one write for three refusals"
    );

    // a clean stop writes each fold's outstanding count: PAIR_FREE - 1 failures and 2 throttled refusals
    h.flush_refusals();
    let got = login_refusals(&store);
    assert_eq!(
        got[2..],
        [
            (
                MGT_SESSION_LOGIN_FAILED,
                "AUZ_LOGIN_FAILED".to_owned(),
                SOURCE.to_vec(),
                PAIR_FREE - 1
            ),
            (
                MGT_SESSION_LOGIN_THROTTLED,
                "AUZ_RATE_LIMITED".to_owned(),
                SOURCE.to_vec(),
                2
            ),
        ]
    );
    // nothing is held twice
    h.flush_refusals();
    assert_eq!(login_refusals(&store).len(), 4);
}

/// DENY (SEAM-12 INV-NET-36, SEAM-17 INV-MGT-23): the development routes are never served on `agent.mgmt` or
/// `agent.mgmt.cluster`, even to the node's administrator: on `agent.mgmt` enable, disable and the status answer the
/// concealed 404; on `agent.mgmt.cluster` the node credential is refused before any route (the cluster realm fails
/// closed with `AUZ_DEPENDENCY_UNAVAILABLE`).
#[test]
fn development_routes_do_not_exist_on_the_tcp_listeners() {
    let d = tmp("dev-tcp");
    let a = host(&d.0, 15);
    claim(&a, "admin");
    let token = login(&a, "admin");
    let body = r#"{"disposable_data_area":"a","reason":"r"}"#;
    for (method, target) in [
        ("POST", crate::mgmt::admin::ENABLE_PATH),
        ("POST", crate::mgmt::admin::DISABLE_PATH),
        ("GET", crate::mgmt::local::DEVELOPMENT_STATUS_PATH),
    ] {
        let req = format!(
            "{method} {target} HTTP/1.1\r\nhost: node\r\nauthorization: Bearer {token}\r\n\
             idempotency-key: ik_0123456789ABCDEFGHJKMNPQRS\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        );
        for (authority, want) in [
            (Authority::Node, (404, "not_found")),
            (Authority::Cluster, (503, "AUZ_DEPENDENCY_UNAVAILABLE")),
        ] {
            let (status, _, resp) = ask_on(&a, authority, req.as_bytes());
            assert_eq!(
                (status, detail(&resp).as_str()),
                want,
                "{method} {target} {authority:?}: {resp}"
            );
        }
    }
}

/// KMS 2e (ii-a2): the first ProductDispatch row, `PATCH /v1/namespaces/{namespace_id}/security-profile` (cluster
/// authority only, CP-023's `product_admin`), as a well-formed request: If-Match, Idempotency-Key and a JSON body.
fn security_profile_patch(target: &str, authorization: Option<&str>) -> Vec<u8> {
    let body = r#"{"encryption_default":{"kind":"none"}}"#;
    let auth = authorization.map_or_else(String::new, |a| format!("authorization: {a}\r\n"));
    format!(
        "PATCH {target} HTTP/1.1\r\nhost: node\r\n{auth}if-match: \"r1\"\r\n\
         idempotency-key: ik_0123456789ABCDEFGHJKMNPQRV\r\ncontent-type: application/json\r\n\
         content-length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

const SECURITY_PROFILE: &str = "/v1/namespaces/ns_01h00000000000000000000035/security-profile";

/// KMS 2e (ii-a2) DENY (SEAM-17 INV-MGT-03): the cluster-only ProductDispatch row reached on `agent.mgmt` is
/// misdirected, 421 `MGT_AUTHORITY_MISMATCH`, before any handler: for the node administrator's full session and the
/// claim's restricted one alike, with or without a query string, and the host journal is unchanged. A request with no
/// session is still the 401 every node route gives (the session comes first).
#[test]
fn a_cluster_product_dispatch_row_on_agent_mgmt_is_misdirected_before_any_handler() {
    let d = tmp("pd-node");
    let h = host(&d.0, 16);
    let restricted = format!("Bearer {}", claim(&h, "admin"));
    let admin = format!("Bearer {}", login(&h, "admin"));
    let (row, _) = nv_stx_mgmt_api::route::resolve("PATCH", SECURITY_PROFILE).unwrap();
    assert!(matches!(
        row.class,
        nv_stx_mgmt_api::route::RouteClass::ProductDispatch { .. }
    ));
    assert!(row.authorities.cluster && !row.authorities.node);
    let journal = journal_bytes(&d.0);
    for (who, bearer) in [("admin", &admin), ("restricted", &restricted)] {
        for target in [
            SECURITY_PROFILE.to_owned(),
            format!("{SECURITY_PROFILE}?x=1"),
        ] {
            let (status, _, body) = ask(&h, &security_profile_patch(&target, Some(bearer)));
            assert_eq!(
                (status, detail(&body).as_str()),
                (421, "MGT_AUTHORITY_MISMATCH"),
                "{who} {target}: {body}"
            );
        }
    }
    assert_eq!(journal_bytes(&d.0), journal, "nothing was journalled");
    let (status, _, body) = ask(&h, &security_profile_patch(SECURITY_PROFILE, None));
    assert_eq!(status, 401, "{body}");
}

/// KMS 2e (ii-a2) DENY (SEAM-17 OD-MGT-27, SEAM-14 INV-AUZ-04): on `agent.mgmt.cluster`, which has no session verifier
/// on this host yet, the cluster-only ProductDispatch row fails closed with the realm's 503 `AUZ_DEPENDENCY_UNAVAILABLE`
/// before any routing, whatever the credential (the node token, which is no cluster credential, or none): the route's
/// existence is told to no unauthenticated caller, and nothing is journalled. Its planned answer (501) comes after
/// authentication once a cluster verifier exists. PRESERVE: the same refusal for a node route (`GET /v1/me`) and the
/// row's path under a method no row serves, so the row is not singled out.
#[test]
fn a_cluster_product_dispatch_row_on_the_cluster_listener_fails_closed() {
    let d = tmp("pd-cluster");
    let h = host(&d.0, 17);
    claim(&h, "admin");
    let admin = format!("Bearer {}", login(&h, "admin"));
    let journal = journal_bytes(&d.0);
    for auth in [Some(admin.as_str()), None] {
        for target in [
            SECURITY_PROFILE.to_owned(),
            format!("{SECURITY_PROFILE}?x=1"),
        ] {
            let (status, _, body) = ask_on(
                &h,
                Authority::Cluster,
                &security_profile_patch(&target, auth),
            );
            assert_eq!(
                (status, detail(&body).as_str()),
                (503, "AUZ_DEPENDENCY_UNAVAILABLE"),
                "{auth:?} {target}: {body}"
            );
        }
    }
    assert_eq!(journal_bytes(&d.0), journal, "nothing was journalled");
    // PRESERVE: the cluster realm still refuses everything else
    for req in [
        with_auth("GET", ME_PATH, Some(&admin)),
        with_auth("GET", SECURITY_PROFILE, Some(&admin)),
    ] {
        let (status, _, body) = ask_on(&h, Authority::Cluster, &req);
        assert_eq!(
            (status, detail(&body).as_str()),
            (503, "AUZ_DEPENDENCY_UNAVAILABLE"),
            "{body}"
        );
    }
}

/// S6m: a host for node `n` over a journal handle the test keeps, so it can inject records.
fn audit_host(dir: &Path, n: u8) -> (Arc<Mutex<Store>>, Arc<ClaimHost>) {
    let s = Arc::new(Mutex::new(
        Store::open_settled(dir, *node(n).as_bytes()).unwrap(),
    ));
    let j: Arc<Mutex<dyn Journal>> = s.clone();
    let h = Arc::new(ClaimHost::open(j, node(n), 1_762_400_000_000).unwrap().0);
    (s, h)
}

/// `GET /v1/system/audit<query>` as `nv-stxctl system audit list` sends it.
fn audit_get(h: &Arc<ClaimHost>, query: &str, t: Option<&str>) -> (u16, String, String) {
    let target = format!("{}{query}", nv_stx_mgmt_api::audit::AUDIT_PATH);
    let rq =
        nv_stx_mgmt_api::health::get_request(&target, "node:7443", t, "nv-stxctl/test").unwrap();
    ask(h, rq.as_bytes())
}

/// Appends a session event with fixed IDs and time through the journal's audit-only door; returns its seq.
fn inject_session_event(
    j: &Arc<Mutex<Store>>,
    n: u8,
    id: u8,
    e: super::super::session_audit::SessionEvent,
) -> u64 {
    let ev = super::super::session_audit::event(
        [id; 16],
        *node(n).as_bytes(),
        1_762_400_000_123_000_000,
        [0x22; 16],
        [0x33; 16],
        e,
    );
    let bytes = nv_stx_telemetry::audit::encode(&ev).unwrap();
    let decoded = nv_stx_telemetry::audit::decode(&bytes).unwrap();
    j.lock().unwrap().append_audit_event(&decoded).unwrap()
}

/// The refused-login item `GET /v1/system/audit` serves for the event of
/// [`a_refused_login_lists_through_the_route_without_its_source_key`], byte for byte (nv-stxctl's fixture holds the
/// same text).
const REFUSED_ITEM: &str = r#"{"position":"8","event_id":"au_2tb9d5mpjtb9d5mpjtb9d5mpjt","kind":"mgt.session.login_failed","kind_code":458758,"occurred_at":"2025-11-06T03:33:20.123Z","action":8,"outcome":{"result":"denied","code":"AUZ_LOGIN_FAILED"},"actor":{"form":"anonymous"},"target":{"kind":"node","id":null},"source":{"service":"agent","node_id":"nd_2000000000000000000000001q"},"request_id":null,"operation_id":null,"reason":null,"mode":{"mode":"production","development_epoch":null},"claim_class":"runtime_observed","sealed":false,"verified":false,"details_omitted":true}"#;

/// #1310 MED-3: a refused login (`session_audit::refused_event` with a known source key) listed through
/// `GET /v1/system/audit` is exactly [`REFUSED_ITEM`]: an anonymous actor, the node target (LOW-1: never an empty kind),
/// the AUZ code, details omitted. DENY: no form of the source key (its bytes, its hex, its address text) appears
/// anywhere in the body. PRESERVE: the item is served, in place.
#[test]
fn a_refused_login_lists_through_the_route_without_its_source_key() {
    use super::super::session_audit::{LoginRefusal, refused_event};
    let d = tmp("audit-refused");
    let (j, h) = audit_host(&d.0, 55);
    let _ = claim(&h, "admin");
    let t = login(&h, "admin");
    let peer: std::net::SocketAddr = "203.0.113.7:40000".parse().unwrap();
    let key = super::source_key(peer);
    assert_eq!(key, [4, 203, 0, 113, 7]);
    let ev = refused_event(
        [0x5a; 16],
        *node(55).as_bytes(),
        1_762_400_000_123_000_000,
        LoginRefusal::Failed,
        &key,
        2,
    );
    let bytes = nv_stx_telemetry::audit::encode(&ev).unwrap();
    assert!(
        bytes.windows(key.len()).any(|w| w == key.as_slice()),
        "the record carries the key, so its absence below is the view's doing"
    );
    let decoded = nv_stx_telemetry::audit::decode(&bytes).unwrap();
    let seq = j.lock().unwrap().append_audit_event(&decoded).unwrap();
    let (status, _, body) = audit_get(&h, "", Some(&t));
    assert_eq!(status, 200, "{body}");
    assert!(body.contains(REFUSED_ITEM), "{body}");
    assert!(
        REFUSED_ITEM.starts_with(&format!(r#"{{"position":"{seq}","#)),
        "{seq}"
    );
    for form in [
        "04cb007107",
        "cb007107",
        "CB007107",
        "203.0.113.7",
        "203.0.113",
    ] {
        assert!(!body.contains(form), "{form}: {body}");
    }
    assert!(
        !body
            .as_bytes()
            .windows(key.len())
            .any(|w| w == key.as_slice()),
        "{body}"
    );
}

fn positions(v: &serde_json::Value) -> Vec<u64> {
    v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["position"].as_str().unwrap().parse().unwrap())
        .collect()
}

/// `GET /v1/system/audit` (S6m-R1, R6, R7). DENY: no session is 401; the claim's restricted session is 403 `AUZ_DENIED`
/// with no audit in the body, also with a bad query or cursor (guard order: node.admin before the query). ALLOW:
/// node.admin gets every audit event of the host journal in ascending position, the two injected session events
/// (created, revoked; fixed IDs and time) exactly as view v1 renders them, with `next_cursor`, `truncated_before` null
/// and `independent_copy` none.
#[test]
fn the_system_audit_list_needs_node_admin_and_serves_the_journal() {
    use super::super::session_audit::SessionEvent;
    let d = tmp("audit-allow");
    let (j, h) = audit_host(&d.0, 50);
    let restricted = claim(&h, "admin");
    let token = login(&h, "admin");

    // DENY: no session
    let (status, _, body) = audit_get(&h, "", None);
    assert_eq!(
        (status, detail(&body)),
        (401, "AUZ_TOKEN_INVALID".to_owned())
    );
    // DENY: the restricted claim session, before any query check
    for q in ["", "?page_size=0", "?cursor=zz", "?kind=x"] {
        let (status, _, body) = audit_get(&h, q, Some(&restricted));
        assert_eq!(
            (status, detail(&body)),
            (403, "AUZ_DENIED".to_owned()),
            "{q}: {body}"
        );
        assert!(
            !body.contains("items") && !body.contains("mgt.session"),
            "{body}"
        );
    }

    let created = inject_session_event(&j, 50, 0xa1, SessionEvent::Created);
    let revoked = inject_session_event(&j, 50, 0xa2, SessionEvent::Revoked);
    let (status, head, body) = audit_get(&h, "", Some(&token));
    assert_eq!(status, 200, "{body}");
    assert!(head.contains("content-type: application/json"), "{head}");
    let v = json(&body);
    assert_eq!(v["node_id"], node(50).to_text());
    assert_eq!(v["authority_scope"], "node");
    assert_eq!(v["independent_copy"], "none");
    assert!(
        v["next_cursor"].is_null() && v["truncated_before"].is_null(),
        "{body}"
    );
    let pos = positions(&v);
    assert!(
        pos.windows(2).all(|w| w[0] < w[1]),
        "ascending, no duplicates: {pos:?}"
    );
    // every 0x0100 record of the journal is an item, the claim's and the login's included
    let in_journal: Vec<u64> = j
        .lock()
        .unwrap()
        .frames()
        .iter()
        .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
        .map(|f| f.seq)
        .collect();
    assert_eq!(pos, in_journal);
    assert!(pos.len() >= 4, "claim, login and the two injected: {pos:?}");
    let items = v["items"].as_array().unwrap();
    assert!(
        items[..items.len() - 2]
            .iter()
            .any(|i| i["kind"] == "mgt.session.created" && i["actor"]["form"] == "principal"),
        "{body}"
    );
    let pr = PrincipalId::from_bytes([0x22; 16]).unwrap().to_text();
    let cr = CredentialId::from_bytes([0x33; 16]).unwrap().to_text();
    let expect = |seq: u64, id: u8, kind: &str, code: u32, action: u32| {
        serde_json::json!({
            "position": seq.to_string(),
            "event_id": nv_stx_types::id::AuditEventId::from_bytes([id; 16]).unwrap().to_text(),
            "kind": kind,
            "kind_code": code,
            "occurred_at": "2025-11-06T03:33:20.123Z",
            "action": action,
            "outcome": {"result": "succeeded", "code": null},
            "actor": {"form": "principal", "principal_id": pr, "session_id": cr},
            "target": {"kind": "node_session", "id": cr},
            "source": {"service": "agent", "node_id": node(50).to_text()},
            "request_id": null,
            "operation_id": null,
            "reason": null,
            "mode": {"mode": "production", "development_epoch": null},
            "claim_class": "runtime_observed",
            "sealed": false,
            "verified": false,
            "details_omitted": false
        })
    };
    assert_eq!(
        items[items.len() - 2..].to_vec(),
        vec![
            expect(created, 0xa1, "mgt.session.created", 0x0007_0004, 8),
            expect(revoked, 0xa2, "mgt.session.revoked", 0x0007_0005, 9),
        ]
    );
    // nothing of the credential or the login name reaches the view
    assert!(!body.contains(PW) && !body.contains("\"admin\""), "{body}");
}

/// Paging (S6m-R2, R3, R4): `page_size=1` walks every record once, in ascending position, with `next_cursor` null only
/// on the last page, and gives the same positions as one page of 500. A cursor from another node's host, one bound to
/// another principal, and garbage are the one 400 `MGT_INVALID_CURSOR`, body-equal; `page_size` 0, 501 and `ten`, a
/// parameter twice and an unknown parameter are 422 `MGT_FIELD_INVALID`, never clamped.
#[test]
fn the_system_audit_pages_forward_and_refuses_bad_queries() {
    use super::super::session_audit::SessionEvent;
    let (d, d2) = (tmp("audit-page"), tmp("audit-page-other"));
    let (j, h) = audit_host(&d.0, 51);
    let _ = claim(&h, "admin");
    let token = login(&h, "admin");
    inject_session_event(&j, 51, 0xb1, SessionEvent::Revoked);
    let (status, _, body) = audit_get(&h, "?page_size=500", Some(&token));
    assert_eq!(status, 200, "{body}");
    let all = positions(&json(&body));
    assert!(all.len() >= 3, "{all:?}");
    assert!(json(&body)["next_cursor"].is_null());

    let (mut walked, mut q, mut pages) = (Vec::new(), "?page_size=1".to_owned(), 0);
    loop {
        let (status, _, body) = audit_get(&h, &q, Some(&token));
        assert_eq!(status, 200, "{q}: {body}");
        let v = json(&body);
        assert_eq!(v["items"].as_array().unwrap().len(), 1, "{body}");
        walked.extend(positions(&v));
        pages += 1;
        match v["next_cursor"].as_str() {
            Some(c) => q = format!("?page_size=1&cursor={c}"),
            None => break,
        }
        assert!(pages <= all.len(), "the walk ends");
    }
    assert_eq!((walked.clone(), pages), (all.clone(), all.len()));

    // a cursor issued by another node's host to its own admin
    let (_, other) = audit_host(&d2.0, 52);
    let _ = claim(&other, "admin");
    let t2 = login(&other, "admin");
    let (status, _, body) = audit_get(&other, "?page_size=1", Some(&t2));
    assert_eq!(status, 200, "{body}");
    let foreign = json(&body)["next_cursor"].as_str().unwrap().to_owned();
    let other_principal =
        super::super::audit_read::cursor(all[0], &[0x77; 16], node(51).as_bytes());
    let mut refusals = Vec::new();
    for c in [foreign.as_str(), other_principal.as_str(), "garbage", "01"] {
        let (status, _, body) = audit_get(&h, &format!("?cursor={c}"), Some(&token));
        assert_eq!(
            (status, detail(&body)),
            (400, "MGT_INVALID_CURSOR".to_owned()),
            "{c}: {body}"
        );
        refusals.push(without_request_id(&body));
    }
    assert!(
        refusals.windows(2).all(|w| w[0] == w[1]),
        "identical: {refusals:?}"
    );

    for q in [
        "?page_size=0",
        "?page_size=501",
        "?page_size=ten",
        "?page_size=1&page_size=2",
        "?kind=x",
        "?from=1",
    ] {
        let (status, _, body) = audit_get(&h, q, Some(&token));
        assert_eq!(
            (status, detail(&body)),
            (422, "MGT_FIELD_INVALID".to_owned()),
            "{q}: {body}"
        );
        assert!(!body.contains("items"), "{body}");
    }
    // the bounds themselves are accepted
    for q in ["?page_size=1", "?page_size=500"] {
        assert_eq!(audit_get(&h, q, Some(&token)).0, 200, "{q}");
    }
}

/// S6m-R5 and R3: an injected `0x0100` record that does not decode is the item `{position, unreadable: true}` and the
/// event after it is still returned; after compaction moves the records to `audit-` files, the same positions come
/// back, each once.
#[test]
fn the_system_audit_reports_unreadable_records_and_reads_compacted_files() {
    use super::super::session_audit::SessionEvent;
    let (d, d2) = (tmp("audit-unreadable"), tmp("audit-compact"));
    let (j, h) = audit_host(&d.0, 53);
    let _ = claim(&h, "admin");
    let token = login(&h, "admin");
    let bad = j
        .lock()
        .unwrap()
        .append_batch(&[(
            crate::journal::store::AUDIT_RECORD,
            1,
            vec![0xde, 0xad, 0xbe, 0xef],
        )])
        .unwrap();
    let after = inject_session_event(&j, 53, 0xc1, SessionEvent::Created);
    let (status, _, body) = audit_get(&h, "", Some(&token));
    assert_eq!(status, 200, "{body}");
    let items = json(&body)["items"].as_array().unwrap().clone();
    let at = items
        .iter()
        .position(|i| i["unreadable"] == true)
        .expect("the unreadable record is an item");
    assert_eq!(
        items[at],
        serde_json::json!({"position": bad.to_string(), "unreadable": true})
    );
    assert_eq!(items[at + 1]["position"], after.to_string());
    assert_eq!(items[at + 1]["kind"], "mgt.session.created");

    // compaction: the records leave the live log for audit- files and are served once each
    let (j2, h2) = audit_host(&d2.0, 54);
    let _ = claim(&h2, "admin");
    let t2 = login(&h2, "admin");
    inject_session_event(&j2, 54, 0xc2, SessionEvent::Revoked);
    let (_, _, before) = audit_get(&h2, "", Some(&t2));
    let before = json(&before);
    let archived =
        |j: &Arc<Mutex<Store>>| Journal::audit_archive(&*j.lock().unwrap()).unwrap().len();
    assert_eq!(archived(&j2), 0, "nothing archived yet");
    let r = j2
        .lock()
        .unwrap()
        .compact(&[&crate::bootstrap_store::BootstrapFold]);
    assert!(matches!(r, Ok(Some(_))), "{r:?}");
    let archived = archived(&j2);
    assert!(archived > 0, "compaction moved the records to audit- files");
    let (status, _, now) = audit_get(&h2, "", Some(&t2));
    assert_eq!(status, 200, "{now}");
    let now = json(&now);
    assert_eq!(
        positions(&now),
        positions(&before),
        "the same records, each once"
    );
    assert_eq!(now["items"], before["items"]);
}

/// SEAM-20 owner ruling of 8 November 2026, condition 3: the audit read waits for a settled journal. DENY: after an
/// injected unknown outcome (a login whose J1 record landed but whose append reported `Io`), `GET /v1/system/audit`
/// answers 503 with no list, for every query. PRESERVE: before the fault it serves the list, and after a restart the
/// journal is settled and the list serves the landed record.
#[test]
fn ct_err_13_the_audit_read_is_503_after_an_unknown_outcome_until_a_restart() {
    let d = tmp("audit-unknown");
    let j = Arc::new(Mutex::new(local::tests::LandThenFail::new(
        Store::open_settled(&d.0, *node(52).as_bytes()).unwrap(),
    )));
    let dj: Arc<Mutex<dyn Journal>> = j.clone();
    let h = Arc::new(ClaimHost::open(dj, node(52), 1_762_400_000_000).unwrap().0);
    let _ = claim(&h, "admin");
    let token = login(&h, "admin");
    let (status, _, body) = audit_get(&h, "", Some(&token));
    assert_eq!(status, 200, "PRESERVE: served before the fault: {body}");

    j.lock().unwrap().land_then_fail = true;
    let (status, _, body) = ask(&h, &login_request("local", "admin", PW));
    assert_eq!(
        (status, detail(&body)),
        (503, "AUZ_DEPENDENCY_UNAVAILABLE".to_owned())
    );
    for q in ["", "?page_size=1", "?page_size=500"] {
        let (status, _, body) = audit_get(&h, q, Some(&token));
        assert_eq!(status, 503, "{q}: {body}");
        assert!(
            !body.contains("items") && !body.contains("mgt.session"),
            "{q}: {body}"
        );
    }
    drop((h, j));

    // PRESERVE: the restart settles the journal; the landed login's record is served
    let (_s, h) = audit_host(&d.0, 52);
    let token = login(&h, "admin");
    let (status, _, body) = audit_get(&h, "?page_size=500", Some(&token));
    assert_eq!(status, 200, "{body}");
    let created = json(&body)["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["kind"] == "mgt.session.created")
        .count();
    assert_eq!(
        created, 4,
        "the claim's session, the first login, the landed login and this one: {body}"
    );
}

/// `POST /v1/search` as `bearer` with `body`.
fn search_request(bearer: Option<&str>, body: &str) -> Vec<u8> {
    let auth = bearer.map_or_else(String::new, |t| format!("authorization: Bearer {t}\r\n"));
    format!(
        "POST {} HTTP/1.1\r\nhost: node\r\n{auth}content-length: {}\r\n\r\n{body}",
        nv_stx_mgmt_api::search::SEARCH_PATH,
        body.len()
    )
    .into_bytes()
}

fn search_body() -> String {
    let t = nv_stx_types::id::TenantId::from_bytes([0x11; 16])
        .unwrap()
        .to_text();
    let n = nv_stx_types::id::NamespaceId::from_bytes([0x22; 16])
        .unwrap()
        .to_text();
    format!(
        r#"{{"tenant_id":"{t}","namespace_id":"{n}","bucket":"photos","key_prefix":"a/","page_size":2}}"#
    )
}

/// A host whose broker double records each request and answers `answer`.
fn search_host(
    dir: &std::path::Path,
    answer: nv_stx_metadata::broker::BrokerAnswer,
) -> (
    Arc<ClaimHost>,
    Arc<Mutex<Vec<nv_stx_metadata::broker::BrokerRequest>>>,
) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let broker = crate::mgmt::search::fn_broker(move |b| {
        log.lock()
            .unwrap()
            .push(nv_stx_metadata::broker::decode_request(b).unwrap());
        Ok(nv_stx_metadata::broker::encode_answer(&answer).unwrap())
    });
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(dir, *node(61).as_bytes()).unwrap(),
    ));
    let h = Arc::new(
        ClaimHost::open(j, node(61), 1_762_400_000_000)
            .unwrap()
            .0
            .with_broker(Some(broker)),
    );
    (h, seen)
}

#[test]
fn search_forwards_the_session_principal_and_renders_the_page() {
    use nv_stx_metadata::broker::{BrokerAnswer, BrokerOp, SearchHit, SearchPage};
    let d = tmp("search-allow");
    let (h, seen) = search_host(
        &d.0,
        BrokerAnswer::Page(SearchPage {
            hits: vec![SearchHit {
                key: b"a/1".to_vec(),
                logical_length: 4000,
                etag: b"\"e1\"".to_vec(),
                last_modified_ms: 1_762_000_000_123,
            }],
            next: Some(vec![0xab, 0x01]),
            ..SearchPage::default()
        }),
    );
    claim(&h, "admin");
    let token = login(&h, "admin");
    let (_, _, me) = ask(
        &h,
        &with_auth("GET", ME_PATH, Some(&format!("Bearer {token}"))),
    );
    // ALLOW: an unrestricted session; its principal, never a body field, goes to the broker
    let (status, _, body) = ask(&h, &search_request(Some(&token), &search_body()));
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body,
        r#"{"hits":[{"key":"a/1","size_bytes":"4000","etag":"\"e1\"","last_modified_ms":1762000000123}],"next_cursor":"ab01"}"#
    );
    let seen = seen.lock().unwrap();
    let [r] = seen.as_slice() else {
        panic!("one broker call: {seen:?}")
    };
    assert_eq!(
        r.principal.to_text(),
        json(&me)["principal_id"].as_str().unwrap()
    );
    assert_eq!(r.scope.namespace.as_bytes(), &[0x22; 16]);
    let BrokerOp::Search(s) = &r.op else {
        panic!("not a search: {r:?}")
    };
    assert_eq!(
        (s.key_prefix.as_slice(), s.page_size.get()),
        (b"a/".as_slice(), 2)
    );
    assert_eq!(s.bucket.as_str(), "photos");
}

#[test]
fn search_forwards_the_content_type_and_renders_the_index_watermark() {
    use nv_stx_metadata::broker::{BrokerAnswer, BrokerOp, SearchPage, Watermark};
    let d = tmp("search-ct");
    let (h, seen) = search_host(
        &d.0,
        BrokerAnswer::Page(SearchPage {
            hits: vec![],
            next: None,
            watermark: Some(Watermark {
                snapshot_ts: 42,
                frontier: vec![3, 0],
            }),
            ..SearchPage::default()
        }),
    );
    claim(&h, "admin");
    let token = login(&h, "admin");
    let body = search_body().replace(
        r#""page_size":2"#,
        r#""page_size":2,"content_type":"text/plain""#,
    );
    let (status, _, out) = ask(&h, &search_request(Some(&token), &body));
    assert_eq!(status, 200, "{out}");
    assert_eq!(
        out,
        r#"{"hits":[],"next_cursor":null,"watermark":{"snapshot_ts":"42","frontier":["3","0"]}}"#
    );
    {
        let seen = seen.lock().unwrap();
        let [r] = seen.as_slice() else {
            panic!("one broker call: {seen:?}")
        };
        let BrokerOp::Search(s) = &r.op else {
            panic!("not a search: {r:?}")
        };
        assert_eq!(s.content_type.as_deref(), Some("text/plain"));
    }
    // an empty content type is a malformed body, refused before the broker
    let empty = search_body().replace(r#""page_size":2"#, r#""page_size":2,"content_type":"""#);
    let (status, _, _) = ask(&h, &search_request(Some(&token), &empty));
    assert_eq!(status, 400);
    assert_eq!(seen.lock().unwrap().len(), 1);
}

/// S4.2 (h): `size {min, max}` reaches the broker as its `size_range` and the page's index watermark is rendered; a
/// bound that is not canonical decimal, neither bound, min above max and an unknown member are 400 before the broker.
/// A page without the watermark a size search needs is a broker fault (503).
#[test]
fn search_forwards_the_size_range_and_renders_the_index_watermark() {
    use nv_stx_metadata::broker::{BrokerAnswer, BrokerOp, SearchPage, SizeRange, Watermark};
    let d = tmp("search-size");
    let (h, seen) = search_host(
        &d.0,
        BrokerAnswer::Page(SearchPage {
            watermark: Some(Watermark {
                snapshot_ts: 7,
                frontier: vec![1],
            }),
            ..SearchPage::default()
        }),
    );
    claim(&h, "admin");
    let token = login(&h, "admin");
    let sized = |size: &str| {
        search_body().replace(
            r#""page_size":2"#,
            &format!(r#""page_size":2,"size":{size}"#),
        )
    };
    let (status, _, out) = ask(
        &h,
        &search_request(
            Some(&token),
            &sized(r#"{"min":"1048576","max":"18446744073709551615"}"#),
        ),
    );
    assert_eq!(status, 200, "{out}");
    assert_eq!(
        out,
        r#"{"hits":[],"next_cursor":null,"watermark":{"snapshot_ts":"7","frontier":["1"]}}"#
    );
    let (status, _, out) = ask(&h, &search_request(Some(&token), &sized(r#"{"max":"0"}"#)));
    assert_eq!(status, 200, "{out}");
    {
        let seen = seen.lock().unwrap();
        let BrokerOp::Search(s) = &seen[0].op else {
            panic!("not a search")
        };
        assert_eq!(
            s.size_range,
            Some(SizeRange {
                min: Some(1_048_576),
                max: Some(u64::MAX)
            })
        );
        assert!(s.content_type.is_none());
        let BrokerOp::Search(s) = &seen[1].op else {
            panic!("not a search")
        };
        assert_eq!(
            s.size_range,
            Some(SizeRange {
                min: None,
                max: Some(0)
            })
        );
    }
    // DENY: malformed bounds, neither bound, min above max: 400, never a broker call
    for bad in [
        r#"{}"#,
        r#"{"min":"01"}"#,
        r#"{"min":"-1"}"#,
        r#"{"max":"18446744073709551616"}"#,
        r#"{"min":5}"#,
        r#"{"min":"9","max":"8"}"#,
        r#"{"min":"1","lo":"1"}"#,
    ] {
        let (status, _, body) = ask(&h, &search_request(Some(&token), &sized(bad)));
        assert_eq!(status, 400, "{bad}: {body}");
    }
    assert_eq!(seen.lock().unwrap().len(), 2);
    // a page without a watermark answers a size search wrongly: 503, never forwarded
    let d2 = tmp("search-size-nowm");
    let (h2, _) = search_host(&d2.0, BrokerAnswer::Page(SearchPage::default()));
    claim(&h2, "admin");
    let token2 = login(&h2, "admin");
    let (status, _, body) = ask(
        &h2,
        &search_request(Some(&token2), &sized(r#"{"min":"1"}"#)),
    );
    assert_eq!(status, 503, "{body}");
}

#[test]
fn search_forwards_want_count_and_facets_and_renders_them() {
    use nv_stx_metadata::broker::{
        BrokerAnswer, BrokerOp, CountResult, FacetResult, FacetValue, SearchPage,
    };
    let counted = BrokerAnswer::Page(SearchPage {
        count: Some(CountResult {
            value: 3,
            exact: true,
        }),
        facets: vec![FacetResult {
            field: "content_type".into(),
            values: vec![FacetValue {
                value: b"image/jpeg".to_vec(),
                count: 3,
            }],
            exact: true,
        }],
        ..SearchPage::default()
    });
    let d = tmp("search-count");
    let (h, seen) = search_host(&d.0, counted.clone());
    claim(&h, "admin");
    let token = login(&h, "admin");
    let asking = search_body().replace(
        r#""page_size":2"#,
        r#""page_size":2,"want_count":true,"facets":["content_type"]"#,
    );
    let (status, _, body) = ask(&h, &search_request(Some(&token), &asking));
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body,
        r#"{"hits":[],"next_cursor":null,"count":{"value":3,"exact":true},"facets":[{"field":"content_type","values":[{"value":"image/jpeg","count":3}],"exact":true}]}"#
    );
    {
        let seen = seen.lock().unwrap();
        let BrokerOp::Search(s) = &seen[0].op else {
            panic!("not a search")
        };
        assert!(s.want_count);
        assert_eq!(s.facets, ["content_type"]);
    }
    // DENY: the same answer to a request that asked for neither is a broker fault (503), never forwarded
    let (status, _, body) = ask(&h, &search_request(Some(&token), &search_body()));
    assert_eq!(status, 503, "{body}");
    // DENY: five facets, a facet named twice: 400 before the broker
    for bad in [
        r#""facets":["a","b","c","d","e"]"#,
        r#""facets":["content_type","content_type"]"#,
    ] {
        let b = search_body().replace(r#""page_size":2"#, &format!(r#""page_size":2,{bad}"#));
        let (status, _, body) = ask(&h, &search_request(Some(&token), &b));
        assert_eq!(status, 400, "{bad}: {body}");
    }
    assert_eq!(seen.lock().unwrap().len(), 2);
}

#[test]
fn search_refuses_before_the_broker_and_passes_its_concealed_404_through() {
    use nv_stx_metadata::broker::BrokerAnswer;
    let d = tmp("search-deny");
    let (h, seen) = search_host(
        &d.0,
        BrokerAnswer::Refused(nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND),
    );
    let restricted = claim(&h, "admin");
    let token = login(&h, "admin");
    // DENY: no session 401; the restricted claim session 403; a malformed body 400; none reaches the broker
    let (status, _, _) = ask(&h, &search_request(None, &search_body()));
    assert_eq!(status, 401);
    let (status, _, body) = ask(&h, &search_request(Some(&restricted), &search_body()));
    assert_eq!(
        (status, detail(&body)),
        (403, "AUZ_DENIED".to_owned()),
        "{body}"
    );
    for bad in [
        search_body().replace(r#""page_size":2"#, r#""page_size":0"#),
        search_body().replace(r#""page_size":2"#, r#""page_size":1001"#),
        search_body().replace(r#""page_size":2"#, r#""cursor":"ABC""#),
        search_body().replace(r#""bucket":"photos""#, r#""bucket":"Not_A_Bucket""#),
        search_body().replace('{', r#"{"principal":"x","#),
        r#"{"bucket":"photos"}"#.to_owned(),
    ] {
        let (status, _, body) = ask(&h, &search_request(Some(&token), &bad));
        assert_eq!(status, 400, "{bad}: {body}");
    }
    assert!(
        seen.lock().unwrap().is_empty(),
        "no broker call before the checks"
    );
    // the broker's concealed refusal is the same 404 an unknown route gets
    let (status, _, body) = ask(&h, &search_request(Some(&token), &search_body()));
    let (unknown, _, unknown_body) = ask(
        &h,
        &with_auth("GET", "/v1/no-such-route", Some(&format!("Bearer {token}"))),
    );
    assert_eq!((status, unknown), (404, 404), "{body}");
    let strip = |b: &str| {
        let mut v = json(b);
        v.as_object_mut().unwrap().remove("request_id");
        v.as_object_mut().unwrap().remove("instance");
        v
    };
    assert_eq!(strip(&body), strip(&unknown_body));
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[test]
fn search_without_a_reachable_broker_is_503() {
    let d = tmp("search-none");
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(&d.0, *node(62).as_bytes()).unwrap(),
    ));
    let bare = ClaimHost::open(j, node(62), 1_762_400_000_000).unwrap().0;
    // no broker attached
    let h = Arc::new(bare);
    claim(&h, "admin");
    let token = login(&h, "admin");
    let (status, _, body) = ask(&h, &search_request(Some(&token), &search_body()));
    assert_eq!(status, 503, "{body}");
    // a broker socket nobody serves
    let d2 = tmp("search-gone");
    let (h2, _) = search_host(
        &d2.0,
        nv_stx_metadata::broker::BrokerAnswer::Refused(nv_stx_errors::err::ERR_INTERNAL),
    );
    let h2 = Arc::new(Arc::try_unwrap(h2).ok().unwrap().with_broker(Some(Arc::new(
        crate::mgmt::search::UnixBrokerClient::under(&d2.0),
    ))));
    claim(&h2, "admin");
    let token = login(&h2, "admin");
    let (status, _, body) = ask(&h2, &search_request(Some(&token), &search_body()));
    assert_eq!(status, 503, "{body}");
}

/// The bucket ID text the index-list tests name.
fn bucket_text() -> String {
    nv_stx_types::id::BucketId::from_bytes([0x42; 16])
        .unwrap()
        .to_text()
}

/// `GET /v1/namespaces/{ns}/buckets/{bk}/metadata-indexes?tenant_id=…` for the tenant and namespace of
/// [`search_body`] and [`bucket_text`].
fn indexes_target() -> String {
    let t = nv_stx_types::id::TenantId::from_bytes([0x11; 16])
        .unwrap()
        .to_text();
    let n = nv_stx_types::id::NamespaceId::from_bytes([0x22; 16])
        .unwrap()
        .to_text();
    nv_stx_mgmt_api::indexes::indexes_target(&n, &bucket_text(), &t)
}

fn ready_list() -> nv_stx_metadata::broker::BrokerAnswer {
    use nv_stx_metadata::broker::{BrokerAnswer, IndexList, IndexStatus, Watermark};
    BrokerAnswer::Indexes(IndexList {
        indexes: vec![IndexStatus {
            field: "content_type".to_owned(),
            state: nv_stx_metadata::records::index::IndexState::Ready,
            definition_generation: core::num::NonZeroU64::new(2).unwrap(),
            required: false,
            watermark: Some(Watermark {
                snapshot_ts: 77,
                frontier: vec![5, 0],
            }),
        }],
    })
}

#[test]
fn index_list_forwards_the_session_principal_and_renders_the_list() {
    use nv_stx_metadata::broker::BrokerOp;
    let d = tmp("indexes-allow");
    let (h, seen) = search_host(&d.0, ready_list());
    claim(&h, "admin");
    let token = login(&h, "admin");
    let bearer = format!("Bearer {token}");
    let (_, _, me) = ask(&h, &with_auth("GET", ME_PATH, Some(&bearer)));
    // ALLOW: an unrestricted session; its principal, never a path or query word, goes to the broker
    let (status, _, body) = ask(&h, &with_auth("GET", &indexes_target(), Some(&bearer)));
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body,
        r#"{"indexes":[{"field":"content_type","state":"ready","definition_generation":"2","required":false,"watermark":{"snapshot_ts":"77","frontier":["5","0"]}}]}"#
    );
    let seen = seen.lock().unwrap();
    let [r] = seen.as_slice() else {
        panic!("one broker call: {seen:?}")
    };
    assert_eq!(
        r.principal.to_text(),
        json(&me)["principal_id"].as_str().unwrap()
    );
    assert_eq!(
        (r.scope.tenant.as_bytes(), r.scope.namespace.as_bytes()),
        (&[0x11; 16], &[0x22; 16])
    );
    let BrokerOp::ListIndexes(l) = &r.op else {
        panic!("not a list of indexes: {r:?}")
    };
    assert_eq!(l.bucket.as_bytes(), &[0x42; 16]);
}

#[test]
fn index_list_refuses_before_the_broker_and_passes_its_concealed_404_through() {
    use nv_stx_metadata::broker::BrokerAnswer;
    let d = tmp("indexes-deny");
    let (h, seen) = search_host(
        &d.0,
        BrokerAnswer::Refused(nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND),
    );
    let restricted = claim(&h, "admin");
    let token = login(&h, "admin");
    let bearer = format!("Bearer {token}");
    let target = indexes_target();
    // DENY: no session 401; the restricted claim session 403; a malformed ID or query 400; none reaches the broker
    let (status, _, _) = ask(&h, &with_auth("GET", &target, None));
    assert_eq!(status, 401);
    let (status, _, body) = ask(
        &h,
        &with_auth("GET", &target, Some(&format!("Bearer {restricted}"))),
    );
    assert_eq!(
        (status, detail(&body)),
        (403, "AUZ_DENIED".to_owned()),
        "{body}"
    );
    let (path, query) = target.split_once('?').unwrap();
    let bk = bucket_text();
    let ns = path.split('/').nth(3).unwrap().to_owned();
    for bad in [
        path.to_owned(),
        format!("{path}?{query}&{query}"),
        format!("{path}?{query}&namespace_id={ns}"),
        format!("{path}?tenant_id=tn_nope"),
        format!("{path}?{query}&"),
        format!(
            "{path}?TENANT_ID={}",
            query.trim_start_matches("tenant_id=")
        ),
        target.replace(&bk, "photos"),
        target.replace(&bk, &ns),
        target.replace(&ns, &bk),
    ] {
        let (status, _, body) = ask(&h, &with_auth("GET", &bad, Some(&bearer)));
        assert_eq!(status, 400, "{bad}: {body}");
    }
    assert!(
        seen.lock().unwrap().is_empty(),
        "no broker call before the checks"
    );
    let (status, _, body) = ask(&h, &with_auth("GET", &target, Some(&bearer)));
    // the broker's concealed refusal is the same 404 an unknown route gets
    let (unknown, _, unknown_body) = ask(&h, &with_auth("GET", "/v1/no-such-route", Some(&bearer)));
    assert_eq!((status, unknown), (404, 404), "{body}");
    let strip = |b: &str| {
        let mut v = json(b);
        v.as_object_mut().unwrap().remove("request_id");
        v.as_object_mut().unwrap().remove("instance");
        v
    };
    assert_eq!(strip(&body), strip(&unknown_body));
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[test]
fn index_list_answers_503_without_a_broker_or_for_an_answer_of_the_wrong_kind() {
    use nv_stx_metadata::broker::{BrokerAnswer, SearchPage};
    // a broker that answers a search page to a list of indexes: never shown, never an empty list
    let d = tmp("indexes-kind");
    let (h, seen) = search_host(&d.0, BrokerAnswer::Page(SearchPage::default()));
    claim(&h, "admin");
    let token = login(&h, "admin");
    let (status, _, body) = ask(
        &h,
        &with_auth("GET", &indexes_target(), Some(&format!("Bearer {token}"))),
    );
    assert_eq!(status, 503, "{body}");
    assert_eq!(seen.lock().unwrap().len(), 1);
    // no broker attached
    let d2 = tmp("indexes-none");
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(&d2.0, *node(63).as_bytes()).unwrap(),
    ));
    let h2 = Arc::new(ClaimHost::open(j, node(63), 1_762_400_000_000).unwrap().0);
    claim(&h2, "admin");
    let token = login(&h2, "admin");
    let (status, _, body) = ask(
        &h2,
        &with_auth("GET", &indexes_target(), Some(&format!("Bearer {token}"))),
    );
    assert_eq!(status, 503, "{body}");
}

/// S4.2 C2: `GET /v1/namespaces/{ns}/buckets/{bk}/version-counts?tenant_id=…` for the index-list tests' IDs.
fn counts_target() -> String {
    indexes_target().replace("/metadata-indexes?", "/version-counts?")
}

fn counts_of(bucket: u8) -> nv_stx_metadata::broker::BrokerAnswer {
    nv_stx_metadata::broker::BrokerAnswer::Counts(nv_stx_metadata::broker::VersionCounts {
        bucket: nv_stx_types::id::BucketId::from_bytes([bucket; 16]).unwrap(),
        snapshot_ts: 77,
        versions: 12,
        delete_markers: 3,
    })
}

#[test]
fn version_counts_forward_the_session_principal_and_render_the_counts() {
    use nv_stx_metadata::broker::BrokerOp;
    let d = tmp("counts-allow");
    let (h, seen) = search_host(&d.0, counts_of(0x42));
    claim(&h, "admin");
    let token = login(&h, "admin");
    let bearer = format!("Bearer {token}");
    let (_, _, me) = ask(&h, &with_auth("GET", ME_PATH, Some(&bearer)));
    assert_eq!(
        counts_target(),
        nv_stx_mgmt_api::version_counts::version_counts_target(
            indexes_target().split('/').nth(3).unwrap(),
            &bucket_text(),
            indexes_target().rsplit_once("tenant_id=").unwrap().1,
        )
    );
    // ALLOW: an unrestricted session; its principal, never a path or query word, goes to the broker
    let (status, _, body) = ask(&h, &with_auth("GET", &counts_target(), Some(&bearer)));
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body,
        format!(
            r#"{{"bucket_id":"{}","snapshot_ts":"77","versions":"12","delete_markers":"3"}}"#,
            bucket_text()
        )
    );
    let seen = seen.lock().unwrap();
    let [r] = seen.as_slice() else {
        panic!("one broker call: {seen:?}")
    };
    assert_eq!(
        r.principal.to_text(),
        json(&me)["principal_id"].as_str().unwrap()
    );
    assert_eq!(
        (r.scope.tenant.as_bytes(), r.scope.namespace.as_bytes()),
        (&[0x11; 16], &[0x22; 16])
    );
    let BrokerOp::CountVersions(c) = &r.op else {
        panic!("not a version count: {r:?}")
    };
    assert_eq!(c.bucket.as_bytes(), &[0x42; 16]);
}

#[test]
fn version_counts_refuse_before_the_broker_and_pass_its_concealed_404_through() {
    use nv_stx_metadata::broker::BrokerAnswer;
    let d = tmp("counts-deny");
    let (h, seen) = search_host(
        &d.0,
        BrokerAnswer::Refused(nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND),
    );
    let restricted = claim(&h, "admin");
    let token = login(&h, "admin");
    let bearer = format!("Bearer {token}");
    let target = counts_target();
    // DENY: no session 401; the restricted claim session 403; a malformed ID or query 400; none reaches the broker
    let (status, _, _) = ask(&h, &with_auth("GET", &target, None));
    assert_eq!(status, 401);
    let (status, _, body) = ask(
        &h,
        &with_auth("GET", &target, Some(&format!("Bearer {restricted}"))),
    );
    assert_eq!(
        (status, detail(&body)),
        (403, "AUZ_DENIED".to_owned()),
        "{body}"
    );
    let (path, query) = target.split_once('?').unwrap();
    let bk = bucket_text();
    for bad in [
        path.to_owned(),
        format!("{path}?{query}&{query}"),
        format!("{path}?tenant_id=tn_nope"),
        target.replace(&bk, "photos"),
    ] {
        let (status, _, body) = ask(&h, &with_auth("GET", &bad, Some(&bearer)));
        assert_eq!(status, 400, "{bad}: {body}");
    }
    assert!(
        seen.lock().unwrap().is_empty(),
        "no broker call before the checks"
    );
    // the broker's concealed refusal is the same 404 an unknown route gets
    let (status, _, body) = ask(&h, &with_auth("GET", &target, Some(&bearer)));
    let (unknown, _, unknown_body) = ask(&h, &with_auth("GET", "/v1/no-such-route", Some(&bearer)));
    assert_eq!((status, unknown), (404, 404), "{body}");
    let strip = |b: &str| {
        let mut v = json(b);
        v.as_object_mut().unwrap().remove("request_id");
        v.as_object_mut().unwrap().remove("instance");
        v
    };
    assert_eq!(strip(&body), strip(&unknown_body));
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[test]
fn version_counts_answer_503_without_a_broker_or_for_an_answer_of_the_wrong_kind() {
    use nv_stx_metadata::broker::{BrokerAnswer, SearchPage};
    let ask_counts = |h: &Arc<ClaimHost>| {
        claim(h, "admin");
        let token = login(h, "admin");
        ask(
            h,
            &with_auth("GET", &counts_target(), Some(&format!("Bearer {token}"))),
        )
    };
    // a search page, an index list, or counts of another bucket: never shown, never a zero count
    for (name, wrong) in [
        ("counts-page", BrokerAnswer::Page(SearchPage::default())),
        ("counts-list", ready_list()),
        ("counts-other", counts_of(0x43)),
    ] {
        let d = tmp(name);
        let (h, seen) = search_host(&d.0, wrong);
        let (status, _, body) = ask_counts(&h);
        assert_eq!(status, 503, "{name}: {body}");
        assert_eq!(seen.lock().unwrap().len(), 1);
    }
    // a store that cannot protect the read: the broker's own 503 passes through
    let d = tmp("counts-nogc");
    let (h, _) = search_host(
        &d.0,
        BrokerAnswer::Refused(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE),
    );
    let (status, _, body) = ask_counts(&h);
    assert_eq!(status, 503, "{body}");
    // no broker attached
    let d2 = tmp("counts-none");
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(&d2.0, *node(63).as_bytes()).unwrap(),
    ));
    let h2 = Arc::new(ClaimHost::open(j, node(63), 1_762_400_000_000).unwrap().0);
    let (status, _, body) = ask_counts(&h2);
    assert_eq!(status, 503, "{body}");
}

/// S4.2 (XO MAJOR, 17 November 2026): storage down. The agent's real broker client, attached as the product start
/// attaches it (`UnixBrokerClient::under(runtime_dir)`), finds no `mdbroker/broker.sock` under the runtime directory:
/// the version count is 503 `ERR_DEPENDENCY_UNAVAILABLE`, never a zero count (fail closed). Storage's side of the
/// socket, served by the product META host, is `storage`'s `the_product_meta_host_serves_a_version_count_over_the_broker_socket`.
#[test]
fn version_counts_answer_503_when_storage_is_down() {
    let d = tmp("counts-storage-down");
    let run = tmp("counts-storage-down-run");
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(&d.0, *node(64).as_bytes()).unwrap(),
    ));
    let h = Arc::new(
        ClaimHost::open(j, node(64), 1_762_400_000_000)
            .unwrap()
            .0
            .with_broker(Some(Arc::new(
                crate::mgmt::search::UnixBrokerClient::under(&run.0),
            ))),
    );
    assert!(!run.0.join("mdbroker/broker.sock").exists());
    claim(&h, "admin");
    let token = login(&h, "admin");
    let (status, _, body) = ask(
        &h,
        &with_auth("GET", &counts_target(), Some(&format!("Bearer {token}"))),
    );
    assert_eq!(status, 503, "{body}");
    assert!(body.contains("ERR_DEPENDENCY_UNAVAILABLE"), "{body}");
}

/// S4.22 step 2: an `smaps_rollup` with both readings.
const SMAPS_BOTH: &str = "Rss:   1234 kB\nPss:   1000 kB\nShared_Clean: 8 kB\n";

/// Footprint sources whose `smaps_rollup` is `.0`; everything else reads nothing.
struct SmapsText(&'static str);

impl crate::footprint::FootprintSources for SmapsText {
    fn read_file(&self, path: &Path) -> std::io::Result<String> {
        if path == Path::new(crate::footprint::SMAPS_ROLLUP) {
            Ok(self.0.to_owned())
        } else {
            Err(std::io::Error::from(std::io::ErrorKind::NotFound))
        }
    }
    fn systemctl_show(&self, _: &str, _: &[&str]) -> std::io::Result<String> {
        Err(std::io::Error::from(std::io::ErrorKind::NotFound))
    }
    fn dir_apparent_size(&self, _: &Path) -> Result<u64, &'static str> {
        Err("missing")
    }
    fn monotonic_ms(&self) -> Option<u64> {
        Some(5_000)
    }
    fn wall_unix_millis(&self) -> Option<u64> {
        Some(1_762_300_000_000)
    }
    fn path_exists(&self, _: &Path) -> bool {
        false
    }
}

/// A metric source that answers fixed families (any scope), as a role's series would arrive.
struct FixedFamilies(Vec<nv_stx_telemetry::export::prometheus::Family>);

impl super::super::metrics_read::SystemMetricSource for FixedFamilies {
    fn families(&self) -> Vec<nv_stx_telemetry::export::prometheus::Family> {
        self.0.clone()
    }
}

/// The agent's own readings over `text`, as the serving host wires them.
fn agent_metrics(text: &'static str) -> Arc<dyn super::super::metrics_read::SystemMetricSource> {
    Arc::new(super::super::metrics_read::HostMetrics::new(SmapsText(
        text,
    )))
}

/// A host for node `n` with `metrics` wired, over a journal the test keeps.
fn metrics_host(
    j: &Arc<Mutex<Store>>,
    n: u8,
    metrics: Option<Arc<dyn super::super::metrics_read::SystemMetricSource>>,
) -> Arc<ClaimHost> {
    let dj: Arc<Mutex<dyn Journal>> = j.clone();
    Arc::new(
        ClaimHost::open(dj, node(n), 1_762_400_000_000)
            .unwrap()
            .0
            .with_metrics(metrics),
    )
}

/// `GET /v1/system/metrics<query>` as `nv-stxctl system metrics` sends it (`get_request`, the CLI's builder).
fn metrics_get(h: &Arc<ClaimHost>, query: &str, t: Option<&str>) -> (u16, String, String) {
    let target = format!("{}{query}", nv_stx_mgmt_api::metrics::METRICS_PATH);
    let rq =
        nv_stx_mgmt_api::health::get_request(&target, "node:7443", t, "nv-stxctl/test").unwrap();
    ask(h, rq.as_bytes())
}

/// The exposition of `nvstx_core_memory_bytes` for rss 1234 kB and pss 1000 kB, byte for byte. The HELP text is
/// written out here (the registry row's basis), not taken from the descriptor the renderer reads.
const AGENT_MEMORY_GOLDEN: &str = "\
# HELP nvstx_core_memory_bytes CPU and memory pressure (MVP §16 L1093); RSS/PSS/cgroup (ADMIN §1.2 L52)
# TYPE nvstx_core_memory_bytes gauge
nvstx_core_memory_bytes{service=\"agent\",kind=\"rss\"} 1263616
nvstx_core_memory_bytes{service=\"agent\",kind=\"pss\"} 1024000
";

/// The media type of the 200, written out (not the mgmt-api const the agent uses).
const TEXT_0_0_4: &str = "content-type: text/plain; version=0.0.4; charset=utf-8";

/// A harness-only oracle of the text exposition 0.0.4 grammar, independent of the renderer: every line is
/// `# HELP <name> <text>`, `# TYPE <name> counter|gauge|histogram` or `<name>[{k="v",..}] <value>`; each family's TYPE
/// precedes its samples and no family repeats; a non-empty body ends in "\n"; every sample's family is a registered
/// row exported at system scope, and every label key is declared on that row. Returns the sample lines.
fn system_exposition_lines(body: &str) -> Vec<String> {
    use nv_stx_telemetry::metric::{ScopeClass, metrics};
    let row = |name: &str| {
        let d = metrics::ALL
            .iter()
            .find(|d| d.name == name)
            .unwrap_or_else(|| panic!("{name} is not a registered metric"));
        assert!(d.allows(ScopeClass::System), "{name} is not a system row");
        *d
    };
    if body.is_empty() {
        return Vec::new();
    }
    assert!(body.ends_with('\n'), "ends in a newline: {body:?}");
    let mut typed: Vec<String> = Vec::new();
    let mut helped: Vec<String> = Vec::new();
    let mut current: Option<(String, String)> = None;
    let mut samples = Vec::new();
    for line in body.lines() {
        if let Some(rest) = line.strip_prefix("# HELP ") {
            let (name, text) = rest.split_once(' ').unwrap_or_else(|| panic!("{line}"));
            assert!(!text.is_empty(), "{line}");
            row(name);
            assert!(!helped.contains(&name.to_owned()), "HELP repeats: {line}");
            helped.push(name.to_owned());
        } else if let Some(rest) = line.strip_prefix("# TYPE ") {
            let (name, ty) = rest.split_once(' ').unwrap_or_else(|| panic!("{line}"));
            assert!(
                ["counter", "gauge", "histogram"].contains(&ty),
                "type: {line}"
            );
            row(name);
            assert!(!typed.contains(&name.to_owned()), "family repeats: {line}");
            typed.push(name.to_owned());
            current = Some((name.to_owned(), ty.to_owned()));
        } else {
            assert!(!line.starts_with('#'), "unknown comment: {line}");
            let (series, value) = line.rsplit_once(' ').unwrap_or_else(|| panic!("{line}"));
            assert!(
                value == "+Inf"
                    || value == "-Inf"
                    || value == "NaN"
                    || value.parse::<f64>().is_ok(),
                "value: {line}"
            );
            let (name, labels) = match series.split_once('{') {
                Some((n, l)) => (n, l.strip_suffix('}').unwrap_or_else(|| panic!("{line}"))),
                None => (series, ""),
            };
            let (family, ty) = current
                .clone()
                .unwrap_or_else(|| panic!("no TYPE before {line}"));
            let base = if ty == "histogram" {
                ["_bucket", "_sum", "_count"]
                    .iter()
                    .find_map(|s| name.strip_suffix(s))
                    .unwrap_or_else(|| panic!("histogram series: {line}"))
            } else {
                name
            };
            assert_eq!(base, family, "a sample of its TYPE's family: {line}");
            let d = row(base);
            // k="v" pairs, comma-separated; a value may hold an escaped quote
            let mut rest = labels;
            while !rest.is_empty() {
                let (k, after) = rest.split_once("=\"").unwrap_or_else(|| panic!("{line}"));
                assert!(
                    (k == "le" && ty == "histogram") || d.label(k).is_some(),
                    "label {k} is not declared on {base}: {line}"
                );
                let bytes = after.as_bytes();
                let mut i = 0;
                while bytes[i] != b'"' {
                    i += if bytes[i] == b'\\' { 2 } else { 1 };
                }
                rest = after[i + 1..].strip_prefix(',').unwrap_or(&after[i + 1..]);
            }
            samples.push(line.to_owned());
        }
    }
    assert_eq!(helped, typed, "one HELP per TYPE, in order");
    samples
}

/// S4.22 step 2, `GET /v1/system/metrics` through the agent.mgmt route (`session::respond`), as `nv-stxctl system
/// metrics` sends it.
/// - DENY (1): no session is the §3.8 401 `AUZ_TOKEN_INVALID`.
/// - DENY (2): an authenticated node principal without node.admin (an unrestricted session of an account with no
///   role), and the claim's restricted session, are 403 `AUZ_DENIED`, a query included (the guard runs first).
/// - DENY (3): agent.mgmt holds no tenant-scoped principal; the closest real cases are the `Cluster` listener: the
///   node.admin token there, and a product-realm login that verifies there, are 503 `AUZ_DEPENDENCY_UNAVAILABLE` and
///   issue no session.
/// - No deny body is an exposition.
/// - ALLOW: node.admin gets 200 `text/plain; version=0.0.4`, the agent's rss and pss exactly (golden), in the
///   exposition grammar, with only system rows.
#[test]
fn system_metrics_needs_node_admin_and_serves_only_system_scope() {
    use nv_stx_auth::node::journal::{ACCOUNT_RECORD_TYPE, decode_account, encode_account};
    let (d, d2) = (tmp("metrics-auz"), tmp("metrics-cluster"));
    let j = Arc::new(Mutex::new(
        Store::open_settled(&d.0, *node(60).as_bytes()).unwrap(),
    ));
    let h = metrics_host(&j, 60, Some(agent_metrics(SMAPS_BOTH)));
    let restricted = claim(&h, "admin");
    let no_exposition = |body: &str| {
        assert!(
            !body.contains("nvstx_") && !body.contains("# TYPE"),
            "no exposition: {body}"
        );
    };

    // DENY (1): no session
    let (status, head, body) = metrics_get(&h, "", None);
    assert_eq!(
        (status, detail(&body)),
        (401, "AUZ_TOKEN_INVALID".to_owned())
    );
    assert!(head.contains("www-authenticate: Bearer"), "{head}");
    no_exposition(&body);

    // DENY (2): the claim's restricted session, with and without a query
    for q in ["", "?x=1"] {
        let (status, _, body) = metrics_get(&h, q, Some(&restricted));
        assert_eq!(
            (status, detail(&body)),
            (403, "AUZ_DENIED".to_owned()),
            "{q}: {body}"
        );
        no_exposition(&body);
    }

    // DENY (2): a second node account with no role, seeded as the admin's record under another login, principal and
    // credential (the same verifier, so PW logs it in), then the host reopened over the journal
    let admin = j
        .lock()
        .unwrap()
        .frames()
        .iter()
        .rev()
        .find(|f| f.record_type == ACCOUNT_RECORD_TYPE)
        .map(|f| decode_account(&f.payload, f.payload_version).unwrap())
        .unwrap();
    assert!(admin.roles.iter().any(|r| r == "node.admin"), "harness");
    let mut viewer = admin.clone();
    viewer.login = LoginName::new("viewer").unwrap();
    viewer.record.principal_id = PrincipalId::from_bytes([0x61; 16]).unwrap();
    viewer.record.credential_id = CredentialId::from_bytes([0x62; 16]).unwrap();
    viewer.roles = Vec::new();
    j.lock()
        .unwrap()
        .append_batch(&[(
            ACCOUNT_RECORD_TYPE,
            nv_stx_auth::node::journal::PAYLOAD_VERSION,
            encode_account(&viewer).unwrap(),
        )])
        .unwrap();
    drop(h);
    let h = metrics_host(&j, 60, Some(agent_metrics(SMAPS_BOTH)));
    let viewer_token = login(&h, "viewer");
    let me = with_auth("GET", ME_PATH, Some(&format!("Bearer {viewer_token}")));
    let (status, _, body) = ask(&h, &me);
    assert_eq!(status, 200, "harness: the viewer is authenticated: {body}");
    assert_eq!(json(&body)["roles"], serde_json::json!([]), "{body}");
    for q in ["", "?x=1"] {
        let (status, _, body) = metrics_get(&h, q, Some(&viewer_token));
        assert_eq!(
            (status, detail(&body)),
            (403, "AUZ_DENIED".to_owned()),
            "{q}: {body}"
        );
        no_exposition(&body);
    }

    // ALLOW: node.admin, on the same host
    let token = login(&h, "admin");
    let (status, head, body) = metrics_get(&h, "", Some(&token));
    assert_eq!(status, 200, "{body}");
    assert!(head.contains(TEXT_0_0_4), "{head}");
    assert_eq!(body, AGENT_MEMORY_GOLDEN);
    assert_eq!(system_exposition_lines(&body).len(), 2);

    // DENY (3): the Cluster listener; the node.admin token is no cluster credential
    let (status, _, body) = {
        let rq = nv_stx_mgmt_api::health::get_request(
            nv_stx_mgmt_api::metrics::METRICS_PATH,
            "node:7443",
            Some(&token),
            "nv-stxctl/test",
        )
        .unwrap();
        ask_on(&h, Authority::Cluster, rq.as_bytes())
    };
    assert_eq!(
        (status, detail(&body)),
        (503, "AUZ_DEPENDENCY_UNAVAILABLE".to_owned())
    );
    no_exposition(&body);
    // DENY (3): a product-realm (tenant) login that verifies gets no session, so no metrics request can follow
    let verifies: fn() -> Result<LocalVerified, AuthError> = || {
        Ok(LocalVerified {
            principal_id: PrincipalId::from_bytes(*node(0x11).as_bytes()).unwrap(),
            credential_id: CredentialId::from_bytes(*node(0x22).as_bytes()).unwrap(),
            generation: CredentialGeneration::new(1).unwrap(),
            must_change: false,
        })
    };
    let product = Arc::new(ProductRealm {
        answer: verifies,
        calls: AtomicU32::new(0),
    });
    let jp = Arc::new(Mutex::new(
        Store::open_settled(&d2.0, *node(61).as_bytes()).unwrap(),
    ));
    let hp = {
        let dj: Arc<Mutex<dyn Journal>> = jp.clone();
        let mut hp = ClaimHost::open(dj, node(61), 1_762_400_000_000)
            .unwrap()
            .0
            .with_metrics(Some(agent_metrics(SMAPS_BOTH)));
        hp.product_login =
            super::ProductLoginSlot::attached(Some(product.clone() as Arc<dyn LocalLogin>));
        Arc::new(hp)
    };
    claim(&hp, "admin");
    let sessions = hp.sessions.count().unwrap();
    let (status, _, body) = ask_on(
        &hp,
        Authority::Cluster,
        &login_request("local", "tenant-user", PW),
    );
    assert_eq!(
        (status, detail(&body)),
        (503, "AUZ_DEPENDENCY_UNAVAILABLE".to_owned())
    );
    assert!(!body.contains("access_token"), "{body}");
    assert_eq!(
        product.calls.load(Ordering::Relaxed),
        1,
        "the product realm verified"
    );
    assert_eq!(hp.sessions.count().unwrap(), sessions, "no session issued");
    no_exposition(&body);
    // PRESERVE on that host: node.admin on agent.mgmt still gets the exposition
    let t = login(&hp, "admin");
    let (status, _, body) = metrics_get(&hp, "", Some(&t));
    assert_eq!((status, body.as_str()), (200, AGENT_MEMORY_GOLDEN));
}

/// S4.22 step 2, M4 and M7 through the route. PRESERVE: with no `Pss:` line only the rss series is served (no 0, the
/// family's HELP once); with nothing readable the answer is 200 with an empty body, a valid exposition. DENY: a host
/// with no metric source is 503 `ERR_DEPENDENCY_UNAVAILABLE`, never an empty exposition; node.admin with a query is
/// 422 `MGT_FIELD_INVALID` on `query`.
#[test]
fn system_metrics_omits_unknown_readings_and_refuses_a_query() {
    let (d, d2, d3, d4) = (
        tmp("metrics-rss"),
        tmp("metrics-none"),
        tmp("metrics-unwired"),
        tmp("metrics-query"),
    );
    let serve = |dir: &Path, n: u8, m| {
        let j = Arc::new(Mutex::new(
            Store::open_settled(dir, *node(n).as_bytes()).unwrap(),
        ));
        let h = metrics_host(&j, n, m);
        claim(&h, "admin");
        let t = login(&h, "admin");
        (h, t)
    };

    let (h, t) = serve(&d.0, 62, Some(agent_metrics("Rss:   1234 kB\n")));
    let (status, head, body) = metrics_get(&h, "", Some(&t));
    assert_eq!(status, 200, "{body}");
    assert!(head.contains(TEXT_0_0_4), "{head}");
    let lines = system_exposition_lines(&body);
    assert_eq!(
        lines,
        vec!["nvstx_core_memory_bytes{service=\"agent\",kind=\"rss\"} 1263616".to_owned()]
    );
    assert!(!body.contains("pss") && !body.contains(" 0\n"), "{body}");
    assert_eq!(body.matches("# HELP").count(), 1, "{body}");

    let (h, t) = serve(&d2.0, 63, Some(agent_metrics("Shared_Clean: 8 kB\n")));
    let (status, head, body) = metrics_get(&h, "", Some(&t));
    assert_eq!((status, body.as_str()), (200, ""), "an empty exposition");
    assert!(head.contains(TEXT_0_0_4), "{head}");

    let (h, t) = serve(&d3.0, 64, None);
    let (status, _, body) = metrics_get(&h, "", Some(&t));
    assert_eq!(
        (status, detail(&body)),
        (503, "ERR_DEPENDENCY_UNAVAILABLE".to_owned()),
        "{body}"
    );
    assert!(!body.contains("nvstx_"), "{body}");

    let (h, t) = serve(&d4.0, 65, Some(agent_metrics(SMAPS_BOTH)));
    for q in ["?x=1", "?", "?page_size=1"] {
        let (status, _, body) = metrics_get(&h, q, Some(&t));
        assert_eq!(
            (status, detail(&body)),
            (422, "MGT_FIELD_INVALID".to_owned()),
            "{q}: {body}"
        );
        assert_eq!(
            json(&body)["field_errors"][0]["field_id"],
            "query",
            "{body}"
        );
    }
    // PRESERVE: the same caller without a query
    let (status, _, body) = metrics_get(&h, "", Some(&t));
    assert_eq!((status, body.as_str()), (200, AGENT_MEMORY_GOLDEN));
}

/// S4.22 step 2, TENANCY through the route (SEAM-18 INV-TEL-09, INV-TEL-10): the source holds a namespace-only family
/// (`nvstx_s3_request_duration_seconds`), an opaque one (`nvstx_lb_frontend_bytes_total`), a family exported at both
/// scopes with one `Namespace("ns_1")` and one `System` sample (`nvstx_storage_logical_bytes`), and a system family
/// with a mis-scoped `Namespace` sample beside its `System` one (`nvstx_core_memory_bytes`). DENY: the 200 body holds
/// no ns or opq name, no `ns_1`, no namespace sample's value and no `bucket=`, `binding=`, `hook=`, `tenant` or
/// `namespace`. PRESERVE: both system samples are served, in the exposition grammar.
#[test]
fn system_metrics_serves_no_namespace_or_opaque_series() {
    use nv_stx_telemetry::export::prometheus::{ExportScope, Family, Number, Sample, Value};
    use nv_stx_telemetry::metric::metrics;
    let d = tmp("metrics-tenancy");
    let s = |scope: ExportScope, labels: &[(&'static str, &str)], value: Value| Sample {
        scope,
        labels: labels.iter().map(|(k, v)| (*k, (*v).to_owned())).collect(),
        value,
    };
    let ns = || ExportScope::Namespace("ns_1".to_owned());
    let gauge = |n| Value::Gauge(Number::U64(n));
    let families = vec![
        Family {
            desc: &metrics::S3_REQUEST_DURATION_SECONDS,
            samples: vec![s(
                ns(),
                &[("op", "GetObject"), ("outcome", "ok")],
                Value::Histogram {
                    buckets: vec![1; metrics::S3_REQUEST_DURATION_SECONDS.buckets.len()],
                    sum: 1.5,
                },
            )],
        },
        Family {
            desc: &metrics::LB_FRONTEND_BYTES_TOTAL,
            samples: vec![s(
                ExportScope::Opaque,
                &[("frontend", "fe-1")],
                Value::Counter(Number::U64(31_337)),
            )],
        },
        Family {
            desc: &metrics::STORAGE_LOGICAL_BYTES,
            samples: vec![
                s(ns(), &[("state", "staging")], gauge(55_501)),
                s(ExportScope::System, &[("state", "committed")], gauge(4096)),
            ],
        },
        Family {
            desc: &metrics::CORE_MEMORY_BYTES,
            samples: vec![
                s(
                    ns(),
                    &[("service", "storage"), ("kind", "rss")],
                    gauge(77_701),
                ),
                s(
                    ExportScope::System,
                    &[("service", "agent"), ("kind", "rss")],
                    gauge(1_263_616),
                ),
            ],
        },
    ];
    let j = Arc::new(Mutex::new(
        Store::open_settled(&d.0, *node(66).as_bytes()).unwrap(),
    ));
    let h = metrics_host(&j, 66, Some(Arc::new(FixedFamilies(families))));
    claim(&h, "admin");
    let t = login(&h, "admin");
    let (status, head, body) = metrics_get(&h, "", Some(&t));
    assert_eq!(status, 200, "{body}");
    assert!(head.contains(TEXT_0_0_4), "{head}");
    // PRESERVE: exactly the two system samples
    assert_eq!(
        system_exposition_lines(&body),
        vec![
            "nvstx_storage_logical_bytes{state=\"committed\"} 4096".to_owned(),
            "nvstx_core_memory_bytes{service=\"agent\",kind=\"rss\"} 1263616".to_owned(),
        ]
    );
    // DENY: nothing of another scope
    for absent in [
        "nvstx_s3_request_duration_seconds",
        "nvstx_lb_frontend_bytes_total",
        "ns_1",
        "fe-1",
        "staging",
        "55501",
        "77701",
        "31337",
        "service=\"storage\"",
        "bucket=",
        "binding=",
        "hook=",
        "tenant",
        "namespace",
    ] {
        assert!(!body.contains(absent), "{absent}: {body}");
    }
}

/// WP-D3-22 task 3: `POST /v1/system/observability/config/validate` as `nv-stxctl system observability validate`
/// sends it (`UploadClient::observability_validate_head`, the CLI's builder), the document after the head. A target
/// with a query is built by hand (the CLI never sends one).
fn validate_rq(
    h: &Arc<ClaimHost>,
    query: &str,
    body: &str,
    t: Option<&str>,
) -> (u16, String, String) {
    let client = nv_stx_mgmt_api::package::UploadClient {
        host_header: "node:7443",
        bearer: t,
        user_agent: "nv-stxctl/test",
    };
    let mut rq = client.observability_validate_head(body.len()).unwrap();
    if !query.is_empty() {
        let path = nv_stx_mgmt_api::observability::VALIDATE_PATH;
        rq = rq.replacen(path, &format!("{path}{query}"), 1);
    }
    rq.push_str(body);
    ask(h, rq.as_bytes())
}

/// A sink document with these sinks (each a JSON object text).
fn sinks_doc(sinks: &[String]) -> String {
    format!(
        r#"{{"schema":"nv-stx.telemetry-sinks.v1","sinks":[{}]}}"#,
        sinks.join(",")
    )
}

/// One sink object.
fn sink_json(name: &str, kind: &str, endpoint: &str, planes: &[&str], ack: &str) -> String {
    let planes: Vec<String> = planes.iter().map(|p| format!("\"{p}\"")).collect();
    format!(
        r#"{{"name":"{name}","kind":"{kind}","endpoint":"{endpoint}","planes":[{}],"audit_ack":"{ack}"}}"#,
        planes.join(",")
    )
}

/// The endpoint every case uses: no answer or refusal may echo it (SEAM-18 §3.2, class S3).
const SINK_URL: &str = "https://secret-sink.example:8443/tenant-path";

/// A claimed host for node `n` with its admin's unrestricted token, the claim's restricted token and the journal.
fn validate_host(d: &Path, n: u8) -> (Arc<ClaimHost>, String, String, Arc<Mutex<Store>>) {
    let j = Arc::new(Mutex::new(
        Store::open_settled(d, *node(n).as_bytes()).unwrap(),
    ));
    let dj: Arc<Mutex<dyn Journal>> = j.clone();
    let h = Arc::new(ClaimHost::open(dj, node(n), 1_762_400_000_000).unwrap().0);
    let restricted = claim(&h, "admin");
    let admin = login(&h, "admin");
    (h, admin, restricted, j)
}

/// No body of a refusal names a sink's endpoint, nor echoes the document.
fn no_sink_echo(body: &str) {
    assert!(
        !body.contains("secret-sink") && !body.contains("tenant-path") && !body.contains("worm-a"),
        "no echo: {body}"
    );
}

/// WP-D3-22 task 3 authz, through `session::respond` on agent.mgmt.
/// - DENY: no session is the §3.8 401 `AUZ_TOKEN_INVALID`; the claim's restricted session and an authenticated node
///   principal without node.admin are 403 `AUZ_DENIED`, with an unqualified document too (the guard runs before the
///   body is read, so the 403 is not the sink refusal); the node.admin token on the `Cluster` listener is 503
///   `AUZ_DEPENDENCY_UNAVAILABLE`. No deny body says anything about the sinks.
/// - ALLOW: node.admin gets 200 with the golden view: names, kinds and planes in document order, `audit_copy`
///   `unavailable` for the audit sink and `null` otherwise, and never an endpoint.
#[test]
fn system_observability_validate_needs_node_admin() {
    use nv_stx_auth::node::journal::{ACCOUNT_RECORD_TYPE, decode_account, encode_account};
    let d = tmp("obs-auz");
    let (h, _, restricted, j) = validate_host(&d.0, 70);
    let valid = sinks_doc(&[
        sink_json("worm-a", "worm_s3", SINK_URL, &["audit"], "durable"),
        sink_json("otel", "otlp", SINK_URL, &["traces", "metrics"], "none"),
    ]);
    let unqualified = sinks_doc(&[sink_json(
        "otel",
        "otlp",
        SINK_URL,
        &["metrics", "audit"],
        "none",
    )]);

    // DENY: no session
    let (status, head, body) = validate_rq(&h, "", &valid, None);
    assert_eq!(
        (status, detail(&body)),
        (401, "AUZ_TOKEN_INVALID".to_owned())
    );
    assert!(head.contains("www-authenticate: Bearer"), "{head}");
    no_sink_echo(&body);

    // DENY: the claim's restricted session
    for doc in [&valid, &unqualified] {
        let (status, _, body) = validate_rq(&h, "", doc, Some(&restricted));
        assert_eq!(
            (status, detail(&body)),
            (403, "AUZ_DENIED".to_owned()),
            "{body}"
        );
        no_sink_echo(&body);
    }

    // DENY: a second node account with no role (the admin's record under another login, principal and credential)
    let admin = j
        .lock()
        .unwrap()
        .frames()
        .iter()
        .rev()
        .find(|f| f.record_type == ACCOUNT_RECORD_TYPE)
        .map(|f| decode_account(&f.payload, f.payload_version).unwrap())
        .unwrap();
    assert!(admin.roles.iter().any(|r| r == "node.admin"), "harness");
    let mut viewer = admin.clone();
    viewer.login = LoginName::new("viewer").unwrap();
    viewer.record.principal_id = PrincipalId::from_bytes([0x71; 16]).unwrap();
    viewer.record.credential_id = CredentialId::from_bytes([0x72; 16]).unwrap();
    viewer.roles = Vec::new();
    j.lock()
        .unwrap()
        .append_batch(&[(
            ACCOUNT_RECORD_TYPE,
            nv_stx_auth::node::journal::PAYLOAD_VERSION,
            encode_account(&viewer).unwrap(),
        )])
        .unwrap();
    drop(h);
    let dj: Arc<Mutex<dyn Journal>> = j.clone();
    let h = Arc::new(ClaimHost::open(dj, node(70), 1_762_400_000_000).unwrap().0);
    let viewer_token = login(&h, "viewer");
    let (status, _, body) = ask(
        &h,
        &with_auth("GET", ME_PATH, Some(&format!("Bearer {viewer_token}"))),
    );
    assert_eq!(status, 200, "harness: the viewer is authenticated: {body}");
    for doc in [&valid, &unqualified] {
        let (status, _, body) = validate_rq(&h, "", doc, Some(&viewer_token));
        assert_eq!(
            (status, detail(&body)),
            (403, "AUZ_DENIED".to_owned()),
            "{body}"
        );
        no_sink_echo(&body);
    }

    // ALLOW: node.admin
    let token = login(&h, "admin");
    let (status, head, body) = validate_rq(&h, "", &valid, Some(&token));
    assert_eq!(status, 200, "{body}");
    assert!(head.contains("content-type: application/json"), "{head}");
    assert_eq!(
        body,
        r#"{"schema":"nv-stx.telemetry-sinks.v1","sinks":[{"name":"worm-a","kind":"worm_s3","planes":["audit"],"audit_copy":"unavailable"},{"name":"otel","kind":"otlp","planes":["metrics","traces"],"audit_copy":null}]}"#
    );
    assert!(!body.contains("secret-sink"), "{body}");

    // DENY: the Cluster listener; the node.admin token is no cluster credential
    let rq = {
        let client = nv_stx_mgmt_api::package::UploadClient {
            host_header: "node:7443",
            bearer: Some(&token),
            user_agent: "nv-stxctl/test",
        };
        let mut rq = client.observability_validate_head(valid.len()).unwrap();
        rq.push_str(&valid);
        rq
    };
    let (status, _, body) = ask_on(&h, Authority::Cluster, rq.as_bytes());
    assert_eq!(
        (status, detail(&body)),
        (503, "AUZ_DEPENDENCY_UNAVAILABLE".to_owned())
    );
    no_sink_echo(&body);
}

/// The problem's single field error: (code, field_id, pointer, constraint).
fn field_error(body: &str) -> (String, String, String, String) {
    let v = json(body);
    let errs = v["field_errors"].as_array().unwrap();
    assert_eq!(errs.len(), 1, "{body}");
    let s = |k: &str| errs[0][k].as_str().unwrap().to_owned();
    (s("code"), s("field_id"), s("pointer"), s("constraint"))
}

/// WP-D3-22 task 3, the sink rules through the route (CT-TEL-11 management half; SEAM-18 INV-TEL-06).
/// - DENY `TEL_AUDIT_SINK_UNQUALIFIED` (422, code `validation_failed`, the sink named in `field_errors[]`): an OTLP
///   sink with audit (with and without metrics), a vendor export with audit, an audit plane mixed with metrics on a
///   qualified kind, `audit_ack` none on a qualified kind, and a valid OTLP sink followed by an unqualified one
///   (index 1).
/// - ALLOW on the same host: worm_s3, siem and nvstx_cluster audit sinks with durable acknowledgment, an OTLP
///   metrics-only sink, and the empty list.
#[test]
fn system_observability_validate_refuses_unqualified_audit_sinks() {
    let d = tmp("obs-s2");
    let (h, token, _, _) = validate_host(&d.0, 71);
    let ok_metrics = sink_json("otel", "otlp", SINK_URL, &["metrics"], "none");
    for (case, doc, field) in [
        (
            "otlp metrics+audit",
            sinks_doc(&[sink_json(
                "otel",
                "otlp",
                SINK_URL,
                &["metrics", "audit"],
                "none",
            )]),
            "sinks[0]",
        ),
        (
            "otlp audit",
            sinks_doc(&[sink_json("otel", "otlp", SINK_URL, &["audit"], "none")]),
            "sinks[0]",
        ),
        (
            "vendor export audit",
            sinks_doc(&[sink_json(
                "vend",
                "vendor_export",
                SINK_URL,
                &["audit"],
                "none",
            )]),
            "sinks[0]",
        ),
        (
            "audit mixed with metrics",
            sinks_doc(&[sink_json(
                "worm-a",
                "worm_s3",
                SINK_URL,
                &["audit", "metrics"],
                "durable",
            )]),
            "sinks[0]",
        ),
        (
            "audit_ack not durable",
            sinks_doc(&[sink_json("worm-a", "worm_s3", SINK_URL, &["audit"], "none")]),
            "sinks[0]",
        ),
        (
            "siem audit and logs",
            sinks_doc(&[sink_json(
                "siem",
                "siem",
                SINK_URL,
                &["audit", "logs"],
                "durable",
            )]),
            "sinks[0]",
        ),
        (
            "a valid sink, then otlp audit",
            sinks_doc(&[
                ok_metrics.clone(),
                sink_json("otel-b", "otlp", SINK_URL, &["metrics", "audit"], "none"),
            ]),
            "sinks[1]",
        ),
    ] {
        let (status, _, body) = validate_rq(&h, "", &doc, Some(&token));
        assert_eq!(
            (status, detail(&body)),
            (422, "TEL_AUDIT_SINK_UNQUALIFIED".to_owned()),
            "{case}: {body}"
        );
        let v = json(&body);
        assert_eq!(v["code"], "validation_failed", "{case}");
        assert_eq!(v["effect"], "none", "{case}");
        assert_eq!(v["retry"]["class"], "no", "{case}");
        let (code, id, pointer, _) = field_error(&body);
        assert_eq!(
            (code.as_str(), id.as_str()),
            ("TEL_AUDIT_SINK_UNQUALIFIED", field),
            "{case}"
        );
        assert_eq!(
            pointer,
            format!("/{}", field.replace('[', "/").replace(']', ""))
        );
        no_sink_echo(&body);
        assert!(
            !body.contains("otel"),
            "{case}: no sink name either: {body}"
        );
    }

    // ALLOW
    for (case, doc, want) in [
        (
            "worm_s3 audit durable",
            sinks_doc(&[sink_json(
                "worm-a",
                "worm_s3",
                SINK_URL,
                &["audit"],
                "durable",
            )]),
            vec![("worm-a", "worm_s3", "unavailable")],
        ),
        (
            "siem audit durable",
            sinks_doc(&[sink_json("siem", "siem", SINK_URL, &["audit"], "durable")]),
            vec![("siem", "siem", "unavailable")],
        ),
        (
            "nvstx_cluster audit durable, beside otlp telemetry",
            sinks_doc(&[
                sink_json(
                    "otel",
                    "otlp",
                    SINK_URL,
                    &["logs", "metrics", "traces"],
                    "none",
                ),
                sink_json("peer", "nvstx_cluster", SINK_URL, &["audit"], "durable"),
            ]),
            vec![
                ("otel", "otlp", ""),
                ("peer", "nvstx_cluster", "unavailable"),
            ],
        ),
        (
            "otlp metrics only",
            sinks_doc(std::slice::from_ref(&ok_metrics)),
            vec![("otel", "otlp", "")],
        ),
        ("the empty list", sinks_doc(&[]), vec![]),
    ] {
        let (status, _, body) = validate_rq(&h, "", &doc, Some(&token));
        assert_eq!(status, 200, "{case}: {body}");
        assert!(!body.contains("secret-sink"), "{case}: {body}");
        let v = json(&body);
        assert_eq!(v["schema"], "nv-stx.telemetry-sinks.v1");
        let got: Vec<(String, String, String)> = v["sinks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| {
                (
                    s["name"].as_str().unwrap().to_owned(),
                    s["kind"].as_str().unwrap().to_owned(),
                    s["audit_copy"].as_str().unwrap_or_default().to_owned(),
                )
            })
            .collect();
        let want: Vec<(String, String, String)> = want
            .iter()
            .map(|(a, b, c)| ((*a).to_owned(), (*b).to_owned(), (*c).to_owned()))
            .collect();
        assert_eq!(got, want, "{case}");
    }
}

/// WP-D3-22 task 3, ill-formed documents through the route: each is 422 `MGT_FIELD_INVALID` with one field error
/// naming the exact path, its RFC 6901 pointer and the owner crate's rule, never the value. A sink both ill-formed
/// and unqualified gets `MGT_FIELD_INVALID` (well-formedness first). A query is 422 on `query`; a body over 65536
/// bytes is 413 before it is read. PRESERVE: the 16-sink document with 2048-byte endpoints (just under the body bound)
/// is valid.
#[test]
fn system_observability_validate_refuses_ill_formed_documents() {
    let d = tmp("obs-s3");
    let (h, token, _, _) = validate_host(&d.0, 72);
    let ok = |name: &str| sink_json(name, "otlp", SINK_URL, &["metrics"], "none");
    let seventeen: Vec<String> = (0..17).map(|i| ok(&format!("s{i}"))).collect();
    for (case, doc, path) in [
        (
            "http scheme",
            sinks_doc(&[sink_json(
                "otel",
                "otlp",
                "http://secret-sink.example/x",
                &["metrics"],
                "none",
            )]),
            "sinks[0].endpoint",
        ),
        (
            "grpc scheme",
            sinks_doc(&[sink_json(
                "otel",
                "otlp",
                "grpc://secret-sink.example",
                &["metrics"],
                "none",
            )]),
            "sinks[0].endpoint",
        ),
        (
            "credentials in the URL",
            sinks_doc(&[sink_json(
                "otel",
                "otlp",
                "https://user:pw@secret-sink.example/x",
                &["metrics"],
                "none",
            )]),
            "sinks[0].endpoint",
        ),
        (
            "a query in the URL",
            sinks_doc(&[sink_json(
                "otel",
                "otlp",
                "https://secret-sink.example/x?k=v",
                &["metrics"],
                "none",
            )]),
            "sinks[0].endpoint",
        ),
        (
            "unknown kind",
            sinks_doc(&[sink_json(
                "otel",
                "prometheus",
                SINK_URL,
                &["metrics"],
                "none",
            )]),
            "sinks[0].kind",
        ),
        (
            "duplicate name",
            sinks_doc(&[ok("otel"), ok("otel")]),
            "sinks[1].name",
        ),
        ("uppercase name", sinks_doc(&[ok("Otel")]), "sinks[0].name"),
        (
            "unknown plane",
            sinks_doc(&[sink_json("otel", "otlp", SINK_URL, &["profiles"], "none")]),
            "sinks[0].planes",
        ),
        (
            "no plane",
            sinks_doc(&[sink_json("otel", "otlp", SINK_URL, &[], "none")]),
            "sinks[0].planes",
        ),
        (
            "durable on a non-R2 kind",
            sinks_doc(&[sink_json("otel", "otlp", SINK_URL, &["metrics"], "durable")]),
            "sinks[0].audit_ack",
        ),
        ("17 sinks", sinks_doc(&seventeen), "sinks"),
        (
            "wrong schema",
            r#"{"schema":"nv-stx.telemetry-sinks.v2","sinks":[]}"#.to_owned(),
            "schema",
        ),
        ("not JSON", "not json".to_owned(), "schema"),
        ("an empty body", String::new(), "schema"),
        (
            "an unknown top-level member",
            r#"{"schema":"nv-stx.telemetry-sinks.v1","sinks":[],"x":1}"#.to_owned(),
            "schema",
        ),
        (
            "sinks not an array",
            r#"{"schema":"nv-stx.telemetry-sinks.v1","sinks":{}}"#.to_owned(),
            "sinks",
        ),
        (
            "a sink with an unknown member",
            sinks_doc(&[ok("otel").replacen('{', r#"{"credential":"x","#, 1)]),
            "sinks[0]",
        ),
        (
            "a sink with no endpoint",
            sinks_doc(&[
                r#"{"name":"otel","kind":"otlp","planes":["metrics"],"audit_ack":"none"}"#
                    .to_owned(),
            ]),
            "sinks[0].endpoint",
        ),
        (
            "ill-formed and unqualified: an otlp audit sink with an http endpoint",
            sinks_doc(&[sink_json(
                "otel",
                "otlp",
                "http://secret-sink.example",
                &["audit"],
                "none",
            )]),
            "sinks[0].endpoint",
        ),
        (
            "an unqualified sink before an ill-formed one",
            sinks_doc(&[
                sink_json("otel", "otlp", SINK_URL, &["audit"], "none"),
                sink_json("b", "otlp", SINK_URL, &["metrics"], "maybe"),
            ]),
            "sinks[1].audit_ack",
        ),
    ] {
        let (status, _, body) = validate_rq(&h, "", &doc, Some(&token));
        assert_eq!(
            (status, detail(&body)),
            (422, "MGT_FIELD_INVALID".to_owned()),
            "{case}: {body}"
        );
        let (code, id, pointer, constraint) = field_error(&body);
        assert_eq!(
            (code.as_str(), id.as_str()),
            ("MGT_FIELD_INVALID", path),
            "{case}"
        );
        let want_pointer = format!(
            "/{}",
            path.replace('[', "/").replace("].", "/").replace(']', "")
        );
        assert_eq!(pointer, want_pointer, "{case}");
        assert_eq!(
            Some(constraint.as_str()),
            nv_stx_telemetry::export::sink::field_constraint(path),
            "{case}"
        );
        no_sink_echo(&body);
        assert!(
            !body.contains("prometheus") && !body.contains("user:pw"),
            "{case}: {body}"
        );
    }
    // the pointer form, written out
    let (_, _, body) = validate_rq(
        &h,
        "",
        &sinks_doc(&[
            ok("a"),
            ok("b"),
            ok("c"),
            sink_json("d", "otlp", "http://x", &["metrics"], "none"),
        ]),
        Some(&token),
    );
    assert_eq!(field_error(&body).2, "/sinks/3/endpoint");

    // a query is refused, never ignored
    let valid = sinks_doc(&[ok("otel")]);
    let (status, _, body) = validate_rq(&h, "?dry=1", &valid, Some(&token));
    assert_eq!(
        (status, field_error(&body).1),
        (422, "query".to_owned()),
        "{body}"
    );

    // PRESERVE: 16 sinks with 2048-byte endpoints fit the body bound and are valid
    let long = format!("https://h/{}", "a".repeat(2048 - "https://h/".len()));
    assert_eq!(long.len(), 2048);
    let sixteen: Vec<String> = (0..16)
        .map(|i| sink_json(&format!("s{i}"), "otlp", &long, &["metrics"], "none"))
        .collect();
    let max_doc = sinks_doc(&sixteen);
    assert!(max_doc.len() <= nv_stx_mgmt_api::observability::MAX_BODY_BYTES);
    let (status, _, body) = validate_rq(&h, "", &max_doc, Some(&token));
    assert_eq!(status, 200, "{body}");
    assert_eq!(json(&body)["sinks"].as_array().unwrap().len(), 16);
    // DENY: one byte more on one endpoint
    let over = max_doc.replacen(&long, &format!("{long}a"), 1);
    let (status, _, body) = validate_rq(&h, "", &over, Some(&token));
    assert_eq!(
        (status, field_error(&body).1),
        (422, "sinks[0].endpoint".to_owned())
    );

    // DENY: a body over the bound is 413 before it is read
    let huge = format!(
        "{}{}",
        valid,
        " ".repeat(nv_stx_mgmt_api::observability::MAX_BODY_BYTES + 1 - valid.len())
    );
    let (status, _, body) = validate_rq(&h, "", &huge, Some(&token));
    assert_eq!(
        (status, detail(&body)),
        (413, "ERR_LIMIT_EXCEEDED".to_owned()),
        "{body}"
    );
    // PRESERVE: the same document within the bound is valid
    let (status, _, body) = validate_rq(&h, "", &valid, Some(&token));
    assert_eq!(status, 200, "{body}");
}

/// WP-D3-22 task 3 review HIGH, through `session::respond` as node.admin (SEAM-18 INV-TEL-06): a repeated object
/// member is refused before any value is checked, because `serde_json::Value` keeps the last and another reader may
/// keep the first, so a document naming an unqualified audit sink could otherwise answer 200.
/// - DENY 422 `MGT_FIELD_INVALID`, one field error naming the repeated member's path and pointer, never a value: a
///   repeated `planes` whose first value is audit on an OTLP sink (`sinks[0].planes`), whose last is (the same path),
///   a repeated top-level `sinks` with that sink first or last (`sinks`), a repeated `schema` (`schema`), and a
///   repeated `audit_ack` on a worm_s3 sink in the second position (`sinks[1].audit_ack`).
/// - PRESERVE: the same documents without the repeat answer as before (the unqualified sink stays
///   `TEL_AUDIT_SINK_UNQUALIFIED`, the metrics sink 200), and the existing valid documents are still 200.
#[test]
fn system_observability_validate_refuses_duplicate_members() {
    let d = tmp("obs-dup");
    let (h, token, _, _) = validate_host(&d.0, 73);
    let audit_otlp = sink_json("otel", "otlp", SINK_URL, &["audit"], "none");
    let metrics_otlp = sink_json("otel", "otlp", SINK_URL, &["metrics"], "none");
    let worm = sink_json("worm-a", "worm_s3", SINK_URL, &["audit"], "durable");
    let dup_planes = |first: &str, last: &str| {
        format!(
            r#"{{"name":"otel","kind":"otlp","endpoint":"{SINK_URL}","planes":["{first}"],"audit_ack":"none","planes":["{last}"]}}"#
        )
    };
    for (case, doc, path) in [
        (
            "planes audit then metrics in an otlp sink",
            sinks_doc(&[dup_planes("audit", "metrics")]),
            "sinks[0].planes",
        ),
        (
            "planes metrics then audit in an otlp sink",
            sinks_doc(&[dup_planes("metrics", "audit")]),
            "sinks[0].planes",
        ),
        (
            "sinks with the otlp audit sink, then sinks empty",
            format!(r#"{{"schema":"nv-stx.telemetry-sinks.v1","sinks":[{audit_otlp}],"sinks":[]}}"#),
            "sinks",
        ),
        (
            "sinks empty, then sinks with the otlp audit sink",
            format!(r#"{{"schema":"nv-stx.telemetry-sinks.v1","sinks":[],"sinks":[{audit_otlp}]}}"#),
            "sinks",
        ),
        (
            "schema twice",
            r#"{"schema":"nv-stx.telemetry-sinks.v1","schema":"nv-stx.telemetry-sinks.v1","sinks":[]}"#
                .to_owned(),
            "schema",
        ),
        (
            "audit_ack none then durable in the second sink",
            sinks_doc(&[
                metrics_otlp.clone(),
                worm.replacen(r#""audit_ack""#, r#""audit_ack":"none","audit_ack""#, 1),
            ]),
            "sinks[1].audit_ack",
        ),
    ] {
        let (status, _, body) = validate_rq(&h, "", &doc, Some(&token));
        assert_eq!(
            (status, detail(&body)),
            (422, "MGT_FIELD_INVALID".to_owned()),
            "{case}: {body}"
        );
        let v = json(&body);
        assert_eq!(v["code"], "validation_failed", "{case}");
        let (code, id, pointer, _) = field_error(&body);
        assert_eq!(
            (code.as_str(), id.as_str()),
            ("MGT_FIELD_INVALID", path),
            "{case}"
        );
        let want_pointer = format!(
            "/{}",
            path.replace('[', "/").replace("].", "/").replace(']', "")
        );
        assert_eq!(pointer, want_pointer, "{case}");
        no_sink_echo(&body);
        assert!(!body.contains("otel"), "{case}: no sink name: {body}");
    }

    // PRESERVE: without the repeat, the unqualified sink is still the S2 refusal and the metrics sink is valid
    let (status, _, body) = validate_rq(&h, "", &sinks_doc(&[audit_otlp]), Some(&token));
    assert_eq!(
        (status, detail(&body)),
        (422, "TEL_AUDIT_SINK_UNQUALIFIED".to_owned()),
        "{body}"
    );
    // PRESERVE: the existing valid documents are still 200, two sinks with equal member names included
    for doc in [
        sinks_doc(std::slice::from_ref(&metrics_otlp)),
        sinks_doc(std::slice::from_ref(&worm)),
        sinks_doc(&[metrics_otlp.clone(), worm.clone()]),
        sinks_doc(&[
            sink_json(
                "otel",
                "otlp",
                SINK_URL,
                &["logs", "metrics", "traces"],
                "none",
            ),
            sink_json("peer", "nvstx_cluster", SINK_URL, &["audit"], "durable"),
        ]),
        sinks_doc(&[]),
    ] {
        let (status, _, body) = validate_rq(&h, "", &doc, Some(&token));
        assert_eq!(status, 200, "{doc}: {body}");
        assert!(!body.contains("secret-sink"), "{body}");
    }
}

/// `POST /v1/system/accounts` as `bearer` with `body` under idempotency key `n`.
fn create_account(h: &Arc<ClaimHost>, bearer: &str, n: u32, body: &str) -> (u16, String, String) {
    ask(
        h,
        format!(
            "POST /v1/system/accounts HTTP/1.1\r\nhost: node\r\nauthorization: {bearer}\r\n\
             idempotency-key: ik_accounts{n:018}\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    )
}

/// An account create body for `login` holding `roles` (a JSON array) with the shared password.
fn account_body(login: &str, roles: &str) -> String {
    format!(r#"{{"login":"{login}","password":"{PW}","roles":{roles}}}"#)
}

/// The new account `login` holding `roles`, created by `admin`: its principal and a session's bearer.
fn new_account_session(
    h: &Arc<ClaimHost>,
    admin: &str,
    n: u32,
    login: &str,
    roles: &str,
) -> (String, String) {
    let (status, _, body) = create_account(h, admin, n, &account_body(login, roles));
    assert_eq!(status, 201, "{body}");
    let principal = json(&body)["principal_id"].as_str().unwrap().to_owned();
    (principal, format!("Bearer {}", self::login(h, login)))
}

/// `POST /v1/system/accounts/{principal}/disable` as `bearer`.
fn disable_account(h: &Arc<ClaimHost>, bearer: &str, principal: &str) -> (u16, String, String) {
    ask(
        h,
        format!(
            "POST /v1/system/accounts/{principal}/disable HTTP/1.1\r\nhost: node\r\nauthorization: {bearer}\r\n\
             idempotency-key: ik_disable00000000000000001\r\ncontent-length: 0\r\n\r\n"
        )
        .as_bytes(),
    )
}

/// One account audit event: (kind, action, actor, account principal, role_set).
type AccountEvent = (u32, u32, Vec<u8>, Vec<u8>, u32);

/// The account records' audit events in `store`.
fn account_events(store: &Arc<Mutex<Store>>) -> Vec<AccountEvent> {
    use nv_stx_telemetry::audit::proto::actor::Actor as A;
    use nv_stx_telemetry::audit::proto::audit_details::Details as D;
    let s = store.lock().unwrap();
    s.frames()
        .iter()
        .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
        .map(|f| {
            nv_stx_telemetry::audit::decode(&f.payload)
                .unwrap()
                .event()
                .clone()
        })
        .filter_map(|ev| {
            let Some(A::Principal(a)) = ev.actor.as_ref()?.actor.clone() else {
                return None;
            };
            match ev.details.as_ref()?.details.as_ref()? {
                D::MgtAccountCreated(m) | D::MgtAccountDisabled(m) => Some((
                    ev.kind_code,
                    ev.action,
                    a.principal_id,
                    m.principal_id.clone(),
                    m.role_set,
                )),
                _ => None,
            }
        })
        .collect()
}

/// S0.7 WP-M0-07 task 7: node.admin creates, lists and disables node.operator and node.read-only accounts, and only
/// node.admin does.
/// - ALLOW: the admin creates a read-only and an operator account (201, audited `mgt.account.created`, action 39), both
///   log in, the read-only account reads its node view and the operator also reads the footprint (diagnostics), the
///   admin lists all three and disables the read-only account (200, audited, action 40); the same key and body replay
///   the first answer; the accounts survive a refold of the journal.
/// - DENY: the claim's restricted session, the read-only account and the operator are refused the create before the
///   body (403 `AUZ_DENIED`, so an operator asking for node.admin learns nothing of the body rules); the admin is
///   refused node.admin, node.kms-officer, an unknown, a repeated or no role (422 `roles`), a short password (422
///   `password`) and a taken login (422 `login`); the read-only account is refused the footprint, the config and the
///   list; the disabled account's session is refused (403 `AUZ_PRINCIPAL_INACTIVE`) and a new login fails (401); an admin account cannot be disabled (403)
///   and an unknown principal is the concealed 404; the same key with another body is refused.
#[test]
fn node_accounts_are_node_admins_and_grant_only_operator_and_read_only() {
    let d = tmp("accounts");
    let store = Arc::new(Mutex::new(
        Store::open_settled(&d.0, *node(11).as_bytes()).unwrap(),
    ));
    let j: Arc<Mutex<dyn Journal>> = store.clone();
    let h = Arc::new(
        ClaimHost::open(j.clone(), node(11), 1_762_400_000_000)
            .unwrap()
            .0,
    );
    let restricted = format!("Bearer {}", claim(&h, "admin"));
    let admin = format!("Bearer {}", login(&h, "admin"));
    let denied = |r: &(u16, String, String)| r.0 == 403 && detail(&r.2) == "AUZ_DENIED";
    let field = |r: &(u16, String, String)| {
        assert_eq!(r.0, 422, "{}", r.2);
        assert_eq!(detail(&r.2), "MGT_FIELD_INVALID");
        json(&r.2)["field_errors"][0]["field_id"]
            .as_str()
            .unwrap()
            .to_owned()
    };

    // DENY: the claim's restricted session holds node.admin but may not create accounts
    let r = create_account(
        &h,
        &restricted,
        1,
        &account_body("ro", r#"["node.read-only"]"#),
    );
    assert!(denied(&r), "{r:?}");

    // DENY: only node.operator and node.read-only are grantable; the rules run before the hash
    let before = h.node_login.computed();
    for (n, roles) in [
        (2, r#"["node.admin"]"#),
        (3, r#"["node.kms-officer"]"#),
        (4, r#"["node.reader"]"#),
        (5, r#"["node.operator","node.operator"]"#),
        (6, "[]"),
        (7, r#"["node.operator","node.admin"]"#),
    ] {
        assert_eq!(
            field(&create_account(&h, &admin, n, &account_body("x1", roles))),
            "roles",
            "{roles}"
        );
    }
    let short = r#"{"login":"x1","password":"short","roles":["node.operator"]}"#;
    assert_eq!(field(&create_account(&h, &admin, 8, short)), "password");
    assert_eq!(
        field(&create_account(
            &h,
            &admin,
            9,
            &account_body("Bad Login", r#"["node.operator"]"#)
        )),
        "login"
    );
    assert_eq!(
        h.node_login.computed(),
        before,
        "a refused create spends no hash"
    );

    // ALLOW: a read-only and an operator account, created and logged in
    let first = account_body("ro", r#"["node.read-only"]"#);
    let r = create_account(&h, &admin, 10, &first);
    assert_eq!(r.0, 201, "{}", r.2);
    let v = json(&r.2);
    assert_eq!(v["roles"], serde_json::json!(["node.read-only"]));
    assert_eq!(
        (v["state"].as_str(), v["credential_generation"].as_str()),
        (Some("active"), Some("1"))
    );
    assert!(
        !r.2.contains("argon2") && !r.2.contains(PW),
        "no verifier or password in the view"
    );
    let ro_principal = v["principal_id"].as_str().unwrap().to_owned();
    // the same key and body replay the first answer; the same key with another body is refused
    let again = create_account(&h, &admin, 10, &first);
    assert_eq!((again.0, again.2.as_str()), (201, r.2.as_str()));
    assert!(again.1.contains("idempotent-replayed: true"), "{}", again.1);
    let other = create_account(
        &h,
        &admin,
        10,
        &account_body("ro2", r#"["node.read-only"]"#),
    );
    assert_eq!(detail(&other.2), "ERR_IDEMPOTENCY_KEY_REUSED", "{other:?}");
    // a taken login, under a new key
    assert_eq!(
        field(&create_account(
            &h,
            &admin,
            11,
            &account_body("ro", r#"["node.operator"]"#)
        )),
        "login"
    );
    let ro = format!("Bearer {}", login(&h, "ro"));
    let (op_principal, op) = new_account_session(&h, &admin, 12, "op", r#"["node.operator"]"#);

    // DENY: neither can create an account, and an operator asking for node.admin is refused before the body
    assert!(denied(&create_account(
        &h,
        &ro,
        13,
        &account_body("x2", r#"["node.read-only"]"#)
    )));
    assert!(denied(&create_account(
        &h,
        &op,
        14,
        &account_body("x3", r#"["node.admin"]"#)
    )));
    assert!(denied(&create_account(
        &h,
        &op,
        15,
        &account_body("x4", r#"["node.operator"]"#)
    )));

    // ALLOW and DENY by role: reads for both, diagnostics for the operator, node configuration for neither
    let own = format!("/v1/system/nodes/{}", node(11).to_text());
    let get = |b: &str, t: &str| ask(&h, &with_auth("GET", t, Some(b)));
    for b in [&ro, &op] {
        assert_eq!(get(b, &own).0, 200, "{b}");
        assert!(denied(&get(b, "/v1/system/config")), "{b}");
        assert!(denied(&get(b, "/v1/system/accounts")), "{b}");
    }
    assert!(denied(&get(&ro, "/v1/system/footprint")));
    assert!(!denied(&get(&op, "/v1/system/footprint")));
    assert!(denied(&disable_account(&h, &op, &ro_principal)));

    // ALLOW: the admin lists all three, by login
    let r = get(&admin, "/v1/system/accounts");
    assert_eq!(r.0, 200, "{}", r.2);
    let list = json(&r.2);
    let logins: Vec<&str> = list["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["login"].as_str().unwrap())
        .collect();
    assert_eq!(logins, ["admin", "op", "ro"]);
    assert!(!r.2.contains("argon2"));

    // DENY: an admin account is never disabled; an unknown or malformed principal is the concealed 404
    let admin_principal = json(&get(&admin, "/v1/me").2)["principal_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let r = disable_account(&h, &admin, &admin_principal);
    assert!(denied(&r), "{r:?}");
    let unknown = PrincipalId::from_bytes([7; 16]).unwrap().to_text();
    for p in [unknown.as_str(), "pr_x"] {
        let r = disable_account(&h, &admin, p);
        assert_eq!(
            (r.0, detail(&r.2).as_str()),
            (404, "not_found"),
            "{p}: {r:?}"
        );
    }

    // ALLOW: disabling the read-only account; DENY: its session and a new login no longer work
    let r = disable_account(&h, &admin, &ro_principal);
    assert_eq!(r.0, 200, "{}", r.2);
    assert_eq!(
        (
            json(&r.2)["state"].as_str(),
            json(&r.2)["credential_generation"].as_str()
        ),
        (Some("disabled"), Some("2"))
    );
    // the live session is refused with its own answer (it closed the connection unanswered before this slice)
    let r = get(&ro, &own);
    assert_eq!(
        (r.0, detail(&r.2).as_str()),
        (403, "AUZ_PRINCIPAL_INACTIVE"),
        "{r:?}"
    );
    assert_eq!(ask(&h, &login_request("local", "ro", PW)).0, 401);
    // a second disable writes nothing and answers the view; the operator still works
    assert_eq!(
        json(&disable_account(&h, &admin, &ro_principal).2)["state"],
        "disabled"
    );
    assert_eq!(get(&op, &own).0, 200);

    // each change is audited once with its account and role set, by the admin
    let ev = account_events(&store);
    let pr = |t: &str| PrincipalId::parse_text(t).unwrap().as_bytes().to_vec();
    let a = pr(&admin_principal);
    use nv_stx_telemetry::audit::kinds::{MGT_ACCOUNT_CREATED as C, MGT_ACCOUNT_DISABLED as X};
    assert_eq!(
        ev,
        [
            (C, 39, a.clone(), pr(&ro_principal), 2),
            (C, 39, a.clone(), pr(&op_principal), 1),
            (X, 40, a, pr(&ro_principal), 2),
        ]
    );

    // the journal refolds to the same accounts
    let again = ClaimHost::open(j, node(11), 1_762_400_000_000).unwrap().0;
    let states: Vec<(
        String,
        CredentialGeneration,
        nv_stx_auth::local::CredentialState,
    )> = again
        .store
        .accounts()
        .unwrap()
        .into_iter()
        .map(|a| {
            (
                a.login.as_str().to_owned(),
                a.record.generation,
                a.record.state,
            )
        })
        .collect();
    use nv_stx_auth::local::CredentialState::{Active, Disabled};
    let g = |n| CredentialGeneration::new(n).unwrap();
    assert_eq!(
        states,
        [
            ("admin".to_owned(), g(1), Active),
            ("op".to_owned(), g(1), Active),
            ("ro".to_owned(), g(2), Disabled),
        ]
    );
}

/// S0.7 WP-M0-07 task 7, the API's limit schema: every served row that takes a body publishes its bound as
/// `x-nv-stx-max-body-bytes`, and the agent enforces exactly that number. DENY: a request declaring one byte more is
/// 413, for the admin's full session with every header the row needs. ALLOW: a body of exactly the bound is never 413
/// (whatever the handler then says about its content). A row with no body publishes no bound.
#[test]
fn every_served_body_row_enforces_the_bound_it_publishes() {
    let doc: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../schemas/openapi/nv-stx-management.v1.openapi.json"
    ))
    .unwrap();
    let d = tmp("body-bounds");
    let (_poll_rt, h, _journal) = served_host(&d.0);
    claim(&h, "admin");
    let admin = format!("Bearer {}", login(&h, "admin"));
    let mut bodies = 0;
    for r in nv_stx_mgmt_api::ROUTES {
        let (method, path) = (r.method.as_str(), r.path_template);
        let op = &doc["paths"][path][method.to_lowercase()];
        let bound = match r.body {
            nv_stx_mgmt_api::route::BodyKind::Json { max_bytes }
            | nv_stx_mgmt_api::route::BodyKind::Chunk { max_bytes } => max_bytes,
            nv_stx_mgmt_api::route::BodyKind::None => {
                assert!(
                    op.get("x-nv-stx-max-body-bytes").is_none(),
                    "{method} {path}: {op}"
                );
                continue;
            }
        };
        // the LocalOnly row is not in the network document and not served on this listener
        if r.class != nv_stx_mgmt_api::route::RouteClass::Builtin {
            continue;
        }
        assert_eq!(
            op["x-nv-stx-max-body-bytes"],
            serde_json::json!(bound),
            "{method} {path}"
        );
        bodies += 1;
        // a chunk answers only on an upload session this caller owns, one larger than both bodies sent
        let upload = if path.contains("{upload_id}") {
            let body = br#"{"artifact_kind":"plugin","release":{"package_id":"p","release_id":"r","version":"1.0.0"},"expected_digest":"sha256:2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881","total_size":4194304}"#;
            let mut req = format!(
                "POST /v1/system/plugin-packages/uploads HTTP/1.1\r\nhost: node\r\nauthorization: {admin}\r\n\
                 idempotency-key: ik_bodybounds{bodies:014}\r\ncontent-length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes();
            req.extend_from_slice(body);
            let (s, _, b) = ask(&h, &req);
            assert_eq!(s, 201, "{b}");
            json(&b)["upload_id"].as_str().unwrap().to_owned()
        } else {
            String::new()
        };
        let target = path
            .replace("{upload_id}", &upload)
            .replace("{offset}", "0")
            .split('/')
            .map(|s| if s.starts_with('{') { "x" } else { s })
            .collect::<Vec<_>>()
            .join("/");
        let head = |len: u32| {
            format!(
                "{method} {target} HTTP/1.1\r\nhost: node\r\nauthorization: {admin}\r\n\
                 idempotency-key: ik_bodybounds00000000000001\r\nif-match: \"1\"\r\n\
                 {}: {}\r\ncontent-type: application/json\r\ncontent-length: {len}\r\n\r\n",
                nv_stx_mgmt_api::package::CHUNK_SHA256_HEADER,
                "0".repeat(64)
            )
            .into_bytes()
        };
        let (status, _, body) = ask(&h, &head(bound + 1));
        assert_eq!(status, 413, "{method} {path} above its bound: {body}");
        let mut at = head(bound);
        at.extend(std::iter::repeat_n(b' ', bound as usize));
        let (status, _, body) = ask(&h, &at);
        assert_ne!(status, 413, "{method} {path} at its bound: {body}");
    }
    assert!(bodies >= 6, "the test proves nothing: {bodies} body rows");
}

/// S4.22 S1: a claimed host for node `n` whose observability store folds the journal at `d`, with its admin's
/// unrestricted token, the claim's restricted token and the journal.
fn obs_host(d: &Path, n: u8) -> (Arc<ClaimHost>, String, String, Arc<Mutex<Store>>) {
    let j = Arc::new(Mutex::new(
        Store::open_settled(d, *node(n).as_bytes()).unwrap(),
    ));
    let h = obs_host_on(&j, n);
    let restricted = claim(&h, "admin");
    let admin = login(&h, "admin");
    (h, admin, restricted, j)
}

/// A host (a start or a restart) over `j`: the store folds whatever `0x80B0` records the journal holds by now.
fn obs_host_on(j: &Arc<Mutex<Store>>, n: u8) -> Arc<ClaimHost> {
    let dj: Arc<Mutex<dyn Journal>> = j.clone();
    let store = super::super::observability_store::ObservabilityHost::open(
        Arc::clone(&dj),
        1_762_400_000_000,
    )
    .unwrap();
    Arc::new(
        ClaimHost::open(dj, node(n), 1_762_400_000_000)
            .unwrap()
            .0
            .with_observability(Some(Arc::new(store))),
    )
}

/// S4.22 S2b-2 through `session::respond`, with the CP-006 supervisor's report slot wired as the service main wires it:
/// - ALLOW: with a report for the stored generation, `GET` shows the sink's `export` (decimal counts, RFC 3339
///   `last_success`), under the same entity tag as without one.
/// - DENY: a report of another generation, or a sink the report does not name, shows no `export`.
/// - PRESERVE: an export outcome never changes a mutation's answer: with a failing report already in the slot the `PUT`
///   is 200 with no `export` member, and its replay answers the same bytes after the report changes.
#[test]
fn system_observability_config_shows_the_export_report_on_get_only() {
    let d = tmp("obs-cfg-export");
    let j = Arc::new(Mutex::new(
        Store::open_settled(&d.0, *node(74).as_bytes()).unwrap(),
    ));
    let dj: Arc<Mutex<dyn Journal>> = j.clone();
    let store = super::super::observability_store::ObservabilityHost::open(
        Arc::clone(&dj),
        1_762_400_000_000,
    )
    .unwrap();
    let report = super::super::observability_store::ExportStatus::default();
    let h = Arc::new(
        ClaimHost::open(dj, node(74), 1_762_400_000_000)
            .unwrap()
            .0
            .with_observability(Some(Arc::new(store)))
            .with_cp006_export(report.clone()),
    );
    let _restricted = claim(&h, "admin");
    let admin = login(&h, "admin");
    let status_of = |name: &str, exported: u64, failed: u64, last_ms: u64| {
        nv_stx_telemetry::export::channel::SinkStatus {
            name: name.to_owned(),
            exported_batches: exported,
            last_success_unix_ms: last_ms,
            failed_batches: failed,
            ..Default::default()
        }
    };
    // a failing export is already reported before the PUT
    report.set(super::super::observability_store::ExportReport {
        generation: 1,
        sinks: vec![status_of("otel", 0, 9, 0)],
    });
    let doc = sinks_doc(&[
        sink_json("otel", "otlp", SINK_URL, &["metrics"], "none"),
        sink_json("logs", "otlp", SINK_URL, &["logs"], "none"),
    ]);
    let key = "obs-config-export-0001";
    let (status, head, put) = config_put(&h, Some(&admin), None, key, &doc);
    assert_eq!(status, 200, "{put}");
    assert!(head.contains("etag: \"1\"\r\n"), "{head}");
    assert!(
        !put.contains("\"export\""),
        "PRESERVE: the PUT answer: {put}"
    );

    // ALLOW: GET shows the report for generation 1, only on the sink it names
    report.set(super::super::observability_store::ExportReport {
        generation: 1,
        sinks: vec![status_of("otel", 12, 1, 1_762_400_000_123)],
    });
    let (status, head, body) = config_get(&h, Some(&admin));
    assert_eq!(status, 200, "{body}");
    assert!(head.contains("etag: \"1\"\r\n"), "{head}");
    let v = json(&body);
    assert_eq!(
        v["sinks"][0]["export"],
        serde_json::json!({
            "exported_batches": "12",
            "failed_batches": "1",
            "last_success": "2025-11-06T03:33:20.123Z",
            "state": "ok",
            "backlog_bytes": "0",
            "dropped": {"metrics": "0"},
            "next_retry": null
        })
    );
    assert!(v["sinks"][1].get("export").is_none(), "{body}");
    no_sink_echo(&body);

    // PRESERVE: the replay answers the first answer's bytes, whatever the report says now
    let (status, head, replay) = config_put(&h, Some(&admin), None, key, &doc);
    assert_eq!((status, &replay), (200, &put));
    assert!(head.contains("idempotent-replayed: true"), "{head}");

    // DENY: a report of another generation is not shown, and GET still answers
    report.set(super::super::observability_store::ExportReport {
        generation: 7,
        sinks: vec![status_of("otel", 1, 0, 1)],
    });
    let (status, head, body) = config_get(&h, Some(&admin));
    assert_eq!(status, 200, "{body}");
    assert!(head.contains("etag: \"1\"\r\n"), "{head}");
    assert!(!body.contains("\"export\""), "{body}");
}

/// S4.22 S3 through `session::respond`, `show` (GET /v1/system/observability/config) and `GET /v1/system/metrics`, with
/// the CP-006 supervisor's report slot wired as the service main wires it:
/// - collector down: the sink's `export` is `backing_off` with its `backlog_bytes`, `dropped.metrics` and an RFC 3339
///   `next_retry`; the metrics carry the four `nvstx_tel_export_*` rows of ruling Q2 for the sink, in the exposition
///   grammar and only as registered system rows.
/// - collector back: `ok`, no backlog, `next_retry` null (a stale next-retry time is never shown outside
///   `backing_off`), and the counters moved on.
/// - DENY: with no report, the metrics have no export row (unknown is never 0) and still serve the agent's own rows.
#[test]
fn system_observability_show_reports_backing_off_then_ok_and_metrics_carry_the_export_rows() {
    use nv_stx_telemetry::export::channel::SinkStatus;
    let d = tmp("obs-cfg-backoff");
    let j = Arc::new(Mutex::new(
        Store::open_settled(&d.0, *node(75).as_bytes()).unwrap(),
    ));
    let dj: Arc<Mutex<dyn Journal>> = j.clone();
    let store = super::super::observability_store::ObservabilityHost::open(
        Arc::clone(&dj),
        1_762_400_000_000,
    )
    .unwrap();
    let report = super::super::observability_store::ExportStatus::default();
    let h = Arc::new(
        ClaimHost::open(dj, node(75), 1_762_400_000_000)
            .unwrap()
            .0
            .with_observability(Some(Arc::new(store)))
            .with_metrics(Some(agent_metrics(SMAPS_BOTH)))
            .with_cp006_export(report.clone()),
    );
    let _restricted = claim(&h, "admin");
    let admin = login(&h, "admin");
    let doc = sinks_doc(&[sink_json("otel", "otlp", SINK_URL, &["metrics"], "none")]);
    let (status, _, put) = config_put(&h, Some(&admin), None, "obs-config-backoff-01", &doc);
    assert_eq!(status, 200, "{put}");
    let export_lines = |h: &Arc<ClaimHost>| {
        let (status, head, body) = metrics_get(h, "", Some(&admin));
        assert_eq!(status, 200, "{body}");
        assert!(head.contains(TEXT_0_0_4), "{head}");
        let lines = system_exposition_lines(&body);
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("nvstx_core_memory_bytes")),
            "the agent's own rows stay: {body}"
        );
        lines
            .into_iter()
            .filter(|l| l.starts_with("nvstx_tel_export_"))
            .collect::<Vec<_>>()
    };

    // DENY: no report yet, no export row
    assert!(export_lines(&h).is_empty());

    // the collector is down: CP-006 reports the sink backing off with a backlog
    report.set(super::super::observability_store::ExportReport {
        generation: 1,
        sinks: vec![SinkStatus {
            name: "otel".to_owned(),
            exported_batches: 5,
            last_success_unix_ms: 1_762_400_000_123,
            failed_batches: 1,
            state: "backing_off".to_owned(),
            backlog_bytes: 4096,
            dropped_batches: 2,
            next_retry_unix_ms: 1_762_400_060_000,
            retried_batches: 3,
            reconnects: 2,
        }],
    });
    let (status, _, body) = config_get(&h, Some(&admin));
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        json(&body)["sinks"][0]["export"],
        serde_json::json!({
            "exported_batches": "5",
            "failed_batches": "1",
            "last_success": "2025-11-06T03:33:20.123Z",
            "state": "backing_off",
            "backlog_bytes": "4096",
            "dropped": {"metrics": "2"},
            "next_retry": "2025-11-06T03:34:20.000Z"
        }),
        "DOWN: {body}"
    );
    no_sink_echo(&body);
    assert_eq!(
        export_lines(&h),
        [
            "nvstx_tel_export_spool_bytes{sink=\"otel\"} 4096",
            "nvstx_tel_export_dropped_total{sink=\"otel\",plane=\"metrics\"} 2",
            "nvstx_tel_export_batches_total{sink=\"otel\",result=\"ok\"} 5",
            "nvstx_tel_export_batches_total{sink=\"otel\",result=\"retried\"} 3",
            "nvstx_tel_export_batches_total{sink=\"otel\",result=\"rejected\"} 1",
            "nvstx_tel_export_batches_total{sink=\"otel\",result=\"dropped\"} 2",
            "nvstx_tel_export_reconnects_total{sink=\"otel\"} 2",
        ]
    );

    // the collector is back: ok, no backlog; a stale next-retry time is not shown
    report.set(super::super::observability_store::ExportReport {
        generation: 1,
        sinks: vec![SinkStatus {
            name: "otel".to_owned(),
            exported_batches: 8,
            last_success_unix_ms: 1_762_400_061_000,
            failed_batches: 1,
            state: "ok".to_owned(),
            backlog_bytes: 0,
            dropped_batches: 2,
            next_retry_unix_ms: 1_762_400_060_000,
            retried_batches: 3,
            reconnects: 3,
        }],
    });
    let (status, _, body) = config_get(&h, Some(&admin));
    assert_eq!(status, 200, "{body}");
    let e = &json(&body)["sinks"][0]["export"];
    assert_eq!(
        (
            &e["state"],
            &e["backlog_bytes"],
            &e["next_retry"],
            &e["exported_batches"]
        ),
        (
            &serde_json::json!("ok"),
            &serde_json::json!("0"),
            &serde_json::Value::Null,
            &serde_json::json!("8")
        ),
        "RECOVERED: {body}"
    );
    let lines = export_lines(&h);
    assert!(lines.contains(&"nvstx_tel_export_spool_bytes{sink=\"otel\"} 0".to_owned()));
    assert!(
        lines.contains(&"nvstx_tel_export_batches_total{sink=\"otel\",result=\"ok\"} 8".to_owned())
    );
    assert!(lines.contains(&"nvstx_tel_export_reconnects_total{sink=\"otel\"} 3".to_owned()));
}

/// `PUT /v1/system/observability/config` as `nv-stxctl system observability apply` sends it
/// (`UploadClient::observability_apply_head`, the CLI's builder): If-Match only when `generation` is given.
fn config_put(
    h: &Arc<ClaimHost>,
    t: Option<&str>,
    generation: Option<u64>,
    key: &str,
    body: &str,
) -> (u16, String, String) {
    config_put_on(h, Authority::Node, t, generation, key, body)
}

fn config_put_on(
    h: &Arc<ClaimHost>,
    authority: Authority,
    t: Option<&str>,
    generation: Option<u64>,
    key: &str,
    body: &str,
) -> (u16, String, String) {
    let client = nv_stx_mgmt_api::package::UploadClient {
        host_header: "node:7443",
        bearer: t,
        user_agent: "nv-stxctl/test",
    };
    let mut rq = client
        .observability_apply_head(generation, key, body.len())
        .unwrap();
    rq.push_str(body);
    ask_on(h, authority, rq.as_bytes())
}

/// `GET /v1/system/observability/config` as `nv-stxctl system observability show` sends it.
fn config_get_on(
    h: &Arc<ClaimHost>,
    authority: Authority,
    t: Option<&str>,
) -> (u16, String, String) {
    let rq = nv_stx_mgmt_api::health::get_request(
        nv_stx_mgmt_api::observability::CONFIG_PATH,
        "node:7443",
        t,
        "nv-stxctl/test",
    )
    .unwrap();
    ask_on(h, authority, rq.as_bytes())
}

fn config_get(h: &Arc<ClaimHost>, t: Option<&str>) -> (u16, String, String) {
    config_get_on(h, Authority::Node, t)
}

/// The journal's committed frames as an independent reader sees them: the `log-*.nvj` segments under `d`, read from
/// disk in name order and walked by `nv_stx_journal::recover::scan` (the NVJ1 walk the helper's read-only reader and the
/// store's own tests use), never through the store that wrote them. The walk must find a writable journal: an unknown
/// critical type (a `0x80B0` missing from `KNOWN_TYPES`) would make it read-only.
fn disk_frames(d: &Path) -> Vec<nv_stx_journal::frame::Frame> {
    let mut names: Vec<PathBuf> = std::fs::read_dir(d)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("log-") && n.ends_with(".nvj"))
        })
        .collect();
    names.sort();
    assert!(!names.is_empty(), "harness: no segment under {d:?}");
    let bytes: Vec<Vec<u8>> = names.iter().map(|p| std::fs::read(p).unwrap()).collect();
    let refs: Vec<&[u8]> = bytes.iter().map(Vec::as_slice).collect();
    let r = nv_stx_journal::recover::scan(&refs);
    assert_eq!(r.state, nv_stx_journal::recover::State::Writable);
    assert_eq!(r.truncate, None, "no torn tail");
    r.frames
}

/// The `0x80B0` frames among `frames`.
fn config_records(frames: &[nv_stx_journal::frame::Frame]) -> Vec<&nv_stx_journal::frame::Frame> {
    frames
        .iter()
        .filter(|f| f.record_type == nv_stx_config::observability_record::RECORD_TYPE)
        .collect()
}

/// S4.22 S1 authz, through `session::respond`, for both routes.
/// - DENY: no session is 401 `AUZ_TOKEN_INVALID`; the claim's restricted session and an authenticated node principal
///   without node.admin are 403 `AUZ_DENIED`; the node.admin token on the `Cluster` listener is 503
///   `AUZ_DEPENDENCY_UNAVAILABLE`. After every DENY the disk journal holds no `0x80B0` record and no body names a sink.
/// - ALLOW: node.admin's PUT is 200 with ETag "1", and node.admin's GET then shows the configuration under the same
///   tag. A fresh host's GET is generation "0" with no sinks.
#[test]
fn system_observability_config_needs_node_admin() {
    let d = tmp("obs-cfg-auz");
    let (h, admin, restricted, j) = obs_host(&d.0, 72);
    let doc = sinks_doc(&[
        sink_json("worm-a", "worm_s3", SINK_URL, &["audit"], "durable"),
        sink_json("otel", "otlp", SINK_URL, &["traces", "metrics"], "none"),
    ]);
    let key = "obs-config-auz-000001";
    let none_stored = |what: &str| {
        assert!(config_records(&disk_frames(&d.0)).is_empty(), "{what}");
    };
    // ALLOW: no configuration yet is generation "0" and no sinks, never a 404 or a 503; CP-006 is not hosted here
    let (status, head, body) = config_get(&h, Some(&admin));
    assert_eq!(
        (status, body.as_str()),
        (
            200,
            r#"{"generation":"0","sinks":[],"provider":{"instance":"cp-006","state":"not_installed"}}"#
        )
    );
    assert!(head.contains("etag: \"0\"\r\n"), "{head}");

    // DENY: no session
    for (status, head, body) in [config_put(&h, None, None, key, &doc), config_get(&h, None)] {
        assert_eq!(
            (status, detail(&body)),
            (401, "AUZ_TOKEN_INVALID".to_owned())
        );
        assert!(head.contains("www-authenticate: Bearer"), "{head}");
        no_sink_echo(&body);
    }
    none_stored("no session");
    // DENY: the claim's restricted session
    for (status, _, body) in [
        config_put(&h, Some(&restricted), None, key, &doc),
        config_get(&h, Some(&restricted)),
    ] {
        assert_eq!(
            (status, detail(&body)),
            (403, "AUZ_DENIED".to_owned()),
            "{body}"
        );
        no_sink_echo(&body);
    }
    none_stored("restricted");
    // DENY: an authenticated node account with no role
    let dj: Arc<Mutex<dyn Journal>> = j.clone();
    seed_account(&dj, "viewer", &[], 0x73);
    drop(h);
    let h = obs_host_on(&j, 72);
    let viewer = login(&h, "viewer");
    let (status, _, body) = ask(
        &h,
        &with_auth("GET", ME_PATH, Some(&format!("Bearer {viewer}"))),
    );
    assert_eq!(status, 200, "harness: the viewer is authenticated: {body}");
    for (status, _, body) in [
        config_put(&h, Some(&viewer), None, key, &doc),
        config_get(&h, Some(&viewer)),
    ] {
        assert_eq!(
            (status, detail(&body)),
            (403, "AUZ_DENIED".to_owned()),
            "{body}"
        );
        no_sink_echo(&body);
    }
    none_stored("viewer");
    // DENY: the Cluster listener; the node.admin token is no cluster credential
    let admin = login(&h, "admin");
    for (status, _, body) in [
        config_put_on(&h, Authority::Cluster, Some(&admin), None, key, &doc),
        config_get_on(&h, Authority::Cluster, Some(&admin)),
    ] {
        assert_eq!(
            (status, detail(&body)),
            (503, "AUZ_DEPENDENCY_UNAVAILABLE".to_owned())
        );
        no_sink_echo(&body);
    }
    none_stored("cluster listener");

    // ALLOW: node.admin applies, then reads it back
    let want = r#"{"generation":"1","sinks":[{"name":"worm-a","kind":"worm_s3","planes":["audit"],"audit_ack":"durable","audit_copy":"unavailable"},{"name":"otel","kind":"otlp","planes":["metrics","traces"],"audit_ack":"none","audit_copy":null}],"provider":{"instance":"cp-006","state":"not_installed"}}"#;
    let (status, head, body) = config_put(&h, Some(&admin), None, key, &doc);
    assert_eq!((status, body.as_str()), (200, want));
    assert!(head.contains("etag: \"1\"\r\n"), "{head}");
    assert!(!body.contains("secret-sink"), "no endpoint: {body}");
    let (status, head, body) = config_get(&h, Some(&admin));
    assert_eq!((status, body.as_str()), (200, want));
    assert!(head.contains("etag: \"1\"\r\n"), "{head}");
    assert_eq!(config_records(&disk_frames(&d.0)).len(), 1);
}

/// `GET /v1/system/observability/alerts` as `nv-stxctl system observability alerts` sends it, on `authority`.
fn alerts_get_on(
    h: &Arc<ClaimHost>,
    authority: Authority,
    t: Option<&str>,
) -> (u16, String, String) {
    let rq = nv_stx_mgmt_api::health::get_request(
        nv_stx_mgmt_api::observability::ALERTS_PATH,
        "node:7443",
        t,
        "nv-stxctl/test",
    )
    .unwrap();
    ask_on(h, authority, rq.as_bytes())
}

/// S4.22 S6, `GET /v1/system/observability/alerts` (security-relevant: node authority, node.admin only):
/// - DENY: no session is 401 `AUZ_TOKEN_INVALID` with `www-authenticate: Bearer`; the claim's restricted session and an
///   authenticated node account without node.admin are 403 `AUZ_DENIED`; the node.admin token on the `Cluster` listener
///   is 503 `AUZ_DEPENDENCY_UNAVAILABLE`. No denied body names an alert. A query is 422 `MGT_FIELD_INVALID`.
/// - ALLOW: node.admin gets 200 with exactly the three built-in alerts in order: `AuditReserveLow` `ok` over a fresh
///   journal (tier normal) with a `since`, and `AuditExportLag` and `TelemetryCoverageIncomplete` `not_evaluated` with a
///   null `since`, never `ok`. A second read keeps the same `since`.
#[test]
fn system_observability_alerts_needs_node_admin_and_lists_the_three_builtins() {
    let d = tmp("obs-alerts-auz");
    let (h, _, restricted, j) = obs_host(&d.0, 74);
    let no_alert_echo = |body: &str| {
        assert!(
            !body.contains("AuditReserveLow") && !body.contains("not_evaluated"),
            "no alert in a refusal: {body}"
        );
    };
    // DENY: no session
    let (status, head, body) = alerts_get_on(&h, Authority::Node, None);
    assert_eq!(
        (status, detail(&body)),
        (401, "AUZ_TOKEN_INVALID".to_owned())
    );
    assert!(head.contains("www-authenticate: Bearer"), "{head}");
    no_alert_echo(&body);
    // DENY: the claim's restricted session
    let (status, _, body) = alerts_get_on(&h, Authority::Node, Some(&restricted));
    assert_eq!(
        (status, detail(&body)),
        (403, "AUZ_DENIED".to_owned()),
        "{body}"
    );
    no_alert_echo(&body);
    // DENY: an authenticated node account with no role
    let dj: Arc<Mutex<dyn Journal>> = j.clone();
    seed_account(&dj, "viewer", &[], 0x75);
    drop(h);
    let h = obs_host_on(&j, 74);
    let viewer = login(&h, "viewer");
    let (status, _, body) = ask(
        &h,
        &with_auth("GET", ME_PATH, Some(&format!("Bearer {viewer}"))),
    );
    assert_eq!(status, 200, "harness: the viewer is authenticated: {body}");
    let (status, _, body) = alerts_get_on(&h, Authority::Node, Some(&viewer));
    assert_eq!(
        (status, detail(&body)),
        (403, "AUZ_DENIED".to_owned()),
        "{body}"
    );
    no_alert_echo(&body);
    // DENY: the Cluster listener; the node.admin token is no cluster credential
    let admin2 = login(&h, "admin");
    let (status, _, body) = alerts_get_on(&h, Authority::Cluster, Some(&admin2));
    assert_eq!(
        (status, detail(&body)),
        (503, "AUZ_DEPENDENCY_UNAVAILABLE".to_owned())
    );
    no_alert_echo(&body);
    // DENY: a query
    let rq = nv_stx_mgmt_api::health::get_request(
        &format!(
            "{}?state=firing",
            nv_stx_mgmt_api::observability::ALERTS_PATH
        ),
        "node:7443",
        Some(&admin2),
        "nv-stxctl/test",
    )
    .unwrap();
    let (status, _, body) = ask_on(&h, Authority::Node, rq.as_bytes());
    assert_eq!(
        (status, detail(&body)),
        (422, "MGT_FIELD_INVALID".to_owned()),
        "{body}"
    );
    no_alert_echo(&body);

    // ALLOW: node.admin reads the three built-ins
    let (status, _, body) = alerts_get_on(&h, Authority::Node, Some(&admin2));
    assert_eq!(status, 200, "{body}");
    let v: nv_stx_mgmt_api::observability::AlertsView = serde_json::from_str(&body).unwrap();
    let got: Vec<(&str, &str)> = v
        .alerts
        .iter()
        .map(|a| {
            (
                a.name.as_str(),
                match a.state {
                    nv_stx_mgmt_api::observability::AlertState::Firing => "firing",
                    nv_stx_mgmt_api::observability::AlertState::Ok => "ok",
                    nv_stx_mgmt_api::observability::AlertState::NotEvaluated => "not_evaluated",
                },
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            ("AuditReserveLow", "ok"),
            ("AuditExportLag", "not_evaluated"),
            ("TelemetryCoverageIncomplete", "not_evaluated"),
        ]
    );
    assert!(v.alerts[0].since.is_some(), "{body}");
    assert!(v.alerts[0].detail.contains("tier normal"), "{body}");
    assert!(v.alerts[1..].iter().all(|a| a.since.is_none()), "{body}");
    // the wire words, as a client reads them
    assert!(
        body.contains(r#""state":"not_evaluated","since":null"#),
        "{body}"
    );
    let (status, _, again) = alerts_get_on(&h, Authority::Node, Some(&admin2));
    assert_eq!(status, 200);
    let again: nv_stx_mgmt_api::observability::AlertsView = serde_json::from_str(&again).unwrap();
    assert_eq!(again.alerts[0].since, v.alerts[0].since);
}

/// S4.22 S1 ALLOW, read back by the independent reader: node.admin's first apply (no If-Match) is 200 ETag "1", and the
/// disk journal gained exactly one batch: the `0x80B0` record holding the exact bytes sent at generation 1, then its
/// `tel.observability.config_changed` audit record (from 0 to 1, the document's SHA-256, 2 sinks, 1 audit sink). The
/// same key and body replay with `Idempotent-Replayed` and journal nothing; the same key with another body is 409
/// `ERR_IDEMPOTENCY_KEY_REUSED`. Once a configuration exists, no If-Match is 428, a stale one 412, two 412, each
/// journalling nothing. A replace under `If-Match: "1"` is generation 2, and a restart over the same journal folds it.
#[test]
fn system_observability_config_journals_one_batch_and_survives_a_restart() {
    use nv_stx_journal::frame::{FLAG_BATCH_END, FLAG_BATCH_START};
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    let d = tmp("obs-cfg-allow");
    let (h, admin, _, j) = obs_host(&d.0, 73);
    let doc1 = sinks_doc(&[
        sink_json("worm-a", "worm_s3", SINK_URL, &["audit"], "durable"),
        sink_json("otel", "otlp", SINK_URL, &["metrics"], "none"),
    ]);
    let doc2 = sinks_doc(&[sink_json("otel", "otlp", SINK_URL, &["logs"], "none")]);
    let key1 = "obs-config-key-000001";
    let before = disk_frames(&d.0).len();
    let (status, head, body1) = config_put(&h, Some(&admin), None, key1, &doc1);
    assert_eq!(status, 200, "{body1}");
    assert!(head.contains("etag: \"1\"\r\n"), "{head}");
    assert!(!head.contains("idempotent-replayed"), "{head}");
    assert_eq!(json(&body1)["generation"], "1");

    // the independent reader: one batch, the record then its audit record
    let frames = disk_frames(&d.0);
    let new = &frames[before..];
    assert_eq!(new.len(), 2, "one batch of two frames");
    assert_eq!(
        (new[0].record_type, new[1].record_type),
        (
            nv_stx_config::observability_record::RECORD_TYPE,
            crate::journal::store::AUDIT_RECORD
        )
    );
    assert!(new[0].flags & FLAG_BATCH_START != 0 && new[0].flags & FLAG_BATCH_END == 0);
    assert!(new[1].flags & FLAG_BATCH_START == 0 && new[1].flags & FLAG_BATCH_END != 0);
    let rec = nv_stx_config::observability_record::decode(&new[0].payload, new[0].payload_version)
        .unwrap();
    assert_eq!(
        (rec.document.as_slice(), rec.generation),
        (doc1.as_bytes(), 1),
        "the exact bytes the PUT sent"
    );
    let ev = nv_stx_telemetry::audit::decode(&new[1].payload).unwrap();
    let ev = ev.event();
    assert_eq!(
        ev.kind_code,
        nv_stx_telemetry::audit::kinds::TEL_OBSERVABILITY_CONFIG_CHANGED
    );
    match ev.details.as_ref().and_then(|d| d.details.as_ref()) {
        Some(Details::TelObservabilityConfigChanged(m)) => {
            assert_eq!((m.from_generation, m.to_generation), (0, 1));
            assert_eq!(
                m.document_sha256,
                nv_stx_package::digest::hex(&nv_stx_package::sha256(doc1.as_bytes()))
            );
            assert_eq!((m.sink_count, m.audit_sink_count), (2, 1));
        }
        other => panic!("details {other:?}"),
    }
    assert!(
        !String::from_utf8_lossy(&new[1].payload).contains("secret-sink"),
        "no endpoint in the audit record"
    );

    // the same key and body replay the first answer, journalling nothing
    let (status, head, body) = config_put(&h, Some(&admin), None, key1, &doc1);
    assert_eq!((status, &body), (200, &body1));
    assert!(
        head.contains("idempotent-replayed: true\r\n") && head.contains("etag: \"1\"\r\n"),
        "{head}"
    );
    let unchanged = |what: &str| assert_eq!(disk_frames(&d.0).len(), frames.len(), "{what}");
    unchanged("replay");
    // DENY: the same key with another body
    let (status, _, body) = config_put(&h, Some(&admin), Some(1), key1, &doc2);
    assert_eq!(
        (status, detail(&body)),
        (409, "ERR_IDEMPOTENCY_KEY_REUSED".to_owned())
    );
    unchanged("key reused");
    // DENY: no If-Match once a configuration exists
    let (status, _, body) = config_put(&h, Some(&admin), None, "obs-config-key-000002", &doc2);
    assert_eq!(
        (status, detail(&body)),
        (428, "ERR_PRECONDITION_REQUIRED".to_owned())
    );
    unchanged("no If-Match");
    // DENY: a stale If-Match
    for stale in [0, 2] {
        let (status, _, body) = config_put(
            &h,
            Some(&admin),
            Some(stale),
            "obs-config-key-000003",
            &doc2,
        );
        assert_eq!(
            (status, detail(&body)),
            (412, "ERR_REVISION_CONFLICT".to_owned()),
            "{stale}"
        );
    }
    unchanged("stale If-Match");
    // DENY: two If-Match headers
    let rq = format!(
        "PUT {} HTTP/1.1\r\nhost: node\r\nauthorization: Bearer {admin}\r\nif-match: \"1\"\r\nif-match: \"1\"\r\n\
         idempotency-key: obs-config-key-000004\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{doc2}",
        nv_stx_mgmt_api::observability::CONFIG_PATH,
        doc2.len()
    );
    let (status, _, body) = ask(&h, rq.as_bytes());
    assert_eq!(
        (status, detail(&body)),
        (412, "ERR_REVISION_CONFLICT".to_owned())
    );
    unchanged("two If-Match");
    let (_, _, body) = config_get(&h, Some(&admin));
    assert_eq!(body, body1, "generation 1 is still in force");

    // ALLOW: a replace under the current tag
    let (status, head, body2) =
        config_put(&h, Some(&admin), Some(1), "obs-config-key-000005", &doc2);
    assert_eq!(status, 200, "{body2}");
    assert!(head.contains("etag: \"2\"\r\n"), "{head}");
    let records = config_records(&disk_frames(&d.0))
        .into_iter()
        .map(|f| {
            nv_stx_config::observability_record::decode(&f.payload, f.payload_version)
                .unwrap()
                .generation
        })
        .collect::<Vec<_>>();
    assert_eq!(records, [1, 2]);

    // a restart over the same journal: generation 2 from the journal
    drop(h);
    let h = obs_host_on(&j, 73);
    let admin = login(&h, "admin");
    let (status, head, body) = config_get(&h, Some(&admin));
    assert_eq!((status, &body), (200, &body2));
    assert!(head.contains("etag: \"2\"\r\n"), "{head}");
    // the replay table is in memory: after a restart the old revision is stale, never applied
    let (status, _, body) = config_put(&h, Some(&admin), Some(1), "obs-config-key-000005", &doc2);
    assert_eq!(
        (status, detail(&body)),
        (412, "ERR_REVISION_CONFLICT".to_owned())
    );
}

/// S4.22 S1 refusals: each stores nothing (the disk journal's frames are unchanged) and generation 1 stays in force.
/// - DENY `TEL_AUDIT_SINK_UNQUALIFIED` (422) naming the sink, for an OTLP audit sink; the endpoint is never echoed.
/// - DENY `ERR_FEATURE_PLANNED` (501) naming the first sink with `credential_ref` (S4.22 ruling Q5), on the PUT and on
///   validate; ALLOW: the same document without the member is accepted by validate.
/// - DENY `MGT_FIELD_INVALID` (422) for an ill-formed document; `ERR_IDEMPOTENCY_KEY_REQUIRED` with no key; 422 `query`
///   for a target with a query; 413 above 61440 bytes.
#[test]
fn system_observability_config_refusals_store_nothing() {
    let d = tmp("obs-cfg-deny");
    let (h, admin, _, _) = obs_host(&d.0, 74);
    let ok = sinks_doc(&[sink_json("otel", "otlp", SINK_URL, &["metrics"], "none")]);
    let (status, _, body1) = config_put(&h, Some(&admin), None, "obs-config-deny-00001", &ok);
    assert_eq!(status, 200, "{body1}");
    let before = disk_frames(&d.0);
    let unchanged = |what: &str| {
        assert_eq!(disk_frames(&d.0), before, "{what}: journalled");
        let (_, head, body) = config_get(&h, Some(&admin));
        assert_eq!(body, body1, "{what}");
        assert!(head.contains("etag: \"1\"\r\n"), "{what}: {head}");
    };
    // DENY: an unqualified audit sink
    let doc = sinks_doc(&[
        sink_json("otel", "otlp", SINK_URL, &["metrics"], "none"),
        sink_json("otel-b", "otlp", SINK_URL, &["audit"], "none"),
    ]);
    let (status, _, body) = config_put(&h, Some(&admin), Some(1), "obs-config-deny-00002", &doc);
    assert_eq!(status, 422, "{body}");
    let (code, id, _, _) = field_error(&body);
    assert_eq!(
        (code.as_str(), id.as_str()),
        ("TEL_AUDIT_SINK_UNQUALIFIED", "sinks[1]")
    );
    no_sink_echo(&body);
    unchanged("unqualified");
    // DENY: credential_ref is planned; the first such sink is named, on the PUT and on validate
    let with_ref = |s: String| {
        s.replacen(
            r#""name""#,
            r#""credential_ref":"ssm:/nottracked/sink","name""#,
            1,
        )
    };
    let doc = sinks_doc(&[
        sink_json("otel", "otlp", SINK_URL, &["metrics"], "none"),
        with_ref(sink_json(
            "worm-a",
            "worm_s3",
            SINK_URL,
            &["audit"],
            "durable",
        )),
        with_ref(sink_json(
            "worm-b",
            "worm_s3",
            SINK_URL,
            &["audit"],
            "durable",
        )),
    ]);
    let (status, _, put) = config_put(&h, Some(&admin), Some(1), "obs-config-deny-00003", &doc);
    let (vstatus, _, validated) = validate_rq(&h, "", &doc, Some(&admin));
    for (status, body) in [(status, &put), (vstatus, &validated)] {
        assert_eq!(
            (status, detail(body)),
            (501, "ERR_FEATURE_PLANNED".to_owned()),
            "{body}"
        );
        let (code, id, pointer, _) = field_error(body);
        assert_eq!(
            (code.as_str(), id.as_str(), pointer.as_str()),
            ("ERR_FEATURE_PLANNED", "sinks[1]", "/sinks/1")
        );
        no_sink_echo(body);
        assert!(!body.contains("nottracked"), "no credential echo: {body}");
    }
    unchanged("credential_ref");
    // ALLOW: the same sinks without the member
    let plain = sinks_doc(&[
        sink_json("otel", "otlp", SINK_URL, &["metrics"], "none"),
        sink_json("worm-a", "worm_s3", SINK_URL, &["audit"], "durable"),
    ]);
    let (status, _, body) = validate_rq(&h, "", &plain, Some(&admin));
    assert_eq!(status, 200, "{body}");
    // DENY: an ill-formed document
    let (status, _, body) = config_put(
        &h,
        Some(&admin),
        Some(1),
        "obs-config-deny-00004",
        "{not json",
    );
    assert_eq!(
        (status, detail(&body)),
        (422, "MGT_FIELD_INVALID".to_owned())
    );
    unchanged("ill-formed");
    // DENY: no Idempotency-Key
    let rq = format!(
        "PUT {} HTTP/1.1\r\nhost: node\r\nauthorization: Bearer {admin}\r\nif-match: \"1\"\r\n\
         content-type: application/json\r\ncontent-length: {}\r\n\r\n{ok}",
        nv_stx_mgmt_api::observability::CONFIG_PATH,
        ok.len()
    );
    let (status, _, body) = ask(&h, rq.as_bytes());
    assert_eq!(
        (status, detail(&body)),
        (400, "ERR_IDEMPOTENCY_KEY_REQUIRED".to_owned())
    );
    unchanged("no key");
    // DENY: a query on either route
    let rq = format!(
        "PUT {}?x=1 HTTP/1.1\r\nhost: node\r\nauthorization: Bearer {admin}\r\nif-match: \"1\"\r\n\
         idempotency-key: obs-config-deny-00005\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{ok}",
        nv_stx_mgmt_api::observability::CONFIG_PATH,
        ok.len()
    );
    let (status, _, body) = ask(&h, rq.as_bytes());
    assert_eq!((status, field_error(&body).1.as_str()), (422, "query"));
    let (status, _, body) = ask(
        &h,
        &with_auth(
            "GET",
            &format!("{}?x=1", nv_stx_mgmt_api::observability::CONFIG_PATH),
            Some(&format!("Bearer {admin}")),
        ),
    );
    assert_eq!((status, field_error(&body).1.as_str()), (422, "query"));
    unchanged("query");
    // DENY: above the bound, before the body is read; PRESERVE: at the bound the document's own rules answer
    let bound = nv_stx_mgmt_api::observability::MAX_CONFIG_BYTES;
    let big = format!("{ok}{}", " ".repeat(bound + 1 - ok.len()));
    let (status, _, body) = config_put(&h, Some(&admin), Some(1), "obs-config-deny-00006", &big);
    assert_eq!(status, 413, "{body}");
    unchanged("too large");
    let (status, _, body) = config_put(
        &h,
        Some(&admin),
        Some(1),
        "obs-config-deny-00007",
        &big[..bound],
    );
    assert_eq!(status, 200, "at the bound: {body}");
}

/// S4.22 S1 at the audit share's mutation-floor (SEAM-18 INV-TEL-02): with the share at 90 % the PUT is 503
/// `TEL_AUDIT_RESERVE_FULL` and the disk journal is unchanged (neither the record nor its audit record), while the
/// read-only GET still answers the configuration in force. PRESERVE: the same PUT was accepted below the floor.
#[test]
fn system_observability_config_is_refused_at_the_mutation_floor() {
    use crate::journal::store::{AUDIT_RECORD, Budgets, JOURNAL_BUDGET, PersistError};
    let d = tmp("obs-cfg-floor");
    let budgets = Budgets {
        journal: JOURNAL_BUDGET,
        audit: 100_000,
        reserve: 10_000,
    };
    let j = Arc::new(Mutex::new(
        Store::open_settled_with(&d.0, *node(75).as_bytes(), budgets).unwrap(),
    ));
    let h = obs_host_on(&j, 75);
    claim(&h, "admin");
    let admin = login(&h, "admin");
    let doc = |planes: &[&str]| sinks_doc(&[sink_json("otel", "otlp", SINK_URL, planes, "none")]);
    // ALLOW below the floor
    let (status, _, body1) = config_put(
        &h,
        Some(&admin),
        None,
        "obs-config-floor-0001",
        &doc(&["metrics"]),
    );
    assert_eq!(status, 200, "{body1}");
    {
        // harness: audit frames take the share to mutation-floor (90 % used)
        let mut s = j.lock().unwrap();
        let mut left = 90_000 - s.usage().audit_used;
        while left > 0 {
            let n = left.min(60_000);
            s.append_batch(&[(AUDIT_RECORD, 1, vec![0; usize::try_from(n).unwrap() - 32])])
                .unwrap();
            left -= n;
        }
        assert_eq!(s.usage().audit_used, 90_000, "harness: fixture usage");
        assert!(matches!(
            s.append_batch(&[(AUDIT_RECORD, 1, vec![0; 10])]),
            Err(PersistError::AuditReserveFull)
        ));
    }
    let before = disk_frames(&d.0);
    // DENY at the floor
    let (status, _, body) = config_put(
        &h,
        Some(&admin),
        Some(1),
        "obs-config-floor-0002",
        &doc(&["logs"]),
    );
    assert_eq!(
        (status, detail(&body)),
        (503, "TEL_AUDIT_RESERVE_FULL".to_owned())
    );
    assert_eq!(disk_frames(&d.0), before, "nothing written");
    // read-only diagnosis keeps working
    let (status, head, body) = config_get(&h, Some(&admin));
    assert_eq!((status, &body), (200, &body1));
    assert!(head.contains("etag: \"1\"\r\n"), "{head}");
}

/// S4.22 S1: with no observability store (it did not open) both routes answer 503 `ERR_DEPENDENCY_UNAVAILABLE`, never
/// an empty configuration or an applied one; node.admin is still checked first.
#[test]
fn system_observability_config_without_a_store_is_dependency_unavailable() {
    let d = tmp("obs-cfg-nostore");
    let (h, admin, restricted, _) = validate_host(&d.0, 76);
    let doc = sinks_doc(&[]);
    for (status, _, body) in [
        config_put(&h, Some(&admin), None, "obs-config-nostore-01", &doc),
        config_get(&h, Some(&admin)),
    ] {
        assert_eq!(
            (status, detail(&body)),
            (503, "ERR_DEPENDENCY_UNAVAILABLE".to_owned()),
            "{body}"
        );
    }
    let (status, _, body) = config_get(&h, Some(&restricted));
    assert_eq!((status, detail(&body)), (403, "AUZ_DENIED".to_owned()));
}
