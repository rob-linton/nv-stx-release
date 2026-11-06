//! `agent.mgmt.local` and the local claim (SEAM-17 §3.10.4, §3.10.5; SEAM-14 §3.19 S4-1): the peer uid decides,
//! the refusals come in the contract's order and never burn the claim, and the claim is single use across a restart.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test module; SEAM-01 §3.11

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use nv_stx_auth::node::bootstrap::ClaimState;

use super::*;
use crate::bootstrap_store::Journal;
use crate::journal::store::Store;

const NODE_BYTES: [u8; 16] = [7; 16];
const PW: &str = "correct horse battery staple";
const KEY: &str = "ik_0123456789ABCDEFGHJKMNPQRS";

struct TmpDir(PathBuf);
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn tmp(tag: &str) -> TmpDir {
    static N: AtomicU32 = AtomicU32::new(0);
    let p = std::env::temp_dir().join(format!(
        "nvstx-local-claim-{}-{}-{tag}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&p);
    TmpDir(p)
}

fn node() -> NodeId {
    let mut b = [0u8; 16];
    b[0] = 0x40;
    b[15] = 9;
    NodeId::from_bytes(b).unwrap()
}

/// A claim host over a fresh (or reopened) journal under `d`.
fn host(d: &std::path::Path) -> (Arc<ClaimHost>, bool) {
    let j: Arc<Mutex<dyn Journal>> =
        Arc::new(Mutex::new(Store::open_settled(d, NODE_BYTES).unwrap()));
    let (h, created) = ClaimHost::open(j, node(), 1_762_400_000_000).unwrap();
    (Arc::new(h), created)
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// One request from a peer of `uid`: the status and the body.
fn ask(h: &Arc<ClaimHost>, uid: u32, request: &[u8]) -> (u16, String) {
    rt().block_on(async {
        let (mut client, mut server) = tokio::io::duplex(256 * 1024);
        let h2 = Arc::clone(h);
        let server = tokio::spawn(async move { respond(&mut server, uid, &h2).await });
        client.write_all(request).await.unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        server.await.unwrap();
        let text = String::from_utf8(out).unwrap();
        if text.is_empty() {
            return (0, String::new());
        }
        let status: u16 = text[9..12].parse().unwrap();
        let body = text.split_once("\r\n\r\n").unwrap().1.to_owned();
        (status, body)
    })
}

fn claim_request(body: &str, extra: &str) -> Vec<u8> {
    format!(
        "POST /local/v1/node/claim HTTP/1.1\r\nhost: localhost\r\n{extra}content-length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn good(admin: &str) -> Vec<u8> {
    claim_request(
        &format!(r#"{{"admin":"{admin}","password":"{PW}"}}"#),
        &format!("idempotency-key: {KEY}\r\n"),
    )
}

/// The problem's `detail_code`, or its `code` (kind) for a concealed refusal, which names no code (SEAM-20 INV-ERR-06).
fn detail(body: &str) -> String {
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    v["detail_code"]
        .as_str()
        .or_else(|| v["code"].as_str())
        .unwrap()
        .to_owned()
}

fn open_claim(h: &ClaimHost) -> bool {
    matches!(h.store.claim(), Ok(Some(c)) if c.state == ClaimState::Open)
        && !h.store.has_node_admin().unwrap()
}

/// DENY then ALLOW on one fixture (SEAM-14 §3.19 S4-1; SEAM-17 OD-MGT-13): a non-root peer gets 403
/// MGT_LOCAL_ONLY_OPERATION and the claim stays open; uid 0 consumes it, gets 201 and a restricted host-maintenance
/// session whose access token verifies; a second consume is AUZ_BOOTSTRAP_CLOSED; a restart neither recreates nor reopens
/// the claim.
#[test]
fn ct_mgt_77_a_non_root_peer_is_refused_and_uid_0_claims_once() {
    let d = tmp("deny-allow");
    let (h, created) = host(&d.0);
    assert!(created, "a fresh node gets its activation claim at start");
    assert!(open_claim(&h));

    // DENY: uid 1000 with a request that would succeed for root
    let (status, body) = ask(&h, 1000, &good("admin"));
    assert_eq!(status, 403, "{body}");
    assert_eq!(detail(&body), "MGT_LOCAL_ONLY_OPERATION");
    assert!(open_claim(&h), "a refused peer never burns the claim");

    // ALLOW: uid 0
    let (status, body) = ask(&h, 0, &good("admin"));
    assert_eq!(status, 201, "{body}");
    let r: ClaimResponse = serde_json::from_str(&body).unwrap();
    assert!(r.account_id.starts_with("pr_"), "{}", r.account_id);
    assert!(r.warnings.is_empty());
    let s = r.session.expect("the session is issued");
    assert!(s.session.restricted_host_maintenance);
    assert_eq!(s.session.principal.principal_id, r.account_id);
    assert_eq!(s.session.principal.login, "admin");
    assert_eq!(s.session.audience, Audience::NodeMgmt(node()).text());
    assert!(s.access_token.expose().starts_with("nvx1a_"));
    assert!(s.refresh_token.expose().starts_with("nvx1r_"));
    assert!(!body.contains(PW), "the password is never echoed");
    assert!(
        h.store.has_node_admin().unwrap(),
        "the administrator exists"
    );
    let v = h
        .sessions
        .verify_access(
            s.access_token.expose(),
            &Audience::NodeMgmt(node()),
            &|_: PrincipalId| {
                Ok(Some(PrincipalStanding {
                    credential_generation: CredentialGeneration::FIRST,
                    policy_generation: 0,
                }))
            },
            h.now_ms(),
        )
        .unwrap();
    assert_eq!(v.restriction, Restriction::HostMaintenance);

    // single use: another key, another admin
    let again = claim_request(
        &format!(r#"{{"admin":"second","password":"{PW}"}}"#),
        "idempotency-key: ik_ZZZZZZZZZZZZZZZZZZZZZZZZZZ\r\n",
    );
    let (status, body) = ask(&h, 0, &again);
    assert_eq!(status, 404, "{body}");
    assert_eq!(detail(&body), "AUZ_BOOTSTRAP_CLOSED");

    // a restart refolds the consumed claim: no new claim, still closed
    drop(h);
    let (h, created) = host(&d.0);
    assert!(!created, "a consumed claim is never recreated");
    assert!(!open_claim(&h));
    let (status, body) = ask(&h, 0, &again);
    assert_eq!(
        (status, detail(&body).as_str()),
        (404, "AUZ_BOOTSTRAP_CLOSED")
    );
}

/// The refusals of SEAM-17 §3.10.5, each on uid 0, none burning the claim; then the same claim succeeds (PRESERVE).
#[test]
fn ct_mgt_77_the_refusals_answer_before_the_handler_and_never_burn_the_claim() {
    let d = tmp("refusals");
    let (h, _) = host(&d.0);
    let key = format!("idempotency-key: {KEY}\r\n");
    let ok_body = format!(r#"{{"admin":"admin","password":"{PW}"}}"#);
    let cases: Vec<(&str, Vec<u8>, u16, &str)> = vec![
        (
            "no key",
            claim_request(&ok_body, ""),
            400,
            "ERR_IDEMPOTENCY_KEY_REQUIRED",
        ),
        (
            "short key",
            claim_request(&ok_body, "idempotency-key: short\r\n"),
            400,
            "ERR_IDEMPOTENCY_KEY_INVALID",
        ),
        (
            "two keys",
            claim_request(&ok_body, &format!("{key}{key}")),
            400,
            "ERR_IDEMPOTENCY_KEY_INVALID",
        ),
        (
            "transfer-encoding",
            claim_request(&ok_body, &format!("{key}transfer-encoding: chunked\r\n")),
            400,
            "ERR_MALFORMED_MESSAGE",
        ),
        (
            "expect",
            claim_request(&ok_body, &format!("{key}expect: 100-continue\r\n")),
            400,
            "ERR_MALFORMED_MESSAGE",
        ),
        (
            "no content-length",
            format!("POST /local/v1/node/claim HTTP/1.1\r\n{key}\r\n").into_bytes(),
            400,
            "ERR_MALFORMED_MESSAGE",
        ),
        (
            "body over 16 KiB",
            format!(
                "POST /local/v1/node/claim HTTP/1.1\r\n{key}content-length: {}\r\n\r\n",
                MAX_BODY_BYTES + 1
            )
            .into_bytes(),
            413,
            "ERR_LIMIT_EXCEEDED",
        ),
        (
            "an extra member",
            claim_request(
                &format!(r#"{{"admin":"admin","password":"{PW}","role":"x"}}"#),
                &key,
            ),
            400,
            "ERR_MALFORMED_MESSAGE",
        ),
        (
            "an array body",
            claim_request(&format!(r#"["admin","{PW}"]"#), &key),
            400,
            "ERR_MALFORMED_MESSAGE",
        ),
        (
            "a pipelined byte",
            [claim_request(&ok_body, &key), b"G".to_vec()].concat(),
            400,
            "ERR_MALFORMED_MESSAGE",
        ),
        (
            "bad login name",
            claim_request(&format!(r#"{{"admin":"Admin!","password":"{PW}"}}"#), &key),
            422,
            "MGT_FIELD_INVALID",
        ),
        (
            "short password",
            claim_request(r#"{"admin":"admin","password":"hunter2-short"}"#, &key),
            422,
            "MGT_FIELD_INVALID",
        ),
        (
            "malformed header",
            format!("POST /local/v1/node/claim HTTP/1.1\r\n{key}bad header\r\n\r\n").into_bytes(),
            400,
            "ERR_MALFORMED_MESSAGE",
        ),
        (
            "unknown route",
            b"GET /v1/me HTTP/1.1\r\n\r\n".to_vec(),
            404,
            "not_found",
        ),
        (
            "head over 64 KiB",
            format!(
                "POST /local/v1/node/claim HTTP/1.1\r\nx-pad: {}\r\n\r\n",
                "a".repeat(MAX_HEAD_BYTES)
            )
            .into_bytes(),
            400,
            "ERR_LIMIT_EXCEEDED",
        ),
    ];
    for (what, req, want_status, want_code) in cases {
        let (status, body) = ask(&h, 0, &req);
        assert_eq!(status, want_status, "{what}: {body}");
        assert_eq!(detail(&body), want_code, "{what}: {body}");
        assert!(!body.contains("hunter2"), "{what}: a value is never echoed");
        assert!(open_claim(&h), "{what}: the claim is not burned");
    }
    // the field is named
    let (_, body) = ask(
        &h,
        0,
        &claim_request(r#"{"admin":"admin","password":"hunter2-short"}"#, &key),
    );
    assert!(body.contains(r#""field_id":"password""#), "{body}");
    // the head refusal comes first for every peer: a non-root peer with an oversized head gets the head's answer
    let (status, body) = ask(
        &h,
        1000,
        format!(
            "POST /local/v1/node/claim HTTP/1.1\r\nx-pad: {}\r\n\r\n",
            "a".repeat(MAX_HEAD_BYTES)
        )
        .as_bytes(),
    );
    assert_eq!(
        (status, detail(&body).as_str()),
        (400, "ERR_LIMIT_EXCEEDED")
    );
    // PRESERVE: the same claim still succeeds
    assert_eq!(ask(&h, 0, &good("admin")).0, 201);
}

/// SEAM-17 §3.10.5 connection cap: 4 per non-root uid, 15 non-root in all, so uid 0 always finds a slot.
#[test]
fn ct_mgt_77_the_connection_cap_keeps_a_slot_for_uid_0() {
    let mut g = Gate::default();
    for _ in 0..MAX_PER_UID {
        assert!(g.admit(1000));
    }
    assert!(!g.admit(1000), "a fifth connection of one uid is closed");
    for uid in 1001..1003 {
        for _ in 0..MAX_PER_UID {
            assert!(g.admit(uid));
        }
    }
    for _ in 0..3 {
        assert!(g.admit(1003));
    }
    // 15 non-root connections are held; a 16th non-root one is refused, though its uid holds only 3
    assert!(!g.admit(1003), "non-root peers together hold at most 15");
    assert!(!g.admit(2000), "non-root peers together hold at most 15");
    assert!(g.admit(0), "uid 0 always finds the last slot");
    assert!(!g.admit(0), "the listener holds 16 at most");
    g.release(1000);
    assert!(g.admit(2000));
}
