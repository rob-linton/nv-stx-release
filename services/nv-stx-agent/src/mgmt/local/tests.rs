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

/// The journal's node and the host's: one node, as in the product (the audit-only path refuses another node's event).
const NODE_BYTES: [u8; 16] = [0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];
const PW: &str = "correct horse battery staple";
const KEY: &str = "ik_0123456789ABCDEFGHJKMNPQRS";

struct TmpDir(PathBuf);
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
        let _ = std::fs::remove_dir_all(crate::journal::store::audit_dir_of(&self.0));
    }
}
fn tmp(tag: &str) -> TmpDir {
    static N: AtomicU32 = AtomicU32::new(0);
    let p = std::env::temp_dir().join(format!(
        "nvstx-local-claim-{}-{}-{tag}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    // the store's audit directory is the sibling `<dir>.audit`, outside the directory: cleared too, or a later same-named
    // journal opens read-only beside its orphan audit- files (train evictions, 23 Nov 2026)
    let _ = std::fs::remove_dir_all(&p);
    let _ = std::fs::remove_dir_all(crate::journal::store::audit_dir_of(&p));
    TmpDir(p)
}

fn node() -> NodeId {
    NodeId::from_bytes(NODE_BYTES).unwrap()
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
    assert!(
        s.refresh_token
            .as_ref()
            .is_some_and(|r| r.expose().starts_with("nvx1r_"))
    );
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

/// The kinds and payloads of the journal's `0x0100` frames under `d` (the host is closed), each with the record types
/// of its batch.
fn audits(d: &std::path::Path) -> Vec<(Vec<u16>, nv_stx_telemetry::audit::proto::AuditEvent)> {
    use nv_stx_journal::frame::{FLAG_BATCH_END, FLAG_BATCH_START};
    let s = Store::open_settled(d, NODE_BYTES).unwrap();
    let mut out = Vec::new();
    let mut batch = Vec::new();
    for f in Journal::frames(&s) {
        if f.flags & FLAG_BATCH_START != 0 {
            batch.clear();
        }
        batch.push(f.clone());
        if f.flags & FLAG_BATCH_END != 0 {
            let types: Vec<u16> = batch.iter().map(|f| f.record_type).collect();
            for a in batch
                .iter()
                .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
            {
                let ev = nv_stx_telemetry::audit::decode(&a.payload).unwrap();
                out.push((types.clone(), ev.event().clone()));
            }
        }
    }
    out
}

/// DENY then ALLOW (WP-D0-11, SEAM-18 §3.7 and OD-TEL-23): a non-root peer's refusals write one
/// `mgt.local_only.refused` record per uid (the repeats fold), naming the peer and never consuming the claim; uid 0's
/// consume commits its `mgt.session.bootstrap_consumed` record in the consume batch, beside the claim and the account.
#[test]
fn the_claim_route_audits_refusals_folded_and_the_consume_in_its_batch() {
    use nv_stx_telemetry::audit::kinds::{MGT_LOCAL_ONLY_REFUSED, MGT_SESSION_BOOTSTRAP_CONSUMED};
    use nv_stx_telemetry::audit::proto::{actor::Actor as A, audit_details::Details};
    let d = tmp("audit");
    let (h, _) = host(&d.0);
    for uid in [1000, 1000, 1000, 1001] {
        let (status, _) = ask(&h, uid, &good("admin"));
        assert_eq!(status, 403);
    }
    assert!(open_claim(&h), "a refused peer never burns the claim");
    let claim_id = h.store.claim().unwrap().unwrap().claim_id;
    let (status, body) = ask(&h, 0, &good("admin"));
    assert_eq!(status, 201, "{body}");
    drop(h);

    let got = audits(&d.0);
    assert_eq!(
        got.len(),
        4,
        "two refusal records (uid 1000's repeats folded), the consume and the restricted session"
    );
    let (types, ev) = &got[3];
    assert_eq!(
        (ev.kind_code, ev.action, types.as_slice()),
        (
            nv_stx_telemetry::audit::kinds::MGT_SESSION_CREATED,
            2,
            &[crate::journal::store::AUDIT_RECORD][..]
        ),
        "the claim's restricted session (action 2 local.node.claim), through the audit-only door"
    );
    for (i, uid) in [(0, 1000u32), (1, 1001)] {
        let (types, ev) = &got[i];
        assert_eq!(ev.kind_code, MGT_LOCAL_ONLY_REFUSED);
        assert_eq!(
            types,
            &vec![crate::journal::store::AUDIT_RECORD],
            "a refusal is its own batch"
        );
        assert!(matches!(&ev.actor.as_ref().unwrap().actor, Some(A::LocalPeer(p)) if p.uid == uid));
        let Some(Details::MgtLocalOnlyRefused(r)) = &ev.details.as_ref().unwrap().details else {
            panic!("the refusal's details");
        };
        assert_eq!((r.route.as_str(), r.suppressed), (LOCAL_CLAIM_PATH, 0));
    }
    let (types, ev) = &got[2];
    assert_eq!(ev.kind_code, MGT_SESSION_BOOTSTRAP_CONSUMED);
    assert_eq!(
        types,
        &vec![
            nv_stx_auth::node::journal::CLAIM_RECORD_TYPE,
            nv_stx_auth::node::journal::ACCOUNT_RECORD_TYPE,
            crate::journal::store::AUDIT_RECORD
        ],
        "the consumed claim, the administrator and the audit record are one batch"
    );
    assert!(matches!(&ev.actor.as_ref().unwrap().actor, Some(A::NodeRoot(r)) if r.uid == 0));
    let t = ev.target.as_ref().unwrap();
    assert_eq!(t.resource_id, claim_id.as_bytes().to_vec());
    assert_eq!(
        ev.stream.as_ref().unwrap().scope.as_ref().unwrap().node_id,
        node().as_bytes().to_vec()
    );
}

/// DENY then ALLOW at the audit share's `mutation-floor` (SEAM-18 §3.9; #1001 review M1, XO order of 7 November 2026):
/// an ordinary batch is refused there, and a non-root peer's refusal is still recorded, because its record goes through
/// the journal's audit-only door (`Store::append_audit_event`), not an ordinary batch.
#[test]
fn a_refusal_is_recorded_at_the_mutation_floor() {
    use crate::journal::store::{AUDIT_RECORD, Budgets, JOURNAL_BUDGET, PersistError};
    use nv_stx_telemetry::audit::kinds::MGT_LOCAL_ONLY_REFUSED;
    let d = tmp("floor");
    let budgets = Budgets {
        journal: JOURNAL_BUDGET,
        audit: 100_000,
        reserve: 10_000,
    };
    let js = Arc::new(Mutex::new(
        Store::open_settled_with(&d.0, NODE_BYTES, budgets).unwrap(),
    ));
    let j: Arc<Mutex<dyn Journal>> = js.clone();
    let (h, created) = ClaimHost::open(j, node(), 1_762_400_000_000).unwrap();
    assert!(created);
    let h = Arc::new(h);
    {
        // harness: 90,000 bytes of audit frames take the audit share to mutation-floor (90 % used)
        let mut s = js.lock().unwrap();
        for n in [60_000usize, 30_000] {
            s.append_batch(&[(AUDIT_RECORD, 1, vec![0; n - 32])])
                .unwrap();
        }
        assert_eq!(s.usage().audit_used, 90_000, "harness: fixture usage");
        // DENY: the tier refuses an ordinary batch, which is the path a refusal record must not take
        assert!(matches!(
            s.append_batch(&[(AUDIT_RECORD, 1, vec![0; 10])]),
            Err(PersistError::AuditReserveFull)
        ));
    }
    let before = js.lock().unwrap().frames().len();
    // ALLOW: the refusal is answered and its record committed
    let (status, body) = ask(&h, 1000, &good("admin"));
    assert_eq!(status, 403, "{body}");
    let s = js.lock().unwrap();
    let new: Vec<_> = s.frames()[before..].to_vec();
    assert_eq!(new.len(), 1, "one frame: the refusal record");
    assert_eq!(new[0].record_type, AUDIT_RECORD);
    let ev = nv_stx_telemetry::audit::decode(&new[0].payload).unwrap();
    assert_eq!(ev.event().kind_code, MGT_LOCAL_ONLY_REFUSED);
}

/// SEAM-18 §3.7: a clean stop writes the fold's outstanding counts. Three refusals of one uid give its window's record
/// (0 folded) and, at the stop, a second record carrying the two folded refusals; a second flush writes nothing.
#[test]
fn a_clean_stop_writes_the_folded_refusals() {
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    let d = tmp("flush");
    let (h, _) = host(&d.0);
    for _ in 0..3 {
        assert_eq!(ask(&h, 1000, &good("admin")).0, 403);
    }
    assert_eq!(h.flush_refusals(), 1);
    assert_eq!(
        h.flush_refusals(),
        0,
        "nothing is outstanding after the flush"
    );
    drop(h);
    let got: Vec<u32> = audits(&d.0)
        .iter()
        .filter_map(|(_, ev)| match &ev.details.as_ref()?.details {
            Some(Details::MgtLocalOnlyRefused(r)) => Some(r.suppressed),
            _ => None,
        })
        .collect();
    assert_eq!(
        got,
        vec![0, 2],
        "the window's record, then the stop's with the folded count"
    );
}

fn status_request(method: &str, extra: &str) -> Vec<u8> {
    format!("{method} {DEVELOPMENT_STATUS_PATH} HTTP/1.1\r\nhost: localhost\r\n{extra}\r\n")
        .into_bytes()
}

/// A claim host over a development card's journal, with its state machine.
fn dev_host(d: &std::path::Path) -> (Arc<ClaimHost>, crate::devmode::tests::DevCard) {
    let c = crate::devmode::tests::dev_card(d, true);
    let node = NodeId::from_bytes(crate::devmode::tests::NODE).unwrap();
    let (h, _) = ClaimHost::open(c.dyn_journal(), node, 1_762_400_000_000).unwrap();
    (Arc::new(h.with_devmode(Some(Arc::clone(&c.dev)))), c)
}

/// DENY then ALLOW (SEAM-17 §3.10.4, OD-MGT-13; SEAM-12 INV-NET-36): `GET /local/v1/development` is refused 403
/// `MGT_LOCAL_ONLY_OPERATION` to uid 1000 and served 200 to uid 0 with the mode, the epoch and the eight checks, in
/// table order; the read writes nothing. A non-root refusal here is not audited (seam note: no MGT audit_code names the
/// route).
#[test]
fn the_development_status_is_node_root_only() {
    let d = tmp("dev-status");
    std::fs::create_dir_all(&d.0).unwrap();
    let (h, c) = dev_host(&d.0);
    let before = c.frames().len();
    let (status, body) = ask(&h, 1000, &status_request("GET", ""));
    assert_eq!(status, 403, "{body}");
    assert_eq!(detail(&body), "MGT_LOCAL_ONLY_OPERATION");
    // PRESERVE
    let (status, body) = ask(&h, 0, &status_request("GET", ""));
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["mode"], "production");
    assert_eq!(v["development_epoch"], "1");
    assert_eq!(v["production_eligible"], true);
    assert_eq!(v["verification_policy"], "production_signed");
    let checks: Vec<&str> = v["preconditions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["check"].as_str().unwrap())
        .collect();
    assert_eq!(checks, crate::devmode::CHECKS);
    assert_eq!(c.frames().len(), before, "a read writes nothing");
    // after an enable the view follows the persisted record
    c.dev
        .enable(
            crate::devmode::tests::ROOT,
            &crate::devmode::tests::request(Some("area")),
        )
        .unwrap();
    let (status, body) = ask(&h, 0, &status_request("GET", ""));
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["mode"], "development");
    assert_eq!(v["development_epoch"], "2");
    assert_eq!(v["history"].as_array().unwrap().len(), 1);
}

/// DENY, uid 0: the status route takes only a bodiless GET (another method is the concealed 404; a body is malformed),
/// and a host with no state machine answers `ERR_DEPENDENCY_UNAVAILABLE`, never a default view.
#[test]
fn the_development_status_refuses_anything_but_a_bodiless_get() {
    let d = tmp("dev-status-refusals");
    std::fs::create_dir_all(&d.0).unwrap();
    let (h, _c) = dev_host(&d.0);
    let (status, body) = ask(&h, 0, &status_request("POST", "content-length: 0\r\n"));
    assert_eq!((status, detail(&body).as_str()), (404, "not_found"));
    let (status, body) = ask(&h, 0, &status_request("GET", "content-length: 2\r\n"));
    assert_eq!(
        (status, detail(&body).as_str()),
        (400, "ERR_MALFORMED_MESSAGE")
    );
    let d2 = tmp("dev-status-none");
    std::fs::create_dir_all(&d2.0).unwrap();
    let (bare, _) = host(&d2.0);
    let (status, body) = ask(&bare, 0, &status_request("GET", ""));
    assert_eq!(status, 503, "{body}");
    assert_eq!(detail(&body), "ERR_DEPENDENCY_UNAVAILABLE");
}

/// The shipped supervision profile (`packaging/core/share/supervision-profile.json`, installed at
/// `nv_stx_config::supervision::PROFILE_PATH`), parsed by its one parser.
fn shipped_profile() -> nv_stx_config::supervision::SupervisionProfile {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../packaging/core/share/supervision-profile.json"
    );
    nv_stx_config::supervision::SupervisionProfile::parse(&std::fs::read(p).unwrap()).unwrap()
}

/// ALLOW (S0.8 card row 32 C3, XO MAJOR of 16 November 2026: the shipped profile named `GET /v1/readiness` on this
/// socket, which answered 404 on fsp01): every route the shipped supervision profile names on this socket is served by
/// its router. The readiness probe answers 200 to uid 0 (the supervision tooling's peer), with the zero-plugin host
/// management-ready (SEAM-17 INV-MGT-02) and the body `GET /v1/readiness` builds (`session::readiness_body`, `as_of`
/// aside); the read writes nothing.
#[test]
fn every_route_the_shipped_supervision_profile_names_is_served_here() {
    let profile = shipped_profile();
    let probe = &profile.core.readiness;
    assert!(
        probe.local_socket.ends_with(&format!("/{SOCKET}")),
        "the profile's readiness socket {} is not this socket ({SOCKET})",
        probe.local_socket
    );
    let (method, path) = probe.route.split_once(' ').unwrap();
    assert_eq!((method, path), ("GET", READINESS_PATH));
    // The identity the profile's probe runs as is the peer asked as: a probe declared for an account this root-only
    // route refuses would be the same 404-class defect, so any account but `root` (uid 0) fails here.
    let probe_uid: u32 = match probe.run_as.as_str() {
        "root" => 0,
        other => {
            panic!("the profile's probe runs as {other:?}, which the node-root-only route refuses")
        }
    };
    let d = tmp("profile-routes");
    std::fs::create_dir_all(&d.0).unwrap();
    let (h, c) = dev_host(&d.0);
    let before = c.frames().len();
    let request = format!("{method} {path} HTTP/1.1\r\nhost: localhost\r\n\r\n");
    let strip = |mut v: serde_json::Value| {
        v.as_object_mut().unwrap().remove("as_of");
        v
    };
    let (status, body) = ask(&h, probe_uid, request.as_bytes());
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["management"]["ready"], true, "{body}");
    let want = serde_json::to_value(super::super::session::readiness_body(&h).unwrap()).unwrap();
    assert_eq!(strip(v), strip(want));
    assert_eq!(c.frames().len(), before, "a read writes nothing");
}

/// DENY (SEAM-17 OD-MGT-13: `/local/v1/*` is node-root only; the TLS readiness needs a session): a non-root peer on
/// the readiness probe gets 403 `MGT_LOCAL_ONLY_OPERATION` and no readiness body.
#[test]
fn the_readiness_probe_is_node_root_only() {
    let d = tmp("readiness-root");
    std::fs::create_dir_all(&d.0).unwrap();
    let (h, _) = host(&d.0);
    let request = format!("GET {READINESS_PATH} HTTP/1.1\r\nhost: localhost\r\n\r\n");
    let (status, body) = ask(&h, 1000, request.as_bytes());
    assert_eq!(status, 403, "{body}");
    assert_eq!(detail(&body), "MGT_LOCAL_ONLY_OPERATION");
    assert!(!body.contains("management"), "{body}");
    // PRESERVE
    assert_eq!(ask(&h, 0, request.as_bytes()).0, 200);
}

/// DENY: the readiness probe takes only a bodiless GET: another method is the concealed 404, a body is malformed.
#[test]
fn the_readiness_probe_refuses_anything_but_a_bodiless_get() {
    let d = tmp("readiness-refusals");
    std::fs::create_dir_all(&d.0).unwrap();
    let (h, _) = host(&d.0);
    let req = |m: &str, extra: &str| {
        format!("{m} {READINESS_PATH} HTTP/1.1\r\nhost: localhost\r\n{extra}\r\n").into_bytes()
    };
    for m in ["POST", "PUT", "DELETE"] {
        let (status, body) = ask(&h, 0, &req(m, "content-length: 0\r\n"));
        assert_eq!((status, detail(&body).as_str()), (404, "not_found"), "{m}");
    }
    let (status, body) = ask(&h, 0, &req("GET", "content-length: 2\r\n"));
    assert_eq!(
        (status, detail(&body).as_str()),
        (400, "ERR_MALFORMED_MESSAGE")
    );
    // PRESERVE: the bare host (no development state machine) still answers the probe
    let (status, body) = ask(&h, 0, &req("GET", ""));
    assert_eq!(status, 200, "{body}");
}

/// DENY (SEAM-12 INV-NET-36): the mode never changes through `agent.mgmt.local`: uid 0 posting the enable route here
/// gets the concealed 404, and the only frame written is the attempt's `dev.mode.refused` record (WP-D1-04 task 6): no
/// `0x8050`, no transition.
#[test]
fn the_enable_route_does_not_exist_on_the_local_socket() {
    let d = tmp("dev-enable-local");
    std::fs::create_dir_all(&d.0).unwrap();
    let (h, c) = dev_host(&d.0);
    let before = c.frames().len();
    let body = r#"{"disposable_data_area":"a","reason":"r"}"#;
    let req = format!(
        "POST {} HTTP/1.1\r\nhost: localhost\r\nidempotency-key: {KEY}\r\ncontent-length: {}\r\n\r\n{body}",
        super::super::admin::ENABLE_PATH,
        body.len()
    );
    let (status, resp) = ask(&h, 0, req.as_bytes());
    assert_eq!((status, detail(&resp).as_str()), (404, "not_found"));
    let frames = c.frames();
    assert_eq!(frames.len(), before + 1, "one frame: the refusal's record");
    let last = frames.last().unwrap();
    assert_eq!(last.record_type, crate::journal::store::AUDIT_RECORD);
    assert_eq!(
        nv_stx_telemetry::audit::decode(&last.payload)
            .unwrap()
            .event()
            .kind_code,
        nv_stx_telemetry::audit::kinds::DEV_MODE_REFUSED
    );
    assert_eq!(c.mode_frames(), 0);
    assert_eq!(
        c.dev.state().mode,
        nv_stx_config::devmode::NodeMode::Production
    );
}

/// The `dev.mode.refused` events in the card's journal.
fn dev_refused(
    c: &crate::devmode::tests::DevCard,
) -> Vec<nv_stx_telemetry::audit::proto::AuditEvent> {
    c.frames()
        .iter()
        .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
        .map(|f| {
            nv_stx_telemetry::audit::decode(&f.payload)
                .unwrap()
                .event()
                .clone()
        })
        .filter(|e| e.kind_code == nv_stx_telemetry::audit::kinds::DEV_MODE_REFUSED)
        .collect()
}

/// One request from `peer` (gid and pid included): the status and the body.
fn ask_peer(h: &Arc<ClaimHost>, peer: crate::devmode::Peer, request: &[u8]) -> (u16, String) {
    rt().block_on(async {
        let (mut client, mut server) = tokio::io::duplex(256 * 1024);
        let h2 = Arc::clone(h);
        let server = tokio::spawn(async move { respond_peer(&mut server, peer, &h2).await });
        client.write_all(request).await.unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        server.await.unwrap();
        let text = String::from_utf8(out).unwrap();
        let status: u16 = text[9..12].parse().unwrap();
        let body = text.split_once("\r\n\r\n").unwrap().1.to_owned();
        (status, body)
    })
}

/// The problem body without its per-request ID.
fn without_request_id(body: &str) -> serde_json::Value {
    let mut v: serde_json::Value = serde_json::from_str(body).unwrap();
    v.as_object_mut().unwrap().remove("request_id");
    v
}

/// DENY (WP-D1-04 task 6, rest; SEAM-17 INV-MGT-23): on `agent.mgmt.local`, POST and PATCH on the development enable
/// and disable, by uid 0 and by uid 1000, each get the answer an unknown route gets (equal but for its request ID) and
/// one `dev.mode.refused` record: `Denied` `MGT_LOCAL_ONLY_OPERATION`, action 5 or 6 by path, actor the peer with its
/// gid and pid (node-root for uid 0, `local_peer` for 1000). The fold bound: a repeat of the same (uid, action) inside
/// its 60 s window gets the same answer and writes no record (each method runs on its own card, so each has a fresh
/// window). PRESERVE: an unrelated unknown route writes no `dev.mode.refused`; the mode and its `0x8050` records are
/// unchanged after every attempt; `agent.admin.local`'s enable by uid 0 still transitions on the same card.
#[test]
fn a_development_route_on_the_local_socket_is_concealed_and_audited_for_every_peer() {
    use crate::devmode::Peer;
    use nv_stx_telemetry::audit::proto::{actor::Actor as ActorForm, audit_outcome::Outcome};

    let routes = [
        (super::super::admin::ENABLE_PATH, 5u32),
        (super::super::admin::DISABLE_PATH, 6u32),
    ];
    let root = Peer {
        uid: 0,
        gid: 0,
        pid: 4242,
    };
    let user = Peer {
        uid: 1000,
        gid: 1001,
        pid: 31337,
    };
    let body = r#"{"disposable_data_area":"a","reason":"r"}"#;
    let req = |method: &str, path: &str| {
        format!(
            "{method} {path} HTTP/1.1\r\nhost: localhost\r\nidempotency-key: {KEY}\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    };
    for method in ["POST", "PATCH"] {
        let d = tmp(&format!("dev-local-{method}"));
        std::fs::create_dir_all(&d.0).unwrap();
        let (h, c) = dev_host(&d.0);
        let before = (c.dev.state(), c.mode_frames());
        // PRESERVE: an unrelated unknown route, either peer: concealed, no dev.mode.refused
        let mut unknown = Vec::new();
        for peer in [root, user] {
            let (status, resp) = ask_peer(&h, peer, &req(method, "/local/v1/nothing-here"));
            assert_eq!((status, detail(&resp).as_str()), (404, "not_found"));
            unknown.push(without_request_id(&resp));
        }
        assert!(
            dev_refused(&c).is_empty(),
            "{method}: an unknown route writes no record"
        );
        let mut n = 0usize;
        for (i, peer) in [root, user].into_iter().enumerate() {
            for (path, action) in routes {
                // DENY: the unknown route's answer, then one record
                let (status, resp) = ask_peer(&h, peer, &req(method, path));
                assert_eq!(status, 404, "{method} {path} uid {}: {resp}", peer.uid);
                assert_eq!(without_request_id(&resp), unknown[i], "{method} {path}");
                n += 1;
                let events = dev_refused(&c);
                assert_eq!(events.len(), n, "{method} {path} uid {}", peer.uid);
                let e = events.last().unwrap();
                assert_eq!(e.action, action, "{method} {path}");
                let Some(Outcome::Denied(denied)) =
                    e.outcome.as_ref().and_then(|o| o.outcome.as_ref())
                else {
                    panic!("{method} {path}: not denied");
                };
                assert_eq!(denied.reason, "MGT_LOCAL_ONLY_OPERATION");
                match e.actor.as_ref().and_then(|a| a.actor.as_ref()) {
                    Some(ActorForm::NodeRoot(a)) if peer.uid == 0 => {
                        assert_eq!((a.uid, a.gid, a.pid), (0, root.gid, root.pid));
                    }
                    Some(ActorForm::LocalPeer(a)) if peer.uid != 0 => {
                        assert_eq!((a.uid, a.gid, a.pid), (user.uid, user.gid, user.pid));
                    }
                    other => panic!("{method} {path} uid {}: actor {other:?}", peer.uid),
                }
                // the fold bound: the same (uid, action) again inside its window, the same answer and no record
                let (status, resp) = ask_peer(&h, peer, &req(method, path));
                assert_eq!(status, 404);
                assert_eq!(without_request_id(&resp), unknown[i]);
                assert_eq!(dev_refused(&c).len(), n, "{method} {path}: folded");
                // PRESERVE
                assert_eq!((c.dev.state(), c.mode_frames()), before, "{method} {path}");
            }
        }
        assert_eq!(n, 4);
        // PRESERVE: the real enable, uid 0 on agent.admin.local, still transitions on this card
        let enable = format!(
            "POST {} HTTP/1.1\r\nhost: localhost\r\nidempotency-key: {KEY}\r\ncontent-length: {}\r\n\r\n{body}",
            super::super::admin::ENABLE_PATH,
            body.len()
        );
        let out = super::super::admin::respond(
            &mut std::io::Cursor::new(enable.into_bytes()),
            root,
            &c.dev,
            &super::super::admin::TrustRoute {
                packages: None,
                initial_pid_ns: true,
            },
        )
        .expect("an answer");
        let text = String::from_utf8(out).unwrap();
        assert_eq!(&text[9..12], "202", "{text}");
        assert_eq!(
            c.dev.state().mode,
            nv_stx_config::devmode::NodeMode::Development
        );
        assert_eq!(c.mode_frames(), 1);
    }
}

/// The `MK` SPKI SHA-256 a test host pins.
const PIN: [u8; 32] = [0x5A; 32];

/// A claim host over `d` with the `MK` pin attached (or none).
fn host_pinned(d: &std::path::Path, pin: Option<[u8; 32]>) -> Arc<ClaimHost> {
    let j: Arc<Mutex<dyn Journal>> =
        Arc::new(Mutex::new(Store::open_settled(d, NODE_BYTES).unwrap()));
    let (h, _) = ClaimHost::open(j, node(), 1_762_400_000_000).unwrap();
    Arc::new(h.with_mgmt_spki_sha256(pin))
}

/// A `claim-info` request with `body` and `extra` header lines.
fn claim_info_request(body: &str, extra: &str) -> Vec<u8> {
    format!(
        "POST /local/v1/node/claim-info HTTP/1.1\r\nhost: localhost\r\n{extra}content-length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn claim_info() -> Vec<u8> {
    claim_info_request("", &format!("idempotency-key: {KEY}\r\n"))
}

/// The whole answer text (head and body) to one request from `uid`.
fn ask_raw(h: &Arc<ClaimHost>, uid: u32, request: &[u8]) -> String {
    rt().block_on(async {
        let (mut client, mut server) = tokio::io::duplex(256 * 1024);
        let h2 = Arc::clone(h);
        let server = tokio::spawn(async move { respond(&mut server, uid, &h2).await });
        client.write_all(request).await.unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        server.await.unwrap();
        String::from_utf8(out).unwrap()
    })
}

fn secret_generation(h: &ClaimHost) -> u64 {
    h.store.claim().unwrap().unwrap().secret_generation
}

/// The `mgt.claim.renewed` events in the journal under `d`, with their batch's record types.
fn renewals(d: &std::path::Path) -> Vec<(Vec<u16>, nv_stx_telemetry::audit::proto::AuditEvent)> {
    audits(d)
        .into_iter()
        .filter(|(_, ev)| ev.kind_code == nv_stx_telemetry::audit::kinds::MGT_CLAIM_RENEWED)
        .collect()
}

/// Every journal file's raw bytes under `d`, concatenated.
fn journal_bytes(d: &std::path::Path) -> Vec<u8> {
    let mut out = Vec::new();
    let mut stack = vec![d.to_path_buf()];
    while let Some(p) = stack.pop() {
        for e in std::fs::read_dir(&p).unwrap() {
            let e = e.unwrap();
            if e.file_type().unwrap().is_dir() {
                stack.push(e.path());
            } else {
                out.extend(std::fs::read(e.path()).unwrap());
            }
        }
    }
    out
}

/// DENY (SEAM-17 §3.10.5 `claim-info`, OD-MGT-13): a non-root peer, a body, a missing `Idempotency-Key` and a host
/// without its `MK` pin are refused with no secret, the claim's secret generation unchanged and no
/// `mgt.claim.renewed` record; the non-root refusal is recorded as `mgt.local_only.refused` on the claim-info route.
#[test]
fn claim_info_is_refused_without_a_secret_or_a_renewal_record() {
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    let d = tmp("claim-info-deny");
    let h = host_pinned(&d.0, Some(PIN));
    let before = secret_generation(&h);
    let (status, body) = ask(&h, 1000, &claim_info());
    assert_eq!(
        (status, detail(&body)),
        (403, "MGT_LOCAL_ONLY_OPERATION".to_owned())
    );
    assert!(!body.contains("secret"), "{body}");
    let (status, body) = ask(
        &h,
        0,
        &claim_info_request("{}", &format!("idempotency-key: {KEY}\r\n")),
    );
    assert_eq!(
        (status, detail(&body)),
        (400, "ERR_MALFORMED_MESSAGE".to_owned())
    );
    let (status, body) = ask(&h, 0, &claim_info_request("", ""));
    assert_eq!(
        (status, detail(&body)),
        (400, "ERR_IDEMPOTENCY_KEY_REQUIRED".to_owned())
    );
    assert_eq!(secret_generation(&h), before, "nothing renewed");
    drop(h);
    // a host without its MK pin answers before renewing anything
    let h = host_pinned(&d.0, None);
    let (_, body) = ask(&h, 0, &claim_info());
    assert_eq!(detail(&body), "AUZ_DEPENDENCY_UNAVAILABLE");
    assert!(!body.contains("secret"), "{body}");
    assert_eq!(secret_generation(&h), before);
    drop(h);
    assert!(renewals(&d.0).is_empty());
    let refused: Vec<_> = audits(&d.0)
        .into_iter()
        .filter_map(|(_, ev)| match ev.details.and_then(|x| x.details) {
            Some(Details::MgtLocalOnlyRefused(r)) => Some((ev.action, r.route)),
            _ => None,
        })
        .collect();
    assert_eq!(
        refused,
        [(3, "/local/v1/node/claim-info".to_owned())],
        "the refusal names the claim-info route and its action"
    );
}

/// ALLOW then DENY (SEAM-17 §3.10.5): uid 0 gets 200 with `cache-control: no-store`, the claim ID, a fresh secret at
/// the next generation and the MK pin; the renewed claim and its `mgt.claim.renewed` record are one batch, and no
/// journal byte holds the secret. A second renewal replaces it. Once the claim is consumed, `claim-info` is
/// `AUZ_BOOTSTRAP_CLOSED` and writes nothing.
#[test]
fn claim_info_renews_the_secret_once_for_uid_0_and_never_after_the_consume() {
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    let d = tmp("claim-info-allow");
    let h = host_pinned(&d.0, Some(PIN));
    let claim_id = h.store.claim().unwrap().unwrap().claim_id;
    let before = secret_generation(&h);
    let text = ask_raw(&h, 0, &claim_info());
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    assert!(head.contains("cache-control: no-store"), "{head}");
    let r: ClaimInfoResponse = serde_json::from_str(body).unwrap();
    assert_eq!(r.claim_id, claim_id.to_text());
    assert_eq!(r.secret_generation, (before + 1).to_string());
    assert_eq!(r.spki_sha256, "5a".repeat(32));
    let secret = r.secret.expose().to_owned();
    assert!(secret.len() >= 32, "a real secret");
    assert_eq!(secret_generation(&h), before + 1);
    // a second renewal replaces it
    let (status, body) = ask(&h, 0, &claim_info());
    assert_eq!(status, 200, "{body}");
    let r2: ClaimInfoResponse = serde_json::from_str(&body).unwrap();
    assert_ne!(r2.secret.expose(), secret);
    assert_eq!(r2.secret_generation, (before + 2).to_string());
    // DENY: after the consume, never renewed or reopened
    let (status, _) = ask(&h, 0, &good("admin"));
    assert_eq!(status, 201);
    let (status, body) = ask(&h, 0, &claim_info());
    assert_eq!(
        (status, detail(&body)),
        (404, "AUZ_BOOTSTRAP_CLOSED".to_owned())
    );
    assert!(!body.contains("secret"), "{body}");
    drop(h);
    let got = renewals(&d.0);
    assert_eq!(
        got.len(),
        2,
        "one record per renewal, none after the consume"
    );
    for (i, (types, ev)) in got.iter().enumerate() {
        assert_eq!(
            types,
            &vec![
                nv_stx_auth::node::journal::CLAIM_RECORD_TYPE,
                crate::journal::store::AUDIT_RECORD
            ],
            "the renewed claim and its record are one batch"
        );
        assert_eq!(ev.action, 3);
        assert_eq!(
            ev.target.as_ref().unwrap().resource_id,
            claim_id.as_bytes().to_vec()
        );
        let Some(Details::MgtClaimRenewed(m)) = ev.details.clone().and_then(|x| x.details) else {
            panic!("details {:?}", ev.details);
        };
        assert_eq!(m.secret_generation, before + 1 + u64::try_from(i).unwrap());
    }
    // the secrets are in the answers only, never in the journal
    let raw = journal_bytes(&d.0);
    for s in [secret.as_bytes(), r2.secret.expose().as_bytes()] {
        assert!(
            !raw.windows(s.len()).any(|w| w == s),
            "a secret reached the journal"
        );
    }
    // the scan's positive control: the claim ID's bytes are found
    assert!(raw.windows(16).any(|w| w == claim_id.as_bytes()));
}

/// DENY (SEAM-17 §3.10.4: local-only): `claim-info` over the TLS listener is refused, with no secret, and renews
/// nothing.
#[test]
fn claim_info_over_tls_is_no_route() {
    let d = tmp("claim-info-tls");
    let h = host_pinned(&d.0, Some(PIN));
    let before = secret_generation(&h);
    let h2 = Arc::clone(&h);
    let text = rt().block_on(async move {
        let (mut client, mut server) = tokio::io::duplex(256 * 1024);
        let server = tokio::spawn(async move {
            super::super::session::respond(
                &mut server,
                vec![4, 192, 0, 2, 7],
                &h2,
                super::super::session::Authority::Node,
            )
            .await;
        });
        client.write_all(&claim_info()).await.unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        server.await.unwrap();
        String::from_utf8(out).unwrap()
    });
    // refused before any route (401 without a session; no session ever reaches a /local/ route there)
    assert!(text.starts_with("HTTP/1.1 4"), "{text}");
    assert!(!text.contains("secret_generation"), "{text}");
    assert_eq!(secret_generation(&h), before);
}

// ---- SEAM-20 INV-ERR-13: the `request` reconcile kind (SEAM-20 owner ruling, 8 November 2026) ----

/// A journal double over a real store: with `land_then_fail` set, the next batch reaches the store (durable) and the
/// append then reports `Io`, the outcome unknown to the caller; from then on the double is read-only, as the store is
/// after a failed write. A restart over the same directory sees the landed batch.
pub(crate) struct LandThenFail {
    pub(crate) store: Store,
    pub(crate) land_then_fail: bool,
    broken: bool,
}

impl LandThenFail {
    pub(crate) fn new(store: Store) -> Self {
        Self {
            store,
            land_then_fail: false,
            broken: false,
        }
    }

    fn after(
        &mut self,
        landed: Result<u64, crate::journal::store::PersistError>,
    ) -> Result<u64, crate::journal::store::PersistError> {
        let seq = landed?;
        if std::mem::take(&mut self.land_then_fail) {
            self.broken = true;
            return Err(crate::journal::store::PersistError::Io(io::Error::other(
                "injected after the batch landed",
            )));
        }
        Ok(seq)
    }
}

impl Journal for LandThenFail {
    fn append_batch(
        &mut self,
        records: &[(u16, u16, Vec<u8>)],
    ) -> Result<u64, crate::journal::store::PersistError> {
        if self.broken {
            return Err(crate::journal::store::PersistError::ReadOnly);
        }
        let r = Journal::append_batch(&mut self.store, records);
        self.after(r)
    }
    fn append_local_only(
        &mut self,
        records: &[(u16, u16, Vec<u8>)],
    ) -> Result<u64, crate::journal::store::PersistError> {
        if self.broken {
            return Err(crate::journal::store::PersistError::ReadOnly);
        }
        let r = Journal::append_local_only(&mut self.store, records);
        self.after(r)
    }
    fn append_audit_event(
        &mut self,
        ev: &nv_stx_telemetry::audit::DecodedAuditEvent,
    ) -> Result<u64, crate::journal::store::PersistError> {
        if self.broken {
            return Err(crate::journal::store::PersistError::ReadOnly);
        }
        let r = Journal::append_audit_event(&mut self.store, ev);
        self.after(r)
    }
    fn frames(&self) -> &[nv_stx_journal::frame::Frame] {
        Journal::frames(&self.store)
    }
    fn read_only(&self) -> bool {
        self.broken || Journal::read_only(&self.store)
    }
    fn state_share(&self) -> Option<(u64, u64)> {
        Journal::state_share(&self.store)
    }
    fn node_id(&self) -> Option<[u8; 16]> {
        Journal::node_id(&self.store)
    }
    fn audit_archive(
        &self,
    ) -> Result<Vec<nv_stx_journal::frame::Frame>, crate::journal::store::PersistError> {
        Journal::audit_archive(&self.store)
    }
    fn audit_window(&self, after: Option<u64>) -> crate::journal::store::AuditWindow {
        Journal::audit_window(&self.store, after)
    }
    fn audit_generation(&self) -> u64 {
        Journal::audit_generation(&self.store)
    }
}

/// A claim host over a [`LandThenFail`] double of the journal under `d`, with the `MK` pin.
fn faulty_host(d: &std::path::Path) -> (Arc<Mutex<LandThenFail>>, Arc<ClaimHost>) {
    let j = Arc::new(Mutex::new(LandThenFail::new(
        Store::open_settled(d, NODE_BYTES).unwrap(),
    )));
    let dj: Arc<Mutex<dyn Journal>> = j.clone();
    let (h, _) = ClaimHost::open(dj, node(), 1_762_400_000_000).unwrap();
    (j, Arc::new(h.with_mgmt_spki_sha256(Some(PIN))))
}

/// The 5xx `ERR_OUTCOME_UNKNOWN` body: it passes `Problem::check`, its effect is `unknown` and it reconciles by its own
/// `request_id` (kind `request`). Returns that request ID.
fn outcome_unknown_by_request(status: u16, body: &str) -> RequestId {
    let p: Problem = serde_json::from_str(body).unwrap();
    assert_eq!(p.check(), Ok(()), "{body}");
    assert!((500..=599).contains(&status), "{status}: {body}");
    assert_eq!(status, p.status, "{body}");
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(v["detail_code"], "ERR_OUTCOME_UNKNOWN", "{body}");
    assert_eq!(v["effect"], "unknown", "{body}");
    assert_eq!(v["reconcile"]["kind"], "request", "{body}");
    assert_eq!(v["reconcile"]["id"], v["request_id"], "{body}");
    RequestId::parse_text(&p.request_id).unwrap()
}

/// SEAM-20 INV-ERR-13, kind `request` on the claim consume (type A). DENY: an unknown outcome is no 201 and no session;
/// the latched handle refuses a second consume. ALLOW: the 5xx answer reconciles by its request ID, and after a restart
/// the consume batch (claim, administrator, audit) is durable and its `mgt.session.bootstrap_consumed` record holds
/// that same request ID, 16 bytes. PRESERVE: a claim consumed without a fault also carries its request ID.
#[test]
fn ct_err_13_an_unknown_claim_consume_reconciles_by_its_request_id() {
    use nv_stx_telemetry::audit::kinds::MGT_SESSION_BOOTSTRAP_CONSUMED;
    let d = tmp("consume-unknown");
    let (j, h) = faulty_host(&d.0);
    j.lock().unwrap().land_then_fail = true;
    let (status, body) = ask(&h, 0, &good("admin"));
    assert!(!body.contains("access_token"), "{body}");
    let rq = outcome_unknown_by_request(status, &body);
    // DENY: latched until restart; the claim is never consumed twice
    let (status, body) = ask(&h, 0, &good("admin"));
    assert_eq!(
        (status, detail(&body)),
        (503, "AUZ_DEPENDENCY_UNAVAILABLE".to_owned())
    );
    drop((h, j));

    let consumed: Vec<_> = audits(&d.0)
        .into_iter()
        .filter(|(_, ev)| ev.kind_code == MGT_SESSION_BOOTSTRAP_CONSUMED)
        .collect();
    assert_eq!(consumed.len(), 1, "the batch landed once");
    let (types, ev) = &consumed[0];
    assert_eq!(
        types,
        &vec![
            nv_stx_auth::node::journal::CLAIM_RECORD_TYPE,
            nv_stx_auth::node::journal::ACCOUNT_RECORD_TYPE,
            crate::journal::store::AUDIT_RECORD
        ],
        "the audit record is in the consume batch"
    );
    assert_eq!(ev.request_id, rq.as_bytes().to_vec());
    let (h, _) = host(&d.0);
    assert!(!open_claim(&h), "the restart refolds the durable consume");

    // PRESERVE: the ordinary consume's record carries its request ID too
    let d = tmp("consume-known");
    let (h, _) = host(&d.0);
    let (status, body) = ask(&h, 0, &good("admin"));
    assert_eq!(status, 201, "{body}");
    drop(h);
    let ev = audits(&d.0)
        .into_iter()
        .find(|(_, ev)| ev.kind_code == MGT_SESSION_BOOTSTRAP_CONSUMED)
        .unwrap()
        .1;
    assert_eq!(ev.request_id.len(), 16);
    assert_ne!(ev.request_id, rq.as_bytes().to_vec(), "one ID per request");
}

/// SEAM-20 INV-ERR-13, kind `request` on `claim-info` (type A): an unknown renewal answers 5xx with no secret, reconciles
/// by its request ID, and after a restart its `mgt.claim.renewed` record, in the renewal's batch, holds that request ID.
/// A refusal's own audit record (written outside the renewal) carries none.
#[test]
fn ct_err_13_an_unknown_claim_info_renewal_reconciles_by_its_request_id() {
    let d = tmp("claim-info-unknown");
    let (j, h) = faulty_host(&d.0);
    let (status, _) = ask(&h, 1000, &claim_info());
    assert_eq!(status, 403);
    j.lock().unwrap().land_then_fail = true;
    let (status, body) = ask(&h, 0, &claim_info());
    assert!(!body.contains("secret_generation"), "{body}");
    let rq = outcome_unknown_by_request(status, &body);
    drop((h, j));

    let renewed = renewals(&d.0);
    assert_eq!(renewed.len(), 1, "the renewal batch landed once");
    assert_eq!(renewed[0].1.request_id, rq.as_bytes().to_vec());
    let refused: Vec<_> = audits(&d.0)
        .into_iter()
        .filter(|(_, ev)| ev.kind_code == nv_stx_telemetry::audit::kinds::MGT_LOCAL_ONLY_REFUSED)
        .collect();
    assert_eq!(refused.len(), 1);
    assert!(
        refused[0].1.request_id.is_empty(),
        "no request reference outside the batch"
    );
}

/// The problem document of `r`, a [`Refusal::Problem`], as JSON and as its raw text.
fn rendered(r: &Refusal) -> (serde_json::Value, String) {
    let Refusal::Problem {
        code,
        status,
        field,
        reconcile,
    } = r
    else {
        panic!("not a problem: {r:?}");
    };
    let rq = RequestId::from_bytes([0x41; 16]).unwrap().to_text();
    let (_, body) = problem_body_reconciled(
        *code,
        *status,
        field.as_deref(),
        &rq,
        None,
        None,
        reconcile.clone(),
    )
    .unwrap();
    let text = String::from_utf8(body).unwrap();
    (serde_json::from_str(&text).unwrap(), text)
}

/// EX-D0-04 configure (SEAM-17 §3.8; the coordinator's terms (a)-(e) of 24 November 2026): a problem's `field` carries a
/// JSON Pointer built at run time. ALLOW: a pointer with `/`, `~1` and a quote renders as `field_id` and `pointer`
/// unchanged, escaped as a JSON string (the raw text holds `\"`); a declared path (`/level`) and an undeclared one
/// (`/nope/deeper`) render as sent; a pointer of exactly 256 bytes renders whole. DENY: a pointer of 257 bytes, one
/// that is not a pointer (`level`, `""`), one with a bad escape (`/a~2`) and one with a control character render the
/// fixed placeholder, never cut short and never the input. PRESERVE: a static member field still renders as its
/// pointer form (`release.artifact_digest` → `/release/artifact_digest`).
#[test]
fn a_problem_field_carries_a_bounded_escaped_json_pointer() {
    let quoted = "/a~1b/\"q";
    let (v, text) = rendered(&Refusal::pointer(mgt::MGT_FIELD_INVALID, quoted));
    assert_eq!(v["detail_code"], "MGT_FIELD_INVALID", "{text}");
    assert_eq!(v["field_errors"][0]["field_id"], quoted, "{text}");
    assert_eq!(v["field_errors"][0]["pointer"], quoted, "{text}");
    assert!(
        text.contains(r#""/a~1b/\"q""#),
        "escaped as a JSON string: {text}"
    );
    let longest = format!("/{}", "a".repeat(MAX_FIELD_POINTER_BYTES - 1));
    for sent in ["/level", "/nope/deeper", longest.as_str()] {
        let (v, text) = rendered(&Refusal::pointer(mgt::MGT_PATCH_PATH_INVALID, sent));
        assert_eq!(v["field_errors"][0]["field_id"], sent, "{text}");
        assert_eq!(v["field_errors"][0]["pointer"], sent, "{text}");
    }
    let over = format!("/{}", "a".repeat(MAX_FIELD_POINTER_BYTES));
    for sent in [
        over.as_str(),
        "level",
        "",
        "/a~2",
        "/a~",
        "/a\u{1}b",
        "/a\nb",
    ] {
        assert_eq!(problem_pointer(sent), FIELD_POINTER_PLACEHOLDER, "{sent:?}");
        let (v, text) = rendered(&Refusal::pointer(mgt::MGT_PATCH_PATH_INVALID, sent));
        assert_eq!(
            v["field_errors"][0]["field_id"], FIELD_POINTER_PLACEHOLDER,
            "{text}"
        );
        assert_eq!(
            v["field_errors"][0]["pointer"], FIELD_POINTER_PLACEHOLDER,
            "{text}"
        );
        // the distinctive inputs (a word such as `level` may be in the registry's message)
        if sent.starts_with('/') {
            assert!(
                !text.contains(sent),
                "the refused input is never echoed: {text}"
            );
        }
    }
    // PRESERVE: a member name keeps its rendering
    let (v, text) = rendered(&Refusal::field("release.artifact_digest"));
    assert_eq!(
        v["field_errors"][0]["field_id"], "release.artifact_digest",
        "{text}"
    );
    assert_eq!(
        v["field_errors"][0]["pointer"], "/release/artifact_digest",
        "{text}"
    );
}
