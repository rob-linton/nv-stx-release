//! `agent.recovery.local` (WP-D1-18 slice 1b), end to end through `recovery::socket::respond` over a real host
//! journal, with the policy set through `agent.mgmt.local`: each DENY is paired with the ALLOW on the same fixture.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use nv_stx_auth::realm::Audience;
use nv_stx_auth::session::{
    Assurance, MemSessionStore, NodeLifetimes, PrincipalStanding, RECOVERY_MS, Sessions,
};
use nv_stx_mgmt_api::recovery::{self as rp, b64url_encode};
use nv_stx_telemetry::audit::proto::{AuditEvent, audit_outcome::Outcome};
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{CredentialId, NodeId, PrincipalId, RealmId, RequestId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::bootstrap_store::Journal;
use crate::journal::store::{AUDIT_RECORD, Store};
use crate::mgmt::local::{ClaimHost, Factor};

pub(super) const NODE_BYTES: [u8; 16] = [0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x13];
const KEY: &str = "ik_0123456789ABCDEFGHJKMNPQRS";

pub(super) struct TmpDir(pub(super) PathBuf);
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
        let _ = std::fs::remove_dir_all(crate::journal::store::audit_dir_of(&self.0));
    }
}

pub(super) fn tmp(tag: &str) -> TmpDir {
    static N: AtomicU32 = AtomicU32::new(0);
    let p = std::env::temp_dir().join(format!(
        "nvstx-reclogin-{}-{}-{tag}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    // the store's audit directory is the sibling `<dir>.audit`, outside the directory: cleared too, or a later same-named
    // journal opens read-only beside its orphan audit- files (train evictions, 23 Nov 2026)
    let _ = std::fs::remove_dir_all(&p);
    let _ = std::fs::remove_dir_all(crate::journal::store::audit_dir_of(&p));
    TmpDir(p)
}

pub(super) fn host(d: &Path) -> Arc<ClaimHost> {
    let j: Arc<Mutex<dyn Journal>> =
        Arc::new(Mutex::new(Store::open_settled(d, NODE_BYTES).unwrap()));
    let node = NodeId::from_bytes(NODE_BYTES).unwrap();
    Arc::new(ClaimHost::open(j, node, 1_762_400_000_000).unwrap().0)
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn split(out: Vec<u8>, request: &[u8]) -> (u16, String, String) {
    let text = String::from_utf8(out).unwrap();
    let asked = String::from_utf8_lossy(request);
    let asked = asked.lines().next().unwrap_or("");
    let (head, body) = text
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("not an HTTP answer to {asked:?}: {text:?}"));
    (
        head[9..12].parse().unwrap(),
        head.to_owned(),
        body.to_owned(),
    )
}

/// One request on the recovery socket from a peer of `uid`.
pub(super) fn rec(h: &Arc<ClaimHost>, uid: u32, request: &[u8]) -> (u16, String, String) {
    rt().block_on(async {
        let (mut client, mut server) = tokio::io::duplex(256 * 1024);
        let h2 = Arc::clone(h);
        let server = tokio::spawn(async move {
            crate::recovery::socket::respond(&mut server, uid, &h2).await;
        });
        client.write_all(request).await.unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        server.await.unwrap();
        split(out, request)
    })
}

/// One request on `agent.mgmt.local` from a peer of `uid`.
pub(super) fn local(h: &Arc<ClaimHost>, uid: u32, request: &[u8]) -> (u16, String, String) {
    rt().block_on(async {
        let (mut client, mut server) = tokio::io::duplex(256 * 1024);
        let h2 = Arc::clone(h);
        let server =
            tokio::spawn(async move { crate::mgmt::local::respond(&mut server, uid, &h2).await });
        client.write_all(request).await.unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        server.await.unwrap();
        split(out, request)
    })
}

/// One request on `agent.mgmt` (node authority).
pub(super) fn mgmt(h: &Arc<ClaimHost>, request: &[u8]) -> (u16, String, String) {
    rt().block_on(async {
        let (mut client, mut server) = tokio::io::duplex(256 * 1024);
        let h2 = Arc::clone(h);
        let server = tokio::spawn(async move {
            crate::mgmt::session::respond(
                &mut server,
                vec![4, 127, 0, 0, 1],
                &h2,
                crate::mgmt::session::Authority::Node,
            )
            .await;
        });
        client.write_all(request).await.unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        server.await.unwrap();
        split(out, request)
    })
}

pub(super) fn json(body: &str) -> serde_json::Value {
    serde_json::from_str(body).unwrap()
}

pub(super) fn detail(body: &str) -> String {
    let v = json(body);
    v["detail_code"]
        .as_str()
        .or_else(|| v["code"].as_str())
        .unwrap()
        .to_owned()
}

fn sha(b: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
    <[u8; 32]>::try_from(d.as_ref()).unwrap()
}

pub(super) struct Kp(Ed25519KeyPair);
impl Kp {
    pub(super) fn new() -> Self {
        let rng = SystemRandom::new();
        Self(
            Ed25519KeyPair::from_pkcs8(Ed25519KeyPair::generate_pkcs8(&rng).unwrap().as_ref())
                .unwrap(),
        )
    }
    pub(super) fn pk(&self) -> [u8; 32] {
        <[u8; 32]>::try_from(self.0.public_key().as_ref()).unwrap()
    }
    pub(super) fn key_id(&self) -> String {
        rp::key_id(&sha(&self.pk()))
    }
    /// The signature over the login message for `audience` and the base64url `challenge`, as nv-stxctl builds it
    /// (from `nv_stx_mgmt_api::recovery::login_message`, verified by nv-stx-auth's own framing).
    pub(super) fn sign(&self, audience: &str, challenge: &str) -> String {
        let nonce = <[u8; 32]>::try_from(rp::b64url_decode(challenge).unwrap().as_slice()).unwrap();
        let m = rp::login_message(audience, &nonce, &sha(&self.pk()));
        b64url_encode(self.0.sign(&m).as_ref())
    }
}

fn policy_post(keys: &[[u8; 32]], if_match: Option<u64>) -> Vec<u8> {
    let k: Vec<String> = keys
        .iter()
        .map(|pk| {
            format!(
                r#"{{"alg":"ed25519","public_key":"{}"}}"#,
                b64url_encode(pk)
            )
        })
        .collect();
    let body = format!(r#"{{"keys":[{}]}}"#, k.join(","));
    let im = if_match.map_or(String::new(), |n| format!("if-match: \"{n}\"\r\n"));
    format!(
        "POST /local/v1/recovery/policy HTTP/1.1\r\nhost: localhost\r\nidempotency-key: {KEY}\r\n{im}\
         content-length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

pub(super) fn set_policy(h: &Arc<ClaimHost>, keys: &[[u8; 32]], if_match: Option<u64>) {
    let (s, _, b) = local(h, 0, &policy_post(keys, if_match));
    assert_eq!(s, 200, "{b}");
}

fn post(path: &str, body: &str) -> Vec<u8> {
    format!(
        "POST {path} HTTP/1.1\r\nhost: localhost\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

pub(super) fn get(path: &str, bearer: Option<&str>) -> Vec<u8> {
    let auth = bearer.map_or(String::new(), |t| format!("authorization: Bearer {t}\r\n"));
    format!("GET {path} HTTP/1.1\r\nhost: localhost\r\n{auth}\r\n").into_bytes()
}

/// A challenge for `key_id` taken by a peer of `uid`: the 201's body.
pub(super) fn challenge(h: &Arc<ClaimHost>, uid: u32, key_id: &str) -> serde_json::Value {
    let (s, _, b) = rec(
        h,
        uid,
        &post(
            rp::RECOVERY_CHALLENGES_PATH,
            &format!(r#"{{"key_id":"{key_id}"}}"#),
        ),
    );
    assert_eq!(s, 201, "{b}");
    json(&b)
}

pub(super) fn session_req(key_id: &str, challenge: &str, signature: &str) -> Vec<u8> {
    post(
        rp::RECOVERY_SESSIONS_PATH,
        &format!(r#"{{"key_id":"{key_id}","challenge":"{challenge}","signature":"{signature}"}}"#),
    )
}

/// A whole login of `kp` by a peer of `uid`: the answer.
pub(super) fn login(h: &Arc<ClaimHost>, uid: u32, kp: &Kp) -> (u16, String, String) {
    let c = challenge(h, uid, &kp.key_id());
    let ch = c["challenge"].as_str().unwrap();
    let sig = kp.sign(c["audience"].as_str().unwrap(), ch);
    rec(h, uid, &session_req(&kp.key_id(), ch, &sig))
}

pub(super) fn token(h: &Arc<ClaimHost>, uid: u32, kp: &Kp) -> String {
    let (s, _, b) = login(h, uid, kp);
    assert_eq!(s, 201, "{b}");
    json(&b)["recovery_token"].as_str().unwrap().to_owned()
}

/// Every audit event of the host's journal, in order (read through the host, which holds the store's lock).
pub(super) fn events(h: &Arc<ClaimHost>) -> Vec<AuditEvent> {
    let g = h.recovery.journal().lock().unwrap();
    g.frames()
        .iter()
        .filter(|f| f.record_type == AUDIT_RECORD)
        .map(|f| {
            nv_stx_telemetry::audit::decode(&f.payload)
                .unwrap()
                .event()
                .clone()
        })
        .collect()
}

/// The answer with its request ID replaced, so two refusals can be compared byte for byte.
fn normalized(head: &str, body: &str) -> (String, String) {
    let v: serde_json::Value =
        serde_json::from_str(body).unwrap_or_else(|e| panic!("not JSON ({e}): {head}\n{body:?}"));
    let rq = v["request_id"].as_str().unwrap_or("").to_owned();
    (head.to_owned(), body.replace(&rq, "<rq>"))
}

/// ALLOW: a valid signature gives an `nvx1v_` token whose session reads `GET /v1/recovery` (200, the seven §3.19 rows:
/// status, evidence, bundles, providers, journal rebuild and resume possible, control-state `ERR_FEATURE_PLANNED`), with its `mgt.session.created` record (action 55, the
/// recovery origin bit) and no secret in the journal. DENY: a replayed nonce, a nonce older than 60 s, a nonce for key A used with key B,
/// a nonce of uid 1000 used by uid 1001, an unknown key_id, a signature over another node's audience and one flipped
/// bit each get the one identical 401 `AUZ_LOGIN_FAILED` (identical but for the request ID), with the internal code
/// in the folded audit record only.
#[test]
fn recovery_login_issues_a_session_and_every_refusal_is_one_answer() {
    let d = tmp("login");
    let h = host(&d.0);
    let (a, b) = (Kp::new(), Kp::new());
    set_policy(&h, &[a.pk(), b.pk()], None);
    // ALLOW
    let (s, head, body) = login(&h, 1000, &a);
    assert_eq!(s, 201, "{body}");
    assert!(head.contains("cache-control: no-store"), "{head}");
    let v = json(&body);
    let tok = v["recovery_token"].as_str().unwrap().to_owned();
    assert!(tok.starts_with("nvx1v_"), "{tok}");
    assert_eq!(v["session"]["mechanism"], "recovery_key");
    assert_eq!(v["session"]["assurance"], serde_json::json!(["public_key"]));
    assert_eq!(
        v["session"]["refresh_expires_at"],
        v["session"]["access_expires_at"]
    );
    assert_eq!(v["session"]["principal"]["login"], a.key_id());
    let (s, _, st) = rec(&h, 1000, &get(rp::RECOVERY_PATH, Some(&tok)));
    assert_eq!(s, 200, "{st}");
    let st = json(&st);
    assert_eq!(st["session"]["key_id"], a.key_id());
    assert_eq!(st["policy_generation"], "1");
    assert_eq!(st["journal"]["writable"], true);
    let ops = st["operations"].as_array().unwrap();
    assert_eq!(ops.len(), 7, "{ops:?}");
    for o in ops {
        // slice 2: the evidence row is live beside the status; slice 3: resume too; slice 4: providers; slice 5:
        // bundles; S2.18: journal rebuild; control-state stays planned
        if o["operation"] == "recovery.get"
            || o["operation"] == "recovery.evidence.get"
            || o["operation"] == "recovery.bundles.create"
            || o["operation"] == "recovery.providers.create"
            || o["operation"] == "recovery.journal.rebuild"
            || o["operation"] == "recovery.resume"
        {
            assert_eq!(o["possible"], true);
            assert!(o.get("reason").is_none());
        } else {
            assert_eq!(o["possible"], false, "{o}");
            assert_eq!(o["reason"], "ERR_FEATURE_PLANNED", "{o}");
        }
    }
    let created: Vec<AuditEvent> = events(&h)
        .into_iter()
        .filter(|e| e.kind_code == nv_stx_telemetry::audit::kinds::MGT_SESSION_CREATED)
        .collect();
    assert_eq!(created.len(), 1);
    assert_eq!(created[0].action, 55);
    assert_eq!(created[0].origin_flags, 1 << 1);
    // DENY, each from its own uid so no case is throttled by another
    let aud = format!(
        "nv-stx-recovery:node:{}",
        NodeId::from_bytes(NODE_BYTES).unwrap().to_text()
    );
    let mut answers = Vec::new();
    // a replayed nonce: the first use logs in, the second is refused
    let c = challenge(&h, 1100, &a.key_id());
    let ch = c["challenge"].as_str().unwrap().to_owned();
    let sig = a.sign(&aud, &ch);
    assert_eq!(rec(&h, 1100, &session_req(&a.key_id(), &ch, &sig)).0, 201);
    answers.push((
        "replay",
        rec(&h, 1100, &session_req(&a.key_id(), &ch, &sig)),
    ));
    // older than 60 s on the recovery clock
    let c = challenge(&h, 1200, &a.key_id());
    let ch = c["challenge"].as_str().unwrap().to_owned();
    h.recovery.login.advance(60_001);
    answers.push((
        "expired",
        rec(&h, 1200, &session_req(&a.key_id(), &ch, &a.sign(&aud, &ch))),
    ));
    // issued for key A, used with key B's key_id and signature
    let c = challenge(&h, 1300, &a.key_id());
    let ch = c["challenge"].as_str().unwrap().to_owned();
    answers.push((
        "other key",
        rec(&h, 1300, &session_req(&b.key_id(), &ch, &b.sign(&aud, &ch))),
    ));
    // taken by uid 1000, used by uid 1001
    let c = challenge(&h, 1000, &a.key_id());
    let ch = c["challenge"].as_str().unwrap().to_owned();
    answers.push((
        "other uid",
        rec(&h, 1001, &session_req(&a.key_id(), &ch, &a.sign(&aud, &ch))),
    ));
    // an unknown key: still a 201 challenge, never a session
    let u = Kp::new();
    let c = challenge(&h, 1400, &u.key_id());
    let ch = c["challenge"].as_str().unwrap().to_owned();
    answers.push((
        "unknown key",
        rec(&h, 1400, &session_req(&u.key_id(), &ch, &u.sign(&aud, &ch))),
    ));
    // a signature over another node's audience
    let c = challenge(&h, 1500, &a.key_id());
    let ch = c["challenge"].as_str().unwrap().to_owned();
    let other = a.sign("nv-stx-recovery:node:nd_00000000000000000000000000", &ch);
    answers.push((
        "other audience",
        rec(&h, 1500, &session_req(&a.key_id(), &ch, &other)),
    ));
    // one flipped bit
    let c = challenge(&h, 1600, &a.key_id());
    let ch = c["challenge"].as_str().unwrap().to_owned();
    let mut raw = rp::b64url_decode(&a.sign(&aud, &ch)).unwrap();
    raw[40] ^= 0x04;
    answers.push((
        "flipped bit",
        rec(
            &h,
            1600,
            &session_req(&a.key_id(), &ch, &b64url_encode(&raw)),
        ),
    ));
    let first = normalized(&answers[0].1.1, &answers[0].1.2);
    for (case, (s, head, body)) in &answers {
        assert_eq!(*s, 401, "{case}: {body}");
        assert_eq!(detail(body), "AUZ_LOGIN_FAILED", "{case}: {body}");
        assert_eq!(
            normalized(head, body),
            first,
            "{case}: not the identical answer"
        );
    }
    // the internal code reaches the folded audit record only (each uid's first refusal opens its window)
    let reasons: Vec<String> = events(&h)
        .into_iter()
        .filter(|e| e.kind_code == nv_stx_telemetry::audit::kinds::MGT_SESSION_LOGIN_FAILED)
        .inspect(|e| {
            assert_eq!(e.action, 55);
            assert_eq!(e.origin_flags, 1 << 1);
        })
        .filter_map(|e| match e.outcome.and_then(|o| o.outcome) {
            Some(Outcome::Denied(d)) => Some(d.reason),
            _ => None,
        })
        .collect();
    for want in ["AUZ_REPLAY", "AUZ_TXN_EXPIRED", "AUZ_LOGIN_FAILED"] {
        assert!(reasons.iter().any(|r| r == want), "{want} in {reasons:?}");
    }
    assert!(
        !answers
            .iter()
            .any(|(_, (_, _, b))| b.contains("AUZ_REPLAY") || b.contains("AUZ_TXN_EXPIRED"))
    );
    // SEAM-18 INV-TEL-07: no token or nonce in any record
    let journal: Vec<u8> = h
        .recovery
        .journal()
        .lock()
        .unwrap()
        .frames()
        .iter()
        .flat_map(|f| f.payload.clone())
        .collect();
    assert!(!journal.windows(tok.len()).any(|w| w == tok.as_bytes()));
    let nonce = rp::b64url_decode(&ch).unwrap();
    assert!(!journal.windows(32).any(|w| w == nonce.as_slice()));
}

/// The throttle (SEAM-14 §3.5.1, per (key, uid) only): five bad signatures are 401; the sixth attempt is 429 with
/// Retry-After even with a valid signature, and it consumes no challenge (it never reaches the nonce or the verify).
/// PRESERVE: the same key from another uid still logs in.
#[test]
fn recovery_login_throttles_the_sixth_failure_before_verifying() {
    let d = tmp("throttle");
    let h = host(&d.0);
    // the throttle judged at one instant: the 1-2 s backoff cannot expire between the fifth failure and the sixth
    // attempt however slowly the test runs (a loaded aarch64 builder)
    h.recovery
        .login
        .freeze_throttle_clock(std::time::Instant::now());
    let a = Kp::new();
    set_policy(&h, &[a.pk()], None);
    let aud = Audience::Recovery(NodeId::from_bytes(NODE_BYTES).unwrap()).text();
    for i in 0..5 {
        let c = challenge(&h, 3000, &a.key_id());
        let ch = c["challenge"].as_str().unwrap().to_owned();
        let mut raw = rp::b64url_decode(&a.sign(&aud, &ch)).unwrap();
        raw[33] ^= 1;
        let (s, _, b) = rec(
            &h,
            3000,
            &session_req(&a.key_id(), &ch, &b64url_encode(&raw)),
        );
        assert_eq!(s, 401, "{i}: {b}");
    }
    let c = challenge(&h, 3000, &a.key_id());
    let ch = c["challenge"].as_str().unwrap().to_owned();
    assert_eq!(h.recovery.login.unconsumed(3000), 1);
    let (s, head, b) = rec(&h, 3000, &session_req(&a.key_id(), &ch, &a.sign(&aud, &ch)));
    assert_eq!(s, 429, "{b}");
    assert_eq!(detail(&b), "AUZ_RATE_LIMITED");
    assert!(head.contains("retry-after: "), "{head}");
    assert_eq!(
        h.recovery.login.unconsumed(3000),
        1,
        "the throttled attempt consumed its nonce"
    );
    assert_eq!(login(&h, 3001, &a).0, 201);
}

/// The throttle cannot be flushed (XO-raised HIGH on #1509). DENY: after five failures put key A in backoff for
/// uid 3000, more junk session attempts than the limiter table holds (unparsable key_ids, unknown nonces) add no
/// entry, so A's backoff survives: the throttle still holds A at the frozen instant its failures were recorded at,
/// judged on the limiter's state rather than wall time (the 1-2 s backoff expired during the junk loop on a loaded aarch64
/// builder once, and the old valid-login 429 then answered 201). Before the fix each junk attempt keyed a new entry and
/// the full table evicted A's. ALLOW: A from uid 3001 still logs in.
#[test]
fn junk_session_attempts_never_evict_a_keys_backoff() {
    let d = tmp("flush");
    let h = host(&d.0);
    // the instant A's backoff is armed and judged at: the throttle's clock is frozen there, so how long the junk loop
    // below takes (16,448 attempts; over the 1-2 s backoff on a loaded aarch64 builder) cannot let the backoff expire
    let in_backoff = std::time::Instant::now();
    h.recovery.login.freeze_throttle_clock(in_backoff);
    let a = Kp::new();
    set_policy(&h, &[a.pk()], None);
    let aud = Audience::Recovery(NodeId::from_bytes(NODE_BYTES).unwrap()).text();
    for i in 0..5 {
        let c = challenge(&h, 3000, &a.key_id());
        let ch = c["challenge"].as_str().unwrap().to_owned();
        let mut raw = rp::b64url_decode(&a.sign(&aud, &ch)).unwrap();
        raw[33] ^= 1;
        let (s, _, b) = rec(
            &h,
            3000,
            &session_req(&a.key_id(), &ch, &b64url_encode(&raw)),
        );
        assert_eq!(s, 401, "{i}: {b}");
    }
    assert!(
        h.recovery.login.throttled_at(&a.key_id(), 3000, in_backoff),
        "five failures put A in backoff"
    );
    let rq = RequestId::from_bytes([0x44; 16]).unwrap();
    let junk_nonce = b64url_encode(&[7u8; rp::NONCE_LEN]);
    let junk_sig = b64url_encode(&[0u8; rp::SIGNATURE_LEN]);
    for i in 0..(nv_stx_auth::local::limiter::TABLE_BOUND + 64) {
        let body = serde_json::json!({
            "key_id": format!("junk-{i}"),
            "challenge": junk_nonce,
            "signature": junk_sig,
        })
        .to_string();
        let r = crate::recovery::login::session(&h, 3000, body.as_bytes(), &rq);
        assert!(
            matches!(r, crate::recovery::login::Reply::LoginFailed { .. }),
            "junk attempt {i} was not a plain login failure"
        );
    }
    // A's entry survived the junk: still throttled at the same instant (an evicted entry would answer "not throttled").
    // The route's 429 itself is pinned by recovery_login_throttles_the_sixth_failure_before_verifying.
    assert!(
        h.recovery.login.throttled_at(&a.key_id(), 3000, in_backoff),
        "the junk flushed A's backoff"
    );
    assert_eq!(login(&h, 3001, &a).0, 201);
}

/// The status gate (R3, R7; CT-MGT-33 unit part). DENY, 401 on the recovery socket: no token (as node-root, uid 0),
/// this node's `nvx1a_`, a console-shaped access token, an `nvx1c_` claim secret, and another node's recovery token;
/// the recovery token on `agent.mgmt` is 401 there too. Reserved rows: 401 before authentication, 501 after. ALLOW:
/// this node's recovery session on the recovery socket.
#[test]
fn recovery_status_needs_this_nodes_recovery_session() {
    let d = tmp("gate");
    let h = host(&d.0);
    let a = Kp::new();
    set_policy(&h, &[a.pk()], None);
    let tok = token(&h, 1000, &a);
    let principal = PrincipalId::from_bytes([0x0F; 16]).unwrap();
    let node_token = h
        .issue_session(
            &principal,
            &nv_stx_auth::local::LoginName::new("admin").unwrap(),
            CredentialGeneration::FIRST,
            nv_stx_auth::session::Restriction::None,
            Factor::Password,
        )
        .unwrap()
        .access_token
        .expose()
        .to_owned();
    let console_like = nv_stx_auth::token::issue(nv_stx_auth::token::TokenKind::Access)
        .unwrap()
        .text()
        .to_owned();
    let claim = nv_stx_auth::token::issue_claim_secret()
        .unwrap()
        .text()
        .to_owned();
    let other = NodeId::from_bytes([0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x77]).unwrap();
    let elsewhere = Sessions::new(
        MemSessionStore::default(),
        other,
        [1; 16],
        NodeLifetimes::DEFAULT,
    )
    .issue(
        CredentialId::from_bytes([0x11; 16]).unwrap(),
        principal,
        RealmId::from_bytes([0x22; 16]).unwrap(),
        Audience::Recovery(other),
        Assurance::new(1, 1 << 1).unwrap(),
        PrincipalStanding {
            credential_generation: CredentialGeneration::FIRST,
            policy_generation: 1,
        },
        0,
    )
    .unwrap()
    .access
    .text()
    .to_owned();
    assert!(elsewhere.starts_with("nvx1v_"));
    for (case, bearer) in [
        ("no token (node-root)", None),
        ("node nvx1a_", Some(node_token.as_str())),
        ("console token", Some(console_like.as_str())),
        ("claim secret", Some(claim.as_str())),
        ("another node's recovery token", Some(elsewhere.as_str())),
    ] {
        let (s, head, b) = rec(&h, 0, &get(rp::RECOVERY_PATH, bearer));
        assert_eq!(s, 401, "{case}: {b}");
        assert_eq!(detail(&b), "AUZ_TOKEN_INVALID", "{case}");
        assert!(head.contains("www-authenticate: Bearer"), "{case}");
    }
    // the recovery token on agent.mgmt: no node credential there
    let (s, _, b) = mgmt(&h, &get(rp::RECOVERY_PATH, Some(&tok)));
    assert_eq!(s, 401, "{b}");
    // a node row asked on the recovery socket with the recovery session: another listener's (421)
    let (s, _, b) = rec(&h, 1000, &get("/v1/me", Some(&tok)));
    assert_eq!(s, 421, "{b}");
    assert_eq!(detail(&b), "MGT_AUTHORITY_MISMATCH");
    // the reserved row: 401 before authentication, 501 after (evidence is live since slice 2: evidence_tests; resume
    // since slice 3: resume_tests; providers since slice 4: providers_tests; bundles since slice 5: bundles_tests;
    // journal rebuild since S2.18: journal_rebuild_tests)
    let path = "/v1/recovery/control-state";
    let req = |t: Option<&str>| {
        let auth = t.map_or(String::new(), |t| format!("authorization: Bearer {t}\r\n"));
        format!("POST {path} HTTP/1.1\r\nhost: localhost\r\n{auth}\r\n").into_bytes()
    };
    assert_eq!(rec(&h, 1000, &req(None)).0, 401, "{path}");
    let (s, _, b) = rec(&h, 1000, &req(Some(&tok)));
    assert_eq!(s, 501, "{path}: {b}");
    assert_eq!(detail(&b), "ERR_FEATURE_PLANNED");
    // ALLOW
    assert_eq!(rec(&h, 1000, &get(rp::RECOVERY_PATH, Some(&tok))).0, 200);
}

/// R6 (standing at every use): re-setting the policy ends a session at its next use with `AUZ_SESSION_REVOKED`;
/// removing the session's key gives `AUZ_PRINCIPAL_INACTIVE` (403, its registered kind); ten minutes after login the session is
/// `AUZ_TOKEN_EXPIRED`. Each is paired with a fresh session that still reads the status.
#[test]
fn recovery_sessions_follow_the_policy_and_their_ten_minutes() {
    let d = tmp("standing");
    let h = host(&d.0);
    let (a, b) = (Kp::new(), Kp::new());
    set_policy(&h, &[a.pk(), b.pk()], None);
    let t1 = token(&h, 1000, &a);
    assert_eq!(rec(&h, 1000, &get(rp::RECOVERY_PATH, Some(&t1))).0, 200);
    set_policy(&h, &[a.pk(), b.pk()], Some(1));
    let (s, _, body) = rec(&h, 1000, &get(rp::RECOVERY_PATH, Some(&t1)));
    assert_eq!(
        (s, detail(&body).as_str()),
        (401, "AUZ_SESSION_REVOKED"),
        "{body}"
    );
    let t2 = token(&h, 1000, &a);
    assert_eq!(rec(&h, 1000, &get(rp::RECOVERY_PATH, Some(&t2))).0, 200);
    set_policy(&h, &[b.pk()], Some(2));
    let (s, _, body) = rec(&h, 1000, &get(rp::RECOVERY_PATH, Some(&t2)));
    // AUZ_PRINCIPAL_INACTIVE's registered kind is permission_denied: 403, never an empty answer
    assert_eq!(
        (s, detail(&body).as_str()),
        (403, "AUZ_PRINCIPAL_INACTIVE"),
        "{body}"
    );
    let t3 = token(&h, 1000, &b);
    assert_eq!(rec(&h, 1000, &get(rp::RECOVERY_PATH, Some(&t3))).0, 200);
    h.recovery.login.advance(RECOVERY_MS);
    let (s, _, body) = rec(&h, 1000, &get(rp::RECOVERY_PATH, Some(&t3)));
    assert_eq!(
        (s, detail(&body).as_str()),
        (401, "AUZ_TOKEN_EXPIRED"),
        "{body}"
    );
    assert_eq!(login(&h, 1000, &b).0, 201);
}

/// R1 in the agent: every POST mints a principal for each key without one. A key carried keeps its principal, a key
/// removed and added again gets a new one, and a key from a 1a record (no principal) is refused at login (nv-stx7:
/// never invented there) until the next POST gives it one, after which it logs in.
#[test]
fn recovery_principals_are_minted_by_the_writer_and_never_reused() {
    let d = tmp("principals");
    let (a, b) = (Kp::new(), Kp::new());
    {
        // a record as the 1a agent wrote it: key A without principal_id
        let mut s = Store::open_settled(&d.0, NODE_BYTES).unwrap();
        let p = rp::next_policy(None, &[a.pk()], 0).unwrap();
        assert_eq!(p.keys[0].principal_id, None);
        let bytes = rp::encode_recovery_policy(&p).unwrap();
        Journal::append_local_only(&mut s, &[(rp::RECORD_TYPE, rp::PAYLOAD_VERSION, bytes)])
            .unwrap();
    }
    let h = host(&d.0);
    let (s, _, body) = login(&h, 1000, &a);
    assert_eq!(
        (s, detail(&body).as_str()),
        (401, "AUZ_LOGIN_FAILED"),
        "{body}"
    );
    let principal_of = |h: &Arc<ClaimHost>, kp: &Kp| {
        h.recovery
            .current()
            .unwrap()
            .unwrap()
            .keys
            .iter()
            .find(|k| k.public_key == kp.pk())
            .and_then(|k| k.principal_id)
    };
    set_policy(&h, &[a.pk(), b.pk()], Some(1));
    let pa = principal_of(&h, &a).unwrap();
    let pb = principal_of(&h, &b).unwrap();
    assert_ne!(pa, pb);
    assert_eq!(login(&h, 2000, &a).0, 201);
    // carried: A keeps pa; removed: B
    set_policy(&h, &[a.pk()], Some(2));
    assert_eq!(principal_of(&h, &a), Some(pa));
    // re-added: B gets a new principal, never pb
    set_policy(&h, &[a.pk(), b.pk()], Some(3));
    let pb2 = principal_of(&h, &b).unwrap();
    assert!(pb2 != pb && pb2 != pa);
    // the history folds clean across a restart
    drop(h);
    let h = host(&d.0);
    assert_eq!(principal_of(&h, &b), Some(pb2));
    assert_eq!(login(&h, 2001, &b).0, 201);
}

/// The socket (R2): bound through `bind_unix` at `agent/recovery.sock`, mode 0660, the group it was given; the
/// connection cap keeps a slot for uid 0 when every non-root slot is taken.
#[test]
fn the_recovery_socket_is_0660_for_its_group_and_keeps_a_slot_for_root() {
    let d = tmp("socket");
    let run = d.0.join("run");
    std::fs::create_dir_all(run.join("agent")).unwrap();
    for p in [&run, &run.join("agent")] {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let gid = std::fs::metadata(&run).unwrap().gid();
    let l = crate::recovery::socket::bind(&run, gid).unwrap();
    let meta = std::fs::symlink_metadata(l.path()).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o660);
    assert_eq!(meta.gid(), gid);
    assert_eq!(l.path(), run.join("agent/recovery.sock"));
    let spec = crate::recovery::socket::spec();
    assert_eq!((spec.id.0, spec.name), (0x0003, "agent.recovery.local"));
    let mut g = crate::mgmt::local::Gate::default();
    for i in 0..15u32 {
        assert!(g.admit(1000 + i / 4 * 100 + i % 4), "{i}");
    }
    assert!(!g.admit(9999), "non-root slots are full");
    assert!(g.admit(0), "uid 0 keeps its slot");
}
