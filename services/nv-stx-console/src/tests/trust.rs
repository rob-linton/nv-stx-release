//! WP-D3-29 task 4, `S/trust` on the console (nv-stx3's SEAM-23/SEAM-17 owner rulings D329t-R1..R6, 8 November 2026),
//! end to end over loopback TLS, plus the store record and the freshness rule. Every DENY is paired with an ALLOW of the
//! same route:
//!
//! - authz: a `console.read-only` GET and PUT are the action gate's `AUZ_DENIED` with nothing written; `console.admin`
//!   GET and PUT are served.
//! - revision: no policy is generation 0 (`ETag: "0"`, `policy: null`); a PUT without `If-Match` is 428, a stale or
//!   replayed one 412, a generation not above the current one `DEP_ROLLBACK_REFUSED`, a class change the field problem
//!   `policy_class`, each writing nothing.
//! - role: a production console refuses `fixture` and takes `pre-release`; a pdk console takes `fixture`.
//! - validation: a body `TrustPolicy::from_json` refuses is the field problem `policy`, nothing written.
//! - durability: a reopened store gives the same view; a damaged record, or one whose bytes no longer parse, fails the
//!   open.
//! - audit: exactly one `con.trust.changed` per accepted PUT, never the policy bytes.
//! - freshness (F3 of #2150): a changed `freshness` block needs a timestamp signed by a stored root that equals it,
//!   at a higher sequence, and `trust_synced_at` is its `issued_at_s`. The test policies list one root, a key derived
//!   from a fixed label ([`test_root`]), so nothing secret is involved.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use nv_stx_auth::local::PasswordPolicy;
use nv_stx_journal::frame::{self, Decoded, FLAG_BATCH_END, FLAG_BATCH_START, Frame};
use nv_stx_mgmt_api::meta::Rfc3339Millis;
use nv_stx_package::trust::TrustPolicy;
use nv_stx_types::id::PrincipalId;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::enroll::val;
use super::{PASSWORD, ask, client, code, login};
use crate::api::Console;
use crate::api::trust::AUDIT_TRUST_CHANGED;
use crate::store::tests::scratch;
use crate::store::trust::{StoredTrust, freshness, hex, sha256};
use crate::store::{
    ConsoleRole, ConsoleStore, ConsoleStoreError, JOURNAL_FILE, REC_TRUST_POLICY, ROLE_PDK,
    ROLE_PRODUCTION,
};
use crate::{TLS_CERT_FILE, init_with_role, prepare};

const TRUST: &str = "/v1/system/trust";

/// The key ID of the test trust root [`test_root`] that [`policy`] lists.
pub(super) const TEST_ROOT_ID: &str = "test-trust-root-1";

/// An Ed25519 key derived from the fixed `label` (a test key; nothing secret).
fn test_key(label: &[u8]) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&sha256(label)).unwrap()
}

/// The test trust root: [`policy`]'s one root, which signs its trust timestamps.
pub(super) fn test_root() -> Ed25519KeyPair {
    test_key(b"console trust test root")
}

/// A `trust-policy.v1` Ed25519 key entry for `kp` under `key_id`.
fn ed25519_entry(key_id: &str, kp: &Ed25519KeyPair) -> serde_json::Value {
    let pk = kp.public_key().as_ref();
    serde_json::json!({
        "key_id": key_id,
        "alg": "ed25519",
        "public_key": nv_stx_package::dsse::b64_encode(pk),
        "fingerprint": format!("sha256:{}", hex(&sha256(pk))),
    })
}

/// The fixture policy `policy-pre-release-empty.json` with `policy_class` and `generation` set, and the test root
/// [`TEST_ROOT_ID`] as its one root.
pub(super) fn policy(class: &str, generation: u64) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/formats/fixtures/artifact/policy-pre-release-empty.json");
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    v["policy_class"] = serde_json::json!(class);
    v["generation"] = serde_json::json!(generation);
    v["roots"] = serde_json::json!([ed25519_entry(TEST_ROOT_ID, &test_root())]);
    serde_json::to_vec(&v).unwrap()
}

/// The `X-Nv-Stx-Trust-Timestamp` value (unpadded base64url of the DSSE envelope JSON) of a trust timestamp whose body
/// is the policy `freshness` block `freshness`, signed as `keyid` by `sign` (over the PAE).
pub(super) fn timestamp_by(
    freshness: &serde_json::Value,
    keyid: &str,
    sign: impl FnOnce(&[u8]) -> Vec<u8>,
) -> String {
    use nv_stx_package::dsse::{b64_encode, pae};
    use nv_stx_package::trust::{TRUST_TIMESTAMP_SCHEMA, TRUST_TIMESTAMP_TYPE};
    let mut ts = freshness.clone();
    ts["schema"] = serde_json::json!(TRUST_TIMESTAMP_SCHEMA);
    let body = serde_json::to_vec(&ts).unwrap();
    let sig = sign(&pae(TRUST_TIMESTAMP_TYPE, &body));
    let env = serde_json::json!({
        "payloadType": TRUST_TIMESTAMP_TYPE,
        "payload": b64_encode(&body),
        "signatures": [{"keyid": keyid, "sig": b64_encode(&sig)}],
    });
    nv_stx_mgmt_api::recovery::b64url_encode(&serde_json::to_vec(&env).unwrap())
}

/// The timestamp of `body`'s own `freshness` block, signed by the test root.
pub(super) fn timestamp_of(body: &[u8]) -> String {
    let v: serde_json::Value = serde_json::from_slice(body).unwrap();
    timestamp_by(&v["freshness"], TEST_ROOT_ID, |m| {
        test_root().sign(m).as_ref().to_vec()
    })
}

pub(super) fn put(token: &str, if_match: Option<&str>, body: &[u8]) -> String {
    put_with(token, if_match, None, body)
}

/// [`put`] with the trust timestamp `ts` in `X-Nv-Stx-Trust-Timestamp`.
pub(super) fn put_ts(token: &str, if_match: Option<&str>, ts: &str, body: &[u8]) -> String {
    put_with(token, if_match, Some(ts), body)
}

/// [`put`] of `body` with its own freshness signed by the test root.
pub(super) fn put_signed(token: &str, if_match: Option<&str>, body: &[u8]) -> String {
    put_ts(token, if_match, &timestamp_of(body), body)
}

fn put_with(token: &str, if_match: Option<&str>, ts: Option<&str>, body: &[u8]) -> String {
    let im = if_match.map_or_else(String::new, |m| format!("if-match: {m}\r\n"));
    let ts = ts.map_or_else(String::new, |t| {
        format!("x-nv-stx-trust-timestamp: {t}\r\n")
    });
    format!(
        "PUT {TRUST} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\n{im}{ts}\
         content-type: application/json\r\ncontent-length: {}\r\n\r\n{}",
        body.len(),
        String::from_utf8_lossy(body)
    )
}

pub(super) fn get(token: &str) -> String {
    format!("GET {TRUST} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\n\r\n")
}

/// A console of `role` serving over loopback, with its first administrator's session.
pub(super) struct Bed {
    pub(super) dir: PathBuf,
    addr: SocketAddr,
    console: Arc<Console>,
    principal: PrincipalId,
    http: tokio_rustls::TlsConnector,
    pub(super) token: String,
    server: tokio::task::JoinHandle<()>,
}

/// One answer: the status, the lowercased head and the body.
pub(super) struct Got {
    pub(super) status: u16,
    head: String,
    pub(super) body: String,
}

impl Got {
    fn etag(&self) -> Option<&str> {
        self.head
            .split("\r\n")
            .find_map(|h| h.strip_prefix("etag: "))
    }
}

impl Bed {
    pub(super) async fn new(tag: &str, role: u8) -> Self {
        let dir = scratch(tag);
        let (_, principal) = init_with_role(
            &dir,
            "root-admin",
            PASSWORD.as_bytes(),
            PasswordPolicy::FLOOR,
            role,
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (console, cfg) = prepare(&dir, addr, None, PasswordPolicy::FLOOR).unwrap();
        let server = tokio::spawn(crate::api::serve(
            listener,
            tokio_rustls::TlsAcceptor::from(cfg),
            Arc::clone(&console),
        ));
        let http = client(
            &std::fs::read(dir.join(TLS_CERT_FILE)).unwrap(),
            &[&rustls::version::TLS13],
        );
        let (st, body) = ask(&http, addr, login("root-admin", PASSWORD))
            .await
            .unwrap();
        assert_eq!(st, 201, "{body}");
        let token = val(&body)["access_token"].as_str().unwrap().to_owned();
        Self {
            dir,
            addr,
            console,
            principal,
            http,
            token,
            server,
        }
    }

    pub(super) async fn ask(&self, req: String) -> Got {
        let tcp = tokio::net::TcpStream::connect(self.addr).await.unwrap();
        let mut tls = self
            .http
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        tls.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        let _ = tls.read_to_end(&mut out).await;
        let text = String::from_utf8(out).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        Got {
            status: head.get(9..12).unwrap().parse().unwrap(),
            head: head.to_ascii_lowercase(),
            body: body.to_owned(),
        }
    }

    /// The trust audit records written so far.
    fn trust_audits(&self) -> Vec<crate::store::AuditRecord> {
        self.console
            .store()
            .read(|e| {
                e.audit
                    .iter()
                    .filter(|a| a.kind == AUDIT_TRUST_CHANGED)
                    .cloned()
                    .collect()
            })
            .unwrap()
    }

    /// The stored generation (0: none) and the audit count: what "writes nothing" compares.
    pub(super) fn written(&self) -> (u64, usize) {
        let g = self
            .console
            .store()
            .trust()
            .unwrap()
            .map_or(0, |t| t.generation);
        (g, self.trust_audits().len())
    }

    pub(super) fn end(self) {
        self.server.abort();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub(super) fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

/// The single field error's `field_id` of a field problem.
pub(super) fn field(body: &str) -> String {
    let v = val(body);
    let fe = v["field_errors"].as_array().unwrap();
    assert_eq!(fe.len(), 1, "{body}");
    fe[0]["field_id"].as_str().unwrap().to_owned()
}

#[test]
fn a_read_only_administrator_is_refused_trust_and_console_admin_is_served() {
    rt().block_on(async {
        let bed = Bed::new("trust-authz", ROLE_PRODUCTION).await;
        let t = bed.token.clone();
        // ALLOW: console.admin reads (no policy yet) and replaces it
        let g = bed.ask(get(&t)).await;
        assert_eq!(g.status, 200, "{}", g.body);
        let first = policy("pre-release", 1);
        let p = bed.ask(put_signed(&t, Some("\"0\""), &first)).await;
        assert_eq!(p.status, 200, "{}", p.body);
        assert_eq!(bed.written(), (1, 1));
        // DENY: the same session as console.read-only: GET and PUT are the action gate's refusal, nothing written
        bed.console
            .store()
            .set_role(bed.principal, ConsoleRole::ReadOnly)
            .unwrap();
        let g = bed.ask(get(&t)).await;
        assert_eq!((g.status, code(&g.body).as_str()), (403, "AUZ_DENIED"));
        assert!(!g.body.contains("nv-stx.trust-policy.v1"), "{}", g.body);
        let p = bed
            .ask(put(&t, Some("\"1\""), &policy("pre-release", 2)))
            .await;
        assert_eq!((p.status, code(&p.body).as_str()), (403, "AUZ_DENIED"));
        assert_eq!(bed.written(), (1, 1));
        // ALLOW again: promoted back, the next PUT is served
        bed.console
            .store()
            .set_role(bed.principal, ConsoleRole::Admin)
            .unwrap();
        let p = bed
            .ask(put(&t, Some("\"1\""), &policy("pre-release", 2)))
            .await;
        assert_eq!(p.status, 200, "{}", p.body);
        assert_eq!(bed.written(), (2, 2));
        bed.end();
    });
}

#[test]
fn the_revision_is_the_generation_and_every_refusal_writes_nothing() {
    rt().block_on(async {
        let bed = Bed::new("trust-rev", ROLE_PRODUCTION).await;
        let t = bed.token.clone();
        // no policy: generation 0, ETag "0", policy null
        let g = bed.ask(get(&t)).await;
        assert_eq!(g.status, 200);
        assert_eq!(g.etag(), Some("\"0\""));
        assert_eq!(val(&g.body), serde_json::json!({"generation": "0", "policy": null}));
        let p1 = policy("pre-release", 3);
        // DENY: no If-Match is 428; a stale or a repeated one is 412; nothing written
        let r = bed.ask(put(&t, None, &p1)).await;
        assert_eq!(
            (r.status, code(&r.body).as_str()),
            (428, "ERR_PRECONDITION_REQUIRED")
        );
        for stale in ["\"1\"", "0", "\"r0\"", "*"] {
            let r = bed.ask(put(&t, Some(stale), &p1)).await;
            assert_eq!(
                (r.status, code(&r.body).as_str()),
                (412, "ERR_REVISION_CONFLICT"),
                "{stale}"
            );
        }
        let twice = format!(
            "PUT {TRUST} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {t}\r\nif-match: \"0\"\r\n\
             if-match: \"0\"\r\ncontent-length: {}\r\n\r\n{}",
            p1.len(),
            String::from_utf8_lossy(&p1)
        );
        let r = bed.ask(twice).await;
        assert_eq!((r.status, code(&r.body).as_str()), (412, "ERR_REVISION_CONFLICT"));
        assert_eq!(bed.written(), (0, 0));
        // ALLOW: the first PUT with "0" (and its timestamp) is 200 at generation 3, the stored bytes verbatim
        let r = bed.ask(put_signed(&t, Some("\"0\""), &p1)).await;
        assert_eq!(r.status, 200, "{}", r.body);
        assert_eq!(r.etag(), Some("\"3\""));
        let v = val(&r.body);
        assert_eq!(v["generation"], "3");
        assert_eq!(v["policy_class"], "pre-release");
        assert_eq!(v["policy_sha256"], hex(&sha256(&p1)).as_str());
        assert_eq!(v["freshness_max_age_s"], 86_400);
        assert!(v["trust_synced_at"].is_string() && v["stale_after"].is_string());
        assert!(v["fresh"].is_boolean());
        assert!(r.body.ends_with(&format!(",\"policy\":{}}}", String::from_utf8_lossy(&p1))));
        assert_eq!(bed.written(), (3, 1));
        // the GET answers the same view and tag
        let g = bed.ask(get(&t)).await;
        assert_eq!((g.status, g.etag()), (200, Some("\"3\"")));
        assert_eq!(val(&g.body), v);
        // DENY: the same PUT replayed (no Idempotency-Key) is 412
        let r = bed.ask(put(&t, Some("\"0\""), &p1)).await;
        assert_eq!((r.status, code(&r.body).as_str()), (412, "ERR_REVISION_CONFLICT"));
        // DENY: a generation at or below the current one is DEP_ROLLBACK_REFUSED
        for g in [3, 2] {
            let r = bed.ask(put(&t, Some("\"3\""), &policy("pre-release", g))).await;
            assert_eq!(
                (r.status, code(&r.body).as_str()),
                (403, "DEP_ROLLBACK_REFUSED"),
                "generation {g}: {}",
                r.body
            );
        }
        // DENY: a class change is the field problem policy_class
        let r = bed.ask(put(&t, Some("\"3\""), &policy("production", 4))).await;
        assert_eq!(code(&r.body), "MGT_FIELD_INVALID", "{}", r.body);
        assert_eq!(field(&r.body), "policy_class");
        assert!(r.head.contains("content-type: application/problem+json"));
        assert_eq!(bed.written(), (3, 1));
        // ALLOW: the next generation of the same class
        let r = bed.ask(put(&t, Some("\"3\""), &policy("pre-release", 4))).await;
        assert_eq!((r.status, r.etag()), (200, Some("\"4\"")), "{}", r.body);
        assert_eq!(bed.written(), (4, 2));
        bed.end();
    });
}

#[test]
fn a_production_console_refuses_the_fixture_class_and_a_pdk_console_takes_it() {
    rt().block_on(async {
        // DENY on production: fixture is the field problem policy_class, nothing written
        let prod = Bed::new("trust-prod", ROLE_PRODUCTION).await;
        let r = prod
            .ask(put(&prod.token, Some("\"0\""), &policy("fixture", 1)))
            .await;
        assert_eq!(code(&r.body), "MGT_FIELD_INVALID", "{}", r.body);
        assert_eq!(field(&r.body), "policy_class");
        assert_eq!(prod.written(), (0, 0));
        // ALLOW on production: pre-release
        let r = prod
            .ask(put_signed(
                &prod.token,
                Some("\"0\""),
                &policy("pre-release", 1),
            ))
            .await;
        assert_eq!(r.status, 200, "{}", r.body);
        prod.end();
        // ALLOW on pdk: fixture
        let pdk = Bed::new("trust-pdk", ROLE_PDK).await;
        let r = pdk
            .ask(put_signed(&pdk.token, Some("\"0\""), &policy("fixture", 1)))
            .await;
        assert_eq!(r.status, 200, "{}", r.body);
        assert_eq!(val(&r.body)["policy_class"], "fixture");
        assert_eq!(pdk.written(), (1, 1));
        pdk.end();
    });
}

#[test]
fn an_invalid_policy_is_the_field_problem_policy_and_writes_nothing() {
    rt().block_on(async {
        let bed = Bed::new("trust-invalid", ROLE_PRODUCTION).await;
        let mut wrong_schema: serde_json::Value =
            serde_json::from_slice(&policy("pre-release", 1)).unwrap();
        wrong_schema["schema"] = serde_json::json!("nv-stx.trust-policy.v2");
        let mut gen0: serde_json::Value =
            serde_json::from_slice(&policy("pre-release", 1)).unwrap();
        gen0["generation"] = serde_json::json!(0);
        for bad in [
            b"{\"x\":1}".to_vec(),
            b"not json".to_vec(),
            serde_json::to_vec(&wrong_schema).unwrap(),
            serde_json::to_vec(&gen0).unwrap(),
        ] {
            let r = bed.ask(put(&bed.token, Some("\"0\""), &bad)).await;
            assert_eq!(code(&r.body), "MGT_FIELD_INVALID", "{}", r.body);
            assert_eq!(field(&r.body), "policy");
        }
        assert_eq!(bed.written(), (0, 0));
        // ALLOW: the valid policy beside them
        let r = bed
            .ask(put_signed(
                &bed.token,
                Some("\"0\""),
                &policy("pre-release", 1),
            ))
            .await;
        assert_eq!(r.status, 200, "{}", r.body);
        bed.end();
    });
}

#[test]
fn each_accepted_put_writes_one_trust_audit_record_without_the_policy() {
    rt().block_on(async {
        let bed = Bed::new("trust-audit", ROLE_PRODUCTION).await;
        let (p1, p2) = (policy("pre-release", 1), policy("pre-release", 2));
        assert_eq!(
            bed.ask(put_signed(&bed.token, Some("\"0\""), &p1))
                .await
                .status,
            200
        );
        // a refused PUT adds no record
        assert_eq!(bed.ask(put(&bed.token, Some("\"0\""), &p2)).await.status, 412);
        assert_eq!(bed.ask(put(&bed.token, Some("\"1\""), &p2)).await.status, 200);
        let audits = bed.trust_audits();
        assert_eq!(audits.len(), 2);
        let actor = bed.principal.to_text();
        for (a, (from, to, bytes)) in audits.iter().zip([(0, 1, &p1), (1, 2, &p2)]) {
            assert_eq!(a.principal.as_deref(), Some(actor.as_str()));
            assert_eq!(a.action, Some(28));
            assert_eq!(
                a.outcome,
                format!(
                    "from_generation={from};to_generation={to};policy_class=pre-release;policy_sha256={}",
                    hex(&sha256(bytes))
                )
            );
            let all = serde_json::to_string(a).unwrap();
            for leak in [
                "trust-policy.v1",
                "anti_rollback",
                &nv_stx_package::dsse::b64_encode(bytes),
            ] {
                assert!(!all.contains(leak), "{leak} in {all}");
            }
        }
        bed.end();
    });
}

/// The last frame's sequence number in `dir`'s journal.
fn last_seq(dir: &Path) -> u64 {
    let bytes = std::fs::read(dir.join(JOURNAL_FILE)).unwrap();
    let (mut at, mut seq) = (0, 0);
    while at < bytes.len() {
        let Decoded::Ok(f, len) = frame::decode(&bytes[at..]) else {
            panic!("journal frame");
        };
        seq = f.seq;
        at += len;
    }
    seq
}

/// Appends one single-frame `0xC010` batch with `payload` to `dir`'s journal.
pub(super) fn append_trust(dir: &Path, payload: Vec<u8>) {
    use std::io::Write as _;
    let bytes = Frame {
        flags: FLAG_BATCH_START | FLAG_BATCH_END,
        seq: last_seq(dir) + 1,
        record_type: REC_TRUST_POLICY,
        payload_version: 1,
        payload,
    }
    .encode()
    .unwrap();
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(dir.join(JOURNAL_FILE))
        .unwrap();
    f.write_all(&bytes).unwrap();
    f.sync_data().unwrap();
}

#[test]
fn a_reopened_store_keeps_the_policy_and_a_damaged_record_fails_the_open() {
    rt().block_on(async {
        let bed = Bed::new("trust-durable", ROLE_PRODUCTION).await;
        let p = policy("pre-release", 5);
        let r = bed.ask(put_signed(&bed.token, Some("\"0\""), &p)).await;
        assert_eq!(r.status, 200, "{}", r.body);
        let before = bed.console.store().trust().unwrap().unwrap();
        let dir = bed.dir.clone();
        bed.server.abort();
        // ALLOW: the reopened store has the same record (bytes, digest, generation, sync time)
        let again = ConsoleStore::open(&dir).unwrap().trust().unwrap().unwrap();
        assert_eq!(again.bytes, p);
        assert_eq!(
            (again.generation, again.policy_sha256, again.synced_at_ms),
            (before.generation, before.policy_sha256, before.synced_at_ms)
        );
        // ... and serves the same view through a new console
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (console, cfg) = prepare(&dir, addr, None, PasswordPolicy::FLOOR).unwrap();
        let server = tokio::spawn(crate::api::serve(
            listener,
            tokio_rustls::TlsAcceptor::from(cfg),
            console,
        ));
        let http = client(
            &std::fs::read(dir.join(TLS_CERT_FILE)).unwrap(),
            &[&rustls::version::TLS13],
        );
        let (_, body) = ask(&http, addr, login("root-admin", PASSWORD))
            .await
            .unwrap();
        let token = val(&body)["access_token"].as_str().unwrap().to_owned();
        let (st, body) = ask(&http, addr, get(&token)).await.unwrap();
        assert_eq!(st, 200, "{body}");
        let mut want = val(&r.body);
        let mut got = val(&body);
        // `fresh` is read at each request; everything else is stored
        want.as_object_mut().unwrap().remove("fresh");
        got.as_object_mut().unwrap().remove("fresh");
        assert_eq!(got, want);
        server.abort();
        // DENY: a record that is not the payload, one whose digest disagrees, and one whose bytes no longer parse
        let ok = StoredTrust::new(p.clone(), TrustPolicy::from_json(&p).unwrap(), 7)
            .encode()
            .unwrap();
        let mut wrong_digest: serde_json::Value = serde_json::from_slice(&ok).unwrap();
        wrong_digest["policy_sha256"] = serde_json::json!(hex(&[0u8; 32]));
        let unparsable = b"{\"x\":1}";
        let not_a_policy = serde_json::json!({
            "generation": 6,
            "synced_at_ms": 7,
            "policy_sha256": hex(&sha256(unparsable)),
            "policy_b64": nv_stx_package::dsse::b64_encode(unparsable),
        });
        let mut wrong_generation: serde_json::Value = serde_json::from_slice(&ok).unwrap();
        wrong_generation["generation"] = serde_json::json!(6);
        for bad in [
            b"{".to_vec(),
            serde_json::to_vec(&wrong_digest).unwrap(),
            serde_json::to_vec(&not_a_policy).unwrap(),
            serde_json::to_vec(&wrong_generation).unwrap(),
        ] {
            let copy = scratch("trust-damaged");
            std::fs::copy(dir.join(JOURNAL_FILE), copy.join(JOURNAL_FILE)).unwrap();
            append_trust(&copy, bad);
            assert!(
                matches!(
                    ConsoleStore::open(&copy),
                    Err(ConsoleStoreError::Damaged("trust policy record"))
                ),
                "opened"
            );
            let _ = std::fs::remove_dir_all(&copy);
        }
        // ALLOW: the well-formed record appended the same way opens, and it replaces the earlier one
        append_trust(&dir, ok);
        let t = ConsoleStore::open(&dir).unwrap().trust().unwrap().unwrap();
        assert_eq!((t.generation, t.synced_at_ms), (5, 7));
        let _ = std::fs::remove_dir_all(&dir);
    });
}

#[test]
fn freshness_is_the_earlier_of_the_age_bound_and_the_policy_expiry() {
    // the fixture policy: freshness_max_age_s 86400, expires_at_s 1794096000
    let p = policy("pre-release", 1);
    let at = |synced_at_ms| {
        StoredTrust::new(p.clone(), TrustPolicy::from_json(&p).unwrap(), synced_at_ms)
    };
    let expiry_ms = 1_794_096_000_000u64;
    let day_ms = 86_400_000u64;
    // the age bound is the earlier one
    let t = at(expiry_ms - 10 * day_ms);
    let age_bound = expiry_ms - 9 * day_ms;
    let f = freshness(&t, expiry_ms - 10 * day_ms + 1);
    assert!(f.fresh);
    assert_eq!(f.stale_after_ms, age_bound);
    // synced too long ago, with the policy itself unexpired
    assert!(!freshness(&t, age_bound + 1).fresh);
    // boundaries: fresh strictly before, stale at the instant
    assert!(freshness(&t, age_bound - 1).fresh);
    assert!(!freshness(&t, age_bound).fresh);
    // the policy expiry is the earlier one: synced an hour ago, but expired
    let t = at(expiry_ms - 3_600_000);
    let f = freshness(&t, expiry_ms - 1);
    assert!(f.fresh);
    assert_eq!(f.stale_after_ms, expiry_ms);
    assert!(!freshness(&t, expiry_ms).fresh);
    assert!(!freshness(&t, expiry_ms + 1).fresh);
}

/// The fixture policy's `freshness.issued_at_s`.
const FIXTURE_ISSUED_AT_S: u64 = 1_793_487_600;

/// [`policy`] (`pre-release`) at `generation` with its `freshness` block changed by `edit`.
fn with_freshness(generation: u64, edit: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
    let mut v: serde_json::Value =
        serde_json::from_slice(&policy("pre-release", generation)).unwrap();
    edit(&mut v["freshness"]);
    serde_json::to_vec(&v).unwrap()
}

/// The `freshness` block of `body`.
fn freshness_of(body: &[u8]) -> serde_json::Value {
    serde_json::from_slice::<serde_json::Value>(body).unwrap()["freshness"].clone()
}

/// A revoked artifact digest for the edits.
fn revoked() -> String {
    format!("sha256:{}", "ab".repeat(32))
}

/// The view's `trust_synced_at` for a timestamp issued at `issued_at_s`.
fn synced_at(issued_at_s: u64) -> serde_json::Value {
    serde_json::to_value(Rfc3339Millis::from_unix_millis(issued_at_s * 1000).unwrap()).unwrap()
}

/// A production console with generation 1 of [`policy`] stored through a signed PUT.
async fn stored(tag: &str) -> Bed {
    let bed = Bed::new(tag, ROLE_PRODUCTION).await;
    let r = bed
        .ask(put_signed(
            &bed.token,
            Some("\"0\""),
            &policy("pre-release", 1),
        ))
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(bed.written(), (1, 1));
    bed
}

/// Asserts `r` is the field problem `freshness`, and that the stored policy is still generation 1 on a GET.
async fn refused_freshness(bed: &Bed, r: &Got) {
    assert_eq!(
        (r.status, code(&r.body).as_str()),
        (422, "MGT_FIELD_INVALID"),
        "{}",
        r.body
    );
    assert_eq!(field(&r.body), "freshness");
    assert_eq!(bed.written(), (1, 1), "nothing written");
    let g = bed.ask(get(&bed.token)).await;
    assert_eq!((g.status, g.etag()), (200, Some("\"1\"")));
    assert_eq!(val(&g.body)["generation"], "1");
}

#[test]
fn a_hand_edited_freshness_block_without_a_timestamp_is_refused() {
    rt().block_on(async {
        let bed = stored("trust-ts-forged").await;
        // DENY (F3): the sequence bumped by hand and a revoked digest added, no X-Nv-Stx-Trust-Timestamp
        let forged = with_freshness(2, |f| {
            f["sequence"] = serde_json::json!(2);
            f["revoked_digests"] = serde_json::json!([revoked()]);
        });
        let r = bed.ask(put(&bed.token, Some("\"1\""), &forged)).await;
        refused_freshness(&bed, &r).await;
        // the problem names the field and never echoes the block
        assert!(!r.body.contains(&revoked()), "{}", r.body);
        // DENY: the same with an undecodable and a repeated header
        for ts in ["not base64url!", "eyJ9="] {
            let r = bed
                .ask(put_ts(&bed.token, Some("\"1\""), ts, &forged))
                .await;
            refused_freshness(&bed, &r).await;
        }
        let good = timestamp_of(&forged);
        let twice = put_ts(&bed.token, Some("\"1\""), &good, &forged).replacen(
            "x-nv-stx-trust-timestamp:",
            &format!("x-nv-stx-trust-timestamp: {good}\r\nx-nv-stx-trust-timestamp:"),
            1,
        );
        let r = bed.ask(twice).await;
        refused_freshness(&bed, &r).await;
        bed.end();
    });
}

#[test]
fn a_valid_timestamp_whose_body_differs_from_the_policy_freshness_is_refused() {
    rt().block_on(async {
        let bed = stored("trust-ts-mismatch").await;
        let signed = with_freshness(2, |f| f["sequence"] = serde_json::json!(2));
        // DENY: the root signed sequence 2 with no revocation; the body adds a revoked digest under it
        let body = with_freshness(2, |f| {
            f["sequence"] = serde_json::json!(2);
            f["revoked_digests"] = serde_json::json!([revoked()]);
        });
        let r = bed
            .ask(put_ts(
                &bed.token,
                Some("\"1\""),
                &timestamp_of(&signed),
                &body,
            ))
            .await;
        refused_freshness(&bed, &r).await;
        bed.end();
    });
}

#[test]
fn a_timestamp_signed_by_a_key_that_is_not_a_stored_root_is_refused() {
    rt().block_on(async {
        let bed = stored("trust-ts-notroot").await;
        let other = test_key(b"console trust test, not a root");
        // the next policy lists the other key as its root too: the STORED roots are what verifies it
        let mut v: serde_json::Value = serde_json::from_slice(&with_freshness(2, |f| {
            f["sequence"] = serde_json::json!(2);
        }))
        .unwrap();
        v["roots"] = serde_json::json!([ed25519_entry("other-root-1", &other)]);
        let body = serde_json::to_vec(&v).unwrap();
        // DENY: signed by the other key, under its own key ID and under the stored root's
        for keyid in ["other-root-1", TEST_ROOT_ID] {
            let ts = timestamp_by(&freshness_of(&body), keyid, |m| {
                other.sign(m).as_ref().to_vec()
            });
            let r = bed.ask(put_ts(&bed.token, Some("\"1\""), &ts, &body)).await;
            refused_freshness(&bed, &r).await;
        }
        bed.end();
    });
}

#[test]
fn a_replayed_sequence_with_a_changed_freshness_is_rollback_refused() {
    rt().block_on(async {
        let bed = stored("trust-ts-replay").await;
        // DENY: the stored sequence 1, re-signed by the root over a changed block
        let body = with_freshness(2, |f| {
            f["revoked_digests"] = serde_json::json!([revoked()]);
        });
        let r = bed
            .ask(put_ts(
                &bed.token,
                Some("\"1\""),
                &timestamp_of(&body),
                &body,
            ))
            .await;
        assert_eq!(
            (r.status, code(&r.body).as_str()),
            (403, "DEP_ROLLBACK_REFUSED"),
            "{}",
            r.body
        );
        assert_eq!(bed.written(), (1, 1));
        bed.end();
    });
}

#[test]
fn the_pre_release_anchor_with_its_shipped_timestamp_is_taken_and_synced_at_its_issue_time() {
    rt().block_on(async {
        let bed = Bed::new("trust-ts-anchor", ROLE_PRODUCTION).await;
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/trust");
        let anchor = std::fs::read(root.join("pre-release.trust-policy.json")).unwrap();
        let envelope = std::fs::read(root.join("pre-release-trust-timestamp-1.dsse.json")).unwrap();
        let ts = nv_stx_mgmt_api::recovery::b64url_encode(&envelope);
        // ALLOW: the first PUT of the operator anchor with its timestamp-1 envelope
        let r = bed
            .ask(put_ts(&bed.token, Some("\"0\""), &ts, &anchor))
            .await;
        assert_eq!(r.status, 200, "{}", r.body);
        let issued = TrustPolicy::from_json(&anchor)
            .unwrap()
            .freshness
            .issued_at_s;
        assert_eq!(val(&r.body)["trust_synced_at"], synced_at(issued));
        let t = bed.console.store().trust().unwrap().unwrap();
        assert_eq!(t.synced_at_ms, issued * 1000);
        assert_eq!(t.bytes, anchor);
        bed.end();
    });
}

#[test]
fn a_later_timestamp_signed_by_the_stored_root_at_a_higher_sequence_is_taken() {
    rt().block_on(async {
        let bed = stored("trust-ts-next").await;
        let issued = FIXTURE_ISSUED_AT_S + 86_400;
        let next = |generation: u64, issued_at_s: u64| {
            with_freshness(generation, |f| {
                f["sequence"] = serde_json::json!(2);
                f["issued_at_s"] = serde_json::json!(issued_at_s);
                f["expires_at_s"] = serde_json::json!(issued_at_s + 86_400);
                f["revoked_digests"] = serde_json::json!([revoked()]);
            })
        };
        // DENY: a timestamp issued far beyond this console's clock (more than 300 s ahead)
        let future = next(2, 4_000_000_000);
        let r = bed
            .ask(put_ts(
                &bed.token,
                Some("\"1\""),
                &timestamp_of(&future),
                &future,
            ))
            .await;
        refused_freshness(&bed, &r).await;
        // ALLOW: sequence 2, signed by the stored root, synced at its issue time
        let body = next(2, issued);
        let r = bed
            .ask(put_ts(
                &bed.token,
                Some("\"1\""),
                &timestamp_of(&body),
                &body,
            ))
            .await;
        assert_eq!((r.status, r.etag()), (200, Some("\"2\"")), "{}", r.body);
        assert_eq!(val(&r.body)["trust_synced_at"], synced_at(issued));
        assert_eq!(bed.written(), (2, 2));
        let t = bed.console.store().trust().unwrap().unwrap();
        assert_eq!(t.policy.freshness.sequence, 2);
        assert_eq!(t.policy.freshness.revoked_digests.len(), 1);
        assert_eq!(t.synced_at_ms, issued * 1000);
        bed.end();
    });
}

#[test]
fn a_publisher_only_change_needs_no_timestamp_and_keeps_the_sync_time() {
    rt().block_on(async {
        let bed = stored("trust-ts-publisher").await;
        let before = bed.console.store().trust().unwrap().unwrap().synced_at_ms;
        assert_eq!(before, FIXTURE_ISSUED_AT_S * 1000);
        let publisher = |generation: u64| {
            let mut v: serde_json::Value =
                serde_json::from_slice(&policy("pre-release", generation)).unwrap();
            v["publishers"] = serde_json::json!([{
                "publisher_id": "acme",
                "keys": [ed25519_entry("acme-1", &test_key(b"console trust test publisher"))],
                "allowed_kinds": ["plugin"],
                "allowed_classes": ["processing-worker"],
            }]);
            serde_json::to_vec(&v).unwrap()
        };
        // ALLOW: a publisher added, freshness unchanged, no header
        let r = bed.ask(put(&bed.token, Some("\"1\""), &publisher(2))).await;
        assert_eq!((r.status, r.etag()), (200, Some("\"2\"")), "{}", r.body);
        assert_eq!(
            val(&r.body)["trust_synced_at"],
            synced_at(FIXTURE_ISSUED_AT_S)
        );
        assert_eq!(bed.written(), (2, 2));
        // DENY: a header sent anyway must still verify (here: signed by a key that is no root)
        let body = publisher(3);
        let bad = timestamp_by(&freshness_of(&body), TEST_ROOT_ID, |m| {
            test_key(b"console trust test, not a root")
                .sign(m)
                .as_ref()
                .to_vec()
        });
        let r = bed
            .ask(put_ts(&bed.token, Some("\"2\""), &bad, &body))
            .await;
        assert_eq!(field(&r.body), "freshness", "{}", r.body);
        assert_eq!(bed.written(), (2, 2));
        // ALLOW: the stored timestamp sent anyway verifies, and the sync time is kept
        let r = bed.ask(put_signed(&bed.token, Some("\"2\""), &body)).await;
        assert_eq!((r.status, r.etag()), (200, Some("\"3\"")), "{}", r.body);
        assert_eq!(
            bed.console.store().trust().unwrap().unwrap().synced_at_ms,
            before
        );
        bed.end();
    });
}
