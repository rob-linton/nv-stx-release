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

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use nv_stx_auth::local::PasswordPolicy;
use nv_stx_journal::frame::{self, Decoded, FLAG_BATCH_END, FLAG_BATCH_START, Frame};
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

/// The fixture policy `policy-pre-release-empty.json` with `policy_class` and `generation` set.
pub(super) fn policy(class: &str, generation: u64) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/formats/fixtures/artifact/policy-pre-release-empty.json");
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    v["policy_class"] = serde_json::json!(class);
    v["generation"] = serde_json::json!(generation);
    serde_json::to_vec(&v).unwrap()
}

pub(super) fn put(token: &str, if_match: Option<&str>, body: &[u8]) -> String {
    let im = if_match.map_or_else(String::new, |m| format!("if-match: {m}\r\n"));
    format!(
        "PUT {TRUST} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\n{im}\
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
        let p = bed.ask(put(&t, Some("\"0\""), &first)).await;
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
        // ALLOW: the first PUT with "0" is 200 at generation 3, the stored bytes verbatim
        let r = bed.ask(put(&t, Some("\"0\""), &p1)).await;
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
            .ask(put(&prod.token, Some("\"0\""), &policy("pre-release", 1)))
            .await;
        assert_eq!(r.status, 200, "{}", r.body);
        prod.end();
        // ALLOW on pdk: fixture
        let pdk = Bed::new("trust-pdk", ROLE_PDK).await;
        let r = pdk
            .ask(put(&pdk.token, Some("\"0\""), &policy("fixture", 1)))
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
            .ask(put(&bed.token, Some("\"0\""), &policy("pre-release", 1)))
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
        assert_eq!(bed.ask(put(&bed.token, Some("\"0\""), &p1)).await.status, 200);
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
        let r = bed.ask(put(&bed.token, Some("\"0\""), &p)).await;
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
