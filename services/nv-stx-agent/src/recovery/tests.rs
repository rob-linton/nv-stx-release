//! `POST|GET /local/v1/recovery/policy` on `agent.mgmt.local` (WP-D1-18 slice 1a), end to end through
//! `local::respond` over a real host journal: each DENY is paired with the ALLOW on the same fixture.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use nv_stx_journal::frame::{FLAG_BATCH_END, FLAG_BATCH_START};
use nv_stx_mgmt_api::recovery::{self as rp, b64url_encode};
use nv_stx_types::id::NodeId;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::bootstrap_store::Journal;
use crate::journal::store::{AUDIT_RECORD, Store};
use crate::mgmt::local::{ClaimHost, respond};

const NODE_BYTES: [u8; 16] = [0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12];
const KEY: &str = "ik_0123456789ABCDEFGHJKMNPQRS";
const PW: &str = "correct horse battery staple";
const A: [u8; 32] = [0xA1; 32];
const B: [u8; 32] = [0xB2; 32];
const C: [u8; 32] = [0x0C; 32];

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
        "nvstx-recpol-{}-{}-{tag}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    // the store's audit directory is the sibling `<dir>.audit`, outside the directory: cleared too, or a later same-named
    // journal opens read-only beside its orphan audit- files (train evictions, 23 Nov 2026)
    let _ = std::fs::remove_dir_all(&p);
    let _ = std::fs::remove_dir_all(crate::journal::store::audit_dir_of(&p));
    TmpDir(p)
}

fn host(d: &Path) -> Arc<ClaimHost> {
    let j: Arc<Mutex<dyn Journal>> =
        Arc::new(Mutex::new(Store::open_settled(d, NODE_BYTES).unwrap()));
    let node = NodeId::from_bytes(NODE_BYTES).unwrap();
    Arc::new(ClaimHost::open(j, node, 1_762_400_000_000).unwrap().0)
}

/// One request from a peer of `uid`: the status, the head and the body.
fn ask(h: &Arc<ClaimHost>, uid: u32, request: &[u8]) -> (u16, String, String) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let (mut client, mut server) = tokio::io::duplex(256 * 1024);
            let h2 = Arc::clone(h);
            let server = tokio::spawn(async move { respond(&mut server, uid, &h2).await });
            client.write_all(request).await.unwrap();
            let mut out = Vec::new();
            client.read_to_end(&mut out).await.unwrap();
            server.await.unwrap();
            let text = String::from_utf8(out).unwrap();
            let (head, body) = text.split_once("\r\n\r\n").unwrap();
            (
                head[9..12].parse().unwrap(),
                head.to_owned(),
                body.to_owned(),
            )
        })
}

fn keys_body(keys: &[[u8; 32]]) -> String {
    let k: Vec<String> = keys
        .iter()
        .map(|pk| {
            format!(
                r#"{{"alg":"ed25519","public_key":"{}"}}"#,
                b64url_encode(pk)
            )
        })
        .collect();
    format!(r#"{{"keys":[{}]}}"#, k.join(","))
}

fn post(body: &str, extra: &str) -> Vec<u8> {
    format!(
        "POST /local/v1/recovery/policy HTTP/1.1\r\nhost: localhost\r\nidempotency-key: {KEY}\r\n{extra}\
         content-length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn get() -> Vec<u8> {
    b"GET /local/v1/recovery/policy HTTP/1.1\r\nhost: localhost\r\n\r\n".to_vec()
}

fn json(body: &str) -> serde_json::Value {
    serde_json::from_str(body).unwrap()
}

fn detail(body: &str) -> String {
    let v = json(body);
    v["detail_code"]
        .as_str()
        .or_else(|| v["code"].as_str())
        .unwrap()
        .to_owned()
}

fn etag(head: &str) -> Option<String> {
    head.lines()
        .find_map(|l| l.strip_prefix("etag: "))
        .map(str::to_owned)
}

fn key_id(pk: &[u8; 32]) -> String {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, pk);
    rp::key_id(&<[u8; 32]>::try_from(d.as_ref()).unwrap())
}

/// Every committed batch of the journal under `d`: its record types and its decoded audit events.
fn batches(d: &Path) -> Vec<(Vec<u16>, Vec<nv_stx_telemetry::audit::proto::AuditEvent>)> {
    let s = Store::open_settled(d, NODE_BYTES).unwrap();
    let (mut out, mut batch) = (Vec::new(), Vec::new());
    for f in Journal::frames(&s) {
        if f.flags & FLAG_BATCH_START != 0 {
            batch.clear();
        }
        batch.push(f.clone());
        if f.flags & FLAG_BATCH_END != 0 {
            let types = batch.iter().map(|f| f.record_type).collect();
            let events = batch
                .iter()
                .filter(|f| f.record_type == AUDIT_RECORD)
                .map(|f| {
                    nv_stx_telemetry::audit::decode(&f.payload)
                        .unwrap()
                        .event()
                        .clone()
                })
                .collect();
            out.push((types, events));
        }
    }
    out
}

fn policy_frames(d: &Path) -> usize {
    batches(d)
        .iter()
        .flat_map(|(t, _)| t.iter())
        .filter(|t| **t == rp::RECORD_TYPE)
        .count()
}

/// DENY: a non-root peer's POST is 403 `MGT_LOCAL_ONLY_OPERATION`, audited once as `mgt.local_only.refused` with
/// the route's audit_code 38, and writes no `0x8012`. ALLOW: uid 0 creates generation 1 in one batch holding the
/// `0x8012` record and its `mgt.recovery.policy_set` event, which names the keys by digest only.
#[test]
fn recovery_policy_post_is_node_root_only_and_writes_one_batch() {
    use nv_stx_telemetry::audit::kinds::{MGT_LOCAL_ONLY_REFUSED, MGT_RECOVERY_POLICY_SET};
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    let d = tmp("post");
    let h = host(&d.0);
    let (status, _, body) = ask(&h, 1000, &post(&keys_body(&[A]), ""));
    assert_eq!(
        (status, detail(&body)),
        (403, "MGT_LOCAL_ONLY_OPERATION".into()),
        "{body}"
    );
    let (status, head, body) = ask(&h, 0, &post(&keys_body(&[B, A]), ""));
    assert_eq!(status, 200, "{body}");
    assert_eq!(etag(&head).as_deref(), Some("\"1\""));
    assert!(head.contains("cache-control: no-store"), "{head}");
    let v = json(&body);
    assert_eq!(v["generation"], "1");
    assert_eq!(v["keys"][0]["key_id"], key_id(&A));
    assert_eq!(v["keys"][0]["public_key"], b64url_encode(&A));
    assert_eq!(v["keys"][1]["key_generation"], "1");
    drop(h);
    let all = batches(&d.0);
    let refused: Vec<_> = all
        .iter()
        .flat_map(|(_, e)| e)
        .filter(|e| e.kind_code == MGT_LOCAL_ONLY_REFUSED)
        .collect();
    assert_eq!(refused.len(), 1, "one folded refusal record");
    assert_eq!(refused[0].action, 38);
    let set: Vec<_> = all
        .iter()
        .filter(|(t, _)| t.contains(&rp::RECORD_TYPE))
        .collect();
    assert_eq!(set.len(), 1, "one policy batch");
    assert_eq!(set[0].0, vec![rp::RECORD_TYPE, AUDIT_RECORD]);
    let ev = &set[0].1[0];
    assert_eq!((ev.kind_code, ev.action), (MGT_RECOVERY_POLICY_SET, 38));
    let Some(Details::MgtRecoveryPolicySet(m)) =
        ev.details.as_ref().and_then(|d| d.details.as_ref())
    else {
        panic!("details");
    };
    assert_eq!((m.from_generation, m.to_generation), (0, 1));
    let digest = |pk: &[u8; 32]| {
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, pk)
            .as_ref()
            .to_vec()
    };
    assert_eq!(m.key_ids, [digest(&A), digest(&B)].concat());
    // SEAM-18 INV-TEL-07: never the key bytes
    let raw = nv_stx_telemetry::audit::encode(ev).unwrap();
    assert!(!raw.windows(32).any(|w| w == A || w == B));
}

/// DENY: a non-root peer's GET is 403. ALLOW: root reads generation "0" with no keys and no ETag before a policy
/// exists, then the policy and its ETag.
#[test]
fn recovery_policy_get_is_node_root_only() {
    let d = tmp("get");
    let h = host(&d.0);
    let (status, _, body) = ask(&h, 1000, &get());
    assert_eq!(
        (status, detail(&body)),
        (403, "MGT_LOCAL_ONLY_OPERATION".into())
    );
    let (status, head, body) = ask(&h, 0, &get());
    assert_eq!(status, 200, "{body}");
    assert_eq!(etag(&head), None);
    assert_eq!(
        json(&body),
        serde_json::json!({"generation": "0", "keys": []})
    );
    assert_eq!(ask(&h, 0, &post(&keys_body(&[A]), "")).0, 200);
    let (status, head, body) = ask(&h, 0, &get());
    assert_eq!((status, etag(&head).as_deref()), (200, Some("\"1\"")));
    assert_eq!(json(&body)["keys"][0]["key_id"], key_id(&A));
    // a GET with a body, and another method, are refused
    let with_body = b"GET /local/v1/recovery/policy HTTP/1.1\r\ncontent-length: 2\r\n\r\n{}";
    assert_eq!(ask(&h, 0, with_body).0, 400);
    let put = b"PUT /local/v1/recovery/policy HTTP/1.1\r\ncontent-length: 0\r\n\r\n";
    assert_eq!(ask(&h, 0, put).0, 404);
}

/// INV-MGT-11. DENY: with a policy, no If-Match is 428 and a stale or multi-valued one 412, both naming the current
/// generation, and nothing is written; with none, any If-Match is 412. ALLOW: `If-Match: "1"` writes generation 2,
/// whose carried key keeps its key_generation.
#[test]
fn recovery_policy_replace_needs_the_current_if_match() {
    let d = tmp("ifmatch");
    let h = host(&d.0);
    let (status, _, body) = ask(&h, 0, &post(&keys_body(&[A]), "if-match: \"1\"\r\n"));
    assert_eq!(
        (status, detail(&body)),
        (412, "ERR_REVISION_CONFLICT".into()),
        "{body}"
    );
    assert_eq!(json(&body)["params"]["current_generation"], "0");
    assert_eq!(ask(&h, 0, &post(&keys_body(&[A, B]), "")).0, 200);
    let next = keys_body(&[A, C]);
    let (status, _, body) = ask(&h, 0, &post(&next, ""));
    assert_eq!(
        (status, detail(&body)),
        (428, "ERR_PRECONDITION_REQUIRED".into()),
        "{body}"
    );
    assert_eq!(json(&body)["params"]["current_generation"], "1");
    for stale in [
        "if-match: \"2\"\r\n",
        "if-match: \"0\"\r\n",
        "if-match: W/\"1\"\r\n",
        "if-match: *\r\n",
        "if-match: \"1\", \"2\"\r\n",
        "if-match: \"1\"\r\nif-match: \"1\"\r\n",
    ] {
        let (status, _, body) = ask(&h, 0, &post(&next, stale));
        assert_eq!(
            (status, detail(&body)),
            (412, "ERR_REVISION_CONFLICT".into()),
            "{stale}"
        );
        assert_eq!(json(&body)["params"]["current_generation"], "1");
    }
    // nothing was written by the refused attempts: the policy is still generation 1
    let (_, head, body) = ask(&h, 0, &get());
    assert_eq!(
        (etag(&head).as_deref(), json(&body)["generation"].clone()),
        (Some("\"1\""), "1".into())
    );
    let (status, head, body) = ask(&h, 0, &post(&next, "if-match: \"1\"\r\n"));
    assert_eq!(status, 200, "{body}");
    assert_eq!(etag(&head).as_deref(), Some("\"2\""));
    let v = json(&body);
    assert_eq!(v["generation"], "2");
    let gen_of = |pk: &[u8; 32]| {
        v["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|k| k["key_id"] == key_id(pk))
            .map(|k| k["key_generation"].clone())
    };
    assert_eq!(gen_of(&A), Some("1".into()));
    assert_eq!(gen_of(&C), Some("2".into()));
    assert_eq!(gen_of(&B), None);
}

/// DENY: a bad alg (a name other than ed25519, or the codes 0 and 2 as numbers), a wrong length, a duplicate, 0 keys
/// or 9 keys is 422 `MGT_FIELD_INVALID` (field `keys`) and a body that is not the request object 400; nothing is
/// written. ALLOW: the same host then accepts a valid body.
#[test]
fn recovery_policy_bad_bodies_write_nothing() {
    let d = tmp("bodies");
    let h = host(&d.0);
    let pk = b64url_encode(&A);
    let nine: Vec<[u8; 32]> = (1..=9u8).map(|i| [i; 32]).collect();
    for bad in [
        format!(r#"{{"keys":[{{"alg":"ml-dsa-65","public_key":"{pk}"}}]}}"#),
        format!(r#"{{"keys":[{{"alg":0,"public_key":"{pk}"}}]}}"#),
        format!(r#"{{"keys":[{{"alg":2,"public_key":"{pk}"}}]}}"#),
        format!(
            r#"{{"keys":[{{"alg":"ed25519","public_key":"{}"}}]}}"#,
            b64url_encode(&[1; 31])
        ),
        format!(
            r#"{{"keys":[{{"alg":"ed25519","public_key":"{}"}}]}}"#,
            b64url_encode(&[1; 33])
        ),
        format!(r#"{{"keys":[{{"alg":"ed25519","public_key":"{pk}="}}]}}"#),
        keys_body(&[A, A]),
        keys_body(&[]),
        keys_body(&nine),
    ] {
        let (status, _, body) = ask(&h, 0, &post(&bad, ""));
        assert_eq!(
            (status, detail(&body)),
            (422, "MGT_FIELD_INVALID".into()),
            "{bad}: {body}"
        );
        assert_eq!(json(&body)["field_errors"][0]["field_id"], "keys");
    }
    for bad in [
        "{".to_owned(),
        "[]".to_owned(),
        format!(r#"{{"keys":[{{"alg":"ed25519","public_key":"{pk}"}}],"x":1}}"#),
    ] {
        let (status, _, body) = ask(&h, 0, &post(&bad, ""));
        assert_eq!(
            (status, detail(&body)),
            (400, "ERR_MALFORMED_MESSAGE".into()),
            "{bad}"
        );
    }
    let no_key =
        "POST /local/v1/recovery/policy HTTP/1.1\r\ncontent-length: 2\r\n\r\n{}".to_owned();
    assert_eq!(
        detail(&ask(&h, 0, no_key.as_bytes()).2),
        "ERR_IDEMPOTENCY_KEY_REQUIRED"
    );
    let big = "x".repeat(16 * 1024 + 1);
    assert_eq!(ask(&h, 0, &post(&big, "")).0, 413);
    drop(h);
    assert_eq!(policy_frames(&d.0), 0, "nothing written");
    let h = host(&d.0);
    assert_eq!(ask(&h, 0, &post(&keys_body(&nine[..8]), "")).0, 200);
}

/// DENY: the identity point, a small-order (order-8) point, the order-2 point with its sign bit set and a
/// non-canonical `y = p` are each refused (422 on field `keys`), alone or beside a good key, and nothing is written.
/// ALLOW: the same request with only the good key creates generation 1 (nv-stx7's SEAM-14 ruling; XO HIGH on #1487).
#[test]
fn recovery_policy_refuses_small_order_and_non_canonical_keys() {
    let d = tmp("weak");
    let h = host(&d.0);
    let identity = {
        let mut k = [0u8; 32];
        k[0] = 1;
        k
    };
    let order8: [u8; 32] = [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ];
    let order2_negative = {
        let mut k = [0xffu8; 32];
        k[0] = 0xec;
        k
    };
    let y_is_p = {
        let mut k = [0xffu8; 32];
        k[0] = 0xed;
        k[31] = 0x7f;
        k
    };
    for weak in [identity, order8, order2_negative, y_is_p] {
        for body in [keys_body(&[weak]), keys_body(&[A, weak])] {
            let (status, _, answer) = ask(&h, 0, &post(&body, ""));
            assert_eq!(
                (status, detail(&answer)),
                (422, "MGT_FIELD_INVALID".into()),
                "{weak:02x?}: {answer}"
            );
            assert_eq!(json(&answer)["field_errors"][0]["field_id"], "keys");
        }
    }
    drop(h);
    assert_eq!(policy_frames(&d.0), 0, "nothing written");
    let h = host(&d.0);
    let (status, head, answer) = ask(&h, 0, &post(&keys_body(&[A]), ""));
    assert_eq!(status, 200, "{answer}");
    assert_eq!(etag(&head).as_deref(), Some("\"1\""));
    drop(h);
    assert_eq!(policy_frames(&d.0), 1);
}

/// Writes the raw `0x8012` payloads `records`, one batch each, into a fresh journal under `d`.
fn seed(d: &Path, records: &[Vec<u8>]) {
    let mut s = Store::open_settled(d, NODE_BYTES).unwrap();
    for r in records {
        Journal::append_batch(&mut s, &[(rp::RECORD_TYPE, rp::PAYLOAD_VERSION, r.clone())])
            .unwrap();
    }
}

/// SEAM-19 INV-DEP-44. DENY: a damaged history (a generation gap; a carried key whose key_generation changed) leaves
/// both policy routes at 503 `ERR_DEPENDENCY_UNAVAILABLE` and writes nothing over it. ALLOW: the node's other local
/// route (the claim) still answers on the same host, and an intact two-generation history is served.
#[test]
fn recovery_policy_damaged_history_answers_503_and_the_node_still_serves() {
    let enc = |p: &rp::RecoveryPolicy| rp::encode_recovery_policy(p).unwrap();
    let g1 = rp::next_policy(None, &[A], 1).unwrap();
    let g2 = rp::next_policy(Some(&g1), &[A, B], 2).unwrap();
    let g3 = rp::next_policy(Some(&g2), &[A, B], 3).unwrap();
    let mut changed = g2.clone();
    changed.keys[0].key_generation = 2;
    for (tag, history) in [
        ("gap", vec![enc(&g1), enc(&g3)]),
        ("keygen", vec![enc(&g1), enc(&changed)]),
    ] {
        let d = tmp(tag);
        seed(&d.0, &history);
        let h = host(&d.0);
        let (status, _, body) = ask(&h, 0, &get());
        assert_eq!(
            (status, detail(&body)),
            (503, "ERR_DEPENDENCY_UNAVAILABLE".into()),
            "{tag}"
        );
        let (status, _, body) = ask(&h, 0, &post(&keys_body(&[C]), "if-match: \"2\"\r\n"));
        assert_eq!(
            (status, detail(&body)),
            (503, "ERR_DEPENDENCY_UNAVAILABLE".into()),
            "{tag}"
        );
        let claim = format!(r#"{{"admin":"admin","password":"{PW}"}}"#);
        let req = format!(
            "POST /local/v1/node/claim HTTP/1.1\r\nidempotency-key: {KEY}\r\ncontent-length: {}\r\n\r\n{claim}",
            claim.len()
        );
        let (status, _, body) = ask(&h, 0, req.as_bytes());
        assert_eq!(status, 201, "{tag}: the claim still answers: {body}");
        drop(h);
        assert_eq!(
            policy_frames(&d.0),
            2,
            "{tag}: nothing written over the history"
        );
    }
    let d = tmp("intact");
    seed(&d.0, &[enc(&g1), enc(&g2)]);
    let h = host(&d.0);
    let (status, head, body) = ask(&h, 0, &get());
    assert_eq!(
        (status, etag(&head).as_deref()),
        (200, Some("\"2\"")),
        "{body}"
    );
}

/// A policy set before a restart is read back after it, generation and keys unchanged, and the next write follows it.
#[test]
fn recovery_policy_survives_a_restart() {
    let d = tmp("restart");
    let h = host(&d.0);
    let (_, _, before) = ask(&h, 0, &post(&keys_body(&[A, B]), ""));
    drop(h);
    let h = host(&d.0);
    let (status, head, after) = ask(&h, 0, &get());
    assert_eq!((status, etag(&head).as_deref()), (200, Some("\"1\"")));
    assert_eq!(json(&after), json(&before));
    let (status, head, _) = ask(&h, 0, &post(&keys_body(&[B]), "if-match: \"1\"\r\n"));
    assert_eq!((status, etag(&head).as_deref()), (200, Some("\"2\"")));
}
