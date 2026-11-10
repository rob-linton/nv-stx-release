//! WP-D3-29 task 2 slice 3a (nv-stx3's rulings D329g-R1..R8, 8 November 2026): the import is an operation.
//!
//! - LONG IMPORT: the package server holds the body back 11 s, longer than the console's 10 s `REQUEST_DEADLINE`. The
//!   POST answers 202 at once; the operation shows `downloading`, then reaches `staged`, and `GET /v1/operations/{op}`
//!   returns it long after the POST's connection closed.
//! - OWNERSHIP (authz, both halves): ALLOW the owner's GET; DENY another `console.admin`'s GET of it, an unknown `op`
//!   and a malformed one (all the concealed 404), and a read-only administrator (`AUZ_DENIED`, the route is not a read).
//! - IDEMPOTENCY: the same key and body answer the same operation and dial once in total; the same key with another body
//!   is `ERR_IDEMPOTENCY_KEY_REUSED`; a malformed key is `ERR_IDEMPOTENCY_KEY_INVALID`; the raw key is in no journal
//!   byte, only its SHA-256.
//! - RESTART: a `pending` record found at open becomes `failed` `CON_IMPORT_UNAVAILABLE` (durably); a terminal record is
//!   untouched. A damaged `0xC015` record (bad JSON, or a state its outcome contradicts) fails the open; a good one opens.
//! - BOUND: the 65th operation drops the oldest terminal one (a tombstone that survives a replay); with 64 running
//!   operations the 65th is `ERR_LIMIT_EXCEEDED`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use nv_stx_auth::local::PasswordPolicy;
use nv_stx_journal::frame::{self, Decoded, FLAG_BATCH_END, FLAG_BATCH_START, Frame};
use nv_stx_types::id::{OperationId, PrincipalId};

use super::enroll::{get, post, val};
use super::import::{
    CA, LoopbackForTest, R_PASSWORD, To, artifact, code_of, contains, import_body, ok_response,
    pem, pkg_server, place, req, serve, source,
};
use super::{PASSWORD, ask, client, login};
use crate::api::import::PLUGIN_PACKAGES_PATH;
use crate::api::operations::OPERATIONS_PATH;
use crate::api::sources::{PACKAGE_SOURCES_PATH, TRUST_DIR};
use crate::store::import_op::{
    self, Created, ImportFailure, ImportOperation, ImportResult, ImportState, MAX_IMPORT_OPERATIONS,
};
use crate::store::tests::scratch;
use crate::store::{ConsoleStore, ConsoleStoreError, JOURNAL_FILE, REC_IMPORT_OPERATION};
use crate::{TLS_CERT_FILE, init, prepare};

const KEY: &str = "ik_0123456789ABCDEFGHJKMNPQRS";
const OWNER: &str = "pr_00000000000000000000000001";

/// A POST of `body` with an `Idempotency-Key`.
fn keyed(auth: &str, key: &str, body: &serde_json::Value) -> String {
    let body = body.to_string();
    format!(
        "POST {PLUGIN_PACKAGES_PATH} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {auth}\r\n\
         idempotency-key: {key}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
}

#[test]
#[allow(clippy::too_many_lines)]
fn a_long_import_answers_202_at_once_and_its_owner_sees_it_reach_staged() {
    let d = scratch("import-op-long");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let (nvx, digest) = artifact();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let loopback = std::net::IpAddr::from([127, 0, 0, 1]);
        serve!(
            &d,
            Arc::new(LoopbackForTest),
            Arc::new(To(loopback)),
            console,
            cfg,
            ask,
            admin
        );
        let anchor = std::fs::read(d.join(TLS_CERT_FILE)).unwrap();
        place(&d, TRUST_DIR, CA, pem(&anchor).as_bytes(), 0o644);
        let pkg = pkg_server(Arc::clone(&cfg)).await;
        *pkg.next.lock().unwrap() = ok_response(&nvx);
        *pkg.body_delay.lock().unwrap() = Duration::from_secs(11);
        let (st, body) = ask(req("POST", PACKAGE_SOURCES_PATH, &admin, &source(pkg.port))).await;
        assert_eq!(st, 201, "{body}");
        let po = val(&body)["id"].as_str().unwrap().to_owned();
        // a second console.admin and a read-only administrator
        let mut toks = Vec::new();
        for (name, role) in [
            ("o-admin", "console.admin"),
            ("r-reader", "console.read-only"),
        ] {
            let (st, body) = ask(post(
                "/v1/system/console-administrators",
                Some(&admin),
                &serde_json::json!({"login": name, "password": R_PASSWORD, "role": role}),
            ))
            .await;
            assert_eq!(st, 201, "{body}");
            let id = PrincipalId::parse_text(val(&body)["principal_id"].as_str().unwrap()).unwrap();
            console.store().set_must_change(id, false).unwrap();
            let (_, body) = ask(login(name, R_PASSWORD)).await;
            toks.push(val(&body)["access_token"].as_str().unwrap().to_owned());
        }
        let (other, reader) = (toks[0].clone(), toks[1].clone());

        // the POST answers 202 at once, with the pending operation
        let t0 = Instant::now();
        let (st, body) = ask(keyed(&admin, KEY, &import_body(&po, &digest))).await;
        assert_eq!(st, 202, "{body}");
        assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
        let v = val(&body);
        let op = v["operation_id"].as_str().unwrap().to_owned();
        assert!(OperationId::parse_text(&op).is_ok(), "{op}");
        assert_eq!(
            (
                v["kind"].as_str(),
                v["state"].as_str(),
                v["source_id"].as_str()
            ),
            (Some("package_import"), Some("pending"), Some(po.as_str()))
        );
        let path = format!("{OPERATIONS_PATH}/{op}");

        // IDEMPOTENCY: the same key and body are the same operation; another body under the key is refused
        let (st, body) = ask(keyed(&admin, KEY, &import_body(&po, &digest))).await;
        assert_eq!(
            (st, val(&body)["operation_id"].as_str()),
            (202, Some(op.as_str())),
            "{body}"
        );
        let mut changed = import_body(&po, &digest);
        changed["reference"] = serde_json::json!("other.nvx");
        let (st, body) = ask(keyed(&admin, KEY, &changed)).await;
        assert_eq!(code_of(&body), "ERR_IDEMPOTENCY_KEY_REUSED", "{st} {body}");
        let (st, body) = ask(keyed(&admin, "short", &import_body(&po, &digest))).await;
        assert_eq!(code_of(&body), "ERR_IDEMPOTENCY_KEY_INVALID", "{st} {body}");
        assert_eq!(
            console.store().read(|e| e.import_operations.len()).unwrap(),
            1,
            "a replay and the refusals record nothing"
        );

        // while the body is held back the owner sees it downloading
        loop {
            let (st, body) = ask(get(&path, Some(&admin))).await;
            assert_eq!(st, 200, "{body}");
            if val(&body)["state"].as_str() == Some("downloading") {
                break;
            }
            assert!(
                t0.elapsed() < Duration::from_secs(5),
                "never downloading: {body}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // OWNERSHIP DENY: another console.admin, an unknown op and malformed ones are the concealed 404, the same
        // problem document apart from its request ID; a read-only administrator does not hold the route
        let mut concealed = Vec::new();
        for (tok, target) in [
            (&other, path.clone()),
            (
                &admin,
                format!("{OPERATIONS_PATH}/op_00000000000000000000000001"),
            ),
            (&admin, format!("{OPERATIONS_PATH}/op_x")),
            (&admin, format!("{OPERATIONS_PATH}/{}", po)),
        ] {
            let (st, body) = ask(get(&target, Some(tok))).await;
            let mut v = val(&body);
            assert_eq!(
                (st, v["code"].as_str()),
                (404, Some("not_found")),
                "{target}: {body}"
            );
            v.as_object_mut().unwrap().remove("request_id");
            concealed.push(v);
        }
        assert!(concealed.windows(2).all(|w| w[0] == w[1]), "{concealed:?}");
        let (st, body) = ask(get(&path, Some(&reader))).await;
        assert_eq!(
            (st, code_of(&body)),
            (403, "AUZ_DENIED".to_owned()),
            "{body}"
        );

        // ALLOW: the owner polls until the operation is staged, long after the POST's connection closed
        let end = loop {
            let (st, body) = ask(get(&path, Some(&admin))).await;
            assert_eq!(st, 200, "{body}");
            if val(&body)["state"].as_str() != Some("downloading")
                && val(&body)["state"].as_str() != Some("verifying")
            {
                break body;
            }
            assert!(
                t0.elapsed() < Duration::from_secs(28),
                "never ended: {body}"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        let v = val(&end);
        assert_eq!(
            (v["state"].as_str(), v["result"]["artifact_digest"].as_str()),
            (Some("cached"), Some(digest.as_str())),
            "{end}"
        );
        assert!(
            t0.elapsed() > Duration::from_secs(10),
            "the body was held back past the request deadline"
        );
        assert_eq!(pkg.accepts.load(Ordering::SeqCst), 1, "one dial in total");
        // the key is kept only as its SHA-256
        let journal = std::fs::read(d.join(JOURNAL_FILE)).unwrap();
        assert!(!contains(&journal, KEY.as_bytes()));
        let want = nv_stx_package::digest::hex(&nv_stx_package::sha256(KEY.as_bytes()));
        let kept = console
            .store()
            .read(|e| e.import_operation(&op).and_then(|o| o.key_sha256.clone()))
            .unwrap();
        assert_eq!(kept.as_deref(), Some(want.as_str()));
        assert!(
            !end.contains(&want),
            "the view never carries the key digest"
        );
    });
    let _ = std::fs::remove_dir_all(&d);
}

fn rec(i: u64, state: ImportState) -> ImportOperation {
    ImportOperation {
        op: OperationId::generate(&mut crate::api::entropy())
            .unwrap()
            .to_text(),
        owner: OWNER.to_owned(),
        source_id: "po_00000000000000000000000001".to_owned(),
        reference: "a.nvx".to_owned(),
        expected_artifact_digest: format!("sha256:{}", "ab".repeat(32)),
        expected_size: None,
        key_sha256: None,
        body_sha256: "00".repeat(32),
        state,
        created_at_unix_ms: i,
        updated_at_unix_ms: i,
        result: (state == ImportState::Cached).then(|| ImportResult {
            artifact_digest: format!("sha256:{}", "ab".repeat(32)),
            size: 1,
            stream_sha256: "cd".repeat(32),
            ..ImportResult::default()
        }),
        failure: (state == ImportState::Failed).then(|| ImportFailure {
            code: "DEP_ARTIFACT_DIGEST_MISMATCH".to_owned(),
        }),
        removed: false,
    }
}

/// The journal with one more single-frame batch of type `0xC015` carrying `payload`.
fn with_frame(good: &[u8], payload: Vec<u8>) -> Vec<u8> {
    let (mut at, mut n) = (0usize, 0u64);
    while at < good.len() {
        match frame::decode(&good[at..]) {
            Decoded::Ok(_, len) => {
                at += len;
                n += 1;
            }
            _ => panic!("the test journal is damaged"),
        }
    }
    let f = Frame {
        flags: FLAG_BATCH_START | FLAG_BATCH_END,
        seq: n + 1,
        record_type: REC_IMPORT_OPERATION,
        payload_version: 1,
        payload,
    }
    .encode()
    .unwrap();
    [good, &f[..]].concat()
}

#[test]
fn a_pending_operation_found_at_open_fails_and_a_damaged_record_fails_the_open() {
    let d = scratch("import-op-restart");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let (pending, staged) = (rec(1, ImportState::Pending), rec(2, ImportState::Cached));
    {
        let s = ConsoleStore::open(&d).unwrap();
        for r in [&pending, &staged] {
            assert!(matches!(import_op::create(&s, r), Ok(Created::New(_))));
        }
    }
    // the console's open sweeps the interrupted import
    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let (console, _) = prepare(&d, addr, None, PasswordPolicy::FLOOR).unwrap();
    let read = |s: &ConsoleStore, op: &str| {
        s.read(|e| e.import_operation(op).cloned())
            .unwrap()
            .unwrap()
    };
    let swept = read(console.store(), &pending.op);
    assert_eq!(
        (swept.state, swept.failure.map(|f| f.code)),
        (
            ImportState::Failed,
            Some("CON_IMPORT_UNAVAILABLE".to_owned())
        )
    );
    assert_eq!(
        read(console.store(), &staged.op),
        staged,
        "a terminal record is untouched"
    );
    drop(console);
    // durable: a plain reopen sees it failed
    let s = ConsoleStore::open(&d).unwrap();
    assert_eq!(read(&s, &pending.op).state, ImportState::Failed);
    drop(s);

    // DAMAGE: bad JSON, and a staged record without its outcome, each fail the open
    let path = d.join(JOURNAL_FILE);
    let good = std::fs::read(&path).unwrap();
    let mut contradicted = serde_json::to_value(rec(3, ImportState::Pending)).unwrap();
    contradicted["state"] = serde_json::json!("staged");
    let mut in_memory_only = serde_json::to_value(rec(4, ImportState::Pending)).unwrap();
    in_memory_only["state"] = serde_json::json!("downloading");
    for payload in [
        b"{\"op\": not json".to_vec(),
        serde_json::to_vec(&contradicted).unwrap(),
        serde_json::to_vec(&in_memory_only).unwrap(),
    ] {
        std::fs::write(&path, with_frame(&good, payload)).unwrap();
        assert!(matches!(
            ConsoleStore::open(&d),
            Err(ConsoleStoreError::Damaged(_))
        ));
    }
    // PRESERVE: a good record in the same place opens
    let fine = rec(5, ImportState::Failed);
    std::fs::write(&path, with_frame(&good, serde_json::to_vec(&fine).unwrap())).unwrap();
    let s = ConsoleStore::open(&d).unwrap();
    assert_eq!(read(&s, &fine.op), fine);
    drop(s);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn the_65th_operation_drops_the_oldest_terminal_one() {
    let d = scratch("import-op-bound");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let s = ConsoleStore::open(&d).unwrap();
    let mut ops = Vec::new();
    for i in 0..MAX_IMPORT_OPERATIONS as u64 {
        // the second is still running, so only terminal records can go
        let state = if i == 1 {
            ImportState::Pending
        } else {
            ImportState::Failed
        };
        let r = rec(10 + i, state);
        assert!(matches!(import_op::create(&s, &r), Ok(Created::New(_))));
        ops.push(r.op);
    }
    let live = |s: &ConsoleStore| {
        s.read(|e| {
            e.import_operations
                .iter()
                .map(|o| o.op.clone())
                .collect::<Vec<_>>()
        })
        .unwrap()
    };
    assert_eq!(live(&s).len(), MAX_IMPORT_OPERATIONS);
    let newest = rec(1000, ImportState::Pending);
    assert!(matches!(
        import_op::create(&s, &newest),
        Ok(Created::New(_))
    ));
    let after = live(&s);
    assert_eq!(after.len(), MAX_IMPORT_OPERATIONS);
    assert!(!after.contains(&ops[0]), "the oldest terminal record went");
    assert!(after.contains(&ops[1]) && after.contains(&ops[2]) && after.contains(&newest.op));
    drop(s);
    // the tombstone replays
    let s = ConsoleStore::open(&d).unwrap();
    assert_eq!(live(&s), after);
    drop(s);
    let _ = std::fs::remove_dir_all(&d);

    // DENY: 64 running operations leave nothing to drop
    let d = scratch("import-op-full");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let s = ConsoleStore::open(&d).unwrap();
    for i in 0..MAX_IMPORT_OPERATIONS as u64 {
        assert!(matches!(
            import_op::create(&s, &rec(i, ImportState::Pending)),
            Ok(Created::New(_))
        ));
    }
    let refused = import_op::create(&s, &rec(99, ImportState::Pending));
    assert_eq!(
        refused.err().and_then(nv_stx_errors::ErrorCode::name),
        Some("ERR_LIMIT_EXCEEDED")
    );
    assert_eq!(live(&s).len(), MAX_IMPORT_OPERATIONS);
    drop(s);
    let _ = std::fs::remove_dir_all(&d);
}
