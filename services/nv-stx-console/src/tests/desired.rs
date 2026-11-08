//! WP-D3-29 desired state, end to end over loopback TLS: `GET`/`PUT /v1/system/registered-devices/{node_id}/desired-state`
//! (nv-stx3's SEAM-23 rulings D329d-R1..R8, 8 November 2026).
//!
//! - AUTHZ: DENY a read-only administrator on GET and PUT and a `must_change` administrator's PUT (`AUZ_DENIED`, 403,
//!   nothing written); ALLOW `console.admin` on GET and PUT.
//! - CONCEALMENT: an unknown and a malformed `node_id` are the concealed 404 on both methods.
//! - REVISION: GET before any PUT is r0; no `If-Match` is 428 and a stale one 412, nothing written; `"r0"` gives r1,
//!   then `"r1"` gives r2.
//! - DOCUMENT: DENY a bad digest, an unknown member, `development_mode`, a duplicate `package_id`, 65 staged, an
//!   installation with `config` and `node_config.revision` "0" (`ERR_MALFORMED_MESSAGE`, nothing written); ALLOW a full
//!   document, echoed sorted and deduplicated.
//! - INELIGIBLE: a revoked and a removed device's PUT is `CON_CREDENTIAL_REVOKED`; their GET still answers.
//! - GENERATION: after a new binding generation the GET shows empty items at the old revision, and the next PUT
//!   continues from it.
//! - AUDIT: exactly one `con.desired_state.changed` (action 35) per accepted PUT, none for a refusal.
//! - DURABILITY: a reopened store has the document; a damaged `0xC013` record fails the open.

use std::net::SocketAddr;
use std::path::Path;

use nv_stx_auth::local::PasswordPolicy;
use nv_stx_journal::frame::{self, Decoded, FLAG_BATCH_END, FLAG_BATCH_START, Frame};
use nv_stx_types::id::{NodeId, PackageId, PrincipalId};

use super::dev::device;
use super::enroll::{post, val};
use super::{PASSWORD, ask, client, code, login};
use crate::api::channel::{REMOVED, REVOKED};
use crate::api::desired::{AUDIT_DESIRED_STATE_CHANGED, AUDIT_DESIRED_STATE_CHANGED_ACTION};
use crate::store::desired::DesiredState;
use crate::store::tests::scratch;
use crate::store::{
    ConsoleStore, ConsoleStoreError, JOURNAL_FILE, REC_DEVICE_DESIRED_STATE, Rec, TxnError,
};
use crate::{TLS_CERT_FILE, init, prepare};

const R_PASSWORD: &str = "a different long passphrase";

/// A request with an optional `If-Match` and a JSON body (`None`: no body).
fn req(
    method: &str,
    path: &str,
    auth: &str,
    if_match: Option<&str>,
    body: Option<&serde_json::Value>,
) -> String {
    let body = body.map_or_else(String::new, ToString::to_string);
    let if_match = if_match.map_or_else(String::new, |m| format!("if-match: {m}\r\n"));
    format!(
        "{method} {path} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {auth}\r\n{if_match}\
         content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn node(b: u8) -> String {
    NodeId::from_bytes([b; 16]).unwrap().to_text()
}

fn pk(b: u8) -> String {
    PackageId::from_bytes([b; 16]).unwrap().to_text()
}

fn digest(c: char) -> String {
    format!("sha256:{}", c.to_string().repeat(64))
}

fn path(n: &str) -> String {
    format!("/v1/system/registered-devices/{n}/desired-state")
}

fn with(mut d: serde_json::Value, k: &str, v: serde_json::Value) -> serde_json::Value {
    d[k] = v;
    d
}

/// A full document: `staged` unsorted with a duplicate, `installations` out of `package_id` order.
fn full() -> serde_json::Value {
    serde_json::json!({
        "core": digest('1'),
        "staged": [digest('3'), digest('2'), digest('3')],
        "installations": [
            {"package_id": pk(0x62), "artifact_digest": digest('2'), "desired_state": "disabled"},
            {"package_id": pk(0x61), "artifact_digest": digest('1'), "desired_state": "enabled"},
        ],
        "node_config": {"document_digest": digest('4'), "revision": "7"},
    })
}

/// `full()` as the view echoes it.
fn full_items() -> serde_json::Value {
    let mut inst = vec![
        serde_json::json!({"package_id": pk(0x62), "artifact_digest": digest('2'), "desired_state": "disabled"}),
        serde_json::json!({"package_id": pk(0x61), "artifact_digest": digest('1'), "desired_state": "enabled"}),
    ];
    inst.sort_by(|a, b| {
        a["package_id"]
            .as_str()
            .unwrap()
            .cmp(b["package_id"].as_str().unwrap())
    });
    serde_json::json!({
        "core": digest('1'),
        "staged": [digest('2'), digest('3')],
        "installations": inst,
        "node_config": {"document_digest": digest('4'), "revision": "7"},
    })
}

fn items(v: &serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "core": v["core"], "staged": v["staged"], "installations": v["installations"],
        "node_config": v["node_config"],
    })
}

fn empty_items() -> serde_json::Value {
    serde_json::json!({"core": null, "staged": [], "installations": [], "node_config": null})
}

/// Seeds the registered devices `a` (registered), `rv` (revoked) and `rm` (removed) into the store of `d`.
fn seed(d: &Path, a: &str, rv: &str, rm: &str) {
    let s = ConsoleStore::open(d).unwrap();
    let mut revoked = device(rv, &["observe"]);
    revoked.state = REVOKED.to_owned();
    let mut removed = device(rm, &["observe"]);
    removed.state = REMOVED.to_owned();
    let seeded: Result<(), TxnError<()>> = s.transact(|_| {
        Ok((
            vec![
                Rec::Device(device(a, &["observe"])),
                Rec::Device(revoked.clone()),
                Rec::Device(removed.clone()),
            ],
            (),
        ))
    });
    assert!(seeded.is_ok());
}

#[test]
#[allow(clippy::too_many_lines)]
fn desired_state_is_admin_only_revisioned_validated_and_durable() {
    let d = scratch("desired");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let (a, rv, rm) = (node(0x41), node(0x42), node(0x43));
    seed(&d, &a, &rv, &rm);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let (console, cfg) = prepare(&d, addr, None, PasswordPolicy::FLOOR).unwrap();
        let server = tokio::spawn(crate::api::serve(
            listener,
            tokio_rustls::TlsAcceptor::from(cfg),
            std::sync::Arc::clone(&console),
        ));
        let c = client(
            &std::fs::read(d.join(TLS_CERT_FILE)).unwrap(),
            &[&rustls::version::TLS13],
        );
        let ask = |r: String| ask(&c, addr, r);
        let (_, body) = ask(login("root-admin", PASSWORD)).await.unwrap();
        let admin = val(&body)["access_token"].as_str().unwrap().to_owned();
        let journal = || std::fs::read(d.join(JOURNAL_FILE)).unwrap();
        let audits = || {
            console
                .store()
                .read(|e| {
                    e.audit
                        .iter()
                        .filter(|r| r.kind == AUDIT_DESIRED_STATE_CHANGED)
                        .map(|r| (r.outcome.clone(), r.action, r.node_id.clone()))
                        .collect::<Vec<_>>()
                })
                .unwrap()
        };

        // ALLOW: GET before any PUT is revision 0 with empty items
        let (st, body) = ask(req("GET", &path(&a), &admin, None, None)).await.unwrap();
        assert_eq!(st, 200, "{body}");
        let v = val(&body);
        assert_eq!(
            (
                v["node_id"].clone(),
                v["source"].clone(),
                v["revision"].clone(),
                v["etag"].clone()
            ),
            (
                serde_json::json!(a),
                serde_json::json!("manual"),
                serde_json::json!(0),
                serde_json::json!("\"r0\"")
            ),
            "{body}"
        );
        assert_eq!(items(&v), empty_items(), "{body}");

        // a read-only administrator who can act (must_change cleared, so only its role refuses it)
        let (st, body) = ask(post(
            "/v1/system/console-administrators",
            Some(&admin),
            &serde_json::json!({"login": "r-reader", "password": R_PASSWORD, "role": "console.read-only"}),
        ))
        .await
        .unwrap();
        assert_eq!(st, 201, "{body}");
        let r_id = PrincipalId::parse_text(val(&body)["principal_id"].as_str().unwrap()).unwrap();
        console.store().set_must_change(r_id, false).unwrap();
        let (_, body) = ask(login("r-reader", R_PASSWORD)).await.unwrap();
        let reader = val(&body)["access_token"].as_str().unwrap().to_owned();
        // a console.admin under must_change
        let (st, body) = ask(post(
            "/v1/system/console-administrators",
            Some(&admin),
            &serde_json::json!({"login": "m-admin", "password": R_PASSWORD, "role": "console.admin"}),
        ))
        .await
        .unwrap();
        assert_eq!(st, 201, "{body}");
        let m_id = PrincipalId::parse_text(val(&body)["principal_id"].as_str().unwrap()).unwrap();
        console.store().set_must_change(m_id, false).unwrap();
        let (_, body) = ask(login("m-admin", R_PASSWORD)).await.unwrap();
        let m_admin = val(&body)["access_token"].as_str().unwrap().to_owned();
        console.store().set_must_change(m_id, true).unwrap();

        // DENY: the read-only administrator on GET and PUT, the must_change administrator's PUT; nothing is written
        let before = journal().len();
        for r in [
            req("GET", &path(&a), &reader, None, None),
            req("PUT", &path(&a), &reader, Some("\"r0\""), Some(&full())),
            req("PUT", &path(&a), &m_admin, Some("\"r0\""), Some(&full())),
        ] {
            let (st, body) = ask(r).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (403, "AUZ_DENIED"), "{body}");
        }
        assert_eq!(journal().len(), before, "a refused request wrote");

        // CONCEALMENT: an unknown and a malformed node_id on both methods
        for n in [node(0x50), "nd_bad".to_owned(), "x".to_owned()] {
            for r in [
                req("GET", &path(&n), &admin, None, None),
                req("PUT", &path(&n), &admin, Some("\"r0\""), Some(&full())),
            ] {
                let (st, body) = ask(r).await.unwrap();
                // the concealed 404 names no detail code, only the kind
                assert_eq!(
                    (st, val(&body)["code"].clone()),
                    (404, serde_json::json!("not_found")),
                    "{n}: {body}"
                );
            }
        }
        assert_eq!(journal().len(), before, "a concealed request wrote");

        // REVISION: no If-Match is 428, a stale or foreign one 412; nothing is written
        let (st, body) = ask(req("PUT", &path(&a), &admin, None, Some(&full())))
            .await
            .unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (428, "ERR_PRECONDITION_REQUIRED"),
            "{body}"
        );
        for stale in ["\"r1\"", "r0", "\"r00\""] {
            let (st, body) = ask(req("PUT", &path(&a), &admin, Some(stale), Some(&full())))
                .await
                .unwrap();
            assert_eq!(
                (st, code(&body).as_str()),
                (412, "ERR_REVISION_CONFLICT"),
                "{stale}: {body}"
            );
        }
        assert_eq!(journal().len(), before, "a refused revision wrote");

        // DOCUMENT: every R2 refusal is ERR_MALFORMED_MESSAGE; nothing is written
        let mut dup = full();
        dup["installations"][1]["package_id"] = serde_json::json!(pk(0x62));
        let mut with_config = full();
        with_config["installations"][0]["config"] = serde_json::json!({"document_digest": digest('5')});
        let staged65: Vec<String> = (0..65_u32).map(|i| format!("sha256:{i:064x}")).collect();
        for bad in [
            with(full(), "core", serde_json::json!("sha256:ABC")),
            with(full(), "core", serde_json::json!(format!("sha256:{}", "A".repeat(64)))),
            with(full(), "staged", serde_json::json!(["md5:00"])),
            with(full(), "foo", serde_json::json!(1)),
            with(full(), "development_mode", serde_json::json!(true)),
            with(full(), "mode", serde_json::json!("development")),
            with(full(), "development_epoch", serde_json::json!("2")),
            dup,
            with(full(), "staged", serde_json::json!(staged65)),
            with_config,
            with(full(), "node_config", serde_json::json!({"document_digest": digest('4'), "revision": "0"})),
            with(full(), "node_config", serde_json::json!({"document_digest": digest('4'), "revision": 7})),
            serde_json::json!([1, 2]),
        ] {
            let (st, body) = ask(req("PUT", &path(&a), &admin, Some("\"r0\""), Some(&bad)))
                .await
                .unwrap();
            assert_eq!(
                (st, code(&body).as_str()),
                (400, "ERR_MALFORMED_MESSAGE"),
                "{bad}: {body}"
            );
        }
        assert_eq!(journal().len(), before, "a refused document wrote");
        assert!(audits().is_empty(), "a refusal was audited");

        // INELIGIBLE: a revoked and a removed device's PUT is refused; their GET still answers
        for n in [&rv, &rm] {
            let (st, body) = ask(req("PUT", &path(n), &admin, Some("\"r0\""), Some(&full())))
                .await
                .unwrap();
            assert_ne!(st, 200, "{body}");
            assert_eq!(code(&body), "CON_CREDENTIAL_REVOKED", "{body}");
            let (st, body) = ask(req("GET", &path(n), &admin, None, None)).await.unwrap();
            assert_eq!((st, val(&body)["revision"].clone()), (200, serde_json::json!(0)), "{body}");
        }
        assert_eq!(journal().len(), before, "an ineligible PUT wrote");
        assert!(audits().is_empty(), "a refusal was audited");

        // ALLOW: "r0" gives r1 (an empty document), then "r1" gives r2 with the full document echoed normalised
        let (st, body) = ask(req("PUT", &path(&a), &admin, Some("\"r0\""), Some(&serde_json::json!({}))))
            .await
            .unwrap();
        assert_eq!(st, 200, "{body}");
        let v = val(&body);
        assert_eq!((v["revision"].clone(), v["etag"].clone()), (serde_json::json!(1), serde_json::json!("\"r1\"")));
        assert_eq!(items(&v), empty_items(), "{body}");
        let (st, body) = ask(req("PUT", &path(&a), &admin, Some("\"r1\""), Some(&full())))
            .await
            .unwrap();
        assert_eq!(st, 200, "{body}");
        let v = val(&body);
        assert_eq!((v["revision"].clone(), v["etag"].clone()), (serde_json::json!(2), serde_json::json!("\"r2\"")));
        assert_eq!(items(&v), full_items(), "{body}");
        // the old revision is now stale, and GET shows r2
        let before = journal().len();
        let (st, body) = ask(req("PUT", &path(&a), &admin, Some("\"r1\""), Some(&full())))
            .await
            .unwrap();
        assert_eq!((st, code(&body).as_str()), (412, "ERR_REVISION_CONFLICT"), "{body}");
        assert_eq!(journal().len(), before, "a stale PUT wrote");
        let (st, body) = ask(req("GET", &path(&a), &admin, None, None)).await.unwrap();
        assert_eq!((st, val(&body)["revision"].clone()), (200, serde_json::json!(2)), "{body}");
        assert_eq!(items(&val(&body)), full_items(), "{body}");

        // AUDIT: exactly one record per accepted PUT, action 35, naming the card
        assert_eq!(
            audits(),
            vec![
                (format!("updated:{a}:r1"), Some(AUDIT_DESIRED_STATE_CHANGED_ACTION), Some(a.clone())),
                (format!("updated:{a}:r2"), Some(AUDIT_DESIRED_STATE_CHANGED_ACTION), Some(a.clone())),
            ]
        );
        assert_eq!(AUDIT_DESIRED_STATE_CHANGED_ACTION, 35);

        // GENERATION (#1434 review MED): a new binding reads as empty items, and the rebind moves the revision one
        // step per generation (r2 at generation 1 is r3 at generation 2), so the etag a client read before the rebind
        // is stale
        let rebind = |g: u64| {
            let mut rebound = device(&a, &["observe"]);
            rebound.binding_generation = g;
            let seeded: Result<(), TxnError<()>> =
                console.store().transact(|_| Ok((vec![Rec::Device(rebound.clone())], ())));
            assert!(seeded.is_ok());
        };
        rebind(2);
        let (st, body) = ask(req("GET", &path(&a), &admin, None, None)).await.unwrap();
        assert_eq!(
            (st, val(&body)["revision"].clone(), val(&body)["etag"].clone()),
            (200, serde_json::json!(3), serde_json::json!("\"r3\"")),
            "{body}"
        );
        assert_eq!(items(&val(&body)), empty_items(), "{body}");
        // DENY: the PUT prepared under the old binding (its etag "r2") is 412 and writes nothing
        let before = journal().len();
        let (st, body) = ask(req("PUT", &path(&a), &admin, Some("\"r2\""), Some(&full())))
            .await
            .unwrap();
        assert_eq!((st, code(&body).as_str()), (412, "ERR_REVISION_CONFLICT"), "{body}");
        assert_eq!(journal().len(), before, "a stale PUT across a rebind wrote");
        // ALLOW: a fresh GET's etag "r3" is accepted, and the PUT continues from it
        let (st, body) = ask(req("PUT", &path(&a), &admin, Some("\"r3\""), Some(&full())))
            .await
            .unwrap();
        assert_eq!((st, val(&body)["revision"].clone()), (200, serde_json::json!(4)), "{body}");
        assert_eq!(items(&val(&body)), full_items(), "{body}");
        assert_eq!(audits().len(), 3);
        // a jump of three generations moves it three steps: r4 at generation 2 is r7 at generation 5, and "r4" is stale
        rebind(5);
        let (st, body) = ask(req("GET", &path(&a), &admin, None, None)).await.unwrap();
        assert_eq!((st, val(&body)["revision"].clone()), (200, serde_json::json!(7)), "{body}");
        assert_eq!(items(&val(&body)), empty_items(), "{body}");
        let (st, body) = ask(req("PUT", &path(&a), &admin, Some("\"r4\""), Some(&full())))
            .await
            .unwrap();
        assert_eq!((st, code(&body).as_str()), (412, "ERR_REVISION_CONFLICT"), "{body}");
        assert_eq!(audits().len(), 3);
        drop(console);
        server.abort();
    });
    // DURABILITY: the reopened store has the document at r4 for binding generation 2 (the jump to 5 wrote nothing)
    let s = ConsoleStore::open(&d).unwrap();
    let kept = s.read(|e| e.desired_state(&a).cloned()).unwrap().unwrap();
    assert_eq!(
        (
            kept.revision,
            kept.binding_generation,
            kept.staged.clone(),
            kept.installations.len()
        ),
        (4, 2, vec![digest('2'), digest('3')], 2)
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// The journal of `d` with one more single-frame batch of `payload` as a `0xC013` record.
fn with_desired_frame(d: &Path, payload: &[u8]) -> Vec<u8> {
    let mut bytes = std::fs::read(d.join(JOURNAL_FILE)).unwrap();
    let (mut at, mut last) = (0, 0);
    while at < bytes.len() {
        let Decoded::Ok(f, len) = frame::decode(&bytes[at..]) else {
            panic!("an intact journal decodes");
        };
        (at, last) = (at + len, f.seq);
    }
    let f = Frame {
        flags: FLAG_BATCH_START | FLAG_BATCH_END,
        seq: last + 1,
        record_type: REC_DEVICE_DESIRED_STATE,
        payload_version: 1,
        payload: payload.to_vec(),
    };
    bytes.extend_from_slice(&f.encode().unwrap());
    bytes
}

#[test]
fn a_damaged_desired_state_record_fails_the_open() {
    let d = scratch("desired-damaged");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let good = std::fs::read(d.join(JOURNAL_FILE)).unwrap();
    let a = node(0x41);
    // DENY: an unknown member, and a record that is not JSON
    for bad in [
        serde_json::to_vec(&serde_json::json!({"node_id": a, "value": 1})).unwrap(),
        b"not json".to_vec(),
    ] {
        std::fs::write(d.join(JOURNAL_FILE), with_desired_frame(&d, &bad)).unwrap();
        assert!(matches!(
            ConsoleStore::open(&d),
            Err(ConsoleStoreError::Damaged(_))
        ));
        std::fs::write(d.join(JOURNAL_FILE), &good).unwrap();
    }
    // ALLOW: an intact record replays
    let ok = serde_json::to_vec(&DesiredState {
        node_id: a.clone(),
        binding_generation: 1,
        revision: 4,
        core: None,
        staged: vec![digest('2')],
        installations: Vec::new(),
        node_config: None,
        updated_unix_ms: 1,
    })
    .unwrap();
    std::fs::write(d.join(JOURNAL_FILE), with_desired_frame(&d, &ok)).unwrap();
    let s = ConsoleStore::open(&d).unwrap();
    assert_eq!(
        s.read(|e| e.desired_state(&a).map(|x| x.revision)).unwrap(),
        Some(4)
    );
    let _ = std::fs::remove_dir_all(&d);
}
