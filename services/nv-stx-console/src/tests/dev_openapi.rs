//! `schemas/openapi/nv-stx-dev.v1.openapi.json` (SEAM-17 §3.18.5, §3.26) against the routes this console serves. The
//! independent side is the console itself, never the document: its router over loopback TLS, its route parsers and
//! its action gate table ([`ROUTE_ACTIONS`]). The seam-text side is `crates/nv-stx-mgmt-api/tests/ct_mgt_dev_v1_openapi.rs`.
//!
//! - Every operation without `x-nv-stx-stage` is routed: for the session's creator it answers something other than
//!   the concealed 404 an unrouted path gets, and a JSON success carries exactly the members its documented schema
//!   lists. The four card reads and the dump capture need an active session with a live channel, so they are checked
//!   against the router's own parser ([`card_read_path`]) instead.
//! - Every planned operation (`x-nv-stx-stage`) answers 501 `unsupported_feature` with `ERR_FEATURE_PLANNED` to the
//!   session's creator (SEAM-17 INV-MGT-34; nv-stx3's ruling (a) on #1798, 10 November 2026), while an undocumented
//!   path stays the concealed 404 (PRESERVE: the unknown path below).
//! - Every `/dev/v1` row of the action gate is a served operation of the document, and every served operation's
//!   `x-nv-stx-action` is what the gate requires for it (none: the gate does not list it).

use std::collections::BTreeSet;
use std::net::SocketAddr;

use nv_stx_auth::local::PasswordPolicy;
use nv_stx_types::id::NodeId;
use serde_json::Value;

use super::dev::device;
use super::{PASSWORD, ask, client, login};
use crate::api::actions::{self, ROUTE_ACTIONS, Required};
use crate::api::dev::{
    CardRead, DeploymentPath, FaultPath, card_read_path, deployment_path, dump_fetch_path,
    fault_path, profiles_path,
};
use crate::store::tests::scratch;
use crate::store::{ConsoleStore, Rec, TxnError};
use crate::{TLS_CERT_FILE, init, prepare};

pub(super) const DOC: &str = include_str!("../../../../schemas/openapi/nv-stx-dev.v1.openapi.json");

/// `(METHOD, path template, operation)`, by path (serde_json's map order).
pub(super) fn operations(doc: &Value) -> Vec<(String, String, Value)> {
    let mut out = Vec::new();
    for (path, item) in doc["paths"].as_object().unwrap() {
        for (m, op) in item.as_object().unwrap() {
            if m != "parameters" {
                out.push((m.to_uppercase(), path.clone(), op.clone()));
            }
        }
    }
    out
}

pub(super) fn planned(op: &Value) -> bool {
    op.get("x-nv-stx-stage").is_some()
}

/// The template with each `{name}` replaced: the session, the card, record 1, the artifact, or a placeholder.
pub(super) fn concrete(template: &str, ds: &str, card: &str, digest: &str) -> String {
    template
        .split('/')
        .map(|s| match s {
            "{session_id}" => ds,
            "{node_id}" => card,
            "{seq}" => "1",
            "{artifact_digest}" => digest,
            s if s.starts_with('{') => "x1",
            s => s,
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// The template as an action-gate pattern (`*` = one segment).
fn pattern(template: &str) -> String {
    template
        .split('/')
        .map(|s| if s.starts_with('{') { "*" } else { s })
        .collect::<Vec<_>>()
        .join("/")
}

fn request(method: &str, path: &str, auth: &str, body: Option<&Value>) -> String {
    let auth = format!("authorization: Bearer {auth}\r\n");
    match body {
        Some(b) => {
            let b = b.to_string();
            format!(
                "{method} {path} HTTP/1.1\r\nhost: localhost\r\n{auth}content-type: application/json\r\ncontent-length: {}\r\n\r\n{b}",
                b.len()
            )
        }
        None => format!("{method} {path} HTTP/1.1\r\nhost: localhost\r\n{auth}\r\n"),
    }
}

/// The schema `s`, its `$ref` followed.
fn resolve<'a>(doc: &'a Value, s: &'a Value) -> &'a Value {
    match s.get("$ref").and_then(Value::as_str) {
        Some(r) => doc.pointer(r.strip_prefix('#').unwrap()).unwrap(),
        None => s,
    }
}

fn keys(v: &Value) -> BTreeSet<String> {
    v.as_object().unwrap().keys().cloned().collect()
}

/// The members `schema` requires.
fn required(schema: &Value) -> BTreeSet<String> {
    schema["required"]
        .as_array()
        .map(|r| r.iter().map(|x| x.as_str().unwrap().to_owned()).collect())
        .unwrap_or_default()
}

/// `got`'s members are the schema's: every member it lists as required, and nothing it does not list (a member
/// listed but not required, such as a captured bundle's `document`, may be absent). Where every member is required,
/// as in every success view but `BundleView` and `DeploymentView`, this is exact equality.
fn assert_members(got: &Value, schema: &Value, what: &str) {
    let (have, props, need) = (keys(got), keys(&schema["properties"]), required(schema));
    assert!(
        have.is_subset(&props),
        "{what}: {have:?} not within {props:?}"
    );
    assert!(
        need.is_subset(&have),
        "{what}: {need:?} not all in {have:?}"
    );
}

/// A JSON success body has the members of its documented schema (a list: `items`, then each item's).
fn assert_shape(doc: &Value, op: &Value, status: u16, body: &str, what: &str) {
    let r = &op["responses"][status.to_string()];
    assert!(r.is_object(), "{what}: {status} is not documented");
    let schema = resolve(doc, &r["content"]["application/json"]["schema"]);
    let got: Value = serde_json::from_str(body).unwrap();
    let props = keys(&schema["properties"]);
    assert_members(&got, schema, what);
    if props == BTreeSet::from(["items".to_owned()]) {
        let item = resolve(doc, &schema["properties"]["items"]["items"]);
        for x in got["items"].as_array().unwrap() {
            assert_members(x, item, &format!("{what} item"));
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn every_served_dev_v1_operation_is_routed_and_every_planned_one_is_not() {
    let doc: Value = serde_json::from_str(DOC).unwrap();
    let d = scratch("dev-openapi");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let card = NodeId::from_bytes([0x52; 16]).unwrap().to_text();
    {
        let s = ConsoleStore::open(&d).unwrap();
        let seeded: Result<(), TxnError<()>> =
            s.transact(|_| Ok((vec![Rec::Device(device(&card, &["dev"]))], ())));
        assert!(seeded.is_ok());
    }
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
            console,
        ));
        let c = client(
            &std::fs::read(d.join(TLS_CERT_FILE)).unwrap(),
            &[&rustls::version::TLS13],
        );
        let ask = |req: String| ask(&c, addr, req);
        let (_, body) = ask(login("root-admin", PASSWORD)).await.unwrap();
        let admin = serde_json::from_str::<Value>(&body).unwrap()["access_token"]
            .as_str()
            .unwrap()
            .to_owned();
        let new_session = serde_json::json!({
            "cards": [card],
            "workspace": "ws-openapi",
            "permitted_operations": ["builds", "artifacts", "runs", "bundles", "core_bootstraps", "faults", "deployments"],
        });
        let (st, body) = ask(request("POST", "/dev/v1/sessions", &admin, Some(&new_session)))
            .await
            .unwrap();
        assert_eq!(st, 201, "{body}");
        let ds = serde_json::from_str::<Value>(&body).unwrap()["session_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let digest = format!("sha256:{}", "ab".repeat(32));
        // the request bodies of the console's creates (dev.rs request structs)
        let create_body = |template: &str| -> Value {
            match template.rsplit('/').next().unwrap() {
                "sessions" => new_session.clone(),
                "os-actions" => {
                    serde_json::json!({"card": card, "action": "inspect", "unit": "nv-stx-agent.service"})
                }
                "builds" => serde_json::json!({"package": "nv-stx-plugin-hello", "profile": "dev"}),
                "runs" => serde_json::json!({
                    "scenario": "ct-con/smoke", "seed": "7", "heartbeat": {"source": "driver"},
                }),
                "artifacts" => serde_json::json!({
                    "artifact_digest": digest, "package": "nv-stx-plugin-hello",
                    "target": "aarch64-unknown-linux-gnu", "abi": "nvx-abi-1",
                }),
                "bundles" => serde_json::json!({"label": "repro-1", "artifact_digests": [digest]}),
                "faults" => serde_json::json!({
                    "failpoint": "mgt.journal.after_persist_before_reply",
                    "target": {"node_id": card, "service": "nv-stx-agent"},
                    "action": {"delay": {"ms": 5}}, "trigger": "always",
                    "lifetime": {"max_hits": 1, "expires_ms": 60000},
                }),
                "deployments" => {
                    serde_json::json!({"artifact_digest": digest, "artifact_kind": "core", "target": card})
                }
                "dumps" => serde_json::json!({"installation_id": format!("in_{}", "1".repeat(26))}),
                "profiles" => {
                    serde_json::json!({"installation_id": format!("in_{}", "1".repeat(26)), "seconds": 1})
                }
                "core-bootstraps" => serde_json::json!({
                    "host_key_fingerprint": format!("SHA256:{}", "Ab1+/".repeat(8) + "xyz"),
                    "account": "ubuntu", "artifact_digest": digest,
                    "verification": "not_required_development",
                }),
                _ => serde_json::json!({}),
            }
        };

        // PRESERVE: an undocumented path under the caller's own session is the concealed 404
        let (st, out) = ask(request("GET", &format!("/dev/v1/sessions/{ds}/no-such-route"), &admin, None))
            .await
            .unwrap();
        assert_eq!((st, serde_json::from_str::<Value>(&out).unwrap()["code"].clone()), (404, "not_found".into()));

        let all = operations(&doc);
        let is_create = |(m, _, op): &&(String, String, Value)| {
            m == "POST" && op.get("requestBody").is_some()
        };
        let is_stop = |(_, t, _): &&(String, String, Value)| t.ends_with("/{session_id}/stop");
        // creates first, in path order (artifacts precede the bundle and the core bootstrap that name one), then the
        // rest, then stop
        let order: Vec<&(String, String, Value)> = all
            .iter()
            .filter(is_create)
            .chain(all.iter().filter(|o| !is_create(o) && !is_stop(o)))
            .chain(all.iter().filter(is_stop))
            .collect();
        assert_eq!(order.len(), all.len());
        let (mut served, mut held) = (0, 0);
        for (m, template, op) in order {
            let path = concrete(template, &ds, &card, &digest);
            let what = format!("{m} {template}");
            let body = (m == "POST").then(|| create_body(template));
            let mut req = request(m, &path, &admin, body.as_ref());
            if m == "POST" && template.ends_with("/deployments") {
                // a deployment is a deployment job: its create takes an Idempotency-Key
                req = req.replacen(
                    "host: localhost\r\n",
                    "host: localhost\r\nidempotency-key: ik-openapi-deploy-0001\r\n",
                    1,
                );
            }
            let (st, out) = ask(req).await.unwrap();
            if planned(op) {
                held += 1;
                let got: Value = serde_json::from_str(&out).unwrap();
                assert_eq!(
                    (st, got["code"].clone(), got["detail_code"].clone()),
                    (501, "unsupported_feature".into(), "ERR_FEATURE_PLANNED".into()),
                    "{what}: a planned operation is unsupported_feature (INV-MGT-34), not served"
                );
                assert!(op["responses"]["501"].is_object(), "{what}: 501 undocumented");
                continue;
            }
            served += 1;
            if let Some(read) = card_read_path(&path) {
                // routed by the parser api.rs dispatches on; answered 404 here only because the session is not active
                let want = if template.ends_with("/capabilities") {
                    CardRead::Capabilities
                } else if template.ends_with("/processes") {
                    CardRead::Processes
                } else if template.ends_with("/dumps") {
                    CardRead::Dumps
                } else if template.ends_with("/test-clock") {
                    CardRead::TestClock
                } else {
                    CardRead::State
                };
                assert_eq!(read, (ds.as_str(), card.as_str(), want), "{what}");
                // the dump capture is the one card call that is a POST (S2.11 slice 2) and the test-clock set the one
                // that is a PUT (SEAM-06 test-clock slice (c)); both need the same active session and live channel
                assert!(
                    m == "GET"
                        || (m == "POST" && want == CardRead::Dumps)
                        || (m == "PUT" && want == CardRead::TestClock),
                    "{what}"
                );
                assert_eq!(st, 404, "{what}: {out}");
                continue;
            }
            if let Some((s, n, cp, q)) = dump_fetch_path(&path) {
                // routed by the parser api.rs dispatches on (S2.11 slice 2b); 404 here because the session is not
                // active, which is checked before the query
                assert_eq!((s, n, cp, q), (ds.as_str(), card.as_str(), "x1", None), "{what}");
                assert_eq!(m, "GET", "{what}");
                assert_eq!(st, 404, "{what}: {out}");
                continue;
            }
            if let Some((s, n)) = profiles_path(&path) {
                // routed by the parser api.rs dispatches on (S2.11 slice 3); 404 here because the session is not
                // active, which is checked before the body
                assert_eq!((s, n), (ds.as_str(), card.as_str()), "{what}");
                assert_eq!(m, "POST", "{what}");
                assert_eq!(st, 404, "{what}: {out}");
                continue;
            }
            if let Some(FaultPath::Item(s, n)) = fault_path(&path) {
                // routed by the parser api.rs dispatches on; answered 404 here only because no fault exists: the
                // created session pins no card, so the create above is CON_TARGET_MISMATCH and records nothing
                assert_eq!((s, n), (ds.as_str(), 1), "{what}");
                assert!(m == "GET" || m == "DELETE", "{what}");
                assert_eq!(st, 404, "{what}: {out}");
                continue;
            }
            if let Some(DeploymentPath::Item(s, dj)) = deployment_path(&path) {
                // routed by the parser api.rs dispatches on; answered 404 here only because no deployment exists: the
                // card delegates `dev` only, so the create below is CON_ACTION_NOT_DELEGATED and records nothing
                assert_eq!((s, dj), (ds.as_str(), "x1"), "{what}");
                assert_eq!(m, "GET", "{what}");
                assert_eq!(st, 404, "{what}: {out}");
                continue;
            }
            if template.ends_with("/faults") && m == "POST" {
                let got: Value = serde_json::from_str(&out).unwrap();
                assert_eq!((st, got["detail_code"].clone()), (403, "CON_TARGET_MISMATCH".into()), "{what}");
            }
            if template.ends_with("/deployments") && m == "POST" {
                // the handler's own refusal: the card's binding does not delegate core_upgrade
                let got: Value = serde_json::from_str(&out).unwrap();
                assert_eq!((st, got["detail_code"].clone()), (403, "CON_ACTION_NOT_DELEGATED".into()), "{what}");
            }
            assert_ne!(st, 404, "{what}: a served operation is routed: {out}");
            if (200..300).contains(&st) {
                assert_shape(&doc, op, st, &out, &what);
            } else {
                assert!(op["responses"][st.to_string()].is_object(), "{what}: {st} undocumented: {out}");
            }
        }
        // 11 planned: the whole D/debug-sessions family is retired by q78 (SEAM-17 owner ruling, 10 November 2026), the
        // four D/runs operations are served since WP-D1-09, D/reset and D/reseed since WP-D1-04 task 5, the four
        // D/faults operations since S2.13 WP-D1-13, and the three D/deployments operations since S2.6
        // the third card read, D/cards/{node_id}/processes, since S2.11, the two D/cards/{node_id}/dumps operations
        // (list and capture) since S2.11 slice 2, the core fetch since slice 2b, the profile start since slice 3,
        // D/bundles/{seq}/export since S2.13 EX-D1-15 (here a requested bundle's export: ERR_FAILED_PREREQUISITE), and the
        // two D/cards/{node_id}/test-clock operations (read and set) since test-clock slice (c) of SEAM-06
        assert_eq!((served, held), (44, 11));
        server.abort();
    });
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn the_action_gate_rows_are_the_document_s() {
    let doc: Value = serde_json::from_str(DOC).unwrap();
    let all = operations(&doc);
    // every /dev/v1 row of the gate is a served operation of the document
    let rows: Vec<_> = ROUTE_ACTIONS
        .iter()
        .filter(|r| r.path.starts_with("/dev/v1"))
        .collect();
    assert!(!rows.is_empty());
    for r in rows {
        let at: Vec<_> = all
            .iter()
            .filter(|(m, t, _)| pattern(t) == r.path && (r.method == "*" || r.method == m))
            .collect();
        assert!(
            !at.is_empty(),
            "{} {} is not in the document",
            r.method,
            r.path
        );
        for (m, t, op) in at {
            if r.method == "*" && planned(op) {
                continue; // a wildcard row also matches a method the router does not serve
            }
            assert!(!planned(op), "{m} {t} is served but marked planned");
        }
    }
    // every served operation's x-nv-stx-action is what the gate requires
    let (ds, card, digest) = (
        "ds_00000000000000000000000001",
        "nd_00000000000000000000000001",
        format!("sha256:{}", "ab".repeat(32)),
    );
    for (m, t, op) in all.iter().filter(|(_, _, op)| !planned(op)) {
        let path = concrete(t, ds, card, &digest);
        let need = actions::required(m, &path);
        match op.get("x-nv-stx-action").and_then(Value::as_str) {
            Some(a) => assert!(
                matches!(need, Required::Action { action, .. } if action == a),
                "{m} {t}: {need:?}"
            ),
            None => assert_eq!(need, Required::Unlisted, "{m} {t}"),
        }
    }
}
