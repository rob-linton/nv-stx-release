//! WP-D1-01 T5 (the rest), end to end over loopback TLS: `GET` and `PUT
//! /v1/system/registered-devices/{device_id}/desired-state` (SEAM-23 §3.15.2, §11 `console:devices.admin`).
//!
//! - DENY, each leaving the device at desired-state revision 0 with no C1 record written:
//!   - no credential or a node's token is 401; a session under `must_change` is 403 `AUZ_DENIED`;
//!   - no `If-Match` is 428 `ERR_PRECONDITION_REQUIRED`; a revision this device does not have is 412;
//!   - a malformed body is `ERR_MALFORMED_MESSAGE`: a tag instead of a digest, an upper-case digest, a bad package ID,
//!     an unknown `desired_state`, a repeated package, 65 staged artifacts, a `node_config` at revision 0, and any
//!     unknown field, a development-mode one included (INV-CON-29);
//!   - the planned `receipt` opt-in is an unknown field (`ERR_MALFORMED_MESSAGE`): every revision is receipted
//!     (§3.15.3, WP-D1-01 T5; the receipt's delivery is `tests/channel.rs`'s);
//!   - a revoked device is 409 `CON_CREDENTIAL_REVOKED`; an unknown device is the concealed 404.
//! - ALLOW: `PUT` at `"r0"` answers revision 1 with `staged` sorted and without repeats and its receipt `pending` (no
//!   live session); `GET` reads it back; `"r0"`
//!   is then stale; `PUT {}` at `"r1"` empties it at revision 2. The store has both revisions' C1 records
//!   `con.desired_state.updated` (action 21, the administrator, the device's node; details 0→1, then 1→2) and keeps
//!   revision 2 across a reopen.

use std::net::SocketAddr;

use nv_stx_auth::local::PasswordPolicy;
use nv_stx_telemetry::audit::kinds::CON_DESIRED_STATE_UPDATED;
use nv_stx_telemetry::audit::proto::audit_details::Details;
use nv_stx_types::id::{NodeId, PrincipalId};

use super::dev::device;
use super::enroll::{get, val};
use super::{PASSWORD, ask, client, code, login, node_token};
use crate::store::tests::scratch;
use crate::store::{ConsoleStore, Enrollment, Rec, RegisteredDevice, TxnError};
use crate::{TLS_CERT_FILE, init, prepare};

const DEVICES: &str = "/v1/system/registered-devices";
const CORE: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const A1: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B2: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn put(path: &str, auth: Option<&str>, if_match: &[&str], body: &serde_json::Value) -> String {
    let body = body.to_string();
    let auth = auth.map_or_else(String::new, |a| format!("authorization: Bearer {a}\r\n"));
    let if_match: String = if_match
        .iter()
        .map(|m| format!("if-match: {m}\r\n"))
        .collect();
    format!(
        "PUT {path} HTTP/1.1\r\nhost: localhost\r\n{auth}{if_match}content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// One `con.desired_state.updated` C1 record: (action, principal, node, from_revision, to_revision).
type DesiredRecord = (u32, Option<String>, Option<String>, u64, u64);

/// The `con.desired_state.updated` C1 records.
fn desired_records(e: &Enrollment) -> Vec<DesiredRecord> {
    let views = crate::store::tests::c1_view(e);
    e.c1.iter()
        .zip(views)
        .filter_map(|(r, v)| {
            let d = nv_stx_telemetry::audit::decode(&r.event).expect("a C1 event decodes");
            let ev = d.event();
            if ev.kind_code != CON_DESIRED_STATE_UPDATED {
                return None;
            }
            let Some(Details::ConDesiredStateUpdated(x)) =
                ev.details.as_ref().and_then(|x| x.details.clone())
            else {
                panic!("con.desired_state.updated without its details");
            };
            Some((
                v.action,
                v.principal,
                v.node,
                x.from_revision,
                x.to_revision,
            ))
        })
        .collect()
}

#[test]
#[allow(clippy::too_many_lines)]
fn a_desired_state_put_needs_an_admin_and_the_revision_and_is_recorded_with_it() {
    let d = scratch("desired");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let a = NodeId::from_bytes([0x51; 16]).unwrap().to_text();
    let revoked = NodeId::from_bytes([0x52; 16]).unwrap().to_text();
    {
        let s = ConsoleStore::open(&d).unwrap();
        let seeded: Result<(), TxnError<()>> = s.transact(|_| {
            Ok((
                vec![
                    Rec::Device(device(&a, &["observe"])),
                    Rec::Device(RegisteredDevice {
                        state: crate::api::channel::REVOKED.to_owned(),
                        ..device(&revoked, &["observe"])
                    }),
                ],
                (),
            ))
        });
        assert!(seeded.is_ok());
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut admin_id = None;
    rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let (console, cfg) = prepare(&d, addr, None, PasswordPolicy::FLOOR).unwrap();
        let held = std::sync::Arc::clone(&console);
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
        let admin = val(&body)["access_token"].as_str().unwrap().to_owned();
        let principal = PrincipalId::parse_text(
            val(&body)["session"]["principal"]["principal_id"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        admin_id = Some(principal.to_text());
        let node = node_token();
        let item = format!("{DEVICES}/{a}/desired-state");
        let good = serde_json::json!({
            "core": CORE,
            "staged": [B2, A1, B2],
            "installations": [{"package_id": "hello-plugin", "artifact_digest": A1, "desired_state": "enabled"}],
            "node_config": {"document_digest": B2, "revision": 3},
        });
        let unchanged = || async {
            let (st, body) = ask(get(&item, Some(&admin))).await.unwrap();
            assert_eq!(st, 200, "{body}");
            let v = val(&body);
            assert_eq!(
                (
                    v["node_id"].clone(),
                    v["revision"].clone(),
                    v["staged"].clone(),
                    v["installations"].clone()
                ),
                (
                    serde_json::json!(a),
                    serde_json::json!(0),
                    serde_json::json!([]),
                    serde_json::json!([])
                ),
                "{body}"
            );
            assert!(v.get("core").is_none(), "{body}");
        };
        unchanged().await;

        // DENY: no credential or a node's token, on the GET and the PUT
        for t in [None, Some(node.as_str())] {
            let (st, body) = ask(get(&item, t)).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (401, "AUZ_TOKEN_INVALID"), "{body}");
            let (st, body) = ask(put(&item, t, &["\"r0\""], &good)).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (401, "AUZ_TOKEN_INVALID"), "{body}");
        }
        // DENY: a session under must_change
        held.store().set_must_change(principal, true).unwrap();
        let (st, body) = ask(put(&item, Some(&admin), &["\"r0\""], &good)).await.unwrap();
        assert_eq!((st, code(&body).as_str()), (403, "AUZ_DENIED"), "{body}");
        held.store().set_must_change(principal, false).unwrap();
        // DENY: a missing, stale or repeated If-Match
        let (st, body) = ask(put(&item, Some(&admin), &[], &good)).await.unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (428, "ERR_PRECONDITION_REQUIRED"),
            "{body}"
        );
        for m in [&["\"r1\""][..], &["r0"], &["\"r0\"", "\"r0\""]] {
            let (st, body) = ask(put(&item, Some(&admin), m, &good)).await.unwrap();
            assert_eq!(
                (st, code(&body).as_str()),
                (412, "ERR_REVISION_CONFLICT"),
                "{m:?}: {body}"
            );
        }
        // DENY: malformed documents, unknown fields (a development-mode one included: INV-CON-29)
        let many: Vec<String> = (0..65).map(|i| format!("sha256:{i:064x}")).collect();
        for bad in [
            serde_json::json!({"core": "latest"}),
            serde_json::json!({"core": format!("sha256:{}", "A".repeat(64))}),
            serde_json::json!({"staged": many}),
            serde_json::json!({"installations": [{"package_id": "Hello", "artifact_digest": A1, "desired_state": "enabled"}]}),
            serde_json::json!({"installations": [{"package_id": "hello", "artifact_digest": A1, "desired_state": "running"}]}),
            serde_json::json!({"installations": [
                {"package_id": "hello", "artifact_digest": A1, "desired_state": "enabled"},
                {"package_id": "hello", "artifact_digest": B2, "desired_state": "disabled"},
            ]}),
            serde_json::json!({"installations": [{"package_id": "hello", "artifact_digest": A1, "desired_state": "enabled", "config": "x"}]}),
            serde_json::json!({"node_config": {"document_digest": B2, "revision": 0}}),
            serde_json::json!({"development_mode": true}),
            serde_json::json!({"mode": "development"}),
            serde_json::json!({"revision": 7}),
        ] {
            let (st, body) = ask(put(&item, Some(&admin), &["\"r0\""], &bad)).await.unwrap();
            assert_eq!(
                (st, code(&body).as_str()),
                (400, "ERR_MALFORMED_MESSAGE"),
                "{bad}: {body}"
            );
        }
        // DENY: the planned `receipt` opt-in is gone (WP-D1-01 T5: every revision is receipted, §3.15.3), so it is an
        // unknown field like any other
        let mut with_receipt = good.clone();
        with_receipt["receipt"] = serde_json::json!(true);
        let (st, body) = ask(put(&item, Some(&admin), &["\"r0\""], &with_receipt))
            .await
            .unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (400, "ERR_MALFORMED_MESSAGE"),
            "{body}"
        );
        // DENY: a revoked device, an unknown device
        let (st, body) = ask(put(
            &format!("{DEVICES}/{revoked}/desired-state"),
            Some(&admin),
            &["\"r0\""],
            &good,
        ))
        .await
        .unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (409, "CON_CREDENTIAL_REVOKED"),
            "{body}"
        );
        let unknown = format!(
            "{DEVICES}/{}/desired-state",
            NodeId::from_bytes([0x53; 16]).unwrap().to_text()
        );
        let (st, _) = ask(put(&unknown, Some(&admin), &["\"r0\""], &good)).await.unwrap();
        assert_eq!(st, 404);
        let (st, _) = ask(get(&unknown, Some(&admin))).await.unwrap();
        assert_eq!(st, 404);
        unchanged().await;
        assert!(held.store().read(desired_records).unwrap().is_empty());

        // ALLOW: r0 → r1, staged sorted without repeats; read back; r0 is then stale
        let (st, body) = ask(put(&item, Some(&admin), &["\"r0\""], &good)).await.unwrap();
        assert_eq!(st, 200, "{body}");
        let v = val(&body);
        assert_eq!(v["revision"], 1, "{body}");
        assert_eq!(v["source"], "manual", "{body}");
        assert_eq!(v["core"], CORE, "{body}");
        assert_eq!(v["staged"], serde_json::json!([A1, B2]), "{body}");
        assert_eq!(v["installations"][0]["package_id"], "hello-plugin", "{body}");
        assert_eq!(v["node_config"]["revision"], 3, "{body}");
        // T5: the device has no live session, so revision 1's receipt is pending (sent when its session opens)
        assert_eq!(
            v["receipt"],
            serde_json::json!({"revision": 1, "state": "pending"}),
            "{body}"
        );
        assert!(v.get("desired_state_revision_seen").is_none(), "{body}");
        let (st, again) = ask(get(&item, Some(&admin))).await.unwrap();
        assert_eq!((st, val(&again)), (200, v), "{again}");
        let (st, body) = ask(put(&item, Some(&admin), &["\"r0\""], &good)).await.unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (412, "ERR_REVISION_CONFLICT"),
            "{body}"
        );
        // ALLOW: r1 → r2, emptied
        let (st, body) = ask(put(&item, Some(&admin), &["\"r1\""], &serde_json::json!({})))
            .await
            .unwrap();
        assert_eq!(st, 200, "{body}");
        let v = val(&body);
        assert_eq!(
            (v["revision"].clone(), v["staged"].clone(), v.get("core").is_none()),
            (serde_json::json!(2), serde_json::json!([]), true),
            "{body}"
        );
        server.abort();
    });
    // durable, and recorded with each revision
    drop(rt);
    let s = ConsoleStore::open(&d).unwrap();
    let revision = s
        .read(|e| {
            e.device(&a)
                .and_then(|x| x.desired.as_ref().map(|x| x.revision))
        })
        .unwrap();
    assert_eq!(revision, Some(2));
    let records = s.read(desired_records).unwrap();
    assert_eq!(
        records,
        vec![
            (21, admin_id.clone(), Some(a.clone()), 0, 1),
            (21, admin_id, Some(a.clone()), 1, 2),
        ]
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// One registration of `card` at `floor` (create, approve with its fingerprint, redeem): the redeem's body.
async fn register(
    ask: &impl AsyncAsk,
    card: &super::enroll::Card,
    admin: &str,
    floor: u64,
) -> serde_json::Value {
    use super::enroll::post;
    let auths = "/v1/system/device-authorizations";
    let (st, body) = ask
        .ask(post(auths, None, &card.create_at("localhost", None, floor)))
        .await;
    assert_eq!(st, 201, "{body}");
    let v = val(&body);
    let dz = v["device_authorization_id"].as_str().unwrap().to_owned();
    let device_code = v["device_code"].as_str().unwrap().to_owned();
    let approval = serde_json::json!({"expected_fingerprint": card.fingerprint(), "expected_request_nonce_sha256": card.nonce_sha256(), "delegated_actions": ["dev"], "reason": "lab"});
    let (st, body) = ask
        .ask(post(
            &format!("{auths}/{dz}/approve"),
            Some(admin),
            &approval,
        ))
        .await;
    assert_eq!(st, 200, "{body}");
    let (st, body) = ask
        .ask(post(
            &format!("{auths}/{dz}/redeem"),
            None,
            &card.redeem(&dz, &device_code, 1),
        ))
        .await;
    assert_eq!(st, 200, "{body}");
    val(&body)
}

/// The test's request function, so [`register`] can take it.
trait AsyncAsk {
    async fn ask(&self, req: String) -> (u16, String);
}

struct Asker<'a> {
    c: &'a tokio_rustls::TlsConnector,
    addr: SocketAddr,
}

impl AsyncAsk for Asker<'_> {
    async fn ask(&self, req: String) -> (u16, String) {
        ask(self.c, self.addr, req).await.unwrap()
    }
}

/// #1287 review M1 (the XO's follow-up): a re-registration keeps the desired state at its revision, so an `If-Match`
/// taken before it is still stale (412) and the next PUT continues from the kept revision.
#[test]
fn a_re_registration_keeps_the_desired_state_and_a_stale_revision_stays_stale() {
    let d = scratch("desired-rereg");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let card = super::enroll::Card::with_node(0x54);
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
        let asker = Asker { c: &c, addr };
        let (_, body) = asker.ask(login("root-admin", PASSWORD)).await;
        let admin = val(&body)["access_token"].as_str().unwrap().to_owned();
        let first = register(&asker, &card, &admin, 0).await;
        assert_eq!(first["binding_generation"], 1);
        let item = format!("{DEVICES}/{}/desired-state", card.node.to_text());
        let doc = serde_json::json!({"core": CORE, "staged": [A1]});
        for (m, want) in [("\"r0\"", 1), ("\"r1\"", 2)] {
            let (st, body) = asker.ask(put(&item, Some(&admin), &[m], &doc)).await;
            assert_eq!(
                (st, val(&body)["revision"].clone()),
                (200, serde_json::json!(want)),
                "{body}"
            );
        }
        // the same card registers again, at the next generation
        let second = register(&asker, &card, &admin, 1).await;
        assert_eq!(second["binding_generation"], 2);
        // ALLOW: the document and its revision are kept
        let (st, body) = asker.ask(get(&item, Some(&admin))).await;
        assert_eq!(st, 200, "{body}");
        let v = val(&body);
        assert_eq!(
            (v["revision"].clone(), v["core"].clone()),
            (serde_json::json!(2), serde_json::json!(CORE)),
            "{body}"
        );
        // DENY: an If-Match taken before the re-registration (r0, r1) stays stale
        for m in ["\"r0\"", "\"r1\""] {
            let (st, body) = asker
                .ask(put(&item, Some(&admin), &[m], &serde_json::json!({})))
                .await;
            assert_eq!(
                (st, code(&body).as_str()),
                (412, "ERR_REVISION_CONFLICT"),
                "{m}: {body}"
            );
        }
        // ALLOW: the next PUT continues from r2
        let (st, body) = asker
            .ask(put(
                &item,
                Some(&admin),
                &["\"r2\""],
                &serde_json::json!({}),
            ))
            .await;
        assert_eq!(
            (st, val(&body)["revision"].clone()),
            (200, serde_json::json!(3)),
            "{body}"
        );
        server.abort();
    });
    let _ = std::fs::remove_dir_all(&d);
}
