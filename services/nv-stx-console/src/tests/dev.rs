//! WP-D1-01 T1, end to end over loopback TLS: `/dev/v1/sessions` and the `dev_session` family.
//!
//! - ALLOW: an administrator's console session creates a session for a card registered with `dev` delegated: 201,
//!   state `created`, no epoch pinned yet; it is listed and read, and survives a store reopen.
//! - DENY: a node's `NodeMgmt` token or no credential is 401 on create and list; a card this console never registered
//!   is the concealed 404 and a card whose binding does not delegate `dev` is `CON_ACTION_NOT_DELEGATED`, and neither
//!   writes a session; a repeated card is malformed.
//! - OS actions (SEAM-23 §3.20.4): ALLOW: the administrator records a `restart` of a unit on the session's card (201,
//!   seq 1, unreconciled), listed and replayed. DENY: a node token or no credential is 401; a card the session did not
//!   pin is `CON_TARGET_MISMATCH`; an unknown session is the concealed 404; none writes a record.

use std::net::SocketAddr;

use nv_stx_auth::local::PasswordPolicy;
use nv_stx_types::id::NodeId;

use super::{PASSWORD, ask, client, code, login, node_token};
use crate::store::tests::scratch;
use crate::store::{ConsoleStore, Rec, RegisteredDevice, TxnError};
use crate::{TLS_CERT_FILE, init, prepare};

fn device(node: &str, actions: &[&str]) -> RegisteredDevice {
    RegisteredDevice {
        node_id: node.to_owned(),
        mk_spki_hex: "00".repeat(91),
        fingerprint: "nvfp1:test".to_owned(),
        binding_generation: 1,
        credential_generation: 1,
        delegation_revision: 1,
        delegated_actions: actions.iter().map(|a| (*a).to_owned()).collect(),
        state: "registered".to_owned(),
        device_authorization_id: "dz_test".to_owned(),
        registered_unix_ms: 1,
    }
}

fn post(path: &str, auth: Option<&str>, body: &serde_json::Value) -> String {
    let body = body.to_string();
    let auth = auth.map_or_else(String::new, |a| format!("authorization: Bearer {a}\r\n"));
    format!(
        "POST {path} HTTP/1.1\r\nhost: localhost\r\n{auth}content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn get(path: &str, auth: Option<&str>) -> String {
    let auth = auth.map_or_else(String::new, |a| format!("authorization: Bearer {a}\r\n"));
    format!("GET {path} HTTP/1.1\r\nhost: localhost\r\n{auth}\r\n")
}

fn val(body: &str) -> serde_json::Value {
    serde_json::from_str(body).unwrap()
}

#[test]
fn a_console_session_creates_a_dev_session_for_a_dev_card_and_a_node_token_or_an_undelegated_card_is_refused()
 {
    let d = scratch("dev");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let dev_card = NodeId::from_bytes([0x31; 16]).unwrap().to_text();
    let observe_card = NodeId::from_bytes([0x32; 16]).unwrap().to_text();
    let unknown_card = NodeId::from_bytes([0x33; 16]).unwrap().to_text();
    {
        let s = ConsoleStore::open(&d).unwrap();
        let seeded: Result<(), TxnError<()>> = s.transact(|_| {
            Ok((
                vec![
                    Rec::Device(device(&dev_card, &["dev", "observe"])),
                    Rec::Device(device(&observe_card, &["observe"])),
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
    let session_id = rt.block_on(async {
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
        let admin = val(&body)["access_token"].as_str().unwrap().to_owned();
        let node = node_token();
        let sessions = "/dev/v1/sessions";
        let request = |cards: &[&str]| {
            serde_json::json!({
                "cards": cards,
                "workspace": "ws-lab-1",
                "permitted_operations": ["dev.capabilities.get", "dev.workspace.reset"],
                "external_test_endpoints": ["https://s3.test.local:9000"],
            })
        };

        // DENY: a node token or no credential, on create and on list
        for a in [Some(node.as_str()), None] {
            let (st, body) = ask(post(sessions, a, &request(&[&dev_card])))
                .await
                .unwrap();
            assert_eq!(
                (st, code(&body).as_str()),
                (401, "AUZ_TOKEN_INVALID"),
                "{body}"
            );
            let (st, body) = ask(get(sessions, a)).await.unwrap();
            assert_eq!(
                (st, code(&body).as_str()),
                (401, "AUZ_TOKEN_INVALID"),
                "{body}"
            );
        }
        // DENY: a card this console never registered, a card without `dev`, and a repeated card; nothing written
        let (st, _) = ask(post(
            sessions,
            Some(&admin),
            &request(&[&dev_card, &unknown_card]),
        ))
        .await
        .unwrap();
        assert_eq!(st, 404);
        let (st, body) = ask(post(sessions, Some(&admin), &request(&[&observe_card])))
            .await
            .unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (403, "CON_ACTION_NOT_DELEGATED"),
            "{body}"
        );
        let (st, body) = ask(post(
            sessions,
            Some(&admin),
            &request(&[&dev_card, &dev_card]),
        ))
        .await
        .unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (400, "ERR_MALFORMED_MESSAGE"),
            "{body}"
        );
        let (st, body) = ask(get(sessions, Some(&admin))).await.unwrap();
        assert_eq!(
            (st, val(&body)["items"].as_array().map(Vec::len)),
            (200, Some(0)),
            "{body}"
        );

        // ALLOW: the administrator's session for the dev card
        let (st, body) = ask(post(sessions, Some(&admin), &request(&[&dev_card])))
            .await
            .unwrap();
        assert_eq!(st, 201, "{body}");
        let created = val(&body);
        let ds = created["session_id"].as_str().unwrap().to_owned();
        assert!(ds.starts_with("ds_"), "{ds}");
        assert_eq!(created["state"], "created");
        assert_eq!(created["cards"], serde_json::json!([dev_card]));
        assert_eq!(created["development_epochs"], serde_json::json!([]));
        assert_eq!(created["workspace"], "ws-lab-1");
        let (st, body) = ask(get(sessions, Some(&admin))).await.unwrap();
        assert_eq!(st, 200, "{body}");
        assert_eq!(val(&body)["items"][0]["session_id"], ds.as_str());
        let (st, body) = ask(get(&format!("{sessions}/{ds}"), Some(&admin)))
            .await
            .unwrap();
        assert_eq!((st, val(&body)), (200, created));
        let (st, _) = ask(get(&format!("{sessions}/ds_unknown"), Some(&admin)))
            .await
            .unwrap();
        assert_eq!(st, 404);

        // OS actions in the session
        let actions = format!("{sessions}/{ds}/os-actions");
        let restart = |card: &str| {
            serde_json::json!({"card": card, "action": "restart", "unit": "nv-stx-agent.service"})
        };
        for a in [Some(node.as_str()), None] {
            let (st, body) = ask(post(&actions, a, &restart(&dev_card))).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (401, "AUZ_TOKEN_INVALID"), "{body}");
            let (st, body) = ask(get(&actions, a)).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (401, "AUZ_TOKEN_INVALID"), "{body}");
        }
        // DENY: a card the session did not pin, and an unknown session; nothing written
        let (st, body) = ask(post(&actions, Some(&admin), &restart(&observe_card))).await.unwrap();
        assert_eq!((st, code(&body).as_str()), (403, "CON_TARGET_MISMATCH"), "{body}");
        let unknown_session = format!("{sessions}/ds_unknown/os-actions");
        let (st, _) = ask(post(&unknown_session, Some(&admin), &restart(&dev_card))).await.unwrap();
        assert_eq!(st, 404);
        let (st, body) = ask(get(&actions, Some(&admin))).await.unwrap();
        assert_eq!((st, val(&body)["items"].as_array().map(Vec::len)), (200, Some(0)), "{body}");
        // ALLOW: the administrator records the restart of the card's agent unit
        let (st, body) = ask(post(&actions, Some(&admin), &restart(&dev_card))).await.unwrap();
        assert_eq!(st, 201, "{body}");
        let recorded = val(&body);
        assert_eq!(recorded["seq"], 1);
        assert_eq!(recorded["card"], dev_card.as_str());
        assert_eq!(recorded["action"], "restart");
        assert_eq!(recorded["reconciled"], false);
        let (st, body) = ask(get(&actions, Some(&admin))).await.unwrap();
        assert_eq!((st, val(&body)["items"].clone()), (200, serde_json::json!([recorded])));
        server.abort();
        ds
    });
    // the session is durable: the store replays it
    let s = ConsoleStore::open(&d).unwrap();
    assert_eq!(
        s.read(|e| e.session(&session_id).map(|x| x.cards.clone()))
            .unwrap(),
        Some(vec![dev_card])
    );
    assert_eq!(
        s.read(|e| e
            .os_actions
            .iter()
            .map(|a| (a.session.clone(), a.seq))
            .collect::<Vec<_>>())
            .unwrap(),
        vec![(session_id, 1)]
    );
    let _ = std::fs::remove_dir_all(&d);
}
