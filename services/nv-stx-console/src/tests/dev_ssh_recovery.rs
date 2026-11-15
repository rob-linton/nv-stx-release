//! S2.12 (WP-D1-12 task 1), end to end over loopback TLS: a development session's `ssh_recovery` scope (SEAM-17
//! §3.18.5 `SshRecoveryScope`: card host identity pin, account, allowed actions).
//!
//! - ALLOW: a create with a valid scope stores it and every read returns it (the card filled in from a one-card
//!   session; named explicitly in a two-card one), with the named card's own registered management-key fingerprint
//!   (XO M1 ruling, #2548); a create without one returns `null`; both survive a store reopen.
//! - DENY: an account that is not a login name, a fingerprint not in OpenSSH's SHA-256 form, an empty or repeated
//!   action list, an unknown action, a card outside the session, no card in a two-card session, an extra member (a
//!   key) and a client-chosen management-key fingerprint are each 400 `ERR_MALFORMED_MESSAGE`, and none writes a
//!   session.
//! - An old stored session record, written before the field existed, still loads (with no scope), and a session
//!   without a scope still encodes without the member.

use std::net::SocketAddr;

use nv_stx_auth::local::PasswordPolicy;
use nv_stx_types::id::NodeId;
use serde_json::{Value, json};

use super::dev::device;
use super::{PASSWORD, ask, client, code, login};
use crate::store::tests::scratch;
use crate::store::{ConsoleStore, DevSession, OsActionKind, Rec, TxnError};
use crate::{TLS_CERT_FILE, init, prepare};

const SESSIONS: &str = "/dev/v1/sessions";

fn fingerprint() -> String {
    format!("SHA256:{}", "Ab1+/".repeat(8) + "xyz")
}

fn post(auth: &str, body: &Value) -> String {
    let body = body.to_string();
    format!(
        "POST {SESSIONS} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {auth}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn get(path: &str, auth: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {auth}\r\n\r\n")
}

fn create(cards: &[&str], ssh_recovery: Option<Value>) -> Value {
    let mut v = json!({
        "cards": cards,
        "workspace": "ws-recover",
        "permitted_operations": ["builds"],
    });
    if let Some(s) = ssh_recovery {
        v["ssh_recovery"] = s;
    }
    v
}

#[test]
fn a_session_stores_and_returns_its_ssh_recovery_scope_and_a_malformed_scope_is_refused() {
    let d = scratch("dev-ssh-recovery");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let card = NodeId::from_bytes([0x41; 16]).unwrap().to_text();
    let other = NodeId::from_bytes([0x42; 16]).unwrap().to_text();
    let outside = NodeId::from_bytes([0x43; 16]).unwrap().to_text();
    {
        let s = ConsoleStore::open(&d).unwrap();
        let seeded: Result<(), TxnError<()>> = s.transact(|_| {
            Ok((
                vec![
                    Rec::Device(device(&card, &["dev"])),
                    Rec::Device({
                        let mut d = device(&other, &["dev"]);
                        d.fingerprint = "nvfp1:other".to_owned();
                        d
                    }),
                    Rec::Device(device(&outside, &["dev"])),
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
    let (one, two, none) = rt.block_on(async {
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
        let (c, o) = (card.as_str(), other.as_str());
        let valid = || json!({"host_key_sha256": fingerprint(), "account": "ubuntu", "actions": ["inspect"]});
        let with = |k: &str, v: Value| {
            let mut s = valid();
            s[k] = v;
            s
        };

        // DENY: each malformed scope is 400 ERR_MALFORMED_MESSAGE and writes no session
        let mut extra = valid();
        // a plain marker, not key material
        extra["private_key"] = json!("canary-ssh-private-key-7e31b0");
        // the pinned management key comes from the card's registration only, never from the client
        let chosen = with("management_key_fingerprint", json!("nvfp1:other"));
        let cases: Vec<(&str, Vec<&str>, Value)> = vec![
            ("an account with a shell metacharacter", vec![c], with("account", json!("ubuntu;id"))),
            ("an upper-case account", vec![c], with("account", json!("Ubuntu"))),
            ("an empty account", vec![c], with("account", json!(""))),
            ("an account over 32 bytes", vec![c], with("account", json!("a".repeat(33)))),
            ("an MD5 fingerprint", vec![c], with("host_key_sha256", json!("MD5:aa:bb:cc"))),
            ("a short fingerprint", vec![c], with("host_key_sha256", json!("SHA256:abc"))),
            ("a padded fingerprint", vec![c], with("host_key_sha256", json!(format!("{}=", fingerprint())))),
            ("no actions", vec![c], with("actions", json!([]))),
            ("a repeated action", vec![c], with("actions", json!(["inspect", "inspect"]))),
            ("an unknown action", vec![c], with("actions", json!(["inspect", "shell"]))),
            ("a card outside the session", vec![c], with("card", json!(outside))),
            ("a card that is no node ID", vec![c], with("card", json!("bf3"))),
            ("no card in a two-card session", vec![c, o], valid()),
            ("a key beside the scope", vec![c], extra),
            ("a client-chosen management-key fingerprint", vec![c], chosen),
        ];
        for (what, cards, scope) in cases {
            let (st, body) = ask(post(&admin, &create(&cards, Some(scope)))).await.unwrap();
            assert_eq!(
                (st, code(&body).as_str()),
                (400, "ERR_MALFORMED_MESSAGE"),
                "{what}: {body}"
            );
        }
        let (st, body) = ask(get(SESSIONS, &admin)).await.unwrap();
        assert_eq!(
            (st, serde_json::from_str::<Value>(&body).unwrap()["items"].as_array().map(Vec::len)),
            (200, Some(0)),
            "{body}"
        );

        // ALLOW: a one-card session's scope takes the session's card
        let (st, body) = ask(post(&admin, &create(&[c], Some(valid())))).await.unwrap();
        assert_eq!(st, 201, "{body}");
        let created: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            created["ssh_recovery"],
            json!({"card": card, "host_key_sha256": fingerprint(), "account": "ubuntu",
                "management_key_fingerprint": "nvfp1:test", "actions": ["inspect"]})
        );
        let one = created["session_id"].as_str().unwrap().to_owned();
        let (st, body) = ask(get(&format!("{SESSIONS}/{one}"), &admin)).await.unwrap();
        assert_eq!((st, serde_json::from_str::<Value>(&body).unwrap()), (200, created));

        // ALLOW: a two-card session names its card; both actions
        let scope = json!({"card": other, "host_key_sha256": fingerprint(), "account": "_nvstx-ops", "actions": ["restart", "inspect"]});
        let (st, body) = ask(post(&admin, &create(&[c, o], Some(scope.clone()))))
            .await
            .unwrap();
        assert_eq!(st, 201, "{body}");
        let two_view: Value = serde_json::from_str(&body).unwrap();
        // the named card's own key, not the session's first card's
        let mut stored = scope.clone();
        stored["management_key_fingerprint"] = json!("nvfp1:other");
        assert_eq!(two_view["ssh_recovery"], stored);
        let two = two_view["session_id"].as_str().unwrap().to_owned();

        // ALLOW: no scope is null
        let (st, body) = ask(post(&admin, &create(&[c], None))).await.unwrap();
        assert_eq!(st, 201, "{body}");
        let none_view: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(none_view["ssh_recovery"], Value::Null, "{body}");
        let none = none_view["session_id"].as_str().unwrap().to_owned();
        let (st, body) = ask(get(SESSIONS, &admin)).await.unwrap();
        assert_eq!(st, 200, "{body}");
        let items = serde_json::from_str::<Value>(&body).unwrap()["items"].clone();
        assert_eq!(items.as_array().map(Vec::len), Some(3), "{body}");
        server.abort();
        (one, two, none)
    });
    // durable: the store replays each scope as written
    let s = ConsoleStore::open(&d).unwrap();
    let scope_of = |ds: &str| {
        s.read(|e| e.session(ds).unwrap().ssh_recovery.clone())
            .unwrap()
    };
    let one = scope_of(&one).unwrap();
    assert_eq!(
        (
            one.card.as_str(),
            one.account.as_str(),
            one.actions.as_slice()
        ),
        (card.as_str(), "ubuntu", [OsActionKind::Inspect].as_slice())
    );
    let two = scope_of(&two).unwrap();
    assert_eq!(
        (
            two.card.as_str(),
            two.management_key_fingerprint.as_str(),
            two.actions.as_slice()
        ),
        (
            other.as_str(),
            "nvfp1:other",
            [OsActionKind::Restart, OsActionKind::Inspect].as_slice()
        )
    );
    assert_eq!(scope_of(&none), None);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn an_old_session_record_without_the_scope_still_loads_and_a_session_without_one_encodes_without_it()
 {
    // a `dev_session` record as main wrote it before `ssh_recovery` existed
    let old = json!({
        "id": "ds_00000000000000000000000001",
        "cards": ["nd_00000000000000000000000001"],
        "development_epochs": [],
        "workspace": "ws-old",
        "permitted_operations": ["builds"],
        "external_test_endpoints": [],
        "state": "active",
        "created_by": "pr_00000000000000000000000001",
        "created_unix_ms": 1,
        "expires_unix_ms": 2
    });
    let x: DevSession = serde_json::from_value(old.clone()).unwrap();
    assert_eq!(x.ssh_recovery, None);
    assert_eq!(serde_json::to_value(&x).unwrap(), old);
    // and one with the scope round-trips it
    let mut new = old;
    new["ssh_recovery"] = json!({
        "card": "nd_00000000000000000000000001",
        "host_key_sha256": fingerprint(),
        "account": "ubuntu",
        "management_key_fingerprint": "nvfp1:test",
        "actions": ["inspect", "restart"]
    });
    let y: DevSession = serde_json::from_value(new.clone()).unwrap();
    assert_eq!(serde_json::to_value(&y).unwrap(), new);
    // an unknown member inside a stored scope is refused, as everywhere in the record
    new["ssh_recovery"]["password"] = json!("x");
    assert!(serde_json::from_value::<DevSession>(new).is_err());
}
