//! WP-D3-29 task 1a, the production-role console (nv-stx3's SEAM-23 owner rulings D329a-R1..R7, 8 November 2026),
//! end to end over loopback TLS. Every DENY runs on a production console and is paired with the same request ALLOWED
//! on a pdk console (or a production request without `dev`):
//!
//! - R1/R2: `init --role` parses `production` and `pdk` (absent: pdk); a production identity round-trips; role byte 2
//!   fails the open.
//! - R3: `/dev/v1` on a production console is the unknown path's concealed 404, byte for byte (but the request ID).
//! - R4: an approval, a grant create and a binding PATCH naming `dev` are `CON_ACTION_NOT_DELEGATED`, nothing written.
//! - R5: the HELLO_ACK's `console_role` is the stored role, equal to the one the redeem gave the card, and a production
//!   HELLO_ACK never requires `channel.dev`.
//! - R7: `pin` shows the role, and so does the card-facing create response.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use nv_stx_auth::local::{CredentialState, LoginName, PasswordPolicy, SecretBytes};
use nv_stx_console_proto::binding::ConsoleRole as WireRole;
use nv_stx_console_proto::hello::feature;
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{ConsoleId, CredentialId, PrincipalId, RealmId};

use super::channel::{BINDING, Card as ChannelCard, h2_client, handshake, hello, open};
use super::enroll::{Card, get, post, val};
use super::{PASSWORD, ask, client, code, login};
use crate::api::Console;
use crate::store::tests::scratch;
use crate::store::{
    Admin, ConsoleRole, ConsoleStore, ConsoleStoreError, Identity, ROLE_PDK, ROLE_PRODUCTION,
};
use crate::{Command, TLS_CERT_FILE, init_with_role, parse, pin, pin_role, prepare};

const AUTHS: &str = "/v1/system/device-authorizations";
const GRANTS: &str = "/v1/system/enrollment-grants";
const DEVICES: &str = "/v1/system/registered-devices";

fn args(s: &[&str]) -> Vec<String> {
    s.iter().map(|x| (*x).to_owned()).collect()
}

#[test]
fn init_takes_role_production_or_pdk_and_absent_is_pdk() {
    let init_role = |extra: &[&str]| {
        let mut a = vec!["init", "--state-dir", "/s", "--admin", "root-admin"];
        a.extend_from_slice(extra);
        match parse(&args(&a)) {
            Some(Command::Init { role, .. }) => Some(role),
            _ => None,
        }
    };
    // ALLOW: the two roles, and no flag at all is pdk (existing scripts unchanged)
    assert_eq!(init_role(&["--role", "production"]), Some(ROLE_PRODUCTION));
    assert_eq!(init_role(&["--role", "pdk"]), Some(ROLE_PDK));
    assert_eq!(init_role(&[]), Some(ROLE_PDK));
    // DENY: another value, a missing value and a repeated flag are usage errors
    for bad in [
        &["--role", "prod"][..],
        &["--role", "Production"],
        &["--role"],
        &["--role", "pdk", "--role", "pdk"],
        &["--role", "pdk", "--role", "production"],
    ] {
        assert_eq!(init_role(bad), None, "{bad:?}");
    }
    // serve and pin take no role: the store's is the role for life
    for bad in [
        &["pin", "--state-dir", "/s", "--role", "pdk"][..],
        &[
            "serve",
            "--state-dir",
            "/s",
            "--listen",
            "127.0.0.1:1",
            "--role",
            "production",
        ],
    ] {
        assert_eq!(parse(&args(bad)), None, "{bad:?}");
    }
    // DENY: a role byte outside the two creates nothing
    let d = scratch("role-init-bad");
    assert!(
        init_with_role(
            &d,
            "root-admin",
            PASSWORD.as_bytes(),
            PasswordPolicy::FLOOR,
            2
        )
        .is_err()
    );
    assert!(!d.join(crate::store::JOURNAL_FILE).exists());
    let _ = std::fs::remove_dir_all(&d);
}

fn admin() -> Admin {
    Admin {
        principal_id: PrincipalId::from_bytes([3; 16]).unwrap(),
        login: LoginName::new("root-admin").unwrap(),
        credential_id: CredentialId::from_bytes([4; 16]).unwrap(),
        verifier: PasswordPolicy::FLOOR
            .hash(&SecretBytes::new_password(PASSWORD.as_bytes()).unwrap())
            .unwrap(),
        generation: CredentialGeneration::FIRST,
        must_change: false,
        state: CredentialState::Active,
        role: ConsoleRole::Admin,
    }
}

fn identity(role: u8) -> Identity {
    Identity {
        role,
        console_id: ConsoleId::from_bytes([1; 16]).unwrap(),
        realm: RealmId::from_bytes([2; 16]).unwrap(),
    }
}

#[test]
fn a_production_identity_round_trips_and_an_unknown_role_byte_fails_the_open() {
    // ALLOW: production and pdk identities reopen with their role
    for role in [ROLE_PRODUCTION, ROLE_PDK] {
        let d = scratch("role-store");
        drop(ConsoleStore::create(&d, identity(role), admin()).unwrap());
        assert_eq!(ConsoleStore::open(&d).unwrap().identity(), identity(role));
        let _ = std::fs::remove_dir_all(&d);
    }
    // DENY: role byte 2 (and any other) fails the open: unknown is refused, never read as production
    for role in [2u8, 0xFF] {
        let d = scratch("role-store-bad");
        drop(ConsoleStore::create(&d, identity(role), admin()).unwrap());
        assert!(
            matches!(
                ConsoleStore::open(&d),
                Err(ConsoleStoreError::Damaged("identity record"))
            ),
            "{role}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// A console of `role` serving over loopback, with its first administrator's session.
struct Bed {
    dir: PathBuf,
    addr: SocketAddr,
    console: Arc<Console>,
    console_id: ConsoleId,
    principal: PrincipalId,
    server_cert: Vec<u8>,
    http: tokio_rustls::TlsConnector,
    token: String,
    server: tokio::task::JoinHandle<()>,
}

impl Bed {
    async fn new(tag: &str, role: u8) -> Self {
        let dir = scratch(tag);
        let (console_id, principal) = init_with_role(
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
        let server_cert = std::fs::read(dir.join(TLS_CERT_FILE)).unwrap();
        let http = client(&server_cert, &[&rustls::version::TLS13]);
        let (st, body) = ask(&http, addr, login("root-admin", PASSWORD))
            .await
            .unwrap();
        assert_eq!(st, 201, "{body}");
        let token = val(&body)["access_token"].as_str().unwrap().to_owned();
        Self {
            dir,
            addr,
            console,
            console_id,
            principal,
            server_cert,
            http,
            token,
            server,
        }
    }

    async fn ask(&self, req: String) -> (u16, String) {
        ask(&self.http, self.addr, req).await.unwrap()
    }

    fn end(self) {
        self.server.abort();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

/// A problem body without its per-request `request_id`.
fn without_request_id(body: &str) -> serde_json::Value {
    let mut v = val(body);
    v.as_object_mut().unwrap().remove("request_id");
    v
}

fn raw(method: &str, path: &str, token: Option<&str>, body: &str) -> String {
    let auth = token.map_or_else(String::new, |t| format!("authorization: Bearer {t}\r\n"));
    format!(
        "{method} {path} HTTP/1.1\r\nhost: localhost\r\n{auth}content-type: application/json\r\n\
         content-length: {}\r\n\r\n{body}",
        body.len()
    )
}

#[test]
fn dev_v1_on_a_production_console_is_the_unknown_paths_404_and_served_on_a_pdk_console() {
    rt().block_on(async {
        let prod = Bed::new("role-dev-prod", ROLE_PRODUCTION).await;
        let pdk = Bed::new("role-dev-pdk", ROLE_PDK).await;
        let body = r#"{"node_id":"x"}"#;
        for (method, path, unknown) in [
            ("POST", "/dev/v1/sessions", "/v1/no-such-route"),
            ("GET", "/dev/v1/sessions", "/v1/no-such-route"),
            (
                "GET",
                "/dev/v1/sessions/ds_0000/builds",
                "/v1/no/such/route",
            ),
            ("GET", "/dev/v1", "/v1/no-such-route"),
        ] {
            let (ust, ubody) = prod
                .ask(raw(method, unknown, Some(&prod.token), body))
                .await;
            assert_eq!(ust, 404, "{unknown}: {ubody}");
            // DENY: production answers the /dev/v1 route exactly as the unknown path
            let (st, dbody) = prod.ask(raw(method, path, Some(&prod.token), body)).await;
            assert_eq!(st, ust, "{method} {path}: {dbody}");
            assert_eq!(
                without_request_id(&dbody),
                without_request_id(&ubody),
                "{method} {path}"
            );
            // ... and without a session too (the 401 every route gives first)
            let (st, _) = prod.ask(raw(method, path, None, body)).await;
            let (ust, _) = prod.ask(raw(method, unknown, None, body)).await;
            assert_eq!((st, ust), (401, 401), "{method} {path}");
        }
        // DENY: a read-only administrator gets the unknown path's refusal on a production /dev/v1 read too
        prod.console
            .store()
            .set_role(prod.principal, ConsoleRole::ReadOnly)
            .unwrap();
        let (ust, ubody) = prod
            .ask(raw("GET", "/v1/no-such-route", Some(&prod.token), ""))
            .await;
        let (st, dbody) = prod
            .ask(raw("GET", "/dev/v1/sessions", Some(&prod.token), ""))
            .await;
        assert_eq!(
            (st, without_request_id(&dbody)),
            (ust, without_request_id(&ubody))
        );
        // ALLOW: the pdk console serves the same routes (the list, and the create reaches its handler)
        let (st, b) = pdk
            .ask(raw("GET", "/dev/v1/sessions", Some(&pdk.token), ""))
            .await;
        assert_eq!(st, 200, "{b}");
        let (_, unknown) = pdk
            .ask(raw("POST", "/v1/no-such-route", Some(&pdk.token), body))
            .await;
        let (st, b) = pdk
            .ask(raw("POST", "/dev/v1/sessions", Some(&pdk.token), body))
            .await;
        assert_ne!((st, code(&b)), (404, code(&unknown)), "{b}");
        prod.end();
        pdk.end();
    });
}

/// S2.13 condition (1): a production-role console has no `D/faults` route. DENY: each of the four answers the unknown
/// path's concealed 404, byte for byte but the request ID, and none writes a journal byte (so nothing is relayed to a
/// card: the relay follows the record). ALLOW (paired): on a pdk console the same create reaches its handler (the
/// unknown session's concealed 404 there comes from the owner check, so the list of an unknown session is used: the
/// pdk router routes it, the production router never does).
#[test]
fn d_faults_on_a_production_console_is_the_unknown_paths_404_and_writes_nothing() {
    rt().block_on(async {
        let prod = Bed::new("role-faults-prod", ROLE_PRODUCTION).await;
        let pdk = Bed::new("role-faults-pdk", ROLE_PDK).await;
        let ds = "ds_".to_owned() + &"a".repeat(26);
        let fault = r#"{"failpoint":"mgt.journal.after_persist_before_reply","target":{"node_id":"x","service":"nv-stx-agent"},"action":"crash","trigger":"always","lifetime":{"max_hits":1,"expires_ms":1000}}"#;
        let routes = [
            ("POST", format!("/dev/v1/sessions/{ds}/faults"), fault),
            ("GET", format!("/dev/v1/sessions/{ds}/faults"), ""),
            ("GET", format!("/dev/v1/sessions/{ds}/faults/1"), ""),
            ("DELETE", format!("/dev/v1/sessions/{ds}/faults/1"), ""),
        ];
        let journal = prod.dir.join(crate::store::JOURNAL_FILE);
        let before = std::fs::metadata(&journal).unwrap().len();
        let mut answers = Vec::new();
        for (method, path, body) in &routes {
            answers.push(prod.ask(raw(method, path, Some(&prod.token), body)).await);
        }
        assert_eq!(
            std::fs::metadata(&journal).unwrap().len(),
            before,
            "a production D/faults request writes nothing"
        );
        for ((method, path, body), (st, dbody)) in routes.iter().zip(answers) {
            let (ust, ubody) = prod
                .ask(raw(method, "/v1/no/such/route/x", Some(&prod.token), body))
                .await;
            assert_eq!((st, ust), (404, 404), "{method} {path}: {dbody}");
            assert_eq!(
                without_request_id(&dbody),
                without_request_id(&ubody),
                "{method} {path}"
            );
        }
        // ALLOW: the pdk console serves D/faults for its session's creator: the list answers 200, and a create reaches
        // its handler (a created session pins no card yet, so the card is CON_TARGET_MISMATCH, nothing armed)
        let card = nv_stx_types::id::NodeId::from_bytes([0x5c; 16])
            .unwrap()
            .to_text();
        let seeded: Result<(), crate::store::TxnError<()>> = pdk.console.store().transact(|_| {
            Ok((
                vec![crate::store::Rec::Device(super::dev::device(&card, &["dev"]))],
                (),
            ))
        });
        assert!(seeded.is_ok());
        let session = serde_json::json!({
            "cards": [card], "workspace": "ws-faults", "permitted_operations": ["faults"],
        })
        .to_string();
        let (st, b) = pdk
            .ask(raw("POST", "/dev/v1/sessions", Some(&pdk.token), &session))
            .await;
        assert_eq!(st, 201, "{b}");
        let pds = val(&b)["session_id"].as_str().unwrap().to_owned();
        let (st, b) = pdk
            .ask(raw(
                "GET",
                &format!("/dev/v1/sessions/{pds}/faults"),
                Some(&pdk.token),
                "",
            ))
            .await;
        assert_eq!((st, val(&b)["items"].clone()), (200, serde_json::json!([])));
        let fault = fault.replace("\"x\"", &format!("\"{card}\""));
        let (st, b) = pdk
            .ask(raw(
                "POST",
                &format!("/dev/v1/sessions/{pds}/faults"),
                Some(&pdk.token),
                &fault,
            ))
            .await;
        assert_eq!((st, code(&b)), (403, "CON_TARGET_MISMATCH".to_owned()), "{b}");
        prod.end();
        pdk.end();
    });
}

/// The card's create on `bed`: the authorization ID, the device code and the create body.
async fn create(bed: &Bed, card: &Card) -> (String, String, serde_json::Value) {
    let (st, body) = bed
        .ask(post(AUTHS, None, &card.create_at("localhost", None, 0)))
        .await;
    assert_eq!(st, 201, "{body}");
    let v = val(&body);
    (
        v["device_authorization_id"].as_str().unwrap().to_owned(),
        v["device_code"].as_str().unwrap().to_owned(),
        v,
    )
}

fn approval(card: &Card, actions: &[&str]) -> serde_json::Value {
    serde_json::json!({"expected_fingerprint": card.fingerprint(), "expected_request_nonce_sha256": card.nonce_sha256(), "delegated_actions": actions, "reason": "lab"})
}

#[test]
fn a_production_console_never_delegates_dev_and_a_pdk_console_does() {
    rt().block_on(async {
        let prod = Bed::new("role-ceiling-prod", ROLE_PRODUCTION).await;
        let pdk = Bed::new("role-ceiling-pdk", ROLE_PDK).await;
        let card = Card::new();

        // R7: the card-facing create says which console this is
        let (dz, device_code, created) = create(&prod, &card).await;
        assert_eq!(created["console_role"], "production");
        let one = format!("{AUTHS}/{dz}");
        let approve = format!("{one}/approve");
        let (_, before) = prod.ask(get(&one, Some(&prod.token))).await;
        // DENY: an approval naming dev (the card asked for dev and observe), nothing changed
        for actions in [&["observe", "dev"][..], &["dev"]] {
            let (st, body) = prod
                .ask(post(&approve, Some(&prod.token), &approval(&card, actions)))
                .await;
            assert_eq!(
                code(&body),
                "CON_ACTION_NOT_DELEGATED",
                "{actions:?}: {st} {body}"
            );
        }
        let (_, after) = prod.ask(get(&one, Some(&prod.token))).await;
        assert_eq!(
            val(&after),
            val(&before),
            "a refused approval wrote nothing"
        );
        assert_eq!(val(&after)["state"], "pending");
        // ALLOW: the same approval without dev
        let (st, body) = prod
            .ask(post(
                &approve,
                Some(&prod.token),
                &approval(&card, &["observe"]),
            ))
            .await;
        assert_eq!(
            (st, val(&body)["state"].clone()),
            (200, serde_json::json!("approved")),
            "{body}"
        );
        // R5: the redeem gives the card role production and no dev
        let redeem = format!("{one}/redeem");
        let (st, body) = prod
            .ask(post(&redeem, None, &card.redeem(&dz, &device_code, 1)))
            .await;
        assert_eq!(st, 200, "{body}");
        let r = val(&body);
        assert_eq!(r["console_role"], "production");
        assert_eq!(r["delegated_actions"], serde_json::json!(["observe"]));

        // ALLOW on pdk: the same approval with dev
        let pdk_card = Card::with_node(0x23);
        let (dz, _, created) = create(&pdk, &pdk_card).await;
        assert_eq!(created["console_role"], "pdk");
        let (st, body) = pdk
            .ask(post(
                &format!("{AUTHS}/{dz}/approve"),
                Some(&pdk.token),
                &approval(&pdk_card, &["observe", "dev"]),
            ))
            .await;
        assert_eq!(
            (st, val(&body)["state"].clone()),
            (200, serde_json::json!("approved")),
            "{body}"
        );

        // DENY: a production grant naming dev is refused and none is minted
        let grant = |actions: &[&str]| {
            serde_json::json!({"allowed_fingerprints": [Card::with_node(0x24).fingerprint()],
                               "delegated_actions": actions, "ttl_s": 600})
        };
        let (st, body) = prod
            .ask(post(GRANTS, Some(&prod.token), &grant(&["observe", "dev"])))
            .await;
        assert_eq!(code(&body), "CON_ACTION_NOT_DELEGATED", "{st} {body}");
        // ALLOW: without dev it is created, and the console's only grant never holds dev, so a grant-applied
        // enrolment (requested ∩ the grant's set) can never delegate dev either
        let (st, body) = prod
            .ask(post(GRANTS, Some(&prod.token), &grant(&["observe"])))
            .await;
        assert_eq!(st, 201, "{body}");
        let (st, body) = prod.ask(get(GRANTS, Some(&prod.token))).await;
        assert_eq!(st, 200, "{body}");
        let items = val(&body)["items"].as_array().unwrap().clone();
        assert_eq!(items.len(), 1, "{body}");
        assert_eq!(
            items[0]["delegated_actions"],
            serde_json::json!(["observe"])
        );
        // ALLOW on pdk: the grant naming dev
        let (st, body) = pdk
            .ask(post(GRANTS, Some(&pdk.token), &grant(&["observe", "dev"])))
            .await;
        assert_eq!(st, 201, "{body}");

        // DENY: a binding PATCH adding dev on production, nothing written (revision unchanged)
        let patch = |bed: &Bed, node: &str, rev: u64, body: &str| {
            raw(
                "PATCH",
                &format!("{DEVICES}/{node}"),
                Some(&bed.token),
                body,
            )
            .replacen(
                "\r\ncontent-type",
                &format!("\r\nif-match: \"r{rev}\"\r\ncontent-type"),
                1,
            )
        };
        let dev_card = ChannelCard::new(&prod.console, 0x51, 1);
        let node = dev_card.node.to_text();
        let item = format!("{DEVICES}/{node}");
        let (_, before) = prod.ask(get(&item, Some(&prod.token))).await;
        let (st, body) = prod
            .ask(patch(
                &prod,
                &node,
                1,
                r#"{"delegated_actions":["observe","dev"]}"#,
            ))
            .await;
        assert_eq!(code(&body), "CON_ACTION_NOT_DELEGATED", "{st} {body}");
        let (_, after) = prod.ask(get(&item, Some(&prod.token))).await;
        assert_eq!(val(&after), val(&before), "a refused PATCH wrote nothing");
        // ALLOW: a labels PATCH on production
        let (st, body) = prod
            .ask(patch(&prod, &node, 1, r#"{"labels":{"rack":"r1"}}"#))
            .await;
        assert_eq!(st, 200, "{body}");
        // ALLOW on pdk: the same widening passes the ceiling (no channel: the §3.22 disconnected answer instead)
        let pdk_dev = ChannelCard::new(&pdk.console, 0x52, 1);
        let (_, body) = pdk
            .ask(patch(
                &pdk,
                &pdk_dev.node.to_text(),
                1,
                r#"{"delegated_actions":["observe","dev"]}"#,
            ))
            .await;
        assert_ne!(code(&body), "CON_ACTION_NOT_DELEGATED", "{body}");
        assert_eq!(code(&body), "CON_CHANNEL_DISCONNECTED", "{body}");
        prod.end();
        pdk.end();
    });
}

/// R5 (with nv-stx4's #1316, where the card refuses a HELLO_ACK whose `console_role` is not the one it bound at
/// redeem): for each role, the redeem's `console_role` equals the HELLO_ACK's, and a production HELLO_ACK never
/// requires `channel.dev`, even when the card offers it.
#[test]
fn the_hello_ack_role_is_the_stored_role_the_redeem_bound() {
    rt().block_on(async {
        for (role, name, wire) in [
            (ROLE_PRODUCTION, "production", WireRole::Production),
            (ROLE_PDK, "pdk", WireRole::Pdk),
        ] {
            let bed = Bed::new(&format!("role-ack-{name}"), role).await;
            // the role the redeem binds on the card
            let card = Card::with_node(0x25);
            let (dz, device_code, _) = create(&bed, &card).await;
            let (st, body) = bed
                .ask(post(
                    &format!("{AUTHS}/{dz}/approve"),
                    Some(&bed.token),
                    &approval(&card, &["observe"]),
                ))
                .await;
            assert_eq!(st, 200, "{body}");
            let (st, body) = bed
                .ask(post(
                    &format!("{AUTHS}/{dz}/redeem"),
                    None,
                    &card.redeem(&dz, &device_code, 1),
                ))
                .await;
            assert_eq!(st, 200, "{body}");
            let bound = val(&body)["console_role"].as_str().unwrap().to_owned();
            assert_eq!(bound, name);
            // the role its HELLO_ACK states, to a card that offers channel.dev
            let g = 1;
            let chan = ChannelCard::new(&bed.console, 0x61, g);
            let c = h2_client(&bed.server_cert, chan.certified(chan.chain.clone()));
            let (st, s, _) = open(&c, bed.addr, &chan.node, g).await.expect("h2 session");
            assert_eq!(st, 200);
            let mut h = hello(&chan, bed.console_id, g, BINDING);
            h.features_supported = h.features_supported.with(feature::CHANNEL_DEV);
            let ack = handshake(&mut s.unwrap(), &h).await;
            assert_eq!(ack.console_role, wire, "{name}");
            assert_eq!(
                match ack.console_role {
                    WireRole::Production => "production",
                    WireRole::Pdk => "pdk",
                },
                bound,
                "the HELLO_ACK's role is the one the redeem bound"
            );
            // this console implements channel.core only, so neither role ever requires channel.dev
            assert!(
                !ack.features_required.contains(feature::CHANNEL_DEV),
                "{name}"
            );
            bed.end();
        }
    });
}

#[test]
fn pin_shows_the_stored_role() {
    rt().block_on(async {
        for (role, name) in [(ROLE_PRODUCTION, "production"), (ROLE_PDK, "pdk")] {
            let bed = Bed::new(&format!("role-pin-{name}"), role).await;
            assert!(pin(&bed.dir).is_ok());
            assert_eq!(pin_role(&bed.dir).unwrap(), name);
            bed.end();
        }
    });
}
