//! WP-D0-10 slice 2, end to end over loopback TLS: the device-authorization ceremony and the registry.
//!
//! - ALLOW: a card's create (no session) is 201 with g = `binding_floor` + 1. An administrator finds it by user code,
//!   approves it with a console session, and the card's redeem at a fresh `poll_seq` with its `device_code` and `MK`
//!   proof answers 200 and registers the device, listed and read with the console session. A repeat redeem re-delivers
//!   the same body. The registration survives a store reopen.
//! - WP-D0-09 PR 3a: the 200 is the full §3.4.4 body, its chain `[leaf, CA]` passes the card's
//!   `check_mgmt_credential` at g over the card's `MK` (and is refused for g + 1, another console, another node), the
//!   re-delivery is byte-identical, and the body holds no run of any console private key (paired with the delivered
//!   desired-state public key, which it does hold). Deny is a console-session route (a node token or none is 401);
//!   after it the card's redeem is 403 `CON_AUTHORIZATION_DENIED` and nothing registers, while another pending
//!   authorization still approves and redeems.
//! - DENY:
//!   - a node's `NodeMgmt` token or no credential on approve and on the registry is 401;
//!   - an unapproved code's redeem is `CON_AUTHORIZATION_PENDING` and registers nothing;
//!   - a wrong `device_code` is the concealed 404, a wrong proof `ID_KEY_POSSESSION_FAILED`, a reused `poll_seq`
//!     `CON_REPLAY_REJECTED`;
//!   - a create whose CSR is not the request's MK proof (not DER, another node, another floor) or for another
//!     console is refused;
//!   - an approve with the wrong fingerprint or actions beyond the request is refused.

use std::net::SocketAddr;

use nv_stx_auth::local::PasswordPolicy;
use nv_stx_identity::cert::{
    CertificateDer, CredentialRefusal, MGMT_CREDENTIAL_TTL_S, check_mgmt_credential,
    enroll_request_digest, enrollment_csr, mgmt_credential_uri, redeem_digest,
};
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore, key_path};
use nv_stx_identity::node::{MK_KEY_NAME, NodeFingerprint};
use nv_stx_types::id::NodeId;

use super::{PASSWORD, ask, client, code, login, node_token};
use crate::api::enroll::{CREATE_SCHEMA, POP_ALG, b64, hex, unb64};
use crate::api::issuer::{DESIRED_STATE_KEY, DEVICE_CA_KEY};
use crate::store::ConsoleStore;
use crate::store::tests::scratch;
use crate::{KEYS_DIR, TLS_CERT_FILE, TLS_KEY, init, prepare};

/// The card: its node, `MK` (in a role key store, as on the card) and request nonce.
struct Card {
    node: NodeId,
    keys: FileKeyStore,
    spki: Vec<u8>,
    nonce: [u8; 32],
}

impl Card {
    fn new() -> Self {
        let keys = FileKeyStore::create(scratch("card-mk").join("keys")).unwrap();
        let spki = keys.generate(MK_KEY_NAME).unwrap();
        Self {
            node: NodeId::from_bytes([0x21; 16]).unwrap(),
            keys,
            spki,
            nonce: [7; 32],
        }
    }

    fn sign(&self, msg: &[u8]) -> String {
        b64(&self.keys.sign(MK_KEY_NAME, msg).unwrap(), false)
    }

    /// The card's enrollment CSR (SEAM-13 §3.6 `csr` row) for `node` over the §3.4.2 digest of its nonce and `floor`.
    fn csr(&self, node: &NodeId, floor: u64) -> String {
        let der =
            enrollment_csr(&self.keys, node, &enroll_request_digest(&self.nonce, floor)).unwrap();
        b64(&der, false)
    }

    fn fingerprint(&self) -> String {
        NodeFingerprint::compute(self.node.as_bytes(), &self.spki)
            .unwrap()
            .display()
    }

    /// A create with this card's CSR, or `csr` in its place.
    fn create(&self, console_identity: &str, csr: Option<String>) -> serde_json::Value {
        self.create_at(console_identity, csr, 0)
    }

    fn create_at(
        &self,
        console_identity: &str,
        csr: Option<String>,
        floor: u64,
    ) -> serde_json::Value {
        serde_json::json!({
            "schema": CREATE_SCHEMA,
            "request_id": "rq-card-1",
            "node_id": self.node.to_text(),
            "key_epoch": 1,
            "csr_der_b64": csr.unwrap_or_else(|| self.csr(&self.node, floor)),
            "request_nonce_b64": b64(&self.nonce, false),
            "binding_floor": floor,
            "fingerprint": self.fingerprint(),
            "expected_console_identity": console_identity,
            "requested_actions": ["dev", "observe"],
            "device_hint": {"psid": "MT_0000000884", "model": "B3220"},
            "agent": {"version": "0.1.0", "loaded_core_digest": format!("sha256:{}", "0".repeat(64)),
                      "mode": "Development", "development_epoch": 2},
        })
    }

    fn redeem(&self, dz: &str, device_code: &str, poll_seq: u64) -> serde_json::Value {
        let dz_bytes = nv_stx_types::id::DeviceAuthorizationId::parse_text(dz).unwrap();
        serde_json::json!({
            "device_code": device_code,
            "poll_seq": poll_seq,
            "pop": {"alg": POP_ALG, "sig_b64": self.sign(&redeem_digest(dz_bytes.as_bytes(), &self.nonce, poll_seq))},
        })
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

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// The console's key store under `state_dir`.
fn console_keys(state_dir: &std::path::Path) -> FileKeyStore {
    FileKeyStore::open(state_dir.join(KEYS_DIR)).unwrap()
}

/// SEAM-23 §3.4.4's success body for `card` at g = 1, checked field by field; the chain through the card-side check.
fn assert_success_body(
    r: &serde_json::Value,
    card: &Card,
    identity: &str,
    origin: &str,
    state_dir: &std::path::Path,
) {
    let mut keys: Vec<&str> = r.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "alg",
            "binding_generation",
            "channel_params",
            "channel_url",
            "console_id",
            "console_identity",
            "console_role",
            "credential_chain_der_b64",
            "credential_generation",
            "credential_not_after",
            "delegated_actions",
            "delegation_revision",
            "desired_state_key_spki_b64",
        ]
    );
    assert_eq!(r["console_identity"], identity);
    assert_eq!(
        r["alg"],
        serde_json::json!({"credential_sig": "ecdsa-p256-sha256", "desired_state_sig": "ecdsa-p256-sha256"})
    );
    assert_eq!(r["channel_params"], serde_json::json!({}));
    assert_eq!(
        r["channel_url"],
        format!(
            "{origin}/v1/system/registered-devices/{}/channel",
            card.node.to_text()
        )
        .as_str()
    );
    let chain: Vec<CertificateDer<'static>> = r["credential_chain_der_b64"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| CertificateDer::from(unb64(c.as_str().unwrap(), false).unwrap()))
        .collect();
    assert_eq!(chain.len(), 2, "[leaf, CA]");
    let now_s = crate::now_unix().0;
    // ALLOW: the card's own check accepts it at g = 1 for this console and node, over MK
    let facts = check_mgmt_credential(&chain, &card.spki, identity, &card.node, 1, now_s).unwrap();
    assert!(facts.not_after > now_s && facts.not_after <= now_s + MGMT_CREDENTIAL_TTL_S);
    assert!(
        facts.not_after + 120 >= now_s + MGMT_CREDENTIAL_TTL_S,
        "issue + 7 d"
    );
    let want_not_after =
        nv_stx_mgmt_api::meta::Rfc3339Millis::from_unix_millis(facts.not_after * 1000).unwrap();
    assert_eq!(
        r["credential_not_after"],
        serde_json::to_value(&want_not_after).unwrap()
    );
    assert!(contains(
        chain[0].as_ref(),
        mgmt_credential_uri(identity, &card.node, 1).as_bytes()
    ));
    // DENY: the same chain refused for another generation, another console or another node
    assert_eq!(
        check_mgmt_credential(&chain, &card.spki, identity, &card.node, 2, now_s),
        Err(CredentialRefusal::BindingGeneration)
    );
    assert_eq!(
        check_mgmt_credential(&chain, &card.spki, "console.other", &card.node, 1, now_s),
        Err(CredentialRefusal::ConsoleOrNode)
    );
    let other = NodeId::from_bytes([0x23; 16]).unwrap();
    assert_eq!(
        check_mgmt_credential(&chain, &card.spki, identity, &other, 1, now_s),
        Err(CredentialRefusal::ConsoleOrNode)
    );
    // the CA is the console's device-management CA key; the desired-state key is the separate one (INV-CON-48)
    let ks = console_keys(state_dir);
    let ca_spki = ks.public_key_spki(DEVICE_CA_KEY).unwrap();
    let ds_spki = ks.public_key_spki(DESIRED_STATE_KEY).unwrap();
    assert!(contains(chain[1].as_ref(), &ca_spki));
    assert!(!contains(chain[0].as_ref(), &ds_spki) && !contains(chain[1].as_ref(), &ds_spki));
    let delivered_ds = unb64(r["desired_state_key_spki_b64"].as_str().unwrap(), false).unwrap();
    assert_eq!(delivered_ds, ds_spki);
    assert!(delivered_ds != ca_spki && delivered_ds != card.spki);
}

/// No private key of the console's key store appears in `body`: neither a PKCS#8 document nor any run of its private
/// scalar (16 bytes as hex, 12 as standard or URL base64). Paired ALLOW: the desired-state public key does appear.
fn assert_no_private_key_material(body: &str, state_dir: &std::path::Path) {
    let ks = console_keys(state_dir);
    let ds_spki = ks.public_key_spki(DESIRED_STATE_KEY).unwrap();
    assert!(
        body.contains(&b64(&ds_spki, false)),
        "the scan sees the delivered public key"
    );
    for name in [TLS_KEY, DEVICE_CA_KEY, DESIRED_STATE_KEY] {
        let p8 = std::fs::read(key_path(&ks, name)).unwrap();
        // the whole PKCS#8 document in no encoding
        for enc in [hex(&p8), b64(&p8, false), b64(&p8, true)] {
            assert!(!body.contains(&enc), "{name}: the PKCS#8 document");
        }
        // the private scalar: RFC 5915 ECPrivateKey `INTEGER 1, OCTET STRING (32)`, exactly once in the document (the
        // document also carries the public point, which the certificates legitimately hold)
        let tag = [0x02, 0x01, 0x01, 0x04, 0x20];
        let at: Vec<usize> = p8
            .windows(tag.len())
            .enumerate()
            .filter(|(_, w)| *w == tag)
            .map(|(i, _)| i)
            .collect();
        assert_eq!(at.len(), 1, "{name}: one ECPrivateKey scalar");
        let scalar = &p8[at[0] + tag.len()..at[0] + tag.len() + 32];
        for w in scalar.windows(16) {
            assert!(
                !body.contains(&hex(w)),
                "{name}: hex run of the private scalar"
            );
        }
        for w in scalar.windows(12) {
            assert!(
                !body.contains(&b64(w, false)),
                "{name}: base64 run of the private scalar"
            );
            assert!(
                !body.contains(&b64(w, true)),
                "{name}: base64url run of the private scalar"
            );
        }
    }
}

#[test]
fn deny_is_a_console_session_route_and_a_denied_authorization_never_redeems() {
    let d = scratch("deny");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let identity = "localhost".to_owned();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let card = Card::new();
    let second = Card::new();
    rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let (console, cfg) = prepare(&d, addr, None, PasswordPolicy::FLOOR).unwrap();
        let server = tokio::spawn(crate::api::serve(
            listener,
            tokio_rustls::TlsAcceptor::from(cfg),
            console,
        ));
        let c = client(&std::fs::read(d.join(TLS_CERT_FILE)).unwrap(), &[&rustls::version::TLS13]);
        let ask = |req: String| ask(&c, addr, req);
        let (_, body) = ask(login("root-admin", PASSWORD)).await.unwrap();
        let admin = val(&body)["access_token"].as_str().unwrap().to_owned();
        let node = node_token();
        let auths = "/v1/system/device-authorizations";

        let (st, body) = ask(post(auths, None, &card.create(&identity, None))).await.unwrap();
        assert_eq!(st, 201, "{body}");
        let created = val(&body);
        let dz = created["device_authorization_id"].as_str().unwrap().to_owned();
        let device_code = created["device_code"].as_str().unwrap().to_owned();
        let deny = format!("{auths}/{dz}/deny");
        let redeem = format!("{auths}/{dz}/redeem");
        let reason = serde_json::json!({"reason": "not one of ours"});

        // DENY: a node's token or no credential cannot deny, and the authorization stays pending
        for a in [Some(node.as_str()), None] {
            let (st, body) = ask(post(&deny, a, &reason)).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (401, "AUZ_TOKEN_INVALID"), "{body}");
        }
        let (st, body) = ask(get(&format!("{auths}/{dz}"), Some(&admin))).await.unwrap();
        assert_eq!((st, val(&body)["state"].clone()), (200, serde_json::json!("pending")), "{body}");
        let (st, body) = ask(post(&redeem, None, &card.redeem(&dz, &device_code, 1))).await.unwrap();
        assert_eq!((st, code(&body).as_str()), (400, "CON_AUTHORIZATION_PENDING"), "{body}");
        // DENY: a malformed body and an unknown authorization
        let (_, body) = ask(post(&deny, Some(&admin), &serde_json::json!({"why": "x"}))).await.unwrap();
        assert_eq!(code(&body), "ERR_MALFORMED_MESSAGE", "{body}");
        let unknown = format!("{auths}/dz_00000000000000000000000000/deny");
        let (st, _) = ask(post(&unknown, Some(&admin), &reason)).await.unwrap();
        assert_eq!(st, 404);

        // ALLOW: the administrator denies it
        let (st, body) = ask(post(&deny, Some(&admin), &reason)).await.unwrap();
        assert_eq!(st, 200, "{body}");
        assert_eq!(val(&body)["state"], "denied");
        assert_eq!(val(&body)["device_authorization_id"], dz.as_str());

        // DENY: the denied authorization's redeem is 403 CON_AUTHORIZATION_DENIED with a valid proof, and neither an
        // approval nor a second deny moves it; nothing is registered
        let (st, body) = ask(post(&redeem, None, &card.redeem(&dz, &device_code, 2))).await.unwrap();
        assert_eq!((st, code(&body).as_str()), (403, "CON_AUTHORIZATION_DENIED"), "{body}");
        let approval = serde_json::json!({"expected_fingerprint": card.fingerprint(), "delegated_actions": ["dev"], "reason": "lab"});
        let (_, body) = ask(post(&format!("{auths}/{dz}/approve"), Some(&admin), &approval)).await.unwrap();
        assert_eq!(code(&body), "CON_AUTHORIZATION_DENIED", "{body}");
        let (_, body) = ask(post(&deny, Some(&admin), &reason)).await.unwrap();
        assert_eq!(code(&body), "CON_AUTHORIZATION_DENIED", "{body}");
        let one = format!("/v1/system/registered-devices/{}", card.node.to_text());
        let (st, _) = ask(get(&one, Some(&admin))).await.unwrap();
        assert_eq!(st, 404);

        // ALLOW: another pending authorization is untouched by that deny; it approves and redeems with its credential
        let (st, body) = ask(post(auths, None, &second.create(&identity, None))).await.unwrap();
        assert_eq!(st, 201, "{body}");
        let created = val(&body);
        let dz2 = created["device_authorization_id"].as_str().unwrap().to_owned();
        let code2 = created["device_code"].as_str().unwrap().to_owned();
        let approval = serde_json::json!({"expected_fingerprint": second.fingerprint(), "delegated_actions": ["dev"], "reason": "lab"});
        let (st, body) = ask(post(&format!("{auths}/{dz2}/approve"), Some(&admin), &approval)).await.unwrap();
        assert_eq!(st, 200, "{body}");
        let (st, body) = ask(post(&format!("{auths}/{dz2}/redeem"), None, &second.redeem(&dz2, &code2, 1)))
            .await
            .unwrap();
        assert_eq!(st, 200, "{body}");
        assert_success_body(&val(&body), &second, &identity, &format!("https://localhost:{}", addr.port()), &d);
        server.abort();
    });
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn an_approved_redeem_registers_the_device_and_a_node_token_or_an_unapproved_code_is_refused() {
    let d = scratch("enroll");
    let (console_id, _) =
        init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let _ = console_id;
    // the console's identity is the host cards dial (`serve --name`, default localhost; §3.1)
    let identity = "localhost".to_owned();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let card = Card::new();
    rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let (console, cfg) = prepare(&d, addr, None, PasswordPolicy::FLOOR).unwrap();
        let server = tokio::spawn(crate::api::serve(
            listener,
            tokio_rustls::TlsAcceptor::from(cfg),
            console,
        ));
        let c = client(&std::fs::read(d.join(TLS_CERT_FILE)).unwrap(), &[&rustls::version::TLS13]);
        let ask = |req: String| ask(&c, addr, req);
        let (_, body) = ask(login("root-admin", PASSWORD)).await.unwrap();
        let admin = val(&body)["access_token"].as_str().unwrap().to_owned();
        let node = node_token();
        let auths = "/v1/system/device-authorizations";

        // DENY: a create whose CSR is not this request's MK proof (not a CSR, another node's SAN, a digest over
        // another floor), or that names another console
        let other_node = NodeId::from_bytes([0x22; 16]).unwrap();
        for (tag, csr) in [
            ("not-der", b64(b"not a certification request", false)),
            ("other-node", card.csr(&other_node, 0)),
            ("other-floor", card.csr(&card.node, 1)),
        ] {
            let (st, body) = ask(post(auths, None, &card.create(&identity, Some(csr)))).await.unwrap();
            assert_eq!(code(&body), "ID_KEY_POSSESSION_FAILED", "{tag}: {st} {body}");
        }
        let (st, body) = ask(post(auths, None, &card.create("console.other", None))).await.unwrap();
        assert_eq!(code(&body), "CON_WRONG_CONSOLE", "{st} {body}");

        // ALLOW: the card's create, pre-authentication
        let (st, body) = ask(post(auths, None, &card.create(&identity, None))).await.unwrap();
        assert_eq!(st, 201, "{body}");
        let created = val(&body);
        let dz = created["device_authorization_id"].as_str().unwrap().to_owned();
        let user_code = created["user_code"].as_str().unwrap().to_owned();
        let device_code = created["device_code"].as_str().unwrap().to_owned();
        assert_eq!(created["binding_generation"], 1);
        assert_eq!(created["console_identity"], identity.as_str());
        // §3.4.2: verification_uri is absolute, on this console's origin
        let uri = format!("https://localhost:{}/v1/system/device-authorizations", addr.port());
        assert_eq!(created["verification_uri"], uri.as_str());
        assert!(created["verification_uri_complete"].as_str().unwrap().starts_with(&format!("{uri}?user_code=")));
        assert_eq!(unb64(&device_code, true).map(|b| b.len()), Some(32));
        let redeem = format!("{auths}/{dz}/redeem");
        let approve = format!("{auths}/{dz}/approve");
        // ALLOW: the operator's list of the cards waiting for approval holds it, with the fingerprint to compare,
        // never the device_code or the user code (nv-stx3's ruling: SEAM-23 §11 "GET list (filters user_code, state)")
        let pending = format!("{auths}?state=pending");
        let (st, body) = ask(get(&pending, Some(&admin))).await.unwrap();
        assert_eq!(st, 200, "{body}");
        let items = val(&body)["items"].as_array().unwrap().clone();
        assert_eq!(items.len(), 1, "{body}");
        assert_eq!(
            (items[0]["device_authorization_id"].as_str(), items[0]["fingerprint"].as_str(), items[0]["state"].as_str()),
            (Some(dz.as_str()), Some(card.fingerprint().as_str()), Some("pending"))
        );
        assert!(!body.contains(&device_code) && !body.contains(&user_code), "{body}");
        // DENY: a node token or no credential; both filters, neither, another state or an unknown key
        for a in [Some(node.as_str()), None] {
            let (st, body) = ask(get(&pending, a)).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (401, "AUZ_TOKEN_INVALID"), "{body}");
        }
        for bad in [
            format!("{auths}?state=pending&user_code={user_code}"),
            auths.to_owned(),
            format!("{auths}?"),
            format!("{auths}?state=approved"),
            format!("{auths}?state=pending&state=pending"),
            format!("{auths}?status=pending"),
        ] {
            let (st, body) = ask(get(&bad, Some(&admin))).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (400, "ERR_MALFORMED_MESSAGE"), "{bad}: {body}");
        }

        // DENY: an unapproved code is pending, and registers nothing
        let (st, body) = ask(post(&redeem, None, &card.redeem(&dz, &device_code, 1))).await.unwrap();
        assert_eq!((st, code(&body).as_str()), (400, "CON_AUTHORIZATION_PENDING"), "{body}");
        // DENY: a wrong device_code is the concealed 404; a wrong proof is refused; a reused poll_seq is a replay
        let wrong = b64(&[9; 32], true);
        let (st, _) = ask(post(&redeem, None, &card.redeem(&dz, &wrong, 2))).await.unwrap();
        assert_eq!(st, 404);
        let mut forged = card.redeem(&dz, &device_code, 2);
        forged["pop"]["sig_b64"] = serde_json::json!(card.sign(b"forged"));
        let (_, body) = ask(post(&redeem, None, &forged)).await.unwrap();
        assert_eq!(code(&body), "ID_KEY_POSSESSION_FAILED", "{body}");
        let (_, body) = ask(post(&redeem, None, &card.redeem(&dz, &device_code, 1))).await.unwrap();
        assert_eq!(code(&body), "CON_REPLAY_REJECTED", "{body}");

        // DENY: approve with a node token or without a credential
        let approval = serde_json::json!({"expected_fingerprint": card.fingerprint(), "delegated_actions": ["dev"], "reason": "lab"});
        for a in [Some(node.as_str()), None] {
            let (st, body) = ask(post(&approve, a, &approval)).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (401, "AUZ_TOKEN_INVALID"), "{body}");
        }
        // the administrator finds it by user code (case and '-' normalised), never with its device_code
        let (st, body) = ask(get(&format!("{auths}?user_code={}", user_code.to_lowercase().replace('-', "")), Some(&admin)))
            .await
            .unwrap();
        assert_eq!(st, 200, "{body}");
        assert_eq!(val(&body)["items"][0]["device_authorization_id"], dz.as_str());
        assert_eq!(val(&body)["items"][0]["fingerprint"], card.fingerprint().as_str());
        assert!(!body.contains(&device_code));
        // DENY: the wrong fingerprint, or actions beyond the request
        let mut wrong_fp = approval.clone();
        wrong_fp["expected_fingerprint"] = serde_json::json!("nvfp1:not-this-card");
        let (_, body) = ask(post(&approve, Some(&admin), &wrong_fp)).await.unwrap();
        assert_eq!(code(&body), "CON_FINGERPRINT_MISMATCH", "{body}");
        let mut too_much = approval.clone();
        too_much["delegated_actions"] = serde_json::json!(["dev", "admin"]);
        let (_, body) = ask(post(&approve, Some(&admin), &too_much)).await.unwrap();
        assert_eq!(code(&body), "CON_ACTION_NOT_DELEGATED", "{body}");
        // ALLOW: the administrator approves
        let (st, body) = ask(post(&approve, Some(&admin), &approval)).await.unwrap();
        assert_eq!(st, 200, "{body}");
        assert_eq!(val(&body)["state"], "approved");
        // an approved authorization is no longer waiting
        let (st, body) = ask(get(&pending, Some(&admin))).await.unwrap();
        assert_eq!((st, val(&body)["items"].as_array().map(Vec::len)), (200, Some(0)), "{body}");

        // ALLOW: the approved redeem registers the device with its management credential, and a repeat re-delivers
        // the same bytes (INV-CON-06)
        let (st, body) = ask(post(&redeem, None, &card.redeem(&dz, &device_code, 3))).await.unwrap();
        assert_eq!(st, 200, "{body}");
        let r = val(&body);
        assert_eq!(r["binding_generation"], 1);
        assert_eq!(r["credential_generation"], 1);
        assert_eq!(r["delegated_actions"], serde_json::json!(["dev"]));
        assert_eq!(r["console_id"], console_id.to_text().as_str());
        assert_success_body(&r, &card, &identity, &format!("https://localhost:{}", addr.port()), &d);
        let (st, again) = ask(post(&redeem, None, &card.redeem(&dz, &device_code, 4))).await.unwrap();
        assert_eq!((st, again.as_str()), (200, body.as_str()), "a re-delivery is byte-identical");
        // DENY: the redeem body carries no private material: no byte run of any console key-store private key
        assert_no_private_key_material(&body, &d);

        // the registry, with the console session only
        let devices = "/v1/system/registered-devices";
        let one = format!("{devices}/{}", card.node.to_text());
        let (st, body) = ask(get(devices, Some(&admin))).await.unwrap();
        assert_eq!(st, 200, "{body}");
        assert_eq!(val(&body)["items"][0]["node_id"], card.node.to_text().as_str());
        let (st, body) = ask(get(&one, Some(&admin))).await.unwrap();
        assert_eq!((st, val(&body)["state"].clone()), (200, serde_json::json!("registered")));
        for a in [Some(node.as_str()), None] {
            let (st, body) = ask(get(devices, a)).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (401, "AUZ_TOKEN_INVALID"), "{body}");
        }

        // DENY (SEAM-23 §3.4.3, registered under a different MK): the same node under a new key, at the next
        // generation, is created but never approved without the recovery path, and the registered key stays
        let impostor = Card::new();
        assert_eq!(impostor.node, card.node);
        let (st, body) = ask(post(auths, None, &impostor.create_at(&identity, None, 1))).await.unwrap();
        assert_eq!(st, 201, "{body}");
        let created = val(&body);
        let dz2 = created["device_authorization_id"].as_str().unwrap().to_owned();
        let code2 = created["device_code"].as_str().unwrap().to_owned();
        let other = serde_json::json!({"expected_fingerprint": impostor.fingerprint(), "delegated_actions": ["dev"], "reason": "lab"});
        let (st, body) = ask(post(&format!("{auths}/{dz2}/approve"), Some(&admin), &other)).await.unwrap();
        assert_eq!((st, code(&body).as_str()), (409, "CON_OWNER_CONFLICT"), "{body}");
        let (_, body) = ask(post(&format!("{auths}/{dz2}/redeem"), None, &impostor.redeem(&dz2, &code2, 1)))
            .await
            .unwrap();
        assert_eq!(code(&body), "CON_AUTHORIZATION_PENDING", "{body}");
        let (st, body) = ask(get(&one, Some(&admin))).await.unwrap();
        assert_eq!(st, 200, "{body}");
        assert_eq!(val(&body)["fingerprint"], card.fingerprint().as_str());
        server.abort();
    });
    // the registration is durable: the store replays it
    let s = ConsoleStore::open(&d).unwrap();
    let node_text = card.node.to_text();
    assert!(
        s.read(|e| e.device(&node_text).map(|d| d.binding_generation))
            .unwrap()
            == Some(1)
    );
    let _ = std::fs::remove_dir_all(&d);
}
