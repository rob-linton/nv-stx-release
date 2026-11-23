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
//! - S5.16 (nv-stx3's lock-out ruling as SEAM-23 owner, 23 November 2026), each test DENY and ALLOW, with sources varied
//!   over the loopback /8 (client sockets bound to 127.0.0.n) and the budget windows on the console's test clock:
//!   foreign keys from another source never refuse the real card (the fourth key from one source is refused with one
//!   `con.enrollment.key_conflict` record per window); the 21st create per (node, source) in a UTC day is refused
//!   while another source or node is not, and every counter survives a restart; the 11th create per source in a minute
//!   is refused; a full per-node bound evicts the heaviest source's oldest request and the real card still enrolls;
//!   terminal authorizations are pruned to the retention ceiling and past its TTL (replayed alike after a restart)
//!   while approved, redeemed and live pending ones survive and still enroll.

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
pub(super) struct Card {
    pub(super) node: NodeId,
    keys: FileKeyStore,
    spki: Vec<u8>,
    nonce: [u8; 32],
}

impl Card {
    pub(super) fn new() -> Self {
        Self::with_node(0x21)
    }

    /// A card whose node ID is 16 bytes of `b`.
    pub(super) fn with_node(b: u8) -> Self {
        let keys = FileKeyStore::create(scratch("card-mk").join("keys")).unwrap();
        let spki = keys.generate(MK_KEY_NAME).unwrap();
        Self {
            node: NodeId::from_bytes([b; 16]).unwrap(),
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

    /// The card's `MK` public key (SubjectPublicKeyInfo DER): the key bytes no record may hold.
    pub(super) fn spki(&self) -> &[u8] {
        &self.spki
    }

    pub(super) fn fingerprint(&self) -> String {
        NodeFingerprint::compute(self.node.as_bytes(), &self.spki)
            .unwrap()
            .display()
    }

    /// The SHA-256 of the card's request nonce, lowercase hex: the approve's `expected_request_nonce_sha256`, as the
    /// card's register answer shows it.
    pub(super) fn nonce_sha256(&self) -> String {
        hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &self.nonce).as_ref())
    }

    /// A create with this card's CSR, or `csr` in its place.
    fn create(&self, console_identity: &str, csr: Option<String>) -> serde_json::Value {
        self.create_at(console_identity, csr, 0)
    }

    pub(super) fn create_at(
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

    pub(super) fn redeem(&self, dz: &str, device_code: &str, poll_seq: u64) -> serde_json::Value {
        let dz_bytes = nv_stx_types::id::DeviceAuthorizationId::parse_text(dz).unwrap();
        serde_json::json!({
            "device_code": device_code,
            "poll_seq": poll_seq,
            "pop": {"alg": POP_ALG, "sig_b64": self.sign(&redeem_digest(dz_bytes.as_bytes(), &self.nonce, poll_seq))},
        })
    }
}

pub(super) fn post(path: &str, auth: Option<&str>, body: &serde_json::Value) -> String {
    let body = body.to_string();
    let auth = auth.map_or_else(String::new, |a| format!("authorization: Bearer {a}\r\n"));
    format!(
        "POST {path} HTTP/1.1\r\nhost: localhost\r\n{auth}content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
}

pub(super) fn get(path: &str, auth: Option<&str>) -> String {
    let auth = auth.map_or_else(String::new, |a| format!("authorization: Bearer {a}\r\n"));
    format!("GET {path} HTTP/1.1\r\nhost: localhost\r\n{auth}\r\n")
}

pub(super) fn val(body: &str) -> serde_json::Value {
    serde_json::from_str(body).unwrap()
}

pub(super) fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// The console's key store under `state_dir`.
pub(super) fn console_keys(state_dir: &std::path::Path) -> FileKeyStore {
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
        let approval = serde_json::json!({"expected_fingerprint": card.fingerprint(), "expected_request_nonce_sha256": card.nonce_sha256(), "delegated_actions": ["dev"], "reason": "lab"});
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
        let approval = serde_json::json!({"expected_fingerprint": second.fingerprint(), "expected_request_nonce_sha256": second.nonce_sha256(), "delegated_actions": ["dev"], "reason": "lab"});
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
        let approval = serde_json::json!({"expected_fingerprint": card.fingerprint(), "expected_request_nonce_sha256": card.nonce_sha256(), "delegated_actions": ["dev"], "reason": "lab"});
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
        too_much["delegated_actions"] = serde_json::json!(["dev", "transfer"]);
        let (_, body) = ask(post(&approve, Some(&admin), &too_much)).await.unwrap();
        assert_eq!(code(&body), "CON_ACTION_NOT_DELEGATED", "{body}");
        // DENY: a name that is no §3.5.3 group is refused as the device PATCH refuses it (nv-stx3's ruling "A + P1")
        too_much["delegated_actions"] = serde_json::json!(["dev", "admin"]);
        let (st, body) = ask(post(&approve, Some(&admin), &too_much)).await.unwrap();
        assert_eq!((st, code(&body).as_str()), (400, "ERR_MALFORMED_MESSAGE"), "{body}");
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
        let other = serde_json::json!({"expected_fingerprint": impostor.fingerprint(), "expected_request_nonce_sha256": impostor.nonce_sha256(), "delegated_actions": ["dev"], "reason": "lab"});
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

/// One card's device authorization on a test console, polled by its redeem.
struct Poller<'a> {
    c: &'a tokio_rustls::TlsConnector,
    addr: SocketAddr,
    card: &'a Card,
    /// `/v1/system/device-authorizations/{dz}`.
    path: String,
    dz: String,
    device_code: String,
}

impl<'a> Poller<'a> {
    /// `card`'s create, checked 201, with the stored console role (`pdk`, follow-up (c)).
    async fn create(
        c: &'a tokio_rustls::TlsConnector,
        addr: SocketAddr,
        card: &'a Card,
        identity: &str,
    ) -> Self {
        let req = post(DEVICE_AUTHORIZATIONS, None, &card.create(identity, None));
        let (st, body) = ask(c, addr, req).await.unwrap();
        assert_eq!(st, 201, "{body}");
        let v = val(&body);
        assert_eq!(v["console_role"], "pdk", "the stored role: {body}");
        let field = |k: &str| v[k].as_str().unwrap().to_owned();
        let dz = field("device_authorization_id");
        Self {
            c,
            addr,
            card,
            path: format!("{DEVICE_AUTHORIZATIONS}/{dz}"),
            device_code: field("device_code"),
            dz,
        }
    }

    async fn send(&self, body: &serde_json::Value) -> (u16, String) {
        let req = post(&format!("{}/redeem", self.path), None, body);
        let (st, body) = ask(self.c, self.addr, req).await.unwrap();
        (st, code(&body))
    }

    /// A redeem at `seq` with a valid proof: the status and the `detail_code`.
    async fn poll(&self, seq: u64) -> (u16, String) {
        self.send(&self.card.redeem(&self.dz, &self.device_code, seq))
            .await
    }

    /// A redeem at `seq` whose proof signs something else: the `detail_code`.
    async fn forged(&self, seq: u64) -> String {
        let mut body = self.card.redeem(&self.dz, &self.device_code, seq);
        body["pop"]["sig_b64"] = serde_json::json!(self.card.sign(b"forged"));
        self.send(&body).await.1
    }

    /// The authorization's `state` as the administrator `admin` reads it.
    async fn state(&self, admin: &str) -> String {
        let (_, body) = ask(self.c, self.addr, get(&self.path, Some(admin)))
            .await
            .unwrap();
        val(&body)["state"].as_str().unwrap_or_default().to_owned()
    }
}

const DEVICE_AUTHORIZATIONS: &str = "/v1/system/device-authorizations";

/// The console follow-ups (a) and (b) of nv-stx3's card tests (SEAM-23 §3.4.4, §3.4.6), and the redeem's
/// `console_role` (c):
/// - ALLOW: the first pending poll, and one after the 5 s interval, are `CON_AUTHORIZATION_PENDING`.
/// - DENY: a pending poll inside the interval is 400 `CON_AUTHORIZATION_SLOW_DOWN`; a wrong proof inside it is refused
///   and spends no slow_down; the third slow_down expires the authorization (410, and its state reads `expired`).
/// - DENY: a denied authorization keeps the poll_seq of a denied poll, so its replay is `CON_REPLAY_REJECTED`, while
///   a fresh poll_seq is still 403 `CON_AUTHORIZATION_DENIED`.
#[test]
fn a_poll_inside_the_interval_is_slow_down_three_expire_it_and_a_denied_poll_is_not_replayable() {
    let d = scratch("slow-down");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let identity = "localhost".to_owned();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (card, other) = (Card::new(), Card::new());
    rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let (console, cfg) = prepare(&d, addr, None, PasswordPolicy::FLOOR).unwrap();
        let server = tokio::spawn(crate::api::serve(
            listener,
            tokio_rustls::TlsAcceptor::from(cfg),
            console,
        ));
        let cert = std::fs::read(d.join(TLS_CERT_FILE)).unwrap();
        let c = client(&cert, &[&rustls::version::TLS13]);
        let (_, body) = ask(&c, addr, login("root-admin", PASSWORD)).await.unwrap();
        let admin = val(&body)["access_token"].as_str().unwrap().to_owned();
        let p = Poller::create(&c, addr, &card, &identity).await;
        let pending = (400, "CON_AUTHORIZATION_PENDING".to_owned());
        let slow_down = (400, "CON_AUTHORIZATION_SLOW_DOWN".to_owned());
        let expired = (410, "CON_AUTHORIZATION_EXPIRED".to_owned());

        // ALLOW: the first poll is pending, and so is one after the 5 s interval
        assert_eq!(p.poll(1).await, pending);
        tokio::time::sleep(std::time::Duration::from_millis(5_200)).await;
        assert_eq!(p.poll(2).await, pending);

        // DENY: inside the interval it is slow_down; a wrong proof is refused before it and spends none
        assert_eq!(p.poll(3).await, slow_down);
        for seq in [4, 5, 6] {
            assert_eq!(p.forged(seq).await, "ID_KEY_POSSESSION_FAILED");
        }
        assert_eq!(p.poll(4).await, slow_down);
        assert_eq!(p.state(&admin).await, "pending");
        // the third slow_down expires it
        assert_eq!(p.poll(5).await, expired);
        assert_eq!(p.state(&admin).await, "expired");
        assert_eq!(p.poll(6).await, expired);

        // DENY: a denied poll's poll_seq is kept, so replaying it is a replay, never a second denied answer
        let q = Poller::create(&c, addr, &other, &identity).await;
        let reason = serde_json::json!({"reason": "not one of ours"});
        let deny = post(&format!("{}/deny", q.path), Some(&admin), &reason);
        assert_eq!(ask(&c, addr, deny).await.unwrap().0, 200);
        let denied = (403, "CON_AUTHORIZATION_DENIED".to_owned());
        assert_eq!(q.poll(1).await, denied);
        assert_eq!(q.poll(1).await.1, "CON_REPLAY_REJECTED");
        assert_eq!(q.poll(2).await, denied);
        server.abort();
    });
    let _ = std::fs::remove_dir_all(&d);
}

/// The sys-scope exposition after one pending and one slow_down poll, spelled out (an oracle independent of
/// metrics.rs's family; the two metrics tests below assert it exactly).
const POLLS_PENDING_1_SLOW_DOWN_1: &str = "# HELP nvstx_console_enrollment_polls_total Device-authorization redeem \
     polls answered pending or slow_down (SEAM-23 §3.4.6)\n\
     # TYPE nvstx_console_enrollment_polls_total counter\n\
     nvstx_console_enrollment_polls_total{answer=\"pending\"} 1\n\
     nvstx_console_enrollment_polls_total{answer=\"slow_down\"} 1\n";

/// The budget family with no event yet (S5.16), spelled out: what `GET /v1/system/metrics` renders after the poll family.
const BUDGET_EVENTS_NONE: &str = "# HELP nvstx_console_enrollment_budget_events_total Device-authorization creates \
     refused by a pre-auth budget, and pending requests evicted by the per-node or console-wide bound (SEAM-23 \
     §3.4.6)\n\
     # TYPE nvstx_console_enrollment_budget_events_total counter\n\
     nvstx_console_enrollment_budget_events_total{budget=\"source_minute\"} 0\n\
     nvstx_console_enrollment_budget_events_total{budget=\"source_hour\"} 0\n\
     nvstx_console_enrollment_budget_events_total{budget=\"node_source_day\"} 0\n\
     nvstx_console_enrollment_budget_events_total{budget=\"node_source_keys\"} 0\n\
     nvstx_console_enrollment_budget_events_total{budget=\"node_evicted\"} 0\n\
     nvstx_console_enrollment_budget_events_total{budget=\"source_pending\"} 0\n\
     nvstx_console_enrollment_budget_events_total{budget=\"console_evicted\"} 0\n";

/// `nvstx_console_enrollment_polls_total{answer}` (nv-stx3's ruling K1; SEAM-23 §3.4.6, SEAM-18 §3.11 and CT-TEL-20)
/// over the real redeem route:
/// - a pending poll adds exactly 1 to `answer="pending"` and leaves `slow_down` unchanged; a slow-down poll adds
///   exactly 1 to `answer="slow_down"` and leaves `pending` unchanged;
/// - an answer that is neither counts nothing: a refused proof, a replayed `poll_seq`, the third slow_down (expired);
/// - the family renders through `export::prometheus::render` in the system scope, and is refused in a namespace scope.
#[test]
fn redeem_polls_count_pending_and_slow_down_and_render_through_prometheus() {
    use nv_stx_telemetry::export::prometheus::{ExportScope, RenderError, render};

    use crate::metrics::{ENROLLMENT_POLLS, PollAnswer};

    let d = scratch("poll-metrics");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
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
        let state = std::sync::Arc::clone(&console);
        let server = tokio::spawn(crate::api::serve(
            listener,
            tokio_rustls::TlsAcceptor::from(cfg),
            console,
        ));
        let polls = &state.enrollment_polls;
        let counts = || {
            (
                polls.get(PollAnswer::Pending),
                polls.get(PollAnswer::SlowDown),
            )
        };
        let cert = std::fs::read(d.join(TLS_CERT_FILE)).unwrap();
        let c = client(&cert, &[&rustls::version::TLS13]);
        let p = Poller::create(&c, addr, &card, &identity).await;
        let pending = (400, "CON_AUTHORIZATION_PENDING".to_owned());
        let slow_down = (400, "CON_AUTHORIZATION_SLOW_DOWN".to_owned());
        let expired = (410, "CON_AUTHORIZATION_EXPIRED".to_owned());
        // the row's `answer` domain is exactly the two labels the console emits
        let key = ENROLLMENT_POLLS.label("answer").unwrap();
        for a in PollAnswer::ALL {
            assert!(key.admits(a.label()), "{a:?}");
        }
        assert!(!key.admits("expired"));
        assert_eq!(counts(), (0, 0));

        // a pending poll: pending +1, slow_down unchanged
        assert_eq!(p.poll(1).await, pending);
        assert_eq!(counts(), (1, 0));
        // a slow-down poll (inside the interval): slow_down +1, pending unchanged
        assert_eq!(p.poll(2).await, slow_down);
        assert_eq!(counts(), (1, 1));

        // the family (metrics.rs, the route's one source) renders through the Prometheus renderer as one line per
        // answer
        let text = polls.render_sys().unwrap();
        assert_eq!(text, POLLS_PENDING_1_SLOW_DOWN_1);
        // a system-scope row never renders in a namespace's exposition
        assert_eq!(
            render(
                &ExportScope::Namespace("ns_x".to_owned()),
                &[polls.family()]
            ),
            Err(RenderError::ScopeNotExported {
                metric: "nvstx_console_enrollment_polls_total"
            })
        );

        // neither answer counts: a refused proof, a replayed poll_seq
        assert_eq!(p.forged(3).await, "ID_KEY_POSSESSION_FAILED");
        assert_eq!(p.poll(2).await.1, "CON_REPLAY_REJECTED");
        assert_eq!(counts(), (1, 1));
        // the second slow_down counts; the third expires the authorization and counts nothing
        assert_eq!(p.poll(3).await, slow_down);
        assert_eq!(counts(), (1, 2));
        assert_eq!(p.poll(4).await, expired);
        assert_eq!(counts(), (1, 2));
        server.abort();
    });
    let _ = std::fs::remove_dir_all(&d);
}

/// `GET /v1/system/metrics` (nv-stx3's ruling R1 + A1; SEAM-18 §3.11 scope class sys; SEAM-23 §11
/// `console:administrators.admin`) over the real route and the router's one session and action gate, after one
/// pending and one slow_down redeem poll:
/// - DENY: no session is the 401 `AUZ_TOKEN_INVALID` its neighbours give; a session whose role lacks the action
///   (`console.read-only`, an unknown role code) is 403 `AUZ_DENIED`, and no series is shown;
/// - ALLOW: `console.admin` gets 200, `text/plain; version=0.0.4` and exactly the two series;
/// - every metric name in the body is registered in `schemas/telemetry/metrics.v1.toml` (the generated
///   `metrics::ALL`), exported in the sys scope, with only label keys its row declares.
#[test]
fn system_metrics_answers_console_admin_only_with_the_registered_sys_series() {
    use nv_stx_telemetry::metric::{MetricType, ScopeClass, metrics};
    use nv_stx_types::id::PrincipalId;

    use super::ask_typed;
    use crate::store::ConsoleRole;

    const METRICS: &str = "/v1/system/metrics";
    let d = scratch("system-metrics");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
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
        let held = std::sync::Arc::clone(&console);
        let server = tokio::spawn(crate::api::serve(
            listener,
            tokio_rustls::TlsAcceptor::from(cfg),
            console,
        ));
        let cert = std::fs::read(d.join(TLS_CERT_FILE)).unwrap();
        let c = client(&cert, &[&rustls::version::TLS13]);
        let (_, body) = ask(&c, addr, login("root-admin", PASSWORD)).await.unwrap();
        let token = val(&body)["access_token"].as_str().unwrap().to_owned();
        let principal = PrincipalId::parse_text(
            val(&body)["session"]["principal"]["principal_id"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let p = Poller::create(&c, addr, &card, &identity).await;
        assert_eq!(p.poll(1).await.1, "CON_AUTHORIZATION_PENDING");
        assert_eq!(p.poll(2).await.1, "CON_AUTHORIZATION_SLOW_DOWN");

        // DENY: no session
        let (st, body) = ask(&c, addr, get(METRICS, None)).await.unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (401, "AUZ_TOKEN_INVALID"),
            "{body}"
        );
        assert!(!body.contains("nvstx_"), "{body}");
        // DENY: a session whose role lacks console:administrators.admin
        for role in [ConsoleRole::ReadOnly, ConsoleRole::Unknown(9)] {
            held.store().set_role(principal, role).unwrap();
            let (st, body) = ask(&c, addr, get(METRICS, Some(&token))).await.unwrap();
            assert_eq!(
                (st, code(&body).as_str()),
                (403, "AUZ_DENIED"),
                "{role:?}: {body}"
            );
            assert!(!body.contains("nvstx_"), "{role:?}: {body}");
        }

        // ALLOW: console.admin
        held.store()
            .set_role(principal, ConsoleRole::Admin)
            .unwrap();
        let (st, content_type, body) = ask_typed(&c, addr, get(METRICS, Some(&token)))
            .await
            .unwrap();
        assert_eq!(
            (st, content_type.as_str()),
            (200, "text/plain; version=0.0.4"),
            "{body}"
        );
        assert_eq!(
            body,
            format!("{POLLS_PENDING_1_SLOW_DOWN_1}{BUDGET_EVENTS_NONE}")
        );

        // every metric name in the body is a registered one, in the sys scope, with only its row's label keys
        let row = |name: &str| metrics::ALL.iter().copied().find(|m| m.name == name);
        let mut samples = 0;
        for line in body.lines() {
            let (name, labels) = match line
                .strip_prefix("# HELP ")
                .or_else(|| line.strip_prefix("# TYPE "))
            {
                Some(rest) => (rest.split(' ').next().unwrap_or_default(), ""),
                None => {
                    samples += 1;
                    let name = line.split(['{', ' ']).next().unwrap_or_default();
                    let labels = line
                        .split_once('{')
                        .and_then(|(_, r)| r.split_once('}'))
                        .map_or("", |(l, _)| l);
                    (name, labels)
                }
            };
            // a histogram's series carry the registered name plus `_bucket`, `_sum` or `_count`
            let desc = row(name)
                .or_else(|| {
                    ["_bucket", "_sum", "_count"]
                        .iter()
                        .filter_map(|s| name.strip_suffix(s))
                        .find_map(row)
                        .filter(|m| m.ty == MetricType::Histogram)
                })
                .unwrap_or_else(|| panic!("unregistered metric {name:?}: {line:?}"));
            assert!(desc.allows(ScopeClass::System), "{line:?}");
            for pair in labels.split(',').filter(|p| !p.is_empty()) {
                let (key, _) = pair.split_once('=').unwrap();
                assert!(
                    key == "le" || desc.label(key).is_some(),
                    "undeclared label {key:?}: {line:?}"
                );
                assert!(!["tenant", "namespace"].contains(&key), "{line:?}");
            }
        }
        // the body carries the declared series: two poll answers and seven budget events
        assert_eq!(samples, 9, "{body}");
        server.abort();
    });
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn only_the_pdk_role_byte_is_presented_as_pdk() {
    use crate::store::{ROLE_PDK, role_name};
    assert_eq!(role_name(ROLE_PDK), "pdk");
    // DENY: the production byte and any unknown byte never read as a development console
    for b in [0u8, 2, 0xFF] {
        assert_eq!(role_name(b), "production", "{b}");
    }
}

/// XO-raised HIGH (#1580 review L2): only a PDK console delegates `dev`; the one check approve, the device PATCH and
/// a consumed grant share. A production console cannot be opened on main yet (`decode_identity` admits only a PDK
/// one), so the production half is proven here, on the role byte the handlers pass.
#[test]
fn only_a_pdk_console_delegates_dev() {
    use crate::api::enroll::role_delegates;
    use crate::store::ROLE_PDK;
    let set = |x: &[&str]| x.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    // DENY on a production (or unknown) role byte: an approve with dev, a PATCH adding dev, dev alone
    for role in [0u8, 2, 0xFF] {
        for with_dev in [
            set(&["observe", "dev"]),
            set(&["observe", "packages", "dev"]),
            set(&["dev"]),
        ] {
            assert!(!role_delegates(role, &with_dev), "{role}: {with_dev:?}");
        }
        // ALLOW: a production console still delegates sets without dev
        for without in [set(&["observe"]), set(&["observe", "packages", "transfer"])] {
            assert!(role_delegates(role, &without), "{role}: {without:?}");
        }
    }
    // ALLOW: the same sets with dev on the PDK (development) console
    for any in [set(&["observe", "dev"]), set(&["dev"]), set(&["observe"])] {
        assert!(role_delegates(ROLE_PDK, &any), "{any:?}");
    }
}

// ---- S5.16: the create's pre-authentication budgets (nv-stx3's lock-out ruling as SEAM-23 owner, 23 November 2026) ----

/// 01:00 UTC on a day: the budget windows' test clock starts here, far from a day boundary.
const T0: u64 = 20_800 * 86_400_000 + 3_600_000;
const MINUTE: u64 = 60_000;
const DAY: u64 = 86_400_000;

/// A loopback source address (Linux answers every address of 127/8 locally).
const fn lo(n: u8) -> [u8; 4] {
    [127, 0, 0, n]
}

/// The source key the console derives for `lo(n)`: `[4, IPv4]`.
fn lo_key(n: u8) -> Vec<u8> {
    let [a, b, c, d] = lo(n);
    vec![4, a, b, c, d]
}

/// A served console for the budget tests, signed in as the first administrator, asked from a chosen source.
struct Lab {
    addr: SocketAddr,
    c: tokio_rustls::TlsConnector,
    held: std::sync::Arc<crate::api::Console>,
    server: tokio::task::JoinHandle<()>,
    admin: String,
}

impl Lab {
    async fn up(d: &std::path::Path) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (console, cfg) = prepare(d, addr, None, PasswordPolicy::FLOOR).unwrap();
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
        let (st, body) = ask(&c, addr, login("root-admin", PASSWORD)).await.unwrap();
        assert_eq!(st, 201, "{body}");
        let admin = val(&body)["access_token"].as_str().unwrap().to_owned();
        Self {
            addr,
            c,
            held,
            server,
            admin,
        }
    }

    /// Stops the console and serves its state directory again: the store reopens from its journal, and the test clock
    /// is set again to `clock`.
    async fn restart(self, d: &std::path::Path, clock: u64) -> Self {
        self.server.abort();
        let _ = self.server.await;
        drop(self.held);
        let lab = Self::up(d).await;
        lab.clock(clock);
        lab
    }

    fn clock(&self, ms: u64) {
        self.held
            .budget_clock_ms
            .store(ms, std::sync::atomic::Ordering::Relaxed);
    }

    /// One request from `src`, answered (status, body).
    async fn ask_from(&self, src: [u8; 4], req: String) -> (u16, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        sock.bind(SocketAddr::from((src, 0))).unwrap();
        let tcp = sock.connect(self.addr).await.unwrap();
        let mut tls = self
            .c
            .connect(
                rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                tcp,
            )
            .await
            .unwrap();
        tls.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        let _ = tls.read_to_end(&mut out).await;
        let text = String::from_utf8(out).unwrap();
        let status = text.get(9..12).unwrap().parse().unwrap();
        let (_, body) = text.split_once("\r\n\r\n").unwrap();
        (status, body.to_owned())
    }

    async fn create(&self, src: [u8; 4], card: &Card) -> (u16, String) {
        self.ask_from(
            src,
            post(
                DEVICE_AUTHORIZATIONS,
                None,
                &card.create_at("localhost", None, 0),
            ),
        )
        .await
    }

    /// A create that must be admitted: its `dz` and `device_code`.
    async fn created(&self, src: [u8; 4], card: &Card) -> (String, String) {
        let (st, body) = self.create(src, card).await;
        let events: Vec<(&str, u64)> = crate::metrics::BudgetEvent::ALL
            .iter()
            .map(|e| (e.label(), self.events(*e)))
            .collect();
        assert_eq!(st, 201, "{body} budget events {events:?}");
        let v = val(&body);
        (
            v["device_authorization_id"].as_str().unwrap().to_owned(),
            v["device_code"].as_str().unwrap().to_owned(),
        )
    }

    /// A create that must be the budget refusal.
    async fn refused(&self, src: [u8; 4], card: &Card) {
        let (st, body) = self.create(src, card).await;
        assert_eq!(
            (st, code(&body).as_str()),
            (429, "CON_ENROLLMENT_BUDGET_EXHAUSTED"),
            "{body}"
        );
    }

    fn state(&self, dz: &str) -> Option<crate::store::AuthState> {
        self.held
            .store()
            .read(|e| e.authorization(dz).map(|a| a.state))
            .unwrap()
    }

    /// The authorizations the store holds under `card`'s key.
    fn held_for(&self, card: &Card) -> usize {
        let spki = hex(card.spki());
        self.held
            .store()
            .read(|e| {
                e.authorizations
                    .iter()
                    .filter(|a| a.mk_spki_hex == spki)
                    .count()
            })
            .unwrap()
    }

    fn records(&self, kind: &str) -> Vec<crate::store::tests::C1View> {
        self.held
            .store()
            .read(|e| {
                crate::store::tests::c1_view(e)
                    .into_iter()
                    .filter(|v| v.kind == kind)
                    .collect()
            })
            .unwrap()
    }

    fn events(&self, e: crate::metrics::BudgetEvent) -> u64 {
        self.held.enrollment_budget.get(e)
    }

    /// The pending authorizations the store holds from the source `lo(n)`.
    fn pending_from(&self, n: u8) -> usize {
        let key = hex(&lo_key(n));
        self.held
            .store()
            .read(|e| {
                e.authorizations
                    .iter()
                    .filter(|a| {
                        a.state == crate::store::AuthState::Pending
                            && a.source_key_hex.as_deref() == Some(key.as_str())
                    })
                    .count()
            })
            .unwrap()
    }

    /// Every pending authorization the store holds.
    fn pending_total(&self) -> usize {
        self.held
            .store()
            .read(|e| {
                e.authorizations
                    .iter()
                    .filter(|a| a.state == crate::store::AuthState::Pending)
                    .count()
            })
            .unwrap()
    }

    /// The console-wide pending bound for this test (0 reads the 1024 constant).
    fn console_cap(&self, n: usize) {
        self.held
            .pending_per_console_cap
            .store(n, std::sync::atomic::Ordering::Relaxed);
    }

    /// `card`'s redeem of `dz` from `src` at `poll_seq` 1: (status, `detail_code`).
    async fn redeem_once(
        &self,
        src: [u8; 4],
        card: &Card,
        dz: &str,
        device_code: &str,
    ) -> (u16, String) {
        let (st, body) = self
            .ask_from(
                src,
                post(
                    &format!("{DEVICE_AUTHORIZATIONS}/{dz}/redeem"),
                    None,
                    &card.redeem(dz, device_code, 1),
                ),
            )
            .await;
        (st, code(&body))
    }

    /// The pending authorizations an administrator lists (`?state=pending`), by `dz`.
    async fn pending(&self) -> Vec<String> {
        let (st, body) = ask(
            &self.c,
            self.addr,
            get(
                &format!("{DEVICE_AUTHORIZATIONS}?state=pending"),
                Some(&self.admin),
            ),
        )
        .await
        .unwrap();
        assert_eq!(st, 200, "{body}");
        val(&body)["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["device_authorization_id"].as_str().unwrap().to_owned())
            .collect()
    }

    /// `card` approved by the administrator and redeemed from `src`: one registered device, the card's.
    async fn enroll(&self, src: [u8; 4], card: &Card, dz: &str, device_code: &str) {
        let approval = serde_json::json!({"expected_fingerprint": card.fingerprint(),
            "expected_request_nonce_sha256": card.nonce_sha256(), "delegated_actions": ["dev"], "reason": "lab"});
        let (st, body) = ask(
            &self.c,
            self.addr,
            post(
                &format!("{DEVICE_AUTHORIZATIONS}/{dz}/approve"),
                Some(&self.admin),
                &approval,
            ),
        )
        .await
        .unwrap();
        assert_eq!(st, 200, "{body}");
        let (st, body) = self
            .ask_from(
                src,
                post(
                    &format!("{DEVICE_AUTHORIZATIONS}/{dz}/redeem"),
                    None,
                    &card.redeem(dz, device_code, 1),
                ),
            )
            .await;
        assert_eq!(st, 200, "{body}");
        let one = format!("/v1/system/registered-devices/{}", card.node.to_text());
        let (st, body) = ask(&self.c, self.addr, get(&one, Some(&self.admin)))
            .await
            .unwrap();
        assert_eq!(st, 200, "{body}");
        assert_eq!(
            val(&body)["fingerprint"],
            card.fingerprint().as_str(),
            "{body}"
        );
        let devices = self
            .held
            .store()
            .read(|e| {
                e.devices
                    .iter()
                    .filter(|d| d.node_id == card.node.to_text())
                    .count()
            })
            .unwrap();
        assert_eq!(devices, 1);
    }
}

/// One budget test on a fresh console in its own state directory, on a multi-thread runtime.
fn on_lab<F: std::future::Future<Output = ()>>(
    name: &str,
    f: impl FnOnce(std::path::PathBuf) -> F,
) {
    let d = scratch(name);
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(f(d.clone()));
    let _ = std::fs::remove_dir_all(&d);
}

/// DENY: from one source, three foreign keys for the card's `node_id` are admitted and the fourth is refused 429 with
/// nothing created but exactly one `con.enrollment.key_conflict` record (the node, the refused key's SPKI SHA-256, the
/// source key; denied `CON_ENROLLMENT_BUDGET_EXHAUSTED`); a fifth within the 10-minute window is refused with no second
/// record (metric-only). ALLOW: the real card from its own source creates, is listed pending beside the three foreign
/// requests, approves and redeems to one device, and the foreign requests stay pending.
#[test]
fn lockout_foreign_keys_from_other_sources_never_refuse_the_real_card() {
    use crate::metrics::BudgetEvent;
    use crate::store::AuthState;
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    on_lab("s516-lockout", |d| async move {
        let lab = Lab::up(&d).await;
        lab.clock(T0);
        let foreign: Vec<Card> = (0..5).map(|_| Card::with_node(0x41)).collect();
        let real = Card::with_node(0x41);
        let mut held = Vec::new();
        for f in &foreign[..3] {
            held.push(lab.created(lo(2), f).await.0);
        }
        // DENY: the fourth key from the same source
        lab.refused(lo(2), &foreign[3]).await;
        assert_eq!(
            lab.held_for(&foreign[3]),
            0,
            "a refused create creates nothing"
        );
        let conflicts = lab.records("con.enrollment.key_conflict");
        assert_eq!(conflicts.len(), 1);
        let r = &conflicts[0];
        assert_eq!(r.principal, None, "anonymous");
        assert_eq!(r.node.as_deref(), Some(real.node.to_text().as_str()));
        assert_eq!(r.denied.as_deref(), Some("CON_ENROLLMENT_BUDGET_EXHAUSTED"));
        assert_eq!(r.action, 56);
        match r.event.details.as_ref().and_then(|x| x.details.as_ref()) {
            Some(Details::ConEnrollmentKeyConflict(x)) => {
                assert_eq!(x.node_id, real.node.as_bytes().to_vec());
                let spki = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, foreign[3].spki());
                assert_eq!(x.key_spki_sha256, spki.as_ref().to_vec());
                assert_eq!(x.source_key, lo_key(2));
            }
            other => panic!("details {other:?}"),
        }
        // DENY: a fifth key five minutes later, in the same window: refused, no second record, counted
        lab.clock(T0 + 5 * MINUTE);
        lab.refused(lo(2), &foreign[4]).await;
        assert_eq!(lab.records("con.enrollment.key_conflict").len(), 1);
        assert_eq!(lab.held_for(&foreign[4]), 0);
        assert_eq!(lab.events(BudgetEvent::NodeSourceKeys), 2);

        // ALLOW: the real card from its own source
        let (dz, device_code) = lab.created(lo(9), &real).await;
        let pending = lab.pending().await;
        assert!(pending.contains(&dz), "{pending:?}");
        for f in &held {
            assert!(pending.contains(f), "{pending:?}");
        }
        lab.enroll(lo(9), &real, &dz, &device_code).await;
        for f in &held {
            assert_eq!(lab.state(f), Some(AuthState::Pending));
        }
        lab.server.abort();
    });
}

/// DENY: 20 creates of one card from one source in a UTC day (each supersedes the previous; ten per minute, the clock
/// moved on between minutes) are admitted, and the 21st, in a fresh minute, is refused 429 by the day budget. The
/// console restarts after the 15th: the day count and the minute count survive (the five creates after the restart
/// fill the minute to ten, and an eleventh from that source for another node is refused by the minute budget).
/// ALLOW: the same `node_id` from another source and another `node_id` from the same source are admitted that minute,
/// and the same card from the same source the next day.
#[test]
fn the_21st_create_per_node_and_source_in_a_day_is_refused_and_other_traffic_is_not() {
    use crate::metrics::BudgetEvent;
    on_lab("s516-day", |d| async move {
        let mut lab = Lab::up(&d).await;
        let card = Card::with_node(0x51);
        for i in 0..20u64 {
            let at = T0 + (i / 10) * MINUTE;
            if i == 15 {
                lab = lab.restart(&d, at).await;
            }
            lab.clock(at);
            lab.created(lo(3), &card).await;
        }
        // the minute count survived the restart: ten in this minute, five of them before it
        lab.refused(lo(3), &Card::with_node(0x53)).await;
        assert_eq!(lab.events(BudgetEvent::SourceMinute), 1);
        // DENY: the 21st, in a fresh minute (the minute and hour budgets admit it): the day budget, which survived the
        // restart (only five creates were counted after it)
        lab.clock(T0 + 2 * MINUTE);
        lab.refused(lo(3), &card).await;
        assert_eq!(lab.events(BudgetEvent::NodeSourceDay), 1);
        assert_eq!(lab.events(BudgetEvent::SourceMinute), 1);
        // ALLOW: the same node from another source, another node from the same source
        lab.created(lo(4), &card).await;
        lab.created(lo(3), &Card::with_node(0x52)).await;
        // ALLOW: the next UTC day, the same card from the same source
        lab.clock(T0 + DAY);
        lab.created(lo(3), &card).await;
        lab.server.abort();
    });
}

/// DENY: ten creates from one source in a minute (eight nodes, then same-key re-creates of two of them) are admitted and
/// the eleventh (another node) is refused 429 by the minute budget, creating nothing. The setup re-creates because the
/// per-source pending cap of 8 (the stacked console-cap change) would otherwise refuse a ninth distinct pending request
/// before the minute budget is reached; a re-create supersedes its own older request and still counts in the minute.
/// ALLOW: that create from another source is admitted the same minute, and from the first source the next minute (a
/// same-key re-create, for the same reason).
#[test]
fn the_per_source_budget_refuses_the_11th_create_in_a_minute() {
    use crate::metrics::BudgetEvent;
    on_lab("s516-minute", |d| async move {
        let lab = Lab::up(&d).await;
        lab.clock(T0);
        let cards: Vec<Card> = (0..8u8).map(|n| Card::with_node(0x60 + n)).collect();
        for card in &cards {
            lab.created(lo(5), card).await;
        }
        for card in &cards[..2] {
            lab.created(lo(5), card).await;
        }
        // the source holds exactly 8 pending, so the refusal below can only be the minute budget's, which is checked
        // before the per-source pending cap
        assert_eq!(lab.pending_from(5), 8);
        let eleventh = Card::with_node(0x6A);
        // DENY
        lab.refused(lo(5), &eleventh).await;
        assert_eq!(lab.held_for(&eleventh), 0);
        assert_eq!(lab.events(BudgetEvent::SourceMinute), 1);
        assert_eq!(lab.events(BudgetEvent::SourcePending), 0);
        // ALLOW: another source, then the first source a minute later (a same-key re-create, which the minute budget
        // would refuse in the old window; a new node would be the source's ninth pending, the per-source cap's)
        lab.created(lo(6), &eleventh).await;
        lab.clock(T0 + MINUTE);
        lab.created(lo(5), &cards[2]).await;
        assert_eq!(lab.events(BudgetEvent::SourceMinute), 1);
        lab.server.abort();
    });
}

/// DENY: a node filled with 16 foreign requests (one source holding three, six holding two, one holding one, created
/// first and so the oldest of all): the next foreign create, from a new source, is admitted and cancels the heavy
/// source's oldest request, not the single-entry source's older one; the node still holds 16. On a tie (seven sources
/// at two), the next eviction takes the source whose oldest request is oldest. ALLOW: with the bound full of foreign
/// requests, the real card's create from its own source is admitted, listed pending, approves and redeems to one
/// device.
#[test]
fn a_full_per_node_bound_evicts_fairly_and_the_real_card_still_enrolls() {
    use crate::metrics::BudgetEvent;
    use crate::store::AuthState;
    on_lab("s516-evict", |d| async move {
        let lab = Lab::up(&d).await;
        lab.clock(T0);
        let gap = || tokio::time::sleep(std::time::Duration::from_millis(3));
        // the single-entry source first: its request is the oldest of all
        let single = lab.created(lo(17), &Card::with_node(0x71)).await.0;
        gap().await;
        let mut heavy = Vec::new();
        for _ in 0..3 {
            heavy.push(lab.created(lo(10), &Card::with_node(0x71)).await.0);
            gap().await;
        }
        let mut pairs = Vec::new();
        for s in 11..=16u8 {
            for _ in 0..2 {
                pairs.push(lab.created(lo(s), &Card::with_node(0x71)).await.0);
                gap().await;
            }
        }
        assert_eq!(lab.pending().await.len(), 16, "only node 0x71 is used here");
        assert_eq!(lab.events(BudgetEvent::NodeEvicted), 0);
        // DENY: the 17th foreign request evicts the heavy source's oldest
        lab.created(lo(18), &Card::with_node(0x71)).await;
        gap().await;
        assert_eq!(lab.state(&heavy[0]), Some(AuthState::Cancelled));
        assert_eq!(lab.state(&single), Some(AuthState::Pending));
        assert!(
            pairs
                .iter()
                .all(|p| lab.state(p) == Some(AuthState::Pending))
        );
        assert_eq!(lab.pending().await.len(), 16, "only node 0x71 is used here");
        assert_eq!(lab.events(BudgetEvent::NodeEvicted), 1);
        // DENY (tie): seven sources hold two; the heavy source's oldest remaining is the oldest of their oldest
        lab.created(lo(19), &Card::with_node(0x71)).await;
        gap().await;
        assert_eq!(lab.state(&heavy[1]), Some(AuthState::Cancelled));
        assert_eq!(lab.state(&heavy[2]), Some(AuthState::Pending));
        assert_eq!(lab.state(&single), Some(AuthState::Pending));
        assert_eq!(lab.pending().await.len(), 16, "only node 0x71 is used here");

        // ALLOW: the real card, from its own source, with the bound full of foreign requests
        let real = Card::with_node(0x71);
        let (dz, device_code) = lab.created(lo(20), &real).await;
        assert!(lab.pending().await.contains(&dz));
        assert_eq!(lab.pending().await.len(), 16, "only node 0x71 is used here");
        assert_eq!(lab.events(BudgetEvent::NodeEvicted), 3);
        lab.enroll(lo(20), &real, &dz, &device_code).await;
        lab.server.abort();
    });
}

/// The console-wide bound at the real constants (S5.16 console cap ruling): 18 foreign sources (the size of one IPv6
/// /59 of /64s) flood creates for distinct nodes. DENY: each source's first eight are admitted and its ninth is refused
/// 429 by the per-source pending cap (`source_pending`), writing nothing; the console holds 144 pending, far below 1024,
/// so nothing is evicted. ALLOW: the real card from its own source is admitted, listed pending, approves and redeems to
/// one device.
#[test]
fn a_flood_from_eighteen_sources_never_refuses_a_real_card_create() {
    use crate::metrics::BudgetEvent;
    on_lab("s516-flood18", |d| async move {
        let lab = Lab::up(&d).await;
        lab.clock(T0);
        let mut node = 0x10u8;
        for s in 30..48u8 {
            for _ in 0..8 {
                lab.created(lo(s), &Card::with_node(node)).await;
                node += 1;
            }
            // DENY: the ninth from this source (another node), within the source's minute budget of ten
            let ninth = Card::with_node(node);
            node += 1;
            lab.refused(lo(s), &ninth).await;
            assert_eq!(lab.held_for(&ninth), 0, "a refused create creates nothing");
            assert_eq!(lab.pending_from(s), 8);
        }
        assert_eq!(lab.events(BudgetEvent::SourcePending), 18);
        assert_eq!(lab.events(BudgetEvent::SourceMinute), 0);
        assert_eq!(lab.pending_total(), 144);
        assert_eq!(lab.events(BudgetEvent::ConsoleEvicted), 0);

        // ALLOW: the real card from its own source
        let real = Card::with_node(0xF0);
        let (dz, device_code) = lab.created(lo(9), &real).await;
        assert!(lab.pending().await.contains(&dz));
        assert_eq!(lab.pending_total(), 145);
        lab.enroll(lo(9), &real, &dz, &device_code).await;
        lab.server.abort();
    });
}

/// The console-wide bound as a fair eviction (S5.16 console cap ruling), with the test bound at 24: eight light
/// sources hold two pending each (the oldest of all), then the card's source holds eight, the card's own request its
/// oldest (it shares its source with a flooder, the recorded residual). DENY: the next create, from a new light
/// source, is admitted (never refused) and evicts the heavy source's oldest request, the card's, never a light
/// source's older ones; the card's request reads cancelled and its poll answers 410 `CON_AUTHORIZATION_EXPIRED`. A
/// second create from another new source evicts the heavy source's next oldest. ALLOW: the card's same-key re-create
/// from its source is admitted again (evicting the heavy source's next oldest, the console staying at 24), listed
/// pending, approves and redeems to one device.
#[test]
fn a_full_console_evicts_the_heaviest_source_fairly_and_a_card_re_create_gets_back_in() {
    use crate::metrics::BudgetEvent;
    use crate::store::AuthState;
    on_lab("s516-console-cap", |d| async move {
        let lab = Lab::up(&d).await;
        lab.clock(T0);
        lab.console_cap(24);
        let gap = || tokio::time::sleep(std::time::Duration::from_millis(3));
        let mut node = 0x10u8;
        let mut light = Vec::new();
        for s in 40..48u8 {
            for _ in 0..2 {
                light.push(lab.created(lo(s), &Card::with_node(node)).await.0);
                node += 1;
                gap().await;
            }
        }
        let real = Card::with_node(0xF0);
        let (card_dz, card_code) = lab.created(lo(50), &real).await;
        gap().await;
        let mut heavy = Vec::new();
        for _ in 0..7 {
            heavy.push(lab.created(lo(50), &Card::with_node(node)).await.0);
            node += 1;
            gap().await;
        }
        assert_eq!(lab.pending_total(), 24);
        assert_eq!(lab.pending_from(50), 8);
        assert_eq!(lab.events(BudgetEvent::ConsoleEvicted), 0);

        // DENY: a create from a new light source at the full bound evicts the heavy source's oldest, the card's
        let first = lab.created(lo(60), &Card::with_node(node)).await.0;
        node += 1;
        gap().await;
        assert_eq!(lab.state(&card_dz), Some(AuthState::Cancelled));
        assert!(
            light
                .iter()
                .all(|l| lab.state(l) == Some(AuthState::Pending))
        );
        assert!(
            heavy
                .iter()
                .all(|h| lab.state(h) == Some(AuthState::Pending))
        );
        assert_eq!(lab.state(&first), Some(AuthState::Pending));
        assert_eq!(lab.pending_total(), 24);
        assert_eq!(lab.events(BudgetEvent::ConsoleEvicted), 1);
        assert_eq!(
            lab.redeem_once(lo(50), &real, &card_dz, &card_code).await,
            (410, "CON_AUTHORIZATION_EXPIRED".to_owned())
        );
        // DENY: the next one, from another new source, evicts the heavy source's next oldest, never a light one
        lab.created(lo(61), &Card::with_node(node)).await;
        gap().await;
        assert_eq!(lab.state(&heavy[0]), Some(AuthState::Cancelled));
        assert!(
            light
                .iter()
                .all(|l| lab.state(l) == Some(AuthState::Pending))
        );
        assert!(
            heavy[1..]
                .iter()
                .all(|h| lab.state(h) == Some(AuthState::Pending))
        );
        assert_eq!(lab.pending_total(), 24);
        assert_eq!(lab.events(BudgetEvent::ConsoleEvicted), 2);
        assert_eq!(lab.events(BudgetEvent::SourcePending), 0);

        // ALLOW: the card's same-key re-create gets back in (its source still the heaviest, at six)
        let (dz, device_code) = lab.created(lo(50), &real).await;
        assert_eq!(lab.state(&heavy[1]), Some(AuthState::Cancelled));
        assert!(
            light
                .iter()
                .all(|l| lab.state(l) == Some(AuthState::Pending))
        );
        assert!(lab.pending().await.contains(&dz));
        assert_eq!(lab.pending_total(), 24);
        assert_eq!(lab.events(BudgetEvent::ConsoleEvicted), 3);
        lab.enroll(lo(50), &real, &dz, &device_code).await;
        lab.server.abort();
    });
}

/// The per-source pending cap (S5.16 console cap ruling). DENY: one source holding eight pending requests (eight
/// nodes) is refused 429 (`source_pending`) for a ninth node, and for another key of one of its own nodes (not a
/// supersede), each writing nothing. ALLOW: at eight, a same-key re-create for one of its own nodes is admitted (it
/// supersedes its own older request, which reads cancelled, and the source stays at eight), and another source is
/// admitted.
#[test]
fn a_single_source_is_held_at_eight_pending_and_its_own_re_create_is_not_refused() {
    use crate::metrics::BudgetEvent;
    use crate::store::AuthState;
    on_lab("s516-source8", |d| async move {
        let lab = Lab::up(&d).await;
        lab.clock(T0);
        let cards: Vec<Card> = (0..8u8).map(|n| Card::with_node(0x60 + n)).collect();
        let mut dzs = Vec::new();
        for card in &cards {
            dzs.push(lab.created(lo(7), card).await.0);
        }
        assert_eq!(lab.pending_from(7), 8);
        // DENY: a ninth node
        let ninth = Card::with_node(0x68);
        lab.refused(lo(7), &ninth).await;
        assert_eq!(lab.held_for(&ninth), 0, "a refused create creates nothing");
        // DENY: another key for one of its own nodes supersedes nothing
        let other_key = Card::with_node(0x60);
        lab.refused(lo(7), &other_key).await;
        assert_eq!(lab.held_for(&other_key), 0);
        assert_eq!(lab.events(BudgetEvent::SourcePending), 2);
        assert_eq!(lab.pending_from(7), 8);

        // ALLOW: the same-key re-create of one of its own nodes, at eight
        let again = lab.created(lo(7), &cards[3]).await.0;
        assert_eq!(lab.state(&dzs[3]), Some(AuthState::Cancelled));
        assert_eq!(lab.state(&again), Some(AuthState::Pending));
        assert_eq!(lab.pending_from(7), 8);
        assert_eq!(lab.events(BudgetEvent::SourcePending), 2);
        // ALLOW: another source
        lab.created(lo(8), &ninth).await;
        lab.server.abort();
    });
}

/// The bounded retention of terminal authorizations (S5.16, nv-stx3's retention ruling M1, 23 November 2026), on the
/// console's test ceiling, per-create bound and retention clock. DENY: a flood of terminal records (twelve cancelled by
/// re-creates, two denied, one expired by three mismatched approvals, one pending past its expiry) is pruned by the
/// next admitted creates oldest first (by expiry), at most the per-create bound each, down to the ceiling; once past
/// the TTL every terminal record goes; a restart replays the same set, and a pruned `dz` answers get and redeem as an
/// unknown one does. ALLOW: in the same run an approved and a redeemed record and two live pending requests survive
/// every prune, and after the restart the approved card redeems and the pending card approves and redeems.
#[test]
fn terminal_authorizations_are_pruned_to_the_ceiling_and_past_the_ttl_and_live_ones_survive() {
    use crate::store::{AuthState, Rec};
    use nv_stx_types::id::DeviceAuthorizationId;
    use std::sync::atomic::Ordering::Relaxed;

    async fn approve(lab: &Lab, dz: &str, body: &serde_json::Value) -> (u16, String) {
        ask(
            &lab.c,
            lab.addr,
            post(
                &format!("{DEVICE_AUTHORIZATIONS}/{dz}/approve"),
                Some(&lab.admin),
                body,
            ),
        )
        .await
        .unwrap()
    }
    /// An administrator's get of `dz`: (status, `detail_code`).
    async fn look(lab: &Lab, dz: &str) -> (u16, String) {
        let (st, body) = ask(
            &lab.c,
            lab.addr,
            get(&format!("{DEVICE_AUTHORIZATIONS}/{dz}"), Some(&lab.admin)),
        )
        .await
        .unwrap();
        (st, code(&body))
    }
    /// The terminal authorizations the store holds (the test's own reading of the ruling), by `dz`, sorted.
    fn terminal(lab: &Lab) -> Vec<String> {
        let now = crate::now_unix().1;
        let mut v: Vec<String> = lab
            .held
            .store()
            .read(|e| {
                e.authorizations
                    .iter()
                    .filter(|a| match a.state {
                        AuthState::Denied | AuthState::Expired | AuthState::Cancelled => true,
                        AuthState::Pending => a.expires_unix_ms <= now,
                        AuthState::Approved | AuthState::Redeemed => false,
                    })
                    .map(|a| a.id.clone())
                    .collect()
            })
            .unwrap();
        v.sort();
        v
    }
    /// Every authorization the store holds: (`dz`, state), sorted.
    fn every(lab: &Lab) -> Vec<(String, AuthState)> {
        let mut v: Vec<(String, AuthState)> = lab
            .held
            .store()
            .read(|e| {
                e.authorizations
                    .iter()
                    .map(|a| (a.id.clone(), a.state))
                    .collect()
            })
            .unwrap();
        v.sort_by(|x, y| x.0.cmp(&y.0));
        v
    }
    fn sorted(v: &[&String]) -> Vec<String> {
        let mut v: Vec<String> = v.iter().map(|s| (*s).clone()).collect();
        v.sort();
        v
    }

    on_lab("s516-retention", |d| async move {
        let lab = Lab::up(&d).await;
        lab.clock(T0);
        let gap = || tokio::time::sleep(std::time::Duration::from_millis(3));

        // ALLOW's records: an approved (not redeemed) request, a redeemed one and a live pending one
        let approved = Card::with_node(0xA1);
        let (approved_dz, approved_code) = lab.created(lo(90), &approved).await;
        let (st, body) = approve(&lab, &approved_dz, &approval_for(&approved)).await;
        assert_eq!(st, 200, "{body}");
        let redeemed = Card::with_node(0xA2);
        let (redeemed_dz, redeemed_code) = lab.created(lo(91), &redeemed).await;
        lab.enroll(lo(91), &redeemed, &redeemed_dz, &redeemed_code)
            .await;
        let live = Card::with_node(0xA3);
        let (live_dz, live_code) = lab.created(lo(92), &live).await;
        let survivors_hold = |lab: &Lab| {
            assert_eq!(lab.state(&approved_dz), Some(AuthState::Approved));
            assert_eq!(lab.state(&redeemed_dz), Some(AuthState::Redeemed));
            assert_eq!(lab.state(&live_dz), Some(AuthState::Pending));
        };
        gap().await;

        // the flood, nothing pruned under the default ceiling: thirteen creates of one card from two sources (each
        // re-create cancels the one before; the last stays pending), two denied requests, one expired by three
        // mismatched approvals, and one pending request past its expiry (planted: the store's clock is the system's)
        let flood = Card::with_node(0xB0);
        let mut flood_dzs = Vec::new();
        let mut flood_code = String::new();
        for i in 0..13u8 {
            let (dz, code) = lab.created(lo(10 + i / 7), &flood).await;
            if i == 0 {
                flood_code = code;
            }
            flood_dzs.push(dz);
            gap().await;
        }
        let flood_live = flood_dzs[12].clone();
        let mut denied = Vec::new();
        for n in 0..2u8 {
            let (dz, _) = lab.created(lo(12), &Card::with_node(0xC0 + n)).await;
            let (st, body) = ask(
                &lab.c,
                lab.addr,
                post(
                    &format!("{DEVICE_AUTHORIZATIONS}/{dz}/deny"),
                    Some(&lab.admin),
                    &serde_json::json!({"reason": "flood"}),
                ),
            )
            .await
            .unwrap();
            assert_eq!(st, 200, "{body}");
            denied.push(dz);
            gap().await;
        }
        let mismatched = Card::with_node(0xD0);
        let (expired_dz, _) = lab.created(lo(13), &mismatched).await;
        let mut wrong = approval_for(&mismatched);
        wrong["expected_fingerprint"] = serde_json::json!("nvfp1:not-this-card");
        for _ in 0..3 {
            let (_, body) = approve(&lab, &expired_dz, &wrong).await;
            assert_eq!(code(&body), "CON_FINGERPRINT_MISMATCH", "{body}");
        }
        assert_eq!(lab.state(&expired_dz), Some(AuthState::Expired));
        let planted = DeviceAuthorizationId::from_bytes([0xEE; 16])
            .unwrap()
            .to_text();
        lab.held
            .store()
            .transact(|e| {
                let mut a = e.authorization(&denied[0]).unwrap().clone();
                a.id = planted.clone();
                a.state = AuthState::Pending;
                a.created_unix_ms = 0;
                a.expires_unix_ms = 1;
                Ok::<_, ()>((vec![Rec::Authorization(a)], ()))
            })
            .unwrap();
        assert_eq!(terminal(&lab).len(), 16);
        survivors_hold(&lab);

        // DENY: at a ceiling of 6 with 4 per create, admitted creates (fresh nodes and sources, so no batch cancels
        // anything) prune the oldest 4, 4, then 2, and then nothing
        lab.held.terminal_ceiling_cap.store(6, Relaxed);
        lab.held.prune_per_create_cap.store(4, Relaxed);
        let mut fresh = 0u8;
        for want in [12usize, 8, 6, 6] {
            lab.created(lo(30 + fresh), &Card::with_node(0x30 + fresh))
                .await;
            fresh += 1;
            assert_eq!(terminal(&lab).len(), want);
            survivors_hold(&lab);
            assert_eq!(lab.state(&flood_live), Some(AuthState::Pending));
        }
        // oldest first: the planted one and the first nine cancelled went, the last three cancelled, the denied and
        // the expired ones stay
        assert_eq!(lab.state(&planted), None);
        assert!(flood_dzs[..9].iter().all(|dz| lab.state(dz).is_none()));
        assert_eq!(
            terminal(&lab),
            sorted(&[
                &flood_dzs[9],
                &flood_dzs[10],
                &flood_dzs[11],
                &denied[0],
                &denied[1],
                &expired_dz
            ])
        );

        // DENY: past the TTL (24 h after every expiry) under the default ceiling, the next creates prune every
        // terminal record, still 4 per create
        lab.held.terminal_ceiling_cap.store(0, Relaxed);
        lab.held
            .retention_clock_ms
            .store(crate::now_unix().1 + 900_000 + DAY + MINUTE, Relaxed);
        for want in [2usize, 0] {
            lab.created(lo(30 + fresh), &Card::with_node(0x30 + fresh))
                .await;
            fresh += 1;
            assert_eq!(terminal(&lab).len(), want);
            survivors_hold(&lab);
            assert_eq!(lab.state(&flood_live), Some(AuthState::Pending));
        }

        // DENY: a restart replays the same set (the pruning records included)
        let before = every(&lab);
        assert_eq!(before.len(), 3 + 1 + usize::from(fresh));
        let lab = lab.restart(&d, T0).await;
        assert_eq!(every(&lab), before);
        survivors_hold(&lab);

        // DENY: a pruned dz answers get and redeem as one the console never issued
        let unknown = DeviceAuthorizationId::from_bytes([0xEF; 16])
            .unwrap()
            .to_text();
        let (st, _) = look(&lab, &unknown).await;
        assert_eq!(st, 404);
        assert_eq!(look(&lab, &flood_dzs[0]).await, look(&lab, &unknown).await);
        assert_eq!(look(&lab, &denied[0]).await, look(&lab, &unknown).await);
        let unknown_redeem = lab.redeem_once(lo(10), &flood, &unknown, &flood_code).await;
        assert_eq!(unknown_redeem.0, 404);
        assert_eq!(
            lab.redeem_once(lo(10), &flood, &flood_dzs[0], &flood_code)
                .await,
            unknown_redeem
        );

        // ALLOW: the approved card redeems, and the live pending card approves and redeems
        let (st, body) = lab
            .ask_from(
                lo(90),
                post(
                    &format!("{DEVICE_AUTHORIZATIONS}/{approved_dz}/redeem"),
                    None,
                    &approved.redeem(&approved_dz, &approved_code, 1),
                ),
            )
            .await;
        assert_eq!(st, 200, "{body}");
        lab.enroll(lo(92), &live, &live_dz, &live_code).await;
        assert_eq!(lab.state(&redeemed_dz), Some(AuthState::Redeemed));
        lab.server.abort();
    });
}

/// One `serve` of the console in `d` on a fresh port: the address, the server task and a client trusting its
/// certificate.
async fn serve_console(
    d: &std::path::Path,
) -> (
    SocketAddr,
    tokio::task::JoinHandle<()>,
    tokio_rustls::TlsConnector,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (console, cfg) = prepare(d, addr, None, PasswordPolicy::FLOOR).unwrap();
    let server = tokio::spawn(crate::api::serve(
        listener,
        tokio_rustls::TlsAcceptor::from(cfg),
        console,
    ));
    let c = client(
        &std::fs::read(d.join(TLS_CERT_FILE)).unwrap(),
        &[&rustls::version::TLS13],
    );
    (addr, server, c)
}

/// `card`'s create under `request_id`: the status, the `detail_code` and the body.
async fn create_as(
    c: &tokio_rustls::TlsConnector,
    addr: SocketAddr,
    card: &Card,
    identity: &str,
    request_id: &str,
) -> (u16, String, serde_json::Value) {
    let mut b = card.create(identity, None);
    b["request_id"] = serde_json::json!(request_id);
    let (st, body) = ask(c, addr, post(DEVICE_AUTHORIZATIONS, None, &b))
        .await
        .unwrap();
    let v = serde_json::from_str(&body).unwrap_or(serde_json::Value::Null);
    (st, code(&body), v)
}

/// The approve body an administrator sends for `card`, delegating `dev`.
fn approval_for(card: &Card) -> serde_json::Value {
    serde_json::json!({"expected_fingerprint": card.fingerprint(), "expected_request_nonce_sha256": card.nonce_sha256(),
                       "delegated_actions": ["dev"], "reason": "lab"})
}

/// The pending authorizations an administrator lists: (`device_authorization_id`, `fingerprint`), sorted.
async fn pending_list(
    c: &tokio_rustls::TlsConnector,
    addr: SocketAddr,
    admin: &str,
) -> Vec<(String, String)> {
    let path = format!("{DEVICE_AUTHORIZATIONS}?state=pending");
    let (st, body) = ask(c, addr, get(&path, Some(admin))).await.unwrap();
    assert_eq!(st, 200, "{body}");
    let mut items: Vec<(String, String)> = val(&body)["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            (
                i["device_authorization_id"].as_str().unwrap().to_owned(),
                i["fingerprint"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    items.sort();
    items
}

/// The authorization `dz`'s `state` as the administrator `admin` reads it.
async fn auth_state(
    c: &tokio_rustls::TlsConnector,
    addr: SocketAddr,
    admin: &str,
    dz: &str,
) -> String {
    let path = format!("{DEVICE_AUTHORIZATIONS}/{dz}");
    let (_, body) = ask(c, addr, get(&path, Some(admin))).await.unwrap();
    val(&body)["state"].as_str().unwrap_or_default().to_owned()
}

/// CT-CON-35 and CT-CON-54 (SEAM-23 §3.4.6 "Pending authorizations per `node_id` across distinct keys: 3",
/// INV-CON-35, INV-CON-54; WP-D4-16 task 5), an enrollment flood of creates for a real card's `node_id` under foreign
/// keys, over the real create, list, approve and redeem routes:
/// - DENY: with the real request and two foreign keys pending for the node, a third and a fourth foreign key are 429
///   `CON_ENROLLMENT_BUDGET_EXHAUSTED` and add no pending authorization; the budget is read from the console store
///   (INV-CON-35), so a restarted console still refuses the next foreign key; a superseded authorization is neither
///   approved (`CON_OWNER_CONFLICT`) nor redeemed (`CON_AUTHORIZATION_EXPIRED`).
/// - ALLOW: no foreign create cancels the real request, which stays `pending` and listed with its fingerprint; a
///   same-key resubmit (the same MK, a new `request_id`) is admitted at the cap and supersedes its older request
///   (`cancelled`); the new request is approved and redeemed (200) and exactly one device is registered, under the
///   real card's fingerprint; another node is not held by this node's cap.
///
/// Not covered here: the console-wide bound of 1024 pending (`PENDING_PER_CONSOLE`, a fair eviction), which
/// `a_full_console_evicts_the_heaviest_source_fairly_and_a_card_re_create_gets_back_in` covers under a test bound.
#[test]
fn ct_con_35_ct_con_54_foreign_key_floods_are_capped_per_node_and_never_cancel_the_real_request() {
    let d = scratch("enroll-flood");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let identity = "localhost".to_owned();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    // the real card and four foreign keys claiming its node_id (Card::new is always node 0x21, each with its own MK)
    let real = Card::new();
    let foreign: Vec<Card> = (0..4).map(|_| Card::new()).collect();
    assert!(
        foreign
            .iter()
            .all(|f| f.node == real.node && f.spki() != real.spki())
    );
    let budget = (429, "CON_ENROLLMENT_BUDGET_EXHAUSTED".to_owned());
    rt.block_on(async {
        let (addr, server, c) = serve_console(&d).await;
        let (_, body) = ask(&c, addr, login("root-admin", PASSWORD)).await.unwrap();
        let admin = val(&body)["access_token"].as_str().unwrap().to_owned();

        // ALLOW: the real request, then two foreign keys, are admitted
        let (st, _, v) = create_as(&c, addr, &real, &identity, "rq-real-1").await;
        assert_eq!(st, 201, "{v}");
        let dz_real_1 = v["device_authorization_id"].as_str().unwrap().to_owned();
        let device_code_1 = v["device_code"].as_str().unwrap().to_owned();
        for (i, f) in foreign.iter().take(2).enumerate() {
            let (st, _, v) = create_as(&c, addr, f, &identity, &format!("rq-foreign-{i}")).await;
            assert_eq!(st, 201, "foreign {i}: {v}");
        }
        // DENY: a third and a fourth foreign key are refused with the budget code
        for (i, f) in foreign.iter().enumerate().skip(2) {
            let (st, dc, v) = create_as(&c, addr, f, &identity, &format!("rq-foreign-{i}")).await;
            assert_eq!((st, dc), budget.clone(), "foreign {i}: {v}");
        }
        // ALLOW: the real request is still pending; the node holds exactly three pending authorizations, none of
        // them a refused key's
        let listed = pending_list(&c, addr, &admin).await;
        assert_eq!(listed.len(), 3, "{listed:?}");
        let fps: Vec<&str> = listed.iter().map(|(_, fp)| fp.as_str()).collect();
        assert!(fps.contains(&real.fingerprint().as_str()), "{listed:?}");
        for f in &foreign[2..] {
            assert!(!fps.contains(&f.fingerprint().as_str()), "{listed:?}");
        }
        assert_eq!(auth_state(&c, addr, &admin, &dz_real_1).await, "pending");

        // DENY (INV-CON-35): the budget is the store's, so a restarted console refuses the next foreign key too
        server.abort();
        let _ = server.await;
        let (addr, server, c) = serve_console(&d).await;
        let (_, body) = ask(&c, addr, login("root-admin", PASSWORD)).await.unwrap();
        let admin = val(&body)["access_token"].as_str().unwrap().to_owned();
        let (st, dc, v) = create_as(&c, addr, &foreign[2], &identity, "rq-foreign-2b").await;
        assert_eq!((st, dc), budget.clone(), "after the restart: {v}");
        assert_eq!(pending_list(&c, addr, &admin).await.len(), 3);

        // ALLOW: the real card's resubmit under the same MK is admitted at the cap and supersedes its older request
        let (st, _, v) = create_as(&c, addr, &real, &identity, "rq-real-2").await;
        assert_eq!(st, 201, "{v}");
        let dz_real_2 = v["device_authorization_id"].as_str().unwrap().to_owned();
        let device_code_2 = v["device_code"].as_str().unwrap().to_owned();
        assert_ne!(dz_real_2, dz_real_1);
        assert_eq!(auth_state(&c, addr, &admin, &dz_real_1).await, "cancelled");
        let listed = pending_list(&c, addr, &admin).await;
        assert_eq!(listed.len(), 3, "{listed:?}");
        let ids: Vec<&str> = listed.iter().map(|(id, _)| id.as_str()).collect();
        assert!(
            ids.contains(&dz_real_2.as_str()) && !ids.contains(&dz_real_1.as_str()),
            "{listed:?}"
        );

        // DENY: the superseded request is neither approved nor redeemed
        let approve_1 = format!("{DEVICE_AUTHORIZATIONS}/{dz_real_1}/approve");
        let (_, body) = ask(
            &c,
            addr,
            post(&approve_1, Some(&admin), &approval_for(&real)),
        )
        .await
        .unwrap();
        assert_eq!(code(&body), "CON_OWNER_CONFLICT", "{body}");
        let redeem_1 = format!("{DEVICE_AUTHORIZATIONS}/{dz_real_1}/redeem");
        let (_, body) = ask(
            &c,
            addr,
            post(&redeem_1, None, &real.redeem(&dz_real_1, &device_code_1, 1)),
        )
        .await
        .unwrap();
        assert_eq!(code(&body), "CON_AUTHORIZATION_EXPIRED", "{body}");

        // ALLOW: the real card's current request is approved and redeemed, and registers one device under its key
        let approve_2 = format!("{DEVICE_AUTHORIZATIONS}/{dz_real_2}/approve");
        let (st, body) = ask(
            &c,
            addr,
            post(&approve_2, Some(&admin), &approval_for(&real)),
        )
        .await
        .unwrap();
        assert_eq!(st, 200, "{body}");
        let redeem_2 = format!("{DEVICE_AUTHORIZATIONS}/{dz_real_2}/redeem");
        let (st, body) = ask(
            &c,
            addr,
            post(&redeem_2, None, &real.redeem(&dz_real_2, &device_code_2, 1)),
        )
        .await
        .unwrap();
        assert_eq!(st, 200, "{body}");
        assert_eq!(val(&body)["binding_generation"], 1);
        let devices = "/v1/system/registered-devices";
        let (st, body) = ask(&c, addr, get(devices, Some(&admin))).await.unwrap();
        assert_eq!(st, 200, "{body}");
        let items = val(&body)["items"].as_array().unwrap().clone();
        assert_eq!(items.len(), 1, "{body}");
        assert_eq!(items[0]["node_id"], real.node.to_text().as_str());
        let one = format!("{devices}/{}", real.node.to_text());
        let (st, body) = ask(&c, addr, get(&one, Some(&admin))).await.unwrap();
        assert_eq!(
            (st, val(&body)["fingerprint"].clone()),
            (200, serde_json::json!(real.fingerprint()))
        );

        // ALLOW: another node is not held by this node's cap
        let elsewhere = Card::with_node(0x23);
        let (st, _, v) = create_as(&c, addr, &elsewhere, &identity, "rq-elsewhere").await;
        assert_eq!(st, 201, "{v}");
        server.abort();
    });
    let _ = std::fs::remove_dir_all(&d);
}

/// CT-CON-03 and CT-CON-06, console half (SEAM-23 §3.4.4, INV-CON-03, INV-CON-04, INV-CON-06; WP-D4-16 task 5), a
/// consumed authorization replayed over the real approve, deny and redeem routes:
/// - ALLOW: the first redeem of the approved authorization is 200 and registers one device; a repeat at a fresh
///   `poll_seq` with a valid proof re-delivers the same bytes, and still exactly one device is registered.
/// - DENY: a redeem replaying the consuming `poll_seq` or one below it is `CON_REPLAY_REJECTED`; a redeem with another
///   card's proof is `ID_KEY_POSSESSION_FAILED`; a second approve and a deny of the consumed authorization are
///   `CON_AUTHORIZATION_CONSUMED`. None of them changes the registered device: its fingerprint stays the card's.
///
/// The redeem past the 10-minute re-delivery window (`CON_AUTHORIZATION_CONSUMED` at redeem) needs a console clock
/// this harness does not inject, and is not covered here.
#[test]
fn ct_con_03_ct_con_06_a_consumed_authorization_is_never_redeemed_or_approved_again() {
    let d = scratch("enroll-replay");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let identity = "localhost".to_owned();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (card, thief) = (Card::new(), Card::new());
    rt.block_on(async {
        let (addr, server, c) = serve_console(&d).await;
        let (_, body) = ask(&c, addr, login("root-admin", PASSWORD)).await.unwrap();
        let admin = val(&body)["access_token"].as_str().unwrap().to_owned();
        let (st, _, v) = create_as(&c, addr, &card, &identity, "rq-card-1").await;
        assert_eq!(st, 201, "{v}");
        let dz = v["device_authorization_id"].as_str().unwrap().to_owned();
        let device_code = v["device_code"].as_str().unwrap().to_owned();
        let path = format!("{DEVICE_AUTHORIZATIONS}/{dz}");
        let (st, body) = ask(
            &c,
            addr,
            post(
                &format!("{path}/approve"),
                Some(&admin),
                &approval_for(&card),
            ),
        )
        .await
        .unwrap();
        assert_eq!(st, 200, "{body}");

        // ALLOW: the first redeem consumes the authorization and registers the device
        let redeem = format!("{path}/redeem");
        let (st, first) = ask(
            &c,
            addr,
            post(&redeem, None, &card.redeem(&dz, &device_code, 5)),
        )
        .await
        .unwrap();
        assert_eq!(st, 200, "{first}");
        assert_eq!(auth_state(&c, addr, &admin, &dz).await, "redeemed");

        // DENY: replays of the consuming poll_seq and of one below it
        for seq in [5, 4] {
            let (_, body) = ask(
                &c,
                addr,
                post(&redeem, None, &card.redeem(&dz, &device_code, seq)),
            )
            .await
            .unwrap();
            assert_eq!(code(&body), "CON_REPLAY_REJECTED", "poll_seq {seq}: {body}");
        }
        // DENY: the device_code with another card's MK proof (the same node, another key)
        let (_, body) = ask(
            &c,
            addr,
            post(&redeem, None, &thief.redeem(&dz, &device_code, 6)),
        )
        .await
        .unwrap();
        assert_eq!(code(&body), "ID_KEY_POSSESSION_FAILED", "{body}");
        // DENY: the consumed authorization is not approved or denied again
        let (_, body) = ask(
            &c,
            addr,
            post(
                &format!("{path}/approve"),
                Some(&admin),
                &approval_for(&card),
            ),
        )
        .await
        .unwrap();
        assert_eq!(code(&body), "CON_AUTHORIZATION_CONSUMED", "approve: {body}");
        let reason = serde_json::json!({"reason": "replay"});
        let (_, body) = ask(
            &c,
            addr,
            post(&format!("{path}/deny"), Some(&admin), &reason),
        )
        .await
        .unwrap();
        assert_eq!(code(&body), "CON_AUTHORIZATION_CONSUMED", "deny: {body}");
        assert_eq!(auth_state(&c, addr, &admin, &dz).await, "redeemed");

        // ALLOW (INV-CON-06): a fresh poll_seq with a valid proof re-delivers the same bytes
        let (st, again) = ask(
            &c,
            addr,
            post(&redeem, None, &card.redeem(&dz, &device_code, 7)),
        )
        .await
        .unwrap();
        assert_eq!(
            (st, again.as_str()),
            (200, first.as_str()),
            "a re-delivery is byte-identical"
        );

        // exactly one registered device, still the card's key
        let devices = "/v1/system/registered-devices";
        let (st, body) = ask(&c, addr, get(devices, Some(&admin))).await.unwrap();
        assert_eq!(st, 200, "{body}");
        let items = val(&body)["items"].as_array().unwrap().clone();
        assert_eq!(items.len(), 1, "{body}");
        let one = format!("{devices}/{}", card.node.to_text());
        let (st, body) = ask(&c, addr, get(&one, Some(&admin))).await.unwrap();
        assert_eq!(
            (st, val(&body)["fingerprint"].clone()),
            (200, serde_json::json!(card.fingerprint()))
        );
        server.abort();
    });
    let _ = std::fs::remove_dir_all(&d);
}
