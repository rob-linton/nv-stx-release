//! WP-D1-01 task 4, end to end over loopback TLS: the unattended enrollment grants (SEAM-23 §3.4.5; content SEAM-13
//! §3.6 rule 7) and their audit records (XO, 8 November 2026).
//!
//! - ALLOW: an administrator mints a grant for one card's fingerprint. The 201 reveals the COSE_Sign1 once; it verifies
//!   under the console's device-management CA key and carries rule 7's keys 1-9 (fingerprints only, no `extensions`).
//!   That card's create carrying it is approved with the grant's actions ∩ the requested ones, the grant is consumed by
//!   it in the same batch, and the card's redeem registers it: exactly once.
//! - DENY:
//!   - no credential or a node's token is 401 on the grant routes; a session under `must_change` is 403 `AUZ_DENIED`
//!     on each of them;
//!   - a wildcard or malformed fingerprint, an unknown action, a TTL of 0 or over 24 h is refused;
//!   - a consumed, revoked or expired grant, a grant for another fingerprint and unknown grant bytes each leave the
//!     create `pending` (its redeem is `CON_AUTHORIZATION_PENDING`, no credential); a consumed grant cannot be revoked;
//!   - the grant bytes appear in no response after the create's 201 (list and item), in no audit record, and nowhere
//!     in the journal (read as bytes after the server stops: raw, base64 or base64url).
//! - AUDIT: create (×3), revoke, consume and each mismatch outcome write one C1 record (SEAM-18 envelope, WP-D1-01
//!   C1a), naming IDs only: the grant, the administrator, the redeeming node's scope, a mismatch's registered code.

use std::net::SocketAddr;

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use nv_stx_auth::local::PasswordPolicy;
use nv_stx_console_proto::action_groups::ActionGroup;
use nv_stx_dcbor::DValue;
use nv_stx_dcbor::cose::verify1;
use nv_stx_identity::keystore::ServiceKeyStore;
use nv_stx_identity::node::NodeFingerprint;
use nv_stx_types::id::{EnrollmentGrantId, PrincipalId};

use super::enroll::{Card, console_keys, contains, get, post, val};
use super::{PASSWORD, ask, client, code, login, node_token};
use crate::api::enroll::{b64, hex, unb64};
use crate::api::grants::{AUDIT_CONSUMED, AUDIT_CREATED, AUDIT_MISMATCH, AUDIT_REVOKED};
use crate::api::issuer::DEVICE_CA_KEY;
use crate::store::JOURNAL_FILE;
use crate::store::tests::{C1View, c1_view, scratch};
use crate::{TLS_CERT_FILE, init, prepare};

const GRANTS: &str = "/v1/system/enrollment-grants";
const AUTHS: &str = "/v1/system/device-authorizations";

/// A create of `card` carrying `grant` (base64) at `floor`.
fn create_with(card: &Card, identity: &str, floor: u64, grant: &str) -> serde_json::Value {
    let mut body = card.create_at(identity, None, floor);
    body["enrollment_grant"] = serde_json::json!(grant);
    body
}

/// The verified rule 7 payload of a revealed grant, checked against the CA's public key.
fn verified_payload(reveal: &str, ca_spki: &[u8]) -> DValue {
    let bytes = unb64(reveal, false).unwrap();
    // a P-256 SubjectPublicKeyInfo ends with the 65-byte uncompressed point
    let point = &ca_spki[ca_spki.len() - 65..];
    verify1(&bytes, 4096, &[], |_, tbs, sig| {
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
            .verify(tbs, sig)
            .is_ok()
    })
    .unwrap()
    .payload
}

#[test]
#[allow(clippy::too_many_lines)]
fn a_grant_enrols_its_card_once_and_never_leaves_its_one_reveal() {
    let d = scratch("grants");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let identity = "localhost".to_owned();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let a_card = Card::new();
    let b_card = Card::with_node(0x22);
    let reveals = rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let (console, cfg) = prepare(&d, addr, None, PasswordPolicy::FLOOR).unwrap();
        let held = std::sync::Arc::clone(&console);
        let server = tokio::spawn(crate::api::serve(
            listener,
            tokio_rustls::TlsAcceptor::from(cfg),
            console,
        ));
        let c = client(&std::fs::read(d.join(TLS_CERT_FILE)).unwrap(), &[&rustls::version::TLS13]);
        let ask = |req: String| ask(&c, addr, req);
        let (_, body) = ask(login("root-admin", PASSWORD)).await.unwrap();
        let admin = val(&body)["access_token"].as_str().unwrap().to_owned();
        let admin_id = PrincipalId::parse_text(val(&body)["session"]["principal"]["principal_id"].as_str().unwrap())
            .unwrap();
        let node = node_token();
        let mint = |fp: &str, ttl_s: u64| serde_json::json!({"allowed_fingerprints": [fp], "delegated_actions": ["dev"], "ttl_s": ttl_s});
        let reason = serde_json::json!({"reason": "lab"});

        // DENY: no credential or a node's token
        for a in [None, Some(node.as_str())] {
            let (st, body) = ask(post(GRANTS, a, &mint(&a_card.fingerprint(), 600))).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (401, "AUZ_TOKEN_INVALID"), "{body}");
            let (st, _) = ask(get(GRANTS, a)).await.unwrap();
            assert_eq!(st, 401);
        }
        // DENY: never a wildcard, an unknown action, or a TTL outside 1 s..=24 h
        for bad in [
            serde_json::json!({"allowed_fingerprints": ["*"], "delegated_actions": ["dev"], "ttl_s": 600}),
            serde_json::json!({"allowed_fingerprints": [], "delegated_actions": ["dev"], "ttl_s": 600}),
            serde_json::json!({"allowed_fingerprints": [a_card.fingerprint()], "delegated_actions": ["root"], "ttl_s": 600}),
            serde_json::json!({"allowed_fingerprints": [a_card.fingerprint()], "delegated_actions": [], "ttl_s": 600}),
            mint(&a_card.fingerprint(), 0),
            mint(&a_card.fingerprint(), 86_401),
        ] {
            let (st, body) = ask(post(GRANTS, Some(&admin), &bad)).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (400, "ERR_MALFORMED_MESSAGE"), "{bad}: {body}");
        }

        // ALLOW: the grant for card A, revealed once, signed by the device-management CA over rule 7's keys
        let (st, body) = ask(post(GRANTS, Some(&admin), &mint(&a_card.fingerprint(), 600))).await.unwrap();
        assert_eq!(st, 201, "{body}");
        let created = val(&body);
        let ga = created["enrollment_grant_id"].as_str().unwrap().to_owned();
        let ga_reveal = created["enrollment_grant"].as_str().unwrap().to_owned();
        assert_eq!(created["state"], "active");
        assert_eq!(created["delegated_actions"], serde_json::json!(["dev"]));
        let ca_spki = console_keys(&d).public_key_spki(DEVICE_CA_KEY).unwrap();
        let p = verified_payload(&ga_reveal, &ca_spki);
        let key = |k: u64| p.get(&DValue::Uint(k)).cloned();
        let fp = NodeFingerprint::parse_display(&a_card.fingerprint()).unwrap();
        assert_eq!(key(1), Some(DValue::Uint(1)));
        assert_eq!(
            key(2),
            Some(DValue::Bytes(EnrollmentGrantId::parse_text(&ga).unwrap().as_bytes().to_vec()))
        );
        assert_eq!(key(3), Some(DValue::text(&identity)));
        assert_eq!(
            key(4),
            Some(DValue::Map(vec![(DValue::Uint(1), DValue::Array(vec![DValue::Bytes(fp.as_bytes().to_vec())]))]))
        );
        assert_eq!(key(5), Some(DValue::Uint(1)));
        let (Some(DValue::Uint(issued)), Some(DValue::Uint(not_after))) = (key(6), key(7)) else {
            panic!("keys 6 and 7: {p:?}");
        };
        assert_eq!(not_after - issued, 600_000);
        assert_eq!(key(8), Some(DValue::Bytes(admin_id.as_bytes().to_vec())));
        assert_eq!(
            key(9),
            Some(DValue::Array(vec![DValue::Uint(u64::from(ActionGroup::Dev.code()))]))
        );
        assert_eq!(key(10), None, "no extensions");
        // DENY: after the 201, the list and the item never carry the grant
        for path in [GRANTS.to_owned(), format!("{GRANTS}/{ga}")] {
            let (st, body) = ask(get(&path, Some(&admin))).await.unwrap();
            assert_eq!(st, 200, "{body}");
            assert!(!body.contains(&ga_reveal) && !body.contains("enrollment_grant\""), "{body}");
            assert!(body.contains(&ga), "{body}");
        }

        // DENY: card B carrying A's grant stays pending; its redeem gets no credential; the grant stays active
        let (st, body) = ask(post(AUTHS, None, &create_with(&b_card, &identity, 0, &ga_reveal))).await.unwrap();
        assert_eq!(st, 201, "{body}");
        let (dzb, codeb) = (val(&body)["device_authorization_id"].as_str().unwrap().to_owned(),
                            val(&body)["device_code"].as_str().unwrap().to_owned());
        let (_, body) = ask(get(&format!("{AUTHS}/{dzb}"), Some(&admin))).await.unwrap();
        assert_eq!(val(&body)["state"], "pending", "{body}");
        let (st, body) = ask(post(&format!("{AUTHS}/{dzb}/redeem"), None, &b_card.redeem(&dzb, &codeb, 1))).await.unwrap();
        assert_eq!((st, code(&body).as_str()), (400, "CON_AUTHORIZATION_PENDING"), "{body}");

        // ALLOW: card A carrying its grant is approved with grant ∩ requested and registers through redeem
        let (st, body) = ask(post(AUTHS, None, &create_with(&a_card, &identity, 0, &ga_reveal))).await.unwrap();
        assert_eq!(st, 201, "{body}");
        let (dza, codea) = (val(&body)["device_authorization_id"].as_str().unwrap().to_owned(),
                            val(&body)["device_code"].as_str().unwrap().to_owned());
        let (_, body) = ask(get(&format!("{AUTHS}/{dza}"), Some(&admin))).await.unwrap();
        assert_eq!(val(&body)["state"], "approved", "{body}");
        assert_eq!(val(&body)["delegated_actions"], serde_json::json!(["dev"]), "{body}");
        let (st, body) = ask(post(&format!("{AUTHS}/{dza}/redeem"), None, &a_card.redeem(&dza, &codea, 1))).await.unwrap();
        assert_eq!(st, 200, "{body}");
        assert_eq!(val(&body)["delegated_actions"], serde_json::json!(["dev"]), "{body}");
        let (_, body) = ask(get(&format!("{GRANTS}/{ga}"), Some(&admin))).await.unwrap();
        assert_eq!((val(&body)["state"].clone(), val(&body)["consumed_by"].clone()),
                   (serde_json::json!("consumed"), serde_json::json!(dza)), "{body}");

        // DENY: the consumed grant enrols nothing twice (A again at the next floor stays pending) and is not revocable
        let (st, body) = ask(post(AUTHS, None, &create_with(&a_card, &identity, 1, &ga_reveal))).await.unwrap();
        assert_eq!(st, 201, "{body}");
        let (dza2, codea2) = (val(&body)["device_authorization_id"].as_str().unwrap().to_owned(),
                              val(&body)["device_code"].as_str().unwrap().to_owned());
        let (_, body) = ask(post(&format!("{AUTHS}/{dza2}/redeem"), None, &a_card.redeem(&dza2, &codea2, 1))).await.unwrap();
        assert_eq!(code(&body), "CON_AUTHORIZATION_PENDING", "{body}");
        let (_, body) = ask(post(&format!("{GRANTS}/{ga}/revoke"), Some(&admin), &reason)).await.unwrap();
        assert_eq!(code(&body), "CON_AUTHORIZATION_CONSUMED", "{body}");

        // DENY: a revoked grant (revoke is repeatable) leaves B pending
        let (_, body) = ask(post(GRANTS, Some(&admin), &mint(&b_card.fingerprint(), 600))).await.unwrap();
        let (gr, gr_reveal) = (val(&body)["enrollment_grant_id"].as_str().unwrap().to_owned(),
                               val(&body)["enrollment_grant"].as_str().unwrap().to_owned());
        for _ in 0..2 {
            let (st, body) = ask(post(&format!("{GRANTS}/{gr}/revoke"), Some(&admin), &reason)).await.unwrap();
            assert_eq!((st, val(&body)["state"].clone()), (200, serde_json::json!("revoked")), "{body}");
        }
        let (_, body) = ask(post(AUTHS, None, &create_with(&b_card, &identity, 0, &gr_reveal))).await.unwrap();
        let dz = val(&body)["device_authorization_id"].as_str().unwrap().to_owned();
        let (_, body) = ask(get(&format!("{AUTHS}/{dz}"), Some(&admin))).await.unwrap();
        assert_eq!(val(&body)["state"], "pending", "{body}");

        // DENY: an expired grant leaves B pending
        let (_, body) = ask(post(GRANTS, Some(&admin), &mint(&b_card.fingerprint(), 1))).await.unwrap();
        let (gx, gx_reveal) = (val(&body)["enrollment_grant_id"].as_str().unwrap().to_owned(),
                               val(&body)["enrollment_grant"].as_str().unwrap().to_owned());
        tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
        let (_, body) = ask(get(&format!("{GRANTS}/{gx}"), Some(&admin))).await.unwrap();
        assert_eq!(val(&body)["state"], "expired", "{body}");
        let (_, body) = ask(post(AUTHS, None, &create_with(&b_card, &identity, 0, &gx_reveal))).await.unwrap();
        let dz = val(&body)["device_authorization_id"].as_str().unwrap().to_owned();
        let (_, body) = ask(get(&format!("{AUTHS}/{dz}"), Some(&admin))).await.unwrap();
        assert_eq!(val(&body)["state"], "pending", "{body}");

        // DENY: bytes this console never signed leave B pending; a non-base64 or oversized grant is malformed
        let (st, body) = ask(post(AUTHS, None, &create_with(&b_card, &identity, 0, &b64(&[0x5a; 64], false)))).await.unwrap();
        assert_eq!(st, 201, "{body}");
        let dz = val(&body)["device_authorization_id"].as_str().unwrap().to_owned();
        let (_, body) = ask(get(&format!("{AUTHS}/{dz}"), Some(&admin))).await.unwrap();
        assert_eq!(val(&body)["state"], "pending", "{body}");
        for bad in ["!!not base64!!".to_owned(), "A".repeat(4_100)] {
            let (st, body) = ask(post(AUTHS, None, &create_with(&b_card, &identity, 0, &bad))).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (400, "ERR_MALFORMED_MESSAGE"), "{body}");
        }

        // DENY: a session under must_change is refused on every grant route; ALLOW again once it is cleared
        held.store().set_must_change(admin_id, true).unwrap();
        for req in [
            post(GRANTS, Some(&admin), &mint(&b_card.fingerprint(), 600)),
            get(GRANTS, Some(&admin)),
            get(&format!("{GRANTS}/{gr}"), Some(&admin)),
            post(&format!("{GRANTS}/{gr}/revoke"), Some(&admin), &reason),
        ] {
            let (st, body) = ask(req).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (403, "AUZ_DENIED"), "{body}");
        }
        held.store().set_must_change(admin_id, false).unwrap();
        let (st, body) = ask(get(GRANTS, Some(&admin))).await.unwrap();
        assert_eq!(st, 200, "{body}");
        let listed = val(&body);
        assert_eq!(listed["items"].as_array().unwrap().len(), 3, "{body}");
        for r in [&ga_reveal, &gr_reveal, &gx_reveal] {
            assert!(!body.contains(r.as_str()), "{body}");
        }

        // AUDIT: one C1 record per create, revoke and consume, and one per create whose grant did not apply
        let all = held.store().read(c1_view).unwrap();
        // the administrators' sign-ins are records of their own (mgt.session.created); the grants' are
        // con.enrollment.grant_*; each create, approve and redeem of an authorization has its own con.enrollment.* record
        // (nv-stx3's rulings, 9 November 2026)
        let ceremony = ["con.enrollment.requested", "con.enrollment.approved", "con.enrollment.redeemed"];
        assert!(
            all.iter().all(|a| a.kind.starts_with("con.enrollment.grant_")
                || ceremony.contains(&a.kind)
                || a.kind == "mgt.session.created"),
            "{all:?}"
        );
        let audit: Vec<_> = all.iter().filter(|a| a.kind.starts_with("con.enrollment.grant_")).cloned().collect();
        let name = |code: u32| nv_stx_telemetry::audit::kinds::lookup(code).unwrap().name;
        let of = |kind: u32| audit.iter().filter(|a| a.kind == name(kind)).collect::<Vec<_>>();
        let grant_text = |a: &C1View| {
            EnrollmentGrantId::from_bytes(<[u8; 16]>::try_from(&a.resource_id[..]).unwrap())
                .unwrap()
                .to_text()
        };
        assert!(audit.iter().all(|a| a.resource_kind == "enrollment_grant"), "{audit:?}");
        let created: Vec<_> = of(AUDIT_CREATED).iter().map(|a| grant_text(a)).collect();
        assert_eq!(created, vec![ga.clone(), gr.clone(), gx.clone()]);
        assert!(of(AUDIT_CREATED).iter().all(|a| a.principal.as_deref() == Some(admin_id.to_text().as_str())));
        let revoked = of(AUDIT_REVOKED);
        assert_eq!(revoked.len(), 1, "a repeat revoke writes nothing: {audit:?}");
        assert_eq!(grant_text(revoked[0]), gr);
        let consumed = of(AUDIT_CONSUMED);
        assert_eq!(consumed.len(), 1, "{audit:?}");
        // the card is not authenticated to the console at redeem: anonymous, in the redeeming node's scope
        assert_eq!(
            (grant_text(consumed[0]), consumed[0].principal.as_deref(), consumed[0].denied.as_deref()),
            (ga.clone(), None, None)
        );
        assert_eq!(consumed[0].node.as_deref(), Some(a_card.node.to_text().as_str()));
        let mismatches: Vec<_> = of(AUDIT_MISMATCH).iter().map(|a| a.denied.clone().unwrap()).collect();
        assert_eq!(
            mismatches,
            [
                "CON_FINGERPRINT_MISMATCH",
                "CON_AUTHORIZATION_CONSUMED",
                "CON_CREDENTIAL_REVOKED",
                "CON_AUTHORIZATION_EXPIRED",
                "CON_AUTHORIZATION_DENIED",
            ]
        );
        // an unknown grant names none
        assert!(of(AUDIT_MISMATCH).last().unwrap().resource_id.is_empty());
        // C1 records are written once each, chained from index 1
        assert!(all.iter().enumerate().all(|(i, a)| a.index == i as u64 + 1));
        let audit_text = format!("{audit:?}");
        let audit_bytes = held.store().read(|e| e.c1.iter().flat_map(|r| r.event.clone()).collect::<Vec<u8>>()).unwrap();
        for r in [&ga_reveal, &gr_reveal, &gx_reveal] {
            let raw = unb64(r, false).unwrap();
            assert!(!audit_text.contains(r.as_str()) && !audit_text.contains(&hex(&raw)));
            assert!(!contains(&audit_bytes, &raw) && !contains(&audit_bytes, r.as_bytes()));
        }
        server.abort();
        [ga_reveal, gr_reveal, gx_reveal]
    });
    // the journal, read as bytes after the server stops (an oracle independent of the handlers): no grant in clear
    let journal = std::fs::read(d.join(JOURNAL_FILE)).unwrap();
    for r in &reveals {
        let raw = unb64(r, false).unwrap();
        for needle in [
            raw.clone(),
            r.as_bytes().to_vec(),
            b64(&raw, true).into_bytes(),
        ] {
            assert!(!contains(&journal, &needle), "a grant is in the journal");
        }
    }
    let _ = std::fs::remove_dir_all(&d);
}
