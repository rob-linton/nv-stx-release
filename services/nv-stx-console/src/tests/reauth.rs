//! The console side of a SEAM-23 §3.4.2/§3.4.3 re-authorization (S5.5 slice 2 (c)): the create's `prior_binding` and
//! `recovery`, the claim kind the console derives from them, and the "Registered to this console, different `MK`" row.
//!
//! - ALLOW (recovery): a card registered at binding generation 1 under `MK` A (`key_epoch` 1) re-authorizes under `MK` B
//!   with `prior_binding` naming this console and generation 1, `recovery: true` and `key_epoch` 2, approved by an
//!   administrator holding `console:devices.recover`. The create's 201 echoes generation 1; the approval view shows the
//!   new fingerprint beside the registered one; the redeem keeps the binding ID and generation, issues credential
//!   generation 2 over B (the card-side check accepts it), records `key_epoch` 2 and revokes generation 1; a repeat
//!   redeem re-delivers the same bytes.
//! - ALLOW (same `MK`, §3.6.3): the same code re-authorizes under the registered key: credential generation 3, the epoch
//!   kept, generation 2 revoked.
//! - DENY, each refused with nothing stored or changed: another `MK` without `recovery`; with `recovery` but a
//!   `key_epoch` equal or lower; a `prior_binding` naming another generation, this console's ID under another identity,
//!   or this console for a node it holds no record of; a `prior_binding` with an unknown or a missing field
//!   (malformed); a `prior_binding` naming another console, a transfer (`ERR_FEATURE_PLANNED`, not served yet); a
//!   recovery approved by an administrator without `console:devices.recover` (`CON_OWNER_CONFLICT`, the authorization
//!   left pending and the registration untouched).
//! - DENY (the row is pinned at approve): an approval of the same-`MK` row never redeems as a recovery. The registered
//!   key asks with `recovery` and a high epoch, approved as same-`MK`; a recovery to a third `MK` lands first; the first
//!   redeem is refused with `CON_OWNER_CONFLICT` and the registration is untouched.
//! - PRESERVE (main's behaviour): a plain `console_pairing` of the registered node under another `MK`, with or without
//!   `recovery`, is created and refused at approve with `CON_OWNER_CONFLICT`.

use std::net::SocketAddr;
use std::sync::Arc;

use nv_stx_auth::local::PasswordPolicy;
use nv_stx_errors::con;
use nv_stx_identity::cert::{CertificateDer, check_mgmt_credential};
use nv_stx_types::id::{ConsoleBindingId, ConsoleId, NodeId};

use super::enroll::{Card, get, post, val};
use super::{PASSWORD, ask, client, code, login};
use crate::api::enroll::{hex, unb64};
use crate::api::{Answer, channel};
use crate::store::tests::scratch;
use crate::store::{ConsoleRole, Enrollment, Rec, RegisteredDevice};
use crate::{TLS_CERT_FILE, init, prepare};

const AUTHS: &str = "/v1/system/device-authorizations";

/// `card`'s create at floor 1 (the card holds generation 1) with `key_epoch`, and `prior` (`None`: no
/// `prior_binding`) and `recovery` (`None`: absent) as given.
fn create(
    card: &Card,
    identity: &str,
    key_epoch: u64,
    prior: Option<serde_json::Value>,
    recovery: Option<bool>,
) -> serde_json::Value {
    let mut b = card.create_at(identity, None, 1);
    b["key_epoch"] = serde_json::json!(key_epoch);
    if let Some(p) = prior {
        b["prior_binding"] = p;
    }
    if let Some(r) = recovery {
        b["recovery"] = serde_json::json!(r);
    }
    b
}

fn prior(console_id: &str, identity: &str, generation: u64) -> serde_json::Value {
    serde_json::json!({"console_id": console_id, "console_identity": identity, "binding_generation": generation})
}

fn approval(card: &Card) -> serde_json::Value {
    serde_json::json!({"expected_fingerprint": card.fingerprint(), "expected_request_nonce_sha256": card.nonce_sha256(), "delegated_actions": ["observe"], "reason": "recovery"})
}

/// The registry's record of `node` and the number of stored authorizations.
fn snapshot(console: &crate::api::Console, node: &NodeId) -> (Option<RegisteredDevice>, usize) {
    console
        .store()
        .read(|e: &Enrollment| (e.device(&node.to_text()).cloned(), e.authorizations.len()))
        .unwrap()
}

#[test]
fn a_recovery_reauthorization_keeps_the_binding_and_every_case_the_row_does_not_allow_is_refused() {
    let d = scratch("reauth");
    let (console_id, principal) =
        init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let identity = "localhost".to_owned();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    // the registered card (MK A), the same node under a new key (MK B), a pairing under a third key, another node
    let (card, fresh, impostor) = (Card::new(), Card::new(), Card::new());
    let stranger = Card::with_node(0x33);
    assert_eq!((fresh.node, impostor.node), (card.node, card.node));
    rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let (console, cfg) = prepare(&d, addr, None, PasswordPolicy::FLOOR).unwrap();
        let server = tokio::spawn(crate::api::serve(
            listener,
            tokio_rustls::TlsAcceptor::from(cfg),
            Arc::clone(&console),
        ));
        let c = client(
            &std::fs::read(d.join(TLS_CERT_FILE)).unwrap(),
            &[&rustls::version::TLS13],
        );
        let ask = |req: String| ask(&c, addr, req);
        let (_, body) = ask(login("root-admin", PASSWORD)).await.unwrap();
        let admin = val(&body)["access_token"].as_str().unwrap().to_owned();
        let this = console_id.to_text();

        // the registration under MK A at generation 1, key_epoch 1 (stored on the record)
        let (st, body) = ask(post(AUTHS, None, &create(&card, &identity, 1, None, None)))
            .await
            .unwrap();
        assert_eq!(st, 201, "{body}");
        let v = val(&body);
        let (dz, dc) = (
            v["device_authorization_id"].as_str().unwrap().to_owned(),
            v["device_code"].as_str().unwrap().to_owned(),
        );
        // (a first registration at g = floor + 1: create_at's floor 1 gives generation 2)
        assert_eq!(v["binding_generation"], 2);
        let (st, body) = ask(post(
            &format!("{AUTHS}/{dz}/approve"),
            Some(&admin),
            &approval(&card),
        ))
        .await
        .unwrap();
        assert_eq!(st, 200, "{body}");
        let (st, body) = ask(post(
            &format!("{AUTHS}/{dz}/redeem"),
            None,
            &card.redeem(&dz, &dc, 1),
        ))
        .await
        .unwrap();
        assert_eq!(st, 200, "{body}");
        let g = 2u64;
        // the binding ID the console learns from the card's first HELLO, seeded here as the channel would store it
        let cb = ConsoleBindingId::from_bytes([0x5c; 16]).unwrap().to_text();
        let (registered, _) = snapshot(&console, &card.node);
        let registered = registered.unwrap();
        assert_eq!(
            (registered.key_epoch, registered.credential_generation),
            (1, 1)
        );
        console
            .store()
            .transact(|_| {
                Ok::<_, ()>((
                    vec![Rec::Device(RegisteredDevice {
                        binding_id: Some(cb.clone()),
                        ..registered.clone()
                    })],
                    (),
                ))
            })
            .unwrap();
        let before = snapshot(&console, &card.node);

        // DENY at create, nothing stored and the registration unchanged
        let other_console = ConsoleId::from_bytes([0x77; 16]).unwrap().to_text();
        let mut unknown_field = prior(&this, &identity, g);
        unknown_field["binding_id"] = serde_json::json!(cb);
        let cases: [(&str, serde_json::Value, &str); 10] = [
            (
                "another MK, no recovery",
                create(&fresh, &identity, 2, Some(prior(&this, &identity, g)), None),
                "CON_OWNER_CONFLICT",
            ),
            (
                "another MK, recovery false",
                create(
                    &fresh,
                    &identity,
                    2,
                    Some(prior(&this, &identity, g)),
                    Some(false),
                ),
                "CON_OWNER_CONFLICT",
            ),
            (
                "key_epoch equal",
                create(
                    &fresh,
                    &identity,
                    1,
                    Some(prior(&this, &identity, g)),
                    Some(true),
                ),
                "CON_OWNER_CONFLICT",
            ),
            (
                "key_epoch lower",
                create(
                    &fresh,
                    &identity,
                    0,
                    Some(prior(&this, &identity, g)),
                    Some(true),
                ),
                "CON_OWNER_CONFLICT",
            ),
            (
                "another generation",
                create(
                    &fresh,
                    &identity,
                    2,
                    Some(prior(&this, &identity, g + 1)),
                    Some(true),
                ),
                "CON_OWNER_CONFLICT",
            ),
            (
                "this console's ID, another identity",
                create(
                    &fresh,
                    &identity,
                    2,
                    Some(prior(&this, "console.other", g)),
                    Some(true),
                ),
                "CON_OWNER_CONFLICT",
            ),
            (
                "no record of the node",
                create(
                    &stranger,
                    &identity,
                    2,
                    Some(prior(&this, &identity, 1)),
                    Some(true),
                ),
                "CON_OWNER_CONFLICT",
            ),
            (
                "unknown field",
                create(&fresh, &identity, 2, Some(unknown_field), Some(true)),
                "ERR_MALFORMED_MESSAGE",
            ),
            (
                "missing field",
                create(
                    &fresh,
                    &identity,
                    2,
                    Some(serde_json::json!({"console_id": this, "console_identity": identity})),
                    Some(true),
                ),
                "ERR_MALFORMED_MESSAGE",
            ),
            (
                "another console: a transfer",
                create(
                    &fresh,
                    &identity,
                    2,
                    Some(prior(&other_console, "console.other", g)),
                    Some(true),
                ),
                "ERR_FEATURE_PLANNED",
            ),
        ];
        for (tag, body, want) in cases {
            let (st, out) = ask(post(AUTHS, None, &body)).await.unwrap();
            assert_eq!(code(&out), want, "{tag}: {st} {out}");
            assert!(st >= 400, "{tag}: {st}");
            assert_eq!(
                snapshot(&console, &card.node),
                before,
                "{tag}: nothing stored"
            );
        }
        assert!(snapshot(&console, &stranger.node).0.is_none());

        // PRESERVE: a plain console_pairing under another MK, with or without recovery, is created at the card's
        // next reservation (floor g, so g + 1) and refused at approve; the registration is untouched
        for recovery in [None, Some(true)] {
            let mut pairing = impostor.create_at(&identity, None, g);
            pairing["key_epoch"] = serde_json::json!(2);
            if let Some(r) = recovery {
                pairing["recovery"] = serde_json::json!(r);
            }
            let (st, body) = ask(post(AUTHS, None, &pairing)).await.unwrap();
            assert_eq!(st, 201, "{recovery:?}: {body}");
            let dz = val(&body)["device_authorization_id"]
                .as_str()
                .unwrap()
                .to_owned();
            let (st, body) = ask(post(
                &format!("{AUTHS}/{dz}/approve"),
                Some(&admin),
                &approval(&impostor),
            ))
            .await
            .unwrap();
            assert_eq!(
                (st, code(&body).as_str()),
                (409, "CON_OWNER_CONFLICT"),
                "{recovery:?}: {body}"
            );
            assert_eq!(snapshot(&console, &card.node).0, before.0);
        }

        // the recovery request: 201 echoing the record's generation; the view shows both fingerprints
        let (st, body) = ask(post(
            AUTHS,
            None,
            &create(
                &fresh,
                &identity,
                2,
                Some(prior(&this, &identity, g)),
                Some(true),
            ),
        ))
        .await
        .unwrap();
        assert_eq!(st, 201, "{body}");
        let v = val(&body);
        assert_eq!(v["binding_generation"], g);
        let (dz, dc) = (
            v["device_authorization_id"].as_str().unwrap().to_owned(),
            v["device_code"].as_str().unwrap().to_owned(),
        );
        let (st, body) = ask(get(&format!("{AUTHS}/{dz}"), Some(&admin)))
            .await
            .unwrap();
        assert_eq!(st, 200, "{body}");
        let view = val(&body);
        assert_eq!(
            (
                &view["fingerprint"],
                &view["registered_fingerprint"],
                &view["recovery"],
                &view["reauthorization"]
            ),
            (
                &serde_json::json!(fresh.fingerprint()),
                &serde_json::json!(card.fingerprint()),
                &serde_json::json!(true),
                &serde_json::json!(true)
            ),
            "{body}"
        );

        // DENY: an approver without console:devices.recover. Today only console.admin holds approve, so the route gate
        // refuses console.read-only first (AUZ_DENIED); the handler's own check refuses it too when reached
        console
            .store()
            .set_role(principal, ConsoleRole::ReadOnly)
            .unwrap();
        let (st, body) = ask(post(
            &format!("{AUTHS}/{dz}/approve"),
            Some(&admin),
            &approval(&fresh),
        ))
        .await
        .unwrap();
        assert_eq!((st, code(&body).as_str()), (403, "AUZ_DENIED"), "{body}");
        let session = console.session_for_test(&admin).unwrap();
        let answer = crate::api::enroll::approve(
            &dz,
            approval(&fresh).to_string().as_bytes(),
            &session,
            &console,
        )
        .await;
        assert!(matches!(answer, Answer::Problem(c, _) if c == con::CON_OWNER_CONFLICT));
        console
            .store()
            .set_role(principal, ConsoleRole::Admin)
            .unwrap();
        let (_, body) = ask(get(&format!("{AUTHS}/{dz}"), Some(&admin)))
            .await
            .unwrap();
        assert_eq!(val(&body)["state"], "pending", "{body}");
        assert_eq!(snapshot(&console, &card.node).0, before.0);

        // ALLOW: console.admin approves; the redeem keeps the binding, issues generation 2 over MK B, revokes 1
        let (st, body) = ask(post(
            &format!("{AUTHS}/{dz}/approve"),
            Some(&admin),
            &approval(&fresh),
        ))
        .await
        .unwrap();
        assert_eq!(st, 200, "{body}");
        let (st, body) = ask(post(
            &format!("{AUTHS}/{dz}/redeem"),
            None,
            &fresh.redeem(&dz, &dc, 1),
        ))
        .await
        .unwrap();
        assert_eq!(st, 200, "{body}");
        let r = val(&body);
        assert_eq!(
            (
                r["binding_generation"].as_u64(),
                r["credential_generation"].as_u64()
            ),
            (Some(g), Some(2))
        );
        let chain: Vec<CertificateDer<'static>> = r["credential_chain_der_b64"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| CertificateDer::from(unb64(c.as_str().unwrap(), false).unwrap()))
            .collect();
        let now_s = crate::now_unix().0;
        check_mgmt_credential(&chain, fresh.spki(), &identity, &fresh.node, g, now_s).unwrap();
        assert!(
            check_mgmt_credential(&chain, card.spki(), &identity, &card.node, g, now_s).is_err(),
            "not over MK A"
        );
        let (st, again) = ask(post(
            &format!("{AUTHS}/{dz}/redeem"),
            None,
            &fresh.redeem(&dz, &dc, 2),
        ))
        .await
        .unwrap();
        assert_eq!(
            (st, again.as_str()),
            (200, body.as_str()),
            "a re-delivery is byte-identical"
        );
        let after = snapshot(&console, &card.node).0.unwrap();
        assert_eq!(after.binding_id.as_deref(), Some(cb.as_str()));
        assert_eq!(
            (
                after.binding_generation,
                after.credential_generation,
                after.key_epoch
            ),
            (g, 2, 2)
        );
        assert_eq!(
            (after.mk_spki_hex.as_str(), after.fingerprint.as_str()),
            (hex(fresh.spki()).as_str(), fresh.fingerprint().as_str())
        );
        assert_eq!(
            (after.state.as_str(), after.revoked_credential_floor),
            ("registered", 1)
        );
        assert!(after.previous_credential_generation.is_none());
        assert!(
            !channel::not_revoked(&after, 1),
            "the old credential is revoked"
        );
        assert!(channel::not_revoked(&after, 2));

        // DENY: MK A cannot come back with its old epoch (1 < 2), recovery or not
        let (_, out) = ask(post(
            AUTHS,
            None,
            &create(
                &card,
                &identity,
                1,
                Some(prior(&this, &identity, g)),
                Some(true),
            ),
        ))
        .await
        .unwrap();
        assert_eq!(code(&out), "CON_OWNER_CONFLICT", "{out}");

        // ALLOW (same MK, §3.6.3): a plain re-authorization under MK B, no recovery: generation 3, the epoch kept
        let (st, body) = ask(post(
            AUTHS,
            None,
            &create(&fresh, &identity, 2, Some(prior(&this, &identity, g)), None),
        ))
        .await
        .unwrap();
        assert_eq!(st, 201, "{body}");
        let v = val(&body);
        assert_eq!(v["binding_generation"], g);
        let (dz, dc) = (
            v["device_authorization_id"].as_str().unwrap().to_owned(),
            v["device_code"].as_str().unwrap().to_owned(),
        );
        let (_, body) = ask(get(&format!("{AUTHS}/{dz}"), Some(&admin)))
            .await
            .unwrap();
        assert!(val(&body).get("registered_fingerprint").is_none(), "{body}");
        let (st, body) = ask(post(
            &format!("{AUTHS}/{dz}/approve"),
            Some(&admin),
            &approval(&fresh),
        ))
        .await
        .unwrap();
        assert_eq!(st, 200, "{body}");
        let (st, body) = ask(post(
            &format!("{AUTHS}/{dz}/redeem"),
            None,
            &fresh.redeem(&dz, &dc, 1),
        ))
        .await
        .unwrap();
        assert_eq!(st, 200, "{body}");
        assert_eq!(val(&body)["credential_generation"], 3);
        let after = snapshot(&console, &card.node).0.unwrap();
        assert_eq!(
            (
                after.binding_generation,
                after.credential_generation,
                after.key_epoch,
                after.revoked_credential_floor
            ),
            (g, 3, 2, 2)
        );
        assert_eq!(after.binding_id.as_deref(), Some(cb.as_str()));

        // DENY (the row is pinned at approve): MK B asks again with recovery and a high epoch; approve decides the same-MK
        // row (no console:devices.recover check, no old fingerprint shown). A recovery to a third MK lands before the
        // redeem, so the record now reads "different MK": the first approval must not redeem as that recovery
        let (st, body) = ask(post(
            AUTHS,
            None,
            &create(
                &fresh,
                &identity,
                5,
                Some(prior(&this, &identity, g)),
                Some(true),
            ),
        ))
        .await
        .unwrap();
        assert_eq!(st, 201, "{body}");
        let v = val(&body);
        let (dz1, dc1) = (
            v["device_authorization_id"].as_str().unwrap().to_owned(),
            v["device_code"].as_str().unwrap().to_owned(),
        );
        let (st, body) = ask(post(
            &format!("{AUTHS}/{dz1}/approve"),
            Some(&admin),
            &approval(&fresh),
        ))
        .await
        .unwrap();
        assert_eq!(st, 200, "{body}");
        let (st, body) = ask(post(
            AUTHS,
            None,
            &create(
                &impostor,
                &identity,
                3,
                Some(prior(&this, &identity, g)),
                Some(true),
            ),
        ))
        .await
        .unwrap();
        assert_eq!(st, 201, "{body}");
        let v = val(&body);
        let (dz2, dc2) = (
            v["device_authorization_id"].as_str().unwrap().to_owned(),
            v["device_code"].as_str().unwrap().to_owned(),
        );
        let (st, body) = ask(post(
            &format!("{AUTHS}/{dz2}/approve"),
            Some(&admin),
            &approval(&impostor),
        ))
        .await
        .unwrap();
        assert_eq!(st, 200, "{body}");
        let (st, body) = ask(post(
            &format!("{AUTHS}/{dz2}/redeem"),
            None,
            &impostor.redeem(&dz2, &dc2, 1),
        ))
        .await
        .unwrap();
        assert_eq!(st, 200, "{body}");
        assert_eq!(val(&body)["credential_generation"], 4);
        let moved = snapshot(&console, &card.node).0.unwrap();
        assert_eq!(
            (moved.mk_spki_hex.as_str(), moved.key_epoch),
            (hex(impostor.spki()).as_str(), 3)
        );
        let (_, out) = ask(post(
            &format!("{AUTHS}/{dz1}/redeem"),
            None,
            &fresh.redeem(&dz1, &dc1, 1),
        ))
        .await
        .unwrap();
        assert_eq!(code(&out), "CON_OWNER_CONFLICT", "{out}");
        assert_eq!(
            snapshot(&console, &card.node).0.unwrap(),
            moved,
            "the registration is untouched"
        );
        server.abort();
    });
    let _ = std::fs::remove_dir_all(&d);
}
