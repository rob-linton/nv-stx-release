//! S5.5 slice 2: the card's console renew, `POST /v1/system/console-bindings/{binding_id}/credentials/renew` (SEAM-17
//! §3.17.2 "Renew credential", §3.17.1 kind 3; SEAM-23 §3.6.3, §3.6.4), a `LocalOnly` row served to node-root on
//! `agent.mgmt.local`, against the console double speaking the SEAM-23 owner's re-authorization wire (15 November
//! 2026). Every DENY asserts the journal and the binding, and is paired with an ALLOW. The real-floors test runs the
//! recovery path end to end on the card: activation on real `IdentityFloors`, an MK recovery rotation of a
//! production-ineligible node, the channel down, `console renew --recovery`, and the same binding re-authorized and
//! dialled again (also after a restart).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use nv_stx_identity::peer_binding::leaf_spki;
use nv_stx_telemetry::audit::kinds::{CON_BINDING_ACTIVATED, CON_BINDING_REAUTH_REQUESTED};
use nv_stx_telemetry::audit::proto::actor::Actor as ActorForm;
use nv_stx_types::id::ConsoleId;

use super::redeem::{console_host, fast_card, last_binding, register_ok, settled, wait_for};
use super::*;
use crate::identity_floors::JournalFloorStore;
use crate::mgmt::console_double::{Redeem, Tweak};

/// Every event field logged while `f` runs on this thread, as `name=value` text (the request runs on this thread's
/// runtime, so its events are seen).
fn captured<T>(f: impl FnOnce() -> T) -> (T, String) {
    #[derive(Clone)]
    struct Capture(Arc<Mutex<String>>);
    struct V<'a>(&'a mut String);
    impl tracing::field::Visit for V<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            use std::fmt::Write as _;
            let _ = write!(self.0, " {}={value:?}", field.name());
        }
    }
    impl tracing::Subscriber for Capture {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            let mut s = self.0.lock().unwrap();
            event.record(&mut V(&mut s));
            s.push('\n');
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }
    let c = Capture(Arc::default());
    let out = tracing::subscriber::with_default(c.clone(), f);
    let text = c.0.lock().unwrap().clone();
    (out, text)
}

/// One raw request on `agent.mgmt.local` from a peer of `uid`: the status and the body (a `5xx` body carries the
/// events logged while it was answered, so a failure names its step).
fn local_raw(c: &Card, uid: u32, request: &str) -> (u16, String) {
    let h = Arc::clone(&c.host);
    let ((status, _, body), log) = captured(|| {
        rt().block_on(exchange(request.as_bytes(), move |mut s| async move {
            local::respond(&mut s, uid, &h).await;
        }))
    });
    if status >= 500 {
        return (status, format!("{body}\nlogged:\n{log}"));
    }
    (status, body)
}

/// The renew of `id` with `body`, as `nv-stxctl console renew` sends it.
fn renew(c: &Card, uid: u32, id: &str, body: &str) -> (u16, String) {
    local_raw(
        c,
        uid,
        &format!(
            "POST {CONSOLE_BINDINGS_PATH}/{id}/credentials/renew HTTP/1.1\r\nhost: localhost\r\n\
             content-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        ),
    )
}

/// A claimed card (fixed key epoch, fast poller) whose first binding is active at credential generation 1.
fn active_card(d: &Path, last: u8, tag: &str) -> (Card, String) {
    let (c, admin, _) = fast_card(d, last, tag);
    c.double.queue_redeem(Redeem::Approve(Tweak::Good));
    let (v, _) = register_ok(&c, &admin, KEY);
    let id = v["binding_id"].as_str().unwrap().to_owned();
    wait_for("the activation", || {
        last_binding(&c).state == BindingState::Active
    });
    settled(&c);
    (c, id)
}

/// Replaces the card's MK with a new key, as the rotation's replace does (the files only; no floors).
fn swap_mk(c: &Card) {
    c.keys.generate("mk-next").unwrap();
    c.keys.replace("mk-next", MK_KEY_NAME).unwrap();
}

/// The credential generation of the card's binding.
fn generation(c: &Card) -> u64 {
    last_binding(c)
        .established
        .as_ref()
        .unwrap()
        .credential_generation
}

/// DENY, each with nothing journalled and nothing sent to the console: a non-root peer (403
/// `MGT_LOCAL_ONLY_OPERATION`); an unknown and a malformed binding ID (the concealed 404); a body with an unknown
/// member (400); `--recovery` while the credential names the card's own MK, and no `--recovery` after the MK was
/// replaced (`MGT_FIELD_INVALID` on `recovery`). DENY (the console's half of the wire): a recovery whose `key_epoch` is
/// not above the registered one is refused by the console (`CON_FINGERPRINT_MISMATCH`, passed through); the claim stays
/// pending and the binding unchanged. ALLOW on the same card, before the rotation: a same-MK renew sends the create
/// with the `prior_binding` object and no `recovery` member, and redeems the same binding at credential generation 2.
#[test]
fn the_renew_flag_must_match_the_key_store_and_only_node_root_reaches_it() {
    let d = tmp("reauth-deny");
    let (c, id) = active_card(&d.0, 71, "reauth-deny");
    let before = (frames(&c).len(), c.double.requests().len());
    let unchanged = |what: &str| {
        assert_eq!(
            (frames(&c).len(), c.double.requests().len()),
            before,
            "{what}: nothing journalled or sent"
        );
    };
    let (s, body) = renew(&c, 1000, &id, "{}");
    assert_eq!(
        (s, detail(&body).as_str()),
        (403, "MGT_LOCAL_ONLY_OPERATION")
    );
    unchanged("non-root");
    for other in ["cb_00000000000000000000000009", "cb_x"] {
        let (s, body) = renew(&c, 0, other, "{}");
        assert_eq!(s, 404, "{other}: {body}");
    }
    unchanged("unknown IDs");
    let (s, body) = renew(&c, 0, &id, r#"{"recovery":true,"force":1}"#);
    assert_eq!((s, detail(&body).as_str()), (400, "ERR_MALFORMED_MESSAGE"));
    unchanged("unknown member");
    let (s, body) = renew(&c, 0, &id, r#"{"recovery":true}"#);
    assert_eq!(detail(&body), "MGT_FIELD_INVALID", "{s} {body}");
    assert_eq!(
        json(&body)["field_errors"][0]["field_id"].as_str(),
        Some("recovery"),
        "{body}"
    );
    unchanged("recovery with the same MK");

    // ALLOW: a same-MK re-authorization (an expired or revoked credential's path)
    c.double.queue_redeem(Redeem::Approve(Tweak::Good));
    let n = c.double.requests().len();
    let (s, body) = renew(&c, 0, &id, "{}");
    assert_eq!(s, 202, "{body}");
    let v = json(&body);
    assert_eq!(
        (v["binding_id"].as_str(), v["binding_generation"].as_str()),
        (Some(id.as_str()), Some("1"))
    );
    assert_eq!(v["state"], "active");
    let create = c.double.request_json(n);
    // the re-authorization's 202 also shows the SHA-256 of this attempt's request nonce, never the nonce (SEAM-23
    // §3.4.3; nv-stx3's ruling, 21 November 2026)
    let nonce =
        crate::mgmt::console_contact::unb64(create["request_nonce_b64"].as_str().unwrap()).unwrap();
    assert_eq!(
        v["request_nonce_sha256"].as_str(),
        Some(crate::mgmt::inventory::sha256_hex(&nonce).as_str()),
        "{body}"
    );
    assert!(
        !body.contains(create["request_nonce_b64"].as_str().unwrap()),
        "{body}"
    );
    assert_eq!(
        create["prior_binding"],
        serde_json::json!({
            "console_id": ConsoleId::from_bytes(CONSOLE).unwrap().to_text(),
            "console_identity": "localhost",
            "binding_generation": 1,
        })
    );
    assert!(create.get("recovery").is_none(), "absent means false");
    assert_eq!(
        create["binding_floor"], 1,
        "the floor is read, never raised"
    );
    wait_for("the re-authorization", || generation(&c) == 2);
    settled(&c);
    assert_eq!(console_host(&c).floor(), 1, "nothing reserved");

    // DENY: after the MK changed, a renew without --recovery
    swap_mk(&c);
    let before2 = (frames(&c).len(), c.double.requests().len());
    let (s, body) = renew(&c, 0, &id, "{}");
    assert_eq!(detail(&body), "MGT_FIELD_INVALID", "{s} {body}");
    assert_eq!(
        (frames(&c).len(), c.double.requests().len()),
        before2,
        "no --recovery after a rotation: nothing journalled or sent"
    );
    // DENY (console): the fixed key epoch is not above the registered one (schemas/errors/con.v1.toml: kind
    // permission_denied, so 403)
    let (s, body) = renew(&c, 0, &id, r#"{"recovery":true}"#);
    assert_eq!(
        (s, detail(&body).as_str()),
        (403, "CON_FINGERPRINT_MISMATCH"),
        "{body}"
    );
    assert_eq!(generation(&c), 2, "the binding is unchanged");
    assert_eq!(last_binding(&c).state, BindingState::Active);
}

/// DENY: a `200` whose chain comes from another device-management CA key, and one that skips a credential generation,
/// each journal nothing: the binding keeps its credential and its key epoch, no `0x8020` names the claim, and polling
/// stops. ALLOW on the same card: a following renew whose `200` conforms re-authorizes the binding.
#[test]
fn a_refused_reauthorization_200_changes_nothing() {
    for (n, tweak) in [(72u8, Tweak::OtherCaKey), (73, Tweak::SkipGeneration)] {
        let d = tmp(&format!("reauth-200-{n}"));
        let (c, id) = active_card(&d.0, n, &format!("reauth-200-{n}"));
        let active = last_binding(&c);
        c.double.queue_redeem(Redeem::Approve(tweak));
        let (s, body) = renew(&c, 0, &id, "{}");
        assert_eq!(s, 202, "{body}");
        let after_202 = frames(&c).len();
        wait_for("the redeem", || !c.double.redeems().is_empty());
        settled(&c);
        assert_eq!(frames(&c).len(), after_202, "{tweak:?}: nothing journalled");
        assert_eq!(
            last_binding(&c),
            active,
            "{tweak:?}: the binding is unchanged"
        );
        assert_eq!(
            c.double.registered().unwrap().credential_generation,
            1,
            "the double's record stays at the conforming issuance"
        );
        let claim = claims(&c).pop().unwrap();
        assert_eq!(
            (claim.kind, claim.state),
            (ConsoleClaimKind::Reauthorization, ClaimState::Authorized),
            "the claim stays authorized"
        );
        // ALLOW: the next conforming re-authorization
        c.double.queue_redeem(Redeem::Approve(Tweak::Good));
        let (s, body) = renew(&c, 0, &id, "{}");
        assert_eq!(s, 202, "{body}");
        wait_for("the re-authorization", || generation(&c) == 2);
        let b = last_binding(&c);
        assert_eq!((b.binding_id, b.binding_generation), (active.binding_id, 1));
    }
}

/// DENY (the binding is never lost to a failed re-authorization): a denied authorization fails the claim alone, one
/// `0x8023` frame at `failed` with the cause and nothing sealed, and the binding stays active with its credential.
/// ALLOW: a pairing's denial removes its pending binding (redeem.rs); here the established binding is kept.
#[test]
fn a_denied_reauthorization_fails_the_claim_and_keeps_the_binding() {
    let d = tmp("reauth-denied");
    let (c, id) = active_card(&d.0, 74, "reauth-denied");
    let active = last_binding(&c);
    c.double
        .queue_redeem(Redeem::problem(403, "CON_AUTHORIZATION_DENIED"));
    let (s, body) = renew(&c, 0, &id, "{}");
    assert_eq!(s, 202, "{body}");
    let after_202 = frames(&c).len();
    wait_for("the failure", || {
        claims(&c).pop().unwrap().state == ClaimState::Failed
    });
    settled(&c);
    assert_eq!(
        frames(&c)[after_202..]
            .iter()
            .map(|f| f.0)
            .collect::<Vec<_>>(),
        vec![CLAIM_RECORD_TYPE],
        "the claim alone"
    );
    let failed = claims(&c).pop().unwrap();
    assert_eq!(failed.cause, Some(ClaimCause::Denied));
    assert!(failed.sealed.is_none(), "nothing sealed");
    assert_eq!(last_binding(&c), active, "the binding is kept");
}

/// ALLOW (resume): a re-authorization claim authorized by a store that stopped polling is polled by a restarted store
/// and redeems the same binding at credential generation 2. DENY: a third start finds the claim consumed and sends no
/// redeem.
#[test]
fn a_reauthorization_resumes_after_a_restart() {
    let d = tmp("reauth-resume");
    let (c, id) = active_card(&d.0, 75, "reauth-resume");
    let (s, body) = renew(&c, 0, &id, "{}");
    assert_eq!(s, 202, "{body}");
    console_host(&c).stop_polling();
    c.double.queue_redeem(Redeem::Approve(Tweak::Good));
    let dynj: Arc<Mutex<dyn Journal>> = c.journal.clone();
    let reopened = Arc::new(
        open_console(
            &dynj,
            &c.keys,
            Arc::new(FixedEpoch(KEY_EPOCH)),
            WALL_MS + 60_000,
            FAST,
        )
        .unwrap(),
    );
    reopened.resume();
    wait_for("the resumed re-authorization", || generation(&c) == 2);
    reopened.stop_polling();
    let n = settled(&c);
    let third = Arc::new(
        open_console(
            &dynj,
            &c.keys,
            Arc::new(FixedEpoch(KEY_EPOCH)),
            WALL_MS + 120_000,
            FAST,
        )
        .unwrap(),
    );
    third.resume();
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert_eq!(
        c.double.redeems().len(),
        n,
        "a consumed claim is never polled"
    );
    assert_eq!(third.polling(), None);
}

/// ALLOW, the recovery path on real floors (S5.5 slice 2's card half; also the regression for a channel start that read
/// the floors under the journal lock): the pairing activates and dials on real `IdentityFloors` at key epoch 1; the
/// node goes production-ineligible and its MK is rotated (key epoch 2); the channel is then not dialled (DENY: the
/// credential names the old MK); `console renew --recovery` sends `recovery: true` and `key_epoch` 2 under the new
/// MK's CSR, and the redeem moves the same binding (same ID, generation 1, floor 1) to credential generation 2 at key
/// epoch 2, with a leaf over the new MK under the same CA key, a `0x8020` of kind 3 and `con.binding.activated` with
/// action 104; the channel dials the same binding, and a restarted store dials it too.
#[test]
fn the_recovery_renew_on_real_floors_reconnects_the_same_binding() {
    let d = tmp("reauth-floors");
    let last = 76;
    let fj = Arc::new(Mutex::new(FaultJournal {
        store: Store::open_settled(&jdir(&d.0), *node(last).as_bytes()).unwrap(),
        fail_next: false,
        force_read_only: false,
    }));
    let j: Arc<Mutex<dyn Journal>> = fj.clone();
    // the agent's order: the floors open on a card with no MK yet, then node activation, then the first floors
    let fks = Arc::new(FileKeyStore::create(d.0.join("keys")).unwrap());
    let keys: Keys = fks.clone();
    let floors = JournalFloorStore::open(Arc::clone(&j), Arc::clone(&keys)).unwrap();
    let activated = nv_stx_identity::node::activate_as(&*fks, *node(last).as_bytes()).unwrap();
    floors.create_initial(&activated).unwrap();
    let double = Double::localhost("reauth-floors");
    double.set_issue_at(WALL_MS / 1000);
    let console = open_console(&j, &keys, Arc::new(floors.clone()), WALL_MS, FAST).unwrap();
    let host = Arc::new(
        ClaimHost::open(Arc::clone(&j), node(last), WALL_MS)
            .unwrap()
            .0
            .with_console(Some(Arc::new(console))),
    );
    let c = Card {
        host,
        journal: fj,
        keys: Arc::clone(&keys),
        double,
    };
    let _restricted = local_claim(&c.host);
    let admin = format!("Bearer {}", login(&c.host));
    c.double.queue_redeem(Redeem::Approve(Tweak::Good));
    let (v, _) = register_ok(&c, &admin, KEY);
    let id = v["binding_id"].as_str().unwrap().to_owned();
    wait_for("the activation on real floors", || {
        last_binding(&c).state == BindingState::Active
    });
    let first = last_binding(&c);
    assert_eq!(first.established.as_ref().unwrap().key_epoch, 1);
    wait_for("the channel task", || {
        console_host(&c).channel_probe().map(|p| p.0) == Some(first.binding_id)
    });
    settled(&c);
    let old_mk = keys.public_key_spki(MK_KEY_NAME).unwrap();

    // the MK recovery rotation of a production-ineligible node (SEAM-13 §3.5)
    crate::identity_floors::tests::ineligible(&floors);
    let audit = crate::devmode::audit::record(
        *node(last).as_bytes(),
        1,
        crate::devmode::audit::Peer {
            uid: 0,
            gid: 0,
            pid: 1,
        },
        crate::devmode::audit::DevEvent::MkRotated,
    )
    .unwrap();
    let rotated = floors.rotate_mk_recovery(WALL_MS, &[audit]).unwrap();
    assert_eq!(rotated.key_epoch.get(), 2);
    let new_mk = keys.public_key_spki(MK_KEY_NAME).unwrap();
    assert_ne!(new_mk, old_mk);

    // DENY: a start after the rotation dials nothing (the credential names the old MK)
    let h = console_host(&c);
    h.stop_channel();
    h.connect_active();
    assert!(h.channel_probe().is_none(), "the channel stays down");

    // ALLOW: console renew --recovery
    c.double.queue_redeem(Redeem::Approve(Tweak::Good));
    let n = c.double.requests().len();
    let (s, body) = renew(&c, 0, &id, r#"{"recovery":true}"#);
    assert_eq!(s, 202, "{body}");
    let create = c.double.request_json(n);
    assert_eq!(create["recovery"], true);
    assert_eq!(create["key_epoch"], 2);
    assert_eq!(create["prior_binding"]["binding_generation"], 1);
    wait_for("the recovery re-authorization", || {
        last_binding(&c)
            .established
            .as_ref()
            .is_some_and(|e| e.credential_generation == 2)
    });
    let b = last_binding(&c);
    let e = b.established.as_ref().unwrap();
    assert_eq!(
        (b.binding_id, b.binding_generation, b.state, e.key_epoch),
        (first.binding_id, 1, BindingState::Active, 2)
    );
    assert_eq!(
        leaf_spki(&e.credential_chain[0]).unwrap(),
        new_mk,
        "the leaf is over the new MK"
    );
    assert_eq!(
        leaf_spki(&e.credential_chain[1]),
        leaf_spki(&first.established.as_ref().unwrap().credential_chain[1]),
        "the same CA key"
    );
    assert_eq!(h.floor(), 1, "nothing reserved");
    let (consumed, ev) = {
        let jl = c.journal.lock().unwrap();
        let fs = jl.frames();
        let consumed = fs
            .iter()
            .filter(|f| f.record_type == CONSUMED_RECORD_TYPE)
            .map(|f| binding::decode_consumed_claim(&f.payload, f.payload_version).unwrap())
            .next_back()
            .unwrap();
        let ev = fs
            .iter()
            .filter(|f| f.record_type == AUDIT_RECORD)
            .map(|f| decode_audit(&f.payload).unwrap())
            .rfind(|ev| ev.event().kind_code == CON_BINDING_ACTIVATED)
            .unwrap();
        (consumed, ev)
    };
    assert_eq!(consumed.kind, ConsoleClaimKind::Reauthorization);
    assert_eq!(ev.event().action, 104);
    let (requested, reserved) = {
        let jl = c.journal.lock().unwrap();
        let evs: Vec<_> = jl
            .frames()
            .iter()
            .filter(|f| f.record_type == AUDIT_RECORD)
            .map(|f| decode_audit(&f.payload).unwrap())
            .collect();
        let reserved = evs
            .iter()
            .filter(|ev| ev.event().kind_code == CON_BINDING_REQUESTED)
            .count();
        let requested = evs
            .into_iter()
            .rfind(|ev| ev.event().kind_code == CON_BINDING_REAUTH_REQUESTED)
            .expect("the renew's con.binding.reauth_requested");
        (requested, reserved)
    };
    // the first registration's reservation only: the renew reserves nothing
    assert_eq!(reserved, 1);
    assert_eq!(requested.event().action, 104);
    assert!(requested.event().details.is_none());
    assert_eq!(
        requested.event().target.as_ref().unwrap().resource_id,
        first.binding_id.as_bytes().to_vec()
    );
    assert!(
        matches!(
            requested.event().actor.as_ref().and_then(|a| a.actor.as_ref()),
            Some(ActorForm::NodeRoot(n)) if n.uid == 0
        ),
        "the renew's actor is node-root"
    );
    wait_for("the channel on the same binding", || {
        h.channel_probe().map(|p| p.0) == Some(first.binding_id)
    });
    // a restarted store dials the re-authorized binding
    let reopened = open_console(&j, &keys, Arc::new(floors.clone()), WALL_MS, FAST).unwrap();
    reopened.connect_active();
    assert_eq!(
        reopened.channel_probe().map(|p| p.0),
        Some(first.binding_id),
        "dialled after a restart"
    );
    reopened.stop_channel();
    h.stop_channel();
}
