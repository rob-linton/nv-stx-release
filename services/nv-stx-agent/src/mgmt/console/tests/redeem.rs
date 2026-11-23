//! Slice 3b against the console double: the redeem poller, the activation and failure batches, the 200 checks, OQ-8,
//! resume at start and the binding view. Every DENY asserts the journal (its frames after the register's two batches)
//! and the double's redeem count, and is paired with an ALLOW.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::time::{Duration, Instant};

use nv_stx_console_proto::binding::{ConsoleRole, decode_consumed_claim};
use nv_stx_identity::peer_binding::leaf_spki;
use nv_stx_telemetry::audit::kinds::{CON_BINDING_ACTIVATED, CON_BINDING_REMOVED};
use nv_stx_types::id::ConsoleId;

use super::*;
use crate::mgmt::console_contact::{RedeemExpect, check_redeemed};
use crate::mgmt::console_double::{CreateSeen, Pki, Redeem, Tweak, mk_store};

/// Waits up to 10 s for `cond`.
pub(super) fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// A claimed card with a fast poller and a double that issues at the card's clock.
pub(super) fn fast_card(d: &Path, last: u8, tag: &str) -> (Card, String, String) {
    let double = Double::localhost(tag);
    double.set_issue_at(WALL_MS / 1000);
    card_timed(d, last, true, double, FAST, WALL_MS)
}

/// The register's 202 on `c`, and the journal length at the end of the register's own batch.
///
/// The end is counted from the length before the POST, never read after the 202: the 202 is answered once the
/// register's five frames (batch 1, then batch 2 with its `0x0042` record) are durable, but a fast poller can append
/// its own batch (a terminal answer's failure batch) before a later read of the length, which then counts that batch as
/// the register's (b35 aarch64, case 5).
pub(super) fn register_ok(c: &Card, admin: &str, key: &str) -> (serde_json::Value, usize) {
    let before = frames(c).len();
    let (s, _, out) = post(c, admin, key, &c.body());
    assert_eq!(s, 202, "{out}");
    let fl = frames(c);
    assert!(
        fl.len() >= before + 5,
        "the register's batches are durable before its 202"
    );
    assert_ne!(
        fl[before].1 & FLAG_BATCH_START,
        0,
        "the register's batch starts at {before}"
    );
    assert_eq!(
        (fl[before + 3].0, fl[before + 4].0),
        (CLAIM_RECORD_TYPE, IDEMPOTENCY_RECORD),
        "batch 2 is the authorized claim and the 202's idempotency record"
    );
    assert_ne!(
        fl[before + 4].1 & FLAG_BATCH_END,
        0,
        "the register's batches are five frames"
    );
    (json(&out), before + 5)
}

pub(super) fn console_host(c: &Card) -> Arc<ConsoleHost> {
    Arc::clone(c.host.console.as_ref().unwrap())
}

pub(super) fn last_binding(c: &Card) -> ConsoleBinding {
    bindings(c).pop().unwrap()
}

pub(super) fn get_view(c: &Card, bearer: Option<&str>, id: &str) -> (u16, String) {
    let auth = bearer.map_or_else(String::new, |b| format!("authorization: {b}\r\n"));
    let req = format!("GET /v1/system/console-bindings/{id} HTTP/1.1\r\nhost: node\r\n{auth}\r\n");
    let (s, _, body) = ask_on(&c.host, Authority::Node, req.as_bytes());
    (s, body)
}

/// The frames after `from`, as record types.
fn tail(c: &Card, from: usize) -> Vec<u16> {
    frames(c)[from..].iter().map(|f| f.0).collect()
}

/// Settles: a poller that stopped sends nothing more.
pub(super) fn settled(c: &Card) -> usize {
    std::thread::sleep(Duration::from_millis(150));
    let n = c.double.redeems().len();
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(c.double.redeems().len(), n, "the poller kept polling");
    n
}

/// ALLOW, the whole happy path on the double: one pending answer, then a checked 200. The card journals exactly
/// [0x8021 active, 0x8020, con.binding.activated] as one batch after the register's two (no 0x8013), the active record
/// is the same binding with key 18 = its own seq and no keys 22/23, key 9 is the delivered [leaf, CA] with the leaf over
/// the MK, the 0x8020 binds SHA-256(dz ‖ nonce) and its own seq, and polling stops. Every redeem carried the device
/// code and a valid MK proof at a strictly increasing seq at or above the card's wall clock. The view shows `active`
/// with the generations and the claim `consumed`, and no certificate. DENY (keys): the device code is in no journal
/// byte, the view or the audit.
#[test]
fn a_checked_200_activates_the_pending_binding_in_one_batch() {
    let d = tmp("activate");
    let (c, admin, _) = fast_card(&d.0, 40, "activate");
    c.double.queue_redeem(Redeem::pending());
    c.double.queue_redeem(Redeem::Approve(Tweak::Good));
    let before = frames(&c).len();
    let (v, after_202) = register_ok(&c, &admin, KEY);
    assert_eq!(after_202, before + 5);
    wait_for("the activation", || {
        last_binding(&c).state == BindingState::Active
    });
    let n = settled(&c);
    assert_eq!(n, 2, "one pending answer, then the 200");
    assert_eq!(console_host(&c).polling(), None);
    assert_eq!(
        tail(&c, after_202),
        vec![BINDING_RECORD_TYPE, CONSUMED_RECORD_TYPE, AUDIT_RECORD]
    );
    let fl = frames(&c);
    assert_ne!(fl[after_202].1 & FLAG_BATCH_START, 0);
    assert_ne!(fl[after_202 + 2].1 & FLAG_BATCH_END, 0);
    assert!(!fl.iter().any(|f| f.0 == 0x8013), "no 0x8013 (OQ-5)");

    let seen = c.double.created().unwrap();
    let j = c.journal.lock().unwrap();
    let fs = &j.frames()[after_202..];
    let pending = decode_binding(&j.frames()[before].payload, 1).unwrap();
    let active = decode_binding(&fs[0].payload, fs[0].payload_version).unwrap();
    assert_eq!(active.binding_id, pending.binding_id);
    assert_eq!(active.binding_generation, 1);
    assert_eq!(active.reservation, None);
    let e = active.established.clone().unwrap();
    assert_eq!(e.established_at, fs[0].seq);
    assert_eq!(e.key_epoch, KEY_EPOCH);
    assert_eq!(e.console_id, ConsoleId::from_bytes(CONSOLE).unwrap());
    assert_eq!((e.credential_generation, e.delegation_revision), (1, 1));
    assert_eq!(e.console_role, ConsoleRole::Pdk);
    assert_eq!(
        e.delegated_actions,
        vec![ActionGroup::Observe, ActionGroup::Packages]
    );
    assert_eq!(e.credential_chain.len(), 2);
    let mk = c.keys.public_key_spki(MK_KEY_NAME).unwrap();
    assert_eq!(leaf_spki(&e.credential_chain[0]).unwrap(), mk);
    assert_eq!(
        e.credential_not_after,
        WALL_MS / 1000 + nv_stx_identity::cert::MGMT_CREDENTIAL_TTL_S
    );
    assert_eq!(e.desired_state_key.len(), 91);
    let consumed = decode_consumed_claim(&fs[1].payload, fs[1].payload_version).unwrap();
    let mut keyed = DZ.to_vec();
    keyed.extend_from_slice(&seen.nonce);
    assert_eq!(consumed.request_key, sha256(&keyed));
    assert_eq!(consumed.consumed_at, fs[1].seq);
    assert_eq!(consumed.claim_id.to_text(), v["claim_id"].as_str().unwrap());
    assert_eq!(consumed.console_id, e.console_id);
    drop(j);
    let claim = claims(&c).pop().unwrap();
    let issued = claim.issued.unwrap();
    // the card's wall clock at the 201 (WALL_MS plus the test's elapsed time) + 900 s
    assert!(
        (WALL_MS + 900_000..WALL_MS + 960_000).contains(&issued.expires_at_unix_ms),
        "{issued:?}"
    );
    assert_eq!(
        consumed.prune_not_before,
        issued.expires_at_unix_ms / 1000 + 86_400
    );
    let j = c.journal.lock().unwrap();
    let ev = decode_audit(&j.frames()[after_202 + 2].payload).unwrap();
    drop(j);
    assert_eq!(ev.event().kind_code, CON_BINDING_ACTIVATED);
    let Some(Details::ConBindingActivated(det)) =
        ev.event().details.as_ref().and_then(|d| d.details.clone())
    else {
        panic!("the con.binding.activated details");
    };
    assert_eq!(det.binding_generation, 1);
    assert_eq!(det.delegated_groups, vec![1, 2]);
    assert_eq!((det.console_role, det.role_changed), (1, false));
    assert_eq!(det.key_epoch, KEY_EPOCH);
    // SEAM-23 INV-CON-48: the actual algorithms of the credential and the desired-state key are recorded
    assert_eq!(
        (det.alg_credential.as_str(), det.alg_desired_state.as_str()),
        ("ecdsa-p256-sha256", "ecdsa-p256-sha256")
    );

    // the double's view of the redeems
    let r = c.double.redeems();
    assert!(r.iter().all(|x| x.code_ok && x.pop_ok), "{r:?}");
    assert!(r[0].seq >= WALL_MS && r[1].seq > r[0].seq, "{r:?}");
    assert_eq!(console_host(&c).floor(), 1);

    // the view
    let (s, body) = get_view(&c, Some(&admin), &active.binding_id.to_text());
    assert_eq!(s, 200, "{body}");
    let view = json(&body);
    assert_eq!(view["state"], "active");
    assert_eq!(view["binding_generation"], "1");
    assert_eq!(view["credential_generation"], "1");
    assert_eq!(view["console_role"], "pdk");
    assert_eq!(
        view["delegated_actions"],
        serde_json::json!(["observe", "packages"])
    );
    assert_eq!(view["enrollment"]["state"], "consumed");
    // R-C8 (S1.9 C1b-2): an active binding's channel is connected or disconnected; the double speaks no h2 (its ALPN is
    // http/1.1 only), so the channel never comes up
    assert_eq!(view["channel"], "disconnected");
    assert!(view["enrollment"].get("cause").is_none());

    // DENY (keys): the device code is in no journal byte and not in the view
    let raw = raw_bytes(&d.0);
    assert!(!contains(&raw, &DEVICE_CODE));
    assert!(!contains(&raw, device_code_b64url().as_bytes()));
    assert!(!body.contains(&device_code_b64url()));
    assert!(!body.contains("MII"), "no certificate in the view");
}

/// Every terminal answer journals the failure batch with its cause and stops polling after that one redeem: the
/// binding `removed` (g stays in the floor), the claim at rev 3 `failed` with nothing sealed and no keys 8-10, and
/// `con.binding.removed`. The view shows `removed` with the cause. ALLOW: the 200 test above.
///
/// CT-CON-03 and CT-CON-06, card half (WP-D4-16 task 5): a console answering `CON_AUTHORIZATION_CONSUMED` (a claim
/// consumed elsewhere) activates nothing.
#[test]
fn each_terminal_answer_fails_the_claim_with_its_cause() {
    let cases = [
        (
            Redeem::problem(403, "CON_AUTHORIZATION_DENIED"),
            ClaimCause::Denied,
        ),
        (
            Redeem::problem(410, "CON_AUTHORIZATION_EXPIRED"),
            ClaimCause::Expired,
        ),
        (
            Redeem::problem(409, "CON_AUTHORIZATION_CONSUMED"),
            ClaimCause::Consumed,
        ),
        (
            Redeem::problem(409, "CON_OWNER_CONFLICT"),
            ClaimCause::OwnerConflict,
        ),
        (Redeem::Concealed, ClaimCause::Unknown),
        (
            Redeem::problem(401, "ID_KEY_POSSESSION_FAILED"),
            ClaimCause::PopRefused,
        ),
    ];
    for (i, (answer, cause)) in cases.into_iter().enumerate() {
        let d = tmp("terminal");
        let (c, admin, _) = fast_card(&d.0, 41, "terminal");
        c.double.set_redeem(answer);
        let (_, after_202) = register_ok(&c, &admin, KEY);
        wait_for("the failure batch", || {
            last_binding(&c).state == BindingState::Removed
        });
        assert_eq!(settled(&c), 1, "case {i}: one redeem, then nothing");
        assert_eq!(
            tail(&c, after_202),
            vec![BINDING_RECORD_TYPE, CLAIM_RECORD_TYPE, AUDIT_RECORD],
            "case {i}"
        );
        let b = last_binding(&c);
        assert_eq!(
            (b.binding_generation, &b.reservation, &b.established),
            (1, &None, &None)
        );
        let claim = claims(&c).pop().unwrap();
        assert_eq!(
            (
                claim.state,
                claim.rev,
                claim.cause,
                claim.sealed,
                claim.issued
            ),
            (ClaimState::Failed, 3, Some(cause), None, None),
            "case {i}"
        );
        let j = c.journal.lock().unwrap();
        let ev = decode_audit(&j.frames()[after_202 + 2].payload).unwrap();
        drop(j);
        assert_eq!(ev.event().kind_code, CON_BINDING_REMOVED);
        let Some(Details::ConBindingRemoved(det)) =
            ev.event().details.as_ref().and_then(|d| d.details.clone())
        else {
            panic!("the con.binding.removed details");
        };
        assert_eq!(u64::from(det.cause), cause.code());
        assert_eq!(console_host(&c).floor(), 1, "g stays in the floor");
        let (s, body) = get_view(&c, Some(&admin), &b.binding_id.to_text());
        assert_eq!(s, 200, "{body}");
        let view = json(&body);
        assert_eq!(
            (view["state"].as_str(), view["enrollment"]["state"].as_str()),
            (Some("removed"), Some("failed"))
        );
        assert_eq!(view["enrollment"]["cause"], cause.name());
        assert!(view.get("console_id").is_none());
        let raw = raw_bytes(&d.0);
        assert!(!contains(&raw, &DEVICE_CODE), "case {i}");
        // ALLOW (keys): the double did receive the device code and a valid proof
        assert!(c.double.redeems()[0].code_ok && c.double.redeems()[0].pop_ok);
    }
}

/// A 200 that fails a card check is refused alone: nothing is journalled after the register's two batches, the
/// binding stays pending and the claim authorized, and polling stops after that one redeem. ALLOW: the first test.
#[test]
fn a_refused_200_journals_nothing_and_stops_polling() {
    for t in [
        Tweak::BodyG(1),
        Tweak::LeafOtherCa,
        Tweak::ChainOtherSpki,
        Tweak::ChannelOffOrigin,
        Tweak::DesiredIsCa,
    ] {
        let d = tmp("refused");
        let (c, admin, _) = fast_card(&d.0, 42, "refused");
        c.double.queue_redeem(Redeem::Approve(t));
        let (_, after_202) = register_ok(&c, &admin, KEY);
        wait_for("the redeem", || !c.double.redeems().is_empty());
        assert_eq!(settled(&c), 1, "{t:?}");
        assert_eq!(frames(&c).len(), after_202, "{t:?}: nothing journalled");
        assert_eq!(last_binding(&c).state, BindingState::Pending);
        assert_eq!(claims(&c).pop().unwrap().state, ClaimState::Authorized);
        assert_eq!(console_host(&c).polling(), None);
    }
}

/// The 200 checks, each against a legitimate issuance for something else, with the code each refusal carries. ALLOW:
/// the conforming body passes with the delegated actions sorted, and a role change is accepted.
#[test]
fn check_redeemed_refuses_each_broken_200_with_its_code() {
    let d = tmp("checks");
    let keys = mk_store(&d.0.join("mk"));
    let pki = Pki::create(&d.0.join("pki"));
    let mk = keys.public_key_spki(MK_KEY_NAME).unwrap();
    let node = node(43);
    let at = WALL_MS / 1000;
    let seen = CreateSeen {
        nonce: [9; 32],
        mk_spki: mk.clone(),
        node_id: node,
        g: 4,
        identity: "localhost".to_owned(),
        credential_generation: 1,
        key_epoch: 1,
    };
    let ceiling = ActionGroup::DEFAULT_CEILING.to_vec();
    let expect = RedeemExpect {
        console_url: "https://localhost:4443",
        console_identity: "localhost",
        console_id: ConsoleId::from_bytes(CONSOLE).unwrap(),
        node_id: &node,
        g: 4,
        mk_spki: &mk,
        ceiling: &ceiling,
        now_s: at,
    };
    let check = |t: Tweak| check_redeemed(&pki.redeemed_body(&seen, 4443, t, at), &expect);
    let ok = check(Tweak::Good).unwrap();
    assert_eq!(
        ok.delegated,
        vec![ActionGroup::Observe, ActionGroup::Packages]
    );
    assert_eq!((ok.console_role, ok.chain.len()), (ConsoleRole::Pdk, 2));
    // SEAM-23 INV-CON-48: the body's desired-state algorithm is carried as delivered, never assumed
    assert_eq!(ok.alg_desired_state, "ecdsa-p256-sha256");
    assert_eq!(
        check(Tweak::DesiredAlgOther).unwrap().alg_desired_state,
        "ed25519"
    );
    assert_eq!(
        check(Tweak::RoleProduction).unwrap().console_role,
        ConsoleRole::Production
    );
    let refused = [
        (Tweak::BodyG(1), "CON_OWNER_CONFLICT"),
        (Tweak::BodyG(-1), "CON_OWNER_CONFLICT"),
        (Tweak::ChainOtherG, "CON_OWNER_CONFLICT"),
        (Tweak::ChainOtherNode, "CON_WRONG_CONSOLE"),
        (Tweak::WrongIdentity, "CON_WRONG_CONSOLE"),
        (Tweak::WrongConsoleId, "CON_WRONG_CONSOLE"),
        (Tweak::ChannelOffOrigin, "CON_WRONG_CONSOLE"),
        (Tweak::ChainOtherSpki, "ID_CERT_CHAIN_INVALID"),
        (Tweak::LeafOtherCa, "ID_CERT_CHAIN_INVALID"),
        (Tweak::Reversed, "ID_CERT_CHAIN_INVALID"),
        (Tweak::Single, "ID_CERT_CHAIN_INVALID"),
        (Tweak::Expired, "ID_CERT_EXPIRED"),
        (Tweak::NotAfterMismatch, "ERR_DEPENDENCY_UNAVAILABLE"),
        (Tweak::DesiredIsCa, "ERR_DEPENDENCY_UNAVAILABLE"),
        (Tweak::DesiredIsMk, "ERR_DEPENDENCY_UNAVAILABLE"),
        (Tweak::UnknownField, "ERR_DEPENDENCY_UNAVAILABLE"),
        (Tweak::OutsideCeiling, "CON_ACTION_NOT_DELEGATED"),
        (Tweak::UnknownGroup, "CON_ACTION_NOT_DELEGATED"),
    ];
    for (t, code) in refused {
        assert_eq!(check(t).unwrap_err().name(), Some(code), "{t:?}");
    }
}

/// `slow_down` and a transient answer each lengthen the next wait by 5 units (20 ms here); neither ends polling, and a
/// later 200 still activates. A replay refusal (the double's own seq guard) is transient too.
#[test]
fn slow_down_and_transient_answers_slow_the_poll_and_never_end_it() {
    let d = tmp("slow");
    let (c, admin, _) = fast_card(&d.0, 44, "slow");
    c.double
        .queue_redeem(Redeem::problem(400, "CON_AUTHORIZATION_SLOW_DOWN"));
    c.double.queue_redeem(Redeem::Raw(
        b"HTTP/1.1 503 Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_vec(),
    ));
    c.double
        .queue_redeem(Redeem::problem(400, "CON_REPLAY_REJECTED"));
    c.double
        .queue_redeem(Redeem::problem(429, "ADM_RATE_LIMITED"));
    c.double.queue_redeem(Redeem::Approve(Tweak::Good));
    register_ok(&c, &admin, KEY);
    wait_for("the activation", || {
        last_binding(&c).state == BindingState::Active
    });
    let r = c.double.redeems();
    assert_eq!(r.len(), 5, "{r:?}");
    // waits of 10, 15, 20 and 25 units after the four slowing answers (4 ms units)
    for (i, units) in [(1usize, 10u64), (2, 15), (3, 20), (4, 25)] {
        let gap = r[i].at.duration_since(r[i - 1].at);
        assert!(
            gap >= Duration::from_millis(4 * units) - Duration::from_millis(2),
            "redeem {i}: {gap:?}"
        );
    }
    assert!(r.windows(2).all(|w| w[1].seq > w[0].seq));
}

/// Past `expires_at` + the grace the card gives up: the claim fails `expired_local` with no further request, while a
/// console that only answers 503 never ended it by itself.
#[test]
fn the_card_gives_up_at_expiry_plus_grace() {
    let d = tmp("give-up");
    let (c, admin, _) = fast_card(&d.0, 45, "give-up");
    c.double.set_expires_in(10);
    c.double.set_redeem(Redeem::Raw(
        b"HTTP/1.1 503 Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_vec(),
    ));
    let (_, after_202) = register_ok(&c, &admin, KEY);
    wait_for("the give-up", || {
        last_binding(&c).state == BindingState::Removed
    });
    let n = settled(&c);
    assert!(n >= 1);
    assert_eq!(
        claims(&c).pop().unwrap().cause,
        Some(ClaimCause::ExpiredLocal)
    );
    assert_eq!(
        tail(&c, after_202),
        vec![BINDING_RECORD_TYPE, CLAIM_RECORD_TYPE, AUDIT_RECORD]
    );
}

/// An activation whose append is outcome-unknown stops polling with no retry (a restart re-folds). ALLOW: the first
/// test, where the same 200 activates.
///
/// The 200 is queued only after `fail_next` is armed (the default answer is pending until then): queued before the
/// register, a poller running ahead of the test could activate before the failure was armed (seen with a 200 ms
/// delay injected after the 202).
#[test]
fn an_outcome_unknown_activation_stops_polling() {
    let d = tmp("unknown");
    let (c, admin, _) = fast_card(&d.0, 46, "unknown");
    let (_, after_202) = register_ok(&c, &admin, KEY);
    c.journal.lock().unwrap().fail_next = true;
    c.double.queue_redeem(Redeem::Approve(Tweak::Good));
    wait_for("the 200", || c.double.queued() == 0);
    // The poller takes the 200 and then stops: no redeem after it.
    let n = settled(&c);
    assert!(n >= 1, "the 200 was taken by a redeem");
    assert_eq!(frames(&c).len(), after_202);
    assert_eq!(last_binding(&c).state, BindingState::Pending);
}

/// OQ-8: while a binding is active a register is refused `CON_OWNER_CONFLICT` before batch 1 and no create is sent.
/// ALLOW: the same card's first register (and a second register while only pending, slice 2a's test).
#[test]
fn a_register_while_a_binding_is_active_is_owner_conflict() {
    let d = tmp("owned");
    let (c, admin, _) = fast_card(&d.0, 47, "owned");
    c.double.queue_redeem(Redeem::Approve(Tweak::Good));
    register_ok(&c, &admin, KEY);
    wait_for("the activation", || {
        last_binding(&c).state == BindingState::Active
    });
    settled(&c);
    let (before, requests) = (frames(&c).len(), c.double.requests().len());
    let (s, _, out) = post(&c, &admin, "ik_console_register_owned", &c.body());
    assert_eq!(
        (s, detail(&out).as_str()),
        (409, "CON_OWNER_CONFLICT"),
        "{out}"
    );
    assert_eq!(frames(&c).len(), before, "nothing journalled");
    assert_eq!(c.double.requests().len(), requests, "no create sent");
    assert_eq!(console_host(&c).floor(), 1);
}

/// A newer register supersedes the older poller: after it, every redeem carries the newer authorization's proof (the
/// older poller sends nothing more), and the newer binding activates while the older stays pending.
#[test]
fn a_newer_register_supersedes_the_older_poller() {
    let d = tmp("supersede");
    let (c, admin, _) = fast_card(&d.0, 48, "supersede");
    register_ok(&c, &admin, KEY);
    wait_for("a first redeem", || !c.double.redeems().is_empty());
    assert_eq!(console_host(&c).polling(), Some(1));
    register_ok(&c, &admin, "ik_console_register_newer");
    assert_eq!(console_host(&c).polling(), Some(2));
    let from = c.double.redeems().len();
    // a bounded wait for the newer poller's first redeem, never a fixed window: on a loaded builder it can come
    // after 200 ms (aarch64 ci 20261110T075115Z: `r.len() > from` failed in one of the three runs of this test)
    wait_for("a redeem after the newer register", || {
        c.double.redeems().len() > from
    });
    // then a window for the older poller to show itself, if it still polled: extra time only strengthens this check
    std::thread::sleep(Duration::from_millis(200));
    let r = c.double.redeems();
    assert!(
        r[from..].iter().all(|x| x.pop_ok),
        "the older poller still polls: {r:?}"
    );
    c.double.queue_redeem(Redeem::Approve(Tweak::Good));
    wait_for("the activation", || {
        last_binding(&c).state == BindingState::Active
    });
    let bs = bindings(&c);
    let first = bs
        .iter()
        .find(|b| b.binding_generation == 1)
        .unwrap()
        .binding_id;
    let latest_first = bs.iter().rev().find(|b| b.binding_id == first).unwrap();
    assert_eq!(
        latest_first.state,
        BindingState::Pending,
        "the older binding stays inert"
    );
    assert_eq!(last_binding(&c).binding_generation, 2);
}

/// A second console store over `c`'s journal, as a restarted agent opens it.
fn reopen(c: &Card, keys: &Keys, epoch: u64, wall_ms: u64) -> Arc<ConsoleHost> {
    let dynj: Arc<Mutex<dyn Journal>> = c.journal.clone();
    Arc::new(open_console(&dynj, keys, Arc::new(FixedEpoch(epoch)), wall_ms, FAST).unwrap())
}

/// Resume, both halves. ALLOW: a claim authorized by a card that never polled (its poller waits hours) is polled
/// again by a restarted store with a later wall clock, at a seq above that clock, and activates once; a third start
/// finds it consumed and sends nothing. DENY: a seal that does not open (another key epoch, or another MK) fails
/// `unsealable` and the console receives no redeem.
///
/// CT-CON-03 and CT-CON-06, card half (WP-D4-16 task 5): a claim an `0x8020` `ConsumedClaim` names is never redeemed
/// again (the third start sends nothing and polls nothing), after exactly one activation batch.
#[test]
fn resume_polls_the_eligible_claim_once_and_never_sends_an_unsealable_one() {
    // DENY: another key epoch
    let d = tmp("resume-epoch");
    let (c, admin, _) = card(&d.0, 49, true);
    let (_, after_202) = register_ok(&c, &admin, KEY);
    reopen(&c, &c.keys, KEY_EPOCH + 1, WALL_MS + 60_000).resume();
    wait_for("the unsealable failure", || {
        last_binding(&c).state == BindingState::Removed
    });
    assert_eq!(
        claims(&c).pop().unwrap().cause,
        Some(ClaimCause::Unsealable)
    );
    assert_eq!(
        tail(&c, after_202),
        vec![BINDING_RECORD_TYPE, CLAIM_RECORD_TYPE, AUDIT_RECORD]
    );
    std::thread::sleep(Duration::from_millis(100));
    assert!(
        c.double.redeems().is_empty(),
        "an unsealable claim is never sent"
    );

    // DENY: another MK
    let d = tmp("resume-mk");
    let (c, admin, _) = card(&d.0, 50, true);
    let (_, after_202) = register_ok(&c, &admin, KEY);
    let other = mk_store(&d.0.join("other-mk"));
    reopen(&c, &other, KEY_EPOCH, WALL_MS + 60_000).resume();
    wait_for("the unsealable failure", || {
        last_binding(&c).state == BindingState::Removed
    });
    assert_eq!(tail(&c, after_202).len(), 3);
    std::thread::sleep(Duration::from_millis(100));
    assert!(c.double.redeems().is_empty());

    // ALLOW: the intact seal resumes and activates once
    let d = tmp("resume-allow");
    let (c, admin, _) = card(&d.0, 51, true);
    c.double.set_issue_at(WALL_MS / 1000);
    c.double.queue_redeem(Redeem::Approve(Tweak::Good));
    let (_, after_202) = register_ok(&c, &admin, KEY);
    assert!(c.double.redeems().is_empty());
    // inside the claim's life (expires_at = WALL_MS + 900 s), so resume polls instead of failing it `expired`
    let later = WALL_MS + 60_000;
    reopen(&c, &c.keys, KEY_EPOCH, later).resume();
    wait_for("the activation", || {
        last_binding(&c).state == BindingState::Active
    });
    assert_eq!(settled(&c), 1);
    let r = c.double.redeems();
    assert!(r[0].seq >= later && r[0].pop_ok && r[0].code_ok, "{r:?}");
    assert_eq!(
        tail(&c, after_202),
        vec![BINDING_RECORD_TYPE, CONSUMED_RECORD_TYPE, AUDIT_RECORD]
    );
    let again = reopen(&c, &c.keys, KEY_EPOCH, later + 60_000);
    again.resume();
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(
        c.double.redeems().len(),
        1,
        "a consumed claim is never polled again"
    );
    assert_eq!(again.polling(), None);
}

/// Resume refusals that journal or send nothing: a claim past its give-up point at start fails `expired` with no
/// redeem; a superseded claim and a claim the console never authorized (state 1) stay inert.
#[test]
fn resume_fails_an_expired_claim_and_leaves_stale_ones_inert() {
    // past the claim's own give-up point at start: its journalled expires_at + the grace (300 ms) + 1 s. The reopen
    // clock is taken from the record, never from WALL_MS: the card stamps expires_at as WALL_MS + the time its store
    // has been open + 900 s, and on a loaded builder that open time passed the 700 ms a fixed WALL_MS + 901 s
    // allowed (train-20261107T181037Z), so the restarted store was still inside the give-up point, polled, and failed
    // the claim `expired_local` instead. A restart past the give-up point fails `expired`; one inside it polls.
    let d = tmp("resume-expired");
    let (c, admin, _) = card(&d.0, 52, true);
    let (_, after_202) = register_ok(&c, &admin, KEY);
    let expires_at = claims(&c).pop().unwrap().issued.unwrap().expires_at_unix_ms;
    let host = reopen(&c, &c.keys, KEY_EPOCH, expires_at + 300 + 1_000);
    host.resume();
    wait_for("the expiry", || {
        last_binding(&c).state == BindingState::Removed
    });
    assert_eq!(claims(&c).pop().unwrap().cause, Some(ClaimCause::Expired));
    assert_eq!(tail(&c, after_202).len(), 3);
    assert!(c.double.redeems().is_empty());

    // superseded: two registers, the restarted store polls only g = 2
    let d = tmp("resume-stale");
    let (c, admin, _) = card(&d.0, 53, true);
    register_ok(&c, &admin, KEY);
    register_ok(&c, &admin, "ik_console_register_second");
    let host = reopen(&c, &c.keys, KEY_EPOCH, WALL_MS + 60_000);
    host.resume();
    assert_eq!(host.polling(), Some(2));

    // state 1: the console refused the create, so nothing was authorized and nothing resumes
    let d = tmp("resume-state-1");
    let (c, admin, _) = card(&d.0, 54, true);
    c.double.set(Script::Problem {
        status: 503,
        detail_code: "ERR_DEPENDENCY_UNAVAILABLE".to_owned(),
    });
    let (s, _, _) = post(&c, &admin, KEY, &c.body());
    assert_eq!(s, 503);
    let before = frames(&c).len();
    let host = reopen(&c, &c.keys, KEY_EPOCH, WALL_MS + 60_000);
    host.resume();
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!((host.polling(), frames(&c).len()), (None, before));
    assert!(c.double.redeems().is_empty());
}

/// The view, both halves. ALLOW: node.admin sees a pending binding with its generation and its authorized claim, and
/// no established member. DENY: the restricted claim session is 403 `AUZ_DENIED`; an unknown and a malformed ID are
/// the same concealed 404 (no `detail_code`); no bearer is 401.
#[test]
fn the_binding_view_is_node_admin_only_and_conceals_unknown_ids() {
    let d = tmp("view");
    let (c, admin, restricted) = card(&d.0, 55, true);
    let (v, _) = register_ok(&c, &admin, KEY);
    let id = v["binding_id"].as_str().unwrap().to_owned();
    let (s, body) = get_view(&c, Some(&admin), &id);
    assert_eq!(s, 200, "{body}");
    let view = json(&body);
    assert_eq!(
        (view["state"].as_str(), view["binding_generation"].as_str()),
        (Some("pending"), Some("1"))
    );
    assert_eq!(view["enrollment"]["state"], "authorized");
    assert_eq!(view["console_identity"], "localhost");
    assert_eq!(view["delegated_actions"], serde_json::json!([]));
    assert_eq!(view["card_ceiling"].as_array().unwrap().len(), 7);
    for k in [
        "console_id",
        "credential_generation",
        "credential_not_after",
    ] {
        assert!(view.get(k).is_none(), "{k}");
    }
    let (s, body) = get_view(&c, Some(&restricted), &id);
    assert_eq!((s, detail(&body).as_str()), (403, "AUZ_DENIED"));
    let unknown =
        ConsoleBindingId::from_bytes([0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99])
            .unwrap()
            .to_text();
    for bad in [unknown.as_str(), "cb_not-an-id", ""] {
        let (s, body) = get_view(&c, Some(&admin), bad);
        assert_eq!(s, 404, "{bad}: {body}");
        assert!(json(&body).get("detail_code").is_none(), "{bad}: concealed");
    }
    assert_eq!(get_view(&c, None, &id).0, 401);
}
