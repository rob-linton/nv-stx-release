//! WP-D1-01 S2.1: the card-local console unregister, `DELETE /v1/system/console-bindings/{binding_id}` (SEAM-17
//! §3.17.2 Unregister, SEAM-23 §3.7.3), a `LocalOnly` registry row served only to node-root on `agent.mgmt.local`,
//! against the console double. Every DENY asserts the journal (nothing written) and the binding's state, and is paired
//! with an ALLOW on the same card. The channel half (check 6 refuses the route in every group) is
//! `delegation::the_console_unregister_is_never_carried_over_the_channel`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use nv_stx_telemetry::audit::kinds::CON_BINDING_REMOVED;
use nv_stx_telemetry::audit::proto::actor::Actor as ActorForm;

use super::redeem::{
    console_host, fast_card, get_view, last_binding, register_ok, settled, wait_for,
};
use super::*;
use crate::mgmt::console_double::{Redeem, Tweak};

/// A register body naming `d`'s URL and pinned anchor.
fn body_for(d: &Double) -> String {
    format!(
        r#"{{"console_url":"{}","expected_trust":{{"ca_sha256":"{}"}}}}"#,
        d.url(),
        hex(&d.anchor_sha256())
    )
}

/// One raw request on `agent.mgmt.local` from a peer of `uid`: the status and the body.
fn local_raw(c: &Card, uid: u32, request: String) -> (u16, String) {
    let h = Arc::clone(&c.host);
    let (status, _, body) = rt().block_on(exchange(request.as_bytes(), move |mut s| async move {
        local::respond(&mut s, uid, &h).await;
    }));
    (status, body)
}

/// The unregister of `id` on `agent.mgmt.local` from a peer of `uid`, as `nv-stxctl console unregister` sends it.
fn unregister(c: &Card, uid: u32, id: &str) -> (u16, String) {
    local_raw(
        c,
        uid,
        format!(
            "DELETE {CONSOLE_BINDINGS_PATH}/{id} HTTP/1.1\r\nhost: localhost\r\ncontent-length: 0\r\n\
             connection: close\r\n\r\n"
        ),
    )
}

/// A claimed card whose first binding is active (redeemed on the double), with its binding ID and admin bearer.
fn active_card(d: &Path, last: u8, tag: &str) -> (Card, String, String) {
    let (c, admin, _) = fast_card(d, last, tag);
    c.double.queue_redeem(Redeem::Approve(Tweak::Good));
    let (v, _) = register_ok(&c, &admin, KEY);
    let id = v["binding_id"].as_str().unwrap().to_owned();
    wait_for("the activation", || {
        last_binding(&c).state == BindingState::Active
    });
    settled(&c);
    (c, id, admin)
}

/// ALLOW (the brief's case): while the binding is active a register for a new console is refused
/// `CON_OWNER_CONFLICT`; node-root's local unregister answers 204 and journals exactly one batch [`0x8021` `removed`,
/// J1 `con.binding.removed`], the binding keeping its generation (key 6, so the floor stays 1) and every other key, the
/// audit record carrying action 14 (`system.console_bindings.delete`), the node-root actor, the request ID, the
/// binding's consumed claim and cause `consumed`; the binding's channel task ends; and the same register for the new
/// console is then accepted (202) at generation 2. A second unregister is 204 with nothing journalled (idempotent).
#[test]
fn a_local_unregister_removes_the_active_binding_and_a_new_register_is_accepted() {
    let d = tmp("unbind");
    let (c, id, admin) = active_card(&d.0, 61, "unbind");
    let active = last_binding(&c);
    assert_eq!(
        console_host(&c).channel_probe().map(|p| p.0),
        Some(active.binding_id),
        "the active binding's channel task"
    );
    let other = Double::localhost("unbind-other");
    let (s, _, out) = post(&c, &admin, "ik_console_register_other1", &body_for(&other));
    assert_eq!(
        (s, detail(&out).as_str()),
        (409, "CON_OWNER_CONFLICT"),
        "before: {out}"
    );

    let before = frames(&c).len();
    let (s, body) = unregister(&c, 0, &id);
    assert_eq!(s, 204, "{body}");
    assert!(body.is_empty(), "{body}");
    let fs = frames(&c);
    assert_eq!(
        fs[before..].iter().map(|f| f.0).collect::<Vec<_>>(),
        vec![BINDING_RECORD_TYPE, AUDIT_RECORD],
        "one batch"
    );
    assert_eq!(fs[before].1 & FLAG_BATCH_START, FLAG_BATCH_START);
    assert_eq!(fs[before + 1].1 & FLAG_BATCH_END, FLAG_BATCH_END);
    let removed = last_binding(&c);
    assert_eq!(removed.state, BindingState::Removed);
    assert_eq!(
        ConsoleBinding {
            state: BindingState::Active,
            ..removed.clone()
        },
        active,
        "only key 14 changed"
    );
    assert_eq!(console_host(&c).floor(), 1, "g stays in the floor");
    let consumed = {
        let j = c.journal.lock().unwrap();
        j.frames()
            .iter()
            .filter(|f| f.record_type == CONSUMED_RECORD_TYPE)
            .map(|f| binding::decode_consumed_claim(&f.payload, f.payload_version).unwrap())
            .next_back()
            .unwrap()
            .claim_id
    };
    let ev = {
        let j = c.journal.lock().unwrap();
        decode_audit(&j.frames()[before + 1].payload).unwrap()
    };
    let e = ev.event();
    assert_eq!(e.kind_code, CON_BINDING_REMOVED);
    assert_eq!(e.action, 14);
    assert!(
        matches!(
            e.actor.as_ref().and_then(|a| a.actor.as_ref()),
            Some(ActorForm::NodeRoot(n)) if n.uid == 0
        ),
        "{:?}",
        e.actor
    );
    assert_eq!(e.request_id.len(), 16, "the request it answers");
    assert_eq!(
        e.target.as_ref().unwrap().resource_id,
        active.binding_id.as_bytes().to_vec()
    );
    let Some(Details::ConBindingRemoved(det)) = e.details.as_ref().and_then(|d| d.details.clone())
    else {
        panic!("the con.binding.removed details");
    };
    assert_eq!(det.claim_id, consumed.as_bytes().to_vec());
    assert_eq!(det.binding_generation, 1);
    assert_eq!(u64::from(det.cause), ClaimCause::Consumed.code());
    assert!(
        console_host(&c).channel_probe().is_none(),
        "the channel task ended"
    );
    let (s, view) = get_view(&c, Some(&admin), &id);
    assert_eq!(s, 200, "{view}");
    assert_eq!(json(&view)["state"], "removed");
    assert_eq!(json(&view)["channel"], "disabled");

    // idempotent: a second unregister answers 204 and writes nothing
    let n = frames(&c).len();
    let (s, body) = unregister(&c, 0, &id);
    assert_eq!(s, 204, "{body}");
    assert_eq!(frames(&c).len(), n, "nothing journalled");

    // after: the register that was refused is accepted, at the next generation
    let (s, _, out) = post(&c, &admin, "ik_console_register_other2", &body_for(&other));
    assert_eq!(s, 202, "after: {out}");
    assert_eq!(json(&out)["binding_generation"], "2");
}

/// DENY: the unregister is node-root's on `agent.mgmt.local` only. On `agent.mgmt` the same request from the node
/// administrator is the concealed 404 every `LocalOnly` row gets; on `agent.mgmt.cluster` it is refused before the
/// bearer; a non-root local peer gets 403 `MGT_LOCAL_ONLY_OPERATION`; for uid 0 an unknown and a malformed ID are the
/// item GET's concealed 404 and a request with a body is 400 `ERR_MALFORMED_MESSAGE`. None journals anything, the
/// binding stays active and its channel task runs. ALLOW (the pairing): uid 0's request on the same card removes it.
#[test]
fn the_unregister_is_refused_off_the_local_root_path_and_journals_nothing() {
    let d = tmp("unbind-deny");
    let (c, id, admin) = active_card(&d.0, 62, "unbind-deny");
    let before = frames(&c).len();
    let network = format!(
        "DELETE {CONSOLE_BINDINGS_PATH}/{id} HTTP/1.1\r\nhost: node\r\nauthorization: {admin}\r\n\
         content-length: 0\r\n\r\n"
    );
    let (s, _, body) = ask_on(&c.host, Authority::Node, network.as_bytes());
    assert_eq!(s, 404, "agent.mgmt: {body}");
    assert!(
        json(&body).get("detail_code").is_none(),
        "concealed: {body}"
    );
    let (s, _, body) = ask_on(&c.host, Authority::Cluster, network.as_bytes());
    assert_eq!(
        (s, detail(&body).as_str()),
        (503, "AUZ_DEPENDENCY_UNAVAILABLE"),
        "agent.mgmt.cluster: {body}"
    );
    let (s, body) = unregister(&c, 1000, &id);
    assert_eq!(
        (s, detail(&body).as_str()),
        (403, "MGT_LOCAL_ONLY_OPERATION"),
        "{body}"
    );
    let unknown =
        ConsoleBindingId::from_bytes([0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99])
            .unwrap()
            .to_text();
    for bad in [unknown.as_str(), "cb_not-an-id"] {
        let (s, body) = unregister(&c, 0, bad);
        assert_eq!(s, 404, "{bad}: {body}");
        assert!(json(&body).get("detail_code").is_none(), "{bad}: concealed");
    }
    let (s, body) = local_raw(
        &c,
        0,
        format!(
            "DELETE {CONSOLE_BINDINGS_PATH}/{id} HTTP/1.1\r\nhost: localhost\r\ncontent-length: 2\r\n\r\n{{}}"
        ),
    );
    assert_eq!(
        (s, detail(&body).as_str()),
        (400, "ERR_MALFORMED_MESSAGE"),
        "{body}"
    );
    assert_eq!(frames(&c).len(), before, "nothing journalled");
    assert_eq!(last_binding(&c).state, BindingState::Active);
    assert!(
        console_host(&c).channel_probe().is_some(),
        "the channel task still runs"
    );

    let (s, body) = unregister(&c, 0, &id);
    assert_eq!(s, 204, "{body}");
    assert_eq!(last_binding(&c).state, BindingState::Removed);
}

/// DENY: a pending binding (registered, not yet redeemed) is not removed here: 409 `ERR_OPERATION_NOT_CANCELLABLE`,
/// nothing journalled, the binding still pending. ALLOW: it blocks no register: a second register on the same card is
/// accepted (202) at the next generation, superseding it.
#[test]
fn a_pending_binding_is_refused_and_blocks_no_register() {
    let d = tmp("unbind-pending");
    let (c, admin, _) = card(&d.0, 63, true);
    let (v, _) = register_ok(&c, &admin, KEY);
    let id = v["binding_id"].as_str().unwrap().to_owned();
    let before = frames(&c).len();
    let (s, body) = unregister(&c, 0, &id);
    assert_eq!(
        (s, detail(&body).as_str()),
        (409, "ERR_OPERATION_NOT_CANCELLABLE"),
        "{body}"
    );
    assert_eq!(frames(&c).len(), before, "nothing journalled");
    assert_eq!(last_binding(&c).state, BindingState::Pending);
    let (v, _) = register_ok(&c, &admin, "ik_console_register_pending2");
    assert_eq!(v["binding_generation"], "2");
}
