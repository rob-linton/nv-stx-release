//! S5.16 task 5: the card-local console credential revoke, `POST
//! /v1/system/console-bindings/{binding_id}/credentials/revoke` (SEAM-17 §3.17.2 "Revoke credential", SEAM-23 §3.6.2), a
//! `LocalOnly` registry row served only to node-root on `agent.mgmt.local`, and the card's one console-revocation
//! handler `con.binding.console_revoked` ([`RenewStore::console_revoked`]) against the journal. Every DENY asserts the
//! journal and is paired with an ALLOW on the same card. The console-initiated half end to end, against the real
//! console, is `real_console_e2e::a_console_revoke_ends_the_redials_and_records_revoked`; the close classifier is
//! `console_channel::tests::only_a_console_credential_revocation_ends_the_redials`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::num::NonZeroU64;
use std::time::Duration;

use nv_stx_console_proto::envelope::{
    BodyDescriptor, ChannelOp, ChannelRequest, DELEGATION_UPDATE_OP, DelegationUpdate,
};
use nv_stx_console_proto::hello::ModeCode;
use nv_stx_errors::{ErrorCode, con};
use nv_stx_telemetry::audit::kinds::CON_BINDING_REVOKED;
use nv_stx_telemetry::audit::proto::StreamKind;
use nv_stx_telemetry::audit::proto::actor::Actor as ActorForm;
use nv_stx_types::id::RequestId;

use super::redeem::{console_host, fast_card, last_binding, register_ok, settled, wait_for};
use super::*;
use crate::mgmt::console::delegation::{ConsoleOp, SessionAuth};
use crate::mgmt::console::renew::{ConsoleRevoked, RenewStore};
use crate::mgmt::console_double::{Redeem, Tweak};

/// One raw request on `agent.mgmt.local` from a peer of `uid`: the status and the body.
fn local_raw(c: &Card, uid: u32, request: String) -> (u16, String) {
    let h = Arc::clone(&c.host);
    let (status, _, body) = rt().block_on(exchange(request.as_bytes(), move |mut s| async move {
        local::respond(&mut s, uid, &h).await;
    }));
    (status, body)
}

/// The revoke of `id` from a peer of `uid`, as `nv-stxctl console revoke` sends it.
fn revoke(c: &Card, uid: u32, id: &str) -> (u16, String) {
    local_raw(
        c,
        uid,
        format!(
            "POST {CONSOLE_BINDINGS_PATH}/{id}/credentials/revoke HTTP/1.1\r\nhost: localhost\r\n\
             content-length: 0\r\nconnection: close\r\n\r\n"
        ),
    )
}

/// The same-MK re-authorization of `id` (`nv-stxctl console renew`), from node-root.
fn renew(c: &Card, id: &str) -> (u16, String) {
    local_raw(
        c,
        0,
        format!(
            "POST {CONSOLE_BINDINGS_PATH}/{id}/credentials/renew HTTP/1.1\r\nhost: localhost\r\n\
             content-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{{}}"
        ),
    )
}

/// A claimed card whose first binding is active at credential generation 1 (redeemed on the double), with its
/// binding ID.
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

/// Appends `b`'s `0x8021` frame alone (harness: a state no card writer produces, or a forged held record).
fn seed(c: &Card, b: &ConsoleBinding) {
    let bytes = binding::encode_binding(b).unwrap();
    c.journal
        .lock()
        .unwrap()
        .store
        .append_batch(&[(BINDING_RECORD_TYPE, PAYLOAD_VERSION, bytes)])
        .unwrap();
}

/// A `con.delegation.update` request to `node` at credential generation `cg` and the binding's revision `rev`, request
/// ID byte `id` (the §3.12 checks run on it; nothing here dispatches it).
fn request_at(node: NodeId, cg: u64, rev: u64, id: u8) -> ChannelRequest {
    let body = DelegationUpdate {
        approval: vec![ActionGroup::Observe],
        proposed_revision: NonZeroU64::new(rev + 1).unwrap(),
        critical_keys: Vec::new(),
    };
    ChannelRequest {
        request_id: RequestId::from_bytes([id; 16]).unwrap(),
        seq: NonZeroU64::new(u64::from(id)).unwrap(),
        target: node,
        binding_generation: NonZeroU64::MIN,
        credential_generation: NonZeroU64::new(cg).unwrap(),
        delegation_revision: rev,
        action_group: ActionGroup::Observe,
        op: ChannelOp::Named(DELEGATION_UPDATE_OP.to_owned()),
        operation_key: Some(format!("con-delegation-{id:032x}")),
        expected_revision: None,
        headers: Vec::new(),
        ttl_ms: 30_000,
        dev: None,
        body: BodyDescriptor::Inline(body.encode().unwrap()),
        critical_keys: Vec::new(),
    }
}

/// The §3.12 checks of a session over binding `b` on `node` for a request at the session's own generations.
fn authorize_own(b: &ConsoleBinding, node: NodeId, id: u8) -> Result<ConsoleOp, ErrorCode> {
    let t = channel_target(b, node, 0).expect("a channel target");
    let req = request_at(
        node,
        t.credential_generation.get(),
        t.delegation_revision,
        id,
    );
    let now = tokio::time::Instant::now();
    SessionAuth::new(&t, false).authorize(&req, now, now, (ModeCode::Production, 1))
}

/// CT-CON-16 / INV-CON-16, the card half (the brief's case): the node administrator revokes the console credential on
/// the card with the console offline (the double answers nothing for ten minutes and receives no request).
///
/// DENY: node-root's revoke answers 200 at once with the view (`revoked`) after exactly one batch [`0x8021` `revoked`,
/// J1 `con.binding.revoked`]: key 21 = the credential generation and every other key kept; the audit record is the
/// node-stream kind with action 13, the node-root actor and the request ID; the channel task ends. A request at the
/// revoked generation is then refused `CON_CREDENTIAL_REVOKED` by the §3.12 checks with nothing journalled. A second
/// revoke is a no-op: 200, the journal unchanged.
///
/// ALLOW: a non-root peer is refused 403 `MGT_LOCAL_ONLY_OPERATION` with nothing journalled (the gate the legitimate
/// root caller passes); and after a local re-authorization (`console renew`, generation 2) the binding is active again
/// with key 21 kept at 1, a request at generation 2 is served by the same checks, and generation 1 stays refused.
#[test]
fn ct_con_16_a_card_local_revoke_raises_the_floor_and_refuses_the_revoked_generation_offline() {
    const LAST: u8 = 0xa1;
    let d = tmp("revoke-local");
    let (c, id) = active_card(&d.0, LAST, "revoke-local");
    let active = last_binding(&c);
    let cg = active.established.as_ref().unwrap().credential_generation;
    assert_eq!(cg, 1);
    assert_eq!(
        console_host(&c).channel_probe().map(|p| p.0),
        Some(active.binding_id),
        "the active binding's channel task"
    );
    // the console offline: it holds every request for ten minutes; the revoke must not wait on it
    c.double.set_delay(Duration::from_secs(600));
    let sent = c.double.requests().len();

    // ALLOW half of the gate: a non-root peer is refused before the handler
    let before = frames(&c).len();
    let (s, body) = revoke(&c, 1000, &id);
    assert_eq!(
        (s, detail(&body).as_str()),
        (403, "MGT_LOCAL_ONLY_OPERATION"),
        "{body}"
    );
    assert_eq!(frames(&c).len(), before, "nothing journalled");
    assert_eq!(last_binding(&c), active);

    // DENY: node-root's revoke, offline
    let started = std::time::Instant::now();
    let (s, body) = revoke(&c, 0, &id);
    assert_eq!(s, 200, "{body}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the revoke waited {:?}",
        started.elapsed()
    );
    let view = json(&body);
    assert_eq!(view["state"], "revoked", "{view}");
    assert_eq!(view["credential_generation"], "1", "{view}");
    let fs = frames(&c);
    assert_eq!(
        fs[before..].iter().map(|f| f.0).collect::<Vec<_>>(),
        vec![BINDING_RECORD_TYPE, AUDIT_RECORD],
        "one batch"
    );
    assert_eq!(fs[before].1 & FLAG_BATCH_START, FLAG_BATCH_START);
    assert_eq!(fs[before + 1].1 & FLAG_BATCH_END, FLAG_BATCH_END);
    let revoked = last_binding(&c);
    assert_eq!(revoked.state, BindingState::Revoked);
    assert_eq!(revoked.revoked_credential_floor, Some(cg), "key 21");
    assert_eq!(
        ConsoleBinding {
            state: BindingState::Active,
            revoked_credential_floor: None,
            ..revoked.clone()
        },
        active,
        "only keys 14 and 21 changed"
    );
    let ev = {
        let j = c.journal.lock().unwrap();
        decode_audit(&j.frames()[before + 1].payload).unwrap()
    };
    let e = ev.event();
    assert_eq!(e.kind_code, CON_BINDING_REVOKED);
    assert_eq!(e.action, 13, "system.console_bindings.revoke");
    assert_eq!(
        e.stream.as_ref().unwrap().stream_kind,
        StreamKind::J1 as i32
    );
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
    assert!(
        console_host(&c).channel_probe().is_none(),
        "the channel task is ended"
    );
    assert_eq!(
        c.double.requests().len(),
        sent,
        "nothing sent to the console"
    );

    // DENY: a request at the revoked generation is refused before dispatch, nothing journalled
    let n = frames(&c).len();
    assert_eq!(
        authorize_own(&revoked, node(LAST), 1).err(),
        Some(con::CON_CREDENTIAL_REVOKED)
    );
    assert_eq!(frames(&c).len(), n, "nothing journalled");

    // DENY: a second revoke is a no-op
    let (s, body) = revoke(&c, 0, &id);
    assert_eq!(s, 200, "{body}");
    assert_eq!(json(&body)["state"], "revoked");
    assert_eq!(frames(&c).len(), n, "the journal is unchanged");
    assert_eq!(last_binding(&c), revoked);

    // ALLOW: a local re-authorization at generation 2 (the console back) is served; the floor is kept
    c.double.set_delay(Duration::ZERO);
    c.double.queue_redeem(Redeem::Approve(Tweak::Good));
    let (s, body) = renew(&c, &id);
    assert_eq!(s, 202, "{body}");
    wait_for("the re-authorization", || {
        let b = last_binding(&c);
        b.state == BindingState::Active
            && b.established.as_ref().unwrap().credential_generation == 2
    });
    let back = last_binding(&c);
    assert_eq!(
        (back.binding_id, back.binding_generation),
        (active.binding_id, 1)
    );
    assert_eq!(back.revoked_credential_floor, Some(1), "key 21 kept");
    assert!(
        matches!(
            authorize_own(&back, node(LAST), 2),
            Ok(ConsoleOp::DelegationUpdate(_))
        ),
        "generation 2 is served"
    );
    let mut old = back.clone();
    old.established.as_mut().unwrap().credential_generation = 1;
    assert_eq!(
        authorize_own(&old, node(LAST), 3).err(),
        Some(con::CON_CREDENTIAL_REVOKED),
        "generation 1 stays refused"
    );
}

/// SEAM-23 §3.5.2, §3.7.1. DENY, each with nothing journalled: a pending binding (no credential), a transferring one
/// (its exit must cancel the pending transfer claim in the same batch, and the card has no transfer writer yet) and a
/// removed one answer 409 `ERR_OPERATION_NOT_CANCELLABLE`; an unknown and a malformed ID are the concealed 404. ALLOW:
/// the defence edge Revoked → Revoked on a forged held record whose key 21 is below its credential generation raises
/// key 21 to exactly that generation in one batch and changes nothing else; the next revoke is a no-op.
#[test]
fn a_revoke_of_a_pending_transferring_or_removed_binding_is_refused_and_journals_nothing() {
    let d = tmp("revoke-states");
    let (c, id) = active_card(&d.0, 0xa2, "revoke-states");
    let active = last_binding(&c);
    let refused = |what: &str, b: &ConsoleBinding| {
        seed(&c, b);
        let before = frames(&c).len();
        let (s, body) = revoke(&c, 0, &id);
        assert_eq!(
            (s, detail(&body).as_str()),
            (409, "ERR_OPERATION_NOT_CANCELLABLE"),
            "{what}: {body}"
        );
        assert_eq!(frames(&c).len(), before, "{what}: nothing journalled");
        assert_eq!(last_binding(&c), *b, "{what}: unchanged");
    };
    refused(
        "transferring",
        &ConsoleBinding {
            state: BindingState::Transferring,
            ..active.clone()
        },
    );
    refused(
        "removed",
        &ConsoleBinding {
            state: BindingState::Removed,
            ..active.clone()
        },
    );
    let before = frames(&c).len();
    for bad in ["cb_00000000000000000000000077", "cb_x"] {
        let (s, body) = revoke(&c, 0, bad);
        assert_eq!(s, 404, "{bad}: {body}");
    }
    assert_eq!(frames(&c).len(), before, "nothing journalled");

    // ALLOW: the defence edge on a forged held record (key 21 below the credential generation)
    let mut forged = ConsoleBinding {
        state: BindingState::Revoked,
        revoked_credential_floor: Some(1),
        ..active.clone()
    };
    forged.established.as_mut().unwrap().credential_generation = 3;
    seed(&c, &forged);
    let before = frames(&c).len();
    let (s, body) = revoke(&c, 0, &id);
    assert_eq!(s, 200, "{body}");
    assert_eq!(
        frames(&c)[before..].iter().map(|f| f.0).collect::<Vec<_>>(),
        vec![BINDING_RECORD_TYPE, AUDIT_RECORD]
    );
    assert_eq!(
        last_binding(&c),
        ConsoleBinding {
            revoked_credential_floor: Some(3),
            ..forged.clone()
        },
        "only key 21, raised to exactly the credential generation"
    );
    let n = frames(&c).len();
    assert_eq!(revoke(&c, 0, &id).0, 200);
    assert_eq!(frames(&c).len(), n, "then a no-op");

    // DENY: a pending binding (a fresh register on another card) holds no credential to revoke
    let d2 = tmp("revoke-pending");
    let (p, admin, _) = card(&d2.0, 0xa3, true);
    let (v, _) = register_ok(&p, &admin, KEY);
    let pid = v["binding_id"].as_str().unwrap().to_owned();
    let before = frames(&p).len();
    let (s, body) = revoke(&p, 0, &pid);
    assert_eq!(
        (s, detail(&body).as_str()),
        (409, "ERR_OPERATION_NOT_CANCELLABLE"),
        "pending: {body}"
    );
    assert_eq!(frames(&p).len(), before, "pending: nothing journalled");
    assert_eq!(last_binding(&p).state, BindingState::Pending);
}

/// SEAM-23 §3.6.2 (0.5), the handler `con.binding.console_revoked` on the card's journal. DENY (nothing journalled, the
/// channel backs off): a notice for another credential generation than the binding's current one (the renewal overlap)
/// and one for a binding that is not active (another binding's late notice). ALLOW: a notice at the session's own
/// current generation journals one batch [`0x8021` `revoked` with key 21 = that generation, J1 `con.binding.revoked`
/// with the system agent as the actor and action 13]; a repeat finds the binding no longer active and writes nothing.
#[test]
fn the_console_revocation_handler_acts_only_on_the_current_generation_of_an_active_binding() {
    let d = tmp("revoke-handler");
    let (c, _id) = active_card(&d.0, 0xa4, "revoke-handler");
    let active = last_binding(&c);
    let dynj: Arc<Mutex<dyn Journal>> = c.journal.clone();
    let store = RenewStore::new(dynj, c.keys.clone(), std::time::Instant::now(), WALL_MS);
    let g = |n: u64| NonZeroU64::new(n).unwrap();

    let before = frames(&c).len();
    assert_eq!(
        store.console_revoked(active.binding_id, g(2)),
        ConsoleRevoked::OtherGeneration,
        "a later generation than the current one"
    );
    let other = ConsoleBindingId::from_bytes([0x77; 16]).unwrap();
    assert_eq!(
        store.console_revoked(other, g(1)),
        ConsoleRevoked::NotActive
    );
    assert_eq!(frames(&c).len(), before, "nothing journalled");
    assert_eq!(last_binding(&c), active);

    assert_eq!(
        store.console_revoked(active.binding_id, g(1)),
        ConsoleRevoked::Revoked
    );
    let fs = frames(&c);
    assert_eq!(
        fs[before..].iter().map(|f| f.0).collect::<Vec<_>>(),
        vec![BINDING_RECORD_TYPE, AUDIT_RECORD],
        "one batch"
    );
    assert_eq!(
        last_binding(&c),
        ConsoleBinding {
            state: BindingState::Revoked,
            revoked_credential_floor: Some(1),
            ..active.clone()
        }
    );
    let ev = {
        let j = c.journal.lock().unwrap();
        decode_audit(&j.frames()[before + 1].payload).unwrap()
    };
    let e = ev.event();
    assert_eq!((e.kind_code, e.action), (CON_BINDING_REVOKED, 13));
    assert!(
        matches!(
            e.actor.as_ref().and_then(|a| a.actor.as_ref()),
            Some(ActorForm::System(_))
        ),
        "{:?}",
        e.actor
    );
    assert!(e.request_id.is_empty(), "no request");
    let n = frames(&c).len();
    assert_eq!(
        store.console_revoked(active.binding_id, g(1)),
        ConsoleRevoked::NotActive
    );
    assert_eq!(frames(&c).len(), n, "a repeat writes nothing");
}
