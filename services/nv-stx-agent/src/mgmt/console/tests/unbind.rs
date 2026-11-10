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
/// audit record carrying action 14 (`system.console_bindings.delete`), the node-root actor, the request ID and the
/// details' unregister form (initiator local, `from_state` 1, the credential generation, no claim); the binding's
/// channel task ends; and the same register for the new console is then accepted (202) at generation 2. A second
/// unregister is 204 with no state batch and one audit-only record marked `unchanged` (SEAM-13's no-op rule).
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
    // the same record read back from the journal's files by the recovery scan, not the store's memory
    let mut logs: Vec<PathBuf> = std::fs::read_dir(jdir(&d.0))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("log-") && n.ends_with(".nvj"))
        })
        .collect();
    logs.sort();
    let bytes: Vec<Vec<u8>> = logs.iter().map(|p| std::fs::read(p).unwrap()).collect();
    let refs: Vec<&[u8]> = bytes.iter().map(Vec::as_slice).collect();
    let on_disk = nv_stx_journal::recover::scan(&refs)
        .frames
        .iter()
        .filter(|f| f.record_type == BINDING_RECORD_TYPE)
        .map(|f| binding::decode_binding(&f.payload, f.payload_version).unwrap())
        .rfind(|b| b.binding_id == active.binding_id)
        .unwrap();
    assert_eq!(
        on_disk, removed,
        "the durable record is the removed binding"
    );
    assert_eq!(console_host(&c).floor(), 1, "g stays in the floor");
    let credential_generation = active.established.as_ref().unwrap().credential_generation;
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
    // the unregister form (SEAM-23 §3.25, SEAM-13): the local initiator, the state it left, the credential generation,
    // and no claim (the unregister cancels none)
    assert_eq!(det.binding_generation, 1);
    assert_eq!(
        (
            det.claim_id.len(),
            det.cause,
            det.initiator,
            det.from_state,
            det.credential_generation,
            det.unchanged
        ),
        (0, 0, 1, 1, credential_generation, false),
        "{det:?}"
    );
    assert!(
        console_host(&c).channel_probe().is_none(),
        "the channel task ended"
    );
    let (s, view) = get_view(&c, Some(&admin), &id);
    assert_eq!(s, 200, "{view}");
    assert_eq!(json(&view)["state"], "removed");
    assert_eq!(json(&view)["channel"], "disabled");

    // the no-op (SEAM-13 §3.3 item 8): a second unregister answers 204, writes no state batch and one J1 audit-only
    // con.binding.removed with unchanged = true at the current state and generations
    let n = frames(&c).len();
    let (s, body) = unregister(&c, 0, &id);
    assert_eq!(s, 204, "{body}");
    let fs = frames(&c);
    assert_eq!(
        fs[n..].iter().map(|f| f.0).collect::<Vec<_>>(),
        vec![AUDIT_RECORD],
        "one audit-only record, no 0x8021"
    );
    assert_eq!(last_binding(&c), removed, "the binding is unchanged");
    let again = {
        let j = c.journal.lock().unwrap();
        decode_audit(&j.frames()[n].payload).unwrap()
    };
    let e = again.event();
    assert_eq!((e.kind_code, e.action), (CON_BINDING_REMOVED, 14));
    assert_eq!(e.request_id.len(), 16);
    let Some(Details::ConBindingRemoved(det)) = e.details.as_ref().and_then(|d| d.details.clone())
    else {
        panic!("the no-op's details");
    };
    assert_eq!(
        (
            det.binding_generation,
            det.initiator,
            det.from_state,
            det.credential_generation,
            det.unchanged
        ),
        (1, 1, 4, credential_generation, true),
        "{det:?}"
    );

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

/// Appends `b`'s `0x8021` frame alone (harness: a state no writer produces yet, or the way back from it).
fn seed(c: &Card, b: &ConsoleBinding) {
    let bytes = binding::encode_binding(b).unwrap();
    c.journal
        .lock()
        .unwrap()
        .store
        .append_batch(&[(BINDING_RECORD_TYPE, PAYLOAD_VERSION, bytes)])
        .unwrap();
}

/// SEAM-13 §3.3 item 8: the local unregister is a teardown (`BatchClass::Recovery`), so a card whose audit share is
/// at `mutation-floor` can still leave its console. DENY (the paired control, at the same tier): the same batch in the
/// `LocalOnly` class, and an ordinary one, are refused `AuditReserveFull`. ALLOW: node-root's unregister answers 204
/// and commits its one batch [`0x8021` `removed`, J1 `con.binding.removed`]; the no-op after it still writes its
/// audit-only `unchanged` record, which the floor admits (SEAM-18 §3.9: an audit-only event passes `mutation-floor`).
#[test]
fn the_unregister_is_a_teardown_and_passes_the_mutation_floor() {
    use crate::journal::store::LocalOnlyMutation;
    let d = tmp("unbind-floor");
    let (c, id, _admin) = active_card(&d.0, 64, "unbind-floor");
    let active = last_binding(&c);
    {
        // harness: 60,000-byte audit frames take the audit share to mutation-floor (the first ordinary refusal)
        let mut j = c.journal.lock().unwrap();
        let mut n = 0;
        loop {
            match j.store.append_batch(&[(AUDIT_RECORD, 1, vec![0; 60_000])]) {
                Ok(_) => n += 1,
                Err(PersistError::AuditReserveFull) => break,
                Err(e) => panic!("harness: {e}"),
            }
            assert!(n < 400, "harness: the floor was never reached");
        }
        let removed = binding::encode_binding(&ConsoleBinding {
            state: BindingState::Removed,
            reservation: None,
            ..active.clone()
        })
        .unwrap();
        let batch = [
            (BINDING_RECORD_TYPE, PAYLOAD_VERSION, removed),
            (AUDIT_RECORD, 1, vec![0; 64]),
        ];
        assert!(
            matches!(
                j.store.append::<LocalOnlyMutation>(&batch),
                Err(PersistError::AuditReserveFull)
            ),
            "DENY: the LocalOnly class is refused at mutation-floor"
        );
        assert!(
            matches!(
                j.store.append_batch(&batch),
                Err(PersistError::AuditReserveFull)
            ),
            "DENY: an ordinary batch is refused at mutation-floor"
        );
    }
    let before = frames(&c).len();
    assert_eq!(last_binding(&c).state, BindingState::Active);
    let (s, body) = unregister(&c, 0, &id);
    assert_eq!(s, 204, "ALLOW at mutation-floor: {body}");
    assert_eq!(
        frames(&c)[before..].iter().map(|f| f.0).collect::<Vec<_>>(),
        vec![BINDING_RECORD_TYPE, AUDIT_RECORD]
    );
    assert_eq!(last_binding(&c).state, BindingState::Removed);
    let n = frames(&c).len();
    let (s, body) = unregister(&c, 0, &id);
    assert_eq!(s, 204, "{body}");
    assert_eq!(
        frames(&c)[n..].iter().map(|f| f.0).collect::<Vec<_>>(),
        vec![AUDIT_RECORD],
        "the no-op's unchanged record passes mutation-floor"
    );
}

/// SEAM-13's no-op rule: a failed audit write never changes the answer. With every append refused, an unregister of a
/// removed binding still answers 204 and writes nothing (DENY of the write); the paired ALLOW on the same card, appends
/// restored, writes the one `unchanged` record.
#[test]
fn a_failed_unchanged_record_never_changes_the_no_op_answer() {
    let d = tmp("unbind-noop-fail");
    let (c, id, _admin) = active_card(&d.0, 65, "unbind-noop-fail");
    assert_eq!(unregister(&c, 0, &id).0, 204);
    c.journal.lock().unwrap().force_read_only = true;
    let n = frames(&c).len();
    let (s, body) = unregister(&c, 0, &id);
    assert_eq!(s, 204, "the answer stands: {body}");
    assert_eq!(frames(&c).len(), n, "nothing written");
    c.journal.lock().unwrap().force_read_only = false;
    let (s, body) = unregister(&c, 0, &id);
    assert_eq!(s, 204, "{body}");
    assert_eq!(
        frames(&c)[n..].iter().map(|f| f.0).collect::<Vec<_>>(),
        vec![AUDIT_RECORD]
    );
}

/// DENY (STOP, reported): a `transferring` binding is not removed here. SEAM-23 §3.5.2's `Transferring → Removed`
/// exit must cancel the pending transfer claim in the same batch, and console-claim-v1 has no cancelled state or cause
/// yet (SEAM-13 0.31, SEAM-23 0.5), so the unregister answers 409 `ERR_OPERATION_NOT_CANCELLABLE`, journals nothing and
/// leaves the binding `transferring`. No writer enters the state yet, so its frame is seeded. ALLOW (the pairing): the
/// same binding back at `active` is removed.
#[test]
fn a_transferring_binding_is_refused_and_journals_nothing() {
    let d = tmp("unbind-xfer");
    let (c, id, _admin) = active_card(&d.0, 66, "unbind-xfer");
    let active = last_binding(&c);
    seed(
        &c,
        &ConsoleBinding {
            state: BindingState::Transferring,
            ..active.clone()
        },
    );
    let before = frames(&c).len();
    let (s, body) = unregister(&c, 0, &id);
    assert_eq!(
        (s, detail(&body).as_str()),
        (409, "ERR_OPERATION_NOT_CANCELLABLE"),
        "{body}"
    );
    assert_eq!(frames(&c).len(), before, "nothing journalled");
    assert_eq!(last_binding(&c).state, BindingState::Transferring);

    seed(&c, &active);
    let (s, body) = unregister(&c, 0, &id);
    assert_eq!(s, 204, "{body}");
    assert_eq!(last_binding(&c).state, BindingState::Removed);
}

/// PRESERVE across a restart: a console store reopened over the journal, as a restarted agent opens and resumes it,
/// dials no channel for the removed binding and the renewal store re-reads no target for it, so nothing acts under its
/// credential again. The paired control: before the unregister the same reopen dials the active binding and the
/// renewal store reads its target.
#[test]
fn a_removed_binding_stays_removed_across_a_restart() {
    use crate::mgmt::console::renew::RenewStore;
    let d = tmp("unbind-restart");
    let (c, id, admin) = active_card(&d.0, 67, "unbind-restart");
    let active = last_binding(&c);
    let restart = || {
        let dynj: Arc<Mutex<dyn Journal>> = c.journal.clone();
        let h = Arc::new(
            open_console(
                &dynj,
                &c.keys,
                Arc::new(FixedEpoch(KEY_EPOCH)),
                WALL_MS,
                QUIET,
            )
            .unwrap(),
        );
        h.resume();
        let renew = RenewStore::new(
            dynj,
            Arc::clone(&c.keys),
            std::time::Instant::now(),
            WALL_MS,
        );
        (h, renew)
    };
    let (h, renew) = restart();
    assert_eq!(
        h.channel_probe().map(|p| p.0),
        Some(active.binding_id),
        "control: the active binding dials at start"
    );
    assert!(renew.current(active.binding_id).is_some(), "control");
    drop(h);

    assert_eq!(unregister(&c, 0, &id).0, 204);
    let (h, renew) = restart();
    assert!(
        h.channel_probe().is_none(),
        "no channel for a removed binding"
    );
    assert!(renew.current(active.binding_id).is_none());
    assert_eq!(last_binding(&c).state, BindingState::Removed);
    let (s, view) = get_view(&c, Some(&admin), &id);
    assert_eq!((s, json(&view)["state"].as_str()), (200, Some("removed")));
}
