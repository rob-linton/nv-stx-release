//! S2.2 task 5d-a: `DELETE /v1/system/plugin-installations/{installation_id}` through the card's real console channel
//! (group `installations`, as the binding's delegate).
//!
//! - DENY: without the `installations` delegation (`CON_ACTION_NOT_DELEGATED`); with a `?teardown=` query (no
//!   delegable route takes one: `CON_ACTION_NOT_DELEGATED`); on another binding's installation (byte for byte an
//!   unknown or a malformed ID's concealed 404); without a key. Each journals nothing. (While enabled it was 409
//!   `EXT_INSTALLATION_ACTIVE` until S2.2 task 5d-b-3, plan A4, made an active installation removable.)
//! - ALLOW: the binding removes its own installation once disabled (200 `InstallationRemoved`, teardown `drain`), the
//!   record and the event are its delegate's, the same key replays, and its view says `removed`.
//! - S2.7 3e removal, a plugin installation the binding created over the channel: DENY another binding's removal of
//!   it (byte for byte an unknown or a malformed ID's concealed 404, nothing journalled); ALLOW its own binding's (prior
//!   `installed`, its withdrawal's operation (the SEAM-19 ruling of 20 November 2026), the delegate's record and event,
//!   the replay, the view `removed`).

use nv_stx_mgmt_api::installation::{InstallationRemoved, STATE_REASON_RELEASE_KEPT};
use nv_stx_telemetry::audit::proto::actor::Actor;

use super::*;

const RM_KEY: &str = "ik_chan_install_remove_1";

impl ConsoleEnd {
    /// `DELETE …/{id}` in `group` under `key`, with `query` as the request's query.
    async fn remove_installation(
        &mut self,
        id: &str,
        key: Option<&str>,
        group: ActionGroup,
        query: Option<&str>,
    ) -> ChannelResponse {
        let mut r = self.request(
            HttpMethod::Delete,
            format!("{INSTALLATIONS_PATH}/{id}"),
            group,
            key,
            None,
            Vec::new(),
        );
        if let ChannelOp::Http { query: q, .. } = &mut r.op {
            *q = query.map(str::to_owned);
        }
        self.ask(r).await
    }
}

/// The `ext.installation.removed` events' (action, actor principal), in order.
fn removed_actors(h: &Arc<ClaimHost>) -> Vec<(u32, Vec<u8>)> {
    journal_frames(h)
        .iter()
        .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
        .filter_map(|f| {
            let ev = nv_stx_telemetry::audit::decode(&f.payload).unwrap();
            let e = ev.event();
            match e.details.as_ref().and_then(|d| d.details.as_ref()) {
                Some(Details::ExtInstallationRemoved(_)) => {
                    match e.actor.as_ref().and_then(|a| a.actor.as_ref()) {
                        Some(Actor::Principal(p)) => Some((e.action, p.principal_id.clone())),
                        other => panic!("{other:?}"),
                    }
                }
                _ => None,
            }
        })
        .collect()
}

/// SEAM-23 §3.12 step 10, SEAM-17 INV-MGT-09, nv-stx6's 5d-a rulings (module doc).
#[test]
fn a_binding_removes_only_its_own_disabled_installation() {
    let d = tmp("chan-install-remove");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let helper = FakeHelper::start(&d.0, executes);
    let (id, _) = bound_install(&h, &d.0, BINDING);
    drop(helper);
    let before = journal_frames(&h).len();
    // DENY: no installations delegation; a query
    let i = id.clone();
    let out = session(
        &h,
        &d.0,
        BINDING,
        &[ActionGroup::Observe],
        |mut c| async move {
            let r = c
                .remove_installation(&i, Some(RM_KEY), ActionGroup::Installations, None)
                .await;
            (c, r)
        },
    );
    refused(&out, con::CON_ACTION_NOT_DELEGATED);
    // the SEAM-23 owner's ruling: over the channel a removal is drain-only, so `?teardown=cancel` is refused at card
    // check 6 (no delegable route takes a query) and nothing is removed
    let latest = installs(&h).last().cloned().unwrap();
    let i = id.clone();
    let out = session(
        &h,
        &d.0,
        BINDING,
        &[ActionGroup::Installations],
        |mut c| async move {
            let r = c
                .remove_installation(
                    &i,
                    Some(RM_KEY),
                    ActionGroup::Installations,
                    Some("teardown=cancel"),
                )
                .await;
            (c, r)
        },
    );
    refused(&out, con::CON_ACTION_NOT_DELEGATED);
    assert_eq!(journal_frames(&h).len(), before, "no new journal frame");
    assert!(removed_actors(&h).is_empty(), "no removal audit");
    let still = installs(&h).last().cloned().unwrap();
    assert_eq!(still.installation_id.to_text(), id, "still present");
    assert_eq!(still, latest, "the same record and state");
    assert_ne!(still.state, InstallationState::Removed);
    assert!(still.removal.is_none());
    // DENY: another binding's installation, an unknown and a malformed ID
    let (i, unknown) = (
        id.clone(),
        InstallationId::from_bytes([0x5e; 16]).unwrap().to_text(),
    );
    let out = session(
        &h,
        &d.0,
        OTHER,
        &[ActionGroup::Installations],
        |mut c| async move {
            let mut out = Vec::new();
            for t in [i, unknown, "in_not-an-id".to_owned()] {
                out.push(
                    c.remove_installation(&t, Some(RM_KEY), ActionGroup::Installations, None)
                        .await,
                );
            }
            (c, out)
        },
    );
    same_bytes(&out[0], &out[1]);
    same_bytes(&out[0], &out[2]);
    assert_eq!(journal_frames(&h).len(), before);
    // BINDING: no key, then disabled: removed, replayed, viewed (S2.2 task 5d-b-3, plan A4: an enabled active
    // installation is removable too, no longer 409; revoke.rs's a_delete_of_* tests cover it)
    let i = id.clone();
    let groups = [ActionGroup::Observe, ActionGroup::Installations];
    let (out, journalled) = {
        let h2 = Arc::clone(&h);
        session(&h, &d.0, BINDING, &groups, |mut c| async move {
            let mut out = Vec::new();
            out.push(
                c.remove_installation(&i, None, ActionGroup::Installations, None)
                    .await,
            );
            let journalled = journal_frames(&h2).len();
            let tag = etag_of(&c.view(&i, ActionGroup::Observe).await);
            let r = c
                .set_state(
                    &i,
                    "disabled",
                    "ik_chan_install_disable_1",
                    ActionGroup::Installations,
                    tag.as_deref(),
                )
                .await;
            assert_eq!(r.http_status, 202, "{r:?}");
            for _ in 0..2 {
                out.push(
                    c.remove_installation(&i, Some(RM_KEY), ActionGroup::Installations, None)
                        .await,
                );
            }
            out.push(c.view(&i, ActionGroup::Observe).await);
            (c, (out, journalled))
        })
    };
    assert_eq!(journalled, before, "the refusals journal nothing");
    refused(&out[0], err::ERR_IDEMPOTENCY_KEY_REQUIRED);
    for r in &out[1..3] {
        assert_eq!((r.http_status, code(r)), (200, None), "{r:?}");
    }
    let a: InstallationRemoved = serde_json::from_slice(out[1].body.bytes()).unwrap();
    assert_eq!(
        (
            a.installation_id.to_text(),
            a.state.as_str(),
            a.prior_state.as_str(),
            a.teardown.as_str(),
            a.state_reason.as_str()
        ),
        (
            id.clone(),
            "removed",
            "active",
            "drain",
            STATE_REASON_RELEASE_KEPT
        )
    );
    assert_eq!(out[1].body.bytes(), out[2].body.bytes());
    assert!(
        out[2]
            .headers
            .iter()
            .any(|(h, v)| *h == ResponseHeader::IdempotentReplayed && v == "true")
    );
    let v: InstallationView = serde_json::from_slice(out[3].body.bytes()).unwrap();
    assert_eq!(
        (v.state.as_str(), v.desired_state.as_str()),
        ("removed", "removed")
    );
    let delegate = delegate_principal(ConsoleBindingId::from_bytes(BINDING).unwrap()).unwrap();
    let last = installs(&h).last().cloned().unwrap();
    assert_eq!(
        (last.state, last.removal.map(|m| (m.by, m.key))),
        (
            InstallationState::Removed,
            Some((delegate, RM_KEY.to_owned()))
        )
    );
    assert_eq!(removed_actors(&h), vec![(76, delegate.as_bytes().to_vec())]);
}

/// The console's plugin-form `InstallationCreate` (no `target_instance`; S2.7 3e B1) of the staged plugin release.
fn plugin_create_body() -> Vec<u8> {
    serde_json::to_vec(&InstallationCreate {
        release: InstallationRelease {
            artifact_digest: plugin(),
            package_id: None,
            release_id: None,
        },
        target_instance: None,
        expected_generation: DesiredGeneration::new(0),
        desired_state: DESIRED_ACTIVE.to_owned(),
        initial_config: None,
        resources: None,
    })
    .unwrap()
}

/// S2.7 3e removal over the channel (SEAM-17 INV-MGT-09; module doc). DENY: another binding's delegate removing a
/// plugin installation it did not create gets byte for byte the concealed 404 of an unknown and a malformed ID, with
/// nothing journalled. ALLOW: the creating binding's delegate removes it once its create settled (prior `installed`,
/// teardown `drain`; the last live installation of its release, so with its withdrawal's operation, the SEAM-19 ruling
/// of 20 November 2026), the record and the event are that delegate's, the same key replays, and the view says
/// `removed` with the release kept; the withdrawal settles once the helper answers.
#[test]
fn a_binding_removes_only_its_own_settled_plugin_installation() {
    let d = tmp("chan-plugin-remove");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let helper = FakeHelper::start(&d.0, executes);
    let groups = [ActionGroup::Observe, ActionGroup::Installations];
    let id = session(&h, &d.0, BINDING, &groups, |mut c| async move {
        let r = c.request(
            HttpMethod::Post,
            INSTALLATIONS_PATH.to_owned(),
            ActionGroup::Installations,
            Some("ik_chan_plugin_create_1"),
            None,
            plugin_create_body(),
        );
        let r = c.ask(r).await;
        assert_eq!((r.http_status, code(&r)), (201, None), "{r:?}");
        let a: InstallationAccepted = serde_json::from_slice(r.body.bytes()).unwrap();
        let op = c.settled(&a.operation.id.to_text()).await;
        assert_eq!(op.state, OperationState::Succeeded);
        (c, a.installation_id.to_text())
    });
    drop(helper);
    let before = journal_frames(&h).len();
    // DENY: another binding's delegate, an unknown and a malformed ID are one concealed 404
    let (i, unknown) = (
        id.clone(),
        InstallationId::from_bytes([0x5e; 16]).unwrap().to_text(),
    );
    let out = session(
        &h,
        &d.0,
        OTHER,
        &[ActionGroup::Installations],
        |mut c| async move {
            let mut out = Vec::new();
            for t in [i, unknown, "in_not-an-id".to_owned()] {
                out.push(
                    c.remove_installation(&t, Some(RM_KEY), ActionGroup::Installations, None)
                        .await,
                );
            }
            (c, out)
        },
    );
    same_bytes(&out[0], &out[1]);
    same_bytes(&out[0], &out[2]);
    assert_eq!(journal_frames(&h).len(), before);
    assert!(removed_actors(&h).is_empty(), "no removal audit");
    // ALLOW: the creating binding removes it, replays, and reads it removed
    let i = id.clone();
    let out = session(&h, &d.0, BINDING, &groups, |mut c| async move {
        let mut out = Vec::new();
        for _ in 0..2 {
            out.push(
                c.remove_installation(&i, Some(RM_KEY), ActionGroup::Installations, None)
                    .await,
            );
        }
        out.push(c.view(&i, ActionGroup::Observe).await);
        (c, out)
    });
    for r in &out[..2] {
        assert_eq!((r.http_status, code(r)), (200, None), "{r:?}");
    }
    let a: InstallationRemoved = serde_json::from_slice(out[0].body.bytes()).unwrap();
    assert_eq!(
        (
            a.installation_id.to_text(),
            a.prior_state.as_str(),
            a.teardown.as_str(),
            a.state_reason.as_str(),
            a.operation.as_ref().map(|o| (o.kind, o.state))
        ),
        (
            id.clone(),
            "installed",
            "drain",
            STATE_REASON_RELEASE_KEPT,
            // no helper answers yet (it was dropped after the create): the withdrawal is still running
            Some((OperationKind::PluginInstallation, OperationState::Running))
        )
    );
    assert_eq!(out[0].body.bytes(), out[1].body.bytes());
    assert!(
        out[1]
            .headers
            .iter()
            .any(|(h, v)| *h == ResponseHeader::IdempotentReplayed && v == "true")
    );
    let v: InstallationView = serde_json::from_slice(out[2].body.bytes()).unwrap();
    assert_eq!(
        (
            v.state.as_str(),
            v.desired_state.as_str(),
            v.state_reason.as_deref()
        ),
        ("removed", "removed", Some(STATE_REASON_RELEASE_KEPT))
    );
    // one batch: the record, the withdrawal's operation and the event, the delegate's
    assert_eq!(journal_frames(&h).len(), before + 3);
    let delegate = delegate_principal(ConsoleBindingId::from_bytes(BINDING).unwrap()).unwrap();
    let last = installs(&h).last().cloned().unwrap();
    assert_eq!(
        (last.state, last.removal.map(|m| (m.by, m.key, m.prior))),
        (
            InstallationState::Removed,
            Some((delegate, RM_KEY.to_owned(), InstallationState::Installed))
        )
    );
    assert_eq!(removed_actors(&h), vec![(76, delegate.as_bytes().to_vec())]);
    // the helper answers the queued WithdrawRelease: the removal's operation settles
    let helper = FakeHelper::start(&d.0, executes);
    let rm_op = a.operation.unwrap().id.to_text();
    assert_eq!(settled_op(&h, &rm_op).state, OperationState::Succeeded);
    assert_eq!(helper.verbs(), ["withdraw_release"]);
}
