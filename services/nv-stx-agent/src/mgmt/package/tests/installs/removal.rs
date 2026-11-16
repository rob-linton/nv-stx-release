//! S2.2 task 5d-a: `DELETE /v1/system/plugin-installations/{installation_id}[?teardown=drain|cancel]`
//! (`system.plugin_installations.delete`) on `agent.mgmt`, over a real packages store and host journal, after a create
//! the fake helper settles; and the two S2.2 task 5c fixes it shares a source with (a provider running from a release
//! pins its staged artifact; the supervisor start set leaves a removed instance out).
//!
//! - DENY, each journalling nothing: no session (401), the claim's restricted session (403), no key (400), a bad
//!   `teardown` (422 `MGT_FIELD_INVALID`), an unknown or malformed ID (the same concealed 404); an installation that is
//!   pending, or failed or revoked but with a provider session up from its release, is 409 `EXT_INSTALLATION_ACTIVE`
//!   (an active one is removed and its running provider drained since S2.2 task 5d-b-3: revoke.rs); a key reused for another installation or teardown is `ERR_IDEMPOTENCY_KEY_REUSED`; a
//!   key outside SEAM-17's bound is `ERR_IDEMPOTENCY_KEY_INVALID`; a removed installation is the concealed 404 to a new
//!   key and takes no PATCH.
//! - ALLOW: a disabled, a failed or a revoked installation is removed: 200 `InstallationRemoved`, one batch of the
//!   `0x8032` version-3 `removed` record (principal, key as received, teardown as given, release kept, no key 8: the
//!   view derives `desired_state: removed`) and `ext.installation.removed`
//!   (action 76; the installation, the artifact, the prior state and the teardown); the view says `removed` with
//!   `release_kept_reclaim_pending`; the same key replays the same body after a restart too; the artifact stays staged
//!   and its staged removal is then 204; the same digest installs again from the generation it had.
//! - S2.7 3e removal (nv-stx6's SEAM-16 ruling, mirroring the provider removal), a plugin installation. DENY, each
//!   journalling nothing: while its create is unsettled (`install_pending`) 409 `EXT_INSTALLATION_ACTIVE`; a second
//!   removal the concealed 404; the key under another teardown or installation, or the create's key,
//!   `ERR_IDEMPOTENCY_KEY_REUSED`; a failed `fdatasync` of the removal batch is never a 200. ALLOW: a settled
//!   `installed` one and a `failed` one are removed in one batch (the version-3 record with key 24 6 or 3, and
//!   `ext.installation.removed` with the same prior state; no operation, no drain, nothing queued); the view reads
//!   `removed` with `release_kept_reclaim_pending`, the installed count drops it, the same key replays, the same release
//!   is created again, and a restart still reads `removed`.

use nv_stx_config::installation_record::{DesiredState, Instance, Teardown};
use nv_stx_mgmt_api::installation::{
    InstallationRemoved, STATE_REASON_INSTALL_PENDING, STATE_REASON_RELEASE_KEPT,
};
use nv_stx_mgmt_api::package::STAGED_PATH;
use nv_stx_telemetry::audit::proto::{
    ExtInstallationRemoved, ExtTeardownMode, InstallStateCode, actor::Actor,
};
use nv_stx_types::id::InstallationId;

use super::updates::{append_record, desired, installed_with_op, patch, registry_action, view};
use super::*;
use crate::mgmt::providers::{CP023, ProviderSet, ProviderStatus, SupervisorConfig, run_set};
use nv_stx_config::bootstrap::Providers;
use nv_stx_config::provider_run::RunSource;

const RM_KEY: &str = "ik_install_remove_0001";

/// A provider set whose statuses are fixed, in `HOSTED` order (CP-023, CP-020), and that no supervisor writes while
/// the run set does not name the instance: the removals' "mapped" checks read it through the packages store. CP-006
/// (S4.22 S2a) and CP-005 (S4.18 B4) are always `not_installed` here.
fn fixed_providers(dir: &std::path::Path, statuses: [ProviderStatus; 2]) -> Arc<ProviderSet> {
    let dir = dir.to_path_buf();
    let [s23, s20] = statuses;
    let statuses = [
        s23,
        s20,
        ProviderStatus::not_installed(),
        ProviderStatus::not_installed(),
    ];
    Arc::new(
        ProviderSet::new(
            Providers::default(),
            Box::new(move |spec| SupervisorConfig::bed(&dir, 0, spec)),
        )
        .with_statuses(statuses),
    )
}

/// The run set of the store's host journal with node.toml's interim `[providers]` hosting only CP-023 (S2.2 task
/// 5d-a condition 2, the supervisor start set, is the run set's rule since 5d-b-1).
fn runs_cp023(p: &PackageHost) -> Option<RunSource> {
    let hosted = Providers {
        hosted: vec![CP023.instance.to_owned()],
    };
    run_set(&*p.journal.lock().unwrap(), &hosted)
        .unwrap()
        .get(CP023.instance)
        .copied()
}

/// `DELETE …/{target}` (the ID, with any query) with `token` and `key`.
pub(super) fn delete(
    h: &Arc<ClaimHost>,
    token: Option<&str>,
    key: Option<&str>,
    target: &str,
) -> (u16, String, String) {
    let extra = key.map_or_else(String::new, |k| format!("idempotency-key: {k}\r\n"));
    ask(
        h,
        request(
            "DELETE",
            &format!("{INSTALLATIONS_PATH}/{target}"),
            token,
            &extra,
            b"",
        ),
    )
}

/// `DELETE …/staged/{digest}` with the admin `token` and `key`.
fn delete_staged(
    h: &Arc<ClaimHost>,
    token: &str,
    key: &str,
    digest: &ArtifactDigest,
) -> (u16, String) {
    let (s, _, r) = ask(
        h,
        request(
            "DELETE",
            &format!("{STAGED_PATH}/{digest}"),
            Some(token),
            &format!("idempotency-key: {key}\r\n"),
            b"",
        ),
    );
    (s, r)
}

/// The `ext.installation.removed` events' (action, actor principal, details), in order.
fn removed_audits(h: &Arc<ClaimHost>) -> Vec<(u32, Vec<u8>, ExtInstallationRemoved)> {
    journal_frames(h)
        .iter()
        .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
        .filter_map(|f| {
            let ev = nv_stx_telemetry::audit::decode(&f.payload).unwrap();
            let e = ev.event();
            match e.details.as_ref().and_then(|d| d.details.as_ref()) {
                Some(Details::ExtInstallationRemoved(r)) => {
                    assert_eq!(e.kind_code, kinds::EXT_INSTALLATION_REMOVED);
                    assert_eq!(
                        e.target.as_ref().unwrap().resource_kind,
                        "plugin_installation"
                    );
                    let actor = match e.actor.as_ref().and_then(|a| a.actor.as_ref()) {
                        Some(Actor::Principal(p)) => p.principal_id.clone(),
                        other => panic!("{other:?}"),
                    };
                    Some((e.action, actor, r.clone()))
                }
                _ => None,
            }
        })
        .collect()
}

/// The SEAM-19 owner's ruling on key 24: every `0x8032` v3 record's `prior_state`, in journal order, is the code of
/// the `ext.installation.removed` details' field 3 of the same removal (one event per record, the same order).
fn prior_state_is_audited(h: &Arc<ClaimHost>) {
    let priors: Vec<i32> = installs(h)
        .iter()
        .filter_map(|r| r.removal.as_ref())
        .map(|m| i32::from(m.prior.code()))
        .collect();
    let audited: Vec<i32> = removed_audits(h).iter().map(|a| a.2.prior_state).collect();
    assert!(!priors.is_empty());
    assert_eq!(
        priors, audited,
        "key 24 against the audit details' prior_state"
    );
}

/// Installs and settles `cp-023` from generation 0, then disables it at revision 2; returns its ID text and the
/// create's initiator.
fn installed_and_disabled(h: &Arc<ClaimHost>, admin: &str) -> (String, PrincipalId) {
    let (id, op) = installed_with_op(h, admin);
    let by = settled_op(h, &op).initiated_by;
    let (s, _, r) = patch(
        h,
        admin,
        Some("ik_install_disable_01"),
        &id,
        Some("\"r2\""),
        &desired("disabled"),
    );
    assert_eq!(s, 202, "{r}");
    (id, by)
}

/// SEAM-14 INV-AUZ-13, SEAM-17 INV-MGT-09/10, SEAM-20 §3.17, nv-stx6's 5d-a rulings (module doc). DENY: no session,
/// the restricted session, no key, bad teardowns, unknown and malformed IDs, the enabled installation, the disabled one
/// while a provider session runs from its release; each journals nothing. ALLOW (after a restart, with no provider
/// running): `?teardown=cancel` removes the disabled installation in one batch, recorded and audited as given; the
/// replay, the reuse, the removed view, the refused PATCH; another restart still replays; the staged artifact is then
/// removable.
#[test]
fn a_disabled_installation_is_removed_in_one_batch_and_its_artifact_stays_staged() {
    let d = tmp("install-remove");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (restricted, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let (id, _) = installed_with_op(&h, &admin);
    // the create's UnitControl Start (S2.2 task 5d-b-1) is taken before the helper goes (see the revoked case)
    assert_eq!(helper.verbs_after(3).len(), 3);
    drop(helper);
    let before = journal_frames(&h).len();

    // DENY: authority and key
    let (s, _, r) = delete(&h, None, Some(RM_KEY), &id);
    assert_eq!((s, detail(&r)), (401, "AUZ_TOKEN_INVALID".to_owned()));
    let (s, _, r) = delete(&h, Some(&restricted), Some(RM_KEY), &id);
    assert_eq!((s, detail(&r)), (403, "AUZ_DENIED".to_owned()));
    let (s, _, r) = delete(&h, Some(&admin), None, &id);
    assert_eq!(
        (s, detail(&r)),
        (400, "ERR_IDEMPOTENCY_KEY_REQUIRED".to_owned())
    );
    // DENY: a teardown other than one drain or one cancel is refused, never ignored
    for q in [
        "teardown=now",
        "teardown=drain&teardown=drain",
        "teardown=drain&teardown=cancel",
        "teardown=",
        "x=1",
        "teardown",
    ] {
        let (s, _, r) = delete(&h, Some(&admin), Some(RM_KEY), &format!("{id}?{q}"));
        assert_eq!(
            (s, detail(&r)),
            (422, "MGT_FIELD_INVALID".to_owned()),
            "{q}"
        );
        assert_eq!(
            json(&r)["field_errors"][0]["field_id"],
            "teardown",
            "{q}: {r}"
        );
    }
    // DENY: unknown and malformed IDs are one concealed 404
    let unknown = InstallationId::from_bytes([0x5e; 16]).unwrap().to_text();
    let mut bodies = Vec::new();
    for target in [unknown.as_str(), "in_not-an-id"] {
        let (s, _, r) = delete(&h, Some(&admin), Some(RM_KEY), target);
        assert_eq!(s, 404, "{target}: {r}");
        let mut v = json(&r);
        assert!(v.get("detail_code").is_none(), "concealed: {r}");
        v.as_object_mut().unwrap().remove("request_id");
        bodies.push(v);
    }
    assert_eq!(bodies[0], bodies[1]);
    assert_eq!(journal_frames(&h).len(), before);
    // S2.2 task 5d-b-3 (plan A4) reverses 5d-a's two DENY cases here: an active installation, desired enabled, or
    // desired disabled with a provider session up from its release, is now removed (a running provider drained, then
    // stopped); revoke.rs's a_delete_of_* tests cover both. Here it is disabled, then removed after a restart
    let (s, _, r) = patch(
        &h,
        &admin,
        Some("ik_install_disable_01"),
        &id,
        Some("\"r2\""),
        &desired("disabled"),
    );
    assert_eq!(s, 202, "{r}");
    assert_eq!(installs(&h).len(), 3);
    drop(h);

    // ALLOW: a restart, nothing running; the cancel teardown is recorded as given
    let h = install_host(&d.0, Duration::from_secs(10));
    let admin = login(&h);
    let before = journal_frames(&h).len();
    let target = format!("{id}?teardown=cancel");
    let (s, head, r) = delete(&h, Some(&admin), Some(RM_KEY), &target);
    assert_eq!(s, 200, "{head}{r}");
    assert!(!head.contains("idempotent-replayed"), "{head}");
    let answer: InstallationRemoved = serde_json::from_str(&r).unwrap();
    assert_eq!(answer.installation_id.to_text(), id);
    assert_eq!(
        (
            answer.state.as_str(),
            answer.prior_state.as_str(),
            answer.teardown.as_str(),
            answer.state_reason.as_str(),
            answer.revision.get(),
        ),
        ("removed", "active", "cancel", STATE_REASON_RELEASE_KEPT, 4)
    );
    assert_eq!(answer.warnings[0].code, PLUGIN_CHANGE_WARNING_CODE);
    // one batch: the record, then its event
    assert_eq!(journal_frames(&h).len(), before + 2);
    let frames = journal_frames(&h);
    assert_eq!(frames[before].record_type, irec::RECORD_TYPE);
    assert_eq!(
        frames[before].payload_version,
        irec::PAYLOAD_VERSION_REMOVED
    );
    // the SEAM-19 owner's rule (a), read off the raw bytes: a CBOR map head of 10 entries (0xaa: keys 1..5 and 20..24),
    // so the disabled installation's key 8 was not written; the view's `desired_state: removed` is derived
    assert_eq!(frames[before].payload[0], 0xaa, "no key 8 in version 3");
    let last = installs(&h).last().cloned().unwrap();
    let removal = last.removal.clone().unwrap();
    assert_eq!(
        (
            last.state,
            last.desired,
            last.generation,
            last.instance.as_str(),
            removal.key.as_str(),
            removal.teardown,
        ),
        (
            InstallationState::Removed,
            DesiredState::Enabled,
            1,
            "cp-023",
            RM_KEY,
            Teardown::Cancel,
        )
    );
    let audits = removed_audits(&h);
    assert_eq!(audits.len(), 1);
    let (action, actor, details) = &audits[0];
    assert_eq!(
        *action,
        registry_action("system.plugin_installations.delete")
    );
    assert_eq!(*action, 76);
    assert_eq!(actor.as_slice(), removal.by.as_bytes());
    assert_eq!(
        details,
        &ExtInstallationRemoved {
            installation_id: last.installation_id.as_bytes().to_vec(),
            artifact_digest: provider().0.to_vec(),
            prior_state: InstallStateCode::Active as i32,
            teardown: ExtTeardownMode::Cancel as i32,
        }
    );
    // the SEAM-19 owner's ruling: key 24 is the audit details' prior_state (here active, desired disabled)
    assert_eq!(removal.prior, InstallationState::Active);
    prior_state_is_audited(&h);
    // the replay: the same body, nothing journalled
    let (s, head, again) = delete(&h, Some(&admin), Some(RM_KEY), &target);
    assert_eq!((s, again.as_str()), (200, r.as_str()));
    assert!(head.contains("idempotent-replayed: true"), "{head}");
    // the key under another teardown (the default drain) or installation
    for t in [id.clone(), unknown.clone()] {
        let (s, _, x) = delete(&h, Some(&admin), Some(RM_KEY), &t);
        assert_eq!(
            (s, detail(&x)),
            (409, "ERR_IDEMPOTENCY_KEY_REUSED".to_owned()),
            "{t}"
        );
    }
    // a new key: the removed installation is the concealed 404
    let (s, _, x) = delete(&h, Some(&admin), Some("ik_install_remove_0002"), &id);
    assert_eq!((s, json(&x)["code"].as_str()), (404, Some("not_found")));
    // the view says removed, its release files kept
    let (s, _, v) = view(&h, &admin, &id);
    assert_eq!(s, 200, "{v}");
    let v = json(&v);
    assert_eq!(
        (
            v["state"].as_str(),
            v["desired_state"].as_str(),
            v["state_reason"].as_str(),
            v["revision"].as_str()
        ),
        (
            Some("removed"),
            Some("removed"),
            Some(STATE_REASON_RELEASE_KEPT),
            Some("4")
        )
    );
    // a removed installation takes no desired-state change
    let (s, _, x) = patch(
        &h,
        &admin,
        Some("ik_install_enable_removed"),
        &id,
        Some("\"r4\""),
        &desired("enabled"),
    );
    assert_eq!(detail(&x), "ERR_FAILED_PREREQUISITE", "{s} {x}");
    assert_eq!(journal_frames(&h).len(), before + 2);
    drop(h);

    // restart durability: the key still replays the same body from the journal
    let h = install_host(&d.0, Duration::from_secs(10));
    let admin = login(&h);
    let (s, head, again) = delete(&h, Some(&admin), Some(RM_KEY), &target);
    assert_eq!((s, again.as_str()), (200, r.as_str()));
    assert!(head.contains("idempotent-replayed: true"), "{head}");
    // the artifact stayed staged and nothing references it: its staged removal is the 204
    assert!(
        h.packages
            .as_ref()
            .unwrap()
            .staged_record(&provider())
            .is_ok()
    );
    let (s, x) = delete_staged(&h, &admin, "ik_staged_remove_0001", &provider());
    assert_eq!(s, 204, "{x}");
}

/// nv-stx6's 5d-a-2 and the SEAM-16 owner's revoked ruling. ALLOW: a failed installation is removed (prior `failed`,
/// teardown `drain` by default), and so is a revoked one with no provider session from its digest (200, prior and
/// audited `revoked`; the SEAM-19 owner's ruling: its removal record keeps key 7 byte for byte, and each record's key
/// 24 is its audit details' prior_state). DENY, each journalling nothing: a revoked installation whose digest still has an admitted
/// provider session (the live-session check holds before revoked counts as removable), and a pending install
/// (activating, its operation awaiting reconciliation), are `EXT_INSTALLATION_ACTIVE`.
#[test]
fn a_failed_or_revoked_installation_is_removed_and_a_pending_or_live_one_is_not() {
    let d = tmp("install-remove-failed");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, refuses_install);
    let (s, _, r) = create(&h, &admin, KEY, &body(&provider(), "cp-023", "0"));
    assert_eq!(s, 202, "{r}");
    let v = json(&r);
    let op = v["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(&h, &op).state, OperationState::Failed);
    drop(helper);
    let failed = v["installation_id"].as_str().unwrap().to_owned();
    let (s, _, r) = delete(&h, Some(&admin), Some(RM_KEY), &failed);
    assert_eq!(s, 200, "{r}");
    let answer: InstallationRemoved = serde_json::from_str(&r).unwrap();
    assert_eq!(
        (
            answer.prior_state.as_str(),
            answer.teardown.as_str(),
            answer.revision.get()
        ),
        ("failed", "drain", 3)
    );
    let last = installs(&h).last().cloned().unwrap();
    assert_eq!(
        (last.state, last.dep_code, last.removal.map(|m| m.teardown)),
        (InstallationState::Removed, None, Some(Teardown::Drain))
    );
    let audits = removed_audits(&h);
    assert_eq!(audits.len(), 1);
    assert_eq!(
        (audits[0].2.prior_state, audits[0].2.teardown),
        (
            InstallStateCode::Failed as i32,
            ExtTeardownMode::Drain as i32
        )
    );

    // revoked, desired disabled: removable, but only with no provider session from its digest
    let helper = FakeHelper::start(&d.0, executes);
    let (s, _, r) = create(
        &h,
        &admin,
        "ik_install_create_0002",
        &body(&provider(), "cp-023", "0"),
    );
    assert_eq!(s, 202, "{r}");
    let v = json(&r);
    let op = v["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(&h, &op).state, OperationState::Succeeded);
    // the activation's UnitControl Start (S2.2 task 5d-b-1) is taken before the helper goes, so no install worker is
    // left waiting on it (holding the store) when the test restarts the host
    assert_eq!(helper.verbs_after(3).len(), 3);
    drop(helper);
    let revoked_id = v["installation_id"].as_str().unwrap().to_owned();
    // a floor whose CBOR encoding is easy to find: key 7, then uint 0x0102030405 (1b 00 00 00 01 02 03 04 05)
    const REVOKED_FLOOR: u64 = 0x01_0203_0405;
    const FLOOR_ENTRY: [u8; 10] = [0x07, 0x1b, 0, 0, 0, 0x01, 0x02, 0x03, 0x04, 0x05];
    let revoked = InstallationRecord {
        state: InstallationState::Revoked,
        floor: Some(REVOKED_FLOOR),
        desired: DesiredState::Disabled,
        ..installs(&h).last().cloned().unwrap()
    };
    append_record(&h, &revoked);
    let revoked_payload = journal_frames(&h)
        .iter()
        .rev()
        .find(|f| f.record_type == irec::RECORD_TYPE)
        .unwrap()
        .payload
        .clone();
    assert!(
        revoked_payload.windows(10).any(|w| w == FLOOR_ENTRY),
        "the revoked record's key 7"
    );
    // DENY: an admitted provider session still runs from the revoked digest: 409, nothing journalled
    h.packages.as_ref().unwrap().set_providers(fixed_providers(
        &d.0,
        [
            ProviderStatus::running_from(provider().0),
            ProviderStatus::not_installed(),
        ],
    ));
    let journalled = journal_frames(&h).len();
    let (s, _, r) = delete(
        &h,
        Some(&admin),
        Some("ik_install_remove_0003"),
        &revoked_id,
    );
    assert_eq!(
        (s, detail(&r)),
        (409, "EXT_INSTALLATION_ACTIVE".to_owned()),
        "{r}"
    );
    assert_eq!(journal_frames(&h).len(), journalled);
    assert_eq!(
        installs(&h).last().unwrap().state,
        InstallationState::Revoked
    );
    assert_eq!(removed_audits(&h).len(), 1, "only the failed one's");
    // ALLOW: no session from it (a restart: the host's provider statuses are set once), 200 InstallationRemoved, prior
    // revoked in the answer and the audit details
    drop(h);
    let h = install_host(&d.0, Duration::from_secs(10));
    let admin = login(&h);
    let journalled = journal_frames(&h).len();
    let (s, _, r) = delete(
        &h,
        Some(&admin),
        Some("ik_install_remove_0003"),
        &revoked_id,
    );
    assert_eq!(s, 200, "{r}");
    let answer: InstallationRemoved = serde_json::from_str(&r).unwrap();
    assert_eq!(
        (
            answer.installation_id.to_text(),
            answer.state.as_str(),
            answer.prior_state.as_str(),
            answer.teardown.as_str()
        ),
        (revoked_id.clone(), "removed", "revoked", "drain")
    );
    assert_eq!(journal_frames(&h).len(), journalled + 2, "one batch");
    let last = installs(&h).last().cloned().unwrap();
    assert_eq!(
        (
            last.state,
            last.floor,
            last.desired,
            last.removal.as_ref().map(|m| m.prior)
        ),
        (
            InstallationState::Removed,
            Some(REVOKED_FLOOR),
            DesiredState::Enabled,
            Some(InstallationState::Revoked)
        )
    );
    // (i) the SEAM-19 owner's ruling: the removal's key 7 is byte-equal to the revoked record's
    let frames = journal_frames(&h);
    let removal_payload = &frames
        .iter()
        .rev()
        .find(|f| {
            f.record_type == irec::RECORD_TYPE && f.payload_version == irec::PAYLOAD_VERSION_REMOVED
        })
        .unwrap()
        .payload;
    assert!(
        removal_payload.windows(10).any(|w| w == FLOOR_ENTRY),
        "the removal's key 7 is the revoked record's, byte for byte"
    );
    let audits = removed_audits(&h);
    assert_eq!(audits.len(), 2);
    // (ii) key 24 equals the audit details' prior_state for both removals here (failed, then revoked)
    prior_state_is_audited(&h);
    assert_eq!(
        (
            audits[1].2.installation_id.as_slice(),
            audits[1].2.prior_state,
            audits[1].2.teardown
        ),
        (
            last.installation_id.as_bytes().as_slice(),
            InstallStateCode::Revoked as i32,
            ExtTeardownMode::Drain as i32
        )
    );

    // a pending install: no helper answers, so the record stays activating and its operation is not terminal
    let d = tmp("install-remove-pending");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_millis(300));
    let (_, admin) = tokens(&h);
    let (s, _, r) = create(&h, &admin, KEY, &body(&provider(), "cp-023", "0"));
    assert_eq!(s, 202, "{r}");
    let v = json(&r);
    let pending = v["installation_id"].as_str().unwrap().to_owned();
    let op = v["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(
        settled_op(&h, &op).state,
        OperationState::AwaitingReconciliation
    );
    let journalled = journal_frames(&h).len();
    for t in [pending.clone(), format!("{pending}?teardown=cancel")] {
        let (s, _, r) = delete(&h, Some(&admin), Some(RM_KEY), &t);
        assert_eq!(
            (s, detail(&r)),
            (409, "EXT_INSTALLATION_ACTIVE".to_owned()),
            "{t}: {r}"
        );
    }
    assert_eq!(journal_frames(&h).len(), journalled);
    assert!(removed_audits(&h).is_empty());
}

/// The SEAM-19 owner's data rules for `0x8032` v3 keys 20 and 21 (as for `0x8030` at 186b9488f), against SEAM-17's
/// bound (`nv_stx_mgmt_api::operation::{MIN,MAX}_IDEMPOTENCY_KEY_BYTES`, the oracle: the L1 codec cannot import it).
/// DENY: a key one byte past the bound, and one byte short of it, is `ERR_IDEMPOTENCY_KEY_INVALID`, refused and never
/// truncated: nothing journalled, the installation unchanged; the codec refuses to write such a key. ALLOW: a key of
/// exactly the bound, sent with a request body, is journalled byte for byte as received in key 21, and key 20 is the
/// session's public `PrincipalId` as `GET /v1/me` reports it; neither the body nor its SHA-256 is in the record.
#[test]
fn the_removal_record_holds_the_principal_and_the_key_as_received_within_seam_17s_bound() {
    use nv_stx_mgmt_api::auth::ME_PATH;
    use nv_stx_mgmt_api::operation::{MAX_IDEMPOTENCY_KEY_BYTES, MIN_IDEMPOTENCY_KEY_BYTES};
    let d = tmp("install-remove-key-bound");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let (id, _) = installed_and_disabled(&h, &admin);
    drop(helper);
    // a key of n bytes, every byte of SEAM-20's alphabet in turn
    let key_of = |n: usize| -> String {
        b"ik_AZaz09._~-"
            .iter()
            .cycle()
            .take(n)
            .map(|b| char::from(*b))
            .collect()
    };
    let before = journal_frames(&h).len();
    let disabled = installs(&h).last().cloned().unwrap();
    // DENY: one past the bound, and one short of it
    for n in [MAX_IDEMPOTENCY_KEY_BYTES + 1, MIN_IDEMPOTENCY_KEY_BYTES - 1] {
        let (s, _, r) = delete(&h, Some(&admin), Some(&key_of(n)), &id);
        assert_eq!(
            (s, detail(&r)),
            (400, "ERR_IDEMPOTENCY_KEY_INVALID".to_owned()),
            "{n} bytes"
        );
        assert_eq!(journal_frames(&h).len(), before, "{n} bytes");
        assert_eq!(installs(&h).last(), Some(&disabled), "{n} bytes");
    }
    assert!(removed_audits(&h).is_empty());
    // the codec writes nothing past the bound either, and writes the bound itself
    let rec_with = |k: String| InstallationRecord {
        state: InstallationState::Removed,
        desired: DesiredState::Enabled,
        removal: Some(irec::Removal {
            by: PrincipalId::from_bytes([7; 16]).unwrap(),
            key: k,
            teardown: Teardown::Drain,
            prior: InstallationState::Active,
        }),
        ..disabled.clone()
    };
    for n in [MAX_IDEMPOTENCY_KEY_BYTES + 1, MIN_IDEMPOTENCY_KEY_BYTES - 1] {
        assert!(
            matches!(
                irec::encode(&rec_with(key_of(n))),
                Err(irec::RecordError::Rule(_))
            ),
            "{n} bytes"
        );
    }
    for n in [MIN_IDEMPOTENCY_KEY_BYTES, MAX_IDEMPOTENCY_KEY_BYTES] {
        assert!(irec::encode(&rec_with(key_of(n))).is_ok(), "{n} bytes");
    }
    // ALLOW: exactly the bound, with a body the route reads and ignores
    let key = key_of(MAX_IDEMPOTENCY_KEY_BYTES);
    let body = br#"{"reason":"a body that must not reach the record"}"#;
    let (s, head, r) = ask(
        &h,
        request(
            "DELETE",
            &format!("{INSTALLATIONS_PATH}/{id}"),
            Some(&admin),
            &format!("idempotency-key: {key}\r\n"),
            body,
        ),
    );
    assert_eq!(s, 200, "{head}{r}");
    let (s, _, me) = ask(&h, request("GET", ME_PATH, Some(&admin), "", b""));
    assert_eq!(s, 200, "{me}");
    let principal = PrincipalId::parse_text(json(&me)["principal_id"].as_str().unwrap()).unwrap();
    let last = installs(&h).last().cloned().unwrap();
    let removal = last.removal.as_ref().unwrap();
    assert_eq!(
        removal.by, principal,
        "key 20: the session's public PrincipalId"
    );
    assert_eq!(
        removal.key.as_bytes(),
        key.as_bytes(),
        "key 21: as received"
    );
    assert_eq!(removal.key.len(), MAX_IDEMPOTENCY_KEY_BYTES);
    // the raw payload carries neither the body nor its SHA-256
    let frames = journal_frames(&h);
    let payload = &frames
        .iter()
        .rev()
        .find(|f| {
            f.record_type == irec::RECORD_TYPE && f.payload_version == irec::PAYLOAD_VERSION_REMOVED
        })
        .unwrap()
        .payload;
    let body_digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, body);
    for needle in [&body[..], body_digest.as_ref()] {
        assert!(
            !payload.windows(needle.len()).any(|w| w == needle),
            "the record holds the request body or its digest"
        );
    }
}

/// nv-stx6's SEAM-16 ruling on 5d-a: a revoked release never installs again. Key 7 has no comparable release ordinal
/// (no revoke writer defines one), so the refusal matches the revoked record's exact artifact digest. DENY, each 403
/// `DEP_ARTIFACT_REVOKED` with nothing journalled: the revoked digest, while its installation is revoked (on its own
/// instance and on another), and after that installation is removed (the v3 record keeps key 7), whatever generation
/// the create expects. ALLOW: a newer release of the same package (another digest) installs on the instance, and a
/// different package installs on the other; the revoked digest is still refused afterwards. The revoke writer's
/// floor rule applies too: the newer release carries `security_version` 7, equal to the hand-written floor 7, so it is
/// admitted (the floor rule's own edges are pinned in `installs::revoke`).
#[test]
fn a_revoked_release_is_never_installed_again_even_after_its_removal() {
    let d = tmp("install-remove-revoked-reinstall");
    stage(&d.0);
    let newer = stage_provider(
        &d.0,
        br#"{"artifact_kind":"provider","name":"nv-stx-cp-023-admin","version":"0.4.0","security_version":7}"#,
        "nv-stx-fixture",
        "0.4.0",
    );
    let other = stage_provider(
        &d.0,
        br#"{"artifact_kind":"provider","name":"nv-stx-cp-020-other"}"#,
        "nv-stx-other",
        "1.0.0",
    );
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let (id, _) = installed_with_op(&h, &admin);
    let revoked = InstallationRecord {
        state: InstallationState::Revoked,
        floor: Some(7),
        ..installs(&h).last().cloned().unwrap()
    };
    append_record(&h, &revoked);
    let refused_everywhere = |h: &Arc<ClaimHost>, keys: [&str; 3]| {
        let before = journal_frames(h).len();
        for (key, instance, expected) in [
            (keys[0], "cp-023", "1"),
            (keys[1], "cp-023", "0"),
            (keys[2], "cp-020", "0"),
        ] {
            let (s, _, r) = create(h, &admin, key, &body(&provider(), instance, expected));
            assert_eq!(
                (s, detail(&r)),
                (403, "DEP_ARTIFACT_REVOKED".to_owned()),
                "{instance} expecting {expected}: {r}"
            );
            assert_eq!(journal_frames(h).len(), before, "nothing journalled");
        }
    };
    // DENY: revoked, not removed
    refused_everywhere(
        &h,
        [
            "ik_reinstall_revoked_01",
            "ik_reinstall_revoked_02",
            "ik_reinstall_revoked_03",
        ],
    );
    // the revoked installation is removed; its v3 record keeps key 7
    let (s, _, r) = delete(&h, Some(&admin), Some(RM_KEY), &id);
    assert_eq!(s, 200, "{r}");
    let last = installs(&h).last().cloned().unwrap();
    assert_eq!(
        (last.state, last.floor, last.artifact),
        (InstallationState::Removed, Some(7), provider().0)
    );
    // DENY: removed after the revocation, the same digest is refused, whatever generation is expected
    refused_everywhere(
        &h,
        [
            "ik_reinstall_removed_01",
            "ik_reinstall_removed_02",
            "ik_reinstall_removed_03",
        ],
    );
    // ALLOW: a newer release of the same package installs on the instance (the generation it had, 1)
    let (s, _, r) = create(
        &h,
        &admin,
        "ik_reinstall_newer_01",
        &body(&newer, "cp-023", "1"),
    );
    assert_eq!(s, 202, "{r}");
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(&h, &op).state, OperationState::Succeeded);
    let last = installs(&h).last().cloned().unwrap();
    assert_eq!(
        (last.state, last.artifact, last.generation),
        (InstallationState::Active, newer.0, 2)
    );
    // ALLOW: a different package is unaffected
    let (s, _, r) = create(
        &h,
        &admin,
        "ik_reinstall_other_01",
        &body(&other, "cp-020", "0"),
    );
    assert_eq!(s, 202, "{r}");
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(&h, &op).state, OperationState::Succeeded);
    drop(helper);
    // DENY still: the revoked digest, after both
    let before = journal_frames(&h).len();
    let (s, _, r) = create(
        &h,
        &admin,
        "ik_reinstall_revoked_04",
        &body(&provider(), "cp-020", "1"),
    );
    assert_eq!(
        (s, detail(&r)),
        (403, "DEP_ARTIFACT_REVOKED".to_owned()),
        "{r}"
    );
    assert_eq!(journal_frames(&h).len(), before);
}

/// Condition 3: the release directory is keyed by digest and kept, so a re-install of the same digest after the
/// removal works: from the generation the removed installation had (1), it mints a new installation ID and reaches
/// `active{2}` through `InstallRelease` and `ActivateGeneration`. DENY: a create still expecting 0 is
/// `DEP_GENERATION_CONFLICT` (the removal did not reset the instance's generation).
#[test]
fn the_same_digest_installs_again_after_its_installation_is_removed() {
    let d = tmp("install-remove-reinstall");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let (id, _) = installed_and_disabled(&h, &admin);
    let (s, _, r) = delete(&h, Some(&admin), Some(RM_KEY), &id);
    assert_eq!(s, 200, "{r}");
    let journalled = journal_frames(&h).len();
    let (s, _, r) = create(
        &h,
        &admin,
        "ik_install_create_0002",
        &body(&provider(), "cp-023", "0"),
    );
    assert_eq!(
        (s, detail(&r)),
        (409, "DEP_GENERATION_CONFLICT".to_owned()),
        "{r}"
    );
    assert_eq!(journal_frames(&h).len(), journalled);
    let (s, _, r) = create(
        &h,
        &admin,
        "ik_install_create_0003",
        &body(&provider(), "cp-023", "1"),
    );
    assert_eq!(s, 202, "{r}");
    let v = json(&r);
    let op = v["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(&h, &op).state, OperationState::Succeeded);
    let again = v["installation_id"].as_str().unwrap().to_owned();
    assert_ne!(again, id, "an installation ID is never reused");
    let last = installs(&h).last().cloned().unwrap();
    assert_eq!(
        (last.installation_id.to_text(), last.state, last.generation),
        (again, InstallationState::Active, 2)
    );
    // each activation is followed by its provider's UnitControl Start (S2.2 task 5d-b-1), queued after the operation
    // settles
    assert_eq!(
        helper.verbs_after(6),
        [
            "install_release",
            "activate_generation",
            "unit_control",
            "install_release",
            "activate_generation",
            "unit_control"
        ]
    );
}

/// Condition 2 (the supervisor start set; since 5d-b-1 the run set, at start and after every `0x8032` append). DENY:
/// an instance whose current installation is `removed` is left out even though `[providers]` hosts it (never the
/// node.toml fallback), so a provider set over the journal starts no supervisor and reports it not installed. ALLOW:
/// before the removal, the active and enabled installation's instance is in the set from the journal. (A desired
/// `disabled` installation is already out of the run set: 5d-b-1 plan decision 1, an instance runs iff its deciding
/// record is active and enabled; 5d-a's start set, which filtered only `removed`, kept it.)
#[test]
fn a_removed_instance_is_not_in_the_supervisor_start_set() {
    let d = tmp("install-remove-start-set");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let (id, _) = installed_with_op(&h, &admin);
    drop(helper);
    let p = Arc::clone(h.packages.as_ref().unwrap());
    // ALLOW: active and enabled: in the run set from the journal
    assert!(matches!(runs_cp023(&p), Some(RunSource::Journal { .. })));
    let (s, _, r) = patch(
        &h,
        &admin,
        Some("ik_install_disable_01"),
        &id,
        Some("\"r2\""),
        &desired("disabled"),
    );
    assert_eq!(s, 202, "{r}");
    assert_eq!(runs_cp023(&p), None);
    let (s, _, r) = delete(&h, Some(&admin), Some(RM_KEY), &id);
    assert_eq!(s, 200, "{r}");
    // DENY: removed, though node.toml hosts it
    assert_eq!(runs_cp023(&p), None);
    let dir = d.0.clone();
    let set = ProviderSet::new(
        Providers {
            hosted: vec![CP023.instance.to_owned()],
        },
        Box::new(move |spec| SupervisorConfig::bed(&dir, 0, spec)),
    );
    set.reconcile(&p.journal);
    let [s23, s20, _, _] = set.statuses();
    assert_eq!(
        (s23.get(), s20.get()),
        (
            crate::mgmt::providers::ProviderState::NotInstalled,
            crate::mgmt::providers::ProviderState::NotInstalled
        )
    );
}

/// A second, active `cp-023` installation at generation 2 (ID `0x6b…`), replacing the first: appended as the
/// activation would record it.
fn replaced_by_generation_2(h: &Arc<ClaimHost>) -> String {
    let second = InstallationRecord {
        installation_id: InstallationId::from_bytes([0x6b; 16]).unwrap(),
        generation: 2,
        state: InstallationState::Active,
        desired: DesiredState::Enabled,
        dep_code: None,
        floor: None,
        removal: None,
        ..installs(h).last().cloned().unwrap()
    };
    append_record(h, &second);
    second.installation_id.to_text()
}

/// Two installations on one instance (pilot review HIGH 1): the start set (the run set) follows the instance's current
/// installation, and so does the stop set (S2.2 task 5d-b). ALLOW: removing a failed update, then removing the
/// replaced, disabled installation, each leaves the instance in the run set while its current installation stands,
/// and puts nothing in the stop set. DENY: removing the current one leaves it out of the run set, and puts it in the
/// stop set bound to that removal record.
#[test]
fn removing_a_failed_or_replaced_installation_keeps_the_instance_started() {
    let d = tmp("install-remove-two-installs");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let p = Arc::clone(h.packages.as_ref().unwrap());
    let started = |p: &PackageHost| matches!(runs_cp023(p), Some(RunSource::Journal { .. }));
    let stop_seq = |p: &PackageHost| {
        crate::mgmt::providers::desired(&*p.journal.lock().unwrap(), &Providers::default())
            .unwrap()
            .1
            .get(CP023.instance)
            .copied()
    };
    // the oracle is the journal's own newest 0x8032 frame (the removal batch also holds its audit record)
    let last_seq = |h: &Arc<ClaimHost>| {
        journal_frames(h)
            .iter()
            .rev()
            .find(|f| f.record_type == nv_stx_config::installation_record::RECORD_TYPE)
            .unwrap()
            .seq
    };
    let helper = FakeHelper::start(&d.0, executes);
    let (first, _) = installed_with_op(&h, &admin);
    drop(helper);
    // a failed update at generation 2, removed: the first installation still holds cp-023
    let helper = FakeHelper::start(&d.0, refuses_install);
    let (s, _, r) = create(
        &h,
        &admin,
        "ik_install_create_0002",
        &body(&provider(), "cp-023", "1"),
    );
    assert_eq!(s, 202, "{r}");
    let v = json(&r);
    let op = v["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(&h, &op).state, OperationState::Failed);
    drop(helper);
    let failed = v["installation_id"].as_str().unwrap().to_owned();
    let (s, _, r) = delete(&h, Some(&admin), Some(RM_KEY), &failed);
    assert_eq!(s, 200, "{r}");
    assert!(started(&p));
    assert_eq!(stop_seq(&p), None);
    // replaced at generation 2; the first, disabled and removed, leaves the second running
    let second = replaced_by_generation_2(&h);
    let (s, _, r) = patch(
        &h,
        &admin,
        Some("ik_install_disable_01"),
        &first,
        Some("\"r2\""),
        &desired("disabled"),
    );
    assert_eq!(s, 202, "{r}");
    // the first's disable leaves the second running and unstopped
    assert!(started(&p));
    assert_eq!(stop_seq(&p), None);
    let (s, _, r) = delete(&h, Some(&admin), Some("ik_install_remove_0002"), &first);
    assert_eq!(s, 200, "{r}");
    // the first's removal is the instance's newest record; still the second decides
    assert!(started(&p));
    assert_eq!(stop_seq(&p), None);
    // DENY: the current installation removed
    let (s, _, r) = patch(
        &h,
        &admin,
        Some("ik_install_disable_02"),
        &second,
        Some("\"r1\""),
        &desired("disabled"),
    );
    assert_eq!(s, 202, "{r}");
    // desired disabled: out of the run set, and stopped bound to the disable record (XO ruling: disabled stops)
    assert!(!started(&p));
    assert_eq!(stop_seq(&p), Some(last_seq(&h)));
    let (s, _, r) = delete(&h, Some(&admin), Some("ik_install_remove_0003"), &second);
    assert_eq!(s, 200, "{r}");
    assert!(!started(&p));
    assert_eq!(runs_cp023(&p), None);
    assert_eq!(stop_seq(&p), Some(last_seq(&h)));
}

/// Two installations on one instance (pilot review HIGH 2): a desired-state change of a replaced installation never
/// moves the instance's generation back, nor makes the replaced one current again. DENY: after the first installation
/// is disabled, a create naming its generation 1 is `DEP_GENERATION_CONFLICT` and its re-enable is
/// `ERR_FAILED_PREREQUISITE`, each journalling nothing. ALLOW: the disable itself, and a create naming generation 2.
#[test]
fn a_replaced_installations_desired_state_never_moves_the_instance_generation() {
    let d = tmp("install-replaced-generation");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let (first, _) = installed_with_op(&h, &admin);
    replaced_by_generation_2(&h);
    let (s, _, r) = patch(
        &h,
        &admin,
        Some("ik_install_disable_01"),
        &first,
        Some("\"r2\""),
        &desired("disabled"),
    );
    assert_eq!(s, 202, "{r}");
    let journalled = journal_frames(&h).len();
    let (s, _, r) = create(
        &h,
        &admin,
        "ik_install_create_0002",
        &body(&provider(), "cp-023", "1"),
    );
    assert_eq!(
        (s, detail(&r)),
        (409, "DEP_GENERATION_CONFLICT".to_owned()),
        "{r}"
    );
    let (_, _, r) = patch(
        &h,
        &admin,
        Some("ik_install_enable_01"),
        &first,
        Some("\"r3\""),
        &desired("enabled"),
    );
    assert_eq!(detail(&r), "ERR_FAILED_PREREQUISITE", "{r}");
    assert_eq!(journal_frames(&h).len(), journalled);
    let (s, _, r) = create(
        &h,
        &admin,
        "ik_install_create_0003",
        &body(&provider(), "cp-023", "2"),
    );
    assert_eq!(s, 202, "{r}");
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(&h, &op).state, OperationState::Succeeded);
    let last = installs(&h).last().cloned().unwrap();
    assert_eq!(
        (last.state, last.generation),
        (InstallationState::Active, 3)
    );
    drop(helper);
}

/// S2.2 task 5c fix 2 (nv-stx6's 5c-1, "mapped"). DENY: once the installation is removed (its record no longer pins
/// the digest), a provider session still up from the release makes the staged removal 409 `EXT_PACKAGE_REFERENCED`,
/// with nothing journalled and the tree kept. ALLOW: with no provider running from it (a restart), it is the 204.
#[test]
fn a_provider_running_from_the_release_pins_its_staged_artifact_after_the_installation_is_gone() {
    let d = tmp("install-remove-mapped");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let (id, _) = installed_and_disabled(&h, &admin);
    // the create's UnitControl Start (S2.2 task 5d-b-1) is taken before the helper goes, so no install worker is left
    // waiting on it (holding the store) when the test restarts the host
    assert_eq!(helper.verbs_after(3).len(), 3);
    drop(helper);
    let (s, _, r) = delete(&h, Some(&admin), Some(RM_KEY), &id);
    assert_eq!(s, 200, "{r}");
    // a provider on another instance runs from the release: the digest is mapped, whatever the instance
    h.packages.as_ref().unwrap().set_providers(fixed_providers(
        &d.0,
        [
            ProviderStatus::not_installed(),
            ProviderStatus::running_from(provider().0),
        ],
    ));
    let journalled = journal_frames(&h).len();
    let (s, r) = delete_staged(&h, &admin, "ik_staged_remove_0001", &provider());
    assert_eq!(
        (s, detail(&r)),
        (409, "EXT_PACKAGE_REFERENCED".to_owned()),
        "{r}"
    );
    assert_eq!(journal_frames(&h).len(), journalled);
    assert!(
        d.0.join("packages/staged")
            .join(provider().to_string())
            .is_dir()
    );
    // PRESERVE: another release running does not pin this one
    let (s, r) = delete_staged(&h, &admin, "ik_staged_remove_0002", &plugin());
    assert_eq!(s, 204, "{r}");
    drop(h);
    let h = install_host(&d.0, Duration::from_secs(10));
    let admin = login(&h);
    let (s, r) = delete_staged(&h, &admin, "ik_staged_remove_0001", &provider());
    assert_eq!(s, 204, "{r}");
    assert!(
        !d.0.join("packages/staged")
            .join(provider().to_string())
            .exists()
    );
}

/// The removal key of the plugin cases (S2.7 3e removal).
const PLUGIN_RM_KEY: &str = "ik_plugin_remove_0001";

/// Creates a plugin installation of the staged plugin release under `key`; returns its ID and operation ID texts.
fn plugin_created(h: &Arc<ClaimHost>, admin: &str, key: &str) -> (String, String) {
    let (s, _, r) = create(h, admin, key, &plugin_body(&plugin(), "0"));
    assert_eq!(s, 201, "{r}");
    let v = json(&r);
    (
        v["installation_id"].as_str().unwrap().to_owned(),
        v["operation"]["id"].as_str().unwrap().to_owned(),
    )
}

/// SEAM-17 INV-MGT-07, SEAM-19 INV-DEP-09: the frames `rec` and `audit` are one batch (one `fdatasync`), the `0x8032`
/// version-3 record opening it and the audit record closing it, adjacent.
fn one_removal_batch(rec: &nv_stx_journal::frame::Frame, audit: &nv_stx_journal::frame::Frame) {
    use nv_stx_journal::frame::{FLAG_BATCH_END, FLAG_BATCH_START};
    assert_eq!(
        (rec.record_type, rec.payload_version),
        (irec::RECORD_TYPE, irec::PAYLOAD_VERSION_REMOVED)
    );
    assert_eq!(audit.record_type, crate::journal::store::AUDIT_RECORD);
    assert_eq!(rec.seq + 1, audit.seq, "adjacent");
    assert_ne!(
        rec.flags & FLAG_BATCH_START,
        0,
        "the record opens the batch"
    );
    assert_eq!(
        rec.flags & FLAG_BATCH_END,
        0,
        "the record does not close it"
    );
    assert_ne!(
        audit.flags & FLAG_BATCH_END,
        0,
        "the audit record closes the record's batch"
    );
}

/// S2.7 3e removal (nv-stx6's SEAM-16 ruling, module doc). DENY: while the create's `InstallRelease` is unanswered
/// (`install_pending`) the removal is 409 `EXT_INSTALLATION_ACTIVE`, journalling nothing. ALLOW once it settled: 200
/// `InstallationRemoved` (prior `installed`, teardown `drain` by default, no operation), one batch of the version-3
/// record (key 2 `"plugin"`, key 24 = 6, the principal and the key) and `ext.installation.removed` (action 76, prior
/// state 6), no helper request, the view `removed` with `release_kept_reclaim_pending`, the installed count 0; the same
/// key replays; DENY the key under another teardown or ID, and a second removal (the concealed 404); ALLOW the same
/// release created again; after a restart the view still reads `removed` and the key still replays.
#[test]
fn a_settled_plugin_installation_is_removed_and_a_pending_one_is_not() {
    let d = tmp("plugin-remove");
    stage(&d.0);
    // no helper yet: the create's InstallRelease waits (up to 10 s) for an answer, so its operation stays running
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let (id, op) = plugin_created(&h, &admin, "ik_plugin_create_0001");
    // DENY: install_pending is the provider path's pending code, with nothing journalled
    let before = journal_frames(&h).len();
    let (s, _, r) = delete(&h, Some(&admin), Some(PLUGIN_RM_KEY), &id);
    assert_eq!(
        (s, detail(&r)),
        (409, "EXT_INSTALLATION_ACTIVE".to_owned()),
        "{r}"
    );
    assert_eq!(journal_frames(&h).len(), before);
    let (s, _, r) = view(&h, &admin, &id);
    assert_eq!(s, 200, "{r}");
    assert_eq!(
        json(&r)["state_reason"],
        STATE_REASON_INSTALL_PENDING,
        "{r}"
    );
    // the view and the refusal were inside the window: the create is still unsettled after them
    assert_eq!(
        h.packages
            .as_ref()
            .unwrap()
            .operation(
                node_principal(),
                true,
                &OperationId::parse_text(&op).unwrap()
            )
            .unwrap()
            .unwrap()
            .state,
        OperationState::Running
    );
    let helper = FakeHelper::start(&d.0, executes);
    assert_eq!(settled_op(&h, &op).state, OperationState::Succeeded);
    assert_eq!(installed_counts(&h, &admin), (1.into(), 1.into()));

    // ALLOW: settled, the same key (the refusal recorded nothing) removes it
    let before = journal_frames(&h).len();
    let (s, head, r) = delete(&h, Some(&admin), Some(PLUGIN_RM_KEY), &id);
    assert_eq!(s, 200, "{head}{r}");
    assert!(!head.contains("idempotent-replayed"), "{head}");
    let answer: InstallationRemoved = serde_json::from_str(&r).unwrap();
    assert_eq!(answer.installation_id.to_text(), id);
    assert_eq!(
        (
            answer.state.as_str(),
            answer.prior_state.as_str(),
            answer.teardown.as_str(),
            answer.state_reason.as_str(),
            answer.revision.get(),
        ),
        (
            "removed",
            "installed",
            "drain",
            STATE_REASON_RELEASE_KEPT,
            2
        )
    );
    assert!(
        answer.operation.is_none(),
        "a plugin has no provider session to drain: {r}"
    );
    assert_eq!(answer.warnings[0].code, PLUGIN_CHANGE_WARNING_CODE);
    // one batch, in the journal when the answer came: the record, then its event, and nothing else
    let frames = journal_frames(&h);
    assert_eq!(frames.len(), before + 2);
    one_removal_batch(&frames[before], &frames[before + 1]);
    let last = installs(&h).last().cloned().unwrap();
    let removal = last.removal.clone().unwrap();
    assert_eq!(
        (
            last.installation_id.to_text(),
            last.state,
            last.instance,
            last.generation,
            last.artifact,
            last.floor,
            removal.prior,
            removal.key.as_str(),
            removal.teardown,
        ),
        (
            id.clone(),
            InstallationState::Removed,
            Instance::Plugin,
            1,
            plugin().0,
            None,
            InstallationState::Installed,
            PLUGIN_RM_KEY,
            Teardown::Drain,
        )
    );
    let audits = removed_audits(&h);
    assert_eq!(audits.len(), 1);
    let (action, actor, details) = &audits[0];
    assert_eq!(
        *action,
        registry_action("system.plugin_installations.delete")
    );
    assert_eq!(actor.as_slice(), removal.by.as_bytes());
    assert_eq!(
        details,
        &ExtInstallationRemoved {
            installation_id: last.installation_id.as_bytes().to_vec(),
            artifact_digest: plugin().0.to_vec(),
            prior_state: InstallStateCode::Installed as i32,
            teardown: ExtTeardownMode::Drain as i32,
        }
    );
    assert_eq!(InstallStateCode::Installed as i32, 6);
    // the SEAM-19 owner's ruling: key 24 is the audit details' prior_state
    prior_state_is_audited(&h);
    // nothing queued for it: no drain and no Stop (the create's InstallRelease stays the only request)
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(helper.verbs(), ["install_release"]);
    // the view: removed, its release files kept; the count drops it
    let (s, _, v) = view(&h, &admin, &id);
    assert_eq!(s, 200, "{v}");
    let v = json(&v);
    assert_eq!(
        (
            v["state"].as_str(),
            v["desired_state"].as_str(),
            v["state_reason"].as_str(),
            v["revision"].as_str()
        ),
        (
            Some("removed"),
            Some("removed"),
            Some(STATE_REASON_RELEASE_KEPT),
            Some("2")
        )
    );
    assert!(v.get("target_instance").is_none(), "{v}");
    assert_eq!(installed_counts(&h, &admin), (0.into(), 0.into()));

    // ALLOW: the replay answers the first removal, nothing journalled
    let (s, head, again) = delete(&h, Some(&admin), Some(PLUGIN_RM_KEY), &id);
    assert_eq!((s, again.as_str()), (200, r.as_str()));
    assert!(head.contains("idempotent-replayed: true"), "{head}");
    // DENY: the key under another teardown or installation
    let unknown = InstallationId::from_bytes([0x5e; 16]).unwrap().to_text();
    for t in [format!("{id}?teardown=cancel"), unknown] {
        let (s, _, x) = delete(&h, Some(&admin), Some(PLUGIN_RM_KEY), &t);
        assert_eq!(
            (s, detail(&x)),
            (409, "ERR_IDEMPOTENCY_KEY_REUSED".to_owned()),
            "{t}"
        );
    }
    // DENY: removing twice is the concealed 404
    let (s, _, x) = delete(&h, Some(&admin), Some("ik_plugin_remove_0002"), &id);
    assert_eq!((s, json(&x)["code"].as_str()), (404, Some("not_found")));
    assert!(json(&x).get("detail_code").is_none(), "concealed: {x}");
    assert_eq!(journal_frames(&h).len(), before + 2);

    // ALLOW: nothing is in flight and no duplicate rule holds the release: it is created again, a new installation
    let (id2, op2) = plugin_created(&h, &admin, "ik_plugin_create_0002");
    assert_ne!(id2, id);
    assert_eq!(settled_op(&h, &op2).state, OperationState::Succeeded);
    assert_eq!(installed_counts(&h, &admin), (1.into(), 1.into()));
    drop(helper);
    drop(h);

    // restart: the removal record decides the view, and the key still replays the first answer
    let h = install_host(&d.0, Duration::from_secs(10));
    let admin = login(&h);
    let (s, _, v) = view(&h, &admin, &id);
    assert_eq!(s, 200, "{v}");
    let v = json(&v);
    assert_eq!(
        (v["state"].as_str(), v["state_reason"].as_str()),
        (Some("removed"), Some(STATE_REASON_RELEASE_KEPT))
    );
    let (s, head, again) = delete(&h, Some(&admin), Some(PLUGIN_RM_KEY), &id);
    assert_eq!((s, again.as_str()), (200, r.as_str()));
    assert!(head.contains("idempotent-replayed: true"), "{head}");
    assert_eq!(installed_counts(&h, &admin), (1.into(), 1.into()));
}

/// S2.7 3e removal. DENY: the create's key is never the removal's (`ERR_IDEMPOTENCY_KEY_REUSED`, nothing journalled).
/// ALLOW: a `failed` plugin installation (its `InstallRelease` refused) is removed with `?teardown=cancel` recorded as
/// given: prior `failed` in the answer, key 24 and the audit details, no operation, the view `removed`.
#[test]
fn a_failed_plugin_installation_is_removed_with_its_teardown_as_given() {
    let d = tmp("plugin-remove-failed");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, refuses_install);
    let (id, op) = plugin_created(&h, &admin, "ik_plugin_create_0001");
    assert_eq!(settled_op(&h, &op).state, OperationState::Failed);
    drop(helper);
    let target = format!("{id}?teardown=cancel");
    let before = journal_frames(&h).len();
    // DENY: the create's key on this installation
    let (s, _, r) = delete(&h, Some(&admin), Some("ik_plugin_create_0001"), &target);
    assert_eq!(
        (s, detail(&r)),
        (409, "ERR_IDEMPOTENCY_KEY_REUSED".to_owned()),
        "{r}"
    );
    assert_eq!(journal_frames(&h).len(), before);
    // ALLOW
    let (s, _, r) = delete(&h, Some(&admin), Some(PLUGIN_RM_KEY), &target);
    assert_eq!(s, 200, "{r}");
    let answer: InstallationRemoved = serde_json::from_str(&r).unwrap();
    assert_eq!(
        (
            answer.prior_state.as_str(),
            answer.teardown.as_str(),
            answer.revision.get(),
            answer.operation.is_none()
        ),
        ("failed", "cancel", 3, true)
    );
    let frames = journal_frames(&h);
    assert_eq!(frames.len(), before + 2);
    one_removal_batch(&frames[before], &frames[before + 1]);
    let last = installs(&h).last().cloned().unwrap();
    assert_eq!(
        (
            last.state,
            last.instance,
            last.dep_code,
            last.removal.map(|m| (m.prior, m.teardown))
        ),
        (
            InstallationState::Removed,
            Instance::Plugin,
            None,
            Some((InstallationState::Failed, Teardown::Cancel))
        )
    );
    let audits = removed_audits(&h);
    assert_eq!(audits.len(), 1);
    assert_eq!(
        (audits[0].2.prior_state, audits[0].2.teardown),
        (
            InstallStateCode::Failed as i32,
            ExtTeardownMode::Cancel as i32
        )
    );
    prior_state_is_audited(&h);
    let (s, _, v) = view(&h, &admin, &id);
    assert_eq!(s, 200, "{v}");
    let v = json(&v);
    assert_eq!(
        (v["state"].as_str(), v["state_reason"].as_str()),
        (Some("removed"), Some(STATE_REASON_RELEASE_KEPT))
    );
}

/// SEAM-17 INV-MGT-07, SEAM-18 INV-TEL-02 (S2.7 3e removal). DENY: when the removal batch's `fdatasync` fails, the
/// answer is never the 200 (the outcome is unknown, SEAM-20 INV-ERR-13). The batch that failed its sync was the
/// removal's: its frames reached the file whole, so a restart reads the installation `removed`.
#[test]
fn a_plugin_removal_is_answered_only_after_its_batch_is_durable() {
    use crate::journal::store::failpoint::{self, Fault};
    let d = tmp("plugin-remove-sync");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let (id, op) = plugin_created(&h, &admin, "ik_plugin_create_0001");
    assert_eq!(settled_op(&h, &op).state, OperationState::Succeeded);
    drop(helper);
    failpoint::inject(Some(Fault::AppendSyncFails));
    let (s, head, r) = delete(&h, Some(&admin), Some(PLUGIN_RM_KEY), &id);
    failpoint::inject(None);
    // never a 200 before the batch is durable. KNOWN GAP (XO MINOR, 16 Nov; MINOR-LOG): the route answers the store's
    // ERR_OUTCOME_UNKNOWN as a problem without a reconcile reference, which the SEAM-20 problem serializer refuses
    // (INV-ERR-13), so today the connection closes with no answer at all (status 0) instead of a 500 problem. This
    // pins today's behaviour; the reconcile-identity fix (SEAM-20/SEAM-18 ruling owed) changes it to the problem
    assert_eq!(
        s, 0,
        "today the connection closes with no answer: {s} {head} {r}"
    );
    assert!(!head.starts_with("HTTP/1.1 2"), "{head}");
    drop(h);
    let h = install_host(&d.0, Duration::from_secs(10));
    let admin = login(&h);
    let last = installs(&h).last().cloned().unwrap();
    assert_eq!(
        (
            last.installation_id.to_text(),
            last.state,
            last.removal.map(|m| (m.prior, m.key))
        ),
        (
            id.clone(),
            InstallationState::Removed,
            Some((InstallationState::Installed, PLUGIN_RM_KEY.to_owned()))
        )
    );
    let (s, _, v) = view(&h, &admin, &id);
    assert_eq!(
        (s, json(&v)["state"].as_str()),
        (200, Some("removed")),
        "{v}"
    );
}

/// SEAM-20 INV-ERR-13, nv-stx's ruling (c), on the removal: the removal batch (the `removed` record and
/// `ext.installation.removed`) lands whole and its `fdatasync` fails. DENY: no 200 and no definite failure; the answer
/// is the outcome-unknown problem with the key's fingerprint as its reconcile reference. ALLOW, the reconcile (SEAM-18
/// R31): after a restart the same key and teardown replay the 200 of the batch that did land and journal nothing: one
/// `removed` record carrying the key and one `ext.installation.removed` event.
#[test]
fn a_removal_whose_fdatasync_fails_is_outcome_unknown_and_its_key_reconciles_it() {
    let d = tmp("install-remove-sync");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let (id, _) = installed_with_op(&h, &admin);
    // the create's UnitControl Start is taken before the helper goes (see the first test)
    assert_eq!(helper.verbs_after(3).len(), 3);
    drop(helper);
    let (s, _, r) = patch(
        &h,
        &admin,
        Some("ik_install_disable_01"),
        &id,
        Some("\"r2\""),
        &desired("disabled"),
    );
    assert_eq!(s, 202, "{r}");
    drop(h);

    // a restart, nothing running, as in the first test; then the removal's fdatasync fails
    let h = install_host(&d.0, Duration::from_secs(10));
    let admin = login(&h);
    let target = format!("{id}?teardown=cancel");
    let (s, _, r) = with_sync_failing(|| delete(&h, Some(&admin), Some(RM_KEY), &target));
    assert_outcome_unknown(s, &r, RM_KEY);
    drop(h);

    let h = install_host(&d.0, Duration::from_secs(10));
    let admin = login(&h);
    let removed = |h: &Arc<ClaimHost>| {
        installs(h)
            .into_iter()
            .filter(|r| r.removal.as_ref().is_some_and(|m| m.key == RM_KEY))
            .count()
    };
    assert_eq!(removed(&h), 1, "the unacknowledged batch is on disk");
    let journalled = journal_frames(&h).len();
    let (s, head, r) = delete(&h, Some(&admin), Some(RM_KEY), &target);
    assert_eq!(s, 200, "{r}");
    assert!(head.contains("idempotent-replayed: true"), "{head}");
    let answer: InstallationRemoved = serde_json::from_str(&r).unwrap();
    assert_eq!(
        (
            answer.installation_id.to_text(),
            answer.state.as_str(),
            answer.teardown.as_str()
        ),
        (id, "removed", "cancel")
    );
    assert_eq!(
        journal_frames(&h).len(),
        journalled,
        "the replay journals nothing"
    );
    assert_eq!(removed(&h), 1);
    assert_eq!(removed_audits(&h).len(), 1);
}
