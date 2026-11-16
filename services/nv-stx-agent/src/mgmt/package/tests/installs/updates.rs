//! S2.2 task 5b: `PATCH /v1/system/plugin-installations/{installation_id}` (`system.plugin_installations.update`) and
//! `GET …/{installation_id}` (`system.plugin_installations.get`) on `agent.mgmt`, over a real packages store and host
//! journal, after a create the fake helper settles. The PATCH records the desired state only: the record's effective
//! `state` never moves with it (ADMIN §3 L103; the SEAM-16 owner's guards).
//!
//! - DENY: no `If-Match` is 428 `ERR_PRECONDITION_REQUIRED`, a stale one (or one not in the `"r<n>"` ETag form) 412
//!   `ERR_REVISION_CONFLICT`, the restricted claim session 403, no key 400; a key reused with another body is
//!   `ERR_IDEMPOTENCY_KEY_REUSED`; `removed`, `release`, a bad state, an unknown or malformed ID are refused; an enable
//!   of a revoked installation is `DEP_ARTIFACT_REVOKED`, of a failed one `ERR_UNSUPPORTED`; any PATCH while an
//!   install is pending is 409 `DEP_GENERATION_CONFLICT`. Each journals nothing.
//! - ALLOW: `disabled` at the current revision records desired `disabled` (payload version 2) with the effective
//!   state still `active` at the same generation, the operation already succeeded, `ext.installation.disabled` with
//!   the old and new revision; the same key and body replay; the desired state it already has is a no-op that
//!   journals nothing; `enabled` records desired `enabled` (`ext.installation.enabled`); a disable of a revoked or a
//!   failed installation records the desired state only; a restarted host reads the version-2 record.
//! - The view: ALLOW node.admin (200, the effective and desired state, `ETag` `"r<n>"`); DENY the restricted session
//!   (403) and an unknown or malformed ID (the concealed 404).

use nv_stx_config::installation_record::DesiredState;
use nv_stx_mgmt_api::operation::Origin;
use nv_stx_telemetry::audit::proto::ExtDesiredState;
use nv_stx_types::id::InstallationId;

use super::*;

const PATCH_KEY: &str = "ik_install_update_0001";

/// `PATCH …/{id}` with `token`, `key` and `if_match` (absent when `None`).
pub(super) fn patch(
    h: &Arc<ClaimHost>,
    token: &str,
    key: Option<&str>,
    id: &str,
    if_match: Option<&str>,
    body: &[u8],
) -> (u16, String, String) {
    let mut extra = String::new();
    if let Some(k) = key {
        extra.push_str(&format!("idempotency-key: {k}\r\n"));
    }
    if let Some(m) = if_match {
        extra.push_str(&format!("if-match: {m}\r\n"));
    }
    ask(
        h,
        request(
            "PATCH",
            &format!("{INSTALLATIONS_PATH}/{id}"),
            Some(token),
            &extra,
            body,
        ),
    )
}

/// `GET …/{id}` with `token`.
pub(super) fn view(h: &Arc<ClaimHost>, token: &str, id: &str) -> (u16, String, String) {
    ask(
        h,
        request(
            "GET",
            &format!("{INSTALLATIONS_PATH}/{id}"),
            Some(token),
            "",
            b"",
        ),
    )
}

pub(super) fn desired(state: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({ "desired_state": state })).unwrap()
}

/// The SEAM-17 route-registry row's `audit_code` for `operation`, read from the generated registry rather than written
/// as a number, so these tests follow a renumbered row.
pub(super) fn registry_action(operation: &str) -> u32 {
    let row = nv_stx_mgmt_api::ROUTES
        .iter()
        .find(|r| r.operation.0 == operation)
        .unwrap_or_else(|| panic!("{operation} has no registry row"));
    u32::from(
        row.audit_code
            .unwrap_or_else(|| panic!("{operation} has no audit_code")),
    )
}

/// The `ext.installation.*` audit records' (kind, action), in order.
pub(super) fn install_actions(h: &Arc<ClaimHost>) -> Vec<(u32, u32)> {
    journal_frames(h)
        .iter()
        .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
        .filter_map(|f| {
            let ev = nv_stx_telemetry::audit::decode(&f.payload).unwrap();
            let e = ev.event();
            match e.details.as_ref().and_then(|d| d.details.as_ref()) {
                Some(
                    Details::ExtInstallationActivating(_)
                    | Details::ExtInstallationActivated(_)
                    | Details::ExtInstallationFailed(_)
                    | Details::ExtInstallationDisabled(_)
                    | Details::ExtInstallationEnabled(_),
                ) => Some((e.kind_code, e.action)),
                _ => None,
            }
        })
        .collect()
}

/// The desired-state audit records' (kind, old revision, new revision, desired state), in order (INV-TEL-43).
fn desired_audits(h: &Arc<ClaimHost>) -> Vec<(u32, u64, u64, i32)> {
    journal_frames(h)
        .iter()
        .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
        .filter_map(|f| {
            let ev = nv_stx_telemetry::audit::decode(&f.payload).unwrap();
            let e = ev.event();
            match e.details.as_ref().and_then(|d| d.details.as_ref()) {
                Some(Details::ExtInstallationDisabled(x) | Details::ExtInstallationEnabled(x)) => {
                    Some((e.kind_code, x.old_revision, x.new_revision, x.desired_state))
                }
                _ => None,
            }
        })
        .collect()
}

/// The payload versions of the journal's `0x8032` frames, in order.
fn install_versions(h: &Arc<ClaimHost>) -> Vec<u16> {
    journal_frames(h)
        .iter()
        .filter(|f| f.record_type == irec::RECORD_TYPE)
        .map(|f| f.payload_version)
        .collect()
}

/// The records' (effective state, desired state), in order.
fn states(h: &Arc<ClaimHost>) -> Vec<(InstallationState, DesiredState)> {
    installs(h).iter().map(|r| (r.state, r.desired)).collect()
}

/// Appends `r` to the host journal as its own batch (a state no route writes yet: revoked).
pub(super) fn append_record(h: &Arc<ClaimHost>, r: &InstallationRecord) {
    h.packages
        .as_ref()
        .unwrap()
        .journal
        .lock()
        .unwrap()
        .append_batch(&[(
            irec::RECORD_TYPE,
            r.payload_version(),
            irec::encode(r).unwrap(),
        )])
        .unwrap();
}

/// Creates and settles a `cp-023` installation from generation 0 with the admin `token`; returns its ID text.
pub(super) fn installed(h: &Arc<ClaimHost>, token: &str) -> String {
    installed_with_op(h, token).0
}

/// [`installed`], with the create's operation ID text.
pub(super) fn installed_with_op(h: &Arc<ClaimHost>, token: &str) -> (String, String) {
    let (s, _, r) = create(h, token, KEY, &body(&provider(), "cp-023", "0"));
    assert_eq!(s, 202, "{r}");
    let v = json(&r);
    let op = v["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(h, &op).state, OperationState::Succeeded);
    (v["installation_id"].as_str().unwrap().to_owned(), op)
}

/// The update's rules (module doc; If-Match per SEAM-17 INV-MGT-11): the precondition pair, the authority and key
/// DENYs, then the no-op, disable, replay, enable and a restart, each with the effective state unchanged.
#[test]
fn an_update_records_the_desired_state_and_leaves_the_effective_one() {
    let d = tmp("install-update");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (restricted, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let (id, create_op) = installed_with_op(&h, &admin);
    // the create's UnitControl Start (S2.2 task 5d-b-1) is taken before the helper goes, so no install worker is left
    // waiting on it (holding the store) when the test restarts the host
    assert_eq!(helper.verbs_after(3).len(), 3);
    drop(helper);
    // a settled create is two records: revision 2, ETag "r2"
    assert_eq!(installs(&h).len(), 2);
    let action = registry_action("system.plugin_installations.update");
    let disable = desired("disabled");

    // DENY: each refused with nothing journalled
    let journalled = journal_frames(&h).len();
    let (s, _, r) = patch(&h, &admin, Some(PATCH_KEY), &id, None, &disable);
    assert_eq!(
        (s, detail(&r)),
        (428, "ERR_PRECONDITION_REQUIRED".to_owned())
    );
    for stale in ["\"r1\"", "\"r3\"", "r2", "\"2\""] {
        let (s, _, r) = patch(&h, &admin, Some(PATCH_KEY), &id, Some(stale), &disable);
        assert_eq!(
            (s, detail(&r)),
            (412, "ERR_REVISION_CONFLICT".to_owned()),
            "{stale}"
        );
    }
    let (s, _, r) = patch(
        &h,
        &restricted,
        Some(PATCH_KEY),
        &id,
        Some("\"r2\""),
        &disable,
    );
    assert_eq!((s, detail(&r)), (403, "AUZ_DENIED".to_owned()));
    let (s, _, r) = patch(&h, &admin, None, &id, Some("\"r2\""), &disable);
    assert_eq!(
        (s, detail(&r)),
        (400, "ERR_IDEMPOTENCY_KEY_REQUIRED".to_owned())
    );
    assert_eq!(journal_frames(&h).len(), journalled);

    // ALLOW: enable of an enabled installation is a no-op: nothing journalled, the operation that set it (the
    // create's) and the current revision
    let (s, head, r) = patch(
        &h,
        &admin,
        Some("ik_install_update_noop1"),
        &id,
        Some("\"r2\""),
        &desired("enabled"),
    );
    assert_eq!(s, 202, "{r}");
    let v = json(&r);
    assert_eq!(
        (v["operation"]["id"].as_str(), v["revision"].as_str()),
        (Some(create_op.as_str()), Some("2"))
    );
    assert!(
        head.to_ascii_lowercase()
            .contains(&format!("location: /v1/operations/{create_op}")),
        "{head}"
    );
    assert_eq!(journal_frames(&h).len(), journalled);

    // ALLOW: disable at revision 2 records the desired state only
    let (s, head, r) = patch(&h, &admin, Some(PATCH_KEY), &id, Some("\"r2\""), &disable);
    assert_eq!(s, 202, "{r}");
    let v = json(&r);
    assert_eq!(v["installation_id"], id.as_str());
    assert_eq!(v["operation"]["kind"], "plugin_installation");
    assert_eq!(v["operation"]["state"], "succeeded");
    assert_eq!(v["warnings"][0]["code"], PLUGIN_CHANGE_WARNING_CODE);
    assert_eq!(v["revision"], "3");
    let op = v["operation"]["id"].as_str().unwrap().to_owned();
    assert!(
        head.to_ascii_lowercase()
            .contains(&format!("location: /v1/operations/{op}")),
        "{head}"
    );
    assert_eq!(
        states(&h),
        [
            (InstallationState::Activating, DesiredState::Enabled),
            (InstallationState::Active, DesiredState::Enabled),
            // the effective state stays active: the unit was not stopped
            (InstallationState::Active, DesiredState::Disabled),
        ]
    );
    let recs = installs(&h);
    assert_eq!(recs[2].generation, recs[1].generation);
    assert_eq!(recs[2].installation_id, recs[1].installation_id);
    assert_eq!(install_versions(&h), [1, 1, 2]);
    assert_eq!(
        install_actions(&h).last(),
        Some(&(kinds::EXT_INSTALLATION_DISABLED, action))
    );
    assert_eq!(
        desired_audits(&h),
        [(
            kinds::EXT_INSTALLATION_DISABLED,
            2,
            3,
            ExtDesiredState::Disabled as i32
        )]
    );
    let rec = settled_op(&h, &op);
    assert_eq!(
        (rec.state, rec.rev, rec.origin),
        (OperationState::Succeeded, 1, Origin::HttpNode)
    );
    let first = r;
    // the view: effective active, desired disabled, the unit edge pending, ETag "r3"
    let (s, head, r) = view(&h, &admin, &id);
    assert_eq!(s, 200, "{r}");
    assert!(head.to_ascii_lowercase().contains("etag: \"r3\""), "{head}");
    let v = json(&r);
    assert_eq!(
        (
            v["state"].as_str(),
            v["desired_state"].as_str(),
            v["state_reason"].as_str(),
            v["revision"].as_str()
        ),
        (
            Some("active"),
            Some("disabled"),
            Some("pending_unit_edge"),
            Some("3")
        )
    );

    // the same key and body replay the first answer, even though the revision moved on; another body is refused
    let (s, head, again) = patch(&h, &admin, Some(PATCH_KEY), &id, Some("\"r2\""), &disable);
    assert_eq!((s, again.as_str()), (202, first.as_str()));
    assert!(
        head.to_ascii_lowercase()
            .contains("idempotent-replayed: true")
    );
    let (s, _, e) = patch(
        &h,
        &admin,
        Some(PATCH_KEY),
        &id,
        Some("\"r3\""),
        &desired("enabled"),
    );
    assert_eq!(detail(&e), "ERR_IDEMPOTENCY_KEY_REUSED", "{s} {e}");
    // a create's key is no update's
    let (s, _, e) = patch(&h, &admin, Some(KEY), &id, Some("\"r3\""), &disable);
    assert_eq!(detail(&e), "ERR_IDEMPOTENCY_KEY_REUSED", "{s} {e}");
    // the desired state it already has: a no-op naming the disable's operation at revision 3
    let journalled = journal_frames(&h).len();
    let (s, _, r) = patch(
        &h,
        &admin,
        Some("ik_install_update_noop2"),
        &id,
        Some("\"r3\""),
        &disable,
    );
    assert_eq!(s, 202, "{r}");
    let v = json(&r);
    assert_eq!(
        (v["operation"]["id"].as_str(), v["revision"].as_str()),
        (Some(op.as_str()), Some("3"))
    );
    assert_eq!(journal_frames(&h).len(), journalled);
    // the revision moved: the old one is now stale
    let (s, _, e) = patch(
        &h,
        &admin,
        Some("ik_install_update_0002"),
        &id,
        Some("\"r2\""),
        &desired("enabled"),
    );
    assert_eq!((s, detail(&e)), (412, "ERR_REVISION_CONFLICT".to_owned()));

    // ALLOW: enable at revision 3 records desired enabled, the effective state still active
    let (s, _, r) = patch(
        &h,
        &admin,
        Some("ik_install_update_0003"),
        &id,
        Some("\"r3\""),
        &desired("enabled"),
    );
    assert_eq!(s, 202, "{r}");
    assert_eq!(json(&r)["revision"], "4");
    assert_eq!(
        states(&h).last(),
        Some(&(InstallationState::Active, DesiredState::Enabled))
    );
    assert_eq!(install_versions(&h), [1, 1, 2, 1]);
    assert_eq!(
        install_actions(&h).last(),
        Some(&(kinds::EXT_INSTALLATION_ENABLED, action))
    );
    assert_eq!(
        desired_audits(&h).last(),
        Some(&(
            kinds::EXT_INSTALLATION_ENABLED,
            3,
            4,
            ExtDesiredState::Enabled as i32
        ))
    );
    let (_, _, r) = view(&h, &admin, &id);
    assert!(json(&r).get("state_reason").is_none(), "{r}");

    // a restarted host reads the version-2 frame and serves the next revision
    drop(h);
    let h = install_host(&d.0, Duration::from_secs(10));
    let admin = login(&h);
    let (s, _, r) = patch(
        &h,
        &admin,
        Some("ik_install_update_0004"),
        &id,
        Some("\"r4\""),
        &disable,
    );
    assert_eq!(s, 202, "{r}");
    assert_eq!(install_versions(&h), [1, 1, 2, 1, 2]);
    // the effective installation is still active at generation 1: the next create still expects 1
    let (s, _, r) = create(
        &h,
        &admin,
        "ik_install_create_0002",
        &body(&provider(), "cp-023", "0"),
    );
    assert_eq!(detail(&r), "DEP_GENERATION_CONFLICT", "{s} {r}");
}

/// DENY, each with nothing journalled: an unknown and a malformed ID (the concealed 404), `removed`, `release` and
/// `config` (`ERR_UNSUPPORTED`), a missing or unknown state and an unknown member (`MGT_FIELD_INVALID`); the enable of
/// a failed installation (`ERR_UNSUPPORTED`: its retry edge is a later slice). ALLOW: a valid disable at the same
/// revision, and the disable of the failed installation, which records the desired state only.
#[test]
fn update_refusals_journal_nothing() {
    let d = tmp("install-update-refusals");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let id = installed(&h, &admin);
    drop(helper);
    let unknown = InstallationId::from_bytes([0x5e; 16]).unwrap().to_text();
    for (target, b, want) in [
        (unknown.as_str(), desired("disabled"), "not_found"),
        ("in_not-an-id", desired("disabled"), "not_found"),
        (id.as_str(), desired("removed"), "ERR_UNSUPPORTED"),
        (
            id.as_str(),
            br#"{"desired_state":"disabled","release":{}}"#.to_vec(),
            "ERR_UNSUPPORTED",
        ),
        (
            id.as_str(),
            br#"{"desired_state":"disabled","config":{}}"#.to_vec(),
            "ERR_UNSUPPORTED",
        ),
        (id.as_str(), desired("active"), "MGT_FIELD_INVALID"),
        (id.as_str(), b"{}".to_vec(), "MGT_FIELD_INVALID"),
        (
            id.as_str(),
            br#"{"desired_state":"disabled","x":1}"#.to_vec(),
            "MGT_FIELD_INVALID",
        ),
    ] {
        let (s, _, r) = patch(
            &h,
            &admin,
            Some("ik_install_refused_01"),
            target,
            Some("\"r2\""),
            &b,
        );
        // the concealed 404 carries `code` `not_found` and no detail code
        assert_eq!(detail(&r), want, "{target} {s} {r}");
        assert_eq!(s == 404, want == "not_found", "{target} {s} {r}");
    }
    assert_eq!(installs(&h).len(), 2);
    // PRESERVE
    let (s, _, r) = patch(
        &h,
        &admin,
        Some("ik_install_refused_02"),
        &id,
        Some("\"r2\""),
        &desired("disabled"),
    );
    assert_eq!(s, 202, "{r}");

    // a failed installation: its enable is unsupported, its disable records the desired state only
    let d = tmp("install-update-failed");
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
    let (s, _, r) = patch(
        &h,
        &admin,
        Some(PATCH_KEY),
        &failed,
        Some("\"r2\""),
        &desired("enabled"),
    );
    assert_eq!((s, detail(&r)), (501, "ERR_UNSUPPORTED".to_owned()), "{r}");
    assert_eq!(installs(&h).len(), 2);
    let (s, _, r) = patch(
        &h,
        &admin,
        Some("ik_install_failed_disable"),
        &failed,
        Some("\"r2\""),
        &desired("disabled"),
    );
    assert_eq!(s, 202, "{r}");
    let last = installs(&h).last().cloned().unwrap();
    assert_eq!(
        (last.state, last.desired, last.dep_code.is_some()),
        (InstallationState::Failed, DesiredState::Disabled, true)
    );
}

/// The SEAM-16 owner's guards on a revoked installation and on a pending install. DENY: the enable of a revoked
/// installation (`DEP_ARTIFACT_REVOKED`), and any PATCH while its install is pending (409 `DEP_GENERATION_CONFLICT`),
/// each journalling nothing. ALLOW: the disable of the revoked installation records desired `disabled` with the
/// effective state still `revoked` and its floor kept.
#[test]
fn a_revoked_installation_takes_only_a_disable_and_a_pending_one_neither() {
    let d = tmp("install-update-revoked");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let id = installed(&h, &admin);
    drop(helper);
    let revoked = InstallationRecord {
        state: InstallationState::Revoked,
        floor: Some(1),
        ..installs(&h).last().cloned().unwrap()
    };
    append_record(&h, &revoked);
    let journalled = journal_frames(&h).len();
    let (s, _, r) = patch(
        &h,
        &admin,
        Some(PATCH_KEY),
        &id,
        Some("\"r3\""),
        &desired("enabled"),
    );
    assert_eq!(
        (s, detail(&r)),
        (403, "DEP_ARTIFACT_REVOKED".to_owned()),
        "{r}"
    );
    assert_eq!(journal_frames(&h).len(), journalled);
    let (s, _, r) = patch(
        &h,
        &admin,
        Some("ik_install_revoked_disable"),
        &id,
        Some("\"r3\""),
        &desired("disabled"),
    );
    assert_eq!(s, 202, "{r}");
    let last = installs(&h).last().cloned().unwrap();
    assert_eq!(
        (last.state, last.floor, last.desired),
        (InstallationState::Revoked, Some(1), DesiredState::Disabled)
    );
    let (_, _, r) = view(&h, &admin, &id);
    let v = json(&r);
    assert_eq!(
        (v["state"].as_str(), v["desired_state"].as_str()),
        (Some("revoked"), Some("disabled"))
    );
    assert!(v.get("state_reason").is_none(), "{r}");

    // a pending install: no helper answers, so the record stays activating and its operation is not terminal
    let d = tmp("install-update-pending");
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
    for (n, state) in ["disabled", "enabled"].into_iter().enumerate() {
        let (s, _, r) = patch(
            &h,
            &admin,
            Some(&format!("ik_install_pending_{n}")),
            &pending,
            Some("\"r1\""),
            &desired(state),
        );
        assert_eq!(
            (s, detail(&r)),
            (409, "DEP_GENERATION_CONFLICT".to_owned()),
            "{state}: {r}"
        );
    }
    assert_eq!(journal_frames(&h).len(), journalled);
}

/// The local view (SEAM-17 §3.14.3). ALLOW: node.admin reads the installation, its effective and desired state, and
/// its revision as the `ETag` and the PATCH's `If-Match`. DENY: the restricted session (403); an unknown and a
/// malformed ID are one concealed 404 (no detail code, the same body but its request ID).
#[test]
fn the_view_shows_the_installation_and_its_revision() {
    let d = tmp("install-view");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (restricted, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let id = installed(&h, &admin);
    drop(helper);
    let (s, head, r) = view(&h, &admin, &id);
    assert_eq!(s, 200, "{r}");
    let v: nv_stx_mgmt_api::installation::InstallationView = serde_json::from_str(&r).unwrap();
    assert_eq!(v.installation_id.to_text(), id);
    assert_eq!(
        (
            v.target_instance.as_deref(),
            v.artifact_digest,
            v.generation.get(),
            v.state.as_str(),
            v.desired_state.as_str(),
            v.revision.get(),
            v.dep_code,
            v.state_reason
        ),
        (
            Some("cp-023"),
            provider(),
            1,
            "active",
            "enabled",
            2,
            None,
            None
        )
    );
    let etag = head
        .lines()
        .find_map(|l| {
            l.to_ascii_lowercase()
                .strip_prefix("etag: ")
                .map(str::to_owned)
        })
        .unwrap();
    assert_eq!(etag, "\"r2\"");
    // the ETag is the PATCH's If-Match
    let (s, _, r) = patch(
        &h,
        &admin,
        Some(PATCH_KEY),
        &id,
        Some(&etag),
        &desired("disabled"),
    );
    assert_eq!(s, 202, "{r}");
    // DENY
    let (s, _, r) = view(&h, &restricted, &id);
    assert_eq!((s, detail(&r)), (403, "AUZ_DENIED".to_owned()));
    let unknown = InstallationId::from_bytes([0x5e; 16]).unwrap().to_text();
    let mut bodies = Vec::new();
    for target in [unknown.as_str(), "in_not-an-id"] {
        let (s, _, r) = view(&h, &admin, target);
        assert_eq!(s, 404, "{target}: {r}");
        let mut v = json(&r);
        assert!(v.get("detail_code").is_none(), "concealed: {r}");
        v.as_object_mut().unwrap().remove("request_id");
        bodies.push(v);
    }
    assert_eq!(bodies[0], bodies[1]);
}

/// The SEAM-17 owner's view-only ruling (nv-stx3, 16 November 2026), items 1-3: the installation the run set selects
/// for its instance reads `current: true`, and its view has no `superseded_by` member at all (absent, never `null`).
/// `current` is the selection, not liveness or the desired state: no provider runs in this bed, and after a disable it
/// is still the selected installation.
#[test]
fn a_current_installation_reads_current_and_names_no_successor() {
    let d = tmp("install-view-current");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let id = installed(&h, &admin);
    assert_eq!(helper.verbs_after(3).len(), 3);
    drop(helper);
    let check = |h: &Arc<ClaimHost>| {
        let (s, _, r) = view(h, &admin, &id);
        assert_eq!(s, 200, "{r}");
        let v = json(&r);
        assert_eq!(v["current"], serde_json::Value::Bool(true), "{r}");
        assert!(
            !v.as_object().unwrap().contains_key("superseded_by"),
            "absent, not null: {r}"
        );
    };
    check(&h);
    let (s, _, r) = patch(
        &h,
        &admin,
        Some(PATCH_KEY),
        &id,
        Some("\"r2\""),
        &desired("disabled"),
    );
    assert_eq!(s, 202, "{r}");
    check(&h);
}

/// SEAM-20 INV-ERR-13, nv-stx's ruling (c), on the update: the desired-state batch (record, operation, audit) lands
/// whole and its `fdatasync` fails. DENY: no 202 and no definite failure; the answer is the outcome-unknown problem
/// with the key's fingerprint as its reconcile reference. ALLOW, the reconcile (SEAM-18 R31): after a restart the same
/// key and `If-Match` replay the 202 of the batch that did land (revision 3) and journal nothing: one disabled record and
/// one `ext.installation.disabled` event.
#[test]
fn an_update_whose_fdatasync_fails_is_outcome_unknown_and_its_key_reconciles_it() {
    let d = tmp("install-update-sync");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let id = installed(&h, &admin);
    // the create's UnitControl Start is taken before the helper goes, so no worker holds the store at the restart
    assert_eq!(helper.verbs_after(3).len(), 3);
    drop(helper);
    let disable = desired("disabled");
    let (s, _, r) =
        with_sync_failing(|| patch(&h, &admin, Some(PATCH_KEY), &id, Some("\"r2\""), &disable));
    assert_outcome_unknown(s, &r, PATCH_KEY);
    drop(h);

    let h = install_host(&d.0, Duration::from_secs(10));
    let admin = login(&h);
    assert_eq!(
        states(&h),
        [
            (InstallationState::Activating, DesiredState::Enabled),
            (InstallationState::Active, DesiredState::Enabled),
            (InstallationState::Active, DesiredState::Disabled),
        ],
        "the unacknowledged batch is on disk"
    );
    let journalled = journal_frames(&h).len();
    let (s, head, r) = patch(&h, &admin, Some(PATCH_KEY), &id, Some("\"r2\""), &disable);
    assert_eq!(s, 202, "{r}");
    assert!(
        head.to_ascii_lowercase()
            .contains("idempotent-replayed: true"),
        "{head}"
    );
    let v = json(&r);
    assert_eq!(
        (v["installation_id"].as_str(), v["revision"].as_str()),
        (Some(id.as_str()), Some("3"))
    );
    assert_eq!(
        journal_frames(&h).len(),
        journalled,
        "the replay journals nothing"
    );
    assert_eq!(installs(&h).len(), 3);
    assert_eq!(
        desired_audits(&h),
        [(
            kinds::EXT_INSTALLATION_DISABLED,
            2,
            3,
            ExtDesiredState::Disabled as i32
        )]
    );
}

/// nv-stx's ruling (c), condition 2: a read never raises `ERR_OUTCOME_UNKNOWN`. The view journals nothing, so with every
/// append's `fdatasync` failing it still answers 200 and writes no frame. Once a mutation's failed `fdatasync` has left
/// the journal read-only (that PATCH is the outcome-unknown problem), the session check's store write (the idle
/// extension, in the host journal) fails, and the view is the retryable refusal: 503 `dependency_unavailable`, retry
/// `backoff`, effect `none`, no reconcile reference, nothing journalled.
#[test]
fn the_view_never_raises_outcome_unknown_when_the_journal_cannot_sync() {
    let d = tmp("install-view-sync");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let id = installed(&h, &admin);
    assert_eq!(helper.verbs_after(3).len(), 3);
    drop(helper);
    let before = journal_frames(&h).len();
    let (s, head, r) = with_sync_failing(|| view(&h, &admin, &id));
    assert_eq!(s, 200, "{r}");
    assert!(head.to_ascii_lowercase().contains("etag: \"r2\""), "{head}");
    assert_eq!(json(&r)["installation_id"], id.as_str());
    assert_eq!(
        journal_frames(&h).len(),
        before,
        "the view journals nothing"
    );
    // the journal read-only after a mutation's failed fdatasync
    let (s, _, r) = with_sync_failing(|| {
        patch(
            &h,
            &admin,
            Some(PATCH_KEY),
            &id,
            Some("\"r2\""),
            &desired("disabled"),
        )
    });
    assert_outcome_unknown(s, &r, PATCH_KEY);
    let (s, _, r) = view(&h, &admin, &id);
    let v = json(&r);
    assert_eq!(
        (
            s,
            v["code"].as_str(),
            v["retry"]["class"].as_str(),
            v["effect"].as_str()
        ),
        (
            503,
            Some("dependency_unavailable"),
            Some("backoff"),
            Some("none")
        ),
        "{r}"
    );
    assert_ne!(v["detail_code"], "ERR_OUTCOME_UNKNOWN", "{r}");
    assert!(v.get("reconcile").is_none(), "{r}");
    assert_eq!(journal_frames(&h).len(), before);
}
