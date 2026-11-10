//! S2.2 task 5b: `PATCH /v1/system/plugin-installations/{installation_id}` (`system.plugin_installations.update`) on
//! `agent.mgmt`, over a real packages store and host journal, after a create the fake helper settles.
//!
//! - DENY: no `If-Match` is 428 `ERR_PRECONDITION_REQUIRED`, a stale one 412 `ERR_REVISION_CONFLICT`, the restricted
//!   claim session 403, no key 400; a key reused with another body is `ERR_IDEMPOTENCY_KEY_REUSED`; `removed`,
//!   `release`, a bad state, an unknown or malformed ID and a failed installation are refused. Each journals nothing.
//! - ALLOW: `disabled` at the current revision moves `active` to `staged` (payload version 2) at the same generation,
//!   with the operation already succeeded and `ext.installation.disabled` (the update row's audit_code); the same
//!   key and body replay; `enabled` returns it to `active`; a restarted host reads the version-2 record and serves
//!   the next revision.

use nv_stx_mgmt_api::operation::Origin;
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

pub(super) fn desired(state: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({ "desired_state": state })).unwrap()
}

/// The SEAM-17 route-registry row's `audit_code` for `operation`, read from the generated registry rather than written
/// as a number, so these tests follow a renumbered row (the create's duplicate 25 moves to 73).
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
                    | Details::ExtInstallationDisabled(_),
                ) => Some((e.kind_code, e.action)),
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

/// Creates and settles a `cp-023` installation from generation 0 with the admin `token`; returns its ID text.
pub(super) fn installed(h: &Arc<ClaimHost>, token: &str) -> String {
    let (s, _, r) = create(h, token, KEY, &body(&provider(), "cp-023", "0"));
    assert_eq!(s, 202, "{r}");
    let v = json(&r);
    let op = v["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(h, &op).state, OperationState::Succeeded);
    v["installation_id"].as_str().unwrap().to_owned()
}

/// The update's rules (module doc; If-Match per SEAM-17 INV-MGT-11, the edges of SEAM-16 §3.7.2): the precondition
/// pair, the authority and key DENYs, then disable, replay, enable and a restart.
#[test]
fn an_update_needs_if_match_and_moves_active_and_staged() {
    let d = tmp("install-update");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (restricted, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let id = installed(&h, &admin);
    drop(helper);
    // a settled create is two records: revision "2"
    assert_eq!(installs(&h).len(), 2);
    let disable = desired("disabled");

    // DENY: each refused with nothing journalled
    let (s, _, r) = patch(&h, &admin, Some(PATCH_KEY), &id, None, &disable);
    assert_eq!(
        (s, detail(&r)),
        (428, "ERR_PRECONDITION_REQUIRED".to_owned())
    );
    let (s, _, r) = patch(&h, &admin, Some(PATCH_KEY), &id, Some("\"1\""), &disable);
    assert_eq!((s, detail(&r)), (412, "ERR_REVISION_CONFLICT".to_owned()));
    let (s, _, r) = patch(&h, &admin, Some(PATCH_KEY), &id, Some("2"), &disable);
    assert_eq!((s, detail(&r)), (412, "ERR_REVISION_CONFLICT".to_owned()));
    let (s, _, r) = patch(
        &h,
        &restricted,
        Some(PATCH_KEY),
        &id,
        Some("\"2\""),
        &disable,
    );
    assert_eq!((s, detail(&r)), (403, "AUZ_DENIED".to_owned()));
    let (s, _, r) = patch(&h, &admin, None, &id, Some("\"2\""), &disable);
    assert_eq!(
        (s, detail(&r)),
        (400, "ERR_IDEMPOTENCY_KEY_REQUIRED".to_owned())
    );
    assert_eq!(installs(&h).len(), 2);
    assert_eq!(install_actions(&h).len(), 2);

    // ALLOW: disable at revision 2
    let (s, head, r) = patch(&h, &admin, Some(PATCH_KEY), &id, Some("\"2\""), &disable);
    assert_eq!(s, 202, "{r}");
    let v = json(&r);
    assert_eq!(v["installation_id"], id.as_str());
    assert_eq!(v["operation"]["kind"], "plugin_installation");
    assert_eq!(v["operation"]["state"], "succeeded");
    assert_eq!(v["warnings"][0]["code"], PLUGIN_CHANGE_WARNING_CODE);
    let op = v["operation"]["id"].as_str().unwrap().to_owned();
    assert!(
        head.to_ascii_lowercase()
            .contains(&format!("location: /v1/operations/{op}")),
        "{head}"
    );
    let recs = installs(&h);
    let states: Vec<_> = recs.iter().map(|r| r.state).collect();
    assert_eq!(
        states,
        [
            InstallationState::Activating,
            InstallationState::Active,
            InstallationState::Staged
        ]
    );
    assert_eq!(recs[2].generation, recs[1].generation);
    assert_eq!(recs[2].installation_id, recs[1].installation_id);
    assert_eq!(install_versions(&h), [1, 1, 2]);
    assert_eq!(
        install_actions(&h).last(),
        Some(&(
            kinds::EXT_INSTALLATION_DISABLED,
            registry_action("system.plugin_installations.update")
        ))
    );
    let rec = settled_op(&h, &op);
    assert_eq!(
        (rec.state, rec.rev, rec.origin),
        (OperationState::Succeeded, 1, Origin::HttpNode)
    );

    // the same key and body replay the first answer, even though the revision moved on; another body is refused
    let (s, head, again) = patch(&h, &admin, Some(PATCH_KEY), &id, Some("\"2\""), &disable);
    assert_eq!((s, again.as_str()), (202, r.as_str()));
    assert!(
        head.to_ascii_lowercase()
            .contains("idempotent-replayed: true")
    );
    let (s, _, e) = patch(
        &h,
        &admin,
        Some(PATCH_KEY),
        &id,
        Some("\"3\""),
        &desired("enabled"),
    );
    assert_eq!(detail(&e), "ERR_IDEMPOTENCY_KEY_REUSED", "{s} {e}");
    // a create's key is no update's
    let (s, _, e) = patch(&h, &admin, Some(KEY), &id, Some("\"3\""), &disable);
    assert_eq!(detail(&e), "ERR_IDEMPOTENCY_KEY_REUSED", "{s} {e}");
    assert_eq!(installs(&h).len(), 3);
    // the revision moved: the old one is now stale
    let (s, _, e) = patch(
        &h,
        &admin,
        Some("ik_install_update_0002"),
        &id,
        Some("\"2\""),
        &desired("enabled"),
    );
    assert_eq!((s, detail(&e)), (412, "ERR_REVISION_CONFLICT".to_owned()));

    // ALLOW: enable at revision 3 returns it to active at the same generation
    let (s, _, r) = patch(
        &h,
        &admin,
        Some("ik_install_update_0003"),
        &id,
        Some("\"3\""),
        &desired("enabled"),
    );
    assert_eq!(s, 202, "{r}");
    let states: Vec<_> = installs(&h).iter().map(|r| r.state).collect();
    assert_eq!(states.last(), Some(&InstallationState::Active));
    assert_eq!(install_versions(&h), [1, 1, 2, 1]);
    assert_eq!(
        install_actions(&h).last(),
        Some(&(
            kinds::EXT_INSTALLATION_ACTIVATED,
            registry_action("system.plugin_installations.update")
        ))
    );

    // a restarted host reads the version-2 frame and serves the next revision
    drop(h);
    let h = install_host(&d.0, Duration::from_secs(10));
    let admin = login(&h);
    let (s, _, r) = patch(
        &h,
        &admin,
        Some("ik_install_update_0004"),
        &id,
        Some("\"4\""),
        &disable,
    );
    assert_eq!(s, 202, "{r}");
    assert_eq!(install_versions(&h), [1, 1, 2, 1, 2]);
    // a disabled installation keeps its generation: the next create still expects 1
    let (s, _, r) = create(
        &h,
        &admin,
        "ik_install_create_0002",
        &body(&provider(), "cp-023", "0"),
    );
    assert_eq!(detail(&r), "DEP_GENERATION_CONFLICT", "{s} {r}");
}

/// DENY, each with nothing journalled: an unknown and a malformed ID (the concealed 404), `removed`, `release` and
/// `config` (`ERR_UNSUPPORTED`), a missing or unknown state and an unknown member
/// (`MGT_FIELD_INVALID`), and a failed installation (`ERR_FAILED_PREREQUISITE`, no edge from `failed`). PRESERVE: a
/// valid disable at the same revision is then accepted.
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
            Some("\"2\""),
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
        Some("\"2\""),
        &desired("disabled"),
    );
    assert_eq!(s, 202, "{r}");

    // a failed installation has no desired-state edge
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
        Some("\"2\""),
        &desired("enabled"),
    );
    assert_eq!(detail(&r), "ERR_FAILED_PREREQUISITE", "{s} {r}");
    assert_eq!(installs(&h).len(), 2);
}
