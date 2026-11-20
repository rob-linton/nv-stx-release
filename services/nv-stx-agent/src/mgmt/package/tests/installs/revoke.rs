//! The revoke writer: `POST /v1/system/plugin-installations/{installation_id}/revoke`
//! (`system.plugin_installations.revoke`) on `agent.mgmt`, and the create's floor check (SEAM-16 §3.3
//! `RevocationFloor`), over a real packages store and host journal with the fake helper.
//!
//! - DENY, each journalling nothing: no session (401), the claim's restricted session (403), the cluster listener
//!   (503), no key (400), an unknown or malformed ID (the concealed 404), a removed installation (the concealed 404),
//!   an activating, failed or already revoked one (409 `EXT_INSTALLATION_ACTIVE`), a key this principal used for
//!   another installation or route (`ERR_IDEMPOTENCY_KEY_REUSED`); a create of a release whose `security_version` is
//!   below the floor in its scope (403 `DEP_ROLLBACK_REFUSED`), by instance or by package name, before and after the
//!   revoked installation is removed, and by instance once the revoked release is no longer staged.
//! - ALLOW: an active installation (enabled or disabled) is revoked: 202 `InstallationRevoked`, one batch of the
//!   `0x8032` `revoked` record with key 7 = `security_version` + 1, the operation (`succeeded`) and
//!   `ext.installation.revoked` (action 77, the floor); the same key replays the same body, after a restart too, and
//!   writes nothing; a second revoke in the scope never lowers the floor; a release at the floor installs; a different
//!   package on another instance installs.
//! - The boot start set (the XO's security ruling): an instance whose current installation is revoked is left out
//!   after a restart, even when its newest record belongs to a later failed installation; its hosted sibling, an
//!   instance with no record, and the instance once a newer installation activates are in it.

use nv_stx_config::installation_record::{self as irec, DesiredState};
use nv_stx_mgmt_api::installation::InstallationRevoked;
use nv_stx_telemetry::audit::proto::{ExtInstallationRevoked, ExtTeardownMode, InstallStateCode};
use nv_stx_types::id::InstallationId;

use super::updates::{desired, patch, registry_action, view};
use super::*;
use crate::mgmt::providers::{CP020, CP023, ProviderSet, SupervisorConfig, run_set};
use nv_stx_config::bootstrap::Providers;
use nv_stx_config::provider_run;

const RV_KEY: &str = "ik_install_revoke_0001";

/// A provider release of `nv-stx-cp-023-admin` tagged `tag` (so each has its own digest) at `security_version` `sv`.
fn manifest(tag: &str, sv: u32) -> Vec<u8> {
    format!(
        r#"{{"artifact_kind":"provider","name":"nv-stx-cp-023-admin","release":"{tag}","security_version":{sv}}}"#
    )
    .into_bytes()
}

/// The reason every revoke here gives unless a test names another.
const REASON: &str = "credential leak in release 0.5.0";

/// `{"reason": REASON}`, the default body (mode absent: drain).
pub(super) fn reason_body() -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({ "reason": REASON })).unwrap()
}

/// `POST …/{id}/revoke` with `token` and `key` and the default body ([`reason_body`]).
fn revoke(
    h: &Arc<ClaimHost>,
    token: Option<&str>,
    key: Option<&str>,
    id: &str,
) -> (u16, String, String) {
    revoke_with(h, token, key, id, &reason_body())
}

/// `POST …/{id}/revoke` with `token`, `key` and `body`.
fn revoke_with(
    h: &Arc<ClaimHost>,
    token: Option<&str>,
    key: Option<&str>,
    id: &str,
    body: &[u8],
) -> (u16, String, String) {
    let extra = key.map_or_else(String::new, |k| format!("idempotency-key: {k}\r\n"));
    ask(
        h,
        request(
            "POST",
            &format!("{INSTALLATIONS_PATH}/{id}/revoke"),
            token,
            &extra,
            body,
        ),
    )
}

/// Creates `digest` on `instance` from `expected` under `key` and waits for it to settle `succeeded`; its ID text.
fn install(
    h: &Arc<ClaimHost>,
    admin: &str,
    key: &str,
    digest: &ArtifactDigest,
    instance: &str,
    expected: &str,
) -> String {
    let (s, _, r) = create(h, admin, key, &body(digest, instance, expected));
    assert_eq!(s, 202, "{instance} from {expected}: {r}");
    let v = json(&r);
    let op = v["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(h, &op).state, OperationState::Succeeded);
    v["installation_id"].as_str().unwrap().to_owned()
}

/// A create that must be refused `code` (403) with nothing journalled.
fn refused(h: &Arc<ClaimHost>, admin: &str, key: &str, b: &[u8], code: &str) {
    let before = journal_frames(h).len();
    let (s, _, r) = create(h, admin, key, b);
    assert_eq!((s, detail(&r)), (403, code.to_owned()), "{r}");
    assert_eq!(journal_frames(h).len(), before, "nothing journalled: {r}");
}

/// A revoke that must be refused `(status, code)` with nothing journalled.
fn revoke_refused(h: &Arc<ClaimHost>, admin: &str, key: &str, id: &str, want: (u16, &str)) {
    let before = journal_frames(h).len();
    let (s, _, r) = revoke(h, Some(admin), Some(key), id);
    assert_eq!((s, detail(&r)), (want.0, want.1.to_owned()), "{id}: {r}");
    assert_eq!(journal_frames(h).len(), before, "nothing journalled: {r}");
}

/// The `ext.installation.revoked` events' (action, details), in order.
fn revoked_audits(h: &Arc<ClaimHost>) -> Vec<(u32, ExtInstallationRevoked)> {
    journal_frames(h)
        .iter()
        .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
        .filter_map(|f| {
            let ev = nv_stx_telemetry::audit::decode(&f.payload).unwrap();
            let e = ev.event();
            match e.details.as_ref().and_then(|d| d.details.as_ref()) {
                Some(Details::ExtInstallationRevoked(r)) => {
                    assert_eq!(e.kind_code, kinds::EXT_INSTALLATION_REVOKED);
                    Some((e.action, r.clone()))
                }
                _ => None,
            }
        })
        .collect()
}

/// The revoke under the session and idempotency rules (SEAM-14 INV-AUZ-13; SEAM-17 INV-MGT-07, -09, -10). DENY, each journalling nothing: no session, the
/// restricted session, the cluster listener, no key, the create's key (another route's use), unknown and malformed
/// IDs. ALLOW: the administrator revokes the active installation: 202 with the floor `security_version` (5) + 1, one
/// batch (record, operation, audit with action 77), the view shows `revoked` and the floor; the same key replays the
/// same body without writing, after a restart too; a second revoke under a new key is 409.
#[test]
fn a_revoke_needs_a_node_admin_and_writes_revoked_with_floor_security_version_plus_one() {
    let d = tmp("install-revoke-authz");
    let a = stage_provider(&d.0, &manifest("a", 5), "nv-stx-fixture", "0.5.0");
    let h = install_host(&d.0, Duration::from_secs(10));
    let (restricted, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let id = install(&h, &admin, KEY, &a, "cp-023", "0");
    // harness: the install worker queues its provider-socket Start after the operation settles (5d-b-1) and holds the
    // host until it is answered, so the restart below waits for it
    helper.verbs_after(3);
    drop(helper);
    let before = journal_frames(&h).len();
    // DENY: authority
    let (s, _, r) = revoke(&h, None, Some(RV_KEY), &id);
    assert_eq!((s, detail(&r)), (401, "AUZ_TOKEN_INVALID".to_owned()));
    let (s, _, r) = revoke(&h, Some(&restricted), Some(RV_KEY), &id);
    assert_eq!((s, detail(&r)), (403, "AUZ_DENIED".to_owned()));
    let (s, r) = ask_cluster(
        &h,
        request(
            "POST",
            &format!("{INSTALLATIONS_PATH}/{id}/revoke"),
            Some(&admin),
            &format!("idempotency-key: {RV_KEY}\r\n"),
            b"",
        ),
    );
    assert_eq!(s, 503, "{r}");
    // DENY: no key, the create's key, unknown and malformed IDs
    let (s, _, r) = revoke(&h, Some(&admin), None, &id);
    assert_eq!(
        (s, detail(&r)),
        (400, "ERR_IDEMPOTENCY_KEY_REQUIRED".to_owned())
    );
    revoke_refused(&h, &admin, KEY, &id, (409, "ERR_IDEMPOTENCY_KEY_REUSED"));
    let unknown = InstallationId::from_bytes([0x5e; 16]).unwrap().to_text();
    for target in [unknown.as_str(), "in_not-an-id"] {
        let (s, _, r) = revoke(&h, Some(&admin), Some(RV_KEY), target);
        assert_eq!(s, 404, "{target}: {r}");
        assert!(json(&r).get("detail_code").is_none(), "concealed: {r}");
    }
    assert_eq!(journal_frames(&h).len(), before, "no refusal journalled");
    assert!(revoked_audits(&h).is_empty());
    // ALLOW: the administrator
    let (s, head, r) = revoke(&h, Some(&admin), Some(RV_KEY), &id);
    assert_eq!(s, 202, "{head}{r}");
    assert!(
        head.to_ascii_lowercase()
            .contains("location: /v1/operations/"),
        "{head}"
    );
    let answer: InstallationRevoked = serde_json::from_str(&r).unwrap();
    assert_eq!(answer.installation_id.to_text(), id);
    assert_eq!(
        (answer.state.as_str(), answer.prior_state.as_str()),
        ("revoked", "active")
    );
    assert_eq!(json(&r)["revocation_floor"], "6", "{r}");
    assert_eq!(json(&r)["revision"], "3", "{r}");
    assert_eq!(json(&r)["operation"]["state"], "succeeded", "{r}");
    assert_eq!(
        journal_frames(&h).len(),
        before + 3,
        "record, operation, audit"
    );
    let last = installs(&h).last().cloned().unwrap();
    assert_eq!(
        (
            last.state,
            last.floor,
            last.desired,
            last.artifact,
            last.generation
        ),
        (
            InstallationState::Revoked,
            Some(6),
            DesiredState::Enabled,
            a.0,
            1
        )
    );
    // the SEAM-19 owner's ruling: the revoked record is version 4 with the reason as received
    assert_eq!(
        (last.reason.as_deref(), last.payload_version()),
        (Some(REASON), irec::PAYLOAD_VERSION_REVOKED)
    );
    let frame = journal_frames(&h)
        .into_iter()
        .rev()
        .find(|f| f.record_type == irec::RECORD_TYPE)
        .unwrap();
    assert_eq!(frame.payload_version, irec::PAYLOAD_VERSION_REVOKED);
    let audits = revoked_audits(&h);
    assert_eq!(audits.len(), 1);
    // the default mode, and never the reason, in the audit details
    assert_eq!(audits[0].1.mode, ExtTeardownMode::Drain as i32);
    assert!(
        !journal_frames(&h)
            .iter()
            .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
            .any(|f| f
                .payload
                .windows(REASON.len())
                .any(|w| w == REASON.as_bytes())),
        "the reason never reaches the audit stream"
    );
    assert_eq!(
        audits[0].0,
        registry_action("system.plugin_installations.revoke")
    );
    assert_eq!(audits[0].0, 77);
    assert_eq!(
        (
            audits[0].1.revocation_floor,
            audits[0].1.prior_state,
            audits[0].1.artifact_digest.clone()
        ),
        (6, InstallStateCode::Active as i32, a.0.to_vec())
    );
    let (s, _, v) = view(&h, &admin, &id);
    assert_eq!(s, 200, "{v}");
    assert_eq!(
        (
            json(&v)["state"].as_str(),
            json(&v)["revocation_floor"].as_str(),
            json(&v)["reason"].as_str()
        ),
        (Some("revoked"), Some("6"), Some(REASON))
    );
    // the replay: the same body, nothing written
    let written = journal_frames(&h).len();
    let (s, head, again) = revoke(&h, Some(&admin), Some(RV_KEY), &id);
    assert_eq!((s, again.as_str()), (202, r.as_str()), "{head}");
    assert!(head.contains("idempotent-replayed"), "{head}");
    assert_eq!(journal_frames(&h).len(), written);
    // DENY: already revoked, under a new key
    revoke_refused(
        &h,
        &admin,
        "ik_install_revoke_0002",
        &id,
        (409, "EXT_INSTALLATION_ACTIVE"),
    );
    // after a restart the replay still answers the first revoke, from the journal
    drop(h);
    let h = install_host(&d.0, Duration::from_secs(10));
    let admin = login(&h);
    // the login after the restart journals its own session record; the replay adds nothing to that
    let rebooted = journal_frames(&h).len();
    let (s, _, again) = revoke(&h, Some(&admin), Some(RV_KEY), &id);
    assert_eq!((s, again.as_str()), (202, r.as_str()));
    assert_eq!(journal_frames(&h).len(), rebooted);
    assert_eq!(revoked_audits(&h).len(), 1);
}

/// The floor is the max over the scope and never lowered: A (`security_version` 5) on cp-023 and B (same package,
/// `security_version` 3) on cp-020 are both active; revoking A writes 6; revoking B, whose own floor would be 4, writes
/// 6 too (the package-name half of the scope). DENY: A's revoke key on B is `ERR_IDEMPOTENCY_KEY_REUSED`.
#[test]
fn a_second_revoke_in_the_scope_never_lowers_the_floor() {
    let d = tmp("install-revoke-max");
    let a = stage_provider(&d.0, &manifest("a", 5), "nv-stx-fixture", "0.5.0");
    let b = stage_provider(&d.0, &manifest("b", 3), "nv-stx-fixture", "0.3.0");
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let ia = install(&h, &admin, "ik_install_a_0001", &a, "cp-023", "0");
    let ib = install(&h, &admin, "ik_install_b_0001", &b, "cp-020", "0");
    drop(helper);
    let (s, _, r) = revoke(&h, Some(&admin), Some(RV_KEY), &ia);
    assert_eq!(
        (s, json(&r)["revocation_floor"].as_str()),
        (202, Some("6")),
        "{r}"
    );
    revoke_refused(&h, &admin, RV_KEY, &ib, (409, "ERR_IDEMPOTENCY_KEY_REUSED"));
    let (s, _, r) = revoke(&h, Some(&admin), Some("ik_install_revoke_b_01"), &ib);
    assert_eq!(
        (s, json(&r)["revocation_floor"].as_str()),
        (202, Some("6")),
        "{r}"
    );
    let last = installs(&h).last().cloned().unwrap();
    assert_eq!(
        (last.state, last.floor, last.artifact),
        (InstallationState::Revoked, Some(6), b.0)
    );
    let floors: Vec<u64> = revoked_audits(&h)
        .iter()
        .map(|a| a.1.revocation_floor)
        .collect();
    assert_eq!(floors, [6, 6]);
}

/// The floor's edges at create, with S = 5 the revoked release's `security_version` (floor 6). DENY, each 403 with
/// nothing journalled: the revoked digest itself (`DEP_ARTIFACT_REVOKED`, 5d-a's exact match kept); another release of
/// the same package at S on the same instance and on the other instance (`DEP_ROLLBACK_REFUSED`: by instance, and by
/// package name). ALLOW: a different package on the other instance; the same package at S + 1 on the instance.
#[test]
fn a_release_below_the_floor_is_refused_and_one_at_the_floor_installs() {
    let d = tmp("install-revoke-edges");
    let a = stage_provider(&d.0, &manifest("a", 5), "nv-stx-fixture", "0.5.0");
    let same = stage_provider(&d.0, &manifest("same", 5), "nv-stx-fixture", "0.5.1");
    let next = stage_provider(&d.0, &manifest("next", 6), "nv-stx-fixture", "0.6.0");
    let other = stage_provider(
        &d.0,
        br#"{"artifact_kind":"provider","name":"nv-stx-cp-020-other","security_version":0}"#,
        "nv-stx-other",
        "1.0.0",
    );
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let id = install(&h, &admin, KEY, &a, "cp-023", "0");
    let (s, _, r) = revoke(&h, Some(&admin), Some(RV_KEY), &id);
    assert_eq!(s, 202, "{r}");
    refused(
        &h,
        &admin,
        "ik_install_edge_0001",
        &body(&a, "cp-023", "1"),
        "DEP_ARTIFACT_REVOKED",
    );
    refused(
        &h,
        &admin,
        "ik_install_edge_0002",
        &body(&same, "cp-023", "1"),
        "DEP_ROLLBACK_REFUSED",
    );
    refused(
        &h,
        &admin,
        "ik_install_edge_0003",
        &body(&same, "cp-020", "0"),
        "DEP_ROLLBACK_REFUSED",
    );
    install(&h, &admin, "ik_install_edge_0004", &other, "cp-020", "0");
    install(&h, &admin, "ik_install_edge_0005", &next, "cp-023", "1");
    drop(helper);
    let last = installs(&h).last().cloned().unwrap();
    assert_eq!(
        (last.state, last.artifact, last.generation),
        (InstallationState::Active, next.0, 2)
    );
}

/// The floor survives the removal: revoke (floor 6), then `DELETE` (the version-3 record keeps key 7). DENY: S = 5 on
/// the instance is still `DEP_ROLLBACK_REFUSED`. ALLOW: S + 1 installs.
#[test]
fn the_floor_survives_the_removal_of_the_revoked_installation() {
    let d = tmp("install-revoke-removed");
    let a = stage_provider(&d.0, &manifest("a", 5), "nv-stx-fixture", "0.5.0");
    let same = stage_provider(&d.0, &manifest("same", 5), "nv-stx-fixture", "0.5.1");
    let next = stage_provider(&d.0, &manifest("next", 6), "nv-stx-fixture", "0.6.0");
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let id = install(&h, &admin, KEY, &a, "cp-023", "0");
    let (s, _, r) = revoke(&h, Some(&admin), Some(RV_KEY), &id);
    assert_eq!(s, 202, "{r}");
    let (s, _, r) = ask(
        &h,
        request(
            "DELETE",
            &format!("{INSTALLATIONS_PATH}/{id}"),
            Some(&admin),
            "idempotency-key: ik_install_remove_0001\r\n",
            b"",
        ),
    );
    assert_eq!(s, 200, "{r}");
    let last = installs(&h).last().cloned().unwrap();
    assert_eq!(
        (last.state, last.floor),
        (InstallationState::Removed, Some(6))
    );
    refused(
        &h,
        &admin,
        "ik_install_removed_0001",
        &body(&same, "cp-023", "1"),
        "DEP_ROLLBACK_REFUSED",
    );
    install(&h, &admin, "ik_install_removed_0002", &next, "cp-023", "1");
    drop(helper);
}

/// The scope is the fail-closed union. DENY: the floor under cp-023 refuses the same package on cp-020 (by name);
/// once the revoked installation is removed and its release is no longer staged, the floor still refuses another
/// package on cp-023 (by instance). ALLOW: that package on cp-020, where neither half of the scope reaches.
#[test]
fn the_floor_counts_by_instance_once_the_revoked_release_is_no_longer_staged() {
    let d = tmp("install-revoke-union");
    let a = stage_provider(&d.0, &manifest("a", 5), "nv-stx-fixture", "0.5.0");
    let same = stage_provider(&d.0, &manifest("same", 5), "nv-stx-fixture", "0.5.1");
    let other = stage_provider(
        &d.0,
        br#"{"artifact_kind":"provider","name":"nv-stx-cp-020-other","security_version":2}"#,
        "nv-stx-other",
        "1.0.0",
    );
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let id = install(&h, &admin, KEY, &a, "cp-023", "0");
    let (s, _, r) = revoke(&h, Some(&admin), Some(RV_KEY), &id);
    assert_eq!(s, 202, "{r}");
    refused(
        &h,
        &admin,
        "ik_install_union_0001",
        &body(&same, "cp-020", "0"),
        "DEP_ROLLBACK_REFUSED",
    );
    let (s, _, r) = ask(
        &h,
        request(
            "DELETE",
            &format!("{INSTALLATIONS_PATH}/{id}"),
            Some(&admin),
            "idempotency-key: ik_install_remove_0001\r\n",
            b"",
        ),
    );
    assert_eq!(s, 200, "{r}");
    let (s, _, r) = ask(
        &h,
        request(
            "DELETE",
            &format!("{}/{a}", nv_stx_mgmt_api::package::STAGED_PATH),
            Some(&admin),
            "idempotency-key: ik_staged_remove_0001\r\n",
            b"",
        ),
    );
    assert_eq!(s, 204, "{r}");
    assert!(h.packages.as_ref().unwrap().staged_record(&a).is_err());
    refused(
        &h,
        &admin,
        "ik_install_union_0002",
        &body(&other, "cp-023", "1"),
        "DEP_ROLLBACK_REFUSED",
    );
    install(&h, &admin, "ik_install_union_0003", &other, "cp-020", "0");
    drop(helper);
}

/// Field row 43r3: a newer core's record revoking release `artifact` with `floor` on `nvi-99`, a provider this core
/// does not host: the version-4 `revoked` record, or (`removed`) the version-3 removal of that revoked installation,
/// its key 7 kept.
fn unknown_revoked(
    artifact: &ArtifactDigest,
    floor: u64,
    removed: bool,
) -> irec::InstallationRecord {
    let base = cp023_record(0x74, InstallationState::Active, 1, artifact);
    if removed {
        irec::InstallationRecord {
            state: InstallationState::Removed,
            floor: Some(floor),
            removal: Some(irec::Removal {
                by: nv_stx_types::id::PrincipalId::from_bytes([7; 16]).unwrap(),
                key: "ik_unknown_remove_0001".to_owned(),
                teardown: irec::Teardown::Drain,
                prior: InstallationState::Revoked,
            }),
            ..base
        }
    } else {
        irec::InstallationRecord {
            state: InstallationState::Revoked,
            floor: Some(floor),
            reason: Some(REASON.to_owned()),
            ..base
        }
    }
}

/// Field row 43r3 under the SEAM-16 owner ruling (a revoked release never installs again, on any instance): a newer
/// core revoked release A (`security_version` 5, floor 6) on `nvi-99`, a provider this core does not host; the record
/// is kept unread, yet its floor still binds. In both forms (the `revoked` record, and its removal) DENY, each 403 with
/// nothing journalled: A on cp-023 and on cp-020 (`DEP_ARTIFACT_REVOKED`, the answer a known instance's revoke gives);
/// another release of A's package at 5 on either instance (`DEP_ROLLBACK_REFUSED`, the package-name floor). ALLOW: a
/// different package on cp-020, and A's package at 6 (the floor) on cp-023.
#[test]
fn s19_a_release_revoked_on_a_provider_this_core_does_not_host_never_installs() {
    for removed in [false, true] {
        let d = tmp(&format!("install-revoke-unknown-{removed}"));
        let a = stage_provider(&d.0, &manifest("a", 5), "nv-stx-fixture", "0.5.0");
        let same = stage_provider(&d.0, &manifest("same", 5), "nv-stx-fixture", "0.5.1");
        let next = stage_provider(&d.0, &manifest("next", 6), "nv-stx-fixture", "0.6.0");
        let other = stage_provider(
            &d.0,
            br#"{"artifact_kind":"provider","name":"nv-stx-cp-020-other","security_version":0}"#,
            "nv-stx-other",
            "1.0.0",
        );
        let h = install_host(&d.0, Duration::from_secs(10));
        let (_, admin) = tokens(&h);
        journal_unknown_records(&h, &[unknown_revoked(&a, 6, removed)]);
        let helper = FakeHelper::start(&d.0, executes);
        for (n, b, code) in [
            (1, body(&a, "cp-023", "0"), "DEP_ARTIFACT_REVOKED"),
            (2, body(&a, "cp-020", "0"), "DEP_ARTIFACT_REVOKED"),
            (3, body(&same, "cp-020", "0"), "DEP_ROLLBACK_REFUSED"),
            (4, body(&same, "cp-023", "0"), "DEP_ROLLBACK_REFUSED"),
        ] {
            refused(&h, &admin, &format!("ik_install_unknown_000{n}"), &b, code);
        }
        install(&h, &admin, "ik_install_unknown_0005", &other, "cp-020", "0");
        install(&h, &admin, "ik_install_unknown_0006", &next, "cp-023", "0");
        drop(helper);
        let last = installs(&h).last().cloned().unwrap();
        assert_eq!(
            (last.state, last.artifact, last.generation),
            (InstallationState::Active, next.0, 1),
            "removed: {removed}"
        );
    }
}

/// Field row 43r3: the floor a newer core recorded on `nvi-99` (A, floor 6) is in the package-name scope of a revoke on
/// this core. ALLOW: B (same package, `security_version` 3, own floor 4) on cp-020 is revoked, and its floor is 6:
/// never lowered below the unknown provider's.
#[test]
fn s19_a_revoke_never_lowers_the_floor_below_an_unknown_providers() {
    let d = tmp("install-revoke-unknown-max");
    let a = stage_provider(&d.0, &manifest("a", 5), "nv-stx-fixture", "0.5.0");
    let b = stage_provider(&d.0, &manifest("b", 3), "nv-stx-fixture", "0.3.0");
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let ib = install(&h, &admin, "ik_install_b_0001", &b, "cp-020", "0");
    drop(helper);
    journal_unknown_records(&h, &[unknown_revoked(&a, 6, false)]);
    let (s, _, r) = revoke(&h, Some(&admin), Some(RV_KEY), &ib);
    assert_eq!(
        (s, json(&r)["revocation_floor"].as_str()),
        (202, Some("6")),
        "{r}"
    );
    let last = installs(&h).last().cloned().unwrap();
    assert_eq!(
        (last.state, last.floor, last.artifact),
        (InstallationState::Revoked, Some(6), b.0)
    );
}

/// The prior-state rules. DENY, each journalling nothing: an installation still activating (no helper answer, its
/// operation not terminal) and a failed one are 409 `EXT_INSTALLATION_ACTIVE`; a removed one is the concealed 404.
/// ALLOW: an active installation whose desired state is `disabled` is revoked, its desired state kept.
#[test]
fn only_an_active_installation_is_revoked() {
    // activating: no helper answers
    let d = tmp("install-revoke-pending");
    let a = stage_provider(&d.0, &manifest("a", 5), "nv-stx-fixture", "0.5.0");
    let h = install_host(&d.0, Duration::from_millis(300));
    let (_, admin) = tokens(&h);
    let (s, _, r) = create(&h, &admin, KEY, &body(&a, "cp-023", "0"));
    assert_eq!(s, 202, "{r}");
    let pending = json(&r)["installation_id"].as_str().unwrap().to_owned();
    revoke_refused(
        &h,
        &admin,
        RV_KEY,
        &pending,
        (409, "EXT_INSTALLATION_ACTIVE"),
    );

    // failed: the helper refuses the release
    let d = tmp("install-revoke-failed");
    let a = stage_provider(&d.0, &manifest("a", 5), "nv-stx-fixture", "0.5.0");
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, refuses_install);
    let (s, _, r) = create(&h, &admin, KEY, &body(&a, "cp-023", "0"));
    assert_eq!(s, 202, "{r}");
    let v = json(&r);
    let failed = v["installation_id"].as_str().unwrap().to_owned();
    let op = v["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(&h, &op).state, OperationState::Failed);
    drop(helper);
    assert_eq!(
        installs(&h).last().unwrap().state,
        InstallationState::Failed
    );
    revoke_refused(
        &h,
        &admin,
        RV_KEY,
        &failed,
        (409, "EXT_INSTALLATION_ACTIVE"),
    );

    // disabled, then revoked; and removed
    let d = tmp("install-revoke-disabled");
    let a = stage_provider(&d.0, &manifest("a", 5), "nv-stx-fixture", "0.5.0");
    let b = stage_provider(&d.0, &manifest("b", 5), "nv-stx-fixture", "0.5.1");
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let id = install(&h, &admin, KEY, &a, "cp-023", "0");
    // installed before the revoke: afterwards the floor (by package name) would refuse it
    let other = install(&h, &admin, "ik_install_b_0001", &b, "cp-020", "0");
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
    let (s, _, r) = revoke(&h, Some(&admin), Some(RV_KEY), &id);
    assert_eq!(s, 202, "{r}");
    // the SEAM-19 owner's ruling: the revoked record is version 4 and keeps no desired state (no key 8)
    let last = installs(&h).last().cloned().unwrap();
    assert_eq!(
        (
            last.state,
            last.desired,
            last.floor,
            last.reason.as_deref(),
            last.payload_version()
        ),
        (
            InstallationState::Revoked,
            DesiredState::Enabled,
            Some(6),
            Some(REASON),
            irec::PAYLOAD_VERSION_REVOKED
        )
    );
    // DENY: a revoked installation takes no desired-state change, a disable included: 403, nothing journalled
    let before = journal_frames(&h).len();
    for (key, want) in [
        ("ik_install_disable_03", "disabled"),
        ("ik_install_enable_03", "enabled"),
    ] {
        let (s, _, r) = patch(&h, &admin, Some(key), &id, Some("\"r4\""), &desired(want));
        assert_eq!(
            (s, detail(&r)),
            (403, "DEP_ARTIFACT_REVOKED".to_owned()),
            "{want}: {r}"
        );
    }
    assert_eq!(journal_frames(&h).len(), before);
    // removed: another installation, disabled and removed, is the concealed 404 to a revoke
    let (s, _, r) = patch(
        &h,
        &admin,
        Some("ik_install_disable_02"),
        &other,
        Some("\"r2\""),
        &desired("disabled"),
    );
    assert_eq!(s, 202, "{r}");
    let (s, _, r) = ask(
        &h,
        request(
            "DELETE",
            &format!("{INSTALLATIONS_PATH}/{other}"),
            Some(&admin),
            "idempotency-key: ik_install_remove_0001\r\n",
            b"",
        ),
    );
    assert_eq!(s, 200, "{r}");
    let before = journal_frames(&h).len();
    let (s, _, r) = revoke(&h, Some(&admin), Some("ik_install_revoke_0003"), &other);
    assert_eq!((s, json(&r).get("detail_code")), (404, None), "{r}");
    assert_eq!(journal_frames(&h).len(), before);
}

/// Deletes the kept manifest of staged release `digest` under `d` (the file `release_security_version` reads).
fn drop_kept_manifest(d: &Path, digest: &ArtifactDigest) {
    let path = staged_manifest::path(&d.join("packages/staged"), digest);
    std::fs::remove_file(&path).unwrap();
    assert!(!path.exists());
}

/// The XO's ruling (2): an unreadable kept manifest refuses the revoke itself. DENY: an active installation whose
/// release's kept manifest is gone is refused 422 `DEP_MANIFEST_UNKNOWN_REQUIRED` (non-retryable `validation_failed`:
/// "the artifact manifest is invalid"), with nothing journalled (no record, no operation, no audit), the installation
/// still `active` with no floor anywhere; the create-time check is unchanged: a release of a floored scope whose
/// manifest is unreadable is still refused `DEP_ROLLBACK_REFUSED` (fail closed). PRESERVE: the same revoke on a
/// release whose manifest reads writes its floor.
#[test]
fn a_revoke_whose_kept_manifest_is_unreadable_is_refused_and_writes_nothing() {
    let d = tmp("install-revoke-unreadable");
    let a = stage_provider(&d.0, &manifest("a", 5), "nv-stx-fixture", "0.5.0");
    let gone = stage_provider(&d.0, &manifest("gone", 7), "nv-stx-fixture", "0.7.0");
    let other = stage_provider(
        &d.0,
        br#"{"artifact_kind":"provider","name":"nv-stx-cp-020-other","security_version":3}"#,
        "nv-stx-other",
        "1.0.0",
    );
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let ia = install(&h, &admin, KEY, &a, "cp-023", "0");
    let io = install(&h, &admin, "ik_install_other_01", &other, "cp-020", "0");
    drop(helper);
    // DENY: the other release's kept manifest is gone
    drop_kept_manifest(&d.0, &other);
    let before = journal_frames(&h).len();
    let (s, _, r) = revoke(&h, Some(&admin), Some(RV_KEY), &io);
    assert_eq!(
        (s, detail(&r)),
        (422, "DEP_MANIFEST_UNKNOWN_REQUIRED".to_owned()),
        "{r}"
    );
    assert_eq!(
        journal_frames(&h).len(),
        before,
        "no record, operation or audit"
    );
    assert!(revoked_audits(&h).is_empty());
    assert!(
        installs(&h)
            .iter()
            .all(|r| r.floor.is_none() && r.reason.is_none())
    );
    let last = installs(&h).last().cloned().unwrap();
    assert_eq!(
        (last.installation_id.to_text(), last.state),
        (io.clone(), InstallationState::Active)
    );
    // PRESERVE: a release whose manifest reads is revoked under a new key, its floor written
    let (s, _, r) = revoke(&h, Some(&admin), Some("ik_install_revoke_0004"), &ia);
    assert_eq!(
        (s, json(&r)["revocation_floor"].as_str()),
        (202, Some("6")),
        "{r}"
    );
    // the create-time check is unchanged: a release of the floored scope whose manifest is unreadable is refused
    drop_kept_manifest(&d.0, &gone);
    refused(
        &h,
        &admin,
        "ik_install_gone_0001",
        &body(&gone, "cp-023", "1"),
        "DEP_ROLLBACK_REFUSED",
    );
}

/// The revoke body (SEAM-17 §3.14.3 `RevokeRequest`, the XO's ruling (1)). DENY, each 422 with nothing journalled:
/// `reason` missing, empty, 257 bytes, with a control character, with U+202E (a Cf character), shaped like a token or
/// a key (field `reason`); `mode` `bogus` (field `mode`); a `deadline_s` member, a non-string mode and an empty body
/// (`MGT_FIELD_INVALID`, the strict parse). ALLOW: `mode` `cancel` on one installation and the default `drain` on
/// another, each a version-4 record holding the reason exactly and an audit event holding the mode (never the
/// reason); the view shows both reason and floor. Replay: the same key and body answers the first revoke and writes
/// nothing; the same key with another reason or another mode is `ERR_IDEMPOTENCY_KEY_REUSED`.
#[test]
fn the_revoke_body_is_checked_and_its_reason_and_mode_recorded() {
    let d = tmp("install-revoke-body");
    let a = stage_provider(&d.0, &manifest("a", 5), "nv-stx-fixture", "0.5.0");
    let other = stage_provider(
        &d.0,
        br#"{"artifact_kind":"provider","name":"nv-stx-cp-020-other","security_version":2}"#,
        "nv-stx-other",
        "1.0.0",
    );
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let ia = install(&h, &admin, KEY, &a, "cp-023", "0");
    let io = install(&h, &admin, "ik_install_other_01", &other, "cp-020", "0");
    drop(helper);
    let before = journal_frames(&h).len();
    let j = |v: serde_json::Value| serde_json::to_vec(&v).unwrap();
    let long = "r".repeat(257);
    for (b, field) in [
        (j(serde_json::json!({})), Some("reason")),
        (j(serde_json::json!({ "mode": "drain" })), Some("reason")),
        (j(serde_json::json!({ "reason": "" })), Some("reason")),
        (j(serde_json::json!({ "reason": long })), Some("reason")),
        (
            j(serde_json::json!({ "reason": "leak\r\nX-Injected: 1" })),
            Some("reason"),
        ),
        (
            j(serde_json::json!({ "reason": "leak \u{202E}kael" })),
            Some("reason"),
        ),
        (
            j(serde_json::json!({ "reason": "nvx1a_0123456789abcdefghijklmnopqrstuv" })),
            Some("reason"),
        ),
        (
            j(serde_json::json!({ "reason": "-----BEGIN CERTIFICATE----- MIIEvQ" })),
            Some("reason"),
        ),
        (
            j(serde_json::json!({ "reason": "x", "mode": "bogus" })),
            Some("mode"),
        ),
        (
            j(serde_json::json!({ "reason": "x", "deadline_s": 30 })),
            None,
        ),
        (
            j(serde_json::json!({ "reason": "x", "mode": { "drain": { "deadline_s": 30 } } })),
            None,
        ),
        (b"".to_vec(), None),
    ] {
        let (s, _, r) = revoke_with(&h, Some(&admin), Some(RV_KEY), &ia, &b);
        assert_eq!(
            (s, detail(&r)),
            (422, "MGT_FIELD_INVALID".to_owned()),
            "{r}"
        );
        assert_eq!(
            json(&r)["field_errors"][0]["field_id"].as_str(),
            field,
            "{r}"
        );
        assert_eq!(journal_frames(&h).len(), before, "nothing journalled: {r}");
    }
    assert!(revoked_audits(&h).is_empty());
    // ALLOW: cancel, with a multi-byte reason kept exactly
    let reason = "clé divulguée — release 0.5.0 withdrawn";
    let cancel = j(serde_json::json!({ "reason": reason, "mode": "cancel" }));
    let (s, _, first) = revoke_with(&h, Some(&admin), Some(RV_KEY), &ia, &cancel);
    assert_eq!(s, 202, "{first}");
    let last = installs(&h).last().cloned().unwrap();
    assert_eq!(
        (last.state, last.reason.as_deref(), last.payload_version()),
        (
            InstallationState::Revoked,
            Some(reason),
            irec::PAYLOAD_VERSION_REVOKED
        )
    );
    // the replay: the same key and body
    let written = journal_frames(&h).len();
    let (s, head, again) = revoke_with(&h, Some(&admin), Some(RV_KEY), &ia, &cancel);
    assert_eq!((s, again.as_str()), (202, first.as_str()), "{head}");
    assert!(head.contains("idempotent-replayed"), "{head}");
    // DENY: the same key with another reason, or another mode
    for b in [
        j(serde_json::json!({ "reason": "another reason", "mode": "cancel" })),
        j(serde_json::json!({ "reason": reason })),
        j(serde_json::json!({ "reason": reason, "mode": "drain" })),
    ] {
        let (s, _, r) = revoke_with(&h, Some(&admin), Some(RV_KEY), &ia, &b);
        assert_eq!(
            (s, detail(&r)),
            (409, "ERR_IDEMPOTENCY_KEY_REUSED".to_owned()),
            "{r}"
        );
    }
    assert_eq!(
        journal_frames(&h).len(),
        written,
        "no replay or reuse writes"
    );
    // ALLOW: the default mode, drain
    let (s, _, r) = revoke(&h, Some(&admin), Some("ik_install_revoke_0005"), &io);
    assert_eq!(s, 202, "{r}");
    let modes: Vec<i32> = revoked_audits(&h).iter().map(|a| a.1.mode).collect();
    assert_eq!(
        modes,
        [
            ExtTeardownMode::Cancel as i32,
            ExtTeardownMode::Drain as i32
        ]
    );
    for text in [reason, REASON] {
        assert!(
            !journal_frames(&h)
                .iter()
                .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
                .any(|f| f.payload.windows(text.len()).any(|w| w == text.as_bytes())),
            "the reason never reaches the audit stream"
        );
    }
    // the view: reason and floor
    let (s, _, v) = view(&h, &admin, &ia);
    assert_eq!(s, 200, "{v}");
    assert_eq!(
        (
            json(&v)["state"].as_str(),
            json(&v)["reason"].as_str(),
            json(&v)["revocation_floor"].as_str()
        ),
        (Some("revoked"), Some(reason), Some("6"))
    );
    let (_, _, v) = view(&h, &admin, &io);
    assert_eq!(
        (
            json(&v)["reason"].as_str(),
            json(&v)["revocation_floor"].as_str()
        ),
        (Some(REASON), Some("3"))
    );
}

/// The `0x8032` key 25 rule's Cf table (`nv_stx_config::installation_record::is_format_char`, an L1 copy) equals
/// SEAM-16 V12's (`nv_stx_package::extension::is_format_char`) over every `char`, so the reason's rule and the plugin
/// message's rule are one rule.
#[test]
fn the_reason_rule_and_v12_share_one_format_character_table() {
    let mut cf = 0;
    for c in (0..=u32::from(char::MAX)).filter_map(char::from_u32) {
        assert_eq!(
            irec::is_format_char(c),
            nv_stx_package::extension::is_format_char(c),
            "{c:?}"
        );
        cf += usize::from(irec::is_format_char(c));
    }
    assert_eq!(cf, 170, "Unicode 16.0.0 has 170 Cf code points");
}

/// The supervisors' boot run set over cp-023 and cp-020 (node.toml hosting both), folded from `p`'s journal as
/// serve.rs's `ProviderSet::reconcile` folds it (since 5d-b-1 the run set is the boot start set's rule).
fn boot_start(p: &PackageHost, instance: &str) -> bool {
    let hosted = Providers {
        hosted: vec![CP023.instance.to_owned(), CP020.instance.to_owned()],
    };
    run_set(&*p.journal.lock().unwrap(), &hosted)
        .unwrap()
        .contains_key(instance)
}

/// The state of `instance`'s deciding `0x8032` record in `p`'s journal (`provider_run::Fold::deciding`: the current
/// installation's own latest record, or the newest when none was ever active); `None` with no record.
fn deciding_state(p: &PackageHost, instance: &str) -> Option<InstallationState> {
    let j = p.journal.lock().unwrap();
    let f = provider_run::fold(j.frames().iter().map(|f| {
        (
            f.seq,
            f.record_type,
            f.payload_version,
            f.payload.as_slice(),
        )
    }))
    .unwrap();
    f.deciding(instance).map(|(_, r)| r.state)
}

/// The seq `instance` is bound to in the stop set of `p`'s journal (`provider_run::Fold::stop_set`, S2.2 task 5d-b),
/// if it is in it.
fn stop_seq(p: &PackageHost, instance: &str) -> Option<u64> {
    let j = p.journal.lock().unwrap();
    let f = provider_run::fold(j.frames().iter().map(|f| {
        (
            f.seq,
            f.record_type,
            f.payload_version,
            f.payload.as_slice(),
        )
    }))
    .unwrap();
    f.stop_set().get(instance).copied()
}

/// The seq of installation `id`'s latest `0x8032` frame in `h`'s journal.
fn latest_seq_of(h: &Arc<ClaimHost>, id: &str) -> u64 {
    journal_frames(h)
        .iter()
        .rev()
        .find(|f| {
            f.record_type == irec::RECORD_TYPE
                && irec::decode(&f.payload, f.payload_version)
                    .unwrap()
                    .installation_id
                    .to_text()
                    == id
        })
        .unwrap()
        .seq
}

/// The XO's security ruling: a revoked installation never starts at boot. The run set is rebuilt from the journal
/// frames after a restart. DENY: cp-023's current installation (A, generation 1) is revoked through the route, then a
/// create of another release on cp-023 fails, so the instance's newest `0x8032` record is that failed installation's,
/// not A's `revoked` one. After the restart cp-023 is not in the run set (A is still the current installation, and its
/// revoked record decides), and a provider set reconciled to the journal starts no supervisor for it. ALLOW: the hosted
/// sibling cp-020, with an active installation of another package, stays in the set; a node.toml-hosted instance with
/// no record starts; and once a newer release activates on cp-023 at generation 2, cp-023 is in the set again.
#[test]
fn a_revoked_current_installation_is_not_in_the_boot_start_set() {
    let d = tmp("install-revoke-start-set");
    let a = stage_provider(&d.0, &manifest("a", 5), "nv-stx-fixture", "0.5.0");
    let next = stage_provider(&d.0, &manifest("next", 6), "nv-stx-fixture", "0.6.0");
    let other = stage_provider(
        &d.0,
        br#"{"artifact_kind":"provider","name":"nv-stx-cp-020-other","security_version":0}"#,
        "nv-stx-other",
        "1.0.0",
    );
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let p = Arc::clone(h.packages.as_ref().unwrap());
    // ALLOW: node.toml hosts both instances and neither has a record: both start
    assert!(boot_start(&p, CP023.instance) && boot_start(&p, CP020.instance));
    let helper = FakeHelper::start(&d.0, executes);
    let id = install(&h, &admin, KEY, &a, "cp-023", "0");
    install(&h, &admin, "ik_install_start_0001", &other, "cp-020", "0");
    // harness: both installs' provider-socket Starts are answered before the restart below (5d-b-1)
    helper.verbs_after(6);
    drop(helper);
    assert!(boot_start(&p, CP023.instance) && boot_start(&p, CP020.instance));
    let (s, _, r) = revoke(&h, Some(&admin), Some(RV_KEY), &id);
    assert_eq!(s, 202, "{r}");
    // a failed create on cp-023 after the revoke: the instance's newest record is no longer A's
    let helper = FakeHelper::start(&d.0, refuses_install);
    let (s, _, r) = create(
        &h,
        &admin,
        "ik_install_start_0002",
        &body(&next, "cp-023", "1"),
    );
    assert_eq!(s, 202, "{r}");
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(&h, &op).state, OperationState::Failed);
    drop(helper);
    // "restart": a new host over the same journal, so both predicates are rebuilt from its frames
    drop(p);
    drop(h);
    let h = install_host(&d.0, Duration::from_secs(10));
    let admin = login(&h);
    let p = Arc::clone(h.packages.as_ref().unwrap());
    let newest = installs(&h)
        .into_iter()
        .rev()
        .find(|r| r.instance.as_str() == CP023.instance)
        .unwrap();
    assert_ne!(newest.installation_id.to_text(), id);
    assert_eq!(newest.state, InstallationState::Failed);
    // DENY: the current installation, A, is revoked (its revoked record decides, not the newer failed one; not removed)
    assert_eq!(
        deciding_state(&p, CP023.instance),
        Some(InstallationState::Revoked)
    );
    assert!(!boot_start(&p, CP023.instance));
    // DENY: the stop set binds cp-023 to A's own revoked record's seq, not to the later failed installation's
    assert_eq!(stop_seq(&p, CP023.instance), Some(latest_seq_of(&h, &id)));
    // ALLOW: the sibling instance is neither, and starts
    assert_eq!(
        deciding_state(&p, CP020.instance),
        Some(InstallationState::Active)
    );
    assert_eq!(stop_seq(&p, CP020.instance), None);
    assert!(boot_start(&p, CP020.instance));
    // DENY: a provider set reconciled to the journal starts no supervisor for the revoked instance and reports it not
    // installed, though node.toml hosts it
    let dir = d.0.clone();
    let set = ProviderSet::new(
        Providers {
            hosted: vec![CP023.instance.to_owned()],
        },
        Box::new(move |spec| SupervisorConfig::bed(&dir, 0, spec)),
    );
    set.reconcile(&p.journal);
    let [s23, _, _, _, _, _] = set.statuses();
    assert_eq!(
        s23.get(),
        crate::mgmt::providers::ProviderState::NotInstalled
    );
    // ALLOW: a newer release activates on cp-023 at generation 2 and becomes the current installation
    let helper = FakeHelper::start(&d.0, executes);
    install(&h, &admin, "ik_install_start_0003", &next, "cp-023", "1");
    drop(helper);
    assert_eq!(
        deciding_state(&p, CP023.instance),
        Some(InstallationState::Active)
    );
    assert_eq!(stop_seq(&p, CP023.instance), None);
    assert!(boot_start(&p, CP023.instance));
}

/// S2.2 M3, end to end through the route: after the batch commits, the revoke hands the provider set its mode keyed by
/// the `revoked` record's seq (the journal's oracle: that installation's latest `0x8032` frame). ALLOW: cp-023's revoke
/// with `drain` (the default when absent) and cp-020's with `cancel` each reach the set for their own instance. DENY: a
/// replay of the key hands nothing new over (the cp-023 entry, cleared by hand, stays clear), and the mode is never on
/// the record.
#[test]
fn the_revoke_route_hands_its_mode_to_the_provider_set() {
    let d = tmp("install-revoke-mode");
    let a = stage_provider(&d.0, &manifest("a", 5), "nv-stx-fixture", "0.5.0");
    let other = stage_provider(
        &d.0,
        br#"{"artifact_kind":"provider","name":"nv-stx-cp-020-other","security_version":0}"#,
        "nv-stx-other",
        "1.0.0",
    );
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let p = Arc::clone(h.packages.as_ref().unwrap());
    let dir = d.0.clone();
    let set = Arc::new(ProviderSet::new(
        Providers::default(),
        Box::new(move |spec| SupervisorConfig::bed(&dir, 0, spec)),
    ));
    p.set_providers(Arc::clone(&set));
    let helper = FakeHelper::start(&d.0, executes);
    let a_id = install(&h, &admin, KEY, &a, "cp-023", "0");
    let o_id = install(&h, &admin, "ik_install_mode_0001", &other, "cp-020", "0");
    // harness: both installs' UnitControl Starts are taken, and their workers' closing reconciles have run, before the
    // revokes below, so no worker's reconcile spends a mode this test reads
    helper.verbs_after(6);
    std::thread::sleep(Duration::from_millis(300));
    drop(helper);
    assert_eq!(set.pending_revoke(CP023.instance), None);
    let (s, _, r) = revoke(&h, Some(&admin), Some(RV_KEY), &a_id);
    assert_eq!(s, 202, "{r}");
    assert_eq!(
        set.pending_revoke(CP023.instance),
        Some((latest_seq_of(&h, &a_id), irec::Teardown::Drain))
    );
    let cancel =
        serde_json::to_vec(&serde_json::json!({ "reason": REASON, "mode": "cancel" })).unwrap();
    let (s, _, r) = revoke_with(
        &h,
        Some(&admin),
        Some("ik_install_revoke_0002"),
        &o_id,
        &cancel,
    );
    assert_eq!(s, 202, "{r}");
    assert_eq!(
        set.pending_revoke(CP020.instance),
        Some((latest_seq_of(&h, &o_id), irec::Teardown::Cancel))
    );
    // DENY: a replay hands nothing over
    set.note_revoke(CP023.instance, 0, irec::Teardown::Cancel);
    set.reconcile(&p.journal);
    assert_eq!(set.pending_revoke(CP023.instance), None);
    let (s, _, r) = revoke(&h, Some(&admin), Some(RV_KEY), &a_id);
    assert_eq!(s, 202, "{r}");
    assert_eq!(set.pending_revoke(CP023.instance), None);
    // the mode is in the audit details only: the v4 record carries the reason, no mode
    let rec = installs(&h)
        .into_iter()
        .rev()
        .find(|r| r.installation_id.to_text() == a_id)
        .unwrap();
    assert_eq!(rec.state, InstallationState::Revoked);
    assert_eq!(rec.payload_version(), irec::PAYLOAD_VERSION_REVOKED);
}

/// The XO's ruling: revoking a replaced installation that is still `active` is allowed. A (generation 1) on cp-023 is
/// replaced by B at generation 2, and B becomes current while A's latest record stays `active`. ALLOW: A's revoke is
/// 202. DENY: A's re-enable is 403 `DEP_ARTIFACT_REVOKED`, with nothing journalled. ALLOW: after a restart, cp-023 (B
/// current) is in the boot start set, and its deciding record is active.
#[test]
fn a_replaced_installation_is_revoked_and_its_instance_still_starts() {
    let d = tmp("install-revoke-replaced");
    let a = stage_provider(&d.0, &manifest("a", 5), "nv-stx-fixture", "0.5.0");
    let b = stage_provider(&d.0, &manifest("b", 6), "nv-stx-fixture", "0.6.0");
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let a_id = install(&h, &admin, KEY, &a, "cp-023", "0");
    let b_id = install(&h, &admin, "ik_install_replace_0001", &b, "cp-023", "1");
    // harness: both installs' provider-socket Starts are answered before the restart below (5d-b-1)
    helper.verbs_after(6);
    drop(helper);
    let latest = |h: &Arc<ClaimHost>, id: &str| {
        installs(h)
            .into_iter()
            .rev()
            .find(|r| r.installation_id.to_text() == id)
            .unwrap()
    };
    // A is replaced but still active; B is current at generation 2
    assert_eq!(latest(&h, &a_id).state, InstallationState::Active);
    let current = |h: &Arc<ClaimHost>| {
        crate::mgmt::installations::current_installation(&installs(h), CP023.instance)
            .map(|(id, g)| (id.to_text(), g))
    };
    assert_eq!(current(&h), Some((b_id.clone(), 2)));
    // ALLOW: the revoke of A
    let (s, _, r) = revoke(&h, Some(&admin), Some(RV_KEY), &a_id);
    assert_eq!(s, 202, "{r}");
    assert_eq!(latest(&h, &a_id).state, InstallationState::Revoked);
    // DENY: A's re-enable, nothing journalled
    let revision = installs(&h)
        .iter()
        .filter(|r| r.installation_id.to_text() == a_id)
        .count();
    let if_match = format!("\"r{revision}\"");
    let before = journal_frames(&h).len();
    let (s, _, r) = patch(
        &h,
        &admin,
        Some("ik_install_enable_0001"),
        &a_id,
        Some(if_match.as_str()),
        &desired("enabled"),
    );
    assert_eq!(
        (s, detail(&r)),
        (403, "DEP_ARTIFACT_REVOKED".to_owned()),
        "{r}"
    );
    assert_eq!(journal_frames(&h).len(), before, "nothing journalled: {r}");
    // ALLOW: after a restart B is current, cp-023 is not revoked, and it starts
    drop(h);
    let h = install_host(&d.0, Duration::from_secs(10));
    let p = Arc::clone(h.packages.as_ref().unwrap());
    assert_eq!(current(&h), Some((b_id, 2)));
    assert_eq!(
        deciding_state(&p, CP023.instance),
        Some(InstallationState::Active)
    );
    assert_eq!(stop_seq(&p, CP023.instance), None);
    assert!(boot_start(&p, CP023.instance));
}

/// The boot rule (`provider_run::Fold::deciding`, since 5d-b-1) over hand-built records, folded with no journal: an
/// instance counts as revoked when its deciding record is `revoked`. It reads the current installation's
/// own latest record, never the instance's newest. DENY: A's latest record is a version-1-shaped `revoked` (no reason),
/// with a newer installation's `failed` record after it; an instance whose only installation was never active but
/// whose latest record is `revoked` (fail closed). ALLOW: no record at all; another instance; A revoked once C activated
/// at generation 2 (A was superseded); and C active after A's revoke.
#[test]
fn instance_revoked_reads_the_current_installations_own_latest_record() {
    let d = tmp("install-revoke-pure");
    let a = stage_provider(&d.0, &manifest("a", 5), "nv-stx-fixture", "0.5.0");
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    install(&h, &admin, KEY, &a, "cp-023", "0");
    drop(helper);
    let template = installs(&h).last().cloned().unwrap();
    assert_eq!(template.state, InstallationState::Active);
    let rec = |byte: u8, generation: u64, state: InstallationState| InstallationRecord {
        installation_id: InstallationId::from_bytes([byte; 16]).unwrap(),
        generation,
        state,
        desired: DesiredState::Enabled,
        // the records are folded through the codec, which requires a failed record's code
        dep_code: (state == InstallationState::Failed).then(|| "DEP_HELPER_REFUSED".to_owned()),
        floor: (state == InstallationState::Revoked).then_some(6),
        removal: None,
        reason: None,
        ..template.clone()
    };
    let a_active = rec(0xa1, 1, InstallationState::Active);
    let a_revoked = rec(0xa1, 1, InstallationState::Revoked);
    let b_failed = rec(0xb1, 2, InstallationState::Failed);
    let c_active = rec(0xc1, 2, InstallationState::Active);
    let d_revoked = rec(0xd1, 1, InstallationState::Revoked);
    let hosted = Providers {
        hosted: vec![CP023.instance.to_owned(), CP020.instance.to_owned()],
    };
    let on = |records: &[&InstallationRecord], instance: &str| {
        let frames: Vec<(u64, u16, u16, Vec<u8>)> = records
            .iter()
            .zip(1u64..)
            .map(|(r, seq)| {
                (
                    seq,
                    irec::RECORD_TYPE,
                    r.payload_version(),
                    irec::encode(r).unwrap(),
                )
            })
            .collect();
        let f = provider_run::fold(frames.iter().map(|(s, t, v, b)| (*s, *t, *v, b.as_slice())))
            .unwrap();
        let revoked = f
            .deciding(instance)
            .is_some_and(|(_, r)| r.state == InstallationState::Revoked);
        // a revoked instance never runs, though node.toml hosts it
        assert!(!revoked || !f.run_set(&hosted).contains_key(instance));
        revoked
    };
    // DENY
    assert!(on(&[&a_active, &a_revoked, &b_failed], CP023.instance));
    assert!(on(&[&d_revoked], CP023.instance));
    // ALLOW
    assert!(!on(&[], CP023.instance));
    assert!(!on(&[&a_active, &a_revoked, &b_failed], CP020.instance));
    assert!(!on(&[&a_active, &c_active, &a_revoked], CP023.instance));
    assert!(!on(
        &[&a_active, &a_revoked, &b_failed, &c_active],
        CP023.instance
    ));
}

// S2.2 M3, the XO's fail-closed ruling: a new installation preempts a pending revoke drain on its instance.

/// A raw CP-023 at the bed's `run/providers/cp-023/nvpv.sock` that ignores `SHUTDOWN` and never closes a session: each
/// session sends a `HELLO` hand-encoded from `schemas/rpc/ext-provider/v1/channel.proto` with the bed's admitted release
/// (`crate::release::tests::D`) and CP-023's family, then reads until the host closes it. Started with `closes` (S2.2
/// task 5d-b-3), it instead closes the session when a `SHUTDOWN` arrives (a provider that drains at once). Either way it
/// records that a `SHUTDOWN` arrived.
struct DeafProvider {
    path: PathBuf,
    stop: Arc<AtomicBool>,
    shutdown_seen: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl DeafProvider {
    fn start(d: &Path) -> Self {
        Self::start_with(d, false)
    }

    /// Whether a `SHUTDOWN` frame arrived on any session.
    fn saw_shutdown(&self) -> bool {
        self.shutdown_seen.load(Ordering::SeqCst)
    }

    fn start_with(d: &Path, closes: bool) -> Self {
        use nv_stx_extension_api::provider_channel::frame::{FrameType, HELLO_MAX};
        use nv_stx_extension_api::provider_channel::{read_frame, write_frame};
        let path = d.join("run/providers/cp-023/nvpv.sock");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let _ = fs::remove_file(&path);
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let release = crate::release::tests::D;
        let mut body = vec![0x0A, 32];
        for i in 0..32 {
            body.push(u8::from_str_radix(&release[2 * i..2 * i + 2], 16).unwrap());
        }
        let id = CP023.family.0.as_bytes();
        let mut family = vec![0x0A, u8::try_from(id.len()).unwrap()];
        family.extend_from_slice(id);
        family.extend_from_slice(&[0x10, u8::try_from(CP023.family.1).unwrap(), 0x18, 0]);
        body.extend_from_slice(&[0x12, u8::try_from(family.len()).unwrap()]);
        body.extend_from_slice(&family);
        body.extend_from_slice(&[0x20, 1, 0x28, 1]);
        let stop = Arc::new(AtomicBool::new(false));
        let shutdown_seen = Arc::new(AtomicBool::new(false));
        let (s, seen) = (Arc::clone(&stop), Arc::clone(&shutdown_seen));
        let thread = std::thread::spawn(move || {
            while !s.load(Ordering::SeqCst) {
                let Ok((mut c, _)) = listener.accept() else {
                    continue;
                };
                if s.load(Ordering::SeqCst) {
                    break;
                }
                if write_frame(&mut c, FrameType::Hello, 0, 0, &body).is_err() {
                    continue;
                }
                c.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
                // SHUTDOWN included: read and ignored (deaf), or the session closed at once (closes)
                while let Ok((h, _)) = read_frame(&mut c, HELLO_MAX) {
                    if h.frame_type == FrameType::Shutdown {
                        seen.store(true, Ordering::SeqCst);
                        if closes {
                            break;
                        }
                    }
                }
            }
        });
        Self {
            path,
            stop,
            shutdown_seen,
            thread: Some(thread),
        }
    }

    fn finish(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = std::os::unix::net::UnixStream::connect(&self.path);
        self.thread.take().unwrap().join().unwrap();
    }
}

/// What the preempt tests' stopper saw at each Stop: the seq it was bound to and the store's `0x8032` record count then.
type StopLog = Arc<Mutex<Vec<(u64, usize)>>>;

/// The bed of the preempt tests: releases `a` (cp-023's first) and `next` (its re-install) staged, the bed's release
/// layout, a host whose store has a provider set over the bed (drain grace `grace`) whose stopper is the agent's own
/// (`installations::stopper`, the helper's `UnitControl Stop`) wrapped to log into the returned [`StopLog`], and the deaf
/// provider. Returns the dir, the two digests, the host, the store, the set, the log and the provider.
#[allow(clippy::type_complexity)] // the bed's handles
fn preempt_bed(
    tag: &str,
    grace: Duration,
) -> (
    TmpDir,
    ArtifactDigest,
    ArtifactDigest,
    Arc<ClaimHost>,
    Arc<PackageHost>,
    Arc<ProviderSet>,
    StopLog,
    DeafProvider,
) {
    preempt_bed_with(tag, grace, false)
}

/// [`preempt_bed`] whose provider closes its session on `SHUTDOWN` when `closes` (S2.2 task 5d-b-3).
#[allow(clippy::type_complexity)] // the bed's handles
fn preempt_bed_with(
    tag: &str,
    grace: Duration,
    closes: bool,
) -> (
    TmpDir,
    ArtifactDigest,
    ArtifactDigest,
    Arc<ClaimHost>,
    Arc<PackageHost>,
    Arc<ProviderSet>,
    StopLog,
    DeafProvider,
) {
    use std::os::unix::fs::MetadataExt as _;
    let d = tmp(tag);
    let a = stage_provider(&d.0, &manifest("a", 5), "nv-stx-fixture", "0.5.0");
    let next = stage_provider(&d.0, &manifest("next", 6), "nv-stx-fixture", "0.6.0");
    crate::release::tests::lay_out(&d.0, &[]);
    let h = install_host(&d.0, Duration::from_secs(10));
    let p = Arc::clone(h.packages.as_ref().unwrap());
    let (dir, uid) = (d.0.clone(), fs::metadata(&d.0).unwrap().uid());
    let set = Arc::new(
        ProviderSet::new(
            Providers::default(),
            Box::new(move |spec| SupervisorConfig::bed(&dir, uid, spec)),
        )
        .with_drain_grace(grace),
    );
    p.set_providers(Arc::clone(&set));
    let log: StopLog = Arc::default();
    let (real, weak, l) = (
        crate::mgmt::installations::stopper(&p),
        Arc::downgrade(&p),
        Arc::clone(&log),
    );
    set.set_stopper(Arc::new(move |instance, seq| {
        let records = weak.upgrade().map_or(0, |p| {
            p.journal
                .lock()
                .unwrap()
                .frames()
                .iter()
                .filter(|f| f.record_type == irec::RECORD_TYPE)
                .count()
        });
        l.lock().unwrap().push((seq, records));
        real(instance, seq)
    }));
    let provider = DeafProvider::start_with(&d.0, closes);
    (d, a, next, h, p, set, log, provider)
}

/// cp-023 installed from `a` (generation 1) with the helper `helper`, its supervisor's session up with the deaf
/// provider, then revoked through the route in `drain` mode and reconciled (the ticker's reconcile): the drain sends
/// `SHUTDOWN` and waits out its grace, since the provider never closes. Returns the admin token, the seq of `a`'s
/// `active` record and the revoked seq.
fn drain_pending(
    h: &Arc<ClaimHost>,
    p: &Arc<PackageHost>,
    set: &ProviderSet,
    helper: &FakeHelper,
    a: &ArtifactDigest,
) -> (String, u64, u64) {
    use crate::mgmt::providers::ProviderState;
    let (_, admin) = tokens(h);
    let id = install(h, &admin, KEY, a, "cp-023", "0");
    assert_eq!(helper.verbs_after(3).len(), 3);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while set.state("cp-023") != ProviderState::Running && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        set.state("cp-023"),
        ProviderState::Running,
        "harness: the deaf provider's hand-encoded HELLO is admitted"
    );
    let active = latest_seq_of(h, &id);
    let (s, _, r) = revoke(h, Some(&admin), Some(RV_KEY), &id);
    assert_eq!(s, 202, "{r}");
    let revoked = latest_seq_of(h, &id);
    set.reconcile(&p.journal);
    assert_eq!(set.state("cp-023"), ProviderState::NotInstalled);
    (admin, active, revoked)
}

/// The `UnitControl` ops the helper took, with their `journal_seq`, in order (the install verbs as `None`).
fn unit_ops(helper: &FakeHelper) -> Vec<Option<(nv_stx_config::helper::UnitOp, u64)>> {
    helper
        .seen
        .lock()
        .unwrap()
        .iter()
        .map(|r| match &r.action {
            HelperAction::UnitControl { op, .. } => Some((*op, r.journal_seq)),
            _ => None,
        })
        .collect()
}

/// The XO's fail-closed ruling, DENY half. cp-023's revoke in `drain` mode is pending with a provider that ignores
/// `SHUTDOWN` (an 8 s grace). A re-install of cp-023 inside the grace stops the revoked provider first: the helper's
/// `UnitControl Stop` bound to the revoked seq is executed while the revoked record is still the newest `0x8032`
/// record (the stopper's journal count equals the count before the create), before the new installation's helper verbs
/// and before the Start of its `active` record; the create does not wait out the grace. One Stop only, also after the
/// grace has passed.
#[test]
fn a_reinstall_within_the_drain_grace_stops_the_revoked_provider_first() {
    use nv_stx_config::helper::UnitOp::{Start, Stop};
    let grace = Duration::from_secs(8);
    let (d, a, next, h, p, set, log, provider) = preempt_bed("install-revoke-preempt", grace);
    let helper = FakeHelper::start(&d.0, executes);
    let (admin, a_active, revoked) = drain_pending(&h, &p, &set, &helper, &a);
    std::thread::sleep(Duration::from_millis(300));
    // no Stop yet: the grace runs
    assert!(log.lock().unwrap().is_empty());
    let records_before = installs(&h).len();
    let t0 = std::time::Instant::now();
    let (s, _, r) = create(
        &h,
        &admin,
        "ik_install_preempt_0001",
        &body(&next, "cp-023", "1"),
    );
    assert_eq!(s, 202, "{r}");
    assert!(
        t0.elapsed() < grace / 2,
        "the create waited {:?}",
        t0.elapsed()
    );
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(&h, &op).state, OperationState::Succeeded);
    // the Stop ran bound to the revoked seq while no newer 0x8032 record existed
    assert_eq!(log.lock().unwrap()[..], [(revoked, records_before)]);
    let new_id = json(&r)["installation_id"].as_str().unwrap().to_owned();
    let active = latest_seq_of(&h, &new_id);
    assert!(active > revoked);
    assert_eq!(helper.verbs_after(7).len(), 7);
    assert_eq!(
        unit_ops(&helper),
        [
            None,
            None,
            Some((Start, a_active)),
            Some((Stop, revoked)),
            None,
            None,
            Some((Start, active)),
        ]
    );
    std::thread::sleep(grace);
    assert_eq!(log.lock().unwrap().len(), 1);
    assert_eq!(helper.verbs().len(), 7);
    set.stop_all();
    provider.finish();
    drop(helper);
}

/// ALLOW half: once the drain's grace has passed and its Stop was taken, a re-install of cp-023 proceeds exactly as
/// before: no second Stop, the usual three helper verbs.
#[test]
fn a_reinstall_after_the_drain_grace_is_unchanged() {
    use nv_stx_config::helper::UnitOp::{Start, Stop};
    let grace = Duration::from_millis(600);
    let (d, a, next, h, p, set, log, provider) = preempt_bed("install-revoke-after", grace);
    let helper = FakeHelper::start(&d.0, executes);
    let (admin, a_active, revoked) = drain_pending(&h, &p, &set, &helper, &a);
    // the drain's Stop, after its grace
    assert_eq!(helper.verbs_after(4).len(), 4);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(log.lock().unwrap().len(), 1);
    let (s, _, r) = create(
        &h,
        &admin,
        "ik_install_preempt_0002",
        &body(&next, "cp-023", "1"),
    );
    assert_eq!(s, 202, "{r}");
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(&h, &op).state, OperationState::Succeeded);
    let new_id = json(&r)["installation_id"].as_str().unwrap().to_owned();
    let active = latest_seq_of(&h, &new_id);
    assert_eq!(helper.verbs_after(7).len(), 7);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(log.lock().unwrap().len(), 1, "no extra Stop");
    assert_eq!(
        unit_ops(&helper),
        [
            None,
            None,
            Some((Start, a_active)),
            Some((Stop, revoked)),
            None,
            None,
            Some((Start, active)),
        ]
    );
    set.stop_all();
    provider.finish();
    drop(helper);
}

/// The helper refuses every `UnitControl Stop`.
fn refuses_stop(req: &HelperRequest) -> (Outcome, Option<&'static str>) {
    match req.action {
        HelperAction::UnitControl {
            op: nv_stx_config::helper::UnitOp::Stop,
            ..
        } => (Outcome::Refused, Some("DEP_HELPER_REFUSED")),
        _ => (Outcome::Executed, None),
    }
}

/// DENY (fail closed): a preempted drain whose Stop the helper refuses refuses the re-install `409`
/// `EXT_REVOKE_STOP_PENDING` (retry `backoff`), and nothing is journalled.
#[test]
fn a_preempt_whose_stop_fails_refuses_the_install_and_writes_nothing() {
    let (d, a, next, h, p, set, log, provider) =
        preempt_bed("install-revoke-preempt-refused", Duration::from_secs(8));
    let helper = FakeHelper::start(&d.0, refuses_stop);
    let (admin, _, revoked) = drain_pending(&h, &p, &set, &helper, &a);
    let before = journal_frames(&h).len();
    let (s, _, r) = create(
        &h,
        &admin,
        "ik_install_preempt_0003",
        &body(&next, "cp-023", "1"),
    );
    assert_eq!(
        (s, detail(&r)),
        (409, "EXT_REVOKE_STOP_PENDING".to_owned()),
        "{r}"
    );
    assert_eq!(journal_frames(&h).len(), before, "nothing journalled");
    assert_eq!(log.lock().unwrap()[..], [(revoked, installs(&h).len())]);
    set.stop_all();
    provider.finish();
    drop(helper);
}

/// nv-stx's review MED on the stop slice: the revoke alone stops a running provider. cp-023 is supervised and running
/// (the deaf provider's session up) in a provider set wired as `lifecycle/serve.rs` wires the agent's: the agent's own
/// stopper (`installations::stopper`), then the restart ticker (`start_restarts` with `installations::starter`), here
/// at a 50 ms tick. cp-023 is revoked through the route in `cancel` mode, and nothing else happens: no manual reconcile
/// and no other event. The route's `request_provider_reconcile` sets `reconcile_owed`, which the production ticker turns
/// into a whole reconcile at its next tick. ALLOW: within a bounded time (2 s, 40 ticks), cp-023 leaves supervision and
/// the helper's `UnitControl Stop` bound to the revoked seq arrives, the only Stop.
#[test]
fn a_revoke_alone_stops_the_running_provider() {
    use crate::mgmt::providers::ProviderState;
    use nv_stx_config::helper::UnitOp::{Start, Stop};
    use std::os::unix::fs::MetadataExt as _;
    let d = tmp("install-revoke-alone");
    let a = stage_provider(&d.0, &manifest("a", 5), "nv-stx-fixture", "0.5.0");
    crate::release::tests::lay_out(&d.0, &[]);
    let h = install_host(&d.0, Duration::from_secs(10));
    let p = Arc::clone(h.packages.as_ref().unwrap());
    let (dir, uid) = (d.0.clone(), fs::metadata(&d.0).unwrap().uid());
    let set = Arc::new(
        ProviderSet::new(
            Providers::default(),
            Box::new(move |spec| SupervisorConfig::bed(&dir, uid, spec)),
        )
        .with_restart_timing(Duration::from_secs(60), Duration::from_millis(50)),
    );
    p.set_providers(Arc::clone(&set));
    set.set_stopper(crate::mgmt::installations::stopper(&p));
    set.start_restarts(
        Arc::clone(&p.journal),
        crate::mgmt::installations::starter(&p),
    );
    let provider = DeafProvider::start(&d.0);
    let helper = FakeHelper::start(&d.0, executes);
    let (_, admin) = tokens(&h);
    let id = install(&h, &admin, KEY, &a, "cp-023", "0");
    assert_eq!(helper.verbs_after(3).len(), 3);
    let active = latest_seq_of(&h, &id);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while set.state("cp-023") != ProviderState::Running && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(set.state("cp-023"), ProviderState::Running);
    let cancel =
        serde_json::to_vec(&serde_json::json!({ "reason": REASON, "mode": "cancel" })).unwrap();
    let t0 = std::time::Instant::now();
    let (s, _, r) = revoke_with(&h, Some(&admin), Some(RV_KEY), &id, &cancel);
    assert_eq!(s, 202, "{r}");
    let revoked = latest_seq_of(&h, &id);
    // no reconcile here: only the route's request and the ticker
    let until = t0 + Duration::from_secs(2);
    while helper.verbs().len() < 4 && std::time::Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        unit_ops(&helper),
        [None, None, Some((Start, active)), Some((Stop, revoked))],
        "no Stop within 2 s of the revoke alone"
    );
    assert_eq!(set.state("cp-023"), ProviderState::NotInstalled);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(helper.verbs().len(), 4);
    set.stop_all();
    provider.finish();
    drop(helper);
}

// S2.2 task 5d-b-3 (plan A4): DELETE of an active installation drains its running provider, then stops it; a forced
// stop is recorded in the removal's operation (its record and audit are journalled before the drain).

/// The removal key of the 5d-b-3 tests.
const DRAIN_KEY: &str = "ik_install_delete_drain_01";

/// cp-023 installed from `a` (generation 1) with the helper `helper`, its supervisor's session up with the bed's
/// provider. Returns the admin token, the seq of `a`'s `active` record and the installation ID.
fn running_install(
    h: &Arc<ClaimHost>,
    set: &ProviderSet,
    helper: &FakeHelper,
    a: &ArtifactDigest,
) -> (String, u64, String) {
    use crate::mgmt::providers::ProviderState;
    let (_, admin) = tokens(h);
    let id = install(h, &admin, KEY, a, "cp-023", "0");
    assert_eq!(helper.verbs_after(3).len(), 3);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while set.state("cp-023") != ProviderState::Running && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        set.state("cp-023"),
        ProviderState::Running,
        "harness: the bed provider's hand-encoded HELLO is admitted"
    );
    let active = latest_seq_of(h, &id);
    (admin, active, id)
}

/// Each frame's (seq, record type, payload), to show a batch is never rewritten.
fn frame_keys(frames: &[nv_stx_journal::frame::Frame]) -> Vec<(u64, u16, Vec<u8>)> {
    frames
        .iter()
        .map(|f| (f.seq, f.record_type, f.payload.clone()))
        .collect()
}

/// DELETE of the running provider's active installation (default `drain`), answered 200 with its drain operation
/// `running`, then the reconcile: returns the operation ID, the removed record's seq, the journal before the DELETE and
/// the removal batch's frames.
#[allow(clippy::type_complexity)] // the drain's handles
fn delete_running(
    h: &Arc<ClaimHost>,
    p: &PackageHost,
    set: &ProviderSet,
    admin: &str,
    id: &str,
) -> (String, u64, usize, Vec<(u64, u16, Vec<u8>)>) {
    use nv_stx_config::installation_record::Teardown;
    let before = journal_frames(h).len();
    let (s, _, r) = super::removal::delete(h, Some(admin), Some(DRAIN_KEY), id);
    assert_eq!(s, 200, "{r}");
    let v = json(&r);
    assert_eq!(
        (
            v["state"].as_str(),
            v["prior_state"].as_str(),
            v["teardown"].as_str()
        ),
        (Some("removed"), Some("active"), Some("drain")),
        "{r}"
    );
    assert_eq!(v["operation"]["state"], "running", "{r}");
    let op = v["operation"]["id"].as_str().unwrap().to_owned();
    // one batch: the removed record, its drain operation and ext.installation.removed
    let frames = journal_frames(h);
    assert_eq!(frames.len(), before + 3);
    assert_eq!(
        [
            frames[before].record_type,
            frames[before + 1].record_type,
            frames[before + 2].record_type
        ],
        [
            irec::RECORD_TYPE,
            nv_stx_mgmt_api::operation::RECORD_TYPE,
            crate::journal::store::AUDIT_RECORD
        ]
    );
    let removed = frames[before].seq;
    assert_eq!(removed, latest_seq_of(h, id));
    assert_eq!(
        set.pending_removal("cp-023"),
        Some((removed, Teardown::Drain))
    );
    set.reconcile(&p.journal);
    (op, removed, before, frame_keys(&frames))
}

/// ALLOW (plan A4): DELETE of the active installation of a running provider that answers `SHUTDOWN` by closing its
/// session. The drain sends `SHUTDOWN`, the provider closes, and the helper's `UnitControl Stop` bound to the removed
/// seq follows well within the 8 s grace, the only Stop. The operation ends `succeeded` with no detail code (not
/// forced), its terminal rev alone in its own batch; the removal batch is unchanged.
#[test]
fn a_delete_of_a_running_provider_that_answers_shutdown_drains_then_stops() {
    use nv_stx_config::helper::UnitOp::{Start, Stop};
    let grace = Duration::from_secs(8);
    let (d, a, _, h, p, set, log, provider) = preempt_bed_with("install-delete-drain", grace, true);
    let helper = FakeHelper::start(&d.0, executes);
    let (admin, active, id) = running_install(&h, &set, &helper, &a);
    let t0 = std::time::Instant::now();
    let (op, removed, before, batch) = delete_running(&h, &p, &set, &admin, &id);
    let done = settled_op(&h, &op);
    assert_eq!(
        (done.state, done.error_detail_code.as_deref()),
        (OperationState::Succeeded, None)
    );
    assert!(
        t0.elapsed() < grace / 2,
        "the drain waited {:?}",
        t0.elapsed()
    );
    assert!(provider.saw_shutdown(), "the drain sent SHUTDOWN");
    assert_eq!(log.lock().unwrap()[..], [(removed, installs(&h).len())]);
    assert_eq!(
        unit_ops(&helper),
        [None, None, Some((Start, active)), Some((Stop, removed))]
    );
    let after = journal_frames(&h);
    assert_eq!(after.len(), before + 4, "the operation's rev 2 alone");
    assert_eq!(frame_keys(&after[..before + 3]), batch);
    assert_eq!(
        after[before + 3].record_type,
        nv_stx_mgmt_api::operation::RECORD_TYPE
    );
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(log.lock().unwrap().len(), 1);
    set.stop_all();
    provider.finish();
    drop(helper);
}

/// DENY of a graceful end (plan A4): DELETE of the active installation of a running provider that ignores `SHUTDOWN`.
/// The drain waits out its 600 ms grace, then the helper's Stop bound to the removed seq stops it anyway, the only
/// Stop. The operation records the forced stop: `failed` with `EXT_PROVIDER_STOP_FORCED`, its rev alone in its own
/// batch; the removal record and its `ext.installation.removed` are not rewritten.
#[test]
fn a_delete_of_a_provider_that_ignores_shutdown_is_stopped_at_the_grace_and_recorded_forced() {
    use nv_stx_config::helper::UnitOp::{Start, Stop};
    let grace = Duration::from_millis(600);
    let (d, a, _, h, p, set, log, provider) =
        preempt_bed_with("install-delete-forced", grace, false);
    let helper = FakeHelper::start(&d.0, executes);
    let (admin, active, id) = running_install(&h, &set, &helper, &a);
    let t0 = std::time::Instant::now();
    let (op, removed, before, batch) = delete_running(&h, &p, &set, &admin, &id);
    let done = settled_op(&h, &op);
    assert_eq!(
        (done.state, done.error_detail_code.as_deref()),
        (OperationState::Failed, Some("EXT_PROVIDER_STOP_FORCED"))
    );
    assert!(t0.elapsed() >= grace, "stopped after {:?}", t0.elapsed());
    assert!(provider.saw_shutdown(), "the drain sent SHUTDOWN");
    assert_eq!(log.lock().unwrap()[..], [(removed, installs(&h).len())]);
    assert_eq!(
        unit_ops(&helper),
        [None, None, Some((Start, active)), Some((Stop, removed))]
    );
    let after = journal_frames(&h);
    assert_eq!(after.len(), before + 4, "the operation's rev 2 alone");
    assert_eq!(frame_keys(&after[..before + 3]), batch);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(log.lock().unwrap().len(), 1);
    set.stop_all();
    provider.finish();
    drop(helper);
}

/// ALLOW, no drain: DELETE of the active installation of cp-023 whose provider is not running (the bed's listener is
/// gone before the install, so its supervisor never admits a session and its socket is not live). 200 with no
/// operation, the batch the removed record and `ext.installation.removed` only, no teardown handed to the provider set,
/// and the stop set alone decides: with no live socket, no Stop and no `SHUTDOWN`.
#[test]
fn a_delete_of_an_installation_that_is_not_running_takes_no_drain() {
    use crate::mgmt::providers::ProviderState;
    use nv_stx_config::helper::UnitOp::Start;
    let (d, a, _, h, p, set, log, provider) =
        preempt_bed("install-delete-idle", Duration::from_secs(8));
    provider.finish();
    let helper = FakeHelper::start(&d.0, executes);
    let (_, admin) = tokens(&h);
    let id = install(&h, &admin, KEY, &a, "cp-023", "0");
    assert_eq!(helper.verbs_after(3).len(), 3);
    let active = latest_seq_of(&h, &id);
    std::thread::sleep(Duration::from_millis(200));
    assert_ne!(set.state("cp-023"), ProviderState::Running);
    let before = journal_frames(&h).len();
    let (s, _, r) = super::removal::delete(&h, Some(&admin), Some(DRAIN_KEY), &id);
    assert_eq!(s, 200, "{r}");
    let v = json(&r);
    assert!(v.get("operation").is_none(), "{r}");
    assert_eq!(v["prior_state"], "active", "{r}");
    let frames = journal_frames(&h);
    assert_eq!(frames.len(), before + 2);
    assert_eq!(
        [frames[before].record_type, frames[before + 1].record_type],
        [irec::RECORD_TYPE, crate::journal::store::AUDIT_RECORD]
    );
    assert_eq!(set.pending_removal("cp-023"), None);
    set.reconcile(&p.journal);
    std::thread::sleep(Duration::from_millis(300));
    assert!(log.lock().unwrap().is_empty(), "no Stop");
    assert_eq!(unit_ops(&helper), [None, None, Some((Start, active))]);
    assert_eq!(journal_frames(&h).len(), before + 2);
    set.stop_all();
    drop(helper);
}

/// nv-stx6's addition 2 (the XO's fail-closed ruling, for a removal's drain): cp-023's DELETE drain is pending with a
/// provider that ignores `SHUTDOWN` (an 8 s grace). A re-install of cp-023 inside the grace stops the removed provider
/// first: the helper's `UnitControl Stop` bound to the removed seq is executed while the removed record is still the
/// newest `0x8032` record, before the new installation's helper verbs and the Start of its `active` record; the create
/// does not wait out the grace. The cut-short drain is recorded forced on the removal's operation. One Stop only.
#[test]
fn a_reinstall_within_a_delete_drain_stops_the_removed_provider_first() {
    use nv_stx_config::helper::UnitOp::{Start, Stop};
    let grace = Duration::from_secs(8);
    let (d, a, next, h, p, set, log, provider) = preempt_bed("install-delete-preempt", grace);
    let helper = FakeHelper::start(&d.0, executes);
    let (admin, a_active, id) = running_install(&h, &set, &helper, &a);
    let (op, removed, _, _) = delete_running(&h, &p, &set, &admin, &id);
    std::thread::sleep(Duration::from_millis(300));
    // no Stop yet: the grace runs
    assert!(log.lock().unwrap().is_empty());
    let records_before = installs(&h).len();
    let t0 = std::time::Instant::now();
    let (s, _, r) = create(
        &h,
        &admin,
        "ik_install_preempt_0004",
        &body(&next, "cp-023", "1"),
    );
    assert_eq!(s, 202, "{r}");
    assert!(
        t0.elapsed() < grace / 2,
        "the create waited {:?}",
        t0.elapsed()
    );
    let new_op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(&h, &new_op).state, OperationState::Succeeded);
    // the Stop ran bound to the removed seq while no newer 0x8032 record existed
    assert_eq!(log.lock().unwrap()[..], [(removed, records_before)]);
    let new_id = json(&r)["installation_id"].as_str().unwrap().to_owned();
    let active = latest_seq_of(&h, &new_id);
    assert!(active > removed);
    assert_eq!(helper.verbs_after(7).len(), 7);
    assert_eq!(
        unit_ops(&helper),
        [
            None,
            None,
            Some((Start, a_active)),
            Some((Stop, removed)),
            None,
            None,
            Some((Start, active)),
        ]
    );
    let done = settled_op(&h, &op);
    assert_eq!(
        (done.state, done.error_detail_code.as_deref()),
        (OperationState::Failed, Some("EXT_PROVIDER_STOP_FORCED"))
    );
    std::thread::sleep(grace);
    assert_eq!(log.lock().unwrap().len(), 1);
    assert_eq!(helper.verbs().len(), 7);
    set.stop_all();
    provider.finish();
    drop(helper);
}

/// #1909 review L3 (nv-stx6's addition 3), DENY: a DELETE whose `Idempotency-Key` this principal already used for the
/// revoke of the same installation is `ERR_IDEMPOTENCY_KEY_REUSED`, and nothing is journalled (the installation stays
/// revoked). ALLOW: the same DELETE with a fresh key removes it.
#[test]
fn a_delete_reusing_a_revoke_key_is_refused_and_writes_nothing() {
    let d = tmp("install-delete-revoke-key");
    let a = stage_provider(&d.0, &manifest("a", 5), "nv-stx-fixture", "0.5.0");
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let id = install(&h, &admin, KEY, &a, "cp-023", "0");
    helper.verbs_after(3);
    let (s, _, r) = revoke(&h, Some(&admin), Some(RV_KEY), &id);
    assert_eq!(s, 202, "{r}");
    let before = journal_frames(&h).len();
    let (s, _, r) = super::removal::delete(&h, Some(&admin), Some(RV_KEY), &id);
    assert_eq!(
        (s, detail(&r)),
        (409, "ERR_IDEMPOTENCY_KEY_REUSED".to_owned()),
        "{r}"
    );
    assert_eq!(journal_frames(&h).len(), before, "nothing journalled");
    assert_eq!(
        installs(&h).last().unwrap().state,
        InstallationState::Revoked
    );
    let (s, _, r) = super::removal::delete(&h, Some(&admin), Some(DRAIN_KEY), &id);
    assert_eq!(s, 200, "{r}");
    assert_eq!(
        installs(&h).last().unwrap().state,
        InstallationState::Removed
    );
    drop(helper);
}

/// The XO's ruling of 11 November 2026 (the fail-closed HIGH on M3), DENY half: a revoked instance the provider set
/// does not supervise is stopped at revoke time, never only at the next agent start. authn-reference is installed and
/// started (its `UnitControl Start` bound to its `active` record) in a provider set wired as `lifecycle/serve.rs` wires
/// the agent's (its own stopper, the restart ticker at a 50 ms tick), then revoked through the route in the default
/// `drain` mode, which does not apply (no session). With no agent restart and no manual reconcile, within 2 s the
/// helper gets exactly one more request: the `UnitControl Stop` of `nv-stx-provider@authn-reference.socket` bound to
/// the revoked record's seq, with the installed release as `expected_release`, under the persisted epoch; nothing more
/// after a further 500 ms.
#[test]
fn a_revoked_unsupervised_unit_is_stopped_at_revoke_time() {
    use nv_stx_config::helper::UnitOp::{Start, Stop};
    use std::os::unix::fs::MetadataExt as _;
    let d = tmp("install-revoke-unsupervised");
    let a = stage_provider(&d.0, &manifest("authn", 5), "nv-stx-fixture", "0.5.0");
    crate::release::tests::lay_out(&d.0, &[]);
    let h = install_host(&d.0, Duration::from_secs(10));
    let p = Arc::clone(h.packages.as_ref().unwrap());
    let (dir, uid) = (d.0.clone(), fs::metadata(&d.0).unwrap().uid());
    let set = Arc::new(
        ProviderSet::new(
            Providers::default(),
            Box::new(move |spec| SupervisorConfig::bed(&dir, uid, spec)),
        )
        .with_restart_timing(Duration::from_secs(60), Duration::from_millis(50)),
    );
    p.set_providers(Arc::clone(&set));
    set.set_stopper(crate::mgmt::installations::stopper(&p));
    set.start_restarts(
        Arc::clone(&p.journal),
        crate::mgmt::installations::starter(&p),
    );
    let helper = FakeHelper::start(&d.0, executes);
    let (_, admin) = tokens(&h);
    let id = install(&h, &admin, KEY, &a, "authn-reference", "0");
    assert_eq!(helper.verbs_after(3).len(), 3);
    let active = latest_seq_of(&h, &id);
    assert_eq!(unit_ops(&helper)[2], Some((Start, active)));
    let t0 = std::time::Instant::now();
    let (s, _, r) = revoke(&h, Some(&admin), Some(RV_KEY), &id);
    assert_eq!(s, 202, "{r}");
    let revoked = latest_seq_of(&h, &id);
    assert!(revoked > active);
    let until = t0 + Duration::from_secs(2);
    while helper.verbs().len() < 4 && std::time::Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        unit_ops(&helper),
        [None, None, Some((Start, active)), Some((Stop, revoked))],
        "no Stop bound to the revoked seq within 2 s of the revoke, with no restart"
    );
    let stop = helper.seen.lock().unwrap()[3].clone();
    match &stop.action {
        HelperAction::UnitControl {
            unit,
            expected_release,
            instance_token,
            ..
        } => {
            assert_eq!(unit.as_str(), "nv-stx-provider@authn-reference.socket");
            assert_eq!(*expected_release, a);
            assert_eq!(*instance_token, None);
        }
        other => panic!("not a UnitControl: {other:?}"),
    }
    // the same epoch and node as the install's own Start (the store's request path)
    let start = helper.seen.lock().unwrap()[2].clone();
    assert_eq!(
        (stop.expected_development_epoch, stop.node_id),
        (start.expected_development_epoch, start.node_id)
    );
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(helper.verbs().len(), 4, "exactly one Stop per revoke");
    set.stop_all();
    drop(helper);
}

/// ALLOW half (no regression): a supervised provider's revoke stays the provider set's. cp-023, running with the deaf
/// provider, is revoked in `drain` mode with a 600 ms grace; the set's stopper takes the one Stop, bound to the revoked
/// seq, after the grace, and the revoke-time path sends none (`route` leaves a supervised instance to the set): the
/// helper sees exactly the install's verbs, cp-023's Start and that one Stop, also 500 ms later. The `cancel` half is
/// `a_revoke_alone_stops_the_running_provider`'s exact four requests.
#[test]
fn a_supervised_revoke_sends_no_route_stop() {
    use nv_stx_config::helper::UnitOp::{Start, Stop};
    let (d, a, _next, h, p, set, log, provider) =
        preempt_bed("install-revoke-supervised", Duration::from_millis(600));
    let helper = FakeHelper::start(&d.0, executes);
    let (_admin, a_active, revoked) = drain_pending(&h, &p, &set, &helper, &a);
    assert_eq!(helper.verbs_after(4).len(), 4);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(
        unit_ops(&helper),
        [None, None, Some((Start, a_active)), Some((Stop, revoked))],
        "one Stop, the provider set's"
    );
    let stops = log.lock().unwrap().clone();
    assert_eq!(stops.len(), 1, "the set's stopper took the one Stop");
    assert_eq!(stops[0].0, revoked);
    set.stop_all();
    provider.finish();
    drop(helper);
}

/// SEAM-20 INV-ERR-13, nv-stx's ruling (c), on the revoke: the revoke batch (the `revoked` record, its operation and
/// `ext.installation.revoked`) lands whole and its `fdatasync` fails. DENY: no 202 and no definite failure; the answer
/// is the outcome-unknown problem with the key's fingerprint as its reconcile reference. ALLOW, the reconcile (SEAM-18
/// R31): after a restart the same key replays the 202 of the batch that did land (floor 6) and journals nothing: one
/// `revoked` record and one `ext.installation.revoked` event.
#[test]
fn a_revoke_whose_fdatasync_fails_is_outcome_unknown_and_its_key_reconciles_it() {
    let d = tmp("install-revoke-sync");
    let a = stage_provider(&d.0, &manifest("a", 5), "nv-stx-fixture", "0.5.0");
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let id = install(&h, &admin, KEY, &a, "cp-023", "0");
    // harness: the install worker's provider-socket Start is answered before the restart (see the first test)
    helper.verbs_after(3);
    drop(helper);
    let (s, _, r) = with_sync_failing(|| revoke(&h, Some(&admin), Some(RV_KEY), &id));
    assert_outcome_unknown(s, &r, RV_KEY);
    drop(h);

    let h = install_host(&d.0, Duration::from_secs(10));
    let admin = login(&h);
    let revoked = |h: &Arc<ClaimHost>| {
        installs(h)
            .iter()
            .filter(|r| r.state == InstallationState::Revoked)
            .count()
    };
    assert_eq!(revoked(&h), 1, "the unacknowledged batch is on disk");
    let journalled = journal_frames(&h).len();
    let (s, head, r) = revoke(&h, Some(&admin), Some(RV_KEY), &id);
    assert_eq!(s, 202, "{r}");
    assert!(
        head.to_ascii_lowercase()
            .contains("idempotent-replayed: true"),
        "{head}"
    );
    let answer: InstallationRevoked = serde_json::from_str(&r).unwrap();
    assert_eq!(
        (answer.installation_id.to_text(), answer.state.as_str()),
        (id, "revoked")
    );
    assert_eq!(json(&r)["revocation_floor"], "6", "{r}");
    assert_eq!(
        journal_frames(&h).len(),
        journalled,
        "the replay journals nothing"
    );
    assert_eq!(revoked(&h), 1);
    assert_eq!(revoked_audits(&h).len(), 1);
}
