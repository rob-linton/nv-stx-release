//! S2.7 3e B1 (nv-stx3's SEAM-17 and SEAM-19 rulings of 15 November 2026): the plugin form of `POST
//! /v1/system/plugin-installations`, over a real packages store and host journal with the fake helper.
//!
//! - ALLOW: a staged `plugin` release with no `target_instance` is `201` with state `installed`, no
//!   `target_instance` and the installation's path as `Location`; it journals one `0x8032` version-5 `installed`
//!   record with its `ext.installation.installed` audit record in the same batch (never `.activating`, which the
//!   provider create keeps), queues the helper's `InstallRelease` of that release only, and its operation succeeds;
//!   the view reads state `installed` with no `target_instance`; the same key and body replay the `201`.
//! - DENY: a plugin never reaches `ActivateGeneration` and never gets a provider unit (`UnitControl`); a plugin named
//!   with a `target_instance` and a provider named without one are each 422 `validation_failed` naming
//!   `target_instance`, nothing journalled or queued; a plugin expecting any generation but 0 is
//!   `DEP_GENERATION_CONFLICT`; a refused `InstallRelease` journals the version-5 `failed` record with the helper's
//!   code, and still nothing else is asked.
//! - nv-stx3's ruling M1: while the create's operation has not settled the view adds `state_reason`
//!   `install_pending` to the `installed` state; once it succeeds the reason is gone, and a `failed` record supersedes
//!   it.
//! - SEAM-20 INV-ERR-13 (nv-stx's ruling (c)): a failed `fdatasync` of the plugin create's batch is the
//!   outcome-unknown problem with the key's fingerprint as its reconcile reference; the same key replays the `201`.

use nv_stx_config::installation_record::{DesiredState, Instance, PAYLOAD_VERSION_PLUGIN};
use nv_stx_mgmt_api::installation::{STATE_INSTALLED, STATE_REASON_INSTALL_PENDING};

use super::*;

const PLUGIN_KEY: &str = "ik_install_plugin_0001";

/// The `0x8032` frames' payload versions, in order.
fn install_versions(h: &Arc<ClaimHost>) -> Vec<u16> {
    journal_frames(h)
        .iter()
        .filter(|f| f.record_type == irec::RECORD_TYPE)
        .map(|f| f.payload_version)
        .collect()
}

/// The helper's requests' verbs, after giving the worker `wait` to queue anything more than it already did.
fn verbs_settled(helper: &FakeHelper, n: usize, wait: Duration) -> Vec<&'static str> {
    let v = helper.verbs_after(n);
    std::thread::sleep(wait);
    assert_eq!(
        helper.verbs(),
        v,
        "a request was queued after the first {n}"
    );
    v
}

/// One `ExtInstallationChange` audit record of the journal (`ext.installation.activating`, `.activated`, `.failed` or
/// `.installed`).
#[derive(Debug, PartialEq, Eq)]
struct ChangeAudit {
    /// The audit frame's journal seq.
    seq: u64,
    kind: u32,
    action: u32,
    succeeded: bool,
    /// The target's resource ID (the installation's 16 bytes).
    target: Vec<u8>,
    instance: String,
    artifact: Vec<u8>,
    generation: u64,
    code: String,
}

/// The journal's `ExtInstallationChange` audit records, in order.
fn change_audits(h: &Arc<ClaimHost>) -> Vec<ChangeAudit> {
    journal_frames(h)
        .iter()
        .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
        .filter_map(|f| {
            let ev = nv_stx_telemetry::audit::decode(&f.payload).unwrap();
            let e = ev.event();
            let c = match e.details.as_ref().and_then(|d| d.details.as_ref()) {
                Some(
                    Details::ExtInstallationActivating(c)
                    | Details::ExtInstallationActivated(c)
                    | Details::ExtInstallationFailed(c)
                    | Details::ExtInstallationInstalled(c),
                ) => c,
                _ => return None,
            };
            Some(ChangeAudit {
                seq: f.seq,
                kind: e.kind_code,
                action: e.action,
                succeeded: matches!(
                    e.outcome.as_ref().and_then(|o| o.outcome.as_ref()),
                    Some(nv_stx_telemetry::audit::proto::audit_outcome::Outcome::Succeeded(_))
                ),
                target: e
                    .target
                    .as_ref()
                    .map(|t| t.resource_id.clone())
                    .unwrap_or_default(),
                instance: c.instance.clone(),
                artifact: c.artifact.clone(),
                generation: c.generation,
                code: c.code.clone(),
            })
        })
        .collect()
}

/// A 422 `validation_failed` `MGT_FIELD_INVALID` naming `target_instance`.
fn names_target_instance(s: u16, r: &str) {
    let p = json(r);
    assert_eq!(s, 422, "{r}");
    assert_eq!(p["code"], "validation_failed", "{r}");
    assert_eq!(p["detail_code"], "MGT_FIELD_INVALID", "{r}");
    assert_eq!(p["field_errors"][0]["field_id"], "target_instance", "{r}");
}

/// ALLOW: the plugin form installs the release and nothing else. DENY: no `ActivateGeneration`, no `UnitControl`.
#[test]
fn a_plugin_create_is_201_installed_and_only_installs_its_release() {
    let d = tmp("install-plugin");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let b = plugin_body(&plugin(), "0");
    let (s, head, first) = create(&h, &admin, PLUGIN_KEY, &b);
    assert_eq!(s, 201, "{first}");
    let v = json(&first);
    let inst = v["installation_id"].as_str().unwrap().to_owned();
    assert_eq!(v["state"], STATE_INSTALLED, "{first}");
    assert!(v.get("target_instance").is_none(), "{first}");
    assert_eq!(v["operation"]["kind"], "plugin_installation");
    assert!(
        head.to_ascii_lowercase()
            .contains(&format!("location: {INSTALLATIONS_PATH}/{inst}")),
        "{head}"
    );
    let op = v["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(&h, &op).state, OperationState::Succeeded);
    // DENY: InstallRelease of exactly this release, then nothing: never ActivateGeneration, never a provider unit
    assert_eq!(
        verbs_settled(&helper, 1, Duration::from_millis(300)),
        ["install_release"]
    );
    let asked: Vec<_> = helper
        .seen
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.action.clone())
        .collect();
    assert_eq!(asked, [HelperAction::InstallRelease { artifact: plugin() }]);
    // the one 0x8032 record: version 5, the plugin instance, installed at generation 1, no desired state of its own
    let recs = installs(&h);
    assert_eq!(install_versions(&h), [PAYLOAD_VERSION_PLUGIN]);
    assert_eq!(
        (
            recs[0].installation_id.to_text(),
            recs[0].instance,
            recs[0].state,
            recs[0].generation,
            recs[0].artifact,
            recs[0].desired
        ),
        (
            inst.clone(),
            Instance::Plugin,
            InstallationState::Installed,
            1,
            plugin().0,
            DesiredState::Enabled
        )
    );
    // nv-stx3's SEAM-18 allocation: the create's audit is ext.installation.installed (new state INSTALLED, the
    // record's state 6), never the provider create's ext.installation.activating, with the create row's action 73,
    // the plugin instance, this release and generation 1; it is the frame after the record and its operation, the
    // create's own batch
    let record_seq = journal_frames(&h)
        .iter()
        .find(|f| f.record_type == irec::RECORD_TYPE)
        .unwrap()
        .seq;
    assert_eq!(
        change_audits(&h),
        [ChangeAudit {
            seq: record_seq + 2,
            kind: kinds::EXT_INSTALLATION_INSTALLED,
            action: 73,
            succeeded: true,
            target: recs[0].installation_id.as_bytes().to_vec(),
            instance: "plugin".to_owned(),
            artifact: plugin().0.to_vec(),
            generation: 1,
            code: String::new(),
        }]
    );
    assert_eq!(kinds::EXT_INSTALLATION_INSTALLED, 0x0008_0011);
    // the view: installed, no target_instance
    let (s, _, r) = super::updates::view(&h, &admin, &inst);
    assert_eq!(s, 200, "{r}");
    let view = json(&r);
    assert_eq!(view["state"], STATE_INSTALLED, "{r}");
    assert!(view.get("target_instance").is_none(), "{r}");
    // ALLOW: the same key and body replay the 201, nothing new journalled or queued
    let journalled = journal_frames(&h).len();
    let (s, head, again) = create(&h, &admin, PLUGIN_KEY, &b);
    assert_eq!((s, again.as_str()), (201, first.as_str()));
    assert!(
        head.to_ascii_lowercase()
            .contains("idempotent-replayed: true")
    );
    assert_eq!(journal_frames(&h).len(), journalled);
    // DENY: the key with the provider form is another body
    let (_, _, r) = create(&h, &admin, PLUGIN_KEY, &body(&provider(), "cp-023", "0"));
    assert_eq!(detail(&r), "ERR_IDEMPOTENCY_KEY_REUSED", "{r}");
    assert_eq!(helper.verbs(), ["install_release"]);
    drop(helper);
    // no provider unit and no active link anywhere for it
    assert!(!d.0.join("installations/plugin").exists());
}

/// DENY both kinds' wrong form, nothing journalled or queued; a plugin expecting generation 1 conflicts. ALLOW: each
/// kind's own form is then accepted.
#[test]
fn target_instance_is_required_for_a_provider_and_refused_for_a_plugin() {
    let d = tmp("install-plugin-forms");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let journalled = journal_frames(&h).len();
    // DENY: a plugin with a target_instance
    let (s, _, r) = create(
        &h,
        &admin,
        "ik_install_form_0001",
        &body(&plugin(), "cp-023", "0"),
    );
    names_target_instance(s, &r);
    // DENY: a provider without one
    let (s, _, r) = create(
        &h,
        &admin,
        "ik_install_form_0002",
        &plugin_body(&provider(), "0"),
    );
    names_target_instance(s, &r);
    // DENY: a plugin is never activated, so it expects 0
    let (_, _, r) = create(
        &h,
        &admin,
        "ik_install_form_0003",
        &plugin_body(&plugin(), "1"),
    );
    assert_eq!(detail(&r), "DEP_GENERATION_CONFLICT", "{r}");
    assert_eq!(
        journal_frames(&h).len(),
        journalled,
        "the refusals journal nothing"
    );
    assert_eq!(queued(&d.0), 0);
    // ALLOW: each kind's own form
    let helper = FakeHelper::start(&d.0, executes);
    let (s, _, r) = create(
        &h,
        &admin,
        "ik_install_form_0004",
        &plugin_body(&plugin(), "0"),
    );
    assert_eq!(s, 201, "{r}");
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(&h, &op).state, OperationState::Succeeded);
    let (s, _, r) = create(
        &h,
        &admin,
        "ik_install_form_0005",
        &body(&provider(), "cp-023", "0"),
    );
    assert_eq!(s, 202, "{r}");
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(&h, &op).state, OperationState::Succeeded);
    assert_eq!(
        helper.verbs_after(4),
        [
            "install_release",
            "install_release",
            "activate_generation",
            "unit_control"
        ]
    );
    drop(helper);
    let states: Vec<_> = installs(&h).iter().map(|r| (r.instance, r.state)).collect();
    assert_eq!(
        states,
        [
            (Instance::Plugin, InstallationState::Installed),
            (
                Instance::Hosted("cp-023".parse().unwrap()),
                InstallationState::Activating
            ),
            (
                Instance::Hosted("cp-023".parse().unwrap()),
                InstallationState::Active
            ),
        ]
    );
    // PRESERVE: the provider create still writes ext.installation.activating (then .activated); only the plugin's is
    // ext.installation.installed
    let audits: Vec<_> = change_audits(&h)
        .into_iter()
        .map(|a| (a.kind, a.instance, a.generation))
        .collect();
    assert_eq!(
        audits,
        [
            (kinds::EXT_INSTALLATION_INSTALLED, "plugin".to_owned(), 1),
            (kinds::EXT_INSTALLATION_ACTIVATING, "cp-023".to_owned(), 1),
            (kinds::EXT_INSTALLATION_ACTIVATED, "cp-023".to_owned(), 1),
        ]
    );
}

fn refuses_install(req: &HelperRequest) -> (Outcome, Option<&'static str>) {
    match req.action {
        HelperAction::InstallRelease { .. } => {
            (Outcome::Refused, Some("DEP_ARTIFACT_DIGEST_MISMATCH"))
        }
        _ => (Outcome::Executed, None),
    }
}

/// A refused `InstallRelease`: the version-5 `failed` record with the helper's code, the operation failed with it,
/// and nothing else asked (DENY: still no `ActivateGeneration`).
#[test]
fn a_refused_plugin_install_journals_the_failed_record() {
    let d = tmp("install-plugin-refused");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, refuses_install);
    let (s, _, r) = create(&h, &admin, PLUGIN_KEY, &plugin_body(&plugin(), "0"));
    assert_eq!(s, 201, "{r}");
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    let settled = settled_op(&h, &op);
    assert_eq!(
        (settled.state, settled.error_detail_code.as_deref()),
        (OperationState::Failed, Some("DEP_ARTIFACT_DIGEST_MISMATCH"))
    );
    assert_eq!(
        verbs_settled(&helper, 1, Duration::from_millis(300)),
        ["install_release"]
    );
    drop(helper);
    let recs: Vec<_> = installs(&h)
        .iter()
        .map(|r| (r.instance, r.state, r.dep_code.clone()))
        .collect();
    assert_eq!(
        recs,
        [
            (Instance::Plugin, InstallationState::Installed, None),
            (
                Instance::Plugin,
                InstallationState::Failed,
                Some("DEP_ARTIFACT_DIGEST_MISMATCH".to_owned())
            ),
        ]
    );
    assert_eq!(
        install_versions(&h),
        [PAYLOAD_VERSION_PLUGIN, PAYLOAD_VERSION_PLUGIN]
    );
    // the failed record supersedes the installed one: the view reads failed with the helper's code, never pending
    let id = json(&r)["installation_id"].as_str().unwrap().to_owned();
    let (s, _, r) = super::updates::view(&h, &admin, &id);
    assert_eq!(s, 200, "{r}");
    let view = json(&r);
    assert_eq!(
        (&view["state"], &view["dep_code"]),
        (
            &serde_json::json!("failed"),
            &serde_json::json!("DEP_ARTIFACT_DIGEST_MISMATCH")
        ),
        "{r}"
    );
    assert!(view.get("state_reason").is_none(), "{r}");
}

/// nv-stx3's SEAM-17 ruling M1 (review of #2639): the record, its audit record and the `201` say `installed` before
/// the helper's `InstallRelease` has answered. The write order stays; while the create's operation is `running` the
/// view (GET item, the one `view` serializer) reads state `installed` with `state_reason` `install_pending`, and the
/// installed count already counts it (it follows the record). DENY: while it is pending another create on the node is
/// `ERR_FAILED_PREREQUISITE`, journalling nothing. ALLOW: once `InstallRelease` executes and the operation succeeds,
/// the view has no `state_reason` and the state is still `installed`.
#[test]
fn a_plugin_view_says_install_pending_until_its_operation_settles() {
    let d = tmp("install-plugin-pending");
    stage(&d.0);
    // no helper yet: the worker's InstallRelease waits (up to 10 s) for an answer, so the operation stays running
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let (s, _, r) = create(&h, &admin, PLUGIN_KEY, &plugin_body(&plugin(), "0"));
    assert_eq!(s, 201, "{r}");
    let v = json(&r);
    let inst = v["installation_id"].as_str().unwrap().to_owned();
    let op = v["operation"]["id"].as_str().unwrap().to_owned();
    let op_state = || {
        h.packages
            .as_ref()
            .unwrap()
            .operation(
                node_principal(),
                true,
                &OperationId::parse_text(&op).unwrap(),
            )
            .unwrap()
            .unwrap()
            .state
    };
    // the pending window
    let (s, _, r) = super::updates::view(&h, &admin, &inst);
    assert_eq!(s, 200, "{r}");
    let view = json(&r);
    assert_eq!(view["state"], STATE_INSTALLED, "{r}");
    assert_eq!(view["state_reason"], STATE_REASON_INSTALL_PENDING, "{r}");
    // the view was read inside the window: the operation is still running after it
    assert_eq!(op_state(), OperationState::Running);
    // the count follows the record (the ruling adds the view reason only)
    assert_eq!(installed_counts(&h, &admin), (1.into(), 1.into()));
    // DENY: the node is in flight while the release is pending
    let journalled = journal_frames(&h).len();
    let (_, _, r) = create(
        &h,
        &admin,
        "ik_install_pending_0002",
        &body(&provider(), "cp-023", "0"),
    );
    assert_eq!(detail(&r), "ERR_FAILED_PREREQUISITE", "{r}");
    assert_eq!(journal_frames(&h).len(), journalled);
    // ALLOW: InstallRelease executes, the operation succeeds, and the reason is gone
    let helper = FakeHelper::start(&d.0, executes);
    assert_eq!(settled_op(&h, &op).state, OperationState::Succeeded);
    assert_eq!(helper.verbs(), ["install_release"]);
    let (s, _, r) = super::updates::view(&h, &admin, &inst);
    assert_eq!(s, 200, "{r}");
    let view = json(&r);
    assert_eq!(view["state"], STATE_INSTALLED, "{r}");
    assert!(view.get("state_reason").is_none(), "{r}");
    assert_eq!(installed_counts(&h, &admin), (1.into(), 1.into()));
}

/// SEAM-20 INV-ERR-13, nv-stx's ruling (c), on the plugin form of the create: its batch (the version-5 `installed`
/// record, the operation and the `ext.installation.installed` audit record) lands whole and its `fdatasync` fails.
/// DENY: no 201 and no definite failure; the answer is the outcome-unknown problem with the key's fingerprint as its
/// reconcile reference. The view never raises it: on the read-only journal it is the retryable refusal (503
/// `dependency_unavailable`, effect `none`, no reference); after a restart, with every `fdatasync` failing, it is 200
/// `installed` and journals nothing. ALLOW, the reconcile (SEAM-18 R31): the same key replays the 201 of the batch
/// that did land, with its installation ID, and journals nothing: one record and one `ext.installation.installed`.
#[test]
fn a_plugin_create_whose_fdatasync_fails_is_outcome_unknown_and_its_key_reconciles_it() {
    let d = tmp("install-plugin-sync");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let b = plugin_body(&plugin(), "0");
    let (s, _, r) = with_sync_failing(|| create(&h, &admin, PLUGIN_KEY, &b));
    assert_outcome_unknown(s, &r, PLUGIN_KEY);
    let landed = installs(&h);
    assert_eq!(landed.len(), 1, "the unacknowledged batch is on disk");
    let id = landed[0].installation_id.to_text();
    // the view on the journal the failed fdatasync left read-only: retryable, never outcome-unknown
    let (s, _, r) = super::updates::view(&h, &admin, &id);
    let v = json(&r);
    assert_eq!(
        (s, v["code"].as_str(), v["effect"].as_str()),
        (503, Some("dependency_unavailable"), Some("none")),
        "{r}"
    );
    assert_ne!(v["detail_code"], "ERR_OUTCOME_UNKNOWN", "{r}");
    assert!(v.get("reconcile").is_none(), "{r}");
    drop(h);

    // the restart: no helper and no reconciliation run, so nothing settles the operation meanwhile
    let h = install_host(&d.0, Duration::from_millis(200));
    let admin = login(&h);
    let landed = installs(&h);
    assert_eq!(
        (landed.len(), landed[0].instance, landed[0].state),
        (1, Instance::Plugin, InstallationState::Installed)
    );
    let journalled = journal_frames(&h).len();
    let (s, _, r) = with_sync_failing(|| super::updates::view(&h, &admin, &id));
    assert_eq!(s, 200, "{r}");
    let v = json(&r);
    assert_eq!(v["state"], STATE_INSTALLED, "{r}");
    assert!(v.get("reconcile").is_none(), "{r}");
    assert_eq!(
        journal_frames(&h).len(),
        journalled,
        "the view journals nothing"
    );
    let (s, head, r) = create(&h, &admin, PLUGIN_KEY, &b);
    assert_eq!(s, 201, "{r}");
    assert!(
        head.to_ascii_lowercase()
            .contains("idempotent-replayed: true"),
        "{head}"
    );
    assert_eq!(json(&r)["installation_id"], id.as_str(), "{r}");
    assert_eq!(
        journal_frames(&h).len(),
        journalled,
        "the replay journals nothing"
    );
    assert_eq!(installs(&h).len(), 1);
    let audits: Vec<_> = change_audits(&h).into_iter().map(|a| a.kind).collect();
    assert_eq!(audits, [kinds::EXT_INSTALLATION_INSTALLED]);
}
