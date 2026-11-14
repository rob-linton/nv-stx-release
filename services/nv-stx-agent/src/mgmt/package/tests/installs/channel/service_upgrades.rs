//! S1.10 (WP-D0-10 task 8): `/v1/system/service-upgrades` over the card's real console channel (SEAM-17 §3.12, group
//! `core_upgrade`), driven by the in-memory h2 console of `super` through HELLO / HELLO_ACK, the SEAM-23 §3.12 checks
//! and step 10 into `package::service_upgrades::serve`, the local routes' own handler, and the fake helper.
//!
//! - ALLOW: a binding delegating `core_upgrade` plans, starts and reads a native-dependency upgrade until it is
//!   `installed`, as its console delegate (origin `console_channel`, audited as the console channel).
//! - DENY: an upgrade the node administrator planned on `agent.mgmt` and one another binding planned are, to the
//!   binding, byte for byte an absent upgrade's concealed 404, for the view and the start, and neither is started; a
//!   binding without `core_upgrade`, another group and the non-delegable list and `/cancel` are
//!   `CON_ACTION_NOT_DELEGATED`.
//!
//! The independent side of each check is the journal and the helper: the `0x0040` records, the `0x0100` audit records
//! and the requests the helper took, never the channel answer alone.

use nv_stx_mgmt_api::service_upgrade::{SERVICE_UPGRADES_PATH, ServiceUpgradeView};
use nv_stx_telemetry::audit::proto::MgtOrigin;
use nv_stx_types::id::OperationId;

use super::super::service_upgrades as su;
use super::*;

const START_KEY: &str = "ik_chan_service_upgrade_start";

impl ConsoleEnd {
    /// `POST /v1/system/service-upgrades` in `group` under `key`.
    async fn su_plan(&mut self, group: ActionGroup, key: &str, body: Vec<u8>) -> ChannelResponse {
        let r = self.request(
            HttpMethod::Post,
            SERVICE_UPGRADES_PATH.to_owned(),
            group,
            Some(key),
            None,
            body,
        );
        self.ask(r).await
    }

    /// `POST …/{id}/start` (group `core_upgrade`) with no body under `key`.
    async fn su_start(&mut self, id: &str, key: &str) -> ChannelResponse {
        let r = self.request(
            HttpMethod::Post,
            format!("{SERVICE_UPGRADES_PATH}/{id}/start"),
            ActionGroup::CoreUpgrade,
            Some(key),
            None,
            Vec::new(),
        );
        self.ask(r).await
    }

    /// `GET …/{id}` (group `core_upgrade`).
    async fn su_view(&mut self, id: &str) -> ChannelResponse {
        let r = self.request(
            HttpMethod::Get,
            format!("{SERVICE_UPGRADES_PATH}/{id}"),
            ActionGroup::CoreUpgrade,
            None,
            None,
            Vec::new(),
        );
        self.ask(r).await
    }
}

fn body_json(r: &ChannelResponse) -> serde_json::Value {
    serde_json::from_slice(r.body.bytes()).unwrap()
}

/// The upgrade ID of a channel plan's 201.
fn planned_id(r: &ChannelResponse) -> String {
    assert_eq!((r.http_status, code(r)), (201, None), "{r:?}");
    body_json(r)["upgrade_id"].as_str().unwrap().to_owned()
}

/// The `common.origin` of every `dep.upgrade.*` audit record, in order.
fn su_audit_origins(h: &Arc<ClaimHost>) -> Vec<i32> {
    journal_frames(h)
        .iter()
        .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
        .filter_map(|f| {
            let ev = nv_stx_telemetry::audit::decode(&f.payload).unwrap();
            match ev.event().details.as_ref().and_then(|d| d.details.as_ref()) {
                Some(Details::DepUpgradePlanned(d)) => d.common.as_ref().map(|c| c.origin),
                Some(Details::DepUpgradeStarted(d)) => d.common.as_ref().map(|c| c.origin),
                _ => None,
            }
        })
        .collect()
}

/// S1.10, ALLOW end to end through the real channel: a binding delegating `core_upgrade` plans a staged native
/// dependency (201, ETag `"r1"`, `planned`), starts it (202, ETag `"r2"`, `installing`) and reads it (200) until it is
/// `installed` at its `releases/native-deps/<name>/<release_id>` path. Independently: the journal holds the operation's
/// three revs (queued, running, succeeded), each initiated by the binding's console delegate with origin
/// `console_channel`; the helper took exactly one `InstallRelease` of the digest; the two `dep.upgrade.*` audit records
/// carry origin `console_channel`. PRESERVE: the node administrator still reads it on `agent.mgmt`. The registry
/// delegates the plan, start and view in `core_upgrade` and nothing else of the family.
#[test]
fn a_console_plans_starts_and_reads_a_native_dependency_upgrade_to_installed() {
    let d = tmp("chan-su-installed");
    stage_releases(
        &d.0,
        &[(ArtifactKind::NativeDependency, su::NATIVE, "1.0.0")],
    );
    let h = install_host(&d.0, Duration::from_secs(10));
    let helper = FakeHelper::start(&d.0, executes);
    let digest = su::native().to_string();
    let body = su::plan_body("native-dependency", &digest);
    let (planned, started, settled) = session(
        &h,
        &d.0,
        BINDING,
        &[ActionGroup::CoreUpgrade],
        |mut c| async move {
            let planned = c.su_plan(ActionGroup::CoreUpgrade, su::SU_KEY, body).await;
            let id = planned_id(&planned);
            let started = c.su_start(&id, START_KEY).await;
            let mut settled = None;
            for _ in 0..500 {
                let r = c.su_view(&id).await;
                assert_eq!((r.http_status, code(&r)), (200, None), "{r:?}");
                if body_json(&r)["state"] != "installing" {
                    settled = Some(r);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            (c, (planned, started, settled.expect("the upgrade settled")))
        },
    );
    let id = planned_id(&planned);
    let v = body_json(&planned);
    assert_eq!(etag_of(&planned).as_deref(), Some("\"r1\""));
    assert_eq!(v["state"], "planned", "{v}");
    assert_eq!(v["release"]["artifact_digest"], digest.as_str());
    assert_eq!(
        (started.http_status, code(&started)),
        (202, None),
        "{started:?}"
    );
    assert_eq!(etag_of(&started).as_deref(), Some("\"r2\""));
    assert_eq!(body_json(&started)["state"], "installing");
    // SEAM-17 INV-MGT-21: over the channel too, the plan and the start carry the installation routes' warning and the
    // view none
    let warned =
        serde_json::to_value(vec![nv_stx_mgmt_api::installation::plugin_change_warning()]).unwrap();
    assert_eq!(body_json(&planned)["warnings"], warned);
    assert_eq!(body_json(&started)["warnings"], warned);
    for answer in [&planned, &started, &settled] {
        let typed: ServiceUpgradeView = serde_json::from_value(body_json(answer)).unwrap();
        assert_eq!(
            typed.check_served(),
            Ok(()),
            "the card's own rule: {typed:?}"
        );
    }
    let v = body_json(&settled);
    assert!(v.get("warnings").is_none(), "the view: {v}");
    assert_eq!(v["state"], "installed", "{v}");
    assert_eq!(
        v["installed_path"],
        "/var/lib/nv-stx/releases/native-deps/nv-stx-fixture/fixture-1.0.0"
    );
    assert!(!v.to_string().contains("activ"), "never activated: {v}");
    // the journal: three revs, every one the delegate's, from the console channel
    assert_eq!(
        su::revs(&h, &id),
        vec![
            (1, OperationState::Queued),
            (2, OperationState::Running),
            (3, OperationState::Succeeded)
        ]
    );
    let delegate = delegate_principal(ConsoleBindingId::from_bytes(BINDING).unwrap()).unwrap();
    let ops = su::su_ops(&h);
    assert_eq!(ops.len(), 3);
    for (_, r) in &ops {
        assert_eq!(
            (r.initiated_by, r.origin),
            (delegate, Origin::ConsoleChannel),
            "{r:?}"
        );
    }
    // the helper: one InstallRelease of the digest, bound to the running record
    let seen = helper.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(
        seen[0].action,
        HelperAction::InstallRelease {
            artifact: su::native()
        }
    );
    assert_eq!(seen[0].journal_seq, ops[1].0);
    // the audit: the plan's and the start's, both from the console channel
    assert_eq!(
        su_audit_origins(&h),
        vec![
            MgtOrigin::ConsoleChannel as i32,
            MgtOrigin::ConsoleChannel as i32
        ]
    );
    // PRESERVE: agent.mgmt's administrator sees every upgrade, the console's too
    let (_, admin) = tokens(&h);
    let (s, _, b) = su::show(&h, Some(&admin), &id);
    assert_eq!(s, 200, "{b}");
    assert_eq!(json(&b)["state"], "installed");
    // the registry: the plan, start and view in core_upgrade; the list and /cancel not delegable
    for (op, delegable) in [
        ("system.service_upgrades.create", true),
        ("system.service_upgrades.start", true),
        ("system.service_upgrades.get", true),
        ("system.service_upgrades.list", false),
        ("system.service_upgrades.cancel", false),
    ] {
        let row = nv_stx_mgmt_api::ROUTES
            .iter()
            .find(|r| r.operation.0 == op)
            .unwrap();
        let group = delegable.then_some(nv_stx_mgmt_api::route::ChannelGroup::CoreUpgrade);
        assert_eq!(
            (row.channel_delegable, row.channel_group),
            (delegable, group),
            "{op}"
        );
    }
}

/// S1.10, SEAM-17 INV-MGT-09 (the delegate sees and starts only its own). DENY: to a binding delegating
/// `core_upgrade`, the node administrator's upgrade (planned on `agent.mgmt`) and another binding's (planned over the
/// channel) are, for the view and for the start, byte for byte the RESPONSE an absent upgrade ID gets (404
/// `ERR_CONCEALED_NOT_FOUND`, the same body; only the request ID differs); nothing is journalled, both stay `planned`
/// (one `queued` rev each) and the helper is asked nothing. The list and `/cancel` (not delegable), a plan under
/// another group, and a plan from a binding without `core_upgrade` are `CON_ACTION_NOT_DELEGATED`, journalling
/// nothing. PRESERVE: the administrator still reads the other binding's upgrade on `agent.mgmt` and starts its own,
/// which reaches `installed`.
#[test]
fn another_principals_service_upgrade_is_concealed_from_the_console_and_never_started() {
    let d = tmp("chan-su-foreign");
    stage_releases(
        &d.0,
        &[(ArtifactKind::NativeDependency, su::NATIVE, "1.0.0")],
    );
    let h = install_host(&d.0, Duration::from_secs(10));
    let helper = FakeHelper::start(&d.0, executes);
    let (_, admin) = tokens(&h);
    let body = su::plan_body("native-dependency", &su::native().to_string());
    // the administrator's, on agent.mgmt
    let (s, _, b) = su::plan(&h, Some(&admin), su::SU_KEY, &body);
    assert_eq!(s, 201, "{b}");
    let admins = su::upgrade_id(&b);
    // another binding's, over the channel
    let b2 = body.clone();
    let theirs = session(
        &h,
        &d.0,
        OTHER,
        &[ActionGroup::CoreUpgrade],
        |mut c| async move {
            let r = c
                .su_plan(ActionGroup::CoreUpgrade, "ik_chan_su_other_plan", b2)
                .await;
            (c, planned_id(&r))
        },
    );
    let absent = OperationId::from_bytes([0x5e; 16]).unwrap().to_text();
    let before = journal_frames(&h).len();
    let (ids, b3) = ([admins.clone(), theirs.clone(), absent], body.clone());
    let (views, starts, refused_groups) = session(
        &h,
        &d.0,
        BINDING,
        &[ActionGroup::CoreUpgrade],
        |mut c| async move {
            let mut views = Vec::new();
            let mut starts = Vec::new();
            for (n, id) in ids.iter().enumerate() {
                views.push(c.su_view(id).await);
                starts.push(c.su_start(id, &format!("ik_chan_su_foreign_{n}")).await);
            }
            // the non-delegable list and /cancel, and a plan under another group (check 6)
            let mut refused = Vec::new();
            let r = c.request(
                HttpMethod::Get,
                SERVICE_UPGRADES_PATH.to_owned(),
                ActionGroup::CoreUpgrade,
                None,
                None,
                Vec::new(),
            );
            refused.push(c.ask(r).await);
            let r = c.request(
                HttpMethod::Post,
                format!("{SERVICE_UPGRADES_PATH}/{}/cancel", ids[1]),
                ActionGroup::CoreUpgrade,
                Some("ik_chan_su_cancel"),
                None,
                Vec::new(),
            );
            refused.push(c.ask(r).await);
            refused.push(
                c.su_plan(ActionGroup::Packages, "ik_chan_su_packages", b3)
                    .await,
            );
            (c, (views, starts, refused))
        },
    );
    // DENY: the administrator's and the other binding's look exactly like the absent one, view and start
    same_bytes(&views[0], &views[2]);
    same_bytes(&views[1], &views[2]);
    same_bytes(&starts[0], &starts[2]);
    same_bytes(&starts[1], &starts[2]);
    for r in &refused_groups {
        refused(r, con::CON_ACTION_NOT_DELEGATED);
    }
    // a binding without core_upgrade (check 7)
    let b4 = body.clone();
    let undelegated = session(
        &h,
        &d.0,
        BINDING,
        &[ActionGroup::Observe, ActionGroup::Packages],
        |mut c| async move {
            let r = c
                .su_plan(ActionGroup::CoreUpgrade, "ik_chan_su_undelegated", b4)
                .await;
            (c, r)
        },
    );
    refused(&undelegated, con::CON_ACTION_NOT_DELEGATED);
    // independently: nothing journalled, both still planned, the helper asked nothing
    assert_eq!(
        journal_frames(&h).len(),
        before,
        "a refusal journals nothing"
    );
    for id in [&admins, &theirs] {
        assert_eq!(su::revs(&h, id), vec![(1, OperationState::Queued)], "{id}");
    }
    std::thread::sleep(Duration::from_millis(50));
    assert!(helper.verbs().is_empty(), "{:?}", helper.verbs());
    assert_eq!(queued(&d.0), 0);
    // PRESERVE: agent.mgmt's administrator reads the other binding's and starts its own
    let (s, _, b) = su::show(&h, Some(&admin), &theirs);
    assert_eq!(s, 200, "{b}");
    assert_eq!(json(&b)["state"], "planned", "{b}");
    let (s, _, b) = su::start(&h, Some(&admin), su::START_KEY, &admins);
    assert_eq!(s, 202, "{b}");
    assert_eq!(
        su::settled_upgrade(&h, &admin, &admins)["state"],
        "installed"
    );
    assert_eq!(helper.verbs(), vec!["install_release"]);
}
