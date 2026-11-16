//! The revoke writer: `POST /v1/system/plugin-installations/{installation_id}/revoke` through the card's real console
//! channel (group `installations`, as the binding's delegate), modelled on [`super::removal`].
//!
//! - DENY: without the `installations` delegation (`CON_ACTION_NOT_DELEGATED`); on another binding's installation
//!   (byte for byte an unknown or a malformed ID's concealed 404). Each journals nothing and writes no revoked record
//!   or `ext.installation.revoked` event.
//! - ALLOW: the binding revokes its own active installation: 202 `InstallationRevoked` with the floor
//!   (`security_version` 5 + 1), the `0x8032` version-4 revoked record with the request's reason, and the event with
//!   the request's mode, both its delegate's.

use nv_stx_mgmt_api::installation::InstallationRevoked;
use nv_stx_telemetry::audit::proto::ExtTeardownMode;
use nv_stx_telemetry::audit::proto::actor::Actor;

use super::*;

const RV_KEY: &str = "ik_chan_install_revoke_1";
const REASON: &str = "binding revokes its own release";

/// A provider release of `nv-stx-cp-023-admin` at `security_version` 5 (the default fixture has none, and a revoke
/// needs one).
const SV5_MANIFEST: &[u8] = br#"{"artifact_kind":"provider","name":"nv-stx-cp-023-admin","release":"chan","security_version":5}"#;

/// The request body: [`REASON`], mode `cancel`.
fn revoke_body() -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({ "reason": REASON, "mode": "cancel" })).unwrap()
}

impl ConsoleEnd {
    /// `POST …/{id}/revoke` in `group` under `key` with [`revoke_body`].
    async fn revoke_installation(
        &mut self,
        id: &str,
        key: Option<&str>,
        group: ActionGroup,
    ) -> ChannelResponse {
        let r = self.request(
            HttpMethod::Post,
            format!("{INSTALLATIONS_PATH}/{id}/revoke"),
            group,
            key,
            None,
            revoke_body(),
        );
        self.ask(r).await
    }

    /// The console's create of release `digest` on `cp-023` from generation 0 under `key`, then its settled outcome.
    async fn install_release(
        &mut self,
        key: &str,
        digest: ArtifactDigest,
    ) -> (InstallationAccepted, Operation) {
        let body = serde_json::to_vec(&InstallationCreate {
            release: InstallationRelease {
                artifact_digest: digest,
                package_id: None,
                release_id: None,
            },
            target_instance: Some("cp-023".to_owned()),
            expected_generation: DesiredGeneration::new(0),
            desired_state: DESIRED_ACTIVE.to_owned(),
            initial_config: None,
            resources: None,
        })
        .unwrap();
        let r = self.request(
            HttpMethod::Post,
            INSTALLATIONS_PATH.to_owned(),
            ActionGroup::Installations,
            Some(key),
            None,
            body,
        );
        let a = accepted(&self.ask(r).await);
        let op = self.settled(&a.operation.id.to_text()).await;
        (a, op)
    }
}

/// The `ext.installation.revoked` events' (action, actor principal, mode), in order.
fn revoked_actors(h: &Arc<ClaimHost>) -> Vec<(u32, Vec<u8>, i32)> {
    journal_frames(h)
        .iter()
        .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
        .filter_map(|f| {
            let ev = nv_stx_telemetry::audit::decode(&f.payload).unwrap();
            let e = ev.event();
            match e.details.as_ref().and_then(|d| d.details.as_ref()) {
                Some(Details::ExtInstallationRevoked(r)) => {
                    match e.actor.as_ref().and_then(|a| a.actor.as_ref()) {
                        Some(Actor::Principal(p)) => {
                            Some((e.action, p.principal_id.clone(), r.mode))
                        }
                        other => panic!("{other:?}"),
                    }
                }
                _ => None,
            }
        })
        .collect()
}

/// Rule (SEAM-23 §3.12 step 10; SEAM-17 INV-MGT-09): the revoke writer's console-channel authorization (module
/// doc).
#[test]
fn a_binding_revokes_only_its_own_installation() {
    let d = tmp("chan-install-revoke");
    let digest = stage_provider(&d.0, SV5_MANIFEST, "nv-stx-fixture", "0.5.0");
    let h = install_host(&d.0, Duration::from_secs(10));
    let helper = FakeHelper::start(&d.0, executes);
    let groups = [ActionGroup::Observe, ActionGroup::Installations];
    let (a, op) = session(&h, &d.0, BINDING, &groups, move |mut c| async move {
        let out = c.install_release("ik_chan_install_create_01", digest).await;
        (c, out)
    });
    assert_eq!(op.state, OperationState::Succeeded);
    let id = a.installation_id.to_text();
    drop(helper);
    let latest = installs(&h).last().cloned().unwrap();
    assert_eq!(latest.state, InstallationState::Active);
    let before = journal_frames(&h).len();
    // DENY: no installations delegation
    let i = id.clone();
    let out = session(
        &h,
        &d.0,
        BINDING,
        &[ActionGroup::Observe],
        |mut c| async move {
            let r = c
                .revoke_installation(&i, Some(RV_KEY), ActionGroup::Installations)
                .await;
            (c, r)
        },
    );
    refused(&out, con::CON_ACTION_NOT_DELEGATED);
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
                    c.revoke_installation(&t, Some(RV_KEY), ActionGroup::Installations)
                        .await,
                );
            }
            (c, out)
        },
    );
    same_bytes(&out[0], &out[1]);
    same_bytes(&out[0], &out[2]);
    assert_eq!(journal_frames(&h).len(), before, "no new journal frame");
    assert!(revoked_actors(&h).is_empty(), "no revoked audit");
    let still = installs(&h).last().cloned().unwrap();
    assert_eq!(still, latest, "the same record and state");
    assert!(still.reason.is_none());
    // ALLOW: BINDING revokes its own
    let i = id.clone();
    let out = session(&h, &d.0, BINDING, &groups, |mut c| async move {
        let r = c
            .revoke_installation(&i, Some(RV_KEY), ActionGroup::Installations)
            .await;
        (c, r)
    });
    assert_eq!((out.http_status, code(&out)), (202, None), "{out:?}");
    let answer: InstallationRevoked = serde_json::from_slice(out.body.bytes()).unwrap();
    assert_eq!(
        (
            answer.installation_id.to_text(),
            answer.state.as_str(),
            answer.prior_state.as_str()
        ),
        (id.clone(), "revoked", "active")
    );
    assert_eq!(
        journal_frames(&h).len(),
        before + 3,
        "record, operation, audit"
    );
    let last = installs(&h).last().cloned().unwrap();
    assert_eq!(
        (
            last.installation_id.to_text(),
            last.state,
            last.floor,
            last.reason.as_deref(),
            last.payload_version()
        ),
        (
            id,
            InstallationState::Revoked,
            Some(6),
            Some(REASON),
            irec::PAYLOAD_VERSION_REVOKED
        )
    );
    let delegate = delegate_principal(ConsoleBindingId::from_bytes(BINDING).unwrap()).unwrap();
    assert_eq!(
        revoked_actors(&h),
        vec![(
            77,
            delegate.as_bytes().to_vec(),
            ExtTeardownMode::Cancel as i32
        )]
    );
}
