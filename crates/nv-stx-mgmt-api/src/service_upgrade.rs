//! Role and provider upgrades, `/v1/system/service-upgrades` (SEAM-17 §3.12; mechanics SEAM-19 §3.19), as served for
//! `native-dependency` (S2.2 task 7b; the SEAM-19 joint ruling of the owner nv-stx and the co-owner nv-stx3, accepted
//! by the XO on 12 November 2026) and, for the storage role's first admission, `data-service` (storage admission
//! without an agent restart, PR2; the XO's q134).
//!
//! Of SEAM-19 §3.19's per-node steps, (1) staged + verified and the `InstallRelease` half of (4) run. Capacity and
//! quorum (2), `Drain` (3), `InstallUnit`/`ActivateGeneration` (the rest of 4), the restart (5), the readiness gate (6)
//! and `Resume` (7) do not apply to a native-dependency. (8) reports the installed release. Its result is `installed`,
//! never `activated`: a dependent provider binds the release later, at its own `ActivateGeneration`.
//!
//! A data-service upgrade is the storage role's first admission: `InstallRelease`, then the storage role's
//! `ActivateGeneration` and its launch. Its result is `activated`, and only once the storage role's `active`
//! `RoleActivation` record is journalled (SEAM-19 INV-DEP-21: an install is never reported as an activation); it is
//! never `installed`.
//!
//! Pure: the plan request, the view, the view's cross-field rules ([`ServiceUpgradeView::check`], which every reader
//! applies) and the card's rule on the warnings it serves ([`ServiceUpgradeView::check_served`], the server's alone).

use crate::Problem;
use crate::auth::WarningView;
use crate::installation::plugin_change_warning;
use crate::meta::ResourceMeta;
use nv_stx_types::id::OperationId;
use nv_stx_types::{ArtifactDigest, ArtifactKind};
use serde::{Deserialize, Serialize};

/// The collection: `POST` plans, `/{upgrade_id}` reads, `/{upgrade_id}/start` starts.
pub const SERVICE_UPGRADES_PATH: &str = "/v1/system/service-upgrades";

/// `meta.kind` of every service-upgrade resource.
pub const SERVICE_UPGRADE_KIND: &str = "service_upgrade";

/// Where `InstallRelease` puts a native-dependency release on the card: `<root>/<name>/<release_id>` (SEAM-19 §3.9;
/// the helper's `releases/native-deps/`).
pub const NATIVE_DEPS_ROOT: &str = "/var/lib/nv-stx/releases/native-deps";

/// `POST /v1/system/service-upgrades`. Both members are required; an unknown member is refused.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceUpgradePlanRequest {
    /// `native-dependency` or `data-service`, and must be the staged artifact's kind.
    pub artifact_kind: ArtifactKind,
    /// A staged, verified artifact on this node (SEAM-02 §3.7b).
    pub staged_artifact_digest: ArtifactDigest,
}

/// A service upgrade's state. `installed` is the end of a native-dependency upgrade, `activated` the end of a
/// data-service one; neither kind ever reaches the other's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceUpgradeState {
    /// Planned: nothing has been asked of the helper.
    Planned,
    /// Started: `InstallRelease` (and for a data-service the activation) was asked for, and its outcome is not
    /// journalled yet (or unknown and reconciled at the agent's next start).
    Installing,
    /// A native-dependency: the helper installed the release (or found it installed and verified).
    Installed,
    /// A data-service: the release was installed, the storage role's `active` `RoleActivation` record naming it was
    /// journalled after the helper's `ActivateGeneration`, and its launch was asked for (SEAM-19 INV-DEP-21).
    Activated,
    /// The helper refused it, or the activation was refused or failed; `failure` names the code.
    Failed,
}

impl ServiceUpgradeState {
    /// The wire value (also `meta.lifecycle_state`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::Installing => "installing",
            Self::Installed => "installed",
            Self::Activated => "activated",
            Self::Failed => "failed",
        }
    }
}

/// The release a service upgrade installs, from its verified manifest (the staged record).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceRelease {
    pub name: String,
    pub release_id: String,
    pub artifact_digest: ArtifactDigest,
}

/// `<NATIVE_DEPS_ROOT>/<name>/<release_id>`: where an installed native-dependency release lives.
pub fn installed_path(name: &str, release_id: &str) -> String {
    format!("{NATIVE_DEPS_ROOT}/{name}/{release_id}")
}

/// `GET /v1/system/service-upgrades/{upgrade_id}` (and the plan's and start's answers). `ResourceMeta` is flattened in
/// (SEAM-17 §3.4), so no member here shares a name with one of its members. The rules a server must never break are
/// [`Self::check_served`]: [`Self::check`]'s, which a reader applies too, and the warning rule, which only the card
/// applies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceUpgradeView {
    #[serde(flatten)]
    pub meta: ResourceMeta,
    /// The upgrade's operation ID; `meta.id` is its text form.
    pub upgrade_id: OperationId,
    pub request: ServiceUpgradePlanRequest,
    /// Its wire value is also `meta.lifecycle_state`.
    pub state: ServiceUpgradeState,
    pub release: ServiceRelease,
    /// Present exactly in `installed` (a native-dependency): [`installed_path`] of the release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_path: Option<String>,
    /// Present exactly in `failed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<Problem>,
    /// Development artifacts are labelled (PDE §3 L62).
    pub signature_status: String,
    pub provenance_status: String,
    /// The plan's 201 and the start's 202 (and their replays) only: `[plugin_change_compatibility]`, the
    /// plugin-installation routes' [`plugin_change_warning`], the text of MVP §20 L1456 (SEAM-17 INV-MGT-21; a service
    /// upgrade is a plugin/provider change, SEAM-17 owner ruling of 13 November 2026). Absent from the view (`GET`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<WarningView>,
    /// (TPR first install) A third-party-runtime upgrade that ended `activated` only: whether its member unit is enabled
    /// (returns after a reboot), read live from systemd at each `GET`, never journalled; absent when it cannot be read
    /// and for every other kind and state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_enabled: Option<bool>,
}

/// A cross-field rule a `ServiceUpgradeView` breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceViewInconsistent {
    /// `meta.kind` is not `service_upgrade`.
    Kind,
    /// `meta.id` is not `upgrade_id`'s text form.
    Id,
    /// `meta.lifecycle_state` is not `state`'s wire value.
    LifecycleState,
    /// `request.artifact_kind` is neither `native-dependency` nor `data-service` (the kinds served).
    ArtifactKind,
    /// `installed` for a kind other than `native-dependency`, or `activated` for a kind other than `data-service`
    /// (SEAM-19 INV-DEP-21: an install is never reported as an activation).
    StateForKind,
    /// `release.artifact_digest` is not the request's staged digest.
    Digest,
    /// `installed_path` outside `installed`, or not the release's path.
    InstalledPath,
    /// `failed` without `failure`, or `failure` in any other state.
    FailurePresence,
    /// `warnings` is neither absent nor exactly the one plugin-change warning ([`ServiceUpgradeView::check_served`]
    /// only).
    Warnings,
}

impl ServiceUpgradeView {
    /// The rules the field types cannot express, on state, `installed_path` and `failure`, for the server and every
    /// reader. It does not judge `warnings`: the card owns their text (SEAM-17 INV-MGT-21), and a reader copies what it
    /// receives without re-checking it (SEAM-23 INV-CON-50), so a different warning never makes an answer unreadable
    /// (SEAM-17 owner ruling with the SEAM-23 owner, 13 November 2026).
    pub fn check(&self) -> Result<(), ServiceViewInconsistent> {
        if self.meta.kind.as_str() != SERVICE_UPGRADE_KIND {
            return Err(ServiceViewInconsistent::Kind);
        }
        if self.meta.id != self.upgrade_id.to_string() {
            return Err(ServiceViewInconsistent::Id);
        }
        if self.meta.lifecycle_state != self.state.as_str() {
            return Err(ServiceViewInconsistent::LifecycleState);
        }
        let kind = self.request.artifact_kind;
        // OQ-D0-17 (B) slice 3: a third-party-runtime (TiKV or PD member roll) is served too
        let activated_kind = matches!(
            kind,
            ArtifactKind::DataService | ArtifactKind::ThirdPartyRuntime
        );
        if kind != ArtifactKind::NativeDependency && !activated_kind {
            return Err(ServiceViewInconsistent::ArtifactKind);
        }
        // SEAM-19 INV-DEP-21: installed is a native-dependency's end and activated a data-service's or a
        // third-party-runtime's, never swapped
        match self.state {
            ServiceUpgradeState::Installed if kind != ArtifactKind::NativeDependency => {
                return Err(ServiceViewInconsistent::StateForKind);
            }
            ServiceUpgradeState::Activated if !activated_kind => {
                return Err(ServiceViewInconsistent::StateForKind);
            }
            _ => {}
        }
        if self.release.artifact_digest != self.request.staged_artifact_digest {
            return Err(ServiceViewInconsistent::Digest);
        }
        let want = (self.state == ServiceUpgradeState::Installed)
            .then(|| installed_path(&self.release.name, &self.release.release_id));
        if self.installed_path != want {
            return Err(ServiceViewInconsistent::InstalledPath);
        }
        if (self.state == ServiceUpgradeState::Failed) != self.failure.is_some() {
            return Err(ServiceViewInconsistent::FailurePresence);
        }
        Ok(())
    }

    /// The card's rules on what it serves: [`Self::check`], then the warning rule.
    pub fn check_served(&self) -> Result<(), ServiceViewInconsistent> {
        self.check()?;
        // SEAM-17 INV-MGT-21: never a reworded, shortened or second warning
        if !self.warnings.is_empty() && self.warnings != [plugin_change_warning()] {
            return Err(ServiceViewInconsistent::Warnings);
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use serde_json::json;

    const ID: &str = "op_00000000000000000000000001";
    const DIGEST: &str = "sha256:abababababababababababababababababababababababababababababababab";

    fn view(state: &str, extra: serde_json::Value) -> serde_json::Value {
        let mut v = json!({
            "id": ID,
            "kind": "service_upgrade",
            "parents": [{"kind": "node", "id": "nd_00000000000000000000000001"}],
            "authority_scope": "node",
            "authority_id": "nd_00000000000000000000000001",
            "revision": "1",
            "lifecycle_state": state,
            "created_at": "2026-11-12T00:00:00.000Z",
            "updated_at": "2026-11-12T00:00:00.000Z",
            "links": [{"rel": "self", "href": format!("{SERVICE_UPGRADES_PATH}/{ID}")}],
            "permitted_actions": [],
            "upgrade_id": ID,
            "request": {"artifact_kind": "native-dependency", "staged_artifact_digest": DIGEST},
            "state": state,
            "release": {"name": "libfixture", "release_id": "r1", "artifact_digest": DIGEST},
            "signature_status": "verified",
            "provenance_status": "verified",
        });
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        v
    }

    fn parse(v: &serde_json::Value) -> ServiceUpgradeView {
        serde_json::from_value(v.clone()).unwrap()
    }

    /// ALLOW: planned, installing and installed (with its path) pass, and the wire form round-trips. DENY: an installed
    /// view without its path or with another, a path before installed, a failed view without `failure`, another kind or
    /// a digest that is not the request's are each refused; `activated` is never a native-dependency's state (SEAM-19
    /// INV-DEP-21), and an unknown state does not parse.
    #[test]
    fn the_view_rules() {
        for s in ["planned", "installing"] {
            assert_eq!(parse(&view(s, json!({}))).check(), Ok(()), "{s}");
        }
        let installed = view(
            "installed",
            json!({"installed_path": "/var/lib/nv-stx/releases/native-deps/libfixture/r1"}),
        );
        let v = parse(&installed);
        assert_eq!(v.check(), Ok(()));
        assert_eq!(serde_json::to_value(&v).unwrap(), installed);
        assert_eq!(
            parse(&view("installed", json!({}))).check(),
            Err(ServiceViewInconsistent::InstalledPath)
        );
        assert_eq!(
            parse(&view(
                "installed",
                json!({"installed_path": "/var/lib/nv-stx/releases/native-deps/libfixture/r2"})
            ))
            .check(),
            Err(ServiceViewInconsistent::InstalledPath)
        );
        assert_eq!(
            parse(&view(
                "planned",
                json!({"installed_path": "/var/lib/nv-stx/releases/native-deps/libfixture/r1"})
            ))
            .check(),
            Err(ServiceViewInconsistent::InstalledPath)
        );
        assert_eq!(
            parse(&view("failed", json!({}))).check(),
            Err(ServiceViewInconsistent::FailurePresence)
        );
        assert_eq!(
            parse(&view(
                "planned",
                json!({"request": {"artifact_kind": "core", "staged_artifact_digest": DIGEST}})
            ))
            .check(),
            Err(ServiceViewInconsistent::ArtifactKind)
        );
        let other = DIGEST.replace("ab", "cd");
        assert_eq!(
            parse(&view(
                "planned",
                json!({"release": {"name": "libfixture", "release_id": "r1", "artifact_digest": other}})
            ))
            .check(),
            Err(ServiceViewInconsistent::Digest)
        );
        assert_eq!(
            parse(&view("planned", json!({"kind": "core_upgrade"}))).check(),
            Err(ServiceViewInconsistent::Kind)
        );
        assert_eq!(
            parse(&view("activated", json!({}))).check(),
            Err(ServiceViewInconsistent::StateForKind)
        );
        assert!(serde_json::from_value::<ServiceUpgradeView>(view("reverted", json!({}))).is_err());
    }

    /// OQ-D0-17 (B) slice 3: a third-party-runtime member roll is served with the data-service's states. ALLOW:
    /// planned, installing and activated. DENY: installed (a roll is never reported as an install), and still a kind
    /// that is not served (`kms-service`).
    #[test]
    fn the_third_party_runtime_view_rules() {
        let tpr = json!({"artifact_kind": "third-party-runtime", "staged_artifact_digest": DIGEST});
        for s in ["planned", "installing", "activated"] {
            let v = view(s, json!({"request": tpr}));
            assert_eq!(parse(&v).check(), Ok(()), "{s}");
        }
        assert_eq!(
            parse(&view("installed", json!({"request": tpr}))).check(),
            Err(ServiceViewInconsistent::StateForKind)
        );
        let kms = json!({"artifact_kind": "kms-service", "staged_artifact_digest": DIGEST});
        assert_eq!(
            parse(&view("planned", json!({"request": kms}))).check(),
            Err(ServiceViewInconsistent::ArtifactKind)
        );
    }

    /// The data-service view (storage admission, PR2; SEAM-19 INV-DEP-21). ALLOW: planned, installing, activated (no
    /// `installed_path`: the release is a role's, not a native dependency's) and failed (with `failure`) pass and
    /// round-trip. DENY: `installed` (an install is never reported as an activation, nor stands for one),
    /// `installed_path` on `activated`, and a kind that is neither served kind.
    #[test]
    fn the_data_service_view_rules() {
        let ds = json!({"artifact_kind": "data-service", "staged_artifact_digest": DIGEST});
        for s in ["planned", "installing", "activated"] {
            let v = view(s, json!({"request": ds}));
            let parsed = parse(&v);
            assert_eq!(parsed.check(), Ok(()), "{s}");
            assert_eq!(serde_json::to_value(&parsed).unwrap(), v, "{s}");
        }
        let failure = json!({
            "type": "urn:nv-stx:problem:validation_failed", "title": "Validation failed", "status": 422,
            "code": "validation_failed", "detail_code": "DEP_TARGET_MISMATCH",
            "detail": "The staged core does not match this node's target.",
            "request_id": "rq_01jbx7q8m2a0n5v3k9t4c6h1pz", "retry": {"class": "after_change"}, "effect": "none"
        });
        let failed = view("failed", json!({"request": ds, "failure": failure}));
        assert_eq!(parse(&failed).check(), Ok(()));
        assert_eq!(serde_json::to_value(parse(&failed)).unwrap(), failed);
        assert_eq!(
            parse(&view("installed", json!({"request": ds}))).check(),
            Err(ServiceViewInconsistent::StateForKind)
        );
        assert_eq!(
            parse(&view(
                "installed",
                json!({"request": ds, "installed_path": "/var/lib/nv-stx/releases/native-deps/libfixture/r1"})
            ))
            .check(),
            Err(ServiceViewInconsistent::StateForKind)
        );
        assert_eq!(
            parse(&view(
                "activated",
                json!({"request": ds, "installed_path": "/var/lib/nv-stx/releases/native-deps/libfixture/r1"})
            ))
            .check(),
            Err(ServiceViewInconsistent::InstalledPath)
        );
        assert_eq!(
            parse(&view(
                "activated",
                json!({"request": {"artifact_kind": "kms-service", "staged_artifact_digest": DIGEST}})
            ))
            .check(),
            Err(ServiceViewInconsistent::ArtifactKind)
        );
    }

    /// SEAM-17 INV-MGT-21, the card's rule ([`ServiceUpgradeView::check_served`]). ALLOW: no `warnings` (the view) and
    /// exactly the plugin-change warning (the plan's and the start's answers) pass and round-trip; an empty view
    /// serializes no `warnings` member. DENY: a reworded text, another code and a second copy are refused to the server.
    /// A reader's [`ServiceUpgradeView::check`] does not judge warnings (SEAM-23 INV-CON-50): it passes all three, and
    /// `check_served` still applies `check`'s rules (an installed view without its path is refused by both).
    #[test]
    fn the_warning_rule() {
        let w = serde_json::to_value(vec![plugin_change_warning()]).unwrap();
        let warned = view("planned", json!({"warnings": w}));
        let v = parse(&warned);
        assert_eq!(v.check_served(), Ok(()));
        assert_eq!(v.check(), Ok(()));
        assert_eq!(serde_json::to_value(&v).unwrap(), warned);
        let bare = parse(&view("planned", json!({})));
        assert_eq!(bare.check_served(), Ok(()));
        assert!(bare.warnings.is_empty());
        assert!(
            serde_json::to_value(&bare)
                .unwrap()
                .get("warnings")
                .is_none()
        );
        let reworded = json!([{"code": "plugin_change_compatibility", "text": "Careful."}]);
        let other_code = json!([{"code": "other", "text": w[0]["text"]}]);
        let twice = json!([w[0], w[0]]);
        for bad in [reworded, other_code, twice] {
            let v = parse(&view("planned", json!({"warnings": bad})));
            assert_eq!(
                v.check_served(),
                Err(ServiceViewInconsistent::Warnings),
                "{bad}"
            );
            assert_eq!(v.check(), Ok(()), "a reader does not judge: {bad}");
        }
        assert_eq!(
            parse(&view("installed", json!({"warnings": w}))).check_served(),
            Err(ServiceViewInconsistent::InstalledPath)
        );
    }

    /// The plan request is strict: both members, no other.
    #[test]
    fn the_plan_request_is_strict() {
        for kind in ["native-dependency", "data-service"] {
            let ok = json!({"artifact_kind": kind, "staged_artifact_digest": DIGEST});
            assert!(serde_json::from_value::<ServiceUpgradePlanRequest>(ok).is_ok());
        }
        for bad in [
            json!({"artifact_kind": "native-dependency"}),
            json!({"staged_artifact_digest": DIGEST}),
            json!({"artifact_kind": "native-dependency", "staged_artifact_digest": DIGEST, "drain": {}}),
            json!({"artifact_kind": "debug-tool", "staged_artifact_digest": DIGEST}),
        ] {
            assert!(
                serde_json::from_value::<ServiceUpgradePlanRequest>(bad.clone()).is_err(),
                "{bad}"
            );
        }
    }

    /// TPR first install, `member_enabled`: a view written before the member existed (no member) still parses, as
    /// `None`, and serializes without it; `true` and `false` round-trip; a non-boolean does not parse.
    #[test]
    fn member_enabled_is_optional_on_the_wire() {
        let old = view("planned", json!({}));
        let v = parse(&old);
        assert_eq!(v.member_enabled, None);
        assert_eq!(
            serde_json::to_value(&v).unwrap(),
            old,
            "absent stays absent"
        );
        for b in [true, false] {
            let with = view("planned", json!({ "member_enabled": b }));
            let v = parse(&with);
            assert_eq!(v.member_enabled, Some(b));
            assert_eq!(serde_json::to_value(&v).unwrap(), with);
        }
        assert!(
            serde_json::from_value::<ServiceUpgradeView>(view(
                "planned",
                json!({"member_enabled": "yes"})
            ))
            .is_err()
        );
    }
}
