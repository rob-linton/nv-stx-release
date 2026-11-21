//! The node view (SEAM-17 §3.12 node routes): `GET /v1/system/nodes/{node_id}`, self only.
//!
//! The body is S1.6 S6-R7's trimmed v1 `NodeView`: this node's ID, its core build, the platform facts the agent's
//! lifecycle preflight admitted (or `null` with a reason when the agent holds none), the development-mode projection,
//! the three roles (unassigned on the zero-plugin host), the installed count and a link to the footprint report. A
//! `node_id` other than this node's text is the concealed 404, as for an unknown route; the route needs an
//! unrestricted `node.admin` session, as `system.footprint.get` does.

use serde::{Deserialize, Serialize};

use crate::discovery::{DevelopmentSummary, RoleReadiness};
use crate::footprint::FOOTPRINT_PATH;
use crate::meta::AuthorityScopeWire;

/// `GET /v1/system/nodes/{node_id}`: the collection prefix; the item is `{NODES_PATH}/{node_id}`.
pub const NODES_PATH: &str = "/v1/system/nodes";

/// `GET /v1/system/nodes/{node_id}/roles` (S1.6 S6-R11).
#[must_use]
pub fn roles_path(node_id: &str) -> String {
    format!("{NODES_PATH}/{node_id}/roles")
}

/// `GET /v1/system/nodes/{node_id}/services` (S1.6 S6-R11).
#[must_use]
pub fn services_path(node_id: &str) -> String {
    format!("{NODES_PATH}/{node_id}/services")
}

/// `GET /v1/system/nodes/{node_id}/capabilities` (SEAM-17 §3.12 node routes; ruling R24).
#[must_use]
pub fn capabilities_path(node_id: &str) -> String {
    format!("{NODES_PATH}/{node_id}/capabilities")
}

/// One production re-entry requirement and its state, as the local development view reports it (SEAM-17 §3.18.3
/// `reentry_requirements`; `nv_stx_config::devmode::reentry_states`, one source for both views; ruling R24 as amended).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReentryState {
    /// The requirement's SEAM-17 name (`nv_stx_config::devmode::REENTRY_REQUIREMENTS`).
    pub requirement: String,
    /// `met` or `pending`.
    pub state: String,
}

/// The three roles a node can hold (MVP §3), in the order every role list reports them.
pub const ROLES: [&str; 3] = ["lb", "storage", "kms"];

/// The zero-plugin host's services (S6-R11): `(service, unit, state)`. The agent answers, so it is `running`; the
/// role services are not installed, and so are the CP-023, CP-020 and CP-006 provider processes until node.toml's
/// interim `[providers]` hosts them (S1.18 slice 1; WP-D3-21 slice 3; S4.22 S2a; the agent then reports its session
/// state in the same entry: CP-023's and CP-006's `nvpv/1` session, CP-020's management session on `mgmt.sock`).
const EMPTY_HOST_SERVICES: [(&str, &str, &str); 7] = [
    ("nv-stx-agent", "nv-stx-agent.service", "running"),
    ("nv-stx-lb", "nv-stx-lb.service", "not_installed"),
    ("nv-stx-storage", "nv-stx-storage.service", "not_installed"),
    ("nv-stx-kms", "nv-stx-kms.service", "not_installed"),
    (CP023_PROVIDER_SERVICE, CP023_PROVIDER_UNIT, "not_installed"),
    (CP020_PROVIDER_SERVICE, CP020_PROVIDER_UNIT, "not_installed"),
    (CP006_PROVIDER_SERVICE, CP006_PROVIDER_UNIT, "not_installed"),
];

/// The CP-023 provider process's service name in the services list (SEAM-19 §3.2 `nv-stx-provider@<instance>`).
pub const CP023_PROVIDER_SERVICE: &str = "nv-stx-provider@cp-023";

/// Its systemd unit.
pub const CP023_PROVIDER_UNIT: &str = "nv-stx-provider@cp-023.service";

/// The CP-020 provider process's service name in the services list (SEAM-19 §3.2 `nv-stx-provider@<instance>`).
pub const CP020_PROVIDER_SERVICE: &str = "nv-stx-provider@cp-020";

/// Its systemd unit.
pub const CP020_PROVIDER_UNIT: &str = "nv-stx-provider@cp-020.service";

/// The CP-006 provider process's service name in the services list (SEAM-19 §3.2 `nv-stx-provider@<instance>`; S4.22
/// S2a).
pub const CP006_PROVIDER_SERVICE: &str = "nv-stx-provider@cp-006";

/// Its systemd unit.
pub const CP006_PROVIDER_UNIT: &str = "nv-stx-provider@cp-006.service";

/// The zero-plugin host's roles: each of [`ROLES`] unassigned and not ready. The one source the readiness, node view,
/// node roles and system health role lists derive from (S6-R11), so they cannot disagree.
#[must_use]
pub fn empty_host_roles() -> Vec<RoleReadiness> {
    ROLES
        .into_iter()
        .map(|role| RoleReadiness {
            role: role.to_owned(),
            assigned: false,
            ready: false,
        })
        .collect()
}

/// The zero-plugin host's services; the one source the node services list and the system health components derive
/// from (S6-R11).
#[must_use]
pub fn empty_host_services() -> Vec<NodeService> {
    EMPTY_HOST_SERVICES
        .into_iter()
        .map(|(service, unit, state)| NodeService {
            service: service.to_owned(),
            unit: unit.to_owned(),
            state: state.to_owned(),
        })
        .collect()
}

/// One service of [`NodeServices`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeService {
    /// The service name, e.g. `nv-stx-agent`.
    pub service: String,
    /// Its systemd unit, e.g. `nv-stx-agent.service`.
    pub unit: String,
    /// `running`, `not_installed`, or `unavailable`: a hosted provider process (S1.18 slice 1) the agent holds no
    /// `nvpv/1` session with (for CP-020, its management session), including before its first connect. The services
    /// list and the S4.22 observability view (`observability::ProviderView`) report CP-006 with these same words.
    pub state: String,
}

/// `GET /v1/system/nodes/{node_id}/roles` (S1.6 S6-R11).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeRoles {
    /// This node's ID text.
    pub node_id: String,
    /// The three roles, as readiness reports them.
    pub roles: Vec<RoleReadiness>,
}

impl NodeRoles {
    /// The zero-plugin host's roles ([`empty_host_roles`]).
    #[must_use]
    pub fn empty_host(node_id: String) -> Self {
        Self {
            node_id,
            roles: empty_host_roles(),
        }
    }
}

/// `GET /v1/system/nodes/{node_id}/services` (S1.6 S6-R11).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeServices {
    /// This node's ID text.
    pub node_id: String,
    /// The agent, the three role services and the CP-023, CP-020 and CP-006 provider processes.
    pub services: Vec<NodeService>,
}

impl NodeServices {
    /// The zero-plugin host's services ([`empty_host_services`]).
    #[must_use]
    pub fn empty_host(node_id: String) -> Self {
        Self {
            node_id,
            services: empty_host_services(),
        }
    }
}

/// `GET /v1/system/nodes/{node_id}/capabilities` (SEAM-17 §3.12, §3.18; SEAM-26 §3.26; ruling R24).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeCapabilities {
    /// This node's ID text.
    pub node_id: String,
    /// The development-mode projection (`production`/`1` without a development state machine).
    pub development: DevelopmentSummary,
    /// The production re-entry requirements with their states, exactly the local development view's
    /// `reentry_requirements`: the five SEAM-17 §3.18.3 requirements once the node has entered development, empty
    /// for a node that never did.
    pub production_reentry: Vec<ReentryState>,
    /// SEAM-26 §3.12's `integrations[]`: one entry per installed NVIDIA integration (S4.28 slice 1: `nvi-06-dts`), in
    /// the §3.12 facet shape; empty when none is installed, never a fabricated entry.
    pub integrations: Vec<IntegrationEntry>,
}

impl NodeCapabilities {
    /// The zero-integration body for `node_id` in `development`'s mode with the local view's re-entry list.
    #[must_use]
    pub fn new(
        node_id: String,
        development: DevelopmentSummary,
        production_reentry: Vec<ReentryState>,
    ) -> Self {
        Self {
            node_id,
            development,
            production_reentry,
            integrations: Vec::new(),
        }
    }

    /// This body with `integrations`.
    #[must_use]
    pub fn with_integrations(mut self, integrations: Vec<IntegrationEntry>) -> Self {
        self.integrations = integrations;
        self
    }
}

/// One SEAM-26 §3.12 integration on node `/capabilities` (S4.28 slice 1): the seven facets, each with its source,
/// observation time and freshness, the desired and effective states, and the lists §3.12 names. Every `u64` is a
/// decimal string.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntegrationEntry {
    /// The integration (`nvi-06-dts`).
    pub integration: String,
    /// Its installation ID text, or `null`.
    pub installation: Option<String>,
    /// `available`: `available` or `not_available`.
    pub available: IntegrationFacet,
    /// `installed`: `installed` (detail `generation`, `release`) or `not_installed`.
    pub installed: IntegrationFacet,
    /// `running`: `running` (detail `since_boottime_ns`), `stopped`, `failed` or `unknown`.
    pub running: IntegrationFacet,
    /// `admitted`: `admitted`, `not_admitted`, `expired` or `revoked`.
    pub admitted: IntegrationFacet,
    /// `qualified`: `qualified`, `unqualified`, `development_only`, `unsupported` or `planned` (an announced one).
    pub qualified: IntegrationFacet,
    /// `healthy`: `healthy`, `degraded`, `unhealthy`, `stale` or `unknown`.
    pub healthy: IntegrationFacet,
    /// `ownership`: `confirmed`, `missing` or `disputed`.
    pub ownership: IntegrationFacet,
    /// `enabled` or `disabled`.
    pub desired: String,
    /// `effective` or `not_effective`.
    pub effective: String,
    /// The conjuncts of the effective rule that fail, by facet name; empty when effective.
    pub blocking: Vec<String>,
    /// The configuration generation the adapter last applied, or `null`.
    pub observed_config_generation: Option<String>,
    /// The descriptor's operation IDs the adapter supports (an observe-only adapter has none).
    pub supported_operations: Vec<String>,
    /// Why it is not healthy or not effective, as reason codes.
    pub failure_reasons: Vec<String>,
    /// The adapter's read-only inventory summary from its last report (S4.28 R2: `nvi-11-bmc`), or `null` for an
    /// integration that reads none or has not reported one. Never a serial number, UUID or MAC address.
    pub inventory: Option<IntegrationInventory>,
}

/// The bounded read-only inventory summary of an [`IntegrationEntry`] (S4.28 R2, SEAM-26 §3.16 `inventory.read`): as
/// the adapter last reported it; reading it calls nothing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntegrationInventory {
    /// The system's model, or `null`.
    pub system_model: Option<String>,
    /// The system's power state, or `null`.
    pub power_state: Option<String>,
    /// The firmware inventory's first items in the source's order: names and versions, at most 32 (S4.28 R2b).
    pub firmware: Vec<IntegrationFirmware>,
    /// The managers' (a BMC's own) firmware: names and versions, at most 4 (S4.28 R2b).
    pub manager_firmware: Vec<IntegrationFirmware>,
    /// Whether a cap dropped firmware items from either list (S4.28 R2b).
    pub truncated: bool,
    /// How many firmware items the source reported before the cap (S4.28 R2b).
    pub firmware_total: u32,
    /// How old the summary is as of this read: milliseconds since the adapter's last complete read ended, as a
    /// decimal string, or `null` when no complete read is known.
    pub age_ms: Option<String>,
}

/// One firmware item of an [`IntegrationInventory`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntegrationFirmware {
    /// The item's name.
    pub name: String,
    /// Its version, or `null`.
    pub version: Option<String>,
}

/// One facet of an [`IntegrationEntry`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntegrationFacet {
    /// The facet's value word.
    pub state: String,
    /// The value's reasons (a degraded facet's reasons, an unhealthy or refused one's reason); empty otherwise.
    pub reasons: Vec<String>,
    /// The value's other members as strings (for example `generation`, `release`, `since_boottime_ns`).
    pub detail: std::collections::BTreeMap<String, String>,
    /// Where it comes from: `descriptor`, `journal`, `agent` or `adapter`.
    pub source: String,
    /// When it was observed, `CLOCK_BOOTTIME` nanoseconds as a decimal string, or `null`.
    pub observed_boottime_ns: Option<String>,
    /// `fresh`, `stale`, `static` or `unknown`.
    pub freshness: String,
    /// The age behind `stale`, milliseconds as a decimal string; `null` otherwise.
    pub age_ms: Option<String>,
}

/// The reason [`NodeView::platform`] is `null` when the agent holds no platform facts.
pub const PLATFORM_FACTS_UNAVAILABLE: &str = "platform_facts_unavailable";

/// `core` of [`NodeView`]: the running agent's own build.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoreBuild {
    /// The core version (the agent's package version, as the footprint report's `core_version`).
    pub version: String,
    /// The source revision `xtask dist` embedded, or `unknown`.
    pub source_revision: String,
    /// The build profile `xtask dist` embedded (`release`, `dev`), or `unknown`.
    pub build_profile: String,
}

/// `platform` of [`NodeView`]: the admitted platform facts (SEAM-19 §3.28.2), without the CPU features and ABIs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodePlatform {
    /// `bluefield` or `generic-host`.
    pub deployment_profile: String,
    /// The generic host class; absent on a BlueField.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_class: Option<String>,
    /// The node's target triple.
    pub triple: String,
    /// The OS slug.
    pub os: String,
    /// The kernel release.
    pub kernel: String,
    /// The glibc version.
    pub glibc: String,
    /// The BSP version; absent when the node has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bsp: Option<String>,
    /// The card slug; absent on a generic host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card: Option<String>,
    /// The DOCA version; absent when the node has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doca: Option<String>,
}

/// One role of [`NodeView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeRole {
    /// `lb`, `storage` or `kms`.
    pub role: String,
    /// The role is assigned to this node.
    pub assigned: bool,
}

/// `links` of [`NodeView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeLinks {
    /// `GET /v1/system/footprint`.
    pub footprint: String,
}

/// `GET /v1/system/nodes/{node_id}` (S1.6 S6-R7, trimmed v1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeView {
    /// This node's ID text.
    pub node_id: String,
    /// `node`.
    pub authority_scope: AuthorityScopeWire,
    /// The running core's build.
    pub core: CoreBuild,
    /// The admitted platform facts, or `null` with [`Self::platform_unavailable_reason`].
    pub platform: Option<NodePlatform>,
    /// Why `platform` is `null`; absent when it is not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_unavailable_reason: Option<String>,
    /// The development-mode projection (`production`/`1` without a development state machine).
    pub development: DevelopmentSummary,
    /// The three roles.
    pub roles: Vec<NodeRole>,
    /// Installed plugin and provider count.
    pub installed_count: u32,
    /// Related resources.
    pub links: NodeLinks,
}

impl NodeView {
    /// The zero-plugin host's view: no role assigned, nothing installed. `platform` `None` sets
    /// [`PLATFORM_FACTS_UNAVAILABLE`] as the reason, so a `null` platform always says why.
    #[must_use]
    pub fn empty_host(
        node_id: String,
        core: CoreBuild,
        platform: Option<NodePlatform>,
        development: DevelopmentSummary,
    ) -> Self {
        let platform_unavailable_reason = platform
            .is_none()
            .then(|| PLATFORM_FACTS_UNAVAILABLE.to_owned());
        Self {
            node_id,
            authority_scope: AuthorityScopeWire::Node,
            core,
            platform,
            platform_unavailable_reason,
            development,
            roles: empty_host_roles()
                .into_iter()
                .map(|r| NodeRole {
                    role: r.role,
                    assigned: r.assigned,
                })
                .collect(),
            installed_count: 0,
            links: NodeLinks {
                footprint: FOOTPRINT_PATH.to_owned(),
            },
        }
    }

    /// This view with `installed_count` set to `n`, the count the serving host read from its own installation state
    /// (SEAM-17 §3.11 "installed count", ADMIN §1.1 L26; the same number as `GET /v1/readiness`). This crate does no
    /// I/O: the caller supplies the number.
    #[must_use]
    pub fn with_installed_count(mut self, n: u32) -> Self {
        self.installed_count = n;
        self
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn core() -> CoreBuild {
        CoreBuild {
            version: "0.1.0".to_owned(),
            source_revision: "unknown".to_owned(),
            build_profile: "unknown".to_owned(),
        }
    }

    fn dev() -> DevelopmentSummary {
        DevelopmentSummary {
            mode: "production".to_owned(),
            development_epoch: "1".to_owned(),
        }
    }

    /// No platform facts: `platform` is `null` and the reason is present; with facts there is no reason member, and the
    /// optional facts that are absent are omitted. Both forms read back unchanged, and an unknown member is refused.
    #[test]
    fn the_node_view_wire_form() {
        let none = NodeView::empty_host("nd_x".to_owned(), core(), None, dev());
        let v = serde_json::to_value(&none).unwrap();
        assert!(v["platform"].is_null());
        assert_eq!(v["platform_unavailable_reason"], PLATFORM_FACTS_UNAVAILABLE);
        assert_eq!(v["authority_scope"], "node");
        assert_eq!(v["links"]["footprint"], "/v1/system/footprint");
        assert_eq!(v["installed_count"], 0);
        // the host's own count replaces the empty host's 0, nothing else
        let counted = serde_json::to_value(none.clone().with_installed_count(2)).unwrap();
        assert_eq!(counted["installed_count"], 2);
        assert_eq!(counted["roles"], v["roles"]);
        assert_eq!(v["roles"].as_array().map(Vec::len), Some(3));

        let p = NodePlatform {
            deployment_profile: "generic-host".to_owned(),
            host_class: Some("generic-x86_64-nvme".to_owned()),
            triple: "x86_64-unknown-linux-gnu".to_owned(),
            os: "ubuntu-22.04".to_owned(),
            kernel: "6.8".to_owned(),
            glibc: "2.35".to_owned(),
            bsp: None,
            card: None,
            doca: None,
        };
        let some = NodeView::empty_host("nd_x".to_owned(), core(), Some(p), dev());
        let v = serde_json::to_value(&some).unwrap();
        assert!(v.get("platform_unavailable_reason").is_none());
        assert!(v["platform"].get("card").is_none() && v["platform"].get("doca").is_none());
        for view in [none, some] {
            let text = serde_json::to_string(&view).unwrap();
            assert_eq!(serde_json::from_str::<NodeView>(&text).unwrap(), view);
        }
        let extra = r#"{"node_id":"nd_x","authority_scope":"node","core":{"version":"1","source_revision":"u","build_profile":"u"},"platform":null,"development":{"mode":"production","development_epoch":"1"},"roles":[],"installed_count":0,"links":{"footprint":"/v1/system/footprint"},"x":1}"#;
        assert!(serde_json::from_str::<NodeView>(extra).is_err());
    }

    /// S6-R11: the roles and services bodies, and the one role source the node view and readiness share. The roles
    /// are lb, storage, kms unassigned and not ready; the services are the running agent and the three role services
    /// not installed, each with its unit; both round-trip and refuse an unknown member; the paths are the item's.
    #[test]
    fn the_roles_and_services_wire_form() {
        let r = serde_json::to_value(NodeRoles::empty_host("nd_x".to_owned())).unwrap();
        assert_eq!(
            r,
            serde_json::json!({"node_id": "nd_x", "roles": [
                {"role": "lb", "assigned": false, "ready": false},
                {"role": "storage", "assigned": false, "ready": false},
                {"role": "kms", "assigned": false, "ready": false}]})
        );
        let s = serde_json::to_value(NodeServices::empty_host("nd_x".to_owned())).unwrap();
        assert_eq!(
            s,
            serde_json::json!({"node_id": "nd_x", "services": [
                {"service": "nv-stx-agent", "unit": "nv-stx-agent.service", "state": "running"},
                {"service": "nv-stx-lb", "unit": "nv-stx-lb.service", "state": "not_installed"},
                {"service": "nv-stx-storage", "unit": "nv-stx-storage.service", "state": "not_installed"},
                {"service": "nv-stx-kms", "unit": "nv-stx-kms.service", "state": "not_installed"},
                {"service": "nv-stx-provider@cp-023", "unit": "nv-stx-provider@cp-023.service",
                 "state": "not_installed"},
                {"service": "nv-stx-provider@cp-020", "unit": "nv-stx-provider@cp-020.service",
                 "state": "not_installed"},
                {"service": "nv-stx-provider@cp-006", "unit": "nv-stx-provider@cp-006.service",
                 "state": "not_installed"}]})
        );
        assert_eq!(
            serde_json::from_value::<NodeRoles>(r).unwrap(),
            NodeRoles::empty_host("nd_x".to_owned())
        );
        assert_eq!(
            serde_json::from_value::<NodeServices>(s).unwrap(),
            NodeServices::empty_host("nd_x".to_owned())
        );
        assert!(serde_json::from_str::<NodeRoles>(r#"{"node_id":"n","roles":[],"x":1}"#).is_err());
        assert!(
            serde_json::from_str::<NodeServices>(
                r#"{"node_id":"n","services":[{"service":"a","unit":"u","state":"s","x":1}]}"#
            )
            .is_err()
        );
        // one source: the node view's and readiness's role lists are the roles body's
        let view = NodeView::empty_host("nd_x".to_owned(), core(), None, dev());
        let ours: Vec<_> = empty_host_roles()
            .into_iter()
            .map(|r| (r.role, r.assigned))
            .collect();
        let theirs: Vec<_> = view
            .roles
            .into_iter()
            .map(|r| (r.role, r.assigned))
            .collect();
        assert_eq!(ours, theirs);
        assert_eq!(roles_path("nd_x"), "/v1/system/nodes/nd_x/roles");
        assert_eq!(services_path("nd_x"), "/v1/system/nodes/nd_x/services");
    }

    /// Ruling R24 (amended): the capabilities body carries the re-entry list it is given (the local view's), each entry
    /// `{requirement, state}`; `integrations` is empty; the body round-trips and refuses an unknown member; the path is
    /// the item's.
    #[test]
    fn the_node_capabilities_wire_form() {
        use nv_stx_config::devmode::{NodeMode, REENTRY_REQUIREMENTS};
        for mode in NodeMode::ALL {
            let dev = DevelopmentSummary {
                mode: mode.as_str().to_owned(),
                development_epoch: "3".to_owned(),
            };
            let reentry: Vec<ReentryState> = REENTRY_REQUIREMENTS
                .iter()
                .map(|r| ReentryState {
                    requirement: (*r).to_owned(),
                    state: "pending".to_owned(),
                })
                .collect();
            let body = NodeCapabilities::new("nd_x".to_owned(), dev, reentry);
            let v = serde_json::to_value(&body).unwrap();
            assert_eq!(
                v,
                serde_json::json!({
                    "node_id": "nd_x",
                    "development": {"mode": mode.as_str(), "development_epoch": "3"},
                    "production_reentry": [
                        {"requirement": "verified_core_restored", "state": "pending"},
                        {"requirement": "unsigned_artifacts_removed", "state": "pending"},
                        {"requirement": "credentials_rotated", "state": "pending"},
                        {"requirement": "fresh_admission", "state": "pending"},
                        {"requirement": "test_clock_frontiers_discarded", "state": "pending"}
                    ],
                    "integrations": []
                }),
                "{mode:?}"
            );
            assert_eq!(serde_json::from_value::<NodeCapabilities>(v).unwrap(), body);
        }
        assert!(
            serde_json::from_str::<NodeCapabilities>(
                r#"{"node_id":"n","development":{"mode":"production","development_epoch":"1"},"production_reentry":[],"integrations":[],"x":1}"#
            )
            .is_err()
        );
        assert_eq!(
            capabilities_path("nd_x"),
            "/v1/system/nodes/nd_x/capabilities"
        );
    }
}
