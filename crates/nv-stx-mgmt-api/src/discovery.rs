//! Discovery bodies (SEAM-17 §3.11, §3.25): `GET /v1/capabilities`, `GET /v1/readiness` and `GET /v1/openapi.json`.
//!
//! The types are §3.11's, trimmed to the v1 body S1.6 S6-R4 rules: `Capabilities` has no `core`,
//! `descriptor_versions`, `admitted_provider_types`, `verification_policy`, `development` or `limits` yet, and
//! `FeatureStatus` carries `feature_id`, `state` and `stage` only. Readiness has no `features`, `admission`, `profile`
//! or `journal` member yet. Each comes back as a seam change when its source exists.
//!
//! The feature list and the served OpenAPI document are computed here, purely, from two compiled inputs: the coverage
//! manifest (`schemas/openapi/coverage-manifest.json`) and [`ROUTES`]. A feature is reported only when one of its
//! operations is a registry row; it is `implemented-unqualified` when one of those rows is served (not `Reserved`),
//! and `planned` when every one of them is `Reserved` (INV-MGT-34). The served document is the committed generated
//! one without the operations whose row is `Reserved` or whose feature is `planned` (§3.25 "Served document").

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::meta::{AuthorityScopeWire, Rfc3339Millis};
use crate::route::{ROUTES, RouteClass};

/// `GET /v1/capabilities`.
pub const CAPABILITIES_PATH: &str = "/v1/capabilities";
/// `GET /v1/readiness`.
pub const READINESS_PATH: &str = "/v1/readiness";
/// `GET /v1/openapi.json`.
pub const OPENAPI_PATH: &str = "/v1/openapi.json";
/// `GET /v1/system/health` (S1.6 S6-R10).
pub const SYSTEM_HEALTH_PATH: &str = "/v1/system/health";

/// The committed coverage manifest (SEAM-17 §3.26), compiled in.
const COVERAGE_MANIFEST: &str = include_str!("../../../schemas/openapi/coverage-manifest.json");
/// The committed generated OpenAPI document (SEAM-17 §3.25), compiled in.
const OPENAPI_DOCUMENT: &str =
    include_str!("../../../schemas/openapi/nv-stx-management.v1.openapi.json");

/// A feature's state (§3.11 `FeatureState`), trimmed to the two states the v1 host derives.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FeatureState {
    /// Every registry row of the feature is `Reserved`: it answers `ERR_FEATURE_PLANNED`.
    Planned,
    /// A registry row of the feature is served, without qualification evidence.
    ImplementedUnqualified,
}

/// One feature of `/v1/capabilities` (§3.11 `FeatureStatus`, trimmed).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeatureStatus {
    /// The coverage-manifest key, e.g. `API-B24`.
    pub feature_id: String,
    /// Its state on this host.
    pub state: FeatureState,
    /// The manifest stage that ships it, e.g. `M0`.
    pub stage: String,
}

/// `GET /v1/capabilities` (§3.11 `Capabilities`, trimmed v1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capabilities {
    /// The authority that answered.
    pub authority_scope: AuthorityScopeWire,
    /// Its ID text (the node ID at node authority).
    pub authority_id: String,
    /// `["v1"]`.
    pub api_versions: Vec<String>,
    /// The compiled route registry's version (§3.2).
    pub registry_version: u16,
    /// The features with a registry row, in manifest order.
    pub features: Vec<FeatureStatus>,
}

/// `management` of [`Readiness`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagementReadiness {
    /// The management host is ready (it answered).
    pub ready: bool,
    /// The management listeners this host serves.
    pub listeners: Vec<String>,
}

/// `data` of [`Readiness`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataReadiness {
    /// Data service readiness.
    pub ready: bool,
    /// `unconfigured` on an empty host.
    pub state: String,
    /// Stable reason codes.
    pub reasons: Vec<String>,
}

/// One role of [`Readiness`] (MVP §3 L236: readiness is kept per role).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleReadiness {
    /// `lb`, `storage` or `kms`.
    pub role: String,
    /// The role is assigned to this card.
    pub assigned: bool,
    /// The role reported ready.
    pub ready: bool,
}

/// `development` of [`Readiness`]: the read-only mode projection (§3.18.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevelopmentSummary {
    /// The SEAM-19 §3.21 mode text, e.g. `production`.
    pub mode: String,
    /// The development epoch as a decimal string (starts at 1).
    pub development_epoch: String,
}

/// `GET /v1/readiness` (§3.11 `Readiness`, trimmed v1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Readiness {
    /// The authority that answered.
    pub authority_scope: AuthorityScopeWire,
    /// The node ID text.
    pub node_id: String,
    /// When the answer was computed.
    pub as_of: Rfc3339Millis,
    /// Management readiness.
    pub management: ManagementReadiness,
    /// Data-service readiness.
    pub data: DataReadiness,
    /// Per-role readiness.
    pub roles: Vec<RoleReadiness>,
    /// Installed plugin and provider count.
    pub installed_count: u32,
    /// The development-mode projection.
    pub development: DevelopmentSummary,
}

impl Readiness {
    /// The empty, zero-plugin host's answer (§3.11; ADMIN §1.1 L42): management ready, data not ready and
    /// unconfigured, no role assigned, nothing installed.
    #[must_use]
    pub fn empty_host(
        node_id: String,
        as_of: Rfc3339Millis,
        listeners: Vec<String>,
        development: DevelopmentSummary,
    ) -> Self {
        Self {
            authority_scope: AuthorityScopeWire::Node,
            node_id,
            as_of,
            management: ManagementReadiness {
                ready: true,
                listeners,
            },
            data: DataReadiness {
                ready: false,
                state: "unconfigured".to_owned(),
                reasons: vec!["no_storage_profile_installed".to_owned()],
            },
            roles: crate::node::empty_host_roles(),
            installed_count: 0,
            development,
        }
    }
}

/// One component of [`SystemHealth`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthComponent {
    /// A service name (`nv-stx-agent`) or a role (`lb`, `storage`, `kms`).
    pub name: String,
    /// `service` or `role`.
    pub kind: String,
    /// `pass` or `fail`; a role not assigned to this node is `not_assigned`.
    pub status: String,
}

/// One dependency of [`SystemHealth`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthDependency {
    /// `cluster`.
    pub name: String,
    /// `not_associated` while the node has no cluster association (DEV-0).
    pub status: String,
}

/// `GET /v1/system/health` (SEAM-17 §3.11 health inventory at node authority; S1.6 S6-R10 trimmed v1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemHealth {
    /// `node`.
    pub authority_scope: AuthorityScopeWire,
    /// The node ID text.
    pub node_id: String,
    /// When the answer was computed.
    pub as_of: Rfc3339Millis,
    /// `pass` when every service component passes, else `fail`.
    pub status: String,
    /// The installed services, then the roles.
    pub components: Vec<HealthComponent>,
    /// The external dependencies.
    pub dependencies: Vec<HealthDependency>,
}

impl SystemHealth {
    /// The health of a node with these `services` and `roles` (S6-R10): an installed service is a component that
    /// passes when `running`; a role is a component, `not_assigned` unless assigned, then `pass` when ready. A service
    /// not installed and an unassigned role are no failure on an empty host (INV-MGT-02): the overall status is `pass`
    /// when every service component and every assigned role passes (XO ruling 8 Nov). The cluster dependency is `not_associated` (no CP-023 association in DEV-0).
    #[must_use]
    pub fn of(
        node_id: String,
        as_of: Rfc3339Millis,
        services: &[crate::node::NodeService],
        roles: &[RoleReadiness],
    ) -> Self {
        let pass_fail = |ok: bool| if ok { "pass" } else { "fail" }.to_owned();
        let mut components: Vec<HealthComponent> = services
            .iter()
            .filter(|s| s.state != "not_installed")
            .map(|s| HealthComponent {
                name: s.service.clone(),
                kind: "service".to_owned(),
                status: pass_fail(s.state == "running"),
            })
            .collect();
        components.extend(roles.iter().map(|r| HealthComponent {
            name: r.role.clone(),
            kind: "role".to_owned(),
            status: if r.assigned {
                pass_fail(r.ready)
            } else {
                "not_assigned".to_owned()
            },
        }));
        // XO ruling 8 Nov: the worst over the service components and the ASSIGNED roles; not_assigned is ignored
        let status = pass_fail(
            components
                .iter()
                .filter(|c| c.status != "not_assigned")
                .all(|c| c.status == "pass"),
        );
        Self {
            authority_scope: AuthorityScopeWire::Node,
            node_id,
            as_of,
            status,
            components,
            dependencies: vec![HealthDependency {
                name: "cluster".to_owned(),
                status: "not_associated".to_owned(),
            }],
        }
    }

    /// The zero-plugin host's health, from the same role and service lists the node routes report.
    #[must_use]
    pub fn empty_host(node_id: String, as_of: Rfc3339Millis) -> Self {
        Self::of(
            node_id,
            as_of,
            &crate::node::empty_host_services(),
            &crate::node::empty_host_roles(),
        )
    }
}

/// Why a compiled input does not parse (a build defect; the route answers `ERR_INTERNAL`, never an empty list).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscoveryError;

/// The features of `manifest` (a coverage-manifest JSON text) that have an operation in `routes`, with the state the
/// rows give them (module doc).
///
/// # Errors
/// [`DiscoveryError`] when the manifest is not JSON with a `features` array.
pub fn features_of(
    manifest: &str,
    routes: &[crate::route::RouteSpec],
) -> Result<Vec<FeatureStatus>, DiscoveryError> {
    let m: Value = serde_json::from_str(manifest).map_err(|_| DiscoveryError)?;
    let feats = m
        .get("features")
        .and_then(Value::as_array)
        .ok_or(DiscoveryError)?;
    let mut out = Vec::new();
    for f in feats {
        let id = f
            .get("feature_id")
            .and_then(Value::as_str)
            .ok_or(DiscoveryError)?;
        let ops: BTreeSet<&str> = f
            .get("operations")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let rows: Vec<_> = routes
            .iter()
            .filter(|r| ops.contains(r.operation.0))
            .collect();
        if rows.is_empty() {
            continue;
        }
        let served = rows
            .iter()
            .any(|r| !matches!(r.class, RouteClass::Reserved { .. }));
        out.push(FeatureStatus {
            feature_id: id.to_owned(),
            state: if served {
                FeatureState::ImplementedUnqualified
            } else {
                FeatureState::Planned
            },
            stage: f
                .get("stage")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
        });
    }
    Ok(out)
}

/// The compiled manifest's features against [`ROUTES`].
///
/// # Errors
/// [`DiscoveryError`] when the compiled manifest does not parse.
pub fn features() -> Result<Vec<FeatureStatus>, DiscoveryError> {
    features_of(COVERAGE_MANIFEST, ROUTES)
}

/// `GET /v1/capabilities` at node authority for `node_id` (its SEAM-02 text).
///
/// # Errors
/// [`DiscoveryError`] when the compiled manifest does not parse.
pub fn node_capabilities(node_id: String) -> Result<Capabilities, DiscoveryError> {
    Ok(Capabilities {
        authority_scope: AuthorityScopeWire::Node,
        authority_id: node_id,
        api_versions: vec!["v1".to_owned()],
        registry_version: crate::route::REGISTRY_VERSION,
        features: features()?,
    })
}

/// `document` (an OpenAPI JSON text) without the operations whose `x-nv-stx-route-class` is `Reserved`, that carry
/// an `x-nv-stx-stage`, or whose `x-nv-stx-feature` is in `planned`; a path left with no operation is dropped.
///
/// # Errors
/// [`DiscoveryError`] when the document is not JSON with a `paths` object.
pub fn served_document_of(
    document: &str,
    planned: &BTreeSet<String>,
) -> Result<Value, DiscoveryError> {
    const METHODS: [&str; 7] = ["get", "put", "post", "delete", "patch", "head", "options"];
    let mut doc: Value = serde_json::from_str(document).map_err(|_| DiscoveryError)?;
    let paths = doc
        .get_mut("paths")
        .and_then(Value::as_object_mut)
        .ok_or(DiscoveryError)?;
    for item in paths.values_mut() {
        let Some(item) = item.as_object_mut() else {
            return Err(DiscoveryError);
        };
        item.retain(|k, op| {
            if !METHODS.contains(&k.as_str()) {
                return true;
            }
            let reserved = op.get("x-nv-stx-route-class").and_then(Value::as_str)
                == Some("Reserved")
                || op.get("x-nv-stx-stage").is_some();
            let feature_planned = op
                .get("x-nv-stx-feature")
                .and_then(Value::as_str)
                .is_some_and(|f| planned.contains(f));
            !(reserved || feature_planned)
        });
    }
    paths.retain(|_, item| {
        item.as_object()
            .is_some_and(|o| o.keys().any(|k| METHODS.contains(&k.as_str())))
    });
    Ok(doc)
}

/// `GET /v1/openapi.json`: the committed document filtered to this host's non-planned operations.
///
/// # Errors
/// [`DiscoveryError`] when a compiled input does not parse.
pub fn served_document() -> Result<Value, DiscoveryError> {
    let planned = features()?
        .into_iter()
        .filter(|f| f.state == FeatureState::Planned)
        .map(|f| f.feature_id)
        .collect();
    served_document_of(OPENAPI_DOCUMENT, &planned)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)] // test module; SEAM-01 §3.11
    use super::*;

    #[test]
    fn features_follow_the_rows() {
        let f = features().unwrap();
        let state = |id: &str| f.iter().find(|x| x.feature_id == id).map(|x| x.state);
        assert_eq!(state("API-B24"), Some(FeatureState::ImplementedUnqualified));
        assert_eq!(state("API-B28"), Some(FeatureState::Planned));
        // S6-R7: API-B01's node view row is served
        assert_eq!(state("API-B01"), Some(FeatureState::ImplementedUnqualified));
        // a manifest feature with no registry row is not reported
        assert_eq!(state("API-B02"), None);
        // every reported feature has a row, and every row's feature is reported
        for r in ROUTES {
            assert!(f.iter().any(|x| x.feature_id == r.feature), "{}", r.feature);
        }
        let m = r#"{"features":[{"feature_id":"F","stage":"M1","operations":["system.upgrades.list"]},
            {"feature_id":"G","stage":"M0","operations":["system.upgrades.list","me.get"]}]}"#;
        assert_eq!(
            features_of(m, ROUTES).unwrap(),
            vec![
                FeatureStatus {
                    feature_id: "F".to_owned(),
                    state: FeatureState::Planned,
                    stage: "M1".to_owned()
                },
                FeatureStatus {
                    feature_id: "G".to_owned(),
                    state: FeatureState::ImplementedUnqualified,
                    stage: "M0".to_owned()
                },
            ]
        );
        assert_eq!(features_of("[]", ROUTES), Err(DiscoveryError));
    }

    #[test]
    fn the_served_document_has_every_served_row_and_no_reserved_one() {
        let doc = served_document().unwrap();
        for r in ROUTES {
            let op = &doc["paths"][r.path_template][r.method.as_str().to_lowercase()];
            if matches!(r.class, RouteClass::Reserved { .. }) {
                assert!(op.is_null(), "{} is Reserved", r.operation.0);
            } else if matches!(r.class, RouteClass::LocalOnly) {
                // served on agent.mgmt.local only: the network document has no path for it
                assert!(
                    doc["paths"].get(r.path_template).is_none(),
                    "{} is LocalOnly",
                    r.operation.0
                );
            } else {
                assert_eq!(op["operationId"], r.operation.0);
            }
        }
        let paths = doc["paths"].as_object().unwrap();
        assert!(
            paths.keys().all(|p| p.starts_with("/v1/")),
            "{:?}",
            paths.keys()
        );
        // a path whose only operation is Reserved is dropped, not left empty
        assert!(doc["paths"].get("/v1/system/upgrades").is_none());
        assert_eq!(
            doc["paths"]["/v1/operations"]["get"]["operationId"],
            "operations.list"
        );
        assert_eq!(doc["openapi"], "3.1.0");
    }

    #[test]
    fn a_planned_feature_is_filtered_by_feature_too() {
        let d = r#"{"paths":{"/a":{"get":{"x-nv-stx-feature":"P"},"post":{"x-nv-stx-feature":"Q"}},
            "/b":{"parameters":[],"get":{"x-nv-stx-feature":"P"}}}}"#;
        let planned = BTreeSet::from(["P".to_owned()]);
        let v = served_document_of(d, &planned).unwrap();
        assert!(v["paths"]["/a"].get("get").is_none());
        assert!(v["paths"]["/a"].get("post").is_some());
        assert!(v["paths"].get("/b").is_none(), "only parameters left");
    }

    #[test]
    fn the_empty_host_readiness_body() {
        let r = Readiness::empty_host(
            "nd_x".to_owned(),
            Rfc3339Millis::from_unix_millis(0).unwrap(),
            vec!["agent.mgmt".to_owned()],
            DevelopmentSummary {
                mode: "production".to_owned(),
                development_epoch: "1".to_owned(),
            },
        );
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["authority_scope"], "node");
        assert_eq!(v["management"]["ready"], true);
        assert_eq!(v["data"]["ready"], false);
        assert_eq!(v["data"]["state"], "unconfigured");
        assert_eq!(v["roles"].as_array().unwrap().len(), 3);
        assert_eq!(v["as_of"], "1970-01-01T00:00:00.000Z");
        // S6-R11: readiness's role list is the node routes' one source
        assert_eq!(r.roles, crate::node::empty_host_roles());
        assert_eq!(serde_json::from_value::<Readiness>(v).unwrap(), r);
    }

    /// S6-R10: the empty host passes (the agent service passes; the unassigned roles and the unassociated cluster are
    /// no failure), with the agent, then lb/storage/kms not_assigned, and the cluster not_associated. DENY: a service
    /// that is installed but not running fails the whole answer; an assigned role that is not ready is a failed
    /// component but, as a role, does not fail the answer.
    #[test]
    fn the_system_health_body() {
        let t = || Rfc3339Millis::from_unix_millis(0).unwrap();
        let h = SystemHealth::empty_host("nd_x".to_owned(), t());
        let v = serde_json::to_value(&h).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"authority_scope": "node", "node_id": "nd_x",
                "as_of": "1970-01-01T00:00:00.000Z", "status": "pass",
                "components": [
                    {"name": "nv-stx-agent", "kind": "service", "status": "pass"},
                    {"name": "lb", "kind": "role", "status": "not_assigned"},
                    {"name": "storage", "kind": "role", "status": "not_assigned"},
                    {"name": "kms", "kind": "role", "status": "not_assigned"}],
                "dependencies": [{"name": "cluster", "status": "not_associated"}]})
        );
        assert_eq!(serde_json::from_value::<SystemHealth>(v).unwrap(), h);

        let mut services = crate::node::empty_host_services();
        services[1].state = "failed".to_owned();
        let failed = SystemHealth::of("nd_x".to_owned(), t(), &services, &[]);
        assert_eq!(failed.status, "fail");
        assert_eq!(failed.components[1].status, "fail");
        let mut roles = crate::node::empty_host_roles();
        roles[0].assigned = true;
        let unready = SystemHealth::of(
            "nd_x".to_owned(),
            t(),
            &crate::node::empty_host_services(),
            &roles,
        );
        // DENY (XO ruling 8 Nov): an assigned role that is not ready makes the overall status fail
        assert_eq!(
            (
                unready.status.as_str(),
                unready.components[1].status.as_str()
            ),
            ("fail", "fail")
        );
        // ALLOW: an assigned ready role, and the unassigned ones, leave it pass
        roles[0].ready = true;
        let ready = SystemHealth::of(
            "nd_x".to_owned(),
            t(),
            &crate::node::empty_host_services(),
            &roles,
        );
        assert_eq!(ready.status, "pass");
    }
}
