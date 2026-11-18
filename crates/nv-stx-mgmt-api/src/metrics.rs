//! The node's system-scope metrics (SEAM-17 §3.12, the M1 row; SEAM-18 §3.11, §3.12, §3.29 "Prometheus mapping"):
//! `GET /v1/system/metrics`, operation `system.metrics.get`.
//!
//! The answer is the Prometheus text exposition format 0.0.4 for the system scope only, never JSON: the registry row
//! has no `response_schema`, so the OpenAPI 200 declares no machine content type, and its `success.description` names
//! [`CONTENT_TYPE`] (a registry `content_type` field would be a SEAM-17 §3.2 change). v1 takes no query parameters.
//! The words live here, and nowhere else; the agent renders the body (this crate never depends on nv-stx-telemetry).

/// `GET /v1/system/metrics` (SEAM-17 §3.12, the M1 row).
pub const METRICS_PATH: &str = "/v1/system/metrics";
/// The route's operation name.
pub const OPERATION: &str = "system.metrics.get";
/// The 200's media type: the Prometheus text exposition format 0.0.4 (SEAM-18 §3.29 "Prometheus mapping").
pub const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// (S4.22 task 2 slices 2-3) `GET /v1/namespaces/{namespace_id}/observability/metrics`: one namespace's series (SEAM-18
/// §3.11 plane P3, scope `Namespace`), at cluster authority only, on `agent.mgmt.cluster`. Its 200 is the exposition in
/// [`CONTENT_TYPE`] for that namespace alone, or, when the lb recorder could not admit every namespace and holds no
/// series of this one, the one line `not recorded (recorder cap)` in [`NOT_RECORDED_CONTENT_TYPE`] (never an
/// exposition, never a count).
pub const NS_METRICS_OPERATION: &str = "namespaces.observability.metrics.get";
/// The namespace metrics row's path template.
pub const NS_METRICS_PATH_TEMPLATE: &str = "/v1/namespaces/{namespace_id}/observability/metrics";
/// The not-recorded 200's media type: one line of plain text, not an exposition (so no `version=0.0.4`).
pub const NOT_RECORDED_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// The namespace metrics route's path for `namespace` (the caller checks it is canonical `ns_…` text).
#[must_use]
pub fn ns_metrics_path(namespace: &str) -> String {
    format!("/v1/namespaces/{namespace}/observability/metrics")
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::route::{self, BodyKind, Method, RouteClass};

    #[test]
    fn the_metrics_words_are_pinned() {
        assert_eq!(METRICS_PATH, "/v1/system/metrics");
        assert_eq!(OPERATION, "system.metrics.get");
        assert_eq!(CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8");
    }

    /// The path resolves to exactly the M1 row: GET, builtin, node authority, no body, not channel-delegable, no page
    /// bounds; the generated OpenAPI 200 carries no JSON content and names the media type, and a POST resolves to
    /// nothing (paired negative).
    #[test]
    fn the_metrics_path_resolves_to_its_registry_row() {
        let (row, params) = route::resolve("GET", METRICS_PATH).unwrap();
        assert!(params.is_empty());
        assert_eq!(row.operation.0, OPERATION);
        assert_eq!(row.method, Method::Get);
        assert_eq!(row.path_template, METRICS_PATH);
        assert!(matches!(row.class, RouteClass::Builtin));
        assert!(row.authorities.node && !row.authorities.cluster);
        assert!(matches!(row.body, BodyKind::None));
        assert_eq!(row.feature, "API-B26");
        assert!(!row.channel_delegable && row.channel_group.is_none());
        assert!(row.page_bounds.is_none() && row.audit_code.is_none() && !row.dev_only);
        assert!(route::resolve("POST", METRICS_PATH).is_none());
        assert!(route::resolve("GET", "/v1/system/metrics/x").is_none());

        let doc: serde_json::Value = serde_json::from_str(include_str!(
            "../../../schemas/openapi/nv-stx-management.v1.openapi.json"
        ))
        .unwrap();
        let op = &doc["paths"][METRICS_PATH]["get"];
        assert_eq!(op["operationId"], OPERATION);
        let ok = &op["responses"]["200"];
        assert!(ok.get("content").is_none(), "no JSON content: {ok}");
        assert!(
            ok["description"].as_str().unwrap().contains(CONTENT_TYPE),
            "{ok}"
        );
        assert!(op.get("parameters").is_none(), "v1 takes no query: {op}");
    }

    /// S4.22 task 2 slices 2-3: the namespace path resolves to its row: GET, builtin, cluster authority only (so
    /// agent.mgmt answers it 421), no roles (a cluster row takes none), the row's own `mgmt:` action, no body, no audit
    /// code, not channel-delegable; its OpenAPI operation names agent.mgmt.cluster and the media types, and carries no
    /// JSON content. A POST and a longer path resolve to nothing (paired negatives).
    #[test]
    fn the_namespace_metrics_path_resolves_to_its_cluster_row() {
        let ns = "ns_01h00000000000000000000035";
        assert_eq!(
            ns_metrics_path(ns),
            NS_METRICS_PATH_TEMPLATE.replace("{namespace_id}", ns)
        );
        let path = ns_metrics_path(ns);
        let (row, params) = route::resolve("GET", &path).unwrap();
        assert_eq!(params, vec![("namespace_id", ns)]);
        assert_eq!(row.operation.0, NS_METRICS_OPERATION);
        assert_eq!(row.path_template, NS_METRICS_PATH_TEMPLATE);
        assert_eq!(row.method, Method::Get);
        assert!(matches!(row.class, RouteClass::Builtin));
        assert!(row.authorities.cluster && !row.authorities.node);
        assert!(row.roles.is_empty());
        let route::ActionSelector::Fixed(action) = row.action;
        assert_eq!(action.0, "mgmt:namespaces.observability.metrics.get");
        assert!(matches!(row.body, BodyKind::None));
        assert_eq!(row.feature, "API-B26");
        assert!(!row.channel_delegable && row.channel_group.is_none());
        assert!(row.page_bounds.is_none() && row.audit_code.is_none() && !row.dev_only);
        assert!(route::resolve("POST", &ns_metrics_path(ns)).is_none());
        assert!(route::resolve("GET", &format!("{}/x", ns_metrics_path(ns))).is_none());

        let doc: serde_json::Value = serde_json::from_str(include_str!(
            "../../../schemas/openapi/nv-stx-management.v1.openapi.json"
        ))
        .unwrap();
        let op = &doc["paths"][NS_METRICS_PATH_TEMPLATE]["get"];
        assert_eq!(op["operationId"], NS_METRICS_OPERATION);
        assert_eq!(op["x-nv-stx-listener"], "agent.mgmt.cluster");
        assert_eq!(op["x-nv-stx-route-class"], "Builtin");
        let ok = &op["responses"]["200"];
        assert!(ok.get("content").is_none(), "no JSON content: {ok}");
        let described = ok["description"].as_str().unwrap();
        assert!(described.contains(CONTENT_TYPE), "{ok}");
        assert!(described.contains(NOT_RECORDED_CONTENT_TYPE), "{ok}");
    }
}
