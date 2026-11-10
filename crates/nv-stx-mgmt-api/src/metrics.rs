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
}
