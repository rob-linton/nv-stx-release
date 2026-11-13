//! One bucket's whole version counts (SEAM-17 API-B09; SEAM-03 §3.7 `count_bucket_versions`, OD-MD-26 (a)):
//! `GET /v1/namespaces/{namespace_id}/buckets/{bucket_id}/version-counts?tenant_id=<tn_…>` (S4.2 C2).
//!
//! The agent forwards the request to the CP-019 broker over `storage.broker.local` (SEAM-03 OD-MD-09) with the
//! session's principal. The broker admits it as `B/metadata-indexes` is (the namespace only through that principal's
//! `Active` membership, then the bucket by ID under it), but for `s3:ListBucketVersions`, and every scope, bucket or
//! authorization miss is the one concealed 404. It then counts the bucket's ObjectVersionOrder rows at one fresh
//! metadata timestamp, under a namespace snapshot lease it registers and releases.
//!
//! The answer is counts only: no key, version ID, generation or resume position. `tenant_id` is a required query word
//! for the reason `B/metadata-indexes` gives (SEAM-03 OD-MD-36). Counts and the timestamp are decimal strings
//! (SEAM-17 §3.4). The view is a response view and tolerates unknown members when read.

use serde::{Deserialize, Serialize};

pub use crate::indexes::PARAM_TENANT_ID;

/// The route's path template.
pub const VERSION_COUNTS_PATH_TEMPLATE: &str =
    "/v1/namespaces/{namespace_id}/buckets/{bucket_id}/version-counts";

/// The request target for the bucket `bucket_id` of namespace `namespace_id` of `tenant_id`. The caller passes checked
/// SEAM-02 ID texts, which never need percent-encoding.
#[must_use]
pub fn version_counts_target(namespace_id: &str, bucket_id: &str, tenant_id: &str) -> String {
    format!(
        "/v1/namespaces/{namespace_id}/buckets/{bucket_id}/version-counts?{PARAM_TENANT_ID}={tenant_id}"
    )
}

/// The bucket's version counts at one metadata timestamp.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionCountsView {
    /// The bucket counted (SEAM-02 `bk_…` text).
    pub bucket_id: String,
    /// The metadata timestamp every count was read at, as a decimal string.
    pub snapshot_ts: String,
    /// Object versions (every version of every key, the current ones included), as a decimal string.
    pub versions: String,
    /// Delete markers, as a decimal string.
    pub delete_markers: String,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn the_view_serializes_as_documented_and_reads_back() {
        let v = VersionCountsView {
            bucket_id: "bk_3".into(),
            snapshot_ts: "77".into(),
            versions: "18446744073709551615".into(),
            delete_markers: "0".into(),
        };
        let text = serde_json::to_string(&v).unwrap();
        assert_eq!(
            text,
            r#"{"bucket_id":"bk_3","snapshot_ts":"77","versions":"18446744073709551615","delete_markers":"0"}"#
        );
        assert_eq!(serde_json::from_str::<VersionCountsView>(&text).unwrap(), v);
        // a response view: a newer agent's member is ignored
        let later = r#"{"bucket_id":"bk_3","snapshot_ts":"1","versions":"2","delete_markers":"3","later":1}"#;
        assert_eq!(
            serde_json::from_str::<VersionCountsView>(later)
                .unwrap()
                .versions,
            "2"
        );
    }

    #[test]
    fn the_target_names_the_namespace_the_bucket_and_the_tenant() {
        assert_eq!(
            version_counts_target("ns_2", "bk_3", "tn_1"),
            "/v1/namespaces/ns_2/buckets/bk_3/version-counts?tenant_id=tn_1"
        );
        assert_eq!(
            VERSION_COUNTS_PATH_TEMPLATE
                .replace("{namespace_id}", "ns_2")
                .replace("{bucket_id}", "bk_3"),
            version_counts_target("ns_2", "bk_3", "tn_1")
                .split_once('?')
                .unwrap()
                .0
        );
    }
}
