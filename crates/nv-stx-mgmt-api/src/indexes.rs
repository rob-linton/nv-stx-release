//! The status of one bucket's typed indexes (SEAM-17 API-B09; SEAM-03 §3.11 index state and watermark, INV-MD-28):
//! ADMIN `GET B/metadata-indexes` (ADMIN §9.2 L279):
//! `GET /v1/namespaces/{namespace_id}/buckets/{bucket_id}/metadata-indexes?tenant_id=<tn_…>` (S4.2 slice g).
//!
//! The agent forwards the request to the CP-019 broker over `storage.broker.local` (SEAM-03 OD-MD-09) with the
//! session's principal, admitted as `POST /v1/search` is: the namespace in the path is a selection, admitted only
//! through that principal's `Active` membership, then the bucket by ID under that namespace and `s3:ListBucket` on it.
//! Every scope, bucket or authorization miss is one concealed 404.
//!
//! `tenant_id` is a required query word: a namespace's tenant is part of every namespace-domain key, and no record or
//! session field maps a namespace to its tenant yet (NamespaceDescriptor `0x30` has no body, SEAM-03 OD-MD-36).
//!
//! The view is a response view and tolerates unknown members when read, so a newer agent's additions never break an
//! older `nv-stxctl`. Generations and timestamps are decimal strings (SEAM-17 §3.4).

use serde::{Deserialize, Serialize};

/// The route's path template.
pub const INDEXES_PATH_TEMPLATE: &str =
    "/v1/namespaces/{namespace_id}/buckets/{bucket_id}/metadata-indexes";
/// The query word naming the namespace's tenant (SEAM-02 `tn_…` text).
pub const PARAM_TENANT_ID: &str = "tenant_id";

/// The request target for the bucket `bucket_id` of namespace `namespace_id` of `tenant_id`. The caller passes checked
/// SEAM-02 ID texts, which never need percent-encoding.
#[must_use]
pub fn indexes_target(namespace_id: &str, bucket_id: &str, tenant_id: &str) -> String {
    format!(
        "/v1/namespaces/{namespace_id}/buckets/{bucket_id}/metadata-indexes?{PARAM_TENANT_ID}={tenant_id}"
    )
}

/// An index's state (SEAM-03 §3.11); a search through it is answered only when `ready`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndexStateView {
    /// Being built (the backfill has not finished).
    Building,
    /// Complete up to its watermark.
    Ready,
    /// The build failed.
    Failed,
    /// Being removed.
    Dropping,
}

impl IndexStateView {
    /// The lowercase name the JSON form uses.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Building => "building",
            Self::Ready => "ready",
            Self::Failed => "failed",
            Self::Dropping => "dropping",
        }
    }
}

/// Where an index is complete up to (SEAM-03 §3.11 `IndexWatermark`): every committed change up to the outbox position
/// `frontier` (the last commit order per partition) is reflected, as of the metadata timestamp `snapshot_ts`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexWatermarkView {
    /// The metadata timestamp, as a decimal string.
    pub snapshot_ts: String,
    /// The last outbox commit order reflected, per partition, as decimal strings.
    pub frontier: Vec<String>,
}

/// One typed index of the bucket.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexStatusView {
    /// The indexed field (`content_type` for the built-in index).
    pub field: String,
    /// The index's state.
    pub state: IndexStateView,
    /// The definition's generation, as a decimal string; a rebuild advances it.
    pub definition_generation: String,
    /// Whether the publication transaction writes its entries (false: they follow asynchronously).
    pub required: bool,
    /// The watermark; `null` only while the index is not `ready`.
    pub watermark: Option<IndexWatermarkView>,
}

/// The bucket's typed indexes, in field order; empty when it has none.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexListView {
    /// The indexes.
    pub indexes: Vec<IndexStatusView>,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn the_view_serializes_as_documented_and_reads_back() {
        let l = IndexListView {
            indexes: vec![IndexStatusView {
                field: "content_type".into(),
                state: IndexStateView::Ready,
                definition_generation: "2".into(),
                required: false,
                watermark: Some(IndexWatermarkView {
                    snapshot_ts: "77".into(),
                    frontier: vec!["5".into(), "0".into()],
                }),
            }],
        };
        let text = serde_json::to_string(&l).unwrap();
        assert_eq!(
            text,
            r#"{"indexes":[{"field":"content_type","state":"ready","definition_generation":"2","required":false,"watermark":{"snapshot_ts":"77","frontier":["5","0"]}}]}"#
        );
        assert_eq!(serde_json::from_str::<IndexListView>(&text).unwrap(), l);
        // a Building index has no watermark yet: an explicit null
        let b = IndexStatusView {
            state: IndexStateView::Building,
            watermark: None,
            ..l.indexes[0].clone()
        };
        assert!(serde_json::to_string(&b).unwrap().contains(
            r#""state":"building","definition_generation":"2","required":false,"watermark":null"#
        ));
        // a response view: a newer agent's member is ignored, an unknown state is not guessed
        assert!(
            serde_json::from_str::<IndexListView>(r#"{"indexes":[],"later":1}"#)
                .unwrap()
                .indexes
                .is_empty()
        );
        assert!(
            serde_json::from_str::<IndexStateView>(r#""rebuilding""#).is_err(),
            "an unlisted state"
        );
        for s in [
            IndexStateView::Building,
            IndexStateView::Ready,
            IndexStateView::Failed,
            IndexStateView::Dropping,
        ] {
            assert_eq!(
                serde_json::to_string(&s).unwrap(),
                format!("\"{}\"", s.as_str())
            );
        }
    }

    #[test]
    fn the_target_names_the_namespace_the_bucket_and_the_tenant() {
        assert_eq!(
            indexes_target("ns_2", "bk_3", "tn_1"),
            "/v1/namespaces/ns_2/buckets/bk_3/metadata-indexes?tenant_id=tn_1"
        );
        assert_eq!(
            INDEXES_PATH_TEMPLATE
                .replace("{namespace_id}", "ns_2")
                .replace("{bucket_id}", "bk_3"),
            indexes_target("ns_2", "bk_3", "tn_1")
                .split_once('?')
                .unwrap()
                .0
        );
    }
}
