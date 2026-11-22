//! One user-callable `job.requested` job (S3.9 slice 5, API-P04; SEAM-16 hook `job.requested`):
//! `POST /v1/namespaces/{namespace_id}/jobs` (`namespaces.jobs.create`), cluster authority, `Idempotency-Key` required.
//! The body names one exact source version; the answer is the queued job ([`JobView`]). The tenant is the caller's
//! session's (no `tenant_id` query word). Storage answers a version the caller cannot read like a missing one (the same
//! 404), and only then 403 when no `job.requested` binding with a covering grant would run it.

use serde::{Deserialize, Serialize};

/// The route's path template.
pub const JOBS_PATH_TEMPLATE: &str = "/v1/namespaces/{namespace_id}/jobs";

/// The request target of namespace `namespace_id`'s jobs. The caller passes a checked SEAM-02 ID text, which never
/// needs percent-encoding.
#[must_use]
pub fn jobs_target(namespace_id: &str) -> String {
    format!("/v1/namespaces/{namespace_id}/jobs")
}

/// The body of `namespaces.jobs.create` (`components.v1.json` `JobCreate`): the bucket (`bk_…`), the exact object key
/// (1-1,024 bytes; never truncated) and the public version (`null` is the null version, never the latest).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobCreate {
    pub bucket_id: String,
    pub key: String,
    pub version_id: String,
}

/// The queued job (`components.v1.json` `JobView`). A response view: unknown members are tolerated when read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobView {
    /// The job (`jb_…`): the request's own CommitId.
    pub job_id: String,
    /// `queued`.
    pub state: String,
    /// `job.requested`.
    pub hook: String,
    pub bucket_id: String,
    pub version_id: String,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// The body serializes with exactly the schema's three members, and an unknown member is refused when read.
    #[test]
    fn s39_5_the_job_create_body_is_the_schemas_and_refuses_unknown_members() {
        let b = JobCreate {
            bucket_id: "bk_3".into(),
            key: "in/a b".into(),
            version_id: "null".into(),
        };
        assert_eq!(
            serde_json::to_string(&b).unwrap(),
            r#"{"bucket_id":"bk_3","key":"in/a b","version_id":"null"}"#
        );
        assert!(
            serde_json::from_str::<JobCreate>(
                r#"{"bucket_id":"bk_3","key":"k","version_id":"null","tenant_id":"tn_1"}"#
            )
            .is_err()
        );
        assert_eq!(jobs_target("ns_9"), "/v1/namespaces/ns_9/jobs");
    }
}
