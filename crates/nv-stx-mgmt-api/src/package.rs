//! Package upload sessions (SEAM-17 §3.14.2): the wire types of `/v1/system/plugin-packages/uploads` (WP-D0-07 S1.7
//! PR-1).
//!
//! Interim against the §3.14.2 sketch (seam notes in the PR body): the session carries `upload_id` instead of a
//! flattened `ResourceMeta`, and has no `bound_to` yet (the binding is the reserving principal, kept by the host).
//! `failure` is the inspectable outcome of a failed verification. `ReleaseIdentity.package_id` is the manifest's
//! `name`.

use nv_stx_types::{ArtifactDigest, ArtifactKind};
use serde::{Deserialize, Serialize};

use crate::meta::Rfc3339Millis;

/// The uploads collection (SEAM-17 §3.14.2).
pub const UPLOADS_PATH: &str = "/v1/system/plugin-packages/uploads";
/// The chunk digest header: the lowercase hex SHA-256 of the chunk's bytes.
pub const CHUNK_SHA256_HEADER: &str = "nv-stx-chunk-sha256";
/// The largest `total_size` (SEAM-17 §3.14.2, §3.27).
pub const MAX_TOTAL_SIZE: u64 = 2 * 1024 * 1024 * 1024;
/// The expiry when the reservation names none.
pub const DEFAULT_EXPIRES_IN_S: u32 = 86_400;
/// The longest expiry a reservation may ask for.
pub const MAX_EXPIRES_IN_S: u32 = 604_800;

/// The immutable release identity a session is bound to; completion checks it against the verified manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseIdentity {
    /// The manifest's `name`.
    pub package_id: String,
    /// The manifest's `release_id`.
    pub release_id: String,
    /// The manifest's `version`.
    pub version: String,
}

/// `POST .../uploads` body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UploadReservation {
    /// Immutable for the session (OD-MGT-05).
    pub artifact_kind: ArtifactKind,
    pub release: ReleaseIdentity,
    /// SEAM-19's `artifact_digest` of the artifact the client will send.
    pub expected_digest: ArtifactDigest,
    /// Bytes, at most [`MAX_TOTAL_SIZE`].
    pub total_size: u64,
    /// Default [`DEFAULT_EXPIRES_IN_S`], at most [`MAX_EXPIRES_IN_S`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in_s: Option<u32>,
}

/// SEAM-17 §3.14.2 session states.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UploadState {
    Open,
    Completing,
    Verified,
    Failed,
    Aborted,
    Expired,
}

/// A received byte range, `start` inclusive, `end` exclusive.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ByteRange {
    pub start: u64,
    pub end: u64,
}

/// The verified artifact (state `verified`): staged inert, nothing installed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationResult {
    pub artifact_digest: ArtifactDigest,
    /// `verified`, or `not_required_development`.
    pub signature_status: String,
    /// `verified` or `unverified`.
    pub provenance_status: String,
}

/// Why verification failed (state `failed`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UploadFailure {
    /// The registered SEAM-19 code, e.g. `DEP_SIGNATURE_REQUIRED`.
    pub code: String,
    /// The SEAM-19 §3.15 step that refused, when the code has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<u8>,
    /// Operator-facing detail: paths and field names only, never key material.
    pub detail: String,
}

/// `GET .../uploads/{upload_id}` (and the reserve, chunk and complete answers).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UploadSession {
    /// `pu_…` (SEAM-02 0x004E).
    pub upload_id: String,
    pub reservation: UploadReservation,
    pub state: UploadState,
    /// Merged, digest-checked ranges, ascending.
    pub received: Vec<ByteRange>,
    pub max_chunk_bytes: u32,
    pub expires_at: Rfc3339Millis,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<VerificationResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<UploadFailure>,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;
    use serde_json::json;

    const DIGEST: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000001";

    fn reservation() -> serde_json::Value {
        json!({
            "artifact_kind": "plugin",
            "release": {"package_id": "p", "release_id": "r", "version": "1.0.0"},
            "expected_digest": DIGEST,
            "total_size": 10
        })
    }

    #[test]
    fn mgmt_api_abi_is_pinned_apart_from_the_seam_version() {
        // the value step 6 compares abi.mgmt_api with; a SEAM-17 document bump moves SEAM_VERSION, never this
        assert_eq!(crate::MGMT_API_ABI, "1.0");
    }

    #[test]
    fn reservation_round_trips_and_refuses_unknown_members() {
        let r: UploadReservation = serde_json::from_value(reservation()).unwrap();
        assert_eq!(r.artifact_kind, ArtifactKind::Plugin);
        assert_eq!(r.expires_in_s, None);
        assert_eq!(serde_json::to_value(&r).unwrap(), reservation());
        let mut extra = reservation();
        extra["owner"] = json!("someone");
        assert!(serde_json::from_value::<UploadReservation>(extra).is_err());
        let mut bad = reservation();
        bad["expected_digest"] = json!("sha256:AB");
        assert!(serde_json::from_value::<UploadReservation>(bad).is_err());
        let mut kind = reservation();
        kind["artifact_kind"] = json!("Plugin");
        assert!(serde_json::from_value::<UploadReservation>(kind).is_err());
    }

    #[test]
    fn states_are_snake_case() {
        for (s, t) in [
            (UploadState::Open, "open"),
            (UploadState::Completing, "completing"),
            (UploadState::Verified, "verified"),
            (UploadState::Failed, "failed"),
            (UploadState::Aborted, "aborted"),
            (UploadState::Expired, "expired"),
        ] {
            assert_eq!(serde_json::to_value(s).unwrap(), json!(t));
        }
    }
}
