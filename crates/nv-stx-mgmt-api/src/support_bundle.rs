//! The node-local support bundle (SEAM-17 §3.12 Evidence row; SEAM-18 §3.21 "Support bundles"; owner rulings G2-R4,
//! G2-R5): `POST /v1/system/support-bundles`, `SupportBundle` v1.
//!
//! Interim: the bundle is answered synchronously as `200 application/json` (a recorded deviation from §3.6's
//! asynchronous `OperationKind::SupportBundle`): the node-local content is small and bounded ([`MAX_BUNDLE_BYTES`]).
//! The asynchronous form and `SupportBundleId` (0x00A7) minting come with larger content.
//!
//! The bundle holds exactly [`FILES`], each SEAM-18 §3.2 class [`SENSITIVITY_SYSTEM`] (S1): the GET node view, the node
//! readiness, the node inventory view and the newest stored log records (at most [`MAX_LOG_RECORDS`], trimmed
//! oldest-first so the bundle fits). No audit record, no configuration, no secret (S5) and no namespace data. Each
//! manifest entry's `bytes` and `sha256` are over that file's compact JSON exactly as it is emitted under `files`:
//! [`write_bundle`] writes every file's bytes verbatim (as `logs::write_list` writes stored records), so a client
//! hashing the emitted slice gets the manifest's digest. A file whose source is unavailable is absent from `files`,
//! and its entry carries `unavailable: true`, `bytes` 0 and no `sha256`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// `POST /v1/system/support-bundles` (SEAM-17 §3.12).
pub const SUPPORT_BUNDLES_PATH: &str = "/v1/system/support-bundles";
/// The operation name of the route.
pub const OPERATION: &str = "system.support_bundles.create";

/// The GET node view (`GET /v1/system/nodes/{node_id}`).
pub const FILE_NODE: &str = "node.json";
/// The node readiness (`GET /v1/readiness`).
pub const FILE_READINESS: &str = "readiness.json";
/// The node inventory view (`GET /v1/system/nodes/{node_id}/inventory`).
pub const FILE_INVENTORY: &str = "inventory.json";
/// The newest stored `nvstx.log.v1` records, oldest first, as a JSON array of the logs route's items.
pub const FILE_LOGS: &str = "logs.json";
/// The bundle's files, exactly, in manifest order.
pub const FILES: [&str; 4] = [FILE_NODE, FILE_READINESS, FILE_INVENTORY, FILE_LOGS];

/// SEAM-18 §3.2 class S1 `system`: every file's sensitivity.
pub const SENSITIVITY_SYSTEM: &str = "system";
/// The most bytes a bundle body may have.
pub const MAX_BUNDLE_BYTES: usize = 1 << 20;
/// The most log records a bundle carries (the logs route's page maximum).
pub const MAX_LOG_RECORDS: usize = 500;

/// The exact members of v1, in their wire order.
pub const MEMBERS: [&str; 4] = ["node_id", "created_at", "manifest", "files"];

/// One manifest entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEntry {
    /// One of [`FILES`].
    pub name: String,
    /// Always [`SENSITIVITY_SYSTEM`] in v1.
    pub sensitivity: String,
    /// The length of the file's bytes as emitted under `files`; 0 when unavailable.
    pub bytes: u64,
    /// The SHA-256 of those bytes, 64 lowercase hex digits; absent when unavailable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// `true` when the file's source was unavailable and the file is absent; absent otherwise.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unavailable: bool,
}

impl ManifestEntry {
    /// The entry of a file present with `bytes` bytes whose SHA-256 is `sha256_hex`.
    #[must_use]
    pub fn present(name: &str, bytes: u64, sha256_hex: String) -> Self {
        Self {
            name: name.to_owned(),
            sensitivity: SENSITIVITY_SYSTEM.to_owned(),
            bytes,
            sha256: Some(sha256_hex),
            unavailable: false,
        }
    }

    /// The entry of a file whose source was unavailable: `bytes` 0, no digest.
    #[must_use]
    pub fn unavailable(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            sensitivity: SENSITIVITY_SYSTEM.to_owned(),
            bytes: 0,
            sha256: None,
            unavailable: true,
        }
    }
}

/// `POST /v1/system/support-bundles`: a client's reading of the body (the values parsed; the digests are over the
/// emitted bytes, which a client re-serialising `files` does not reproduce).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SupportBundleView {
    /// This node's ID text.
    pub node_id: String,
    /// When the bundle was built, RFC 3339 milliseconds UTC.
    pub created_at: String,
    /// One entry per file of [`FILES`], in that order.
    pub manifest: Vec<ManifestEntry>,
    /// The present files by name.
    pub files: BTreeMap<String, serde_json::Value>,
}

/// The body: `files` are `(name, compact JSON bytes)` pairs written verbatim (each already one JSON value), in the
/// order given, and the manifest is serialised here. The caller computes each entry from the same bytes it passes.
///
/// # Errors
/// A member that does not serialise.
pub fn write_bundle(
    node_id: &str,
    created_at: &crate::meta::Rfc3339Millis,
    manifest: &[ManifestEntry],
    files: &[(&str, &[u8])],
) -> Result<Vec<u8>, serde_json::Error> {
    let mut out = Vec::with_capacity(files.iter().fold(512usize, |n, (_, b)| {
        n.saturating_add(b.len()).saturating_add(32)
    }));
    out.extend_from_slice(b"{\"node_id\":");
    out.extend_from_slice(&serde_json::to_vec(node_id)?);
    out.extend_from_slice(b",\"created_at\":");
    out.extend_from_slice(&serde_json::to_vec(created_at)?);
    out.extend_from_slice(b",\"manifest\":");
    out.extend_from_slice(&serde_json::to_vec(manifest)?);
    out.extend_from_slice(b",\"files\":{");
    for (n, (name, bytes)) in files.iter().enumerate() {
        if n > 0 {
            out.push(b',');
        }
        out.extend_from_slice(&serde_json::to_vec(name)?);
        out.push(b':');
        out.extend_from_slice(bytes);
    }
    out.extend_from_slice(b"}}");
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::meta::Rfc3339Millis;

    #[test]
    fn the_support_bundle_words_and_members_are_pinned() {
        assert_eq!(SUPPORT_BUNDLES_PATH, "/v1/system/support-bundles");
        assert_eq!(OPERATION, "system.support_bundles.create");
        assert_eq!(
            FILES,
            ["node.json", "readiness.json", "inventory.json", "logs.json"]
        );
        assert_eq!(SENSITIVITY_SYSTEM, "system");
        assert_eq!((MAX_BUNDLE_BYTES, MAX_LOG_RECORDS), (1_048_576, 500));
    }

    #[test]
    fn the_bundle_writes_its_files_verbatim_and_marks_an_unavailable_one() {
        let at = Rfc3339Millis::from_unix_millis(1_762_400_000_000).unwrap();
        let node = br#"{"b":1,"a":2.50}"#;
        let logs = b"[]";
        let manifest = vec![
            ManifestEntry::present(FILE_NODE, 16, "ab".repeat(32)),
            ManifestEntry::unavailable(FILE_INVENTORY),
            ManifestEntry::present(FILE_LOGS, 2, "cd".repeat(32)),
        ];
        let body = write_bundle(
            "nd_x",
            &at,
            &manifest,
            &[(FILE_NODE, &node[..]), (FILE_LOGS, &logs[..])],
        )
        .unwrap();
        let text = String::from_utf8(body.clone()).unwrap();
        // the file's bytes appear exactly as given (key order and the 2.50 token kept)
        assert!(text.contains(r#""node.json":{"b":1,"a":2.50}"#), "{text}");
        assert!(
            text.contains(
                r#"{"name":"inventory.json","sensitivity":"system","bytes":0,"unavailable":true}"#
            ),
            "{text}"
        );
        assert!(!text.contains(r#""inventory.json":"#), "{text}");
        assert!(!text.contains(r#""unavailable":false"#), "{text}");
        let v: SupportBundleView = serde_json::from_slice(&body).unwrap();
        assert_eq!(v.node_id, "nd_x");
        assert_eq!(v.created_at, "2025-11-06T03:33:20.000Z");
        assert_eq!(v.manifest, manifest);
        assert_eq!(
            v.files.keys().map(String::as_str).collect::<Vec<_>>(),
            ["logs.json", "node.json"]
        );
        let top: Vec<String> = serde_json::from_slice::<serde_json::Value>(&body)
            .unwrap()
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        let mut want: Vec<String> = MEMBERS.iter().map(|s| (*s).to_owned()).collect();
        want.sort_unstable();
        assert_eq!(top, want);
    }
}
