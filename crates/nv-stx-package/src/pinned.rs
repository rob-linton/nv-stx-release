//! A manifest bound to the artifact digest it was verified under (SEAM-19 §3.14, §3.17; S1.7).
//!
//! The root helper has no [`Verified`](crate::Verified): the agent is the only verifier. It holds the manifest bytes
//! the agent kept beside the staged tree and the digest the request names, and the artifact digest is SHA-256 of the
//! manifest bytes, so bytes that hash to the pinned digest are the verified manifest. [`PinnedManifest::open`] makes
//! exactly the checks `PinnedCoreManifest::open` made before it was split out (it now wraps this type): the size bound,
//! the digest, strict I-JSON, JCS-canonical bytes, the schema and its references. No signature or trust decision is
//! made here, and the kind is not checked: each caller refuses the kinds it does not install.

use crate::digest::{ArtifactDigest, artifact_digest};
use crate::error::{DepCode, Rejection};
use crate::json::{jcs, parse_strict};
use crate::manifest::{ArtifactKind, ArtifactManifest, Entrypoint, FileEntry};
use crate::verify::MAX_MANIFEST_BYTES;

/// The file an installed release tree carries its pinned manifest bytes in (`releases/<hex>/manifest.json`, root
/// 0444; nv-stx3's SEAM-19 ruling B2 of 15 November 2026): the exact bytes [`PinnedManifest::open`] bound to `<hex>`,
/// so a reader without access to the agent's staged store re-hashes them against the digest the tree is named by.
pub const RELEASE_MANIFEST: &str = "manifest.json";

/// A manifest whose bytes hash to the pinned artifact digest and parse under the manifest's own step-3 rules.
#[derive(Debug)]
pub struct PinnedManifest {
    manifest: ArtifactManifest,
    digest: ArtifactDigest,
    /// The bytes that hash to `digest` (the installed tree's [`RELEASE_MANIFEST`]).
    bytes: Vec<u8>,
}

impl PinnedManifest {
    /// Binds `manifest` to `pinned` and parses it.
    ///
    /// # Errors
    /// `DEP_ARTIFACT_DIGEST_MISMATCH` when the bytes are not the pinned manifest; `DEP_ARTIFACT_LAYOUT_INVALID` or
    /// `DEP_MANIFEST_UNKNOWN_REQUIRED` when they do not parse as one.
    pub fn open(manifest: &[u8], pinned: &ArtifactDigest) -> Result<Self, Rejection> {
        let layout = |d: String| Rejection::new(DepCode::ArtifactLayoutInvalid, d);
        if u64::try_from(manifest.len()).map_or(true, |n| n > MAX_MANIFEST_BYTES) {
            return Err(layout(
                "the manifest is larger than the container allows".into(),
            ));
        }
        // SEAM-19 INV-DEP-13: the artifact digest is sha256 of the manifest bytes, so a mismatch is not the artifact
        if artifact_digest(manifest) != *pinned {
            return Err(Rejection::new(
                DepCode::ArtifactDigestMismatch,
                "the manifest bytes are not the artifact the agent verified",
            ));
        }
        let v = parse_strict(manifest, false)
            .map_err(|e| layout(format!("manifest is not I-JSON: {e}")))?;
        if jcs(&v).map_err(layout)? != manifest {
            return Err(layout("manifest bytes are not JCS-canonical".into()));
        }
        let m: ArtifactManifest = serde_json::from_value(v)
            .map_err(|e| Rejection::new(DepCode::ManifestUnknownRequired, e.to_string()))?;
        m.validate_schema()
            .and_then(|()| m.validate_references())
            .map_err(|e| Rejection::new(DepCode::ManifestUnknownRequired, e))?;
        Ok(Self {
            manifest: m,
            digest: *pinned,
            bytes: manifest.to_vec(),
        })
    }

    /// The manifest bytes, exactly those that hash to [`Self::digest`].
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The artifact kind.
    #[must_use]
    pub fn kind(&self) -> ArtifactKind {
        self.manifest.artifact_kind
    }

    /// The manifest's `files[]`, in manifest order.
    #[must_use]
    pub fn files(&self) -> &[FileEntry] {
        &self.manifest.files
    }

    /// The manifest's `entrypoints[]`.
    #[must_use]
    pub fn entrypoints(&self) -> &[Entrypoint] {
        &self.manifest.entrypoints
    }

    /// The digest the manifest is bound to.
    #[must_use]
    pub fn digest(&self) -> &ArtifactDigest {
        &self.digest
    }

    /// The whole manifest.
    #[must_use]
    pub fn manifest(&self) -> &ArtifactManifest {
        &self.manifest
    }

    /// The manifest, consumed.
    #[must_use]
    pub fn into_manifest(self) -> ArtifactManifest {
        self.manifest
    }
}
