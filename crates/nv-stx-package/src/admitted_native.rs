//! The facts of an installed `nvidia-shim` native-dependency release, for the `nv-stx.admitted-native.v1` document
//! nv-stx-agent writes at each storage launch (S4.13 slice 2; the SEAM-16 owner's ruling R-S413-2b of nv-stx6, the
//! SEAM-19 owner's ruling R34 of nv-stx3 and the SEAM-10 owner's ruling R-S413-2a, 16 November 2026).
//!
//! [`resolve`] is the one producer of those facts besides the verifier: it reads only what the verifier admitted and
//! the agent recorded, never a claim of the package itself.
//!
//! - **Inputs.** The `0x8030` record of the selected release (the agent's journal), its kept manifest (the bytes the
//!   verifier hashed into the artifact digest; the agent's reader re-hashes them and this function hashes them again
//!   against the record), and the native-dependency root the helper installs under (`releases/native-deps`).
//! - **Checks.** The record is `staged` (not removed) and of kind `native-dependency`; the manifest is that record's
//!   (same digest, kind, name and release ID) and is named [`SHIM_NAME`]; its `files[]` list [`SHIM_LIBRARY`] and
//!   [`VENDOR_PINS`] (R-S413-2a: a release without the vendor-pins file is not admissible); their `sha256` are 64
//!   lowercase hex digits.
//! - **Signature.** From the record's `signature_status` only (1 `verified` is `signed`, 2 `not_required_development`
//!   is `unsigned_development`), never from the manifest.
//! - **Path.** `<root>/nvidia-shim/<release_id>/lib/libnvstx_nvidia_shim.so.1`, where `<release_id>` is one plain
//!   component, canonicalised on the file system: the release directory and the library must each be their own
//!   canonical path (no symlink in `nvidia-shim/<release_id>/lib/...`, so nothing escapes the release directory) and
//!   the library a regular file. The digests are the manifest's; the consumer re-hashes the file (CP-015
//!   `discovery::admitted_artifact`, then the loader on the open descriptor).

// Rule (SEAM-16 PackageVerifier, interim): admitted_artifacts stand-in (CP-015 static; extension-host activation later)

use std::path::{Path, PathBuf};

use nv_stx_config::admitted_native::{
    NativeShim, SHIM_LIBRARY, SHIM_NAME, Sha256Text, Signature, VENDOR_PINS, plain_absolute,
};
use nv_stx_config::staged_artifact::{SignatureCode, StagedArtifactRecord, StagedState};
use nv_stx_types::ArtifactKind;

use crate::digest::{parse_hex64, sha256};
use crate::manifest::ArtifactManifest;

/// The longest release ID component (the helper's install rule).
const MAX_RELEASE_ID: usize = 128;

/// Why the facts cannot be resolved: what is missing or wrong. No variant carries a path or file content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The record's artifact is not a `native-dependency`.
    Kind,
    /// The record is a removal: the release is no longer served.
    Removed,
    /// The release is not named `nvidia-shim`.
    Name,
    /// The kept manifest does not parse as a manifest.
    Manifest,
    /// The kept manifest does not hash to the record's artifact digest.
    ManifestDigest,
    /// The manifest's kind, name or release ID differs from the record's.
    ManifestMismatch,
    /// The manifest lists no `lib/libnvstx_nvidia_shim.so.1`.
    MissingLibrary,
    /// The manifest lists no `share/nvidia-shim/vendor-pins.toml` (R-S413-2a).
    MissingVendorPins,
    /// A listed `sha256` is not 64 lowercase hex digits.
    FileDigest,
    /// The release ID is not one plain path component.
    ReleaseId,
    /// The installed release directory or library is missing.
    NotInstalled,
    /// The release directory or the library is reached through a symlink, or lies outside the release directory.
    Escape,
    /// The library is not a regular file.
    NotRegular,
    /// The library's path is not a plain absolute UTF-8 path.
    Path,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Kind => "the selected release is not a native-dependency",
            Self::Removed => "the selected release was removed",
            Self::Name => "the selected release does not have the native-dependency name its use requires",
            Self::Manifest => "the kept manifest does not parse",
            Self::ManifestDigest => "the kept manifest does not hash to the selected digest",
            Self::ManifestMismatch => "the kept manifest is not the recorded release's",
            Self::MissingLibrary => "the manifest does not list the library its use requires",
            Self::MissingVendorPins => "the manifest lists no share/nvidia-shim/vendor-pins.toml",
            Self::FileDigest => "a listed sha256 is not 64 lowercase hex digits",
            Self::ReleaseId => "the release ID is not one plain path component",
            Self::NotInstalled => "the release is not installed under native-deps/<its name>",
            Self::Escape => "the installed library is reached through a symlink or outside its release directory",
            Self::NotRegular => "the installed library is not a regular file",
            Self::Path => "the installed library's path is not a plain absolute path",
        })
    }
}

impl std::error::Error for Refusal {}

/// What the record and its manifest say, before the file system is read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShimFacts {
    /// The release ID (one plain component).
    pub release_id: String,
    /// The library's `files[].sha256`.
    pub sha256: [u8; 32],
    /// The vendor-pins file's `files[].sha256`.
    pub vendor_pins_digest: [u8; 32],
    /// From the record's `signature_status`.
    pub signature: Signature,
}

/// The checks of the module docs that read no file: the record and its kept manifest bytes.
///
/// # Errors
/// [`Refusal`]: the first check that fails, in the module docs' order.
pub fn facts(record: &StagedArtifactRecord, manifest: &[u8]) -> Result<ShimFacts, Refusal> {
    if record.kind != ArtifactKind::NativeDependency {
        return Err(Refusal::Kind);
    }
    if record.staged_state != StagedState::Staged {
        return Err(Refusal::Removed);
    }
    if record.name != SHIM_NAME {
        return Err(Refusal::Name);
    }
    // the kept manifest is the recorded release's: the bytes the verifier hashed into the digest
    if sha256(manifest) != record.artifact {
        return Err(Refusal::ManifestDigest);
    }
    let m: ArtifactManifest = serde_json::from_slice(manifest).map_err(|_| Refusal::Manifest)?;
    if m.artifact_kind != record.kind || m.name != record.name || m.release_id != record.release_id
    {
        return Err(Refusal::ManifestMismatch);
    }
    let listed = |path: &str, missing: Refusal| {
        m.files
            .iter()
            .find(|f| f.path == path)
            .ok_or(missing)
            .and_then(|f| parse_hex64(&f.sha256).ok_or(Refusal::FileDigest))
    };
    let sha = listed(SHIM_LIBRARY, Refusal::MissingLibrary)?;
    // R-S413-2a: the vendor-pins digest recorded in the admitted manifest is this file's; without it, no artifact
    let pins = listed(VENDOR_PINS, Refusal::MissingVendorPins)?;
    let rid = &m.release_id;
    if rid.is_empty()
        || rid.len() > MAX_RELEASE_ID
        || rid.starts_with('.')
        || rid.contains('/')
        || rid.contains('\0')
    {
        return Err(Refusal::ReleaseId);
    }
    // R34 / R-S413-2b condition 2: the recorded status, never the manifest's claim
    let signature = match record.signature_status {
        SignatureCode::Verified => Signature::Signed,
        SignatureCode::NotRequiredDevelopment => Signature::UnsignedDevelopment,
    };
    Ok(ShimFacts {
        release_id: rid.clone(),
        sha256: sha,
        vendor_pins_digest: pins,
        signature,
    })
}

/// `p` canonicalised, which must be `p` itself: no symlink and no `.`/`..` anywhere in it.
fn own_canonical(p: &Path) -> Result<PathBuf, Refusal> {
    let c = p.canonicalize().map_err(|_| Refusal::NotInstalled)?;
    if c != p {
        return Err(Refusal::Escape);
    }
    Ok(c)
}

/// The installed release's facts (module docs): [`facts`], then the library's path under `native_deps_root`
/// (`/var/lib/nv-stx/releases/native-deps` on a card) checked on the file system.
///
/// # Errors
/// [`Refusal`].
pub fn resolve(
    record: &StagedArtifactRecord,
    manifest: &[u8],
    native_deps_root: &Path,
) -> Result<NativeShim, Refusal> {
    let f = facts(record, manifest)?;
    let shim_root = native_deps_root
        .canonicalize()
        .map_err(|_| Refusal::NotInstalled)?
        .join(SHIM_NAME);
    // R-S413-2b condition 3: canonicalised under that release's installed directory, no symlink escape
    let release = own_canonical(&shim_root.join(&f.release_id))?;
    let library = own_canonical(&release.join(SHIM_LIBRARY))?;
    if !library.starts_with(&release) {
        return Err(Refusal::Escape);
    }
    let meta = std::fs::symlink_metadata(&library).map_err(|_| Refusal::NotInstalled)?;
    if !meta.file_type().is_file() {
        return Err(Refusal::NotRegular);
    }
    let path = library.to_str().ok_or(Refusal::Path)?.to_owned();
    if !plain_absolute(&path) {
        return Err(Refusal::Path);
    }
    Ok(NativeShim {
        path,
        sha256: Sha256Text(f.sha256),
        signature: f.signature,
        vendor_pins_digest: Sha256Text(f.vendor_pins_digest),
    })
}

/// The CP-012 erasure-coding provider's native-dependency name, which a storage release pins (the SEAM-19 owner's
/// CP-012 PR 3 ruling, P1).
pub const EC_PROVIDER_NAME: &str = "cp-012-ec";
/// Its one library, as its `cdylib` record and `files[]` list it.
pub const EC_PROVIDER_LIBRARY: &str = "lib/libnv_stx_cp_012_ec.so";

/// One installed native-dependency library: its canonical path and its `files[].sha256`, the library FILE's digest
/// (never the release's artifact digest, which pins it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledLibrary {
    /// `<root>/<name>/<release_id>/<library>`, canonical, a regular file.
    pub path: String,
    /// The manifest's `files[].sha256` of the library.
    pub sha256: [u8; 32],
}

/// The installed library `library` of the native-dependency release `name` (CP-012 PR 3, P3): the record and its kept
/// manifest checked as [`facts`] checks the shim's (kind, not removed, `name`, the manifest hashing to the record's
/// digest and matching its kind, name and release ID, a plain release ID), then the path checked on the file system as
/// [`resolve`] checks the shim's.
///
/// # Errors
/// [`Refusal`]: the first check that fails.
pub fn resolve_library(
    record: &StagedArtifactRecord,
    manifest: &[u8],
    native_deps_root: &Path,
    name: &str,
    library: &str,
) -> Result<InstalledLibrary, Refusal> {
    if record.kind != ArtifactKind::NativeDependency {
        return Err(Refusal::Kind);
    }
    if record.staged_state != StagedState::Staged {
        return Err(Refusal::Removed);
    }
    if record.name != name {
        return Err(Refusal::Name);
    }
    if sha256(manifest) != record.artifact {
        return Err(Refusal::ManifestDigest);
    }
    let m: ArtifactManifest = serde_json::from_slice(manifest).map_err(|_| Refusal::Manifest)?;
    if m.artifact_kind != record.kind || m.name != record.name || m.release_id != record.release_id
    {
        return Err(Refusal::ManifestMismatch);
    }
    let sha = m
        .files
        .iter()
        .find(|f| f.path == library)
        .ok_or(Refusal::MissingLibrary)
        .and_then(|f| parse_hex64(&f.sha256).ok_or(Refusal::FileDigest))?;
    let rid = &m.release_id;
    if rid.is_empty()
        || rid.len() > MAX_RELEASE_ID
        || rid.starts_with('.')
        || rid.contains('/')
        || rid.contains('\0')
    {
        return Err(Refusal::ReleaseId);
    }
    let root = native_deps_root
        .canonicalize()
        .map_err(|_| Refusal::NotInstalled)?
        .join(name);
    let release = own_canonical(&root.join(rid))?;
    let lib = own_canonical(&release.join(library))?;
    if !lib.starts_with(&release) {
        return Err(Refusal::Escape);
    }
    let meta = std::fs::symlink_metadata(&lib).map_err(|_| Refusal::NotInstalled)?;
    if !meta.file_type().is_file() {
        return Err(Refusal::NotRegular);
    }
    let path = lib.to_str().ok_or(Refusal::Path)?.to_owned();
    if !plain_absolute(&path) {
        return Err(Refusal::Path);
    }
    Ok(InstalledLibrary { path, sha256: sha })
}
