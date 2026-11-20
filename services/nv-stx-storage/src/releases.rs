//! S2.7 task 3 slice 3e: the plugin releases installed on this node, as storage reads them (nv-stx3's SEAM-19
//! rulings B1 and B2 of 15 November 2026, accepted by the XO; SEAM-19 §3.9, §3.17 and SEAM-16 §3.5).
//!
//! A release is "staged here" when the helper's `InstallRelease` left its tree at
//! `/var/lib/nv-stx/releases/<hex>/` (B1: a plugin installation runs `InstallRelease` only) and that tree carries the
//! pinned manifest as `manifest.json` (B2). The tree is read as the helper's own reader reads an admitted release
//! (#1383's rule), and never trusted for more than its bytes prove:
//! - every directory from `/` down to `releases/<hex>/` and below it is opened beneath its parent with `O_NOFOLLOW`
//!   (so a symlink anywhere is refused) and must be owned by root and not group- or other-writable; every file read is
//!   a regular file under the same rule, opened `O_NOFOLLOW|O_NONBLOCK` and bounded in size;
//! - `manifest.json` is used only when its SHA-256 is `<hex>`, the digest the binding pins (SEAM-19 INV-DEP-13: the
//!   artifact digest is the SHA-256 of the manifest bytes), so the agent's verification of those bytes carries over;
//!   other bytes refuse the release, as a tree with no `manifest.json` does;
//! - it must be a `plugin` release; the worker is the entrypoint `extension.hosting.entry` names, a `bin/` file
//!   listed `0555`, launched only when its bytes hash to its `files[]` entry (checked again on the descriptor that is
//!   sent, `PinnedExecutable`); the configuration descriptor is `config.descriptor_path`, read here and held to its
//!   `files[]` entry, with `config.schema_sha256` as the schema digest an installation pins;
//! - (S3.8) the capabilities the package requests are `extension.capabilities[].name`; a member that is not an array
//!   of objects with a string `name` refuses the release (never read as "none requested"). A request grants nothing
//!   by itself: the resolver intersects it with the operator's `[plugins] capabilities` (SEAM-16 INV-EXT-14).
//!
//! A missing tree or manifest is `EXT_PROVIDER_MISSING` (the selected release is not on this node); a present tree
//! whose bytes or layout fail any rule is `EXT_PROVIDER_UNAVAILABLE`, with the reason in one `warn` line. Neither is
//! ever a pass (SEAM-16 INV-EXT-18, INV-EXT-39).
//!
//! The manifest is read as JSON for the few fields used here; storage does not re-run SEAM-19 verification (the agent
//! did, before the helper installed the bytes the digest binds).

use std::fs::File;
use std::io::Read;
use std::os::fd::{AsFd, OwnedFd};
use std::path::PathBuf;

use nv_stx_errors::{ErrorCode, ext};
use nv_stx_extension::sandbox::unit_launch::PinnedExecutable;
use rustix::fs::{FileType, Mode, OFlags};
use serde_json::Value;

/// The installed release trees (SEAM-19 §3.9).
pub(crate) const RELEASES_DIR: &str = "/var/lib/nv-stx/releases";
/// The pinned manifest inside a release tree (B2).
pub(crate) const MANIFEST: &str = "manifest.json";
/// The largest manifest read (`nv_stx_package::verify::MAX_MANIFEST_BYTES`).
const MAX_MANIFEST_BYTES: u64 = 1 << 20;
/// The largest descriptor read (`nv_stx_mgmt_api::pcfg::MAX_DESCRIPTOR_BYTES`).
const MAX_DESCRIPTOR_BYTES: u64 = 256 * 1024;

/// One plugin release staged on this node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PluginRelease {
    /// The release digest (the binding's pin).
    pub(crate) release: [u8; 32],
    /// The worker executable, pinned to its `files[]` digest and to the release.
    pub(crate) exe: PinnedExecutable,
    /// The packed configuration descriptor's bytes (its `files[]` digest checked).
    pub(crate) descriptor: Vec<u8>,
    /// The manifest's `config.schema_sha256`.
    pub(crate) schema_digest: [u8; 32],
    /// (S3.8) The capability names the manifest requests (`extension.capabilities[].name`), in its order.
    /// (S4.23 task 5) They are admitted against the installing authority's ceiling at install (SEAM-16 V11): what
    /// the worker's host grant may hold at most, before the unit's own set narrows it (`HostGrant::of`). Absent: none.
    pub(crate) capabilities: Vec<String>,
}

/// Where the plugin releases staged on this node come from.
pub(crate) trait ReleaseStore: Send + Sync {
    /// The release `release`, or the registered code that refuses it: `EXT_PROVIDER_MISSING` when it is not on this
    /// node, `EXT_PROVIDER_UNAVAILABLE` when its tree fails a rule (module doc).
    ///
    /// # Errors
    /// As above; never a pass.
    fn plugin(&self, release: &[u8; 32]) -> Result<PluginRelease, ErrorCode>;
}

/// The node's release trees (module doc).
pub(crate) struct ReleaseTree {
    /// The trust anchor: the directory the walk starts at (`/` on a node).
    anchor: PathBuf,
    /// The directories below the anchor down to the releases directory.
    below: Vec<String>,
    /// The owner every directory and file must have: root on a node.
    owner: u32,
}

impl ReleaseTree {
    /// The node's trees: `/var/lib/nv-stx/releases`, root-owned from `/` down.
    pub(crate) fn system() -> Self {
        ReleaseTree {
            anchor: PathBuf::from("/"),
            below: RELEASES_DIR
                .split('/')
                .filter(|c| !c.is_empty())
                .map(str::to_owned)
                .collect(),
            owner: 0,
        }
    }

    /// Trees under `dir` owned by `owner` (tests: a scratch directory, the test's own uid; nothing above `dir` is
    /// checked).
    #[cfg(test)]
    pub(crate) fn at(dir: &std::path::Path, owner: u32) -> Self {
        ReleaseTree {
            anchor: dir.to_path_buf(),
            below: Vec::new(),
            owner,
        }
    }

    /// The releases directory as a path (where `PinnedExecutable` paths start).
    fn root(&self) -> PathBuf {
        let mut p = self.anchor.clone();
        p.extend(&self.below);
        p
    }

    /// The release's directory, walked from the anchor; `Ok(None)` when `<hex>` is absent.
    fn release_dir(&self, hex: &str) -> Result<Option<OwnedFd>, String> {
        let mut dir = rustix::fs::open(
            &self.anchor,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| format!("{}: {e}", self.anchor.display()))?;
        self.check(
            &dir,
            &self.anchor.display().to_string(),
            FileType::Directory,
        )?;
        for c in &self.below {
            dir = self
                .open_dir(&dir, c)?
                .ok_or_else(|| format!("{c}: absent"))?;
        }
        self.open_dir(&dir, hex)
    }

    /// `name` beneath `parent`, a directory with no symlink and the owner's; `Ok(None)` when absent.
    fn open_dir(&self, parent: &OwnedFd, name: &str) -> Result<Option<OwnedFd>, String> {
        match rustix::fs::openat(
            parent,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(d) => {
                self.check(&d, name, FileType::Directory)?;
                Ok(Some(d))
            }
            Err(rustix::io::Errno::NOENT) => Ok(None),
            Err(e) => Err(format!("{name}: {e}")),
        }
    }

    /// Whether `fd` is a `kind` owned by the owner and not group- or other-writable.
    fn check(&self, fd: &OwnedFd, what: &str, kind: FileType) -> Result<rustix::fs::Stat, String> {
        let st = rustix::fs::fstat(fd).map_err(|e| format!("{what}: {e}"))?;
        if FileType::from_raw_mode(st.st_mode) != kind {
            return Err(format!("{what}: not a {kind:?}"));
        }
        if st.st_uid != self.owner || st.st_mode & 0o022 != 0 {
            return Err(format!(
                "{what}: owner {} mode {:o}, not the owner's and read-only to others",
                st.st_uid,
                st.st_mode & 0o7777
            ));
        }
        Ok(st)
    }

    /// The regular file at the plain relative `path` beneath `dir`, at most `max` bytes; `Ok(None)` when absent.
    fn read_beneath(&self, dir: &OwnedFd, path: &str, max: u64) -> Result<Option<Vec<u8>>, String> {
        let Some(file) = self.open_beneath(dir, path)? else {
            return Ok(None);
        };
        let st = self.check(&file, path, FileType::RegularFile)?;
        if u64::try_from(st.st_size).map_or(true, |n| n > max) {
            return Err(format!("{path}: larger than {max} bytes"));
        }
        let mut bytes = Vec::new();
        File::from(file)
            .take(max.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| format!("{path}: {e}"))?;
        if u64::try_from(bytes.len()).map_or(true, |n| n > max) {
            return Err(format!("{path}: larger than {max} bytes"));
        }
        Ok(Some(bytes))
    }

    /// The file at `path` beneath `dir`, every directory on the way checked; `Ok(None)` when it is absent.
    fn open_beneath(&self, dir: &OwnedFd, path: &str) -> Result<Option<OwnedFd>, String> {
        let parts: Vec<&str> = path.split('/').collect();
        if parts
            .iter()
            .any(|c| c.is_empty() || *c == "." || *c == ".." || c.contains('\0'))
        {
            return Err(format!("{path}: not a plain relative path"));
        }
        let Some((name, dirs)) = parts.split_last() else {
            return Err(format!("{path}: empty"));
        };
        let mut owned: Option<OwnedFd> = None;
        for c in dirs {
            let next = self.open_dir(owned.as_ref().unwrap_or(dir), c)?;
            match next {
                Some(d) => owned = Some(d),
                None => return Ok(None),
            }
        }
        let parent = owned.as_ref().unwrap_or(dir);
        match rustix::fs::openat(
            parent.as_fd(),
            *name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(f) => Ok(Some(f)),
            Err(rustix::io::Errno::NOENT) => Ok(None),
            Err(e) => Err(format!("{path}: {e}")),
        }
    }

    /// The plugin release in `dir` (module doc), its manifest already absent-checked by the caller.
    fn read_plugin(
        &self,
        dir: &OwnedFd,
        hex: &str,
        release: [u8; 32],
    ) -> Result<PluginRelease, Refusal> {
        let manifest = self
            .read_beneath(dir, MANIFEST, MAX_MANIFEST_BYTES)
            .map_err(Refusal::Unavailable)?
            .ok_or(Refusal::Missing("the release has no manifest.json"))?;
        // Rule (SEAM-19 ruling B2): the manifest is the pinned release's only when its bytes hash to the pin
        if sha256(&manifest) != release {
            return Err(Refusal::Unavailable(
                "manifest.json is not the pinned release (its SHA-256 differs)".into(),
            ));
        }
        let m: Value = serde_json::from_slice(&manifest)
            .map_err(|e| Refusal::Unavailable(format!("manifest.json: {e}")))?;
        let bad = |s: &str| Refusal::Unavailable(format!("manifest.json: {s}"));
        if m["artifact_kind"] != "plugin" {
            return Err(bad("not a plugin release"));
        }
        let entry = m["extension"]["hosting"]["entry"]
            .as_str()
            .ok_or_else(|| bad("no extension.hosting.entry"))?;
        let path = m["entrypoints"]
            .as_array()
            .and_then(|es| {
                es.iter()
                    .find(|e| e["name"] == entry)
                    .and_then(|e| e["path"].as_str())
            })
            .ok_or_else(|| bad("hosting.entry names no entrypoint"))?;
        if !path.starts_with("bin/") {
            return Err(bad("the worker entrypoint is not under bin/"));
        }
        let listed = |p: &str| -> Result<(&Value, [u8; 32]), Refusal> {
            let f = m["files"]
                .as_array()
                .and_then(|fs| fs.iter().find(|f| f["path"] == p))
                .ok_or_else(|| bad("a referenced file is not in files[]"))?;
            let d = f["sha256"]
                .as_str()
                .and_then(hex32)
                .ok_or_else(|| bad("a files[] sha256 is not 64 lower-case hex"))?;
            Ok((f, d))
        };
        let (f, file_digest) = listed(path)?;
        if f["mode"] != "0555" {
            return Err(bad("the worker entrypoint is not 0555"));
        }
        // the entrypoint must be in place under the same rule; its bytes are hashed on the descriptor that is sent
        let exe = self
            .open_beneath(dir, path)
            .map_err(Refusal::Unavailable)?
            .ok_or_else(|| bad("the worker entrypoint is missing from the tree"))?;
        self.check(&exe, path, FileType::RegularFile)
            .map_err(Refusal::Unavailable)?;
        let dpath = m["config"]["descriptor_path"]
            .as_str()
            .ok_or_else(|| bad("no config.descriptor_path"))?;
        let schema_digest = m["config"]["schema_sha256"]
            .as_str()
            .and_then(hex32)
            .ok_or_else(|| bad("config.schema_sha256 is not 64 lower-case hex"))?;
        let (_, ddigest) = listed(dpath)?;
        let descriptor = self
            .read_beneath(dir, dpath, MAX_DESCRIPTOR_BYTES)
            .map_err(Refusal::Unavailable)?
            .ok_or_else(|| bad("the descriptor is missing from the tree"))?;
        if sha256(&descriptor) != ddigest {
            return Err(bad("the descriptor is not its files[] entry"));
        }
        let capabilities = match &m["extension"]["capabilities"] {
            Value::Null => Vec::new(),
            Value::Array(cs) => cs
                .iter()
                .map(|c| c["name"].as_str().map(str::to_owned))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| bad("an extension.capabilities[] entry has no string name"))?,
            _ => return Err(bad("extension.capabilities is not an array")),
        };
        let mut exe_path = self.root();
        exe_path.push(hex);
        exe_path.push(path);
        // (S4.23 task 5) the declared capabilities: absent is none; a malformed list refuses the tree, never "none"
        let capabilities = match &m["extension"]["capabilities"] {
            Value::Null => Vec::new(),
            Value::Array(cs) => cs
                .iter()
                .map(|c| c["name"].as_str().map(str::to_owned))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| bad("an extension.capabilities[] entry has no name"))?,
            _ => return Err(bad("extension.capabilities is not a list")),
        };
        Ok(PluginRelease {
            release,
            exe: PinnedExecutable::of_release(exe_path, file_digest, release),
            descriptor,
            schema_digest,
            capabilities,
        })
    }
}

/// Why a release is refused (module doc).
enum Refusal {
    Missing(&'static str),
    Unavailable(String),
}

impl ReleaseStore for ReleaseTree {
    fn plugin(&self, release: &[u8; 32]) -> Result<PluginRelease, ErrorCode> {
        let hex = hex(release);
        let read = match self.release_dir(&hex) {
            Ok(Some(dir)) => self.read_plugin(&dir, &hex, *release),
            Ok(None) => Err(Refusal::Missing("no release tree")),
            Err(e) => Err(Refusal::Unavailable(e)),
        };
        read.map_err(|r| match r {
            Refusal::Missing(why) => {
                tracing::info!(release = %hex, reason = why, "releases: the release is not staged on this node");
                ext::EXT_PROVIDER_MISSING
            }
            Refusal::Unavailable(why) => {
                tracing::warn!(release = %hex, reason = %why, "releases: the release's tree is refused");
                ext::EXT_PROVIDER_UNAVAILABLE
            }
        })
    }
}

/// SHA-256 of `bytes`.
pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// `d` as 64 lower-case hex digits.
pub(crate) fn hex(d: &[u8; 32]) -> String {
    use std::fmt::Write;
    d.iter().fold(String::with_capacity(64), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// 64 lower-case hex digits as 32 bytes.
fn hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
pub(crate) mod tests;
