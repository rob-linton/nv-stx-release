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
//! **Withdrawn releases** (the SEAM-19 ruling of 20 November 2026, nv-stx3, (ii) with amendment A; the SEAM-16 owner
//! agrees): removing the last live plugin installation of a release makes the helper write the marker
//! `releases-withdrawn/<hex>`, a sibling of `releases/` under the same state directory. An entry there of ANY type
//! (file, directory, symlink, anything else), or any error other than `ENOENT` while looking for it, refuses the
//! release `EXT_PROVIDER_UNAVAILABLE` with one `warn` line, fail closed ([`ReleaseStore::refuse_withdrawn`]). The
//! state directory is walked from the anchor once, with the same rules as a release (no symlink, root-owned, not
//! group- or other-writable), and `releases-withdrawn/` beneath it once it exists; both descriptors are held for the
//! process's life ([`ReleaseTree::system`] opens them at storage start; a `releases-withdrawn/` created later is
//! opened on the first check that finds it). Each check is then one `fstatat` of `<hex>` beneath the held directory
//! with `AT_SYMLINK_NOFOLLOW` (a symlink marker is seen, never followed), the name formatted into a stack buffer: no
//! path walk from `/`, no hashing, no allocation. [`ReleaseStore::plugin`] checks it first, so tenant-installation
//! create and binding create (`scc_metadata::installed_release`) and a worker launch refuse a withdrawn release; the
//! resolver checks it on every dispatch, before a warm worker is reused (`exec::resolver`).
//!
//! The manifest is read as JSON for the few fields used here; storage does not re-run SEAM-19 verification (the agent
//! did, before the helper installed the bytes the digest binds).

use std::ffi::CStr;
use std::fs::File;
use std::io::Read;
use std::os::fd::{AsFd, OwnedFd};
use std::path::PathBuf;
use std::sync::OnceLock;

use nv_stx_errors::{ErrorCode, ext};
use nv_stx_extension::sandbox::unit_launch::PinnedExecutable;
use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use serde_json::Value;

/// The state directory that holds `releases/` and `releases-withdrawn/` (SEAM-19 §3.9).
pub(crate) const STATE_DIR: &str = "/var/lib/nv-stx";
/// The installed release trees beneath [`STATE_DIR`] (SEAM-19 §3.9).
pub(crate) const RELEASES: &str = "releases";
/// The withdrawal markers' directory beneath [`STATE_DIR`], beside [`RELEASES`] (SEAM-19 ruling of 20 November 2026,
/// amendment A).
pub(crate) const WITHDRAWN_DIR: &str = "releases-withdrawn";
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
    /// As above; never a pass. A withdrawn release is `EXT_PROVIDER_UNAVAILABLE` ([`Self::refuse_withdrawn`]).
    fn plugin(&self, release: &[u8; 32]) -> Result<PluginRelease, ErrorCode>;

    /// `Ok(())` when the release `release` is not withdrawn on this node (module doc, "Withdrawn releases"): its
    /// marker is absent. Cheap enough for every dispatch: one `fstatat` beneath a held descriptor, no allocation.
    ///
    /// # Errors
    /// `EXT_PROVIDER_UNAVAILABLE`, with one `warn` line, when a marker of any type exists or the check fails other
    /// than with `ENOENT` (fail closed).
    fn refuse_withdrawn(&self, release: &[u8; 32]) -> Result<(), ErrorCode>;
}

/// The node's release trees (module doc).
pub(crate) struct ReleaseTree {
    /// The trust anchor: the directory the walk starts at (`/` on a node).
    anchor: PathBuf,
    /// The directories below the anchor down to the state directory, which holds the release trees' directory and
    /// [`WITHDRAWN_DIR`].
    below: Vec<String>,
    /// The directories below the state directory down to the release trees (`releases` on a node).
    releases: Vec<String>,
    /// The owner every directory and file must have: root on a node.
    owner: u32,
    /// The state directory, walked from the anchor once and held (module doc, "Withdrawn releases").
    state: OnceLock<OwnedFd>,
    /// [`WITHDRAWN_DIR`] beneath the state directory, opened once it exists and held.
    withdrawn: OnceLock<OwnedFd>,
}

impl ReleaseTree {
    /// The node's trees: `/var/lib/nv-stx/releases`, root-owned from `/` down, and the withdrawal markers beside them
    /// in `/var/lib/nv-stx/releases-withdrawn`. Called once, at storage start, which opens and holds the state
    /// directory and `releases-withdrawn/` (when they exist), so a dispatch's check walks nothing.
    pub(crate) fn system() -> Self {
        let tree = ReleaseTree {
            anchor: PathBuf::from("/"),
            below: STATE_DIR
                .split('/')
                .filter(|c| !c.is_empty())
                .map(str::to_owned)
                .collect(),
            releases: vec![RELEASES.to_owned()],
            owner: 0,
            state: OnceLock::new(),
            withdrawn: OnceLock::new(),
        };
        match tree.withdrawn_dir() {
            Ok(held) => tracing::info!(
                f.withdrawn_dir_held = held.is_some(),
                "releases: the withdrawal markers' directory is checked on every dispatch"
            ),
            // not fatal here: every check finds it again, and refuses while it cannot be read (fail closed)
            Err(why) => tracing::warn!(
                reason = %why,
                "releases: the withdrawal markers' directory cannot be opened at start; every release is refused until it can"
            ),
        }
        tree
    }

    /// (s39cp8, bed only) The bed's trees: the node's layout under the bed's state directory `state` (`releases/`,
    /// `releases-withdrawn/`), owned by the bed's uid `owner`, read by every rule above unchanged (no symlink, nothing
    /// group- or other-writable, the `0555` entrypoint, each `files[]` digest, the manifest digest naming its
    /// directory); only the owner differs, and nothing above `state` is checked. A bed has no `nv-stx-helper`, so a kit
    /// stages the tree.
    #[cfg(all(
        feature = "dev-failpoints",
        feature = "dev-worker",
        feature = "dev-gate",
        feature = "bed-config-source"
    ))]
    pub(crate) fn bed(state: &std::path::Path, owner: u32) -> Self {
        ReleaseTree {
            anchor: state.to_path_buf(),
            below: Vec::new(),
            releases: vec![RELEASES.to_owned()],
            owner,
            state: OnceLock::new(),
            withdrawn: OnceLock::new(),
        }
    }

    /// Trees directly under `dir`, owned by `owner`, with the withdrawal markers in `dir/releases-withdrawn` (tests:
    /// a scratch directory, the test's own uid; nothing above `dir` is checked). [`Self::at_state`] is the node's
    /// layout.
    #[cfg(test)]
    pub(crate) fn at(dir: &std::path::Path, owner: u32) -> Self {
        ReleaseTree {
            anchor: dir.to_path_buf(),
            below: Vec::new(),
            releases: Vec::new(),
            owner,
            state: OnceLock::new(),
            withdrawn: OnceLock::new(),
        }
    }

    /// The node's layout under the scratch state directory `state`: trees in `state/releases`, markers in
    /// `state/releases-withdrawn` (tests; owned by `owner`, nothing above `state` checked).
    #[cfg(test)]
    pub(crate) fn at_state(state: &std::path::Path, owner: u32) -> Self {
        ReleaseTree {
            releases: vec![RELEASES.to_owned()],
            ..Self::at(state, owner)
        }
    }

    /// The releases directory as a path (where `PinnedExecutable` paths start).
    fn root(&self) -> PathBuf {
        let mut p = self.anchor.clone();
        p.extend(&self.below);
        p.extend(&self.releases);
        p
    }

    /// The anchor, opened with no symlink and checked.
    fn open_anchor(&self) -> Result<OwnedFd, String> {
        let dir = rustix::fs::open(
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
        Ok(dir)
    }

    /// The release's directory, walked from the anchor; `Ok(None)` when `<hex>` is absent.
    fn release_dir(&self, hex: &str) -> Result<Option<OwnedFd>, String> {
        let mut dir = self.open_anchor()?;
        for c in self.below.iter().chain(&self.releases) {
            dir = self
                .open_dir(&dir, c)?
                .ok_or_else(|| format!("{c}: absent"))?;
        }
        self.open_dir(&dir, hex)
    }

    /// The held state directory, walked from the anchor the first time (every component checked as a release's);
    /// `Ok(None)` while a component is absent (then no marker can exist either).
    fn state_dir(&self) -> Result<Option<&OwnedFd>, String> {
        if let Some(d) = self.state.get() {
            return Ok(Some(d));
        }
        let mut dir = self.open_anchor()?;
        for c in &self.below {
            match self.open_dir(&dir, c)? {
                Some(d) => dir = d,
                None => return Ok(None),
            }
        }
        // a racing first check may have set it: either descriptor is the same checked directory
        let _ = self.state.set(dir);
        Ok(self.state.get())
    }

    /// The held [`WITHDRAWN_DIR`]; `Ok(None)` while it is absent. A present entry that is not a directory reached with
    /// no symlink, owned by the owner and not group- or other-writable is an error: every release is then refused.
    fn withdrawn_dir(&self) -> Result<Option<&OwnedFd>, String> {
        if let Some(d) = self.withdrawn.get() {
            return Ok(Some(d));
        }
        let Some(state) = self.state_dir()? else {
            return Ok(None);
        };
        // absent until the first withdrawal: one fstatat beneath the held state directory, nothing opened
        match rustix::fs::statat(state, WITHDRAWN_DIR, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => {}
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(e) => return Err(format!("{WITHDRAWN_DIR}: {e}")),
        }
        let Some(dir) = self.open_dir(state, WITHDRAWN_DIR)? else {
            return Ok(None);
        };
        let _ = self.withdrawn.set(dir);
        Ok(self.withdrawn.get())
    }

    /// The type of the marker of `release`, when one exists (module doc, "Withdrawn releases"): one `fstatat` beneath
    /// the held directory, never following a symlink, the name in a stack buffer. Allocates only on an error.
    fn marker(&self, release: &[u8; 32]) -> Result<Option<FileType>, String> {
        let Some(dir) = self.withdrawn_dir()? else {
            return Ok(None);
        };
        let buf = hex_name(release);
        let name = CStr::from_bytes_with_nul(&buf).map_err(|e| format!("marker name: {e}"))?;
        match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => Ok(Some(FileType::from_raw_mode(st.st_mode))),
            Err(rustix::io::Errno::NOENT) => Ok(None),
            Err(e) => Err(format!("{WITHDRAWN_DIR}/<hex>: {e}")),
        }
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
        // Rule (SEAM-19 ruling of 20 Nov 2026, nv-stx3, (ii)): a withdrawn release is refused before its tree is read,
        // so tenant-installation create, binding create and a worker launch all refuse it
        self.refuse_withdrawn(release)?;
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

    fn refuse_withdrawn(&self, release: &[u8; 32]) -> Result<(), ErrorCode> {
        // Rule (SEAM-19 ruling of 20 Nov 2026, nv-stx3, (ii)): a marker of any type, or any error but ENOENT, refuses
        match self.marker(release) {
            Ok(None) => Ok(()),
            Ok(Some(kind)) => {
                tracing::warn!(
                    f.release = %hex(release),
                    f.marker = ?kind,
                    f.code = "EXT_PROVIDER_UNAVAILABLE",
                    "releases: the release is withdrawn on this node; refused"
                );
                Err(ext::EXT_PROVIDER_UNAVAILABLE)
            }
            Err(why) => {
                tracing::warn!(
                    f.release = %hex(release),
                    f.code = "EXT_PROVIDER_UNAVAILABLE",
                    reason = %why,
                    "releases: whether the release is withdrawn cannot be read; refused"
                );
                Err(ext::EXT_PROVIDER_UNAVAILABLE)
            }
        }
    }
}

/// `d` as 64 lower-case hex digits and a NUL, in a stack buffer (the marker's name, with no allocation).
fn hex_name(d: &[u8; 32]) -> [u8; 65] {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 65];
    for ([hi, lo], b) in out.as_chunks_mut::<2>().0.iter_mut().zip(d) {
        *hi = DIGITS[usize::from(b >> 4)];
        *lo = DIGITS[usize::from(b & 0x0f)];
    }
    out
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
