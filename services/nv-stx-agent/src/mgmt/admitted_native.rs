//! The admitted native-shim document the agent writes for nv-stx-storage at each storage launch (S4.13 slice 2; the
//! SEAM-19 owner's ruling R34 (2) of nv-stx3 and the SEAM-16 owner's ruling R-S413-2b of nv-stx6, 16 November 2026;
//! the document is `nv_stx_config::admitted_native`).
//!
//! - **When.** In [`super::storage_launch::StorageLauncher::launch`], after the role's configuration is installed and
//!   before the launch is queued: the document always describes the configuration the launched storage reads.
//! - **Selector.** Read from storage's own effective configuration (`services/storage/current.json`, the file storage
//!   reads as `--config`): its generation and its `values.accelerators.shim_release`. No configuration, or no
//!   selector: no document (an existing one is removed), and nothing is logged as missing.
//! - **Derivation, journal only.** The selected digest's served `0x8030` record (eligible under the node's mode now)
//!   of kind `native-dependency`, a succeeded service upgrade that installed it, and its kept manifest
//!   (`PackageHost::installed_native`); then `nv_stx_package::admitted_native::resolve` against the native-dependency
//!   store (`releases/native-deps`): name `nvidia-shim`, both listed files, the signature from the record's status,
//!   the canonical path inside the release directory.
//! - **RDMA claims** (S4.13 task 5). With the node's ownership registry ([`NativeAdmission::rdma`]), the document's
//!   `rdma_claims` are the functions nv-stx may `Use` at this launch (`crate::rdma_ownership::ClaimSource::claims`);
//!   none, or no registry, writes no member.
//! - **Unresolved.** Any of those missing: the document is removed and one `tracing::warn!` names what is missing.
//!   Never a partial file.
//! - **Write.** `.admitted-native.json.tmp` created new 0440, written, `fsync`ed, renamed over
//!   `admitted-native.json`, then the directory `fsync`ed (R-S413-2b condition 6). Its owner is the agent's account,
//!   its group the directory's setgid group (`nvstx-storage`; packaging creates `services/storage` `2750
//!   nvstx-agent:nvstx-storage`), as `effective_file::install` leaves the role's configuration: storage can read it
//!   and never write it. No chown here (SEAM-19 §3.5).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;

use nv_stx_config::admitted_native::{self as an, AdmittedNative, FILE_NAME, Sha256Text};
use nv_stx_config::effective::{EffectiveConfig, MAX_FILE_BYTES};
use nv_stx_types::ArtifactDigest;

use super::package::PackageHost;

/// The storage role's directory name under `services/` and its configuration's role.
const STORAGE: &str = "storage";
/// The document's mode: the agent and the role's group read it; nobody writes it.
const MODE: u32 = 0o440;

/// What one launch's step did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// No selector: no document.
    NotSelected,
    /// The selected release resolved: the document is written for this configuration generation.
    Written { generation: u64 },
    /// A selector whose release did not resolve: no document (the text names what is missing).
    Unresolved(String),
}

/// The writer (module docs).
#[derive(Clone)]
pub(crate) struct NativeAdmission {
    /// The packages store (the journal's records and the kept manifests); `None` resolves nothing.
    pub(crate) packages: Option<Arc<PackageHost>>,
    /// The parent of the role directories (`/var/lib/nv-stx/services` on a card).
    pub(crate) services_root: PathBuf,
    /// The native-dependency store the helper installs into (`/var/lib/nv-stx/releases/native-deps` on a card).
    pub(crate) native_deps_root: PathBuf,
    /// The ownership registry the RDMA claims come from; `None` claims nothing.
    pub(crate) rdma: Option<crate::rdma_ownership::ClaimSource>,
}

impl NativeAdmission {
    /// The storage role's directory.
    fn dir(&self) -> PathBuf {
        self.services_root.join(STORAGE)
    }

    /// The step at one storage launch (module docs).
    pub(crate) fn at_launch(&self) -> Outcome {
        let dir = self.dir();
        let selection = match selection(&dir) {
            Ok(s) => s,
            Err(why) => {
                // storage's configuration is unreadable: storage itself refuses it at start; no document either way
                remove(&dir);
                tracing::warn!(reason = %why, "admitted-native: storage's configuration is unreadable; no shim document");
                return Outcome::Unresolved(why);
            }
        };
        let Some((generation, selected)) = selection else {
            remove(&dir);
            return Outcome::NotSelected;
        };
        match self.resolve(generation, &selected) {
            Ok(doc) => match doc.encode().map_err(|e| e.to_string()).and_then(|b| {
                write(&dir, &b).map_err(|e| format!("{}: {e}", dir.join(FILE_NAME).display()))
            }) {
                Ok(()) => {
                    tracing::info!(release = %selected, f.config_generation = generation,
                        "admitted-native: the selected shim release's document is written for storage");
                    Outcome::Written { generation }
                }
                Err(why) => self.unresolved(&dir, &selected, generation, why),
            },
            Err(why) => self.unresolved(&dir, &selected, generation, why),
        }
    }

    /// CP-012 PR 3 (the SEAM-19 owner's ruling P3): the agent's own keys in storage's configuration for the storage
    /// release `release`: `ec_provider` from its pinned `cp-012-ec` native-dependency, the library's canonical path in
    /// the native-dependency store and its FILE digest from the kept manifest (never the pin's artifact digest,
    /// condition 3); none when the release pins none. Without a packages store, or for a release no `0x8030` record
    /// ever named (an adopted release laid out without staging, which has no manifest to read; warned), no pin can be
    /// read and none is rendered.
    ///
    /// # Errors
    /// A pin that does not resolve, or a staged release whose kept manifest is missing or unreadable (the XO's ruling on
    /// 3b's M1); the text names what is missing: the launch is refused, fail closed.
    pub(crate) fn storage_agent_values(
        &self,
        release: &ArtifactDigest,
    ) -> Result<serde_json::Map<String, serde_json::Value>, String> {
        use nv_stx_package::admitted_native::{
            EC_PROVIDER_LIBRARY, EC_PROVIDER_NAME, resolve_library,
        };
        let mut out = serde_json::Map::new();
        let Some(p) = self.packages.as_ref() else {
            return Ok(out);
        };
        let Some(deps) = p.kept_dependencies(release) else {
            if p.ever_staged(release) {
                return Err(format!(
                    "the storage release {release} was staged but its kept manifest is missing or unreadable: its \
                     pinned native dependencies cannot be read"
                ));
            }
            // the XO's wording (23 Nov), findable by grep: the release and "no kept manifest: EC provider not pinned"
            tracing::warn!(release = %release,
                "ec provider: storage release {release}: no kept manifest: EC provider not pinned (never staged, \
                 adopted)");
            return Ok(out);
        };
        let Some(dep) = deps.iter().find(|d| {
            d.artifact_kind == nv_stx_types::ArtifactKind::NativeDependency
                && d.name == EC_PROVIDER_NAME
        }) else {
            return Ok(out);
        };
        let pinned = ArtifactDigest::from_str(&dep.artifact_digest).map_err(|_| {
            format!("the storage release pins {EC_PROVIDER_NAME} by a digest that does not parse")
        })?;
        let (record, manifest) = p
            .installed_native(&pinned)
            .map_err(|w| format!("the pinned {EC_PROVIDER_NAME} {pinned} does not resolve: {w}"))?;
        let lib = resolve_library(
            &record,
            &manifest,
            &self.native_deps_root,
            EC_PROVIDER_NAME,
            EC_PROVIDER_LIBRARY,
        )
        .map_err(|r| format!("the pinned {EC_PROVIDER_NAME} {pinned} does not resolve: {r}"))?;
        let sha256: String = lib.sha256.iter().map(|b| format!("{b:02x}")).collect();
        tracing::info!(release = %release, pinned = %pinned, library = %lib.path, sha256 = %sha256,
            "ec provider: storage's ec_provider is the release's pinned native dependency");
        out.insert(
            crate::mgmt::desired_config::EC_PROVIDER_KEY.to_owned(),
            serde_json::json!({ "library": lib.path, "sha256": sha256 }),
        );
        Ok(out)
    }

    fn unresolved(
        &self,
        dir: &Path,
        selected: &ArtifactDigest,
        generation: u64,
        why: String,
    ) -> Outcome {
        remove(dir);
        tracing::warn!(release = %selected, f.config_generation = generation, missing = %why,
            "admitted-native: the selected shim release did not resolve; no document is written and storage's \
             accelerator report will be unavailable");
        Outcome::Unresolved(why)
    }

    /// The document for `selected` under configuration `generation`, from the journal and the installed tree.
    fn resolve(
        &self,
        generation: u64,
        selected: &ArtifactDigest,
    ) -> Result<AdmittedNative, String> {
        let p = self
            .packages
            .as_ref()
            .ok_or_else(|| "the packages store is not open".to_owned())?;
        let (record, manifest) = p.installed_native(selected).map_err(str::to_owned)?;
        let shim =
            nv_stx_package::admitted_native::resolve(&record, &manifest, &self.native_deps_root)
                .map_err(|r| r.to_string())?;
        let claims = self
            .rdma
            .as_ref()
            .map(crate::rdma_ownership::ClaimSource::claims)
            .unwrap_or_default();
        Ok(AdmittedNative::new(Sha256Text(selected.0), generation, shim).with_rdma_claims(&claims))
    }
}

/// Storage's configuration generation and selected shim release, from `dir/current.json` (the file storage reads):
/// `Ok(None)` without a configuration or without a selector.
///
/// # Errors
/// A configuration that cannot be read or parsed, or a selector that is not an artifact digest's text.
fn selection(dir: &Path) -> Result<Option<(u64, ArtifactDigest)>, String> {
    let current = dir.join(nv_stx_runtime::effective_file::CURRENT);
    if fs::symlink_metadata(&current).is_err() {
        return Ok(None);
    }
    let path = nv_stx_runtime::effective_file::resolve_config(&current)
        .map_err(|e| format!("{}: {e}", current.display()))?;
    let mut bytes = Vec::new();
    File::open(&path)
        .and_then(|f| {
            f.take(
                u64::try_from(MAX_FILE_BYTES)
                    .unwrap_or(u64::MAX)
                    .saturating_add(1),
            )
            .read_to_end(&mut bytes)
        })
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let eff = EffectiveConfig::<serde_json::Value>::parse(&bytes, STORAGE)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let Some(sel) = eff
        .values
        .get("accelerators")
        .and_then(|a| a.get("shim_release"))
    else {
        return Ok(None);
    };
    let text = sel
        .as_str()
        .ok_or_else(|| format!("{} is not a string", an::SELECTOR_KEY))?;
    let digest = ArtifactDigest::from_str(text)
        .map_err(|_| format!("{} is not an artifact digest", an::SELECTOR_KEY))?;
    Ok(Some((eff.generation, digest)))
}

/// Removes the document, if any (and a leftover temporary name).
fn remove(dir: &Path) {
    for name in [FILE_NAME.to_owned(), tmp_name()] {
        match fs::remove_file(dir.join(&name)) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => tracing::warn!(error = %e, f.path = %dir.join(&name).display(),
                "admitted-native: the document could not be removed; storage refuses it unless it matches the launch"),
        }
    }
}

fn tmp_name() -> String {
    format!(".{FILE_NAME}.tmp")
}

/// Writes `bytes` as the document in `dir` (module docs, "Write").
fn write(dir: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = dir.join(tmp_name());
    match fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(MODE)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(&tmp)?;
    // never left to the umask
    f.set_permissions(fs::Permissions::from_mode(MODE))?;
    let done = f.write_all(bytes).and_then(|()| f.sync_all());
    drop(f);
    if let Err(e) = done.and_then(|()| fs::rename(&tmp, dir.join(FILE_NAME))) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    File::open(dir)?.sync_all()
}
