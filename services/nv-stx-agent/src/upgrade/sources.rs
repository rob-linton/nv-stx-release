//! The card's core-upgrade sources (WP-D1-03 task 1): [`CardSources`], the product's [`PlanSources`] and
//! [`UpgradeSources`], replacing `NoSources` in the agent's packages store (`PackageHost::with_card_sources`).
//!
//! Every source fails closed: an input that is absent, unreadable or malformed gives the failing check (plan) or "no
//! decision" (reconciliation), never a pass. Each plan and each start reads them again ([`PlanInputs`]); nothing is
//! cached across them except the running executable's digest, which is fixed for the process.
//!
//! - **`cpu_bsp_abi`**: the staged core's kept manifest against the platform facts the lifecycle preflight admitted
//!   (the probe and the preset's BOM), through `nv_stx_package::verify::check_target` (SEAM-19 0.32 §3.15 step 5's
//!   target half and step 6, the verifier's own functions), with the installed host's ABIs. A fact the rule reads
//!   that was not probed (empty) fails before it.
//! - **`generations`**: the host journal's `core_generation` (`start::core_generation`, as the HELLO reads it) and the
//!   config generation `GET /v1/system/config` serves: the last applied `0x8081` generation, folded from the same
//!   frames (`mgmt::desired_config::applied_generation`; `NO_DESIRED_GENERATION`, 0, while none is applied).
//! - **`resources`**: the manifest's `total_size_bytes` against free space (`statvfs`) on the filesystem holding the
//!   packages store. Memory and the updater's install copy are not modelled (owed).
//! - **`drain`**: systemd's `ActiveState` of the role slices, through the footprint's `systemctl show` source. All
//!   inactive: no drain is required. A running role fails closed: the agent cannot drain roles yet (owed).
//! - **The loaded digest L**: the SHA-256 of `/proc/self/exe`, hashed once at agent start (bounded), mapped to the one
//!   staged core whose kept manifest gives the `nv-stx-agent` entrypoint that digest. Never a digest a request
//!   supplied; no match, or more than one core, is unknown.
//! - **`updater_active`**: the core updater's step journal (`updater_journal`, SEAM-19 §3.18.3) and
//!   `nv-stx-updater.service`'s state. False only when the journal reads and shows the upgrade settled (no step,
//!   `restart_requested` or `failed`) and the unit is not running.

use std::fs::File;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};

use nv_stx_config::updater_journal::{Step, UpdaterProgress};
use nv_stx_config::upgrade_record::Drain;
use nv_stx_errors::{ErrorCode, dep};
use nv_stx_journal::updater::ReadError;
use nv_stx_mgmt_api::upgrade::Loaded;
use nv_stx_package::verify::{AbiBasis, PlatformFacts, check_target};
use nv_stx_package::{ArtifactManifest, DepCode, DeploymentProfile};
use nv_stx_types::ArtifactKind;
use nv_stx_types::id::OperationId;

use super::reconcile::UpgradeSources;
use super::start::{self, Check, PlanInputs, PlanSources};
use crate::footprint::FootprintSources;
use crate::mgmt::package::staged_manifest;

/// The running executable. A magic link: the kernel resolves it to the mapped inode, never through a path a writer
/// could replace, so it is opened without `O_NOFOLLOW` (which refuses it with `ELOOP`).
pub(crate) const SELF_EXE: &str = "/proc/self/exe";
/// The largest executable hashed; a larger one is unknown.
pub(crate) const MAX_EXE_BYTES: u64 = 256 << 20;
/// The core entrypoint whose file is the agent (SEAM-19 §3.16).
pub(crate) const AGENT_ENTRYPOINT: &str = "nv-stx-agent";
/// The core updater's unit (SEAM-19 §3.18.3).
pub(crate) const UPDATER_UNIT: &str = "nv-stx-updater.service";
/// The slices whose roles a core upgrade would have to drain (SEAM-19 §3.5).
pub(crate) const ROLE_SLICES: [&str; 3] =
    ["nvstx-data.slice", "nvstx-meta.slice", "nvstx-kms.slice"];

/// The SHA-256 of the executable at `path` (production: [`SELF_EXE`]), read once, bounded by [`MAX_EXE_BYTES`];
/// `None` (logged) when it cannot be opened, is not a regular file, is larger or cannot be read.
pub(crate) fn exe_digest(path: &Path) -> Option<[u8; 32]> {
    let read = || -> io::Result<Option<[u8; 32]>> {
        let f = File::open(path)?;
        let meta = f.metadata()?;
        if !meta.is_file() || meta.len() > MAX_EXE_BYTES {
            return Ok(None);
        }
        let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
        let mut r = f.take(MAX_EXE_BYTES.saturating_add(1));
        let mut buf = vec![0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = match r.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
            if total > MAX_EXE_BYTES {
                return Ok(None);
            }
            ctx.update(buf.get(..n).unwrap_or_default());
        }
        Ok(<[u8; 32]>::try_from(ctx.finish().as_ref()).ok())
    };
    match read() {
        Ok(Some(d)) => Some(d),
        Ok(None) => {
            tracing::warn!(f.path = %path.display(), "core upgrade: the running executable is not hashable; the loaded digest is unknown");
            None
        }
        Err(e) => {
            tracing::warn!(f.path = %path.display(), error = %e, "core upgrade: the running executable cannot be read; the loaded digest is unknown");
            None
        }
    }
}

/// The updater journal's progress of `id` from one read: a missing journal is "never wrote a step", any other failure
/// (untrusted, corrupt, I/O) is `None` (logged).
pub(crate) fn journal_progress(
    id: OperationId,
    read: Result<UpdaterProgress, ReadError>,
) -> Option<UpdaterProgress> {
    match read {
        Ok(p) => Some(p),
        Err(ReadError::Io(e)) if e == rustix::io::Errno::NOENT => Some(UpdaterProgress::default()),
        Err(e) => {
            tracing::warn!(f.upgrade_id = %id.to_text(), error = ?e, "core upgrade: the updater journal cannot be read");
            None
        }
    }
}

/// Whether the updater is still working on an upgrade, from its journal progress (`None`: unreadable) and whether its
/// unit runs (`None`: unreadable). An unreadable journal is `None`; an unsettled upgrade is active whatever the unit
/// says; a settled one is the unit's state.
pub(crate) fn updater_active_of(p: Option<&UpdaterProgress>, unit: Option<bool>) -> Option<bool> {
    let settled = matches!(
        p?.last_step,
        None | Some(Step::RestartRequested | Step::Failed)
    );
    if settled { unit } else { Some(true) }
}

/// A unit's `ActiveState`, or `None` when systemd cannot report it.
fn active_state(src: &dyn FootprintSources, unit: &str) -> Option<String> {
    let out = src.systemctl_show(unit, &["ActiveState"]).ok()?;
    out.lines()
        .find_map(|l| l.strip_prefix("ActiveState="))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Whether an `ActiveState` is a unit at work (anything but `inactive` or `failed`).
fn running(state: &str) -> bool {
    !matches!(state, "inactive" | "failed")
}

fn code_of(c: DepCode) -> ErrorCode {
    match c {
        DepCode::TargetMismatch => dep::DEP_TARGET_MISMATCH,
        DepCode::AbiIncompatible => dep::DEP_ABI_INCOMPATIBLE,
        _ => dep::DEP_NOT_READY,
    }
}

fn hex(d: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(64);
    for b in d {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// The card's sources (module doc).
pub(crate) struct CardSources {
    platform: PlatformFacts,
    staged: PathBuf,
    state_fs: PathBuf,
    updater_dir: String,
    exe_sha256: Option<[u8; 32]>,
    systemd: Box<dyn FootprintSources + Send + Sync>,
}

impl CardSources {
    /// The sources over the admitted `platform` facts, the store's `staged` directory (kept manifests), a path on the
    /// state filesystem (`statvfs`), the updater journal's directory, the executable's digest ([`exe_digest`]) and
    /// systemd.
    pub(crate) fn new(
        platform: PlatformFacts,
        staged: PathBuf,
        state_fs: PathBuf,
        updater_dir: &str,
        exe_sha256: Option<[u8; 32]>,
        systemd: Box<dyn FootprintSources + Send + Sync>,
    ) -> Self {
        Self {
            platform,
            staged,
            state_fs,
            updater_dir: updater_dir.to_owned(),
            exe_sha256,
            systemd,
        }
    }

    /// The first fact `check_target` reads that was not probed (an empty value), if any.
    fn unprobed(&self) -> Option<&'static str> {
        let pf = &self.platform;
        let mut facts = vec![
            ("triple", &pf.triple),
            ("kernel", &pf.kernel),
            ("glibc", &pf.glibc),
            ("os", &pf.os),
        ];
        if pf.deployment_profile == DeploymentProfile::Bluefield {
            facts.extend([("bsp", &pf.bsp), ("card", &pf.card)]);
        }
        facts
            .into_iter()
            .find(|(_, v)| v.is_empty())
            .map(|(n, _)| n)
    }
}

impl PlanSources for CardSources {
    fn target_identity(&self, i: &PlanInputs<'_>) -> Check {
        start::manifest_identity(i)
    }
    fn cpu_bsp_abi(&self, i: &PlanInputs<'_>) -> Check {
        if let Some(f) = self.unprobed() {
            return Check::Fail(
                dep::DEP_TARGET_MISMATCH,
                format!("cpu_bsp_abi: the node's {f} fact was not probed"),
            );
        }
        let Some(m) = i.manifest else {
            return Check::Fail(
                dep::DEP_NOT_READY,
                "cpu_bsp_abi: the staged core's kept manifest cannot be read".to_owned(),
            );
        };
        match check_target(m, &self.platform, AbiBasis::InstalledHost) {
            Ok(()) => Check::Pass(format!(
                "target {} and abi match the node's probed facts",
                m.target.triple
            )),
            Err(r) => Check::Fail(code_of(r.code), format!("cpu_bsp_abi: {}", r.detail)),
        }
    }

    fn generations(&self, i: &PlanInputs<'_>) -> Result<(u64, u64), Check> {
        let Some(core) = start::core_generation(i.frames) else {
            return Err(Check::Fail(
                dep::DEP_NOT_READY,
                "generations: a 0x8041 record does not decode".to_owned(),
            ));
        };
        // row 26r3 attempt 5: the applied desired config's generation, never a constant 0 once one is applied
        let config = crate::mgmt::desired_config::applied_generation(i.frames)
            .map_err(|e| Check::Fail(dep::DEP_NOT_READY, format!("generations: {e}")))?;
        Ok((core, config))
    }

    fn resources(&self, i: &PlanInputs<'_>) -> Check {
        let Some(m) = i.manifest else {
            return Check::Fail(
                dep::DEP_NOT_READY,
                "resources: the staged core's kept manifest cannot be read".to_owned(),
            );
        };
        let vfs = match rustix::fs::statvfs(&self.state_fs) {
            Ok(v) => v,
            Err(e) => {
                return Check::Fail(
                    dep::DEP_NOT_READY,
                    format!("resources: statvfs of the state filesystem failed ({e:?})"),
                );
            }
        };
        let free = vfs.f_bavail.saturating_mul(vfs.f_frsize);
        if m.total_size_bytes > free {
            return Check::Fail(
                dep::DEP_PRESET_UNFIT,
                format!(
                    "resources: the staged core needs {} bytes, the state filesystem has {free} free",
                    m.total_size_bytes
                ),
            );
        }
        Check::Pass(format!(
            "{} bytes needed, {free} free on the state filesystem",
            m.total_size_bytes
        ))
    }

    fn drain(&self, _: &PlanInputs<'_>) -> Result<Drain, Check> {
        for slice in ROLE_SLICES {
            match active_state(&*self.systemd, slice) {
                None => {
                    return Err(Check::Fail(
                        dep::DEP_NOT_READY,
                        format!("drain: systemd cannot report {slice}"),
                    ));
                }
                Some(s) if running(&s) => {
                    return Err(Check::Fail(
                        dep::DEP_NOT_READY,
                        format!("drain: {slice} is {s}; the agent cannot drain roles yet"),
                    ));
                }
                Some(_) => {}
            }
        }
        Ok(Drain::NotRequired)
    }
}

impl UpgradeSources for CardSources {
    fn exe_sha256(&self) -> Option<[u8; 32]> {
        self.exe_sha256
    }

    fn loaded(&self) -> Loaded {
        let Some(exe) = self.exe_sha256 else {
            return Loaded::Unknown;
        };
        let want = hex(&exe);
        let dir = match std::fs::read_dir(&self.staged) {
            Ok(d) => d,
            Err(e) => {
                tracing::warn!(error = %e, "core upgrade: the staged cores cannot be listed; the loaded digest is unknown");
                return Loaded::Unknown;
            }
        };
        let mut found: Option<[u8; 32]> = None;
        for e in dir.flatten() {
            let Some(d) = e
                .file_name()
                .to_str()
                .and_then(staged_manifest::digest_of_name)
            else {
                continue;
            };
            // the kept manifest's bytes hash to its digest, or it is skipped
            let Ok(bytes) = staged_manifest::read(&self.staged, &d) else {
                continue;
            };
            let Ok(m) = serde_json::from_slice::<ArtifactManifest>(&bytes) else {
                continue;
            };
            if m.artifact_kind != ArtifactKind::Core {
                continue;
            }
            let Some(ep) = m.entrypoints.iter().find(|e| e.name == AGENT_ENTRYPOINT) else {
                continue;
            };
            if !m
                .files
                .iter()
                .any(|f| f.path == ep.path && f.sha256 == want)
            {
                continue;
            }
            match found {
                Some(prev) if prev != d.0 => {
                    tracing::warn!(
                        "core upgrade: more than one staged core holds the running agent; the loaded digest is unknown"
                    );
                    return Loaded::Unknown;
                }
                _ => found = Some(d.0),
            }
        }
        found.map_or(Loaded::Unknown, Loaded::Known)
    }

    fn updater_active(&self, id: OperationId) -> Option<bool> {
        let unit = active_state(&*self.systemd, UPDATER_UNIT).map(|s| running(&s));
        // owner condition 1 (nv-stx, WP-D1-03 task 1): an ABSENT journal is not a settled one either. Only a journal
        // that reads may say "settled"; a missing one is unknown, counted active (reconcile defers), never false.
        // `read_progress` reads a missing directory or file as the default progress, so absence is checked here
        // (`symlink_metadata`: a link is not followed; the reader itself refuses one as untrusted)
        let file =
            std::path::Path::new(&self.updater_dir).join(nv_stx_journal::updater::JOURNAL_FILE);
        if std::fs::symlink_metadata(&file).is_err() {
            // a running updater unit is known active; otherwise unknown, never "not active"
            return if unit == Some(true) { Some(true) } else { None };
        }
        let read = nv_stx_journal::updater::read_progress(&self.updater_dir, id);
        updater_active_of(journal_progress(id, read).as_ref(), unit)
    }

    fn progress(&self, id: OperationId) -> Option<UpdaterProgress> {
        journal_progress(
            id,
            nv_stx_journal::updater::read_progress(&self.updater_dir, id),
        )
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)] // test module; SEAM-01 §3.11
    use super::*;
    use crate::devmode::tests::tmp;
    use nv_stx_package::sha256;
    use nv_stx_types::ArtifactDigest;
    use serde_json::json;

    /// What the fake systemd reports for every unit.
    #[derive(Clone, Copy)]
    pub(crate) enum Systemd {
        /// `ActiveState=<state>`.
        State(&'static str),
        /// `systemctl show` fails.
        Fails,
    }

    impl FootprintSources for Systemd {
        fn read_file(&self, _: &Path) -> io::Result<String> {
            Err(io::Error::other("not a source here"))
        }
        fn systemctl_show(&self, _: &str, props: &[&str]) -> io::Result<String> {
            assert_eq!(props, ["ActiveState"]);
            match self {
                Systemd::State(s) => Ok(format!("ActiveState={s}\n")),
                Systemd::Fails => Err(io::Error::other("systemctl show exited non-zero")),
            }
        }
        fn dir_apparent_size(&self, _: &Path) -> Result<u64, &'static str> {
            Err("missing")
        }
        fn monotonic_ms(&self) -> Option<u64> {
            None
        }
        fn wall_unix_millis(&self) -> Option<u64> {
            None
        }
        fn path_exists(&self, _: &Path) -> bool {
            false
        }
    }

    /// The BF3 card facts the agent's preflight admits (as `mgmt::package` tests' `card_facts`).
    pub(crate) fn card_facts() -> PlatformFacts {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        PlatformFacts {
            deployment_profile: DeploymentProfile::Bluefield,
            host_class: None,
            triple: "aarch64-unknown-linux-gnu".to_owned(),
            cpu_features: s(&["aes", "crc", "lse", "neon", "sha2"]),
            glibc: "2.39".to_owned(),
            kernel: "6.8".to_owned(),
            os: "ubuntu-24.04".to_owned(),
            bsp: "BF-BSP-4.16.0".to_owned(),
            doca: Some("3.5.0".to_owned()),
            card: "bf3-b3220".to_owned(),
            installed_abis: crate::lifecycle::facts::installed_host_abis(),
            installed_dependencies: Vec::new(),
            vendor_linked_dependencies: Vec::new(),
        }
    }

    /// The card's sources over the given facts, directories and systemd, with no executable digest and the updater
    /// journal in `<staged>/../updater` (absent unless a test writes it).
    pub(crate) fn card_sources(
        platform: PlatformFacts,
        staged: PathBuf,
        state_fs: PathBuf,
        systemd: Systemd,
    ) -> CardSources {
        let updater = staged
            .parent()
            .unwrap()
            .join("updater")
            .to_str()
            .unwrap()
            .to_owned();
        CardSources::new(
            platform,
            staged,
            state_fs,
            &updater,
            None,
            Box::new(systemd),
        )
    }

    /// A core manifest (the helper's core-update test shape) for `triple`, whose `nv-stx-agent` file has SHA-256
    /// `agent_sha` (hex) and whose `total_size_bytes` is `total`.
    pub(crate) fn core_manifest(triple: &str, agent_sha: &str, total: u64) -> Vec<u8> {
        const BINS: [&str; 3] = ["nv-stx-agent", "nv-stx-helper", "nv-stxctl"];
        let files: Vec<_> = BINS
            .iter()
            .map(|n| {
                let sha = if *n == "nv-stx-agent" { agent_sha.to_owned() } else { "ab".repeat(32) };
                json!({"path": format!("bin/{n}"), "size": 1, "sha256": sha, "mode": "0555", "encoding": "none"})
            })
            .collect();
        let entrypoints: Vec<_> = BINS
            .iter()
            .map(|n| {
                let kind = if *n == "nv-stx-agent" {
                    "service"
                } else {
                    "tool"
                };
                json!({"name": n, "path": format!("bin/{n}"), "kind": kind})
            })
            .collect();
        serde_json::to_vec(&json!({
            "schema": "nv-stx.artifact.v1", "artifact_kind": "core", "name": "nv-stx-core", "version": "0.1.0",
            "release_id": "nv-stx-core-0.1.0", "publisher": {"id": "nv-stx", "display": "nv-stx"},
            "execution_class": "core",
            "target": {"triple": triple, "cpu_features": ["neon"], "glibc_max": "2.35", "kernel_min": "5.15",
                       "os": ["ubuntu-24.04"], "bsp": ["BF-BSP-4.16.0"], "cards": ["bf3-b3220"]},
            "abi": {},
            "entrypoints": entrypoints,
            "files": files, "dependencies": [], "privileges": {},
            "resources": {"memory_bytes": 1, "memlock_bytes": 0, "cpu_milli": 1, "hugepages_2m": 0, "disk_bytes": 0},
            "build": {"source_revision": "0".repeat(40), "source_tree_sha256": "11".repeat(32),
                      "lockfile_sha256": "22".repeat(32), "toolchain_rustc": "rustc 1.98.1", "records": []},
            "config": {"descriptor_path": "share/config.json", "schema_sha256": "33".repeat(32)},
            "sbom": {"path": "share/sbom.json", "format": "cyclonedx-json"},
            "license": {"spdx": "LicenseRef-test", "redistribution": false},
            "development_only": false, "security_version": 1, "total_size_bytes": total
        }))
        .unwrap()
    }

    fn parsed(bytes: &[u8]) -> ArtifactManifest {
        serde_json::from_slice(bytes).unwrap()
    }

    fn inputs<'a>(m: Option<&'a ArtifactManifest>) -> PlanInputs<'a> {
        PlanInputs {
            frames: &[],
            manifest: m,
        }
    }

    fn fails(c: &Check) -> Option<ErrorCode> {
        match c {
            Check::Fail(code, _) => Some(*code),
            Check::Pass(_) => None,
        }
    }

    /// `cpu_bsp_abi`. ALLOW: a core targeting the card's triple, BSP, OS, card and glibc passes. DENY: another triple,
    /// another BSP, an unprobed kernel fact, an unparsable node glibc and no kept manifest fail.
    #[test]
    fn cpu_bsp_abi_reads_the_manifest_against_the_probed_facts() {
        let d = tmp("src-target");
        let s = |pf| {
            card_sources(
                pf,
                d.0.join("staged"),
                d.0.clone(),
                Systemd::State("inactive"),
            )
        };
        let m = parsed(&core_manifest(
            "aarch64-unknown-linux-gnu",
            &"00".repeat(32),
            0,
        ));
        assert_eq!(fails(&s(card_facts()).cpu_bsp_abi(&inputs(Some(&m)))), None);
        // DENY
        let x86 = parsed(&core_manifest(
            "x86_64-unknown-linux-gnu",
            &"00".repeat(32),
            0,
        ));
        assert_eq!(
            fails(&s(card_facts()).cpu_bsp_abi(&inputs(Some(&x86)))),
            Some(dep::DEP_TARGET_MISMATCH)
        );
        let mut other_bsp = card_facts();
        other_bsp.bsp = "BF-BSP-4.17.0".to_owned();
        assert_eq!(
            fails(&s(other_bsp).cpu_bsp_abi(&inputs(Some(&m)))),
            Some(dep::DEP_TARGET_MISMATCH)
        );
        let mut unprobed = card_facts();
        unprobed.kernel = String::new();
        assert_eq!(
            fails(&s(unprobed).cpu_bsp_abi(&inputs(Some(&m)))),
            Some(dep::DEP_TARGET_MISMATCH)
        );
        let mut garbled = card_facts();
        garbled.glibc = "2.39ubuntu".to_owned();
        assert_eq!(
            fails(&s(garbled).cpu_bsp_abi(&inputs(Some(&m)))),
            Some(dep::DEP_TARGET_MISMATCH)
        );
        assert_eq!(
            fails(&s(card_facts()).cpu_bsp_abi(&inputs(None))),
            Some(dep::DEP_NOT_READY)
        );
    }

    /// `generations`. ALLOW: no core upgrade completed and no desired config is (0, 0). DENY: an undecodable `0x8041`
    /// frame fails.
    #[test]
    fn generations_read_the_journal_and_fail_on_a_damaged_record() {
        let d = tmp("src-gen");
        let s = card_sources(
            card_facts(),
            d.0.join("staged"),
            d.0.clone(),
            Systemd::Fails,
        );
        assert_eq!(s.generations(&inputs(None)), Ok((0, 0)));
        let bad = nv_stx_journal::frame::Frame {
            seq: 1,
            record_type: nv_stx_config::upgrade_record::RECORD_TYPE,
            payload_version: nv_stx_config::upgrade_record::PAYLOAD_VERSION,
            payload: vec![0xff],
            flags: 0,
        };
        let frames = [bad];
        let i = PlanInputs {
            frames: &frames,
            manifest: None,
        };
        assert!(matches!(s.generations(&i), Err(Check::Fail(c, _)) if c == dep::DEP_NOT_READY));
    }

    /// `generations` on a node with an applied desired config (row 26r3 attempt 5: fsp01-bf3 at config generation 5
    /// since row 55zp, every console plan refused `ERR_REVISION_CONFLICT`): the node's config generation is its last
    /// applied `0x8081` generation, the one `GET /v1/system/config` serves. ALLOW: a plan expecting (0, 5). DENY: one
    /// expecting config 0 or 6; a damaged `0x8081` history (a repeated generation) fails closed.
    #[test]
    fn generations_read_the_applied_desired_config_generation() {
        use nv_stx_config::desired_config as cfg;
        let d = tmp("src-gen-cfg");
        let s = card_sources(
            card_facts(),
            d.0.join("staged"),
            d.0.clone(),
            Systemd::Fails,
        );
        let applied = |seq, generation| nv_stx_journal::frame::Frame {
            seq,
            record_type: cfg::RECORD_TYPE,
            payload_version: cfg::PAYLOAD_VERSION,
            flags: 0,
            payload: cfg::encode(&cfg::DesiredRecord {
                document: br#"{"services":[]}"#.to_vec(),
                generation,
                issuer_principal: [0x70, 0x72, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x07],
            })
            .unwrap(),
        };
        let frames = [applied(1, 4), applied(2, 5)];
        let i = PlanInputs {
            frames: &frames,
            manifest: None,
        };
        assert_eq!(s.generations(&i), Ok((0, 5)));
        assert_eq!(start::generations_match(0, 5, &s, &i), Ok(()));
        for config in [0, 6] {
            assert_eq!(
                start::generations_match(0, config, &s, &i),
                Err(nv_stx_errors::err::ERR_REVISION_CONFLICT),
                "expected config {config}"
            );
        }
        let damaged = [applied(1, 5), applied(2, 5)];
        let i = PlanInputs {
            frames: &damaged,
            manifest: None,
        };
        assert!(matches!(s.generations(&i), Err(Check::Fail(c, _)) if c == dep::DEP_NOT_READY));
    }

    /// `resources`. ALLOW: a core that fits the state filesystem's free space passes. DENY: one larger than any
    /// filesystem, a state path `statvfs` cannot read and no kept manifest fail.
    #[test]
    fn resources_compare_the_size_with_free_space_and_fail_when_unreadable() {
        let d = tmp("src-res");
        let s =
            |state: PathBuf| card_sources(card_facts(), d.0.join("staged"), state, Systemd::Fails);
        let small = parsed(&core_manifest(
            "aarch64-unknown-linux-gnu",
            &"00".repeat(32),
            4096,
        ));
        let huge = parsed(&core_manifest(
            "aarch64-unknown-linux-gnu",
            &"00".repeat(32),
            u64::MAX,
        ));
        assert_eq!(
            fails(&s(d.0.clone()).resources(&inputs(Some(&small)))),
            None
        );
        assert_eq!(
            fails(&s(d.0.clone()).resources(&inputs(Some(&huge)))),
            Some(dep::DEP_PRESET_UNFIT)
        );
        assert_eq!(
            fails(&s(d.0.join("absent")).resources(&inputs(Some(&small)))),
            Some(dep::DEP_NOT_READY)
        );
        assert_eq!(
            fails(&s(d.0.clone()).resources(&inputs(None))),
            Some(dep::DEP_NOT_READY)
        );
    }

    /// `drain`. ALLOW: every role slice inactive (or failed) needs no drain. DENY: a running slice, one deactivating,
    /// and a systemd that cannot report fail closed.
    #[test]
    fn drain_reads_the_role_slices_and_fails_closed() {
        let d = tmp("src-drain");
        let s = |sd| card_sources(card_facts(), d.0.join("staged"), d.0.clone(), sd);
        assert_eq!(
            s(Systemd::State("inactive")).drain(&inputs(None)),
            Ok(Drain::NotRequired)
        );
        assert_eq!(
            s(Systemd::State("failed")).drain(&inputs(None)),
            Ok(Drain::NotRequired)
        );
        for sd in [
            Systemd::State("active"),
            Systemd::State("deactivating"),
            Systemd::Fails,
        ] {
            assert!(matches!(
                s(sd).drain(&inputs(None)),
                Err(Check::Fail(c, _)) if c == dep::DEP_NOT_READY
            ));
        }
    }

    /// `updater_active`. ALLOW (the fold, the real reader needs a root-owned journal): a settled upgrade (`restart_requested`, `failed`) with the unit inactive too. DENY: a journal that cannot be
    /// trusted or decoded is unknown (counted active), an unsettled upgrade is active whatever the unit says, and a
    /// settled one whose unit still runs or cannot be read is active or unknown.
    #[test]
    fn updater_active_reads_the_journal_and_fails_closed() {
        let d = tmp("src-updater");
        let id: OperationId = "op_01h00000000000000000000002".parse().unwrap();
        let s = |sd| card_sources(card_facts(), d.0.join("staged"), d.0.clone(), sd);
        // DENY (owner condition 1): an absent journal is unknown, counted active, even with the unit inactive
        assert_eq!(s(Systemd::State("inactive")).updater_active(id), None);
        // DENY: a running unit, an unreadable unit
        assert_eq!(
            s(Systemd::State("activating")).updater_active(id),
            Some(true)
        );
        assert_eq!(s(Systemd::Fails).updater_active(id), None);
        // DENY: the real reader over a garbage journal (untrusted when not root, corrupt when root)
        let dir = d.0.join("updater");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(
            dir.join(nv_stx_journal::updater::JOURNAL_FILE),
            b"not an NVJ1 journal",
        )
        .unwrap();
        let journal = s(Systemd::State("inactive"));
        assert_eq!(journal.progress(id), None);
        assert_eq!(journal.updater_active(id), None);
        // the fold: settled or not
        let at = |step| UpdaterProgress {
            last_step: Some(step),
            ..UpdaterProgress::default()
        };
        for step in [Step::RestartRequested, Step::Failed] {
            assert_eq!(updater_active_of(Some(&at(step)), Some(false)), Some(false));
            assert_eq!(updater_active_of(Some(&at(step)), Some(true)), Some(true));
            assert_eq!(updater_active_of(Some(&at(step)), None), None);
        }
        for step in [Step::Accepted, Step::Installing, Step::Installed] {
            assert_eq!(updater_active_of(Some(&at(step)), Some(false)), Some(true));
        }
        assert_eq!(updater_active_of(None, Some(false)), None);
    }

    /// The loaded digest L. ALLOW: the executable's digest maps to the one staged core whose `nv-stx-agent` file has
    /// it. DENY: no executable digest, an executable no staged core holds, a kept manifest whose bytes are not its
    /// digest's, and two cores holding it are unknown.
    #[test]
    fn the_loaded_digest_is_the_staged_core_holding_the_running_agent() {
        let d = tmp("src-loaded");
        let staged = d.0.join("staged");
        std::fs::create_dir_all(&staged).unwrap();
        let exe = d.0.join("nv-stx-agent");
        std::fs::write(&exe, b"\x7fELF the running agent").unwrap();
        let exe_sha = exe_digest(&exe).unwrap();
        assert_eq!(exe_sha, sha256(b"\x7fELF the running agent"));
        let with = |e: Option<[u8; 32]>| {
            CardSources::new(
                card_facts(),
                staged.clone(),
                d.0.clone(),
                "/nonexistent",
                e,
                Box::new(Systemd::Fails),
            )
        };
        let mine = core_manifest("aarch64-unknown-linux-gnu", &hex(&exe_sha), 0);
        let other = core_manifest("aarch64-unknown-linux-gnu", &"cd".repeat(32), 0);
        let (dm, dother) = (
            ArtifactDigest(sha256(&mine)),
            ArtifactDigest(sha256(&other)),
        );
        staged_manifest::write(&staged, &dother, &other, "t").unwrap();
        // DENY: no core holds it yet
        assert_eq!(with(Some(exe_sha)).loaded(), Loaded::Unknown);
        staged_manifest::write(&staged, &dm, &mine, "t").unwrap();
        // ALLOW
        assert_eq!(with(Some(exe_sha)).loaded(), Loaded::Known(dm.0));
        // DENY: no digest of the executable; an unreadable executable
        assert_eq!(with(None).loaded(), Loaded::Unknown);
        assert_eq!(exe_digest(&d.0.join("absent")), None);
        // DENY: a second core holding the same agent is ambiguous
        let mut twin: serde_json::Value = serde_json::from_slice(&mine).unwrap();
        twin["version"] = json!("0.1.1");
        let twin = serde_json::to_vec(&twin).unwrap();
        let dtwin = ArtifactDigest(sha256(&twin));
        staged_manifest::write(&staged, &dtwin, &twin, "t").unwrap();
        assert_eq!(with(Some(exe_sha)).loaded(), Loaded::Unknown);
        staged_manifest::remove(&staged, &dtwin);
        // DENY: a kept manifest whose bytes no longer hash to its name is skipped
        std::fs::write(staged_manifest::path(&staged, &dm), &other).unwrap();
        assert_eq!(with(Some(exe_sha)).loaded(), Loaded::Unknown);
    }
}
