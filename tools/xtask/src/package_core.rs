//! `cargo xtask package-core`: the core-only `.deb` from three `cargo xtask dist` outputs (SEAM-19 §3.16, 0.21;
//! WP-D0-02 slice A; CT-DEP-41 build half).
//!
//! Inputs are the dist output directories of `nv-stx-agent`, `nv-stx-helper` and `nv-stxctl` (each holds the binary,
//! `build-record.v1.json` and `sbom.cdx.json`) and the `packaging/core/` tree. The three build records must describe
//! one clean release build of one revision, for one target triple and one deployment profile, as `card` artifacts with
//! `NEEDED` inside the base-OS allowlist, and each must bind its own binary and SBOM by SHA-256. The package lays the
//! files out as §3.9 says, sums the installed bytes per §3.16 budget row, refuses a row or a total over budget before
//! writing anything, and writes `nv-stx-core_<version>_<arch>.deb` (through `nv_stx_build::deb`, the §3.16 dialect)
//! plus `package-core.json` (digests, sizes and the budget table). Debug files never enter the package.
//!
//! With `--nvx` it also writes the unsigned core `.nvx` around the `.deb` and its signing request (`core_nvx`, SEAM-19
//! OD-DEP-34 default (a)); signing is never done on a builder (SEAM-19 §3.15).
//!
//! With `--development-only` it builds a development core instead: the records may be `dev` profile builds (from a
//! dirty tree too) and fault point builds (`dev-failpoints`), and the package records `development_only = true` in
//! `package-core.json` and the core manifest (SEAM-17 §3.18.6), so a production node refuses it (SEAM-19 INV-DEP-11,
//! verification step 14). Every other rule (one revision, target and profile, `card` class, the base-OS `NEEDED`
//! allowlist, the byte bindings, the tree binding, the stamps and the §3.16 budgets) is the same.

use crate::util::{Findings, sha256_hex};
use anyhow::{Context, Result, bail};
use nv_stx_build::deb::{self, Control, DebSpec, EXEC_MODE, Entry, FILE_MODE};
use nv_stx_build::elf::NEEDED_ALLOW;
use nv_stx_build::record::{ArtifactKind, BuildRecord, build_record_errors};
use serde_json::json;
use std::path::{Path, PathBuf};

const MIB: u64 = 1 << 20;

/// Where the core's binaries are installed (SEAM-19 §3.9).
pub const BIN_DIR: &str = "/usr/lib/nv-stx/core/bin";
/// Where the core's shared files are installed (SEAM-19 §3.9).
pub const SHARE_DIR: &str = "/usr/lib/nv-stx/core/share";
/// The presets the core ships, each with the `bom_digest` of the BOM it binds (`share/presets/<id>.json`,
/// `share/bom/<bom_digest>.json`). A preset revision is immutable (SEAM-19 §5 "Resource presets"), so a new BOM gets a
/// new revision and the old one keeps shipping: `empty-core@1` binds the fsp01 r2 record
/// (`evidence/bom/bf3-b3220-fsp01-dev-r2/bom.json.raw`, VPD part-number form), `empty-core@2` the r3 record
/// (`evidence/bom/bf3-b3220-fsp01-dev-r3/bom.json.raw`, the DMI form the agent probes; XO ruling (a), 7 November 2026).
/// `dev-combined-bf3-b3220@2` is the budgeted `dev-combined` preset for fsp01's 8 online CPUs, also bound to r3
/// (SEAM-19 §3.8, status `proposed`; WP-M0-20 task 0, XO ruling (i), 12 November 2026). It is opt-in through
/// `node.toml` `resources.preset`, and the default stays `empty-core@2`. `dev-combined-bf3-b3220@3` is `@2` with
/// storage's open-file cap raised to 69,632 to fit storage's derived fd budget (66,688: the lb pool, the 16 C4 peer
/// sessions and the rest; S5.6-3a-R1, XO ruling); `@2` keeps shipping, byte-identical. `dev-combined-bf3-b3220@4` is
/// `@3` for the `dev-combined-kms` profile: `@3`'s rows plus `nv-stx-kms.service` (memlock 64 MiB, so the memlock total
/// is SEAM-19 §3.8's 580 MiB) and `nv-stx-provider@cp-006.service` (S4.27 PR-1, WP-D3-27; status `proposed`, opt-in
/// like `@2` and `@3`). `dev-combined-bf3-b3220@5` is `@4` with nv-stx-lb's registered pool trimmed from 192 to
/// 188 MiB (its 32 × 4 MiB relay windows still fit), so lb's memlock is 192 MiB and lb + storage memlock is 512 MiB,
/// the SEAM-09 §8 hard cap (XO ruling, 23 November 2026); `@4` keeps shipping, byte-identical.
const SHIPPED_PRESETS: [(&str, &str); 6] = [
    (
        "empty-core@1",
        "040bc8c16077fba497b278b9c6861685365afda3f217f312e74bbd981979cfe0",
    ),
    (
        "empty-core@2",
        "c2bd9cecdb0b1619f4f294a9ed9af161e515ad2056083b087ee421cf4ceb626a",
    ),
    (
        "dev-combined-bf3-b3220@2",
        "c2bd9cecdb0b1619f4f294a9ed9af161e515ad2056083b087ee421cf4ceb626a",
    ),
    (
        "dev-combined-bf3-b3220@3",
        "c2bd9cecdb0b1619f4f294a9ed9af161e515ad2056083b087ee421cf4ceb626a",
    ),
    (
        "dev-combined-bf3-b3220@4",
        "c2bd9cecdb0b1619f4f294a9ed9af161e515ad2056083b087ee421cf4ceb626a",
    ),
    (
        "dev-combined-bf3-b3220@5",
        "c2bd9cecdb0b1619f4f294a9ed9af161e515ad2056083b087ee421cf4ceb626a",
    ),
];

/// Directories that a systemd boot unit scans by itself (sysusers, tmpfiles, generators, sysctl, modules-load,
/// binfmt, udev) or that hold local configuration (`/etc`). The core package installs nothing there: a dormant package
/// must not act at boot (SEAM-19 INV-DEP-01), so its `sysusers.d` and `tmpfiles.d` fragments live under
/// [`SHARE_DIR`] and `nv-stx-helper prepare` applies them at first enable (§3.16; #437 review B2).
pub const BOOT_SCANNED: &[&str] = &[
    "/etc/",
    "/usr/lib/sysusers.d/",
    "/usr/lib/tmpfiles.d/",
    "/usr/lib/systemd/system-generators/",
    "/usr/lib/systemd/user-generators/",
    "/usr/lib/sysctl.d/",
    "/usr/lib/modules-load.d/",
    "/usr/lib/binfmt.d/",
    "/usr/lib/udev/",
    "/lib/",
];

/// The core's systemd preset (SEAM-19 INV-DEP-01): every nv-stx unit is `disable`d, so a preset policy or first-boot
/// `systemctl preset-all` can never enable one (#437 review N2).
pub const PRESET_PATH: &str = "/usr/lib/systemd/system-preset/90-nv-stx.preset";
/// The built-in trust anchors' source, relative to `packaging/core` (WP-D0-02 task 4): the shipped pre-release policy.
pub const BUILTIN_TRUST_SOURCE: &str = "../trust/pre-release.trust-policy.json";
/// Where the package installs them, under [`SHARE_DIR`] (the agent's `BUILTIN_TRUST_POLICY`).
pub const BUILTIN_TRUST_REL: &str = "trust/policy.json";

/// The three core binaries: (binary, Cargo package).
pub const CORE_BINARIES: [(&str, &str); 3] = [
    ("nv-stx-agent", "nv-stx-agent"),
    ("nv-stx-helper", "nv-stx-agent"),
    ("nv-stxctl", "nv-stxctl"),
];

/// The §3.16 budget rows, in bytes: (row, limit). `share` is units, slices, `sysusers.d`, `tmpfiles.d`, SBOMs, build
/// records, the supervision profile and the example config; `needed` is shared libraries outside the base-OS
/// allowlist, which this command refuses outright, so it is always 0.
pub const BUDGETS: [(&str, u64); 6] = [
    ("nv-stx-agent", 36 * MIB),
    ("nv-stxctl", 14 * MIB),
    ("nv-stx-helper", 8 * MIB),
    ("share", 2 * MIB),
    ("needed", 4 * MIB),
    ("total", 64 * MIB),
];

/// Command options.
#[derive(Clone, Debug)]
pub struct Opts {
    /// Dist output directories, in [`CORE_BINARIES`] order.
    pub dists: [PathBuf; 3],
    /// Output directory (created if absent).
    pub out: PathBuf,
    /// Package version; defaults to the agent's crate version.
    pub version: Option<String>,
    /// `SOURCE_DATE_EPOCH`: the mtime of every entry.
    pub source_date_epoch: u64,
    /// `--nvx`: also write the unsigned core `.nvx` and its signing request (WP-D0-02 task 2).
    pub nvx: Option<crate::core_nvx::NvxOpts>,
    /// `--development-only`: a development core. It takes `dev` profile records (from a dirty tree too, as `xtask
    /// dist` allows at that profile) and fault point builds, and is stamped `development_only = true` (SEAM-17
    /// §3.18.6, SEAM-19 INV-DEP-11), which production admission refuses. Without it the core is a release core.
    pub development_only: bool,
}

/// One dist output, read into memory.
#[derive(Clone, Debug)]
pub struct DistOutput {
    pub record: BuildRecord,
    pub binary: Vec<u8>,
    pub sbom: Vec<u8>,
    pub record_bytes: Vec<u8>,
}

/// Reads `dir/<bin>`, `dir/build-record.v1.json` and `dir/sbom.cdx.json`. Nothing else in the directory (the
/// `.build-id` debug tree, the unsafe inventory) is read.
pub fn read_dist(dir: &Path, bin: &str) -> Result<DistOutput> {
    let rd = |n: &str| {
        std::fs::read(dir.join(n)).with_context(|| format!("reading {}", dir.join(n).display()))
    };
    let record_bytes = rd("build-record.v1.json")?;
    let record: BuildRecord = serde_json::from_slice(&record_bytes)
        .with_context(|| format!("parsing {}/build-record.v1.json", dir.display()))?;
    Ok(DistOutput {
        record,
        binary: rd(bin)?,
        sbom: rd("sbom.cdx.json")?,
        record_bytes,
    })
}

/// Every reason the three dist outputs cannot become one release core package (empty when they can).
pub fn check_dists(d: &[DistOutput; 3]) -> Findings {
    check_dists_as(d, false)
}

/// [`check_dists`] for a release core (`development_only` false) or a development core (`--development-only`).
pub fn check_dists_as(d: &[DistOutput; 3], development_only: bool) -> Findings {
    let mut f = Findings::default();
    for ((bin, pkg), o) in CORE_BINARIES.iter().zip(d) {
        let r = &o.record;
        for e in build_record_errors(r) {
            f.err(format!("{bin}: build record: {e}"));
        }
        if r.artifact != *bin || r.package != *pkg {
            f.err(format!(
                "{bin}: the record describes {}/{}, expected {pkg}/{bin}",
                r.package, r.artifact
            ));
        }
        if r.kind() != ArtifactKind::Bin {
            f.err(format!(
                "{bin}: an example record is test tooling and is never packaged (SEAM-01 INV-WS-50)"
            ));
        }
        if development_only {
            // a development core takes what `xtask dist` builds: a clean release build, or a dev build from any tree
            if !(r.profile == "dev" || (r.profile == "release" && !r.source.dirty)) {
                f.err(format!(
                    "{bin}: a development core takes dev builds or clean release builds (profile {}, dirty {})",
                    r.profile, r.source.dirty
                ));
            }
        } else if r.profile != "release" || r.source.dirty {
            f.err(format!(
                "{bin}: the core package takes clean release builds only (profile {}, dirty {}); a dev or fault \
                 point build packs only as a development core (--development-only)",
                r.profile, r.source.dirty
            ));
        }
        if r.artifact_class != "card" {
            f.err(format!(
                "{bin}: artifact_class {} is not card",
                r.artifact_class
            ));
        }
        // SEAM-19 INV-DEP-11: the release core never carries a fault point build (S2.13 condition (2)): it is built
        // with dev-failpoints and every other fault point feature OFF, checked here on the record's resolved root
        // features as well as by dist's graph audit, so a record from any build path is refused. `--development-only`
        // makes a development core instead, which may carry one and is stamped `development_only = true` (SEAM-17
        // §3.18.6, SEAM-19 §3.14), so production admission refuses it (verification step 14)
        for feat in r
            .features
            .iter()
            .filter(|x| !development_only && nv_stx_build::graph::failpoint_feature(x))
        {
            f.err(format!(
                "{bin}: feature {feat} is resolved; the release core never carries a fault point build (a \
                 development core does: --development-only)"
            ));
        }
        // SEAM-19 INV-DEP-51: the record binds exactly these bytes
        if r.binary.sha256 != sha256_hex(&o.binary) {
            f.err(format!(
                "{bin}: binary.sha256 does not match the binary in the dist directory"
            ));
        }
        if r.sbom.sha256 != sha256_hex(&o.sbom) {
            f.err(format!("{bin}: sbom.sha256 does not match sbom.cdx.json"));
        }
        // SEAM-01 INV-WS-09: NEEDED inside the base-OS allowlist, so the §3.16 "needed" row is 0
        for n in &r.binary.needed {
            if !NEEDED_ALLOW.contains(&n.as_str()) {
                f.err(format!(
                    "{bin}: NEEDED {n} is outside the base-OS allowlist; the core package carries no shared library"
                ));
            }
        }
        if deb::debian_arch(&r.target).is_none() {
            f.err(format!(
                "{bin}: target {} has no Debian architecture",
                r.target
            ));
        }
    }
    let a = &d[0].record;
    for (o, (bin, _)) in d.iter().zip(CORE_BINARIES).skip(1) {
        let r = &o.record;
        if r.source.revision != a.source.revision {
            f.err(format!(
                "{bin}: source revision {} differs from the agent's {}",
                r.source.revision, a.source.revision
            ));
        }
        if r.target != a.target {
            f.err(format!(
                "{bin}: target {} differs from the agent's {}",
                r.target, a.target
            ));
        }
        if r.deployment_profile != a.deployment_profile {
            f.err(format!(
                "{bin}: deployment profile {:?} differs from the agent's {:?}",
                r.deployment_profile, a.deployment_profile
            ));
        }
    }
    f
}

/// The package's `development_only`: `--development-only`, or any of the three records a dev or fault point build
/// (`nv_stx_package::assemble::is_development_only`, SEAM-17 §3.18.6). A dev or fault point record never yields
/// `false`, whichever way it reached the package step.
pub fn is_development_core(d: &[DistOutput; 3], flag: bool) -> bool {
    d.iter().fold(flag, |acc, o| {
        nv_stx_package::assemble::is_development_only(&o.record.profile, &o.record.features, acc)
    })
}

/// Reads `packaging/rel`, which must be a regular file: a symlink under packaging/ would pull bytes from outside the
/// reviewed tree (#437 review N5).
pub(crate) fn read_regular(packaging: &Path, rel: &str) -> Result<Vec<u8>> {
    let p = packaging.join(rel);
    let m = std::fs::symlink_metadata(&p).with_context(|| format!("reading {}", p.display()))?;
    if !m.file_type().is_file() {
        bail!(
            "{} is not a regular file; packaging/ holds no symlink or special file",
            p.display()
        );
    }
    std::fs::read(&p).with_context(|| format!("reading {}", p.display()))
}

/// The unit types the core package ships. `.socket` carries the `nv-stx-provider@.socket` template (SEAM-19 §3.9).
const UNIT_SUFFIXES: [&str; 4] = [".service", ".path", ".slice", ".socket"];

fn is_unit(name: &str) -> bool {
    UNIT_SUFFIXES.iter().any(|s| name.ends_with(s))
}

/// The package entries: the binaries, their records and SBOMs, and `packaging/core/` laid out per SEAM-19 §3.9.
/// A unit file other than `.service`, `.path`, `.slice` or `.socket` (a timer, for one) is refused (SEAM-19
/// INV-DEP-49).
pub fn layout(packaging: &Path, d: &[DistOutput; 3]) -> Result<Vec<Entry>> {
    let mut e = Vec::new();
    for ((bin, _), o) in CORE_BINARIES.iter().zip(d) {
        e.push(Entry::File {
            path: format!("{BIN_DIR}/{bin}"),
            mode: EXEC_MODE,
            bytes: o.binary.clone(),
        });
        e.push(Entry::File {
            path: format!("{SHARE_DIR}/build-records/{bin}.v1.json"),
            mode: FILE_MODE,
            bytes: o.record_bytes.clone(),
        });
        e.push(Entry::File {
            path: format!("{SHARE_DIR}/sbom/{bin}.cdx.json"),
            mode: FILE_MODE,
            bytes: o.sbom.clone(),
        });
    }
    e.push(Entry::Symlink {
        path: "/usr/bin/nv-stxctl".into(),
        target: format!("{BIN_DIR}/nv-stxctl"),
    });
    let read = |rel: &str| read_regular(packaging, rel);
    let preset = read("system-preset/90-nv-stx.preset")?;
    // SEAM-19 INV-DEP-01: the preset only ever disables
    if String::from_utf8_lossy(&preset)
        .lines()
        .map(str::trim)
        .any(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with("disable "))
    {
        bail!("{PRESET_PATH}: every line must be `disable <pattern>` (SEAM-19 INV-DEP-01)");
    }
    // the presets and the BOM each binds, read by the agent's preflight (SEAM-19 §3.27, §3.9
    // `<share>/presets/<id>.json`, `<share>/bom/<bom_digest>.json`); a BOM two presets bind ships once
    let mut boms = std::collections::BTreeSet::new();
    for (id, bom) in SHIPPED_PRESETS {
        let mut rels = vec![format!("share/presets/{id}.json")];
        if boms.insert(bom) {
            rels.push(format!("share/bom/{bom}.json"));
        }
        for rel in rels {
            e.push(Entry::File {
                path: format!("{SHARE_DIR}/{}", rel.trim_start_matches("share/")),
                mode: FILE_MODE,
                bytes: read(&rel)?,
            });
        }
    }
    for (src, dst) in [
        (
            "share/supervision-profile.json",
            format!("{SHARE_DIR}/supervision-profile.json"),
        ),
        (
            "share/node.toml.example",
            format!("{SHARE_DIR}/node.toml.example"),
        ),
        // SEAM-19 INV-DEP-01: applied by `nv-stx-helper prepare` at first enable, never scanned at boot (§3.16)
        (
            "sysusers.d/nv-stx.conf",
            format!("{SHARE_DIR}/sysusers.d/nv-stx.conf"),
        ),
        (
            "tmpfiles.d/nv-stx.conf",
            format!("{SHARE_DIR}/tmpfiles.d/nv-stx.conf"),
        ),
        // WP-D0-02 task 4 (SEAM-19 §3.15): the built-in trust anchors, the shipped pre-release policy byte for byte.
        // The agent verifies later packages with them when no operator policy is provisioned in /etc/nv-stx/trust/
        (
            BUILTIN_TRUST_SOURCE,
            format!("{SHARE_DIR}/{BUILTIN_TRUST_REL}"),
        ),
    ] {
        e.push(Entry::File {
            path: dst,
            mode: FILE_MODE,
            bytes: read(src)?,
        });
    }
    let units = packaging.join("systemd");
    let mut names: Vec<String> = std::fs::read_dir(&units)
        .with_context(|| format!("reading {}", units.display()))?
        .map(|x| x.map(|x| x.file_name().to_string_lossy().into_owned()))
        .collect::<std::io::Result<_>>()?;
    names.sort();
    if names.is_empty() {
        bail!("{} holds no unit", units.display());
    }
    for n in names {
        if !is_unit(&n) {
            bail!(
                "{}/{n}: the core package ships only .service, .path, .slice and .socket units (SEAM-19 §3.5, INV-DEP-49)",
                units.display()
            );
        }
        e.push(Entry::File {
            path: format!("/usr/lib/systemd/system/{n}"),
            mode: FILE_MODE,
            bytes: read(&format!("systemd/{n}"))?,
        });
    }
    e.push(Entry::File {
        path: PRESET_PATH.to_owned(),
        mode: FILE_MODE,
        bytes: preset,
    });
    // SEAM-19 INV-DEP-01: nothing lands where a boot unit would act on it before first enable
    if let Some(p) = e.iter().find_map(|x| {
        let p = match x {
            Entry::File { path, .. } | Entry::Symlink { path, .. } => path,
        };
        BOOT_SCANNED
            .iter()
            .any(|d| p.starts_with(d))
            .then(|| p.clone())
    }) {
        bail!(
            "{p} is in a boot-scanned directory; the core package is inert until first enable (SEAM-19 INV-DEP-01)"
        );
    }
    Ok(e)
}

/// SEAM-19 §3.16 (#437 review B1): the packaging tree and the mtime must be the records' revision. `head` is
/// `git rev-parse HEAD`, `porcelain` is `git status --porcelain -- <the packaging paths>` (`None` when git failed,
/// which counts as dirty), and `commit_ts` is `git log -1 --format=%ct <rev>` (`None` when git failed).
pub fn check_tree_binding(
    rev: &str,
    head: Option<&str>,
    porcelain: Option<&str>,
    commit_ts: Option<u64>,
    epoch: u64,
) -> Findings {
    let mut f = Findings::default();
    match head.map(str::trim) {
        Some(h) if h == rev => {}
        Some(h) => f.err(format!(
            "HEAD {h} is not the records' source revision {rev}: the packaging tree would come from another tree"
        )),
        None => f.err("`git rev-parse HEAD` failed, so the packaging tree cannot be bound to the revision"),
    }
    match porcelain {
        Some(s) if s.trim().is_empty() => {}
        Some(s) => f.err(format!(
            "the packaging tree differs from {rev}: {}",
            s.lines().next().unwrap_or_default()
        )),
        None => f.err("`git status` failed for the packaging tree, so it counts as dirty"),
    }
    match commit_ts {
        Some(t) if t == epoch => {}
        Some(t) => f.err(format!(
            "--source-date-epoch {epoch} is not the commit time {t} of {rev}"
        )),
        None => f.err(format!("`git log` could not read the commit time of {rev}")),
    }
    f
}

/// The paths the core package reads, bound to the records' revision: packaging/core, and packaging/trust for the
/// built-in trust anchors (WP-D0-02 task 4).
const CORE_TREE_PATHS: [&str; 2] = ["packaging/core", "packaging/trust"];

/// Runs the three git queries of [`check_tree_binding`] in `root` for the core package's paths.
fn tree_binding(root: &Path, rev: &str, epoch: u64) -> Findings {
    tree_binding_paths(root, rev, epoch, &CORE_TREE_PATHS)
}

/// Runs the three git queries of [`check_tree_binding`] in `root`, with `git status` limited to `paths`. A failed git
/// command is `None` (refused).
pub(crate) fn tree_binding_paths(root: &Path, rev: &str, epoch: u64, paths: &[&str]) -> Findings {
    let git = |args: &[&str]| -> Option<String> {
        let out = std::process::Command::new("git")
            .current_dir(root)
            .args(args)
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    };
    let head = git(&["rev-parse", "HEAD"]);
    let mut status = vec!["status", "--porcelain", "--untracked-files=all", "--"];
    status.extend_from_slice(paths);
    let porcelain = git(&status);
    let ts = git(&["log", "-1", "--format=%ct", rev]).and_then(|s| s.trim().parse().ok());
    check_tree_binding(rev, head.as_deref(), porcelain.as_deref(), ts, epoch)
}

/// Installed bytes per §3.16 budget row, in [`BUDGETS`] order: (row, bytes, limit).
pub fn budget_rows(
    entries: &[Entry],
    limits: &[(&'static str, u64); 6],
) -> Vec<(&'static str, u64, u64)> {
    let size = |pred: &dyn Fn(&str) -> bool| -> u64 {
        entries
            .iter()
            .map(|e| match e {
                Entry::File { path, bytes, .. } if pred(path) => bytes.len() as u64,
                _ => 0,
            })
            .sum()
    };
    let bin = |b: &'static str| move |p: &str| p == format!("{BIN_DIR}/{b}");
    let agent = size(&bin("nv-stx-agent"));
    let ctl = size(&bin("nv-stxctl"));
    let helper = size(&bin("nv-stx-helper"));
    let total = deb::installed_bytes(entries);
    let share = total - agent - ctl - helper;
    let bytes = [agent, ctl, helper, share, 0, total];
    limits
        .iter()
        .zip(bytes)
        .map(|((row, limit), b)| (*row, b, *limit))
        .collect()
}

/// The rows over their limit.
pub fn over_budget(rows: &[(&'static str, u64, u64)]) -> Vec<String> {
    rows.iter()
        .filter(|(_, b, l)| b > l)
        .map(|(r, b, l)| format!("{r}: {b} bytes over its budget of {l} (SEAM-19 §3.16)"))
        .collect()
}

/// The §3.16 decision for rows over budget (S2.13, XO ruling of 22 November 2026): a core whose three dist records
/// are all the `dev` profile (development_only by profile: opt-level 0 and debuginfo, never a footprint claim) packs,
/// and its over-budget rows are returned as findings for the report; any other core over budget is refused, with
/// `--development-only` or without it, so the flag is no way around the budget.
///
/// # Errors
/// The refusal lines, when a row is over budget and some record is not the `dev` profile.
pub fn budget_decision(d: &[DistOutput; 3], over: &[String]) -> Result<Vec<String>, Vec<String>> {
    if over.is_empty() {
        return Ok(Vec::new());
    }
    if d.iter().all(|o| o.record.profile == "dev") {
        Ok(over
            .iter()
            .map(|m| format!("FINDING (dev-profile core, opt-level 0 + debuginfo, not a footprint claim): {m}"))
            .collect())
    } else {
        Err(over.to_vec())
    }
}

/// The control fields of the core package.
pub fn control(version: &str, architecture: &str) -> Control {
    Control {
        package: "nv-stx-core".into(),
        version: version.into(),
        architecture: architecture.into(),
        maintainer: "nv-stx core team <nv-stx-core@invalid>".into(),
        section: "admin".into(),
        priority: "optional".into(),
        description: "nv-stx core-only package: management host, node agent, helper and CLI".into(),
    }
}

/// Entry point.
pub fn run(root: &Path, o: &Opts) -> Result<bool> {
    // Seam stamps (SEAM-01 0.57, owner ruling R3, plan-check A5): the core package is a release, so its stamps may
    // neither lag (a pending changelog fragment) nor drift
    if let Err(e) = crate::seam_stamp::strict_check(root) {
        eprintln!("package-core: {e}");
        return Ok(false);
    }
    let d = [
        read_dist(&o.dists[0], CORE_BINARIES[0].0)?,
        read_dist(&o.dists[1], CORE_BINARIES[1].0)?,
        read_dist(&o.dists[2], CORE_BINARIES[2].0)?,
    ];
    let mut f = check_dists_as(&d, o.development_only);
    if f.ok() {
        // the units and fragments are the same revision as the binaries, and the mtime is its time (SEAM-19 §3.16)
        f.extend(tree_binding(
            root,
            &d[0].record.source.revision,
            o.source_date_epoch,
        ));
    }
    if !f.ok() {
        return Ok(f.report("package-core"));
    }
    let entries = layout(&root.join("packaging/core"), &d)?;
    let rows = budget_rows(&entries, &BUDGETS);
    let over = over_budget(&rows);
    for (r, b, l) in &rows {
        println!("package-core: {r:<14} {b:>10} bytes (budget {l})");
    }
    let budget_findings = match budget_decision(&d, &over) {
        Ok(findings) => findings,
        Err(refusals) => {
            for m in &refusals {
                eprintln!("package-core: {m}");
            }
            return Ok(false);
        }
    };
    for m in &budget_findings {
        eprintln!("package-core: {m}");
    }
    let a = &d[0].record;
    let development_only = is_development_core(&d, o.development_only);
    let arch = deb::debian_arch(&a.target).context("target triple")?;
    let version = o.version.clone().unwrap_or_else(|| a.version.clone());
    let spec = DebSpec {
        control: control(&version, arch),
        entries,
        mtime: o.source_date_epoch,
    };
    let bytes = deb::build(&spec).map_err(|e| anyhow::anyhow!("{e}"))?;
    let name = deb::file_name(&spec.control);
    std::fs::create_dir_all(&o.out).with_context(|| format!("creating {}", o.out.display()))?;
    let files: Vec<_> = spec
        .entries
        .iter()
        .map(|e| match e {
            Entry::File { path, mode, bytes } => {
                json!({"path": path, "mode": format!("{mode:o}"), "size_bytes": bytes.len(), "sha256": sha256_hex(bytes)})
            }
            Entry::Symlink { path, target } => json!({"path": path, "symlink": target}),
        })
        .collect();
    let report = json!({
        "schema": "nv-stx.xtask.package-core.v1",
        "deb": {"file": name, "sha256": sha256_hex(&bytes), "size_bytes": bytes.len()},
        "package": "nv-stx-core", "version": version, "architecture": arch, "target": a.target,
        "deployment_profile": a.deployment_profile.clone().unwrap_or_else(|| "bluefield".into()),
        "source_revision": a.source.revision, "source_date_epoch": o.source_date_epoch,
        "development_only": development_only,
        "installed_bytes": rows.iter().map(|(r, b, l)| json!({"row": r, "bytes": b, "budget": l})).collect::<Vec<_>>(),
        "budget_findings": budget_findings,
        "files": files,
    });
    // write the package then the report, each by atomic rename, so a report's presence implies the package
    let write = |n: &str, b: &[u8]| -> Result<()> {
        let tmp = o.out.join(format!("{n}.tmp"));
        std::fs::write(&tmp, b).with_context(|| format!("writing {}", tmp.display()))?;
        std::fs::rename(&tmp, o.out.join(n))
            .with_context(|| format!("renaming {}", tmp.display()))?;
        Ok(())
    };
    write(&name, &bytes)?;
    // WP-D0-02 task 2: the core .nvx wraps exactly the .deb written above; it is written before the report, so the
    // report's presence still implies every output
    if let Some(n) = &o.nvx {
        crate::core_nvx::write(&o.out, &d, &name, &bytes, n, development_only)?;
    }
    write(
        "package-core.json",
        serde_json::to_string_pretty(&report)?.as_bytes(),
    )?;
    println!(
        "package-core: wrote {} ({} bytes, sha256 {})",
        o.out.join(&name).display(),
        bytes.len(),
        sha256_hex(&bytes)
    );
    Ok(true)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn packaging() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/core")
    }

    /// S4.27 PR-1: the core ships `dev-combined-bf3-b3220@4`, bound to the r3 BOM like `@2` and `@3`, and the file it
    /// packs (read as shipped, plain JSON) names that id, that BOM and the `dev-combined-kms` profile. Every earlier
    /// preset keeps shipping (a revision is immutable, SEAM-19 §5).
    #[test]
    fn s427_the_core_ships_the_dev_combined_kms_preset_at4() {
        const R3: &str = "c2bd9cecdb0b1619f4f294a9ed9af161e515ad2056083b087ee421cf4ceb626a";
        assert!(SHIPPED_PRESETS.contains(&("dev-combined-bf3-b3220@4", R3)));
        for id in [
            "empty-core@1",
            "empty-core@2",
            "dev-combined-bf3-b3220@2",
            "dev-combined-bf3-b3220@3",
        ] {
            assert!(SHIPPED_PRESETS.iter().any(|(i, _)| *i == id), "{id}");
        }
        let text =
            std::fs::read(packaging().join("share/presets/dev-combined-bf3-b3220@4.json")).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&text).unwrap();
        assert_eq!(v["id"], "dev-combined-bf3-b3220@4");
        assert_eq!(v["bom"], R3);
        assert_eq!(v["profile"], "dev-combined-kms");
        assert_eq!(v["status"], "proposed");
    }

    /// XO ruling (23 November 2026): the core ships `dev-combined-bf3-b3220@5`, bound to the r3 BOM, beside `@4` (a
    /// revision is immutable, SEAM-19 §5). The file it packs (plain JSON) names that id, BOM and profile, and its lb +
    /// storage memlock is at most the SEAM-09 §8 512 MiB hard cap.
    #[test]
    fn the_core_ships_the_dev_combined_kms_preset_at5_within_the_512_mib_cap() {
        const R3: &str = "c2bd9cecdb0b1619f4f294a9ed9af161e515ad2056083b087ee421cf4ceb626a";
        assert!(SHIPPED_PRESETS.contains(&("dev-combined-bf3-b3220@5", R3)));
        assert!(SHIPPED_PRESETS.contains(&("dev-combined-bf3-b3220@4", R3)));
        let text =
            std::fs::read(packaging().join("share/presets/dev-combined-bf3-b3220@5.json")).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&text).unwrap();
        assert_eq!(v["id"], "dev-combined-bf3-b3220@5");
        assert_eq!(v["bom"], R3);
        assert_eq!(v["profile"], "dev-combined-kms");
        assert_eq!(v["status"], "proposed");
        let data: u64 = v["slices"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|s| s["units"].as_array().unwrap())
            .filter(|u| u["unit"] == "nv-stx-lb.service" || u["unit"] == "nv-stx-storage.service")
            .map(|u| u["memlock_bytes"].as_u64().unwrap())
            .sum();
        assert_eq!(data, 512 << 20);
    }

    /// CT-WS-69 (A5, option (a)), through `package_core::run`: a tree with a pending changelog fragment is refused
    /// (`Ok(false)`) before any dist output is read, which is where a release record built from a pending tree is
    /// consumed; a stamped tree passes the gate (the run goes on and fails reading the missing dist outputs).
    #[test]
    fn ct_ws_69_package_core_refuses_a_pending_tree() {
        use crate::seam_stamp::fragment_path;
        use crate::seam_stamp::testutil::{row, synth};
        let s = synth("ct-ws-69-package-core");
        let none = s.0.join("no-dist");
        let o = Opts {
            dists: [none.clone(), none.clone(), none.clone()],
            out: s.0.join("out"),
            version: None,
            source_date_epoch: 0,
            nvx: None,
            development_only: false,
        };
        let e = run(&s.0, &o)
            .expect_err("PRESERVE: a stamped tree passes the gate and reads the dists");
        assert!(format!("{e:#}").contains("no-dist"), "{e:#}");
        s.w(
            &fragment_path("SEAM-07", "0.11", "01-next"),
            &format!("{}\n", row("0.11", "Next")),
        );
        assert!(!run(&s.0, &o).unwrap(), "DENY: a pending tree is refused");
    }

    /// A clean release record for `bin`, bound to `binary` and `sbom`, from the SEAM-01 golden fixture.
    fn dist(bin: &str, pkg: &str, binary: &[u8]) -> DistOutput {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../schemas/workspace/fixtures/build-record.valid.json");
        let mut record: BuildRecord =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let sbom = format!("{{\"bomFormat\":\"CycloneDX\",\"bin\":\"{bin}\"}}").into_bytes();
        record.artifact = bin.into();
        record.package = pkg.into();
        record.target = "x86_64-unknown-linux-gnu".into();
        record.deployment_profile = Some("generic-host".into());
        record.binary.sha256 = sha256_hex(binary);
        record.binary.elf_machine = "x86-64".into();
        record.sbom.sha256 = sha256_hex(&sbom);
        let record_bytes = serde_json::to_vec(&record).unwrap();
        DistOutput {
            record,
            binary: binary.to_vec(),
            sbom,
            record_bytes,
        }
    }

    pub(crate) fn three() -> [DistOutput; 3] {
        [
            dist("nv-stx-agent", "nv-stx-agent", b"\x7fELF agent"),
            dist("nv-stx-helper", "nv-stx-agent", b"\x7fELF helper"),
            dist("nv-stxctl", "nv-stxctl", b"\x7fELF ctl"),
        ]
    }

    #[test]
    fn ct_dep_41_budget_rows_are_the_section_3_16_numbers() {
        let mib = |r: &str| BUDGETS.iter().find(|(n, _)| *n == r).unwrap().1 / MIB;
        assert_eq!(
            [
                mib("nv-stx-agent"),
                mib("nv-stxctl"),
                mib("nv-stx-helper"),
                mib("share"),
                mib("needed"),
                mib("total")
            ],
            [36, 14, 8, 2, 4, 64]
        );
    }

    #[test]
    fn ct_dep_41_a_row_or_total_over_budget_is_refused_and_at_the_limit_is_accepted() {
        let d = three();
        let entries = layout(&packaging(), &d).unwrap();
        let rows = budget_rows(&entries, &BUDGETS);
        let total = rows[5].1;
        let share = rows[3].1;
        assert_eq!(rows[0].1, 10, "agent row is the agent binary");
        assert_eq!(rows[1].1, 8, "ctl row is the ctl binary");
        assert_eq!(rows[2].1, 11, "helper row is the helper binary");
        assert_eq!(rows[4].1, 0, "no extra shared library");
        assert_eq!(total, 10 + 8 + 11 + share);
        // PRESERVE: exactly at every limit
        let at = [
            ("nv-stx-agent", 10),
            ("nv-stxctl", 8),
            ("nv-stx-helper", 11),
            ("share", share),
            ("needed", 0),
            ("total", total),
        ];
        assert!(over_budget(&budget_rows(&entries, &at)).is_empty());
        // DENY: one byte under each limit in turn
        for i in 0..6 {
            if at[i].1 == 0 {
                continue;
            }
            let mut tight = at;
            tight[i].1 -= 1;
            let over = over_budget(&budget_rows(&entries, &tight));
            assert_eq!(over.len(), 1, "row {} one byte over: {over:?}", at[i].0);
            assert!(over[0].starts_with(at[i].0));
        }
    }

    /// The §3.16 size refusal of SEAM-19 (S2.13, XO ruling 22 Nov 2026) is skipped only for a core that is dev BY
    /// PROFILE. DENY: a release core over budget is refused without `--development-only` and with it (the flag makes
    /// it a development core, never a smaller one), and so is a core with one release record among dev ones. ALLOW:
    /// the dev-profile fault point core over budget packs, each over-budget row a FINDING; under budget, no finding.
    #[test]
    fn a_dev_profile_core_packs_over_budget_with_findings_and_no_other_core_does() {
        let over = vec![
            "nv-stx-agent: 56187328 bytes over its budget of 37748736 (SEAM-19 §3.16)".to_owned(),
        ];
        let release = three();
        assert!(!is_development_core(&release, false));
        assert_eq!(
            budget_decision(&release, &over),
            Err(over.clone()),
            "DENY release core, no flag"
        );
        assert!(
            is_development_core(&release, true),
            "the flag makes it a development core"
        );
        assert_eq!(
            budget_decision(&release, &over),
            Err(over.clone()),
            "DENY release core, --development-only"
        );
        let mut mixed = dev_failpoint_three();
        mixed[2].record.profile = "release".into();
        assert_eq!(
            budget_decision(&mixed, &over),
            Err(over.clone()),
            "DENY one release record"
        );
        let dev = dev_failpoint_three();
        let f = budget_decision(&dev, &over).expect("ALLOW dev-profile core over budget");
        assert_eq!(f.len(), 1);
        assert!(f[0].starts_with("FINDING (dev-profile core"), "{f:?}");
        assert!(
            f[0].contains("nv-stx-agent: 56187328 bytes over its budget of 37748736"),
            "{f:?}"
        );
        assert_eq!(budget_decision(&dev, &[]), Ok(Vec::new()));
        assert_eq!(budget_decision(&release, &[]), Ok(Vec::new()));
    }

    /// S2.13 condition (2), an oracle independent of the build records: the manifests of the core package's three
    /// binaries. No feature set a release core build takes (`default`, and `generic`, the generic-host set) enables a
    /// fault point feature on the agent or `nv-stxctl`, directly or through another of their features; and the agent
    /// declares `dev-failpoints` (so the check is not vacuous: the feature exists and stays off).
    #[test]
    fn the_release_core_feature_sets_leave_dev_failpoints_off() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        for (manifest, must_declare) in [
            ("services/nv-stx-agent/Cargo.toml", true),
            ("tools/nv-stxctl/Cargo.toml", false),
        ] {
            let text = std::fs::read_to_string(root.join(manifest)).unwrap();
            let t: toml::Table = toml::from_str(&text).unwrap();
            let features = t
                .get("features")
                .and_then(toml::Value::as_table)
                .cloned()
                .unwrap_or_default();
            assert_eq!(
                features.contains_key("dev-failpoints"),
                must_declare,
                "{manifest}"
            );
            for set in ["default", "generic"] {
                // the closure of `set` over this package's own features
                let mut seen = std::collections::BTreeSet::new();
                let mut todo = vec![set.to_owned()];
                while let Some(f) = todo.pop() {
                    if !seen.insert(f.clone()) {
                        continue;
                    }
                    for v in features
                        .get(&f)
                        .and_then(toml::Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter_map(toml::Value::as_str)
                    {
                        todo.push(v.to_owned());
                    }
                }
                for f in &seen {
                    let name = f.rsplit('/').next().unwrap_or(f);
                    assert!(
                        !nv_stx_build::graph::failpoint_feature(name),
                        "{manifest}: `{set}` enables {f}"
                    );
                }
            }
        }
    }

    #[test]
    fn three_matching_clean_records_pass() {
        let f = check_dists(&three());
        assert!(f.ok(), "{:?}", f.errors);
    }

    #[test]
    fn mismatched_or_unclean_dist_outputs_are_refused() {
        let refuse = |edit: &dyn Fn(&mut [DistOutput; 3]), want: &str| {
            let mut d = three();
            edit(&mut d);
            let f = check_dists(&d);
            assert!(f.has(want), "want {want:?} in {:?}", f.errors);
        };
        refuse(
            &|d| d[1].record.source.revision = "1".repeat(40),
            "nv-stx-helper: source revision",
        );
        refuse(
            &|d| d[2].record.source.revision = "1".repeat(40),
            "nv-stxctl: source revision",
        );
        refuse(
            &|d| d[2].record.target = "aarch64-unknown-linux-gnu".into(),
            "nv-stxctl: target",
        );
        refuse(
            &|d| d[1].record.deployment_profile = None,
            "nv-stx-helper: deployment profile",
        );
        refuse(
            &|d| d[0].record.profile = "dev".into(),
            "nv-stx-agent: the core package takes clean release builds",
        );
        refuse(
            &|d| d[0].record.source.dirty = true,
            "nv-stx-agent: the core package takes clean release builds",
        );
        refuse(
            &|d| d[2].record.artifact_class = "ws".into(),
            "nv-stxctl: artifact_class ws",
        );
        // S2.13 condition (2): a fault point build is never packaged (DENY; the clean three above are the ALLOW)
        refuse(
            &|d| d[0].record.features.push("dev-failpoints".into()),
            "nv-stx-agent: feature dev-failpoints is resolved",
        );
        refuse(
            &|d| d[2].record.features.push("failpoints".into()),
            "nv-stxctl: feature failpoints is resolved",
        );
        refuse(&|d| d[0].binary.push(0), "nv-stx-agent: binary.sha256");
        refuse(&|d| d[1].sbom.push(b' '), "nv-stx-helper: sbom.sha256");
        refuse(
            &|d| d[0].record.binary.needed.push("libssl.so.3".into()),
            "NEEDED libssl.so.3",
        );
        refuse(
            &|d| d[1].record.artifact = "nv-stxctl".into(),
            "nv-stx-helper: the record describes",
        );
        refuse(
            &|d| d[0].record.artifact_kind = Some(ArtifactKind::Example),
            "example record",
        );
        // the release core's refusals name the development core as the way for a dev or fault point build
        refuse(
            &|d| d[1].record.profile = "dev".into(),
            "a dev or fault point build packs only as a development core (--development-only)",
        );
        refuse(
            &|d| d[0].record.features.push("dev-failpoints".into()),
            "a development core does: --development-only",
        );
    }

    /// The S2.13 fault point build as `xtask dist` makes it at the dev profile: `dev-failpoints` on the agent, every
    /// record a dev build of one dirty tree.
    fn dev_failpoint_three() -> [DistOutput; 3] {
        let mut d = three();
        for o in &mut d {
            o.record.profile = "dev".into();
            o.record.source.dirty = true;
        }
        d[0].record.features.push("dev-failpoints".into());
        d
    }

    /// SEAM-17 §3.18.6, SEAM-19 INV-DEP-11: `--development-only` takes the S2.13 fault point build. ALLOW: dev,
    /// dirty, `dev-failpoints` records pass as a development core, and so do clean release records. DENY
    /// (PRESERVE of the release core): the same fault point records are refused without the flag, for the profile,
    /// the dirty tree and the feature alike. DENY under the flag: a dirty release record (as `xtask dist` never
    /// writes one), a profile dist has no such build for, and every other rule (here a revision mismatch and an
    /// unbound binary) still holds.
    #[test]
    fn a_development_core_takes_dev_and_fault_point_builds_and_the_release_core_does_not() {
        let fp = dev_failpoint_three();
        let f = check_dists_as(&fp, true);
        assert!(f.ok(), "ALLOW: {:?}", f.errors);
        assert!(
            check_dists_as(&three(), true).ok(),
            "ALLOW: release records"
        );
        let f = check_dists(&fp);
        for want in [
            "nv-stx-agent: the core package takes clean release builds only (profile dev, dirty true)",
            "nv-stx-helper: the core package takes clean release builds only",
            "nv-stxctl: the core package takes clean release builds only",
            "nv-stx-agent: feature dev-failpoints is resolved; the release core never carries a fault point build",
        ] {
            assert!(
                f.has(want),
                "DENY without the flag: want {want:?} in {:?}",
                f.errors
            );
        }
        let refuse = |edit: &dyn Fn(&mut [DistOutput; 3]), want: &str| {
            let mut d = dev_failpoint_three();
            edit(&mut d);
            let f = check_dists_as(&d, true);
            assert!(f.has(want), "want {want:?} in {:?}", f.errors);
        };
        refuse(
            &|d| d[2].record.profile = "release".into(),
            "nv-stxctl: a development core takes dev builds or clean release builds (profile release, dirty true)",
        );
        refuse(
            &|d| d[1].record.profile = "bench".into(),
            "nv-stx-helper: a development core takes dev builds or clean release builds (profile bench",
        );
        refuse(
            &|d| d[1].record.source.revision = "1".repeat(40),
            "nv-stx-helper: source revision",
        );
        refuse(&|d| d[0].binary.push(0), "nv-stx-agent: binary.sha256");
    }

    /// The package's `development_only` is never `false` for a dev or fault point record, with or without the flag;
    /// it is `false` only for clean release records without the flag (the release core).
    #[test]
    fn a_dev_or_fault_point_record_is_never_a_release_core() {
        assert!(
            !is_development_core(&three(), false),
            "PRESERVE: the release core"
        );
        assert!(is_development_core(&three(), true));
        assert!(is_development_core(&dev_failpoint_three(), false));
        assert!(is_development_core(&dev_failpoint_three(), true));
        let mut d = three();
        d[2].record.profile = "dev".into();
        assert!(is_development_core(&d, false), "a dev record");
        let mut d = three();
        d[1].record.features.push("failpoints".into());
        assert!(is_development_core(&d, false), "a fault point record");
    }

    #[test]
    fn the_layout_is_section_3_9_with_no_debug_file() {
        let entries = layout(&packaging(), &three()).unwrap();
        let paths: Vec<&str> = entries
            .iter()
            .map(|e| match e {
                Entry::File { path, .. } | Entry::Symlink { path, .. } => path.as_str(),
            })
            .collect();
        for want in [
            "/usr/lib/nv-stx/core/bin/nv-stx-agent",
            "/usr/lib/nv-stx/core/bin/nv-stx-helper",
            "/usr/lib/nv-stx/core/bin/nv-stxctl",
            "/usr/bin/nv-stxctl",
            "/usr/lib/nv-stx/core/share/build-records/nv-stx-agent.v1.json",
            "/usr/lib/nv-stx/core/share/sbom/nv-stxctl.cdx.json",
            "/usr/lib/nv-stx/core/share/supervision-profile.json",
            "/usr/lib/nv-stx/core/share/node.toml.example",
            "/usr/lib/nv-stx/core/share/presets/empty-core@1.json",
            "/usr/lib/nv-stx/core/share/bom/040bc8c16077fba497b278b9c6861685365afda3f217f312e74bbd981979cfe0.json",
            "/usr/lib/nv-stx/core/share/presets/empty-core@2.json",
            "/usr/lib/nv-stx/core/share/bom/c2bd9cecdb0b1619f4f294a9ed9af161e515ad2056083b087ee421cf4ceb626a.json",
            "/usr/lib/nv-stx/core/share/presets/dev-combined-bf3-b3220@2.json",
            "/usr/lib/nv-stx/core/share/presets/dev-combined-bf3-b3220@3.json",
            "/usr/lib/nv-stx/core/share/presets/dev-combined-bf3-b3220@4.json",
            "/usr/lib/nv-stx/core/share/presets/dev-combined-bf3-b3220@5.json",
            "/usr/lib/nv-stx/core/share/sysusers.d/nv-stx.conf",
            "/usr/lib/nv-stx/core/share/tmpfiles.d/nv-stx.conf",
            "/usr/lib/nv-stx/core/share/trust/policy.json",
            "/usr/lib/systemd/system-preset/90-nv-stx.preset",
            "/usr/lib/systemd/system/nv-stx-agent.service",
            "/usr/lib/systemd/system/nv-stx-helper.path",
            "/usr/lib/systemd/system/nv-stx-updater.service",
            "/usr/lib/systemd/system/nv-stx-provider@.socket",
            "/usr/lib/systemd/system/nv-stx-provider@.service",
            "/usr/lib/systemd/system/nvstx.slice",
            "/usr/lib/systemd/system/nvstx-data-workers.slice",
        ] {
            assert!(paths.contains(&want), "{want} missing from {paths:?}");
        }
        // every path once: the r3 BOM, which two presets bind, is not packed twice
        let unique: std::collections::BTreeSet<&str> = paths.iter().copied().collect();
        assert_eq!(
            unique.len(),
            paths.len(),
            "a path is packed twice: {paths:?}"
        );
        assert!(
            !paths
                .iter()
                .any(|p| p.ends_with(".debug") || p.contains(".build-id"))
        );
        assert!(
            !paths
                .iter()
                .any(|p| p.contains("release.json") || p.contains("release.dsse")),
            "no release manifest in the .deb (SEAM-19 0.21)"
        );
        // WP-D0-02 task 4: the built-in trust anchors are the shipped pre-release policy byte for byte
        let shipped = std::fs::read(packaging().join(BUILTIN_TRUST_SOURCE)).unwrap();
        assert!(
            entries
                .iter()
                .any(|e| matches!(e, Entry::File { path, bytes, .. }
                if path == "/usr/lib/nv-stx/core/share/trust/policy.json" && *bytes == shipped)),
            "the built-in anchors are packaging/trust/pre-release.trust-policy.json"
        );
        // the §3.9 modes (SEAM-19): the three binaries 0555, every other file 0444
        for e in &entries {
            if let Entry::File { path, mode, .. } = e {
                let want = if path.starts_with(&format!("{BIN_DIR}/")) {
                    EXEC_MODE
                } else {
                    FILE_MODE
                };
                assert_eq!(*mode, want, "{path}");
            }
        }
        // the whole layout builds in the §3.16 dialect
        let spec = DebSpec {
            control: control("0.1.0", "amd64"),
            entries,
            mtime: 1,
        };
        assert!(deb::build(&spec).is_ok());
    }

    #[test]
    fn the_shipped_units_carry_no_trailing_comment() {
        // systemd reads `#` only at the start of a line: a trailing comment would become part of the value
        for e in std::fs::read_dir(packaging().join("systemd")).unwrap() {
            let p = e.unwrap().path();
            for l in std::fs::read_to_string(&p).unwrap().lines() {
                let t = l.trim_start();
                assert!(
                    t.starts_with('#') || !t.contains('#'),
                    "{}: {l}",
                    p.display()
                );
            }
        }
    }

    #[test]
    fn a_timer_unit_is_refused() {
        let dir =
            std::env::temp_dir().join(format!("nvstx-package-core-timer-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        scratch_tree(&dir);
        assert!(
            layout(&dir, &three()).is_ok(),
            "PRESERVE: a service-only tree lays out"
        );
        std::fs::write(dir.join("systemd/nv-stx-gc.timer"), b"[Timer]\n").unwrap();
        let e = layout(&dir, &three()).unwrap_err().to_string();
        assert!(e.contains("INV-DEP-49"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_socket_unit_is_shipped_and_other_types_are_refused() {
        let dir =
            std::env::temp_dir().join(format!("nvstx-package-core-socket-{}", std::process::id()));
        scratch_tree(&dir);
        std::fs::write(
            dir.join("systemd/nv-stx-provider@.socket"),
            b"[Socket]\nIPAccounting=yes\n",
        )
        .unwrap();
        let entries = layout(&dir, &three()).unwrap();
        assert!(
            entries.iter().any(|e| matches!(e, Entry::File { path, .. }
                if path == "/usr/lib/systemd/system/nv-stx-provider@.socket")),
            "the socket template is not laid out"
        );
        // DENY: each type outside the list, one at a time
        for bad in [
            "nv-stx-x.mount",
            "nv-stx-x.automount",
            "nv-stx-x.target",
            "nv-stx-x.socket.bak",
        ] {
            scratch_tree(&dir);
            std::fs::write(dir.join("systemd").join(bad), b"[Unit]\n").unwrap();
            let e = layout(&dir, &three()).unwrap_err().to_string();
            assert!(e.contains("INV-DEP-49"), "{bad}: {e}");
        }
        // the shipped tree carries the provider socket template and the service template it activates
        for template in ["nv-stx-provider@.socket", "nv-stx-provider@.service"] {
            assert!(
                packaging().join("systemd").join(template).is_file(),
                "{template}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The `nv-stx-provider@.service` template and its composition with the helper-rendered per-instance drop-in
    /// `nv-stx-provider@<instance>.service.d/50-nv-stx.conf`. The template must not carry `ExecStart=`, `User=` or
    /// `Group=`: only the drop-in names the release binary and the account, so an instance whose drop-in was never
    /// rendered has no `ExecStart=` and cannot load (fail closed, never root).
    mod provider_service {
        use super::packaging;

        const TEMPLATE: &str = "systemd/nv-stx-provider@.service";
        const SOCKET: &str = "nv-stx-provider@%i.socket";

        /// Every key common to every instance, with its value: `(section, key, value)`.
        const COMMON: [(&str, &str, &str); 22] = [
            (
                "Unit",
                "Description",
                "nv-stx provider %i (nvpv/1, socket-activated)",
            ),
            ("Service", "Type", "simple"),
            ("Service", "Slice", "nvstx-prov.slice"),
            ("Service", "NoNewPrivileges", "yes"),
            ("Service", "CapabilityBoundingSet", ""),
            ("Service", "AmbientCapabilities", ""),
            ("Service", "ProtectSystem", "strict"),
            ("Service", "ProtectHome", "yes"),
            ("Service", "PrivateTmp", "yes"),
            ("Service", "PrivateDevices", "yes"),
            ("Service", "ProtectKernelTunables", "yes"),
            ("Service", "ProtectKernelModules", "yes"),
            ("Service", "ProtectKernelLogs", "yes"),
            ("Service", "ProtectControlGroups", "yes"),
            ("Service", "RestrictNamespaces", "yes"),
            ("Service", "RestrictSUIDSGID", "yes"),
            ("Service", "LockPersonality", "yes"),
            ("Service", "SystemCallArchitectures", "native"),
            ("Service", "UMask", "0077"),
            ("Service", "IPAccounting", "yes"),
            ("Service", "Restart", "on-failure"),
            ("Service", "RestartPreventExitStatus", "64 69 78"),
        ];

        /// Keys the template must not set: the drop-in's three, and two that are per instance or would break CP-020.
        const NOT_IN_TEMPLATE: [&str; 5] = [
            "ExecStart",
            "User",
            "Group",
            "RestrictAddressFamilies",
            "ReadWritePaths",
        ];

        /// Keys whose assignments accumulate in systemd (an empty assignment resets the list); every other key takes
        /// the last assignment.
        const LIST_KEYS: [&str; 4] = ["ExecStart", "Environment", "Requires", "After"];

        /// One `key=value` assignment in file order, with its section.
        #[derive(Clone, Debug, PartialEq)]
        struct Assign {
            section: String,
            key: String,
            value: String,
        }

        /// A small reader of the unit-file subset the core ships: `[Section]` headers and `Key=Value` lines; a line
        /// starting with `#` or `;` is a comment (systemd reads them only at the start of a line). Anything else,
        /// continuation lines included, is refused rather than guessed at.
        fn parse(text: &str) -> Result<(Vec<String>, Vec<Assign>), String> {
            let (mut sections, mut out) = (Vec::new(), Vec::new());
            for (n, raw) in text.lines().enumerate() {
                let line = raw.trim();
                if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                    continue;
                }
                if let Some(s) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                    sections.push(s.to_owned());
                    continue;
                }
                let section = sections
                    .last()
                    .ok_or_else(|| format!("line {}: an assignment before any section", n + 1))?;
                let (k, v) = line
                    .split_once('=')
                    .filter(|_| !line.ends_with('\\'))
                    .ok_or_else(|| format!("line {}: not one Key=Value line: {raw:?}", n + 1))?;
                out.push(Assign {
                    section: section.clone(),
                    key: k.trim().to_owned(),
                    value: v.trim().to_owned(),
                });
            }
            Ok((sections, out))
        }

        /// The effective value list of `(section, key)` after the assignments in order (systemd's model: later wins;
        /// a list key accumulates, and its empty assignment resets it).
        fn effective(assigns: &[Assign], section: &str, key: &str) -> Option<Vec<String>> {
            let mut v: Option<Vec<String>> = None;
            for a in assigns
                .iter()
                .filter(|a| a.section == section && a.key == key)
            {
                if LIST_KEYS.contains(&key) {
                    let list = v.get_or_insert_with(Vec::new);
                    if a.value.is_empty() {
                        list.clear();
                    } else {
                        list.extend(a.value.split_whitespace().map(str::to_owned));
                    }
                } else {
                    v = Some(vec![a.value.clone()]);
                }
            }
            v
        }

        /// The common keys every instance inherits from the template, read on the effective unit.
        fn common_findings(assigns: &[Assign]) -> Vec<String> {
            let mut f = Vec::new();
            for (section, key, want) in COMMON {
                match effective(assigns, section, key) {
                    Some(v) if v == [want] => {}
                    got => f.push(format!("[{section}] {key}={want:?} wanted, found {got:?}")),
                }
            }
            for key in ["Requires", "After"] {
                if !effective(assigns, "Unit", key).is_some_and(|v| v.iter().any(|u| u == SOCKET)) {
                    f.push(format!("[Unit] {key}= does not name {SOCKET}"));
                }
            }
            f
        }

        /// The template lint: no `[Install]`, none of [`NOT_IN_TEMPLATE`], each common key set once with its value,
        /// and `Requires=`/`After=` naming the instance's socket.
        fn lint_template(text: &str) -> Vec<String> {
            let (sections, assigns) = match parse(text) {
                Ok(p) => p,
                Err(e) => return vec![e],
            };
            let mut f = Vec::new();
            if sections.iter().any(|s| s == "Install") {
                f.push(
                    "an [Install] section: the template is started only through UnitControl".into(),
                );
            }
            for a in &assigns {
                if NOT_IN_TEMPLATE.contains(&a.key.as_str()) {
                    f.push(format!("[{}] {}= is not the template's", a.section, a.key));
                }
            }
            for (section, key, _) in COMMON {
                let n = assigns
                    .iter()
                    .filter(|a| a.section == section && a.key == key)
                    .count();
                if n > 1 {
                    f.push(format!("[{section}] {key}= is set {n} times"));
                }
            }
            f.extend(common_findings(&assigns));
            f
        }

        /// Whether the template composed with `drop_ins` (in order) is a loadable, non-root provider unit: exactly
        /// one absolute `ExecStart=` with no prefix, a non-root `User=` and `Group=`, every common key intact.
        fn loadable(template: &str, drop_ins: &[&str]) -> Result<(), Vec<String>> {
            let mut all = parse(template).map_err(|e| vec![e])?.1;
            for d in drop_ins {
                all.extend(parse(d).map_err(|e| vec![e])?.1);
            }
            let mut f = Vec::new();
            match effective(&all, "Service", "ExecStart").as_deref() {
                None | Some([]) => f.push("not loadable: no ExecStart=".to_owned()),
                Some([exec, ..]) if exec.starts_with('/') => {}
                Some([exec, ..]) => f.push(format!(
                    "ExecStart= {exec:?} is not an absolute path without a prefix"
                )),
            }
            let execs = all
                .iter()
                .filter(|a| a.section == "Service" && a.key == "ExecStart" && !a.value.is_empty())
                .count();
            let reset = all
                .iter()
                .any(|a| a.section == "Service" && a.key == "ExecStart" && a.value.is_empty());
            if execs > 1 || reset {
                f.push(format!(
                    "ExecStart= assigned {execs} times{}: exactly one is wanted",
                    if reset { " with a reset" } else { "" }
                ));
            }
            for key in ["User", "Group"] {
                match effective(&all, "Service", key).as_deref() {
                    Some([v]) if !v.is_empty() && v != "root" && v != "0" => {}
                    got => f.push(format!("{key}= {got:?}: a non-root account is wanted")),
                }
            }
            f.extend(common_findings(&all));
            if f.is_empty() { Ok(()) } else { Err(f) }
        }

        fn shipped() -> String {
            let p = packaging().join(TEMPLATE);
            std::fs::read_to_string(&p)
                .unwrap_or_else(|e| panic!("harness: {} is unreadable (NO DATA): {e}", p.display()))
        }

        /// A fixture of the drop-in the helper renders for CP-023: account, two environment lines and the release
        /// binary. The real renderer lands with #1799, which adds its own composition test against it.
        fn drop_in() -> String {
            let digest = "ab".repeat(32);
            let release = "cd".repeat(32);
            format!(
                "[Service]\nUser=nvstx-cp023\nGroup=nvstx-cp023\n\
                 Environment=NVSTX_PROVIDER_RELEASE_DIGEST={digest}\nEnvironment=NVSTX_PROVIDER_HOST_UID=990\n\
                 ExecStart=/var/lib/nv-stx/releases/{release}/bin/nv-stx-cp-023-admin\n"
            )
        }

        #[test]
        fn the_provider_service_template_passes_the_lint() {
            let text = shipped();
            assert_eq!(lint_template(&text), Vec::<String>::new());
            // non-vacuity: the reader sees the template's two sections and every common key
            let (sections, assigns) = parse(&text).unwrap();
            assert_eq!(sections, ["Unit", "Service"]);
            assert!(assigns.len() >= COMMON.len() + 2, "{assigns:?}");
        }

        #[test]
        fn the_lint_refuses_each_wrong_template() {
            let text = shipped();
            // DENY: each key the drop-in owns, an [Install] section, a per-instance or CP-020-breaking key
            for (extra, want) in [
                ("[Service]\nExecStart=/bin/true\n", "ExecStart"),
                ("[Service]\nUser=root\n", "User"),
                ("[Service]\nGroup=root\n", "Group"),
                ("[Install]\nWantedBy=multi-user.target\n", "[Install]"),
                (
                    "[Service]\nRestrictAddressFamilies=AF_UNIX\n",
                    "RestrictAddressFamilies",
                ),
                ("[Service]\nReadWritePaths=/var/lib/x\n", "ReadWritePaths"),
                ("[Service]\nNoNewPrivileges=yes\n", "set 2 times"),
            ] {
                let f = lint_template(&format!("{text}\n{extra}"));
                assert!(
                    f.iter().any(|m| m.contains(want)),
                    "{extra:?} accepted: {f:?}"
                );
            }
            // DENY: each common key removed or changed, one at a time
            for (section, key, value) in COMMON {
                let line = format!("{key}={value}");
                let removed: String = text
                    .lines()
                    .filter(|l| l.trim() != line)
                    .map(|l| format!("{l}\n"))
                    .collect();
                assert_ne!(
                    removed, text,
                    "harness: {line} is not a line of the template"
                );
                let f = lint_template(&removed);
                assert!(
                    f.iter().any(|m| m.contains(&format!("[{section}] {key}="))),
                    "{key} removed, accepted: {f:?}"
                );
                let changed = text.replace(&format!("\n{line}\n"), &format!("\n{line}x\n"));
                assert!(
                    !lint_template(&changed).is_empty(),
                    "{key} changed, accepted"
                );
            }
            // DENY: Requires=/After= naming another unit
            for key in ["Requires", "After"] {
                let other = text.replace(
                    &format!("{key}={SOCKET}"),
                    &format!("{key}=nv-stx-provider@other.socket"),
                );
                let f = lint_template(&other);
                assert!(
                    f.iter()
                        .any(|m| m.contains(&format!("[Unit] {key}= does not name"))),
                    "{key}: {f:?}"
                );
            }
            // DENY: a continuation line is refused, never guessed at
            assert!(!lint_template(&format!("{text}\n[Service]\nEnvironment=A=1 \\\n")).is_empty());
        }

        #[test]
        fn the_template_with_its_drop_in_is_a_loadable_non_root_provider() {
            let text = shipped();
            // DENY (fail closed): the template alone has no ExecStart=, so it is not loadable, and has no account
            let alone = loadable(&text, &[]).unwrap_err();
            assert!(
                alone.iter().any(|m| m == "not loadable: no ExecStart="),
                "{alone:?}"
            );
            assert!(alone.iter().any(|m| m.starts_with("User=")), "{alone:?}");
            assert!(alone.iter().any(|m| m.starts_with("Group=")), "{alone:?}");
            // ALLOW: template then drop-in is one absolute ExecStart=, User= and Group= set, every common key intact
            let d = drop_in();
            assert_eq!(loadable(&text, &[&d]), Ok(()));
            let all: Vec<Assign> = [text.as_str(), d.as_str()]
                .iter()
                .flat_map(|t| parse(t).unwrap().1)
                .collect();
            assert_eq!(
                effective(&all, "Service", "ExecStart").unwrap(),
                [format!(
                    "/var/lib/nv-stx/releases/{}/bin/nv-stx-cp-023-admin",
                    "cd".repeat(32)
                )]
            );
            assert_eq!(effective(&all, "Service", "User").unwrap(), ["nvstx-cp023"]);
            assert_eq!(
                effective(&all, "Service", "Group").unwrap(),
                ["nvstx-cp023"]
            );
            assert_eq!(effective(&all, "Service", "Environment").unwrap().len(), 2);
            assert_eq!(common_findings(&all), Vec::<String>::new());
            // DENY: a drop-in that loosens hardening, runs as root, adds a second, a relative or a prefixed
            // ExecStart=, or resets it
            for (extra, want) in [
                ("NoNewPrivileges=no\n", "NoNewPrivileges"),
                (
                    "CapabilityBoundingSet=CAP_SYS_ADMIN\n",
                    "CapabilityBoundingSet",
                ),
                ("Slice=system.slice\n", "Slice"),
                ("User=root\n", "User="),
                ("Group=0\n", "Group="),
                ("ExecStart=/bin/sh\n", "exactly one"),
                ("ExecStart=\nExecStart=/bin/sh\n", "with a reset"),
            ] {
                let f = loadable(&text, &[&format!("{d}{extra}")]).unwrap_err();
                assert!(f.iter().any(|m| m.contains(want)), "{extra:?}: {f:?}");
            }
            for exec in ["bin/x", "+/bin/x", "-/bin/x"] {
                let bad = d.replace(
                    &format!(
                        "ExecStart=/var/lib/nv-stx/releases/{}/bin/nv-stx-cp-023-admin",
                        "cd".repeat(32)
                    ),
                    &format!("ExecStart={exec}"),
                );
                let f = loadable(&text, &[&bad]).unwrap_err();
                assert!(
                    f.iter().any(|m| m.contains("not an absolute path")),
                    "{exec}: {f:?}"
                );
            }
        }
    }

    /// A minimal packaging tree: one service, the share files, both fragments and a disable-only preset.
    fn scratch_tree(dir: &Path) {
        let _ = std::fs::remove_dir_all(dir);
        for sub in [
            "systemd",
            "share/presets",
            "share/bom",
            "sysusers.d",
            "tmpfiles.d",
            "system-preset",
        ] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        for f in [
            "share/supervision-profile.json",
            "share/node.toml.example",
            "sysusers.d/nv-stx.conf",
            "tmpfiles.d/nv-stx.conf",
        ] {
            std::fs::write(dir.join(f), b"x").unwrap();
        }
        for (id, bom) in SHIPPED_PRESETS {
            std::fs::write(dir.join(format!("share/presets/{id}.json")), b"x").unwrap();
            std::fs::write(dir.join(format!("share/bom/{bom}.json")), b"x").unwrap();
        }
        std::fs::write(
            dir.join("system-preset/90-nv-stx.preset"),
            b"# comment\ndisable nv-stx-*\n",
        )
        .unwrap();
        std::fs::write(dir.join("systemd/nv-stx-agent.service"), b"[Unit]\n").unwrap();
        // the built-in trust anchors sit beside packaging/core, as packaging/trust does in the repository
        let trust = dir.join(BUILTIN_TRUST_SOURCE);
        std::fs::create_dir_all(trust.parent().unwrap()).unwrap();
        std::fs::write(trust, b"x").unwrap();
    }

    /// SEAM-19 INV-DEP-01 (#437 review B2, N2): the real package installs nothing in a boot-scanned directory, the
    /// fragments sit under the share directory for `prepare`, and the preset only disables. DENY: a preset line that
    /// enables, and every boot-scanned prefix, are refused.
    #[test]
    fn the_package_is_inert_until_first_enable() {
        let entries = layout(&packaging(), &three()).unwrap();
        for e in &entries {
            let p = match e {
                Entry::File { path, .. } | Entry::Symlink { path, .. } => path,
            };
            assert!(
                !BOOT_SCANNED.iter().any(|d| p.starts_with(d)),
                "{p} is boot-scanned"
            );
        }
        let preset = entries
            .iter()
            .find_map(|e| match e {
                Entry::File { path, bytes, .. } if path == PRESET_PATH => Some(bytes.clone()),
                _ => None,
            })
            .expect("the preset is shipped");
        assert!(String::from_utf8_lossy(&preset).contains("disable nv-stx-*"));
        let dir =
            std::env::temp_dir().join(format!("nvstx-package-core-inert-{}", std::process::id()));
        scratch_tree(&dir);
        for bad in [
            "enable nv-stx-agent.service\n",
            "disable nv-stx-*\nenable *\n",
        ] {
            std::fs::write(dir.join("system-preset/90-nv-stx.preset"), bad).unwrap();
            let e = layout(&dir, &three()).unwrap_err().to_string();
            assert!(e.contains("INV-DEP-01"), "{bad}: {e}");
        }
        let _ = std::fs::remove_dir_all(&dir);
        for p in BOOT_SCANNED {
            assert!(p.ends_with('/'), "{p} is a directory prefix");
        }
    }

    /// TPR first install (XO, 24 Nov 2026): the PD/TiKV units now carry `[Install]` and are enabled only by the helper
    /// after a successful activation, so the shipped core preset must leave every meta unit disabled under
    /// `systemctl preset-all`. Oracle: the unit files on disk under `packaging/meta/systemd/` (not a compiled list),
    /// each matched by a `disable` glob of the real `90-nv-stx.preset`, and the preset holds no `enable` line. systemd
    /// applies the first matching line, so with only `disable` lines any match is the verdict.
    #[test]
    fn preset_all_leaves_the_meta_units_disabled() {
        fn glob(p: &[u8], s: &[u8]) -> bool {
            match (p.first(), s.first()) {
                (None, None) => true,
                (Some(b'*'), _) => glob(&p[1..], s) || (!s.is_empty() && glob(p, &s[1..])),
                (Some(a), Some(b)) if a == b => glob(&p[1..], &s[1..]),
                _ => false,
            }
        }
        let root = crate::root();
        let preset =
            std::fs::read_to_string(root.join("packaging/core/system-preset/90-nv-stx.preset"))
                .unwrap();
        let rules: Vec<(&str, &str)> = preset
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| l.split_once(' ').expect("`<verb> <pattern>`"))
            .collect();
        assert!(
            rules.iter().all(|(verb, _)| *verb == "disable"),
            "{rules:?}"
        );
        let mut units: Vec<String> = std::fs::read_dir(root.join("packaging/meta/systemd"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.ends_with(".service"))
            .collect();
        units.sort();
        assert_eq!(units, ["nv-stx-pd.service", "nv-stx-tikv.service"]);
        for u in &units {
            assert!(
                rules
                    .iter()
                    .any(|(_, p)| glob(p.trim().as_bytes(), u.as_bytes())),
                "{u} is not disabled by the core preset"
            );
        }
        // PRESERVE: the matcher is not vacuous
        assert!(!glob(b"nv-stx-agent.service", b"nv-stx-pd.service"));
    }

    /// #437 review N5: a symlink under packaging/ is refused, not followed. PRESERVE: the regular file lays out.
    #[cfg(unix)]
    #[test]
    fn a_symlink_in_the_packaging_tree_is_refused() {
        let dir =
            std::env::temp_dir().join(format!("nvstx-package-core-link-{}", std::process::id()));
        scratch_tree(&dir);
        assert!(layout(&dir, &three()).is_ok());
        std::fs::remove_file(dir.join("share/node.toml.example")).unwrap();
        std::os::unix::fs::symlink("/etc/hostname", dir.join("share/node.toml.example")).unwrap();
        let e = layout(&dir, &three()).unwrap_err().to_string();
        assert!(e.contains("not a regular file"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// SEAM-19 §3.16 (#437 review B1), the pure check: HEAD, a clean packaging/core and the commit time must all match.
    #[test]
    fn the_packaging_tree_and_epoch_are_bound_to_the_revision() {
        let rev = "33b754ee779e38f1fea01eb2eebd860e772f260a";
        // PRESERVE
        assert!(
            check_tree_binding(
                rev,
                Some(&format!("{rev}\n")),
                Some(""),
                Some(1_793_631_764),
                1_793_631_764
            )
            .ok()
        );
        // DENY: each binding broken alone, and each git failure
        for (head, porc, ts) in [
            (
                Some("0000000000000000000000000000000000000001"),
                Some(""),
                Some(1_793_631_764),
            ),
            (
                Some(rev),
                Some(" M packaging/core/systemd/nv-stx-agent.service\n"),
                Some(1_793_631_764),
            ),
            (
                Some(rev),
                Some("?? packaging/core/systemd/extra.service\n"),
                Some(1_793_631_764),
            ),
            (Some(rev), Some(""), Some(1_793_631_765)),
            (None, Some(""), Some(1_793_631_764)),
            (Some(rev), None, Some(1_793_631_764)),
            (Some(rev), Some(""), None),
        ] {
            assert!(
                !check_tree_binding(rev, head, porc, ts, 1_793_631_764).ok(),
                "{head:?} {porc:?} {ts:?}"
            );
        }
    }

    /// The same, against a real git repository (the I/O half): PRESERVE at the commit; DENY for a dirty
    /// packaging/core, another HEAD, a wrong epoch, and a directory that is no repository.
    #[test]
    fn the_tree_binding_reads_a_real_repository() {
        let dir =
            std::env::temp_dir().join(format!("nvstx-package-core-git-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("packaging/core")).unwrap();
        std::fs::write(dir.join("packaging/core/a"), b"a").unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(&dir)
                .args([
                    "-c",
                    "user.name=t",
                    "-c",
                    "user.email=t@invalid",
                    "-c",
                    "commit.gpgsign=false",
                ])
                .args(args)
                .env("GIT_COMMITTER_DATE", "1793631764 +0000")
                .env("GIT_AUTHOR_DATE", "1793631764 +0000")
                .output()
                .expect("HARNESS: git");
            assert!(
                out.status.success(),
                "HARNESS: git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };
        git(&["init", "-q"]);
        git(&["add", "-A"]);
        git(&["commit", "-q", "-m", "one"]);
        let rev = git(&["rev-parse", "HEAD"]);
        assert!(tree_binding(&dir, &rev, 1_793_631_764).ok(), "PRESERVE");
        assert!(!tree_binding(&dir, &rev, 1_793_631_765).ok(), "DENY: epoch");
        std::fs::write(dir.join("packaging/core/b"), b"b").unwrap();
        assert!(
            !tree_binding(&dir, &rev, 1_793_631_764).ok(),
            "DENY: untracked file"
        );
        git(&["add", "-A"]);
        git(&["commit", "-q", "-m", "two"]);
        assert!(
            !tree_binding(&dir, &rev, 1_793_631_764).ok(),
            "DENY: HEAD moved on"
        );
        let _ = std::fs::remove_dir_all(&dir);
        let plain =
            std::env::temp_dir().join(format!("nvstx-package-core-nogit-{}", std::process::id()));
        std::fs::create_dir_all(&plain).unwrap();
        // inside some other checkout `git` may succeed, but HEAD is never this revision
        assert!(
            !tree_binding(&plain, &rev, 1_793_631_764).ok(),
            "DENY: no repository"
        );
        let _ = std::fs::remove_dir_all(&plain);
    }
}
