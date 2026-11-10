//! `cargo xtask package-console`: the console management-service `.deb` from one `cargo xtask dist` output (SEAM-19
//! §3.2, §3.5, §3.16 dialect; WP-D3-29 task 8 slice 1).
//!
//! The input is the dist output directory of `nv-stx-console` (the binary, `build-record.v1.json` and
//! `sbom.cdx.json`) built as a `card` artifact for the `generic-host` deployment profile on
//! `x86_64-unknown-linux-gnu`: the production console runs off card on the x86_64 Linux `mgmt-host` (SEAM-19
//! OD-DEP-16, operator decision D29 (4)), never on a BlueField and never as a `ws` (PDK) build. The record must be a
//! clean release build that binds its binary and SBOM by SHA-256, with `NEEDED` inside the base-OS allowlist. The
//! package carries the binary under `/usr/lib/nv-stx/console/`, the `packaging/console/` unit, preset and fragments,
//! and the two slices `nvstx.slice` and `nvstx-mgmt.slice` read byte for byte from `packaging/core/systemd/` (the
//! mgmt-host runs no core, and without the slice files systemd would create the slices implicitly, without IP
//! accounting). It sums the installed bytes per budget row, refuses a row or the total over budget before writing
//! anything, and writes `nv-stx-console_<version>_amd64.deb` (through `nv_stx_build::deb`) plus
//! `package-console.json`. It builds no `.nvx` and never signs.

use crate::package_core::{
    BOOT_SCANNED, DistOutput, over_budget, read_dist, read_regular, tree_binding_paths,
};
use crate::util::{Findings, sha256_hex};
use anyhow::{Context, Result, bail};
use nv_stx_build::deb::{self, Control, DebSpec, EXEC_MODE, Entry, FILE_MODE};
use nv_stx_build::elf::NEEDED_ALLOW;
use nv_stx_build::record::{ArtifactKind, build_record_errors};
use serde_json::json;
use std::path::{Path, PathBuf};

const MIB: u64 = 1 << 20;

/// The binary, which is also its Cargo package.
pub const BINARY: &str = "nv-stx-console";
/// The only target triple the production console is packaged for (SEAM-19 OD-DEP-16, D29 (4)).
pub const TARGET: &str = "x86_64-unknown-linux-gnu";
/// The only deployment profile: the mgmt-host is a plain Linux host, never a BlueField.
pub const DEPLOYMENT_PROFILE: &str = "generic-host";
/// Where the console binary is installed (mirrors the core's §3.9 `/usr/lib/nv-stx/core/bin`).
pub const BIN_DIR: &str = "/usr/lib/nv-stx/console/bin";
/// Where the console's shared files are installed.
pub const SHARE_DIR: &str = "/usr/lib/nv-stx/console/share";
/// Where dpkg-installed units go (SEAM-19 §3.5).
pub const UNIT_DIR: &str = "/usr/lib/systemd/system";
/// The console's systemd preset: `disable` only (SEAM-19 INV-DEP-01).
pub const PRESET_PATH: &str = "/usr/lib/systemd/system-preset/90-nv-stx-console.preset";
/// The slices the console runs in, read from the core's packaging tree byte for byte (relative to `packaging/`).
pub const UNITS_FROM_CORE: [&str; 2] =
    ["core/systemd/nvstx.slice", "core/systemd/nvstx-mgmt.slice"];
/// The tree paths the package reads, bound to the record's revision (SEAM-19 §3.16).
pub const TREE_PATHS: [&str; 3] = [
    "packaging/console",
    "packaging/core/systemd/nvstx.slice",
    "packaging/core/systemd/nvstx-mgmt.slice",
];

/// The budget rows, in bytes: (row, limit). `share` is the units, slices, preset, fragments, SBOM and build record;
/// `needed` is shared libraries outside the base-OS allowlist, which this command refuses outright, so it is always 0.
pub const BUDGETS: [(&str, u64); 4] = [
    ("nv-stx-console", 16 * MIB),
    ("share", 2 * MIB),
    ("needed", 4 * MIB),
    ("total", 22 * MIB),
];

/// Command options.
#[derive(Clone, Debug)]
pub struct Opts {
    /// The `nv-stx-console` dist output directory.
    pub dist: PathBuf,
    /// Output directory (created if absent).
    pub out: PathBuf,
    /// Package version; defaults to the console's crate version.
    pub version: Option<String>,
    /// `SOURCE_DATE_EPOCH`: the mtime of every entry.
    pub source_date_epoch: u64,
}

/// Every reason the dist output cannot become the console package (empty when it can).
pub fn check_dist(o: &DistOutput) -> Findings {
    let mut f = Findings::default();
    let r = &o.record;
    for e in build_record_errors(r) {
        f.err(format!("{BINARY}: build record: {e}"));
    }
    if r.artifact != BINARY || r.package != BINARY {
        f.err(format!(
            "the record describes {}/{}, expected {BINARY}/{BINARY}",
            r.package, r.artifact
        ));
    }
    // SEAM-19 INV-DEP-56: an example record is test tooling and is never packaged
    if r.kind() != ArtifactKind::Bin {
        f.err(format!(
            "{BINARY}: an example record is test tooling and is never packaged (SEAM-01 INV-WS-50)"
        ));
    }
    // SEAM-19 INV-DEP-51: a package takes no record from a dirty tree
    if r.profile != "release" || r.source.dirty {
        f.err(format!(
            "{BINARY}: the console package takes clean release builds only (profile {}, dirty {})",
            r.profile, r.source.dirty
        ));
    }
    if r.artifact_class != "card" {
        f.err(format!(
            "{BINARY}: artifact_class {} is not card (a ws build is the PDK console, never the mgmt-host package)",
            r.artifact_class
        ));
    }
    // SEAM-19 INV-DEP-58: the artifact's profile is the mgmt-host's, never bluefield
    if r.deployment_profile.as_deref() != Some(DEPLOYMENT_PROFILE) {
        f.err(format!(
            "{BINARY}: deployment_profile {} is not {DEPLOYMENT_PROFILE}",
            r.deployment_profile
                .as_deref()
                .unwrap_or("bluefield (absent)")
        ));
    }
    // SEAM-19 INV-DEP-58: the artifact's triple is the mgmt-host's (OD-DEP-16, D29 (4)), never aarch64
    if r.target != TARGET {
        f.err(format!(
            "{BINARY}: target {} is not {TARGET}: the production console is x86_64 only",
            r.target
        ));
    }
    // SEAM-19 INV-DEP-51: the record binds exactly these bytes
    if r.binary.sha256 != sha256_hex(&o.binary) {
        f.err(format!(
            "{BINARY}: binary.sha256 does not match the binary in the dist directory"
        ));
    }
    if r.sbom.sha256 != sha256_hex(&o.sbom) {
        f.err(format!(
            "{BINARY}: sbom.sha256 does not match sbom.cdx.json"
        ));
    }
    // SEAM-01 INV-WS-09: NEEDED inside the base-OS allowlist, so the "needed" row is 0
    for n in &r.binary.needed {
        if !NEEDED_ALLOW.contains(&n.as_str()) {
            f.err(format!(
                "{BINARY}: NEEDED {n} is outside the base-OS allowlist; the console package carries no shared library"
            ));
        }
    }
    f
}

fn is_unit(name: &str) -> bool {
    name.ends_with(".service") || name.ends_with(".slice")
}

/// The package entries: the binary, its record and SBOM, `packaging/console/` and the two core slices. `packaging` is
/// the repository's `packaging/` directory.
pub fn layout(packaging: &Path, d: &DistOutput) -> Result<Vec<Entry>> {
    let read = |rel: &str| read_regular(packaging, rel);
    let mut e = vec![
        Entry::File {
            path: format!("{BIN_DIR}/{BINARY}"),
            mode: EXEC_MODE,
            bytes: d.binary.clone(),
        },
        Entry::File {
            path: format!("{SHARE_DIR}/build-records/{BINARY}.v1.json"),
            mode: FILE_MODE,
            bytes: d.record_bytes.clone(),
        },
        Entry::File {
            path: format!("{SHARE_DIR}/sbom/{BINARY}.cdx.json"),
            mode: FILE_MODE,
            bytes: d.sbom.clone(),
        },
    ];
    // SEAM-19 INV-DEP-01: applied by the operator before the first start, never scanned at boot
    for frag in [
        "sysusers.d/nv-stx-console.conf",
        "tmpfiles.d/nv-stx-console.conf",
    ] {
        e.push(Entry::File {
            path: format!("{SHARE_DIR}/{frag}"),
            mode: FILE_MODE,
            bytes: read(&format!("console/{frag}"))?,
        });
    }
    let units = packaging.join("console/systemd");
    let mut names: Vec<String> = std::fs::read_dir(&units)
        .with_context(|| format!("reading {}", units.display()))?
        .map(|x| x.map(|x| x.file_name().to_string_lossy().into_owned()))
        .collect::<std::io::Result<_>>()?;
    names.sort();
    if names.is_empty() {
        bail!("{} holds no unit", units.display());
    }
    for n in names {
        // SEAM-19 INV-DEP-49: no timer, path or other unit kind enters the console package
        if !is_unit(&n) {
            bail!(
                "{}/{n}: the console package ships only .service and .slice units (SEAM-19 §3.5, INV-DEP-49)",
                units.display()
            );
        }
        if UNITS_FROM_CORE
            .iter()
            .any(|c| c.ends_with(&format!("/{n}")))
        {
            bail!(
                "{}/{n}: the slice comes from packaging/core/systemd byte for byte, never a second copy",
                units.display()
            );
        }
        e.push(Entry::File {
            path: format!("{UNIT_DIR}/{n}"),
            mode: FILE_MODE,
            bytes: read(&format!("console/systemd/{n}"))?,
        });
    }
    for rel in UNITS_FROM_CORE {
        let n = rel.rsplit('/').next().unwrap_or(rel);
        e.push(Entry::File {
            path: format!("{UNIT_DIR}/{n}"),
            mode: FILE_MODE,
            bytes: read(rel)?,
        });
    }
    let preset = read("console/system-preset/90-nv-stx-console.preset")?;
    // SEAM-19 INV-DEP-01: the preset only ever disables
    if String::from_utf8_lossy(&preset)
        .lines()
        .map(str::trim)
        .any(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with("disable "))
    {
        bail!("{PRESET_PATH}: every line must be `disable <pattern>` (SEAM-19 INV-DEP-01)");
    }
    e.push(Entry::File {
        path: PRESET_PATH.to_owned(),
        mode: FILE_MODE,
        bytes: preset,
    });
    // SEAM-19 INV-DEP-01: nothing lands where a boot unit would act on it
    if let Some(p) = e.iter().find_map(|x| {
        let p = match x {
            Entry::File { path, .. } | Entry::Symlink { path, .. } => path,
        };
        BOOT_SCANNED
            .iter()
            .any(|d| p.starts_with(d))
            .then(|| p.clone())
    }) {
        bail!("{p} is in a boot-scanned directory (SEAM-19 INV-DEP-01)");
    }
    Ok(e)
}

/// Installed bytes per budget row, in [`BUDGETS`] order: (row, bytes, limit).
pub fn budget_rows(
    entries: &[Entry],
    limits: &[(&'static str, u64); 4],
) -> Vec<(&'static str, u64, u64)> {
    let bin_path = format!("{BIN_DIR}/{BINARY}");
    let console: u64 = entries
        .iter()
        .map(|e| match e {
            Entry::File { path, bytes, .. } if *path == bin_path => bytes.len() as u64,
            _ => 0,
        })
        .sum();
    let total = deb::installed_bytes(entries);
    let bytes = [console, total - console, 0, total];
    limits
        .iter()
        .zip(bytes)
        .map(|((row, limit), b)| (*row, b, *limit))
        .collect()
}

/// The control fields of the console package.
pub fn control(version: &str, architecture: &str) -> Control {
    Control {
        package: BINARY.into(),
        version: version.into(),
        architecture: architecture.into(),
        maintainer: "nv-stx core team <nv-stx-core@invalid>".into(),
        section: "admin".into(),
        priority: "optional".into(),
        description:
            "nv-stx console: the headless console backend for the off-card management host".into(),
    }
}

/// The budget check, then the package and its report under `out`, each by atomic rename. A row or the total over
/// its limit is refused before anything is written (`Ok(false)`).
pub(crate) fn emit(
    out: &Path,
    d: &DistOutput,
    entries: Vec<Entry>,
    version: &str,
    source_date_epoch: u64,
    limits: &[(&'static str, u64); 4],
) -> Result<bool> {
    let rows = budget_rows(&entries, limits);
    for (r, b, l) in &rows {
        println!("package-console: {r:<14} {b:>10} bytes (budget {l})");
    }
    let over = over_budget(&rows);
    if !over.is_empty() {
        for m in &over {
            eprintln!("package-console: {m}");
        }
        return Ok(false);
    }
    let a = &d.record;
    let arch = deb::debian_arch(&a.target).context("target triple")?;
    let spec = DebSpec {
        control: control(version, arch),
        entries,
        mtime: source_date_epoch,
    };
    let bytes = deb::build(&spec).map_err(|e| anyhow::anyhow!("{e}"))?;
    let name = deb::file_name(&spec.control);
    std::fs::create_dir_all(out).with_context(|| format!("creating {}", out.display()))?;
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
        "schema": "nv-stx.xtask.package-console.v1",
        "deb": {"file": name, "sha256": sha256_hex(&bytes), "size_bytes": bytes.len()},
        "package": BINARY, "version": version, "architecture": arch, "target": a.target,
        "deployment_profile": a.deployment_profile,
        "source_revision": a.source.revision, "source_date_epoch": source_date_epoch,
        "installed_bytes": rows.iter().map(|(r, b, l)| json!({"row": r, "bytes": b, "budget": l})).collect::<Vec<_>>(),
        "files": files,
    });
    // the package then the report, so a report's presence implies the package
    let write = |n: &str, b: &[u8]| -> Result<()> {
        let tmp = out.join(format!("{n}.tmp"));
        std::fs::write(&tmp, b).with_context(|| format!("writing {}", tmp.display()))?;
        std::fs::rename(&tmp, out.join(n))
            .with_context(|| format!("renaming {}", tmp.display()))?;
        Ok(())
    };
    write(&name, &bytes)?;
    write(
        "package-console.json",
        serde_json::to_string_pretty(&report)?.as_bytes(),
    )?;
    println!(
        "package-console: wrote {} ({} bytes, sha256 {})",
        out.join(&name).display(),
        bytes.len(),
        sha256_hex(&bytes)
    );
    Ok(true)
}

/// Entry point.
pub fn run(root: &Path, o: &Opts) -> Result<bool> {
    // a release's seam stamps may neither lag (a pending changelog fragment) nor drift, as for package-core
    if let Err(e) = crate::seam_stamp::strict_check(root) {
        eprintln!("package-console: {e}");
        return Ok(false);
    }
    let d = read_dist(&o.dist, BINARY)?;
    let mut f = check_dist(&d);
    if f.ok() {
        // the unit, fragments and slices are the record's revision, and the mtime is its time (SEAM-19 §3.16)
        f.extend(tree_binding_paths(
            root,
            &d.record.source.revision,
            o.source_date_epoch,
            &TREE_PATHS,
        ));
    }
    if !f.ok() {
        return Ok(f.report("package-console"));
    }
    let entries = layout(&root.join("packaging"), &d)?;
    let version = o
        .version
        .clone()
        .unwrap_or_else(|| d.record.version.clone());
    emit(&o.out, &d, entries, &version, o.source_date_epoch, &BUDGETS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nv_stx_build::record::BuildRecord;

    fn repo() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    fn packaging() -> PathBuf {
        repo().join("packaging")
    }

    /// A clean generic-host x86_64 release record for the console, bound to `binary`, from the SEAM-01 golden fixture.
    fn console_dist(binary: &[u8]) -> DistOutput {
        let path = repo().join("schemas/workspace/fixtures/build-record.valid.json");
        let mut record: BuildRecord =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let sbom = b"{\"bomFormat\":\"CycloneDX\",\"bin\":\"nv-stx-console\"}".to_vec();
        record.artifact = BINARY.into();
        record.package = BINARY.into();
        record.target = TARGET.into();
        record.deployment_profile = Some(DEPLOYMENT_PROFILE.into());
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

    fn dist() -> DistOutput {
        console_dist(b"\x7fELF console")
    }

    fn paths(entries: &[Entry]) -> Vec<&str> {
        entries
            .iter()
            .map(|e| match e {
                Entry::File { path, .. } | Entry::Symlink { path, .. } => path.as_str(),
            })
            .collect()
    }

    fn file<'a>(entries: &'a [Entry], want: &str) -> &'a [u8] {
        entries
            .iter()
            .find_map(|e| match e {
                Entry::File { path, bytes, .. } if path == want => Some(bytes.as_slice()),
                _ => None,
            })
            .unwrap_or_else(|| panic!("{want} is not in the package"))
    }

    #[test]
    fn a_clean_generic_host_x86_64_record_passes() {
        let f = check_dist(&dist());
        assert!(f.ok(), "{:?}", f.errors);
    }

    /// DENY, one change each, each with the refusal that names it. The aarch64 case is a record-valid generic-host
    /// pair (SEAM-19 §3.28.2), so only this command's own triple rule refuses it.
    #[test]
    fn each_record_mismatch_is_refused() {
        let refuse = |edit: &dyn Fn(&mut DistOutput), want: &str| {
            let mut d = dist();
            edit(&mut d);
            let f = check_dist(&d);
            assert!(!f.ok(), "accepted: want {want:?}");
            assert!(f.has(want), "want {want:?} in {:?}", f.errors);
        };
        refuse(&|d| d.record.source.dirty = true, "clean release builds");
        refuse(&|d| d.record.profile = "dev".into(), "clean release builds");
        refuse(
            &|d| d.record.artifact_class = "ws".into(),
            "artifact_class ws is not card",
        );
        refuse(
            &|d| d.record.deployment_profile = None,
            "deployment_profile bluefield (absent) is not generic-host",
        );
        refuse(
            &|d| d.record.target = "aarch64-unknown-linux-gnu".into(),
            "target aarch64-unknown-linux-gnu is not x86_64-unknown-linux-gnu",
        );
        refuse(
            &|d| d.record.artifact = "nv-stx-agent".into(),
            "the record describes nv-stx-console/nv-stx-agent",
        );
        refuse(
            &|d| d.record.package = "nv-stx-agent".into(),
            "the record describes nv-stx-agent/nv-stx-console",
        );
        refuse(
            &|d| d.record.artifact_kind = Some(ArtifactKind::Example),
            "example record",
        );
        refuse(&|d| d.binary.push(0), "binary.sha256");
        refuse(&|d| d.sbom.push(b' '), "sbom.sha256");
        refuse(
            &|d| d.record.binary.needed.push("libfoo.so".into()),
            "NEEDED libfoo.so",
        );
    }

    #[test]
    fn the_layout_is_exactly_the_console_entries_and_builds() {
        let entries = layout(&packaging(), &dist()).unwrap();
        assert_eq!(
            paths(&entries),
            [
                "/usr/lib/nv-stx/console/bin/nv-stx-console",
                "/usr/lib/nv-stx/console/share/build-records/nv-stx-console.v1.json",
                "/usr/lib/nv-stx/console/share/sbom/nv-stx-console.cdx.json",
                "/usr/lib/nv-stx/console/share/sysusers.d/nv-stx-console.conf",
                "/usr/lib/nv-stx/console/share/tmpfiles.d/nv-stx-console.conf",
                "/usr/lib/systemd/system/nv-stx-console.service",
                "/usr/lib/systemd/system/nvstx.slice",
                "/usr/lib/systemd/system/nvstx-mgmt.slice",
                "/usr/lib/systemd/system-preset/90-nv-stx-console.preset",
            ]
        );
        let p = paths(&entries);
        assert!(
            !p.iter()
                .any(|p| p.ends_with(".debug") || p.contains(".build-id"))
        );
        assert!(
            !p.iter()
                .any(|p| BOOT_SCANNED.iter().any(|d| p.starts_with(d)))
        );
        // the binary 0555, every other file 0444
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
        let spec = DebSpec {
            control: control("0.1.0", "amd64"),
            entries,
            mtime: 1,
        };
        assert!(deb::build(&spec).is_ok());
        assert_eq!(
            deb::file_name(&spec.control),
            "nv-stx-console_0.1.0_amd64.deb"
        );
    }

    /// The slices are packaging/core's bytes, never a copy that could drift.
    #[test]
    fn the_shipped_slices_are_the_core_files_byte_for_byte() {
        let entries = layout(&packaging(), &dist()).unwrap();
        for n in ["nvstx.slice", "nvstx-mgmt.slice"] {
            let core = std::fs::read(packaging().join("core/systemd").join(n)).unwrap();
            assert_eq!(
                file(&entries, &format!("{UNIT_DIR}/{n}")),
                core.as_slice(),
                "{n}"
            );
        }
        assert!(
            !packaging().join("console/systemd/nvstx.slice").exists()
                && !packaging()
                    .join("console/systemd/nvstx-mgmt.slice")
                    .exists()
        );
    }

    /// A minimal packaging tree: the console unit, both fragments, a disable-only preset and the two core slices.
    fn scratch_tree(dir: &Path) {
        let _ = std::fs::remove_dir_all(dir);
        for sub in [
            "console/systemd",
            "console/sysusers.d",
            "console/tmpfiles.d",
            "console/system-preset",
            "core/systemd",
        ] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        for f in [
            "console/systemd/nv-stx-console.service",
            "console/sysusers.d/nv-stx-console.conf",
            "console/tmpfiles.d/nv-stx-console.conf",
            "core/systemd/nvstx.slice",
            "core/systemd/nvstx-mgmt.slice",
        ] {
            std::fs::write(dir.join(f), b"x").unwrap();
        }
        std::fs::write(
            dir.join("console/system-preset/90-nv-stx-console.preset"),
            b"# comment\ndisable nv-stx-console.service\n",
        )
        .unwrap();
    }

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "nvstx-package-console-{tag}-{}",
            std::process::id()
        ));
        scratch_tree(&dir);
        dir
    }

    /// SEAM-19 INV-DEP-49: a timer (or a path unit) is refused. PRESERVE: the service-only tree lays out.
    #[test]
    fn a_timer_or_path_unit_is_refused() {
        let dir = scratch("timer");
        assert!(layout(&dir, &dist()).is_ok(), "PRESERVE");
        for bad in ["nv-stx-console-gc.timer", "nv-stx-console.path"] {
            std::fs::write(dir.join("console/systemd").join(bad), b"[Unit]\n").unwrap();
            let e = layout(&dir, &dist()).unwrap_err().to_string();
            assert!(e.contains("INV-DEP-49"), "{bad}: {e}");
            std::fs::remove_file(dir.join("console/systemd").join(bad)).unwrap();
        }
        // a second copy of a core slice is refused, not shipped beside the core's
        std::fs::write(dir.join("console/systemd/nvstx-mgmt.slice"), b"x").unwrap();
        let e = layout(&dir, &dist()).unwrap_err().to_string();
        assert!(e.contains("byte for byte"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A symlink under packaging/ (in the console tree or a core slice) is refused, not followed.
    #[cfg(unix)]
    #[test]
    fn a_symlink_in_the_packaging_tree_is_refused() {
        for rel in [
            "console/tmpfiles.d/nv-stx-console.conf",
            "core/systemd/nvstx-mgmt.slice",
        ] {
            let dir = scratch("link");
            assert!(layout(&dir, &dist()).is_ok(), "PRESERVE");
            std::fs::remove_file(dir.join(rel)).unwrap();
            std::os::unix::fs::symlink("/etc/hostname", dir.join(rel)).unwrap();
            let e = layout(&dir, &dist()).unwrap_err().to_string();
            assert!(e.contains("not a regular file"), "{rel}: {e}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// SEAM-19 INV-DEP-01: the preset only disables. PRESERVE: the shipped preset; DENY: an enabling line.
    #[test]
    fn a_preset_line_other_than_disable_is_refused() {
        let entries = layout(&packaging(), &dist()).unwrap();
        assert_eq!(
            String::from_utf8_lossy(file(&entries, PRESET_PATH))
                .lines()
                .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
                .collect::<Vec<_>>(),
            ["disable nv-stx-console.service"]
        );
        let dir = scratch("preset");
        for bad in [
            "enable nv-stx-console.service\n",
            "disable nv-stx-console.service\nenable *\n",
        ] {
            std::fs::write(
                dir.join("console/system-preset/90-nv-stx-console.preset"),
                bad,
            )
            .unwrap();
            let e = layout(&dir, &dist()).unwrap_err().to_string();
            assert!(e.contains("INV-DEP-01"), "{bad}: {e}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The budget rows (CT-DEP-41 style): every row and the total exactly at its limit pass and write the package and
    /// report; one byte over any row is refused and nothing is written.
    #[test]
    fn a_row_or_total_over_budget_is_refused_and_nothing_is_written() {
        let d = dist();
        let entries = layout(&packaging(), &d).unwrap();
        let rows = budget_rows(&entries, &BUDGETS);
        let (console, share, total) = (rows[0].1, rows[1].1, rows[3].1);
        assert_eq!(console, d.binary.len() as u64);
        assert_eq!(rows[2].1, 0, "no extra shared library");
        assert_eq!(total, console + share);
        assert_eq!(
            BUDGETS.map(|(_, l)| l / MIB),
            [16, 2, 4, 22],
            "the proposed rows"
        );
        let at = [
            ("nv-stx-console", console),
            ("share", share),
            ("needed", 0),
            ("total", total),
        ];
        let base = std::env::temp_dir().join(format!(
            "nvstx-package-console-budget-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        for i in [0, 1, 3] {
            let mut tight = at;
            tight[i].1 -= 1;
            let over = over_budget(&budget_rows(&entries, &tight));
            assert_eq!(over.len(), 1, "row {} one byte over: {over:?}", at[i].0);
            let out = base.join(format!("over-{i}"));
            assert!(!emit(&out, &d, entries.clone(), "0.1.0", 1, &tight).unwrap());
            assert!(!out.exists(), "DENY: nothing written for row {}", at[i].0);
        }
        let out = base.join("at");
        assert!(
            emit(&out, &d, entries.clone(), "0.1.0", 1, &at).unwrap(),
            "PRESERVE"
        );
        let deb_bytes = std::fs::read(out.join("nv-stx-console_0.1.0_amd64.deb")).unwrap();
        let report: serde_json::Value =
            serde_json::from_slice(&std::fs::read(out.join("package-console.json")).unwrap())
                .unwrap();
        assert_eq!(report["schema"], "nv-stx.xtask.package-console.v1");
        assert_eq!(report["deb"]["sha256"], sha256_hex(&deb_bytes));
        assert_eq!(report["architecture"], "amd64");
        assert_eq!(report["deployment_profile"], DEPLOYMENT_PROFILE);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// CT-WS-69 analogue, through `run`: a tree with a pending changelog fragment is refused before any dist output is
    /// read; a stamped tree passes the gate (and then fails reading the missing dist output).
    #[test]
    fn ct_ws_69_package_console_refuses_a_pending_tree() {
        use crate::seam_stamp::fragment_path;
        use crate::seam_stamp::testutil::{row, synth};
        let s = synth("ct-ws-69-package-console");
        let o = Opts {
            dist: s.0.join("no-dist"),
            out: s.0.join("out"),
            version: None,
            source_date_epoch: 0,
        };
        let e =
            run(&s.0, &o).expect_err("PRESERVE: a stamped tree passes the gate and reads the dist");
        assert!(format!("{e:#}").contains("no-dist"), "{e:#}");
        s.w(
            &fragment_path("SEAM-07", "0.11", "01-next"),
            &format!("{}\n", row("0.11", "Next")),
        );
        assert!(!run(&s.0, &o).unwrap(), "DENY: a pending tree is refused");
    }

    /// SEAM-19 §3.16, against a real git repository: PRESERVE at the commit, and with a dirty path the package does not
    /// read; DENY for a dirty packaging/console, a dirty core slice, an untracked console file and a wrong epoch.
    #[test]
    fn the_tree_binding_covers_the_console_tree_and_the_core_slices() {
        let dir =
            std::env::temp_dir().join(format!("nvstx-package-console-git-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for (f, b) in [
            ("packaging/console/systemd/nv-stx-console.service", "s"),
            ("packaging/core/systemd/nvstx.slice", "a"),
            ("packaging/core/systemd/nvstx-mgmt.slice", "m"),
            ("packaging/core/systemd/nv-stx-agent.service", "g"),
        ] {
            std::fs::create_dir_all(dir.join(f).parent().unwrap()).unwrap();
            std::fs::write(dir.join(f), b).unwrap();
        }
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
        let bind = |epoch| tree_binding_paths(&dir, &rev, epoch, &TREE_PATHS);
        assert!(bind(1_793_631_764).ok(), "PRESERVE");
        assert!(!bind(1_793_631_765).ok(), "DENY: epoch");
        // a path outside the binding (the core agent unit) does not refuse the console package
        std::fs::write(
            dir.join("packaging/core/systemd/nv-stx-agent.service"),
            b"G",
        )
        .unwrap();
        assert!(bind(1_793_631_764).ok(), "PRESERVE: unread path");
        for (f, orig) in [
            ("packaging/console/systemd/nv-stx-console.service", "s"),
            ("packaging/core/systemd/nvstx-mgmt.slice", "m"),
            ("packaging/core/systemd/nvstx.slice", "a"),
        ] {
            std::fs::write(dir.join(f), b"changed").unwrap();
            let r = bind(1_793_631_764);
            assert!(!r.ok(), "DENY: dirty {f}");
            assert!(r.has("the packaging tree differs"), "{:?}", r.errors);
            std::fs::write(dir.join(f), orig).unwrap();
            assert!(bind(1_793_631_764).ok(), "PRESERVE: {f} restored");
        }
        std::fs::write(dir.join("packaging/console/extra.conf"), b"x").unwrap();
        assert!(!bind(1_793_631_764).ok(), "DENY: untracked console file");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `(section, key, value)` of every assignment in a unit; systemd reads `#` or `;` only at the start of a line.
    fn unit_lines(text: &str) -> Vec<(String, String, String)> {
        let mut section = String::new();
        let mut out = Vec::new();
        for raw in text.lines() {
            let l = raw.trim();
            if l.is_empty() || l.starts_with('#') || l.starts_with(';') {
                continue;
            }
            if let Some(s) = l.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                section = s.to_owned();
            } else if let Some((k, v)) = l.split_once('=') {
                out.push((section.clone(), k.trim().to_owned(), v.trim().to_owned()));
            }
        }
        out
    }

    fn values(lines: &[(String, String, String)], key: &str) -> Vec<String> {
        lines
            .iter()
            .filter(|(s, k, _)| s == "Service" && k == key)
            .map(|(_, _, v)| v.clone())
            .collect()
    }

    fn one(lines: &[(String, String, String)], key: &str) -> String {
        match values(lines, key).as_slice() {
            [v] => v.clone(),
            v => panic!("[Service] {key}: want exactly one value, got {v:?}"),
        }
    }

    fn console_unit() -> Vec<(String, String, String)> {
        unit_lines(
            &std::fs::read_to_string(packaging().join("console/systemd/nv-stx-console.service"))
                .unwrap(),
        )
    }

    /// The unit, the sysusers line, the tmpfiles line and the console's own `--state-dir` name one account and one
    /// 0700 directory.
    #[test]
    fn the_unit_account_and_state_directory_agree_with_the_fragments() {
        let u = console_unit();
        assert_eq!(one(&u, "User"), "nvstx-console");
        assert_eq!(one(&u, "Group"), "nvstx-console");
        assert_eq!(one(&u, "Slice"), "nvstx-mgmt.slice");
        assert_eq!(one(&u, "StateDirectoryMode"), "0700");
        let state = format!("/var/lib/{}", one(&u, "StateDirectory"));
        assert_eq!(state, "/var/lib/nv-stx/console");
        let sysusers =
            std::fs::read_to_string(packaging().join("console/sysusers.d/nv-stx-console.conf"))
                .unwrap();
        let users: Vec<Vec<&str>> = sysusers
            .lines()
            .filter(|l| !l.trim_start().starts_with('#') && !l.trim().is_empty())
            .map(|l| l.split_whitespace().collect())
            .collect();
        assert_eq!(users.len(), 1, "{users:?}");
        // u NAME ID "GECOS words" HOME SHELL
        let u0 = &users[0];
        assert_eq!((u0[0], u0[1]), ("u", "nvstx-console"));
        assert_eq!(
            u0[u0.len() - 2],
            state,
            "the account's home is the state directory"
        );
        let tmpfiles =
            std::fs::read_to_string(packaging().join("console/tmpfiles.d/nv-stx-console.conf"))
                .unwrap();
        let line: Vec<&str> = tmpfiles
            .lines()
            .map(str::split_whitespace)
            .map(Iterator::collect::<Vec<_>>)
            .find(|f| f.get(1) == Some(&state.as_str()))
            .expect("a tmpfiles line for the state directory");
        assert_eq!(
            line,
            [
                "d",
                state.as_str(),
                "0700",
                "nvstx-console",
                "nvstx-console",
                "-"
            ]
        );
    }

    /// ExecStart is the console's `serve` form: the installed binary, `serve`, `--state-dir` the state directory, a
    /// `--listen` socket address with a nonzero port, an optional `--name`, nothing else.
    #[test]
    fn exec_start_is_the_console_serve_grammar() {
        let u = console_unit();
        let exec = one(&u, "ExecStart");
        let t: Vec<&str> = exec.split_whitespace().collect();
        assert_eq!(t[0], format!("{BIN_DIR}/{BINARY}"));
        assert_eq!(t[1], "serve");
        let flags = &t[2..];
        assert_eq!(flags.len() % 2, 0, "{exec}");
        let mut seen = Vec::new();
        for kv in flags.chunks(2) {
            assert!(!seen.contains(&kv[0]), "{} twice", kv[0]);
            seen.push(kv[0]);
            match kv[0] {
                "--state-dir" => assert_eq!(kv[1], "/var/lib/nv-stx/console"),
                "--listen" => {
                    let a: std::net::SocketAddr = kv[1].parse().unwrap();
                    assert_ne!(a.port(), 0);
                }
                "--name" => assert!(!kv[1].is_empty()),
                other => panic!("{other} is not a serve flag"),
            }
        }
        assert!(
            seen.contains(&"--state-dir") && seen.contains(&"--listen"),
            "{exec}"
        );
    }

    /// Type=simple with no watchdog or notify socket (the console never calls sd_notify); the hardening keys are the
    /// agent unit's values (the oracle is the shipped agent unit); only CAP_NET_BIND_SERVICE; no core dump; no
    /// resource lines (no agent renders them on the mgmt-host); no trailing comment.
    #[test]
    fn the_unit_is_simple_and_hardened_like_the_agent() {
        let u = console_unit();
        assert_eq!(one(&u, "Type"), "simple");
        for absent in [
            "WatchdogSec",
            "NotifyAccess",
            "MemoryHigh",
            "MemoryMax",
            "CPUWeight",
            "CPUQuota",
            "EnvironmentFile",
        ] {
            assert!(values(&u, absent).is_empty(), "{absent} is set");
        }
        let agent = unit_lines(
            &std::fs::read_to_string(packaging().join("core/systemd/nv-stx-agent.service"))
                .unwrap(),
        );
        for k in [
            "NoNewPrivileges",
            "ProtectSystem",
            "ProtectHome",
            "PrivateTmp",
            "PrivateDevices",
            "ProtectKernelTunables",
            "ProtectKernelModules",
            "ProtectControlGroups",
            "RestrictNamespaces",
            "LockPersonality",
            "MemoryDenyWriteExecute",
            "SystemCallArchitectures",
            "SystemCallFilter",
            "UMask",
            "IPAccounting",
        ] {
            assert_eq!(
                one(&u, k),
                one(&agent, k),
                "{k} differs from the agent unit"
            );
        }
        assert_eq!(
            one(&u, "RestrictAddressFamilies"),
            "AF_UNIX AF_INET AF_INET6"
        );
        assert_eq!(one(&u, "CapabilityBoundingSet"), "CAP_NET_BIND_SERVICE");
        assert_eq!(one(&u, "AmbientCapabilities"), "CAP_NET_BIND_SERVICE");
        assert_eq!(one(&u, "LimitCORE"), "0");
        let text =
            std::fs::read_to_string(packaging().join("console/systemd/nv-stx-console.service"))
                .unwrap();
        for l in text.lines() {
            let t = l.trim_start();
            assert!(
                t.starts_with('#') || !t.contains('#'),
                "trailing comment: {l}"
            );
        }
    }
}
