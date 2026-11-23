//! `cargo xtask package-native-dep --nvx --name cp-012-ec --dist DIR`: the unsigned `native-dependency` `.nvx` of one
//! in-process provider library built by `cargo xtask dist --cdylib`, and its signing request (CP-012 EC packaging PR 2;
//! SEAM-19 §3.14, §3.15; SEAM-19 owner ruling (A), nv-stx, 23 November 2026).
//!
//! - **Input.** One `dist --cdylib -p <package>` output directory: `lib<crate>.so`, `build-record.v1.json`,
//!   `sbom.cdx.json` and `unsafe-inventory.json`. Nothing is compiled here, so `nv-stx-build::pipeline` stays the one
//!   build path (SEAM-01 INV-WS-56). The record must be a clean, non-development `card` release build of exactly the
//!   row's package, kind `cdylib`, binding the library, SBOM and inventory by SHA-256, and the library must be an
//!   ELF64 little-endian shared object (`ET_DYN`) of the record's target ([`check_dist`]).
//! - **The release.** [`CDYLIB_DEPS`] names each library this command packages. The library sits at
//!   `lib/lib<crate>.so` (no soname: storage loads it by path, pinned by SHA-256), beside its build record, SBOM, unsafe
//!   inventory and the configless config descriptor `package-native-dep` ships. Every file is `0444`; there is no
//!   entrypoint, no executable and nothing under `bin/` (SEAM-19 INV-DEP-36), and the library is the payload's only ELF.
//! - **The manifest.** Kind `native-dependency`, class `data-service` (its loader is nv-stx-storage, R37 (1)); the
//!   target, `glibc_max` and the `build` projection come from the record, and `build.records` holds its one record,
//!   whose `entrypoint` is the artifact's name: the verifier binds a cdylib record to the native-dependency's one
//!   `lib/*.so`, checks `ET_DYN` and the machine against the manifest triple and the record's target, and admits a
//!   cdylib record only with `xtask-dist` provenance (`nv_stx_package::verify`, `cdylib_library`).
//! - **The output.** The `.nvx` and `signing-request.json` through `core_nvx::write_unsigned`, build type
//!   `xtask-dist`, so `tools/signing/nvx-sign.py` signs it unchanged. Nothing here signs (SEAM-19 §3.15; D10).

use crate::core_nvx::{Identities, NvxOpts, PackFile};
use crate::package_core::{DistOutput, read_dist};
use crate::provider_nvx::{INVENTORY_PATH, RECORD_PATH, file_name};
use crate::util::{Findings, sha256_hex};
use anyhow::{Context, Result, bail};
use nv_stx_build::deb;
use nv_stx_build::elf::NEEDED_ALLOW;
use nv_stx_build::record::{ArtifactKind, build_record_errors};
use nv_stx_package::ArtifactManifest;
use nv_stx_package::assemble::{CONFIGLESS_SCHEMA, is_development_only};
use nv_stx_package::manifest::FileMode;
use serde_json::json;
use std::path::{Path, PathBuf};

/// One in-process provider library this command packages as a native-dependency.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CdylibDep {
    /// The artifact `name` (the release directory `native-deps/<name>/` on the card).
    pub name: &'static str,
    /// The cargo package `dist --cdylib` built.
    pub package: &'static str,
}

/// The cdylib native dependencies (CP-012 EC packaging design (b), XO GO 23 November 2026).
pub const CDYLIB_DEPS: [CdylibDep; 1] = [CdylibDep {
    name: "cp-012-ec",
    package: "nv-stx-cp-012-ec",
}];

/// Where the configless config descriptor sits (the path `package-native-dep` uses for the shim).
pub const CONFIG_PATH: &str = crate::native_nvx::CONFIG_PATH;

/// The row named `name`.
pub fn cdylib_dep(name: &str) -> Option<&'static CdylibDep> {
    CDYLIB_DEPS.iter().find(|r| r.name == name)
}

impl CdylibDep {
    /// The record's `artifact`: the library's crate name (`dist --cdylib`'s `artifact_name`).
    pub fn crate_name(&self) -> String {
        self.package.replace('-', "_")
    }

    /// The file `dist --cdylib` writes, `lib<crate>.so`.
    pub fn file(&self) -> String {
        format!("lib{}.so", self.crate_name())
    }

    /// Where the library sits in the release.
    pub fn lib_path(&self) -> String {
        format!("lib/{}", self.file())
    }
}

/// One `dist --cdylib` output directory.
pub struct CdylibDist {
    pub dist: DistOutput,
    pub inventory: Vec<u8>,
}

/// Reads `dir/lib<crate>.so`, `dir/build-record.v1.json`, `dir/sbom.cdx.json` and `dir/unsafe-inventory.json`.
pub fn read_cdylib_dist(dir: &Path, row: &CdylibDep) -> Result<CdylibDist> {
    let p = dir.join("unsafe-inventory.json");
    Ok(CdylibDist {
        dist: read_dist(dir, &row.file())?,
        inventory: std::fs::read(&p).with_context(|| format!("reading {}", p.display()))?,
    })
}

/// ELF `e_machine` of a server triple's library.
fn machine_of(triple: &str) -> Option<u16> {
    match triple {
        "aarch64-unknown-linux-gnu" => Some(183),
        "x86_64-unknown-linux-gnu" => Some(62),
        _ => None,
    }
}

/// Every reason `d` cannot become `row`'s native-dependency release (empty when it can). `want_profile` is the
/// `--deployment-profile` flag: a must-match check of the record's profile, never its source.
pub fn check_dist(d: &CdylibDist, row: &CdylibDep, want_profile: Option<&str>) -> Findings {
    let mut f = Findings::default();
    let r = &d.dist.record;
    let lib = row.file();
    for e in build_record_errors(r) {
        f.err(format!("{lib}: build record: {e}"));
    }
    if r.package != row.package || r.artifact != row.crate_name() {
        f.err(format!(
            "{lib}: the record describes {}/{}, expected {}/{}",
            r.package,
            r.artifact,
            row.package,
            row.crate_name()
        ));
    }
    if r.kind() != ArtifactKind::Cdylib {
        f.err(format!(
            "{lib}: the record is not a cdylib record (build it with `cargo xtask dist --cdylib`)"
        ));
    }
    // SEAM-19 INV-DEP-11: a release-signed native-dependency is a clean, non-development release build
    if r.profile != "release" || r.source.dirty {
        f.err(format!(
            "{lib}: a native-dependency release takes clean release builds only (profile {}, dirty {})",
            r.profile, r.source.dirty
        ));
    }
    if is_development_only(&r.profile, &r.features, false) {
        f.err(format!(
            "{lib}: a failpoint or development build is development_only and is never release-signed"
        ));
    }
    if r.artifact_class != "card" {
        f.err(format!(
            "{lib}: artifact_class {} is not card",
            r.artifact_class
        ));
    }
    // SEAM-19 INV-DEP-51: the record binds exactly these bytes
    if r.binary.sha256 != sha256_hex(&d.dist.binary) {
        f.err(format!(
            "{lib}: binary.sha256 does not match the library in the dist directory"
        ));
    }
    if r.sbom.sha256 != sha256_hex(&d.dist.sbom) {
        f.err(format!("{lib}: sbom.sha256 does not match sbom.cdx.json"));
    }
    if r.unsafe_inventory.sha256 != sha256_hex(&d.inventory) {
        f.err(format!(
            "{lib}: unsafe_inventory.sha256 does not match unsafe-inventory.json"
        ));
    }
    // the library loads into nv-stx-storage, which links only the base set besides what it declares
    for n in &r.binary.needed {
        if !NEEDED_ALLOW.contains(&n.as_str()) {
            f.err(format!("{lib}: NEEDED {n} is outside the base set"));
        }
    }
    let profile = r.deployment_profile.as_deref().unwrap_or("bluefield");
    if let Some(w) = want_profile
        && w != profile
    {
        f.err(format!(
            "{lib}: --deployment-profile {w} is not the build record's {profile}"
        ));
    }
    if deb::debian_arch(&r.target).is_none() {
        f.err(format!("{lib}: target {} is not a server triple", r.target));
    }
    // the verifier's own check, before anything is signed: an ELF64 LE ET_DYN of the record's machine
    let b = &d.dist.binary;
    let byte = |i: usize| b.get(i).copied().unwrap_or(0);
    let ident = (
        b.starts_with(b"\x7fELF"),
        byte(4),
        byte(5),
        u16::from_le_bytes([byte(16), byte(17)]),
        u16::from_le_bytes([byte(18), byte(19)]),
    );
    if machine_of(&r.target).is_none_or(|m| ident != (true, 2, 1, 3, m)) {
        f.err(format!(
            "{lib}: not an ELF64 little-endian shared object (ET_DYN) for {}",
            r.target
        ));
    }
    f
}

/// The manifest template and the files, in `.nvx` order.
pub fn assemble(
    row: &CdylibDep,
    d: &CdylibDist,
    ids: &Identities,
    o: &NvxOpts,
) -> Result<(ArtifactManifest, Vec<PackFile>)> {
    let r = &d.dist.record;
    let short_rev = r
        .source
        .revision
        .get(..12)
        .context("source.revision shorter than 12")?;
    let lib_path = row.lib_path();
    let sbom_path = format!("share/sbom.{}.cdx.json", row.name);
    let features: Vec<&str> = r
        .cpu_baseline
        .split(',')
        .filter(|s| !s.is_empty())
        .collect();
    let mut target = json!({
        "triple": r.target,
        "cpu_features": features,
        "glibc_max": r.binary.glibc_max.strip_prefix("GLIBC_").unwrap_or(&r.binary.glibc_max),
        "kernel_min": o.kernel_min,
        "os": [], "bsp": [], "cards": []
    });
    if let Some(p) = &r.deployment_profile {
        target["deployment_profile"] = json!(p);
    }
    let manifest = json!({
        "schema": "nv-stx.artifact.v1",
        "artifact_kind": "native-dependency",
        "name": row.name,
        "version": r.version,
        "release_id": format!("{}-{}-{short_rev}", row.name, r.version),
        "publisher": {"id": ids.publisher_id, "display": "nv-stx pre-release"},
        // R37 (1): the privilege class of the process that loads it (nv-stx-storage), SEAM-19 §3.14
        "execution_class": "data-service",
        "target": target,
        "abi": {},
        // SEAM-19 INV-DEP-36: a native-dependency is data a process loads, never code the card runs
        "entrypoints": [],
        "files": [],
        "dependencies": [],
        "privileges": {},
        "resources": {
            "memory_bytes": 0, "memlock_bytes": 0, "cpu_milli": 0, "hugepages_2m": 0, "disk_bytes": 0
        },
        "config": {"descriptor_path": CONFIG_PATH, "schema_sha256": sha256_hex(CONFIGLESS_SCHEMA)},
        // ruling (A): the one cdylib record, bound by the verifier to the one lib/*.so, names the artifact
        "build": {
            "source_revision": r.source.revision,
            "source_tree_sha256": r.source.tree_sha256,
            "lockfile_sha256": r.lockfile_sha256,
            "toolchain_rustc": r.toolchain.rustc,
            "records": [{"entrypoint": row.name, "path": RECORD_PATH}]
        },
        "sbom": {"path": sbom_path, "format": "cyclonedx-json"},
        "license": {"spdx": o.license_spdx, "redistribution": false},
        // SEAM-19 INV-DEP-11: a clean release build (check_dist) under a production policy
        "development_only": false,
        "security_version": o.security_version,
        "total_size_bytes": 0
    });
    let m: ArtifactManifest =
        serde_json::from_value(manifest).context("native-dependency manifest")?;
    let files = vec![
        (lib_path, FileMode::ReadOnly, d.dist.binary.clone()),
        (
            CONFIG_PATH.to_owned(),
            FileMode::ReadOnly,
            CONFIGLESS_SCHEMA.to_vec(),
        ),
        (sbom_path, FileMode::ReadOnly, d.dist.sbom.clone()),
        (
            RECORD_PATH.to_owned(),
            FileMode::ReadOnly,
            d.dist.record_bytes.clone(),
        ),
        (
            INVENTORY_PATH.to_owned(),
            FileMode::ReadOnly,
            d.inventory.clone(),
        ),
    ];
    Ok((m, files))
}

/// Command options.
#[derive(Clone, Debug)]
pub struct Opts {
    pub name: String,
    pub dist: PathBuf,
    pub out: PathBuf,
    pub deployment_profile: Option<String>,
    pub nvx: NvxOpts,
}

/// Entry point of `package-native-dep --dist`.
pub fn run(root: &Path, o: &Opts) -> Result<bool> {
    // the stamp gate of `xtask dist` for the build it packages, as `package-provider` (SEAM-01 §3.21)
    match crate::seam_stamp::dist_gate(root) {
        Ok(None) => {}
        Ok(Some(note)) => println!("package-native-dep: {note}"),
        Err(e) => {
            eprintln!("package-native-dep: {e}");
            return Ok(false);
        }
    }
    let Some(row) = cdylib_dep(&o.name) else {
        bail!(
            "package-native-dep --dist: unknown cdylib native dependency {:?} (one of {:?})",
            o.name,
            CDYLIB_DEPS.map(|r| r.name)
        );
    };
    let d = read_cdylib_dist(&o.dist, row)?;
    let f = check_dist(&d, row, o.deployment_profile.as_deref());
    if !f.ok() {
        return Ok(f.report("package-native-dep"));
    }
    let ids = crate::core_nvx::load_identities(&o.nvx.trust_policy)?;
    let (template, files) = assemble(row, &d, &ids, &o.nvx)?;
    let name = file_name(&template)?;
    std::fs::create_dir_all(&o.out).with_context(|| format!("creating {}", o.out.display()))?;
    crate::core_nvx::write_unsigned(&o.out, &name, template, &files, &ids, "package-native-dep")?;
    println!(
        "package-native-dep: {} sha256 {} ({}, built at {})",
        row.lib_path(),
        d.dist.record.binary.sha256,
        d.dist.record.target,
        d.dist.record.source.revision
    );
    Ok(true)
}

#[cfg(test)]
pub(crate) mod tests;
