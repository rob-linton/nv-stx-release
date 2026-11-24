//! `cargo xtask package-runtime --nvx --component tikv|pd --arch arm64|amd64 --tarball FILE`: the unsigned
//! `third-party-runtime` `.nvx` of one pinned TiKV or PD v8.5.8 binary and its signing request (OQ-D0-17 (B) slice 2;
//! SEAM-19 §3.2, §3.14, §3.15; design note `PLANS/implementation/notes/OQ-D0-17-B-third-party-runtime-rolling-upgrade.md`).
//!
//! - **Input.** The TiUP release tarball, supplied as a file (`--tarball`): nothing is downloaded here, so the packer
//!   works offline. Before anything is extracted it must be the pinned tarball, by length and SHA-256; the one binary
//!   read back from it (`tar -xzf` into a scratch directory, the way the real-TiKV harness extracts it, removed after)
//!   must then be the pinned binary, by SHA-256, and an ELF64 little-endian executable of the pin's machine. The pins
//!   are [`RUNTIMES`], the values of `tests/benchmarks/m0/tikv-pd-METHOD.md` §1.1 (also pinned by CP-019's
//!   `examples/tikv-pd-fit/verify.rs` and `tests/real_tikv/mod.rs`; the tests tie these to both). Nothing is compiled.
//! - **The release.** One artifact per binary: `name` `tikv` or `pd`, `artifact_kind` and `execution_class`
//!   `third-party-runtime`, one entrypoint `bin/tikv-server` or `bin/pd-server` (0555, the binary byte for byte), and
//!   `units[]` naming exactly that member's unit (`nv-stx-tikv.service` or `nv-stx-pd.service`), packed byte for byte
//!   from `packaging/meta/systemd/`. These are `nv-stx-helper`'s `ROLE_UNITS` rows (kind, class, entrypoint and unit,
//!   spelled out in the tests: xtask may not link the agent, SEAM-01 INV-WS-56), so the release the helper's
//!   InstallRelease takes is the one its role activation accepts. Beside them: the members' shared account and
//!   directory fragments (TPR first install), byte for byte `packaging/meta/sysusers.d/nv-stx-tikv.conf` and
//!   `packaging/meta/tmpfiles.d/nv-stx-meta.conf`, packed 0444 at the role fragment paths `package-service` uses, which
//!   the helper's InstallRelease holds to its compiled `ROLE_ACCOUNTS` and `ROLE_TMPFILES` rows and applies; the
//!   configless descriptor, a minimal CycloneDX SBOM of the binary, and the interim upstream build record.
//! - **The build record (OD-DEP-30, open).** SEAM-01's `build-record.v1` is cargo-shaped and SEAM-01's sibling
//!   upstream-build record does not exist, so `build.records` is empty and there is no `toolchain_rustc` (SEAM-19
//!   §3.14 `build` row: "until SEAM-01 defines it they carry no record"). The interim record is
//!   `nv_stx_package::upstream_build` at `share/upstream-build.json`: the upstream URL, the tarball SHA-256 and length,
//!   and the binary SHA-256, never a fake cargo record. The three `build` strings follow the retired `debug-tool`
//!   precedent (SEAM-19 0.11) for an upstream binary: `source_revision` = the nv-stx commit the packer and its unit
//!   files are taken from (the provenance names the same revision), `source_tree_sha256` = the upstream tarball's
//!   SHA-256, `lockfile_sha256` = the SHA-256 of the interim record file (so the record is bound by the manifest twice).
//!   The packing tree (`packaging/meta`, this file) must be clean at that commit.
//! - **The manifest.** Target from the pin: `linux/arm64` is the card's `bluefield` `aarch64-unknown-linux-gnu`,
//!   `linux/amd64` the `generic-host` `x86_64-unknown-linux-gnu` bed (D35); `glibc_max` the pinned binary's highest
//!   `GLIBC_` symbol. `resources` from SEAM-19 §3.8's starting budgets (SEAM-03 §8). `privileges` empty, no
//!   `extension`, `development_only` false.
//! - **The output.** The `.nvx` and `signing-request.json` through `core_nvx::write_unsigned`, the request writer of
//!   the other packers, so `tools/signing/nvx-sign.py` signs it unchanged. Nothing here signs (SEAM-19 §3.15; D10), and
//!   nothing installs, starts or restarts a member: the roll is slice 3.

use crate::core_nvx::{Identities, NvxOpts, PackFile};
use crate::provider_nvx::file_name;
use crate::service_nvx::{ROLE_SYSUSERS_PATH, ROLE_TMPFILES_PATH};
use crate::util::{Findings, run_capture, sha256_hex};
use anyhow::{Context, Result, bail};
use nv_stx_package::ArtifactManifest;
use nv_stx_package::manifest::FileMode;
use nv_stx_package::upstream_build::{UPSTREAM_BUILD_PATH, UPSTREAM_BUILD_SCHEMA, UpstreamBuild};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The TiUP mirror the pinned tarballs come from (tikv-pd-METHOD.md §1.1).
pub const MIRROR: &str = "https://tiup-mirrors.pingcap.com";

/// One pinned platform of a runtime (tikv-pd-METHOD.md §1.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pin {
    /// The tarball name's architecture (`arm64`, `amd64`).
    pub arch: &'static str,
    /// The manifest's `target.triple`.
    pub triple: &'static str,
    /// The manifest's `target.deployment_profile`.
    pub profile: &'static str,
    /// The ELF `e_machine` the binary carries.
    pub e_machine: u16,
    /// The tarball's exact length.
    pub tar_len: u64,
    /// The tarball's SHA-256.
    pub tar_sha256: &'static str,
    /// The extracted binary's SHA-256.
    pub binary_sha256: &'static str,
    /// The binary's highest `GLIBC_` symbol version.
    pub glibc_max: &'static str,
}

/// One third-party runtime this command packages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Runtime {
    /// The TiUP component (`tikv`), also the artifact `name`.
    pub component: &'static str,
    /// The binary in the tarball, also the entrypoint `bin/<binary>` (`nv-stx-helper`'s `ROLE_UNITS` entrypoint).
    pub binary: &'static str,
    /// The member's unit and its text, byte for byte the shipped `packaging/meta/systemd/` file.
    pub unit: (&'static str, &'static [u8]),
    /// The release tag (`v8.5.8`).
    pub tag: &'static str,
    /// The tag's upstream commit.
    pub tag_commit: &'static str,
    /// SEAM-19 §3.8's starting memory budget.
    pub memory_bytes: u64,
    /// SEAM-19 §3.8's starting CPU budget (SEAM-03 §8: TiKV 4 cores, PD 1).
    pub cpu_milli: u64,
    /// The pinned platforms.
    pub pins: &'static [Pin],
}

const ARM64: (&str, &str, &str, u16) = ("arm64", "aarch64-unknown-linux-gnu", "bluefield", 183);
const AMD64: (&str, &str, &str, u16) = ("amd64", "x86_64-unknown-linux-gnu", "generic-host", 62);

const fn pin(
    p: (&'static str, &'static str, &'static str, u16),
    tar_len: u64,
    tar_sha256: &'static str,
    binary_sha256: &'static str,
    glibc_max: &'static str,
) -> Pin {
    Pin {
        arch: p.0,
        triple: p.1,
        profile: p.2,
        e_machine: p.3,
        tar_len,
        tar_sha256,
        binary_sha256,
        glibc_max,
    }
}

/// The runtimes `package-runtime` packages: the pinned TiKV and PD v8.5.8 (tikv-pd-METHOD.md §1.1, OD-MD-02).
pub const RUNTIMES: [Runtime; 2] = [
    Runtime {
        component: "tikv",
        binary: "tikv-server",
        unit: (
            "nv-stx-tikv.service",
            include_bytes!("../../../packaging/meta/systemd/nv-stx-tikv.service"),
        ),
        tag: "v8.5.8",
        tag_commit: "a1fdd6a59bb9c8a282c15677e1894501a52425cf",
        memory_bytes: 6 << 30,
        cpu_milli: 4000,
        pins: &[
            pin(
                ARM64,
                421_225_932,
                "24b73d3bc8af3258177e36242179753fa509c07b8b987b611cdf91d08c28e706",
                "1611b971e58e39c89a067cfc26314f2076c2035eb55fd0764822d91f83fd9fbe",
                "2.17",
            ),
            pin(
                AMD64,
                421_317_318,
                "34eac1f0e794aa72039766174e691af4d4488286d7cabb7c0585766b03ffeed6",
                "e96a21e45487c05a7d5833b3bed5446969038ade8976818a5146597a6a89a94d",
                "2.17",
            ),
        ],
    },
    Runtime {
        component: "pd",
        binary: "pd-server",
        unit: (
            "nv-stx-pd.service",
            include_bytes!("../../../packaging/meta/systemd/nv-stx-pd.service"),
        ),
        tag: "v8.5.8",
        tag_commit: "4ecadf2f59e4fa04fe0e611c6d7808e8b1806ce7",
        memory_bytes: 1 << 30,
        cpu_milli: 1000,
        pins: &[
            pin(
                ARM64,
                62_306_832,
                "29fc1334cfae384741ab27cb53df60ea8cbc1174273b395f1722319c6a9f40b9",
                "3422e1930d45baf56401c95014aa86d17055f72d7813716a0fe60afbeb23a331",
                "2.17",
            ),
            pin(
                AMD64,
                65_838_166,
                "ab07f7bc2f0285c30c047f933a54b95a6552d8a73e7302e6bf3ddeb567ff5750",
                "3b75ad40f13f45858a6b5eeb6bef28c8a5503be83ba71d263ec03337b5e664ea",
                "2.14",
            ),
        ],
    },
];

/// Where the unit file sits in the release (as `package-service`'s).
pub const UNIT_DIR: &str = "units";
/// The members' one `sysusers.d` fragment (`nvstx-tikv`, SEAM-19 §3.4), byte for byte, packed at
/// [`ROLE_SYSUSERS_PATH`] in both releases (TPR first install).
pub const META_SYSUSERS: &[u8] =
    include_bytes!("../../../packaging/meta/sysusers.d/nv-stx-tikv.conf");
/// The members' one `tmpfiles.d` fragment (SEAM-19 §3.9), byte for byte, packed at [`ROLE_TMPFILES_PATH`] in both
/// releases (TPR first install).
pub const META_TMPFILES: &[u8] =
    include_bytes!("../../../packaging/meta/tmpfiles.d/nv-stx-meta.conf");
/// The configless descriptor, as `package-core` packs it.
pub const CONFIG_PATH: &str = "share/config.schema.json";
const CONFIGLESS_SCHEMA: &[u8] = br#"{"additionalProperties":false,"type":"object"}"#;
/// The paths the release reads from the tree, which must be clean at the packed revision.
pub const TREE_PATHS: [&str; 2] = ["packaging/meta", "tools/xtask/src/runtime_nvx.rs"];

/// The row of `component`, if [`RUNTIMES`] has one.
pub fn runtime(component: &str) -> Option<&'static Runtime> {
    RUNTIMES.iter().find(|r| r.component == component)
}

impl Runtime {
    /// The pin of `arch`, if this runtime has one.
    pub fn pin(&self, arch: &str) -> Option<&'static Pin> {
        self.pins.iter().find(|p| p.arch == arch)
    }

    /// The tarball's file name on the mirror (`tikv-v8.5.8-linux-arm64.tar.gz`).
    pub fn tar_name(&self, pin: &Pin) -> String {
        format!("{}-{}-linux-{}.tar.gz", self.component, self.tag, pin.arch)
    }

    /// The SemVer `version` of the release (`8.5.8`).
    pub fn version(&self) -> &'static str {
        self.tag.strip_prefix('v').unwrap_or(self.tag)
    }
}

/// Where a binary came from: what the interim upstream build record names besides the binary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    pub upstream_url: String,
    pub tarball_sha256: String,
    pub tarball_bytes: u64,
}

/// The tarball at `path` against `pin`: exact length, then SHA-256 (streamed). Read before anything is extracted.
pub fn check_tarball(pin: &Pin, path: &Path) -> std::result::Result<(), String> {
    let mut f = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let len = f
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?
        .len();
    if len != pin.tar_len {
        return Err(format!(
            "{} is {len} bytes, the pinned tarball {} bytes",
            path.display(),
            pin.tar_len
        ));
    }
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    let got: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    if got != pin.tar_sha256 {
        return Err(format!(
            "{} sha256 {got}, the pinned tarball {}",
            path.display(),
            pin.tar_sha256
        ));
    }
    Ok(())
}

/// The extracted binary against `pin`: its SHA-256 the pinned one, and an ELF64 little-endian executable of the pin's
/// machine (read from the header only; it is never run).
pub fn check_binary(rt: &Runtime, pin: &Pin, binary: &[u8]) -> Findings {
    let mut f = Findings::default();
    let got = sha256_hex(binary);
    if got != pin.binary_sha256 {
        f.err(format!(
            "{} sha256 {got}, the pinned binary {}",
            rt.binary, pin.binary_sha256
        ));
    }
    f.extend(check_elf(rt, pin, binary));
    f
}

/// The binary is an ELF64 little-endian file whose `e_machine` is the pin's.
pub fn check_elf(rt: &Runtime, pin: &Pin, binary: &[u8]) -> Findings {
    let mut f = Findings::default();
    let machine = binary.get(18..20).map(|b| u16::from_le_bytes([b[0], b[1]]));
    if !binary.starts_with(b"\x7fELF")
        || binary.get(4) != Some(&2)
        || binary.get(5) != Some(&1)
        || machine != Some(pin.e_machine)
    {
        f.err(format!(
            "{} is not an ELF64 little-endian binary for {} (e_machine {})",
            rt.binary, pin.triple, pin.e_machine
        ));
    }
    f
}

/// The pinned binary of `rt` taken from the supplied `tarball`: [`check_tarball`] first (nothing is extracted from
/// another tarball), then `tar -xzf` into `scratch` (created, and removed after) and the one binary read back, then
/// [`check_binary`]. Returns the binary's facts as the record names them, and its bytes.
pub fn binary_from_tarball(
    rt: &Runtime,
    pin: &Pin,
    tarball: &Path,
    scratch: &Path,
) -> std::result::Result<(Source, Vec<u8>), Findings> {
    let mut f = Findings::default();
    if let Err(e) = check_tarball(pin, tarball) {
        f.err(format!("REFUSED: {e}; nothing was extracted"));
        return Err(f);
    }
    let _ = std::fs::remove_dir_all(scratch);
    if let Err(e) = std::fs::create_dir_all(scratch) {
        f.err(format!("{}: {e}", scratch.display()));
        return Err(f);
    }
    // the whole (pinned, already verified) tarball, as the real-TiKV harness extracts it: a member list would miss a
    // `./tikv-server` spelling; only the one binary is read back
    let out = Command::new("tar")
        .arg("-xzf")
        .arg(tarball)
        .arg("-C")
        .arg(scratch)
        .output();
    let bytes = match out {
        Ok(o) if o.status.success() => std::fs::read(scratch.join(rt.binary))
            .map_err(|e| format!("{} not in the tarball: {e}", rt.binary)),
        Ok(o) => Err(format!(
            "extracting {} failed: {}",
            rt.binary,
            String::from_utf8_lossy(&o.stderr).trim()
        )),
        Err(e) => Err(format!("running tar: {e}")),
    };
    let _ = std::fs::remove_dir_all(scratch);
    let bytes = match bytes {
        Ok(b) => b,
        Err(e) => {
            f.err(e);
            return Err(f);
        }
    };
    f.extend(check_binary(rt, pin, &bytes));
    if !f.ok() {
        return Err(f);
    }
    Ok((
        Source {
            upstream_url: format!("{MIRROR}/{}", rt.tar_name(pin)),
            tarball_sha256: pin.tar_sha256.to_owned(),
            tarball_bytes: pin.tar_len,
        },
        bytes,
    ))
}

/// The interim upstream build record of `binary` from `src` (OD-DEP-30; `nv_stx_package::upstream_build`).
pub fn upstream_record(rt: &Runtime, src: &Source, binary: &[u8]) -> Result<Vec<u8>> {
    UpstreamBuild {
        schema: UPSTREAM_BUILD_SCHEMA.to_owned(),
        component: rt.component.to_owned(),
        version: rt.tag.to_owned(),
        upstream_url: src.upstream_url.clone(),
        tarball_sha256: src.tarball_sha256.clone(),
        tarball_bytes: src.tarball_bytes,
        entrypoint: format!("bin/{}", rt.binary),
        binary_sha256: sha256_hex(binary),
    }
    .to_bytes()
    .map_err(|e| anyhow::anyhow!("{}: {e}", rt.component))
}

/// A minimal CycloneDX SBOM of the binary: the upstream application by name, tag and SHA-256, with its source.
fn sbom(rt: &Runtime, src: &Source, binary: &[u8]) -> Result<Vec<u8>> {
    let doc = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {"component": {
            "type": "application",
            "bom-ref": rt.component,
            "name": rt.binary,
            "version": rt.tag,
            "hashes": [{"alg": "SHA-256", "content": sha256_hex(binary)}],
            "properties": [
                {"name": "nv-stx:upstream_url", "value": src.upstream_url},
                {"name": "nv-stx:tarball_sha256", "value": src.tarball_sha256},
                {"name": "nv-stx:upstream_commit", "value": rt.tag_commit}
            ]
        }},
        "components": []
    });
    Ok(serde_json::to_vec_pretty(&doc)?)
}

/// The manifest template and the files, in `.nvx` order, of `binary` from `src` at the nv-stx `revision`. It takes the
/// binary as given: [`binary_from_tarball`] is the pin check, and [`run`] never packs a binary it did not pass.
pub fn assemble(
    rt: &Runtime,
    pin: &Pin,
    src: &Source,
    binary: &[u8],
    revision: &str,
    ids: &Identities,
    o: &NvxOpts,
) -> Result<(ArtifactManifest, Vec<PackFile>)> {
    let (unit, unit_text) = rt.unit;
    let entry_path = format!("bin/{}", rt.binary);
    let unit_path = format!("{UNIT_DIR}/{unit}");
    let sbom_path = format!("share/sbom.{}.cdx.json", rt.component);
    let record = upstream_record(rt, src, binary)?;
    let manifest = json!({
        "schema": "nv-stx.artifact.v1",
        "artifact_kind": "third-party-runtime",
        "name": rt.component,
        "version": rt.version(),
        "release_id": format!("{}-{}-linux-{}", rt.component, rt.tag, pin.arch),
        "publisher": {"id": ids.publisher_id, "display": "nv-stx pre-release"},
        "execution_class": "third-party-runtime",
        "target": {
            "triple": pin.triple,
            "deployment_profile": pin.profile,
            "cpu_features": [],
            "glibc_max": pin.glibc_max,
            "kernel_min": o.kernel_min,
            "os": [], "bsp": [], "cards": []
        },
        "abi": {},
        "entrypoints": [{"name": rt.binary, "path": entry_path, "kind": "service"}],
        // exactly the member's unit (SEAM-19 §3.14 `units`): the helper installs and activates only such a release
        "units": [{"unit": unit, "path": unit_path, "sha256": sha256_hex(unit_text)}],
        "files": [],
        "dependencies": [],
        "privileges": {},
        "resources": {
            "memory_bytes": rt.memory_bytes, "memlock_bytes": 0, "cpu_milli": rt.cpu_milli,
            "hugepages_2m": 0, "disk_bytes": 0
        },
        "config": {"descriptor_path": CONFIG_PATH, "schema_sha256": sha256_hex(CONFIGLESS_SCHEMA)},
        // OD-DEP-30 (open): no SEAM-01 record; the three strings as the module docs map them, the interim record listed
        "build": {
            "source_revision": revision,
            "source_tree_sha256": src.tarball_sha256,
            "lockfile_sha256": sha256_hex(&record),
            "records": []
        },
        "sbom": {"path": sbom_path, "format": "cyclonedx-json"},
        "license": {"spdx": o.license_spdx, "redistribution": false},
        // SEAM-19 INV-DEP-11: release-signed under a production policy
        "development_only": false,
        "security_version": o.security_version,
        "total_size_bytes": 0
    });
    let m: ArtifactManifest =
        serde_json::from_value(manifest).context("third-party-runtime manifest")?;
    let files = vec![
        (entry_path, FileMode::Executable, binary.to_vec()),
        (unit_path, FileMode::ReadOnly, unit_text.to_vec()),
        // SEAM-19 INV-DEP-12: the members' account and directories, 0444, which the helper's InstallRelease checks line
        // by line against its compiled rows before it applies them (TPR first install)
        (
            ROLE_SYSUSERS_PATH.to_owned(),
            FileMode::ReadOnly,
            META_SYSUSERS.to_vec(),
        ),
        (
            ROLE_TMPFILES_PATH.to_owned(),
            FileMode::ReadOnly,
            META_TMPFILES.to_vec(),
        ),
        (
            CONFIG_PATH.to_owned(),
            FileMode::ReadOnly,
            CONFIGLESS_SCHEMA.to_vec(),
        ),
        (UPSTREAM_BUILD_PATH.to_owned(), FileMode::ReadOnly, record),
        (sbom_path, FileMode::ReadOnly, sbom(rt, src, binary)?),
    ];
    Ok((m, files))
}

/// Command options.
#[derive(Clone, Debug)]
pub struct Opts {
    pub component: String,
    pub arch: String,
    pub tarball: PathBuf,
    pub out: PathBuf,
    pub nvx: NvxOpts,
}

/// The nv-stx revision the release is packed at: `HEAD`, with [`TREE_PATHS`] clean.
fn revision(root: &Path) -> std::result::Result<String, String> {
    let git = |args: &[&str]| run_capture(Command::new("git").arg("-C").arg(root).args(args));
    let head = git(&["rev-parse", "HEAD"]).map_err(|e| e.to_string())?;
    let head = head.trim().to_owned();
    let mut args = vec!["status", "--porcelain", "--"];
    args.extend(TREE_PATHS);
    let dirty = git(&args).map_err(|e| e.to_string())?;
    if let Some(l) = dirty.lines().next() {
        return Err(format!(
            "the packing tree differs from {head}: {l} (commit it first)"
        ));
    }
    Ok(head)
}

/// Entry point of `package-runtime`.
pub fn run(root: &Path, o: &Opts) -> Result<bool> {
    let Some(rt) = runtime(&o.component) else {
        bail!(
            "package-runtime: unknown component {:?} (one of {:?})",
            o.component,
            RUNTIMES.map(|r| r.component)
        );
    };
    let Some(pin) = rt.pin(&o.arch) else {
        bail!(
            "package-runtime: {} has no pin for {:?} (one of {:?})",
            rt.component,
            o.arch,
            rt.pins.iter().map(|p| p.arch).collect::<Vec<_>>()
        );
    };
    let mut f = Findings::default();
    let rev = match revision(root) {
        Ok(r) => r,
        Err(e) => {
            f.err(e);
            return Ok(f.report("package-runtime"));
        }
    };
    let scratch = std::env::temp_dir().join(format!(
        "package-runtime-{}-{}",
        rt.component,
        std::process::id()
    ));
    let (src, binary) = match binary_from_tarball(rt, pin, &o.tarball, &scratch) {
        Ok(x) => x,
        Err(f) => return Ok(f.report("package-runtime")),
    };
    let ids = crate::core_nvx::load_identities(&o.nvx.trust_policy)?;
    let (template, files) = assemble(rt, pin, &src, &binary, &rev, &ids, &o.nvx)?;
    let name = file_name(&template)?;
    std::fs::create_dir_all(&o.out).with_context(|| format!("creating {}", o.out.display()))?;
    crate::core_nvx::write_unsigned(&o.out, &name, template, &files, &ids, "package-runtime")?;
    Ok(true)
}

#[cfg(test)]
mod tests;
