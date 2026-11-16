//! `cargo xtask package-native-dep --nvx --name nvidia-shim`: the unsigned `native-dependency` `.nvx` of one prebuilt
//! native library and its signing request (S4.13 slice 3; SEAM-19 §3.14, §3.15; SEAM-10 §3.2, §3.13).
//!
//! - **Input.** The library as the aarch64 builder produced it (`--lib`) and the vendor-pins file it was built
//!   against (`--vendor-pins`, normally `native/nvidia-shim/vendor-pins.toml`). Nothing is compiled here: the shim is
//!   CMake-built off card (SEAM-10 §3.13), never by cargo.
//! - **Checks before anything is written** ([`check_inputs`]): the library is an ELF64 little-endian shared object
//!   for AArch64 (the card's `aarch64-unknown-linux-gnu`), its `DT_SONAME` is the row's soname, and the vendor-pins
//!   file is a `nv-stx.ffi.vendor-pins/1` document. When the library carries the vendor-pins digest its build compiled
//!   in (`NVSTX_VENDOR_PINS_DIGEST_HEX`, a 64-hex string literal, `native/nvidia-shim/CMakeLists.txt`), it must be the
//!   SHA-256 of the given file; when no such digest can be read from the bytes the check is skipped with a warning (the
//!   library is never loaded here), and the loader's `build_info` check at load (SEAM-10 §3.2 step 4) stays the gate.
//! - **The release.** [`NATIVE_DEPS`] names each native dependency this command packages. The shim's files are the
//!   library at `lib/libnvstx_nvidia_shim.so.1` and the vendor-pins file, byte for byte, at
//!   `share/nvidia-shim/vendor-pins.toml`: its `files[].sha256` in the signed manifest is the vendor-pins digest
//!   "recorded in the admitted manifest" (SEAM-10 owner ruling R-S413-2a, 16 November 2026). Beside them the manifest
//!   needs its SBOM and config descriptor listed (SEAM-19 §3.14): a minimal CycloneDX SBOM of the library and the
//!   configless descriptor `package-core` ships. Every file is `0444`, there is no entrypoint and nothing under `bin/`
//!   (the helper's native-dependency install rules, SEAM-19 INV-DEP-36).
//! - **The manifest.** Kind `native-dependency`, class `third-party-runtime` (the class the pre-release policy admits
//!   for it; a native dependency runs no process of its own, so `privileges` is empty and `resources` zero), target
//!   `bluefield` on `aarch64-unknown-linux-gnu` with `glibc_max` the highest `GLIBC_` version the library's
//!   `DT_VERNEED` names. A native dependency has no SEAM-01 build record (OD-DEP-30: none until the sibling upstream
//!   record exists, so production relies on provenance): `build.records` is empty, `source_revision` is the commit the
//!   library was built from, `source_tree_sha256` the SHA-256 of the exact source input the builder compiled
//!   (`builder_qualify.py`'s upload tar) and `lockfile_sha256` the SHA-256 of the vendor-pins file (the native
//!   build's pin file; there is no `Cargo.lock` in it).
//! - **The output.** The `.nvx` and `signing-request.json` through `core_nvx::write_unsigned`, so
//!   `tools/signing/nvx-sign.py` signs it unchanged. Nothing here signs (SEAM-19 §3.15; D10).

use crate::core_nvx::{Identities, PackFile};
use crate::provider_nvx::file_name;
use crate::util::{Findings, sha256_hex};
use anyhow::{Context, Result, bail};
use nv_stx_package::ArtifactManifest;
use nv_stx_package::manifest::FileMode;
use serde_json::json;
use std::path::{Path, PathBuf};

/// One native dependency this command packages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeDep {
    /// The artifact `name` (the release directory `native-deps/<name>/` on the card).
    pub name: &'static str,
    /// The `DT_SONAME` the library must carry.
    pub soname: &'static str,
    /// Where the library sits in the release.
    pub lib_path: &'static str,
    /// Where the vendor-pins file sits in the release (R-S413-2a).
    pub pins_path: &'static str,
}

/// The native dependencies `package-native-dep` packages: the NVIDIA shim (SEAM-10), whose paths are the ones the
/// installed-release resolver reads (`lib/libnvstx_nvidia_shim.so.1`, `share/nvidia-shim/vendor-pins.toml`).
pub const NATIVE_DEPS: [NativeDep; 1] = [NativeDep {
    name: "nvidia-shim",
    soname: "libnvstx_nvidia_shim.so.1",
    lib_path: "lib/libnvstx_nvidia_shim.so.1",
    pins_path: "share/nvidia-shim/vendor-pins.toml",
}];

/// The card's target triple (the only one a shim release is built for).
pub const TRIPLE: &str = "aarch64-unknown-linux-gnu";
/// `e_machine` of AArch64.
pub const EM_AARCH64: u16 = 183;
/// The vendor-pins document's `schema` (`native/nvidia-shim/vendor-pins.toml`).
pub const PINS_SCHEMA: &str = "nv-stx.ffi.vendor-pins/1";
/// The configless descriptor, as `package-core` packs it.
pub const CONFIG_PATH: &str = "share/config.schema.json";
const CONFIGLESS_SCHEMA: &[u8] = br#"{"additionalProperties":false,"type":"object"}"#;
/// The `glibc_max` of a library that names no `GLIBC_` version: 2.17, the first glibc release with AArch64 support.
pub const GLIBC_FLOOR: &str = "2.17";

/// The row of `name`, if [`NATIVE_DEPS`] has one.
pub fn native_dep(name: &str) -> Option<&'static NativeDep> {
    NATIVE_DEPS.iter().find(|r| r.name == name)
}

// ------------------------------------------------------------------------------------------------ ELF facts

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const DT_NULL: u64 = 0;
const DT_STRTAB: u64 = 5;
const DT_STRSZ: u64 = 10;
const DT_SONAME: u64 = 14;
const DT_VERNEED: u64 = 0x6fff_fffe;
const DT_VERNEEDNUM: u64 = 0x6fff_ffff;
/// Bounds of the walks (real libraries: tens of dynamic entries, 2-6 needed files, under 40 versions).
const MAX_PHNUM: u64 = 256;
const MAX_DYN: u64 = 4096;
const MAX_VERNEED: u64 = 64;
const MAX_VERNAUX: u64 = 1024;

/// What the packager reads from the library's bytes (never by loading it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LibFacts {
    /// `DT_SONAME`, when the library has one.
    pub soname: Option<String>,
    /// The highest `GLIBC_<version>` its `DT_VERNEED` names, as numbers (`None`: it names none).
    pub glibc_need: Option<Vec<u64>>,
}

fn at<const N: usize>(b: &[u8], off: u64) -> Option<[u8; N]> {
    let o = usize::try_from(off).ok()?;
    b.get(o..o.checked_add(N)?)?.try_into().ok()
}
fn u16_at(b: &[u8], off: u64) -> Option<u16> {
    at::<2>(b, off).map(u16::from_le_bytes)
}
fn u32_at(b: &[u8], off: u64) -> Option<u32> {
    at::<4>(b, off).map(u32::from_le_bytes)
}
fn u64_at(b: &[u8], off: u64) -> Option<u64> {
    at::<8>(b, off).map(u64::from_le_bytes)
}

/// The architecture name of an `e_machine` value, for messages.
fn machine_name(m: u16) -> String {
    match m {
        EM_AARCH64 => "AArch64".into(),
        62 => "x86-64".into(),
        3 => "i386".into(),
        40 => "ARM (32-bit)".into(),
        243 => "RISC-V".into(),
        other => format!("e_machine {other}"),
    }
}

/// The library's facts: an ELF64 LE AArch64 shared object, its `DT_SONAME` and its highest glibc need. Every refusal
/// is one line naming what is wrong.
pub fn lib_facts(b: &[u8]) -> std::result::Result<LibFacts, String> {
    if !b.starts_with(b"\x7fELF") {
        return Err("not an ELF file".into());
    }
    if b.get(4) != Some(&2) || b.get(5) != Some(&1) {
        return Err("not an ELF64 little-endian file".into());
    }
    let machine = u16_at(b, 18).ok_or("truncated ELF header")?;
    if machine != EM_AARCH64 {
        return Err(format!(
            "built for {}, not AArch64 ({TRIPLE}, the card's target)",
            machine_name(machine)
        ));
    }
    if u16_at(b, 16) != Some(3) {
        return Err("not a shared object (e_type is not ET_DYN)".into());
    }
    let phoff = u64_at(b, 32).ok_or("truncated ELF header")?;
    let phentsize = u64::from(u16_at(b, 54).ok_or("truncated ELF header")?);
    let phnum = u64::from(u16_at(b, 56).ok_or("truncated ELF header")?);
    if phentsize < 56 || phnum > MAX_PHNUM {
        return Err("program header table out of bounds".into());
    }
    // (vaddr, offset, filesz) of each PT_LOAD; (offset, filesz) of PT_DYNAMIC
    let mut loads = Vec::new();
    let mut dynamic = None;
    for i in 0..phnum {
        let h = phoff
            .checked_add(i.checked_mul(phentsize).ok_or("program header overflow")?)
            .ok_or("program header overflow")?;
        let bad = || "program header out of bounds".to_owned();
        let p_type = u32_at(b, h).ok_or_else(bad)?;
        let p_offset = u64_at(b, h.saturating_add(8)).ok_or_else(bad)?;
        let p_vaddr = u64_at(b, h.saturating_add(16)).ok_or_else(bad)?;
        let p_filesz = u64_at(b, h.saturating_add(32)).ok_or_else(bad)?;
        match p_type {
            PT_LOAD => loads.push((p_vaddr, p_offset, p_filesz)),
            PT_DYNAMIC => dynamic = Some((p_offset, p_filesz)),
            _ => {}
        }
    }
    let (dyn_off, dyn_size) = dynamic.ok_or("no PT_DYNAMIC segment, so no DT_SONAME")?;
    // a virtual address inside a PT_LOAD's file bytes → its file offset
    let file_off = |vaddr: u64| -> Option<u64> {
        loads.iter().find_map(|&(va, off, sz)| {
            let d = vaddr.checked_sub(va)?;
            if d < sz { off.checked_add(d) } else { None }
        })
    };
    let (mut strtab, mut strsz, mut soname, mut verneed, mut verneednum) =
        (None, None, None, None, None);
    for i in 0..(dyn_size / 16).min(MAX_DYN) {
        let e = dyn_off.saturating_add(i * 16);
        let tag = u64_at(b, e).ok_or("dynamic section out of bounds")?;
        let val = u64_at(b, e.saturating_add(8)).ok_or("dynamic section out of bounds")?;
        match tag {
            DT_NULL => break,
            DT_STRTAB => strtab = Some(val),
            DT_STRSZ => strsz = Some(val),
            DT_SONAME => soname = Some(val),
            DT_VERNEED => verneed = Some(val),
            DT_VERNEEDNUM => verneednum = Some(val),
            _ => {}
        }
    }
    let (Some(strtab), Some(strsz)) = (strtab, strsz) else {
        return Err("no DT_STRTAB/DT_STRSZ, so its names cannot be read".into());
    };
    let str_off = file_off(strtab).ok_or("DT_STRTAB is outside the loaded file bytes")?;
    let table = usize::try_from(str_off)
        .ok()
        .zip(usize::try_from(strsz).ok())
        .and_then(|(o, n)| b.get(o..o.checked_add(n)?))
        .ok_or("the dynamic string table is out of bounds")?;
    let name = |off: u64| -> Option<String> {
        let rest = table.get(usize::try_from(off).ok()?..)?;
        let end = rest.iter().position(|&c| c == 0)?;
        String::from_utf8(rest.get(..end)?.to_vec()).ok()
    };
    let soname = match soname {
        None => None,
        Some(o) => Some(name(o).ok_or("DT_SONAME is not a string in the string table")?),
    };
    let mut glibc_need: Option<Vec<u64>> = None;
    if let Some(vaddr) = verneed {
        let bad = || "DT_VERNEED cannot be read".to_owned();
        let mut vn = file_off(vaddr).ok_or_else(bad)?;
        for _ in 0..verneednum.unwrap_or(0).min(MAX_VERNEED) {
            let cnt = u16_at(b, vn.saturating_add(2)).ok_or_else(bad)?;
            let aux = u32_at(b, vn.saturating_add(8)).ok_or_else(bad)?;
            let next = u32_at(b, vn.saturating_add(12)).ok_or_else(bad)?;
            let mut a = vn.checked_add(u64::from(aux)).ok_or_else(bad)?;
            for _ in 0..u64::from(cnt).min(MAX_VERNAUX) {
                let n = u32_at(b, a.saturating_add(8)).ok_or_else(bad)?;
                let an = u32_at(b, a.saturating_add(12)).ok_or_else(bad)?;
                let v = name(u64::from(n)).ok_or_else(bad)?;
                if let Some(ver) = v.strip_prefix("GLIBC_").and_then(glibc_version)
                    && glibc_need.as_ref().is_none_or(|g| ver > *g)
                {
                    glibc_need = Some(ver);
                }
                if an == 0 {
                    break;
                }
                a = a.checked_add(u64::from(an)).ok_or_else(bad)?;
            }
            if next == 0 {
                break;
            }
            vn = vn.checked_add(u64::from(next)).ok_or_else(bad)?;
        }
    }
    Ok(LibFacts { soname, glibc_need })
}

/// `2.34` → `[2, 34]` (two or three numeric parts; `GLIBC_PRIVATE` and the like are not versions).
fn glibc_version(s: &str) -> Option<Vec<u64>> {
    let v: Vec<u64> = s
        .split('.')
        .map(|p| {
            (!p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()))
                .then(|| p.parse().ok())
                .flatten()
        })
        .collect::<Option<_>>()?;
    (2..=3).contains(&v.len()).then_some(v)
}

/// What the library says about the vendor-pins digest compiled into it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PinsInLib {
    /// It carries the given file's SHA-256.
    Matches,
    /// It carries 64-hex strings, none of them the given file's SHA-256.
    Differs(Vec<String>),
    /// It carries no 64-hex string and not the raw digest: the digest cannot be read without loading it.
    Unreadable,
}

/// The NUL-terminated runs of exactly 64 lowercase hex digits in `b` (the form `NVSTX_VENDOR_PINS_DIGEST_HEX` takes
/// in `.rodata`), deduplicated in order.
fn hex64_strings(b: &[u8]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut start = 0usize;
    for (i, &c) in b.iter().enumerate() {
        if c.is_ascii_digit() || (b'a'..=b'f').contains(&c) {
            continue;
        }
        if c == 0
            && i - start == 64
            && let Ok(s) = std::str::from_utf8(&b[start..i])
            && !out.iter().any(|x| x == s)
        {
            out.push(s.to_owned());
        }
        start = i + 1;
    }
    out
}

/// Whether `lib` carries `pins_sha` (the vendor-pins file's SHA-256, 64 lowercase hex), as the hex string the shim's
/// build compiles in or as its 32 raw bytes.
pub fn pins_in_lib(lib: &[u8], pins_sha: &str) -> PinsInLib {
    let strings = hex64_strings(lib);
    if strings.iter().any(|s| s == pins_sha) {
        return PinsInLib::Matches;
    }
    let raw: Option<Vec<u8>> = (0..32)
        .map(|i| {
            pins_sha
                .get(2 * i..2 * i + 2)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
        })
        .collect();
    if raw.is_some_and(|r| lib.windows(32).any(|w| w == r.as_slice())) {
        return PinsInLib::Matches;
    }
    if strings.is_empty() {
        PinsInLib::Unreadable
    } else {
        PinsInLib::Differs(strings)
    }
}

/// Every reason `lib` and `pins` cannot become `row`'s release (empty errors when they can), and the library's facts.
pub fn check_inputs(row: &NativeDep, lib: &[u8], pins: &[u8]) -> (Findings, Option<LibFacts>) {
    let mut f = Findings::default();
    let facts = match lib_facts(lib) {
        Ok(x) => Some(x),
        Err(why) => {
            f.err(format!("--lib: {why}"));
            None
        }
    };
    if let Some(x) = &facts {
        match &x.soname {
            Some(s) if s == row.soname => {}
            Some(s) => f.err(format!(
                "--lib: DT_SONAME is {s}, not {} (the {} release ships only that library)",
                row.soname, row.name
            )),
            None => f.err(format!(
                "--lib: no DT_SONAME (the {} release needs {})",
                row.name, row.soname
            )),
        }
    }
    match std::str::from_utf8(pins)
        .ok()
        .and_then(|t| toml::from_str::<toml::Value>(t).ok())
    {
        Some(t) if t.get("schema").and_then(toml::Value::as_str) == Some(PINS_SCHEMA) => {}
        Some(_) => f.err(format!(
            "--vendor-pins: not a {PINS_SCHEMA} document (its `schema` key)"
        )),
        None => f.err("--vendor-pins: not a UTF-8 TOML document"),
    }
    let pins_sha = sha256_hex(pins);
    match pins_in_lib(lib, &pins_sha) {
        PinsInLib::Matches => {}
        PinsInLib::Differs(seen) => f.err(format!(
            "--vendor-pins: its sha256 {pins_sha} is not the vendor-pins digest compiled into the library (it \
             carries {}); the library was built against another vendor-pins.toml",
            seen.join(", ")
        )),
        PinsInLib::Unreadable => f.warn(format!(
            "the vendor-pins digest compiled into the library cannot be read from its bytes without loading it; \
             the check of {pins_sha} is skipped here (the loader compares build_info.vendor_pins_digest with the \
             admitted manifest's at load, SEAM-10 §3.2 step 4)"
        )),
    }
    (f, facts)
}

// ------------------------------------------------------------------------------------------------ the release

/// Command options.
#[derive(Clone, Debug)]
pub struct Opts {
    pub name: String,
    pub lib: PathBuf,
    pub vendor_pins: PathBuf,
    pub release_id: String,
    pub version: String,
    /// The git commit the library was built from (40 lowercase hex).
    pub source_revision: String,
    /// SHA-256 of the exact source input the builder compiled (64 lowercase hex).
    pub source_sha256: String,
    pub out: PathBuf,
    pub trust_policy: PathBuf,
    pub kernel_min: String,
    pub security_version: u32,
    pub license_spdx: String,
}

fn hex_of_len(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// A minimal CycloneDX SBOM of the library: the library itself, by name, version and SHA-256, with the revision it was
/// built from and the vendor-pins file it was built against (the vendor components are that file's pins).
fn sbom(row: &NativeDep, o: &Opts, lib_sha: &str, pins_sha: &str) -> Result<Vec<u8>> {
    let doc = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {"component": {
            "type": "library",
            "bom-ref": row.name,
            "name": row.soname,
            "version": o.version,
            "hashes": [{"alg": "SHA-256", "content": lib_sha}],
            "properties": [
                {"name": "nv-stx:source_revision", "value": o.source_revision},
                {"name": "nv-stx:vendor_pins_sha256", "value": pins_sha}
            ]
        }},
        "components": []
    });
    Ok(serde_json::to_vec_pretty(&doc)?)
}

/// The manifest template and the files, in `.nvx` order.
pub fn assemble(
    row: &NativeDep,
    o: &Opts,
    facts: &LibFacts,
    lib: &[u8],
    pins: &[u8],
    ids: &Identities,
) -> Result<(ArtifactManifest, Vec<PackFile>)> {
    if !hex_of_len(&o.source_revision, 40) {
        bail!(
            "--source-revision {:?} is not a 40-hex git commit",
            o.source_revision
        );
    }
    if !hex_of_len(&o.source_sha256, 64) {
        bail!(
            "--source-sha256 {:?} is not 64 lowercase hex digits",
            o.source_sha256
        );
    }
    let glibc_max = facts.glibc_need.as_ref().map_or_else(
        || GLIBC_FLOOR.to_owned(),
        |v| v.iter().map(u64::to_string).collect::<Vec<_>>().join("."),
    );
    let lib_sha = sha256_hex(lib);
    let pins_sha = sha256_hex(pins);
    let sbom_path = format!("share/sbom.{}.cdx.json", row.name);
    let manifest = json!({
        "schema": "nv-stx.artifact.v1",
        "artifact_kind": "native-dependency",
        "name": row.name,
        "version": o.version,
        "release_id": o.release_id,
        "publisher": {"id": ids.publisher_id, "display": "nv-stx pre-release"},
        "execution_class": "third-party-runtime",
        "target": {
            "triple": TRIPLE,
            "deployment_profile": "bluefield",
            "cpu_features": [],
            "glibc_max": glibc_max,
            "kernel_min": o.kernel_min,
            "os": [], "bsp": [], "cards": []
        },
        "abi": {},
        // SEAM-19 INV-DEP-36: a native-dependency is data a provider loads, never code the card runs
        "entrypoints": [],
        "files": [],
        "dependencies": [],
        "privileges": {},
        "resources": {
            "memory_bytes": 0, "memlock_bytes": 0, "cpu_milli": 0, "hugepages_2m": 0, "disk_bytes": 0
        },
        "config": {"descriptor_path": CONFIG_PATH, "schema_sha256": sha256_hex(CONFIGLESS_SCHEMA)},
        // OD-DEP-30: no SEAM-01 build record for a native library yet; production relies on the provenance envelope
        "build": {
            "source_revision": o.source_revision,
            "source_tree_sha256": o.source_sha256,
            "lockfile_sha256": pins_sha,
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
        serde_json::from_value(manifest).context("native-dependency manifest")?;
    let files = vec![
        (row.lib_path.to_owned(), FileMode::ReadOnly, lib.to_vec()),
        (row.pins_path.to_owned(), FileMode::ReadOnly, pins.to_vec()),
        (
            CONFIG_PATH.to_owned(),
            FileMode::ReadOnly,
            CONFIGLESS_SCHEMA.to_vec(),
        ),
        (
            sbom_path,
            FileMode::ReadOnly,
            sbom(row, o, &lib_sha, &pins_sha)?,
        ),
    ];
    Ok((m, files))
}

/// Entry point of `package-native-dep`.
pub fn run(o: &Opts) -> Result<bool> {
    let Some(row) = native_dep(&o.name) else {
        bail!(
            "package-native-dep: unknown native dependency {:?} (one of {:?})",
            o.name,
            NATIVE_DEPS.map(|r| r.name)
        );
    };
    let read = |p: &Path, what: &str| {
        std::fs::read(p)
            .with_context(|| format!("package-native-dep: reading {what} {}", p.display()))
    };
    let lib = read(&o.lib, "--lib")?;
    let pins = read(&o.vendor_pins, "--vendor-pins")?;
    let (f, facts) = check_inputs(row, &lib, &pins);
    let Some(facts) = facts.filter(|_| f.ok()) else {
        return Ok(f.report("package-native-dep"));
    };
    for w in &f.warnings {
        println!("  warning: {w}");
    }
    let ids = crate::core_nvx::load_identities(&o.trust_policy)?;
    let (template, files) = assemble(row, o, &facts, &lib, &pins, &ids)?;
    let name = file_name(&template)?;
    std::fs::create_dir_all(&o.out).with_context(|| format!("creating {}", o.out.display()))?;
    crate::core_nvx::write_unsigned(&o.out, &name, template, &files, &ids, "package-native-dep")?;
    println!(
        "package-native-dep: {} sha256 {}; {} sha256 {}",
        row.lib_path,
        sha256_hex(&lib),
        row.pins_path,
        sha256_hex(&pins)
    );
    Ok(true)
}

#[cfg(test)]
mod tests;
