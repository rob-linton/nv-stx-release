//! `package-native-dep --nvx` tests. The oracle is the real verifier (`nv_stx_package::verify_slice` through
//! `provider_nvx::production_verify`) in production mode on the card fixture's facts, never a re-implementation.
//! Signing and the `fixture`-class copy of the pre-release policy are `package-provider`'s test helpers (in-memory
//! keys, `nvx-sign.py`'s byte layout), so this producer is judged by the same harness as the others.
//!
//! The library is a minimal ELF64 shared object written here: header, a `PT_LOAD` over the file, `PT_DYNAMIC` with
//! `DT_SONAME`, `DT_STRTAB`/`DT_STRSZ` and an optional `DT_VERNEED` naming `GLIBC_` versions, then a `.rodata`-like
//! tail that can hold the vendor-pins digest as the shim's build compiles it in (a NUL-terminated 64-hex literal).

use super::*;
use crate::provider_nvx::tests::{fixture_policy, keys, now, refusal, scratch, sign, tree};
use crate::provider_nvx::{platform_from_json, production_verify};
use nv_stx_package::dsse::b64_decode;
use nv_stx_package::manifest::{ArtifactKind, ExecutionClass};
use nv_stx_package::{DepCode, ProvenanceStatus, SignatureStatus, TrustPolicy, VerifyError};
use serde_json::Value;

const SHIM: &str = "nvidia-shim";
const SONAME: &str = "libnvstx_nvidia_shim.so.1";
const PINS: &str = "native/nvidia-shim/vendor-pins.toml";
/// The bluefield card facts (BF3 B3220, Ubuntu 24.04, glibc 2.39), the fixture the reference verifier also reads.
const CARD: &str = "schemas/formats/fixtures/artifact/platform-fixture.json";
const EM_X86_64: u16 = 62;

fn shim() -> &'static NativeDep {
    native_dep(SHIM).unwrap()
}

fn pins() -> Vec<u8> {
    std::fs::read(tree(PINS)).unwrap()
}

/// A minimal ELF64 LE shared object for `machine` with `soname`, a `DT_VERNEED` on libc.so.6 naming `glibc`, and
/// `tail` appended inside the loaded bytes.
fn stub_lib(machine: u16, soname: Option<&str>, glibc: &[&str], tail: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 64 + 2 * 56];
    b[..4].copy_from_slice(b"\x7fELF");
    b[4] = 2;
    b[5] = 1;
    b[6] = 1;
    b[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    b[18..20].copy_from_slice(&machine.to_le_bytes());
    b[32..40].copy_from_slice(&64u64.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&2u16.to_le_bytes());
    // the dynamic string table
    let strtab = b.len() as u64;
    let add = |b: &mut Vec<u8>, s: &str| {
        let o = b.len() as u64 - strtab;
        b.extend_from_slice(s.as_bytes());
        b.push(0);
        o
    };
    b.push(0);
    let libc = add(&mut b, "libc.so.6");
    let so = soname.map(|s| add(&mut b, s));
    let vers: Vec<u64> = glibc.iter().map(|g| add(&mut b, g)).collect();
    let strsz = b.len() as u64 - strtab;
    while !b.len().is_multiple_of(8) {
        b.push(0);
    }
    // one Elf64_Verneed on libc.so.6 with one Elf64_Vernaux per version
    let verneed = b.len() as u64;
    if !vers.is_empty() {
        b.extend_from_slice(&1u16.to_le_bytes());
        b.extend_from_slice(&(vers.len() as u16).to_le_bytes());
        b.extend_from_slice(&(libc as u32).to_le_bytes());
        b.extend_from_slice(&16u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        for (i, v) in vers.iter().enumerate() {
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&(i as u16 + 2).to_le_bytes());
            b.extend_from_slice(&(*v as u32).to_le_bytes());
            let next: u32 = if i + 1 < vers.len() { 16 } else { 0 };
            b.extend_from_slice(&next.to_le_bytes());
        }
    }
    let dyn_off = b.len() as u64;
    let ent = |b: &mut Vec<u8>, t: u64, v: u64| {
        b.extend_from_slice(&t.to_le_bytes());
        b.extend_from_slice(&v.to_le_bytes());
    };
    if let Some(o) = so {
        ent(&mut b, DT_SONAME, o);
    }
    ent(&mut b, DT_STRTAB, strtab);
    ent(&mut b, DT_STRSZ, strsz);
    if !vers.is_empty() {
        ent(&mut b, DT_VERNEED, verneed);
        ent(&mut b, DT_VERNEEDNUM, 1);
    }
    ent(&mut b, DT_NULL, 0);
    let dyn_len = b.len() as u64 - dyn_off;
    b.extend_from_slice(tail);
    let total = b.len() as u64;
    let ph = |b: &mut Vec<u8>, i: usize, t: u32, off: u64, sz: u64| {
        let h = 64 + i * 56;
        b[h..h + 4].copy_from_slice(&t.to_le_bytes());
        b[h + 8..h + 16].copy_from_slice(&off.to_le_bytes());
        b[h + 16..h + 24].copy_from_slice(&off.to_le_bytes());
        b[h + 32..h + 40].copy_from_slice(&sz.to_le_bytes());
    };
    ph(&mut b, 0, PT_LOAD, 0, total);
    ph(&mut b, 1, PT_DYNAMIC, dyn_off, dyn_len);
    b
}

/// `.rodata` as the shim's build lays it out: the build-info literals, among them the vendor-pins digest `hex`.
fn rodata(hex: &str) -> Vec<u8> {
    let mut r = b"dev-bf3-b3220-doca-3_5_0098\0".to_vec();
    r.extend_from_slice(hex.as_bytes());
    r.push(0);
    r.extend_from_slice(b"1.0\0");
    r
}

/// The shim as the builder would hand it over: AArch64, the right soname, glibc 2.17 and 2.34 needed, built against
/// the committed vendor-pins file.
fn good_lib() -> Vec<u8> {
    stub_lib(
        EM_AARCH64,
        Some(SONAME),
        &["GLIBC_2.17", "GLIBC_2.34", "GLIBC_PRIVATE"],
        &rodata(&sha256_hex(&pins())),
    )
}

/// Options for `lib` and `pins` written into `dir`.
fn opts_in(dir: &Path, lib: &[u8], pins: Option<&[u8]>) -> Opts {
    let lib_path = dir.join("in-libnvstx_nvidia_shim.so.1");
    std::fs::write(&lib_path, lib).unwrap();
    let pins_path = dir.join("in-vendor-pins.toml");
    if let Some(p) = pins {
        std::fs::write(&pins_path, p).unwrap();
    }
    Opts {
        name: SHIM.into(),
        lib: lib_path,
        vendor_pins: pins_path,
        release_id: "nvidia-shim-1.0.0-8d2e9788b5a1".into(),
        version: "1.0.0".into(),
        source_revision: "8d2e9788b5a1c3d4e5f60718293a4b5c6d7e8f90".into(),
        source_sha256: "ab".repeat(32),
        out: dir.join("out"),
        trust_policy: tree("packaging/trust/pre-release.trust-policy.json"),
        kernel_min: "5.15".into(),
        security_version: 1,
        license_spdx: "LicenseRef-nv-stx".into(),
    }
}

/// What the command writes: (unsigned `.nvx`, request, `.nvx` name).
fn produce(tag: &str) -> (Vec<u8>, Value, String) {
    let dir = scratch(&format!("native-{tag}"));
    let o = opts_in(&dir, &good_lib(), Some(&pins()));
    assert!(run(&o).unwrap(), "the command refused the good inputs");
    let name = std::fs::read_dir(&o.out)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .find(|n| n.ends_with(".nvx"))
        .unwrap();
    let nvx = std::fs::read(o.out.join(&name)).unwrap();
    let req: Value =
        serde_json::from_slice(&std::fs::read(o.out.join("signing-request.json")).unwrap())
            .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    (nvx, req, name)
}

/// Production verification on the card fixture's facts, at trusted time inside the policy's window.
fn card_verdict(blob: &[u8], trust: &TrustPolicy) -> Result<nv_stx_package::Verified, VerifyError> {
    let pv: Value = serde_json::from_slice(&std::fs::read(tree(CARD)).unwrap()).unwrap();
    let (pf, budget) = platform_from_json(&pv).unwrap();
    production_verify(blob, trust, &pf, budget, now(), None).unwrap()
}

/// The command's refusal of `lib`/`pins`: `(passed, nothing written)`.
fn refused_by_command(tag: &str, lib: &[u8], pins: &[u8]) -> (bool, bool) {
    let dir = scratch(&format!("native-deny-{tag}"));
    let o = opts_in(&dir, lib, Some(pins));
    let passed = run(&o).unwrap();
    let nothing = !o.out.exists();
    let _ = std::fs::remove_dir_all(&dir);
    (passed, nothing)
}

// ------------------------------------------------------------------------------------------------ ALLOW

/// ALLOW (S4.13 slice 3, R-S413-2a): the shim release the command writes, signed as `nvx-sign.py` signs it, is
/// admitted in production on the card's facts as a `native-dependency`, with the library and the vendor-pins file
/// listed by SHA-256, and the vendor-pins entry's `files[].sha256` is the SHA-256 of the committed
/// `native/nvidia-shim/vendor-pins.toml`. The release keeps the helper's native-dependency install rules (no
/// entrypoint, every file 0444, nothing under `bin/`; spelled out here: xtask may not link the agent, SEAM-01
/// INV-WS-56). DENY: the same release unsigned is refused at step 10 (`DEP_SIGNATURE_REQUIRED`).
#[test]
fn allow_the_packaged_and_signed_shim_is_admitted_in_production() {
    let k = keys();
    let (_, policy) = fixture_policy(&k);
    let (unsigned, req, name) = produce("ok");
    assert_eq!(name, "nvidia-shim_1.0.0_arm64.nvx");
    let signed = sign(&req, &unsigned, &k);
    let v = card_verdict(&signed, &policy).unwrap_or_else(|e| panic!("refused: {e:?}"));
    assert_eq!(
        v.artifact_digest_text(),
        req["artifact_digest"].as_str().unwrap()
    );
    assert_eq!(v.signature_status, SignatureStatus::Verified);
    assert_eq!(v.provenance_status, ProvenanceStatus::Verified);
    assert_eq!(v.manifest.artifact_kind, ArtifactKind::NativeDependency);
    assert_eq!(
        v.manifest.execution_class,
        ExecutionClass::ThirdPartyRuntime
    );
    // SEAM-19 INV-DEP-58: the shim's own names are in the vendor-pins set, so its release reports vendor-linked (a
    // generic-host core artifact pinning it would be refused at step 7; on bluefield it is admitted)
    assert!(v.vendor_linked);

    let m: Value =
        serde_json::from_slice(&b64_decode(req["manifest"].as_str().unwrap()).unwrap()).unwrap();
    let listed = |p: &str| {
        m["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["path"] == p)
            .unwrap_or_else(|| panic!("{p} not listed: {m}"))
            .clone()
    };
    let lib = listed("lib/libnvstx_nvidia_shim.so.1");
    assert_eq!(lib["sha256"], sha256_hex(&good_lib()).as_str());
    let pins_entry = listed("share/nvidia-shim/vendor-pins.toml");
    // R-S413-2a: the recorded vendor-pins digest is the committed file's, independently hashed from the tree here
    let committed = sha256_hex(&std::fs::read(tree(PINS)).unwrap());
    assert_eq!(pins_entry["sha256"], committed.as_str());
    assert_eq!(m["target"]["triple"], "aarch64-unknown-linux-gnu");
    assert_eq!(m["target"]["deployment_profile"], "bluefield");
    assert_eq!(m["target"]["glibc_max"], "2.34");
    assert_eq!(m["build"]["records"], json!([]));
    assert_eq!(m["build"]["lockfile_sha256"], committed.as_str());
    assert_eq!(m["development_only"], false);
    // the helper's native-dependency rules
    assert_eq!(m["entrypoints"], json!([]));
    for f in m["files"].as_array().unwrap() {
        assert_eq!(f["mode"], "0444", "{f}");
        assert!(!f["path"].as_str().unwrap().starts_with("bin/"), "{f}");
    }
    assert!(m.get("extension").is_none() && m["privileges"] == json!({}));

    let (code, detail) = refusal(card_verdict(&unsigned, &policy));
    assert_eq!(code, DepCode::SignatureRequired, "{detail}");
}

/// PRESERVE: a library that carries no readable vendor-pins digest is packaged, with a warning (the loader's
/// `build_info` check at load is the gate then); the facts are read without loading anything.
#[test]
fn preserve_an_unreadable_compiled_digest_is_skipped_with_a_warning() {
    let lib = stub_lib(EM_AARCH64, Some(SONAME), &[], b"no digest here\0");
    let (f, facts) = check_inputs(shim(), &lib, &pins());
    assert!(f.ok(), "{:?}", f.errors);
    assert!(
        f.warnings.iter().any(|w| w.contains("cannot be read")),
        "{:?}",
        f.warnings
    );
    assert_eq!(facts.unwrap().glibc_need, None, "no GLIBC_ need: the floor");
    let (passed, nothing) = refused_by_command("unreadable", &lib, &pins());
    assert!(passed && !nothing);
    // the raw 32-byte form counts as carrying it
    let mut raw = Vec::new();
    for i in 0..32 {
        let h = sha256_hex(&pins());
        raw.push(u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap());
    }
    let lib = stub_lib(EM_AARCH64, Some(SONAME), &[], &raw);
    assert_eq!(pins_in_lib(&lib, &sha256_hex(&pins())), PinsInLib::Matches);
}

// ------------------------------------------------------------------------------------------------ DENY

/// DENY: a library built for x86-64 (or 32-bit, or not an ELF shared object at all) is refused by the command,
/// which writes nothing. PRESERVE: the AArch64 build of the same bytes passes.
#[test]
fn deny_a_library_not_built_for_aarch64_is_refused() {
    let tail = rodata(&sha256_hex(&pins()));
    let x86 = stub_lib(EM_X86_64, Some(SONAME), &[], &tail);
    let (f, _) = check_inputs(shim(), &x86, &pins());
    assert!(f.has("built for x86-64, not AArch64"), "{:?}", f.errors);
    assert_eq!(refused_by_command("x86", &x86, &pins()), (false, true));

    let mut elf32 = good_lib();
    elf32[4] = 1;
    assert!(check_inputs(shim(), &elf32, &pins()).0.has("not an ELF64"));
    let mut exec = good_lib();
    exec[16] = 2; // ET_EXEC
    assert!(
        check_inputs(shim(), &exec, &pins())
            .0
            .has("not a shared object")
    );
    assert!(
        check_inputs(shim(), b"#!/bin/sh\n", &pins())
            .0
            .has("not an ELF file")
    );

    let (f, facts) = check_inputs(shim(), &good_lib(), &pins());
    assert!(f.ok() && f.warnings.is_empty(), "PRESERVE: {f:?}");
    assert_eq!(facts.unwrap().soname.as_deref(), Some(SONAME));
}

/// DENY: a library whose `DT_SONAME` is not `libnvstx_nvidia_shim.so.1` (another ABI major's, another library's, or
/// none) is refused by the command, which writes nothing.
#[test]
fn deny_a_wrong_soname_is_refused() {
    let tail = rodata(&sha256_hex(&pins()));
    for (soname, want) in [
        (
            Some("libnvstx_nvidia_shim.so.2"),
            "DT_SONAME is libnvstx_nvidia_shim.so.2",
        ),
        (
            Some("libnvstx_fabric_shim.so.1"),
            "DT_SONAME is libnvstx_fabric_shim.so.1",
        ),
        (None, "no DT_SONAME"),
    ] {
        let lib = stub_lib(EM_AARCH64, soname, &[], &tail);
        let (f, _) = check_inputs(shim(), &lib, &pins());
        assert!(f.has(want), "{soname:?}: {:?}", f.errors);
        assert_eq!(
            refused_by_command("soname", &lib, &pins()),
            (false, true),
            "{soname:?}"
        );
    }
}

/// DENY: a missing vendor-pins file is refused (an error naming `--vendor-pins`, nothing written); a file that is not
/// a vendor-pins document is refused; and a vendor-pins file other than the one compiled into the library (one byte
/// changed) is refused, naming both digests.
#[test]
fn deny_a_missing_or_foreign_vendor_pins_file_is_refused() {
    let dir = scratch("native-deny-nopins");
    let o = opts_in(&dir, &good_lib(), None);
    let e = run(&o).expect_err("a missing vendor-pins file");
    assert!(format!("{e:#}").contains("--vendor-pins"), "{e:#}");
    assert!(!o.out.exists());
    let _ = std::fs::remove_dir_all(&dir);

    let (f, _) = check_inputs(shim(), &good_lib(), b"schema = \"something-else/1\"\n");
    assert!(
        f.has("not a nv-stx.ffi.vendor-pins/1 document"),
        "{:?}",
        f.errors
    );

    let mut other = pins();
    other.extend_from_slice(b"\n# edited\n");
    let (f, _) = check_inputs(shim(), &good_lib(), &other);
    assert!(
        f.has(&format!(
            "its sha256 {} is not the vendor-pins digest compiled into the library (it carries {})",
            sha256_hex(&other),
            sha256_hex(&pins())
        )),
        "{:?}",
        f.errors
    );
    assert_eq!(
        refused_by_command("otherpins", &good_lib(), &other),
        (false, true)
    );
}

/// The command packages only the rows it knows, and its options are checked before anything is written.
#[test]
fn deny_an_unknown_name_or_malformed_build_facts_are_refused() {
    let dir = scratch("native-deny-opts");
    let mut o = opts_in(&dir, &good_lib(), Some(&pins()));
    o.name = "libdoca".into();
    assert!(run(&o).is_err());
    o.name = SHIM.into();
    o.source_revision = "main".into();
    assert!(format!("{:#}", run(&o).unwrap_err()).contains("--source-revision"));
    o.source_revision = "8d2e9788b5a1c3d4e5f60718293a4b5c6d7e8f90".into();
    o.source_sha256 = "AB".repeat(32);
    assert!(format!("{:#}", run(&o).unwrap_err()).contains("--source-sha256"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// The ELF reader: the highest `GLIBC_` version wins numerically (2.34 over 2.4), `GLIBC_PRIVATE` is not one, and a
/// truncated dynamic segment is refused, never read past the file.
#[test]
fn lib_facts_reads_the_glibc_need_and_refuses_truncation() {
    let lib = stub_lib(
        EM_AARCH64,
        Some(SONAME),
        &["GLIBC_2.4", "GLIBC_2.34", "GLIBC_PRIVATE", "GLIBC_2.17"],
        b"",
    );
    assert_eq!(lib_facts(&lib).unwrap().glibc_need, Some(vec![2, 34]));
    assert_eq!(glibc_version("2.34.1"), Some(vec![2, 34, 1]));
    assert_eq!(glibc_version("PRIVATE"), None);
    let cut = &lib[..lib.len() - 20];
    assert!(lib_facts(cut).is_err());
}
