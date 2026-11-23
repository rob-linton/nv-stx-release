//! `package-native-dep --dist` tests (CP-012 EC packaging PR 2). The oracle is the real verifier
//! (`nv_stx_package::verify_slice` through `provider_nvx::production_verify`) in production mode, on the bluefield card
//! fixture's facts (aarch64) and the generic x86_64 fixture's, never a re-implementation. Signing and the `fixture`-class
//! copy of the pre-release policy are `package-provider`'s test helpers, so this producer is judged by the same harness.
//!
//! The deny cases are SEAM-19 owner ruling (A)'s list (nv-stx, 23 November 2026): a second `.so`, a bin-kind record, a
//! cdylib record on a bin package, a wrong `e_machine`, a wrong triple, plus a cdylib record under native-cmake
//! provenance. The mutants are written by the test through the same request writer; the producer never writes them.

use super::*;
use crate::native_nvx::tests::stub_lib;
use crate::provider_nvx::tests::{
    dist_with, fixture_policy, inventory, keys, now, refusal, scratch, sign, tree, verdict,
};
use crate::provider_nvx::{instance, platform_from_json, production_verify};
use nv_stx_build::record::BuildRecord;
use nv_stx_package::dsse::b64_decode;
use nv_stx_package::manifest::{ArtifactKind as PkgKind, ExecutionClass};
use nv_stx_package::{
    BUILD_TYPE_NATIVE_CMAKE, BUILD_TYPE_XTASK_DIST, DepCode, ProvenanceStatus, SignatureStatus,
    TrustPolicy, VerifyError,
};
use serde_json::Value;

/// The bluefield card facts (BF3 B3220, Ubuntu 24.04, glibc 2.39).
const CARD: &str = "schemas/formats/fixtures/artifact/platform-fixture.json";
const EM_AARCH64: u16 = 183;
const EM_X86_64: u16 = 62;
const REAL_POLICY: &str = "packaging/trust/pre-release.trust-policy.json";

fn ec() -> &'static CdylibDep {
    cdylib_dep("cp-012-ec").unwrap()
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Arch {
    Arm,
    X86,
}

/// A clean `dist --cdylib` output of cp-012-ec for `arch` from the SEAM-01 golden record, bound to its bytes, with
/// `lib` as the library (`None`: a well-formed `ET_DYN` of the arch) and `edit` applied after the binding.
pub(crate) fn dist(
    arch: Arch,
    lib: Option<Vec<u8>>,
    edit: impl FnOnce(&mut BuildRecord),
) -> CdylibDist {
    let mut r: BuildRecord = serde_json::from_slice(
        &std::fs::read(tree("schemas/workspace/fixtures/build-record.valid.json")).unwrap(),
    )
    .unwrap();
    let machine = if arch == Arch::Arm {
        EM_AARCH64
    } else {
        EM_X86_64
    };
    let lib = lib.unwrap_or_else(|| stub_lib(machine, None, &["GLIBC_2.17"], &[]));
    let sbom = br#"{"bomFormat":"CycloneDX","lib":"libnv_stx_cp_012_ec.so"}"#.to_vec();
    let inv = inventory("nv_stx_cp_012_ec", json!([]), json!([]));
    r.package = "nv-stx-cp-012-ec".into();
    r.artifact = "nv_stx_cp_012_ec".into();
    r.artifact_kind = Some(ArtifactKind::Cdylib);
    r.features = vec!["cabi-export".into(), "default".into(), "simd-active".into()];
    if arch == Arch::X86 {
        r.target = "x86_64-unknown-linux-gnu".into();
        r.deployment_profile = Some("generic-host".into());
        r.cpu_baseline = "aes,sse4.2".into();
        r.binary.elf_machine = "x86-64".into();
    } else {
        // the real aarch64 `dist --cdylib` record's baseline (23 November 2026), inside the card fixture's features
        r.cpu_baseline = "neon".into();
    }
    r.binary.sha256 = sha256_hex(&lib);
    r.binary.size_bytes = lib.len() as u64;
    r.sbom.sha256 = sha256_hex(&sbom);
    r.unsafe_inventory.sha256 = sha256_hex(&inv);
    edit(&mut r);
    let record_bytes = serde_json::to_vec(&r).unwrap();
    CdylibDist {
        dist: DistOutput {
            record: r,
            binary: lib,
            sbom,
            record_bytes,
        },
        inventory: inv,
    }
}

fn opts() -> NvxOpts {
    NvxOpts {
        trust_policy: tree(REAL_POLICY),
        kernel_min: "5.15".into(),
        memory_bytes: 0,
        cpu_milli: 0,
        security_version: 1,
        license_spdx: "LicenseRef-nv-stx".into(),
    }
}

fn ids() -> Identities {
    crate::core_nvx::load_identities(&tree(REAL_POLICY)).unwrap()
}

/// What the producer's assembly writes for `d`, with `edit` applied to the file list (a mutant when it changes
/// anything) and `build_type` as the provenance build type: (unsigned `.nvx`, signing request, `.nvx` name).
fn produce(
    d: &CdylibDist,
    tag: &str,
    edit: impl FnOnce(&mut Vec<PackFile>),
    build_type: &str,
) -> (Vec<u8>, Value, String) {
    let out = scratch(&format!("cdylib-{tag}"));
    let (template, mut files) = assemble(ec(), d, &ids(), &opts()).unwrap();
    edit(&mut files);
    let name = file_name(&template).unwrap();
    crate::core_nvx::write_unsigned_as(
        &out,
        &name,
        template,
        &files,
        &ids(),
        "package-native-dep",
        build_type,
        None,
    )
    .unwrap();
    let nvx = std::fs::read(out.join(&name)).unwrap();
    let req: Value =
        serde_json::from_slice(&std::fs::read(out.join("signing-request.json")).unwrap()).unwrap();
    let _ = std::fs::remove_dir_all(&out);
    (nvx, req, name)
}

/// Production verification on the bluefield card fixture's facts.
fn card_verdict(blob: &[u8], trust: &TrustPolicy) -> Result<nv_stx_package::Verified, VerifyError> {
    let pv: Value = serde_json::from_slice(&std::fs::read(tree(CARD)).unwrap()).unwrap();
    let (pf, budget) = platform_from_json(&pv).unwrap();
    production_verify(blob, trust, &pf, budget, now(), None).unwrap()
}

/// The signed release of `d` with the file edit and build type, verified on `arch`'s fixture facts.
fn signed_verdict(
    arch: Arch,
    d: &CdylibDist,
    tag: &str,
    edit: impl FnOnce(&mut Vec<PackFile>),
    build_type: &str,
) -> Result<nv_stx_package::Verified, VerifyError> {
    let k = keys();
    let (_, policy) = fixture_policy(&k);
    let (unsigned, req, _) = produce(d, tag, edit, build_type);
    let signed = sign(&req, &unsigned, &k);
    match arch {
        Arch::Arm => card_verdict(&signed, &policy),
        Arch::X86 => verdict(&signed, &policy),
    }
}

fn none(_: &mut Vec<PackFile>) {}

// ------------------------------------------------------------------------------------------------ ALLOW

/// ALLOW (ruling (A)): the aarch64 bluefield release the command writes from a `dist --cdylib` output, signed as
/// `nvx-sign.py` signs it, is admitted in production on the card's facts as a `native-dependency` of class
/// `data-service`, its one cdylib record naming the artifact and bound to the one `lib/*.so`, under xtask-dist
/// provenance; no entrypoint, every file 0444, nothing under `bin/`. DENY: the same release unsigned is refused at
/// step 10 (`DEP_SIGNATURE_REQUIRED`).
#[test]
fn allow_the_signed_aarch64_cdylib_native_dependency_is_admitted() {
    let d = dist(Arch::Arm, None, |_| {});
    assert!(check_dist(&d, ec(), None).ok());
    let k = keys();
    let (_, policy) = fixture_policy(&k);
    let (unsigned, req, name) = produce(&d, "allow-arm", none, BUILD_TYPE_XTASK_DIST);
    assert_eq!(name, "cp-012-ec_0.1.0_arm64.nvx");
    let signed = sign(&req, &unsigned, &k);
    let v = card_verdict(&signed, &policy).unwrap_or_else(|e| panic!("refused: {e:?}"));
    assert_eq!(v.signature_status, SignatureStatus::Verified);
    assert_eq!(v.provenance_status, ProvenanceStatus::Verified);
    assert_eq!(v.manifest.artifact_kind, PkgKind::NativeDependency);
    assert_eq!(v.manifest.execution_class, ExecutionClass::DataService);

    let m: Value =
        serde_json::from_slice(&b64_decode(req["manifest"].as_str().unwrap()).unwrap()).unwrap();
    assert_eq!(
        m["build"]["records"],
        json!([{"entrypoint": "cp-012-ec", "path": "provenance/build-record.v1.json"}])
    );
    assert_eq!(m["entrypoints"], json!([]));
    let lib = m["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"] == "lib/libnv_stx_cp_012_ec.so")
        .unwrap_or_else(|| panic!("library not listed: {m}"));
    assert_eq!(lib["sha256"], sha256_hex(&d.dist.binary).as_str());
    for f in m["files"].as_array().unwrap() {
        assert_eq!(f["mode"], "0444", "{f}");
        assert!(!f["path"].as_str().unwrap().starts_with("bin/"), "{f}");
    }
    assert_eq!(m["target"]["triple"], "aarch64-unknown-linux-gnu");
    assert!(m["target"].get("deployment_profile").is_none());
    assert_eq!(m["target"]["glibc_max"], "2.34");
    let p: Value =
        serde_json::from_slice(&b64_decode(req["provenance"].as_str().unwrap()).unwrap()).unwrap();
    assert_eq!(
        p["predicate"]["buildDefinition"]["buildType"],
        BUILD_TYPE_XTASK_DIST
    );

    let (code, detail) = refusal(card_verdict(&unsigned, &policy));
    assert_eq!(code, DepCode::SignatureRequired, "{detail}");
}

/// ALLOW: the x86_64 generic-host release is admitted on the generic x86_64 fixture's facts.
#[test]
fn allow_the_signed_x86_64_generic_host_cdylib_native_dependency_is_admitted() {
    let d = dist(Arch::X86, None, |_| {});
    assert!(check_dist(&d, ec(), Some("generic-host")).ok());
    let v = signed_verdict(Arch::X86, &d, "allow-x86", none, BUILD_TYPE_XTASK_DIST)
        .unwrap_or_else(|e| panic!("refused: {e:?}"));
    assert_eq!(v.manifest.artifact_kind, PkgKind::NativeDependency);
    assert_eq!(v.manifest.target.triple, "x86_64-unknown-linux-gnu");
}

// ------------------------------------------------------------------------------------------------ DENY (verifier)

/// DENY (ruling (A) (ii)): a second shared object in the payload is refused: a cdylib native-dependency holds
/// exactly one ELF.
#[test]
fn deny_a_second_shared_object_is_refused() {
    let d = dist(Arch::Arm, None, |_| {});
    let other = stub_lib(EM_AARCH64, None, &["GLIBC_2.17"], b"other");
    let add = |f: &mut Vec<PackFile>| {
        f.push(("lib/libother.so".into(), FileMode::ReadOnly, other));
    };
    let (code, detail) = refusal(signed_verdict(
        Arch::Arm,
        &d,
        "deny-two",
        add,
        BUILD_TYPE_XTASK_DIST,
    ));
    assert_eq!(code, DepCode::ArtifactDigestMismatch, "{detail}");
    assert!(detail.contains("exactly one ELF"), "{detail}");
}

/// DENY: a bin-kind record (artifact_kind absent) on the native-dependency is refused: it binds no entrypoint, and
/// the native-dependency has none.
#[test]
fn deny_a_bin_kind_record_on_the_native_dependency_is_refused() {
    let d = dist(Arch::Arm, None, |r| r.artifact_kind = None);
    assert!(!check_dist(&d, ec(), None).ok());
    let (code, detail) = refusal(signed_verdict(
        Arch::Arm,
        &d,
        "deny-bin",
        none,
        BUILD_TYPE_XTASK_DIST,
    ));
    assert_eq!(code, DepCode::ArtifactDigestMismatch, "{detail}");
}

/// DENY (ruling (A) (iii)): a cdylib record on a bin package (a provider with its entrypoint) is refused.
#[test]
fn deny_a_cdylib_record_on_a_bin_package_is_refused() {
    let pd = dist_with(
        ("nv-stx-cp-023-admin", "nv-stx-cp-023-admin"),
        inventory("nv-stx-cp-023-admin", json!([]), json!([])),
        |r| r.artifact_kind = Some(ArtifactKind::Cdylib),
    );
    let k = keys();
    let (_, policy) = fixture_policy(&k);
    let out = scratch("cdylib-deny-on-provider");
    let (template, files) = crate::provider_nvx::assemble(
        instance("cp-023").unwrap(),
        &pd,
        &ids(),
        &crate::provider_nvx::tests::opts(),
    )
    .unwrap();
    crate::core_nvx::write_unsigned(&out, "p.nvx", template, &files, &ids(), "test").unwrap();
    let unsigned = std::fs::read(out.join("p.nvx")).unwrap();
    let req: Value =
        serde_json::from_slice(&std::fs::read(out.join("signing-request.json")).unwrap()).unwrap();
    let _ = std::fs::remove_dir_all(&out);
    let (code, detail) = refusal(verdict(&sign(&req, &unsigned, &k), &policy));
    assert_eq!(code, DepCode::ArtifactDigestMismatch, "{detail}");
    assert!(detail.contains("only on a native-dependency"), "{detail}");
}

/// DENY: an x86-64 library in the aarch64 release (record and manifest say aarch64) is refused for its machine.
#[test]
fn deny_a_wrong_e_machine_is_refused() {
    let x86 = stub_lib(EM_X86_64, None, &["GLIBC_2.17"], &[]);
    let d = dist(Arch::Arm, Some(x86), |_| {});
    assert!(!check_dist(&d, ec(), None).ok());
    let (code, detail) = refusal(signed_verdict(
        Arch::Arm,
        &d,
        "deny-machine",
        none,
        BUILD_TYPE_XTASK_DIST,
    ));
    assert_eq!(code, DepCode::TargetMismatch, "{detail}");
    assert!(detail.contains("ET_DYN"), "{detail}");
}

/// DENY: a record built for x86_64 inside an aarch64 release (aarch64 library, manifest triple aarch64) is refused.
#[test]
fn deny_a_record_for_another_triple_is_refused() {
    let d = dist(Arch::Arm, None, |_| {});
    let mut r = d.dist.record.clone();
    r.target = "x86_64-unknown-linux-gnu".into();
    r.cpu_baseline = "aes,sse4.2".into();
    r.binary.elf_machine = "x86-64".into();
    let wrong = serde_json::to_vec(&r).unwrap();
    let swap = |f: &mut Vec<PackFile>| {
        for e in f.iter_mut() {
            if e.0 == RECORD_PATH {
                e.2 = wrong;
                break;
            }
        }
    };
    let (code, detail) = refusal(signed_verdict(
        Arch::Arm,
        &d,
        "deny-triple",
        swap,
        BUILD_TYPE_XTASK_DIST,
    ));
    assert_eq!(code, DepCode::TargetMismatch, "{detail}");
    assert!(detail.contains("built for x86_64"), "{detail}");
}

/// DENY (ruling (A) (iii)): a cdylib record under native-cmake provenance is refused at step 11. A verifier from before
/// this rule refuses the whole package earlier, at step 4 (it does not know `artifact_kind: "cdylib"`), which is the
/// accepted behaviour for an older card.
#[test]
fn deny_a_cdylib_record_under_native_cmake_provenance_is_refused() {
    let d = dist(Arch::Arm, None, |_| {});
    let (code, detail) = refusal(signed_verdict(
        Arch::Arm,
        &d,
        "deny-cmake",
        none,
        BUILD_TYPE_NATIVE_CMAKE,
    ));
    assert_eq!(code, DepCode::ProvenanceInvalid, "{detail}");
    assert!(detail.contains("cdylib build record"), "{detail}");
}

// ------------------------------------------------------------------------------------------------ DENY (producer)

/// DENY: the producer refuses before writing anything a dist output it must not release: a bin-kind record, a
/// dirty tree, a library other than the bound one, a profile other than the flag's, and an unknown name.
#[test]
fn the_producer_refuses_a_dist_output_it_must_not_release() {
    let bad = |d: &CdylibDist, want: Option<&str>, what: &str| {
        let f = check_dist(d, ec(), want);
        assert!(!f.ok(), "{what} passed");
    };
    bad(
        &dist(Arch::Arm, None, |r| r.artifact_kind = None),
        None,
        "bin kind",
    );
    bad(
        &dist(Arch::Arm, None, |r| r.source.dirty = true),
        None,
        "dirty",
    );
    bad(
        &dist(Arch::Arm, None, |r| r.binary.sha256 = "ab".repeat(32)),
        None,
        "binary digest",
    );
    bad(
        &dist(Arch::Arm, None, |_| {}),
        Some("generic-host"),
        "profile",
    );
    bad(
        &dist(Arch::Arm, None, |r| {
            r.binary.needed.push("libdoca_common.so.2".into())
        }),
        None,
        "NEEDED outside the base set",
    );
    // the shim is package-native-dep's other form (--lib), never a cdylib row
    assert!(cdylib_dep("nvidia-shim").is_none());
    assert_eq!(ec().lib_path(), "lib/libnv_stx_cp_012_ec.so");
}
