//! WP-D1-05 task 3: unsigned `dev-local` packages from `cargo xtask dist` outputs (`assemble::dev_package_from_dist`).
//! PRESERVE: a real-shaped dist output packs and verifies in development mode against fsp01-like platform facts;
//! DENY: a record that does not bind the binary, a dirty release, and a mismatched artifact name are refused.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_package::assemble::{
    AssembleError, DEV_PUBLISHER, DevPackOptions, DistInputs, dev_package_from_dist,
};
use nv_stx_package::{
    AdmissionMode, ArtifactDigest, ArtifactWriter, DepCode, DiscardSink, InstallAuthority,
    PlatformFacts, PrecheckPolicy, SignatureStatus, StepResult, VerificationPolicy, VerifyError,
    WriterFile, sha256, verify_slice, verify_target_independent,
};
use serde_json::{Value, json};
use std::num::NonZeroU64;

const REV: &str = "0123456789abcdef0123456789abcdef01234567";

fn elf() -> Vec<u8> {
    let mut h = vec![0u8; 64];
    h[..4].copy_from_slice(b"\x7fELF");
    h[4] = 2;
    h[5] = 1;
    h[6] = 1;
    h[16..18].copy_from_slice(&2u16.to_le_bytes());
    h[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    h.extend_from_slice(b"dev pack test entrypoint\n");
    h
}

/// A build record in the exact shape `cargo xtask dist` writes (cf. evidence/builds/wp-d1-05/nv-stxctl.json).
fn record(bin: &[u8], profile: &str, features: &[&str], dirty: bool) -> Value {
    json!({
        "schema": "nv-stx.workspace.build-record.v1", "artifact": "nv-stxctl", "package": "nv-stxctl",
        "version": "0.1.0", "artifact_class": "card", "profile": profile, "target": "aarch64-unknown-linux-gnu",
        "cpu_baseline": "neon", "features": features,
        "source": {"revision": REV, "dirty": dirty, "tree_sha256": "11".repeat(32)},
        "lockfile_sha256": "22".repeat(32), "dependency_closure_sha256": "33".repeat(32),
        "toolchain": {"rustc": "rustc 1.98.1 (48a229cea 2026-09-01)", "cargo": "cargo 1.98.1",
                      "host": "aarch64-unknown-linux-gnu", "linker": "cc"},
        "builder": {"image": "test", "network": "offline", "kind": "native-aarch64"}, "native_sdk": null,
        "binary": {"sha256": nv_stx_package::digest::hex(&sha256(bin)), "size_bytes": bin.len(),
                   "build_id": "44".repeat(20), "elf_machine": "AArch64", "glibc_max": "GLIBC_2.34",
                   "needed": ["libc.so.6", "libgcc_s.so.1"]},
        "debug": {"path": format!(".build-id/44/{}.debug", "44".repeat(19)), "sha256": "55".repeat(32)},
        "sbom": {"sha256": "66".repeat(32)}, "unsafe_inventory": {"sha256": "77".repeat(32)},
        "checks": {"elf": "pass"}
    })
}

fn opts() -> DevPackOptions {
    DevPackOptions {
        artifact_kind: "core".into(),
        execution_class: "core".into(),
        entry_kind: "tool".into(),
        kernel_min: "6.8".into(),
        memory_bytes: 64 << 20,
        cpu_milli: 100,
        security_version: 0,
        license_spdx: "LicenseRef-nv-stx-development".into(),
        force_development_only: false,
    }
}

/// fsp01-like facts (D26 pin), independent of the manifest's declared target.
fn fsp01() -> PlatformFacts {
    PlatformFacts {
        triple: "aarch64-unknown-linux-gnu".into(),
        cpu_features: vec!["neon".into()],
        glibc: "2.39".into(),
        kernel: "6.8".into(),
        os: "ubuntu-24.04".into(),
        bsp: "BF-BSP-4.16.0".into(),
        doca: None,
        card: "bf3-b3220".into(),
        ..PlatformFacts::default()
    }
}

/// Packs like `nv-stx-plugin pack` does; returns the `.nvx` bytes and the digest.
fn pack(
    bin: &[u8],
    rec: &Value,
    o: &DevPackOptions,
) -> Result<(Vec<u8>, ArtifactDigest, bool), AssembleError> {
    pack_with(bin, rec, o, &[])
}

/// [`pack`] with `extra` files after the packer's own.
fn pack_with(
    bin: &[u8],
    rec: &Value,
    o: &DevPackOptions,
    extra: &[(&str, &[u8])],
) -> Result<(Vec<u8>, ArtifactDigest, bool), AssembleError> {
    let rec = serde_json::to_vec(rec).unwrap();
    let (sbom, inv) = (
        b"{\"bomFormat\":\"CycloneDX\"}".to_vec(),
        b"{\"blocks\":[]}".to_vec(),
    );
    let d = DistInputs {
        artifact: "nv-stxctl",
        binary: bin,
        build_record: &rec,
        sbom: &sbom,
        unsafe_inventory: &inv,
    };
    let p = dev_package_from_dist(&d, o)?;
    let files: Vec<WriterFile<'_>> = p
        .files
        .iter()
        .map(|(path, mode, b)| WriterFile {
            path: path.clone(),
            mode: *mode,
            source: b,
        })
        .chain(extra.iter().map(|(path, b)| WriterFile {
            path: (*path).to_owned(),
            mode: nv_stx_package::manifest::FileMode::ReadOnly,
            source: b,
        }))
        .collect();
    let w = ArtifactWriter::new(p.manifest, files).unwrap();
    let mut out = Vec::new();
    w.write_to(&mut out, &[]).unwrap();
    Ok((out, w.artifact_digest(), p.development_only))
}

fn dev(pf: &PlatformFacts, d: ArtifactDigest) -> VerificationPolicy<'_> {
    VerificationPolicy {
        mode: AdmissionMode::Development {
            epoch: NonZeroU64::new(2).unwrap(),
        },
        trust: None,
        platform: pf,
        abi_basis: nv_stx_package::AbiBasis::InstalledHost,
        staging_budget_bytes: 1 << 30,
        expected_digest: Some(d),
        now_unix_s: None,
        // core artifacts only: step 8's extension checks never run, so no ceiling source is needed
        install_authority: InstallAuthority::Node,
        ceilings: None,
    }
}

#[test]
fn release_dist_output_packs_and_verifies_on_fsp01_facts() {
    let bin = elf();
    let (nvx, digest, dev_only) =
        pack(&bin, &record(&bin, "release", &[], false), &opts()).unwrap();
    assert!(!dev_only);
    let pf = fsp01();
    let v = verify_slice(&nvx, &dev(&pf, digest)).unwrap();
    assert_eq!(v.artifact_digest, digest);
    assert_eq!(v.manifest.publisher.id, DEV_PUBLISHER);
    assert_eq!(v.manifest.release_id, "nv-stxctl-0.1.0-dev-0123456789ab");
    assert_eq!(v.manifest.target.glibc_max, "2.34");
    assert!(!v.manifest.development_only);
    // deterministic: the same inputs give the same bytes
    let (again, d2, _) = pack(&bin, &record(&bin, "release", &[], false), &opts()).unwrap();
    assert_eq!((again, d2), (nvx, digest));
}

#[test]
fn debug_and_failpoint_builds_are_development_only() {
    let bin = elf();
    for (profile, feats, force) in [
        ("dev", vec![], false),
        ("release", vec!["failpoints"], false),
        ("release", vec![], true),
    ] {
        let mut o = opts();
        o.force_development_only = force;
        let (nvx, digest, dev_only) =
            pack(&bin, &record(&bin, profile, &feats, false), &o).unwrap();
        assert!(dev_only, "{profile} {feats:?} {force}");
        let pf = fsp01();
        assert!(
            verify_slice(&nvx, &dev(&pf, digest))
                .unwrap()
                .manifest
                .development_only
        );
    }
}

#[test]
fn refuses_what_does_not_bind() {
    let bin = elf();
    // DENY: the record describes another binary
    let mut other = elf();
    other.push(b'x');
    assert!(matches!(
        pack(&bin, &record(&other, "release", &[], false), &opts()),
        Err(AssembleError::Binding(_))
    ));
    // DENY: a release from a dirty tree (xtask's own rule)
    assert!(matches!(
        pack(&bin, &record(&bin, "release", &[], true), &opts()),
        Err(AssembleError::Binding(_))
    ));
    // a dirty dev build is allowed (development mode accepts it; production refuses it at step 11)
    assert!(pack(&bin, &record(&bin, "dev", &[], true), &opts()).is_ok());
    // DENY: the record names another artifact than the dist directory
    let mut r = record(&bin, "release", &[], false);
    r["artifact"] = json!("nv-stx-agent");
    assert!(matches!(
        pack(&bin, &r, &opts()),
        Err(AssembleError::Binding(_))
    ));
    // DENY: an unknown artifact kind is refused when the manifest is formed (schema), not written
    let mut o = opts();
    o.artifact_kind = "daemon".into();
    assert!(matches!(
        pack(&bin, &record(&bin, "release", &[], false), &o),
        Err(AssembleError::Manifest(_))
    ));
}

/// SEAM-01 INV-WS-50: an `xtask dist --example` record is never packaged. The build record's `artifact_kind`
/// alone decides; the manifest options (`opts().artifact_kind`) stay the same in every case.
#[test]
fn example_records_are_never_packaged() {
    let bin = elf();
    let with_kind = |k: Value| {
        let mut r = record(&bin, "release", &[], false);
        r["artifact_kind"] = k;
        r
    };
    // DENY: an example record, whatever bytes come with it
    match pack(&bin, &with_kind(json!("example")), &opts()) {
        Err(AssembleError::Binding(m)) => assert!(m.contains("INV-WS-50"), "{m}"),
        other => panic!("example record was not refused as a binding error: {other:?}"),
    }
    // DENY: a value outside the schema enum is a malformed record, never read as `bin`
    for k in [
        json!("lib"),
        json!("Example"),
        json!(""),
        json!(1),
        json!(null),
    ] {
        assert!(
            matches!(
                pack(&bin, &with_kind(k.clone()), &opts()),
                Err(AssembleError::Record(_))
            ),
            "{k}"
        );
    }
    // PRESERVE (and falsification: only the field changed): `bin` packs. Verifying a package whose record
    // carries the field is not asserted here: the step-4 verifier still mirrors the pre-0.6 record schema
    // and refuses any `artifact_kind` (found by this test, 1 Nov 2026); aligning it with SEAM-01 0.6 is a
    // §3.15 change of the SEAM-19 contract, with its golden cases. Records xtask writes for bins omit the field and
    // verify (the PRESERVE below, and every other test in this file).
    assert!(pack(&bin, &with_kind(json!("bin")), &opts()).is_ok());
    // PRESERVE: a record without the field (bins, and records written before SEAM-01 0.6) packs
    assert!(pack(&bin, &record(&bin, "release", &[], false), &opts()).is_ok());
}

#[test]
fn target_checks_bite_against_real_facts() {
    // the declared kernel floor above the card's kernel is refused by the verifier on fsp01 facts (step 5)
    let bin = elf();
    let mut o = opts();
    o.kernel_min = "7.1".into();
    let (nvx, digest, _) = pack(&bin, &record(&bin, "release", &[], false), &o).unwrap();
    let pf = fsp01();
    assert!(verify_slice(&nvx, &dev(&pf, digest)).is_err());
}

/// WP-D1-05 task 5 (SEAM-19 0.11, CT-DEP-70): a `debug-tool` from an `offcard_build.py debug-tool` output packs with
/// `records = []` and the mapped `build` strings, and the verifier accepts it in development on fsp01 facts.
#[test]
fn debug_tool_build_note_packs_and_verifies_in_development() {
    use nv_stx_package::assemble::{
        DEBUG_NOTE_PATH, DEBUG_NOTE_SCHEMA, DEBUG_RECIPE_PATH, DebugToolInputs, DebugToolOptions,
        dev_package_from_debug_tool,
    };
    let hex = |b: &[u8]| nv_stx_package::digest::hex(&sha256(b));
    let bin = elf();
    let recipe = serde_json::to_vec(&json!({
        "schema": "nv-stx.pdk.debug-tool-recipe.v0", "name": "gdbserver", "artifact_kind": "debug-tool",
        "upstream": {"version": "18.1", "sha256": "cd".repeat(32),
                     "tarball_url": "https://ftp.gnu.org/gnu/gdb/gdb-18.1.tar.xz"}
    }))
    .unwrap();
    let note = serde_json::to_vec(&json!({
        "schema": DEBUG_NOTE_SCHEMA, "build_id": "b1", "recipe": "gdbserver", "recipe_revision": REV,
        "recipe_sha256": hex(&recipe), "upstream": {"version": "18.1", "sha256": "cd".repeat(32)},
        "artifact_kind": "debug-tool", "development_only": true,
        "builder": {"kind": "native-aarch64", "image": "test", "instance_id": "i-0"},
        "facts": {"sha256": hex(&bin), "glibc": ["GLIBC_2.17", "GLIBC_2.34"]},
        "qualification": {"pass": true}, "problems": []
    }))
    .unwrap();
    let p = dev_package_from_debug_tool(
        &DebugToolInputs {
            binary: &bin,
            build_note: &note,
            recipe: &recipe,
        },
        &DebugToolOptions {
            kernel_min: "6.8".into(),
            memory_bytes: 64 << 20,
            cpu_milli: 500,
            security_version: 0,
        },
    )
    .unwrap();
    let files: Vec<WriterFile<'_>> = p
        .files
        .iter()
        .map(|(path, mode, b)| WriterFile {
            path: path.clone(),
            mode: *mode,
            source: b,
        })
        .collect();
    let w = ArtifactWriter::new(p.manifest, files).unwrap();
    let mut nvx = Vec::new();
    w.write_to(&mut nvx, &[]).unwrap();
    let pf = fsp01();
    let v = verify_slice(&nvx, &dev(&pf, w.artifact_digest())).unwrap();
    let m = &v.manifest;
    assert_eq!(m.name, "gdbserver");
    assert!(m.development_only && m.build.records.is_empty());
    // the mapping is checkable from the artifact's own bytes: the packed recipe's digest is lockfile_sha256
    assert_eq!(m.build.lockfile_sha256, hex(&recipe));
    assert_eq!(m.build.source_tree_sha256, "cd".repeat(32));
    assert!(
        m.files
            .iter()
            .any(|f| f.path == DEBUG_RECIPE_PATH && f.sha256 == hex(&recipe))
    );
    assert!(m.files.iter().any(|f| f.path == DEBUG_NOTE_PATH));
}

/// `pack` parses the build record as strict I-JSON (the verifier's step-4 parse), so a record that is valid JSON but
/// not I-JSON is refused before any binding check, never only at the self-verify.
#[test]
fn build_record_is_parsed_as_strict_ijson() {
    let bin = elf();
    let good = serde_json::to_vec(&record(&bin, "release", &[], false)).unwrap();
    let raw = |rec: &[u8]| {
        let (sbom, inv) = (
            b"{\"bomFormat\":\"CycloneDX\"}".to_vec(),
            b"{\"blocks\":[]}".to_vec(),
        );
        dev_package_from_dist(
            &DistInputs {
                artifact: "nv-stxctl",
                binary: &bin,
                build_record: rec,
                sbom: &sbom,
                unsafe_inventory: &inv,
            },
            &opts(),
        )
    };
    // PRESERVE: the real record shape, including `native_sdk: null`
    assert!(String::from_utf8_lossy(&good).contains("\"native_sdk\":null"));
    assert!(raw(&good).is_ok());
    // DENY: a duplicate key and a float, each refused as a malformed record (noncharacters follow from parse_strict
    // itself, json.rs, once its noncharacter rule is on main)
    let text = String::from_utf8(good.clone()).unwrap();
    for bad in [
        text.replacen(
            "\"profile\":\"release\"",
            "\"profile\":\"release\",\"profile\":\"release\"",
            1,
        ),
        text.replacen("\"size_bytes\":", "\"size_bytes\":1.5,\"x\":", 1),
    ] {
        assert_ne!(bad, text, "the fixture edit applied");
        assert!(
            matches!(raw(bad.as_bytes()), Err(AssembleError::Record(m)) if m.contains("not I-JSON")),
            "{bad}"
        );
    }
}

fn precheck(d: ArtifactDigest, mode: AdmissionMode, max_bytes: usize) -> PrecheckPolicy<'static> {
    PrecheckPolicy {
        mode,
        trust: None,
        now_unix_s: None,
        expected_digest: Some(d),
        max_bytes: u64::try_from(max_bytes).unwrap(),
    }
}

fn development() -> AdmissionMode {
    AdmissionMode::Development {
        epoch: NonZeroU64::new(2).unwrap(),
    }
}

fn code(e: VerifyError) -> DepCode {
    match e {
        VerifyError::Rejected(r) => r.code,
        other => panic!("not a rejection: {other:?}"),
    }
}

/// SEAM-23 §3.16.3 (nv-stx3's C-PRE-1/2; nv-stx-59's condition 4): the console precheck runs the target-independent
/// steps and records 5-8 `NotEvaluated`, so an artifact a card on the wrong platform refuses at step 5 passes the
/// precheck, while `verify_stream` (here through `verify_slice`) still refuses it with today's code. The read is bounded
/// (condition 3), and production without a trust policy refuses an unsigned artifact as a card does.
#[test]
fn the_precheck_leaves_steps_5_to_8_to_the_card_and_verify_stream_still_refuses() {
    let bin = elf();
    let (nvx, digest, _) = pack(&bin, &record(&bin, "release", &[], false), &opts()).unwrap();
    // the card: an x86_64 node refuses the aarch64 artifact at step 5, as before
    let x86 = PlatformFacts {
        triple: "x86_64-unknown-linux-gnu".into(),
        ..fsp01()
    };
    let card = verify_slice(&nvx, &dev(&x86, digest)).unwrap_err();
    assert_eq!(code(card), DepCode::TargetMismatch);
    // the console: no target facts, so the same artifact passes with 5-8 not evaluated (never a pass); with no trust
    // policy the revocation and anti-rollback checks (12, 13) never ran either, so they are not evaluated too (the XO's
    // M2 of #1379: never a pass for an unrun step)
    let pc = verify_target_independent(
        nvx.as_slice(),
        &precheck(digest, development(), nvx.len()),
        &mut DiscardSink,
    )
    .unwrap();
    assert_eq!(pc.artifact_digest, digest);
    assert_eq!(pc.signature_status, SignatureStatus::NotRequiredDevelopment);
    let want: Vec<(u8, StepResult)> = (2..=14)
        .map(|n| {
            if (5..=8).contains(&n) || n == 12 || n == 13 {
                (n, StepResult::NotEvaluated)
            } else {
                (n, StepResult::Pass)
            }
        })
        .collect();
    assert_eq!(pc.steps, want);
    // bounded: one byte under the artifact's size is refused, never read past
    let short = verify_target_independent(
        nvx.as_slice(),
        &precheck(digest, development(), nvx.len() - 1),
        &mut DiscardSink,
    )
    .unwrap_err();
    assert_eq!(code(short), DepCode::ArtifactLayoutInvalid);
    // production with no trust policy: an unsigned artifact is refused (the console's CON_UNSIGNED_REJECTED basis)
    let prod = verify_target_independent(
        nvx.as_slice(),
        &precheck(digest, AdmissionMode::Production, nvx.len()),
        &mut DiscardSink,
    )
    .unwrap_err();
    assert_eq!(code(prod), DepCode::SignatureRequired);
}

/// nv-stx6's condition 4: when a step-8 refusal (the staging budget) and a later one (step 9, a source file) both
/// apply, `verify_stream` still answers the step-8 code; the precheck, which skips step 8, answers step 9's.
#[test]
fn a_step_8_refusal_still_wins_over_a_later_step() {
    let bin = elf();
    let (nvx, digest, _) = pack_with(
        &bin,
        &record(&bin, "release", &[], false),
        &opts(),
        &[("src/lib.rs", b"fn main() {}\n")],
    )
    .unwrap();
    let pf = fsp01();
    let mut p = dev(&pf, digest);
    p.staging_budget_bytes = 0;
    assert_eq!(
        code(verify_slice(&nvx, &p).unwrap_err()),
        DepCode::PresetUnfit
    );
    // with the budget, the card reaches step 9
    assert_eq!(
        code(verify_slice(&nvx, &dev(&pf, digest)).unwrap_err()),
        DepCode::SourceArtifactRejected
    );
    let pc = verify_target_independent(
        nvx.as_slice(),
        &precheck(digest, development(), nvx.len()),
        &mut DiscardSink,
    )
    .unwrap_err();
    assert_eq!(code(pc), DepCode::SourceArtifactRejected);
}
