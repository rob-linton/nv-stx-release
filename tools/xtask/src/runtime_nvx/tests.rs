//! `package-runtime --nvx` tests. The oracle of the release is the real verifier (`nv_stx_package::verify_slice`
//! through `provider_nvx::production_verify`) in production mode, on the card fixture's facts for the `arm64` pin and
//! the generic x86_64 fixture's for `amd64`, never a re-implementation. Signing and the `fixture`-class copy of the
//! pre-release policy are `package-provider`'s test helpers, so this producer is judged by the same harness as the
//! others. The oracle of the pins is `tikv-pd-METHOD.md` §1.1 and CP-019's `examples/tikv-pd-fit/verify.rs`, read as
//! text.
//!
//! Nothing is downloaded. The release tests take a small fixture ELF through [`assemble`], the test-only path past the
//! pinned-tarball check; the pin check is tested on its own (a wrong tarball, a wrong binary, a wrong machine), and the
//! extraction on a `.tar.gz` built here with `tar` from a fixture binary under a pin written for it.

use super::*;
use crate::provider_nvx::tests::{
    fixture_policy, ids, keys, now, opts, refusal, scratch, sign, tree, verdict,
};
use crate::provider_nvx::{platform_from_json, production_verify};
use nv_stx_package::dsse::b64_decode;
use nv_stx_package::manifest::{ArtifactKind, ExecutionClass};
use nv_stx_package::{DepCode, ProvenanceStatus, SignatureStatus, TrustPolicy, VerifyError};
use serde_json::Value;

/// The bluefield card facts (BF3 B3220, Ubuntu 24.04, glibc 2.39), the fixture the reference verifier also reads.
const CARD: &str = "schemas/formats/fixtures/artifact/platform-fixture.json";
const METHOD: &str = "tests/benchmarks/m0/tikv-pd-METHOD.md";
const FIT_VERIFY: &str = "providers/cp-019-tikv-metadata/examples/tikv-pd-fit/verify.rs";
/// The nv-stx revision the fixture releases claim (40 hex).
const REV40: &str = "8d2e9788b5a1c3d4e5f60718293a4b5c6d7e8f90";

/// A minimal ELF64 little-endian executable header for `machine`, then `tag` (step 5 reads `e_machine`, step 9 the
/// magic; no program header, so no interpreter and no dynamic section).
fn elf(machine: u16, tag: &str) -> Vec<u8> {
    let mut h = vec![0u8; 64];
    h[..4].copy_from_slice(b"\x7fELF");
    h[4] = 2;
    h[5] = 1;
    h[6] = 1;
    h[16..18].copy_from_slice(&2u16.to_le_bytes());
    h[18..20].copy_from_slice(&machine.to_le_bytes());
    h.extend_from_slice(format!("package-runtime fixture {tag}\n").as_bytes());
    h
}

/// The fixture `Source` the test-only path records (a tarball no test downloads).
fn source(rt: &Runtime, pin: &Pin) -> Source {
    Source {
        upstream_url: format!("{MIRROR}/{}", rt.tar_name(pin)),
        tarball_sha256: pin.tar_sha256.to_owned(),
        tarball_bytes: pin.tar_len,
    }
}

/// What the producer writes for `rt` on `pin` from the fixture `binary`: (unsigned `.nvx`, request, `.nvx` name).
fn produce(rt: &Runtime, pin: &Pin, binary: &[u8], tag: &str) -> (Vec<u8>, Value, String) {
    let out = scratch(&format!("runtime-{tag}"));
    let (template, files) =
        assemble(rt, pin, &source(rt, pin), binary, REV40, &ids(), &opts()).unwrap();
    let name = file_name(&template).unwrap();
    crate::core_nvx::write_unsigned(&out, &name, template, &files, &ids(), "package-runtime")
        .unwrap();
    let nvx = std::fs::read(out.join(&name)).unwrap();
    let req: Value =
        serde_json::from_slice(&std::fs::read(out.join("signing-request.json")).unwrap()).unwrap();
    let _ = std::fs::remove_dir_all(&out);
    (nvx, req, name)
}

/// Production verification on the platform fixture of `pin` (the card for `arm64`, the generic x86_64 host for
/// `amd64`), at trusted time inside the policy's window.
fn pin_verdict(
    pin: &Pin,
    blob: &[u8],
    trust: &TrustPolicy,
) -> Result<nv_stx_package::Verified, VerifyError> {
    if pin.arch == "amd64" {
        return verdict(blob, trust);
    }
    let pv: Value = serde_json::from_slice(&std::fs::read(tree(CARD)).unwrap()).unwrap();
    let (pf, budget) = platform_from_json(&pv).unwrap();
    production_verify(blob, trust, &pf, budget, now(), None).unwrap()
}

/// `n` with its digits in groups of three joined by `sep` (`421 225 932`, `421_225_932`).
fn grouped(n: u64, sep: &str) -> String {
    let s = n.to_string();
    let mut parts = Vec::new();
    let mut end = s.len();
    while end > 3 {
        parts.push(&s[end - 3..end]);
        end -= 3;
    }
    parts.push(&s[..end]);
    parts.reverse();
    parts.join(sep)
}

// ------------------------------------------------------------------------------------------------ the pins

/// The pins are the method's record and CP-019's verifier's, read from both files as text: every tarball's length and
/// SHA-256, every binary's SHA-256 and each tag commit; neither table can change alone. The table holds exactly TiKV
/// and PD, each on arm64 (the card) and amd64 (the D35 bed), and each runtime's unit is the shipped file.
#[test]
fn the_pins_are_the_method_values() {
    let method = std::fs::read_to_string(tree(METHOD)).unwrap();
    let fit = std::fs::read_to_string(tree(FIT_VERIFY)).unwrap();
    assert_eq!(RUNTIMES.map(|r| r.component), ["tikv", "pd"]);
    for rt in &RUNTIMES {
        assert_eq!(rt.tag, "v8.5.8");
        assert!(
            method.contains(rt.tag_commit),
            "{}: tag commit",
            rt.component
        );
        assert!(
            method.contains(&format!(
                "{MIRROR}/{}",
                rt.tar_name(rt.pin("arm64").unwrap())
            )),
            "{}: artifact URL",
            rt.component
        );
        assert_eq!(
            rt.pins.iter().map(|p| p.arch).collect::<Vec<_>>(),
            ["arm64", "amd64"]
        );
        for p in rt.pins {
            let what = format!("{} {}", rt.component, p.arch);
            assert!(
                method.contains(p.tar_sha256),
                "{what}: tarball sha256 in METHOD.md"
            );
            assert!(
                fit.contains(p.tar_sha256),
                "{what}: tarball sha256 in verify.rs"
            );
            assert!(
                method.contains(&format!("{} B", grouped(p.tar_len, " "))),
                "{what}: tarball length in METHOD.md"
            );
            assert!(
                fit.contains(&grouped(p.tar_len, "_")),
                "{what}: tarball length in verify.rs"
            );
            assert!(
                method.contains(p.binary_sha256),
                "{what}: binary sha256 in METHOD.md"
            );
            assert!(
                method.contains(&format!("GLIBC_{}", p.glibc_max)),
                "{what}: glibc_max"
            );
        }
        let (unit, text) = rt.unit;
        assert_eq!(
            text,
            std::fs::read(tree(&format!("packaging/meta/systemd/{unit}"))).unwrap()
        );
    }
    assert_eq!(grouped(62_306_832, " "), "62 306 832");
}

/// The rows are `nv-stx-helper`'s `ROLE_UNITS` rows (spelled out here: xtask may not link the agent, SEAM-01
/// INV-WS-56): the unit, the entrypoint below `bin/` and the kind and class every release of the row carries.
#[test]
fn the_rows_match_the_helper_role_units() {
    let rows: Vec<(&str, &str, &str)> = RUNTIMES
        .iter()
        .map(|r| (r.component, r.unit.0, r.binary))
        .collect();
    assert_eq!(
        rows,
        [
            ("tikv", "nv-stx-tikv.service", "tikv-server"),
            ("pd", "nv-stx-pd.service", "pd-server")
        ]
    );
    for rt in &RUNTIMES {
        let text = String::from_utf8(rt.unit.1.to_vec()).unwrap();
        let role = format!("metadata-{}", rt.component);
        assert!(
            text.lines().any(|l| l.starts_with(&format!(
                "ExecStart=/var/lib/nv-stx/roles/{role}/active/bin/{} ",
                rt.binary
            ))),
            "{}: the unit execs the release's entrypoint",
            rt.component
        );
    }
}

/// TPR first install: `assemble` packs, for TiKV and for PD, the shipped `packaging/meta` sysusers and tmpfiles fragments
/// byte for byte at the paths `nv-stx-helper`'s InstallRelease reads (`core_layout::RELEASE_ROLE_SYSUSERS` and
/// `RELEASE_ROLE_TMPFILES`, spelled out: xtask may not link the helper), each once and 0444, beside the unit and never at
/// the provider fragment path (`data/sysusers.d/nv-stx-provider.conf`), which the helper admits only in a provider
/// release.
#[test]
fn tpr_both_releases_pack_the_shipped_meta_fragments_at_the_helper_paths() {
    let sysusers = include_bytes!("../../../../packaging/meta/sysusers.d/nv-stx-tikv.conf");
    let tmpfiles = include_bytes!("../../../../packaging/meta/tmpfiles.d/nv-stx-meta.conf");
    for rt in &RUNTIMES {
        let pin = &rt.pins[0];
        let (_, files) = assemble(
            rt,
            pin,
            &source(rt, pin),
            &elf(pin.e_machine, rt.component),
            REV40,
            &ids(),
            &opts(),
        )
        .unwrap();
        for (path, shipped) in [
            ("share/sysusers.d/nv-stx-role.conf", &sysusers[..]),
            ("share/tmpfiles.d/nv-stx-role.conf", &tmpfiles[..]),
        ] {
            let hits: Vec<_> = files.iter().filter(|(p, ..)| p == path).collect();
            let [(_, mode, bytes)] = hits.as_slice() else {
                panic!("{}: {path} packed {} times", rt.component, hits.len());
            };
            assert_eq!(*mode, FileMode::ReadOnly, "{}: {path}", rt.component);
            assert_eq!(bytes.as_slice(), shipped, "{}: {path}", rt.component);
        }
        assert!(
            !files
                .iter()
                .any(|(p, ..)| p == "data/sysusers.d/nv-stx-provider.conf"),
            "{}: a provider fragment",
            rt.component
        );
        let unit = format!("units/{}", rt.unit.0);
        assert!(files.iter().any(|(p, ..)| *p == unit), "{}", rt.component);
    }
}

// ------------------------------------------------------------------------------------------------ ALLOW

/// ALLOW: for TiKV and PD, on each pinned platform, the release `assemble` writes from a fixture ELF of the pin's
/// machine, signed as `nvx-sign.py` signs it, is admitted in production as a `third-party-runtime` of class
/// `third-party-runtime`, with exactly the member's unit (the shipped file, bound by SHA-256), one entrypoint
/// `bin/<binary>` (0555, the fixture's bytes), no SEAM-01 build record, and the interim upstream build record listed
/// 0444, parsing, naming the upstream URL and tarball SHA-256 and binding the entrypoint's digest. DENY: the same
/// release unsigned is refused at step 10 (`DEP_SIGNATURE_REQUIRED`).
#[test]
fn allow_the_packed_tikv_and_pd_releases_are_admitted_in_production() {
    let k = keys();
    let (_, policy) = fixture_policy(&k);
    for rt in &RUNTIMES {
        for pin in rt.pins {
            let what = format!("{} {}", rt.component, pin.arch);
            let bin = elf(pin.e_machine, &what);
            let (unsigned, req, name) = produce(rt, pin, &bin, &what.replace(' ', "-"));
            assert_eq!(name, format!("{}_8.5.8_{}.nvx", rt.component, pin.arch));
            let signed = sign(&req, &unsigned, &k);
            let v = pin_verdict(pin, &signed, &policy)
                .unwrap_or_else(|e| panic!("{what}: refused: {e:?}"));
            assert_eq!(
                v.artifact_digest_text(),
                req["artifact_digest"].as_str().unwrap()
            );
            assert_eq!(v.signature_status, SignatureStatus::Verified, "{what}");
            assert_eq!(v.provenance_status, ProvenanceStatus::Verified, "{what}");
            let m = &v.manifest;
            assert_eq!(m.artifact_kind, ArtifactKind::ThirdPartyRuntime);
            assert_eq!(m.execution_class, ExecutionClass::ThirdPartyRuntime);
            assert_eq!(m.name, rt.component);
            assert_eq!(m.target.triple, pin.triple);
            // the member's unit, exactly one, bound to the shipped file
            let (unit, text) = rt.unit;
            assert_eq!(m.units.len(), 1, "{what}");
            assert_eq!(m.units[0].unit, unit);
            assert_eq!(m.units[0].sha256, sha256_hex(text));
            // one entrypoint, the fixture binary byte for byte
            let ep = format!("bin/{}", rt.binary);
            assert_eq!(m.entrypoints.len(), 1);
            assert_eq!(m.entrypoints[0].path, ep);
            let listed = |p: &str| m.files.iter().find(|f| f.path == p).unwrap();
            assert_eq!(listed(&ep).sha256, sha256_hex(&bin));
            assert_eq!(listed(&ep).mode, FileMode::Executable);
            // TPR first install: the members' account and directory fragments, 0444, the shipped files byte for byte
            for (path, shipped) in [
                (
                    "share/sysusers.d/nv-stx-role.conf",
                    &include_bytes!("../../../../packaging/meta/sysusers.d/nv-stx-tikv.conf")[..],
                ),
                (
                    "share/tmpfiles.d/nv-stx-role.conf",
                    &include_bytes!("../../../../packaging/meta/tmpfiles.d/nv-stx-meta.conf")[..],
                ),
            ] {
                assert_eq!(listed(path).mode, FileMode::ReadOnly, "{what}: {path}");
                assert_eq!(listed(path).sha256, sha256_hex(shipped), "{what}: {path}");
            }
            // OD-DEP-30: no SEAM-01 record, and the interim record bound to the entrypoint
            assert!(m.build.records.is_empty() && m.build.toolchain_rustc.is_none());
            assert_eq!(m.build.source_revision, REV40);
            assert_eq!(m.build.source_tree_sha256, pin.tar_sha256);
            let rec_entry = listed(UPSTREAM_BUILD_PATH);
            assert_eq!(rec_entry.mode, FileMode::ReadOnly);
            assert_eq!(m.build.lockfile_sha256, rec_entry.sha256);
            let rec_bytes = upstream_record(rt, &source(rt, pin), &bin).unwrap();
            assert_eq!(sha256_hex(&rec_bytes), rec_entry.sha256);
            let rec = UpstreamBuild::parse(&rec_bytes).unwrap();
            assert_eq!(rec.binary_sha256, sha256_hex(&bin));
            assert_eq!(
                rec.upstream_url,
                format!(
                    "https://tiup-mirrors.pingcap.com/{}-v8.5.8-linux-{}.tar.gz",
                    rt.component, pin.arch
                )
            );
            assert_eq!(rec.tarball_sha256, pin.tar_sha256);
            rec.bind(m).unwrap();
            assert!(m.extension.is_none() && m.privileges.is_empty());
            assert!(!m.development_only);
            // the provenance names the packed revision
            let p: Value =
                serde_json::from_slice(&b64_decode(req["provenance"].as_str().unwrap()).unwrap())
                    .unwrap();
            assert_eq!(
                p["predicate"]["buildDefinition"]["externalParameters"]["source_revision"],
                REV40
            );
            let (code, detail) = refusal(pin_verdict(pin, &unsigned, &policy));
            assert_eq!(code, DepCode::SignatureRequired, "{what}: {detail}");
        }
    }
}

// ------------------------------------------------------------------------------------------------ the pin check

/// DENY: a tarball that is not the pinned one is refused before anything is extracted: one of the pinned length with
/// other bytes (the SHA-256 refuses it) and a shorter one (the length refuses it). The file is sparse, never
/// downloaded. PRESERVE: the refusal names the pinned value.
#[test]
fn deny_the_pin_check_refuses_a_wrong_tarball() {
    let rt = runtime("pd").unwrap();
    let pin = rt.pin("arm64").unwrap();
    let dir = scratch("runtime-pin");
    let tar = dir.join(rt.tar_name(pin));
    let f = std::fs::File::create(&tar).unwrap();
    f.set_len(pin.tar_len).unwrap();
    drop(f);
    let e = check_tarball(pin, &tar).unwrap_err();
    assert!(e.contains(pin.tar_sha256), "{e}");
    let x = dir.join("x");
    let refused = binary_from_tarball(rt, pin, &tar, &x).unwrap_err();
    assert!(refused.has("nothing was extracted"), "{:?}", refused.errors);
    assert!(!x.exists(), "a scratch directory was made");
    std::fs::write(&tar, b"short").unwrap();
    let e = check_tarball(pin, &tar).unwrap_err();
    assert!(e.contains("the pinned tarball 62306832 bytes"), "{e}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// DENY: an extracted binary whose SHA-256 is not the pin's, or whose machine is not the pin's, is refused; PRESERVE:
/// the machine check alone passes a binary of the pin's machine.
#[test]
fn deny_a_binary_other_than_the_pinned_one() {
    let rt = runtime("tikv").unwrap();
    let arm = rt.pin("arm64").unwrap();
    let bin = elf(arm.e_machine, "not the pinned tikv-server");
    let f = check_binary(rt, arm, &bin);
    assert!(f.has(arm.binary_sha256), "{:?}", f.errors);
    assert!(check_elf(rt, arm, &bin).ok());
    let x86 = elf(62, "x86");
    assert!(!check_elf(rt, arm, &x86).ok());
    assert!(!check_elf(rt, arm, b"#!/bin/sh\n").ok());
}

/// ALLOW (offline extraction): a `.tar.gz` built here holding a fixture `tikv-server`, under a pin written for it
/// (its length and SHA-256, the binary's SHA-256), yields that binary byte for byte and the `Source` the record names,
/// and leaves no scratch directory. DENY: the same tarball under a pin whose binary SHA-256 differs, and a tarball
/// without the binary, are refused.
#[test]
fn allow_offline_extraction_from_a_supplied_tarball() {
    let rt = runtime("tikv").unwrap();
    let dir = scratch("runtime-tar");
    let src = dir.join("src");
    std::fs::create_dir_all(&src).unwrap();
    let bin = elf(183, "extracted");
    std::fs::write(src.join("tikv-server"), &bin).unwrap();
    std::fs::write(src.join("tikv-ctl"), b"another binary").unwrap();
    let make = |name: &str, members: &[&str]| -> PathBuf {
        let tar = dir.join(name);
        let ok = Command::new("tar")
            .arg("-czf")
            .arg(&tar)
            .arg("-C")
            .arg(&src)
            .args(members)
            .status()
            .unwrap()
            .success();
        assert!(ok, "harness: tar -czf failed (NO DATA)");
        tar
    };
    let tar = make("fixture.tar.gz", &["tikv-server", "tikv-ctl"]);
    let tar_bytes = std::fs::read(&tar).unwrap();
    let leak = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
    let pin = Pin {
        tar_len: tar_bytes.len() as u64,
        tar_sha256: leak(sha256_hex(&tar_bytes)),
        binary_sha256: leak(sha256_hex(&bin)),
        ..*rt.pin("arm64").unwrap()
    };
    let x = dir.join("x");
    let (s, got) = binary_from_tarball(rt, &pin, &tar, &x)
        .unwrap_or_else(|f| panic!("refused: {:?}", f.errors));
    assert_eq!(got, bin);
    assert_eq!(s.tarball_sha256, pin.tar_sha256);
    assert_eq!(s.tarball_bytes, pin.tar_len);
    assert_eq!(
        s.upstream_url,
        "https://tiup-mirrors.pingcap.com/tikv-v8.5.8-linux-arm64.tar.gz"
    );
    assert!(!x.exists(), "the scratch directory was left");
    // DENY: the pinned binary digest is another one
    let other = Pin {
        binary_sha256: leak("ab".repeat(32)),
        ..pin
    };
    let f = binary_from_tarball(rt, &other, &tar, &x).unwrap_err();
    assert!(f.has("the pinned binary"), "{:?}", f.errors);
    // DENY: the tarball does not hold the binary
    let no_bin = make("nobin.tar.gz", &["tikv-ctl"]);
    let nb = std::fs::read(&no_bin).unwrap();
    let pin_nb = Pin {
        tar_len: nb.len() as u64,
        tar_sha256: leak(sha256_hex(&nb)),
        ..pin
    };
    let f = binary_from_tarball(rt, &pin_nb, &no_bin, &x).unwrap_err();
    assert!(!f.ok(), "a tarball without tikv-server passed");
    assert!(!x.exists(), "the scratch directory was left");
    let _ = std::fs::remove_dir_all(&dir);
}
