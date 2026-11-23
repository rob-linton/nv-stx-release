//! `package-profile` tests. The pins are real core and role releases, produced by `package-core --nvx`'s and
//! `package-service --nvx`'s own assembly and request writer from the `package-provider` dist fixture. The oracles are
//! independent of the code under test: each pin's expected digest is `nv_stx_package::artifact_digest` over the
//! `manifest.json` entry cut out of the pin's file by its ustar header (container §3), cross-checked against the pin's
//! own signing request; the profile manifest is judged by the package crate's `validate_schema` and
//! `validate_references`, and the signed profile by the production verifier (`provider_nvx::production_verify`).

use super::*;
use crate::core_nvx::write_unsigned;
use crate::package_core::DistOutput;
use crate::provider_nvx::production_verify;
use crate::provider_nvx::tests::{
    dist_with, fixture_policy, ids, inventory, keys, now, opts, platform, scratch, sign,
};
use crate::service_nvx::{Role, role};
use nv_stx_package::dsse::b64_decode;
use nv_stx_package::{DepCode, SignatureStatus, artifact_digest};
use serde_json::Value;

/// A management-service role row for the test (no `package-service` row ships one yet; the packaging code is the
/// same `service_nvx::assemble`).
const MGMT: Role = Role {
    name: "verifier",
    host: None,
    package: "nv-stx-verifier",
    kind: "management-service",
    class: "management-service",
    unit: Some((
        "nv-stx-verifier.service",
        b"[Unit]\nDescription=test management-service unit\n",
    )),
    launcher: None,
    worker_ctl: None,
    role_files: &[],
    sysusers: None,
    tmpfiles: None,
};

/// One pin the test wrote: its file, unsigned bytes and signing request.
struct Written {
    path: PathBuf,
    bytes: Vec<u8>,
    req: Value,
}

/// Writes the release `t` + `files` into its own subdirectory of `dir` (each has its own `signing-request.json`).
fn write(dir: &Path, tag: &str, t: ArtifactManifest, files: &[PackFile]) -> Written {
    let sub = dir.join(tag);
    std::fs::create_dir_all(&sub).unwrap();
    let name = file_name(&t).unwrap();
    write_unsigned(&sub, &name, t, files, &ids(), "test").unwrap();
    let path = sub.join(&name);
    Written {
        bytes: std::fs::read(&path).unwrap(),
        req: serde_json::from_slice(&std::fs::read(sub.join("signing-request.json")).unwrap())
            .unwrap(),
        path,
    }
}

fn dist(
    pkg: &str,
    bin: &str,
    edit: impl FnOnce(&mut nv_stx_build::record::BuildRecord),
) -> DistOutput {
    dist_with((pkg, bin), inventory(bin, json!([]), json!([])), edit).dist
}

/// A role release of `r`, its build record edited by `edit`.
fn role_pin(
    dir: &Path,
    tag: &str,
    r: &Role,
    edit: impl FnOnce(&mut nv_stx_build::record::BuildRecord),
) -> Written {
    let d = dist(r.package, r.package, edit);
    let (t, files) = crate::service_nvx::assemble(r, &d, None, None, &ids(), &opts()).unwrap();
    write(dir, tag, t, &files)
}

/// The core release, as `package-core --nvx` assembles it from three dists.
fn core_pin(dir: &Path) -> Written {
    let d = [
        dist("nv-stx-agent", "nv-stx-agent", |_| {}),
        dist("nv-stx-agent", "nv-stx-helper", |_| {}),
        dist("nv-stxctl", "nv-stxctl", |_| {}),
    ];
    let deb = b"!<arch>\ntest core deb".to_vec();
    let (t, files) = crate::core_nvx::assemble(
        &d,
        "nv-stx-core_0.1.0_amd64.deb",
        &deb,
        &ids(),
        &opts(),
        false,
    )
    .unwrap();
    write(dir, "core", t, &files)
}

/// The `manifest.json` entry of the `.nvx` bytes `b`, cut out by its ustar header: the second entry, after the
/// one-block `nvx-layout` entry (container §3). Independent of the package crate's reader and of the code under test.
fn manifest_entry(b: &[u8]) -> Vec<u8> {
    let h = &b[1024..1536];
    assert_eq!(
        &h[..14],
        b"manifest.json\0",
        "the second entry is manifest.json"
    );
    let size = std::str::from_utf8(&h[124..136])
        .unwrap()
        .trim_matches(|c: char| c == '\0' || c == ' ');
    let size = usize::from_str_radix(size, 8).unwrap();
    b[1536..1536 + size].to_vec()
}

/// The pin's digest by the independent oracle, cross-checked against its signing request.
fn expected_digest(w: &Written) -> String {
    let mbytes = manifest_entry(&w.bytes);
    assert_eq!(
        mbytes,
        b64_decode(w.req["manifest"].as_str().unwrap()).unwrap(),
        "the file's manifest entry is the request's manifest"
    );
    let d = artifact_digest(&mbytes).to_string();
    assert_eq!(d, w.req["artifact_digest"].as_str().unwrap());
    d
}

fn nvx() -> NvxOpts {
    NvxOpts {
        memory_bytes: 0,
        cpu_milli: 0,
        ..opts()
    }
}

fn spec() -> ProfileSpec {
    ProfileSpec {
        name: None,
        version: None,
    }
}

/// Runs `package-profile` over `pins` into `dir/out`.
fn produce(dir: &Path, pins: &[&Path], spec: ProfileSpec) -> Result<bool> {
    run(&Opts {
        pins: pins.iter().map(|p| p.to_path_buf()).collect(),
        out: dir.join("out"),
        spec,
        nvx: nvx(),
    })
}

/// The four kinds an offline bundle carries beside the profile: core, kms-service (signed, as a released pin is),
/// data-service and management-service.
fn four(dir: &Path) -> [Written; 4] {
    let core = core_pin(dir);
    let mut kms = role_pin(dir, "kms", role("kms").unwrap(), |_| {});
    let signed = sign(&kms.req, &kms.bytes, &keys());
    std::fs::write(&kms.path, &signed).unwrap();
    kms.bytes = signed;
    let storage = role_pin(dir, "storage", role("storage").unwrap(), |_| {});
    let mgmt = role_pin(dir, "mgmt", &MGMT, |_| {});
    [core, kms, storage, mgmt]
}

/// ALLOW: a profile pinning core, kms-service (a signed pin), data-service and management-service releases. Its
/// `dependencies[]` are the pins' (name, kind, digest) in `--pin` order, each digest the independent oracle's; the
/// manifest passes the package crate's schema and reference validation; it is a configless `profile` with no
/// entrypoint, unit, record, privilege or resource, on the pins' target and build. Signed as `nvx-sign.py` signs, the
/// production verifier admits it on the generic x86_64 platform when every pin is installed. DENY (the card's half):
/// the same signed profile with one pin not installed is `DEP_DEPENDENCY_MISSING`.
#[test]
fn the_profile_pins_core_and_every_role_kind_by_digest_in_order() {
    let dir = scratch("profile-allow");
    let pins = four(&dir);
    let paths: Vec<&Path> = pins.iter().map(|w| w.path.as_path()).collect();
    assert!(produce(&dir, &paths, spec()).unwrap());
    let out = dir.join("out");
    let req: Value =
        serde_json::from_slice(&std::fs::read(out.join("signing-request.json")).unwrap()).unwrap();
    assert_eq!(req["artifact"], "nv-stx-profile_0.1.0_amd64.nvx");
    let unsigned = std::fs::read(out.join("nv-stx-profile_0.1.0_amd64.nvx")).unwrap();
    let mbytes = manifest_entry(&unsigned);
    assert_eq!(
        req["artifact_digest"],
        artifact_digest(&mbytes).to_string().as_str()
    );
    let m: ArtifactManifest = serde_json::from_slice(&mbytes).unwrap();
    m.validate_schema().unwrap();
    m.validate_references().unwrap();

    let want: Vec<(String, String, String)> = pins
        .iter()
        .map(|w| {
            let pm: Value = serde_json::from_slice(&manifest_entry(&w.bytes)).unwrap();
            (
                pm["name"].as_str().unwrap().to_owned(),
                pm["artifact_kind"].as_str().unwrap().to_owned(),
                expected_digest(w),
            )
        })
        .collect();
    assert_eq!(
        want.iter().map(|w| w.1.as_str()).collect::<Vec<_>>(),
        ["core", "kms-service", "data-service", "management-service"]
    );
    let got: Vec<(String, String, String)> = m
        .dependencies
        .iter()
        .map(|d| {
            (
                d.name.clone(),
                d.artifact_kind.to_string(),
                d.artifact_digest.clone(),
            )
        })
        .collect();
    assert_eq!(got, want);

    let v: Value = serde_json::from_slice(&mbytes).unwrap();
    assert_eq!(
        (&v["artifact_kind"], &v["execution_class"]),
        (&json!("profile"), &json!("profile"))
    );
    assert_eq!(v["target"]["triple"], "x86_64-unknown-linux-gnu");
    assert_eq!(v["target"]["deployment_profile"], "generic-host");
    assert!(m.entrypoints.is_empty() && m.units.is_empty() && m.build.records.is_empty());
    assert!(m.privileges.is_empty() && m.extension.is_none());
    assert_eq!(v["resources"]["memory_bytes"], 0);
    assert_eq!(v["development_only"], false);
    assert_eq!(m.config.descriptor_path, CONFIG_PATH);
    let files: Vec<&str> = m.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(files, [CONFIG_PATH, "share/sbom.nv-stx-profile.cdx.json"]);
    let core_m: Value = serde_json::from_slice(&manifest_entry(&pins[0].bytes)).unwrap();
    for k in [
        "source_revision",
        "source_tree_sha256",
        "lockfile_sha256",
        "toolchain_rustc",
    ] {
        assert_eq!(v["build"][k], core_m["build"][k], "{k}");
    }

    let k = keys();
    let (_, policy) = fixture_policy(&k);
    let signed = sign(&req, &unsigned, &k);
    let (mut pf, budget) = platform();
    pf.installed_dependencies = want.iter().map(|w| w.2.parse().unwrap()).collect();
    let verdict = production_verify(&signed, &policy, &pf, budget, now(), None)
        .unwrap()
        .unwrap_or_else(|e| panic!("the signed profile is refused: {e}"));
    assert_eq!(verdict.manifest.artifact_kind, ArtifactKind::Profile);
    assert_eq!(verdict.signature_status, SignatureStatus::Verified);
    pf.installed_dependencies.pop();
    let e = production_verify(&signed, &policy, &pf, budget, now(), None)
        .unwrap()
        .expect_err("a profile whose pin is not installed");
    let r = e.rejection().unwrap();
    assert_eq!(r.code, DepCode::DependencyMissing, "{}", r.detail);
    let _ = std::fs::remove_dir_all(&dir);
}

/// DENY: `run`'s error for `pins`, and the output directory never created.
fn refused(dir: &Path, pins: &[&Path]) -> String {
    let e = produce(dir, pins, spec()).expect_err("a refusal");
    assert!(!dir.join("out").exists(), "nothing is written: {e:#}");
    format!("{e:#}")
}

/// DENY: zero pins, an unreadable pin (missing, and not a container), a pin that is a profile, a duplicate pin (one
/// digest; one name and kind under two digests), mixed targets and mixed builds are each refused with a message naming
/// the cause, before anything is written. PRESERVE: two versions are taken once `--version` names the profile's.
#[test]
fn every_bad_pin_set_is_refused_before_anything_is_written() {
    let dir = scratch("profile-deny");
    let [core, kms, storage, _] = four(&dir);

    assert!(refused(&dir, &[]).contains("no --pin"));

    let missing = dir.join("missing.nvx");
    let e = refused(&dir, &[&core.path, &missing]);
    assert!(
        e.contains("cannot read pin") && e.contains("missing.nvx"),
        "{e}"
    );
    let junk = dir.join("junk.nvx");
    std::fs::write(&junk, b"not an nvx container").unwrap();
    let e = refused(&dir, &[&junk]);
    assert!(
        e.contains("junk.nvx") && e.contains("not a valid .nvx"),
        "{e}"
    );

    // a profile as a pin: the one this command writes
    let pdir = dir.join("profile");
    std::fs::create_dir_all(&pdir).unwrap();
    assert!(produce(&pdir, &[&core.path], spec()).unwrap());
    let profile = pdir.join("out/nv-stx-profile_0.1.0_amd64.nvx");
    let e = refused(&dir, &[&core.path, &profile]);
    assert!(e.contains("itself a profile"), "{e}");

    let e = refused(&dir, &[&kms.path, &storage.path, &kms.path]);
    assert!(
        e.contains("duplicate pin") && e.contains("one digest"),
        "{e}"
    );
    let kms2 = role_pin(&dir, "kms2", role("kms").unwrap(), |r| {
        r.version = "0.1.1".into();
    });
    assert_ne!(expected_digest(&kms2), expected_digest(&kms));
    let e = refused(&dir, &[&kms.path, &kms2.path]);
    assert!(
        e.contains("duplicate pin") && e.contains("nv-stx-kms (kms-service)"),
        "{e}"
    );

    let bf = role_pin(&dir, "bf", role("storage").unwrap(), |r| {
        r.target = "aarch64-unknown-linux-gnu".into();
        r.deployment_profile = Some("bluefield".into());
    });
    let e = refused(&dir, &[&core.path, &bf.path]);
    assert!(
        e.contains("mixed targets")
            && e.contains("generic-host/x86_64-unknown-linux-gnu")
            && e.contains("bluefield/aarch64-unknown-linux-gnu"),
        "{e}"
    );

    let other = role_pin(&dir, "other", role("storage").unwrap(), |r| {
        r.lockfile_sha256 = "33".repeat(32);
    });
    let e = refused(&dir, &[&core.path, &other.path]);
    assert!(e.contains("mixed builds"), "{e}");

    // two versions: refused without --version, taken with it
    let e = refused(&dir, &[&core.path, &kms2.path]);
    assert!(
        e.contains("different versions") && e.contains("--version"),
        "{e}"
    );
    let pv = dir.join("pv");
    std::fs::create_dir_all(&pv).unwrap();
    let named = ProfileSpec {
        name: Some("fleet-a".into()),
        version: Some("2.0.0".into()),
    };
    assert!(produce(&pv, &[&core.path, &kms2.path], named).unwrap());
    assert!(pv.join("out/fleet-a_2.0.0_amd64.nvx").exists());
    let _ = std::fs::remove_dir_all(&dir);
}
