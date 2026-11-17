//! S4.13 slice 2 (R-S413-2b conditions 1-4; R-S413-2a; R34): `admitted_native::resolve` over a REAL signed
//! `nvidia-shim` native-dependency `.nvx`, built with `ArtifactWriter`, verified in production against a fixture trust
//! policy (the `writer_roundtrip.rs` pattern), recorded as the agent records it, and laid out as the helper installs
//! it. The shim bytes are arbitrary: nothing is loaded.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_config::admitted_native::{SHIM_LIBRARY, SHIM_NAME, Sha256Text, Signature, VENDOR_PINS};
use nv_stx_config::staged_artifact::StagedState;
use nv_stx_package::SignatureStatus;
use nv_stx_package::admitted_native::{Refusal, resolve};
use nv_stx_package::sha256;
use nv_stx_types::ArtifactKind;

mod shim_fixture;
use shim_fixture::*;

/// ALLOW (R-S413-2b conditions 1, 3; R-S413-2a): a signed shim release verified in production resolves to its
/// library's canonical path in the release directory, signature `signed` from the record, and both digests from the
/// signed manifest (equal to the bytes' own SHA-256, an independent oracle).
#[test]
fn s413_a_signed_shim_release_resolves() {
    let k = keys();
    let blob = build(manifest(SHIM_NAME, "native-dependency"), &FILES, Some(&k));
    let v = verify(&blob, Some(&policy(&k)));
    assert_eq!(v.signature_status, SignatureStatus::Verified);
    let t = tmp("signed");
    let dir = install(&t.0, &v, &FILES);
    let rec = record(&v);
    let got = resolve(&rec, &v.manifest_bytes, &t.0).unwrap();
    assert_eq!(
        got.path,
        dir.join(SHIM_LIBRARY).to_str().unwrap(),
        "the canonical installed path"
    );
    assert_eq!(got.sha256, Sha256Text(sha256(SHIM)));
    assert_eq!(got.vendor_pins_digest, Sha256Text(sha256(PINS)));
    assert_eq!(got.signature, Signature::Signed);
}

/// ALLOW: the same release admitted unsigned in a development epoch resolves as `unsigned_development` (whether a
/// node may use it is the consumer's mode check).
#[test]
fn s413_a_development_shim_release_resolves_unsigned() {
    let blob = build(manifest(SHIM_NAME, "native-dependency"), &FILES, None);
    let v = verify(&blob, None);
    assert_eq!(v.signature_status, SignatureStatus::NotRequiredDevelopment);
    let t = tmp("dev");
    install(&t.0, &v, &FILES);
    let got = resolve(&record(&v), &v.manifest_bytes, &t.0).unwrap();
    assert_eq!(got.signature, Signature::UnsignedDevelopment);
}

/// DENY: a release of another kind or name, a removed record, a manifest that is not the record's, a release whose
/// manifest lists no vendor-pins file (R-S413-2a) or no library, and the record's signature is the one used (a
/// verified record with an unsigned manifest claim does not exist: the status comes from the record alone).
#[test]
fn s413_resolve_refuses_kind_name_removal_and_missing_files() {
    let t = tmp("deny-facts");
    // another kind: a provider named nvidia-shim
    let blob = build(manifest(SHIM_NAME, "native-dependency"), &FILES, None);
    let v = verify(&blob, None);
    install(&t.0, &v, &FILES);
    let mut rec = record(&v);
    rec.kind = ArtifactKind::Provider;
    assert_eq!(resolve(&rec, &v.manifest_bytes, &t.0), Err(Refusal::Kind));
    // another name
    let blob = build(manifest("libzstd", "native-dependency"), &FILES, None);
    let other = verify(&blob, None);
    install(&t.0, &other, &FILES);
    assert_eq!(
        resolve(&record(&other), &other.manifest_bytes, &t.0),
        Err(Refusal::Name)
    );
    // a removed record
    let mut rec = record(&v);
    rec.staged_state = StagedState::Removed;
    assert_eq!(
        resolve(&rec, &v.manifest_bytes, &t.0),
        Err(Refusal::Removed)
    );
    // a manifest that is not the record's
    assert_eq!(
        resolve(&record(&v), &other.manifest_bytes, &t.0),
        Err(Refusal::ManifestDigest)
    );
    // no vendor-pins file listed
    let blob = build(
        manifest(SHIM_NAME, "native-dependency"),
        &[(SHIM_LIBRARY, SHIM)],
        None,
    );
    let no_pins = verify(&blob, None);
    let t2 = tmp("deny-pins");
    install(&t2.0, &no_pins, &[(SHIM_LIBRARY, SHIM)]);
    assert_eq!(
        resolve(&record(&no_pins), &no_pins.manifest_bytes, &t2.0),
        Err(Refusal::MissingVendorPins)
    );
    // no library listed
    let blob = build(
        manifest(SHIM_NAME, "native-dependency"),
        &[(VENDOR_PINS, PINS)],
        None,
    );
    let no_lib = verify(&blob, None);
    let t3 = tmp("deny-lib");
    install(&t3.0, &no_lib, &[(VENDOR_PINS, PINS)]);
    assert_eq!(
        resolve(&record(&no_lib), &no_lib.manifest_bytes, &t3.0),
        Err(Refusal::MissingLibrary)
    );
}

/// DENY (R-S413-2b condition 3): a release that is not installed, a release directory that is a symlink, a library
/// directory that is a symlink to outside the release, and a library that is a symlink or not a regular file.
#[test]
fn s413_resolve_refuses_an_escape_or_a_missing_install() {
    let blob = build(manifest(SHIM_NAME, "native-dependency"), &FILES, None);
    let v = verify(&blob, None);
    let rec = record(&v);
    let rid = v.manifest.release_id.clone();
    // not installed
    let t = tmp("absent");
    assert_eq!(
        resolve(&rec, &v.manifest_bytes, &t.0),
        Err(Refusal::NotInstalled)
    );
    // the release directory is a symlink to a copy elsewhere
    let t = tmp("dir-link");
    let elsewhere = t.0.join("elsewhere");
    for (p, b) in FILES {
        std::fs::create_dir_all(elsewhere.join(p).parent().unwrap()).unwrap();
        std::fs::write(elsewhere.join(p), b).unwrap();
    }
    std::fs::create_dir_all(t.0.join("root").join(SHIM_NAME)).unwrap();
    std::os::unix::fs::symlink(&elsewhere, t.0.join("root").join(SHIM_NAME).join(&rid)).unwrap();
    assert_eq!(
        resolve(&rec, &v.manifest_bytes, &t.0.join("root")),
        Err(Refusal::Escape)
    );
    // lib/ is a symlink out of the release directory
    let t = tmp("lib-link");
    let dir = t.0.join(SHIM_NAME).join(&rid);
    std::fs::create_dir_all(dir.join("share/nvidia-shim")).unwrap();
    std::fs::write(dir.join(VENDOR_PINS), PINS).unwrap();
    let outside = t.0.join("outside-lib");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("libnvstx_nvidia_shim.so.1"), SHIM).unwrap();
    std::os::unix::fs::symlink(&outside, dir.join("lib")).unwrap();
    assert_eq!(resolve(&rec, &v.manifest_bytes, &t.0), Err(Refusal::Escape));
    // the library itself is a symlink (to a file inside the release)
    let t = tmp("so-link");
    let dir = install(&t.0, &v, &[(VENDOR_PINS, PINS)]);
    std::fs::create_dir_all(dir.join("lib")).unwrap();
    std::fs::write(dir.join("share/real.so"), SHIM).unwrap();
    std::os::unix::fs::symlink(dir.join("share/real.so"), dir.join(SHIM_LIBRARY)).unwrap();
    assert_eq!(resolve(&rec, &v.manifest_bytes, &t.0), Err(Refusal::Escape));
    // the library is a directory
    let t = tmp("so-dir");
    let dir = install(&t.0, &v, &[(VENDOR_PINS, PINS)]);
    std::fs::create_dir_all(dir.join(SHIM_LIBRARY)).unwrap();
    assert_eq!(
        resolve(&rec, &v.manifest_bytes, &t.0),
        Err(Refusal::NotRegular)
    );
}
