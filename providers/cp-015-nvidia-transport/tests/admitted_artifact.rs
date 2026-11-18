//! S4.13 slice 2: CP-015 `discovery::admitted_artifact`, the one `AdmittedArtifact` constructor on the activation
//! path (R-S413-2b conditions 1-8; R34 (3)). The chain is real: a signed `nvidia-shim` native-dependency `.nvx`
//! (ArtifactWriter, fixture keys), verified in production, recorded as the agent records it, laid out as the helper
//! installs it, resolved by `nv_stx_package::admitted_native::resolve`, written and read back as the
//! `nv-stx.admitted-native.v1` document, then admitted here. Nothing is loaded: every check runs before a load, and
//! the shim bytes are arbitrary.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

#[path = "../../../crates/nv-stx-package/tests/shim_fixture/mod.rs"]
mod shim_fixture;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use nv_stx_config::admitted_native::{
    self as an, AdmittedNative, SHIM_LIBRARY, SHIM_NAME, Sha256Text, Signature,
};
use nv_stx_cp_015_nvidia_transport::discovery::{
    DEFAULT_DEVICES, NodeMode, Refusal, SignatureState, admitted_artifact, shim_source,
};
use nv_stx_package::admitted_native::resolve;
use nv_stx_package::sha256;
use shim_fixture::*;

/// The document the agent writes for an installed shim release under `root` (`<root>/nvidia-shim/<rid>/...`): signed
/// when `signed`, else verified in a development epoch; through its bytes, as storage reads it.
fn document(root: &Path, signed: bool) -> AdmittedNative {
    let k = keys();
    let blob = build(
        manifest(SHIM_NAME, "native-dependency"),
        &FILES,
        signed.then_some(&k),
    );
    let t = policy(&k);
    let v = verify(&blob, signed.then_some(&t));
    install(root, &v, &FILES);
    let shim = resolve(&record(&v), &v.manifest_bytes, root).expect("resolved");
    let doc = AdmittedNative::new(Sha256Text(v.artifact_digest.0), 1, shim);
    an::parse(&doc.encode().unwrap()).unwrap()
}

fn shim_root(t: &Tmp) -> PathBuf {
    t.0.join(SHIM_NAME)
}

/// ALLOW (R-S413-2b conditions 1, 3, 4; R-S413-2a): a signed shim release is admitted in production as `Signed`, at
/// its canonical installed path, with the bytes' own SHA-256 and the vendor-pins file's (independent oracles: the
/// fixture bytes), and its discovery source carries the default allowlist.
#[test]
fn s413_a_signed_shim_is_admitted_in_production() {
    let t = tmp("cp015-signed");
    let doc = document(&t.0, true);
    assert_eq!(doc.native_shim.signature, Signature::Signed);
    let a = admitted_artifact(&doc, NodeMode::Production, &shim_root(&t)).unwrap();
    assert_eq!(a.signature, SignatureState::Signed);
    assert_eq!(a.sha256, sha256(SHIM));
    assert_eq!(a.vendor_pins_digest, sha256(PINS));
    assert_eq!(a.path, PathBuf::from(&doc.native_shim.path));
    assert!(a.path.ends_with(SHIM_LIBRARY));
    let src = shim_source(a);
    assert_eq!(src.devices, DEFAULT_DEVICES.map(String::from).to_vec());
    // a signed shim is admitted in development mode too
    assert!(admitted_artifact(&doc, NodeMode::Development, &shim_root(&t)).is_ok());
}

/// ALLOW and DENY (R-S413-2b conditions 2, 4, 7): a development (unsigned) release is admitted only on a node in
/// development mode; in production nothing is built.
#[test]
fn s413_an_unsigned_shim_is_admitted_only_in_development() {
    let t = tmp("cp015-dev");
    let doc = document(&t.0, false);
    assert_eq!(doc.native_shim.signature, Signature::UnsignedDevelopment);
    let a = admitted_artifact(&doc, NodeMode::Development, &shim_root(&t)).unwrap();
    assert_eq!(a.signature, SignatureState::UnsignedDevelopment);
    assert_eq!(
        admitted_artifact(&doc, NodeMode::Production, &shim_root(&t)),
        Err(Refusal::UnsignedInProduction)
    );
}

/// DENY (R-S413-2b condition 4; R34 (3)): a tampered library (other bytes, same path) is refused before any load,
/// and so is a group- or world-writable one.
#[test]
fn s413_a_tampered_or_writable_shim_is_refused() {
    let t = tmp("cp015-tamper");
    let doc = document(&t.0, true);
    let so = PathBuf::from(&doc.native_shim.path);
    let mut bytes = SHIM.to_vec();
    bytes[0] ^= 1;
    std::fs::write(&so, &bytes).unwrap();
    assert_eq!(
        admitted_artifact(&doc, NodeMode::Production, &shim_root(&t)),
        Err(Refusal::DigestMismatch)
    );
    std::fs::write(&so, SHIM).unwrap();
    assert!(admitted_artifact(&doc, NodeMode::Production, &shim_root(&t)).is_ok());
    for mode in [0o664, 0o646] {
        std::fs::set_permissions(&so, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            admitted_artifact(&doc, NodeMode::Production, &shim_root(&t)),
            Err(Refusal::WritableFile),
            "{mode:o}"
        );
    }
}

/// DENY (R-S413-2b conditions 3, 4, 8): a path outside the shim root (with the right bytes), a path inside the
/// release that is not its library, a release whose `lib/` is a symlink out of it, a library that is a symlink, and a
/// missing library are each refused; the document's path is the only one tried (no fallback).
#[test]
fn s413_a_path_outside_the_release_or_through_a_symlink_is_refused() {
    let t = tmp("cp015-escape");
    let doc = document(&t.0, true);
    let root = shim_root(&t);
    let so = PathBuf::from(&doc.native_shim.path);
    let release = so.parent().unwrap().parent().unwrap().to_path_buf();
    let with_path = |p: &Path| {
        let mut d = doc.clone();
        d.native_shim.path = p.to_str().unwrap().to_owned();
        d
    };
    // outside the shim root, same bytes and layout
    let outside = t.0.join("elsewhere").join("r1").join(SHIM_LIBRARY);
    std::fs::create_dir_all(outside.parent().unwrap()).unwrap();
    std::fs::write(&outside, SHIM).unwrap();
    assert_eq!(
        admitted_artifact(&with_path(&outside), NodeMode::Production, &root),
        Err(Refusal::Escape)
    );
    // inside the release, but not its library
    let other = release.join("share/libnvstx_nvidia_shim.so.1");
    std::fs::write(&other, SHIM).unwrap();
    assert_eq!(
        admitted_artifact(&with_path(&other), NodeMode::Production, &root),
        Err(Refusal::Escape)
    );
    // a relative path
    assert_eq!(
        admitted_artifact(
            &with_path(Path::new("r1/lib/x")),
            NodeMode::Production,
            &root
        ),
        Err(Refusal::Path)
    );
    // the library is a symlink to a same-bytes file inside the release
    std::fs::remove_file(&so).unwrap();
    std::os::unix::fs::symlink(&other, &so).unwrap();
    assert_eq!(
        admitted_artifact(&doc, NodeMode::Production, &root),
        Err(Refusal::Escape)
    );
    // lib/ is a symlink to a directory outside the shim root
    std::fs::remove_dir_all(release.join("lib")).unwrap();
    std::os::unix::fs::symlink(outside.parent().unwrap(), release.join("lib")).unwrap();
    assert_eq!(
        admitted_artifact(&doc, NodeMode::Production, &root),
        Err(Refusal::Escape)
    );
    // missing
    std::fs::remove_file(release.join("lib")).unwrap();
    assert_eq!(
        admitted_artifact(&doc, NodeMode::Production, &root),
        Err(Refusal::NotInstalled)
    );
}
