//! WP-D1-08 C2 cross-check: the digest MD refuses settings under (`nv_stx_metadata::records::binding_settings::
//! CONFIGLESS_SCOPES_SHA256`) is the `schema_digest` the packager actually writes for a configless plugin
//! (`nv_stx_package::assemble::configless_release_descriptor(_, "bucket_binding")`, which `nv-stx-plugin pack` calls
//! for a package with no settings schema). The agent is the one workspace crate whose existing edges reach both, so the
//! check lives here and adds no crate edge. If either side moves alone, a configless plugin's binding could carry
//! settings (fail open): this test turns that drift red.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test target; SEAM-01 §3.11

use nv_stx_metadata::records::binding_settings::{CONFIGLESS_SCOPES_SHA256, is_configless};
use nv_stx_package::assemble::configless_release_descriptor;

#[test]
fn c2_the_packager_s_configless_digest_is_the_one_md_refuses_settings_under() {
    let (descriptor, digest) = configless_release_descriptor("demo", "bucket_binding").unwrap();
    assert_eq!(digest, CONFIGLESS_SCOPES_SHA256);
    assert!(is_configless(&digest));
    // the packed descriptor's own `schema_digest` text names the same bytes
    let d: serde_json::Value = serde_json::from_slice(&descriptor).unwrap();
    let hex: String = CONFIGLESS_SCOPES_SHA256
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(d["schema_digest"], format!("sha256:{hex}"));
    assert_eq!(d["configless"], true);
    // the digest does not depend on the package name
    let (_, other) = configless_release_descriptor("another-plugin", "bucket_binding").unwrap();
    assert_eq!(other, digest);
}
