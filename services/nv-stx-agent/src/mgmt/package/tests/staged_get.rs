//! EX-D0-04: `GET /v1/system/plugin-packages/staged/{artifact_digest}` (`system.plugin_packages.staged.get`), driven
//! through the upload routes on a development card (epoch 2) with the card facts, over the reference's goldens.
//!
//! - DENY: no session (401 `AUZ_TOKEN_INVALID`), the claim's restricted session (403 `AUZ_DENIED`); an unknown, a
//!   malformed and a removed digest are the same concealed 404, byte for byte but the request ID.
//! - ALLOW: the signed `valid-signed-fixture` (a core) serves its descriptor, whose bytes on the staged tree hash to
//!   `schema_sha256` (SEAM-19 ruling D2); `plugin-v9-subset-pass` serves its packed descriptor, whose `scopes` hash
//!   under JCS to `schema_sha256` (SEAM-16 V9, an oracle computed here); the configless `plugin-v10-v12-pass` serves
//!   its packed configless descriptor (`config` is never null).
//! - Fail closed: a descriptor changed on the staged tree after staging is never served (500), for a core and a plugin.

use nv_stx_mgmt_api::package::{STAGED_PATH, StagedPackageView};

use super::*;
use crate::devmode::tests::DevCard;

/// `plugin-v9-subset-pass.nvx` (reference v15): a non-configless descriptor with one bounded string field.
const SUBSET_DIGEST: &str =
    "sha256:28f3b0dccf2fe266bf139e65cd2d4bc7049b9ac22516656cd980e45880c1ccd3";

/// A development card (epoch 2) with the card facts, its claim host and the (restricted, administrator) tokens.
fn card(tag: &str) -> (TmpDir, Arc<ClaimHost>, DevCard, String, String) {
    let d = tmp(tag);
    let (h, c) = dev_pkg_host_with(&d.0, card_facts());
    let (restricted, admin) = tokens(&h);
    dev_enable(&c);
    (d, h, c, restricted, admin)
}

/// Uploads the fixture `name` of `kind` at `digest` and asserts it verified (staged).
fn stage(h: &Arc<ClaimHost>, admin: &str, key: &str, kind: &str, name: &str, digest: &str) {
    let a = fixture(name);
    let v = upload(
        h,
        admin,
        key,
        &reservation(kind, "0.3.0", digest, a.len()),
        &a,
    );
    assert_eq!(v["state"], "verified", "{name}: {v}");
    assert_eq!(v["verification"]["artifact_digest"], digest);
}

/// `GET …/staged/{digest}` with `token`.
fn inspect(h: &Arc<ClaimHost>, token: Option<&str>, digest: &str) -> (u16, String) {
    let (s, _, b) = ask(
        h,
        request("GET", &format!("{STAGED_PATH}/{digest}"), token, "", b""),
    );
    (s, b)
}

/// A problem document without its request ID.
fn without_request_id(body: &str) -> serde_json::Value {
    let mut v = json(body);
    v.as_object_mut().unwrap().remove("request_id");
    v
}

/// The staged file at `path` of `digest`'s tree.
fn staged_file(d: &Path, digest: &str, path: &str) -> PathBuf {
    d.join("packages/staged").join(digest).join(path)
}

/// DENY and ALLOW on one staged artifact (SEAM-14 INV-AUZ-13; SEAM-17 INV-MGT-09): no session is 401, the claim's
/// restricted session 403, the administrator 200; an unknown, a malformed and a removed digest answer the same
/// concealed 404 (no `detail_code`).
#[test]
fn the_staged_inspection_needs_an_unrestricted_node_admin_and_conceals_unknown_digests() {
    let (_d, h, _c, restricted, admin) = card("staged-get-authz");
    stage(
        &h,
        &admin,
        "ik_stgget_authz_0123",
        "core",
        "valid-signed-fixture.nvx",
        SIGNED_DIGEST,
    );
    let (s, b) = inspect(&h, None, SIGNED_DIGEST);
    assert_eq!((s, detail(&b)), (401, "AUZ_TOKEN_INVALID".to_owned()));
    let (s, b) = inspect(&h, Some(&restricted), SIGNED_DIGEST);
    assert_eq!((s, detail(&b)), (403, "AUZ_DENIED".to_owned()));
    let (s, b) = inspect(&h, Some(&admin), SIGNED_DIGEST);
    assert_eq!(s, 200, "{b}");
    let unknown = format!("sha256:{}", "0a".repeat(32));
    let (s, b) = inspect(&h, Some(&admin), &unknown);
    assert_eq!(s, 404, "{b}");
    assert!(json(&b).get("detail_code").is_none(), "concealed: {b}");
    let concealed = without_request_id(&b);
    for malformed in [
        "sha256:AB".to_owned(),
        SIGNED_DIGEST.to_uppercase(),
        SIGNED_DIGEST["sha256:".len()..].to_owned(),
        format!("{SIGNED_DIGEST}0"),
    ] {
        let (s, b) = inspect(&h, Some(&admin), &malformed);
        assert_eq!(
            (s, without_request_id(&b)),
            (404, concealed.clone()),
            "{malformed}"
        );
    }
    // the restricted session learns nothing about an unknown digest either
    let (s, b) = inspect(&h, Some(&restricted), &unknown);
    assert_eq!((s, detail(&b)), (403, "AUZ_DENIED".to_owned()));
    // a removed artifact is no longer inspected: the removal's own concealed 404
    let (s, _, b) = ask(
        &h,
        request(
            "DELETE",
            &format!("{STAGED_PATH}/{SIGNED_DIGEST}"),
            Some(&admin),
            "idempotency-key: ik_stgget_remove_0123\r\n",
            b"",
        ),
    );
    assert_eq!(s, 204, "{b}");
    let (s, b) = inspect(&h, Some(&admin), SIGNED_DIGEST);
    assert_eq!((s, without_request_id(&b)), (404, concealed));
}

/// ALLOW (SEAM-19 §3.14, ruling D2): the signed core fixture serves its identity and its descriptor; the oracle is the
/// staged tree's own bytes, whose SHA-256 is the served `schema_sha256` and whose JSON is the served descriptor.
#[test]
fn a_staged_core_serves_its_descriptor_whose_sha256_is_schema_sha256() {
    let (d, h, _c, _, admin) = card("staged-get-core");
    stage(
        &h,
        &admin,
        "ik_stgget_core_01234",
        "core",
        "valid-signed-fixture.nvx",
        SIGNED_DIGEST,
    );
    let (s, b) = inspect(&h, Some(&admin), SIGNED_DIGEST);
    assert_eq!(s, 200, "{b}");
    let v: StagedPackageView = serde_json::from_str(&b).unwrap();
    assert_eq!(v.artifact_digest.to_string(), SIGNED_DIGEST);
    assert_eq!(v.artifact_kind, ArtifactKind::Core);
    assert_eq!(
        (
            v.release.package_id.as_str(),
            v.release.release_id.as_str(),
            v.release.version.as_str()
        ),
        ("nv-stx-fixture", "fixture-0.3.0", "0.3.0")
    );
    let bytes = fs::read(staged_file(&d.0, SIGNED_DIGEST, &v.config.descriptor_path)).unwrap();
    assert_eq!(v.config.schema_sha256, hex(&sha256(&bytes)));
    assert_eq!(
        v.config.descriptor,
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()
    );
}

/// ALLOW (SEAM-16 V9): a non-configless plugin serves its packed descriptor; the oracle recomputes SHA-256(JCS(scopes))
/// from the served descriptor and finds the served `schema_sha256` and the descriptor's own `schema_digest`.
#[test]
fn a_staged_plugin_serves_its_packed_descriptor_under_its_scopes_digest() {
    let (_d, h, _c, _, admin) = card("staged-get-plugin");
    stage(
        &h,
        &admin,
        "ik_stgget_plugin_012",
        "plugin",
        "plugin-v9-subset-pass.nvx",
        SUBSET_DIGEST,
    );
    let (s, b) = inspect(&h, Some(&admin), SUBSET_DIGEST);
    assert_eq!(s, 200, "{b}");
    let v: StagedPackageView = serde_json::from_str(&b).unwrap();
    assert_eq!(v.artifact_kind, ArtifactKind::Plugin);
    assert_eq!(
        v.config.descriptor_path,
        nv_stx_package::assemble::CONFIG_PATH
    );
    let d = &v.config.descriptor;
    assert_eq!(d["configless"], false, "{d}");
    // the reference's one bounded string field (tools/fixture-ref/nvx.py `string_field`), in the scope's schema
    assert_eq!(
        d["scopes"][0]["schema"]["properties"]["label"],
        serde_json::json!({"type": "string", "maxLength": 64}),
        "{d}"
    );
    let scopes = nv_stx_package::json::jcs(&d["scopes"]).unwrap();
    assert_eq!(v.config.schema_sha256, hex(&sha256(&scopes)));
    assert_eq!(
        d["schema_digest"],
        format!("sha256:{}", v.config.schema_sha256)
    );
}

/// A configless plugin (SEAM-16 INV-EXT-45): `config` is not null but the packed configless descriptor, whose one
/// scope's schema is the empty object schema.
#[test]
fn a_configless_plugin_serves_its_configless_descriptor() {
    let (_d, h, _c, _, admin) = card("staged-get-configless");
    stage(
        &h,
        &admin,
        "ik_stgget_cfgless_01",
        "plugin",
        "plugin-v10-v12-pass.nvx",
        PLUGIN_DIGEST,
    );
    let (s, b) = inspect(&h, Some(&admin), PLUGIN_DIGEST);
    assert_eq!(s, 200, "{b}");
    let v = json(&b);
    let d = &v["config"]["descriptor"];
    assert_eq!(d["configless"], true, "{v}");
    assert_eq!(
        nv_stx_package::json::jcs(&d["scopes"][0]["schema"]).unwrap(),
        nv_stx_package::assemble::CONFIGLESS_SCHEMA
    );
    let scopes = nv_stx_package::json::jcs(&d["scopes"]).unwrap();
    assert_eq!(v["config"]["schema_sha256"], hex(&sha256(&scopes)));
}

/// Fail closed: a descriptor changed on the staged tree after staging (same length and different bytes, then other
/// JSON) is 500 `internal` and never served, for a core and a plugin; the kept manifest still names the original.
#[test]
fn a_descriptor_changed_after_staging_is_never_served() {
    let (d, h, _c, _, admin) = card("staged-get-tamper");
    stage(
        &h,
        &admin,
        "ik_stgget_tamper_c01",
        "core",
        "valid-signed-fixture.nvx",
        SIGNED_DIGEST,
    );
    stage(
        &h,
        &admin,
        "ik_stgget_tamper_p01",
        "plugin",
        "plugin-v9-subset-pass.nvx",
        SUBSET_DIGEST,
    );
    for digest in [SIGNED_DIGEST, SUBSET_DIGEST] {
        let (s, b) = inspect(&h, Some(&admin), digest);
        assert_eq!(s, 200, "{b}");
        let path = json(&b)["config"]["descriptor_path"]
            .as_str()
            .unwrap()
            .to_owned();
        let file = staged_file(&d.0, digest, &path);
        let original = fs::read(&file).unwrap();
        let mut same_len = original.clone();
        let last = same_len.len() - 1;
        same_len[last] = if same_len[last] == b' ' { b'\n' } else { b' ' };
        for changed in [
            same_len,
            br#"{"type":"object","marker":"tampered"}"#.to_vec(),
        ] {
            fs::write(&file, &changed).unwrap();
            let (s, b) = inspect(&h, Some(&admin), digest);
            assert_eq!(
                (s, json(&b)["code"].as_str()),
                (500, Some("internal")),
                "{digest}: {b}"
            );
            assert!(!b.contains("tampered"), "{b}");
        }
        // PRESERVE: the original bytes are served again; the refusals changed nothing
        fs::write(&file, &original).unwrap();
        assert_eq!(inspect(&h, Some(&admin), digest).0, 200);
    }
    assert_eq!(
        staged(&d.0),
        vec![SUBSET_DIGEST.to_owned(), SIGNED_DIGEST.to_owned()]
    );
}
