//! SEAM-19 §3.28.2 step 7 through the dependencies (the XO's ruling of 12 November 2026, the Captain's standing order
//! of a zero-plugin core): on a generic-host node the agent builds the verifier's `vendor_linked_dependencies` for a
//! core-kind upload from what is staged under each installed or supplied dependency, transitively, and an unknown
//! status counts as linked. Driven through the upload routes on a generic-host development node (epoch 2) over the
//! reference's v15 goldens, whose digests come from the reference's own expect files (never from the verifier).
//!
//! DENY, each with the data-service `failed` `DEP_PRIVILEGE_EXCEEDED` at step 7 and nothing staged for it: it pins
//! rdma-helper (NEEDs libibverbs.so.1); it pins storage-helper, clean itself but pinning verbs-wrap (NEEDs
//! libibverbs.so.1); it pins numa-helper whose kept manifest, or one of whose staged files, is gone (unknown, fail
//! closed). ALLOW: it pins numa-helper (libnuma.so.1 only) with everything staged; a provider pinning rdma-helper.

use super::*;

/// The digest the reference wrote for `case` (its first run's `expected_digest`).
fn digest_of(case: &str) -> String {
    let meta = json(std::str::from_utf8(&fixture(&format!("{case}.expect.json"))).unwrap());
    meta["runs"][0]["expected_digest"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// Uploads `case` (artifact `kind`, manifest `name`, release fixture-0.3.0) for `admin`; returns its settled session.
fn upload_case(
    h: &Arc<ClaimHost>,
    admin: &str,
    key: &str,
    case: &str,
    kind: &str,
    name: &str,
) -> serde_json::Value {
    let a = fixture(&format!("{case}.nvx"));
    let body = serde_json::to_vec(&serde_json::json!({
        "artifact_kind": kind,
        "release": {"package_id": name, "release_id": "fixture-0.3.0", "version": "0.3.0"},
        "expected_digest": digest_of(case),
        "total_size": a.len(),
    }))
    .unwrap();
    upload(h, admin, key, &body, &a)
}

/// A generic-host x86_64 development node (epoch 2), its claim host and the administrator's token.
fn generic_node(tag: &str) -> (TmpDir, Arc<ClaimHost>, String) {
    let d = tmp(tag);
    let (h, c) = dev_pkg_host_with(&d.0, generic_facts());
    let (_, admin) = tokens(&h);
    dev_enable(&c);
    (d, h, admin)
}

/// Uploads the native-dependency `case` named `name` and asserts it is verified.
fn native_dep(h: &Arc<ClaimHost>, admin: &str, key: &str, case: &str, name: &str) {
    let v = upload_case(h, admin, key, case, "native-dependency", name);
    assert_eq!(v["state"], "verified", "{case}: {v}");
    assert_eq!(
        v["verification"]["artifact_digest"],
        digest_of(case).as_str()
    );
}

/// Uploads the data-service `case` (manifest name nv-stx-fixture).
fn data_service(h: &Arc<ClaimHost>, admin: &str, key: &str, case: &str) -> serde_json::Value {
    upload_case(h, admin, key, case, "data-service", "nv-stx-fixture")
}

/// The data-service `case` is refused at step 7 with `DEP_PRIVILEGE_EXCEEDED` and nothing is staged for it.
fn assert_refused(d: &TmpDir, v: &serde_json::Value, case: &str) {
    assert_eq!(
        (
            v["state"].as_str(),
            v["failure"]["code"].as_str(),
            v["failure"]["step"].as_u64()
        ),
        (Some("failed"), Some("DEP_PRIVILEGE_EXCEEDED"), Some(7)),
        "{v}"
    );
    assert!(
        !staged(&d.0).contains(&digest_of(case)),
        "{:?}",
        staged(&d.0)
    );
}

const RDMA: &str = "generic-step7-native-dep-needs-libibverbs";
const VERBS: &str = "generic-step7-native-dep-verbs-wrap";
const HELPER: &str = "generic-step7-native-dep-transitive";
const NUMA: &str = "generic-step7-native-dep-needs-libnuma";
const DS_RDMA: &str = "generic-step7-data-service-pins-linked-dep";
const DS_HELPER: &str = "generic-step7-data-service-pins-transitive-dep";
const DS_NUMA: &str = "generic-step7-data-service-pins-numa-dep";

/// DENY: a data-service pinning rdma-helper, whose staged ELF NEEDs libibverbs.so.1, is refused at step 7. Its paired
/// control is [`a_data_service_pinning_a_libnuma_native_dependency_is_admitted`].
#[test]
fn a_data_service_pinning_a_libibverbs_native_dependency_is_refused_at_step_7() {
    let (d, h, admin) = generic_node("vl-rdma");
    native_dep(&h, &admin, "ik_vl_rdma_dep_012345", RDMA, "rdma-helper");
    let v = data_service(&h, &admin, "ik_vl_rdma_ds_0123456", DS_RDMA);
    assert_refused(&d, &v, DS_RDMA);
}

/// DENY transitive: data-service → storage-helper (clean files) → verbs-wrap (NEEDs libibverbs.so.1). storage-helper
/// itself is admitted (a native-dependency passes step 7); the data-service is refused at step 7.
#[test]
fn a_data_service_pinning_a_transitively_linked_native_dependency_is_refused_at_step_7() {
    let (d, h, admin) = generic_node("vl-transitive");
    native_dep(&h, &admin, "ik_vl_tr_verbs_012345", VERBS, "verbs-wrap");
    native_dep(
        &h,
        &admin,
        "ik_vl_tr_helper_01234",
        HELPER,
        "storage-helper",
    );
    let v = data_service(&h, &admin, "ik_vl_tr_ds_012345678", DS_HELPER);
    assert_refused(&d, &v, DS_HELPER);
}

/// ALLOW: a data-service pinning numa-helper, whose staged ELF NEEDs only libnuma.so.1, is verified and staged.
#[test]
fn a_data_service_pinning_a_libnuma_native_dependency_is_admitted() {
    let (d, h, admin) = generic_node("vl-numa");
    native_dep(&h, &admin, "ik_vl_numa_dep_012345", NUMA, "numa-helper");
    let v = data_service(&h, &admin, "ik_vl_numa_ds_0123456", DS_NUMA);
    assert_eq!(v["state"], "verified", "{v}");
    assert!(staged(&d.0).contains(&digest_of(DS_NUMA)));
}

/// DENY fail closed: the same numa-helper with its kept manifest gone, and (on a second node) with one of its staged
/// files gone: its status is unknown, so it counts as linked and the data-service is refused at step 7. The session
/// still supplies it (the store's staged record is untouched), so the refusal is step 7's, never
/// `DEP_DEPENDENCY_MISSING`.
#[test]
fn a_dependency_of_unknown_status_refuses_the_core_artifact() {
    let numa = ArtifactDigest::from_str(&digest_of(NUMA)).unwrap();
    for (tag, gone) in [
        ("vl-unknown-manifest", None),
        ("vl-unknown-file", Some("lib/libnumahelper.so.1")),
    ] {
        let (d, h, admin) = generic_node(tag);
        native_dep(&h, &admin, "ik_vl_unk_dep_0123456", NUMA, "numa-helper");
        let root = d.0.join("packages").join("staged");
        match gone {
            None => fs::remove_file(staged_manifest::path(&root, &numa)).unwrap(),
            Some(f) => fs::remove_file(root.join(numa.to_string()).join(f)).unwrap(),
        }
        let v = data_service(&h, &admin, "ik_vl_unk_ds_01234567", DS_NUMA);
        assert_refused(&d, &v, DS_NUMA);
    }
}

/// ALLOW: a provider pinning the same linked rdma-helper is verified: step 7's rule covers the core kinds only.
#[test]
fn a_provider_pinning_a_linked_native_dependency_is_admitted() {
    let (_d, h, admin) = generic_node("vl-provider");
    native_dep(&h, &admin, "ik_vl_prov_dep_012345", RDMA, "rdma-helper");
    let case = "generic-step7-provider-pins-linked-dep";
    let v = upload_case(
        &h,
        &admin,
        "ik_vl_prov_0123456789",
        case,
        "provider",
        "nv-stx-fixture",
    );
    assert_eq!(v["state"], "verified", "{v}");
}
