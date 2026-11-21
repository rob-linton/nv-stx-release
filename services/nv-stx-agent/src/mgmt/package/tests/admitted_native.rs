//! S4.13 slice 2 (R34 (2); R-S413-2b conditions 1-3, 6): the admitted-native document the agent writes at a storage
//! launch (`crate::mgmt::admitted_native`), over a real packages store and host journal. The release is REAL: a signed
//! `nvidia-shim` native-dependency `.nvx` built with `ArtifactWriter` and fixture keys, verified in production by the
//! verifier, recorded by the agent's own `record_of`, its kept manifest written as staging writes it, and installed as
//! the helper lays it out; the document read back is the one storage reads (CP-015's `tests/admitted_artifact.rs`
//! admits the same chain's document). Nothing is loaded.

#[path = "../../../../../../crates/nv-stx-package/tests/shim_fixture/mod.rs"]
mod shim_fixture;

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;

use nv_stx_config::admitted_native::{self as an, FILE_NAME, SHIM_LIBRARY, SHIM_NAME, Signature};
use nv_stx_mgmt_api::operation::{self as mop, Origin};
use nv_stx_types::generation::DevelopmentEpoch;

use super::*;
use crate::mgmt::admitted_native::{NativeAdmission, Outcome};
use shim_fixture::{FILES, PINS, SHIM, build, install, keys, manifest, policy, verify};

/// Journals `v` as staged (the agent's `record_of` of a production or development verification), writes its kept
/// manifest and staged tree, and, when `upgrade` is given, a service upgrade of it in that state; before the test's
/// host opens.
fn stage_shim(d: &Path, v: &Verified, upgrade: Option<OperationState>) {
    let h = host(d, card_facts());
    let p = h.packages.as_ref().unwrap();
    let rec = record_of_ids(
        v,
        PackageUploadId::from_bytes([1; 16]).unwrap(),
        PrincipalId::from_bytes([2; 16]).unwrap(),
        1,
    )
    .expect("every verifier value has a record code");
    let mut batch = vec![(
        nv_stx_config::staged_artifact::RECORD_TYPE,
        nv_stx_config::staged_artifact::PAYLOAD_VERSION,
        nv_stx_config::staged_artifact::encode(&rec).unwrap(),
    )];
    if let Some(state) = upgrade {
        let terminal = matches!(state, OperationState::Succeeded | OperationState::Failed);
        let op = OperationRecord {
            operation_id: OperationId::from_bytes([0x5u8; 16]).unwrap(),
            kind: OperationKind::ServiceUpgrade,
            state,
            target: service_upgrades::staged_target(&v.artifact_digest),
            initiated_by: PrincipalId::from_bytes([2; 16]).unwrap(),
            origin: Origin::HttpNode,
            idempotency_key: Some("ik_s413_shim_upgrade_01".to_owned()),
            development_epoch: DevelopmentEpoch::new(1).unwrap(),
            accepted_unix_ms: NOW_MS,
            finished_unix_ms: terminal.then_some(NOW_MS + 1),
            error_detail_code: (state == OperationState::Failed)
                .then(|| "DEP_ARTIFACT_DIGEST_MISMATCH".to_owned()),
            rev: 1,
        };
        batch.push((
            mop::RECORD_TYPE,
            mop::PAYLOAD_VERSION,
            mop::encode_operation_record(&op).unwrap(),
        ));
    }
    p.journal.lock().unwrap().append_batch(&batch).unwrap();
    drop(h);
    let staged = d.join("packages/staged");
    fs::create_dir_all(staged.join(v.artifact_digest.to_string())).unwrap();
    staged_manifest::write(&staged, &v.artifact_digest, &v.manifest_bytes, "t").unwrap();
}

/// Installs storage's effective configuration generation `generation` with `values` in `d/services/storage`.
fn storage_config(d: &Path, generation: u64, values: serde_json::Value) {
    let dir = d.join("services/storage");
    fs::create_dir_all(&dir).unwrap();
    let provenance: BTreeMap<String, String> = values
        .as_object()
        .unwrap()
        .keys()
        .map(|k| (k.clone(), "desired".to_owned()))
        .collect();
    let bytes = nv_stx_config::effective::render(
        "storage",
        generation,
        &"ab".repeat(32),
        "empty-core@2",
        values,
        &provenance,
    )
    .unwrap();
    nv_stx_runtime::effective_file::install(&dir, generation, &bytes, 0o440, None).unwrap();
}

fn selecting(digest: &ArtifactDigest) -> serde_json::Value {
    serde_json::json!({ "accelerators": { "shim_release": digest.to_string() } })
}

fn writer(d: &Path) -> (Arc<ClaimHost>, NativeAdmission) {
    let h = host(d, card_facts());
    let w = NativeAdmission {
        packages: h.packages.clone(),
        services_root: d.join("services"),
        native_deps_root: d.join("releases/native-deps"),
        rdma: None,
    };
    (h, w)
}

fn doc_path(d: &Path) -> PathBuf {
    d.join("services/storage").join(FILE_NAME)
}

/// A real signed shim release, verified in production by the verifier.
fn signed_release() -> Verified {
    let k = keys();
    let blob = build(manifest(SHIM_NAME, "native-dependency"), &FILES, Some(&k));
    let v = verify(&blob, Some(&policy(&k)));
    assert_eq!(
        v.signature_status,
        nv_stx_package::SignatureStatus::Verified
    );
    assert!(matches!(v.mode, AdmissionMode::Production));
    v
}

/// ALLOW (R34 (2); R-S413-2b conditions 1, 3, 6): a signed nvidia-shim release a succeeded service upgrade installed,
/// selected by storage's configuration, gives a 0440 document for that configuration generation naming the selected
/// digest, the installed library's canonical path, the bytes' own SHA-256 and the vendor-pins file's (independent
/// oracles), and `signed` from the record. A second launch with an unchanged configuration rewrites the same bytes.
#[test]
fn s413_a_resolved_signed_shim_writes_the_document() {
    let d = tmp("s413-signed");
    let v = signed_release();
    stage_shim(&d.0, &v, Some(OperationState::Succeeded));
    let release = install(&d.0.join("releases/native-deps"), &v, &FILES);
    storage_config(&d.0, 3, selecting(&v.artifact_digest));
    let (_h, w) = writer(&d.0);
    assert_eq!(w.at_launch(), Outcome::Written { generation: 3 });
    let p = doc_path(&d.0);
    assert_eq!(
        fs::metadata(&p).unwrap().permissions().mode() & 0o7777,
        0o440
    );
    let bytes = fs::read(&p).unwrap();
    let doc = an::parse(&bytes).unwrap();
    assert_eq!(doc.selected.0, v.artifact_digest.0);
    assert_eq!(doc.config_generation, 3);
    assert_eq!(doc.native_shim.signature, Signature::Signed);
    assert_eq!(doc.native_shim.sha256.0, sha256(SHIM));
    assert_eq!(doc.native_shim.vendor_pins_digest.0, sha256(PINS));
    assert_eq!(
        doc.native_shim.path,
        release
            .canonicalize()
            .unwrap()
            .join(SHIM_LIBRARY)
            .to_str()
            .unwrap()
    );
    assert!(
        !d.0.join("services/storage/.admitted-native.json.tmp")
            .exists()
    );
    assert_eq!(w.at_launch(), Outcome::Written { generation: 3 });
    assert_eq!(fs::read(&p).unwrap(), bytes);
    // a new configuration generation with the same selector: the document follows it
    storage_config(&d.0, 4, selecting(&v.artifact_digest));
    assert_eq!(w.at_launch(), Outcome::Written { generation: 4 });
    assert_eq!(
        an::parse(&fs::read(&p).unwrap()).unwrap().config_generation,
        4
    );
}

/// S4.13 task 5: with an ownership registry whose function's `Use` is delegated to nv-stx, the document carries that
/// function's claim (selector, owner, generation, delegation); its queue record is no claim. Without the registry, or
/// with only the M0 baseline, the document has no `rdma_claims` member at all.
#[test]
fn s413_the_document_carries_the_registrys_rdma_claims() {
    use nv_stx_platform::ownership::{
        Registry, RegistryGuard, development_rdma_baseline, m0_baseline,
    };
    let d = tmp("s413-claims");
    let v = signed_release();
    stage_shim(&d.0, &v, Some(OperationState::Succeeded));
    install(&d.0.join("releases/native-deps"), &v, &FILES);
    storage_config(&d.0, 3, selecting(&v.artifact_digest));
    let node = NodeId::from_bytes([0x4e; 16]).unwrap();
    let (_h, mut w) = writer(&d.0);
    assert_eq!(w.at_launch(), Outcome::Written { generation: 3 });
    let text = fs::read_to_string(doc_path(&d.0)).unwrap();
    assert!(!text.contains("rdma_claims"), "no registry: no member");
    w.rdma = Some(crate::rdma_ownership::ClaimSource {
        guard: Arc::new(RegistryGuard::new(Registry::with_records(m0_baseline()))),
        node,
    });
    assert_eq!(w.at_launch(), Outcome::Written { generation: 3 });
    let text = fs::read_to_string(doc_path(&d.0)).unwrap();
    assert!(!text.contains("rdma_claims"), "no RDMA record: no member");
    let mut records = m0_baseline();
    records.extend(development_rdma_baseline(["0000:03:00.0"]));
    w.rdma = Some(crate::rdma_ownership::ClaimSource {
        guard: Arc::new(RegistryGuard::new(Registry::with_records(records))),
        node,
    });
    assert_eq!(w.at_launch(), Outcome::Written { generation: 3 });
    let doc = an::parse(&fs::read(doc_path(&d.0)).unwrap()).unwrap();
    assert_eq!(doc.rdma_claims.len(), 1);
    let c = &doc.rdma_claims[0];
    assert_eq!(c.selector, "fn/0000:03:00.0");
    assert_eq!(c.kind, an::ClaimKind::NetworkFunction);
    assert_eq!((c.owner, c.generation, c.delegation), (3, 1, Some([1, 1])));
    let refs = doc.rdma_owner_refs(node).unwrap();
    assert_eq!(refs[0].resource.node, node);
}

/// DENY (R34 (2) tests): a selector whose release no succeeded service upgrade installed (none, still running, or
/// failed) writes no document and removes the one an earlier launch wrote; so does a selector naming a digest that is
/// not staged, and a release installed but not on disk. PRESERVE: no selector writes nothing and removes the document.
#[test]
fn s413_an_unresolved_or_absent_selector_leaves_no_document() {
    let v = signed_release();
    for upgrade in [
        None,
        Some(OperationState::Running),
        Some(OperationState::Failed),
    ] {
        let d = tmp("s413-no-upgrade");
        stage_shim(&d.0, &v, upgrade);
        install(&d.0.join("releases/native-deps"), &v, &FILES);
        storage_config(&d.0, 2, selecting(&v.artifact_digest));
        fs::write(doc_path(&d.0), b"an earlier launch's document").unwrap();
        let (_h, w) = writer(&d.0);
        let Outcome::Unresolved(why) = w.at_launch() else {
            panic!("{upgrade:?}: resolved")
        };
        assert!(why.contains("succeeded service upgrade"), "{why}");
        assert!(!doc_path(&d.0).exists(), "{upgrade:?}: removed");
    }
    let d = tmp("s413-unstaged");
    stage_shim(&d.0, &v, Some(OperationState::Succeeded));
    storage_config(&d.0, 2, selecting(&ArtifactDigest([0x42; 32])));
    fs::write(doc_path(&d.0), b"stale").unwrap();
    let (_h, w) = writer(&d.0);
    assert!(matches!(w.at_launch(), Outcome::Unresolved(why) if why.contains("0x8030")));
    assert!(!doc_path(&d.0).exists());
    // installed per the journal, but the release tree is not on disk
    storage_config(&d.0, 3, selecting(&v.artifact_digest));
    assert!(matches!(w.at_launch(), Outcome::Unresolved(why) if why.contains("not installed")));
    assert!(!doc_path(&d.0).exists());
    // no selector
    storage_config(&d.0, 4, serde_json::json!({ "pools": [] }));
    fs::write(doc_path(&d.0), b"stale").unwrap();
    assert_eq!(w.at_launch(), Outcome::NotSelected);
    assert!(!doc_path(&d.0).exists());
}

/// DENY (R34 (2), R-S413-2b condition 2): a development (unsigned) release on a production node is not eligible, so no
/// document names it; the signature is never taken from anything but the record.
#[test]
fn s413_a_development_release_on_a_production_node_leaves_no_document() {
    let blob = build(manifest(SHIM_NAME, "native-dependency"), &FILES, None);
    let v = verify(&blob, None);
    assert_eq!(
        v.signature_status,
        nv_stx_package::SignatureStatus::NotRequiredDevelopment
    );
    let d = tmp("s413-dev-on-prod");
    stage_shim(&d.0, &v, Some(OperationState::Succeeded));
    install(&d.0.join("releases/native-deps"), &v, &FILES);
    storage_config(&d.0, 1, selecting(&v.artifact_digest));
    let (_h, w) = writer(&d.0);
    assert!(matches!(w.at_launch(), Outcome::Unresolved(why) if why.contains("not eligible")));
    assert!(!doc_path(&d.0).exists());
}
