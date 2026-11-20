//! S2.2 task 5c: `DELETE /v1/system/plugin-packages/staged/{artifact_digest}`, locally and through the card's real
//! console channel.
//!
//! - Local: DENY without a session (401), with the claim's restricted session (403), without a key (400), on an
//!   unknown or malformed digest (the same concealed 404), on a referenced artifact (409 `EXT_PACKAGE_REFERENCED`,
//!   naming the installation; failed installations count; an open upload counts), each journalling nothing and keeping
//!   the tree. ALLOW on a never-installed artifact: 204, the tree and its manifest gone, one `0x8030` v2 `removed`
//!   record and one `ext.package.staged_removed` event; the same key replays, another digest under it is refused. A
//!   pinned artifact is removable once its installation is `removed`.
//! - Restart: a removed artifact is not served, its tree is reclaimed at start, and a re-stage serves it again.
//! - Race: the removal waits for an installation step that holds the store (the check and the batch are one hold).
//! - Channel: ALLOW the binding's own artifact with `installations` (origin `console_channel`, initiator the binding);
//!   DENY without the delegation (`CON_ACTION_NOT_DELEGATED`), without a key, on another binding's artifact (byte for
//!   byte an absent or malformed digest's concealed 404). A delegate's refusal names only its own installations.

use nv_stx_errors::ext;
use nv_stx_errors::map::problem::ParamValue;
use nv_stx_mgmt_api::package::STAGED_PATH;
use nv_stx_telemetry::audit::proto::{ExtPackageStagedRemoved, ExtRemovalOrigin, actor::Actor};

use super::*;
use crate::mgmt::package::staged_remove::{Caller, MAX_NAMED};

const DEL_KEY: &str = "ik_staged_remove_0001";
/// The bytes of the one file each staged tree holds.
const TREE_FILE_BYTES: usize = 4096;

/// Journals the `provider` and `plugin` releases as staged by `owner` (the plugin signed by `fixture-release-1`), with
/// their trees (one file of [`TREE_FILE_BYTES`] each) and kept manifests.
fn stage_as(d: &Path, owner: PrincipalId) {
    let h = host(d, card_facts());
    let p = h.packages.as_ref().unwrap();
    let mut journal = p.journal.lock().unwrap();
    for (digest, kind) in [
        (provider(), ArtifactKind::Provider),
        (plugin(), ArtifactKind::Plugin),
    ] {
        let signers = if kind == ArtifactKind::Plugin {
            vec![Signer {
                key_id: "fixture-release-1".to_owned(),
                alg: SignerAlg::Ed25519,
                publisher_id: "fixture".to_owned(),
            }]
        } else {
            Vec::new()
        };
        let rec = StagedArtifactRecord {
            artifact: digest.0,
            kind,
            name: "nv-stx-fixture".to_owned(),
            version: "0.3.0".to_owned(),
            mode: Mode::Production,
            development_epoch: None,
            signature_status: SignatureCode::Verified,
            provenance_status: ProvenanceCode::Verified,
            signers,
            builder: None,
            trust_generation: 1,
            trust_timestamp_sequence: None,
            platform_match: vec![PlatformFact::Triple],
            verified_at_journal_seq: 1,
            verifier_version: VERIFIER_VERSION.to_owned(),
            staged_state: StagedState::Staged,
            upload_id: PackageUploadId::from_bytes([1; 16]).unwrap(),
            owner,
            release_id: "fixture-0.3.0".to_owned(),
            removal: None,
        };
        journal
            .append_batch(&[(
                staged_rec::RECORD_TYPE,
                staged_rec::PAYLOAD_VERSION,
                staged_rec::encode(&rec).unwrap(),
            )])
            .unwrap();
    }
    drop(journal);
    for (digest, m) in [(provider(), PROVIDER_MANIFEST), (plugin(), PLUGIN_MANIFEST)] {
        let staged_dir = d.join("packages/staged");
        let bin = staged_dir.join(digest.to_string()).join("bin");
        fs::create_dir_all(&bin).unwrap();
        fs::write(bin.join("x"), vec![7u8; TREE_FILE_BYTES]).unwrap();
        staged_manifest::write(&staged_dir, &digest, m, "t").unwrap();
    }
}

fn tree(d: &Path, digest: &ArtifactDigest) -> PathBuf {
    d.join("packages/staged").join(digest.to_string())
}

fn manifest_kept(d: &Path, digest: &ArtifactDigest) -> bool {
    staged_manifest::path(&d.join("packages/staged"), digest).exists()
}

fn staged_target(digest: &str) -> String {
    format!("{STAGED_PATH}/{digest}")
}

/// `DELETE …/staged/{digest}` with `token` and `key`.
fn remove(
    h: &Arc<ClaimHost>,
    token: Option<&str>,
    key: Option<&str>,
    digest: &str,
) -> (u16, String, String) {
    let extra = key.map_or_else(String::new, |k| format!("idempotency-key: {k}\r\n"));
    ask(
        h,
        request("DELETE", &staged_target(digest), token, &extra, b""),
    )
}

/// A problem document without its request ID (the one field two answers to two requests may differ in).
fn problem_without_request_id(body: &str) -> serde_json::Value {
    let mut v = json(body);
    v.as_object_mut().unwrap().remove("request_id");
    v
}

/// The journal's `0x8030` `removed` records, in order.
fn removals(h: &Arc<ClaimHost>) -> Vec<StagedArtifactRecord> {
    journal_frames(h)
        .iter()
        .filter(|f| f.record_type == staged_rec::RECORD_TYPE)
        .map(|f| staged_rec::decode(&f.payload, f.payload_version).unwrap())
        .filter(|r| r.staged_state == StagedState::Removed)
        .collect()
}

/// The `ext.package.staged_removed` events' (action, actor principal, details), in order.
fn removed_audits(h: &Arc<ClaimHost>) -> Vec<(u32, Vec<u8>, ExtPackageStagedRemoved)> {
    journal_frames(h)
        .iter()
        .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
        .filter_map(|f| {
            let ev = nv_stx_telemetry::audit::decode(&f.payload).unwrap();
            let e = ev.event();
            match e.details.as_ref().and_then(|d| d.details.as_ref()) {
                Some(Details::ExtPackageStagedRemoved(r)) => {
                    assert_eq!(e.kind_code, kinds::EXT_PACKAGE_STAGED_REMOVED);
                    let actor = match e.actor.as_ref().and_then(|a| a.actor.as_ref()) {
                        Some(Actor::Principal(p)) => p.principal_id.clone(),
                        other => panic!("{other:?}"),
                    };
                    let t = e.target.as_ref().unwrap();
                    assert_eq!(t.resource_kind, "staged_package");
                    assert_eq!(t.resource_id, vec![1; 16]);
                    Some((e.action, actor, r.clone()))
                }
                _ => None,
            }
        })
        .collect()
}

/// SEAM-14 INV-AUZ-13, SEAM-20 §3.17, SEAM-16 §3.7.1. DENY: no session 401, the restricted session 403 `AUZ_DENIED`,
/// the administrator without a key `ERR_IDEMPOTENCY_KEY_REQUIRED`; each journals nothing and keeps the tree. ALLOW: the
/// administrator removes the never-installed plugin: 204, its tree and kept manifest gone, one `0x8030` v2 `removed`
/// record (remover and key) and one `ext.package.staged_removed` event (action 75; digest, the tree's bytes, origin
/// local, the initiator, name, version and first signer). The same key replays the 204 with nothing journalled;
/// under another digest it is `ERR_IDEMPOTENCY_KEY_REUSED`; a new key on the removed digest is the concealed 404.
#[test]
fn a_never_installed_artifact_is_removed_with_its_tree_and_one_event() {
    let d = tmp("staged-remove");
    stage_as(&d.0, node_principal());
    let h = install_host(&d.0, Duration::from_secs(10));
    let (restricted, admin) = tokens(&h);
    let target = plugin().to_string();
    let before = journal_frames(&h).len();
    let (s, _, r) = remove(&h, None, Some(DEL_KEY), &target);
    assert_eq!((s, detail(&r)), (401, "AUZ_TOKEN_INVALID".to_owned()));
    let (s, _, r) = remove(&h, Some(&restricted), Some(DEL_KEY), &target);
    assert_eq!((s, detail(&r)), (403, "AUZ_DENIED".to_owned()));
    let (s, _, r) = remove(&h, Some(&admin), None, &target);
    assert_eq!(
        (s, detail(&r)),
        (400, "ERR_IDEMPOTENCY_KEY_REQUIRED".to_owned())
    );
    assert_eq!(journal_frames(&h).len(), before);
    assert!(tree(&d.0, &plugin()).is_dir());
    // ALLOW
    let (s, head, r) = remove(&h, Some(&admin), Some(DEL_KEY), &target);
    assert_eq!((s, r.as_str()), (204, ""), "{head}");
    assert!(!tree(&d.0, &plugin()).exists());
    assert!(!manifest_kept(&d.0, &plugin()));
    assert!(tree(&d.0, &provider()).is_dir(), "only that tree");
    let removed = removals(&h);
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0].artifact, plugin().0);
    assert_eq!(removed[0].payload_version(), 2);
    let by = removed[0].removal.as_ref().unwrap();
    assert_eq!(by.key, DEL_KEY);
    let audits = removed_audits(&h);
    assert_eq!(audits.len(), 1);
    let (action, actor, details) = &audits[0];
    assert_eq!(*action, 75);
    assert_eq!(actor.as_slice(), by.by.as_bytes());
    assert_eq!(
        details,
        &ExtPackageStagedRemoved {
            artifact_digest: plugin().0.to_vec(),
            size_bytes: TREE_FILE_BYTES as u64,
            origin: ExtRemovalOrigin::Local as i32,
            initiator_id: by.by.as_bytes().to_vec(),
            package_name: "nv-stx-fixture".to_owned(),
            package_version: "0.3.0".to_owned(),
            publisher_key_id: "fixture-release-1".to_owned(),
        }
    );
    // the batch: the removed record, then its event, one append
    assert_eq!(journal_frames(&h).len(), before + 2);
    // a replay: the same 204, nothing journalled
    let (s, head, r) = remove(&h, Some(&admin), Some(DEL_KEY), &target);
    assert_eq!((s, r.as_str()), (204, ""));
    assert!(head.contains("idempotent-replayed: true"), "{head}");
    assert_eq!(journal_frames(&h).len(), before + 2);
    // the key under another digest
    let (s, _, r) = remove(&h, Some(&admin), Some(DEL_KEY), &provider().to_string());
    assert_eq!(
        (s, detail(&r)),
        (409, "ERR_IDEMPOTENCY_KEY_REUSED".to_owned())
    );
    assert!(tree(&d.0, &provider()).is_dir());
    // a new key: the removed digest is no longer served
    let (s, _, r) = remove(&h, Some(&admin), Some("ik_staged_remove_0002"), &target);
    assert_eq!((s, json(&r)["code"].as_str()), (404, Some("not_found")));
    assert_eq!(journal_frames(&h).len(), before + 2);
}

/// The SEAM-19 owner's data rules for `0x8030` v2 keys 20 and 21 (S2.2 task 5c), against SEAM-17's bound
/// (`nv_stx_mgmt_api::operation::{MIN,MAX}_IDEMPOTENCY_KEY_BYTES`, the oracle: the codec cannot import it).
/// DENY: a key one byte past the bound, and one byte short of it, is `ERR_IDEMPOTENCY_KEY_INVALID`, refused and never
/// truncated: nothing journalled, the tree kept; the codec refuses to write such a key. ALLOW: a key of exactly the
/// bound, sent with a request body, is journalled byte for byte as received in key 21, and key 20 is the session's
/// public `PrincipalId` as `GET /v1/me` reports it; neither the body nor its SHA-256 is in the record.
#[test]
fn the_removal_record_holds_the_principal_and_the_key_as_received_within_seam_17s_bound() {
    use nv_stx_mgmt_api::auth::ME_PATH;
    use nv_stx_mgmt_api::operation::{MAX_IDEMPOTENCY_KEY_BYTES, MIN_IDEMPOTENCY_KEY_BYTES};
    let d = tmp("staged-remove-key-bound");
    stage_as(&d.0, node_principal());
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let target = plugin().to_string();
    // a key of n bytes, every byte of SEAM-20's alphabet in turn
    let key_of = |n: usize| -> String {
        b"ik_AZaz09._~-"
            .iter()
            .cycle()
            .take(n)
            .map(|b| char::from(*b))
            .collect()
    };
    let before = journal_frames(&h).len();
    // DENY: one past the bound, and one short of it
    for n in [MAX_IDEMPOTENCY_KEY_BYTES + 1, MIN_IDEMPOTENCY_KEY_BYTES - 1] {
        let (s, _, r) = remove(&h, Some(&admin), Some(&key_of(n)), &target);
        assert_eq!(
            (s, detail(&r)),
            (400, "ERR_IDEMPOTENCY_KEY_INVALID".to_owned()),
            "{n} bytes"
        );
        assert_eq!(journal_frames(&h).len(), before, "{n} bytes");
        assert!(tree(&d.0, &plugin()).is_dir(), "{n} bytes");
    }
    assert!(removals(&h).is_empty());
    // the codec writes nothing past the bound either, and writes the bound itself
    let rec_with = |k: String| StagedArtifactRecord {
        staged_state: StagedState::Removed,
        removal: Some(staged_rec::Removal {
            by: node_principal(),
            key: k,
        }),
        ..staged_rec::decode(
            &journal_frames(&h)
                .iter()
                .find(|f| f.record_type == staged_rec::RECORD_TYPE)
                .unwrap()
                .payload,
            staged_rec::PAYLOAD_VERSION,
        )
        .unwrap()
    };
    for n in [MAX_IDEMPOTENCY_KEY_BYTES + 1, MIN_IDEMPOTENCY_KEY_BYTES - 1] {
        assert!(
            matches!(
                staged_rec::encode(&rec_with(key_of(n))),
                Err(staged_rec::RecordError::Rule(_))
            ),
            "{n} bytes"
        );
    }
    for n in [MIN_IDEMPOTENCY_KEY_BYTES, MAX_IDEMPOTENCY_KEY_BYTES] {
        assert!(
            staged_rec::encode(&rec_with(key_of(n))).is_ok(),
            "{n} bytes"
        );
    }
    // ALLOW: exactly the bound, with a body the route reads and ignores
    let key = key_of(MAX_IDEMPOTENCY_KEY_BYTES);
    let body = br#"{"reason":"a body that must not reach the record"}"#;
    let (s, head, r) = ask(
        &h,
        request(
            "DELETE",
            &staged_target(&target),
            Some(&admin),
            &format!("idempotency-key: {key}\r\n"),
            body,
        ),
    );
    assert_eq!((s, r.as_str()), (204, ""), "{head}");
    let (s, _, me) = ask(&h, request("GET", ME_PATH, Some(&admin), "", b""));
    assert_eq!(s, 200, "{me}");
    let principal = PrincipalId::parse_text(json(&me)["principal_id"].as_str().unwrap()).unwrap();
    let removed = removals(&h);
    assert_eq!(removed.len(), 1);
    let removal = removed[0].removal.as_ref().unwrap();
    assert_eq!(
        removal.by, principal,
        "key 20: the session's public PrincipalId"
    );
    assert_eq!(
        removal.key.as_bytes(),
        key.as_bytes(),
        "key 21: as received"
    );
    assert_eq!(removal.key.len(), MAX_IDEMPOTENCY_KEY_BYTES);
    // the raw payload carries neither the body nor its SHA-256
    let frames = journal_frames(&h);
    let payload = &frames
        .iter()
        .rev()
        .find(|f| {
            f.record_type == staged_rec::RECORD_TYPE
                && f.payload_version == staged_rec::PAYLOAD_VERSION_REMOVED
        })
        .unwrap()
        .payload;
    let body_digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, body);
    for needle in [&body[..], body_digest.as_ref()] {
        assert!(
            !payload.windows(needle.len()).any(|w| w == needle),
            "the record holds the request body or its digest"
        );
    }
}

/// SEAM-17 INV-MGT-09: an unknown digest and every malformed one (uppercase hex, no `sha256:` prefix, a short one)
/// answer the same concealed 404 but for the request ID, journalling nothing.
#[test]
fn unknown_and_malformed_digests_are_the_same_concealed_404() {
    let d = tmp("staged-remove-404");
    stage_as(&d.0, node_principal());
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let before = journal_frames(&h).len();
    let unknown = ArtifactDigest(sha256(b"never staged")).to_string();
    let (s, _, first) = remove(&h, Some(&admin), Some(DEL_KEY), &unknown);
    assert_eq!(s, 404, "{first}");
    assert_eq!(json(&first)["code"], "not_found");
    let upper = plugin()
        .to_string()
        .to_uppercase()
        .replace("SHA256:", "sha256:");
    let bare = plugin().to_string().replace("sha256:", "");
    let short = plugin().to_string()[..20].to_owned();
    for bad in [upper, bare, short] {
        let (s, _, r) = remove(&h, Some(&admin), Some(DEL_KEY), &bad);
        assert_eq!(s, 404, "{bad}: {r}");
        assert_eq!(
            problem_without_request_id(&r),
            problem_without_request_id(&first),
            "{bad}"
        );
    }
    assert_eq!(journal_frames(&h).len(), before);
    assert!(tree(&d.0, &plugin()).is_dir());
}

/// SEAM-16 §3.7.1 and SEAM-20's conditions 1, 2 and 4. DENY: the active provider (its installation named in the
/// problem's `installations`), a failed installation's artifact, and an artifact with an open upload are each 409
/// `EXT_PACKAGE_REFERENCED`, journalling nothing (no `staged_removed` event) and keeping the tree. ALLOW: once the
/// failed installation's latest record is `removed`, and once the upload is aborted, the removal is a 204.
#[test]
fn a_referenced_artifact_is_refused_and_kept_until_nothing_references_it() {
    let d = tmp("staged-remove-409");
    stage_as(&d.0, node_principal());
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    // an active installation pins the provider
    let helper = FakeHelper::start(&d.0, executes);
    let (s, _, r) = create(&h, &admin, KEY, &body(&provider(), "cp-023", "0"));
    assert_eq!(s, 202, "{r}");
    let inst = json(&r)["installation_id"].as_str().unwrap().to_owned();
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(&h, &op).state, OperationState::Succeeded);
    drop(helper);
    let before = journal_frames(&h).len();
    let (s, _, r) = remove(&h, Some(&admin), Some(DEL_KEY), &provider().to_string());
    assert_eq!(
        (s, detail(&r)),
        (409, "EXT_PACKAGE_REFERENCED".to_owned()),
        "{r}"
    );
    let v = json(&r);
    assert_eq!(v["code"], "state_conflict");
    assert_eq!(
        v["detail"],
        "The package is referenced by an installation and cannot be removed."
    );
    assert_eq!(v["params"]["installations"], serde_json::json!([inst]));
    assert_eq!(journal_frames(&h).len(), before);
    assert!(tree(&d.0, &provider()).is_dir());
    assert!(manifest_kept(&d.0, &provider()));
    assert!(removed_audits(&h).is_empty());
    // an open upload of the plugin
    let (s, b) = reserve(
        &h,
        &admin,
        "ik_staged_remove_upload1",
        &reservation("plugin", "0.3.0", &plugin().to_string(), 4096),
    );
    assert_eq!(s, 201, "{b}");
    let upload = json(&b)["upload_id"].as_str().unwrap().to_owned();
    let before = journal_frames(&h).len();
    let (s, _, r) = remove(&h, Some(&admin), Some(DEL_KEY), &plugin().to_string());
    assert_eq!((s, detail(&r)), (409, "EXT_PACKAGE_REFERENCED".to_owned()));
    assert_eq!(json(&r)["params"]["installations"], serde_json::json!([]));
    assert_eq!(journal_frames(&h).len(), before);
    assert!(tree(&d.0, &plugin()).is_dir());
    // ALLOW once the upload is aborted
    let (s, _, r) = ask(
        &h,
        request(
            "DELETE",
            &format!("{UPLOADS_PATH}/{upload}"),
            Some(&admin),
            "",
            b"",
        ),
    );
    assert_eq!(s, 204, "{r}");
    let (s, _, r) = remove(&h, Some(&admin), Some(DEL_KEY), &plugin().to_string());
    assert_eq!(s, 204, "{r}");
    assert!(!tree(&d.0, &plugin()).exists());
}

/// SEAM-16 owner ruling: a failed installation still references its artifact (409); once that installation's latest
/// `0x8032` record is `removed`, the artifact is removable (204).
#[test]
fn a_failed_installation_pins_its_artifact_until_it_is_removed() {
    let d = tmp("staged-remove-failed");
    stage_as(&d.0, node_principal());
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, refuses_install);
    let (s, _, r) = create(&h, &admin, KEY, &body(&provider(), "cp-023", "0"));
    assert_eq!(s, 202, "{r}");
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(&h, &op).state, OperationState::Failed);
    drop(helper);
    let latest = installs(&h).last().cloned().unwrap();
    assert_eq!(latest.state, InstallationState::Failed);
    let (s, _, r) = remove(&h, Some(&admin), Some(DEL_KEY), &provider().to_string());
    assert_eq!((s, detail(&r)), (409, "EXT_PACKAGE_REFERENCED".to_owned()));
    assert_eq!(
        json(&r)["params"]["installations"],
        serde_json::json!([latest.installation_id.to_text()])
    );
    assert!(tree(&d.0, &provider()).is_dir());
    // the installation is gone (its latest record removed)
    let gone = InstallationRecord {
        state: InstallationState::Removed,
        dep_code: None,
        ..latest
    };
    h.packages
        .as_ref()
        .unwrap()
        .journal
        .lock()
        .unwrap()
        .append_batch(&[(
            irec::RECORD_TYPE,
            gone.payload_version(),
            irec::encode(&gone).unwrap(),
        )])
        .unwrap();
    let (s, _, r) = remove(&h, Some(&admin), Some(DEL_KEY), &provider().to_string());
    assert_eq!(s, 204, "{r}");
    assert!(!tree(&d.0, &provider()).exists());
}

/// Field row 43r3 (SEAM-19 INV-DEP-62): an installation a newer core journalled for `nvi-99`, a provider this core does
/// not host, still pins its release. DENY: while its latest record is not `removed` the DELETE is 409
/// `EXT_PACKAGE_REFERENCED` naming it, never 204 (a newer core's installed release is never reclaimed) and never the
/// 503 a whole unreadable store answered before. ALLOW: once its latest record is `removed`, the artifact is removable.
#[test]
fn s19_a_newer_cores_installation_pins_its_artifact_until_it_is_removed() {
    let d = tmp("staged-remove-unknown-instance");
    stage_as(&d.0, node_principal());
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    journal_unknown(&h, &provider(), &[(0x73, InstallationState::Active, 1)]);
    let unknown = InstallationId::from_bytes([0x73; 16]).unwrap();
    let (s, _, r) = remove(&h, Some(&admin), Some(DEL_KEY), &provider().to_string());
    assert_eq!(
        (s, detail(&r)),
        (409, "EXT_PACKAGE_REFERENCED".to_owned()),
        "{r}"
    );
    assert_eq!(
        json(&r)["params"]["installations"],
        serde_json::json!([unknown.to_text()])
    );
    assert!(tree(&d.0, &provider()).is_dir());
    assert!(removals(&h).is_empty());
    journal_unknown(&h, &provider(), &[(0x73, InstallationState::Removed, 1)]);
    let (s, _, r) = remove(&h, Some(&admin), Some(DEL_KEY), &provider().to_string());
    assert_eq!(s, 204, "{r}");
    assert!(!tree(&d.0, &provider()).exists());
}

/// The restart: a tree left behind after the removal's batch (a crash before it was removed) is reclaimed at start,
/// and the digest is not served (an install naming it is the concealed 404). A re-stage of the same artifact (a fresh
/// `staged` record and tree) is served again after the next start.
#[test]
fn a_removed_artifact_is_not_served_after_a_restart_and_its_tree_is_reclaimed() {
    let d = tmp("staged-remove-restart");
    stage_as(&d.0, node_principal());
    {
        let h = install_host(&d.0, Duration::from_secs(10));
        let (_, admin) = tokens(&h);
        let (s, _, r) = remove(&h, Some(&admin), Some(DEL_KEY), &provider().to_string());
        assert_eq!(s, 204, "{r}");
    }
    // as if the agent stopped between the batch and the tree's removal
    fs::create_dir_all(tree(&d.0, &provider()).join("bin")).unwrap();
    let h = install_host(&d.0, Duration::from_secs(10));
    assert!(!tree(&d.0, &provider()).exists(), "reclaimed at start");
    let p = h.packages.as_ref().unwrap();
    assert!(matches!(
        p.staged_record(&provider()),
        Err(StagedRefusal::NotServed)
    ));
    let admin = login(&h);
    let (s, _, r) = create(&h, &admin, KEY, &body(&provider(), "cp-023", "0"));
    assert_eq!(
        (s, json(&r)["code"].as_str()),
        (404, Some("not_found")),
        "{r}"
    );
    assert!(installs(&h).is_empty());
    drop(h);
    // a re-stage serves it again
    stage_as(&d.0, node_principal());
    let h = install_host(&d.0, Duration::from_secs(10));
    assert!(
        h.packages
            .as_ref()
            .unwrap()
            .staged_record(&provider())
            .is_ok()
    );
}

/// SEAM-20 condition 1 (the race): the reference check and the removal's batch run under the store's hold, which an
/// installation step (`install_txn`, the create's step 1-5) also takes. A removal asked while an installation step
/// holds the store waits for it to end, so no install lands between the check and the batch.
#[test]
fn the_removal_waits_for_an_installation_step_holding_the_store() {
    let d = tmp("staged-remove-race");
    stage_as(&d.0, node_principal());
    let h = install_host(&d.0, Duration::from_secs(10));
    let p = Arc::clone(h.packages.as_ref().unwrap());
    let (held, wait) = std::sync::mpsc::channel();
    let step = {
        let p = Arc::clone(&p);
        std::thread::spawn(move || {
            p.install_txn(|_t| {
                held.send(()).unwrap();
                std::thread::sleep(Duration::from_millis(300));
                Ok(())
            })
            .unwrap();
        })
    };
    wait.recv().unwrap();
    let started = std::time::Instant::now();
    let caller = Caller {
        principal: node_principal(),
        admin: true,
        origin: ExtRemovalOrigin::Local,
        initiator: *node_principal().as_bytes(),
    };
    let a = p.remove_staged(&caller, DEL_KEY, &plugin());
    assert!(
        started.elapsed() >= Duration::from_millis(250),
        "{:?}",
        started.elapsed()
    );
    assert!(matches!(a, Answer::NoContent));
    step.join().unwrap();
}

impl ConsoleEnd {
    /// `DELETE …/staged/{digest}` in `group` under `key`.
    async fn remove_staged(
        &mut self,
        digest: &str,
        key: Option<&str>,
        group: ActionGroup,
    ) -> ChannelResponse {
        let r = self.request(
            HttpMethod::Delete,
            staged_target(digest),
            group,
            key,
            None,
            Vec::new(),
        );
        self.ask(r).await
    }
}

fn delegate(b: [u8; 16]) -> PrincipalId {
    delegate_principal(ConsoleBindingId::from_bytes(b).unwrap()).unwrap()
}

/// SEAM-23 §3.12 step 10, SEAM-17 INV-MGT-09. DENY: a binding that delegates `observe` and `packages` but not
/// `installations` is refused (`CON_ACTION_NOT_DELEGATED`); another binding's removal of BINDING's artifact, of an
/// unknown digest and of a malformed one are byte for byte the same concealed 404; no key is
/// `ERR_IDEMPOTENCY_KEY_REQUIRED`; the referenced provider is `EXT_PACKAGE_REFERENCED`. Each journals nothing and keeps
/// the trees. ALLOW: BINDING removes its own never-installed plugin (204; origin `console_channel`, initiator the
/// binding, actor its delegate) and the same key replays.
#[test]
fn a_binding_removes_only_its_own_staged_artifact_with_installations() {
    let d = tmp("chan-staged-remove");
    stage_as(&d.0, delegate(BINDING));
    let h = install_host(&d.0, Duration::from_secs(10));
    let helper = FakeHelper::start(&d.0, executes);
    let _ = bound_install(&h, &d.0, BINDING);
    drop(helper);
    let before = journal_frames(&h).len();
    // DENY: no installations delegation
    let groups = [ActionGroup::Observe, ActionGroup::Packages];
    let plug = plugin().to_string();
    let r = session(&h, &d.0, BINDING, &groups, |mut c| async move {
        let r = c
            .remove_staged(&plug, Some(DEL_KEY), ActionGroup::Installations)
            .await;
        (c, r)
    });
    refused(&r, con::CON_ACTION_NOT_DELEGATED);
    // DENY: another binding; an unknown digest; a malformed one
    let (prov, unknown) = (
        provider().to_string(),
        ArtifactDigest(sha256(b"never staged")).to_string(),
    );
    let out = session(
        &h,
        &d.0,
        OTHER,
        &[ActionGroup::Installations],
        |mut c| async move {
            let mut out = Vec::new();
            for t in [prov, unknown, "sha256:zz".to_owned()] {
                out.push(
                    c.remove_staged(&t, Some(DEL_KEY), ActionGroup::Installations)
                        .await,
                );
            }
            (c, out)
        },
    );
    same_bytes(&out[0], &out[1]);
    same_bytes(&out[0], &out[2]);
    assert_eq!(journal_frames(&h).len(), before);
    // BINDING: no key, the referenced provider, then its own plugin (ALLOW) and the replay
    let (prov, plug) = (provider().to_string(), plugin().to_string());
    let out = session(
        &h,
        &d.0,
        BINDING,
        &[ActionGroup::Installations],
        |mut c| async move {
            let mut out = Vec::new();
            out.push(
                c.remove_staged(&plug, None, ActionGroup::Installations)
                    .await,
            );
            out.push(
                c.remove_staged(&prov, Some(DEL_KEY), ActionGroup::Installations)
                    .await,
            );
            for _ in 0..2 {
                out.push(
                    c.remove_staged(
                        &plug,
                        Some("ik_chan_staged_remove_1"),
                        ActionGroup::Installations,
                    )
                    .await,
                );
            }
            (c, out)
        },
    );
    refused(&out[0], err::ERR_IDEMPOTENCY_KEY_REQUIRED);
    refused(&out[1], ext::EXT_PACKAGE_REFERENCED);
    assert_eq!(out[1].http_status, 409);
    assert!(tree(&d.0, &provider()).is_dir());
    for r in &out[2..] {
        assert_eq!((r.http_status, code(r)), (204, None), "{r:?}");
        assert!(matches!(r.body, BodyDescriptor::Empty), "{r:?}");
    }
    assert!(
        out[3]
            .headers
            .iter()
            .any(|(h, v)| *h == ResponseHeader::IdempotentReplayed && v == "true")
    );
    assert!(!tree(&d.0, &plugin()).exists());
    let audits = removed_audits(&h);
    assert_eq!(audits.len(), 1);
    let (action, actor, details) = &audits[0];
    assert_eq!(*action, 75);
    assert_eq!(actor.as_slice(), delegate(BINDING).as_bytes());
    assert_eq!(details.origin, ExtRemovalOrigin::ConsoleChannel as i32);
    assert_eq!(details.initiator_id, BINDING.to_vec());
    assert_eq!(
        removals(&h)[0].removal.as_ref().unwrap().by,
        delegate(BINDING)
    );
}

/// SEAM-20 condition 2: the refusal names at most [`MAX_NAMED`] installations and, for a delegate, only those its own
/// binding created. OTHER's delegate owns the provider, BINDING installed it: OTHER's refusal names none, the node
/// administrator's names BINDING's installation.
#[test]
fn a_delegate_refusal_names_only_its_own_installations() {
    let d = tmp("chan-staged-named");
    stage_as(&d.0, delegate(OTHER));
    let h = install_host(&d.0, Duration::from_secs(10));
    let helper = FakeHelper::start(&d.0, executes);
    let (id, _) = bound_install(&h, &d.0, BINDING);
    drop(helper);
    let p = h.packages.as_ref().unwrap();
    let ask_as = |principal: PrincipalId, admin: bool| {
        let caller = Caller {
            principal,
            admin,
            origin: ExtRemovalOrigin::ConsoleChannel,
            initiator: OTHER,
        };
        match p.remove_staged(&caller, DEL_KEY, &provider()) {
            Answer::RefusedWith(c, params) => {
                assert_eq!(c, ext::EXT_PACKAGE_REFERENCED);
                match params.get("installations") {
                    Some(ParamValue::List(l)) => {
                        assert!(l.len() <= MAX_NAMED);
                        l.clone()
                    }
                    other => panic!("{other:?}"),
                }
            }
            _ => panic!("not the referenced refusal"),
        }
    };
    assert_eq!(ask_as(delegate(OTHER), false), Vec::new());
    assert_eq!(ask_as(node_principal(), true), vec![ParamValue::Text(id)]);
    assert!(removed_audits(&h).is_empty());
    assert!(tree(&d.0, &provider()).is_dir());
}

const CORE_MANIFEST: &[u8] = br#"{"artifact_kind":"core","name":"nv-stx"}"#;

/// Journals a production-verified `core` artifact staged by `owner`, with its tree and kept manifest.
fn stage_core(d: &Path, owner: PrincipalId) -> ArtifactDigest {
    let digest = ArtifactDigest(sha256(CORE_MANIFEST));
    let h = host(d, card_facts());
    let p = h.packages.as_ref().unwrap();
    let rec = StagedArtifactRecord {
        artifact: digest.0,
        kind: ArtifactKind::Core,
        name: "nv-stx".to_owned(),
        version: "0.3.0".to_owned(),
        mode: Mode::Production,
        development_epoch: None,
        signature_status: SignatureCode::Verified,
        provenance_status: ProvenanceCode::Verified,
        signers: Vec::new(),
        builder: None,
        trust_generation: 1,
        trust_timestamp_sequence: None,
        platform_match: vec![PlatformFact::Triple],
        verified_at_journal_seq: 1,
        verifier_version: VERIFIER_VERSION.to_owned(),
        staged_state: StagedState::Staged,
        upload_id: PackageUploadId::from_bytes([1; 16]).unwrap(),
        owner,
        release_id: "core-0.3.0".to_owned(),
        removal: None,
    };
    p.journal
        .lock()
        .unwrap()
        .append_batch(&[(
            staged_rec::RECORD_TYPE,
            staged_rec::PAYLOAD_VERSION,
            staged_rec::encode(&rec).unwrap(),
        )])
        .unwrap();
    let staged_dir = d.join("packages/staged");
    let bin = staged_dir.join(digest.to_string()).join("bin");
    fs::create_dir_all(&bin).unwrap();
    fs::write(bin.join("x"), vec![7u8; TREE_FILE_BYTES]).unwrap();
    staged_manifest::write(&staged_dir, &digest, CORE_MANIFEST, "t").unwrap();
    digest
}

/// S2.2 task 5c fix 1 (nv-stx6's ruling 5c-2: the staged removal's group follows the artifact kind, as its upload's
/// did). DENY: the binding's own `core` artifact under `installations` (even delegated) is `CON_ACTION_NOT_DELEGATED`,
/// and so is its own plugin under `core_upgrade`; each journals nothing and keeps the tree. ALLOW: the core artifact
/// under `core_upgrade` is the 204, and the plugin under `installations` too.
#[test]
fn a_core_artifact_is_removed_under_core_upgrade_and_any_other_under_installations() {
    let d = tmp("chan-staged-remove-core");
    stage_as(&d.0, delegate(BINDING));
    let core = stage_core(&d.0, delegate(BINDING));
    let h = install_host(&d.0, Duration::from_secs(10));
    let before = journal_frames(&h).len();
    let groups = [ActionGroup::Installations, ActionGroup::CoreUpgrade];
    let (c_text, plug) = (core.to_string(), plugin().to_string());
    let out = session(&h, &d.0, BINDING, &groups, |mut c| async move {
        let mut out = vec![
            c.remove_staged(&c_text, Some(DEL_KEY), ActionGroup::Installations)
                .await,
            c.remove_staged(&plug, Some(DEL_KEY), ActionGroup::CoreUpgrade)
                .await,
        ];
        out.push(
            c.remove_staged(&c_text, Some(DEL_KEY), ActionGroup::CoreUpgrade)
                .await,
        );
        out.push(
            c.remove_staged(
                &plug,
                Some("ik_chan_staged_remove_2"),
                ActionGroup::Installations,
            )
            .await,
        );
        (c, out)
    });
    refused(&out[0], con::CON_ACTION_NOT_DELEGATED);
    refused(&out[1], con::CON_ACTION_NOT_DELEGATED);
    for r in &out[2..] {
        assert_eq!((r.http_status, code(r)), (204, None), "{r:?}");
    }
    assert!(!tree(&d.0, &core).exists());
    assert!(!tree(&d.0, &plugin()).exists());
    assert!(tree(&d.0, &provider()).is_dir());
    let removed: Vec<_> = removals(&h).iter().map(|r| r.artifact).collect();
    assert_eq!(removed, [core.0, plugin().0]);
    assert_eq!(journal_frames(&h).len(), before + 4);
}
