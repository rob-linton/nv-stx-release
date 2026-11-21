//! `drain-queue`'s `WithdrawRelease` and `InstallRelease`'s marker step (SEAM-19 ruling of 20 November 2026, nv-stx3,
//! amendments A-C) in a temporary root laid out as a card, owners this process's uid and gid, through the real
//! `drain_queue_with` and a journal source that folds hand-built `0x8032` records with the one codec. Every DENY is
//! paired with its ALLOW on the same fixture.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)] // tests; SEAM-01 §3.11

use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

use nv_stx_config::installation_record::{
    self as irec, DesiredState, InstallationRecord, InstallationState, Instance, Removal, Teardown,
};
use nv_stx_config::provider_run::{Fold, fold};
use nv_stx_package::ArtifactDigest;
use nv_stx_package::digest::hex;
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::{InstallationId, PrincipalId};
use serde_json::{Value, json};

use crate::install::NoFailpoints;
use crate::install::tests::{Bed, NoSystemctl, bed, files, manifest, mode, result, stage_in};
use crate::queue::Refusal;
use crate::unit_control::{Done, JournalSource, drain_queue_with};

const ND: &str = "nd_01h00000000000000000000000";
const EPOCH: u64 = 3;
/// The plugin worker's entrypoint (the installer's own plugin test uses the same name).
const WORKER: &str = "nv-stx-worker-fixture";

fn op(n: u32) -> String {
    format!("op_01h{n:0>23}")
}

/// A journal source over `records` (`(seq, record)` in journal order) at the persisted epoch [`EPOCH`].
struct Records(Vec<(u64, InstallationRecord)>);

impl JournalSource for Records {
    fn persisted(&mut self) -> Result<DevelopmentEpoch, Refusal> {
        Ok(DevelopmentEpoch::new(EPOCH).unwrap())
    }

    fn installations(&mut self) -> Result<Fold, Refusal> {
        let encoded: Vec<(u64, u16, Vec<u8>)> = self
            .0
            .iter()
            .map(|(s, r)| (*s, r.payload_version(), irec::encode(r).unwrap()))
            .collect();
        fold(
            encoded
                .iter()
                .map(|(s, v, p)| (*s, irec::RECORD_TYPE, *v, p.as_slice())),
        )
        .map_err(|e| Refusal::refused(e.to_string()))
    }

    /// These verbs never read the role records; a call fails the test.
    fn role_activations(
        &mut self,
    ) -> Result<std::collections::BTreeMap<u16, nv_stx_config::role_activation::RoleFold>, Refusal>
    {
        panic!("WithdrawRelease or InstallRelease read the RoleActivation records");
    }
}

/// Plugin installation `[id; 16]` of `artifact` in `state` (a removed one removed from `installed`).
fn plugin_rec(id: u8, artifact: [u8; 32], state: InstallationState) -> InstallationRecord {
    InstallationRecord {
        installation_id: InstallationId::from_bytes([id; 16]).unwrap(),
        instance: Instance::Plugin,
        artifact,
        generation: 1,
        state,
        dep_code: (state == InstallationState::Failed).then(|| "DEP_HELPER_REFUSED".to_owned()),
        floor: None,
        desired: DesiredState::Enabled,
        removal: (state == InstallationState::Removed).then(|| Removal {
            by: PrincipalId::from_bytes([2; 16]).unwrap(),
            key: "ik_plugin_remove_0001".to_owned(),
            teardown: Teardown::Drain,
            prior: InstallationState::Installed,
        }),
        reason: None,
    }
}

/// Stages a plugin release (its staged tree and kept manifest, as the agent lays them out).
fn stage_plugin(b: &Bed) -> ArtifactDigest {
    let fs = files(WORKER);
    let m = manifest("plugin", "processing-worker", WORKER, &fs);
    stage_in(&b.state, &m, &fs)
}

fn put(b: &Bed, id: &str, seq: u64, action: &Value) {
    put_at(b, id, seq, EPOCH, action);
}

/// [`put`] with the request's `expected_development_epoch` `epoch`.
fn put_at(b: &Bed, id: &str, seq: u64, epoch: u64, action: &Value) {
    let v = json!({"schema": "nv-stx.helper-request.v1", "request_id": id, "node_id": ND, "journal_seq": seq,
                   "expected_development_epoch": epoch, "action": action});
    let p = b.dir.join(format!("run/nv-stx/helper/queue/{id}.json"));
    std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
    mode(&p, 0o600);
}

fn run(b: &Bed, id: &str, seq: u64, action: &Value, j: &mut Records) -> Result<Done, Refusal> {
    put(b, id, seq, action);
    drain_queue_with(&b.host, &mut NoSystemctl, j, &mut NoFailpoints)
}

fn withdraw(d: &ArtifactDigest) -> Value {
    json!({"verb": "withdraw_release", "artifact": d.to_string()})
}

fn install(d: &ArtifactDigest) -> Value {
    json!({"verb": "install_release", "artifact": d.to_string()})
}

fn marker(b: &Bed, d: &ArtifactDigest) -> PathBuf {
    b.state.join(format!("releases-withdrawn/{}", hex(&d.0)))
}

fn release(b: &Bed, d: &ArtifactDigest) -> PathBuf {
    b.state.join(format!("releases/{}", hex(&d.0)))
}

fn executed(b: &Bed, id: &str, r: Result<Done, Refusal>) {
    assert_eq!(r, Ok(Done::Executed));
    assert_eq!(result(b, id)["outcome"], "executed");
}

/// A `DEP_HELPER_REFUSED` refusal naming `cause`, recorded in the result.
fn refused(b: &Bed, id: &str, r: Result<Done, Refusal>, cause: &str) {
    let e = r.unwrap_err();
    assert_eq!(e.code, "DEP_HELPER_REFUSED", "{}", e.detail);
    assert!(
        e.detail.contains(cause),
        "{} does not name {cause}",
        e.detail
    );
    assert_eq!(result(b, id)["outcome"], "refused");
}

/// A: the marker is an empty regular file 0444 of the root owner in a root 0755 `releases-withdrawn/` beside `releases/`.
#[test]
fn s16_withdraw_writes_an_empty_0444_marker_beside_releases_and_keeps_the_release() {
    let b = bed();
    let d = stage_plugin(&b);
    let mut j = Records(vec![(3, plugin_rec(1, d.0, InstallationState::Installed))]);
    executed(&b, &op(1), run(&b, &op(1), 3, &install(&d), &mut j));
    j.0.push((5, plugin_rec(1, d.0, InstallationState::Removed)));
    executed(&b, &op(2), run(&b, &op(2), 5, &withdraw(&d), &mut j));
    let m = std::fs::symlink_metadata(marker(&b, &d)).unwrap();
    assert!(m.file_type().is_file(), "the marker is a regular file");
    assert_eq!(
        (m.len(), m.mode() & 0o7777, m.uid(), m.gid()),
        (0, 0o444, b.uid, b.gid)
    );
    let dir = std::fs::symlink_metadata(b.state.join("releases-withdrawn")).unwrap();
    assert!(dir.file_type().is_dir());
    assert_eq!((dir.mode() & 0o7777, dir.uid()), (0o755, b.uid));
    // never inside a release tree, and no release byte deleted
    assert!(!release(&b, &d).join("releases-withdrawn").exists());
    assert!(release(&b, &d).join(format!("bin/{WORKER}")).is_file());
    assert!(release(&b, &d).join("manifest.json").is_file());
}

/// A: a second withdrawal (EEXIST) succeeds and leaves the marker as it was, also when the marker is a directory.
#[test]
fn s16_withdraw_is_idempotent_when_the_marker_exists() {
    let b = bed();
    let d = stage_plugin(&b);
    let mut j = Records(vec![
        (3, plugin_rec(1, d.0, InstallationState::Installed)),
        (5, plugin_rec(1, d.0, InstallationState::Removed)),
    ]);
    executed(&b, &op(1), run(&b, &op(1), 5, &withdraw(&d), &mut j));
    let before = std::fs::symlink_metadata(marker(&b, &d)).unwrap();
    executed(&b, &op(2), run(&b, &op(2), 5, &withdraw(&d), &mut j));
    let after = std::fs::symlink_metadata(marker(&b, &d)).unwrap();
    assert_eq!((before.ino(), before.mode()), (after.ino(), after.mode()));
    // a marker of another type is EEXIST too: success, nothing replaced
    let b = bed();
    let d = stage_plugin(&b);
    std::fs::create_dir_all(marker(&b, &d)).unwrap();
    mode(&b.state.join("releases-withdrawn"), 0o755);
    let mut j = Records(vec![(5, plugin_rec(1, d.0, InstallationState::Removed))]);
    executed(&b, &op(1), run(&b, &op(1), 5, &withdraw(&d), &mut j));
    assert!(std::fs::symlink_metadata(marker(&b, &d)).unwrap().is_dir());
}

/// DENY: the bound record must be a removed plugin record of the artifact, read by the helper itself; ALLOW: it is.
#[test]
fn s16_withdraw_refuses_unless_bound_to_a_removed_plugin_record_of_the_artifact() {
    let b = bed();
    let d = stage_plugin(&b);
    let other = [0x77; 32];
    // a provider's removal (its prior state one a provider is removed from)
    let mut provider_removed = InstallationRecord {
        instance: Instance::Hosted("cp-023".parse().unwrap()),
        ..plugin_rec(4, d.0, InstallationState::Removed)
    };
    if let Some(m) = provider_removed.removal.as_mut() {
        m.prior = InstallationState::Failed;
    }
    let mut j = Records(vec![
        (3, plugin_rec(1, d.0, InstallationState::Installed)),
        (4, provider_removed),
        (5, plugin_rec(2, other, InstallationState::Removed)),
        (6, plugin_rec(3, d.0, InstallationState::Failed)),
        (8, plugin_rec(1, d.0, InstallationState::Removed)),
    ]);
    for (n, seq, cause) in [
        (1, 7, "names no 0x8032 record"),
        (2, 3, "is not a removed plugin installation"),
        (3, 4, "is not a removed plugin installation"),
        (4, 6, "is not a removed plugin installation"),
        (
            5,
            5,
            "artifact is not the release of the removed plugin record",
        ),
    ] {
        refused(
            &b,
            &op(n),
            run(&b, &op(n), seq, &withdraw(&d), &mut j),
            cause,
        );
        assert!(
            !b.state.join("releases-withdrawn").exists(),
            "seq {seq}: something was written"
        );
    }
    // DENY: a stale epoch, before the journal is read
    put_at(&b, &op(6), 8, EPOCH + 1, &withdraw(&d));
    let e = drain_queue_with(&b.host, &mut NoSystemctl, &mut j, &mut NoFailpoints).unwrap_err();
    assert_eq!(e.code, "DEP_MODE_EPOCH_STALE", "{}", e.detail);
    assert!(!b.state.join("releases-withdrawn").exists());
    // ALLOW: the plugin's own removed record of the artifact
    executed(&b, &op(7), run(&b, &op(7), 8, &withdraw(&d), &mut j));
    assert!(marker(&b, &d).is_file());
}

/// B (race): remove (withdraw queued), reinstall, then the stale withdraw is delivered: nothing written, release kept.
#[test]
fn s16_withdraw_race_a_stale_withdraw_after_a_reinstall_writes_no_marker() {
    let b = bed();
    let d = stage_plugin(&b);
    let mut j = Records(vec![(3, plugin_rec(1, d.0, InstallationState::Installed))]);
    executed(&b, &op(1), run(&b, &op(1), 3, &install(&d), &mut j));
    // the removal journals removed (seq 5) and queues its withdrawal; the reinstall journals installed (seq 7) and
    // its InstallRelease runs first: the agent's one-request queue and the oneshot helper serialise them in the order
    // they are delivered, so the stale withdrawal arrives last
    j.0.push((5, plugin_rec(1, d.0, InstallationState::Removed)));
    j.0.push((7, plugin_rec(2, d.0, InstallationState::Installed)));
    executed(&b, &op(2), run(&b, &op(2), 7, &install(&d), &mut j));
    executed(&b, &op(3), run(&b, &op(3), 5, &withdraw(&d), &mut j));
    let detail = result(&b, &op(3))["detail"].as_str().unwrap().to_owned();
    assert!(detail.contains("nothing written"), "{detail}");
    assert!(
        !marker(&b, &d).exists(),
        "a stale withdrawal undid the reinstall"
    );
    assert!(release(&b, &d).join(format!("bin/{WORKER}")).is_file());
    // the twin: with the reinstall failed (no live installation after seq 5), the same request withdraws
    j.0.push((9, plugin_rec(2, d.0, InstallationState::Failed)));
    executed(&b, &op(4), run(&b, &op(4), 5, &withdraw(&d), &mut j));
    assert!(marker(&b, &d).is_file());
}

/// C: InstallRelease clears the marker only once the tree verifies; a refused install, or a directory marker, keeps it.
#[test]
fn s16_withdraw_reinstall_clears_the_marker_only_after_the_tree_verifies() {
    let b = bed();
    let d = stage_plugin(&b);
    let mut j = Records(vec![
        (3, plugin_rec(1, d.0, InstallationState::Installed)),
        (5, plugin_rec(1, d.0, InstallationState::Removed)),
    ]);
    executed(&b, &op(1), run(&b, &op(1), 5, &withdraw(&d), &mut j));
    assert!(marker(&b, &d).is_file());
    // DENY: a staged file changed after verification refuses the install before any tree exists: still withdrawn
    let staged = b.state.join(format!("packages/staged/{d}/bin/{WORKER}"));
    std::fs::write(&staged, b"abd").unwrap();
    j.0.push((7, plugin_rec(2, d.0, InstallationState::Installed)));
    let r = run(&b, &op(2), 7, &install(&d), &mut j);
    assert_eq!(r.unwrap_err().code, "DEP_ARTIFACT_DIGEST_MISMATCH");
    assert!(
        marker(&b, &d).is_file(),
        "a refused install cleared the marker"
    );
    // ALLOW: the intact staged tree installs and verifies, then the marker goes
    std::fs::write(&staged, b"abc").unwrap();
    executed(&b, &op(3), run(&b, &op(3), 7, &install(&d), &mut j));
    assert!(!marker(&b, &d).exists());
    assert!(
        result(&b, &op(3))["detail"]
            .as_str()
            .unwrap()
            .contains("withdrawal marker removed")
    );
    // a re-run with no marker (ENOENT) is fine
    executed(&b, &op(4), run(&b, &op(4), 7, &install(&d), &mut j));
    // DENY: a marker that cannot be unlinked (a directory) refuses the install: the release stays withdrawn
    std::fs::create_dir(marker(&b, &d)).unwrap();
    let r = run(&b, &op(5), 7, &install(&d), &mut j);
    assert!(r.unwrap_err().detail.contains("stays withdrawn"));
    assert!(std::fs::symlink_metadata(marker(&b, &d)).unwrap().is_dir());
}
