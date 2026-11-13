//! `ActivateGeneration` of the KMS role (KMS launch token slice (b0); the SEAM-19 co-owners' Q2 lift, Q-b and ruling 2
//! of 13 November 2026), in `install_tests`' temporary root laid out as a card, with a fake host journal of
//! `RoleActivation` frames folded by the one fold.
//!
//! The release tree is laid out by hand (InstallRelease installs provider, plugin and native-dependency releases
//! only), with the manifest built here as JCS and its file digests SHA-256 of literal bytes. The oracle of an activation
//! is the independent reader `release::admitted_role_release`, keyed by `("kms", "nv-stx-kms")` written out here, plus
//! the link text and the generation file's bytes and mode read with `std::fs`.
//!
//! ALLOW: an activation bound to the latest `activating` record writes `roles/kms/active` then
//! `roles/kms/generation` (the record's generation), and a second one moves both; a re-run is idempotent; a crash
//! between the link and the generation is finished by a re-run. DENY: every other role target (reserved), a manifest
//! that does not list `nv-stx-kms.service` (Q-b) or is not a kms-service release, a generation not greater than the
//! current one (a rollback), an expected generation that is not the current one, a fold that goes backwards, and a
//! `journal_seq` that is not the role's latest `activating` record of this artifact. Each DENY leaves the link and the
//! generation as they were.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)] // tests; SEAM-01 §3.11

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

use nv_stx_config::provider_run::Fold;
use nv_stx_config::role_activation::{self, ActivationState, RoleActivation, RoleFold};
use nv_stx_package::ArtifactDigest;
use nv_stx_package::digest::hex;
use nv_stx_package::json::jcs;
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::topology::ServiceRole;
use serde_json::{Value, json};

use super::tests::{Bed, CrashAt, F, NoSystemctl, bed, files, manifest, mode, result, stage_in};
use super::{Failpoint, InstallPorts, NoFailpoints};
use crate::queue::Refusal;
use crate::release::{CARD_STATE, ReleaseRoot};
use crate::unit_control::{Done, JournalSource, drain_queue_with};

const ND: &str = "nd_01h00000000000000000000000";

/// The persisted epoch the fake journal reports, and every request expects.
const EPOCH: u64 = 3;

/// The KMS role's unit and entrypoint, spelled out (not read from the compiled row).
const KMS_UNIT: &str = "nv-stx-kms.service";
const KMS_EP: &str = "nv-stx-kms";

fn op(n: u32) -> String {
    format!("op_01h{n:0>23}")
}

/// A fake host journal: the persisted epoch and `RoleActivation` frames `(seq, payload)`.
struct Journal(Vec<(u64, Vec<u8>)>);

impl JournalSource for Journal {
    fn persisted(&mut self) -> Result<DevelopmentEpoch, Refusal> {
        Ok(DevelopmentEpoch::new(EPOCH).unwrap())
    }
    fn installations(&mut self) -> Result<Fold, Refusal> {
        panic!("a role activation read the 0x8032 records");
    }
    fn role_activations(&mut self) -> Result<BTreeMap<u16, RoleFold>, Refusal> {
        role_activation::fold(self.0.iter().map(|(seq, p)| role_activation::Frame {
            seq: *seq,
            record_type: role_activation::RECORD_TYPE,
            payload_version: 1,
            payload: p,
        }))
        .map_err(|e| Refusal::refused(e.to_string()))
    }
}

/// The KMS role's `RoleActivation` frame at `seq`, encoded by the one codec.
fn at(seq: u64, d: &ArtifactDigest, generation: u64, state: ActivationState) -> (u64, Vec<u8>) {
    let r = RoleActivation {
        role: ServiceRole::Kms,
        artifact: *d,
        generation: NonZeroU64::new(generation).unwrap(),
        state,
    };
    (seq, role_activation::encode(&r).unwrap())
}

/// The kms-service release files: the entrypoint, the shared files (the data file's bytes `salt`, so each release is
/// distinct) and the unit file.
fn kms_files(salt: &[u8]) -> Vec<F> {
    let mut fs = files(KMS_EP);
    assert_eq!(fs[3].0, "lib/deep/data.bin");
    fs[3].1 = salt.to_vec();
    fs.push((
        "units/nv-stx-kms.service",
        b"[Unit]\nDescription=nv-stx-kms\n".to_vec(),
        "0444",
    ));
    fs
}

/// The JCS manifest of a `kind` / `class` release listing `fs` and the units `units`.
fn kms_manifest(kind: &str, class: &str, fs: &[F], units: &[&str]) -> Vec<u8> {
    let mut v: Value = serde_json::from_slice(&manifest(kind, class, KMS_EP, fs)).unwrap();
    let unit_file = fs
        .iter()
        .find(|(p, _, _)| *p == "units/nv-stx-kms.service")
        .unwrap();
    v["units"] = Value::Array(
        units
            .iter()
            .map(|u| {
                json!({"unit": u, "path": unit_file.0,
                       "sha256": hex(&nv_stx_package::sha256(&unit_file.1))})
            })
            .collect(),
    );
    jcs(&v).unwrap()
}

/// Lays out `releases/<hex>/` by hand as InstallRelease would leave it: root (this process's) 0755 directories and the
/// manifest's 0444 or 0555 files.
fn install_by_hand(b: &Bed, d: &ArtifactDigest, fs: &[F]) {
    let rel = b.state.join(format!("releases/{}", hex(&d.0)));
    for (p, bytes, m) in fs {
        let f = rel.join(p);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(&f, bytes).unwrap();
        mode(&f, if *m == "0555" { 0o555 } else { 0o444 });
    }
    fn dirs(p: &Path) {
        mode(p, 0o755);
        for e in std::fs::read_dir(p).unwrap() {
            let e = e.unwrap();
            if e.file_type().unwrap().is_dir() {
                dirs(&e.path());
            }
        }
    }
    dirs(&rel);
}

/// A staged and installed kms-service release listing `nv-stx-kms.service`; `salt` makes each release distinct.
fn kms_release(b: &Bed, salt: &[u8]) -> ArtifactDigest {
    let fs = kms_files(salt);
    let m = kms_manifest("kms-service", "kms-service", &fs, &[KMS_UNIT]);
    let d = stage_in(&b.state, &m, &fs);
    install_by_hand(b, &d, &fs);
    d
}

fn put(b: &Bed, id: &str, seq: u64, target: Value, d: &ArtifactDigest, generation: u64) {
    let v = json!({"schema": "nv-stx.helper-request.v1", "request_id": id, "node_id": ND, "journal_seq": seq,
                   "expected_development_epoch": EPOCH,
                   "action": {"verb": "activate_generation", "target": target, "artifact": d.to_string(),
                              "generation": generation}});
    let p = b.dir.join(format!("run/nv-stx/helper/queue/{id}.json"));
    std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
    mode(&p, 0o600);
}

fn run_with(
    b: &Bed,
    journal: &[(u64, Vec<u8>)],
    ports: &mut dyn InstallPorts,
) -> Result<Done, Refusal> {
    drain_queue_with(
        &b.host,
        &mut NoSystemctl,
        &mut Journal(journal.to_vec()),
        ports,
    )
}

/// Queues and runs one KMS role activation bound to `seq`.
fn activate(
    b: &Bed,
    id: &str,
    seq: u64,
    d: &ArtifactDigest,
    generation: u64,
    journal: &[(u64, Vec<u8>)],
) -> Result<Done, Refusal> {
    put(b, id, seq, json!({"role": "kms"}), d, generation);
    run_with(b, journal, &mut NoFailpoints)
}

/// The independent reader's admitted KMS release.
fn admitted(b: &Bed) -> Result<ArtifactDigest, String> {
    crate::release::admitted_role_release(
        &ReleaseRoot {
            root: &b.host.root,
            root_path: &b.dir,
            state: &CARD_STATE,
            owner_uid: b.uid,
        },
        ("kms", KMS_EP),
    )
}

fn link(b: &Bed) -> Option<String> {
    std::fs::read_link(b.state.join("roles/kms/active"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

fn generation(b: &Bed) -> Option<String> {
    std::fs::read_to_string(b.state.join("roles/kms/generation")).ok()
}

/// The link and generation are `d`'s at `g`, as the independent reader and `std::fs` read them.
fn active_at(b: &Bed, d: &ArtifactDigest, g: u64) {
    assert_eq!(admitted(b), Ok(*d));
    assert_eq!(link(b), Some(format!("../../releases/{}", hex(&d.0))));
    assert_eq!(generation(b), Some(format!("{g}\n")));
    let gm = std::fs::metadata(b.state.join("roles/kms/generation")).unwrap();
    assert_eq!((gm.permissions().mode() & 0o7777, gm.uid()), (0o444, b.uid));
    for dir in ["roles", "roles/kms"] {
        let m = std::fs::metadata(b.state.join(dir)).unwrap();
        assert_eq!(m.permissions().mode() & 0o7777, 0o755, "{dir}");
    }
    assert!(!b.state.join("roles/kms/active.tmp").exists());
}

/// A refusal with `code` naming `cause`, recorded in the result, and the link and generation as `before`.
fn refused(
    b: &Bed,
    id: &str,
    r: Result<Done, Refusal>,
    code: &str,
    cause: &str,
    before: &(Option<String>, Option<String>),
) {
    let e = r.unwrap_err();
    assert_eq!(e.code, code, "{}", e.detail);
    assert!(
        e.detail.contains(cause),
        "{} does not name {cause}",
        e.detail
    );
    assert_eq!(result(b, id)["outcome"], "refused");
    assert_eq!(&(link(b), generation(b)), before, "the role state changed");
}

/// ALLOW: the first activation (expected 0, record generation 1) writes the link and then the generation; a re-run is
/// Executed and changes nothing; a second activation of another release (expected 1, record generation 2) moves both.
#[test]
fn b0_allow_kms_activation_writes_active_and_generation() {
    use ActivationState::{Activating, Active};
    let b = bed();
    let d1 = kms_release(&b, b"{\"r\":1}");
    let j1 = vec![at(5, &d1, 1, Activating)];
    assert_eq!(activate(&b, &op(1), 5, &d1, 0, &j1), Ok(Done::Executed));
    assert_eq!(result(&b, &op(1))["outcome"], "executed");
    active_at(&b, &d1, 1);
    // a re-run of the same activation (a new request ID) is Executed and idempotent
    assert_eq!(activate(&b, &op(2), 5, &d1, 0, &j1), Ok(Done::Executed));
    assert!(
        result(&b, &op(2))["detail"]
            .as_str()
            .unwrap()
            .contains("already active")
    );
    active_at(&b, &d1, 1);
    let d2 = kms_release(&b, b"{\"r\":2}");
    assert_ne!(d1, d2);
    let j2 = vec![
        at(5, &d1, 1, Activating),
        at(6, &d1, 1, Active),
        at(8, &d2, 2, Activating),
    ];
    assert_eq!(activate(&b, &op(3), 8, &d2, 1, &j2), Ok(Done::Executed));
    active_at(&b, &d2, 2);
}

/// ALLOW (ruling 2, C2 and C3): a crash after the link and before the generation leaves the link at the new release
/// and the generation as it was; a re-run of the same request finishes it. Both for a first activation and a later one.
#[test]
fn b0_allow_a_crash_between_link_and_generation_is_finished_by_a_rerun() {
    use ActivationState::{Activating, Active};
    let b = bed();
    let d1 = kms_release(&b, b"{\"r\":1}");
    let j1 = vec![at(5, &d1, 1, Activating)];
    put(&b, &op(1), 5, json!({"role": "kms"}), &d1, 0);
    let crashed = catch_unwind(AssertUnwindSafe(|| {
        run_with(&b, &j1, &mut CrashAt(Failpoint::BeforeGeneration))
    }));
    assert!(crashed.is_err(), "the failpoint was never reached");
    assert_eq!(link(&b), Some(format!("../../releases/{}", hex(&d1.0))));
    assert_eq!(generation(&b), None);
    assert_eq!(activate(&b, &op(2), 5, &d1, 0, &j1), Ok(Done::Executed));
    active_at(&b, &d1, 1);
    let d2 = kms_release(&b, b"{\"r\":2}");
    let j2 = vec![
        at(5, &d1, 1, Activating),
        at(6, &d1, 1, Active),
        at(8, &d2, 3, Activating),
    ];
    put(&b, &op(3), 8, json!({"role": "kms"}), &d2, 1);
    let crashed = catch_unwind(AssertUnwindSafe(|| {
        run_with(&b, &j2, &mut CrashAt(Failpoint::BeforeGeneration))
    }));
    assert!(crashed.is_err());
    assert_eq!(link(&b), Some(format!("../../releases/{}", hex(&d2.0))));
    assert_eq!(generation(&b), Some("1\n".to_owned()));
    // the retry writes the record's generation, which may skip (here 3 over 1)
    assert_eq!(activate(&b, &op(4), 8, &d2, 1, &j2), Ok(Done::Executed));
    active_at(&b, &d2, 3);
}

/// DENY: every role target but kms is reserved and refused by the request parser, before any journal read or write.
#[test]
fn b0_deny_every_other_role_target_as_reserved() {
    let b = bed();
    let d = kms_release(&b, b"{}");
    for (n, role) in ["lb", "storage", "agent", "console", "verifier", "frontend"]
        .into_iter()
        .enumerate()
    {
        let id = op(u32::try_from(n).unwrap() + 1);
        put(&b, &id, 5, json!({ "role": role }), &d, 0);
        // a journal that would authorize kms: the refusal is the target's, not the binding's
        let e = run_with(
            &b,
            &[at(5, &d, 1, ActivationState::Activating)],
            &mut NoFailpoints,
        )
        .unwrap_err();
        assert_eq!(e.code, "DEP_HELPER_REFUSED");
        assert!(e.detail.contains("reserved"), "{role}: {}", e.detail);
        assert!(!b.state.join("roles").exists(), "{role} created roles/");
    }
}

/// DENY (Q-b): a kms-service release whose manifest does not list `nv-stx-kms.service` (no unit, or another unit), and
/// a release of another kind or class, are refused before anything under `roles/` changes.
#[test]
fn b0_deny_a_manifest_without_the_kms_unit_or_of_another_kind() {
    let b = bed();
    let none = (None, None);
    for (n, (kind, class, units, cause)) in [
        (
            "kms-service",
            "kms-service",
            vec![],
            "lists no unit nv-stx-kms.service",
        ),
        (
            "kms-service",
            "kms-service",
            vec!["nv-stx-lb.service"],
            "lists no unit nv-stx-kms.service",
        ),
        (
            "provider",
            "product-service-provider",
            vec![KMS_UNIT],
            "is not activated as role kms",
        ),
        (
            "kms-service",
            "data-service",
            vec![KMS_UNIT],
            "is not activated as role kms",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let fs = kms_files(format!("release {n}").as_bytes());
        let m = kms_manifest(kind, class, &fs, &units);
        let d = stage_in(&b.state, &m, &fs);
        install_by_hand(&b, &d, &fs);
        let id = op(u32::try_from(n).unwrap() + 1);
        let r = activate(
            &b,
            &id,
            5,
            &d,
            0,
            &[at(5, &d, 1, ActivationState::Activating)],
        );
        refused(&b, &id, r, "DEP_HELPER_REFUSED", cause, &none);
    }
}

/// DENY (the Q2 lift's monotonic generation): with the role at generation 2, a record generation not greater than the
/// expected current one (equal), an expected generation that is not the current one, and a journal whose generation
/// goes back are refused, and the link and generation stay at generation 2.
#[test]
fn b0_deny_a_non_increasing_generation() {
    use ActivationState::Activating;
    let b = bed();
    let d1 = kms_release(&b, b"{\"r\":1}");
    let d2 = kms_release(&b, b"{\"r\":2}");
    // the role at generation 2 (an activating record whose outcome the agent has not journalled yet)
    assert_eq!(
        activate(&b, &op(1), 5, &d1, 0, &[at(5, &d1, 2, Activating)]),
        Ok(Done::Executed)
    );
    active_at(&b, &d1, 2);
    let before = (link(&b), generation(&b));
    // a record at the current generation: a rollback, refused
    let r = activate(
        &b,
        &op(2),
        8,
        &d2,
        2,
        &[at(5, &d1, 2, Activating), at(8, &d2, 2, Activating)],
    );
    refused(
        &b,
        &op(2),
        r,
        "DEP_GENERATION_CONFLICT",
        "is not greater than the expected current generation 2",
        &before,
    );
    // an expected generation that is not the current one
    let r = activate(
        &b,
        &op(3),
        8,
        &d2,
        1,
        &[at(5, &d1, 2, Activating), at(8, &d2, 3, Activating)],
    );
    refused(
        &b,
        &op(3),
        r,
        "DEP_GENERATION_CONFLICT",
        "expected generation 1, but role kms is at generation 2",
        &before,
    );
    // a journal whose generation goes back is refused whole
    let r = activate(
        &b,
        &op(4),
        8,
        &d2,
        2,
        &[at(5, &d1, 2, Activating), at(8, &d2, 1, Activating)],
    );
    refused(&b, &op(4), r, "DEP_HELPER_REFUSED", "goes back", &before);
    // PRESERVE: the paired increasing activation is executed
    assert_eq!(
        activate(
            &b,
            &op(5),
            8,
            &d2,
            2,
            &[at(5, &d1, 2, Activating), at(8, &d2, 3, Activating)]
        ),
        Ok(Done::Executed)
    );
    active_at(&b, &d2, 3);
}

/// DENY: the activation is authorized only by the KMS role's latest `RoleActivation` record, `activating`, of this
/// artifact, at the request's `journal_seq`: no record, a seq that is not the latest record, an `active` or `failed`
/// record and another artifact are refused, and nothing under `roles/` is written.
#[test]
fn b0_deny_an_activation_not_bound_to_the_latest_activating_record() {
    use ActivationState::{Activating, Active, Failed};
    let b = bed();
    let d = kms_release(&b, b"{\"r\":1}");
    let other = kms_release(&b, b"{\"r\":2}");
    let none = (None, None);
    for (n, (seq, journal, cause)) in [
        (5, vec![], "names no RoleActivation record of role kms"),
        (
            99,
            vec![at(5, &d, 1, Activating)],
            "journal_seq 99 is not role kms's latest RoleActivation record (seq 5)",
        ),
        (
            5,
            vec![at(5, &d, 1, Activating), at(6, &d, 1, Failed)],
            "journal_seq 5 is not role kms's latest RoleActivation record (seq 6)",
        ),
        (
            6,
            vec![at(5, &d, 1, Activating), at(6, &d, 1, Active)],
            "is active, not activating",
        ),
        (
            6,
            vec![at(5, &d, 1, Activating), at(6, &d, 1, Failed)],
            "is failed, not activating",
        ),
        (
            5,
            vec![at(5, &other, 1, Activating)],
            "artifact is not the release of the activating RoleActivation record",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let id = op(u32::try_from(n).unwrap() + 1);
        let r = activate(&b, &id, seq, &d, 0, &journal);
        refused(&b, &id, r, "DEP_HELPER_REFUSED", cause, &none);
        assert!(!b.state.join("roles").exists());
    }
}
