//! `ActivateGeneration` of the KMS role (KMS launch token slice (b0); the SEAM-19 co-owners' Q2 lift, Q-b and ruling 2
//! of 13 November 2026), in `install_tests`' temporary root laid out as a card, with a fake host journal of
//! `RoleActivation` frames folded by the one fold.
//!
//! The release tree is laid out by hand (as (b0) did, before InstallRelease took kms-service releases), with the
//! manifest built here as JCS and its file digests SHA-256 of literal bytes. The oracle of an activation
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
//!
//! Slice (b1), the co-owners' ruling 3: every (b0) test runs on a KMS card ([`kms_bed`]: the bed's `/etc/passwd`, read
//! beneath its root, holds the `nvstx-kms` account). ALLOW: InstallRelease installs a kms-service release, inertly (no
//! systemctl call, nothing under `roles/`), and the installed release then activates. DENY: every kind InstallRelease
//! still does not install, and a kms activation on a node without the `nvstx-kms` account (absent, untrusted or no
//! `/etc/passwd`).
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
use nv_stx_package::manifest::ArtifactKind;
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::topology::ServiceRole;
use serde_json::{Value, json};

use super::tests::{Bed, CrashAt, F, NoSystemctl, bed, files, manifest, mode, result, stage_in};
use super::{Failpoint, InstallPorts, NoFailpoints};
use crate::prepare::ChildStatus;
use crate::queue::Refusal;
use crate::release::{CARD_STATE, ReleaseRoot};
use crate::unit_control::{Call, Done, JournalSource, Systemctl, drain_queue_with};

const ND: &str = "nd_01h00000000000000000000000";

/// The persisted epoch the fake journal reports, and every request expects.
const EPOCH: u64 = 3;

/// The KMS role's unit and entrypoint, spelled out (not read from the compiled row).
const KMS_UNIT: &str = "nv-stx-kms.service";
const KMS_EP: &str = "nv-stx-kms";

/// The KMS unit's account (the shipped unit's `User=`), spelled out (not read from the compiled row).
const KMS_PW: &str =
    "nvstx-kms:x:991:991:nv-stx key management service:/var/lib/nv-stx/kms:/usr/sbin/nologin";

/// Writes the bed's `/etc/passwd` (0644, beneath its root, never the host's): the base entries and the agent's, plus
/// `nvstx-kms` when `kms_account`.
fn write_passwd(b: &Bed, kms_account: bool) {
    let etc = b.dir.join("etc");
    std::fs::create_dir_all(&etc).unwrap();
    mode(&etc, 0o755);
    let mut text = format!("{}{}\n", crate::tests::BASE_PASSWD, crate::tests::AGENT_PW);
    if kms_account {
        text.push_str(KMS_PW);
        text.push('\n');
    }
    std::fs::write(etc.join("passwd"), text).unwrap();
    mode(&etc.join("passwd"), 0o644);
}

/// A bed laid out as a KMS card: its `/etc/passwd` holds the `nvstx-kms` account (slice (b1), the interim eligibility
/// signal). Every (b0) test runs on one.
fn kms_bed() -> Bed {
    let b = bed();
    write_passwd(&b, true);
    b
}

/// A systemd stand-in that records every call and runs none.
#[derive(Default)]
struct Rec(Vec<Call>);

impl Systemctl for Rec {
    fn run(&mut self, call: Call) -> Result<ChildStatus, Refusal> {
        self.0.push(call);
        Ok(ChildStatus::Exited(0))
    }
}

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
    let b = kms_bed();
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
    let b = kms_bed();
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

/// DENY: every role target but kms, storage (activated since the XO's q134; its own tests below) and lb (since S4.22)
/// is reserved and refused by the request parser, before any journal read or write.
#[test]
fn b0_deny_every_other_role_target_as_reserved() {
    let b = kms_bed();
    let d = kms_release(&b, b"{}");
    for (n, role) in ["plugin-worker", "agent", "console", "verifier", "frontend"]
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
    let b = kms_bed();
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
    let b = kms_bed();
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
    let b = kms_bed();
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

/// Queues and runs one InstallRelease of `d`, with `sys` recording any systemctl call.
fn install(b: &Bed, id: &str, d: &ArtifactDigest, sys: &mut Rec) -> Result<Done, Refusal> {
    let v = json!({"schema": "nv-stx.helper-request.v1", "request_id": id, "node_id": ND, "journal_seq": 7,
                   "expected_development_epoch": EPOCH,
                   "action": {"verb": "install_release", "artifact": d.to_string()}});
    let p = b.dir.join(format!("run/nv-stx/helper/queue/{id}.json"));
    std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
    mode(&p, 0o600);
    drain_queue_with(&b.host, sys, &mut Journal(Vec::new()), &mut NoFailpoints)
}

/// Nothing an install may not do happened: no systemctl call, nothing under `roles/`, no runtime drop-in or launch
/// directory, and the independent role reader admits no release.
fn inert(b: &Bed, sys: &Rec) {
    assert!(sys.0.is_empty(), "systemctl ran: {:?}", sys.0);
    assert!(!b.state.join("roles").exists(), "roles/ was written");
    assert!(
        !b.dir.join("run/systemd").exists(),
        "a runtime unit drop-in was written"
    );
    assert!(!b.dir.join("run/nv-stx/helper/launch").exists());
    assert!(admitted(b).is_err());
}

/// ALLOW (slice (b1), ruling 3): InstallRelease installs a kms-service release into `releases/<hex>` (each listed file
/// root-owned with its manifest mode and bytes), on a node that is not a KMS card (eligibility is not an install
/// check), inertly; a second install is "already installed". The installed release then activates on a KMS card.
#[test]
fn b1_allow_a_kms_service_release_installs_inertly_and_then_activates() {
    let b = bed();
    let fs = kms_files(b"{\"r\":1}");
    let d = stage_in(
        &b.state,
        &kms_manifest("kms-service", "kms-service", &fs, &[KMS_UNIT]),
        &fs,
    );
    let mut sys = Rec::default();
    assert_eq!(install(&b, &op(1), &d, &mut sys), Ok(Done::Executed));
    assert_eq!(result(&b, &op(1))["outcome"], "executed");
    let rel = b.state.join(format!("releases/{}", hex(&d.0)));
    for (p, bytes, m) in &fs {
        let f = rel.join(p);
        assert_eq!(&std::fs::read(&f).unwrap(), bytes, "{p}");
        let md = std::fs::metadata(&f).unwrap();
        let want = if *m == "0555" { 0o555 } else { 0o444 };
        assert_eq!(
            (md.permissions().mode() & 0o7777, md.uid()),
            (want, b.uid),
            "{p}"
        );
    }
    assert!(
        !b.state
            .join(format!("releases/.tmp-{}", hex(&d.0)))
            .exists()
    );
    inert(&b, &sys);
    assert_eq!(install(&b, &op(2), &d, &mut sys), Ok(Done::Executed));
    assert!(
        result(&b, &op(2))["detail"]
            .as_str()
            .unwrap()
            .contains("already installed")
    );
    inert(&b, &sys);
    // the release InstallRelease left is the one the role activation verifies (no hand-laid tree)
    write_passwd(&b, true);
    let j = vec![at(5, &d, 1, ActivationState::Activating)];
    assert_eq!(activate(&b, &op(3), 5, &d, 0, &j), Ok(Done::Executed));
    active_at(&b, &d, 1);
}

/// DENY (slice (b1)): every kind InstallRelease still does not install (all but provider, plugin, native-dependency,
/// kms-service, since storage admission PR2 data-service, and since OQ-D0-17 (B) slice 2 third-party-runtime, whose
/// own tests are below) is refused, even on a KMS card, and leaves no release, no `roles/` and no systemctl call.
#[test]
fn b1_deny_install_of_every_kind_install_release_does_not_take() {
    let takes = [
        ArtifactKind::Provider,
        ArtifactKind::Plugin,
        ArtifactKind::NativeDependency,
        ArtifactKind::KmsService,
        ArtifactKind::DataService,
        ArtifactKind::ThirdPartyRuntime,
    ];
    let others: Vec<ArtifactKind> = ArtifactKind::ALL
        .into_iter()
        .filter(|k| !takes.contains(k))
        .collect();
    // core, management-service and profile, spelled out
    assert_eq!(
        others,
        [
            ArtifactKind::Core,
            ArtifactKind::ManagementService,
            ArtifactKind::Profile
        ],
        "{others:?}"
    );
    for (n, kind) in others.into_iter().enumerate() {
        let b = kms_bed();
        let mut fs = files(KMS_EP);
        fs[3].1 = kind.as_str().as_bytes().to_vec();
        let d = stage_in(
            &b.state,
            &manifest(kind.as_str(), kind.as_str(), KMS_EP, &fs),
            &fs,
        );
        let id = op(u32::try_from(n).unwrap() + 1);
        let mut sys = Rec::default();
        let e = install(&b, &id, &d, &mut sys).unwrap_err();
        assert_eq!(e.code, "DEP_HELPER_REFUSED", "{kind}: {}", e.detail);
        assert!(
            e.detail.contains("is not installed by InstallRelease"),
            "{kind}: {}",
            e.detail
        );
        assert_eq!(result(&b, &id)["outcome"], "refused");
        assert!(!b.state.join(format!("releases/{}", hex(&d.0))).exists());
        assert!(
            !b.state
                .join(format!("releases/.tmp-{}", hex(&d.0)))
                .exists()
        );
        inert(&b, &sys);
    }
}

/// DENY (slice (b1), ruling 3): a kms activation on a node that is not a KMS card is refused before anything under
/// `roles/` is written: no `/etc/passwd`, one without the `nvstx-kms` account, and an untrusted one that holds it.
/// ALLOW: the same request is executed once the account is in a trusted `/etc/passwd`.
#[test]
fn b1_deny_kms_activation_on_a_node_without_the_kms_account() {
    let b = bed();
    let d = kms_release(&b, b"{\"r\":1}");
    let j = vec![at(5, &d, 1, ActivationState::Activating)];
    let none = (None, None);
    let r = activate(&b, &op(1), 5, &d, 0, &j);
    refused(&b, &op(1), r, "DEP_HELPER_REFUSED", "etc/passwd", &none);
    assert!(!b.state.join("roles").exists());
    write_passwd(&b, false);
    let r = activate(&b, &op(2), 5, &d, 0, &j);
    refused(
        &b,
        &op(2),
        r,
        "DEP_HELPER_REFUSED",
        "this node is not a kms card: the nvstx-kms account of nv-stx-kms.service is not in /etc/passwd",
        &none,
    );
    assert!(!b.state.join("roles").exists());
    write_passwd(&b, true);
    mode(&b.dir.join("etc/passwd"), 0o666);
    let r = activate(&b, &op(3), 5, &d, 0, &j);
    refused(
        &b,
        &op(3),
        r,
        "DEP_HELPER_REFUSED",
        "/etc/passwd is not trusted",
        &none,
    );
    assert!(!b.state.join("roles").exists());
    mode(&b.dir.join("etc/passwd"), 0o644);
    assert_eq!(activate(&b, &op(4), 5, &d, 0, &j), Ok(Done::Executed));
    active_at(&b, &d, 1);
}

// ---------------------------------------------------------------------------------------------------------------
// Storage is an activated role (storage admission without an agent restart, PR1; the XO's q134): the storage target is
// read and activated as kms's is. The unit, entrypoint and account are spelled out here (the storage row's
// `packaging/storage` values), not read from the compiled row.

const STORAGE_UNIT: &str = "nv-stx-storage.service";
const STORAGE_EP: &str = "nv-stx-storage";
const STORAGE_PW: &str =
    "nvstx-storage:x:992:992:nv-stx storage:/var/lib/nv-stx/storage:/usr/sbin/nologin";

/// A bed whose `/etc/passwd` holds the `nvstx-storage` account (a storage card) when `storage_account`.
fn storage_bed(storage_account: bool) -> Bed {
    let b = bed();
    let etc = b.dir.join("etc");
    std::fs::create_dir_all(&etc).unwrap();
    mode(&etc, 0o755);
    let mut text = format!("{}{}\n", crate::tests::BASE_PASSWD, crate::tests::AGENT_PW);
    if storage_account {
        text.push_str(STORAGE_PW);
        text.push('\n');
    }
    std::fs::write(etc.join("passwd"), text).unwrap();
    mode(&etc.join("passwd"), 0o644);
    b
}

/// A staged and installed data-service release whose manifest lists `nv-stx-storage.service` and `bin/nv-stx-storage`.
fn storage_release(b: &Bed) -> ArtifactDigest {
    storage_release_pinning(b, &[])
}

/// [`storage_release`] whose manifest pins each `(name, digest)` as a native-dependency (none: `dependencies` as the
/// fixture writes it).
fn storage_release_pinning(b: &Bed, deps: &[(&str, &ArtifactDigest)]) -> ArtifactDigest {
    let mut fs = files(STORAGE_EP);
    fs.push((
        "units/nv-stx-storage.service",
        b"[Unit]\nDescription=nv-stx-storage\n".to_vec(),
        "0444",
    ));
    let mut v: Value =
        serde_json::from_slice(&manifest("data-service", "data-service", STORAGE_EP, &fs)).unwrap();
    let unit_file = fs.last().unwrap();
    v["units"] = json!([{"unit": STORAGE_UNIT, "path": unit_file.0,
                         "sha256": hex(&nv_stx_package::sha256(&unit_file.1))}]);
    if !deps.is_empty() {
        v["dependencies"] = deps
            .iter()
            .map(|(n, d)| json!({"name": n, "artifact_kind": "native-dependency", "artifact_digest": d.to_string()}))
            .collect();
    }
    let m = jcs(&v).unwrap();
    let d = stage_in(&b.state, &m, &fs);
    install_by_hand(b, &d, &fs);
    d
}

/// The storage role's `RoleActivation` frame at `seq`, encoded by the one codec.
fn s_at(seq: u64, d: &ArtifactDigest, generation: u64, state: ActivationState) -> (u64, Vec<u8>) {
    let r = RoleActivation {
        role: ServiceRole::Storage,
        artifact: *d,
        generation: NonZeroU64::new(generation).unwrap(),
        state,
    };
    (seq, role_activation::encode(&r).unwrap())
}

fn s_state(b: &Bed) -> (Option<String>, Option<String>) {
    (
        std::fs::read_link(b.state.join("roles/storage/active"))
            .ok()
            .map(|p| p.to_string_lossy().into_owned()),
        std::fs::read_to_string(b.state.join("roles/storage/generation")).ok(),
    )
}

/// ALLOW (it was refused while storage's row was `NotYet`): on a storage card, `ActivateGeneration { role: storage }`
/// bound to storage's latest `activating` record writes `roles/storage/active` then `roles/storage/generation`, read
/// back by the independent reader keyed by `("storage", "nv-stx-storage")`. DENY: the same request on a node without
/// the `nvstx-storage` account, and one bound to a kms record, change nothing under `roles/`.
#[test]
fn storage_activation_verb_is_accepted_on_a_storage_card_only() {
    // DENY: not a storage card
    let b = storage_bed(false);
    let d = storage_release(&b);
    let j = vec![s_at(5, &d, 1, ActivationState::Activating)];
    put(&b, &op(1), 5, json!({"role": "storage"}), &d, 0);
    let e = run_with(&b, &j, &mut NoFailpoints).unwrap_err();
    assert_eq!(e.code, "DEP_HELPER_REFUSED");
    assert!(
        e.detail
            .contains("the nvstx-storage account of nv-stx-storage.service is not in /etc/passwd"),
        "{}",
        e.detail
    );
    assert!(!b.state.join("roles").exists());
    // DENY: the journal_seq names kms's record, not storage's
    let b = storage_bed(true);
    let d = storage_release(&b);
    put(&b, &op(2), 5, json!({"role": "storage"}), &d, 0);
    let e = run_with(
        &b,
        &[at(5, &d, 1, ActivationState::Activating)],
        &mut NoFailpoints,
    )
    .unwrap_err();
    assert_eq!(e.code, "DEP_HELPER_REFUSED", "{}", e.detail);
    assert!(
        e.detail
            .contains("names no RoleActivation record of role storage"),
        "{}",
        e.detail
    );
    assert_eq!(s_state(&b), (None, None));
    // ALLOW
    put(&b, &op(3), 5, json!({"role": "storage"}), &d, 0);
    assert_eq!(run_with(&b, &j, &mut NoFailpoints), Ok(Done::Executed));
    assert_eq!(result(&b, &op(3))["outcome"], "executed");
    assert_eq!(
        s_state(&b),
        (
            Some(format!("../../releases/{}", hex(&d.0))),
            Some("1\n".to_owned())
        )
    );
    assert_eq!(
        crate::release::admitted_role_release(
            &ReleaseRoot {
                root: &b.host.root,
                root_path: &b.dir,
                state: &CARD_STATE,
                owner_uid: b.uid,
            },
            ("storage", STORAGE_EP),
        ),
        Ok(d)
    );
}

/// The CP-012 EC native-dependency's name and release, spelled out (the SEAM-19 owner's ruling P2, 23 November 2026).
const EC_ND: &str = "cp-012-ec";
const EC_ND_1: &str = "cp-012-ec-0.1.0-aaaaaaaaaaaa";

/// ALLOW (the SEAM-19 owner's ruling P2 of 23 November 2026, CP-012 PR 3a): a storage release pinning an installed,
/// verified native-dependency activates; nothing is bound (a role has no bind location: no `installations/` link and
/// nothing beneath `roles/storage/` but the link and generation). DENY (condition 2): the same activation of a storage
/// release pinning a digest that is not on the card is refused with `DEP_DEPENDENCY_MISSING`, changing nothing.
#[test]
fn storage_activation_verifies_a_pinned_native_dependency_and_binds_nothing() {
    // DENY: the pinned native-dependency is not on the card
    let b = storage_bed(true);
    let missing: ArtifactDigest = format!("sha256:{}", "ab".repeat(32)).parse().unwrap();
    let d = storage_release_pinning(&b, &[(EC_ND, &missing)]);
    let j = vec![s_at(5, &d, 1, ActivationState::Activating)];
    put(&b, &op(1), 5, json!({"role": "storage"}), &d, 0);
    let e = run_with(&b, &j, &mut NoFailpoints).unwrap_err();
    assert_eq!(e.code, "DEP_DEPENDENCY_MISSING", "{}", e.detail);
    assert!(
        e.detail
            .contains("the native dependency cp-012-ec: its staged manifest"),
        "{}",
        e.detail
    );
    assert_eq!(s_state(&b), (None, None));
    // ALLOW: the pinned native-dependency installed (the InstallRelease verb) and verified
    let b = storage_bed(true);
    let nd = super::tests::native_dep::installed_nd(&b, 41, EC_ND, EC_ND_1, b"\x7fELF cp-012-ec");
    let d = storage_release_pinning(&b, &[(EC_ND, &nd)]);
    let j = vec![s_at(5, &d, 1, ActivationState::Activating)];
    put(&b, &op(2), 5, json!({"role": "storage"}), &d, 0);
    assert_eq!(run_with(&b, &j, &mut NoFailpoints), Ok(Done::Executed));
    assert_eq!(
        s_state(&b),
        (
            Some(format!("../../releases/{}", hex(&d.0))),
            Some("1\n".to_owned())
        )
    );
    let installs = b.state.join("installations");
    assert!(
        !installs.exists() || std::fs::read_dir(&installs).unwrap().next().is_none(),
        "a role binds nothing"
    );
    let mut under: Vec<String> = std::fs::read_dir(b.state.join("roles/storage"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    under.sort();
    assert_eq!(under, ["active", "generation"]);
}

/// DENY (ruling P2: storage only): a kms-service release pinning the same installed native-dependency is still refused
/// at its activation, changing nothing.
#[test]
fn kms_activation_still_refuses_a_pinned_native_dependency() {
    let b = kms_bed();
    let nd = super::tests::native_dep::installed_nd(&b, 42, EC_ND, EC_ND_1, b"\x7fELF cp-012-ec");
    let fs = kms_files(b"pins");
    let mut v: Value = serde_json::from_slice(&kms_manifest(
        "kms-service",
        "kms-service",
        &fs,
        &[KMS_UNIT],
    ))
    .unwrap();
    v["dependencies"] = json!([{"name": EC_ND, "artifact_kind": "native-dependency",
                                "artifact_digest": nd.to_string()}]);
    let m = jcs(&v).unwrap();
    let d = stage_in(&b.state, &m, &fs);
    install_by_hand(&b, &d, &fs);
    let j = vec![at(5, &d, 1, ActivationState::Activating)];
    let r = activate(&b, &op(3), 5, &d, 0, &j);
    refused(
        &b,
        &op(3),
        r,
        "DEP_HELPER_REFUSED",
        "pins the native dependency cp-012-ec, which a role cannot bind",
        &(None, None),
    );
}

// ---------------------------------------------------------------------------------------------------------------
// Storage admission PR2: InstallRelease takes a data-service release, and the adopted link (a card whose storage link
// was laid down before storage was activated: the link, no `generation` file, and the agent's adopt-on-start record
// `active{storage, A, 1}`) is moved by the route's first activation to generation 2.

/// The data-service release files: the entrypoint, the shared files (the data file's bytes `salt`, so each release is
/// distinct) and the storage unit file.
fn storage_files(salt: &[u8]) -> Vec<F> {
    let mut fs = files(STORAGE_EP);
    assert_eq!(fs[3].0, "lib/deep/data.bin");
    fs[3].1 = salt.to_vec();
    fs.push((
        "units/nv-stx-storage.service",
        b"[Unit]\nDescription=nv-stx-storage\n".to_vec(),
        "0444",
    ));
    fs
}

/// The JCS manifest of a data-service release listing `fs` and `nv-stx-storage.service`.
fn storage_manifest(fs: &[F]) -> Vec<u8> {
    let mut v: Value =
        serde_json::from_slice(&manifest("data-service", "data-service", STORAGE_EP, fs)).unwrap();
    let unit_file = fs.last().unwrap();
    v["units"] = json!([{"unit": STORAGE_UNIT, "path": unit_file.0,
                         "sha256": hex(&nv_stx_package::sha256(&unit_file.1))}]);
    jcs(&v).unwrap()
}

/// A staged data-service release laid out by hand under `releases/<hex>` (a pre-activation card's release).
fn storage_release_salted(b: &Bed, salt: &[u8]) -> ArtifactDigest {
    let fs = storage_files(salt);
    let d = stage_in(&b.state, &storage_manifest(&fs), &fs);
    install_by_hand(b, &d, &fs);
    d
}

/// `roles/<role>/active` laid down by hand to `d`'s release (root 0755 directories), with no `generation` file: the
/// layout of a card whose link was written before its role was activated.
fn link_by_hand(b: &Bed, role: &str, d: &ArtifactDigest) {
    let dir = b.state.join("roles").join(role);
    std::fs::create_dir_all(&dir).unwrap();
    mode(&b.state.join("roles"), 0o755);
    mode(&dir, 0o755);
    std::os::unix::fs::symlink(format!("../../releases/{}", hex(&d.0)), dir.join("active"))
        .unwrap();
}

/// ALLOW (storage admission PR2): InstallRelease installs a data-service release into `releases/<hex>`, inertly (no
/// systemctl call, nothing under `roles/`), and on the adopted card (`roles/storage/active` laid down by hand to
/// release A, no `generation` file, the standing record `active{storage, A, 1}`) the route's first activation of the
/// installed release B, expected generation 1, bound to `activating{storage, B, 2}`, moves the link to B and writes
/// generation 2; the independent reader then admits B. A re-run is Executed and changes nothing.
#[test]
fn storage_adopted_link_activates_to_generation_2() {
    use ActivationState::{Activating, Active};
    let b = storage_bed(true);
    let a = storage_release_salted(&b, b"{\"r\":1}");
    let fs = storage_files(b"{\"r\":2}");
    let d = stage_in(&b.state, &storage_manifest(&fs), &fs);
    assert_ne!(a, d);
    let mut sys = Rec::default();
    assert_eq!(install(&b, &op(1), &d, &mut sys), Ok(Done::Executed));
    assert!(sys.0.is_empty(), "systemctl ran: {:?}", sys.0);
    assert!(!b.state.join("roles").exists(), "an install wrote roles/");
    let rel = b.state.join(format!("releases/{}", hex(&d.0)));
    for (p, bytes, _) in &fs {
        assert_eq!(&std::fs::read(rel.join(p)).unwrap(), bytes, "{p}");
    }
    link_by_hand(&b, "storage", &a);
    assert_eq!(
        s_state(&b),
        (Some(format!("../../releases/{}", hex(&a.0))), None)
    );
    let j = vec![s_at(4, &a, 1, Active), s_at(5, &d, 2, Activating)];
    put(&b, &op(2), 5, json!({"role": "storage"}), &d, 1);
    assert_eq!(run_with(&b, &j, &mut NoFailpoints), Ok(Done::Executed));
    assert_eq!(result(&b, &op(2))["outcome"], "executed");
    let moved = (
        Some(format!("../../releases/{}", hex(&d.0))),
        Some("2\n".to_owned()),
    );
    assert_eq!(s_state(&b), moved);
    assert_eq!(
        crate::release::admitted_role_release(
            &ReleaseRoot {
                root: &b.host.root,
                root_path: &b.dir,
                state: &CARD_STATE,
                owner_uid: b.uid,
            },
            ("storage", STORAGE_EP),
        ),
        Ok(d)
    );
    put(&b, &op(3), 5, json!({"role": "storage"}), &d, 1);
    assert_eq!(run_with(&b, &j, &mut NoFailpoints), Ok(Done::Executed));
    assert_eq!(s_state(&b), moved);
}

/// DENY (storage admission PR2: the adopted link is narrow). Each is refused "exists without its generation file"
/// and leaves the link and the absent generation as they were:
/// - storage, the standing generation-1 record names another release C than the link's A;
/// - storage, the standing record of A is generation 2, not 1 (not the adopt-on-start record);
/// - storage, the expected generation is 0, not the standing record's 1;
/// - kms (no `adopts_link`), the same layout as the ALLOW case: the link to A, no file, `active{kms, A, 1}`.
#[test]
fn storage_adopted_link_deny_anything_but_the_adopted_layout() {
    use ActivationState::{Activating, Active};
    type Frames = Vec<(u64, Vec<u8>)>;
    let b = storage_bed(true);
    let a = storage_release_salted(&b, b"{\"r\":1}");
    let c = storage_release_salted(&b, b"{\"r\":3}");
    let d = storage_release_salted(&b, b"{\"r\":2}");
    link_by_hand(&b, "storage", &a);
    let before = s_state(&b);
    let cases: [(Frames, u64, &str); 3] = [
        (
            vec![s_at(4, &c, 1, Active), s_at(5, &d, 2, Activating)],
            1,
            "another release",
        ),
        (
            vec![s_at(4, &a, 2, Active), s_at(5, &d, 3, Activating)],
            1,
            "generation 2",
        ),
        (
            vec![s_at(4, &a, 1, Active), s_at(5, &d, 2, Activating)],
            0,
            "expected 0",
        ),
    ];
    for (n, (j, expected, what)) in cases.into_iter().enumerate() {
        let id = op(u32::try_from(n).unwrap() + 1);
        put(&b, &id, 5, json!({"role": "storage"}), &d, expected);
        let r = run_with(&b, &j, &mut NoFailpoints);
        let e = r.unwrap_err();
        assert_eq!(e.code, "DEP_HELPER_REFUSED", "{what}: {}", e.detail);
        assert!(
            e.detail
                .contains("roles/storage/active exists without its generation file"),
            "{what}: {}",
            e.detail
        );
        assert_eq!(result(&b, &id)["outcome"], "refused", "{what}");
        assert_eq!(s_state(&b), before, "{what}: the role state changed");
    }
    // kms: the same layout never adopts
    let b = kms_bed();
    let a = kms_release(&b, b"{\"r\":1}");
    let d = kms_release(&b, b"{\"r\":2}");
    link_by_hand(&b, "kms", &a);
    let before = (link(&b), generation(&b));
    assert_eq!(before.1, None);
    let j = vec![at(4, &a, 1, Active), at(5, &d, 2, Activating)];
    let r = activate(&b, &op(9), 5, &d, 1, &j);
    refused(
        &b,
        &op(9),
        r,
        "DEP_HELPER_REFUSED",
        "roles/kms/active exists without its generation file",
        &before,
    );
}

/// ALLOW (storage admission PR2, review MAJOR): the adopted card's first activation crashes between the link's rename
/// and the generation write (`AfterLinkRename`): the link names B and there is still no `generation` file, under
/// `active{A, 1}` then `activating{B, 2}`. The re-run of the same request (expected 1, bound to the `activating`
/// record) finishes it: the link stays B and generation 2 is written, as the independent reader sees. DENY: the same
/// layout with the link naming a third release C (neither the standing record's A nor the request's B) is refused and
/// changes nothing; and kms, crashed the same way after an adopted-style link, is still refused (no `adopts_link`).
#[test]
fn storage_adopted_activation_interrupted_after_the_link_is_finished_by_a_rerun() {
    use ActivationState::{Activating, Active};
    let b = storage_bed(true);
    let a = storage_release_salted(&b, b"{\"r\":1}");
    let d = storage_release_salted(&b, b"{\"r\":2}");
    link_by_hand(&b, "storage", &a);
    let j = vec![s_at(4, &a, 1, Active), s_at(5, &d, 2, Activating)];
    put(&b, &op(1), 5, json!({"role": "storage"}), &d, 1);
    let crashed = catch_unwind(AssertUnwindSafe(|| {
        run_with(&b, &j, &mut CrashAt(Failpoint::AfterLinkRename))
    }));
    assert!(crashed.is_err(), "the failpoint was never reached");
    let to_d = Some(format!("../../releases/{}", hex(&d.0)));
    assert_eq!(s_state(&b), (to_d.clone(), None));
    put(&b, &op(2), 5, json!({"role": "storage"}), &d, 1);
    assert_eq!(run_with(&b, &j, &mut NoFailpoints), Ok(Done::Executed));
    assert_eq!(result(&b, &op(2))["outcome"], "executed");
    assert_eq!(s_state(&b), (to_d, Some("2\n".to_owned())));
    assert_eq!(
        crate::release::admitted_role_release(
            &ReleaseRoot {
                root: &b.host.root,
                root_path: &b.dir,
                state: &CARD_STATE,
                owner_uid: b.uid,
            },
            ("storage", STORAGE_EP),
        ),
        Ok(d)
    );
    // DENY: a link to a third release C
    let b = storage_bed(true);
    let a = storage_release_salted(&b, b"{\"r\":1}");
    let d = storage_release_salted(&b, b"{\"r\":2}");
    let c = storage_release_salted(&b, b"{\"r\":3}");
    link_by_hand(&b, "storage", &c);
    let before = s_state(&b);
    let j = vec![s_at(4, &a, 1, Active), s_at(5, &d, 2, Activating)];
    put(&b, &op(3), 5, json!({"role": "storage"}), &d, 1);
    let e = run_with(&b, &j, &mut NoFailpoints).unwrap_err();
    assert_eq!(e.code, "DEP_HELPER_REFUSED", "{}", e.detail);
    assert!(
        e.detail
            .contains("roles/storage/active exists without its generation file"),
        "{}",
        e.detail
    );
    assert_eq!(s_state(&b), before);
    // DENY: kms, link already at the request's release, no generation file
    let b = kms_bed();
    let a = kms_release(&b, b"{\"r\":1}");
    let d = kms_release(&b, b"{\"r\":2}");
    link_by_hand(&b, "kms", &d);
    let before = (link(&b), generation(&b));
    let j = vec![at(4, &a, 1, Active), at(5, &d, 2, Activating)];
    let r = activate(&b, &op(4), 5, &d, 1, &j);
    refused(
        &b,
        &op(4),
        r,
        "DEP_HELPER_REFUSED",
        "roles/kms/active exists without its generation file",
        &before,
    );
}

// ---------------------------------------------------------------------------------------------------------------
// OQ-D0-17 (B) slice 2: InstallRelease takes a third-party-runtime release (the TiKV or PD member), inertly, held to its
// interim upstream build record (OD-DEP-30); the installed release then activates as role metadata-tikv or metadata-pd.
// The oracles are spelled out here: each unit, role, entrypoint and account, and the entrypoint's SHA-256 (of the
// install fixture's b"abc", the FIPS 180-2 test vector), never read from the compiled row or computed by the helper.

/// (unit, role, entrypoint, `ServiceRole`) of each third-party-runtime member, spelled out.
const TPR: [(&str, &str, &str, ServiceRole); 2] = [
    (
        "nv-stx-tikv.service",
        "metadata-tikv",
        "tikv-server",
        ServiceRole::MetadataTikv,
    ),
    (
        "nv-stx-pd.service",
        "metadata-pd",
        "pd-server",
        ServiceRole::MetadataPd,
    ),
];

/// SHA-256 of b"abc", the install fixture's entrypoint bytes (FIPS 180-2 appendix B.1).
const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

/// The members' account (both units' `User=`, SEAM-19 §3.4), spelled out.
const TIKV_PW: &str =
    "nvstx-tikv:x:993:993:nv-stx metadata store (TiKV, PD):/var/lib/nv-stx/tikv:/usr/sbin/nologin";

/// The interim upstream build record's bytes, written as literal JSON here (not by the library's writer), naming
/// `bin/<ep>` with `binary_sha256`.
fn upstream_record(ep: &str, binary_sha256: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "schema": "nv-stx.upstream-build.interim.v1",
        "component": ep.trim_end_matches("-server"),
        "version": "v8.5.8",
        "upstream_url": format!("https://tiup-mirrors.pingcap.com/{ep}-v8.5.8-linux-arm64.tar.gz"),
        "tarball_sha256": "24".repeat(32),
        "tarball_bytes": 421_225_932,
        "entrypoint": format!("bin/{ep}"),
        "binary_sha256": binary_sha256
    }))
    .unwrap()
}

/// The shipped `packaging/meta/<rel>` file, read from the tree at test time.
fn meta_packaging(rel: &str) -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../../packaging/meta/{rel}"));
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// The third-party-runtime release files of `ep`: the install fixture's files, the unit file of `unit` (the shipped
/// `packaging/meta/systemd/` file, which TPR first install holds to the helper's compiled bytes before it lays it) and
/// the upstream build record `record`.
fn tpr_files(ep: &'static str, unit: &str, record: Vec<u8>) -> Vec<F> {
    let mut fs = files(ep);
    assert_eq!(fs[0].1, b"abc", "the fixture entrypoint");
    let unit_path: &'static str = Box::leak(format!("units/{unit}").into_boxed_str());
    fs.push((
        unit_path,
        meta_packaging(&format!("systemd/{unit}")),
        "0444",
    ));
    fs.push(("share/upstream-build.json", record, "0444"));
    fs
}

/// The JCS manifest of a third-party-runtime release of `ep` listing `fs` and the units `units` (each bound to the
/// first `units/` file).
fn tpr_manifest(ep: &str, fs: &[F], units: &[&str]) -> Vec<u8> {
    let mut v: Value = serde_json::from_slice(&manifest(
        "third-party-runtime",
        "third-party-runtime",
        ep,
        fs,
    ))
    .unwrap();
    let unit_file = fs.iter().find(|(p, _, _)| p.starts_with("units/")).unwrap();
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

/// The bed's `/etc/passwd` with the members' account.
fn tikv_passwd(b: &Bed) {
    tikv_passwd_at(&b.dir);
}

/// [`tikv_passwd`] beneath the bed root `dir`.
fn tikv_passwd_at(dir: &Path) {
    let etc = dir.join("etc");
    std::fs::create_dir_all(&etc).unwrap();
    mode(&etc, 0o755);
    let text = format!(
        "{}{}\n{TIKV_PW}\n",
        crate::tests::BASE_PASSWD,
        crate::tests::AGENT_PW
    );
    std::fs::write(etc.join("passwd"), text).unwrap();
    mode(&etc.join("passwd"), 0o644);
}

/// A `RoleActivation` frame of `role` at `seq`, encoded by the one codec.
fn role_at(
    role: ServiceRole,
    seq: u64,
    d: &ArtifactDigest,
    generation: u64,
    state: ActivationState,
) -> (u64, Vec<u8>) {
    let r = RoleActivation {
        role,
        artifact: *d,
        generation: NonZeroU64::new(generation).unwrap(),
        state,
    };
    (seq, role_activation::encode(&r).unwrap())
}

/// A refused InstallRelease: `code`, naming `cause`, a `refused` result, no release or tmp tree, and inert.
fn tpr_refused(b: &Bed, id: &str, d: &ArtifactDigest, code: &str, cause: &str) {
    let mut sys = Rec::default();
    let e = install(b, id, d, &mut sys).unwrap_err();
    assert_eq!(e.code, code, "{}", e.detail);
    assert!(
        e.detail.contains(cause),
        "{} does not name {cause}",
        e.detail
    );
    assert_eq!(result(b, id)["outcome"], "refused");
    assert!(!b.state.join(format!("releases/{}", hex(&d.0))).exists());
    assert!(
        !b.state
            .join(format!("releases/.tmp-{}", hex(&d.0)))
            .exists()
    );
    inert(b, &sys);
}

/// The member unit's destination beneath the bed's root, and its enable link (what `systemctl enable` creates for
/// `WantedBy=multi-user.target`), spelled out.
fn unit_dest(b: &Bed, unit: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    (
        b.dir.join(format!("usr/local/lib/systemd/system/{unit}")),
        b.dir
            .join(format!("etc/systemd/system/multi-user.target.wants/{unit}")),
    )
}

/// After a third-party-runtime InstallRelease (TPR first install): the only systemctl calls are `daemon-reload`s, the
/// member unit is laid root 0444 byte for byte its shipped file, and nothing else an install may not do happened:
/// nothing under `roles/`, no runtime drop-in or launch directory, no enable call or link, no admitted release.
fn tpr_installed_not_enabled(b: &Bed, sys: &Rec, unit: &str) {
    assert!(
        sys.0.iter().all(|c| *c == Call::DaemonReload),
        "an install ran more than daemon-reload: {:?}",
        sys.0
    );
    let (dest, wants) = unit_dest(b, unit);
    assert_eq!(
        std::fs::read(&dest).unwrap(),
        meta_packaging(&format!("systemd/{unit}"))
    );
    let md = std::fs::metadata(&dest).unwrap();
    assert_eq!((md.permissions().mode() & 0o7777, md.uid()), (0o444, b.uid));
    assert!(std::fs::symlink_metadata(&wants).is_err(), "{unit} enabled");
    assert!(!b.state.join("roles").exists(), "roles/ was written");
    assert!(!b.dir.join("run/systemd").exists());
    assert!(!b.dir.join("run/nv-stx/helper/launch").exists());
    assert!(admitted(b).is_err());
}

/// Runs the queued request with `sys` recording every systemctl call and the role journal `journal`.
fn run_rec(b: &Bed, journal: &[(u64, Vec<u8>)], sys: &mut Rec) -> Result<Done, Refusal> {
    drain_queue_with(
        &b.host,
        sys,
        &mut Journal(journal.to_vec()),
        &mut NoFailpoints,
    )
}

/// ALLOW: for TiKV and for PD, InstallRelease installs the third-party-runtime release (its entrypoint 0555 with the
/// fixture's bytes, the upstream build record and the unit file 0444) into `releases/<hex>` on a node that is not a
/// metadata member, lays the member unit (TPR first install) and reloads systemd, and enables and starts nothing; a
/// second install is "already installed". Then, on a node holding `nvstx-tikv`, `ActivateGeneration {target: {role:
/// <role>}}` bound to the role's `activating` record writes `roles/<role>/active` and `generation` 1, the independent
/// role reader admits the release under `(role, entrypoint)`, and only then is the unit enabled (one `systemctl
/// enable <unit>`).
#[test]
fn tpr_allow_tikv_and_pd_releases_install_inertly_and_then_activate() {
    for (n, (unit, role, ep, service_role)) in TPR.into_iter().enumerate() {
        let b = bed();
        let fs = tpr_files(ep, unit, upstream_record(ep, ABC_SHA256));
        let d = stage_in(&b.state, &tpr_manifest(ep, &fs, &[unit]), &fs);
        let id = |k: u32| op(u32::try_from(n).unwrap() * 10 + k);
        let mut sys = Rec::default();
        assert_eq!(
            install(&b, &id(1), &d, &mut sys),
            Ok(Done::Executed),
            "{unit}"
        );
        assert_eq!(result(&b, &id(1))["outcome"], "executed");
        let rel = b.state.join(format!("releases/{}", hex(&d.0)));
        for (p, bytes, m) in &fs {
            let md = std::fs::metadata(rel.join(p)).unwrap();
            let want = if *m == "0555" { 0o555 } else { 0o444 };
            assert_eq!(&std::fs::read(rel.join(p)).unwrap(), bytes, "{unit}: {p}");
            assert_eq!(
                (md.permissions().mode() & 0o7777, md.uid()),
                (want, b.uid),
                "{unit}: {p}"
            );
        }
        assert_eq!(
            hex(&nv_stx_package::sha256(
                &std::fs::read(rel.join(format!("bin/{ep}"))).unwrap()
            )),
            ABC_SHA256
        );
        assert_eq!(sys.0, [Call::DaemonReload], "{unit}");
        tpr_installed_not_enabled(&b, &sys, unit);
        assert_eq!(install(&b, &id(2), &d, &mut sys), Ok(Done::Executed));
        assert!(
            result(&b, &id(2))["detail"]
                .as_str()
                .unwrap()
                .contains("already installed")
        );
        assert_eq!(sys.0, [Call::DaemonReload, Call::DaemonReload], "{unit}");
        tpr_installed_not_enabled(&b, &sys, unit);
        tikv_passwd(&b);
        let j = vec![role_at(service_role, 5, &d, 1, ActivationState::Activating)];
        put(&b, &id(3), 5, json!({ "role": role }), &d, 0);
        let mut act = Rec::default();
        assert_eq!(run_rec(&b, &j, &mut act), Ok(Done::Executed), "{unit}");
        let row = crate::unit_control::role_unit(unit).unwrap();
        assert_eq!(act.0, [Call::EnableRole(row)], "{unit}");
        assert_eq!(
            Call::EnableRole(row).argv()[1..],
            ["enable".to_owned(), unit.to_owned()]
        );
        assert_eq!(result(&b, &id(3))["outcome"], "executed");
        let dir = b.state.join("roles").join(role);
        assert_eq!(
            std::fs::read_link(dir.join("active"))
                .unwrap()
                .to_string_lossy(),
            format!("../../releases/{}", hex(&d.0))
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("generation")).unwrap(),
            "1\n"
        );
        assert_eq!(
            crate::release::admitted_role_release(
                &ReleaseRoot {
                    root: &b.host.root,
                    root_path: &b.dir,
                    state: &CARD_STATE,
                    owner_uid: b.uid,
                },
                (role, ep),
            ),
            Ok(d),
            "{unit}"
        );
    }
}

/// DENY: a third-party-runtime release whose binary's SHA-256 differs from its upstream build record's
/// `binary_sha256` is refused `DEP_ARTIFACT_DIGEST_MISMATCH` before anything is written, for TiKV and PD (the binary
/// itself matches its manifest entry, so only the record binding refuses it). So is a staged record whose bytes are
/// not the ones the manifest lists, a record that is absent, and one that does not parse. PRESERVE: the same releases
/// with the record naming the binary's real digest install (the ALLOW test above).
#[test]
fn tpr_deny_a_binary_whose_digest_differs_from_the_upstream_record() {
    let other = "cd".repeat(32);
    assert_ne!(other, ABC_SHA256);
    for (unit, _, ep, _) in TPR {
        // the record names another binary
        let b = bed();
        let fs = tpr_files(ep, unit, upstream_record(ep, &other));
        let d = stage_in(&b.state, &tpr_manifest(ep, &fs, &[unit]), &fs);
        tpr_refused(
            &b,
            &op(1),
            &d,
            "DEP_ARTIFACT_DIGEST_MISMATCH",
            "binary digest differs from entrypoint",
        );
        // the staged record is not the listed one (same length, other bytes)
        let b = bed();
        let fs = tpr_files(ep, unit, upstream_record(ep, ABC_SHA256));
        let d = stage_in(&b.state, &tpr_manifest(ep, &fs, &[unit]), &fs);
        let staged = b
            .state
            .join(format!("packages/staged/{d}/share/upstream-build.json"));
        let swapped = upstream_record(ep, &other);
        assert_eq!(swapped.len(), fs.last().unwrap().1.len());
        mode(&staged, 0o640);
        std::fs::write(&staged, &swapped).unwrap();
        tpr_refused(
            &b,
            &op(2),
            &d,
            "DEP_ARTIFACT_DIGEST_MISMATCH",
            "does not match the verified manifest",
        );
        // no record listed at all
        let b = bed();
        let mut fs = tpr_files(ep, unit, upstream_record(ep, ABC_SHA256));
        fs.pop();
        let d = stage_in(&b.state, &tpr_manifest(ep, &fs, &[unit]), &fs);
        tpr_refused(
            &b,
            &op(3),
            &d,
            "DEP_HELPER_REFUSED",
            "lists its upstream build record",
        );
        // a record that is not the interim schema (a cargo build record in its place)
        let b = bed();
        let fs = tpr_files(
            ep,
            unit,
            br#"{"schema":"nv-stx.build-record.v1","toolchain":{"rustc":"rustc 1.98.1"}}"#.to_vec(),
        );
        let d = stage_in(&b.state, &tpr_manifest(ep, &fs, &[unit]), &fs);
        tpr_refused(
            &b,
            &op(4),
            &d,
            "DEP_HELPER_REFUSED",
            "upstream build record",
        );
    }
}

/// DENY: a third-party-runtime release whose `units[]` names both member units, neither, or any other unit (a role of
/// another kind, or an unknown one) is refused before anything is written, and so is one whose entrypoint is not its
/// unit's (a TiKV unit over `bin/pd-server`) or whose class is not third-party-runtime. PRESERVE: exactly one member
/// unit installs (the ALLOW test above).
#[test]
fn tpr_deny_a_manifest_naming_both_units_neither_or_another() {
    let (tikv, _, tikv_ep, _) = TPR[0];
    let (pd, _, _, _) = TPR[1];
    let record = || upstream_record(tikv_ep, ABC_SHA256);
    let cases: [(&[&str], &str); 5] = [
        (&[tikv, pd], "not 2 units"),
        (&[], "not 0 units"),
        (
            &["nv-stx-storage.service"],
            "nv-stx-storage.service is not a third-party-runtime role unit",
        ),
        (
            &["nv-stx-kms.service"],
            "nv-stx-kms.service is not a third-party-runtime role unit",
        ),
        (
            &["nv-stx-frontend.service"],
            "nv-stx-frontend.service is not a third-party-runtime role unit",
        ),
    ];
    for (n, (units, cause)) in cases.into_iter().enumerate() {
        let b = bed();
        let fs = tpr_files(tikv_ep, tikv, record());
        let d = stage_in(&b.state, &tpr_manifest(tikv_ep, &fs, units), &fs);
        let id = op(u32::try_from(n).unwrap() + 1);
        tpr_refused(&b, &id, &d, "DEP_HELPER_REFUSED", cause);
    }
    // the TiKV unit over the PD binary
    let b = bed();
    let fs = tpr_files("pd-server", tikv, upstream_record("pd-server", ABC_SHA256));
    let d = stage_in(&b.state, &tpr_manifest("pd-server", &fs, &[tikv]), &fs);
    tpr_refused(
        &b,
        &op(8),
        &d,
        "DEP_HELPER_REFUSED",
        "has exactly one entrypoint, bin/tikv-server",
    );
    // a third-party-runtime kind with a data-service class
    let b = bed();
    let fs = tpr_files(tikv_ep, tikv, record());
    let mut v: Value = serde_json::from_slice(&tpr_manifest(tikv_ep, &fs, &[tikv])).unwrap();
    v["execution_class"] = json!("data-service");
    let d = stage_in(&b.state, &jcs(&v).unwrap(), &fs);
    tpr_refused(
        &b,
        &op(9),
        &d,
        "DEP_HELPER_REFUSED",
        "execution_class third-party-runtime",
    );
}

// ---------------------------------------------------------------------------------------------------------------
// TPR first install (nv-stx4, 24 November 2026; the XO's rulings): a third-party-runtime release brings the members'
// account and directory fragments and its member unit; the unit is enabled only after its role's generation is
// activated; and a member's first activation refuses over existing data. The oracles are spelled out: the fragment and
// unit paths, the data directories, the enable link, and the shipped `packaging/meta` files read from the tree.

/// The members' fragments in a release, spelled out (`core_layout::RELEASE_ROLE_SYSUSERS`, `RELEASE_ROLE_TMPFILES`).
const TPR_SYSUSERS: &str = "share/sysusers.d/nv-stx-role.conf";
const TPR_TMPFILES: &str = "share/tmpfiles.d/nv-stx-role.conf";

/// Each member's data directory below the state directory, spelled out (SEAM-19 §3.9 `tikv/ pd/`).
fn data_dir(b: &Bed, unit: &str) -> std::path::PathBuf {
    b.state.join(match unit {
        "nv-stx-tikv.service" => "tikv",
        "nv-stx-pd.service" => "pd",
        other => panic!("no data directory for {other}"),
    })
}

/// Stages the third-party-runtime release of `ep` naming `unit`, with the shipped meta fragments when `fragments`, its
/// `release_id` set to `release_id` (another digest for a second release).
fn tpr_stage(
    b: &Bed,
    ep: &'static str,
    unit: &str,
    fragments: bool,
    release_id: &str,
) -> ArtifactDigest {
    let mut fs = tpr_files(ep, unit, upstream_record(ep, ABC_SHA256));
    if fragments {
        fs.push((
            TPR_SYSUSERS,
            meta_packaging("sysusers.d/nv-stx-tikv.conf"),
            "0444",
        ));
        fs.push((
            TPR_TMPFILES,
            meta_packaging("tmpfiles.d/nv-stx-meta.conf"),
            "0444",
        ));
    }
    let mut v: Value = serde_json::from_slice(&tpr_manifest(ep, &fs, &[unit])).unwrap();
    v["release_id"] = json!(release_id);
    stage_in(&b.state, &jcs(&v).unwrap(), &fs)
}

/// A systemd stand-in for the fragments: records every call; on `RoleSysusers` it checks the installed file is the
/// shipped fragment and adds its account to the bed's `/etc/passwd`, as `systemd-sysusers` would; it runs nothing else.
struct TprSys {
    dir: std::path::PathBuf,
    calls: Vec<Call>,
}

impl Systemctl for TprSys {
    fn run(&mut self, call: Call) -> Result<ChildStatus, Refusal> {
        self.calls.push(call);
        if let Call::RoleSysusers(_) = call {
            let argv = call.argv();
            let installed = self.dir.join(argv[1].trim_start_matches('/'));
            assert_eq!(
                std::fs::read(installed).unwrap(),
                meta_packaging("sysusers.d/nv-stx-tikv.conf")
            );
            tikv_passwd_at(&self.dir);
        }
        Ok(ChildStatus::Exited(0))
    }
}

/// `install::role_eligible` of `unit`'s compiled row on the bed's `/etc/passwd`.
fn tpr_eligible(b: &Bed, unit: &str) -> Result<(), String> {
    let o = super::Owners {
        root_uid: b.uid,
        root_gid: b.gid,
        agent_uid: b.uid,
    };
    let row = crate::unit_control::role_unit(unit).unwrap();
    super::role_eligible(&b.host.root, &o, row).map_err(|e| e.detail)
}

/// ALLOW (TPR first install, deliverables 1-4): on a fresh node (no `nvstx-tikv`, so the member's role is not
/// eligible) InstallRelease of a TiKV or PD release carrying the shipped meta fragments lays the member unit, reloads
/// systemd once, applies the account fragment and then the directory fragment, each by its installed path, and
/// enables nothing: the unit has no enable link and no `systemctl enable` ran. The role is then eligible, and the
/// member's first activation (expected generation 0, no data directory) succeeds and only then enables the unit, with
/// one `systemctl enable <unit>`.
#[test]
fn tpr_first_install_applies_the_fragments_and_enables_only_after_activation() {
    for (n, (unit, role, ep, service_role)) in TPR.into_iter().enumerate() {
        let b = bed();
        let id = |k: u32| op(u32::try_from(n).unwrap() * 10 + k);
        assert!(tpr_eligible(&b, unit).is_err(), "{unit}");
        let d = tpr_stage(&b, ep, unit, true, "first");
        let mut sys = TprSys {
            dir: b.dir.clone(),
            calls: Vec::new(),
        };
        let v = json!({"schema": "nv-stx.helper-request.v1", "request_id": id(1), "node_id": ND, "journal_seq": 7,
                       "expected_development_epoch": EPOCH,
                       "action": {"verb": "install_release", "artifact": d.to_string()}});
        let p = b
            .dir
            .join(format!("run/nv-stx/helper/queue/{}.json", id(1)));
        std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
        mode(&p, 0o600);
        assert_eq!(
            drain_queue_with(
                &b.host,
                &mut sys,
                &mut Journal(Vec::new()),
                &mut NoFailpoints
            ),
            Ok(Done::Executed),
            "{unit}"
        );
        assert_eq!(
            sys.calls,
            [
                Call::DaemonReload,
                Call::RoleSysusers(d),
                Call::RoleTmpfiles(d)
            ],
            "{unit}"
        );
        let rel = format!("/var/lib/nv-stx/releases/{}", hex(&d.0));
        assert_eq!(
            Call::RoleSysusers(d).argv(),
            [
                "/usr/bin/systemd-sysusers".to_owned(),
                format!("{rel}/{TPR_SYSUSERS}")
            ]
        );
        assert_eq!(
            Call::RoleTmpfiles(d).argv(),
            [
                "/usr/bin/systemd-tmpfiles".to_owned(),
                "--create".to_owned(),
                format!("{rel}/{TPR_TMPFILES}")
            ]
        );
        let (dest, wants) = unit_dest(&b, unit);
        assert_eq!(
            std::fs::read(&dest).unwrap(),
            meta_packaging(&format!("systemd/{unit}"))
        );
        assert!(
            std::fs::symlink_metadata(&wants).is_err(),
            "{unit}: enabled at install"
        );
        assert!(!b.state.join("roles").exists());
        assert_eq!(tpr_eligible(&b, unit), Ok(()), "{unit}");
        // the first activation, then the enable, and nothing else
        let j = vec![role_at(service_role, 5, &d, 1, ActivationState::Activating)];
        put(&b, &id(2), 5, json!({ "role": role }), &d, 0);
        let mut act = Rec::default();
        assert_eq!(run_rec(&b, &j, &mut act), Ok(Done::Executed), "{unit}");
        assert_eq!(
            act.0,
            [Call::EnableRole(
                crate::unit_control::role_unit(unit).unwrap()
            )]
        );
        assert!(
            result(&b, &id(2))["detail"]
                .as_str()
                .unwrap()
                .contains(&format!("{unit} enabled"))
        );
        assert_eq!(
            std::fs::read_to_string(b.state.join(format!("roles/{role}/generation"))).unwrap(),
            "1\n"
        );
    }
}

/// Stages a release of `(kind, class)` with entrypoint `ep`, a stand-in unit file for `unit` listed in `units[]`, and
/// the role fragment `fragment` at `path`.
fn stage_claiming(
    b: &Bed,
    (kind, class): (&str, &str),
    ep: &'static str,
    unit: &str,
    (path, fragment): (&'static str, Vec<u8>),
) -> ArtifactDigest {
    let unit_path: &'static str = Box::leak(format!("units/{unit}").into_boxed_str());
    let text = format!("[Unit]\nDescription={unit}\n").into_bytes();
    let mut fs = files(ep);
    fs.push((unit_path, text.clone(), "0444"));
    fs.push((path, fragment, "0444"));
    let mut v: Value = serde_json::from_slice(&manifest(kind, class, ep, &fs)).unwrap();
    v["units"] = json!([{"unit": unit, "path": unit_path,
                         "sha256": hex(&nv_stx_package::sha256(&text))}]);
    stage_in(&b.state, &jcs(&v).unwrap(), &fs)
}

/// DENY (TPR first install, the role-fragment kind rule): a role fragment is held to the row of a unit of the release's
/// own kind. A data-service release naming a member unit (`nv-stx-tikv.service`, `nv-stx-pd.service`) cannot bring the
/// members' account or directories, and a third-party-runtime release naming `nv-stx-storage.service` or
/// `nv-stx-lb.service` cannot bring theirs: each is refused `DEP_HELPER_REFUSED` before anything is written, and no
/// systemctl, systemd-sysusers or systemd-tmpfiles runs. PRESERVE: the third-party-runtime release with the members'
/// fragments installs and applies both (`tpr_first_install_applies_the_fragments_and_enables_only_after_activation`),
/// and a data-service release with its own role's fragment still does (`release_sysusers_tests`, `release_tmpfiles_tests`).
#[test]
fn tpr_deny_a_role_fragment_claimed_across_kinds() {
    let meta_sysusers = || (TPR_SYSUSERS, meta_packaging("sysusers.d/nv-stx-tikv.conf"));
    let meta_tmpfiles = || (TPR_TMPFILES, meta_packaging("tmpfiles.d/nv-stx-meta.conf"));
    let storage_frag = |rel: &str| {
        let p = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../../packaging/{rel}"));
        std::fs::read(&p).unwrap()
    };
    let data = ("data-service", "data-service");
    let tpr = ("third-party-runtime", "third-party-runtime");
    let mut n = 0u32;
    for (unit, ..) in TPR {
        for frag in [meta_sysusers(), meta_tmpfiles()] {
            let b = bed();
            n += 1;
            let d = stage_claiming(&b, data, "nv-stx-storage", unit, frag);
            tpr_refused(
                &b,
                &op(n),
                &d,
                "DEP_HELPER_REFUSED",
                &format!("{unit} is not a DataService role unit running as nvstx-tikv"),
            );
        }
    }
    for (unit, account, role) in [
        ("nv-stx-storage.service", "nvstx-storage", "storage"),
        ("nv-stx-lb.service", "nvstx-lb", "lb"),
    ] {
        for frag in [
            (
                TPR_SYSUSERS,
                storage_frag(&format!("{role}/sysusers.d/nv-stx-{role}.conf")),
            ),
            (
                TPR_TMPFILES,
                storage_frag(&format!("{role}/tmpfiles.d/nv-stx-{role}.conf")),
            ),
        ] {
            let b = bed();
            n += 1;
            let d = stage_claiming(&b, tpr, "tikv-server", unit, frag);
            tpr_refused(
                &b,
                &op(n),
                &d,
                "DEP_HELPER_REFUSED",
                &format!("{unit} is not a ThirdPartyRuntime role unit running as {account}"),
            );
        }
    }
}

/// A systemctl whose `enable` fails (exit 1, as for a masked unit or a read-only `/etc`); every other call succeeds.
#[derive(Default)]
struct EnableFails(Vec<Call>);

impl Systemctl for EnableFails {
    fn run(&mut self, call: Call) -> Result<ChildStatus, Refusal> {
        self.0.push(call);
        Ok(ChildStatus::Exited(i32::from(matches!(
            call,
            Call::EnableRole(_)
        ))))
    }
}

/// Review M1 (XO, 24 November 2026): an enable that fails AFTER the generation is committed never refuses the
/// activation. ALLOW: the request is `executed`, the generation is active (link and generation 1) and the detail says
/// the unit was NOT enabled, so the roll journals `active` and never strands at DEP_GENERATION_CONFLICT. PRESERVE: a
/// refused activation (non-empty data at generation 0) still issues no enable.
#[test]
fn tpr_an_enable_failure_after_a_committed_generation_keeps_it_active() {
    use ActivationState::Activating;
    for (n, (unit, role, ep, service_role)) in TPR.into_iter().enumerate() {
        let b = bed();
        let id = |k: u32| op(u32::try_from(n).unwrap() * 10 + k);
        let row = crate::unit_control::role_unit(unit).unwrap();
        let d1 = tpr_stage(&b, ep, unit, false, "first");
        let mut sys = Rec::default();
        assert_eq!(install(&b, &id(1), &d1, &mut sys), Ok(Done::Executed));
        tikv_passwd(&b);
        let data = data_dir(&b, unit);
        std::fs::create_dir(&data).unwrap();
        let j1 = vec![role_at(service_role, 5, &d1, 1, Activating)];
        // PRESERVE: refused before the generation, so no enable is tried
        std::fs::write(data.join("foreign.sst"), b"not this member's").unwrap();
        put(&b, &id(2), 5, json!({ "role": role }), &d1, 0);
        let mut act = EnableFails::default();
        let e = drain_queue_with(
            &b.host,
            &mut act,
            &mut Journal(j1.clone()),
            &mut NoFailpoints,
        )
        .unwrap_err();
        assert_eq!(e.code, "DEP_HELPER_REFUSED", "{}", e.detail);
        assert!(act.0.is_empty(), "{unit}: {:?}", act.0);
        // ALLOW: the enable fails after the commit; the activation stands
        std::fs::remove_file(data.join("foreign.sst")).unwrap();
        put(&b, &id(3), 5, json!({ "role": role }), &d1, 0);
        let mut act = EnableFails::default();
        assert_eq!(
            drain_queue_with(
                &b.host,
                &mut act,
                &mut Journal(j1.clone()),
                &mut NoFailpoints
            ),
            Ok(Done::Executed),
            "{unit}"
        );
        assert_eq!(act.0, [Call::EnableRole(row)], "{unit}");
        assert_eq!(result(&b, &id(3))["outcome"], "executed", "{unit}");
        let detail = result(&b, &id(3))["detail"].to_string();
        assert!(detail.contains("NOT enabled"), "{unit}: {detail}");
        let link1 = format!("../../releases/{}", hex(&d1.0));
        assert_eq!(
            tpr_state(&b, role),
            (Some(link1), Some("1\n".to_owned())),
            "{unit}"
        );
    }
}

/// The member's role state: its `active` link text and `generation` file, `None` where absent.
fn tpr_state(b: &Bed, role: &str) -> (Option<String>, Option<String>) {
    let dir = b.state.join("roles").join(role);
    (
        std::fs::read_link(dir.join("active"))
            .ok()
            .map(|p| p.to_string_lossy().into_owned()),
        std::fs::read_to_string(dir.join("generation")).ok(),
    )
}

/// DENY (TPR first install, deliverable 5): a member's first activation (expected generation 0) over a data directory
/// holding anything is refused `DEP_HELPER_REFUSED` naming the directory, before anything changes: no `active` link,
/// no generation, no `systemctl enable` (the unit stays disabled); so is one whose data directory is a symlink (to an
/// empty directory). ALLOW: the same activation over an empty data directory succeeds and enables the unit; and a
/// later generation (expected 1, a second release) is never blocked by the data the member now holds.
#[test]
fn tpr_deny_a_first_activation_over_existing_data_and_allow_an_empty_dir_or_a_later_generation() {
    use ActivationState::{Activating, Active};
    for (n, (unit, role, ep, service_role)) in TPR.into_iter().enumerate() {
        let b = bed();
        let id = |k: u32| op(u32::try_from(n).unwrap() * 10 + k);
        let row = crate::unit_control::role_unit(unit).unwrap();
        let (_, wants) = unit_dest(&b, unit);
        let d1 = tpr_stage(&b, ep, unit, false, "first");
        let mut sys = Rec::default();
        assert_eq!(install(&b, &id(1), &d1, &mut sys), Ok(Done::Executed));
        tikv_passwd(&b);
        let data = data_dir(&b, unit);
        std::fs::create_dir(&data).unwrap();
        std::fs::write(data.join("foreign.sst"), b"not this member's").unwrap();
        let j1 = vec![role_at(service_role, 5, &d1, 1, Activating)];
        // DENY: existing data at generation 0
        put(&b, &id(2), 5, json!({ "role": role }), &d1, 0);
        let mut act = Rec::default();
        let e = run_rec(&b, &j1, &mut act).unwrap_err();
        assert_eq!(e.code, "DEP_HELPER_REFUSED", "{}", e.detail);
        let shown = format!("/{}", data.strip_prefix(&b.dir).unwrap().display());
        assert!(
            e.detail.contains(&format!("{shown} is not empty")),
            "{unit}: {}",
            e.detail
        );
        assert_eq!(result(&b, &id(2))["outcome"], "refused");
        assert_eq!(tpr_state(&b, role), (None, None), "{unit}");
        assert!(act.0.is_empty(), "{unit}: {:?}", act.0);
        assert!(std::fs::symlink_metadata(&wants).is_err());
        // DENY: the data directory is a symlink, even to an empty directory
        std::fs::remove_file(data.join("foreign.sst")).unwrap();
        std::fs::remove_dir(&data).unwrap();
        let elsewhere = b.dir.join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &data).unwrap();
        put(&b, &id(3), 5, json!({ "role": role }), &d1, 0);
        let e = run_rec(&b, &j1, &mut act).unwrap_err();
        assert_eq!(e.code, "DEP_HELPER_REFUSED", "{}", e.detail);
        assert!(e.detail.contains(&shown), "{unit}: {}", e.detail);
        assert_eq!(tpr_state(&b, role), (None, None), "{unit}");
        assert!(act.0.is_empty(), "{unit}: {:?}", act.0);
        // ALLOW: an empty data directory
        std::fs::remove_file(&data).unwrap();
        std::fs::create_dir(&data).unwrap();
        put(&b, &id(4), 5, json!({ "role": role }), &d1, 0);
        assert_eq!(run_rec(&b, &j1, &mut act), Ok(Done::Executed), "{unit}");
        assert_eq!(act.0, [Call::EnableRole(row)]);
        let link1 = format!("../../releases/{}", hex(&d1.0));
        assert_eq!(tpr_state(&b, role), (Some(link1), Some("1\n".to_owned())));
        // ALLOW: a later generation over the member's own data
        std::fs::write(data.join("000001.sst"), b"this member's data").unwrap();
        let d2 = tpr_stage(&b, ep, unit, false, "second");
        assert_ne!(d1, d2);
        assert_eq!(install(&b, &id(5), &d2, &mut sys), Ok(Done::Executed));
        let j2 = vec![
            role_at(service_role, 5, &d1, 1, Activating),
            role_at(service_role, 6, &d1, 1, Active),
            role_at(service_role, 8, &d2, 2, Activating),
        ];
        put(&b, &id(6), 8, json!({ "role": role }), &d2, 1);
        let mut act2 = Rec::default();
        assert_eq!(run_rec(&b, &j2, &mut act2), Ok(Done::Executed), "{unit}");
        assert_eq!(act2.0, [Call::EnableRole(row)]);
        let link2 = format!("../../releases/{}", hex(&d2.0));
        assert_eq!(tpr_state(&b, role), (Some(link2), Some("2\n".to_owned())));
    }
}
