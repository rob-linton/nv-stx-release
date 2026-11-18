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
/// kms-service and, since storage admission PR2, data-service) is refused, even on a KMS card, and leaves no release,
/// no `roles/` and no systemctl call.
#[test]
fn b1_deny_install_of_every_kind_install_release_does_not_take() {
    let takes = [
        ArtifactKind::Provider,
        ArtifactKind::Plugin,
        ArtifactKind::NativeDependency,
        ArtifactKind::KmsService,
        ArtifactKind::DataService,
    ];
    let others: Vec<ArtifactKind> = ArtifactKind::ALL
        .into_iter()
        .filter(|k| !takes.contains(k))
        .collect();
    assert_eq!(others.len(), 4, "{others:?}");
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
