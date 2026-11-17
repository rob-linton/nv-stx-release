//! The lb, an activated role (S4.22, the XO's option (b); the SEAM-19 co-owner's conditions (a)-(c), 17 November 2026):
//! the agent's `LbLauncher` over an in-memory host journal, a stub helper queue that records every request, stub
//! `roles/lb` readers, a stub trust verdict, and the production-wired `SupervisorLbScc` (`SupervisorLbScc::new` on the
//! real supervisor socket path) with an lb stand-in on a real `SOCK_SEQPACKET` socket that answers `HelloAck` as the lb.
//!
//! Oracles independent of the code under test: the `0x0084` records decoded with the one codec, the helper requests
//! the stub received, and the packets the stand-in decoded with the SEAM-17 codec.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test module; SEAM-01 §3.11

use std::collections::VecDeque;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::AtomicU32;
use std::thread::JoinHandle;
use std::time::Instant;

use nv_stx_config::staged_artifact::{
    Mode, PlatformFact, ProvenanceCode, SignatureCode, StagedArtifactRecord, StagedState,
};
use nv_stx_journal::frame::Frame as JFrame;
use nv_stx_mgmt_api::scc::{self, HelloAck, Role, ScBody, decode_packet, encode_packet};
use nv_stx_net::bind::{BindPlan, UnixSeqpacketConn, UnixSeqpacketListener, bind_unix_seqpacket};
use nv_stx_types::generation::DevelopmentEpoch;

use super::*;
use crate::journal::store::PersistError;

static N: AtomicU32 = AtomicU32::new(0);

const A: ArtifactDigest = ArtifactDigest([0xa1; 32]);
const B: ArtifactDigest = ArtifactDigest([0xb2; 32]);
/// A record type nothing here reads, so the journal's head is seq 1.
const FILLER: u16 = 0x0040;
const BOUND: Duration = Duration::from_secs(10);

struct TmpDir(PathBuf);
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tmp() -> TmpDir {
    let d = std::env::temp_dir().join(format!(
        "nvstx-lb-launch-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    TmpDir(d)
}

struct MemJournal(Vec<JFrame>);

impl Journal for MemJournal {
    fn append_batch(&mut self, records: &[(u16, u16, Vec<u8>)]) -> Result<u64, PersistError> {
        let mut seq = self.0.last().map_or(0, |f| f.seq);
        for (record_type, payload_version, payload) in records {
            seq += 1;
            self.0.push(JFrame {
                flags: 0,
                seq,
                record_type: *record_type,
                payload_version: *payload_version,
                payload: payload.clone(),
            });
        }
        Ok(seq)
    }
    fn frames(&self) -> &[JFrame] {
        &self.0
    }
    fn read_only(&self) -> bool {
        false
    }
}

struct StubRelease(Result<ArtifactDigest, String>);
impl LbRelease for StubRelease {
    fn admitted(&self) -> Result<ArtifactDigest, String> {
        self.0.clone()
    }
}

struct StubTrust(Result<(), String>);
impl LbTrust for StubTrust {
    fn verified(&self, _: &ArtifactDigest) -> Result<(), String> {
        self.0.clone()
    }
}

type Observed = Result<(Option<ArtifactDigest>, u64), String>;

struct StubDisk(Mutex<Observed>);
impl RoleDisk for StubDisk {
    fn observe(&self) -> Observed {
        self.0.lock().unwrap().clone()
    }
}

#[derive(Default)]
struct StubHelper {
    answers: Mutex<VecDeque<Answered>>,
    seen: Mutex<Vec<HelperRequest>>,
}

impl HelperPort for StubHelper {
    fn submit(&self, req: &HelperRequest) -> Answered {
        self.seen.lock().unwrap().push(req.clone());
        self.answers
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Answered::Executed)
    }
}

struct StubUnits(Mutex<Option<bool>>);
impl UnitState for StubUnits {
    fn active(&self, _: &str) -> Option<bool> {
        *self.0.lock().unwrap()
    }
}

/// An lb `RoleActivation` record.
fn lrec(state: ActivationState, artifact: ArtifactDigest, generation: u64) -> RoleActivation {
    RoleActivation {
        role: ServiceRole::Lb,
        artifact,
        generation: NonZeroU64::new(generation).unwrap(),
        state,
    }
}

/// The `0x0084` records of `j`, decoded with the one codec, with their seqs.
fn records(j: &Mutex<MemJournal>) -> Vec<(u64, RoleActivation)> {
    j.lock()
        .unwrap()
        .0
        .iter()
        .filter(|f| f.record_type == nv_stx_config::role_activation::RECORD_TYPE)
        .map(|f| {
            (
                f.seq,
                nv_stx_config::role_activation::decode(&f.payload, f.payload_version).unwrap(),
            )
        })
        .collect()
}

fn journal_records(j: &Mutex<MemJournal>, rs: &[RoleActivation]) {
    let mut j = j.lock().unwrap();
    for r in rs {
        j.append_batch(&[(
            nv_stx_config::role_activation::RECORD_TYPE,
            nv_stx_config::role_activation::PAYLOAD_VERSION,
            nv_stx_config::role_activation::encode(r).unwrap(),
        )])
        .unwrap();
    }
}

/// One lb card: its runtime directory, the stubs, the production-wired lb SCC and the launcher.
struct Card {
    rt: TmpDir,
    journal: Arc<Mutex<MemJournal>>,
    helper: Arc<StubHelper>,
    units: Arc<StubUnits>,
    scc: Arc<SupervisorLbScc>,
    launcher: LbLauncher,
}

fn copies(rt: &Path) -> Arc<LaunchCopies> {
    std::fs::create_dir_all(rt.join("state")).unwrap();
    std::fs::set_permissions(rt.join("state"), std::fs::Permissions::from_mode(0o700)).unwrap();
    Arc::new(LaunchCopies::below(
        &rt.join("state"),
        Some(nv_stx_net::proc_ids::current().unwrap()),
    ))
}

/// A previous agent run's copy of the lb launch's token for `release` (0700 directory, 0600 file, token then digest).
fn write_copy(rt: &Path, token: &[u8], release: ArtifactDigest) {
    let dir = rt.join("state/launch");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.join("lb.token");
    let mut bytes = token.to_vec();
    bytes.extend_from_slice(&release.0);
    std::fs::write(&path, bytes).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// An lb card with no lb record (the filler at seq 1), whose `roles/lb/active` the helper's reader admits as
/// `admitted`, seen by the disk reader as that link with no `generation` file, and whose trust verdict is `trust`.
fn card(admitted: Result<ArtifactDigest, String>, trust: Result<(), String>) -> Card {
    let observed = Ok((admitted.as_ref().ok().copied(), 0));
    card_with(admitted, trust, observed)
}

fn card_with(
    admitted: Result<ArtifactDigest, String>,
    trust: Result<(), String>,
    observed: Observed,
) -> Card {
    let rt = tmp();
    let mut j = MemJournal(Vec::new());
    j.append_batch(&[(FILLER, 1, vec![0xf0])]).unwrap();
    let journal = Arc::new(Mutex::new(j));
    let dyn_journal: Arc<Mutex<dyn Journal>> = journal.clone();
    let helper = Arc::new(StubHelper::default());
    let units = Arc::new(StubUnits(Mutex::new(Some(false))));
    let scc = Arc::new(SupervisorLbScc::new(
        rt.0.join("supervisor/lb/supervisor.sock"),
    ));
    let launcher = LbLauncher {
        scc: Arc::clone(&scc),
        journal: dyn_journal,
        helper: helper.clone(),
        release: Arc::new(StubRelease(admitted)),
        trust: Arc::new(StubTrust(trust)),
        disk: Arc::new(StubDisk(Mutex::new(observed))),
        units: units.clone(),
        copies: copies(&rt.0),
        node: NodeId::from_bytes([0x4e; 16]).unwrap(),
        epoch: Arc::new(|| DevelopmentEpoch::new(1)),
        config: None,
        relaunch: Relaunch::with_pause(Duration::from_millis(1)),
    };
    Card {
        rt,
        journal,
        helper,
        units,
        scc,
        launcher,
    }
}

impl Card {
    fn requests(&self) -> Vec<HelperRequest> {
        self.helper.seen.lock().unwrap().clone()
    }
}

/// The token-bearing `UnitControl` launches of nv-stx-lb.service: (op, journal_seq, expected release).
fn launches(reqs: &[HelperRequest]) -> Vec<(UnitOp, u64, ArtifactDigest)> {
    reqs.iter()
        .filter_map(|r| match &r.action {
            HelperAction::UnitControl {
                unit,
                op,
                expected_release,
                instance_token: Some(_),
            } if unit.as_str() == "nv-stx-lb.service" => {
                Some((*op, r.journal_seq, *expected_release))
            }
            _ => None,
        })
        .collect()
}

/// Every `UnitControl` op on nv-stx-lb.service (with or without a token).
fn unit_ops(reqs: &[HelperRequest]) -> Vec<UnitOp> {
    reqs.iter()
        .filter_map(|r| match &r.action {
            HelperAction::UnitControl { unit, op, .. } if unit.as_str() == "nv-stx-lb.service" => {
                Some(*op)
            }
            _ => None,
        })
        .collect()
}

/// The lb stand-in's listener on the real supervisor socket under `rt` (nonblocking).
fn listen(rt: &Path) -> UnixSeqpacketListener {
    for (d, mode) in [("supervisor", 0o755), ("supervisor/lb", 0o750)] {
        let _ = std::fs::create_dir(rt.join(d));
        std::fs::set_permissions(rt.join(d), std::fs::Permissions::from_mode(mode)).unwrap();
    }
    let _ = std::fs::remove_file(rt.join("supervisor/lb/supervisor.sock"));
    let spec = nv_stx_net::registry::listener_by_name("svc.supervisor").unwrap();
    let gid = std::fs::metadata(rt).unwrap().gid();
    let l = bind_unix_seqpacket(
        spec,
        &BindPlan::Unix {
            path: "supervisor/<role>/supervisor.sock",
        },
        rt,
        Some(gid),
        ServiceRole::Lb,
    )
    .unwrap();
    rustix::io::ioctl_fionbio(l.listener(), true).unwrap();
    l
}

/// The stand-in answers one connection's `Hello` with `HelloAck` as the lb carrying `token`; returns the packets.
fn serve_one(l: UnixSeqpacketListener, token: Vec<u8>) -> JoinHandle<Vec<ScBody>> {
    std::thread::spawn(move || {
        let deadline = Instant::now() + BOUND;
        let c = loop {
            match l.accept() {
                Ok((c, _)) => break Some(c),
                Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
                Err(_) => break None,
            }
        };
        let Some(c) = c else { return Vec::new() };
        rustix::io::ioctl_fionbio(&c, true).unwrap();
        session(&c, &token, deadline)
    })
}

fn session(c: &UnixSeqpacketConn, token: &[u8], deadline: Instant) -> Vec<ScBody> {
    let mut seen = Vec::new();
    let mut buf = vec![0u8; scc::MAX_PACKET_BYTES];
    while Instant::now() < deadline {
        let n = match c.recv(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            }
            Err(_) => break,
        };
        let body = decode_packet(&buf[..n]).unwrap();
        if matches!(body, ScBody::Hello(_)) {
            c.send(
                &encode_packet(ScBody::HelloAck(HelloAck {
                    protocol_major: 1,
                    protocol_minor: 0,
                    role: i32::from(Role::Lb),
                    pid: 4244,
                    instance_token: token.to_vec(),
                    loaded_artifact_digest: vec![0xa1; 32],
                    release_version: "0.1.0".into(),
                    capabilities: vec!["ns-metrics.v1".into()],
                }))
                .unwrap(),
            )
            .unwrap();
        }
        seen.push(body);
    }
    seen
}

/// The seq of the adopt-on-start record a first start of `card(Ok(A), Ok(()))` journals: the one after the filler.
const ADOPTED_SEQ: u64 = 2;

/// ALLOW (an activated lb starts through the agent): with the lb's current `active` record (A, generation 1, seq 2) the
/// start queues one `restart` of nv-stx-lb.service expecting A, bound to that record, with a fresh token, and holds it.
#[test]
fn lb_launch_allow_an_activated_lb_starts_bound_to_its_active_record() {
    let c = card_with(Ok(A), Ok(()), Ok((Some(A), 1)));
    journal_records(&c.journal, &[lrec(ActivationState::Active, A, 1)]);
    assert!(!c.scc.holds_launch());
    assert_eq!(c.launcher.start(), AtStart::Launch(Launched::Held));
    assert_eq!(launches(&c.requests()), [(UnitOp::Restart, 2, A)]);
    assert!(c.scc.holds_launch(), "the launch's token is not held");
    // nothing more was journalled: the record stands as it was
    assert_eq!(
        records(&c.journal),
        [(2, lrec(ActivationState::Active, A, 1))]
    );
}

/// DENY (a non-activated lb never starts): no lb record and no link; no lb record and no record but a `failed` one; an
/// `activating` record that changed nothing on disk (journalled `failed`); and only storage's `active` record. In each
/// case no `UnitControl` of nv-stx-lb.service is queued, nothing is stopped, and no token is held.
#[test]
fn lb_launch_deny_a_non_activated_lb_never_starts() {
    use ActivationState::{Activating, Active, Failed};
    // no record, no link
    let c = card(
        Err("roles/lb/active: No such file or directory".into()),
        Ok(()),
    );
    assert!(matches!(c.launcher.start(), AtStart::NotAdmitted(_)));
    assert!(c.requests().is_empty(), "{:?}", c.requests());
    assert!(records(&c.journal).is_empty());
    assert!(!c.scc.holds_launch());
    // a failed record only (the link absent)
    let c = card_with(Err("no link".into()), Ok(()), Ok((None, 0)));
    journal_records(&c.journal, &[lrec(Failed, A, 1)]);
    assert_eq!(
        c.launcher.start(),
        AtStart::Reconciled(Reconcile::Nothing, None)
    );
    assert!(unit_ops(&c.requests()).is_empty(), "{:?}", c.requests());
    assert!(!c.scc.holds_launch());
    // an activating record whose activation changed nothing: failed journalled, nothing launched
    let c = card_with(Err("no link".into()), Ok(()), Ok((None, 0)));
    journal_records(&c.journal, &[lrec(Activating, A, 1)]);
    assert_eq!(
        c.launcher.start(),
        AtStart::Reconciled(Reconcile::JournalFailed, None)
    );
    assert!(unit_ops(&c.requests()).is_empty(), "{:?}", c.requests());
    assert!(!c.scc.holds_launch());
    // storage's active record never binds the lb; with no lb link, nothing is adopted either
    let c = card_with(Err("no link".into()), Ok(()), Ok((None, 0)));
    journal_records(
        &c.journal,
        &[RoleActivation {
            role: ServiceRole::Storage,
            artifact: A,
            generation: NonZeroU64::MIN,
            state: Active,
        }],
    );
    assert!(matches!(c.launcher.start(), AtStart::NotAdmitted(_)));
    assert!(c.requests().is_empty(), "{:?}", c.requests());
    assert!(!c.scc.holds_launch());
}

/// ALLOW (adopt-on-start): a card whose `roles/lb/active` names an installed release the trust policy admitted, with no
/// lb record, journals that link's `active` record (generation 1: no `generation` file) and launches it bound to that
/// record, with no route call and no `ActivateGeneration`; a second start journals nothing more.
#[test]
fn lb_adopt_on_start_journals_the_verified_link_record_and_launches() {
    let c = card(Ok(A), Ok(()));
    assert_eq!(c.launcher.start(), AtStart::Launch(Launched::Held));
    assert_eq!(
        records(&c.journal),
        [(ADOPTED_SEQ, lrec(ActivationState::Active, A, 1))]
    );
    assert_eq!(launches(&c.requests()), [(UnitOp::Restart, ADOPTED_SEQ, A)]);
    assert_eq!(c.requests().len(), 1, "{:?}", c.requests());
    assert!(c.scc.holds_launch());
    // the next start: the record stands, nothing more is journalled, the launch binds to the same record
    assert_eq!(c.launcher.start(), AtStart::Launch(Launched::Held));
    assert_eq!(records(&c.journal).len(), 1);
    assert_eq!(
        launches(&c.requests()),
        [
            (UnitOp::Restart, ADOPTED_SEQ, A),
            (UnitOp::Restart, ADOPTED_SEQ, A)
        ]
    );
}

/// DENY (condition (b)): the same card whose link names a release the trust policy did not admit (no verified staged
/// record, say) journals nothing and queues nothing, not even a stop: a running lb is left exactly as it is, and no
/// token is held. ALLOW pair: the same card with a verified release is adopted (above).
#[test]
fn lb_adopt_on_start_deny_an_unverified_release() {
    let c = card(
        Ok(A),
        Err("the packages store holds no verified 0x8030 record of the release".into()),
    );
    *c.units.0.lock().unwrap() = Some(true);
    let at = c.launcher.start();
    assert!(
        matches!(&at, AtStart::NotAdmitted(why) if why.contains("not adopted")),
        "{at:?}"
    );
    assert!(records(&c.journal).is_empty());
    assert!(c.requests().is_empty(), "{:?}", c.requests());
    assert!(!c.scc.holds_launch());
}

/// ALLOW (SEAM-19 §3.11 step 8, R14): an agent restart over a journal-bound lb whose running process proves the
/// agent's copy of its launch token is adopted: no `UnitControl` at all, the token held.
#[test]
fn lb_adopt_the_running_lb_without_a_restart() {
    let c = card_with(Ok(A), Ok(()), Ok((Some(A), 1)));
    journal_records(&c.journal, &[lrec(ActivationState::Active, A, 1)]);
    *c.units.0.lock().unwrap() = Some(true);
    let t = InstanceToken::generate().unwrap();
    write_copy(&c.rt.0, t.wire_bytes(), A);
    let s = serve_one(listen(&c.rt.0), t.wire_bytes().to_vec());
    assert_eq!(c.launcher.start(), AtStart::Launch(Launched::Adopted));
    assert!(c.requests().is_empty(), "{:?}", c.requests());
    assert!(c.scc.holds_launch());
    drop(c);
    let seen = s.join().unwrap();
    assert!(matches!(seen.first(), Some(ScBody::Hello(_))), "{seen:?}");
    // DENY pair: another token in the running lb's HelloAck is restarted with a fresh token
    let c = card_with(Ok(A), Ok(()), Ok((Some(A), 1)));
    journal_records(&c.journal, &[lrec(ActivationState::Active, A, 1)]);
    *c.units.0.lock().unwrap() = Some(true);
    let t = InstanceToken::generate().unwrap();
    write_copy(&c.rt.0, t.wire_bytes(), A);
    let other = InstanceToken::generate().unwrap();
    let s = serve_one(listen(&c.rt.0), other.wire_bytes().to_vec());
    assert_eq!(c.launcher.start(), AtStart::Launch(Launched::Held));
    assert_eq!(launches(&c.requests()), [(UnitOp::Restart, 2, A)]);
    drop(c);
    drop(s.join());
}

/// Condition (a): an interrupted `activating` is reconciled at start, and the reconciliation is idempotent. Journal
/// `active{A,1}`, `activating{B,2}`, disk at (B, 2): the first start journals `active{B,2}` and launches B bound to it;
/// a second start over the same state journals nothing more and launches B bound to the same record. With the
/// activation having changed nothing (disk at (A, 1)), the first start journals `failed{B,2}` and relaunches A, and a
/// second journals nothing more.
#[test]
fn lb_reconcile_an_interrupted_activation_twice_is_idempotent() {
    use ActivationState::{Activating, Active, Failed};
    let c = card_with(Ok(B), Ok(()), Ok((Some(B), 2)));
    journal_records(&c.journal, &[lrec(Active, A, 1), lrec(Activating, B, 2)]);
    assert_eq!(
        c.launcher.start(),
        AtStart::Reconciled(Reconcile::JournalActive, Some(Launched::Held))
    );
    let after_first = records(&c.journal);
    assert_eq!(after_first[2], (4, lrec(Active, B, 2)));
    assert_eq!(c.launcher.start(), AtStart::Launch(Launched::Held));
    assert_eq!(
        records(&c.journal),
        after_first,
        "the second start journalled again"
    );
    assert_eq!(
        launches(&c.requests()),
        [(UnitOp::Restart, 4, B), (UnitOp::Restart, 4, B)]
    );
    // the activation changed nothing: failed, A relaunched; again: nothing more
    let c = card_with(Ok(A), Ok(()), Ok((Some(A), 1)));
    journal_records(&c.journal, &[lrec(Active, A, 1), lrec(Activating, B, 2)]);
    assert_eq!(
        c.launcher.start(),
        AtStart::Reconciled(Reconcile::JournalFailed, Some(Launched::Held))
    );
    let after_first = records(&c.journal);
    assert_eq!(after_first[2], (4, lrec(Failed, B, 2)));
    // the reconciliation changes nothing now: the standing active A is launched, bound to its record
    assert_eq!(c.launcher.start(), AtStart::Launch(Launched::Held));
    assert_eq!(
        records(&c.journal),
        after_first,
        "the second start journalled again"
    );
    assert_eq!(
        launches(&c.requests()),
        [(UnitOp::Restart, 2, A), (UnitOp::Restart, 2, A)]
    );
}

/// First admission only (condition (a)). DENY: with nv-stx-lb.service reported active, or systemd unable to say, the
/// admission is refused: nothing journalled, nothing queued (no stop, no activation). ALLOW: with the unit inactive,
/// the lb is stopped (a no-op), `activating{A,1}` journalled, `ActivateGeneration { role: lb }` queued bound to it,
/// `active{A,1}` journalled and A launched bound to that record, its token held.
#[test]
fn lb_admit_refuses_a_running_or_unknown_unit_and_activates_an_inactive_one() {
    for state in [Some(true), None] {
        let c = card(Err("no link".into()), Ok(()));
        *c.units.0.lock().unwrap() = state;
        assert!(matches!(c.launcher.admit(A), Activated::Refused(_)));
        assert!(records(&c.journal).is_empty());
        assert!(c.requests().is_empty(), "{:?}", c.requests());
    }
    let c = card(Err("no link".into()), Ok(()));
    assert_eq!(c.launcher.admit(A), Activated::Active(Launched::Held));
    use ActivationState::{Activating, Active};
    assert_eq!(
        records(&c.journal),
        [(2, lrec(Activating, A, 1)), (3, lrec(Active, A, 1))]
    );
    let reqs = c.requests();
    assert!(matches!(
        &reqs[0].action,
        HelperAction::UnitControl { unit, op: UnitOp::Stop, instance_token: None, .. } if unit.as_str() == LB_UNIT
    ));
    assert!(matches!(
        &reqs[1].action,
        HelperAction::ActivateGeneration {
            target: ActivationTarget::Role(ServiceRole::Lb),
            artifact,
            generation: 0,
        } if *artifact == A
    ));
    assert_eq!(reqs[1].journal_seq, 2);
    assert_eq!(launches(&reqs), [(UnitOp::Restart, 3, A)]);
    assert!(c.scc.holds_launch());
}

fn staged(kind: ArtifactKind, mode: Mode) -> StagedArtifactRecord {
    StagedArtifactRecord {
        artifact: A.0,
        kind,
        name: "nv-stx-lb".to_owned(),
        version: "0.1.0".to_owned(),
        mode,
        development_epoch: None,
        signature_status: SignatureCode::Verified,
        provenance_status: ProvenanceCode::Verified,
        signers: Vec::new(),
        builder: None,
        trust_generation: 1,
        trust_timestamp_sequence: None,
        platform_match: vec![PlatformFact::Triple],
        verified_at_journal_seq: 1,
        verifier_version: "test".to_owned(),
        staged_state: StagedState::Staged,
        upload_id: nv_stx_types::id::PackageUploadId::from_bytes([1; 16]).unwrap(),
        owner: nv_stx_types::id::PrincipalId::from_bytes([2; 16]).unwrap(),
        release_id: "nv-stx-lb-0.1.0".to_owned(),
        removal: None,
    }
}

/// Condition (b), the verdict itself. ALLOW: a served, eligible data-service record whose manifest lists
/// nv-stx-lb.service only. DENY: no served record (never admitted under the trust policy), an ineligible
/// (development-only) record, another kind, no readable manifest, a manifest without the lb unit, and one also naming
/// storage's unit.
#[test]
fn lb_trust_verdict_admits_only_a_verified_lb_release() {
    let units = |u: &[&str]| Some(u.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>());
    let ok = || Ok(staged(ArtifactKind::DataService, Mode::Production));
    assert_eq!(trust_verdict(ok(), units(&[LB_UNIT])), Ok(()));
    for (record, u) in [
        (Err(StagedRefusal::NotServed), units(&[LB_UNIT])),
        (
            Err(StagedRefusal::Ineligible(
                nv_stx_errors::dep::DEP_DEV_ONLY_ARTIFACT,
            )),
            units(&[LB_UNIT]),
        ),
        (
            Ok(staged(ArtifactKind::KmsService, Mode::Production)),
            units(&[LB_UNIT]),
        ),
        (ok(), None),
        (ok(), units(&[])),
        (ok(), units(&[STORAGE_UNIT])),
        (ok(), units(&[LB_UNIT, STORAGE_UNIT])),
    ] {
        assert!(trust_verdict(record, u.clone()).is_err(), "{u:?}");
    }
}

/// Retry, as storage's: a refused launch is sent once more after the pause (two restarts, the second held); a launch
/// with no helper result holds no token and is owed, and the relaunch ticker's look runs the start again and holds the
/// token, with nothing owed after. DENY: a look while a token is held queues nothing.
#[test]
fn lb_launch_retries_a_refusal_and_owes_a_launch_with_no_result() {
    let c = card_with(Ok(A), Ok(()), Ok((Some(A), 1)));
    journal_records(&c.journal, &[lrec(ActivationState::Active, A, 1)]);
    *c.helper.answers.lock().unwrap() = VecDeque::from([Answered::Refused(None, "busy".into())]);
    assert_eq!(c.launcher.start(), AtStart::Launch(Launched::Held));
    assert_eq!(
        launches(&c.requests()),
        [(UnitOp::Restart, 2, A), (UnitOp::Restart, 2, A)]
    );
    assert!(!c.launcher.launch_is_owed());
    // DENY: nothing owed, a token held: the look queues nothing
    assert_eq!(c.launcher.relaunch_owed(), None);
    assert_eq!(launches(&c.requests()).len(), 2);
    let c = card_with(Ok(A), Ok(()), Ok((Some(A), 1)));
    journal_records(&c.journal, &[lrec(ActivationState::Active, A, 1)]);
    *c.helper.answers.lock().unwrap() = VecDeque::from([Answered::NoResult("no result".into())]);
    assert!(matches!(
        c.launcher.start(),
        AtStart::Launch(Launched::NotHeld(_))
    ));
    assert!(!c.scc.holds_launch());
    assert!(c.launcher.launch_is_owed());
    assert_eq!(
        c.launcher.relaunch_owed(),
        Some(AtStart::Launch(Launched::Held))
    );
    assert!(c.scc.holds_launch());
    assert!(!c.launcher.launch_is_owed());
    assert_eq!(launches(&c.requests()).len(), 2);
}
