//! The KMS card's launch (KMS launch token slice (b); SEAM-19 §3.6, §3.7, CT-DEP-54; SEAM-17 §3.21.1; the SEAM-19
//! co-owners' ruling 2, C2).
//!
//! Hermetic: an in-memory host journal, a stub helper queue that records every request with a snapshot of the journal
//! at the moment it was queued (and, for an executed role activation, writes the stub `roles/kms` state as the helper
//! would), a stub `roles/kms` reader and a stub systemd. Oracles independent of the code under test: the requests the
//! stub received, the `0x0084` frames decoded with the one codec, and a KMS stand-in on a real `SOCK_SEQPACKET`
//! supervisor socket that answers `HelloAck` with a token the test chose (the one the helper request carried, an old
//! one or a foreign one), so the relay's own dial and check decide whether the role is managed.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test module; SEAM-01 §3.11

use std::collections::VecDeque;
use std::num::NonZeroU64;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nv_stx_config::helper::{ActivationTarget, HelperAction, HelperRequest, UnitOp};
use nv_stx_config::role_activation::{self, ActivationState, Reconcile, RoleActivation};
use nv_stx_journal::frame::Frame as JFrame;
use nv_stx_mgmt_api::scc::{
    self, CAP_KMS_ADMIN_V1, HelloAck, KmsAdminResult, RelayError, Role, ScBody, SccRefusal,
    decode_packet, encode_packet,
};
use nv_stx_net::bind::{BindPlan, bind_unix_seqpacket};

use super::*;
use crate::journal::store::PersistError;
use crate::mgmt::kms_relay::KmsScc;

static N: AtomicU32 = AtomicU32::new(0);

const A: ArtifactDigest = ArtifactDigest([0xa1; 32]);
const B: ArtifactDigest = ArtifactDigest([0xb2; 32]);
/// A record type the role fold skips, so the journal's head is never 0.
const FILLER: u16 = 0x0040;

struct TmpDir(PathBuf);
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tmp(tag: &str) -> TmpDir {
    let d = std::env::temp_dir().join(format!(
        "nvstx-kms-launch-{}-{tag}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    TmpDir(d)
}

/// An in-memory host journal: each batch's frames take the next seqs; `append_batch` returns the last.
struct MemJournal {
    frames: Vec<JFrame>,
    read_only: bool,
}

impl Journal for MemJournal {
    fn append_batch(&mut self, records: &[(u16, u16, Vec<u8>)]) -> Result<u64, PersistError> {
        if self.read_only {
            return Err(PersistError::ReadOnly);
        }
        let mut seq = self.frames.last().map_or(0, |f| f.seq);
        for (record_type, payload_version, payload) in records {
            seq += 1;
            self.frames.push(JFrame {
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
        &self.frames
    }
    fn read_only(&self) -> bool {
        self.read_only
    }
}

fn rec(state: ActivationState, artifact: ArtifactDigest, generation: u64) -> RoleActivation {
    RoleActivation {
        role: ServiceRole::Kms,
        artifact,
        generation: NonZeroU64::new(generation).unwrap(),
        state,
    }
}

/// A journal holding the filler at seq 1, then `records` at seqs 2, 3, ...
fn journal(records: &[RoleActivation]) -> Arc<Mutex<MemJournal>> {
    let mut j = MemJournal {
        frames: Vec::new(),
        read_only: false,
    };
    j.append_batch(&[(FILLER, 1, vec![0xf0])]).unwrap();
    for r in records {
        j.append_batch(&[(
            role_activation::RECORD_TYPE,
            role_activation::PAYLOAD_VERSION,
            role_activation::encode(r).unwrap(),
        )])
        .unwrap();
    }
    Arc::new(Mutex::new(j))
}

/// The `0x0084` records of `j`, decoded with the one codec, with their seqs.
fn activations(j: &Mutex<MemJournal>) -> Vec<(u64, RoleActivation)> {
    j.lock()
        .unwrap()
        .frames
        .iter()
        .filter(|f| f.record_type == role_activation::RECORD_TYPE)
        .map(|f| {
            (
                f.seq,
                role_activation::decode(&f.payload, f.payload_version).unwrap(),
            )
        })
        .collect()
}

type Observed = Result<(Option<ArtifactDigest>, u64), String>;

struct StubDisk(Mutex<Observed>);
impl RoleDisk for StubDisk {
    fn observe(&self) -> Observed {
        self.0.lock().unwrap().clone()
    }
}

struct StubUnits(Mutex<Option<bool>>);
impl UnitState for StubUnits {
    fn active(&self, _: &str) -> Option<bool> {
        *self.0.lock().unwrap()
    }
    fn account_installed(&self, _: nv_stx_types::topology::ServiceRole) -> bool {
        true
    }
}

/// The stub helper queue: answers from `answers` in order (`Executed` once they run out), records each request with
/// the journal's frames at the moment it was queued, and for an executed role activation writes the stub disk as the
/// helper's `ActivateGeneration` does: the release and the generation of the `activating` record at its seq.
struct StubHelper {
    answers: Mutex<VecDeque<Answered>>,
    seen: Mutex<Vec<(HelperRequest, Vec<JFrame>)>>,
    journal: Arc<Mutex<MemJournal>>,
    disk: Arc<StubDisk>,
}

impl HelperPort for StubHelper {
    fn submit(&self, req: &HelperRequest) -> Answered {
        let frames = self.journal.lock().unwrap().frames.clone();
        let answer = self
            .answers
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Answered::Executed);
        if let (Answered::Executed, HelperAction::ActivateGeneration { artifact, .. }) =
            (&answer, &req.action)
        {
            let f = frames.iter().find(|f| f.seq == req.journal_seq).unwrap();
            let r = role_activation::decode(&f.payload, f.payload_version).unwrap();
            *self.disk.0.lock().unwrap() = Ok((Some(*artifact), r.generation.get()));
        }
        self.seen.lock().unwrap().push((req.clone(), frames));
        answer
    }
}

impl StubHelper {
    fn requests(&self) -> Vec<HelperRequest> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .map(|(r, _)| r.clone())
            .collect()
    }
}

/// One card: the journal, the stubs, the relay's SCC end on a socket under its own runtime directory, the launcher.
struct Card {
    rt: TmpDir,
    journal: Arc<Mutex<MemJournal>>,
    helper: Arc<StubHelper>,
    disk: Arc<StubDisk>,
    units: Arc<StubUnits>,
    scc: Arc<SupervisorScc>,
    launcher: KmsLauncher,
}

fn card(records: &[RoleActivation], observed: Observed, active: Option<bool>) -> Card {
    let rt = tmp("rt");
    let journal = journal(records);
    let disk = Arc::new(StubDisk(Mutex::new(observed)));
    let helper = Arc::new(StubHelper {
        answers: Mutex::new(VecDeque::new()),
        seen: Mutex::new(Vec::new()),
        journal: Arc::clone(&journal),
        disk: Arc::clone(&disk),
    });
    let units = Arc::new(StubUnits(Mutex::new(active)));
    let scc = Arc::new(SupervisorScc::new(
        rt.0.join("supervisor/kms/supervisor.sock"),
    ));
    let j: Arc<Mutex<dyn Journal>> = journal.clone();
    let launcher = KmsLauncher {
        scc: Arc::clone(&scc),
        journal: j,
        helper: helper.clone(),
        disk: disk.clone(),
        units: units.clone(),
        copies: copies(&rt.0),
        node: NodeId::from_bytes([0x4e; 16]).unwrap(),
        epoch: Arc::new(|| DevelopmentEpoch::new(1)),
        config: None,
        dropins: None,
    };
    Card {
        rt,
        journal,
        helper,
        disk,
        units,
        scc,
        launcher,
    }
}

impl Card {
    fn answer(&self, answers: Vec<Answered>) {
        *self.helper.answers.lock().unwrap() = answers.into();
    }
}

/// The unit-environment token a `UnitControl` start or restart of nv-stx-kms carried, checked as 64 lowercase hex
/// independently of the token type's own parser.
fn launch_token(req: &HelperRequest) -> (UnitOp, String) {
    let HelperAction::UnitControl {
        unit,
        op,
        instance_token: Some(t),
        ..
    } = &req.action
    else {
        panic!("not a role launch: {req:?}");
    };
    assert_eq!(unit.as_str(), KMS_UNIT);
    let hex = t.env_value().to_owned();
    assert_eq!(hex.len(), 64);
    assert!(
        hex.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
        "not lowercase hex"
    );
    (*op, hex)
}

fn wire(hex: &str) -> Vec<u8> {
    InstanceToken::from_env_value(hex)
        .unwrap()
        .wire_bytes()
        .to_vec()
}

/// A KMS stand-in on a real supervisor socket under `rt` (SEAM-12 0x0005): for one connection it answers `Hello` with a
/// `HelloAck` carrying `token` (after `gate` releases it, when given, having signalled `hello` first) and `KmsAdmin`
/// with `answer`; it returns every packet it received, decoded.
fn standin(
    rt: &Path,
    token: Vec<u8>,
    answer: Vec<u8>,
    gate: Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>,
) -> std::thread::JoinHandle<Vec<ScBody>> {
    for (d, mode) in [("supervisor", 0o755), ("supervisor/kms", 0o750)] {
        let _ = std::fs::create_dir(rt.join(d));
        std::fs::set_permissions(rt.join(d), std::fs::Permissions::from_mode(mode)).unwrap();
    }
    let _ = std::fs::remove_file(rt.join("supervisor/kms/supervisor.sock"));
    let spec = nv_stx_net::registry::listener_by_name("svc.supervisor").unwrap();
    let gid = std::fs::metadata(rt).unwrap().gid();
    let l = bind_unix_seqpacket(
        spec,
        &BindPlan::Unix {
            path: "supervisor/<role>/supervisor.sock",
        },
        rt,
        Some(gid),
        ServiceRole::Kms,
    )
    .unwrap();
    std::thread::spawn(move || {
        let (c, _) = l.accept().unwrap();
        let mut got = Vec::new();
        let mut buf = vec![0u8; scc::MAX_PACKET_BYTES];
        while let Ok(n @ 1..) = c.recv(&mut buf) {
            let body = decode_packet(&buf[..n]).unwrap();
            let reply = match &body {
                ScBody::Hello(_) => {
                    if let Some((hello, release)) = &gate {
                        hello.send(()).unwrap();
                        release.recv().unwrap();
                    }
                    Some(ScBody::HelloAck(HelloAck {
                        protocol_major: 1,
                        protocol_minor: 0,
                        role: i32::from(Role::Kms),
                        pid: 4242,
                        instance_token: token.clone(),
                        loaded_artifact_digest: vec![0xd1; 32],
                        release_version: "0.1.0".into(),
                        capabilities: vec![CAP_KMS_ADMIN_V1.to_owned()],
                    }))
                }
                ScBody::KmsAdmin(_) => Some(ScBody::KmsAdminResult(KmsAdminResult {
                    result: answer.clone(),
                })),
                _ => None,
            };
            got.push(body);
            if let Some(r) = reply {
                c.send(&encode_packet(r).unwrap()).unwrap();
            }
        }
        got
    })
}

/// The relay against a stand-in answering `token`: the relay's result and what the stand-in received.
fn relay_against(c: &Card, token: Vec<u8>) -> (Result<Vec<u8>, RelayError>, Vec<ScBody>) {
    let s = standin(&c.rt.0, token, b"kms-result".to_vec(), None);
    let r = c.scc.relay(b"kms-request");
    (r, s.join().unwrap())
}

/// The agent's launch-token copies under a card's directory: `<rt>/state/launch` (the agent's state directory's
/// `launch/` on a card).
fn copies_dir(rt: &Path) -> PathBuf {
    rt.join("state/launch")
}

/// The card's copies, as `lifecycle::serve` builds them: below the state directory (0700), owned by this process.
fn copies(rt: &Path) -> Arc<LaunchCopies> {
    std::fs::create_dir_all(rt.join("state")).unwrap();
    std::fs::set_permissions(rt.join("state"), std::fs::Permissions::from_mode(0o700)).unwrap();
    Arc::new(LaunchCopies::below(
        &rt.join("state"),
        Some(nv_stx_net::proc_ids::current().unwrap()),
    ))
}

/// The copy a launch left for kms, read here independently of the code under test: its bytes, after checking it is a
/// 0600 file in a 0700 directory; `None` when there is none.
fn read_copy(rt: &Path) -> Option<Vec<u8>> {
    let dir = copies_dir(rt);
    let file = dir.join("kms.token");
    if !file.exists() {
        return None;
    }
    assert_eq!(std::fs::metadata(&dir).unwrap().mode() & 0o7777, 0o700);
    assert_eq!(std::fs::metadata(&file).unwrap().mode() & 0o7777, 0o600);
    Some(std::fs::read(file).unwrap())
}

fn copy_of(hex: &str, release: ArtifactDigest) -> Option<Vec<u8>> {
    let mut v = wire(hex);
    v.extend_from_slice(&release.0);
    Some(v)
}

/// A previous agent run's copy of the `role` launch's token `token` for release `release`, written here independently
/// of the code under test: the directory 0700, the file `mode`, 32 token bytes then the 32 release digest bytes.
fn write_copy(rt: &Path, role: &str, token: &[u8], release: ArtifactDigest, mode: u32) {
    let dir = copies_dir(rt);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(rt.join("state"), std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.join(format!("{role}.token"));
    let mut bytes = token.to_vec();
    bytes.extend_from_slice(&release.0);
    std::fs::write(&path, bytes).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// The `UnitControl` start or restart ops the helper was asked for on nv-stx-kms.service.
fn launch_ops(reqs: &[HelperRequest]) -> Vec<UnitOp> {
    reqs.iter()
        .filter_map(|r| match &r.action {
            HelperAction::UnitControl { unit, op, .. }
                if unit.as_str() == KMS_UNIT && matches!(op, UnitOp::Start | UnitOp::Restart) =>
            {
                Some(*op)
            }
            _ => None,
        })
        .collect()
}

/// Every event and span field logged while `f` runs on this thread, as `name=value` text.
fn captured<T>(f: impl FnOnce() -> T) -> (T, String) {
    #[derive(Clone)]
    struct Capture(Arc<Mutex<String>>);
    struct V<'a>(&'a mut String);
    impl tracing::field::Visit for V<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            use std::fmt::Write as _;
            let _ = write!(self.0, " {}={value:?}", field.name());
        }
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            use std::fmt::Write as _;
            let _ = write!(self.0, " {}={value}", field.name());
        }
    }
    impl tracing::Subscriber for Capture {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            span.record(&mut V(&mut self.0.lock().unwrap()));
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, values: &tracing::span::Record<'_>) {
            values.record(&mut V(&mut self.0.lock().unwrap()));
        }
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            let mut s = self.0.lock().unwrap();
            event.record(&mut V(&mut s));
            s.push('\n');
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }
    let c = Capture(Arc::default());
    let out = tracing::subscriber::with_default(c.clone(), f);
    let text = c.0.lock().unwrap().clone();
    (out, text)
}

// ---------------------------------------------------------------------------------------------------------------
// Activation and launch

/// ALLOW (CT-DEP-54, the agent half): on a KMS card the activation stops nv-stx-kms first, journals
/// `activating{kms, A, 1}` before `ActivateGeneration { Role(Kms) }` is queued bound to that record's seq, journals
/// `active{1}` from the executed result, then queues a `UnitControl` start (systemd reports the unit inactive)
/// bound to the `active` record, carrying a 64-hex token. The relay then holds that token: a stand-in role returning it
/// in `HelloAck` is managed (it gets the `KmsAdmin`, and its result comes back).
#[test]
fn b_allow_kms_card_launch_journals_activation_in_order_and_holds_the_token() {
    let c = card(&[], Ok((None, 0)), Some(false));
    assert!(!c.scc.holds_launch());
    let out = c.launcher.activate(A);
    assert_eq!(out, Activated::Active(Launched::Held));
    // the journal: activating then active, at seqs 2 and 3 (the filler is 1)
    assert_eq!(
        activations(&c.journal),
        [
            (2, rec(ActivationState::Activating, A, 1)),
            (3, rec(ActivationState::Active, A, 1))
        ]
    );
    let seen = c.helper.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 3, "{seen:?}");
    // 1. the stop, first, before any 0x0084 record, with no token
    let HelperAction::UnitControl {
        op: UnitOp::Stop,
        instance_token: None,
        ..
    } = &seen[0].0.action
    else {
        panic!("the first request is not the stop: {:?}", seen[0].0);
    };
    assert!(
        seen[0]
            .1
            .iter()
            .all(|f| f.record_type != role_activation::RECORD_TYPE)
    );
    // 2. the activation, bound to the activating record, which was already durable when it was queued
    assert_eq!(seen[1].0.journal_seq, 2);
    assert_eq!(
        seen[1].0.action,
        HelperAction::ActivateGeneration {
            target: ActivationTarget::Role(ServiceRole::Kms),
            artifact: A,
            generation: 0,
        }
    );
    let at = seen[1].1.iter().find(|f| f.seq == 2).unwrap();
    assert_eq!(
        role_activation::decode(&at.payload, at.payload_version).unwrap(),
        rec(ActivationState::Activating, A, 1)
    );
    // 3. the start, bound to the active record, with the release and a 64-hex token
    assert_eq!(seen[2].0.journal_seq, 3);
    let (op, hex) = launch_token(&seen[2].0);
    assert_eq!(op, UnitOp::Start);
    let HelperAction::UnitControl {
        expected_release, ..
    } = &seen[2].0.action
    else {
        unreachable!()
    };
    assert_eq!(*expected_release, A);
    // the relay holds it: the stand-in returning the launch's token is managed
    assert!(c.scc.holds_launch());
    let (r, got) = relay_against(&c, wire(&hex));
    assert_eq!(r.unwrap(), b"kms-result");
    assert_eq!(got.len(), 2, "{got:?}");
    assert!(matches!(got[1], ScBody::KmsAdmin(_)));
}

/// DENY: a role whose `HelloAck` returns another token, or none (empty, or all zero), is refused after the launch:
/// it gets `Hello` and nothing else.
#[test]
fn b_deny_hello_ack_with_a_different_or_absent_token_is_refused() {
    let c = card(
        &[rec(ActivationState::Active, A, 1)],
        Ok((Some(A), 1)),
        Some(false),
    );
    assert_eq!(
        c.launcher.start(),
        AtStart::Reconciled(Reconcile::Nothing, Some(Launched::Held))
    );
    let foreign = InstanceToken::generate().unwrap();
    for (token, want) in [
        (foreign.wire_bytes().to_vec(), SccRefusal::TokenMismatch),
        (Vec::new(), SccRefusal::TokenMalformed),
        (vec![0u8; 32], SccRefusal::TokenMalformed),
    ] {
        let (r, got) = relay_against(&c, token);
        assert_eq!(r, Err(RelayError::Refused(want)));
        assert_eq!(got.len(), 1, "only Hello: {got:?}");
        assert!(matches!(got[0], ScBody::Hello(_)));
    }
}

/// DENY: every launch draws a fresh token; a restart of a running unit is a `restart`, and afterwards the role
/// holding the old token is refused while the one holding the new token is managed.
#[test]
fn b_deny_restart_issues_a_fresh_token_and_the_old_one_is_refused() {
    let c = card(
        &[rec(ActivationState::Active, A, 1)],
        Ok((Some(A), 1)),
        Some(true),
    );
    assert_eq!(
        c.launcher.start(),
        AtStart::Reconciled(Reconcile::Nothing, Some(Launched::Held))
    );
    // the agent restarts: the unit is still running, so the launch is a restart with a new token
    assert_eq!(
        c.launcher.start(),
        AtStart::Reconciled(Reconcile::Nothing, Some(Launched::Held))
    );
    let reqs = c.helper.requests();
    assert_eq!(reqs.len(), 2);
    let (op1, old) = launch_token(&reqs[0]);
    let (op2, new) = launch_token(&reqs[1]);
    assert_eq!((op1, op2), (UnitOp::Restart, UnitOp::Restart));
    assert_ne!(old, new, "a restart reused the token");
    assert!(reqs.iter().all(|r| r.journal_seq == 2));
    let (r, got) = relay_against(&c, wire(&old));
    assert_eq!(r, Err(RelayError::Refused(SccRefusal::TokenMismatch)));
    assert_eq!(got.len(), 1, "{got:?}");
    let (r, _) = relay_against(&c, wire(&new));
    assert_eq!(r.unwrap(), b"kms-result");
    // systemd unable to say whether the unit runs: restart too, never a start beside an old process
    *c.units.0.lock().unwrap() = None;
    let _ = c.launcher.launch(2, A);
    let (op3, _) = launch_token(&c.helper.requests()[2]);
    assert_eq!(op3, UnitOp::Restart);
}

/// DENY: a launch the helper refuses, or answers nothing for, holds no token, and a token held from an earlier launch
/// is released: the relay answers unavailable without a dial.
#[test]
fn b_deny_helper_refusal_holds_no_launch_and_the_relay_is_unavailable() {
    let c = card(
        &[rec(ActivationState::Active, A, 1)],
        Ok((Some(A), 1)),
        Some(false),
    );
    assert_eq!(c.launcher.launch(2, A), Launched::Held);
    assert!(c.scc.holds_launch());
    assert!(read_copy(&c.rt.0).is_some());
    c.answer(vec![Answered::Refused(
        Some("DEP_HELPER_REFUSED".into()),
        "journal_seq 2 is not role kms's current active RoleActivation record".into(),
    )]);
    assert!(matches!(c.launcher.launch(2, A), Launched::NotHeld(_)));
    assert!(!c.scc.holds_launch());
    assert_eq!(c.scc.relay(b"x"), Err(RelayError::Unavailable));
    // a launch that did not run leaves no copy to adopt
    assert_eq!(read_copy(&c.rt.0), None);
    assert_eq!(c.launcher.launch(2, A), Launched::Held);
    c.answer(vec![Answered::NoResult("no result within the wait".into())]);
    assert!(matches!(c.launcher.launch(2, A), Launched::NotHeld(_)));
    assert!(!c.scc.holds_launch());
    // nor does one whose outcome is unknown
    assert_eq!(read_copy(&c.rt.0), None);
}

/// Item 4, the option taken (stop first). DENY: when the stop of nv-stx-kms does not execute, nothing is journalled and
/// no activation is queued.
#[test]
fn b_deny_activation_without_a_stopped_unit_journals_nothing() {
    let c = card(
        &[rec(ActivationState::Active, A, 1)],
        Ok((Some(A), 1)),
        Some(true),
    );
    c.answer(vec![Answered::Refused(
        Some("DEP_HELPER_REFUSED".into()),
        "stop failed".into(),
    )]);
    assert!(matches!(c.launcher.activate(B), Activated::Refused(_)));
    assert_eq!(
        activations(&c.journal),
        [(2, rec(ActivationState::Active, A, 1))]
    );
    assert_eq!(c.helper.requests().len(), 1);
    // an activation in flight (last record activating) is refused before any write too
    let c = card(
        &[rec(ActivationState::Activating, A, 1)],
        Ok((None, 0)),
        Some(false),
    );
    assert!(matches!(c.launcher.activate(B), Activated::Refused(_)));
    assert_eq!(activations(&c.journal).len(), 1);
}

/// DENY: the helper refuses the activation: `failed{2}` is journalled and the release still active (A, its record at
/// seq 2) is launched again; the refused release never is.
#[test]
fn b_deny_refused_activation_journals_failed_and_relaunches_the_standing_release() {
    let c = card(
        &[rec(ActivationState::Active, A, 1)],
        Ok((Some(A), 1)),
        Some(false),
    );
    c.answer(vec![
        Answered::Executed,
        Answered::Refused(Some("DEP_GENERATION_CONFLICT".into()), "conflict".into()),
    ]);
    let out = c.launcher.activate(B);
    assert_eq!(
        out,
        Activated::Failed("conflict".into(), Some(Launched::Held))
    );
    assert_eq!(
        activations(&c.journal),
        [
            (2, rec(ActivationState::Active, A, 1)),
            (3, rec(ActivationState::Activating, B, 2)),
            (4, rec(ActivationState::Failed, B, 2)),
        ]
    );
    let reqs = c.helper.requests();
    assert_eq!(reqs.len(), 3);
    let HelperAction::ActivateGeneration { generation: 1, .. } = reqs[1].action else {
        panic!("{:?}", reqs[1]);
    };
    assert_eq!(reqs[2].journal_seq, 2);
    let HelperAction::UnitControl {
        expected_release, ..
    } = &reqs[2].action
    else {
        panic!("{:?}", reqs[2]);
    };
    assert_eq!(*expected_release, A);
}

// ---------------------------------------------------------------------------------------------------------------
// Reconciliation at start: one test per row of role_activation::reconcile the agent's start reaches

/// The launch request of `c` at index `i`: its seq and release.
fn launched_as(c: &Card, i: usize) -> (u64, ArtifactDigest) {
    let r = &c.helper.requests()[i];
    let _ = launch_token(r);
    let HelperAction::UnitControl {
        expected_release, ..
    } = &r.action
    else {
        unreachable!()
    };
    (r.journal_seq, *expected_release)
}

/// Row `activating` + observed = its (artifact, generation): `active` journalled, and that release launched bound to
/// the new record.
#[test]
fn b_reconcile_activating_completed_on_disk_journals_active_and_launches_it() {
    let c = card(
        &[
            rec(ActivationState::Active, A, 1),
            rec(ActivationState::Activating, B, 2),
        ],
        Ok((Some(B), 2)),
        Some(false),
    );
    assert_eq!(
        c.launcher.start(),
        AtStart::Reconciled(Reconcile::JournalActive, Some(Launched::Held))
    );
    assert_eq!(
        activations(&c.journal)[2],
        (4, rec(ActivationState::Active, B, 2))
    );
    assert_eq!(launched_as(&c, 0), (4, B));
}

/// Row `activating` + observed = the previous active's: `failed` journalled, and the previous release launched bound
/// to its own record.
#[test]
fn b_reconcile_activating_unchanged_on_disk_journals_failed_and_relaunches_the_previous() {
    let c = card(
        &[
            rec(ActivationState::Active, A, 1),
            rec(ActivationState::Activating, B, 2),
        ],
        Ok((Some(A), 1)),
        Some(false),
    );
    assert_eq!(
        c.launcher.start(),
        AtStart::Reconciled(Reconcile::JournalFailed, Some(Launched::Held))
    );
    assert_eq!(
        activations(&c.journal)[2],
        (4, rec(ActivationState::Failed, B, 2))
    );
    assert_eq!(launched_as(&c, 0), (2, A));
}

/// Row `activating` with no previous active + observed (none, 0): `failed` journalled, nothing launched.
#[test]
fn b_reconcile_first_activating_unchanged_journals_failed_and_launches_nothing() {
    let c = card(
        &[rec(ActivationState::Activating, A, 1)],
        Ok((None, 0)),
        Some(false),
    );
    assert_eq!(
        c.launcher.start(),
        AtStart::Reconciled(Reconcile::JournalFailed, None)
    );
    assert_eq!(
        activations(&c.journal)[1],
        (3, rec(ActivationState::Failed, A, 1))
    );
    assert!(c.helper.requests().is_empty());
    assert!(!c.scc.holds_launch());
}

/// The fail-closed rows: nothing journalled, nothing queued, no token held, the state logged at error.
fn fail_closed(records: &[RoleActivation], observed: (Option<ArtifactDigest>, u64)) {
    let c = card(records, Ok(observed), Some(false));
    let before = activations(&c.journal);
    let (out, logs) = captured(|| c.launcher.start());
    assert_eq!(out, AtStart::Reconciled(Reconcile::FailClosed, None));
    assert_eq!(activations(&c.journal), before);
    assert!(c.helper.requests().is_empty());
    assert!(!c.scc.holds_launch());
    assert!(
        logs.contains("neither the activation's result nor the state before it"),
        "{logs}"
    );
    assert!(logs.contains("f.observed_generation="), "{logs}");
}

/// Row `activating` + anything else (the link switched, its generation unwritten): fail closed.
#[test]
fn b_reconcile_activating_partial_switch_fails_closed() {
    fail_closed(
        &[
            rec(ActivationState::Active, A, 1),
            rec(ActivationState::Activating, B, 2),
        ],
        (Some(B), 1),
    );
}

/// Row `active` + observed = its own: nothing journalled, its release launched bound to it.
#[test]
fn b_reconcile_active_matching_disk_launches_it() {
    let c = card(
        &[rec(ActivationState::Active, A, 1)],
        Ok((Some(A), 1)),
        Some(false),
    );
    assert_eq!(
        c.launcher.start(),
        AtStart::Reconciled(Reconcile::Nothing, Some(Launched::Held))
    );
    assert_eq!(activations(&c.journal).len(), 1);
    assert_eq!(launched_as(&c, 0), (2, A));
}

/// S1.6 part 3: a role configuration over a real settled host journal in which `body` (if any) was applied by a node
/// administrator through `DesiredConfigHost::apply`, writing below `services`.
fn applied_config(d: &Path, body: Option<&[u8]>) -> crate::mgmt::desired_config::RoleConfig {
    use crate::mgmt::desired_config::DesiredConfigHost;
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        crate::journal::store::Store::open_settled(&d.join("journal"), [0x4e; 16]).unwrap(),
    ));
    let host = DesiredConfigHost::open(j, 1_762_400_000_000).unwrap();
    if let Some(body) = body {
        let answer = host.apply(
            nv_stx_types::id::PrincipalId::from_bytes([0x70; 16]).unwrap(),
            "k-s16",
            Some("\"0\""),
            body,
            &nv_stx_types::id::RequestId::from_bytes([0x44; 16]).unwrap(),
        );
        let crate::mgmt::session::Answer::Tagged(200, _, tag) = answer else {
            panic!("the apply was not accepted");
        };
        assert_eq!(tag, "\"1\"");
    }
    let services = d.join("services");
    std::fs::create_dir_all(services.join("kms")).unwrap();
    std::fs::set_permissions(services.join("kms"), std::fs::Permissions::from_mode(0o750)).unwrap();
    crate::mgmt::desired_config::RoleConfig {
        desired: Some(Arc::new(host)),
        services_root: services,
        preset: "empty-core@2".to_owned(),
    }
}

/// S1.6 part 3, the DONE-TEST chain's agent half (SEAM-17 §3.22 interim, SEAM-19 §3.10): a node administrator applies
/// `tests/fixtures/s16-kms-desired.json`; the kms launch at start installs `services/kms/current.json`, a link to
/// `effective-1.json` (0440), whose bytes are exactly `tests/fixtures/s16-kms-current.json` (written by an independent
/// canonicaliser; nv-stx-kms's `s16_kms_parses_the_agent_installed_current_json_fixture` parses the same file), and
/// only then queues the launch. ALLOW: launched and held.
#[test]
fn s16_applied_kms_document_is_installed_before_the_launch() {
    let d = tmp("s16");
    let mut c = card(
        &[rec(ActivationState::Active, A, 1)],
        Ok((Some(A), 1)),
        Some(false),
    );
    let body = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fixtures/s16-kms-desired.json"
    ));
    let want = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fixtures/s16-kms-current.json"
    ));
    let cfg = applied_config(&d.0, Some(body));
    let dir = cfg.services_root.join("kms");
    c.launcher.config = Some(cfg);
    assert_eq!(
        c.launcher.start(),
        AtStart::Reconciled(Reconcile::Nothing, Some(Launched::Held))
    );
    assert_eq!(launched_as(&c, 0), (2, A));
    let current = dir.join(nv_stx_runtime::effective_file::CURRENT);
    assert_eq!(
        std::fs::read_link(&current).unwrap(),
        PathBuf::from("effective-1.json")
    );
    assert_eq!(std::fs::read(&current).unwrap(), want.to_vec());
    let mode = std::fs::metadata(dir.join("effective-1.json"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o7777, 0o440);
}

/// S1.6 part 3 (SEAM-19 §3.10 "+1 per rendered change"): the effective generation is the role directory's own. A
/// relaunch with nothing changed keeps it; a new release under the same applied document (an activation without a new
/// apply) installs the next one, so the role still launches; it never goes back.
#[test]
fn s16_a_new_release_without_a_new_apply_installs_the_next_effective_generation() {
    use crate::mgmt::desired_config::Installed;
    let d = tmp("s16-gen");
    let body = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fixtures/s16-kms-desired.json"
    ));
    let cfg = applied_config(&d.0, Some(body));
    let dir = cfg.services_root.join("kms");
    assert_eq!(
        cfg.install("kms", &A, &serde_json::Map::new()),
        Ok(Installed::Generation(1))
    );
    assert_eq!(
        cfg.install("kms", &A, &serde_json::Map::new()),
        Ok(Installed::Generation(1)),
        "unchanged"
    );
    assert_eq!(
        cfg.install("kms", &B, &serde_json::Map::new()),
        Ok(Installed::Generation(2)),
        "new release"
    );
    assert_eq!(
        std::fs::read_link(dir.join(nv_stx_runtime::effective_file::CURRENT)).unwrap(),
        PathBuf::from("effective-2.json")
    );
    let two = std::fs::read(dir.join("effective-2.json")).unwrap();
    let release =
        nv_stx_config::effective::EffectiveConfig::<serde_json::Value>::parse(&two, "kms")
            .unwrap()
            .release;
    assert_eq!(release, "b2".repeat(32));
    assert_eq!(
        cfg.install("kms", &B, &serde_json::Map::new()),
        Ok(Installed::Generation(2))
    );
    // back to release A is a new rendered change too: generation 3, never a return to 1
    assert_eq!(
        cfg.install("kms", &A, &serde_json::Map::new()),
        Ok(Installed::Generation(3))
    );
}

/// S1.6 part 3. DENY: the role directory is missing (packaging did not create it), so the configuration cannot be
/// installed: nothing is queued and no token is held. PRESERVE: a document with no kms entry writes nothing and
/// launches kms as before.
#[test]
fn s16_a_failed_install_launches_nothing_and_no_entry_launches_as_before() {
    let d = tmp("s16-deny");
    let mut c = card(
        &[rec(ActivationState::Active, A, 1)],
        Ok((Some(A), 1)),
        Some(false),
    );
    let body = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fixtures/s16-kms-desired.json"
    ));
    let cfg = applied_config(&d.0, Some(body));
    std::fs::remove_dir(cfg.services_root.join("kms")).unwrap();
    c.launcher.config = Some(cfg);
    let AtStart::Reconciled(Reconcile::Nothing, Some(Launched::NotHeld(why))) = c.launcher.start()
    else {
        panic!("a failed install must not launch");
    };
    assert!(why.contains("not installed"), "{why}");
    assert!(c.helper.requests().is_empty(), "nothing queued");
    assert!(!c.scc.holds_launch());

    let d = tmp("s16-none");
    let mut c = card(
        &[rec(ActivationState::Active, A, 1)],
        Ok((Some(A), 1)),
        Some(false),
    );
    let cfg = applied_config(
        &d.0,
        Some(br#"{"services":[{"service":"lb","values":{"x":1}}]}"#),
    );
    let dir = cfg.services_root.join("kms");
    c.launcher.config = Some(cfg);
    assert_eq!(
        c.launcher.start(),
        AtStart::Reconciled(Reconcile::Nothing, Some(Launched::Held))
    );
    assert_eq!(
        std::fs::read_dir(&dir).unwrap().count(),
        0,
        "nothing written"
    );
}

/// Row `failed` + observed = the previous active's: nothing journalled, the previous release launched bound to its
/// record; with no previous active (and (none, 0) observed) nothing is launched.
#[test]
fn b_reconcile_failed_with_the_previous_on_disk_launches_the_previous() {
    let c = card(
        &[
            rec(ActivationState::Active, A, 1),
            rec(ActivationState::Failed, B, 2),
        ],
        Ok((Some(A), 1)),
        Some(false),
    );
    assert_eq!(
        c.launcher.start(),
        AtStart::Reconciled(Reconcile::Nothing, Some(Launched::Held))
    );
    assert_eq!(activations(&c.journal).len(), 2);
    assert_eq!(launched_as(&c, 0), (2, A));
    let c = card(
        &[rec(ActivationState::Failed, A, 1)],
        Ok((None, 0)),
        Some(false),
    );
    assert_eq!(
        c.launcher.start(),
        AtStart::Reconciled(Reconcile::Nothing, None)
    );
    assert!(c.helper.requests().is_empty());
}

/// Row `active` + anything else (drift): fail closed.
#[test]
fn b_reconcile_active_drifted_disk_fails_closed() {
    fail_closed(&[rec(ActivationState::Active, A, 1)], (Some(B), 1));
}

/// Row `failed` + anything else: fail closed.
#[test]
fn b_reconcile_failed_drifted_disk_fails_closed() {
    fail_closed(
        &[
            rec(ActivationState::Active, A, 1),
            rec(ActivationState::Failed, B, 2),
        ],
        (Some(B), 2),
    );
}

/// No record of kms: nothing was ever activated here, nothing is read or launched. An unreadable `roles/kms`, a
/// read-only journal or a record that does not decode launches nothing either.
#[test]
fn b_reconcile_no_record_or_unreadable_state_launches_nothing() {
    let c = card(&[], Ok((Some(A), 1)), Some(false));
    assert_eq!(c.launcher.start(), AtStart::NeverActivated);
    assert!(c.helper.requests().is_empty());
    let c = card(
        &[rec(ActivationState::Active, A, 1)],
        Err("roles/kms/active is not a symlink owned by uid 0".into()),
        Some(false),
    );
    assert!(matches!(c.launcher.start(), AtStart::Unavailable(_)));
    assert!(c.helper.requests().is_empty());
    let c = card(
        &[rec(ActivationState::Active, A, 1)],
        Ok((Some(A), 1)),
        Some(false),
    );
    c.journal.lock().unwrap().read_only = true;
    assert!(matches!(c.launcher.start(), AtStart::Unavailable(_)));
    let c = card(&[], Ok((Some(A), 1)), Some(false));
    c.journal
        .lock()
        .unwrap()
        .append_batch(&[(
            role_activation::RECORD_TYPE,
            role_activation::PAYLOAD_VERSION,
            vec![0xff],
        )])
        .unwrap();
    assert!(matches!(c.launcher.start(), AtStart::Unavailable(_)));
    assert!(c.helper.requests().is_empty());
    assert!(!c.scc.holds_launch());
}

// ---------------------------------------------------------------------------------------------------------------
// The token stays out of logs and the journal; the relay's guard is not held across the dial

/// No token sent in any launch (activation, reconcile, restart, a refused launch) appears in a captured log field,
/// in either form, nor in any journal payload.
#[test]
fn b_token_never_in_captured_logs_or_the_journal() {
    let c = card(&[], Ok((None, 0)), Some(false));
    let ((), logs) = captured(|| {
        assert_eq!(c.launcher.activate(A), Activated::Active(Launched::Held));
        *c.units.0.lock().unwrap() = Some(true);
        assert!(matches!(c.launcher.start(), AtStart::Reconciled(..)));
        c.answer(vec![Answered::Refused(None, "refused".into())]);
        assert!(matches!(c.launcher.launch(3, A), Launched::NotHeld(_)));
        assert_eq!(c.launcher.activate(B), Activated::Active(Launched::Held));
    });
    assert!(
        logs.contains("kms launch"),
        "the capture saw nothing: {logs}"
    );
    let tokens: Vec<String> = c
        .helper
        .requests()
        .iter()
        .filter_map(|r| match &r.action {
            HelperAction::UnitControl {
                instance_token: Some(t),
                ..
            } => Some(t.env_value().to_owned()),
            _ => None,
        })
        .collect();
    assert_eq!(tokens.len(), 4);
    let frames = c.journal.lock().unwrap().frames.clone();
    for hex in &tokens {
        assert!(!logs.contains(hex.as_str()), "a token reached a log");
        let raw = wire(hex);
        for f in &frames {
            assert!(
                !f.payload.windows(32).any(|w| w == raw.as_slice()),
                "a token reached the journal"
            );
            assert!(
                !f.payload.windows(64).any(|w| w == hex.as_bytes()),
                "a token reached the journal"
            );
        }
    }
    // the disk the stub helper wrote follows the second activation
    assert_eq!(*c.disk.0.lock().unwrap(), Ok((Some(B), 2)));
}

/// nv-stx7's review L1: a relay waiting on the role (its `Hello` sent, the role not yet answering) does not hold the
/// launch's lock: another caller reads, releases and replaces the launch meanwhile, and the waiting relay completes on
/// its own reference to the token it started with.
#[test]
fn b_relay_guard_is_not_held_across_the_dial() {
    let c = card(
        &[rec(ActivationState::Active, A, 1)],
        Ok((Some(A), 1)),
        Some(false),
    );
    assert_eq!(c.launcher.launch(2, A), Launched::Held);
    let (_, hex) = launch_token(&c.helper.requests()[0]);
    let (hello_tx, hello_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let s = standin(
        &c.rt.0,
        wire(&hex),
        b"kms-result".to_vec(),
        Some((hello_tx, release_rx)),
    );
    let scc = Arc::clone(&c.scc);
    let first = std::thread::spawn(move || scc.relay(b"kms-request"));
    hello_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("the relay did not reach the role");
    // mid-dial: the launch is readable and replaceable at once
    let (done_tx, done_rx) = mpsc::channel();
    let scc = Arc::clone(&c.scc);
    std::thread::spawn(move || {
        let held = scc.holds_launch();
        scc.release();
        let released = !scc.holds_launch();
        scc.hold(InstanceToken::generate().unwrap());
        done_tx.send((held, released, scc.holds_launch())).unwrap();
    });
    let probed = done_rx.recv_timeout(Duration::from_secs(5));
    release_tx.send(()).unwrap();
    assert_eq!(
        probed.expect("the launch's lock was held across the dial"),
        (true, true, true)
    );
    assert_eq!(first.join().unwrap().unwrap(), b"kms-result");
    assert_eq!(s.join().unwrap().len(), 2);
}

// ---------------------------------------------------------------------------------------------------------------
// An agent restart adopts the running role it launched (SEAM-19 §3.11 step 8)

/// ALLOW (SEAM-19 §3.11 step 8: "adopt running role units ... Must not: restart running roles"): the agent restarts
/// while nv-stx-kms runs the standing release A under the previous agent run's launch token T, whose copy that run
/// left. systemd reports the unit active and the running role's `HelloAck` returns T, so the role is adopted: no
/// `UnitControl` start or restart is queued, T is held, and the relay manages the role answering T. T is in no log.
#[test]
fn adopt_kms_agent_restart_adopts_the_running_role_without_a_restart() {
    let c = card(
        &[rec(ActivationState::Active, A, 1)],
        Ok((Some(A), 1)),
        Some(true),
    );
    let t = InstanceToken::generate().unwrap();
    write_copy(&c.rt.0, "kms", t.wire_bytes(), A, 0o600);
    let s = standin(
        &c.rt.0,
        t.wire_bytes().to_vec(),
        b"kms-result".to_vec(),
        None,
    );
    let (out, logs) = captured(|| c.launcher.start());
    let ops = launch_ops(&c.helper.requests());
    assert!(
        ops.is_empty(),
        "an agent restart queued {ops:?} for the running nv-stx-kms (SEAM-19 §3.11 step 8: must not restart \
         running roles)"
    );
    assert_eq!(
        out,
        AtStart::Reconciled(Reconcile::Nothing, Some(Launched::Adopted))
    );
    assert!(
        c.scc.holds_launch(),
        "the adopted launch's token is not held"
    );
    assert!(!logs.contains(&t.env_value()), "the token reached a log");
    assert!(logs.contains("adopted"), "{logs}");
    // nothing was journalled, and the copy stands for the next agent start
    assert_eq!(activations(&c.journal).len(), 1);
    assert_eq!(read_copy(&c.rt.0), copy_of(&t.env_value(), A));
    // the adoption's proof was one Hello, and nothing else reached the role
    let got = s.join().unwrap();
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(matches!(got[0], ScBody::Hello(_)));
    // the held token is the copy's: the role answering T is managed
    let (r, _) = relay_against(&c, t.wire_bytes().to_vec());
    assert_eq!(r.unwrap(), b"kms-result");
}

/// First launch: with no copy, the agent's start launches the standing release with a fresh token, a `start` when
/// systemd reports the unit inactive and a `restart` when it reports it active (no copy proves the running process
/// is this agent's launch).
#[test]
fn adopt_kms_first_launch_without_a_copy_launches_with_a_fresh_token() {
    for (active, want) in [(Some(false), UnitOp::Start), (Some(true), UnitOp::Restart)] {
        let c = card(
            &[rec(ActivationState::Active, A, 1)],
            Ok((Some(A), 1)),
            active,
        );
        assert_eq!(
            c.launcher.start(),
            AtStart::Reconciled(Reconcile::Nothing, Some(Launched::Held))
        );
        let reqs = c.helper.requests();
        assert_eq!(launch_ops(&reqs), [want], "{active:?}");
        let (_, hex) = launch_token(&reqs[0]);
        assert!(c.scc.holds_launch());
        // the launch left the agent's copy of its token and release
        assert_eq!(read_copy(&c.rt.0), copy_of(&hex, A), "{active:?}");
        let (r, _) = relay_against(&c, wire(&hex));
        assert_eq!(r.unwrap(), b"kms-result");
    }
}

/// DENY: a copy that does not prove the running role is the agent's launch is never adopted; the role is launched
/// again with a fresh token (neither the copy's nor the running role's): the running role's `HelloAck` returns
/// another token T2; no role answers `Hello` (nothing listens); the copy names another release than the standing
/// one; systemd reports the unit inactive (a `start` then).
#[test]
fn adopt_kms_deny_mismatched_copy_relaunches_with_a_fresh_token() {
    let t = InstanceToken::generate().unwrap();
    let t2 = InstanceToken::generate().unwrap();
    for (case, release, answer, active, want) in [
        (
            "HelloAck T2",
            A,
            Some(t2.wire_bytes().to_vec()),
            Some(true),
            UnitOp::Restart,
        ),
        ("no Hello answer", A, None, Some(true), UnitOp::Restart),
        ("copy of release B", B, None, Some(true), UnitOp::Restart),
        ("unit inactive", A, None, Some(false), UnitOp::Start),
    ] {
        let c = card(
            &[rec(ActivationState::Active, A, 1)],
            Ok((Some(A), 1)),
            active,
        );
        write_copy(&c.rt.0, "kms", t.wire_bytes(), release, 0o600);
        let s = answer.map(|tok| standin(&c.rt.0, tok, b"kms-result".to_vec(), None));
        assert_eq!(
            c.launcher.start(),
            AtStart::Reconciled(Reconcile::Nothing, Some(Launched::Held)),
            "{case}"
        );
        let reqs = c.helper.requests();
        assert_eq!(launch_ops(&reqs), [want], "{case}");
        let (_, fresh) = launch_token(&reqs[0]);
        assert_ne!(fresh, t.env_value(), "{case}: the copy's token was reused");
        assert_ne!(
            fresh,
            t2.env_value(),
            "{case}: the running role's token was reused"
        );
        // the copy now names the fresh launch
        assert_eq!(read_copy(&c.rt.0), copy_of(&fresh, A), "{case}");
        if let Some(s) = s {
            // the role the agent asked for its token and refused got Hello only
            let got = s.join().unwrap();
            assert_eq!(got.len(), 1, "{case}: {got:?}");
            assert!(matches!(got[0], ScBody::Hello(_)), "{case}");
        }
        // the role answering the copy's token is refused; the one answering the fresh token is managed
        let (r, _) = relay_against(&c, t.wire_bytes().to_vec());
        assert_eq!(
            r,
            Err(RelayError::Refused(SccRefusal::TokenMismatch)),
            "{case}"
        );
        let (r, _) = relay_against(&c, wire(&fresh));
        assert_eq!(r.unwrap(), b"kms-result", "{case}");
    }
}

/// DENY (the SEAM-19 co-owner's addendum (1)): a copy that is missing, unreadable, not mode 0600 or not the agent's
/// counts as a mismatch even though the running role answers its token T and the unit is active: kms is restarted with
/// a fresh token and never adopted, and the role still answering T is refused (Hello only).
#[test]
fn adopt_kms_deny_untrusted_copy_relaunches_with_a_fresh_token() {
    let t = InstanceToken::generate().unwrap();
    let me = nv_stx_net::proc_ids::current().unwrap();
    let other = nv_stx_net::proc_ids::ProcessIds {
        euid: me.euid.wrapping_add(1),
        overflow: me.overflow,
    };
    for (case, mode, uid) in [
        ("missing", None, me),
        ("mode 0640", Some(0o640), me),
        ("mode 0604", Some(0o604), me),
        ("mode 0400", Some(0o400), me),
        ("unreadable (mode 0000)", Some(0o000), me),
        ("owned by another uid than the agent's", Some(0o600), other),
    ] {
        let mut c = card(
            &[rec(ActivationState::Active, A, 1)],
            Ok((Some(A), 1)),
            Some(true),
        );
        if let Some(mode) = mode {
            write_copy(&c.rt.0, "kms", t.wire_bytes(), A, mode);
        }
        c.launcher.copies = Arc::new(LaunchCopies::below(&c.rt.0.join("state"), Some(uid)));
        let s = standin(
            &c.rt.0,
            t.wire_bytes().to_vec(),
            b"kms-result".to_vec(),
            None,
        );
        assert_eq!(
            c.launcher.start(),
            AtStart::Reconciled(Reconcile::Nothing, Some(Launched::Held)),
            "{case}"
        );
        let reqs = c.helper.requests();
        assert_eq!(launch_ops(&reqs), [UnitOp::Restart], "{case}");
        let (_, fresh) = launch_token(&reqs[0]);
        assert_ne!(fresh, t.env_value(), "{case}: the copy's token was reused");
        // the role answering the copy's token is not managed: its one connection is the relay's, refused at Hello
        assert_eq!(
            c.scc.relay(b"x"),
            Err(RelayError::Refused(SccRefusal::TokenMismatch)),
            "{case}"
        );
        let got = s.join().unwrap();
        assert_eq!(got.len(), 1, "{case}: {got:?}");
    }
}

/// The activation's stop removes the copy first, so a stopped role is never adopted; a reconciliation that journals
/// (an interrupted activation) launches, never adopts, even with a copy and a role answering its token.
#[test]
fn adopt_kms_never_after_a_stop_or_a_journalled_reconciliation() {
    let c = card(
        &[rec(ActivationState::Active, A, 1)],
        Ok((Some(A), 1)),
        Some(true),
    );
    assert_eq!(c.launcher.launch(2, A), Launched::Held);
    assert!(read_copy(&c.rt.0).is_some());
    c.answer(vec![Answered::Refused(None, "stop failed".into())]);
    assert!(matches!(c.launcher.activate(B), Activated::Refused(_)));
    assert_eq!(read_copy(&c.rt.0), None, "the copy outlived the stop");
    // activating{B, 2} completed on disk: active is journalled and B launched, though a copy of A's launch exists and
    // the role answers it
    let c = card(
        &[
            rec(ActivationState::Active, A, 1),
            rec(ActivationState::Activating, B, 2),
        ],
        Ok((Some(B), 2)),
        Some(true),
    );
    let t = InstanceToken::generate().unwrap();
    write_copy(&c.rt.0, "kms", t.wire_bytes(), B, 0o600);
    let s = standin(
        &c.rt.0,
        t.wire_bytes().to_vec(),
        b"kms-result".to_vec(),
        None,
    );
    assert_eq!(
        c.launcher.start(),
        AtStart::Reconciled(Reconcile::JournalActive, Some(Launched::Held))
    );
    assert_eq!(launch_ops(&c.helper.requests()), [UnitOp::Restart]);
    assert_eq!(
        c.scc.relay(b"x"),
        Err(RelayError::Refused(SccRefusal::TokenMismatch))
    );
    assert_eq!(s.join().unwrap().len(), 1);
}

/// S4.27 PR-2: an admitted preset with a kms row (no shipped preset on main budgets nv-stx-kms.service yet, so the
/// row is built here), or with `services` only.
fn s427_p2_dropins(services: &[&str]) -> crate::mgmt::unit_requests::PresetDropins {
    let d = nv_stx_config::preset::PresetDropIn {
        preset: "s427-test-kms@1".into(),
        allowed_cpus: None,
        cpu_weight: 100,
        cpu_quota_milli: Some(500),
        memory_high_bytes: 469_762_048,
        memory_max_bytes: 536_870_912,
        memlock_bytes: 16_777_216,
        tasks_max: 128,
        nofile_max: 4096,
        io_weight: 100,
    };
    Arc::new(
        services
            .iter()
            .map(|s| ((*s).to_owned(), d.clone()))
            .collect(),
    )
}

/// S4.27 PR-2 ALLOW: with the admitted preset's kms row, the agent's start asks the helper for exactly
/// `[install_unit nv-stx-kms.service (that row), UnitControl start nv-stx-kms.service]`, both bound to the standing
/// `active` record, and holds the launch's token; a running unit's restart is preceded by the drop-in the same way.
#[test]
fn s427_p2_allow_kms_launch_installs_the_preset_drop_in_before_the_start() {
    let mut c = card(
        &[rec(ActivationState::Active, A, 1)],
        Ok((Some(A), 1)),
        Some(false),
    );
    let dropins = s427_p2_dropins(&[KMS_UNIT]);
    c.launcher.dropins = Some(Arc::clone(&dropins));
    assert_eq!(
        c.launcher.start(),
        AtStart::Reconciled(Reconcile::Nothing, Some(Launched::Held))
    );
    let reqs = c.helper.requests();
    assert_eq!(reqs.len(), 2, "{reqs:?}");
    let HelperAction::InstallUnit { unit, dropin } = &reqs[0].action else {
        panic!("the first request is not the drop-in: {:?}", reqs[0]);
    };
    assert_eq!(unit.as_str(), "nv-stx-kms.service");
    assert_eq!(Some(dropin), dropins.get("nv-stx-kms.service"));
    assert_eq!(
        (dropin.memory_max_bytes, dropin.memlock_bytes),
        (536_870_912, 16_777_216)
    );
    assert_eq!(reqs[0].journal_seq, 2);
    assert_eq!(launch_token(&reqs[1]).0, UnitOp::Start);
    assert_eq!(reqs[1].journal_seq, 2);
    assert!(c.scc.holds_launch());
    // a restart of a running unit: drop-in first as well
    *c.units.0.lock().unwrap() = Some(true);
    assert_eq!(c.launcher.launch(2, A), Launched::Held);
    let reqs = c.helper.requests();
    assert!(matches!(reqs[2].action, HelperAction::InstallUnit { .. }));
    assert_eq!(launch_token(&reqs[3]).0, UnitOp::Restart);
}

/// S4.27 PR-2 DENY: an `install_unit` the helper refuses or answers nothing for sends no start or restart, holds no
/// token and leaves no copy; an admitted preset with no kms row (`DEP_PRESET_UNFIT`) queues nothing at all.
#[test]
fn s427_p2_deny_kms_failed_drop_in_sends_no_start() {
    for answer in [
        Answered::Refused(
            Some("DEP_HELPER_REFUSED".into()),
            "unit nv-stx-kms.service is not ...".into(),
        ),
        Answered::NoResult("no result within the wait".into()),
    ] {
        let mut c = card(
            &[rec(ActivationState::Active, A, 1)],
            Ok((Some(A), 1)),
            Some(false),
        );
        c.launcher.dropins = Some(s427_p2_dropins(&[KMS_UNIT]));
        c.answer(vec![answer.clone()]);
        assert!(
            matches!(c.launcher.launch(2, A), Launched::NotHeld(_)),
            "{answer:?}"
        );
        let reqs = c.helper.requests();
        assert_eq!(reqs.len(), 1, "{reqs:?}");
        assert!(matches!(reqs[0].action, HelperAction::InstallUnit { .. }));
        assert!(launch_ops(&reqs).is_empty());
        assert!(!c.scc.holds_launch());
        assert_eq!(read_copy(&c.rt.0), None);
    }
    for services in [
        &[][..],
        &["nv-stx-lb.service", "nv-stx-storage.service"][..],
    ] {
        let mut c = card(
            &[rec(ActivationState::Active, A, 1)],
            Ok((Some(A), 1)),
            Some(false),
        );
        c.launcher.dropins = Some(s427_p2_dropins(services));
        let Launched::NotHeld(why) = c.launcher.launch(2, A) else {
            panic!("launched without a kms row");
        };
        assert!(why.contains("DEP_PRESET_UNFIT"), "{why}");
        assert!(c.helper.requests().is_empty());
        assert!(!c.scc.holds_launch());
        assert_eq!(read_copy(&c.rt.0), None);
    }
}
