//! S4.18 T4-3d d2 M3: a restore start staged end to end, in process. Storage's REAL start (`scc_metadata::restores::
//! start`) records the kernel's stage lease and hands `StageRestore` to the product's [`BackupRuns`]; the recovery
//! session ([`RecoveryHost`], a real unix socket, the dialled and admitted `nvpv/1` session) carries it to CP-005's
//! REAL provider code (`provider::serve_one`, whose stager answers it), and the stager's nested host methods run on
//! storage's REAL stage methods ([`WithStages`]: BeginStage, StageMetadata per batch, BeginStage again for the
//! kernel's chain, CompleteStage, then T4-3b's verify), each through `handle_admitted` with the session's admission.
//!
//! Scripted: CP-019 (the start's generation bump, the staging writes, the completion and the verify over one
//! RestoreRecord, as the stage methods' unit tests script them: [`Script`]) and the repository (the real signed seal,
//! manifest and parts of [`env`]). CP-019's staging and verify transactions are tested in its own suites.
//!
//! - ALLOW: create's validated restore → start (202 `staging`, generation 1) → CP-005 stages every batch of both
//!   parts and completes → the record is `Verified` and the GET shows `verified`; the dispatch ended, so the lease is
//!   no longer live.
//! - (S4.18 T4-3f-2a item 4) ALLOW: a namespace whose checkpoint holds a non-inline object (two data records, a
//!   signed inventory, their `rec/` parts) restores through `Verified`: the batch's records are read by their signed
//!   entries, written once under their source RecordIds, read back with the entries' image SHA-256 and staged filled;
//!   the record lease is renewed while the restore runs.
//! - Resume (ruling Q-4): generation 1's batch 1 is refused (a transient CP-019 refusal), CP-005 sends no completion
//!   and the restore stays `Staging(1)`; a new start (generation 2) resumes at the cursor (batch 1, never batch 0
//!   again) and completes at generation 2.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use nv_stx_cp_005_backup::provider::{ProviderConfig, serve_one};
use nv_stx_cp_019_tikv_metadata::lb_adapter::backup_read::{
    PolicyAsk, RestoreAsk, RestoreSourceView,
};
use nv_stx_cp_019_tikv_metadata::namespace_profile::ProfileIdempotency;
use nv_stx_cp_019_tikv_metadata::restore::{RestoreWritten, ValidateAsk};
use nv_stx_cp_019_tikv_metadata::restore_quota::RestoreReserve;
use nv_stx_cp_019_tikv_metadata::restore_stage::DiscardStep;
use nv_stx_cp_019_tikv_metadata::test_doubles::backup_accept::RELEASE;
use nv_stx_errors::Deadline;
use nv_stx_metadata::authority::{MdError, OutboxPosition};
use nv_stx_mgmt_api::dispatch::{self, DispatchResponse};
use nv_stx_types::id::CommitId;
use nv_stx_types::profile::NamespaceProfileRef;

use super::*;
use crate::config::RecoveryProviderConfig;
use crate::recovery_host::runs::BackupRuns;
use crate::recovery_host::{RecoveryHost, RecoveryMethods, SessionState};
use crate::scc_metadata::restores::{
    self, CreateEvent, ObjectAsk, RestoreEvent, RestoreOps, ValidateEvent, tests as rt,
};

const WITHIN: Duration = Duration::from_secs(20);

/// Scripted CP-019 for the start and the GET, over the stage script's one RestoreRecord.
struct Ops {
    script: Arc<Script>,
}

impl RestoreOps for Ops {
    fn admitted(&self) -> bool {
        true
    }
    fn boot_epoch(&self) -> Option<u32> {
        Some(2)
    }
    fn node(&self) -> [u8; 16] {
        [0x4e; 16]
    }
    fn source(&self, _: &PolicyAsk) -> Result<Option<RestoreSourceView>, ErrorCode> {
        panic!("a start reads no policy source");
    }
    fn read_object(&self, _: &ObjectAsk<'_>) -> Result<Option<Vec<u8>>, ErrorCode> {
        panic!("a start reads no repository object");
    }
    fn create(
        &self,
        _: NamespaceScope,
        _: CommitId,
        _: Deadline,
        _: RestoreRecord,
        _: &ProfileIdempotency,
        _: &CreateEvent,
    ) -> Result<RestoreWritten, MdError> {
        panic!("no create here");
    }
    fn abort(
        &self,
        _: NamespaceScope,
        _: CommitId,
        _: Deadline,
        _: RestoreId,
        _: &ProfileIdempotency,
        _: &RestoreEvent,
    ) -> Result<RestoreWritten, MdError> {
        panic!("no abort here");
    }
    fn restore(&self, ask: &RestoreAsk) -> Result<Option<RestoreRecord>, ErrorCode> {
        Ok((ask.scope == home() && ask.restore == rd())
            .then(|| self.script.record.lock().unwrap().clone()))
    }
    fn target(&self, _: NamespaceScope) -> Result<(NamespaceProfileRef, bool), ErrorCode> {
        panic!("a start reads no target profile");
    }
    fn replay(
        &self,
        _: NamespaceScope,
        _: CommitId,
        _: Deadline,
        _: &ProfileIdempotency,
    ) -> Result<Option<RestoreWritten>, MdError> {
        Ok(None)
    }
    fn validate(
        &self,
        _: NamespaceScope,
        _: CommitId,
        _: Deadline,
        _: ValidateAsk,
        _: &ProfileIdempotency,
        _: &ValidateEvent,
    ) -> Result<RestoreWritten, MdError> {
        panic!("no validate here");
    }
    /// CP-019's `start_restore`: `Validated` → `Staging(1)`, `Staging(g)` → `Staging(g + 1)`, the cursor kept.
    fn start(
        &self,
        scope: NamespaceScope,
        _: CommitId,
        _: Deadline,
        restore: RestoreId,
        reserve: &RestoreReserve,
        _: &ProfileIdempotency,
        _: &RestoreEvent,
    ) -> Result<RestoreWritten, MdError> {
        assert_eq!((scope, restore), (home(), rd()));
        let mut r = self.script.record.lock().unwrap();
        // as CP-019's start (T4-3f-2a): the record lease is recorded once, a resume keeps it
        if r.record_lease.is_empty() {
            r.record_lease = reserve.record_lease.as_bytes().to_vec();
        }
        r.stage_generation = match r.state() {
            RestoreRecordState::Validated => 1,
            RestoreRecordState::Staging => r.stage_generation + 1,
            s => panic!("start from {s:?}"),
        };
        r.state = RestoreRecordState::Staging as i32;
        Ok(RestoreWritten {
            restore,
            state: RestoreRecordState::Staging,
            stage_generation: r.stage_generation,
            audit: OutboxPosition {
                partition: 0,
                commit_order: 4,
            },
            audit_event_id: [0xB1; 16],
            replayed: false,
        })
    }
    fn discard_step(
        &self,
        _: NamespaceScope,
        _: CommitId,
        _: Deadline,
        _: RestoreId,
    ) -> Result<DiscardStep, MdError> {
        panic!("no discard here");
    }
    fn pending_discard(
        &self,
        _: NamespaceScope,
        _: CommitId,
        _: Deadline,
        _: nv_stx_types::id::PrincipalId,
    ) -> Result<Option<RestoreId>, MdError> {
        Ok(None)
    }
}

/// The session's world: storage's real stage methods over `e`'s script on a real socket to CP-005's real provider.
struct Session {
    stages: Arc<OpenStages>,
    runs: Arc<BackupRuns>,
    host: RecoveryHost,
    provider: std::thread::JoinHandle<()>,
    dir: PathBuf,
}

fn session(e: &Env, tag: &str) -> Session {
    // the kernel's start records its own lease in the methods' registry (no lease from env's setup)
    let stages = Arc::new(OpenStages::default());
    let methods = Arc::new(WithStages {
        base: crate::recovery_host::PlannedMethods,
        stages: Arc::new(StageMethods {
            port: Arc::clone(&e.script),
            clock: Some(Arc::clone(&e.clock) as Arc<dyn StageClock>),
            stages: Arc::clone(&stages),
            redrive: std::sync::Mutex::default(),
            restart: std::sync::Mutex::default(),
            foreign: std::sync::Mutex::default(),
        }),
    });
    let dir = std::env::temp_dir().join(format!("rhs-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let uid = std::fs::metadata(&dir).unwrap().uid();
    let sock = dir.join("nvpv.sock");
    let l = UnixListener::bind(&sock).unwrap();
    let provider = std::thread::spawn(move || {
        let (mut c, _) = l.accept().unwrap();
        serve_one(
            &mut c,
            &ProviderConfig {
                release_digest: RELEASE.0,
                host_uid: uid,
                agent_uid: uid.wrapping_add(1),
            },
        );
    });
    let cfg = RecoveryProviderConfig {
        socket: sock,
        release_digest: RELEASE.0,
        provider_uid: uid,
    };
    let host = RecoveryHost::start_serving(Some(&cfg), Some(methods as Arc<dyn RecoveryMethods>))
        .expect("a session thread");
    let until = Instant::now() + WITHIN;
    while host.state() != SessionState::Open {
        assert!(Instant::now() < until, "the session never opened");
        std::thread::sleep(Duration::from_millis(10));
    }
    let runs = Arc::new(BackupRuns::default());
    runs.attach(&host);
    Session {
        stages,
        runs,
        host,
        provider,
        dir,
    }
}

impl Session {
    fn start(&self, ops: &Ops, fp: u8) -> DispatchResponse {
        restores::start(
            ops,
            &self.stages,
            Some(&*self.runs),
            &rt::RID,
            &rt::keyed_request(dispatch::OPERATION_RESTORE_START, &rd().to_text(), fp),
            rt::clock(),
            &mut crate::exec::entropy::OsEntropy::new(),
            1_800_000_000_000_000_000,
        )
    }

    /// Waits until the dispatch of generation `g` is over.
    fn wait_ended(&self, g: u64) {
        let until = Instant::now() + WITHIN;
        while self.stages.live(&rd(), NonZeroU64::new(g).unwrap()) {
            assert!(Instant::now() < until, "the stage dispatch never ended");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn close(self) {
        drop(self.host);
        self.provider.join().unwrap();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// `e`'s restore back at `Validated` with what a create recorded for the view (create and validate are T4-1c/T4-2's,
/// tested there).
fn validated(e: &Env) {
    let mut r = e.script.record.lock().unwrap();
    r.state = RestoreRecordState::Validated as i32;
    r.stage_generation = 0;
    r.target_mode = nv_stx_metadata::records::restore::TARGET_REPLACE;
    r.trust_anchor_sha256 = sha(&r.trust_anchor_spki).to_vec();
}

#[test]
fn s418_t43d_m3_start_stages_through_cp005_to_staged() {
    let e = env(&[300, 10]);
    validated(&e);
    let ops = Ops {
        script: Arc::clone(&e.script),
    };
    let s = session(&e, "all");
    let r = s.start(&ops, 0x51);
    assert_eq!(r.status, 202, "{}", String::from_utf8_lossy(&r.body));
    let v = rt::json(&r);
    assert_eq!(
        (v["state"].as_str(), v["stage_generation"].as_str()),
        (Some("staging"), Some("1"))
    );
    s.wait_ended(1);
    // every batch of both parts, in order, then the completion and the verify, in that order (ruling L1)
    assert_eq!(staged(&e), vec![0, 1, 2]);
    assert_eq!(*e.script.calls.lock().unwrap(), vec!["complete", "verify"]);
    assert!(e.script.fails.lock().unwrap().is_empty());
    let rec = e.script.record.lock().unwrap().clone();
    assert_eq!(
        (
            rec.state(),
            rec.stage_generation,
            rec.staged_batches,
            rec.staged_rows
        ),
        (RestoreRecordState::Verified, 1, 3, 310)
    );
    let mut get = rt::request(
        dispatch::OPERATION_RESTORE_GET,
        format!(r#"{{"restore_id":"{}"}}"#, rd().to_text()),
        0,
    );
    get.idempotency = None;
    let g = restores::get(&ops, &rt::RID, &get, rt::clock());
    assert_eq!(g.status, 200, "{}", String::from_utf8_lossy(&g.body));
    assert_eq!(rt::json(&g)["state"], "verified");
    assert!(
        s.stages.lease(&rd()).is_none(),
        "a completion forgets the lease"
    );
    s.close();
}

#[test]
fn s418_t43d_m3_a_new_start_resumes_at_the_cursor() {
    let e = env(&[300, 10]);
    validated(&e);
    *e.script.stage_fault.lock().unwrap() = Some((1, md::MD_QUORUM_UNAVAILABLE));
    let ops = Ops {
        script: Arc::clone(&e.script),
    };
    let s = session(&e, "resume");
    assert_eq!(s.start(&ops, 0x51).status, 202);
    s.wait_ended(1);
    // batch 1 refused: no completion, the restore still Staging(1) at cursor 1
    assert_eq!(staged(&e), vec![0]);
    assert!(e.script.calls.lock().unwrap().is_empty());
    {
        let r = e.script.record.lock().unwrap();
        assert_eq!(
            (r.state(), r.stage_generation, r.staged_batches),
            (RestoreRecordState::Staging, 1, 1)
        );
    }
    // a new start: generation 2 resumes at batch 1 and completes
    let r = s.start(&ops, 0x52);
    assert_eq!(rt::json(&r)["stage_generation"], "2");
    s.wait_ended(2);
    assert_eq!(staged(&e), vec![0, 1, 2], "batch 0 is never staged again");
    let rec = e.script.record.lock().unwrap().clone();
    assert_eq!(
        (rec.state(), rec.stage_generation, rec.staged_batches),
        (RestoreRecordState::Verified, 2, 3)
    );
    s.close();
}

#[test]
fn s418_t43f2_m3_a_restore_with_records_stages_them_through_verified() {
    let (frames, recs) = super::records::two_records();
    let e = super::records::world(&frames, &recs, |_| {});
    validated(&e);
    let ops = Ops {
        script: Arc::clone(&e.script),
    };
    let s = session(&e, "records");
    let r = s.start(&ops, 0x53);
    assert_eq!(r.status, 202, "{}", String::from_utf8_lossy(&r.body));
    s.wait_ended(1);
    assert_eq!(staged(&e), vec![0]);
    assert_eq!(*e.script.calls.lock().unwrap(), vec!["complete", "verify"]);
    assert!(e.script.fails.lock().unwrap().is_empty());
    let (r1, r2) = (super::records::rid(1), super::records::rid(2));
    // the record bytes: written once under the source RecordIds, each copy's read-back image checked, staged filled
    assert_eq!(super::records::writes(&e), vec![vec![r1, r2]]);
    let fills = e.script.rec.fills.lock().unwrap().clone();
    assert_eq!(
        fills
            .iter()
            .map(|(i, f)| (*i, f.iter().map(|x| x.record_id).collect::<Vec<_>>()))
            .collect::<Vec<_>>(),
        vec![(0, vec![r1, r2])]
    );
    assert_eq!(
        e.script.record.lock().unwrap().state(),
        RestoreRecordState::Verified
    );
    let renewals = e.script.rec.renewals.lock().unwrap().clone();
    assert!(!renewals.is_empty());
    assert!(renewals.iter().all(|l| *l == super::records::lease()));
    s.close();
}
