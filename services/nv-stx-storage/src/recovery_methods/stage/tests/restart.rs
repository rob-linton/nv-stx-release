//! S4.18 T4-3f-2b commit C: the restart re-drive (operator q134; SEAM-14 owner nv-stx7's Q-S14-2, the SEAM-24 owner's
//! ruling (A), SEAM-18 owner nv-stx3's `bak.restore.resumed`) over the scripted port (`Script`), a storage restart
//! simulated by fresh open stages, backoffs and sightings over the same CP-019 world. The product guard itself (the
//! guard read, the kernel's resume mint, the live grant and policy) is `product`'s; here the port's resume answers.
//!
//! - ALLOW (CT-BAK-20): a Staging restore resumes at its cursor to Verified with no operator step, one resumed row per
//!   restart re-drive (a second restart writes a second); a Staged restore resumes to its verify.
//! - DENY (CT-BAK-20): a guard refusal for good (a revoked or suspended requester: concealed; a policy refusal:
//!   `AUZ_DENIED`) fails the restore closed, nothing staged or dispatched; a transient one backs it off.
//! - Past TTL (ruling (A)): a restore not resumed one `RESTORE_LEASE_TTL` after the pass first saw it is failed closed
//!   under storage's own authority, with no resume (no context minted) and no RestoreStage read.
//! - A namespace whose open restore does not read is skipped and counted.
//! - (S4.18 T4-3f-2b) Two nodes: only the restore's `driver_node` resumes or fails it; another node's or an unowned
//!   restore is skipped (no resume, no TTL failure, no write), counted in `foreign_skipped` and warned of once.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use nv_stx_errors::auz;

use super::*;

/// A storage restart over `e`'s world: no lease, no requester, no backoff, no sighting; the restart pass on.
fn restart(e: &mut Env) {
    e.methods.stages = Arc::new(OpenStages::default());
    e.methods.redrive = Mutex::default();
    e.methods.restart = Mutex::default();
    *e.script.rec.restart_on.lock().unwrap() = true;
}

fn resumes(e: &Env) -> u32 {
    *e.script.rec.resumes.lock().unwrap()
}

fn resumed_rows(e: &Env) -> Vec<u32> {
    e.script.rec.resumed_rows.lock().unwrap().clone()
}

fn restart_fails(e: &Env) -> Vec<RestartFail> {
    e.script.rec.restart_fails.lock().unwrap().clone()
}

/// CT-BAK-20 ALLOW (operator q134): storage restarts with batch 0 of 3 staged. The restart pass resumes the restore
/// as its requester and dispatches it again at its generation; the session resumes at the cursor and the restore is
/// Verified with no step. One `bak.restore.resumed` row (state 4) rides with the first resumed batch, none with the
/// later steps; a second restart re-drive writes a second row. A running resumed restore is not resumed again.
#[test]
fn ct_bak_20_t43f2b_c_a_restart_mid_staging_resumes_to_verified_with_no_step() {
    let mut e = env(&[300, 300, 10]);
    let t = begin(&e);
    stage(&e, &t, 0, 0).unwrap();
    restart(&mut e);
    let starts = Starts::default();
    let run = e.methods.redrive_pass(Some(&starts));
    assert_eq!((run.redispatched, run.failed, run.retried), (1, 0, 0));
    assert_eq!(dispatched(&starts), vec![(RD.to_vec(), 1)]);
    assert_eq!(resumes(&e), 1);
    // a running dispatch: neither resumed nor dispatched again
    assert_eq!(e.methods.redrive_pass(Some(&starts)), RedriveRun::default());
    assert_eq!((resumes(&e), dispatched(&starts).len()), (1, 1));
    let t2 = begin(&e);
    stage(&e, &t2, 1, 0).unwrap();
    assert_eq!(
        resumed_rows(&e),
        vec![4],
        "the row rides with the first resumed batch"
    );
    // a second restart mid-Staging: a second re-drive, a second row
    restart(&mut e);
    let starts2 = Starts::default();
    assert_eq!(e.methods.redrive_pass(Some(&starts2)).redispatched, 1);
    let t3 = begin(&e);
    stage(&e, &t3, 2, 1).unwrap();
    stage(&e, &t3, 3, 1).unwrap();
    stage(&e, &t3, 4, 2).unwrap();
    assert_eq!(staged(&e), vec![0, 1, 2, 3, 4], "no batch staged twice");
    complete(&e, &t3, cursor(&e)).unwrap();
    assert_eq!(state(&e), RestoreRecordState::Verified);
    assert_eq!(
        resumed_rows(&e),
        vec![4, 4],
        "one row per restart re-drive, not per step"
    );
    assert!(e.script.fails.lock().unwrap().is_empty());
    assert!(restart_fails(&e).is_empty());
    assert_eq!(resumes(&e), 2);
}

/// CT-BAK-20 ALLOW: a restart after the completion committed (Staged) and before the verify: the restart pass resumes it
/// and verifies it (Verified), its one resumed row (state 5) riding with the verify.
#[test]
fn ct_bak_20_t43f2b_c_a_restart_while_staged_resumes_to_its_verify() {
    let mut e = env(&[10]);
    let t = begin(&e);
    stage(&e, &t, 0, 0).unwrap();
    e.script
        .verify_script
        .lock()
        .unwrap()
        .push(Err(md::MD_QUORUM_UNAVAILABLE));
    assert_eq!(complete(&e, &t, cursor(&e)), Err(md::MD_QUORUM_UNAVAILABLE));
    assert_eq!(state(&e), RestoreRecordState::Staged);
    restart(&mut e);
    let run = e.methods.redrive_pass(None);
    assert_eq!((run.verified, run.failed), (1, 0));
    assert_eq!(state(&e), RestoreRecordState::Verified);
    assert_eq!(resumed_rows(&e), vec![5]);
    assert!(e.methods.stages.lease(&rd()).is_none(), "settled");
}

/// CT-BAK-20 DENY (nv-stx7's Q-S14-2 (2)): the requester was revoked or suspended while storage was down (the guard's
/// concealed answer), or the policy now refuses it (`AUZ_DENIED`): the restart pass fails the restore closed with that
/// code, under storage's own authority; nothing is dispatched or staged, no repository object is read, no resumed row
/// is written, and nothing is left to drive. A transient refusal (`MD_QUORUM_UNAVAILABLE`) backs it off instead: still
/// Staging, resumed on a later pass.
#[test]
fn ct_bak_20_t43f2b_c_deny_a_revoked_requester_or_a_policy_refusal_fails_the_restore() {
    for code in [err::ERR_CONCEALED_NOT_FOUND, auz::AUZ_DENIED] {
        let mut e = env(&[300, 10]);
        let t = begin(&e);
        stage(&e, &t, 0, 0).unwrap();
        let reads = e.script.reads.lock().unwrap().clone();
        restart(&mut e);
        *e.script.rec.resume_fault.lock().unwrap() = Some(code);
        let starts = Starts::default();
        let run = e.methods.redrive_pass(Some(&starts));
        assert_eq!((run.failed, run.redispatched), (1, 0), "{code}");
        assert_eq!(state(&e), RestoreRecordState::Failed, "{code}");
        assert_eq!(restart_fails(&e), vec![RestartFail::Refused(code)]);
        assert_eq!(
            e.script.record.lock().unwrap().failure_code,
            code.name().unwrap()
        );
        assert!(dispatched(&starts).is_empty());
        assert_eq!(staged(&e), vec![0], "nothing staged after the restart");
        assert_eq!(*e.script.reads.lock().unwrap(), reads, "no repository read");
        assert!(resumed_rows(&e).is_empty());
        assert!(e.methods.stages.get(&rd()).is_none());
        assert_eq!(e.methods.redrive_pass(Some(&starts)), RedriveRun::default());
    }
    // transient: backed off, not failed
    let mut e = env(&[10]);
    restart(&mut e);
    *e.script.rec.resume_fault.lock().unwrap() = Some(md::MD_QUORUM_UNAVAILABLE);
    let starts = Starts::default();
    let run = e.methods.redrive_pass(Some(&starts));
    assert_eq!((run.retried, run.failed), (1, 0));
    assert_eq!(state(&e), RestoreRecordState::Staging);
    assert!(restart_fails(&e).is_empty());
    assert_eq!(
        e.methods.redrive_pass(Some(&starts)),
        RedriveRun::default(),
        "backed off"
    );
    // the backoff passed and the store answers: resumed
    *e.script.rec.resume_fault.lock().unwrap() = None;
    e.methods.redrive.lock().unwrap().clear();
    assert_eq!(e.methods.redrive_pass(Some(&starts)).redispatched, 1);
}

/// (The SEAM-24 owner's ruling (A); nv-stx7's Q-S14-2 (5)) A restore still not resumed one `RESTORE_LEASE_TTL` after
/// the restart pass first saw it (here: its resume refused transiently until then) is failed closed under storage's own
/// maintenance authority (`RestartFail::PastTtl`, the state found), with NO resume (no context minted) and NO
/// RestoreStage read at that pass; one sighting already past its TTL (a pre-dated anchor) the same, with no resume at
/// all.
#[test]
fn ct_bak_20_t43f2b_c_a_restore_past_its_ttl_fails_with_no_resume_context_and_no_read() {
    // the anchor set by a first pass whose resume was refused transiently
    let mut e = env(&[10]);
    restart(&mut e);
    *e.script.rec.resume_fault.lock().unwrap() = Some(md::MD_QUORUM_UNAVAILABLE);
    let first = Instant::now();
    let mut run = RedriveRun::default();
    e.methods.restart_pass(None, first, &mut run);
    assert_eq!((run.retried, resumes(&e)), (1, 1));
    // still inside its TTL (backed off): no failure
    let mut run = RedriveRun::default();
    e.methods.restart_pass(
        None,
        first + RESTORE_LEASE_TTL - Duration::from_secs(1),
        &mut run,
    );
    assert_eq!(run.failed, 0);
    assert_eq!(state(&e), RestoreRecordState::Staging);
    // past it, even with its backoff cleared and the store answering again
    *e.script.rec.resume_fault.lock().unwrap() = None;
    e.methods.redrive.lock().unwrap().clear();
    let n = resumes(&e);
    let mut run = RedriveRun::default();
    e.methods
        .restart_pass(None, first + RESTORE_LEASE_TTL, &mut run);
    assert_eq!(run.failed, 1);
    assert_eq!(state(&e), RestoreRecordState::Failed);
    assert_eq!(restart_fails(&e), vec![RestartFail::PastTtl(4)]);
    assert_eq!(resumes(&e), n, "no resume context minted past the TTL");
    assert!(
        e.script.reads.lock().unwrap().is_empty(),
        "no RestoreStage read"
    );
    assert!(e.methods.stages.get(&rd()).is_none());
    assert!(
        e.methods.restart.lock().unwrap().is_empty(),
        "the sighting dropped"
    );
    assert!(resumed_rows(&e).is_empty());

    // a Staged restore whose sighting is already past its TTL: failed, no resume at all
    let mut e = env(&[10]);
    e.script.record.lock().unwrap().state = RestoreRecordState::Staged as i32;
    restart(&mut e);
    let now = Instant::now();
    e.methods.restart.lock().unwrap().insert(RD, now);
    let mut run = RedriveRun::default();
    e.methods.restart_pass(
        None,
        now + RESTORE_LEASE_TTL + Duration::from_secs(1),
        &mut run,
    );
    assert_eq!((run.failed, run.verified), (1, 0));
    assert_eq!(restart_fails(&e), vec![RestartFail::PastTtl(5)]);
    assert_eq!(resumes(&e), 0, "no resume context minted");
    assert!(
        e.script.reads.lock().unwrap().is_empty(),
        "no RestoreStage read"
    );
    assert!(e.script.calls.lock().unwrap().is_empty(), "no verify");
}

/// Fail closed per namespace: the open restore read refused (a store error) skips that namespace this pass, counted;
/// nothing is resumed or failed for it, and its next pass resumes it.
#[test]
fn ct_bak_20_t43f2b_c_an_unreadable_namespace_is_skipped_and_counted() {
    let mut e = env(&[10]);
    restart(&mut e);
    *e.script.rec.record_fault.lock().unwrap() = Some(home());
    let starts = Starts::default();
    let run = e.methods.redrive_pass(Some(&starts));
    assert_eq!((run.read_errors, run.redispatched, run.failed), (1, 0, 0));
    assert_eq!(resumes(&e), 0);
    assert_eq!(state(&e), RestoreRecordState::Staging);
    *e.script.rec.record_fault.lock().unwrap() = None;
    assert_eq!(e.methods.redrive_pass(Some(&starts)).redispatched, 1);
}

/// What a pass may have written or driven for the restore: its record, the staged batches, the CP-019 calls, the
/// failures (live and restart), the resumes and resumed rows.
type Footprint = (
    RestoreRecord,
    Vec<u32>,
    Vec<&'static str>,
    usize,
    usize,
    u32,
);

fn footprint(e: &Env) -> Footprint {
    (
        e.script.record.lock().unwrap().clone(),
        staged(e),
        e.script.calls.lock().unwrap().clone(),
        e.script.fails.lock().unwrap().len() + restart_fails(e).len(),
        resumed_rows(e).len(),
        resumes(e),
    )
}

/// S4.18 T4-3f-2b DENY (two storage nodes, XO MAJOR): node A started the restore (its `driver_node`) and was
/// interrupted mid-Staging; node B's restart pass over the same CP-019 world leaves it alone: no resume (no context
/// minted), no dispatch, no write, no TTL failure even long past `RESTORE_LEASE_TTL`, and no sighting kept; each pass
/// counts it in `foreign_skipped`, warned of once. ALLOW: node A's own restart pass then resumes it to Verified.
#[test]
fn ct_bak_20_t43f2b_d_deny_node_b_skips_node_as_interrupted_restore() {
    let mut e = env(&[300, 300, 10]);
    let t = begin(&e);
    stage(&e, &t, 0, 0).unwrap();
    restart(&mut e);
    *e.script.rec.node.lock().unwrap() = Some(NODE_B);
    let before = footprint(&e);
    let starts = Starts::default();
    let run = e.methods.redrive_pass(Some(&starts));
    assert_eq!(
        run,
        RedriveRun {
            foreign_skipped: 1,
            ..RedriveRun::default()
        }
    );
    // long past its TTL: still no failure, no resume, no write
    let now = Instant::now();
    for at in [now, now + RESTORE_LEASE_TTL, now + RESTORE_LEASE_TTL * 3] {
        let mut run = RedriveRun::default();
        e.methods.restart_pass(Some(&starts), at, &mut run);
        assert_eq!(
            run,
            RedriveRun {
                foreign_skipped: 1,
                ..RedriveRun::default()
            }
        );
    }
    assert_eq!(footprint(&e), before, "nothing written, resumed or failed");
    assert_eq!(state(&e), RestoreRecordState::Staging);
    assert!(dispatched(&starts).is_empty());
    assert!(e.methods.stages.get(&rd()).is_none(), "no lease recorded");
    assert!(
        e.methods.restart.lock().unwrap().is_empty(),
        "no TTL sighting kept"
    );
    assert_eq!(
        e.methods.foreign.lock().unwrap().len(),
        1,
        "warned of once per process"
    );
    // ALLOW: node A's own restart pass resumes it, at its cursor, to Verified
    *e.script.rec.node.lock().unwrap() = None;
    let run = e.methods.redrive_pass(Some(&starts));
    assert_eq!((run.redispatched, run.foreign_skipped), (1, 0));
    let t2 = begin(&e);
    stage(&e, &t2, 1, 0).unwrap();
    stage(&e, &t2, 2, 1).unwrap();
    stage(&e, &t2, 3, 1).unwrap();
    stage(&e, &t2, 4, 2).unwrap();
    assert_eq!(staged(&e), vec![0, 1, 2, 3, 4], "no batch staged twice");
    complete(&e, &t2, cursor(&e)).unwrap();
    assert_eq!(state(&e), RestoreRecordState::Verified);
    assert_eq!(resumed_rows(&e), vec![4]);
}

/// S4.18 T4-3f-2b DENY: a Staged restore driven by another node, past its TTL, is not verified or failed by this
/// node's restart pass either.
#[test]
fn ct_bak_20_t43f2b_d_deny_another_nodes_staged_restore_is_not_verified_or_failed() {
    let mut e = env(&[10]);
    {
        let mut r = e.script.record.lock().unwrap();
        r.state = RestoreRecordState::Staged as i32;
        r.driver_node = NODE_B.to_vec();
    }
    restart(&mut e);
    let before = footprint(&e);
    let now = Instant::now();
    e.methods.restart.lock().unwrap().insert(RD, now);
    let mut run = RedriveRun::default();
    e.methods
        .restart_pass(None, now + RESTORE_LEASE_TTL * 2, &mut run);
    assert_eq!((run.foreign_skipped, run.failed, run.verified), (1, 0, 0));
    assert_eq!(footprint(&e), before);
    assert!(e.script.calls.lock().unwrap().is_empty(), "no verify");
    assert!(
        e.methods.restart.lock().unwrap().is_empty(),
        "an old sighting is dropped"
    );
}

/// S4.18 T4-3f-2b DENY: an unowned Staging restore (no `driver_node`: a record written before field 33) is driven by
/// no node: skipped and counted, never resumed or failed, even past its TTL.
#[test]
fn ct_bak_20_t43f2b_d_deny_an_unowned_restore_is_skipped() {
    let mut e = env(&[10]);
    e.script.record.lock().unwrap().driver_node = Vec::new();
    restart(&mut e);
    let before = footprint(&e);
    let starts = Starts::default();
    let now = Instant::now();
    for at in [now, now + RESTORE_LEASE_TTL * 2] {
        let mut run = RedriveRun::default();
        e.methods.restart_pass(Some(&starts), at, &mut run);
        assert_eq!(
            (run.foreign_skipped, run.failed, run.redispatched),
            (1, 0, 0)
        );
    }
    assert_eq!(footprint(&e), before);
    assert!(dispatched(&starts).is_empty());
    assert_eq!(state(&e), RestoreRecordState::Staging);
    assert_eq!(e.methods.foreign.lock().unwrap().len(), 1);
}

/// S4.18 T4-3f-2b commit E (pilot review HIGH) ALLOW: a restart while Staged WITH data records (a lease no BeginStage
/// adopted, so no verified plan held): the restart pass resumes it, verifies and loads its plan as BeginStage does, re-reads
/// every staged record's copy and verifies it (Verified), with its one resumed row (state 5); never left waiting with
/// its record lease renewed for ever.
#[test]
fn ct_bak_20_t43f2b_e_a_restart_while_staged_with_records_reloads_its_plan_and_verifies() {
    use super::records::{rid, two_records, world};
    let (f, recs) = two_records();
    let mut e = world(&f, &recs, |_| {});
    let t = begin(&e);
    stage(&e, &t, 0, 0).unwrap();
    e.script
        .verify_script
        .lock()
        .unwrap()
        .push(Err(md::MD_QUORUM_UNAVAILABLE));
    assert_eq!(complete(&e, &t, cursor(&e)), Err(md::MD_QUORUM_UNAVAILABLE));
    assert_eq!(state(&e), RestoreRecordState::Staged);
    let rereads = e.script.rec.rereads.lock().unwrap().len();
    let reads = e.script.reads.lock().unwrap().len();
    restart(&mut e);
    let run = e.methods.redrive_pass(None);
    assert_eq!((run.verified, run.failed, run.retried), (1, 0, 0));
    assert_eq!(state(&e), RestoreRecordState::Verified);
    assert_eq!(
        e.script.rec.rereads.lock().unwrap()[rereads..],
        [rid(1), rid(2)],
        "every staged record re-read after the restart"
    );
    assert!(
        e.script.reads.lock().unwrap().len() > reads,
        "the plan verified again from the repository"
    );
    assert_eq!(resumed_rows(&e), vec![5]);
    assert!(e.script.fails.lock().unwrap().is_empty());
    assert!(e.methods.stages.lease(&rd()).is_none(), "settled");
}

/// S4.18 T4-3f-2b commit E DENY: the same restart while Staged, its repository's seal no longer verifying (a plan that
/// fails for good): the restore is failed closed at the verify step, never left Staged.
#[test]
fn ct_bak_20_t43f2b_e_deny_a_staged_restore_whose_plan_no_longer_verifies_fails() {
    use super::records::{two_records, world};
    let (f, recs) = two_records();
    let mut e = world(&f, &recs, |_| {});
    let t = begin(&e);
    stage(&e, &t, 0, 0).unwrap();
    e.script
        .verify_script
        .lock()
        .unwrap()
        .push(Err(md::MD_QUORUM_UNAVAILABLE));
    assert_eq!(complete(&e, &t, cursor(&e)), Err(md::MD_QUORUM_UNAVAILABLE));
    restart(&mut e);
    // the seal's last byte flipped: its signature no longer verifies under the trust anchor
    {
        let mut objects = e.script.objects.lock().unwrap();
        let seal = objects
            .get_mut(&nv_stx_backup::verify::seal_key(SEQ))
            .unwrap();
        *seal.last_mut().unwrap() ^= 0x01;
    }
    let run = e.methods.redrive_pass(None);
    assert_eq!((run.verified, run.failed), (0, 1));
    assert_eq!(state(&e), RestoreRecordState::Failed);
    assert_eq!(
        *e.script.fails.lock().unwrap(),
        vec![(bak::BAK_REPOSITORY_INTEGRITY, FailStep::Verify)]
    );
    assert!(e.methods.stages.lease(&rd()).is_none());
}
