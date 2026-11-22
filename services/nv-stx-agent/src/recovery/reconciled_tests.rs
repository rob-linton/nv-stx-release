//! The run marker and `mgt.recovery.reconciled` (S2.12 N1; SEAM-19 §3.22), over a real host journal reopened at each
//! simulated start, as the agent opens it once per process. DENY: a first start, an orderly reboot and a garbage marker
//! record nothing. ALLOW: a same-boot restart after a clean stop (the K2 shape) and another boot after an unclean end
//! record one event each. Once: each start that follows a READY records one event, and a start that crashed after the
//! append and before READY is not recorded again.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use nv_stx_telemetry::audit::kinds::MGT_RECOVERY_RECONCILED;
use nv_stx_telemetry::audit::proto::{MgtRecoveryReconciled, audit_details::Details};
use nv_stx_types::id::NodeId;

use super::login_tests::{NODE_BYTES, TmpDir, events, tmp};
use super::reconciled::{self, Exit, FILE_NAME, Marker, Run, SCHEMA, boot_text};
use crate::bootstrap_store::Journal;
use crate::journal::store::Store;
use crate::mgmt::local::ClaimHost;

const BOOT_A: [u8; 16] = [0xA1; 16];
const BOOT_B: [u8; 16] = [0xB2; 16];

/// A card's state root: the journal under `journal/`, the agent's state directory (the marker's) under `state/`.
struct Card {
    _d: TmpDir,
    journal: PathBuf,
    state: PathBuf,
}

fn card(tag: &str) -> Card {
    let d = tmp(tag);
    let (journal, state) = (d.0.join("journal"), d.0.join("state"));
    std::fs::create_dir_all(&journal).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    Card {
        _d: d,
        journal,
        state,
    }
}

/// One process start in boot `boot`: the journal opened, then the marker read before READY. The host is returned so
/// the test can read the journal; drop it before the next start (one process at a time holds the journal).
fn start(c: &Card, boot: [u8; 16]) -> (Arc<ClaimHost>, Option<Run>) {
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(&c.journal, NODE_BYTES).unwrap(),
    ));
    let node = NodeId::from_bytes(NODE_BYTES).unwrap();
    let h = Arc::new(ClaimHost::open(j, node, 1_763_800_000_000).unwrap().0);
    let run = reconciled::at_start(&h.store, node, &c.state, Some(boot));
    (h, run)
}

/// The `mgt.recovery.reconciled` details in the journal, in order.
fn reconciled_events(h: &Arc<ClaimHost>) -> Vec<MgtRecoveryReconciled> {
    events(h)
        .into_iter()
        .filter(|e| e.kind_code == MGT_RECOVERY_RECONCILED)
        .map(|e| match e.details.and_then(|d| d.details) {
            Some(Details::MgtRecoveryReconciled(x)) => x,
            other => panic!("mgt.recovery.reconciled with details {other:?}"),
        })
        .collect()
}

fn marker_path(c: &Card) -> PathBuf {
    c.state.join(FILE_NAME)
}

fn read_marker(dir: &Path) -> Marker {
    serde_json::from_slice(&std::fs::read(dir.join(FILE_NAME)).unwrap()).unwrap()
}

/// DENY: a first start (no marker) records nothing; READY writes run 1 of this boot, exit running, 0600.
#[test]
fn a_first_start_records_nothing_and_ready_writes_run_one() {
    let c = card("rm-first");
    let (h, run) = start(&c, BOOT_A);
    let mut run = run.unwrap();
    assert!(reconciled_events(&h).is_empty());
    run.ready(1_000);
    let m = read_marker(&c.state);
    assert_eq!(
        (
            m.schema.as_str(),
            m.boot_id.clone(),
            m.run_count,
            m.exit,
            m.started_at_ms,
            m.stopped_at_ms
        ),
        (SCHEMA, boot_text(&BOOT_A), 1, Exit::Running, 1_000, None)
    );
    let mode = std::fs::metadata(marker_path(&c))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
}

/// DENY: an orderly reboot (another boot after a clean stop) records nothing, and the new boot's run is run 1.
#[test]
fn an_orderly_reboot_records_nothing() {
    let c = card("rm-reboot");
    let (h, run) = start(&c, BOOT_A);
    let mut run = run.unwrap();
    run.ready(1_000);
    run.stopped(2_000);
    drop(h);
    let (h, run) = start(&c, BOOT_B);
    assert!(reconciled_events(&h).is_empty());
    run.unwrap().ready(3_000);
    let m = read_marker(&c.state);
    assert_eq!((m.boot_id, m.run_count), (boot_text(&BOOT_B), 1));
}

/// DENY: a garbage marker (not JSON; an unknown exit such as `planned`, which this agent never writes; a missing stop
/// time) is a normal start: nothing recorded, the run is run 1.
#[test]
fn a_garbage_marker_records_nothing() {
    let planned = format!(
        "{{\"schema\":\"{SCHEMA}\",\"boot_id\":\"{}\",\"started_at_ms\":5,\"run_count\":3,\"exit\":\"planned\"}}",
        boot_text(&BOOT_A)
    );
    let no_stop = format!(
        "{{\"schema\":\"{SCHEMA}\",\"boot_id\":\"{}\",\"started_at_ms\":5,\"run_count\":3,\"exit\":\"clean\"}}",
        boot_text(&BOOT_A)
    );
    for (i, bytes) in [
        b"not json".to_vec(),
        planned.into_bytes(),
        no_stop.into_bytes(),
    ]
    .into_iter()
    .enumerate()
    {
        let c = card(&format!("rm-garbage-{i}"));
        std::fs::write(marker_path(&c), &bytes).unwrap();
        let (h, run) = start(&c, BOOT_A);
        assert!(reconciled_events(&h).is_empty(), "case {i}");
        run.unwrap().ready(9_000);
        assert_eq!(read_marker(&c.state).run_count, 1, "case {i}");
    }
}

/// ALLOW (the K2 shape: `systemctl stop`, then `systemctl restart`): a same-boot start after a clean stop records exactly
/// one event, previous exit clean, same boot, naming the previous run's count and times; READY then writes run 2.
#[test]
fn a_same_boot_restart_after_a_clean_stop_records_one_clean_event() {
    let c = card("rm-k2");
    let (h, run) = start(&c, BOOT_A);
    let mut run = run.unwrap();
    run.ready(1_000);
    run.stopped(2_000);
    drop(h);
    let (h, run) = start(&c, BOOT_A);
    let got = reconciled_events(&h);
    assert_eq!(got.len(), 1, "{got:?}");
    let e = &got[0];
    assert_eq!(
        (
            e.previous_exit,
            e.same_boot,
            e.previous_boot_id.as_slice(),
            e.previous_run_count,
            e.previous_started_at_ms,
            e.previous_stopped_at_ms,
            e.session_context.as_str()
        ),
        (1, true, BOOT_A.as_slice(), 1, 1_000, 2_000, "")
    );
    run.unwrap().ready(3_000);
    let m = read_marker(&c.state);
    assert_eq!(
        (m.run_count, m.exit, m.reconciling_after_seq),
        (2, Exit::Running, None)
    );
}

/// ALLOW: another boot after a run that never stopped cleanly (an unclean end, then a reboot) records one event,
/// previous exit unclean, not the same boot, no stop time.
#[test]
fn another_boot_after_an_unclean_end_records_one_unclean_event() {
    let c = card("rm-unclean");
    let (h, run) = start(&c, BOOT_A);
    run.unwrap().ready(1_000);
    drop(h);
    let (h, run) = start(&c, BOOT_B);
    let got = reconciled_events(&h);
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(
        (
            got[0].previous_exit,
            got[0].same_boot,
            got[0].previous_boot_id.as_slice(),
            got[0].previous_run_count,
            got[0].previous_stopped_at_ms
        ),
        (2, false, BOOT_A.as_slice(), 1, 0)
    );
    run.unwrap().ready(2_000);
    assert_eq!(read_marker(&c.state).run_count, 1);
}

/// Once per start: start, READY, then two restarts with no stop in between (each a new recovery: the run before reached
/// READY and ended) give one event per restart, two in all, naming runs 1 and 2; never two for one start.
#[test]
fn each_restart_after_ready_is_one_new_recovery() {
    let c = card("rm-each");
    let (h, run) = start(&c, BOOT_A);
    run.unwrap().ready(1_000);
    drop(h);
    let (h, run) = start(&c, BOOT_A);
    assert_eq!(reconciled_events(&h).len(), 1);
    run.unwrap().ready(2_000);
    drop(h);
    let (h, run) = start(&c, BOOT_A);
    let got = reconciled_events(&h);
    assert_eq!(
        got.iter()
            .map(|e| (
                e.previous_exit,
                e.previous_run_count,
                e.previous_started_at_ms
            ))
            .collect::<Vec<_>>(),
        [(2, 1, 1_000), (2, 2, 2_000)]
    );
    run.unwrap().ready(3_000);
    assert_eq!(read_marker(&c.state).run_count, 3);
}

/// Once per recovered run (the XO's requirement): a start that crashes after the durable append and before READY, then
/// a restart, give exactly one event for that recovered run (twice over, a crash loop that never reaches READY). Then
/// READY, a clean stop and a restart give a second event, a new recovery naming the run that reached READY.
#[test]
fn a_crash_between_the_append_and_ready_records_the_recovery_once() {
    let c = card("rm-crash");
    let (h, run) = start(&c, BOOT_A);
    let mut run = run.unwrap();
    run.ready(1_000);
    run.stopped(2_000);
    drop(h);
    // the recovery start appends its event, then crashes before READY (the marker is not rewritten)
    let (h, _crashed) = start(&c, BOOT_A);
    assert_eq!(reconciled_events(&h).len(), 1);
    assert!(read_marker(&c.state).reconciling_after_seq.is_some());
    drop(h);
    for _ in 0..2 {
        let (h, _crashed_again) = start(&c, BOOT_A);
        assert_eq!(reconciled_events(&h).len(), 1, "the same recovery again");
        drop(h);
    }
    let (h, run) = start(&c, BOOT_A);
    assert_eq!(reconciled_events(&h).len(), 1);
    let mut run = run.unwrap();
    run.ready(5_000);
    run.stopped(6_000);
    drop(h);
    let (h, _) = start(&c, BOOT_A);
    let got = reconciled_events(&h);
    assert_eq!(
        got.iter()
            .map(|e| (
                e.previous_exit,
                e.previous_run_count,
                e.previous_started_at_ms,
                e.previous_stopped_at_ms
            ))
            .collect::<Vec<_>>(),
        [(1, 1, 1_000, 2_000), (1, 2, 5_000, 6_000)]
    );
}
