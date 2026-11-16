//! The store half of `POST /v1/recovery/journal/rebuild` (WP-D1-18 S2.18; SEAM-19 owner rulings Q2 (a)-(f), nv-stx,
//! 12 November 2026). Oracles: the acknowledged `frames()` the append path returned before the fault (never the
//! rebuild's own view), the file bytes of both directories before and after, and a restart (a fresh `Store::open`) of
//! the same directories. Each DENY is paired with an ALLOW on the same fixture.
#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use std::sync::atomic::{AtomicU32, Ordering};

use nv_stx_types::id::RequestId;

use super::failpoint::{self, Fault};
use super::*;

const NODE: [u8; 16] = [7; 16];

struct Dirs {
    j: PathBuf,
    a: PathBuf,
}
impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.j);
        let _ = fs::remove_dir_all(&self.a);
    }
}
fn dirs(tag: &str) -> Dirs {
    static N: AtomicU32 = AtomicU32::new(0);
    let p = super::tests::scratch_root().join(format!(
        "nvstx-rebuild-{}-{}-{tag}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&p);
    let a = audit_dir_of(&p);
    let _ = fs::remove_dir_all(&a);
    Dirs { j: p, a }
}

/// Every file of both directories with its bytes, the lock file aside.
fn files(d: &Dirs) -> Vec<(String, Vec<u8>)> {
    let mut v = Vec::new();
    for (tag, dir) in [("j", &d.j), ("a", &d.a)] {
        let Ok(rd) = fs::read_dir(dir) else { continue };
        for e in rd {
            let p = e.unwrap().path();
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            if name != "journal.lock" {
                v.push((format!("{tag}/{name}"), fs::read(&p).unwrap()));
            }
        }
    }
    v.sort();
    v
}

/// The bytes of every `log-` segment together.
fn log_bytes(d: &Dirs) -> u64 {
    fs::read_dir(&d.j)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.file_name().unwrap().to_string_lossy().starts_with("log-"))
        .map(|p| fs::metadata(p).unwrap().len())
        .sum()
}

/// The identity, floors, claim and mode frames (the oracle's own filter, not the rebuild's).
fn identity(frames: &[Frame]) -> Vec<Frame> {
    frames
        .iter()
        .filter(|f| matches!(f.record_type, 0x8012 | 0x8013 | 0x8023 | 0x8050))
        .cloned()
        .collect()
}

/// A journal with acknowledged history: floors with an audit record, a recovery policy, a claim and a mode record.
fn seeded(d: &Dirs) -> Store {
    let mut s = Store::open_settled(&d.j, NODE).unwrap();
    s.append_batch(&[(0x8013, 1, vec![1; 40]), (AUDIT_RECORD, 1, vec![2; 30])])
        .unwrap();
    s.append_batch(&[(0x8012, 1, vec![3; 50])]).unwrap();
    s.append_batch(&[(0x8023, 1, vec![4; 20]), (0x8050, 1, vec![5; 10])])
        .unwrap();
    s
}

/// The batch a fault interrupts: a 3-byte frame, then a 200-byte one, so half of it holds the first frame whole.
fn victim() -> Vec<(u16, u16, Vec<u8>)> {
    vec![(0x0040, 1, vec![9; 3]), (0x8013, 1, vec![9; 200])]
}

/// Appends [`victim`] under fault `f`: an I/O error, and the store `ReadOnly(AfterIoError)`.
fn fail_append(s: &mut Store, f: Fault) {
    failpoint::inject(Some(f));
    let r = s.append_batch(&victim());
    failpoint::inject(None);
    assert!(matches!(r, Err(PersistError::Io(_))), "{r:?}");
    assert_eq!(s.read_only(), Some(&ReadOnlyReason::AfterIoError));
}

/// The rebuild's audit event: J1, scoped to [`NODE`].
fn ev() -> DecodedAuditEvent {
    let e = crate::recovery::journal_rebuild::event(
        [0xA5; 16],
        NODE,
        1_793_000_000_000_000_000,
        [0x70; 16],
        [0x73; 16],
        &format!("sha256:{}", "c4".repeat(32)),
        (0, 0),
        &RequestId::from_bytes([0x72; 16]).unwrap(),
    );
    nv_stx_telemetry::audit::decode(&nv_stx_telemetry::audit::encode(&e).unwrap()).unwrap()
}

/// ALLOW (owner test 3): a torn tail after an injected I/O error is cut, the reopen succeeds, identity and floors are
/// unchanged and the next mutation commits. The dry run (Phase A) writes nothing and names exactly the bytes the torn
/// write left (one whole frame of the two); the apply cuts them, appends exactly its audit record as the next seq, and
/// a restart reads every acknowledged frame, the record and the next mutation back, writable.
#[test]
fn a_torn_tail_after_an_io_error_is_cut_and_the_next_mutation_commits() {
    let d = dirs("torn");
    let mut s = seeded(&d);
    let acked = s.frames().to_vec();
    let acked_len = log_bytes(&d);
    fail_append(&mut s, Fault::AppendTorn);
    let torn_len = log_bytes(&d);
    assert!(torn_len > acked_len, "the fault left no torn tail");
    assert_eq!(s.frames(), &acked[..], "a failed batch was acknowledged");
    // the dry run: Phase A only
    let before = files(&d);
    let p = s.rebuild_plan();
    assert_eq!(files(&d), before, "the dry run wrote");
    assert_eq!(p.refusal, None, "{p:?}");
    assert_eq!(p.read_only, Some(ReadOnlyReason::AfterIoError));
    assert_eq!(p.open_rule, Some(Rule::Zero));
    assert_eq!(p.truncated_bytes, torn_len - acked_len);
    assert_eq!(p.unacknowledged_frames, 1);
    assert_eq!(p.records, acked.len() as u64);
    assert_eq!(p.last_seq, acked.last().unwrap().seq);
    assert_eq!(
        p.floors_seq,
        acked
            .iter()
            .rev()
            .find(|f| f.record_type == 0x8013)
            .map(|f| f.seq)
    );
    // the apply
    let r = s.rebuild(&ev()).unwrap();
    assert_eq!(r.plan, p);
    assert!(s.read_only().is_none());
    assert_eq!(s.frames().len(), acked.len() + 1);
    assert_eq!(&s.frames()[..acked.len()], &acked[..]);
    let audit = s.frames()[acked.len()].clone();
    assert_eq!(audit.record_type, AUDIT_RECORD);
    assert_eq!(audit.seq, acked.last().unwrap().seq + 1);
    assert_eq!(audit.seq, r.audit_seq);
    assert_eq!(audit.payload, ev().bytes());
    // the cut left the acknowledged boundary, and exactly the audit frame follows it
    assert_eq!(
        log_bytes(&d),
        acked_len + audit.encode().unwrap().len() as u64
    );
    assert_eq!(identity(s.frames()), identity(&acked));
    // the next mutation commits, and a restart reads it all back
    s.append_batch(&[(0x0040, 1, vec![8; 3])]).unwrap();
    let want = s.frames().to_vec();
    drop(s);
    let s = Store::open_settled(&d.j, NODE).unwrap();
    assert!(s.read_only().is_none());
    assert_eq!(s.frames(), &want[..]);
    assert_eq!(identity(s.frames()), identity(&acked));
}

/// DENY (owner test 1, ruling (d)): a complete batch whose fdatasync failed lies past the acknowledged frames. The plan
/// and the apply refuse it as `unacknowledged_frames_durable`; nothing is cut or appended (both directories
/// byte-identical), the store stays `ReadOnly(AfterIoError)` with the acknowledged frames and refuses appends.
/// PRESERVE: the restart's replay decides it (SEAM-20 INV-ERR-13): it finds the batch whole and opens writable.
#[test]
fn a_complete_unacknowledged_batch_is_refused_and_nothing_is_appended() {
    let d = dirs("durable");
    let mut s = seeded(&d);
    let acked = s.frames().to_vec();
    fail_append(&mut s, Fault::AppendSyncFails);
    let before = files(&d);
    let p = s.rebuild_plan();
    assert_eq!(
        p.refusal,
        Some(RebuildRefusal::UnacknowledgedFramesDurable),
        "{p:?}"
    );
    assert_eq!(p.truncated_bytes, 0);
    let r = s.rebuild(&ev());
    assert!(
        matches!(
            r,
            Err(RebuildError::Refused(
                RebuildRefusal::UnacknowledgedFramesDurable
            ))
        ),
        "{r:?}"
    );
    assert_eq!(files(&d), before, "a refused rebuild wrote");
    assert_eq!(s.read_only(), Some(&ReadOnlyReason::AfterIoError));
    assert_eq!(s.frames(), &acked[..]);
    assert!(matches!(
        s.append_batch(&[(0x0040, 1, vec![8; 3])]),
        Err(PersistError::ReadOnly)
    ));
    drop(s);
    let s = Store::open_settled(&d.j, NODE).unwrap();
    assert!(s.read_only().is_none());
    assert_eq!(s.frames().len(), acked.len() + victim().len());
}

/// DENY (owner test 2, ruling (b)): an injected fdatasync failure during the cut leaves the journal
/// `ReadOnly(AfterIoError)` with nothing appended: no frame in memory, appends refused, and on disk only the
/// acknowledged frames (a restart reads exactly them). ALLOW on the same fixture: the retried rebuild syncs the cut,
/// writes its record and commits the next mutation.
#[test]
fn an_injected_fdatasync_failure_during_the_cut_leaves_the_journal_read_only() {
    let d = dirs("cutsync");
    let mut s = seeded(&d);
    let acked = s.frames().to_vec();
    let acked_len = log_bytes(&d);
    fail_append(&mut s, Fault::AppendTorn);
    let torn_len = log_bytes(&d);
    failpoint::inject(Some(Fault::RebuildDataSync));
    let r = s.rebuild(&ev());
    failpoint::inject(None);
    assert!(matches!(r, Err(RebuildError::Cut(_))), "{r:?}");
    assert_eq!(s.read_only(), Some(&ReadOnlyReason::AfterIoError));
    assert_eq!(s.frames(), &acked[..], "a frame was appended");
    assert!(matches!(
        s.append_batch(&[(0x0040, 1, vec![8; 3])]),
        Err(PersistError::ReadOnly)
    ));
    let cut_len = log_bytes(&d);
    assert!(cut_len <= torn_len && cut_len >= acked_len, "{cut_len}");
    {
        // what a restart would read now: the acknowledged frames only
        let a = layout::analyse(&d.j, &d.a).unwrap();
        let ack: Vec<Frame> = a.live.frames.clone();
        assert_eq!(ack, acked);
    }
    // ALLOW: the retried rebuild completes
    let r = s.rebuild(&ev()).unwrap();
    assert!(s.read_only().is_none());
    assert_eq!(s.frames().len(), acked.len() + 1);
    assert_eq!(r.audit_seq, acked.last().unwrap().seq + 1);
    s.append_batch(&[(0x0040, 1, vec![8; 3])]).unwrap();
}

/// DENY: a writable journal has nothing to rebuild, and a journal damaged at open (a flipped byte in an acknowledged
/// frame) is refused as `damaged` (owner ruling Q1: a later slice); neither writes a byte, and the damaged one stays
/// read-only with its frames for diagnosis. ALLOW: the writable journal still takes appends.
#[test]
fn a_writable_or_damaged_journal_is_refused_and_untouched() {
    let d = dirs("refused");
    let mut s = seeded(&d);
    let before = files(&d);
    let p = s.rebuild_plan();
    assert_eq!(p.refusal, Some(RebuildRefusal::JournalWritable));
    assert_eq!(p.open_rule, None);
    assert!(matches!(
        s.rebuild(&ev()),
        Err(RebuildError::Refused(RebuildRefusal::JournalWritable))
    ));
    assert_eq!(files(&d), before);
    s.append_batch(&[(0x0040, 1, vec![8; 3])]).unwrap();
    drop(s);
    // flip one payload byte of the first acknowledged batch
    let first = fs::read_dir(&d.j)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.file_name().unwrap().to_string_lossy().starts_with("log-"))
        .min()
        .unwrap();
    let mut b = fs::read(&first).unwrap();
    let header = Frame {
        flags: 0,
        seq: 1,
        record_type: JOURNAL_HEADER,
        payload_version: 1,
        payload: header_payload(&NODE, 1),
    }
    .encode()
    .unwrap()
    .len();
    b[header + HEADER_LEN + 1] ^= 0x40;
    fs::write(&first, &b).unwrap();
    let mut s = Store::open_settled(&d.j, NODE).unwrap();
    assert!(matches!(s.read_only(), Some(ReadOnlyReason::Scan(_))));
    let before = files(&d);
    let p = s.rebuild_plan();
    assert_eq!(p.refusal, Some(RebuildRefusal::Damaged));
    assert!(matches!(
        s.rebuild(&ev()),
        Err(RebuildError::Refused(RebuildRefusal::Damaged))
    ));
    assert_eq!(files(&d), before, "a damaged journal was rewritten");
    assert!(matches!(s.read_only(), Some(ReadOnlyReason::Scan(_))));
}

/// DENY (SEAM-18 INV-TEL-02): with the audit share at `recovery-floor` the rebuild's audit-only record would be
/// refused, so the rebuild is refused before anything is cut: `audit_floor`, both directories byte-identical.
#[test]
fn the_recovery_floor_refuses_the_rebuild_before_the_cut() {
    let d = dirs("floor");
    let mut s = Store::open_settled_with(
        &d.j,
        NODE,
        Budgets {
            journal: 1 << 20,
            audit: 4096,
            reserve: 1 << 20,
        },
    )
    .unwrap();
    for _ in 0..200 {
        if s.audit_tier() == ReserveTier::RecoveryFloor {
            break;
        }
        s.append::<RecoveryAction>(&[(0x8012, 1, vec![1; 8]), (AUDIT_RECORD, 1, vec![2; 300])])
            .unwrap();
    }
    assert_eq!(s.audit_tier(), ReserveTier::RecoveryFloor);
    failpoint::inject(Some(Fault::AppendTorn));
    let r = s.append::<RecoveryAction>(&[(0x8012, 1, vec![3; 8]), (AUDIT_RECORD, 1, vec![4; 300])]);
    failpoint::inject(None);
    assert!(matches!(r, Err(PersistError::Io(_))), "{r:?}");
    let before = files(&d);
    let p = s.rebuild_plan();
    assert_eq!(p.refusal, Some(RebuildRefusal::AuditFloor), "{p:?}");
    assert!(matches!(
        s.rebuild(&ev()),
        Err(RebuildError::Refused(RebuildRefusal::AuditFloor))
    ));
    assert_eq!(files(&d), before);
    assert_eq!(s.read_only(), Some(&ReadOnlyReason::AfterIoError));
}

/// ALLOW (S2.13 review MED): a dev fault armed before the rebuild still fires after it. The rebuild swaps in a freshly
/// opened store; the node's armed-failpoint registry handle is carried over, so `delay{300}` at
/// `mgt.journal.after_append_before_fsync` delays the first mutation after the rebuild (asserted fired: the append
/// takes at least the delay), and the disarm finds the entry live in the same registry with at least that hit.
#[cfg(feature = "dev-failpoints")]
#[test]
fn a_dev_fault_armed_before_a_journal_rebuild_still_fires_after_it() {
    use std::sync::Arc;
    use std::time::Duration;

    use nv_stx_console_proto::envelope::{
        DevFaultArm, FaultAction, FaultCleanup, FaultDisarmState, FaultLifetime, FaultTarget,
        FaultTrigger,
    };
    use tokio::time::Instant;

    use crate::mgmt::console::faults::{
        ArmKey, FaultRegistry, MGT_JOURNAL_AFTER_APPEND_BEFORE_FSYNC,
    };

    const DELAY_MS: u64 = 300;
    let d = dirs("dev-fault");
    let mut s = seeded(&d);
    let reg = Arc::new(FaultRegistry::default());
    s.set_failpoints(Arc::clone(&reg));
    fail_append(&mut s, Fault::AppendTorn);
    let key = ArmKey {
        dev_session: [0x62; 16],
        seq: 1,
    };
    let fault = DevFaultArm {
        seq: std::num::NonZeroU32::MIN,
        failpoint: MGT_JOURNAL_AFTER_APPEND_BEFORE_FSYNC.to_owned(),
        target: FaultTarget {
            node_id: NodeId::from_bytes(NODE).unwrap(),
            service: "nv-stx-agent".to_owned(),
            instance: None,
        },
        action: FaultAction::Delay { ms: DELAY_MS },
        trigger: FaultTrigger::Always,
        lifetime: FaultLifetime {
            max_hits: 1_000,
            expires_ms: 60_000,
        },
        cleanup: FaultCleanup::Auto,
        selector: None,
        critical_keys: Vec::new(),
    };
    let at = Instant::now();
    reg.arm(key, fault, at, at + Duration::from_secs(60), at)
        .unwrap();
    s.rebuild(&ev()).unwrap();
    assert!(s.read_only().is_none());
    let t = std::time::Instant::now();
    s.append_batch(&[(0x0040, 1, vec![8; 3])]).unwrap();
    assert!(
        t.elapsed() >= Duration::from_millis(DELAY_MS),
        "the fault armed before the rebuild did not fire after it"
    );
    let (state, hits) = reg.disarm(&key, Instant::now());
    assert_eq!(state, FaultDisarmState::Disarmed);
    assert!(hits >= 1, "{hits}");
}
