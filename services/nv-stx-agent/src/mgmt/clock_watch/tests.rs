//! Readiness `management.clock` (R40): the agent's own observations of its wall clock against its persisted mark.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicU32, Ordering};

use super::*;

struct TmpDir(PathBuf);
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn tmp(tag: &str) -> TmpDir {
    let d = std::env::temp_dir().join(format!(
        "nvstx-agent-clock-{}-{tag}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&d).unwrap();
    TmpDir(d)
}

static N: AtomicU32 = AtomicU32::new(0);

/// 18 November 2026 12:00Z, the mark a long-running card would have left (Unix ms).
const MARK: u64 = 1_795_003_200_000;
const DAY_MS: u64 = 86_400_000;
const LEAF_NA: u64 = 1_797_000_000;

fn file_mark(d: &TmpDir) -> Option<u64> {
    read_mark(&d.0.join(HIGH_WATER_FILE))
}

/// The 18 November case: the node has seen `MARK`, and the agent starts on a clock 113 days behind it. It reads
/// `suspect_behind`, says so in readiness with the mark beside it, and never lowers the mark. When chrony steps the
/// clock forward the renewer's step reaches readiness as `last_discontinuity` and the state is `no_evidence`.
#[test]
fn a_clock_113_days_below_the_mark_is_suspect_behind() {
    let d = tmp("behind");
    write_mark(&d.0.join(HIGH_WATER_FILE), MARK).unwrap();
    let wrong = MARK - 113 * DAY_MS;
    let w = ClockWatch::open(&d.0, wrong, LEAF_NA);
    assert_eq!(w.snapshot().state, SyncState::SuspectBehind);
    let r = w.readiness().unwrap();
    assert_eq!(r.sync_state, "suspect_behind");
    assert_eq!(r.source, "agent_observed");
    assert_eq!(
        r.wall_high_water.unwrap().as_str(),
        "2026-11-18T12:00:00.000Z"
    );
    assert_eq!(r.observed_at.as_str(), "2026-07-28T12:00:00.000Z");
    assert!(r.last_discontinuity.is_none());
    // the mark is never lowered by a clock behind it
    w.observe(wrong + 30_000, None, LEAF_NA);
    assert_eq!(w.snapshot().state, SyncState::SuspectBehind);
    assert_eq!(file_mark(&d), Some(MARK));
    // chrony steps the clock forward by 113 days
    let step = i64::try_from(113 * DAY_MS).unwrap();
    w.observe(MARK + 60_000, Some(step), LEAF_NA + 1);
    let s = w.snapshot();
    assert_eq!(s.state, SyncState::NoEvidence);
    assert_eq!(s.last_step, Some((MARK + 60_000, step)));
    let r = w.readiness().unwrap();
    assert_eq!(r.sync_state, "no_evidence");
    assert_eq!(r.last_discontinuity.unwrap().delta_ms, step);
    // the step stays reported on later steady observations
    w.observe(MARK + 90_000, None, LEAF_NA + 1);
    assert_eq!(w.snapshot().last_step, Some((MARK + 60_000, step)));
}

/// A steady clock above the mark is `no_evidence`; a clock within the slack below it is too (jitter, a small
/// correction), and only one past the slack is `suspect_behind`.
#[test]
fn a_steady_clock_is_no_evidence_and_the_slack_holds() {
    let d = tmp("steady");
    write_mark(&d.0.join(HIGH_WATER_FILE), MARK).unwrap();
    let w = ClockWatch::open(&d.0, MARK + 1_000, LEAF_NA);
    assert_eq!(w.snapshot().state, SyncState::NoEvidence);
    for i in 1..=20 {
        w.observe(MARK + 1_000 + i * 30_000, None, LEAF_NA);
        assert_eq!(w.snapshot().state, SyncState::NoEvidence);
    }
    let hw = w.snapshot().high_water_ms.unwrap();
    w.observe(hw - SLACK_MS, None, LEAF_NA);
    assert_eq!(w.snapshot().state, SyncState::NoEvidence, "at the slack");
    w.observe(hw - SLACK_MS - 1, None, LEAF_NA);
    assert_eq!(
        w.snapshot().state,
        SyncState::SuspectBehind,
        "past the slack"
    );
}

/// No mark (absent, or not exactly one well-formed line) is `unknown`, never `suspect_behind`, however far behind the
/// clock is; the reading becomes the mark (written 0600), and the next steady observation is `no_evidence`.
#[test]
fn an_absent_or_unreadable_mark_is_unknown() {
    for content in [
        None,
        Some("garbage\n"),
        Some("nvstx-clock-high-water v1 \n"),
        Some("nvstx-clock-high-water v1 12x\n"),
        Some("nvstx-clock-high-water v1 99999999999999999999999\n"),
        Some("nvstx-clock-high-water v1 1795003200000"),
    ] {
        let d = tmp("absent");
        if let Some(c) = content {
            fs::write(d.0.join(HIGH_WATER_FILE), c).unwrap();
        }
        let start = MARK - 113 * DAY_MS;
        let w = ClockWatch::open(&d.0, start, LEAF_NA);
        assert_eq!(w.snapshot().state, SyncState::Unknown, "{content:?}");
        assert_eq!(w.readiness().unwrap().sync_state, "unknown");
        assert_eq!(file_mark(&d), Some(start), "{content:?}");
        let mode = fs::metadata(d.0.join(HIGH_WATER_FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        w.observe(start + 30_000, None, LEAF_NA);
        assert_eq!(w.snapshot().state, SyncState::NoEvidence);
    }
}

/// The mark is rewritten only after it has grown by at least `WRITE_STEP_MS` (flash wear), and survives a restart.
#[test]
fn the_mark_is_written_in_steps_and_survives_a_restart() {
    let d = tmp("steps");
    let w = ClockWatch::open(&d.0, MARK, LEAF_NA);
    assert_eq!(file_mark(&d), Some(MARK));
    w.observe(MARK + WRITE_STEP_MS - 1, None, LEAF_NA);
    assert_eq!(file_mark(&d), Some(MARK), "not yet");
    assert_eq!(w.snapshot().high_water_ms, Some(MARK + WRITE_STEP_MS - 1));
    w.observe(MARK + WRITE_STEP_MS, None, LEAF_NA);
    assert_eq!(file_mark(&d), Some(MARK + WRITE_STEP_MS));
    drop(w);
    let again = ClockWatch::open(&d.0, MARK - DAY_MS, LEAF_NA);
    assert_eq!(again.snapshot().state, SyncState::SuspectBehind);
}

/// A step's size is clamped to what a JSON number carries exactly.
#[test]
fn a_huge_step_is_clamped_for_json() {
    let d = tmp("clamp");
    let w = ClockWatch::open(&d.0, MARK, LEAF_NA);
    w.observe(MARK + 1, Some(i64::MIN), LEAF_NA);
    assert_eq!(w.snapshot().last_step, Some((MARK + 1, -MAX_JSON_INT)));
}
