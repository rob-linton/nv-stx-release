//! What the agent observes about its own wall clock, for `GET /v1/readiness` `management.clock` (SEAM-17 owner ruling
//! R40, nv-stx3, 18 November 2026; mgmt cert MAJOR PR2).
//!
//! The `agent.mgmt` leaf is minted from the system clock, and after the 18 November power cycle the card came up about
//! 113 days behind. The agent has no NTP view (SEAM-01: no kernel-clock edge in a core-only crate, INV-WS-09), so it
//! reports only what it sees itself ([`discovery::CLOCK_SOURCE_AGENT_OBSERVED`]):
//! - a wall-clock step: [`super::leaf_renew::StepDetector`]'s delta, fed in by the renewer every tick;
//! - a clock behind the highest wall time this node has seen: the mark in [`HIGH_WATER_FILE`] in the agent's state
//!   directory. A wall clock more than [`SLACK_MS`] below it is `suspect_behind`; otherwise `no_evidence`, never
//!   "synced". With no readable mark the state is `unknown` (never `suspect_behind`), and the current reading becomes
//!   the mark.
//!
//! The mark only grows. It is written (temporary file, `fsync`, rename, mode 0600) when it has grown by at least
//! [`WRITE_STEP_MS`] since the last write, to spare the card's flash. Known limitation: a clock that once ran ahead
//! pushes the mark into the future, and `suspect_behind` then holds until the wall clock passes it; acceptable for an
//! advisory field that shows `wall_high_water` beside it. The field never changes `ready`.

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use nv_stx_mgmt_api::discovery::{self, ClockDiscontinuity, ClockReadiness};
use nv_stx_mgmt_api::meta::Rfc3339Millis;

/// The mark's file in the agent's state directory (SEAM-19 on-card layout; R40).
pub(crate) const HIGH_WATER_FILE: &str = "clock-high-water";
/// How far below the mark the wall clock may read before it is `suspect_behind` (R40: at least 10 minutes).
pub(crate) const SLACK_MS: u64 = 10 * 60 * 1_000;
/// How far the mark must grow before it is written again (R40: at least 10 minutes, for flash wear).
pub(crate) const WRITE_STEP_MS: u64 = 10 * 60 * 1_000;
/// The file's one line: this prefix, then the mark in Unix ms.
const MAGIC: &str = "nvstx-clock-high-water v1 ";
/// The largest step reported exactly as a JSON number.
const MAX_JSON_INT: i64 = (1 << 53) - 1;

/// The `sync_state` the agent can tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SyncState {
    /// The wall clock reads more than [`SLACK_MS`] below the mark.
    SuspectBehind,
    /// Nothing observed says the clock is wrong.
    NoEvidence,
    /// No mark to compare with.
    Unknown,
}

impl SyncState {
    fn wire(self) -> &'static str {
        match self {
            Self::SuspectBehind => discovery::SYNC_SUSPECT_BEHIND,
            Self::NoEvidence => discovery::SYNC_NO_EVIDENCE,
            Self::Unknown => discovery::SYNC_UNKNOWN,
        }
    }
}

/// The last observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Snapshot {
    /// The wall time read (Unix ms).
    pub(crate) observed_ms: u64,
    /// The mark after this observation; `None` only when there is none.
    pub(crate) high_water_ms: Option<u64>,
    pub(crate) state: SyncState,
    /// The last step since start: the wall time after it and its signed size (ms).
    pub(crate) last_step: Option<(u64, i64)>,
    /// The served leaf's notAfter (Unix s).
    pub(crate) leaf_not_after_s: u64,
}

#[derive(Debug)]
struct Inner {
    high_water: Option<u64>,
    written: Option<u64>,
    snap: Snapshot,
    write_failing: bool,
}

/// The agent's clock observations (module doc).
#[derive(Debug)]
pub(crate) struct ClockWatch {
    file: PathBuf,
    inner: Mutex<Inner>,
}

impl ClockWatch {
    /// Reads the mark in `dir` (absent or unreadable is no mark) and records a first observation at `wall_ms` for a
    /// leaf expiring at `leaf_not_after_s`.
    pub(crate) fn open(dir: &Path, wall_ms: u64, leaf_not_after_s: u64) -> Arc<Self> {
        let file = dir.join(HIGH_WATER_FILE);
        let mark = read_mark(&file);
        let w = Self {
            file,
            inner: Mutex::new(Inner {
                high_water: mark,
                written: mark,
                snap: Snapshot {
                    observed_ms: wall_ms,
                    high_water_ms: mark,
                    state: SyncState::Unknown,
                    last_step: None,
                    leaf_not_after_s,
                },
                write_failing: false,
            }),
        };
        w.observe(wall_ms, None, leaf_not_after_s);
        Arc::new(w)
    }

    /// One observation: the wall clock read `wall_ms`, `step_ms` is the step the renewer's detector saw since its last
    /// tick (if any), and the served leaf now expires at `leaf_not_after_s`.
    pub(crate) fn observe(&self, wall_ms: u64, step_ms: Option<i64>, leaf_not_after_s: u64) {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let state = match g.high_water {
            None => {
                g.high_water = Some(wall_ms);
                SyncState::Unknown
            }
            Some(hw) if wall_ms.saturating_add(SLACK_MS) < hw => SyncState::SuspectBehind,
            Some(hw) => {
                g.high_water = Some(hw.max(wall_ms));
                SyncState::NoEvidence
            }
        };
        let hw = g.high_water;
        if let Some(hw) = hw.filter(|h| {
            g.written
                .is_none_or(|w| *h >= w.saturating_add(WRITE_STEP_MS))
        }) {
            match write_mark(&self.file, hw) {
                Ok(()) => {
                    g.written = Some(hw);
                    g.write_failing = false;
                }
                Err(e) => {
                    if !g.write_failing {
                        tracing::warn!(error = %e, "agent clock: the wall-clock high-water mark could not be written");
                    }
                    g.write_failing = true;
                }
            }
        }
        if state == SyncState::SuspectBehind && g.snap.state != SyncState::SuspectBehind {
            tracing::warn!(
                wall_ms,
                high_water_ms = hw,
                "agent clock: the wall clock reads behind the highest wall time this node has seen (advisory)"
            );
        }
        let last_step = step_ms
            .map(|d| (wall_ms, d.clamp(-MAX_JSON_INT, MAX_JSON_INT)))
            .or(g.snap.last_step);
        g.snap = Snapshot {
            observed_ms: wall_ms,
            high_water_ms: hw,
            state,
            last_step,
            leaf_not_after_s,
        };
    }

    /// The last observation.
    pub(crate) fn snapshot(&self) -> Snapshot {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .snap
    }

    /// `management.clock`; `None` when a time has no RFC 3339 form.
    pub(crate) fn readiness(&self) -> Option<ClockReadiness> {
        let s = self.snapshot();
        let t = Rfc3339Millis::from_unix_millis;
        Some(ClockReadiness {
            source: discovery::CLOCK_SOURCE_AGENT_OBSERVED.to_owned(),
            sync_state: s.state.wire().to_owned(),
            observed_at: t(s.observed_ms)?,
            wall_high_water: match s.high_water_ms {
                Some(h) => Some(t(h)?),
                None => None,
            },
            last_discontinuity: match s.last_step {
                Some((at, delta_ms)) => Some(ClockDiscontinuity {
                    at: t(at)?,
                    delta_ms,
                }),
                None => None,
            },
            mgmt_leaf_not_after: t(s.leaf_not_after_s.saturating_mul(1_000))?,
        })
    }
}

/// The mark in `file`; `None` when it is absent or not exactly one well-formed line.
fn read_mark(file: &Path) -> Option<u64> {
    let text = fs::read_to_string(file).ok()?;
    let digits = text.strip_prefix(MAGIC)?.strip_suffix('\n')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// Replaces `file` with the mark `ms`: a temporary file (0600), `fsync`, rename.
fn write_mark(file: &Path, ms: u64) -> io::Result<()> {
    let tmp = file.with_extension("tmp");
    let _ = fs::remove_file(&tmp);
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(format!("{MAGIC}{ms}\n").as_bytes())?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, file)
}

#[cfg(test)]
mod tests;
