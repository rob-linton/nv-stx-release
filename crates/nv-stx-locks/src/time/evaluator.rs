//! The trusted-time evaluator in reporting mode (SEAM-06 §3.15.1-§3.15.3, §3.15.6; the §9 DEV-0 row "time evaluator
//! in reporting mode"; WP-D0-13 tasks 5 and 5a).
//!
//! This first cut admits sources and reports the §3.15.3 state; it never qualifies time:
//! - `development_test_clock` is admitted only while the node's development-mode epoch is active (§3.15.6, OQ-D0-10);
//!   on any other node it is refused and named;
//! - `nts` counts toward `min_agreeing_sources` only once the NTS client is qualified in M0 (§3.15.2, OD-LK-08), so
//!   it is refused here and a production node stays `Unqualified` (CT-LK-45);
//! - with no admitted source the evaluator is `Unqualified` (CT-LK-26); with admitted sources but no sampler it is
//!   `Qualifying` and stays so: the sampler (§3.15.4 steps 1-9) is deferred, so [`Evaluator::now`] never returns a
//!   `QualifiedNow` yet, and every time-dependent decision stays refused.
//!
//! It reads no clock (rule 8: the system realtime clock is never a source).

use super::{TimeState, TimeUnavailable};
use crate::time::QualifiedNow;

/// The §3.15.2 `sources[].kind` registry (closed, OD-LK-08 closed 0.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SourceKind {
    /// Authenticated NTP.
    Nts,
    /// The scripted development test clock (§3.15.6); its values carry `TimeQuality::TestClock`.
    DevelopmentTestClock,
}

impl SourceKind {
    /// The `TimePolicy` wire text.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nts => "nts",
            Self::DevelopmentTestClock => "development_test_clock",
        }
    }
}

/// One `TimePolicy.sources[]` entry, the fields the evaluator reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimeSource {
    /// The source's policy id.
    pub id: String,
    /// Its kind.
    pub kind: SourceKind,
}

/// Why a configured source does not count.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SourceRefusal {
    /// `development_test_clock` outside an active development-mode epoch (§3.15.6).
    TestClockOutsideDevelopment,
    /// `nts` before the NTS client is qualified (§3.15.2, CT-LK-45).
    NtsNotQualified,
}

impl SourceRefusal {
    /// The status and log text.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TestClockOutsideDevelopment => "test_clock_outside_development",
            Self::NtsNotQualified => "nts_not_qualified",
        }
    }
}

/// The node-local evaluator (`time::Evaluator`, §3.15.1), hosted by every nv-stx-storage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evaluator {
    admitted: Vec<TimeSource>,
    refused: Vec<(TimeSource, SourceRefusal)>,
    policy_loaded: bool,
}

impl Evaluator {
    /// The evaluator for `sources` (`None`: no `TimePolicy` loaded) on a node whose development-mode epoch is or is
    /// not active.
    #[must_use]
    pub fn new(sources: Option<&[TimeSource]>, development_epoch_active: bool) -> Self {
        let (mut admitted, mut refused) = (Vec::new(), Vec::new());
        for s in sources.unwrap_or_default() {
            match s.kind {
                // SEAM-06 OD-LK-08: the test clock is admitted only while the development-mode epoch is active
                SourceKind::DevelopmentTestClock if development_epoch_active => {
                    admitted.push(s.clone())
                }
                SourceKind::DevelopmentTestClock => {
                    refused.push((s.clone(), SourceRefusal::TestClockOutsideDevelopment));
                }
                // SEAM-06 OD-LK-08: nts counts only once the NTS client is qualified (M0); until then Unqualified
                SourceKind::Nts => refused.push((s.clone(), SourceRefusal::NtsNotQualified)),
            }
        }
        Self {
            admitted,
            refused,
            policy_loaded: sources.is_some(),
        }
    }

    /// The §3.15.3 state: `Unqualified` with no admitted source, else `Qualifying` (no sampler yet).
    #[must_use]
    pub fn state(&self) -> TimeState {
        if self.admitted.is_empty() {
            TimeState::Unqualified
        } else {
            TimeState::Qualifying
        }
    }

    /// `TrustedTime::now()`: qualified time, or why there is none. Never `Ok` in reporting mode (module docs).
    ///
    /// # Errors
    /// [`TimeUnavailable`] carrying [`Self::state`].
    pub fn now(&self) -> Result<QualifiedNow, TimeUnavailable> {
        // SEAM-06 INV-LK-31: no sampler, no qualified interval; every caller refuses the time-dependent decision
        Err(TimeUnavailable {
            state: self.state(),
        })
    }

    /// The admitted sources.
    #[must_use]
    pub fn admitted(&self) -> &[TimeSource] {
        &self.admitted
    }

    /// The configured sources that do not count, each with its reason.
    #[must_use]
    pub fn refused(&self) -> &[(TimeSource, SourceRefusal)] {
        &self.refused
    }

    /// Whether an admitted source is the development test clock (§3.15.6: every status record says so).
    #[must_use]
    pub fn test_clock(&self) -> bool {
        self.admitted
            .iter()
            .any(|s| s.kind == SourceKind::DevelopmentTestClock)
    }

    /// The `STATUS=` and log form: `time=<state> test_clock=<bool>`, plus `time_policy=none` with no policy and each
    /// refused source as `refused=<id>:<reason>`.
    #[must_use]
    pub fn status_text(&self) -> String {
        let state = match self.state() {
            TimeState::Unqualified => "unqualified",
            TimeState::Qualifying => "qualifying",
            TimeState::Degraded => "degraded",
            TimeState::Blocked(_) => "blocked",
        };
        let mut s = format!("time={state} test_clock={}", self.test_clock());
        if !self.policy_loaded {
            s.push_str(" time_policy=none");
        }
        for (src, why) in &self.refused {
            s.push_str(&format!(" refused={}:{}", src.id, why.as_str()));
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn src(id: &str, kind: SourceKind) -> TimeSource {
        TimeSource {
            id: id.to_owned(),
            kind,
        }
    }

    /// CT-LK-26: no policy, or no admitted source, is `Unqualified`, and `now()` refuses.
    #[test]
    fn no_admitted_source_is_unqualified() {
        let e = Evaluator::new(None, false);
        assert_eq!(e.state(), TimeState::Unqualified);
        assert_eq!(
            e.now(),
            Err(TimeUnavailable {
                state: TimeState::Unqualified
            })
        );
        assert_eq!(
            e.status_text(),
            "time=unqualified test_clock=false time_policy=none"
        );
        let e = Evaluator::new(Some(&[]), true);
        assert_eq!(e.status_text(), "time=unqualified test_clock=false");
    }

    /// 5a DENY: the test clock outside an active development epoch is refused and named; the node stays Unqualified.
    #[test]
    fn the_test_clock_is_refused_outside_development() {
        let e = Evaluator::new(Some(&[src("tc", SourceKind::DevelopmentTestClock)]), false);
        assert!(e.admitted().is_empty() && !e.test_clock());
        assert_eq!(
            e.refused(),
            [(
                src("tc", SourceKind::DevelopmentTestClock),
                SourceRefusal::TestClockOutsideDevelopment
            )]
        );
        assert_eq!(e.state(), TimeState::Unqualified);
        assert_eq!(
            e.status_text(),
            "time=unqualified test_clock=false refused=tc:test_clock_outside_development"
        );
    }

    /// 5a ALLOW: inside an active development epoch the test clock is admitted and marked, and the evaluator leaves
    /// `Unqualified`; with no sampler it still never qualifies.
    #[test]
    fn the_test_clock_is_admitted_in_development() {
        let e = Evaluator::new(Some(&[src("tc", SourceKind::DevelopmentTestClock)]), true);
        assert_eq!(e.admitted(), [src("tc", SourceKind::DevelopmentTestClock)]);
        assert!(e.test_clock() && e.refused().is_empty());
        assert_eq!(e.state(), TimeState::Qualifying);
        assert!(e.now().is_err());
        assert_eq!(e.status_text(), "time=qualifying test_clock=true");
    }

    /// CT-LK-45: `nts` does not count before the NTS client is qualified, in either mode.
    #[test]
    fn nts_does_not_count_yet() {
        for dev in [false, true] {
            let e = Evaluator::new(Some(&[src("n1", SourceKind::Nts)]), dev);
            assert_eq!(e.state(), TimeState::Unqualified);
            assert_eq!(e.refused()[0].1, SourceRefusal::NtsNotQualified);
        }
    }
}
