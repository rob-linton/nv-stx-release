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

use nv_stx_types::id::NodeId;

use super::qualify::{Qualifier, SourceSample, TimePolicyParams};
use super::{TimeQuality, TimeState, TimeUnavailable, UnixMillis};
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
    qualifier: Option<Qualifier>,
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
            qualifier: None,
        }
    }

    /// The qualifying evaluator (§3.15.4; T2a of the TrustedTime design note): `nts` counts, because the NTS client is
    /// qualified (CT-LK-45: the RFC 8915 client of [`super::nts`], its loopback DENY/ALLOW scenarios and the
    /// public-operator run `ct-lk-45-public-nts-x86-builder-20261110`); the development test clock keeps the
    /// [`Self::new`] rule. Samples arrive through [`Self::observe`]; [`Self::now_at`] qualifies.
    ///
    /// `min_agreeing_sources` below 2 counts as 2 unless the development-mode epoch is active (§3.15.2: 1 is allowed
    /// only in single-node development), so a production node never qualifies on one source.
    #[must_use]
    pub fn qualifying(
        sources: &[TimeSource],
        mut params: TimePolicyParams,
        development_epoch_active: bool,
        node: NodeId,
        hwm_lower: Option<UnixMillis>,
    ) -> Self {
        let (mut admitted, mut refused) = (Vec::new(), Vec::new());
        for s in sources {
            match s.kind {
                SourceKind::Nts => admitted.push(s.clone()),
                SourceKind::DevelopmentTestClock if development_epoch_active => {
                    admitted.push(s.clone())
                }
                SourceKind::DevelopmentTestClock => {
                    refused.push((s.clone(), SourceRefusal::TestClockOutsideDevelopment));
                }
            }
        }
        if !development_epoch_active {
            params.min_agreeing_sources = params.min_agreeing_sources.max(2);
        }
        let qualifier = Qualifier::new(params, node, admitted.len(), hwm_lower);
        Self {
            admitted,
            refused,
            policy_loaded: true,
            qualifier: Some(qualifier),
        }
    }

    /// Records the latest sample of the admitted source `source_id` (§3.15.4 step 1). `false` for a source that is
    /// not admitted, an inverted interval, or a reporting-mode evaluator.
    pub fn observe(&mut self, source_id: &str, sample: SourceSample) -> bool {
        let Some(i) = self.admitted.iter().position(|s| s.id == source_id) else {
            return false;
        };
        self.qualifier
            .as_mut()
            .is_some_and(|q| q.observe(i, sample))
    }

    /// `TrustedTime::now()` at boottime `now_ns`: the qualifying evaluator's result, or [`Self::now`]'s refusal in
    /// reporting mode.
    ///
    /// # Errors
    /// [`TimeUnavailable`] with the §3.15.3 state.
    pub fn now_at(&mut self, now_ns: u64) -> Result<QualifiedNow, TimeUnavailable> {
        match self.qualifier.as_mut() {
            Some(q) if !self.admitted.is_empty() => q.evaluate(now_ns),
            _ => self.now(),
        }
    }

    /// The qualification state, for the frontier writes of step 9 ([`Qualifier::frontier_due`]); `None` in
    /// reporting mode.
    pub fn qualifier_mut(&mut self) -> Option<&mut Qualifier> {
        self.qualifier.as_mut()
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

    /// The quality of every `QualifiedNow` this evaluator returns: `TestClock` while the development test clock is an
    /// admitted source, else `Qualified`.
    // SEAM-06 OD-LK-08: a reading qualified with the test clock admitted is never a production `Qualified` (§3.15.6)
    #[must_use]
    pub fn quality(&self) -> TimeQuality {
        if self.test_clock() {
            TimeQuality::TestClock
        } else {
            TimeQuality::Qualified
        }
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

    fn sample(boot_s: u64, mid_ms: i64, half_ms: i64) -> SourceSample {
        SourceSample {
            boottime_ns: boot_s * 1_000_000_000,
            lower_unix_ns: (mid_ms - half_ms) * 1_000_000,
            upper_unix_ns: (mid_ms + half_ms) * 1_000_000,
        }
    }

    fn params(min: u8) -> TimePolicyParams {
        let mut p =
            TimePolicyParams::defaults(nv_stx_types::generation::TimePolicyGeneration::FIRST);
        p.min_agreeing_sources = min;
        p
    }

    /// CT-LK-45 ALLOW (T2a): the qualifying evaluator admits `nts` and qualifies on two agreeing NTS sources.
    #[test]
    fn the_qualifying_evaluator_admits_nts_and_qualifies_on_two() {
        let node = NodeId::from_bytes([3; 16]).unwrap();
        let srcs = [
            src("cloudflare", SourceKind::Nts),
            src("netnod", SourceKind::Nts),
        ];
        let mut e = Evaluator::qualifying(&srcs, params(2), false, node, None);
        assert_eq!(e.admitted().len(), 2);
        assert!(e.refused().is_empty());
        assert_eq!(
            e.now_at(5_000_000_000).unwrap_err().state,
            TimeState::Qualifying
        );
        assert!(e.observe("cloudflare", sample(5, 1_794_268_800_000, 3)));
        assert!(e.observe("netnod", sample(5, 1_794_268_800_002, 180)));
        assert!(!e.observe("unknown", sample(5, 1_794_268_800_000, 3)));
        let now = e.now_at(5_000_000_000).unwrap();
        assert_eq!(
            (now.lower().as_millis(), now.upper().as_millis()),
            (1_794_268_799_997, 1_794_268_800_003)
        );
        assert!(
            e.qualifier_mut()
                .unwrap()
                .frontier_due(5_000_000_000)
                .is_some()
        );
    }

    /// DENY: outside development one source never qualifies, whatever the policy says (min raised to 2); the
    /// reporting-mode evaluator never qualifies either.
    #[test]
    fn one_source_never_qualifies_a_production_node() {
        let node = NodeId::from_bytes([3; 16]).unwrap();
        let mut e =
            Evaluator::qualifying(&[src("n1", SourceKind::Nts)], params(1), false, node, None);
        e.observe("n1", sample(5, 1_794_268_800_000, 3));
        assert_eq!(
            e.now_at(5_000_000_000).unwrap_err().state,
            TimeState::Qualifying
        );
        // single-node development may use 1
        let mut d =
            Evaluator::qualifying(&[src("n1", SourceKind::Nts)], params(1), true, node, None);
        d.observe("n1", sample(5, 1_794_268_800_000, 3));
        d.now_at(5_000_000_000).unwrap();
        let mut r = Evaluator::new(Some(&[src("n1", SourceKind::Nts)]), false);
        assert!(!r.observe("n1", sample(5, 1_794_268_800_000, 3)));
        assert_eq!(
            r.now_at(5_000_000_000).unwrap_err().state,
            TimeState::Unqualified
        );
    }

    // The development test clock through the qualifying evaluator: the script's readings meet the real qualification
    // rules.

    use crate::time::BlockReason;
    use crate::time::test_clock::{Script, Step};

    const S: u64 = 1_000_000_000;
    /// 2026-11-20T00:00:00Z in Unix ms.
    const T0_MS: i64 = 1_795_132_800_000;

    fn dev_clock(development: bool) -> Evaluator {
        let node = NodeId::from_bytes([3; 16]).unwrap();
        Evaluator::qualifying(
            &[src("tc", SourceKind::DevelopmentTestClock)],
            params(1),
            development,
            node,
            None,
        )
    }

    /// Feeds `script`'s reading at each boottime (s) to `e` and evaluates there; the last result.
    fn run(
        e: &mut Evaluator,
        script: &Script,
        boot_s: &[u64],
    ) -> Result<QualifiedNow, TimeUnavailable> {
        let mut last = Err(TimeUnavailable {
            state: TimeState::Unqualified,
        });
        for &b in boot_s {
            e.observe("tc", script.sample_at(b * S).unwrap());
            last = e.now_at(b * S);
        }
        last
    }

    /// ALLOW (SEAM-06 OD-LK-08): in an active development epoch a steady script qualifies, its interval holds the
    /// scripted time, its quality is `TestClock`, and a frontier write is offered.
    #[test]
    fn allow_a_steady_test_clock_script_qualifies_as_test_clock() {
        let mut e = dev_clock(true);
        let script = Script::new(T0_MS, 5, vec![]).unwrap();
        for b in [10, 20, 40] {
            let now = run(&mut e, &script, &[b]).unwrap();
            let mid = T0_MS + i64::try_from(b * 1_000).unwrap();
            assert_eq!(
                (now.lower().as_millis(), now.upper().as_millis()),
                (mid - 5, mid + 5)
            );
        }
        assert!(e.test_clock());
        assert_eq!(e.quality(), TimeQuality::TestClock);
        assert!(e.qualifier_mut().unwrap().frontier_due(40 * S).is_some());
    }

    /// DENY: a scripted forward jump past `max_forward_step_ms` (60 s) blocks with `ForwardJump`, and the block is
    /// sticky; a jump inside the bound is followed.
    #[test]
    fn deny_a_scripted_forward_jump_blocks() {
        let mut e = dev_clock(true);
        let jump = Step {
            at_boottime_ns: 15 * S,
            delta_ms: 120_000,
        };
        let script = Script::new(T0_MS, 5, vec![jump]).unwrap();
        run(&mut e, &script, &[10]).unwrap();
        assert_eq!(
            run(&mut e, &script, &[20]).unwrap_err().state,
            TimeState::Blocked(BlockReason::ForwardJump)
        );
        assert_eq!(
            run(&mut e, &script, &[30]).unwrap_err().state,
            TimeState::Blocked(BlockReason::ForwardJump),
            "sticky"
        );
        // ALLOW: a 30 s step is inside the 60 s bound
        let mut ok = dev_clock(true);
        let small = Step {
            at_boottime_ns: 15 * S,
            delta_ms: 30_000,
        };
        let script = Script::new(T0_MS, 5, vec![small]).unwrap();
        let now = run(&mut ok, &script, &[10, 20]).unwrap();
        assert_eq!(now.lower().as_millis(), T0_MS + 20_000 + 30_000 - 5);
    }

    /// DENY: a scripted rollback past `rollback_tolerance_ms` (2 s) blocks with `Rollback`; one inside it does not.
    #[test]
    fn deny_a_scripted_rollback_blocks() {
        let mut e = dev_clock(true);
        let back = Step {
            at_boottime_ns: 15 * S,
            delta_ms: -10_000,
        };
        let script = Script::new(T0_MS, 5, vec![back]).unwrap();
        run(&mut e, &script, &[10]).unwrap();
        assert_eq!(
            run(&mut e, &script, &[20]).unwrap_err().state,
            TimeState::Blocked(BlockReason::Rollback)
        );
        // ALLOW: 1 s back is inside the 2 s tolerance
        let mut ok = dev_clock(true);
        let jitter = Step {
            at_boottime_ns: 15 * S,
            delta_ms: -1_000,
        };
        let script = Script::new(T0_MS, 5, vec![jitter]).unwrap();
        run(&mut ok, &script, &[10, 20]).unwrap();
    }

    /// DENY (SEAM-06 OD-LK-08): outside an active development epoch the same steady script is refused at `observe`,
    /// the source is named as refused, time stays `Unqualified`, and the quality is never `TestClock`.
    #[test]
    fn deny_a_test_clock_script_outside_development_never_qualifies() {
        let mut e = dev_clock(false);
        let script = Script::new(T0_MS, 5, vec![]).unwrap();
        assert!(!e.observe("tc", script.sample_at(10 * S).unwrap()));
        assert_eq!(e.now_at(10 * S).unwrap_err().state, TimeState::Unqualified);
        assert_eq!(
            e.refused(),
            [(
                src("tc", SourceKind::DevelopmentTestClock),
                SourceRefusal::TestClockOutsideDevelopment
            )]
        );
        assert!(!e.test_clock());
        assert_ne!(e.quality(), TimeQuality::TestClock);
    }
}
