//! The roll state machine over a fake cluster and journal: the ALLOW path for a store and a PD member, the gate's DENY
//! (nothing drained, journalled or restarted), every abort still resuming, and crashes at each step resumed from the
//! journalled phase alone (the fake's PD state survives the crash, as PD does).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::panic::{AssertUnwindSafe, catch_unwind};

use super::*;
use crate::meta_quorum::{MemberHealth, StoreHealth};

/// Where the fake "crashes" (panics), once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Crash {
    /// In the boundary's journal write, before it is written: after the drain.
    BeforeBoundary,
    /// In the activation, after the boundary, before the helper acts.
    InActivation,
    /// In the first readiness wait, after the restart ran.
    AfterRestart,
}

struct Fake {
    target: MetaRollTarget,
    // PD's state
    evicting: bool,
    leaders: u64,
    pd_leader: bool,
    local_up: bool,
    other_down: bool,
    // behaviour
    leaders_stuck: bool,
    never_ready: bool,
    activation: Activation,
    restart_refused: bool,
    resume_fails: bool,
    /// PD never shows the restarted store's new start (a restart that did not take).
    stale_mark: bool,
    crash: Option<Crash>,
    // the journal and what ran
    journal: Vec<&'static str>,
    calls: Vec<RollCall>,
    restarts: u32,
    waits: u32,
}

impl Fake {
    fn new(target: MetaRollTarget) -> Self {
        Self {
            target,
            evicting: false,
            leaders: 3,
            pd_leader: true,
            local_up: true,
            other_down: false,
            leaders_stuck: false,
            never_ready: false,
            activation: Activation::Executed,
            restart_refused: false,
            resume_fails: false,
            stale_mark: false,
            crash: None,
            journal: Vec::new(),
            calls: Vec::new(),
            restarts: 0,
            waits: 0,
        }
    }

    fn phase(&self) -> RollPhase {
        match self.journal.last() {
            None => RollPhase::Planned,
            Some(&"activating") => RollPhase::Activating,
            Some(&"active") => RollPhase::Active,
            Some(_) => RollPhase::ActivationFailed,
        }
    }

    fn crash_at(&mut self, at: Crash) {
        if self.crash == Some(at) {
            self.crash = None;
            panic!("crash at {at:?}");
        }
    }
}

impl RollPorts for Fake {
    fn view(&mut self) -> Result<MetaQuorumView, String> {
        let up = self.local_up && !self.never_ready;
        Ok(MetaQuorumView {
            members: vec![
                MemberHealth {
                    local: true,
                    healthy: self.target == MetaRollTarget::Tikv || up,
                },
                MemberHealth {
                    local: false,
                    healthy: true,
                },
                MemberHealth {
                    local: false,
                    healthy: true,
                },
            ],
            stores: vec![
                StoreHealth {
                    local: true,
                    up: self.target == MetaRollTarget::Pd || up,
                },
                StoreHealth {
                    local: false,
                    up: !self.other_down,
                },
                StoreHealth {
                    local: false,
                    up: true,
                },
            ],
            max_replicas: 3,
            down_peer_regions: 0,
            miss_peer_regions: 0,
        })
    }

    fn call(&mut self, call: RollCall) -> Result<MemberState, String> {
        self.calls.push(call);
        match call {
            RollCall::Read => {}
            RollCall::Drain => {
                if self.target == MetaRollTarget::Tikv {
                    self.evicting = true;
                    if !self.leaders_stuck {
                        self.leaders = 0;
                    }
                } else {
                    self.pd_leader = false;
                }
            }
            RollCall::Resume => {
                if self.resume_fails {
                    return Err("the broker did not answer".into());
                }
                self.evicting = false;
            }
        }
        Ok(MemberState {
            evicting: self.evicting,
            leaders: self.leaders,
            pd_leader: self.pd_leader,
            // a store's start mark moves with each restart; a PD member has none
            start_mark: if self.target == MetaRollTarget::Tikv {
                format!("start-{}", if self.stale_mark { 0 } else { self.restarts })
            } else {
                String::new()
            },
        })
    }

    fn journal_boundary(&mut self) -> Result<(), String> {
        self.crash_at(Crash::BeforeBoundary);
        self.journal.push("activating");
        Ok(())
    }

    fn activate(&mut self) -> Activation {
        self.crash_at(Crash::InActivation);
        match &self.activation {
            Activation::Executed => self.journal.push("active"),
            Activation::Refused(_) => self.journal.push("failed"),
            Activation::Unknown(_) => {}
        }
        self.activation.clone()
    }

    fn restart(&mut self) -> Result<(), String> {
        if self.restart_refused {
            return Err("DEP_HELPER_REFUSED".into());
        }
        self.restarts += 1;
        self.local_up = true;
        Ok(())
    }

    fn wait(&mut self, _ms: u64) {
        self.waits += 1;
        if self.restarts > 0 {
            self.crash_at(Crash::AfterRestart);
        }
    }
}

const LIMITS: RollLimits = RollLimits {
    poll_ms: 1,
    drain_polls: 3,
    ready_polls: 3,
    resume_attempts: 2,
};

fn roll(f: &mut Fake) -> RollEnd {
    run(f.phase(), f.target, f, &LIMITS)
}

/// Runs the roll until it ends, resuming from the journalled phase after each crash; the number of crashes.
fn roll_through_crashes(f: &mut Fake) -> (RollEnd, u32) {
    let mut crashes = 0;
    loop {
        match catch_unwind(AssertUnwindSafe(|| roll(f))) {
            Ok(end) => return (end, crashes),
            Err(_) => crashes += 1,
        }
        assert!(crashes < 5, "the roll keeps crashing");
    }
}

#[test]
fn allow_a_store_roll_drains_activates_restarts_and_resumes() {
    let mut f = Fake::new(MetaRollTarget::Tikv);
    assert_eq!(roll(&mut f), RollEnd::Activated);
    assert_eq!(f.journal, ["activating", "active"]);
    assert_eq!(f.restarts, 1);
    assert!(!f.evicting, "the scheduler is removed");
    assert_eq!(f.calls.first(), Some(&RollCall::Drain));
    assert_eq!(f.calls.last(), Some(&RollCall::Resume));
}

#[test]
fn allow_a_pd_roll_moves_the_leadership_first() {
    let mut f = Fake::new(MetaRollTarget::Pd);
    assert_eq!(roll(&mut f), RollEnd::Activated);
    assert!(!f.pd_leader);
    assert_eq!(f.restarts, 1);
}

#[test]
fn deny_an_unsafe_gate_drains_journals_and_restarts_nothing() {
    let mut f = Fake::new(MetaRollTarget::Tikv);
    f.other_down = true;
    let end = roll(&mut f);
    assert!(
        matches!(
            &end,
            RollEnd::Failed {
                failure: RollFailure::QuorumUnsafe,
                ..
            }
        ),
        "{end:?}"
    );
    assert!(!f.calls.contains(&RollCall::Drain), "{:?}", f.calls);
    assert!(f.journal.is_empty());
    assert_eq!(f.restarts, 0);
}

#[test]
fn a_drain_that_does_not_finish_aborts_before_the_boundary_and_resumes() {
    let mut f = Fake::new(MetaRollTarget::Tikv);
    f.leaders_stuck = true;
    let end = roll(&mut f);
    assert!(
        matches!(
            &end,
            RollEnd::Failed {
                failure: RollFailure::NotReady,
                ..
            }
        ),
        "{end:?}"
    );
    assert!(f.journal.is_empty());
    assert_eq!(f.restarts, 0);
    assert!(!f.evicting);
}

#[test]
fn a_readiness_failure_fails_and_still_resumes() {
    let mut f = Fake::new(MetaRollTarget::Tikv);
    f.never_ready = true;
    let end = roll(&mut f);
    let RollEnd::Failed { failure, reason } = &end else {
        panic!("{end:?}")
    };
    assert_eq!(*failure, RollFailure::NotReady);
    assert!(reason.contains("not ready"), "{reason}");
    assert_eq!(f.restarts, 1);
    assert!(!f.evicting, "the scheduler is removed");
}

/// PD keeps a store `Up` until it misses a heartbeat, so `Up` right after a restart can be the old process: without a
/// new start mark the member is never ready, and the roll fails (still resuming) rather than claim the restart took.
#[test]
fn a_store_whose_start_mark_does_not_move_is_not_ready() {
    let mut f = Fake::new(MetaRollTarget::Tikv);
    f.stale_mark = true;
    let end = roll(&mut f);
    let RollEnd::Failed { failure, reason } = &end else {
        panic!("{end:?}")
    };
    assert_eq!(*failure, RollFailure::NotReady);
    assert!(reason.contains("started again"), "{reason}");
    assert!(!f.evicting);
}

#[test]
fn a_refused_activation_restarts_nothing_and_resumes() {
    let mut f = Fake::new(MetaRollTarget::Tikv);
    f.activation = Activation::Refused("DEP_ARTIFACT_DIGEST_MISMATCH".into());
    let end = roll(&mut f);
    assert!(
        matches!(
            &end,
            RollEnd::Failed {
                failure: RollFailure::HelperRefused,
                ..
            }
        ),
        "{end:?}"
    );
    assert_eq!(f.journal, ["activating", "failed"]);
    assert_eq!(f.restarts, 0);
    assert!(!f.evicting);
    // a resume from the journalled failure only resumes
    f.evicting = true;
    let again = roll(&mut f);
    assert!(matches!(again, RollEnd::Failed { .. }), "{again:?}");
    assert!(!f.evicting);
    assert_eq!(f.restarts, 0);
}

#[test]
fn a_refused_restart_fails_and_resumes() {
    let mut f = Fake::new(MetaRollTarget::Tikv);
    f.restart_refused = true;
    let end = roll(&mut f);
    assert!(
        matches!(
            &end,
            RollEnd::Failed {
                failure: RollFailure::HelperRefused,
                ..
            }
        ),
        "{end:?}"
    );
    assert!(!f.evicting);
}

#[test]
fn an_unknown_activation_is_unknown_and_keeps_the_drain() {
    let mut f = Fake::new(MetaRollTarget::Tikv);
    f.activation = Activation::Unknown("no helper result".into());
    assert!(matches!(roll(&mut f), RollEnd::Unknown(_)));
    assert!(
        f.evicting,
        "the next start settles the activation, then resumes"
    );
    // the next start: the activation is asked again under the same boundary and the roll finishes
    f.activation = Activation::Executed;
    assert_eq!(f.phase(), RollPhase::Activating);
    assert_eq!(roll(&mut f), RollEnd::Activated);
    assert!(!f.evicting);
    assert_eq!(f.restarts, 1);
}

#[test]
fn a_failed_resume_is_named_in_the_failure() {
    let mut f = Fake::new(MetaRollTarget::Tikv);
    f.leaders_stuck = true;
    f.resume_fails = true;
    let end = roll(&mut f);
    let RollEnd::Failed { reason, .. } = &end else {
        panic!("{end:?}")
    };
    assert!(reason.contains("scheduler was not removed"), "{reason}");
}

#[test]
fn a_crash_after_the_drain_resumes_from_the_gate_and_finishes() {
    let mut f = Fake::new(MetaRollTarget::Tikv);
    f.crash = Some(Crash::BeforeBoundary);
    let (end, crashes) = roll_through_crashes(&mut f);
    assert_eq!((end, crashes), (RollEnd::Activated, 1));
    // the drain ran twice (idempotent), the member restarted once
    assert_eq!(f.calls.iter().filter(|c| **c == RollCall::Drain).count(), 2);
    assert_eq!(f.restarts, 1);
    assert_eq!(f.journal, ["activating", "active"]);
    assert!(!f.evicting);
}

#[test]
fn a_crash_inside_the_activation_resumes_it_under_the_same_boundary() {
    let mut f = Fake::new(MetaRollTarget::Tikv);
    f.crash = Some(Crash::InActivation);
    let (end, crashes) = roll_through_crashes(&mut f);
    assert_eq!((end, crashes), (RollEnd::Activated, 1));
    // no second boundary, no second drain
    assert_eq!(f.journal, ["activating", "active"]);
    assert_eq!(f.calls.iter().filter(|c| **c == RollCall::Drain).count(), 1);
    assert!(!f.evicting);
}

#[test]
fn a_crash_after_the_restart_regates_restarts_and_resumes() {
    let mut f = Fake::new(MetaRollTarget::Tikv);
    f.crash = Some(Crash::AfterRestart);
    f.never_ready = true;
    // the first readiness read fails (never_ready), its wait crashes; the next start re-derives from PD
    let first = catch_unwind(AssertUnwindSafe(|| roll(&mut f)));
    assert!(first.is_err());
    assert_eq!(f.phase(), RollPhase::Active);
    f.never_ready = false;
    assert_eq!(roll(&mut f), RollEnd::Activated);
    assert_eq!(f.restarts, 2, "restarted again under the gate");
    assert!(!f.evicting);
    // and an unsafe cluster at that point fails cleanly, with the scheduler removed, and no further restart
    let mut g = Fake::new(MetaRollTarget::Tikv);
    g.journal = vec!["activating", "active"];
    g.evicting = true;
    g.other_down = true;
    let end = roll(&mut g);
    assert!(
        matches!(
            &end,
            RollEnd::Failed {
                failure: RollFailure::QuorumUnsafe,
                ..
            }
        ),
        "{end:?}"
    );
    assert_eq!(g.restarts, 0);
    assert!(!g.evicting);
}

#[test]
fn readiness_needs_the_member_up_and_a_whole_cluster() {
    let mut f = Fake::new(MetaRollTarget::Tikv);
    let v = f.view().unwrap();
    assert!(ready(MetaRollTarget::Tikv, &v).is_ok());
    let mut down = v.clone();
    down.miss_peer_regions = 1;
    assert!(ready(MetaRollTarget::Tikv, &down).is_err());
    let mut down = v.clone();
    down.stores[0].up = false;
    assert!(ready(MetaRollTarget::Tikv, &down).is_err());
    let mut down = v;
    down.members[1].healthy = false;
    down.members[2].healthy = false;
    assert!(ready(MetaRollTarget::Pd, &down).is_err());
}
