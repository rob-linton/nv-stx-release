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
    // the cluster roll lease and the evidence of other rolls: this roll's lease, another roll's live lease, other
    // stores under the evict-leader scheduler
    lease_mine: bool,
    foreign_lease: bool,
    other_evicting: u64,
    // behaviour
    /// The drain is followed by PD's view turning unsafe (another store goes down).
    unsafe_after_drain: bool,
    /// The drain is followed by another roll's drain of another store (its evict-leader scheduler appears).
    other_roll_after_drain: bool,
    /// The drain is followed by another roll taking the lease (this roll's had expired).
    lease_taken_after_drain: bool,
    leaders_stuck: bool,
    never_ready: bool,
    activation: Activation,
    restart_refused: bool,
    resume_fails: bool,
    /// PD never shows the restarted store's new start (a restart that did not take).
    stale_mark: bool,
    /// After the restart, PD's view shows the store `Up` from its old registration until a read sees the new start
    /// mark, then not `Up` for this many views (no heartbeat since the new start yet).
    heartbeat_lag: u32,
    /// A read has seen the restarted store's new start mark.
    mark_seen: bool,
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
            lease_mine: false,
            foreign_lease: false,
            other_evicting: 0,
            unsafe_after_drain: false,
            other_roll_after_drain: false,
            lease_taken_after_drain: false,
            leaders_stuck: false,
            never_ready: false,
            activation: Activation::Executed,
            restart_refused: false,
            resume_fails: false,
            stale_mark: false,
            heartbeat_lag: 0,
            mark_seen: false,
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
        let mut up = self.local_up && !self.never_ready;
        if self.restarts > 0 && self.mark_seen && self.heartbeat_lag > 0 {
            self.heartbeat_lag -= 1;
            up = false;
        }
        Ok(MetaQuorumView {
            members: vec![
                MemberHealth {
                    local: true,
                    healthy: self.target == MetaRollTarget::Tikv || up,
                },
                MemberHealth {
                    local: false,
                    // another node down: its PD member too, so a PD roll is unsafe as well
                    healthy: !self.other_down,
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
            // PD's view carries no roll evidence; the gate adds the Hold's count
            other_rolls: 0,
        })
    }

    fn call(&mut self, call: RollCall) -> Result<MemberState, String> {
        self.calls.push(call);
        match call {
            RollCall::Read => self.mark_seen |= self.restarts > 0 && !self.stale_mark,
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
                // only this roll's scheduler and lease; another roll's evidence is never touched
                self.evicting = false;
                self.lease_mine = false;
            }
            RollCall::Hold => {
                if !self.foreign_lease {
                    self.lease_mine = true;
                }
            }
        }
        if call == RollCall::Drain {
            self.other_down |= self.unsafe_after_drain;
            if self.other_roll_after_drain {
                self.other_evicting = 1;
            }
            if self.lease_taken_after_drain {
                self.lease_mine = false;
                self.foreign_lease = true;
            }
        }
        let hold = call == RollCall::Hold;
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
            lease_held: hold && self.lease_mine,
            other_rolls: if hold {
                self.other_evicting + u64::from(self.foreign_lease)
            } else {
                0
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
    // the lease is taken before the drain, renewed before the restart and released by the resume
    assert_eq!(f.calls.first(), Some(&RollCall::Hold));
    assert_eq!(
        f.calls.iter().find(|c| **c != RollCall::Hold),
        Some(&RollCall::Drain)
    );
    assert_eq!(f.calls.iter().filter(|c| **c == RollCall::Hold).count(), 2);
    assert_eq!(f.calls.last(), Some(&RollCall::Resume));
    assert!(!f.lease_mine, "the lease is released");
}

/// DENY (OQ-D0-17 (B) slice 3, XO ruling (a) of 20 November 2026): readiness judges a view read after PD shows the
/// restarted store's new start, never one read before it (where the old registration still reads `Up`): the store
/// is not ready until it is `Up` since the new start (here 2 views later), so the roll waits and resumes only then.
#[test]
fn deny_readiness_from_a_view_read_before_the_new_start() {
    let mut f = Fake::new(MetaRollTarget::Tikv);
    f.heartbeat_lag = 2;
    assert_eq!(roll(&mut f), RollEnd::Activated);
    assert_eq!(
        f.heartbeat_lag, 0,
        "both lagging views were read and judged"
    );
    assert!(
        f.waits >= 2,
        "readiness waited for the store: {} waits",
        f.waits
    );
    // ALLOW half: a store that never reads Up since the new start within the polls is NotReady, its scheduler removed
    let mut f = Fake::new(MetaRollTarget::Tikv);
    f.heartbeat_lag = 10;
    assert!(matches!(
        roll(&mut f),
        RollEnd::Failed {
            failure: RollFailure::NotReady,
            ..
        }
    ));
    assert!(!f.evicting, "the scheduler is removed");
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

/// The roll ended `Failed` `QuorumUnsafe`; its reason.
fn quorum_unsafe(end: &RollEnd) -> &str {
    match end {
        RollEnd::Failed {
            failure: RollFailure::QuorumUnsafe,
            reason,
        } => reason,
        other => panic!("{other:?}"),
    }
}

/// DENY (pilot review HIGH-1): a roll resumed from `Activating` (the agent died inside the activation) whose PD view is
/// now unsafe finishes the activation but does not restart the member: the gate runs immediately before the restart on
/// the resume path too. The resume still removes the scheduler, and the reason says so.
#[test]
fn deny_a_resume_from_activating_with_an_unsafe_view_does_not_restart() {
    for target in [MetaRollTarget::Tikv, MetaRollTarget::Pd] {
        let mut f = Fake::new(target);
        f.journal = vec!["activating"];
        f.evicting = target == MetaRollTarget::Tikv;
        f.other_down = true;
        assert_eq!(f.phase(), RollPhase::Activating);
        let end = roll(&mut f);
        let reason = quorum_unsafe(&end);
        assert!(reason.contains("not restarted"), "{reason}");
        assert!(reason.contains("scheduler is removed"), "{reason}");
        assert_eq!(f.restarts, 0, "{target:?}: no restart without the gate");
        assert_eq!(f.journal, ["activating", "active"]);
        assert!(!f.evicting, "the scheduler is removed");
        assert_eq!(f.calls.last(), Some(&RollCall::Resume));
    }
}

/// DENY (pilot review HIGH-1): a planned roll whose gate passed before the drain, but whose PD view turns unsafe after
/// it (another store goes down while this one drains), is refused at the gate before the restart: no restart, the
/// scheduler removed, `QuorumUnsafe`.
#[test]
fn deny_a_planned_roll_whose_view_turns_unsafe_after_the_drain_does_not_restart() {
    let mut f = Fake::new(MetaRollTarget::Tikv);
    f.unsafe_after_drain = true;
    let end = roll(&mut f);
    quorum_unsafe(&end);
    assert!(f.calls.contains(&RollCall::Drain));
    assert_eq!(f.restarts, 0);
    assert!(!f.evicting);
    assert!(!f.lease_mine, "the lease is released");
}

/// DENY (pilot review HIGH-2): another roll holds the cluster's roll lease at this roll's start. Nothing is drained,
/// journalled or restarted; the resume runs (this roll's nothing to remove) and the other roll's lease is untouched.
#[test]
fn deny_another_rolls_lease_refuses_before_the_drain_and_is_untouched() {
    for target in [MetaRollTarget::Tikv, MetaRollTarget::Pd] {
        let mut f = Fake::new(target);
        f.foreign_lease = true;
        let end = roll(&mut f);
        let reason = quorum_unsafe(&end);
        assert!(reason.contains("roll lease"), "{reason}");
        assert!(!f.calls.contains(&RollCall::Drain), "{:?}", f.calls);
        assert!(f.journal.is_empty());
        assert_eq!(f.restarts, 0);
        assert!(f.foreign_lease, "the other roll's lease is untouched");
        assert!(!f.lease_mine);
    }
}

/// DENY (pilot review HIGH-2): another roll's evidence appears after this roll's drain (another store under PD's
/// evict-leader scheduler, or the lease taken over after this roll's expired): the gate before the restart refuses.
/// This roll's scheduler is removed and its lease released; the other roll's scheduler and lease are untouched.
#[test]
fn deny_another_rolls_evidence_after_the_drain_refuses_before_the_restart() {
    let mut f = Fake::new(MetaRollTarget::Tikv);
    f.other_roll_after_drain = true;
    let end = roll(&mut f);
    let reason = quorum_unsafe(&end);
    assert!(reason.contains("other roll"), "{reason}");
    assert_eq!(f.restarts, 0);
    assert!(!f.evicting, "this roll's scheduler is removed");
    assert!(!f.lease_mine, "this roll's lease is released");
    assert_eq!(
        f.other_evicting, 1,
        "the other roll's scheduler is untouched"
    );

    let mut g = Fake::new(MetaRollTarget::Pd);
    g.lease_taken_after_drain = true;
    let end = roll(&mut g);
    quorum_unsafe(&end);
    assert_eq!(g.restarts, 0);
    assert!(g.foreign_lease, "the other roll's lease is untouched");
}

/// ALLOW (pilot review HIGH-2): once the other roll has resumed (its scheduler removed, its lease released or expired),
/// the next roll takes the lease and finishes.
#[test]
fn allow_a_roll_after_the_other_roll_resumed() {
    let mut f = Fake::new(MetaRollTarget::Tikv);
    f.foreign_lease = true;
    quorum_unsafe(&roll(&mut f));
    f.foreign_lease = false;
    f.calls.clear();
    assert_eq!(roll(&mut f), RollEnd::Activated);
    assert_eq!(f.restarts, 1);
    assert!(!f.evicting && !f.lease_mine);
}
