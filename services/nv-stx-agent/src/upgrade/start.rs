//! The agent's core-upgrade start (WP-D1-03; SEAM-19 §3.18, §3.18.1; SEAM-17 §3.15): the plan's six checks, the
//! `0x8041 CoreUpgrade` record that names them, and, only for a plan whose every check passes, the core updater's
//! request (`upgrade::request`), whose `journal_seq` is that record's seq.
//!
//! - **Eligibility first.** The caller has already taken the staged record through `PackageHost::staged_record`
//!   (served, and eligible at the node's mode and epoch now: SEAM-19 INV-DEP-14) and checked it is a `core` artifact;
//!   the kept manifest is read again by the request writer.
//! - **A failing plan is journalled and queues nothing.** Its record is `failed_before_boundary` (SEAM-17 §3.15,
//!   `Planned` + `RecheckOrDrainFailed`) with the first failing check's code. A check with no source yet fails closed
//!   with `DEP_NOT_READY` (XO ruling (a), 8 November 2026), so the verb refuses honestly until each source exists.
//! - **`from_digest`.** The last `completed` record's `to_digest`, or all-zero when no upgrade has completed: SEAM-19
//!   owner ruling (a) of 8 November 2026, "bootstrap core, digest unknown". The all-zero digest never matches or
//!   satisfies a digest comparison ([`known`]).
//! - **One upgrade at a time.** A record whose latest state is not settled (anything but `completed`, `cancelled`,
//!   `failed_before_boundary` and `reverted_uncommitted`) refuses a new start; `activation_uncertain` and
//!   `failed_after_boundary` wait for an operator (SEAM-19 OD-DEP-03).

use std::collections::HashMap;
use std::num::NonZeroU64;

use nv_stx_config::upgrade_record::{
    self as rec, CheckResult, CoreUpgradeRecord, Drain, PlanCheckRecord, StateCode,
};
use nv_stx_errors::{ErrorCode, dep};
use nv_stx_journal::frame::Frame;

/// The bootstrap `from_digest` (SEAM-19 owner ruling (a), 8 November 2026): the loaded core's digest is unknown.
pub(crate) const BOOTSTRAP_FROM_DIGEST: [u8; 32] = [0; 32];

/// A digest that may be compared: `None` for the bootstrap sentinel, which never equals or satisfies anything.
pub(crate) fn known(d: &[u8; 32]) -> Option<&[u8; 32]> {
    (d != &BOOTSTRAP_FROM_DIGEST).then_some(d)
}

/// One check's outcome: pass with a detail, or fail with its `DEP_*` code and a detail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Check {
    Pass(String),
    Fail(ErrorCode, String),
}

impl Check {
    /// A check that has no source yet: fails closed.
    pub(crate) fn no_source(what: &str) -> Self {
        Check::Fail(
            dep::DEP_NOT_READY,
            format!("{what}: no source yet (WP-D1-03 task 1)"),
        )
    }
}

/// The facts the agent has no source for yet (WP-D1-03 task 1). The product's [`NoSources`] fails each one closed; a
/// test double supplies them.
pub(crate) trait PlanSources {
    /// `cpu_bsp_abi`: the staged core against the node's CPU, BSP and ABI.
    fn cpu_bsp_abi(&self) -> Check;
    /// `generations`: `(core_generation, config_generation)` from the journal, or the failing check.
    fn generations(&self) -> Result<(u64, NonZeroU64), Check>;
    /// `resources`: the install's space and memory.
    fn resources(&self) -> Check;
    /// `drain`: whether running services must drain first.
    fn drain(&self) -> Result<Drain, Check>;
}

/// The product's sources today: none, so every plan fails closed.
pub(crate) struct NoSources;

impl PlanSources for NoSources {
    fn cpu_bsp_abi(&self) -> Check {
        Check::no_source("cpu_bsp_abi")
    }
    fn generations(&self) -> Result<(u64, NonZeroU64), Check> {
        Err(Check::no_source("generations"))
    }
    fn resources(&self) -> Check {
        Check::no_source("resources")
    }
    fn drain(&self) -> Result<Drain, Check> {
        Err(Check::no_source("drain"))
    }
}

/// Why the journal's `0x8041` history refuses a new start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HistoryError {
    /// A record does not decode (the journal store would have gone read-only first).
    Damaged,
    /// An upgrade is not settled.
    InFlight,
}

fn settled(s: StateCode) -> bool {
    matches!(
        s,
        StateCode::Completed
            | StateCode::Cancelled
            | StateCode::FailedBeforeBoundary
            | StateCode::RevertedUncommitted
    )
}

/// The `from_digest` for a new plan, from the journal's `0x8041` records: the last `completed` record's `to_digest`,
/// else [`BOOTSTRAP_FROM_DIGEST`]; refused while any upgrade's latest record is not settled.
pub(crate) fn from_digest(frames: &[Frame]) -> Result<[u8; 32], HistoryError> {
    let mut latest: HashMap<[u8; 16], StateCode> = HashMap::new();
    let mut from = BOOTSTRAP_FROM_DIGEST;
    for f in frames.iter().filter(|f| f.record_type == rec::RECORD_TYPE) {
        let r = rec::decode(&f.payload, f.payload_version).map_err(|_| HistoryError::Damaged)?;
        latest.insert(*r.upgrade_id.as_bytes(), r.state);
        if r.state == StateCode::Completed {
            from = r.to_digest;
        }
    }
    if latest.values().any(|s| !settled(*s)) {
        return Err(HistoryError::InFlight);
    }
    Ok(from)
}

/// What the plan is for, besides the checks.
pub(crate) struct PlanTarget {
    pub(crate) upgrade_id: nv_stx_types::id::OperationId,
    pub(crate) to_digest: [u8; 32],
    pub(crate) from_digest: [u8; 32],
    pub(crate) epoch: NonZeroU64,
    /// `target_identity`: the staged record is this node's.
    pub(crate) target_identity: Check,
    /// `signature_policy`: the staged record is eligible at the node's mode and epoch now.
    pub(crate) signature_policy: Check,
}

fn record_check(c: &Check) -> PlanCheckRecord {
    let (result, detail) = match c {
        Check::Pass(d) => (CheckResult::Pass, d),
        Check::Fail(_, d) => (CheckResult::Fail, d),
    };
    let mut d = detail.clone();
    if d.len() > rec::DETAIL_MAX_BYTES {
        let mut end = rec::DETAIL_MAX_BYTES;
        while !d.is_char_boundary(end) {
            end -= 1;
        }
        d.truncate(end);
    }
    PlanCheckRecord {
        result,
        detail: (!d.is_empty()).then_some(d),
    }
}

/// The plan's `0x8041` record: `started` when every check passes, otherwise `failed_before_boundary` with the first
/// failing check's code (returned too, `None` for a started plan).
pub(crate) fn plan(t: &PlanTarget, s: &dyn PlanSources) -> (CoreUpgradeRecord, Option<ErrorCode>) {
    let (generations, gen_check) = match s.generations() {
        Ok(g) => (
            Some(g),
            Check::Pass(format!(
                "core_generation {}, config_generation {}",
                g.0, g.1
            )),
        ),
        Err(c) => (None, c),
    };
    let (drain, drain_check) = match s.drain() {
        Ok(d) => (
            d,
            Check::Pass("drain policy from the running services".to_owned()),
        ),
        Err(c) => (Drain::NotRequired, c),
    };
    let checks = [
        t.target_identity.clone(),
        s.cpu_bsp_abi(),
        gen_check,
        t.signature_policy.clone(),
        s.resources(),
        drain_check,
    ];
    let failure = checks.iter().find_map(|c| match c {
        Check::Fail(code, _) => Some(*code),
        Check::Pass(_) => None,
    });
    let (core_gen, config_gen) = generations.unwrap_or((0, NonZeroU64::MIN));
    let record = CoreUpgradeRecord {
        upgrade_id: t.upgrade_id,
        to_digest: t.to_digest,
        from_digest: t.from_digest,
        expected_core_generation: core_gen,
        expected_config_generation: config_gen,
        expected_development_epoch: t.epoch,
        state: if failure.is_some() {
            StateCode::FailedBeforeBoundary
        } else {
            StateCode::Started
        },
        dep_code: failure.map(|c| c.name().unwrap_or("DEP_NOT_READY").to_owned()),
        drain,
        checks: checks.each_ref().map(record_check),
        loaded_digest_after_restart: None,
    };
    (record, failure)
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)] // test module; SEAM-01 §3.11
    use super::*;

    pub(crate) struct AllPass;

    impl PlanSources for AllPass {
        fn cpu_bsp_abi(&self) -> Check {
            Check::Pass("test double".to_owned())
        }
        fn generations(&self) -> Result<(u64, NonZeroU64), Check> {
            Ok((3, NonZeroU64::new(7).unwrap()))
        }
        fn resources(&self) -> Check {
            Check::Pass("test double".to_owned())
        }
        fn drain(&self) -> Result<Drain, Check> {
            Ok(Drain::NotRequired)
        }
    }

    fn target() -> PlanTarget {
        PlanTarget {
            upgrade_id: "op_01h00000000000000000000002".parse().unwrap(),
            to_digest: [9; 32],
            from_digest: BOOTSTRAP_FROM_DIGEST,
            epoch: NonZeroU64::new(2).unwrap(),
            target_identity: Check::Pass("this node".to_owned()),
            signature_policy: Check::Pass("eligible".to_owned()),
        }
    }

    fn frame(seq: u64, r: &CoreUpgradeRecord) -> Frame {
        Frame {
            seq,
            record_type: rec::RECORD_TYPE,
            payload_version: rec::PAYLOAD_VERSION,
            payload: rec::encode(r).unwrap(),
            flags: 0,
        }
    }

    #[test]
    fn an_all_pass_plan_is_started_and_encodes() {
        let (r, failure) = plan(&target(), &AllPass);
        assert_eq!(failure, None);
        assert_eq!(r.state, StateCode::Started);
        assert_eq!(r.expected_core_generation, 3);
        assert!(r.checks.iter().all(|c| c.result == CheckResult::Pass));
        assert_eq!(rec::decode(&rec::encode(&r).unwrap(), 1).unwrap(), r);
    }

    #[test]
    fn the_product_sources_fail_every_plan_closed() {
        let (r, failure) = plan(&target(), &NoSources);
        assert_eq!(failure, Some(dep::DEP_NOT_READY));
        assert_eq!(r.state, StateCode::FailedBeforeBoundary);
        assert_eq!(r.dep_code.as_deref(), Some("DEP_NOT_READY"));
        // checks 2, 3, 5 and 6 have no source; 1 and 4 are the caller's
        let fails: Vec<usize> = (0..6)
            .filter(|i| r.checks[*i].result == CheckResult::Fail)
            .map(|i| i + 1)
            .collect();
        assert_eq!(fails, [2, 3, 5, 6]);
        assert_eq!(rec::decode(&rec::encode(&r).unwrap(), 1).unwrap(), r);
    }

    #[test]
    fn a_failing_caller_check_names_its_code() {
        let mut t = target();
        t.signature_policy =
            Check::Fail(dep::DEP_DEV_ONLY_ARTIFACT, "outside its epoch".to_owned());
        let (r, failure) = plan(&t, &AllPass);
        assert_eq!(failure, Some(dep::DEP_DEV_ONLY_ARTIFACT));
        assert_eq!(r.dep_code.as_deref(), Some("DEP_DEV_ONLY_ARTIFACT"));
        assert_eq!(r.state, StateCode::FailedBeforeBoundary);
    }

    #[test]
    fn from_digest_is_the_last_completed_upgrade_else_the_bootstrap_sentinel() {
        assert_eq!(from_digest(&[]), Ok(BOOTSTRAP_FROM_DIGEST));
        assert_eq!(known(&BOOTSTRAP_FROM_DIGEST), None);
        assert_eq!(known(&[9; 32]), Some(&[9; 32]));
        let (mut r, _) = plan(&target(), &AllPass);
        // a started upgrade is in flight
        assert_eq!(from_digest(&[frame(1, &r)]), Err(HistoryError::InFlight));
        let started = frame(1, &r);
        r.state = StateCode::Committing;
        r.loaded_digest_after_restart = Some([9; 32]);
        let committing = frame(2, &r);
        r.state = StateCode::Completed;
        let completed = frame(3, &r);
        assert_eq!(
            from_digest(&[started.clone(), committing.clone()]),
            Err(HistoryError::InFlight)
        );
        assert_eq!(from_digest(&[started, committing, completed]), Ok([9; 32]));
        let (failed, _) = plan(&target(), &NoSources);
        assert_eq!(from_digest(&[frame(4, &failed)]), Ok(BOOTSTRAP_FROM_DIGEST));
    }
}
