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
//! - **`from_digest`.** The core the last `completed` record installed (its `to_digest`) or the last
//!   `superseded_by_loaded` record settled on (its loaded digest, q134), whichever is later in the journal; all-zero
//!   when there is neither: SEAM-19 owner ruling (a) of 8 November 2026, "bootstrap core, digest unknown". The all-zero
//!   digest never matches or satisfies a digest comparison ([`known`]).
//! - **One upgrade at a time.** A record whose latest state is not settled (`StateCode::is_settled`, SEAM-19's one
//!   list) refuses a new start. `activation_uncertain` and `failed_after_boundary` are not settled: the agent settles
//!   them by itself (`upgrade::reconcile`, R8). q134 (XO 22 Nov): settled by the product, no operator step.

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

/// What one evaluation of the plan reads besides the node's own facts, taken fresh at every plan and every start
/// (never cached across them): the host journal's frames, read under the start path's journal lock, and the staged
/// core's kept manifest (`staged/<digest>.manifest.json`, checked against the artifact digest; `None` when it is
/// missing, unreadable or not a manifest, which fails the checks that read it).
pub(crate) struct PlanInputs<'a> {
    pub(crate) frames: &'a [Frame],
    pub(crate) manifest: Option<&'a nv_stx_package::ArtifactManifest>,
}

/// The node's facts the plan checks read (WP-D1-03 task 1). The product's are `upgrade::sources::CardSources`; a store
/// opened without them has [`NoSources`], which fails each check closed; a test double supplies them.
pub(crate) trait PlanSources {
    /// `target_identity`: the staged core's identity (SEAM-19 §3.15 steps 1-4); the product's is [`manifest_identity`].
    fn target_identity(&self, i: &PlanInputs<'_>) -> Check;
    /// `cpu_bsp_abi`: the staged core against the node's CPU, BSP and ABI.
    fn cpu_bsp_abi(&self, i: &PlanInputs<'_>) -> Check;
    /// `generations`: `(core_generation, config_generation)` from the journal, or the failing check. A config
    /// generation of 0 is "no desired config applied yet" (XO ruling on SEAM-17, 9 November 2026).
    fn generations(&self, i: &PlanInputs<'_>) -> Result<(u64, u64), Check>;
    /// `resources`: the install's space and memory.
    fn resources(&self, i: &PlanInputs<'_>) -> Check;
    /// `drain`: whether running services must drain first.
    fn drain(&self, i: &PlanInputs<'_>) -> Result<Drain, Check>;
}

/// The sources of a store opened without the card's (`PackageHost::open`): none, so every plan fails closed.
pub(crate) struct NoSources;

impl PlanSources for NoSources {
    fn target_identity(&self, _: &PlanInputs<'_>) -> Check {
        Check::no_source("target_identity")
    }
    fn cpu_bsp_abi(&self, _: &PlanInputs<'_>) -> Check {
        Check::no_source("cpu_bsp_abi")
    }
    fn generations(&self, _: &PlanInputs<'_>) -> Result<(u64, u64), Check> {
        Err(Check::no_source("generations"))
    }
    fn resources(&self, _: &PlanInputs<'_>) -> Check {
        Check::no_source("resources")
    }
    fn drain(&self, _: &PlanInputs<'_>) -> Result<Drain, Check> {
        Err(Check::no_source("drain"))
    }
}

/// S2.3 task 5: `target_identity` from the staged core's kept manifest (read and checked against the artifact digest
/// at every plan and start): it must be readable and name a core.
pub(crate) fn manifest_identity(i: &PlanInputs<'_>) -> Check {
    match i.manifest {
        None => Check::Fail(
            dep::DEP_NOT_READY,
            "target_identity: the staged core's kept manifest cannot be read".to_owned(),
        ),
        Some(m) if m.artifact_kind != nv_stx_types::ArtifactKind::Core => Check::Fail(
            dep::DEP_TARGET_MISMATCH,
            format!(
                "target_identity: the staged manifest is a {:?} artifact, not a core",
                m.artifact_kind
            ),
        ),
        Some(m) => Check::Pass(format!(
            "staged core {} {}, its kept manifest digest-checked",
            m.name, m.version
        )),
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

/// The core a settled record leaves running: a `completed` record's `to_digest`, a `superseded_by_loaded` record's
/// loaded digest (q134); `None` for every other record.
pub(crate) fn installed_by(r: &CoreUpgradeRecord) -> Option<[u8; 32]> {
    match r.state {
        StateCode::Completed => Some(r.to_digest),
        StateCode::SupersededByLoaded => r.loaded_digest_after_restart,
        _ => None,
    }
}

/// The `from_digest` for a new plan, from the journal's `0x8041` records: the core the last `completed` or
/// `superseded_by_loaded` record left running ([`installed_by`]), else [`BOOTSTRAP_FROM_DIGEST`]; refused while any
/// upgrade's latest record is not settled (`StateCode::is_settled`). A `planned` upgrade (the
/// `POST S/upgrades` route's, WP-D1-03 T6a) has no effect yet and blocks nothing, and `starting`, the planned upgrade
/// being started, is not counted against itself.
pub(crate) fn from_digest(
    frames: &[Frame],
    starting: Option<&nv_stx_types::id::OperationId>,
) -> Result<[u8; 32], HistoryError> {
    let mut latest: HashMap<[u8; 16], StateCode> = HashMap::new();
    let mut from = BOOTSTRAP_FROM_DIGEST;
    for f in frames.iter().filter(|f| f.record_type == rec::RECORD_TYPE) {
        let r = rec::decode(&f.payload, f.payload_version).map_err(|_| HistoryError::Damaged)?;
        latest.insert(*r.upgrade_id.as_bytes(), r.state);
        if let Some(d) = installed_by(&r) {
            from = d;
        }
    }
    if latest.iter().any(|(id, s)| {
        !s.is_settled() && *s != StateCode::Planned && Some(id) != starting.map(|o| o.as_bytes())
    }) {
        return Err(HistoryError::InFlight);
    }
    Ok(from)
}

/// The journal `core_generation` (SEAM-19 §3.18: +1 per committed core upgrade): the last `completed` or
/// `superseded_by_loaded` record's `expected_core_generation` + 1, else 0 (the bootstrap core). A supersede counts as a
/// core change like a completion (q134), and the value never falls: a record settled after a later-planned one (the
/// self-revert's own record completes before the upgrade it reverts settles) keeps the larger. `None` when a record
/// does not decode.
pub(crate) fn core_generation(frames: &[Frame]) -> Option<u64> {
    let mut g = 0u64;
    for f in frames.iter().filter(|f| f.record_type == rec::RECORD_TYPE) {
        let r = rec::decode(&f.payload, f.payload_version).ok()?;
        if installed_by(&r).is_some() {
            g = g.max(r.expected_core_generation.saturating_add(1));
        }
    }
    Some(g)
}

/// A planned upgrade's own values (`POST S/upgrades`, WP-D1-03 T6a): the start keeps its ID, expected generations and
/// drain policy instead of drawing new ones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Planned {
    pub(crate) upgrade_id: nv_stx_types::id::OperationId,
    pub(crate) expected_core_generation: u64,
    /// 0: no config applied yet.
    pub(crate) expected_config_generation: u64,
    pub(crate) expected_development_epoch: NonZeroU64,
    pub(crate) drain: Drain,
}

impl Planned {
    /// The values of a `planned` record.
    pub(crate) fn of(r: &CoreUpgradeRecord) -> Self {
        Self {
            upgrade_id: r.upgrade_id,
            expected_core_generation: r.expected_core_generation,
            expected_config_generation: r.expected_config_generation,
            expected_development_epoch: r.expected_development_epoch,
            drain: r.drain,
        }
    }
}

/// The latest `0x8041` record of `id` in `frames`; `Err(())` when a record of it does not decode.
pub(crate) fn latest(
    frames: &[Frame],
    id: &nv_stx_types::id::OperationId,
) -> Result<Option<(u64, CoreUpgradeRecord, u64)>, ()> {
    let mut out = None;
    let mut revision = 0u64;
    for f in frames.iter().filter(|f| f.record_type == rec::RECORD_TYPE) {
        let r = rec::decode(&f.payload, f.payload_version).map_err(|_| ())?;
        if r.upgrade_id == *id {
            revision = revision.saturating_add(1);
            out = Some((f.seq, r, revision));
        }
    }
    Ok(out)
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
    /// The planned upgrade being started (`POST S/upgrades/{id}/start`), or `None` for a plan of its own (the local
    /// `core update` verb, and `POST S/upgrades` itself).
    pub(crate) planned: Option<Planned>,
    /// The record's state when every check passes: `Started` for a start, `Planned` for `POST S/upgrades`.
    pub(crate) pass_state: StateCode,
}

/// `planned`'s expected generations against the node's now (`sources`), the `revision_conflict` rule of SEAM-17
/// §3.15 (`ERR_REVISION_CONFLICT`); a source that cannot say is its own failing check's code. The development epoch
/// is the caller's (it holds the mode).
pub(crate) fn generations_match(
    expected_core: u64,
    expected_config: u64,
    s: &dyn PlanSources,
    i: &PlanInputs<'_>,
) -> Result<(), ErrorCode> {
    match s.generations(i) {
        Ok((core, config)) if core == expected_core && config == expected_config => Ok(()),
        Ok(_) => Err(nv_stx_errors::err::ERR_REVISION_CONFLICT),
        Err(Check::Fail(c, _)) => Err(c),
        Err(Check::Pass(_)) => Err(nv_stx_errors::err::ERR_INTERNAL),
    }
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
pub(crate) fn plan(
    t: &PlanTarget,
    s: &dyn PlanSources,
    i: &PlanInputs<'_>,
) -> (CoreUpgradeRecord, Option<ErrorCode>) {
    let (generations, gen_check) = match s.generations(i) {
        Ok(g) => (
            Some(g),
            Check::Pass(format!(
                "core_generation {}, config_generation {}",
                g.0, g.1
            )),
        ),
        Err(c) => (None, c),
    };
    let (drain, drain_check) = match s.drain(i) {
        Ok(d) => (
            d,
            Check::Pass("drain policy from the running services".to_owned()),
        ),
        Err(c) => (Drain::NotRequired, c),
    };
    let checks = [
        t.target_identity.clone(),
        s.cpu_bsp_abi(i),
        gen_check,
        t.signature_policy.clone(),
        s.resources(i),
        drain_check,
    ];
    let failure = checks.iter().find_map(|c| match c {
        Check::Fail(code, _) => Some(*code),
        Check::Pass(_) => None,
    });
    // a planned upgrade keeps the values its plan was made for (the caller has compared them with the node's)
    let (core_gen, config_gen, drain) = match &t.planned {
        Some(p) => (
            p.expected_core_generation,
            p.expected_config_generation,
            p.drain,
        ),
        None => {
            let (core, config) = generations.unwrap_or((0, 1));
            (core, config, drain)
        }
    };
    let record = CoreUpgradeRecord {
        upgrade_id: t.upgrade_id,
        to_digest: t.to_digest,
        from_digest: t.from_digest,
        expected_core_generation: core_gen,
        expected_config_generation: config_gen,
        expected_development_epoch: t.epoch,
        state: match failure {
            Some(_) => StateCode::FailedBeforeBoundary,
            None => t.pass_state,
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
        fn target_identity(&self, _: &PlanInputs<'_>) -> Check {
            Check::Pass("test double".to_owned())
        }
        fn cpu_bsp_abi(&self, _: &PlanInputs<'_>) -> Check {
            Check::Pass("test double".to_owned())
        }
        fn generations(&self, _: &PlanInputs<'_>) -> Result<(u64, u64), Check> {
            Ok((3, 7))
        }
        fn resources(&self, _: &PlanInputs<'_>) -> Check {
            Check::Pass("test double".to_owned())
        }
        fn drain(&self, _: &PlanInputs<'_>) -> Result<Drain, Check> {
            Ok(Drain::NotRequired)
        }
    }

    /// S2.3 task 5: `target_identity` from the kept manifest. DENY: none readable is `DEP_NOT_READY`; a non-core
    /// manifest is `DEP_TARGET_MISMATCH`. ALLOW: a core manifest passes, naming it.
    #[test]
    fn target_identity_reads_the_kept_manifest() {
        let bytes = crate::upgrade::sources::tests::core_manifest(
            "aarch64-unknown-linux-gnu",
            &"ab".repeat(32),
            1,
        );
        let mut m: nv_stx_package::ArtifactManifest = serde_json::from_slice(&bytes).unwrap();
        let with = |m: Option<&nv_stx_package::ArtifactManifest>| {
            manifest_identity(&PlanInputs {
                frames: &[],
                manifest: m,
            })
        };
        assert!(matches!(with(None), Check::Fail(c, _) if c == dep::DEP_NOT_READY));
        match with(Some(&m)) {
            Check::Pass(d) => assert!(d.contains("kept manifest digest-checked"), "{d}"),
            Check::Fail(c, d) => panic!("a core manifest must pass: {c:?} {d}"),
        }
        m.artifact_kind = nv_stx_types::ArtifactKind::Plugin;
        assert!(matches!(with(Some(&m)), Check::Fail(c, _) if c == dep::DEP_TARGET_MISMATCH));
    }

    /// No frames and no manifest: what a test double ignores.
    pub(crate) fn none() -> PlanInputs<'static> {
        PlanInputs {
            frames: &[],
            manifest: None,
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
            planned: None,
            pass_state: StateCode::Started,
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
        let (r, failure) = plan(&target(), &AllPass, &none());
        assert_eq!(failure, None);
        assert_eq!(r.state, StateCode::Started);
        assert_eq!(r.expected_core_generation, 3);
        assert!(r.checks.iter().all(|c| c.result == CheckResult::Pass));
        assert_eq!(rec::decode(&rec::encode(&r).unwrap(), 1).unwrap(), r);
    }

    /// WP-D1-03 task 1 (was `the_product_sources_fail_every_plan_closed`, over `NoSources`): the product's sources
    /// (`CardSources`) still fail every source's closed case. Unprobed platform facts, no kept manifest, a state
    /// filesystem `statvfs` cannot read, an undecodable `0x8041` frame and a role slice systemd cannot report fail checks
    /// 2, 3, 5 and 6; checks 1 and 4 are the caller's. The store without the card's sources (`NoSources`) fails the
    /// same four.
    #[test]
    fn the_product_sources_fail_every_plan_closed() {
        use crate::upgrade::sources::tests::{Systemd, card_sources};
        let d = crate::devmode::tests::tmp("plan-closed");
        let mut unprobed = crate::upgrade::sources::tests::card_facts();
        unprobed.kernel = String::new();
        let s = card_sources(
            unprobed,
            d.0.join("staged"),
            d.0.join("no-such-state-fs"),
            Systemd::Fails,
        );
        let mut bad = frame(1, &plan(&target(), &AllPass, &none()).0);
        bad.payload = vec![0xff];
        let frames = [bad];
        let i = PlanInputs {
            frames: &frames,
            manifest: None,
        };
        for (r, failure) in [
            plan(&target(), &s, &i),
            plan(&target(), &NoSources, &none()),
        ] {
            assert!(failure.is_some());
            assert_eq!(r.state, StateCode::FailedBeforeBoundary);
            let fails: Vec<usize> = (0..6)
                .filter(|i| r.checks[*i].result == CheckResult::Fail)
                .map(|i| i + 1)
                .collect();
            assert_eq!(fails, [2, 3, 5, 6]);
            assert_eq!(rec::decode(&rec::encode(&r).unwrap(), 1).unwrap(), r);
        }
    }

    #[test]
    fn a_failing_caller_check_names_its_code() {
        let mut t = target();
        t.signature_policy =
            Check::Fail(dep::DEP_DEV_ONLY_ARTIFACT, "outside its epoch".to_owned());
        let (r, failure) = plan(&t, &AllPass, &none());
        assert_eq!(failure, Some(dep::DEP_DEV_ONLY_ARTIFACT));
        assert_eq!(r.dep_code.as_deref(), Some("DEP_DEV_ONLY_ARTIFACT"));
        assert_eq!(r.state, StateCode::FailedBeforeBoundary);
    }

    #[test]
    fn from_digest_is_the_last_completed_upgrade_else_the_bootstrap_sentinel() {
        assert_eq!(from_digest(&[], None), Ok(BOOTSTRAP_FROM_DIGEST));
        assert_eq!(core_generation(&[]), Some(0));
        assert_eq!(known(&BOOTSTRAP_FROM_DIGEST), None);
        assert_eq!(known(&[9; 32]), Some(&[9; 32]));
        let (mut r, _) = plan(&target(), &AllPass, &none());
        // a started upgrade is in flight
        assert_eq!(
            from_digest(&[frame(1, &r)], None),
            Err(HistoryError::InFlight)
        );
        let started = frame(1, &r);
        r.state = StateCode::Committing;
        r.loaded_digest_after_restart = Some([9; 32]);
        let committing = frame(2, &r);
        r.state = StateCode::Completed;
        let completed = frame(3, &r);
        assert_eq!(
            from_digest(&[started.clone(), committing.clone()], None),
            Err(HistoryError::InFlight)
        );
        assert_eq!(
            from_digest(
                &[started.clone(), committing.clone(), completed.clone()],
                None
            ),
            Ok([9; 32])
        );
        // a completed upgrade is core generation + 1 (SEAM-19 §3.18)
        assert_eq!(core_generation(&[started, committing, completed]), Some(4));
        let (failed, _) = plan(&target(), &NoSources, &none());
        assert_eq!(
            from_digest(&[frame(4, &failed)], None),
            Ok(BOOTSTRAP_FROM_DIGEST)
        );
    }

    /// WP-D1-03 T6a: a `planned` upgrade has no effect and blocks no other plan or start, and the planned upgrade being
    /// started is not in flight against itself. DENY: a started one still blocks, the one being started included once
    /// it is no longer `planned` by another ID.
    #[test]
    fn a_planned_upgrade_blocks_nothing_and_never_itself() {
        let mut t = target();
        t.pass_state = StateCode::Planned;
        let (planned, failure) = plan(&t, &AllPass, &none());
        assert_eq!((planned.state, failure), (StateCode::Planned, None));
        assert_eq!(
            rec::decode(&rec::encode(&planned).unwrap(), 1).unwrap(),
            planned
        );
        let p = frame(1, &planned);
        // ALLOW: another plan or start, and the start of this one
        assert_eq!(
            from_digest(std::slice::from_ref(&p), None),
            Ok(BOOTSTRAP_FROM_DIGEST)
        );
        assert_eq!(
            from_digest(std::slice::from_ref(&p), Some(&planned.upgrade_id)),
            Ok(BOOTSTRAP_FROM_DIGEST)
        );
        // DENY: a started other upgrade is in flight for this one's start
        let mut other = planned.clone();
        other.upgrade_id = "op_01h00000000000000000000003".parse().unwrap();
        other.state = StateCode::Started;
        assert_eq!(
            from_digest(&[p, frame(2, &other)], Some(&planned.upgrade_id)),
            Err(HistoryError::InFlight)
        );
    }

    /// A planned upgrade keeps its own expected values and drain; `generations_match` is the `revision_conflict` rule.
    #[test]
    fn a_planned_start_keeps_the_plans_values_and_compares_generations() {
        let mut t = target();
        t.planned = Some(Planned {
            upgrade_id: t.upgrade_id,
            expected_core_generation: 3,
            expected_config_generation: 0,
            expected_development_epoch: t.epoch,
            drain: Drain::Required {
                deadline_s: std::num::NonZeroU32::new(30).unwrap(),
            },
        });
        let (r, failure) = plan(&t, &AllPass, &none());
        assert_eq!(failure, None);
        assert_eq!(
            (r.expected_core_generation, r.expected_config_generation),
            (3, 0)
        );
        assert!(matches!(r.drain, Drain::Required { .. }));
        assert_eq!(rec::decode(&rec::encode(&r).unwrap(), 1).unwrap(), r);
        // ALLOW: the node's (3, 7) for (3, 7); DENY: any other pair, and no source
        assert_eq!(generations_match(3, 7, &AllPass, &none()), Ok(()));
        for (core, config) in [(3, 0), (3, 8), (2, 7), (4, 7)] {
            assert_eq!(
                generations_match(core, config, &AllPass, &none()),
                Err(nv_stx_errors::err::ERR_REVISION_CONFLICT),
                "{core} {config}"
            );
        }
        assert_eq!(
            generations_match(3, 7, &NoSources, &none()),
            Err(dep::DEP_NOT_READY)
        );
    }
}
