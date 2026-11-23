//! `GET /v1/system/observability/alerts` (`system.observability.alerts.list`, S4.22 S6; SEAM-17 §3.12 Observability
//! row; SEAM-18 §3.29 Alerts row, ruling Q7: in DEV-3 alerts are readable here only, with no delivery and no rule
//! configuration).
//!
//! The answer always lists the four built-in rules of `nv_stx_mgmt_api::observability::BUILTIN_ALERTS`:
//! - `AuditReserveLow` is evaluated at request time from the host journal's audit-share tier, which the journal
//!   computes with SEAM-18's one classifier (`nv_stx_telemetry::audit::reserve::tier_of`): firing at `warn` (free
//!   ≤ 25 %, the §3.9 row that names this alert) and below, `ok` at `normal`, and `not_evaluated` when the journal
//!   reports no tier (it is never guessed `ok`);
//! - `AuditExportLag` and `TelemetryCoverageIncomplete` are `not_evaluated`: R2 delivery and coverage reporting are later
//!   stages, and a later-stage feature never reads as a silent ok (SEAM-17 INV-MGT-34);
//! - `CoreUpgradeArtifactMissing` (q134, XO 22 November 2026: settled by the product, no operator step) is evaluated at
//!   request time from the host journal's core-upgrade records (`PackageHost::core_artifact_missing`): firing, naming
//!   the missing artifact's digest only, while the newest core upgrade settled `superseded_by_loaded` or an
//!   `activation_uncertain` or `failed_after_boundary` upgrade cannot be reverted; `ok` otherwise; `not_evaluated` with
//!   no packages store or a journal that cannot say.
//!
//! `since` is the first evaluation this agent process made in the current state, kept in memory ([`AlertClock`]), so
//! at the latest the agent's start; `null` while `not_evaluated`. Nothing is journalled, audited or delivered.

use std::sync::Mutex;

use nv_stx_auth::session::VerifiedSession;
use nv_stx_errors::err;
use nv_stx_mgmt_api::observability::{
    AUDIT_EXPORT_LAG, AUDIT_RESERVE_LOW, AlertState, AlertView, AlertsView,
    CORE_UPGRADE_ARTIFACT_MISSING, TELEMETRY_COVERAGE_INCOMPLETE,
};
use nv_stx_telemetry::audit::proto::ReserveTier;
use nv_stx_telemetry::audit::reserve::{
    MUTATION_FLOOR_FREE_PERCENT, RECOVERY_FLOOR_FREE_PERCENT, WARN_FREE_PERCENT,
};

use super::local::{ClaimHost, Refusal};
use super::session::Answer;

/// Why `AuditExportLag` is not evaluated.
pub(crate) const EXPORT_LAG_NOT_EVALUATED: &str = "not evaluated: R2 audit delivery with a durable cursor is not built on this node yet (planned)";
/// Why `TelemetryCoverageIncomplete` is not evaluated.
pub(crate) const COVERAGE_NOT_EVALUATED: &str =
    "not evaluated: telemetry coverage reporting is not built on this node yet (planned)";
/// Why `AuditReserveLow` is not evaluated when the journal reports no tier.
pub(crate) const RESERVE_UNKNOWN: &str =
    "not evaluated: the host journal reports no audit reserve tier";

/// `AuditReserveLow`'s state and detail for the audit share's `tier` (`None` when the journal cannot say). Firing at
/// `warn` and below (SEAM-18 §3.9: "`warn` ≤ 25 %: admit; alert `AuditReserveLow`"); an unknown or `Unspecified` tier
/// is `not_evaluated`, never `ok`.
pub(crate) fn audit_reserve_low(tier: Option<ReserveTier>) -> (AlertState, String) {
    let share = "host-journal audit share";
    match tier {
        Some(ReserveTier::Normal) => (
            AlertState::Ok,
            format!("{share} at tier normal (free > {WARN_FREE_PERCENT} %)"),
        ),
        Some(ReserveTier::Warn) => (
            AlertState::Firing,
            format!("{share} at tier warn (free <= {WARN_FREE_PERCENT} %)"),
        ),
        Some(ReserveTier::MutationFloor) => (
            AlertState::Firing,
            format!(
                "{share} at tier mutation-floor (free <= {MUTATION_FLOOR_FREE_PERCENT} %): audited mutations are \
                 refused with TEL_AUDIT_RESERVE_FULL"
            ),
        ),
        Some(ReserveTier::RecoveryFloor) => (
            AlertState::Firing,
            format!(
                "{share} at tier recovery-floor (free <= {RECOVERY_FLOOR_FREE_PERCENT} %): only recovery and relief \
                 actions are admitted"
            ),
        ),
        Some(ReserveTier::Unspecified) | None => {
            (AlertState::NotEvaluated, RESERVE_UNKNOWN.to_owned())
        }
    }
}

/// The in-memory start of each built-in alert's current state: `(state, session-clock ms)` per rule, in
/// `BUILTIN_ALERTS` order. A state change restarts its clock; a restart of the agent forgets them all.
#[derive(Debug, Default)]
pub(crate) struct AlertClock(Mutex<[Option<(AlertState, u64)>; 4]>);

/// Why `CoreUpgradeArtifactMissing` is not evaluated.
pub(crate) const CORE_ARTIFACT_UNKNOWN: &str =
    "not evaluated: the packages store is not open or its core-upgrade records cannot be read";

/// `CoreUpgradeArtifactMissing`'s state and detail from `PackageHost::core_artifact_missing` (`None`: no store).
pub(crate) fn core_artifact_missing(
    found: Option<Result<Option<String>, ()>>,
) -> (AlertState, String) {
    match found {
        Some(Ok(Some(detail))) => (AlertState::Firing, detail),
        Some(Ok(None)) => (
            AlertState::Ok,
            "no core upgrade waits on a missing core artifact".to_owned(),
        ),
        Some(Err(())) | None => (AlertState::NotEvaluated, CORE_ARTIFACT_UNKNOWN.to_owned()),
    }
}

impl AlertClock {
    /// The session-clock instant rule `i` entered `state` (the first evaluation that saw it), recording `now_ms` when
    /// the state is new; `None` for `not_evaluated`, which has no start.
    fn since(&self, i: usize, state: AlertState, now_ms: u64) -> Option<u64> {
        let mut slots = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let slot = slots.get_mut(i)?;
        let at = match *slot {
            Some((s, at)) if s == state => at,
            _ => now_ms,
        };
        *slot = Some((state, at));
        (state != AlertState::NotEvaluated).then_some(at)
    }
}

/// The built-in alerts for the audit share's `tier`, with `CoreUpgradeArtifactMissing` not evaluated, timed on `clock`
/// at session-clock `now_ms`; `wall` turns a session-clock instant into its display time.
///
/// # Errors
/// When a `since` cannot be rendered (a wall clock outside RFC 3339's range).
#[cfg(test)]
pub(crate) fn evaluate(
    tier: Option<ReserveTier>,
    clock: &AlertClock,
    now_ms: u64,
    wall: impl Fn(u64) -> Result<String, ()>,
) -> Result<AlertsView, ()> {
    evaluate_with(tier, core_artifact_missing(None), clock, now_ms, wall)
}

/// [`evaluate`] with `CoreUpgradeArtifactMissing`'s evaluated `(state, detail)`.
///
/// # Errors
/// When a `since` cannot be rendered (a wall clock outside RFC 3339's range).
pub(crate) fn evaluate_with(
    tier: Option<ReserveTier>,
    core: (AlertState, String),
    clock: &AlertClock,
    now_ms: u64,
    wall: impl Fn(u64) -> Result<String, ()>,
) -> Result<AlertsView, ()> {
    let (reserve, reserve_detail) = audit_reserve_low(tier);
    let rules = [
        (AUDIT_RESERVE_LOW, reserve, reserve_detail),
        // SEAM-17 INV-MGT-34: a later-stage rule is reported as not evaluated, never as ok
        (
            AUDIT_EXPORT_LAG,
            AlertState::NotEvaluated,
            EXPORT_LAG_NOT_EVALUATED.to_owned(),
        ),
        (
            TELEMETRY_COVERAGE_INCOMPLETE,
            AlertState::NotEvaluated,
            COVERAGE_NOT_EVALUATED.to_owned(),
        ),
        (CORE_UPGRADE_ARTIFACT_MISSING, core.0, core.1),
    ];
    let mut alerts = Vec::with_capacity(rules.len());
    for (i, (name, state, detail)) in rules.into_iter().enumerate() {
        let since = clock.since(i, state, now_ms).map(&wall).transpose()?;
        alerts.push(AlertView {
            name: name.to_owned(),
            state,
            since,
            detail,
        });
    }
    Ok(AlertsView { alerts })
}

/// `GET /v1/system/observability/alerts`: node.admin (the session is verified by the caller: 401 before this), no
/// query, then the four alerts.
pub(crate) fn list_route(target: &str, session: &VerifiedSession, host: &ClaimHost) -> Answer {
    // SEAM-14 INV-AUZ-13: the node's alerts are node.admin's, never the claim's restricted session
    if let Err(r) = host.require_node_admin(session) {
        return Answer::Refused(r);
    }
    if target.contains('?') {
        return Answer::Refused(Refusal::field(nv_stx_mgmt_api::audit::FIELD_QUERY));
    }
    // the tier the journal computes for its own admission (SEAM-18 §3.9, the one classifier), read only
    let (_, tier) = host.recovery.journal_state();
    // q134: read from the packages store's journal records (no lock held across the two reads)
    let core = core_artifact_missing(host.packages.as_ref().map(|p| p.core_artifact_missing()));
    let view = evaluate_with(tier, core, &host.alert_clock, host.now_ms(), |ms| {
        host.wall(ms).map(|w| w.as_str().to_owned())
    });
    match view.map(|v| serde_json::to_vec(&v)) {
        Ok(Ok(b)) => Answer::Json(200, b),
        _ => Answer::Refused(Refusal::problem(err::ERR_INTERNAL)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nv_stx_telemetry::audit::reserve::tier_of;

    fn wall(ms: u64) -> Result<String, ()> {
        Ok(format!("t{ms}"))
    }

    /// S4.22 S6 unit, with a fake reserve level (the share's used bytes against a 1000-byte budget, classified by the
    /// real SEAM-18 classifier): `AuditReserveLow` is `firing` at 25 % free and below, `ok` above it; the other two
    /// rules are `not_evaluated` at every level, never `ok`.
    #[test]
    fn audit_reserve_low_fires_below_the_threshold_and_the_others_are_not_evaluated() {
        let clock = AlertClock::default();
        for (used, want) in [
            (0, AlertState::Ok),
            (749, AlertState::Ok),     // 25.1 % free: above the warn threshold
            (750, AlertState::Firing), // 25 % free: warn
            (900, AlertState::Firing), // 10 % free: mutation-floor
            (980, AlertState::Firing), // 2 % free: recovery-floor
            (2_000, AlertState::Firing), // overfull
        ] {
            let v = evaluate(Some(tier_of(used, 1_000)), &clock, 5, wall).unwrap();
            let names: Vec<&str> = v.alerts.iter().map(|a| a.name.as_str()).collect();
            assert_eq!(
                names,
                nv_stx_mgmt_api::observability::BUILTIN_ALERTS,
                "used {used}"
            );
            assert_eq!(
                v.alerts[0].state, want,
                "used {used}: {}",
                v.alerts[0].detail
            );
            assert!(v.alerts[0].since.is_some(), "used {used}");
            for a in &v.alerts[1..] {
                assert_eq!(
                    a.state,
                    AlertState::NotEvaluated,
                    "{} at used {used}",
                    a.name
                );
                assert_eq!(a.since, None, "{}", a.name);
                assert!(a.detail.starts_with("not evaluated: "), "{}", a.detail);
            }
        }
        // the detail names the tier, and the floor's consequence
        assert!(
            audit_reserve_low(Some(ReserveTier::Warn))
                .1
                .contains("tier warn")
        );
        assert!(
            audit_reserve_low(Some(ReserveTier::MutationFloor))
                .1
                .contains("TEL_AUDIT_RESERVE_FULL")
        );
        // a journal that cannot say is not evaluated, never ok
        for t in [None, Some(ReserveTier::Unspecified)] {
            assert_eq!(
                audit_reserve_low(t),
                (AlertState::NotEvaluated, RESERVE_UNKNOWN.to_owned())
            );
            let v = evaluate(t, &AlertClock::default(), 5, wall).unwrap();
            assert!(v.alerts.iter().all(|a| a.state == AlertState::NotEvaluated));
            assert!(v.alerts.iter().all(|a| a.since.is_none()));
        }
    }

    /// `since` is the first evaluation in the current state: it holds while the state holds and restarts on a change.
    #[test]
    fn since_is_the_first_evaluation_in_the_current_state() {
        let clock = AlertClock::default();
        let at = |used: u64, now: u64| {
            let v = evaluate(Some(tier_of(used, 1_000)), &clock, now, wall).unwrap();
            (v.alerts[0].state, v.alerts[0].since.clone())
        };
        assert_eq!(at(0, 10), (AlertState::Ok, Some("t10".to_owned())));
        assert_eq!(at(100, 20), (AlertState::Ok, Some("t10".to_owned())));
        assert_eq!(at(800, 30), (AlertState::Firing, Some("t30".to_owned())));
        // warn to mutation-floor is still firing: the start holds
        assert_eq!(at(950, 40), (AlertState::Firing, Some("t30".to_owned())));
        assert_eq!(at(0, 50), (AlertState::Ok, Some("t50".to_owned())));
        // a wall clock that cannot be rendered is an error, never a missing since
        assert!(evaluate(Some(ReserveTier::Normal), &clock, 60, |_| Err(())).is_err());
    }
}
