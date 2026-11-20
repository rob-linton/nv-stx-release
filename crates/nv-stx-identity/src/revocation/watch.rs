//! The feed watch (WP-D3-17 L2b, S4.17; operator ruling q122 "most bullet proof, most resilient, least operator manual
//! intervention", XO-approved design): what a consumer does with its [`super::client::FeedClient`] beyond HELLO.
//!
//! * **Stale alerts, it never refuses** (SEAM-13 INV-ID-10 as changed by L2b). A feed older than
//!   `identity.feed.max_staleness_s`, or never applied since this process started, is an alert: [`Alarm`] WARNs once on
//!   each crossing into stale and once out of it, plus a reminder every [`REMINDER_EVERY`] while it stays stale, never per
//!   request; the consumer shows [`FEED_STALE_ADVISORY`] as a readiness advisory (never a reason: the SEAM-19 key
//!   owner's condition (a)); the gauge [`FEED_AGE_METRIC`] reads the
//!   time since the last apply. Admissions keep being judged on their own `not_after` and on every entry already applied
//!   (entries are never removed), so a stale feed never stops the cluster and never lifts a revocation.
//! * **Revoked refuses within seconds** on an established session: [`RevocationCheck`] holds the peer's verified decision
//!   and answers per Dispatch with one atomic load while the applied set has not grown; when it grew, the decision is
//!   re-read against the set once (no signature check, SEAM-13 INV-ID-31).
//! * **Lifetime check** (the SEAM-19 key owner's condition 3, run time): [`staleness_below_lifetime`] on every decision
//!   load or refresh; a decision whose issued lifetime is not above the alert threshold is WARNed about and shown as
//!   the advisory [`STALENESS_NOT_BELOW_LIFETIME_ADVISORY`].

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use nv_stx_config::readiness::AdvisoryCode;

use super::client::FeedClient;
use crate::decision::AdmissionDecision;

/// The advisory of a consumer whose feed is stale or not yet applied: readiness's `data.advisories`, never a reason
/// (the SEAM-19 key owner's condition (a): a reason means "not ready").
pub const FEED_STALE_ADVISORY: AdvisoryCode = AdvisoryCode::RevocationFeedStale;
/// The advisory of a consumer holding a decision whose issued lifetime (`not_after - issued_at`) is not above
/// `identity.feed.max_staleness_s` (the SEAM-19 key owner's condition 3).
pub const STALENESS_NOT_BELOW_LIFETIME_ADVISORY: AdvisoryCode =
    AdvisoryCode::RevocationFeedStalenessNotBelowAdmissionLifetime;
/// [`FEED_STALE_ADVISORY`]'s wire name, as the WARN's `advisory` field carries it.
pub const FEED_STALE_REASON: &str = FEED_STALE_ADVISORY.as_str();
/// [`STALENESS_NOT_BELOW_LIFETIME_ADVISORY`]'s wire name.
pub const STALENESS_NOT_BELOW_LIFETIME_REASON: &str =
    STALENESS_NOT_BELOW_LIFETIME_ADVISORY.as_str();
/// The SEAM-18 gauge (`schemas/telemetry/metrics.v1.toml`, nv-stx3's row approval of 14 November 2026): seconds since
/// the last applied voter-signed snapshot or watch message on the process's monotonic clock; absent until the first.
pub const FEED_AGE_METRIC: &str = "nvstx_id_revocation_feed_age_seconds";
/// How often a stale feed's WARN is repeated while it stays stale.
pub const REMINDER_EVERY: Duration = Duration::from_secs(60);
/// How often the client's watch thread looks at the feed.
///
/// Also the budget SEAM-13 CT-ID-12 holds a live lb⇄storage session to: once an applied entry revokes the session's
/// peer decision, the session is closed (GOAWAY `REVOKED`, then SESSION_ERROR `FAILED` `ID_ADMISSION_REVOKED`) within
/// this long. SEAM-13 §3.16 rule 2 closes such a session "after the drain budget", and SEAM-08 §3.6 rule 11 (0.15) makes
/// `REVOKED`'s drain budget 0; neither seam names how soon the entry must be noticed, so the feed watch's own tick is that
/// bound. Each consumer's session loop looks at least this often (nv-stx-lb's session tick, nv-stx-storage's receive
/// slice), checked at compile time where the loop is.
pub const WATCH_TICK: Duration = Duration::from_secs(1);

/// What the client records on every apply, read without the view's lock.
#[derive(Debug, Default)]
pub(crate) struct Health {
    /// The number of entries applied (entries are only ever added, so it only grows).
    revision: AtomicU64,
    /// When the last snapshot or watch message applied (monotonic), and the generation it left.
    applied: Mutex<Option<(Instant, u64)>>,
}

impl Health {
    /// Records the view's entry count; called with the view's lock held, after the entries were added, so a reader that
    /// sees the new count also sees the entries.
    pub(crate) fn entries(&self, n: usize) {
        self.revision
            .store(u64::try_from(n).unwrap_or(u64::MAX), Ordering::Release);
    }

    /// Records an applied snapshot or watch message that left `generation`.
    pub(crate) fn applied(&self, generation: u64) {
        *self.applied.lock().unwrap_or_else(PoisonError::into_inner) =
            Some((Instant::now(), generation));
    }

    pub(crate) fn revision(&self) -> u64 {
        self.revision.load(Ordering::Acquire)
    }

    pub(crate) fn last_applied(&self) -> Option<(Instant, u64)> {
        *self.applied.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One step of [`Alarm`]: what to log now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlarmEvent {
    /// The feed became stale (or a fresh start found it never applied).
    Stale,
    /// Still stale, [`REMINDER_EVERY`] after the last WARN.
    StillStale,
    /// The feed is fresh again.
    Fresh,
}

/// The stale alert's state: one WARN per crossing, a reminder every [`REMINDER_EVERY`] while stale.
#[derive(Debug, Default)]
pub struct Alarm {
    /// While stale: when the last WARN was logged.
    stale_since_warn: Option<Instant>,
}

impl Alarm {
    /// The event for an observation `stale` at `now`, if any.
    pub fn step(&mut self, stale: bool, now: Instant) -> Option<AlarmEvent> {
        match (self.stale_since_warn, stale) {
            (None, true) => {
                self.stale_since_warn = Some(now);
                Some(AlarmEvent::Stale)
            }
            (Some(last), true) if now.saturating_duration_since(last) >= REMINDER_EVERY => {
                self.stale_since_warn = Some(now);
                Some(AlarmEvent::StillStale)
            }
            (Some(_), false) => {
                self.stale_since_warn = None;
                Some(AlarmEvent::Fresh)
            }
            _ => None,
        }
    }
}

/// Logs `event` (SEAM-18 condition 5: `age_s`, `max_staleness_s`, `last_applied_seq`; no principal, no tenant).
pub(crate) fn log(event: AlarmEvent, age_s: Option<u64>, max_staleness_s: u64, seq: Option<u64>) {
    let what = match event {
        AlarmEvent::Stale => {
            "revocation feed stale: admissions keep serving on their own not_after and every revocation already \
             applied; alert raised"
        }
        AlarmEvent::StillStale => "revocation feed still stale; alert raised",
        AlarmEvent::Fresh => "revocation feed fresh again; alert cleared",
    };
    match (age_s, seq) {
        (Some(age_s), Some(last_applied_seq)) => tracing::warn!(
            age_s,
            max_staleness_s,
            last_applied_seq,
            nvstx_id_revocation_feed_age_seconds = age_s,
            advisory = FEED_STALE_REASON,
            "{what}"
        ),
        // SEAM-13 INV-ID-10: (the SEAM-18 row's condition 3) never applied shows as the advisory only, never a fake age
        _ => tracing::warn!(
            max_staleness_s,
            never_applied = true,
            advisory = FEED_STALE_REASON,
            "{what} (no snapshot applied since this process started)"
        ),
    }
}

/// A peer's verified decision, held for the per-Dispatch revocation check of an established session.
#[derive(Debug)]
pub struct RevocationCheck {
    decision: AdmissionDecision,
    /// The feed revision at which the decision was last found clear; `u64::MAX` before the first look.
    clear_at: AtomicU64,
    /// Latched: once revoked, always revoked (entries are never removed).
    revoked: AtomicBool,
}

impl RevocationCheck {
    /// The check of `decision` (the one verified at HELLO).
    pub fn new(decision: AdmissionDecision) -> Self {
        Self {
            decision,
            clear_at: AtomicU64::new(u64::MAX),
            revoked: AtomicBool::new(false),
        }
    }

    /// The decision this check holds (the one verified at HELLO): for a log line naming the revoked peer (its node,
    /// admission and generation; never its bytes).
    pub fn decision(&self) -> &AdmissionDecision {
        &self.decision
    }

    /// Whether an entry `feed` applied revokes the decision: one atomic load while the applied set has not grown since
    /// the last look; otherwise one pass over the set (no signature check).
    pub fn revoked(&self, feed: &FeedClient) -> bool {
        if self.revoked.load(Ordering::Acquire) {
            return true;
        }
        let rev = feed.revision();
        // SEAM-13 INV-ID-31: O(1) per request, no I/O and no signature check
        if self.clear_at.load(Ordering::Acquire) == rev {
            return false;
        }
        // SEAM-13 INV-ID-11: an applied entry covering the peer's node, lineage, admission or service generation
        if feed.with_view(|v| v.revokes(&self.decision)) {
            self.revoked.store(true, Ordering::Release);
            return true;
        }
        // the view read may have seen entries newer than `rev`; storing the older count only means one more look
        self.clear_at.store(rev, Ordering::Release);
        false
    }
}

/// Whether a decision issued at `issued_at_ms` and valid until `not_after_ms` lives longer than the alert threshold
/// `max_staleness_ms` (the SEAM-19 key owner's condition 3, run time).
pub fn staleness_below_lifetime(
    max_staleness_ms: u64,
    issued_at_ms: u64,
    not_after_ms: u64,
) -> bool {
    max_staleness_ms < not_after_ms.saturating_sub(issued_at_ms)
}

/// [`staleness_below_lifetime`], WARNed once per call when it fails (a decision load or refresh): the readiness advisory
/// to show, if any.
pub fn check_lifetime(
    max_staleness_ms: u64,
    issued_at_ms: u64,
    not_after_ms: u64,
) -> Option<AdvisoryCode> {
    if staleness_below_lifetime(max_staleness_ms, issued_at_ms, not_after_ms) {
        return None;
    }
    tracing::warn!(
        max_staleness_s = max_staleness_ms / 1000,
        lifetime_s = not_after_ms.saturating_sub(issued_at_ms) / 1000,
        advisory = STALENESS_NOT_BELOW_LIFETIME_REASON,
        "identity.feed.max_staleness_s is not below this admission decision's issued lifetime: the decision can expire \
         before a stale feed is alerted on"
    );
    Some(STALENESS_NOT_BELOW_LIFETIME_ADVISORY)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use super::*;

    #[test]
    fn l2b_alarm_warns_once_per_crossing_and_reminds_every_minute() {
        let t0 = Instant::now();
        let mut a = Alarm::default();
        // a fresh start whose feed never applied is stale at once (named choice: alert and serve)
        assert_eq!(a.step(true, t0), Some(AlarmEvent::Stale));
        // no WARN per observation while stale
        for s in 1..60 {
            assert_eq!(a.step(true, t0 + Duration::from_secs(s)), None, "{s}");
        }
        assert_eq!(
            a.step(true, t0 + REMINDER_EVERY),
            Some(AlarmEvent::StillStale)
        );
        assert_eq!(a.step(true, t0 + REMINDER_EVERY + WATCH_TICK), None);
        assert_eq!(
            a.step(false, t0 + REMINDER_EVERY * 2),
            Some(AlarmEvent::Fresh)
        );
        // fresh stays quiet
        assert_eq!(a.step(false, t0 + REMINDER_EVERY * 3), None);
        assert_eq!(
            a.step(true, t0 + REMINDER_EVERY * 4),
            Some(AlarmEvent::Stale)
        );
    }

    #[test]
    fn l2b_lifetime_check_compares_the_threshold_with_the_issued_lifetime() {
        // DENY: a threshold at or past the decision's lifetime
        assert!(!staleness_below_lifetime(120_000, 1_000, 121_000));
        assert!(!staleness_below_lifetime(120_000, 1_000, 61_000));
        assert_eq!(
            check_lifetime(120_000, 1_000, 121_000),
            Some(STALENESS_NOT_BELOW_LIFETIME_ADVISORY)
        );
        assert_eq!(
            STALENESS_NOT_BELOW_LIFETIME_REASON,
            "revocation_feed_staleness_not_below_admission_lifetime"
        );
        assert_eq!(FEED_STALE_REASON, "revocation_feed_stale");
        // ALLOW: the 72 h decision against the 120 s default
        assert!(staleness_below_lifetime(
            120_000,
            0,
            crate::decision::ttl::SERVICE_TTL_MAX_MS
        ));
        assert_eq!(check_lifetime(120_000, 1_000, 121_001), None);
    }

    #[test]
    fn l2b_the_metric_name_is_the_registered_row() {
        // CT-TEL-20: the tracing field and this constant are the registered SEAM-18 row's name
        assert_eq!(
            nv_stx_telemetry::metric::metrics::ID_REVOCATION_FEED_AGE_SECONDS.name,
            FEED_AGE_METRIC
        );
    }
}
