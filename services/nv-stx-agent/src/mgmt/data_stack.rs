//! The card's data-stack readiness for HELLO key 20.2 `data_ready` (WP-D1-04 task 3, S2.4: the dev-session readiness
//! projection). The data stack is the role units the core's supervision profile names
//! (`packaging/core/share/supervision-profile.json` `role_units`): `nv-stx-storage.service` and `nv-stx-lb.service`
//! must be loaded and `active`; `nv-stx-tikv.service` and `nv-stx-pd.service`, when the card has them (`LoadState`
//! `loaded`), must be `active` too (a card whose metadata store is elsewhere has neither).
//!
//! Anything systemd cannot report, or a reply that does not parse, is not ready: the value fails closed.
//!
//! One [`DataStack`] per agent holds the last sample, which three readers share, so they give one verdict: each HELLO
//! (sampled again before every attempt), the live session (which reconnects at once when the sample changes from what
//! its HELLO sent, so the console sees a stack that stops or starts mid-session without a manual reconnect), and the
//! card's own `GET /v1/readiness` `data`. The agent's sampler re-reads the units every [`SAMPLE_EVERY`].
//!
//! S4.17 (operator ruling q122 follow-up): the same sample reads the revocation-feed advisories nv-stx-lb and
//! nv-stx-storage name in their systemd `STATUS=` line ([`role_status`]), so `GET /v1/readiness` lists them in
//! `data.advisories`. They are alerts only: they never change the verdict above and never add a reason.
//!
//! The `pools_not_open` fold, the one exception to that rule: the same read takes nv-stx-storage's own data readiness
//! from the `data=` token its `STATUS=` line ends with (storage `engines::status_text`). When an `active` storage
//! reports `data=not_ready (... pools_not_open ...)`, the verdict is not ready even with every unit up (so HELLO key 20.2
//! and the live session's reconnect see it too), and `GET /v1/readiness` `data` carries the reason `pools_not_open`
//! (SEAM-19 §3.11 `ReasonCode` 3). Only that one reason is folded; a line without the token, or one that does not
//! parse, leaves the unit verdict as it is ([`storage_reasons`]).

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use nv_stx_config::readiness::{AdvisoryCode, ReasonCode};

use tokio::sync::watch;

use crate::footprint::FootprintSources;

/// The units the data stack needs (supervision profile `role_units`).
pub(crate) const REQUIRED_UNITS: [&str; 2] = ["nv-stx-storage.service", "nv-stx-lb.service"];
/// The metadata units: part of the stack only when the card has them installed.
pub(crate) const METADATA_UNITS: [&str; 2] = ["nv-stx-tikv.service", "nv-stx-pd.service"];

/// What the channel calls before each HELLO: whether the data stack is up now.
pub(crate) type DataStackProbe = Arc<dyn Fn() -> bool + Send + Sync>;

/// The data unit whose `STATUS=` line carries the role's data readiness (`data=`).
const STORAGE_UNIT: &str = "nv-stx-storage.service";

/// What one sample reads from the role units' `STATUS=` lines ([`role_status`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RoleStatus {
    /// S4.17: the advisories the role units name (alerts only, never a reason).
    pub(crate) advisories: Vec<AdvisoryCode>,
    /// The reasons an active nv-stx-storage reports that the agent folds into its verdict ([`storage_reasons`]);
    /// each one means "not ready".
    pub(crate) reasons: Vec<ReasonCode>,
}

/// What the sample reads the role units' `STATUS=` lines with.
pub(crate) type StatusProbe = Arc<dyn Fn() -> RoleStatus + Send + Sync>;

/// The host's probe: [`data_ready`] over `systemctl show`.
pub(crate) fn host_probe() -> DataStackProbe {
    Arc::new(|| data_ready(&crate::footprint::HostSources))
}

/// How often the agent's sampler re-reads the units (each read is a few `systemctl show` children).
pub(crate) const SAMPLE_EVERY: Duration = Duration::from_secs(5);

/// The agent's one data-stack state: its probe and the last sample (`None` until the first).
pub(crate) struct DataStack {
    probe: DataStackProbe,
    seen: watch::Sender<Option<bool>>,
    status_probe: StatusProbe,
    /// S4.17: the role units' advisories at the last sample (empty before the first).
    advisories: Mutex<Vec<AdvisoryCode>>,
    /// The folded storage reasons at the last sample (empty before the first).
    reasons: Mutex<Vec<ReasonCode>>,
}

impl DataStack {
    /// A state sampled with `probe`, its role units naming nothing in `STATUS=`.
    #[cfg(test)]
    pub(crate) fn new(probe: DataStackProbe) -> Arc<Self> {
        Self::with_status(probe, Arc::new(RoleStatus::default))
    }

    /// A state sampled with `probe`, reading the role units' `STATUS=` lines with `status_probe`.
    pub(crate) fn with_status(probe: DataStackProbe, status_probe: StatusProbe) -> Arc<Self> {
        Arc::new(Self {
            probe,
            seen: watch::Sender::new(None),
            status_probe,
            advisories: Mutex::new(Vec::new()),
            reasons: Mutex::new(Vec::new()),
        })
    }

    /// The host's state ([`host_probe`], and [`role_status`] over `systemctl show`).
    pub(crate) fn host() -> Arc<Self> {
        Self::with_status(
            host_probe(),
            Arc::new(|| role_status(&crate::footprint::HostSources)),
        )
    }

    /// The reasons nv-stx-storage reported at the last sample that make the stack not ready (empty before the first,
    /// and whenever the verdict is ready).
    pub(crate) fn reasons(&self) -> Vec<ReasonCode> {
        self.reasons
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// S4.17: the role units' advisories at the last sample.
    pub(crate) fn advisories(&self) -> Vec<AdvisoryCode> {
        self.advisories
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Runs the probe (blocking: `systemctl` children), records the sample, and returns it. A changed sample wakes
    /// every [`DataStack::subscribe`]r.
    pub(crate) fn sample(&self) -> bool {
        let RoleStatus {
            advisories,
            reasons,
        } = (self.status_probe)();
        *self
            .advisories
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = advisories;
        // SEAM-19 INV-DEP-31: the role's own data readiness decides too: units up is not enough while storage
        // reports a folded reason (its pools not open), so every reader of this one verdict sees not ready
        let now = (self.probe)() && reasons.is_empty();
        let names: Vec<&str> = reasons.iter().map(|r| r.name()).collect();
        *self.reasons.lock().unwrap_or_else(PoisonError::into_inner) = reasons;
        let changed = self.seen.send_if_modified(|v| {
            let changed = *v != Some(now);
            *v = Some(now);
            changed
        });
        if changed {
            tracing::info!(
                data_ready = now,
                storage_reasons = %names.join(","),
                "data stack: verdict changed"
            );
        }
        now
    }

    /// [`DataStack::sample`] off the runtime; a probe that panics is not ready.
    pub(crate) async fn sample_now(self: &Arc<Self>) -> bool {
        let me = Arc::clone(self);
        tokio::task::spawn_blocking(move || me.sample())
            .await
            .unwrap_or(false)
    }

    /// The last sample, `None` before the first.
    pub(crate) fn last(&self) -> Option<bool> {
        *self.seen.borrow()
    }

    /// A receiver woken when the sample changes.
    pub(crate) fn subscribe(&self) -> watch::Receiver<Option<bool>> {
        self.seen.subscribe()
    }

    /// The agent's sampler: samples now, then every `every`, until the task is aborted.
    pub(crate) async fn sample_every(self: Arc<Self>, every: Duration) {
        let mut tick = tokio::time::interval(every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            self.sample_now().await;
        }
    }
}

/// One unit as systemd reports it: `None` when it cannot be read; else whether it is loaded and whether it is active.
fn unit(src: &dyn FootprintSources, name: &str) -> Option<(bool, bool)> {
    let out = src
        .systemctl_show(name, &["LoadState", "ActiveState"])
        .ok()?;
    let (mut load, mut active) = (None, None);
    for line in out.lines().filter(|l| !l.is_empty()) {
        let (k, v) = line.split_once('=')?;
        let slot = match k {
            "LoadState" => &mut load,
            "ActiveState" => &mut active,
            _ => return None,
        };
        if slot.replace(v).is_some() {
            return None;
        }
    }
    Some((load? == "loaded", active? == "active"))
}

/// What the role units ([`REQUIRED_UNITS`]) say in their `STATUS=` line: S4.17's advisories
/// ([`AdvisoryCode::from_status`], in [`AdvisoryCode::ALL`] order without repeats), and nv-stx-storage's folded reasons
/// ([`storage_reasons`]). Only an `active` unit counts (a stopped unit's last `StatusText` is stale, and the unit check
/// already fails it); a unit systemd cannot report, or a reply that does not parse, names none.
pub(crate) fn role_status(src: &dyn FootprintSources) -> RoleStatus {
    let mut named = Vec::new();
    let mut reasons = Vec::new();
    for u in REQUIRED_UNITS {
        let Ok(out) = src.systemctl_show(u, &["ActiveState", "StatusText"]) else {
            continue;
        };
        let (mut active, mut status) = (false, None);
        for line in out.lines() {
            if let Some(v) = line.strip_prefix("ActiveState=") {
                active = v == "active";
            } else if let Some(v) = line.strip_prefix("StatusText=") {
                status = Some(v);
            }
        }
        if let (true, Some(text)) = (active, status) {
            named.extend(AdvisoryCode::from_status(text));
            if u == STORAGE_UNIT {
                reasons = storage_reasons(text);
            }
        }
    }
    RoleStatus {
        advisories: AdvisoryCode::ALL
            .into_iter()
            .filter(|a| named.contains(a))
            .collect(),
        reasons,
    }
}

/// The reasons the agent folds from nv-stx-storage's `STATUS=` text: `pools_not_open` when the line's last part is
/// `data=not_ready (<reasons>)` naming it (the form storage `engines::status_text` writes), and nothing else.
pub(crate) fn storage_reasons(text: &str) -> Vec<ReasonCode> {
    // SEAM-19 INV-DEP-31: fail closed toward today's verdict: a line with no `data=` token, or one that does not parse,
    // invents no reason and leaves the unit verdict as it is, as unparseable advisories do; an older storage build
    // without the token must not make every card unready
    let last = text.rsplit(';').next().unwrap_or(text).trim();
    let Some(list) = last
        .strip_prefix("data=not_ready (")
        .and_then(|r| r.strip_suffix(')'))
    else {
        return Vec::new();
    };
    // SEAM-19 INV-DEP-31: deliberately only `pools_not_open` (a data pool unmounted or unopened); storage's other
    // reasons (`engine_stage_no_worker`, `engine_stage_capped`, ...) stay display text, so the dev-session HELLO
    // verdict changes only for pools that are not open
    let pools = ReasonCode::PoolsNotOpen;
    if list.split(',').any(|n| n.trim() == pools.name()) {
        vec![pools]
    } else {
        Vec::new()
    }
}

/// Whether the card's data stack is up: every required unit loaded and active, and every installed metadata unit
/// active. Fails closed on anything unreadable.
pub(crate) fn data_ready(src: &dyn FootprintSources) -> bool {
    let required = REQUIRED_UNITS
        .iter()
        .all(|u| unit(src, u) == Some((true, true)));
    let metadata = METADATA_UNITS
        .iter()
        .all(|u| matches!(unit(src, u), Some((false, _)) | Some((true, true))));
    let ready = required && metadata;
    tracing::debug!(data_ready = ready, "nvcc/1 HELLO: data-stack units sampled");
    ready
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use std::collections::BTreeMap;
    use std::io;
    use std::path::Path;

    use super::*;

    /// A fake systemd: each unit's `systemctl show` reply, `None` for a failing call; an unlisted unit is
    /// `not-found` (what systemd answers for a unit the card does not have).
    struct Units(BTreeMap<&'static str, Option<&'static str>>);

    impl Units {
        fn of(rows: &[(&'static str, Option<&'static str>)]) -> Self {
            Self(rows.iter().copied().collect())
        }
    }

    const UP: Option<&str> = Some("LoadState=loaded\nActiveState=active\n");

    impl FootprintSources for Units {
        fn read_file(&self, _: &Path) -> io::Result<String> {
            Err(io::Error::other("not a source here"))
        }
        fn systemctl_show(&self, unit: &str, props: &[&str]) -> io::Result<String> {
            assert_eq!(props, ["LoadState", "ActiveState"]);
            match self.0.get(unit) {
                Some(Some(out)) => Ok((*out).to_owned()),
                Some(None) => Err(io::Error::other("systemctl show exited non-zero")),
                None => Ok("LoadState=not-found\nActiveState=inactive\n".to_owned()),
            }
        }
        fn dir_apparent_size(&self, _: &Path) -> Result<u64, &'static str> {
            Err("missing")
        }
        fn monotonic_ms(&self) -> Option<u64> {
            None
        }
        fn wall_unix_millis(&self) -> Option<u64> {
            None
        }
        fn path_exists(&self, _: &Path) -> bool {
            false
        }
    }

    #[test]
    fn a_card_with_its_data_stack_up_is_data_ready() {
        // storage and lb, metadata elsewhere
        assert!(data_ready(&Units::of(&[
            ("nv-stx-storage.service", UP),
            ("nv-stx-lb.service", UP),
        ])));
        // ... and with the card's own TiKV and PD
        assert!(data_ready(&Units::of(&[
            ("nv-stx-storage.service", UP),
            ("nv-stx-lb.service", UP),
            ("nv-stx-tikv.service", UP),
            ("nv-stx-pd.service", UP),
        ])));
    }

    #[test]
    fn a_card_with_its_data_stack_absent_or_down_is_not_data_ready() {
        let down = Some("LoadState=loaded\nActiveState=failed\n");
        let starting = Some("LoadState=loaded\nActiveState=activating\n");
        let cases: [(&str, Units); 8] = [
            ("nothing installed", Units::of(&[])),
            ("lb absent", Units::of(&[("nv-stx-storage.service", UP)])),
            (
                "storage failed",
                Units::of(&[("nv-stx-storage.service", down), ("nv-stx-lb.service", UP)]),
            ),
            (
                "lb still starting",
                Units::of(&[
                    ("nv-stx-storage.service", UP),
                    ("nv-stx-lb.service", starting),
                ]),
            ),
            (
                "an installed TiKV is down",
                Units::of(&[
                    ("nv-stx-storage.service", UP),
                    ("nv-stx-lb.service", UP),
                    ("nv-stx-tikv.service", down),
                    ("nv-stx-pd.service", UP),
                ]),
            ),
            (
                "systemctl fails",
                Units::of(&[("nv-stx-storage.service", None), ("nv-stx-lb.service", UP)]),
            ),
            (
                "a reply that does not parse",
                Units::of(&[
                    (
                        "nv-stx-storage.service",
                        Some("LoadState=loaded\nActiveState=active\nActiveState=active\n"),
                    ),
                    ("nv-stx-lb.service", UP),
                ]),
            ),
            (
                "a reply without ActiveState",
                Units::of(&[
                    ("nv-stx-storage.service", Some("LoadState=loaded\n")),
                    ("nv-stx-lb.service", UP),
                ]),
            ),
        ];
        for (what, units) in cases {
            assert!(!data_ready(&units), "{what}");
        }
    }

    /// M2/M3: a sample is recorded; only a change wakes a subscriber; `last` is the latest sample.
    #[test]
    fn a_changed_sample_wakes_a_subscriber_and_an_unchanged_one_does_not() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let up = Arc::new(AtomicBool::new(true));
        let probe = {
            let up = Arc::clone(&up);
            Arc::new(move || up.load(Ordering::SeqCst))
        };
        let ds = DataStack::new(probe);
        let mut rx = ds.subscribe();
        assert_eq!(ds.last(), None);
        assert!(ds.sample());
        assert!(rx.has_changed().unwrap());
        assert_eq!(*rx.borrow_and_update(), Some(true));
        assert!(ds.sample());
        assert!(!rx.has_changed().unwrap(), "the same sample wakes no one");
        up.store(false, Ordering::SeqCst);
        assert!(!ds.sample());
        assert!(rx.has_changed().unwrap());
        assert_eq!(*rx.borrow_and_update(), Some(false));
        assert_eq!(ds.last(), Some(false));
    }

    /// A fake systemd for [`role_status`]: each unit's `ActiveState` and `StatusText` reply (`None`: the call
    /// fails); an unlisted unit is inactive with no status.
    struct Status(BTreeMap<&'static str, Option<String>>);

    impl FootprintSources for Status {
        fn read_file(&self, _: &Path) -> io::Result<String> {
            Err(io::Error::other("not a source here"))
        }
        fn systemctl_show(&self, unit: &str, props: &[&str]) -> io::Result<String> {
            assert_eq!(props, ["ActiveState", "StatusText"]);
            match self.0.get(unit) {
                Some(Some(out)) => Ok(out.clone()),
                Some(None) => Err(io::Error::other("systemctl show exited non-zero")),
                None => Ok("ActiveState=inactive\nStatusText=\n".to_owned()),
            }
        }
        fn dir_apparent_size(&self, _: &Path) -> Result<u64, &'static str> {
            Err("missing")
        }
        fn monotonic_ms(&self) -> Option<u64> {
            None
        }
        fn wall_unix_millis(&self) -> Option<u64> {
            None
        }
        fn path_exists(&self, _: &Path) -> bool {
            false
        }
    }

    fn show(active: &str, status: &str) -> Option<String> {
        Some(format!("ActiveState={active}\nStatusText={status}\n"))
    }

    /// S4.17 (q122 follow-up): the lb's and storage's STATUS= advisories reach the agent.
    /// - ALLOW: a stale feed on the lb and the lifetime advisory on storage are both read, once each, in `ALL` order,
    ///   from the roles' real line shapes.
    /// - DENY: a stopped unit's stale text, a failing `systemctl` call, an unknown name and a line without the part
    ///   name nothing.
    #[test]
    fn s4_17_the_role_units_status_advisories_are_read_and_only_from_active_units() {
        use AdvisoryCode::*;
        let units = Status(BTreeMap::from([
            (
                "nv-stx-lb.service",
                show("active", "serving; advisories: revocation_feed_stale"),
            ),
            (
                "nv-stx-storage.service",
                show(
                    "active",
                    "serving; t2 ok; advisories: revocation_feed_stale, \
                     revocation_feed_staleness_not_below_admission_lifetime; data=ready",
                ),
            ),
        ]));
        assert_eq!(
            role_status(&units).advisories,
            vec![
                RevocationFeedStale,
                RevocationFeedStalenessNotBelowAdmissionLifetime
            ]
        );
        let quiet = Status(BTreeMap::from([
            (
                "nv-stx-lb.service",
                show("inactive", "serving; advisories: revocation_feed_stale"),
            ),
            ("nv-stx-storage.service", None),
        ]));
        assert!(role_status(&quiet).advisories.is_empty());
        let unknown = Status(BTreeMap::from([
            (
                "nv-stx-lb.service",
                show("active", "serving; advisories: revocation_feed_gone"),
            ),
            (
                "nv-stx-storage.service",
                show("active", "serving; data=ready"),
            ),
        ]));
        assert!(role_status(&unknown).advisories.is_empty());
    }

    /// S4.17: the sample records the advisories beside the verdict, and they never change it.
    #[test]
    fn s4_17_the_sample_keeps_the_advisories_and_they_never_change_the_verdict() {
        let ds = DataStack::with_status(
            Arc::new(|| false),
            Arc::new(|| RoleStatus {
                advisories: vec![AdvisoryCode::RevocationFeedStale],
                reasons: Vec::new(),
            }),
        );
        assert!(
            ds.advisories().is_empty(),
            "nothing before the first sample"
        );
        assert!(!ds.sample());
        assert_eq!(ds.last(), Some(false));
        assert_eq!(ds.advisories(), vec![AdvisoryCode::RevocationFeedStale]);
    }

    /// The `pools_not_open` fold, read from storage's real `STATUS=` shape (`engines::status_text`, pinned in storage's
    /// `the_status_text_shows_the_data_readiness`).
    /// - ALLOW: an active storage at `data=ready` folds nothing.
    /// - DENY: `data=not_ready (pools_not_open)` folds exactly `pools_not_open`; with mixed reasons only it is folded.
    /// - NO LEAK: another reason alone, no `data=` token, garbage, or a stopped storage's stale text fold nothing.
    #[test]
    fn storage_pools_not_open_is_folded_and_nothing_else_is() {
        let storage = |active: &str, text: &str| {
            Status(BTreeMap::from([
                ("nv-stx-lb.service", show("active", "serving")),
                ("nv-stx-storage.service", show(active, text)),
            ]))
        };
        let base = "bed nvrpc/1 acceptor; mode=production epoch=1; t2 ok";
        let ready = storage("active", &format!("{base}; data=ready"));
        assert_eq!(role_status(&ready), RoleStatus::default());
        for text in [
            format!("{base}; data=not_ready (pools_not_open)"),
            format!("{base}; data=not_ready (pools_not_open,engine_stage_no_worker)"),
            format!(
                "{base}; advisories: revocation_feed_stale; data=not_ready (engine_stage_capped,pools_not_open)"
            ),
        ] {
            assert_eq!(
                role_status(&storage("active", &text)).reasons,
                vec![ReasonCode::PoolsNotOpen],
                "{text}"
            );
        }
        for (active, text) in [
            (
                "active",
                format!("{base}; data=not_ready (engine_stage_no_worker)"),
            ),
            ("active", base.to_owned()),
            ("active", "serving".to_owned()),
            ("active", String::new()),
            ("active", "data=not_ready pools_not_open".to_owned()),
            ("active", format!("{base}; data=not_ready (pools_not_open")),
            (
                "active",
                format!("{base}; data=unavailable (pools_not_open)"),
            ),
            ("active", format!("data=not_ready (pools_not_open); {base}")),
            (
                "active",
                format!("{base}; data=not_ready (pools_not_opened)"),
            ),
            (
                "inactive",
                format!("{base}; data=not_ready (pools_not_open)"),
            ),
            ("failed", format!("{base}; data=not_ready (pools_not_open)")),
        ] {
            assert!(
                role_status(&storage(active, &text)).reasons.is_empty(),
                "{active}: {text}"
            );
        }
        // the lb's line is never read for a reason
        let lb = Status(BTreeMap::from([
            (
                "nv-stx-lb.service",
                show("active", "serving; data=not_ready (pools_not_open)"),
            ),
            ("nv-stx-storage.service", show("active", "serving")),
        ]));
        assert!(role_status(&lb).reasons.is_empty());
    }

    /// The SEAM-18 §3.7 "Failure" row (nv-stx2's MINOR): storage's `audit_spool_unavailable` advisory, in the STATUS
    /// shape serve.rs writes (`acceptor::advisory_status` before the `data=` verdict), reaches `GET /v1/readiness`
    /// `data.advisories`. DENY (visible): an active storage whose spool did not open names it, beside the feed's
    /// advisory, and it is never a reason. ALLOW: a storage with its spool open names none.
    #[test]
    fn storage_audit_spool_unavailable_is_an_advisory_never_a_reason() {
        let storage = |text: &str| {
            Status(BTreeMap::from([
                ("nv-stx-lb.service", show("active", "serving")),
                ("nv-stx-storage.service", show("active", text)),
            ]))
        };
        let base = "product nvrpc/1 acceptor; mode=production epoch=1; t2 ok";
        let s = role_status(&storage(&format!(
            "{base}; advisories: revocation_feed_stale, audit_spool_unavailable; data=ready"
        )));
        assert_eq!(
            s.advisories,
            vec![
                AdvisoryCode::RevocationFeedStale,
                AdvisoryCode::AuditSpoolUnavailable
            ]
        );
        assert!(s.reasons.is_empty());
        let s = role_status(&storage(&format!(
            "{base}; advisories: audit_spool_unavailable; data=not_ready (pools_not_open)"
        )));
        assert_eq!(s.advisories, vec![AdvisoryCode::AuditSpoolUnavailable]);
        assert_eq!(s.reasons, vec![ReasonCode::PoolsNotOpen]);
        // ALLOW
        assert_eq!(
            role_status(&storage(&format!("{base}; data=ready"))),
            RoleStatus::default()
        );
    }

    /// The fold decides the one verdict every reader shares (HELLO key 20.2, the live session, `GET /v1/readiness`).
    /// - DENY: units up and storage reporting `pools_not_open`: not ready, the reason kept; the change wakes a subscriber.
    /// - ALLOW: the pools open: ready again with no reason.
    /// - NO LEAK: units down with no reason stays not ready with no reason (fail closed is unchanged).
    #[test]
    fn a_folded_storage_reason_makes_the_verdict_not_ready() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let pools_open = Arc::new(AtomicBool::new(false));
        let status = {
            let pools_open = Arc::clone(&pools_open);
            Arc::new(move || RoleStatus {
                advisories: Vec::new(),
                reasons: if pools_open.load(Ordering::SeqCst) {
                    Vec::new()
                } else {
                    vec![ReasonCode::PoolsNotOpen]
                },
            })
        };
        let ds = DataStack::with_status(Arc::new(|| true), status);
        let mut rx = ds.subscribe();
        assert!(!ds.sample());
        assert_eq!(ds.last(), Some(false));
        assert_eq!(ds.reasons(), vec![ReasonCode::PoolsNotOpen]);
        assert_eq!(*rx.borrow_and_update(), Some(false));
        pools_open.store(true, Ordering::SeqCst);
        assert!(ds.sample());
        assert!(rx.has_changed().unwrap());
        assert!(ds.reasons().is_empty());
        let down = DataStack::with_status(Arc::new(|| false), Arc::new(RoleStatus::default));
        assert!(!down.sample());
        assert!(down.reasons().is_empty());
    }

    /// The units are the supervision profile's role units (the profile is what packaging installs; an independent
    /// list, not derived from these constants).
    #[test]
    fn the_units_are_role_units_of_the_supervision_profile() {
        let profile: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../packaging/core/share/supervision-profile.json"
        ))
        .unwrap();
        let roles: Vec<&str> = profile["role_units"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        for u in REQUIRED_UNITS.iter().chain(METADATA_UNITS.iter()) {
            assert!(roles.contains(u), "{u} is not a role unit of the profile");
        }
    }
}
