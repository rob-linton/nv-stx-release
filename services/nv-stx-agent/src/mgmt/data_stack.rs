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

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;

use crate::footprint::FootprintSources;

/// The units the data stack needs (supervision profile `role_units`).
pub(crate) const REQUIRED_UNITS: [&str; 2] = ["nv-stx-storage.service", "nv-stx-lb.service"];
/// The metadata units: part of the stack only when the card has them installed.
pub(crate) const METADATA_UNITS: [&str; 2] = ["nv-stx-tikv.service", "nv-stx-pd.service"];

/// What the channel calls before each HELLO: whether the data stack is up now.
pub(crate) type DataStackProbe = Arc<dyn Fn() -> bool + Send + Sync>;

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
}

impl DataStack {
    /// A state sampled with `probe`.
    pub(crate) fn new(probe: DataStackProbe) -> Arc<Self> {
        Arc::new(Self {
            probe,
            seen: watch::Sender::new(None),
        })
    }

    /// The host's state ([`host_probe`]).
    pub(crate) fn host() -> Arc<Self> {
        Self::new(host_probe())
    }

    /// Runs the probe (blocking: `systemctl` children), records the sample, and returns it. A changed sample wakes
    /// every [`DataStack::subscribe`]r.
    pub(crate) fn sample(&self) -> bool {
        let now = (self.probe)();
        self.seen.send_if_modified(|v| {
            let changed = *v != Some(now);
            *v = Some(now);
            changed
        });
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
