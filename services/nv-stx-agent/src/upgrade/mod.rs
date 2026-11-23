//! The agent's side of the core upgrade (SEAM-19 §3.18, WP-D1-03). Task 3b: reading the core updater's step journal
//! (§3.18.3) into the progress §3.18.2's reconciliation takes, through `nv-stx-journal` (opened with no symlink and
//! trusted on the `fstat` of the opened descriptors). `mgmt::package`'s core-upgrade path (`POST S/upgrades`, its
//! start and the local `core update` verb) calls it: `start` plans a core update and, for an all-pass plan, queues
//! `request`; `sources` are the card's facts the plan checks.

pub(crate) mod fingerprint;
pub(crate) mod reconcile;
pub(crate) mod request;
pub(crate) mod sources;
pub(crate) mod start;
pub(crate) mod updater_journal;
