//! The agent's side of the core upgrade (SEAM-19 §3.18, WP-D1-03). Task 3b: reading the core updater's step journal
//! (§3.18.3) into the progress §3.18.2's reconciliation takes, opened with `O_NOFOLLOW` and trusted on the `fstat` of
//! the opened descriptors. Nothing outside the tests calls this module yet; the service wires it in with the upgrade
//! path.

pub(crate) mod updater_journal;
