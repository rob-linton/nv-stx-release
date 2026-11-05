//! The core footprint report (SEAM-19 0.36 §3.23 `FootprintReport`; WP-D0-04 task 9, T4).
//!
//! A pure builder over a [`FootprintSources`] trait, plus [`HostSources`], the host's `std::fs` and
//! `/usr/bin/systemctl show` (a cleared environment and a fixed argv; no shell). The record is the agent's own
//! measurement of `nvstx-core.slice`; SEAM-17's `Footprint` view and SEAM-18 §3.30 render from it later.
//!
//! The flow: [`locate`] resolves the slice's cgroup directory once before the window (its `ControlGroup` joined to the
//! cgroup2 mount point of `/proc/self/mountinfo`), [`Sample::start`] and [`Sample::end`] read each end, and [`report`]
//! builds the record from the two samples. At each end the cgroup files (`memory.current`, `memory.peak`, `cpu.stat`,
//! `io.stat`) are read before the one `systemctl show` call, whose child is charged to the same slice.
//!
//! Never 0: a missing, unparsable or decreasing source is `Unavailable { reason }`, and every sum and difference is
//! checked. There is no on-demand surface yet (no listener or supervisor socket): this is a library with its tests,
//! and serving lands with the first management or supervisor surface (SEAM-19 0.36; the agent's argv is unchanged).
// No caller outside the tests yet, so the re-exports below are unused in a non-test build.
#![cfg_attr(not(test), allow(unused_imports))]

mod host;
mod report;
mod sources;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_host;
#[cfg(test)]
mod tests_schema;

pub(crate) use host::HostSources;
pub(crate) use report::{
    CoreArtifact, FootprintError, FootprintReport, ReportContext, WallQuality, report,
};
pub(crate) use sources::{FootprintSources, Sample, locate};

/// The systemd slice the core runs in (SEAM-19 §3.5); every cgroup and IP accounting source reads it.
pub(crate) const CORE_SLICE: &str = "nvstx-core.slice";
/// The agent's mutable state directory (SEAM-19 §3.9); `state_bytes` is its apparent size.
pub(crate) const STATE_DIR: &str = "/var/lib/nv-stx/agent";
/// The agent's log directory, inside [`STATE_DIR`]; `log_bytes` is its apparent size.
pub(crate) const LOG_DIR: &str = "/var/lib/nv-stx/agent/log";
/// systemd-timesyncd's flag file: present once the clock was synchronized. Its existence is read; nothing is started.
pub(crate) const TIMESYNC_FLAG: &str = "/run/systemd/timesync/synchronized";
/// The mount table the cgroup2 mount point is read from (never a guessed `/sys/fs/cgroup`).
pub(crate) const MOUNTINFO: &str = "/proc/self/mountinfo";
/// The agent's own memory summary (`Rss:` and `Pss:` in kB).
pub(crate) const SMAPS_ROLLUP: &str = "/proc/self/smaps_rollup";
