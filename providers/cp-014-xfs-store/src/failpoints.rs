//! D36 WP-D0-15 task 6: CP-014's torn-tail and `fdatasync` fault points, compiled only with the `failpoints` feature.
//!
//! A `failpoint*` feature makes the build `development_only` (`nv-stx-package::assemble::is_development_only`), so a
//! production node never loads code that can fail on purpose. Each point is armed for one pool (the resource the
//! development session owns) and a number of hits; with nothing armed every check is a miss, and the lane runs
//! exactly as in a build without the feature.
//!
//! - [`Failpoint::TornTail`] (`pf.lane.torn_tail`): the last record of the next batch is written only up to half its
//!   payload, with no trailer, and the write fails as the device would. That is the tail a crash mid-write leaves.
//! - [`Failpoint::Fdatasync`] (`pf.lane.fdatasync`): the lane's next shared `fdatasync` fails (`EIO`) without
//!   running.
//!
//! Either way the lane poisons itself and every writer of the group is refused (SEAM-04 §3.15 step 8). The points
//! test that rule; they never change it.
//!
//! S4.4 slice 3 (scrub, read path only; never the write path or replay):
//! - [`Failpoint::ScrubReadEio`] (`pf.scrub.read_eio`): armed for one segment ID (in the pool ID's place) with `n`
//!   hits, the scrub's `n`-th payload read of that segment fails with `EIO` ([`last_hit`]).
//! - [`before_scrub_recheck`]: a hook run once just before the scrub re-checks a segment file's identity, so a test can
//!   replace the file in the window a recycle or reclaim would.
//!
//! Arm main red, 19 November 2026 (the EC scrub's member read under an fd limit):
//! - [`Failpoint::ReadOpenEmfile`] (`pf.read.open_emfile`): armed for one segment ID (in the pool ID's place) with `n`
//!   hits, the next `n` `EncodedStore` reads of that segment (`read_record`, `read_record_for_seal`) fail at its open
//!   as `openat2` does at the process's fd limit (`EMFILE`),
//!   through the reader's own errno mapping.
//!
//! #3177 review M1 (the write path's fd-limit retry is per lane group):
//! - [`Failpoint::LaneCreateEmfile`] (`pf.lane.create_emfile`): armed for one pool with `n` hits, the store's next `n`
//!   lane creations on that pool fail before any I/O as a segment open does at the process's fd limit (`EMFILE`),
//!   through the open's own errno mapping.

use std::sync::Mutex;

/// A CP-014 fault point. Names are stable: a retired one is marked, never reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failpoint {
    /// `pf.lane.torn_tail`: the batch's last record is written half, with no trailer, and the write fails.
    TornTail,
    /// `pf.lane.fdatasync`: the lane's next shared `fdatasync` fails.
    Fdatasync,
    /// `pf.scrub.read_eio`: the scrub's armed payload read of one segment fails with `EIO`.
    ScrubReadEio,
    /// `pf.read.open_emfile`: the armed reader open of one segment fails with `EMFILE`.
    ReadOpenEmfile,
    /// `pf.lane.create_emfile`: the store's armed lane creation on one pool fails with `EMFILE`.
    LaneCreateEmfile,
}

impl Failpoint {
    /// Every point, in name order.
    pub const ALL: [Failpoint; 5] = [
        Failpoint::LaneCreateEmfile,
        Failpoint::Fdatasync,
        Failpoint::TornTail,
        Failpoint::ReadOpenEmfile,
        Failpoint::ScrubReadEio,
    ];

    /// The stable name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Failpoint::TornTail => "pf.lane.torn_tail",
            Failpoint::Fdatasync => "pf.lane.fdatasync",
            Failpoint::ScrubReadEio => "pf.scrub.read_eio",
            Failpoint::ReadOpenEmfile => "pf.read.open_emfile",
            Failpoint::LaneCreateEmfile => "pf.lane.create_emfile",
        }
    }

    /// The point with this exact name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Failpoint> {
        Self::ALL.into_iter().find(|f| f.name() == name)
    }
}

/// Armed points: (pool ID, point, hits left).
static ARMED: Mutex<Vec<([u8; 16], Failpoint, u32)>> = Mutex::new(Vec::new());

/// Arms `point` for the next `hits` checks on `pool`'s lanes, replacing an earlier arming of the same point; `hits = 0`
/// disarms it.
pub fn arm(pool: [u8; 16], point: Failpoint, hits: u32) {
    let Ok(mut a) = ARMED.lock() else {
        return;
    };
    a.retain(|(p, f, _)| !(*p == pool && *f == point));
    if hits > 0 {
        a.push((pool, point, hits));
    }
}

/// Disarms every point of `pool`.
pub fn disarm(pool: [u8; 16]) {
    if let Ok(mut a) = ARMED.lock() {
        a.retain(|(p, _, _)| *p != pool);
    }
}

/// Hits left for `point` on `pool` (0 when not armed).
#[must_use]
pub fn remaining(pool: [u8; 16], point: Failpoint) -> u32 {
    ARMED.lock().map_or(0, |a| {
        a.iter()
            .find(|(p, f, _)| *p == pool && *f == point)
            .map_or(0, |(_, _, n)| *n)
    })
}

/// Whether `point` fires now on `pool`; spends one hit. Allocation-free (the lane's warm path stays so).
pub(crate) fn hit(pool: &[u8; 16], point: Failpoint) -> bool {
    let Ok(mut a) = ARMED.lock() else {
        return false;
    };
    let Some(i) = a
        .iter()
        .position(|(p, f, n)| p == pool && *f == point && *n > 0)
    else {
        return false;
    };
    if let Some(e) = a.get_mut(i) {
        e.2 = e.2.saturating_sub(1);
        if e.2 == 0 {
            a.swap_remove(i);
        }
    }
    true
}

/// A countdown: spends one hit of `point` on `key` and fires only on the last one.
#[cfg(feature = "object-meta")]
pub(crate) fn last_hit(key: &[u8; 16], point: Failpoint) -> bool {
    let left = remaining(*key, point);
    left > 0 && hit(key, point) && left == 1
}

type RecheckHook = Box<dyn FnOnce() + Send>;
/// Hooks run once before the scrub's identity re-check: (segment ID, hook).
static RECHECK: Mutex<Vec<([u8; 16], RecheckHook)>> = Mutex::new(Vec::new());

/// Runs `f` once, just before the next scrub of `segment` re-checks the file's identity (after its walk found damage).
pub fn before_scrub_recheck(segment: [u8; 16], f: impl FnOnce() + Send + 'static) {
    if let Ok(mut r) = RECHECK.lock() {
        r.push((segment, Box::new(f)));
    }
}

/// The scrub's call: runs (outside the lock) and drops `segment`'s hook, if one is set.
#[cfg(feature = "object-meta")]
pub(crate) fn run_before_scrub_recheck(segment: &[u8; 16]) {
    let f = RECHECK.lock().ok().and_then(|mut r| {
        let i = r.iter().position(|(s, _)| s == segment)?;
        Some(r.swap_remove(i).1)
    });
    if let Some(f) = f {
        f();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip_and_hits_are_spent_per_pool() {
        for f in Failpoint::ALL {
            assert_eq!(Failpoint::from_name(f.name()), Some(f));
        }
        assert_eq!(Failpoint::from_name("pf.lane.other"), None);
        let (a, b) = ([0xF1; 16], [0xF2; 16]);
        arm(a, Failpoint::Fdatasync, 2);
        // another pool and another point never fire
        assert!(!hit(&b, Failpoint::Fdatasync));
        assert!(!hit(&a, Failpoint::TornTail));
        assert!(hit(&a, Failpoint::Fdatasync));
        assert_eq!(remaining(a, Failpoint::Fdatasync), 1);
        assert!(hit(&a, Failpoint::Fdatasync));
        assert!(!hit(&a, Failpoint::Fdatasync));
        arm(a, Failpoint::TornTail, 5);
        disarm(a);
        assert_eq!(remaining(a, Failpoint::TornTail), 0);
    }
}
