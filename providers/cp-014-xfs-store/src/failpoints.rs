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

use std::sync::Mutex;

/// A CP-014 fault point. Names are stable: a retired one is marked, never reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failpoint {
    /// `pf.lane.torn_tail`: the batch's last record is written half, with no trailer, and the write fails.
    TornTail,
    /// `pf.lane.fdatasync`: the lane's next shared `fdatasync` fails.
    Fdatasync,
}

impl Failpoint {
    /// Every point, in name order.
    pub const ALL: [Failpoint; 2] = [Failpoint::Fdatasync, Failpoint::TornTail];

    /// The stable name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Failpoint::TornTail => "pf.lane.torn_tail",
            Failpoint::Fdatasync => "pf.lane.fdatasync",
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
