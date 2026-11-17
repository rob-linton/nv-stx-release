//! S6.23 (the SEAM-03 owner's md.cleared_at gate, rulings (b) and C1): the ONE stamp-or-not decision of this
//! process's DELETEs ([`StampGate::order_stamp`]).
//!
//! An unversioned DELETE writes its order stamp (`ObjectHead.cleared_at_tso`, which requires value-header capability
//! `md.cleared_at`, SEAM-02 §3.12 0x0006) only while EVERY cluster member advertises that capability at its current
//! lease (CP-019 `md_capability_gate`): an older binary refuses a stamped head (`MD_UNKNOWN_REQUIRED_CAPABILITY`), so a
//! rolling upgrade never breaks its GET or LIST. Before that the DELETE writes no stamp, and a released node's late
//! publication holds on the unstamped head it meets (`held_unresolved`).
//!
//! The gate is cached: re-read at most every renewal interval, and dropped at once when this process's lease generation
//! or the ClusterMembership revision its lease thread last read changes ([`GateKey`]). A read that fails closes the gate
//! (no stamp, one WARN). The stamping transaction re-reads the membership revision and writes no stamp when it moved
//! (C1, object-io `OrderStamp::Gated`). The residual race (a member downgraded, or an old node added, between the gate
//! read and the stamp, past both checks) is the PR's MINOR line.

use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use nv_stx_errors::NvStxError;
use nv_stx_metadata::records::node_md_capabilities::CapabilityGate;
use nv_stx_object_io::pipeline::delete::OrderStamp;

/// What the cached gate was read under: a change of either drops it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct GateKey {
    /// This process's lease generation (0: none held).
    pub(crate) lease_generation: u64,
    /// The ClusterMembership record revision its lease thread read last (0: none or unread).
    pub(crate) membership_revision: u64,
}

#[derive(Clone, Copy, Debug)]
struct Cached {
    gate: CapabilityGate,
    read_at: Instant,
    key: GateKey,
}

/// The process's cached md.cleared_at gate.
#[derive(Debug, Default)]
pub(crate) struct StampGate(Mutex<Option<Cached>>);

impl StampGate {
    /// THE stamp-or-not decision of a DELETE: the cached gate when it was read under `key` less than `renew` before
    /// `now`, else a fresh `read` (cached); [`decide`] on it. A failed read writes no stamp and caches nothing.
    pub(crate) fn order_stamp(
        &self,
        key: GateKey,
        now: Instant,
        renew: Duration,
        read: impl FnOnce() -> Result<CapabilityGate, NvStxError>,
    ) -> OrderStamp {
        let mut cached = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let fresh = cached
            .as_ref()
            .filter(|c| c.key == key && now.saturating_duration_since(c.read_at) < renew)
            .map(|c| c.gate);
        let gate = match fresh {
            Some(g) => g,
            None => match read() {
                Ok(g) => {
                    *cached = Some(Cached {
                        gate: g,
                        read_at: now,
                        key,
                    });
                    g
                }
                Err(e) => {
                    *cached = None;
                    tracing::warn!(
                        code = %e.code(),
                        "S6.23: the md.cleared_at gate could not be read; this DELETE writes no order stamp"
                    );
                    return OrderStamp::None;
                }
            },
        };
        decide(&gate)
    }
}

/// The decision over one gate: stamp (at the gate's membership revision, re-checked in the stamping transaction)
/// exactly when every member advertises `md.cleared_at`.
pub(crate) fn decide(gate: &CapabilityGate) -> OrderStamp {
    if gate.all_capable {
        OrderStamp::Gated {
            membership_revision: gate.membership_revision,
        }
    } else {
        OrderStamp::None
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;
    use std::cell::Cell;

    fn gate(all_capable: bool, revision: u64) -> CapabilityGate {
        CapabilityGate {
            all_capable,
            since_tso: if all_capable { 1 << 20 } else { 0 },
            membership_revision: revision,
        }
    }

    /// The cache: re-read at most every renewal interval; dropped on a lease generation or membership revision change;
    /// a failed read stamps nothing and caches nothing; a closed gate never stamps.
    #[test]
    fn s623_the_stamp_gate_is_cached_per_renewal_and_dropped_on_a_change() {
        let g = StampGate::default();
        let renew = Duration::from_secs(5);
        let t0 = Instant::now();
        let key = GateKey {
            lease_generation: 3,
            membership_revision: 7,
        };
        let reads = Cell::new(0u32);
        let read = |answer: CapabilityGate| {
            let reads = &reads;
            move || {
                reads.set(reads.get() + 1);
                Ok(answer)
            }
        };
        assert_eq!(
            g.order_stamp(key, t0, renew, read(gate(true, 7))),
            OrderStamp::Gated {
                membership_revision: 7
            }
        );
        // within the interval, under the same key: cached (a closed answer would not be read)
        assert_eq!(
            g.order_stamp(
                key,
                t0 + Duration::from_secs(4),
                renew,
                read(gate(false, 7))
            ),
            OrderStamp::Gated {
                membership_revision: 7
            }
        );
        assert_eq!(reads.get(), 1);
        // the interval elapsed: re-read
        assert_eq!(
            g.order_stamp(key, t0 + renew, renew, read(gate(false, 7))),
            OrderStamp::None
        );
        assert_eq!(reads.get(), 2);
        // a membership change, then a lease generation change, each drop it at once
        let moved = GateKey {
            membership_revision: 8,
            ..key
        };
        assert_eq!(
            g.order_stamp(moved, t0 + renew, renew, read(gate(true, 8))),
            OrderStamp::Gated {
                membership_revision: 8
            }
        );
        let regen = GateKey {
            lease_generation: 4,
            ..moved
        };
        assert_eq!(
            g.order_stamp(regen, t0 + renew, renew, read(gate(false, 8))),
            OrderStamp::None
        );
        assert_eq!(reads.get(), 4);
        // a failed read (the interval elapsed again): no stamp, and the old gate is dropped, nothing cached, so the next
        // DELETE reads again at once
        let later = t0 + renew + renew;
        let failing =
            || Err(NvStxError::builder(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE).build());
        assert_eq!(
            g.order_stamp(regen, later, renew, failing),
            OrderStamp::None
        );
        assert_eq!(
            g.order_stamp(regen, later, renew, read(gate(true, 8))),
            OrderStamp::Gated {
                membership_revision: 8
            }
        );
        assert_eq!(reads.get(), 5);
        assert_eq!(decide(&gate(false, 9)), OrderStamp::None);
    }
}
