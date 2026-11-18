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
//! or the ClusterMembership revision its lease thread last read changes ([`GateKey`]). A read that fails is an error
//! (`MD_AUTHORITY_UNAVAILABLE`, retryable, one WARN), never a closed gate: only a gate actually read closed skips the
//! stamp (HIGH-1). The stamping transaction re-reads the membership revision and writes no stamp when it moved (C1,
//! object-io `OrderStamp::Gated`); the DELETE of a key with no current version then re-reads the gate once
//! ([`StampGate::fresh_stamp`]) and retries, and refuses retryable if it moved again. The residual race (a member
//! downgraded, or an old node added, between the gate read and the stamp, past both checks) is the PR's MINOR line.

use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use nv_stx_errors::NvStxError;
use nv_stx_metadata::records::node_md_capabilities::CapabilityGate;
use nv_stx_object_io::pipeline::delete::{ClearOutcome, OrderStamp};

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
    /// `now`, else a fresh `read` (cached); [`decide`] on it.
    ///
    /// # Errors
    /// `MD_AUTHORITY_UNAVAILABLE` (retryable) when the read fails; nothing is cached, and the caller never treats it as
    /// a closed gate where a missing stamp could let a late publication resurrect the key (HIGH-1).
    pub(crate) fn order_stamp(
        &self,
        key: GateKey,
        now: Instant,
        renew: Duration,
        read: impl FnOnce() -> Result<CapabilityGate, NvStxError>,
    ) -> Result<OrderStamp, NvStxError> {
        let mut cached = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let fresh = cached
            .as_ref()
            .filter(|c| c.key == key && now.saturating_duration_since(c.read_at) < renew)
            .map(|c| c.gate);
        let gate = match fresh {
            Some(g) => g,
            None => read_into(&mut cached, key, now, read)?,
        };
        Ok(windowed(decide(&gate), renew))
    }

    /// S6.23 HIGH-1 (nv-stx5's C1 ruling): the decision over a gate read now, the cached one dropped first. A DELETE
    /// whose stamping transaction met another membership revision (object-io `ClearOutcome::GateMoved`) takes it once.
    ///
    /// # Errors
    /// As [`Self::order_stamp`]'s.
    pub(crate) fn fresh_stamp(
        &self,
        key: GateKey,
        now: Instant,
        read: impl FnOnce() -> Result<CapabilityGate, NvStxError>,
    ) -> Result<OrderStamp, NvStxError> {
        let mut cached = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        *cached = None;
        Ok(decide(&read_into(&mut cached, key, now, read)?))
    }
}

/// `read` the gate into `cached`; a failure caches nothing and answers the retryable refusal.
fn read_into(
    cached: &mut Option<Cached>,
    key: GateKey,
    now: Instant,
    read: impl FnOnce() -> Result<CapabilityGate, NvStxError>,
) -> Result<CapabilityGate, NvStxError> {
    match read() {
        Ok(g) => {
            *cached = Some(Cached {
                gate: g,
                read_at: now,
                key,
            });
            Ok(g)
        }
        Err(e) => {
            *cached = None;
            tracing::warn!(
                code = %e.code(),
                "S6.23: the md.cleared_at gate could not be read; a DELETE that would need its order stamp is refused \
                 (retryable)"
            );
            Err(gate_unavailable())
        }
    }
}

/// S6.23 HIGH-1 (nv-stx5's C1 ruling: a join between the gate and the stamp aborts): the order stamp of a DELETE of a
/// key with no current version, `stamp_once` being one object-io `stamp_cleared` transaction. Under the `cached`
/// decision first; when that transaction met another membership revision ([`ClearOutcome::GateMoved`], nothing
/// written), once more under a `fresh` re-read. Only a gate actually read closed skips the stamp. Answers whether a
/// stamp was written; `Ok` means the 204 may be answered.
///
/// # Errors
/// [`gate_unavailable`] (retryable, S3 503) when a gate cannot be read or the membership moved again under the retry;
/// `stamp_once`'s own. Never `Ok` with the gate open and no stamp written.
pub(crate) fn clear_ordered(
    cached: impl FnOnce() -> Result<OrderStamp, NvStxError>,
    fresh: impl FnOnce() -> Result<OrderStamp, NvStxError>,
    mut stamp_once: impl FnMut(OrderStamp) -> Result<ClearOutcome, NvStxError>,
) -> Result<bool, NvStxError> {
    match stamp_once(cached()?)? {
        ClearOutcome::Stamped => return Ok(true),
        ClearOutcome::Unstamped => return Ok(false),
        ClearOutcome::GateMoved => {}
    }
    tracing::warn!(
        "S6.23: the membership moved between the md.cleared_at gate read and a DELETE's order stamp; the gate is \
         re-read and the stamp retried once"
    );
    match stamp_once(fresh()?)? {
        ClearOutcome::Stamped => Ok(true),
        ClearOutcome::Unstamped => Ok(false),
        ClearOutcome::GateMoved => {
            tracing::warn!(
                "S6.23: the membership moved again under a DELETE's order stamp retry; refused (retryable)"
            );
            Err(gate_unavailable())
        }
    }
}

/// The retryable refusal of a DELETE whose order stamp could not be decided or written: `MD_AUTHORITY_UNAVAILABLE`
/// (kind `authority_unavailable`, retry `backoff`), which SEAM-20 renders S3 `503 ServiceUnavailable`. Never the 204.
pub(crate) fn gate_unavailable() -> NvStxError {
    NvStxError::builder(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE).build()
}

/// S6.23 (b2): a closed gate's decision carries the mark window, the renewal interval the gate is cached for (the
/// reader's window is its own renewal interval): an unstamped clear marks its bucket at most once per window.
pub(crate) fn windowed(stamp: OrderStamp, renew: Duration) -> OrderStamp {
    match stamp {
        OrderStamp::None => OrderStamp::Closed {
            mark_window_ms: u32::try_from(renew.as_millis()).unwrap_or(u32::MAX),
        },
        other => other,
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
    /// a failed read is refused retryable (503 class), never a closed gate, and caches nothing; a closed gate never stamps;
    /// a fresh read drops the cache.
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
            g.order_stamp(key, t0, renew, read(gate(true, 7))).unwrap(),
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
            )
            .unwrap(),
            OrderStamp::Gated {
                membership_revision: 7
            }
        );
        assert_eq!(reads.get(), 1);
        // the interval elapsed: re-read; S6.23 (b2): a closed gate's decision carries the mark window (the interval)
        let closed = OrderStamp::Closed {
            mark_window_ms: 5_000,
        };
        assert_eq!(
            g.order_stamp(key, t0 + renew, renew, read(gate(false, 7)))
                .unwrap(),
            closed
        );
        assert_eq!(reads.get(), 2);
        // a membership change, then a lease generation change, each drop it at once
        let moved = GateKey {
            membership_revision: 8,
            ..key
        };
        assert_eq!(
            g.order_stamp(moved, t0 + renew, renew, read(gate(true, 8)))
                .unwrap(),
            OrderStamp::Gated {
                membership_revision: 8
            }
        );
        let regen = GateKey {
            lease_generation: 4,
            ..moved
        };
        assert_eq!(
            g.order_stamp(regen, t0 + renew, renew, read(gate(false, 8)))
                .unwrap(),
            closed
        );
        assert_eq!(reads.get(), 4);
        // a failed read (the interval elapsed again): no stamp, and the old gate is dropped, nothing cached, so the next
        // DELETE reads again at once
        let later = t0 + renew + renew;
        let failing =
            || Err(NvStxError::builder(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE).build());
        let refused = g.order_stamp(regen, later, renew, failing).unwrap_err();
        assert_eq!(refused.code(), nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE);
        assert_eq!(
            crate::exec::put::engine_status(&refused),
            nv_stx_rpc::status::RpcStatus::AuthorityUnavailable
        );
        assert_eq!(
            g.order_stamp(regen, later, renew, read(gate(true, 8)))
                .unwrap(),
            OrderStamp::Gated {
                membership_revision: 8
            }
        );
        assert_eq!(reads.get(), 5);
        // HIGH-1: the fresh re-read after a moved gate reads at once, cached or not, and caches its answer
        assert_eq!(
            g.fresh_stamp(regen, later, read(gate(true, 9))).unwrap(),
            OrderStamp::Gated {
                membership_revision: 9
            }
        );
        assert_eq!(reads.get(), 6);
        assert_eq!(
            g.order_stamp(regen, later, renew, read(gate(false, 9)))
                .unwrap(),
            OrderStamp::Gated {
                membership_revision: 9
            }
        );
        assert_eq!(reads.get(), 6);
        assert!(g.fresh_stamp(regen, later, failing).is_err());
        assert_eq!(decide(&gate(false, 9)), OrderStamp::None);
        assert_eq!(windowed(OrderStamp::None, renew), closed);
        assert_eq!(
            windowed(
                OrderStamp::Gated {
                    membership_revision: 9
                },
                renew
            ),
            OrderStamp::Gated {
                membership_revision: 9
            }
        );
    }
}
