//! Leases on the client's monotonic clock (SEAM-15 §3.11.1 "Local deadline", §3.11.2).
//!
//! A [`Lease`] is the client's record of one `LeaseGrant`: its identifiers and a `local_deadline` on `CLOCK_BOOTTIME`
//! (SEAM-06 [`MonotonicClock`]), fixed when the lease is built and never moved afterwards. The deadline is anchored at
//! the first send of the request ([`LeaseRequest`] keeps that instant across retries of the same `request_id`), never
//! at receipt, so neither latency, a slow server, a retry nor a pause can make it later than the KMS's own deadline.
//! There is no `extend`: a renewal is a new `AcquireLease` that yields a new [`Lease`].
//!
//! No key material is held here: the lease carries identifiers, versions and the deadline only. Pool DEKs live in the
//! client's locked arena, beside their lease, in a [`crate::pool::DekBatch`] (slice 2a).

use core::time::Duration;

use nv_stx_kms_proto::keyref::{KeyDomain, KeyRef};
use nv_stx_kms_proto::lease_types::AuthorityStamp;
use nv_stx_kms_proto::messages::working_key_len;

/// (S4.12b C2b-2) The lease-request vocabulary a consumer that links only this crate needs to build a
/// [`LeaseRequest`] (storage's manifest-auth working-key lease).
pub use nv_stx_kms_proto::keyref::KeyVersion;
pub use nv_stx_kms_proto::lease_types::KeySelector;
pub use nv_stx_kms_proto::registry::{KeyOps, ReleaseMode};
use nv_stx_locks::MonotonicClock;
use nv_stx_types::id::{KeyRequestId, LeaseId};

use crate::KeyError;

/// Nanoseconds per millisecond.
const NS_PER_MS: u64 = 1_000_000;
/// The floor of the drift margin (SEAM-15 §3.11.1: `drift_margin_ms = max(1 000, ttl_ms / 1 000)`).
const DRIFT_MARGIN_FLOOR_MS: u64 = 1_000;
/// The drift margin's rate, 1 000 ppm (`ttl_ms / 1 000`).
const DRIFT_MARGIN_DIVISOR: u64 = 1_000;

/// A reading of this node's `CLOCK_BOOTTIME` in nanoseconds (SEAM-06 [`MonotonicClock`]). Meaningful only against
/// another reading of the same clock on the same node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MonoInstant(u64);

impl MonoInstant {
    /// The clock's current reading.
    #[must_use]
    pub fn now(clock: &dyn MonotonicClock) -> MonoInstant {
        // SEAM-15 INV-KEY-42: CLOCK_BOOTTIME keeps counting while the process is stopped, paused or suspended, so a
        // pause never suspends a lease
        MonoInstant(clock.boottime_ns())
    }

    /// The reading in nanoseconds.
    #[must_use]
    pub const fn as_nanos(self) -> u64 {
        self.0
    }

    /// The instant from a nanosecond reading (for tests and for a binary that reads the clock itself).
    #[must_use]
    pub const fn from_nanos(ns: u64) -> MonoInstant {
        MonoInstant(ns)
    }
}

/// `local_deadline = t_send + ttl_ms - max(1 000, ttl_ms / 1 000)` (SEAM-15 §3.11.1). A TTL no longer than the margin
/// gives `t_send`, a lease that is already expired.
fn local_deadline(t_send: MonoInstant, ttl_ms: u32) -> MonoInstant {
    let ttl = u64::from(ttl_ms);
    let margin = DRIFT_MARGIN_FLOOR_MS.max(ttl / DRIFT_MARGIN_DIVISOR);
    let usable_ns = ttl.saturating_sub(margin).saturating_mul(NS_PER_MS);
    MonoInstant(t_send.0.saturating_add(usable_ns))
}

/// One `AcquireLease` to send, and every retry of it (SEAM-15 §3.13 row `0x0010`: a retry repeats the `request_id`
/// and the body). Not `Clone`: a copy would forget the first send.
#[derive(Debug)]
pub struct LeaseRequest {
    pub(crate) request_id: KeyRequestId,
    pub(crate) domain: KeyDomain,
    pub(crate) selector: KeySelector,
    pub(crate) ops: KeyOps,
    pub(crate) mode: ReleaseMode,
    pub(crate) requested_ttl_ms: u32,
    /// The instant the first attempt was sent; set once, never moved.
    first_sent: Option<MonoInstant>,
}

impl LeaseRequest {
    /// A request for `ops` on `domain`'s selected key, for at most `requested_ttl_ms`. Its `request_id` is minted here
    /// from the OS random source and is never caller-supplied, so the only way to repeat an ID is to retry this same
    /// request, whose deadline anchor stays its first send.
    ///
    /// # Errors
    /// [`KeyError::ModeNotSupported`] for [`ReleaseMode::LeasedWorkingKey`] on a purpose that leases no working key
    /// (`key-record-verify`, public only). A mode-1 request is sent only by
    /// [`crate::session::KmsSession::acquire_working_key`], which lands the key in a locked slot (SEAM-15 INV-KEY-12).
    /// [`KeyError::RequestIdUnavailable`] if the random source fails.
    pub fn new(
        domain: KeyDomain,
        selector: KeySelector,
        ops: KeyOps,
        mode: ReleaseMode,
        requested_ttl_ms: u32,
    ) -> Result<LeaseRequest, KeyError> {
        if mode == ReleaseMode::LeasedWorkingKey && working_key_len(domain.purpose()).is_none() {
            return Err(KeyError::ModeNotSupported);
        }
        // SEAM-15 INV-KEY-07: a fresh ID per request; a caller-chosen ID could repeat across two requests, and a
        // deduplicating KMS would answer the second with the first's lease while the client anchored it later
        let mut bytes = [0u8; 16];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut bytes)
            .map_err(|_| KeyError::RequestIdUnavailable)?;
        let request_id =
            KeyRequestId::from_bytes(bytes).map_err(|_| KeyError::RequestIdUnavailable)?;
        Ok(LeaseRequest {
            request_id,
            domain,
            selector,
            ops,
            mode,
            requested_ttl_ms,
            first_sent: None,
        })
    }

    /// The request's ID (every retry repeats it).
    #[must_use]
    pub const fn request_id(&self) -> KeyRequestId {
        self.request_id
    }

    /// The instant the first attempt was sent, if one was.
    #[must_use]
    pub const fn first_sent(&self) -> Option<MonoInstant> {
        self.first_sent
    }

    /// Records a send at `now` and returns the anchor of the deadline: the first send's instant. A retry keeps it.
    pub(crate) fn mark_sent(&mut self, now: MonoInstant) -> MonoInstant {
        // SEAM-15 INV-KEY-07: a retry repeats the request_id and the KMS answers with the same lease, so the anchor
        // stays the first send; a later anchor would extend the lease by the retry's delay
        *self.first_sent.get_or_insert(now)
    }
}

/// A granted lease (SEAM-15 §3.11.1 `LeaseInfo`, without material). Not `Clone` and immutable: nothing moves its
/// deadline. Renewal is a new `AcquireLease` and a new `Lease`.
#[derive(Debug, PartialEq, Eq)]
pub struct Lease {
    lease_id: LeaseId,
    key: KeyRef,
    ops: KeyOps,
    mode: ReleaseMode,
    stamp: AuthorityStamp,
    policy_generation: u64,
    revocation_seq: u64,
    version_state: u32,
    ttl_ms: u32,
    anchor: MonoInstant,
    deadline: MonoInstant,
}

/// The granted values a [`Lease`] is built from (checked by the session).
pub(crate) struct GrantFacts {
    pub(crate) lease_id: LeaseId,
    pub(crate) key: KeyRef,
    pub(crate) ops: KeyOps,
    pub(crate) mode: ReleaseMode,
    pub(crate) stamp: AuthorityStamp,
    pub(crate) policy_generation: u64,
    pub(crate) revocation_seq: u64,
    pub(crate) version_state: u32,
    pub(crate) ttl_ms: u32,
}

impl Lease {
    /// The lease for a grant answering `req`, whose first attempt was sent at `anchor`.
    pub(crate) fn from_grant(g: GrantFacts, requested_ttl_ms: u32, anchor: MonoInstant) -> Lease {
        // SEAM-15 INV-KEY-30: the deadline is the client's monotonic send instant plus the smaller of the granted and
        // the requested TTL, less the drift margin; receipt time and the wall clock never enter it
        let ttl_ms = g.ttl_ms.min(requested_ttl_ms);
        Lease {
            lease_id: g.lease_id,
            key: g.key,
            ops: g.ops,
            mode: g.mode,
            stamp: g.stamp,
            policy_generation: g.policy_generation,
            revocation_seq: g.revocation_seq,
            version_state: g.version_state,
            ttl_ms,
            anchor,
            deadline: local_deadline(anchor, ttl_ms),
        }
    }

    /// The lease ID.
    #[must_use]
    pub const fn lease_id(&self) -> LeaseId {
        self.lease_id
    }

    /// The leased key version.
    #[must_use]
    pub const fn key(&self) -> &KeyRef {
        &self.key
    }

    /// The granted operations.
    #[must_use]
    pub const fn ops(&self) -> KeyOps {
        self.ops
    }

    /// The release mode.
    #[must_use]
    pub const fn mode(&self) -> ReleaseMode {
        self.mode
    }

    /// The authority stamp the grant was issued under.
    #[must_use]
    pub const fn stamp(&self) -> AuthorityStamp {
        self.stamp
    }

    /// The key-policy generation (SEAM-02 `KeyPolicyGeneration`).
    #[must_use]
    pub const fn policy_generation(&self) -> u64 {
        self.policy_generation
    }

    /// The authority's revocation sequence at issue.
    #[must_use]
    pub const fn revocation_seq(&self) -> u64 {
        self.revocation_seq
    }

    /// The version state code (`VERSION_STATE_ACTIVE` or `VERSION_STATE_DECRYPT_ONLY`).
    #[must_use]
    pub const fn version_state(&self) -> u32 {
        self.version_state
    }

    /// The TTL the deadline was computed from: the smaller of the granted and the requested TTL.
    #[must_use]
    pub const fn ttl_ms(&self) -> u32 {
        self.ttl_ms
    }

    /// The instant the deadline is anchored at: the first send of the request.
    #[must_use]
    pub const fn anchor(&self) -> MonoInstant {
        self.anchor
    }

    /// The `local_deadline`.
    #[must_use]
    pub const fn deadline(&self) -> MonoInstant {
        self.deadline
    }

    /// Whether the lease may still be used at `now`.
    #[must_use]
    pub fn is_live(&self, now: MonoInstant) -> bool {
        now < self.deadline
    }

    /// The time left at `now`; zero once the deadline has passed.
    #[must_use]
    pub fn remaining(&self, now: MonoInstant) -> Duration {
        Duration::from_nanos(self.deadline.0.saturating_sub(now.0))
    }

    /// Admits one use of the lease at `now`.
    ///
    /// # Errors
    /// [`KeyError::LeaseExpired`] at or after the deadline: access fails closed and only a new `AcquireLease` with
    /// full checks gives a usable lease.
    pub fn check_live(&self, now: MonoInstant) -> Result<(), KeyError> {
        // SEAM-15 INV-KEY-07: nothing is usable after local_deadline; no timeout, outage or retry extends it
        if self.is_live(now) {
            Ok(())
        } else {
            Err(KeyError::LeaseExpired)
        }
    }

    /// Admits one use at the clock's current reading ([`Self::check_live`]).
    ///
    /// # Errors
    /// [`KeyError::LeaseExpired`].
    pub fn check_live_on(&self, clock: &dyn MonotonicClock) -> Result<(), KeyError> {
        self.check_live(MonoInstant::now(clock))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deadline_is_send_plus_ttl_less_the_drift_margin() {
        let t = MonoInstant::from_nanos(5 * NS_PER_MS);
        // 600 s: margin 1 s (the floor)
        assert_eq!(
            local_deadline(t, 600_000),
            MonoInstant::from_nanos((5 + 599_000) * NS_PER_MS)
        );
        // 3 000 s: margin 3 s (1 000 ppm)
        assert_eq!(
            local_deadline(t, 3_000_000),
            MonoInstant::from_nanos((5 + 2_997_000) * NS_PER_MS)
        );
        // a TTL within the margin is expired at send
        assert_eq!(local_deadline(t, 1_000), t);
        assert_eq!(local_deadline(t, 1), t);
    }

    #[test]
    fn deadline_saturates_instead_of_wrapping() {
        let t = MonoInstant::from_nanos(u64::MAX - 1);
        assert_eq!(
            local_deadline(t, u32::MAX),
            MonoInstant::from_nanos(u64::MAX)
        );
    }
}
