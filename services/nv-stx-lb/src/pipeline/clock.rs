//! The S3 front end's clocks (WP-D0-16 P5-3d-2, plan D4 and D6).
//!
//! - [`BoottimeClock`]: SEAM-06 `MonotonicClock` on `CLOCK_BOOTTIME`, as the trait specifies, for the grant cache's
//!   5 s staleness bound and the refetch reuse window (SEAM-14 §3.8, §3.18).
//! - [`BedClock`]: the bed's interim `QualifiedNow` producer (SEAM-06 OD-LK-25): the host's realtime clock widened by a
//!   fixed [`BED_HALF_WIDTH_MS`] on each side. It is a named exception to SEAM-06 §3.15.4 rule 8 ("the system realtime
//!   clock is never a source"), never a relaxation, and exists only in a `bed-file-identity` build on a `dev-<id>`
//!   trust domain ([`BedClock::admit`]); everywhere else there is no producer and the front end answers 503
//!   `AUZ_TIME_UNTRUSTED` (SEAM-07 §3.6.3), failing closed. Its interval serves exactly two head-time uses: CP-021's
//!   SigV4 skew check, and the credential-validity checks that read the same interval (SEAM-07 §3.9 binding check 3;
//!   the lb grant cache's `not_after_ms` bound in `signing.rs`). Both only refuse, credential validity at or past
//!   `upper`, and never extend anything. It never decides a lease, retention, Object Lock, a writer lock or a
//!   publication guard. A host clock error moves credential expiry on the bed by at most that error, which is why host
//!   clock sync is a hard dependency of the exception, enforced by the P5-3d-5 bed launcher (SEAM-06 §3.15.6).
//! - [`SyncedClock`]: the product `QualifiedNow` producer, OD-LK-25 widened to product builds (XO ruling on q89
//!   option A, 10 November 2026), for the same two head-time uses only. It reads the kernel clock through
//!   `adjtimex(2)` (`nv_stx_kernel_clock`) on every request. A clock the kernel calls unsynchronised
//!   (`TIME_ERROR` or `STA_UNSYNC`) or whose maximum error is over [`SYNC_MAX_ERROR_US`] gives no time, so the request
//!   is 503 `AUZ_TIME_UNTRUSTED`. Otherwise the interval is the kernel's: `[now - maxerror, now + maxerror]`. The source
//!   is not authenticated (SEAM-06 Step 7): a host clock rolled back can make an expired credential look valid until
//!   it is noticed. That is the ruling's accepted risk, and the reason the producer never decides retention, a lease,
//!   Object Lock or a writer lock, which stay fail-closed.
//! - [`HeadClock`]: the one the pipeline holds: the bed's producer in a bed build, the product's in every other.
//!
//! A product build has no [`BedClock`] at all (S1.23): the type, its `admit` and `HeadClock::Bed` exist only with
//! `bed-file-identity`, so a product start cannot build the system-clock producer, even as a fallback. A bed start
//! never builds [`SyncedClock`]: it and `HeadClock::Synced` exist in a product build and in the bed's tests (P8).

#[cfg(feature = "bed-file-identity")]
use nv_stx_identity::names::is_dev_trust_domain;
use nv_stx_locks::time::{MonotonicClock, QualifiedNow, TimeEvidenceId, UnixMillis};
use nv_stx_types::generation::TimePolicyGeneration;
use nv_stx_types::id::NodeId;

#[cfg(feature = "bed-file-identity")]
use crate::config::LbConfigError;
#[cfg(any(not(feature = "bed-file-identity"), test))]
use crate::kernel_time::{self, KernelRead};
#[cfg(any(not(feature = "bed-file-identity"), test))]
pub(crate) use crate::kernel_time::{SYNC_CLOCK_SOURCE, SYNC_MAX_ERROR_US};

/// The open decision the clock producers embody (their log lines name it).
pub(crate) const OD_LK_25: &str = "OD-LK-25";

/// The clock source the bed producer names in its log line (and the admission load names, `admission::CLOCK_SOURCE`).
#[cfg(feature = "bed-file-identity")]
pub(crate) const BED_CLOCK_SOURCE: &str = "system-bed";
/// SEAM-06 OD-LK-25: the bed interval's half width: `[now - 1 s, now + 1 s]`.
#[cfg(feature = "bed-file-identity")]
pub(crate) const BED_HALF_WIDTH_MS: i64 = 1_000;

/// SEAM-06 `MonotonicClock` on `CLOCK_BOOTTIME` (`time.rs`: "specified as CLOCK_BOOTTIME"), which keeps counting
/// across a suspend, so a grant cached before one is never served as fresh after it.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct BoottimeClock;

impl MonotonicClock for BoottimeClock {
    fn boottime_ns(&self) -> u64 {
        let t = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
        let s = u64::try_from(t.tv_sec).unwrap_or(0);
        let ns = u64::try_from(t.tv_nsec).unwrap_or(0);
        s.saturating_mul(1_000_000_000).saturating_add(ns)
    }
}

/// The bed's interim `QualifiedNow` producer (module documentation). Built only by [`BedClock::admit`].
#[cfg(feature = "bed-file-identity")]
#[derive(Clone, Copy, Debug)]
pub(crate) struct BedClock {
    node: NodeId,
    policy: TimePolicyGeneration,
    evidence: TimeEvidenceId,
}

#[cfg(feature = "bed-file-identity")]
impl BedClock {
    /// The producer, for the lb of `node` whose admission-signers file names `trust_domain`.
    ///
    /// # Errors
    /// [`LbConfigError::BedClock`] when `trust_domain` is not a `dev-<id>` one: the refusal is logged at error level,
    /// naming OD-LK-25 and the refused domain, and the lb does not start (exit 78).
    pub(crate) fn admit(trust_domain: &str, node: NodeId) -> Result<BedClock, LbConfigError> {
        // SEAM-06 OD-LK-25: the system clock is a source only on a dev trust domain in a bed build, never a fallback
        if !is_dev_trust_domain(trust_domain) {
            tracing::error!(
                rule = "DEP_CONFIG_INVALID",
                od = OD_LK_25,
                trust_domain,
                clock = BED_CLOCK_SOURCE,
                "the bed clock is refused outside a dev trust domain; lb.s3 is not served"
            );
            return Err(LbConfigError::BedClock {
                trust_domain: trust_domain.to_owned(),
            });
        }
        let (Some(policy), Some(evidence)) = (TimePolicyGeneration::new(1), TimeEvidenceId::new(1))
        else {
            return Err(LbConfigError::BedClock {
                trust_domain: trust_domain.to_owned(),
            });
        };
        tracing::info!(
            od = OD_LK_25,
            trust_domain,
            clock = BED_CLOCK_SOURCE,
            half_width_ms = BED_HALF_WIDTH_MS,
            "bed QualifiedNow producer: the host realtime clock, for the SigV4 skew check and head-time credential validity only (refuse-only); the host clock must be synced"
        );
        Ok(BedClock {
            node,
            policy,
            evidence,
        })
    }

    /// `[now - 1 s, now + 1 s]` on the host's realtime clock; `None` when that clock is unreadable (before the epoch).
    pub(crate) fn now(&self) -> Option<QualifiedNow> {
        // SEAM-06 OD-LK-25: the named bed exception to §3.15.4 rule 8; built only by `admit` on a dev trust domain
        #[allow(
            clippy::disallowed_methods,
            reason = "SEAM-06 OD-LK-25: the bed's interim QualifiedNow producer reads the host realtime clock"
        )]
        let now = std::time::SystemTime::now();
        let ms = now
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_millis()).ok())?;
        QualifiedNow::new(
            UnixMillis::from_millis(ms.saturating_sub(BED_HALF_WIDTH_MS)),
            UnixMillis::from_millis(ms.saturating_add(BED_HALF_WIDTH_MS)),
            self.policy,
            self.evidence,
            self.node,
        )
        .ok()
    }
}

/// The product `QualifiedNow` producer (module documentation): the kernel clock while the kernel calls it synchronised
/// within [`SYNC_MAX_ERROR_US`].
#[cfg(any(not(feature = "bed-file-identity"), test))]
#[derive(Clone, Copy)]
pub(crate) struct SyncedClock {
    node: NodeId,
    read: KernelRead,
}

#[cfg(any(not(feature = "bed-file-identity"), test))]
impl core::fmt::Debug for SyncedClock {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SyncedClock")
            .field("node", &self.node)
            .finish_non_exhaustive()
    }
}

#[cfg(any(not(feature = "bed-file-identity"), test))]
impl SyncedClock {
    /// The producer for the lb of `node` on `read` (the product start's `nv_stx_kernel_clock::read`; tests feed
    /// readings). It refuses nothing itself: every request reads the clock afresh (the product start has already
    /// refused an unsynchronised clock, exit 75).
    pub(crate) fn with_source(node: NodeId, read: KernelRead) -> SyncedClock {
        tracing::info!(
            od = OD_LK_25,
            clock = SYNC_CLOCK_SOURCE,
            max_error_us = SYNC_MAX_ERROR_US,
            "QualifiedNow producer: the kernel clock while synchronised, for the SigV4 skew check and head-time credential validity only (refuse-only)"
        );
        SyncedClock { node, read }
    }

    /// `[now - maxerror, now + maxerror]` from one kernel reading; `None` when the read fails, the kernel calls the
    /// clock unsynchronised, or the maximum error is negative or over [`SYNC_MAX_ERROR_US`].
    pub(crate) fn now(&self) -> Option<QualifiedNow> {
        // SEAM-06 OD-LK-25: unauthenticated time, gated on the kernel's own sync state and bound (widened, q89 A)
        let (lower, upper) = kernel_time::interval(self.read)?;
        // generation 1 and evidence 1, as the bed producer: the policy and evidence records arrive with SEAM-26
        QualifiedNow::new(
            UnixMillis::from_millis(lower),
            UnixMillis::from_millis(upper),
            TimePolicyGeneration::new(1)?,
            TimeEvidenceId::new(1)?,
            self.node,
        )
        .ok()
    }
}

/// The pipeline's `QualifiedNow` producer.
#[derive(Clone, Copy, Debug)]
pub(crate) enum HeadClock {
    /// The bed's (a `dev-<id>` trust domain in a `bed-file-identity` build); no product build has the variant.
    #[cfg(feature = "bed-file-identity")]
    Bed(BedClock),
    /// The product's (and the bed tests' P8 cases).
    #[cfg(any(not(feature = "bed-file-identity"), test))]
    Synced(SyncedClock),
}

impl HeadClock {
    /// The request's qualified time, or `None` (the request is 503 `AUZ_TIME_UNTRUSTED`).
    pub(crate) fn now(&self) -> Option<QualifiedNow> {
        match self {
            #[cfg(feature = "bed-file-identity")]
            HeadClock::Bed(c) => c.now(),
            #[cfg(any(not(feature = "bed-file-identity"), test))]
            HeadClock::Synced(c) => c.now(),
        }
    }
}
