//! Trusted-time value types (SEAM-06 §3.15.4, 0.2): `UnixMillis`, `TimeQuality`, `TimeEvidenceId`, `QualifiedNow`
//! and `TimeUnavailable`, with their DM-CBE encodings (SEAM-02 §3.16).
//!
//! Pure values: nothing here reads a clock (SEAM-06 INV-LK-31, INV-LK-32). The `MonotonicClock` trait (§3.15.4
//! sketch) is declared here and implemented by the binary that owns the clock. [`Evaluator`] admits sources and
//! reports the §3.15.3 state (reporting mode, WP-D0-13 tasks 5/5a); its sampler, which produces a `QualifiedNow`, and
//! the `TrustedTime` trait land with WP-M0-18's evaluator work. [`nts`] is the sans-I/O NTS client (RFC 8915) whose
//! samples the sampler will consume; it is qualified by CT-LK-45 and not yet admitted by the evaluator.
//! [`test_clock`] is the scripted producer of the `development_test_clock` kind (§3.15.6).

mod evaluator;
pub mod nts;
// §3.15.4 step 6, the peer check (TrustedTime T2)
pub mod peers;
// the product TimePolicy bar (`PATCH S/time-policy`): NTS only, at least two independent operators
pub mod policy_bar;
pub mod qualify;
// (S4.20 P2-2) the trusted time a SEAM-03 consumer_read answer carries (SEAM-06 owner nv-stx8's Q5)
pub mod read_time;
// the development test clock's scripted producer
pub mod test_clock;

use core::num::NonZeroU64;

pub use evaluator::{Evaluator, SourceKind, SourceRefusal, TimeSource};
pub use qualify::{Qualifier, SourceSample, TimePolicyParams};
pub use read_time::{ReadTime, ReadTimeRefusal};

use nv_stx_types::DomainError;
use nv_stx_types::canon::{Cbe, Reader, Writer};
use nv_stx_types::generation::TimePolicyGeneration;
use nv_stx_types::id::NodeId;

/// Milliseconds since 1970-01-01T00:00:00Z (UTC). DM-CBE: `i64`, big-endian.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnixMillis(i64);

impl UnixMillis {
    /// An instant from its millisecond value.
    pub const fn from_millis(ms: i64) -> Self {
        Self(ms)
    }

    /// The millisecond value.
    pub const fn as_millis(self) -> i64 {
        self.0
    }

    /// `self + ms`, or `None` on overflow (never a wrap). A caller on the protective side treats `None` as "never".
    pub fn checked_add_ms(self, ms: u64) -> Option<Self> {
        i64::try_from(ms)
            .ok()
            .and_then(|d| self.0.checked_add(d))
            .map(Self)
    }

    /// `later - self` in milliseconds, or 0 when `later <= self`.
    pub fn saturating_ms_until(self, later: Self) -> u64 {
        // i128 holds every difference of two i64 values, so this cannot overflow
        let d = i128::from(later.0) - i128::from(self.0);
        u64::try_from(d.max(0)).unwrap_or(u64::MAX)
    }
}

impl Cbe for UnixMillis {
    fn encode(&self, w: &mut Writer) {
        w.i64(self.0);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Ok(Self(r.i64()?))
    }
}

/// Where a recorded instant came from (`u8` on the wire). A recorded instant of any quality is informational and
/// never decides an expiry, lease or retention (SEAM-06 §3.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TimeQuality {
    /// 1: the instant is a `QualifiedNow::lower`.
    Qualified,
    /// 2: no qualified time was available.
    Unqualified,
    /// 3: the development test clock (SEAM-06 §3.15.6).
    TestClock,
}

impl TimeQuality {
    /// The wire code.
    pub const fn code(self) -> u8 {
        match self {
            Self::Qualified => 1,
            Self::Unqualified => 2,
            Self::TestClock => 3,
        }
    }

    /// The quality for a wire code; `None` for 0 and every unassigned code.
    // SEAM-06 INV-LK-51: an unknown value is refused, never defaulted.
    pub const fn from_code(c: u8) -> Option<Self> {
        match c {
            1 => Some(Self::Qualified),
            2 => Some(Self::Unqualified),
            3 => Some(Self::TestClock),
            _ => None,
        }
    }
}

impl Cbe for TimeQuality {
    fn encode(&self, w: &mut Writer) {
        w.u8(self.code());
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Self::from_code(r.u8()?).ok_or(DomainError::MalformedEncoding)
    }
}

/// The evaluator's qualification round on its node; unique together with [`QualifiedNow::node`]. A SEAM-06 scalar,
/// not a SEAM-02 ID kind. DM-CBE: `u64`, 0 refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TimeEvidenceId(NonZeroU64);

impl TimeEvidenceId {
    /// A round number; 0 gives `None`.
    pub const fn new(v: u64) -> Option<Self> {
        match NonZeroU64::new(v) {
            Some(n) => Some(Self(n)),
            None => None,
        }
    }

    /// The value.
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

impl Cbe for TimeEvidenceId {
    fn encode(&self, w: &mut Writer) {
        w.u64(self.get());
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        // SEAM-06 INV-LK-51: a zero evidence id is refused, never defaulted
        Self::new(r.u64()?).ok_or(DomainError::MalformedEncoding)
    }
}

/// Qualified time: the true time lies in `[lower, upper]` (SEAM-06 §3.15.4). Built only through [`QualifiedNow::new`],
/// so `lower <= upper` always holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct QualifiedNow {
    lower: UnixMillis,
    upper: UnixMillis,
    policy_generation: TimePolicyGeneration,
    evidence: TimeEvidenceId,
    node: NodeId,
}

/// `QualifiedNow::new` was given `lower > upper`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvertedInterval;

impl core::fmt::Display for InvertedInterval {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("a qualified time interval needs lower <= upper")
    }
}

impl std::error::Error for InvertedInterval {}

impl QualifiedNow {
    /// The interval `[lower, upper]` (`lower == upper` is valid).
    ///
    /// # Errors
    /// [`InvertedInterval`] when `lower > upper`.
    pub fn new(
        lower: UnixMillis,
        upper: UnixMillis,
        policy_generation: TimePolicyGeneration,
        evidence: TimeEvidenceId,
        node: NodeId,
    ) -> Result<Self, InvertedInterval> {
        if lower > upper {
            return Err(InvertedInterval);
        }
        Ok(Self {
            lower,
            upper,
            policy_generation,
            evidence,
            node,
        })
    }

    /// The earliest possible true time.
    pub const fn lower(&self) -> UnixMillis {
        self.lower
    }

    /// The latest possible true time.
    pub const fn upper(&self) -> UnixMillis {
        self.upper
    }

    /// The time policy generation the evaluator qualified under.
    pub const fn policy_generation(&self) -> TimePolicyGeneration {
        self.policy_generation
    }

    /// The evaluator's qualification round.
    pub const fn evidence(&self) -> TimeEvidenceId {
        self.evidence
    }

    /// The node whose evaluator qualified the time.
    pub const fn node(&self) -> NodeId {
        self.node
    }

    /// True time is certainly at or after `t` (`lower >= t`): retention and token expiry.
    // SEAM-06 INV-LK-35: expiry uses the qualified lower bound.
    pub fn definitely_reached(&self, t: UnixMillis) -> bool {
        self.lower >= t
    }

    /// True time is certainly after `t` (`lower > t`): a rule that says "passes" (SEAM-22 lease liveness).
    // SEAM-06 INV-LK-35: the "surely past" side is the qualified lower bound.
    pub fn definitely_after(&self, t: UnixMillis) -> bool {
        self.lower > t
    }

    /// True time may be at or after `t` (`upper >= t`): presigned and admission expiry; a new retain-until must
    /// satisfy `!possibly_reached(date)`.
    // SEAM-06 INV-LK-35: time-derived limits use the qualified upper bound.
    pub fn possibly_reached(&self, t: UnixMillis) -> bool {
        self.upper >= t
    }
}

impl Cbe for QualifiedNow {
    /// 48 bytes, no struct header (an embedded value, as `ProfileRef`): lower i64, upper i64, policy_generation u64,
    /// evidence u64, node 16 bytes (SEAM-06 §3.15.4).
    fn encode(&self, w: &mut Writer) {
        self.lower.encode(w);
        self.upper.encode(w);
        self.policy_generation.encode(w);
        self.evidence.encode(w);
        self.node.encode(w);
    }
    // SEAM-06 INV-LK-51: every rule is re-checked on decode; a malformed value is refused, never clamped.
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        let lower = UnixMillis::decode(r)?;
        let upper = UnixMillis::decode(r)?;
        let policy_generation = TimePolicyGeneration::decode(r)?;
        let evidence = TimeEvidenceId::decode(r)?;
        let node = NodeId::decode(r)?;
        Self::new(lower, upper, policy_generation, evidence, node)
            .map_err(|_| DomainError::MalformedEncoding)
    }
}

/// Why the node has no qualified time (SEAM-06 §3.15.3); returned by `TrustedTime::now()` in every state but
/// `Qualified`. Callers treat every value alike (expiry blocked, time-dependent writes rejected with
/// `LK_TIME_UNQUALIFIED`); the state is for status and audit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TimeUnavailable {
    /// The evaluator state.
    pub state: TimeState,
}

/// The §3.15.3 evaluator states other than `Qualified`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TimeState {
    /// No policy loaded or sources unreachable.
    Unqualified,
    /// Sampling, not yet enough agreeing sources.
    Qualifying,
    /// Uncertainty past its bound or evidence too old.
    Degraded,
    /// An alarm; cleared only by an `S/time-verifications` job.
    Blocked(BlockReason),
}

/// The §3.15.3 alarms (§3.15.4 steps 3, 5, 6 and 8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BlockReason {
    /// The qualified interval moved below the rollback tolerance.
    Rollback,
    /// A step beyond the maximum forward step.
    ForwardJump,
    /// Too few sources agree.
    SourceDisagreement,
    /// A peer's published interval does not overlap within the bound.
    PeerDisagreement,
    /// A realtime discontinuity relative to `CLOCK_BOOTTIME`.
    Discontinuity,
}

/// Observer-local elapsed time (SEAM-06 §3.15.4 sketch, §3.11): `CLOCK_BOOTTIME` in nanoseconds, which keeps counting
/// across suspend and never moves backwards. The only clock `nv-stx-locks` reads besides `TrustedTime`-qualified
/// time (§3.2): the crate itself reads no clock, so the implementation lives in the binary that owns the clock.
// SEAM-06 INV-LK-36: orphan detection compares an unchanged `heartbeat_seq` over this observer-local elapsed time and
// never compares wall clocks across nodes; a value is meaningful only against another value from the same observer
pub trait MonotonicClock: Send + Sync {
    /// Nanoseconds of `CLOCK_BOOTTIME` on this node.
    fn boottime_ns(&self) -> u64;
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    /// A fixed-step fake: the trait is object-safe and usable behind `&dyn` and `Arc<dyn>` across threads, which is how
    /// the sweeper (INV-LK-36) will hold it.
    struct Stepping(std::sync::atomic::AtomicU64);
    impl MonotonicClock for Stepping {
        fn boottime_ns(&self) -> u64 {
            self.0
                .fetch_add(1_000, std::sync::atomic::Ordering::Relaxed)
        }
    }

    #[test]
    fn monotonic_clock_is_object_safe_send_sync_and_elapsed_is_observer_local() {
        fn elapsed(c: &dyn MonotonicClock, since: u64) -> u64 {
            c.boottime_ns().saturating_sub(since)
        }
        let c: std::sync::Arc<dyn MonotonicClock> = std::sync::Arc::new(Stepping(5_000.into()));
        let t0 = c.boottime_ns();
        let c2 = std::sync::Arc::clone(&c);
        let t1 = std::thread::spawn(move || c2.boottime_ns()).join().unwrap();
        assert!(t1 > t0, "readings from one observer never go backwards");
        assert_eq!(elapsed(c.as_ref(), t1), 1_000);
        // a reading from another observer's clock is not comparable: elapsed never goes negative, it saturates at 0
        assert_eq!(elapsed(c.as_ref(), u64::MAX), 0);
    }

    const NODE: [u8; 16] = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x77,
    ];

    fn qn(lower: i64, upper: i64) -> Result<QualifiedNow, InvertedInterval> {
        QualifiedNow::new(
            UnixMillis::from_millis(lower),
            UnixMillis::from_millis(upper),
            TimePolicyGeneration::new(7).unwrap(),
            TimeEvidenceId::new(42).unwrap(),
            NodeId::from_bytes(NODE).unwrap(),
        )
    }

    /// CT-LK-47: the interval invariant (DENY `lower > upper`, PRESERVE `lower == upper` and `lower < upper`).
    #[test]
    fn ct_lk_47_interval_invariant() {
        assert_eq!(qn(10, 9), Err(InvertedInterval));
        let point = qn(10, 10).unwrap();
        assert_eq!(
            (point.lower().as_millis(), point.upper().as_millis()),
            (10, 10)
        );
        let q = qn(10, 20).unwrap();
        assert_eq!(q.policy_generation().get(), 7);
        assert_eq!(q.evidence().get(), 42);
        assert_eq!(q.node().as_bytes(), &NODE);
    }

    /// CT-LK-47, INV-LK-35: inside the uncertainty interval only the "possibly" side holds; at the bounds each
    /// primitive flips exactly where its definition says.
    #[test]
    fn ct_lk_47_protective_sides() {
        let q = qn(100, 200).unwrap();
        let t = |ms| UnixMillis::from_millis(ms);
        // t inside (lower, upper]: possibly reached, not definitely
        assert!(!q.definitely_reached(t(150)));
        assert!(!q.definitely_after(t(150)));
        assert!(q.possibly_reached(t(150)));
        // at lower: reached (>=), not after (>)
        assert!(q.definitely_reached(t(100)));
        assert!(!q.definitely_after(t(100)));
        assert!(q.definitely_after(t(99)));
        // at upper: possibly reached; one past upper: not
        assert!(q.possibly_reached(t(200)));
        assert!(!q.possibly_reached(t(201)));
        // a new retain-until must exceed upper
        assert!(
            q.possibly_reached(t(200)),
            "200 is not a valid new retain-until"
        );
        assert!(!q.possibly_reached(t(201)), "201 is");
    }

    /// CT-LK-47: checked arithmetic never wraps.
    #[test]
    fn ct_lk_47_arithmetic() {
        let a = UnixMillis::from_millis(1_000);
        assert_eq!(a.checked_add_ms(500), Some(UnixMillis::from_millis(1_500)));
        assert_eq!(UnixMillis::from_millis(i64::MAX).checked_add_ms(1), None);
        assert_eq!(a.checked_add_ms(u64::MAX), None);
        assert_eq!(a.saturating_ms_until(UnixMillis::from_millis(1_250)), 250);
        assert_eq!(a.saturating_ms_until(UnixMillis::from_millis(1_000)), 0);
        assert_eq!(a.saturating_ms_until(UnixMillis::from_millis(-5)), 0);
        assert_eq!(
            UnixMillis::from_millis(i64::MIN)
                .saturating_ms_until(UnixMillis::from_millis(i64::MAX)),
            u64::MAX
        );
    }

    /// CT-LK-47: `TimeQuality` codes 1-3 decode; 0, 4 and 255 are refused; `TimeEvidenceId` refuses 0.
    #[test]
    fn ct_lk_47_codes() {
        for q in [
            TimeQuality::Qualified,
            TimeQuality::Unqualified,
            TimeQuality::TestClock,
        ] {
            assert_eq!(TimeQuality::from_cbe_slice(&q.to_cbe_vec()), Ok(q));
        }
        assert_eq!(TimeQuality::Qualified.to_cbe_vec(), [1]);
        for bad in [0u8, 4, 255] {
            assert_eq!(
                TimeQuality::from_cbe_slice(&[bad]),
                Err(DomainError::MalformedEncoding)
            );
        }
        assert_eq!(TimeEvidenceId::new(0), None);
        assert_eq!(
            TimeEvidenceId::from_cbe_slice(&[0; 8]),
            Err(DomainError::MalformedEncoding)
        );
    }

    /// CT-LK-47 golden: the 48 bytes come from an independent reference, Python
    /// `struct.pack('>qqQQ', 1793577600000, 1793577601500, 7, 42) + bytes.fromhex('0123456789abcdef0011223344556677')`.
    const GOLDEN: &str = "000001a1998e4400000001a1998e49dc0000000000000007000000000000002a0123456789abcdef0011223344556677";

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn ct_lk_47_dm_cbe_golden_and_refusals() {
        let q = qn(1_793_577_600_000, 1_793_577_601_500).unwrap();
        let golden = unhex(GOLDEN);
        assert_eq!(golden.len(), 48);
        assert_eq!(
            q.to_cbe_vec(),
            golden,
            "PRESERVE: encoding equals the reference"
        );
        assert_eq!(QualifiedNow::from_cbe_slice(&golden), Ok(q));

        // DENY: lower > upper (swap the two i64 fields)
        let mut swapped = golden.clone();
        swapped[..8].copy_from_slice(&golden[8..16]);
        swapped[8..16].copy_from_slice(&golden[..8]);
        assert_eq!(
            QualifiedNow::from_cbe_slice(&swapped),
            Err(DomainError::MalformedEncoding)
        );
        // DENY: zero generation, zero evidence, nil node, trailing byte, truncation
        let mut zero_gen = golden.clone();
        zero_gen[16..24].fill(0);
        assert!(QualifiedNow::from_cbe_slice(&zero_gen).is_err());
        let mut zero_ev = golden.clone();
        zero_ev[24..32].fill(0);
        assert!(QualifiedNow::from_cbe_slice(&zero_ev).is_err());
        let mut nil_node = golden.clone();
        nil_node[32..48].fill(0);
        assert_eq!(
            QualifiedNow::from_cbe_slice(&nil_node),
            Err(DomainError::InvalidId)
        );
        let mut trailing = golden.clone();
        trailing.push(0);
        assert!(QualifiedNow::from_cbe_slice(&trailing).is_err());
        assert!(QualifiedNow::from_cbe_slice(&golden[..47]).is_err());
        // a negative instant (before 1970) round-trips as two's complement
        let early = qn(-1, 0).unwrap();
        assert_eq!(&early.to_cbe_vec()[..8], &[0xff; 8]);
        assert_eq!(QualifiedNow::from_cbe_slice(&early.to_cbe_vec()), Ok(early));
    }
}
