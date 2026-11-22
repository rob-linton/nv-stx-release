//! (S4.20 P2-2; SEAM-06 owner nv-stx8's Q5 conditions (a)-(f), SEAM-16 owner nv-stx6's Q7 conditions (1)-(3), SEAM-03
//! owner nv-stx5's Q1, 19 November 2026) [`ReadTime`]: the trusted time a SEAM-03 outbox `consumer_read` answer carries,
//! sampled by the storage host from its own `TrustedTime::now()` before it opens the read snapshot.
//!
//! - Wire form (condition (a)): the 48-byte DM-CBE [`QualifiedNow`] (`lower`, `upper`, `policy_generation`,
//!   `evidence`, `node`), the [`TimeQuality`] code as one byte and the node's development flag. No raw
//!   `(lower_ms, upper_ms)` pair, snapshot handle, MD revision or lease travels with it (SEAM-16 condition (3)).
//! - Present only for `Qualified` time, or for the development test clock while the node's development epoch is active
//!   ([`ReadTime::sampled`]); `Unqualified` or unavailable time is absent, never the wall clock (SEAM-16 condition (2),
//!   R3 revised).
//! - The consumer decodes it through [`ReadTime::from_wire`], which rebuilds the instant through
//!   [`QualifiedNow::new`] and refuses an unknown quality code, never defaulting it (condition (a); INV-LK-51).
//! - Use: interval closure only (condition (d)), compared through [`QualifiedNow::definitely_reached`] (condition (b)),
//!   as of the read that carried it, never extrapolated with local elapsed time (condition (f)).
//!
//! Pure: nothing here reads a clock (INV-LK-31).

use nv_stx_types::canon::Cbe;

use super::{QualifiedNow, TimeQuality};

/// Length of the DM-CBE [`QualifiedNow`] a [`ReadTime`] carries.
pub const QUALIFIED_NOW_LEN: usize = 48;

/// The trusted time of one consumer read (module docs). Built only by [`ReadTime::sampled`] or
/// [`ReadTime::from_wire`], so it is always `Qualified`, or `TestClock` with the development flag set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ReadTime {
    now: QualifiedNow,
    quality: TimeQuality,
    development: bool,
}

/// Why [`ReadTime::from_wire`] refused a carried read time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadTimeRefusal {
    /// The `QualifiedNow` bytes are not one valid 48-byte DM-CBE value (`lower > upper`, a zero generation or
    /// evidence, a nil node, a wrong length).
    Malformed,
    /// The quality code is no registered `TimeQuality` (0, or 4 and above).
    UnknownQuality,
    /// The quality is `Unqualified`: a read time is never carried for unqualified time.
    Unqualified,
    /// The development test clock without the development flag (R3 revised).
    TestClockWithoutDevelopment,
}

impl core::fmt::Display for ReadTimeRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "read time: the QualifiedNow bytes are malformed",
            Self::UnknownQuality => "read time: an unknown quality code",
            Self::Unqualified => "read time: unqualified time is never carried",
            Self::TestClockWithoutDevelopment => {
                "read time: the test clock without the development flag"
            }
        })
    }
}

impl std::error::Error for ReadTimeRefusal {}

/// Whether `quality` with the `development` flag may be carried (module docs).
fn admitted(quality: TimeQuality, development: bool) -> Result<(), ReadTimeRefusal> {
    match quality {
        TimeQuality::Qualified => Ok(()),
        TimeQuality::TestClock if development => Ok(()),
        TimeQuality::TestClock => Err(ReadTimeRefusal::TestClockWithoutDevelopment),
        TimeQuality::Unqualified => Err(ReadTimeRefusal::Unqualified),
    }
}

impl ReadTime {
    /// The read time of a `TrustedTime::now()` sample `now` of quality `quality`, on a node whose development epoch
    /// is active iff `development`; `None` (absent) for `Unqualified`, and for the test clock without `development`.
    #[must_use]
    pub fn sampled(now: QualifiedNow, quality: TimeQuality, development: bool) -> Option<Self> {
        admitted(quality, development).ok().map(|()| Self {
            now,
            quality,
            development,
        })
    }

    /// The qualified instant interval.
    #[must_use]
    pub const fn now(&self) -> &QualifiedNow {
        &self.now
    }

    /// `Qualified` or `TestClock`.
    #[must_use]
    pub const fn quality(&self) -> TimeQuality {
        self.quality
    }

    /// The node's development epoch was active when storage sampled it.
    #[must_use]
    pub const fn development(&self) -> bool {
        self.development
    }

    /// The wire form: the 48-byte DM-CBE `QualifiedNow`, the `TimeQuality` code and the development flag.
    #[must_use]
    pub fn to_wire(&self) -> ([u8; QUALIFIED_NOW_LEN], u8, bool) {
        // SEAM-06 INV-LK-51: the DM-CBE QualifiedNow, its quality code and the flag, nothing derived from them
        let mut bytes = [0u8; QUALIFIED_NOW_LEN];
        let v = self.now.to_cbe_vec();
        // QualifiedNow's DM-CBE form is exactly 48 bytes (SEAM-06 §3.15.4)
        for (b, x) in bytes.iter_mut().zip(v) {
            *b = x;
        }
        (bytes, self.quality.code(), self.development)
    }

    /// The read time a consumer read carried, decoded.
    ///
    /// # Errors
    /// [`ReadTimeRefusal::Malformed`] when `now` is not one valid DM-CBE `QualifiedNow` (rebuilt through
    /// [`QualifiedNow::new`]), [`ReadTimeRefusal::UnknownQuality`] for an unregistered code, and the refusals of
    /// [`ReadTime::sampled`]'s rule.
    pub fn from_wire(now: &[u8], quality: u8, development: bool) -> Result<Self, ReadTimeRefusal> {
        // SEAM-06 INV-LK-51: every rule re-checked; an unknown code is refused, never defaulted, a value never clamped
        let quality = TimeQuality::from_code(quality).ok_or(ReadTimeRefusal::UnknownQuality)?;
        if now.len() != QUALIFIED_NOW_LEN {
            return Err(ReadTimeRefusal::Malformed);
        }
        let now = QualifiedNow::from_cbe_slice(now).map_err(|_| ReadTimeRefusal::Malformed)?;
        admitted(quality, development)?;
        Ok(Self {
            now,
            quality,
            development,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::time::{TimeEvidenceId, UnixMillis};
    use nv_stx_types::generation::TimePolicyGeneration;
    use nv_stx_types::id::NodeId;

    fn qn(lower: i64, upper: i64) -> QualifiedNow {
        QualifiedNow::new(
            UnixMillis::from_millis(lower),
            UnixMillis::from_millis(upper),
            TimePolicyGeneration::new(7).unwrap(),
            TimeEvidenceId::new(42).unwrap(),
            NodeId::from_bytes([0x5A; 16]).unwrap(),
        )
        .unwrap()
    }

    /// Present for Qualified (with or without the development flag) and for the test clock with it; absent for
    /// Unqualified and for the test clock without it.
    #[test]
    fn s420_p2_2_sampled_presence() {
        let q = qn(1_000, 1_250);
        assert!(ReadTime::sampled(q, TimeQuality::Qualified, false).is_some());
        assert!(ReadTime::sampled(q, TimeQuality::Qualified, true).is_some());
        assert!(ReadTime::sampled(q, TimeQuality::TestClock, true).is_some());
        assert_eq!(ReadTime::sampled(q, TimeQuality::TestClock, false), None);
        assert_eq!(ReadTime::sampled(q, TimeQuality::Unqualified, true), None);
        assert_eq!(ReadTime::sampled(q, TimeQuality::Unqualified, false), None);
    }

    /// CT-LK-47: the wire form is the DM-CBE QualifiedNow (48 B), the quality code and the flag; it round-trips.
    #[test]
    fn s420_p2_2_wire_round_trip() {
        let rt = ReadTime::sampled(qn(1_000, 1_250), TimeQuality::Qualified, false).unwrap();
        let (bytes, code, dev) = rt.to_wire();
        assert_eq!(bytes.to_vec(), qn(1_000, 1_250).to_cbe_vec());
        assert_eq!((code, dev), (1, false));
        assert_eq!(ReadTime::from_wire(&bytes, code, dev), Ok(rt));
        let tc = ReadTime::sampled(qn(5, 5), TimeQuality::TestClock, true).unwrap();
        let (b, c, d) = tc.to_wire();
        assert_eq!((c, d), (3, true));
        assert_eq!(ReadTime::from_wire(&b, c, d), Ok(tc));
    }

    /// DENY (INV-LK-51): an unknown quality code, Unqualified, the test clock without the development flag, and bytes
    /// QualifiedNow::new refuses (lower > upper) or of the wrong length. ALLOW: the same bytes with code 1.
    #[test]
    fn s420_p2_2_from_wire_refusals() {
        let (bytes, _, _) = ReadTime::sampled(qn(10, 20), TimeQuality::Qualified, false)
            .unwrap()
            .to_wire();
        for bad in [0u8, 4, 255] {
            assert_eq!(
                ReadTime::from_wire(&bytes, bad, false),
                Err(ReadTimeRefusal::UnknownQuality),
                "{bad}"
            );
        }
        assert_eq!(
            ReadTime::from_wire(&bytes, 2, false),
            Err(ReadTimeRefusal::Unqualified)
        );
        assert_eq!(
            ReadTime::from_wire(&bytes, 3, false),
            Err(ReadTimeRefusal::TestClockWithoutDevelopment)
        );
        let mut swapped = bytes;
        swapped[..8].copy_from_slice(&bytes[8..16]);
        swapped[8..16].copy_from_slice(&bytes[..8]);
        assert_eq!(
            ReadTime::from_wire(&swapped, 1, false),
            Err(ReadTimeRefusal::Malformed)
        );
        assert_eq!(
            ReadTime::from_wire(&bytes[..47], 1, false),
            Err(ReadTimeRefusal::Malformed)
        );
        let mut long = bytes.to_vec();
        long.push(0);
        assert_eq!(
            ReadTime::from_wire(&long, 1, false),
            Err(ReadTimeRefusal::Malformed)
        );
        let ok = ReadTime::from_wire(&bytes, 1, false).unwrap();
        assert_eq!(ok.now().lower().as_millis(), 10);
        assert_eq!(ok.now().upper().as_millis(), 20);
        assert_eq!(ok.quality(), TimeQuality::Qualified);
        assert!(!ok.development());
    }
}
