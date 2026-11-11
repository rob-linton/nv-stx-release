//! The worker slot range (SEAM-19 §3.4, §3.5, §3.8; SEAM-16 §12.2 R-01, R-03; OD-DEP-06).
//!
//! A plugin or preview worker runs as `nvstx-worker@<uid>.service` with `User=<uid>` and `Group=<uid>`, where the
//! uid is a slot of [`SLOT_UID_FIRST`, `SLOT_UID_LAST`]: 1,024 slots, for a §3.8 pool of at most 8 workers.
//!
//! systemd 255 resolves `User=` through NSS and refuses an unresolvable uid with `217/USER` (kit `wp-m0-15-tierp2`,
//! window r2), so every slot has a static user and group record: a userdb drop-in in `/run/userdb`, read in-process
//! by nss-systemd (window r3, `systemd-userdbd` not needed). The storage release's root generator
//! `packaging/storage/libexec/nv-stx-worker-slots-userdb` writes them at boot, run by the root oneshot
//! `nv-stx-worker-slots.service`. Neither nv-stx-storage nor a launcher ever writes a record, and releasing a slot
//! removes none.
//!
//! [`SlotUid::parse`] is storage's range check. The polkit rule
//! `packaging/storage/polkit-1/rules.d/50-nv-stx-worker.rules` holds the second, independent one.

use std::fmt;

/// The first slot uid (and gid).
pub const SLOT_UID_FIRST: u32 = 1_000_000;

/// The number of slots.
pub const SLOT_COUNT: u32 = 1024;

/// The last slot uid (and gid), inclusive.
pub const SLOT_UID_LAST: u32 = 1_001_023;

/// A uid in the slot range; the slot's gid is the same number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SlotUid(u32);

impl SlotUid {
    /// The slot for `uid`, or `None` outside [`SLOT_UID_FIRST`, `SLOT_UID_LAST`].
    #[must_use]
    pub fn new(uid: u32) -> Option<Self> {
        (SLOT_UID_FIRST..=SLOT_UID_LAST)
            .contains(&uid)
            .then_some(Self(uid))
    }

    /// Storage's decimal check: only the canonical form (ASCII digits, no sign, no leading zero, no whitespace) of
    /// an in-range uid is a slot. Every other string is `None`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let b = s.as_bytes();
        // every slot has seven digits; a longer string is refused before any arithmetic
        if b.is_empty()
            || b.len() > 7
            || !b.iter().all(u8::is_ascii_digit)
            || b.first() == Some(&b'0')
        {
            return None;
        }
        s.parse::<u32>().ok().and_then(Self::new)
    }

    /// The uid (and gid).
    #[must_use]
    pub fn get(self) -> u32 {
        self.0
    }

    /// The worker unit, `nvstx-worker@<uid>.service`.
    #[must_use]
    pub fn unit_name(self) -> String {
        format!("nvstx-worker@{}.service", self.0)
    }

    /// The user and group name, `nvstx-w-<uid>`.
    #[must_use]
    pub fn account_name(self) -> String {
        format!("nvstx-w-{}", self.0)
    }

    /// Every slot, in uid order.
    pub fn all() -> impl Iterator<Item = Self> {
        (SLOT_UID_FIRST..=SLOT_UID_LAST).map(Self)
    }
}

impl fmt::Display for SlotUid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// The first lb worker slot uid (and gid) (S2.7, SEAM-16 OD-EXT-04 (a), values ruled by the SEAM-19 owner).
pub const LB_SLOT_UID_FIRST: u32 = 1_065_536;

/// The number of lb worker slots.
pub const LB_SLOT_COUNT: u32 = 4096;

/// The last lb worker slot uid (and gid), inclusive.
pub const LB_SLOT_UID_LAST: u32 = 1_069_631;

// the storage and lb ranges are disjoint, storage's first
const _: () = assert!(SLOT_UID_LAST < LB_SLOT_UID_FIRST);

/// A uid in the lb worker slot range: nv-stx-lb's own plugin workers (`nvstx-lbworker@<uid>.service`, in the nested
/// `nvstx-data-workers-lb.slice`). A type of its own, so storage's [`SlotUid`] never admits an lb slot and the lb's
/// never admits a storage one; the gid is the same number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LbSlotUid(u32);

impl LbSlotUid {
    /// The lb slot for `uid`, or `None` outside [`LB_SLOT_UID_FIRST`, `LB_SLOT_UID_LAST`].
    #[must_use]
    pub fn new(uid: u32) -> Option<Self> {
        (LB_SLOT_UID_FIRST..=LB_SLOT_UID_LAST)
            .contains(&uid)
            .then_some(Self(uid))
    }

    /// The lb's decimal check, as [`SlotUid::parse`]: only the canonical seven-digit form of an in-range uid.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let b = s.as_bytes();
        if b.is_empty()
            || b.len() > 7
            || !b.iter().all(u8::is_ascii_digit)
            || b.first() == Some(&b'0')
        {
            return None;
        }
        s.parse::<u32>().ok().and_then(Self::new)
    }

    /// The uid (and gid).
    #[must_use]
    pub fn get(self) -> u32 {
        self.0
    }

    /// The lb worker unit, `nvstx-lbworker@<uid>.service`.
    #[must_use]
    pub fn unit_name(self) -> String {
        format!("nvstx-lbworker@{}.service", self.0)
    }

    /// The user and group name, `nvstx-lw-<uid>`.
    #[must_use]
    pub fn account_name(self) -> String {
        format!("nvstx-lw-{}", self.0)
    }

    /// Every lb slot, in uid order.
    pub fn all() -> impl Iterator<Item = Self> {
        (LB_SLOT_UID_FIRST..=LB_SLOT_UID_LAST).map(Self)
    }
}

impl fmt::Display for LbSlotUid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_range_is_1024_slots() {
        assert_eq!(
            SLOT_UID_LAST
                .checked_sub(SLOT_UID_FIRST)
                .and_then(|d| d.checked_add(1)),
            Some(SLOT_COUNT)
        );
        assert_eq!(SlotUid::all().count(), 1024);
        assert_eq!(
            SlotUid::new(1_000_042).map(SlotUid::unit_name).as_deref(),
            Some("nvstx-worker@1000042.service")
        );
    }

    #[test]
    fn parse_takes_only_the_canonical_in_range_form() {
        assert_eq!(SlotUid::parse("1000000").map(SlotUid::get), Some(1_000_000));
        assert_eq!(SlotUid::parse("1001023").map(SlotUid::get), Some(1_001_023));
        for bad in [
            "999999",
            "1001024",
            "0",
            "",
            "+1000000",
            "-1000000",
            "01000000",
            " 1000000",
            "1000000 ",
            "1000000\n",
            "1e6",
            "1_000_000",
            "\u{FF11}000000",
            "4294967296",
            "99999999999999999999",
            "1065535",
            "1065536",
            "1069631",
        ] {
            assert_eq!(SlotUid::parse(bad), None, "{bad:?}");
        }
    }

    /// The lb range (OD-EXT-04 (a)): 4,096 slots [1065536, 1069631]. ALLOW both edges; DENY one past each edge, every
    /// storage slot, and every non-canonical form.
    #[test]
    fn the_lb_range_is_its_own_4096_slots() {
        assert_eq!(
            LB_SLOT_UID_LAST
                .checked_sub(LB_SLOT_UID_FIRST)
                .and_then(|d| d.checked_add(1)),
            Some(LB_SLOT_COUNT)
        );
        assert_eq!(LbSlotUid::all().count(), 4096);
        assert_eq!(
            LbSlotUid::parse("1065536").map(LbSlotUid::get),
            Some(1_065_536)
        );
        assert_eq!(
            LbSlotUid::parse("1069631").map(LbSlotUid::get),
            Some(1_069_631)
        );
        assert_eq!(
            LbSlotUid::new(1_065_536)
                .map(LbSlotUid::unit_name)
                .as_deref(),
            Some("nvstx-lbworker@1065536.service")
        );
        assert_eq!(
            LbSlotUid::new(1_069_631)
                .map(LbSlotUid::account_name)
                .as_deref(),
            Some("nvstx-lw-1069631")
        );
        for bad in [
            "1065535",
            "1069632",
            "1000000",
            "1001023",
            "01065536",
            "+1065536",
            " 1065536",
            "1065536\n",
            "",
        ] {
            assert_eq!(LbSlotUid::parse(bad), None, "{bad:?}");
        }
    }
}
