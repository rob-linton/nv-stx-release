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
        ] {
            assert_eq!(SlotUid::parse(bad), None, "{bad:?}");
        }
    }
}
