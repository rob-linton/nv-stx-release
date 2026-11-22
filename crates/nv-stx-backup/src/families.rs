//! SEAM-24 §3.7.4 as data: which namespace-domain MD families (SEAM-03 §3.4.4) a checkpoint's metadata snapshot
//! carries. A family the table does not name is excluded (CT-BAK-46): [`coverage`] answers [`Coverage::Excluded`] for
//! it, and the test diffs the table against `schemas/records/md/key-layout.v1.toml`.
//!
//! S4.18 T2-1 builds `Full` checkpoints of inline, unencrypted namespaces only (XO R6 (i)): the kernel refuses to open
//! one while a live `0x22` RecordDirectory row or a non-`none` `0xC0`/`0xC1` exists, so those families are in the
//! table (the contract) but carry no rows a T2-1 snapshot reads.

/// How a family is treated by a backup (§3.7.4 "In backup").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coverage {
    /// Every row is in the snapshot.
    Included,
    /// The row is in the snapshot without secret material (`0x0D`, `0x0E`).
    MetadataOnly,
    /// Only the listed `0xB0` kinds (policies, repositories, key dependencies).
    Kinds(&'static [u8]),
    /// Named by §3.7.4 but held until SEAM-03 OD-MD-31 closes (`0x08`, `0x45`): no reader backs it up.
    Held,
    /// Not backed up (transient, rebuildable, physical placement, carried as segments, or not named by §3.7.4).
    Excluded,
}

/// §3.7.4, one row per family it names, ascending.
pub const TABLE: &[(u8, Coverage)] = &[
    (0x01, Coverage::Included),
    (0x02, Coverage::Included),
    (0x03, Coverage::Included),
    (0x04, Coverage::Included),
    (0x05, Coverage::Included),
    (0x06, Coverage::Included),
    (0x07, Coverage::Included),
    (0x08, Coverage::Held),
    (0x09, Coverage::Included),
    (0x0A, Coverage::Included),
    (0x0B, Coverage::Excluded),
    (0x0C, Coverage::Included),
    (0x0D, Coverage::MetadataOnly),
    (0x0E, Coverage::MetadataOnly),
    (0x0F, Coverage::Included),
    (0x10, Coverage::Included),
    (0x11, Coverage::Included),
    (0x12, Coverage::Included),
    (0x13, Coverage::Included),
    (0x14, Coverage::Included),
    (0x15, Coverage::Included),
    (0x16, Coverage::Excluded),
    (0x17, Coverage::Included),
    (0x18, Coverage::Excluded),
    (0x19, Coverage::Included),
    (0x1A, Coverage::Excluded),
    (0x20, Coverage::Included),
    (0x21, Coverage::Excluded),
    (0x22, Coverage::Included),
    (0x23, Coverage::Excluded),
    (0x24, Coverage::Excluded),
    (0x25, Coverage::Excluded),
    (0x26, Coverage::Included),
    (0x27, Coverage::Excluded),
    (0x28, Coverage::Excluded),
    (0x30, Coverage::Excluded),
    (0x31, Coverage::Excluded),
    (0x32, Coverage::Excluded),
    (0x40, Coverage::Included),
    (0x41, Coverage::Included),
    (0x42, Coverage::Included),
    (0x43, Coverage::Included),
    (0x44, Coverage::Included),
    (0x45, Coverage::Held),
    (0x50, Coverage::Excluded),
    (0x51, Coverage::Included),
    (0x60, Coverage::Excluded),
    (0x61, Coverage::Excluded),
    (0x62, Coverage::Excluded),
    (0x63, Coverage::Excluded),
    (0x70, Coverage::Excluded),
    (0x71, Coverage::Excluded),
    (0x72, Coverage::Excluded),
    (0x80, Coverage::Included),
    (0x81, Coverage::Included),
    (0x82, Coverage::Included),
    (0x83, Coverage::Included),
    (0x84, Coverage::Included),
    (0x85, Coverage::Included),
    (0x90, Coverage::Excluded),
    (0x91, Coverage::Excluded),
    (0x92, Coverage::Excluded),
    (0x93, Coverage::Excluded),
    (0xA0, Coverage::Excluded),
    (0xB0, Coverage::Kinds(&[0x01, 0x02, 0x0B])),
    (0xC0, Coverage::Included),
    (0xC1, Coverage::Included),
    (0xC2, Coverage::Included),
    // SEAM-24 INV-BAK-10: ids only (security_domain, suite, key_authority ref, kms_member_id, registered_by/at, revision), no key material; restored with the 0xC0/0xC1 rows whose encryption default binds to it
    (0xC3, Coverage::Included),
];

/// How `family` is backed up; a family §3.7.4 does not name is [`Coverage::Excluded`] (CT-BAK-46).
#[must_use]
pub fn coverage(family: u8) -> Coverage {
    TABLE
        .iter()
        .find(|(f, _)| *f == family)
        .map_or(Coverage::Excluded, |(_, c)| *c)
}

/// Whether a snapshot carries rows of `family` (every coverage but `Held` and `Excluded`).
#[must_use]
pub fn in_snapshot(family: u8) -> bool {
    !matches!(coverage(family), Coverage::Held | Coverage::Excluded)
}

/// The families a `Full` snapshot carries, ascending: what a manifest lists (§3.11 `schema_ids` families).
#[must_use]
pub fn snapshot_families() -> Vec<u8> {
    TABLE
        .iter()
        .map(|(f, _)| *f)
        .filter(|f| in_snapshot(*f))
        .collect()
}
