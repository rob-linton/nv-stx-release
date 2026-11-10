//! Producer identity and the producer epoch counter rule (SEAM-18 §3.18, OD-TEL-11).
//!
//! - [`ProducerKind`]: the append-only `u8` codes of §3.18, 0 invalid. A crate with no edge to this one carries the plain
//!   code; a protobuf wire carries it as `uint32` (SEAM-25 `CounterCheckpoint.producer_kind`).
//! - [`ProducerEpoch`]: re-exported from [`crate::live::rate`], the one definition.
//! - [`next_boot_seq`]: the pure half of the boot-seq counter rule. The file I/O (read, temporary file, `fdatasync`,
//!   rename, directory `fsync`) belongs to each producer process; this function only decides the next value from the
//!   text it read.
//!
//! `ProducerId` is the SEAM-02 `TypedId` of kind `0x00A0` (`nv_stx_types::id::ProducerId`); this crate has no
//! `nv-stx-types` edge, so producers name it from there.

pub use crate::live::rate::ProducerEpoch;

/// SEAM-18 §3.18 `ProducerKind`: the discriminants are the stable codes (append-only, never renumbered or reused; 0 is
/// invalid).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ProducerKind {
    /// nv-stx-lb request and HTTPS relay counters.
    LbRelay = 1,
    /// nv-stx-storage worker counters (direct transfers included).
    StorageWorker = 2,
    /// An NVIDIA adapter.
    NvidiaAdapter = 3,
    /// A NIC port.
    NicPort = 4,
    /// An ingress role.
    IngressRole = 5,
    /// The extension host (broker plugin work).
    ExtensionHost = 6,
    /// A vendor source.
    VendorSource = 7,
}

impl ProducerKind {
    /// Every kind, in code order.
    pub const ALL: [ProducerKind; 7] = [
        ProducerKind::LbRelay,
        ProducerKind::StorageWorker,
        ProducerKind::NvidiaAdapter,
        ProducerKind::NicPort,
        ProducerKind::IngressRole,
        ProducerKind::ExtensionHost,
        ProducerKind::VendorSource,
    ];

    /// The wire code.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// The kind of `code`; `None` for 0 and for a code this version does not know.
    #[must_use]
    pub fn from_code(code: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.code() == code)
    }
}

/// The next producer start's `boot_seq` from the text of the `boot-seq` file as it was read (`None`: missing or
/// unreadable), and whether this start is a reset (`reset_seen`).
///
/// - A decimal `u32` (surrounding ASCII whitespace allowed) gives that value + 1, no reset.
/// - Missing, unreadable or garbage text restarts at 1 with `reset_seen`, and so does a `u32` wrap (the file held
///   `u32::MAX`).
///
/// A leftover temporary file is never read here: the caller reads only `boot-seq` itself.
#[must_use]
pub fn next_boot_seq(prev: Option<&str>) -> (u32, bool) {
    // SEAM-18 INV-TEL-16: a lost or wrapped counter starts a new series with reset_seen, never a reused epoch
    match prev.map(str::trim).and_then(|t| {
        if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
            None
        } else {
            t.parse::<u32>().ok()
        }
    }) {
        Some(n) => n.checked_add(1).map_or((1, true), |next| (next, false)),
        None => (1, true),
    }
}
