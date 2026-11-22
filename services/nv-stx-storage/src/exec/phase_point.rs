//! S5.9 task 7 (CT-IO-52 tier A): the SEAM-05 §3.29 write-phase failpoints of a PUT or UploadPart, W1..W5: their
//! names, the set armed for one stream ([`PhaseSet`]) and the refusal a hit gives ([`hit`]).
//!
//! Armed only by the bed's `NVSTX_BED_FAILPOINTS` (`exec::failpoint::Failpoints`, read by a `bed-config-source` build
//! only), by object-key prefix; the publication port hands the set for a stream's key to its `PutExec`
//! (`Publish::phase_points`, defaulted empty), so a product host, and every key no armed prefix matches, has
//! [`PhaseSet::EMPTY`] and runs as before. Compiled in every build (the `PutExec` field and the `Publish` method exist
//! without `data-path`); only the bed's parse arms anything.
//!
//! A point that fires fails the stream at that phase through its normal refusal path (the candidate abandoned, its
//! quota reservation released and its unreferenced staging reclaimed by the caller), before any publication or part
//! commit is attempted: `IO_CANDIDATE_ABANDONED` with effect `none` (nothing was published; SEAM-20 retry class
//! `client_restart`), never an unknown outcome.

use nv_stx_errors::{NvStxError, io};

/// A write-phase failpoint (SEAM-05 §3.29 names; W3, the transform window, is not compiled).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Wp {
    /// `io.w1.after_reserve`: after the W1 quota/staging reservation step (taken, or skipped for an unlimited bucket
    /// or a part).
    AfterReserve,
    /// `io.w2.mid_stream`: a window after the first is received, before it is written.
    MidStream,
    /// `io.w4.after_local_receipt`: the stream's first record is durable, the rest pending.
    AfterLocalReceipt,
    /// `io.w4.after_all_receipts`: every record is durable (`DataDurable`), the manifest not staged.
    AfterAllReceipts,
    /// `io.w4.after_manifest_staged`: `ManifestStaged`.
    AfterManifestStaged,
    /// `io.w5.after_validate`: the candidate validated, its publication (or part commit) not begun.
    AfterValidate,
}

impl Wp {
    /// Every point, in phase order.
    #[cfg_attr(
        not(any(test, feature = "data-path")),
        allow(
            dead_code,
            reason = "the bed's parse (exec::failpoint) is a data-path module"
        )
    )]
    pub(crate) const ALL: [Self; 6] = [
        Self::AfterReserve,
        Self::MidStream,
        Self::AfterLocalReceipt,
        Self::AfterAllReceipts,
        Self::AfterManifestStaged,
        Self::AfterValidate,
    ];

    /// The SEAM-05 §3.29 name.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::AfterReserve => "io.w1.after_reserve",
            Self::MidStream => "io.w2.mid_stream",
            Self::AfterLocalReceipt => "io.w4.after_local_receipt",
            Self::AfterAllReceipts => "io.w4.after_all_receipts",
            Self::AfterManifestStaged => "io.w4.after_manifest_staged",
            Self::AfterValidate => "io.w5.after_validate",
        }
    }

    /// The point named `name`, if any.
    #[cfg_attr(
        not(any(test, feature = "data-path")),
        allow(
            dead_code,
            reason = "the bed's parse (exec::failpoint) is a data-path module"
        )
    )]
    pub(crate) fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.name() == name)
    }

    const fn bit(self) -> u8 {
        1 << (self as u8)
    }
}

/// The write-phase points armed for one stream's key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PhaseSet(u8);

impl PhaseSet {
    /// None armed: a product host's, and every unarmed key's.
    pub(crate) const EMPTY: Self = Self(0);

    /// This set and `p`.
    #[must_use]
    #[cfg_attr(
        not(any(test, feature = "data-path")),
        allow(
            dead_code,
            reason = "the bed's parse (exec::failpoint) is a data-path module"
        )
    )]
    pub(crate) const fn with(self, p: Wp) -> Self {
        Self(self.0 | p.bit())
    }

    /// Whether `p` is armed.
    pub(crate) const fn has(self, p: Wp) -> bool {
        self.0 & p.bit() != 0
    }
}

/// The refusal error of `p`'s hit: nothing was published and the commit was never attempted.
pub(crate) fn hit(p: Wp) -> NvStxError {
    // the key and its prefix are never logged (SEAM-08 INV-RPC-19); the point's name only
    tracing::warn!(
        failpoint = p.name(),
        "bed failpoint hit: the write fails at this phase, nothing published"
    );
    NvStxError::builder(io::IO_CANDIDATE_ABANDONED).build()
}

#[cfg(test)]
mod tests {
    use nv_stx_errors::Effect;

    use super::*;

    #[test]
    fn each_name_parses_to_its_point_and_sets_its_own_bit_only() {
        for p in Wp::ALL {
            assert_eq!(Wp::parse(p.name()), Some(p));
            let s = PhaseSet::EMPTY.with(p);
            for q in Wp::ALL {
                assert_eq!(s.has(q), p == q, "{} in {}'s set", q.name(), p.name());
            }
        }
        assert_eq!(Wp::parse("io.w3.after_transform_window"), None);
        assert_eq!(Wp::parse("io.w6.before_commit"), None);
    }

    #[test]
    fn a_hit_is_a_definite_not_applied_failure() {
        let e = hit(Wp::AfterValidate);
        assert_eq!(e.code(), io::IO_CANDIDATE_ABANDONED);
        assert_eq!(e.effect(), Effect::None);
        assert!(e.reconcile().is_none());
    }
}
