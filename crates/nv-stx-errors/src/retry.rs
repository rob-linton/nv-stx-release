//! `RetryClass` (SEAM-20 §3.10). The decision procedure `decide()` (§3.11) arrives with the backoff slice.

/// What the caller may do next (SEAM-20 §3.10). Wire values 1-7; `0` and unknown values are invalid.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RetryClass {
    /// The same request fails the same way; do not retry.
    No = 1,
    /// Fails until configuration, state or an operator changes something; no automatic loop.
    AfterChange = 2,
    /// Transient; retry the same request after jittered backoff, within deadline and budget.
    Backoff = 3,
    /// Internal: try another eligible target before execution (bounded).
    Reselect = 4,
    /// Re-read authoritative state, re-derive the request, retry once; never upgrade in place.
    Refresh = 5,
    /// Outcome unknown: resolve by identity before any replay.
    Reconcile = 6,
    /// The client must restart the whole request (new connection, new request).
    ClientRestart = 7,
}

impl RetryClass {
    /// Every class, in wire order.
    pub const ALL: [RetryClass; 7] = [
        Self::No,
        Self::AfterChange,
        Self::Backoff,
        Self::Reselect,
        Self::Refresh,
        Self::Reconcile,
        Self::ClientRestart,
    ];

    /// Stable snake-case name, as used in registry fragments (`after_change`, ...).
    pub const fn name(self) -> &'static str {
        match self {
            Self::No => "no",
            Self::AfterChange => "after_change",
            Self::Backoff => "backoff",
            Self::Reselect => "reselect",
            Self::Refresh => "refresh",
            Self::Reconcile => "reconcile",
            Self::ClientRestart => "client_restart",
        }
    }

    /// Decodes a wire value; `0` and unknown values give `None`.
    pub const fn from_wire(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::No),
            2 => Some(Self::AfterChange),
            3 => Some(Self::Backoff),
            4 => Some(Self::Reselect),
            5 => Some(Self::Refresh),
            6 => Some(Self::Reconcile),
            7 => Some(Self::ClientRestart),
            _ => None,
        }
    }

    /// Wire value (never 0).
    pub const fn to_wire(self) -> u8 {
        self as u8
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_round_trip_and_invalid_values() {
        for (i, r) in RetryClass::ALL.iter().enumerate() {
            assert_eq!(usize::from(r.to_wire()), i + 1);
            assert_eq!(RetryClass::from_wire(r.to_wire()), Some(*r));
        }
        for v in [0u8, 8, 255] {
            assert_eq!(RetryClass::from_wire(v), None);
        }
        assert_eq!(RetryClass::ClientRestart.name(), "client_restart");
    }
}
