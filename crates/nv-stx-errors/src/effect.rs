//! `Effect`, `ResponsePhase` and `ErrorDelivery` (SEAM-20 §3.8).

/// What may already have happened when the error was raised (SEAM-20 §3.8). Wire values 1-4.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Effect {
    /// Guaranteed: nothing durable or visible changed.
    None = 1,
    /// May have committed; a `ReconcileRef` is required (INV-ERR-13).
    Unknown = 2,
    /// Multi-item: some items committed; a `PartialOutcome` is required (§3.18).
    Partial = 3,
    /// The mutation committed; the error concerns a later step (response, post-commit work, cancel).
    Committed = 4,
}

impl Effect {
    /// Every effect, in wire order.
    pub const ALL: [Effect; 4] = [Self::None, Self::Unknown, Self::Partial, Self::Committed];

    /// Stable snake-case name, as used in registry fragments.
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Unknown => "unknown",
            Self::Partial => "partial",
            Self::Committed => "committed",
        }
    }

    /// Decodes a wire value; `0` and unknown values give `None`.
    pub const fn from_wire(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::None),
            2 => Some(Self::Unknown),
            3 => Some(Self::Partial),
            4 => Some(Self::Committed),
            _ => None,
        }
    }

    /// Wire value (never 0).
    pub const fn to_wire(self) -> u8 {
        self as u8
    }
}

/// How far a response has progressed when an error occurs (SEAM-20 §3.8).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ResponsePhase {
    /// Nothing sent yet.
    NotStarted = 1,
    /// Success headers sent.
    HeadersSent = 2,
    /// At least one body byte sent.
    BodyStreaming = 3,
    /// The response completed.
    Finished = 4,
    /// The response was already aborted.
    Aborted = 5,
}

/// How an error reaches the peer (SEAM-20 §3.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorDelivery {
    /// A full error document with its status.
    Document,
    /// HTTP/1.1: close without the terminating chunk; HTTP/2: `RST_STREAM`; never a trailer claiming success.
    AbortConnection,
    /// The response already finished or was aborted; the error is only logged.
    LogOnly,
}

impl ResponsePhase {
    /// The only delivery allowed in this phase.
    // SEAM-20 INV-ERR-15: once headers are sent an error aborts the connection; no error document is appended.
    pub const fn on_error(self) -> ErrorDelivery {
        match self {
            Self::NotStarted => ErrorDelivery::Document,
            Self::HeadersSent | Self::BodyStreaming => ErrorDelivery::AbortConnection,
            Self::Finished | Self::Aborted => ErrorDelivery::LogOnly,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effect_wire_round_trip() {
        for e in Effect::ALL {
            assert_eq!(Effect::from_wire(e.to_wire()), Some(e));
        }
        assert_eq!(Effect::from_wire(0), None);
        assert_eq!(Effect::from_wire(5), None);
    }

    #[test]
    fn on_error_table_inv_err_15() {
        use ErrorDelivery::*;
        assert_eq!(ResponsePhase::NotStarted.on_error(), Document);
        assert_eq!(ResponsePhase::HeadersSent.on_error(), AbortConnection);
        assert_eq!(ResponsePhase::BodyStreaming.on_error(), AbortConnection);
        assert_eq!(ResponsePhase::Finished.on_error(), LogOnly);
        assert_eq!(ResponsePhase::Aborted.on_error(), LogOnly);
    }
}
