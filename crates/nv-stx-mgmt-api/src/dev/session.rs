//! `/dev/v1` session types (SEAM-17 §3.18.5, feature `dev`). Only `RunOutcome` exists so far (WP-D1-06 task 2, for
//! `nv-stx-plugin test`); `DevSession` and the rest of the sketch arrive with the PDK console work packages.

/// The outcome class of one run or suite (PDE §6 L133; the taxonomy is SEAM-01 §3.20's `Outcome`).
///
/// `HarnessFailure` and `NoData` carry NO DATA weight in evidence and are never counted as failed (SEAM-01 OD-WS-17
/// (a)); `Unsupported` is never counted as a pass. `D/runs` reports all five separately.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RunOutcome {
    /// Every assertion held on a healthy harness.
    Pass,
    /// The system under test violated its contract; never relabelled.
    ProductFailure,
    /// The driver, a fixture or the harness environment failed.
    HarnessFailure,
    /// The capability, interface or hardware is not present.
    Unsupported,
    /// A health gate failed, or the intended path was not reached (for example no test executed).
    NoData,
}

impl RunOutcome {
    /// Every outcome, in declaration order.
    pub const ALL: [RunOutcome; 5] = [
        Self::Pass,
        Self::ProductFailure,
        Self::HarnessFailure,
        Self::Unsupported,
        Self::NoData,
    ];

    /// The stable name, as SEAM-01 run records spell it (`Pass`, `ProductFailure`, ...).
    pub const fn name(self) -> &'static str {
        match self {
            Self::Pass => "Pass",
            Self::ProductFailure => "ProductFailure",
            Self::HarnessFailure => "HarnessFailure",
            Self::Unsupported => "Unsupported",
            Self::NoData => "NoData",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_distinct_and_follow_seam_01() {
        let names: Vec<&str> = RunOutcome::ALL.iter().map(|o| o.name()).collect();
        assert_eq!(
            names,
            [
                "Pass",
                "ProductFailure",
                "HarnessFailure",
                "Unsupported",
                "NoData"
            ]
        );
    }
}
