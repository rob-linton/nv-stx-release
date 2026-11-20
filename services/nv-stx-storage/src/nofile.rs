//! Storage's open-file limit (operator order, Rob, 19 November 2026: "artificially throttling because of a file handle
//! limit is crazy"). At start the soft `RLIMIT_NOFILE` is raised to the hard limit, as the lb does (S6.29); a limit
//! still below [`NEED`] is logged at error naming the unit and both figures. Never a refused start and never a throttle:
//! the limit is a capacity, and CP-014 absorbs a residual EMFILE inside the call (its idle lanes closed, the open retried).
//!
//! [`NEED`] from the measured need: a c32 load (32 concurrent 4+2 PUTs, then 32 concurrent GETs, on a six-pool bed) peaks
//! at 49 open descriptors in the whole test process, 34 above the bed at rest, about one per request in flight (CP-014
//! holds three per open lane and one, or two in the `direct` read mode, per read for the call). 65,536 leaves more than a
//! thousandfold headroom over that load and is a quarter of the unit's `LimitNOFILE` (262,144).

use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

/// The unit whose `LimitNOFILE` sets the hard limit storage runs under.
pub(crate) const UNIT: &str = "nv-stx-storage.service";

/// The open descriptors storage is sized for (module docs).
pub(crate) const NEED: u64 = 65_536;

/// Raises the soft `RLIMIT_NOFILE` to the hard limit, logs both, and logs at error when the soft limit in force is below
/// [`NEED`]. Returns the soft limit in force (`None`: unlimited).
pub(crate) fn raise_and_check() -> Option<u64> {
    let before = getrlimit(Resource::Nofile);
    if before.current != before.maximum
        && let Err(error) = setrlimit(
            Resource::Nofile,
            Rlimit {
                current: before.maximum,
                maximum: before.maximum,
            },
        )
    {
        tracing::warn!(
            soft = ?before.current,
            hard = ?before.maximum,
            %error,
            "storage: raising the soft open-file limit to the hard limit failed; the start goes on"
        );
    }
    let after = getrlimit(Resource::Nofile);
    tracing::info!(
        soft_before = ?before.current,
        soft_after = ?after.current,
        hard = ?after.maximum,
        need = NEED,
        "storage: the soft open-file limit is the hard limit"
    );
    if let Err(why) = check(after.current, NEED, UNIT) {
        tracing::error!(soft = ?after.current, need = NEED, unit = UNIT, "{why}");
    }
    after.current
}

/// The start's verdict on the soft limit `soft` (`None`: unlimited) against `need`: the error to log, naming `unit` and
/// both figures, when it is below.
pub(crate) fn check(soft: Option<u64>, need: u64, unit: &str) -> Result<(), String> {
    match soft {
        Some(s) if s < need => Err(format!(
            "storage: the open-file limit is {s}, below the {need} storage is sized for; raise LimitNOFILE in {unit} \
             (the limit is a capacity: storage serves on, and an fd it cannot open is an internal error, never a throttle)"
        )),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DENY: a limit below the need is reported, naming the unit and both figures. ALLOW: at or above the need, or
    /// unlimited, nothing is reported.
    #[test]
    fn the_start_reports_an_open_file_limit_below_the_need() {
        let low = check(Some(1024), NEED, UNIT).unwrap_err();
        for part in ["1024", "65536", "nv-stx-storage.service", "LimitNOFILE"] {
            assert!(low.contains(part), "{part} in {low}");
        }
        assert_eq!(check(Some(NEED), NEED, UNIT), Ok(()));
        assert_eq!(check(Some(262_144), NEED, UNIT), Ok(()));
        assert_eq!(check(None, NEED, UNIT), Ok(()));
    }

    /// After the start's call the soft limit equals the hard limit and never fell.
    #[test]
    fn the_start_raises_the_soft_limit_to_the_hard_limit() {
        let before = getrlimit(Resource::Nofile);
        let soft = raise_and_check();
        let after = getrlimit(Resource::Nofile);
        assert_eq!(soft, after.current);
        assert_eq!(after.current, after.maximum, "soft == hard after the call");
        assert_eq!(after.maximum, before.maximum, "the hard limit is unchanged");
    }
}
