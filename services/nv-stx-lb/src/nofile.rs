//! The lb's open-file limit (S6.29, XO ruling): at start the lb raises its soft `RLIMIT_NOFILE` to the hard limit, as
//! MinIO's Go runtime does. On the S6.29 AWS bench the lb inherited the starting shell's soft 1,024 (hard 1,048,576)
//! and refused connections with EMFILE past ~768 concurrent client TLS connections. A failure is a warning and the start
//! goes on: the limit is a capacity, never a reason to refuse to start.

use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

/// Raises the soft `RLIMIT_NOFILE` to the hard limit and logs the soft value before and after and the hard limit
/// (an absent field is unlimited). Returns the limit in force afterwards.
pub(crate) fn raise_to_hard() -> Rlimit {
    let before = getrlimit(Resource::Nofile);
    if before.current != before.maximum {
        let raised = Rlimit {
            current: before.maximum,
            maximum: before.maximum,
        };
        if let Err(error) = setrlimit(Resource::Nofile, raised) {
            tracing::warn!(
                soft = before.current,
                hard = before.maximum,
                %error,
                "lb: raising the soft open-file limit to the hard limit failed; the start goes on"
            );
            return before;
        }
    }
    let after = getrlimit(Resource::Nofile);
    tracing::info!(
        soft_before = before.current,
        soft_after = after.current,
        hard = after.maximum,
        "lb: the soft open-file limit is the hard limit"
    );
    after
}

#[cfg(test)]
mod tests {
    use super::*;

    /// After the start's call the soft limit equals the hard limit and never fell, whether or not it was raised (on a
    /// host where soft already equals hard, the call is a no-op and the same assertions hold).
    #[test]
    fn raise_to_hard_sets_soft_to_hard() {
        let before = getrlimit(Resource::Nofile);
        let returned = raise_to_hard();
        let after = getrlimit(Resource::Nofile);
        assert_eq!(returned, after, "the returned limit is the one in force");
        assert_eq!(after.current, after.maximum, "soft == hard after the call");
        assert_eq!(after.maximum, before.maximum, "the hard limit is unchanged");
        // `None` is unlimited, so it is never below a finite soft limit
        let not_lower = match (before.current, after.current) {
            (_, None) => true,
            (None, Some(_)) => false,
            (Some(b), Some(a)) => a >= b,
        };
        assert!(
            not_lower,
            "the soft limit never falls: {before:?} -> {after:?}"
        );
    }
}
