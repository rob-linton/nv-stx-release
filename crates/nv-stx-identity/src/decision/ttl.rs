//! Admission decision lifetimes (WP-D3-17 L2a; operator ruling q122: a long TTL, with revocation carried by the feed
//! watch of L2b): the one constant set the development verifier's `--device-ttl-ms` and `--service-ttl-ms` and the
//! served-decision check ([`served_not_after_ok`]) read. A longer or shorter TTL is a value change here only.

/// The default validity of a service decision (72 h).
pub const SERVICE_TTL_DEFAULT_MS: u64 = 259_200_000;
/// The longest `--service-ttl-ms`, and with [`SERVICE_TTL_SKEW_SLACK_MS`] the furthest-ahead `not_after` a decision served
/// through the agent may carry.
pub const SERVICE_TTL_MAX_MS: u64 = 259_200_000;
// WP-D3-17 L2b (the SEAM-19 key owner's condition 3): nv-stx-config refuses `identity.feed.max_staleness_s` at or past
// TTL_MAX with its own copy of the value (it sits below this crate); the two never drift apart
const _: () = assert!(
    SERVICE_TTL_MAX_MS == nv_stx_config::bootstrap::SERVICE_TTL_MAX_S * 1000,
    "nv-stx-config's SERVICE_TTL_MAX_S is not SERVICE_TTL_MAX_MS"
);
/// The shortest `--service-ttl-ms` (a test run's).
pub const SERVICE_TTL_MIN_MS: u64 = 1_000;
/// The default validity of a development device decision (72 h).
pub const DEVICE_TTL_DEFAULT_MS: u64 = 259_200_000;
/// The longest `--device-ttl-ms`.
pub const DEVICE_TTL_MAX_MS: u64 = 259_200_000;
/// The shortest `--device-ttl-ms` (a test run's).
pub const DEVICE_TTL_MIN_MS: u64 = 1_000;
/// The clock slack over [`SERVICE_TTL_MAX_MS`] a served decision's `not_after` may be ahead of local time (the XO's skew
/// ruling: the bound is the TTL plus the largest skew the check admits).
pub const SERVICE_TTL_SKEW_SLACK_MS: u64 = 5_000;

/// Whether a served decision's `not_after_ms` is at most [`SERVICE_TTL_MAX_MS`] + [`SERVICE_TTL_SKEW_SLACK_MS`] ahead of
/// `now_ms` (local time). Applied where a decision arrives through the agent (the agent before it serves one, a role
/// when it fetches one), never to a provisioned `admission_result` file or to a peer's decision.
pub fn served_not_after_ok(not_after_ms: u64, now_ms: u64) -> bool {
    not_after_ms
        <= now_ms.saturating_add(SERVICE_TTL_MAX_MS.saturating_add(SERVICE_TTL_SKEW_SLACK_MS))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The set is ordered (min <= default <= max) and the 72 h defaults of q122 hold.
    #[test]
    fn the_lifetime_set_is_ordered() {
        for (min, default, max) in [
            (
                SERVICE_TTL_MIN_MS,
                SERVICE_TTL_DEFAULT_MS,
                SERVICE_TTL_MAX_MS,
            ),
            (DEVICE_TTL_MIN_MS, DEVICE_TTL_DEFAULT_MS, DEVICE_TTL_MAX_MS),
        ] {
            assert!(min <= default && default <= max);
        }
        assert_eq!(SERVICE_TTL_DEFAULT_MS, 72 * 3_600_000);
        assert_eq!(DEVICE_TTL_DEFAULT_MS, 72 * 3_600_000);
    }
}
