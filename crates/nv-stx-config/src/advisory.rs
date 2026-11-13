//! Readiness advisories (WP-D3-17 L2b; the SEAM-19 key owner's condition (a), 14 November 2026): conditions an
//! operator must see that never make a role not ready. Re-exported as `readiness::AdvisoryCode`; kept out of
//! `readiness.rs`, whose §3.11 code sets carry no encoding yet (#666).

use serde::{Deserialize, Serialize};

/// An advisory. Advisories travel in readiness's own `data.advisories` list, never in `data.reasons` (a reason means
/// "not ready"). The set is closed: a name this build does not know does not decode, so an unknown advisory cannot be
/// represented. Its snake_case names are the wire names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdvisoryCode {
    /// The revocation feed is older than `identity.feed.max_staleness_s`, or holds no snapshot yet since the process
    /// started (operator ruling q122: an alert, never a refusal).
    RevocationFeedStale,
    /// `identity.feed.max_staleness_s` is not below the issued lifetime of an admission decision held (the SEAM-19 key
    /// owner's condition 3, run time).
    RevocationFeedStalenessNotBelowAdmissionLifetime,
    /// No `[identity.feed]` is configured, in a `dev-*` trust domain (in any other domain the start is refused).
    RevocationFeedUnconfigured,
}

impl AdvisoryCode {
    /// Every advisory, in declaration order.
    pub const ALL: [AdvisoryCode; 3] = [
        AdvisoryCode::RevocationFeedStale,
        AdvisoryCode::RevocationFeedStalenessNotBelowAdmissionLifetime,
        AdvisoryCode::RevocationFeedUnconfigured,
    ];

    /// The wire name (the serde name).
    pub const fn as_str(self) -> &'static str {
        match self {
            AdvisoryCode::RevocationFeedStale => "revocation_feed_stale",
            AdvisoryCode::RevocationFeedStalenessNotBelowAdmissionLifetime => {
                "revocation_feed_staleness_not_below_admission_lifetime"
            }
            AdvisoryCode::RevocationFeedUnconfigured => "revocation_feed_unconfigured",
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::AdvisoryCode;

    /// WP-D3-17 L2b, the SEAM-19 key owner's condition (a): the advisory set is closed. ALLOW: each of the three names
    /// round-trips, and `as_str` is the serde name. DENY: a name outside the set, a reason code's name and a near-miss
    /// spelling do not decode, so an unknown advisory cannot be represented.
    #[test]
    fn l2b_the_advisory_set_is_closed_and_its_names_are_the_wire_names() {
        let names = [
            "revocation_feed_stale",
            "revocation_feed_staleness_not_below_admission_lifetime",
            "revocation_feed_unconfigured",
        ];
        for (a, name) in AdvisoryCode::ALL.into_iter().zip(names) {
            assert_eq!(a.as_str(), name);
            assert_eq!(serde_json::to_value(a).unwrap(), serde_json::json!(name));
            assert_eq!(
                serde_json::from_value::<AdvisoryCode>(serde_json::json!(name)).unwrap(),
                a
            );
        }
        // exhaustive: a new advisory must be named here (and in ALL)
        for a in AdvisoryCode::ALL {
            match a {
                AdvisoryCode::RevocationFeedStale
                | AdvisoryCode::RevocationFeedStalenessNotBelowAdmissionLifetime
                | AdvisoryCode::RevocationFeedUnconfigured => {}
            }
        }
        for unknown in [
            "revocation_feed_gone",
            "pools_not_open",
            "RevocationFeedStale",
            "",
        ] {
            assert!(
                serde_json::from_value::<AdvisoryCode>(serde_json::json!(unknown)).is_err(),
                "{unknown}"
            );
        }
    }
}
