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
    /// nv-stx-storage's SEAM-18 S1 audit spool did not open, so every audited refusal is counted and none written, and
    /// the work that needs its boot epoch is refused (SEAM-18 §3.7 "Failure": storage readiness reports it). An alert:
    /// the data path still serves.
    AuditSpoolUnavailable,
    /// (S4.32 S6r) nv-stx-storage's lost-rows census, run by one node over a live strict majority of the cluster,
    /// counted at least one RecordDirectory row of a namespace that no live node can serve. An alert only, payload
    /// free: the data path still serves, and nothing acts on it (the count is the `nvstx_storage_lost_rows` gauge).
    ProtectionRowsLost,
}

impl AdvisoryCode {
    /// Every advisory, in declaration order.
    pub const ALL: [AdvisoryCode; 5] = [
        AdvisoryCode::RevocationFeedStale,
        AdvisoryCode::RevocationFeedStalenessNotBelowAdmissionLifetime,
        AdvisoryCode::RevocationFeedUnconfigured,
        AdvisoryCode::AuditSpoolUnavailable,
        AdvisoryCode::ProtectionRowsLost,
    ];

    /// The wire name (the serde name).
    pub const fn as_str(self) -> &'static str {
        match self {
            AdvisoryCode::RevocationFeedStale => "revocation_feed_stale",
            AdvisoryCode::RevocationFeedStalenessNotBelowAdmissionLifetime => {
                "revocation_feed_staleness_not_below_admission_lifetime"
            }
            AdvisoryCode::RevocationFeedUnconfigured => "revocation_feed_unconfigured",
            AdvisoryCode::AuditSpoolUnavailable => "audit_spool_unavailable",
            AdvisoryCode::ProtectionRowsLost => "protection_rows_lost",
        }
    }

    /// The advisory named `name` (its wire name), `None` for any other text.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.as_str() == name)
    }

    /// S4.17 (q122 follow-up): the part of a role's systemd `STATUS=` line that names `advisories`,
    /// `"advisories: a, b"`, empty when there are none. nv-stx-lb and nv-stx-storage write it, and the agent reads it
    /// back with [`AdvisoryCode::from_status`] into `GET /v1/readiness` `data.advisories`.
    pub fn status_part(advisories: &[Self]) -> String {
        if advisories.is_empty() {
            return String::new();
        }
        let names: Vec<&str> = advisories.iter().map(|a| a.as_str()).collect();
        format!("{STATUS_KEY}{}", names.join(", "))
    }

    /// The advisories a `STATUS=` text names in its [`AdvisoryCode::status_part`], in [`AdvisoryCode::ALL`] order
    /// without repeats. A name outside the closed set is dropped (an alert this build cannot represent is not
    /// invented), and a text with no part names none. Display text never makes a role not ready: this feeds advisories
    /// only, never readiness reasons.
    pub fn from_status(text: &str) -> Vec<Self> {
        let Some((_, rest)) = text.split_once(STATUS_KEY) else {
            return Vec::new();
        };
        let part = rest.split(';').next().unwrap_or("");
        let named: Vec<Self> = part
            .split(',')
            .filter_map(|n| Self::from_name(n.trim()))
            .collect();
        Self::ALL
            .into_iter()
            .filter(|a| named.contains(a))
            .collect()
    }
}

/// The marker that opens [`AdvisoryCode::status_part`].
const STATUS_KEY: &str = "advisories: ";

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::AdvisoryCode;

    /// S4.17: the `STATUS=` part round-trips through the agent's reader. ALLOW: each subset, inside the lb's and
    /// storage's surrounding text, reads back. DENY: no part, an unknown name and a reason code's name read nothing.
    #[test]
    fn s4_17_the_status_part_reads_back_and_unknown_names_are_dropped() {
        use AdvisoryCode::*;
        for set in [
            vec![RevocationFeedStale],
            vec![
                RevocationFeedStale,
                RevocationFeedStalenessNotBelowAdmissionLifetime,
            ],
            vec![RevocationFeedUnconfigured],
            vec![AuditSpoolUnavailable],
            vec![RevocationFeedStale, AuditSpoolUnavailable],
            vec![AuditSpoolUnavailable, ProtectionRowsLost],
        ] {
            let part = AdvisoryCode::status_part(&set);
            assert_eq!(AdvisoryCode::from_status(&format!("serving; {part}")), set);
            assert_eq!(
                AdvisoryCode::from_status(&format!("ready; t2 ok; {part}; pools 1/1")),
                set
            );
        }
        assert_eq!(AdvisoryCode::status_part(&[]), "");
        for none in [
            "serving",
            "",
            "serving; advisories: revocation_feed_gone",
            "degraded; advisories: pools_not_open, RevocationFeedStale",
        ] {
            assert!(AdvisoryCode::from_status(none).is_empty(), "{none}");
        }
        assert_eq!(
            AdvisoryCode::from_status(
                "serving; advisories: bogus, revocation_feed_stale, revocation_feed_stale"
            ),
            vec![RevocationFeedStale]
        );
    }

    /// WP-D3-17 L2b, the SEAM-19 key owner's condition (a): the advisory set is closed. ALLOW: each name
    /// round-trips, and `as_str` is the serde name. DENY: a name outside the set, a reason code's name and a near-miss
    /// spelling do not decode, so an unknown advisory cannot be represented.
    #[test]
    fn l2b_the_advisory_set_is_closed_and_its_names_are_the_wire_names() {
        let names = [
            "revocation_feed_stale",
            "revocation_feed_staleness_not_below_admission_lifetime",
            "revocation_feed_unconfigured",
            "audit_spool_unavailable",
            "protection_rows_lost",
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
                | AdvisoryCode::RevocationFeedUnconfigured
                | AdvisoryCode::AuditSpoolUnavailable
                | AdvisoryCode::ProtectionRowsLost => {}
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
