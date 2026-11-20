//! The product TimePolicy bar (SEAM-06 §3.15.2, §3.15.5 `PATCH S/time-policy`; the XO's ruling of 10 November 2026, kept
//! since): a policy an operator writes counts only NTS, from at least two independent operators. The host clock, chrony,
//! PTP, Amazon Time Sync and any unauthenticated source never count, and nothing here relaxes that.
//!
//! The `TimePolicy` record has no operator field, so the operator of an `nts` source is derived from its
//! `endpoint_ref` (`host:port`, the form storage's sampler dials) as the last two DNS labels of the host, lowercased
//! (`ptbtime1.ptb.de` and `ptbtime2.ptb.de` are one operator, `ptb.de`). This errs on the protective side: two
//! operators under one public suffix (`a.co.uk`, `b.co.uk`) count as one, never the reverse. An IP literal, or a host
//! of fewer than two labels, names no operator and is refused.
//!
//! The rules, in order (the first broken one is the refusal):
//! 1. every source is `nts` ([`BarRefusal::NotNts`]; an unknown kind is never admitted);
//! 2. `min_agreeing_sources` is at least 2 ([`BarRefusal::MinAgreeingBelowTwo`]);
//! 3. every source names an operator ([`BarRefusal::OperatorUnknown`]);
//! 4. at least two distinct operators ([`BarRefusal::TooFewOperators`]);
//! 5. no single operator holds `min_agreeing_sources` sources or more ([`BarRefusal::OneOperatorQuorum`]): any set of
//!    agreeing sources that qualifies time spans at least two operators.
//!
//! Pure: no I/O, no clock, no DNS.

use std::collections::BTreeMap;

use super::SourceKind;

/// One `TimePolicy.sources[]` entry as the bar reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BarSource<'a> {
    /// The source's kind; `None` for a kind outside the §3.15.2 registry.
    pub kind: Option<SourceKind>,
    /// Its `endpoint_ref` (`host:port`).
    pub endpoint_ref: &'a str,
}

/// What a policy that passes the bar counts (the audit record's `source_count` and `operator_count`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyBar {
    /// The number of sources.
    pub source_count: u32,
    /// The number of distinct operators.
    pub operator_count: u32,
}

/// Why a policy is refused (module docs, the rules).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BarRefusal {
    /// A source is not `nts` (the development test clock, or an unknown kind).
    NotNts,
    /// `min_agreeing_sources` is below 2.
    MinAgreeingBelowTwo,
    /// A source's endpoint names no operator (an IP literal, one label, no `host:port`).
    OperatorUnknown,
    /// Fewer than two distinct operators.
    TooFewOperators,
    /// One operator alone holds `min_agreeing_sources` sources or more.
    OneOperatorQuorum,
}

impl BarRefusal {
    /// The log and problem-detail text (never a source's value).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotNts => "a source is not nts",
            Self::MinAgreeingBelowTwo => "min_agreeing_sources is below 2",
            Self::OperatorUnknown => "a source endpoint names no operator",
            Self::TooFewOperators => "fewer than 2 independent operators",
            Self::OneOperatorQuorum => "one operator can qualify time alone",
        }
    }
}

/// The operator an `endpoint_ref` names (module docs), or `None`.
#[must_use]
pub fn operator_of(endpoint_ref: &str) -> Option<String> {
    let (host, port) = endpoint_ref.rsplit_once(':')?;
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    // an IP literal (v4, or a bracketed or bare v6) names an address, never an operator
    if host.contains(':') || host.starts_with('[') || host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let labels: Vec<&str> = host.split('.').collect();
    let ok = |l: &&str| {
        !l.is_empty()
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    if labels.len() < 2 || !labels.iter().all(ok) {
        return None;
    }
    let last_two = labels.get(labels.len().saturating_sub(2)..)?;
    Some(last_two.join("."))
}

/// The bar over `sources` with `min_agreeing_sources` (module docs).
///
/// # Errors
/// The first [`BarRefusal`] in rule order.
pub fn check_product_policy(
    sources: &[BarSource<'_>],
    min_agreeing_sources: u32,
) -> Result<PolicyBar, BarRefusal> {
    // SEAM-06 INV-LK-33: only authenticated NTS counts toward a product policy; a test clock or an unknown kind never
    if sources.iter().any(|s| s.kind != Some(SourceKind::Nts)) {
        return Err(BarRefusal::NotNts);
    }
    if min_agreeing_sources < 2 {
        return Err(BarRefusal::MinAgreeingBelowTwo);
    }
    let mut per_operator: BTreeMap<String, u32> = BTreeMap::new();
    for s in sources {
        let op = operator_of(s.endpoint_ref).ok_or(BarRefusal::OperatorUnknown)?;
        let n = per_operator.entry(op).or_insert(0);
        *n = n.saturating_add(1);
    }
    if per_operator.len() < 2 {
        return Err(BarRefusal::TooFewOperators);
    }
    // SEAM-06 INV-LK-33: no one operator can qualify time on its own (the XO's bar of 10 November 2026)
    if per_operator.values().any(|n| *n >= min_agreeing_sources) {
        return Err(BarRefusal::OneOperatorQuorum);
    }
    Ok(PolicyBar {
        source_count: u32::try_from(sources.len()).unwrap_or(u32::MAX),
        operator_count: u32::try_from(per_operator.len()).unwrap_or(u32::MAX),
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn nts(e: &str) -> BarSource<'_> {
        BarSource {
            kind: Some(SourceKind::Nts),
            endpoint_ref: e,
        }
    }

    /// ALLOW: two operators, one source each, min 2; three sources over two operators with min 3 (no operator alone
    /// reaches 3). The counts are the record's.
    #[test]
    fn allow_nts_from_two_independent_operators() {
        let two = [nts("time.cloudflare.com:4460"), nts("nts.netnod.se:4460")];
        assert_eq!(
            check_product_policy(&two, 2),
            Ok(PolicyBar {
                source_count: 2,
                operator_count: 2
            })
        );
        let three = [
            nts("ptbtime1.ptb.de:4460"),
            nts("PTBTIME2.ptb.de.:4460"),
            nts("nts.netnod.se:4460"),
        ];
        assert_eq!(
            check_product_policy(&three, 3),
            Ok(PolicyBar {
                source_count: 3,
                operator_count: 2
            })
        );
    }

    /// DENY: a test-clock or unknown kind; min below 2; one operator (two hosts of one domain); an operator that can
    /// qualify alone (two of three sources at min 2); an IP literal, a single label and a missing port.
    #[test]
    fn deny_anything_but_nts_from_two_independent_operators() {
        let tc = BarSource {
            kind: Some(SourceKind::DevelopmentTestClock),
            endpoint_ref: "",
        };
        let unknown = BarSource {
            kind: None,
            endpoint_ref: "time.example.org:123",
        };
        let a = nts("time.cloudflare.com:4460");
        assert_eq!(check_product_policy(&[a, tc], 2), Err(BarRefusal::NotNts));
        assert_eq!(
            check_product_policy(&[a, unknown], 2),
            Err(BarRefusal::NotNts)
        );
        let b = nts("nts.netnod.se:4460");
        assert_eq!(
            check_product_policy(&[a, b], 1),
            Err(BarRefusal::MinAgreeingBelowTwo)
        );
        let same = [nts("ptbtime1.ptb.de:4460"), nts("ptbtime2.ptb.de:4460")];
        assert_eq!(
            check_product_policy(&same, 2),
            Err(BarRefusal::TooFewOperators)
        );
        let lopsided = [nts("ptbtime1.ptb.de:4460"), nts("ptbtime2.ptb.de:4460"), b];
        assert_eq!(
            check_product_policy(&lopsided, 2),
            Err(BarRefusal::OneOperatorQuorum)
        );
        for e in [
            "192.0.2.1:4460",
            "[2001:db8::1]:4460",
            "localhost:4460",
            "a.b",
        ] {
            assert_eq!(
                check_product_policy(&[a, nts(e)], 2),
                Err(BarRefusal::OperatorUnknown),
                "{e}"
            );
        }
    }
}
