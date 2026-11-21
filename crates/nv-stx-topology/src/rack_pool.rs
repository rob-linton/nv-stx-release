//! A node's rack-pool key and eligibility (SEAM-11 §3.3 `RackKey`, §3.16 rack pools, §3.27 what CP-020 is owed):
//! the single-node part of WP-D3-05.
//!
//! [`node_rack_pool`] is pure (INV-TOP-46): the node's own `site` and `rack` tags in, its key and pool state out.
//! Membership, weights and successors need admission records and role facts that do not exist yet, so nothing here
//! claims a member; no production pool state is ever built.

use crate::placement::HaClaim;

/// A rack's identity, `(site, rack)` (§3.3). The two strings are the node's tags exactly as declared: never
/// case-folded, trimmed or otherwise normalised, so a later join on them is byte for byte.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RackKey {
    /// The `site` tag.
    pub site: String,
    /// The `rack` tag.
    pub rack: String,
}

/// Whether a node can sit in a rack-aware ingress pool.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RackPoolState {
    /// A tag is missing: the node belongs to no rack pool.
    Excluded,
    /// Both tags are present but unvalidated: a development pool only, never a production one. The production state
    /// is reserved and has no variant.
    DevelopmentOnly,
}

/// This node's rack pool: its key (`None` when excluded), its state and the pool's HA claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeRackPool {
    /// The pool's `(site, rack)`; `None` exactly when [`RackPoolState::Excluded`].
    pub key: Option<RackKey>,
    /// The node's eligibility.
    pub state: RackPoolState,
    /// Always [`HaClaim::None`].
    pub ha_claim: HaClaim,
}

/// The rack pool of a node whose `[topology]` declares `site` and `rack`. A missing or empty tag excludes the node;
/// both present give a development-only pool keyed by the exact tag strings. Deterministic, no I/O.
#[must_use]
pub fn node_rack_pool(site: Option<&str>, rack: Option<&str>) -> NodeRackPool {
    fn present(t: Option<&str>) -> Option<&str> {
        t.filter(|s| !s.is_empty())
    }
    match (present(site), present(rack)) {
        // SEAM-11 INV-TOP-04: tags never validated here, so both present is a development pool only, never production
        (Some(site), Some(rack)) => NodeRackPool {
            key: Some(RackKey {
                site: site.to_owned(),
                rack: rack.to_owned(),
            }),
            state: RackPoolState::DevelopmentOnly,
            // SEAM-11 INV-TOP-33: a single node's pool is never advertised as HA
            ha_claim: HaClaim::None,
        },
        // SEAM-11 INV-TOP-04: a missing or empty tag excludes the node from every rack-aware pool
        _ => NodeRackPool {
            key: None,
            state: RackPoolState::Excluded,
            ha_claim: HaClaim::None,
        },
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const ABSENT: [Option<&str>; 2] = [None, Some("")];

    /// CT-TOP-04 (unit part): a missing or empty site or rack is always excluded, with no key and no HA claim; never
    /// development-only without both tags.
    #[test]
    fn a_missing_or_empty_tag_is_always_excluded() {
        let excluded = NodeRackPool {
            key: None,
            state: RackPoolState::Excluded,
            ha_claim: HaClaim::None,
        };
        for a in ABSENT {
            for b in ABSENT.into_iter().chain([Some("rack-07")]) {
                assert_eq!(node_rack_pool(a, b), excluded, "{a:?} {b:?}");
                assert_eq!(node_rack_pool(b, a), excluded, "{b:?} {a:?}");
            }
        }
    }

    #[test]
    fn both_tags_give_a_development_only_pool_with_the_key() {
        let p = node_rack_pool(Some("melbourne-dc1"), Some("rack-07"));
        assert_eq!(
            p,
            NodeRackPool {
                key: Some(RackKey {
                    site: "melbourne-dc1".to_owned(),
                    rack: "rack-07".to_owned()
                }),
                state: RackPoolState::DevelopmentOnly,
                ha_claim: HaClaim::None,
            }
        );
        assert_eq!(p.ha_claim.as_str(), "none");
    }

    /// The key is the exact tag bytes: no case-folding and no trimming (whitespace is not empty), so CP-020 can join
    /// on them byte for byte.
    #[test]
    fn the_key_is_never_normalised() {
        for (site, rack) in [("Site-A", "Rack-01"), (" site ", "RACK\t"), ("ß", "İ")] {
            let p = node_rack_pool(Some(site), Some(rack));
            let k = p.key.unwrap();
            assert_eq!((k.site.as_str(), k.rack.as_str()), (site, rack));
            assert_eq!(p.state, RackPoolState::DevelopmentOnly);
        }
    }

    /// CT-DM-20 (unit part): a rack name reused in another site is a different `RackKey`, never the same rack pool.
    #[test]
    fn ct_dm_20_the_same_rack_name_in_two_sites_is_two_rack_keys() {
        let a = node_rack_pool(Some("site-a"), Some("rack-07"));
        let b = node_rack_pool(Some("site-b"), Some("rack-07"));
        assert_eq!(a.state, RackPoolState::DevelopmentOnly);
        assert_eq!(b.state, RackPoolState::DevelopmentOnly);
        assert_ne!(a.key, b.key);
        let keys: std::collections::BTreeSet<RackKey> =
            [a.key, b.key].into_iter().flatten().collect();
        assert_eq!(keys.len(), 2);
        // and the same site with the same rack name is one key
        assert_eq!(
            node_rack_pool(Some("site-a"), Some("rack-07")).key,
            node_rack_pool(Some("site-a"), Some("rack-07")).key
        );
    }

    /// CT-TOP-46: the same tags always give the same pool.
    #[test]
    fn node_rack_pool_is_deterministic() {
        for (s, r) in [
            (Some("a"), Some("b")),
            (None, Some("b")),
            (Some("a"), Some("")),
            (None, None),
        ] {
            assert_eq!(node_rack_pool(s, r), node_rack_pool(s, r));
        }
    }
}
