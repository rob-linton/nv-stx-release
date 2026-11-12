//! Bucket limits (SEAM-21 §3.5 "PATCH validation", §3.8.3, §3.20; SEAM-21 slice 1): the typed `set`/`unset` change a
//! bucket owner asks for, its validation against a [`DimensionRegistry`], the document's ETag, and (feature `json`)
//! the JSON request and view forms.
//!
//! The bucket's configured document lives in the namespace domain (OD-ADM-10: SEAM-03 `0x0A` BucketConfigDocument,
//! `config_kind` `0x0100`); its bytes are SEAM-03's, written by CP-019. This module is pure: it decides what a change
//! means and whether this binary may accept it, never how it is stored.
//!
//! - **ETag** (INVENTED in slice 1; SEAM-21 §3.20 shows `"\"lim-17\""`): `"lim-<generation>"`, quoted, with
//!   `"lim-0"` for a bucket that has no document yet. A write names it in `If-Match`.
//! - **Request** (JSON, §3.5 "typed `set`/`unset` per dimension"): `{"set": [{"dimension": <name>, "ceiling":
//!   LimitValue, "guaranteed": "<decimal>", "burst": BurstPolicy}], "unset": [<name>]}`, at most
//!   [`LIMITS_BODY_MAX`] bytes, no unknown key, at least one entry, no dimension twice.
//! - **Validation** ([`DimensionRegistry::check_bucket_patch`]): every named dimension settable at bucket scope and
//!   enforced by the registry, else `ADM_DIMENSION_UNSUPPORTED` [ARCH] (ADMIN §6 L210); a non-zero `guaranteed` is
//!   refused (no guarantee ledger yet, §3.17.1).
//!
//! Deferred to slice 2 (SEAM-21 §3.8.3): the `limits.changed` outbox event, the parent-ceiling check
//! (`ADM_PARENT_LIMIT`; no namespace grant exists yet, so every parent is unbounded) and the guarantee ledger.

use std::collections::BTreeMap;

use crate::dims::{DimensionCode, DimensionRegistry, Scopes};
use crate::limits::{LimitTerms, parse_decimal};

/// The largest bucket-limits request body, in bytes.
pub const LIMITS_BODY_MAX: usize = 4 * 1024;

/// The ETag of a bucket's limits document at `generation` (0: no document), quoted: `"lim-<generation>"`.
#[must_use]
pub fn etag(generation: u64) -> String {
    format!("\"lim-{generation}\"")
}

/// The generation an `If-Match` value names: exactly one quoted `"lim-<canonical decimal>"`, optional surrounding
/// whitespace; `None` for anything else (`*`, a weak tag, a list, another tag), which can never match a limits ETag.
#[must_use]
pub fn parse_if_match(value: &[u8]) -> Option<u64> {
    let v = core::str::from_utf8(value.trim_ascii()).ok()?;
    parse_decimal(v.strip_prefix("\"lim-")?.strip_suffix('"')?)
}

/// A typed bucket-limits change: the terms to set and the dimensions to return to their registry default.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimitsPatch {
    /// Dimensions to set, each at most once.
    pub set: Vec<(DimensionCode, LimitTerms)>,
    /// Dimensions to unset, each at most once and never also set.
    pub unset: Vec<DimensionCode>,
}

/// Why a request's encoding was refused (`ADM_LIMIT_ENCODING_INVALID`, nothing read or written).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PatchError {
    /// The body exceeds [`LIMITS_BODY_MAX`].
    TooLarge,
    /// Not the JSON form: a wrong type, an unknown key, a non-canonical decimal, a tri-state outside §3.5.
    Malformed,
    /// A dimension name this binary has no registry row for.
    UnknownDimension,
    /// A dimension named twice, or both set and unset.
    Duplicate,
    /// Nothing to change (a no-op is refused, never a silent success).
    Empty,
}

/// Why a well-formed change was refused by the registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PatchRefusal {
    /// The dimension cannot be set at bucket scope by this binary: not a bucket-scope row, report-only, or not
    /// enforced (`ADM_DIMENSION_UNSUPPORTED`).
    Unsupported(DimensionCode),
    /// A non-zero `guaranteed`: guarantees need the §3.17.1 ledger, which this release does not offer.
    GuaranteeUnsupported(DimensionCode),
}

impl LimitsPatch {
    /// Checks the change's own rules (no registry): at least one entry, no dimension twice.
    ///
    /// # Errors
    /// [`PatchError::Empty`] or [`PatchError::Duplicate`].
    pub fn check(&self) -> Result<(), PatchError> {
        if self.set.is_empty() && self.unset.is_empty() {
            return Err(PatchError::Empty);
        }
        let mut seen = std::collections::BTreeSet::new();
        for d in self.set.iter().map(|(d, _)| d).chain(&self.unset) {
            if !seen.insert(*d) {
                return Err(PatchError::Duplicate);
            }
        }
        Ok(())
    }

    /// Applies the change to `configured` (the document's terms; an absent key is the registry default).
    pub fn apply(&self, configured: &mut BTreeMap<DimensionCode, LimitTerms>) {
        for d in &self.unset {
            configured.remove(d);
        }
        for (d, t) in &self.set {
            configured.insert(*d, *t);
        }
    }
}

impl DimensionRegistry {
    /// SEAM-21 §3.5 "PATCH validation" for a bucket scope, against this registry: every dimension the change names
    /// (set or unset) is a settable bucket-scope row this registry enforces, and no set term carries a guarantee.
    ///
    /// # Errors
    /// The first [`PatchRefusal`], in the change's order (sets, then unsets).
    pub fn check_bucket_patch(&self, patch: &LimitsPatch) -> Result<(), PatchRefusal> {
        let usable = |d: DimensionCode| {
            d.row()
                .is_some_and(|r| r.settable() && r.scopes.contains(Scopes::B))
                && self.is_enforced(d)
        };
        for (d, t) in &patch.set {
            // SEAM-21 INV-ADM-17: only an enforced dimension accepts a ceiling; never stored unenforced
            if !usable(*d) {
                return Err(PatchRefusal::Unsupported(*d));
            }
            if t.guaranteed != 0 {
                return Err(PatchRefusal::GuaranteeUnsupported(*d));
            }
        }
        for d in &patch.unset {
            if !usable(*d) {
                return Err(PatchRefusal::Unsupported(*d));
            }
        }
        Ok(())
    }
}

#[cfg(feature = "json")]
mod json {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Serialize};

    use super::{LIMITS_BODY_MAX, LimitsPatch, PatchError, etag};
    use crate::dims::{DimensionCode, DimensionRegistry, bucket_rows};
    use crate::limits::{BurstPolicy, LimitTerms, LimitValue};

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PatchWire {
        #[serde(default)]
        set: Vec<SetWire>,
        #[serde(default)]
        unset: Vec<String>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SetWire {
        dimension: String,
        ceiling: LimitValue,
        guaranteed: String,
        burst: BurstPolicy,
    }

    impl LimitsPatch {
        /// The change a JSON request body asks for (module docs), with its own rules checked.
        ///
        /// # Errors
        /// The first [`PatchError`].
        pub fn from_json(body: &[u8]) -> Result<Self, PatchError> {
            if body.len() > LIMITS_BODY_MAX {
                return Err(PatchError::TooLarge);
            }
            let w: PatchWire = serde_json::from_slice(body).map_err(|_| PatchError::Malformed)?;
            let code =
                |name: &str| DimensionCode::from_name(name).ok_or(PatchError::UnknownDimension);
            let mut set = Vec::with_capacity(w.set.len());
            for s in w.set {
                let guaranteed =
                    crate::limits::parse_decimal(&s.guaranteed).ok_or(PatchError::Malformed)?;
                set.push((
                    code(&s.dimension)?,
                    LimitTerms {
                        ceiling: s.ceiling,
                        guaranteed,
                        burst: s.burst,
                    },
                ));
            }
            let unset = w
                .unset
                .iter()
                .map(|n| code(n))
                .collect::<Result<Vec<_>, _>>()?;
            let p = Self { set, unset };
            p.check()?;
            Ok(p)
        }
    }

    #[derive(Serialize)]
    struct ViewEntry<'a> {
        dimension: &'a str,
        unit: &'a str,
        enforced: bool,
        source: &'a str,
        terms: LimitTerms,
    }

    #[derive(Serialize)]
    struct View<'a> {
        scope: &'a str,
        generation: String,
        etag: String,
        dimensions: Vec<ViewEntry<'a>>,
    }

    /// The JSON view of a bucket's limits (SEAM-21 §3.20, the slice-1 subset; shape INVENTED pending the SEAM-21
    /// §3.20 rows): the document's `generation` (0: none) and `etag`, then one entry per settable bucket-scope
    /// dimension of the registry in code order, with its unit, whether `registry` enforces it, and its terms: the
    /// configured ones (`source` `"bucket"`) or the registry default (`source` `"default"`).
    ///
    /// # Errors
    /// `serde_json`'s, which these types never raise.
    pub fn bucket_view(
        registry: &DimensionRegistry,
        generation: u64,
        configured: &BTreeMap<DimensionCode, LimitTerms>,
    ) -> Result<Vec<u8>, serde_json::Error> {
        let dimensions = bucket_rows()
            .map(|r| {
                let (source, terms) = configured
                    .get(&r.code)
                    .map_or(("default", r.default_terms()), |t| ("bucket", *t));
                ViewEntry {
                    dimension: r.name,
                    unit: r.unit,
                    enforced: registry.is_enforced(r.code),
                    source,
                    terms,
                }
            })
            .collect();
        serde_json::to_vec(&View {
            scope: "bucket",
            generation: generation.to_string(),
            etag: etag(generation),
            dimensions,
        })
    }
}

#[cfg(feature = "json")]
pub use json::bucket_view;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::limits::{BurstPolicy, LimitValue};

    const TOTAL: DimensionCode = DimensionCode::LOGICAL_TOTAL_BYTES;

    fn terms(n: u64) -> LimitTerms {
        LimitTerms {
            ceiling: LimitValue::Max(n),
            guaranteed: 0,
            burst: BurstPolicy::None,
        }
    }

    #[test]
    fn the_etag_round_trips_and_nothing_else_parses() {
        for g in [0, 1, 17, u64::MAX] {
            assert_eq!(parse_if_match(etag(g).as_bytes()), Some(g));
        }
        assert_eq!(parse_if_match(b"  \"lim-3\" "), Some(3));
        for bad in [
            &b"*"[..],
            b"W/\"lim-3\"",
            b"\"lim-03\"",
            b"\"lim-\"",
            b"lim-3",
            b"\"lim-3\", \"lim-4\"",
            b"\"x\"",
            b"\"lim-18446744073709551616\"",
            b"",
        ] {
            assert_eq!(parse_if_match(bad), None, "{bad:?}");
        }
    }

    /// DENY: an empty change, a dimension twice or both set and unset. PRESERVE: a set and an unset of two dimensions.
    #[test]
    fn a_change_names_each_dimension_once() {
        let empty = LimitsPatch {
            set: vec![],
            unset: vec![],
        };
        assert_eq!(empty.check(), Err(PatchError::Empty));
        let twice = LimitsPatch {
            set: vec![(TOTAL, terms(1))],
            unset: vec![TOTAL],
        };
        assert_eq!(twice.check(), Err(PatchError::Duplicate));
        let ok = LimitsPatch {
            set: vec![(TOTAL, terms(1))],
            unset: vec![DimensionCode::OBJECT_COUNT],
        };
        assert_eq!(ok.check(), Ok(()));
    }

    /// DENY: production refuses every dimension but `logical_total_bytes` (slice 2; slice 1 refused all); any registry
    /// refuses a report-only or non-bucket row and a guarantee. PRESERVE: a registry enforcing `logical_total_bytes`,
    /// production's included, accepts its set and unset.
    #[test]
    fn the_registry_decides_what_a_bucket_change_may_name() {
        let set = |d, t| LimitsPatch {
            set: vec![(d, t)],
            unset: vec![],
        };
        let prod = DimensionRegistry::production();
        assert_eq!(prod.check_bucket_patch(&set(TOTAL, terms(5))), Ok(()));
        let count = DimensionCode::OBJECT_COUNT;
        assert_eq!(
            prod.check_bucket_patch(&set(count, terms(5))),
            Err(PatchRefusal::Unsupported(count))
        );
        assert_eq!(
            prod.check_bucket_patch(&LimitsPatch {
                set: vec![],
                unset: vec![count],
            }),
            Err(PatchRefusal::Unsupported(count))
        );
        let reg = DimensionRegistry::enforcing(&[TOTAL, DimensionCode(0x0006)]);
        assert_eq!(reg.check_bucket_patch(&set(TOTAL, terms(5))), Ok(()));
        let unset = LimitsPatch {
            set: vec![],
            unset: vec![TOTAL],
        };
        assert_eq!(reg.check_bucket_patch(&unset), Ok(()));
        assert_eq!(prod.check_bucket_patch(&unset), Ok(()));
        // bucket_count has no bucket scope, even when enforced
        let bc = DimensionCode(0x0006);
        assert_eq!(
            reg.check_bucket_patch(&set(bc, terms(5))),
            Err(PatchRefusal::Unsupported(bc))
        );
        let mut g = terms(5);
        g.guaranteed = 1;
        assert_eq!(
            reg.check_bucket_patch(&set(TOTAL, g)),
            Err(PatchRefusal::GuaranteeUnsupported(TOTAL))
        );
    }

    #[test]
    fn apply_sets_then_unsets() {
        let mut m = BTreeMap::new();
        m.insert(DimensionCode::OBJECT_COUNT, terms(9));
        LimitsPatch {
            set: vec![(TOTAL, terms(1))],
            unset: vec![DimensionCode::OBJECT_COUNT],
        }
        .apply(&mut m);
        assert_eq!(m.into_iter().collect::<Vec<_>>(), vec![(TOTAL, terms(1))]);
    }

    #[cfg(feature = "json")]
    mod json {
        use super::*;

        /// PRESERVE: the XO's example body. DENY: a bare number, an unknown key, a numeric guarantee, an unknown
        /// dimension, an unknown mode, an over-long body.
        #[test]
        fn the_json_request_form_is_strict() {
            let ok = br#"{"set":[{"dimension":"logical_total_bytes","ceiling":{"mode":"max","value":"1099511627776"},"guaranteed":"0","burst":{"mode":"none"}}],"unset":["object_count"]}"#;
            let p = LimitsPatch::from_json(ok).unwrap();
            assert_eq!(p.set, vec![(TOTAL, terms(1_099_511_627_776))]);
            assert_eq!(p.unset, vec![DimensionCode::OBJECT_COUNT]);
            for (bad, why) in [
                (&br#"0"#[..], PatchError::Malformed),
                (br#"{"set":[],"unset":[],"x":1}"#, PatchError::Malformed),
                (br#"{"set":[],"unset":[]}"#, PatchError::Empty),
                (br#"{"unset":["object_count","object_count"]}"#, PatchError::Duplicate),
                (br#"{"unset":["logical_totl_bytes"]}"#, PatchError::UnknownDimension),
                (
                    br#"{"set":[{"dimension":"object_count","ceiling":{"mode":"max","value":"1"},"guaranteed":0,"burst":{"mode":"none"}}]}"#,
                    PatchError::Malformed,
                ),
                (
                    br#"{"set":[{"dimension":"object_count","ceiling":{"mode":"max","value":"1"},"guaranteed":"0","burst":{"mode":"some"}}]}"#,
                    PatchError::Malformed,
                ),
                (
                    br#"{"set":[{"dimension":"object_count","ceiling":{"mode":"max","value":"1"},"guaranteed":"0"}]}"#,
                    PatchError::Malformed,
                ),
            ] {
                assert_eq!(LimitsPatch::from_json(bad), Err(why), "{}", String::from_utf8_lossy(bad));
            }
            let long = vec![b' '; LIMITS_BODY_MAX + 1];
            assert_eq!(LimitsPatch::from_json(&long), Err(PatchError::TooLarge));
        }

        /// The view lists every bucket-scope row with its default when nothing is configured, and the configured
        /// terms with `source` `bucket` once set.
        #[test]
        fn the_view_shows_defaults_and_configured_terms() {
            let reg = DimensionRegistry::enforcing(&[TOTAL]);
            let v: serde_json::Value =
                serde_json::from_slice(&bucket_view(&reg, 0, &BTreeMap::new()).unwrap()).unwrap();
            assert_eq!(v["generation"], "0");
            assert_eq!(v["etag"], "\"lim-0\"");
            let dims = v["dimensions"].as_array().unwrap();
            let total = dims
                .iter()
                .find(|d| d["dimension"] == "logical_total_bytes")
                .unwrap();
            assert_eq!(total["enforced"], true);
            assert_eq!(total["source"], "default");
            assert_eq!(total["terms"]["ceiling"]["mode"], "unlimited_within_parent");
            let oc = dims
                .iter()
                .find(|d| d["dimension"] == "object_count")
                .unwrap();
            assert_eq!(oc["enforced"], false);
            assert_eq!(oc["terms"]["ceiling"]["mode"], "disabled");
            let mut m = BTreeMap::new();
            m.insert(TOTAL, terms(5));
            let v: serde_json::Value =
                serde_json::from_slice(&bucket_view(&reg, 2, &m).unwrap()).unwrap();
            assert_eq!(v["etag"], "\"lim-2\"");
            let total = v["dimensions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|d| d["dimension"] == "logical_total_bytes")
                .unwrap();
            assert_eq!(total["source"], "bucket");
            assert_eq!(total["terms"]["ceiling"]["value"], "5");
            assert_eq!(total["terms"]["guaranteed"], "0");
            assert_eq!(total["terms"]["burst"]["mode"], "none");
        }
    }
}
