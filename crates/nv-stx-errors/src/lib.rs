//! `nv-stx-errors`: error taxonomy, retry classes and mappings (SEAM-20).
//!
//! Contract: `PLANS/architecture/seams/SEAM-20-errors-retries.md`. L0 leaf with no internal dependencies
//! (SEAM-01 §3.3; OD-ERR-01 (a)); no I/O, no async runtime. Implemented so far (WP-M0-07 slice 1): the error model
//! of §3.2-§3.8 (`ErrorKind`, `ErrorCode`, `RetryClass`, `Effect`, `NvStxError`), `ReconcileRef` (§3.17) and the
//! registry generated from `schemas/errors/` (OD-ERR-02 (a)), and the nv-stxctl exit-code mapping
//! `map::cli` (§3.26). With the optional `serde` feature, the §3.21 problem document model `map::problem`
//! (WP-D0-06 slice 1; re-exported by `nv-stx-mgmt-api`), with the per-kind HTTP status, the tenant-audience form
//! and `schemas/errors/problem.v1.schema.json` (slice 2, CT-ERR-05). SEAM-20 0.14 adds `map::rpc`: the
//! `ErrorStatus` wire model of `schemas/errors/error-status.v1.proto`, `NvStxError::to_status` and the §3.22
//! decoding rules (CT-ERR-03); the wire crates mirror the proto in prost. Detail, retry decision, backoff, deadlines,
//! idempotency, partial outcomes and the other surface mappings arrive with the following WP-M0-07 slices.
#![forbid(unsafe_code)]

pub mod backoff;
mod code;
mod deadline;
mod effect;
mod error;
mod generated;
/// The §3.16 binding tuple `binding_digest` hashes (the input encoding; the caller hashes).
pub mod idempotency;
pub mod map;
mod reconcile;
pub mod registry;
mod retry;

pub use code::ErrorCode;
pub use deadline::{
    Deadline, HopReserve, MAX_WIRE_BUDGET, MIN_FORWARD, ProgressDeadline, RemainingBudget,
};
pub use effect::{Effect, ErrorDelivery, ResponsePhase};
pub use error::{Builder, GuardId, NvStxError, RetryAfter, StaticError};
pub use generated::kinds::{ErrorFamily, ErrorKind};
pub use generated::{
    adm, auz, bak, bil, con, dep, dm, err, ext, id, io, kms, lk, md, mgt, net, pf, rpc, s3, tel,
};
pub use reconcile::{ReconcileRef, Reconciled};
pub use retry::RetryClass;

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-20-errors-retries.md`).
pub const SEAM_VERSION: &str = "1.0";

#[cfg(test)]
mod tests {
    use super::*;

    /// Golden wire values hand-written in schemas/errors/fixtures/err/kinds.v1.json (independent of the generator).
    #[test]
    fn kinds_match_golden_fixture() {
        let fixture = include_str!("../../../schemas/errors/fixtures/err/kinds.v1.json");
        let body = fixture
            .split("\"kinds\": {")
            .nth(1)
            .and_then(|s| s.split('}').next())
            .expect("kinds object");
        let mut seen = 0;
        for pair in body.split(',') {
            let Some((k, v)) = pair.split_once(':') else {
                continue;
            };
            let code = k.trim().trim_matches('"');
            let value: u16 = v.trim().parse().expect("number");
            let kind =
                ErrorKind::from_wire(value).unwrap_or_else(|| panic!("{code}={value} unknown"));
            assert_eq!(kind.public_code(), code, "value {value}");
            assert_eq!(kind.to_wire(), value);
            seen += 1;
        }
        assert_eq!(seen, 44);
        assert_eq!(ErrorKind::ALL.len(), 44);
        let invalid = fixture
            .split("\"invalid\": [")
            .nth(1)
            .and_then(|s| s.split(']').next())
            .expect("invalid list");
        for v in invalid.split(',') {
            let v: u16 = v.trim().parse().expect("number");
            assert_eq!(ErrorKind::from_wire(v), None, "{v}");
        }
    }

    #[test]
    fn kind_table_properties() {
        let mut codes = std::collections::BTreeSet::new();
        for k in ErrorKind::ALL {
            assert!(
                codes.insert(k.public_code()),
                "duplicate {}",
                k.public_code()
            );
            assert_eq!(ErrorKind::from_wire(k.to_wire()), Some(k));
        }
        // §3.3 fixed names (ADMIN §1.1 L42) and the rows with two effects.
        assert_eq!(
            ErrorKind::FeatureNotInstalled.public_code(),
            "feature_not_installed"
        );
        assert_eq!(
            ErrorKind::ProviderUnavailable.public_code(),
            "provider_unavailable"
        );
        assert_eq!(
            ErrorKind::DependencyUnavailable.public_code(),
            "dependency_unavailable"
        );
        assert_eq!(
            ErrorKind::DeadlineExceeded.effect_allowed(),
            &[Effect::Unknown]
        );
        assert_eq!(ErrorKind::Cancelled.effect_allowed(), &[Effect::Committed]);
        assert_eq!(ErrorKind::OutcomeUnknown.default_effect(), Effect::Unknown);
        assert_eq!(
            ErrorKind::OutcomeUnknown.default_retry(),
            RetryClass::Reconcile
        );
        assert_eq!(ErrorKind::Overloaded.family(), ErrorFamily::Availability);
        assert_eq!(ErrorFamily::Availability.name(), "availability");
    }

    const SEAM20_DOC: &str =
        include_str!("../../../PLANS/architecture/seams/SEAM-20-errors-retries.md");

    /// The §3.21 "Problem title per kind" table, parsed from the seam document (the oracle): `code` → title.
    fn doc_title_table() -> std::collections::BTreeMap<String, String> {
        let section = SEAM20_DOC
            .split("\nProblem title per kind [PROPOSED]")
            .nth(1)
            .expect("§3.21 title table present");
        let mut map = std::collections::BTreeMap::new();
        let mut in_table = false;
        for l in section.lines() {
            if !l.starts_with('|') {
                if in_table {
                    break;
                }
                continue;
            }
            in_table = true;
            let cells: Vec<&str> = l.split('|').map(str::trim).collect();
            let (Some(kind), Some(title)) = (cells.get(1), cells.get(2)) else {
                continue;
            };
            let Some(code) = kind.strip_prefix('`').and_then(|k| k.strip_suffix('`')) else {
                continue; // header and separator
            };
            let prev = map.insert(code.to_owned(), (*title).to_owned());
            assert!(prev.is_none(), "§3.21: kind {code} has two title rows");
        }
        map
    }

    /// CT-ERR-05 (title half): the generated titles equal the seam document's table, kind for kind.
    #[test]
    fn ct_err_05_titles_match_the_seam_document() {
        let table = doc_title_table();
        assert_eq!(
            table.len(),
            ErrorKind::ALL.len(),
            "the title table covers every kind"
        );
        for k in ErrorKind::ALL {
            assert_eq!(
                table.get(k.public_code()).map(String::as_str),
                Some(k.title()),
                "{}",
                k.public_code()
            );
        }
    }

    /// CT-ERR-05 (rule half): a second, independent oracle derives every title from its code alone.
    #[test]
    fn ct_err_05_titles_follow_the_sentence_case_rule() {
        for k in ErrorKind::ALL {
            let code = k.public_code();
            let mut want = String::with_capacity(code.len());
            for (i, c) in code.chars().enumerate() {
                want.push(match (i, c) {
                    (_, '_') => ' ',
                    (0, c) => c.to_ascii_uppercase(),
                    (_, c) => c,
                });
            }
            assert_eq!(k.title(), want, "{code}");
            assert!(k.title().is_ascii() && k.title().len() <= 120, "{code}");
        }
        assert_eq!(ErrorKind::ValidationFailed.title(), "Validation failed");
        assert_eq!(
            ErrorKind::FeatureNotInstalled.title(),
            "Feature not installed"
        );
    }

    #[test]
    fn outcome_unknown_codes_default_to_unknown_effect() {
        for e in registry::entries() {
            if e.kind() == ErrorKind::OutcomeUnknown {
                assert_eq!(e.effect(), Effect::Unknown, "{}", e.name());
            }
        }
    }
}
