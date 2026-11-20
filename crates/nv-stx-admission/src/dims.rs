//! The dimension registry (SEAM-21 §3.4): every dimension's code, name, unit, kind and scopes, its absent-key default
//! (§3.5) and, per registry instance, whether this binary enforces it.
//!
//! [ARCH] Only dimensions the implementation actually enforces are exposed for setting; a PATCH that sets a ceiling on
//! one that is not enforced fails `ADM_DIMENSION_UNSUPPORTED` (ADMIN §6 L210). The static rows ([`ROWS`]) are the §3.4
//! table, mirrored by `schemas/records/adm/dimensions.v1.toml` (held to it by `tests/ct_adm_dimensions.rs`); codes are
//! append-only. Which rows are enforced is a property of the binary and its stage, not of the row: a
//! [`DimensionRegistry`] carries that set, so a write path takes the registry it validates against and a test can name
//! a registry that enforces a dimension production does not yet enforce.
//!
//! SEAM-21 slice 1 (bucket limits): [`DimensionRegistry::production`] enforced nothing. Slice 2 enforces
//! `logical_total_bytes` (`0x0004`) per bucket with the W1 reservation, so the production set is that one code.

use crate::limits::{BurstPolicy, LimitTerms, LimitValue};

/// A SEAM-21 §3.4 dimension code (`u16`, append-only).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DimensionCode(pub u16);

impl DimensionCode {
    /// `logical_total_bytes` (`0x0004`), the default storage ceiling (OD-ADM-04).
    pub const LOGICAL_TOTAL_BYTES: Self = Self(0x0004);
    /// `object_count` (`0x0005`), opt-in.
    pub const OBJECT_COUNT: Self = Self(0x0005);
    /// `request_rate` (`0x0010`).
    pub const REQUEST_RATE: Self = Self(0x0010);
    /// `plugin_jobs` (`0x0020`), concurrent plugin jobs and invocations.
    pub const PLUGIN_JOBS: Self = Self(0x0020);

    /// The registry row of this code; `None` for a code this binary does not know.
    #[must_use]
    pub fn row(self) -> Option<&'static DimensionRow> {
        ROWS.iter().find(|r| r.code == self)
    }

    /// The code of the row named `name` (exact, case-sensitive); `None` for any other text.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        ROWS.iter().find(|r| r.name == name).map(|r| r.code)
    }
}

/// The §3.4 "Kind" column.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DimensionKind {
    /// A stock (bytes or objects held).
    Stock,
    /// A flow (per second).
    Flow,
    /// A concurrency gauge.
    Concurrency,
    /// A set of class codes (`allowed_classes`).
    Class,
    /// Reported only, never a settable ceiling (`physical_bytes`).
    Report,
    /// A reporting counter (`0x0101`-`0x0103`).
    Counter,
}

impl DimensionKind {
    /// The kind's name in `dimensions.v1.toml`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stock => "stock",
            Self::Flow => "flow",
            Self::Concurrency => "concurrency",
            Self::Class => "class",
            Self::Report => "report",
            Self::Counter => "counter",
        }
    }
}

/// The §3.4 "Scopes" column as a set: T tenant, N namespace, B bucket, P principal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Scopes(u8);

impl Scopes {
    /// Tenant.
    pub const T: Self = Self(1);
    /// Namespace (and namespace grant).
    pub const N: Self = Self(2);
    /// Bucket.
    pub const B: Self = Self(4);
    /// Principal (envelope and per-namespace grant).
    pub const P: Self = Self(8);

    /// The union of `self` and `other`.
    #[must_use]
    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether `self` holds every scope of `other`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// The letters, in T N B P order (the `dimensions.v1.toml` form).
    #[must_use]
    pub fn letters(self) -> Vec<&'static str> {
        [
            (Self::T, "T"),
            (Self::N, "N"),
            (Self::B, "B"),
            (Self::P, "P"),
        ]
        .into_iter()
        .filter(|(s, _)| self.contains(*s))
        .map(|(_, l)| l)
        .collect()
    }
}

const TNBP: Scopes = Scopes::T.with(Scopes::N).with(Scopes::B).with(Scopes::P);
const TNP: Scopes = Scopes::T.with(Scopes::N).with(Scopes::P);
const NBP: Scopes = Scopes::N.with(Scopes::B).with(Scopes::P);
const NB: Scopes = Scopes::N.with(Scopes::B);
const TNB: Scopes = Scopes::T.with(Scopes::N).with(Scopes::B);

/// One §3.4 registry row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DimensionRow {
    /// The code.
    pub code: DimensionCode,
    /// The name, as the JSON forms spell it.
    pub name: &'static str,
    /// The unit.
    pub unit: &'static str,
    /// The kind.
    pub kind: DimensionKind,
    /// The scopes a limit of this dimension may be set at.
    pub scopes: Scopes,
    /// §3.5: an opt-in count (`object_count`, `bucket_count`) whose absent key is `Disabled`; every other dimension's
    /// absent key is `UnlimitedWithinParent` [ARCH] (MVP §6 L456).
    pub opt_in: bool,
}

impl DimensionRow {
    /// Whether a ceiling of this dimension may be configured at all: a report-only or counter row never is (§3.4:
    /// `physical_bytes` is "not a tenant-settable ceiling"; `0x0101`-`0x0103` are reporting projections).
    #[must_use]
    pub const fn settable(&self) -> bool {
        !matches!(self.kind, DimensionKind::Report | DimensionKind::Counter)
    }

    /// The terms of an absent key (§3.5): the registry default ceiling, guaranteed 0, burst `None`.
    #[must_use]
    pub const fn default_terms(&self) -> LimitTerms {
        LimitTerms {
            ceiling: if self.opt_in {
                LimitValue::Disabled
            } else {
                LimitValue::UnlimitedWithinParent
            },
            guaranteed: 0,
            burst: BurstPolicy::None,
        }
    }
}

const fn row(
    code: u16,
    name: &'static str,
    unit: &'static str,
    kind: DimensionKind,
    scopes: Scopes,
    opt_in: bool,
) -> DimensionRow {
    DimensionRow {
        code: DimensionCode(code),
        name,
        unit,
        kind,
        scopes,
        opt_in,
    }
}

use DimensionKind::{Class, Concurrency, Counter, Flow, Report, Stock};

/// The SEAM-21 §3.4 table, in code order (the `0x0200`-`0x02FF` internal rows have no M1 member yet).
pub const ROWS: &[DimensionRow] = &[
    row(0x0001, "logical_live_bytes", "bytes", Stock, TNBP, false),
    row(
        0x0002,
        "logical_retained_bytes",
        "bytes",
        Stock,
        TNBP,
        false,
    ),
    row(0x0003, "logical_staged_bytes", "bytes", Stock, TNBP, false),
    row(0x0004, "logical_total_bytes", "bytes", Stock, TNBP, false),
    row(0x0005, "object_count", "objects", Stock, TNBP, true),
    row(0x0006, "bucket_count", "buckets", Stock, TNP, true),
    row(0x0007, "metadata_index_bytes", "bytes", Stock, TNBP, false),
    row(
        0x0008,
        "multipart_uploads",
        "in-progress uploads",
        Stock,
        NBP,
        false,
    ),
    row(0x0009, "active_writer_locks", "locks", Stock, NB, false),
    row(0x0010, "request_rate", "requests/s", Flow, NBP, false),
    row(
        0x0011,
        "request_concurrency",
        "requests",
        Concurrency,
        NBP,
        false,
    ),
    row(0x0012, "ingress_rate", "bytes/s", Flow, NBP, false),
    row(0x0013, "egress_rate", "bytes/s", Flow, NBP, false),
    row(
        0x0020,
        "plugin_jobs",
        "concurrent jobs/invocations",
        Concurrency,
        NBP,
        false,
    ),
    row(0x0021, "plugin_cpu", "millicores", Concurrency, NBP, false),
    row(
        0x0022,
        "plugin_memory_bytes",
        "bytes",
        Concurrency,
        NBP,
        false,
    ),
    row(
        0x0023,
        "plugin_scratch_bytes",
        "bytes",
        Concurrency,
        NBP,
        false,
    ),
    row(
        0x0024,
        "registered_memory_bytes",
        "bytes",
        Concurrency,
        Scopes::N,
        false,
    ),
    row(
        0x0025,
        "background_jobs",
        "concurrent jobs",
        Concurrency,
        NB,
        false,
    ),
    row(0x0030, "allowed_classes", "class codes", Class, TNB, false),
    row(0x0100, "physical_bytes", "bytes", Report, TNB, false),
    row(0x0101, "request_count", "requests", Counter, NBP, false),
    row(0x0102, "ingress_bytes", "bytes", Counter, NBP, false),
    row(0x0103, "egress_bytes", "bytes", Counter, NBP, false),
];

/// The most dimensions one registry enforces (every row).
const MAX_ENFORCED: usize = ROWS.len();

/// Which dimensions this binary enforces (SEAM-21 §3.4 `enforcement`, reduced to enforced or not). A write path takes
/// the registry it validates against, never a global.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DimensionRegistry {
    enforced: [Option<DimensionCode>; MAX_ENFORCED],
}

impl DimensionRegistry {
    /// The production registry of this binary. SEAM-21 slice 2: `logical_total_bytes` (`0x0004`) only, enforced per
    /// bucket by the W1 reservation and its E8 conversion (`crate::escrow`); a bucket-limits write naming any other
    /// dimension is `ADM_DIMENSION_UNSUPPORTED` (INV-ADM-17).
    #[must_use]
    pub const fn production() -> Self {
        // SEAM-21 INV-ADM-17: only a dimension this binary enforces is settable
        let mut enforced = [None; MAX_ENFORCED];
        let mut i = 0;
        while i < ROWS.len() {
            if ROWS[i].code.0 == DimensionCode::LOGICAL_TOTAL_BYTES.0 {
                enforced[i] = Some(ROWS[i].code);
            }
            i += 1;
        }
        Self { enforced }
    }

    /// The production registry of a bucket's limits (S3.4, WP-D2-04 task 5): [`Self::production`] plus `plugin_jobs`
    /// (`0x0020`), which storage enforces at PUT admission on a bound bucket (one slot per PUT whose plans run a
    /// binding's worker, held until its publication ends). Tenant and namespace limits keep [`Self::production`].
    #[must_use]
    pub const fn production_bucket() -> Self {
        // SEAM-21 INV-ADM-48: plugin_jobs at B only (interim; N/P and the principal chain owed)
        let mut r = Self::production();
        let mut i = 0;
        while i < ROWS.len() {
            if ROWS[i].code.0 == DimensionCode::PLUGIN_JOBS.0 {
                r.enforced[i] = Some(ROWS[i].code);
            }
            i += 1;
        }
        r
    }

    /// A registry enforcing exactly `codes` that are known, settable rows (others are ignored: a code this binary
    /// has no row for can never be enforced by it). For tests and for the slice that wires a dimension's enforcement.
    #[must_use]
    pub fn enforcing(codes: &[DimensionCode]) -> Self {
        let mut enforced = [None; MAX_ENFORCED];
        for (slot, r) in enforced.iter_mut().zip(ROWS) {
            if r.settable() && codes.contains(&r.code) {
                *slot = Some(r.code);
            }
        }
        Self { enforced }
    }

    /// Whether this registry enforces `code`.
    #[must_use]
    pub fn is_enforced(&self, code: DimensionCode) -> bool {
        self.enforced.contains(&Some(code))
    }
}

impl Default for DimensionRegistry {
    fn default() -> Self {
        Self::production()
    }
}

/// The rows a bucket-scope view lists: every settable row with the bucket scope, in code order.
pub fn bucket_rows() -> impl Iterator<Item = &'static DimensionRow> {
    scope_rows(Scopes::B)
}

/// The settable rows of `scopes`, in code order (WP-D3-19: the tenant and namespace `/limits` views).
pub fn scope_rows(scopes: Scopes) -> impl Iterator<Item = &'static DimensionRow> {
    ROWS.iter()
        .filter(move |r| r.settable() && r.scopes.contains(scopes))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn rows_are_ascending_and_names_unique() {
        assert!(ROWS.windows(2).all(|w| w[0].code < w[1].code));
        for r in ROWS {
            assert_eq!(DimensionCode::from_name(r.name), Some(r.code), "{}", r.name);
            assert_eq!(r.code.row(), Some(r));
        }
        assert_eq!(DimensionCode::from_name("Logical_Total_Bytes"), None);
        assert_eq!(DimensionCode(0x0014).row(), None);
    }

    /// §3.5 defaults: the opt-in counts are `Disabled`, every other dimension `UnlimitedWithinParent`.
    #[test]
    fn absent_keys_take_the_registry_default() {
        let total = DimensionCode::LOGICAL_TOTAL_BYTES.row().unwrap();
        assert_eq!(
            total.default_terms().ceiling,
            LimitValue::UnlimitedWithinParent
        );
        for c in [DimensionCode::OBJECT_COUNT, DimensionCode(0x0006)] {
            assert_eq!(
                c.row().unwrap().default_terms().ceiling,
                LimitValue::Disabled
            );
        }
        let d = DimensionCode::REQUEST_RATE.row().unwrap().default_terms();
        assert_eq!((d.guaranteed, d.burst), (0, BurstPolicy::None));
    }

    /// DENY: production enforces nothing but `logical_total_bytes` (slice 2; slice 1 enforced nothing); a registry
    /// never enforces an unknown or report-only code. PRESERVE: a registry naming a settable row enforces it and
    /// nothing else.
    #[test]
    fn production_enforces_only_logical_total_bytes_and_a_test_registry_only_what_it_names() {
        let p = DimensionRegistry::production();
        assert!(p.is_enforced(DimensionCode::LOGICAL_TOTAL_BYTES));
        assert!(
            ROWS.iter()
                .filter(|r| r.code != DimensionCode::LOGICAL_TOTAL_BYTES)
                .all(|r| !p.is_enforced(r.code))
        );
        assert_eq!(
            p,
            DimensionRegistry::enforcing(&[DimensionCode::LOGICAL_TOTAL_BYTES])
        );
        let r = DimensionRegistry::enforcing(&[
            DimensionCode::LOGICAL_TOTAL_BYTES,
            DimensionCode(0x0100),
            DimensionCode(0x7777),
        ]);
        assert!(r.is_enforced(DimensionCode::LOGICAL_TOTAL_BYTES));
        assert!(!r.is_enforced(DimensionCode(0x0100)));
        assert!(!r.is_enforced(DimensionCode(0x7777)));
        assert!(!r.is_enforced(DimensionCode::OBJECT_COUNT));
    }

    /// S3.4 T5: a bucket's production registry adds `plugin_jobs` to production's set and nothing else; tenant and
    /// namespace limits (production) still refuse it.
    #[test]
    fn production_bucket_adds_plugin_jobs_only() {
        let b = DimensionRegistry::production_bucket();
        assert_eq!(
            b,
            DimensionRegistry::enforcing(&[
                DimensionCode::LOGICAL_TOTAL_BYTES,
                DimensionCode::PLUGIN_JOBS
            ])
        );
        assert!(!DimensionRegistry::production().is_enforced(DimensionCode::PLUGIN_JOBS));
    }

    #[test]
    fn the_bucket_view_lists_settable_bucket_rows() {
        let codes: Vec<u16> = bucket_rows().map(|r| r.code.0).collect();
        assert!(codes.contains(&0x0004) && codes.contains(&0x0010));
        // bucket_count has no bucket scope, registered_memory_bytes is namespace-only, physical_bytes is report-only
        for absent in [0x0006, 0x0024, 0x0100, 0x0101] {
            assert!(!codes.contains(&absent), "{absent:#06x}");
        }
    }
}
