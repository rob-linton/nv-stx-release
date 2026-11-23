//! Ledger identity (SEAM-25 §3.24, §3.27): the administrative-domain record families `0x10`-`0x1F` that SEAM-03
//! reserves for this seam, with each family's scope and key tuple after the family byte
//! (`schemas/records/bil/families.v1.toml`, mirrored by [`FAMILIES_V1`]), and `LEDGER_INTERVAL_MS`.
//!
//! Key prefix `01 20 scope [tenant_id] family` and the component encodings are SEAM-03 §3.4's; value bodies arrive
//! as `schemas/records/bil/*.proto` with `schema_id` in `0x1900`-`0x19FF` (OD-BIL-12).

/// The ledger interval (§3.28): 1 h, UTC aligned; fixed per release.
pub const LEDGER_INTERVAL_MS: i64 = 3_600_000;

/// The tag range SEAM-03 reserves for SEAM-25 in the administrative domain.
pub const FAMILY_TAGS: std::ops::RangeInclusive<u8> = 0x10..=0x1F;

/// Whose key prefix a family uses.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FamilyScope {
    /// `01 20 00 family …`: one system-wide row set.
    System,
    /// `01 20 01 tenant_id family …`: per tenant.
    Tenant,
}

/// A key-tuple component type, as SEAM-03 §3.4 encodes it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Component {
    U8,
    U16,
    U32,
    U64,
    Id128,
    /// An escaped byte string (`esc`).
    Esc,
}

/// One administrative family of this seam.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Family {
    pub tag: u8,
    pub name: &'static str,
    pub scope: FamilyScope,
    /// The key tuple after the family byte: `(name, type)` in key order.
    pub tuple: &'static [(&'static str, Component)],
}

use Component::{Esc, Id128, U8, U16, U32, U64};
use FamilyScope::{System, Tenant};

const fn f(
    tag: u8,
    name: &'static str,
    scope: FamilyScope,
    tuple: &'static [(&'static str, Component)],
) -> Family {
    Family {
        tag,
        name,
        scope,
        tuple,
    }
}

/// The families v1, in tag order; every tag of [`FAMILY_TAGS`] is assigned.
pub const FAMILIES_V1: &[Family] = &[
    f(
        0x10,
        "MeterDefinition",
        System,
        &[("meter_id", Esc), ("version", U32)],
    ),
    f(
        0x11,
        "PricingCatalog",
        System,
        &[("kind", U8), ("id", Id128), ("version", U32)],
    ),
    f(0x12, "BillingAccount", Tenant, &[]),
    f(
        0x13,
        "AccountSubRecord",
        Tenant,
        &[("kind", U8), ("effective_from_ms", U64), ("id", Id128)],
    ),
    f(
        0x14,
        "IntakeCursor",
        Tenant,
        &[
            ("namespace_id", Id128),
            ("cursor_kind", U8),
            ("cursor_key", Esc),
        ],
    ),
    f(
        0x15,
        "UsageBatch",
        Tenant,
        &[
            ("namespace_id", Id128),
            ("cursor_kind", U8),
            ("cursor_key", Esc),
            ("to_position", U64),
        ],
    ),
    f(
        0x16,
        "IntervalUsage",
        Tenant,
        &[
            ("interval_start_ms", U64),
            ("meter_ordinal", U16),
            ("namespace_id", Id128),
            ("bucket_id", Id128),
            ("principal_kind", U8),
            ("principal_id", Id128),
        ],
    ),
    f(
        0x17,
        "IntervalStatus",
        Tenant,
        &[("namespace_id", Id128), ("interval_start_ms", U64)],
    ),
    f(
        0x18,
        "LevelCarry",
        Tenant,
        &[
            ("namespace_id", Id128),
            ("bucket_id", Id128),
            ("principal_id", Id128),
            ("meter_ordinal", U16),
        ],
    ),
    f(
        0x19,
        "AttributionBoundary",
        Tenant,
        &[
            ("namespace_id", Id128),
            ("bucket_id", Id128),
            ("effective_ms", U64),
        ],
    ),
    f(
        0x1A,
        "GapRecord",
        Tenant,
        &[("namespace_id", Id128), ("gap_id", Id128)],
    ),
    // (S4.20 P2-5; SEAM-25 owner ruling, XO-approved, 19 November 2026) the ADMINISTRATIVE 0x1B is keyed by namespace
    // first, so one interval's corrections are one namespace-scoped prefix; namespace in key and value
    f(
        0x1B,
        "UsageCorrection",
        Tenant,
        &[
            ("namespace_id", Id128),
            ("interval_start_ms", U64),
            ("correction_id", Id128),
        ],
    ),
    f(0x1C, "Invoice", Tenant, &[("invoice_id", Id128)]),
    f(
        0x1D,
        "InvoiceInputPage",
        Tenant,
        &[("invoice_id", Id128), ("page", U32)],
    ),
    f(
        0x1E,
        "BillingDocument",
        Tenant,
        // (S4.20 P4b1) per invoice: one invoice's documents of a kind are one contiguous range
        &[("doc_kind", U8), ("invoice_id", Id128), ("doc_id", Id128)],
    ),
    f(0x1F, "BillingSystem", System, &[("kind", U8), ("key", Esc)]),
];

/// The family with tag `tag`; `None` outside [`FAMILY_TAGS`].
#[must_use]
pub fn by_tag(tag: u8) -> Option<&'static Family> {
    FAMILIES_V1.iter().find(|x| x.tag == tag)
}
