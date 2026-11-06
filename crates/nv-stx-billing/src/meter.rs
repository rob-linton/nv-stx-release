//! Meter identity (SEAM-25 §3.6, §3.27): meter IDs and ordinals, the enums a meter is defined by, and the base
//! meter catalogue v1 (`schemas/records/bil/meters.v1.toml`, mirrored by [`CATALOGUE_V1`]).
//!
//! This is the catalogue's identity half: the columns §3.6's table fixes. The rest of a `MeterDefinition`
//! (state, success rule, interval, quantity rounding, billable flag) arrives with the code that consumes it.

use std::borrow::Cow;

use crate::quantity::BaseUnit;

/// Longest meter ID (§3.6).
pub const MAX_METER_ID_BYTES: usize = 64;

/// A meter ID: `^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){1,3}$`, at most 64 bytes, never reused for another meaning.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct MeterId(Cow<'static, str>);

/// Whether `s` matches the §3.6 meter-ID grammar.
#[must_use]
pub fn is_meter_id(s: &str) -> bool {
    if s.is_empty() || s.len() > MAX_METER_ID_BYTES {
        return false;
    }
    let segments: Vec<&str> = s.split('.').collect();
    (2..=4).contains(&segments.len())
        && segments.iter().all(|seg| {
            let mut b = seg.bytes();
            b.next().is_some_and(|c| c.is_ascii_lowercase())
                && b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
        })
}

impl MeterId {
    /// The ID `s`; `None` if it breaks the grammar.
    #[must_use]
    pub fn parse(s: &str) -> Option<MeterId> {
        is_meter_id(s).then(|| MeterId(Cow::Owned(s.to_owned())))
    }

    /// A catalogue ID (checked against the grammar by the catalogue test).
    const fn of(s: &'static str) -> MeterId {
        MeterId(Cow::Borrowed(s))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The compact append-only ordinal used inside evidence payloads.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct MeterOrdinal(pub u16);

/// How evidence becomes a quantity.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum Aggregation {
    SumOfDeltas = 1,
    TimeIntegralOfLevel = 2,
}

/// Where a meter's evidence comes from. Named `MeterEvidenceSource`, not `EvidenceSource`: SEAM-13 owns
/// `EvidenceSource` (device evidence), and the two never share a name. Code 5 (admitted metering provider) is
/// reserved.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum MeterEvidenceSource {
    KernelLifecycle = 1,
    LbCounter = 2,
    StorageCounter = 3,
    BrokerCounter = 4,
}

/// The attribution dimension charged besides bucket, namespace and tenant (§3.7).
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum ChargeTo {
    BucketOwner = 1,
    AuthenticatedActor = 2,
    BindingPrincipal = 3,
}

/// What late evidence does to a charge (§3.6).
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum CorrectionPolicy {
    /// Late evidence updates any open draft that covers the interval.
    RecalculateOpenDraft = 1,
    /// After finalization: a linked correction adjustment in the next draft.
    LinkedAdjustmentNextPeriod = 2,
    /// After finalization: a billing admin may instead issue a credit note.
    CreditNoteOnRequest = 3,
}

/// A meter's lifecycle state (§3.6).
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum MeterState {
    Draft = 1,
    Active = 2,
    Retired = 3,
    Unsupported = 4,
}

/// The unit a price is quoted per, as an exact number of base units.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PricingBasis {
    pub unit_name: &'static str,
    pub base_units_per_pricing_unit: u128,
}

/// One row of the base meter catalogue (§3.6 table).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CatalogueRow {
    pub ordinal: MeterOrdinal,
    pub id: MeterId,
    pub version: u32,
    pub base_unit: BaseUnit,
    pub aggregation: Aggregation,
    /// At least one, sorted; each transfer is counted at exactly one of them (§3.7).
    pub sources: &'static [MeterEvidenceSource],
    pub charge_to: ChargeTo,
    pub pricing_basis: PricingBasis,
    pub correction: CorrectionPolicy,
}

/// Bytes in a GiB (§3.27: GiB = 2^30).
pub const GIB: u128 = 1 << 30;

/// Milliseconds in a pricing month (§3.27: month = 730 h; OD-BIL-04).
pub const MONTH_MS: u128 = 730 * 3_600_000;

/// The reserved ordinal range `0x0040..=0x00FF` (OD-BIL-09): `Unsupported` until a producer exists.
pub const RESERVED_ORDINALS: std::ops::RangeInclusive<u16> = 0x0040..=0x00FF;

const fn row(
    ordinal: u16,
    id: &'static str,
    base_unit: BaseUnit,
    aggregation: Aggregation,
    sources: &'static [MeterEvidenceSource],
    charge_to: ChargeTo,
    pricing_basis: PricingBasis,
) -> CatalogueRow {
    CatalogueRow {
        ordinal: MeterOrdinal(ordinal),
        id: MeterId::of(id),
        version: 1,
        base_unit,
        aggregation,
        sources,
        charge_to,
        pricing_basis,
        correction: CorrectionPolicy::LinkedAdjustmentNextPeriod,
    }
}

const GIB_MONTH: PricingBasis = PricingBasis {
    unit_name: "GiB-month",
    base_units_per_pricing_unit: GIB * MONTH_MS,
};
const PER_GIB: PricingBasis = PricingBasis {
    unit_name: "GiB",
    base_units_per_pricing_unit: GIB,
};
const PER_1000_REQUESTS: PricingBasis = PricingBasis {
    unit_name: "1000-requests",
    base_units_per_pricing_unit: 1000,
};

use Aggregation::{SumOfDeltas as SUM, TimeIntegralOfLevel as INTEGRAL};
use BaseUnit as U;
use ChargeTo::{AuthenticatedActor as ACTOR, BindingPrincipal as BINDING, BucketOwner as OWNER};
use MeterEvidenceSource::{BrokerCounter, KernelLifecycle, LbCounter, StorageCounter};

/// The base meter catalogue v1, in ordinal order; append-only.
pub const CATALOGUE_V1: &[CatalogueRow] = &[
    row(
        0x0001,
        "storage.logical_retained",
        U::ByteMillisecond,
        INTEGRAL,
        &[KernelLifecycle],
        OWNER,
        GIB_MONTH,
    ),
    row(
        0x0002,
        "storage.staged",
        U::ByteMillisecond,
        INTEGRAL,
        &[KernelLifecycle],
        OWNER,
        GIB_MONTH,
    ),
    row(
        0x0003,
        "storage.versions",
        U::VersionMillisecond,
        INTEGRAL,
        &[KernelLifecycle],
        OWNER,
        PricingBasis {
            unit_name: "1000-version-months",
            base_units_per_pricing_unit: 1000 * MONTH_MS,
        },
    ),
    row(
        0x0010,
        "requests.read",
        U::Request,
        SUM,
        &[LbCounter],
        ACTOR,
        PER_1000_REQUESTS,
    ),
    row(
        0x0011,
        "requests.write",
        U::Request,
        SUM,
        &[LbCounter],
        ACTOR,
        PER_1000_REQUESTS,
    ),
    row(
        0x0012,
        "requests.list",
        U::Request,
        SUM,
        &[LbCounter],
        ACTOR,
        PER_1000_REQUESTS,
    ),
    row(
        0x0013,
        "requests.delete",
        U::Request,
        SUM,
        &[LbCounter],
        ACTOR,
        PER_1000_REQUESTS,
    ),
    row(
        0x0014,
        "requests.other",
        U::Request,
        SUM,
        &[LbCounter],
        ACTOR,
        PER_1000_REQUESTS,
    ),
    row(
        0x0020,
        "transfer.client_egress",
        U::Byte,
        SUM,
        &[LbCounter, StorageCounter],
        ACTOR,
        PER_GIB,
    ),
    row(
        0x0021,
        "transfer.client_ingress",
        U::Byte,
        SUM,
        &[LbCounter, StorageCounter],
        ACTOR,
        PER_GIB,
    ),
    row(
        0x0030,
        "plugin.invocations",
        U::Invocation,
        SUM,
        &[BrokerCounter],
        BINDING,
        PricingBasis {
            unit_name: "1000-invocations",
            base_units_per_pricing_unit: 1000,
        },
    ),
    row(
        0x0031,
        "plugin.cpu_ms",
        U::CpuMillisecond,
        SUM,
        &[BrokerCounter],
        BINDING,
        PricingBasis {
            unit_name: "CPU-hour",
            base_units_per_pricing_unit: 3_600_000,
        },
    ),
    row(
        0x0032,
        "plugin.output_bytes",
        U::Byte,
        SUM,
        &[BrokerCounter],
        BINDING,
        PER_GIB,
    ),
    row(
        0x0033,
        "plugin.egress_bytes",
        U::Byte,
        SUM,
        &[BrokerCounter],
        BINDING,
        PER_GIB,
    ),
];

/// The catalogue row with ordinal `o`; `None` for an unassigned or reserved ordinal (never a default meter).
#[must_use]
pub fn by_ordinal(o: MeterOrdinal) -> Option<&'static CatalogueRow> {
    CATALOGUE_V1.iter().find(|r| r.ordinal == o)
}

/// The catalogue row with ID `id`.
#[must_use]
pub fn by_id(id: &str) -> Option<&'static CatalogueRow> {
    CATALOGUE_V1.iter().find(|r| r.id.as_str() == id)
}
