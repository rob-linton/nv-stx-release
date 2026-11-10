//! The registered histogram boundary sets (SEAM-18 §3.11, "Histogram sets").
//!
//! Each set is a fixed, strictly increasing list of finite upper bounds; the `+Inf` bucket is implicit and always
//! last. A histogram names its set, and only histograms of the same set aggregate (INV-TEL-17).

/// A registered boundary set (SEAM-18 §3.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HistogramSet {
    /// `latency_v1`, seconds.
    LatencyV1,
    /// `size_v1`, bytes (aligned with the CONF §13.4 L511 benchmark sizes).
    SizeV1,
    /// `age_v1`, seconds (telemetry and backlog age).
    AgeV1,
    /// `count_v1` (retries, fan-out, queue depth snapshots).
    CountV1,
}

const KIB: f64 = 1024.0;
const MIB: f64 = 1024.0 * KIB;
const GIB: f64 = 1024.0 * MIB;

const LATENCY_V1: &[f64] = &[
    0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5,
    5.0, 10.0, 30.0, 60.0,
];
const SIZE_V1: &[f64] = &[
    4.0 * KIB,
    64.0 * KIB,
    MIB,
    16.0 * MIB,
    128.0 * MIB,
    GIB,
    16.0 * GIB,
];
const AGE_V1: &[f64] = &[0.033, 0.1, 0.2, 0.5, 1.0, 2.0, 5.0, 10.0, 30.0, 60.0, 300.0];
const COUNT_V1: &[f64] = &[1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 128.0, 256.0, 1024.0];

impl HistogramSet {
    /// The registered name (`latency_v1`, ...).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::LatencyV1 => "latency_v1",
            Self::SizeV1 => "size_v1",
            Self::AgeV1 => "age_v1",
            Self::CountV1 => "count_v1",
        }
    }

    /// The finite upper bounds, strictly increasing; the `+Inf` bucket follows them.
    #[must_use]
    pub const fn bounds(self) -> &'static [f64] {
        match self {
            Self::LatencyV1 => LATENCY_V1,
            Self::SizeV1 => SIZE_V1,
            Self::AgeV1 => AGE_V1,
            Self::CountV1 => COUNT_V1,
        }
    }

    /// The number of buckets, the `+Inf` bucket included.
    #[must_use]
    pub const fn buckets(self) -> usize {
        self.bounds().len().saturating_add(1)
    }

    /// The bucket a value falls in: the first bound it does not exceed (`le` semantics), else `+Inf`. NaN falls in
    /// `+Inf`.
    #[must_use]
    pub fn bucket_of(self, v: f64) -> usize {
        self.bounds()
            .iter()
            .position(|b| v <= *b)
            .unwrap_or(self.bounds().len())
    }
}
