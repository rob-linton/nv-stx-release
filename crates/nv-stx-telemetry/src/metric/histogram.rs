//! Explicit-boundary histograms and their aggregation (SEAM-18 §3.11; INV-TEL-17).
//!
//! [ARCH] Aggregation uses compatible histogram boundaries and sample counts; per-node p99 values are never averaged
//! (MVP §16 L1133). So the only aggregate is [`Histogram::merge`] of histograms of the same [`HistogramSet`]: it
//! adds bucket counts, sums and counts, and the result equals the histogram of the union of the samples. A
//! percentile exists only as [`Histogram::quantile_bound`] of one histogram; there is no API that takes percentiles
//! and combines them.

use super::buckets::HistogramSet;

/// One histogram: per-bucket counts (not cumulative; [`Histogram::cumulative`] gives the export form), the sum and
/// the count of the recorded values.
#[derive(Clone, Debug, PartialEq)]
pub struct Histogram {
    set: HistogramSet,
    counts: Vec<u64>,
    sum: f64,
    count: u64,
}

/// Two histograms cannot be merged: they use different boundary sets (INV-TEL-17).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IncompatibleSets {
    /// This histogram's set.
    pub ours: HistogramSet,
    /// The other one's.
    pub theirs: HistogramSet,
}

impl Histogram {
    /// An empty histogram over `set`.
    #[must_use]
    pub fn new(set: HistogramSet) -> Self {
        Self {
            set,
            counts: vec![0; set.buckets()],
            sum: 0.0,
            count: 0,
        }
    }

    /// The boundary set.
    #[must_use]
    pub fn set(&self) -> HistogramSet {
        self.set
    }

    /// Records one value. Counters saturate rather than wrap.
    pub fn record(&mut self, v: f64) {
        if let Some(c) = self.counts.get_mut(self.set.bucket_of(v)) {
            *c = c.saturating_add(1);
        }
        self.count = self.count.saturating_add(1);
        self.sum += v;
    }

    /// Adds `other` into `self` (SEAM-18 INV-TEL-17: same boundaries only).
    ///
    /// # Errors
    /// [`IncompatibleSets`] when the sets differ; `self` is unchanged.
    pub fn merge(&mut self, other: &Self) -> Result<(), IncompatibleSets> {
        // SEAM-18 INV-TEL-17: percentiles are aggregated only from compatible histograms
        if self.set != other.set {
            return Err(IncompatibleSets {
                ours: self.set,
                theirs: other.set,
            });
        }
        for (a, b) in self.counts.iter_mut().zip(&other.counts) {
            *a = a.saturating_add(*b);
        }
        self.count = self.count.saturating_add(other.count);
        self.sum += other.sum;
        Ok(())
    }

    /// Per-bucket counts, the `+Inf` bucket last.
    #[must_use]
    pub fn counts(&self) -> &[u64] {
        &self.counts
    }

    /// Cumulative bucket counts (the §3.11 export form, `le` buckets), the `+Inf` bucket last and equal to
    /// [`Histogram::count`] unless a counter saturated.
    #[must_use]
    pub fn cumulative(&self) -> Vec<u64> {
        let mut run = 0u64;
        self.counts
            .iter()
            .map(|c| {
                run = run.saturating_add(*c);
                run
            })
            .collect()
    }

    /// The number of recorded values.
    #[must_use]
    pub fn count(&self) -> u64 {
        self.count
    }

    /// The sum of the recorded values.
    #[must_use]
    pub fn sum(&self) -> f64 {
        self.sum
    }

    /// The upper bound of the bucket holding the `q`-quantile (`0 < q <= 1`), or `None` for an empty histogram or a
    /// `q` outside that range. `f64::INFINITY` when it falls in the `+Inf` bucket. A bucket bound, never an
    /// interpolated value.
    #[must_use]
    pub fn quantile_bound(&self, q: f64) -> Option<f64> {
        if self.count == 0 || !(q > 0.0 && q <= 1.0) {
            return None;
        }
        // the smallest rank r with r >= q * count, at least 1
        #[allow(
            clippy::cast_precision_loss,
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "q in (0, 1] and count < 2^64: the product is in [0, count] and ceil() fits u64"
        )]
        let rank = ((q * self.count as f64).ceil() as u64).max(1);
        let bucket = self.cumulative().iter().position(|c| *c >= rank)?;
        Some(
            self.set
                .bounds()
                .get(bucket)
                .copied()
                .unwrap_or(f64::INFINITY),
        )
    }
}
