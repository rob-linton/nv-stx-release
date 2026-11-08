//! Metric instruments (SEAM-18 §3.11): the registered histogram boundary sets and explicit-boundary histograms.
//! The metric registry (`schemas/telemetry/metrics.v1.yaml`, CT-TEL-20) and label rules arrive with their own work.

pub mod buckets;
pub mod histogram;

pub use buckets::HistogramSet;
pub use histogram::{Histogram, IncompatibleSets};
