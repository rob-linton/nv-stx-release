//! The §3.12.1 stage meters as samples of the registered `nvstx_io_stage_*` rows (SEAM-18 §3.12, §3.12.1; D36).
//!
//! [`StageCounters`] fields map one to one: `bytes` → `IO_STAGE_BYTES_TOTAL`, `ops` → `IO_STAGE_OPS_TOTAL`,
//! `busy_ns`, `wait_in_ns`, `blocked_out_ns` → the `_seconds_total` counters (ns as f64 / 1e9), `peak_depth` →
//! the `IO_STAGE_PEAK_DEPTH` gauge; labels `dir` and `stage` are the meter's [`Dir`] and [`Stage`] wire names.

use super::prometheus::{ExportScope, Family, Number, Sample, Value};
use crate::metric::{MetricDesc, metrics};
use crate::stage::{Dir, Stage, StageCounters};

/// A stage named with a direction it does not belong to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StageDirMismatch {
    /// The stage.
    pub stage: Stage,
    /// The direction given with it.
    pub dir: Dir,
}

/// Nanoseconds as seconds.
#[allow(clippy::cast_precision_loss, clippy::arithmetic_side_effects)] // f64 seconds by contract; float division
fn seconds(ns: u64) -> Number {
    Number::F64(ns as f64 / 1e9)
}

/// The six stage families of `meters`, one sample per meter in input order, all in `scope`.
///
/// # Errors
/// [`StageDirMismatch`] when a stage is paired with the other direction.
pub fn stage_families(
    scope: &ExportScope,
    meters: &[(Dir, Stage, StageCounters)],
) -> Result<Vec<Family>, StageDirMismatch> {
    if let Some((dir, stage, _)) = meters.iter().find(|(d, s, _)| s.dir() != *d) {
        return Err(StageDirMismatch {
            stage: *stage,
            dir: *dir,
        });
    }
    type Field = fn(&StageCounters) -> Value;
    let rows: [(&'static MetricDesc, Field); 6] = [
        (&metrics::IO_STAGE_BYTES_TOTAL, |c| {
            Value::Counter(Number::U64(c.bytes))
        }),
        (&metrics::IO_STAGE_OPS_TOTAL, |c| {
            Value::Counter(Number::U64(c.ops))
        }),
        (&metrics::IO_STAGE_BUSY_SECONDS_TOTAL, |c| {
            Value::Counter(seconds(c.busy_ns))
        }),
        (&metrics::IO_STAGE_WAIT_IN_SECONDS_TOTAL, |c| {
            Value::Counter(seconds(c.wait_in_ns))
        }),
        (&metrics::IO_STAGE_BLOCKED_OUT_SECONDS_TOTAL, |c| {
            Value::Counter(seconds(c.blocked_out_ns))
        }),
        (&metrics::IO_STAGE_PEAK_DEPTH, |c| {
            Value::Gauge(Number::U64(c.peak_depth))
        }),
    ];
    Ok(rows
        .into_iter()
        .map(|(desc, field)| Family {
            desc,
            samples: meters
                .iter()
                .map(|(dir, stage, c)| Sample {
                    scope: scope.clone(),
                    labels: vec![
                        ("dir", dir.name().to_owned()),
                        ("stage", stage.name().to_owned()),
                    ],
                    value: field(c),
                })
                .collect(),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::export::prometheus::render;
    use crate::stage::StageMeter;
    use std::time::Duration;

    const GOLDEN: &str = "\
# HELP nvstx_io_stage_bytes_total Per-stage measurements and the narrowest stage (MVP §18 L1239); §3.12.1
# TYPE nvstx_io_stage_bytes_total counter
nvstx_io_stage_bytes_total{dir=\"write\",stage=\"ingest\"} 8192
nvstx_io_stage_bytes_total{dir=\"read\",stage=\"emit\"} 1048576
# HELP nvstx_io_stage_ops_total Per-stage measurements and the narrowest stage (MVP §18 L1239); §3.12.1
# TYPE nvstx_io_stage_ops_total counter
nvstx_io_stage_ops_total{dir=\"write\",stage=\"ingest\"} 2
nvstx_io_stage_ops_total{dir=\"read\",stage=\"emit\"} 4
# HELP nvstx_io_stage_busy_seconds_total Per-stage measurements and the narrowest stage (MVP §18 L1239); §3.12.1
# TYPE nvstx_io_stage_busy_seconds_total counter
nvstx_io_stage_busy_seconds_total{dir=\"write\",stage=\"ingest\"} 0.004
nvstx_io_stage_busy_seconds_total{dir=\"read\",stage=\"emit\"} 3
# HELP nvstx_io_stage_wait_in_seconds_total Per-stage measurements and the narrowest stage (MVP §18 L1239); §3.12.1
# TYPE nvstx_io_stage_wait_in_seconds_total counter
nvstx_io_stage_wait_in_seconds_total{dir=\"write\",stage=\"ingest\"} 0.0005
nvstx_io_stage_wait_in_seconds_total{dir=\"read\",stage=\"emit\"} 0
# HELP nvstx_io_stage_blocked_out_seconds_total Per-stage measurements and the narrowest stage (MVP §18 L1239); §3.12.1
# TYPE nvstx_io_stage_blocked_out_seconds_total counter
nvstx_io_stage_blocked_out_seconds_total{dir=\"write\",stage=\"ingest\"} 0.001
nvstx_io_stage_blocked_out_seconds_total{dir=\"read\",stage=\"emit\"} 0
# HELP nvstx_io_stage_peak_depth Where a queue builds, per stage (MVP §18 L1239); §3.12.1
# TYPE nvstx_io_stage_peak_depth gauge
nvstx_io_stage_peak_depth{dir=\"write\",stage=\"ingest\"} 3
nvstx_io_stage_peak_depth{dir=\"read\",stage=\"emit\"} 0
";

    /// CT-TEL-59 export half: real `StageMeter`s render through the Prometheus mapping, byte for byte.
    #[test]
    fn ct_tel_59_stage_meters_render_golden() {
        let ingest = StageMeter::new();
        ingest.record(4096, Duration::from_millis(2));
        ingest.record(4096, Duration::from_millis(2));
        ingest.record_wait_in(Duration::from_micros(500));
        ingest.record_blocked_out(Duration::from_millis(1));
        ingest.observe_depth(3);
        ingest.observe_depth(1);
        let emit = StageMeter::new();
        emit.record_batch(1_048_576, 4, Duration::from_secs(3));
        let meters = [
            (Dir::Write, Stage::Ingest, ingest.snapshot()),
            (Dir::Read, Stage::Emit, emit.snapshot()),
        ];
        let families = stage_families(&ExportScope::System, &meters).unwrap();
        assert_eq!(render(&ExportScope::System, &families).unwrap(), GOLDEN);
    }

    /// A stage with the other direction is refused (paired with the valid set above).
    #[test]
    fn ct_tel_59_stage_dir_mismatch_refused() {
        let c = StageMeter::new().snapshot();
        assert_eq!(
            stage_families(&ExportScope::System, &[(Dir::Read, Stage::Ingest, c)]).err(),
            Some(StageDirMismatch {
                stage: Stage::Ingest,
                dir: Dir::Read
            })
        );
        assert!(stage_families(&ExportScope::System, &[(Dir::Write, Stage::Ingest, c)]).is_ok());
    }
}
