//! Quiet placement keys (SEAM-19 §3.10, fragment 1.0-15): table `placement` of the nv-stx-lb and nv-stx-storage effective
//! config. `quiet_cpus` absent means off; `quiet_threshold_count` and `quiet_settle_ms` are accepted only beside it.
//! This module only parses and validates; the switching lives in `nv-stx-runtime::placement`.

use serde::Deserialize;

/// The highest CPU index a quiet set may name, plus one (the kernel's `CPU_SETSIZE`).
pub const MAX_CPU: usize = 1024;
/// `quiet_cpus` is at most this many bytes.
pub const MAX_LIST_BYTES: usize = 64;
/// `quiet_threshold_count`'s default and range.
pub const DEFAULT_THRESHOLD: u32 = 1;
const THRESHOLD_RANGE: std::ops::RangeInclusive<u64> = 1..=1024;
/// `quiet_settle_ms`'s default and range.
pub const DEFAULT_SETTLE_MS: u32 = 200;
const SETTLE_RANGE: std::ops::RangeInclusive<u64> = 10..=60_000;

/// The `placement` table as the effective config carries it.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PlacementValues {
    /// The quiet CPU list (`a-b,c`); absent = off.
    #[serde(default)]
    pub quiet_cpus: Option<String>,
    /// Narrow while the role's load stays at or below this.
    #[serde(default)]
    pub quiet_threshold_count: Option<u64>,
    /// How long the load must have stayed at or below the threshold before narrowing.
    #[serde(default)]
    pub quiet_settle_ms: Option<u64>,
}

/// A validated, enabled quiet placement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuietPlacement {
    /// The quiet CPUs, ascending, without duplicates, each below [`MAX_CPU`].
    pub cpus: Vec<usize>,
    /// The load threshold (1-1,024).
    pub threshold: u32,
    /// The settle time in milliseconds (10-60,000).
    pub settle_ms: u32,
}

/// Why a `placement` table is refused (each an exit-78 configuration refusal).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlacementError {
    /// `quiet_threshold_count` or `quiet_settle_ms` without `quiet_cpus`.
    TunableWithoutCpus,
    /// `quiet_cpus` is empty, too long, or not an ascending, non-overlapping `a-b,c` list below [`MAX_CPU`].
    BadCpuList,
    /// `quiet_threshold_count` outside 1-1,024.
    BadThreshold,
    /// `quiet_settle_ms` outside 10-60,000.
    BadSettle,
}

impl std::fmt::Display for PlacementError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            PlacementError::TunableWithoutCpus => {
                "placement.quiet_threshold_count and placement.quiet_settle_ms need placement.quiet_cpus"
            }
            PlacementError::BadCpuList => {
                "placement.quiet_cpus is not an ascending, non-overlapping CPU list (a-b,c) below 1024, at most 64 bytes"
            }
            PlacementError::BadThreshold => "placement.quiet_threshold_count is outside 1-1024",
            PlacementError::BadSettle => "placement.quiet_settle_ms is outside 10-60000",
        })
    }
}

impl std::error::Error for PlacementError {}

impl PlacementValues {
    /// The enabled placement, `None` when `quiet_cpus` is absent (off).
    ///
    /// # Errors
    /// [`PlacementError`] for a tunable without `quiet_cpus` or a value out of its range.
    pub fn validate(&self) -> Result<Option<QuietPlacement>, PlacementError> {
        let Some(list) = self.quiet_cpus.as_deref() else {
            if self.quiet_threshold_count.is_some() || self.quiet_settle_ms.is_some() {
                return Err(PlacementError::TunableWithoutCpus);
            }
            return Ok(None);
        };
        let cpus = parse_cpu_list(list)?;
        let threshold = match self.quiet_threshold_count {
            None => DEFAULT_THRESHOLD,
            Some(v) if THRESHOLD_RANGE.contains(&v) => {
                u32::try_from(v).map_err(|_| PlacementError::BadThreshold)?
            }
            Some(_) => return Err(PlacementError::BadThreshold),
        };
        let settle_ms = match self.quiet_settle_ms {
            None => DEFAULT_SETTLE_MS,
            Some(v) if SETTLE_RANGE.contains(&v) => {
                u32::try_from(v).map_err(|_| PlacementError::BadSettle)?
            }
            Some(_) => return Err(PlacementError::BadSettle),
        };
        Ok(Some(QuietPlacement {
            cpus,
            threshold,
            settle_ms,
        }))
    }
}

/// Parses an `a-b,c` CPU list: non-empty, at most [`MAX_LIST_BYTES`], ASCII digits, `-` and `,` only, every range
/// ascending and strictly above the previous one, every CPU below [`MAX_CPU`].
///
/// # Errors
/// [`PlacementError::BadCpuList`].
pub fn parse_cpu_list(list: &str) -> Result<Vec<usize>, PlacementError> {
    if list.is_empty() || list.len() > MAX_LIST_BYTES {
        return Err(PlacementError::BadCpuList);
    }
    let mut out: Vec<usize> = Vec::new();
    for part in list.split(',') {
        let (a, b) = part.split_once('-').unwrap_or((part, part));
        let (a, b) = (cpu(a)?, cpu(b)?);
        if a > b || out.last().is_some_and(|&last| a <= last) {
            return Err(PlacementError::BadCpuList);
        }
        out.extend(a..=b);
    }
    Ok(out)
}

fn cpu(s: &str) -> Result<usize, PlacementError> {
    // digits only: no sign, no space, no leading `+`
    if s.is_empty() || s.len() > 4 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PlacementError::BadCpuList);
    }
    let n: usize = s.parse().map_err(|_| PlacementError::BadCpuList)?;
    if n >= MAX_CPU {
        return Err(PlacementError::BadCpuList);
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(cpus: Option<&str>, t: Option<u64>, s: Option<u64>) -> PlacementValues {
        PlacementValues {
            quiet_cpus: cpus.map(str::to_owned),
            quiet_threshold_count: t,
            quiet_settle_ms: s,
        }
    }

    #[test]
    fn absent_is_off() {
        assert_eq!(PlacementValues::default().validate(), Ok(None));
    }

    #[test]
    fn a_list_with_defaults_is_on() {
        assert_eq!(
            v(Some("0-1,32-33"), None, None).validate(),
            Ok(Some(QuietPlacement {
                cpus: vec![0, 1, 32, 33],
                threshold: DEFAULT_THRESHOLD,
                settle_ms: DEFAULT_SETTLE_MS,
            }))
        );
        assert_eq!(
            v(Some("5"), Some(4), Some(10))
                .validate()
                .map(|p| p.map(|p| (p.cpus, p.threshold, p.settle_ms))),
            Ok(Some((vec![5], 4, 10)))
        );
    }

    #[test]
    fn tunables_without_cpus_are_refused() {
        assert_eq!(
            v(None, Some(1), None).validate(),
            Err(PlacementError::TunableWithoutCpus)
        );
        assert_eq!(
            v(None, None, Some(200)).validate(),
            Err(PlacementError::TunableWithoutCpus)
        );
    }

    #[test]
    fn out_of_range_tunables_are_refused() {
        assert_eq!(
            v(Some("0"), Some(0), None).validate(),
            Err(PlacementError::BadThreshold)
        );
        assert_eq!(
            v(Some("0"), Some(1025), None).validate(),
            Err(PlacementError::BadThreshold)
        );
        assert_eq!(
            v(Some("0"), None, Some(9)).validate(),
            Err(PlacementError::BadSettle)
        );
        assert_eq!(
            v(Some("0"), None, Some(60_001)).validate(),
            Err(PlacementError::BadSettle)
        );
    }

    #[test]
    fn bad_lists_are_refused() {
        for bad in [
            "", "1-0", "2,1", "0-3,3", "0,0", "1024", "0-1024", "-1", "a", "0,", ",0", " 0", "0 ",
            "+1", "0--1", "00000",
        ] {
            assert_eq!(
                parse_cpu_list(bad),
                Err(PlacementError::BadCpuList),
                "{bad:?}"
            );
        }
        assert_eq!(
            parse_cpu_list(&"1,".repeat(40)),
            Err(PlacementError::BadCpuList)
        );
        assert_eq!(parse_cpu_list("0-2,4,1023"), Ok(vec![0, 1, 2, 4, 1023]));
    }

    #[test]
    fn unknown_keys_are_refused() {
        let r: Result<PlacementValues, _> =
            serde_json::from_str(r#"{"quiet_cpus":"0","quiet_cpu":"1"}"#);
        assert!(r.is_err());
    }
}
