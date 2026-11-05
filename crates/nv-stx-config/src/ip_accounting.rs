//! Per-unit IP accounting readings and windows (SEAM-19 §3.23, INV-DEP-67).
//!
//! Pure text in, values out: [`parse_ip_sample`] reads one unit's `systemctl show -p` [`IP_ACCOUNTING_PROPERTIES`]
//! output, and [`ip_window`] pairs a start and an end reading into a delta within one invocation. No I/O here; the
//! caller runs `systemctl`. A value that is not a decimal counter is `Unavailable`, never 0.
//!
//! Moved from `nv-stx-testkit::guard` (WP-D0-04 task 9, T1) so the agent's footprint report and the card guard share
//! one parser. The serde attributes are unchanged, so the serialized forms of the run record and the guard result are
//! byte-identical; `nv-stx-testkit::guard` re-exports every item here. The harness-only rules (which units a run may
//! read) stay in the testkit.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The `systemctl show` properties one IP accounting reading takes, in this order (SEAM-19 §3.23).
pub const IP_ACCOUNTING_PROPERTIES: &str = "LoadState,InvocationID,IPAccounting,IPEgressPackets,IPIngressPackets,IPEgressBytes,IPIngressBytes";

/// The four IP accounting counters of one unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpCounters {
    /// `IPEgressPackets`.
    pub egress_packets: u64,
    /// `IPIngressPackets`.
    pub ingress_packets: u64,
    /// `IPEgressBytes`.
    pub egress_bytes: u64,
    /// `IPIngressBytes`.
    pub ingress_bytes: u64,
}

/// One unit's IP accounting at one instant: its counters within one invocation, or why there are none. A value that
/// is not a decimal counter is `Unavailable`, never 0 (SEAM-19 INV-DEP-67).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case", deny_unknown_fields)]
pub enum IpSample {
    /// The counters, with the invocation they belong to.
    Read {
        /// The unit's `InvocationID` at the reading (never empty).
        invocation_id: String,
        /// The counters.
        counters: IpCounters,
    },
    /// No reading: `not-loaded`, `accounting-off`, `no-invocation-id`, `unreadable:<property>`, or `not-run` (the
    /// guard ended before the workload ran, so it took no reading).
    Unavailable {
        /// Why.
        reason: String,
    },
}

/// A window's IP traffic of one unit: the end-minus-start delta within one invocation, or why there is none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case", deny_unknown_fields)]
pub enum IpDelta {
    /// Both readings belong to one invocation and no counter decreased.
    Measured {
        /// `end - start` per counter.
        counters: IpCounters,
    },
    /// `start:<reason>`, `end:<reason>`, `restarted` or `counter-decreased`; never reported as 0.
    Unavailable {
        /// Why.
        reason: String,
    },
}

/// One unit's IP accounting over a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpWindow {
    /// Before the workload.
    pub start: IpSample,
    /// After the workload's process group stopped, before the stop units.
    pub end: IpSample,
    /// The window's traffic.
    pub delta: IpDelta,
}

/// Parses one unit's `systemctl show -p` [`IP_ACCOUNTING_PROPERTIES`] output (`Key=value` lines). A missing property
/// or a value that is not a decimal below `u64::MAX` (systemd's "no value") is `unreadable:<property>`.
pub fn parse_ip_sample(out: &str) -> IpSample {
    let props: BTreeMap<&str, &str> = out
        .lines()
        .filter_map(|l| l.trim_end().split_once('='))
        .collect();
    let unavailable = |reason: String| IpSample::Unavailable { reason };
    match props.get("LoadState") {
        Some(&"loaded") => {}
        Some(_) => return unavailable("not-loaded".into()),
        None => return unavailable("unreadable:LoadState".into()),
    }
    match props.get("IPAccounting") {
        Some(&"yes") => {}
        Some(_) => return unavailable("accounting-off".into()),
        None => return unavailable("unreadable:IPAccounting".into()),
    }
    let invocation_id = match props.get("InvocationID") {
        Some(id) if !id.is_empty() => (*id).to_owned(),
        Some(_) => return unavailable("no-invocation-id".into()),
        None => return unavailable("unreadable:InvocationID".into()),
    };
    let counter = |k: &str| -> Result<u64, String> {
        props
            .get(k)
            .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|v| *v != u64::MAX)
            .ok_or_else(|| format!("unreadable:{k}"))
    };
    let counters = (|| {
        Ok::<_, String>(IpCounters {
            egress_packets: counter("IPEgressPackets")?,
            ingress_packets: counter("IPIngressPackets")?,
            egress_bytes: counter("IPEgressBytes")?,
            ingress_bytes: counter("IPIngressBytes")?,
        })
    })();
    match counters {
        Ok(counters) => IpSample::Read {
            invocation_id,
            counters,
        },
        Err(reason) => unavailable(reason),
    }
}

/// The window of two readings: a delta only within one invocation and only when no counter decreased.
pub fn ip_window(start: IpSample, end: IpSample) -> IpWindow {
    let delta = match (&start, &end) {
        (IpSample::Unavailable { reason }, _) => IpDelta::Unavailable {
            reason: format!("start:{reason}"),
        },
        (_, IpSample::Unavailable { reason }) => IpDelta::Unavailable {
            reason: format!("end:{reason}"),
        },
        (
            IpSample::Read {
                invocation_id: a,
                counters: s,
            },
            IpSample::Read {
                invocation_id: b,
                counters: e,
            },
        ) => {
            if a != b {
                IpDelta::Unavailable {
                    reason: "restarted".into(),
                }
            } else {
                match counter_delta(s, e) {
                    Some(counters) => IpDelta::Measured { counters },
                    None => IpDelta::Unavailable {
                        reason: "counter-decreased".into(),
                    },
                }
            }
        }
    };
    IpWindow { start, end, delta }
}

fn counter_delta(s: &IpCounters, e: &IpCounters) -> Option<IpCounters> {
    Some(IpCounters {
        egress_packets: e.egress_packets.checked_sub(s.egress_packets)?,
        ingress_packets: e.ingress_packets.checked_sub(s.ingress_packets)?,
        egress_bytes: e.egress_bytes.checked_sub(s.egress_bytes)?,
        ingress_bytes: e.ingress_bytes.checked_sub(s.ingress_bytes)?,
    })
}

/// A window whose delta is not the one its readings give (a recorded window is re-derived, never trusted).
pub fn ip_window_errors(unit: &str, w: &IpWindow) -> Vec<String> {
    let mut errors = Vec::new();
    for (side, sample) in [("start", &w.start), ("end", &w.end)] {
        if matches!(sample, IpSample::Read { invocation_id, .. } if invocation_id.is_empty()) {
            errors.push(format!(
                "ip_accounting {unit}: {side} reading has an empty invocation_id"
            ));
        }
        // The schema's `minLength: 1` on `reason`: an unmeasured reading always says why (check-your-work advisory).
        if matches!(sample, IpSample::Unavailable { reason } if reason.is_empty()) {
            errors.push(format!(
                "ip_accounting {unit}: {side} reading is unavailable with an empty reason"
            ));
        }
    }
    let derived = ip_window(w.start.clone(), w.end.clone()).delta;
    if derived != w.delta {
        errors.push(format!(
            "ip_accounting {unit}: delta {:?} is not the one its readings give ({derived:?})",
            w.delta
        ));
    }
    errors
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )] // test module; SEAM-01 §3.11
    use super::*;

    fn show(invocation: &str, e: &str, i: &str, eb: &str, ib: &str) -> String {
        format!(
            "LoadState=loaded\nInvocationID={invocation}\nIPAccounting=yes\nIPEgressPackets={e}\n\
             IPIngressPackets={i}\nIPEgressBytes={eb}\nIPIngressBytes={ib}\n"
        )
    }

    fn reason(s: &IpSample) -> &str {
        match s {
            IpSample::Unavailable { reason } => reason,
            IpSample::Read { .. } => panic!("expected Unavailable, got {s:?}"),
        }
    }

    /// SEAM-19 INV-DEP-67: a reading is numbers within a named invocation, and every other value is Unavailable, never
    /// 0 (the plan's parser cases; mutant M5 would read `[not set]` as 0).
    #[test]
    fn ip_sample_reads_counters_and_never_turns_a_missing_value_into_zero() {
        // PRESERVE: a loaded, accounted unit reads its four counters.
        assert_eq!(
            parse_ip_sample(&show("ab12", "3", "4", "300", "400")),
            IpSample::Read {
                invocation_id: "ab12".into(),
                counters: IpCounters {
                    egress_packets: 3,
                    ingress_packets: 4,
                    egress_bytes: 300,
                    ingress_bytes: 400
                }
            }
        );
        // DENY: each way a value can be missing.
        let not_set = show("ab12", "[not set]", "4", "300", "400");
        assert_eq!(
            reason(&parse_ip_sample(&not_set)),
            "unreadable:IPEgressPackets"
        );
        // The literal fsp01's systemd printed for an unset counter (dev0-ct-dep-84-02-measure, `pc-before`).
        let no_data = show("ab12", "3", "4", "[no data]", "400");
        assert_eq!(
            reason(&parse_ip_sample(&no_data)),
            "unreadable:IPEgressBytes"
        );
        let empty = show("ab12", "3", "", "300", "400");
        assert_eq!(
            reason(&parse_ip_sample(&empty)),
            "unreadable:IPIngressPackets"
        );
        let max = show("ab12", "3", "4", "18446744073709551615", "400");
        assert_eq!(reason(&parse_ip_sample(&max)), "unreadable:IPEgressBytes");
        let negative = show("ab12", "3", "4", "300", "-1");
        assert_eq!(
            reason(&parse_ip_sample(&negative)),
            "unreadable:IPIngressBytes"
        );
        let missing = show("ab12", "3", "4", "300", "400").replace("IPIngressBytes=400\n", "");
        assert_eq!(
            reason(&parse_ip_sample(&missing)),
            "unreadable:IPIngressBytes"
        );
        let off = show("ab12", "0", "0", "0", "0").replace("IPAccounting=yes", "IPAccounting=no");
        assert_eq!(reason(&parse_ip_sample(&off)), "accounting-off");
        let unloaded = show("", "0", "0", "0", "0").replace("loaded", "not-found");
        assert_eq!(reason(&parse_ip_sample(&unloaded)), "not-loaded");
        // R1: an empty InvocationID (an inactive unit) is never a reading, so two empties cannot pair.
        assert_eq!(
            reason(&parse_ip_sample(&show("", "3", "4", "300", "400"))),
            "no-invocation-id"
        );
        assert_eq!(reason(&parse_ip_sample("")), "unreadable:LoadState");
    }

    /// The window's delta: within one invocation only (mutant M6 skips the comparison), end minus start (M7 computes it
    /// backwards), never across a decrease or a missing side.
    #[test]
    fn ip_window_is_a_delta_within_one_invocation_only() {
        let s = parse_ip_sample(&show("ab12", "3", "4", "300", "400"));
        let e = parse_ip_sample(&show("ab12", "5", "4", "420", "400"));
        let w = ip_window(s.clone(), e.clone());
        assert_eq!(
            w.delta,
            IpDelta::Measured {
                counters: IpCounters {
                    egress_packets: 2,
                    ingress_packets: 0,
                    egress_bytes: 120,
                    ingress_bytes: 0
                }
            }
        );
        assert!(ip_window_errors("u", &w).is_empty());
        let restarted = parse_ip_sample(&show("cd34", "5", "4", "420", "400"));
        let unavailable = |w: IpWindow| match w.delta {
            IpDelta::Unavailable { reason } => reason,
            IpDelta::Measured { .. } => panic!("measured: {w:?}"),
        };
        assert_eq!(unavailable(ip_window(s.clone(), restarted)), "restarted");
        assert_eq!(
            unavailable(ip_window(e.clone(), s.clone())),
            "counter-decreased"
        );
        let gone = IpSample::Unavailable {
            reason: "not-loaded".into(),
        };
        assert_eq!(
            unavailable(ip_window(gone.clone(), e.clone())),
            "start:not-loaded"
        );
        assert_eq!(unavailable(ip_window(s.clone(), gone)), "end:not-loaded");
        // A recorded window whose delta was edited is refused (the runner re-derives every window).
        let mut forged = w;
        forged.delta = IpDelta::Measured {
            counters: IpCounters {
                egress_packets: 0,
                ingress_packets: 0,
                egress_bytes: 0,
                ingress_bytes: 0,
            },
        };
        assert_eq!(ip_window_errors("u", &forged).len(), 1);
        // Two readings with an empty invocation_id would compare equal and give a delta; the validator refuses them
        // (parse_ip_sample never yields one, so only an edited record can hold it).
        let blank = |c: u64| IpSample::Read {
            invocation_id: String::new(),
            counters: IpCounters {
                egress_packets: c,
                ingress_packets: 0,
                egress_bytes: 0,
                ingress_bytes: 0,
            },
        };
        let blanked = ip_window(blank(1), blank(2));
        assert!(matches!(blanked.delta, IpDelta::Measured { .. }));
        assert_eq!(ip_window_errors("u", &blanked).len(), 2);
        // DENY: an unavailable reading with an empty reason (the schema's minLength 1); its derived delta
        // (`start:`) is consistent, so only the reason check can refuse it. PRESERVE: the same window with a reason.
        let mute = IpSample::Unavailable {
            reason: String::new(),
        };
        let muted = ip_window(mute.clone(), e.clone());
        let errs = ip_window_errors("u", &muted);
        assert!(
            errs.len() == 1
                && errs[0].contains("start reading is unavailable with an empty reason"),
            "{errs:?}"
        );
        assert_eq!(ip_window_errors("u", &ip_window(e.clone(), mute)).len(), 1);
        let said = IpSample::Unavailable {
            reason: "not-loaded".into(),
        };
        assert!(ip_window_errors("u", &ip_window(said, e)).is_empty());
    }
}
