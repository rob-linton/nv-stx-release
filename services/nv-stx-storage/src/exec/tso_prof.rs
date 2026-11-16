//! measurement-only (S6.28 q126, Rob 14 Nov 2026 "measure both first", lab build): how many PD timestamp (TSO) calls
//! storage's metadata client makes, read from the vendored TiKV client's own counters in the process-default prometheus
//! registry (vendor/rust/client-rust-547a216/src/stats.rs: `pd_request_total` and `pd_request_duration_seconds` with
//! `type="get_timestamp"`, counted once per attempt by `retry_core!`, src/pd/retry.rs:78; `pd_failed_request_total`;
//! and `tikv_request_total` by `type`). Storage never gathers that registry otherwise.
//!
//! Off unless `NV_STX_PROF_TSO=1` when the process starts ([`start`], read once): off, nothing runs. On, one thread
//! writes one `nvstx.prof` INFO line (`prof="storage.tso"`) every [`INTERVAL`] carrying CUMULATIVE values since the
//! process started, so any two lines give the interval between them and a line lost to the spool's rotation loses no
//! count. No behaviour changes: nothing reads what this records.
use std::time::Duration;

/// The knob, read once at start.
const KNOB: &str = "NV_STX_PROF_TSO";
/// One line a second: a c1 cell of 60 s has 60 readings, and the bench reads the two that bracket warp's window.
const INTERVAL: Duration = Duration::from_secs(1);
/// The TiKV request types kept on a line (the busiest first); the rest are summed as `other`.
const TIKV_TYPES: usize = 12;
/// S6.28 q126 M4: the per-site list is written as at most this many fields (`tso_sites`, `tso_sites_1` ..
/// `tso_sites_7`), each holding whole `site@thread=n` entries within the spool's field cap: one field was cut at that
/// cap mid-entry (booking #240, every c32 reading). 8 parts are 2 KiB; the M4 run saw 18 sites, about 650 bytes.
const SITE_PARTS: usize = 8;

/// Starts the reporter thread when the knob is `1`.
pub(crate) fn start() {
    if std::env::var_os(KNOB).as_deref() != Some(std::ffi::OsStr::new("1")) {
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("nvstx-prof-tso".into())
        .spawn(|| {
            loop {
                std::thread::sleep(INTERVAL);
                emit();
            }
        });
    if spawned.is_ok() {
        tracing::info!(target: "nvstx.prof", knob = KNOB, interval_s = INTERVAL.as_secs(), "storage: TSO call profile on (measurement-only)");
    } else {
        tracing::warn!(target: "nvstx.prof", "storage: the TSO call profile's reporter thread did not start; the profile stays off");
    }
}

/// The cumulative readings of one gather.
#[derive(Debug, Default, PartialEq)]
struct Reading {
    get_ts: u64,
    get_ts_us: u64,
    get_ts_failed: u64,
    /// `type=count`, busiest first, at most [`TIKV_TYPES`] plus `other`.
    tikv: Vec<(String, u64)>,
    /// S6.28 q126 M1: `pd_tso_site_total` (vendored patch 0009) as `site@thread` = count, busiest first. Per call;
    /// `get_ts` counts per attempt, so `get_ts` minus their sum is the retries plus any path no site covers.
    sites: Vec<(String, u64)>,
}

impl Reading {
    /// The per-site counts' sum.
    fn sites_sum(&self) -> u64 {
        self.sites.iter().map(|s| s.1).sum()
    }

    /// `pd_request_total{get_timestamp}` minus the per-site sum: reported, never absorbed (negative if a site counted a
    /// call that never reached PD).
    fn unattributed(&self) -> i64 {
        self.get_ts as i64 - self.sites_sum() as i64
    }
}

fn label<'a>(m: &'a prometheus::proto::Metric, name: &str) -> Option<&'a str> {
    m.get_label()
        .iter()
        .find(|l| l.get_name() == name)
        .map(|l| l.get_value())
}

fn read(families: &[prometheus::proto::MetricFamily]) -> Reading {
    let mut r = Reading::default();
    let mut tikv: Vec<(String, u64)> = Vec::new();
    for mf in families {
        for m in mf.get_metric() {
            let ty = label(m, "type");
            match (mf.get_name(), ty) {
                ("pd_request_total", Some("get_timestamp")) => {
                    r.get_ts = m.get_counter().get_value() as u64
                }
                ("pd_request_duration_seconds", Some("get_timestamp")) => {
                    r.get_ts_us = (m.get_histogram().get_sample_sum() * 1e6) as u64;
                }
                ("pd_failed_request_total", Some("get_timestamp")) => {
                    r.get_ts_failed = m.get_counter().get_value() as u64;
                }
                ("tikv_request_total", Some(t)) => {
                    tikv.push((t.to_owned(), m.get_counter().get_value() as u64))
                }
                ("pd_tso_site_total", _) => r.sites.push((
                    format!(
                        "{}@{}",
                        label(m, "site").unwrap_or("?"),
                        label(m, "thread").unwrap_or("?")
                    ),
                    m.get_counter().get_value() as u64,
                )),
                _ => {}
            }
        }
    }
    tikv.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    if tikv.len() > TIKV_TYPES {
        let other: u64 = tikv[TIKV_TYPES..].iter().map(|t| t.1).sum();
        tikv.truncate(TIKV_TYPES);
        tikv.push(("other".to_owned(), other));
    }
    r.tikv = tikv;
    r.sites
        .sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    r
}

/// The sites (busiest first) as at most [`SITE_PARTS`] comma-joined parts of at most `cap` bytes, whole entries only,
/// and how many sites are on no part (counted, never cut mid-entry; their calls stay in `tso_sites_sum`).
fn site_parts(sites: &[(String, u64)], cap: usize) -> (Vec<String>, usize) {
    let mut parts: Vec<String> = Vec::new();
    let mut cut = 0;
    for (s, n) in sites {
        let e = format!("{s}={n}");
        if let Some(p) = parts.last_mut().filter(|p| p.len() + 1 + e.len() <= cap) {
            p.push(',');
            p.push_str(&e);
        } else if e.len() <= cap && parts.len() < SITE_PARTS {
            parts.push(e);
        } else {
            cut += 1;
        }
    }
    (parts, cut)
}

fn emit() {
    emit_reading(&read(&prometheus::gather()));
}

fn emit_reading(r: &Reading) {
    let tikv = r
        .tikv
        .iter()
        .map(|(t, n)| format!("{t}={n}"))
        .collect::<Vec<_>>()
        .join(",");
    let (parts, sites_cut) = site_parts(&r.sites, nv_stx_telemetry::log::MAX_FIELD);
    let part = |i: usize| parts.get(i).map(String::as_str);
    tracing::info!(
        target: "nvstx.prof",
        prof = "storage.tso",
        pd_get_ts = r.get_ts,
        pd_get_ts_us = r.get_ts_us,
        pd_get_ts_failed = r.get_ts_failed,
        tikv = %tikv,
        tso_sites = part(0),
        tso_sites_1 = part(1),
        tso_sites_2 = part(2),
        tso_sites_3 = part(3),
        tso_sites_4 = part(4),
        tso_sites_5 = part(5),
        tso_sites_6 = part(6),
        tso_sites_7 = part(7),
        tso_sites_parts = parts.len(),
        tso_sites_cut = sites_cut,
        tso_sites_sum = r.sites_sum(),
        tso_unattributed = r.unattributed(),
        "storage: TSO call profile (cumulative)"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_client_counters_from_a_registry() {
        let reg = prometheus::Registry::new();
        let pd = prometheus::IntCounterVec::new(
            prometheus::Opts::new("pd_request_total", "h"),
            &["type"],
        )
        .unwrap();
        let pdd = prometheus::HistogramVec::new(
            prometheus::HistogramOpts::new("pd_request_duration_seconds", "h"),
            &["type"],
        )
        .unwrap();
        let kv = prometheus::IntCounterVec::new(
            prometheus::Opts::new("tikv_request_total", "h"),
            &["type"],
        )
        .unwrap();
        reg.register(Box::new(pd.clone())).unwrap();
        reg.register(Box::new(pdd.clone())).unwrap();
        reg.register(Box::new(kv.clone())).unwrap();
        pd.with_label_values(&["get_timestamp"]).inc_by(7);
        pd.with_label_values(&["get_region"]).inc_by(3);
        pdd.with_label_values(&["get_timestamp"]).observe(0.000_5);
        pdd.with_label_values(&["get_timestamp"]).observe(0.001);
        for (i, t) in ["kv_prewrite", "kv_commit", "kv_get"].iter().enumerate() {
            kv.with_label_values(&[t]).inc_by(10 + i as u64);
        }
        let r = read(&reg.gather());
        assert_eq!(r.get_ts, 7);
        assert_eq!(r.get_ts_us, 1_500);
        assert_eq!(r.get_ts_failed, 0);
        assert_eq!(
            r.tikv,
            vec![
                ("kv_get".to_owned(), 12),
                ("kv_commit".to_owned(), 11),
                ("kv_prewrite".to_owned(), 10)
            ]
        );
    }

    #[test]
    fn s628_m1_per_site_counts_and_the_unattributed_remainder() {
        // the vendored client's pd_tso_site_total (patch 0009): label names site and thread, per call; the attempts
        // counter is the independent total, so 2 retried attempts show as unattributed, never folded into a site
        let reg = prometheus::Registry::new();
        let pd = prometheus::IntCounterVec::new(
            prometheus::Opts::new("pd_request_total", "h"),
            &["type"],
        )
        .unwrap();
        let site = prometheus::IntCounterVec::new(
            prometheus::Opts::new("pd_tso_site_total", "h"),
            &["site", "thread"],
        )
        .unwrap();
        reg.register(Box::new(pd.clone())).unwrap();
        reg.register(Box::new(site.clone())).unwrap();
        pd.with_label_values(&["get_timestamp"]).inc_by(12);
        site.with_label_values(&["current_timestamp", "bench-publish"])
            .inc_by(6);
        site.with_label_values(&["current_timestamp", "audit-sealer"])
            .inc_by(3);
        site.with_label_values(&["lock_for_update", "bench-publish"])
            .inc_by(1);
        let r = read(&reg.gather());
        assert_eq!(
            r.sites,
            vec![
                ("current_timestamp@bench-publish".to_owned(), 6),
                ("current_timestamp@audit-sealer".to_owned(), 3),
                ("lock_for_update@bench-publish".to_owned(), 1)
            ]
        );
        assert_eq!((r.sites_sum(), r.unattributed()), (10, 2));
        // a site that counted a call PD never saw shows as a negative remainder, not a clamp to zero
        site.with_label_values(&["commit_ts", "unnamed"]).inc_by(5);
        assert_eq!(read(&reg.gather()).unattributed(), -3);
    }

    #[test]
    fn an_empty_registry_reads_zero() {
        assert_eq!(
            read(&prometheus::Registry::new().gather()),
            Reading::default()
        );
    }

    /// The lines storage's own log subscriber writes for `r` (the spool's encoder, its caps and its `trunc` flag).
    fn lines_for(r: &Reading) -> Vec<serde_json::Value> {
        #[derive(Clone, Default)]
        struct Cap(std::sync::Arc<std::sync::Mutex<Vec<String>>>);
        impl crate::log::LineSink for Cap {
            fn write_line(&self, line: &[u8]) {
                self.0
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(line).into_owned());
            }
        }
        let cap = Cap::default();
        let sub = crate::log::subscriber(cap.clone(), tracing_subscriber::EnvFilter::new("info"));
        tracing::subscriber::with_default(sub, || emit_reading(r));
        let got = cap.0.lock().unwrap().clone();
        got.iter()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    /// The site entries a line's part fields carry, in order, and the line's `f` object.
    fn parts_of(line: &serde_json::Value) -> (Vec<String>, &serde_json::Value) {
        let f = &line["f"];
        let n = f["tso_sites_parts"].as_u64().unwrap() as usize;
        let mut out = Vec::new();
        for i in 0..n {
            let name = if i == 0 {
                "tso_sites".to_owned()
            } else {
                format!("tso_sites_{i}")
            };
            let p = f[name.as_str()].as_str().unwrap();
            assert!(p.len() <= nv_stx_telemetry::log::MAX_FIELD, "{name}");
            out.extend(p.split(',').map(str::to_owned));
        }
        (out, f)
    }

    #[test]
    fn s628_m4_the_site_list_is_split_under_the_spool_field_cap_never_cut() {
        // the 18 sites of the M4 run (booking #240, x86 c32), counts at its magnitude: as one field this list passed
        // the spool's 256-byte cap and every reading was cut mid-entry ('...,resolve_locks@storage-rt=2233,curr')
        let names = [
            "current_timestamp@bench-publish",
            "current_timestamp@unnamed",
            "current_timestamp@nvstx-audit-seal",
            "lock_for_update@bench-publish",
            "check_txn_status@storage-rt",
            "resolve_locks@storage-rt",
            "current_timestamp@storage-rpc-session",
            "current_timestamp@storage-rt",
            "current_timestamp@nvstx-read-lease",
            "current_timestamp@main",
            "commit_ts@main",
            "current_timestamp@nvstx-time",
            "current_timestamp@nvstx-reclaim",
            "commit_ts@nvstx-mvcc-lease",
            "current_timestamp@nvstx-mvcc-lease",
            "current_timestamp@nvstx-mvcc-gc",
            "commit_ts@nvstx-mvcc-gc",
            "commit_ts@nvstx-read-lease",
        ];
        let sites: Vec<(String, u64)> = names
            .iter()
            .enumerate()
            .map(|(i, s)| ((*s).to_owned(), 142_841 - i as u64 * 7_000))
            .collect();
        let want: Vec<String> = sites.iter().map(|(s, n)| format!("{s}={n}")).collect();
        assert!(want.join(",").len() > nv_stx_telemetry::log::MAX_FIELD);
        let r = Reading {
            get_ts: 350_286,
            sites,
            ..Reading::default()
        };
        let lines = lines_for(&r);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].get("trunc").is_none(), "{}", lines[0]);
        let (got, f) = parts_of(&lines[0]);
        assert_eq!(got, want);
        assert_eq!(f["tso_sites_cut"], 0);
        assert_eq!(f["tso_sites_sum"], r.sites_sum());
        assert!(f.get("tso_sites_3").is_none());
    }

    #[test]
    fn s628_m4_sites_past_the_parts_are_counted_as_cut_and_the_line_stays_whole() {
        let sites: Vec<(String, u64)> = (0..200)
            .map(|i| {
                (
                    format!("current_timestamp@thread-with-a-long-name-{i:03}"),
                    1_000_000 - i,
                )
            })
            .collect();
        let r = Reading {
            sites,
            ..Reading::default()
        };
        let lines = lines_for(&r);
        assert!(lines[0].get("trunc").is_none(), "{}", lines[0]);
        let (got, f) = parts_of(&lines[0]);
        assert_eq!(f["tso_sites_parts"], SITE_PARTS);
        let cut = f["tso_sites_cut"].as_u64().unwrap() as usize;
        assert!(cut > 0);
        assert_eq!(got.len() + cut, 200);
        // whole entries only, busiest first: the parts hold the first entries in order
        let want: Vec<String> = r.sites[..got.len()]
            .iter()
            .map(|(s, n)| format!("{s}={n}"))
            .collect();
        assert_eq!(got, want);
        // no sites: zero parts, no part field, still a whole line (the reader tells this from an older build)
        let empty = lines_for(&Reading::default());
        assert_eq!(empty[0]["f"]["tso_sites_parts"], 0);
        assert!(empty[0]["f"].get("tso_sites").is_none());
    }
}
