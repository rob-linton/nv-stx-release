//! `clockstep`: WP-M0-11 task 4a (method §4 row 4a, F31) as **protocol evidence: the wall clock behind PD's saved
//! TSO via `tso-save-interval`, no wall-clock step**. Nothing sets the clock (MASTER_PLAN: the card clock is never set
//! backwards; INV-DEP-34, nv-stx never sets time); fsp01-bf3's RTC and ntpsec step only forward (21 Nov 2026), so a
//! reboot opens no backwards window. Instead PD runs with `tso-save-interval = 300s`, is killed (SIGKILL, with TiKV)
//! within about a minute of its first start, and is restarted on the same data directory at once: PD then resumes
//! from the TSO bound it saved at its first start, which leads the wall clock.
//!
//! Pre-registered expectation (a HYPOTHESIS from PD's TSO allocator, which this run checks, never assumes): the first
//! TSO after the restart has a physical part at or above the saved bound, so it leads the wall clock by about
//! `300 s - (time from PD's first start to the kill) - restart time`; while it leads, PD advances the logical part (and
//! the physical part only as the logical part fills), and the gap closes as the wall clock catches up. So while it
//! leads, TSO time stands nearly still: a lease measured in TSO time does not expire and the GC safe point does not
//! advance (the safe direction). S24 measures both in TSO time against monotonic waits, so it cannot pass inside the
//! lead by design and is run after the catch-up instead, as the recovery control.
//!
//! Gate (before any grade): the gap at the first TSO after the restart is at least [`GAP_GATE_MS`], else NO DATA
//! (the condition was not reached), and a TSO sampled when C2-C3 end must still lead the wall clock, else NO DATA
//! (the checks did not run inside the lead). Graded (pass only if every one holds):
//! - C1 TSO monotonic: every sampled TSO is above the one before it, before the kill and after the restart, and the
//!   first one after the restart is above everything seen before the kill (samples and commits);
//! - C2 no stale or duplicate commit (inside the lead): every commit after the restart has a commit TSO above its own
//!   start TSO and above everything seen before the kill, and no two commits (before or after) share a commit TSO;
//! - C3 reads (inside the lead): a snapshot at a fresh TSO reads every post-restart value, and a snapshot at the last
//!   pre-kill TSO (a valid snapshot) reads every pre-kill value;
//! - C4 (after the catch-up) S24 (lease expiry, the GC safe-point candidate, CT-MD-24 with its paired valid-snapshot
//!   read) passes: the deployment serves GC and leases normally once the wall clock has overtaken the TSO.
//!
//! Recorded, ungraded: the gap series, when the wall clock overtook the TSO, TSO request errors (TLS failures
//! included) and the largest logical part (the frozen-physical hypothesis above).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tikv_client::{Timestamp, TimestampExt as _, TransactionClient, TransactionOptions};

use crate::{
    Mode, Spawned, config, emit, foreign_running, health, key_dir_gate, no_data_in, pki, probe,
    run_check, spawn_member, wait_until, write_configs,
};

const STEP: &str = "clockstep";
/// PD's `tso-save-interval` for this run (PD's default is 3 s).
const SAVE_INTERVAL: &str = "300s";
/// The first TSO after the restart must lead the wall clock by at least this much, else NO DATA.
pub(crate) const GAP_GATE_MS: i64 = 30_000;
/// Keys written before the kill and overwritten after the restart.
const KEYS: usize = 10;
const KEY_PREFIX: &[u8] = b"nvstx-fit-clockstep/";
const SAMPLE_EVERY: Duration = Duration::from_millis(200);
/// Sampling after the restart stops this long after the wall clock overtook the largest TSO seen.
const AFTER_CATCH_UP_MS: i64 = 30_000;
/// Hard bound on sampling after the restart.
const SAMPLE_CAP: Duration = Duration::from_secs(480);

/// One TSO sample: its version, physical part (ms since the epoch), logical part and the wall clock (ms) just after.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Sample {
    pub(crate) version: u64,
    pub(crate) physical: i64,
    pub(crate) logical: i64,
    pub(crate) wall_ms: i64,
}

/// The host's wall clock in ms. The measured quantity itself (the gap between PD's TSO and the wall clock), never a
/// time source for any decision of the product (SEAM-06's trusted time is not what is being measured here).
#[allow(clippy::disallowed_methods)]
fn wall_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn sample(ts: &Timestamp) -> Sample {
    Sample {
        version: ts.version(),
        physical: ts.physical,
        logical: ts.logical,
        wall_ms: wall_ms(),
    }
}

fn key(i: usize) -> Vec<u8> {
    let mut k = KEY_PREFIX.to_vec();
    k.extend_from_slice(format!("k{i:02}").as_bytes());
    k
}

/// What the run saw before the kill.
#[derive(Debug, Default)]
pub(crate) struct Before {
    pub(crate) samples: Vec<Sample>,
    /// `(start, commit)` TSO versions of the pre-kill writes.
    pub(crate) commits: Vec<(u64, u64)>,
    /// The last pre-kill TSO: the valid snapshot C3 reads at.
    pub(crate) snap: u64,
}

impl Before {
    fn max_seen(&self) -> u64 {
        self.samples
            .iter()
            .map(|s| s.version)
            .chain(self.commits.iter().flat_map(|&(s, c)| [s, c]))
            .chain([self.snap])
            .max()
            .unwrap_or(0)
    }
}

/// What the run saw after the restart.
#[derive(Debug, Default)]
pub(crate) struct After {
    pub(crate) first: Option<Sample>,
    pub(crate) samples: Vec<Sample>,
    pub(crate) commits: Vec<(u64, u64)>,
    pub(crate) reads: Option<Result<(), String>>,
    /// The TSO sampled when C2-C3 ended: it must still lead the wall clock.
    pub(crate) lead_end: Option<Sample>,
    pub(crate) s24: Option<Result<(), String>>,
    pub(crate) tso_errors: u64,
    pub(crate) first_tso_error: Option<String>,
    /// Seconds from the first post-restart sample to the first one whose wall clock is at or past its TSO.
    pub(crate) caught_up_s: Option<f64>,
    pub(crate) capped: bool,
}

/// `(verdict, reason)`: `no-data` when the gate failed, `pass` when C1-C4 hold, else `fail` with every broken check.
pub(crate) fn grade(b: &Before, a: &After) -> (&'static str, String) {
    let Some(first) = a.first else {
        return ("no-data", "no TSO after the restart".into());
    };
    let gap = first.physical - first.wall_ms;
    if gap < GAP_GATE_MS {
        return (
            "no-data",
            format!(
                "gate: the first TSO after the restart leads the wall clock by {gap} ms < {GAP_GATE_MS} ms"
            ),
        );
    }
    // C2-C3 must have run inside the lead; a failed write or read before the sample is graded below, never NO DATA
    if a.reads.as_ref().is_some_and(Result::is_ok) {
        match a.lead_end {
            Some(e) if e.physical > e.wall_ms => {}
            Some(e) => {
                return (
                    "no-data",
                    format!(
                        "gate: the lead had closed when C2-C3 ended ({} ms)",
                        e.physical - e.wall_ms
                    ),
                );
            }
            None => return ("no-data", "gate: no TSO sampled when C2-C3 ended".into()),
        }
    }
    let mut bad = Vec::new();
    let rising = |v: &[Sample]| v.windows(2).all(|w| w[1].version > w[0].version);
    let max_before = b.max_seen();
    if !rising(&b.samples) || !rising(&a.samples) || first.version <= max_before {
        bad.push(format!(
            "C1 TSO not monotonic (first after restart {}, max before {max_before})",
            first.version
        ));
    }
    let mut all: Vec<u64> = b
        .commits
        .iter()
        .chain(&a.commits)
        .map(|&(_, c)| c)
        .collect();
    all.sort_unstable();
    let dup = all.windows(2).any(|w| w[0] == w[1]);
    let stale = a.commits.iter().any(|&(s, c)| c <= s || c <= max_before);
    if a.commits.len() != KEYS || dup || stale {
        bad.push(format!(
            "C2 commits after the restart: {} of {KEYS}, duplicate {dup}, stale {stale}",
            a.commits.len()
        ));
    }
    match &a.reads {
        Some(Ok(())) => {}
        Some(Err(e)) => bad.push(format!("C3 reads: {e}")),
        None => bad.push("C3 reads not run".into()),
    }
    match &a.s24 {
        Some(Ok(())) => {}
        Some(Err(e)) => bad.push(format!("C4 s24_mvcc_safe_point: {e}")),
        None => bad.push("C4 s24_mvcc_safe_point not run".into()),
    }
    if bad.is_empty() {
        (
            "pass",
            format!(
                "C1-C3 hold while the TSO led the wall clock by up to {gap} ms; C4 (S24) passes after the catch-up"
            ),
        )
    } else {
        ("fail", bad.join("; "))
    }
}

async fn connect(
    pd: &str,
    tls: &nv_stx_cp_019_tikv_metadata::client::MetaTls,
) -> Result<TransactionClient, String> {
    let cfg = nv_stx_cp_019_tikv_metadata::client::client_config(tls, Duration::from_secs(10));
    TransactionClient::new_with_config(vec![pd.to_owned()], cfg)
        .await
        .map_err(|e| format!("connect: {e}"))
}

async fn tso(raw: &TransactionClient) -> Result<Timestamp, String> {
    raw.current_timestamp()
        .await
        .map_err(|e| format!("tso: {e}"))
}

/// One optimistic transaction writing `value` at `key(i)`; its `(start, commit)` TSO versions.
async fn write(raw: &TransactionClient, i: usize, value: String) -> Result<(u64, u64), String> {
    let mut t = raw
        .begin_optimistic()
        .await
        .map_err(|e| format!("begin: {e}"))?;
    t.put(key(i), value)
        .await
        .map_err(|e| format!("put: {e}"))?;
    let start = t.start_timestamp().version();
    let commit = t
        .commit()
        .await
        .map_err(|e| format!("commit: {e}"))?
        .ok_or("commit returned no timestamp")?;
    Ok((start, commit.version()))
}

/// Every key read at `at` equals `want(i)`.
async fn read_all(
    raw: &TransactionClient,
    at: Timestamp,
    want: impl Fn(usize) -> String,
) -> Result<(), String> {
    let mut snap = raw.snapshot(at, TransactionOptions::new_optimistic().read_only());
    for i in 0..KEYS {
        let got = snap.get(key(i)).await.map_err(|e| format!("get: {e}"))?;
        if got.as_deref() != Some(want(i).as_bytes()) {
            return Err(format!("key {i}: read {got:?}, want {:?}", want(i)));
        }
    }
    Ok(())
}

async fn before_kill(raw: &TransactionClient) -> Result<Before, String> {
    let mut b = Before::default();
    for _ in 0..25 {
        b.samples.push(sample(&tso(raw).await?));
        tokio::time::sleep(SAMPLE_EVERY).await;
    }
    for i in 0..KEYS {
        b.commits.push(write(raw, i, format!("pre-{i}")).await?);
    }
    let last = sample(&tso(raw).await?);
    b.samples.push(last);
    b.snap = last.version;
    Ok(b)
}

/// The checks inside the lead (C2-C3), run beside the sampler, then one TSO sample that shows whether the lead held.
async fn checks(raw: &TransactionClient, b: &Before, a: &mut After) {
    for i in 0..KEYS {
        match write(raw, i, format!("post-{i}")).await {
            Ok(c) => a.commits.push(c),
            Err(e) => {
                a.reads = Some(Err(format!("write {i} after the restart: {e}")));
                return;
            }
        }
    }
    let reads = async {
        read_all(raw, tso(raw).await?, |i| format!("post-{i}")).await?;
        read_all(raw, Timestamp::from_version(b.snap), |i| format!("pre-{i}")).await
    };
    a.reads = Some(reads.await);
    a.lead_end = tso(raw).await.ok().as_ref().map(sample);
}

/// S24 (C4), after the catch-up.
async fn s24(raw: &TransactionClient) -> Result<(), String> {
    #[cfg(feature = "test-doubles")]
    {
        crate::scenarios::s24_fresh(raw).await
    }
    #[cfg(not(feature = "test-doubles"))]
    {
        let _ = raw;
        Err("not built: S24 needs the test-doubles feature".into())
    }
}

/// Samples the TSO every [`SAMPLE_EVERY`] until `done` is set and the wall clock is [`AFTER_CATCH_UP_MS`] past the
/// first sample at which it had caught up with the TSO, or [`SAMPLE_CAP`].
async fn sampler(raw: &TransactionClient, done: &AtomicBool, a: &mut After) {
    let t0 = Instant::now();
    let mut caught_up_wall: Option<i64> = None;
    loop {
        match tso(raw).await {
            Ok(ts) => {
                let s = sample(&ts);
                if caught_up_wall.is_none() && s.wall_ms >= s.physical {
                    caught_up_wall = Some(s.wall_ms);
                    a.caught_up_s = Some(t0.elapsed().as_secs_f64());
                }
                a.samples.push(s);
                if done.load(Ordering::Acquire)
                    && caught_up_wall.is_some_and(|w| s.wall_ms >= w + AFTER_CATCH_UP_MS)
                {
                    return;
                }
            }
            Err(e) => {
                a.tso_errors += 1;
                if a.first_tso_error.is_none() {
                    a.first_tso_error = Some(e);
                }
            }
        }
        if t0.elapsed() > SAMPLE_CAP {
            a.capped = true;
            return;
        }
        tokio::time::sleep(SAMPLE_EVERY).await;
    }
}

async fn after_restart(
    raw: &TransactionClient,
    sampler_client: &TransactionClient,
    b: &Before,
) -> Result<After, String> {
    let mut a = After {
        first: Some(sample(&tso(raw).await?)),
        ..After::default()
    };
    if let Some(f) = a.first
        && f.physical - f.wall_ms < GAP_GATE_MS
    {
        return Ok(a);
    }
    let done = AtomicBool::new(false);
    let mut checked = After::default();
    let mut sampled = After {
        first: a.first,
        ..After::default()
    };
    let run_checks = async {
        checks(raw, b, &mut checked).await;
        done.store(true, Ordering::Release);
    };
    tokio::join!(run_checks, sampler(sampler_client, &done, &mut sampled));
    a.commits = checked.commits;
    a.reads = checked.reads;
    a.lead_end = checked.lead_end;
    a.samples = sampled.samples;
    a.tso_errors = sampled.tso_errors;
    a.first_tso_error = sampled.first_tso_error;
    a.caught_up_s = sampled.caught_up_s;
    a.capped = sampled.capped;
    // C4 after the catch-up only (the sampler returned once the wall clock was past the TSO, or at its cap)
    a.s24 = Some(if a.caught_up_s.is_some() {
        s24(raw).await
    } else {
        Err("the wall clock did not catch up with the TSO within the sampling cap".into())
    });
    Ok(a)
}

/// Start PD, then TiKV, each until healthy. A PD that exits at once (its ports not yet bindable after a kill) is
/// started again, for up to 90 s in all.
fn start(
    bin: &Path,
    root: &str,
    pd_cfg: &Path,
    tikv_cfg: &Path,
    get: &dyn Fn(&str) -> Option<String>,
) -> Result<Spawned, String> {
    let mut kids = Spawned(Vec::new());
    let t0 = Instant::now();
    loop {
        kids.0
            .push(("pd-server", spawn_member(bin, "pd-server", pd_cfg, root)?));
        let mut exited = false;
        let ok = wait_until(Duration::from_secs(60), || {
            exited = kids
                .0
                .last_mut()
                .is_some_and(|(_, c)| matches!(c.try_wait(), Ok(Some(_))));
            exited || health::pd_healthy_with(get)
        });
        if ok.is_some() && !exited {
            break;
        }
        kids.kill_now();
        if t0.elapsed() > Duration::from_secs(90) {
            return Err(
                "PD did not become healthy over TLS within 90 s (see pd-server-tls.log)".into(),
            );
        }
        std::thread::sleep(Duration::from_secs(3));
    }
    kids.0.push((
        "tikv-server",
        spawn_member(bin, "tikv-server", tikv_cfg, root)?,
    ));
    wait_until(Duration::from_secs(120), || health::probe_with(get).is_ok()).ok_or(
        "TiKV store did not become Up with a leader within 120 s (see tikv-server-tls.log)",
    )?;
    Ok(kids)
}

fn series(v: &[Sample], t0: i64) -> Vec<serde_json::Value> {
    // one point per 5 s of wall clock: enough to show the gap closing, small enough for the record
    let mut out = Vec::new();
    let mut next = i64::MIN;
    for s in v {
        if s.wall_ms >= next {
            out.push(serde_json::json!({"t_s": (s.wall_ms - t0) as f64 / 1000.0, "gap_ms": s.physical - s.wall_ms,
                "logical": s.logical}));
            next = s.wall_ms + 5_000;
        }
    }
    out
}

/// The `clockstep` run (see the module documentation). Preconditions as `authority`, plus fresh PD and TiKV data
/// directories (PD's saved bound must be this run's); unmet means NO DATA with exit 0.
pub(crate) fn cmd_clockstep(
    bin: &Path,
    root: &str,
    source: &str,
    mode: Mode,
) -> Result<(), String> {
    let pre = match key_dir_gate(STEP, "tls-clockstep", root, source, mode, foreign_running) {
        Ok(p) => p,
        Err(nd) => {
            emit(&nd);
            return Ok(());
        }
    };
    let mut c = config::FitConfig::starting(root);
    for d in [c.pd_dir(), c.tikv_dir()] {
        if Path::new(&d).exists() {
            emit(&no_data_in(
                STEP,
                &format!(
                    "precondition: {d} exists from an earlier run (PD's saved TSO bound must be this run's)"
                ),
            ));
            return Ok(());
        }
    }
    let tls_path = PathBuf::from(format!("{root}/nv-stx-meta/tls-clockstep"));
    let run_tag = format!("clockstep-{}", std::process::id());
    let pki = pki::RunPki::generate(&run_tag)?;
    std::fs::create_dir_all(format!("{root}/nv-stx-meta")).map_err(|e| format!("{root}: {e}"))?;
    // declared before the children, so it drops after them: the processes stop before their keys go
    let tls_dir = pki::TlsDir::create(&tls_path)?;
    let files = tls_dir.write(&pki)?;
    let (client_cert, client_key) = tls_dir.write_client(&pki.client_meta)?;
    c.tls = Some(files.clone());
    c.cert_allowed_cn = pki::meta_cns(&run_tag);
    c.tikv_status = false;
    c.pd_tso_save_interval = Some(SAVE_INTERVAL.into());
    let (pd_cfg, tikv_cfg) =
        write_configs(&c, Path::new(&format!("{root}/nv-stx-meta/cfg-clockstep")))?;
    for d in [c.pd_dir(), c.tikv_dir()] {
        std::fs::create_dir_all(&d).map_err(|e| format!("{d}: {e}"))?;
    }
    run_check(&bin.join("pd-server"), &pd_cfg)?;
    run_check(&bin.join("tikv-server"), &tikv_cfg)?;

    let clients = probe::Clients::new(&pki)?;
    let pd_addr = std::net::SocketAddr::from(([127, 0, 0, 1], c.pd_client_port));
    let get = |p: &str| probe::tls_http_get(pd_addr, p, std::sync::Arc::clone(&clients.health));
    if health::probe_with(get).is_ok() {
        emit(&no_data_in(STEP, "pre-probe healthy with nothing started"));
        return Ok(());
    }
    let tls = nv_stx_cp_019_tikv_metadata::client::MetaTls {
        ca: nv_stx_cp_019_tikv_metadata::client::MetaCaBundle::from_meta_plane_pem(PathBuf::from(
            &files.ca,
        )),
        cert: PathBuf::from(client_cert),
        key: PathBuf::from(client_key),
    };
    let pd = pd_addr.to_string();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("tokio runtime: {e}"))?;

    let t_start = wall_ms();
    let mut kids = start(bin, root, &pd_cfg, &tikv_cfg, &get)?;
    let first_start_s = (wall_ms() - t_start) as f64 / 1000.0;
    let before = rt.block_on(async {
        let raw = connect(&pd, &tls).await?;
        tokio::time::timeout(Duration::from_secs(60), before_kill(&raw))
            .await
            .map_err(|_| "before the kill: over 60 s".to_owned())?
    });
    let before = match before {
        Ok(b) => b,
        Err(e) => {
            emit(&no_data_in(STEP, &format!("before the kill: {e}")));
            return Ok(());
        }
    };
    let kill_after_pd_start_s = (wall_ms() - t_start) as f64 / 1000.0;
    kids.kill_now();
    let t_restart = wall_ms();
    let mut kids = start(bin, root, &pd_cfg, &tikv_cfg, &get)?;
    let restart_s = (wall_ms() - t_restart) as f64 / 1000.0;
    let post_start = health::probe_with(get);
    let after = rt.block_on(async {
        let (raw, s) = (connect(&pd, &tls).await?, connect(&pd, &tls).await?);
        tokio::time::timeout(
            SAMPLE_CAP + Duration::from_secs(300),
            after_restart(&raw, &s, &before),
        )
        .await
        .map_err(|_| "after the restart: over the sampling cap".to_owned())?
    });
    let pre_stop = health::probe_with(get);
    let stop_s = kids.stop(Duration::from_secs(30));
    let keys_removed = tls_dir.remove();
    let healthy = post_start.is_ok() && pre_stop.is_ok();
    let after = match after {
        Ok(a) => a,
        Err(e) => {
            emit(&no_data_in(STEP, &format!("after the restart: {e}")));
            return Ok(());
        }
    };
    let (mut v, mut reason) = grade(&before, &after);
    if !healthy && v != "no-data" {
        (v, reason) = (
            "no-data",
            format!("harness unhealthy around the restart ({reason})"),
        );
    }
    let first = after.first;
    emit(&serde_json::json!({
        "tool": "tikv-pd-fit", "step": STEP, "verdict": v, "reason": reason,
        "harness": if healthy { "healthy" } else { "unhealthy" },
        "labels": mode.labels(), "host": mode.name(), "offcard": mode != Mode::Card,
        "evidence_class": "protocol evidence: wall clock behind PD's saved TSO via tso-save-interval, no wall-clock step",
        "tso_save_interval": SAVE_INTERVAL, "gap_gate_ms": GAP_GATE_MS, "preflight": pre,
        "first_start_s": first_start_s, "kill_after_pd_start_s": kill_after_pd_start_s, "restart_s": restart_s,
        "before": {"samples": before.samples.len(), "commits": before.commits, "snap": before.snap,
                   "max_seen": before.max_seen(),
                   "gap_ms_last": before.samples.last().map(|s| s.physical - s.wall_ms)},
        "after": {"first": first.map(|s| serde_json::json!({"version": s.version, "physical": s.physical,
                      "logical": s.logical, "wall_ms": s.wall_ms, "gap_ms": s.physical - s.wall_ms})),
                  "samples": after.samples.len(), "commits": after.commits,
                  "reads": after.reads.as_ref().map(|r| r.clone().err().unwrap_or_else(|| "ok".into())),
                  "lead_end_gap_ms": after.lead_end.map(|s| s.physical - s.wall_ms),
                  "s24_mvcc_safe_point": after.s24.as_ref().map(|r| r.clone().err().unwrap_or_else(|| "pass".into())),
                  "tso_errors": after.tso_errors, "first_tso_error": after.first_tso_error,
                  "max_logical": after.samples.iter().map(|s| s.logical).max(),
                  "caught_up_s": after.caught_up_s, "capped": after.capped,
                  "gap_series": series(&after.samples, t_restart)},
        "probe": {"pre": "unhealthy", "post_restart": post_start.err().unwrap_or_else(|| "healthy".into()),
                  "pre_stop": pre_stop.err().unwrap_or_else(|| "healthy".into())},
        "stop_s": stop_s, "keys_removed": keys_removed,
    }));
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn s(version: u64, physical: i64, wall_ms: i64) -> Sample {
        Sample {
            version,
            physical,
            logical: 0,
            wall_ms,
        }
    }

    fn before() -> Before {
        Before {
            samples: vec![s(10, 1_000, 1_000), s(20, 2_000, 2_000)],
            commits: (0..KEYS as u64).map(|i| (30 + 2 * i, 31 + 2 * i)).collect(),
            snap: 60,
        }
    }

    fn after() -> After {
        After {
            first: Some(s(100, 400_000, 100_000)),
            samples: vec![s(110, 400_000, 100_200), s(120, 400_001, 100_400)],
            commits: (0..KEYS as u64)
                .map(|i| (130 + 2 * i, 131 + 2 * i))
                .collect(),
            reads: Some(Ok(())),
            lead_end: Some(s(130, 400_001, 101_000)),
            s24: Some(Ok(())),
            ..After::default()
        }
    }

    /// ALLOW: every check holds while the TSO leads by 300 s.
    #[test]
    fn a_leading_tso_with_every_check_held_passes() {
        assert_eq!(grade(&before(), &after()).0, "pass");
    }

    /// Gate: a first TSO that leads by less than the gate is NO DATA, never a pass or a fail.
    #[test]
    fn a_gap_below_the_gate_is_no_data() {
        let mut a = after();
        a.first = Some(s(100, 100_000 + GAP_GATE_MS - 1, 100_000));
        let (v, r) = grade(&before(), &a);
        assert_eq!(v, "no-data", "{r}");
        // the boundary passes the gate
        a.first = Some(s(100, 100_000 + GAP_GATE_MS, 100_000));
        assert_eq!(grade(&before(), &a).0, "pass");
    }

    /// DENY C1: a TSO after the restart at or below one seen before the kill fails.
    #[test]
    fn a_tso_behind_the_pre_kill_maximum_fails() {
        let mut a = after();
        a.first = Some(s(50, 400_000, 100_000));
        let (v, r) = grade(&before(), &a);
        assert_eq!(v, "fail");
        assert!(r.contains("C1"), "{r}");
    }

    /// DENY C2: a duplicate commit TSO, and a commit at or below the pre-kill maximum, each fail.
    #[test]
    fn duplicate_and_stale_commits_fail() {
        let mut a = after();
        a.commits[3].1 = a.commits[2].1;
        assert!(grade(&before(), &a).1.contains("duplicate true"));
        let mut a = after();
        a.commits[0] = (5, 59);
        assert!(grade(&before(), &a).1.contains("stale true"));
    }

    /// Gate: C2-C3 that ended after the lead closed (or with no closing sample) are NO DATA.
    #[test]
    fn checks_that_ended_after_the_lead_closed_are_no_data() {
        let mut a = after();
        a.lead_end = Some(s(130, 400_001, 400_001));
        let (v, r) = grade(&before(), &a);
        assert_eq!(v, "no-data", "{r}");
        a.lead_end = None;
        assert_eq!(grade(&before(), &a).0, "no-data");
        // a failed write or read is graded (a fail), never hidden as NO DATA
        a.reads = Some(Err("x".into()));
        assert_eq!(grade(&before(), &a).0, "fail");
    }

    /// DENY C3/C4: a failed read or S24 fails; a missing one is never a pass.
    #[test]
    fn reads_and_s24_must_have_run_and_passed() {
        let mut a = after();
        a.reads = None;
        assert_eq!(grade(&before(), &a).0, "fail");
        let mut a = after();
        a.s24 = Some(Err("x".into()));
        assert!(grade(&before(), &a).1.contains("C4"));
    }
}
