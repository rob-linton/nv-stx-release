//! `m0-xfs-report`: the WP-M0-12 task 1 durable I/O report (development), built from published XFS run records.
//!
//! `m0-xfs-report [--json] <evidence/runs/<run_id>>...` reads each run's `run-record.json` and checks every
//! `raw_results` blob in the run directory against its recorded SHA-256 and size. It parses the run's
//! `workload.stdout` (the `xfs-durability-probe` JSON) and prints a markdown report (or JSON with `--json`). It applies
//! the rules of `tests/benchmarks/m0/xfs-METHOD.md` §2.3-§2.7:
//! - only `statistics_eligible` records enter a statistic (a valid CT-purpose `Pass` that is not `throttled`; M0 F90);
//!   an excluded record is listed with its real reason (invalid, outcome, throttled, or a non-CT purpose);
//! - a harness that was not healthy is NO DATA;
//! - a durable latency needs a named barrier set;
//! - `nosync-reference` is never durable;
//! - `dsync-write` is its own row, never merged with the others.
//!
//! A result breaking a validator rule is **rejected** (exit 1), never silently dropped. Every number is development
//! storage evidence on one BF3 with the host-exported NVMe-oF disk: interim `[H3]`, never durability, card-owned-disk
//! or SG-2 evidence (D24). This tool reads files only; it never reaches a card.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // a CLI tool (SEAM-01 §3.11)

use nv_stx_testkit::evidence::{Outcome, Purpose, RunRecord, statistics_eligible, validate};
use nv_stx_testkit::runner::sha256_hex;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;

const PROBE: &str = "xfs-durability-probe";
const HOST_EXPORTED: &str = "data-disk-nvme-of-host-exported";
const NOSYNC: &str = "nosync-reference";
const BASELINE_VARIANT: &str = "buf-pool";

/// What happened to one run directory.
#[derive(Debug, Clone, PartialEq)]
enum Status {
    /// Enters the report's statistics.
    Included,
    /// Not a statistic (NO DATA, throttled, failed, off card, not the probe), listed with the reason.
    Excluded(String),
    /// Breaks an integrity or validator rule: the report fails (exit 1).
    Rejected(String),
}

#[derive(Debug, Clone)]
struct Run {
    run_id: String,
    status: Status,
    probe: Value,
}

/// One measured cell: variant, lanes, record size, group-commit window and batch, fault hook.
type CellKey = (String, u64, u64, u64, u64, Option<u64>);

fn cell_key(p: &Value) -> CellKey {
    let c = &p["cell"];
    (
        c["variant"].as_str().unwrap_or("").to_owned(),
        c["lanes"].as_u64().unwrap_or(0),
        c["record_payload_bytes"].as_u64().unwrap_or(0),
        c["window_ms"].as_u64().unwrap_or(0),
        c["batch_bytes"].as_u64().unwrap_or(0),
        c["fail_sync_at"].as_u64(),
    )
}

fn excluded(run_id: &str, why: String) -> Run {
    Run {
        run_id: run_id.to_owned(),
        status: Status::Excluded(why),
        probe: Value::Null,
    }
}

fn rejected(run_id: &str, why: String) -> Run {
    Run {
        run_id: run_id.to_owned(),
        status: Status::Rejected(why),
        probe: Value::Null,
    }
}

/// Reads and classifies one published run directory.
fn load(dir: &Path) -> Run {
    let fallback = dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let rec: RunRecord = match std::fs::read_to_string(dir.join("run-record.json"))
        .map_err(|e| e.to_string())
        .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
    {
        Ok(r) => r,
        Err(e) => return rejected(&fallback, format!("run-record.json: {e}")),
    };
    let id = rec.run_id.clone();
    // Integrity first: every blob the record names must be the bytes it recorded (a missing Git LFS fetch shows up here)
    let prefix = format!("evidence/runs/{id}/");
    let mut stdout = None;
    for b in &rec.raw_results {
        // confined to the run directory: no empty, `.` or `..` component may climb out of it
        let Some(rel) = b
            .path
            .strip_prefix(&prefix)
            .filter(|r| r.split('/').all(|c| !c.is_empty() && c != "." && c != ".."))
        else {
            return rejected(&id, format!("{} is outside {prefix}", b.path));
        };
        let bytes = match std::fs::read(dir.join(rel)) {
            Ok(x) => x,
            Err(e) => return rejected(&id, format!("{rel}: {e}")),
        };
        if bytes.len() as u64 != b.bytes || sha256_hex(&bytes) != b.sha256 {
            return rejected(
                &id,
                format!("{rel}: size or SHA-256 differs from the record"),
            );
        }
        if rel.rsplit('/').next() == Some("workload.stdout") {
            stdout = Some(bytes);
        }
    }
    // M0 F90: only a valid, unthrottled Pass enters a statistic; anything else is listed, never counted
    if !statistics_eligible(&rec) {
        let why = if !validate(&rec).is_valid() {
            "record does not validate (SEAM-01 §3.20)".to_owned()
        } else if rec.outcome != Outcome::Pass {
            format!("outcome {:?}", rec.outcome)
        } else if rec.labels.iter().any(|l| l == "throttled") {
            "throttled (M0 F90: never a statistic)".to_owned()
        } else if rec.purpose != Purpose::Ct {
            // a qualification run (gen.py's stage B-D plans) is not a CT run: name that, never "throttled"
            format!(
                "purpose {:?} is not Ct (only a CT run is a statistic)",
                rec.purpose
            )
        } else {
            "not statistics-eligible (testkit statistics_eligible)".to_owned()
        };
        return excluded(&id, why);
    }
    let Some(stdout) = stdout else {
        return excluded(&id, "no workload.stdout in the record".to_owned());
    };
    let probe: Value = match serde_json::from_slice(&stdout) {
        Ok(v) => v,
        Err(e) => return excluded(&id, format!("workload.stdout is not the probe's JSON: {e}")),
    };
    if probe["tool"] != PROBE {
        return excluded(&id, format!("not an {PROBE} result"));
    }
    if probe["offcard"] != json!(false) {
        return excluded(&id, "off-card result".to_owned());
    }
    if probe["harness"] != "healthy" {
        return excluded(
            &id,
            format!("harness {}: NO DATA (xfs-METHOD §2.7)", probe["harness"]),
        );
    }
    // xfs-METHOD §2.3/§2.7 validator rules: a result that breaks one is rejected, never reported
    let durable = probe["durable"] == json!(true);
    let variant = probe["cell"]["variant"].as_str().unwrap_or("");
    let barrier = probe["cell"]["barrier_set"].as_str().unwrap_or("").trim();
    if durable && (barrier.is_empty() || barrier.starts_with("none")) {
        return rejected(&id, "durable result names no barrier set".to_owned());
    }
    if variant == NOSYNC && durable {
        return rejected(&id, "nosync-reference claims to be durable".to_owned());
    }
    if durable && probe["durable_latency_us"]["n"].as_u64().unwrap_or(0) == 0 {
        return rejected(&id, "durable result without a durable latency".to_owned());
    }
    if !probe["labels"]
        .as_array()
        .is_some_and(|l| l.iter().any(|x| x == HOST_EXPORTED))
    {
        return rejected(&id, format!("result is not labelled {HOST_EXPORTED}"));
    }
    Run {
        run_id: id,
        status: Status::Included,
        probe,
    }
}

fn median(mut v: Vec<f64>) -> Option<f64> {
    v.retain(|x| x.is_finite());
    v.sort_by(f64::total_cmp);
    let n = v.len();
    if n == 0 {
        return None;
    }
    let mid = n / 2;
    if n % 2 == 1 {
        v.get(mid).copied()
    } else {
        Some((v.get(mid - 1)? + v.get(mid)?) / 2.0)
    }
}

fn med(runs: &[&Run], f: impl Fn(&Value) -> Option<f64>) -> Option<f64> {
    median(runs.iter().filter_map(|r| f(&r.probe)).collect())
}

fn ticks_per_gib(p: &Value) -> Option<f64> {
    let ticks = p["cpu_ticks"].as_f64()?;
    let gib = p["receipted_payload_bytes"].as_f64()? / f64::from(1u32 << 30);
    (gib > 0.0).then(|| ticks / gib)
}

/// CT-PF-11 real-disk pair verdict for one fault run.
fn ct_pf_11(fault: &Run, control: Option<&Run>) -> (String, Vec<String>) {
    let mut why = Vec::new();
    let Some(control) = control else {
        return (
            "NO DATA".into(),
            vec!["no included control run for this cell".into()],
        );
    };
    let f = &fault.probe;
    let c = &control.probe;
    let poisoned = f["poisoned_segments"].as_u64().unwrap_or(0);
    let failed = f["flush_failed_records"].as_u64().unwrap_or(0);
    let receipted = f["receipted_records"].as_u64().unwrap_or(0);
    let written = f["bytes_written"].as_u64().unwrap_or(0);
    let per = f["cell"]["record_on_disk_bytes"].as_u64().unwrap_or(0);
    if poisoned < 1 {
        why.push("fault run poisoned no segment".to_owned());
    }
    if failed == 0 {
        why.push("fault run reports no flush-failed record".to_owned());
    }
    if per == 0 || written.checked_div(per) != Some(receipted.saturating_add(failed)) {
        why.push(
            "fault run: receipted + flush-failed records differ from records written".to_owned(),
        );
    }
    if c["poisoned_segments"].as_u64() != Some(0) || c["flush_failed_records"].as_u64() != Some(0) {
        why.push("control run poisoned a segment or failed a flush".to_owned());
    }
    if c["receipted_records"].as_u64().unwrap_or(0) == 0 {
        why.push("control run receipted nothing".to_owned());
    }
    let verdict = if why.is_empty() { "PASS" } else { "FAIL" };
    (verdict.to_owned(), why)
}

fn fmt_opt(x: Option<f64>, digits: usize) -> String {
    x.map_or_else(|| "-".to_owned(), |v| format!("{v:.digits$}"))
}

/// Builds the report from classified runs. Returns the JSON report and whether any run was rejected.
fn report(runs: &[Run]) -> (Value, bool) {
    let included: Vec<&Run> = runs
        .iter()
        .filter(|r| r.status == Status::Included)
        .collect();
    let mut cells: BTreeMap<CellKey, Vec<&Run>> = BTreeMap::new();
    for r in &included {
        cells.entry(cell_key(&r.probe)).or_default().push(r);
    }
    let durable_row = |k: &CellKey, rs: &[&Run]| {
        json!({
            "variant": k.0, "lanes": k.1, "record_payload_bytes": k.2, "window_ms": k.3, "batch_bytes": k.4,
            "repetitions": rs.len(),
            "runs": rs.iter().map(|r| r.run_id.clone()).collect::<Vec<_>>(),
            "barrier_set": rs.first().map(|r| r.probe["cell"]["barrier_set"].clone()),
            "durable_p50_us": med(rs, |p| p["durable_latency_us"]["p50"].as_f64()),
            "durable_p99_us": med(rs, |p| p["durable_latency_us"]["p99"].as_f64()),
            "durable_p999_us": med(rs, |p| p["durable_latency_us"]["p999"].as_f64()),
            "fdatasync_p50_us": med(rs, |p| p["fdatasync_us"]["p50"].as_f64()),
            "fdatasync_p99_us": med(rs, |p| p["fdatasync_us"]["p99"].as_f64()),
            "durable_mib_per_s": med(rs, |p| p["durable_mib_per_s"].as_f64()),
            "amplification": med(rs, |p| p["amplification"].as_f64()),
            "cpu_ticks_per_gib": med(rs, ticks_per_gib),
        })
    };
    let mut durable = Vec::new();
    let mut reference = Vec::new();
    for (k, rs) in &cells {
        if k.5.is_some() {
            continue; // fault-hook cells are the CT-PF-11 pair, never a performance row
        }
        if rs
            .first()
            .is_some_and(|r| r.probe["durable"] == json!(true))
        {
            durable.push(durable_row(k, rs));
        } else {
            let base = cells.get(&(BASELINE_VARIANT.to_owned(), k.1, k.2, k.3, k.4, None));
            let ref_p50 = med(rs, |p| p["nondurable_latency_us"]["p50"].as_f64());
            let dur_p50 = base.and_then(|b| med(b, |p| p["durable_latency_us"]["p50"].as_f64()));
            reference.push(json!({
                "variant": k.0, "lanes": k.1, "record_payload_bytes": k.2, "window_ms": k.3, "batch_bytes": k.4,
                "repetitions": rs.len(), "runs": rs.iter().map(|r| r.run_id.clone()).collect::<Vec<_>>(),
                "nondurable_p50_us": ref_p50,
                "nondurable_p99_us": med(rs, |p| p["nondurable_latency_us"]["p99"].as_f64()),
                "barrier_cost_p50_ratio": dur_p50.zip(ref_p50).and_then(|(d, n)| (n > 0.0).then(|| d / n)),
            }));
        }
    }
    // OD-PF-05 input: each durable variant against buf-pool in the same cell; input only, never a decision
    let mut od_pf_05 = Vec::new();
    for (k, rs) in &cells {
        if k.5.is_some() || k.0 == BASELINE_VARIANT || k.0 == NOSYNC {
            continue;
        }
        let Some(base) = cells.get(&(BASELINE_VARIANT.to_owned(), k.1, k.2, k.3, k.4, None)) else {
            continue;
        };
        let ratio = |f: fn(&Value) -> Option<f64>| {
            med(rs, f)
                .zip(med(base, f))
                .and_then(|(a, b)| (b > 0.0).then(|| a / b))
        };
        od_pf_05.push(json!({
            "variant": k.0, "lanes": k.1, "record_payload_bytes": k.2,
            "throughput_vs_buf_pool": ratio(|p| p["durable_mib_per_s"].as_f64()),
            "durable_p99_vs_buf_pool": ratio(|p| p["durable_latency_us"]["p99"].as_f64()),
        }));
    }
    let mut ct = Vec::new();
    for (k, rs) in &cells {
        if k.5.is_none() {
            continue;
        }
        let control = cells
            .get(&(k.0.clone(), k.1, k.2, k.3, k.4, None))
            .and_then(|c| c.first().copied());
        for f in rs {
            let (verdict, why) = ct_pf_11(f, control);
            ct.push(json!({"fault_run": f.run_id, "control_run": control.map(|c| c.run_id.clone()),
                           "variant": k.0, "lanes": k.1, "fail_sync_at": k.5, "verdict": verdict, "reasons": why}));
        }
    }
    let not_counted: Vec<Value> = runs
        .iter()
        .filter_map(|r| match &r.status {
            Status::Included => None,
            Status::Excluded(w) => {
                Some(json!({"run": r.run_id, "status": "excluded", "reason": w}))
            }
            Status::Rejected(w) => {
                Some(json!({"run": r.run_id, "status": "rejected", "reason": w}))
            }
        })
        .collect();
    let any_rejected = runs.iter().any(|r| matches!(r.status, Status::Rejected(_)));
    (
        json!({
            "report": "WP-M0-12 task 1 durable I/O report (development)",
            "labels": ["development-only", "single-card", HOST_EXPORTED, "interim [H3]"],
            "never": "durability, card-owned-disk or SG-2 evidence (D24)",
            "method": "tests/benchmarks/m0/xfs-METHOD.md",
            "durable": durable, "non_durable_reference": reference, "od_pf_05_input": od_pf_05,
            "ct_pf_11_real_disk_pair": ct, "not_counted": not_counted,
        }),
        any_rejected,
    )
}

fn markdown(r: &Value) -> String {
    let mut s = String::new();
    let s_f = |v: &Value, d: usize| fmt_opt(v.as_f64(), d);
    s.push_str("# WP-M0-12 task 1 durable I/O report (development)\n\n");
    s.push_str(
        "Development storage evidence only: one BF3 (fsp01), host-exported NVMe-oF disk `/mnt/kingston1tb`, \
         interim `[H3]` values. Never durability, card-owned-disk or SG-2 evidence (D24). Method: \
         `tests/benchmarks/m0/xfs-METHOD.md`. Only valid, unthrottled `Pass` runs with a healthy harness are \
         counted (M0 F90).\n\n## Durable results\n\n",
    );
    s.push_str("| Variant | Lanes | Record B | Window ms | Batch B | Reps | Durable p50/p99/p99.9 µs | fdatasync p50/p99 µs | MiB/s | Amplification | CPU ticks/GiB |\n|---|---|---|---|---|---|---|---|---|---|---|\n");
    for d in r["durable"].as_array().into_iter().flatten() {
        s.push_str(&format!(
            "| `{}` | {} | {} | {} | {} | {} | {} / {} / {} | {} / {} | {} | {} | {} |\n",
            d["variant"].as_str().unwrap_or(""),
            d["lanes"],
            d["record_payload_bytes"],
            d["window_ms"],
            d["batch_bytes"],
            d["repetitions"],
            s_f(&d["durable_p50_us"], 0),
            s_f(&d["durable_p99_us"], 0),
            s_f(&d["durable_p999_us"], 0),
            s_f(&d["fdatasync_p50_us"], 0),
            s_f(&d["fdatasync_p99_us"], 0),
            s_f(&d["durable_mib_per_s"], 1),
            s_f(&d["amplification"], 3),
            s_f(&d["cpu_ticks_per_gib"], 0),
        ));
    }
    s.push_str("\n`dsync-write` is its own row (RWF_DSYNC), never merged with the fdatasync variants. CPU is in kernel clock ticks (the probe does not record USER_HZ).\n\n## Non-durable reference (never durable)\n\n| Variant | Lanes | Record B | Reps | Non-durable p50/p99 µs | buf-pool durable p50 ÷ reference p50 |\n|---|---|---|---|---|---|\n");
    for d in r["non_durable_reference"].as_array().into_iter().flatten() {
        s.push_str(&format!(
            "| `{}` | {} | {} | {} | {} / {} | {} |\n",
            d["variant"].as_str().unwrap_or(""),
            d["lanes"],
            d["record_payload_bytes"],
            d["repetitions"],
            s_f(&d["nondurable_p50_us"], 0),
            s_f(&d["nondurable_p99_us"], 0),
            s_f(&d["barrier_cost_p50_ratio"], 2),
        ));
    }
    s.push_str("\n## OD-PF-05 input (interim [H3]; input to the decision, not the decision)\n\n| Variant | Lanes | Record B | Throughput ÷ buf-pool | Durable p99 ÷ buf-pool |\n|---|---|---|---|---|\n");
    for d in r["od_pf_05_input"].as_array().into_iter().flatten() {
        s.push_str(&format!(
            "| `{}` | {} | {} | {} | {} |\n",
            d["variant"].as_str().unwrap_or(""),
            d["lanes"],
            d["record_payload_bytes"],
            s_f(&d["throughput_vs_buf_pool"], 2),
            s_f(&d["durable_p99_vs_buf_pool"], 2),
        ));
    }
    s.push_str("\n## CT-PF-11 real-disk pair (fault hook fails fdatasync; paired control without it)\n\n| Fault run | Control run | Verdict | Reasons |\n|---|---|---|---|\n");
    for d in r["ct_pf_11_real_disk_pair"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let reasons: Vec<&str> = d["reasons"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        s.push_str(&format!(
            "| `{}` | {} | **{}** | {} |\n",
            d["fault_run"].as_str().unwrap_or(""),
            d["control_run"]
                .as_str()
                .map_or_else(|| "-".to_owned(), |c| format!("`{c}`")),
            d["verdict"].as_str().unwrap_or(""),
            if reasons.is_empty() {
                "-".to_owned()
            } else {
                reasons.join("; ")
            },
        ));
    }
    s.push_str("\n## Not counted\n\n");
    let nc = r["not_counted"].as_array().map_or(0, Vec::len);
    if nc == 0 {
        s.push_str("None.\n");
    }
    for d in r["not_counted"].as_array().into_iter().flatten() {
        s.push_str(&format!(
            "- `{}`: {} ({})\n",
            d["run"].as_str().unwrap_or(""),
            d["status"].as_str().unwrap_or(""),
            d["reason"].as_str().unwrap_or("")
        ));
    }
    s
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let as_json = args.iter().any(|a| a == "--json");
    let dirs: Vec<&String> = args.iter().filter(|a| !a.starts_with("--")).collect();
    if dirs.is_empty() || args.iter().any(|a| a.starts_with("--") && a != "--json") {
        eprintln!("usage: m0-xfs-report [--json] <evidence/runs/<run_id>>...");
        return ExitCode::from(2);
    }
    let runs: Vec<Run> = dirs.iter().map(|d| load(Path::new(d))).collect();
    let (r, any_rejected) = report(&runs);
    if as_json {
        match serde_json::to_string_pretty(&r) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("m0-xfs-report: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        print!("{}", markdown(&r));
    }
    if any_rejected {
        eprintln!(
            "m0-xfs-report: at least one run breaks an integrity or validator rule (see Not counted)"
        );
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// A real, valid card run record (WP-M0-03 qualification r1) as the template; each test run gets its own run_id,
    /// labels, outcome and blobs, written the way `nv_stx_testkit::publish` writes them.
    fn template() -> Value {
        let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
            "../../evidence/runs/wp-m0-03-cg-qual-20261101/r1-run-record.unpublished.json.raw",
        );
        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
    }

    fn probe(variant: &str, lanes: u64, fail: Option<u64>) -> Value {
        let durable = variant != NOSYNC;
        let barrier = if durable {
            "fdatasync(segment) per group; header fdatasync + fsync(lane dir) per new segment"
        } else {
            "none (non-durable reference, never a durable result)"
        };
        let (poisoned, failed, receipted) = if fail.is_some() {
            (1, 3, 97)
        } else {
            (0, 0, 100)
        };
        let lat = json!({"n": 100, "p50": 900.0, "p99": 2500.0, "p999": 4000.0});
        json!({
            "tool": PROBE, "labels": ["single-card", HOST_EXPORTED], "offcard": false, "durable": durable,
            "harness": "healthy",
            "cell": {"variant": variant, "barrier_set": barrier, "lanes": lanes, "record_payload_bytes": 1048576,
                     "record_on_disk_bytes": 1052672, "window_ms": 2, "batch_bytes": 8388608, "fail_sync_at": fail},
            "durable_latency_us": if durable { lat.clone() } else { Value::Null },
            "nondurable_latency_us": if durable { Value::Null } else { json!({"n": 100, "p50": 300.0, "p99": 600.0, "p999": 900.0}) },
            "fdatasync_us": {"n": 50, "p50": 700.0, "p99": 2000.0, "p999": 3000.0},
            "durable_mib_per_s": if durable { 400.0 } else { 0.0 },
            "receipted_records": receipted, "receipted_payload_bytes": receipted * 1048576,
            "bytes_written": 100 * 1052672, "flush_failed_records": failed, "poisoned_segments": poisoned,
            "amplification": 1.004, "cpu_ticks": 120, "elapsed_s": 70.0
        })
    }

    struct Fx {
        root: PathBuf,
    }

    impl Fx {
        fn new(tag: &str) -> Fx {
            let root =
                std::env::temp_dir().join(format!("m0-xfs-report-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(&root).unwrap();
            Fx { root }
        }
        /// Writes a published run: blobs plus a record that names their digests.
        fn run(&self, id: &str, edit: impl Fn(&mut Value), stdout: &Value) -> PathBuf {
            let dir = self.root.join(id);
            std::fs::create_dir_all(&dir).unwrap();
            let body = serde_json::to_vec_pretty(stdout).unwrap();
            std::fs::write(dir.join("workload.stdout"), &body).unwrap();
            let mut r = template();
            r["run_id"] = json!(id);
            r["dev_limitations"] = json!([
                "single-card",
                "thermal-guarded",
                "clock-set-from-host",
                "doca-3.5.0098-dev-only",
                HOST_EXPORTED
            ]);
            r["raw_results"] = json!([{"path": format!("evidence/runs/{id}/workload.stdout"),
                                        "sha256": sha256_hex(&body), "bytes": body.len()}]);
            r["secrets_removed"] = json!(true);
            edit(&mut r);
            std::fs::write(
                dir.join("run-record.json"),
                serde_json::to_vec_pretty(&r).unwrap(),
            )
            .unwrap();
            dir
        }
    }

    impl Drop for Fx {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn stage_a(fx: &Fx) -> Vec<PathBuf> {
        let mut v = Vec::new();
        for var in ["buf-pool", "direct-pool", "dsync-write", NOSYNC] {
            v.push(fx.run(&format!("a-{var}"), |_| {}, &probe(var, 4, None)));
        }
        v.push(fx.run("fault", |_| {}, &probe("buf-pool", 1, Some(1))));
        v.push(fx.run("control", |_| {}, &probe("buf-pool", 1, None)));
        v
    }

    fn build(dirs: &[PathBuf]) -> (Value, bool) {
        let runs: Vec<Run> = dirs.iter().map(|d| load(d)).collect();
        report(&runs)
    }

    #[test]
    fn template_record_is_statistics_eligible() {
        let fx = Fx::new("tpl");
        let d = fx.run("t", |_| {}, &probe("buf-pool", 4, None));
        assert_eq!(load(&d).status, Status::Included, "positive control");
    }

    /// PRESERVE: stage A plus the fault pair give durable rows (dsync-write its own), a never-durable reference row,
    /// OD-PF-05 ratios against buf-pool, and a CT-PF-11 PASS; nothing is excluded or rejected.
    #[test]
    fn stage_a_and_fault_pair_report() {
        let fx = Fx::new("ok");
        let (r, bad) = build(&stage_a(&fx));
        assert!(!bad, "{r:#}");
        let variants: Vec<&str> = r["durable"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["variant"].as_str().unwrap())
            .collect();
        // the 1-lane control is its own cell; the fault run never becomes a performance row
        assert_eq!(
            variants,
            ["buf-pool", "buf-pool", "direct-pool", "dsync-write"]
        );
        assert_eq!(r["non_durable_reference"][0]["variant"], NOSYNC);
        assert_eq!(r["non_durable_reference"][0]["barrier_cost_p50_ratio"], 3.0);
        assert_eq!(r["od_pf_05_input"].as_array().unwrap().len(), 2);
        assert_eq!(r["od_pf_05_input"][0]["throughput_vs_buf_pool"], 1.0);
        assert_eq!(r["ct_pf_11_real_disk_pair"][0]["verdict"], "PASS");
        assert!(r["not_counted"].as_array().unwrap().is_empty());
        let md = markdown(&r);
        assert!(
            md.contains("| `dsync-write` | 4 |") && md.contains("**PASS**"),
            "{md}"
        );
        assert!(
            md.contains("Never durability, card-owned-disk or SG-2 evidence (D24)"),
            "the report carries its D24 label"
        );
    }

    /// DENY (xfs-METHOD §2.7 validator falsification): a durable result naming no barrier set, a nosync reference
    /// claiming durability, and a blob whose digest differs from the record are rejected (exit 1), never reported.
    #[test]
    fn validator_and_integrity_rules_reject() {
        let fx = Fx::new("deny");
        let mut no_barrier = probe("buf-pool", 4, None);
        no_barrier["cell"]["barrier_set"] = json!("");
        let d1 = fx.run("no-barrier", |_| {}, &no_barrier);
        let mut fake = probe(NOSYNC, 4, None);
        fake["durable"] = json!(true);
        fake["durable_latency_us"] = json!({"n": 100, "p50": 1.0, "p99": 2.0, "p999": 3.0});
        fake["cell"]["barrier_set"] = json!("fdatasync");
        let d2 = fx.run("nosync-durable", |_| {}, &fake);
        let d3 = fx.run("tampered", |_| {}, &probe("buf-pool", 4, None));
        std::fs::write(d3.join("workload.stdout"), b"{}").unwrap();
        for (d, want) in [
            (&d1, "names no barrier set"),
            (&d2, "nosync-reference claims"),
            (&d3, "SHA-256 differs"),
        ] {
            match load(d).status {
                Status::Rejected(w) => assert!(w.contains(want), "{w}"),
                s => panic!("{}: {s:?}", d.display()),
            }
        }
        // a blob path that climbs out of the run directory is rejected before anything is read
        let d4 = fx.run(
            "escape",
            |r| {
                r["raw_results"][0]["path"] =
                    json!("evidence/runs/escape/../no-barrier/workload.stdout")
            },
            &probe("buf-pool", 4, None),
        );
        match load(&d4).status {
            Status::Rejected(w) => assert!(w.contains("is outside"), "{w}"),
            s => panic!("escape: {s:?}"),
        }
        let (r, bad) = build(&[d1, d2, d3, d4]);
        assert!(bad, "a rejected run fails the report");
        assert!(r["durable"].as_array().unwrap().is_empty());
    }

    /// EXCLUDE: a throttled Pass, an unhealthy harness, an off-card result and a ProductFailure are listed with their
    /// reason and never enter a statistic (M0 F90; xfs-METHOD §2.7); none of them fails the report.
    #[test]
    fn throttled_unhealthy_offcard_and_failed_runs_are_never_counted() {
        let fx = Fx::new("excl");
        let d1 = fx.run(
            "throttled",
            |r| r["labels"] = json!(["throttled"]),
            &probe("buf-pool", 4, None),
        );
        let mut sick = probe("buf-pool", 4, None);
        sick["harness"] = json!("unhealthy");
        let d2 = fx.run("unhealthy", |_| {}, &sick);
        let mut off = probe("buf-pool", 4, None);
        off["offcard"] = json!(true);
        let d3 = fx.run("offcard", |_| {}, &off);
        let d4 = fx.run(
            "failed",
            |r| {
                r["outcome"] = json!("ProductFailure");
                r["assertions"][0]["passed"] = json!(false);
            },
            &probe("buf-pool", 4, None),
        );
        for (d, want) in [
            (&d1, "throttled"),
            (&d2, "NO DATA"),
            (&d3, "off-card"),
            (&d4, "ProductFailure"),
        ] {
            match load(d).status {
                Status::Excluded(w) => assert!(w.contains(want), "{w}"),
                s => panic!("{}: {s:?}", d.display()),
            }
        }
        let (r, bad) = build(&[d1, d2, d3, d4]);
        assert!(!bad);
        assert!(r["durable"].as_array().unwrap().is_empty());
        assert_eq!(r["not_counted"].as_array().unwrap().len(), 4);
    }

    /// A qualification-purpose Pass with no labels (gen.py's stage B-D plans) is excluded as a non-CT purpose, never as
    /// "throttled"; a throttled CT Pass still says throttled.
    #[test]
    fn a_qualification_pass_is_excluded_for_its_purpose_not_as_throttled() {
        let fx = Fx::new("purpose");
        let d = fx.run(
            "qual",
            |r| {
                r["purpose"] = json!("qualification");
                r["qualifies"] = json!(["WP-M0-12"]);
                r["ct_ids"] = json!([]);
                r["labels"] = json!([]);
            },
            &probe("buf-pool", 4, None),
        );
        match load(&d).status {
            Status::Excluded(w) => {
                assert!(w.contains("purpose Qualification is not Ct"), "{w}");
                assert!(!w.contains("throttled"), "{w}");
            }
            s => panic!("{s:?}"),
        }
        let t = fx.run(
            "thr",
            |r| r["labels"] = json!(["throttled"]),
            &probe("buf-pool", 4, None),
        );
        match load(&t).status {
            Status::Excluded(w) => assert!(w.contains("throttled"), "{w}"),
            s => panic!("{s:?}"),
        }
    }

    /// CT-PF-11 both ways beyond PASS: a fault run that poisoned nothing is a FAIL; without its control it is NO DATA.
    #[test]
    fn ct_pf_11_fail_and_no_data() {
        let fx = Fx::new("ct");
        let mut weak = probe("buf-pool", 1, Some(1));
        weak["poisoned_segments"] = json!(0);
        let f = fx.run("fault-weak", |_| {}, &weak);
        let c = fx.run("control", |_| {}, &probe("buf-pool", 1, None));
        let (r, _) = build(&[f.clone(), c]);
        assert_eq!(r["ct_pf_11_real_disk_pair"][0]["verdict"], "FAIL");
        let (r, _) = build(&[f]);
        assert_eq!(r["ct_pf_11_real_disk_pair"][0]["verdict"], "NO DATA");
    }
}
