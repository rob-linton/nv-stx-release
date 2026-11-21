//! DOCA known-answer probe (WP-M0-09 task 2, MASTER_PLAN S0.9; SEAM-10 §9 M0): test tooling, not a product binary.
//!
//! Usage: doca-kat SHIM.so VENDOR_PINS.toml --device NAME --delegation FILE [--ec CP012.txt] [--lz4 CP010.txt]
//!                [--lz4-form block|frame] [--deflate deflate-vectors.v1.txt] [--rounds N]
//!
//! Prints one JSON line per KAT outcome (`kat::Outcome`) and a final `{"kind":"summary",...}` line on stdout. The
//! delegation gate runs in two halves, and nothing is opened unless both pass (exit 3): `kat::Delegation::admits`
//! before the shim is loaded (the record names `--device` and a `fn/<bdf>` function), then `binds` after discovery
//! (the device's PCI address is that BDF). The null backend (`nvstx_null0`) is the off-card positive control:
//! `simulated` comes from the runtime's engine support states (SEAM-10 INV-FFI-28), never from the device name.
//! Exit 0 when every EC case encodes and recovers to its known answer and no LZ4 or DEFLATE vector has wrong output
//! (a positive of class `wrong`, or a negative of class `equal`); 1 on a failure or memory quarantined on this
//! process's own context; 2 (NO DATA) when there is no failure but a task never completed within the poll bound or a
//! vector's child printed no outcome. A refused LZ4 form is recorded, not a failure (OD-FFI-15 is the question).
//! Every destination is poisoned before submit (`kat::poison`), and each outcome carries its class (`equal`, `wrong`,
//! `refused`, `no_data`); the summary counts them per kind, positives and negatives apart. Each completion is matched
//! to its task by correlation; one for an earlier, timed-out task is counted in `late_completions`, never credited to
//! the next.
//!
//! Order (row 50s09-r3, 22 Nov 2026): EC on this process's context, printed at once; then every LZ4 and DEFLATE
//! vector, positives first (`kat::decompress_plan`), each in a child process of its own (this binary with
//! `--only KIND:I`). Row 50s09-r2 ran the positives on one context: the first LZ4 frame positive completed
//! `DeviceError`, the `Latch` fail-stop policy latched the context, and the 35 positives after it were never measured.
//! A device error now ends only its own vector's process; a quarantined context is never destroyed and the shim allows
//! one context per process. The quarantine a child leaves is reported (`positive_child_quarantined_bytes`,
//! `negative_quarantined_bytes`) and does not fail the run. The card kit runs EC, the LZ4 block form, the LZ4 frame
//! form (`--lz4-form`) and DEFLATE as four separate top-level runs, each with its own stdout and exit status.

mod kat;
// `--pool-bytes TOTAL[:REGION]`: the registered-pool probe against the memlock budget (pool.rs).
mod pool;

use std::error::Error;
use std::io::Write as _;

use nv_stx_nvidia::{
    AdmittedArtifact, ContextConfig, NativeContext, NodeMode, ShimLibrary, SignatureState,
};

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn opt<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
}

/// A gate refusal: one `{"kind":"not_available",...}` result line on stdout (the probe's output, beside the outcome
/// lines) and exit 3; nothing was opened.
fn not_available(device: &str, why: &str) -> Result<std::process::ExitCode, Box<dyn Error>> {
    tracing::warn!(device, reason = %why, "doca-kat: NOT_AVAILABLE, no engine opened");
    let line = serde_json::json!({"kind": "not_available", "device": device, "reason": why});
    writeln!(std::io::stdout().lock(), "{line}")?;
    Ok(std::process::ExitCode::from(3))
}

/// A class name from a child's outcome line, as one of `kat`'s constants (an unknown one is NO DATA).
fn class_of(j: &serde_json::Value) -> &'static str {
    match j["class"].as_str() {
        Some(kat::EQUAL) => kat::EQUAL,
        Some(kat::WRONG) => kat::WRONG,
        Some(kat::REFUSED) => kat::REFUSED,
        _ => kat::NO_DATA,
    }
}

/// A vector's outcome line from its child process (`--only`), as the parent scores it.
fn child_outcome(kind: &'static str, case: &str, j: &serde_json::Value) -> kat::Outcome {
    let class = class_of(j);
    let s = |k: &str| j[k].as_str().map(str::to_owned);
    kat::Outcome {
        kind,
        case: case.to_owned(),
        accepted: j["accepted"].as_bool().unwrap_or(false),
        matches: j["matches"].as_bool().unwrap_or(false) && class == kat::EQUAL,
        class,
        poisoned: j["poisoned"].as_bool().unwrap_or(false),
        status: s("status"),
        quiesced: j["quiesced"].as_bool(),
        no_data: class == kat::NO_DATA,
        bytes_out: j["bytes_out"].as_u64(),
        differing: j["differing"].as_u64(),
        untouched: j["untouched"].as_u64(),
        got_sha256: s("got_sha256"),
        erased: None,
        got_hex: None,
    }
}

/// The last 300 characters of a child's stderr, for an outcome that never came.
fn tail(err: &[u8]) -> String {
    let err = String::from_utf8_lossy(err);
    let t: Vec<char> = err.chars().rev().take(300).collect();
    t.into_iter().rev().collect::<String>().trim().to_owned()
}

fn main() -> Result<std::process::ExitCode, Box<dyn Error>> {
    let args: Vec<String> = std::env::args().collect();
    let usage = "usage: doca-kat SHIM.so VENDOR_PINS.toml --device NAME --delegation FILE [--ec FILE] [--lz4 FILE] [--lz4-form block|frame] [--deflate FILE] [--rounds N]";
    if args.len() < 3 {
        return Err(usage.into());
    }
    let device = opt(&args, "--device").ok_or(usage)?;
    let delegation: kat::Delegation =
        serde_json::from_slice(&std::fs::read(opt(&args, "--delegation").ok_or(usage)?)?)?;
    if let Err(why) = delegation.admits(device) {
        return not_available(device, &why);
    }
    let rounds: u32 = opt(&args, "--rounds").map_or(Ok(5000), str::parse)?;
    let pool_spec = opt(&args, "--pool-bytes")
        .map(pool::parse_spec)
        .transpose()?;
    let ec = match opt(&args, "--ec") {
        Some(p) => Some(kat::ec_cases(&std::fs::read_to_string(p)?)?),
        None => None,
    };
    let lz4_form = opt(&args, "--lz4-form");
    let lz4 = match opt(&args, "--lz4") {
        Some(p) => kat::lz4_form_filter(kat::lz4_vectors(&std::fs::read_to_string(p)?)?, lz4_form)?,
        None => Vec::new(),
    };
    let deflate = match opt(&args, "--deflate") {
        Some(p) => kat::deflate_vectors(&std::fs::read_to_string(p)?)?,
        None => Vec::new(),
    };
    // the run order: every positive (LZ4, then DEFLATE), then every negative; `--only KIND:I` indexes this list
    let (lz4_pos, lz4_neg) = kat::decompress_plan(&lz4);
    let (deflate_pos, deflate_neg) = kat::decompress_plan(&deflate);
    let tag = |kind: &'static str, v: Vec<kat::Lz4Vector>| v.into_iter().map(move |x| (kind, x));
    let plan: Vec<(&'static str, kat::Lz4Vector)> = tag("lz4", lz4_pos)
        .chain(tag("deflate", deflate_pos))
        .chain(tag("lz4", lz4_neg))
        .chain(tag("deflate", deflate_neg))
        .collect();

    let shim = std::path::PathBuf::from(&args[1]);
    let artifact = AdmittedArtifact {
        sha256: sha256(&std::fs::read(&shim)?),
        path: shim,
        signature: SignatureState::UnsignedDevelopment,
        vendor_pins_digest: sha256(&std::fs::read(&args[2])?),
    };
    let config = || ContextConfig {
        development_mode: true,
        on_fail_stop: nv_stx_nvidia::FailStopPolicy::Latch, // a harness observes the latch
        ..ContextConfig::default()
    };
    let lib =
        ShimLibrary::load(&artifact, NodeMode::Development).map_err(|e| format!("load: {e:?}"))?;
    let ctx = NativeContext::create(lib, config()).map_err(|e| format!("ctx_create: {e:?}"))?;
    // discovery opens and closes the device itself, so it runs before `open_device`
    let seen = kat::observe(&ctx, device)?;
    if let Err(why) = delegation.binds(&seen) {
        return not_available(device, &why);
    }
    let dev = ctx
        .open_device(device)
        .map_err(|e| format!("open_device {device}: {e:?}"))?;

    let mut late = 0u32;
    // `--only KIND:I` (a child of the vector phase below): run that one vector on this process's context and report
    // it with its context's quarantine
    if let Some(only) = opt(&args, "--only") {
        let (kind, i) = only.split_once(':').ok_or("--only KIND:I")?;
        let i: usize = i.parse()?;
        let (k, v) = plan.get(i).ok_or("--only: no such vector")?;
        if *k != kind {
            return Err(format!("--only {only}: vector {i} is {k}, not {kind}").into());
        }
        let one = match *k {
            "lz4" => kat::run_lz4(&dev, std::slice::from_ref(v), rounds, &mut late)?,
            _ => kat::run_deflate(&dev, std::slice::from_ref(v), rounds, &mut late)?,
        };
        let mut out = std::io::stdout().lock();
        for o in &one {
            writeln!(out, "{}", serde_json::to_string(o)?)?;
        }
        let q = ctx.quarantined_bytes();
        writeln!(
            out,
            "{}",
            serde_json::json!({"kind": "vector-child", "quarantined_bytes": q, "late_completions": late})
        )?;
        return Ok(std::process::ExitCode::SUCCESS);
    }

    let mut all = Vec::new();
    let mut skipped = Vec::new();
    let pool_out =
        pool_spec.map(|(total, region)| pool::run_pool(&dev, total, region, &pool::read_budget));
    if let Some(p) = &pool_out {
        writeln!(std::io::stdout().lock(), "{}", serde_json::to_string(p)?)?;
    }
    if let Some((cases, skip)) = &ec {
        all.extend(kat::run_ec(
            &dev,
            cases,
            seen.ec_granularity,
            rounds,
            &mut late,
        )?);
        skipped.clone_from(skip);
    }
    let quarantined = ctx.quarantined_bytes();
    {
        // the EC outcomes are on stdout before any vector runs
        let mut out = std::io::stdout().lock();
        for o in &all {
            writeln!(out, "{}", serde_json::to_string(o)?)?;
        }
    }
    drop(dev);
    drop(ctx);
    // every vector in a child process of its own: a device error latches and quarantines only that child's context
    let exe = std::env::current_exe()?;
    let (mut pos_quarantined, mut negative_quarantined, mut children) = (0u64, 0u64, 0u32);
    for (i, (kind, v)) in plan.iter().enumerate() {
        children += 1;
        let run = std::process::Command::new(&exe)
            .args(&args[1..])
            .arg("--only")
            .arg(format!("{kind}:{i}"))
            .stdin(std::process::Stdio::null())
            .output();
        let o = match run {
            Err(x) => kat::unrun(kind, &v.name, &format!("child: {x}")),
            Ok(run) => {
                let mut got = None;
                for line in String::from_utf8_lossy(&run.stdout).lines() {
                    let Ok(j) = serde_json::from_str::<serde_json::Value>(line) else {
                        continue;
                    };
                    if j["kind"] == "vector-child" {
                        let q = j["quarantined_bytes"].as_u64().unwrap_or(0);
                        if v.negative {
                            negative_quarantined += q;
                        } else {
                            pos_quarantined += q;
                        }
                        late += j["late_completions"].as_u64().unwrap_or(0) as u32;
                    } else if j["case"] == v.name.as_str() {
                        got = Some(child_outcome(kind, &v.name, &j));
                    }
                }
                got.unwrap_or_else(|| {
                    kat::unrun(
                        kind,
                        &v.name,
                        &format!("child {}: {}", run.status, tail(&run.stderr)),
                    )
                })
            }
        };
        writeln!(std::io::stdout().lock(), "{}", serde_json::to_string(&o)?)?;
        all.push(o);
    }
    let score = kat::score(&all, quarantined);
    let accepted = |kind: &str| -> std::collections::BTreeSet<String> {
        all.iter()
            .filter(|o| o.kind == kind && o.class == kat::EQUAL && !kat::is_negative(o))
            .filter_map(|o| o.case.split('/').next().map(str::to_owned))
            .collect()
    };
    let counts = |kind: &str| {
        serde_json::json!({
            "positive": kat::class_counts(&all, kind, false),
            "negative": kat::class_counts(&all, kind, true),
        })
    };
    let summary = serde_json::json!({
        "kind": "summary",
        "device": device,
        "pci_bdf": seen.pci_bdf,
        "simulated": seen.simulated,
        "delegation_record": delegation.record,
        "poisoned_destinations": true,
        "ec_outcomes": all.iter().filter(|o| !kat::is_decompress(o)).count(),
        "ec_failed": score.ec_failed,
        "ec_block_size_multiple": seen.ec_granularity,
        "ec_skipped": skipped.iter().map(|(n, w)| format!("{n}: {w}")).collect::<Vec<_>>(),
        "ec_classes": {
            "encode": kat::class_counts(&all, "ec-encode", false),
            "recover": kat::class_counts(&all, "ec-recover", false),
        },
        "lz4_form_filter": lz4_form,
        "lz4_outcomes": all.iter().filter(|o| o.kind == "lz4").count(),
        "lz4_wrong_output": score.lz4_wrong_output,
        "lz4_forms_equal": accepted("lz4"),
        "lz4_classes": counts("lz4"),
        "deflate_outcomes": all.iter().filter(|o| o.kind == "deflate").count(),
        "deflate_wrong_output": score.deflate_wrong_output,
        "deflate_levels_equal": accepted("deflate"),
        "deflate_classes": counts("deflate"),
        "no_data": score.no_data,
        "late_completions": late,
        "quarantined_bytes": quarantined,
        "vector_children": children,
        "positive_child_quarantined_bytes": pos_quarantined,
        "negative_quarantined_bytes": negative_quarantined,
    });
    writeln!(std::io::stdout().lock(), "{summary}")?;
    // the pool line: a registration refused after the budget admitted it is a failure; an unreadable budget NO DATA
    let exit = match &pool_out {
        Some(p) if p.failed => 1,
        Some(p) if p.no_data && score.exit == 0 => 2,
        _ => score.exit,
    };
    Ok(std::process::ExitCode::from(exit))
}
