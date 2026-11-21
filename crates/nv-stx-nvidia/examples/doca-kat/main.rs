//! DOCA known-answer probe (WP-M0-09 task 2, MASTER_PLAN S0.9; SEAM-10 §9 M0): test tooling, not a product binary.
//!
//! Usage: doca-kat SHIM.so VENDOR_PINS.toml --device NAME --delegation FILE [--ec CP012.txt] [--lz4 CP010.txt]
//!                [--deflate deflate-vectors.v1.txt] [--rounds N]
//!
//! Prints one JSON line per KAT outcome (`kat::Outcome`) and a final `{"kind":"summary",...}` line on stdout. The
//! delegation gate runs in two halves, and nothing is opened unless both pass (exit 3): `kat::Delegation::admits`
//! before the shim is loaded (the record names `--device` and a `fn/<bdf>` function), then `binds` after discovery
//! (the device's PCI address is that BDF). The null backend (`nvstx_null0`) is the off-card positive control:
//! `simulated` comes from the runtime's engine support states (SEAM-10 INV-FFI-28), never from the device name.
//! Exit 0 when every EC case encodes and recovers to its known answer and every accepted, non-negative LZ4 or DEFLATE
//! vector matches; 1 on a failure or quarantined memory; 2 (NO DATA) when there is no failure but a task never completed
//! within the poll bound. A refused LZ4 form is recorded, not a failure (OD-FFI-15 is the question); a negative that
//! decodes to the plaintext is a failure. Each completion is matched to its task by correlation; one for an earlier,
//! timed-out task is counted in `late_completions`, never credited to the next.
//!
//! Order (row 50s09, 21 Nov 2026): EC, then every positive LZ4 and DEFLATE vector on the run's context (printed at
//! once), then each negative in a child process of its own (`kat::decompress_plan`; the child is this binary with
//! `--only-negative KIND:I`). A negative may complete `DeviceError`; the `Latch` fail-stop policy then refuses
//! everything else on that context, the quarantined context is never destroyed, and the shim allows one context per
//! process. The quarantine a negative causes in its child is reported as `negative_quarantined_bytes` and does not
//! fail the run.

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

/// A negative's outcome line from its child process (`--only-negative`), as the parent scores it.
fn child_outcome(kind: &'static str, case: &str, j: &serde_json::Value) -> kat::Outcome {
    kat::Outcome {
        kind,
        case: case.to_owned(),
        accepted: j["accepted"].as_bool().unwrap_or(false),
        matches: j["matches"].as_bool().unwrap_or(false),
        status: j["status"].as_str().map(str::to_owned),
        quiesced: j["quiesced"].as_bool(),
        no_data: j["no_data"].as_bool().unwrap_or(true),
        got_hex: None,
    }
}

fn main() -> Result<std::process::ExitCode, Box<dyn Error>> {
    let args: Vec<String> = std::env::args().collect();
    let usage = "usage: doca-kat SHIM.so VENDOR_PINS.toml --device NAME --delegation FILE [--ec FILE] [--lz4 FILE] [--deflate FILE] [--rounds N]";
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
    let lz4 = match opt(&args, "--lz4") {
        Some(p) => Some(kat::lz4_vectors(&std::fs::read_to_string(p)?)?),
        None => None,
    };
    let deflate = match opt(&args, "--deflate") {
        Some(p) => Some(kat::deflate_vectors(&std::fs::read_to_string(p)?)?),
        None => None,
    };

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

    let mut all = Vec::new();
    let mut skipped = Vec::new();
    let mut late = 0u32;
    let child = opt(&args, "--only-negative").is_some();
    let pool_out = pool_spec
        .filter(|_| !child)
        .map(|(total, region)| pool::run_pool(&dev, total, region, &pool::read_budget));
    if let Some(p) = &pool_out {
        writeln!(std::io::stdout().lock(), "{}", serde_json::to_string(p)?)?;
    }
    if let Some((cases, skip)) = ec.as_ref().filter(|_| !child) {
        all.extend(kat::run_ec(
            &dev,
            cases,
            seen.ec_granularity,
            rounds,
            &mut late,
        )?);
        skipped.clone_from(skip);
    }
    let (lz4_pos, lz4_neg) = lz4.as_deref().map(kat::decompress_plan).unwrap_or_default();
    let (deflate_pos, deflate_neg) = deflate
        .as_deref()
        .map(kat::decompress_plan)
        .unwrap_or_default();
    // `--only-negative KIND:I` (the child of the negative phase below): run that one negative on this process's
    // context and report it with its context's quarantine
    if let Some(only) = opt(&args, "--only-negative") {
        let (kind, i) = only.split_once(':').ok_or("--only-negative KIND:I")?;
        let i: usize = i.parse()?;
        let one = match kind {
            "lz4" => kat::run_lz4(&dev, &lz4_neg[i..=i], rounds, &mut late)?,
            "deflate" => kat::run_deflate(&dev, &deflate_neg[i..=i], rounds, &mut late)?,
            _ => return Err("--only-negative KIND is lz4 or deflate".into()),
        };
        let mut out = std::io::stdout().lock();
        for o in &one {
            writeln!(out, "{}", serde_json::to_string(o)?)?;
        }
        let q = ctx.quarantined_bytes();
        writeln!(
            out,
            "{}",
            serde_json::json!({"kind": "negative-child", "quarantined_bytes": q})
        )?;
        return Ok(std::process::ExitCode::SUCCESS);
    }
    all.extend(kat::run_lz4(&dev, &lz4_pos, rounds, &mut late)?);
    all.extend(kat::run_deflate(&dev, &deflate_pos, rounds, &mut late)?);
    let quarantined = ctx.quarantined_bytes();
    {
        // the positive outcomes (the EC parity among them) are on stdout before any negative runs
        let mut out = std::io::stdout().lock();
        for o in &all {
            writeln!(out, "{}", serde_json::to_string(o)?)?;
        }
    }
    let printed = all.len();
    drop(dev);
    drop(ctx);
    // each negative in a child process of its own: a negative's DeviceError latches and quarantines its context, a
    // quarantined context is never destroyed (its regions hold the device, the device the context), and the shim
    // allows one context per process
    let exe = std::env::current_exe()?;
    let mut negative_quarantined = 0u64;
    let mut negative_children = 0u32;
    for (kind, negatives) in [("lz4", &lz4_neg), ("deflate", &deflate_neg)] {
        for (i, v) in negatives.iter().enumerate() {
            negative_children += 1;
            let run = std::process::Command::new(&exe)
                .args(&args[1..])
                .arg("--only-negative")
                .arg(format!("{kind}:{i}"))
                .stdin(std::process::Stdio::null())
                .output();
            let run = match run {
                Ok(r) => r,
                Err(x) => {
                    all.push(kat::unrun(kind, &v.name, &format!("child: {x}")));
                    continue;
                }
            };
            let mut got = None;
            for line in String::from_utf8_lossy(&run.stdout).lines() {
                let Ok(j) = serde_json::from_str::<serde_json::Value>(line) else {
                    continue;
                };
                if j["kind"] == "negative-child" {
                    negative_quarantined += j["quarantined_bytes"].as_u64().unwrap_or(0);
                } else if j["case"] == v.name.as_str() {
                    got = Some(child_outcome(kind, &v.name, &j));
                }
            }
            all.push(got.unwrap_or_else(|| {
                let err = String::from_utf8_lossy(&run.stderr);
                let tail: String = err
                    .chars()
                    .rev()
                    .take(300)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect();
                kat::unrun(
                    kind,
                    &v.name,
                    &format!("child {}: {}", run.status, tail.trim()),
                )
            }));
        }
    }
    let out = std::io::stdout();
    let mut out = out.lock();
    for o in &all[printed..] {
        writeln!(out, "{}", serde_json::to_string(o)?)?;
    }
    let score = kat::score(&all, quarantined);
    let accepted = |kind: &str| -> std::collections::BTreeSet<String> {
        all.iter()
            .filter(|o| o.kind == kind && o.accepted && o.matches && !kat::is_negative(o))
            .filter_map(|o| o.case.split('/').next().map(str::to_owned))
            .collect()
    };
    let summary = serde_json::json!({
        "kind": "summary",
        "device": device,
        "pci_bdf": seen.pci_bdf,
        "simulated": seen.simulated,
        "delegation_record": delegation.record,
        "ec_outcomes": all.iter().filter(|o| !kat::is_decompress(o)).count(),
        "ec_failed": score.ec_failed,
        "ec_block_size_multiple": seen.ec_granularity,
        "ec_skipped": skipped.iter().map(|(n, w)| format!("{n}: {w}")).collect::<Vec<_>>(),
        "lz4_outcomes": all.iter().filter(|o| o.kind == "lz4").count(),
        "lz4_wrong_output": score.lz4_wrong_output,
        "lz4_forms_accepted": accepted("lz4"),
        "deflate_outcomes": all.iter().filter(|o| o.kind == "deflate").count(),
        "deflate_wrong_output": score.deflate_wrong_output,
        "deflate_levels_accepted": accepted("deflate"),
        "no_data": score.no_data,
        "late_completions": late,
        "quarantined_bytes": quarantined,
        "negative_children": negative_children,
        "negative_quarantined_bytes": negative_quarantined,
    });
    writeln!(out, "{summary}")?;
    // the pool line: a registration refused after the budget admitted it is a failure; an unreadable budget NO DATA
    let exit = match &pool_out {
        Some(p) if p.failed => 1,
        Some(p) if p.no_data && score.exit == 0 => 2,
        _ => score.exit,
    };
    Ok(std::process::ExitCode::from(exit))
}
