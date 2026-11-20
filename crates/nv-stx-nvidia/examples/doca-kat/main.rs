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
    let lib =
        ShimLibrary::load(&artifact, NodeMode::Development).map_err(|e| format!("load: {e:?}"))?;
    let ctx = NativeContext::create(
        lib,
        ContextConfig {
            development_mode: true,
            on_fail_stop: nv_stx_nvidia::FailStopPolicy::Latch, // a harness observes the latch
            ..ContextConfig::default()
        },
    )
    .map_err(|e| format!("ctx_create: {e:?}"))?;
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
    if let Some(v) = &lz4 {
        all.extend(kat::run_lz4(&dev, v, rounds, &mut late)?);
    }
    if let Some(v) = &deflate {
        all.extend(kat::run_deflate(&dev, v, rounds, &mut late)?);
    }
    let out = std::io::stdout();
    let mut out = out.lock();
    for o in &all {
        writeln!(out, "{}", serde_json::to_string(o)?)?;
    }
    let score = kat::score(&all, ctx.quarantined_bytes());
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
        "quarantined_bytes": ctx.quarantined_bytes(),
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
