//! CT-EXT-46 off card (S0.15 PR-3 and PR-4; WP-M0-15 F46 / task 5; SEAM-16 0.20 §3.19.3-§3.19.4): per-batch dispatch
//! of a trusted provider called statically against the same provider loaded as a cdylib by the provisional
//! `CAbiModule`, through the copying `run_batch` (phase A) and the lending `run_batch_lent` (phase B, D36). Test
//! tooling, never packaged. Its numbers are **builder evidence, never card evidence**: CT-EXT-46 stays a real-card CT,
//! and OD-EXT-03 (static or cdylib) stays open; this feeds it without settling it.
//!
//! - `provider_dispatch run [--max-batches N] [--providers null,aes,lz4] [--rev REV] [--out-dir DIR]
//!   [--fixtures-sha256 FILE] [--evidence builder|generic-host]`: prints a JSON summary on stdout. With `--out-dir`,
//!   it also writes the raw per-batch nanoseconds to `<provider>-<window>-<batch>-<arm>.csv`; without it, no file is
//!   written.
//!   - `--fixtures-sha256` (S0.8, OD-EXT-03's run on the generic profile's EC2 hardware): a run from staged binaries,
//!     with no build tree beside them. A fixture is admitted only if its sha256 equals its line in FILE (`sha256sum`
//!     format, written where it was built) instead of the dep-info rule; a missing line or a mismatch is NO DATA.
//!   - `--evidence generic-host` labels the summary generic-host evidence (SEAM-16 §3.32), never card evidence.
//!   - `cpu_pinning` reports the process's own affinity (`Cpus_allowed_list`), so a `taskset` run shows its CPU.
//! - `provider_dispatch selftest`: checks the statistics functions against known values; exits non-zero on a
//!   mismatch.
//!
//! **Cells.** One per (provider ∈ {null, aes, lz4}) × (window ∈ {4 KiB, 64 KiB, 1 MiB}) × (batch ∈ {1, 16, 256}).
//! - The providers are `support/providers.rs`. null is the dispatch probe; aes is CP-011's AES-256-GCM seal; lz4 is
//!   CP-010's LZ4 block encode.
//! - A cell whose buffers the free memory cannot hold is "not run", with the reason, never 0.
//! - A 10 % warm-up is discarded in each phase.
//! - **Phase A** interleaves its arms batch by batch, so builder drift lands on every arm alike.
//! - **Phase B** runs after it: `static_b` and `lent` strictly alternate on the lending arm's own buffers (the same bytes
//!   at the same addresses, nothing in between), so each arm always follows the other and both see the same cache
//!   state. Lent interleaved with phase A's arms on separate buffers, or phase A's static run on warm lent buffers,
//!   biased 16 MiB batches by about 19 % and 32 % in opposite directions.
//!
//! **Arms, phase A** (#574's, unchanged).
//! - `static`: `<P as CAbiProvider>::submit` on the caller's slices, the same provider code with no C ABI between.
//! - `copy`: the staging around the call (inputs copied into fresh buffers, zeroed outputs allocated and first-touched,
//!   outputs copied back, both sets freed), so the copy time is reported apart from the call time. Since SEAM-16 0.20
//!   the copying `run_batch` is a wrapper over the lending path that stages into `Box<[u8]>`s and reuses the module's
//!   descriptor arrays; the arm models the same per-buffer allocations and copies.
//! - `cdylib`: `CAbiModule::run_batch` on the fixture library (hash, dlopen, table, submit, poll).
//! - `cdylib_spin`: the built-in falsification arm, only at null / 4 KiB / batch 1. It is the cdylib arm plus a 1 µs
//!   busy-wait, which must show as +1 µs ± 20 % at p50.
//!
//! **Arms, phase B** (the lending loader, D36).
//! - `static_b`: the static call on the lending arm's buffers.
//! - `lent`: `CAbiModule::run_batch_lent`, the batch moved in and back each call, with no staging.
//! - `lent_spin`: the falsification arm on the lending path (null / 4 KiB / batch 1, +1 µs ± 20 % at p50).
//!
//! **Reported** per cell: each arm's percentiles with 95 % bootstrap CIs, and derived statistics with bootstrap CIs of
//! the statistic itself:
//! - `call_overhead = p50(cdylib) − p50(static) − p50(copy)`;
//! - `ratio = (p50(cdylib) − p50(static)) / p50(static)`, the M7 / SEAM-16 §3.19.3 quantity, whose 2 % threshold is
//!   at 1 MiB records;
//! - `ratio_call_only = call_overhead / p50(static)`, the same without the prototype's staging copies;
//! - `lent_overhead = p50(lent) − p50(static_b)`;
//! - `ratio_lent_vs_static = lent_overhead / p50(static_b)`, beside the 2 % threshold.
//!
//! aes and lz4 also report MB/s.
//!
//! **Correctness, against an independent oracle, before and after timing.**
//! - aes: every output window is opened with aws-lc-rs directly, using a nonce this harness computes itself.
//! - lz4: every window round-trips through CP-010's decoder.
//! - null: `out_len` 0 and untouched outputs.
//! - In every case the static outputs and the module's outputs must be byte-identical.
//! - Each check is two module calls: the copying `run_batch` at `op_id` and the lending `run_batch_lent` at
//!   `op_id + 1`, each beside a static call at the same op_id.
//! - The module's `op_id` is its own counter, so the check before timing is a fresh module's first two calls (op_id 1
//!   and 2), and the check after timing starts at 1 + the number of calls it served.
//!
//! **Harness health.** `performance_outcome` is `NoData`, and no number is a measurement, on any of:
//! - a debug build;
//! - a failed statistics self-test before or after the run;
//! - an undetected spin, on either path;
//! - a missing fixture, or one older than a source in its dep-info;
//! - a load failure, a fail-stop or a provider error;
//! - a correctness mismatch.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // test tooling reports on stdout and stderr (SEAM-01 §3.11)

#[path = "support/providers.rs"]
mod providers;
#[path = "support/stats.rs"]
mod stats;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::File;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::digest::{SHA256, digest};
use nv_stx_cp_010_compression::{Lz4Form, SoftwareCodec};
use nv_stx_cp_011_crypto_at_rest::TAG_LEN;
use nv_stx_extension::providers::cabi::{CAbiModule, LentBatch};
use nv_stx_provider_abi::{CAbiProvider, Submitted};
use providers::{AAD, KEY, LZ4_PREFIX, out_window};
use stats::{Arm, nanos};

const WINDOWS: [usize; 3] = [4 << 10, 64 << 10, 1 << 20];
const BATCHES: [usize; 3] = [1, 16, 256];
/// About this many bytes per arm per cell, between `MIN_BATCHES` and `--max-batches` batches.
const BYTES_PER_ARM: usize = 64 << 20;
const MIN_BATCHES: usize = 50;
const SPIN: Duration = Duration::from_micros(1);
const SEED: u64 = 0x5EED_0046;
const BATCH_TIMEOUT: Duration = Duration::from_secs(30);
/// SEAM-16 §3.19.3 / OD-EXT-03: the cdylib overhead threshold at 1 MiB records, in percent.
const THRESHOLD_PCT: f64 = 2.0;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("run") => match Options::parse(&args[1..]) {
            Ok(o) => run(&o),
            Err(e) => usage(&e),
        },
        Some("selftest") => stats::selftest(),
        _ => usage("missing subcommand"),
    }
}

fn usage(e: &str) -> ExitCode {
    eprintln!(
        "provider_dispatch: {e}\nusage: provider_dispatch run [--max-batches N] [--providers null,aes,lz4] \
         [--rev REV] [--out-dir DIR] [--fixtures-sha256 FILE] [--evidence builder|generic-host] | selftest"
    );
    ExitCode::from(2)
}

struct Options {
    max_batches: usize,
    providers: Vec<String>,
    rev: String,
    out_dir: Option<PathBuf>,
    /// S0.8: the staged fixtures' sha256 lines (`<hex>  lib<name>.so`), in place of the dep-info rule.
    fixtures_sha256: Option<PathBuf>,
    /// S0.8: the summary's evidence label; `generic-host` for a run on the generic profile's EC2 hardware.
    generic_host: bool,
}

impl Options {
    fn parse(a: &[String]) -> Result<Options, String> {
        let mut o = Options {
            max_batches: 2_000,
            providers: vec!["null".into(), "aes".into(), "lz4".into()],
            rev: "unknown".into(),
            out_dir: None,
            fixtures_sha256: None,
            generic_host: false,
        };
        let mut it = a.iter();
        while let Some(flag) = it.next() {
            let v = it.next().ok_or(format!("{flag} needs a value"))?;
            match flag.as_str() {
                "--max-batches" => o.max_batches = v.parse().map_err(|_| format!("bad {flag}"))?,
                "--providers" => o.providers = v.split(',').map(str::to_owned).collect(),
                "--rev" => o.rev = v.clone(),
                "--out-dir" => o.out_dir = Some(PathBuf::from(v)),
                "--fixtures-sha256" => o.fixtures_sha256 = Some(PathBuf::from(v)),
                "--evidence" => {
                    o.generic_host = match v.as_str() {
                        "builder" => false,
                        "generic-host" => true,
                        _ => return Err(format!("bad {flag}: builder or generic-host")),
                    }
                }
                _ => return Err(format!("unknown option {flag}")),
            }
        }
        if o.max_batches < MIN_BATCHES {
            return Err(format!("need --max-batches >= {MIN_BATCHES}"));
        }
        if let Some(p) = o
            .providers
            .iter()
            .find(|p| !["null", "aes", "lz4"].contains(&p.as_str()))
        {
            return Err(format!("unknown provider {p}"));
        }
        if o.rev.contains('"') || o.rev.contains('\\') {
            return Err("--rev must not contain a quote or a backslash".into());
        }
        Ok(o)
    }
}

/// `<target>/<profile>/examples/lib<name>.so` beside this binary, checked against cargo's dep-info: the library must
/// not be older than any source it was built from (the rule of `nv-stx-extension`'s `ct_ext_93_cabi_module.rs`). An
/// `Err` is NO DATA.
fn fixture(name: &str, sums: Option<&Path>) -> Result<PathBuf, String> {
    let me = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let dir = me.parent().ok_or("current_exe has no parent")?;
    let so = dir.join(format!("lib{name}.so"));
    if !so.is_file() {
        return Err(format!(
            "{} is missing; build with `cargo build --release -p nv-stx-scenarios --examples`",
            so.display()
        ));
    }
    if let Some(sums) = sums {
        let text = std::fs::read_to_string(sums).map_err(|e| format!("{}: {e}", sums.display()))?;
        let bytes = std::fs::read(&so).map_err(|e| format!("{}: {e}", so.display()))?;
        staged_matches(
            &text,
            &format!("lib{name}.so"),
            &hex(digest(&SHA256, &bytes).as_ref()),
        )?;
        return Ok(so);
    }
    let dep_info = [
        dir.join(format!("lib{name}.d")),
        dir.join(format!("{name}.d")),
    ]
    .into_iter()
    .find(|p| p.is_file())
    .ok_or(format!("no cargo dep-info beside {}", so.display()))?;
    let text =
        std::fs::read_to_string(&dep_info).map_err(|e| format!("{}: {e}", dep_info.display()))?;
    let joined = text.replace("\\\n", " ");
    let rule = joined
        .lines()
        .find(|l| !l.trim().is_empty())
        .ok_or("empty dep-info")?;
    let (_, deps) = rule.split_once(": ").ok_or("dep-info has no rule")?;
    let mtime = |p: &Path| {
        std::fs::metadata(p)
            .and_then(|m| m.modified())
            .map_err(|e| format!("{}: {e}", p.display()))
    };
    let built = mtime(&so)?;
    let mut listed = 0;
    for src in deps.split_whitespace().filter(|s| s.ends_with(".rs")) {
        if mtime(Path::new(src))? > built {
            return Err(format!(
                "{} is older than {src}; rebuild the examples",
                so.display()
            ));
        }
        listed += 1;
    }
    if listed < 2 {
        return Err(format!("the dep-info of {name} lists {listed} sources"));
    }
    Ok(so)
}

/// Loads a fixture the way a host admits one: the digest is the file's own sha256. Returns the module and that
/// digest in hex.
fn load(name: &str, family: &str, sums: Option<&Path>) -> Result<(CAbiModule, String), String> {
    let so = fixture(name, sums)?;
    let bytes = std::fs::read(&so).map_err(|e| format!("{}: {e}", so.display()))?;
    let d = digest(&SHA256, &bytes);
    let mut admitted = [0u8; 32];
    admitted.copy_from_slice(d.as_ref());
    let file = File::open(&so).map_err(|e| format!("{}: {e}", so.display()))?;
    let module =
        CAbiModule::load(&file, &admitted, family, &[]).map_err(|e| format!("load {name}: {e}"))?;
    Ok((module, hex(&admitted)))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// S0.8: `Ok` only if `text` (`sha256sum` output) has exactly one line for `file` and its digest is `sha` (lower-case
/// hex). A missing line, a repeated one or another digest is NO DATA: the staged library is not the one built.
fn staged_matches(text: &str, file: &str, sha: &str) -> Result<(), String> {
    let listed: Vec<&str> = text
        .lines()
        .filter_map(|l| {
            let (d, f) = l.split_once(char::is_whitespace)?;
            (f.trim_start().trim_start_matches('*') == file).then_some(d)
        })
        .collect();
    match listed.as_slice() {
        [d] if d.eq_ignore_ascii_case(sha) => Ok(()),
        [d] => Err(format!("{file}: sha256 {sha}, the staged list says {d}")),
        [] => Err(format!("{file}: no line in the staged sha256 list")),
        _ => Err(format!(
            "{file}: {} lines in the staged sha256 list",
            listed.len()
        )),
    }
}

/// S0.8: the process's CPU affinity as the kernel reports it (`Cpus_allowed_list` in `/proc/self/status`), so a
/// `taskset -c N` run records N; "unknown" if the line cannot be read.
fn cpu_pinning() -> String {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| allowed_list(&s))
        .unwrap_or_else(|| "unknown".into())
}

fn allowed_list(status: &str) -> Option<String> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Cpus_allowed_list:"))
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty() && !v.contains('"') && !v.contains('\\'))
}

/// provider_cost's compressible corpus (D36): words of the object model, chosen by a seeded xorshift.
fn compressible(len: usize, seed: u64) -> Vec<u8> {
    let words: [&[u8]; 8] = [
        b"bucket ",
        b"object ",
        b"manifest ",
        b"replica ",
        b"stripe ",
        b"tenant ",
        b"namespace ",
        b"record ",
    ];
    let mut rng = stats::XorShift::new(seed | 1);
    let mut out = Vec::with_capacity(len + 16);
    while out.len() < len {
        out.extend_from_slice(words[(rng.next() >> 32) as usize % 8]);
    }
    out.truncate(len);
    out
}

/// The oracle: whether `outs` (with `out_len`) is what the provider must produce for `inputs` at `op_id`, checked
/// by code that is not the provider's: aws-lc-rs's own AEAD open with a nonce built here, CP-010's decoder, zeros.
fn verify<O: AsRef<[u8]>>(
    prov: &str,
    op_id: u64,
    inputs: &[Vec<u8>],
    outs: &[O],
    out_len: u32,
) -> Result<(), String> {
    let mut expected_len = 0usize;
    for (i, (input, out)) in inputs.iter().zip(outs).enumerate() {
        let out = out.as_ref();
        let n = input.len();
        match prov {
            "null" => {
                if out.iter().any(|b| *b != 0) {
                    return Err(format!("null: output window {i} was written"));
                }
            }
            "aes" => {
                // the nonce layout, built here and not by provider code: op_id BE, then the window index BE
                let mut nonce = [0u8; 12];
                nonce[..8].copy_from_slice(&op_id.to_be_bytes());
                let idx = u32::try_from(i).map_err(|_| "window index over u32")?;
                nonce[8..].copy_from_slice(&idx.to_be_bytes());
                let key = UnboundKey::new(&AES_256_GCM, &KEY).map_err(|_| "aes: key")?;
                let key = LessSafeKey::new(key);
                let mut buf = out[..n].to_vec();
                let tag = &out[n..n + TAG_LEN];
                key.open_in_place_separate_tag(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(AAD),
                    tag,
                    &mut buf,
                )
                .map_err(|_| format!("aes: window {i} does not authenticate at op_id {op_id}"))?;
                if buf != *input {
                    return Err(format!("aes: window {i} opens to other bytes"));
                }
                expected_len += n + TAG_LEN;
            }
            _ => {
                let mut p = [0u8; LZ4_PREFIX];
                p.copy_from_slice(&out[..LZ4_PREFIX]);
                let len = u32::from_le_bytes(p) as usize;
                let body = &out[LZ4_PREFIX..];
                if len == 0 {
                    if body[..n] != input[..] {
                        return Err(format!("lz4: raw window {i} differs from its input"));
                    }
                    expected_len += LZ4_PREFIX + n;
                } else {
                    if len > body.len() {
                        return Err(format!("lz4: window {i} claims {len} bytes"));
                    }
                    let mut buf = vec![0u8; n];
                    SoftwareCodec
                        .decode_into(Lz4Form::Block, &body[..len], &mut buf)
                        .map_err(|e| format!("lz4: window {i} does not decode: {e:?}"))?;
                    if buf != *input {
                        return Err(format!("lz4: window {i} decodes to other bytes"));
                    }
                    expected_len += LZ4_PREFIX + len;
                }
            }
        }
    }
    if out_len as usize != expected_len {
        return Err(format!(
            "{prov}: out_len {out_len}, expected {expected_len}"
        ));
    }
    Ok(())
}

fn zero(outs: &mut [Vec<u8>]) {
    for o in outs {
        o.fill(0);
    }
}

fn static_batch<P: CAbiProvider>(
    p: &P,
    op_id: u64,
    inputs: &[Vec<u8>],
    outs: &mut [Vec<u8>],
) -> Result<u32, String> {
    let ins: Vec<&[u8]> = inputs.iter().map(Vec::as_slice).collect();
    let mut os: Vec<&mut [u8]> = outs.iter_mut().map(Vec::as_mut_slice).collect();
    match p.submit(op_id, &ins, &mut os) {
        Ok(Submitted::Completed { status: 0, out_len }) => Ok(out_len),
        other => Err(format!("static submit: {other:?}")),
    }
}

fn cdylib_batch(
    m: &mut CAbiModule,
    inputs: &[Vec<u8>],
    outs: &mut [Vec<u8>],
) -> Result<u32, String> {
    let ins: Vec<&[u8]> = inputs.iter().map(Vec::as_slice).collect();
    let mut os: Vec<&mut [u8]> = outs.iter_mut().map(Vec::as_mut_slice).collect();
    m.run_batch(&ins, &mut os, BATCH_TIMEOUT)
        .map_err(|e| format!("run_batch: {e}"))
}

/// The correctness gate, two module calls: the copying cdylib path at `op_id` and the lending path at `op_id + 1`, each
/// beside the static arm at the same op_id, each through the oracle, and byte-identical to the static outputs.
#[allow(clippy::too_many_arguments)] // one gate over the cell's three output sets
fn check<P: CAbiProvider>(
    prov: &str,
    p: &P,
    m: &mut CAbiModule,
    op_id: u64,
    inputs: &[Vec<u8>],
    outs_s: &mut [Vec<u8>],
    outs_c: &mut [Vec<u8>],
    lent: &mut Option<LentBatch>,
) -> Result<(), String> {
    zero(outs_s);
    zero(outs_c);
    let ls = static_batch(p, op_id, inputs, outs_s)?;
    let lc = cdylib_batch(m, inputs, outs_c)?;
    verify(prov, op_id, inputs, outs_s, ls).map_err(|e| format!("static arm: {e}"))?;
    verify(prov, op_id, inputs, outs_c, lc).map_err(|e| format!("cdylib arm: {e}"))?;
    if ls != lc || outs_s != outs_c {
        return Err(format!("{prov}: the static and cdylib outputs differ"));
    }
    let mut b = lent.take().ok_or("lent batch lost")?;
    for o in &mut b.outputs {
        o.fill(0);
    }
    zero(outs_s);
    let ls = static_batch(p, op_id + 1, inputs, outs_s)?;
    let (b, ll) = m
        .run_batch_lent(b, BATCH_TIMEOUT)
        .map_err(|e| format!("run_batch_lent: {e:?}"))?;
    verify(prov, op_id + 1, inputs, &b.outputs, ll).map_err(|e| format!("lent arm: {e}"))?;
    let same = b.outputs.iter().zip(outs_s.iter()).all(|(l, s)| **l == **s);
    if ls != ll || !same {
        return Err(format!("{prov}: the static and lent outputs differ"));
    }
    *lent = Some(b);
    Ok(())
}

fn mem_available() -> Option<usize> {
    let m = std::fs::read_to_string("/proc/meminfo").ok()?;
    let kb: usize = m
        .lines()
        .find_map(|l| l.strip_prefix("MemAvailable:"))?
        .trim()
        .trim_end_matches("kB")
        .trim()
        .parse()
        .ok()?;
    kb.checked_mul(1024)
}

struct Cell {
    json: String,
    issues: Vec<String>,
    /// p50 of (cdylib + spin, cdylib, lent + spin, lent) at null / 4 KiB / 1.
    spin: Option<(f64, f64, f64, f64)>,
}

#[allow(clippy::too_many_lines)] // one cell's whole protocol, kept in order so it reads top to bottom
fn cell<P: CAbiProvider>(
    prov: &str,
    window: usize,
    batch: usize,
    o: &Options,
    clock: f64,
    shas: &mut BTreeMap<String, String>,
) -> Cell {
    let head = format!("\"provider\":\"{prov}\",\"window\":{window},\"batch\":{batch}");
    let bytes = window * batch;
    let out_w = out_window(prov, window);
    // inputs, two output sets, run_batch's staged copies and the copy arm's: about 5x the batch, plus a margin
    let need = bytes * 3 + out_w * batch * 3 + (64 << 20);
    if let Some(avail) = mem_available()
        && avail < need
    {
        return Cell {
            json: format!(
                "{{{head},\"not_run\":\"needs about {need} bytes, MemAvailable {avail}\"}}"
            ),
            issues: Vec::new(),
            spin: None,
        };
    }
    let fail = |issues: Vec<String>| Cell {
        json: format!("{{{head},\"no_data\":{:?}}}", issues.join("; ")),
        issues,
        spin: None,
    };
    let fixture_name = format!("cabi_fixture_{prov}");
    // the admitted family is the provider's own: the loader refuses a table that declares another (SEAM-16 §3.19.4)
    let (mut module, sha) = match load(&fixture_name, P::FAMILY, o.fixtures_sha256.as_deref()) {
        Ok(v) => v,
        Err(e) => return fail(vec![e]),
    };
    shas.insert(fixture_name, sha);
    let Ok(p) = P::init(&[]) else {
        return fail(vec![format!("{prov}: static init refused")]);
    };
    let inputs: Vec<Vec<u8>> = (0..batch)
        .map(|i| compressible(window, SEED.wrapping_add(i as u64)))
        .collect();
    let mut outs_s = vec![vec![0u8; out_w]; batch];
    let mut outs_c = vec![vec![0u8; out_w]; batch];
    // the lending arm's own buffers, allocated once before timing and moved in and out of every batch (D36)
    let mut lent = Some(LentBatch {
        inputs: inputs
            .iter()
            .map(|i| i.clone().into_boxed_slice())
            .collect(),
        outputs: (0..batch)
            .map(|_| vec![0u8; out_w].into_boxed_slice())
            .collect(),
    });

    // before timing: a fresh module's first calls have op_id 1 (copying) and 2 (lending)
    if let Err(e) = check(
        prov,
        &p,
        &mut module,
        1,
        &inputs,
        &mut outs_s,
        &mut outs_c,
        &mut lent,
    ) {
        return fail(vec![format!("correctness before timing: {e}")]);
    }
    let mut calls: u64 = 2;

    let n = (BYTES_PER_ARM / bytes.max(1)).clamp(MIN_BATCHES, o.max_batches);
    let warm = n / 10;
    let with_spin = prov == "null" && window == WINDOWS[0] && batch == 1;
    let (mut ts, mut tc, mut td, mut tp) = (
        Vec::with_capacity(n),
        Vec::with_capacity(n),
        Vec::with_capacity(n),
        Vec::new(),
    );
    let (mut tl, mut tq) = (Vec::with_capacity(n), Vec::new());
    let per = |t0: Instant| (nanos(t0.elapsed()) - clock).max(0.0);
    let mut issues = Vec::new();
    for k in 0..warm + n {
        let keep = k >= warm;
        // static
        let ins: Vec<&[u8]> = inputs.iter().map(Vec::as_slice).collect();
        let mut os: Vec<&mut [u8]> = outs_s.iter_mut().map(Vec::as_mut_slice).collect();
        let t0 = Instant::now();
        let r = p.submit(2 + k as u64, &ins, &mut os);
        let t = per(t0);
        if !matches!(r, Ok(Submitted::Completed { status: 0, .. })) {
            issues.push(format!("static submit during timing: {r:?}"));
            break;
        }
        black_box(&os);
        if keep {
            ts.push(t);
        }
        // copy: what run_batch does around the call, in its order: inputs copied into fresh staging, zeroed staged
        // outputs allocated, outputs copied back, and both staging sets freed before it returns (inside the timing)
        let t0 = Instant::now();
        let staged_in: Vec<Vec<u8>> = inputs.iter().map(|s| s.to_vec()).collect();
        let mut staged_out: Vec<Vec<u8>> = outs_c.iter().map(|s| vec![0u8; s.len()]).collect();
        black_box(&staged_in);
        // the provider writes the fresh staged outputs, so each page takes its first-touch fault there (a zeroed
        // allocation is mapped lazily); one write per 4 KiB page charges those faults to staging, not to dispatch
        for b in &mut staged_out {
            for i in (0..b.len()).step_by(4096) {
                b[i] = 1;
            }
            black_box(b.as_slice());
        }
        for (d, s) in outs_c.iter_mut().zip(&staged_out) {
            d.copy_from_slice(s);
        }
        drop(staged_in);
        drop(staged_out);
        let t = per(t0);
        if keep {
            tc.push(t);
        }
        // cdylib
        let ins: Vec<&[u8]> = inputs.iter().map(Vec::as_slice).collect();
        let mut os: Vec<&mut [u8]> = outs_c.iter_mut().map(Vec::as_mut_slice).collect();
        let t0 = Instant::now();
        let r = module.run_batch(&ins, &mut os, BATCH_TIMEOUT);
        let t = per(t0);
        calls += 1;
        if let Err(e) = r {
            issues.push(format!("run_batch during timing: {e}"));
            break;
        }
        if keep {
            td.push(t);
        }
        // the falsification arm: the cdylib call plus a 1 µs spin
        if with_spin {
            let t0 = Instant::now();
            let r = module.run_batch(&ins, &mut os, BATCH_TIMEOUT);
            stats::spin(SPIN);
            let t = per(t0);
            calls += 1;
            if let Err(e) = r {
                issues.push(format!("run_batch (spin arm) during timing: {e}"));
                break;
            }
            if keep {
                tp.push(t);
            }
        }
    }
    // Phase B, the lending comparison (SEAM-16 0.20, D36): static and lent strictly alternate on the lending arm's own
    // buffers, the same bytes at the same addresses, with nothing else in between, so each arm always follows the other
    // and both see the same cache state. Interleaving lent with the copying arms of phase A gave the two arms different
    // working sets or different predecessors, and a 16 MiB batch's cache residency then differed by tens of percent.
    let mut tsb = Vec::with_capacity(n);
    for k in 0..warm + n {
        if !issues.is_empty() {
            break;
        }
        let keep = k >= warm;
        // static, on the lent buffers
        let Some(lb) = lent.as_mut() else {
            issues.push("lent batch lost".into());
            break;
        };
        let ins: Vec<&[u8]> = lb.inputs.iter().map(|b| &b[..]).collect();
        let mut os: Vec<&mut [u8]> = lb.outputs.iter_mut().map(|b| &mut b[..]).collect();
        let t0 = Instant::now();
        let r = p.submit(1_000_000 + k as u64, &ins, &mut os);
        let t = per(t0);
        if !matches!(r, Ok(Submitted::Completed { status: 0, .. })) {
            issues.push(format!("static submit (phase B) during timing: {r:?}"));
            break;
        }
        black_box(&os);
        drop((ins, os));
        if keep {
            tsb.push(t);
        }
        // lent: the data-path dispatch, the caller's buffers lent in place, no staging
        let Some(b) = lent.take() else {
            issues.push("lent batch lost".into());
            break;
        };
        let t0 = Instant::now();
        let r = module.run_batch_lent(b, BATCH_TIMEOUT);
        let t = per(t0);
        calls += 1;
        match r {
            Ok((b, _)) => lent = Some(b),
            Err(e) => {
                issues.push(format!("run_batch_lent during timing: {:?}", e.error));
                break;
            }
        }
        if keep {
            tl.push(t);
        }
        // the falsification arm on the lending path: the lent call plus a 1 µs spin
        if with_spin {
            let Some(b) = lent.take() else {
                issues.push("lent batch lost".into());
                break;
            };
            let t0 = Instant::now();
            let r = module.run_batch_lent(b, BATCH_TIMEOUT);
            stats::spin(SPIN);
            let t = per(t0);
            calls += 1;
            match r {
                Ok((b, _)) => lent = Some(b),
                Err(e) => {
                    issues.push(format!(
                        "run_batch_lent (spin arm) during timing: {:?}",
                        e.error
                    ));
                    break;
                }
            }
            if keep {
                tq.push(t);
            }
        }
    }
    if module.is_fail_stopped() {
        issues.push("the module fail-stopped".into());
    }
    if issues.is_empty()
        && let Err(e) = check(
            prov,
            &p,
            &mut module,
            1 + calls,
            &inputs,
            &mut outs_s,
            &mut outs_c,
            &mut lent,
        )
    {
        issues.push(format!("correctness after timing: {e}"));
    }
    if !issues.is_empty() {
        return fail(issues);
    }

    let seed =
        SEED ^ ((window as u64) << 16) ^ (batch as u64) ^ (u64::from(prov.as_bytes()[0]) << 40);
    let (s, c, d) = (
        Arm::new(ts, seed),
        Arm::new(tc, seed ^ 1),
        Arm::new(td, seed ^ 2),
    );
    let der = stats::derived(
        &s.samples,
        &c.samples,
        &d.samples,
        stats::BOOTSTRAP_RESAMPLES,
        seed ^ 3,
    );
    let call_verdict = if der.call_ci.0 > 0.0 || der.call_ci.1 < 0.0 {
        "distinct"
    } else {
        "inconclusive"
    };
    // the lending arm against phase B's static arm (same buffers, strict alternation), with no copy term: derived()
    // with a zero copy arm gives lent − static and (lent − static) / static, each with a bootstrap CI of the statistic
    let l = Arm::new(tl, seed ^ 5);
    let sb = Arm::new(tsb, seed ^ 8);
    let zeros = vec![0.0; l.samples.len()];
    let derl = stats::derived(
        &sb.samples,
        &zeros,
        &l.samples,
        stats::BOOTSTRAP_RESAMPLES,
        seed ^ 6,
    );
    let lent_verdict = if derl.call_ci.0 > 0.0 || derl.call_ci.1 < 0.0 {
        "distinct"
    } else {
        "inconclusive"
    };
    let mut j = String::new();
    let _ = write!(
        j,
        "{{{head},\"batches\":{n},\"warmup_batches\":{warm},\"out_window\":{out_w},\
         \"arms\":{{\"static\":{},\"copy\":{},\"cdylib\":{},\"static_b\":{},\"lent\":{}}},\
         \"call_overhead_ns\":{{\"p50_difference\":{:.1},\"ci\":[{:.1},{:.1}],\"verdict_vs_zero\":\"{call_verdict}\"}},\
         \"lent_overhead_ns\":{{\"p50_difference\":{:.1},\"ci\":[{:.1},{:.1}],\"verdict_vs_zero\":\"{lent_verdict}\",\"against\":\"static_b\"}},\
         \"copy_p50_ns\":{:.1}",
        s.json(),
        c.json(),
        d.json(),
        sb.json(),
        l.json(),
        der.call,
        der.call_ci.0,
        der.call_ci.1,
        derl.call,
        derl.call_ci.0,
        derl.call_ci.1,
        c.p50,
    );
    if prov != "null" {
        let mbps = |p50: f64| {
            if p50 > 0.0 {
                bytes as f64 / p50 * 1000.0
            } else {
                f64::NAN
            }
        };
        let _ = write!(
            j,
            ",\"ratio_cdylib_vs_static\":{{\"p50\":{:.5},\"ci\":[{:.5},{:.5}]{}}},\
             \"ratio_call_only\":{{\"p50\":{:.5},\"ci\":[{:.5},{:.5}],\"note\":\"(cdylib - copy - static) / static: the prototype's staging copies removed\"}},\
             \"ratio_lent_vs_static\":{{\"p50\":{:.5},\"ci\":[{:.5},{:.5}]{}}},\
             \"mb_per_s\":{{\"static\":{:.1},\"cdylib\":{:.1},\"static_b\":{:.1},\"lent\":{:.1}}}",
            der.ratio,
            der.ratio_ci.0,
            der.ratio_ci.1,
            if window == 1 << 20 {
                format!(
                    ",\"threshold_pct\":{THRESHOLD_PCT},\"note\":\"builder evidence; does not decide OD-EXT-03\""
                )
            } else {
                String::new()
            },
            der.call_ratio,
            der.call_ratio_ci.0,
            der.call_ratio_ci.1,
            derl.ratio,
            derl.ratio_ci.0,
            derl.ratio_ci.1,
            if window == 1 << 20 {
                format!(
                    ",\"threshold_pct\":{THRESHOLD_PCT},\"note\":\"the lending loader (D36); builder evidence, does not decide OD-EXT-03\""
                )
            } else {
                String::new()
            },
            mbps(s.p50),
            mbps(d.p50),
            mbps(sb.p50),
            mbps(l.p50),
        );
    }
    let spin = if with_spin {
        let sp = Arm::new(tp.clone(), seed ^ 4);
        let sq = Arm::new(tq.clone(), seed ^ 7);
        let _ = write!(
            j,
            ",\"cdylib_spin_1us\":{},\"lent_spin_1us\":{}",
            sp.json(),
            sq.json()
        );
        Some((sp.p50, d.p50, sq.p50, l.p50))
    } else {
        None
    };
    j.push('}');

    if let Some(dir) = &o.out_dir {
        for (arm, v) in [
            ("static", &s.samples),
            ("copy", &c.samples),
            ("cdylib", &d.samples),
            ("cdylib_spin", &tp),
            ("static_b", &sb.samples),
            ("lent", &l.samples),
            ("lent_spin", &tq),
        ] {
            if v.is_empty() {
                continue;
            }
            let body = v.iter().fold(String::new(), |mut acc, x| {
                let _ = writeln!(acc, "{x:.1}");
                acc
            });
            let path = dir.join(format!("{prov}-{window}-{batch}-{arm}.csv"));
            if let Err(e) = std::fs::write(&path, body) {
                return fail(vec![format!("{}: {e}", path.display())]);
            }
        }
    }
    Cell {
        json: j,
        issues: Vec::new(),
        spin,
    }
}

fn run(o: &Options) -> ExitCode {
    let debug = cfg!(debug_assertions);
    // one discarded self-test first: the process's first timed loop runs cold (page and frequency warm-up), which is
    // not what the ±10 % agreement check is for; the recorded pre and post checks keep the same bound
    let _ = stats::self_test();
    let (pre_ok, pre_a, pre_b) = stats::self_test();
    let clock = stats::clock_pair_ns();
    let mut shas = BTreeMap::new();
    let mut cells = Vec::new();
    let mut issues = Vec::new();
    let mut spin = None;
    for prov in &o.providers {
        for &window in &WINDOWS {
            for &batch in &BATCHES {
                let c = match prov.as_str() {
                    "null" => cell::<providers::Null>(prov, window, batch, o, clock, &mut shas),
                    "aes" => cell::<providers::Aes>(prov, window, batch, o, clock, &mut shas),
                    _ => cell::<providers::Lz4>(prov, window, batch, o, clock, &mut shas),
                };
                issues.extend(
                    c.issues
                        .iter()
                        .map(|i| format!("{prov}/{window}/{batch}: {i}")),
                );
                spin = spin.or(c.spin);
                cells.push(c.json);
            }
        }
    }
    let (post_ok, post_a, post_b) = stats::self_test();
    let spin_ns = nanos(SPIN);
    // the 1 µs spin must show on both dispatch paths, or the run cannot resolve a 1 µs difference on either
    let seen = |with: f64, without: f64| {
        let shift = with - without;
        ((shift - spin_ns).abs() <= 0.2 * spin_ns, shift)
    };
    let (detected, shift, lent_detected, lent_shift) = match spin {
        Some((cw, c, lw, l)) => {
            let (a, b) = seen(cw, c);
            let (x, y) = seen(lw, l);
            (a && x, b, x, y)
        }
        None => (false, f64::NAN, false, f64::NAN),
    };
    let outcome = if debug || !pre_ok || !post_ok || !detected || !issues.is_empty() {
        "NoData"
    } else {
        "Measured"
    };
    let fixtures = shas
        .iter()
        .map(|(k, v)| format!("\"{k}\":\"{v}\""))
        .collect::<Vec<_>>()
        .join(",");
    let mut j = String::new();
    let _ = write!(
        j,
        "{{\"schema\":\"nv-stx.wp-m0-15.provider-dispatch.v0\",\"quantity\":\"CT-EXT-46 per-batch dispatch, static vs cdylib\",\
         \"evidence\":\"{}\",\"build\":\"{}\",\"rev\":\"{}\",\"fixtures_sha256\":{{{fixtures}}},\
         \"clock_pair_ns\":{clock:.1},\
         \"self_test\":{{\"pre\":{{\"ok\":{pre_ok},\"a_ns\":{pre_a:.0},\"b_ns\":{pre_b:.0}}},\
         \"post\":{{\"ok\":{post_ok},\"a_ns\":{post_a:.0},\"b_ns\":{post_b:.0}}}}},\
         \"falsification\":{{\"arm\":\"null/4096/1 cdylib + 1 us spin\",\"spin_ns\":{spin_ns:.0},\"p50_shift_ns\":{shift:.1},\"detected\":{detected},\
         \"lent_arm\":\"null/4096/1 lent + 1 us spin\",\"lent_p50_shift_ns\":{lent_shift:.1},\"lent_detected\":{lent_detected}}},\
         \"issues\":{:?},\"cpu_pinning\":\"{}\",\"cells\":[{}],\"performance_outcome\":\"{outcome}\"}}",
        if o.generic_host {
            "generic-host evidence (EC2 target of the generic profile), not card evidence"
        } else {
            "builder evidence, not card evidence"
        },
        if debug { "debug" } else { "release" },
        o.rev,
        issues,
        cpu_pinning(),
        cells.join(","),
    );
    println!("{j}");
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::{allowed_list, staged_matches};

    const SHA: &str = "3c48171402f22f23aa00000000000000000000000000000000000000000000ff";

    #[test]
    fn a_staged_fixture_is_admitted_only_by_its_own_line() {
        let list = format!(
            "{SHA}  libcabi_fixture_null.so\n{}  libcabi_fixture_aes.so\n",
            "0".repeat(64)
        );
        assert!(staged_matches(&list, "libcabi_fixture_null.so", SHA).is_ok());
        // sha256sum's binary-mode marker and upper-case hex are the same digest
        let binary = format!("{} *libcabi_fixture_null.so\n", SHA.to_uppercase());
        assert!(staged_matches(&binary, "libcabi_fixture_null.so", SHA).is_ok());
    }

    #[test]
    fn a_staged_fixture_with_another_digest_no_line_or_two_lines_is_no_data() {
        let other = format!("{}  libcabi_fixture_null.so\n", "1".repeat(64));
        assert!(staged_matches(&other, "libcabi_fixture_null.so", SHA).is_err());
        let none = format!("{SHA}  libcabi_fixture_aes.so\n");
        assert!(staged_matches(&none, "libcabi_fixture_null.so", SHA).is_err());
        // a prefix of the name is not the name
        let prefix = format!("{SHA}  libcabi_fixture_null.so.old\n");
        assert!(staged_matches(&prefix, "libcabi_fixture_null.so", SHA).is_err());
        let twice = format!("{SHA}  libcabi_fixture_null.so\n{SHA}  libcabi_fixture_null.so\n");
        assert!(staged_matches(&twice, "libcabi_fixture_null.so", SHA).is_err());
    }

    #[test]
    fn the_affinity_is_read_from_the_status_line() {
        let status =
            "Name:\tprovider_dispat\nCpus_allowed:\t20\nCpus_allowed_list:\t5\nMems_allowed:\t1\n";
        assert_eq!(allowed_list(status).as_deref(), Some("5"));
        assert_eq!(
            allowed_list("Cpus_allowed_list:\t0-63\n").as_deref(),
            Some("0-63")
        );
        assert_eq!(allowed_list("Name:\tx\n"), None);
    }
}
