//! `profile-cost`: WP-M0-03 task 7, the CPU-bound probe that measures what the release profile's `overflow-checks`,
//! frame pointers and `codegen-units = 1` cost on the BF3 (SEAM-01 OD-WS-13). Test tooling built off the card; never a
//! product binary.
//!
//! The same source is built four times (`tests/benchmarks/m0/profile-cost/README.md`), and each build is run under
//! `card-guard` with its `--variant` name. One run is single-threaded and deterministic:
//!
//! - **Input:** a buffer of `--mib` MiB of synthetic frames from `--seed`: a LEB128 length (0..=4,096), that many
//!   payload bytes and a 4-byte tag, the shape of the record and manifest parsing the product does on untrusted bytes.
//! - **Work, per rep:** parse every frame (offset and length arithmetic, the code `overflow-checks` instruments),
//!   digest each payload through non-inlined calls (the prologues frame pointers change), and fold the digests in a
//!   recursive pairwise tree (deep call chains; the inlining `codegen-units` changes).
//! - **Oracles:** the frame count and payload bytes the generator wrote, independently of the parser, must equal what
//!   each rep parsed, and every rep's checksum must equal the first rep's. A mismatch exits 1. The checksum must also be
//!   equal across the four variants (a build that computes something else is not measuring the same work); the README
//!   compares them.
//! - **Variant check:** the probe detects at run time whether overflow checks are compiled in. If that disagrees with
//!   `--variant` (only `no-overflow-checks` has them off), the artifact is mislabelled and the run is NO DATA:
//!   `"harness": "unhealthy"` on stdout with exit 0, the run plan's `workload_health` marker.
//!
//! It prints one pretty JSON object: the median and best ns per frame and MiB/s over the measured reps (warm-up reps
//! are discarded). Bounds: `--mib` 1..=256, `--reps` 1..=1,000, `--warmup` 0..=100; anything else exits 2.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // a CLI tool (SEAM-01 §3.11)

use std::hint::black_box;
use std::process::ExitCode;
use std::time::Instant;

const MIB: usize = 1 << 20;
const MAX_FRAME: u64 = 4096;
const TAG_BYTES: usize = 4;
/// The fold's value for an empty frame set.
const EMPTY: u64 = 0x9e37_79b9_7f4a_7c15;
/// The build variants of `tests/benchmarks/m0/profile-cost/README.md`.
const VARIANTS: &[&str] = &[
    "release",
    "no-overflow-checks",
    "no-frame-pointers",
    "cgu16",
];

#[derive(Debug, Clone, PartialEq, Eq)]
struct Args {
    variant: String,
    mib: usize,
    reps: usize,
    warmup: usize,
    seed: u64,
}

fn parse_args(args: &[String]) -> Result<Args, String> {
    let get = |name: &str| -> Result<&str, String> {
        let i = args
            .iter()
            .position(|a| a == name)
            .ok_or_else(|| format!("{name} is required"))?;
        args.get(i + 1)
            .map(String::as_str)
            .ok_or_else(|| format!("{name} needs a value"))
    };
    let num = |name: &str, min: usize, max: usize| -> Result<usize, String> {
        let v = get(name)?;
        let n: usize = v
            .parse()
            .map_err(|_| format!("{name} `{v}` is not a number"))?;
        if n < min || n > max {
            return Err(format!("{name} {n} is outside {min}..={max}"));
        }
        Ok(n)
    };
    let variant = get("--variant")?;
    if !VARIANTS.contains(&variant) {
        return Err(format!(
            "--variant `{variant}` is not one of {}",
            VARIANTS.join(", ")
        ));
    }
    let seed = get("--seed")?;
    let seed: u64 = seed
        .parse()
        .map_err(|_| format!("--seed `{seed}` is not a number"))?;
    Ok(Args {
        variant: variant.to_owned(),
        mib: num("--mib", 1, 256)?,
        reps: num("--reps", 1, 1000)?,
        warmup: num("--warmup", 0, 100)?,
        seed,
    })
}

/// Whether this build traps integer overflow: `u32::MAX + 1` panics with overflow checks and wraps without them.
fn overflow_checks_compiled_in() -> bool {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let r = std::panic::catch_unwind(|| black_box(u32::MAX) + black_box(1u32));
    std::panic::set_hook(prev);
    r.is_err()
}

/// What `variant`'s build must report for overflow checks.
fn expects_overflow_checks(variant: &str) -> bool {
    variant != "no-overflow-checks"
}

fn xorshift(x: &mut u64) -> u64 {
    *x ^= *x << 13;
    *x ^= *x >> 7;
    *x ^= *x << 17;
    *x
}

/// What the generator wrote, counted as it wrote it (the parser's independent oracle).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Shape {
    frames: u64,
    payload_bytes: u64,
}

/// Fills about `bytes` bytes with whole frames from `seed`.
fn generate(bytes: usize, seed: u64) -> (Vec<u8>, Shape) {
    let mut b = Vec::with_capacity(bytes);
    let mut x = seed | 1;
    let mut s = Shape {
        frames: 0,
        payload_bytes: 0,
    };
    loop {
        let len = xorshift(&mut x) % (MAX_FRAME + 1);
        let mut v = len;
        let mut head = Vec::with_capacity(2);
        loop {
            let low = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                head.push(low);
                break;
            }
            head.push(low | 0x80);
        }
        let n = len as usize;
        if b.len() + head.len() + n + TAG_BYTES > bytes {
            break;
        }
        b.extend_from_slice(&head);
        let mut i = 0;
        while i < n + TAG_BYTES {
            let w = xorshift(&mut x).to_le_bytes();
            let take = (n + TAG_BYTES - i).min(8);
            b.extend_from_slice(&w[..take]);
            i += take;
        }
        s.frames += 1;
        s.payload_bytes += len;
    }
    (b, s)
}

/// One LEB128 length: the value and the bytes it took.
fn varint(b: &[u8]) -> Result<(u64, usize), String> {
    let mut v: u64 = 0;
    let mut shift = 0;
    for (i, x) in b.iter().enumerate() {
        if shift >= 64 {
            break;
        }
        v |= u64::from(x & 0x7f) << shift;
        if x & 0x80 == 0 {
            return Ok((v, i + 1));
        }
        shift += 7;
    }
    Err("truncated or overlong length".into())
}

/// One 64-byte block (or the tail) of a payload.
#[inline(never)]
fn block_digest(h: u64, block: &[u8]) -> u64 {
    let mut h = h;
    for w in block.chunks(8) {
        let mut a = [0u8; 8];
        a[..w.len()].copy_from_slice(w);
        h ^= u64::from_le_bytes(a);
        h = h.wrapping_mul(0x0000_0100_0000_01b3).rotate_left(29);
    }
    h
}

#[inline(never)]
fn frame_digest(payload: &[u8], tag: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325 ^ (payload.len() as u64);
    for block in payload.chunks(64) {
        h = block_digest(h, block);
    }
    block_digest(h, tag)
}

/// The recursive pairwise fold of the frame digests.
#[inline(never)]
fn fold(d: &[u64]) -> u64 {
    match d.len() {
        0 => EMPTY,
        1 => d[0],
        n => {
            let (l, r) = d.split_at(n / 2);
            (fold(l) ^ fold(r).rotate_left(17)).wrapping_mul(0x2545_f491_4f6c_dd1d)
        }
    }
}

/// One rep: parses every frame, digests it and folds the digests. `digests` is reused across reps.
fn parse(b: &[u8], digests: &mut Vec<u64>) -> Result<(Shape, u64), String> {
    digests.clear();
    let mut s = Shape {
        frames: 0,
        payload_bytes: 0,
    };
    let mut pos = 0;
    while pos < b.len() {
        let (len, n) = varint(&b[pos..]).map_err(|e| format!("frame {}: {e}", s.frames))?;
        if len > MAX_FRAME {
            return Err(format!(
                "frame {}: length {len} above {MAX_FRAME}",
                s.frames
            ));
        }
        pos += n;
        let end = pos + len as usize;
        let payload = b
            .get(pos..end)
            .ok_or_else(|| format!("frame {}: payload past the end", s.frames))?;
        let tag = b
            .get(end..end + TAG_BYTES)
            .ok_or_else(|| format!("frame {}: tag past the end", s.frames))?;
        digests.push(frame_digest(payload, tag));
        pos = end + TAG_BYTES;
        s.frames += 1;
        s.payload_bytes += len;
    }
    Ok((s, fold(digests)))
}

fn median(v: &[f64]) -> f64 {
    let mut s = v.to_vec();
    s.sort_by(f64::total_cmp);
    let n = s.len();
    if n == 0 {
        return f64::NAN;
    }
    if n % 2 == 1 {
        s[n / 2]
    } else {
        f64::midpoint(s[n / 2 - 1], s[n / 2])
    }
}

fn best(v: &[f64]) -> f64 {
    v.iter().copied().fold(f64::INFINITY, f64::min)
}

/// The kernel release; on the BF3 it names `bluefield`.
fn kernel_release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

/// The run: `Ok(result)` for a healthy or unhealthy report, `Err` for a failed oracle (exit 1).
fn run(a: &Args, overflow_checks: bool, kernel: &str) -> Result<serde_json::Value, String> {
    let offcard = !kernel.contains("bluefield");
    if overflow_checks != expects_overflow_checks(&a.variant) {
        return Ok(serde_json::json!({
            "tool": "profile-cost", "variant": a.variant, "harness": "unhealthy",
            "reason": format!("the artifact's overflow checks are {} but variant {} expects them {}",
                              if overflow_checks { "on" } else { "off" }, a.variant,
                              if expects_overflow_checks(&a.variant) { "on" } else { "off" }),
            "offcard": offcard, "overflow_checks": overflow_checks,
        }));
    }
    let (buf, want) = generate(a.mib * MIB, a.seed);
    let mut digests = Vec::with_capacity(usize::try_from(want.frames).unwrap_or(0));
    let mut first: Option<u64> = None;
    let mut ns = Vec::with_capacity(a.reps);
    for rep in 0..a.warmup + a.reps {
        let t0 = Instant::now();
        let (got, sum) = parse(black_box(&buf), &mut digests)?;
        let dt = t0.elapsed().as_nanos() as f64;
        if got != want {
            return Err(format!(
                "rep {rep}: parsed {got:?}, the generator wrote {want:?}"
            ));
        }
        match first {
            None => first = Some(sum),
            Some(f) if f != sum => {
                return Err(format!(
                    "rep {rep}: checksum {sum:#018x}, rep 0 had {f:#018x}"
                ));
            }
            Some(_) => {}
        }
        if rep >= a.warmup {
            ns.push(dt);
        }
    }
    let frames = want.frames as f64;
    let mib = buf.len() as f64 / MIB as f64;
    let per_frame: Vec<f64> = ns.iter().map(|t| t / frames).collect();
    let mibs: Vec<f64> = ns.iter().map(|t| mib / (t / 1e9)).collect();
    Ok(serde_json::json!({
        "tool": "profile-cost", "variant": a.variant, "harness": "healthy",
        "offcard": offcard, "kernel": kernel, "overflow_checks": overflow_checks,
        "seed": a.seed, "buffer_bytes": buf.len(), "frames": want.frames, "payload_bytes": want.payload_bytes,
        "warmup": a.warmup, "reps": a.reps,
        "checksum": format!("{:#018x}", first.unwrap_or(EMPTY)),
        "ns_per_frame": {"median": median(&per_frame), "best": best(&per_frame)},
        "mib_per_s": {"median": median(&mibs), "best": mibs.iter().copied().fold(0.0, f64::max)},
    }))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let a = match parse_args(&args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!(
                "profile-cost: {e}\nusage: profile-cost --variant <{}> --mib <1..=256> --reps <1..=1000> \
                 --warmup <0..=100> --seed <u64>",
                VARIANTS.join("|")
            );
            return ExitCode::from(2);
        }
    };
    match run(&a, overflow_checks_compiled_in(), &kernel_release()) {
        Ok(v) => match serde_json::to_string_pretty(&v) {
            Ok(s) => {
                println!("{s}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("profile-cost: {e}");
                ExitCode::from(1)
            }
        },
        Err(e) => {
            eprintln!("profile-cost: oracle failed: {e}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    fn ok_args(variant: &str) -> Args {
        Args {
            variant: variant.into(),
            mib: 1,
            reps: 3,
            warmup: 1,
            seed: 7,
        }
    }

    #[test]
    fn bounds_and_variants_are_enforced() {
        let base = [
            "--variant",
            "release",
            "--mib",
            "1",
            "--reps",
            "3",
            "--warmup",
            "0",
            "--seed",
            "1",
        ];
        assert!(parse_args(&args(&base)).is_ok());
        for (i, bad) in [
            (1, "debug"),
            (3, "0"),
            (3, "257"),
            (5, "0"),
            (5, "1001"),
            (7, "101"),
            (9, "x"),
        ] {
            let mut v = base;
            v[i] = bad;
            assert!(parse_args(&args(&v)).is_err(), "{v:?}");
        }
        assert!(parse_args(&args(&base[..8])).is_err(), "--seed is required");
    }

    #[test]
    fn the_parser_recovers_exactly_what_the_generator_wrote() {
        let (b, want) = generate(MIB, 3);
        assert!(want.frames > 100, "{want:?}");
        let mut d = Vec::new();
        let (got, sum) = parse(&b, &mut d).unwrap();
        assert_eq!(got, want);
        assert_eq!(parse(&b, &mut d).unwrap().1, sum, "deterministic");
        // another seed is other work, so another checksum (the cross-variant comparison can fail)
        let (b2, _) = generate(MIB, 4);
        assert_ne!(parse(&b2, &mut d).unwrap().1, sum);
    }

    #[test]
    fn a_corrupt_buffer_fails_the_oracle_or_the_parse() {
        let (mut b, want) = generate(MIB, 3);
        let mut d = Vec::new();
        // a length byte bumped by one moves every later frame boundary
        b[0] = b[0].wrapping_add(1);
        if let Ok((got, _)) = parse(&b, &mut d) {
            assert_ne!(got, want);
        }
        // truncation inside a frame is refused, never read past the end
        let (b, _) = generate(MIB, 3);
        assert!(parse(&b[..b.len() - 1], &mut d).is_err());
    }

    #[test]
    fn a_healthy_run_reports_the_markers_and_the_numbers() {
        let v = run(&ok_args("release"), true, "6.8.0-1030-bluefield").unwrap();
        let s = serde_json::to_string_pretty(&v).unwrap();
        for m in [
            "\"harness\": \"healthy\"",
            "\"offcard\": false",
            "\"overflow_checks\": true",
        ] {
            assert!(s.contains(m), "{m} in {s}");
        }
        assert!(v["ns_per_frame"]["median"].as_f64().unwrap() > 0.0);
        assert_eq!(v["reps"], 3);
        let off = run(&ok_args("no-overflow-checks"), false, "6.8.0-generic").unwrap();
        let s = serde_json::to_string_pretty(&off).unwrap();
        assert!(
            s.contains("\"overflow_checks\": false") && s.contains("\"offcard\": true"),
            "{s}"
        );
        assert_eq!(off["checksum"], v["checksum"], "same work in every variant");
    }

    #[test]
    fn a_mislabelled_artifact_is_no_data() {
        for (variant, oc) in [
            ("release", false),
            ("no-frame-pointers", false),
            ("cgu16", false),
            ("no-overflow-checks", true),
        ] {
            let v = run(&ok_args(variant), oc, "6.8.0-1030-bluefield").unwrap();
            assert_eq!(v["harness"], "unhealthy", "{variant}");
            assert!(
                v.get("ns_per_frame").is_none(),
                "{variant}: no numbers from a wrong build"
            );
        }
    }

    #[test]
    #[cfg(debug_assertions)]
    fn overflow_detection_sees_this_builds_checks() {
        // debug assertions imply overflow checks (dev profile), and so does the release profile (Cargo.toml)
        assert!(overflow_checks_compiled_in());
    }
}
