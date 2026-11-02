//! `membw`: D36 T0 stage B, memory-copy and memory-fill bandwidth (MASTER_PLAN §9.11.18 bottleneck budget, "PCIe/DRAM";
//! plan `/var/tmp/nvstx-nv-stx2/PLAN-D36-T0-HARNESS.md`). Test tooling built off the bed; never a product binary.
//!
//! `membw --mib <total MiB> --threads <n|all> --reps <r>` splits `--mib` across the threads. Each thread owns a
//! source and a destination buffer and times `copy_from_slice` (`copy`) and `fill` (`fill`) for every rep. It prints one
//! JSON line per mode with the median and best wall-clock GB/s across reps, taking all threads together.
//!
//! - **Anti-elision:** after each timed copy, outside the timed region, the destination's strided FNV-64 checksum must
//!   equal the source's, and after each fill every sampled byte must equal the fill value. A mismatch exits 1.
//! - **Memory bound:** source plus destination is `2 × mib`. It is refused (exit 2) before any allocation if that
//!   exceeds 50 % of `MemAvailable`, so the bench never pushes the host into the OOM killer.
//! - **Bounds:** `mib` must be in 1..=65536, `threads` in 1..=1024 or `all`, and `reps` in 1..=100. Anything else
//!   exits 2.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // a CLI tool (SEAM-01 §3.11)

use std::process::ExitCode;
use std::time::Instant;

const MIB: usize = 1 << 20;
/// Checksum sampling stride: one byte in every 4 KiB page.
const STRIDE: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Args {
    mib: usize,
    threads: usize,
    reps: usize,
}

/// Parses `--mib`, `--threads` and `--reps`; `all` threads is `cpus`.
fn parse(args: &[String], cpus: usize) -> Result<Args, String> {
    let get = |name: &str| -> Result<&str, String> {
        let i = args
            .iter()
            .position(|a| a == name)
            .ok_or_else(|| format!("{name} is required"))?;
        args.get(i + 1)
            .map(String::as_str)
            .ok_or_else(|| format!("{name} needs a value"))
    };
    let num = |name: &str, v: &str, max: usize| -> Result<usize, String> {
        let n: usize = v
            .parse()
            .map_err(|_| format!("{name} `{v}` is not a number"))?;
        if n == 0 || n > max {
            return Err(format!("{name} {n} is outside 1..={max}"));
        }
        Ok(n)
    };
    let mib = num("--mib", get("--mib")?, 65_536)?;
    let t = get("--threads")?;
    let threads = if t == "all" {
        cpus.max(1)
    } else {
        num("--threads", t, 1024)?
    };
    let reps = num("--reps", get("--reps")?, 100)?;
    Ok(Args { mib, threads, reps })
}

/// `MemAvailable` in KiB from `/proc/meminfo` text.
fn mem_available_kib(meminfo: &str) -> Option<u64> {
    meminfo.lines().find_map(|l| {
        let v = l.strip_prefix("MemAvailable:")?;
        v.trim().trim_end_matches("kB").trim().parse().ok()
    })
}

/// Refuses a run whose two buffers would exceed half of `MemAvailable`.
fn check_memory(a: &Args, available_kib: u64) -> Result<(), String> {
    let need_kib = 2 * (a.mib as u64) * 1024;
    if need_kib > available_kib / 2 {
        return Err(format!(
            "--mib {} needs {need_kib} KiB (source + destination), more than half of MemAvailable {available_kib} KiB",
            a.mib
        ));
    }
    Ok(())
}

/// FNV-1a 64 over one byte per `STRIDE`, plus the last byte, so a change on any page is seen.
fn checksum(b: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut mix = |x: u8| {
        h ^= u64::from(x);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    };
    for x in b.iter().step_by(STRIDE) {
        mix(*x);
    }
    if let Some(x) = b.last() {
        mix(*x);
    }
    h
}

/// One thread's buffers, with a non-trivial source pattern.
fn buffers(bytes: usize, seed: u64) -> (Vec<u8>, Vec<u8>) {
    let mut s = vec![0u8; bytes];
    let mut x = seed | 1;
    for (i, b) in s.iter_mut().enumerate() {
        if i % 64 == 0 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
        }
        *b = (x >> ((i % 8) * 8)) as u8;
    }
    (s, vec![0u8; bytes])
}

/// The anti-elision check: a copy's destination carries the source's checksum; a fill's sampled bytes are all `fillv`.
fn verified(mode: &str, s: &[u8], d: &[u8], fillv: u8) -> bool {
    if mode == "copy" {
        checksum(s) == checksum(d)
    } else {
        d.iter().step_by(STRIDE).all(|x| *x == fillv) && d.last() == Some(&fillv)
    }
}

/// The bytes moved and seconds taken by all threads for one rep of `mode`, after the anti-elision check.
fn one_rep(bufs: &mut [(Vec<u8>, Vec<u8>)], mode: &str, fillv: u8) -> Result<(u64, f64), String> {
    let t0 = Instant::now();
    std::thread::scope(|sc| {
        for (s, d) in bufs.iter_mut() {
            sc.spawn(move || {
                if mode == "copy" {
                    d.copy_from_slice(s);
                } else {
                    d.fill(fillv);
                }
            });
        }
    });
    let secs = t0.elapsed().as_secs_f64();
    let mut bytes = 0u64;
    for (s, d) in bufs.iter() {
        bytes += d.len() as u64;
        if !verified(mode, s, d, fillv) {
            return Err(format!(
                "{mode}: destination check failed (the work was not done)"
            ));
        }
    }
    Ok((bytes, secs))
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(f64::total_cmp);
    v[v.len() / 2]
}

fn run(a: &Args) -> Result<Vec<String>, String> {
    let per = ((a.mib * MIB) / a.threads).max(MIB);
    let mut bufs: Vec<(Vec<u8>, Vec<u8>)> = (0..a.threads)
        .map(|i| buffers(per, 0x9e37_79b9_7f4a_7c15 ^ i as u64))
        .collect();
    let mut out = Vec::new();
    for mode in ["copy", "fill"] {
        // one untimed warm-up rep faults every page in
        one_rep(&mut bufs, mode, 0x5a)?;
        let mut gbps = Vec::new();
        for r in 0..a.reps {
            let (bytes, secs) = one_rep(&mut bufs, mode, (r as u8).wrapping_add(1))?;
            gbps.push(bytes as f64 / secs / 1e9);
        }
        let best = gbps.iter().copied().fold(0.0, f64::max);
        out.push(
            serde_json::json!({
                "kind": "membw", "mode": mode, "threads": a.threads, "mib": a.mib,
                "bytes_per_thread": per, "reps": a.reps, "gbps_median": median(gbps), "gbps_best": best,
                "check": "ok", "arch": std::env::consts::ARCH,
            })
            .to_string(),
        );
    }
    Ok(out)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cpus = std::thread::available_parallelism().map_or(1, usize::from);
    let a = match parse(&args, cpus) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("membw: {e}\nusage: membw --mib <total MiB> --threads <n|all> --reps <r>");
            return ExitCode::from(2);
        }
    };
    let avail = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|t| mem_available_kib(&t));
    let Some(avail) = avail else {
        eprintln!("membw: MemAvailable is unreadable; refusing to allocate");
        return ExitCode::from(2);
    };
    if let Err(e) = check_memory(&a, avail) {
        eprintln!("membw: {e}");
        return ExitCode::from(2);
    }
    match run(&a) {
        Ok(lines) => {
            for l in lines {
                println!("{l}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("membw: {e}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn parses_good_arguments_and_refuses_bad_ones() {
        assert_eq!(
            parse(
                &s(&["--mib", "8192", "--threads", "all", "--reps", "5"]),
                64
            ),
            Ok(Args {
                mib: 8192,
                threads: 64,
                reps: 5
            })
        );
        assert_eq!(
            parse(&s(&["--mib", "1", "--threads", "1", "--reps", "1"]), 4).map(|a| a.threads),
            Ok(1)
        );
        for bad in [
            vec!["--mib", "0", "--threads", "1", "--reps", "1"],
            vec!["--mib", "65537", "--threads", "1", "--reps", "1"],
            vec!["--mib", "x", "--threads", "1", "--reps", "1"],
            vec!["--mib", "1", "--threads", "0", "--reps", "1"],
            vec!["--mib", "1", "--threads", "1025", "--reps", "1"],
            vec!["--mib", "1", "--threads", "1", "--reps", "101"],
            vec!["--mib", "1", "--threads", "1"],
            vec!["--mib", "1", "--threads", "1", "--reps"],
        ] {
            assert!(parse(&s(&bad), 4).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn refuses_more_than_half_of_mem_available() {
        let meminfo = "MemTotal:       67108864 kB\nMemAvailable:   65536000 kB\n";
        let avail = mem_available_kib(meminfo).unwrap();
        assert_eq!(avail, 65_536_000);
        let a = |mib| Args {
            mib,
            threads: 32,
            reps: 1,
        };
        // PRESERVE: 8 GiB total is 16 GiB of buffers, under half of ~62.5 GiB
        assert!(check_memory(&a(8192), avail).is_ok());
        // DENY: 32 GiB total is 64 GiB of buffers, over half
        assert!(check_memory(&a(32_768), avail).is_err());
        assert_eq!(mem_available_kib("MemTotal: 1 kB\n"), None);
    }

    #[test]
    fn the_checksum_sees_a_one_byte_change_on_any_page() {
        let (src, _) = buffers(3 * STRIDE + 17, 7);
        let base = checksum(&src);
        for i in [0, STRIDE, 2 * STRIDE, src.len() - 1] {
            let mut d = src.clone();
            d[i] ^= 0xff;
            assert_ne!(checksum(&d), base, "byte {i}");
        }
        assert_eq!(checksum(&src.clone()), base);
    }

    #[test]
    fn a_tiny_run_prints_one_valid_line_per_mode() {
        let a = Args {
            mib: 1,
            threads: 1,
            reps: 1,
        };
        let lines = run(&a).unwrap();
        assert_eq!(lines.len(), 2);
        for (l, mode) in lines.iter().zip(["copy", "fill"]) {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            assert_eq!(v["mode"], mode);
            assert_eq!(v["check"], "ok");
            assert!(v["gbps_median"].as_f64().unwrap() > 0.0);
        }
    }

    /// The check that `one_rep` applies: PRESERVE a real copy and a real fill pass; DENY an unwritten or partly
    /// written destination fails, so skipped work is never reported as bandwidth.
    #[test]
    fn the_destination_check_catches_skipped_or_partial_work() {
        let (s, mut d) = buffers(MIB, 3);
        assert!(!verified("copy", &s, &d, 0), "untouched destination");
        d.copy_from_slice(&s);
        assert!(verified("copy", &s, &d, 0));
        d[2 * STRIDE] ^= 1;
        assert!(!verified("copy", &s, &d, 0), "one page wrong");
        d.fill(7);
        assert!(verified("fill", &s, &d, 7));
        let n = d.len();
        d[n - 1] = 6;
        assert!(!verified("fill", &s, &d, 7), "last byte not filled");
    }
}
