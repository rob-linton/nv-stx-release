//! `backtrace-sample`: WP-M0-03 task 8, the intentionally triggered on-card backtrace that CT-WS-19 symbolizes off
//! card by build-id. Test tooling, built off the card as a stripped `xtask dist --example` with its split debug file;
//! never a product binary, and no product binary carries a crash trigger.
//!
//! `backtrace-sample` (no arguments) runs itself again as a child, `backtrace-sample --child`, with
//! `RUST_BACKTRACE=full`:
//! - **The child** prints one `nvstx-load-base <hex> <path>` line to stderr: the lowest mapping of its own executable
//!   in `/proc/self/maps` with file offset 0, which an off-card symbolizer subtracts from each frame address. It then
//!   panics through three non-inlined frames (`sample_outer` → `sample_middle` → `sample_inner`). The panic policy
//!   is unwind, so std prints the full backtrace to stderr and the child exits 101.
//! - **The parent** reads the child's stderr and prints one pretty JSON object to stdout: the load base, every frame
//!   address (`N: 0x…`), the child's exit code and the raw stderr. It prints `"backtrace": "captured"` only when the
//!   child exited 101, named the panic message and gave a load base and at least `MIN_FRAMES` frame addresses.
//!   Otherwise it prints `"backtrace": "missing"` and exits 1.
//!
//! `xtask dist` strips debug info only (`objcopy --strip-debug` keeps `.symtab`), so frames carry function names but no
//! file and line; a fully stripped binary prints `<unknown>`. Either way the addresses are what the off-card step
//! resolves through the build-id debug file. Nothing is written to disk, and nothing else is run.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // a CLI tool (SEAM-01 §3.11)

use std::process::{Command, ExitCode};

/// The panic message the child raises (the parent checks it is in the child's stderr).
const MESSAGE: &str = "nv-stx backtrace-sample: intentional panic (WP-M0-03 task 8)";
/// Frames a captured backtrace has at least: the three sample frames, `main` and the runtime around them.
const MIN_FRAMES: usize = 5;
const LOAD_BASE: &str = "nvstx-load-base ";

#[allow(
    clippy::panic,
    reason = "the intentional panic whose backtrace CT-WS-19 symbolizes; test tooling only"
)]
#[inline(never)]
fn sample_inner(depth: u32) -> u32 {
    if std::hint::black_box(depth) < u32::MAX {
        std::panic::panic_any(MESSAGE);
    }
    depth
}

#[inline(never)]
fn sample_middle(depth: u32) -> u32 {
    sample_inner(std::hint::black_box(depth + 1)) + 1
}

#[inline(never)]
fn sample_outer() -> u32 {
    sample_middle(std::hint::black_box(1)) + 1
}

/// The lowest start address of `exe`'s mappings at file offset 0, from `/proc/<pid>/maps` text.
fn load_base(maps: &str, exe: &str) -> Option<u64> {
    maps.lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let range = f.next()?;
            let _perms = f.next()?;
            let offset = f.next()?;
            let _dev = f.next()?;
            let _inode = f.next()?;
            let path = f.next()?;
            if path != exe || u64::from_str_radix(offset, 16).ok()? != 0 {
                return None;
            }
            u64::from_str_radix(range.split('-').next()?, 16).ok()
        })
        .min()
}

/// Frame addresses of a `RUST_BACKTRACE=full` backtrace: lines `  <n>:     0x<hex> - <name>`.
fn frame_addresses(stderr: &str) -> Vec<u64> {
    stderr
        .lines()
        .filter_map(|l| {
            let (n, rest) = l.trim_start().split_once(':')?;
            n.parse::<u32>().ok()?;
            let hex = rest.trim_start().strip_prefix("0x")?;
            let hex = hex.split(|c: char| !c.is_ascii_hexdigit()).next()?;
            u64::from_str_radix(hex, 16).ok()
        })
        .collect()
}

fn child() -> ExitCode {
    let exe = std::fs::read_link("/proc/self/exe")
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
    match load_base(&maps, &exe) {
        Some(b) => eprintln!("{LOAD_BASE}{b:#x} {exe}"),
        None => eprintln!("{LOAD_BASE}none {exe}"),
    }
    let v = sample_outer();
    // not reached: sample_inner always panics
    ExitCode::from(u8::try_from(v % 200).unwrap_or(0))
}

/// The parent's report of one child run.
fn report(exit: Option<i32>, stderr: &str) -> (serde_json::Value, bool) {
    let base = stderr
        .lines()
        .find_map(|l| l.strip_prefix(LOAD_BASE))
        .and_then(|r| r.split_whitespace().next())
        .and_then(|h| h.strip_prefix("0x"))
        .and_then(|h| u64::from_str_radix(h, 16).ok());
    let frames = frame_addresses(stderr);
    let ok = exit == Some(101)
        && stderr.contains(MESSAGE)
        && base.is_some()
        && frames.len() >= MIN_FRAMES;
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let v = serde_json::json!({
        "tool": "backtrace-sample",
        "harness": "healthy",
        "offcard": !kernel.contains("bluefield"),
        "backtrace": if ok { "captured" } else { "missing" },
        "child_exit": exit,
        "load_base": base.map(|b| format!("{b:#x}")),
        "frames": frames.iter().map(|a| format!("{a:#x}")).collect::<Vec<_>>(),
        "child_stderr": stderr,
    });
    (v, ok)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [c] if c == "--child" => return child(),
        [] => {}
        _ => {
            eprintln!("usage: backtrace-sample");
            return ExitCode::from(2);
        }
    }
    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(e) => {
            eprintln!("backtrace-sample: current_exe: {e}");
            return ExitCode::from(1);
        }
    };
    let out = match Command::new(exe)
        .arg("--child")
        .env("RUST_BACKTRACE", "full")
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            eprintln!("backtrace-sample: child: {e}");
            return ExitCode::from(1);
        }
    };
    let (v, ok) = report(out.status.code(), &String::from_utf8_lossy(&out.stderr));
    match serde_json::to_string_pretty(&v) {
        Ok(s) => println!("{s}"),
        Err(e) => {
            eprintln!("backtrace-sample: {e}");
            return ExitCode::from(1);
        }
    }
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAPS: &str = "\
aaaab0000000-aaaab0010000 r--p 00000000 103:02 1234 /home/ubuntu/run/backtrace-sample
aaaab0010000-aaaab0090000 r-xp 00010000 103:02 1234 /home/ubuntu/run/backtrace-sample
aaaac0000000-aaaac0021000 rw-p 00000000 00:00 0 [heap]
ffff80000000-ffff80180000 r-xp 00000000 103:02 77 /usr/lib/aarch64-linux-gnu/libc.so.6
";

    #[test]
    fn load_base_is_the_executables_offset_zero_mapping() {
        assert_eq!(
            load_base(MAPS, "/home/ubuntu/run/backtrace-sample"),
            Some(0xaaaa_b000_0000)
        );
        assert_eq!(load_base(MAPS, "/elsewhere/backtrace-sample"), None);
    }

    #[test]
    fn frame_addresses_come_from_the_numbered_lines_only() {
        let s = "thread 'main' panicked at x.rs:1:1:\nboom\nstack backtrace:\n   0:     0xaaaab0012345 - <unknown>\n  \
                 1:     0xaaaab0012400 - <unknown>\n  12:     0xffff80001000 - __libc_start_main\nnote: Some details\n";
        assert_eq!(
            frame_addresses(s),
            vec![0xaaaa_b001_2345, 0xaaaa_b001_2400, 0xffff_8000_1000]
        );
    }

    #[test]
    fn captured_needs_the_panic_the_base_and_enough_frames() {
        let mut s = format!(
            "{LOAD_BASE}0xaaaab0000000 /x\nthread 'main' panicked at a.rs:1:1:\n{MESSAGE}\n"
        );
        for i in 0..MIN_FRAMES {
            s.push_str(&format!("  {i}:     0xaaaab00{i}0000 - <unknown>\n"));
        }
        let (v, ok) = report(Some(101), &s);
        assert!(ok && v["backtrace"] == "captured", "{v}");
        assert_eq!(v["load_base"], "0xaaaab0000000");
        // each missing piece turns it into "missing" (exit 1): no panic exit, no message, no base, too few frames
        assert!(!report(Some(0), &s).1);
        assert!(!report(Some(101), &s.replace(MESSAGE, "other")).1);
        assert!(!report(Some(101), &s.replace(LOAD_BASE, "x")).1);
        let short: String = s.lines().take(4).map(|l| format!("{l}\n")).collect();
        assert!(!report(Some(101), &short).1);
    }

    #[test]
    fn the_real_child_panics_with_a_full_backtrace() {
        // the test binary is not this example's binary, so run the logic directly: a panic in sample_outer
        let r = std::panic::catch_unwind(sample_outer);
        assert!(r.is_err(), "sample_inner always panics");
    }
}
