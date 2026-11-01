//! `kms-feasibility`: WP-M0-16 test tooling (MASTER_PLAN §9.2.21 task 3; method
//! `PLANS/implementation/notes/WP-M0-16-kms-feasibility-method.md` §4). Built off card, never packaged (SEAM-01
//! INV-WS-50; operator decision, 31 October 2026 (D17)). It is not `services/nv-stx-kms`.
//!
//! Slice 1a (this file) holds only what SEAM-22 already fixes. Persisted genesis, seal and unseal across processes
//! wait for slice 1b, the SEAM-22 contract for the `EscrowRecord` and `UnsealManifest` bytes and the ARR commitment
//! context. This tool never invents those bytes.
//!
//! Subcommands:
//! - `status [--profile development] [--arena-bytes N]`: one `key=value` line with the colocated development labels
//!   (SEAM-22 §3.22; SEAM-15 CT-KEY-39), the page size, the memlock soft and hard limits, and whether a locked,
//!   non-dumpable arena of N bytes (default 1 MiB) could be created. It refuses (exit 2) if N exceeds the soft limit
//!   or the arena cannot be locked; there is never an unlocked fallback (SEAM-22 INV-KMS-31). Only the development
//!   profile exists in M0 (operator decision, 31 October 2026 (D9)).
//! - `scan --canary-fd N [--planted P]... PATH...`: the canary-falsified absence scanner (method §4 steps 9 and 12,
//!   F17; CT-KMS-11 and CT-KMS-13 class). The canary is read from an inherited descriptor only (`/dev/fd/N`; a
//!   regular file is reopened at offset 0, a pipe is the pipe), never from argv. Every regular file under each PATH
//!   (symbolic links are not followed; FIFOs, sockets and devices are skipped) is read in 64 KiB chunks with an
//!   overlap carry, so memory stays bounded, and searched for the canary as raw bytes, lowercase and uppercase hex,
//!   and standard and URL-safe base64 at each of the three byte alignments. Verdicts: `NO_DATA` (exit 3) if a planted
//!   path was not found or a file could not be read; `FOUND` (exit 1) if the canary is in a file outside the planted
//!   paths; otherwise `CLEAN` (exit 0). Output names paths and encodings, never the canary.
//! - `ceremony-selftest --k K --n N`: the officer ceremony in one process over constructions SEAM-22 §3.6 and §3.14
//!   fix: ARR, SEK (generation 1) and the canary are generated into locked arena slots; ARR is split with
//!   `shamir-gf256-v1`; SEK and the canary are escrowed under ARR (`kms-kwp-ctx-v1`, `EscrowContext`, commitments);
//!   the secrets are dropped ("seal"); shares are combined and each candidate ARR is checked by unwrapping the canary
//!   escrow and verifying its commitment (the §3.14 protected recovery-test mechanism), then the SEK escrow is
//!   unwrapped and its commitment verified. It reports the CT-KMS-14 clauses (k-1 cannot unseal; k can; a duplicate
//!   does not count toward k; a corrupted share is attributed by its x) and a wrong-context unwrap failing. The
//!   `arr_commitment` is not computed: its context bytes are not fixed yet (slice 1b). No share leaves the process.
//!   The reconstructed candidate ARR lives in a zeroizing heap buffer (`shamir::combine_verified`); the slice 1b
//!   unseal path must reconstruct into the arena.
//!
//! Every argument is checked before anything runs: one that looks like a secret is refused (exit 2), following SEAM-22
//! §3.14 ("a secret-looking argument is rejected"). This tool's rule: a run of 64 or more hex digits, or, within one
//! path component, a run of 20 or more `[A-Za-z0-9+]` characters that has a digit, an upper-case and a lower-case
//! letter. It is a guard against accidental pasting, not a proof: every secret input is a descriptor. A path
//! component that is a 64-hex digest is refused too (fail closed); scan its parent directory instead.
//!
//! No BlueField path, device or fact is assumed (operator directive D35): paths are arguments, and the limits are
//! read from the running host.

#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // a command-line tool reports on stdout/stderr (SEAM-01 §3.11)

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_kms_core::hierarchy::{
    EscrowContext, EscrowSecret, Id16, KEY_LEN, commitment, kwp_ctx_v1_unwrap, kwp_ctx_v1_wrap,
    verify_commitment,
};
use nv_stx_kms_core::seal::shamir::{self, SECRET_LEN, ShamirError, ShamirParams, Share};
use nv_stx_kms_core::secret_memory::SecretArena;
use zeroize::Zeroizing;

const EXIT_OK: u8 = 0;
const EXIT_FOUND_OR_FAILED: u8 = 1;
const EXIT_REFUSED: u8 = 2;
const EXIT_NO_DATA: u8 = 3;

/// Scan chunk size (bounded memory, plan H1).
const CHUNK: usize = 64 * 1024;
/// Canary length bounds: long enough that every encoding has a distinctive stable run, short enough to bound memory.
const CANARY_MIN: usize = 16;
const CANARY_MAX: usize = 4096;
/// Argv guard thresholds (module doc).
const HEX_RUN: usize = 64;
const MIXED_RUN: usize = 20;

const PROFILE_DEVELOPMENT: &str = "development";
const CUSTODY_DEV: &str = "kms-custody-colocated-dev";

fn main() -> ExitCode {
    // `args_os`, so a non-UTF-8 argument is refused rather than panicking.
    let args: Vec<String> = match std::env::args_os()
        .skip(1)
        .map(|a| a.into_string())
        .collect()
    {
        Ok(a) => a,
        Err(_) => {
            eprintln!("kms-feasibility: arguments must be UTF-8");
            return ExitCode::from(EXIT_REFUSED);
        }
    };
    // SEAM-22 INV-KMS-13: a share or key never travels as an argument.
    if let Some(i) = args.iter().position(|a| secret_looking(a)) {
        eprintln!(
            "kms-feasibility: argument {} looks like a secret; secrets are read from a descriptor only",
            i + 1
        );
        return ExitCode::from(EXIT_REFUSED);
    }
    let code = match args.split_first() {
        Some((cmd, rest)) if cmd == "status" => cmd_status(rest),
        Some((cmd, rest)) if cmd == "scan" => cmd_scan(rest),
        Some((cmd, rest)) if cmd == "ceremony-selftest" => cmd_ceremony(rest),
        _ => {
            eprintln!(
                "usage: kms-feasibility status [--profile development] [--arena-bytes N]\n       \
                 kms-feasibility scan --canary-fd N [--planted P]... PATH...\n       \
                 kms-feasibility ceremony-selftest --k K --n N"
            );
            EXIT_REFUSED
        }
    };
    ExitCode::from(code)
}

// ---------------------------------------------------------------------------------------------------------------
// Argument guard and parsing

fn longest_run(s: &str, class: impl Fn(char) -> bool) -> (usize, String) {
    let mut best = String::new();
    let mut cur = String::new();
    for c in s.chars() {
        if class(c) {
            cur.push(c);
            if cur.len() > best.len() {
                best.clone_from(&cur);
            }
        } else {
            cur.clear();
        }
    }
    (best.chars().count(), best)
}

/// True when `arg` looks like a pasted secret (module doc rule).
fn secret_looking(arg: &str) -> bool {
    if longest_run(arg, |c| c.is_ascii_hexdigit()).0 >= HEX_RUN {
        return true;
    }
    arg.split('/').any(|component| {
        let mut run = String::new();
        let mut hit = false;
        for c in component.chars().chain(std::iter::once(' ')) {
            if c.is_ascii_alphanumeric() || c == '+' {
                run.push(c);
            } else {
                if run.len() >= MIXED_RUN
                    && run.chars().any(|x| x.is_ascii_digit())
                    && run.chars().any(|x| x.is_ascii_uppercase())
                    && run.chars().any(|x| x.is_ascii_lowercase())
                {
                    hit = true;
                }
                run.clear();
            }
        }
        hit
    })
}

/// Parsed options (`--name value` pairs in order) and positional arguments.
type Parsed = (Vec<(String, String)>, Vec<String>);

/// Splits `--name value` and `--name=value` options from positional arguments.
fn parse(args: &[String]) -> Result<Parsed, String> {
    let mut opts = Vec::new();
    let mut pos = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if let Some(name) = a.strip_prefix("--") {
            if let Some((n, v)) = name.split_once('=') {
                opts.push((n.to_owned(), v.to_owned()));
            } else {
                let v = it.next().ok_or_else(|| format!("--{name} needs a value"))?;
                opts.push((name.to_owned(), v.clone()));
            }
        } else {
            pos.push(a.clone());
        }
    }
    Ok((opts, pos))
}

fn one<'a>(opts: &'a [(String, String)], name: &str) -> Result<Option<&'a str>, String> {
    let mut found = opts.iter().filter(|(n, _)| n == name);
    let first = found.next().map(|(_, v)| v.as_str());
    if found.next().is_some() {
        return Err(format!("--{name} given twice"));
    }
    Ok(first)
}

fn known(opts: &[(String, String)], allowed: &[&str]) -> Result<(), String> {
    match opts.iter().find(|(n, _)| !allowed.contains(&n.as_str())) {
        Some((n, _)) => Err(format!("unknown option --{n}")),
        None => Ok(()),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Descriptor input

/// Reads a secret from inherited descriptor `fd` through `/dev/fd/N` (no `unsafe`). Errors on an unknown descriptor
/// and on a value outside `min..=max` bytes; never returns an empty secret. The buffer is preallocated so it never
/// reallocates (no stray copy) and is zeroized on drop.
fn read_fd_secret(fd: &str, min: usize, max: usize) -> Result<Zeroizing<Vec<u8>>, String> {
    let n: u32 = fd
        .parse()
        .map_err(|_| format!("descriptor `{fd}` is not a number"))?;
    let mut f = File::open(format!("/dev/fd/{n}")).map_err(|e| format!("descriptor {n}: {e}"))?;
    let cap = max.saturating_add(1);
    let mut buf = Zeroizing::new(Vec::with_capacity(cap));
    let limit = u64::try_from(cap).map_err(|_| "descriptor read limit".to_owned())?;
    (&mut f)
        .take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("descriptor {n}: {e}"))?;
    if buf.len() < min || buf.len() > max {
        return Err(format!(
            "descriptor {n}: value of {} bytes is outside {min}..={max}",
            buf.len()
        ));
    }
    Ok(buf)
}

// ---------------------------------------------------------------------------------------------------------------
// status

/// The arena pre-check: a request (rounded up to whole pages) above the soft memlock limit is refused before any
/// `mlock` is attempted. `None` is an unlimited soft limit.
fn arena_fits(requested: usize, page: usize, soft: Option<u64>) -> Result<u64, String> {
    let page = page.max(1);
    let pages = requested.div_ceil(page);
    let bytes = pages
        .checked_mul(page)
        .and_then(|b| u64::try_from(b).ok())
        .ok_or_else(|| "arena size overflows".to_owned())?;
    match soft {
        Some(limit) if bytes > limit => Err(format!(
            "arena of {bytes} bytes exceeds the memlock soft limit of {limit} bytes"
        )),
        _ => Ok(bytes),
    }
}

fn limit_text(v: Option<u64>) -> String {
    v.map_or_else(|| "unlimited".to_owned(), |b| b.to_string())
}

fn cmd_status(args: &[String]) -> u8 {
    let run = || -> Result<u8, String> {
        let (opts, pos) = parse(args)?;
        known(&opts, &["profile", "arena-bytes"])?;
        if !pos.is_empty() {
            return Err("status takes no positional arguments".to_owned());
        }
        let profile = one(&opts, "profile")?.unwrap_or(PROFILE_DEVELOPMENT);
        if profile != PROFILE_DEVELOPMENT {
            // SEAM-22 INV-KMS-27: M0 offers only the colocated development KMS (§3.22, D9), always reported as one.
            return Err(format!(
                "profile `{profile}` is not offered in M0; only `development`"
            ));
        }
        let requested: usize = one(&opts, "arena-bytes")?
            .unwrap_or("1048576")
            .parse()
            .map_err(|_| "--arena-bytes is not a number".to_owned())?;
        let page = rustix::param::page_size();
        let rl = rustix::process::getrlimit(rustix::process::Resource::Memlock);
        let facts = format!(
            "custody={CUSTODY_DEV} development_boundary=true auth_class=classical page_size={page} \
             memlock_soft={} memlock_hard={} arena_bytes={requested}",
            limit_text(rl.current),
            limit_text(rl.maximum)
        );
        // SEAM-22 INV-KMS-31: refuse rather than run with secrets in swappable or dumpable memory.
        let bytes = match arena_fits(requested, page, rl.current) {
            Ok(b) => b,
            Err(e) => {
                println!("{facts} arena=refused");
                return Err(e);
            }
        };
        match SecretArena::new(usize::try_from(bytes).unwrap_or(usize::MAX), 64) {
            Ok(_) => {
                println!("{facts} arena=locked");
                Ok(EXIT_OK)
            }
            Err(e) => {
                println!("{facts} arena=refused");
                Err(e.to_string())
            }
        }
    };
    run().unwrap_or_else(|e| {
        eprintln!("kms-feasibility status: {e}");
        EXIT_REFUSED
    })
}

// ---------------------------------------------------------------------------------------------------------------
// scan

/// One encoded form of the canary. The bytes are derived from the canary, so they are zeroized too (plan M2).
struct Pattern {
    name: &'static str,
    bytes: Zeroizing<Vec<u8>>,
}

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64(input: &[u8], alphabet: &[u8; 64]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(
        input.len().div_ceil(3).saturating_mul(4),
    ));
    let sym = |v: u32| alphabet.get((v & 0x3f) as usize).copied().unwrap_or(b'?');
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk.first().copied().unwrap_or(0));
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let v = (b0 << 16) | (b1 << 8) | b2;
        out.push(sym(v >> 18));
        out.push(sym(v >> 12));
        out.push(if chunk.len() > 1 { sym(v >> 6) } else { b'=' });
        out.push(if chunk.len() > 2 { sym(v) } else { b'=' });
    }
    out
}

/// The base64 characters that depend only on the canary when it sits `align` bytes into the encoded data: encode it
/// with two different fillers around it and keep the longest run where the encodings agree. A character that covers
/// any filler bit differs between the all-zero and the all-one filler, so the run is exactly the canary-only part.
fn b64_stable(canary: &[u8], align: usize, alphabet: &[u8; 64]) -> Zeroizing<Vec<u8>> {
    let framed = |fill: u8| {
        let mut v = Zeroizing::new(Vec::with_capacity(
            canary.len().saturating_add(align).saturating_add(3),
        ));
        v.extend(std::iter::repeat_n(fill, align));
        v.extend_from_slice(canary);
        v.extend(std::iter::repeat_n(fill, 3));
        base64(&v, alphabet)
    };
    let a = framed(0x00);
    let b = framed(0xff);
    let (mut best_start, mut best_len, mut start, mut len) = (0usize, 0usize, 0usize, 0usize);
    for (i, (x, y)) in a.iter().zip(b.iter()).enumerate() {
        if x == y {
            if len == 0 {
                start = i;
            }
            len += 1;
            if len > best_len {
                best_start = start;
                best_len = len;
            }
        } else {
            len = 0;
        }
    }
    Zeroizing::new(
        a.get(best_start..best_start.saturating_add(best_len))
            .map(<[u8]>::to_vec)
            .unwrap_or_default(),
    )
}

fn hex(input: &[u8], upper: bool) -> Zeroizing<Vec<u8>> {
    let digits: &[u8; 16] = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let mut out = Zeroizing::new(Vec::with_capacity(input.len().saturating_mul(2)));
    for b in input {
        out.push(digits.get(usize::from(b >> 4)).copied().unwrap_or(b'?'));
        out.push(digits.get(usize::from(b & 0x0f)).copied().unwrap_or(b'?'));
    }
    out
}

fn patterns(canary: &[u8]) -> Vec<Pattern> {
    let mut p = vec![
        Pattern {
            name: "raw",
            bytes: Zeroizing::new(canary.to_vec()),
        },
        Pattern {
            name: "hex-lower",
            bytes: hex(canary, false),
        },
        Pattern {
            name: "hex-upper",
            bytes: hex(canary, true),
        },
    ];
    const STD: [&str; 3] = ["b64-a0", "b64-a1", "b64-a2"];
    const URL: [&str; 3] = ["b64url-a0", "b64url-a1", "b64url-a2"];
    for (align, (s, u)) in STD.iter().zip(URL.iter()).enumerate() {
        p.push(Pattern {
            name: s,
            bytes: b64_stable(canary, align, B64_STD),
        });
        p.push(Pattern {
            name: u,
            bytes: b64_stable(canary, align, B64_URL),
        });
    }
    p
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// Searches a stream in `chunk`-byte reads, carrying the last (longest pattern - 1) bytes into the next window, so a
/// match across a chunk boundary is found and memory stays at `chunk + carry` bytes.
fn scan_reader(
    mut r: impl Read,
    pats: &[Pattern],
    chunk: usize,
) -> io::Result<BTreeSet<&'static str>> {
    let chunk = chunk.max(1);
    let carry = pats
        .iter()
        .map(|p| p.bytes.len())
        .max()
        .unwrap_or(1)
        .saturating_sub(1);
    let mut window = Zeroizing::new(Vec::with_capacity(chunk.saturating_add(carry)));
    let mut block = Zeroizing::new(vec![0u8; chunk]);
    let mut found = BTreeSet::new();
    loop {
        let n = r.read(&mut block)?;
        if n == 0 {
            return Ok(found);
        }
        window.extend_from_slice(block.get(..n).unwrap_or_default());
        for p in pats {
            if !found.contains(p.name) && contains(&window, &p.bytes) {
                found.insert(p.name);
            }
        }
        let drop_to = window.len().saturating_sub(carry);
        window.drain(..drop_to);
    }
}

/// Every regular file under `root`; symbolic links are not followed, other file types are skipped.
fn walk(root: &Path, files: &mut Vec<PathBuf>, skipped: &mut usize, errors: &mut Vec<String>) {
    match fs::symlink_metadata(root) {
        Ok(m) if m.is_dir() => match fs::read_dir(root) {
            Ok(entries) => {
                let mut children: Vec<PathBuf> = Vec::new();
                for e in entries {
                    match e {
                        Ok(e) => children.push(e.path()),
                        Err(err) => errors.push(format!("{}: {err}", root.display())),
                    }
                }
                children.sort();
                for c in children {
                    walk(&c, files, skipped, errors);
                }
            }
            Err(err) => errors.push(format!("{}: {err}", root.display())),
        },
        Ok(m) if m.is_file() => files.push(root.to_path_buf()),
        Ok(_) => *skipped += 1,
        Err(err) => errors.push(format!("{}: {err}", root.display())),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Clean,
    Found,
    NoData,
}

/// The scan proper, independent of argv and descriptors (so the tests drive it directly).
fn scan(
    canary: &[u8],
    planted: &[PathBuf],
    roots: &[PathBuf],
    chunk: usize,
    report: &mut Vec<String>,
) -> Verdict {
    let pats = patterns(canary);
    let (mut files, mut skipped, mut errors) = (Vec::new(), 0usize, Vec::new());
    for r in roots {
        walk(r, &mut files, &mut skipped, &mut errors);
    }
    let mut planted_hits: Vec<BTreeSet<&'static str>> = vec![BTreeSet::new(); planted.len()];
    let mut planted_seen = vec![false; planted.len()];
    let mut foreign = false;
    for f in &files {
        let hits = match File::open(f).and_then(|h| scan_reader(h, &pats, chunk)) {
            Ok(h) => h,
            Err(err) => {
                errors.push(format!("{}: {err}", f.display()));
                continue;
            }
        };
        let mut is_planted = false;
        for (i, p) in planted.iter().enumerate() {
            if f.starts_with(p) {
                is_planted = true;
                if let Some(seen) = planted_seen.get_mut(i) {
                    *seen = true;
                }
                if let Some(set) = planted_hits.get_mut(i) {
                    set.extend(hits.iter().copied());
                }
            }
        }
        if !is_planted && !hits.is_empty() {
            foreign = true;
            let forms: Vec<&str> = hits.iter().copied().collect();
            report.push(format!(
                "found path={} forms={}",
                f.display(),
                forms.join(",")
            ));
        }
    }
    report.insert(
        0,
        format!(
            "scan files={} skipped={skipped} unreadable={}",
            files.len(),
            errors.len()
        ),
    );
    for e in &errors {
        report.push(format!("unreadable {e}"));
    }
    let mut planted_ok = true;
    for ((p, hits), seen) in planted.iter().zip(&planted_hits).zip(&planted_seen) {
        let forms: Vec<&str> = hits.iter().copied().collect();
        let state = if !seen {
            "not-scanned".to_owned()
        } else if forms.is_empty() {
            "none".to_owned()
        } else {
            forms.join(",")
        };
        report.push(format!("planted path={} found={state}", p.display()));
        planted_ok &= *seen && !hits.is_empty();
    }
    // F17: a scan that cannot find its planted canary, or could not read a file, proves nothing.
    let v = if !planted_ok || !errors.is_empty() {
        Verdict::NoData
    } else if foreign {
        Verdict::Found
    } else {
        Verdict::Clean
    };
    report.push(format!(
        "verdict={}",
        match v {
            Verdict::Clean => "CLEAN",
            Verdict::Found => "FOUND",
            Verdict::NoData => "NO_DATA",
        }
    ));
    v
}

fn cmd_scan(args: &[String]) -> u8 {
    let run = || -> Result<u8, String> {
        let (opts, pos) = parse(args)?;
        known(&opts, &["canary-fd", "planted"])?;
        let fd = one(&opts, "canary-fd")?.ok_or("--canary-fd is required")?;
        if pos.is_empty() {
            return Err("scan needs at least one PATH".to_owned());
        }
        let canary = read_fd_secret(fd, CANARY_MIN, CANARY_MAX)?;
        let planted: Vec<PathBuf> = opts
            .iter()
            .filter(|(n, _)| n == "planted")
            .map(|(_, v)| PathBuf::from(v))
            .collect();
        let roots: Vec<PathBuf> = pos.iter().map(PathBuf::from).collect();
        let mut report = Vec::new();
        let v = scan(&canary, &planted, &roots, CHUNK, &mut report);
        for line in report {
            println!("{line}");
        }
        Ok(match v {
            Verdict::Clean => EXIT_OK,
            Verdict::Found => EXIT_FOUND_OR_FAILED,
            Verdict::NoData => EXIT_NO_DATA,
        })
    };
    run().unwrap_or_else(|e| {
        eprintln!("kms-feasibility scan: {e}");
        EXIT_REFUSED
    })
}

// ---------------------------------------------------------------------------------------------------------------
// ceremony-selftest

#[derive(Debug, PartialEq, Eq)]
enum Clause {
    Pass,
    Fail(String),
    NotApplicable(&'static str),
}

/// What survives "seal": wrapped escrows, commitments and contexts. No secret.
struct Sealed {
    k: u8,
    sek_ctx: EscrowContext,
    canary_ctx: EscrowContext,
    sek_wrapped: Vec<u8>,
    canary_wrapped: Vec<u8>,
    sek_commit: [u8; 32],
    canary_commit: [u8; 32],
}

fn copy_share(s: &Share) -> Result<Share, String> {
    Share::decode(s.encode().as_slice()).map_err(|e| format!("share copy: {e:?}"))
}

fn corrupt_share(s: &Share) -> Result<Share, String> {
    let mut bytes = s.encode();
    if let Some(b) = bytes.get_mut(1) {
        *b ^= 0x01; // flip one y bit; x is kept so the share is attributed by its own x
    }
    Share::decode(bytes.as_slice()).map_err(|e| format!("share corrupt: {e:?}"))
}

/// Genesis then seal: returns the shares (the only path to ARR) and the sealed, secret-free state.
fn genesis(params: ShamirParams, rng: &SystemRandom) -> Result<(Vec<Share>, Sealed), String> {
    // SEAM-22 INV-KMS-31: secrets live in the locked, non-dumpable arena.
    let page = rustix::param::page_size();
    let arena = SecretArena::new(page, SECRET_LEN).map_err(|e| e.to_string())?;
    let mut arr = arena.alloc().map_err(|e| e.to_string())?;
    let mut sek = arena.alloc().map_err(|e| e.to_string())?;
    let mut canary = arena.alloc().map_err(|e| e.to_string())?;
    for slot in [&mut arr, &mut sek, &mut canary] {
        slot.fill(|b| rng.fill(b))
            .ok_or("arena slot unavailable")?
            .map_err(|_| "system random failed".to_owned())?;
    }
    let mut id = [0u8; 16];
    rng.fill(&mut id)
        .map_err(|_| "system random failed".to_owned())?;
    let authority_id = Id16(id);
    let ctx = |secret| EscrowContext {
        authority_id,
        authority_epoch: 1,
        secret,
        recovery_generation: 1,
    };
    let sek_ctx = ctx(EscrowSecret::Sek {
        generation: NonZeroU32::MIN,
    });
    let canary_ctx = ctx(EscrowSecret::Canary);
    // A slot of any other length is an error, never a zero-filled key (fail closed).
    let as_key = |b: &[u8]| -> Option<Zeroizing<[u8; KEY_LEN]>> {
        let mut k = Zeroizing::new([0u8; KEY_LEN]);
        (b.len() == KEY_LEN).then(|| {
            k.copy_from_slice(b);
            k
        })
    };
    let key_of = |slot: &nv_stx_kms_core::secret_memory::SecretSlot| {
        slot.expose(as_key)
            .flatten()
            .ok_or("arena slot unavailable or not 32 bytes")
    };
    let arr_key = key_of(&arr)?;
    let sek_key = key_of(&sek)?;
    let canary_key = key_of(&canary)?;
    let shares = shamir::split(&arr_key, params, rng).map_err(|e| format!("split: {e:?}"))?;
    // SEAM-22 INV-KMS-41: ARR wraps only escrow material (SEK and the canary here).
    let sealed = Sealed {
        k: params.k(),
        sek_wrapped: kwp_ctx_v1_wrap(&arr_key, &sek_ctx, sek_key.as_slice())
            .map_err(|e| format!("wrap: {e:?}"))?,
        canary_wrapped: kwp_ctx_v1_wrap(&arr_key, &canary_ctx, canary_key.as_slice())
            .map_err(|e| format!("wrap: {e:?}"))?,
        sek_commit: commitment(sek_key.as_slice(), &sek_ctx),
        canary_commit: commitment(canary_key.as_slice(), &canary_ctx),
        sek_ctx,
        canary_ctx,
    };
    // "Seal": every secret is dropped here (the slots zeroize on drop, the copies are Zeroizing).
    drop((arr_key, sek_key, canary_key, arr, sek, canary));
    Ok((shares, sealed))
}

/// Officer-ceremony unseal: reconstruct ARR, checked by the canary escrow (the §3.14 recovery-test mechanism), then
/// unwrap the SEK escrow and verify its commitment. Returns the x values attributed as wrong.
fn unseal(sealed: &Sealed, shares: &[Share]) -> Result<Vec<u8>, ShamirError> {
    let check = |cand: &[u8; SECRET_LEN]| {
        kwp_ctx_v1_unwrap(cand, &sealed.canary_ctx, &sealed.canary_wrapped)
            .map(|c| verify_commitment(c.as_slice(), &sealed.canary_ctx, &sealed.canary_commit))
            .unwrap_or(false)
    };
    let combined = shamir::combine_verified(shares, sealed.k, check)?;
    let sek = kwp_ctx_v1_unwrap(&combined.secret, &sealed.sek_ctx, &sealed.sek_wrapped)
        .map_err(|_| ShamirError::CommitmentMismatch)?;
    if !verify_commitment(sek.as_slice(), &sealed.sek_ctx, &sealed.sek_commit) {
        return Err(ShamirError::CommitmentMismatch);
    }
    Ok(combined.rejected)
}

fn ceremony(k: u8, n: u8) -> Result<Vec<(&'static str, Clause)>, String> {
    let params = if k == 1 && n == 1 {
        ShamirParams::development()
    } else {
        ShamirParams::production(k, n).map_err(|e| format!("parameters: {e:?}"))?
    };
    let rng = SystemRandom::new();
    let (shares, sealed) = genesis(params, &rng)?;
    let take = |idx: &[usize]| -> Result<Vec<Share>, String> {
        idx.iter()
            .map(|&i| {
                shares
                    .get(i)
                    .ok_or_else(|| format!("no share {i}"))
                    .and_then(copy_share)
            })
            .collect()
    };
    let ku = usize::from(k);
    let first_k: Vec<usize> = (0..ku).collect();
    let mut out = Vec::new();

    // k-1 cannot unseal.
    out.push((
        "k_minus_1_cannot_unseal",
        if k == 1 {
            Clause::NotApplicable("k = 1")
        } else {
            match unseal(&sealed, &take(&first_k[..ku - 1])?) {
                Err(ShamirError::Insufficient { .. }) => Clause::Pass,
                other => Clause::Fail(format!("{other:?}")),
            }
        },
    ));
    // k can.
    out.push((
        "k_unseal",
        match unseal(&sealed, &take(&first_k)?) {
            Ok(rejected) if rejected.is_empty() => Clause::Pass,
            other => Clause::Fail(format!("{other:?}")),
        },
    ));
    // A duplicate does not count toward k (k-1 distinct plus a duplicate), and is harmless with k distinct.
    out.push((
        "duplicate_not_counted",
        if k == 1 {
            Clause::NotApplicable("k = 1")
        } else {
            let mut idx: Vec<usize> = first_k[..ku - 1].to_vec();
            idx.push(0);
            match unseal(&sealed, &take(&idx)?) {
                Err(ShamirError::Insufficient { .. }) => Clause::Pass,
                other => Clause::Fail(format!("{other:?}")),
            }
        },
    ));
    out.push(("duplicate_with_k_distinct_unseals", {
        let mut idx = first_k.clone();
        idx.push(0);
        match unseal(&sealed, &take(&idx)?) {
            Ok(rejected) if rejected.is_empty() => Clause::Pass,
            other => Clause::Fail(format!("{other:?}")),
        }
    }));
    // A corrupted share among k+1 is attributed by its x, and the ceremony still unseals.
    out.push((
        "corrupted_share_attributed",
        if usize::from(n) <= ku {
            Clause::NotApplicable("n = k leaves no spare share")
        } else {
            let mut set = vec![corrupt_share(shares.first().ok_or("no share")?)?];
            set.extend(take(&(1..=ku).collect::<Vec<_>>())?);
            let bad_x = set.first().map(Share::x).unwrap_or(0);
            match unseal(&sealed, &set) {
                Ok(rejected) if rejected == vec![bad_x] => Clause::Pass,
                other => Clause::Fail(format!("{other:?}")),
            }
        },
    ));
    // The SEK escrow cannot be opened under the canary's context (context binding, CT-KMS-05 property).
    out.push(("wrong_context_refused", {
        let check = |_: &[u8; SECRET_LEN]| true;
        match shamir::combine_verified(&take(&first_k)?, k, check) {
            Ok(c) => match kwp_ctx_v1_unwrap(&c.secret, &sealed.canary_ctx, &sealed.sek_wrapped) {
                Err(_) => Clause::Pass,
                Ok(_) => Clause::Fail("SEK escrow opened under the canary context".to_owned()),
            },
            Err(e) => Clause::Fail(format!("{e:?}")),
        }
    }));
    Ok(out)
}

fn cmd_ceremony(args: &[String]) -> u8 {
    let run = || -> Result<u8, String> {
        let (opts, pos) = parse(args)?;
        known(&opts, &["k", "n"])?;
        if !pos.is_empty() {
            return Err("ceremony-selftest takes no positional arguments".to_owned());
        }
        let num = |name: &str| -> Result<u8, String> {
            one(&opts, name)?
                .ok_or_else(|| format!("--{name} is required"))?
                .parse()
                .map_err(|_| format!("--{name} is not a number in 1..=16"))
        };
        let (k, n) = (num("k")?, num("n")?);
        let clauses = ceremony(k, n)?;
        let mut ok = true;
        for (name, c) in &clauses {
            let text = match c {
                Clause::Pass => "pass".to_owned(),
                Clause::Fail(why) => {
                    ok = false;
                    format!("FAIL ({why})")
                }
                Clause::NotApplicable(why) => format!("n/a ({why})"),
            };
            println!("ceremony k={k} n={n} clause={name} result={text}");
        }
        println!(
            "ceremony arr_commitment=not-computed (its context bytes are not fixed in SEAM-22 yet; slice 1b) \
             custody={CUSTODY_DEV} development_boundary=true verdict={}",
            if ok { "PASS" } else { "FAIL" }
        );
        Ok(if ok { EXIT_OK } else { EXIT_FOUND_OR_FAILED })
    };
    run().unwrap_or_else(|e| {
        eprintln!("kms-feasibility ceremony-selftest: {e}");
        EXIT_REFUSED
    })
}

// ---------------------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> TempDir {
            static N: AtomicUsize = AtomicUsize::new(0);
            let p = std::env::temp_dir().join(format!(
                "kms-feasibility-{tag}-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&p).unwrap();
            TempDir(p)
        }
        fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
            let p = self.0.join(name);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&p, bytes).unwrap();
            p
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    struct Hit {
        form: String,
        start: usize,
        len: usize,
        hay: Vec<u8>,
    }
    struct Group {
        canary: Vec<u8>,
        hits: Vec<Hit>,
        misses: Vec<(String, Vec<u8>)>,
    }

    /// The independent reference's vectors (tools/fixture-ref/canary_scan_ref.py).
    fn vectors() -> Vec<Group> {
        let text = fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/canary-scan-v1.txt"),
        )
        .unwrap();
        let mut groups: Vec<Group> = Vec::new();
        for line in text
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
        {
            let f: Vec<&str> = line.split(' ').collect();
            match f[0] {
                "canary" => groups.push(Group {
                    canary: unhex(f[1]),
                    hits: vec![],
                    misses: vec![],
                }),
                "hit" => groups.last_mut().unwrap().hits.push(Hit {
                    form: f[1].to_owned(),
                    start: f[2].parse().unwrap(),
                    len: f[3].parse().unwrap(),
                    hay: unhex(f[4]),
                }),
                "miss" => groups
                    .last_mut()
                    .unwrap()
                    .misses
                    .push((f[1].to_owned(), unhex(f[2]))),
                other => panic!("unknown vector line {other}"),
            }
        }
        assert_eq!(groups.len(), 2);
        groups
    }

    fn scan_bytes(canary: &[u8], data: &[u8], chunk: usize) -> BTreeSet<&'static str> {
        scan_reader(data, &patterns(canary), chunk).unwrap()
    }

    #[test]
    fn ct_kms_13_scanner_matches_the_reference_vectors() {
        let mut hits = 0;
        let mut misses = 0;
        for g in vectors() {
            let pats = patterns(&g.canary);
            for h in &g.hits {
                // The Rust pattern equals the reference's span (two independent derivations).
                let p = pats.iter().find(|p| p.name == h.form).unwrap();
                assert_eq!(
                    p.bytes.as_slice(),
                    &h.hay[h.start..h.start + h.len],
                    "pattern {}",
                    h.form
                );
                // PRESERVE: every reference form at every alignment is found, by name.
                assert!(
                    scan_bytes(&g.canary, &h.hay, CHUNK).contains(h.form.as_str()),
                    "hit {}",
                    h.form
                );
                hits += 1;
            }
            for (label, hay) in &g.misses {
                // DENY: near misses (one canary byte flipped) and noise report nothing.
                assert!(scan_bytes(&g.canary, hay, CHUNK).is_empty(), "miss {label}");
                misses += 1;
            }
        }
        // The reference file holds 26 hit and 20 miss lines; a truncated or emptied file fails here.
        assert_eq!((hits, misses), (26, 20));
    }

    #[test]
    fn ct_kms_13_scanner_finds_across_chunk_boundaries() {
        for g in vectors() {
            for h in &g.hits {
                // Straddle a 64 KiB boundary: the pattern starts before it and ends after it.
                let pad = CHUNK - h.start - h.len / 2;
                let mut data = vec![b'\n'; pad];
                data.extend_from_slice(&h.hay);
                assert!(
                    scan_bytes(&g.canary, &data, CHUNK).contains(h.form.as_str()),
                    "straddle {}",
                    h.form
                );
                // Paired: the same data inside one chunk.
                assert!(scan_bytes(&g.canary, &data, 2 * CHUNK).contains(h.form.as_str()));
                // And with tiny chunks, which exercises the carry on every read.
                assert!(
                    scan_bytes(&g.canary, &h.hay, 7).contains(h.form.as_str()),
                    "chunk 7 {}",
                    h.form
                );
            }
            for (label, hay) in &g.misses {
                let mut data = vec![b'\n'; CHUNK - hay.len() / 2];
                data.extend_from_slice(hay);
                assert!(
                    scan_bytes(&g.canary, &data, CHUNK).is_empty(),
                    "straddle miss {label}"
                );
                assert!(
                    scan_bytes(&g.canary, hay, 7).is_empty(),
                    "chunk 7 miss {label}"
                );
            }
        }
    }

    #[test]
    fn ct_kms_13_scan_verdicts() {
        let g = vectors().remove(0);
        let hex_hit = g.hits.iter().find(|h| h.form == "hex-lower").unwrap();
        let d = TempDir::new("verdict");
        d.file("state/clean.bin", b"nothing to see");
        let log = d.file("logs/kms.log", &hex_hit.hay);
        let file = d.file("state/planted.bin", &g.canary);
        let roots = vec![d.0.clone()];
        let mut r = Vec::new();
        // PRESERVE: planted canaries found, nothing else: CLEAN.
        assert_eq!(
            scan(
                &g.canary,
                &[log.clone(), file.clone()],
                &roots,
                CHUNK,
                &mut r
            ),
            Verdict::Clean
        );
        assert!(
            r.iter()
                .any(|l| l.starts_with("planted path=") && l.contains("hex-lower"))
        );
        // DENY: the canary outside a planted path: FOUND.
        r.clear();
        assert_eq!(
            scan(&g.canary, std::slice::from_ref(&log), &roots, CHUNK, &mut r),
            Verdict::Found
        );
        assert!(r.iter().any(|l| l.starts_with("found path=")
            && l.contains("planted.bin")
            && l.contains("raw")));
        // DENY: a planted path without the canary: NO_DATA.
        let empty = d.file("logs/empty.log", b"no canary here");
        r.clear();
        assert_eq!(
            scan(&g.canary, &[empty, file.clone()], &roots, CHUNK, &mut r),
            Verdict::NoData
        );
        // DENY: a planted path that was not scanned proves nothing: NO_DATA.
        let other = TempDir::new("outside");
        let outside = other.file("x.log", &g.canary);
        r.clear();
        assert_eq!(
            scan(&g.canary, &[outside, file], &roots, CHUNK, &mut r),
            Verdict::NoData
        );
        // No line ever carries the canary (raw or hex).
        let canary_hex = String::from_utf8(hex(&g.canary, false).to_vec()).unwrap();
        assert!(r.iter().all(|l| !l.contains(&canary_hex)));
    }

    #[test]
    fn inv_kms_13_argv_guard_refuses_secret_looking_arguments() {
        let hex64 = "ab".repeat(32);
        let b64 = "kdI6hwgRAwQPbPBZzF31zKhTu1yhrXPq44PZ8yN01DMPbzWm"; // a 33-byte share in base64, no '/'
        // DENY
        assert!(secret_looking(&hex64));
        assert!(secret_looking(&format!("--share={hex64}")));
        assert!(secret_looking(b64));
        assert!(secret_looking(&format!("--x={b64}")));
        assert!(secret_looking(&format!("/tmp/{b64}/y")));
        // PRESERVE
        for ok in [
            "scan",
            "--canary-fd",
            "3",
            "--planted=/var/lib/nv-stx/dev/kms/logs/kms.log",
            "/home/developer/src/nv-stx7/crates/nv-stx-kms-core/tests",
            "evidence/verification/2026/kms-svc-leaf-audit-seal.json",
            "PLANS/implementation/notes/WP-M0-16-impl-plan-tasks-1-3.md",
            &"ab".repeat(31),
        ] {
            assert!(!secret_looking(ok), "{ok}");
        }
    }

    #[test]
    fn inv_kms_13_secrets_come_from_descriptors_only() {
        let d = TempDir::new("fd");
        let p = d.file("canary", &[7u8; 33]);
        let f = File::open(&p).unwrap();
        let fd = f.as_raw_fd().to_string();
        // PRESERVE: a real descriptor yields the exact bytes.
        assert_eq!(
            read_fd_secret(&fd, CANARY_MIN, CANARY_MAX)
                .unwrap()
                .as_slice(),
            &[7u8; 33]
        );
        // DENY: an unknown descriptor, a non-number, a too-short and a too-long value.
        assert!(read_fd_secret("999999", CANARY_MIN, CANARY_MAX).is_err());
        assert!(read_fd_secret("three", CANARY_MIN, CANARY_MAX).is_err());
        let short = File::open(d.file("short", &[1u8; 15])).unwrap();
        assert!(read_fd_secret(&short.as_raw_fd().to_string(), CANARY_MIN, CANARY_MAX).is_err());
        let mut long = File::create(d.0.join("long")).unwrap();
        long.write_all(&vec![1u8; CANARY_MAX + 1]).unwrap();
        let long = File::open(d.0.join("long")).unwrap();
        assert!(read_fd_secret(&long.as_raw_fd().to_string(), CANARY_MIN, CANARY_MAX).is_err());
    }

    #[test]
    fn inv_kms_31_arena_refused_above_the_soft_limit() {
        // DENY: above the soft limit, refused before any mlock (rounded up to whole pages).
        assert!(arena_fits(2 << 20, 4096, Some(1 << 20)).is_err());
        assert!(arena_fits((1 << 20) + 1, 4096, Some(1 << 20)).is_err());
        // PRESERVE: within the limit, or unlimited.
        assert_eq!(arena_fits(1 << 20, 4096, Some(1 << 20)).unwrap(), 1 << 20);
        assert_eq!(arena_fits(1, 4096, None).unwrap(), 4096);
        // PRESERVE at the real limit: one page locks on this host.
        let page = rustix::param::page_size();
        let soft = rustix::process::getrlimit(rustix::process::Resource::Memlock).current;
        arena_fits(page, page, soft).unwrap();
        SecretArena::new(page, 32).unwrap();
    }

    fn all_pass(k: u8, n: u8) -> Vec<(&'static str, Clause)> {
        let clauses = ceremony(k, n).unwrap();
        for (name, c) in &clauses {
            assert!(!matches!(c, Clause::Fail(_)), "k={k} n={n} {name}: {c:?}");
        }
        clauses
    }

    #[test]
    fn ct_kms_14_ceremony_clauses_hold() {
        // 2-of-3 (the SEAM-22 §9 test set): every clause applies and passes.
        let c = all_pass(2, 3);
        assert!(c.iter().all(|(_, c)| *c == Clause::Pass), "{c:?}");
        assert_eq!(c.len(), 6);
        // 3-of-5 and the k = n = 1 development profile.
        let c = all_pass(3, 5);
        assert!(c.iter().all(|(_, c)| *c == Clause::Pass), "{c:?}");
        let c = all_pass(1, 1);
        assert!(
            c.iter()
                .any(|(n, c)| *n == "k_unseal" && *c == Clause::Pass)
        );
        // Production parameters below the floor are refused (k = 1 with n = 3).
        assert!(ceremony(1, 3).is_err());
    }
}
