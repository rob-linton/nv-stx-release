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
//! - `wipe --state-dir D --verified-copy M --ausk-public P` and `restore --state-dir D --from M --ausk-public P`:
//!   method §4 steps 6 and 7 for the escrow part (EX-M0-13 single-card rehearsal). `wipe` removes only this tool's
//!   `unseal/` state, only after M verifies and matches the live manifest's SHA-256, and refuses a directory
//!   holding anything else; `restore` reinstates a manifest copy only after its AuSK signature and
//!   release floor check, never over an existing one (`wipe_core`, `restore_core`).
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

use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_kms_core::hierarchy::{
    ArrCommitContext, EscrowContext, EscrowSecret, Id16, KEY_LEN, commitment, kwp_ctx_v1_unwrap,
    kwp_ctx_v1_wrap, verify_commitment,
};
use nv_stx_kms_core::seal::manifest::{
    EscrowRecord, EscrowScope, OfficerEntry, PinnedKey, ReleaseFloor, SecretKind, UnsealManifest,
    WRAPPED_LEN,
};
use nv_stx_kms_core::seal::shamir::{self, SECRET_LEN, ShamirError, ShamirParams, Share};
use nv_stx_kms_core::secret_memory::SecretArena;
use nv_stx_kms_proto::registry::SigAlg;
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
        Some((cmd, rest)) if cmd == "genesis" => cmd_genesis(rest),
        Some((cmd, rest)) if cmd == "unseal" => cmd_unseal(rest),
        Some((cmd, rest)) if cmd == "wipe" => cmd_wipe(rest),
        Some((cmd, rest)) if cmd == "restore" => cmd_restore(rest),
        _ => {
            eprintln!(
                "usage: kms-feasibility status [--profile development] [--arena-bytes N]\n       \
                 kms-feasibility scan --canary-fd N [--planted P]... PATH...\n       \
                 kms-feasibility ceremony-selftest --k K --n N\n       \
                 kms-feasibility genesis --state-dir D --k K --n N --share-out-fd F... --ausk-public-out P\n       \
                 kms-feasibility unseal --state-dir D --ausk-public P --share-fd F...\n       \
                 kms-feasibility wipe --state-dir D --verified-copy M --ausk-public P\n       \
                 kms-feasibility restore --state-dir D --from M --ausk-public P"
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
fn selftest_genesis(
    params: ShamirParams,
    rng: &SystemRandom,
) -> Result<(Vec<Share>, Sealed), String> {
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
    let (shares, sealed) = selftest_genesis(params, &rng)?;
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
// genesis and unseal across processes (slice 2)
//
// Genesis generates ARR, SEK (generation 1), the canary and an AuSK ECDSA P-384 key, writes the shares to
// descriptors, the AuSK public key (the development trust anchor, SEAM-22 §3.18) to a file, and the signed unseal
// manifest (SEAM-22 §3.14) to `<state-dir>/unseal/manifest.v1`; then it exits, which is the seal: nothing secret is
// persisted. This slice persists no SEK-encrypted state (the state-store records are not encoded yet), so the AuSK
// private key is dropped after signing, and unseal verifies the manifest against the pinned public key. Unseal
// reconstructs ARR from shares read from descriptors, checks `arr_commitment`, unwraps SEK and the canary, verifies
// the AuSK signature and the release floor, and drops everything.

/// The artifact name this tool writes into `min_software` and accepts.
const TOOL_ARTIFACT: &str = "kms-feasibility";
/// This build's SEAM-19 `security_version`; a manifest whose floor is higher is refused (INV-KMS-29).
const TOOL_SECURITY_VERSION: u32 = 1;
/// Largest manifest this tool reads (a 16-officer, 64-escrow, 2-signature manifest is well under it).
const MANIFEST_MAX: u64 = 1 << 20;

/// What genesis reports (no secret).
#[derive(Debug)]
struct GenesisReport {
    authority_id: Id16,
    ausk_key_id: Id16,
    manifest: PathBuf,
}

/// What unseal reports (no secret).
#[derive(Debug, PartialEq, Eq)]
struct UnsealReport {
    authority_id: Id16,
    epoch: u32,
    recovery_generation: u64,
    threshold: u8,
    share_count: u8,
    rejected: Vec<u8>,
}

fn hex16(id: &Id16) -> String {
    id.0.iter().map(|b| format!("{b:02x}")).collect()
}

fn random_id(rng: &SystemRandom) -> Result<Id16, String> {
    loop {
        let mut b = [0u8; 16];
        rng.fill(&mut b)
            .map_err(|_| "system random failed".to_owned())?;
        if b != [0u8; 16] {
            return Ok(Id16(b));
        }
    }
}

/// Opens descriptor `fd` for a share, under SEAM-22 §3.14 ("only to a descriptor or a 0600 file, never to the
/// terminal"): descriptors 0-2, character devices (terminals) and group- or other-accessible regular files are refused.
fn share_sink(fd: &str) -> Result<File, String> {
    let n: u32 = fd
        .parse()
        .map_err(|_| format!("descriptor `{fd}` is not a number"))?;
    if n <= 2 {
        return Err(format!(
            "descriptor {n} is refused: a share never goes to stdin, stdout or stderr"
        ));
    }
    let path = format!("/dev/fd/{n}");
    let meta = fs::metadata(&path).map_err(|e| format!("descriptor {n}: {e}"))?;
    // SEAM-22 INV-KMS-13: a share is never written where a terminal or another user could read it.
    if meta.file_type().is_char_device() {
        return Err(format!(
            "descriptor {n} is a character device (a terminal?); refused"
        ));
    }
    if meta.is_file() && meta.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "descriptor {n} is a file readable by group or others; it must be 0600"
        ));
    }
    OpenOptions::new()
        .write(true)
        .open(&path)
        .map_err(|e| format!("descriptor {n}: {e}"))
}

/// Publishes `bytes` at `path` atomically and durably, never replacing an existing file: write a temporary file
/// (`O_EXCL`, mode `mode`), fsync it, hard-link it to the final name (fails if that exists), remove the temporary
/// name and fsync the directory.
fn publish_no_clobber(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    let dir = path.parent().ok_or("path has no directory")?;
    let tmp = path.with_extension("tmp");
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    let written = f.write_all(bytes).and_then(|()| f.sync_all());
    drop(f);
    let linked = written.and_then(|()| fs::hard_link(&tmp, path));
    let removed = fs::remove_file(&tmp);
    linked.map_err(|e| format!("{}: {e}", path.display()))?;
    removed.map_err(|e| format!("{}: {e}", tmp.display()))?;
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| format!("{}: {e}", dir.display()))
}

fn manifest_path(state_dir: &Path) -> PathBuf {
    state_dir.join("unseal").join("manifest.v1")
}

/// Genesis proper (argv-free, so the tests drive it with plain files).
fn genesis_core(
    state_dir: &Path,
    params: ShamirParams,
    mut sinks: Vec<File>,
    ausk_public_out: &Path,
    security_version: u32,
) -> Result<GenesisReport, String> {
    if sinks.len() != usize::from(params.n()) {
        return Err(format!(
            "{} share descriptors for n = {}",
            sinks.len(),
            params.n()
        ));
    }
    let manifest_file = manifest_path(state_dir);
    if fs::symlink_metadata(&manifest_file).is_ok() {
        return Err(format!(
            "{} exists; genesis never replaces a manifest",
            manifest_file.display()
        ));
    }
    let unseal_dir = state_dir.join("unseal");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&unseal_dir)
        .map_err(|e| format!("{}: {e}", unseal_dir.display()))?;
    let rng = SystemRandom::new();
    // SEAM-22 INV-KMS-31: ARR, SEK and the canary live in the locked, non-dumpable arena.
    let arena =
        SecretArena::new(rustix::param::page_size(), SECRET_LEN).map_err(|e| e.to_string())?;
    let mut slots = Vec::with_capacity(3);
    for _ in 0..3 {
        let mut s = arena.alloc().map_err(|e| e.to_string())?;
        s.fill(|b| rng.fill(b))
            .ok_or("arena slot unavailable")?
            .map_err(|_| "system random failed".to_owned())?;
        slots.push(s);
    }
    let key_of = |i: usize| -> Result<Zeroizing<[u8; KEY_LEN]>, String> {
        let slot = slots.get(i).ok_or("arena slot unavailable")?;
        slot.expose(|b| {
            let mut k = Zeroizing::new([0u8; KEY_LEN]);
            (b.len() == KEY_LEN).then(|| {
                k.copy_from_slice(b);
                k
            })
        })
        .flatten()
        .ok_or_else(|| "arena slot unavailable or not 32 bytes".to_owned())
    };
    let (arr, sek, canary) = (key_of(0)?, key_of(1)?, key_of(2)?);
    let authority_id = random_id(&rng)?;
    let (epoch, recovery_generation) = (1u32, 1u64);
    let ctx = |secret| EscrowContext {
        authority_id,
        authority_epoch: epoch,
        secret,
        recovery_generation,
    };
    let sek_generation = NonZeroU32::MIN;
    let sek_ctx = ctx(EscrowSecret::Sek {
        generation: sek_generation,
    });
    let canary_ctx = ctx(EscrowSecret::Canary);
    let wrap = |c: &EscrowContext, k: &[u8]| -> Result<[u8; WRAPPED_LEN], String> {
        kwp_ctx_v1_wrap(&arr, c, k)
            .map_err(|e| format!("wrap: {e:?}"))?
            .try_into()
            .map_err(|_| "wrapped length is not 40".to_owned())
    };
    let shares = shamir::split(&arr, params, &rng).map_err(|e| format!("split: {e:?}"))?;
    let mut officers = Vec::with_capacity(shares.len());
    for s in &shares {
        officers.push(OfficerEntry {
            officer_id: random_id(&rng)?,
            principal_id: random_id(&rng)?,
            share_x: s.x(),
        });
    }
    let arr_ctx = ArrCommitContext {
        authority_id,
        authority_epoch: epoch,
        recovery_generation,
    };
    let mut manifest = UnsealManifest {
        authority_id,
        epoch,
        recovery_generation,
        threshold: params.k(),
        share_count: params.n(),
        officers,
        arr_commitment: commitment(arr.as_slice(), &arr_ctx),
        sek_escrows: vec![EscrowRecord {
            scope: EscrowScope::Authority,
            secret_kind: SecretKind::Sek,
            recovery_generation,
            secret_generation: Some(sek_generation),
            wrapped: wrap(&sek_ctx, sek.as_slice())?,
            commitment: commitment(sek.as_slice(), &sek_ctx),
        }],
        canary_escrow: EscrowRecord {
            scope: EscrowScope::Authority,
            secret_kind: SecretKind::Canary,
            recovery_generation,
            secret_generation: None,
            wrapped: wrap(&canary_ctx, canary.as_slice())?,
            commitment: commitment(canary.as_slice(), &canary_ctx),
        },
        min_software: ReleaseFloor {
            artifact_name: TOOL_ARTIFACT.to_owned(),
            security_version,
        },
        store_format: 1,
        signatures: Vec::new(),
    };
    // SEAM-15 OD-KEY-23: the AuSK key state lives in aws-lc's heap; it is dropped at the end of genesis.
    let ausk = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_ASN1_SIGNING)
        .map_err(|_| "AuSK generation failed")?;
    let ausk_key_id = random_id(&rng)?;
    manifest
        .sign_ecdsa_p384(&ausk, ausk_key_id, &rng)
        .map_err(|e| e.to_string())?;
    let bytes = manifest.to_cbe_bytes().map_err(|e| e.to_string())?;
    // Shares and the trust anchor first; the manifest is the commit point, written last.
    publish_no_clobber(ausk_public_out, ausk.public_key().as_ref(), 0o644)?;
    for (s, sink) in shares.iter().zip(sinks.iter_mut()) {
        sink.write_all(s.encode().as_slice())
            .and_then(|()| sink.flush())
            .map_err(|e| format!("share sink: {e}"))?;
    }
    publish_no_clobber(&manifest_file, &bytes, 0o600)?;
    // "Seal": every secret (slots, copies, shares, AuSK) is dropped here; the process then exits.
    drop((arr, sek, canary, slots, shares, ausk));
    Ok(GenesisReport {
        authority_id,
        ausk_key_id,
        manifest: manifest_file,
    })
}

/// Unseal proper (argv-free).
fn unseal_core(
    state_dir: &Path,
    ausk_public: &[u8],
    shares: &[Share],
) -> Result<UnsealReport, String> {
    let path = manifest_path(state_dir);
    let mut raw = Vec::new();
    File::open(&path)
        .and_then(|f| f.take(MANIFEST_MAX + 1).read_to_end(&mut raw))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if raw.len() as u64 > MANIFEST_MAX {
        return Err("manifest larger than this tool reads".to_owned());
    }
    // SEAM-22 INV-KMS-29: an unknown struct code, schema version or malformed manifest is refused.
    let m = UnsealManifest::from_cbe_bytes(&raw).map_err(|e| format!("manifest refused: {e}"))?;
    let arr_ctx = ArrCommitContext {
        authority_id: m.authority_id,
        authority_epoch: m.epoch,
        recovery_generation: m.recovery_generation,
    };
    let check = |cand: &[u8; SECRET_LEN]| verify_commitment(cand, &arr_ctx, &m.arr_commitment);
    let combined = shamir::combine_verified(shares, m.threshold, check)
        .map_err(|e| format!("shares refused: {e:?}"))?;
    // SEAM-22 INV-KMS-31: ARR moves into the locked arena at once; the Zeroizing candidate is dropped (plan M2).
    let arena =
        SecretArena::new(rustix::param::page_size(), SECRET_LEN).map_err(|e| e.to_string())?;
    let mut arr_slot = arena.alloc().map_err(|e| e.to_string())?;
    arr_slot
        .fill(|b| b.copy_from_slice(combined.secret.as_slice()))
        .ok_or("arena slot unavailable")?;
    let rejected = combined.rejected.clone();
    drop(combined);
    let open = |rec: &EscrowRecord| -> Result<(), String> {
        let ctx = rec
            .escrow_context(m.authority_id, m.epoch)
            .map_err(|e| e.to_string())?;
        let ok = arr_slot
            .expose(|b| {
                let arr: &[u8; SECRET_LEN] = b.try_into().ok()?;
                let secret = kwp_ctx_v1_unwrap(arr, &ctx, &rec.wrapped).ok()?;
                Some(verify_commitment(secret.as_slice(), &ctx, &rec.commitment))
            })
            .flatten()
            .unwrap_or(false);
        if ok {
            Ok(())
        } else {
            Err("escrow does not open under the reconstructed ARR".to_owned())
        }
    };
    for rec in &m.sek_escrows {
        open(rec)?;
    }
    open(&m.canary_escrow)?;
    // The AuSK signature is checked after unseal (SEAM-22 §3.14), against the pinned trust anchor (§3.18).
    let signer = m
        .signatures
        .iter()
        .find(|s| s.sig_alg == SigAlg::EcdsaP384Sha384)
        .map(|s| s.signer_key_id)
        .ok_or("manifest has no ecdsa-p384-sha384 signature")?;
    let pinned = [PinnedKey {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: signer,
        public_key: ausk_public,
    }];
    m.verify_signatures(&pinned)
        .map_err(|e| format!("manifest signature refused: {e}"))?;
    // SEAM-22 INV-KMS-29: refuse a binary below the manifest's release floor.
    if m.min_software.artifact_name != TOOL_ARTIFACT
        || m.min_software.security_version > TOOL_SECURITY_VERSION
    {
        return Err(format!(
            "release floor {}@{} is above this tool ({TOOL_ARTIFACT}@{TOOL_SECURITY_VERSION})",
            m.min_software.artifact_name, m.min_software.security_version
        ));
    }
    drop(arr_slot);
    Ok(UnsealReport {
        authority_id: m.authority_id,
        epoch: m.epoch,
        recovery_generation: m.recovery_generation,
        threshold: m.threshold,
        share_count: m.share_count,
        rejected,
    })
}

/// The names `wipe` may remove from `<state-dir>/unseal`: the manifest, and the temporary name an interrupted
/// `publish_no_clobber` can leave. Any other entry means the directory is not one this tool wrote.
const WIPE_NAMES: [&str; 2] = ["manifest.v1", "manifest.tmp"];

/// Wipe proper (argv-free): removes this tool's state under `<state-dir>/unseal` and nothing else. It refuses, and
/// removes nothing, unless `unseal` is a real directory (not a symbolic link) holding a regular `manifest.v1` and no
/// entry outside `WIPE_NAMES`. The state directory itself is kept: it is the SEAM-19 path the operator creates
/// (method §4 step 6). Returns the number of files removed.
///
/// A wipe is irreversible: genesis drops the AuSK, so the manifest exists nowhere else unless a copy was taken. Wipe
/// therefore requires `verified_copy`, a copy held outside the state directory, and removes nothing unless that copy
/// passes `restore`'s checks (`read_verified_manifest` under `ausk_public`), its SHA-256 equals the live manifest's,
/// and it is not the live manifest's own inode (a hard link or the file itself is no copy).
fn wipe_core(state_dir: &Path, verified_copy: &Path, ausk_public: &[u8]) -> Result<usize, String> {
    let unseal_dir = state_dir.join("unseal");
    let meta =
        fs::symlink_metadata(&unseal_dir).map_err(|e| format!("{}: {e}", unseal_dir.display()))?;
    if !meta.file_type().is_dir() {
        return Err(format!("{} is not a directory", unseal_dir.display()));
    }
    let mut found = Vec::new();
    for entry in fs::read_dir(&unseal_dir).map_err(|e| format!("{}: {e}", unseal_dir.display()))? {
        let entry = entry.map_err(|e| format!("{}: {e}", unseal_dir.display()))?;
        let name = entry.file_name();
        let name = name.to_str().unwrap_or_default();
        let is_file = entry.file_type().map(|t| t.is_file()).unwrap_or(false);
        if !WIPE_NAMES.contains(&name) || !is_file {
            return Err(format!(
                "{} holds {:?}, which this tool did not write; nothing removed",
                unseal_dir.display(),
                entry.file_name()
            ));
        }
        found.push(entry.path());
    }
    let live = manifest_path(state_dir);
    if !found.iter().any(|p| p == &live) {
        return Err(format!(
            "{} has no manifest.v1; not a kms-feasibility state directory, nothing removed",
            unseal_dir.display()
        ));
    }
    // The irreversibility gate: a verified, byte-identical copy that is not the live file itself.
    let refuse = |why: String| format!("--verified-copy refused: {why}; nothing removed");
    let (copy_raw, _) = read_verified_manifest(verified_copy, ausk_public).map_err(refuse)?;
    let live_raw = read_manifest_bytes(&live).map_err(refuse)?;
    let sha = |b: &[u8]| aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
    if sha(&copy_raw).as_ref() != sha(&live_raw).as_ref() {
        return Err(refuse(
            "its SHA-256 differs from the live manifest".to_owned(),
        ));
    }
    let (cm, lm) = (
        fs::metadata(verified_copy).map_err(|e| refuse(e.to_string()))?,
        fs::metadata(&live).map_err(|e| refuse(e.to_string()))?,
    );
    if (cm.dev(), cm.ino()) == (lm.dev(), lm.ino()) {
        return Err(refuse("it is the live manifest itself".to_owned()));
    }
    // The temporary name goes first and the manifest last, so an interrupted wipe can be re-run.
    found.sort_by_key(|p| p == &live);
    for p in &found {
        fs::remove_file(p).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    fs::remove_dir(&unseal_dir).map_err(|e| format!("{}: {e}", unseal_dir.display()))?;
    File::open(state_dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| format!("{}: {e}", state_dir.display()))?;
    Ok(found.len())
}

/// Restore proper (argv-free): reinstates an `UnsealManifest` copy taken off the card (method §4 step 7, the escrow
/// part of the bundle). The copy is checked before anything is written: it must decode, carry a valid AuSK
/// signature under the pinned public key and name a release floor this tool meets. It is then published with
/// `publish_no_clobber`, so an existing manifest is never replaced. No share is read: the manifest is non-secret
/// (SEAM-22 §3.14) and `unseal` checks the shares against it afterwards.
///
/// The bytes are restored unchanged, so the epoch does not move. INV-KMS-32's raise needs the AuSK and the lease and
/// revocation state, which arrive with the `KmsBackupBundle` and `lease` slices; this tool holds no lease state yet,
/// so nothing issued before the wipe can be dominated or revived.
fn restore_core(
    state_dir: &Path,
    from: &Path,
    ausk_public: &[u8],
) -> Result<UnsealManifest, String> {
    let manifest_file = manifest_path(state_dir);
    if fs::symlink_metadata(&manifest_file).is_ok() {
        return Err(format!(
            "{} exists; restore never replaces a manifest (wipe first)",
            manifest_file.display()
        ));
    }
    let (raw, m) = read_verified_manifest(from, ausk_public)?;
    let unseal_dir = state_dir.join("unseal");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&unseal_dir)
        .map_err(|e| format!("{}: {e}", unseal_dir.display()))?;
    publish_no_clobber(&manifest_file, &raw, 0o600)?;
    Ok(m)
}

/// Reads at most `MANIFEST_MAX` bytes of a manifest file.
fn read_manifest_bytes(path: &Path) -> Result<Vec<u8>, String> {
    let mut raw = Vec::new();
    File::open(path)
        .and_then(|f| f.take(MANIFEST_MAX + 1).read_to_end(&mut raw))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if raw.len() as u64 > MANIFEST_MAX {
        return Err("manifest larger than this tool reads".to_owned());
    }
    Ok(raw)
}

/// Reads a manifest copy and checks it as `restore` would: it decodes, carries a valid AuSK signature under the
/// pinned public key and names a release floor this tool meets. Returns the bytes and the decoded manifest.
fn read_verified_manifest(
    path: &Path,
    ausk_public: &[u8],
) -> Result<(Vec<u8>, UnsealManifest), String> {
    let raw = read_manifest_bytes(path)?;
    // SEAM-22 INV-KMS-29: an unknown struct code, schema version or malformed manifest is refused.
    let m = UnsealManifest::from_cbe_bytes(&raw).map_err(|e| format!("manifest refused: {e}"))?;
    let signer = m
        .signatures
        .iter()
        .find(|s| s.sig_alg == SigAlg::EcdsaP384Sha384)
        .map(|s| s.signer_key_id)
        .ok_or("manifest has no ecdsa-p384-sha384 signature")?;
    let pinned = [PinnedKey {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: signer,
        public_key: ausk_public,
    }];
    m.verify_signatures(&pinned)
        .map_err(|e| format!("manifest signature refused: {e}"))?;
    if m.min_software.artifact_name != TOOL_ARTIFACT
        || m.min_software.security_version > TOOL_SECURITY_VERSION
    {
        return Err(format!(
            "release floor {}@{} is above this tool ({TOOL_ARTIFACT}@{TOOL_SECURITY_VERSION})",
            m.min_software.artifact_name, m.min_software.security_version
        ));
    }
    Ok((raw, m))
}

fn cmd_genesis(args: &[String]) -> u8 {
    let run = || -> Result<u8, String> {
        let (opts, pos) = parse(args)?;
        known(
            &opts,
            &["state-dir", "k", "n", "share-out-fd", "ausk-public-out"],
        )?;
        if !pos.is_empty() {
            return Err("genesis takes no positional arguments".to_owned());
        }
        let num = |name: &str| -> Result<u8, String> {
            one(&opts, name)?
                .ok_or_else(|| format!("--{name} is required"))?
                .parse()
                .map_err(|_| format!("--{name} is not a number in 1..=16"))
        };
        let (k, n) = (num("k")?, num("n")?);
        let params = if k == 1 && n == 1 {
            ShamirParams::development()
        } else {
            ShamirParams::production(k, n).map_err(|e| format!("parameters: {e:?}"))?
        };
        let state_dir = PathBuf::from(one(&opts, "state-dir")?.ok_or("--state-dir is required")?);
        let public_out =
            PathBuf::from(one(&opts, "ausk-public-out")?.ok_or("--ausk-public-out is required")?);
        // Every sink is checked before any secret exists.
        let sinks = opts
            .iter()
            .filter(|(o, _)| o == "share-out-fd")
            .map(|(_, v)| share_sink(v))
            .collect::<Result<Vec<_>, _>>()?;
        let r = genesis_core(
            &state_dir,
            params,
            sinks,
            &public_out,
            TOOL_SECURITY_VERSION,
        )?;
        println!(
            "genesis authority={} epoch=1 recovery_generation=1 k={k} n={n} ausk_key_id={} manifest={} \
             custody={CUSTODY_DEV} development_boundary=true verdict=SEALED",
            hex16(&r.authority_id),
            hex16(&r.ausk_key_id),
            r.manifest.display()
        );
        Ok(EXIT_OK)
    };
    run().unwrap_or_else(|e| {
        eprintln!("kms-feasibility genesis: {e}");
        EXIT_REFUSED
    })
}

fn cmd_unseal(args: &[String]) -> u8 {
    let run = || -> Result<Result<UnsealReport, String>, String> {
        let (opts, pos) = parse(args)?;
        known(&opts, &["state-dir", "ausk-public", "share-fd"])?;
        if !pos.is_empty() {
            return Err("unseal takes no positional arguments".to_owned());
        }
        let state_dir = PathBuf::from(one(&opts, "state-dir")?.ok_or("--state-dir is required")?);
        let public = fs::read(one(&opts, "ausk-public")?.ok_or("--ausk-public is required")?)
            .map_err(|e| format!("--ausk-public: {e}"))?;
        let mut shares = Vec::new();
        for (_, fd) in opts.iter().filter(|(o, _)| o == "share-fd") {
            let raw = read_fd_secret(fd, shamir::SHARE_LEN, shamir::SHARE_LEN)?;
            shares.push(
                Share::decode(raw.as_slice())
                    .map_err(|e| format!("share on descriptor {fd}: {e:?}"))?,
            );
        }
        Ok(unseal_core(&state_dir, &public, &shares))
    };
    match run() {
        Err(e) => {
            eprintln!("kms-feasibility unseal: {e}");
            EXIT_REFUSED
        }
        Ok(Err(e)) => {
            println!("unseal verdict=REFUSED reason={e}");
            EXIT_FOUND_OR_FAILED
        }
        Ok(Ok(r)) => {
            println!(
                "unseal authority={} epoch={} recovery_generation={} k={} n={} rejected_x={:?} \
                 custody={CUSTODY_DEV} development_boundary=true verdict=UNSEALED",
                hex16(&r.authority_id),
                r.epoch,
                r.recovery_generation,
                r.threshold,
                r.share_count,
                r.rejected
            );
            EXIT_OK
        }
    }
}

fn cmd_wipe(args: &[String]) -> u8 {
    let run = || -> Result<usize, String> {
        let (opts, pos) = parse(args)?;
        known(&opts, &["state-dir", "verified-copy", "ausk-public"])?;
        if !pos.is_empty() {
            return Err("wipe takes no positional arguments".to_owned());
        }
        let state_dir = PathBuf::from(one(&opts, "state-dir")?.ok_or("--state-dir is required")?);
        let copy = PathBuf::from(one(&opts, "verified-copy")?.ok_or(
            "--verified-copy is required: a wipe without a verified copy is irreversible",
        )?);
        let public = fs::read(one(&opts, "ausk-public")?.ok_or("--ausk-public is required")?)
            .map_err(|e| format!("--ausk-public: {e}"))?;
        wipe_core(&state_dir, &copy, &public)
    };
    match run() {
        Ok(n) => {
            println!("wipe removed={n} verdict=WIPED");
            EXIT_OK
        }
        Err(e) => {
            eprintln!("kms-feasibility wipe: {e}");
            EXIT_REFUSED
        }
    }
}

fn cmd_restore(args: &[String]) -> u8 {
    let run = || -> Result<UnsealManifest, String> {
        let (opts, pos) = parse(args)?;
        known(&opts, &["state-dir", "from", "ausk-public"])?;
        if !pos.is_empty() {
            return Err("restore takes no positional arguments".to_owned());
        }
        let state_dir = PathBuf::from(one(&opts, "state-dir")?.ok_or("--state-dir is required")?);
        let from = PathBuf::from(one(&opts, "from")?.ok_or("--from is required")?);
        let public = fs::read(one(&opts, "ausk-public")?.ok_or("--ausk-public is required")?)
            .map_err(|e| format!("--ausk-public: {e}"))?;
        restore_core(&state_dir, &from, &public)
    };
    match run() {
        Ok(m) => {
            println!(
                "restore authority={} epoch={} recovery_generation={} k={} n={} custody={CUSTODY_DEV} \
                 development_boundary=true verdict=RESTORED_SEALED",
                hex16(&m.authority_id),
                m.epoch,
                m.recovery_generation,
                m.threshold,
                m.share_count
            );
            EXIT_OK
        }
        Err(e) => {
            println!("restore verdict=REFUSED reason={e}");
            EXIT_FOUND_OR_FAILED
        }
    }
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

    // ---- slice 2: genesis and unseal across calls, through files

    fn share_file(d: &TempDir, name: &str) -> (PathBuf, File) {
        let p = d.0.join(name);
        let f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&p)
            .unwrap();
        (p, f)
    }

    struct Authority {
        state: TempDir,
        public: Vec<u8>,
        shares: Vec<Vec<u8>>,
    }

    fn make_authority(tag: &str, k: u8, n: u8, security_version: u32) -> Authority {
        let state = TempDir::new(tag);
        let params = if k == 1 && n == 1 {
            ShamirParams::development()
        } else {
            ShamirParams::production(k, n).unwrap()
        };
        let mut paths = Vec::new();
        let mut sinks = Vec::new();
        for i in 0..n {
            let (p, f) = share_file(&state, &format!("share-{i}"));
            paths.push(p);
            sinks.push(f);
        }
        let public_out = state.0.join("ausk.pub");
        genesis_core(&state.0, params, sinks, &public_out, security_version).unwrap();
        let shares = paths.iter().map(|p| fs::read(p).unwrap()).collect();
        Authority {
            public: fs::read(&public_out).unwrap(),
            shares,
            state,
        }
    }

    fn shares_of(a: &Authority, idx: &[usize]) -> Vec<Share> {
        idx.iter()
            .map(|&i| Share::decode(&a.shares[i]).unwrap())
            .collect()
    }

    #[test]
    fn ct_kms_14_genesis_then_unseal_across_calls() {
        let a = make_authority("g23", 2, 3, TOOL_SECURITY_VERSION);
        assert_eq!(a.public.len(), 97);
        assert!(a.shares.iter().all(|s| s.len() == shamir::SHARE_LEN));
        // No secret in the state directory: only the manifest, which is non-secret by design (SEAM-22 §3.14).
        let listed: Vec<String> = fs::read_dir(a.state.0.join("unseal"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            listed,
            vec!["manifest.v1".to_owned()],
            "no temporary file is left"
        );
        // PRESERVE: any two shares unseal.
        for pair in [[0, 1], [0, 2], [1, 2]] {
            let r = unseal_core(&a.state.0, &a.public, &shares_of(&a, &pair)).unwrap();
            assert_eq!(
                (r.threshold, r.share_count, r.epoch, r.recovery_generation),
                (2, 3, 1, 1)
            );
            assert!(r.rejected.is_empty());
        }
        // PRESERVE: three shares with one corrupted unseal, and the corrupted share is attributed by its x.
        let mut bad = a.shares[0].clone();
        bad[5] ^= 1;
        let mut set = vec![Share::decode(&bad).unwrap()];
        set.extend(shares_of(&a, &[1, 2]));
        let r = unseal_core(&a.state.0, &a.public, &set).unwrap();
        assert_eq!(r.rejected, vec![a.shares[0][0]]);
        // DENY: one share is not enough.
        assert!(unseal_core(&a.state.0, &a.public, &shares_of(&a, &[0])).is_err());
        // DENY: a share from another authority cannot complete this one.
        let b = make_authority("g23b", 2, 3, TOOL_SECURITY_VERSION);
        let mut mixed = shares_of(&a, &[0]);
        mixed.extend(shares_of(&b, &[1]));
        assert!(unseal_core(&a.state.0, &a.public, &mixed).is_err());
    }

    #[test]
    fn inv_kms_29_unseal_refuses_a_tampered_or_foreign_manifest_and_a_higher_floor() {
        let a = make_authority("tamper", 2, 3, TOOL_SECURITY_VERSION);
        let path = manifest_path(&a.state.0);
        let good = fs::read(&path).unwrap();
        // DENY: one flipped byte in the body (inside the epoch field) or in the signature is refused.
        for at in [22usize, good.len() - 3] {
            let mut t = good.clone();
            t[at] ^= 1;
            fs::write(&path, &t).unwrap();
            assert!(
                unseal_core(&a.state.0, &a.public, &shares_of(&a, &[0, 1])).is_err(),
                "byte {at}"
            );
        }
        fs::write(&path, &good).unwrap();
        // DENY: another authority's AuSK public key; PRESERVE: the right one.
        let b = make_authority("tamper-b", 2, 3, TOOL_SECURITY_VERSION);
        assert!(unseal_core(&a.state.0, &b.public, &shares_of(&a, &[0, 1])).is_err());
        assert!(unseal_core(&a.state.0, &a.public, &shares_of(&a, &[0, 1])).is_ok());
        // DENY: a manifest signed with a release floor above this tool.
        let high = make_authority("floor", 2, 3, TOOL_SECURITY_VERSION + 1);
        let e = unseal_core(&high.state.0, &high.public, &shares_of(&high, &[0, 1])).unwrap_err();
        assert!(e.contains("release floor"), "{e}");
    }

    #[test]
    fn genesis_never_replaces_a_manifest_and_development_is_one_of_one() {
        let a = make_authority("noclobber", 1, 1, TOOL_SECURITY_VERSION);
        let path = manifest_path(&a.state.0);
        let before = fs::read(&path).unwrap();
        let (_, sink) = share_file(&a.state, "again");
        let e = genesis_core(
            &a.state.0,
            ShamirParams::development(),
            vec![sink],
            &a.state.0.join("ausk2.pub"),
            TOOL_SECURITY_VERSION,
        )
        .unwrap_err();
        assert!(e.contains("never replaces"), "{e}");
        assert_eq!(
            fs::read(&path).unwrap(),
            before,
            "the manifest is unchanged"
        );
        // PRESERVE: the 1-of-1 development authority unseals with its single share.
        assert!(unseal_core(&a.state.0, &a.public, &shares_of(&a, &[0])).is_ok());
    }

    #[test]
    fn ex_m0_13_genesis_wipe_restore_unseal() {
        let a = make_authority("wr", 2, 3, TOOL_SECURITY_VERSION);
        let path = manifest_path(&a.state.0);
        let (_off, copy) = copy_off(&a);
        assert_eq!(wipe_core(&a.state.0, &copy, &a.public).unwrap(), 1);
        assert!(!a.state.0.join("unseal").exists());
        assert!(a.state.0.exists(), "the state directory itself is kept");
        // DENY: after the wipe nothing unseals, even with k shares.
        assert!(unseal_core(&a.state.0, &a.public, &shares_of(&a, &[0, 1])).is_err());
        // PRESERVE: restore from the copy, then k shares unseal.
        let m = restore_core(&a.state.0, &copy, &a.public).unwrap();
        assert_eq!((m.threshold, m.share_count, m.epoch), (2, 3, 1));
        assert_eq!(fs::read(&path).unwrap(), fs::read(&copy).unwrap());
        assert!(unseal_core(&a.state.0, &a.public, &shares_of(&a, &[1, 2])).is_ok());
        // DENY: restore never replaces an existing manifest.
        let e = restore_core(&a.state.0, &copy, &a.public).unwrap_err();
        assert!(e.contains("never replaces"), "{e}");
    }

    #[test]
    fn restore_refuses_a_tampered_copy_or_a_foreign_key_and_writes_nothing() {
        let a = make_authority("rd", 2, 3, TOOL_SECURITY_VERSION);
        let b = make_authority("rd-b", 2, 3, TOOL_SECURITY_VERSION);
        let good = fs::read(manifest_path(&a.state.0)).unwrap();
        let off_card = TempDir::new("rd-copy");
        let (_off, copy) = copy_off(&a);
        wipe_core(&a.state.0, &copy, &a.public).unwrap();
        // DENY: one flipped byte in the body or in the signature.
        for at in [22usize, good.len() - 3] {
            let mut t = good.clone();
            t[at] ^= 1;
            let p = off_card.file(&format!("t{at}"), &t);
            assert!(
                restore_core(&a.state.0, &p, &a.public).is_err(),
                "byte {at}"
            );
        }
        // DENY: another authority's AuSK public key.
        let p = off_card.file("good", &good);
        assert!(restore_core(&a.state.0, &p, &b.public).is_err());
        // DENY: a manifest with a release floor above this tool.
        let high = make_authority("rd-floor", 2, 3, TOOL_SECURITY_VERSION + 1);
        let hp = off_card.file("high", &fs::read(manifest_path(&high.state.0)).unwrap());
        let e = restore_core(&a.state.0, &hp, &high.public).unwrap_err();
        assert!(e.contains("release floor"), "{e}");
        assert!(
            !manifest_path(&a.state.0).exists(),
            "no refused copy was written"
        );
        // PRESERVE: the untouched copy under the right key restores.
        assert!(restore_core(&a.state.0, &p, &a.public).is_ok());
    }

    #[test]
    fn wipe_refuses_a_directory_this_tool_did_not_write() {
        // DENY: no unseal directory; an unseal directory with no manifest; a foreign entry beside the manifest.
        let a = make_authority("wipe-foreign", 1, 1, TOOL_SECURITY_VERSION);
        let (_off, copy) = copy_off(&a);
        let d = TempDir::new("wipe-empty");
        assert!(wipe_core(&d.0, &copy, &a.public).is_err());
        fs::create_dir(d.0.join("unseal")).unwrap();
        assert!(wipe_core(&d.0, &copy, &a.public).is_err());
        a.state.file("unseal/other", b"x");
        let e = wipe_core(&a.state.0, &copy, &a.public).unwrap_err();
        assert!(e.contains("nothing removed"), "{e}");
        assert!(manifest_path(&a.state.0).exists(), "the manifest is kept");
        // PRESERVE: once the foreign entry is gone, wipe removes the manifest and the leftover temporary name.
        fs::remove_file(a.state.0.join("unseal/other")).unwrap();
        a.state.file("unseal/manifest.tmp", b"partial");
        assert_eq!(wipe_core(&a.state.0, &copy, &a.public).unwrap(), 2);
    }

    /// A copy of the live manifest held outside the state directory, as fetched off the card.
    fn copy_off(a: &Authority) -> (TempDir, PathBuf) {
        let off = TempDir::new("off-card");
        let p = off.file(
            "manifest.copy",
            &fs::read(manifest_path(&a.state.0)).unwrap(),
        );
        (off, p)
    }

    #[test]
    fn wipe_refuses_without_a_verified_matching_copy_and_removes_nothing() {
        let a = make_authority("wg", 2, 3, TOOL_SECURITY_VERSION);
        let b = make_authority("wg-b", 2, 3, TOOL_SECURITY_VERSION);
        let live = manifest_path(&a.state.0);
        let before = fs::read(&live).unwrap();
        let (off, copy) = copy_off(&a);
        let (_off_b, copy_b) = copy_off(&b);
        let mut flipped = before.clone();
        let at = flipped.len() - 3;
        flipped[at] ^= 1;
        let cases: Vec<(&str, PathBuf, &[u8])> = vec![
            // a missing copy
            ("missing", off.0.join("absent"), &a.public),
            // a copy that does not verify (one flipped signature byte)
            ("unverifiable", off.file("flipped", &flipped), &a.public),
            // a verified copy under the wrong pinned key
            ("foreign key", copy.clone(), &b.public),
            // a valid, verified manifest that is not this one (another authority's, under its own key)
            ("mismatched", copy_b, &b.public),
            // the live manifest itself is no copy
            ("itself", live.clone(), &a.public),
        ];
        for (what, p, key) in cases {
            let e = wipe_core(&a.state.0, &p, key).unwrap_err();
            assert!(e.contains("nothing removed"), "{what}: {e}");
            assert_eq!(fs::read(&live).unwrap(), before, "{what}: manifest kept");
        }
        // PRESERVE: the verified, byte-identical copy lets the wipe proceed.
        assert_eq!(wipe_core(&a.state.0, &copy, &a.public).unwrap(), 1);
        assert!(!live.exists());
    }

    #[test]
    fn publish_no_clobber_never_replaces_and_leaves_no_temporary() {
        let d = TempDir::new("publish");
        let p = d.0.join("doc");
        // PRESERVE: a new path is published with the bytes and the requested mode, with no temporary left.
        publish_no_clobber(&p, b"first", 0o600).unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"first");
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!p.with_extension("tmp").exists());
        // DENY: an existing path is never replaced (the publish itself refuses, independent of any caller check).
        assert!(publish_no_clobber(&p, b"second", 0o600).is_err());
        assert_eq!(fs::read(&p).unwrap(), b"first");
        assert!(!p.with_extension("tmp").exists());
    }

    #[test]
    fn inv_kms_13_share_sinks_refuse_terminals_and_readable_files() {
        let d = TempDir::new("sink");
        // DENY: stdin, stdout and stderr; a group- or world-readable file.
        for fd in ["0", "1", "2"] {
            assert!(share_sink(fd).is_err());
        }
        let p = d.0.join("loose");
        let loose = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&p)
            .unwrap();
        assert!(share_sink(&loose.as_raw_fd().to_string()).is_err());
        // PRESERVE: a 0600 file.
        let (_, tight) = share_file(&d, "tight");
        assert!(share_sink(&tight.as_raw_fd().to_string()).is_ok());
    }
}
