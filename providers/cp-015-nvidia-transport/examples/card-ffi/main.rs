//! `card-ffi`: the real-card halves of SEAM-10 CT-FFI-08 and CT-FFI-09 over CP-015's production memory holder
//! (S4.13 slice 4 follow-up, card row 34). Test tooling, not a product binary.
//!
//! Usage: card-ffi SHIM.so VENDOR_PINS.toml --device NAME --delegation FILE [--block-kib N] [--tasks N] [--rounds N]
//!
//! Every region is a [`NativeSlot`] over an nv-stx-transport [`HeapWindow`] (the registrar CP-015 ships; on a node the
//! window is a kernel `ExposedSlot`), registered with the shim and driven through the DOCA EC engine (the DOCA backend
//! has no DMA engine; EC is the device engine both it and the null backend serve). The delegation gate is doca-kat's
//! own source (`kat.rs` through `#[path]`): nothing is opened on a device no recorded delegation names (exit 3).
//!
//! Checks, one JSON line each (`{"kind":"check",...}`), then a summary line:
//! - `allow_encode`: one encode completes `Ok` with `bytes_out` = the block, and its parity equals an independent
//!   GF(2^8)/0x11D Cauchy computation here (the shim's matrix id 1), never the shim's own codec.
//! - `ct_ffi_08_relabel_busy`: with encodes submitted and not yet reaped, relabelling the data region is `BUSY`;
//!   once they are reaped it is accepted (paired).
//! - `ct_ffi_08_drop_busy_holds`: dropping both regions while their encodes are unreaped frees nothing: the holders
//!   are alive (`Weak`) and their pages still mapped (`/proc/self/maps`; each window is a separate glibc mmap, above
//!   the 32 MiB mmap ceiling). After the QUIESCED reap they are returned and unmapped, exactly then.
//! - `ct_ffi_09_drain_fence`: a DRAIN fence right after the submits is `Draining` (tasks still in the device) and
//!   synthesizes nothing; each task's own completion then arrives once and a later DRAIN is `Fenced`. A first fence
//!   that is already `Fenced` cannot show the BUSY half: NO DATA for that half, never a pass.
//! - `ct_ffi_09_exactly_once`: under `--rounds` of submit-then-cancel-every-other races, every accepted task has
//!   exactly one completion; an `Ok` has `bytes_out` = the block and correct parity; a failure is `Cancelled` with
//!   QUIESCED, or unproven (QUIESCED absent), which must be quarantined.
//!
//! Exit 0 when every check passes; 1 on any failure; 2 (NO DATA) when nothing failed but a check could not be shown
//! (a task never completed within the poll bound, or the device finished before the fence); 3 NOT_AVAILABLE (gate).
//! `simulated` in the summary is the runtime's own engine support report (SEAM-10 INV-FFI-28), never the device name.

#[path = "../../../../crates/nv-stx-nvidia/examples/doca-kat/kat.rs"]
mod kat;

use std::collections::BTreeMap;
use std::error::Error;
use std::io::Write as _;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use nv_stx_cp_015_nvidia_transport::native_mem::NativeSlot;
use nv_stx_nvidia::{
    Access, AdmittedArtifact, Completion, ContextConfig, Device, EC_MATRIX_CAUCHY_GF256, Engine,
    EngineConfig, EngineKind, FenceMode, FenceOutcome, NativeContext, NativeError, NodeMode, Op,
    OwnerTag, Region, RegistrableMemory, ShimLibrary, ShimStatus, SignatureState, TaskId,
};
use nv_stx_transport::device::HeapWindow;

/// The owner tag of every region and op here (one tenant: the probe), and the tag a relabel tries.
const OWNER: OwnerTag = OwnerTag(0x6666_6900);
const OTHER: OwnerTag = OwnerTag(0x6666_6901);
/// Each region: 36 MiB, a multiple of 64 KiB (page-aligned on a 4 KiB or 64 KiB kernel), whose heap block is above
/// glibc's largest mmap threshold (32 MiB on 64-bit), so it is its own mapping and is unmapped when freed.
const REGION_BYTES: usize = 36 << 20;
const ALIGN: usize = 64 << 10;
/// How long one phase waits for its completions before it is NO DATA.
const POLL_BOUND: Duration = Duration::from_secs(30);

type Slot = NativeSlot<HeapWindow>;
/// A holder, a `Weak` to it and its window's address range.
type Held = (Arc<Slot>, Weak<Slot>, (usize, usize));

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

// ---- the independent parity oracle: GF(2^8) over x^8 + x^4 + x^3 + x^2 + 1, Cauchy P[i][j] = 1 / ((k + i) ^ j)

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            p ^= a;
        }
        let carry = a & 0x80 != 0;
        a <<= 1;
        if carry {
            a ^= 0x1d;
        }
        b >>= 1;
    }
    p
}

fn gf_inv(a: u8) -> u8 {
    (1..=255u8).find(|&x| gf_mul(a, x) == 1).unwrap_or(0)
}

/// The parity block of `k = 2`, `m = 1` over `d0`, `d1`.
fn parity(d0: &[u8], d1: &[u8]) -> Vec<u8> {
    let (c0, c1) = (gf_inv(2), gf_inv(2 ^ 1));
    d0.iter()
        .zip(d1)
        .map(|(&a, &b)| gf_mul(c0, a) ^ gf_mul(c1, b))
        .collect()
}

fn pattern(len: usize, j: usize, round: usize) -> Vec<u8> {
    (0..len)
        .map(|x| {
            (x.wrapping_mul(31) ^ (x >> 9) ^ j.wrapping_mul(0x5b) ^ round.wrapping_mul(0x3d)) as u8
        })
        .collect()
}

// ---- memory holders and the mapping oracle

/// A registrable 36 MiB window, a `Weak` to its holder and its address range.
fn slot() -> Result<Held, Box<dyn Error>> {
    let w = HeapWindow::new(REGION_BYTES, ALIGN, 0).ok_or("heap window")?;
    let s = NativeSlot::new(w).map_err(|e| format!("native slot: {e:?}"))?;
    let at = (s.as_ptr().as_ptr() as usize, RegistrableMemory::len(&*s));
    Ok((Arc::clone(&s), Arc::downgrade(&s), at))
}

/// Whether `[addr, addr + len)` is covered by this process's mappings (adjacent VMAs joined: `MADV_DONTFORK`
/// splits the window from the rest of its block).
fn mapped((addr, len): (usize, usize)) -> bool {
    let Ok(maps) = std::fs::read_to_string("/proc/self/maps") else {
        return false;
    };
    let mut vmas: Vec<(usize, usize)> = maps
        .lines()
        .filter_map(|l| {
            let (a, b) = l.split_whitespace().next()?.split_once('-')?;
            Some((
                usize::from_str_radix(a, 16).ok()?,
                usize::from_str_radix(b, 16).ok()?,
            ))
        })
        .collect();
    vmas.sort_unstable();
    let (mut cur, end) = (addr, addr + len);
    for (a, b) in vmas {
        if a <= cur && cur < b {
            cur = b;
        }
        if cur >= end {
            return true;
        }
    }
    false
}

/// Whether any mapping still contains `addr`.
fn any_mapped(addr: usize) -> bool {
    mapped((addr, 1))
}

// ---- checks

/// `NativeError` is not `std::error::Error`: its debug form, boxed.
fn ne(e: NativeError) -> Box<dyn Error> {
    format!("{e:?}").into()
}

#[derive(serde::Serialize)]
struct Check {
    kind: &'static str,
    id: &'static str,
    ct: &'static str,
    verdict: &'static str,
    detail: String,
}

struct Run {
    checks: Vec<Check>,
    corr: u64,
    block: usize,
    tasks: usize,
}

impl Run {
    fn record(
        &mut self,
        id: &'static str,
        ct: &'static str,
        verdict: &'static str,
        detail: String,
    ) {
        self.checks.push(Check {
            kind: "check",
            id,
            ct,
            verdict,
            detail,
        });
    }

    fn next(&mut self) -> u64 {
        self.corr += 1;
        self.corr
    }

    fn encode(
        &mut self,
        e: &mut Engine,
        d: &Region,
        p: &Region,
        i: usize,
    ) -> Result<(TaskId, u64), Box<dyn Error>> {
        let b = self.block as u64;
        let c = self.next();
        let t = e
            .submit(
                OWNER,
                c,
                Op::EcEncode {
                    k: 2,
                    m: 1,
                    block_size: self.block as u32,
                    matrix: EC_MATRIX_CAUCHY_GF256,
                    data: vec![d.range(0, b).map_err(ne)?, d.range(b, b).map_err(ne)?],
                    parity: vec![p.range(i as u64 * b, b).map_err(ne)?],
                },
            )
            .map_err(ne)?;
        Ok((t, c))
    }
}

/// Polls until `want` completions are in and nothing is in flight, or the bound passes (`None`: NO DATA).
fn reap(e: &mut Engine, want: usize) -> Result<Option<Vec<Completion>>, Box<dyn Error>> {
    let start = Instant::now();
    let mut out = Vec::new();
    while out.len() < want || e.in_flight() > 0 {
        if start.elapsed() > POLL_BOUND {
            return Ok(None);
        }
        if e.poll(&mut out, 256).map_err(ne)? == 0 {
            std::thread::sleep(Duration::from_micros(200));
        }
    }
    Ok(Some(out))
}

/// One completion per submitted task, none for another: the map task → completion, or why not.
fn once(
    submitted: &[(TaskId, u64)],
    done: &[Completion],
) -> Result<BTreeMap<u64, Completion>, String> {
    let mut by = BTreeMap::new();
    for c in done {
        let (Completion::Ok {
            task, correlation, ..
        }
        | Completion::Failed {
            task, correlation, ..
        }) = c;
        if !submitted.contains(&(*task, *correlation)) {
            return Err(format!(
                "a completion for an unknown task {task:?} correlation {correlation}"
            ));
        }
        if by.insert(task.0, c.clone()).is_some() {
            return Err(format!("task {task:?} completed twice"));
        }
    }
    if by.len() != submitted.len() {
        return Err(format!(
            "{} of {} tasks completed",
            by.len(),
            submitted.len()
        ));
    }
    Ok(by)
}

fn status_of<T>(r: &Result<T, NativeError>) -> Option<ShimStatus> {
    match r {
        Err(NativeError::Call { error, .. }) => Some(error.status),
        _ => None,
    }
}

fn register(dev: &Arc<Device>, s: Arc<Slot>) -> Result<Region, Box<dyn Error>> {
    Region::register(
        dev,
        s as Arc<dyn RegistrableMemory>,
        Access::LOCAL_RW,
        OWNER,
    )
    .map_err(|e| format!("register: {e:?}").into())
}

/// Writes the two data blocks of `round` into `d` and returns the parity they must give.
fn fill(d: &mut Region, block: usize, round: usize) -> Result<Vec<u8>, Box<dyn Error>> {
    let (d0, d1) = (pattern(block, 0, round), pattern(block, 1, round));
    d.write(0, &d0).map_err(|e| format!("write: {e:?}"))?;
    d.write(block as u64, &d1)
        .map_err(|e| format!("write: {e:?}"))?;
    Ok(parity(&d0, &d1))
}

fn parity_ok(p: &mut Region, block: usize, i: usize, want: &[u8]) -> Result<bool, Box<dyn Error>> {
    let mut got = vec![0u8; block];
    p.read((i * block) as u64, &mut got)
        .map_err(|e| format!("read: {e:?}"))?;
    Ok(got == want)
}

fn allow_encode(run: &mut Run, dev: &Arc<Device>, e: &mut Engine) -> Result<(), Box<dyn Error>> {
    let (mut d, mut p) = (register(dev, slot()?.0)?, register(dev, slot()?.0)?);
    let want = fill(&mut d, run.block, 0)?;
    let t = run.encode(e, &d, &p, 0)?;
    let Some(done) = reap(e, 1)? else {
        run.record(
            "allow_encode",
            "CT-FFI-09",
            "NO_DATA",
            "no completion within the bound".into(),
        );
        return Ok(());
    };
    let ok = matches!(done.as_slice(), [Completion::Ok { task, correlation, bytes_out }]
        if (*task, *correlation) == t && *bytes_out == run.block as u64);
    let data = ok && parity_ok(&mut p, run.block, 0, &want)?;
    let verdict = if ok && data { "PASS" } else { "FAIL" };
    run.record(
        "allow_encode",
        "CT-FFI-09",
        verdict,
        format!("completion {done:?}, parity matches the oracle: {data}"),
    );
    Ok(())
}

fn relabel_busy(run: &mut Run, dev: &Arc<Device>, e: &mut Engine) -> Result<(), Box<dyn Error>> {
    let (mut d, p) = (register(dev, slot()?.0)?, register(dev, slot()?.0)?);
    fill(&mut d, run.block, 1)?;
    let mut sub = Vec::new();
    for i in 0..run.tasks {
        sub.push(run.encode(e, &d, &p, i)?);
    }
    let busy = status_of(&d.relabel(OTHER));
    let done = reap(e, sub.len())?;
    let idle = d.relabel(OTHER).is_ok() && d.relabel(OWNER).is_ok();
    let verdict = match (&done, busy, idle) {
        (None, ..) => "NO_DATA",
        (Some(_), Some(ShimStatus::Busy), true) => "PASS",
        _ => "FAIL",
    };
    run.record(
        "ct_ffi_08_relabel_busy",
        "CT-FFI-08",
        verdict,
        format!(
            "{} tasks unreaped: relabel {busy:?}; after the reap accepted: {idle}",
            sub.len()
        ),
    );
    Ok(())
}

fn drop_busy(
    run: &mut Run,
    dev: &Arc<Device>,
    e: &mut Engine,
    ctx: &NativeContext,
) -> Result<(), Box<dyn Error>> {
    let ((ds, dw, dat), (ps, pw, pat)) = (slot()?, slot()?);
    let (mut d, p) = (register(dev, ds)?, register(dev, ps)?);
    fill(&mut d, run.block, 2)?;
    let q0 = ctx.quarantined_bytes();
    let mut sub = Vec::new();
    for i in 0..run.tasks {
        sub.push(run.encode(e, &d, &p, i)?);
    }
    drop(d);
    drop(p);
    let held = dw.strong_count() > 0 && pw.strong_count() > 0 && mapped(dat) && mapped(pat);
    let Some(done) = reap(e, sub.len())? else {
        run.record(
            "ct_ffi_08_drop_busy_holds",
            "CT-FFI-08",
            "NO_DATA",
            "no reap within the bound".into(),
        );
        return Ok(());
    };
    let quiesced = done.iter().all(|c| {
        matches!(
            c,
            Completion::Ok { .. } | Completion::Failed { quiesced: true, .. }
        )
    });
    let returned = dw.strong_count() == 0 && pw.strong_count() == 0;
    let unmapped = !any_mapped(dat.0) && !any_mapped(pat.0);
    // returned (and unmapped) exactly when every task was QUIESCED; otherwise held in the quarantine
    let consistent = if quiesced {
        returned && unmapped
    } else {
        !returned && ctx.quarantined_bytes() > q0
    };
    let verdict = if held && consistent && once(&sub, &done).is_ok() {
        "PASS"
    } else {
        "FAIL"
    };
    run.record(
        "ct_ffi_08_drop_busy_holds",
        "CT-FFI-08",
        verdict,
        format!(
            "regions dropped with {} tasks unreaped: holders alive and mapped {held}; after the reap: all QUIESCED \
             {quiesced}, returned {returned}, unmapped {unmapped}, quarantined bytes {}",
            sub.len(),
            ctx.quarantined_bytes() - q0
        ),
    );
    Ok(())
}

fn drain_fence(run: &mut Run, dev: &Arc<Device>, e: &mut Engine) -> Result<(), Box<dyn Error>> {
    let (mut d, p) = (register(dev, slot()?.0)?, register(dev, slot()?.0)?);
    fill(&mut d, run.block, 3)?;
    let mut sub = Vec::new();
    for i in 0..run.tasks {
        sub.push(run.encode(e, &d, &p, i)?);
    }
    let first = e.fence(FenceMode::Drain);
    let done = reap(e, sub.len())?;
    let second = e.fence(FenceMode::Drain);
    let detail = format!(
        "first DRAIN {first:?}, then {second:?}, completions {:?}",
        done.as_ref().map(Vec::len)
    );
    let Some(done) = done else {
        run.record("ct_ffi_09_drain_fence", "CT-FFI-09", "NO_DATA", detail);
        return Ok(());
    };
    let all_ok = done.iter().all(|c| matches!(c, Completion::Ok { .. }));
    let verdict = match (&first, &second) {
        _ if once(&sub, &done).is_err() || !all_ok => "FAIL",
        (Ok(FenceOutcome::Draining), Ok(FenceOutcome::Fenced)) => "PASS",
        (Ok(FenceOutcome::Fenced), Ok(FenceOutcome::Fenced)) => "NO_DATA",
        _ => "FAIL",
    };
    run.record("ct_ffi_09_drain_fence", "CT-FFI-09", verdict, detail);
    Ok(())
}

fn exactly_once(
    run: &mut Run,
    dev: &Arc<Device>,
    e: &mut Engine,
    ctx: &NativeContext,
    rounds: usize,
) -> Result<(), Box<dyn Error>> {
    let (mut d, mut p) = (register(dev, slot()?.0)?, register(dev, slot()?.0)?);
    let (mut ok, mut cancelled, mut unproven, mut cancel_refused) = (0u32, 0u32, 0u32, 0u32);
    let mut fail = None;
    for r in 0..rounds {
        let want = fill(&mut d, run.block, 10 + r)?;
        let q0 = ctx.quarantined_bytes();
        let mut sub = Vec::new();
        for i in 0..run.tasks {
            sub.push(run.encode(e, &d, &p, i)?);
        }
        for (t, _) in sub.iter().skip(1).step_by(2) {
            if e.cancel(*t).is_err() {
                cancel_refused += 1;
            }
        }
        let Some(done) = reap(e, sub.len())? else {
            run.record(
                "ct_ffi_09_exactly_once",
                "CT-FFI-09",
                "NO_DATA",
                format!("round {r}: no reap within the bound"),
            );
            return Ok(());
        };
        let by = match once(&sub, &done) {
            Ok(by) => by,
            Err(why) => {
                fail = Some(format!("round {r}: {why}"));
                break;
            }
        };
        let mut round_unproven = false;
        for (i, (t, _)) in sub.iter().enumerate() {
            match by.get(&t.0) {
                Some(Completion::Ok { bytes_out, .. }) => {
                    ok += 1;
                    if *bytes_out != run.block as u64 || !parity_ok(&mut p, run.block, i, &want)? {
                        fail = Some(format!(
                            "round {r} task {i}: Ok with bytes_out {bytes_out} or wrong parity"
                        ));
                    }
                }
                Some(Completion::Failed {
                    status: ShimStatus::Cancelled,
                    quiesced: true,
                    ..
                }) => cancelled += 1,
                Some(Completion::Failed {
                    quiesced: false, ..
                }) => {
                    unproven += 1;
                    round_unproven = true;
                }
                other => fail = Some(format!("round {r} task {i}: {other:?}")),
            }
        }
        if round_unproven && ctx.quarantined_bytes() == q0 {
            fail = Some(format!(
                "round {r}: an unproven completion was not quarantined"
            ));
        }
        if fail.is_some() || round_unproven {
            break; // a pinned region (unproven) cannot be rewritten; stop the rounds there
        }
    }
    let verdict = if fail.is_some() { "FAIL" } else { "PASS" };
    run.record(
        "ct_ffi_09_exactly_once",
        "CT-FFI-09",
        verdict,
        format!(
            "{rounds} rounds x {} tasks, every other cancelled: Ok {ok}, Cancelled+QUIESCED {cancelled}, unproven \
             {unproven}, cancel refused {cancel_refused}; {}",
            run.tasks,
            fail.unwrap_or_else(|| "one completion per task".into())
        ),
    );
    Ok(())
}

fn not_available(device: &str, why: &str) -> Result<std::process::ExitCode, Box<dyn Error>> {
    tracing::warn!(device, reason = %why, "card-ffi: NOT_AVAILABLE, no engine opened");
    let line = serde_json::json!({"kind": "not_available", "device": device, "reason": why});
    writeln!(std::io::stdout().lock(), "{line}")?;
    Ok(std::process::ExitCode::from(3))
}

fn main() -> Result<std::process::ExitCode, Box<dyn Error>> {
    let args: Vec<String> = std::env::args().collect();
    let usage = "usage: card-ffi SHIM.so VENDOR_PINS.toml --device NAME --delegation FILE [--block-kib N] [--tasks N] [--rounds N]";
    if args.len() < 3 {
        return Err(usage.into());
    }
    let device = opt(&args, "--device").ok_or(usage)?;
    let delegation: kat::Delegation =
        serde_json::from_slice(&std::fs::read(opt(&args, "--delegation").ok_or(usage)?)?)?;
    if let Err(why) = delegation.admits(device) {
        return not_available(device, &why);
    }
    let block = 1024 * opt(&args, "--block-kib").map_or(Ok(1024usize), str::parse)?;
    let tasks: usize = opt(&args, "--tasks").map_or(Ok(8), str::parse)?;
    let rounds: usize = opt(&args, "--rounds").map_or(Ok(20), str::parse)?;
    if block == 0 || 2 * block > REGION_BYTES || tasks == 0 || tasks * block > REGION_BYTES {
        return Err(format!(
            "--block-kib and --tasks must fit 2 blocks and tasks x block in {REGION_BYTES} bytes"
        )
        .into());
    }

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
            ..ContextConfig::default()
        },
    )
    .map_err(|e| format!("ctx_create: {e:?}"))?;
    let seen = kat::observe(&ctx, device)?;
    if let Err(why) = delegation.binds(&seen) {
        return not_available(device, &why);
    }
    if seen.ec_granularity == 0 || block % seen.ec_granularity as usize != 0 {
        return Err(format!(
            "the EC engine's block multiple is {}; --block-kib must be a multiple",
            seen.ec_granularity
        )
        .into());
    }
    let dev = Arc::new(
        ctx.open_device(device)
            .map_err(|e| format!("open_device {device}: {e:?}"))?,
    );
    let mut e = Engine::open(&dev, EngineKind::Ec, EngineConfig::default())
        .map_err(|e| format!("ec engine: {e:?}"))?;

    let mut run = Run {
        checks: Vec::new(),
        corr: 0,
        block,
        tasks,
    };
    allow_encode(&mut run, &dev, &mut e)?;
    relabel_busy(&mut run, &dev, &mut e)?;
    drop_busy(&mut run, &dev, &mut e, &ctx)?;
    drain_fence(&mut run, &dev, &mut e)?;
    exactly_once(&mut run, &dev, &mut e, &ctx, rounds)?;

    let out = std::io::stdout();
    let mut out = out.lock();
    for c in &run.checks {
        writeln!(out, "{}", serde_json::to_string(c)?)?;
    }
    let count = |v: &str| run.checks.iter().filter(|c| c.verdict == v).count();
    let exit = if count("FAIL") > 0 {
        1
    } else if count("NO_DATA") > 0 {
        2
    } else {
        0
    };
    let summary = serde_json::json!({
        "kind": "summary",
        "device": device,
        "pci_bdf": seen.pci_bdf,
        "simulated": seen.simulated,
        "delegation_record": delegation.record,
        "block_bytes": block,
        "tasks": tasks,
        "rounds": rounds,
        "pass": count("PASS"),
        "fail": count("FAIL"),
        "no_data": count("NO_DATA"),
        "quarantined_bytes": ctx.quarantined_bytes(),
        "exit": exit,
    });
    writeln!(out, "{summary}")?;
    Ok(std::process::ExitCode::from(exit))
}
