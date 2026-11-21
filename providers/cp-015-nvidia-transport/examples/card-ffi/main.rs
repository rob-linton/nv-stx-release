//! `card-ffi`: the real-card halves of SEAM-10 CT-FFI-08 and CT-FFI-09 over CP-015's production memory holder
//! (S4.13 slice 4 follow-up, card row 34). Test tooling, not a product binary.
//!
//! Usage: card-ffi SHIM.so VENDOR_PINS.toml --device NAME --delegation FILE --admitted-native FILE [--block-kib N]
//!        [--tasks N] [--rounds N] [--ct ffi-10]
//!
//! Every region is a [`NativeSlot`] over an nv-stx-transport [`HeapWindow`] (the registrar CP-015 ships; on a node the
//! window is a kernel `ExposedSlot`), registered with the shim and driven through the DOCA EC engine (the DOCA backend
//! has no DMA engine; EC is the device engine both it and the null backend serve). The delegation gate is doca-kat's
//! own source (`kat.rs` through `#[path]`): nothing is opened on a device no recorded delegation names (exit 3).
//!
//! The device context is opened only through CP-015's `discovery::open_claimed` (S4.13 task 5; SEAM-26 §3.8), on the
//! `rdma_claims` of `--admitted-native`, an `nv-stx.admitted-native.v1` document (the one the agent writes for storage,
//! `/var/lib/nv-stx/services/storage/admitted-native.json` on a card; only its claims are read here). A device whose
//! function no claim names is refused `not_delegated` before any native open (exit 3, NOT_AVAILABLE).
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
//! `--ct ffi-10` (S0.9 task 5, WP-M0-09 F43/F87) runs only the CT-FFI-10 checks instead, each line carrying
//! `"ct":"CT-FFI-10"` and `"fault_declared"` (the plan), the fault checks also `"positive_precheck"`:
//! - `ct_ffi_10_precheck`: one encode through the engine handle completes `Ok` with oracle parity (the positive
//!   precheck, CT-WS-30); if it does not pass, the fault checks are NO DATA.
//! - `ct_ffi_10_quarantine`: the next encode on the same handle and regions gets the injected vendor error
//!   (`NVSTX_FAULT_PLAN=complete=vendor_error@2`, no fence proof): `DEVICE_ERROR` without `QUIESCED`;
//!   `quarantined_bytes` grows by exactly the task's regions, which stay pinned and, once dropped, alive and mapped.
//! - `ct_ffi_10_not_ready`: the context reports not ready, the engine is fenced, and a further submit is refused
//!   (`FailStopped`) on that engine and on a fresh one.
//!
//! Exit 0 when every check passes; 1 on any failure; 2 (NO DATA) when nothing failed but a check could not be shown
//! (a task never completed within the poll bound, or the device finished before the fence); 3 NOT_AVAILABLE (the
//! delegation gate, or no claim on the device's function);
//! 4 refused before any context: `--ct ffi-10` on a shim without `FAULT_INJECTION` or without exactly its plan, or
//! a fault plan set for a FAULT_INJECTION shim without `--ct ffi-10` (a fault never runs undeclared).
//! `simulated` in the summary is the runtime's own engine support report (SEAM-10 INV-FFI-28), never the device name.

#[path = "../../../../crates/nv-stx-nvidia/examples/doca-kat/kat.rs"]
mod kat;

use std::collections::BTreeMap;
use std::error::Error;
use std::io::Write as _;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use nv_stx_config::admitted_native;
use nv_stx_cp_015_nvidia_transport::discovery::{self, OpenError};
use nv_stx_cp_015_nvidia_transport::native_mem::NativeSlot;
use nv_stx_nvidia::{
    Access, AdmittedArtifact, Completion, ContextConfig, Device, EC_MATRIX_CAUCHY_GF256, Engine,
    EngineConfig, EngineKind, FenceMode, FenceOutcome, NativeContext, NativeError, NodeMode, Op,
    OwnerTag, RangeRef, Region, RegistrableMemory, ShimLibrary, ShimStatus, SignatureState, TaskId,
    build_flags,
};
use nv_stx_transport::device::HeapWindow;
use nv_stx_types::id::NodeId;
use nv_stx_types::platform::ResourceOwnerRef;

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
    /// CT-FFI-10 only: the fault plan the shim ran under (F87: the record declares the fault, so CT-WS-30 applies).
    #[serde(skip_serializing_if = "Option::is_none")]
    fault_declared: Option<&'static str>,
    /// CT-FFI-10 only, on a fault check: the check that must pass first on the same engine handle (SEAM-01
    /// `FaultRecord.positive_precheck`; without it the fault check is NO DATA, never a pass).
    #[serde(skip_serializing_if = "Option::is_none")]
    positive_precheck: Option<&'static str>,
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
            fault_declared: None,
            positive_precheck: None,
        });
    }

    /// A CT-FFI-10 line: declares the fault plan and, for a fault check, its positive precheck.
    fn record_fault(
        &mut self,
        id: &'static str,
        verdict: &'static str,
        detail: String,
        positive_precheck: Option<&'static str>,
    ) {
        self.checks.push(Check {
            kind: "check",
            id,
            ct: "CT-FFI-10",
            verdict,
            detail,
            fault_declared: Some(FFI10_PLAN),
            positive_precheck,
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
        let data = vec![d.range(0, b).map_err(ne)?, d.range(b, b).map_err(ne)?];
        let parity = vec![p.range(i as u64 * b, b).map_err(ne)?];
        self.encode_ranges(e, data, parity).map_err(ne)
    }

    /// One `k = 2`, `m = 1` encode over the given ranges; the shim's refusal is returned as it is.
    fn encode_ranges(
        &mut self,
        e: &mut Engine,
        data: Vec<RangeRef<'_>>,
        parity: Vec<RangeRef<'_>>,
    ) -> Result<(TaskId, u64), NativeError> {
        let c = self.next();
        let t = e.submit(
            OWNER,
            c,
            Op::EcEncode {
                k: 2,
                m: 1,
                block_size: self.block as u32,
                matrix: EC_MATRIX_CAUCHY_GF256,
                data,
                parity,
            },
        )?;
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

/// The CT-FFI-10 fault plan (SEAM-10 §3.19 grammar): the second task the device completes in this context gets a
/// vendor error completion. No engine has `fence_proof = "vendor-documented"`, so the shim gives it no `QUIESCED`
/// (seam 0.3, S30): the `fence_proof = none` case. The first completion is the positive precheck.
const FFI10_PLAN: &str = "complete=vendor_error@2";
const FFI10_PRECHECK: &str = "ct_ffi_10_precheck";

/// Data ranges `d0[0, b)`, `d1[0, b)` and parity range `p[0, b)`: one region per range.
type Ranges<'r> = (Vec<RangeRef<'r>>, Vec<RangeRef<'r>>);
fn ranges3<'r>(
    d0: &'r Region,
    d1: &'r Region,
    p: &'r Region,
    b: u64,
) -> Result<Ranges<'r>, Box<dyn Error>> {
    Ok((
        vec![d0.range(0, b).map_err(ne)?, d1.range(0, b).map_err(ne)?],
        vec![p.range(0, b).map_err(ne)?],
    ))
}

/// CT-FFI-10 (S0.9 task 5, F43/F87): one encode through the engine handle succeeds (parity against the oracle), then
/// the next one on the same handle and the same three regions gets the injected fatal vendor error. Pass: the
/// completion is `DEVICE_ERROR` without `QUIESCED`; `quarantined_bytes` grows by exactly the task's three regions,
/// which stay pinned, and once dropped stay alive and mapped (quarantined, never freed); the context is not ready;
/// the engine is fenced; a further submit is refused on that engine and on a fresh one.
fn ct_ffi_10(
    run: &mut Run,
    dev: &Arc<Device>,
    e: &mut Engine,
    ctx: &NativeContext,
) -> Result<(), Box<dyn Error>> {
    // One region per range: the in-flight table holds one region reference per range, so the quarantine then holds
    // each region exactly once.
    let ((d0s, d0w, d0at), (d1s, d1w, d1at), (ps, pw, pat)) = (slot()?, slot()?, slot()?);
    let (mut d0, mut d1, mut p) = (register(dev, d0s)?, register(dev, d1s)?, register(dev, ps)?);
    let region_bytes = d0.len() + d1.len() + p.len();
    let (block, b) = (run.block, run.block as u64);
    let fill3 = |d0: &mut Region, d1: &mut Region, round| -> Result<Vec<u8>, Box<dyn Error>> {
        let (x, y) = (pattern(block, 0, round), pattern(block, 1, round));
        d0.write(0, &x).map_err(|e| format!("write: {e:?}"))?;
        d1.write(0, &y).map_err(|e| format!("write: {e:?}"))?;
        Ok(parity(&x, &y))
    };

    // The positive precheck on the intended path (CT-WS-30): the same engine handle and regions, intact round trip.
    let want = fill3(&mut d0, &mut d1, 20)?;
    let q0 = ctx.quarantined_bytes();
    let (data, par) = ranges3(&d0, &d1, &p, b)?;
    let t1 = run.encode_ranges(e, data, par).map_err(ne)?;
    let done = reap(e, 1)?;
    let ok = matches!(done.as_deref(), Some([Completion::Ok { task, correlation, bytes_out }])
        if (*task, *correlation) == t1 && *bytes_out == b);
    let data_ok = ok && parity_ok(&mut p, block, 0, &want)?;
    let pre = match &done {
        None => "NO_DATA",
        Some(_) if ok && data_ok && ctx.ready() && ctx.quarantined_bytes() == q0 => "PASS",
        Some(_) => "FAIL",
    };
    run.record_fault(
        FFI10_PRECHECK,
        pre,
        format!(
            "encode through the engine before the fault: completion {done:?}, parity matches the oracle {data_ok}, \
             ready {}, quarantined bytes {}",
            ctx.ready(),
            ctx.quarantined_bytes()
        ),
        None,
    );
    if pre != "PASS" {
        let why =
            format!("no passing positive precheck ({pre}): the fault is not injected (CT-WS-30)");
        run.record_fault(
            "ct_ffi_10_quarantine",
            "NO_DATA",
            why.clone(),
            Some(FFI10_PRECHECK),
        );
        run.record_fault("ct_ffi_10_not_ready", "NO_DATA", why, Some(FFI10_PRECHECK));
        return Ok(());
    }

    // The injection: the same engine handle, the same regions; the plan fails this task's completion.
    fill3(&mut d0, &mut d1, 21)?;
    let (data, par) = ranges3(&d0, &d1, &p, b)?;
    let t2 = run.encode_ranges(e, data, par).map_err(ne)?;
    let Some(done) = reap(e, 1)? else {
        let why = "no completion for the faulted task within the bound".to_owned();
        run.record_fault(
            "ct_ffi_10_quarantine",
            "NO_DATA",
            why.clone(),
            Some(FFI10_PRECHECK),
        );
        run.record_fault("ct_ffi_10_not_ready", "NO_DATA", why, Some(FFI10_PRECHECK));
        return Ok(());
    };
    let fatal = matches!(done.as_slice(), [Completion::Failed { task, correlation, status: ShimStatus::DeviceError,
        quiesced: false }] if (*task, *correlation) == t2);
    let grew = ctx.quarantined_bytes() - q0;
    let pinned = (d0.pinned(), d1.pinned(), p.pinned());
    // Dropping the Regions (and the slots' own references, already moved into them) frees nothing: the quarantine
    // holds the registrations and their memory, still mapped.
    drop((d0, d1, p));
    let alive = [&d0w, &d1w, &pw].iter().all(|w| w.strong_count() > 0);
    let still_mapped = [d0at, d1at, pat].into_iter().all(mapped);
    let quarantined = fatal && grew == region_bytes && pinned == (1, 1, 1) && alive && still_mapped;
    run.record_fault(
        "ct_ffi_10_quarantine",
        if quarantined { "PASS" } else { "FAIL" },
        format!(
            "faulted completion {done:?}; quarantined bytes grew by {grew} (the task's regions: {region_bytes}); \
             pins {pinned:?}; after the Regions were dropped: holders alive {alive}, mapped {still_mapped}"
        ),
        Some(FFI10_PRECHECK),
    );

    // Not ready, fenced, and no new work: on this engine and on a fresh engine of the same context.
    let ready = ctx.ready();
    let fence = e.fence(FenceMode::Drain);
    let fenced = matches!(fence, Ok(FenceOutcome::Fenced | FenceOutcome::Unproven));
    let (mut x, y) = (register(dev, slot()?.0)?, register(dev, slot()?.0)?);
    x.write(0, &pattern(block, 0, 22))
        .map_err(|e| format!("write: {e:?}"))?;
    let refused =
        |r: Result<(TaskId, u64), NativeError>| matches!(r, Err(NativeError::FailStopped));
    let same = refused(run.encode_ranges(
        e,
        vec![x.range(0, b).map_err(ne)?, x.range(b, b).map_err(ne)?],
        vec![y.range(0, b).map_err(ne)?],
    ));
    let mut fresh = Engine::open(dev, EngineKind::Ec, EngineConfig::default())
        .map_err(|e| format!("ec engine (fresh): {e:?}"))?;
    let other = refused(run.encode_ranges(
        &mut fresh,
        vec![x.range(0, b).map_err(ne)?, x.range(b, b).map_err(ne)?],
        vec![y.range(0, b).map_err(ne)?],
    ));
    let verdict = if !ready && fenced && same && other {
        "PASS"
    } else {
        "FAIL"
    };
    run.record_fault(
        "ct_ffi_10_not_ready",
        verdict,
        format!(
            "context ready {ready}; DRAIN fence after the fault {fence:?}; a further submit refused (FailStopped) \
             on the faulted engine {same}, on a fresh engine of the same context {other}"
        ),
        Some(FFI10_PRECHECK),
    );
    Ok(())
}

/// Why this run must not start (exit 4), or `None`. CT-FFI-10 needs a `FAULT_INJECTION` shim and exactly its declared
/// plan, so a production shim is never faulted and the record names the fault that ran; the CT-FFI-08/09 checks
/// refuse any plan, so a fault never runs undeclared.
fn fault_refusal(ffi10: bool, fi_build: bool, plan: Option<&str>) -> Option<String> {
    match (ffi10, plan) {
        (true, _) if !fi_build => Some(
            "CT-FFI-10 needs a FAULT_INJECTION shim build (build_flags bit 0x1); this shim cannot be faulted".into(),
        ),
        (true, Some(p)) if p == FFI10_PLAN => None,
        (true, p) => Some(format!(
            "CT-FFI-10 runs only under NVSTX_FAULT_PLAN={FFI10_PLAN} (found {p:?})"
        )),
        (false, Some(p)) if fi_build => Some(format!(
            "NVSTX_FAULT_PLAN={p:?} is set for a run that declares no fault: unset it, or pass --ct ffi-10"
        )),
        (false, _) => None,
    }
}

/// The node the claims are read for. card-ffi has no node identity of its own: every `rdma_claims` entry is this
/// node's, and the claim check matches a claim's kind and selector only (`discovery::claim_for`).
const CLAIMS_NODE: [u8; 16] = [0xcf; 16];

/// The SEAM-26 claims card-ffi opens a device context on: the `rdma_claims` of an `nv-stx.admitted-native.v1`
/// document, checked as storage checks them (`admitted_native::parse`). A document without `rdma_claims` claims
/// nothing.
fn rdma_claims(doc: &[u8]) -> Result<Vec<ResourceOwnerRef>, String> {
    let node = NodeId::from_bytes(CLAIMS_NODE).map_err(|e| format!("claims node: {e:?}"))?;
    admitted_native::parse(doc)
        .and_then(|d| d.rdma_owner_refs(node))
        .map_err(|e| format!("--admitted-native: {e}"))
}

/// The PCI address the claim check presents for the device: the one discovery observed. For a SIMULATED device that
/// reports none (the null backend, which `Delegation::binds` admits on its delegation alone), the delegated
/// function's address, so the off-card control still needs a claim on that function; a real device that reports no
/// address keeps none and is refused.
fn claim_bdf(observed: &str, simulated: bool, delegated_resource: &str) -> String {
    if observed.is_empty() && simulated {
        delegated_resource
            .strip_prefix("fn/")
            .unwrap_or_default()
            .to_owned()
    } else {
        observed.to_owned()
    }
}

/// The device context and the claim it was opened under, or why it was refused (NOT_AVAILABLE).
type Opened = Result<(Arc<Device>, ResourceOwnerRef), String>;

/// The run's device context, opened only through CP-015's `discovery::open_claimed` over `device`'s discovery
/// observation (as `discovery::activate` takes it) and `claims`. `Ok(Err(reason))` when no claim names the device's
/// function: refused before any native open.
fn open_on_claim(
    ctx: &NativeContext,
    device: &str,
    simulated: bool,
    delegated_resource: &str,
    claims: &[ResourceOwnerRef],
) -> Result<Opened, Box<dyn Error>> {
    let mut observation = ctx
        .discover(&[device])
        .map_err(|e| format!("discover {device}: {e:?}"))?
        .into_iter()
        .find(|d| d.name == device)
        .ok_or_else(|| format!("discovery does not report {device:?}"))?;
    observation.pci_bdf = claim_bdf(&observation.pci_bdf, simulated, delegated_resource);
    // SEAM-26 INV-NVP-02: card-ffi opens its device context only through open_claimed, so a function no claim names is refused before the native open
    match discovery::open_claimed(ctx, &observation, claims) {
        Ok(opened) => Ok(Ok(opened)),
        Err(OpenError::Refused(r)) => Ok(Err(format!(
            "{}: no rdma_claims entry names the device's function (pci_bdf {:?})",
            r.as_str(),
            observation.pci_bdf
        ))),
        Err(OpenError::Native(e)) => Err(format!("open_device {device}: {e:?}").into()),
    }
}

fn refused(device: &str, ffi10: bool, why: &str) -> Result<std::process::ExitCode, Box<dyn Error>> {
    tracing::warn!(device, reason = %why, "card-ffi: refused, no context or engine opened");
    let ct = if ffi10 { "CT-FFI-10" } else { "CT-FFI-08/09" };
    let line = serde_json::json!({"kind": "refused", "ct": ct, "device": device, "reason": why, "exit": 4});
    writeln!(std::io::stdout().lock(), "{line}")?;
    Ok(std::process::ExitCode::from(4))
}

fn not_available(device: &str, why: &str) -> Result<std::process::ExitCode, Box<dyn Error>> {
    tracing::warn!(device, reason = %why, "card-ffi: NOT_AVAILABLE, no engine opened");
    let line = serde_json::json!({"kind": "not_available", "device": device, "reason": why});
    writeln!(std::io::stdout().lock(), "{line}")?;
    Ok(std::process::ExitCode::from(3))
}

fn main() -> Result<std::process::ExitCode, Box<dyn Error>> {
    let args: Vec<String> = std::env::args().collect();
    let usage = "usage: card-ffi SHIM.so VENDOR_PINS.toml --device NAME --delegation FILE --admitted-native FILE [--block-kib N] [--tasks N] [--rounds N] [--ct ffi-10]";
    if args.len() < 3 {
        return Err(usage.into());
    }
    let device = opt(&args, "--device").ok_or(usage)?;
    let delegation: kat::Delegation =
        serde_json::from_slice(&std::fs::read(opt(&args, "--delegation").ok_or(usage)?)?)?;
    if let Err(why) = delegation.admits(device) {
        return not_available(device, &why);
    }
    let claims = rdma_claims(&std::fs::read(
        opt(&args, "--admitted-native").ok_or(usage)?,
    )?)?;
    let block = 1024 * opt(&args, "--block-kib").map_or(Ok(1024usize), str::parse)?;
    let tasks: usize = opt(&args, "--tasks").map_or(Ok(8), str::parse)?;
    let rounds: usize = opt(&args, "--rounds").map_or(Ok(20), str::parse)?;
    let ffi10 = match opt(&args, "--ct") {
        None => false,
        Some("ffi-10") => true,
        Some(_) => return Err(usage.into()),
    };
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
    // Faults only where declared (F87), and never in a shim that cannot be faulted: checked before the context
    // (which reads the plan) exists, so nothing is opened on a refusal.
    let fi_build = lib.build_info().build_flags & build_flags::FAULT_INJECTION != 0;
    let plan = std::env::var("NVSTX_FAULT_PLAN").ok();
    if let Some(why) = fault_refusal(ffi10, fi_build, plan.as_deref()) {
        return refused(device, ffi10, &why);
    }
    let ctx = NativeContext::create(
        lib,
        ContextConfig {
            development_mode: true,
            // the harness observes the latched state (CT-FFI-10), so it never takes the product's exit policy
            on_fail_stop: nv_stx_nvidia::FailStopPolicy::Latch,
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
    let (dev, claim) =
        match open_on_claim(&ctx, device, seen.simulated, &delegation.resource, &claims)? {
            Ok(opened) => opened,
            Err(why) => return not_available(device, &why),
        };
    let mut e = Engine::open(&dev, EngineKind::Ec, EngineConfig::default())
        .map_err(|e| format!("ec engine: {e:?}"))?;

    let mut run = Run {
        checks: Vec::new(),
        corr: 0,
        block,
        tasks,
    };
    if ffi10 {
        ct_ffi_10(&mut run, &dev, &mut e, &ctx)?;
    } else {
        allow_encode(&mut run, &dev, &mut e)?;
        relabel_busy(&mut run, &dev, &mut e)?;
        drop_busy(&mut run, &dev, &mut e, &ctx)?;
        drain_fence(&mut run, &dev, &mut e)?;
        exactly_once(&mut run, &dev, &mut e, &ctx, rounds)?;
    }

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
        "claim_selector": claim.resource.selector.as_str(),
        "claim_generation": claim.generation,
        "block_bytes": block,
        "tasks": tasks,
        "rounds": rounds,
        "pass": count("PASS"),
        "fail": count("FAIL"),
        "no_data": count("NO_DATA"),
        "quarantined_bytes": ctx.quarantined_bytes(),
        "ready": ctx.ready(),
        "ct": if ffi10 { "CT-FFI-10" } else { "CT-FFI-08/09" },
        "fault_declared": if ffi10 { Some(FFI10_PLAN) } else { None },
        "exit": exit,
    });
    writeln!(out, "{summary}")?;
    Ok(std::process::ExitCode::from(exit))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nv_stx_cp_015_nvidia_transport::discovery::Refusal;

    /// An `nv-stx.admitted-native.v1` document whose `rdma_claims` name `fns` (none: the member is absent).
    fn doc(fns: &[&str]) -> Vec<u8> {
        let hex = |b: u8| format!("sha256:{}", format!("{b:02x}").repeat(32));
        let mut v = serde_json::json!({
            "schema": admitted_native::SCHEMA,
            "selected": hex(0xa1),
            "config_generation": 3,
            "native_shim": {
                "path": "/var/lib/nv-stx/releases/native-deps/nvidia-shim/r1/lib/libnvstx_nvidia_shim.so.1",
                "sha256": hex(0xb2),
                "signature": "unsigned_development",
                "vendor_pins_digest": hex(0xc3)
            }
        });
        if !fns.is_empty() {
            v["rdma_claims"] = fns
                .iter()
                .map(|f| {
                    serde_json::json!({"selector": format!("fn/{f}"), "kind": "network-function", "owner": 3,
                                       "generation": 1, "delegation": [2, 1]})
                })
                .collect();
        }
        serde_json::to_vec(&v).unwrap()
    }

    /// What card-ffi presents to `open_claimed` for a device observed at `observed` (`simulated` as the runtime
    /// reports it) under a delegation of `fn/<delegated>`, with the claims of `claims_doc`: the claim check
    /// `open_claimed` runs before its native open (`discovery::device_claim`).
    fn check(
        observed: &str,
        simulated: bool,
        delegated: &str,
        claims_doc: &[u8],
    ) -> Result<String, Refusal> {
        let claims = rdma_claims(claims_doc).unwrap();
        let bdf = claim_bdf(observed, simulated, &format!("fn/{delegated}"));
        discovery::device_claim(&bdf, &claims).map(|c| c.resource.selector.as_str().to_owned())
    }

    /// DENY (S4.13 task 5, SEAM-26 INV-NVP-02 §3.8): card-ffi's inputs to `open_claimed` refuse `not_delegated` when
    /// no claim names the device's function: a document without `rdma_claims`, a claim on another function, a real
    /// device that reports no address (never given the delegation's address, even when a claim names it), and a
    /// SIMULATED device whose delegated function no claim names. A malformed claims document is refused, never read
    /// as no claim.
    #[test]
    fn s413_card_ffi_deny_open_without_a_claim_on_the_device_function() {
        let cases = [
            ("0000:03:00.0", false, "0000:03:00.0", doc(&[])),
            (
                "0000:03:00.0",
                false,
                "0000:03:00.0",
                doc(&["0000:03:00.1"]),
            ),
            ("", false, "0000:03:00.0", doc(&["0000:03:00.0"])),
            ("", true, "0000:00:00.0", doc(&["0000:00:00.1"])),
            ("0000:03:00.1", true, "0000:03:00.0", doc(&["0000:03:00.0"])),
        ];
        for (observed, simulated, delegated, d) in cases {
            assert_eq!(
                check(observed, simulated, delegated, &d),
                Err(Refusal::NotDelegated),
                "{observed:?} simulated={simulated} delegated={delegated:?}"
            );
        }
        let mut bad: serde_json::Value = serde_json::from_slice(&doc(&["0000:03:00.0"])).unwrap();
        bad["rdma_claims"][0]["selector"] = serde_json::json!("sf/0000:03:00.0/1");
        assert!(rdma_claims(&serde_json::to_vec(&bad).unwrap()).is_err());
        assert!(rdma_claims(b"{}").is_err());
    }

    /// ALLOW (S4.13 task 5): the device whose observed function a claim names passes with that claim, and the
    /// SIMULATED null device (no address) passes on a claim naming its delegated function.
    #[test]
    fn s413_card_ffi_allow_open_on_a_claim_on_the_device_function() {
        let d = doc(&["0000:03:00.1", "0000:03:00.0"]);
        assert_eq!(
            check("0000:03:00.0", false, "0000:03:00.0", &d),
            Ok("fn/0000:03:00.0".to_owned())
        );
        assert_eq!(
            check("", true, "0000:00:00.0", &doc(&["0000:00:00.0"])),
            Ok("fn/0000:00:00.0".to_owned())
        );
        assert_eq!(rdma_claims(&d).unwrap().len(), 2);
    }
}
