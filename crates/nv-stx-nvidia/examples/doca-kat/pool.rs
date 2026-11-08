//! The registered-pool probe of `doca-kat` (WP-M0-09 task 2, MASTER_PLAN S0.9: "registered pools under the ≈ 4 GB
//! memlock limit"): test tooling, not product code. Shared by `main.rs` and, through `#[path]`, by
//! `tests/live_doca_kat_pool.rs` (the null-backend control).
//!
//! `doca-kat ... --pool-bytes TOTAL[:REGION]` registers a pool of TOTAL bytes on the delegated device as regions of
//! REGION bytes (default min(TOTAL, 64 MiB)), after [`RegistrationBudget::admits`] says it fits beside what the
//! process has already pinned; it holds every region, reads the budget again and releases them. One
//! `{"kind":"pool",...}` line records the budget before, the decision, what registered and the pinned delta:
//! - unfit: the budget refuses before anything registers; recorded, not a failure (the answer to the question);
//! - a registration refused after the budget admitted the pool: a failure (exit 1), the budget model is wrong for
//!   this device;
//! - the budget cannot be read: NO DATA (exit 2), never a pass.
//!
//! On the card, `pinned_delta_bytes` against `pinned_need_bytes` shows whether the DOCA mmap path charges the
//! pinned counter as the model says (qualify in M0); the null backend pins nothing, so its delta is 0.

use std::sync::Arc;

use nv_stx_nvidia::{
    Access, Device, OwnedBuffer, OwnerTag, PoolUnfit, Region, RegistrableMemory, RegistrationBudget,
};

/// The owner tag of every pool region (one tenant: the probe).
const POOL_OWNER: OwnerTag = OwnerTag(0x706f_6f6c);
/// The default region size.
const DEFAULT_REGION: u64 = 64 << 20;
/// At most this many regions (the context's default region table holds 4096).
pub(crate) const MAX_REGIONS: u64 = 1024;

/// The pool line.
#[derive(Debug, Clone, serde::Serialize)]
pub(crate) struct PoolOutcome {
    pub(crate) kind: &'static str,
    pub(crate) requested_bytes: u64,
    pub(crate) region_bytes: u64,
    pub(crate) regions: u64,
    /// Pinned bytes the pool needs (each region page-rounded).
    pub(crate) pinned_need_bytes: u64,
    pub(crate) budget_before: Option<RegistrationBudget>,
    pub(crate) admitted: bool,
    pub(crate) unfit: Option<PoolUnfit>,
    pub(crate) registered_regions: u64,
    pub(crate) registered_bytes: u64,
    /// `VmPin` with every region held minus `VmPin` before; `None` if the second reading failed.
    pub(crate) pinned_delta_bytes: Option<i64>,
    pub(crate) error: Option<String>,
    pub(crate) failed: bool,
    pub(crate) no_data: bool,
}

/// `TOTAL[:REGION]` in bytes: both nonzero, REGION ≤ TOTAL, at most [`MAX_REGIONS`] regions.
pub(crate) fn parse_spec(s: &str) -> Result<(u64, u64), String> {
    let bad = |why: &str| {
        format!("--pool-bytes {s:?}: {why} (usage: --pool-bytes TOTAL[:REGION], bytes)")
    };
    let num = |t: &str| t.parse::<u64>().map_err(|e| bad(&e.to_string()));
    let (total, region) = match s.split_once(':') {
        Some((t, r)) => (num(t)?, num(r)?),
        None => {
            let t = num(s)?;
            (t, t.min(DEFAULT_REGION))
        }
    };
    if total == 0 || region == 0 || region > total {
        return Err(bad("TOTAL and REGION must be nonzero and REGION <= TOTAL"));
    }
    if total.div_ceil(region) > MAX_REGIONS {
        return Err(bad(&format!("more than {MAX_REGIONS} regions")));
    }
    Ok((total, region))
}

/// The region sizes: `region` bytes each, the last one the remainder.
fn sizes(total: u64, region: u64) -> Vec<u64> {
    let n = total.div_ceil(region);
    (0..n).map(|i| region.min(total - i * region)).collect()
}

/// The calling process's budget, from `/proc/self/limits`, `/proc/self/status` and `/proc/self/auxv`. The tool reads
/// them, not the library: product code reads no `/proc/self/status` outside SEAM-13's uid reader (SEAM-01 CT-WS-64).
pub(crate) fn read_budget() -> Result<RegistrationBudget, String> {
    let r = |p: &str| std::fs::read(p).map_err(|e| format!("{p}: {e}"));
    let limits = String::from_utf8(r("/proc/self/limits")?).map_err(|e| e.to_string())?;
    let status = String::from_utf8(r("/proc/self/status")?).map_err(|e| e.to_string())?;
    RegistrationBudget::parse(&limits, &status, &r("/proc/self/auxv")?)
}

/// Run the pool probe on `dev`, reading the budget through `budget` ([`read_budget`] in the tool).
pub(crate) fn run_pool(
    dev: &Arc<Device>,
    total: u64,
    region: u64,
    budget: &dyn Fn() -> Result<RegistrationBudget, String>,
) -> PoolOutcome {
    let sz = sizes(total, region);
    let mut o = PoolOutcome {
        kind: "pool",
        requested_bytes: total,
        region_bytes: region,
        regions: sz.len() as u64,
        pinned_need_bytes: 0,
        budget_before: None,
        admitted: false,
        unfit: None,
        registered_regions: 0,
        registered_bytes: 0,
        pinned_delta_bytes: None,
        error: None,
        failed: false,
        no_data: false,
    };
    let before = match budget() {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(error = %e, "doca-kat pool: registration budget unreadable: NO DATA");
            o.error = Some(format!("budget: {e}"));
            o.no_data = true;
            return o;
        }
    };
    o.pinned_need_bytes = sz
        .iter()
        .fold(0u64, |a, &n| a.saturating_add(before.pinned_len(n)));
    let fit = before.admits(o.pinned_need_bytes);
    o.budget_before = Some(before.clone());
    if let Err(u) = fit {
        o.unfit = Some(u);
        return o;
    }
    o.admitted = true;
    let mut held = Vec::with_capacity(sz.len());
    for &n in &sz {
        let mem = usize::try_from(n)
            .ok()
            .and_then(OwnedBuffer::new)
            .map(|b| Arc::new(b) as Arc<dyn RegistrableMemory>);
        let Some(mem) = mem else {
            // the host could not allocate: not the device's answer
            o.error = Some(format!("no {n}-byte buffer"));
            o.no_data = true;
            return o;
        };
        match Region::register(dev, mem, Access::LOCAL_RW, POOL_OWNER) {
            Ok(r) => {
                o.registered_regions += 1;
                o.registered_bytes += n;
                held.push(r);
            }
            Err(e) => {
                tracing::warn!(region = o.registered_regions, bytes = n, error = ?e,
                    "doca-kat pool: registration refused after the budget admitted the pool");
                o.error = Some(format!("region {}: {e:?}", o.registered_regions));
                o.failed = true;
                return o;
            }
        }
    }
    o.pinned_delta_bytes = budget().ok().map(|after| {
        i64::try_from(after.pinned_bytes)
            .unwrap_or(i64::MAX)
            .saturating_sub(i64::try_from(before.pinned_bytes).unwrap_or(i64::MAX))
    });
    drop(held);
    o
}
