//! LAB S6.29 (no PR): `NVSTX_LAB_HASH_PIN=1` puts storage's runtime workers, where a PUT's window digest runs, one per
//! physical core of the process's CPU set, each on that core's first hyperthread sibling, and every other storage
//! thread on the other siblings. The question it answers (rwx3, x86 i4i.16xlarge): two SHA-256 hashers on one core's
//! siblings measured 0.92 GB/s each, against 1.32 GB/s on separate cores.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};

use rustix::thread::{CpuSet, sched_getaffinity, sched_setaffinity};

/// The pin plan: one first sibling per physical core (the workers' CPUs) and every other CPU of the set.
#[derive(Debug)]
pub(crate) struct Plan {
    pub(crate) primaries: Vec<usize>,
    pub(crate) others: Vec<usize>,
}

fn read_id(cpu: usize, what: &str) -> Option<u32> {
    std::fs::read_to_string(format!("/sys/devices/system/cpu/cpu{cpu}/topology/{what}"))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// `Some` when the switch is on and the process's CPU set has a core with two or more siblings in it.
pub(crate) fn plan() -> Option<Plan> {
    if std::env::var("NVSTX_LAB_HASH_PIN").ok().as_deref() != Some("1") {
        return None;
    }
    // the bed starts storage unpinned and pins it after start (the kit skips that for this arm), so the set comes from
    // `NVSTX_LAB_HASH_PIN_CPUS` (a cpulist, e.g. `0-7,32-39`) when given, else the process's own affinity
    let set = match std::env::var("NVSTX_LAB_HASH_PIN_CPUS") {
        Ok(list) => {
            let Some(s) = parse_cpulist(&list) else {
                tracing::warn!(target: "nvstx_lab_hash_pin", list, "lab hash pin: bad cpulist; off");
                return None;
            };
            s
        }
        Err(_) => match sched_getaffinity(None) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(target: "nvstx_lab_hash_pin", error = %e, "lab hash pin: no affinity; off");
                return None;
            }
        },
    };
    let mut cores: BTreeMap<(u32, u32), Vec<usize>> = BTreeMap::new();
    for cpu in (0..CpuSet::MAX_CPU).filter(|c| set.is_set(*c)) {
        let (Some(pkg), Some(core)) =
            (read_id(cpu, "physical_package_id"), read_id(cpu, "core_id"))
        else {
            tracing::warn!(target: "nvstx_lab_hash_pin", cpu, "lab hash pin: no topology; off");
            return None;
        };
        cores.entry((pkg, core)).or_default().push(cpu);
    }
    let mut primaries = Vec::new();
    let mut others = Vec::new();
    for cpus in cores.values() {
        if let Some((first, rest)) = cpus.split_first() {
            primaries.push(*first);
            others.extend_from_slice(rest);
        }
    }
    if others.is_empty() {
        tracing::warn!(target: "nvstx_lab_hash_pin", ?primaries, "lab hash pin: no SMT sibling in the set; off");
        return None;
    }
    primaries.sort_unstable();
    others.sort_unstable();
    Some(Plan { primaries, others })
}

/// A cpulist (`0-7,32-39`); `None` for anything else or an empty set.
fn parse_cpulist(list: &str) -> Option<CpuSet> {
    let mut s = CpuSet::new();
    let mut any = false;
    for part in list.trim().split(',') {
        let (a, b) = match part.split_once('-') {
            Some((a, b)) => (a.parse::<usize>().ok()?, b.parse::<usize>().ok()?),
            None => {
                let a = part.parse::<usize>().ok()?;
                (a, a)
            }
        };
        if a > b || b >= CpuSet::MAX_CPU {
            return None;
        }
        for c in a..=b {
            s.set(c);
            any = true;
        }
    }
    any.then_some(s)
}

fn set_of(cpus: &[usize]) -> CpuSet {
    let mut s = CpuSet::new();
    for c in cpus {
        s.set(*c);
    }
    s
}

/// Pins the calling thread (and so every thread it spawns later) to the other siblings.
pub(crate) fn pin_main(plan: &Plan) {
    if let Err(e) = sched_setaffinity(None, &set_of(&plan.others)) {
        tracing::warn!(target: "nvstx_lab_hash_pin", error = %e, "lab hash pin: main thread not pinned");
    }
}

/// Pins each of the runtime's `primaries.len()` workers to its own first sibling: one task per worker, each pinning
/// the thread it runs on and then holding it at a barrier until all have, so no worker runs two of them. Tasks
/// spawned from outside the runtime go to its shared queue, which every idle worker takes from.
pub(crate) fn pin_workers(rt: &tokio::runtime::Runtime, plan: &Plan) {
    let n = plan.primaries.len();
    let barrier = Arc::new(Barrier::new(n));
    let next = Arc::new(AtomicUsize::new(0));
    let primaries = Arc::new(plan.primaries.clone());
    let tasks: Vec<_> = (0..n)
        .map(|_| {
            let (barrier, next, primaries) = (barrier.clone(), next.clone(), primaries.clone());
            rt.spawn(async move {
                let i = next.fetch_add(1, Ordering::SeqCst);
                let cpu = primaries.get(i).copied();
                let pinned = cpu.is_some_and(|c| sched_setaffinity(None, &set_of(&[c])).is_ok());
                barrier.wait();
                (std::thread::current().id(), cpu, pinned)
            })
        })
        .collect();
    let done = rt.block_on(async {
        let mut out = Vec::with_capacity(n);
        for t in tasks {
            out.push(t.await.ok());
        }
        out
    });
    let threads: std::collections::HashSet<_> = done.iter().flatten().map(|(t, _, _)| *t).collect();
    let pinned = done.iter().flatten().filter(|(_, _, p)| *p).count();
    tracing::info!(
        target: "nvstx_lab_hash_pin",
        workers = n,
        distinct_threads = threads.len(),
        pinned,
        primaries = ?plan.primaries,
        others = ?plan.others,
        "lab hash pin: runtime workers one per physical core, every other thread on the other siblings"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cpulist_parses_ranges_and_singles_and_refuses_the_rest() {
        let s = parse_cpulist("0-7,32-39").unwrap();
        assert!((0..8).chain(32..40).all(|c| s.is_set(c)));
        assert!(!s.is_set(8) && !s.is_set(31) && !s.is_set(40));
        assert!(parse_cpulist("0,4").unwrap().is_set(4));
        for bad in ["", "x", "7-3", "0-", "1,,2"] {
            assert!(parse_cpulist(bad).is_none(), "{bad}");
        }
    }
}
