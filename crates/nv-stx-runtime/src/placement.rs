//! Quiet placement (SEAM-19 §3.10 table `placement`, fragment 1.0-15; default off). While a role's own load has stayed
//! at or below the threshold for the settle time, every thread of the process is narrowed to the quiet CPUs; the first
//! reading above the threshold widens every thread back to the mask it had before. At low load this keeps the
//! lb -> storage -> lb chain on warm cores instead of waking idle ones out of deep C-states (x86-2 64 KiB GET c1 with C6
//! on: +26 %, c32 flat; nv-stx6's A/B ab20).
//!
//! A role [`install`]s it once from its validated config (`nv_stx_config::placement`) and brackets each unit of load
//! with [`enter`] and [`leave`]; with nothing installed both are a relaxed atomic add and return. The affinity calls
//! stay inside the unit's `AllowedCPUs` (the cgroup bounds them, SEAM-19 §3.8 rule 5). Every switch is logged.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

/// A CPU set as an ascending list of CPU indices.
pub type Cpus = Vec<usize>;

/// Reads and sets the process's thread affinity (a port, so the switching is testable without a kernel).
pub trait Affinity: Send + Sync {
    /// The calling thread's affinity.
    ///
    /// # Errors
    /// The kernel's refusal.
    fn current(&self) -> std::io::Result<Cpus>;
    /// Sets every thread of the process to `cpus`; returns how many threads took it and how many refused.
    fn set_all(&self, cpus: &[usize]) -> (u32, u32);
}

/// The process's real affinity: `sched_getaffinity` of the calling thread, `sched_setaffinity` of every thread in
/// `/proc/self/task`.
pub struct ProcessAffinity;

/// The kernel's `CPU_SETSIZE`.
const MAX_CPU: usize = 1024;

impl Affinity for ProcessAffinity {
    fn current(&self) -> std::io::Result<Cpus> {
        let set = rustix::thread::sched_getaffinity(None)?;
        Ok((0..MAX_CPU.min(rustix::thread::CpuSet::MAX_CPU))
            .filter(|&c| set.is_set(c))
            .collect())
    }

    fn set_all(&self, cpus: &[usize]) -> (u32, u32) {
        let mut set = rustix::thread::CpuSet::new();
        for &c in cpus {
            if c < rustix::thread::CpuSet::MAX_CPU {
                set.set(c);
            }
        }
        let (mut ok, mut failed) = (0u32, 0u32);
        let Ok(dir) = std::fs::read_dir("/proc/self/task") else {
            return (0, 1);
        };
        for entry in dir.flatten() {
            let tid = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<i32>().ok())
                .and_then(rustix::process::Pid::from_raw);
            // a thread that exited since the listing is a refusal, never an error of the switch
            match tid.map(|t| rustix::thread::sched_setaffinity(Some(t), &set)) {
                Some(Ok(())) => ok = ok.saturating_add(1),
                _ => failed = failed.saturating_add(1),
            }
        }
        (ok, failed)
    }
}

/// One role's quiet placement.
pub struct Placer {
    quiet: Cpus,
    threshold: usize,
    settle_ns: u64,
    epoch: Instant,
    affinity: Box<dyn Affinity>,
    load: AtomicUsize,
    narrow: AtomicBool,
    /// When the load was last above the threshold, in ns after `epoch` (0: never).
    last_high_ns: AtomicU64,
    /// The mask the threads had before the narrowing; held while a switch runs.
    home: Mutex<Option<Cpus>>,
}

impl Placer {
    /// A placer narrowing to `quiet` while the load stays at or below `threshold` for `settle_ms`.
    pub fn new(quiet: Cpus, threshold: u32, settle_ms: u32, affinity: Box<dyn Affinity>) -> Placer {
        Placer {
            quiet,
            threshold: usize::try_from(threshold).unwrap_or(usize::MAX),
            settle_ns: u64::from(settle_ms).saturating_mul(1_000_000),
            epoch: Instant::now(),
            affinity,
            load: AtomicUsize::new(0),
            narrow: AtomicBool::new(false),
            last_high_ns: AtomicU64::new(0),
            home: Mutex::new(None),
        }
    }

    /// Whether the threads are narrowed now.
    pub fn is_narrow(&self) -> bool {
        self.narrow.load(Ordering::Acquire)
    }

    /// One unit of load starts.
    pub fn enter(&self) {
        let now = u64::try_from(self.epoch.elapsed().as_nanos()).unwrap_or(u64::MAX);
        self.enter_at(now);
    }

    /// One unit of load ends.
    pub fn leave(&self) {
        // never below zero, whatever the caller does
        let _ = self
            .load
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1));
    }

    /// [`Placer::enter`] at `now` ns after the placer's start.
    fn enter_at(&self, now: u64) {
        let n = self.load.fetch_add(1, Ordering::AcqRel).saturating_add(1);
        if n > self.threshold {
            self.last_high_ns.store(now, Ordering::Relaxed);
            if self.is_narrow() {
                self.switch(false, n);
            }
            return;
        }
        let quiet_for = now.saturating_sub(self.last_high_ns.load(Ordering::Relaxed));
        if now < self.settle_ns || quiet_for < self.settle_ns {
            return;
        }
        if !self.is_narrow() {
            self.switch(true, n);
        } else if self
            .affinity
            .current()
            .is_ok_and(|cur| cur.iter().any(|c| !self.quiet.contains(c)))
        {
            // narrowed, but something outside (an operator's taskset, a cgroup change) widened this thread again
            self.switch(true, n);
        }
    }

    fn switch(&self, narrow: bool, load: usize) {
        // another thread is switching: its switch decides
        let Ok(mut home) = self.home.try_lock() else {
            return;
        };
        if !narrow && !self.is_narrow() {
            return;
        }
        let started = Instant::now();
        let target = if narrow {
            match self.affinity.current() {
                Ok(cur) if cur.iter().any(|c| !self.quiet.contains(c)) => *home = Some(cur),
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(error = %e, "quiet placement: the thread affinity is unreadable; not narrowing");
                    return;
                }
            }
            self.quiet.clone()
        } else {
            match home.as_ref() {
                Some(h) => h.clone(),
                None => return,
            }
        };
        let (threads, failed) = self.affinity.set_all(&target);
        self.narrow.store(narrow, Ordering::Release);
        tracing::info!(
            event = if narrow { "narrow" } else { "widen" },
            load,
            threads,
            failed,
            took_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
            "quiet placement switch"
        );
    }
}

static PLACER: OnceLock<Placer> = OnceLock::new();

/// Installs the process's quiet placement over the real affinity. `false` when one is installed already.
pub fn install(quiet: Cpus, threshold: u32, settle_ms: u32) -> bool {
    let placer = Placer::new(quiet, threshold, settle_ms, Box::new(ProcessAffinity));
    let installed = PLACER.set(placer).is_ok();
    if installed {
        tracing::info!(threshold, settle_ms, "quiet placement on");
    }
    installed
}

/// One unit of the role's load starts (a no-op when nothing is installed).
pub fn enter() {
    if let Some(p) = PLACER.get() {
        p.enter();
    }
}

/// One unit of the role's load ends (a no-op when nothing is installed).
pub fn leave() {
    if let Some(p) = PLACER.get() {
        p.leave();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// A fake process: one mask shared by every thread, and a count of `set_all` calls.
    #[derive(Clone)]
    struct Fake(Arc<Mutex<(Cpus, u32)>>);

    impl Fake {
        fn new(start: &[usize]) -> Fake {
            Fake(Arc::new(Mutex::new((start.to_vec(), 0))))
        }
        fn mask(&self) -> Cpus {
            self.0.lock().map(|g| g.0.clone()).unwrap_or_default()
        }
        fn sets(&self) -> u32 {
            self.0.lock().map(|g| g.1).unwrap_or_default()
        }
        fn repin(&self, to: &[usize]) {
            if let Ok(mut g) = self.0.lock() {
                g.0 = to.to_vec();
            }
        }
    }

    impl Affinity for Fake {
        fn current(&self) -> std::io::Result<Cpus> {
            Ok(self.mask())
        }
        fn set_all(&self, cpus: &[usize]) -> (u32, u32) {
            if let Ok(mut g) = self.0.lock() {
                g.0 = cpus.to_vec();
                g.1 += 1;
            }
            (3, 0)
        }
    }

    const MS: u64 = 1_000_000;
    const HOME: [usize; 4] = [0, 1, 2, 3];
    const QUIET: [usize; 2] = [0, 1];

    fn placer(f: &Fake) -> Placer {
        Placer::new(QUIET.to_vec(), 1, 200, Box::new(f.clone()))
    }

    #[test]
    fn narrows_only_after_the_settle_time() {
        let f = Fake::new(&HOME);
        let p = placer(&f);
        p.enter_at(100 * MS);
        p.leave();
        assert!(!p.is_narrow(), "narrowed before the settle time");
        assert_eq!(f.mask(), HOME);
        p.enter_at(200 * MS);
        p.leave();
        assert!(p.is_narrow());
        assert_eq!(f.mask(), QUIET);
        // a quiet second request does not switch again
        p.enter_at(300 * MS);
        p.leave();
        assert_eq!(f.sets(), 1);
    }

    #[test]
    fn widens_on_the_first_reading_above_the_threshold_and_settles_again() {
        let f = Fake::new(&HOME);
        let p = placer(&f);
        p.enter_at(300 * MS);
        assert!(p.is_narrow());
        // a second unit while the first is held: load 2 > 1
        p.enter_at(301 * MS);
        assert!(!p.is_narrow());
        assert_eq!(
            f.mask(),
            HOME,
            "widened back to the mask before the narrowing"
        );
        p.leave();
        p.leave();
        // quiet again, but not yet for the settle time since the high reading
        p.enter_at(400 * MS);
        p.leave();
        assert!(!p.is_narrow());
        p.enter_at(501 * MS);
        p.leave();
        assert!(p.is_narrow());
        assert_eq!(f.sets(), 3);
    }

    #[test]
    fn an_outside_repin_is_narrowed_again_and_becomes_the_new_home() {
        let f = Fake::new(&HOME);
        let p = placer(&f);
        p.enter_at(300 * MS);
        p.leave();
        assert!(p.is_narrow());
        let wider = [0, 1, 2, 3, 4, 5];
        f.repin(&wider);
        p.enter_at(400 * MS);
        p.leave();
        assert_eq!(f.mask(), QUIET, "re-narrowed after the outside re-pin");
        p.enter_at(401 * MS);
        p.enter_at(402 * MS);
        assert_eq!(
            f.mask(),
            wider,
            "the widen restores the mask the threads last had outside the quiet set"
        );
    }

    #[test]
    fn a_threshold_above_one_keeps_small_load_narrow() {
        let f = Fake::new(&HOME);
        let p = Placer::new(QUIET.to_vec(), 2, 200, Box::new(f.clone()));
        p.enter_at(300 * MS);
        p.enter_at(301 * MS);
        assert!(p.is_narrow(), "load 2 is at the threshold");
        p.enter_at(302 * MS);
        assert!(!p.is_narrow(), "load 3 is above it");
    }

    #[test]
    fn leave_never_goes_below_zero() {
        let f = Fake::new(&HOME);
        let p = placer(&f);
        p.leave();
        p.leave();
        p.enter_at(300 * MS);
        assert!(
            p.is_narrow(),
            "a stray leave left the load at 0, so this is load 1"
        );
    }

    #[test]
    fn nothing_installed_is_a_no_op() {
        // the process-wide placer of this test binary is never installed
        enter();
        leave();
        assert!(PLACER.get().is_none());
    }
}
