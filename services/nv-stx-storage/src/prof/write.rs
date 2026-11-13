//! measurement-only (P6): storage's PUT write profile. At c64 a PUT's durable wait grew from 34 ms (c16) to 401 ms
//! while the disk was idle (P5: `ingest_q` 3.7 -> 92, the per-window write 73 us -> 410 us). This profile splits that
//! wait into where it is spent, so the cause is measured before any lever is pulled. It changes no behaviour.
//!
//! - **Per window** (the PUT's ingest thread, `route_put::ingest_body`):
//!   - `win_qwait_ns`: from the session's send to the ingest thread taking the window. This includes any time the send
//!     blocked on a full queue (P5 `put_qfull_ns`).
//!   - `win_write_ns`: time spent inside `write_to`'s polls (digest, cut, copies, job issue), excluding any durable wait
//!     an inline store write ran in them.
//!   - `win_sync_ns`: time `write_to` waited. That is time it was pending (on a drive job's answer, which covers the
//!     job's admission, queue and service), plus any durable wait an inline store write ran in its polls.
//! - **Per PUT**: the sums of those three over its windows (`put_*_ns`). The pre-first-window phases are:
//!   - `pre_admit_ns`: the Dispatch's arrival to `route_put`.
//!   - `pre_accept_ns`: `route_put` to `Accepted` sent.
//!   - `pre_win_ns`: `Accepted` sent to the first window queued.
//!   - `pre_first_ns`: the Dispatch's arrival to the first window's ingest start. Without a Dispatch stamp, this is
//!     measured from `route_put` instead.
//! - **Per drive job** (`drives.rs`, the per-pool writer threads):
//!   - `drv_q` and `drv_busy`: the drive's queued jobs (this one included) and the jobs in service, both sampled at
//!     enqueue.
//!   - `drv_admit_ns`: the wait for one of the drive's admission permits.
//!   - `drv_wait_ns`: enqueue to a writer thread taking the job.
//!   - `drv_svc_ns`: from the take to the job answered.
//!   - CP-014's split of that service: `pf_lane_ns` (lane lookup or new segment), `pf_lock_ns` (lane lock wait),
//!     `pf_write_ns` (encode and `pwritev`), `pf_sync_ns` (durable wait, own or joined), `pf_fsync_ns` (the
//!     `fdatasync`s the thread ran itself), `pf_groups` and `pf_fsyncs`.
//!   - Inline store writes (no drive) record into the `pf_*` fields too, per window that wrote.
//!
//! Off unless `NV_STX_PROF_WRITE=1` when the process starts ([`start`], read once). Off, each site costs one relaxed
//! load (or a check of a bool it took once) and records nothing. On, each site adds a few relaxed atomics, and one
//! thread of its own writes one `nvstx.prof` `storage.write` summary line every [`INTERVAL`]. That thread also writes
//! one `storage.write.drive` line per drive that ran a job in the interval, because a log field holds at most 256 B,
//! too little for every drive.

use std::cell::Cell;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::Instant;

use super::{Gauge, Hist, INTERVAL, nanos};

/// measurement-only (P6): the switch, read once at process start.
pub(crate) const KNOB: &str = "NV_STX_PROF_WRITE";

static ON: AtomicBool = AtomicBool::new(false);

/// measurement-only (P6): whether the profile records (one relaxed load).
#[inline]
pub(crate) fn on() -> bool {
    ON.load(Relaxed)
}

/// A stamp when the profile records.
#[inline]
pub(crate) fn stamp() -> Option<Instant> {
    on().then(Instant::now)
}

/// Switches the profile (and CP-014's timings) on or off.
fn set(v: bool) {
    ON.store(v, Relaxed);
    #[cfg(feature = "provider-cp-014")]
    nv_stx_cp_014_xfs_store::prof::set_on(v);
}

/// measurement-only (P6): reads [`KNOB`] once. When it is `1`, switches the profile on and starts the reporter thread.
pub(crate) fn start() {
    if !super::wanted(std::env::var_os(KNOB).as_deref()) {
        return;
    }
    set(true);
    let spawned = std::thread::Builder::new()
        .name("nvstx-prof-w".into())
        .spawn(|| {
            loop {
                std::thread::sleep(INTERVAL);
                emit();
            }
        });
    if spawned.is_ok() {
        tracing::info!(target: "nvstx.prof", knob = KNOB, interval_s = INTERVAL.as_secs(), "storage: write profile on (measurement-only, P6)");
    } else {
        set(false);
        tracing::warn!(target: "nvstx.prof", "storage: the write profile's reporter thread did not start; the profile stays off");
    }
}

/// CP-014's timings taken on this thread (zero without CP-014).
#[derive(Clone, Copy, Debug, Default)]
struct Pf {
    groups: u64,
    lane_ns: u64,
    lock_ns: u64,
    write_ns: u64,
    sync_ns: u64,
    fsyncs: u64,
    fsync_ns: u64,
}

fn take_pf() -> Pf {
    #[cfg(feature = "provider-cp-014")]
    {
        let t = nv_stx_cp_014_xfs_store::prof::take_thread();
        Pf {
            groups: t.groups,
            lane_ns: t.lane_ns,
            lock_ns: t.lock_ns,
            write_ns: t.write_ns,
            sync_ns: t.sync_ns,
            fsyncs: t.fsyncs,
            fsync_ns: t.fsync_ns,
        }
    }
    #[cfg(not(feature = "provider-cp-014"))]
    Pf::default()
}

/// Drive slots profiled. A drive at a higher index is only counted ([`Write::drv_unprofiled`]).
pub(crate) const DRIVE_SLOTS: usize = 32;

/// measurement-only (P6): one drive's interval counters (levels are sampled; times in ns).
pub(crate) struct DriveSlot {
    jobs: AtomicU64,
    records: AtomicU64,
    q: Gauge,
    busy: Gauge,
    admit: Gauge,
    wait: Gauge,
    svc: Gauge,
    lane: Gauge,
    lock: Gauge,
    write: Gauge,
    sync: Gauge,
    fsync: Gauge,
    fsyncs: AtomicU64,
    /// Live, never reset: jobs queued and not yet taken, and jobs in service.
    queued: AtomicU64,
    serving: AtomicU64,
}

impl DriveSlot {
    const fn new() -> DriveSlot {
        DriveSlot {
            jobs: AtomicU64::new(0),
            records: AtomicU64::new(0),
            q: Gauge::new(),
            busy: Gauge::new(),
            admit: Gauge::new(),
            wait: Gauge::new(),
            svc: Gauge::new(),
            lane: Gauge::new(),
            lock: Gauge::new(),
            write: Gauge::new(),
            sync: Gauge::new(),
            fsync: Gauge::new(),
            fsyncs: AtomicU64::new(0),
            queued: AtomicU64::new(0),
            serving: AtomicU64::new(0),
        }
    }
}

/// measurement-only (P6): the storage process's write counters.
pub(crate) struct Write {
    pub(crate) puts: AtomicU64,
    pub(crate) put_failed: AtomicU64,
    pub(crate) windows: AtomicU64,
    pub(crate) win_qwait: Hist,
    pub(crate) win_write: Hist,
    pub(crate) win_sync: Hist,
    pub(crate) put_qwait: Hist,
    pub(crate) put_write: Hist,
    pub(crate) put_sync: Hist,
    pub(crate) pre_admit: Hist,
    pub(crate) pre_accept: Hist,
    pub(crate) pre_win: Hist,
    pub(crate) pre_first: Hist,
    pub(crate) drv_jobs: AtomicU64,
    pub(crate) drv_records: AtomicU64,
    pub(crate) drv_q: Gauge,
    pub(crate) drv_busy: Gauge,
    pub(crate) drv_admit: Hist,
    pub(crate) drv_wait: Hist,
    pub(crate) drv_svc: Hist,
    pub(crate) drv_unprofiled: AtomicU64,
    pub(crate) pf_groups: AtomicU64,
    pub(crate) pf_fsyncs: AtomicU64,
    pub(crate) pf_lane: Hist,
    pub(crate) pf_lock: Hist,
    pub(crate) pf_write: Hist,
    pub(crate) pf_sync: Hist,
    pub(crate) pf_fsync: Hist,
    drives: [DriveSlot; DRIVE_SLOTS],
}

impl Write {
    const fn new() -> Write {
        Write {
            puts: AtomicU64::new(0),
            put_failed: AtomicU64::new(0),
            windows: AtomicU64::new(0),
            win_qwait: Hist::new(),
            win_write: Hist::new(),
            win_sync: Hist::new(),
            put_qwait: Hist::new(),
            put_write: Hist::new(),
            put_sync: Hist::new(),
            pre_admit: Hist::new(),
            pre_accept: Hist::new(),
            pre_win: Hist::new(),
            pre_first: Hist::new(),
            drv_jobs: AtomicU64::new(0),
            drv_records: AtomicU64::new(0),
            drv_q: Gauge::new(),
            drv_busy: Gauge::new(),
            drv_admit: Hist::new(),
            drv_wait: Hist::new(),
            drv_svc: Hist::new(),
            drv_unprofiled: AtomicU64::new(0),
            pf_groups: AtomicU64::new(0),
            pf_fsyncs: AtomicU64::new(0),
            pf_lane: Hist::new(),
            pf_lock: Hist::new(),
            pf_write: Hist::new(),
            pf_sync: Hist::new(),
            pf_fsync: Hist::new(),
            drives: [const { DriveSlot::new() }; DRIVE_SLOTS],
        }
    }

    /// CP-014's split of one store write call (a drive job, or a window's inline write), into the aggregate and, for
    /// a drive, its slot.
    fn pf(&self, p: Pf, slot: Option<&DriveSlot>) {
        if p.groups == 0 {
            return;
        }
        self.pf_groups.fetch_add(p.groups, Relaxed);
        self.pf_fsyncs.fetch_add(p.fsyncs, Relaxed);
        self.pf_lane.record(p.lane_ns);
        self.pf_lock.record(p.lock_ns);
        self.pf_write.record(p.write_ns);
        self.pf_sync.record(p.sync_ns);
        if p.fsyncs > 0 {
            self.pf_fsync.record(p.fsync_ns);
        }
        if let Some(d) = slot {
            d.lane.record(p.lane_ns);
            d.lock.record(p.lock_ns);
            d.write.record(p.write_ns);
            d.sync.record(p.sync_ns);
            if p.fsyncs > 0 {
                d.fsync.record(p.fsync_ns);
            }
            d.fsyncs.fetch_add(p.fsyncs, Relaxed);
        }
    }
}

/// measurement-only (P6): the process's counters.
pub(crate) static WR: Write = Write::new();

/// measurement-only (P6): writes the interval's `storage.write` line, then one `storage.write.drive` line per drive that
/// ran a job, and resets the interval counters.
pub(crate) fn emit() {
    let s = &WR;
    let win_qwait_ns = s.win_qwait.take().line();
    let win_write_ns = s.win_write.take().line();
    let win_sync_ns = s.win_sync.take().line();
    let put_qwait_ns = s.put_qwait.take().line();
    let put_write_ns = s.put_write.take().line();
    let put_sync_ns = s.put_sync.take().line();
    let pre_admit_ns = s.pre_admit.take().line();
    let pre_accept_ns = s.pre_accept.take().line();
    let pre_win_ns = s.pre_win.take().line();
    let pre_first_ns = s.pre_first.take().line();
    let drv_q = s.drv_q.line();
    let drv_busy = s.drv_busy.line();
    let drv_admit_ns = s.drv_admit.take().line();
    let drv_wait_ns = s.drv_wait.take().line();
    let drv_svc_ns = s.drv_svc.take().line();
    let pf_lane_ns = s.pf_lane.take().line();
    let pf_lock_ns = s.pf_lock.take().line();
    let pf_write_ns = s.pf_write.take().line();
    let pf_sync_ns = s.pf_sync.take().line();
    let pf_fsync_ns = s.pf_fsync.take().line();
    tracing::info!(
        target: "nvstx.prof",
        prof = "storage.write",
        interval_s = INTERVAL.as_secs(),
        puts = s.puts.swap(0, Relaxed),
        put_failed = s.put_failed.swap(0, Relaxed),
        windows = s.windows.swap(0, Relaxed),
        win_qwait_ns = win_qwait_ns.as_str(),
        win_write_ns = win_write_ns.as_str(),
        win_sync_ns = win_sync_ns.as_str(),
        put_qwait_ns = put_qwait_ns.as_str(),
        put_write_ns = put_write_ns.as_str(),
        put_sync_ns = put_sync_ns.as_str(),
        pre_admit_ns = pre_admit_ns.as_str(),
        pre_accept_ns = pre_accept_ns.as_str(),
        pre_win_ns = pre_win_ns.as_str(),
        pre_first_ns = pre_first_ns.as_str(),
        drv_jobs = s.drv_jobs.swap(0, Relaxed),
        drv_records = s.drv_records.swap(0, Relaxed),
        drv_q = drv_q.as_str(),
        drv_busy = drv_busy.as_str(),
        drv_admit_ns = drv_admit_ns.as_str(),
        drv_wait_ns = drv_wait_ns.as_str(),
        drv_svc_ns = drv_svc_ns.as_str(),
        drv_unprofiled = s.drv_unprofiled.swap(0, Relaxed),
        pf_groups = s.pf_groups.swap(0, Relaxed),
        pf_fsyncs = s.pf_fsyncs.swap(0, Relaxed),
        pf_lane_ns = pf_lane_ns.as_str(),
        pf_lock_ns = pf_lock_ns.as_str(),
        pf_write_ns = pf_write_ns.as_str(),
        pf_sync_ns = pf_sync_ns.as_str(),
        pf_fsync_ns = pf_fsync_ns.as_str(),
        "prof"
    );
    for (i, d) in s.drives.iter().enumerate() {
        let jobs = d.jobs.swap(0, Relaxed);
        if jobs == 0 {
            continue;
        }
        let (q, busy, admit_ns, wait_ns, svc_ns) = (
            d.q.line(),
            d.busy.line(),
            d.admit.line(),
            d.wait.line(),
            d.svc.line(),
        );
        let (lane_ns, lock_ns, write_ns, sync_ns, fsync_ns) = (
            d.lane.line(),
            d.lock.line(),
            d.write.line(),
            d.sync.line(),
            d.fsync.line(),
        );
        tracing::info!(
            target: "nvstx.prof",
            prof = "storage.write.drive",
            interval_s = INTERVAL.as_secs(),
            drive = i,
            jobs,
            records = d.records.swap(0, Relaxed),
            q = q.as_str(),
            busy = busy.as_str(),
            admit_ns = admit_ns.as_str(),
            wait_ns = wait_ns.as_str(),
            svc_ns = svc_ns.as_str(),
            lane_ns = lane_ns.as_str(),
            lock_ns = lock_ns.as_str(),
            write_ns = write_ns.as_str(),
            sync_ns = sync_ns.as_str(),
            fsync_ns = fsync_ns.as_str(),
            fsyncs = d.fsyncs.swap(0, Relaxed),
            "prof"
        );
    }
}

/// measurement-only (P6): one drive job's queue stamp. The drive functions take the drive's index in its set.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Job {
    /// When the job was queued (`None`: the profile is off and the job was not counted).
    pub(crate) queued_at: Option<Instant>,
}

fn slot(i: usize) -> Option<&'static DriveSlot> {
    let d = WR.drives.get(i);
    if d.is_none() {
        WR.drv_unprofiled.fetch_add(1, Relaxed);
    }
    d
}

/// A job for drive `i` was admitted (its permit asked for at `admit_at`) and is about to be queued. This counts it
/// queued first, so the writer thread never counts it out before it is counted in, and samples the drive's levels.
pub(crate) fn job_queueing(i: usize, admit_at: Option<Instant>, records: usize) -> Job {
    let Some(admit_at) = admit_at else {
        return Job::default();
    };
    let now = Instant::now();
    let admit = nanos(now.saturating_duration_since(admit_at));
    let n = u64::try_from(records).unwrap_or(u64::MAX);
    WR.drv_jobs.fetch_add(1, Relaxed);
    WR.drv_records.fetch_add(n, Relaxed);
    WR.drv_admit.record(admit);
    if let Some(d) = slot(i) {
        let q = d.queued.fetch_add(1, Relaxed).saturating_add(1);
        let busy = d.serving.load(Relaxed);
        d.jobs.fetch_add(1, Relaxed);
        d.records.fetch_add(n, Relaxed);
        d.admit.record(admit);
        d.q.record(q);
        d.busy.record(busy);
        WR.drv_q.record(q);
        WR.drv_busy.record(busy);
    }
    Job {
        queued_at: Some(now),
    }
}

/// The job counted by [`job_queueing`] was never queued (the drive closed).
pub(crate) fn job_unqueued(i: usize, job: Job) {
    if job.queued_at.is_some()
        && let Some(d) = WR.drives.get(i)
    {
        d.queued.fetch_sub(1, Relaxed);
    }
}

/// A writer thread of drive `i` took the job. Returns the stamp its service is measured from.
pub(crate) fn job_taken(i: usize, job: Job) -> Option<Instant> {
    let queued_at = job.queued_at?;
    let now = Instant::now();
    let wait = nanos(now.saturating_duration_since(queued_at));
    WR.drv_wait.record(wait);
    if let Some(d) = WR.drives.get(i) {
        d.queued.fetch_sub(1, Relaxed);
        d.serving.fetch_add(1, Relaxed);
        d.wait.record(wait);
    }
    // CP-014's timings from here on are this job's
    let _ = take_pf();
    Some(now)
}

/// The writer thread of drive `i` answered the job it took at `taken`.
pub(crate) fn job_done(i: usize, taken: Option<Instant>) {
    let Some(taken) = taken else { return };
    let svc = nanos(taken.elapsed());
    WR.drv_svc.record(svc);
    let d = WR.drives.get(i);
    if let Some(d) = d {
        d.serving.fetch_sub(1, Relaxed);
        d.svc.record(svc);
    }
    WR.pf(take_pf(), d);
}

/// measurement-only (P6): the pre-first-window stamps of one PUT.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Pre {
    /// The Dispatch's arrival (`exec::serve`'s dispatch).
    pub(crate) dispatched: Option<Instant>,
    /// `route_put`'s start.
    pub(crate) begun: Option<Instant>,
    /// `Accepted` sent.
    pub(crate) accepted: Option<Instant>,
}

thread_local! {
    /// The session thread's last PUT or UploadPart Dispatch arrival, taken by `route_put`.
    static DISPATCHED: Cell<Option<Instant>> = const { Cell::new(None) };
}

/// A PUT or UploadPart Dispatch arrived at `at` on this thread.
pub(crate) fn dispatched(at: Instant) {
    if on() {
        DISPATCHED.with(|c| c.set(Some(at)));
    }
}

impl Pre {
    /// `route_put` starts: the Dispatch's stamp (taken, so a later PUT never reads it) and its own.
    pub(crate) fn begin() -> Pre {
        if !on() {
            return Pre::default();
        }
        Pre {
            dispatched: DISPATCHED.with(Cell::take),
            begun: Some(Instant::now()),
            accepted: None,
        }
    }

    /// `Accepted` was sent.
    pub(crate) fn accepted(self) -> Pre {
        Pre {
            accepted: self.begun.map(|_| Instant::now()),
            ..self
        }
    }
}

fn between(a: Option<Instant>, b: Option<Instant>) -> Option<u64> {
    Some(nanos(b?.saturating_duration_since(a?)))
}

/// measurement-only (P6): one PUT's ingest-thread profile (plain fields, owned by the ingest thread).
#[derive(Debug, Default)]
pub(crate) struct Ingest {
    on: bool,
    pre: Pre,
    first: bool,
    qwait: u64,
    write: u64,
    sync: u64,
}

/// measurement-only (P6): one window's `write_to`, timed by its polls ([`Win::time`]).
#[derive(Debug, Default)]
pub(crate) struct Win {
    on: bool,
    poll_ns: u64,
    pend_ns: u64,
}

impl Win {
    /// Runs `f` to its end. When the profile records, this sums the time spent inside its polls and the time it was
    /// pending between them. Off, it only awaits `f`.
    pub(crate) async fn time<F: Future>(&mut self, f: F) -> F::Output {
        if !self.on {
            return f.await;
        }
        let mut f = std::pin::pin!(f);
        let mut pended: Option<Instant> = None;
        std::future::poll_fn(|cx| {
            let start = Instant::now();
            if let Some(p) = pended.take() {
                self.pend_ns = self
                    .pend_ns
                    .saturating_add(nanos(start.saturating_duration_since(p)));
            }
            let r = f.as_mut().poll(cx);
            let end = Instant::now();
            self.poll_ns = self
                .poll_ns
                .saturating_add(nanos(end.saturating_duration_since(start)));
            if r.is_pending() {
                pended = Some(end);
            }
            r
        })
        .await
    }
}

impl Ingest {
    /// The PUT's body starts, with its pre-first-window stamps.
    pub(crate) fn begin(pre: Pre) -> Ingest {
        Ingest {
            on: on(),
            pre,
            first: true,
            ..Ingest::default()
        }
    }

    /// The ingest thread took a window queued at `queued_at` ([`stamp`] on the session thread), at `at`.
    pub(crate) fn taken(&mut self, queued_at: Option<Instant>, at: Instant) {
        if !self.on {
            return;
        }
        WR.windows.fetch_add(1, Relaxed);
        if let Some(q) = between(queued_at, Some(at)) {
            WR.win_qwait.record(q);
            self.qwait = self.qwait.saturating_add(q);
        }
        if std::mem::take(&mut self.first) {
            let p = self.pre;
            if let Some(ns) = between(p.dispatched, p.begun) {
                WR.pre_admit.record(ns);
            }
            if let Some(ns) = between(p.begun, p.accepted) {
                WR.pre_accept.record(ns);
            }
            if let Some(ns) = between(p.accepted, queued_at) {
                WR.pre_win.record(ns);
            }
            if let Some(ns) = between(p.dispatched.or(p.begun), Some(at)) {
                WR.pre_first.record(ns);
            }
        }
    }

    /// A window's timer. Before it runs, it drops any CP-014 timings this thread holds from outside the window.
    pub(crate) fn window(&self) -> Win {
        if self.on {
            let _ = take_pf();
        }
        Win {
            on: self.on,
            ..Win::default()
        }
    }

    /// The window's `write_to` ended. Its inline store writes, if any, count their durable wait as sync.
    pub(crate) fn wrote(&mut self, w: &Win) {
        if !self.on {
            return;
        }
        let pf = take_pf();
        let write = w.poll_ns.saturating_sub(pf.sync_ns);
        let sync = w.pend_ns.saturating_add(pf.sync_ns.min(w.poll_ns));
        WR.win_write.record(write);
        WR.win_sync.record(sync);
        WR.pf(pf, None);
        self.write = self.write.saturating_add(write);
        self.sync = self.sync.saturating_add(sync);
    }

    /// The body ended (`ok`: every window written and the first other event in hand).
    pub(crate) fn done(&self, ok: bool) {
        if !self.on {
            return;
        }
        if !ok {
            WR.put_failed.fetch_add(1, Relaxed);
            return;
        }
        WR.puts.fetch_add(1, Relaxed);
        WR.put_qwait.record(self.qwait);
        WR.put_write.record(self.write);
        WR.put_sync.record(self.sync);
    }
}

#[cfg(test)]
mod tests;
