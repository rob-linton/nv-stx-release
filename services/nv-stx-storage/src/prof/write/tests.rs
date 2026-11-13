use super::*;
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

/// harness: both tests read and reset the process's counters ([`WR`]), so they run one at a time.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// A future that is pending once, for `d`, then ready with 7.
struct PendOnce(bool, Duration);

impl Future for PendOnce {
    type Output = u32;
    fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u32> {
        if self.0 {
            return Poll::Ready(7);
        }
        self.0 = true;
        std::thread::sleep(self.1);
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

fn run<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// The knob is `1` only. With the profile off (the process default: no test switches the global on), no site records
/// and a timed future only runs. With a site's own switch on, the window, PUT, pre-first-window and drive counters
/// accumulate. One test, because both halves read the process's counters.
#[test]
fn off_records_nothing_and_on_accumulates() {
    let _serial = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    assert!(super::super::wanted(Some(std::ffi::OsStr::new("1"))));
    assert!(!super::super::wanted(Some(std::ffi::OsStr::new("yes"))));
    assert!(!on());
    assert!(stamp().is_none());

    // OFF: every site records nothing
    dispatched(Instant::now());
    let pre = Pre::begin().accepted();
    assert!(pre.dispatched.is_none() && pre.begun.is_none() && pre.accepted.is_none());
    let mut off = Ingest::begin(pre);
    off.taken(stamp(), Instant::now());
    let mut w = off.window();
    assert_eq!(run(w.time(PendOnce(false, Duration::ZERO))), 7);
    assert_eq!((w.poll_ns, w.pend_ns), (0, 0));
    off.wrote(&w);
    off.done(true);
    off.done(false);
    let j = job_queueing(0, stamp(), 3);
    assert!(j.queued_at.is_none());
    let t = job_taken(0, j);
    assert!(t.is_none());
    job_done(0, t);
    job_unqueued(0, j);
    assert_eq!(WR.windows.load(Relaxed), 0);
    assert_eq!(WR.puts.load(Relaxed), 0);
    assert_eq!(WR.put_failed.load(Relaxed), 0);
    assert_eq!(WR.drv_jobs.load(Relaxed), 0);
    assert_eq!(WR.win_qwait.take().n, 0);
    assert_eq!(WR.pre_first.take().n, 0);
    assert_eq!(WR.drv_wait.take().n, 0);
    assert_eq!(WR.drives[0].queued.load(Relaxed), 0);

    // ON (the site's own switch, as `start` would set it for every site): the counters accumulate
    let t0 = Instant::now();
    let pre = Pre {
        dispatched: Some(t0),
        begun: Some(t0),
        accepted: Some(t0),
    };
    let mut put = Ingest {
        on: true,
        first: true,
        pre,
        ..Ingest::default()
    };
    put.taken(Some(t0), Instant::now());
    let mut w = put.window();
    assert_eq!(run(w.time(PendOnce(false, Duration::from_millis(3)))), 7);
    assert!(w.poll_ns >= 3_000_000, "{w:?}");
    assert!(w.pend_ns > 0, "{w:?}");
    put.wrote(&w);
    put.taken(Some(Instant::now()), Instant::now());
    put.done(true);
    assert_eq!(WR.windows.swap(0, Relaxed), 2);
    assert_eq!(WR.puts.swap(0, Relaxed), 1);
    assert_eq!(WR.win_qwait.take().n, 2);
    let (ww, ws) = (WR.win_write.take(), WR.win_sync.take());
    assert_eq!((ww.n, ws.n), (1, 1));
    assert!(ww.sum >= 3_000_000 && ws.sum > 0, "{ww:?} {ws:?}");
    assert_eq!(WR.put_sync.take().n, 1);
    assert_eq!(WR.put_write.take().n, 1);
    assert_eq!(WR.put_qwait.take().n, 1);
    // the pre-first-window phases record once per PUT (the first window only)
    for h in [&WR.pre_admit, &WR.pre_accept, &WR.pre_win, &WR.pre_first] {
        assert_eq!(h.take().n, 1);
    }
    // a drive job: queued (levels sampled), taken, answered; the live levels return to zero
    let j = job_queueing(1, Some(Instant::now()), 3);
    assert_eq!(WR.drives[1].queued.load(Relaxed), 1);
    let t = job_taken(1, j);
    assert_eq!(
        (
            WR.drives[1].queued.load(Relaxed),
            WR.drives[1].serving.load(Relaxed)
        ),
        (0, 1)
    );
    job_done(1, t);
    assert_eq!(WR.drives[1].serving.load(Relaxed), 0);
    assert_eq!(WR.drv_jobs.swap(0, Relaxed), 1);
    assert_eq!(WR.drv_records.swap(0, Relaxed), 3);
    assert_eq!(WR.drv_wait.take().n, 1);
    assert_eq!(WR.drv_svc.take().n, 1);
    assert_eq!(WR.drv_admit.take().n, 1);
    assert_eq!(WR.drives[1].jobs.swap(0, Relaxed), 1);
    assert_eq!(WR.drv_q.line(), "n=1 mean=1.00 max=1");
    // a drive past the profiled slots is only counted
    let j = job_queueing(DRIVE_SLOTS, Some(Instant::now()), 1);
    job_done(DRIVE_SLOTS, job_taken(DRIVE_SLOTS, j));
    assert_eq!(WR.drv_unprofiled.swap(0, Relaxed), 1);
}

const FIELDS: [&str; 30] = [
    "prof",
    "interval_s",
    "puts",
    "put_failed",
    "windows",
    "win_qwait_ns",
    "win_write_ns",
    "win_sync_ns",
    "put_qwait_ns",
    "put_write_ns",
    "put_sync_ns",
    "pre_admit_ns",
    "pre_accept_ns",
    "pre_win_ns",
    "pre_first_ns",
    "drv_jobs",
    "drv_records",
    "drv_q",
    "drv_busy",
    "drv_admit_ns",
    "drv_wait_ns",
    "drv_svc_ns",
    "drv_unprofiled",
    "pf_groups",
    "pf_fsyncs",
    "pf_lane_ns",
    "pf_lock_ns",
    "pf_write_ns",
    "pf_sync_ns",
    "pf_fsync_ns",
];

/// The interval's summary is one whole `nvstx.log.v1` line under the target `nvstx.prof`, through the subscriber
/// `main` installs: every field kept (no truncation) and none written `[redacted]`. With no drive job in the interval,
/// no drive line follows.
#[test]
fn the_summary_is_one_whole_line_with_every_field() {
    let _serial = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    #[derive(Clone, Default)]
    struct Buf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl crate::log::LineSink for Buf {
        fn write_line(&self, line: &[u8]) {
            if let Ok(mut b) = self.0.lock() {
                b.extend_from_slice(line);
            }
        }
    }
    // harness (the lb's R-FLAKE-1): a second dispatcher registered, so the scoped one is asked about each callsite
    static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
        tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
    });
    std::sync::LazyLock::force(&SECOND);
    let buf = Buf::default();
    let sub = crate::log::subscriber(buf.clone(), tracing_subscriber::EnvFilter::new("info"));
    tracing::subscriber::with_default(sub, || {
        tracing::callsite::rebuild_interest_cache();
        emit();
    });
    let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 1, "{text}");
    let r: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(r["f"]["target"], "nvstx.prof", "{text}");
    assert_eq!(r["f"]["prof"], "storage.write", "{text}");
    assert!(r.get("trunc").is_none(), "{text}");
    for name in FIELDS {
        assert!(!r["f"][name].is_null(), "{name}: {text}");
        assert_ne!(r["f"][name], "[redacted]", "{name}: {text}");
    }
}
