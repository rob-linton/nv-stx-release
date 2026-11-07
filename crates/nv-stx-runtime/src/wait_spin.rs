//! Bounded spin-then-park for short cross-thread and cross-process waits (S6.18, XO 8 November 2026).
//!
//! On x86 hosts with deep idle states, a thread that blocks for a few tens of microseconds lets its core enter C6, and
//! the wake-up then costs about 190 µs (nvstx-bench-x86-2's `intel_idle` C6 exit latency). The C6-only flip
//! (`evidence/runs/s618-c6-only-flip-x86-20261107`) made a single-client 64 KiB GET 5.7x faster. A product cannot
//! ask the customer to turn C6 off, so a waiter on the request path may first poll its ready condition for a bounded
//! window, then block exactly as before.
//!
//! The window is the services' `wait_spin_us` config key, in microseconds. It is **0 (off) by default**. With 0, no
//! helper here probes anything, and every call site runs the unchanged blocking path. It is capped at
//! [`MAX_WAIT_SPIN_US`]. A service sets it once at start ([`set_wait_spin_us`]), and the call sites read it
//! ([`wait_spin`]).

use std::future::Future;
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::Poll;
use std::time::{Duration, Instant};

/// The largest `wait_spin_us` a service accepts: a spin never holds a core longer than this per wait.
pub const MAX_WAIT_SPIN_US: u32 = 200;

/// `core::hint::spin_loop` calls between two probes of the ready condition (one probe may be a syscall).
const SPIN_BATCH: u32 = 16;

static WAIT_SPIN_US: AtomicU32 = AtomicU32::new(0);

/// Sets this process's spin window (the validated `wait_spin_us`); a value over [`MAX_WAIT_SPIN_US`] is clamped.
pub fn set_wait_spin_us(us: u32) {
    WAIT_SPIN_US.store(us.min(MAX_WAIT_SPIN_US), Ordering::Relaxed);
}

/// This process's spin window; zero (the default) is off.
pub fn wait_spin() -> Duration {
    Duration::from_micros(u64::from(WAIT_SPIN_US.load(Ordering::Relaxed)))
}

/// Probes `ready` until it returns true or `window` has passed, with `core::hint::spin_loop` between probes. True as
/// soon as `ready` does; false at the deadline. A zero window probes nothing and returns false, so the caller falls
/// through to its blocking wait unchanged.
pub fn spin_until(window: Duration, mut ready: impl FnMut() -> bool) -> bool {
    if window.is_zero() {
        return false;
    }
    let start = Instant::now();
    loop {
        if ready() {
            return true;
        }
        if start.elapsed() >= window {
            return false;
        }
        for _ in 0..SPIN_BATCH {
            std::hint::spin_loop();
        }
    }
}

/// Awaits `fut`, first polling it for up to `window` without yielding, then awaiting it as usual.
///
/// The future is polled with the caller's own task context (inside `block_on` or a task), never with a hand-made
/// waker, so a future that needs the runtime (a timer, IO, a channel) behaves exactly as when awaited. The spin polls
/// it through `tokio::task::unconstrained`, so tokio's cooperative budget cannot turn a ready channel into a forced
/// `Pending` partway through the window. A zero window awaits `fut` directly: nothing is wrapped and nothing spins.
pub async fn spin_then_await<F: Future>(window: Duration, fut: F) -> F::Output {
    if window.is_zero() {
        return fut.await;
    }
    let mut fut = std::pin::pin!(tokio::task::unconstrained(fut));
    let start = Instant::now();
    loop {
        let polled = std::future::poll_fn(|cx| {
            Poll::Ready(match fut.as_mut().poll(cx) {
                Poll::Ready(v) => Some(v),
                Poll::Pending => None,
            })
        })
        .await;
        if let Some(v) = polled {
            return v;
        }
        if start.elapsed() >= window {
            break;
        }
        for _ in 0..SPIN_BATCH {
            std::hint::spin_loop();
        }
    }
    fut.await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn a_zero_window_probes_nothing() {
        let probes = AtomicUsize::new(0);
        assert!(!spin_until(Duration::ZERO, || {
            probes.fetch_add(1, Ordering::Relaxed);
            true
        }));
        assert_eq!(probes.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn ready_inside_the_window_returns_at_once() {
        let mut n = 0u32;
        assert!(spin_until(Duration::from_secs(5), || {
            n += 1;
            n == 3
        }));
        assert_eq!(n, 3);
    }

    #[test]
    fn never_ready_falls_through_after_the_window() {
        let w = Duration::from_micros(200);
        let t = Instant::now();
        assert!(!spin_until(w, || false));
        assert!(t.elapsed() >= w);
    }

    #[test]
    fn the_window_is_clamped_and_off_by_default() {
        // the only test that writes the process-wide value; it leaves it at 0
        assert_eq!(wait_spin(), Duration::ZERO);
        set_wait_spin_us(u32::MAX);
        assert_eq!(
            wait_spin(),
            Duration::from_micros(u64::from(MAX_WAIT_SPIN_US))
        );
        set_wait_spin_us(0);
        assert_eq!(wait_spin(), Duration::ZERO);
    }

    /// The storage GET loop's shape (XO, 8 November 2026): a plain OS thread calls `Handle::block_on` on the next read,
    /// and the read finishes on a runtime worker 20 ms later, far past a 50 µs window. The spin falls through to the
    /// ordinary await and the read completes; it neither hangs nor panics for want of a runtime context.
    #[test]
    fn a_read_slower_than_the_window_falls_through_and_completes() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_time()
            .build()
            .unwrap_or_else(|e| panic!("runtime: {e}"));
        let (tx, mut rx) = tokio::sync::mpsc::channel::<u32>(1);
        rt.spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let _ = tx.send(7).await;
        });
        let h = rt.handle().clone();
        let got = std::thread::spawn(move || {
            let t = Instant::now();
            let v = h.block_on(spin_then_await(Duration::from_micros(50), rx.recv()));
            (v, t.elapsed())
        })
        .join()
        .unwrap_or_else(|_| panic!("the waiting thread panicked"));
        assert_eq!(got.0, Some(7));
        assert!(
            got.1 >= Duration::from_millis(15),
            "it waited for the read: {:?}",
            got.1
        );
    }

    /// A future that needs the runtime's timer is polled in its own task context during the spin: polling it registers
    /// with the timer and does not panic (a hand-made waker outside the runtime context would). On a current-thread
    /// runtime the timer only fires once the spin yields, so this completes after the fall-through.
    #[test]
    fn a_future_that_needs_the_runtime_is_polled_in_its_context() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap_or_else(|e| panic!("runtime: {e}"));
        let v = rt.block_on(spin_then_await(Duration::from_micros(100), async {
            tokio::time::sleep(Duration::from_micros(10)).await;
            5u8
        }));
        assert_eq!(v, 5);
    }

    #[test]
    fn a_zero_window_awaits_directly() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap_or_else(|e| panic!("runtime: {e}"));
        assert_eq!(
            rt.block_on(spin_then_await(Duration::ZERO, async { 9u8 })),
            9
        );
    }
}
