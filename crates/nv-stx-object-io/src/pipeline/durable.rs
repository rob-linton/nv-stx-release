//! The durability stage: group commit over a [`Batcher`] (SEAM-05 §8 "Pipelining", SEAM-04 §3.16; D36 rule (b)).
//!
//! One task collects records from a bounded channel into batches. A batch goes to the caller's `flush` when it reaches
//! `max_items` or `max_bytes`, or when its oldest record has waited `linger`. `flush` writes the batch's records and
//! makes them durable with ONE flush (in S2b, CP-014's lane append and its `fdatasync`), then hands the batch back with
//! the outcome. Only then does the stage emit `(record, outcome)` for every record of the batch, in push order: a
//! success for all of them, or the same failure for all of them.
//!
//! `flush` takes the [`Batch`] by value and must return it. A `Batch` has private fields and only a [`Batcher`] makes
//! one, so a flusher can neither take a record out of a batch nor fabricate one, and nothing reaches the next stage
//! except through [`Batch::finish`].
//!
//! The batch buffer is recycled after its records are handed on, so a steady stream allocates nothing per batch.
//!
//! Clock: every instant given to the batcher comes from `tokio::time::Instant`, so the linger works under a paused
//! test clock and the batcher compares instants from one source only.
//!
//! Meter: `bytes` counts acknowledged durable logical bytes only (a failed flush adds busy time, no bytes). One op is
//! one flush, not one record, and `ops` counts failed flushes too (a conservative flush rate: it never hides a flush
//! that cost time).

use std::convert::Infallible;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::batch::{Batch, Batcher};
use super::health::BoardSlot;
use super::stage::{NO_RESPAWN, Respawn, supervise};
// SEAM-18 INV-TEL-31: the workspace's one stage meter (§3.12.1); relaxed atomics, no allocation or lock
use nv_stx_telemetry::stage::StageMeter;

/// When a batch is flushed: at `max_items` records, at `max_bytes` logical bytes, or once its oldest record has waited
/// `linger`.
#[derive(Clone, Copy, Debug)]
pub struct BatchLimits {
    pub max_items: usize,
    pub max_bytes: u64,
    pub linger: Duration,
}

/// Start the durability stage. Returns when the input has closed and the last batch has been flushed and handed on,
/// or when the downstream has closed (the records not yet handed on are then never acknowledged).
///
/// The linger timer needs a Tokio runtime with the time driver enabled (`enable_time` or `enable_all`, as the
/// service runtimes are built); on a runtime without it Tokio panics at the first linger wait.
///
/// The stage's one task is not replaced if it panics ([`NO_RESPAWN`]); the write path runs it supervised.
pub fn spawn_batch_stage<I, E, F, Fut>(
    meter: Arc<StageMeter>,
    rx: mpsc::Receiver<I>,
    tx: mpsc::Sender<(I, Result<(), E>)>,
    bytes_of: fn(&I) -> u64,
    limits: BatchLimits,
    flush: F,
) -> JoinHandle<Result<(), Infallible>>
where
    I: Send + 'static,
    E: Clone + Send + 'static,
    F: Fn(Batch<I>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = (Batch<I>, Result<(), E>)> + Send,
{
    spawn_supervised_batch_stage(meter, rx, tx, bytes_of, limits, flush, NO_RESPAWN, None)
}

/// [`spawn_batch_stage`] under a supervisor: if its task panics (in `flush`, say), the batch it held is dropped with it
/// and, per `respawn`, a new task with a fresh [`Batcher`] takes over the same input. Its live count is kept on `slot`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_supervised_batch_stage<I, E, F, Fut>(
    meter: Arc<StageMeter>,
    rx: mpsc::Receiver<I>,
    tx: mpsc::Sender<(I, Result<(), E>)>,
    bytes_of: fn(&I) -> u64,
    limits: BatchLimits,
    flush: F,
    respawn: Respawn,
    slot: Option<BoardSlot>,
) -> JoinHandle<Result<(), Infallible>>
where
    I: Send + 'static,
    E: Clone + Send + 'static,
    F: Fn(Batch<I>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = (Batch<I>, Result<(), E>)> + Send,
{
    let rx = Arc::new(Mutex::new(rx));
    let flush = Arc::new(flush);
    let input = Arc::clone(&rx);
    // the stage's one task; it holds the input for its whole life (an async block, not an `async fn`, whose opaque type
    // would capture `Fut` and so require it to be `'static`)
    supervise(1, respawn, slot, input, move || {
        let (rx, tx, flush, meter) = (
            Arc::clone(&rx),
            tx.clone(),
            Arc::clone(&flush),
            Arc::clone(&meter),
        );
        async move {
            let mut rx = rx.lock_owned().await;
            let flush = &*flush;
            let mut batcher = Batcher::new(limits.max_items, limits.max_bytes, limits.linger);
            loop {
                meter.observe_depth(rx.len() as u64);
                let waited = Instant::now();
                let next = match batcher.deadline() {
                    Some(due) => tokio::time::timeout_at(Instant::from_std(due), rx.recv())
                        .await
                        .ok(),
                    None => Some(rx.recv().await),
                };
                meter.record_wait_in(waited.elapsed());
                let now = Instant::now().into_std();
                let ready = match next {
                    // a record arrived
                    Some(Some(item)) => {
                        let bytes = bytes_of(&item);
                        batcher.push(item, bytes, now)
                    }
                    // the input closed: flush what is pending and end
                    Some(None) => {
                        if let Some(batch) = batcher.flush() {
                            let _ = run_flush(&meter, &mut batcher, &tx, flush, batch).await;
                        }
                        return Ok::<(), Infallible>(());
                    }
                    // the linger expired
                    None => batcher.due(now),
                };
                if let Some(batch) = ready
                    && !run_flush(&meter, &mut batcher, &tx, flush, batch).await
                {
                    return Ok(());
                }
            }
        }
    })
}

/// Flush one batch and hand every record on with the outcome. Returns false when the downstream has closed.
async fn run_flush<I, E, F, Fut>(
    meter: &StageMeter,
    batcher: &mut Batcher<I>,
    tx: &mpsc::Sender<(I, Result<(), E>)>,
    flush: &F,
    batch: Batch<I>,
) -> bool
where
    E: Clone,
    F: Fn(Batch<I>) -> Fut,
    Fut: Future<Output = (Batch<I>, Result<(), E>)>,
{
    let bytes = batch.bytes();
    let busy = Instant::now();
    let (batch, outcome) = flush(batch).await;
    let durable = if outcome.is_ok() { bytes } else { 0 };
    meter.record(durable, busy.elapsed());
    // SEAM-05 INV-IO-01: records leave this stage only after the flush covering them has returned, all with its outcome
    let mut done = batch.finish(outcome);
    let blocked = Instant::now();
    while let Some(record) = done.next_record() {
        if tx.send(record).await.is_err() {
            return false;
        }
    }
    meter.record_blocked_out(blocked.elapsed());
    batcher.recycle(done.into_buffer());
    true
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn one(_: &u32) -> u64 {
        1
    }

    fn limits(max_items: usize, linger_ms: u64) -> BatchLimits {
        BatchLimits {
            max_items,
            max_bytes: u64::MAX,
            linger: Duration::from_millis(linger_ms),
        }
    }

    /// Full batches go out as one flush each; the remainder is flushed when the input closes; every record comes out
    /// once with a success.
    #[tokio::test(start_paused = true)]
    async fn full_batches_and_the_remainder_each_flush_once() {
        let flushes = Arc::new(AtomicUsize::new(0));
        let (in_tx, in_rx) = mpsc::channel(64);
        let (out_tx, mut out_rx) = mpsc::channel(64);
        let f2 = flushes.clone();
        let h = spawn_batch_stage(
            Arc::new(StageMeter::new()),
            in_rx,
            out_tx,
            one,
            limits(4, 60_000),
            move |b: Batch<u32>| {
                f2.fetch_add(1, Ordering::SeqCst);
                async move { (b, Ok::<(), &'static str>(())) }
            },
        );
        for i in 0..10u32 {
            in_tx.send(i).await.unwrap();
        }
        drop(in_tx);
        let mut seen = Vec::new();
        while let Some((i, r)) = out_rx.recv().await {
            assert!(r.is_ok());
            seen.push(i);
        }
        let Ok(()) = h.await.unwrap();
        assert_eq!(seen, (0..10).collect::<Vec<_>>());
        // 4 + 4 + the remainder 2 at close
        assert_eq!(flushes.load(Ordering::SeqCst), 3);
    }

    /// DENY: a failed flush fails every record of its batch. PRESERVE: the next batch's flush succeeds and its records
    /// succeed.
    #[tokio::test(start_paused = true)]
    async fn a_failed_flush_fails_exactly_its_batch() {
        let n = Arc::new(AtomicUsize::new(0));
        let (in_tx, in_rx) = mpsc::channel(64);
        let (out_tx, mut out_rx) = mpsc::channel(64);
        let n2 = n.clone();
        let h = spawn_batch_stage(
            Arc::new(StageMeter::new()),
            in_rx,
            out_tx,
            one,
            limits(3, 60_000),
            move |b: Batch<u32>| {
                let first = n2.fetch_add(1, Ordering::SeqCst) == 0;
                async move { (b, if first { Err("EIO") } else { Ok(()) }) }
            },
        );
        for i in 0..6u32 {
            in_tx.send(i).await.unwrap();
        }
        drop(in_tx);
        let mut out = Vec::new();
        while let Some(x) = out_rx.recv().await {
            out.push(x);
        }
        let Ok(()) = h.await.unwrap();
        assert_eq!(
            out,
            vec![
                (0, Err("EIO")),
                (1, Err("EIO")),
                (2, Err("EIO")),
                (3, Ok(())),
                (4, Ok(())),
                (5, Ok(()))
            ]
        );
    }

    /// A lone record is flushed once it has waited `linger`, not before (paused clock, auto-advanced only when idle).
    #[tokio::test(start_paused = true)]
    async fn a_lone_record_is_flushed_after_linger() {
        let flushed_at = Arc::new(Mutex::new(None));
        let (in_tx, in_rx) = mpsc::channel(4);
        let (out_tx, mut out_rx) = mpsc::channel(4);
        let at = flushed_at.clone();
        let start = Instant::now();
        let _h = spawn_batch_stage(
            Arc::new(StageMeter::new()),
            in_rx,
            out_tx,
            one,
            limits(100, 5),
            move |b: Batch<u32>| {
                *at.lock().unwrap() = Some(Instant::now());
                async move { (b, Ok::<(), ()>(())) }
            },
        );
        in_tx.send(7).await.unwrap();
        // the input stays open: only the linger can release the record
        let (i, r) = out_rx.recv().await.unwrap();
        assert_eq!((i, r), (7, Ok(())));
        let waited = flushed_at.lock().unwrap().unwrap() - start;
        assert!(
            waited >= Duration::from_millis(5),
            "flushed after {waited:?}, before the 5 ms linger"
        );
        assert!(
            waited < Duration::from_millis(6),
            "flushed late: {waited:?}"
        );
    }

    /// The meter counts durable bytes only: a failed flush adds busy time but no bytes.
    #[tokio::test(start_paused = true)]
    async fn the_meter_counts_only_durable_bytes() {
        let meter = Arc::new(StageMeter::new());
        let n = Arc::new(AtomicUsize::new(0));
        let (in_tx, in_rx) = mpsc::channel(8);
        let (out_tx, mut out_rx) = mpsc::channel(8);
        let n2 = n.clone();
        let h = spawn_batch_stage(
            meter.clone(),
            in_rx,
            out_tx,
            |_: &u32| 100,
            limits(2, 60_000),
            move |b: Batch<u32>| {
                let fail = n2.fetch_add(1, Ordering::SeqCst) == 0;
                async move { (b, if fail { Err(()) } else { Ok(()) }) }
            },
        );
        for i in 0..4u32 {
            in_tx.send(i).await.unwrap();
        }
        drop(in_tx);
        while out_rx.recv().await.is_some() {}
        let Ok(()) = h.await.unwrap();
        let r = meter.snapshot();
        assert_eq!((r.ops, r.bytes), (2, 200), "two flushes, one durable");
    }
}
