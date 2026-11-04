//! The async stage runner (SEAM-05 §8 "Pipelining"; D36 rule (b)): disk, verify, crypto and network each run as a stage,
//! joined by bounded channels, so no stage serialises another and a slow stage pushes back instead of a queue growing.
//!
//! [`spawn_stage`] starts `workers` tasks that share one bounded input channel and one output channel. Each worker
//! records on the stage's [`StageMeter`]:
//! - its input wait: the upstream stage was slower;
//! - its busy time: inside the stage function;
//! - its output-blocked time: the downstream channel was full, which is backpressure.
//!
//! The narrowest stage is then visible from the meters alone.
//!
//! Shutdown and errors propagate. When the input closes, the workers finish and drop the output, so the next stage ends
//! too. An `Err` from the stage function stops the stage and is returned from its join handle; no later item is
//! processed and nothing is skipped silently. A worker that panics ends; its panic is re-raised from the join handle
//! once every worker has ended. When the stage has ended its input is closed and drained, so an item is never left
//! stranded in it: every item is either passed on or dropped (the read path learns from a dropped window that it was
//! lost, `read.rs`).
//!
//! Order: a one-worker stage keeps input order. A stage with more workers may reorder, so items whose order matters
//! (a part's chunks) carry their own sequence number.
//!
//! Items move through the stages by value (a pooled buffer lease, in the engine), so the runner itself copies and
//! allocates nothing per item. The zero-allocation test proves it.

use std::future::Future;
use std::sync::Arc;
use std::time::Instant;

use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;

// SEAM-18 INV-TEL-31: the workspace's one stage meter (§3.12.1); relaxed atomics, no allocation or lock
use nv_stx_telemetry::stage::StageMeter;

/// A bounded channel between two stages; `depth` is its capacity, the backpressure point.
pub fn channel<T>(depth: usize) -> (mpsc::Sender<T>, mpsc::Receiver<T>) {
    mpsc::channel(depth.max(1))
}

/// Start a stage of `workers` tasks (at least 1). `f` turns an input item into an output item; `bytes_of` gives an
/// output item's logical bytes for the meter. Returns a handle that resolves when the stage has ended: `Ok` when its
/// input closed and every item was passed on (or the downstream closed), or the first error of `f`.
pub fn spawn_stage<I, O, E, F, Fut>(
    meter: Arc<StageMeter>,
    workers: usize,
    rx: mpsc::Receiver<I>,
    tx: mpsc::Sender<O>,
    bytes_of: fn(&O) -> u64,
    f: F,
) -> JoinHandle<Result<(), E>>
where
    I: Send + 'static,
    O: Send + 'static,
    E: Send + 'static,
    F: Fn(I) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<O, E>> + Send,
{
    spawn_routing_stage(meter, workers, rx, tx, bytes_of, move |item| {
        let fut = f(item);
        async move { fut.await.map(Some) }
    })
}

/// [`spawn_stage`] for a stage that may route an item elsewhere: `f` returns `Ok(None)` when it has already delivered
/// the item's outcome itself (the write path sends a per-object failure straight to the acknowledgements), and
/// nothing goes downstream for it. The meter then records the item's busy time with 0 bytes.
pub fn spawn_routing_stage<I, O, E, F, Fut>(
    meter: Arc<StageMeter>,
    workers: usize,
    rx: mpsc::Receiver<I>,
    tx: mpsc::Sender<O>,
    bytes_of: fn(&O) -> u64,
    f: F,
) -> JoinHandle<Result<(), E>>
where
    I: Send + 'static,
    O: Send + 'static,
    E: Send + 'static,
    F: Fn(I) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Option<O>, E>> + Send,
{
    let rx = Arc::new(Mutex::new(rx));
    let f = Arc::new(f);
    let workers = workers.max(1);
    let mut handles = Vec::with_capacity(workers);
    for _ in 0..workers {
        let (rx, tx, f, meter) = (rx.clone(), tx.clone(), f.clone(), meter.clone());
        handles.push(tokio::spawn(async move {
            loop {
                let waited = Instant::now();
                let item = {
                    let mut guard = rx.lock().await;
                    meter.observe_depth(guard.len() as u64);
                    guard.recv().await
                };
                meter.record_wait_in(waited.elapsed());
                let Some(item) = item else { return Ok(()) };
                if tx.is_closed() {
                    // the downstream stage has ended: start no new work whose result nobody can take
                    return Ok(());
                }
                let busy = Instant::now();
                let Some(out) = f(item).await? else {
                    meter.record(0, busy.elapsed());
                    continue;
                };
                meter.record(bytes_of(&out), busy.elapsed());
                let blocked = Instant::now();
                if tx.send(out).await.is_err() {
                    // the downstream stage has ended; nothing more can be delivered
                    return Ok(());
                }
                meter.record_blocked_out(blocked.elapsed());
            }
        }));
    }
    drop(tx);
    // the join task keeps its own handle on the input, so the receiver outlives the workers (see below)
    let input = rx;
    tokio::spawn(async move {
        let mut first_err = None;
        let mut panicked = None;
        for h in handles {
            match h.await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
                // a worker that panicked: the stage cannot claim completion (re-raised below)
                Err(join) => {
                    if panicked.is_none() {
                        panicked = Some(join);
                    }
                }
            }
        }
        // The stage has ended: close its input and drop everything still in it. Dropping the receiver alone is not
        // enough: tokio drains the channel once when the receiver drops, so an item sent afterwards through a
        // reservation taken before (a read window's `submit`, a worker's `send`) would stay in the channel for as long
        // as any sender lives, and whatever waits for it would wait forever. After `close`, `recv` returns `None` only
        // once every outstanding reservation has been used or released, so this drops those items too. A normal end
        // (the input closed and drained) finds nothing.
        {
            let mut input = input.lock().await;
            input.close();
            while input.recv().await.is_some() {}
        }
        if let Some(join) = panicked {
            std::panic::resume_unwind(join.into_panic());
        }
        first_err.map_or(Ok(()), Err)
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use std::time::Duration;

    // `bytes_of` is `fn(&O) -> u64` with `O = Vec<u8>`, so the signature must take `&Vec<u8>`
    #[allow(clippy::ptr_arg)]
    fn len_of(v: &Vec<u8>) -> u64 {
        v.len() as u64
    }

    /// Two chained stages pass every item; a depth-1 channel into a slow consumer makes the upstream stage block on
    /// its output (backpressure shows on the meter, the queue does not grow).
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn items_flow_and_a_slow_stage_pushes_back() {
        let (in_tx, in_rx) = channel::<Vec<u8>>(4);
        let (mid_tx, mid_rx) = channel::<Vec<u8>>(1);
        let (out_tx, mut out_rx) = channel::<Vec<u8>>(1);
        let up = Arc::new(StageMeter::new());
        let down = Arc::new(StageMeter::new());
        let a = spawn_stage(
            up.clone(),
            1,
            in_rx,
            mid_tx,
            len_of,
            |v: Vec<u8>| async move { Ok::<_, ()>(v) },
        );
        let b = spawn_stage(
            down.clone(),
            1,
            mid_rx,
            out_tx,
            len_of,
            |v: Vec<u8>| async move {
                tokio::time::sleep(Duration::from_millis(10)).await;
                Ok::<_, ()>(v)
            },
        );
        let feeder = tokio::spawn(async move {
            for i in 0..20u8 {
                in_tx.send(vec![i; 64]).await.unwrap();
            }
        });
        let mut got = Vec::new();
        while let Some(v) = out_rx.recv().await {
            got.push(v[0]);
        }
        feeder.await.unwrap();
        assert!(a.await.unwrap().is_ok() && b.await.unwrap().is_ok());
        assert_eq!(got, (0..20).collect::<Vec<_>>(), "one worker keeps order");
        let (ru, rd) = (up.snapshot(), down.snapshot());
        assert_eq!((ru.ops, ru.bytes), (20, 20 * 64));
        assert_eq!(rd.ops, 20);
        assert!(
            ru.blocked_out_ns > 0,
            "the upstream stage must block on the slow one: {ru:?}"
        );
    }

    /// An error stops the stage, is returned from its handle, and closes its output so the next stage ends.
    #[tokio::test(flavor = "current_thread")]
    async fn an_error_ends_the_stage_and_is_returned() {
        let (in_tx, in_rx) = channel::<u32>(8);
        let (out_tx, mut out_rx) = channel::<u32>(8);
        let m = Arc::new(StageMeter::new());
        let h = spawn_stage(
            m,
            1,
            in_rx,
            out_tx,
            |_| 4,
            |x: u32| async move {
                if x == 3 {
                    Err("auth tag mismatch")
                } else {
                    Ok(x)
                }
            },
        );
        for x in 0..10 {
            if in_tx.send(x).await.is_err() {
                break;
            }
        }
        drop(in_tx);
        assert_eq!(h.await.unwrap(), Err("auth tag mismatch"));
        let mut passed = Vec::new();
        while let Some(x) = out_rx.recv().await {
            passed.push(x);
        }
        assert_eq!(
            passed,
            vec![0, 1, 2],
            "nothing after the error is passed on"
        );
    }

    /// With several workers every item is processed exactly once (order may change).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn four_workers_process_every_item_once() {
        let (in_tx, in_rx) = channel::<u32>(16);
        let (out_tx, mut out_rx) = channel::<u32>(16);
        let m = Arc::new(StageMeter::new());
        let h = spawn_stage(
            m.clone(),
            4,
            in_rx,
            out_tx,
            |_| 1,
            |x: u32| async move { Ok::<_, ()>(x) },
        );
        let feeder = tokio::spawn(async move {
            for x in 0..1000 {
                in_tx.send(x).await.unwrap();
            }
        });
        let mut got = Vec::new();
        while let Some(x) = out_rx.recv().await {
            got.push(x);
        }
        feeder.await.unwrap();
        assert!(h.await.unwrap().is_ok());
        got.sort_unstable();
        assert_eq!(got, (0..1000).collect::<Vec<_>>());
        assert_eq!(m.snapshot().ops, 1000);
    }

    /// An item that records when it is dropped; `boom` makes the stage function panic on it.
    struct Probe {
        boom: bool,
        dropped: Arc<std::sync::atomic::AtomicBool>,
    }
    impl Drop for Probe {
        fn drop(&mut self) {
            self.dropped
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    fn probe(boom: bool) -> (Probe, Arc<std::sync::atomic::AtomicBool>) {
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        (
            Probe {
                boom,
                dropped: Arc::clone(&dropped),
            },
            dropped,
        )
    }

    fn boom_stage(
        in_rx: mpsc::Receiver<Probe>,
        out_tx: mpsc::Sender<u32>,
    ) -> JoinHandle<Result<(), ()>> {
        spawn_stage(
            Arc::new(StageMeter::new()),
            1,
            in_rx,
            out_tx,
            |_| 0,
            |p: Probe| async move {
                if p.boom {
                    panic!("the stage function panicked (test)");
                }
                Ok::<u32, ()>(7)
            },
        )
    }

    /// DENY (the X5-c read-stage panic hang): a stage whose last worker died never strands an item. A sender reserved
    /// room before the death and sends through it after: the item is dropped within the bound (so whatever it carries,
    /// a read window's accounting ticket, is released), even though the sender is still alive. The stage's handle
    /// re-raises the panic. PRESERVE: on a healthy stage an item sent through a held reservation is processed.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn deny_a_dead_stage_never_strands_a_reserved_item() {
        let (in_tx, in_rx) = channel::<Probe>(4);
        let (out_tx, mut out_rx) = channel::<u32>(4);
        let h = boom_stage(in_rx, out_tx);
        let permit = in_tx.reserve().await.unwrap();
        in_tx.send(probe(true).0).await.unwrap();
        // the one worker takes the item and panics
        tokio::time::sleep(Duration::from_millis(1)).await;
        let (late, dropped) = probe(false);
        permit.send(late);
        tokio::time::timeout(Duration::from_secs(5), async {
            while !dropped.load(std::sync::atomic::Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect(
            "an item sent through an earlier reservation was stranded in the dead stage's channel",
        );
        let joined = tokio::time::timeout(Duration::from_secs(5), h)
            .await
            .expect("the stage handle resolved");
        assert!(
            joined.unwrap_err().is_panic(),
            "the stage re-raises its worker's panic"
        );
        assert!(out_rx.recv().await.is_none(), "nothing was passed on");
        assert!(
            in_tx.send(probe(false).0).await.is_err(),
            "the dead stage refuses new items"
        );

        // PRESERVE: the same reservation on a healthy stage is processed and passed on
        let (in_tx, in_rx) = channel::<Probe>(4);
        let (out_tx, mut out_rx) = channel::<u32>(4);
        let h = boom_stage(in_rx, out_tx);
        let permit = in_tx.reserve().await.unwrap();
        tokio::time::sleep(Duration::from_millis(1)).await;
        permit.send(probe(false).0);
        assert_eq!(out_rx.recv().await, Some(7));
        drop(in_tx);
        assert_eq!(h.await.unwrap(), Ok(()));
    }
}
