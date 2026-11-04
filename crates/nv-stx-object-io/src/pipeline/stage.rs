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
//! processed and nothing is skipped silently. When the stage has ended its input is closed and drained, so an item is
//! never left stranded in it: every item is either passed on or dropped (the read and write paths learn from a dropped
//! item that it was lost, `read.rs` `Ticket`, `write.rs` `WriteTicket`).
//!
//! A worker that panics ends, and the item it held is dropped with its task. Each stage has a supervisor, which
//! replaces such a worker according to its [`Respawn`]: after a backoff that doubles with each replacement (from
//! `initial` up to `ceiling`), at most `max` times over the stage's life. A panic that was answered by a replacement is
//! logged and contained. A panic past the cap, or one while the stage was already ending, is re-raised from the join
//! handle once every worker has ended. The live workers of each stage are counted on the path's
//! [`HealthBoard`](super::health::HealthBoard). [`spawn_stage`] and [`spawn_routing_stage`] replace no worker
//! ([`NO_RESPAWN`]); the read and write paths take their [`Respawn`] from their configuration.
//!
//! Order: a one-worker stage keeps input order. A stage with more workers may reorder, so items whose order matters
//! (a part's chunks) carry their own sequence number.
//!
//! Items move through the stages by value (a pooled buffer lease, in the engine), so the runner itself copies and
//! allocates nothing per item. The zero-allocation test proves it.

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{Mutex, mpsc};
use tokio::task::{JoinHandle, JoinSet};

use super::health::{BoardSlot, Live};
// SEAM-18 INV-TEL-31: the workspace's one stage meter (§3.12.1); relaxed atomics, no allocation or lock
use nv_stx_telemetry::stage::StageMeter;

/// A bounded channel between two stages; `depth` is its capacity, the backpressure point.
pub fn channel<T>(depth: usize) -> (mpsc::Sender<T>, mpsc::Receiver<T>) {
    mpsc::channel(bounded_capacity(depth))
}

/// `capacity` as an mpsc channel takes it: at least 1, at most tokio's largest (a larger one panics at the start).
pub(crate) fn bounded_capacity(capacity: usize) -> usize {
    capacity.clamp(1, tokio::sync::Semaphore::MAX_PERMITS)
}

/// How a stage's supervisor replaces a worker that panicked: at most `max` replacements over the stage's life, the
/// `n`th (from 0) after waiting `initial × 2^n`, at most `ceiling`. The cap never decays: past it the stage keeps its
/// remaining workers, and once none is left the path reports `RespawnCapReached` until it is restarted, so a
/// deterministic bug cannot become an endless respawn loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Respawn {
    pub max: u32,
    pub initial: Duration,
    pub ceiling: Duration,
}

/// No replacement: a panicked worker stays dead (the stage ends once its last worker has).
pub const NO_RESPAWN: Respawn = Respawn {
    max: 0,
    initial: Duration::ZERO,
    ceiling: Duration::ZERO,
};

/// Eight replacements per stage, the first after 10 ms, doubling up to 1 s.
pub const DEFAULT_RESPAWN: Respawn = Respawn {
    max: 8,
    initial: Duration::from_millis(10),
    ceiling: Duration::from_secs(1),
};

/// The longest wait before a replacement, whatever `Respawn::ceiling` says: a deadline `now + wait` must never overflow,
/// or the supervisor would panic before it closed and drained its input.
pub const MAX_BACKOFF: Duration = Duration::from_secs(3600);

impl Respawn {
    /// The wait before replacement `n` (from 0): `initial × 2^n`, at most `ceiling` and at most [`MAX_BACKOFF`].
    pub fn backoff(&self, n: u32) -> Duration {
        let factor = 1u32.checked_shl(n).unwrap_or(u32::MAX);
        self.initial
            .saturating_mul(factor)
            .min(self.ceiling)
            .min(MAX_BACKOFF)
    }

    /// A replacement waits on tokio's timer. Constructing a timer here fails at the path's start on a runtime without
    /// the time driver, instead of at the first panic, where the supervisor would die before it closed and drained its
    /// input (the X5-c hang again).
    pub(crate) fn require_timer(&self) {
        if self.max > 0 {
            drop(tokio::time::sleep(Duration::ZERO));
        }
    }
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
    spawn_supervised_stage(meter, workers, rx, tx, bytes_of, f, NO_RESPAWN, None)
}

/// [`spawn_routing_stage`] under a supervisor that replaces panicked workers per `respawn` and counts the stage's live
/// workers on `slot`. A `respawn.max > 0` needs tokio's time driver ([`Respawn::require_timer`]).
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_supervised_stage<I, O, E, F, Fut>(
    meter: Arc<StageMeter>,
    workers: usize,
    rx: mpsc::Receiver<I>,
    tx: mpsc::Sender<O>,
    bytes_of: fn(&O) -> u64,
    f: F,
    respawn: Respawn,
    slot: Option<BoardSlot>,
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
    let input = Arc::clone(&rx);
    // one worker: take an item, run `f`, pass its output on, until the input or the downstream closes (an async block,
    // not an `async fn`, whose opaque type would capture `Fut` and so require it to be `'static`)
    supervise(workers, respawn, slot, input, move || {
        let (rx, tx, f, meter) = (
            Arc::clone(&rx),
            tx.clone(),
            Arc::clone(&f),
            Arc::clone(&meter),
        );
        async move {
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
        }
    })
}

/// A supervised stage with no output channel: `f` delivers each item's outcome itself and returns the logical bytes it
/// delivered, for the meter. `downstream` is only watched: once it is closed, the stage starts no new work (the write
/// path's publish stage watches the acknowledgement channel, so nothing is published once nobody can be told).
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_supervised_sink<I, X, E, F, Fut>(
    meter: Arc<StageMeter>,
    workers: usize,
    rx: mpsc::Receiver<I>,
    downstream: mpsc::Sender<X>,
    f: F,
    respawn: Respawn,
    slot: Option<BoardSlot>,
) -> JoinHandle<Result<(), E>>
where
    I: Send + 'static,
    X: Send + 'static,
    E: Send + 'static,
    F: Fn(I) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<u64, E>> + Send,
{
    let rx = Arc::new(Mutex::new(rx));
    let f = Arc::new(f);
    let input = Arc::clone(&rx);
    supervise(workers, respawn, slot, input, move || {
        let (rx, downstream, f, meter) = (
            Arc::clone(&rx),
            downstream.clone(),
            Arc::clone(&f),
            Arc::clone(&meter),
        );
        async move {
            loop {
                let waited = Instant::now();
                let item = {
                    let mut guard = rx.lock().await;
                    meter.observe_depth(guard.len() as u64);
                    guard.recv().await
                };
                meter.record_wait_in(waited.elapsed());
                let Some(item) = item else { return Ok(()) };
                if downstream.is_closed() {
                    return Ok(());
                }
                let busy = Instant::now();
                let bytes = f(item).await?;
                meter.record(bytes, busy.elapsed());
            }
        }
    })
}

/// Starts one worker: counted live on the board from now until its task ends (the count is owned by the task, so a
/// panic's unwind uncounts it at once, whatever the supervisor is doing).
fn start_worker<E, W, Fut>(
    set: &mut JoinSet<Result<(), E>>,
    spawn_worker: &W,
    slot: Option<&BoardSlot>,
) where
    E: Send + 'static,
    W: Fn() -> Fut,
    Fut: Future<Output = Result<(), E>> + Send + 'static,
{
    let live = Live::start(slot);
    let work = spawn_worker();
    set.spawn(async move {
        let _live = live;
        work.await
    });
}

/// How often a supervisor with no live worker, waiting out a replacement's backoff, checks whether its input closed.
/// It bounds how long a shutdown waits for a backoff: at most this, never `Respawn::ceiling` (up to [`MAX_BACKOFF`]).
pub(crate) const CLOSE_POLL: Duration = Duration::from_millis(10);

/// Waits until `at` (a replacement's backoff), or less once the stage's input is closed: every sender is gone, so the
/// path is shutting down. A closed input means "start the replacement now", never "drop it": `is_closed` is true with
/// items still queued, and the replacement drains them and ends normally, where dropping it would answer each of them
/// as lost. tokio's `Receiver` has no awaitable close, so the wait polls `is_closed` every [`CLOSE_POLL`]; the lock is
/// free, as no worker is live. Nothing here allocates.
async fn wait_backoff_or_close<I>(at: tokio::time::Instant, input: &Mutex<mpsc::Receiver<I>>) {
    loop {
        // L2 (the D9 engine wiring): a shutdown never waits out a backoff
        if input.lock().await.is_closed() {
            return;
        }
        let now = tokio::time::Instant::now();
        if now >= at {
            return;
        }
        tokio::time::sleep_until(at.min(now + CLOSE_POLL)).await;
    }
}

/// Runs a stage of `workers` workers made by `spawn_worker` (each owns its clones of the stage's input, output and
/// function), replacing panicked ones per `respawn`. Returns a handle that resolves once every worker has ended and no
/// replacement is owed: `Ok`, the first error, or the re-raised first panic that got no replacement because the cap
/// was reached or the stage was already ending. A replacement still owed when the stage starts ending is dropped and
/// logged; the panic it was for was contained when it happened and is not re-raised.
///
/// The initial workers are spawned before this returns, so the board reads their count at once. The supervisor waits
/// for a backoff with `timeout_at` on the next worker end, never with a plain sleep, so a worker that ends during the
/// backoff is handled at once. With no live worker it waits in [`wait_backoff_or_close`], which starts the owed
/// replacements at once when the input closes, so a shutdown is held at most [`CLOSE_POLL`] by a backoff.
pub(crate) fn supervise<I, E, W, Fut>(
    workers: usize,
    respawn: Respawn,
    slot: Option<BoardSlot>,
    input: Arc<Mutex<mpsc::Receiver<I>>>,
    spawn_worker: W,
) -> JoinHandle<Result<(), E>>
where
    I: Send + 'static,
    E: Send + 'static,
    W: Fn() -> Fut + Send + 'static,
    Fut: Future<Output = Result<(), E>> + Send + 'static,
{
    let mut set = JoinSet::new();
    for _ in 0..workers.max(1) {
        start_worker(&mut set, &spawn_worker, slot.as_ref());
    }
    tokio::spawn(async move {
        let stage = slot.as_ref().and_then(BoardSlot::stage);
        let mut first_err = None;
        let mut unanswered = None;
        // set once a worker ended normally (the input or the downstream closed) or with an error: no replacement after
        let mut ending = false;
        let mut respawned = 0u32;
        let mut owed = 0u32;
        let mut due: Option<tokio::time::Instant> = None;
        loop {
            if ending {
                // A replacement still owed is not needed any more: the panic it was for was contained when it happened
                // (the item was dropped and answered as lost), and the stage is shutting down normally. It is logged,
                // never re-raised, so an orderly shutdown soon after a contained panic does not crash.
                if owed > 0 {
                    tracing::warn!(
                        stage = ?stage,
                        replacements_dropped = owed,
                        "io.pipeline: the stage is ending; replacements owed for panicked workers are not started"
                    );
                }
                owed = 0;
                due = None;
            }
            // `None`: the backoff has run; `Some(None)`: no worker left and none owed
            let next = match due {
                Some(at) if set.is_empty() => {
                    wait_backoff_or_close(at, &input).await;
                    None
                }
                Some(at) => tokio::time::timeout_at(at, set.join_next()).await.ok(),
                None => Some(set.join_next().await),
            };
            let Some(next) = next else {
                due = None;
                for _ in 0..std::mem::take(&mut owed) {
                    start_worker(&mut set, &spawn_worker, slot.as_ref());
                }
                continue;
            };
            let Some(ended) = next else { break };
            match ended {
                Ok(Ok(())) => ending = true,
                Ok(Err(e)) => {
                    ending = true;
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
                Err(join) if join.is_panic() => {
                    // a contained panic is never silent: it is counted on the board and logged below (and the item the
                    // worker held is logged and answered by its own ticket)
                    if let Some(s) = &slot {
                        s.board.count_panic(s.index);
                    }
                    if !ending && respawned < respawn.max {
                        let wait = respawn.backoff(respawned);
                        respawned += 1;
                        owed += 1;
                        // `backoff` is at most `MAX_BACKOFF`, so this cannot overflow
                        let at = tokio::time::Instant::now() + wait;
                        due = Some(due.map_or(at, |d| d.max(at)));
                        // SEAM-05 INV-IO-01: the worker's item was dropped with it and answered as lost, never as done
                        tracing::error!(
                            err.code = "ERR_PANIC_CONTAINED",
                            err.kind = "internal",
                            err.retry = "no",
                            // what the worker's item had done is unknown here; its ticket logs and answers it
                            err.effect = "unknown",
                            stage = ?stage,
                            respawn = respawned,
                            respawn_max = respawn.max,
                            backoff_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
                            "io.pipeline: a stage worker panicked; a replacement is scheduled after a backoff"
                        );
                    } else {
                        if !ending && let Some(s) = &slot {
                            s.board.set_capped(s.index);
                        }
                        tracing::error!(
                            err.code = "ERR_PANIC_CONTAINED",
                            err.kind = "internal",
                            err.retry = "no",
                            err.effect = "unknown",
                            stage = ?stage,
                            respawn = respawned,
                            respawn_max = respawn.max,
                            stage_ending = ending,
                            "io.pipeline: a stage worker panicked and is not replaced"
                        );
                        if unanswered.is_none() {
                            unanswered = Some(join);
                        }
                    }
                }
                // cancelled: the runtime is shutting down
                Err(_) => ending = true,
            }
        }
        // the workers' factory holds the stage's output sender: dropping it lets the downstream stage end
        drop(spawn_worker);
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
        if let Some(join) = unanswered {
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

    // ---- supervised stages: respawn with backoff and a cap, and the health board (the X5-c follow-up)

    use crate::pipeline::health::{Health, HealthBoard, NotReadyReason};
    use nv_stx_telemetry::stage::Stage;

    /// A job for a supervised test stage: after `delay_ms` (paused clock), it panics if `boom`, else passes 7 on.
    struct Job {
        boom: bool,
        delay_ms: u64,
    }

    const fn job(boom: bool, delay_ms: u64) -> Job {
        Job { boom, delay_ms }
    }

    fn respawn(max: u32, initial_ms: u64) -> Respawn {
        Respawn {
            max,
            initial: Duration::from_millis(initial_ms),
            ceiling: Duration::from_secs(60),
        }
    }

    /// A supervised test stage: its input, its output, its handle and its board.
    type Supervised = (
        mpsc::Sender<Job>,
        mpsc::Receiver<u32>,
        JoinHandle<Result<(), ()>>,
        Arc<HealthBoard>,
    );

    /// A supervised `Stage::Verify` stage of `workers` workers on its own board.
    fn supervised(workers: usize, respawn: Respawn) -> Supervised {
        let (in_tx, in_rx) = channel::<Job>(8);
        let (out_tx, out_rx) = channel::<u32>(8);
        let board = HealthBoard::new(&[Stage::Verify]);
        let h = spawn_supervised_stage(
            Arc::new(StageMeter::new()),
            workers,
            in_rx,
            out_tx,
            |_| 0,
            |j: Job| async move {
                tokio::time::sleep(Duration::from_millis(j.delay_ms)).await;
                if j.boom {
                    panic!("the stage function panicked (test)");
                }
                Ok::<_, ()>(Some(7u32))
            },
            respawn,
            Some(BoardSlot {
                board: Arc::clone(&board),
                index: 0,
            }),
        );
        (in_tx, out_rx, h, board)
    }

    const fn not_ready(reason: NotReadyReason) -> Health {
        Health::NotReady {
            stage: Stage::Verify,
            reason,
        }
    }

    /// Waits (bounded by `within`, paused clock) until the board reads `want`; returns when it did.
    async fn reaches(board: &HealthBoard, want: Health, within: Duration) -> tokio::time::Instant {
        let mut rx = board.subscribe();
        let reached = tokio::time::timeout(within, rx.wait_for(|x| *x == want))
            .await
            .map(|r| r.is_ok());
        assert_eq!(
            reached,
            Ok(true),
            "the board never read {want:?} within {within:?}; it reads {:?}",
            board.current()
        );
        tokio::time::Instant::now()
    }

    /// DENY (XO ruling (1)(a)): the last worker of a stage dying is reported. A one-worker stage with no respawn reads
    /// `Ready`, then, once its worker has panicked, `NotReady { RespawnCapReached }` within the bound, and its handle
    /// re-raises the panic (no replacement answered it).
    #[tokio::test(start_paused = true)]
    async fn deny_the_last_worker_dying_reports_not_ready() {
        let (in_tx, _out, h, board) = supervised(1, NO_RESPAWN);
        assert_eq!(board.current(), Health::Ready);
        in_tx.send(job(true, 0)).await.unwrap();
        reaches(
            &board,
            not_ready(NotReadyReason::RespawnCapReached),
            Duration::from_secs(5),
        )
        .await;
        let joined = tokio::time::timeout(Duration::from_secs(5), h)
            .await
            .expect("the stage ended");
        assert!(joined.unwrap_err().is_panic());
    }

    /// PRESERVE (XO ruling (1)(b)): a dead worker is replaced after its backoff, no earlier, and the replacement
    /// serves the next item; health reads `NotReady { NoLiveWorker }` in between and `Ready` after. A panic a
    /// replacement answered is contained: the stage then ends `Ok` when its input closes.
    #[tokio::test(start_paused = true)]
    async fn preserve_a_dead_worker_is_respawned_with_backoff() {
        let (capture, _logs) = crate::pipeline::capture::Capture::install();
        let (in_tx, mut out_rx, h, board) = supervised(1, respawn(3, 100));
        in_tx.send(job(true, 0)).await.unwrap();
        let down = reaches(
            &board,
            not_ready(NotReadyReason::NoLiveWorker),
            Duration::from_secs(5),
        )
        .await;
        let up = reaches(&board, Health::Ready, Duration::from_secs(5)).await;
        assert!(
            up - down >= Duration::from_millis(100) && up - down < Duration::from_millis(200),
            "replaced after {:?}; the backoff is 100 ms",
            up - down
        );
        in_tx.send(job(false, 0)).await.unwrap();
        assert_eq!(out_rx.recv().await, Some(7), "the replacement serves");
        drop(in_tx);
        let joined = tokio::time::timeout(Duration::from_secs(5), h)
            .await
            .expect("the stage ended");
        assert_eq!(joined.unwrap(), Ok(()));
        // contained is not silent: the answered panic is counted and logged with its stage (the XO's check on #647)
        assert_eq!(
            board.panics(Stage::Verify),
            1,
            "the answered panic is counted"
        );
        let logged = capture.matching(&[
            ("err.code", "ERR_PANIC_CONTAINED"),
            ("stage", "Some(Verify)"),
            ("backoff_ms", "100"),
        ]);
        assert_eq!(
            logged.len(),
            1,
            "the answered panic is logged with its stage: {logged:?}"
        );
    }

    /// DENY (XO ruling (1)(b), the cap): with `max: 2`, the third panic is not answered. The backoff doubles (at least
    /// 100 ms, then 200 ms), the board then reads `RespawnCapReached` and still does a minute later, the stage's handle
    /// re-raises the panic, and the stage refuses new items.
    ///
    /// Never silent (the XO's check on #647): each of the three panics, the two answered and the one past the cap, is
    /// counted on the stage and logged as `ERR_PANIC_CONTAINED` with the stage.
    #[tokio::test(start_paused = true)]
    async fn deny_past_the_respawn_cap_the_stage_stays_not_ready() {
        let (capture, _logs) = crate::pipeline::capture::Capture::install();
        let (in_tx, _out, h, board) = supervised(1, respawn(2, 100));
        let mut waits = Vec::new();
        for _ in 0..2 {
            in_tx.send(job(true, 0)).await.unwrap();
            let down = reaches(
                &board,
                not_ready(NotReadyReason::NoLiveWorker),
                Duration::from_secs(5),
            )
            .await;
            let up = reaches(&board, Health::Ready, Duration::from_secs(5)).await;
            waits.push(up - down);
        }
        assert!(
            waits[0] >= Duration::from_millis(100) && waits[1] >= Duration::from_millis(200),
            "the backoff doubles: {waits:?}"
        );
        in_tx.send(job(true, 0)).await.unwrap();
        reaches(
            &board,
            not_ready(NotReadyReason::RespawnCapReached),
            Duration::from_secs(5),
        )
        .await;
        let joined = tokio::time::timeout(Duration::from_secs(5), h)
            .await
            .expect("the stage ended");
        assert!(
            joined.unwrap_err().is_panic(),
            "the unanswered panic is re-raised"
        );
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(
            board.current(),
            not_ready(NotReadyReason::RespawnCapReached),
            "no replacement past the cap, however long"
        );
        assert!(
            in_tx.send(job(false, 0)).await.is_err(),
            "the dead stage refuses new items"
        );
        assert_eq!(board.panics(Stage::Verify), 3, "every panic is counted");
        assert_eq!(board.panics(Stage::Read), 0, "on its own stage only");
        let logged = capture.matching(&[
            ("err.code", "ERR_PANIC_CONTAINED"),
            ("err.kind", "internal"),
            ("err.retry", "no"),
            ("err.effect", "unknown"),
            ("stage", "Some(Verify)"),
            ("level", "ERROR"),
        ]);
        assert_eq!(
            logged.len(),
            3,
            "every panic is logged with its stage: {logged:?}"
        );
        assert_eq!(
            logged
                .iter()
                .filter(|e| e.contains_key("backoff_ms"))
                .count(),
            2,
            "two were answered by a replacement, one was past the cap: {logged:?}"
        );
    }

    /// The backoff doubles from `initial`, stops at `ceiling`, and never exceeds `MAX_BACKOFF` whatever the ceiling (a
    /// deadline `now + wait` must not overflow), even for the largest replacement number.
    #[test]
    fn the_backoff_doubles_and_is_capped() {
        let r = respawn(8, 10);
        assert_eq!(
            (0..4).map(|n| r.backoff(n)).collect::<Vec<_>>(),
            [10, 20, 40, 80].map(Duration::from_millis).to_vec()
        );
        let low = Respawn {
            max: 8,
            initial: Duration::from_millis(10),
            ceiling: Duration::from_millis(25),
        };
        assert_eq!(low.backoff(5), Duration::from_millis(25), "the ceiling");
        let huge = Respawn {
            max: u32::MAX,
            initial: Duration::from_secs(1),
            ceiling: Duration::MAX,
        };
        assert_eq!(
            huge.backoff(u32::MAX),
            MAX_BACKOFF,
            "MAX_BACKOFF caps any ceiling"
        );
        assert_eq!(NO_RESPAWN.backoff(0), Duration::ZERO);
    }

    /// PRESERVE (gate advisory): a shutdown during a backoff ends the stage at once. The input closes while a
    /// replacement for a contained panic is still owed (1 s backoff): the stage ends `Ok` within 100 ms, without
    /// waiting out the backoff, without starting the replacement, and without re-raising the contained panic.
    #[tokio::test(start_paused = true)]
    async fn preserve_a_shutdown_during_a_backoff_ends_the_stage_at_once() {
        let (in_tx, _out, h, board) = supervised(2, respawn(4, 1000));
        in_tx.send(job(true, 0)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        // the other worker ends normally while the replacement is still owed
        drop(in_tx);
        let joined = tokio::time::timeout(Duration::from_millis(100), h)
            .await
            .expect("the stage ended without waiting out the backoff");
        assert_eq!(joined.unwrap(), Ok(()));
        assert_eq!(
            board.current(),
            not_ready(NotReadyReason::NoLiveWorker),
            "no replacement was started"
        );
    }

    /// DENY (check-your-plan HIGH-4): a second worker dying while the supervisor waits out the first one's backoff is
    /// reported at once, not when the backoff ends: with a 1 s backoff, health reads `NotReady { NoLiveWorker }` within
    /// 5 ms of the second death, and `Ready` again only once a replacement has started (after the backoff).
    #[tokio::test(start_paused = true)]
    async fn deny_two_workers_dying_during_a_backoff_report_not_ready() {
        let (in_tx, _out, _h, board) = supervised(2, respawn(4, 1000));
        let start = tokio::time::Instant::now();
        in_tx.send(job(true, 0)).await.unwrap();
        in_tx.send(job(true, 1)).await.unwrap();
        let down = reaches(
            &board,
            not_ready(NotReadyReason::NoLiveWorker),
            Duration::from_millis(5),
        )
        .await;
        assert!(down - start < Duration::from_millis(5));
        let up = reaches(&board, Health::Ready, Duration::from_secs(5)).await;
        assert!(
            up - start >= Duration::from_millis(1000),
            "Ready after {:?}, before any replacement could start",
            up - start
        );
    }

    /// The longest backoff `Respawn` allows: a shutdown that waited it out would wait an hour.
    const HOUR: Respawn = Respawn {
        max: 4,
        initial: MAX_BACKOFF,
        ceiling: MAX_BACKOFF,
    };

    /// DENY (L2, the D9 engine wiring): a shutdown is never held by a backoff. The stage's only worker panicked and its
    /// replacement is owed after an hour; the input then closes. The stage ends `Ok` within `CLOSE_POLL` of the
    /// close (paused clock), not after the backoff, and the contained panic is not re-raised.
    #[tokio::test(start_paused = true)]
    async fn deny_a_shutdown_never_waits_out_a_backoff() {
        let (in_tx, _out, h, board) = supervised(1, HOUR);
        in_tx.send(job(true, 0)).await.unwrap();
        reaches(
            &board,
            not_ready(NotReadyReason::NoLiveWorker),
            Duration::from_secs(5),
        )
        .await;
        let closed = tokio::time::Instant::now();
        drop(in_tx);
        let joined = tokio::time::timeout(MAX_BACKOFF, h)
            .await
            .expect("the stage ended");
        let waited = tokio::time::Instant::now() - closed;
        assert!(
            waited <= CLOSE_POLL,
            "the shutdown waited {waited:?}; it may wait at most {CLOSE_POLL:?}, never the backoff"
        );
        assert_eq!(
            joined.unwrap(),
            Ok(()),
            "the contained panic is not re-raised"
        );
    }

    /// PRESERVE (L2): a closed input starts the owed replacement now, it never drops it. An item queued behind the dead
    /// worker when the input closes is served by the replacement (it is not answered as lost), well before the hour's
    /// backoff would have ended.
    #[tokio::test(start_paused = true)]
    async fn preserve_an_item_queued_behind_a_dead_worker_is_served_at_shutdown() {
        let (in_tx, mut out_rx, h, board) = supervised(1, HOUR);
        in_tx.send(job(true, 0)).await.unwrap();
        reaches(
            &board,
            not_ready(NotReadyReason::NoLiveWorker),
            Duration::from_secs(5),
        )
        .await;
        in_tx.send(job(false, 0)).await.unwrap();
        let closed = tokio::time::Instant::now();
        drop(in_tx);
        let served = tokio::time::timeout(Duration::from_secs(1), out_rx.recv())
            .await
            .expect("the queued item is served before the backoff ends");
        assert_eq!(served, Some(7), "the replacement served the queued item");
        assert!(tokio::time::Instant::now() - closed <= CLOSE_POLL);
        let joined = tokio::time::timeout(Duration::from_secs(1), h)
            .await
            .expect("the stage ended");
        assert_eq!(joined.unwrap(), Ok(()));
    }
}
