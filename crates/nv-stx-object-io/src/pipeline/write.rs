//! The write path's stage wiring (SEAM-05 §8 "Pipelining"; W1-W7; D36 rule (b)):
//!
//! ```text
//! input ─► stage (N workers) ─► durability (one group-commit task) ─► publish (M workers)
//!   │ each object's WriteTicket answers it once, from whichever stage it ends in ──────────────► acks
//! ```
//!
//! Each arrow is a bounded channel, so a slow stage pushes back instead of a queue growing, and each stage has its
//! own meter. The stage functions are the caller's: in S2b they are CP-014's lane append and `fdatasync` (stage and
//! flush) and the SEAM-03 `GuardedTxn` publication (publish). This module only orders them.
//!
//! - An object is acknowledged only after the flush covering it returned success AND its publication returned
//!   (SEAM-05 INV-IO-01). A failed flush fails every object of its batch, and none of them is published.
//! - A per-object failure is a value on the ack channel, never a stage error, so one object never stops the path.
//! - Publish is called at most once per object, and only after a successful flush. The engine never retries it: an
//!   ambiguous commit is resolved by the caller's `CommitId` reconciliation (SEAM-05 OD-IO-19 (a)).
//! - If the ack receiver is dropped, the path stops taking new work. Objects already flushed but not yet published
//!   are never published or acknowledged; they remain staged data for abandoned-staging cleanup (WP-D0-13 task 6).
//! - Every object is answered exactly once, even when it is lost (SEAM-05 INV-IO-39: worker death is not completion).
//!   [`WriteInput::send`] reserves the object's place on the ack channel before it accepts the object, and the object
//!   carries that place as its [`WriteTicket`] through every stage. A stage worker that panics drops the object it held
//!   (tokio drops the task's future), and a stage that has ended drops what is still queued for it; either way the
//!   ticket answers the object with `lost` for its [`LostAt`], at once and without waiting for room. A caller waiting
//!   for an object's acknowledgement therefore never waits for an object nobody holds any more.
//! - A panicked worker is replaced per [`WriteConfig::respawn`], and [`WritePath::health`] reports a stage with no live
//!   worker (`pipeline::health`).

use std::convert::Infallible;
use std::future::Future;
use std::num::NonZeroU32;
use std::ops::{Deref, DerefMut};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::mpsc;
use tokio::sync::mpsc::error::SendError;
use tokio::task::JoinHandle;

use super::batch::Batch;
use super::durable::{BatchLimits, spawn_supervised_batch_stage};
use super::export::StageSource;
use super::health::{BoardSlot, HealthBoard};
use super::stage::{Respawn, channel, spawn_supervised_sink, spawn_supervised_stage};
// SEAM-18 INV-TEL-31: the workspace's one stage meter (§3.12.1); relaxed atomics, no allocation or lock
use nv_stx_telemetry::stage::{Stage, StageMeter};

/// One object's outcome: its key, its acknowledged bytes and the publication's result (or the failure that stopped it).
#[derive(Debug, Eq, PartialEq)]
pub struct Ack<K, A, E> {
    pub key: K,
    /// Acknowledged durable logical bytes: the object's logical size when `result` is `Ok`, and 0 for every failure
    /// (staging, flush or publication), so a sum of `bytes` over acks counts only what was made durable and published.
    pub bytes: u64,
    pub result: Result<A, E>,
}

/// Where the write path lost an object: a stage worker panicked while it held the object (tokio dropped the worker's
/// future and the object with it), or a stage ended with the object still queued. The object is then answered with
/// `start_write_path`'s `lost` failure for this place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LostAt {
    /// Before its records reached the durability stage: nothing of it was flushed or published.
    Staging,
    /// In the durability stage, before its publication was called: it was not published.
    Durability,
    /// During its publication: the publication may have committed, so the outcome is unknown (the caller's `CommitId`
    /// reconciliation resolves it, SEAM-05 OD-IO-19 (a)).
    Publish,
}

/// Concurrency and queue depth of each stage.
#[derive(Clone, Copy, Debug)]
pub struct WriteConfig {
    pub stage_workers: usize,
    pub publish_workers: usize,
    /// Capacity of each inter-stage channel.
    pub depth: usize,
    pub batch: BatchLimits,
    /// How each stage replaces a worker that panicked (`stage::DEFAULT_RESPAWN` in service). A `max` above 0 needs
    /// tokio's time driver, which the durability stage's linger needs anyway.
    pub respawn: Respawn,
}

impl WriteConfig {
    /// The ack channel's capacity: the most objects the path can hold at once (the three inter-stage channels and the
    /// ack channel itself, the stage and publish workers, and two batches: the one filling and the one flushing). A
    /// send therefore waits for an ack slot only when the caller is not reading acks, which is the backpressure. The
    /// sum saturates, and `channel` clamps it (like every inter-stage depth) to tokio's largest capacity, so no
    /// channel capacity panics at the start (a clamped one can only make a send wait sooner). Worker counts and batch
    /// sizes are not bounded here: validating them is the configuration layer's job.
    fn ack_capacity(&self) -> usize {
        let depth = self.depth.max(1);
        depth
            .saturating_mul(4)
            .saturating_add(self.stage_workers.max(1))
            .saturating_add(self.publish_workers.max(1))
            .saturating_add(self.batch.max_items.max(1).saturating_mul(2))
    }
}

/// An object's key and its reserved place on the ack channel.
type Answer<K, A, E> = (K, mpsc::OwnedPermit<Ack<K, A, E>>);

/// Builds the failure a lost object is answered with, from the place it was lost and its key (`start_write_path`'s
/// `lost`). It runs in a ticket's `Drop`, possibly while a worker's thread unwinds, so it must never panic: above all
/// it must never build an error that needs a reference it cannot supply. The key is the caller's own type (`key_of`),
/// so a caller that answers [`LostAt::Publish`] with `IO_COMMIT_AMBIGUOUS` carries the attempt's `CommitId` in it,
/// for the `ReconcileRef::Commit` that code requires (SEAM-20 INV-ERR-13).
pub type LostFn<K, E> = fn(LostAt, &K) -> E;

/// One object's claim on its acknowledgement: a reserved place on the ack channel and the object's key. It travels
/// with the object from [`WriteInput::send`] to its end and answers it exactly once: [`ack`](Self::ack) with the
/// object's outcome, or, dropped unanswered (the object was lost), with `lost` for the place it was lost. Answering
/// never waits (the place was reserved) and takes no lock.
///
/// A loss is never silent: it is counted on the path's board ([`HealthBoard::lost`]) and logged with the place it was
/// lost and the object's path-local sequence number (`object_seq`, its order of acceptance; the key, which is tenant
/// data, is never logged). The stage that held it is in the supervisor's own log of the panic.
pub struct WriteTicket<K, A, E> {
    answer: Option<Answer<K, A, E>>,
    at: LostAt,
    lost: LostFn<K, E>,
    seq: u64,
    board: Arc<HealthBoard>,
}

impl<K, A, E> WriteTicket<K, A, E> {
    fn ack(mut self, bytes: u64, result: Result<A, E>) {
        if let Some((key, place)) = self.answer.take() {
            place.send(Ack { key, bytes, result });
        }
    }
}

impl<K, A, E> Drop for WriteTicket<K, A, E> {
    fn drop(&mut self) {
        // SEAM-05 INV-IO-39: an object nobody holds any more is answered as lost, never left for its caller to wait on.
        // This may run while a stage worker's task is dropped after its panic; `lost` must not panic.
        if let Some((key, place)) = self.answer.take() {
            let failure = (self.lost)(self.at, &key);
            // counted before it is answered, so a reader that sees the lost ack also sees it counted
            self.board.count_lost();
            place.send(Ack {
                key,
                bytes: 0,
                result: Err(failure),
            });
            // a publication lost mid-way may have committed (its outcome is unknown); earlier, nothing was published
            let effect = match self.at {
                LostAt::Staging | LostAt::Durability => "none",
                LostAt::Publish => "unknown",
            };
            tracing::error!(
                err.code = "ERR_PANIC_CONTAINED",
                err.kind = "internal",
                err.retry = "no",
                err.effect = effect,
                lost_at = ?self.at,
                object_seq = self.seq,
                // false: the stage ended with the object queued (its workers had died, or the runtime shut down)
                panicked = std::thread::panicking(),
                "io.write: an object was lost (a stage worker panicked or its stage ended); it is answered with the \
                 lost failure, never left waiting"
            );
        }
    }
}

impl<K, A, E> std::fmt::Debug for WriteTicket<K, A, E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WriteTicket")
            .field("armed", &self.answer.is_some())
            .field("at", &self.at)
            .finish_non_exhaustive()
    }
}

/// A staged record on its way through durability to publication, with its object's ticket. It dereferences to the
/// record, so `flush` reads and stamps records through it; the ticket is never reachable from a flush.
pub struct Staged<S, K, A, E> {
    record: S,
    /// The object's logical bytes (`bytes_of` at staging).
    bytes: u64,
    ticket: WriteTicket<K, A, E>,
}

impl<S, K, A, E> Staged<S, K, A, E> {
    /// The staged record.
    pub fn record(&self) -> &S {
        &self.record
    }
}

impl<S, K, A, E> Deref for Staged<S, K, A, E> {
    type Target = S;
    fn deref(&self) -> &S {
        &self.record
    }
}

impl<S, K, A, E> DerefMut for Staged<S, K, A, E> {
    fn deref_mut(&mut self) -> &mut S {
        &mut self.record
    }
}

impl<S: std::fmt::Debug, K, A, E> std::fmt::Debug for Staged<S, K, A, E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Staged")
            .field("record", &self.record)
            .field("bytes", &self.bytes)
            .finish_non_exhaustive()
    }
}

fn staged_bytes<S, K, A, E>(s: &Staged<S, K, A, E>) -> u64 {
    s.bytes
}

/// The write path's input. [`send`](Self::send) accepts one object and guarantees it exactly one acknowledgement.
pub struct WriteInput<I, K, A, E> {
    tx: mpsc::Sender<(I, WriteTicket<K, A, E>)>,
    acks: mpsc::Sender<Ack<K, A, E>>,
    key_of: fn(&I) -> K,
    lost: LostFn<K, E>,
    /// The next object's sequence number (shared by every clone), for the loss log only.
    next_seq: Arc<AtomicU64>,
    board: Arc<HealthBoard>,
}

impl<I, K, A, E> Clone for WriteInput<I, K, A, E> {
    fn clone(&self) -> Self {
        Self {
            tx: self.tx.clone(),
            acks: self.acks.clone(),
            key_of: self.key_of,
            lost: self.lost,
            next_seq: Arc::clone(&self.next_seq),
            board: Arc::clone(&self.board),
        }
    }
}

impl<I, K, A, E> std::fmt::Debug for WriteInput<I, K, A, E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WriteInput")
            .field("closed", &self.tx.is_closed())
            .finish_non_exhaustive()
    }
}

impl<I, K, A, E> WriteInput<I, K, A, E> {
    /// Sends one object into the path. Waits while the path is full or the caller has not read enough acks.
    ///
    /// Cancellation safety: the object's ack place and its place in the path are both reserved first, and only then is
    /// its ticket made and the object sent, with no await in between. A send cancelled while it waits therefore drops
    /// only reservations: the object was never accepted and is never answered (no phantom ack for its key).
    ///
    /// # Errors
    /// The object back, unaccepted and unanswered, when the path has stopped or the acks were dropped.
    pub async fn send(&self, object: I) -> Result<(), SendError<I>> {
        let Ok(place) = self.acks.clone().reserve_owned().await else {
            return Err(SendError(object));
        };
        let Ok(room) = self.tx.reserve().await else {
            return Err(SendError(object));
        };
        let key = (self.key_of)(&object);
        room.send((
            object,
            WriteTicket {
                answer: Some((key, place)),
                at: LostAt::Staging,
                lost: self.lost,
                seq: self.next_seq.fetch_add(1, Ordering::Relaxed),
                board: Arc::clone(&self.board),
            },
        ));
        Ok(())
    }

    /// Whether the path has stopped taking objects.
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }
}

/// The three stage meters, named by SEAM-18 §3.12.1's closed write set: a bench line reports them as
/// `Stage::{Stage, Durability, Publish}` with `Dir::Write` (`nv_stx_telemetry::stage::StageLine`). The set's `ack`
/// stage is metered where acknowledgements are consumed (the S3 response path, WP-D0-13 S2b-2). An acknowledgement
/// goes through the place its send reserved, so publish never blocks on the ack channel: the caller's backpressure
/// shows as [`WriteInput::send`] waiting for a place.
#[derive(Clone, Debug)]
pub struct WriteMeters {
    pub stage: Arc<StageMeter>,
    pub durability: Arc<StageMeter>,
    pub publish: Arc<StageMeter>,
}

impl WriteMeters {
    /// The three meters as exporter sources (`pipeline::export`): `Stage::Stage` with `cfg.stage_workers`,
    /// `Stage::Durability` with its one group-commit task, `Stage::Publish` with `cfg.publish_workers`.
    pub fn sources(&self, cfg: &WriteConfig) -> [StageSource; 3] {
        let workers = |n: usize| {
            NonZeroU32::new(u32::try_from(n.max(1)).unwrap_or(u32::MAX)).unwrap_or(NonZeroU32::MIN)
        };
        [
            StageSource {
                stage: Stage::Stage,
                concurrency: workers(cfg.stage_workers),
                meter: Arc::clone(&self.stage),
            },
            StageSource {
                stage: Stage::Durability,
                concurrency: NonZeroU32::MIN,
                meter: Arc::clone(&self.durability),
            },
            StageSource {
                stage: Stage::Publish,
                concurrency: workers(cfg.publish_workers),
                meter: Arc::clone(&self.publish),
            },
        ]
    }
}

/// A running write path: send objects on `input`, read outcomes from `acks`.
///
/// Read `acks` concurrently with sending on `input` (a separate task). Every channel is bounded, so a caller that
/// sends everything before reading stalls once the path holds its capacity: that is the backpressure, not a leak.
#[derive(Debug)]
pub struct WritePath<I, K, A, E> {
    pub input: WriteInput<I, K, A, E>,
    pub acks: mpsc::Receiver<Ack<K, A, E>>,
    pub meters: WriteMeters,
    pub tasks: WriteTasks,
    /// The live workers of `Stage::{Stage, Durability, Publish}`; `subscribe()` for the path's
    /// [`Health`](super::health::Health), which changes only on a change.
    pub health: Arc<HealthBoard>,
}

/// The path's tasks. They end once `input` is dropped and every object has been handed on.
#[derive(Debug)]
pub struct WriteTasks {
    stage: JoinHandle<Result<(), Infallible>>,
    durability: JoinHandle<Result<(), Infallible>>,
    publish: JoinHandle<Result<(), Infallible>>,
}

impl WriteTasks {
    /// Wait for every stage to end. A stage re-raises here a worker panic that no replacement answered (past the
    /// respawn cap, or while the stage was ending); a panic answered by a replacement was contained and logged.
    pub async fn join(self) {
        let resume = |e: tokio::task::JoinError| std::panic::resume_unwind(e.into_panic());
        if let Err(e) = self.stage.await {
            resume(e);
        }
        if let Err(e) = self.durability.await {
            resume(e);
        }
        if let Err(e) = self.publish.await {
            resume(e);
        }
    }
}

/// Start the write path.
///
/// - `stage` writes one object's records (not yet durable) and returns the staged record, or the object's failure.
/// - `flush` makes a batch of staged records durable with one flush and returns the batch with the outcome. It reaches
///   each record through its [`Staged`] (which dereferences to it).
/// - `publish` publishes one durable object and returns its acknowledgement value.
/// - `bytes_of` reads a staged record's logical bytes, and `key_of` an object's key. Logical bytes are the object's
///   payload as the client sent it, never the encoded record's size (framing, block CRCs, padding), so every stage
///   meter and `Ack.bytes` count what D36 T1 counts.
/// - `lost` builds the failure an object is answered with when the path lost it (a stage worker panicked while holding
///   it, or a stage ended with it queued), from the place and the object's key: an internal failure, never a success.
///   For [`LostAt::Publish`] the publication may have committed, so the caller treats that outcome as unknown and
///   reconciles by `CommitId`. `lost` must never panic and must never build an error that needs a reference it cannot
///   supply ([`LostFn`]): put what the error needs (the `CommitId`) in the key.
///
/// Call it inside a tokio runtime with the time driver enabled (the linger and the respawn backoff need it; with
/// `cfg.respawn.max > 0` a runtime without it panics here, at the start).
///
/// Owed by the caller that wires the path into storage (the D9 engine wiring):
/// - The ack channel does not close when the path dies: [`WriteInput`] holds an ack sender, so once a stage reads
///   `RespawnCapReached` with the input still held, a reader waiting on `acks` waits for objects that were never
///   accepted. It must watch [`WritePath::health`] alongside `acks`.
/// - Containment is the engine's policy for a worker panic, not the process's: a `publish` or a stage function that
///   holds publication state or DMA buffers runs inside `nv_stx_runtime::fail_stop_scope` where SEAM-01 §3.12 and MVP
///   §4 L292 require it, so that panic aborts the process before any unwind.
#[allow(clippy::too_many_arguments)]
pub fn start_write_path<I, S, K, A, E, St, StFut, Fl, FlFut, Pu, PuFut>(
    cfg: WriteConfig,
    bytes_of: fn(&S) -> u64,
    key_of: fn(&I) -> K,
    stage: St,
    flush: Fl,
    publish: Pu,
    lost: LostFn<K, E>,
) -> WritePath<I, K, A, E>
where
    I: Send + 'static,
    S: Send + 'static,
    K: Send + 'static,
    A: Send + 'static,
    E: Clone + Send + 'static,
    St: Fn(I) -> StFut + Send + Sync + 'static,
    StFut: Future<Output = Result<S, E>> + Send,
    Fl: Fn(Batch<Staged<S, K, A, E>>) -> FlFut + Send + Sync + 'static,
    FlFut: Future<Output = (Batch<Staged<S, K, A, E>>, Result<(), E>)> + Send,
    Pu: Fn(S) -> PuFut + Send + Sync + 'static,
    PuFut: Future<Output = Result<A, E>> + Send,
{
    cfg.respawn.require_timer();
    let meters = WriteMeters {
        stage: Arc::new(StageMeter::new()),
        durability: Arc::new(StageMeter::new()),
        publish: Arc::new(StageMeter::new()),
    };
    let health = HealthBoard::new(&[Stage::Stage, Stage::Durability, Stage::Publish]);
    let slot = |index| {
        Some(BoardSlot {
            board: Arc::clone(&health),
            index,
        })
    };
    let (input, in_rx) = channel::<(I, WriteTicket<K, A, E>)>(cfg.depth);
    let (dur_tx, dur_rx) = channel::<Staged<S, K, A, E>>(cfg.depth);
    let (pub_tx, pub_rx) = channel::<(Staged<S, K, A, E>, Result<(), E>)>(cfg.depth);
    let (ack_tx, acks) = channel::<Ack<K, A, E>>(cfg.ack_capacity());

    let stage = spawn_supervised_stage(
        meters.stage.clone(),
        cfg.stage_workers,
        in_rx,
        dur_tx,
        staged_bytes::<S, K, A, E>,
        move |(object, mut ticket): (I, WriteTicket<K, A, E>)| {
            // the ticket moves into the future with the object: if `stage` panics, both are dropped and the ticket
            // answers the object as lost
            let fut = stage(object);
            async move {
                match fut.await {
                    Ok(record) => {
                        ticket.at = LostAt::Durability;
                        let bytes = bytes_of(&record);
                        Ok::<_, Infallible>(Some(Staged {
                            record,
                            bytes,
                            ticket,
                        }))
                    }
                    Err(e) => {
                        ticket.ack(0, Err(e));
                        Ok(None)
                    }
                }
            }
        },
        cfg.respawn,
        slot(0),
    );

    let durability = spawn_supervised_batch_stage(
        meters.durability.clone(),
        dur_rx,
        pub_tx,
        staged_bytes::<S, K, A, E>,
        cfg.batch,
        flush,
        cfg.respawn,
        slot(1),
    );

    let publish = spawn_supervised_sink(
        meters.publish.clone(),
        cfg.publish_workers,
        pub_rx,
        ack_tx.clone(),
        move |(staged, flushed): (Staged<S, K, A, E>, Result<(), E>)| {
            let Staged {
                record,
                bytes,
                mut ticket,
            } = staged;
            // SEAM-05 INV-IO-01: publish only what the covering flush made durable; a failed flush publishes nothing
            let published = flushed.map(|()| {
                ticket.at = LostAt::Publish;
                publish(record)
            });
            async move {
                let result = match published {
                    Ok(fut) => fut.await,
                    Err(e) => Err(e),
                };
                // `bytes` counts acknowledged durable logical bytes: a failed flush or publication acknowledges none
                let bytes = if result.is_ok() { bytes } else { 0 };
                ticket.ack(bytes, result);
                Ok::<_, Infallible>(bytes)
            }
        },
        cfg.respawn,
        slot(2),
    );

    WritePath {
        input: WriteInput {
            tx: input,
            acks: ack_tx,
            key_of,
            lost,
            next_seq: Arc::new(AtomicU64::new(0)),
            board: Arc::clone(&health),
        },
        acks,
        meters,
        tasks: WriteTasks {
            stage,
            durability,
            publish,
        },
        health,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Ev {
        Staged(u32),
        Flushed(u32),
        Published(u32),
        Acked(u32),
    }

    type Log = Arc<Mutex<Vec<Ev>>>;

    fn cfg(max_items: usize, workers: usize) -> WriteConfig {
        WriteConfig {
            stage_workers: workers,
            publish_workers: workers,
            depth: 8,
            batch: BatchLimits {
                max_items,
                max_bytes: u64::MAX,
                linger: Duration::from_millis(1),
            },
            respawn: crate::pipeline::stage::DEFAULT_RESPAWN,
        }
    }

    /// A batch of staged records of a test path (keys `u32`).
    type B<S, A, E> = Batch<Staged<S, u32, A, E>>;

    fn ten(_: &u32) -> u64 {
        10
    }

    fn key(s: &u32) -> u32 {
        *s
    }

    /// Run `n` objects through a path whose flush fails for the batches in `fail_batches` and whose publish fails for
    /// the keys in `fail_publish`; returns the event log, the acks by key and the publish call count.
    async fn run(
        n: u32,
        max_items: usize,
        workers: usize,
        fail_batches: &'static [usize],
        fail_publish: &'static [u32],
    ) -> (Vec<Ev>, Vec<Ack<u32, u32, &'static str>>, usize) {
        let log: Log = Arc::default();
        let batches = Arc::new(AtomicUsize::new(0));
        let publishes = Arc::new(AtomicUsize::new(0));
        let (l1, l2, l3) = (log.clone(), log.clone(), log.clone());
        let p2 = publishes.clone();
        let mut path = start_write_path(
            cfg(max_items, workers),
            ten,
            key,
            move |i: u32| {
                l1.lock().unwrap().push(Ev::Staged(i));
                async move { Ok::<u32, &'static str>(i) }
            },
            move |b: B<u32, u32, &'static str>| {
                let nth = batches.fetch_add(1, Ordering::SeqCst);
                let fail = fail_batches.contains(&nth);
                let l2 = l2.clone();
                async move {
                    tokio::task::yield_now().await;
                    if !fail {
                        l2.lock()
                            .unwrap()
                            .extend(b.items().iter().map(|i| Ev::Flushed(**i)));
                    }
                    (b, if fail { Err("EIO") } else { Ok(()) })
                }
            },
            move |s: u32| {
                p2.fetch_add(1, Ordering::SeqCst);
                let l3 = l3.clone();
                async move {
                    l3.lock().unwrap().push(Ev::Published(s));
                    if fail_publish.contains(&s) {
                        Err("COMMIT")
                    } else {
                        Ok(s * 100)
                    }
                }
            },
            lost,
        );
        let input = path.input.clone();
        let feeder = tokio::spawn(async move {
            for i in 0..n {
                input.send(i).await.unwrap();
            }
        });
        drop(path.input);
        let mut acks = Vec::new();
        let mut seen = 0;
        while seen < n {
            let a = path
                .acks
                .recv()
                .await
                .expect("every object is acknowledged");
            log.lock().unwrap().push(Ev::Acked(a.key));
            acks.push(a);
            seen += 1;
        }
        feeder.await.unwrap();
        // the feeder's sender was the last input: the path drains and ends
        assert!(path.acks.recv().await.is_none());
        path.tasks.join().await;
        acks.sort_by_key(|a| a.key);
        let events = log.lock().unwrap().clone();
        (events, acks, publishes.load(Ordering::SeqCst))
    }

    fn pos(log: &[Ev], e: Ev) -> Option<usize> {
        log.iter().position(|x| *x == e)
    }

    /// An object whose flush records the number of the batch that made it durable (S2b-2: a durability receipt).
    type Stamped = (u32, Option<usize>);

    fn ten_stamped(_: &Stamped) -> u64 {
        10
    }

    /// B5 (S2b-2): what the flush records in its batch's items reaches each item's publication. PRESERVE: every
    /// object is published with a stamp. DENY: no object ever carries the stamp of a batch it was not flushed in (the
    /// exact `(key, batch)` pair the flush recorded), and an unstamped object fails its publication.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_flush_stamps_its_items_and_each_publication_carries_its_own_stamp() {
        let batches = Arc::new(AtomicUsize::new(0));
        let flushed: Arc<Mutex<Vec<(u32, usize)>>> = Arc::default();
        let f2 = flushed.clone();
        let mut path = start_write_path(
            cfg(4, 2),
            ten_stamped,
            key,
            |i: u32| async move { Ok::<Stamped, &'static str>((i, None)) },
            move |mut b: B<Stamped, (u32, usize), &'static str>| {
                let nth = batches.fetch_add(1, Ordering::SeqCst);
                let f2 = f2.clone();
                async move {
                    for it in b.items_mut() {
                        it.1 = Some(nth);
                        f2.lock().unwrap().push((it.0, nth));
                    }
                    (b, Ok(()))
                }
            },
            |s: Stamped| async move { s.1.map(|n| (s.0, n)).ok_or("unstamped") },
            lost,
        );
        let n = 40u32;
        let input = path.input.clone();
        let feeder = tokio::spawn(async move {
            for i in 0..n {
                input.send(i).await.unwrap();
            }
        });
        drop(path.input);
        let mut acks = Vec::new();
        for _ in 0..n {
            acks.push(
                path.acks
                    .recv()
                    .await
                    .expect("every object is acknowledged"),
            );
        }
        feeder.await.unwrap();
        assert!(path.acks.recv().await.is_none());
        path.tasks.join().await;
        let flushed = flushed.lock().unwrap().clone();
        assert_eq!(flushed.len(), 40, "each object flushed exactly once");
        for a in &acks {
            let (k, batch) = a.result.expect("every publication saw its stamp");
            assert_eq!(k, a.key);
            assert!(
                flushed.contains(&(k, batch)),
                "object {k} carries batch {batch}, which did not flush it"
            );
        }
        // more than one batch, so a stamp could have crossed batches
        let distinct: std::collections::BTreeSet<usize> = flushed.iter().map(|(_, b)| *b).collect();
        assert!(
            distinct.len() >= 2,
            "the run used {} batch(es)",
            distinct.len()
        );
    }

    /// INV-IO-01 order for every object: staged < flushed < published < acked. PRESERVE: every object succeeds with
    /// its publication's value and its bytes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn every_ack_follows_its_flush_and_its_publication() {
        let (log, acks, publishes) = run(200, 8, 4, &[], &[]).await;
        assert_eq!(acks.len(), 200);
        assert_eq!(publishes, 200, "publish exactly once per object");
        for (i, a) in acks.iter().enumerate() {
            let k = u32::try_from(i).unwrap();
            assert_eq!(a.key, k);
            assert_eq!((a.bytes, &a.result), (10, &Ok(k * 100)));
            let s = pos(&log, Ev::Staged(k)).unwrap();
            let f = pos(&log, Ev::Flushed(k)).expect("flushed");
            let p = pos(&log, Ev::Published(k)).unwrap();
            let c = pos(&log, Ev::Acked(k)).unwrap();
            assert!(s < f && f < p && p < c, "object {k}: {s} {f} {p} {c}");
        }
    }

    /// DENY: the objects of a failed flush are all failed with its error and none is published. PRESERVE: every other
    /// object is published and succeeds.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_failed_flush_fails_its_objects_and_publishes_none() {
        // one worker per stage and batches of exactly 4, so batch 1 is objects 4..8
        let (log, acks, publishes) = run(12, 4, 1, &[1], &[]).await;
        for a in &acks {
            let in_failed = (4..8).contains(&a.key);
            if in_failed {
                assert_eq!(a.result, Err("EIO"), "object {}", a.key);
                assert_eq!(a.bytes, 0, "a failed flush acknowledges no bytes");
                assert!(pos(&log, Ev::Published(a.key)).is_none());
            } else {
                assert_eq!(a.result, Ok(a.key * 100), "object {}", a.key);
                assert_eq!(a.bytes, 10);
            }
        }
        assert_eq!(publishes, 8);
    }

    /// DENY: a failed publication fails only its object. PRESERVE: the rest of its batch succeeds.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_failed_publication_fails_only_its_object() {
        let (_, acks, publishes) = run(16, 4, 2, &[], &[5]).await;
        assert_eq!(publishes, 16, "no retry: one call per object");
        for a in &acks {
            if a.key == 5 {
                assert_eq!(a.result, Err("COMMIT"));
                assert_eq!(a.bytes, 0, "a failed publication acknowledges no bytes");
            } else {
                assert_eq!(a.result, Ok(a.key * 100));
                assert_eq!(
                    a.bytes, 10,
                    "a published object acknowledges its logical bytes"
                );
            }
        }
    }

    /// A staging failure goes straight to the acks and never reaches the flush or the publication.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_staging_failure_is_acknowledged_as_failed_and_never_flushed() {
        let flushed = Arc::new(Mutex::new(Vec::new()));
        let publishes = Arc::new(AtomicUsize::new(0));
        let (f2, p2) = (flushed.clone(), publishes.clone());
        let mut path = start_write_path(
            cfg(2, 1),
            ten,
            key,
            |i: u32| async move { if i == 1 { Err("ENOSPC") } else { Ok(i) } },
            move |b: B<u32, u32, &'static str>| {
                f2.lock().unwrap().extend(b.items().iter().map(|s| **s));
                async move { (b, Ok(())) }
            },
            move |s: u32| {
                p2.fetch_add(1, Ordering::SeqCst);
                async move { Ok::<u32, &'static str>(s) }
            },
            lost,
        );
        for i in 0..3 {
            path.input.send(i).await.unwrap();
        }
        drop(path.input);
        let mut acks = Vec::new();
        while let Some(a) = path.acks.recv().await {
            acks.push(a);
        }
        path.tasks.join().await;
        acks.sort_by_key(|a| a.key);
        assert_eq!(
            acks,
            vec![
                Ack {
                    key: 0,
                    bytes: 10,
                    result: Ok(0)
                },
                Ack {
                    key: 1,
                    bytes: 0,
                    result: Err("ENOSPC")
                },
                Ack {
                    key: 2,
                    bytes: 10,
                    result: Ok(2)
                },
            ]
        );
        assert_eq!(*flushed.lock().unwrap(), vec![0, 2]);
        assert_eq!(publishes.load(Ordering::SeqCst), 2);
    }

    /// With nobody reading the acks, nothing is published: the publish stage sees its output closed and stops.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn nothing_is_published_once_the_acks_are_dropped() {
        let publishes = Arc::new(AtomicUsize::new(0));
        let p2 = publishes.clone();
        let path = start_write_path(
            cfg(2, 2),
            ten,
            key,
            |i: u32| async move { Ok::<u32, ()>(i) },
            |b: B<u32, u32, ()>| async move { (b, Ok(())) },
            move |s: u32| {
                p2.fetch_add(1, Ordering::SeqCst);
                async move { Ok::<u32, ()>(s) }
            },
            |_, _| (),
        );
        drop(path.acks);
        for i in 0..20 {
            // the input may close early once the path has stopped; that is the expected outcome
            if path.input.send(i).await.is_err() {
                break;
            }
        }
        drop(path.input);
        path.tasks.join().await;
        assert_eq!(publishes.load(Ordering::SeqCst), 0);
    }

    /// Backpressure: while the flush is stalled, the path takes only a bounded number of objects (the channels, the
    /// workers and two batches), and the stage records time blocked on its output. PRESERVE: once the flush is
    /// released, every object is acknowledged.
    #[tokio::test(start_paused = true)]
    async fn a_stalled_flush_bounds_what_the_path_takes() {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let g2 = gate.clone();
        let c = cfg(4, 2);
        let mut path = start_write_path(
            c,
            ten,
            key,
            |i: u32| async move { Ok::<u32, ()>(i) },
            move |b: B<u32, u32, ()>| {
                let g = g2.clone();
                async move {
                    g.acquire().await.unwrap().forget();
                    (b, Ok(()))
                }
            },
            |s: u32| async move { Ok::<u32, ()>(s) },
            |_, _| (),
        );
        let sent = Arc::new(AtomicUsize::new(0));
        let (input, s2) = (path.input.clone(), sent.clone());
        drop(path.input);
        let feeder = tokio::spawn(async move {
            for i in 0..1_000 {
                input.send(i).await.unwrap();
                s2.fetch_add(1, Ordering::SeqCst);
            }
        });
        // the paused clock advances only once every task is idle, so the feeder is blocked by now
        tokio::time::sleep(Duration::from_secs(1)).await;
        let taken = sent.load(Ordering::SeqCst);
        // input channel + stage workers + stage→durability channel + the batch being flushed + the batch filling
        let bound = c.depth + c.stage_workers + c.depth + 2 * c.batch.max_items;
        assert!(
            taken > 0 && taken <= bound,
            "took {taken} objects with the flush stalled; bound {bound}"
        );
        gate.add_permits(10_000);
        let mut acked = 0;
        while let Some(a) = path.acks.recv().await {
            assert!(a.result.is_ok());
            acked += 1;
        }
        feeder.await.unwrap();
        path.tasks.join().await;
        assert_eq!(acked, 1_000);
        // blocked time is recorded when a blocked send completes, so it is read after the release: the stage's sends
        // into the full stage→durability channel waited on the stalled flush
        let s = path.meters.stage.snapshot();
        assert!(
            s.blocked_out_ns > 0,
            "the stage never saw backpressure: {s:?}"
        );
        assert_eq!(s.ops, 1_000);
    }

    // ---- a stage function panicking (the X5-c follow-up; SEAM-05 INV-IO-39: worker death is not completion). A hang
    // shows as a `timeout` on the paused clock, never as a wait.

    /// The failure a test path answers a lost object with (`start_write_path`'s `lost`).
    const LOST: &str = "LOST";

    fn lost(_: LostAt, _: &u32) -> &'static str {
        LOST
    }

    /// The stage function that panics in a [`boom_run`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum WBoom {
        Stage,
        Flush,
        Publish,
    }

    /// Sends objects `0..n` on a path whose `at` function panics on object `boom`, with `input` kept open the whole
    /// time (a caller still sending). Asserts, within the bound (5 s, paused clock):
    /// - every object is answered exactly once: `boom` with the lost failure and 0 bytes, every other object with its
    ///   publication's value and its bytes;
    /// - once `input` is dropped, the acks close with nothing more and the path ends.
    ///
    /// - the panic is never silent (the XO's check on #647): the board counts it on its stage, and only there, and
    ///   counts one lost object; the supervisor logs `ERR_PANIC_CONTAINED` with the stage, and the ticket logs it with
    ///   the place the object was lost, its `object_seq` (`boom`: one feeder sends in order) and `panicked = true`;
    ///   nothing else is logged as contained.
    ///
    /// A path that stopped early refuses the rest of the sends; the assertion then shows which objects went
    /// unanswered. Returns each publication call, in order.
    async fn boom_run(c: WriteConfig, n: u32, at: WBoom, boom: u32) -> Vec<u32> {
        let (capture, _logs) = crate::pipeline::capture::Capture::install();
        let published: Arc<Mutex<Vec<u32>>> = Arc::default();
        let p2 = published.clone();
        let mut path = start_write_path(
            c,
            ten,
            key,
            move |i: u32| async move {
                if at == WBoom::Stage && i == boom {
                    panic!("the stage function panicked (test)");
                }
                Ok::<u32, &'static str>(i)
            },
            move |b: B<u32, u32, &'static str>| async move {
                if at == WBoom::Flush && b.items().iter().any(|s| **s == boom) {
                    panic!("the flush panicked (test)");
                }
                (b, Ok(()))
            },
            move |s: u32| {
                let p = p2.clone();
                async move {
                    p.lock().unwrap().push(s);
                    if at == WBoom::Publish && s == boom {
                        panic!("the publication panicked (test)");
                    }
                    Ok::<u32, &'static str>(s * 100)
                }
            },
            lost,
        );
        let input = path.input.clone();
        let feeder = tokio::spawn(async move {
            for i in 0..n {
                if input.send(i).await.is_err() {
                    break;
                }
            }
        });
        let mut acks = Vec::new();
        let expired = tokio::time::timeout(Duration::from_secs(5), async {
            while acks.len() < n as usize {
                match path.acks.recv().await {
                    Some(a) => acks.push(a),
                    None => break,
                }
            }
        })
        .await
        .is_err();
        acks.sort_by_key(|a| a.key);
        assert!(
            !expired,
            "{at:?}: an object lost to the panic was never answered (the hang); answered: {:?}",
            acks.iter().map(|a| a.key).collect::<Vec<_>>()
        );
        let want: Vec<Ack<u32, u32, &'static str>> = (0..n)
            .map(|k| {
                if k == boom {
                    Ack {
                        key: k,
                        bytes: 0,
                        result: Err(LOST),
                    }
                } else {
                    Ack {
                        key: k,
                        bytes: 10,
                        result: Ok(k * 100),
                    }
                }
            })
            .collect();
        assert_eq!(acks, want, "{at:?}: every object answered exactly once");
        feeder.await.unwrap();
        drop(path.input);
        let rest = tokio::time::timeout(Duration::from_secs(5), path.acks.recv())
            .await
            .expect("the acks closed once the input was dropped");
        assert!(rest.is_none(), "{at:?}: a second answer: {rest:?}");
        tokio::time::timeout(Duration::from_secs(5), path.tasks.join())
            .await
            .expect("the path ended");

        let (stage, lost_at, effect) = match at {
            WBoom::Stage => (Stage::Stage, "Staging", "none"),
            WBoom::Flush => (Stage::Durability, "Durability", "none"),
            WBoom::Publish => (Stage::Publish, "Publish", "unknown"),
        };
        for s in [Stage::Stage, Stage::Durability, Stage::Publish] {
            let want = u64::from(s == stage);
            assert_eq!(
                path.health.panics(s),
                want,
                "{at:?}: panics counted on {s:?}"
            );
        }
        assert_eq!(path.health.lost(), 1, "{at:?}: the lost object is counted");
        let contained = [("err.code", "ERR_PANIC_CONTAINED")];
        let supervisor = capture.matching(&[
            contained[0],
            ("err.retry", "no"),
            ("err.effect", "unknown"),
            ("stage", &format!("{:?}", Some(stage))),
        ]);
        assert_eq!(
            supervisor.len(),
            1,
            "{at:?}: the supervisor logs the panic with its stage"
        );
        let seq = boom.to_string();
        let object = capture.matching(&[
            contained[0],
            ("err.retry", "no"),
            ("err.effect", effect),
            ("lost_at", lost_at),
            ("object_seq", &seq),
            ("panicked", "true"),
        ]);
        assert_eq!(object.len(), 1, "{at:?}: the ticket logs the lost object");
        assert_eq!(
            capture.matching(&contained).len(),
            2,
            "{at:?}: nothing else is logged as contained"
        );
        published.lock().unwrap().clone()
    }

    /// DENY (the XO's red test): a stage worker that panics on object 3, with two stage workers and the input still
    /// open, loses only that object. Object 3 is answered with the lost failure within the bound, never left
    /// unanswered (the hang), and every other object succeeds.
    #[tokio::test(start_paused = true)]
    async fn deny_a_write_stage_panic_answers_every_object() {
        let published = boom_run(cfg(2, 2), 6, WBoom::Stage, 3).await;
        assert!(
            !published.contains(&3),
            "the lost object was never published"
        );
    }

    /// DENY: a flush that panics (the one group-commit task dies with the batch) answers that batch's object with the
    /// lost failure, and the objects after it succeed on the durability stage that replaced it. PRESERVE: nothing of
    /// the lost batch is published.
    #[tokio::test(start_paused = true)]
    async fn deny_a_durability_panic_answers_its_batch_and_recovers() {
        let published = boom_run(cfg(1, 1), 6, WBoom::Flush, 2).await;
        assert!(
            !published.contains(&2),
            "the lost batch was never published"
        );
    }

    /// DENY: a publication that panics answers its object with the lost failure (an unknown outcome: `LostAt::Publish`).
    /// PRESERVE: every other object succeeds, and no object is published twice (the engine never retries a publication).
    #[tokio::test(start_paused = true)]
    async fn deny_a_publish_panic_answers_its_object() {
        let mut published = boom_run(cfg(2, 2), 6, WBoom::Publish, 4).await;
        published.sort_unstable();
        assert_eq!(published, (0..6).collect::<Vec<_>>(), "one call per object");
    }

    /// DENY (nv-stx's review, L1): a flush that panics on a batch of several objects answers every object of that batch
    /// with the lost failure (`LostAt::Durability`), each once, counts and logs each, and publishes none of them.
    /// PRESERVE: the objects of the other batches succeed on the replacement durability stage.
    #[tokio::test(start_paused = true)]
    async fn deny_a_durability_panic_answers_every_object_of_its_batch() {
        let (capture, _logs) = crate::pipeline::capture::Capture::install();
        let published: Arc<Mutex<Vec<u32>>> = Arc::default();
        let p2 = published.clone();
        let mut path = start_write_path(
            cfg(4, 1),
            ten,
            key,
            |i: u32| async move { Ok::<u32, &'static str>(i) },
            |b: B<u32, u32, &'static str>| async move {
                if b.items().iter().any(|s| **s == 2) {
                    panic!("the flush panicked (test)");
                }
                (b, Ok(()))
            },
            move |s: u32| {
                let p = p2.clone();
                async move {
                    p.lock().unwrap().push(s);
                    Ok::<u32, &'static str>(s * 100)
                }
            },
            lost,
        );
        let n = 8u32;
        let input = path.input.clone();
        let feeder = tokio::spawn(async move {
            for i in 0..n {
                input.send(i).await.unwrap();
            }
        });
        let mut acks = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), async {
            while acks.len() < n as usize {
                acks.push(path.acks.recv().await.expect("an ack"));
            }
        })
        .await
        .expect("every object answered (no hang)");
        feeder.await.unwrap();
        acks.sort_by_key(|a| a.key);
        assert_eq!(
            acks.iter().map(|a| a.key).collect::<Vec<_>>(),
            (0..n).collect::<Vec<_>>(),
            "each object answered once"
        );
        let lost_keys: Vec<u32> = acks
            .iter()
            .filter(|a| a.result == Err(LOST))
            .map(|a| a.key)
            .collect();
        assert!(
            lost_keys.len() > 1 && lost_keys.contains(&2),
            "the whole batch holding object 2 is lost: {lost_keys:?}"
        );
        for a in &acks {
            if lost_keys.contains(&a.key) {
                assert_eq!(a.bytes, 0, "a lost object acknowledges no bytes");
            } else {
                assert_eq!(
                    (a.bytes, a.result),
                    (10, Ok(a.key * 100)),
                    "the rest succeed"
                );
            }
        }
        let published = published.lock().unwrap().clone();
        assert!(
            lost_keys.iter().all(|k| !published.contains(k)),
            "no lost object is published: {published:?}"
        );
        assert_eq!(path.health.panics(Stage::Durability), 1);
        assert_eq!(
            path.health.lost(),
            lost_keys.len() as u64,
            "each lost object counted"
        );
        let logged = capture.matching(&[
            ("err.code", "ERR_PANIC_CONTAINED"),
            ("lost_at", "Durability"),
            ("err.effect", "none"),
            ("panicked", "true"),
        ]);
        let mut seqs: Vec<u32> = logged
            .iter()
            .filter_map(|e| e.get("object_seq")?.parse().ok())
            .collect();
        seqs.sort_unstable();
        assert_eq!(
            seqs, lost_keys,
            "each lost object logged once, by its sequence number"
        );
    }

    /// A huge configuration never panics at the start (nv-stx's review, L3): the ack capacity saturates and the
    /// channel clamps it to tokio's largest.
    #[test]
    fn a_huge_config_gets_a_bounded_ack_channel() {
        let c = WriteConfig {
            stage_workers: usize::MAX,
            publish_workers: usize::MAX,
            depth: usize::MAX,
            batch: BatchLimits {
                max_items: usize::MAX,
                max_bytes: u64::MAX,
                linger: Duration::from_millis(1),
            },
            respawn: crate::pipeline::stage::NO_RESPAWN,
        };
        assert_eq!(c.ack_capacity(), usize::MAX, "the sum saturates");
        let (tx, _rx) = channel::<u8>(c.ack_capacity());
        assert_eq!(tx.max_capacity(), tokio::sync::Semaphore::MAX_PERMITS);
    }

    /// DENY (check-your-plan HIGH-2): a send cancelled while it waits for room in the path is never answered: the
    /// object was not accepted, so no ack (above all no lost failure) may appear for its key, which a caller matching
    /// acks by key would take for a later send of the same key. PRESERVE: a later send of that key gets exactly one
    /// ack, its own success, and every other object exactly one.
    #[tokio::test(start_paused = true)]
    async fn deny_a_cancelled_send_gets_no_ack() {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let g2 = gate.clone();
        let c = WriteConfig {
            stage_workers: 1,
            publish_workers: 1,
            depth: 1,
            batch: BatchLimits {
                max_items: 1,
                max_bytes: u64::MAX,
                linger: Duration::from_millis(1),
            },
            respawn: crate::pipeline::stage::DEFAULT_RESPAWN,
        };
        let mut path = start_write_path(
            c,
            ten,
            key,
            move |i: u32| {
                let g = g2.clone();
                async move {
                    g.acquire().await.unwrap().forget();
                    Ok::<u32, &'static str>(i)
                }
            },
            |b: B<u32, u32, &'static str>| async move { (b, Ok(())) },
            |s: u32| async move { Ok::<u32, &'static str>(s * 100) },
            lost,
        );
        // object 0 holds the stalled stage worker, object 1 fills the depth-1 input
        path.input.send(0).await.unwrap();
        path.input.send(1).await.unwrap();
        let cancelled = tokio::time::timeout(Duration::from_millis(10), path.input.send(99)).await;
        assert!(
            cancelled.is_err(),
            "the send should have waited for room, then been cancelled"
        );
        gate.add_permits(100);
        path.input.send(99).await.unwrap();
        drop(path.input);
        let mut acks = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(a) = path.acks.recv().await {
                acks.push(a);
            }
        })
        .await
        .expect("the acks closed once the input was dropped");
        acks.sort_by_key(|a| a.key);
        assert_eq!(
            acks,
            [0, 1, 99]
                .into_iter()
                .map(|k| Ack {
                    key: k,
                    bytes: 10,
                    result: Ok(k * 100)
                })
                .collect::<Vec<_>>(),
            "exactly one ack per accepted object, none for the cancelled send"
        );
        path.tasks.join().await;
    }
}
