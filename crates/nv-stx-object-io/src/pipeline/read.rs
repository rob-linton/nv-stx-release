//! The read path's engine wiring (SEAM-05 R5 plan and fetch, R6 verify and decode, R7 emit and complete; §8
//! pipelining; D36):
//!
//! ```text
//! stream.submit ─► read (N workers) ─► verify (M) ─► decode (K) ─► emitter ─► per-stream, in seq order ─► stream.recv
//! ```
//!
//! One shared pipeline serves every stream, so CPU-heavy verification spreads over cores (D36 rule (c): no single core
//! verifies a stream), and nothing is spawned or allocated per stream or per window: the stream table (slots, reorder
//! rings, output channels, credit semaphores) is allocated once in [`ReadPath::start`].
//!
//! - A window reaches the stream only after its verify passed (SEAM-05 INV-IO-12).
//! - Windows are emitted in the order they were submitted. `seq` is assigned by the [`ReadStream`], never by the caller,
//!   and a credit returns only when the consumer has received the item, so the windows a stream has in flight always
//!   span fewer than `readahead` sequence numbers and the reorder ring can never hold two of them in one place.
//! - After a failure nothing more is emitted for the stream (R7: never splice another version after bytes start); the
//!   failure is its last item, and a later `submit` is refused.
//! - The stream's pin (the R3 read pin, the caller's guard value) is dropped only when the stream has ended and every
//!   window submitted for it has drained, so no worker still reads the pinned generation when it is released.
//! - A slot's output channel is reused across streams, which may belong to different namespaces. Every item carries the
//!   slot generation; `open` drains what a previous stream left, and `recv` discards any item of another generation.
//! - The pin is dropped on the emitter task, so a pin's `Drop` must not block (the kernel's read-pin release is an
//!   in-memory registry update, SEAM-05 `kernel::protection::pins`).
//!
//! Memory bound: at most `max_streams × readahead` windows exist at once, each holding one pooled buffer.

use std::convert::Infallible;
use std::future::Future;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;

use super::export::StageSource;
use super::stage::{channel, spawn_stage};
// SEAM-18 INV-TEL-31: the workspace's one stage meter (§3.12.1); relaxed atomics, no allocation or lock
use nv_stx_telemetry::stage::{Stage, StageMeter};

/// Concurrency, queue depth and stream limits of the read path.
#[derive(Clone, Copy, Debug)]
pub struct ReadConfig {
    pub read_workers: usize,
    pub verify_workers: usize,
    pub decode_workers: usize,
    /// Capacity of each inter-stage channel.
    pub depth: usize,
    /// Streams open at once; `open` beyond this is refused.
    pub max_streams: usize,
    /// Windows a stream may have submitted and not yet received (the readahead and the per-stream backpressure).
    pub readahead: usize,
}

/// Why a stream could not be opened or a window not submitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadRefused {
    /// Every stream slot is in use (the caller answers `TR_BACKPRESSURE` / `overloaded`); nothing was allocated.
    Backpressure,
    /// The stream's last window was already submitted.
    AfterLast,
    /// The stream failed; nothing more is read for it.
    Ended,
    /// The read path has stopped.
    Closed,
}

/// The four engine meters of SEAM-18 §3.12.1's read set (`resolve` and `plan` are the caller's).
#[derive(Clone, Debug)]
pub struct ReadMeters {
    pub read: Arc<StageMeter>,
    pub verify: Arc<StageMeter>,
    pub decode: Arc<StageMeter>,
    pub emit: Arc<StageMeter>,
}

impl ReadMeters {
    /// The meters as exporter sources (`pipeline::export`).
    pub fn sources(&self, cfg: &ReadConfig) -> [StageSource; 4] {
        let workers = |n: usize| {
            NonZeroU32::new(u32::try_from(n.max(1)).unwrap_or(u32::MAX)).unwrap_or(NonZeroU32::MIN)
        };
        let src = |stage, n, meter: &Arc<StageMeter>| StageSource {
            stage,
            concurrency: workers(n),
            meter: Arc::clone(meter),
        };
        [
            src(Stage::Read, cfg.read_workers, &self.read),
            src(Stage::Verify, cfg.verify_workers, &self.verify),
            src(Stage::Decode, cfg.decode_workers, &self.decode),
            src(Stage::Emit, 1, &self.emit),
        ]
    }
}

/// A window on its way through the stages.
struct Win<X> {
    slot: u32,
    generation: u64,
    seq: u64,
    last: bool,
    /// Logical bytes of `v` when it is `Ok` (set by the stage that produced it), else 0.
    bytes: u64,
    v: X,
}

fn win_bytes<X>(w: &Win<X>) -> u64 {
    w.bytes
}

/// A finished window waiting in a reorder ring.
struct Done<O, E> {
    seq: u64,
    last: bool,
    bytes: u64,
    v: Result<O, E>,
}

/// What the emitter sends a stream.
struct Out<O, E> {
    generation: u64,
    v: Result<O, E>,
    end: bool,
}

struct Slot<P, O, E> {
    generation: u64,
    in_use: bool,
    handle_live: bool,
    pin: Option<P>,
    next_emit: u64,
    inflight: u64,
    ended: bool,
    ring: Vec<Option<Done<O, E>>>,
    tx: mpsc::Sender<Out<O, E>>,
    rx: Option<mpsc::Receiver<Out<O, E>>>,
    credits: Arc<Semaphore>,
}

struct Table<P, O, E> {
    slots: Vec<Slot<P, O, E>>,
    free: Vec<u32>,
}

struct Shared<P, O, E> {
    table: Mutex<Table<P, O, E>>,
    readahead: usize,
    emit_meter: Arc<StageMeter>,
}

impl<P, O, E> Shared<P, O, E> {
    fn lock(&self) -> MutexGuard<'_, Table<P, O, E>> {
        // the table's updates are short and never interrupted by a panic mid-way; a release must never be skipped
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Frees the slot when its handle is gone and nothing is in flight, and returns the pin when it may be dropped (the
/// stream ended or was cancelled, and nothing is in flight). The caller drops the pin after releasing the lock.
fn settle<P, O, E>(table: &mut Table<P, O, E>, index: u32) -> Option<P> {
    let slot = table.slots.get_mut(index as usize)?;
    if slot.inflight > 0 || !(slot.ended || !slot.handle_live) {
        return None;
    }
    let pin = slot.pin.take();
    if !slot.handle_live && slot.in_use {
        // the next stream on this slot gets a fresh generation: anything of this one is discarded by generation
        slot.in_use = false;
        slot.generation = slot.generation.wrapping_add(1);
        for entry in &mut slot.ring {
            *entry = None;
        }
        table.free.push(index);
    }
    pin
}

/// A running read path. Open streams with [`open`](Self::open).
pub struct ReadPath<P, D, O, E> {
    shared: Arc<Shared<P, O, E>>,
    input: mpsc::Sender<Win<Result<D, E>>>,
    pub meters: ReadMeters,
    tasks: Vec<JoinHandle<Result<(), Infallible>>>,
    emitter: JoinHandle<()>,
}

impl<P, D, O, E> std::fmt::Debug for ReadPath<P, D, O, E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadPath")
            .field("readahead", &self.shared.readahead)
            .finish_non_exhaustive()
    }
}

/// Start the read path. `read` fetches one planned window, `verify` checks it (block CRCs, AEAD), `decode` decodes it
/// (`none`: the identity); each returns the window's failure as a value. `bytes_*` read a value's logical bytes for the
/// meters.
#[allow(clippy::too_many_arguments)]
pub fn start_read_path<P, D, R, V, O, E, Rf, RFut, Vf, VFut, Df, DFut>(
    cfg: ReadConfig,
    read_bytes: fn(&R) -> u64,
    verified_bytes: fn(&V) -> u64,
    decoded_bytes: fn(&O) -> u64,
    read: Rf,
    verify: Vf,
    decode: Df,
    _lost: fn() -> E,
) -> ReadPath<P, D, O, E>
where
    P: Send + 'static,
    D: Send + 'static,
    R: Send + 'static,
    V: Send + 'static,
    O: Send + 'static,
    E: Send + 'static,
    Rf: Fn(D) -> RFut + Send + Sync + 'static,
    RFut: Future<Output = Result<R, E>> + Send,
    Vf: Fn(R) -> VFut + Send + Sync + 'static,
    VFut: Future<Output = Result<V, E>> + Send,
    Df: Fn(V) -> DFut + Send + Sync + 'static,
    DFut: Future<Output = Result<O, E>> + Send,
{
    let readahead = cfg.readahead.max(1);
    let meters = ReadMeters {
        read: Arc::new(StageMeter::new()),
        verify: Arc::new(StageMeter::new()),
        decode: Arc::new(StageMeter::new()),
        emit: Arc::new(StageMeter::new()),
    };
    let n = cfg.max_streams.max(1);
    let mut slots = Vec::with_capacity(n);
    let mut free = Vec::with_capacity(n);
    for i in (0..u32::try_from(n).unwrap_or(u32::MAX)).rev() {
        free.push(i);
    }
    for _ in 0..n {
        let (tx, rx) = mpsc::channel(readahead);
        slots.push(Slot {
            generation: 0,
            in_use: false,
            handle_live: false,
            pin: None,
            next_emit: 0,
            inflight: 0,
            ended: false,
            ring: (0..readahead).map(|_| None).collect(),
            tx,
            rx: Some(rx),
            credits: Arc::new(Semaphore::new(readahead)),
        });
    }
    let shared = Arc::new(Shared {
        table: Mutex::new(Table { slots, free }),
        readahead,
        emit_meter: Arc::clone(&meters.emit),
    });

    let (input, in_rx) = channel::<Win<Result<D, E>>>(cfg.depth);
    let (read_tx, read_rx) = channel::<Win<Result<R, E>>>(cfg.depth);
    let (ver_tx, ver_rx) = channel::<Win<Result<V, E>>>(cfg.depth);
    let (dec_tx, dec_rx) = channel::<Win<Result<O, E>>>(cfg.depth);

    // each stage passes a window's failure through untouched and runs its function only on a good window
    let read_stage = spawn_stage(
        Arc::clone(&meters.read),
        cfg.read_workers,
        in_rx,
        read_tx,
        win_bytes::<Result<R, E>>,
        move |w: Win<Result<D, E>>| {
            let next = w.v.map(&read);
            async move {
                let v = match next {
                    Ok(fut) => fut.await,
                    Err(e) => Err(e),
                };
                let bytes = v.as_ref().map_or(0, read_bytes);
                Ok::<_, Infallible>(Win {
                    slot: w.slot,
                    generation: w.generation,
                    seq: w.seq,
                    last: w.last,
                    bytes,
                    v,
                })
            }
        },
    );
    let verify_stage = spawn_stage(
        Arc::clone(&meters.verify),
        cfg.verify_workers,
        read_rx,
        ver_tx,
        win_bytes::<Result<V, E>>,
        move |w: Win<Result<R, E>>| {
            // SEAM-05 INV-IO-12: a window goes on only as verify's output; a failed verify is its final value
            let next = w.v.map(&verify);
            async move {
                let v = match next {
                    Ok(fut) => fut.await,
                    Err(e) => Err(e),
                };
                let bytes = v.as_ref().map_or(0, verified_bytes);
                Ok::<_, Infallible>(Win {
                    slot: w.slot,
                    generation: w.generation,
                    seq: w.seq,
                    last: w.last,
                    bytes,
                    v,
                })
            }
        },
    );
    let decode_stage = spawn_stage(
        Arc::clone(&meters.decode),
        cfg.decode_workers,
        ver_rx,
        dec_tx,
        win_bytes::<Result<O, E>>,
        move |w: Win<Result<V, E>>| {
            let next = w.v.map(&decode);
            async move {
                let v = match next {
                    Ok(fut) => fut.await,
                    Err(e) => Err(e),
                };
                let bytes = v.as_ref().map_or(0, decoded_bytes);
                Ok::<_, Infallible>(Win {
                    slot: w.slot,
                    generation: w.generation,
                    seq: w.seq,
                    last: w.last,
                    bytes,
                    v,
                })
            }
        },
    );
    let emitter = tokio::spawn(emit_loop(Arc::clone(&shared), dec_rx));
    ReadPath {
        shared,
        input,
        meters,
        tasks: vec![read_stage, verify_stage, decode_stage],
        emitter,
    }
}

/// The emitter: places each finished window in its stream's reorder ring and emits the stream's next windows in order.
async fn emit_loop<P, O, E>(
    shared: Arc<Shared<P, O, E>>,
    mut rx: mpsc::Receiver<Win<Result<O, E>>>,
) {
    let meter = Arc::clone(&shared.emit_meter);
    loop {
        let waited = Instant::now();
        meter.observe_depth(rx.len() as u64);
        let Some(w) = rx.recv().await else { return };
        meter.record_wait_in(waited.elapsed());
        let busy = Instant::now();
        let mut emitted_bytes = 0u64;
        let mut wake = None;
        let released = {
            let mut table = shared.lock();
            let readahead = shared.readahead;
            if let Some(slot) = table.slots.get_mut(w.slot as usize)
                && slot.in_use
                && slot.generation == w.generation
            {
                slot.inflight = slot.inflight.saturating_sub(1);
                if !(slot.ended || !slot.handle_live) {
                    let ring_at = |seq: u64| usize::try_from(seq % readahead as u64).unwrap_or(0);
                    if let Some(entry) = slot.ring.get_mut(ring_at(w.seq)) {
                        debug_assert!(entry.is_none(), "two windows in one reorder ring entry");
                        *entry = Some(Done {
                            seq: w.seq,
                            last: w.last,
                            bytes: w.bytes,
                            v: w.v,
                        });
                    }
                    // emit every window that is now next in order
                    loop {
                        let next = slot.next_emit;
                        let Some(entry) = slot.ring.get_mut(ring_at(next)) else {
                            break;
                        };
                        if !matches!(entry, Some(d) if d.seq == next) {
                            break;
                        }
                        let Some(d) = entry.take() else { break };
                        slot.next_emit = slot.next_emit.wrapping_add(1);
                        let failed = d.v.is_err();
                        let end = d.last || failed;
                        if d.v.is_ok() {
                            emitted_bytes = emitted_bytes.saturating_add(d.bytes);
                        }
                        // capacity is `readahead` and a stream never holds more than `readahead` credits, so the
                        // channel cannot be full; if it ever were, the stream fails rather than loses a window silently
                        let sent = slot
                            .tx
                            .try_send(Out {
                                generation: slot.generation,
                                v: d.v,
                                end,
                            })
                            .is_ok();
                        if end || !sent {
                            // R7: nothing after the end or a failure; windows still in the ring are discarded
                            slot.ended = true;
                            for entry in &mut slot.ring {
                                *entry = None;
                            }
                            if failed || !sent {
                                // wake any submitter waiting for a credit, so it sees the end and is refused
                                wake = Some(Arc::clone(&slot.credits));
                            }
                            break;
                        }
                    }
                }
            }
            settle(&mut table, w.slot)
        };
        if let Some(credits) = wake {
            credits.add_permits(shared.readahead);
        }
        // the pin is dropped outside the table lock
        drop(released);
        meter.record_batch(emitted_bytes, 1, busy.elapsed());
    }
}

impl<P, D, O, E> ReadPath<P, D, O, E>
where
    P: Send + 'static,
    D: Send + 'static,
    O: Send + 'static,
    E: Send + 'static,
{
    /// Opens a stream holding `pin` (the R3 read pin). Refused with [`ReadRefused::Backpressure`] when every slot is in
    /// use; nothing is allocated either way.
    ///
    /// # Errors
    /// [`ReadRefused::Backpressure`].
    pub fn open(&self, pin: P) -> Result<ReadStream<P, D, O, E>, ReadRefused> {
        let mut table = self.shared.lock();
        let Some(index) = table.free.pop() else {
            return Err(ReadRefused::Backpressure);
        };
        let readahead = self.shared.readahead;
        let Some(slot) = table.slots.get_mut(index as usize) else {
            return Err(ReadRefused::Backpressure);
        };
        let Some(mut rx) = slot.rx.take() else {
            // a free slot always holds its receiver; refuse rather than open a stream that cannot receive
            table.free.push(index);
            return Err(ReadRefused::Backpressure);
        };
        // whatever a previous stream on this slot left in the channel is discarded (isolation), and the credits are
        // reset to exactly `readahead`
        while rx.try_recv().is_ok() {}
        let available = slot.credits.available_permits();
        if available < readahead {
            slot.credits.add_permits(readahead - available);
        } else if available > readahead {
            slot.credits.forget_permits(available - readahead);
        }
        slot.in_use = true;
        slot.handle_live = true;
        slot.pin = Some(pin);
        slot.next_emit = 0;
        slot.inflight = 0;
        slot.ended = false;
        Ok(ReadStream {
            shared: Arc::clone(&self.shared),
            input: self.input.clone(),
            credits: Arc::clone(&slot.credits),
            rx: Some(rx),
            slot: index,
            generation: slot.generation,
            next_seq: 0,
            submitted_last: false,
            finished: false,
        })
    }

    /// Waits for every stage to end (after the path and all its streams are dropped). A stage that panicked re-raises.
    pub async fn join(self) {
        let ReadPath {
            shared: _,
            input,
            meters: _,
            tasks,
            emitter,
        } = self;
        drop(input);
        for t in tasks {
            if let Err(e) = t.await {
                std::panic::resume_unwind(e.into_panic());
            }
        }
        if let Err(e) = emitter.await {
            std::panic::resume_unwind(e.into_panic());
        }
    }
}

/// One open read stream: submit its planned windows in order, receive their verified, decoded bytes in that order.
/// Dropping it cancels the stream: windows in flight are discarded, and the pin is released once they have drained.
pub struct ReadStream<P, D, O, E> {
    shared: Arc<Shared<P, O, E>>,
    input: mpsc::Sender<Win<Result<D, E>>>,
    credits: Arc<Semaphore>,
    rx: Option<mpsc::Receiver<Out<O, E>>>,
    slot: u32,
    generation: u64,
    next_seq: u64,
    submitted_last: bool,
    finished: bool,
}

impl<P, D, O, E> std::fmt::Debug for ReadStream<P, D, O, E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadStream")
            .field("slot", &self.slot)
            .field("generation", &self.generation)
            .field("next_seq", &self.next_seq)
            .finish_non_exhaustive()
    }
}

impl<P, D, O, E> ReadStream<P, D, O, E> {
    /// Submits the stream's next window (`last` for its final one). Waits for a credit when `readahead` windows are
    /// outstanding.
    ///
    /// # Errors
    /// [`ReadRefused::AfterLast`], [`ReadRefused::Ended`] when the stream failed, [`ReadRefused::Closed`].
    pub async fn submit(&mut self, window: D, last: bool) -> Result<(), ReadRefused> {
        if self.submitted_last {
            return Err(ReadRefused::AfterLast);
        }
        let permit = self
            .credits
            .acquire()
            .await
            .map_err(|_| ReadRefused::Closed)?;
        permit.forget();
        // Cancellation safety: reserve the pipeline's capacity first (dropping the reservation commits nothing), then
        // count the window and assign its seq, then send through the reservation with no await in between. A submit
        // cancelled while it waits therefore never leaves a counted window that is never sent (which would keep the pin
        // forever) nor a seq hole the emitter would wait on.
        let room = self
            .input
            .reserve()
            .await
            .map_err(|_| ReadRefused::Closed)?;
        let seq = {
            let mut table = self.shared.lock();
            let Some(slot) = table.slots.get_mut(self.slot as usize) else {
                return Err(ReadRefused::Closed);
            };
            if slot.generation != self.generation || slot.ended {
                return Err(ReadRefused::Ended);
            }
            slot.inflight = slot.inflight.saturating_add(1);
            let seq = self.next_seq;
            self.next_seq = self.next_seq.saturating_add(1);
            seq
        };
        self.submitted_last = last;
        room.send(Win {
            slot: self.slot,
            generation: self.generation,
            seq,
            last,
            bytes: 0,
            v: Ok(window),
        });
        Ok(())
    }

    /// The stream's next window, in submission order: `Ok` bytes, or the failure that ends it. `None` after the last
    /// window or the failure.
    pub async fn recv(&mut self) -> Option<Result<O, E>> {
        if self.finished {
            return None;
        }
        let rx = self.rx.as_mut()?;
        loop {
            let out = rx.recv().await?;
            // the item's credit returns when the consumer has it (true backpressure to a slow client)
            self.credits.add_permits(1);
            if out.generation != self.generation {
                // isolation: never another stream's window
                continue;
            }
            if out.end {
                self.finished = true;
            }
            return Some(out.v);
        }
    }
}

impl<P, D, O, E> Drop for ReadStream<P, D, O, E> {
    fn drop(&mut self) {
        let released = {
            let mut table = self.shared.lock();
            if let Some(slot) = table.slots.get_mut(self.slot as usize)
                && slot.generation == self.generation
            {
                slot.handle_live = false;
                slot.rx = self.rx.take();
                for entry in &mut slot.ring {
                    *entry = None;
                }
            }
            settle(&mut table, self.slot)
        };
        drop(released);
    }
}

#[cfg(test)]
#[path = "read_tests.rs"]
mod tests;
