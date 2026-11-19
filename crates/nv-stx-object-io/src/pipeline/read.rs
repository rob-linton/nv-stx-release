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
//!   in-memory registry update, SEAM-05 `kernel::protection::pins`). It must not panic either: after a lost window it
//!   may run while its thread unwinds from a stage panic, where a second panic aborts the process. (The GET's pin,
//!   `InternalGenerationId`, has no `Drop`.)
//! - A window that never reaches the emitter is lost, never waited for (SEAM-05 INV-IO-39: worker death is not
//!   completion). Every window carries a [`Ticket`] from `submit` to the emitter. A ticket dropped anywhere else (a
//!   stage worker panicked and tokio dropped its task's future, or a stage ended with the window still queued) ends
//!   its stream with the path's `lost` failure as its last item and counts the window as drained, so the pin is still
//!   released. A panic therefore ends only the streams whose windows it held; the others go on on the remaining
//!   workers. If the emitter itself dies (it runs the pins' `Drop`), every open stream ends the same way.
//! - A dead worker or emitter is replaced after a backoff, up to `ReadConfig::respawn`'s cap, and
//!   [`ReadPath::health`] reports a stage with no live worker (`pipeline::health`). Once a stage has no worker left
//!   and no replacement is owed (past the cap), every window queued for it is lost as above and later submits are
//!   refused `Closed`.
//!
//! Memory bound: at most `max_streams × readahead` windows exist at once, each holding one pooled buffer.

use std::convert::Infallible;
use std::future::Future;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::{Mutex as AsyncMutex, Notify, Semaphore, mpsc, watch};
use tokio::task::JoinHandle;

use super::export::StageSource;
use super::health::{BoardSlot, Health, HealthBoard};
use super::stage::{Respawn, channel, spawn_supervised_stage, supervise};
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
    /// How each stage (and the emitter) replaces a worker that panicked (`stage::DEFAULT_RESPAWN` in service). A `max`
    /// above 0 needs tokio's time driver.
    pub respawn: Respawn,
}

/// Why a stream could not be opened or a window not submitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadRefused {
    /// Every stream slot is in use, or the free ones are reserved for [`ReadPath::open_waiting`] callers (the caller
    /// answers `TR_BACKPRESSURE` / `overloaded`); nothing was allocated.
    Backpressure,
    /// The stream's last window was already submitted.
    AfterLast,
    /// The stream failed; nothing more is read for it.
    Ended,
    /// The read path has stopped.
    Closed,
}

/// The read path's own lifecycle sites of a stream slot ([`StreamHolders`], diagnostics only). A caller names its own
/// acquire site with [`ReadPath::open_at`] and its holder sites with [`ReadStream::mark`].
pub mod sites {
    /// A stream opened with [`super::ReadPath::open`] (no caller site).
    pub const OPEN: &str = "read.open";
    /// The stream's handle was dropped: the slot is freed at once when nothing is in flight, else it drains.
    pub const STREAM_DROP: &str = "read.stream_drop";
    /// The emitter sent the stream's last window: the stream ended, its handle still holds the slot.
    pub const EMIT_END: &str = "read.emit_end";
    /// The emitter sent a failed window: the stream ended, its handle still holds the slot.
    pub const EMIT_FAILED: &str = "read.emit_failed";
    /// An emitted item did not fit the stream's channel: the stream ended.
    pub const EMIT_UNSENT: &str = "read.emit_unsent";
    /// The emitter redeemed the last in-flight window of a dropped stream and freed its slot.
    pub const DRAIN_EMIT: &str = "read.drain_emit";
    /// A window was lost before the emitter (a stage panicked or ended): its stream ended, or its slot was freed.
    pub const LOST_WINDOW: &str = "read.lost_window";
    /// The emitter died: every open stream ended, and slots with nothing in flight were freed.
    pub const EMITTER_DIED: &str = "read.emitter_died";
}

/// Where a stream slot stands, derived from the slot's bookkeeping when [`ReadPath::holders`] is asked (diagnostics
/// only; no decision reads it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamState {
    /// On the free list.
    Free,
    /// Open, its handle live, nothing in flight: the holder has submitted nothing yet, or received all it submitted.
    OpenIdle,
    /// Open, its handle live, windows in flight in the stages.
    Reading,
    /// Ended (last window, a failure or a lost window), its handle still live: the holder has not dropped it.
    EndedHeld,
    /// Its handle dropped, windows still in flight: freed when the last of them reaches the emitter or is lost.
    Draining,
}

impl StreamState {
    /// The state's name in a log line.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Free => "free",
            Self::OpenIdle => "open_idle",
            Self::Reading => "reading",
            Self::EndedHeld => "ended_held",
            Self::Draining => "draining",
        }
    }
}

/// A lifecycle site and the time since it happened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SiteAge {
    pub site: &'static str,
    pub age_ms: u64,
}

/// The longest-held stream slot: its state, its last site, how long its stream has been open and how long since that
/// site.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeldStream {
    pub state: StreamState,
    pub site: &'static str,
    pub held_ms: u64,
    pub site_age_ms: u64,
}

/// What holds the read path's stream slots now ([`ReadPath::holders`]): per-state counts, the windows in flight, the
/// last open and the last free of any slot, the oldest held slot and the held slots per (state, last site). Built in
/// one pass over the slots under the table lock, for a refusal's log line only.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StreamHolders {
    /// The path's stream slots (`max_streams`).
    pub streams: usize,
    pub free: usize,
    pub open_idle: usize,
    pub reading: usize,
    pub ended_held: usize,
    pub draining: usize,
    /// Windows in flight over every slot (submitted, not yet at the emitter or lost).
    pub inflight_windows: u64,
    /// Streams opened and slots freed since the path started.
    pub acquired_total: u64,
    pub released_total: u64,
    pub last_acquire: Option<SiteAge>,
    pub last_release: Option<SiteAge>,
    pub oldest: Option<HeldStream>,
    /// Held slots per (state, last site), in order of first appearance.
    pub by_site: Vec<(StreamState, &'static str, usize)>,
}

impl StreamHolders {
    /// Streams serving a GET now: open, handle live, not ended (idle or reading).
    pub fn serving(&self) -> usize {
        self.open_idle.saturating_add(self.reading)
    }

    /// [`Self::by_site`] as `state@site=n` entries joined by `,` (static names and counts only).
    pub fn by_site_text(&self) -> String {
        let mut out = String::new();
        for (state, site, n) in &self.by_site {
            if !out.is_empty() {
                out.push(',');
            }
            out.push_str(state.name());
            out.push('@');
            out.push_str(site);
            out.push('=');
            out.push_str(&n.to_string());
        }
        out
    }
}

fn ms_since(at: Instant, now: Instant) -> u64 {
    u64::try_from(now.saturating_duration_since(at).as_millis()).unwrap_or(u64::MAX)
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
    /// The meters as exporter sources (`pipeline::export`). A stage's `concurrency` is its most work at once: its
    /// workers plus `max_streams`, because a one-window GET runs the read stage's work, and counts it in these meters,
    /// on its own thread (nv-stx-object-io `get::ReadInPlace`; SEAM-18 owner's ruling of 8 November 2026), so
    /// utilisation stays at most 1.
    pub fn sources(&self, cfg: &ReadConfig) -> [StageSource; 4] {
        let workers = |n: usize| {
            NonZeroU32::new(
                u32::try_from(n.max(1).saturating_add(cfg.max_streams)).unwrap_or(u32::MAX),
            )
            .unwrap_or(NonZeroU32::MIN)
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

/// A window on its way through the stages. `T` is its [`Ticket`].
struct Win<X, T> {
    slot: u32,
    generation: u64,
    seq: u64,
    last: bool,
    /// Logical bytes of `v` when it is `Ok` (set by the stage that produced it), else 0.
    bytes: u64,
    v: X,
    ticket: T,
}

/// A window of a read path whose streams hold `P`, `O` and `E`.
type Flow<X, P, O, E> = Win<X, Ticket<P, O, E>>;

fn win_bytes<X, T>(w: &Win<X, T>) -> u64 {
    w.bytes
}

/// A window's claim on its stream's in-flight count, created by `submit` with the count's increment and disarmed by the
/// emitter with its decrement. Dropped while still armed, the window was lost on the way, and [`lose`] ends its stream.
///
/// Never dropped armed while its own thread holds the table lock (the lock is not reentrant): the emitter disarms it in
/// place in the locked section, and no ring entry or output item carries one. It may be dropped while its thread
/// unwinds (tokio drops a panicked task's future during the unwind), so nothing it runs may panic.
struct Ticket<P, O, E> {
    shared: Option<Arc<Shared<P, O, E>>>,
    slot: u32,
    generation: u64,
    /// The window's sequence number, for the log only.
    seq: u64,
    /// The last stage that took the window (`Read` while it is still queued for the read stage), for the log only.
    at: Stage,
}

impl<P, O, E> Ticket<P, O, E> {
    fn disarm(&mut self) {
        self.shared = None;
    }

    /// Records that `stage` has taken the window.
    fn taken_by(mut self, stage: Stage) -> Self {
        self.at = stage;
        self
    }
}

impl<P, O, E> Drop for Ticket<P, O, E> {
    fn drop(&mut self) {
        if let Some(shared) = self.shared.take() {
            lose(&shared, self.slot, self.generation, self.seq, self.at);
        }
    }
}

/// Window `seq` of stream (`index`, `generation`) was lost before the emitter: it is counted as drained, and a live
/// stream that has not ended yet ends with the path's `lost` failure. The pin is released, outside the lock, once
/// nothing of the stream is in flight. A stale ticket (another generation) changes nothing.
///
/// If an earlier window's own failure was still waiting in the stream's reorder ring, the stream ends with the lost
/// failure instead; that failure was already reported where it was found (for example the GET's integrity log).
fn lose<P, O, E>(shared: &Shared<P, O, E>, index: u32, generation: u64, seq: u64, at: Stage) {
    let (wake, released) = {
        let mut table = shared.lock();
        let Some(slot) = table.slots.get_mut(index as usize) else {
            return;
        };
        if !slot.in_use || slot.generation != generation {
            return;
        }
        slot.inflight = slot.inflight.saturating_sub(1);
        let wake = end_lost(slot, shared.lost, &shared.board, sites::LOST_WINDOW);
        (
            wake,
            settle(&mut table, &shared.freed, index, sites::LOST_WINDOW),
        )
    };
    if let Some(credits) = wake {
        credits.add_permits(shared.readahead);
        // a contained loss is never silent: counted on the board (by `end_lost`), and logged with the stage and the
        // stream
        tracing::error!(
            err.code = "ERR_PANIC_CONTAINED",
            err.kind = "internal",
            err.retry = "no",
            // a read changes nothing: the client sees the stream fail and may read again
            err.effect = "none",
            stage = ?at,
            slot = index,
            slot_generation = generation,
            seq,
            "io.read: a read window was lost (a stage worker panicked or its stage ended); its stream ends with an \
             error, never waits"
        );
    }
    drop(released);
}

/// Ends a live, not yet ended stream with the path's `lost` failure: nothing more is emitted for it (R7), the windows
/// waiting in its reorder ring are discarded, and its one terminal item is queued. The output channel holds
/// `readahead + 1` items and a stream's own items never exceed its `readahead` credits, so the terminal item always
/// fits. Returns the credits to wake, so a submitter waiting for one sees the end. A stream already ended (it failed,
/// or received its last window) or cancelled by its client gets nothing. The stream is counted on `board` before its
/// terminal item is queued, so a reader that sees the end also sees it counted.
fn end_lost<P, O, E>(
    slot: &mut Slot<P, O, E>,
    lost: fn() -> E,
    board: &HealthBoard,
    site: &'static str,
) -> Option<Arc<Semaphore>> {
    if slot.ended || !slot.handle_live {
        return None;
    }
    slot.ended = true;
    slot.mark(site, Instant::now());
    for entry in &mut slot.ring {
        *entry = None;
    }
    board.count_lost();
    let queued = slot
        .tx
        .try_send(Out {
            generation: slot.generation,
            v: Err(lost()),
            end: true,
        })
        .is_ok();
    if !queued {
        tracing::error!(
            err.code = "ERR_INTERNAL",
            err.kind = "internal",
            slot_generation = slot.generation,
            "io.read: a lost stream's terminal item did not fit its channel"
        );
    }
    Some(Arc::clone(&slot.credits))
}

/// Held by the emitter for as long as it runs; disarmed only when its input closes (the normal end). Dropped armed, the
/// emitter's task ended any other way: it panicked (it runs the pins' `Drop`, which is caller code) or the runtime is
/// shutting down. Then every open stream would wait for windows nobody emits, so each live stream that has not ended
/// ends with the path's `lost` failure, and the pins of streams with nothing in flight are released. Windows still queued
/// for the dead emitter are dropped with its receiver, and their tickets do the rest. Runs during an unwind, so nothing
/// here may panic.
struct EmitterGuard<P, O, E> {
    shared: Arc<Shared<P, O, E>>,
    armed: bool,
}

impl<P, O, E> Drop for EmitterGuard<P, O, E> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let shared = &self.shared;
        let panicked = std::thread::panicking();
        let slots = shared.lock().slots.len();
        let mut ended = 0u32;
        for i in 0..slots {
            let Ok(index) = u32::try_from(i) else { break };
            let (wake, released) = {
                let mut table = shared.lock();
                let wake = match table.slots.get_mut(i) {
                    Some(slot) if slot.in_use => {
                        end_lost(slot, shared.lost, &shared.board, sites::EMITTER_DIED)
                    }
                    _ => None,
                };
                (
                    wake,
                    settle(&mut table, &shared.freed, index, sites::EMITTER_DIED),
                )
            };
            if let Some(credits) = wake {
                credits.add_permits(shared.readahead);
                ended = ended.saturating_add(1);
                // tokio drops a panicked task's future during the unwind; a runtime shutdown drops it without one
                if panicked {
                    tracing::error!(
                        err.code = "ERR_PANIC_CONTAINED",
                        err.kind = "internal",
                        err.retry = "no",
                        err.effect = "none",
                        stage = ?Stage::Emit,
                        slot = index,
                        "io.read: the read path's emitter panicked; this open stream ends with an error"
                    );
                }
            }
            drop(released);
        }
        if panicked {
            tracing::error!(
                err.code = "ERR_PANIC_CONTAINED",
                err.kind = "internal",
                err.retry = "no",
                err.effect = "none",
                stage = ?Stage::Emit,
                streams_ended = ended,
                "io.read: the read path's emitter panicked; every open stream ends with an error"
            );
        }
    }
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
    /// Diagnostics only ([`StreamHolders`]; no decision reads them): the slot's last lifecycle site (open, a holder
    /// mark, its end, its handle's drop, its free) and when, and when its current stream was opened (`None` while free).
    /// Written only where the table lock is already held, at per-stream events, never per window.
    site: &'static str,
    site_at: Option<Instant>,
    opened_at: Option<Instant>,
}

impl<P, O, E> Slot<P, O, E> {
    fn mark(&mut self, site: &'static str, now: Instant) {
        self.site = site;
        self.site_at = Some(now);
    }

    fn state(&self) -> StreamState {
        match (self.in_use, self.handle_live, self.ended, self.inflight > 0) {
            (false, ..) => StreamState::Free,
            (true, false, ..) => StreamState::Draining,
            (true, true, true, _) => StreamState::EndedHeld,
            (true, true, false, true) => StreamState::Reading,
            (true, true, false, false) => StreamState::OpenIdle,
        }
    }
}

struct Table<P, O, E> {
    slots: Vec<Slot<P, O, E>>,
    free: Vec<u32>,
    /// Diagnostics only: the last open and the last free of any slot (site, when) and their running counts.
    last_acquire: Option<(&'static str, Instant)>,
    last_release: Option<(&'static str, Instant)>,
    acquired: u64,
    released: u64,
    /// [`ReadPath::open_waiting`] callers waiting for a draining slot to settle (at most the draining slots when each
    /// joined), and the free slots set aside for them: a slot freed while `waiters > reserved` is reserved for a waiter
    /// and is not offered to a new open. `reserved <= waiters` always (a waiter that leaves gives its reservation back).
    waiters: usize,
    reserved: usize,
}

impl<P, O, E> Table<P, O, E> {
    /// Free slots a new open may take: the free list less the slots reserved for waiters.
    fn available(&self) -> usize {
        self.free.len().saturating_sub(self.reserved)
    }

    /// Slots whose handle was dropped while windows were still in flight ([`StreamState::Draining`]): each is freed,
    /// without any holder's action, once its in-flight windows reach the emitter or are lost.
    fn draining(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| s.in_use && !s.handle_live)
            .count()
    }
}

struct Shared<P, O, E> {
    table: Mutex<Table<P, O, E>>,
    /// Signalled once per slot reserved for a waiter ([`settle`]), after the table lock is released.
    freed: Notify,
    readahead: usize,
    emit_meter: Arc<StageMeter>,
    /// The failure a stream ends with when one of its windows was lost (`start_read_path`'s `lost`).
    lost: fn() -> E,
    /// The path's health board, which counts the streams ended by a loss.
    board: Arc<HealthBoard>,
}

impl<P, O, E> Shared<P, O, E> {
    fn lock(&self) -> MutexGuard<'_, Table<P, O, E>> {
        // the table's updates are short and never interrupted by a panic mid-way; a release must never be skipped
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What [`settle`] released: the pin to drop and, when the freed slot was reserved for a waiter, the waiter to wake.
/// The caller drops it after releasing the table lock, so the pin's `Drop` and the wake both run outside the lock (the
/// wake takes only `Notify`'s own lock, never while the table lock is held: no new lock order).
struct Released<'n, P> {
    pin: Option<P>,
    wake: Option<&'n Notify>,
}

impl<P> Drop for Released<'_, P> {
    fn drop(&mut self) {
        // FIFO: `notify_one` wakes the longest-waiting registered waiter; a notified waiter dropped before it ran passes
        // the wake on (tokio's `Notified` drop). Never panics, so safe in an unwind (`EmitterGuard`, `Ticket`)
        if let Some(freed) = self.wake.take() {
            freed.notify_one();
        }
    }
}

/// Frees the slot when its handle is gone and nothing is in flight, and returns the pin when it may be dropped (the
/// stream ended or was cancelled, and nothing is in flight). The caller drops the result after releasing the lock. A
/// free is recorded at `site` (diagnostics only). A slot freed while a waiter has no reservation yet is reserved for
/// one, and the result wakes it.
fn settle<'n, P, O, E>(
    table: &mut Table<P, O, E>,
    freed: &'n Notify,
    index: u32,
    site: &'static str,
) -> Released<'n, P> {
    let mut out = Released {
        pin: None,
        wake: None,
    };
    let Some(slot) = table.slots.get_mut(index as usize) else {
        return out;
    };
    if slot.inflight > 0 || !(slot.ended || !slot.handle_live) {
        return out;
    }
    out.pin = slot.pin.take();
    if !slot.handle_live && slot.in_use {
        // the next stream on this slot gets a fresh generation: anything of this one is discarded by generation
        slot.in_use = false;
        slot.generation = slot.generation.wrapping_add(1);
        for entry in &mut slot.ring {
            *entry = None;
        }
        let now = Instant::now();
        slot.mark(site, now);
        slot.opened_at = None;
        table.free.push(index);
        table.last_release = Some((site, now));
        table.released = table.released.saturating_add(1);
        if table.waiters > table.reserved {
            table.reserved = table.reserved.saturating_add(1);
            out.wake = Some(freed);
        }
    }
    out
}

/// One [`ReadPath::open_waiting`] caller's place among the table's waiters. Counted only while it waits; dropped while
/// counted (its GET was cancelled, or it gave up), it leaves the count under the table lock and gives back a
/// reservation the count no longer covers, so no slot stays set aside for nobody.
struct Waiter<'s, P, O, E> {
    shared: &'s Shared<P, O, E>,
    counted: bool,
}

impl<P, O, E> Waiter<'_, P, O, E> {
    /// One look at the table, under its lock: `Some(true)` when this caller may take a free slot now (its
    /// reservation, or an unreserved one; it has left the waiters), `Some(false)` when it is refused now (nothing
    /// drains, or as many already wait as slots drain), `None` when it waits on (joining the waiters if it was not one).
    fn take(&mut self, table: &mut Table<P, O, E>) -> Option<bool> {
        if self.counted && table.reserved > 0 {
            table.reserved -= 1;
            self.leave(table);
            return Some(true);
        }
        if table.available() > 0 {
            self.leave(table);
            return Some(true);
        }
        let draining = table.draining();
        if self.counted {
            if draining == 0 {
                self.leave(table);
                return Some(false);
            }
            return None;
        }
        if draining == 0 || table.waiters >= draining {
            return Some(false);
        }
        table.waiters = table.waiters.saturating_add(1);
        self.counted = true;
        None
    }

    fn leave(&mut self, table: &mut Table<P, O, E>) {
        if self.counted {
            self.counted = false;
            table.waiters = table.waiters.saturating_sub(1);
            table.reserved = table.reserved.min(table.waiters);
        }
    }
}

impl<P, O, E> Drop for Waiter<'_, P, O, E> {
    fn drop(&mut self) {
        if self.counted {
            let shared = self.shared;
            let mut table = shared.lock();
            self.leave(&mut table);
        }
    }
}

/// A running read path. Open streams with [`open`](Self::open).
pub struct ReadPath<P, D, O, E> {
    shared: Arc<Shared<P, O, E>>,
    input: mpsc::Sender<Flow<Result<D, E>, P, O, E>>,
    pub meters: ReadMeters,
    tasks: Vec<JoinHandle<Result<(), Infallible>>>,
    emitter: JoinHandle<Result<(), Infallible>>,
    health: Arc<HealthBoard>,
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
/// meters. `lost` is the failure a stream ends with when one of its windows is lost before the emitter (a stage worker
/// panicked, a stage has no worker left, or the emitter died): an internal failure, never a short success.
#[allow(clippy::too_many_arguments)]
pub fn start_read_path<P, D, R, V, O, E, Rf, RFut, Vf, VFut, Df, DFut>(
    cfg: ReadConfig,
    read_bytes: fn(&R) -> u64,
    verified_bytes: fn(&V) -> u64,
    decoded_bytes: fn(&O) -> u64,
    read: Rf,
    verify: Vf,
    decode: Df,
    lost: fn() -> E,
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
    cfg.respawn.require_timer();
    let health = HealthBoard::new(&[Stage::Read, Stage::Verify, Stage::Decode, Stage::Emit]);
    let slot = |index| {
        Some(BoardSlot {
            board: Arc::clone(&health),
            index,
        })
    };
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
        // `readahead` items plus room for one terminal item of a lost stream (`end_lost`)
        let (tx, rx) = mpsc::channel(readahead.saturating_add(1));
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
            site: "",
            site_at: None,
            opened_at: None,
        });
    }
    let shared = Arc::new(Shared {
        table: Mutex::new(Table {
            slots,
            free,
            last_acquire: None,
            last_release: None,
            acquired: 0,
            released: 0,
            waiters: 0,
            reserved: 0,
        }),
        freed: Notify::new(),
        readahead,
        emit_meter: Arc::clone(&meters.emit),
        lost,
        board: Arc::clone(&health),
    });

    let (input, in_rx) = channel::<Flow<Result<D, E>, P, O, E>>(cfg.depth);
    let (read_tx, read_rx) = channel::<Flow<Result<R, E>, P, O, E>>(cfg.depth);
    let (ver_tx, ver_rx) = channel::<Flow<Result<V, E>, P, O, E>>(cfg.depth);
    let (dec_tx, dec_rx) = channel::<Flow<Result<O, E>, P, O, E>>(cfg.depth);

    // Each stage passes a window's failure through untouched and runs its function only on a good window. The window's
    // ticket moves into the stage's future with it, so if the function panics (tokio then drops the future) the ticket
    // is dropped armed and the stream ends instead of waiting. The worker is then replaced per `cfg.respawn`.
    let read_shared = Arc::clone(&shared);
    let read_stage = spawn_supervised_stage(
        Arc::clone(&meters.read),
        cfg.read_workers,
        in_rx,
        read_tx,
        win_bytes::<Result<R, E>, Ticket<P, O, E>>,
        move |w: Flow<Result<D, E>, P, O, E>| {
            let Win {
                slot,
                generation,
                seq,
                last,
                v,
                ticket,
                ..
            } = w;
            let ticket = ticket.taken_by(Stage::Read);
            // a window of a stream that has already ended (an earlier window failed) or whose handle is gone is never
            // read: `read` would take a buffer and do the store read only for the emitter to discard it (R7), so under
            // pool pressure one refusal caused the next and a client that disconnected still cost its read-ahead. The
            // window still goes on, so the emitter redeems its ticket; the failure it carries is discarded there
            let dead = read_shared.lock().slots.get(slot as usize).is_none_or(|s| {
                !s.in_use || s.generation != generation || s.ended || !s.handle_live
            });
            let v = match v {
                Ok(_) if dead => Err((read_shared.lost)()),
                v => v,
            };
            let next = v.map(&read);
            async move {
                let v = match next {
                    Ok(fut) => fut.await,
                    Err(e) => Err(e),
                };
                let bytes = v.as_ref().map_or(0, read_bytes);
                Ok::<_, Infallible>(Some(Win {
                    slot,
                    generation,
                    seq,
                    last,
                    bytes,
                    v,
                    ticket,
                }))
            }
        },
        cfg.respawn,
        slot(0),
    );
    let verify_stage = spawn_supervised_stage(
        Arc::clone(&meters.verify),
        cfg.verify_workers,
        read_rx,
        ver_tx,
        win_bytes::<Result<V, E>, Ticket<P, O, E>>,
        move |w: Flow<Result<R, E>, P, O, E>| {
            let Win {
                slot,
                generation,
                seq,
                last,
                v,
                ticket,
                ..
            } = w;
            let ticket = ticket.taken_by(Stage::Verify);
            // SEAM-05 INV-IO-12: a window goes on only as verify's output; a failed verify is its final value
            let next = v.map(&verify);
            async move {
                let v = match next {
                    Ok(fut) => fut.await,
                    Err(e) => Err(e),
                };
                let bytes = v.as_ref().map_or(0, verified_bytes);
                Ok::<_, Infallible>(Some(Win {
                    slot,
                    generation,
                    seq,
                    last,
                    bytes,
                    v,
                    ticket,
                }))
            }
        },
        cfg.respawn,
        slot(1),
    );
    let decode_stage = spawn_supervised_stage(
        Arc::clone(&meters.decode),
        cfg.decode_workers,
        ver_rx,
        dec_tx,
        win_bytes::<Result<O, E>, Ticket<P, O, E>>,
        move |w: Flow<Result<V, E>, P, O, E>| {
            let Win {
                slot,
                generation,
                seq,
                last,
                v,
                ticket,
                ..
            } = w;
            let ticket = ticket.taken_by(Stage::Decode);
            let next = v.map(&decode);
            async move {
                let v = match next {
                    Ok(fut) => fut.await,
                    Err(e) => Err(e),
                };
                let bytes = v.as_ref().map_or(0, decoded_bytes);
                Ok::<_, Infallible>(Some(Win {
                    slot,
                    generation,
                    seq,
                    last,
                    bytes,
                    v,
                    ticket,
                }))
            }
        },
        cfg.respawn,
        slot(2),
    );
    // The emitter is a one-worker supervised stage: if it dies, its guard ends every open stream, and the replacement
    // (per `cfg.respawn`) takes the same input and serves the streams opened after. A window of an ended stream that
    // reaches it is only counted down, so the pin is still released.
    let dec_rx = Arc::new(AsyncMutex::new(dec_rx));
    let emit_shared = Arc::clone(&shared);
    let emit_input = Arc::clone(&dec_rx);
    let emitter = supervise(1, cfg.respawn, slot(3), emit_input, move || {
        emit_loop(Arc::clone(&emit_shared), Arc::clone(&dec_rx))
    });
    ReadPath {
        shared,
        input,
        meters,
        tasks: vec![read_stage, verify_stage, decode_stage],
        emitter,
        health,
    }
}

/// The emitter's input, shared with its supervisor (which drains it once the emitter stage has ended).
type EmitInput<P, O, E> = Arc<AsyncMutex<mpsc::Receiver<Flow<Result<O, E>, P, O, E>>>>;

/// The emitter: places each finished window in its stream's reorder ring and emits the stream's next windows in order.
/// It holds the input for its whole life (it is the emitter stage's only worker).
async fn emit_loop<P, O, E>(
    shared: Arc<Shared<P, O, E>>,
    rx: EmitInput<P, O, E>,
) -> Result<(), Infallible> {
    let meter = Arc::clone(&shared.emit_meter);
    let mut guard = EmitterGuard {
        shared: Arc::clone(&shared),
        armed: true,
    };
    let mut rx = rx.lock_owned().await;
    loop {
        let waited = Instant::now();
        meter.observe_depth(rx.len() as u64);
        // `w` is declared before the table guard below, so on an unwind the lock is released before an armed ticket in
        // it is dropped
        let Some(mut w) = rx.recv().await else {
            guard.armed = false;
            return Ok(());
        };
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
                // the window arrived: its ticket is redeemed with the decrement it stands for
                w.ticket.disarm();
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
                        // capacity is `readahead + 1` and a stream never holds more than `readahead` credits, so the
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
                            let site = match (sent, failed) {
                                (false, _) => sites::EMIT_UNSENT,
                                (true, true) => sites::EMIT_FAILED,
                                (true, false) => sites::EMIT_END,
                            };
                            slot.mark(site, Instant::now());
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
            settle(&mut table, &shared.freed, w.slot, sites::DRAIN_EMIT)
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
    /// Opens a stream holding `pin` (the R3 read pin). Refused with [`ReadRefused::Backpressure`] at once when every slot
    /// is in use or the free ones are reserved for waiters ([`Self::open_waiting`]); nothing is allocated either way.
    ///
    /// # Errors
    /// [`ReadRefused::Backpressure`].
    pub fn open(&self, pin: P) -> Result<ReadStream<P, D, O, E>, ReadRefused> {
        self.open_at(pin, sites::OPEN)
    }

    /// [`Self::open`], recording `site` as the stream's acquire site ([`StreamHolders`], diagnostics only).
    ///
    /// # Errors
    /// [`ReadRefused::Backpressure`].
    pub fn open_at(
        &self,
        pin: P,
        site: &'static str,
    ) -> Result<ReadStream<P, D, O, E>, ReadRefused> {
        let table = self.shared.lock();
        if table.available() == 0 {
            return Err(ReadRefused::Backpressure);
        }
        self.take_free_unlocking(table, pin, site)
    }

    /// [`Self::open_at`] that, when every slot is taken but at least one is draining (its handle dropped, a store read
    /// of it still running: s629p), waits up to `bound` for a slot to settle instead of refusing at once. Refused
    /// [`ReadRefused::Backpressure`] as `open_at` is, at once, when no slot is draining or as many callers already wait
    /// as slots drain, and after `bound` when no slot came free for this caller by then.
    ///
    /// - The wait is async: a slot freed while callers wait is reserved for one of them (it is not offered to a new
    ///   open) and wakes the longest-waiting one through a [`Notify`] signalled after the table lock is released. Waiters
    ///   are therefore served in FIFO order ahead of new opens, which keeps a slot that drained for a waiter from being
    ///   taken by a newcomer and the waiter then refused; a newcomer that finds no unreserved slot queues behind them.
    /// - Waiters are bounded by the draining slots: a caller joins only while fewer callers wait than slots drain.
    /// - Cancellation-safe: a caller dropped while it waits leaves the count and gives back a reservation it held (the
    ///   slot is then offered to any open), and a wake it received is passed on to the next waiter by tokio. No slot is
    ///   taken until the stream is returned.
    /// - Needs tokio's time driver only when it waits; the open with a free slot takes no timer and no `Notify`.
    ///
    /// # Errors
    /// [`ReadRefused::Backpressure`].
    pub async fn open_waiting(
        &self,
        pin: P,
        site: &'static str,
        bound: Duration,
    ) -> Result<ReadStream<P, D, O, E>, ReadRefused> {
        {
            let table = self.shared.lock();
            // today's open: a free slot no waiter holds is taken at once, with no timer and no `Notify`
            if table.available() > 0 {
                return self.take_free_unlocking(table, pin, site);
            }
            // the true reserve-exhausted case: nothing drains (every slot serves or is held), or as many callers
            // already wait as slots drain; refused at once, as `open_at`
            if bound.is_zero() || table.waiters >= table.draining() {
                return Err(ReadRefused::Backpressure);
            }
        }
        let deadline = tokio::time::Instant::now() + bound;
        let mut waiter = Waiter {
            shared: &self.shared,
            counted: false,
        };
        loop {
            // registered before the table is read: a slot reserved for this waiter after the read below wakes it
            let notified = self.shared.freed.notified();
            let mut notified = std::pin::pin!(notified);
            notified.as_mut().enable();
            {
                let mut table = self.shared.lock();
                if let Some(taken) = waiter.take(&mut table) {
                    if taken {
                        return self.take_free_unlocking(table, pin, site);
                    }
                    // no slot for this caller and none will come: as many wait as drain, or nothing drains
                    return Err(ReadRefused::Backpressure);
                }
            }
            if tokio::time::timeout_at(deadline, notified.as_mut())
                .await
                .is_err()
            {
                // the bound expired: a slot reserved for this waiter as the timer fired is still taken, else refused
                let mut table = self.shared.lock();
                return match waiter.take(&mut table) {
                    Some(true) => self.take_free_unlocking(table, pin, site),
                    _ => {
                        // left here, under this lock, so the waiter's drop has nothing to do
                        waiter.leave(&mut table);
                        Err(ReadRefused::Backpressure)
                    }
                };
            }
            // woken: look again (the reserved slot may have gone to an earlier waiter that woke on its own)
        }
    }

    /// [`Self::take_free`], then releases the table lock; a pin refused back is dropped after it.
    fn take_free_unlocking(
        &self,
        mut table: MutexGuard<'_, Table<P, O, E>>,
        pin: P,
        site: &'static str,
    ) -> Result<ReadStream<P, D, O, E>, ReadRefused> {
        let opened = self.take_free(&mut table, pin, site);
        drop(table);
        opened.map_err(|(refused, pin)| {
            drop(pin);
            refused
        })
    }

    /// Takes a free slot for a new stream holding `pin`; the caller has checked that one may be taken (an unreserved
    /// slot, or the reservation it gave up). Refused, with the pin given back, only when the free list is empty or a
    /// free slot lacks its receiver (never expected).
    fn take_free(
        &self,
        table: &mut Table<P, O, E>,
        pin: P,
        site: &'static str,
    ) -> Result<ReadStream<P, D, O, E>, (ReadRefused, P)> {
        let Some(index) = table.free.pop() else {
            return Err((ReadRefused::Backpressure, pin));
        };
        let readahead = self.shared.readahead;
        let Some(slot) = table.slots.get_mut(index as usize) else {
            return Err((ReadRefused::Backpressure, pin));
        };
        let Some(mut rx) = slot.rx.take() else {
            // a free slot always holds its receiver; refuse rather than open a stream that cannot receive
            table.free.push(index);
            return Err((ReadRefused::Backpressure, pin));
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
        let now = Instant::now();
        slot.mark(site, now);
        slot.opened_at = Some(now);
        let stream = ReadStream {
            shared: Arc::clone(&self.shared),
            input: self.input.clone(),
            credits: Arc::clone(&slot.credits),
            rx: Some(rx),
            slot: index,
            generation: slot.generation,
            next_seq: 0,
            submitted_last: false,
            finished: false,
        };
        table.last_acquire = Some((site, now));
        table.acquired = table.acquired.saturating_add(1);
        Ok(stream)
    }

    /// Stream slots free now (of `max_streams`): advisory, for a host's diagnostics only; [`Self::open`]'s result is
    /// the truth.
    pub fn free_streams(&self) -> usize {
        self.shared.lock().free.len()
    }

    /// What holds the stream slots now ([`StreamHolders`]): one pass over the slots under the table lock. Diagnostics
    /// only, for a refusal's log line; no decision reads it.
    pub fn holders(&self) -> StreamHolders {
        let table = self.shared.lock();
        let now = Instant::now();
        let mut h = StreamHolders {
            streams: table.slots.len(),
            acquired_total: table.acquired,
            released_total: table.released,
            last_acquire: table.last_acquire.map(|(site, at)| SiteAge {
                site,
                age_ms: ms_since(at, now),
            }),
            last_release: table.last_release.map(|(site, at)| SiteAge {
                site,
                age_ms: ms_since(at, now),
            }),
            ..StreamHolders::default()
        };
        let mut oldest: Option<(Instant, HeldStream)> = None;
        for slot in &table.slots {
            let state = slot.state();
            let count = match state {
                StreamState::Free => &mut h.free,
                StreamState::OpenIdle => &mut h.open_idle,
                StreamState::Reading => &mut h.reading,
                StreamState::EndedHeld => &mut h.ended_held,
                StreamState::Draining => &mut h.draining,
            };
            *count = count.saturating_add(1);
            if state == StreamState::Free {
                continue;
            }
            h.inflight_windows = h.inflight_windows.saturating_add(slot.inflight);
            match h
                .by_site
                .iter_mut()
                .find(|(s, site, _)| *s == state && *site == slot.site)
            {
                Some((_, _, n)) => *n = n.saturating_add(1),
                None => h.by_site.push((state, slot.site, 1)),
            }
            let opened = slot.opened_at.unwrap_or(now);
            if oldest.as_ref().is_none_or(|(at, _)| opened < *at) {
                oldest = Some((
                    opened,
                    HeldStream {
                        state,
                        site: slot.site,
                        held_ms: ms_since(opened, now),
                        site_age_ms: slot.site_at.map_or(0, |at| ms_since(at, now)),
                    },
                ));
            }
        }
        h.oldest = oldest.map(|(_, held)| held);
        h
    }

    /// The path's [`Health`]: `Ready` while the read, verify, decode and emit stages each have a live worker. The
    /// receiver's `changed()` fires only when the value changes.
    pub fn health(&self) -> watch::Receiver<Health> {
        self.health.subscribe()
    }

    /// The path's health board: its current value and what it contained (worker panics per stage, streams lost).
    pub fn board(&self) -> &HealthBoard {
        &self.health
    }

    /// Waits for every stage to end (after the path and all its streams are dropped). A stage re-raises a worker panic
    /// that no replacement answered (past the respawn cap, or while the stage was ending). The streams never wait for
    /// this: a window a panicking worker held has already ended its stream (`Ticket`).
    pub async fn join(self) {
        let ReadPath {
            shared: _,
            input,
            meters: _,
            tasks,
            emitter,
            health: _,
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
    input: mpsc::Sender<Flow<Result<D, E>, P, O, E>>,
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
    /// Records `site` as where this stream's holder now is ([`StreamHolders`], diagnostics only): one table lock, for a
    /// holder's per-stream phase changes, never per window.
    pub fn mark(&self, site: &'static str) {
        let mut table = self.shared.lock();
        if let Some(slot) = table.slots.get_mut(self.slot as usize)
            && slot.in_use
            && slot.generation == self.generation
        {
            slot.mark(site, Instant::now());
        }
    }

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
        // Cancellation safety: reserve the pipeline's capacity first (dropping the reservation commits nothing), then
        // count the window and assign its seq, then send through the reservation with no await in between. A submit
        // cancelled while it waits therefore never leaves a counted window that is never sent (which would keep the pin
        // forever) nor a seq hole the emitter would wait on. The credit is spent (forgotten) only together with that
        // send: a submit cancelled or refused before it drops the permit, which returns the credit.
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
        // the window's credit returns when its consumer receives it (`recv`), not when this permit drops
        permit.forget();
        room.send(Win {
            slot: self.slot,
            generation: self.generation,
            seq,
            last,
            bytes: 0,
            v: Ok(window),
            // SEAM-05 INV-IO-39: the window counted above is either redeemed by the emitter or, lost on the way, ends
            // the stream; worker death is never completion and never a wait
            ticket: Ticket {
                shared: Some(Arc::clone(&self.shared)),
                slot: self.slot,
                generation: self.generation,
                seq,
                at: Stage::Read,
            },
        });
        Ok(())
    }

    /// The stream's next window, in submission order: `Ok` bytes, or the failure that ends it (the path's `lost`
    /// failure when one of its windows was lost: a stage worker panicked, a stage has no worker left, or the emitter
    /// died). `None` after the last window or the failure.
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

    /// [`recv`](Self::recv) without waiting: the stream's next window if it has already arrived, else `None` (also
    /// after the last window or the failure). The same credit and isolation rules as `recv`.
    pub fn try_recv(&mut self) -> Option<Result<O, E>> {
        if self.finished {
            return None;
        }
        let rx = self.rx.as_mut()?;
        loop {
            let out = rx.try_recv().ok()?;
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
                slot.mark(sites::STREAM_DROP, Instant::now());
                // #1393 review M1: the windows already queued for this stream hold their leases (a relay slot the lb
                // will grant again among them): they are dropped now, as `open` drains a reused slot's channel, not
                // parked until the read-path slot is reused. A window that arrives later is discarded by the emitter
                // (`handle_live` is false), so nothing is parked after this
                if let Some(mut rx) = self.rx.take() {
                    while rx.try_recv().is_ok() {}
                    slot.rx = Some(rx);
                }
                for entry in &mut slot.ring {
                    *entry = None;
                }
            }
            settle(
                &mut table,
                &self.shared.freed,
                self.slot,
                sites::STREAM_DROP,
            )
        };
        drop(released);
    }
}

#[cfg(test)]
#[path = "read_tests.rs"]
mod tests;
