//! Engine health: whether every stage of a read or write path has a live worker (the X5-c follow-up; SEAM-05 INV-IO-39:
//! worker death is not completion, and a stage with no worker left is not a silent outage).
//!
//! A [`HealthBoard`] holds one entry per stage: its live worker count and whether its respawn cap was reached. Every
//! worker start and end updates it. The board publishes a [`Health`] on a `tokio::sync::watch` channel and notifies
//! watchers only when the value changes (event-driven, never polled; the rule SEAM-19 sets for readiness).
//!
//! - `Ready`: every stage has at least one live worker.
//! - `NotReady { stage, reason }`: the first stage in pipeline order with none. The reason is
//!   [`NotReadyReason::RespawnCapReached`] once that stage's supervisor has refused a replacement at its cap, else
//!   [`NotReadyReason::NoLiveWorker`] (a replacement may be on its way, or the path has shut down after its input
//!   closed). A capped stage gets no more replacements: once it has no live worker it reads `RespawnCapReached` until
//!   the engine is restarted. (With several workers, a replacement scheduled before the cap was reached may still
//!   start, and the stage then reads `Ready` while that worker lives.)
//!
//! nv-stx-storage's readiness bridge (`src/engines.rs`, D9 EXEC E2a) maps this board onto SEAM-19's `DataReady`
//! (`nv_stx_config::readiness`, §3.11): `NoLiveWorker` (or a source that is gone) is `EngineStageNoWorker`,
//! `RespawnCapReached` is `EngineStageCapped`. Since slice E2b storage hosts the GET engine (E5 the write path). A
//! write path's ack reader already watches this board (`write::AckReader`, M2), so a dead path is reported to its
//! caller rather than waited on.
//!
//! The board is allocated once, when the path starts; an update is a few atomics and one watch write, and allocates
//! nothing.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use tokio::sync::watch;

use nv_stx_telemetry::stage::Stage;

/// Why an engine is not ready.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotReadyReason {
    /// The stage has no live worker. Its supervisor may still replace one after a backoff.
    NoLiveWorker,
    /// The stage has no live worker and its supervisor reached its respawn cap: no more workers are replaced. Only a
    /// restart of the engine clears this.
    RespawnCapReached,
}

/// A read or write path's health.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Health {
    /// Every stage has a live worker.
    Ready,
    /// The first stage, in pipeline order, without a live worker.
    NotReady {
        stage: Stage,
        reason: NotReadyReason,
    },
}

#[derive(Debug)]
struct Entry {
    stage: Stage,
    live: AtomicU32,
    capped: AtomicBool,
    /// Worker panics contained in this stage (answered by a replacement or not).
    panics: AtomicU64,
}

/// The live-worker board of one path's stages (see the module docs). It also counts what was contained, so a
/// contained panic is never silent: [`panics`](Self::panics) per stage, and [`lost`](Self::lost) for the items the path
/// answered with its lost failure (a read stream ended, a write object answered).
#[derive(Debug)]
pub struct HealthBoard {
    entries: Box<[Entry]>,
    lost: AtomicU64,
    tx: watch::Sender<Health>,
}

impl HealthBoard {
    /// A board for `stages`, in pipeline order, each with no live worker yet.
    pub(crate) fn new(stages: &[Stage]) -> Arc<Self> {
        let entries: Box<[Entry]> = stages
            .iter()
            .map(|&stage| Entry {
                stage,
                live: AtomicU32::new(0),
                capped: AtomicBool::new(false),
                panics: AtomicU64::new(0),
            })
            .collect();
        let first = stages.first().copied().unwrap_or(Stage::Ingest);
        let (tx, _) = watch::channel(Health::NotReady {
            stage: first,
            reason: NotReadyReason::NoLiveWorker,
        });
        let board = Arc::new(Self {
            entries,
            lost: AtomicU64::new(0),
            tx,
        });
        board.recompute();
        board
    }

    /// A receiver of the board's value; `changed()` fires only when the value changes.
    pub fn subscribe(&self) -> watch::Receiver<Health> {
        self.tx.subscribe()
    }

    /// The board's current value.
    pub fn current(&self) -> Health {
        *self.tx.borrow()
    }

    /// Worker panics contained in `stage` since the path started (0 for a stage not on this board).
    pub fn panics(&self, stage: Stage) -> u64 {
        self.entries
            .iter()
            .filter(|e| e.stage == stage)
            .map(|e| e.panics.load(Ordering::SeqCst))
            .sum()
    }

    /// Items the path answered with its lost failure since it started: a read stream ended because one of its windows
    /// was lost, or a write object lost before it was answered.
    pub fn lost(&self) -> u64 {
        self.lost.load(Ordering::SeqCst)
    }

    pub(crate) fn count_panic(&self, index: usize) {
        if let Some(e) = self.entries.get(index) {
            e.panics.fetch_add(1, Ordering::SeqCst);
        }
    }

    pub(crate) fn count_lost(&self) {
        self.lost.fetch_add(1, Ordering::SeqCst);
    }

    fn compute(&self) -> Health {
        for e in self.entries.iter() {
            if e.live.load(Ordering::SeqCst) == 0 {
                let reason = if e.capped.load(Ordering::SeqCst) {
                    NotReadyReason::RespawnCapReached
                } else {
                    NotReadyReason::NoLiveWorker
                };
                return Health::NotReady {
                    stage: e.stage,
                    reason,
                };
            }
        }
        Health::Ready
    }

    /// Re-reads the counts under the watch's write lock, so concurrent updates are applied in lock order and the last
    /// one sees every count stored before it; watchers are notified only on a change. Never panics (it runs in a
    /// worker's drop, possibly while its thread unwinds).
    fn recompute(&self) {
        self.tx.send_if_modified(|current| {
            let now = self.compute();
            if *current == now {
                false
            } else {
                *current = now;
                true
            }
        });
    }

    pub(crate) fn set_capped(&self, index: usize) {
        if let Some(e) = self.entries.get(index) {
            e.capped.store(true, Ordering::SeqCst);
            self.recompute();
        }
    }
}

/// A stage's place on a board, given to its supervisor.
#[derive(Clone, Debug)]
pub(crate) struct BoardSlot {
    pub(crate) board: Arc<HealthBoard>,
    pub(crate) index: usize,
}

impl BoardSlot {
    pub(crate) fn stage(&self) -> Option<Stage> {
        self.board.entries.get(self.index).map(|e| e.stage)
    }
}

/// One live worker, counted from its creation (before it is spawned) until its task ends. It is owned by the worker's
/// task, so its `Drop` runs on every end, including a panic's unwind, whatever the supervisor is doing at the time.
#[derive(Debug)]
pub(crate) struct Live(Option<BoardSlot>);

impl Live {
    pub(crate) fn start(slot: Option<&BoardSlot>) -> Self {
        if let Some(s) = slot
            && let Some(e) = s.board.entries.get(s.index)
        {
            e.live.fetch_add(1, Ordering::SeqCst);
            s.board.recompute();
        }
        Self(slot.cloned())
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        if let Some(s) = &self.0
            && let Some(e) = s.board.entries.get(s.index)
        {
            e.live.fetch_sub(1, Ordering::SeqCst);
            s.board.recompute();
        }
    }
}
