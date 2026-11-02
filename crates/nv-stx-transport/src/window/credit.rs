//! The lb window-slot credit scheduler (WP-D0-16 plan §3.4; SEAM-09 §3.9, INV-TR-15). Pure: no I/O, no clock, no
//! memory of its own.
//!
//! It only **decides** which stream may take the next free window slot of the lb instance's pool. The slots, their
//! zeroing and their `owner_gen` belong to the kernel `HostPool` (WP-D0-13). Every slot this scheduler chooses is a
//! reservation that the caller backs with `HostPool::grant`. The pool's answer is the truth: its free count is advisory
//! and is passed in (`pool_free`), never copied. A refused pool grant is handed back with
//! [`CreditScheduler::grant_refused`]. The per-stream wire credit loop is [`super::GrantLedger`] /
//! [`super::SenderWindows`].
//!
//! Rules:
//! - A stream starts only when [`MIN_GRANTS`] slots can be granted now; otherwise it is refused before
//!   `100 Continue`. The lb renders that through an existing ADM code; this crate mints none.
//! - Per-stream target `clamp(pool_slots / active_streams, 2, 8)`.
//! - `Σ held ≤ pool_slots`, always. The control reserve is never used by a data stream (SEAM-21 INV-ADM-24).
//! - Grants are never revoked: a stream over a dropped target just gets no new grant.
//! - Contended grants go round robin **by namespace**, then by stream within the namespace. So the share is per
//!   namespace, whatever the stream counts.
//!
//! No call on the body path ([`CreditScheduler::next_grant`], [`CreditScheduler::release`],
//! [`CreditScheduler::grant_refused`]) allocates. Only admission and the final forget touch the maps' shape.

use std::collections::BTreeMap;
use std::ops::Bound::{Excluded, Included, Unbounded};

use nv_stx_types::id::NamespaceId;

/// Slots a stream must be granted at once to start.
pub const MIN_GRANTS: u32 = 2;
/// The most slots one stream is targeted to hold.
pub const MAX_TARGET: u32 = 8;

/// Which share a stream draws from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamClass {
    /// Object payload (PUT, UploadPart).
    Data,
    /// The control/`Meta` share: it may also use the reserved slots (SEAM-21 INV-ADM-24).
    Control,
}

/// The pool is too small for the minimum grant plus the control reserve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadConfig;

/// Why a stream was not admitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmitRefusal {
    /// Fewer than [`MIN_GRANTS`] slots are grantable now, by this scheduler's count or by the pool's. The lb answers
    /// `503 SlowDown` before `100 Continue`, never queues holding bytes.
    NoCapacity,
    /// The stream ID is already admitted.
    DuplicateStream,
}

/// Why a release or close was refused. A refused call changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreditRefusal {
    UnknownStream,
    /// A release or refusal for a stream that holds no slot.
    NothingHeld,
}

#[derive(Clone, Copy, Debug)]
struct StreamState {
    class: StreamClass,
    held: u32,
    wanting: bool,
    closing: bool,
}

#[derive(Clone, Copy, Debug)]
struct NsState {
    /// Streams of this namespace not yet closing.
    active: u32,
    /// The last stream of this namespace that was granted, for round robin inside the namespace.
    cursor: Option<u64>,
}

/// One lb instance's scheduler over its window-slot pool.
#[derive(Debug)]
pub struct CreditScheduler {
    pool_slots: u32,
    control_reserve: u32,
    held_total: u32,
    held_data: u32,
    active_streams: u32,
    /// Streams keyed by (namespace, stream) so a namespace's streams are contiguous.
    streams: BTreeMap<(NamespaceId, u64), StreamState>,
    /// stream → namespace.
    index: BTreeMap<u64, NamespaceId>,
    namespaces: BTreeMap<NamespaceId, NsState>,
    /// The last namespace granted, for round robin across namespaces.
    // SEAM-21 INV-ADM-30: interim equal-weight fair share across namespaces (deficit round robin with a quantum of one
    // slot), until nv-stx-admission's `FairQueue` (SEAM-21 §3.13) provides weights and `min_share_permille`.
    ns_cursor: Option<NamespaceId>,
}

impl CreditScheduler {
    /// A scheduler for a pool of `pool_slots` window slots, `control_reserve` of them reserved for control streams.
    ///
    /// # Errors
    /// [`BadConfig`] unless `pool_slots ≥ MIN_GRANTS + control_reserve`.
    pub fn new(pool_slots: u32, control_reserve: u32) -> Result<Self, BadConfig> {
        let floor = MIN_GRANTS.checked_add(control_reserve).ok_or(BadConfig)?;
        if pool_slots < floor {
            return Err(BadConfig);
        }
        Ok(Self {
            pool_slots,
            control_reserve,
            held_total: 0,
            held_data: 0,
            active_streams: 0,
            streams: BTreeMap::new(),
            index: BTreeMap::new(),
            namespaces: BTreeMap::new(),
            ns_cursor: None,
        })
    }

    /// The per-stream target: `clamp(pool_slots / active_streams, 2, 8)`.
    pub fn target(&self) -> u32 {
        let per = self
            .pool_slots
            .checked_div(self.active_streams)
            .unwrap_or(MAX_TARGET);
        per.clamp(MIN_GRANTS, MAX_TARGET)
    }

    /// Slots held (chosen and not yet released or refused).
    pub fn held_total(&self) -> u32 {
        self.held_total
    }

    /// Slots `stream_id` holds, `None` if unknown.
    pub fn held(&self, stream_id: u64) -> Option<u32> {
        let ns = self.index.get(&stream_id)?;
        self.streams.get(&(*ns, stream_id)).map(|s| s.held)
    }

    /// Streams known (including closing streams still holding slots).
    pub fn streams(&self) -> usize {
        self.index.len()
    }

    /// Whether `n` more slots of `class` may be held, by this count and the pool's.
    fn room(&self, class: StreamClass, n: u32, pool_free: u32) -> bool {
        let total_ok = self
            .held_total
            .checked_add(n)
            .is_some_and(|t| t <= self.pool_slots);
        // SEAM-21 INV-ADM-24: the control floor is never usable by a data stream.
        let class_ok = match class {
            StreamClass::Control => true,
            StreamClass::Data => self
                .held_data
                .checked_add(n)
                .is_some_and(|d| d <= self.pool_slots.saturating_sub(self.control_reserve)),
        };
        total_ok && class_ok && pool_free >= n
    }

    fn hold(&mut self, class: StreamClass, n: u32) {
        self.held_total = self.held_total.saturating_add(n);
        if class == StreamClass::Data {
            self.held_data = self.held_data.saturating_add(n);
        }
    }

    fn unhold(&mut self, class: StreamClass) {
        self.held_total = self.held_total.saturating_sub(1);
        if class == StreamClass::Data {
            self.held_data = self.held_data.saturating_sub(1);
        }
    }

    /// Admit a stream: [`MIN_GRANTS`] slots are chosen for it now and returned as its count. The caller backs each with
    /// a `HostPool` grant and hands back any the pool refuses ([`Self::grant_refused`]).
    ///
    /// # Errors
    /// [`AdmitRefusal`].
    pub fn admit(
        &mut self,
        stream_id: u64,
        namespace: NamespaceId,
        class: StreamClass,
        pool_free: u32,
    ) -> Result<u32, AdmitRefusal> {
        if self.index.contains_key(&stream_id) {
            return Err(AdmitRefusal::DuplicateStream);
        }
        if !self.room(class, MIN_GRANTS, pool_free) {
            return Err(AdmitRefusal::NoCapacity);
        }
        self.hold(class, MIN_GRANTS);
        self.streams.insert(
            (namespace, stream_id),
            StreamState {
                class,
                held: MIN_GRANTS,
                wanting: false,
                closing: false,
            },
        );
        self.index.insert(stream_id, namespace);
        let ns = self.namespaces.entry(namespace).or_insert(NsState {
            active: 0,
            cursor: None,
        });
        ns.active = ns.active.saturating_add(1);
        self.active_streams = self.active_streams.saturating_add(1);
        Ok(MIN_GRANTS)
    }

    /// The stream does (or no longer does) want more windows. A closing stream never wants.
    ///
    /// # Errors
    /// [`CreditRefusal::UnknownStream`].
    pub fn set_wanting(&mut self, stream_id: u64, wanting: bool) -> Result<(), CreditRefusal> {
        let s = self.state_mut(stream_id)?;
        s.wanting = wanting && !s.closing;
        Ok(())
    }

    fn state_mut(&mut self, stream_id: u64) -> Result<&mut StreamState, CreditRefusal> {
        let ns = *self
            .index
            .get(&stream_id)
            .ok_or(CreditRefusal::UnknownStream)?;
        self.streams
            .get_mut(&(ns, stream_id))
            .ok_or(CreditRefusal::UnknownStream)
    }

    fn eligible(&self, s: &StreamState, target: u32, pool_free: u32) -> bool {
        s.wanting && !s.closing && s.held < target && self.room(s.class, 1, pool_free)
    }

    /// The first eligible stream of `ns` after its cursor, wrapping.
    fn pick_in(&self, ns: NamespaceId, target: u32, pool_free: u32) -> Option<u64> {
        let cursor = self.namespaces.get(&ns).and_then(|n| n.cursor);
        let lo = (ns, 0u64);
        let hi = (ns, u64::MAX);
        // From after the cursor to the namespace's end, then from its start up to the cursor.
        let (after, before) = match cursor {
            Some(c) => (
                self.streams.range((Excluded((ns, c)), Included(hi))),
                self.streams
                    .range((Included(lo), Included((ns, c))))
                    .take(usize::MAX),
            ),
            None => (
                self.streams.range((Included(lo), Included(hi))),
                self.streams.range((Included(lo), Included(hi))).take(0),
            ),
        };
        after
            .chain(before)
            .find(|(_, s)| self.eligible(s, target, pool_free))
            .map(|((_, id), _)| *id)
    }

    /// Choose the stream that takes the next free slot, round robin by namespace then by stream, and hold the slot
    /// for it. `None` when no stream is eligible, or the pool (`pool_free`) or this count has no room. The caller
    /// backs the choice with a `HostPool` grant.
    pub fn next_grant(&mut self, pool_free: u32) -> Option<u64> {
        if pool_free == 0 || self.held_total >= self.pool_slots {
            return None;
        }
        let target = self.target();
        // From after the last namespace served to the end, then from the start up to it.
        let (after, before) = match self.ns_cursor {
            Some(c) => (
                self.namespaces.range((Excluded(c), Unbounded)),
                self.namespaces.range(..=c).take(usize::MAX),
            ),
            None => (
                self.namespaces.range::<NamespaceId, _>(..),
                self.namespaces.range::<NamespaceId, _>(..).take(0),
            ),
        };
        let (ns, stream_id) = after
            .chain(before)
            .find_map(|(ns, _)| self.pick_in(*ns, target, pool_free).map(|id| (*ns, id)))?;
        let class = self.streams.get(&(ns, stream_id))?.class;
        if let Some(s) = self.streams.get_mut(&(ns, stream_id)) {
            s.held = s.held.saturating_add(1);
        }
        self.hold(class, 1);
        self.ns_cursor = Some(ns);
        if let Some(n) = self.namespaces.get_mut(&ns) {
            n.cursor = Some(stream_id);
        }
        Some(stream_id)
    }

    /// One held slot of `stream_id` came back: the consumer released it, and the pool zeroes it.
    ///
    /// # Errors
    /// [`CreditRefusal`]; nothing changes.
    pub fn release(&mut self, stream_id: u64) -> Result<(), CreditRefusal> {
        self.give_back(stream_id)
    }

    /// A slot chosen for `stream_id` (by [`Self::admit`] or [`Self::next_grant`]) was refused by the pool. The pool's
    /// answer is the truth, so the reservation is undone.
    ///
    /// # Errors
    /// [`CreditRefusal`]; nothing changes.
    pub fn grant_refused(&mut self, stream_id: u64) -> Result<(), CreditRefusal> {
        self.give_back(stream_id)
    }

    fn give_back(&mut self, stream_id: u64) -> Result<(), CreditRefusal> {
        let ns = *self
            .index
            .get(&stream_id)
            .ok_or(CreditRefusal::UnknownStream)?;
        let s = self
            .streams
            .get_mut(&(ns, stream_id))
            .ok_or(CreditRefusal::UnknownStream)?;
        if s.held == 0 {
            return Err(CreditRefusal::NothingHeld);
        }
        s.held = s.held.saturating_sub(1);
        let (class, done) = (s.class, s.closing && s.held == 0);
        self.unhold(class);
        if done {
            self.forget(ns, stream_id);
        }
        Ok(())
    }

    /// The stream ended. Its held slots still come back through [`Self::release`]; it is forgotten once it holds
    /// none. Nothing is revoked.
    ///
    /// # Errors
    /// [`CreditRefusal::UnknownStream`].
    pub fn close(&mut self, stream_id: u64) -> Result<(), CreditRefusal> {
        let ns = *self
            .index
            .get(&stream_id)
            .ok_or(CreditRefusal::UnknownStream)?;
        let s = self
            .streams
            .get_mut(&(ns, stream_id))
            .ok_or(CreditRefusal::UnknownStream)?;
        if s.closing {
            return Ok(());
        }
        s.closing = true;
        s.wanting = false;
        let held = s.held;
        self.active_streams = self.active_streams.saturating_sub(1);
        if let Some(n) = self.namespaces.get_mut(&ns) {
            n.active = n.active.saturating_sub(1);
        }
        if held == 0 {
            self.forget(ns, stream_id);
        }
        Ok(())
    }

    fn forget(&mut self, ns: NamespaceId, stream_id: u64) {
        self.streams.remove(&(ns, stream_id));
        self.index.remove(&stream_id);
        let empty = self
            .streams
            .range((Included((ns, 0u64)), Included((ns, u64::MAX))))
            .next()
            .is_none();
        if empty {
            self.namespaces.remove(&ns);
            if self.ns_cursor == Some(ns) {
                // Keep round-robin position: the next namespace after this one is still "next".
                self.ns_cursor = self.namespaces.range(..ns).next_back().map(|(n, _)| *n);
            }
        } else if let Some(n) = self.namespaces.get_mut(&ns)
            && n.cursor == Some(stream_id)
        {
            n.cursor = self
                .streams
                .range((Included((ns, 0)), Excluded((ns, stream_id))))
                .next_back()
                .map(|((_, id), _)| *id);
        }
    }

    /// The invariants, recomputed from scratch (tests and debug checks).
    pub fn check_invariants(&self) -> Result<(), &'static str> {
        let (mut total, mut data, mut active) = (0u64, 0u64, 0u32);
        for s in self.streams.values() {
            total = total.saturating_add(u64::from(s.held));
            if s.class == StreamClass::Data {
                data = data.saturating_add(u64::from(s.held));
            }
            if !s.closing {
                active = active.saturating_add(1);
            }
        }
        if total != u64::from(self.held_total) || data != u64::from(self.held_data) {
            return Err("held counters drifted from the streams");
        }
        if self.held_total > self.pool_slots {
            return Err("more slots held than the pool has");
        }
        if self.held_data > self.pool_slots.saturating_sub(self.control_reserve) {
            return Err("a data stream used the control reserve");
        }
        if active != self.active_streams {
            return Err("active stream count drifted");
        }
        if self.index.len() != self.streams.len() {
            return Err("stream index drifted");
        }
        Ok(())
    }
}
