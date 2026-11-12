//! CP-006's export spool (S4.22 S3; SEAM-18 §3.29, owner rulings Q2/Q3): the encoded OTLP batches waiting for their
//! sink while it is down or backing off.
//!
//! - **Bound.** At most [`SPOOL_CAP_BYTES`] (64 MiB) per node, over every sink together (SEAM-19 budget row Q10: the
//!   spool cap of `nv-stx-provider@cp-006`). A batch queued for several sinks counts once per sink, so the counted
//!   bytes are never below the memory held.
//! - **Drop.** When a new batch does not fit, the oldest batches of the whole spool are dropped first, each counted on
//!   its sink ([`Spool::push`] returns them), until it fits; a batch larger than the whole spool is dropped itself.
//!   Loss is visible, never silent (SEAM-18 INV-TEL-36).
//! - **Planes.** Only the metrics plane (P3) enters. Audit (P2) never does: it is exported only from R1 under an
//!   `AuditSinkGrant` with a durable ack (S4), and this spool never holds, trims or acknowledges it (SEAM-18
//!   INV-TEL-01, INV-TEL-06). Logs and traces are not exported in DEV-3 (ruling Q3), so they are refused too.
//! - **Memory only** in this slice: a provider restart forgets the backlog. The series are cumulative, so the next
//!   snapshot still carries every count; only the points in between are lost.

use std::collections::VecDeque;
use std::sync::Arc;

use nv_stx_telemetry::export::sink::Plane;

/// The spool's byte bound per node (SEAM-19 Q10: `nv-stx-provider@cp-006` spool cap 64 MiB).
pub const SPOOL_CAP_BYTES: u64 = 64 << 20;

/// A batch of a plane this spool never holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotSpoolable(pub Plane);

/// One queued batch: its order of arrival in the whole spool, and its bytes.
type Queued = (u64, Arc<[u8]>);

/// The per-node spool: one first-in first-out queue per sink under one byte bound.
#[derive(Debug)]
pub struct Spool {
    cap: u64,
    bytes: u64,
    next_seq: u64,
    queues: Vec<(String, VecDeque<Queued>)>,
}

impl Default for Spool {
    fn default() -> Self {
        Self::new(SPOOL_CAP_BYTES)
    }
}

fn len_of(b: &[u8]) -> u64 {
    u64::try_from(b.len()).unwrap_or(u64::MAX)
}

impl Spool {
    /// An empty spool of at most `cap` bytes.
    #[must_use]
    pub const fn new(cap: u64) -> Self {
        Self {
            cap,
            bytes: 0,
            next_seq: 0,
            queues: Vec::new(),
        }
    }

    /// The bytes held, over every sink.
    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    /// The bound.
    #[must_use]
    pub const fn cap(&self) -> u64 {
        self.cap
    }

    /// The bytes queued for `sink`.
    #[must_use]
    pub fn bytes_of(&self, sink: &str) -> u64 {
        self.queue(sink)
            .map_or(0, |q| q.iter().map(|(_, b)| len_of(b)).sum())
    }

    /// The batches queued for `sink`.
    #[must_use]
    pub fn len_of(&self, sink: &str) -> usize {
        self.queue(sink).map_or(0, VecDeque::len)
    }

    fn queue(&self, sink: &str) -> Option<&VecDeque<Queued>> {
        self.queues.iter().find(|(n, _)| n == sink).map(|(_, q)| q)
    }

    /// Queues `batch` of `plane` for `sink`, dropping the oldest batches of the whole spool until it fits.
    ///
    /// Returns the sink of every batch dropped, in drop order (`batch` itself when it is larger than the bound).
    ///
    /// # Errors
    /// [`NotSpoolable`] for any plane but metrics: nothing is queued or dropped.
    pub fn push(
        &mut self,
        sink: &str,
        plane: Plane,
        batch: Arc<[u8]>,
    ) -> Result<Vec<String>, NotSpoolable> {
        // SEAM-18 INV-TEL-06: audit never enters this spool (nor logs or traces, not exported in DEV-3, ruling Q3)
        if plane != Plane::Metrics {
            return Err(NotSpoolable(plane));
        }
        let len = len_of(&batch);
        if len > self.cap {
            return Ok(vec![sink.to_owned()]);
        }
        let mut dropped = Vec::new();
        // SEAM-18 INV-TEL-36: the bound holds by dropping the oldest, counted on its sink, never by blocking
        while self.bytes.saturating_add(len) > self.cap {
            match self.drop_oldest() {
                Some(s) => dropped.push(s),
                None => break,
            }
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.bytes = self.bytes.saturating_add(len);
        match self.queues.iter_mut().find(|(n, _)| n == sink) {
            Some((_, q)) => q.push_back((seq, batch)),
            None => self
                .queues
                .push((sink.to_owned(), VecDeque::from([(seq, batch)]))),
        }
        Ok(dropped)
    }

    /// Drops the oldest batch of the whole spool; returns its sink.
    fn drop_oldest(&mut self) -> Option<String> {
        let (name, q) = self
            .queues
            .iter_mut()
            .filter(|(_, q)| !q.is_empty())
            .min_by_key(|(_, q)| q.front().map_or(u64::MAX, |(s, _)| *s))?;
        let (_, b) = q.pop_front()?;
        self.bytes = self.bytes.saturating_sub(len_of(&b));
        Some(name.clone())
    }

    /// The oldest batch queued for `sink`, left in place.
    #[must_use]
    pub fn front(&self, sink: &str) -> Option<Arc<[u8]>> {
        self.queue(sink)
            .and_then(VecDeque::front)
            .map(|(_, b)| Arc::clone(b))
    }

    /// Removes the oldest batch queued for `sink` (acknowledged or given up); `false` when there is none.
    pub fn pop(&mut self, sink: &str) -> bool {
        let Some((_, q)) = self.queues.iter_mut().find(|(n, _)| n == sink) else {
            return false;
        };
        match q.pop_front() {
            Some((_, b)) => {
                self.bytes = self.bytes.saturating_sub(len_of(&b));
                true
            }
            None => false,
        }
    }

    /// Empties the spool (a new configuration generation: its sinks start with no backlog).
    pub fn clear(&mut self) {
        self.queues.clear();
        self.bytes = 0;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn batch(n: usize, fill: u8) -> Arc<[u8]> {
        Arc::from(vec![fill; n])
    }

    /// The byte bound holds after every push, over sinks of mixed batch sizes; the oldest batches of the whole spool
    /// go first, each named by its sink; a batch over the bound is dropped itself and nothing else moves.
    #[test]
    fn the_spool_byte_bound_holds_and_drops_the_oldest_first() {
        let mut s = Spool::new(100);
        assert_eq!(
            s.push("a", Plane::Metrics, batch(40, 1)).unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(
            s.push("b", Plane::Metrics, batch(40, 2)).unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(s.bytes(), 80);
        // 30 more do not fit: a's batch (the oldest) goes
        assert_eq!(s.push("b", Plane::Metrics, batch(30, 3)).unwrap(), ["a"]);
        assert_eq!((s.bytes(), s.bytes_of("a"), s.bytes_of("b")), (70, 0, 70));
        assert_eq!(s.front("b").unwrap()[0], 2, "first in, first out");
        // 100 exactly: both of b's go, oldest first
        assert_eq!(
            s.push("a", Plane::Metrics, batch(100, 4)).unwrap(),
            ["b", "b"]
        );
        assert_eq!(s.bytes(), 100);
        // over the bound: dropped itself, the spool unchanged
        assert_eq!(s.push("b", Plane::Metrics, batch(101, 5)).unwrap(), ["b"]);
        assert_eq!((s.bytes(), s.len_of("a"), s.len_of("b")), (100, 1, 0));
        // many small batches: the bound is never passed
        for i in 0..1000u32 {
            let sink = if i % 3 == 0 { "a" } else { "b" };
            s.push(sink, Plane::Metrics, batch(7 + (i as usize % 13), 0))
                .unwrap();
            assert!(s.bytes() <= s.cap(), "after push {i}: {}", s.bytes());
            assert_eq!(s.bytes(), s.bytes_of("a") + s.bytes_of("b"));
        }
        // the production bound is 64 MiB
        assert_eq!(Spool::default().cap(), 64 * 1024 * 1024);
    }

    /// P2 (audit) never enters this spool, nor logs or traces: refused, nothing queued and nothing dropped, even
    /// when the spool is full. PRESERVE: a metrics batch of the same bytes is queued.
    #[test]
    fn audit_and_other_planes_never_enter_the_spool() {
        let mut s = Spool::new(10);
        s.push("x", Plane::Metrics, batch(10, 1)).unwrap();
        for p in [Plane::Audit, Plane::Logs, Plane::Traces] {
            assert_eq!(s.push("x", p, batch(5, 9)), Err(NotSpoolable(p)));
            assert_eq!((s.bytes(), s.len_of("x")), (10, 1), "{p:?}");
            assert_eq!(s.front("x").unwrap()[0], 1);
        }
        assert_eq!(s.push("x", Plane::Metrics, batch(5, 9)).unwrap(), ["x"]);
        assert_eq!(s.len_of("x"), 1);
    }
}
