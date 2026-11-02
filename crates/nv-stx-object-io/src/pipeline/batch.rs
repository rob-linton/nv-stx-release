//! The durability group-commit batcher (SEAM-05 §8 "Pipelining"; D36 rule (b)).
//!
//! Several records share one flush: a [`Batcher`] collects records until `max_items` or `max_bytes` is reached, or the
//! oldest has waited `linger`, and then yields one [`Batch`] for ONE `fdatasync`. The batch can only be consumed with
//! [`Batch::complete`], which hands every record the flush's outcome. A successful flush acknowledges every record of
//! the batch, and a failed flush fails every record: no caller can acknowledge part of a failed batch, and nothing is
//! acknowledged before the flush (SEAM-04 §3.16; MVP §5 durability).
//!
//! A push that does not complete a batch allocates nothing: the buffer is allocated once per batch, at its capacity.

use std::time::{Duration, Instant};

/// Collects records for one flush.
#[derive(Debug)]
pub struct Batcher<T> {
    buf: Vec<T>,
    spare: Option<Vec<T>>,
    bytes: u64,
    oldest: Option<Instant>,
    max_items: usize,
    max_bytes: u64,
    linger: Duration,
}

/// Records that share one flush. Consumed only by [`Batch::complete`].
#[derive(Debug)]
#[must_use = "a batch must be completed with the flush outcome; dropping it acknowledges nothing"]
pub struct Batch<T> {
    items: Vec<T>,
    bytes: u64,
}

impl<T> Batcher<T> {
    /// A batcher yielding a batch at `max_items` records (at least 1), at `max_bytes` logical bytes, or when the
    /// oldest record has waited `linger`.
    pub fn new(max_items: usize, max_bytes: u64, linger: Duration) -> Self {
        let max_items = max_items.max(1);
        Self {
            buf: Vec::with_capacity(max_items),
            spare: None,
            bytes: 0,
            oldest: None,
            max_items,
            max_bytes,
            linger,
        }
    }

    /// Add a record of `bytes` logical bytes at `now`. Returns the batch when this record completes it.
    pub fn push(&mut self, item: T, bytes: u64, now: Instant) -> Option<Batch<T>> {
        if self.buf.is_empty() {
            self.oldest = Some(now);
        }
        self.buf.push(item);
        self.bytes = self.bytes.saturating_add(bytes);
        if self.buf.len() >= self.max_items || self.bytes >= self.max_bytes {
            return self.take();
        }
        None
    }

    /// The pending batch, if its oldest record has waited at least `linger` by `now`.
    pub fn due(&mut self, now: Instant) -> Option<Batch<T>> {
        let oldest = self.oldest?;
        if now.saturating_duration_since(oldest) >= self.linger {
            return self.take();
        }
        None
    }

    /// When the pending batch becomes due, if there is one: the time to wake for `due`.
    pub fn deadline(&self) -> Option<Instant> {
        self.oldest.map(|o| o + self.linger)
    }

    /// Whatever is pending, regardless of size or age (shutdown, drain).
    pub fn flush(&mut self) -> Option<Batch<T>> {
        self.take()
    }

    /// Records pending.
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Whether nothing is pending.
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Give back a completed batch's buffer ([`Completed::into_buffer`]) so the next batch reuses it instead of
    /// allocating: with one buffer in flight and one filling, the steady state allocates nothing per batch.
    pub fn recycle(&mut self, mut buffer: Vec<T>) {
        buffer.clear();
        if self.spare.is_none() && buffer.capacity() >= self.max_items {
            self.spare = Some(buffer);
        }
    }

    fn take(&mut self) -> Option<Batch<T>> {
        if self.buf.is_empty() {
            return None;
        }
        let fresh = self
            .spare
            .take()
            .unwrap_or_else(|| Vec::with_capacity(self.max_items));
        let items = std::mem::replace(&mut self.buf, fresh);
        let bytes = std::mem::take(&mut self.bytes);
        self.oldest = None;
        Some(Batch { items, bytes })
    }
}

impl<T> Batch<T> {
    /// Records in the batch.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Always false: a batch is never empty.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Logical bytes in the batch.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// The records, to write before the flush. Read-only: a record leaves the batch only through `complete`.
    pub fn items(&self) -> &[T] {
        &self.items
    }

    /// The records, for the flush to record what its one durable write produced in each of them (S2b-2: the SEAM-04
    /// `EncodedStore::write_records` receipt of each record), so that each item's publication carries it. A view, not
    /// a move: the batch keeps every record, in order, and its byte count is the one taken at admission. A record
    /// still leaves the batch only through `complete`.
    pub fn items_mut(&mut self) -> &mut [T] {
        &mut self.items
    }

    /// Hand every record the outcome of the batch's ONE flush: all succeed, or all fail with the same error.
    // SEAM-05 INV-IO-01: nothing in a batch is acknowledged unless the flush covering it succeeded
    pub fn complete<E: Clone>(
        self,
        flush: Result<(), E>,
    ) -> impl Iterator<Item = (T, Result<(), E>)> {
        self.items.into_iter().map(move |t| (t, flush.clone()))
    }

    /// Like [`complete`](Self::complete), but keeps the buffer for [`Batcher::recycle`]: the returned [`Completed`]
    /// yields every record, in push order, with the one outcome of the batch's flush.
    // SEAM-05 INV-IO-01: nothing in a batch is acknowledged unless the flush covering it succeeded
    pub fn finish<E: Clone>(mut self, flush: Result<(), E>) -> Completed<T, E> {
        // reversed once in place, so `pop` yields push order without moving the rest
        self.items.reverse();
        Completed {
            items: self.items,
            outcome: flush,
        }
    }
}

/// A flushed batch: every record with the one outcome. Records leave in push order through [`next_record`]; the
/// emptied buffer goes back to the batcher through [`into_buffer`].
///
/// [`next_record`]: Self::next_record
/// [`into_buffer`]: Self::into_buffer
#[derive(Debug)]
pub struct Completed<T, E> {
    items: Vec<T>,
    outcome: Result<(), E>,
}

impl<T, E: Clone> Completed<T, E> {
    /// The next record and the batch's outcome, or `None` when every record has been handed out.
    pub fn next_record(&mut self) -> Option<(T, Result<(), E>)> {
        self.items.pop().map(|t| (t, self.outcome.clone()))
    }

    /// Records not yet handed out.
    pub fn remaining(&self) -> usize {
        self.items.len()
    }

    /// The buffer, for [`Batcher::recycle`]. Records not yet handed out are dropped unacknowledged (never reported
    /// as durable), which is the fail-closed outcome when the consumer has gone away.
    pub fn into_buffer(mut self) -> Vec<T> {
        self.items.clear();
        self.items
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    fn t0() -> Instant {
        Instant::now()
    }

    #[test]
    fn yields_on_item_count() {
        let mut b = Batcher::new(3, u64::MAX, Duration::from_secs(60));
        let now = t0();
        assert!(b.push(1, 10, now).is_none());
        assert!(b.push(2, 10, now).is_none());
        let batch = b.push(3, 10, now).expect("third item completes the batch");
        assert_eq!((batch.len(), batch.bytes()), (3, 30));
        assert!(b.is_empty());
        assert!(
            b.due(now + Duration::from_secs(3600)).is_none(),
            "nothing pending"
        );
        let _ = batch.complete::<()>(Ok(())).count();
    }

    #[test]
    fn yields_on_bytes_and_a_large_record_flushes_alone() {
        let mut b = Batcher::new(100, 1 << 20, Duration::from_secs(60));
        let now = t0();
        assert!(b.push("a", 512 << 10, now).is_none());
        let batch = b.push("b", 512 << 10, now).expect("1 MiB reached");
        assert_eq!(batch.items(), &["a", "b"]);
        let _ = batch.complete::<()>(Ok(())).count();
        let alone = b
            .push("huge", 8 << 20, now)
            .expect("one record over the bound flushes alone");
        assert_eq!(alone.len(), 1);
        let _ = alone.complete::<()>(Ok(())).count();
    }

    #[test]
    fn yields_on_linger_only_after_the_oldest_waited() {
        let mut b = Batcher::new(100, u64::MAX, Duration::from_millis(5));
        let now = t0();
        assert!(b.push(1, 1, now).is_none());
        assert!(b.push(2, 1, now + Duration::from_millis(4)).is_none());
        assert_eq!(b.deadline(), Some(now + Duration::from_millis(5)));
        assert!(b.due(now + Duration::from_millis(4)).is_none(), "too early");
        let batch = b
            .due(now + Duration::from_millis(5))
            .expect("the oldest waited 5 ms");
        assert_eq!(batch.items(), &[1, 2]);
        assert_eq!(b.deadline(), None);
        let _ = batch.complete::<()>(Ok(())).count();
    }

    /// Every pushed record comes out exactly once, in order, across batches and the final flush.
    #[test]
    fn every_record_exactly_once() {
        let mut b = Batcher::new(7, u64::MAX, Duration::from_secs(60));
        let now = t0();
        let mut out = Vec::new();
        for i in 0..100u32 {
            if let Some(batch) = b.push(i, 1, now) {
                assert!(batch.len() <= 7);
                out.extend(batch.complete::<()>(Ok(())).map(|(t, r)| {
                    assert!(r.is_ok());
                    t
                }));
            }
        }
        out.extend(b.flush().unwrap().complete::<()>(Ok(())).map(|(t, _)| t));
        assert_eq!(out, (0..100).collect::<Vec<_>>());
        assert!(b.flush().is_none());
    }

    /// DENY: a failed flush fails every record of its batch. PRESERVE: a successful one acknowledges every record.
    #[test]
    fn a_failed_flush_fails_every_record() {
        let mut b = Batcher::new(4, u64::MAX, Duration::from_secs(60));
        let now = t0();
        for i in 0..3 {
            assert!(b.push(i, 1, now).is_none());
        }
        let batch = b.push(3, 1, now).unwrap();
        let results: Vec<_> = batch.complete(Err("EIO")).collect();
        assert_eq!(results.len(), 4);
        assert!(results.iter().all(|(_, r)| *r == Err("EIO")));
        // PRESERVE: a fresh batch flushed successfully acknowledges every record
        for i in 0..3 {
            assert!(b.push(i, 1, now).is_none());
        }
        let ok: Vec<_> = b.flush().unwrap().complete::<&str>(Ok(())).collect();
        assert!(ok.iter().all(|(_, r)| r.is_ok()));
    }

    /// `finish` hands out every record in push order with the one outcome, and a recycled buffer is the one the next
    /// batch fills (same allocation, so no new buffer per batch).
    #[test]
    fn finish_keeps_order_and_the_buffer_is_reused() {
        let mut b = Batcher::new(3, u64::MAX, Duration::from_secs(60));
        let now = t0();
        assert!(b.push(10, 1, now).is_none());
        assert!(b.push(11, 1, now).is_none());
        let mut done = b.push(12, 1, now).unwrap().finish::<&str>(Err("EIO"));
        let mut seen = Vec::new();
        while let Some((t, r)) = done.next_record() {
            assert_eq!(r, Err("EIO"));
            seen.push(t);
        }
        assert_eq!(seen, [10, 11, 12]);
        let buf = done.into_buffer();
        let ptr = buf.as_ptr();
        b.recycle(buf);
        // the batch being filled now was allocated before the recycle; the one after it reuses the recycled buffer
        for i in 0..3 {
            let _ = b.push(i, 1, now);
        }
        assert!(b.push(3, 1, now).is_none());
        let next = b.flush().unwrap();
        assert_eq!(next.items().as_ptr(), ptr, "the recycled buffer was reused");
        let mut done = next.finish::<&str>(Ok(()));
        assert_eq!(done.next_record(), Some((3, Ok(()))));
        assert_eq!(done.remaining(), 0);
    }
}
