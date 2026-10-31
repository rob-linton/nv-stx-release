//! Pure parts of the WP-M0-12 durability probe: group-commit coverage (SEAM-04 §3.15 step 5, INV-PF-43), CRC32C,
//! aligned buffers, percentiles. No I/O here so each rule is unit-tested, including its failing case.

/// Length of the longest contiguous run of completed spans from `start` (spans are `[from, to)`).
pub(crate) fn contiguous_completed(start: u64, spans: &[(u64, u64)]) -> u64 {
    let mut sorted: Vec<(u64, u64)> = spans.to_vec();
    sorted.sort_unstable();
    let mut end = start;
    for (from, to) in sorted {
        if from > end {
            break; // a gap: everything after it waits for the next sync
        }
        end = end.max(to);
    }
    end
}

/// Number of leading pending records (by end offset, in submission order) that a sync covering `synced_len`
/// receipts. A record is covered only if every byte up to its end is below `synced_len`.
pub(crate) fn covered(pending_ends: &[u64], synced_len: u64) -> usize {
    pending_ends
        .iter()
        .take_while(|e| **e <= synced_len)
        .count()
}

/// One lane's group-commit state. `synced_len` is the contiguous completed length sampled **before** the sync
/// call; a failed sync poisons the lane's segment and never yields a receipt (INV-PF-12).
#[derive(Debug, Default)]
pub(crate) struct Commit {
    pub(crate) segment_start: u64,
    pub(crate) spans: Vec<(u64, u64)>,
    pub(crate) pending: Vec<u64>,
    pub(crate) synced_len: u64,
    pub(crate) poisoned: bool,
}

impl Commit {
    pub(crate) fn new(segment_start: u64) -> Self {
        Self {
            segment_start,
            synced_len: segment_start,
            ..Self::default()
        }
    }

    pub(crate) fn completed(&mut self, from: u64, to: u64) {
        self.spans.push((from, to));
        self.pending.push(to);
    }

    /// Runs `sync` and returns how many pending records are receipted. `sync` must be the real barrier.
    pub(crate) fn commit(
        &mut self,
        sync: impl FnOnce() -> std::io::Result<()>,
    ) -> Result<usize, usize> {
        if self.poisoned {
            return Err(self.pending.len());
        }
        let candidate = contiguous_completed(self.segment_start, &self.spans); // sampled before the call
        match sync() {
            Ok(()) => {
                self.synced_len = self.synced_len.max(candidate);
                let n = covered(&self.pending, self.synced_len);
                self.pending.drain(..n);
                Ok(n)
            }
            Err(_) => {
                self.poisoned = true; // no retry; the caller truncates to synced_len, seals and opens a new segment
                Err(self.pending.len())
            }
        }
    }
}

/// CRC32C (Castagnoli, reflected 0x82F63B78), software table. A stand-in until the CRC crate qualified by
/// WP-M0-10 (SEAM-04 OD-PF-02) is adopted; its CPU cost is higher than the hardware CRC instructions.
pub(crate) struct Crc32c([u32; 256]);

impl Crc32c {
    pub(crate) fn new() -> Self {
        let mut t = [0u32; 256];
        for (i, slot) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 == 1 {
                    (c >> 1) ^ 0x82F6_3B78
                } else {
                    c >> 1
                };
            }
            *slot = c;
        }
        Self(t)
    }

    pub(crate) fn checksum(&self, data: &[u8]) -> u32 {
        let mut c = !0u32;
        for b in data {
            c = self.0[((c ^ u32::from(*b)) & 0xFF) as usize] ^ (c >> 8);
        }
        !c
    }
}

/// A `len`-byte window of an over-allocated vector whose start is `align`-aligned (safe alternative to an aligned
/// allocator; `O_DIRECT` needs 4096-aligned buffers).
pub(crate) struct Aligned {
    raw: Vec<u8>,
    off: usize,
    len: usize,
}

impl Aligned {
    pub(crate) fn new(len: usize, align: usize) -> Self {
        let raw = vec![0u8; len + align];
        let addr = raw.as_ptr() as usize;
        let off = (align - addr % align) % align;
        Self { raw, off, len }
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.raw[self.off..self.off + self.len]
    }

    pub(crate) fn as_mut(&mut self) -> &mut [u8] {
        &mut self.raw[self.off..self.off + self.len]
    }
}

pub(crate) fn round_up(n: u64, align: u64) -> u64 {
    n.div_ceil(align) * align
}

/// Nearest-rank percentile of `sorted` (ascending); `None` when empty.
pub(crate) fn percentile(sorted: &[f64], p: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let rank = ((p / 100.0) * sorted.len() as f64).ceil().max(1.0) as usize;
    sorted.get(rank.min(sorted.len()) - 1).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gap_blocks_later_receipts() {
        // spans [0,4096) and [8192,12288) completed; [4096,8192) still in flight
        assert_eq!(contiguous_completed(0, &[(0, 4096), (8192, 12288)]), 4096);
        assert_eq!(
            contiguous_completed(0, &[(8192, 12288), (4096, 8192), (0, 4096)]),
            12288
        );
        assert_eq!(covered(&[4096, 12288], 4096), 1);
        assert_eq!(covered(&[4096, 12288], 12287), 1); // a record one byte past synced_len is not covered
        assert_eq!(covered(&[4096, 12288], 12288), 2);
    }

    #[test]
    fn successful_sync_receipts_only_what_was_complete_before_the_call() {
        let mut c = Commit::new(4096);
        c.completed(4096, 8192);
        c.completed(12288, 16384); // gap at 8192
        assert_eq!(c.commit(|| Ok(())), Ok(1));
        assert_eq!(c.synced_len, 8192);
        c.completed(8192, 12288);
        assert_eq!(c.commit(|| Ok(())), Ok(2));
        assert_eq!(c.synced_len, 16384);
    }

    #[test]
    fn failed_sync_poisons_and_never_receipts_later() {
        let mut c = Commit::new(4096);
        c.completed(4096, 8192);
        assert_eq!(c.commit(|| Err(std::io::Error::other("injected"))), Err(1));
        assert!(c.poisoned);
        // a later successful barrier on the poisoned segment must not produce a receipt (CT-PF-11 unit half)
        assert_eq!(c.commit(|| Ok(())), Err(1));
        assert_eq!(c.synced_len, 4096);
    }

    #[test]
    fn crc32c_check_value() {
        assert_eq!(Crc32c::new().checksum(b"123456789"), 0xE306_9283);
        assert_ne!(Crc32c::new().checksum(b"123456780"), 0xE306_9283);
    }

    #[test]
    fn aligned_windows() {
        for len in [1usize, 4095, 4096, 1 << 20] {
            let mut a = Aligned::new(len, 4096);
            assert_eq!(a.as_slice().as_ptr() as usize % 4096, 0);
            assert_eq!(a.as_mut().len(), len);
        }
        assert_eq!(round_up(4097, 4096), 8192);
        assert_eq!(round_up(4096, 4096), 4096);
    }

    #[test]
    fn percentiles() {
        let v = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0];
        assert_eq!(percentile(&v, 50.0), Some(5.0));
        assert_eq!(percentile(&v, 99.0), Some(10.0));
        assert_eq!(percentile(&v, 0.0), Some(1.0));
        assert_eq!(percentile(&[], 50.0), None);
    }
}
