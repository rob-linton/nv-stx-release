//! Window header v1 (SEAM-09 §3.13; `schemas/formats/transport-window-header.v1.md`): the 48-byte little-endian frame
//! header of the local IPC payload channel and the compatibility relay. Pure: no I/O.
//!
//! Credit accounting (§3.9): [`GrantLedger`] and [`SenderWindows`] are the per-stream wire credit loop (WP-M0-13
//! PR 2). [`credit::CreditScheduler`] is the lb's policy above it, deciding which stream takes the next window slot
//! of the instance's pool (WP-D0-16 P2a). The mapping of [`HeaderError`] to the `TR_*` registry (SEAM-20,
//! `schemas/errors/tr.v1.toml`) arrives with `error.rs`.

pub mod credit;

/// `NVTW`.
pub const MAGIC: [u8; 4] = *b"NVTW";
/// The only header version this build speaks.
pub const HEADER_VERSION: u16 = 1;
/// Header length in v1.
pub const HEADER_LEN: usize = 48;
/// The largest negotiable window (§3.9: power of two, 64 KiB minimum, 16 MiB maximum).
pub const MAX_WINDOW: u32 = 16 << 20;
/// The smallest negotiable window.
pub const MIN_WINDOW: u32 = 64 << 10;

/// Flag bit 0: the last frame of the stream.
pub const END_OF_STREAM: u16 = 1 << 0;
/// Flag bit 1: the stream is aborted.
pub const ABORT: u16 = 1 << 1;
/// Flag bit 2: the payload is an `SCM_RIGHTS` memfd (phase 2 loans, never accepted by this build).
pub const LOAN: u16 = 1 << 2;
/// Flag bit 3: `crc32c` holds the CRC-32C of the payload.
pub const HAS_CRC: u16 = 1 << 3;
/// Bits 0-7 are required: a receiver that does not know one rejects the frame.
const REQUIRED_MASK: u16 = 0x00FF;
const KNOWN_REQUIRED: u16 = END_OF_STREAM | ABORT | LOAN | HAS_CRC;

/// The SEAM-02 payload-class family 0x04: the codes a window may carry.
pub const CLASS_MIN: u16 = 0x0401;
/// See [`CLASS_MIN`].
pub const CLASS_MAX: u16 = 0x0404;

/// A decoded, validated header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowHeader {
    pub flags: u16,
    pub stream_id: u64,
    pub execution_gen: u64,
    pub window_seq: u32,
    pub class: u16,
    pub logical_offset: u64,
    pub payload_len: u32,
    pub crc32c: u32,
}

/// Why a header was refused, in the order [`WindowHeader::decode`] checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderError {
    Short,
    BadMagic,
    UnknownVersion(u16),
    BadHeaderLen(u16),
    UnknownRequiredFlag(u16),
    BadClass(u16),
    Oversize { payload_len: u32, window: u32 },
    CrcWithoutFlag,
}

impl WindowHeader {
    /// The 48 header bytes. The caller keeps `flags`, `class` and `payload_len` valid; [`Self::decode`] is the
    /// check a receiver applies.
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut b = [0u8; HEADER_LEN];
        b[0..4].copy_from_slice(&MAGIC);
        b[4..6].copy_from_slice(&HEADER_VERSION.to_le_bytes());
        b[6..8].copy_from_slice(&self.flags.to_le_bytes());
        b[8..16].copy_from_slice(&self.stream_id.to_le_bytes());
        b[16..24].copy_from_slice(&self.execution_gen.to_le_bytes());
        b[24..28].copy_from_slice(&self.window_seq.to_le_bytes());
        b[28..30].copy_from_slice(&self.class.to_le_bytes());
        b[30..32].copy_from_slice(&(HEADER_LEN as u16).to_le_bytes());
        b[32..40].copy_from_slice(&self.logical_offset.to_le_bytes());
        b[40..44].copy_from_slice(&self.payload_len.to_le_bytes());
        b[44..48].copy_from_slice(&self.crc32c.to_le_bytes());
        b
    }

    /// Decodes and validates one header against the negotiated `window` size (itself at most [`MAX_WINDOW`]).
    pub fn decode(b: &[u8], window: u32) -> Result<Self, HeaderError> {
        if b.len() < HEADER_LEN {
            return Err(HeaderError::Short);
        }
        let u16_at = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
        let u32_at = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        let u64_at = |i: usize| {
            let mut a = [0u8; 8];
            a.copy_from_slice(&b[i..i + 8]);
            u64::from_le_bytes(a)
        };
        if b[0..4] != MAGIC {
            return Err(HeaderError::BadMagic);
        }
        let version = u16_at(4);
        if version != HEADER_VERSION {
            return Err(HeaderError::UnknownVersion(version));
        }
        let header_len = u16_at(30);
        if usize::from(header_len) != HEADER_LEN {
            return Err(HeaderError::BadHeaderLen(header_len));
        }
        let flags = u16_at(6);
        // SEAM-09 INV-TR-29: an unknown required flag bit is rejected, never stripped; bits 8-15 are optional.
        let unknown = flags & REQUIRED_MASK & !KNOWN_REQUIRED;
        if unknown != 0 {
            return Err(HeaderError::UnknownRequiredFlag(unknown));
        }
        let class = u16_at(28);
        // SEAM-09 INV-TR-29: only the SEAM-02 payload-class family 0x04 (0x0401-0x0404); 0x0000 is refused.
        if !(CLASS_MIN..=CLASS_MAX).contains(&class) {
            return Err(HeaderError::BadClass(class));
        }
        let payload_len = u32_at(40);
        let window = window.min(MAX_WINDOW);
        if payload_len > window {
            return Err(HeaderError::Oversize {
                payload_len,
                window,
            });
        }
        let crc32c = u32_at(44);
        if flags & HAS_CRC == 0 && crc32c != 0 {
            return Err(HeaderError::CrcWithoutFlag);
        }
        Ok(Self {
            flags,
            stream_id: u64_at(8),
            execution_gen: u64_at(16),
            window_seq: u32_at(24),
            class,
            logical_offset: u64_at(32),
            payload_len,
            crc32c,
        })
    }
}

/// Default credit stall bound (§3.9 `window_stall_ms`).
pub const DEFAULT_STALL_MS: u32 = 2_000;
/// Allowed `window_stall_ms` range.
pub const STALL_MS_RANGE: (u32, u32) = (100, 30_000);

/// Why the credit loop aborted a stream (§3.9: overlap or duplicate ⇒ `StreamAbort`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreditError {
    /// The receiver has no free credit (the sender must wait).
    NoCredit,
    /// A post or release for a window that was never granted, or posted twice.
    NotGranted { seq: u32 },
    /// A release for a window that was never posted.
    NotPosted { seq: u32 },
    /// A post longer than the window.
    OverWindow { len: u32, window: u32 },
    /// A post that overlaps or leaves a gap before the stream's next offset.
    Offset { expected: u64, got: u64 },
    /// The sender waited longer than `window_stall_ms` for a grant (`TR_BACKPRESSURE`).
    Stalled { waited_ms: u64, bound_ms: u32 },
    /// The sequence space is exhausted.
    Exhausted,
    /// `window_stall_ms` outside its range, or a zero credit count or window.
    BadConfig,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Grant {
    Granted,
    Posted,
}

/// The receiver's side of the credit loop (§3.9): it owns the destination windows, grants them in increasing
/// `window_seq` order, reads a window only after it is posted, and frees the credit when it releases it.
///
/// The outstanding windows live in a ring of `credits` entries, allocated once in [`GrantLedger::new`]: window `seq`
/// sits at `seq % credits`. Nothing on the per-window path (`grant`, `posted`, `released`) allocates, for any credit
/// count (D36 zero-allocation data path; #591 review B1). A credit is reused in grant order: when windows are released
/// out of order, the next grant waits for the oldest outstanding window's slot, so at most `credits` windows are ever
/// outstanding and no slot is overwritten.
#[derive(Debug)]
pub struct GrantLedger {
    window: u32,
    credits: u16,
    next_seq: u32,
    next_offset: u64,
    /// `(seq, state)` of each outstanding window, at `seq % credits`.
    slots: Box<[Option<(u32, Grant)>]>,
    /// Outstanding windows (granted or posted, not released).
    live: u16,
}

impl GrantLedger {
    /// A ledger for `credits` windows of `window` bytes. Its ring of `credits` entries (8 bytes each) is allocated here,
    /// once, so a caller that takes `credits` from a peer or from configuration caps it first (storage caps it at the
    /// pool depth, `ConfigError::CreditsOverDepth`).
    pub fn new(window: u32, credits: u16) -> Result<Self, CreditError> {
        if window == 0 || window > MAX_WINDOW || credits == 0 {
            return Err(CreditError::BadConfig);
        }
        Ok(Self {
            window,
            credits,
            next_seq: 0,
            next_offset: 0,
            slots: vec![None; usize::from(credits)].into_boxed_slice(),
            live: 0,
        })
    }

    /// The ring position of `seq`.
    fn place(&self, seq: u32) -> usize {
        // `credits` is non-zero (checked in `new`); a u32 remainder below a u16 always fits a usize
        usize::try_from(seq % u32::from(self.credits.max(1))).unwrap_or(0)
    }

    /// What [`GrantLedger::grant`] would answer now, without granting: `Ok` when a credit is free, the next window's
    /// ring slot is free and the sequence space is not exhausted; otherwise the same refusal `grant` gives. Pure; lets a
    /// caller check before it takes a buffer for the window.
    ///
    /// # Errors
    /// [`CreditError::NoCredit`] or [`CreditError::Exhausted`].
    pub fn check_grant(&self) -> Result<(), CreditError> {
        // SEAM-09 INV-TR-15: at most `credits` windows outstanding; an occupied slot (out-of-order release) waits
        if self.live >= self.credits
            || !matches!(self.slots.get(self.place(self.next_seq)), Some(None))
        {
            return Err(CreditError::NoCredit);
        }
        self.next_seq
            .checked_add(1)
            .map(|_| ())
            .ok_or(CreditError::Exhausted)
    }

    /// Grants the next window while a credit is free and its ring slot is free (credits are reused in grant order).
    pub fn grant(&mut self) -> Result<u32, CreditError> {
        self.check_grant()?;
        let seq = self.next_seq;
        let place = self.place(seq);
        let Some(slot) = self.slots.get_mut(place) else {
            return Err(CreditError::NoCredit);
        };
        *slot = Some((seq, Grant::Granted));
        self.next_seq = seq.saturating_add(1);
        self.live = self.live.saturating_add(1);
        Ok(seq)
    }

    /// The state of outstanding window `seq`, if it is outstanding.
    fn state(&self, seq: u32) -> Option<Grant> {
        match self.slots.get(self.place(seq)) {
            Some(Some((s, g))) if *s == seq => Some(*g),
            _ => None,
        }
    }

    /// `WindowPosted`: only a granted, not yet posted window, no longer than the window, at the next offset.
    // SEAM-09 INV-TR-15: the reader reads only after WindowPosted; duplicate or overlapping windows abort.
    pub fn posted(&mut self, seq: u32, offset: u64, len: u32) -> Result<(), CreditError> {
        if self.state(seq) != Some(Grant::Granted) {
            return Err(CreditError::NotGranted { seq });
        }
        if len > self.window {
            return Err(CreditError::OverWindow {
                len,
                window: self.window,
            });
        }
        if offset != self.next_offset {
            return Err(CreditError::Offset {
                expected: self.next_offset,
                got: offset,
            });
        }
        let next_offset = offset
            .checked_add(u64::from(len))
            .ok_or(CreditError::Exhausted)?;
        let place = self.place(seq);
        let Some(slot) = self.slots.get_mut(place) else {
            return Err(CreditError::NotGranted { seq });
        };
        *slot = Some((seq, Grant::Posted));
        self.next_offset = next_offset;
        Ok(())
    }

    /// `WindowReleased`: the receiver finished reading the window; its credit is free again.
    pub fn released(&mut self, seq: u32) -> Result<(), CreditError> {
        if self.state(seq) != Some(Grant::Posted) {
            return Err(CreditError::NotPosted { seq });
        }
        let place = self.place(seq);
        if let Some(slot) = self.slots.get_mut(place) {
            *slot = None;
            self.live = self.live.saturating_sub(1);
        }
        Ok(())
    }

    /// Windows granted or posted and not released.
    pub fn outstanding(&self) -> usize {
        usize::from(self.live)
    }

    /// The most bytes this stream can hold in flight: window x credits (never a whole object).
    pub fn byte_bound(&self) -> u64 {
        u64::from(self.window) * u64::from(self.credits)
    }
}

/// The sender's side: it writes only into granted windows, each exactly once, and gives up after the stall bound.
#[derive(Debug)]
pub struct SenderWindows {
    stall_ms: u32,
    last_granted: Option<u32>,
    ready: std::collections::VecDeque<u32>,
}

impl SenderWindows {
    pub fn new(stall_ms: u32) -> Result<Self, CreditError> {
        if !(STALL_MS_RANGE.0..=STALL_MS_RANGE.1).contains(&stall_ms) {
            return Err(CreditError::BadConfig);
        }
        Ok(Self {
            stall_ms,
            last_granted: None,
            ready: std::collections::VecDeque::new(),
        })
    }

    /// A `WindowGrant` arrived. Grants must be new and increasing; a repeated or older one aborts.
    pub fn granted(&mut self, seq: u32) -> Result<(), CreditError> {
        if self.last_granted.is_some_and(|l| seq <= l) {
            return Err(CreditError::NotGranted { seq });
        }
        self.last_granted = Some(seq);
        self.ready.push_back(seq);
        Ok(())
    }

    /// The next granted window to write. `waited_ms` is how long the caller has waited without a grant (the
    /// module reads no clock); past the bound the stream fails with backpressure.
    pub fn take(&mut self, waited_ms: u64) -> Result<Option<u32>, CreditError> {
        if let Some(seq) = self.ready.pop_front() {
            return Ok(Some(seq));
        }
        if waited_ms > u64::from(self.stall_ms) {
            return Err(CreditError::Stalled {
                waited_ms,
                bound_ms: self.stall_ms,
            });
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grants_stop_at_the_credit_count_and_release_frees_one() {
        let mut l = GrantLedger::new(1 << 20, 2).unwrap();
        assert_eq!(l.grant(), Ok(0));
        assert_eq!(l.grant(), Ok(1));
        assert_eq!(l.grant(), Err(CreditError::NoCredit));
        assert_eq!(l.byte_bound(), 2 << 20);
        l.posted(0, 0, 1 << 20).unwrap();
        // A granted but unposted window cannot be released; a posted one can.
        assert_eq!(l.released(1), Err(CreditError::NotPosted { seq: 1 }));
        l.released(0).unwrap();
        assert_eq!(l.grant(), Ok(2));
        assert_eq!(l.outstanding(), 2);
    }

    #[test]
    fn duplicate_never_granted_overwindow_and_overlap_abort() {
        let mut l = GrantLedger::new(4096, 4).unwrap();
        let a = l.grant().unwrap();
        let b = l.grant().unwrap();
        l.posted(a, 0, 4096).unwrap();
        assert_eq!(
            l.posted(a, 4096, 10),
            Err(CreditError::NotGranted { seq: a })
        );
        assert_eq!(
            l.posted(9, 4096, 10),
            Err(CreditError::NotGranted { seq: 9 })
        );
        assert_eq!(
            l.posted(b, 4096, 4097),
            Err(CreditError::OverWindow {
                len: 4097,
                window: 4096
            })
        );
        assert_eq!(
            l.posted(b, 100, 10),
            Err(CreditError::Offset {
                expected: 4096,
                got: 100
            })
        );
        // The paired positive: the right post is accepted.
        l.posted(b, 4096, 10).unwrap();
    }

    #[test]
    fn sender_writes_granted_windows_once_and_stalls_after_the_bound() {
        let mut s = SenderWindows::new(DEFAULT_STALL_MS).unwrap();
        s.granted(0).unwrap();
        s.granted(1).unwrap();
        assert_eq!(s.granted(1), Err(CreditError::NotGranted { seq: 1 }));
        assert_eq!(s.take(0), Ok(Some(0)));
        assert_eq!(s.take(0), Ok(Some(1)));
        assert_eq!(s.take(2_000), Ok(None)); // at the bound: still waiting
        assert_eq!(
            s.take(2_001),
            Err(CreditError::Stalled {
                waited_ms: 2_001,
                bound_ms: 2_000
            })
        );
        assert_eq!(SenderWindows::new(99).err(), Some(CreditError::BadConfig));
        assert_eq!(
            SenderWindows::new(30_001).err(),
            Some(CreditError::BadConfig)
        );
        assert!(SenderWindows::new(100).is_ok() && SenderWindows::new(30_000).is_ok());
        assert_eq!(GrantLedger::new(0, 1).err(), Some(CreditError::BadConfig));
        assert_eq!(
            GrantLedger::new(4096, 0).err(),
            Some(CreditError::BadConfig)
        );
    }

    fn sample() -> WindowHeader {
        WindowHeader {
            flags: HAS_CRC,
            stream_id: 7,
            execution_gen: 3,
            window_seq: 0,
            class: 0x0401,
            logical_offset: 0,
            payload_len: 4096,
            crc32c: 0xDEAD_BEEF,
        }
    }

    #[test]
    fn round_trip_and_optional_bits() {
        let h = sample();
        assert_eq!(WindowHeader::decode(&h.encode(), MAX_WINDOW), Ok(h));
        // An optional bit (8-15) is ignored, not refused.
        let mut b = h.encode();
        b[7] = 0x80;
        assert_eq!(
            WindowHeader::decode(&b, MAX_WINDOW).map(|d| d.flags),
            Ok(h.flags | 0x8000)
        );
    }

    #[test]
    fn window_bound_is_the_negotiated_size() {
        let h = sample();
        assert!(WindowHeader::decode(&h.encode(), 4096).is_ok());
        assert_eq!(
            WindowHeader::decode(&h.encode(), 4095),
            Err(HeaderError::Oversize {
                payload_len: 4096,
                window: 4095
            })
        );
    }

    // #591 B1: the ring is reused for a long in-order stream; every window goes through grant, post, release, and the
    // outstanding count and offsets stay right.
    #[test]
    fn ring_reuse_over_a_long_in_order_stream() {
        let mut l = GrantLedger::new(1000, 3).unwrap();
        let mut off = 0u64;
        for want in 0..100u32 {
            assert_eq!(l.check_grant(), Ok(()));
            let seq = l.grant().unwrap();
            assert_eq!(seq, want);
            l.posted(seq, off, 1000).unwrap();
            off += 1000;
            l.released(seq).unwrap();
            assert_eq!(l.outstanding(), 0);
        }
        // with all three credits outstanding, the fourth grant waits
        for _ in 0..3 {
            l.grant().unwrap();
        }
        assert_eq!(l.check_grant(), Err(CreditError::NoCredit));
        assert_eq!(l.grant(), Err(CreditError::NoCredit));
        assert_eq!(l.outstanding(), 3);
    }

    // #591 B1: a credit is reused in grant order. With window 1 released before window 0, the next grant (seq 2, slot
    // 0) waits for window 0's slot; no slot is overwritten and the grant does not burn a sequence number.
    #[test]
    fn an_out_of_order_release_waits_for_the_oldest_slot() {
        let mut l = GrantLedger::new(4096, 2).unwrap();
        assert_eq!(l.grant(), Ok(0));
        assert_eq!(l.grant(), Ok(1));
        l.posted(0, 0, 4096).unwrap();
        l.posted(1, 4096, 4096).unwrap();
        l.released(1).unwrap();
        assert_eq!(l.outstanding(), 1);
        // slot 0 is still held by window 0
        assert_eq!(l.check_grant(), Err(CreditError::NoCredit));
        assert_eq!(l.grant(), Err(CreditError::NoCredit));
        assert_eq!(l.outstanding(), 1);
        // the paired positive: once window 0 is released, the grant is seq 2 (no number burned)
        l.released(0).unwrap();
        assert_eq!(l.check_grant(), Ok(()));
        assert_eq!(l.grant(), Ok(2));
        assert_eq!(l.outstanding(), 1);
    }

    // #591 B1: a seq that shares a ring slot with the outstanding window is refused in both directions: a newer seq that
    // was never granted, and an older seq whose slot now holds a newer window. The outstanding window still works.
    #[test]
    fn a_seq_sharing_a_slot_is_refused_both_ways() {
        let mut l = GrantLedger::new(4096, 2).unwrap();
        let a = l.grant().unwrap(); // 0, slot 0
        assert_eq!(
            l.posted(a + 2, 0, 10),
            Err(CreditError::NotGranted { seq: 2 })
        );
        l.posted(a, 0, 4096).unwrap();
        assert_eq!(l.released(a + 2), Err(CreditError::NotPosted { seq: 2 }));
        l.released(a).unwrap();
        let b = l.grant().unwrap(); // 1, slot 1
        let c = l.grant().unwrap(); // 2, slot 0 again
        assert_eq!((b, c), (1, 2));
        // the old window 0 is gone: its slot holds window 2
        assert_eq!(
            l.posted(a, 4096, 10),
            Err(CreditError::NotGranted { seq: 0 })
        );
        assert_eq!(l.released(a), Err(CreditError::NotPosted { seq: 0 }));
        // the paired positive: windows 1 and 2 post and release
        l.posted(b, 4096, 10).unwrap();
        l.posted(c, 4106, 10).unwrap();
        l.released(b).unwrap();
        l.released(c).unwrap();
        assert_eq!(l.outstanding(), 0);
    }

    // #591 review M3: at the end of the sequence space `check_grant` agrees with `grant` (Exhausted), so a caller that
    // checked first is never surprised after taking a buffer.
    #[test]
    fn check_grant_agrees_with_grant_at_the_end_of_the_sequence_space() {
        let mut l = GrantLedger::new(4096, 4).unwrap();
        l.next_seq = u32::MAX - 1;
        assert_eq!(l.check_grant(), Ok(()));
        assert_eq!(l.grant(), Ok(u32::MAX - 1));
        assert_eq!(l.check_grant(), Err(CreditError::Exhausted));
        assert_eq!(l.grant(), Err(CreditError::Exhausted));
        assert_eq!(l.outstanding(), 1);
    }
}
