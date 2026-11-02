//! Owned-buffer framed payload channel (SEAM-09 §3.13 phase 1, §3.9 rules): one stream, windows framed by the v1
//! window header. The receiver-granted credit loop (§3.9) arrives with WP-M0-13 PR 2; this module frames, checks and
//! bounds the windows of one stream.

use std::io::{self, Read, Write};

use crate::window::{
    ABORT, END_OF_STREAM, HAS_CRC, HEADER_LEN, HeaderError, LOAN, MAX_WINDOW, WindowHeader,
};

/// CRC-32C of a payload. [`Crc32c`] is the product implementation; the trait stays so that a test can inject a
/// reference and check one against the other (SEAM-09 0.10 §3.18).
pub trait WindowCrc {
    fn crc32c(&self, data: &[u8]) -> u32;
}

/// The product per-window CRC-32C: SEAM-04 OD-PF-02's `nv_stx_format::crc32c`, the one CRC32C of the workspace
/// (`crc-fast`, hardware CRC selected at run time). Zero-sized; one indirect call per window, never per byte. An
/// integrity check of the transport only: never validation, which is the permit's SHA-256 (SEAM-09 OD-TR-03).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Crc32c;

impl WindowCrc for Crc32c {
    fn crc32c(&self, data: &[u8]) -> u32 {
        nv_stx_format::crc32c::crc32c(data)
    }
}

/// What a stream carries, fixed when the channel is bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamBinding {
    pub stream_id: u64,
    pub execution_gen: u64,
    /// SEAM-02 payload-class code (0x0401-0x0404).
    pub class: u16,
    /// Negotiated window size in bytes, at most [`MAX_WINDOW`].
    pub window: u32,
}

/// Why a stream stopped. After any error the stream is terminated: later calls return [`ChannelError::Terminated`].
#[derive(Debug, PartialEq, Eq)]
pub enum ChannelError {
    Io(io::ErrorKind),
    Header(HeaderError),
    WrongStream {
        got: u64,
    },
    WrongGeneration {
        got: u64,
    },
    WrongClass {
        got: u16,
    },
    /// A duplicate, gap or overlap in `window_seq`.
    Sequence {
        expected: u32,
        got: u32,
    },
    /// `logical_offset` is not contiguous.
    Offset {
        expected: u64,
        got: u64,
    },
    CrcMismatch,
    /// `HAS_CRC` set but this reader has no CRC-32C implementation: refused, never accepted unchecked.
    CrcUnverifiable,
    /// Phase 2 loans are off in this build (SEAM-09 INV-TR-30).
    LoanRefused,
    /// The peer aborted the stream.
    Aborted,
    /// A window larger than the caller's buffer.
    BufferTooSmall {
        need: u32,
        have: usize,
    },
    /// The payload exceeds the stream's window (sender side).
    PayloadTooLarge {
        len: usize,
        window: u32,
    },
    /// The stream already ended with `END_OF_STREAM`.
    Ended,
    Terminated,
}

impl From<io::Error> for ChannelError {
    fn from(e: io::Error) -> Self {
        ChannelError::Io(e.kind())
    }
}

/// One received window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Received {
    pub len: usize,
    pub window_seq: u32,
    pub logical_offset: u64,
    pub end_of_stream: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Open,
    Ended,
    Terminated,
}

/// The sending end of one stream.
pub struct Writer<'c, W: Write> {
    w: W,
    b: StreamBinding,
    crc: Option<&'c dyn WindowCrc>,
    seq: u32,
    offset: u64,
    phase: Phase,
}

impl<'c, W: Write> Writer<'c, W> {
    pub fn new(w: W, b: StreamBinding, crc: Option<&'c dyn WindowCrc>) -> Self {
        Self {
            w,
            b,
            crc,
            seq: 0,
            offset: 0,
            phase: Phase::Open,
        }
    }

    /// Sends one window; `last` marks the end of the stream.
    pub fn send(&mut self, payload: &[u8], last: bool) -> Result<(), ChannelError> {
        match self.phase {
            Phase::Open => {}
            Phase::Ended => return Err(ChannelError::Ended),
            Phase::Terminated => return Err(ChannelError::Terminated),
        }
        let window = self.b.window.min(MAX_WINDOW);
        let len = u32::try_from(payload.len())
            .ok()
            .filter(|l| *l <= window)
            .ok_or(ChannelError::PayloadTooLarge {
                len: payload.len(),
                window,
            })?;
        let mut flags = if last { END_OF_STREAM } else { 0 };
        let crc32c = match self.crc {
            Some(c) => {
                flags |= HAS_CRC;
                c.crc32c(payload)
            }
            None => 0,
        };
        let h = WindowHeader {
            flags,
            stream_id: self.b.stream_id,
            execution_gen: self.b.execution_gen,
            window_seq: self.seq,
            class: self.b.class,
            logical_offset: self.offset,
            payload_len: len,
            crc32c,
        };
        let next_offset = self.offset.checked_add(u64::from(len));
        let next_seq = self.seq.checked_add(1);
        let r = (|| {
            self.w.write_all(&h.encode())?;
            self.w.write_all(payload)?;
            self.w.flush()
        })();
        match (r, next_offset, next_seq) {
            (Ok(()), Some(o), Some(s)) => {
                self.offset = o;
                self.seq = s;
                if last {
                    self.phase = Phase::Ended;
                }
                Ok(())
            }
            (Err(e), ..) => {
                self.phase = Phase::Terminated;
                Err(e.into())
            }
            // Offset or sequence space exhausted: the stream cannot continue.
            _ => {
                self.phase = Phase::Terminated;
                Err(ChannelError::Terminated)
            }
        }
    }

    pub fn into_inner(self) -> W {
        self.w
    }
}

/// The receiving end of one stream. It reads at most one window at a time into the caller's buffer, so it never
/// buffers more than one window of an object.
pub struct Reader<'c, R: Read> {
    r: R,
    b: StreamBinding,
    crc: Option<&'c dyn WindowCrc>,
    seq: u32,
    offset: u64,
    phase: Phase,
}

impl<'c, R: Read> Reader<'c, R> {
    pub fn new(r: R, b: StreamBinding, crc: Option<&'c dyn WindowCrc>) -> Self {
        Self {
            r,
            b,
            crc,
            seq: 0,
            offset: 0,
            phase: Phase::Open,
        }
    }

    /// Receives the next window into `buf`.
    pub fn recv(&mut self, buf: &mut [u8]) -> Result<Received, ChannelError> {
        match self.phase {
            Phase::Open => {}
            Phase::Ended => return Err(ChannelError::Ended),
            Phase::Terminated => return Err(ChannelError::Terminated),
        }
        let r = self.recv_inner(buf);
        match &r {
            Ok(got) if got.end_of_stream => self.phase = Phase::Ended,
            Ok(_) => {}
            Err(_) => self.phase = Phase::Terminated,
        }
        r
    }

    fn recv_inner(&mut self, buf: &mut [u8]) -> Result<Received, ChannelError> {
        let mut hb = [0u8; HEADER_LEN];
        self.r.read_exact(&mut hb)?;
        let h = WindowHeader::decode(&hb, self.b.window).map_err(ChannelError::Header)?;
        // SEAM-09 INV-TR-28: a channel serves exactly one bound stream; anything else aborts it.
        if h.stream_id != self.b.stream_id {
            return Err(ChannelError::WrongStream { got: h.stream_id });
        }
        if h.execution_gen != self.b.execution_gen {
            return Err(ChannelError::WrongGeneration {
                got: h.execution_gen,
            });
        }
        if h.flags & ABORT != 0 {
            return Err(ChannelError::Aborted);
        }
        // SEAM-09 INV-TR-30: loans stay off until M1 qualification.
        if h.flags & LOAN != 0 {
            return Err(ChannelError::LoanRefused);
        }
        if h.class != self.b.class {
            return Err(ChannelError::WrongClass { got: h.class });
        }
        // SEAM-09 INV-TR-15: a duplicate, gap or overlap in window_seq aborts the stream.
        if h.window_seq != self.seq {
            return Err(ChannelError::Sequence {
                expected: self.seq,
                got: h.window_seq,
            });
        }
        if h.logical_offset != self.offset {
            return Err(ChannelError::Offset {
                expected: self.offset,
                got: h.logical_offset,
            });
        }
        let len = h.payload_len as usize;
        if len > buf.len() {
            return Err(ChannelError::BufferTooSmall {
                need: h.payload_len,
                have: buf.len(),
            });
        }
        self.r.read_exact(&mut buf[..len])?;
        if h.flags & HAS_CRC != 0 {
            let c = self.crc.ok_or(ChannelError::CrcUnverifiable)?;
            if c.crc32c(&buf[..len]) != h.crc32c {
                return Err(ChannelError::CrcMismatch);
            }
        }
        self.seq = self.seq.checked_add(1).ok_or(ChannelError::Terminated)?;
        self.offset = self
            .offset
            .checked_add(u64::from(h.payload_len))
            .ok_or(ChannelError::Terminated)?;
        Ok(Received {
            len,
            window_seq: h.window_seq,
            logical_offset: h.logical_offset,
            end_of_stream: h.flags & END_OF_STREAM != 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Crc;
    impl WindowCrc for Crc {
        fn crc32c(&self, data: &[u8]) -> u32 {
            crc32c::crc32c(data)
        }
    }

    const B: StreamBinding = StreamBinding {
        stream_id: 7,
        execution_gen: 3,
        class: 0x0401,
        window: 64 << 10,
    };

    fn stream(windows: &[&[u8]], crc: Option<&dyn WindowCrc>) -> Vec<u8> {
        let mut w = Writer::new(Vec::new(), B, crc);
        for (i, p) in windows.iter().enumerate() {
            w.send(p, i + 1 == windows.len()).unwrap();
        }
        w.into_inner()
    }

    fn header_at(bytes: &mut [u8], frame: usize, frame_len: usize) -> &mut [u8] {
        &mut bytes[frame * frame_len..frame * frame_len + HEADER_LEN]
    }

    #[test]
    fn round_trip_with_crc() {
        let a = vec![1u8; 1000];
        let b = vec![2u8; 3000];
        let bytes = stream(&[&a, &b], Some(&Crc));
        let mut r = Reader::new(&bytes[..], B, Some(&Crc));
        let mut buf = vec![0u8; B.window as usize];
        let x = r.recv(&mut buf).unwrap();
        assert_eq!(
            (x.len, x.window_seq, x.logical_offset, x.end_of_stream),
            (1000, 0, 0, false)
        );
        assert_eq!(&buf[..1000], &a[..]);
        let y = r.recv(&mut buf).unwrap();
        assert_eq!(
            (y.len, y.window_seq, y.logical_offset, y.end_of_stream),
            (3000, 1, 1000, true)
        );
        assert_eq!(&buf[..3000], &b[..]);
        assert_eq!(r.recv(&mut buf), Err(ChannelError::Ended));
    }

    #[test]
    fn crc_is_checked_and_fails_closed_without_a_checker() {
        let p = vec![9u8; 512];
        let mut bytes = stream(&[&p], Some(&Crc));
        let mut buf = vec![0u8; 512];
        // A reader without a CRC implementation refuses a HAS_CRC frame.
        assert_eq!(
            Reader::new(&bytes[..], B, None).recv(&mut buf),
            Err(ChannelError::CrcUnverifiable)
        );
        // A flipped payload byte fails the check.
        bytes[HEADER_LEN] ^= 1;
        assert_eq!(
            Reader::new(&bytes[..], B, Some(&Crc)).recv(&mut buf),
            Err(ChannelError::CrcMismatch)
        );
        // A frame without HAS_CRC needs no checker (the paired positive).
        let plain = stream(&[&p], None);
        assert!(Reader::new(&plain[..], B, None).recv(&mut buf).is_ok());
    }

    #[test]
    fn duplicate_gap_and_overlap_abort_the_stream() {
        let p = vec![5u8; 100];
        let frame = HEADER_LEN + 100;
        let good = stream(&[&p, &p, &p], None);
        let mut buf = vec![0u8; 100];
        // Duplicate: frame 1 repeats window_seq 0.
        let mut dup = good.clone();
        header_at(&mut dup, 1, frame)[24..28].copy_from_slice(&0u32.to_le_bytes());
        let mut r = Reader::new(&dup[..], B, None);
        assert!(r.recv(&mut buf).is_ok());
        assert_eq!(
            r.recv(&mut buf),
            Err(ChannelError::Sequence {
                expected: 1,
                got: 0
            })
        );
        assert_eq!(r.recv(&mut buf), Err(ChannelError::Terminated));
        // Gap: frame 1 claims window_seq 2.
        let mut gap = good.clone();
        header_at(&mut gap, 1, frame)[24..28].copy_from_slice(&2u32.to_le_bytes());
        let mut r = Reader::new(&gap[..], B, None);
        assert!(r.recv(&mut buf).is_ok());
        assert_eq!(
            r.recv(&mut buf),
            Err(ChannelError::Sequence {
                expected: 1,
                got: 2
            })
        );
        // Overlap: frame 1 starts inside frame 0.
        let mut overlap = good.clone();
        header_at(&mut overlap, 1, frame)[32..40].copy_from_slice(&50u64.to_le_bytes());
        let mut r = Reader::new(&overlap[..], B, None);
        assert!(r.recv(&mut buf).is_ok());
        assert_eq!(
            r.recv(&mut buf),
            Err(ChannelError::Offset {
                expected: 100,
                got: 50
            })
        );
        // The unmodified stream reads through (paired positive).
        let mut r = Reader::new(&good[..], B, None);
        for _ in 0..3 {
            assert!(r.recv(&mut buf).is_ok());
        }
    }

    #[test]
    fn wrong_stream_generation_class_loan_and_abort_are_refused() {
        let p = vec![1u8; 10];
        let mut buf = vec![0u8; 10];
        let reader = |bytes: &[u8]| {
            let mut r = Reader::new(bytes, B, None);
            r.recv(&mut [0u8; 10])
        };
        let edit = |off: usize, val: &[u8]| {
            let mut b = stream(&[&p], None);
            b[off..off + val.len()].copy_from_slice(val);
            b
        };
        assert_eq!(
            reader(&edit(8, &8u64.to_le_bytes())),
            Err(ChannelError::WrongStream { got: 8 })
        );
        assert_eq!(
            reader(&edit(16, &4u64.to_le_bytes())),
            Err(ChannelError::WrongGeneration { got: 4 })
        );
        assert_eq!(
            reader(&edit(28, &0x0402u16.to_le_bytes())),
            Err(ChannelError::WrongClass { got: 0x0402 })
        );
        assert_eq!(
            reader(&edit(6, &LOAN.to_le_bytes())),
            Err(ChannelError::LoanRefused)
        );
        assert_eq!(
            reader(&edit(6, &ABORT.to_le_bytes())),
            Err(ChannelError::Aborted)
        );
        let ok = stream(&[&p], None);
        assert!(Reader::new(&ok[..], B, None).recv(&mut buf).is_ok());
    }

    #[test]
    fn bounds_window_and_buffer() {
        // The sender refuses a payload above the window; the reader refuses a frame above its buffer.
        let mut w = Writer::new(Vec::new(), B, None);
        assert_eq!(
            w.send(&vec![0u8; B.window as usize + 1], false),
            Err(ChannelError::PayloadTooLarge {
                len: B.window as usize + 1,
                window: B.window
            })
        );
        let p = vec![0u8; 4096];
        let bytes = stream(&[&p], None);
        let mut small = vec![0u8; 4095];
        assert_eq!(
            Reader::new(&bytes[..], B, None).recv(&mut small),
            Err(ChannelError::BufferTooSmall {
                need: 4096,
                have: 4095
            })
        );
        // A reader bound to a smaller window refuses the frame at the header (never reads the payload).
        let narrow = StreamBinding { window: 1024, ..B };
        assert!(matches!(
            Reader::new(&bytes[..], narrow, None).recv(&mut vec![0u8; 8192]),
            Err(ChannelError::Header(HeaderError::Oversize { .. }))
        ));
    }

    #[test]
    fn truncated_stream_is_an_io_error_not_a_window() {
        let p = vec![3u8; 100];
        let bytes = stream(&[&p], None);
        let mut buf = vec![0u8; 100];
        assert_eq!(
            Reader::new(&bytes[..bytes.len() - 1], B, None).recv(&mut buf),
            Err(ChannelError::Io(io::ErrorKind::UnexpectedEof))
        );
    }
}
