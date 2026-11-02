//! One payload channel, many streams (SEAM-09 §3.13): the writer mux and the reader demux. Pure over any
//! `std::io::Write`/`Read`, with no socket code (the same rule as [`super::channel`]), and no allocation per window.
//!
//! SEAM-09 §3.13 "Sockets" and "Namespace scope": one connection per (control session, namespace) carries framed
//! windows, and the window header's `stream_id` selects the stream. The rules here:
//! - **Per stream:** window sequence, offset, class, generation and CRC are per-stream rules (§3.9). A refused window
//!   aborts only its own stream (`StreamAbort`). Its payload is drained first, so the channel's framing survives and the
//!   other streams continue. A `stream_id` not opened on this channel (for example another namespace's) is refused the
//!   same way (INV-TR-28).
//! - **Per channel:** an I/O error, or a header that does not decode (framing lost), terminates the channel and with it
//!   every stream.
//! - **Writer:** [`MuxWriter::send_batch`] validates a whole batch before writing any byte. It then sends header and
//!   payload slices with `write_vectored`, never copying a payload byte, and resumes partial writes. A write error
//!   terminates the channel, because no frame boundary is known after a partial write.

use std::collections::BTreeMap;
use std::io::{IoSlice, Read, Write};

use super::channel::{ChannelError, Received, StreamBinding, WindowCrc};
use crate::window::{ABORT, END_OF_STREAM, HAS_CRC, HEADER_LEN, LOAN, MAX_WINDOW, WindowHeader};

/// The most frames one [`MuxWriter::send_batch`] takes.
pub const MAX_BATCH: usize = 64;

/// One window to send.
#[derive(Clone, Copy, Debug)]
pub struct Frame<'p> {
    pub stream_id: u64,
    pub payload: &'p [u8],
    /// `END_OF_STREAM`: the stream's last window.
    pub last: bool,
}

/// Why the mux or demux refused, or why the channel is gone.
#[derive(Debug, PartialEq, Eq)]
pub enum MuxError {
    /// The channel is broken (I/O error, or a header that does not decode); every stream is terminated.
    Channel(ChannelError),
    /// The channel was already terminated by an earlier error.
    Terminated,
    /// A batch was refused before any byte was written: `stream_id`'s frame breaks a rule.
    Refused { stream_id: u64, error: ChannelError },
    /// A batch of more than [`MAX_BATCH`] frames.
    BatchTooLarge { frames: usize, max: usize },
    /// `open` of a stream already open on this channel.
    DuplicateStream { stream_id: u64 },
    /// `open` of a stream whose window exceeds the channel's bound, or a bound outside `1..=MAX_WINDOW`.
    WindowAboveChannel { window: u32, channel: u32 },
    /// `recv` with a buffer shorter than the channel's bound; nothing was read.
    BufferTooSmall { need: u32, have: usize },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Open,
    Ended,
    Aborted,
}

#[derive(Clone, Copy, Debug)]
struct TxStream {
    b: StreamBinding,
    seq: u32,
    offset: u64,
    phase: Phase,
}

/// The sending end of one channel: many streams, batched writes.
pub struct MuxWriter<'c, W: Write> {
    w: W,
    crc: Option<&'c dyn WindowCrc>,
    streams: BTreeMap<u64, TxStream>,
    broken: bool,
}

impl<'c, W: Write> MuxWriter<'c, W> {
    pub fn new(w: W, crc: Option<&'c dyn WindowCrc>) -> Self {
        Self {
            w,
            crc,
            streams: BTreeMap::new(),
            broken: false,
        }
    }

    /// Register a stream on this channel.
    ///
    /// # Errors
    /// [`MuxError::DuplicateStream`], or [`MuxError::Terminated`] on a broken channel.
    pub fn open(&mut self, b: StreamBinding) -> Result<(), MuxError> {
        if self.broken {
            return Err(MuxError::Terminated);
        }
        if self.streams.contains_key(&b.stream_id) {
            return Err(MuxError::DuplicateStream {
                stream_id: b.stream_id,
            });
        }
        self.streams.insert(
            b.stream_id,
            TxStream {
                b,
                seq: 0,
                offset: 0,
                phase: Phase::Open,
            },
        );
        Ok(())
    }

    /// True once a write error broke the channel.
    pub fn is_terminated(&self) -> bool {
        self.broken
    }

    /// Send up to [`MAX_BATCH`] windows. Every frame is checked first, and a refusal sends nothing; then the headers
    /// and payloads leave in as few `write_vectored` calls as the writer accepts.
    ///
    /// # Errors
    /// [`MuxError::Refused`] or [`MuxError::BatchTooLarge`] (nothing written); [`MuxError::Channel`] on a write
    /// error, after which the channel and every stream are terminated.
    pub fn send_batch(&mut self, frames: &[Frame<'_>]) -> Result<(), MuxError> {
        if self.broken {
            return Err(MuxError::Terminated);
        }
        if frames.len() > MAX_BATCH {
            return Err(MuxError::BatchTooLarge {
                frames: frames.len(),
                max: MAX_BATCH,
            });
        }
        // Validate and build every header against a scratch copy of the per-stream state.
        let mut headers = [[0u8; HEADER_LEN]; MAX_BATCH];
        let mut next: [Option<(u64, TxStream)>; MAX_BATCH] = [None; MAX_BATCH];
        let mut used = 0usize;
        for (i, f) in frames.iter().enumerate() {
            let refuse = |error| MuxError::Refused {
                stream_id: f.stream_id,
                error,
            };
            let at = next[..used]
                .iter()
                .position(|s| s.is_some_and(|(id, _)| id == f.stream_id));
            let mut s = match at.and_then(|a| next[a]) {
                Some((_, s)) => s,
                None => *self
                    .streams
                    .get(&f.stream_id)
                    .ok_or(refuse(ChannelError::WrongStream { got: f.stream_id }))?,
            };
            match s.phase {
                Phase::Open => {}
                Phase::Ended => return Err(refuse(ChannelError::Ended)),
                Phase::Aborted => return Err(refuse(ChannelError::Terminated)),
            }
            let window = s.b.window.min(MAX_WINDOW);
            let len = u32::try_from(f.payload.len())
                .ok()
                .filter(|l| *l <= window)
                .ok_or(refuse(ChannelError::PayloadTooLarge {
                    len: f.payload.len(),
                    window,
                }))?;
            let mut flags = if f.last { END_OF_STREAM } else { 0 };
            let crc32c = match self.crc {
                Some(c) => {
                    flags |= HAS_CRC;
                    c.crc32c(f.payload)
                }
                None => 0,
            };
            headers[i] = WindowHeader {
                flags,
                stream_id: f.stream_id,
                execution_gen: s.b.execution_gen,
                window_seq: s.seq,
                class: s.b.class,
                logical_offset: s.offset,
                payload_len: len,
                crc32c,
            }
            .encode();
            // SEAM-09 INV-TR-15: window_seq and logical_offset advance per stream, exactly once per window.
            s.seq = s
                .seq
                .checked_add(1)
                .ok_or(refuse(ChannelError::Terminated))?;
            s.offset = s
                .offset
                .checked_add(u64::from(len))
                .ok_or(refuse(ChannelError::Terminated))?;
            if f.last {
                s.phase = Phase::Ended;
            }
            match at {
                Some(a) => next[a] = Some((f.stream_id, s)),
                None => {
                    next[used] = Some((f.stream_id, s));
                    used += 1;
                }
            }
        }
        // Write: header and payload slices, no copy; resume partial writes.
        let mut slices = [IoSlice::new(&[]); 2 * MAX_BATCH];
        for (i, f) in frames.iter().enumerate() {
            slices[2 * i] = IoSlice::new(&headers[i]);
            slices[2 * i + 1] = IoSlice::new(f.payload);
        }
        let mut rest: &mut [IoSlice<'_>] = &mut slices[..2 * frames.len()];
        let r = (|| {
            while rest.iter().any(|s| !s.is_empty()) {
                let n = self.w.write_vectored(rest)?;
                if n == 0 {
                    return Err(std::io::Error::from(std::io::ErrorKind::WriteZero));
                }
                IoSlice::advance_slices(&mut rest, n);
            }
            self.w.flush()
        })();
        if let Err(e) = r {
            self.broken = true;
            for s in self.streams.values_mut() {
                s.phase = Phase::Aborted;
            }
            return Err(MuxError::Channel(e.into()));
        }
        for (id, s) in next[..used].iter().flatten() {
            self.streams.insert(*id, *s);
        }
        Ok(())
    }

    pub fn into_inner(self) -> W {
        self.w
    }
}

#[derive(Clone, Copy, Debug)]
struct RxStream {
    b: StreamBinding,
    seq: u32,
    offset: u64,
    phase: Phase,
}

/// What [`Demux::recv`] produced.
#[derive(Debug, PartialEq, Eq)]
pub enum Delivery {
    /// An accepted window: its bytes are the first `received.len` bytes of the caller's buffer.
    Window { stream_id: u64, received: Received },
    /// `stream_id`'s window was refused and drained; the stream is aborted (SEAM-08 `Cancel` with a TR reason is the
    /// caller's to send). The buffer's contents are not data.
    StreamAborted {
        stream_id: u64,
        reason: ChannelError,
    },
}

/// The receiving end of one channel: windows of many streams, one at a time into the caller's buffer.
pub struct Demux<'c, R: Read> {
    r: R,
    crc: Option<&'c dyn WindowCrc>,
    channel_window: u32,
    streams: BTreeMap<u64, RxStream>,
    broken: bool,
}

impl<'c, R: Read> Demux<'c, R> {
    /// A demux whose windows are at most `channel_window` bytes (`1..=MAX_WINDOW`).
    ///
    /// # Errors
    /// [`MuxError::WindowAboveChannel`] for a bound outside `1..=MAX_WINDOW`.
    pub fn new(
        r: R,
        channel_window: u32,
        crc: Option<&'c dyn WindowCrc>,
    ) -> Result<Self, MuxError> {
        if channel_window == 0 || channel_window > MAX_WINDOW {
            return Err(MuxError::WindowAboveChannel {
                window: channel_window,
                channel: MAX_WINDOW,
            });
        }
        Ok(Self {
            r,
            crc,
            channel_window,
            streams: BTreeMap::new(),
            broken: false,
        })
    }

    /// Register a stream on this channel.
    ///
    /// # Errors
    /// [`MuxError::DuplicateStream`]; [`MuxError::WindowAboveChannel`] when the stream's window exceeds the channel's
    /// bound; [`MuxError::Terminated`] on a broken channel.
    pub fn open(&mut self, b: StreamBinding) -> Result<(), MuxError> {
        if self.broken {
            return Err(MuxError::Terminated);
        }
        if b.window > self.channel_window {
            return Err(MuxError::WindowAboveChannel {
                window: b.window,
                channel: self.channel_window,
            });
        }
        if self.streams.contains_key(&b.stream_id) {
            return Err(MuxError::DuplicateStream {
                stream_id: b.stream_id,
            });
        }
        self.streams.insert(
            b.stream_id,
            RxStream {
                b,
                seq: 0,
                offset: 0,
                phase: Phase::Open,
            },
        );
        Ok(())
    }

    /// True once the channel is broken.
    pub fn is_terminated(&self) -> bool {
        self.broken
    }

    /// Receive the next window into `buf`, which must hold the channel's bound.
    ///
    /// # Errors
    /// [`MuxError::BufferTooSmall`] (nothing read); [`MuxError::Channel`] when the channel breaks, then
    /// [`MuxError::Terminated`] on every later call.
    pub fn recv(&mut self, buf: &mut [u8]) -> Result<Delivery, MuxError> {
        if self.broken {
            return Err(MuxError::Terminated);
        }
        if buf.len() < self.channel_window as usize {
            return Err(MuxError::BufferTooSmall {
                need: self.channel_window,
                have: buf.len(),
            });
        }
        match self.read_frame(buf) {
            Ok(h) => Ok(self.judge(&h, buf)),
            Err(e) => {
                self.broken = true;
                for s in self.streams.values_mut() {
                    s.phase = Phase::Aborted;
                }
                Err(MuxError::Channel(e))
            }
        }
    }

    /// Reads one header and its whole payload: after this the channel is at the next frame boundary.
    fn read_frame(&mut self, buf: &mut [u8]) -> Result<WindowHeader, ChannelError> {
        let mut hb = [0u8; HEADER_LEN];
        self.r.read_exact(&mut hb)?;
        // The stream is unknown until the header is read, so the channel's bound decodes it; a payload_len above that
        // bound is a header that does not decode (framing cannot be trusted).
        let h = WindowHeader::decode(&hb, self.channel_window).map_err(ChannelError::Header)?;
        self.r.read_exact(&mut buf[..h.payload_len as usize])?;
        Ok(h)
    }

    /// The per-stream rules, applied after the frame was fully read.
    fn judge(&mut self, h: &WindowHeader, buf: &[u8]) -> Delivery {
        let stream_id = h.stream_id;
        let aborted = |reason| Delivery::StreamAborted { stream_id, reason };
        // SEAM-09 INV-TR-28: a stream_id not opened on this channel (another namespace's, or none) is refused.
        let Some(s) = self.streams.get_mut(&stream_id) else {
            return aborted(ChannelError::WrongStream { got: stream_id });
        };
        match s.phase {
            Phase::Open => {}
            Phase::Ended => return aborted(ChannelError::Ended),
            Phase::Aborted => return aborted(ChannelError::Terminated),
        }
        let len = h.payload_len as usize;
        let refusal = if h.execution_gen != s.b.execution_gen {
            Some(ChannelError::WrongGeneration {
                got: h.execution_gen,
            })
        } else if h.flags & ABORT != 0 {
            Some(ChannelError::Aborted)
        } else if h.flags & LOAN != 0 {
            // SEAM-09 INV-TR-30: loans stay off until M1 qualification.
            Some(ChannelError::LoanRefused)
        } else if h.class != s.b.class {
            Some(ChannelError::WrongClass { got: h.class })
        } else if h.window_seq != s.seq {
            // SEAM-09 INV-TR-15: a duplicate, gap or overlap in window_seq aborts the stream.
            Some(ChannelError::Sequence {
                expected: s.seq,
                got: h.window_seq,
            })
        } else if h.logical_offset != s.offset {
            Some(ChannelError::Offset {
                expected: s.offset,
                got: h.logical_offset,
            })
        } else if h.payload_len > s.b.window {
            Some(ChannelError::PayloadTooLarge {
                len,
                window: s.b.window,
            })
        } else if h.flags & HAS_CRC != 0 {
            match self.crc {
                None => Some(ChannelError::CrcUnverifiable),
                Some(c) if c.crc32c(&buf[..len]) != h.crc32c => Some(ChannelError::CrcMismatch),
                Some(_) => None,
            }
        } else {
            None
        };
        if let Some(reason) = refusal {
            s.phase = Phase::Aborted;
            return aborted(reason);
        }
        let (Some(seq), Some(offset)) = (
            s.seq.checked_add(1),
            s.offset.checked_add(u64::from(h.payload_len)),
        ) else {
            s.phase = Phase::Aborted;
            return aborted(ChannelError::Terminated);
        };
        s.seq = seq;
        s.offset = offset;
        let end_of_stream = h.flags & END_OF_STREAM != 0;
        if end_of_stream {
            s.phase = Phase::Ended;
        }
        Delivery::Window {
            stream_id,
            received: Received {
                len,
                window_seq: h.window_seq,
                logical_offset: h.logical_offset,
                end_of_stream,
            },
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::super::channel::{Reader, Writer};
    use super::*;
    use std::io::Cursor;

    /// Not the v1 magic `NVTW`.
    const BAD_MAGIC: [u8; 4] = *b"ZZZZ";

    struct Crc;
    impl WindowCrc for Crc {
        fn crc32c(&self, data: &[u8]) -> u32 {
            crc32c::crc32c(data)
        }
    }

    const W: u32 = 64 << 10;

    fn b(stream_id: u64) -> StreamBinding {
        StreamBinding {
            stream_id,
            execution_gen: 3,
            class: 0x0401,
            window: W,
        }
    }

    fn f(stream_id: u64, payload: &[u8], last: bool) -> Frame<'_> {
        Frame {
            stream_id,
            payload,
            last,
        }
    }

    /// Writes the batches through a mux and returns the channel bytes.
    fn channel(streams: &[u64], batches: &[&[Frame<'_>]], crc: Option<&dyn WindowCrc>) -> Vec<u8> {
        let mut m = MuxWriter::new(Vec::new(), crc);
        for s in streams {
            m.open(b(*s)).unwrap();
        }
        for batch in batches {
            m.send_batch(batch).unwrap();
        }
        m.into_inner()
    }

    fn demux<'c>(
        bytes: &[u8],
        streams: &[u64],
        crc: Option<&'c dyn WindowCrc>,
    ) -> Demux<'c, Cursor<Vec<u8>>> {
        let mut d = Demux::new(Cursor::new(bytes.to_vec()), W, crc).unwrap();
        for s in streams {
            d.open(b(*s)).unwrap();
        }
        d
    }

    /// Every delivery until the channel's bytes run out, with the window bytes copied out.
    fn drain(d: &mut Demux<'_, Cursor<Vec<u8>>>) -> Vec<(Delivery, Vec<u8>)> {
        let mut buf = vec![0u8; W as usize];
        let mut out = vec![];
        loop {
            match d.recv(&mut buf) {
                Ok(del) => {
                    let bytes = match &del {
                        Delivery::Window { received, .. } => buf[..received.len].to_vec(),
                        Delivery::StreamAborted { .. } => vec![],
                    };
                    out.push((del, bytes));
                }
                Err(MuxError::Channel(ChannelError::Io(std::io::ErrorKind::UnexpectedEof))) => {
                    return out;
                }
                Err(e) => panic!("{e:?}"),
            }
        }
    }

    fn window(stream_id: u64, seq: u32, offset: u64, len: usize, end: bool) -> Delivery {
        Delivery::Window {
            stream_id,
            received: Received {
                len,
                window_seq: seq,
                logical_offset: offset,
                end_of_stream: end,
            },
        }
    }

    #[test]
    fn interleaved_streams_round_trip_with_and_without_crc() {
        for crc in [Some(&Crc as &dyn WindowCrc), None] {
            let bytes = channel(
                &[1, 2, 3],
                &[
                    &[f(1, b"a1", false), f(2, b"b1", false), f(1, b"a2", false)],
                    &[f(3, b"c1", true), f(2, b"b2", true), f(1, b"a3", true)],
                ],
                crc,
            );
            let got = drain(&mut demux(&bytes, &[1, 2, 3], crc));
            assert_eq!(
                got,
                vec![
                    (window(1, 0, 0, 2, false), b"a1".to_vec()),
                    (window(2, 0, 0, 2, false), b"b1".to_vec()),
                    (window(1, 1, 2, 2, false), b"a2".to_vec()),
                    (window(3, 0, 0, 2, true), b"c1".to_vec()),
                    (window(2, 1, 2, 2, true), b"b2".to_vec()),
                    (window(1, 2, 4, 2, true), b"a3".to_vec()),
                ]
            );
        }
    }

    /// The mux output for one stream is exactly what the reviewed single-stream channel writes, and each side reads the
    /// other's bytes (an oracle independent of this module).
    #[test]
    fn one_stream_interoperates_with_the_channel_writer_and_reader() {
        let windows: [&[u8]; 3] = [b"x".as_slice(), b"yy", b"zzz"];
        let mut cw = Writer::new(Vec::new(), b(9), Some(&Crc));
        for (i, w) in windows.iter().enumerate() {
            cw.send(w, i == 2).unwrap();
        }
        let from_channel = cw.into_inner();
        let frames: Vec<Frame<'_>> = windows
            .iter()
            .enumerate()
            .map(|(i, w)| f(9, w, i == 2))
            .collect();
        let from_mux = channel(&[9], &[&frames], Some(&Crc));
        assert_eq!(from_mux, from_channel);
        let mut r = Reader::new(Cursor::new(from_mux.clone()), b(9), Some(&Crc));
        let mut buf = vec![0u8; W as usize];
        for (i, w) in windows.iter().enumerate() {
            let got = r.recv(&mut buf).unwrap();
            assert_eq!(&buf[..got.len], *w);
            assert_eq!(got.end_of_stream, i == 2);
        }
        let got = drain(&mut demux(&from_channel, &[9], Some(&Crc)));
        assert_eq!(got.len(), 3);
        assert_eq!(got[2].1, b"zzz");
    }

    /// Re-encodes the header of frame `n` (each frame is a header plus `len` payload bytes) after `edit`.
    fn edit_header(
        bytes: &mut [u8],
        frame_starts: &[usize],
        n: usize,
        edit: impl FnOnce(&mut WindowHeader),
    ) {
        let at = frame_starts[n];
        let mut h = WindowHeader::decode(&bytes[at..at + HEADER_LEN], MAX_WINDOW).unwrap();
        edit(&mut h);
        bytes[at..at + HEADER_LEN].copy_from_slice(&h.encode());
    }

    /// Two streams, each with two 4-byte windows, interleaved A B A B; frame starts every 52 bytes.
    fn two_streams(crc: Option<&dyn WindowCrc>) -> (Vec<u8>, Vec<usize>) {
        let bytes = channel(
            &[1, 2],
            &[&[
                f(1, b"aaaa", false),
                f(2, b"bbbb", false),
                f(1, b"AAAA", true),
                f(2, b"BBBB", true),
            ]],
            crc,
        );
        let starts = (0..4).map(|i| i * (HEADER_LEN + 4)).collect();
        (bytes, starts)
    }

    #[test]
    fn a_bad_window_aborts_only_its_stream_and_the_other_continues() {
        type Edit = fn(&mut WindowHeader);
        let cases: [(Edit, ChannelError); 7] = [
            (
                |h| h.window_seq = 5,
                ChannelError::Sequence {
                    expected: 0,
                    got: 5,
                },
            ),
            (
                |h| h.logical_offset = 9,
                ChannelError::Offset {
                    expected: 0,
                    got: 9,
                },
            ),
            (
                |h| h.class = 0x0402,
                ChannelError::WrongClass { got: 0x0402 },
            ),
            (
                |h| h.execution_gen = 4,
                ChannelError::WrongGeneration { got: 4 },
            ),
            (|h| h.flags |= ABORT, ChannelError::Aborted),
            (|h| h.flags |= LOAN, ChannelError::LoanRefused),
            (|h| h.crc32c ^= 1, ChannelError::CrcMismatch),
        ];
        for (edit, reason) in cases {
            let (mut bytes, starts) = two_streams(Some(&Crc));
            edit_header(&mut bytes, &starts, 0, edit);
            let what = format!("{reason:?}");
            let mut got = drain(&mut demux(&bytes, &[1, 2], Some(&Crc)));
            assert_eq!(got.len(), 4, "{what}");
            assert_eq!(got[3].1, b"BBBB", "{what}");
            let got: Vec<Delivery> = got.drain(..).map(|(d, _)| d).collect();
            assert_eq!(
                got,
                vec![
                    Delivery::StreamAborted {
                        stream_id: 1,
                        reason
                    },
                    window(2, 0, 0, 4, false),
                    // stream 1 stays aborted; stream 2 still continues
                    Delivery::StreamAborted {
                        stream_id: 1,
                        reason: ChannelError::Terminated
                    },
                    window(2, 1, 4, 4, true),
                ],
                "{what}"
            );
        }
        // The paired positive: the unedited channel delivers every window.
        let (bytes, _) = two_streams(Some(&Crc));
        assert!(
            drain(&mut demux(&bytes, &[1, 2], Some(&Crc)))
                .iter()
                .all(|(d, _)| matches!(d, Delivery::Window { .. }))
        );
    }

    #[test]
    fn an_unopened_or_foreign_stream_is_refused_and_the_opened_one_continues() {
        let (bytes, _) = two_streams(None);
        // Only stream 2 is opened here: stream 1's windows (as another namespace's would be) are refused.
        let got = drain(&mut demux(&bytes, &[2], None));
        assert_eq!(
            got.iter().map(|(d, _)| d).collect::<Vec<_>>(),
            vec![
                &Delivery::StreamAborted {
                    stream_id: 1,
                    reason: ChannelError::WrongStream { got: 1 }
                },
                &window(2, 0, 0, 4, false),
                &Delivery::StreamAborted {
                    stream_id: 1,
                    reason: ChannelError::WrongStream { got: 1 }
                },
                &window(2, 1, 4, 4, true),
            ]
        );
    }

    #[test]
    fn a_crc_frame_without_a_checker_is_refused_per_stream() {
        let (bytes, _) = two_streams(Some(&Crc));
        let got = drain(&mut demux(&bytes, &[1, 2], None));
        assert_eq!(
            got[0].0,
            Delivery::StreamAborted {
                stream_id: 1,
                reason: ChannelError::CrcUnverifiable
            }
        );
        // Without HAS_CRC no checker is needed (the paired positive).
        let (plain, _) = two_streams(None);
        assert!(
            drain(&mut demux(&plain, &[1, 2], None))
                .iter()
                .all(|(d, _)| matches!(d, Delivery::Window { .. }))
        );
    }

    #[test]
    fn a_window_after_the_end_of_stream_is_refused() {
        let bytes = channel(&[1], &[&[f(1, b"end", true)]], None);
        let mut d = demux(&bytes, &[1], None);
        let mut more = bytes.clone();
        let mut h = WindowHeader::decode(&bytes[..HEADER_LEN], MAX_WINDOW).unwrap();
        h.window_seq = 1;
        h.logical_offset = 3;
        h.flags = 0;
        more.extend_from_slice(&h.encode());
        more.extend_from_slice(b"xyz");
        let got = drain(&mut demux(&more, &[1], None));
        assert_eq!(got[0].0, window(1, 0, 0, 3, true));
        assert_eq!(
            got[1].0,
            Delivery::StreamAborted {
                stream_id: 1,
                reason: ChannelError::Ended
            }
        );
        assert_eq!(drain(&mut d).len(), 1);
    }

    #[test]
    fn an_undecodable_header_terminates_the_channel() {
        let (mut bytes, starts) = two_streams(None);
        bytes[starts[1]..starts[1] + 4].copy_from_slice(&BAD_MAGIC);
        let mut d = demux(&bytes, &[1, 2], None);
        let mut buf = vec![0u8; W as usize];
        assert!(matches!(
            d.recv(&mut buf),
            Ok(Delivery::Window { stream_id: 1, .. })
        ));
        assert!(matches!(
            d.recv(&mut buf),
            Err(MuxError::Channel(ChannelError::Header(_)))
        ));
        assert!(d.is_terminated());
        assert_eq!(d.recv(&mut buf), Err(MuxError::Terminated));
        // The paired positive: the same bytes with a good header deliver all four windows.
        let (good, _) = two_streams(None);
        assert_eq!(drain(&mut demux(&good, &[1, 2], None)).len(), 4);
    }

    #[test]
    fn window_bounds_are_per_stream_and_per_channel() {
        // A stream negotiated a 2-byte window; a 4-byte window (within the channel bound) aborts only that stream.
        let (bytes, _) = two_streams(None);
        let mut d = Demux::new(Cursor::new(bytes), W, None).unwrap();
        d.open(StreamBinding { window: 2, ..b(1) }).unwrap();
        d.open(b(2)).unwrap();
        let got = drain(&mut d);
        assert_eq!(
            got[0].0,
            Delivery::StreamAborted {
                stream_id: 1,
                reason: ChannelError::PayloadTooLarge { len: 4, window: 2 }
            }
        );
        assert_eq!(got[1].0, window(2, 0, 0, 4, false));
        // A payload_len above the channel bound does not decode: the channel ends.
        let (bytes, _) = two_streams(None);
        let mut small = Demux::new(Cursor::new(bytes), 2, None).unwrap();
        small.open(StreamBinding { window: 2, ..b(1) }).unwrap();
        let mut buf = vec![0u8; 2];
        assert!(matches!(
            small.recv(&mut buf),
            Err(MuxError::Channel(ChannelError::Header(_)))
        ));
        // A short buffer is refused before anything is read; a full one then gets the window.
        let (bytes, _) = two_streams(None);
        let mut d = demux(&bytes, &[1, 2], None);
        let mut short = vec![0u8; W as usize - 1];
        assert_eq!(
            d.recv(&mut short),
            Err(MuxError::BufferTooSmall {
                need: W,
                have: W as usize - 1
            })
        );
        let mut buf = vec![0u8; W as usize];
        assert_eq!(d.recv(&mut buf), Ok(window(1, 0, 0, 4, false)));
        // open: a stream window above the channel bound is refused, one at the bound opens; the bound itself is checked.
        let mut d = Demux::new(Cursor::new(vec![]), W, None).unwrap();
        assert_eq!(
            d.open(StreamBinding {
                window: W + 1,
                ..b(1)
            }),
            Err(MuxError::WindowAboveChannel {
                window: W + 1,
                channel: W
            })
        );
        assert_eq!(d.open(b(1)), Ok(()));
        assert_eq!(
            d.open(b(1)),
            Err(MuxError::DuplicateStream { stream_id: 1 })
        );
        assert!(Demux::new(Cursor::new(vec![]), 0, None).is_err());
        assert!(Demux::new(Cursor::new(vec![]), MAX_WINDOW + 1, None).is_err());
        assert!(Demux::new(Cursor::new(vec![]), MAX_WINDOW, None).is_ok());
    }

    /// A writer that records each `write_vectored` call and accepts at most `max` bytes per call.
    struct Trickle {
        out: Vec<u8>,
        calls: usize,
        max: usize,
        fail_after: Option<usize>,
    }
    impl Write for Trickle {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.write_vectored(&[IoSlice::new(b)])
        }
        fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> std::io::Result<usize> {
            self.calls += 1;
            if self.fail_after.is_some_and(|n| self.out.len() >= n) {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            let mut n = 0;
            for s in bufs {
                let take = s.len().min(self.max - n);
                self.out.extend_from_slice(&s[..take]);
                n += take;
                if n == self.max {
                    break;
                }
            }
            Ok(n)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn trickle(max: usize) -> Trickle {
        Trickle {
            out: vec![],
            calls: 0,
            max,
            fail_after: None,
        }
    }

    #[test]
    fn a_full_batch_is_one_vectored_write_and_partial_writes_resume_byte_exact() {
        let payloads: Vec<Vec<u8>> = (0..MAX_BATCH).map(|i| vec![i as u8; 1 + i % 5]).collect();
        let frames: Vec<Frame<'_>> = payloads
            .iter()
            .enumerate()
            .map(|(i, p)| f(1 + (i % 3) as u64, p, false))
            .collect();
        let expect = channel(&[1, 2, 3], &[&frames], Some(&Crc));
        // Accepting everything: one call for the whole batch.
        let mut m = MuxWriter::new(trickle(usize::MAX), Some(&Crc));
        for s in 1..=3 {
            m.open(b(s)).unwrap();
        }
        m.send_batch(&frames).unwrap();
        let t = m.into_inner();
        assert_eq!(t.calls, 1);
        assert_eq!(t.out, expect);
        // Accepting 1-7 bytes per call: the same bytes, resumed across partial writes.
        for max in 1..=7 {
            let mut m = MuxWriter::new(trickle(max), Some(&Crc));
            for s in 1..=3 {
                m.open(b(s)).unwrap();
            }
            m.send_batch(&frames).unwrap();
            assert_eq!(m.into_inner().out, expect, "max {max}");
        }
        // One frame more than the bound is refused before anything is written.
        let p = [0u8; 1];
        let over: Vec<Frame<'_>> = (0..=MAX_BATCH).map(|_| f(1, &p, false)).collect();
        let mut m = MuxWriter::new(trickle(usize::MAX), None);
        m.open(b(1)).unwrap();
        assert_eq!(
            m.send_batch(&over),
            Err(MuxError::BatchTooLarge {
                frames: MAX_BATCH + 1,
                max: MAX_BATCH
            })
        );
        assert_eq!(m.into_inner().calls, 0);
    }

    #[test]
    fn a_bad_frame_refuses_the_whole_batch_before_any_byte() {
        let big = vec![0u8; W as usize + 1];
        for (bad, error) in [
            (f(7, b"x", false), ChannelError::WrongStream { got: 7 }),
            (
                f(2, &big, false),
                ChannelError::PayloadTooLarge {
                    len: W as usize + 1,
                    window: W,
                },
            ),
        ] {
            let mut m = MuxWriter::new(trickle(usize::MAX), None);
            m.open(b(1)).unwrap();
            m.open(b(2)).unwrap();
            let batch = [f(1, b"ok", false), bad, f(2, b"ok", false)];
            assert_eq!(
                m.send_batch(&batch),
                Err(MuxError::Refused {
                    stream_id: bad.stream_id,
                    error
                })
            );
            // Nothing was written, and the streams' state did not move: the good frames alone go out as seq 0.
            m.send_batch(&[f(1, b"ok", false), f(2, b"ok", false)])
                .unwrap();
            let t = m.into_inner();
            assert_eq!(t.calls, 1);
            assert_eq!(
                t.out,
                channel(&[1, 2], &[&[f(1, b"ok", false), f(2, b"ok", false)]], None)
            );
        }
        // A stream that ended (here within the same batch) refuses later frames.
        let mut m = MuxWriter::new(trickle(usize::MAX), None);
        m.open(b(1)).unwrap();
        assert_eq!(
            m.send_batch(&[f(1, b"end", true), f(1, b"more", false)]),
            Err(MuxError::Refused {
                stream_id: 1,
                error: ChannelError::Ended
            })
        );
        m.send_batch(&[f(1, b"end", true)]).unwrap();
        assert_eq!(
            m.send_batch(&[f(1, b"more", false)]),
            Err(MuxError::Refused {
                stream_id: 1,
                error: ChannelError::Ended
            })
        );
        assert_eq!(
            m.open(b(1)),
            Err(MuxError::DuplicateStream { stream_id: 1 })
        );
    }

    #[test]
    fn a_write_error_terminates_the_channel() {
        let mut m = MuxWriter::new(
            Trickle {
                out: vec![],
                calls: 0,
                max: 10,
                fail_after: Some(20),
            },
            None,
        );
        m.open(b(1)).unwrap();
        assert!(matches!(
            m.send_batch(&[f(1, &[0u8; 100], false)]),
            Err(MuxError::Channel(ChannelError::Io(
                std::io::ErrorKind::BrokenPipe
            )))
        ));
        assert!(m.is_terminated());
        assert_eq!(
            m.send_batch(&[f(1, b"x", false)]),
            Err(MuxError::Terminated)
        );
        assert_eq!(m.open(b(2)), Err(MuxError::Terminated));
        // A fresh channel works (the paired positive).
        assert_eq!(
            channel(&[1], &[&[f(1, &[0u8; 100], false)]], None).len(),
            HEADER_LEN + 100
        );
    }
}
