//! The `aws-chunked` content decoder for `STREAMING-AWS4-HMAC-SHA256-PAYLOAD` bodies (SEAM-07 §3.6.1), sans-I/O and
//! incremental.
//!
//! Wire form: `hex-size;chunk-signature=<64 lowercase hex>\r\n`, then `size` bytes of data and `\r\n`, repeated; the
//! final chunk has size 0 and is followed by `\r\n`. The decoder yields events, and the caller moves the `Data` bytes
//! into its window slot while hashing them (`crate::ingest::IngestHasher`). The SigV4 chain (lane nv-stx7's
//! `sigv4::ChunkChain`) checks each `ChunkStart.signature` against the chunk's hash.
//!
//! Bounds:
//! - a header line is at most 256 bytes;
//! - a size is 1-16 hex digits;
//! - a chunk larger than the remaining declared `x-amz-decoded-content-length` is refused at its header, before any of
//!   its data is read;
//! - a final chunk with bytes still owed is refused;
//! - bytes after the end are refused.
//!
//! Trailer variants are refused: they are DEV-1 (OD-S3-15).

/// The longest chunk header line accepted, CRLF included.
pub const MAX_HEADER_LINE: usize = 256;

const SIG_PREFIX: &[u8] = b";chunk-signature=";

/// What the next consumed bytes were.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event<'a> {
    /// A chunk header: its size and its declared signature (64 lowercase hex characters).
    ChunkStart { size: u64, signature: [u8; 64] },
    /// The next bytes of the current chunk's data.
    Data(&'a [u8]),
    /// The current chunk's data and its CRLF are complete.
    ChunkEnd,
    /// The final chunk and its CRLF are complete; the body is done.
    End,
}

/// Why the stream was refused. Each one is a `400` to the client, and nothing is published.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChunkError {
    HeaderTooLong,
    BadSize,
    BadExtension,
    BadSignature,
    MissingCrlf,
    /// A chunk larger than the remaining declared decoded length, or a final chunk while bytes are still owed.
    LengthMismatch,
    TrailerNotSupported,
    TrailingBytes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Header,
    Data { remaining: u64 },
    DataCrlf { got: u8 },
    FinalCrlf { got: u8 },
    Done,
}

/// The decoder for one body.
#[derive(Debug)]
pub struct Decoder {
    state: State,
    line: Vec<u8>,
    owed: u64,
    /// The `LengthMismatch` refused was a final chunk while decoded bytes were still owed (the body ended short), not
    /// a chunk overrunning the declared length.
    short: bool,
}

fn parse_hex_u64(s: &[u8]) -> Option<u64> {
    if s.is_empty() || s.len() > 16 {
        return None;
    }
    s.iter().try_fold(0u64, |acc, b| {
        let d = match b {
            b'0'..=b'9' => b.checked_sub(b'0'),
            b'a'..=b'f' => b.checked_sub(b'a').and_then(|v| v.checked_add(10)),
            b'A'..=b'F' => b.checked_sub(b'A').and_then(|v| v.checked_add(10)),
            _ => None,
        }?;
        acc.checked_mul(16)?.checked_add(u64::from(d))
    })
}

fn parse_header(line: &[u8]) -> Result<(u64, [u8; 64]), ChunkError> {
    let body = line.strip_suffix(b"\r\n").ok_or(ChunkError::MissingCrlf)?;
    let semi = body
        .iter()
        .position(|b| *b == b';')
        .ok_or(ChunkError::BadExtension)?;
    let (size, ext) = body.split_at(semi);
    let size = parse_hex_u64(size).ok_or(ChunkError::BadSize)?;
    let sig = ext
        .strip_prefix(SIG_PREFIX)
        .ok_or(ChunkError::BadExtension)?;
    let signature: [u8; 64] = sig.try_into().map_err(|_| ChunkError::BadSignature)?;
    if !signature
        .iter()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return Err(ChunkError::BadSignature);
    }
    Ok((size, signature))
}

impl Decoder {
    /// A decoder for a body whose declared `x-amz-decoded-content-length` is `decoded_len`.
    pub fn new(decoded_len: u64) -> Self {
        Self {
            state: State::Header,
            line: Vec::with_capacity(MAX_HEADER_LINE),
            owed: decoded_len,
            short: false,
        }
    }

    /// True after `End`.
    pub fn is_done(&self) -> bool {
        self.state == State::Done
    }

    /// After a [`ChunkError::LengthMismatch`]: true when the final chunk arrived while declared decoded bytes were
    /// still owed (the body is short, SEAM-07 `S3_INCOMPLETE_BODY`), false when a chunk overran the declared length
    /// (malformed framing).
    pub fn ended_short(&self) -> bool {
        self.short
    }

    /// Consume a prefix of `input` and report what it was. `(n, None)` means `n` bytes were taken and more input is
    /// needed; the caller feeds the rest of its input next.
    ///
    /// # Errors
    /// [`ChunkError`]; the stream is then aborted.
    pub fn feed<'a>(&mut self, input: &'a [u8]) -> Result<(usize, Option<Event<'a>>), ChunkError> {
        match self.state {
            State::Header => self.feed_header(input),
            State::Data { remaining } => {
                if input.is_empty() {
                    return Ok((0, None));
                }
                let avail = u64::try_from(input.len()).unwrap_or(u64::MAX);
                let take = remaining.min(avail);
                let n = usize::try_from(take).map_err(|_| ChunkError::LengthMismatch)?;
                let data = input.get(..n).ok_or(ChunkError::LengthMismatch)?;
                let left = remaining.saturating_sub(take);
                self.state = if left == 0 {
                    State::DataCrlf { got: 0 }
                } else {
                    State::Data { remaining: left }
                };
                Ok((n, Some(Event::Data(data))))
            }
            State::DataCrlf { got } => {
                let (n, done) = crlf(got, input, ChunkError::MissingCrlf)?;
                if done {
                    self.state = State::Header;
                    Ok((n, Some(Event::ChunkEnd)))
                } else {
                    self.state = State::DataCrlf {
                        got: got.saturating_add(u8::try_from(n).unwrap_or(2)),
                    };
                    Ok((n, None))
                }
            }
            State::FinalCrlf { got } => {
                if got == 0 && input.first().is_some_and(|b| *b != b'\r') {
                    return Err(ChunkError::TrailerNotSupported);
                }
                let (n, done) = crlf(got, input, ChunkError::MissingCrlf)?;
                if done {
                    self.state = State::Done;
                    Ok((n, Some(Event::End)))
                } else {
                    self.state = State::FinalCrlf {
                        got: got.saturating_add(u8::try_from(n).unwrap_or(2)),
                    };
                    Ok((n, None))
                }
            }
            State::Done => {
                if input.is_empty() {
                    Ok((0, None))
                } else {
                    Err(ChunkError::TrailingBytes)
                }
            }
        }
    }

    fn feed_header<'a>(
        &mut self,
        input: &'a [u8],
    ) -> Result<(usize, Option<Event<'a>>), ChunkError> {
        let (take, complete) = match input.iter().position(|b| *b == b'\n') {
            Some(at) => (at.saturating_add(1), true),
            None => (input.len(), false),
        };
        if self.line.len().saturating_add(take) > MAX_HEADER_LINE {
            return Err(ChunkError::HeaderTooLong);
        }
        self.line
            .extend_from_slice(input.get(..take).unwrap_or_default());
        if !complete {
            return Ok((take, None));
        }
        let (size, signature) = parse_header(&self.line)?;
        self.line.clear();
        // The declared decoded length bounds every chunk at its header, before any of its data is read.
        if size > self.owed {
            return Err(ChunkError::LengthMismatch);
        }
        if size == 0 {
            if self.owed != 0 {
                self.short = true;
                return Err(ChunkError::LengthMismatch);
            }
            self.state = State::FinalCrlf { got: 0 };
        } else {
            self.owed = self.owed.saturating_sub(size);
            self.state = State::Data { remaining: size };
        }
        Ok((take, Some(Event::ChunkStart { size, signature })))
    }
}

/// Match the rest of a CRLF (`got` bytes of it already seen). Returns the bytes consumed and whether it is complete.
fn crlf(got: u8, input: &[u8], err: ChunkError) -> Result<(usize, bool), ChunkError> {
    let want = b"\r\n".get(usize::from(got)..).unwrap_or_default();
    let n = want.len().min(input.len());
    if input.get(..n) != want.get(..n) {
        return Err(err);
    }
    Ok((n, n == want.len()))
}

#[cfg(test)]
// Test fixtures, not the untrusted-byte parser the crate-level denies guard.
#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    const SIG: &str = "ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648";

    /// A body of `chunks` (each a run of one byte) in aws-chunked framing, with the final zero chunk.
    fn body(chunks: &[(u8, usize)]) -> (Vec<u8>, u64) {
        let mut b = Vec::new();
        let mut total = 0u64;
        for &(byte, n) in chunks {
            b.extend_from_slice(format!("{n:x};chunk-signature={SIG}\r\n").as_bytes());
            b.extend(std::iter::repeat_n(byte, n));
            b.extend_from_slice(b"\r\n");
            total += n as u64;
        }
        b.extend_from_slice(format!("0;chunk-signature={SIG}\r\n\r\n").as_bytes());
        (b, total)
    }

    /// Feed `input` in pieces of `step` bytes; collect (data, chunk sizes, ended).
    fn run(
        input: &[u8],
        decoded: u64,
        step: usize,
    ) -> Result<(Vec<u8>, Vec<u64>, bool), ChunkError> {
        let mut d = Decoder::new(decoded);
        let (mut data, mut sizes, mut ended) = (Vec::new(), Vec::new(), false);
        for piece in input.chunks(step) {
            let mut rest = piece;
            loop {
                let (n, ev) = d.feed(rest)?;
                match ev {
                    Some(Event::ChunkStart { size, signature }) => {
                        assert_eq!(&signature[..], SIG.as_bytes());
                        sizes.push(size);
                    }
                    Some(Event::Data(b)) => data.extend_from_slice(b),
                    Some(Event::End) => ended = true,
                    Some(Event::ChunkEnd) | None => {}
                }
                rest = &rest[n..];
                if rest.is_empty() {
                    break;
                }
            }
        }
        Ok((data, sizes, ended && d.is_done()))
    }

    #[test]
    fn the_s3_example_framing_decodes_whole_and_byte_by_byte() {
        // The AWS S3 chunked-upload example's shape: 65,536 + 1,024 bytes, then the final chunk.
        let (b, total) = body(&[(b'a', 65_536), (b'a', 1_024)]);
        for step in [b.len(), 1, 7, 4096] {
            let (data, sizes, ended) = run(&b, total, step).unwrap();
            assert_eq!(data.len() as u64, total, "step {step}");
            assert!(data.iter().all(|x| *x == b'a'));
            assert_eq!(sizes, vec![65_536, 1_024, 0]);
            assert!(ended);
        }
    }

    /// Each defect refused, paired with the valid stream, which decodes.
    #[test]
    fn each_defect_is_refused_and_the_valid_stream_decodes() {
        let (good, total) = body(&[(b'x', 10)]);
        assert!(run(&good, total, 3).unwrap().2);
        let s = String::from_utf8(good.clone()).unwrap();
        let cases: [(String, u64, ChunkError); 8] = [
            (s.replacen("a;", "z;", 1), total, ChunkError::BadSize),
            (
                s.replacen(";chunk-signature=", ";chunk-sig=", 1),
                total,
                ChunkError::BadExtension,
            ),
            (
                s.replacen(SIG, &SIG.to_uppercase(), 1),
                total,
                ChunkError::BadSignature,
            ),
            (
                s.replacen(SIG, &SIG[..63], 1),
                total,
                ChunkError::BadSignature,
            ),
            (
                s.replacen("xxxxxxxxxx\r\n", "xxxxxxxxxxQQ", 1),
                total,
                ChunkError::MissingCrlf,
            ),
            (s.clone(), total - 1, ChunkError::LengthMismatch),
            (s.clone(), total + 1, ChunkError::LengthMismatch),
            (format!("{s}junk"), total, ChunkError::TrailingBytes),
        ];
        for (bad, decoded, want) in cases {
            assert_eq!(run(bad.as_bytes(), decoded, 5).err(), Some(want), "{bad:?}");
        }
    }

    #[test]
    fn an_over_long_chunk_is_refused_at_its_header_before_any_data() {
        let mut d = Decoder::new(10);
        let header = format!("b;chunk-signature={SIG}\r\n");
        assert_eq!(d.feed(header.as_bytes()), Err(ChunkError::LengthMismatch));
        // The paired positive: the same header against a large enough declaration starts the chunk.
        let mut ok = Decoder::new(11);
        assert!(matches!(
            ok.feed(header.as_bytes()),
            Ok((_, Some(Event::ChunkStart { size: 11, .. })))
        ));
    }

    #[test]
    fn a_header_line_past_the_bound_and_a_trailer_are_refused() {
        let mut d = Decoder::new(1);
        assert_eq!(
            d.feed(&[b'1'; MAX_HEADER_LINE + 1]),
            Err(ChunkError::HeaderTooLong)
        );
        // A trailer after the final chunk (the DEV-1 trailer variant) is refused, not ignored.
        let s = format!("0;chunk-signature={SIG}\r\nx-amz-checksum-crc32:AAAAAA==\r\n\r\n");
        assert_eq!(
            run(s.as_bytes(), 0, 64).err(),
            Some(ChunkError::TrailerNotSupported)
        );
        // The paired positive: the final chunk with its bare CRLF ends the body.
        let ok = format!("0;chunk-signature={SIG}\r\n\r\n");
        assert!(run(ok.as_bytes(), 0, 64).unwrap().2);
    }
}
