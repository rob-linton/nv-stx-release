//! The HTTP/1.1 `Transfer-Encoding: chunked` decoder (RFC 9112 §7.1), sans-I/O, for a request body whose end no
//! `Content-Length` gives. botocore sends every aws-chunked trailer PUT this way (`Transfer-Encoding: chunked`, no
//! `Content-Length`), so the aws-chunked content (`super::aws_chunked`) arrives inside HTTP chunks: this layer removes
//! the HTTP framing and hands the chunk data on (SEAM-07 §3.6.1).
//!
//! Form: `<hex size>[;ext]\r\n<size bytes>\r\n`, repeated; then `0[;ext]\r\n`, then `\r\n`. Chunk extensions are
//! ignored (RFC 9112 §7.1.1: a recipient ignores unrecognized extensions). Trailer fields are refused, never dropped
//! (SEAM-07 INV-S3-22). Bounds: a size or trailer line is at most 256 bytes, a size is 1-16 hex digits.

/// The longest size or trailer line accepted, CRLF included.
pub const MAX_LINE: usize = 256;

/// Why the HTTP chunked framing was refused (a malformed message: `400`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TeError {
    LineTooLong,
    BadSize,
    MissingCrlf,
    /// A trailer field after the last chunk.
    TrailerField,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Size,
    Data { remaining: u64 },
    DataCrlf { got: u8 },
    Trailer,
    Done,
}

/// The decoder of one chunked body. The caller moves the data bytes itself: in [`Decoder::data_remaining`] it takes
/// up to that many bytes of its input as chunk data and reports them with [`Decoder::advance_data`]; otherwise it
/// gives the input to [`Decoder::feed_control`], which consumes framing bytes only.
#[derive(Debug)]
pub struct Decoder {
    state: State,
    line: Vec<u8>,
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}

fn parse_size(line: &[u8]) -> Result<u64, TeError> {
    let body = line.strip_suffix(b"\r\n").ok_or(TeError::MissingCrlf)?;
    let size = body.split(|b| *b == b';').next().unwrap_or_default();
    if size.is_empty() || size.len() > 16 {
        return Err(TeError::BadSize);
    }
    size.iter().try_fold(0u64, |acc, b| {
        let d = char::from(*b).to_digit(16).ok_or(TeError::BadSize)?;
        acc.checked_mul(16)
            .and_then(|v| v.checked_add(u64::from(d)))
            .ok_or(TeError::BadSize)
    })
}

impl Decoder {
    /// A decoder at the start of a body.
    pub fn new() -> Self {
        Self {
            state: State::Size,
            line: Vec::with_capacity(MAX_LINE),
        }
    }

    /// The data bytes of the current chunk still owed, when the next input bytes are chunk data.
    pub fn data_remaining(&self) -> Option<u64> {
        match self.state {
            State::Data { remaining } => Some(remaining),
            _ => None,
        }
    }

    /// Record that `n` (at most [`Decoder::data_remaining`]) data bytes were taken.
    pub fn advance_data(&mut self, n: u64) {
        if let State::Data { remaining } = self.state {
            let left = remaining.saturating_sub(n);
            self.state = if left == 0 {
                State::DataCrlf { got: 0 }
            } else {
                State::Data { remaining: left }
            };
        }
    }

    /// True after the last chunk and the empty line that ends the trailer section.
    pub fn is_done(&self) -> bool {
        self.state == State::Done
    }

    /// Consume framing bytes from the front of `input` (never chunk data, never past the end of the body); returns how
    /// many were taken. `0` means: in data, done, or `input` is empty.
    ///
    /// # Errors
    /// [`TeError`]; the body is then refused.
    pub fn feed_control(&mut self, input: &[u8]) -> Result<usize, TeError> {
        let mut used = 0usize;
        loop {
            let rest = input.get(used..).unwrap_or_default();
            if rest.is_empty() {
                return Ok(used);
            }
            match self.state {
                State::Data { .. } | State::Done => return Ok(used),
                State::DataCrlf { got } => {
                    let want = b"\r\n".get(usize::from(got)..).unwrap_or_default();
                    let n = want.len().min(rest.len());
                    if rest.get(..n) != want.get(..n) {
                        return Err(TeError::MissingCrlf);
                    }
                    used = used.saturating_add(n);
                    self.state = if n == want.len() {
                        State::Size
                    } else {
                        State::DataCrlf {
                            got: got.saturating_add(u8::try_from(n).unwrap_or(2)),
                        }
                    };
                }
                State::Size | State::Trailer => {
                    let (take, complete) = match rest.iter().position(|b| *b == b'\n') {
                        Some(at) => (at.saturating_add(1), true),
                        None => (rest.len(), false),
                    };
                    if self.line.len().saturating_add(take) > MAX_LINE {
                        return Err(TeError::LineTooLong);
                    }
                    self.line
                        .extend_from_slice(rest.get(..take).unwrap_or_default());
                    used = used.saturating_add(take);
                    if !complete {
                        return Ok(used);
                    }
                    if self.state == State::Size {
                        let size = parse_size(&self.line)?;
                        self.state = if size == 0 {
                            State::Trailer
                        } else {
                            State::Data { remaining: size }
                        };
                    } else if self.line == b"\r\n" {
                        self.state = State::Done;
                    } else {
                        return Err(TeError::TrailerField);
                    }
                    self.line.clear();
                }
            }
        }
    }
}

#[cfg(test)]
// Test fixtures, not the untrusted-byte parser the crate-level denies guard.
#[allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]
mod tests {
    use super::*;

    /// Run `input` through the decoder in pieces of `step`; return (data, bytes consumed, done).
    fn run(input: &[u8], step: usize) -> Result<(Vec<u8>, usize, bool), TeError> {
        let mut d = Decoder::new();
        let (mut data, mut used) = (Vec::new(), 0usize);
        for piece in input.chunks(step) {
            let mut at = 0;
            while at < piece.len() && !d.is_done() {
                let rest = &piece[at..];
                if let Some(rem) = d.data_remaining() {
                    let k = (rem as usize).min(rest.len());
                    data.extend_from_slice(&rest[..k]);
                    d.advance_data(k as u64);
                    at += k;
                } else {
                    let n = d.feed_control(rest)?;
                    if n == 0 {
                        break;
                    }
                    at += n;
                }
            }
            used += at;
            if d.is_done() {
                break;
            }
        }
        Ok((data, used, d.is_done()))
    }

    /// urllib3's form (what botocore sends), whole and byte by byte; an extension is ignored; nothing past the end
    /// (a pipelined next request) is consumed.
    #[test]
    fn chunked_bodies_decode_and_stop_at_their_end() {
        let body = b"5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n";
        for step in [body.len(), 1, 4] {
            let (data, used, done) = run(body, step).unwrap();
            assert_eq!(data, b"hello world");
            assert_eq!(used, body.len());
            assert!(done);
        }
        let mut pipelined = body.to_vec();
        pipelined.extend_from_slice(b"GET / HTTP/1.1\r\n");
        let (_, used, done) = run(&pipelined, pipelined.len()).unwrap();
        assert_eq!(used, body.len());
        assert!(done);
    }

    /// Each defect is refused; the valid body above decodes.
    #[test]
    fn each_framing_defect_is_refused() {
        for (bad, want) in [
            (&b"z\r\nhello\r\n0\r\n\r\n"[..], TeError::BadSize),
            (b"\r\n0\r\n\r\n", TeError::BadSize),
            (b"11111111111111111\r\n", TeError::BadSize),
            (b"5\r\nhelloXX0\r\n\r\n", TeError::MissingCrlf),
            (b"5\nhello\r\n", TeError::MissingCrlf),
            (
                b"0\r\nx-amz-checksum-crc32: AAAAAA==\r\n\r\n",
                TeError::TrailerField,
            ),
        ] {
            assert_eq!(run(bad, 3).err(), Some(want), "{bad:?}");
        }
        assert_eq!(
            run(&[b'1'; MAX_LINE + 1], MAX_LINE + 1).err(),
            Some(TeError::LineTooLong)
        );
    }
}
