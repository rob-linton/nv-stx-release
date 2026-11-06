//! SEAM-07 §3.6.1 (CT-S3-09 fuzzing): CP-021's incremental `aws-chunked` decoder (`http::aws_chunked`, #376).
//! The first byte selects the half:
//! - **even, arbitrary bytes:** the next 8 bytes are the declared decoded length and the rest is fed in pieces sized by
//!   the input. No panic, and:
//!   - every `feed` consumes at most its piece and either consumes a byte or reports an event (no stall), within a
//!     bounded number of calls;
//!   - `Data` borrows the piece, and the total `Data` never exceeds the declared length;
//!   - `End` means `is_done()`;
//!   - after an error nothing more is fed.
//! - **odd, a valid body built from the input:** a payload cut into chunks, each header with a 64-lowercase-hex
//!   signature, then the final 0-size chunk. Fed at split points chosen by the input, it must decode without error to
//!   the same chunk sizes, signatures and payload bytes, and end done.
#![no_main]

use libfuzzer_sys::fuzz_target;
use nv_stx_cp_021_s3::http::aws_chunked::{Decoder, Event};

fn within(outer: &[u8], inner: &[u8]) -> bool {
    let (o, i) = (outer.as_ptr() as usize, inner.as_ptr() as usize);
    inner.is_empty() || (i >= o && i + inner.len() <= o + outer.len())
}

fn arbitrary(data: &[u8]) {
    if data.len() < 9 {
        return;
    }
    let (len_bytes, rest) = data.split_at(8);
    let declared = u64::from_le_bytes(len_bytes.try_into().expect("8 bytes")) % (1 << 20);
    let (&step_seed, body) = rest.split_first().expect("9 bytes");
    let step = usize::from(step_seed % 17) + 1;
    let mut d = Decoder::new(declared);
    let (mut off, mut total, mut calls) = (0usize, 0u64, 0usize);
    while off < body.len() {
        calls += 1;
        assert!(calls <= 4 * body.len() + 16, "the decoder stalls");
        let piece = &body[off..body.len().min(off + step)];
        match d.feed(piece) {
            Ok((n, ev)) => {
                assert!(n <= piece.len());
                assert!(n > 0 || ev.is_some(), "no progress on a non-empty piece");
                if let Some(Event::Data(b)) = ev {
                    assert!(within(piece, b));
                    total += b.len() as u64;
                    assert!(total <= declared, "more data than declared");
                }
                if ev == Some(Event::End) {
                    assert!(d.is_done());
                }
                off += n;
            }
            Err(_) => return,
        }
    }
}

fn valid(data: &[u8]) {
    let mut it = data.iter().copied();
    let mut next = || it.next().unwrap_or(0);
    let payload: Vec<u8> = (0..usize::from(next()) * 16).map(|_| next()).collect();
    // chunk sizes from the input, covering the payload; then the final 0-size chunk
    let mut sizes = Vec::new();
    let mut left = payload.len();
    while left > 0 {
        let s = (usize::from(next()) * 7 + 1).min(left);
        sizes.push(s);
        left -= s;
    }
    let mut sigs = Vec::new();
    let mut body = Vec::new();
    let mut at = 0;
    for &s in sizes.iter().chain(std::iter::once(&0)) {
        let sig: [u8; 64] = core::array::from_fn(|i| b"0123456789abcdef"[usize::from(next().wrapping_add(i as u8)) % 16]);
        body.extend_from_slice(format!("{s:x};chunk-signature=").as_bytes());
        body.extend_from_slice(&sig);
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(&payload[at..at + s]);
        body.extend_from_slice(b"\r\n");
        at += s;
        sigs.push((s as u64, Some(sig)));
    }
    let step = usize::from(next() % 23) + 1;
    let mut d = Decoder::new(payload.len() as u64);
    let (mut off, mut got, mut starts, mut ended, mut calls) = (0, Vec::new(), Vec::new(), false, 0usize);
    while off < body.len() {
        calls += 1;
        assert!(calls <= 4 * body.len() + 16, "the decoder stalls on a valid body");
        let piece = &body[off..body.len().min(off + step)];
        let (n, ev) = d.feed(piece).unwrap_or_else(|e| panic!("a valid body was refused: {e:?}"));
        match ev {
            Some(Event::ChunkStart { size, signature }) => starts.push((size, signature)),
            Some(Event::Data(b)) => got.extend_from_slice(b),
            Some(Event::End) => ended = true,
            Some(Event::ChunkEnd) | None => {}
        }
        off += n;
    }
    assert!(ended && d.is_done(), "a valid body ends");
    assert_eq!(starts, sigs, "chunk sizes and signatures as sent");
    assert_eq!(got, payload, "the payload as sent");
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    if mode & 1 == 0 {
        arbitrary(rest);
    } else {
        valid(rest);
    }
});
