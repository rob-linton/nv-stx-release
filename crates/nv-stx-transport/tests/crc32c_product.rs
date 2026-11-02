//! SEAM-09 0.10 §3.18: `local_ipc::channel::Crc32c`, the product per-window CRC-32C (SEAM-04 OD-PF-02's
//! `nv_stx_format::crc32c`), against two independent references, across the channel and mux framing, and refusing a
//! corrupted window (both halves).
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_transport::local_ipc::channel::{
    ChannelError, Crc32c, Reader, StreamBinding, WindowCrc, Writer,
};
use nv_stx_transport::local_ipc::mux::{Delivery, Demux, Frame, MuxWriter};
use nv_stx_transport::window::{HEADER_LEN, MAX_WINDOW};

/// The `crc32c` crate: an implementation independent of `nv-stx-format`'s `crc-fast`.
struct Reference;
impl WindowCrc for Reference {
    fn crc32c(&self, data: &[u8]) -> u32 {
        crc32c::crc32c(data)
    }
}

/// Deterministic bytes (xorshift64*), so a failure reproduces.
fn bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            (x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8
        })
        .collect()
}

fn agree(data: &[u8]) {
    let p = Crc32c.crc32c(data);
    assert_eq!(p, crc32c::crc32c(data), "crc32c crate, len {}", data.len());
    assert_eq!(
        p,
        nv_stx_format::crc32c::crc32c_table(0, data),
        "table oracle, len {}",
        data.len()
    );
}

#[test]
fn product_crc_matches_two_independent_references() {
    // CRC-32/ISCSI catalogue check value.
    assert_eq!(Crc32c.crc32c(b"123456789"), 0xE306_9283);
    assert_eq!(Crc32c.crc32c(&[]), 0);
    let buf = bytes(1100 + 8, 7);
    for off in 0..8 {
        for len in 0..=1100 {
            agree(&buf[off..off + len]);
        }
    }
    let max = MAX_WINDOW as usize;
    let big = bytes(max + 1, 11);
    for len in [
        (64 << 10) - 1,
        64 << 10,
        (1 << 20) - 1,
        1 << 20,
        max - 1,
        max,
    ] {
        agree(&big[..len]);
        agree(&big[1..=len]);
    }
}

const B: StreamBinding = StreamBinding {
    stream_id: 7,
    execution_gen: 3,
    class: 0x0401,
    window: 64 << 10,
};

fn channel_bytes(windows: &[&[u8]], crc: &dyn WindowCrc) -> Vec<u8> {
    let mut out = Vec::new();
    let mut w = Writer::new(&mut out, B, Some(crc));
    for (i, p) in windows.iter().enumerate() {
        w.send(p, i + 1 == windows.len()).expect("send");
    }
    out
}

fn channel_read(bytes: &[u8], crc: &dyn WindowCrc, n: usize) -> Result<Vec<Vec<u8>>, ChannelError> {
    let mut r = Reader::new(bytes, B, Some(crc));
    let mut buf = vec![0u8; B.window as usize];
    let mut got = Vec::new();
    for _ in 0..n {
        let rx = r.recv(&mut buf)?;
        got.push(buf[..rx.len].to_vec());
    }
    Ok(got)
}

fn sb(stream_id: u64) -> StreamBinding {
    StreamBinding { stream_id, ..B }
}

fn mux_bytes(crc: &dyn WindowCrc, a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut w = MuxWriter::new(&mut out, Some(crc));
        w.open(sb(1)).unwrap();
        w.open(sb(2)).unwrap();
        w.send_batch(&[
            Frame {
                stream_id: 1,
                payload: a,
                last: false,
            },
            Frame {
                stream_id: 2,
                payload: b,
                last: false,
            },
            Frame {
                stream_id: 1,
                payload: b,
                last: true,
            },
            Frame {
                stream_id: 2,
                payload: a,
                last: true,
            },
        ])
        .unwrap();
    }
    out
}

fn mux_read(bytes: &[u8], crc: &dyn WindowCrc) -> Vec<(u64, Result<Vec<u8>, ChannelError>)> {
    let mut d = Demux::new(bytes, B.window, Some(crc)).unwrap();
    d.open(sb(1)).unwrap();
    d.open(sb(2)).unwrap();
    let mut buf = vec![0u8; B.window as usize];
    let mut out = Vec::new();
    for _ in 0..4 {
        match d.recv(&mut buf).unwrap() {
            Delivery::Window {
                stream_id,
                received,
            } => out.push((stream_id, Ok(buf[..received.len].to_vec()))),
            Delivery::StreamAborted { stream_id, reason } => out.push((stream_id, Err(reason))),
        }
    }
    out
}

#[test]
fn product_crc_windows_interoperate_with_the_reference() {
    let a = bytes(4096, 1);
    let b = bytes(65_536, 2);
    let windows: [&[u8]; 3] = [&a, &b, &a[..17]];
    // Channel, both directions.
    for (wc, rc) in [
        (&Crc32c as &dyn WindowCrc, &Reference as &dyn WindowCrc),
        (&Reference, &Crc32c),
    ] {
        let s = channel_bytes(&windows, wc);
        let got = channel_read(&s, rc, 3).expect("reads");
        assert_eq!(got, windows.map(<[u8]>::to_vec).to_vec());
    }
    // The two writers produce identical bytes.
    assert_eq!(
        channel_bytes(&windows, &Crc32c),
        channel_bytes(&windows, &Reference)
    );
    // Mux, both directions.
    for (wc, rc) in [
        (&Crc32c as &dyn WindowCrc, &Reference as &dyn WindowCrc),
        (&Reference, &Crc32c),
    ] {
        let got = mux_read(&mux_bytes(wc, &a, &b), rc);
        assert_eq!(
            got,
            vec![
                (1, Ok(a.clone())),
                (2, Ok(b.clone())),
                (1, Ok(b.clone())),
                (2, Ok(a.clone()))
            ]
        );
    }
}

#[test]
fn product_crc_refuses_a_corrupted_window() {
    let a = bytes(4096, 3);
    let b = bytes(8192, 4);
    // Channel: the paired positive first, then one payload byte of the first window flipped after framing.
    let good = channel_bytes(&[&a, &b], &Crc32c);
    assert_eq!(
        channel_read(&good, &Crc32c, 2).expect("intact stream reads"),
        vec![a.clone(), b.clone()]
    );
    let mut bad = good.clone();
    bad[HEADER_LEN + 5] ^= 0x40;
    assert_eq!(
        channel_read(&bad, &Crc32c, 1),
        Err(ChannelError::CrcMismatch)
    );
    {
        let mut r = Reader::new(&bad[..], B, Some(&Crc32c));
        let mut buf = vec![0u8; B.window as usize];
        assert_eq!(r.recv(&mut buf), Err(ChannelError::CrcMismatch));
        assert_eq!(
            r.recv(&mut buf),
            Err(ChannelError::Terminated),
            "the stream stays terminated"
        );
    }
    // Mux: corrupt stream 1's first window; only stream 1 aborts and stream 2's windows arrive intact.
    let good = mux_bytes(&Crc32c, &a, &b);
    assert_eq!(
        mux_read(&good, &Crc32c),
        vec![
            (1, Ok(a.clone())),
            (2, Ok(b.clone())),
            (1, Ok(b.clone())),
            (2, Ok(a.clone()))
        ]
    );
    let mut bad = good;
    bad[HEADER_LEN + 9] ^= 0x01;
    let got = mux_read(&bad, &Crc32c);
    assert_eq!(got[0], (1, Err(ChannelError::CrcMismatch)));
    assert_eq!(got[1], (2, Ok(b.clone())));
    assert!(
        matches!(got[2], (1, Err(_))),
        "stream 1 stays aborted: {:?}",
        got[2].1.as_ref().map(Vec::len)
    );
    assert_eq!(got[3], (2, Ok(a.clone())));
}
