//! S6.27 (the PUT copy-cut, item a): `StreamEventShared`, the decode-side mirror of `StreamEvent` whose `WindowPosted`
//! window is a `Bytes` slice of the frame body. The wire is unchanged: every golden `event` case of
//! `schemas/rpc/v1/fixtures/exec.v1/cases.tsv` (written by the independent encoder `tools/fixture-ref/nvrpc_exec.py`)
//! decodes into the mirror, re-encodes byte for byte and equals the plain decode; and a window decoded from a `Bytes`
//! body points into that body (no copy), which the plain `Vec` decode never does.
#![allow(clippy::expect_used, clippy::panic, clippy::indexing_slicing)] // test file (SEAM-01 §3.11)

use nv_stx_rpc::proto::exec as px;
use prost::Message;
use prost::bytes::Bytes;

const CASES: &str = include_str!("../../../schemas/rpc/v1/fixtures/exec.v1/cases.tsv");

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2).expect("even hex"), 16).expect("fixture hex"))
        .collect()
}

fn event_cases() -> Vec<(String, Vec<u8>)> {
    CASES
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .filter_map(|l| {
            let cols: Vec<&str> = l.split('\t').collect();
            (cols.get(1) == Some(&"event")).then(|| (cols[0].to_owned(), hex(cols[2])))
        })
        .collect()
}

/// Whether `inner` lies wholly inside `outer`'s memory.
fn within(inner: &[u8], outer: &[u8]) -> bool {
    let (o, i) = (outer.as_ptr() as usize, inner.as_ptr() as usize);
    i >= o && i + inner.len() <= o + outer.len()
}

#[test]
fn s627_every_golden_event_decodes_the_same_into_the_shared_mirror() {
    let cases = event_cases();
    assert!(cases.len() >= 8, "the fixture's event cases");
    let mut windows = 0;
    for (name, bytes) in cases {
        let plain =
            px::StreamEvent::decode(bytes.as_slice()).unwrap_or_else(|e| panic!("{name}: {e}"));
        let shared = px::StreamEventShared::decode(Bytes::from(bytes.clone()))
            .unwrap_or_else(|e| panic!("{name}: shared: {e}"));
        // the same wire bytes out (an unknown member is dropped by both)
        assert_eq!(
            shared.encode_to_vec(),
            plain.encode_to_vec(),
            "{name}: re-encoding"
        );
        // the same values, member by member
        assert_eq!(
            shared,
            px::StreamEventShared::from(plain.clone()),
            "{name}: values"
        );
        assert_eq!(px::StreamEvent::from(shared.clone()), plain, "{name}: back");
        if matches!(
            shared.event,
            Some(px::stream_event_shared::Event::WindowPosted(_))
        ) {
            windows += 1;
        }
    }
    assert!(windows > 0, "at least one golden WindowPosted case");
}

#[test]
fn s627_a_shared_window_is_a_slice_of_the_frame_body_and_a_plain_one_is_a_copy() {
    let window: Vec<u8> = (0..61_440u32).map(|i| (i * 7 + 3) as u8).collect();
    let ev = px::StreamEvent {
        event: Some(px::stream_event::Event::WindowPosted(px::WindowPosted {
            seq: 9,
            logical_offset: 4 << 20,
            len: 61_440,
            window: window.clone(),
            crc32c: 0x1234_5678,
        })),
    };
    let body = Bytes::from(ev.encode_to_vec());
    let Some(px::stream_event_shared::Event::WindowPosted(w)) =
        px::StreamEventShared::decode(body.clone())
            .expect("decode")
            .event
    else {
        panic!("a window");
    };
    assert_eq!(&w.window[..], window.as_slice(), "the window's bytes");
    assert_eq!(
        (w.seq, w.logical_offset, w.len, w.crc32c),
        (9, 4 << 20, 61_440, 0x1234_5678)
    );
    // ALLOW: zero copy: the window is the body's own memory
    assert!(
        within(&w.window, &body),
        "the shared window points into the frame body"
    );
    // DENY (the oracle discriminates): the plain decode copies the window out of the same body
    let Some(px::stream_event::Event::WindowPosted(p)) =
        px::StreamEvent::decode(&body[..]).expect("decode").event
    else {
        panic!("a window");
    };
    assert!(!within(&p.window, &body), "the Vec decode is a copy");
    // the fields without the bytes, for the stream machines
    let f = w.fields();
    assert_eq!(
        (f.seq, f.logical_offset, f.len, f.crc32c, f.window.len()),
        (9, 4 << 20, 61_440, 0x1234_5678, 0)
    );
}

#[test]
fn s627_the_vec_to_bytes_conversion_moves_the_buffer() {
    let w = px::WindowPosted {
        seq: 1,
        logical_offset: 0,
        len: 4,
        window: vec![1, 2, 3, 4],
        crc32c: 7,
    };
    let at = w.window.as_ptr();
    let s = px::WindowPostedShared::from(w);
    assert_eq!(
        s.window.as_ptr(),
        at,
        "Bytes::from(Vec) keeps the allocation"
    );
}
