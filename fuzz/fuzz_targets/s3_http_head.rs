//! SEAM-07 §3.3 (CT-S3-09 fuzzing): the CP-021 HTTP/1.1 request-head parser (`http::head::parse_head`, #376).
//! The first byte selects the half:
//! - **even, arbitrary bytes:** no panic. An accepted head is self-delimiting and within bounds: `n` bytes ending in
//!   `\r\n\r\n`, re-parsing `buf[..n]` gives the same head, every slice lies in the buffer, and the header count and
//!   value sizes are within `DEFAULT_LIMITS`. A refusal is `Incomplete` or one of the statuses `HeadError::status()`
//!   documents (400, 414, 417, 501, 505).
//! - **odd, a valid head built from the input:** a fixed method, a path and query from a safe alphabet, `x-f-*`
//!   headers, one `Host` and an optional decimal `Content-Length`. It must be accepted byte-exactly, with every
//!   generated header in order.
#![no_main]

use libfuzzer_sys::fuzz_target;
use nv_stx_cp_021_s3::http::head::{DEFAULT_LIMITS, HeadError, parse_head};

fn within(outer: &[u8], inner: &[u8]) -> bool {
    let (o, i) = (outer.as_ptr() as usize, inner.as_ptr() as usize);
    inner.is_empty() || (i >= o && i + inner.len() <= o + outer.len())
}

fn pick(b: u8, alphabet: &[u8]) -> u8 {
    alphabet[usize::from(b) % alphabet.len()]
}

const PATH: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~-/";
const NAME: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-";
const VALUE_EDGE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const VALUE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 ._~-";
const METHODS: [&[u8]; 5] = [b"GET", b"PUT", b"HEAD", b"POST", b"DELETE"];

fn arbitrary(buf: &[u8]) {
    match parse_head(buf, &DEFAULT_LIMITS) {
        Ok((h, n)) => {
            assert!(n <= buf.len() && buf[..n].ends_with(b"\r\n\r\n"), "consumed {n} of {}", buf.len());
            let (again, m) = parse_head(&buf[..n], &DEFAULT_LIMITS).expect("an accepted head re-parses alone");
            assert_eq!((&again, m), (&h, n), "the head is self-delimiting");
            assert!(h.headers.len() <= DEFAULT_LIMITS.header_count_max);
            for hd in &h.headers {
                assert!(hd.value.len() <= DEFAULT_LIMITS.header_value_max);
                assert!(within(buf, hd.name) && within(buf, hd.value));
            }
            assert!(within(buf, h.method) && within(buf, h.target) && within(buf, h.path));
            assert!(h.query.is_none_or(|q| within(buf, q)));
        }
        Err(HeadError::Incomplete) => {}
        Err(e) => assert!(
            matches!(e.status(), Some(400 | 414 | 417 | 501 | 505)),
            "{e:?} has status {:?}",
            e.status()
        ),
    }
}

fn valid(data: &[u8]) {
    let mut it = data.iter().copied();
    let mut next = || it.next().unwrap_or(0);
    let method = METHODS[usize::from(next()) % METHODS.len()];
    let mut path = b"/".to_vec();
    for _ in 0..(next() % 32) {
        path.push(pick(next(), PATH));
    }
    let query: Option<Vec<u8>> = (next() & 1 == 1).then(|| (0..(next() % 16)).map(|_| pick(next(), PATH)).collect());
    let mut generated: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for _ in 0..(next() % 9) {
        let mut name = b"x-f-".to_vec();
        for _ in 0..=(next() % 8) {
            name.push(pick(next(), NAME));
        }
        let len = usize::from(next() % 17);
        let value: Vec<u8> = (0..len)
            .map(|i| if i == 0 || i + 1 == len { pick(next(), VALUE_EDGE) } else { pick(next(), VALUE) })
            .collect();
        generated.push((name, value));
    }
    let length = (next() & 1 == 1).then(|| u64::from(next()) * 977);
    let mut head = Vec::new();
    head.extend_from_slice(method);
    head.push(b' ');
    head.extend_from_slice(&path);
    if let Some(q) = &query {
        head.push(b'?');
        head.extend_from_slice(q);
    }
    head.extend_from_slice(b" HTTP/1.1\r\nHost: h.example\r\n");
    for (n, v) in &generated {
        head.extend_from_slice(n);
        head.extend_from_slice(b": ");
        head.extend_from_slice(v);
        head.extend_from_slice(b"\r\n");
    }
    if let Some(l) = length {
        head.extend_from_slice(format!("Content-Length: {l}\r\n").as_bytes());
    }
    head.extend_from_slice(b"\r\n");
    let (h, n) = parse_head(&head, &DEFAULT_LIMITS).unwrap_or_else(|e| panic!("a valid head was refused: {e:?}"));
    assert_eq!(n, head.len());
    assert_eq!(h.method, method);
    assert_eq!(h.path, &path[..]);
    assert_eq!(h.query, query.as_deref());
    let mut rest = h.headers.iter();
    for (name, value) in &generated {
        assert!(
            rest.any(|hd| hd.name == &name[..] && hd.value == &value[..]),
            "a generated header is missing or out of order"
        );
    }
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
