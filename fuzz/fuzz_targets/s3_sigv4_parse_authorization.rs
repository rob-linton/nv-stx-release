//! SEAM-07 §3.6.2, §3.6.4 (CT-S3-09 fuzzing): CP-021's `sigv4::parse_authorization` (#379), which runs before any
//! credential lookup. The first byte selects the half:
//! - **even, arbitrary head:** method, path, query and `name:value` headers are cut from the input at `\n` bytes. No
//!   panic, and an accepted header's access key, region and service lie in the input.
//! - **odd, a valid Authorization built from the input:** an access key and a region of `[A-Za-z0-9]` within the
//!   contract bounds, a valid date, service `s3`, ascending lowercase SignedHeaders including `host` and a 64-hex
//!   signature, with the matching headers. It must be accepted with exactly those fields.
#![no_main]

use libfuzzer_sys::fuzz_target;
use nv_stx_cp_021_s3::sigv4::{RawRequestHead, parse_authorization};
use nv_stx_s3::sigv4::{ACCESS_KEY_ID_MAX, SIGNING_REGION_MAX};

const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

fn within(outer: &[u8], inner: &[u8]) -> bool {
    let (o, i) = (outer.as_ptr() as usize, inner.as_ptr() as usize);
    inner.is_empty() || (i >= o && i + inner.len() <= o + outer.len())
}

fn arbitrary(data: &[u8]) {
    let mut parts = data.split(|&b| b == b'\n');
    let method = parts.next().unwrap_or_default();
    let raw_path = parts.next().unwrap_or_default();
    let raw_query = parts.next().unwrap_or_default();
    let headers: Vec<(&[u8], &[u8])> = parts
        .map(|l| match l.iter().position(|&b| b == b':') {
            Some(i) => (&l[..i], &l[i + 1..]),
            None => (l, &[][..]),
        })
        .collect();
    let head = RawRequestHead { method, raw_path, raw_query, headers: &headers };
    if let Ok(a) = parse_authorization(&head) {
        assert!(within(data, a.access_key_id) && within(data, a.region) && within(data, a.service));
        assert!(within(data, a.signed_headers()));
    }
}

fn word(next: &mut impl FnMut() -> u8, max: usize) -> Vec<u8> {
    let n = usize::from(next()) % max + 1;
    (0..n).map(|_| ALNUM[usize::from(next()) % ALNUM.len()]).collect()
}

fn valid(data: &[u8]) {
    let mut it = data.iter().copied();
    let mut next = || it.next().unwrap_or(0);
    let akid = word(&mut next, ACCESS_KEY_ID_MAX.min(40));
    let region = word(&mut next, SIGNING_REGION_MAX.min(16));
    let date = {
        let (y, m, d) = (2000 + u32::from(next()) % 100, 1 + u32::from(next()) % 12, 1 + u32::from(next()) % 28);
        format!("{y:04}{m:02}{d:02}")
    };
    let mut names: Vec<String> = vec!["host".into(), "x-amz-content-sha256".into(), "x-amz-date".into()];
    for _ in 0..(next() % 4) {
        names.push(format!("x-f-{}", String::from_utf8(word(&mut next, 6)).expect("alnum").to_ascii_lowercase()));
    }
    names.sort();
    names.dedup();
    let sig: String = (0..64).map(|i| char::from(b"0123456789abcdef"[usize::from(next() ^ i) % 16])).collect();
    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={}/{date}/{}/s3/aws4_request, SignedHeaders={}, Signature={sig}",
        String::from_utf8_lossy(&akid),
        String::from_utf8_lossy(&region),
        names.join(";")
    );
    let amz_date = format!("{date}T000000Z");
    let mut owned: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (b"Host".to_vec(), b"h.example".to_vec()),
        (b"x-amz-date".to_vec(), amz_date.into_bytes()),
        (b"x-amz-content-sha256".to_vec(), b"UNSIGNED-PAYLOAD".to_vec()),
        (b"Authorization".to_vec(), auth.into_bytes()),
    ];
    for n in names.iter().filter(|n| n.starts_with("x-f-")) {
        owned.push((n.as_bytes().to_vec(), b"v".to_vec()));
    }
    let pairs: Vec<(&[u8], &[u8])> = owned.iter().map(|(n, v)| (&n[..], &v[..])).collect();
    let head = RawRequestHead { method: b"GET", raw_path: b"/b/k", raw_query: b"", headers: &pairs };
    let a = parse_authorization(&head).unwrap_or_else(|e| panic!("a valid Authorization was refused: {e:?}"));
    assert_eq!(a.access_key_id, &akid[..]);
    assert_eq!(&a.date[..], date.as_bytes());
    assert_eq!(a.region, &region[..]);
    assert_eq!(a.service, b"s3");
    assert_eq!(a.signed_headers(), names.join(";").as_bytes());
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
