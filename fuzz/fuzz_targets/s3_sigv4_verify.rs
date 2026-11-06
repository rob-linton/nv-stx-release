//! SEAM-07 §3.6.2, §3.6.3 (CT-S3-09 fuzzing): CP-021's SigV4 header verifier (`sigv4::verify_header`, #366).
//!
//! **Independent oracle:** AWS's published S3 chunked-upload example ("Signature Calculations for the Authorization
//! Header: Transferring Payload in Multiple Chunks"; the same request as `providers/cp-021-s3/tests/common`). Its seed
//! signature is AWS's, and kSigning is derived here by the published HMAC chain from AWS's example secret, so the
//! verifier is never checked against itself.
//! - **Harness gate (every input):** the unedited example verifies `Ok` (streaming, 2013-05-24T00:00:00Z). If it does
//!   not, the target panics with "harness:".
//! - **Edits (first byte even):** up to 4 edits chosen by the input, each replacing an alphanumeric byte of the method,
//!   the path, a signed header's value or the `Signature=` hex with a different alphanumeric byte. Such an edit always
//!   changes the canonical request or the signature: SigV4's trimming, space collapsing and URI encoding never touch an
//!   alphanumeric byte. So a request that differs from the example after the edits must fail verification, and one equal
//!   to it (no edit applied, or edits that cancel out) must still pass.
//! - **Arbitrary head (first byte odd):** method, path, query and `name:value` headers cut at `\n`; parse and, if
//!   parsed, verify with the example's key and time. No panic.
#![no_main]

use std::sync::OnceLock;

use aws_lc_rs::hmac;
use libfuzzer_sys::fuzz_target;
use nv_stx_cp_021_s3::sigv4::{
    Expect, PayloadMode, RawRequestHead, Scratch, parse_authorization, verify_header,
};
use nv_stx_locks::time::{QualifiedNow, TimeEvidenceId, UnixMillis};
use nv_stx_types::generation::TimePolicyGeneration;
use nv_stx_types::id::NodeId;

/// 2013-05-24T00:00:00Z.
const EXAMPLE_TIME_MS: i64 = 1_369_353_600_000;
const EXAMPLE_SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

fn example() -> (Vec<u8>, Vec<u8>, Vec<(Vec<u8>, Vec<u8>)>) {
    let headers = [
        ("Host", "s3.amazonaws.com"),
        ("x-amz-date", "20130524T000000Z"),
        ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
        (
            "Authorization",
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=\
             content-encoding;content-length;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;\
             x-amz-storage-class,Signature=4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9",
        ),
        ("x-amz-content-sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"),
        ("Content-Encoding", "aws-chunked"),
        ("x-amz-decoded-content-length", "66560"),
        ("Content-Length", "66824"),
    ];
    (
        b"PUT".to_vec(),
        b"/examplebucket/chunkObject.txt".to_vec(),
        headers.iter().map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec())).collect(),
    )
}

struct Fixed {
    k_signing: [u8; 32],
    now: QualifiedNow,
}

fn fixed() -> &'static Fixed {
    static F: OnceLock<Fixed> = OnceLock::new();
    F.get_or_init(|| {
        let step = |k: &[u8], m: &[u8]| hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, k), m).as_ref().to_vec();
        let mut k = step(format!("AWS4{EXAMPLE_SECRET}").as_bytes(), b"20130524");
        for m in [&b"us-east-1"[..], b"s3", b"aws4_request"] {
            k = step(&k, m);
        }
        let mut node = [0u8; 16];
        node[15] = 1;
        let now = QualifiedNow::new(
            UnixMillis::from_millis(EXAMPLE_TIME_MS),
            UnixMillis::from_millis(EXAMPLE_TIME_MS),
            TimePolicyGeneration::new(1).expect("generation 1"),
            TimeEvidenceId::new(1).expect("evidence 1"),
            NodeId::from_bytes(node).expect("node id"),
        )
        .expect("lower <= upper");
        Fixed { k_signing: k.try_into().expect("32 bytes"), now }
    })
}

/// Parse and verify; `Ok(payload mode)` only if both succeed.
fn check(method: &[u8], path: &[u8], query: &[u8], headers: &[(&[u8], &[u8])]) -> Result<PayloadMode, String> {
    let f = fixed();
    let head = RawRequestHead { method, raw_path: path, raw_query: query, headers };
    let auth = parse_authorization(&head).map_err(|e| format!("parse: {e:?}"))?;
    let expect = Expect { region: b"us-east-1", now: &f.now };
    let mut scratch = Scratch::default();
    verify_header(&head, &auth, &f.k_signing, &expect, &mut scratch)
        .map(|v| v.payload)
        .map_err(|e| format!("verify: {e:?}"))
}

fn pairs(h: &[(Vec<u8>, Vec<u8>)]) -> Vec<(&[u8], &[u8])> {
    h.iter().map(|(n, v)| (&n[..], &v[..])).collect()
}

const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

fn edits(data: &[u8]) {
    let original = example();
    let (mut method, mut path, mut headers) = original.clone();
    let auth_ix = headers.iter().position(|(n, _)| n == b"Authorization").expect("the example signs");
    let sig_at = headers[auth_ix].1.windows(10).position(|w| w == b"Signature=").expect("a signature") + 10;
    for e in data.chunks(4).take(4) {
        let [field, hi, lo, with] = <[u8; 4]>::try_from(e).unwrap_or([0, 0, 0, 0]);
        let off = usize::from(u16::from_be_bytes([hi, lo]));
        let field = usize::from(field) % (2 + headers.len());
        let (target, start): (&mut Vec<u8>, usize) = match field {
            0 => (&mut method, 0),
            1 => (&mut path, 0),
            i if i - 2 == auth_ix => (&mut headers[auth_ix].1, sig_at),
            i => (&mut headers[i - 2].1, 0),
        };
        let span = target.len() - start;
        if span == 0 {
            continue;
        }
        let at = start + off % span;
        let old = target[at];
        let new = ALNUM[usize::from(with) % ALNUM.len()];
        if old.is_ascii_alphanumeric() && new != old {
            target[at] = new;
        }
    }
    // edits can cancel out (a byte changed and changed back), so the oracle compares the final request with the
    // original, not whether an edit fired
    let applied = (&method, &path, &headers) != (&original.0, &original.1, &original.2);
    let p = pairs(&headers);
    match (applied, check(&method, &path, b"", &p)) {
        (false, Ok(PayloadMode::Streaming { chunk_signed: true, trailer: false })) | (true, Err(_)) => {}
        (false, r) => panic!("the unedited example must verify as streaming: {r:?}"),
        (true, Ok(_)) => panic!("an edit to a signed byte still verified"),
    }
}

fn arbitrary(data: &[u8]) {
    let mut parts = data.split(|&b| b == b'\n');
    let method = parts.next().unwrap_or_default();
    let path = parts.next().unwrap_or_default();
    let query = parts.next().unwrap_or_default();
    let headers: Vec<(&[u8], &[u8])> = parts
        .map(|l| match l.iter().position(|&b| b == b':') {
            Some(i) => (&l[..i], &l[i + 1..]),
            None => (l, &[][..]),
        })
        .collect();
    let _ = check(method, path, query, &headers);
}

fuzz_target!(|data: &[u8]| {
    // harness gate: the published example must verify, or no result of this run means anything
    let (m, p, h) = example();
    let base = check(&m, &p, b"", &pairs(&h));
    assert!(
        matches!(base, Ok(PayloadMode::Streaming { chunk_signed: true, trailer: false })),
        "harness: the AWS example no longer verifies: {base:?}"
    );
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    if mode & 1 == 0 {
        edits(rest);
    } else {
        arbitrary(rest);
    }
});
