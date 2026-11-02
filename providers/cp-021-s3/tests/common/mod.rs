//! Shared test helpers: an owned request head, trusted time and an independent kSigning (test-local HMAC chain, not
//! nv-stx-auth's), so the verifier is never checked against itself.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use aws_lc_rs::hmac;
use nv_stx_cp_021_s3::sigv4::RawRequestHead;
use nv_stx_locks::time::{QualifiedNow, TimeEvidenceId, UnixMillis};
use nv_stx_types::generation::TimePolicyGeneration;
use nv_stx_types::id::NodeId;

/// An owned request: method, raw path, raw query and headers as sent.
#[derive(Clone, Debug)]
pub(crate) struct Owned {
    pub(crate) method: Vec<u8>,
    pub(crate) path: Vec<u8>,
    pub(crate) query: Vec<u8>,
    pub(crate) headers: Vec<(Vec<u8>, Vec<u8>)>,
}

impl Owned {
    pub(crate) fn pairs(&self) -> Vec<(&[u8], &[u8])> {
        self.headers
            .iter()
            .map(|(n, v)| (n.as_slice(), v.as_slice()))
            .collect()
    }
    pub(crate) fn head<'a>(&'a self, pairs: &'a [(&'a [u8], &'a [u8])]) -> RawRequestHead<'a> {
        RawRequestHead {
            method: &self.method,
            raw_path: &self.path,
            raw_query: &self.query,
            headers: pairs,
        }
    }
    pub(crate) fn set(&mut self, name: &str, value: &str) {
        self.headers
            .retain(|(n, _)| !n.eq_ignore_ascii_case(name.as_bytes()));
        self.headers
            .push((name.as_bytes().to_vec(), value.as_bytes().to_vec()));
    }
    pub(crate) fn remove(&mut self, name: &str) {
        self.headers
            .retain(|(n, _)| !n.eq_ignore_ascii_case(name.as_bytes()));
    }
    pub(crate) fn get(&self, name: &str) -> Option<&[u8]> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name.as_bytes()))
            .map(|(_, v)| v.as_slice())
    }
}

/// SigV4 kSigning by the published rule, computed here independently.
pub(crate) fn k_signing(secret: &str, date: &str, region: &str, service: &str) -> [u8; 32] {
    let step = |k: &[u8], m: &[u8]| {
        hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, k), m)
            .as_ref()
            .to_vec()
    };
    let mut k = step(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    for m in [region, service, "aws4_request"] {
        k = step(&k, m.as_bytes());
    }
    k.try_into().unwrap()
}

/// Trusted time `[lower, upper]` in Unix milliseconds.
pub(crate) fn now(lower_ms: i64, upper_ms: i64) -> QualifiedNow {
    let mut node = [0u8; 16];
    node[15] = 1;
    QualifiedNow::new(
        UnixMillis::from_millis(lower_ms),
        UnixMillis::from_millis(upper_ms),
        TimePolicyGeneration::new(1).unwrap(),
        TimeEvidenceId::new(1).unwrap(),
        NodeId::from_bytes(node).unwrap(),
    )
    .unwrap()
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub(crate) fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

pub(crate) fn sha256(b: &[u8]) -> [u8; 32] {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b)
        .as_ref()
        .try_into()
        .unwrap()
}

/// 2013-05-24T00:00:00Z, the AWS S3 chunked example's time.
pub(crate) const EXAMPLE_TIME_MS: i64 = 1_369_353_600_000;
pub(crate) const EXAMPLE_SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

/// The AWS S3 chunked-upload example request ("Signature Calculations for the Authorization Header: Transferring
/// Payload in Multiple Chunks"): 66,560 bytes in chunks of 65,536, 1,024 and 0, as published.
pub(crate) fn s3_chunked_example() -> Owned {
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
    Owned {
        method: b"PUT".to_vec(),
        path: b"/examplebucket/chunkObject.txt".to_vec(),
        query: Vec::new(),
        headers: headers
            .iter()
            .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec()))
            .collect(),
    }
}
