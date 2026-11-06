//! CT-S3-01, SDK leg (SEAM-07 §3.6, L682 "SDK golden vectors are pinned in M0"; the first client of CT-S3-29): requests
//! signed by the real AWS SDK for Python (boto3/botocore, pinned in the file header), captured on the wire by
//! `tools/fixture-ref/s3_sdk_sigv4.py` and committed as `tests/vectors/sigv4-botocore-v1.txt`. botocore is the oracle,
//! independent of both this verifier and #347's in-house signer (`ct_s3_02_*`).
//!
//! Accept: every vector verifies through `parse_authorization` + `verify_header` with the declared payload mode, a
//! signed digest matches its body, and unsigned extra headers the SDK sends (User-Agent, `amz-sdk-*`) change nothing.
//! Refuse (INV-S3-02): one bit of the signature, any signed header's value, the path, the query, the method, the
//! secret, or one bit of a signed body.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{EXAMPLE_SECRET, EXAMPLE_TIME_MS, Owned, k_signing, now, sha256, unhex};
use nv_stx_cp_021_s3::sigv4::{
    Expect, PayloadMode, Scratch, SigV4Error, parse_authorization, verify_header,
    verify_payload_digest,
};

const VECTORS: &str = include_str!("vectors/sigv4-botocore-v1.txt");

struct Vector {
    name: String,
    mode: String,
    req: Owned,
    body: Vec<u8>,
}

fn vectors() -> Vec<Vector> {
    let mut out = Vec::new();
    let mut cur: Option<Vector> = None;
    for line in VECTORS.lines().filter(|l| !l.starts_with('#')) {
        let (word, rest) = line.split_once(' ').unwrap_or((line, ""));
        if word == "vector" {
            cur = Some(Vector {
                name: rest.to_owned(),
                mode: String::new(),
                req: Owned {
                    method: Vec::new(),
                    path: Vec::new(),
                    query: Vec::new(),
                    headers: Vec::new(),
                },
                body: Vec::new(),
            });
            continue;
        }
        if word == "end" {
            out.push(cur.take().unwrap());
            continue;
        }
        let v = cur.as_mut().unwrap();
        match word {
            "mode" => v.mode = rest.to_owned(),
            "method" => v.req.method = rest.as_bytes().to_vec(),
            "path" => v.req.path = rest.as_bytes().to_vec(),
            "query" => v.req.query = rest.as_bytes().to_vec(),
            "header" => {
                let (n, val) = rest.split_once(": ").unwrap();
                v.req
                    .headers
                    .push((n.as_bytes().to_vec(), val.as_bytes().to_vec()));
            }
            "body" => v.body = unhex(rest),
            _ => panic!("unknown line {line:?}"),
        }
    }
    assert!(cur.is_none(), "unterminated vector");
    out
}

fn verify_with(req: &Owned, secret: &str) -> Result<PayloadMode, SigV4Error> {
    let pairs = req.pairs();
    let head = req.head(&pairs);
    let auth = parse_authorization(&head)?;
    let k = k_signing(secret, "20130524", "us-east-1", "s3");
    let t = now(EXAMPLE_TIME_MS, EXAMPLE_TIME_MS);
    verify_header(
        &head,
        &auth,
        &k,
        &Expect {
            region: b"us-east-1",
            now: &t,
        },
        &mut Scratch::default(),
    )
    .map(|v| v.payload)
}

fn verify(req: &Owned) -> Result<PayloadMode, SigV4Error> {
    verify_with(req, EXAMPLE_SECRET)
}

fn expected_mode(v: &Vector) -> PayloadMode {
    match v.mode.as_str() {
        "signed" => PayloadMode::SignedSha256(sha256(&v.body)),
        "unsigned" => PayloadMode::Unsigned,
        "streaming-unsigned-trailer" => PayloadMode::Streaming {
            chunk_signed: false,
            trailer: true,
        },
        m => panic!("{}: unknown mode {m}", v.name),
    }
}

/// Flip the lowest bit of the hex digit at `at` (stays a lowercase hex digit).
fn flip_hex(s: &str, at: usize) -> String {
    let d = u8::from_str_radix(&s[at..=at], 16).unwrap() ^ 1;
    format!("{}{:x}{}", &s[..at], d, &s[at + 1..])
}

#[test]
fn ct_s3_01_sdk_vectors_are_accepted() {
    let all = vectors();
    assert_eq!(all.len(), 9, "the committed vector set");
    for v in &all {
        let mode = verify(&v.req).unwrap_or_else(|e| panic!("{}: refused: {e:?}", v.name));
        assert_eq!(mode, expected_mode(v), "{}", v.name);
        if let PayloadMode::SignedSha256(declared) = mode {
            assert_eq!(
                verify_payload_digest(&declared, &sha256(&v.body)),
                Ok(()),
                "{}",
                v.name
            );
        }
        // the SDK's unsigned headers (outside SignedHeaders) never enter the signature
        let mut extra = v.req.clone();
        extra.set("User-Agent", "Boto3/1.40.72 md/Botocore#1.40.72");
        extra.set(
            "amz-sdk-invocation-id",
            "0f8fad5b-d9cb-469f-a165-70867728950e",
        );
        extra.set("amz-sdk-request", "attempt=1");
        assert_eq!(verify(&extra), Ok(mode), "{}: unsigned extras", v.name);
    }
}

#[test]
fn ct_s3_01_sdk_vectors_refuse_every_change() {
    for v in vectors() {
        let name = &v.name;
        assert!(verify(&v.req).is_ok(), "{name}: the paired positive");

        // one bit of the signature, at its first and last digit
        let auth = String::from_utf8(v.req.get("Authorization").unwrap().to_vec()).unwrap();
        let sig_at = auth.find("Signature=").unwrap() + "Signature=".len();
        for at in [sig_at, auth.len() - 1] {
            let mut r = v.req.clone();
            r.set("Authorization", &flip_hex(&auth, at));
            assert_eq!(
                verify(&r),
                Err(SigV4Error::SignatureMismatch),
                "{name}: signature bit at {at}"
            );
        }

        // every signed header's value; the ones the verifier also parses may fail their parse first
        let signed = auth.split("SignedHeaders=").nth(1).unwrap();
        let signed = signed.split(',').next().unwrap();
        for h in signed.split(';') {
            let mut r = v.req.clone();
            let mut val = r.get(h).unwrap().to_vec();
            *val.last_mut().unwrap() ^= 1;
            r.set(h, std::str::from_utf8(&val).unwrap());
            let got = verify(&r);
            let parsed = [
                "x-amz-date",
                "x-amz-content-sha256",
                "content-encoding",
                "x-amz-decoded-content-length",
                "x-amz-trailer",
            ];
            if parsed.contains(&h) {
                assert!(got.is_err(), "{name}: changed {h} accepted");
            } else {
                assert_eq!(
                    got,
                    Err(SigV4Error::SignatureMismatch),
                    "{name}: header {h}"
                );
            }
        }

        // the path, the query and the method
        let mut path = v.req.clone();
        *path.path.last_mut().unwrap() ^= 1;
        let mut query = v.req.clone();
        query.query = if query.query.is_empty() {
            b"x-id=1".to_vec()
        } else {
            let mut q = query.query.clone();
            *q.last_mut().unwrap() ^= 1;
            q
        };
        let mut method = v.req.clone();
        method.method = if method.method == b"GET" {
            b"HEAD".to_vec()
        } else {
            b"GET".to_vec()
        };
        for (what, r) in [("path", path), ("query", query), ("method", method)] {
            assert_eq!(
                verify(&r),
                Err(SigV4Error::SignatureMismatch),
                "{name}: {what}"
            );
        }

        // another secret for the same access key
        assert_eq!(
            verify_with(&v.req, "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEZ"),
            Err(SigV4Error::SignatureMismatch),
            "{name}: secret"
        );

        // one bit of a signed body
        if let Ok(PayloadMode::SignedSha256(declared)) = verify(&v.req) {
            let mut body = v.body.clone();
            if body.is_empty() {
                body.push(0);
            } else {
                body[0] ^= 1;
            }
            assert_eq!(
                verify_payload_digest(&declared, &sha256(&body)),
                Err(SigV4Error::ContentSha256Mismatch),
                "{name}: body"
            );
        }
    }
}
