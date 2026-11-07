//! CT-S3-01 (golden SigV4 vectors, an independent oracle; SEAM-07 §3.6): the AWS v4 signing test suite vendored by
//! #347 (`tests/scenarios/fixtures/sigv4/aws-signing-test-suite/v4/`, aws-c-auth 3d29adc) and the published AWS S3
//! chunked-upload example. The suite's service is `service`, so it drives the functions below the scope check
//! (`canonical_request`, `string_to_sign`, `signature`); the S3 example runs end to end through `verify_header` and
//! `ChunkChain`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::fs;
use std::path::PathBuf;

use common::{
    EXAMPLE_SECRET, EXAMPLE_TIME_MS, Owned, hex, k_signing, now, s3_chunked_example, sha256,
};
use nv_stx_cp_021_s3::http::aws_chunked::{ChunkError, Decoder, Event};
use nv_stx_cp_021_s3::ingest::IngestHasher;
use nv_stx_cp_021_s3::sigv4::{
    ChunkChain, EMPTY_SHA256, Expect, PayloadMode, Scratch, SigV4Error, canonical_request,
    parse_authorization, signature, string_to_sign, verify_header,
};

fn suite_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/scenarios/fixtures/sigv4/aws-signing-test-suite/v4")
}

/// Parse a suite `request.txt` (request line, `Name:value` headers, folded continuation lines joined with a space).
fn parse_request(text: &str) -> Owned {
    let mut lines = text.split('\n');
    let first = lines.next().unwrap();
    let (method, rest) = first.split_once(' ').unwrap();
    let target = rest.rsplit_once(' ').map_or(rest, |(t, _)| t);
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut headers: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            let last = headers.last_mut().unwrap();
            last.1.push(b' ');
            last.1.extend_from_slice(line.trim().as_bytes());
            continue;
        }
        let (n, v) = line.split_once(':').unwrap();
        headers.push((n.as_bytes().to_vec(), v.as_bytes().to_vec()));
    }
    Owned {
        method: method.into(),
        path: path.into(),
        query: query.into(),
        headers,
    }
}

fn json_str<'a>(json: &'a str, key: &str) -> &'a str {
    let at = json.find(&format!("\"{key}\"")).unwrap();
    let rest = &json[at..];
    let start = rest.find(": \"").unwrap() + 3;
    let end = rest[start..].find('"').unwrap();
    &rest[start..start + end]
}

#[test]
fn ct_s3_01_aws_v4_suite_below_the_scope_check() {
    let mut cases: Vec<_> = fs::read_dir(suite_dir())
        .expect("NO DATA: the vendored AWS suite is missing")
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_dir())
        .collect();
    cases.sort();
    // harness health: the vendored set is complete (PROVENANCE.md: all 38 cases), else NO DATA, never a vacuous pass
    assert_eq!(
        cases.len(),
        38,
        "NO DATA: expected the 38 vendored suite cases"
    );
    let (mut matched, mut s3_differs) = (Vec::new(), Vec::new());
    let mut scratch = Scratch::default();
    for case in &cases {
        let name = case.file_name().unwrap().to_string_lossy().into_owned();
        let req = parse_request(&fs::read_to_string(case.join("request.txt")).unwrap());
        let ctx = fs::read_to_string(case.join("context.json")).unwrap();
        let expect_canonical =
            fs::read_to_string(case.join("header-canonical-request.txt")).unwrap();
        let lines: Vec<&str> = expect_canonical.split('\n').collect();
        let (signed, payload) = (lines[lines.len() - 2], lines[lines.len() - 1]);
        // the suite's request.txt omits what its signer adds: `X-Amz-Date` from the context timestamp, and the
        // session token when it is signed (`context.json` "token")
        let mut req = req;
        let ts = json_str(&ctx, "timestamp").replace(['-', ':'], "");
        if req.get("x-amz-date").is_none() {
            req.headers
                .push((b"X-Amz-Date".to_vec(), ts.as_bytes().to_vec()));
        }
        if signed.split(';').any(|h| h == "x-amz-security-token")
            && req.get("x-amz-security-token").is_none()
        {
            req.headers.push((
                b"X-Amz-Security-Token".to_vec(),
                json_str(&ctx, "token").as_bytes().to_vec(),
            ));
        }
        // with `sign_body` the suite's signer also adds `x-amz-content-sha256` = the payload line
        if signed.split(';').any(|h| h == "x-amz-content-sha256")
            && req.get("x-amz-content-sha256").is_none()
        {
            req.headers.push((
                b"X-Amz-Content-Sha256".to_vec(),
                payload.as_bytes().to_vec(),
            ));
        }
        let pairs = req.pairs();
        let head = req.head(&pairs);
        let ours = canonical_request(&head, signed.as_bytes(), payload.as_bytes(), &mut scratch)
            .map(<[u8]>::to_vec)
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        if ours != expect_canonical.as_bytes() {
            // S3 never normalises a path (SEAM-07 §3.6.2): only a `normalize` case with dot-segments or doubled
            // slashes may differ, and then only in the path line
            let normalizing = ctx.contains("\"normalize\": true");
            let path = String::from_utf8_lossy(&req.path).into_owned();
            let ours_text = String::from_utf8(ours).unwrap();
            assert!(
                normalizing && (path.contains("/.") || path.contains("//")),
                "{name}: canonical request differs\n--- ours\n{ours_text}\n--- aws\n{expect_canonical}"
            );
            assert_eq!(
                ours_text.split('\n').nth(1).unwrap(),
                path,
                "{name}: S3 keeps the raw path"
            );
            s3_differs.push(name);
            continue;
        }
        let (date, region, service) = (
            &ts[..8],
            json_str(&ctx, "region"),
            json_str(&ctx, "service"),
        );
        let scope = format!("{date}/{region}/{service}/aws4_request");
        let mut sts_buf = Vec::new();
        let sts = string_to_sign(
            ts.as_bytes(),
            scope.as_bytes(),
            expect_canonical.as_bytes(),
            &mut sts_buf,
        );
        let expect_sts = fs::read_to_string(case.join("header-string-to-sign.txt")).unwrap();
        assert_eq!(sts, expect_sts.as_bytes(), "{name}: string to sign");
        let k = k_signing(json_str(&ctx, "secret_access_key"), date, region, service);
        let expect_sig = fs::read_to_string(case.join("header-signature.txt")).unwrap();
        assert_eq!(
            hex(&signature(&k, sts)),
            expect_sig.trim(),
            "{name}: signature"
        );
        matched.push(name);
    }
    // every case either matches AWS byte for byte or is a path-normalising case S3 deliberately does not follow
    assert_eq!(matched.len() + s3_differs.len(), 38);
    // 32 match AWS; exactly the 6 `-normalized` cases whose path has dot-segments or doubled slashes differ
    // (counted independently from the fixtures: get-relative-, get-relative-relative-, get-slash-dot-slash-,
    // get-slash-, get-slash-pointless-dot- and get-slashes-normalized)
    assert_eq!(
        (matched.len(), s3_differs.len()),
        (32, 6),
        "matched {matched:?}, differs {s3_differs:?}"
    );
    for n in &s3_differs {
        assert!(
            n.ends_with("-normalized"),
            "{n} differs but is not a normalized case"
        );
    }
}

#[test]
fn ct_s3_01_session_token_case_is_400() {
    let req = parse_request(
        &fs::read_to_string(suite_dir().join("get-vanilla-with-session-token/request.txt"))
            .unwrap(),
    );
    let mut req = req;
    req.set("Authorization", "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/s3/aws4_request,SignedHeaders=host,Signature=00");
    req.set("X-Amz-Security-Token", "token");
    let pairs = req.pairs();
    let err = parse_authorization(&req.head(&pairs)).unwrap_err();
    assert_eq!(err, SigV4Error::AuthFormUnsupported);
    assert_eq!(err.s3_error(), ("InvalidRequest", 400));
}

#[test]
fn ct_s3_01_s3_chunked_example_end_to_end() {
    let req = s3_chunked_example();
    let pairs = req.pairs();
    let head = req.head(&pairs);
    let auth = parse_authorization(&head).unwrap();
    let k = k_signing(EXAMPLE_SECRET, "20130524", "us-east-1", "s3");
    let t = now(EXAMPLE_TIME_MS, EXAMPLE_TIME_MS);
    let expect = Expect {
        region: b"us-east-1",
        now: &t,
    };
    let mut scratch = Scratch::default();
    let verified = verify_header(&head, &auth, &k, &expect, &mut scratch).unwrap();
    assert_eq!(
        verified.payload,
        PayloadMode::Streaming {
            chunk_signed: true,
            trailer: false
        }
    );
    assert_eq!(verified.request_time_ms, EXAMPLE_TIME_MS);
    let mut chain = ChunkChain::new(&k, &verified, &auth);
    let published = [
        (
            vec![b'a'; 65_536],
            "ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648",
        ),
        (
            vec![b'a'; 1_024],
            "0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497",
        ),
        (
            Vec::new(),
            "b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9",
        ),
    ];
    for (data, sig) in &published {
        assert!(!chain.is_finished());
        chain
            .step(data.len() as u64, &sha256(data), sig.as_bytes())
            .unwrap();
    }
    assert!(chain.is_finished());
    // nothing may follow the final chunk
    assert_eq!(
        chain.step(0, &EMPTY_SHA256, published[2].1.as_bytes()),
        Err(SigV4Error::ChunkSignatureMismatch)
    );
}

/// The S3 chunked example's published chunks: (data length, chunk signature).
const EXAMPLE_CHUNKS: [(usize, &str); 3] = [
    (
        65_536,
        "ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648",
    ),
    (
        1_024,
        "0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497",
    ),
    (
        0,
        "b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9",
    ),
];

/// The aws-chunked wire form of `chunks` (`<hex size>;chunk-signature=<sig>\r\n<data>\r\n`, the final chunk
/// `0;chunk-signature=<sig>\r\n\r\n`), with the example's data byte `a`.
fn wire_body(chunks: &[(usize, &str)]) -> Vec<u8> {
    let mut body = Vec::new();
    for (len, sig) in chunks {
        body.extend_from_slice(format!("{len:x};chunk-signature={sig}\r\n").as_bytes());
        body.extend(std::iter::repeat_n(b'a', *len));
        body.extend_from_slice(b"\r\n");
    }
    body
}

/// Why a driven body did not complete.
#[derive(Debug, PartialEq)]
enum Refused {
    /// The P1a decoder refused the framing.
    Framing(ChunkError),
    /// The chunk chain refused a step.
    Signature(SigV4Error),
    /// The input ran out before the body was complete: no completion may be claimed.
    Incomplete,
    /// The decoder took no bytes from non-empty input (a harness or decoder fault, never a pass).
    Stalled,
}

/// Drive `body` through the real P1a pipeline into the chain, the way the lb will: `aws_chunked::Decoder` events,
/// `IngestHasher` per-chunk digests, `ChunkChain::step` per chunk. `piece` is the network read size. A data chunk is
/// stepped at its `ChunkEnd`; the final chunk arrives as `ChunkStart { size: 0 }` then `End`, with no `ChunkEnd`, so it
/// is stepped at its `ChunkStart`. Completion needs the decoder's `End` **and** a finished chain; either alone is not
/// completion.
fn drive_example(body: &[u8], piece: usize) -> Result<([u8; 32], u64), Refused> {
    let req = s3_chunked_example();
    let pairs = req.pairs();
    let head = req.head(&pairs);
    let auth = parse_authorization(&head).unwrap();
    let k = k_signing(EXAMPLE_SECRET, "20130524", "us-east-1", "s3");
    let t = now(EXAMPLE_TIME_MS, EXAMPLE_TIME_MS);
    let expect = Expect {
        region: b"us-east-1",
        now: &t,
    };
    let verified = verify_header(&head, &auth, &k, &expect, &mut Scratch::default()).unwrap();
    let mut chain = ChunkChain::new(&k, &verified, &auth);
    let mut decoder = Decoder::new(66_560);
    let mut hasher = IngestHasher::new(true);
    let mut pending: Option<(u64, [u8; 64])> = None;
    for mut rest in body.chunks(piece.max(1)) {
        while !rest.is_empty() {
            let (n, event) = decoder.feed(rest).map_err(Refused::Framing)?;
            rest = &rest[n..];
            match event {
                Some(Event::ChunkStart { size: 0, signature }) => {
                    let digest = hasher.end_chunk().unwrap();
                    chain
                        .step(0, &digest, &signature.unwrap())
                        .map_err(Refused::Signature)?;
                }
                Some(Event::ChunkStart { size, signature }) => {
                    pending = Some((size, signature.unwrap()))
                }
                Some(Event::Data(data)) => hasher.absorb(data),
                Some(Event::ChunkEnd) => {
                    let (size, signature) = pending.take().unwrap();
                    let digest = hasher.end_chunk().unwrap();
                    chain
                        .step(size, &digest, &signature)
                        .map_err(Refused::Signature)?;
                }
                Some(Event::End) => {}
                None if n == 0 => return Err(Refused::Stalled),
                None => {}
            }
        }
    }
    if decoder.is_done() && chain.is_finished() {
        let (stream, len) = hasher.finish();
        Ok((stream.sha256().ok_or(Refused::Incomplete)?, len))
    } else {
        Err(Refused::Incomplete)
    }
}

/// Zero-length chunk finality end to end (WP-D0-16 S1a follow-up; #377 made finality "length 0" inside the chain):
/// the real decoder and hasher feed the chain, and a body completes only through its final zero-length chunk.
#[test]
fn ct_s3_01_chunked_body_completes_only_through_the_zero_length_chunk() {
    let body = wire_body(&EXAMPLE_CHUNKS);
    // PRESERVE: whole, and in 7-byte network reads (every header, CRLF and data split), the body completes, and the
    // stream digest and length equal an independent SHA-256 of the 66,560 decoded bytes
    let expected = (sha256(&[b'a'; 66_560]), 66_560);
    assert_eq!(drive_example(&body, body.len()), Ok(expected));
    assert_eq!(drive_example(&body, 7), Ok(expected));

    // DENY (a): truncated just before the final chunk's header, so no zero-length chunk ever arrives: not complete
    let final_at = body.len() - wire_body(&EXAMPLE_CHUNKS[2..]).len();
    assert_eq!(
        drive_example(&body[..final_at], 7),
        Err(Refused::Incomplete)
    );
    // ... and truncated inside the final chunk's closing CRLF: the chain has finished, the decoder has not
    assert_eq!(
        drive_example(&body[..body.len() - 1], 7),
        Err(Refused::Incomplete)
    );

    // DENY (b): the data chunk's signature altered by one hex digit (framing still valid)
    let mut bad = EXAMPLE_CHUNKS;
    bad[1].1 = "1055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497";
    assert_eq!(
        drive_example(&wire_body(&bad), 7),
        Err(Refused::Signature(SigV4Error::ChunkSignatureMismatch))
    );

    // DENY (c): a zero-length chunk declared while decoded bytes are still owed is refused at its header
    let early = [EXAMPLE_CHUNKS[0], EXAMPLE_CHUNKS[2], EXAMPLE_CHUNKS[1]];
    assert_eq!(
        drive_example(&wire_body(&early), 7),
        Err(Refused::Framing(ChunkError::LengthMismatch))
    );
    // ... and bytes after the final chunk are refused, never ignored
    let mut trailing = body.clone();
    trailing.extend_from_slice(b"0;chunk-signature=");
    assert_eq!(
        drive_example(&trailing, 7),
        Err(Refused::Framing(ChunkError::TrailingBytes))
    );

    // DENY (d): the final chunk's signature altered while the framing stays valid. The decoder would reach `End`;
    // the chain refuses the zero-length step, so completion is never claimed
    let mut bad_final = EXAMPLE_CHUNKS;
    bad_final[2].1 = "c6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9";
    assert_eq!(
        drive_example(&wire_body(&bad_final), 7),
        Err(Refused::Signature(SigV4Error::ChunkSignatureMismatch))
    );
}

/// Defence in depth (nv-stx8's P5 hand-off): a chunk length and digest that disagree are refused fail-closed, and
/// finality depends on the length only.
#[test]
fn ct_s3_01_chunk_length_and_digest_must_agree() {
    let req = s3_chunked_example();
    let pairs = req.pairs();
    let head = req.head(&pairs);
    let auth = parse_authorization(&head).unwrap();
    let k = k_signing(EXAMPLE_SECRET, "20130524", "us-east-1", "s3");
    let t = now(EXAMPLE_TIME_MS, EXAMPLE_TIME_MS);
    let mut scratch = Scratch::default();
    let verified = verify_header(
        &head,
        &auth,
        &k,
        &Expect {
            region: b"us-east-1",
            now: &t,
        },
        &mut scratch,
    )
    .unwrap();
    let first = "ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648";
    let hash = sha256(&[b'a'; 65_536]);
    // PRESERVE: the consistent pair (65,536 bytes, its digest) verifies and is not final
    let mut ok = ChunkChain::new(&k, &verified, &auth);
    assert!(ok.step(65_536, &hash, first.as_bytes()).is_ok());
    assert!(!ok.is_finished());
    // DENY: length 0 with a non-empty digest, and a non-zero length with the empty-string digest
    assert_eq!(
        ChunkChain::new(&k, &verified, &auth).step(0, &hash, first.as_bytes()),
        Err(SigV4Error::ChunkSignatureMismatch)
    );
    assert_eq!(
        ChunkChain::new(&k, &verified, &auth).step(65_536, &EMPTY_SHA256, first.as_bytes()),
        Err(SigV4Error::ChunkSignatureMismatch)
    );
}

#[test]
fn ct_s3_01_chunk_chain_refuses_a_flipped_hash_or_signature() {
    let req = s3_chunked_example();
    let pairs = req.pairs();
    let head = req.head(&pairs);
    let auth = parse_authorization(&head).unwrap();
    let k = k_signing(EXAMPLE_SECRET, "20130524", "us-east-1", "s3");
    let t = now(EXAMPLE_TIME_MS, EXAMPLE_TIME_MS);
    let mut scratch = Scratch::default();
    let verified = verify_header(
        &head,
        &auth,
        &k,
        &Expect {
            region: b"us-east-1",
            now: &t,
        },
        &mut scratch,
    )
    .unwrap();
    let good = "ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648";
    let mut hash = sha256(&[b'a'; 65_536]);
    // PRESERVE on a fresh chain: the published first chunk verifies
    assert!(
        ChunkChain::new(&k, &verified, &auth)
            .step(65_536, &hash, good.as_bytes())
            .is_ok()
    );
    // DENY: a flipped chunk-hash bit, a flipped signature digit, upper-case hex, a short signature
    hash[0] ^= 1;
    assert_eq!(
        ChunkChain::new(&k, &verified, &auth).step(65_536, &hash, good.as_bytes()),
        Err(SigV4Error::ChunkSignatureMismatch)
    );
    hash[0] ^= 1;
    for bad in [
        "bd80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648",
        "AD80C730A21E5B8D04586A2213DD63B9A0E99E0E2307B0ADE35A65485A288648",
        "ad80c730",
    ] {
        assert_eq!(
            ChunkChain::new(&k, &verified, &auth).step(65_536, &hash, bad.as_bytes()),
            Err(SigV4Error::ChunkSignatureMismatch),
            "{bad}"
        );
    }
}
