//! CT-S3-02 (unit half; SEAM-07 §3.6.1-§3.6.3, INV-S3-02, INV-S3-25): every refusal paired with the legitimate request
//! it differs from. Positives are signed by nv-stx4's independent client signer (`nv_stx_scenarios::sigv4`, #347), so
//! the verifier is never checked against itself; the AWS-published vectors are `ct_s3_01_*`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{EXAMPLE_SECRET, EXAMPLE_TIME_MS, Owned, hex, k_signing, now, s3_chunked_example};
use nv_stx_cp_021_s3::sigv4::{
    Expect, PayloadMode, Scratch, SigV4Error, canonical_request, parse_authorization,
    verify_header, verify_payload_digest,
};
use nv_stx_scenarios::sigv4::{Credentials, Payload, Request, SigningParams, UriMode, sign};

const AKID: &str = "AKIAIOSFODNN7EXAMPLE";
const DATE: &str = "20130524T000000Z";

/// Sign with #347 and return the request as it goes on the wire: the canonical URI (the once-encoded key) as the raw
/// path, the signer's headers plus `Authorization`, `x-amz-date` and `x-amz-content-sha256`.
fn signed(key: &str, query: &str, extra: &[(&str, &str)], payload: Payload) -> Owned {
    signed_as(key, query, extra, payload, AKID, "us-east-1")
}

/// [`signed`] with a chosen access key ID and credential-scope region.
fn signed_as(
    key: &str,
    query: &str,
    extra: &[(&str, &str)],
    payload: Payload,
    akid: &str,
    region: &str,
) -> Owned {
    let mut headers: Vec<(String, String)> = vec![("host".into(), "s3.amazonaws.com".into())];
    headers.extend(
        extra
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned())),
    );
    let req = Request {
        method: "PUT",
        path: key,
        query,
        headers: &headers,
        payload,
    };
    let params = SigningParams {
        region,
        service: "s3",
        amz_date: DATE,
        uri_mode: UriMode::S3,
        content_sha256_header: true,
        omit_session_token: false,
    };
    let s = sign(&req, &params, &Credentials::new(akid, EXAMPLE_SECRET)).unwrap();
    let wire_path = s.canonical_request.split('\n').nth(1).unwrap().to_owned();
    let mut all: Vec<(Vec<u8>, Vec<u8>)> = headers
        .iter()
        .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec()))
        .collect();
    all.extend(
        s.added_headers
            .iter()
            .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec())),
    );
    all.push((
        b"Authorization".to_vec(),
        s.authorization_header.into_bytes(),
    ));
    Owned {
        method: b"PUT".to_vec(),
        path: wire_path.into_bytes(),
        query: query.as_bytes().to_vec(),
        headers: all,
    }
}

fn verify(req: &Owned, lower: i64, upper: i64, region: &[u8]) -> Result<PayloadMode, SigV4Error> {
    let pairs = req.pairs();
    let head = req.head(&pairs);
    let auth = parse_authorization(&head)?;
    let k = k_signing(EXAMPLE_SECRET, "20130524", "us-east-1", "s3");
    let t = now(lower, upper);
    verify_header(
        &head,
        &auth,
        &k,
        &Expect { region, now: &t },
        &mut Scratch::default(),
    )
    .map(|v| v.payload)
}

fn ok(req: &Owned) -> Result<PayloadMode, SigV4Error> {
    verify(req, EXAMPLE_TIME_MS, EXAMPLE_TIME_MS, b"us-east-1")
}

#[test]
fn ct_s3_02_unsigned_refused_signed_passes() {
    let req = signed("/bucket/key", "", &[], Payload::Unsigned);
    assert_eq!(ok(&req), Ok(PayloadMode::Unsigned));
    let mut anon = req.clone();
    anon.remove("Authorization");
    assert_eq!(ok(&anon), Err(SigV4Error::Anonymous));
    assert_eq!(SigV4Error::Anonymous.s3_error(), ("AccessDenied", 403));
}

#[test]
fn ct_s3_02_every_bit_matters() {
    let req = signed(
        "/bucket/key",
        "a=1",
        &[("x-amz-meta-x", "v")],
        Payload::Unsigned,
    );
    assert!(ok(&req).is_ok());
    // a flipped signature digit, a changed signed header value, a changed path byte, a changed query value
    let mut sig = req.clone();
    let a = String::from_utf8(sig.get("Authorization").unwrap().to_vec()).unwrap();
    let last = a.chars().last().unwrap();
    let flipped = format!(
        "{}{}",
        &a[..a.len() - 1],
        if last == '0' { '1' } else { '0' }
    );
    sig.set("Authorization", &flipped);
    let mut hdr = req.clone();
    hdr.set("x-amz-meta-x", "w");
    let mut path = req.clone();
    path.path = b"/bucket/kez".to_vec();
    let mut query = req.clone();
    query.query = b"a=2".to_vec();
    for (what, r) in [
        ("signature", sig),
        ("header", hdr),
        ("path", path),
        ("query", query),
    ] {
        assert_eq!(ok(&r), Err(SigV4Error::SignatureMismatch), "{what}");
    }
}

#[test]
fn ct_s3_02_skew_edges() {
    let req = signed("/bucket/key", "", &[], Payload::Unsigned);
    let t = EXAMPLE_TIME_MS;
    // accepted iff date ≥ upper − 900 s and date ≤ lower + 900 s (SEAM-07 §3.6.3), checked at both edges
    assert!(verify(&req, t, t + 900_000, b"us-east-1").is_ok());
    assert_eq!(
        verify(&req, t, t + 900_001, b"us-east-1"),
        Err(SigV4Error::RequestTimeSkewed)
    );
    assert!(verify(&req, t - 900_000, t, b"us-east-1").is_ok());
    assert_eq!(
        verify(&req, t - 900_001, t, b"us-east-1"),
        Err(SigV4Error::RequestTimeSkewed)
    );
    // a wide interval: both sides must hold for every instant in it
    assert_eq!(
        verify(&req, t - 900_001, t + 900_001, b"us-east-1"),
        Err(SigV4Error::RequestTimeSkewed)
    );
}

#[test]
fn ct_s3_02_region_service_and_scope() {
    let req = signed("/bucket/key", "", &[], Payload::Unsigned);
    assert!(ok(&req).is_ok());
    // the endpoint's signing region (OD-S3-06), never a header
    assert_eq!(
        verify(&req, EXAMPLE_TIME_MS, EXAMPLE_TIME_MS, b"eu-west-1"),
        Err(SigV4Error::AuthHeaderMalformed)
    );
    let swap = |r: &Owned, from: &str, to: &str| {
        let mut r = r.clone();
        let a = String::from_utf8(r.get("Authorization").unwrap().to_vec())
            .unwrap()
            .replace(from, to);
        r.set("Authorization", &a);
        r
    };
    assert_eq!(
        ok(&swap(&req, "/s3/", "/sqs/")),
        Err(SigV4Error::AuthHeaderMalformed)
    );
    assert_eq!(
        ok(&swap(&req, "/20130524/", "/20130525/")),
        Err(SigV4Error::AuthHeaderMalformed)
    );
    assert_eq!(
        ok(&swap(&req, "aws4_request", "aws4_reqest")),
        Err(SigV4Error::AuthHeaderMalformed)
    );
}

#[test]
fn ct_s3_02_host_must_be_signed() {
    let req = signed("/bucket/key", "", &[], Payload::Unsigned);
    assert!(ok(&req).is_ok());
    let mut r = req.clone();
    let a = String::from_utf8(r.get("Authorization").unwrap().to_vec())
        .unwrap()
        .replace("host;", "");
    r.set("Authorization", &a);
    assert_eq!(ok(&r), Err(SigV4Error::AuthHeaderMalformed));
}

#[test]
fn ct_s3_02_auth_forms() {
    let req = signed("/bucket/key", "", &[], Payload::Unsigned);
    assert!(ok(&req).is_ok());
    let with = |v: &str| {
        let mut r = req.clone();
        r.set("Authorization", v);
        r
    };
    assert_eq!(
        ok(&with("AWS AKIAIOSFODNN7EXAMPLE:sig")),
        Err(SigV4Error::AuthFormUnsupported)
    );
    assert_eq!(
        ok(&with("AWS4-ECDSA-P256-SHA256 Credential=x")),
        Err(SigV4Error::AuthFormUnsupported)
    );
    assert_eq!(ok(&with("Bearer x")), Err(SigV4Error::AuthHeaderMalformed));
    let mut sts = req.clone();
    sts.set("x-amz-security-token", "t");
    assert_eq!(ok(&sts), Err(SigV4Error::AuthFormUnsupported));
    // presigned is the DEV-1 row: an explicit 501, never a pass or a 400 (INV-S3-22)
    let mut pre = req.clone();
    pre.query = b"X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=00".to_vec();
    assert_eq!(ok(&pre), Err(SigV4Error::PresignedNotImplemented));
    assert_eq!(
        SigV4Error::PresignedNotImplemented.s3_error(),
        ("NotImplemented", 501)
    );
    // two Authorization headers
    let mut two = req.clone();
    two.headers.push((
        b"authorization".to_vec(),
        req.get("Authorization").unwrap().to_vec(),
    ));
    assert_eq!(ok(&two), Err(SigV4Error::AuthHeaderMalformed));
}

#[test]
fn ct_s3_02_payload_modes() {
    let digest = hex(&common::sha256(b"body"));
    for (payload, mode) in [
        (Payload::Unsigned, PayloadMode::Unsigned),
        (
            Payload::Streaming,
            PayloadMode::Streaming {
                chunk_signed: true,
                trailer: false,
            },
        ),
        // the trailer modes are served since the XO ruling of 6 November 2026 (SEAM-07 §3.6.1); #347 signs the payload
        // line verbatim
        (
            Payload::Sha256Hex("STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER".into()),
            PayloadMode::Streaming {
                chunk_signed: true,
                trailer: true,
            },
        ),
        (
            Payload::Sha256Hex("STREAMING-UNSIGNED-PAYLOAD-TRAILER".into()),
            PayloadMode::Streaming {
                chunk_signed: false,
                trailer: true,
            },
        ),
        (
            Payload::Sha256Hex(digest.clone()),
            PayloadMode::SignedSha256(common::sha256(b"body")),
        ),
    ] {
        assert_eq!(ok(&signed("/b/k", "", &[], payload)), Ok(mode));
    }
    let req = signed("/b/k", "", &[], Payload::Unsigned);
    let mut missing = req.clone();
    missing.remove("x-amz-content-sha256");
    assert_eq!(ok(&missing), Err(SigV4Error::AuthHeaderMalformed));
    // the payload line is signed: a trailer mode swapped in after signing is a signature mismatch, never a pass
    let mut trailer = req.clone();
    trailer.set("x-amz-content-sha256", "STREAMING-UNSIGNED-PAYLOAD-TRAILER");
    assert_eq!(ok(&trailer), Err(SigV4Error::SignatureMismatch));
    // both trailer modes parse (no 501 at parse_authorization any more)
    for mode in [
        "STREAMING-UNSIGNED-PAYLOAD-TRAILER",
        "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER",
    ] {
        let mut t = req.clone();
        t.set("x-amz-content-sha256", mode);
        let pairs = t.pairs();
        assert!(parse_authorization(&t.head(&pairs)).is_ok(), "{mode}");
    }
    let streaming = signed("/b/k", "", &[], Payload::Streaming);
    let pairs = streaming.pairs();
    assert!(parse_authorization(&streaming.head(&pairs)).is_ok());
    let mut junk = req.clone();
    junk.set("x-amz-content-sha256", "not-a-digest");
    assert_eq!(ok(&junk), Err(SigV4Error::AuthHeaderMalformed));
    // the IngestHasher result against the declared digest (constant time)
    let d = common::sha256(b"body");
    assert!(verify_payload_digest(&d, &common::sha256(b"body")).is_ok());
    assert_eq!(
        verify_payload_digest(&d, &common::sha256(b"bodz")),
        Err(SigV4Error::ContentSha256Mismatch)
    );
}

#[test]
fn ct_s3_02_authority_headers_count_only_when_signed() {
    let signed_lock = signed(
        "/b/k",
        "",
        &[("x-nv-stx-lock-token", "t1")],
        Payload::Unsigned,
    );
    assert!(ok(&signed_lock).is_ok());
    let mut unsigned = signed("/b/k", "", &[], Payload::Unsigned);
    unsigned
        .headers
        .push((b"X-NV-STX-Lock-Token".to_vec(), b"t1".to_vec()));
    assert_eq!(ok(&unsigned), Err(SigV4Error::UnsignedAuthorityHeader));
    // refused by parse_authorization itself, i.e. before the akid is handed to any credential lookup (XO direction);
    // the signed copy parses
    let pairs = unsigned.pairs();
    assert_eq!(
        parse_authorization(&unsigned.head(&pairs)).unwrap_err(),
        SigV4Error::UnsignedAuthorityHeader
    );
    let pairs = signed_lock.pairs();
    assert!(parse_authorization(&signed_lock.head(&pairs)).is_ok());
}

/// The CT-S3-02 key cases nv-stx8 named, through the independent signer: each key verifies on its own bytes, and no
/// normalisation makes two different keys share a signature.
#[test]
fn ct_s3_02_keys_verify_on_their_own_bytes() {
    let long_1024 = format!("/b/{}", "k".repeat(1_024));
    let long_1025 = format!("/b/{}", "k".repeat(1_025));
    let keys = [
        "/b//double//slash",
        "/b/trailing/",
        "/b/a%2Fb",
        "/b/a/b",
        "/b/plus+sign",
        "/b/caf\u{e9}",   // NFC
        "/b/cafe\u{301}", // NFD
        "/b/space key",
        "/b/./dot/../seg",
        long_1024.as_str(),
        long_1025.as_str(), // the 1,024-byte limit is S3_KEY_TOO_LONG at parsing, not a signature matter
    ];
    for key in keys {
        let req = signed(key, "", &[], Payload::Unsigned);
        assert!(ok(&req).is_ok(), "{key}");
    }
    // NFC and NFD are different keys: the NFC signature never verifies the NFD bytes
    let nfc = signed("/b/caf\u{e9}", "", &[], Payload::Unsigned);
    let mut as_nfd = nfc.clone();
    as_nfd.path = signed("/b/cafe\u{301}", "", &[], Payload::Unsigned).path;
    assert_eq!(ok(&as_nfd), Err(SigV4Error::SignatureMismatch));
    // `a/b` and `a%2Fb` are different keys
    let slash = signed("/b/a/b", "", &[], Payload::Unsigned);
    let mut as_encoded = slash.clone();
    as_encoded.path = signed("/b/a%2Fb", "", &[], Payload::Unsigned).path;
    assert_eq!(ok(&as_encoded), Err(SigV4Error::SignatureMismatch));
}

#[test]
fn ct_s3_02_encoding_variants_share_one_canonical_form() {
    // `~`, `%7e` and `%7E` are one key; a raw `+` and `%2B` are one key (`+` is a literal plus, never a space)
    let canonical = |path: &[u8], query: &[u8]| {
        let o = Owned {
            method: b"GET".to_vec(),
            path: path.to_vec(),
            query: query.to_vec(),
            headers: vec![(b"host".to_vec(), b"h".to_vec())],
        };
        let pairs = o.pairs();
        canonical_request(
            &o.head(&pairs),
            b"host",
            b"UNSIGNED-PAYLOAD",
            &mut Scratch::default(),
        )
        .map(<[u8]>::to_vec)
    };
    let tilde = canonical(b"/b/a~b", b"").unwrap();
    assert_eq!(canonical(b"/b/a%7eb", b"").unwrap(), tilde);
    assert_eq!(canonical(b"/b/a%7Eb", b"").unwrap(), tilde);
    assert_eq!(
        canonical(b"/b/a+b", b"").unwrap(),
        canonical(b"/b/a%2Bb", b"").unwrap()
    );
    assert_ne!(
        canonical(b"/b/a+b", b"").unwrap(),
        canonical(b"/b/a%20b", b"").unwrap()
    );
    assert_eq!(
        canonical(b"/", b"q=a+b").unwrap(),
        canonical(b"/", b"q=a%2bb").unwrap()
    );
    // malformed escapes are refused before any lookup; the well-formed form passes
    for bad in [&b"/b/%"[..], b"/b/%G1", b"/b/%4"] {
        assert_eq!(canonical(bad, b""), Err(SigV4Error::UriMalformed));
    }
    assert!(canonical(b"/b/%41", b"").is_ok());
    assert_eq!(canonical(b"/", b"a=1&&b=2"), Err(SigV4Error::UriMalformed));
    assert_eq!(canonical(b"/", b"a=%zz"), Err(SigV4Error::UriMalformed));
}

/// The signed path and the operation's key share one decoder (SEAM-07 §3.6.2, `http::pct::decode_each`). The same
/// vectors as the `http::pct` unit suite, seen through the canonical request: each must decode exactly as the key path
/// decodes it, then re-encode with the AWS rule.
#[test]
fn ct_s3_02_canonical_path_uses_the_shared_single_decoding() {
    use nv_stx_cp_021_s3::http::pct::{PctError, decode_once};
    let path_line = |path: &[u8]| {
        let o = Owned {
            method: b"GET".to_vec(),
            path: path.to_vec(),
            query: Vec::new(),
            headers: vec![(b"host".to_vec(), b"h".to_vec())],
        };
        let pairs = o.pairs();
        canonical_request(
            &o.head(&pairs),
            b"host",
            b"UNSIGNED-PAYLOAD",
            &mut Scratch::default(),
        )
        .map(|c| {
            c.split(|&b| b == b'\n')
                .nth(1)
                .map(<[u8]>::to_vec)
                .unwrap_or_default()
        })
    };
    // (raw path, the key the shared decoder yields, the canonical path line)
    let vectors: [(&[u8], &[u8], &[u8]); 5] = [
        (b"/a%2Fb", b"/a/b", b"/a/b"),
        (b"/%7e%7E~", b"/~~~", b"/~~~"),
        (b"/a+b", b"/a+b", b"/a%2Bb"),
        // decoded once: `%252F` is the key `%2F`, never `/`
        (b"/%252F", b"/%2F", b"/%252F"),
        // nothing is normalised
        (b"/a//./b/../c/", b"/a//./b/../c/", b"/a//./b/../c/"),
    ];
    for (raw, key, line) in vectors {
        assert_eq!(decode_once(raw).unwrap(), key, "{raw:?}");
        assert_eq!(path_line(raw).unwrap(), line, "{raw:?}");
    }
    // the refusal set agrees too: every escape the key decoder refuses, the canonical path refuses
    for bad in [&b"/%"[..], b"/a%", b"/%2", b"/%G1", b"/%1G", b"/%%41"] {
        assert_eq!(decode_once(bad), Err(PctError::MalformedEscape), "{bad:?}");
        assert_eq!(path_line(bad), Err(SigV4Error::UriMalformed), "{bad:?}");
    }
}

/// The credential-scope bounds are the nv-stx-s3 contract constants (SEAM-07 §3.6.4, INV-S3-11): a request signed by the
/// independent signer with an access key ID and a region of exactly the bound verifies end to end; one byte more is
/// refused at parse, before any credential lookup. The lengths come from the constants, so the test follows them.
#[test]
fn ct_s3_02_credential_scope_bounds_are_the_nv_stx_s3_constants() {
    use nv_stx_s3::sigv4::{ACCESS_KEY_ID_MAX, SIGNING_REGION_MAX};
    let akid = "A".repeat(ACCESS_KEY_ID_MAX);
    let region = "r".repeat(SIGNING_REGION_MAX);
    let req = signed_as("/bucket/key", "", &[], Payload::Unsigned, &akid, &region);
    let verify_in = |r: &Owned| {
        let pairs = r.pairs();
        let head = r.head(&pairs);
        let auth = parse_authorization(&head)?;
        let k = k_signing(EXAMPLE_SECRET, "20130524", &region, "s3");
        let t = now(EXAMPLE_TIME_MS, EXAMPLE_TIME_MS);
        verify_header(
            &head,
            &auth,
            &k,
            &Expect {
                region: region.as_bytes(),
                now: &t,
            },
            &mut Scratch::default(),
        )
        .map(|v| (v.payload, auth.access_key_id.len(), auth.region.len()))
    };
    // PRESERVE: exactly the bound, end to end
    assert_eq!(
        verify_in(&req),
        Ok((PayloadMode::Unsigned, ACCESS_KEY_ID_MAX, SIGNING_REGION_MAX))
    );
    let swap = |from: &str, to: &str| {
        let mut r = req.clone();
        let a = String::from_utf8(r.get("Authorization").unwrap().to_vec())
            .unwrap()
            .replacen(from, to, 1);
        r.set("Authorization", &a);
        r
    };
    // DENY: one byte over either bound is malformed at parse, before any lookup
    let long_akid = swap(
        &format!("Credential={akid}/"),
        &format!("Credential={akid}A/"),
    );
    let long_region = swap(&format!("/{region}/"), &format!("/{region}r/"));
    for r in [&long_akid, &long_region] {
        let pairs = r.pairs();
        assert_eq!(
            parse_authorization(&r.head(&pairs)).map(|_| ()),
            Err(SigV4Error::AuthHeaderMalformed)
        );
    }
    // the swap itself is not what fails: the same edit at the bound passes. (The access key ID is not in the string to
    // sign, only in the key lookup, which `SigningKeyProvider` does; this test supplies kSigning directly.)
    let other_akid = swap(
        &format!("Credential={akid}/"),
        &format!("Credential={}/", "B".repeat(ACCESS_KEY_ID_MAX)),
    );
    assert_eq!(
        verify_in(&other_akid),
        Ok((PayloadMode::Unsigned, ACCESS_KEY_ID_MAX, SIGNING_REGION_MAX))
    );
}

/// Secret canary: the signature and kSigning never appear in Debug output or errors (INV-RPC-19, INV-AUZ-42).
#[test]
fn ct_s3_02_no_secret_in_debug() {
    let req = s3_chunked_example();
    let pairs = req.pairs();
    let head = req.head(&pairs);
    let auth = parse_authorization(&head).unwrap();
    let k = k_signing(EXAMPLE_SECRET, "20130524", "us-east-1", "s3");
    let t = now(EXAMPLE_TIME_MS, EXAMPLE_TIME_MS);
    let mut scratch = Scratch::default();
    let v = verify_header(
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
    let sig = "4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9";
    for text in [
        format!("{head:?}"),
        format!("{auth:?}"),
        format!("{v:?}"),
        format!("{scratch:?}"),
    ] {
        assert!(
            !text.contains(sig) && !text.contains(&hex(&k)) && !text.contains("4f232c43"),
            "{text}"
        );
    }
    // the canary still verifies
    assert_eq!(
        v.payload,
        PayloadMode::Streaming {
            chunk_signed: true,
            trailer: false
        }
    );
}

const SEAM07: &str = include_str!("../../../PLANS/architecture/seams/SEAM-07-s3-api.md");
const FRAGMENT: &str = include_str!("../../../schemas/errors/s3.v1.toml");

/// The §3.23 S3-domain row of `code`: (ordinal, S3 override code), from the document's pipe table.
fn domain_row(doc: &str, code: &str) -> Option<(u32, String)> {
    let row = doc
        .lines()
        .find(|l| l.contains(&format!("| `{code}` |")) && l.starts_with("| "))?;
    let cells: Vec<&str> = row.split('|').map(str::trim).collect();
    let ordinal = cells.get(1)?.parse().ok()?;
    let s3 = cells.get(4)?.trim_matches('`').to_owned();
    Some((ordinal, s3))
}

/// The §3.23 catalogue's HTTP status for an S3 code (`| `Code` | NNN | ...`).
fn catalogue_status(doc: &str, s3: &str) -> Option<u16> {
    let row = doc
        .lines()
        .find(|l| l.starts_with(&format!("| `{s3}` | ")))?;
    row.split('|').nth(2)?.trim().parse().ok()
}

/// The fragment row of `code`: (ordinal, status), parsed line by line (`name`, `ordinal`, `status` keys).
fn fragment_row(frag: &str, code: &str) -> Option<(u32, String)> {
    let mut lines = frag
        .lines()
        .skip_while(|l| *l != format!("name           = \"{code}\""));
    lines.next()?;
    let value = |key: &str, l: &str| {
        l.strip_prefix(key).map(|v| {
            v.trim()
                .trim_start_matches('=')
                .trim()
                .trim_matches('"')
                .to_owned()
        })
    };
    let (mut ordinal, mut status) = (None, None);
    for l in lines.take_while(|l| !l.is_empty()) {
        if let Some(v) = value("ordinal", l) {
            ordinal = v.parse().ok();
        }
        if let Some(v) = value("status", l) {
            status = Some(v);
        }
    }
    Some((ordinal?, status?))
}

/// One CT-S3-47 check: `code` is an active fragment row with the ordinal §3.23 gives it, and `rendering` is §3.23's S3
/// code with the catalogue's HTTP status. Both sources are files, never the code under test.
fn matches_contract(code: &str, rendering: (&str, u16)) -> Result<(), String> {
    let (ordinal, s3) = domain_row(SEAM07, code).ok_or(format!("{code}: no §3.23 row"))?;
    let (frag_ordinal, status) =
        fragment_row(FRAGMENT, code).ok_or(format!("{code}: not in s3.v1.toml"))?;
    if frag_ordinal != ordinal || status != "active" {
        return Err(format!(
            "{code}: fragment {frag_ordinal}/{status}, §3.23 {ordinal}"
        ));
    }
    if s3 != rendering.0 {
        return Err(format!("{code}: renders {}, §3.23 says {s3}", rendering.0));
    }
    match catalogue_status(SEAM07, &s3) {
        Some(http) if http == rendering.1 => Ok(()),
        other => Err(format!(
            "{code}: status {} vs catalogue {other:?}",
            rendering.1
        )),
    }
}

/// CT-S3-47 (pin half) and CT-S3-02: every refusal's registered name and S3 rendering equal SEAM-07 §3.23 and
/// `schemas/errors/s3.v1.toml` (SEAM-07 0.2: ordinals 33-35 cover the presigned and trailer refusals and the unsigned
/// authority header).
#[test]
fn ct_s3_02_code_names_are_the_section_3_23_rows() {
    use SigV4Error::*;
    let named = [
        (Anonymous, "S3_ANONYMOUS_REJECTED", ("AccessDenied", 403)),
        (
            AuthFormUnsupported,
            "S3_AUTH_FORM_UNSUPPORTED",
            ("InvalidRequest", 400),
        ),
        (
            PayloadModeNotImplemented,
            "S3_PAYLOAD_MODE_NOT_IMPLEMENTED",
            ("NotImplemented", 501),
        ),
        (
            PresignedNotImplemented,
            "S3_PRESIGNED_NOT_IMPLEMENTED",
            ("NotImplemented", 501),
        ),
        (
            UnsignedAuthorityHeader,
            "S3_AUTHORITY_HEADER_UNSIGNED",
            ("InvalidRequest", 400),
        ),
        (
            AuthHeaderMalformed,
            "S3_AUTH_HEADER_MALFORMED",
            ("AuthorizationHeaderMalformed", 400),
        ),
        (UriMalformed, "S3_URI_INVALID", ("InvalidURI", 400)),
        (
            RequestTimeSkewed,
            "S3_REQUEST_TIME_SKEWED",
            ("RequestTimeTooSkewed", 403),
        ),
        (
            SignatureMismatch,
            "S3_SIGNATURE_MISMATCH",
            ("SignatureDoesNotMatch", 403),
        ),
        (
            SignedHeaderMissing,
            "S3_SIGNATURE_MISMATCH",
            ("SignatureDoesNotMatch", 403),
        ),
        (
            ContentSha256Mismatch,
            "S3_CONTENT_SHA256_MISMATCH",
            ("XAmzContentSHA256Mismatch", 400),
        ),
        (
            ChunkSignatureMismatch,
            "S3_CHUNK_SIGNATURE_MISMATCH",
            ("SignatureDoesNotMatch", 403),
        ),
    ];
    for (e, code, rendering) in named {
        assert_eq!(e.code_name(), Some(code), "{e:?}");
        assert_eq!(e.s3_error(), rendering, "{e:?}");
        // the code's name and rendering against the two contract files
        let r = e.code_name().unwrap();
        assert_eq!(matches_contract(r, e.s3_error()), Ok(()), "{e:?}");
    }
    // The paired negatives: the same checker refuses a name in neither file, a rendering §3.23 does not give, a status
    // the catalogue does not give, and the retired ordinal 31 (a `reserved` row, not an active code).
    assert!(matches_contract("S3_NOT_A_CODE", ("NotImplemented", 501)).is_err());
    assert!(matches_contract("S3_AUTHORITY_HEADER_UNSIGNED", ("AccessDenied", 403)).is_err());
    assert!(matches_contract("S3_AUTHORITY_HEADER_UNSIGNED", ("InvalidRequest", 403)).is_err());
    assert!(matches_contract("S3_PREAUTH_BUDGET_EXHAUSTED", ("SlowDown", 503)).is_err());
    assert_eq!(fragment_row(FRAGMENT, "S3_PREAUTH_BUDGET_EXHAUSTED"), None);
    assert!(FRAGMENT.contains("[[reserved]]\nordinal = 31\n"));
}
