//! SEAM-07 CT-S3-48 (0.3): the `NormalizedOperation` wire form v1 (§3.9.1), both halves.
//!
//! Oracle: `tests/vectors/normalized-operation-v1.txt`, written by the independent reference
//! `tools/fixture-ref/s3_operation_ref.py` (its own deterministic-CBOR encoder, from the seam text; `--check` reproduces
//! it byte for byte). Each valid case decodes and our encoder reproduces its bytes exactly; each invalid case is refused
//! with its own error. The size bounds are built here by mutating a reference case (they test limits, not encoding).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use nv_stx_dcbor::DValue;
use nv_stx_s3::op::{
    BodyPlan, GetArgs, NormalizedOperation, OperationArgs, RangeSpec, S3OperationId,
};
use nv_stx_s3::wire::{MAX_OPERATION_LEN, S3WireError, decode_operation, encode_operation};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::version::PublicVersionSelector;

const VECTORS: &str = include_str!("vectors/normalized-operation-v1.txt");

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

struct Case {
    name: String,
    bytes: Vec<u8>,
    expect: String,
}

fn cases() -> Vec<Case> {
    let mut out: Vec<Case> = Vec::new();
    for line in VECTORS.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(n) = line
            .strip_prefix("[case ")
            .and_then(|l| l.strip_suffix(']'))
        {
            out.push(Case {
                name: n.to_owned(),
                bytes: Vec::new(),
                expect: String::new(),
            });
        } else if let Some(h) = line.strip_prefix("bytes=") {
            out.last_mut().unwrap().bytes = unhex(h);
        } else if let Some(e) = line.strip_prefix("expect=") {
            out.last_mut().unwrap().expect = e.to_owned();
        } else {
            panic!("unexpected vectors line: {line}");
        }
    }
    out
}

fn case(name: &str) -> Vec<u8> {
    cases().into_iter().find(|c| c.name == name).unwrap().bytes
}

/// Decode `bytes` as a dcbor map, change it, and re-encode it with the profile encoder.
fn mutate(bytes: &[u8], f: impl FnOnce(&mut Vec<(DValue, DValue)>)) -> Vec<u8> {
    let DValue::Map(mut m) = nv_stx_dcbor::decode(bytes, 65_536).unwrap() else {
        panic!("a reference operation is always a map")
    };
    f(&mut m);
    nv_stx_dcbor::encode(&DValue::Map(m)).unwrap()
}

fn set(m: &mut [(DValue, DValue)], key: u64, v: DValue) {
    let slot = m.iter_mut().find(|(k, _)| *k == DValue::Uint(key)).unwrap();
    slot.1 = v;
}

#[test]
fn ct_s3_48_vectors_cover_both_halves() {
    let c = cases();
    assert_eq!(c.len(), 36);
    assert_eq!(c.iter().filter(|c| c.expect.starts_with("ok")).count(), 9);
    assert_eq!(
        c.iter().filter(|c| c.expect.starts_with("err=")).count(),
        27
    );
}

/// PRESERVE: each reference operation decodes, its op is the reference op, and our encoder reproduces its bytes exactly.
#[test]
fn ct_s3_48_reference_operations_decode_and_reencode() {
    let mut checked = 0;
    for c in cases().iter().filter(|c| c.expect.starts_with("ok")) {
        let o =
            decode_operation(&c.bytes).unwrap_or_else(|e| panic!("[{}] refused: {e:?}", c.name));
        let want_op: u16 = c.expect.strip_prefix("ok op=").unwrap().parse().unwrap();
        assert_eq!(o.op.code(), want_op, "[{}]", c.name);
        assert_eq!(encode_operation(&o).unwrap(), c.bytes, "[{}] bytes", c.name);
        checked += 1;
    }
    assert_eq!(checked, 9);
}

/// DENY: each reference negative is refused with its own error.
#[test]
fn ct_s3_48_reference_negatives_are_refused() {
    let mut checked = 0;
    for c in cases().iter().filter(|c| c.expect.starts_with("err=")) {
        let want = c.expect.strip_prefix("err=").unwrap();
        let e = decode_operation(&c.bytes)
            .err()
            .unwrap_or_else(|| panic!("[{}] accepted", c.name));
        let got = format!("{e:?}");
        assert!(
            got == want || got.starts_with(&format!("{want}(")),
            "[{}] want {want}, got {got}",
            c.name
        );
        checked += 1;
    }
    assert_eq!(checked, 27);
}

/// SEAM-08 INV-RPC-20 / SEAM-07 INV-S3-10: the key crosses byte-exact, never normalised.
#[test]
fn ct_s3_48_the_key_is_byte_exact() {
    let o = decode_operation(&case("ok-key-utf8-byte-exact")).unwrap();
    assert_eq!(o.key.as_bytes(), "fötö/ünïcode 文件 .txt".as_bytes());
}

/// The size bounds, both halves: 1024-byte key and 2048 bytes of metadata accepted; 1025 and 2049 refused; more than
/// 16 384 bytes refused before parsing; every truncation of a valid operation refused.
#[test]
fn ct_s3_48_bounds_and_truncations() {
    let get = case("ok-get-whole");
    let at_limit = mutate(&get, |m| set(m, 6, DValue::Bytes(vec![b'k'; 1024])));
    let o = decode_operation(&at_limit).unwrap();
    assert_eq!(o.key.len(), 1024);
    assert_eq!(encode_operation(&o).unwrap(), at_limit);
    let over = mutate(&get, |m| set(m, 6, DValue::Bytes(vec![b'k'; 1025])));
    assert_eq!(decode_operation(&over), Err(S3WireError::BadKey));

    let put = case("ok-put-unsigned");
    let meta = |value_len: usize| {
        mutate(&put, |m| {
            set(
                m,
                8,
                DValue::Array(vec![
                    DValue::Uint(20),
                    DValue::Map(vec![
                        (DValue::Uint(1), DValue::Uint(5)),
                        (
                            DValue::Uint(4),
                            DValue::Array(vec![DValue::Array(vec![
                                DValue::text("m"),
                                DValue::Text("v".repeat(value_len)),
                            ])]),
                        ),
                    ]),
                ]),
            );
        })
    };
    assert!(
        decode_operation(&meta(2047)).is_ok(),
        "1 + 2047 = 2048 bytes is the limit"
    );
    assert_eq!(
        decode_operation(&meta(2048)),
        Err(S3WireError::Malformed("user_metadata size"))
    );

    assert_eq!(
        decode_operation(&vec![0u8; MAX_OPERATION_LEN + 1]),
        Err(S3WireError::TooLarge)
    );
    let full = case("ok-put-signed-full");
    for n in 0..full.len() {
        assert!(
            decode_operation(&full[..n]).is_err(),
            "prefix of {n} bytes accepted"
        );
    }
}

/// DENY at the encoder: nv-stx-lb can never send an operation the storage refuses. PRESERVE: the base encodes.
#[test]
fn ct_s3_48_the_encoder_refuses_what_the_decoder_refuses() {
    let base = decode_operation(&case("ok-put-unsigned")).unwrap();
    assert!(encode_operation(&base).is_ok());
    let with = |f: &dyn Fn(&mut NormalizedOperation)| {
        let mut o = base.clone();
        f(&mut o);
        encode_operation(&o)
    };
    assert_eq!(
        with(&|o| o.args = OperationArgs::GetObject(GetArgs { range: None })),
        Err(S3WireError::ArgsMismatch)
    );
    assert_eq!(
        with(&|o| o.body = BodyPlan::Relay { declared_length: 6 }),
        Err(S3WireError::ArgsMismatch)
    );
    assert_eq!(
        with(&|o| o.op = S3OperationId::HeadObject),
        Err(S3WireError::UnsupportedOperation)
    );
    assert_eq!(
        with(&|o| o.bucket = "AB".into()),
        Err(S3WireError::BadBucket)
    );
    assert_eq!(
        with(&|o| o.evidence.signed_headers = vec!["x-amz-date".into(), "host".into()]),
        Err(S3WireError::Malformed("signed_headers"))
    );
    assert_eq!(
        with(&|o| o.required_capabilities = vec![0]),
        Err(S3WireError::Malformed("required_capabilities"))
    );
    // a GET with a backwards range is refused; the same GET with a forward range encodes
    let mut get = decode_operation(&case("ok-get-whole")).unwrap();
    get.args = OperationArgs::GetObject(GetArgs {
        range: Some(RangeSpec::FromTo(5, 1)),
    });
    assert_eq!(encode_operation(&get), Err(S3WireError::Malformed("range")));
    get.args = OperationArgs::GetObject(GetArgs {
        range: Some(RangeSpec::FromTo(1, 5)),
    });
    assert!(encode_operation(&get).is_ok());
    // a HeadObject, args and all, has no wire form (answered by the lb, never relayed)
    get.op = S3OperationId::HeadObject;
    get.args = OperationArgs::HeadObject(GetArgs { range: None });
    assert_eq!(
        encode_operation(&get),
        Err(S3WireError::UnsupportedOperation)
    );
    // the key the encoder takes is already a SEAM-02 ObjectKey: an empty one cannot even be built
    assert!(ObjectKey::from_wire_bytes(b"").is_err());
}

/// XO ruling R2: a key DeleteObject (`Current`, no arguments, no body) encodes as `[23, {}]` and decodes back to itself.
/// DENY: a DeleteObject with a body, with another operation's arguments, and arguments carrying a field.
#[test]
fn ct_s3_48_a_delete_object_round_trips_with_no_args_and_no_body() {
    let mut del = decode_operation(&case("ok-get-whole")).unwrap();
    del.op = S3OperationId::DeleteObject;
    del.args = OperationArgs::DeleteObject;
    del.version = PublicVersionSelector::Current;
    let bytes = encode_operation(&del).unwrap();
    assert_eq!(decode_operation(&bytes).unwrap(), del);
    let mut with_body = del.clone();
    with_body.body = BodyPlan::Relay { declared_length: 0 };
    assert_eq!(encode_operation(&with_body), Err(S3WireError::ArgsMismatch));
    let mut get_args = del.clone();
    get_args.args = OperationArgs::GetObject(GetArgs { range: None });
    assert_eq!(encode_operation(&get_args), Err(S3WireError::ArgsMismatch));
    let extra = mutate(&bytes, |m| {
        set(
            m,
            8,
            DValue::Array(vec![
                DValue::Uint(23),
                DValue::Map(vec![(DValue::Uint(1), DValue::Uint(0))]),
            ]),
        );
    });
    assert!(decode_operation(&extra).is_err(), "a DeleteObject argument");
}

/// Pilot multipart (row L): Create, Complete and Abort encode as `[code, {}]` with no body, UploadPart as
/// `[31, {part_number, content_length, md5}]` with a relayed body of that length, and each decodes back to itself.
/// DENY: part number 0 or 10,001, a part without its body, a body length other than the part's, and a Create with a
/// body.
#[test]
fn ct_s3_48_multipart_steps_round_trip() {
    use nv_stx_s3::op::PartArgs;
    let base = decode_operation(&case("ok-get-whole")).unwrap();
    let with = |op, args, body| {
        let mut o = base.clone();
        o.op = op;
        o.args = args;
        o.body = body;
        o
    };
    for (op, args) in [
        (
            S3OperationId::CreateMultipartUpload,
            OperationArgs::CreateMultipartUpload,
        ),
        (
            S3OperationId::CompleteMultipartUpload,
            OperationArgs::CompleteMultipartUpload,
        ),
        (
            S3OperationId::AbortMultipartUpload,
            OperationArgs::AbortMultipartUpload,
        ),
    ] {
        let o = with(op, args.clone(), BodyPlan::None);
        assert_eq!(decode_operation(&encode_operation(&o).unwrap()).unwrap(), o);
        let bodied = with(op, args, BodyPlan::Relay { declared_length: 0 });
        assert_eq!(
            encode_operation(&bodied),
            Err(S3WireError::ArgsMismatch),
            "{op:?}"
        );
    }
    let part = |n, len, body| {
        with(
            S3OperationId::UploadPart,
            OperationArgs::UploadPart(PartArgs {
                part_number: n,
                content_length: len,
                content_md5: Some([0x5D; 16]),
            }),
            body,
        )
    };
    let ok = part(
        7,
        5_242_880,
        BodyPlan::Relay {
            declared_length: 5_242_880,
        },
    );
    assert_eq!(
        decode_operation(&encode_operation(&ok).unwrap()).unwrap(),
        ok
    );
    assert!(encode_operation(&part(0, 1, BodyPlan::Relay { declared_length: 1 })).is_err());
    assert!(encode_operation(&part(10_001, 1, BodyPlan::Relay { declared_length: 1 })).is_err());
    assert_eq!(
        encode_operation(&part(1, 1, BodyPlan::None)),
        Err(S3WireError::ArgsMismatch)
    );
    assert_eq!(
        encode_operation(&part(1, 2, BodyPlan::Relay { declared_length: 1 })),
        Err(S3WireError::ArgsMismatch)
    );
}

/// SEAM-07 §3.11 "Ranges": one range resolves against the object's length; oracle RFC 9110 §14.1.2 (a last byte past
/// the end is clamped, a suffix longer than the object is all of it, a first byte at or past the end is unsatisfiable).
#[test]
fn ct_s3_48_a_range_resolves_against_the_length_or_is_unsatisfiable() {
    for (r, len, want) in [
        (RangeSpec::FromTo(0, 9), 100, Some((0, 9))),
        (RangeSpec::FromTo(90, 200), 100, Some((90, 99))),
        (RangeSpec::FromTo(99, 99), 100, Some((99, 99))),
        (RangeSpec::From(10), 100, Some((10, 99))),
        (RangeSpec::Suffix(3), 100, Some((97, 99))),
        (RangeSpec::Suffix(500), 100, Some((0, 99))),
        // DENY: past the end, an empty object, a backwards range
        (RangeSpec::FromTo(100, 120), 100, None),
        (RangeSpec::From(100), 100, None),
        (RangeSpec::FromTo(0, 0), 0, None),
        (RangeSpec::Suffix(1), 0, None),
        (RangeSpec::FromTo(5, 1), 100, None),
    ] {
        assert_eq!(r.resolve(len), want, "{r:?} of {len}");
    }
}

/// SEAM-07 §3.11 `If-Match`: strong, byte-exact comparison against the stored ETag, quoted or not (oracle RFC 9110
/// §8.8.3.2 and §13.1.1: `*` matches any current version, a weak tag never matches). The precondition never travels
/// on the v1 wire (key 9 reserved): an operation still carrying one is refused, never sent unconditional.
#[test]
fn ct_s3_48_if_match_compares_strongly_and_never_crosses_the_wire() {
    use nv_stx_s3::op::{Conditions, IfMatch};
    let stored = b"\"0123456789abcdef0123456789abcdef\"";
    let tags = |t: &[&[u8]]| IfMatch::Tags(t.iter().map(|t| t.to_vec()).collect());
    assert!(IfMatch::Any.matches(stored));
    assert!(tags(&[b"0123456789abcdef0123456789abcdef"]).matches(stored));
    assert!(tags(&[b"x", b"0123456789abcdef0123456789abcdef"]).matches(stored));
    assert!(tags(&[b"abc"]).matches(b"abc"), "an unquoted stored tag");
    // DENY: another tag, a prefix, a weak tag, a case change
    assert!(!tags(&[b"0123456789abcdef0123456789abcdee"]).matches(stored));
    assert!(!tags(&[b"0123456789abcdef"]).matches(stored));
    assert!(!tags(&[b"W/\"0123456789abcdef0123456789abcdef\""]).matches(stored));
    assert!(!tags(&[b"0123456789ABCDEF0123456789ABCDEF"]).matches(stored));
    let mut get = decode_operation(&case("ok-get-whole")).unwrap();
    assert_eq!(get.conditions, Conditions::default(), "decoded with none");
    get.conditions.if_match = Some(IfMatch::Any);
    assert_eq!(encode_operation(&get), Err(S3WireError::UnsupportedField));
    get.conditions = Conditions::default();
    assert!(encode_operation(&get).is_ok());
}

/// SEAM-07 INV-S3-39: `Debug` shows no bucket name, key, host or metadata value.
#[test]
fn ct_s3_48_debug_redacts_customer_data() {
    let o = decode_operation(&case("ok-put-signed-full")).unwrap();
    let shown = format!("{o:?}");
    for secret in [
        "examplebucket",
        "photos",
        "s3.example.test",
        "text/plain",
        "a-meta",
        "x y",
    ] {
        assert!(!shown.contains(secret), "{secret} in {shown}");
    }
    assert!(shown.contains("key_len"), "{shown}");
    // a versioned selector shows only its kind, never the internal generation ID behind the token (INV-S3-39)
    let v = decode_operation(&case("ok-get-range-fromto-versioned")).unwrap();
    let shown = format!("{v:?}");
    assert!(shown.contains("\"versioned\""), "{shown}");
    assert!(!shown.contains("gn_") && !shown.contains("Id("), "{shown}");
}
