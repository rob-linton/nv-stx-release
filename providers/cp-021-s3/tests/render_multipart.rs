//! CP-021's multipart result renders and the `uploadId` query value (SEAM-07 §3.15, multipart plan row C part 3).
//! Oracles: AWS's documented `InitiateMultipartUploadResult` and `CompleteMultipartUploadResult` documents and the
//! S3 multipart ETag form (`"<hex md5 of the binary part MD5s>-<N>"`), written here as literals; the upload ID's text is
//! SEAM-02's canonical form, built here from its rule, never by the renderer.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::num::NonZeroU64;

use nv_stx_cp_021_s3::adapter::{Cp021Adapter, upload_id_in_query};
use nv_stx_errors::err;
use nv_stx_s3::adapter::{S3ProtocolAdapter, S3Response, SuccessOutcome, multipart_etag};
use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::{RequestId, UploadId};
use nv_stx_types::name::ObjectKey;

fn adapter() -> Cp021Adapter {
    Cp021Adapter::new(ArtifactDigest([7u8; 32]), NonZeroU64::new(3).unwrap())
}

fn rid() -> RequestId {
    RequestId::from_bytes([0x5a; 16]).unwrap()
}

fn header<'a>(r: &'a S3Response, name: &str) -> Vec<&'a str> {
    r.headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
        .collect()
}

/// `up_` + 26 lower-case Crockford digits, first digit 0-7 (SEAM-02 §3.4).
const UP_TEXT: &str = "up_0123456789abcdefghjkmnpqrs";

fn upload() -> UploadId {
    UP_TEXT.parse().expect("a canonical upload id")
}

#[test]
fn initiate_renders_bucket_key_and_the_canonical_upload_id() {
    let key = ObjectKey::from_wire_bytes("dir/a&b<c>.bin".as_bytes()).unwrap();
    let r = adapter().render_success(
        SuccessOutcome::CreateMultipartUpload {
            bucket: "own",
            key: &key,
            upload_id: &upload(),
        },
        &rid(),
    );
    assert_eq!(r.status, 200);
    assert_eq!(header(&r, "Content-Type"), ["application/xml"]);
    assert_eq!(header(&r, "x-amz-request-id"), [rid().to_text().as_str()]);
    let want = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<InitiateMultipartUploadResult \
xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Bucket>own</Bucket><Key>dir/a&amp;b&lt;c&gt;.bin</Key>\
<UploadId>{UP_TEXT}</UploadId></InitiateMultipartUploadResult>"
    );
    assert_eq!(String::from_utf8(r.body).unwrap(), want);
}

#[test]
fn upload_part_renders_its_etag_header_and_no_body() {
    let r = adapter().render_success(
        SuccessOutcome::UploadPart {
            etag: b"\"5d41402abc4b2a76b9719d911017c592\"",
            checksum: None,
        },
        &rid(),
    );
    assert_eq!(r.status, 200);
    assert_eq!(header(&r, "ETag"), ["\"5d41402abc4b2a76b9719d911017c592\""]);
    assert!(header(&r, "x-amz-checksum-crc64nvme").is_empty());
    assert!(r.body.is_empty());
}

/// UploadPart echoes the part's verified checksum as S3 does (`x-amz-checksum-<alg>`, base64): the value a real 5 MiB
/// part had on the bed ("adN4Cmm6LcM=", aws-cli 2.39.5, an independent Python CRC-64/NVME), and a CRC32's.
#[test]
fn upload_part_echoes_its_verified_checksum() {
    let mut value = [0u8; 32];
    value[..8].copy_from_slice(&[0x69, 0xd3, 0x78, 0x0a, 0x69, 0xba, 0x2d, 0xc3]);
    let c = nv_stx_s3::adapter::VerifiedChecksum {
        algorithm: "CRC64NVME",
        value,
        len: 8,
    };
    let r = adapter().render_success(
        SuccessOutcome::UploadPart {
            etag: b"\"e\"",
            checksum: Some(&c),
        },
        &rid(),
    );
    assert_eq!(header(&r, "x-amz-checksum-crc64nvme"), ["adN4Cmm6LcM="]);
    let mut value = [0u8; 32];
    value[..4].copy_from_slice(&[0x84, 0xdf, 0x1c, 0x36]);
    let c = nv_stx_s3::adapter::VerifiedChecksum {
        algorithm: "CRC32",
        value,
        len: 4,
    };
    let r = adapter().render_success(
        SuccessOutcome::UploadPart {
            etag: b"\"e\"",
            checksum: Some(&c),
        },
        &rid(),
    );
    assert_eq!(header(&r, "x-amz-checksum-crc32"), ["hN8cNg=="]);
}

#[test]
fn complete_renders_the_result_document_with_the_multipart_etag() {
    // MD5("") is d41d8cd98f00b204e9800998ecf8427e; the S3 form appends -N and quotes it
    let digest: [u8; 16] = [
        0xd4, 0x1d, 0x8c, 0xd9, 0x8f, 0x00, 0xb2, 0x04, 0xe9, 0x80, 0x09, 0x98, 0xec, 0xf8, 0x42,
        0x7e,
    ];
    let etag = multipart_etag(digest, 13);
    assert_eq!(etag, "\"d41d8cd98f00b204e9800998ecf8427e-13\"");
    let key = ObjectKey::from_wire_bytes(b"big.bin").unwrap();
    let r = adapter().render_success(
        SuccessOutcome::CompleteMultipartUpload {
            bucket: "own",
            key: &key,
            etag: etag.as_bytes(),
            version_id: None,
        },
        &rid(),
    );
    assert_eq!(r.status, 200);
    assert!(header(&r, "x-amz-version-id").is_empty());
    let want = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<CompleteMultipartUploadResult \
xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Bucket>own</Bucket><Key>big.bin</Key>\
<ETag>&quot;d41d8cd98f00b204e9800998ecf8427e-13&quot;</ETag></CompleteMultipartUploadResult>";
    assert_eq!(String::from_utf8(r.body).unwrap(), want);
    // a versioned bucket carries the version header
    let r = adapter().render_success(
        SuccessOutcome::CompleteMultipartUpload {
            bucket: "own",
            key: &key,
            etag: etag.as_bytes(),
            version_id: Some(b"1abc"),
        },
        &rid(),
    );
    assert_eq!(header(&r, "x-amz-version-id"), ["1abc"]);
}

#[test]
fn a_complete_etag_that_is_not_a_safe_value_is_500() {
    let key = ObjectKey::from_wire_bytes(b"k").unwrap();
    let r = adapter().render_success(
        SuccessOutcome::CompleteMultipartUpload {
            bucket: "own",
            key: &key,
            etag: b"\"bad\r\nx\"",
            version_id: None,
        },
        &rid(),
    );
    assert_eq!(r.status, 500);
    assert!(!String::from_utf8_lossy(&r.body).contains("bad"));
}

#[test]
fn abort_is_204_with_only_the_request_id() {
    let r = adapter().render_success(SuccessOutcome::AbortMultipartUpload, &rid());
    assert_eq!(r.status, 204);
    assert!(r.body.is_empty());
    assert_eq!(r.headers.len(), 1);
    assert_eq!(header(&r, "x-amz-request-id"), [rid().to_text().as_str()]);
}

#[test]
fn the_upload_id_is_its_canonical_text_and_anything_else_is_no_such_upload() {
    assert_eq!(
        upload_id_in_query(format!("uploadId={UP_TEXT}").as_bytes()).unwrap(),
        upload()
    );
    assert_eq!(
        upload_id_in_query(format!("partNumber=3&uploadId={UP_TEXT}").as_bytes()).unwrap(),
        upload()
    );
    let bad = [
        String::new(),
        "partNumber=1".to_owned(),
        "uploadId=".to_owned(),
        // another kind's prefix, upper case, a base64url ID, one digit short, a first digit over 7, repeated
        "uploadId=bk_0123456789abcdefghjkmnpqrs".to_owned(),
        UP_TEXT.to_uppercase().replace("UP_", "uploadId=up_"),
        "uploadId=VXBsb2FkSWQtZXhhbXBsZQ".to_owned(),
        format!("uploadId={}", &UP_TEXT[..UP_TEXT.len() - 1]),
        "uploadId=up_8123456789abcdefghjkmnpqrs".to_owned(),
        format!("uploadId={UP_TEXT}&uploadId={UP_TEXT}"),
        "uploadId=%ZZ".to_owned(),
    ];
    for q in &bad {
        let e = upload_id_in_query(q.as_bytes()).expect_err(q);
        assert_eq!(e.error().code(), err::ERR_CONCEALED_NOT_FOUND, "{q}");
    }
}
