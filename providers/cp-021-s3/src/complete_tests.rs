#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

//! The completion document parser. Oracles: AWS's documented CompleteMultipartUpload request body (S3 API reference),
//! the documents boto3/s3transfer and minio-go send, written here as literals, and SEAM-07 §3.3/§3.15 bounds.

use nv_stx_errors::{ErrorCode, s3 as codes};

use super::{BODY_MAX, CompletedPart, ETAG_MAX, PARTS_MAX, parse_complete};
use crate::checksum::Algorithm;

fn code(body: &[u8]) -> ErrorCode {
    parse_complete(body).expect_err("refused").error().code()
}

fn p(n: u16, e: &str) -> CompletedPart {
    CompletedPart {
        part_number: n,
        etag: e.to_owned(),
        checksum: None,
    }
}

/// boto3 (s3transfer) as sent by `aws s3 cp`: declaration, namespace, quoted ETags.
const BOTO3: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<CompleteMultipartUpload xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
<Part><ETag>\"5d41402abc4b2a76b9719d911017c592\"</ETag><PartNumber>1</PartNumber></Part>\
<Part><ETag>\"7d793037a0760186574b0282f2f435e7\"</ETag><PartNumber>2</PartNumber></Part>\
</CompleteMultipartUpload>";

#[test]
fn the_documents_clients_send_parse() {
    let want = vec![
        p(1, "5d41402abc4b2a76b9719d911017c592"),
        p(2, "7d793037a0760186574b0282f2f435e7"),
    ];
    assert_eq!(parse_complete(BOTO3.as_bytes()).unwrap(), want);
    // minio-go: no declaration, PartNumber first, entity-escaped quotes, pretty-printed
    let minio = "<CompleteMultipartUpload>\n  <Part>\n    <PartNumber>1</PartNumber>\n    \
<ETag>&quot;5d41402abc4b2a76b9719d911017c592&quot;</ETag>\n  </Part>\n  <Part>\n    \
<PartNumber>2</PartNumber>\n    <ETag>&#34;7d793037a0760186574b0282f2f435e7&#x22;</ETag>\n  </Part>\n\
</CompleteMultipartUpload>\n";
    assert_eq!(parse_complete(minio.as_bytes()).unwrap(), want);
    // an unquoted ETag reads the same; a gap in the numbering is the storage completion's concern, not order
    let gap = "<CompleteMultipartUpload><Part><PartNumber>3</PartNumber><ETag>abc</ETag></Part>\
<Part><PartNumber>10000</PartNumber><ETag>\"def\"</ETag></Part></CompleteMultipartUpload>";
    assert_eq!(
        parse_complete(gap.as_bytes()).unwrap(),
        vec![p(3, "abc"), p(10_000, "def")]
    );
}

#[test]
fn out_of_order_or_repeated_parts_are_invalid_part_order() {
    let two = |a: u16, b: u16| {
        format!(
            "<CompleteMultipartUpload><Part><PartNumber>{a}</PartNumber><ETag>x</ETag></Part>\
<Part><PartNumber>{b}</PartNumber><ETag>y</ETag></Part></CompleteMultipartUpload>"
        )
    };
    assert_eq!(code(two(2, 1).as_bytes()), codes::S3_PART_ORDER_INVALID);
    assert_eq!(code(two(4, 4).as_bytes()), codes::S3_PART_ORDER_INVALID);
    // PRESERVE: the same document ascending
    assert_eq!(parse_complete(two(1, 2).as_bytes()).unwrap().len(), 2);
}

#[test]
fn dtds_entities_comments_and_instructions_are_malformed() {
    let part = "<Part><PartNumber>1</PartNumber><ETag>x</ETag></Part>";
    let bad = [
        // a DTD with an internal entity (billion laughs needs one)
        format!(
            "<?xml version=\"1.0\"?><!DOCTYPE d [<!ENTITY a \"aaaa\">]><CompleteMultipartUpload>{part}</CompleteMultipartUpload>"
        ),
        // an external entity reference
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>&xxe;</ETag></Part></CompleteMultipartUpload>"
            .to_owned(),
        format!("<!-- c --><CompleteMultipartUpload>{part}</CompleteMultipartUpload>"),
        format!("<CompleteMultipartUpload><!-- c -->{part}</CompleteMultipartUpload>"),
        format!("<?pi x?><CompleteMultipartUpload>{part}</CompleteMultipartUpload>"),
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag><![CDATA[x]]></ETag></Part></CompleteMultipartUpload>"
            .to_owned(),
        // a character reference outside ASCII
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>&#256;</ETag></Part></CompleteMultipartUpload>"
            .to_owned(),
    ];
    for b in &bad {
        assert_eq!(code(b.as_bytes()), codes::S3_XML_MALFORMED, "{b}");
    }
    // PRESERVE: the same part with only the declaration
    let ok =
        format!("<?xml version=\"1.0\"?><CompleteMultipartUpload>{part}</CompleteMultipartUpload>");
    assert_eq!(parse_complete(ok.as_bytes()).unwrap(), vec![p(1, "x")]);
}

#[test]
fn wrong_shapes_are_malformed() {
    let doc = |inner: &str| format!("<CompleteMultipartUpload>{inner}</CompleteMultipartUpload>");
    let bad = [
        doc(""),
        doc("<Part><PartNumber>1</PartNumber></Part>"),
        doc("<Part><ETag>x</ETag></Part>"),
        doc("<Part><PartNumber>1</PartNumber><PartNumber>2</PartNumber><ETag>x</ETag></Part>"),
        doc("<Part><PartNumber>1</PartNumber><ETag>x</ETag><ETag>y</ETag></Part>"),
        doc("<Part><PartNumber>0</PartNumber><ETag>x</ETag></Part>"),
        doc("<Part><PartNumber>10001</PartNumber><ETag>x</ETag></Part>"),
        doc("<Part><PartNumber>+1</PartNumber><ETag>x</ETag></Part>"),
        doc("<Part><PartNumber> 1</PartNumber><ETag>x</ETag></Part>"),
        doc("<Part><PartNumber>1</PartNumber><ETag></ETag></Part>"),
        doc("<Part><PartNumber>1</PartNumber><ETag>\"\"</ETag></Part>"),
        doc("<Part><PartNumber>1</PartNumber><ETag>a b</ETag></Part>"),
        doc("<Part><PartNumber>1</PartNumber><ETag>x</ETag><Size>5</Size></Part>"),
        doc("<Part a=\"1\"><PartNumber>1</PartNumber><ETag>x</ETag></Part>"),
        doc("<Part><PartNumber>1</PartNumber><ETag/></Part>"),
        doc("<Other/>"),
        "<Complete><Part><PartNumber>1</PartNumber><ETag>x</ETag></Part></Complete>".to_owned(),
        doc("<Part><PartNumber>1</PartNumber><ETag>x</ETag></Part>") + "<extra/>",
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>x</ETag></Part>".to_owned(),
        doc("<Part><PartNumber>1</PartNumber><ETag>x</ETag></Part1>"),
        doc(&format!(
            "<Part><PartNumber>1</PartNumber><ETag>{}</ETag></Part>",
            "e".repeat(ETAG_MAX + 1)
        )),
    ];
    for b in &bad {
        assert_eq!(code(b.as_bytes()), codes::S3_XML_MALFORMED, "{b}");
    }
    // PRESERVE: the longest ETag, quoted
    let longest = doc(&format!(
        "<Part><PartNumber>1</PartNumber><ETag>\"{}\"</ETag></Part>",
        "e".repeat(ETAG_MAX)
    ));
    assert_eq!(
        parse_complete(longest.as_bytes()).unwrap()[0].etag.len(),
        ETAG_MAX
    );
}

/// A part checksum of a served algorithm is read and decoded for the storage completion to verify (never ignored);
/// the CRT transfer client's form, with the value a real 5 MiB part had on the bed ("adN4Cmm6LcM=", aws-cli 2.39.5).
/// One of an algorithm not served stays 501; a malformed value or a second checksum is InvalidDigest.
#[test]
fn a_part_checksum_is_read_for_verification_or_refused() {
    let crt = "<CompleteMultipartUpload xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Part><ETag>\"x\"</ETag>\
<ChecksumCRC64NVME>adN4Cmm6LcM=</ChecksumCRC64NVME><PartNumber>1</PartNumber></Part>\
<Part><PartNumber>2</PartNumber><ETag>y</ETag><ChecksumCRC32>AAAAAA==</ChecksumCRC32></Part></CompleteMultipartUpload>";
    let got = parse_complete(crt.as_bytes()).unwrap();
    assert_eq!(
        got[0].checksum,
        Some((
            Algorithm::Crc64Nvme,
            vec![0x69, 0xd3, 0x78, 0x0a, 0x69, 0xba, 0x2d, 0xc3]
        ))
    );
    assert_eq!(got[1].checksum, Some((Algorithm::Crc32, vec![0; 4])));
    let one = |inner: &str| {
        format!(
            "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>x</ETag>{inner}</Part></CompleteMultipartUpload>"
        )
    };
    assert_eq!(
        code(one("<ChecksumSHA1>AAAAAAAAAAAAAAAAAAAAAAAAAAA=</ChecksumSHA1>").as_bytes()),
        codes::S3_HEADER_UNSUPPORTED
    );
    assert_eq!(
        code(one("<ChecksumCRC64NVME>AAAAAA==</ChecksumCRC64NVME>").as_bytes()),
        codes::S3_DIGEST_MALFORMED,
        "4 bytes for an 8-byte algorithm"
    );
    assert_eq!(
        code(one("<ChecksumCRC32>A!AA</ChecksumCRC32>").as_bytes()),
        codes::S3_DIGEST_MALFORMED
    );
    assert_eq!(
        code(
            one("<ChecksumCRC32>AAAAAA==</ChecksumCRC32><ChecksumCRC32C>AAAAAA==</ChecksumCRC32C>")
                .as_bytes()
        ),
        codes::S3_DIGEST_MALFORMED
    );
}

#[test]
fn size_and_count_bounds() {
    assert_eq!(code(b""), codes::S3_MISSING_BODY);
    let mut big = b"<CompleteMultipartUpload>".to_vec();
    big.resize(BODY_MAX + 1, b' ');
    assert_eq!(code(&big), codes::S3_CONTROL_TOO_LARGE);
    // 10,000 parts parse (under the envelope); a 10,001st is refused
    let mut doc = String::from("<CompleteMultipartUpload>");
    for n in 1..=PARTS_MAX {
        doc.push_str(&format!(
            "<Part><PartNumber>{n}</PartNumber><ETag>\"5d41402abc4b2a76b9719d911017c592\"</ETag></Part>"
        ));
    }
    let ok = format!("{doc}</CompleteMultipartUpload>");
    assert!(ok.len() <= BODY_MAX);
    assert_eq!(parse_complete(ok.as_bytes()).unwrap().len(), PARTS_MAX);
    // a 10,001st part (its number is ascending only because the parser refuses the count first)
    let over = format!(
        "{doc}<Part><PartNumber>9999</PartNumber><ETag>x</ETag></Part></CompleteMultipartUpload>"
    );
    assert_eq!(code(over.as_bytes()), codes::S3_XML_MALFORMED);
}
