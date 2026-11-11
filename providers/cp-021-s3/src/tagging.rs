//! S3 object tags (S4.6, WP-D3-06, pilot): the `x-amz-tagging` header of a PutObject, parsed into the tag set the
//! version stores (SEAM-08 `PutTarget.tags`, SEAM-03 ObjectTags `0x15`), and the GetObjectTagging `Tagging` document.
//!
//! The header is a URL query string (`k1=v1&k2=v2`, `application/x-www-form-urlencoded`: `+` is a space, each `%XX` is
//! decoded once). The set follows S3's bounds, the same rule as SEAM-03's `tag_set_rule`: at most 10 tags; a key of
//! 1..=128 and a value of 0..=256 Unicode characters of UTF-8; no repeated key. Anything else is `S3_TAG_INVALID`
//! (`400`), refused before any dispatch, never truncated (SEAM-07 INV-S3-11).

use nv_stx_errors::s3 as codes;
use nv_stx_s3::adapter::{ParsedRequest, S3Error};

use crate::adapter::xml_text;
use crate::http::pct;

/// S3's bound: at most 10 tags on an object.
pub const MAX_TAGS: usize = 10;
/// S3's tag key bound, in Unicode characters.
pub const MAX_KEY_CHARS: usize = 128;
/// S3's tag value bound, in Unicode characters.
pub const MAX_VALUE_CHARS: usize = 256;

/// A parsed tag set: `(key, value)` pairs, ascending by key.
pub type TagSet = Vec<(Vec<u8>, Vec<u8>)>;

fn invalid() -> S3Error {
    S3Error::code(codes::S3_TAG_INVALID)
}

/// The PutObject's `x-amz-tagging`: no header is an empty set; one header is parsed by [`tag_set`]; a repeated header
/// is refused (two encodings of one set would be ambiguous).
///
/// # Errors
/// `S3_TAG_INVALID` for a repeated header or a set [`tag_set`] refuses.
pub fn put_tagging(req: &ParsedRequest<'_>) -> Result<TagSet, S3Error> {
    let mut values = req
        .headers()
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(b"x-amz-tagging"))
        .map(|&(_, v)| v);
    match (values.next(), values.next()) {
        (None, _) => Ok(Vec::new()),
        (Some(v), None) => tag_set(v),
        (Some(_), Some(_)) => Err(invalid()),
    }
}

/// One `x-amz-tagging` value as the tag set, sorted by key bytes (the one wire and stored encoding). An empty value is
/// an empty set. Each `key=value` pair is form-decoded once; a pair without `=` is a key with an empty value, as S3
/// reads it.
///
/// # Errors
/// `S3_TAG_INVALID`: a malformed escape, non-UTF-8 bytes, an empty key, a key over 128 or a value over 256
/// characters, a repeated key, or more than 10 tags.
pub fn tag_set(raw: &[u8]) -> Result<TagSet, S3Error> {
    let mut tags: TagSet = Vec::new();
    if raw.is_empty() {
        return Ok(tags);
    }
    for pair in raw.split(|&b| b == b'&') {
        // SEAM-07 INV-S3-11: an eleventh tag is refused before it is decoded
        if tags.len() == MAX_TAGS {
            return Err(invalid());
        }
        let (k, v) = match pair.iter().position(|&b| b == b'=') {
            Some(i) => (
                pair.get(..i).ok_or_else(invalid)?,
                pair.get(i.saturating_add(1)..).ok_or_else(invalid)?,
            ),
            None => (pair, &[][..]),
        };
        push_tag(&mut tags, form_decode(k)?, form_decode(v)?)?;
    }
    tags.sort();
    Ok(tags)
}

/// Adds one decoded tag to `tags` under the tag-set rule (UTF-8, key 1..=128 and value 0..=256 characters, no repeated
/// key); the caller bounds the count.
fn push_tag(tags: &mut TagSet, k: Vec<u8>, v: Vec<u8>) -> Result<(), S3Error> {
    let (Ok(ks), Ok(vs)) = (core::str::from_utf8(&k), core::str::from_utf8(&v)) else {
        return Err(invalid());
    };
    let kc = ks.chars().count();
    if kc == 0 || kc > MAX_KEY_CHARS || vs.chars().count() > MAX_VALUE_CHARS {
        return Err(invalid());
    }
    if tags.iter().any(|(t, _)| *t == k) {
        return Err(invalid());
    }
    tags.push((k, v));
    Ok(())
}

/// The largest PutObjectTagging body read: SEAM-07 §3.3's control envelope, as CompleteMultipartUpload's.
pub const BODY_MAX: usize = crate::complete::BODY_MAX;

/// The decoded bytes one `<Key>` or `<Value>` may hold before the character bounds are checked (a 256-character value
/// is at most 1,024 UTF-8 bytes); beyond it the text is refused as malformed, never cut.
const TEXT_MAX: usize = 4 * MAX_VALUE_CHARS;

/// S4.6 tagging slice 2: a PutObjectTagging body, the bounded parse of
///
/// ```xml
/// <Tagging xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
///   <TagSet><Tag><Key>k</Key><Value>v</Value></Tag>...</TagSet>
/// </Tagging>
/// ```
///
/// into the tag set, sorted by key, under the same rule as [`tag_set`]. An empty `TagSet` is the empty set (it removes
/// the version's tags, as S3 does). The reader is `crate::complete`'s schema-bound one: no DTD, comment, CDATA,
/// processing instruction past the declaration, attribute but the root's `xmlns`, unknown element or trailing bytes
/// (SEAM-07 INV-S3-08).
///
/// # Errors
/// `S3_MISSING_BODY` for an empty body; `S3_CONTROL_TOO_LARGE` above [`BODY_MAX`]; `S3_XML_MALFORMED` for a document
/// outside the shape, a `Tag` without exactly one `Key` and one `Value`, or text over its byte bound; `S3_TAG_INVALID`
/// for more than 10 tags, a key or value outside its bounds or not UTF-8, or a repeated key.
pub fn parse_tagging(body: &[u8]) -> Result<TagSet, S3Error> {
    use crate::complete::Cursor;
    let malformed = || S3Error::code(codes::S3_XML_MALFORMED);
    if body.is_empty() {
        return Err(S3Error::code(codes::S3_MISSING_BODY));
    }
    if body.len() > BODY_MAX {
        return Err(S3Error::code(codes::S3_CONTROL_TOO_LARGE));
    }
    let mut c = Cursor::new(body);
    c.prolog()?;
    c.open("Tagging", true)?;
    c.ws();
    c.open("TagSet", false)?;
    let mut tags: TagSet = Vec::new();
    loop {
        c.ws();
        if c.at(b"</") {
            c.close("TagSet")?;
            break;
        }
        c.open("Tag", false)?;
        // SEAM-07 INV-S3-11: an eleventh tag is refused before it is read
        if tags.len() == MAX_TAGS {
            return Err(invalid());
        }
        let (mut key, mut value) = (None, None);
        loop {
            c.ws();
            if c.at(b"</") {
                c.close("Tag")?;
                break;
            }
            let name = c.open_any()?;
            c.attributes(false)?;
            match name.as_slice() {
                b"Key" if key.is_none() => {
                    key = Some(c.text(TEXT_MAX)?);
                    c.close("Key")?;
                }
                b"Value" if value.is_none() => {
                    value = Some(c.text(TEXT_MAX)?);
                    c.close("Value")?;
                }
                _ => return Err(malformed()),
            }
        }
        let (Some(k), Some(v)) = (key, value) else {
            return Err(malformed());
        };
        push_tag(&mut tags, k, v)?;
    }
    c.ws();
    c.close("Tagging")?;
    c.ws();
    if !c.at_end() {
        return Err(malformed());
    }
    tags.sort();
    Ok(tags)
}

/// S4.6 Object Lock slice 1: a PutObjectLegalHold body, `<LegalHold><Status>ON|OFF</Status></LegalHold>` (the S3
/// namespace on the root is accepted, as on `Tagging`); `true` for `ON`. Parsed by the same bounded cursor, so a DTD,
/// an entity or any other element is refused (SEAM-07 INV-S3-08).
///
/// # Errors
/// `S3_MISSING_BODY` for an empty body; `S3_CONTROL_TOO_LARGE` above [`BODY_MAX`]; `S3_XML_MALFORMED` for a document
/// outside the shape, or a `Status` other than exactly `ON` or `OFF`.
pub fn parse_legal_hold(body: &[u8]) -> Result<bool, S3Error> {
    use crate::complete::Cursor;
    let malformed = || S3Error::code(codes::S3_XML_MALFORMED);
    if body.is_empty() {
        return Err(S3Error::code(codes::S3_MISSING_BODY));
    }
    if body.len() > BODY_MAX {
        return Err(S3Error::code(codes::S3_CONTROL_TOO_LARGE));
    }
    let mut c = Cursor::new(body);
    c.prolog()?;
    c.open("LegalHold", true)?;
    c.ws();
    c.open("Status", false)?;
    let on = match c.text(3)?.as_slice() {
        b"ON" => true,
        b"OFF" => false,
        _ => return Err(malformed()),
    };
    c.close("Status")?;
    c.ws();
    c.close("LegalHold")?;
    c.ws();
    if !c.at_end() {
        return Err(malformed());
    }
    Ok(on)
}

/// `application/x-www-form-urlencoded`: `+` is a space, then each `%XX` is decoded exactly once.
fn form_decode(raw: &[u8]) -> Result<Vec<u8>, S3Error> {
    let spaced: Vec<u8> = raw
        .iter()
        .map(|&b| if b == b'+' { b' ' } else { b })
        .collect();
    pct::decode_once(&spaced).map_err(|_| invalid())
}

/// The GetObjectTagging body's `<TagSet>` children, each key and value escaped as XML text (a stored tag is UTF-8 by
/// the tag-set rule; a byte string that is not is never rendered, so the set is skipped whole rather than shown in
/// part).
pub(crate) fn tag_set_xml(tags: &[(&[u8], &[u8])], out: &mut String) {
    let text: Option<Vec<(&str, &str)>> = tags
        .iter()
        .map(|(k, v)| Some((core::str::from_utf8(k).ok()?, core::str::from_utf8(v).ok()?)))
        .collect();
    for (k, v) in text.unwrap_or_default() {
        out.push_str("<Tag><Key>");
        xml_text(k, out);
        out.push_str("</Key><Value>");
        xml_text(v, out);
        out.push_str("</Value></Tag>");
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
    use super::*;

    fn pairs(raw: &str) -> Vec<(String, String)> {
        tag_set(raw.as_bytes())
            .unwrap()
            .into_iter()
            .map(|(k, v)| (String::from_utf8(k).unwrap(), String::from_utf8(v).unwrap()))
            .collect()
    }

    /// ALLOW: the AWS example, sorted by key; form decoding (`+`, `%20`, `%3D`, `%26`); a pair without `=`; an
    /// empty value; ten tags; the character bounds with four-byte characters; an empty header.
    #[test]
    fn a_tag_set_is_parsed_sorted_and_decoded_once() {
        assert_eq!(
            pairs("Project=Blue&Department=Finance"),
            [("Department", "Finance"), ("Project", "Blue")].map(|(k, v)| (k.into(), v.into()))
        );
        assert_eq!(
            pairs("a+b=c%20d&e%3Df=g%26h&flag&empty="),
            [("a b", "c d"), ("e=f", "g&h"), ("empty", ""), ("flag", "")]
                .map(|(k, v)| (k.into(), v.into()))
        );
        // %2B is a literal '+', decoded once: %252B stays %2B
        assert_eq!(pairs("k=%2B%252B"), [("k".to_owned(), "+%2B".to_owned())]);
        let ten: Vec<String> = (0..10).map(|i| format!("k{i}=v")).collect();
        assert_eq!(pairs(&ten.join("&")).len(), 10);
        let wide_key: String = "%F0%90%80%80".repeat(128); // U+10000, 128 characters
        let wide_value: String = "%F4%8F%BF%BF".repeat(256); // U+10FFFF, 256 characters
        assert_eq!(pairs(&format!("{wide_key}={wide_value}")).len(), 1);
        assert!(tag_set(b"").unwrap().is_empty());
    }

    /// DENY, each `S3_TAG_INVALID`: eleven tags, a 129-character key, a 257-character value, an empty key, a repeated
    /// key (also when only decoding makes it repeat), a malformed escape, and an escape that decodes to non-UTF-8.
    #[test]
    fn a_tag_set_outside_the_rule_is_refused() {
        let eleven: Vec<String> = (0..11).map(|i| format!("k{i:02}=")).collect();
        let k129 = format!("{}=v", "k".repeat(129));
        let v257 = format!("k={}", "v".repeat(257));
        for raw in [
            eleven.join("&"),
            k129,
            v257,
            "=v".to_owned(),
            "a=1&a=2".to_owned(),
            "a+b=1&a%20b=2".to_owned(),
            "k=%zz".to_owned(),
            "k=%FF".to_owned(),
        ] {
            let e = tag_set(raw.as_bytes()).expect_err(&raw);
            assert_eq!(e.error().code(), codes::S3_TAG_INVALID, "{raw}");
        }
    }

    fn doc(tags: &str) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Tagging xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
             <TagSet>{tags}</TagSet></Tagging>"
        )
    }

    /// ALLOW: the AWS SDK's document, sorted by key with entities decoded; an empty value; `Value` before `Key`; ten
    /// tags; an empty `TagSet` (the empty set); whitespace between elements.
    #[test]
    fn a_tagging_document_is_parsed_sorted_and_decoded() {
        let got = parse_tagging(
            doc(
                "<Tag><Key>Project</Key><Value>Blue &amp; Red</Value></Tag>\n  \
                 <Tag><Value></Value><Key>a&lt;b</Key></Tag>",
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(
            got,
            vec![
                (b"Project".to_vec(), b"Blue & Red".to_vec()),
                (b"a<b".to_vec(), Vec::new())
            ]
        );
        let ten: String = (0..10)
            .map(|i| format!("<Tag><Key>k{i}</Key><Value>v</Value></Tag>"))
            .collect();
        assert_eq!(parse_tagging(doc(&ten).as_bytes()).unwrap().len(), 10);
        assert!(parse_tagging(doc("").as_bytes()).unwrap().is_empty());
        let bare =
            "<Tagging><TagSet>\n<Tag><Key>k</Key><Value>v</Value></Tag>\n</TagSet></Tagging>";
        assert_eq!(parse_tagging(bare.as_bytes()).unwrap().len(), 1);
    }

    /// DENY: an empty body `S3_MISSING_BODY`; eleven tags, a repeated key, an empty or 129-character key and a
    /// 257-character value `S3_TAG_INVALID`; a DTD, an unknown element, a missing `Value`, a second `Key`, an attribute
    /// and trailing bytes `S3_XML_MALFORMED`.
    #[test]
    fn a_tagging_document_outside_the_shape_or_the_rule_is_refused() {
        assert_eq!(
            parse_tagging(b"").unwrap_err().error().code(),
            codes::S3_MISSING_BODY
        );
        let tag = |k: &str, v: &str| format!("<Tag><Key>{k}</Key><Value>{v}</Value></Tag>");
        let eleven: String = (0..11).map(|i| tag(&format!("k{i:02}"), "")).collect();
        for (case, body) in [
            ("eleven", doc(&eleven)),
            ("repeat", doc(&(tag("a", "1") + &tag("a", "2")))),
            ("empty key", doc(&tag("", "v"))),
            ("long key", doc(&tag(&"k".repeat(129), "v"))),
            ("long value", doc(&tag("k", &"v".repeat(257)))),
        ] {
            let e = parse_tagging(body.as_bytes()).expect_err(case);
            assert_eq!(e.error().code(), codes::S3_TAG_INVALID, "{case}");
        }
        for (case, body) in [
            (
                "dtd",
                format!("<!DOCTYPE x [<!ENTITY e \"x\">]>{}", doc(&tag("k", "v"))),
            ),
            (
                "unknown",
                doc("<Tag><Key>k</Key><Value>v</Value><X>1</X></Tag>"),
            ),
            ("no value", doc("<Tag><Key>k</Key></Tag>")),
            (
                "two keys",
                doc("<Tag><Key>k</Key><Key>j</Key><Value>v</Value></Tag>"),
            ),
            (
                "attribute",
                doc("<Tag a=\"1\"><Key>k</Key><Value>v</Value></Tag>"),
            ),
            ("trailing", doc(&tag("k", "v")) + "<x/>"),
            ("no tagset", "<Tagging></Tagging>".to_owned()),
        ] {
            let e = parse_tagging(body.as_bytes()).expect_err(case);
            assert_eq!(e.error().code(), codes::S3_XML_MALFORMED, "{case}");
        }
    }

    /// The `<TagSet>` children escape markup, and a set holding non-UTF-8 bytes renders nothing rather than a part.
    #[test]
    fn the_tag_set_document_escapes_its_text() {
        let mut out = String::new();
        tag_set_xml(&[(b"a<b", b"x&y"), (b"k", b"")], &mut out);
        assert_eq!(
            out,
            "<Tag><Key>a&lt;b</Key><Value>x&amp;y</Value></Tag><Tag><Key>k</Key><Value></Value></Tag>"
        );
        let mut none = String::new();
        tag_set_xml(&[(b"k", b"\xff")], &mut none);
        assert!(none.is_empty());
    }

    /// S4.6 Object Lock slice 1. ALLOW: the AWS document, with and without the declaration and namespace, `ON` and
    /// `OFF`. DENY: an empty body, another root, a missing or repeated `Status`, a status other than `ON`/`OFF` (case
    /// included), trailing content and a DTD.
    #[test]
    fn a_legal_hold_document_is_on_or_off() {
        let ns = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                  <LegalHold xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Status>ON</Status></LegalHold>";
        assert!(parse_legal_hold(ns.as_bytes()).unwrap());
        assert!(!parse_legal_hold(b"<LegalHold>\n  <Status>OFF</Status>\n</LegalHold>").unwrap());
        assert_eq!(
            parse_legal_hold(b"").unwrap_err().error().code(),
            codes::S3_MISSING_BODY
        );
        for bad in [
            &b"<Retention><Status>ON</Status></Retention>"[..],
            b"<LegalHold></LegalHold>",
            b"<LegalHold><Status>ON</Status><Status>ON</Status></LegalHold>",
            b"<LegalHold><Status>on</Status></LegalHold>",
            b"<LegalHold><Status>YES</Status></LegalHold>",
            b"<LegalHold><Status></Status></LegalHold>",
            b"<LegalHold><Status>ON</Status></LegalHold>x",
            b"<!DOCTYPE LegalHold [<!ENTITY s \"ON\">]><LegalHold><Status>&s;</Status></LegalHold>",
        ] {
            assert!(
                parse_legal_hold(bad).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }
}
