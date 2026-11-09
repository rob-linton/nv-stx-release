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
        let (k, v) = (form_decode(k)?, form_decode(v)?);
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
    }
    tags.sort();
    Ok(tags)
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
}
