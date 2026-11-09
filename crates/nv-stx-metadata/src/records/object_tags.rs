//! The ObjectTags `0x15` body (SEAM-03 §3.4.1 row `0x15`, key `(bucket_id, key:esc, generation)`; MVP §7 L513): one
//! version's S3 tag set. A version with no tags has no row, never an empty body.
//!
//! Decoding goes through [`super::publication::decode_body`]: wire decode, the canonical re-encode check (R4), then
//! [`Body::check`], which applies [`tag_set_rule`]. The body names its own bucket, key and generation, and a reader
//! refuses a body stored under another version's key (R9's rule, [`crate::authority::Record::self_key`]).
//!
//! Pilot status (S4.6 slice 1, WP-D3-06, the multipart pattern): `0x0320` is this pilot's allocation in MD's `0x03xx`
//! range (main ends at `0x0319`; `0x031A` is pending in another lane). The §3.6.11 table row, an
//! `object-tags.v1.proto`, the generated `key-layout.v1.toml` `schemas` entry and reference-laid golden fixtures are
//! owed with the seam text (the daily docs PR); until then this file is the only definition of the bytes.

use super::publication::{Body, bad, id};
use crate::error::MdCodecError;

/// `schema_id` of [`ObjectTags`] (pilot allocation, see the module note).
pub const OBJECT_TAGS_SCHEMA_ID: u16 = 0x0320;
/// `schema_version` of [`ObjectTags`].
pub const OBJECT_TAGS_SCHEMA_VERSION: u16 = 1;
/// S3's tag-set bound: at most 10 tags on an object.
pub const MAX_TAGS: usize = 10;
/// S3's tag key bound, in Unicode characters.
pub const MAX_TAG_KEY_CHARS: usize = 128;
/// S3's tag value bound, in Unicode characters.
pub const MAX_TAG_VALUE_CHARS: usize = 256;

/// One tag: a UTF-8 key and value, stored as sent.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Tag {
    #[prost(bytes = "vec", tag = "1")]
    pub key: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub value: Vec<u8>,
}

/// The ObjectTags body v1 (pilot `0x0320`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ObjectTags {
    /// The 16-byte BucketId the row is stored under.
    #[prost(bytes = "vec", tag = "1")]
    pub bucket: Vec<u8>,
    /// The object key, exactly as stored in the row key.
    #[prost(bytes = "vec", tag = "2")]
    pub key: Vec<u8>,
    /// The 16-byte InternalGenerationId of the version the tags belong to.
    #[prost(bytes = "vec", tag = "3")]
    pub generation: Vec<u8>,
    /// 1..=10 tags, strictly ascending by key bytes ([`tag_set_rule`]).
    #[prost(message, repeated, tag = "4")]
    pub tags: Vec<Tag>,
}

/// The tag-set rule, shared by the body, the PUT target's decode and the read-plan answer: 1..=[`MAX_TAGS`] tags; each
/// key valid UTF-8 of 1..=[`MAX_TAG_KEY_CHARS`] characters, each value valid UTF-8 of 0..=[`MAX_TAG_VALUE_CHARS`];
/// keys strictly ascending by bytes, so unique and in one canonical order.
///
/// # Errors
/// The first rule broken, for the caller's own error type.
pub fn tag_set_rule<'a, I>(tags: I) -> Result<(), &'static str>
where
    I: IntoIterator<Item = (&'a [u8], &'a [u8])>,
{
    let mut n = 0usize;
    let mut prev: Option<&[u8]> = None;
    for (key, value) in tags {
        n = n.saturating_add(1);
        if n > MAX_TAGS {
            return Err("more than 10 tags");
        }
        let (Ok(k), Ok(v)) = (std::str::from_utf8(key), std::str::from_utf8(value)) else {
            return Err("a tag key or value is not UTF-8");
        };
        let kc = k.chars().count();
        if kc == 0 || kc > MAX_TAG_KEY_CHARS {
            return Err("a tag key outside 1..=128 characters");
        }
        if v.chars().count() > MAX_TAG_VALUE_CHARS {
            return Err("a tag value above 256 characters");
        }
        if prev.is_some_and(|p| p >= key) {
            return Err("tag keys not strictly ascending (a duplicate or unordered key)");
        }
        prev = Some(key);
    }
    if n == 0 {
        return Err("an empty tag set (no tags is no row)");
    }
    Ok(())
}

impl Body for ObjectTags {
    const SCHEMA_ID: u16 = OBJECT_TAGS_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(&self.bucket, "bucket is not a 16-byte non-zero id")?;
        id(&self.generation, "generation is not a 16-byte non-zero id")?;
        if self.key.is_empty() || self.key.len() > 1024 {
            return Err(bad("key outside 1..=1,024 bytes"));
        }
        // SEAM-03 INV-MD-38: S3's tag bounds (SEAM-07 INV-S3-11), refused precisely, never truncated
        tag_set_rule(
            self.tags
                .iter()
                .map(|t| (t.key.as_slice(), t.value.as_slice())),
        )
        .map_err(bad)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::publication::{decode_body, encode_body};

    fn tags(pairs: &[(&str, &str)]) -> ObjectTags {
        ObjectTags {
            bucket: vec![1; 16],
            key: b"k".to_vec(),
            generation: vec![2; 16],
            tags: pairs
                .iter()
                .map(|(k, v)| Tag {
                    key: k.as_bytes().to_vec(),
                    value: v.as_bytes().to_vec(),
                })
                .collect(),
        }
    }

    #[test]
    fn a_tag_set_round_trips_and_its_bounds_are_refused() {
        let ok = tags(&[("a", ""), ("b", "x")]);
        let bytes = encode_body(&ok).unwrap();
        assert_eq!(decode_body::<ObjectTags>(&bytes).unwrap(), ok);
        // ten tags, a 128-character key and a 256-character value are the bounds themselves
        let ten: Vec<(String, String)> = (0..10)
            .map(|i| (format!("k{i}"), "v".repeat(256)))
            .collect();
        let ten_ref: Vec<(&str, &str)> =
            ten.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        assert!(encode_body(&tags(&ten_ref)).is_ok());
        let long_key = "é".repeat(128);
        assert!(encode_body(&tags(&[(long_key.as_str(), "")])).is_ok());
        // DENY: 11 tags, a 129-character key, a 257-character value, a duplicate, an unordered pair, an empty key and
        // an empty set
        let eleven: Vec<(String, String)> = (0..11)
            .map(|i| (format!("k{i:02}"), String::new()))
            .collect();
        let eleven_ref: Vec<(&str, &str)> = eleven
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let k129 = "k".repeat(129);
        let v257 = "v".repeat(257);
        for bad_set in [
            tags(&eleven_ref),
            tags(&[(k129.as_str(), "")]),
            tags(&[("a", v257.as_str())]),
            tags(&[("a", "1"), ("a", "2")]),
            tags(&[("b", ""), ("a", "")]),
            tags(&[("", "v")]),
            tags(&[]),
        ] {
            assert!(encode_body(&bad_set).is_err(), "{bad_set:?}");
        }
        // DENY: non-UTF-8 bytes, and a body naming no version
        let mut not_utf8 = tags(&[]);
        not_utf8.tags.push(Tag {
            key: b"a".to_vec(),
            value: vec![0xff],
        });
        assert!(encode_body(&not_utf8).is_err());
        let mut no_gen = ok.clone();
        no_gen.generation.clear();
        assert!(encode_body(&no_gen).is_err());
    }
}
