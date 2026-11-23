//! CP-008 derived output (WP-D2-09, S3.9 slice 1): a post-commit job that writes one deterministic JSON summary of each
//! committed object as a derived output, under the destination grant the host names for the job (CPD §3 L139).
//!
//! Its `#[hook("object.committed")]` runs after the PUT was acknowledged, so its answer never changes that PUT (SEAM-16
//! INV-EXT-24). Run as a job, it opens the one output the host allows per job under [`CommittedEvent::output_grant`],
//! writes the summary, closes it with the bytes' SHA-256, and acknowledges; the host then publishes it through its
//! `PublicationSink`, rechecking the grant, authority, locks, retention, quota and the job fence (INV-EXT-26/33).
//!
//! No self-trigger, in two halves. The kernel's derived-origin marker on the committed event (written only by a derived
//! publication, never forgeable by a client) keeps the host from dispatching any derived output, this one included
//! (INV-EXT-35); the `.nvstx-derived/` prefix is not that boundary, and a client's own object under it is an ordinary
//! committed object the host delivers. In addition, this plugin's input selector excludes its output prefix (WP-D2-09
//! design): an event or reprocessing request whose key is under [`GENERATED_PREFIX`], a client's object included, is
//! skipped with success, before any read and with no output ([`selected`]), so CP-008 never summarises a summary.
//!
//! The summary is RFC 8785 canonical JSON. It summarises what the event carries: bucket, key, length, content type,
//! the CP-007 `schema-version` user metadata when present, and the committed version's kind and ordinal
//! ([`CommittedEvent::version`]). Each version gets its own output key (`<key>/v<seq>.summary.json`, slice 2), so an
//! overwrite never replaces an older version's summary and two versions delivered out of order never collide. Slice 3
//! adds the source bytes' SHA-256 (`sha256`, lower-case hex), read sequentially through `read_range` (`source.read`):
//! the host reads exactly the committed version the event names. Without a source handle, or on any read refusal, the
//! job answers an author error and writes nothing: a summary never lacks its hash. Slice 4 adds the bounded list of the
//! source's top-level JSON keys (`top_level_keys`, with `top_level_keys_truncated`) when the source is a JSON object of
//! at most [`KEYS_SCAN_MAX`] bytes, scanned from the same bytes the hash reads; any other source has neither member.
#![forbid(unsafe_code)]

use nv_stx_plugin_sdk::digest::{Sha256, sha256};
use nv_stx_plugin_sdk::host::READ_MAX_LEN;
use nv_stx_plugin_sdk::prelude::*;

/// The generated prefix every derived output key starts with (SEAM-16 §3.15; `DerivedOutput::check`).
const GENERATED_PREFIX: &str = ".nvstx-derived/";
/// This package's directory under the generated prefix.
const OUTPUT_DIR: &str = "cp-008/";
/// The output key's suffix after the version ordinal.
const OUTPUT_SUFFIX: &str = ".summary.json";
/// The output's content type.
const CONTENT_TYPE: &str = "application/json";
/// The summary format, written into every summary so a reader can tell formats apart (v2 adds the version members, v3
/// the source bytes' `sha256`, v4 the top-level JSON keys).
const FORMAT: &str = "cp-008.summary.v4";
/// The CP-007 user metadata key whose value the summary records when present.
const SCHEMA_VERSION_KEY: &str = "schema-version";
/// (Slice 4) The largest source whose top-level JSON keys are listed: a larger one has no key members.
const KEYS_SCAN_MAX: u64 = 1024 * 1024;
/// (Slice 4) The most keys listed; past it `top_level_keys_truncated` is true.
const MAX_KEYS: usize = 32;
/// (Slice 4) The longest key listed, in UTF-8 bytes; a longer key is left out and `top_level_keys_truncated` is true.
const MAX_KEY_LEN: usize = 128;
/// (Slice 4) The deepest nesting the key scan follows; a deeper source has no key members.
const MAX_DEPTH: usize = 64;

/// (S3.9 slice 5a) An authorised explicit reprocessing request for one pinned version (`job.requested`): the same
/// summary of that version, written as the job's derived output under its grant (a new version of the same key). A
/// request naming a key under [`GENERATED_PREFIX`] is skipped the same way as a committed event ([`selected`]).
#[hook("job.requested")]
fn derive_on_request(ev: &CommittedEvent) -> Result<(), Reason> {
    derive_on_commit(ev)
}

/// Writes the committed object's summary as the job's derived output. An `Err` is an author error: the host consumes
/// the event and never delivers it again. Only a failure on the host's side (a timeout, a crash, a webhook the host
/// could not deliver, a binding-state call the host's store failed) leaves the event undelivered, so the host delivers it again on its job's backoff and dead-letters it
/// once the attempts are spent. Neither ever changes the acknowledged PUT.
#[hook("object.committed")]
fn derive_on_commit(ev: &CommittedEvent) -> Result<(), Reason> {
    // the input selector first: a key under the output prefix reads nothing and writes nothing
    if !selected(ev.key()) {
        return Ok(());
    }
    let Some(job) = ev.job() else {
        return Err(Reason::new(
            "not delivered as a job: no derived output can be written",
        ));
    };
    let Some(grant) = ev.output_grant() else {
        return Err(Reason::new("the job names no destination grant"));
    };
    let Some((seq, kind)) = ev.version() else {
        return Err(Reason::new(
            "the event names no committed version: no per-version output key",
        ));
    };
    // slice 3: the source bytes' hash first; no handle or a refused read writes nothing (slice 4: with the bytes of a
    // source small enough for its top-level keys to be listed)
    let (digest, kept) = source_sha256(ev)?;
    let keys = kept.as_deref().and_then(top_level_keys).map(bounded_keys);
    let body = summary(ev, seq, kind, &digest, keys.as_ref());
    let key = output_key(ev.key(), seq);
    let mut idem = Sha256::new();
    idem.update(FORMAT.as_bytes());
    idem.update(&[0]);
    idem.update(&key);
    idem.update(&[0]);
    idem.update(body.as_bytes());
    let output = job
        .begin_output(grant, &key, CONTENT_TYPE, &idem.finish())
        .map_err(refused)?;
    job.write_output(&output, body.as_bytes())
        .map_err(refused)?;
    job.finish_output(&output, &sha256(body.as_bytes()))
        .map_err(refused)?;
    Ok(())
}

nv_stx_plugin_sdk::plugin!(
    "nv-stx-cp-008-derived-output",
    derive_on_commit,
    derive_on_request
);

/// The input selector (WP-D2-09 design: "The input selector excludes the output prefix"): `false` for a key under
/// [`GENERATED_PREFIX`], whoever wrote it, so its event is skipped with success, no read and no output (never a nested
/// `.nvstx-derived/cp-008/.nvstx-derived/…` summary). The prefix is not a security boundary: the host's derived-origin
/// marker, not this check, keeps derived outputs from being dispatched.
fn selected(key: &str) -> bool {
    !key.starts_with(GENERATED_PREFIX)
}

/// A host refusal as the hook's reason: its registered code only, never object data.
fn refused(e: HostError) -> Reason {
    Reason::new(&format!("output refused: {}", e.code()))
}

/// (Slice 3) The SHA-256 of the committed object's bytes, read from offset 0 to the end in [`READ_MAX_LEN`] chunks
/// through the event's Source handle (the host reads the committed version the event names). No handle (the binding
/// lacks `source.read`), a refused read, a read that makes no progress before the end, or a length other than the
/// event's is an author error carrying only the host's code. (Slice 4) With the hash, the bytes themselves when the
/// event's length is at most [`KEYS_SCAN_MAX`] (for the key scan), else `None`.
fn source_sha256(ev: &CommittedEvent) -> Result<([u8; 32], Option<Vec<u8>>), Reason> {
    let Some(src) = ev.source() else {
        return Err(Reason::new(
            "no source handle: the summary's sha256 needs source.read",
        ));
    };
    let mut hash = Sha256::new();
    let mut kept = (ev.size() <= KEYS_SCAN_MAX).then(Vec::new);
    let mut offset = 0u64;
    loop {
        let chunk = ev
            .read_range(src, offset, READ_MAX_LEN)
            .map_err(|e| Reason::new(&format!("source read refused: {}", e.code())))?;
        hash.update(&chunk.bytes);
        if let Some(k) = kept.as_mut() {
            k.extend_from_slice(&chunk.bytes);
        }
        let n = u64::try_from(chunk.bytes.len()).unwrap_or(u64::MAX);
        offset = offset.saturating_add(n);
        if chunk.eof {
            break;
        }
        if n == 0 {
            return Err(Reason::new("source read made no progress before the end"));
        }
    }
    if offset != ev.size() {
        return Err(Reason::new(
            "source read ended at another length than the event's",
        ));
    }
    Ok((hash.finish(), kept))
}

/// (Slice 4) The top-level keys of `b` when it is exactly one JSON object (RFC 8259; whitespace around it allowed), in
/// document order with escapes decoded; `None` for anything else: another JSON value, invalid JSON, invalid UTF-8 or a
/// lone surrogate in a string, or nesting deeper than [`MAX_DEPTH`].
fn top_level_keys(b: &[u8]) -> Option<Vec<String>> {
    let mut i = 0;
    skip_ws(b, &mut i);
    expect(b, &mut i, b'{')?;
    let mut keys = Vec::new();
    skip_ws(b, &mut i);
    if b.get(i) == Some(&b'}') {
        i += 1;
    } else {
        loop {
            skip_ws(b, &mut i);
            keys.push(json_string(b, &mut i)?);
            skip_ws(b, &mut i);
            expect(b, &mut i, b':')?;
            skip_value(b, &mut i, 1)?;
            skip_ws(b, &mut i);
            match b.get(i)? {
                b',' => i += 1,
                b'}' => {
                    i += 1;
                    break;
                }
                _ => return None,
            }
        }
    }
    skip_ws(b, &mut i);
    (i == b.len()).then_some(keys)
}

/// (Slice 4) `keys` as the summary lists them: duplicates removed, sorted by UTF-16 code units (the order RFC 8785
/// sorts member names in), keys over [`MAX_KEY_LEN`] bytes left out, at most [`MAX_KEYS`]; with whether anything was
/// left out.
fn bounded_keys(mut keys: Vec<String>) -> (Vec<String>, bool) {
    keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    keys.dedup();
    let before = keys.len();
    keys.retain(|k| k.len() <= MAX_KEY_LEN);
    let mut truncated = keys.len() != before;
    if keys.len() > MAX_KEYS {
        keys.truncate(MAX_KEYS);
        truncated = true;
    }
    (keys, truncated)
}

fn skip_ws(b: &[u8], i: &mut usize) {
    while matches!(b.get(*i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
        *i += 1;
    }
}

fn expect(b: &[u8], i: &mut usize, c: u8) -> Option<()> {
    (b.get(*i) == Some(&c)).then(|| *i += 1)
}

/// One JSON value at `*i` skipped (strings checked as [`json_string`] does), at nesting `depth`.
fn skip_value(b: &[u8], i: &mut usize, depth: usize) -> Option<()> {
    if depth > MAX_DEPTH {
        return None;
    }
    skip_ws(b, i);
    match *b.get(*i)? {
        b'"' => json_string(b, i).map(|_| ()),
        b'{' => {
            *i += 1;
            skip_ws(b, i);
            if b.get(*i) == Some(&b'}') {
                *i += 1;
                return Some(());
            }
            loop {
                skip_ws(b, i);
                json_string(b, i)?;
                skip_ws(b, i);
                expect(b, i, b':')?;
                skip_value(b, i, depth + 1)?;
                skip_ws(b, i);
                match b.get(*i)? {
                    b',' => *i += 1,
                    b'}' => {
                        *i += 1;
                        return Some(());
                    }
                    _ => return None,
                }
            }
        }
        b'[' => {
            *i += 1;
            skip_ws(b, i);
            if b.get(*i) == Some(&b']') {
                *i += 1;
                return Some(());
            }
            loop {
                skip_value(b, i, depth + 1)?;
                skip_ws(b, i);
                match b.get(*i)? {
                    b',' => *i += 1,
                    b']' => {
                        *i += 1;
                        return Some(());
                    }
                    _ => return None,
                }
            }
        }
        b't' => literal(b, i, b"true"),
        b'f' => literal(b, i, b"false"),
        b'n' => literal(b, i, b"null"),
        b'-' | b'0'..=b'9' => number(b, i),
        _ => None,
    }
}

fn literal(b: &[u8], i: &mut usize, word: &[u8]) -> Option<()> {
    b.get(*i..*i + word.len())
        .filter(|w| *w == word)
        .map(|_| *i += word.len())
}

/// A JSON number (RFC 8259 §6): `-`? int frac? exp?, int being `0` or a non-zero digit then digits.
fn number(b: &[u8], i: &mut usize) -> Option<()> {
    let digits = |i: &mut usize| {
        let start = *i;
        while b.get(*i).is_some_and(u8::is_ascii_digit) {
            *i += 1;
        }
        *i > start
    };
    if b.get(*i) == Some(&b'-') {
        *i += 1;
    }
    match b.get(*i)? {
        b'0' => *i += 1,
        b'1'..=b'9' => {
            digits(i);
        }
        _ => return None,
    }
    if b.get(*i) == Some(&b'.') {
        *i += 1;
        digits(i).then_some(())?;
    }
    if matches!(b.get(*i), Some(b'e' | b'E')) {
        *i += 1;
        if matches!(b.get(*i), Some(b'+' | b'-')) {
            *i += 1;
        }
        digits(i).then_some(())?;
    }
    Some(())
}

/// The JSON string at `*i` (its opening quote), escapes decoded: `None` for an unescaped control character, a bad
/// escape, a lone surrogate, invalid UTF-8 or no closing quote.
fn json_string(b: &[u8], i: &mut usize) -> Option<String> {
    expect(b, i, b'"')?;
    let mut out = Vec::new();
    loop {
        match *b.get(*i)? {
            b'"' => {
                *i += 1;
                return String::from_utf8(out).ok();
            }
            b'\\' => {
                *i += 1;
                let c = match *b.get(*i)? {
                    b'"' => '"',
                    b'\\' => '\\',
                    b'/' => '/',
                    b'b' => '\u{08}',
                    b'f' => '\u{0c}',
                    b'n' => '\n',
                    b'r' => '\r',
                    b't' => '\t',
                    b'u' => {
                        let hi = hex4(b, *i + 1)?;
                        *i += 4;
                        if (0xD800..0xDC00).contains(&hi) {
                            // a high surrogate must be followed by `\u` and a low one
                            if b.get(*i + 1..*i + 3)? != b"\\u" {
                                return None;
                            }
                            let lo = hex4(b, *i + 3)?;
                            if !(0xDC00..0xE000).contains(&lo) {
                                return None;
                            }
                            *i += 6;
                            char::from_u32(0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00))?
                        } else {
                            char::from_u32(hi)?
                        }
                    }
                    _ => return None,
                };
                *i += 1;
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
            c if c < 0x20 => return None,
            c => {
                out.push(c);
                *i += 1;
            }
        }
    }
}

/// The four hex digits at `at` as a number.
fn hex4(b: &[u8], at: usize) -> Option<u32> {
    let s = core::str::from_utf8(b.get(at..at + 4)?).ok()?;
    if !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(s, 16).ok()
}

/// `bytes` as lower-case hex.
fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    out
}

/// The output key of version `seq` of the source `key`: `.nvstx-derived/cp-008/<key>/v<seq>.summary.json`.
fn output_key(key: &str, seq: u64) -> Vec<u8> {
    format!("{GENERATED_PREFIX}{OUTPUT_DIR}{key}/v{seq}{OUTPUT_SUFFIX}").into_bytes()
}

/// The summary of version `seq` (kind `kind`) of `ev` as RFC 8785 canonical JSON: members sorted by key (all ASCII
/// here, so byte order is the UTF-16 order JCS asks for), strings escaped as JCS does, the length and ordinal integers
/// (exact as an IEEE double up to 2^53); (slice 3) `digest` is the source bytes' SHA-256, written as lower-case hex;
/// (slice 4) `keys`, when the source is a listable JSON object, is its bounded key list and whether it was cut.
fn summary(
    ev: &CommittedEvent,
    seq: u64,
    kind: VersionKind,
    digest: &[u8; 32],
    keys: Option<&(Vec<String>, bool)>,
) -> String {
    let mut out = String::with_capacity(256);
    out.push('{');
    out.push_str("\"bucket\":");
    push_string(&mut out, ev.bucket());
    out.push_str(",\"content_type\":");
    push_string(&mut out, ev.content_type());
    out.push_str(",\"format\":");
    push_string(&mut out, FORMAT);
    out.push_str(",\"key\":");
    push_string(&mut out, ev.key());
    if let Some(v) = ev.user_metadata(SCHEMA_VERSION_KEY) {
        out.push_str(",\"schema_version\":");
        push_string(&mut out, v);
    }
    out.push_str(",\"sha256\":");
    push_string(&mut out, &hex(digest));
    out.push_str(",\"size\":");
    out.push_str(&ev.size().to_string());
    if let Some((list, truncated)) = keys {
        out.push_str(",\"top_level_keys\":[");
        for (n, k) in list.iter().enumerate() {
            if n > 0 {
                out.push(',');
            }
            push_string(&mut out, k);
        }
        out.push_str("],\"top_level_keys_truncated\":");
        out.push_str(if *truncated { "true" } else { "false" });
    }
    out.push_str(",\"version_kind\":");
    push_string(&mut out, kind.as_str());
    out.push_str(",\"version_seq\":");
    out.push_str(&seq.to_string());
    out.push('}');
    out
}

/// `s` as a JCS string (RFC 8785 §3.2.2.2): `"` and `\` escaped, the C0 controls as `\b \t \n \f \r` or `\u00xx`
/// (lower-case hex), every other character as itself.
fn push_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{0c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if u32::from(c) < 0x20 => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Unit tests of this worker's own logic (SEAM-16 INV-EXT-58: built with `CommittedEvent::new` and nothing beyond the
/// SDK). They are never host or integration evidence (INV-EXT-68): the storage test
/// `s3_9_cp008_stages_its_summary_under_the_jobs_grant` runs this worker for real.
#[cfg(test)]
mod author_unit_tests {
    use super::*;
    use std::collections::BTreeMap;

    fn ev(key: &str, size: u64, metadata: &[(&str, &str)], content_type: &str) -> CommittedEvent {
        let md: BTreeMap<String, String> = metadata
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        CommittedEvent::new("b1", key, size, md, content_type)
    }

    /// The golden expected output (`tests/golden/summary-v4.json`, no trailing newline): the summary of version 7
    /// (versioned) of the 94-byte `application/json` object `data/2026/report.json` of bucket `b1` with CP-007
    /// `schema-version` `3`, whose bytes are `tests/golden/source-v4.json`. The golden's `sha256` was computed by
    /// coreutils `sha256sum` over that file and its key list written by hand (duplicate `name` once, `caf\u00e9`
    /// decoded, sorted), neither by this code.
    #[test]
    fn unit_summary_matches_the_golden_output() {
        let golden = include_str!("../tests/golden/summary-v4.json");
        let source = include_bytes!("../tests/golden/source-v4.json");
        let e = ev(
            "data/2026/report.json",
            94,
            &[("schema-version", "3"), ("owner", "team-a")],
            "application/json",
        );
        let keys = top_level_keys(source).map(bounded_keys);
        assert_eq!(
            summary(
                &e,
                7,
                VersionKind::Versioned,
                &sha256(source),
                keys.as_ref()
            ),
            golden
        );
    }

    /// Without `schema-version` the member is absent (never `null`), and the members stay sorted (`sha256` between
    /// `key` and `size`). The empty object's hash is SHA-256 of no bytes (FIPS 180-4's well-known value). An empty
    /// source is not a JSON object: no key members.
    #[test]
    fn unit_summary_without_a_schema_version() {
        let e = ev("k", 0, &[], "");
        assert_eq!(top_level_keys(b""), None);
        assert_eq!(
            summary(&e, 1, VersionKind::Null, &sha256(b""), None),
            r#"{"bucket":"b1","content_type":"","format":"cp-008.summary.v4","key":"k","sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","size":0,"version_kind":"null","version_seq":1}"#
        );
    }

    /// (Slice 4) ALLOW: an object's top-level keys only (nested keys never), escapes decoded (including a surrogate
    /// pair), whitespace around and inside allowed; the empty object lists none, untruncated.
    #[test]
    fn unit_top_level_keys_of_an_object() {
        assert_eq!(
            top_level_keys(
                br#" { "a" : {"inner":1}, "b\"q" : [ {"deep":2} ], "\ud83d\ude00":0 } "#
            ),
            Some(vec![
                "a".to_owned(),
                "b\"q".to_owned(),
                "\u{1F600}".to_owned()
            ])
        );
        assert_eq!(top_level_keys(b"{}"), Some(Vec::new()));
        assert_eq!(bounded_keys(Vec::new()), (Vec::new(), false));
    }

    /// (Slice 4) DENY: anything but exactly one JSON object has no key list: another value, trailing bytes, invalid
    /// JSON, a raw control character, a lone surrogate, invalid UTF-8, a bad number, nesting past the bound.
    #[test]
    fn unit_no_keys_for_anything_but_one_json_object() {
        let deep = format!("{{\"k\":{}{}}}", "[".repeat(70), "]".repeat(70));
        for bad in [
            &b"[1,2]"[..],
            b"\"s\"",
            b"42",
            b"{\"a\":1} x",
            b"{\"a\":1,}",
            b"{\"a\" 1}",
            b"{\"a\":01}",
            b"{\"a\":1.}",
            b"{\"a\":tru}",
            b"{\"a\nb\":1}",
            b"{\"\\ud83d\":1}",
            b"{\"\\ude00\":1}",
            b"{\"\xff\":1}",
            b"{\"a\":1",
            deep.as_bytes(),
        ] {
            assert_eq!(
                top_level_keys(bad),
                None,
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    /// (Slice 4) The bound: duplicates once, sorted by UTF-16 code units (a supplementary character's surrogates sort
    /// before U+FFFF, the reverse of UTF-8 byte order), at most 32 keys and none over 128 bytes; anything left out sets
    /// `truncated`.
    #[test]
    fn unit_key_list_is_bounded_and_sorted_as_jcs_sorts() {
        let (keys, cut) = bounded_keys(vec![
            "\u{1F600}".to_owned(),
            "\u{FFFF}".to_owned(),
            "b".to_owned(),
            "a".to_owned(),
            "b".to_owned(),
        ]);
        assert_eq!(keys, ["a", "b", "\u{1F600}", "\u{FFFF}"]);
        assert!(!cut);
        let many: Vec<String> = (0..40).map(|n| format!("k{n:02}")).collect();
        let (keys, cut) = bounded_keys(many);
        assert_eq!((keys.len(), cut), (32, true));
        assert_eq!(keys[31], "k31");
        let (keys, cut) = bounded_keys(vec!["x".repeat(129), "y".to_owned()]);
        assert_eq!((keys, cut), (vec!["y".to_owned()], true));
    }

    /// The hash is written as lower-case hex, every byte two digits: SHA-256("abc") is FIPS 180-4's example B.1.
    #[test]
    fn unit_sha256_is_lower_case_hex() {
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(hex(&[0x00, 0x0f, 0xa0, 0xff]), "000fa0ff");
    }

    /// JCS string escaping: quote, backslash, the short C0 forms, other C0 as lower-case `\u00xx`, and non-ASCII and
    /// U+007F as themselves.
    #[test]
    fn unit_strings_are_escaped_as_jcs_does() {
        let mut s = String::new();
        push_string(&mut s, "a\"b\\c\u{08}\t\n\u{0c}\r\u{01}\u{1f}\u{7f}é✓");
        assert_eq!(s, "\"a\\\"b\\\\c\\b\\t\\n\\f\\r\\u0001\\u001f\u{7f}é✓\"");
    }

    /// One key per version: two versions of one source key never share an output key.
    #[test]
    fn unit_output_key_is_per_version_under_the_generated_prefix() {
        assert_eq!(
            output_key("data/x.csv", 3),
            b".nvstx-derived/cp-008/data/x.csv/v3.summary.json".to_vec()
        );
        assert_ne!(output_key("data/x.csv", 3), output_key("data/x.csv", 4));
    }

    /// The input selector, DENY: an event (or reprocessing request) for a key under the generated prefix, a client's
    /// object or a CP-008 summary, is skipped with success before anything else. The event is built with `::new`, so it
    /// has no source handle and no job: any read would be the "no source handle" error and any output the "not
    /// delivered as a job" error, so `Ok(())` shows that nothing was read and nothing written.
    #[test]
    fn unit_a_key_under_the_generated_prefix_is_skipped_with_no_read_and_no_output() {
        for key in [
            ".nvstx-derived/x",
            ".nvstx-derived/cp-008/a/v1.summary.json",
            ".nvstx-derived/",
        ] {
            assert!(!selected(key), "{key}");
            let e = ev(key, 94, &[], "application/json").with_version(1, VersionKind::Versioned);
            assert_eq!(derive_on_commit(&e), Ok(()), "object.committed {key}");
            assert_eq!(derive_on_request(&e), Ok(()), "job.requested {key}");
        }
    }

    /// The input selector, ALLOW: an ordinary key, including one that only resembles the prefix, is selected and goes
    /// on to the job checks (here the "not delivered as a job" author error, as with no selector); the golden summary
    /// test above pins what such a key's job writes.
    #[test]
    fn unit_an_ordinary_key_is_selected() {
        for key in [
            "data/2026/report.json",
            ".nvstx-derived",
            "nvstx-derived/x",
            "a/.nvstx-derived/x",
            ".NVSTX-DERIVED/x",
        ] {
            assert!(selected(key), "{key}");
            let e = ev(key, 1, &[], "text/plain").with_version(1, VersionKind::Versioned);
            let not_a_job = Err(Reason::new(
                "not delivered as a job: no derived output can be written",
            ));
            assert_eq!(derive_on_commit(&e), not_a_job, "object.committed {key}");
            assert_eq!(derive_on_request(&e), not_a_job, "job.requested {key}");
        }
    }

    /// DENY half: an event that is not a job writes nothing and is an author error (retried, then dead-lettered),
    /// never a silent success. (A job without a grant is the storage test's deny half: only the host builds a job.)
    #[test]
    fn unit_without_a_job_writes_nothing() {
        let e = ev("k", 1, &[], "text/plain");
        assert_eq!(
            derive_on_commit(&e),
            Err(Reason::new(
                "not delivered as a job: no derived output can be written"
            ))
        );
    }
}
