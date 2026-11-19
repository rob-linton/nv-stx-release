//! A bucket binding's settings values (WP-D1-08 task 2, slice C2; nv-stx's SEAM-03 and SEAM-02 rulings of
//! 10 November 2026): PluginBinding `0x80` body field 32 `settings`, the RFC 8785 (JCS) canonical JSON of the binding's
//! `bucket_binding`-scope settings object, next to the `schema_digest` it was validated against.
//!
//! The rules MD checks on every write and read (all `MD_VALUE_MALFORMED`):
//! 1. A record carrying `settings` requires capability [`BINDING_SETTINGS_CAP`] (SEAM-02 §3.12 `md.binding-settings`)
//!    in its value header, and only such a record carries it: a configless binding keeps its earlier bytes and stays
//!    readable by a reader that predates the field ([`check_caps`]).
//! 2. Present settings are [`MIN_SETTINGS_LEN`]..=[`MAX_SETTINGS_LEN`] bytes of one canonical JSON object, never under
//!    a configless schema ([`check_settings`]).
//!
//! Nothing beyond that is checked here: the values against the schema are the writer's check, and SEAM-16 compares
//! `schema_digest` at worker start. The bytes are tenant data: MD never renders them (`Debug` shows the length).
//! Secret-classed fields never reach this field: the writer refuses them (SEAM-16 §3.22.3).

use super::publication::bad;
use crate::error::MdCodecError;

/// SEAM-02 §3.12 `compact_code` of `md.binding-settings`: the value header's `required_caps` names it exactly when the
/// body carries `settings`.
pub const BINDING_SETTINGS_CAP: u16 = 0x0004;
/// SEAM-02 §3.12 `compact_code` of `md.lineage` (minimum version 1, semantics MD): the value header's `required_caps`
/// names it exactly when an ObjectVersion body carries field 24 `lineage_ref` (S3.5 slice 2, [`check_lineage_caps`]).
// SEAM-03 INV-MD-39: SEAM-02 §3.12 md.lineage 0x0005 (owner ruling 14 Nov 2026, row pending in the daily docs PR)
pub const LINEAGE_CAP: u16 = 0x0005;
/// SEAM-02 §3.12 `compact_code` of `md.cleared_at` (minimum version 1, semantics MD): the value header's
/// `required_caps` names it exactly when an ObjectHead body carries a non-zero field 10 `cleared_at_tso` (S6.23, the
/// SEAM-03 owner's ruling: a reader that predates the stamp refuses the head `MD_UNKNOWN_REQUIRED_CAPABILITY`,
/// [`check_cleared_at_caps`]).
// SEAM-03 INV-MD-39: SEAM-02 §3.12 md.cleared_at 0x0006 (owner ruling 18 Nov 2026, row pending in the daily docs PR)
pub const CLEARED_AT_CAP: u16 = 0x0006;
/// SEAM-02 §3.12 `compact_code` of `md.delete-mark` (minimum version 1, semantics MD): the binary writes an
/// UnstampedDeleteMark `0x1C` row in the same transaction as every head-clearing write that carries no order stamp (S6.23
/// (b2), [`super::delete_mark`]). No record's `required_caps` names it: it is advertised only (NodeMdCapabilities
/// `0x23`), so a joiner under the S6.23 floor is admitted only when it lists it.
// SEAM-03 INV-MD-39: SEAM-02 §3.12 md.delete-mark 0x0007 (SEAM-03 owner's yes of 18 Nov 2026, row pending in the daily
// docs PR)
pub const DELETE_MARK_CAP: u16 = 0x0007;
/// SEAM-02 §3.12 `compact_code` of `md.binding-output` (minimum version 1, semantics MD): the value header's
/// `required_caps` names it exactly when a PluginBinding body carries field 17 `output` (S3.5 (b),
/// [`check_output_caps`]).
// SEAM-03 INV-MD-39: SEAM-02 §3.12 md.binding-output 0x0008 (owner ruling 18 Nov 2026, row pending in the daily docs PR)
pub const BINDING_OUTPUT_CAP: u16 = 0x0008;
/// SEAM-02 §3.12 `compact_code` of `md.binding-created-by` (minimum version 1, semantics MD): the value header's
/// `required_caps` names it exactly when a PluginBinding body carries field 30 `created_by`
/// ([`check_created_by_caps`]).
// SEAM-03 INV-MD-39: SEAM-02 §3.12 md.binding-created-by 0x0009 (row pending in the daily docs PR)
pub const BINDING_CREATED_BY_CAP: u16 = 0x0009;
/// The shortest settings value: `{}`.
pub const MIN_SETTINGS_LEN: usize = 2;
/// The longest settings value (16 KiB, inside the 64 KiB value bound).
pub const MAX_SETTINGS_LEN: usize = 16_384;
/// SHA-256 of the configless schema text `{"additionalProperties":false,"type":"object"}` (`nv_stx_package::
/// assemble::CONFIGLESS_SCHEMA`). A binding never pins this quantity (it pins [`CONFIGLESS_SCOPES_SHA256`]); it is
/// refused too, as a second spelling of "no settings".
pub const CONFIGLESS_SCHEMA_SHA256: [u8; 32] = [
    0xcd, 0x1a, 0x46, 0x3c, 0x46, 0xd6, 0x26, 0x41, 0x34, 0x44, 0x7d, 0xb1, 0x7a, 0x8c, 0x3c, 0x7a,
    0xbe, 0x5b, 0x9a, 0x24, 0x88, 0xc6, 0xd7, 0x59, 0xfe, 0xa6, 0x6d, 0xa1, 0xf9, 0x6b, 0x13, 0x3e,
];
/// The descriptor `schema_digest` every configless plugin release carries, and so the one its binding pins: SHA-256
/// over JCS(`scopes`) = `[{"schema":{"additionalProperties":false,"type":"object"},"scope":"bucket_binding"}]`
/// (`nv_stx_package::assemble::configless_release_descriptor(_, "bucket_binding")`, which `nv-stx-plugin pack`
/// writes for a configless package). A binding pinned to it has no settings.
pub const CONFIGLESS_SCOPES_SHA256: [u8; 32] = [
    0x36, 0x06, 0x6a, 0xe0, 0x1d, 0x28, 0x41, 0x3f, 0xfb, 0x79, 0xc5, 0x8f, 0x40, 0xce, 0x1a, 0x90,
    0xec, 0x79, 0x89, 0x91, 0xf9, 0x18, 0xd7, 0xa5, 0xaa, 0x43, 0x32, 0xc0, 0x6b, 0x90, 0x53, 0x24,
];
/// The deepest nesting a settings value may have.
const MAX_DEPTH: usize = 32;
/// The largest integer magnitude (I-JSON, 2^53 - 1).
const MAX_SAFE: u64 = (1 << 53) - 1;

/// Whether `schema_digest` names a schema with no settings: the configless release descriptor's scopes digest, the
/// configless schema text's digest, or the all-zero digest a bed release without a settings schema pins.
#[must_use]
pub fn is_configless(schema_digest: &[u8]) -> bool {
    schema_digest == CONFIGLESS_SCOPES_SHA256
        || schema_digest == CONFIGLESS_SCHEMA_SHA256
        || schema_digest.iter().all(|b| *b == 0)
}

/// Rule 2: `settings` is one canonical JSON object of a bounded size under a schema that has settings.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a length outside the bounds, a configless `schema_digest`, bytes that are not UTF-8 JSON,
/// not an object, or not in canonical form.
pub fn check_settings(settings: &[u8], schema_digest: &[u8]) -> Result<(), MdCodecError> {
    if !(MIN_SETTINGS_LEN..=MAX_SETTINGS_LEN).contains(&settings.len()) {
        return Err(bad("settings is not 2..=16384 bytes"));
    }
    if is_configless(schema_digest) {
        return Err(bad("settings under a configless schema"));
    }
    let text = core::str::from_utf8(settings).map_err(|_| bad("settings is not UTF-8"))?;
    if !text.starts_with('{') {
        return Err(bad("settings is not a JSON object"));
    }
    let mut p = Canonical {
        s: input(text.as_bytes()),
        i: 0,
    };
    p.value(0)?;
    if p.i != p.s.len() {
        return Err(bad("settings has trailing bytes"));
    }
    Ok(())
}

/// Rule 1: the header names [`BINDING_SETTINGS_CAP`] exactly when the body carries settings, and only on a
/// PluginBinding body. `has_settings` is `None` for a body of another schema.
///
/// # Errors
/// `MD_VALUE_MALFORMED` when the capability and the field disagree.
pub fn check_caps(required_caps: &[u16], has_settings: Option<bool>) -> Result<(), MdCodecError> {
    let cap = required_caps.contains(&BINDING_SETTINGS_CAP);
    match (cap, has_settings) {
        (false, None | Some(false)) | (true, Some(true)) => Ok(()),
        (true, _) => Err(bad("md.binding-settings required without settings")),
        (false, Some(true)) => Err(bad("settings without md.binding-settings")),
    }
}

/// S3.5 slice 2 (SEAM-03 INV-MD-39): the header names [`LINEAGE_CAP`] exactly when the body is an ObjectVersion that
/// carries field 24 `lineage_ref`. `has_lineage` is `None` for a body of another schema. Both mismatches are refused:
/// the capability without the field, and the field without the capability (a reader that predates the field would
/// otherwise serve a derived version as an ordinary one).
///
/// # Errors
/// `MD_VALUE_MALFORMED` when the capability and the field disagree.
pub fn check_lineage_caps(
    required_caps: &[u16],
    has_lineage: Option<bool>,
) -> Result<(), MdCodecError> {
    let cap = required_caps.contains(&LINEAGE_CAP);
    match (cap, has_lineage) {
        (false, None | Some(false)) | (true, Some(true)) => Ok(()),
        (true, _) => Err(bad("md.lineage required without lineage_ref")),
        (false, Some(true)) => Err(bad("lineage_ref without md.lineage")),
    }
}

/// S6.23 (SEAM-03 INV-MD-39): the header names [`CLEARED_AT_CAP`] exactly when the body is an ObjectHead that carries
/// a non-zero field 10 `cleared_at_tso`. `has_stamp` is `None` for a body of another schema. Both mismatches are
/// refused: the capability without the stamp, and the stamp without the capability (a reader that predates the field
/// would otherwise refuse the head as malformed instead of naming the capability it lacks).
///
/// # Errors
/// `MD_VALUE_MALFORMED` when the capability and the stamp disagree.
pub fn check_cleared_at_caps(
    required_caps: &[u16],
    has_stamp: Option<bool>,
) -> Result<(), MdCodecError> {
    let cap = required_caps.contains(&CLEARED_AT_CAP);
    match (cap, has_stamp) {
        (false, None | Some(false)) | (true, Some(true)) => Ok(()),
        (true, _) => Err(bad("md.cleared_at required without cleared_at_tso")),
        (false, Some(true)) => Err(bad("cleared_at_tso without md.cleared_at")),
    }
}

/// S3.5 (b) (SEAM-03 INV-MD-39): the header names [`BINDING_OUTPUT_CAP`] exactly when the body is a PluginBinding that
/// carries field 17 `output`. `has_output` is `None` for a body of another schema. Both mismatches are refused: the
/// capability without the field, and the field without the capability (a reader that predates the field would
/// otherwise refuse the binding as malformed instead of naming the capability it lacks).
///
/// # Errors
/// `MD_VALUE_MALFORMED` when the capability and the field disagree.
pub fn check_output_caps(
    required_caps: &[u16],
    has_output: Option<bool>,
) -> Result<(), MdCodecError> {
    let cap = required_caps.contains(&BINDING_OUTPUT_CAP);
    match (cap, has_output) {
        (false, None | Some(false)) | (true, Some(true)) => Ok(()),
        (true, _) => Err(bad("md.binding-output required without output")),
        (false, Some(true)) => Err(bad("output without md.binding-output")),
    }
}

/// (SEAM-03 INV-MD-39) The header names [`BINDING_CREATED_BY_CAP`] exactly when the body is a PluginBinding that
/// carries field 30 `created_by`. `has_created_by` is `None` for a body of another schema. Both mismatches are refused,
/// as [`check_output_caps`]'s.
///
/// # Errors
/// `MD_VALUE_MALFORMED` when the capability and the field disagree.
pub fn check_created_by_caps(
    required_caps: &[u16],
    has_created_by: Option<bool>,
) -> Result<(), MdCodecError> {
    let cap = required_caps.contains(&BINDING_CREATED_BY_CAP);
    match (cap, has_created_by) {
        (false, None | Some(false)) | (true, Some(true)) => Ok(()),
        (true, _) => Err(bad("md.binding-created-by required without created_by")),
        (false, Some(true)) => Err(bad("created_by without md.binding-created-by")),
    }
}

/// A strict reader of the canonical form (RFC 8785) for the values a settings schema admits: objects with members in
/// UTF-16 code-unit order and no duplicate, arrays, strings in JCS escaping, `true`, `false`, `null`, and integers in
/// shortest form within ±(2^53 - 1). No whitespace. A fraction or an exponent is refused: the admission subset has no
/// `number` type (SEAM-17 PCFG V9 subset), so no admitted value carries one.
///
/// `s` is the text `check_settings` validated as UTF-8 once; `i` stays on a character boundary, and every byte the
/// reader looks at comes out of `s.get`, so one pass reads each byte a bounded number of times.
struct Canonical<'a> {
    s: Input<'a>,
    i: usize,
}

/// The reader's input: the plain bytes in a build, and in a test build [`counted::Counted`], which counts every byte
/// it hands out, so the linear-work test sees any re-scan of the remaining text.
#[cfg(not(test))]
type Input<'a> = &'a [u8];
#[cfg(test)]
type Input<'a> = counted::Counted<'a>;

#[cfg(not(test))]
fn input(b: &[u8]) -> Input<'_> {
    b
}
#[cfg(test)]
fn input(b: &[u8]) -> Input<'_> {
    counted::Counted::new(b)
}

/// Test-only input boundary. The buffer is private to this module: the reader reaches it only through `get` and
/// `len`, and `get` adds the size of every byte or slice it returns to `handed`.
#[cfg(test)]
mod counted {
    use core::cell::Cell;
    use core::slice::SliceIndex;

    pub(super) struct Counted<'a> {
        bytes: &'a [u8],
        handed: Cell<usize>,
    }

    impl<'a> Counted<'a> {
        pub(super) fn new(bytes: &'a [u8]) -> Self {
            Self {
                bytes,
                handed: Cell::new(0),
            }
        }

        pub(super) fn get<I: SliceIndex<[u8]>>(&self, index: I) -> Option<&'a I::Output> {
            let out = self.bytes.get(index)?;
            self.handed.set(
                self.handed
                    .get()
                    .saturating_add(core::mem::size_of_val(out)),
            );
            Some(out)
        }

        pub(super) fn len(&self) -> usize {
            self.bytes.len()
        }

        pub(super) fn handed(&self) -> usize {
            self.handed.get()
        }
    }
}

impl Canonical<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn eat(&mut self, b: u8) -> Result<(), MdCodecError> {
        if self.peek() == Some(b) {
            self.i = self.i.saturating_add(1);
            Ok(())
        } else {
            Err(bad("settings is not canonical JSON"))
        }
    }

    fn value(&mut self, depth: usize) -> Result<(), MdCodecError> {
        if depth > MAX_DEPTH {
            return Err(bad("settings nests too deep"));
        }
        let next = depth.saturating_add(1);
        match self.peek() {
            Some(b'{') => self.object(next),
            Some(b'[') => self.array(next),
            Some(b'"') => self.string().map(|_| ()),
            Some(b't') => self.literal(b"true"),
            Some(b'f') => self.literal(b"false"),
            Some(b'n') => self.literal(b"null"),
            Some(b'-' | b'0'..=b'9') => self.integer(),
            _ => Err(bad("settings is not canonical JSON")),
        }
    }

    fn literal(&mut self, word: &[u8]) -> Result<(), MdCodecError> {
        let end = self.i.saturating_add(word.len());
        if self.s.get(self.i..end) == Some(word) {
            self.i = end;
            Ok(())
        } else {
            Err(bad("settings is not canonical JSON"))
        }
    }

    fn object(&mut self, depth: usize) -> Result<(), MdCodecError> {
        self.eat(b'{')?;
        if self.peek() == Some(b'}') {
            return self.eat(b'}');
        }
        let mut last: Option<Vec<u16>> = None;
        loop {
            let key = self.string()?;
            // RFC 8785 §3.2.3: members sorted by their names' UTF-16 code units; equal names are duplicates
            if last.as_ref().is_some_and(|l| *l >= key) {
                return Err(bad("settings members are not in canonical order"));
            }
            last = Some(key);
            self.eat(b':')?;
            self.value(depth)?;
            match self.peek() {
                Some(b',') => self.eat(b',')?,
                _ => return self.eat(b'}'),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<(), MdCodecError> {
        self.eat(b'[')?;
        if self.peek() == Some(b']') {
            return self.eat(b']');
        }
        loop {
            self.value(depth)?;
            match self.peek() {
                Some(b',') => self.eat(b',')?,
                _ => return self.eat(b']'),
            }
        }
    }

    /// One string in RFC 8785 §3.2.2.2 form, returned as UTF-16 code units for member ordering: only `"`, `\` and the
    /// controls are escaped; the short forms `\b \t \n \f \r` where one exists, else `\u00xx` in lower-case hex.
    fn string(&mut self) -> Result<Vec<u16>, MdCodecError> {
        let not = || bad("settings string is not canonical");
        self.eat(b'"')?;
        let mut text = String::new();
        loop {
            let b = self.peek().ok_or_else(not)?;
            match b {
                b'"' => break,
                0x00..=0x1f => return Err(not()),
                b'\\' => {
                    let e = self
                        .s
                        .get(self.i.saturating_add(1))
                        .copied()
                        .ok_or_else(not)?;
                    let (ch, len) = match e {
                        b'"' => ('"', 2),
                        b'\\' => ('\\', 2),
                        b'b' => ('\u{8}', 2),
                        b't' => ('\t', 2),
                        b'n' => ('\n', 2),
                        b'f' => ('\u{c}', 2),
                        b'r' => ('\r', 2),
                        b'u' => {
                            let hex = self
                                .s
                                .get(self.i.saturating_add(2)..self.i.saturating_add(6))
                                .ok_or_else(not)?;
                            if !hex.iter().all(|h| matches!(h, b'0'..=b'9' | b'a'..=b'f')) {
                                return Err(not());
                            }
                            let code = u32::from_str_radix(
                                core::str::from_utf8(hex).map_err(|_| not())?,
                                16,
                            )
                            .map_err(|_| not())?;
                            // only a control without a short form is written as \u00xx
                            let short = matches!(code, 0x08 | 0x09 | 0x0a | 0x0c | 0x0d);
                            if code > 0x1f || short {
                                return Err(not());
                            }
                            (char::from_u32(code).ok_or_else(not)?, 6)
                        }
                        _ => return Err(not()),
                    };
                    text.push(ch);
                    self.i = self.i.saturating_add(len);
                }
                _ => {
                    // the text is UTF-8 already: decode one character from its own bytes, never the rest
                    let width = match b {
                        0x00..=0x7f => 1,
                        0xc0..=0xdf => 2,
                        0xe0..=0xef => 3,
                        0xf0..=0xf7 => 4,
                        _ => return Err(not()),
                    };
                    let one = self
                        .s
                        .get(self.i..self.i.saturating_add(width))
                        .ok_or_else(not)?;
                    let ch = core::str::from_utf8(one)
                        .map_err(|_| not())?
                        .chars()
                        .next()
                        .ok_or_else(not)?;
                    text.push(ch);
                    self.i = self.i.saturating_add(ch.len_utf8());
                }
            }
        }
        self.eat(b'"')?;
        Ok(text.encode_utf16().collect())
    }

    fn integer(&mut self) -> Result<(), MdCodecError> {
        let not = || bad("settings number is not a canonical integer");
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i = self.i.saturating_add(1);
        }
        let digits = self.i;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.i = self.i.saturating_add(1);
        }
        let d = self.s.get(digits..self.i).ok_or_else(not)?;
        let neg = digits != start;
        // shortest form: no leading zero, no -0, and no fraction or exponent
        if d.is_empty() || (d.len() > 1 && d.first() == Some(&b'0')) || (neg && d == b"0") {
            return Err(not());
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(not());
        }
        let n: u64 = core::str::from_utf8(d)
            .map_err(|_| not())?
            .parse()
            .map_err(|_| not())?;
        if n > MAX_SAFE {
            return Err(not());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCHEMA: [u8; 32] = [7; 32];

    fn ok(s: &str) {
        check_settings(s.as_bytes(), &SCHEMA).unwrap_or_else(|e| panic!("{s:?}: {e:?}"));
    }

    fn deny(s: &str) {
        assert!(check_settings(s.as_bytes(), &SCHEMA).is_err(), "{s:?}");
    }

    /// Rule 2, both halves: canonical objects of the admitted value kinds pass; every other form is refused.
    #[test]
    fn c2_settings_canonical_object_allow_and_deny() {
        ok("{}");
        ok(r#"{"max_id_len":64,"mode":"enforce"}"#);
        ok(r#"{"a":[1,-2,true,false,null,"x"],"b":{"c":"\u001f\n"}}"#);
        ok(r#"{"big":9007199254740991,"neg":-9007199254740991}"#);
        // non-ASCII names order by UTF-16 code units: U+E000 (one unit 0xE000) sorts after U+1F600 (0xD83D 0xDE00)
        ok("{\"\u{1F600}\":1,\"\u{E000}\":2}");
        for bad in [
            "[]",
            "\"s\"",
            "1",
            " {}",
            "{} ",
            "{ }",
            r#"{"b":1,"a":2}"#,
            r#"{"a":1,"a":2}"#,
            r#"{"a" :1}"#,
            r#"{"a":01}"#,
            r#"{"a":-0}"#,
            r#"{"a":1.5}"#,
            r#"{"a":1e3}"#,
            r#"{"a":9007199254740992}"#,
            r#"{"a":"\/"}"#,
            r#"{"a":"\u000a"}"#,
            r#"{"a":"\u001F"}"#,
            "{\"a\":\"\u{1}\"}",
            r#"{"a":True}"#,
            r#"{"a":1,}"#,
            "{\"\u{E000}\":1,\"\u{1F600}\":2}",
        ] {
            deny(bad);
        }
        // a printable character written as an escape (backslash, `u0041`) is not canonical
        deny(&format!("{{\"a\":\"{}u0041\"}}", char::from(0x5c_u8)));
        let deep = format!("{}{}{}", "{\"a\":".repeat(40), "1", "}".repeat(40));
        deny(&deep);
    }

    /// Rule 2's bounds and the configless refusal, both halves.
    #[test]
    fn c2_settings_bounds_and_configless_schema() {
        assert!(check_settings(b"{", &SCHEMA).is_err());
        // `{"a":"` + n × `x` + `"}` is n + 8 bytes
        let sized = |n: usize| format!("{{\"a\":\"{}\"}}", "x".repeat(n));
        assert_eq!(sized(MAX_SETTINGS_LEN - 8).len(), MAX_SETTINGS_LEN);
        ok(&sized(MAX_SETTINGS_LEN - 8));
        deny(&sized(MAX_SETTINGS_LEN - 7));
        // DENY: the digest a configless plugin's binding actually pins (the release descriptor's scopes digest)
        assert!(check_settings(b"{}", &CONFIGLESS_SCOPES_SHA256).is_err());
        assert!(check_settings(br#"{"mode":"enforce"}"#, &CONFIGLESS_SCOPES_SHA256).is_err());
        assert!(check_settings(b"{}", &CONFIGLESS_SCHEMA_SHA256).is_err());
        assert!(check_settings(b"{}", &[0; 32]).is_err());
        assert!(
            is_configless(&[0; 32])
                && is_configless(&CONFIGLESS_SCOPES_SHA256)
                && is_configless(&CONFIGLESS_SCHEMA_SHA256)
                && !is_configless(&SCHEMA)
        );
        // ALLOW: the same settings under a real settings schema's scopes digest (one `bucket_binding` scope whose
        // schema has a `mode` property, digest computed here, not copied)
        let real = aws_lc_rs::digest::digest(
            &aws_lc_rs::digest::SHA256,
            br#"[{"schema":{"additionalProperties":false,"properties":{"mode":{"type":"string"}},"type":"object"},"scope":"bucket_binding"}]"#,
        );
        assert!(!is_configless(real.as_ref()));
        check_settings(br#"{"mode":"enforce"}"#, real.as_ref()).unwrap();
    }

    /// The reader does linear work: on a string-heavy object at the 16,384-byte limit, every byte the reader is handed
    /// through its input (`counted::Counted::get`, the one way to the bytes in a test build) totals at most 4·n,
    /// where a reader that re-scans the remaining text per character (the old per-character `from_utf8` over the rest)
    /// is handed about n²/2 bytes, 134 MB at the limit. Both an ASCII and a two-byte-character body are accepted.
    #[test]
    fn c2_settings_string_scan_is_linear() {
        let n = MAX_SETTINGS_LEN;
        let body = n.saturating_sub(8);
        let ascii = format!("{{\"a\":\"{}\"}}", "x".repeat(body));
        let wide = format!("{{\"a\":\"{}\"}}", "\u{e9}".repeat(body / 2));
        let bound = n.saturating_mul(4);
        let quadratic = n.saturating_mul(n) / 2;
        // the bound is three orders of magnitude below what the quadratic reader visits at this size
        assert_eq!(quadratic, 134_217_728);
        assert!(
            bound.saturating_mul(1000) < quadratic,
            "{bound} vs {quadratic}"
        );
        for text in [ascii, wide] {
            assert_eq!(text.len(), n);
            ok(&text);
            let mut p = Canonical {
                s: input(text.as_bytes()),
                i: 0,
            };
            p.value(0).unwrap();
            assert_eq!(p.i, n);
            let handed = p.s.handed();
            // the counter sees the scan: every byte is handed out at least once
            assert!(handed >= n, "handed {handed} < n {n}");
            assert!(handed <= bound, "handed {handed} > 4n = {bound}");
        }
    }

    /// The configless digest constants against an independent SHA-256 of the literal bytes they name: the scopes
    /// digest over the JCS text of the configless descriptor's `scopes` (what a configless binding pins), and the
    /// schema-text digest over the bytes `nv_stx_package::assemble::CONFIGLESS_SCHEMA` packs.
    #[test]
    fn c2_configless_digests_are_the_sha256_of_the_configless_scopes_and_schema() {
        let sha = |b: &[u8]| aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
        let scopes = sha(
            br#"[{"schema":{"additionalProperties":false,"type":"object"},"scope":"bucket_binding"}]"#,
        );
        assert_eq!(scopes.as_ref(), CONFIGLESS_SCOPES_SHA256);
        let schema = sha(br#"{"additionalProperties":false,"type":"object"}"#);
        assert_eq!(schema.as_ref(), CONFIGLESS_SCHEMA_SHA256);
    }

    /// Rule 1, both halves: the capability goes with the field, and with nothing else.
    #[test]
    fn c2_capability_iff_settings() {
        check_caps(&[], None).unwrap();
        check_caps(&[], Some(false)).unwrap();
        check_caps(&[BINDING_SETTINGS_CAP], Some(true)).unwrap();
        assert!(check_caps(&[], Some(true)).is_err());
        assert!(check_caps(&[BINDING_SETTINGS_CAP], Some(false)).is_err());
        assert!(check_caps(&[BINDING_SETTINGS_CAP], None).is_err());
    }

    /// S3.5 slice 2: `md.lineage` goes with ObjectVersion field 24 and with nothing else. Both refusals: the capability
    /// without the field (and on another schema), and the field without the capability.
    #[test]
    fn s35_lineage_capability_iff_lineage_ref() {
        assert_eq!(LINEAGE_CAP, 0x0005);
        check_lineage_caps(&[], None).unwrap();
        check_lineage_caps(&[], Some(false)).unwrap();
        check_lineage_caps(&[LINEAGE_CAP], Some(true)).unwrap();
        // a binding's own capability is not this rule's
        check_lineage_caps(&[BINDING_SETTINGS_CAP], Some(false)).unwrap();
        assert!(
            check_lineage_caps(&[], Some(true)).is_err(),
            "field without cap"
        );
        assert!(
            check_lineage_caps(&[BINDING_SETTINGS_CAP], Some(true)).is_err(),
            "field without cap"
        );
        assert!(
            check_lineage_caps(&[LINEAGE_CAP], Some(false)).is_err(),
            "cap without field"
        );
        assert!(
            check_lineage_caps(&[LINEAGE_CAP], None).is_err(),
            "cap on another schema"
        );
    }

    /// S3.5 (b): `md.binding-output` goes with PluginBinding field 17 and with nothing else. Both refusals: the
    /// capability without the field (and on another schema), and the field without the capability.
    #[test]
    fn s35b_binding_output_capability_iff_output() {
        assert_eq!(BINDING_OUTPUT_CAP, 0x0008);
        check_output_caps(&[], None).unwrap();
        check_output_caps(&[], Some(false)).unwrap();
        check_output_caps(&[BINDING_OUTPUT_CAP], Some(true)).unwrap();
        check_output_caps(&[BINDING_SETTINGS_CAP, BINDING_OUTPUT_CAP], Some(true)).unwrap();
        // the settings capability is not this rule's
        check_output_caps(&[BINDING_SETTINGS_CAP], Some(false)).unwrap();
        assert!(
            check_output_caps(&[BINDING_SETTINGS_CAP], Some(true)).is_err(),
            "field without cap"
        );
        assert!(
            check_output_caps(&[BINDING_OUTPUT_CAP], Some(false)).is_err(),
            "cap without field"
        );
        assert!(
            check_output_caps(&[BINDING_OUTPUT_CAP], None).is_err(),
            "cap on another schema"
        );
    }

    /// `md.binding-created-by` goes with PluginBinding field 30 and with nothing else: ALLOW the pair and neither;
    /// DENY the capability without the field (and on another schema) and the field without the capability.
    #[test]
    fn binding_created_by_capability_iff_created_by() {
        assert_eq!(BINDING_CREATED_BY_CAP, 0x0009);
        check_created_by_caps(&[], None).unwrap();
        check_created_by_caps(&[], Some(false)).unwrap();
        check_created_by_caps(&[BINDING_CREATED_BY_CAP], Some(true)).unwrap();
        check_created_by_caps(&[BINDING_OUTPUT_CAP, BINDING_CREATED_BY_CAP], Some(true)).unwrap();
        check_created_by_caps(&[BINDING_OUTPUT_CAP], Some(false)).unwrap();
        assert!(check_created_by_caps(&[BINDING_OUTPUT_CAP], Some(true)).is_err());
        assert!(check_created_by_caps(&[BINDING_CREATED_BY_CAP], Some(false)).is_err());
        assert!(check_created_by_caps(&[BINDING_CREATED_BY_CAP], None).is_err());
    }

    /// S6.23: `md.cleared_at` goes with a stamped ObjectHead and with nothing else. Both refusals: the capability
    /// without the stamp (and on another schema), and the stamp without the capability.
    #[test]
    fn s623_cleared_at_capability_iff_stamp() {
        assert_eq!(CLEARED_AT_CAP, 0x0006);
        check_cleared_at_caps(&[], None).unwrap();
        check_cleared_at_caps(&[], Some(false)).unwrap();
        check_cleared_at_caps(&[CLEARED_AT_CAP], Some(true)).unwrap();
        // another rule's capability is not this one
        check_cleared_at_caps(&[LINEAGE_CAP], Some(false)).unwrap();
        assert!(
            check_cleared_at_caps(&[], Some(true)).is_err(),
            "stamp without cap"
        );
        assert!(
            check_cleared_at_caps(&[LINEAGE_CAP], Some(true)).is_err(),
            "stamp without cap"
        );
        assert!(
            check_cleared_at_caps(&[CLEARED_AT_CAP], Some(false)).is_err(),
            "cap without stamp"
        );
        assert!(
            check_cleared_at_caps(&[CLEARED_AT_CAP], None).is_err(),
            "cap on another schema"
        );
    }
}
