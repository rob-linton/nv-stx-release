//! CompleteMultipartUpload's request document (SEAM-07 §3.15, multipart plan row C): the bounded parse of
//!
//! ```xml
//! <CompleteMultipartUpload xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
//!   <Part><PartNumber>1</PartNumber><ETag>"etag"</ETag></Part>
//!   ...
//! </CompleteMultipartUpload>
//! ```
//!
//! The document has a fixed shape, so this is a small schema-bound reader, not a general XML parser. Each
//! refusal uses a registered code:
//! - **Size.**
//!   - An empty body is `S3_MISSING_BODY`.
//!   - A body over [`BODY_MAX`] (the §3.3 8 MiB completion envelope) is `S3_CONTROL_TOO_LARGE`, checked before any byte
//!     is read.
//! - **`S3_XML_MALFORMED`.**
//!   - A DTD, comment, CDATA section, or processing instruction other than the leading XML declaration (SEAM-07
//!     INV-S3-08).
//!   - An entity other than the five predefined ones or a character reference.
//!   - An attribute other than the root's `xmlns`, or an unknown element.
//!   - A missing or repeated `PartNumber` or `ETag`, a part number outside 1..=10,000 or not decimal, an empty or
//!     over-long ETag.
//!   - No part, more than [`PARTS_MAX`] parts, or bytes after the root.
//!
//!   The nesting is three levels, so the §3.3 depth (32) and element-count (70,000) bounds hold by construction.
//! - **Part checksums.** One `Checksum<ALG>` element per part, for a served algorithm (CRC32, CRC32C, CRC64NVME,
//!   SHA256), is read and decoded; the storage completion compares it with the checksum the part was verified and
//!   stored with (SEAM-07 INV-S3-22: verified, never ignored). The aws-cli's CRT transfer client sends one per part.
//!   A value that is not base64 of the algorithm's length, or a second checksum in a part, is `S3_DIGEST_MALFORMED`.
//! - **`S3_HEADER_UNSUPPORTED` (501).** A part `Checksum*` element of an algorithm not served (SHA1, any other).
//! - **`S3_PART_ORDER_INVALID` (`InvalidPartOrder`).** Part numbers that are not strictly ascending, a repeat included
//!   (§3.15).
//!
//! The part list is checked against the stored parts later, by the storage completion: a missing part or a wrong ETag
//! is `S3_PART_INVALID`, a small non-final part `S3_PART_TOO_SMALL`.

use crate::checksum::{Algorithm, Running, decode_base64};
use nv_stx_errors::{ErrorCode, s3 as codes};
use nv_stx_s3::adapter::S3Error;

/// The longest checksum text read: base64 of SHA-256 (44 characters), with room for whitespace-free padding.
const MAX_CHECKSUM_TEXT: usize = 64;

/// The completion envelope (SEAM-07 §3.3: `CompleteMultipartUpload` 8 MiB).
pub const BODY_MAX: usize = 8_388_608;
/// The most parts one upload has (SEAM-07 §3.15, MVP §8 L578).
pub const PARTS_MAX: usize = 10_000;
/// The longest ETag text accepted, after unquoting. A stored part ETag is far shorter; this only bounds the read.
pub const ETAG_MAX: usize = 1_024;

/// One `<Part>` of the document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletedPart {
    /// `PartNumber`, 1..=10,000.
    pub part_number: u16,
    /// `ETag` with entities decoded and one surrounding pair of `"` removed: `"abc"` and `abc` both give `abc`. Printable
    /// ASCII, 1..=[`ETAG_MAX`] bytes. The storage completion compares it with the stored part's ETag in the same form.
    pub etag: String,
    /// The part's `Checksum<ALG>` element (`ChecksumCRC32`, `ChecksumCRC32C`, `ChecksumCRC64NVME`, `ChecksumSHA256`),
    /// decoded: the algorithm and the raw value. The storage completion compares it with the checksum the part was
    /// verified and stored with; `None` when the part names none.
    pub checksum: Option<(Algorithm, Vec<u8>)>,
}

fn malformed() -> S3Error {
    S3Error::code(codes::S3_XML_MALFORMED)
}

fn refuse(code: ErrorCode) -> S3Error {
    S3Error::code(code)
}

/// The parts of a CompleteMultipartUpload body, in document order, which is strictly ascending.
///
/// # Errors
/// See the module documentation.
pub fn parse_complete(body: &[u8]) -> Result<Vec<CompletedPart>, S3Error> {
    if body.is_empty() {
        return Err(refuse(codes::S3_MISSING_BODY));
    }
    if body.len() > BODY_MAX {
        return Err(refuse(codes::S3_CONTROL_TOO_LARGE));
    }
    let mut c = Cursor { b: body, i: 0 };
    c.prolog()?;
    c.open("CompleteMultipartUpload", true)?;
    let mut parts: Vec<CompletedPart> = Vec::new();
    loop {
        c.ws();
        if c.at(b"</") {
            c.close("CompleteMultipartUpload")?;
            break;
        }
        c.open("Part", false)?;
        let part = c.part()?;
        if parts.len() >= PARTS_MAX {
            return Err(malformed());
        }
        if parts
            .last()
            .is_some_and(|prev| part.part_number <= prev.part_number)
        {
            return Err(refuse(codes::S3_PART_ORDER_INVALID));
        }
        parts.push(part);
    }
    c.ws();
    if c.i != c.b.len() || parts.is_empty() {
        return Err(malformed());
    }
    Ok(parts)
}

/// The schema-bound reader, shared with DeleteObjects' document (`crate::delete`).
pub(crate) struct Cursor<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Cursor<'a> {
    /// A cursor at the start of `b`.
    pub(crate) fn new(b: &'a [u8]) -> Self {
        Cursor { b, i: 0 }
    }

    /// Whether every byte was consumed.
    pub(crate) fn at_end(&self) -> bool {
        self.i == self.b.len()
    }
}

impl Cursor<'_> {
    fn rest(&self) -> &[u8] {
        self.b.get(self.i..).unwrap_or_default()
    }

    pub(crate) fn at(&self, s: &[u8]) -> bool {
        self.rest().starts_with(s)
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn bump(&mut self, n: usize) {
        self.i = self.i.saturating_add(n).min(self.b.len());
    }

    pub(crate) fn ws(&mut self) {
        while self
            .peek()
            .is_some_and(|c| matches!(c, b' ' | b'\t' | b'\r' | b'\n'))
        {
            self.bump(1);
        }
    }

    /// Optional whitespace, at most one leading `<?xml ...?>` declaration, then whitespace. Any other `<?` or `<!` (a
    /// DTD, comment or CDATA section) is refused (SEAM-07 INV-S3-08).
    pub(crate) fn prolog(&mut self) -> Result<(), S3Error> {
        self.ws();
        if self.at(b"<?xml") && self.rest().get(5).is_some_and(|c| c.is_ascii_whitespace()) {
            let end = find(self.rest(), b"?>").ok_or_else(malformed)?;
            // the declaration's text after `<?`: no markup inside it
            let decl = self.rest().get(2..end).unwrap_or_default();
            if decl.iter().any(|c| matches!(c, b'<' | b'>')) {
                return Err(malformed());
            }
            self.bump(end.saturating_add(2));
            self.ws();
        }
        if self.at(b"<?") || self.at(b"<!") {
            return Err(malformed());
        }
        Ok(())
    }

    /// The element name at the cursor (ASCII letters and digits), consumed.
    fn name(&mut self) -> Result<&[u8], S3Error> {
        let start = self.i;
        while self.peek().is_some_and(|c| c.is_ascii_alphanumeric()) {
            self.bump(1);
        }
        let n = self.b.get(start..self.i).unwrap_or_default();
        if n.is_empty() {
            return Err(malformed());
        }
        Ok(n)
    }

    /// `<name>`, or on the root `<name xmlns="...">`: the namespace is the only attribute anywhere.
    pub(crate) fn open(&mut self, want: &str, root: bool) -> Result<(), S3Error> {
        let got = self.open_any()?;
        if got != want.as_bytes() {
            return Err(malformed());
        }
        self.attributes(root)
    }

    /// `<name` with any name, consumed up to the name. `<!` and `<?` here are refused.
    pub(crate) fn open_any(&mut self) -> Result<Vec<u8>, S3Error> {
        if !self.at(b"<") || self.at(b"</") || self.at(b"<!") || self.at(b"<?") {
            return Err(malformed());
        }
        self.bump(1);
        Ok(self.name()?.to_vec())
    }

    /// The rest of an open tag: none, or on the root one `xmlns="..."`, then `>`. A self-closing tag is refused: every
    /// element of this document has content.
    pub(crate) fn attributes(&mut self, root: bool) -> Result<(), S3Error> {
        self.ws();
        if root && self.at(b"xmlns") {
            self.bump(5);
            self.ws();
            if self.peek() != Some(b'=') {
                return Err(malformed());
            }
            self.bump(1);
            self.ws();
            let q = self
                .peek()
                .filter(|q| matches!(q, b'"' | b'\''))
                .ok_or_else(malformed)?;
            self.bump(1);
            let end = self
                .rest()
                .iter()
                .position(|c| *c == q)
                .ok_or_else(malformed)?;
            if self
                .rest()
                .get(..end)
                .unwrap_or_default()
                .iter()
                .any(|c| matches!(c, b'<' | b'&'))
            {
                return Err(malformed());
            }
            self.bump(end.saturating_add(1));
            self.ws();
        }
        if self.peek() != Some(b'>') {
            return Err(malformed());
        }
        self.bump(1);
        Ok(())
    }

    /// `</name>`.
    pub(crate) fn close(&mut self, want: &str) -> Result<(), S3Error> {
        if !self.at(b"</") {
            return Err(malformed());
        }
        self.bump(2);
        if self.name()? != want.as_bytes() {
            return Err(malformed());
        }
        self.ws();
        if self.peek() != Some(b'>') {
            return Err(malformed());
        }
        self.bump(1);
        Ok(())
    }

    /// Character data up to the next `<`, entities decoded: the five predefined ones and decimal or hex character
    /// references to ASCII. Bounded by `max` decoded bytes.
    pub(crate) fn text(&mut self, max: usize) -> Result<Vec<u8>, S3Error> {
        let mut out = Vec::new();
        loop {
            match self.peek() {
                None => return Err(malformed()),
                Some(b'<') => return Ok(out),
                Some(b'&') => {
                    let end = self
                        .rest()
                        .iter()
                        .position(|c| *c == b';')
                        .filter(|e| *e <= 8);
                    let end = end.ok_or_else(malformed)?;
                    let ent = self.rest().get(1..end).unwrap_or_default();
                    out.push(entity(ent).ok_or_else(malformed)?);
                    self.bump(end.saturating_add(1));
                }
                Some(c) => {
                    out.push(c);
                    self.bump(1);
                }
            }
            if out.len() > max {
                return Err(malformed());
            }
        }
    }

    /// The content of one `<Part>` after its open tag, through `</Part>`.
    fn part(&mut self) -> Result<CompletedPart, S3Error> {
        let mut number: Option<u16> = None;
        let mut etag: Option<String> = None;
        let mut checksum: Option<(Algorithm, Vec<u8>)> = None;
        loop {
            self.ws();
            if self.at(b"</") {
                self.close("Part")?;
                break;
            }
            let name = self.open_any()?;
            self.attributes(false)?;
            match name.as_slice() {
                b"PartNumber" if number.is_none() => {
                    number = Some(part_number(&self.text(5)?).ok_or_else(malformed)?);
                    self.close("PartNumber")?;
                }
                b"ETag" if etag.is_none() => {
                    etag = Some(
                        etag_text(self.text(ETAG_MAX.saturating_add(2))?).ok_or_else(malformed)?,
                    );
                    self.close("ETag")?;
                }
                // SEAM-07 INV-S3-22: a per-part checksum of a served algorithm is read for the storage completion to
                // verify against the stored part; any other is refused, never ignored
                n if n.starts_with(b"Checksum") => {
                    let alg = n
                        .get(b"Checksum".len()..)
                        .and_then(Algorithm::from_sdk_name)
                        .ok_or_else(|| refuse(codes::S3_HEADER_UNSUPPORTED))?;
                    let text = self.text(MAX_CHECKSUM_TEXT)?;
                    let value = decode_base64(&text)
                        .filter(|v| v.len() == Running::new(alg).finish().len())
                        .ok_or_else(|| refuse(codes::S3_DIGEST_MALFORMED))?;
                    if checksum.replace((alg, value)).is_some() {
                        return Err(refuse(codes::S3_DIGEST_MALFORMED));
                    }
                    self.close(std::str::from_utf8(n).map_err(|_| malformed())?)?;
                }
                _ => return Err(malformed()),
            }
        }
        match (number, etag) {
            (Some(part_number), Some(etag)) => Ok(CompletedPart {
                part_number,
                etag,
                checksum,
            }),
            _ => Err(malformed()),
        }
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// One entity body (between `&` and `;`) as its ASCII byte.
fn entity(e: &[u8]) -> Option<u8> {
    match e {
        b"quot" => Some(b'"'),
        b"amp" => Some(b'&'),
        b"apos" => Some(b'\''),
        b"lt" => Some(b'<'),
        b"gt" => Some(b'>'),
        _ => {
            let (digits, radix) = match e.strip_prefix(b"#") {
                Some(h) if h.first().is_some_and(|c| matches!(c, b'x' | b'X')) => (h.get(1..)?, 16),
                Some(d) => (d, 10),
                None => return None,
            };
            if digits.is_empty() {
                return None;
            }
            let v = u32::from_str_radix(core::str::from_utf8(digits).ok()?, radix).ok()?;
            u8::try_from(v).ok().filter(u8::is_ascii)
        }
    }
}

/// A decimal part number in 1..=10,000 with no sign and no surrounding space.
fn part_number(t: &[u8]) -> Option<u16> {
    if t.is_empty() || !t.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let n: u16 = core::str::from_utf8(t).ok()?.parse().ok()?;
    (1..=10_000).contains(&n).then_some(n)
}

/// The ETag text, one surrounding pair of `"` removed; printable ASCII and 1..=[`ETAG_MAX`] bytes, else `None`.
fn etag_text(mut t: Vec<u8>) -> Option<String> {
    if t.len() >= 2 && t.first() == Some(&b'"') && t.last() == Some(&b'"') {
        t.pop();
        t.remove(0);
    }
    if t.is_empty() || t.len() > ETAG_MAX || !t.iter().all(|c| c.is_ascii_graphic()) {
        return None;
    }
    String::from_utf8(t).ok()
}

#[cfg(test)]
#[path = "complete_tests.rs"]
mod tests;
