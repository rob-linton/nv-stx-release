//! The `.nvx` tar dialect (`schemas/formats/artifact-container.v1.md` §1): a hand parser that reads one 512-byte block
//! at a time and never trusts a header field it has not checked, and the matching writer.

use crate::error::{DepCode, Rejection};
use std::io::{self, Read, Write};

pub(crate) const BLOCK: usize = 512;
/// Upper bound of a pax extended-header body (only `path` and `size` records are allowed).
const MAX_PAX: u64 = 64 * 1024;

/// One regular-file entry header.
#[derive(Debug)]
pub(crate) struct EntryHeader {
    pub(crate) path: String,
    pub(crate) size: u64,
}

/// Errors of the reader: a layout verdict or a transport failure.
pub(crate) enum TarError {
    Layout(Rejection),
    Io(io::Error),
}

impl From<Rejection> for TarError {
    fn from(r: Rejection) -> Self {
        TarError::Layout(r)
    }
}

fn layout<T>(detail: impl Into<String>) -> Result<T, TarError> {
    Err(TarError::Layout(Rejection::new(
        DepCode::ArtifactLayoutInvalid,
        detail,
    )))
}

/// SEAM-19 §3.14 name rule: relative, `[A-Za-z0-9._+/-]`, no empty, `.` or `..` segment, at most 255 bytes.
pub fn path_ok(p: &str) -> bool {
    if p.is_empty() || p.len() > 255 {
        return false;
    }
    p.split('/').all(|seg| {
        !seg.is_empty()
            && seg != "."
            && seg != ".."
            && seg
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'+' | b'-'))
    })
}

fn field(h: &[u8; BLOCK], start: usize, end: usize) -> &[u8] {
    h.get(start..end).unwrap_or(&[])
}

fn cstr(b: &[u8]) -> &[u8] {
    match b.iter().position(|&c| c == 0) {
        Some(n) => b.get(..n).unwrap_or(&[]),
        None => b,
    }
}

/// Parses an octal ustar numeric field (leading spaces, trailing NUL or spaces); base-256 is refused.
fn octal(b: &[u8]) -> Option<u64> {
    if b.first().is_some_and(|c| c & 0x80 != 0) {
        return None;
    }
    let s: Vec<u8> = b.iter().copied().skip_while(|&c| c == b' ').collect();
    let end = s
        .iter()
        .position(|&c| c == 0 || c == b' ')
        .unwrap_or(s.len());
    let digits = s.get(..end)?;
    if s.get(end..)?.iter().any(|&c| c != 0 && c != b' ') {
        return None;
    }
    let mut v: u64 = 0;
    for &c in digits {
        if !(b'0'..=b'7').contains(&c) {
            return None;
        }
        v = v
            .checked_mul(8)?
            .checked_add(u64::from(c.checked_sub(b'0')?))?;
    }
    Some(v)
}

fn checksum_ok(h: &[u8; BLOCK]) -> bool {
    let Some(stored) = octal(field(h, 148, 156)) else {
        return false;
    };
    let mut sum: u64 = 0;
    for (i, &c) in h.iter().enumerate() {
        let c = if (148..156).contains(&i) { b' ' } else { c };
        sum = sum.saturating_add(u64::from(c));
    }
    sum == stored
}

fn padding(size: u64) -> u64 {
    let rem = size % 512;
    if rem == 0 {
        0
    } else {
        512u64.saturating_sub(rem)
    }
}

/// Streaming reader of the tar dialect.
pub(crate) struct TarReader<R: Read> {
    inner: R,
    entries: usize,
    max_entries: usize,
}

impl<R: Read> TarReader<R> {
    pub(crate) fn new(inner: R, max_entries: usize) -> Self {
        TarReader {
            inner,
            entries: 0,
            max_entries,
        }
    }

    fn read_block(&mut self) -> Result<[u8; BLOCK], TarError> {
        let mut b = [0u8; BLOCK];
        match self.inner.read_exact(&mut b) {
            Ok(()) => Ok(b),
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => layout("truncated archive"),
            Err(e) => Err(TarError::Io(e)),
        }
    }

    /// The next regular-file entry, or `None` at a valid end of archive (two zero blocks, then only zero bytes).
    pub(crate) fn next_entry(&mut self) -> Result<Option<EntryHeader>, TarError> {
        let mut pax_path: Option<String> = None;
        let mut pax_size: Option<u64> = None;
        let mut pax_seen = false;
        loop {
            let h = self.read_block()?;
            if h.iter().all(|&c| c == 0) {
                if pax_seen {
                    return layout("pax header without a following entry");
                }
                let second = self.read_block()?;
                if second.iter().any(|&c| c != 0) {
                    return layout("single zero block before data");
                }
                self.expect_zero_tail()?;
                return Ok(None);
            }
            if field(&h, 257, 263) != b"ustar\0" || field(&h, 263, 265) != b"00" {
                return layout("not a ustar header");
            }
            if !checksum_ok(&h) {
                return layout("header checksum mismatch");
            }
            let Some(size) = octal(field(&h, 124, 136)) else {
                return layout("bad size field");
            };
            let typeflag = field(&h, 156, 157).first().copied().unwrap_or(0);
            if typeflag == b'x' {
                if pax_seen {
                    return layout("two pax headers in a row");
                }
                if size > MAX_PAX {
                    return layout("pax header too large");
                }
                let body = self.read_exact_vec(size)?;
                self.skip_zero_padding(size)?;
                let (p, s) = parse_pax(&body)?;
                pax_path = p;
                pax_size = s;
                pax_seen = true;
                continue;
            }
            if typeflag != b'0' && typeflag != 0 {
                return layout(format!("entry type {:?} not allowed", char::from(typeflag)));
            }
            if field(&h, 157, 257).iter().any(|&c| c != 0) {
                return layout("linkname on a regular file");
            }
            let name = cstr(field(&h, 0, 100));
            let prefix = cstr(field(&h, 345, 500));
            let raw = if prefix.is_empty() {
                name.to_vec()
            } else {
                [prefix, b"/", name].concat()
            };
            let mut path = match String::from_utf8(raw) {
                Ok(p) => p,
                Err(_) => return layout("entry name is not UTF-8"),
            };
            if let Some(p) = pax_path.take() {
                path = p;
            }
            if pax_size.take().is_some_and(|s| s != size) {
                return layout("pax size differs from header size");
            }
            if !path_ok(&path) {
                return layout(format!("entry path {path:?} not allowed"));
            }
            self.entries = self.entries.saturating_add(1);
            if self.entries > self.max_entries {
                return layout("too many entries");
            }
            return Ok(Some(EntryHeader { path, size }));
        }
    }

    fn expect_zero_tail(&mut self) -> Result<(), TarError> {
        let mut buf = [0u8; 4096];
        loop {
            match self.inner.read(&mut buf) {
                Ok(0) => return Ok(()),
                Ok(n) => {
                    if buf.get(..n).unwrap_or(&[]).iter().any(|&c| c != 0) {
                        return layout("non-zero bytes after end of archive");
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(TarError::Io(e)),
            }
        }
    }

    fn read_exact_vec(&mut self, size: u64) -> Result<Vec<u8>, TarError> {
        let n = usize::try_from(size).map_err(|_| {
            TarError::Layout(Rejection::new(DepCode::ArtifactLayoutInvalid, "size"))
        })?;
        let mut v = vec![0u8; n];
        match self.inner.read_exact(&mut v) {
            Ok(()) => Ok(v),
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => layout("entry runs past the end"),
            Err(e) => Err(TarError::Io(e)),
        }
    }

    fn skip(&mut self, n: u64) -> Result<(), TarError> {
        let copied =
            io::copy(&mut (&mut self.inner).take(n), &mut io::sink()).map_err(TarError::Io)?;
        if copied != n {
            layout("entry runs past the end")
        } else {
            Ok(())
        }
    }

    /// Consumes the padding after `size` data bytes and refuses any non-zero byte in it.
    // SEAM-19 INV-DEP-53: entry padding is zero (artifact-container.v1.md §1 rule 5), so two files cannot verify under
    // one digest through padding bytes; at most 511 bytes, read into a stack block
    fn skip_zero_padding(&mut self, size: u64) -> Result<(), TarError> {
        let n = usize::try_from(padding(size)).map_err(|_| {
            TarError::Layout(Rejection::new(DepCode::ArtifactLayoutInvalid, "size"))
        })?;
        let mut block = [0u8; BLOCK];
        let Some(buf) = block.get_mut(..n) else {
            return layout("padding longer than a block");
        };
        match self.inner.read_exact(buf) {
            Ok(()) if buf.iter().all(|&b| b == 0) => Ok(()),
            Ok(()) => layout("non-zero padding after an entry"),
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => layout("entry runs past the end"),
            Err(e) => Err(TarError::Io(e)),
        }
    }

    /// Reader over exactly `size` data bytes of the current entry; call `finish_data` afterwards.
    pub(crate) fn data(&mut self, size: u64) -> io::Take<&mut R> {
        (&mut self.inner).take(size)
    }

    /// Consumes what is left of the entry's data and its (zero) padding.
    pub(crate) fn finish_data(&mut self, remaining: u64, size: u64) -> Result<(), TarError> {
        self.skip(remaining)?;
        self.skip_zero_padding(size)
    }
}

fn parse_pax(mut body: &[u8]) -> Result<(Option<String>, Option<u64>), TarError> {
    let mut path = None;
    let mut size = None;
    while !body.is_empty() {
        let Some(sp) = body.iter().position(|&c| c == b' ') else {
            return layout("malformed pax record");
        };
        let len_txt = body.get(..sp).unwrap_or(&[]);
        if len_txt.is_empty() || !len_txt.iter().all(u8::is_ascii_digit) {
            return layout("bad pax record length");
        }
        let Some(len) = std::str::from_utf8(len_txt)
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
        else {
            return layout("bad pax record length");
        };
        if len <= sp || len > body.len() || body.get(len.saturating_sub(1)) != Some(&b'\n') {
            return layout("bad pax record length");
        }
        let rec = body
            .get(sp.saturating_add(1)..len.saturating_sub(1))
            .unwrap_or(&[]);
        let Some(eq) = rec.iter().position(|&c| c == b'=') else {
            return layout("malformed pax record");
        };
        let key = rec.get(..eq).unwrap_or(&[]);
        let Ok(value) = std::str::from_utf8(rec.get(eq.saturating_add(1)..).unwrap_or(&[])) else {
            return layout("pax value is not UTF-8");
        };
        match key {
            b"path" => path = Some(value.to_owned()),
            b"size" => match value.parse::<u64>() {
                Ok(v) => size = Some(v),
                Err(_) => return layout("bad pax size"),
            },
            _ => {
                return layout(format!(
                    "pax key {:?} not allowed",
                    String::from_utf8_lossy(key)
                ));
            }
        }
        body = body.get(len..).unwrap_or(&[]);
    }
    Ok((path, size))
}

// ------------------------------------------------------------------------------------------------------------- writer

fn put(h: &mut [u8; BLOCK], off: usize, v: &[u8]) {
    if let Some(dst) = h.get_mut(off..off.saturating_add(v.len())) {
        dst.copy_from_slice(v);
    }
}

fn octal_field(n: u64, width: usize) -> Vec<u8> {
    let mut s = format!("{n:0w$o}", w = width.saturating_sub(1)).into_bytes();
    s.push(0);
    s
}

/// Splits a path into ustar `(prefix, name)` when it does not fit `name` alone.
fn split_name(path: &str) -> Option<(&str, &str)> {
    if path.len() <= 100 {
        return Some(("", path));
    }
    path.char_indices()
        .filter(|&(_, c)| c == '/')
        .map(|(i, _)| i)
        .find_map(|i| {
            let (p, n) = (path.get(..i)?, path.get(i.saturating_add(1)..)?);
            (p.len() <= 155 && n.len() <= 100 && !n.is_empty()).then_some((p, n))
        })
}

fn header(path: &str, size: u64, typeflag: u8) -> io::Result<[u8; BLOCK]> {
    let (prefix, name) = split_name(path)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path too long for ustar"))?;
    let mut h = [0u8; BLOCK];
    put(&mut h, 0, name.as_bytes());
    put(&mut h, 100, &octal_field(0o644, 8));
    put(&mut h, 108, &octal_field(0, 8));
    put(&mut h, 116, &octal_field(0, 8));
    put(&mut h, 124, &octal_field(size, 12));
    put(&mut h, 136, &octal_field(0, 12));
    put(&mut h, 156, &[typeflag]);
    put(&mut h, 257, b"ustar\0");
    put(&mut h, 263, b"00");
    put(&mut h, 345, prefix.as_bytes());
    put(&mut h, 148, b"        ");
    let sum: u64 = h.iter().map(|&c| u64::from(c)).sum();
    let mut chk = format!("{sum:06o}").into_bytes();
    chk.extend_from_slice(b"\0 ");
    put(&mut h, 148, &chk);
    Ok(h)
}

/// Writes one regular-file header (the caller then writes exactly `size` bytes and `pad`).
pub(crate) fn write_header<W: Write>(w: &mut W, path: &str, size: u64) -> io::Result<()> {
    w.write_all(&header(path, size, b'0')?)
}

/// Writes the zero padding after `size` data bytes.
pub(crate) fn write_padding<W: Write>(w: &mut W, size: u64) -> io::Result<()> {
    let n = usize::try_from(padding(size)).unwrap_or(0);
    w.write_all(&vec![0u8; n])
}

/// Writes the two end-of-archive blocks.
pub(crate) fn write_end<W: Write>(w: &mut W) -> io::Result<()> {
    w.write_all(&[0u8; BLOCK * 2])
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn path_rule_matches_the_schema() {
        for good in [
            "a",
            "bin/nv-stxctl",
            "share/.hidden",
            "a..b",
            "...",
            "x/.y/z",
            "signatures/000.dsse.json",
            "a+b-c_d",
        ] {
            assert!(path_ok(good), "{good}");
        }
        for bad in [
            "", ".", "..", "/a", "a/", "a//b", "a/./b", "a/../b", "../x", "a b", "a/.", "a/..",
            "a\\b",
        ] {
            assert!(!path_ok(bad), "{bad}");
        }
        assert!(!path_ok(&"a".repeat(256)));
    }

    #[test]
    fn octal_fields() {
        assert_eq!(octal(b"0000644\0"), Some(0o644));
        assert_eq!(octal(b"  17 \0"), Some(0o17));
        assert_eq!(octal(b"0000008\0"), None);
        assert_eq!(octal(b"12 3\0"), None);
        assert_eq!(octal(&[0x80, 0, 0, 1]), None);
    }

    #[test]
    fn writer_output_reads_back() {
        let mut v = Vec::new();
        write_header(&mut v, "dir/file", 3).unwrap();
        v.extend_from_slice(b"abc");
        write_padding(&mut v, 3).unwrap();
        let long = format!("{}/{}", "p".repeat(120), "n".repeat(90));
        write_header(&mut v, &long, 0).unwrap();
        write_end(&mut v).unwrap();
        let mut r = TarReader::new(&v[..], 10);
        let Ok(Some(e)) = r.next_entry() else {
            panic!("first entry")
        };
        assert_eq!((e.path.as_str(), e.size), ("dir/file", 3));
        let mut data = Vec::new();
        let n = r.data(3).read_to_end(&mut data).unwrap();
        assert_eq!((n, data.as_slice()), (3, &b"abc"[..]));
        assert!(r.finish_data(0, 3).is_ok());
        let Ok(Some(e)) = r.next_entry() else {
            panic!("second entry")
        };
        assert_eq!(e.path, long);
        assert!(r.finish_data(0, 0).is_ok());
        assert!(matches!(r.next_entry(), Ok(None)));
    }

    #[test]
    fn corrupt_checksum_and_trailing_bytes_refused() {
        let mut v = Vec::new();
        write_header(&mut v, "a", 0).unwrap();
        write_end(&mut v).unwrap();
        let mut bad = v.clone();
        bad[0] = b'b';
        assert!(matches!(
            TarReader::new(&bad[..], 4).next_entry(),
            Err(TarError::Layout(_))
        ));
        let mut tail = v.clone();
        tail.extend_from_slice(&[0, 0, 1]);
        let mut r = TarReader::new(&tail[..], 4);
        assert!(matches!(r.next_entry(), Ok(Some(_))));
        assert!(r.finish_data(0, 0).is_ok());
        assert!(matches!(r.next_entry(), Err(TarError::Layout(_))));
    }

    /// CT-DEP-63 (unit part): padding after a regular entry and after a pax header must be zero; the same streams with
    /// zero padding read back (paired positive).
    #[test]
    fn ct_dep_63_non_zero_padding_refused() {
        // regular entry: 3 data bytes, then 509 padding bytes
        let mut good = Vec::new();
        write_header(&mut good, "a", 3).unwrap();
        good.extend_from_slice(b"abc");
        write_padding(&mut good, 3).unwrap();
        write_end(&mut good).unwrap();
        let read = |v: &[u8]| {
            let mut r = TarReader::new(v, 4);
            let Ok(Some(_)) = r.next_entry() else {
                panic!("entry header")
            };
            let mut d = Vec::new();
            r.data(3).read_to_end(&mut d).unwrap();
            r.finish_data(0, 3)
        };
        assert!(read(&good).is_ok());
        for at in [BLOCK + 3, 2 * BLOCK - 1] {
            let mut bad = good.clone();
            bad[at] = 1;
            assert!(
                matches!(read(&bad), Err(TarError::Layout(_))),
                "padding byte {at}"
            );
        }
        // pax header with `path`, padded to its block, then the regular entry it names
        let body = b"11 path=ab\n";
        let mut pax = Vec::new();
        pax.extend_from_slice(&header("PaxHeader", body.len() as u64, b'x').unwrap());
        pax.extend_from_slice(body);
        write_padding(&mut pax, body.len() as u64).unwrap();
        write_header(&mut pax, "x", 0).unwrap();
        write_end(&mut pax).unwrap();
        let first = |v: &[u8]| TarReader::new(v, 4).next_entry().map(|e| e.map(|e| e.path));
        assert_eq!(first(&pax).ok().flatten().as_deref(), Some("ab"));
        let mut bad_pax = pax.clone();
        bad_pax[BLOCK + body.len()] = 1;
        assert!(matches!(first(&bad_pax), Err(TarError::Layout(_))));
    }
}
