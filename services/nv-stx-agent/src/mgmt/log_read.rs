//! `GET /v1/system/logs` (SEAM-17 §3.12 Evidence row; SEAM-17 owner rulings G1-R3..R5, nv-stx3, 10 November 2026): the
//! agent's own `nvstx.log.v1` records from its log directory ([`crate::log_sink`]: `log.v1.jsonl` and its one rotation
//! `log.v1.jsonl.1`), oldest first, written into `nv_stx_mgmt_api::logs`'s view v1 byte for byte.
//!
//! - **Snapshot.** The current file is opened first, then the rotated one, then the current path is looked at again:
//!   a rotation in between (the path names another file, or the rotated file is the one opened as current) is read
//!   again once; a second one is 503. Only complete lines (ending in a newline) are read, so a line the sink is still
//!   writing is never served.
//! - **Cursor.** Lowercase hex (as the audit list's) of version byte 1, a byte offset (u64 big-endian) and a 16-byte
//!   tag: the first 16 bytes of SHA-256 over the domain `nv-stx.log-cursor.v1`, the caller's principal ID bytes, this
//!   node's ID bytes, the `min_level` filter and the file's generation (device, inode and its first line, which an
//!   append-only file never changes). A cursor resolves only to a file it was issued for, at a line start; every other
//!   cursor (undecodable, another version, principal, node or filter, or a file rotated away) is the identical
//!   `MGT_INVALID_CURSOR`, never a silent skip. A position at the end of the rotated file is issued on the current one
//!   at offset 0, so it survives the next rotation.
//! - **Items.** A line that is not a `nvstx.log.v1` JSON object is never served: it is counted in `skipped`. A page
//!   stops at `page_size` records or at [`MAX_PAGE_BYTES`] of records (at least one), and `next_cursor` is issued only
//!   when another matching record follows.

use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;

use aws_lc_rs::digest;
use nv_stx_mgmt_api::logs::{
    CURSOR_DOMAIN, CURSOR_VERSION, FIELD_QUERY, LineKind, MinLevel, PAGE_SIZE_DEFAULT,
    PAGE_SIZE_MAX, PAGE_SIZE_MIN, PARAM_CURSOR, PARAM_MIN_LEVEL, PARAM_PAGE_SIZE, classify,
};

use crate::log_sink::LOG_FILE;

/// The cursor's length in bytes: version, offset, tag.
const CURSOR_LEN: usize = 1 + 8 + 16;
/// The records' bytes one page carries at most (at least one record): well inside `nv-stxctl`'s 1 MiB response cap.
pub(crate) const MAX_PAGE_BYTES: usize = 512 * 1024;
/// The most bytes read from one log file; the sink keeps each under 2 MiB plus one line, so more is a fault (503).
const MAX_FILE_BYTES: u64 = 8 << 20;

/// Why a query is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QueryError {
    /// `validation_failed` on this field (`MGT_FIELD_INVALID`).
    Field(&'static str),
    /// `MGT_INVALID_CURSOR`, identical for every cause.
    Cursor,
}

/// A decoded cursor, not yet bound to a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Cursor {
    offset: u64,
    tag: [u8; 16],
}

/// A validated query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Query {
    /// The page size, `1..=500`.
    pub(crate) page_size: usize,
    /// The cursor, decoded.
    pub(crate) cursor: Option<Cursor>,
    /// The `min_level` filter.
    pub(crate) min_level: Option<MinLevel>,
}

/// Lowercase hex.
fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

/// Parses the query string (without `?`): `page_size`, `cursor` and `min_level` at most once each; any other
/// parameter, a malformed one, a page size outside `1..=500` or another level is refused, never clamped (G1-R4). The
/// field refusals come before the cursor's.
pub(crate) fn parse_query(query: Option<&str>) -> Result<Query, QueryError> {
    let (mut size, mut cur, mut level) = (None, None, None);
    for seg in query
        .filter(|q| !q.is_empty())
        .into_iter()
        .flat_map(|q| q.split('&'))
    {
        let Some((k, v)) = seg.split_once('=') else {
            return Err(QueryError::Field(FIELD_QUERY));
        };
        match k {
            PARAM_PAGE_SIZE if size.is_none() => size = Some(v),
            PARAM_CURSOR if cur.is_none() => cur = Some(v),
            PARAM_MIN_LEVEL if level.is_none() => level = Some(v),
            _ => return Err(QueryError::Field(FIELD_QUERY)),
        }
    }
    let page_size = match size {
        None => PAGE_SIZE_DEFAULT,
        Some(v) if !v.is_empty() && v.bytes().all(|x| x.is_ascii_digit()) => v
            .parse::<u32>()
            .ok()
            .filter(|n| (PAGE_SIZE_MIN..=PAGE_SIZE_MAX).contains(n))
            .ok_or(QueryError::Field(PARAM_PAGE_SIZE))?,
        Some(_) => return Err(QueryError::Field(PARAM_PAGE_SIZE)),
    };
    let min_level = level
        .map(|v| MinLevel::parse(v).ok_or(QueryError::Field(PARAM_MIN_LEVEL)))
        .transpose()?;
    let cursor = cur.map(decode_cursor).transpose()?;
    Ok(Query {
        page_size: usize::try_from(page_size).map_err(|_| QueryError::Field(PARAM_PAGE_SIZE))?,
        cursor,
        min_level,
    })
}

/// A cursor's bytes, when it is lowercase hex of the right length and version.
fn decode_cursor(c: &str) -> Result<Cursor, QueryError> {
    // SEAM-17 INV-MGT-09: undecodable, wrong length and wrong version are one refusal (as a wrong binding is, later)
    if c.len() != CURSOR_LEN * 2 || !c.bytes().all(|x| matches!(x, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(QueryError::Cursor);
    }
    let bytes: Vec<u8> = (0..CURSOR_LEN)
        .filter_map(|i| c.get(2 * i..2 * i + 2))
        .filter_map(|p| u8::from_str_radix(p, 16).ok())
        .collect();
    match bytes.as_slice() {
        [v, rest @ ..] if *v == CURSOR_VERSION && rest.len() == CURSOR_LEN - 1 => {
            let (off, tag) = rest.split_at(8);
            Ok(Cursor {
                offset: u64::from_be_bytes(
                    <[u8; 8]>::try_from(off).map_err(|_| QueryError::Cursor)?,
                ),
                tag: <[u8; 16]>::try_from(tag).map_err(|_| QueryError::Cursor)?,
            })
        }
        _ => Err(QueryError::Cursor),
    }
}

/// One log file as read: its complete lines and its generation (device, inode, first line).
#[derive(Debug)]
pub(crate) struct LogFile {
    bytes: Vec<u8>,
    dev: u64,
    ino: u64,
}

impl LogFile {
    /// `bytes`, cut after its last newline, as the file `(dev, ino)`.
    pub(crate) fn of(mut bytes: Vec<u8>, dev: u64, ino: u64) -> Self {
        let complete = bytes
            .iter()
            .rposition(|b| *b == b'\n')
            .map_or(0, |i| i.saturating_add(1));
        bytes.truncate(complete);
        Self { bytes, dev, ino }
    }

    fn first_line(&self) -> &[u8] {
        let end = self
            .bytes
            .iter()
            .position(|b| *b == b'\n')
            .unwrap_or(self.bytes.len());
        self.bytes.get(..end).unwrap_or_default()
    }

    fn len(&self) -> u64 {
        u64::try_from(self.bytes.len()).unwrap_or(u64::MAX)
    }
}

/// The cursor tag of `file` for `principal` on `node` under `filter`.
fn tag(
    file: &LogFile,
    principal: &[u8; 16],
    node: &[u8; 16],
    filter: Option<MinLevel>,
) -> [u8; 16] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(CURSOR_DOMAIN);
    ctx.update(principal);
    ctx.update(node);
    let f = filter.map_or("", MinLevel::as_str);
    ctx.update(&[u8::try_from(f.len()).unwrap_or(u8::MAX)]);
    ctx.update(f.as_bytes());
    ctx.update(&file.dev.to_be_bytes());
    ctx.update(&file.ino.to_be_bytes());
    ctx.update(file.first_line());
    let d = ctx.finish();
    d.as_ref()
        .get(..16)
        .and_then(|s| <[u8; 16]>::try_from(s).ok())
        .unwrap_or([0; 16])
}

/// The cursor naming `offset` in `file`.
fn cursor_text(
    file: &LogFile,
    offset: u64,
    principal: &[u8; 16],
    node: &[u8; 16],
    filter: Option<MinLevel>,
) -> String {
    let mut b = Vec::with_capacity(CURSOR_LEN);
    b.push(CURSOR_VERSION);
    b.extend_from_slice(&offset.to_be_bytes());
    b.extend_from_slice(&tag(file, principal, node, filter));
    hex(&b)
}

fn open_nofollow(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(path)
}

fn read_file(f: &mut File) -> io::Result<LogFile> {
    let m = f.metadata()?;
    if !m.is_file() || m.len() > MAX_FILE_BYTES {
        return Err(io::Error::other("not a bounded regular file"));
    }
    let mut bytes = Vec::new();
    f.take(MAX_FILE_BYTES).read_to_end(&mut bytes)?;
    Ok(LogFile::of(bytes, m.dev(), m.ino()))
}

/// The log files in `dir`, oldest first: the rotated one when it exists, then the current one (G1-R3).
///
/// # Errors
/// The directory is not one (a symlink included), the current file cannot be read, or two rotations interfered.
pub(crate) fn snapshot(dir: &Path) -> io::Result<Vec<LogFile>> {
    if !fs::symlink_metadata(dir)?.file_type().is_dir() {
        return Err(io::Error::other(
            "the log directory is a symlink or not a directory",
        ));
    }
    let cur_path = dir.join(LOG_FILE);
    let old_path = dir.join(format!("{LOG_FILE}.1"));
    for _ in 0..2u8 {
        let mut cur = open_nofollow(&cur_path)?;
        let cur_meta = cur.metadata()?;
        let old = match open_nofollow(&old_path) {
            Ok(f) => Some(f),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        let again = fs::symlink_metadata(&cur_path)?;
        let same = |m: &fs::Metadata| m.dev() == cur_meta.dev() && m.ino() == cur_meta.ino();
        let old_meta = old.as_ref().map(File::metadata).transpose()?;
        if !same(&again) || old_meta.as_ref().is_some_and(same) {
            continue;
        }
        let mut files = Vec::with_capacity(2);
        if let Some(mut o) = old {
            files.push(read_file(&mut o)?);
        }
        files.push(read_file(&mut cur)?);
        return Ok(files);
    }
    Err(io::Error::other("the log rotated twice during the read"))
}

/// The newest `max` records of `files`, oldest first: the lines the logs route serves as items with no filter (each a
/// `nvstx.log.v1` record by [`classify`], exactly as stored); every other line is skipped, as the route skips it. The
/// support bundle's `logs.json` (owner ruling G2-R5).
pub(crate) fn newest(files: &[LogFile], max: usize) -> Vec<&[u8]> {
    let mut items: Vec<&[u8]> = files
        .iter()
        .flat_map(|f| f.bytes.split(|b| *b == b'\n'))
        .filter(|line| matches!(classify(line), LineKind::Record(_)))
        .collect();
    let drop = items.len().saturating_sub(max);
    items.drain(..drop);
    items
}

/// One page: the stored records (each a slice of the files read), the next cursor and the skipped count.
pub(crate) type Page<'a> = (Vec<&'a [u8]>, Option<String>, u32);

/// One page over `files` for `principal` on `node`.
///
/// # Errors
/// [`QueryError::Cursor`] when the query's cursor resolves to no line start of these files.
pub(crate) fn page<'a>(
    files: &'a [LogFile],
    q: Query,
    principal: &[u8; 16],
    node: &[u8; 16],
) -> Result<Page<'a>, QueryError> {
    // the start: the file the cursor was issued for, at a line start (G1-R4: a rotated-away file matches none)
    let (start_file, start_off) = match q.cursor {
        None => (0, 0usize),
        Some(c) => {
            let (i, f) = files
                .iter()
                .enumerate()
                .find(|(_, f)| tag(f, principal, node, q.min_level) == c.tag)
                .ok_or(QueryError::Cursor)?;
            let off = usize::try_from(c.offset).map_err(|_| QueryError::Cursor)?;
            let at_line_start = off == 0 || f.bytes.get(off.wrapping_sub(1)) == Some(&b'\n');
            if c.offset > f.len() || !at_line_start {
                return Err(QueryError::Cursor);
            }
            (i, off)
        }
    };
    let mut items: Vec<&[u8]> = Vec::new();
    let (mut skipped, mut pending, mut bytes) = (0u32, 0u32, 0usize);
    let mut last_end: Option<(usize, usize)> = None;
    let mut more = false;
    'files: for (fi, f) in files.iter().enumerate().skip(start_file) {
        let mut off = if fi == start_file { start_off } else { 0 };
        while let Some(rest) = f.bytes.get(off..).filter(|r| !r.is_empty()) {
            let n = rest.iter().position(|b| *b == b'\n').unwrap_or(rest.len());
            let line = rest.get(..n).unwrap_or_default();
            let next = off.saturating_add(n).saturating_add(1);
            let full = items.len() >= q.page_size;
            match classify(line) {
                // G1-R5: never served raw; counted on the page whose range holds it
                LineKind::Unparseable if full => pending = pending.saturating_add(1),
                LineKind::Unparseable => skipped = skipped.saturating_add(1),
                LineKind::Record(sev) => {
                    let wanted = q
                        .min_level
                        .is_none_or(|m| sev.as_deref().is_some_and(|s| m.admits(s)));
                    if wanted {
                        if full
                            || (!items.is_empty()
                                && bytes.saturating_add(line.len()) > MAX_PAGE_BYTES)
                        {
                            more = true;
                            break 'files;
                        }
                        items.push(line);
                        bytes = bytes.saturating_add(line.len()).saturating_add(1);
                        last_end = Some((fi, next));
                    }
                }
            }
            off = next;
        }
    }
    if !more {
        skipped = skipped.saturating_add(pending);
    }
    let next = match (more, last_end) {
        (true, Some((fi, end))) => {
            // the end of the rotated file is the start of the current one, which outlives the next rotation
            let (fi, end) = match files.get(fi) {
                Some(f) if end >= f.bytes.len() && fi.saturating_add(1) < files.len() => {
                    (fi.saturating_add(1), 0)
                }
                _ => (fi, end),
            };
            files.get(fi).map(|f| {
                cursor_text(
                    f,
                    u64::try_from(end).unwrap_or(u64::MAX),
                    principal,
                    node,
                    q.min_level,
                )
            })
        }
        _ => None,
    };
    Ok((items, next, skipped))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    const P: [u8; 16] = [0x11; 16];
    const N: [u8; 16] = [0x40; 16];

    fn rec(sev: &str, n: u32) -> String {
        format!(r#"{{"schema":"nvstx.log.v1","sev":"{sev}","msg":"m{n}"}}"#)
    }

    fn file(lines: &[String], ino: u64) -> LogFile {
        let mut b = String::new();
        for l in lines {
            b.push_str(l);
            b.push('\n');
        }
        LogFile::of(b.into_bytes(), 1, ino)
    }

    fn q(size: usize, cursor: Option<&str>, level: Option<MinLevel>) -> Query {
        Query {
            page_size: size,
            cursor: cursor.map(|c| decode_cursor(c).unwrap()),
            min_level: level,
        }
    }

    fn texts(items: &[&[u8]]) -> Vec<String> {
        items
            .iter()
            .map(|i| String::from_utf8(i.to_vec()).unwrap())
            .collect()
    }

    #[test]
    fn the_log_query_refuses_rather_than_clamps() {
        let ok = |s: &str| parse_query(Some(s)).unwrap();
        assert_eq!(parse_query(None).unwrap().page_size, 100);
        assert_eq!(ok("page_size=500").page_size, 500);
        assert_eq!(ok("min_level=warn").min_level, Some(MinLevel::Warn));
        for (s, f) in [
            ("page_size=0", "page_size"),
            ("page_size=501", "page_size"),
            ("page_size=x", "page_size"),
            ("min_level=debug", "min_level"),
            ("min_level=", "min_level"),
            ("min_level=WARN", "min_level"),
            ("kind=x", "query"),
            ("min_level=warn&min_level=error", "query"),
            ("page_size", "query"),
        ] {
            assert_eq!(parse_query(Some(s)), Err(QueryError::Field(f)), "{s}");
        }
        for c in [
            "",
            "zz",
            "02",
            &"0".repeat(50),
            &format!("02{}", "0".repeat(48)),
        ] {
            assert_eq!(
                parse_query(Some(&format!("cursor={c}"))),
                Err(QueryError::Cursor),
                "{c}"
            );
        }
    }

    /// The pages walk forward through the rotated file into the current one, oldest first; an unparseable line is
    /// skipped and counted, a filtered one is neither served nor counted; a cursor bound to another principal, node
    /// or filter, or to a file rotated away, is the one refusal.
    #[test]
    fn the_log_pages_walk_both_files_and_bind_their_cursor() {
        let old = file(&[rec("INFO", 1), "garbage".to_owned(), rec("WARN", 2)], 10);
        let cur = file(&[rec("ERROR", 3), rec("INFO", 4)], 11);
        let files = [old, cur];
        let (a, c1, s) = page(&files, q(2, None, None), &P, &N).unwrap();
        assert_eq!(texts(&a), [rec("INFO", 1), rec("WARN", 2)]);
        assert_eq!(s, 1);
        let c1 = c1.unwrap();
        // the end of the rotated file is issued on the current one, at offset 0
        assert!(c1.starts_with("010000000000000000"), "{c1}");
        let (a, c2, s) = page(&files, q(2, Some(&c1), None), &P, &N).unwrap();
        assert_eq!(
            (texts(&a), c2, s),
            (vec![rec("ERROR", 3), rec("INFO", 4)], None, 0)
        );
        // the filter: warn admits WARN and ERROR only
        let (a, c, s) = page(&files, q(1, None, Some(MinLevel::Warn)), &P, &N).unwrap();
        assert_eq!((texts(&a), s), (vec![rec("WARN", 2)], 1));
        let (a, c, _) = page(
            &files,
            q(1, Some(&c.unwrap()), Some(MinLevel::Warn)),
            &P,
            &N,
        )
        .unwrap();
        assert_eq!((texts(&a), c), (vec![rec("ERROR", 3)], None));
        // another principal, node or filter: the one refusal
        let (_, c, _) = page(&files, q(1, None, None), &P, &N).unwrap();
        let c = c.unwrap();
        assert_eq!(
            page(&files, q(1, Some(&c), None), &[0x12; 16], &N),
            Err(QueryError::Cursor)
        );
        assert_eq!(
            page(&files, q(1, Some(&c), None), &P, &[0x41; 16]),
            Err(QueryError::Cursor)
        );
        assert_eq!(
            page(&files, q(1, Some(&c), Some(MinLevel::Info)), &P, &N),
            Err(QueryError::Cursor)
        );
        // a rotation: the old current becomes the rotated file (same generation), and a cursor into the file that was
        // rotated away matches no file
        let rotated = [
            file(&[rec("ERROR", 3), rec("INFO", 4)], 11),
            file(&[rec("INFO", 5)], 12),
        ];
        let (a, _, _) = page(&rotated, q(1, Some(&c1), None), &P, &N).unwrap();
        assert_eq!(
            texts(&a),
            [rec("ERROR", 3)],
            "a cursor follows its file across the rename"
        );
        assert_eq!(
            page(&rotated, q(1, Some(&c), None), &P, &N),
            Err(QueryError::Cursor)
        );
        // an offset that is not a line start, or past the end, is refused too
        let mut mid = decode_cursor(&c).unwrap();
        mid.offset = mid.offset.saturating_sub(1);
        let mid = Query {
            page_size: 1,
            cursor: Some(mid),
            min_level: None,
        };
        assert_eq!(page(&files, mid, &P, &N), Err(QueryError::Cursor));
    }

    /// A page stops at MAX_PAGE_BYTES of records (never below one record) and continues on the next.
    #[test]
    fn a_page_is_bounded_in_bytes() {
        let big = |n: u32| {
            format!(
                r#"{{"schema":"nvstx.log.v1","sev":"INFO","msg":"{}{n}"}}"#,
                "x".repeat(300 * 1024)
            )
        };
        let files = [file(&[big(1), big(2), big(3)], 20)];
        let (a, c, _) = page(&files, q(500, None, None), &P, &N).unwrap();
        assert_eq!(a.len(), 1);
        let (a, c, _) = page(&files, q(500, Some(&c.unwrap()), None), &P, &N).unwrap();
        assert_eq!(a.len(), 1);
        let (a, c, _) = page(&files, q(500, Some(&c.unwrap()), None), &P, &N).unwrap();
        assert_eq!((a.len(), c), (1, None));
    }

    #[test]
    fn a_partial_last_line_is_not_read() {
        let files = [LogFile::of(
            format!("{}\n{{\"sche", rec("INFO", 1)).into_bytes(),
            1,
            1,
        )];
        let (a, c, s) = page(&files, q(10, None, None), &P, &N).unwrap();
        assert_eq!((texts(&a), c, s), (vec![rec("INFO", 1)], None, 0));
    }
}
