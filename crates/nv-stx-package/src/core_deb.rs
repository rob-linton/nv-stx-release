//! The byte-identity check before a core `.deb` is installed (SEAM-19 §3.16, OD-DEP-34 (a); WP-D0-02 (B)).
//!
//! The core `.nvx` lists `nv-stx-agent`, `nv-stx-helper` and `nv-stxctl` as entrypoints, so §3.15 step 9 reads their
//! bytes, and carries the `.deb` as the payload file `payload/<deb>`. The verifier never opens the `.deb`, so the bytes
//! `dpkg` would install are not the bytes it checked. [`check_core_deb`] closes that gap after verification and before
//! anything is installed. It refuses unless:
//! - the verified manifest is a `core` artifact with exactly one `payload/*.deb` file, and the given bytes are that file
//!   (SHA-256 equal to the manifest's entry);
//! - the `.deb` is in the §3.16 dialect: an `ar` archive of exactly `debian-binary` (`2.0\n`), `control.tar` and
//!   `data.tar`, both uncompressed;
//! - `control.tar` holds only `./` and `./control`, so `dpkg` has no maintainer script to run as root;
//! - every executable in `data.tar` (a regular file with an execute, setuid or setgid bit) is
//!   `/usr/lib/nv-stx/core/bin/<name>` for an entrypoint `<name>`, and its SHA-256 equals that entrypoint's verified
//!   file; each entrypoint appears exactly once; `data.tar` holds nothing but directories, regular files and symlinks.
//!
//! The result is [`CheckedCoreDeb`], which only this function constructs. An installer takes the bytes to install from
//! it, so there is no path from a `.deb` to `dpkg` that skips the check, and no flag or [`AdmissionMode`] changes it:
//! a development-mode verification is checked exactly as a production one.
//!
//! The reader here is the bootstrap tool's (OD-DEP-34 (a)), never the verifier's: [`crate::verify_stream`] does not
//! call it, so the verifier's trusted path keeps one archive parser.
//!
//! [`AdmissionMode`]: crate::AdmissionMode

use std::collections::BTreeMap;

use crate::digest::{hex, sha256};
use crate::error::{DepCode, Rejection};
use crate::manifest::ArtifactKind;
use crate::verify::Verified;

/// Where the core package installs its executables (SEAM-19 §3.9; `tools/xtask` `package_core::BIN_DIR`).
pub const CORE_BIN_DIR: &str = "/usr/lib/nv-stx/core/bin";

/// The largest `.deb` this check reads (the 64 MiB installed budget of MVP §3, plus headers and padding).
pub const MAX_CORE_DEB_BYTES: usize = 96 << 20;

/// The most `data.tar` entries this check reads.
pub const MAX_DATA_ENTRIES: usize = 4096;

const BLOCK: usize = 512;
const AR_MAGIC: &[u8] = b"!<arch>\n";
const AR_HEADER: usize = 60;

/// A core `.deb` that passed [`check_core_deb`] against a verified core `.nvx`. It has no public constructor: the only
/// way to one is the check.
///
/// ```compile_fail
/// let _ = nv_stx_package::core_deb::CheckedCoreDeb { deb: Vec::new(), file_name: String::new(), artifact_digest: String::new() };
/// ```
#[derive(Debug)]
pub struct CheckedCoreDeb {
    deb: Vec<u8>,
    file_name: String,
    artifact_digest: String,
}

impl CheckedCoreDeb {
    /// The `.deb` bytes to install: exactly the payload the verified manifest names.
    pub fn bytes(&self) -> &[u8] {
        &self.deb
    }

    /// The payload's file name (`nv-stx-core_<version>_<arch>.deb`).
    pub fn file_name(&self) -> &str {
        &self.file_name
    }

    /// The verified artifact's digest (`sha256:<hex>`), where the installer keeps its manifest (SEAM-19 §3.16).
    pub fn artifact_digest(&self) -> &str {
        &self.artifact_digest
    }
}

fn layout(detail: impl Into<String>) -> Rejection {
    Rejection::new(DepCode::ArtifactLayoutInvalid, detail)
}

fn mismatch(detail: impl Into<String>) -> Rejection {
    Rejection::new(DepCode::ArtifactDigestMismatch, detail)
}

/// Checks `deb` against the verified core artifact `v` (see the module doc). Takes the bytes it returns, so the
/// caller installs exactly what was checked.
pub fn check_core_deb(v: &Verified, deb: Vec<u8>) -> Result<CheckedCoreDeb, Rejection> {
    let m = &v.manifest;
    if m.artifact_kind != ArtifactKind::Core {
        return Err(layout("not a core artifact: no core .deb to install"));
    }
    let payloads: Vec<_> = m
        .files
        .iter()
        .filter(|f| f.path.starts_with("payload/") && f.path.ends_with(".deb"))
        .collect();
    let [payload] = payloads.as_slice() else {
        return Err(layout(format!(
            "a core artifact carries exactly one payload/*.deb, found {}",
            payloads.len()
        )));
    };
    if deb.len() > MAX_CORE_DEB_BYTES {
        return Err(layout(format!(
            "{}: {} bytes, more than {MAX_CORE_DEB_BYTES}",
            payload.path,
            deb.len()
        )));
    }
    if hex(&sha256(&deb)) != payload.sha256 {
        return Err(mismatch(format!(
            "{}: the bytes given are not the verified payload",
            payload.path
        )));
    }
    // each entrypoint's verified digest, by name
    let mut want: BTreeMap<&str, &str> = BTreeMap::new();
    for e in &m.entrypoints {
        let f = m
            .files
            .iter()
            .find(|f| f.path == e.path)
            .ok_or_else(|| layout(format!("entrypoint {} has no file {}", e.name, e.path)))?;
        if want.insert(e.name.as_str(), f.sha256.as_str()).is_some() {
            return Err(layout(format!("entrypoint {} listed twice", e.name)));
        }
    }
    let members = ar_members(&deb)?;
    let [(n0, d0), (n1, control), (n2, data)] = members.as_slice() else {
        return Err(layout(format!(
            ".deb: {} ar members, expected debian-binary, control.tar, data.tar",
            members.len()
        )));
    };
    if (n0.as_str(), n1.as_str(), n2.as_str()) != ("debian-binary", "control.tar", "data.tar")
        || *d0 != b"2.0\n"
    {
        return Err(layout(
            ".deb: members must be debian-binary (2.0), control.tar, data.tar, uncompressed",
        ));
    }
    for e in read_tar(control, 16)? {
        if !matches!(e.name.as_str(), "./" | "./control") {
            return Err(Rejection::new(
                DepCode::SourceArtifactRejected,
                format!(
                    ".deb control.tar holds {:?}: only ./control is allowed (no maintainer scripts)",
                    e.name
                ),
            ));
        }
    }
    let mut seen: BTreeMap<&str, ()> = BTreeMap::new();
    let entries = read_tar(data, MAX_DATA_ENTRIES)?;
    // a later entry at the same path would replace a checked file when dpkg unpacks
    let mut paths = std::collections::BTreeSet::new();
    if let Some(dup) = entries
        .iter()
        .map(|e| e.name.trim_end_matches('/'))
        .find(|p| !paths.insert(*p))
    {
        return Err(layout(format!(".deb data.tar lists {dup} twice")));
    }
    for e in entries {
        match e.kind {
            b'5' | b'2' => continue,
            b'0' => {}
            k => {
                return Err(layout(format!(
                    ".deb data.tar entry {:?}: type {:?}; only directories, regular files and symlinks",
                    e.name, k as char
                )));
            }
        }
        if e.mode & 0o6111 == 0 {
            continue;
        }
        let path = e.name.strip_prefix('.').unwrap_or(&e.name);
        let name = path
            .strip_prefix(CORE_BIN_DIR)
            .and_then(|r| r.strip_prefix('/'))
            .filter(|n| !n.is_empty() && !n.contains('/'));
        let Some((name, digest)) = name.and_then(|n| want.get_key_value(n)) else {
            return Err(mismatch(format!(
                ".deb executable {path} is not a verified entrypoint under {CORE_BIN_DIR}"
            )));
        };
        if hex(&sha256(e.data)) != *digest {
            return Err(mismatch(format!(
                ".deb executable {path} differs from the verified entrypoint {name}"
            )));
        }
        if seen.insert(name, ()).is_some() {
            return Err(layout(format!(".deb lists executable {path} twice")));
        }
    }
    if let Some(missing) = want.keys().find(|n| !seen.contains_key(*n)) {
        return Err(mismatch(format!(
            ".deb has no executable for the verified entrypoint {missing}"
        )));
    }
    let file_name = payload
        .path
        .strip_prefix("payload/")
        .unwrap_or(&payload.path)
        .to_owned();
    Ok(CheckedCoreDeb {
        deb,
        file_name,
        artifact_digest: v.artifact_digest_text(),
    })
}

/// The members of an `ar` archive, in order: (name, data). Names are the GNU form without the trailing `/`.
fn ar_members(b: &[u8]) -> Result<Vec<(String, &[u8])>, Rejection> {
    let mut rest = b
        .strip_prefix(AR_MAGIC)
        .ok_or_else(|| layout(".deb: not an ar archive"))?;
    let mut out = Vec::new();
    while !rest.is_empty() {
        if out.len() == 3 {
            return Err(layout(".deb: more than three ar members"));
        }
        let (h, body) = rest
            .split_at_checked(AR_HEADER)
            .ok_or_else(|| layout(".deb: truncated ar header"))?;
        if h.get(58..60) != Some(b"`\n") {
            return Err(layout(".deb: bad ar header terminator"));
        }
        let name = std::str::from_utf8(fld(h, 0, 16))
            .map_err(|_| layout(".deb: ar member name is not UTF-8"))?
            .trim_end_matches(' ')
            .trim_end_matches('/')
            .to_owned();
        let size: usize = std::str::from_utf8(fld(h, 48, 58))
            .ok()
            .map(|s| s.trim_end_matches(' '))
            .filter(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| layout(format!(".deb: ar member {name:?} has a bad size")))?;
        let data = body
            .get(..size)
            .ok_or_else(|| layout(format!(".deb: ar member {name:?} is truncated")))?;
        let pad = size & 1;
        if pad == 1 && body.get(size) != Some(&b'\n') {
            return Err(layout(format!(".deb: ar member {name:?} padding")));
        }
        rest = size
            .checked_add(pad)
            .and_then(|n| body.get(n..))
            .unwrap_or(&[]);
        out.push((name, data));
    }
    Ok(out)
}

struct TarEntry<'a> {
    name: String,
    kind: u8,
    mode: u32,
    data: &'a [u8],
}

fn octal(f: &[u8]) -> Option<u64> {
    let s: Vec<u8> = f
        .iter()
        .copied()
        .take_while(|b| *b != 0 && *b != b' ')
        .collect();
    if s.is_empty() || !s.iter().all(|b| (b'0'..=b'7').contains(b)) {
        return None;
    }
    u64::from_str_radix(std::str::from_utf8(&s).ok()?, 8).ok()
}

fn cstr(f: &[u8]) -> Option<&str> {
    let end = f.iter().position(|b| *b == 0).unwrap_or(f.len());
    std::str::from_utf8(f.get(..end)?).ok()
}

/// Bytes `a..b` of a header, or nothing when the header is shorter (every caller's header has its full length).
fn fld(h: &[u8], a: usize, b: usize) -> &[u8] {
    h.get(a..b).unwrap_or(&[])
}

/// A strict reader for the §3.16 ustar dialect: checksums checked, `ustar\0` magic, no pax or GNU long names, a
/// two-block zero end, and nothing after it but zero blocks.
fn read_tar(t: &[u8], max: usize) -> Result<Vec<TarEntry<'_>>, Rejection> {
    let mut out = Vec::new();
    let mut at = 0usize;
    loop {
        let h = at
            .checked_add(BLOCK)
            .and_then(|end| t.get(at..end))
            .ok_or_else(|| layout(".deb: tar ends without its end marker"))?;
        if h.iter().all(|b| *b == 0) {
            let tail = t.get(at..).unwrap_or(&[]);
            if tail.iter().all(|b| *b == 0) && tail.len() >= 2 * BLOCK {
                return Ok(out);
            }
            return Err(layout(".deb: data after the tar end marker"));
        }
        if out.len() == max {
            return Err(layout(format!(".deb: more than {max} tar entries")));
        }
        let sum: u64 = h
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if (148..156).contains(&i) {
                    32
                } else {
                    u64::from(*b)
                }
            })
            .sum();
        if octal(fld(h, 148, 156)) != Some(sum) || fld(h, 257, 263) != b"ustar\0" {
            return Err(layout(".deb: bad tar header (checksum or magic)"));
        }
        let (prefix, base) = (
            cstr(fld(h, 345, 500)).ok_or_else(|| layout(".deb: tar name is not UTF-8"))?,
            cstr(fld(h, 0, 100)).ok_or_else(|| layout(".deb: tar name is not UTF-8"))?,
        );
        let name = if prefix.is_empty() {
            base.to_owned()
        } else {
            format!("{prefix}/{base}")
        };
        if !name.starts_with("./") || name.split('/').any(|c| c == "..") {
            return Err(layout(format!(".deb: tar path {name:?} is not under ./")));
        }
        let kind = h.get(156).copied().unwrap_or(0);
        let mode = octal(fld(h, 100, 108))
            .and_then(|m| u32::try_from(m).ok())
            .ok_or_else(|| layout(format!(".deb: tar entry {name:?} has a bad mode")))?;
        let size = octal(fld(h, 124, 136))
            .and_then(|s| usize::try_from(s).ok())
            .ok_or_else(|| layout(format!(".deb: tar entry {name:?} has a bad size")))?;
        if kind != b'0' && size != 0 {
            return Err(layout(format!(
                ".deb: tar entry {name:?} of type {:?} has data",
                kind as char
            )));
        }
        let truncated = || layout(format!(".deb: tar entry {name:?} is truncated"));
        let start = at.checked_add(BLOCK).ok_or_else(truncated)?;
        let data = start
            .checked_add(size)
            .and_then(|end| t.get(start..end))
            .ok_or_else(truncated)?;
        at = size
            .div_ceil(BLOCK)
            .checked_mul(BLOCK)
            .and_then(|n| start.checked_add(n))
            .ok_or_else(truncated)?;
        out.push(TarEntry {
            name,
            kind,
            mode,
            data,
        });
    }
}
