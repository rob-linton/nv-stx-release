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
//! - `control.tar` holds only `./` (0755) and `./control` (0644), so `dpkg` has no maintainer script to run as root,
//!   and `./control` has exactly the §3.16 fields (`Package: nv-stx-core`, the manifest's version and architecture;
//!   no `Depends`, `Replaces`, `Conflicts` or any other relation field);
//! - the manifest's entrypoints are exactly `nv-stx-agent`, `nv-stx-helper` and `nv-stxctl`;
//! - every executable in `data.tar` (a regular file with an execute, setuid, setgid or sticky bit) is
//!   `/usr/lib/nv-stx/core/bin/<name>` for an entrypoint `<name>`, mode exactly 0555, and its SHA-256 equals that
//!   entrypoint's verified file; each entrypoint appears exactly once;
//! - every other regular file is 0444 and is not code (no ELF image, no `#!` script), so nothing loadable bypasses the
//!   identity rule; files lie only under `/usr/lib/nv-stx/core/`, directly in `/usr/lib/systemd/system/` as a
//!   `.service`, `.path` or `.slice` unit, or the one socket unit `nv-stx-provider@.socket` (what the producer emits;
//!   no timer, other socket or other unit type), or
//!   at the core's preset; directories are 0755 and only those paths or their parents; the one symlink is
//!   `/usr/bin/nv-stxctl` to the core's `nv-stxctl`;
//! - every entry is owned by root (uid and gid 0, names `root`), has a canonical path, and appears once;
//!   `data.tar` holds nothing but directories, regular files and symlinks.
//!
//! The root core updater has no [`Verified`]: the agent is the only verifier. [`check_core_deb_pinned`] binds the
//! updater to the agent's verdict by digest instead: the artifact digest is SHA-256 of the manifest bytes, so the
//! manifest the updater reads must hash to the digest the agent verified, and then the same check runs on it.
//!
//! The result is [`CheckedCoreDeb`], which only these functions construct. An installer takes the bytes to install from
//! it, so there is no path from a `.deb` to `dpkg` that skips the check, and no flag or [`AdmissionMode`] changes it:
//! a development-mode verification is checked exactly as a production one.
//!
//! The reader here is the bootstrap tool's (OD-DEP-34 (a)), never the verifier's: [`crate::verify_stream`] does not
//! call it, so the verifier's trusted path keeps one archive parser.
//!
//! [`AdmissionMode`]: crate::AdmissionMode

use std::collections::BTreeMap;

use crate::digest::{ArtifactDigest, artifact_digest, hex, sha256};
use crate::error::{DepCode, Rejection};
use crate::json::{jcs, parse_strict};
use crate::manifest::{ArtifactKind, ArtifactManifest, FileEntry};
use crate::verify::{MAX_MANIFEST_BYTES, Verified};

/// Where the core package installs its executables (SEAM-19 §3.9; `tools/xtask` `package_core::BIN_DIR`).
pub const CORE_BIN_DIR: &str = "/usr/lib/nv-stx/core/bin";

/// The largest `.deb` this check reads (the 64 MiB installed budget of MVP §3, plus headers and padding).
pub const MAX_CORE_DEB_BYTES: usize = 96 << 20;

/// The most `data.tar` entries this check reads.
pub const MAX_DATA_ENTRIES: usize = 4096;

/// The core's three executables (SEAM-19 §3.16), sorted.
pub const CORE_ENTRYPOINTS: [&str; 3] = ["nv-stx-agent", "nv-stx-helper", "nv-stxctl"];

/// The one symlink a core package installs, and its target.
const CTL_LINK: &str = "/usr/bin/nv-stxctl";
const CTL_LINK_TARGET: &str = "/usr/lib/nv-stx/core/bin/nv-stxctl";
/// The core's own tree; anything under it is the core's.
const CORE_ROOT: &str = "/usr/lib/nv-stx/core/";
/// Where the core's units go (files directly in it, no subdirectory).
const UNIT_DIR: &str = "/usr/lib/systemd/system/";
/// The core's systemd preset (`tools/xtask` `package_core::PRESET_PATH`).
const PRESET_PATH: &str = "/usr/lib/systemd/system-preset/90-nv-stx.preset";
/// The directories above those paths, which the `.deb` lists as parents.
const PARENT_DIRS: [&str; 9] = [
    "/",
    "/usr/",
    "/usr/bin/",
    "/usr/lib/",
    "/usr/lib/nv-stx/",
    "/usr/lib/nv-stx/core/",
    "/usr/lib/systemd/",
    "/usr/lib/systemd/system/",
    "/usr/lib/systemd/system-preset/",
];
/// §3.9 modes.
const DIR_MODE: u32 = 0o755;
const EXEC_MODE: u32 = 0o555;
const FILE_MODE: u32 = 0o444;
/// The `./control` fields §3.16 allows, each exactly once; `Depends`, `Pre-Depends`, `Replaces`, `Conflicts`,
/// `Breaks`, `Provides` and every other field are refused.
const CONTROL_FIELDS: [&str; 8] = [
    "Package",
    "Version",
    "Architecture",
    "Maintainer",
    "Installed-Size",
    "Section",
    "Priority",
    "Description",
];

/// The unit types the core installs (`package_core`'s `is_unit`: `.socket` for `nv-stx-provider@.socket`, which
/// `packaging/core` ships since #1383; the SEAM-19 §3.9 core list and §3.5 sketch path still describe it as a
/// helper-installed `/usr/local` unit, text owed by the SEAM-19 owner); a timer is forbidden (INV-DEP-49). The xtask test
/// `the_packaged_core_passes_the_installers_check` builds the real packaging tree and runs this check on it, so the
/// two lists cannot drift apart unseen.
const UNIT_SUFFIXES: [&str; 4] = [".service", ".path", ".slice", ".socket"];

/// The one socket unit the core ships (SEAM-19 §3.9; the owner's ruling on the #1770 follow-up: exactly
/// `nv-stx-provider@.socket`). Any other `.socket` name is outside the core's install paths.
const CORE_SOCKET_UNIT: &str = "nv-stx-provider@.socket";

/// `n` is `<stem><suffix>` with a non-empty stem.
fn unit_named(n: &str, suffix: &str) -> bool {
    n.strip_suffix(suffix).is_some_and(|stem| !stem.is_empty())
}

fn dir_allowed(path: &str) -> bool {
    PARENT_DIRS.contains(&path) || path.starts_with(CORE_ROOT)
}

fn file_allowed(path: &str) -> bool {
    path.starts_with(CORE_ROOT)
        || path == PRESET_PATH
        || path.strip_prefix(UNIT_DIR).is_some_and(|n| {
            // SEAM-19 INV-DEP-49: a socket unit is only the core's provider template, never another listener
            !n.contains('/')
                && UNIT_SUFFIXES.iter().any(|x| unit_named(n, x))
                && (!n.ends_with(".socket") || n == CORE_SOCKET_UNIT)
        })
}

/// `./control` (§3.16): one `Field: value` per line, exactly [`CONTROL_FIELDS`], `Package: nv-stx-core`, the
/// manifest's version and the Debian architecture of its target triple.
fn check_control(text: &[u8], m: &ArtifactManifest) -> Result<(), Rejection> {
    let bad = |d: String| {
        Rejection::new(
            DepCode::SourceArtifactRejected,
            format!(".deb ./control: {d}"),
        )
    };
    let text = std::str::from_utf8(text).map_err(|_| bad("not UTF-8".into()))?;
    let mut fields: BTreeMap<&str, &str> = BTreeMap::new();
    for line in text.lines() {
        let (k, v) = line
            .split_once(": ")
            .filter(|(k, _)| !k.is_empty() && !k.starts_with([' ', '\t']))
            .ok_or_else(|| bad(format!("{line:?} is not one `Field: value` line")))?;
        if !CONTROL_FIELDS.contains(&k) {
            return Err(bad(format!("field {k} is not allowed in a core package")));
        }
        if fields.insert(k, v).is_some() {
            return Err(bad(format!("field {k} twice")));
        }
    }
    if fields.len() != CONTROL_FIELDS.len() {
        return Err(bad(format!("expected the fields {CONTROL_FIELDS:?}")));
    }
    let arch = match m.target.triple.as_str() {
        "aarch64-unknown-linux-gnu" => "arm64",
        "x86_64-unknown-linux-gnu" => "amd64",
        t => return Err(bad(format!("no Debian architecture for target {t}"))),
    };
    let want = [
        ("Package", "nv-stx-core"),
        ("Version", m.version.as_str()),
        ("Architecture", arch),
    ];
    for (k, v) in want {
        if fields.get(k) != Some(&v) {
            return Err(bad(format!("{k} must be {v:?}")));
        }
    }
    Ok(())
}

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
    check_against(&v.manifest, v.artifact_digest_text(), deb)
}

/// [`check_core_deb`] for the root core updater, in one call: [`PinnedCoreManifest::open`] then
/// [`PinnedCoreManifest::check`].
///
/// # Errors
/// Every refusal of either.
pub fn check_core_deb_pinned(
    manifest: &[u8],
    pinned: &ArtifactDigest,
    deb: Vec<u8>,
) -> Result<CheckedCoreDeb, Rejection> {
    PinnedCoreManifest::open(manifest, pinned)?.check(deb)
}

/// A core artifact's manifest as the root core updater holds it: the exact bytes the agent verified, bound to the
/// artifact digest it verified them under. The updater has no [`Verified`] (the agent is the only verifier); the
/// artifact digest is SHA-256 of the manifest bytes (SEAM-19 §3.14), so bytes that hash to the pinned digest are the
/// verified manifest. No signature or trust decision is made here.
#[derive(Debug)]
pub struct PinnedCoreManifest {
    manifest: ArtifactManifest,
    digest: String,
}

impl PinnedCoreManifest {
    /// Binds `manifest` to `pinned` and parses it under the manifest's own step-3 rules (strict I-JSON,
    /// JCS-canonical, the schema and its references).
    ///
    /// # Errors
    /// `DEP_ARTIFACT_DIGEST_MISMATCH` when the bytes are not the pinned manifest; `DEP_ARTIFACT_LAYOUT_INVALID` or
    /// `DEP_MANIFEST_UNKNOWN_REQUIRED` when they do not parse as one.
    pub fn open(manifest: &[u8], pinned: &ArtifactDigest) -> Result<Self, Rejection> {
        if u64::try_from(manifest.len()).map_or(true, |n| n > MAX_MANIFEST_BYTES) {
            return Err(layout("the manifest is larger than the container allows"));
        }
        if artifact_digest(manifest) != *pinned {
            return Err(mismatch(
                "the manifest bytes are not the artifact the agent verified",
            ));
        }
        let v = parse_strict(manifest, false)
            .map_err(|e| layout(format!("manifest is not I-JSON: {e}")))?;
        if jcs(&v).map_err(layout)? != manifest {
            return Err(layout("manifest bytes are not JCS-canonical"));
        }
        let m: ArtifactManifest = serde_json::from_value(v)
            .map_err(|e| Rejection::new(DepCode::ManifestUnknownRequired, e.to_string()))?;
        m.validate_schema()
            .and_then(|()| m.validate_references())
            .map_err(|e| Rejection::new(DepCode::ManifestUnknownRequired, e))?;
        Ok(Self {
            manifest: m,
            digest: pinned.to_string(),
        })
    }

    /// The core `.deb`'s path in the artifact (`payload/<deb>`) and its verified size, so the updater reads exactly
    /// that file and at most that many bytes.
    ///
    /// # Errors
    /// As [`check_core_deb`] for a non-core artifact or one without exactly one `payload/*.deb`.
    pub fn payload(&self) -> Result<(&str, u64), Rejection> {
        core_payload(&self.manifest).map(|f| (f.path.as_str(), f.size))
    }

    /// Checks `deb` exactly as [`check_core_deb`] does against a [`Verified`] of this manifest.
    ///
    /// # Errors
    /// Every refusal of [`check_core_deb`].
    pub fn check(&self, deb: Vec<u8>) -> Result<CheckedCoreDeb, Rejection> {
        check_against(&self.manifest, self.digest.clone(), deb)
    }
}

/// The core artifact's one `payload/*.deb` file entry.
fn core_payload(m: &ArtifactManifest) -> Result<&FileEntry, Rejection> {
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
    Ok(payload)
}

fn check_against(
    m: &ArtifactManifest,
    artifact_digest: String,
    deb: Vec<u8>,
) -> Result<CheckedCoreDeb, Rejection> {
    let payload = core_payload(m)?;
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
    // §3.16: the core's executables are exactly these three
    if !want.keys().copied().eq(CORE_ENTRYPOINTS) {
        return Err(layout(format!(
            "a core artifact's entrypoints are exactly {CORE_ENTRYPOINTS:?}"
        )));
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
    let ctl = read_tar(control, 16)?;
    for e in &ctl {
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
    // exactly the directory `./` (0755) and the regular file `./control` (0644), as the §3.16 writer makes them
    let [dir, ctl_file] = ctl.as_slice() else {
        return Err(layout(
            ".deb control.tar must hold exactly ./ and ./control",
        ));
    };
    if (dir.name.as_str(), dir.kind, dir.mode) != ("./", b'5', DIR_MODE)
        || (ctl_file.name.as_str(), ctl_file.kind, ctl_file.mode) != ("./control", b'0', 0o644)
    {
        return Err(layout(
            ".deb control.tar entries have the wrong type or mode",
        ));
    }
    check_control(ctl_file.data, m)?;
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
        let path = e.name.strip_prefix('.').unwrap_or(&e.name);
        match e.kind {
            b'5' => {
                if e.mode != DIR_MODE || !dir_allowed(path) {
                    return Err(layout(format!(
                        ".deb directory {path}: mode {:o} or a path outside the core's directories",
                        e.mode
                    )));
                }
                continue;
            }
            b'2' => {
                if (path, e.link.as_str(), e.mode) != (CTL_LINK, CTL_LINK_TARGET, 0o777) {
                    return Err(layout(format!(
                        ".deb symlink {path} -> {}: the one symlink is {CTL_LINK} -> {CTL_LINK_TARGET}",
                        e.link
                    )));
                }
                continue;
            }
            b'0' => {}
            k => {
                return Err(layout(format!(
                    ".deb data.tar entry {:?}: type {:?}; only directories, regular files and symlinks",
                    e.name, k as char
                )));
            }
        }
        if !file_allowed(path) {
            return Err(layout(format!(
                ".deb file {path} is outside the core's install paths"
            )));
        }
        if e.mode & 0o7111 == 0 {
            // a non-executable file: exactly 0444, and never code (the verifier's V8(d) rule classifies by content
            // too): an ELF image or a script installed 0444 is still loadable or runnable by an interpreter
            if e.mode != FILE_MODE {
                return Err(layout(format!(
                    ".deb file {path}: mode {:o}, not 0444",
                    e.mode
                )));
            }
            if e.data.starts_with(b"\x7fELF") || e.data.starts_with(b"#!") {
                return Err(Rejection::new(
                    DepCode::SourceArtifactRejected,
                    format!(".deb file {path} is code (ELF or #!) but not a verified entrypoint"),
                ));
            }
            continue;
        }
        if e.mode != EXEC_MODE {
            return Err(layout(format!(
                ".deb executable {path}: mode {:o}, not 0555 (no setuid, setgid or write bit)",
                e.mode
            )));
        }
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
        artifact_digest,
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
    link: String,
    data: &'a [u8],
}

/// A canonical archive path: `./`, or `./` then non-empty components that are neither `.` nor `..`, ending in `/`
/// exactly for a directory. `./x//y`, `./x/./y` and `./x/` for a file are refused, so the duplicate rule compares the
/// paths `dpkg` installs.
fn canonical(name: &str, dir: bool) -> bool {
    if name == "./" {
        return dir;
    }
    let Some(rest) = name.strip_prefix("./") else {
        return false;
    };
    let rest = if dir {
        match rest.strip_suffix('/') {
            Some(r) => r,
            None => return false,
        }
    } else {
        rest
    };
    rest.split('/')
        .all(|c| !c.is_empty() && c != "." && c != "..")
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
        let kind = h.get(156).copied().unwrap_or(0);
        if !canonical(&name, kind == b'5') {
            return Err(layout(format!(".deb: tar path {name:?} is not canonical")));
        }
        // owned by root: uid and gid 0, user and group names `root` (§3.16), so no other account owns an installed path
        if octal(fld(h, 108, 116)) != Some(0)
            || octal(fld(h, 116, 124)) != Some(0)
            || cstr(fld(h, 265, 297)) != Some("root")
            || cstr(fld(h, 297, 329)) != Some("root")
        {
            return Err(layout(format!(
                ".deb: tar entry {name:?} is not owned by root"
            )));
        }
        let link = cstr(fld(h, 157, 257))
            .ok_or_else(|| layout(format!(".deb: tar entry {name:?} link is not UTF-8")))?
            .to_owned();
        if kind != b'2' && !link.is_empty() {
            return Err(layout(format!(
                ".deb: tar entry {name:?} carries a link name"
            )));
        }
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
            link,
            data,
        });
    }
}
