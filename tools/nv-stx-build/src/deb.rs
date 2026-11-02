//! The deterministic core-only `.deb` writer (SEAM-19 §3.16, 0.21 "Package details"; WP-D0-02 slice A).
//!
//! [`build`] turns a [`DebSpec`] into the bytes of one Debian binary package in the §3.16 dialect:
//! - an `ar` archive with exactly `debian-binary` (`2.0\n`), `control.tar` and `data.tar`, all uncompressed;
//! - a `control.tar` holding only `./` and `./control`, so there is no place for a maintainer script (`preinst`,
//!   `postinst`, `prerm`, `postrm`, `config`, `triggers`, `conffiles`) or an `md5sums`: the API has none;
//! - a `data.tar` of ustar entries owned by uid and gid 0 (`root`), sorted by path, with every parent directory
//!   listed, mtime equal to the caller's `SOURCE_DATE_EPOCH`, and the §3.9 modes (directories 0755, executables
//!   0555, other files 0444, symlinks 0777);
//! - no debug file (`*.debug`, `.build-id/`) in `data.tar`.
//!
//! It is pure and deterministic: the same spec gives the same bytes, and it never reads the filesystem. It lives in
//! this off-card tool crate, never in a core artifact (SEAM-01 §3.6). `dpkg-deb` on the builder is its independent
//! check (the WP-D0-02 slice A evidence); the unit tests below read the bytes back with their own minimal parser.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Mode of a directory entry (SEAM-19 §3.9).
pub const DIR_MODE: u32 = 0o755;
/// Mode of an executable (SEAM-19 §3.9).
pub const EXEC_MODE: u32 = 0o555;
/// Mode of any other regular file (SEAM-19 §3.9).
pub const FILE_MODE: u32 = 0o444;

/// The fields of `./control` (SEAM-19 §3.16). `Installed-Size` is computed from the files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Control {
    pub package: String,
    pub version: String,
    /// Debian architecture (`arm64`, `amd64`), from [`debian_arch`].
    pub architecture: String,
    pub maintainer: String,
    pub section: String,
    pub priority: String,
    /// One line (the synopsis).
    pub description: String,
}

/// One `data.tar` entry. Paths are absolute install paths (`/usr/lib/...`); the archive stores them as `./usr/...`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    /// A regular file; `mode` is [`EXEC_MODE`] or [`FILE_MODE`].
    File {
        path: String,
        mode: u32,
        bytes: Vec<u8>,
    },
    /// A symbolic link to `target`.
    Symlink { path: String, target: String },
}

impl Entry {
    fn path(&self) -> &str {
        match self {
            Entry::File { path, .. } | Entry::Symlink { path, .. } => path,
        }
    }
}

/// A package to build. Parent directories are added by [`build`] with [`DIR_MODE`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DebSpec {
    pub control: Control,
    pub entries: Vec<Entry>,
    /// `SOURCE_DATE_EPOCH`: the mtime of every entry and every `ar` member.
    pub mtime: u64,
}

/// Why a spec cannot become a `.deb` in the §3.16 dialect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DebError {
    /// A `control` field is empty, spans lines, or breaks the Debian syntax for its field.
    Control(String),
    /// A path is not absolute and normalized, is listed twice, collides with a directory, or cannot be stored in a
    /// ustar header.
    Path(String),
    /// A mode outside the §3.9 set.
    Mode(String),
    /// A debug file or build-id tree would enter `data.tar` (§3.16 excluded list).
    Excluded(String),
}

impl fmt::Display for DebError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DebError::Control(m) => write!(f, "control: {m}"),
            DebError::Path(m) => write!(f, "path: {m}"),
            DebError::Mode(m) => write!(f, "mode: {m}"),
            DebError::Excluded(m) => write!(f, "excluded content: {m}"),
        }
    }
}

impl std::error::Error for DebError {}

/// The Debian architecture of a target triple (SEAM-19 §3.16 0.21): `arm64` for `aarch64-unknown-linux-gnu`, `amd64`
/// for `x86_64-unknown-linux-gnu`, nothing for any other triple (SEAM-19 §3.28.2 allows only these two).
pub fn debian_arch(triple: &str) -> Option<&'static str> {
    match triple {
        "aarch64-unknown-linux-gnu" => Some("arm64"),
        "x86_64-unknown-linux-gnu" => Some("amd64"),
        _ => None,
    }
}

/// `nv-stx-core_<version>_<arch>.deb`.
pub fn file_name(c: &Control) -> String {
    format!("{}_{}_{}.deb", c.package, c.version, c.architecture)
}

/// The sum of the regular-file sizes in `entries`: the §3.16 installed bytes.
pub fn installed_bytes(entries: &[Entry]) -> u64 {
    entries
        .iter()
        .map(|e| match e {
            Entry::File { bytes, .. } => bytes.len() as u64,
            Entry::Symlink { .. } => 0,
        })
        .sum()
}

fn one_line(name: &str, v: &str) -> Result<(), DebError> {
    if v.is_empty() || v.chars().any(|c| c.is_control()) || v.trim() != v {
        return Err(DebError::Control(format!(
            "{name} {v:?} must be one non-empty line without control characters or edge spaces"
        )));
    }
    Ok(())
}

fn check_control(c: &Control) -> Result<(), DebError> {
    for (n, v) in [
        ("Package", &c.package),
        ("Version", &c.version),
        ("Architecture", &c.architecture),
        ("Maintainer", &c.maintainer),
        ("Section", &c.section),
        ("Priority", &c.priority),
        ("Description", &c.description),
    ] {
        one_line(n, v)?;
    }
    // Debian policy §5.6.1: lower case, digits, `+`, `-`, `.`; at least two characters; starts alphanumeric
    let pkg_ok = c.package.len() >= 2
        && c.package
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+-.".contains(&b))
        && c.package
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric());
    if !pkg_ok {
        return Err(DebError::Control(format!(
            "Package {:?} is not a Debian package name",
            c.package
        )));
    }
    // §5.6.12 without an epoch or a revision: an upstream version starting with a digit, from [A-Za-z0-9.+~-]
    let ver_ok = c.version.bytes().next().is_some_and(|b| b.is_ascii_digit())
        && c.version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".+~-".contains(&b));
    if !ver_ok {
        return Err(DebError::Control(format!(
            "Version {:?} is not a Debian upstream version",
            c.version
        )));
    }
    if !["arm64", "amd64"].contains(&c.architecture.as_str()) {
        return Err(DebError::Control(format!(
            "Architecture {:?} is neither arm64 nor amd64",
            c.architecture
        )));
    }
    Ok(())
}

/// An absolute, normalized install path: `/` then non-empty components of printable ASCII other than `\`, with no
/// `.` or `..` component and no trailing `/`.
fn check_path(p: &str) -> Result<(), DebError> {
    let Some(rest) = p.strip_prefix('/') else {
        return Err(DebError::Path(format!("{p:?} is not absolute")));
    };
    let ok = !rest.is_empty()
        && rest
            .split('/')
            .all(|c| !c.is_empty() && c != "." && c != "..")
        && rest
            .bytes()
            .all(|b| (0x21..0x7f).contains(&b) && b != b'\\');
    if !ok {
        return Err(DebError::Path(format!("{p:?} is not a normalized path")));
    }
    Ok(())
}

/// SEAM-19 §3.16: no debug symbols in the core-only package.
fn check_excluded(p: &str) -> Result<(), DebError> {
    if p.ends_with(".debug") || p.split('/').any(|c| c == ".build-id") {
        return Err(DebError::Excluded(format!(
            "{p:?} is a debug file; debug symbols never enter the core-only package (SEAM-19 §3.16)"
        )));
    }
    Ok(())
}

enum Node<'a> {
    Dir,
    File(u32, &'a [u8]),
    Symlink(&'a str),
}

/// Validates the entries and returns every node, parents included, keyed by archive path (`./usr/...`).
fn tree(entries: &[Entry]) -> Result<BTreeMap<String, Node<'_>>, DebError> {
    let mut nodes: BTreeMap<String, Node<'_>> = BTreeMap::new();
    let mut dirs = BTreeSet::new();
    for e in entries {
        let p = e.path();
        check_path(p)?;
        check_excluded(p)?;
        let node = match e {
            Entry::File { mode, bytes, .. } => {
                if *mode != EXEC_MODE && *mode != FILE_MODE {
                    return Err(DebError::Mode(format!(
                        "{p:?} has mode {mode:o}; a file is 0555 (executable) or 0444 (SEAM-19 §3.9)"
                    )));
                }
                Node::File(*mode, bytes)
            }
            Entry::Symlink { target, .. } => {
                check_path(target)?;
                Node::Symlink(target)
            }
        };
        if nodes.insert(format!(".{p}"), node).is_some() {
            return Err(DebError::Path(format!("{p:?} is listed twice")));
        }
        // every proper prefix is a directory
        let mut at = 0;
        while let Some(i) = p.get(at + 1..).and_then(|s| s.find('/')) {
            at += 1 + i;
            dirs.insert(format!(".{}", p.get(..at).unwrap_or_default()));
        }
    }
    for d in dirs {
        if nodes.contains_key(&d) {
            return Err(DebError::Path(format!(
                "{:?} is both an entry and a parent directory",
                d.get(1..).unwrap_or_default()
            )));
        }
        nodes.insert(d, Node::Dir);
    }
    nodes.insert(".".into(), Node::Dir);
    Ok(nodes)
}

fn octal(field: &mut [u8], v: u64) -> Result<(), DebError> {
    // NUL-terminated, zero-padded octal filling the field
    let digits = field.len() - 1;
    let s = format!("{v:0digits$o}");
    if s.len() > digits {
        return Err(DebError::Path(format!(
            "value {v} does not fit a {}-byte ustar field",
            field.len()
        )));
    }
    field[..digits].copy_from_slice(s.as_bytes());
    field[digits] = 0;
    Ok(())
}

/// One ustar header block for `name` (`./...`), split into `prefix` and `name` when longer than 100 bytes.
fn header(
    name: &str,
    kind: u8,
    mode: u32,
    size: u64,
    link: &str,
    mtime: u64,
) -> Result<[u8; 512], DebError> {
    let mut h = [0u8; 512];
    let (prefix, base) = if name.len() <= 100 {
        ("", name)
    } else {
        // the longest prefix of at most 155 bytes ending before a `/`, leaving a non-empty name of at most 100 bytes
        // (a directory's own trailing `/` is never the cut)
        let cut = name
            .char_indices()
            .filter(|(i, c)| {
                *c == '/' && *i <= 155 && *i + 1 < name.len() && name.len() - i - 1 <= 100
            })
            .map(|(i, _)| i)
            .next_back()
            .ok_or_else(|| {
                DebError::Path(format!("{name:?} cannot be stored in a ustar header"))
            })?;
        (&name[..cut], &name[cut + 1..])
    };
    if link.len() > 100 {
        return Err(DebError::Path(format!(
            "symlink target {link:?} is longer than 100 bytes"
        )));
    }
    h[..base.len()].copy_from_slice(base.as_bytes());
    octal(&mut h[100..108], u64::from(mode))?;
    octal(&mut h[108..116], 0)?;
    octal(&mut h[116..124], 0)?;
    octal(&mut h[124..136], size)?;
    octal(&mut h[136..148], mtime)?;
    h[148..156].copy_from_slice(b"        ");
    h[156] = kind;
    h[157..157 + link.len()].copy_from_slice(link.as_bytes());
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h[265..269].copy_from_slice(b"root");
    h[297..301].copy_from_slice(b"root");
    octal(&mut h[329..337], 0)?;
    octal(&mut h[337..345], 0)?;
    h[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    let sum: u64 = h.iter().map(|b| u64::from(*b)).sum();
    // six octal digits, NUL, space (the POSIX checksum field)
    let s = format!("{sum:06o}\0 ");
    h[148..156].copy_from_slice(s.as_bytes());
    Ok(h)
}

fn push_entry(out: &mut Vec<u8>, name: &str, node: &Node<'_>, mtime: u64) -> Result<(), DebError> {
    match node {
        Node::Dir => {
            // directories carry a trailing `/` in their name, as dpkg-deb writes them
            let n = if name == "." {
                "./".to_owned()
            } else {
                format!("{name}/")
            };
            out.extend_from_slice(&header(&n, b'5', DIR_MODE, 0, "", mtime)?);
        }
        Node::File(mode, bytes) => {
            out.extend_from_slice(&header(name, b'0', *mode, bytes.len() as u64, "", mtime)?);
            out.extend_from_slice(bytes);
            let pad = (512 - bytes.len() % 512) % 512;
            out.resize(out.len() + pad, 0);
        }
        Node::Symlink(target) => {
            out.extend_from_slice(&header(name, b'2', 0o777, 0, target, mtime)?);
        }
    }
    Ok(())
}

fn end_tar(out: &mut Vec<u8>) {
    out.resize(out.len() + 1024, 0);
}

fn ar_member(out: &mut Vec<u8>, name: &str, data: &[u8], mtime: u64) -> Result<(), DebError> {
    let h = format!(
        "{name:<16}{mtime:<12}{:<6}{:<6}{:<8}{:<10}`\n",
        0,
        0,
        "100644",
        data.len()
    );
    if h.len() != 60 {
        return Err(DebError::Path(format!(
            "ar member {name:?} header is not 60 bytes"
        )));
    }
    out.extend_from_slice(h.as_bytes());
    out.extend_from_slice(data);
    if data.len() % 2 == 1 {
        out.push(b'\n');
    }
    Ok(())
}

/// The `./control` text (SEAM-19 §3.16): the fields in a fixed order, `Installed-Size` in KiB rounded up.
pub fn control_text(c: &Control, entries: &[Entry]) -> String {
    let kib = installed_bytes(entries).div_ceil(1024);
    format!(
        "Package: {}\nVersion: {}\nArchitecture: {}\nMaintainer: {}\nInstalled-Size: {kib}\nSection: {}\n\
         Priority: {}\nDescription: {}\n",
        c.package, c.version, c.architecture, c.maintainer, c.section, c.priority, c.description
    )
}

/// Builds the `.deb` bytes (see the module doc). Refuses a spec that breaks the §3.16 dialect.
pub fn build(spec: &DebSpec) -> Result<Vec<u8>, DebError> {
    check_control(&spec.control)?;
    let nodes = tree(&spec.entries)?;
    let control = control_text(&spec.control, &spec.entries);
    let mut ctl = Vec::new();
    push_entry(&mut ctl, ".", &Node::Dir, spec.mtime)?;
    push_entry(
        &mut ctl,
        "./control",
        &Node::File(0o644, control.as_bytes()),
        spec.mtime,
    )?;
    end_tar(&mut ctl);
    let mut data = Vec::new();
    for (name, node) in &nodes {
        push_entry(&mut data, name, node, spec.mtime)?;
    }
    end_tar(&mut data);
    let mut out = b"!<arch>\n".to_vec();
    ar_member(&mut out, "debian-binary", b"2.0\n", spec.mtime)?;
    ar_member(&mut out, "control.tar", &ctl, spec.mtime)?;
    ar_member(&mut out, "data.tar", &data, spec.mtime)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One parsed tar entry: (name, type flag, mode, uid, gid, uname, size, link, data).
    type TarEntry = (String, u8, u32, u64, u64, String, u64, String, Vec<u8>);

    fn oct(f: &[u8]) -> u64 {
        let s: String = f
            .iter()
            .take_while(|b| **b != 0 && **b != b' ')
            .map(|b| *b as char)
            .collect();
        u64::from_str_radix(&s, 8).unwrap()
    }

    fn cstr(f: &[u8]) -> String {
        String::from_utf8(f.iter().take_while(|b| **b != 0).copied().collect()).unwrap()
    }

    /// An independent ustar reader for the tests: checks every checksum and the end marker.
    fn read_tar(t: &[u8]) -> Vec<TarEntry> {
        let mut out = Vec::new();
        let mut at = 0;
        loop {
            let h = &t[at..at + 512];
            if h.iter().all(|b| *b == 0) {
                assert!(
                    t[at + 512..at + 1024].iter().all(|b| *b == 0),
                    "two zero blocks end the archive"
                );
                assert_eq!(at + 1024, t.len(), "nothing after the end marker");
                return out;
            }
            let mut copy = h.to_vec();
            copy[148..156].copy_from_slice(b"        ");
            let sum: u64 = copy.iter().map(|b| u64::from(*b)).sum();
            assert_eq!(oct(&h[148..156]), sum, "checksum of {}", cstr(&h[..100]));
            assert_eq!(&h[257..263], b"ustar\0");
            let prefix = cstr(&h[345..500]);
            let base = cstr(&h[..100]);
            let name = if prefix.is_empty() {
                base
            } else {
                format!("{prefix}/{base}")
            };
            let size = oct(&h[124..136]);
            let body = t[at + 512..at + 512 + size as usize].to_vec();
            out.push((
                name,
                h[156],
                oct(&h[100..108]) as u32,
                oct(&h[108..116]),
                oct(&h[116..124]),
                cstr(&h[265..297]),
                size,
                cstr(&h[157..257]),
                body,
            ));
            at += 512 + (size as usize).div_ceil(512) * 512;
        }
    }

    /// An independent `ar` reader: (name, data) per member.
    fn read_ar(d: &[u8]) -> Vec<(String, Vec<u8>)> {
        assert_eq!(&d[..8], b"!<arch>\n");
        let mut at = 8;
        let mut out = Vec::new();
        while at < d.len() {
            let h = &d[at..at + 60];
            assert_eq!(&h[58..60], b"`\n");
            let name = String::from_utf8(h[..16].to_vec())
                .unwrap()
                .trim_end()
                .to_owned();
            let size: usize = String::from_utf8(h[48..58].to_vec())
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            out.push((name, d[at + 60..at + 60 + size].to_vec()));
            at += 60 + size + size % 2;
        }
        assert_eq!(at, d.len());
        out
    }

    fn control() -> Control {
        Control {
            package: "nv-stx-core".into(),
            version: "0.1.0".into(),
            architecture: "amd64".into(),
            maintainer: "nv-stx <nv-stx@invalid>".into(),
            section: "admin".into(),
            priority: "optional".into(),
            description: "nv-stx core-only package".into(),
        }
    }

    fn spec() -> DebSpec {
        DebSpec {
            control: control(),
            entries: vec![
                Entry::File {
                    path: "/usr/lib/nv-stx/core/bin/nv-stx-agent".into(),
                    mode: EXEC_MODE,
                    bytes: b"\x7fELF agent".to_vec(),
                },
                Entry::File {
                    path: "/usr/lib/systemd/system/nv-stx-agent.service".into(),
                    mode: FILE_MODE,
                    bytes: vec![b'u'; 1500],
                },
                Entry::Symlink {
                    path: "/usr/bin/nv-stxctl".into(),
                    target: "/usr/lib/nv-stx/core/bin/nv-stxctl".into(),
                },
                Entry::File {
                    path: "/usr/lib/nv-stx/core/bin/nv-stxctl".into(),
                    mode: EXEC_MODE,
                    bytes: b"\x7fELF ctl".to_vec(),
                },
            ],
            mtime: 1_793_000_000,
        }
    }

    #[test]
    fn the_package_has_three_uncompressed_members_and_only_a_control_file() {
        let deb = build(&spec()).unwrap();
        let members = read_ar(&deb);
        let names: Vec<&str> = members.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["debian-binary", "control.tar", "data.tar"]);
        assert_eq!(members[0].1, b"2.0\n");
        // no maintainer script, no md5sums, nothing but ./control (SEAM-19 §3.16)
        let ctl = read_tar(&members[1].1);
        let ctl_names: Vec<&str> = ctl.iter().map(|e| e.0.as_str()).collect();
        assert_eq!(ctl_names, ["./", "./control"]);
        let text = String::from_utf8(ctl[1].8.clone()).unwrap();
        assert_eq!(
            text,
            "Package: nv-stx-core\nVersion: 0.1.0\nArchitecture: amd64\nMaintainer: nv-stx <nv-stx@invalid>\n\
             Installed-Size: 2\nSection: admin\nPriority: optional\nDescription: nv-stx core-only package\n"
        );
    }

    #[test]
    fn data_entries_are_sorted_root_owned_with_parents_and_the_section_3_9_modes() {
        let deb = build(&spec()).unwrap();
        let data = read_tar(&read_ar(&deb)[2].1);
        let listing: Vec<(&str, u8, u32)> = data.iter().map(|e| (e.0.as_str(), e.1, e.2)).collect();
        assert_eq!(
            listing,
            [
                ("./", b'5', 0o755),
                ("./usr/", b'5', 0o755),
                ("./usr/bin/", b'5', 0o755),
                ("./usr/bin/nv-stxctl", b'2', 0o777),
                ("./usr/lib/", b'5', 0o755),
                ("./usr/lib/nv-stx/", b'5', 0o755),
                ("./usr/lib/nv-stx/core/", b'5', 0o755),
                ("./usr/lib/nv-stx/core/bin/", b'5', 0o755),
                ("./usr/lib/nv-stx/core/bin/nv-stx-agent", b'0', 0o555),
                ("./usr/lib/nv-stx/core/bin/nv-stxctl", b'0', 0o555),
                ("./usr/lib/systemd/", b'5', 0o755),
                ("./usr/lib/systemd/system/", b'5', 0o755),
                ("./usr/lib/systemd/system/nv-stx-agent.service", b'0', 0o444),
            ]
        );
        for e in &data {
            assert_eq!(
                (e.3, e.4, e.5.as_str()),
                (0, 0, "root"),
                "{} is root-owned",
                e.0
            );
        }
        assert_eq!(data[3].7, "/usr/lib/nv-stx/core/bin/nv-stxctl");
        assert_eq!(data[8].8, b"\x7fELF agent");
        assert_eq!(data[12].6, 1500);
    }

    #[test]
    fn the_bytes_are_deterministic_and_follow_the_inputs() {
        let a = build(&spec()).unwrap();
        assert_eq!(a, build(&spec()).unwrap(), "same spec, same bytes");
        let mut s = spec();
        s.entries.reverse();
        assert_eq!(
            a,
            build(&s).unwrap(),
            "entry order does not matter: the archive is sorted"
        );
        let mut s = spec();
        s.mtime += 1;
        assert_ne!(a, build(&s).unwrap(), "SOURCE_DATE_EPOCH is the mtime");
    }

    #[test]
    fn a_spec_outside_the_dialect_is_refused_and_the_clean_one_builds() {
        assert!(build(&spec()).is_ok(), "PRESERVE: the clean spec builds");
        let refuse = |f: &dyn Fn(&mut DebSpec)| {
            let mut s = spec();
            f(&mut s);
            build(&s).unwrap_err()
        };
        assert!(matches!(
            refuse(&|s| s.entries.push(Entry::File {
                path: "/usr/lib/debug/.build-id/ab/cd.debug".into(),
                mode: FILE_MODE,
                bytes: vec![]
            })),
            DebError::Excluded(_)
        ));
        assert!(matches!(
            refuse(&|s| s.entries.push(Entry::File {
                path: "/usr/lib/nv-stx/core/bin/nv-stx-agent".into(),
                mode: EXEC_MODE,
                bytes: vec![]
            })),
            DebError::Path(_)
        ));
        assert!(matches!(
            refuse(&|s| s.entries.push(Entry::File {
                path: "/usr/lib/nv-stx/core/bin".into(),
                mode: FILE_MODE,
                bytes: vec![]
            })),
            DebError::Path(_)
        ));
        assert!(matches!(
            refuse(&|s| s.entries.push(Entry::File {
                path: "usr/relative".into(),
                mode: FILE_MODE,
                bytes: vec![]
            })),
            DebError::Path(_)
        ));
        assert!(matches!(
            refuse(&|s| s.entries.push(Entry::File {
                path: "/usr/../etc/x".into(),
                mode: FILE_MODE,
                bytes: vec![]
            })),
            DebError::Path(_)
        ));
        assert!(matches!(
            refuse(&|s| s.entries.push(Entry::File {
                path: "/usr/x".into(),
                mode: 0o644,
                bytes: vec![]
            })),
            DebError::Mode(_)
        ));
        assert!(matches!(
            refuse(&|s| s.entries.push(Entry::File {
                path: "/usr/x".into(),
                mode: 0o4555,
                bytes: vec![]
            })),
            DebError::Mode(_)
        ));
        assert!(matches!(
            refuse(&|s| s.control.version = "v1".into()),
            DebError::Control(_)
        ));
        assert!(matches!(
            refuse(&|s| s.control.architecture = "aarch64".into()),
            DebError::Control(_)
        ));
        assert!(matches!(
            refuse(&|s| s.control.description = "two\nlines".into()),
            DebError::Control(_)
        ));
        assert!(matches!(
            refuse(&|s| s.control.package = "NV".into()),
            DebError::Control(_)
        ));
    }

    #[test]
    fn installed_bytes_and_size_follow_the_files_only() {
        let s = spec();
        assert_eq!(installed_bytes(&s.entries), 10 + 1500 + 8);
        assert_eq!(debian_arch("aarch64-unknown-linux-gnu"), Some("arm64"));
        assert_eq!(debian_arch("x86_64-unknown-linux-gnu"), Some("amd64"));
        assert_eq!(debian_arch("riscv64gc-unknown-linux-gnu"), None);
        assert_eq!(file_name(&s.control), "nv-stx-core_0.1.0_amd64.deb");
    }

    #[test]
    fn a_long_path_uses_the_ustar_prefix() {
        let long = format!(
            "/usr/lib/nv-stx/core/share/{}/{}",
            "d".repeat(90),
            "f".repeat(60)
        );
        let mut s = spec();
        s.entries.push(Entry::File {
            path: long.clone(),
            mode: FILE_MODE,
            bytes: b"x".to_vec(),
        });
        let data = read_tar(&read_ar(&build(&s).unwrap())[2].1);
        assert!(
            data.iter().any(|e| e.0 == format!(".{long}")),
            "the reader rebuilds the full name"
        );
    }
}
