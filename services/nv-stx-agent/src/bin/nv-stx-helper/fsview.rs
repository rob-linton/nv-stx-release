//! A read-only view of the filesystem beneath one root descriptor, for `nv-stx-helper prepare` (SEAM-19 §3.6
//! "`prepare` rules", INV-DEP-66).
//!
//! Every path is relative and resolved with `openat2` from the root descriptor under `RESOLVE_BENEATH`,
//! `RESOLVE_NO_SYMLINKS` and `RESOLVE_NO_MAGICLINKS`, and every check is made on the opened descriptor (`fstat`,
//! `fgetxattr`), never by resolving the path a second time. The same primitive and flags as the core updater's
//! journal reader (`nv-stx-journal`'s `updater.rs`). This module makes no write call of any kind: nothing here
//! creates, removes, chowns, chmods or writes a file.

use std::fs::File;
use std::io::Read;
use std::os::fd::OwnedFd;

use rustix::fs::{FileType, Mode, OFlags, ResolveFlags, Stat, fgetxattr, fstat, openat2};
use rustix::io::Errno;

/// The POSIX access ACL's extended attribute.
pub(crate) const ACL_ACCESS: &str = "system.posix_acl_access";

/// The POSIX default ACL's extended attribute (directories only).
pub(crate) const ACL_DEFAULT: &str = "system.posix_acl_default";

/// The resolution every open uses: beneath the root descriptor, no symlink in any component, no magic link.
fn resolve() -> ResolveFlags {
    // SEAM-19 INV-DEP-66: no path is ever resolved through a symlink, and none escapes the root descriptor
    ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS
}

/// What `fstat` says about a descriptor, in the form the checks use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Meta {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    /// `st_mode & 0o7777`.
    pub(crate) perm: u32,
    pub(crate) kind: Kind,
    pub(crate) size: u64,
}

/// The file type, as far as the checks care.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Directory,
    Regular,
    Other,
}

impl Meta {
    fn from_stat(st: &Stat) -> Self {
        let kind = match FileType::from_raw_mode(st.st_mode) {
            FileType::Directory => Kind::Directory,
            FileType::RegularFile => Kind::Regular,
            _ => Kind::Other,
        };
        Self {
            uid: st.st_uid,
            gid: st.st_gid,
            perm: st.st_mode & 0o7777,
            kind,
            size: u64::try_from(st.st_size).unwrap_or(0),
        }
    }

    /// Group-writable.
    pub(crate) const fn group_writable(self) -> bool {
        self.perm & 0o020 != 0
    }

    /// Writable by others.
    pub(crate) const fn other_writable(self) -> bool {
        self.perm & 0o002 != 0
    }
}

/// `fstat` on an open descriptor.
pub(crate) fn meta(fd: &OwnedFd) -> Result<Meta, Errno> {
    fstat(fd).map(|st| Meta::from_stat(&st))
}

/// Opens a directory beneath `root`: `O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC`, never `O_PATH` (`fgetxattr` needs
/// a real descriptor). A symlink in a non-final component is `ELOOP`; a regular file, FIFO, device **or symlink** as
/// the final component is `ENOTDIR` (measured on the builder's kernel: `O_DIRECTORY` with `O_NOFOLLOW` reports a
/// trailing symlink as `ENOTDIR`, not `ELOOP`), before any open side effect, so [`is_symlink`] tells the two apart; an
/// absolute path or a `..` escape is `EXDEV`.
pub(crate) fn open_dir(root: &OwnedFd, rel: &str) -> Result<OwnedFd, Errno> {
    openat2(
        root,
        rel,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        resolve(),
    )
}

/// Whether the final component of `rel` is itself a symlink: an `O_PATH|O_NOFOLLOW` descriptor of the link (which
/// `openat2` returns under `RESOLVE_NO_SYMLINKS` for exactly this case), then `fstat`. It opens nothing the link
/// points to.
pub(crate) fn is_symlink(root: &OwnedFd, rel: &str) -> Result<bool, Errno> {
    let fd = openat2(
        root,
        rel,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        resolve(),
    )?;
    let st = fstat(&fd)?;
    Ok(FileType::from_raw_mode(st.st_mode) == FileType::Symlink)
}

/// Opens a file to read beneath `root`: `O_RDONLY|O_NOFOLLOW|O_CLOEXEC`, plus `O_NONBLOCK` so that a FIFO found where
/// a file should be cannot block the open (it is then refused by its type).
pub(crate) fn open_file(root: &OwnedFd, rel: &str) -> Result<OwnedFd, Errno> {
    openat2(
        root,
        rel,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
        resolve(),
    )
}

/// Whether the descriptor carries a POSIX access or default ACL. `ENODATA` and `EOPNOTSUPP` mean none.
pub(crate) fn has_acl(fd: &OwnedFd) -> Result<bool, Errno> {
    for name in [ACL_ACCESS, ACL_DEFAULT] {
        // a zero-length buffer asks only for the size: any success means the attribute exists
        let mut empty: [u8; 0] = [];
        match fgetxattr(fd, name, &mut empty[..]) {
            Ok(_) => return Ok(true),
            Err(Errno::NODATA | Errno::OPNOTSUPP) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(false)
}

/// Reads an open file, at most `limit` bytes plus one, so an oversize file is seen without reading all of it.
pub(crate) fn read_bounded(fd: OwnedFd, limit: u64) -> Result<Vec<u8>, Errno> {
    let file = File::from(fd);
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| e.raw_os_error().map_or(Errno::IO, Errno::from_raw_os_error))?;
    Ok(bytes)
}

/// The relative prefixes of `rel`, shortest first: `a/b/c` gives `a`, `a/b`, `a/b/c`.
pub(crate) fn prefixes(rel: &str) -> impl Iterator<Item = &str> {
    rel.match_indices('/')
        .map(move |(i, _)| rel.get(..i).unwrap_or(rel))
        .chain(std::iter::once(rel))
}
