//! (S4.23 T2 P3; the XO's q134: no operator step; MINOR-LOG 2026-11-21 "the product install path ships no worker-unit
//! plumbing") storage's base-system files: the role unit and the worker-unit plumbing that beds installed by hand,
//! which InstallRelease of a storage data-service release now installs (SEAM-19 §3.5, OD-DEP-06).
//!
//! The release carries each file under [`RELEASE_ROLE_FILES`] (`cargo xtask package-service --role storage` packs them
//! from `packaging/storage/`). The authority is [`STORAGE_ROLE_FILES`], compiled into the helper from the same
//! `packaging/` files: a release file is only evidence that the release was built for these exact bytes. The helper
//! writes its own compiled bytes, never the release's, and only to the row's fixed destination beneath its root:
//!
//! 1. manifest half ([`listed`], before anything is written): a storage release (kind `data-service`, `units[]`
//!    exactly `nv-stx-storage.service`) that lists anything under the prefix must list every row, each at the row's
//!    mode, size and SHA-256, and nothing else there. A storage release listing nothing there installs as before (an
//!    older release still installs and writes no destination); every other release is not read here at all;
//! 2. staged half (`install.rs`): nothing under the prefix in the staged tree that the manifest does not list;
//! 3. installed half ([`check_installed`], after the release tree is verified): each installed copy is a root-owned
//!    regular file no one else can write whose bytes are the row's, and the installed prefix holds nothing else;
//! 4. then [`write_destinations`]: for each row, a temporary file beside the destination (`O_CREAT|O_EXCL|O_NOFOLLOW`
//!    0600), the compiled bytes, `fsync`, `fchown` root, `fchmod` to the row's mode, `renameat` over the destination,
//!    then the directory `fsync`ed. Missing parent directories are created root 0755 (`install::ensure_dir`), and every
//!    component, existing or created, must be a root-owned directory no one else can write, reached with no symlink.
//!
//! The caller (`unit_control.rs`) then runs one `systemctl daemon-reload`. Nothing here enables or starts a unit, and
//! no unit's bytes are changed: each destination is exactly its `packaging/` file.

use std::io::Write;
use std::os::fd::OwnedFd;

use nv_stx_package::digest::hex;
use nv_stx_package::manifest::{ArtifactKind, FileEntry, FileMode};
use nv_stx_package::pinned::PinnedManifest;
use rustix::fs::{
    AtFlags, Dir, FileType, Mode, OFlags, fchmod, fstat, fsync, openat, renameat, unlinkat,
};
use rustix::io::Errno;

use crate::fsview;
use crate::install::{self, Owners};
use crate::queue::{Refusal, errno};

/// Where a storage release carries its [`STORAGE_ROLE_FILES`]: `role-files/<name>` (xtask's `ROLE_FILES_DIR`).
pub(crate) const RELEASE_ROLE_FILES: &str = "role-files";

/// The role unit whose releases carry [`STORAGE_ROLE_FILES`].
pub(crate) const STORAGE_UNIT: &str = "nv-stx-storage.service";

/// One compiled base-system file of a role release: where the release carries it, the authority bytes, where the helper
/// writes them and with which mode.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct RoleFile {
    /// The path in the release: [`RELEASE_ROLE_FILES`]`/<name>`. SEAM-19 §3.14's path rule admits no `@`, so a
    /// template unit's `@` is `+` here.
    pub(crate) release: &'static str,
    /// The file, byte for byte its `packaging/` file: what the release must carry and what the helper writes.
    pub(crate) bytes: &'static [u8],
    /// The absolute destination.
    pub(crate) dest: &'static str,
    /// The mode the release lists.
    pub(crate) release_mode: FileMode,
    /// The destination's mode (root-owned).
    pub(crate) mode: u32,
}

/// storage's role unit and worker-unit plumbing (SEAM-19 §3.5 OD-DEP-06): units and the polkit rule root 0444, the
/// slots' userdb generator root 0755. A closed list: a release file under [`RELEASE_ROLE_FILES`] that is not a row is
/// refused, and a release that lists any row lists them all.
pub(crate) const STORAGE_ROLE_FILES: [RoleFile; 7] = [
    RoleFile {
        release: "role-files/nv-stx-storage.service",
        bytes: include_bytes!("../../../../../packaging/storage/systemd/nv-stx-storage.service"),
        dest: "/usr/local/lib/systemd/system/nv-stx-storage.service",
        release_mode: FileMode::ReadOnly,
        mode: 0o444,
    },
    RoleFile {
        release: "role-files/nv-stx-worker-slots.service",
        bytes: include_bytes!(
            "../../../../../packaging/storage/systemd/nv-stx-worker-slots.service"
        ),
        dest: "/usr/local/lib/systemd/system/nv-stx-worker-slots.service",
        release_mode: FileMode::ReadOnly,
        mode: 0o444,
    },
    RoleFile {
        release: "role-files/nv-stx-worker-ctl-storage.socket",
        bytes: include_bytes!(
            "../../../../../packaging/storage/systemd/nv-stx-worker-ctl-storage.socket"
        ),
        dest: "/usr/local/lib/systemd/system/nv-stx-worker-ctl-storage.socket",
        release_mode: FileMode::ReadOnly,
        mode: 0o444,
    },
    RoleFile {
        release: "role-files/nv-stx-worker-ctl-storage+.service",
        bytes: include_bytes!(
            "../../../../../packaging/storage/systemd/nv-stx-worker-ctl-storage@.service"
        ),
        dest: "/usr/local/lib/systemd/system/nv-stx-worker-ctl-storage@.service",
        release_mode: FileMode::ReadOnly,
        mode: 0o444,
    },
    RoleFile {
        release: "role-files/nvstx-worker+.service",
        bytes: include_bytes!("../../../../../packaging/storage/systemd/nvstx-worker@.service"),
        dest: "/usr/local/lib/systemd/system/nvstx-worker@.service",
        release_mode: FileMode::ReadOnly,
        mode: 0o444,
    },
    RoleFile {
        release: "role-files/50-nv-stx-worker.rules",
        bytes: include_bytes!(
            "../../../../../packaging/storage/polkit-1/rules.d/50-nv-stx-worker.rules"
        ),
        dest: "/usr/share/polkit-1/rules.d/50-nv-stx-worker.rules",
        release_mode: FileMode::ReadOnly,
        mode: 0o444,
    },
    RoleFile {
        release: "role-files/nv-stx-worker-slots-userdb",
        bytes: include_bytes!(
            "../../../../../packaging/storage/libexec/nv-stx-worker-slots-userdb"
        ),
        dest: "/usr/lib/nv-stx/storage/libexec/nv-stx-worker-slots-userdb",
        release_mode: FileMode::Executable,
        mode: 0o755,
    },
];

/// The largest row file the installed half reads (each is a few KiB).
const MAX_ROLE_FILE_BYTES: u64 = 64 << 10;

/// `path` is the prefix itself or below it.
pub(crate) fn under_prefix(path: &str) -> bool {
    path == RELEASE_ROLE_FILES
        || path
            .strip_prefix(RELEASE_ROLE_FILES)
            .is_some_and(|r| r.starts_with('/'))
}

/// The row whose release path is `path`.
fn row(path: &str) -> Option<&'static RoleFile> {
    STORAGE_ROLE_FILES.iter().find(|r| r.release == path)
}

/// The row named `name` directly below the prefix.
fn row_named(name: &str) -> Option<&'static RoleFile> {
    STORAGE_ROLE_FILES
        .iter()
        .find(|r| r.release.strip_prefix("role-files/") == Some(name))
}

/// Whether `m` is a storage release: kind `data-service` naming exactly [`STORAGE_UNIT`] in `units[]`. Every other
/// release is never read for role files and never writes a destination.
pub(crate) fn storage_release(m: &PinnedManifest) -> bool {
    m.kind() == ArtifactKind::DataService
        && matches!(m.manifest().units.as_slice(), [u] if u.unit == STORAGE_UNIT)
}

/// The manifest half (module doc, step 1), checked before anything is written: `Ok(true)` when `m` is a storage release
/// listing exactly [`STORAGE_ROLE_FILES`] under the prefix, each at its row's mode, size and SHA-256; `Ok(false)` when
/// it is not a storage release, or lists nothing under the prefix; otherwise a refusal.
pub(crate) fn listed(m: &PinnedManifest) -> Result<bool, Refusal> {
    if !storage_release(m) {
        return Ok(false);
    }
    let entries: Vec<&FileEntry> = m.files().iter().filter(|f| under_prefix(&f.path)).collect();
    if entries.is_empty() {
        return Ok(false);
    }
    for f in &entries {
        // SEAM-19 OD-DEP-06: a release file under the prefix is a compiled row, or the whole release is refused
        let Some(r) = row(&f.path) else {
            return Err(Refusal::refused(format!(
                "{} is under {RELEASE_ROLE_FILES}/ but is not one of storage's compiled role files",
                f.path
            )));
        };
        // SEAM-19 OD-DEP-06: the listed file is exactly the helper's compiled bytes at the row's mode
        if f.mode != r.release_mode
            || u64::try_from(r.bytes.len()).ok() != Some(f.size)
            || f.sha256 != hex(&nv_stx_package::sha256(r.bytes))
        {
            return Err(Refusal::refused(format!(
                "{} is not storage's compiled role file (its mode, size or SHA-256 differs)",
                f.path
            )));
        }
    }
    // SEAM-19 OD-DEP-06: a release that brings any role file brings every one, so no destination is left stale
    if let Some(missing) = STORAGE_ROLE_FILES
        .iter()
        .find(|r| !entries.iter().any(|f| f.path == r.release))
    {
        return Err(Refusal::refused(format!(
            "the release lists role files but not {}",
            missing.release
        )));
    }
    Ok(true)
}

/// The names directly below the directory `dir`, without `.` and `..`.
fn names(dir: &OwnedFd, what: &str) -> Result<Vec<String>, Refusal> {
    let mut out = Vec::new();
    for e in Dir::read_from(dir).map_err(|e| errno(what, e))? {
        let e = e.map_err(|e| errno(what, e))?;
        let n = e.file_name();
        if n == c"." || n == c".." {
            continue;
        }
        let n = n
            .to_str()
            .map_err(|_| Refusal::refused(format!("{what} holds a name that is not UTF-8")))?;
        out.push(n.to_owned());
    }
    Ok(out)
}

/// Every name directly below the prefix directory `dir` (shown as `what`) is a row: nothing unlisted sits there.
pub(crate) fn only_rows(dir: &OwnedFd, what: &str) -> Result<(), Refusal> {
    for n in names(dir, what)? {
        // SEAM-19 OD-DEP-06: no file but a compiled row sits under the prefix
        if row_named(&n).is_none() {
            return Err(Refusal::refused(format!(
                "{what}/{n} is not one of storage's compiled role files"
            )));
        }
    }
    Ok(())
}

/// The installed half (module doc, step 3): the release tree `tree` (shown as `shown`) holds each row's file, a regular
/// file owned by `root_uid` that no one else can write, whose bytes are the row's, and nothing else under the prefix.
pub(crate) fn check_installed(tree: &OwnedFd, shown: &str, root_uid: u32) -> Result<(), Refusal> {
    let what = format!("{shown}/{RELEASE_ROLE_FILES}");
    let dir = fsview::open_dir(tree, RELEASE_ROLE_FILES).map_err(|e| errno(&what, e))?;
    only_rows(&dir, &what)?;
    for r in &STORAGE_ROLE_FILES {
        let at = format!("{shown}/{}", r.release);
        let fd = fsview::open_file(tree, r.release).map_err(|e| errno(&at, e))?;
        let st = fstat(&fd).map_err(|e| errno(&at, e))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
            || st.st_uid != root_uid
            || st.st_mode & 0o022 != 0
        {
            return Err(Refusal::refused(format!(
                "{at} is not a regular file owned by uid {root_uid} that only its owner can write"
            )));
        }
        let bytes = fsview::read_bounded(fd, MAX_ROLE_FILE_BYTES).map_err(|e| errno(&at, e))?;
        // SEAM-19 OD-DEP-06: the installed copy is the compiled bytes, or nothing is written
        if bytes != r.bytes {
            return Err(Refusal::refused(format!(
                "{at} is not storage's compiled role file"
            )));
        }
    }
    Ok(())
}

/// The directory of `dest`'s parent beneath `root`, each missing component created root 0755 and every component a
/// root-owned directory no one else can write, reached with no symlink (`install::ensure_dir`).
fn parent_dir(root: &OwnedFd, o: &Owners, parent: &str) -> Result<OwnedFd, Refusal> {
    let mut cur: Option<OwnedFd> = None;
    for c in parent.split('/').filter(|c| !c.is_empty()) {
        let next = install::ensure_dir(cur.as_ref().unwrap_or(root), c, o)?;
        cur = Some(next);
    }
    cur.ok_or_else(|| Refusal::refused(format!("{parent} is not a directory below the root")))
}

/// Writes `r`'s compiled bytes to its destination beneath `root` (module doc, step 4).
fn write_one(root: &OwnedFd, o: &Owners, r: &RoleFile) -> Result<(), Refusal> {
    let (parent, name) = r
        .dest
        .rsplit_once('/')
        .ok_or_else(|| Refusal::refused(format!("{} has no parent directory", r.dest)))?;
    let dir = parent_dir(root, o, parent)?;
    let tmp = format!(".{name}.nv-stx-tmp");
    match unlinkat(&dir, tmp.as_str(), AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => {}
        Err(e) => return Err(errno(&format!("{parent}/{tmp}"), e)),
    }
    let fd = openat(
        &dir,
        tmp.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| errno(r.dest, e))?;
    let mut f = std::fs::File::from(fd);
    f.write_all(r.bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| Refusal::transient(format!("{}: {}", r.dest, e.kind())))?;
    install::chown_root(&f, o, r.dest)?;
    fchmod(&f, Mode::from_raw_mode(r.mode)).map_err(|e| errno(r.dest, e))?;
    renameat(&dir, tmp.as_str(), &dir, name).map_err(|e| errno(r.dest, e))?;
    fsync(&dir).map_err(|e| errno(parent, e))
}

/// Writes every [`STORAGE_ROLE_FILES`] row's compiled bytes to its destination beneath `root`, in row order (module doc,
/// step 4). Called only after every check passed; the caller then runs one `systemctl daemon-reload`.
pub(crate) fn write_destinations(root: &OwnedFd, o: &Owners) -> Result<(), Refusal> {
    for r in &STORAGE_ROLE_FILES {
        // SEAM-19 OD-DEP-06: the helper's compiled bytes, never the release's, at the row's fixed destination and mode
        write_one(root, o, r)?;
    }
    Ok(())
}
