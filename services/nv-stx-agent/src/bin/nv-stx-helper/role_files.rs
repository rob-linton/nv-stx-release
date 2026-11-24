//! (S4.23 T2 P3; the XO's q134: no operator step; MINOR-LOG 2026-11-21 "the product install path ships no worker-unit
//! plumbing") storage's base-system files: the role unit and the worker-unit plumbing that beds installed by hand,
//! which InstallRelease of a storage data-service release now installs (SEAM-19 §3.5, OD-DEP-06). (S5.8) The lb's
//! twins likewise: its role unit and worker-unit plumbing ([`LB_ROLE_FILES`], `packaging/lb/` plus the one generator
//! source in `packaging/storage/libexec/`), which InstallRelease of an lb data-service release installs.
//!
//! The release carries each file under [`RELEASE_ROLE_FILES`] (`cargo xtask package-service --role storage|lb` packs
//! them from `packaging/`). The authority is the role's [`RoleSet`] in [`ROLE_SETS`], compiled into the helper from the
//! same `packaging/` files: a release file is only evidence that the release was built for these exact bytes. The
//! helper writes its own compiled bytes, never the release's, and only to the row's fixed destination beneath its root:
//!
//! 1. manifest half ([`listed`], before anything is written): a role release (kind `data-service`, `units[]` exactly
//!    one [`RoleSet::unit`]) that lists anything under the prefix must list every row of its role's set, each at the
//!    row's mode, size and SHA-256, and nothing else there. A role release listing nothing there installs as before
//!    (an older release still installs and writes no destination); every other release is not read here at all;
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
//!
//! (TPR first install) The TiKV and PD third-party-runtime releases likewise get their one member unit laid: each
//! release already carries it as `units/<unit>` (its `units[]` entry, `cargo xtask package-runtime`), so their sets'
//! prefix is `units` ([`RoleSet::prefix`]) and their one row is the shipped `packaging/meta/systemd/` unit. The unit
//! is enabled only after its role's generation is activated (`unit_control.rs`, [`Call::EnableRole`]), never here.
//!
//! [`Call::EnableRole`]: crate::unit_control::Call::EnableRole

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

/// Where a role release carries its role's files: `role-files/<name>` (xtask's `ROLE_FILES_DIR`).
pub(crate) const RELEASE_ROLE_FILES: &str = "role-files";

/// The role unit whose releases carry [`STORAGE_ROLE_FILES`].
pub(crate) const STORAGE_UNIT: &str = "nv-stx-storage.service";

/// (S5.8) The role unit whose releases carry [`LB_ROLE_FILES`].
pub(crate) const LB_UNIT: &str = "nv-stx-lb.service";

/// The directory below which a TiKV or PD release carries its member unit (xtask's `runtime_nvx::UNIT_DIR`).
const TPR_UNIT_DIR: &str = "units";

/// One role's closed list of base-system files: the release whose `units[]` is exactly `unit` carries `files`, and no
/// other release carries any of them.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct RoleSet {
    /// The role's name in refusals and the install detail.
    pub(crate) role: &'static str,
    /// The role unit the release's `units[]` names, alone.
    pub(crate) unit: &'static str,
    /// The artifact kind of the role's releases: `data-service` for storage and the lb, `third-party-runtime` for TiKV
    /// and PD.
    pub(crate) kind: ArtifactKind,
    /// The release directory holding the rows ([`RELEASE_ROLE_FILES`], or `units` for TiKV and PD).
    pub(crate) prefix: &'static str,
    /// The role's rows, in write order.
    pub(crate) files: &'static [RoleFile],
}

/// Every role whose release installs base-system files (SEAM-19 §3.5 OD-DEP-06): storage and the lb, and (TPR first
/// install) the TiKV and PD members. The units differ, so a release resolves to one set at most; any other role has
/// none.
pub(crate) const ROLE_SETS: [RoleSet; 4] = [
    RoleSet {
        role: "storage",
        unit: STORAGE_UNIT,
        kind: ArtifactKind::DataService,
        prefix: RELEASE_ROLE_FILES,
        files: &STORAGE_ROLE_FILES,
    },
    RoleSet {
        role: "lb",
        unit: LB_UNIT,
        kind: ArtifactKind::DataService,
        prefix: RELEASE_ROLE_FILES,
        files: &LB_ROLE_FILES,
    },
    RoleSet {
        role: "metadata-tikv",
        unit: "nv-stx-tikv.service",
        kind: ArtifactKind::ThirdPartyRuntime,
        prefix: TPR_UNIT_DIR,
        files: &TIKV_ROLE_FILES,
    },
    RoleSet {
        role: "metadata-pd",
        unit: "nv-stx-pd.service",
        kind: ArtifactKind::ThirdPartyRuntime,
        prefix: TPR_UNIT_DIR,
        files: &PD_ROLE_FILES,
    },
];

/// (TPR first install) The TiKV member's unit, root 0444 beside the other role units.
pub(crate) const TIKV_ROLE_FILES: [RoleFile; 1] = [RoleFile {
    release: "units/nv-stx-tikv.service",
    bytes: include_bytes!("../../../../../packaging/meta/systemd/nv-stx-tikv.service"),
    dest: "/usr/local/lib/systemd/system/nv-stx-tikv.service",
    release_mode: FileMode::ReadOnly,
    mode: 0o444,
}];

/// (TPR first install) The PD member's unit, likewise.
pub(crate) const PD_ROLE_FILES: [RoleFile; 1] = [RoleFile {
    release: "units/nv-stx-pd.service",
    bytes: include_bytes!("../../../../../packaging/meta/systemd/nv-stx-pd.service"),
    dest: "/usr/local/lib/systemd/system/nv-stx-pd.service",
    release_mode: FileMode::ReadOnly,
    mode: 0o444,
}];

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

/// (S5.8; the XO's G1: no product path installed `nv-stx-lb.service`) the lb's role unit and worker-unit plumbing
/// (SEAM-19 §3.5 OD-DEP-06; `packaging/README.md` `lb/`): units, the nested slice and the polkit rule root 0444, the lb
/// slots' copy of the one userdb generator source root 0755 below the lb's own libexec. Storage's seven rows' lb twins,
/// plus the slice, which for storage the core package ships (`packaging/core/systemd/nvstx-data-workers.slice`) and for
/// the lb only its release. A closed list, as [`STORAGE_ROLE_FILES`].
pub(crate) const LB_ROLE_FILES: [RoleFile; 8] = [
    RoleFile {
        release: "role-files/nv-stx-lb.service",
        bytes: include_bytes!("../../../../../packaging/lb/systemd/nv-stx-lb.service"),
        dest: "/usr/local/lib/systemd/system/nv-stx-lb.service",
        release_mode: FileMode::ReadOnly,
        mode: 0o444,
    },
    RoleFile {
        release: "role-files/nv-stx-lbworker-slots.service",
        bytes: include_bytes!("../../../../../packaging/lb/systemd/nv-stx-lbworker-slots.service"),
        dest: "/usr/local/lib/systemd/system/nv-stx-lbworker-slots.service",
        release_mode: FileMode::ReadOnly,
        mode: 0o444,
    },
    RoleFile {
        release: "role-files/nv-stx-worker-ctl-lb.socket",
        bytes: include_bytes!("../../../../../packaging/lb/systemd/nv-stx-worker-ctl-lb.socket"),
        dest: "/usr/local/lib/systemd/system/nv-stx-worker-ctl-lb.socket",
        release_mode: FileMode::ReadOnly,
        mode: 0o444,
    },
    RoleFile {
        release: "role-files/nv-stx-worker-ctl-lb+.service",
        bytes: include_bytes!("../../../../../packaging/lb/systemd/nv-stx-worker-ctl-lb@.service"),
        dest: "/usr/local/lib/systemd/system/nv-stx-worker-ctl-lb@.service",
        release_mode: FileMode::ReadOnly,
        mode: 0o444,
    },
    RoleFile {
        release: "role-files/nvstx-lbworker+.service",
        bytes: include_bytes!("../../../../../packaging/lb/systemd/nvstx-lbworker@.service"),
        dest: "/usr/local/lib/systemd/system/nvstx-lbworker@.service",
        release_mode: FileMode::ReadOnly,
        mode: 0o444,
    },
    RoleFile {
        release: "role-files/nvstx-data-workers-lb.slice",
        bytes: include_bytes!("../../../../../packaging/lb/systemd/nvstx-data-workers-lb.slice"),
        dest: "/usr/local/lib/systemd/system/nvstx-data-workers-lb.slice",
        release_mode: FileMode::ReadOnly,
        mode: 0o444,
    },
    RoleFile {
        release: "role-files/51-nv-stx-lbworker.rules",
        bytes: include_bytes!(
            "../../../../../packaging/lb/polkit-1/rules.d/51-nv-stx-lbworker.rules"
        ),
        dest: "/usr/share/polkit-1/rules.d/51-nv-stx-lbworker.rules",
        release_mode: FileMode::ReadOnly,
        mode: 0o444,
    },
    RoleFile {
        release: "role-files/nv-stx-worker-slots-userdb",
        bytes: include_bytes!(
            "../../../../../packaging/storage/libexec/nv-stx-worker-slots-userdb"
        ),
        dest: "/usr/lib/nv-stx/lb/libexec/nv-stx-worker-slots-userdb",
        release_mode: FileMode::Executable,
        mode: 0o755,
    },
];

/// The largest row file the installed half reads (each is a few KiB).
const MAX_ROLE_FILE_BYTES: u64 = 64 << 10;

/// `path` is `set`'s prefix itself or below it.
fn under_prefix(set: &RoleSet, path: &str) -> bool {
    path == set.prefix
        || path
            .strip_prefix(set.prefix)
            .is_some_and(|r| r.starts_with('/'))
}

/// The row of `set` whose release path is `path`.
fn row(set: &RoleSet, path: &str) -> Option<&'static RoleFile> {
    set.files.iter().find(|r| r.release == path)
}

/// The row of `set` named `name` directly below the prefix.
fn row_named(set: &RoleSet, name: &str) -> Option<&'static RoleFile> {
    set.files.iter().find(|r| {
        r.release
            .strip_prefix(set.prefix)
            .and_then(|n| n.strip_prefix('/'))
            == Some(name)
    })
}

/// The role set of `m`: the set's kind (`data-service` for storage and the lb, `third-party-runtime` for TiKV and PD)
/// naming exactly that set's [`RoleSet::unit`] in `units[]`. Every other release is never read for role files and never
/// writes a destination.
pub(crate) fn role_set(m: &PinnedManifest) -> Option<&'static RoleSet> {
    let [u] = m.manifest().units.as_slice() else {
        return None;
    };
    ROLE_SETS
        .iter()
        .find(|s| m.kind() == s.kind && u.unit == s.unit)
}

/// The manifest half (module doc, step 1), checked before anything is written: `Ok(Some(set))` when `m` is a role
/// release listing exactly its set's rows under the prefix, each at its row's mode, size and SHA-256; `Ok(None)` when it
/// is no role release, or lists nothing under the prefix; otherwise a refusal.
pub(crate) fn listed(m: &PinnedManifest) -> Result<Option<&'static RoleSet>, Refusal> {
    let Some(set) = role_set(m) else {
        return Ok(None);
    };
    let entries: Vec<&FileEntry> = m
        .files()
        .iter()
        .filter(|f| under_prefix(set, &f.path))
        .collect();
    if entries.is_empty() {
        return Ok(None);
    }
    let role = set.role;
    for f in &entries {
        // SEAM-19 OD-DEP-06: a release file under the prefix is a compiled row of its own role, or the whole release is
        // refused (another role's row included)
        let Some(r) = row(set, &f.path) else {
            return Err(Refusal::refused(format!(
                "{} is under {}/ but is not one of {role}'s compiled role files",
                f.path, set.prefix
            )));
        };
        // SEAM-19 OD-DEP-06: the listed file is exactly the helper's compiled bytes at the row's mode
        if f.mode != r.release_mode
            || u64::try_from(r.bytes.len()).ok() != Some(f.size)
            || f.sha256 != hex(&nv_stx_package::sha256(r.bytes))
        {
            return Err(Refusal::refused(format!(
                "{} is not {role}'s compiled role file (its mode, size or SHA-256 differs)",
                f.path
            )));
        }
    }
    // SEAM-19 OD-DEP-06: a release that brings any role file brings every one, so no destination is left stale
    if let Some(missing) = set
        .files
        .iter()
        .find(|r| !entries.iter().any(|f| f.path == r.release))
    {
        return Err(Refusal::refused(format!(
            "the release lists role files but not {}",
            missing.release
        )));
    }
    Ok(Some(set))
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

/// Every name directly below the prefix directory `dir` (shown as `what`) is a row of `set`: nothing unlisted sits
/// there.
pub(crate) fn only_rows(set: &RoleSet, dir: &OwnedFd, what: &str) -> Result<(), Refusal> {
    for n in names(dir, what)? {
        // SEAM-19 OD-DEP-06: no file but a compiled row of the release's role sits under the prefix
        if row_named(set, &n).is_none() {
            return Err(Refusal::refused(format!(
                "{what}/{n} is not one of {}'s compiled role files",
                set.role
            )));
        }
    }
    Ok(())
}

/// The installed half (module doc, step 3): the release tree `tree` (shown as `shown`) holds each row of `set`, a
/// regular file owned by `root_uid` that no one else can write, whose bytes are the row's, and nothing else under the
/// prefix.
pub(crate) fn check_installed(
    set: &RoleSet,
    tree: &OwnedFd,
    shown: &str,
    root_uid: u32,
) -> Result<(), Refusal> {
    let what = format!("{shown}/{}", set.prefix);
    let dir = fsview::open_dir(tree, set.prefix).map_err(|e| errno(&what, e))?;
    only_rows(set, &dir, &what)?;
    for r in set.files {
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
                "{at} is not {}'s compiled role file",
                set.role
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

/// Writes every row of `set` (its compiled bytes) to its destination beneath `root`, in row order (module doc, step 4).
/// Called only after every check passed; the caller then runs one `systemctl daemon-reload`.
pub(crate) fn write_destinations(set: &RoleSet, root: &OwnedFd, o: &Owners) -> Result<(), Refusal> {
    for r in set.files {
        // SEAM-19 OD-DEP-06: the helper's compiled bytes, never the release's, at the row's fixed destination and mode
        write_one(root, o, r)?;
    }
    Ok(())
}
