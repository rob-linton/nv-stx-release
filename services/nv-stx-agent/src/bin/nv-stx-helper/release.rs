//! The admitted release of a hosted provider (interim, S1.18 slice 2a, R-D of the SEAM-19 and SEAM-16 owners): the one
//! implementation, shared by `nv-stx-helper`'s `UnitControl` and the agent's provider supervisors (`mgmt::providers`,
//! which includes this file by path, as it does `accounts.rs`): CP-023 and, keyed by its own
//! `("cp-020", "nv-stx-cp-020-rack-telemetry")`, CP-020's management session (WP-D3-21 slice 3), and keyed by
//! `("cp-006", "nv-stx-cp-006-telemetry-export")`, CP-006's `nvpv/1` session (S4.22 S2a).
//!
//! The admitted release digest `<d>` is the final component of the target of `installations/<instance>/active` (for a
//! role unit of the helper's `UnitControl`, `roles/<role>/active`, SEAM-19 §3.9: [`admitted_role_release`]). The
//! rule is `nv_stx_config::bootstrap::INTERIM_CP023_ACTIVE`'s:
//! - the link is a root-owned symlink in a root-owned `installations/<instance>/`, and its target is exactly
//!   `../../releases/<d>` or `<root>/var/lib/nv-stx/releases/<d>`; any other text (another directory, `..` anywhere
//!   else, a trailing `/`) is refused;
//! - `<d>` is exactly 64 lowercase hex digits (never the `sha256:` text form, so one digest names one directory),
//!   parsed by `nv_stx_types`' `ArtifactDigest` parser, never all zero;
//! - every directory from the root down to `releases/<d>/bin/` is opened beneath its parent's descriptor with
//!   `O_NOFOLLOW` (so a symlink anywhere, including one inside `releases/`, is refused) and must be owned by the
//!   expected uid (0 on a card) and not group- or other-writable;
//! - the entrypoint `releases/<d>/bin/<entrypoint>` is opened `O_PATH|O_NOFOLLOW` (never blocking on a FIFO) and must
//!   be a regular file with the same owner and write rule.
//!
//! The executable's bytes are never hashed for admission. Trusted because only §3.6 `InstallRelease` writes
//! `releases/<digest>/`, after the SEAM-19 steps 1-15 verification; production stays unavailable until
//! `InstallRelease` or the installation record exists. Follow-up: compare the installation record's `artifact_digest`
//! to `<d>`.

use std::os::fd::OwnedFd;
use std::path::Path;

use nv_stx_types::artifact::ArtifactDigest;
use rustix::fs::{FileType, Mode, OFlags, fstat, openat, readlinkat};
use rustix::io::Errno;

/// The state directory below `/` on a card: `var/lib/nv-stx`.
pub(crate) const CARD_STATE: [&str; 3] = ["var", "lib", "nv-stx"];

/// CP-023's instance and entrypoint, from the one table `nv_stx_config::bootstrap::INTERIM_PROVIDER_ENTRYPOINTS`
/// (which `ActivateGeneration` also reads).
#[allow(
    dead_code,
    reason = "the agent's mgmt::providers and the tests read it; the helper keys by the compiled provider-unit row"
)]
pub(crate) const CP023: (&str, &str) = nv_stx_config::bootstrap::INTERIM_PROVIDER_ENTRYPOINTS[0];

/// Where the walk starts and what owner it expects.
pub(crate) struct ReleaseRoot<'a> {
    /// The descriptor of `/` (a bed's directory in tests).
    pub(crate) root: &'a OwnedFd,
    /// The path of that descriptor (`/` on a card), for the absolute link form.
    pub(crate) root_path: &'a Path,
    /// The directories from the root to the state directory: [`CARD_STATE`] on a card; empty when the root is the
    /// state directory itself (the agent's bed).
    pub(crate) state: &'a [&'a str],
    /// The owner every component must have: 0 on a card. Only tests inject another.
    pub(crate) owner_uid: u32,
}

/// Parses a `releases/` entry name as an admitted release digest: exactly 64 lowercase hex digits, never all zero.
/// Anything else is refused, the `sha256:`-prefixed text form included, so one digest names one directory (R-D
/// condition 1).
pub(crate) fn release_dir_digest(name: &str) -> Result<ArtifactDigest, String> {
    if name.len() != 64 {
        return Err("the release directory name is not 64 lowercase hex digits".to_owned());
    }
    let d: ArtifactDigest = format!("sha256:{name}")
        .parse()
        .map_err(|_| "the release directory name is not a lowercase sha256 digest".to_owned())?;
    // SEAM-16 INV-EXT-42: a zero digest names no admitted release
    if d.0 == [0u8; 32] {
        return Err("the release directory name is the all-zero digest".to_owned());
    }
    Ok(d)
}

fn trusted(fd: &OwnedFd, what: &str, owner: u32, want: FileType) -> Result<(), String> {
    let st = fstat(fd).map_err(|e| format!("{what}: fstat: {e}"))?;
    let kind = FileType::from_raw_mode(st.st_mode);
    if kind != want {
        return Err(format!("{what} is a {kind:?}, not a {want:?}"));
    }
    if st.st_uid != owner {
        return Err(format!("{what} is owned by uid {}, not {owner}", st.st_uid));
    }
    if st.st_mode & 0o022 != 0 {
        return Err(format!(
            "{what} is group- or other-writable (mode {:o})",
            st.st_mode & 0o7777
        ));
    }
    Ok(())
}

/// Opens the directory `name` beneath `parent` without following a symlink, and checks it.
fn dir_at(parent: &OwnedFd, name: &str, owner: u32) -> Result<OwnedFd, String> {
    let fd = openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("{name}: not an openable directory without a symlink ({e})"))?;
    trusted(&fd, name, owner, FileType::Directory)?;
    Ok(fd)
}

/// The admitted release of `instance`, by the module's rule.
pub(crate) fn admitted_release(
    r: &ReleaseRoot<'_>,
    (instance, entrypoint): (&str, &str),
) -> Result<ArtifactDigest, String> {
    admitted_below(r, "installations", instance, entrypoint)
}

/// The admitted release of a role (SEAM-19 §3.9 `roles/<role>/active -> ../../releases/<d>`), by the module's rule
/// with `roles/` in place of `installations/`: the helper's role-unit `UnitControl` checks `expected_release` against it.
#[allow(
    dead_code,
    reason = "the helper's role-unit UnitControl reads it; the agent's provider supervisors do not"
)]
pub(crate) fn admitted_role_release(
    r: &ReleaseRoot<'_>,
    (role, entrypoint): (&str, &str),
) -> Result<ArtifactDigest, String> {
    admitted_below(r, "roles", role, entrypoint)
}

/// The module's rule for `<kind>/<instance>/active` (`kind`: `installations` or `roles`).
fn admitted_below(
    r: &ReleaseRoot<'_>,
    kind: &str,
    instance: &str,
    entrypoint: &str,
) -> Result<ArtifactDigest, String> {
    trusted(
        r.root,
        "the root directory",
        r.owner_uid,
        FileType::Directory,
    )?;
    let mut state = None;
    for c in r.state {
        let parent = state.as_ref().unwrap_or(r.root);
        state = Some(dir_at(parent, c, r.owner_uid)?);
    }
    let state = state.as_ref().unwrap_or(r.root);
    let inst = dir_at(&dir_at(state, kind, r.owner_uid)?, instance, r.owner_uid)?;
    let link = openat(
        &inst,
        "active",
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("{kind}/{instance}/active: {e}"))?;
    let st = fstat(&link).map_err(|e| format!("active: fstat: {e}"))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Symlink {
        return Err(format!("{kind}/{instance}/active is not a symlink"));
    }
    if st.st_uid != r.owner_uid {
        return Err(format!(
            "{kind}/{instance}/active is owned by uid {}, not {}",
            st.st_uid, r.owner_uid
        ));
    }
    let target = readlinkat(&inst, "active", Vec::new())
        .map_err(|e| format!("{kind}/{instance}/active: readlink: {e}"))?;
    let target = target
        .to_str()
        .map_err(|_| "the active target is not UTF-8".to_owned())?;
    let name = active_name(r, target)?;
    let d = release_dir_digest(name)?;
    let release = dir_at(&dir_at(state, "releases", r.owner_uid)?, name, r.owner_uid)?;
    let bin = dir_at(&release, "bin", r.owner_uid)?;
    let exe = openat(
        &bin,
        entrypoint,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("bin/{entrypoint}: {e}"))?;
    trusted(&exe, entrypoint, r.owner_uid, FileType::RegularFile)?;
    Ok(d)
}

/// The release directory name an `active` link's `target` names: exactly `../../releases/<name>` or the absolute
/// `<root>/<state>/releases/<name>`, with no further `/` and never `.` or `..` (`<name>` one plain component).
fn active_name<'t>(r: &ReleaseRoot<'_>, target: &'t str) -> Result<&'t str, String> {
    let mut abs = r.root_path.to_path_buf();
    abs.extend(r.state);
    abs.push("releases");
    let abs = format!("{}/", abs.display());
    let name = target
        .strip_prefix("../../releases/")
        .or_else(|| target.strip_prefix(abs.as_str()))
        .ok_or_else(|| format!("the active target {target:?} is not in releases/"))?;
    if name.contains('/') || name == ".." || name == "." {
        return Err(format!("the active target {target:?} leaves releases/"));
    }
    Ok(name)
}

/// The largest `roles/<role>/generation` or `installations/<instance>/generation` file the readers take: the helper's
/// bound, 2^53 - 1 has 16 digits, plus the newline, with room.
const MAX_GENERATION_FILE: u64 = 32;

/// Opens the directory `name` beneath `parent` as [`dir_at`] does, or `None` when it does not exist (any other failure
/// stays an error).
fn dir_at_if(parent: &OwnedFd, name: &str, owner: u32) -> Result<Option<OwnedFd>, String> {
    match openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => {
            trusted(&fd, name, owner, FileType::Directory)?;
            Ok(Some(fd))
        }
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(format!(
            "{name}: not an openable directory without a symlink ({e})"
        )),
    }
}

/// What `roles/<role>/` holds now (SEAM-19 §3.9), for the agent's start reconciliation of a role's activation (the
/// SEAM-19 co-owners' ruling 2, C2): the release `roles/<role>/active` names (`None` when the link is absent) and the
/// value of `roles/<role>/generation` (0 when the file is absent). A missing `roles/` or `roles/<role>/` is `(None, 0)`.
///
/// Every directory is opened beneath its parent with `O_NOFOLLOW` and checked as the module's walk checks it; the link
/// must be a symlink of the expected owner with the module's target rule, and the generation file a regular file of the
/// expected owner, not group- or other-writable, holding one decimal (no leading zero, at most 2^53 - 1) and a newline,
/// the form the helper's `ActivateGeneration` writes. Anything else is an error, never `(None, 0)`. The release's
/// entrypoint is not checked here: the helper's role start checks it, with the activation record, before any launch.
#[allow(
    dead_code,
    reason = "the agent's KMS launch reads it; the helper reads roles/ through install.rs"
)]
pub(crate) fn role_state(
    r: &ReleaseRoot<'_>,
    role: &str,
) -> Result<(Option<ArtifactDigest>, u64), String> {
    trusted(
        r.root,
        "the root directory",
        r.owner_uid,
        FileType::Directory,
    )?;
    let mut state = None;
    for c in r.state {
        let parent = state.as_ref().unwrap_or(r.root);
        state = Some(dir_at(parent, c, r.owner_uid)?);
    }
    let state = state.as_ref().unwrap_or(r.root);
    let Some(roles) = dir_at_if(state, "roles", r.owner_uid)? else {
        return Ok((None, 0));
    };
    let Some(dir) = dir_at_if(&roles, role, r.owner_uid)? else {
        return Ok((None, 0));
    };
    let active = match openat(
        &dir,
        "active",
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(link) => {
            let st = fstat(&link).map_err(|e| format!("roles/{role}/active: fstat: {e}"))?;
            if FileType::from_raw_mode(st.st_mode) != FileType::Symlink || st.st_uid != r.owner_uid
            {
                return Err(format!(
                    "roles/{role}/active is not a symlink owned by uid {}",
                    r.owner_uid
                ));
            }
            let target = readlinkat(&dir, "active", Vec::new())
                .map_err(|e| format!("roles/{role}/active: readlink: {e}"))?;
            let target = target
                .to_str()
                .map_err(|_| "the active target is not UTF-8".to_owned())?;
            Some(release_dir_digest(active_name(r, target)?)?)
        }
        Err(Errno::NOENT) => None,
        Err(e) => return Err(format!("roles/{role}/active: {e}")),
    };
    // its type is seen through an O_PATH descriptor before any real open, so a FIFO or device is never opened
    let generation = match openat(
        &dir,
        "generation",
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(path) => {
            trusted(&path, "generation", r.owner_uid, FileType::RegularFile)?;
            let fd = openat(
                &dir,
                "generation",
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|e| format!("roles/{role}/generation: {e}"))?;
            trusted(&fd, "generation", r.owner_uid, FileType::RegularFile)?;
            let mut text = String::new();
            std::io::Read::read_to_string(
                &mut std::io::Read::take(std::fs::File::from(fd), MAX_GENERATION_FILE + 1),
                &mut text,
            )
            .map_err(|e| format!("roles/{role}/generation: {e}"))?;
            text.strip_suffix('\n')
                .filter(|t| {
                    !t.is_empty() && !t.starts_with('0') && t.bytes().all(|c| c.is_ascii_digit())
                })
                .and_then(|t| t.parse::<u64>().ok())
                .filter(|g| *g <= nv_stx_config::helper::MAX_GENERATION)
                .ok_or_else(|| format!("roles/{role}/generation is not one decimal generation"))?
        }
        Err(Errno::NOENT) => 0,
        Err(e) => return Err(format!("roles/{role}/generation: {e}")),
    };
    Ok((active, generation))
}

/// What `installations/<instance>/` holds now, read and never written (the agent's restart reconciliation of an
/// installation left `activating`, SEAM-19 §3.17 "Crash recovery"): the release the `active` link names and the
/// `generation` file's value. `None` is an absent entry (an absent `installations/<instance>/` gives both `None`, the
/// state before any activation). The two are written by `ActivateGeneration` alone, link first, generation second.
#[allow(
    dead_code,
    reason = "only activation_disk, which the helper does not call"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ActivationDisk {
    pub(crate) link: Option<ArtifactDigest>,
    pub(crate) generation: Option<u64>,
}

/// Reads [`ActivationDisk`] for `instance` by the module's walk: every directory beneath its parent with `O_NOFOLLOW`,
/// owned by the expected uid and not group- or other-writable; the link a symlink of that owner whose target follows
/// the module's rule; the generation file a regular file of that owner, not group- or other-writable, holding one
/// decimal generation and a newline, with no leading zero and at most `MAX_GENERATION` (the helper's rule). The release
/// directory itself is not opened. Anything else is an error, never an absent entry.
#[allow(
    dead_code,
    reason = "the agent's restart reconciliation reads it; the helper writes these entries and never reads them here"
)]
pub(crate) fn activation_disk(
    r: &ReleaseRoot<'_>,
    instance: &str,
) -> Result<ActivationDisk, String> {
    const NONE: ActivationDisk = ActivationDisk {
        link: None,
        generation: None,
    };
    trusted(
        r.root,
        "the root directory",
        r.owner_uid,
        FileType::Directory,
    )?;
    let mut state = None;
    for c in r.state {
        let parent = state.as_ref().unwrap_or(r.root);
        state = Some(dir_at(parent, c, r.owner_uid)?);
    }
    let state = state.as_ref().unwrap_or(r.root);
    let Some(installs) = dir_at_if(state, "installations", r.owner_uid)? else {
        return Ok(NONE);
    };
    let Some(inst) = dir_at_if(&installs, instance, r.owner_uid)? else {
        return Ok(NONE);
    };
    let link = match openat(
        &inst,
        "active",
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Err(Errno::NOENT) => None,
        Err(e) => return Err(format!("installations/{instance}/active: {e}")),
        Ok(fd) => {
            // a symlink's own mode is always 0777: its type and owner are checked, as `admitted_release` does
            let st = fstat(&fd).map_err(|e| format!("active: fstat: {e}"))?;
            if FileType::from_raw_mode(st.st_mode) != FileType::Symlink || st.st_uid != r.owner_uid
            {
                return Err(format!(
                    "installations/{instance}/active is not a symlink owned by uid {}",
                    r.owner_uid
                ));
            }
            let target = readlinkat(&inst, "active", Vec::new())
                .map_err(|e| format!("installations/{instance}/active: readlink: {e}"))?;
            let target = target
                .to_str()
                .map_err(|_| "the active target is not UTF-8".to_owned())?;
            Some(release_dir_digest(active_name(r, target)?)?)
        }
    };
    let generation = match openat(
        &inst,
        "generation",
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Err(Errno::NOENT) => None,
        Err(e) => return Err(format!("installations/{instance}/generation: {e}")),
        Ok(fd) => {
            trusted(
                &fd,
                "the generation file",
                r.owner_uid,
                FileType::RegularFile,
            )?;
            let mut bytes = Vec::new();
            std::io::Read::read_to_end(
                &mut std::io::Read::take(
                    std::fs::File::from(fd),
                    MAX_GENERATION_FILE.saturating_add(1),
                ),
                &mut bytes,
            )
            .map_err(|e| format!("installations/{instance}/generation: {e}"))?;
            let g = std::str::from_utf8(&bytes)
                .ok()
                .and_then(|t| t.strip_suffix('\n'))
                .filter(|t| {
                    !t.is_empty() && !t.starts_with('0') && t.bytes().all(|c| c.is_ascii_digit())
                })
                .and_then(|t| t.parse::<u64>().ok())
                .filter(|g| *g <= nv_stx_config::helper::MAX_GENERATION)
                .ok_or_else(|| {
                    format!("installations/{instance}/generation is not one decimal generation")
                })?;
            Some(g)
        }
    };
    Ok(ActivationDisk { link, generation })
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)] // test module; SEAM-01 §3.11
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// The bed's release name: a digest the test chose, so the oracle is this constant, not the walker.
    pub(crate) const D: &str = "5e5d0c3b9a1f7e2d4c6b8a0f1e3d5c7b9a2f4e6d8c0b1a3f5e7d9c2b4a6f8e01";

    static SEQ: AtomicU32 = AtomicU32::new(0);

    /// A temporary state directory laid out as a card's `/var/lib/nv-stx` below `<dir>/<state…>`.
    pub(crate) struct Tree(pub(crate) PathBuf, pub(crate) PathBuf);

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// `root/<state>/releases/<D>/bin/<entrypoint>` and `installations/cp-023/active -> ../../releases/<D>`.
    pub(crate) fn lay_out(root: &Path, state: &[&str]) -> PathBuf {
        lay_out_named(root, state, D)
    }

    /// [`lay_out`] with the release directory named `name` (a test whose release digest is its manifest's).
    pub(crate) fn lay_out_named(root: &Path, state: &[&str], name: &str) -> PathBuf {
        let mut s = root.to_path_buf();
        s.extend(state);
        std::fs::create_dir_all(s.join(format!("releases/{name}/bin"))).unwrap();
        std::fs::write(s.join(format!("releases/{name}/bin/{}", CP023.1)), b"exe").unwrap();
        std::fs::create_dir_all(s.join("installations/cp-023")).unwrap();
        std::os::unix::fs::symlink(
            format!("../../releases/{name}"),
            s.join("installations/cp-023/active"),
        )
        .unwrap();
        // umask-proof: the entrypoint 0555 (§3.9 release files), every directory 0755
        std::fs::set_permissions(
            s.join(format!("releases/{name}/bin/{}", CP023.1)),
            std::fs::Permissions::from_mode(0o555),
        )
        .unwrap();
        for p in [
            s.join(format!("releases/{name}/bin")),
            s.join(format!("releases/{name}")),
            s.join("releases"),
            s.join("installations/cp-023"),
            s.join("installations"),
        ] {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let mut p = s.clone();
        while p.starts_with(root) {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            if !p.pop() {
                break;
            }
        }
        s
    }

    fn tree() -> Tree {
        let d = std::env::temp_dir().join(format!(
            "rel-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let s = lay_out(&d, &CARD_STATE);
        Tree(d, s)
    }

    fn admitted_as(t: &Tree, owner: u32) -> Result<ArtifactDigest, String> {
        let root = rustix::fs::open(
            &t.0,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        admitted_release(
            &ReleaseRoot {
                root: &root,
                root_path: &t.0,
                state: &CARD_STATE,
                owner_uid: owner,
            },
            CP023,
        )
    }

    fn admitted(t: &Tree) -> Result<ArtifactDigest, String> {
        admitted_as(t, std::fs::metadata(&t.0).unwrap().uid())
    }

    fn relink(t: &Tree, target: &str) {
        let l = t.1.join("installations/cp-023/active");
        std::fs::remove_file(&l).unwrap();
        std::os::unix::fs::symlink(target, &l).unwrap();
    }

    fn release_named(t: &Tree, name: &str) {
        let p = t.1.join(format!("releases/{name}/bin"));
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(p.join(CP023.1), b"exe").unwrap();
        std::fs::set_permissions(p.join(CP023.1), std::fs::Permissions::from_mode(0o555)).unwrap();
        for q in [p.clone(), t.1.join(format!("releases/{name}"))] {
            std::fs::set_permissions(&q, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        relink(t, &format!("../../releases/{name}"));
    }

    #[test]
    fn a_well_formed_release_dir_is_admitted_as_its_name() {
        let t = tree();
        let want: ArtifactDigest = format!("sha256:{D}").parse().unwrap();
        assert_eq!(admitted(&t), Ok(want));
        // the absolute form below the root names the same release
        relink(&t, &format!("{}/releases/{D}", t.1.display()));
        assert_eq!(admitted(&t), Ok(want));
        // the card's absolute prefix is the interim constant's
        let mut card = PathBuf::from("/");
        card.extend(CARD_STATE);
        card.push("releases");
        assert_eq!(
            card.to_str(),
            Some(nv_stx_config::bootstrap::INTERIM_RELEASES_DIR)
        );
        assert_eq!(
            format!("/var/lib/nv-stx/installations/{}/active", CP023.0),
            nv_stx_config::bootstrap::INTERIM_CP023_ACTIVE
        );
        assert_eq!(
            format!("bin/{}", CP023.1),
            nv_stx_config::bootstrap::INTERIM_CP023_ENTRYPOINT
        );
    }

    #[test]
    fn the_dir_name_parser_takes_only_a_lowercase_nonzero_digest() {
        assert!(release_dir_digest(D).is_ok());
        // one digest names one directory: the `sha256:` text form is not a release directory name (review H1)
        for bad in [
            format!("sha256:{D}"),
            D.to_uppercase(),
            "0".repeat(64),
            format!("sha256:{}", "0".repeat(64)),
            "g".repeat(64),
            D[..63].to_owned(),
            format!("{D}0"),
            format!("sha512:{D}"),
            String::new(),
        ] {
            assert!(release_dir_digest(&bad).is_err(), "{bad:?} was accepted");
        }
    }

    #[test]
    fn a_group_writable_component_is_refused() {
        for rel in [
            format!("releases/{D}"),
            "releases".to_owned(),
            format!("releases/{D}/bin"),
            "installations/cp-023".to_owned(),
            String::new(),
        ] {
            let t = tree();
            let p = t.1.join(&rel);
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o775)).unwrap();
            assert!(admitted(&t).is_err(), "{rel:?} group-writable was admitted");
        }
        // the root itself
        let t = tree();
        std::fs::set_permissions(&t.0, std::fs::Permissions::from_mode(0o757)).unwrap();
        assert!(admitted(&t).is_err());
    }

    #[test]
    fn another_owner_is_refused() {
        let t = tree();
        let own = std::fs::metadata(&t.0).unwrap().uid();
        assert!(admitted_as(&t, own.wrapping_add(1)).is_err());
        // paired: the right owner is admitted
        assert!(admitted_as(&t, own).is_ok());
    }

    #[test]
    fn a_bad_name_is_refused() {
        for name in [D.to_uppercase(), "not-hex".to_owned(), "0".repeat(64)] {
            let t = tree();
            release_named(&t, &name);
            assert!(admitted(&t).is_err(), "{name:?} was admitted");
        }
    }

    #[test]
    fn a_target_outside_releases_or_through_dotdot_is_refused() {
        for target in [
            "/tmp/x".to_owned(),
            format!("/var/lib/nv-stx/roles/{D}"),
            format!("../../roles/{D}"),
            format!("../../releases/../releases/{D}"),
            format!("../../../nv-stx/releases/{D}"),
            format!("../../releases/{D}/"),
            format!("../../releases/{D}/bin/.."),
            "../../releases/..".to_owned(),
            "../../../../../..".to_owned(),
        ] {
            let t = tree();
            relink(&t, &target);
            assert!(admitted(&t).is_err(), "{target:?} was admitted");
        }
    }

    #[test]
    fn a_symlink_inside_releases_is_refused() {
        let t = tree();
        let other = "e".repeat(64);
        std::os::unix::fs::symlink(D, t.1.join(format!("releases/{other}"))).unwrap();
        relink(&t, &format!("../../releases/{other}"));
        assert!(admitted(&t).is_err());
        // a symlinked bin/ too
        let t = tree();
        let b = t.1.join(format!("releases/{D}/bin"));
        std::fs::rename(&b, t.1.join(format!("releases/{D}/real"))).unwrap();
        std::os::unix::fs::symlink("real", &b).unwrap();
        assert!(admitted(&t).is_err());
    }

    #[test]
    fn the_executable_must_be_a_regular_file_not_a_symlink_or_fifo() {
        let t = tree();
        let exe = t.1.join(format!("releases/{D}/bin/{}", CP023.1));
        std::fs::remove_file(&exe).unwrap();
        std::fs::write(t.1.join(format!("releases/{D}/bin/real")), b"exe").unwrap();
        std::os::unix::fs::symlink("real", &exe).unwrap();
        assert!(admitted(&t).is_err());
        let t = tree();
        let exe = t.1.join(format!("releases/{D}/bin/{}", CP023.1));
        std::fs::remove_file(&exe).unwrap();
        let bin = rustix::fs::open(
            t.1.join(format!("releases/{D}/bin")).as_path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        rustix::fs::mknodat(&bin, CP023.1, FileType::Fifo, Mode::from_raw_mode(0o644), 0).unwrap();
        assert!(admitted(&t).is_err(), "a FIFO entrypoint was admitted");
        // missing, or the link not a symlink
        let t = tree();
        std::fs::remove_file(t.1.join(format!("releases/{D}/bin/{}", CP023.1))).unwrap();
        assert!(admitted(&t).is_err());
        let t = tree();
        let l = t.1.join("installations/cp-023/active");
        std::fs::remove_file(&l).unwrap();
        std::fs::create_dir(&l).unwrap();
        assert!(admitted(&t).is_err());
    }

    fn role_state_of(t: &Tree) -> Result<(Option<ArtifactDigest>, u64), String> {
        let root = rustix::fs::open(
            &t.0,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        role_state(
            &ReleaseRoot {
                root: &root,
                root_path: &t.0,
                state: &CARD_STATE,
                owner_uid: std::fs::metadata(&t.0).unwrap().uid(),
            },
            "kms",
        )
    }

    /// `roles/kms/` 0755 with `active -> target` (when given) and `generation` holding `text` (when given).
    fn roles_kms(t: &Tree, target: Option<&str>, text: Option<&[u8]>) {
        let dir = t.1.join("roles/kms");
        std::fs::create_dir_all(&dir).unwrap();
        for p in [t.1.join("roles"), dir.clone()] {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        if let Some(target) = target {
            std::os::unix::fs::symlink(target, dir.join("active")).unwrap();
        }
        if let Some(text) = text {
            std::fs::write(dir.join("generation"), text).unwrap();
            std::fs::set_permissions(
                dir.join("generation"),
                std::fs::Permissions::from_mode(0o644),
            )
            .unwrap();
        }
    }

    /// The agent's KMS launch reconciliation reads `roles/kms/` (ruling 2, C2): absent pieces read as `(None, 0)`, the
    /// helper's own form reads back as its digest and generation, and anything else is an error, never `(None, 0)`.
    /// Oracles: the digest is the test's constant [`D`], the generation the text the test wrote.
    #[test]
    fn role_state_reads_the_link_and_generation_the_helper_writes() {
        let t = tree();
        assert_eq!(role_state_of(&t), Ok((None, 0)), "no roles/ at all");
        roles_kms(&t, None, None);
        assert_eq!(role_state_of(&t), Ok((None, 0)), "an empty roles/kms/");
        let t = tree();
        roles_kms(&t, Some(&format!("../../releases/{D}")), Some(b"3\n"));
        let want: ArtifactDigest = format!("sha256:{D}").parse().unwrap();
        assert_eq!(role_state_of(&t), Ok((Some(want), 3)));
        // a link switched with its generation unwritten (C3's partial state) reads as such, not as absent
        let t = tree();
        roles_kms(&t, Some(&format!("../../releases/{D}")), None);
        assert_eq!(role_state_of(&t), Ok((Some(want), 0)));
        // DENY: a generation not in the helper's form, a target outside releases/, a link that is not a symlink, and
        // a symlinked roles/ are errors
        for bad in [&b"03\n"[..], b"3", b"x\n", b"\n", b"9007199254740992\n"] {
            let t = tree();
            roles_kms(&t, Some(&format!("../../releases/{D}")), Some(bad));
            assert!(role_state_of(&t).is_err(), "{bad:?} was read");
        }
        let t = tree();
        roles_kms(&t, Some("../../elsewhere/x"), Some(b"1\n"));
        assert!(role_state_of(&t).is_err());
        let t = tree();
        roles_kms(&t, None, Some(b"1\n"));
        std::fs::create_dir(t.1.join("roles/kms/active")).unwrap();
        assert!(role_state_of(&t).is_err());
        let t = tree();
        std::fs::create_dir_all(t.1.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink("elsewhere", t.1.join("roles")).unwrap();
        assert!(role_state_of(&t).is_err());
    }
}
