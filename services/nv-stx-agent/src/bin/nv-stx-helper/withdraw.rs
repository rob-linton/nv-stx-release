//! `drain-queue`'s `WithdrawRelease` verb and `InstallRelease`'s marker step (SEAM-19 ruling of 20 November 2026, nv-stx3,
//! "(i)-(iv) ACCEPTED WITH AMENDMENTS A-C"; the SEAM-16 owner agrees): a removed plugin release is withdrawn node-wide.
//!
//! **WithdrawRelease** `{artifact}`, bound to the plugin installation's `removed` record (the request's `journal_seq`):
//! 1. the epoch (in `unit_control.rs`, as for `InstallRelease`);
//! 2. the helper re-reads the host journal itself ([`authorize`]): the `0x8032` record at `journal_seq` must be a
//!    plugin installation's `removed` record of exactly `artifact`, else refused and nothing is written;
//! 3. (amendment B) when a live plugin installation of `artifact` (latest record neither removed nor failed) was
//!    journalled after that record, the request is stale: it succeeds and writes nothing, so a reinstall is never
//!    undone by an older removal's withdrawal (`provider_run::plugin_live_after`, the agent's own rule);
//! 4. (amendment A) otherwise the marker `releases-withdrawn/<hex>` is written beside `releases/`, under the same state
//!    directory and never inside `releases/<hex>/`: the directory is created root:root 0755 with `mkdirat` on first use
//!    (and opened with no symlink, root-owned, not group- or other-writable), the marker is an empty regular file 0444
//!    created `openat(O_CREAT|O_EXCL|O_NOFOLLOW)` beneath that directory's descriptor, then the file and the directory
//!    are `fsync`ed. `EEXIST` (a marker of any type already there) is success: the verb is idempotent. No release byte
//!    is ever deleted.
//!
//! **InstallRelease of a plugin** (amendment C, [`clear_marker`]): only after the tree verifies (installed now, or an
//! existing tree checked against the manifest), `releases-withdrawn/<hex>` is unlinked beneath the directory's
//! descriptor and the directory `fsync`ed; no directory or no marker is fine. A crash before the unlink leaves the
//! release withdrawn (fail closed); a marker that cannot be unlinked (a directory, an untrusted directory) refuses the
//! install, which leaves it withdrawn too.
//!
//! **Serialisation** (amendment B): the agent keeps one request in the queue at a time (`helper::submit` holds the
//! queue directory's `flock` while it writes the request and waits for its result) and asks in journal order, and the
//! helper is a oneshot that acts on exactly one request per run (`queue::take`). So an `InstallRelease` and a
//! `WithdrawRelease` of one artifact are executed one at a time, in the order the agent journalled their records; a
//! stale withdrawal delivered after a reinstall (a restart re-asking an unsettled one) is step 3's no-op.

use std::os::fd::OwnedFd;

use nv_stx_config::helper::HelperRequest;
use nv_stx_config::installation_record::InstallationState;
use nv_stx_package::ArtifactDigest;
use nv_stx_package::digest::hex;
use rustix::fs::{
    AtFlags, Gid, Mode, OFlags, Uid, fchmod, fchown, fsync, openat, statat, unlinkat,
};
use rustix::io::Errno;

use crate::install::{Owners, dir_at, ensure_dir, state_dir};
use crate::queue::{Refusal, errno};
use crate::unit_control::JournalSource;

/// The withdrawal markers' directory beneath the state directory, beside `releases/` (amendment A).
pub(crate) const WITHDRAWN: &str = "releases-withdrawn";

/// What the bound journal record allows ([`authorize`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Decision {
    /// Write the marker.
    Withdraw,
    /// A live plugin installation of the release was journalled after the `removed` record: write nothing.
    Superseded,
}

/// Steps 2 and 3 (module doc): the `removed` plugin record of `artifact` at the request's `journal_seq`, then whether a
/// later live installation superseded it.
///
/// # Errors
/// The journal's own refusal (an unreadable journal fails closed), or a record at `journal_seq` that is not a removed
/// plugin installation of `artifact`.
pub(crate) fn authorize(
    req: &HelperRequest,
    artifact: &ArtifactDigest,
    journal: &mut dyn JournalSource,
) -> Result<Decision, Refusal> {
    let seq = req.journal_seq;
    let fold = journal.installations()?;
    let Some(rec) = fold.at(seq) else {
        return Err(Refusal::refused(format!(
            "journal_seq {seq} names no 0x8032 record"
        )));
    };
    // Rule (SEAM-19 ruling of 20 Nov 2026, nv-stx3, (i)): bound to a removed plugin record, as InstallRelease to installed
    if !rec.instance.is_plugin() || rec.state != InstallationState::Removed {
        return Err(Refusal::refused(format!(
            "the 0x8032 record at journal_seq {seq} is not a removed plugin installation"
        )));
    }
    if rec.artifact != artifact.0 {
        return Err(Refusal::refused(format!(
            "artifact is not the release of the removed plugin record at journal_seq {seq}"
        )));
    }
    // Rule (SEAM-19 ruling of 20 Nov 2026, nv-stx3, amendment B): a later live installation makes the request stale
    if fold.plugin_live_after(&artifact.0, seq) {
        return Ok(Decision::Superseded);
    }
    Ok(Decision::Withdraw)
}

/// Step 4 (module doc): writes `releases-withdrawn/<hex>` for `artifact` beneath the state directory under `root`.
///
/// # Errors
/// A state or marker directory that is missing or untrusted (a symlink, another owner, writable by others), or a
/// failed create, `fchown`, `fchmod` or `fsync`.
pub(crate) fn withdraw_release(
    root: &OwnedFd,
    o: &Owners,
    artifact: &ArtifactDigest,
) -> Result<String, Refusal> {
    let state = state_dir(root, o)?;
    // Rule (SEAM-19 ruling of 20 Nov 2026, nv-stx3, amendment A): a sibling of releases/, root 0755, made on first use
    let dir = ensure_dir(&state, WITHDRAWN, o)?;
    let name = hex(&artifact.0);
    let shown = format!("{WITHDRAWN}/{name}");
    match openat(
        &dir,
        name.as_str(),
        OFlags::RDONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o444),
    ) {
        Ok(fd) => {
            fchown(
                &fd,
                Some(Uid::from_raw(o.root_uid)),
                Some(Gid::from_raw(o.root_gid)),
            )
            .map_err(|e| errno(&shown, e))?;
            // the creation mode passed the umask; the marker is exactly 0444
            fchmod(&fd, Mode::from_raw_mode(0o444)).map_err(|e| errno(&shown, e))?;
            fsync(&fd).map_err(|e| errno(&shown, e))?;
            fsync(&dir).map_err(|e| errno(WITHDRAWN, e))?;
            Ok(format!(
                "{shown} written: the release is withdrawn on this node, its bytes kept"
            ))
        }
        // Rule (SEAM-19 ruling of 20 Nov 2026, nv-stx3, amendment A): EEXIST is success, whatever the entry's type
        Err(Errno::EXIST) => {
            fsync(&dir).map_err(|e| errno(WITHDRAWN, e))?;
            Ok(format!(
                "{shown} is already present: the release stays withdrawn"
            ))
        }
        Err(e) => Err(errno(&shown, e)),
    }
}

/// `InstallRelease`'s marker step for the plugin release named `name` (64 hex; module doc, amendment C), after its
/// tree verified: `releases-withdrawn/<name>` unlinked beneath the directory's descriptor, then the directory
/// `fsync`ed. `Ok(false)` when there is no directory or no marker.
///
/// # Errors
/// An untrusted marker directory, or a marker that cannot be unlinked (a directory): the release stays withdrawn.
pub(crate) fn clear_marker(state: &OwnedFd, o: &Owners, name: &str) -> Result<bool, Refusal> {
    match statat(state, WITHDRAWN, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => {}
        Err(Errno::NOENT) => return Ok(false),
        Err(e) => return Err(errno(WITHDRAWN, e)),
    }
    let dir = dir_at(state, WITHDRAWN, o.root_uid)?;
    match unlinkat(&dir, name, AtFlags::empty()) {
        Ok(()) => {
            fsync(&dir).map_err(|e| errno(WITHDRAWN, e))?;
            Ok(true)
        }
        Err(Errno::NOENT) => Ok(false),
        Err(e) => Err(Refusal::refused(format!(
            "{WITHDRAWN}/{name} cannot be removed ({e}); the release stays withdrawn"
        ))),
    }
}

#[cfg(test)]
#[path = "withdraw_tests.rs"]
mod tests;
