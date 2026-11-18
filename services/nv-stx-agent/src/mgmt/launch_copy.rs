//! The agent's own copy of each role launch's instance token, so an agent restart adopts the role process its earlier
//! run launched instead of restarting it (SEAM-19 §3.11 step 8: "adopt running role units ... Must not: restart running
//! roles"; ruling R14, design (a)). The helper's root-only token file and drop-in stay as they are; the agent cannot
//! read them, so it keeps this copy of what it sent.
//!
//! - **What.** `<state>/launch/<role>.token`: the launch's 32 token bytes, then the 32 bytes of the release digest the
//!   launch's `UnitControl` expected. The release binds the copy to one launch of one release: a copy naming another
//!   release than the one to launch now is never adopted (an upgrade stays on the launch path).
//! - **Where.** Below the agent's `StateDirectory` (`/var/lib/nv-stx/agent`, 0700, owner `nvstx-agent`), not its
//!   `RuntimeDirectory`: the unit's `RuntimeDirectoryPreserve=no` removes `/run/nv-stx/agent` whenever the agent stops
//!   or fails, which is exactly the restart the copy must survive (as `crate::supervision_state`). A copy left across
//!   a reboot proves nothing: adoption needs the running role's `HelloAck` to return its token.
//! - **Trusted only when it is the agent's.** The `launch/` directory must be a real directory (no symlink) owned by
//!   the agent's uid with mode exactly 0700, inside a parent owned by the agent's uid or root and writable by neither
//!   group nor other; the file a regular file (opened with `O_NOFOLLOW`) owned by the agent's uid, mode exactly 0600,
//!   exactly 64 bytes. Anything else, or an agent uid that cannot be read (SEAM-13 INV-ID-58), is a refusal: the
//!   caller launches with a fresh token, never adopts.
//! - **Written before the request.** Each launch writes its copy before its `UnitControl` request is queued: a temp
//!   file created `O_CREAT|O_EXCL` with mode 0600 in the same directory, `fsync`, rename, directory `fsync`. The
//!   caller removes it after a launch that did not run or whose outcome is unknown, and before a stop.
//! - **The proof is the role's `HelloAck`.** A copy only names the token to check; the role is adopted only when its
//!   `HelloAck` passes `check_hello_ack` against it (constant-time token match), never because the unit is active.
//!
//! The token never reaches a log, argv or any other file. Logging is `tracing::` only.

use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use nv_stx_config::instance_token::{INSTANCE_TOKEN_LEN, InstanceToken};
use nv_stx_net::proc_ids::{self, ProcessIds};
use nv_stx_types::artifact::ArtifactDigest;

/// The copy's directory name below the agent's state directory.
pub(crate) const DIR_NAME: &str = "launch";
/// The storage role's copy name.
pub(crate) const STORAGE: &str = "storage";
/// The KMS role's copy name.
pub(crate) const KMS: &str = "kms";
/// The lb role's copy name (S4.22).
pub(crate) const LB: &str = "lb";
/// The copy's length: the token, then the release digest.
const COPY_LEN: usize = INSTANCE_TOKEN_LEN + 32;

/// The agent's launch-token copies (module doc).
pub(crate) struct LaunchCopies {
    dir: PathBuf,
    /// The agent's ids; `None` when they cannot be read, and then no copy is trusted or written.
    ids: Option<ProcessIds>,
}

impl LaunchCopies {
    /// `<state>/launch`, trusted only when it and its copies are owned by `ids.euid` (module doc).
    pub(crate) fn below(state: &Path, ids: Option<ProcessIds>) -> Self {
        Self {
            dir: state.join(DIR_NAME),
            ids,
        }
    }

    /// `<state>/launch` of this process, its uid read from `/proc/self/status` (SEAM-13 INV-ID-58: unreadable ids
    /// trust nothing).
    pub(crate) fn production(state: &Path) -> Self {
        let ids = proc_ids::current()
            .inspect_err(|e| {
                tracing::warn!(error = ?e, "launch copies: the agent's uid cannot be read; no launch is adopted at start");
            })
            .ok();
        Self::below(state, ids)
    }

    fn path(&self, role: &str) -> PathBuf {
        self.dir.join(format!("{role}.token"))
    }

    /// The agent's uid, if it can be trusted as an owner.
    fn owner(&self) -> Result<u32, String> {
        let ids = self.ids.ok_or("the agent's uid cannot be read")?;
        proc_ids::owner_rule(ids.euid, ids)
            .map(|()| ids.euid)
            .map_err(|e| format!("the agent's uid cannot be trusted as an owner: {e:?}"))
    }

    /// Checks the directory (module doc, "Trusted only when it is the agent's").
    fn trusted_dir(&self, owner: u32) -> Result<(), String> {
        let parent = self
            .dir
            .parent()
            .ok_or("the launch directory has no parent")?;
        let p = std::fs::symlink_metadata(parent)
            .map_err(|e| format!("{}: {}", parent.display(), e.kind()))?;
        if !p.file_type().is_dir() || (p.uid() != owner && p.uid() != 0) || p.mode() & 0o022 != 0 {
            return Err(format!(
                "{} is not a directory of the agent or root writable only by its owner",
                parent.display()
            ));
        }
        let d = std::fs::symlink_metadata(&self.dir)
            .map_err(|e| format!("{}: {}", self.dir.display(), e.kind()))?;
        if !d.file_type().is_dir() || d.uid() != owner || d.mode() & 0o7777 != 0o700 {
            return Err(format!(
                "{} is not a 0700 directory of the agent",
                self.dir.display()
            ));
        }
        Ok(())
    }

    /// The copy of `role`'s last launch: its token and release. `Ok(None)` when there is none (a first launch).
    ///
    /// # Errors
    /// A copy, or a directory, that is not the agent's as the module doc says (the text names why, never the token).
    pub(crate) fn read(
        &self,
        role: &str,
    ) -> Result<Option<(InstanceToken, ArtifactDigest)>, String> {
        let owner = self.owner()?;
        match std::fs::symlink_metadata(&self.dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            _ => self.trusted_dir(owner)?,
        }
        let path = self.path(role);
        // O_NOFOLLOW: a symlink is never read; O_NONBLOCK: a FIFO never blocks the start
        let mut f = match rustix::fs::open(
            &path,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        ) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        let m = f
            .metadata()
            .map_err(|e| format!("{}: {}", path.display(), e.kind()))?;
        if !m.file_type().is_file() {
            return Err(format!("{} is not a regular file", path.display()));
        }
        if m.uid() != owner {
            return Err(format!("{} is not owned by the agent", path.display()));
        }
        if m.mode() & 0o7777 != 0o600 {
            return Err(format!(
                "{} has mode {:o}, not 0600",
                path.display(),
                m.mode() & 0o7777
            ));
        }
        if m.len() != COPY_LEN as u64 {
            return Err(format!("{} is not {COPY_LEN} bytes", path.display()));
        }
        let mut bytes = [0u8; COPY_LEN];
        f.read_exact(&mut bytes)
            .map_err(|e| format!("{}: {}", path.display(), e.kind()))?;
        let (token, release) = bytes.split_at(INSTANCE_TOKEN_LEN);
        let token = InstanceToken::from_wire(token)
            .map_err(|e| format!("{}: the token is malformed: {e}", path.display()))?;
        let release = <[u8; 32]>::try_from(release)
            .map_err(|_| format!("{}: the release is malformed", path.display()))?;
        Ok(Some((token, ArtifactDigest(release))))
    }

    /// Writes the copy of `role`'s launch carrying `token` and expecting `release`, atomically (module doc, "Written
    /// before the request"). Creates the directory (0700) when it is absent.
    ///
    /// # Errors
    /// The directory is not the agent's, or the create, write, `fsync` or rename failed (the text names why).
    pub(crate) fn write(
        &self,
        role: &str,
        token: &InstanceToken,
        release: ArtifactDigest,
    ) -> Result<(), String> {
        let owner = self.owner()?;
        match DirBuilder::new().mode(0o700).create(&self.dir) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("{}: {}", self.dir.display(), e.kind())),
        }
        self.trusted_dir(owner)?;
        let tmp = self.dir.join(format!(".{role}.token.tmp"));
        match std::fs::remove_file(&tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {}", tmp.display(), e.kind())),
        }
        let mut bytes = [0u8; COPY_LEN];
        let (t, r) = bytes.split_at_mut(INSTANCE_TOKEN_LEN);
        t.copy_from_slice(token.wire_bytes());
        r.copy_from_slice(&release.0);
        let written = (|| {
            // O_CREAT|O_EXCL: never an existing file, never through a symlink
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            std::fs::rename(&tmp, self.path(role))?;
            File::open(&self.dir)?.sync_all()
        })();
        bytes.fill(0);
        written.map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("{}: {}", self.path(role).display(), e.kind())
        })
    }

    /// Removes `role`'s copy (an absent one is fine); a failure is logged, never the caller's.
    pub(crate) fn remove(&self, role: &str) {
        let path = self.path(role);
        match std::fs::remove_file(&path) {
            Ok(()) => {
                if let Err(e) = File::open(&self.dir).and_then(|d| d.sync_all()) {
                    tracing::warn!(f.path = %path.display(), error = %e, "launch copy removed; the directory sync failed");
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => tracing::warn!(f.path = %path.display(), error = %e,
                "launch copy not removed; the next agent start adopts only a role whose HelloAck returns it"),
        }
    }
}

#[cfg(test)]
mod tests;
