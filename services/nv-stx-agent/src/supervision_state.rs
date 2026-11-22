//! The agent's supervision state file (SEAM-19 §3.22; S2.12, XO ruling of 15 November 2026 on #2555): the card's
//! `node_id`, management-key fingerprint, mode and development epoch, and the agent's PID, for SSH/OS recovery tooling
//! (`nv-stx-plugin core recover`) to prove which card it reached and that the card is still in the session's
//! development entry before it inspects or restarts the core.
//!
//! - **Persistent, so the proof survives a crash.** The file lives in the agent's `StateDirectory`
//!   (`/var/lib/nv-stx/agent/supervision-state.json`), not under `/run`: the unit's `RuntimeDirectoryPreserve=no`
//!   removes `/run/nv-stx/agent` whenever the agent stops or fails, which is exactly when recovery needs the proof.
//!   The directory is 0700 and the file 0600, owner the agent's uid; tooling reads it through `sudo -n`.
//! - **Atomic.** Each write goes to a temporary file in the same directory, is `fsync`ed, renamed over the file and
//!   the directory is `fsync`ed, so a reader sees the old file or the new one, never a torn one.
//! - **When.** At `READY=1`, and after every development-mode transition once it is durable (under the mode state's
//!   write lock, so files are written in transition order).
//! - **Withdrawn first.** Before a transition's batch is written, the file is removed under the same write lock, so a
//!   crash (or a failed rewrite) between the durable batch and the new file leaves no file, never one naming the
//!   state being left (a `development` file after a durable disable would match the session's own epoch). A failed
//!   batch leaves it removed too: an outcome-unknown batch may be durable. With no file, recovery tooling refuses a
//!   restart (fail closed) until the next `READY=1` or durable transition writes it again. An agent that starts
//!   without its mode state removes a file it finds, for the same reason.
//! - **Content.** `schema`, `node_id`, `management_key_fingerprint` (`nvfp1:` display form), `mode` (the SEAM-19
//!   §3.21 name), `development_epoch` (a decimal string, as SEAM-17 renders generations) and `agent_pid`. No secret.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde_json::json;

use crate::devmode::ModeState;

/// The file's name in the agent's state directory.
pub(crate) const FILE_NAME: &str = "supervision-state.json";
/// The schema tag of v1.
pub(crate) const SCHEMA: &str = "nv-stx.supervision-state.v1";

/// What the agent publishes, fixed for this process: the directory and the card's identity. The mode and epoch come
/// with each [`Publisher::publish`].
#[derive(Debug, Clone)]
pub(crate) struct Publisher {
    dir: PathBuf,
    node_id: String,
    management_key_fingerprint: String,
}

impl Publisher {
    /// A publisher writing `<dir>/supervision-state.json` for the card `node_id` (text form) whose management key's
    /// fingerprint display is `management_key_fingerprint`.
    pub(crate) fn new(dir: PathBuf, node_id: String, management_key_fingerprint: String) -> Self {
        Self {
            dir,
            node_id,
            management_key_fingerprint,
        }
    }

    /// The file's path.
    pub(crate) fn path(&self) -> PathBuf {
        self.dir.join(FILE_NAME)
    }

    /// The file's bytes for `state`.
    pub(crate) fn render(&self, state: ModeState) -> Vec<u8> {
        let mut v = serde_json::to_vec_pretty(&json!({
            "schema": SCHEMA,
            "node_id": self.node_id,
            "management_key_fingerprint": self.management_key_fingerprint,
            "mode": state.mode.as_str(),
            "development_epoch": state.epoch.get().to_string(),
            "agent_pid": std::process::id(),
        }))
        .unwrap_or_default();
        v.push(b'\n');
        v
    }

    /// Writes the file for `state`, atomically (module doc).
    ///
    /// # Errors
    /// The I/O error of the create, write, `fsync`, rename or directory `fsync`; the old file is then unchanged.
    pub(crate) fn publish(&self, state: ModeState) -> io::Result<()> {
        write_atomic(&self.dir, FILE_NAME, &self.render(state))
    }

    /// Removes the file (an absent one is fine) and `fsync`s the directory: recovery tooling then sees no proof at all
    /// rather than one naming a state being left (module doc, "Withdrawn first").
    ///
    /// # Errors
    /// The I/O error of the unlink or the directory `fsync`.
    pub(crate) fn withdraw(&self) -> io::Result<()> {
        match std::fs::remove_file(self.path()) {
            Ok(()) => File::open(&self.dir)?.sync_all(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// [`Self::withdraw`], logging a failure; never fails the caller.
    pub(crate) fn withdraw_logged(&self, when: &str) {
        if let Err(e) = self.withdraw() {
            tracing::warn!(
                f.path = %self.path().display(),
                f.when = when,
                error = %e,
                "supervision state not withdrawn; it may name the state being left"
            );
        }
    }

    /// [`Self::publish`], logging the outcome; never fails the caller (module doc, "When").
    pub(crate) fn publish_logged(&self, state: ModeState, when: &str) {
        match self.publish(state) {
            Ok(()) => tracing::info!(
                f.path = %self.path().display(),
                f.mode = state.mode.as_str(),
                f.development_epoch = state.epoch.get(),
                f.when = when,
                "supervision state written"
            ),
            Err(e) => tracing::warn!(
                f.path = %self.path().display(),
                f.mode = state.mode.as_str(),
                f.development_epoch = state.epoch.get(),
                f.when = when,
                error = %e,
                "supervision state not written; recovery tooling refuses the older file"
            ),
        }
    }
}

/// Writes `bytes` to `dir/name` through a temporary file in `dir` (0600), `fsync`, rename and a directory `fsync`.
/// The run marker (`recovery::reconciled`) is written the same way.
pub(crate) fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    let tmp = dir.join(format!(".{name}.{}.tmp", std::process::id()));
    let written = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, dir.join(name))?;
        File::open(dir)?.sync_all()
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

#[cfg(test)]
mod tests {
    use super::*;
    use nv_stx_config::devmode::NodeMode;
    use nv_stx_types::generation::DevelopmentEpoch;
    use serde_json::Value;
    use std::os::unix::fs::PermissionsExt;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "nv-stx-agent-supervision-state-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).unwrap();
        d
    }

    fn state(mode: NodeMode, epoch: u64) -> ModeState {
        ModeState {
            mode,
            epoch: DevelopmentEpoch::new(epoch).unwrap(),
        }
    }

    /// The writer's round trip: what recovery tooling reads back is the card, its key, the mode and the epoch as
    /// decimal text; a later transition replaces the file whole and leaves no temporary file; the file is 0600.
    #[test]
    fn the_file_round_trips_and_a_transition_replaces_it_whole() {
        let d = dir("round-trip");
        let p = Publisher::new(
            d.clone(),
            "nd_00000000000000000000000001".to_owned(),
            "nvfp1:ABCD-EFGH".to_owned(),
        );
        p.publish(state(NodeMode::Development, 3)).unwrap();
        let v: Value = serde_json::from_slice(&std::fs::read(p.path()).unwrap()).unwrap();
        assert_eq!(
            (
                v["schema"].as_str(),
                v["node_id"].as_str(),
                v["management_key_fingerprint"].as_str(),
                v["mode"].as_str(),
                v["development_epoch"].as_str()
            ),
            (
                Some(SCHEMA),
                Some("nd_00000000000000000000000001"),
                Some("nvfp1:ABCD-EFGH"),
                Some("development"),
                Some("3")
            )
        );
        assert_eq!(v["agent_pid"].as_u64(), Some(u64::from(std::process::id())));
        p.publish(state(NodeMode::ProductionIneligible, 4)).unwrap();
        let v: Value = serde_json::from_slice(&std::fs::read(p.path()).unwrap()).unwrap();
        assert_eq!(
            (v["mode"].as_str(), v["development_epoch"].as_str()),
            (Some("production_ineligible"), Some("4"))
        );
        let names: Vec<String> = std::fs::read_dir(&d)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, [FILE_NAME]);
        let mode = std::fs::metadata(p.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Withdraw removes the file, and withdrawing an absent file is not an error.
    #[test]
    fn withdraw_removes_the_file_and_an_absent_one_is_fine() {
        let d = dir("withdraw");
        let p = Publisher::new(d.clone(), "nd_x".to_owned(), "nvfp1:x".to_owned());
        p.publish(state(NodeMode::Development, 2)).unwrap();
        p.withdraw().unwrap();
        assert!(!p.path().exists());
        p.withdraw().unwrap();
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A failed write (the directory is gone) is an error and leaves nothing behind.
    #[test]
    fn a_failed_write_is_an_error() {
        let d = dir("gone");
        std::fs::remove_dir(&d).unwrap();
        let p = Publisher::new(d.clone(), "nd_x".to_owned(), "nvfp1:x".to_owned());
        assert!(p.publish(state(NodeMode::Development, 1)).is_err());
        assert!(!d.exists());
    }
}
