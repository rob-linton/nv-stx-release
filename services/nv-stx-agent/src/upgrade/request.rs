//! The agent's writer of the core updater's request (SEAM-19 §3.6 queue protocol, §3.18): what
//! `nv-stx-helper core-update --queue /run/nv-stx/updater/queue` reads (#1323, `nv_stx_config::core_update`).
//!
//! The manifest it carries is the one kept beside the staged tree (`staged/<digest>.manifest.json`, re-checked against
//! the artifact digest by `staged_manifest::read`); the caller gates on the staged record's eligibility first, and the
//! updater binds the same bytes to the same digest again. The file is written as the updater reads it: a
//! `<request_id>.json.tmp` (which the updater skips) created 0600 without following a symlink, synced, then renamed to
//! `<request_id>.json` in one step, and the directory synced. The agent's upgrade start (the `0x8041` record whose
//! sequence and epoch the request names) calls this: `PackageHost::start_core_update`, behind the local `core update`
//! verb, only for a staged record that is served, eligible and a core, and a plan whose every check passed (WP-D1-03).

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use nv_stx_config::core_update::{CoreUpdateRequest, RequestInvalid};
use nv_stx_types::ArtifactDigest;
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::{NodeId, OperationId};

use crate::mgmt::package::staged_manifest::{self, ManifestError};

/// What the request names besides the artifact's manifest.
#[derive(Clone, Debug)]
pub(crate) struct CoreUpdate {
    pub(crate) request_id: OperationId,
    pub(crate) node_id: NodeId,
    pub(crate) journal_seq: u64,
    pub(crate) expected_development_epoch: DevelopmentEpoch,
    pub(crate) upgrade_id: OperationId,
    pub(crate) artifact: ArtifactDigest,
}

/// Why no request was queued. Nothing is left in the queue in any of these cases.
#[derive(Debug)]
pub(crate) enum QueueError {
    /// The artifact has no usable kept manifest (missing, too large, or not its digest's bytes).
    Manifest(ManifestError),
    /// The request does not encode.
    Request(RequestInvalid),
    /// The queue file could not be written.
    Io(io::Error),
}

/// Queues `u` for the core updater in `queue` with the manifest kept in `staged`; returns the queued file's path.
pub(crate) fn queue_core_update(
    queue: &Path,
    staged: &Path,
    u: &CoreUpdate,
) -> Result<PathBuf, QueueError> {
    let manifest = staged_manifest::read(staged, &u.artifact).map_err(QueueError::Manifest)?;
    let req = CoreUpdateRequest {
        request_id: u.request_id,
        node_id: u.node_id,
        journal_seq: u.journal_seq,
        expected_development_epoch: u.expected_development_epoch,
        upgrade_id: u.upgrade_id,
        artifact: u.artifact,
        manifest,
    };
    let bytes = req.to_bytes().map_err(QueueError::Request)?;
    let dest = queue.join(req.file_name());
    let tmp = queue.join(format!("{}.tmp", req.file_name()));
    let written = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, &dest)?;
        File::open(queue)?.sync_all()
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(QueueError::Io(e));
    }
    Ok(dest)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)] // test module; SEAM-01 §3.11
    use super::*;
    use nv_stx_package::sha256;
    use std::os::unix::fs::PermissionsExt;

    struct Scratch(PathBuf);
    impl Scratch {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "nvstx-core-update-req-{tag}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(p.join("staged")).unwrap();
            std::fs::create_dir_all(p.join("queue")).unwrap();
            Scratch(p)
        }
        fn staged(&self) -> PathBuf {
            self.0.join("staged")
        }
        fn queue(&self) -> PathBuf {
            self.0.join("queue")
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const MANIFEST: &[u8] = br#"{"artifact_kind":"core","name":"nv-stx-core"}"#;

    fn update(artifact: ArtifactDigest) -> CoreUpdate {
        CoreUpdate {
            request_id: "op_01h00000000000000000000001".parse().unwrap(),
            node_id: "nd_01h00000000000000000000000".parse().unwrap(),
            journal_seq: 7,
            expected_development_epoch: "1".parse().unwrap(),
            upgrade_id: "op_01h00000000000000000000002".parse().unwrap(),
            artifact,
        }
    }

    fn entries(d: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(d)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    /// The request the updater reads back names the staged artifact with exactly its kept, verified manifest.
    #[test]
    fn a_staged_artifact_is_queued_with_its_verified_manifest() {
        let s = Scratch::new("ok");
        let dg = ArtifactDigest(sha256(MANIFEST));
        staged_manifest::write(&s.staged(), &dg, MANIFEST, "u1").unwrap();
        let path = queue_core_update(&s.queue(), &s.staged(), &update(dg)).unwrap();
        assert_eq!(entries(&s.queue()), ["op_01h00000000000000000000001.json"]);
        let back = CoreUpdateRequest::parse(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(back.manifest, MANIFEST);
        assert_eq!(back.artifact, dg);
        assert_eq!(back.journal_seq, 7);
        assert_eq!(back.file_name(), "op_01h00000000000000000000001.json");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    /// A manifest that is missing or no longer hashes to the digest queues nothing.
    #[test]
    fn a_missing_or_altered_manifest_queues_nothing() {
        let s = Scratch::new("deny");
        let dg = ArtifactDigest(sha256(MANIFEST));
        assert!(matches!(
            queue_core_update(&s.queue(), &s.staged(), &update(dg)),
            Err(QueueError::Manifest(ManifestError::Missing))
        ));
        staged_manifest::write(&s.staged(), &dg, MANIFEST, "u1").unwrap();
        std::fs::write(
            staged_manifest::path(&s.staged(), &dg),
            br#"{"artifact_kind":"core","name":"other"}"#,
        )
        .unwrap();
        assert!(matches!(
            queue_core_update(&s.queue(), &s.staged(), &update(dg)),
            Err(QueueError::Manifest(ManifestError::DigestMismatch))
        ));
        assert!(entries(&s.queue()).is_empty());
    }
}
