//! S4.18 T2-1d-3b: what storage's `POST N/backups` handler (`crate::scc_metadata::backups`) hands an opened ticket
//! to. The same [`OpenAttempts`] the recovery session's host methods serve (`OpenCheckpoint` adopts only a ticket the
//! kernel recorded here, in the namespace it recorded), and the session's `BuildCheckpoint`, sent on a thread of its
//! own so the route never waits for the build (SEAM-24 §3.6: the kernel dispatches `build_checkpoint` for an
//! on-demand checkpoint).
//!
//! The start makes one [`BackupRuns`] before either side exists, gives its attempts to the host methods and the
//! handle to the handler, and [`BackupRuns::attach`]es the session once it is started. Without a session (no
//! `[recovery_provider]`, or not attached yet) the build is not started: logged, and the ticket's snapshot lease ends
//! it (SEAM-24 INV-BAK-05).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use nv_stx_extension_api::provider_channel::host::DispatchIds;
use nv_stx_types::generation::NamespaceEpoch;
use nv_stx_types::id::BackupPolicyId;
use nv_stx_types::scope::NamespaceScope;

use super::{RecoveryHost, RecoveryHostRef};
use crate::exec::repository_write::OpenAttempts;

/// How long one `BuildCheckpoint` may run: the ticket's snapshot lease (CP-019 `TICKET_LEASE_TTL`, 60 s, never
/// renewed) bounds the build anyway.
pub(crate) const BUILD_DEADLINE: Duration = Duration::from_secs(60);

/// Where an opened ticket goes (the product's is [`BackupRuns`]; tests record).
pub(crate) trait CheckpointStarter: Send + Sync {
    /// The kernel opened `policy`'s ticket in `scope` at `epoch`: the session's `OpenCheckpoint` may adopt it.
    fn opened(&self, policy: BackupPolicyId, scope: NamespaceScope, epoch: NamespaceEpoch);
    /// Sends `BuildCheckpoint` with `body` under `ids`, without waiting for it. `false` when nothing could be sent
    /// (no session); the caller's answer does not change, the ticket expires.
    fn start(&self, body: Vec<u8>, ids: DispatchIds) -> bool;
    /// (S4.18 T5-1) Sends `Export` with `body` under `ids`, without waiting for it; `false` when nothing could be sent
    /// (no session): the export stays `Open` and its snapshot lease ends it. The default sends nothing.
    fn start_export(&self, body: Vec<u8>, ids: DispatchIds) -> bool {
        let _ = (body, ids);
        false
    }
    /// (S4.18 T4-3d) Sends `StageRestore` with `body` under `ids`, without waiting for it, and runs `ended` once the
    /// dispatch is over (answered or failed); `false` when nothing could be sent (no session: `ended` is not run, the
    /// caller ends the lease's liveness itself): the restore stays `Staging` and a new start resumes it. The default
    /// sends nothing.
    fn start_restore_stage(
        &self,
        body: Vec<u8>,
        ids: DispatchIds,
        ended: Box<dyn FnOnce() + Send>,
    ) -> bool {
        let _ = (body, ids, ended);
        false
    }
}

/// (S4.18 T4-3d) How long one `StageRestore` may run: the restore handle's lifetime (ruling Q-4), never renewed.
pub(crate) const STAGE_DEADLINE: Duration = crate::recovery_methods::stage::STAGE_LEASE_TTL;

/// (S4.18 T5-1) How long one `Export` may run: its snapshot lease (CP-019 `EXPORT_LEASE_TTL`, never renewed).
pub(crate) const EXPORT_DEADLINE: Duration = Duration::from_secs(300);

/// The product's [`CheckpointStarter`] (module docs).
#[derive(Debug, Default)]
pub(crate) struct BackupRuns {
    attempts: Arc<OpenAttempts>,
    host: Mutex<RecoveryHostRef>,
}

impl BackupRuns {
    /// The attempts the recovery session's host methods serve.
    pub(crate) fn attempts(&self) -> Arc<OpenAttempts> {
        Arc::clone(&self.attempts)
    }

    /// The started session's handle (weak: the start's own handle still ends it).
    pub(crate) fn attach(&self, host: &RecoveryHost) {
        if let Ok(mut h) = self.host.lock() {
            *h = host.downgrade();
        }
    }

    fn session(&self) -> Option<RecoveryHost> {
        self.host.lock().ok()?.upgrade()
    }
}

impl CheckpointStarter for BackupRuns {
    fn opened(&self, policy: BackupPolicyId, scope: NamespaceScope, epoch: NamespaceEpoch) {
        self.attempts.kernel_opened(policy, scope, epoch);
    }

    fn start(&self, body: Vec<u8>, ids: DispatchIds) -> bool {
        let Some(host) = self.session() else {
            tracing::warn!(
                "recovery: no CP-005 session to build the opened checkpoint; its lease ends it"
            );
            return false;
        };
        let spawned = std::thread::Builder::new()
            .name("storage-backup-build".to_owned())
            .spawn(move || match host.build_checkpoint(&body, ids, BUILD_DEADLINE) {
                Ok(r) if r.status.is_empty() => {
                    tracing::info!("recovery: the on-demand checkpoint build answered");
                }
                Ok(r) => {
                    tracing::warn!(status = %r.status, "recovery: the on-demand checkpoint build refused");
                }
                Err(e) => {
                    tracing::warn!(err.code = e.code_name(), error = ?e, "recovery: the on-demand checkpoint build failed");
                }
            });
        if let Err(e) = spawned {
            tracing::error!(error = %e, "recovery: the build thread did not start; the ticket's lease ends it");
            return false;
        }
        true
    }

    fn start_export(&self, body: Vec<u8>, ids: DispatchIds) -> bool {
        let Some(host) = self.session() else {
            tracing::warn!(
                "recovery: no CP-005 session to run the opened export; its lease ends it"
            );
            return false;
        };
        // the kernel closes the export when CP-005 puts its manifest (`recovery_methods::export`); the answer is logged
        let spawned = std::thread::Builder::new()
            .name("storage-backup-export".to_owned())
            .spawn(move || match host.export(&body, ids, EXPORT_DEADLINE) {
                Ok(r) if r.status.is_empty() => tracing::info!("recovery: the export answered"),
                Ok(r) => tracing::warn!(status = %r.status, "recovery: the export refused"),
                Err(e) => {
                    tracing::warn!(err.code = e.code_name(), error = ?e, "recovery: the export failed");
                }
            });
        if let Err(e) = spawned {
            tracing::error!(error = %e, "recovery: the export thread did not start; its lease ends it");
            return false;
        }
        true
    }

    fn start_restore_stage(
        &self,
        body: Vec<u8>,
        ids: DispatchIds,
        ended: Box<dyn FnOnce() + Send>,
    ) -> bool {
        let Some(host) = self.session() else {
            tracing::warn!(
                "recovery: no CP-005 session to stage the started restore; it stays staging"
            );
            return false;
        };
        // the kernel's stage methods write the record (`recovery_methods::stage`); CP-005's answer is only logged
        let spawned = std::thread::Builder::new()
            .name("storage-restore-stage".to_owned())
            .spawn(move || {
                match host.stage_restore(&body, ids, STAGE_DEADLINE) {
                    Ok(r) if r.status.is_empty() => {
                        tracing::info!("recovery: the restore stage answered");
                    }
                    Ok(r) => tracing::warn!(status = %r.status, "recovery: the restore stage refused"),
                    Err(e) => {
                        tracing::warn!(err.code = e.code_name(), error = ?e, "recovery: the restore stage failed");
                    }
                }
                ended();
            });
        if let Err(e) = spawned {
            tracing::error!(error = %e, "recovery: the restore stage thread did not start; it stays staging");
            return false;
        }
        true
    }
}
