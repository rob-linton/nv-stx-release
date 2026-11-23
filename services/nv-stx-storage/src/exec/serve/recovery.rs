//! (S4.18 T2-1c-2) The exec server's `nv-stx.recovery.v1` host methods (`crate::recovery_methods`): the repository
//! writer over this server's own publication handles (the PUT arm's publisher, sealer, reclaimer, metering and index
//! feed) and its metadata authority, with one set of open attempts per process.

use std::sync::Arc;

use nv_stx_types::artifact::ArtifactDigest;

use super::{ExecHost, ExecSource};
use crate::exec::repository_write::{OpenAttempts, RepositoryWriter};
use crate::recovery_host::RecoveryMethods;
use crate::recovery_methods::seal::BackupSealer;
use crate::recovery_methods::{BlockingWriter, StorageRecoveryMethods};

impl<S: ExecSource> ExecHost<S> {
    /// The host methods CP-005's session serves: `development` is storage's own development switch, read on every
    /// write (a `DevelopmentLoopback` destination only while it is on), `release` the admitted CP-005 release (A1), `sealer` the svc
    /// leaf's seal signer (`None`: every proposal is refused, never sealed unsigned). (S4.18 T2-1d-3b) `attempts` are
    /// the process's one set, shared with `POST N/backups`, which records the tickets the kernel opens into it.
    /// (S4.18 T4-3d) `clock` is storage's synced kernel clock for restore handles (SEAM-06 OD-LK-25, restore-handle
    /// issuance and expiry only); `None` where none exists (a bed), and every stage method is then refused. (A
    /// `backup-loopback` build) `authz` are the host's admitted authorization providers the restore read path decides
    /// with, through this server's repository read. (S4.18 T4-3f-2b) `starter` sends the automatic re-drive's
    /// `StageRestore` (`POST N/backups`'s session runs; `None`: a stalled staging restore is not dispatched again).
    #[allow(
        clippy::too_many_arguments,
        reason = "the start's recovery inputs, each its own seam (S4.18 T4-3f-2b adds the re-drive's starter)"
    )]
    pub(crate) fn recovery_methods(
        &self,
        development: crate::scc_metadata::backup_policy::BackupDevelopment,
        release: [u8; 32],
        sealer: Option<BackupSealer>,
        attempts: Arc<OpenAttempts>,
        clock: Option<Arc<dyn crate::recovery_methods::stage::StageClock>>,
        starter: Option<Arc<dyn crate::recovery_host::runs::CheckpointStarter>>,
        #[cfg(feature = "backup-loopback")] authz: Option<
            nv_stx_cp_019_tikv_metadata::lb_adapter::AuthzProviders,
        >,
    ) -> Arc<dyn RecoveryMethods> {
        let writer = Arc::new(RepositoryWriter {
            meta: self.meta.clone(),
            reads: Arc::clone(&self.reads),
            data: Arc::clone(&self.data),
            service: self.service,
            keys: self.keys.clone(),
            limits: self.limits,
            sealer: Arc::clone(&self.sealer),
            index: self.index.clone(),
            reclaim: Arc::clone(&self.reclaim),
            stamp: self.stamp,
            bench: self.bench.clone(),
            metering: self.metering,
            development,
            admitted: Arc::clone(&self.admitted),
            cluster: self.cluster,
            node: *self.service.issuer.node.as_bytes(),
            boot_epoch: self.s1_boot.unwrap_or(0),
            executions: Arc::clone(&self.executions),
        });
        let sealer = sealer.map(Arc::new);
        // S4.18 T5-1: the export methods in front of the checkpoint methods, over the same writer and seal signer
        let export = crate::recovery_methods::export::ExportMethods {
            port: BlockingWriter {
                rt: self.rt.clone(),
                writer: Arc::clone(&writer),
            },
            sealer: sealer.clone(),
            exports: crate::recovery_methods::export::open_exports(),
        };
        // S4.18 T4-3d: the restore stage methods in front of both, served only to an admitted session
        let stages = crate::recovery_methods::stage::StageMethods {
            port: crate::recovery_methods::stage::product::ProductStages {
                writer: BlockingWriter {
                    rt: self.rt.clone(),
                    writer: Arc::clone(&writer),
                },
                source: self.source.clone(),
                // SEAM-14 INV-AUZ-62: the restore read path decides with the admitted release only, as repository.get
                #[cfg(feature = "backup-loopback")]
                reads: crate::recovery_methods::stage::product::RestoreReads {
                    reader: self.repository_reader(),
                    authz,
                },
            },
            clock,
            stages: crate::recovery_methods::stage::open_stages(),
            redrive: std::sync::Mutex::default(),
            restart: std::sync::Mutex::default(),
            foreign: std::sync::Mutex::default(),
        };
        // S4.18 T4-3f-2b (operator q134): the automatic re-drive of this process's stalled restores, for as long as
        // the session's host methods live
        let stages = Arc::new(stages);
        crate::recovery_methods::stage::spawn_redrive(&stages, starter);
        Arc::new(crate::recovery_methods::stage::WithStages {
            base: crate::recovery_methods::export::WithExports {
                base: StorageRecoveryMethods::new(
                    attempts,
                    BlockingWriter {
                        rt: self.rt.clone(),
                        writer,
                    },
                    ArtifactDigest(release),
                    sealer,
                ),
                export,
            },
            stages,
        })
    }
}
