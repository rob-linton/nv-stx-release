//! s39cp8 (bed only): the binding resolver of a bed storage. A bed has no `nv-stx-helper` and no worker slot units, so
//! its resolver reads the release trees a kit staged under `[dev_resolver] releases` (`ReleaseTree::bed`, the product
//! rules with the bed's uid as owner) and runs each binding's worker as a local child of this process under this
//! process's own uid (`LocalDevLauncher::for_release`, peer uid `getuid()`): never systemd, never another uid. Local
//! launch, not isolation evidence (the extension's local development launch).
//!
//! Compiled only in a bed build with `dev-failpoints` and `dev-worker` (the gate on `mod bed;`), never in a release
//! set. Each launch logs [`BED_SLOT_LAUNCH_MARKER`]; `xtask`'s `service_nvx::check_dist` refuses any role binary
//! holding those bytes, so the shipped artifact itself shows this module is not in it.

use std::path::PathBuf;
use std::sync::Arc;

use nv_stx_extension::broker::meters::PluginMeters;
use nv_stx_extension::sandbox::unit_launch::PinnedExecutable;
use nv_stx_extension::supervisor::{
    BindingConfigOffer, LiveWorker, LocalDevLauncher, WorkerKey, WorkerLauncher,
};
use nv_stx_extension_api::errors::ExtError;

use super::{Resolver, SlotLaunch, StateGrant, grant_of};
use crate::config::DevResolverConfig;
use crate::releases::ReleaseTree;

/// Logged on every bed launch. Byte for byte `xtask::service_nvx::BED_SLOT_LAUNCH_MARKER` (pinned by xtask's tests):
/// a role binary that holds it is refused for release. Nothing else may contain it.
pub(crate) const BED_SLOT_LAUNCH_MARKER: &str = "BED_SLOT_LAUNCH_MARKER 6f1c2b7e-93d4-4a58-b0e2-5c8a71d94f36: local launch, not isolation evidence";

/// The bed's slots: synthetic slot numbers, each only the name of its scratch directory `<scratch>/slot-<n>/`, never a
/// uid.
pub(crate) struct BedSlots {
    scratch: PathBuf,
}

/// One slot's local launcher, logging each launch.
struct BedLauncher {
    slot: u32,
    inner: LocalDevLauncher,
}

impl WorkerLauncher for BedLauncher {
    fn launch(
        &self,
        key: &WorkerKey,
        config: &BindingConfigOffer,
    ) -> Result<Box<dyn LiveWorker>, ExtError> {
        let w = self.inner.launch(key, config)?;
        tracing::warn!(
            marker = BED_SLOT_LAUNCH_MARKER,
            slot = self.slot,
            pid = w.pid(),
            generation = key.generation,
            development_only = true,
            "bed resolver: a binding worker started as a local child under this process's uid (local launch, not \
             isolation evidence)"
        );
        Ok(w)
    }
}

impl SlotLaunch for BedSlots {
    fn launcher(
        &self,
        slot: u32,
        exe: PinnedExecutable,
        capabilities: &[String],
        state: Option<StateGrant>,
    ) -> Result<Box<dyn WorkerLauncher>, ExtError> {
        let refused = |what: &str, e: &dyn std::fmt::Display| {
            tracing::error!(slot, error = %e, "bed resolver: {what} (local launch, not isolation evidence)");
            ExtError::ProviderUnavailable
        };
        let dir = self.scratch.join(format!("slot-{slot}"));
        std::fs::create_dir_all(&dir).map_err(|e| refused("no scratch directory", &e))?;
        // SEAM-16 INV-EXT-59: the launcher serves only this release (INV-EXT-29), its bytes checked against their
        // files[] entry on the executed descriptor; the worker's peer uid is this process's (local child)
        let inner = LocalDevLauncher::for_release(exe, dir)
            .map_err(|e| refused("no launching thread", &e))?
            .with_capabilities(capabilities.to_vec());
        // SEAM-16 INV-EXT-14: the host grant is the granted set only (the release's requests the operator names)
        let inner = match grant_of(capabilities, None, state) {
            Some(g) => inner.with_grants(g),
            None => inner,
        };
        Ok(Box::new(BedLauncher { slot, inner }))
    }
}

/// The bed resolver of `cfg` (module doc), counting in `meters`, minting bound gates' receipts on `node`.
pub(crate) fn bed_resolver(
    cfg: &DevResolverConfig,
    meters: Option<Arc<PluginMeters>>,
    node: Option<nv_stx_types::id::NodeId>,
) -> Resolver {
    with_slots(
        cfg,
        Arc::new(BedSlots {
            scratch: cfg.scratch.clone(),
        }),
        meters,
        node,
    )
}

fn with_slots(
    cfg: &DevResolverConfig,
    slots: Arc<dyn SlotLaunch>,
    meters: Option<Arc<PluginMeters>>,
    node: Option<nv_stx_types::id::NodeId>,
) -> Resolver {
    tracing::warn!(
        development_only = true,
        releases = %cfg.releases.display(),
        "bed resolver: bound buckets run their release's worker as a local child (local launch, not isolation \
         evidence)"
    );
    let owner = rustix::process::getuid().as_raw();
    // synthetic slot numbers from 0 (the resolver takes at most MAX_WORKERS)
    let r = Resolver::new(
        Arc::new(ReleaseTree::bed(&cfg.releases, owner)),
        slots,
        0u32..,
    )
    .with_operator_grant(cfg.capabilities.clone())
    .with_meters(meters);
    match node {
        Some(n) => r.with_node(n),
        None => r,
    }
}

#[cfg(test)]
mod tests;
