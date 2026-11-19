//! S3.4 T7 follow-up M1 (WP-D2-04 task 7; SEAM-16 §3.25, SEAM-25 §9 DEV-2): storage's plugin-work producer. The broker's
//! [`PluginMeters`] (`nv_stx_extension::broker::meters`, an `ExtensionHost` producer) is built only when the bed's
//! `[metering]` table supplies an installed producer assignment, and attached to the one worker supervisor storage
//! builds (`crate::exec::put_admit::supervised`, `[dev_worker]`). Bed `dev-worker` builds only. nv-stx-lb's bed-only
//! `LbRelay` producer (`nv-stx-lb::pipeline::metering`) is the pattern.
//!
//! Owner rulings (SEAM-25 and SEAM-18 owner nv-stx3), as #3050 applies them in the broker:
//! - B1: metering stays disabled. Every sealed checkpoint is logged and released by `discard_unappended`, never
//!   appended: storage has no append path for this producer and `[metering]` has no `append` key. `[billing]
//!   metering_enabled` does not change it.
//! - B2 (as amended 19 November 2026): no producer without an assigned `ProducerId`, taken from the bed's `[metering]`
//!   key in a bed build, or from the cluster's TelemetryAssignment `0x11` `producers[]` in a product build ([`product`]),
//!   never from local configuration, a plugin or a request. Without one no [`PluginMeters`] is built and nothing is
//!   counted. The ID is taken as assigned, never derived.
//! - B3-B6: the broker's (`PluginMeters`): forced seals, `seq` per (producer, epoch, namespace), a cut every
//!   [`CHECKPOINT_PERIOD_MS`] of monotonic time (`time_quality = unqualified`), one INFO line per sealed checkpoint.
//!
//! The producer exists only where the supervisor does, and storage builds the supervisor only beside the bed's META
//! host, whose C2 gate (`crate::meta_host::verified_domain`) has already refused any domain but one `dev-*` trust
//! domain: the assignment, as the lb's, is never used outside a development trust domain.
//!
//! The epoch: before its first count the producer reads `<runtime_dir>/producers/nvstx-storage/boot-seq`, takes the
//! next value (`next_boot_seq`: missing, garbage or a wrap restart at 1 with `reset_seen`), writes it to a temporary
//! file, `fdatasync`s it, renames it over `boot-seq` and `fsync`s the directory (SEAM-18 §3.18), as the lb does under
//! its own account directory. nv-stx-telemetry holds only the pure half of that rule and the lb's file half is private
//! to its binary, so [`next_boot`] is a local copy of the lb's.

use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::Path;
#[cfg(feature = "dev-worker")]
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use nv_stx_billing::producer::{CHECKPOINT_PERIOD_MS, ProducerEpoch};
use nv_stx_extension::broker::meters::PluginMeters;
use nv_stx_telemetry::producer::next_boot_seq;

#[cfg(feature = "dev-worker")]
use crate::config::MeteringConfig;
use nv_stx_cp_019_tikv_metadata::infra_assign::AssignmentStore;
use nv_stx_types::id::{NodeId, ProducerId};

/// SEAM-19 §3.9: storage's producer account directory under `producers/` (the bed's; the product's is
/// [`PRODUCT_STATE_DIR`]).
#[cfg(feature = "dev-worker")]
pub(crate) const ACCOUNT: &str = "nvstx-storage";
/// SEAM-18 §3.18: the counter file.
pub(crate) const BOOT_SEQ_FILE: &str = "boot-seq";
/// The temporary file it is written through (a leftover one is never read).
const BOOT_SEQ_TMP: &str = "boot-seq.tmp";
/// The longest `boot-seq` file read (a `u32` and a newline fit many times over).
const BOOT_SEQ_MAX: u64 = 64;

/// A product node's producer state directory (SEAM-19 §3.9, as nv-stx-lb's `/var/lib/nv-stx/producers/nvstx-lb`).
pub(crate) const PRODUCT_STATE_DIR: &str = "/var/lib/nv-stx/producers/nvstx-storage";

/// The bed's producer state directory: `<runtime_dir>/producers/nvstx-storage`.
#[cfg(feature = "dev-worker")]
pub(crate) fn bed_state_dir(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("producers").join(ACCOUNT)
}

/// The next `boot_seq` and `reset_seen` for a producer whose counter lives in `dir`, written durably before it is
/// returned (module documentation; nv-stx-lb's `pipeline::metering::next_boot`).
///
/// # Errors
/// The directory cannot be created or is a symlink, or the new value cannot be written durably.
pub(crate) fn next_boot(dir: &Path) -> io::Result<(u32, bool)> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    if !std::fs::symlink_metadata(dir)?.is_dir() {
        return Err(io::Error::other(
            "the producer directory is a symlink or not a directory",
        ));
    }
    let nofollow = rustix::fs::OFlags::NOFOLLOW.bits().cast_signed();
    let path = dir.join(BOOT_SEQ_FILE);
    // missing or unreadable is a reset (SEAM-18 §3.18), never a refusal
    let prev = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nofollow)
        .open(&path)
        .ok()
        .and_then(|f| {
            let mut s = String::new();
            f.take(BOOT_SEQ_MAX).read_to_string(&mut s).ok().map(|_| s)
        });
    let (boot_seq, reset_seen) = next_boot_seq(prev.as_deref());
    let tmp = dir.join(BOOT_SEQ_TMP);
    // a leftover temporary file (a crash between write and rename) is removed, never reused: its mode and owner are
    // not ours to trust, and the new one is created fresh at 0600
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(nofollow)
            .open(&tmp)?;
        f.write_all(format!("{boot_seq}\n").as_bytes())?;
        f.sync_data()?;
    }
    std::fs::rename(&tmp, &path)?;
    std::fs::File::open(dir)?.sync_all()?;
    Ok((boot_seq, reset_seen))
}

/// The producer `producer_id` at `producer_index`, its epoch from the counter in `state_dir` and a fresh boot nonce. Not
/// started: see [`started`].
///
/// # Errors
/// The counter cannot be read and written durably, the nonce cannot be drawn, or the counter set refuses the producer.
pub(crate) fn open(
    producer_id: ProducerId,
    producer_index: u16,
    state_dir: &Path,
) -> io::Result<PluginMeters> {
    let (boot_seq, reset_seen) = next_boot(state_dir)?;
    let mut nonce = [0u8; 4];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| io::Error::other("entropy"))?;
    let epoch = ProducerEpoch {
        boot_seq,
        boot_nonce: u32::from_be_bytes(nonce),
    };
    PluginMeters::new(producer_id, producer_index, epoch, reset_seen)
        .map_err(|e| io::Error::other(e.code()))
}

/// The started producer of the bed's assignment `m` under `runtime_dir` ([`bed_state_dir`]) ([`started`]).
#[cfg(feature = "dev-worker")]
pub(crate) fn start(m: &MeteringConfig, runtime_dir: &Path) -> Option<Arc<PluginMeters>> {
    started(m.producer_id, m.producer_index, &bed_state_dir(runtime_dir))
}

/// S3.4 (SEAM-25 owner ruling B2 as amended, 19 November 2026): a product node's producer. Its `ProducerId` is the one
/// the cluster's TelemetryAssignment `0x11` records hold for `(node, ExtensionHost, 0)`, recorded by CP-019's record half
/// on the first start (`own_extension_host_producer`, minted by the storage kernel, [`crate::meter_log::StorageProducerIssuer`])
/// and answered as stored on every later one; `node` is the verified product identity's, never configuration. Fail
/// closed (owner condition (3)): when the family cannot be read, is past its bound or still races, there is no producer
/// (`None`, nothing is counted), with one WARN naming the code only; never a retry loop and never a local ID. The epoch
/// counter lives in `state_dir` ([`PRODUCT_STATE_DIR`]), so `seq` is never reused across restarts.
pub(crate) async fn product<S: AssignmentStore + ?Sized>(
    store: &S,
    node: &NodeId,
    state_dir: &Path,
) -> Option<Arc<PluginMeters>> {
    let (producer_id, producer_index) = assigned(store, node).await?;
    let meters = started(producer_id, producer_index, state_dir)?;
    tracing::info!(
        scope = "node",
        producer_kind = "ExtensionHost",
        "plugin metering: the product producer is assigned (sealed checkpoints are inspected, not appended)"
    );
    Some(meters)
}

/// The `(ProducerId, index)` the cluster's TelemetryAssignment records hold for `(node, ExtensionHost, 0)`, recorded on
/// the first ask ([`product`]'s rules); `None`, with its one WARN, when there is none.
pub(crate) async fn assigned<S: AssignmentStore + ?Sized>(
    store: &S,
    node: &NodeId,
) -> Option<(ProducerId, u16)> {
    match nv_stx_cp_019_tikv_metadata::own_producer::own_extension_host_producer(
        store,
        &crate::meter_log::StorageProducerIssuer,
        node,
    )
    .await
    {
        Ok(a) => Some((a.producer_id, a.producer_index)),
        Err(e) => {
            // SEAM-25 INV-BIL-04 (owner condition (3)): no assignment, no producer: nothing is counted, never guessed
            tracing::warn!(
                scope = "node",
                code = %e.code(),
                "plugin metering: no ExtensionHost producer is assigned to this node; plugin calls are not counted"
            );
            None
        }
    }
}

/// The started producer `producer_id` at `producer_index` with its counter in `state_dir`, its period task cutting
/// every [`CHECKPOINT_PERIOD_MS`]. Metering is disabled (B1), so a producer that cannot start is a warning and storage
/// serves, and counts nothing, without it (`None`), as the lb does.
pub(crate) fn started(
    producer_id: ProducerId,
    producer_index: u16,
    dir: &Path,
) -> Option<Arc<PluginMeters>> {
    let meters = match open(producer_id, producer_index, dir) {
        Ok(p) => Arc::new(p),
        Err(e) => {
            tracing::warn!(
                scope = "node",
                error = %e,
                dir = ?dir,
                "plugin metering: the producer cannot start; storage serves without it (nothing is counted)"
            );
            return None;
        }
    };
    let period =
        Duration::from_millis(u64::try_from(CHECKPOINT_PERIOD_MS).unwrap_or(60_000).max(1));
    match meters.spawn_period(period) {
        Ok(()) => Some(meters),
        Err(e) => {
            tracing::warn!(
                scope = "node",
                error = %e,
                "plugin metering: the period task cannot start; storage serves without a producer"
            );
            None
        }
    }
}

/// The graceful end: the `final` checkpoints of every namespace seen, sealed, logged and released unappended (B1;
/// SEAM-25 §3.9 rule 3). After the listeners are closed; a no-op after the first drain.
pub(crate) fn drain(meters: &PluginMeters) {
    let sealed = meters.drain();
    tracing::info!(
        scope = "node",
        producer_kind = "ExtensionHost",
        checkpoints = sealed.len(),
        "plugin metering: the final checkpoints are sealed (inspected, not appended)"
    );
}

#[cfg(all(test, feature = "dev-worker"))]
mod tests;

#[cfg(test)]
#[path = "plugin_metering/product_tests.rs"]
mod product_tests;
