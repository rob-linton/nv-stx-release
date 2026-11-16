//! The node's accelerator capability report storage holds for the agent (S4.13 slice 1, WP-D3-13 task 1; SEAM-17
//! §3.21.1 `CapabilityQuery`/`CapabilityReport`; the SEAM-17/19 owner's rulings R32 and R32a).
//!
//! - **Once, at start.** [`activation`] runs before the supervisor channel is served and its [`Held`] answer is kept
//!   for the process's life (an `Arc` in the SCC launch). A `CapabilityQuery` is answered from it; it never runs
//!   discovery again and never touches hardware (R32a rule 1).
//! - **With CP-015** (feature `provider-cp-015`), S4.13 slice 2 (the SEAM-19 owner's ruling R34 of nv-stx3 and the
//!   SEAM-16 owner's ruling R-S413-2b of nv-stx6, 16 November 2026):
//!   - no `accelerators.shim_release` in the configuration: `discovery::activate` with no source, the explicit absent
//!     answer; the agent's admitted-native document is never read;
//!   - a selected release: the agent's `admitted-native.json` beside `--config` ([`source`]) is opened without
//!     following a symlink and trusted only when the open descriptor's owner is neither this process's uid nor the
//!     overflow uid and it is not group- or world-writable (R-S413-2b condition 6). It must parse, name the selected
//!     release (`selected`) and this process's configuration generation (`config_generation`); CP-015's
//!     `discovery::admitted_artifact` then builds the `AdmittedArtifact` from it alone (condition 8), under the
//!     native-dependency store's `nvidia-shim` root, and its source is activated. Any refusal, a missing or malformed
//!     document included, is [`Held::Unavailable`] with one `warn!` naming why: 503 at the agent, never absent and never
//!     a default path (R34 (3), R32a rule 2).
//! - **Without CP-015** (the generic build): the explicit absent answer directly; no CP-015 code is linked.
//! - **Unknown is not absent.** A configured source that failed is [`Held::Unavailable`]: storage sends nothing for the
//!   query and closes the session, so the agent answers 503, never absent (R32a rule 2).

use std::sync::Arc;

use nv_stx_mgmt_api::scc::CapabilityReport;

/// What storage answers a `CapabilityQuery` with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Held {
    /// The explicit absent answer (no CP-015, or no discovery source).
    Absent {
        /// When it was decided (Unix milliseconds; display only).
        reported_at_ms: u64,
    },
    /// The report CP-015 made at activation, within the SCC bounds.
    #[cfg_attr(
        not(feature = "provider-cp-015"),
        allow(
            dead_code,
            reason = "a generic build links no CP-015, so only its tests hold a report"
        )
    )]
    Observed(CapabilityReport),
    /// A configured source failed: no answer.
    Unavailable,
}

impl Held {
    /// The `CapabilityReport` to send, or `None` when storage holds no definite answer (the session is closed instead).
    pub(crate) fn answer(&self) -> Option<CapabilityReport> {
        match self {
            Self::Absent { reported_at_ms } => Some(CapabilityReport::absent(*reported_at_ms)),
            Self::Observed(r) => Some(r.clone()),
            Self::Unavailable => None,
        }
    }
}

/// The held answer of CP-015's discovery, computed once at start for this node in `mode` with storage's configuration
/// `cfg` (module docs). The start runs [`activation`], which also gives the ownership state; the tests ask this alone.
#[cfg(test)]
pub(crate) fn at_activation(
    node: nv_stx_types::id::NodeId,
    mode: nv_stx_config::devmode::NodeMode,
    cfg: &crate::config::StorageConfig,
) -> Arc<Held> {
    activation(node, mode, cfg).0
}

/// [`at_activation`] with the ownership state the activation's devices are claimed under (S4.13 slice 5b,
/// `crate::ownership`): an observed CP-015 activation keeps its native context and its discovered devices for the
/// claims; every other outcome (and the generic build) holds the view with nothing to claim.
#[cfg(feature = "provider-cp-015")]
pub(crate) fn activation(
    node: nv_stx_types::id::NodeId,
    mode: nv_stx_config::devmode::NodeMode,
    cfg: &crate::config::StorageConfig,
) -> (Arc<Held>, Arc<crate::ownership::Ownership>) {
    use nv_stx_cp_015_nvidia_transport::claim::DeviceClaims;
    use nv_stx_cp_015_nvidia_transport::discovery;
    let (held, retained) = activated(node, mode, cfg);
    // S4.13 slice 5b: discovery's own open/close probe stays as it is; the claims are later opens on the same context,
    // each under an ownership proof (crate::ownership)
    let claimer = retained.map(|r: discovery::Retained| {
        let devices = r.devices.into_iter().map(|d| (d.name, d.pci_bdf)).collect();
        Box::new(crate::ownership::Cp015Claims(DeviceClaims::new(
            r.context, devices,
        ))) as Box<dyn crate::ownership::Claimer>
    });
    (held, Arc::new(crate::ownership::Ownership::new(claimer)))
}

/// The held answer and what an observed activation keeps (`discovery::Retained`).
#[cfg(feature = "provider-cp-015")]
fn activated(
    node: nv_stx_types::id::NodeId,
    mode: nv_stx_config::devmode::NodeMode,
    cfg: &crate::config::StorageConfig,
) -> (
    Arc<Held>,
    Option<nv_stx_cp_015_nvidia_transport::discovery::Retained>,
) {
    use nv_stx_cp_015_nvidia_transport::discovery;
    let mode = cp015_mode(mode);
    let Some(selected) = cfg.shim_release else {
        // no shim selected: the definite absent answer; the admitted-native document is never read
        return (
            Arc::new(held_of(discovery::activate(None, node, mode))),
            None,
        );
    };
    let root = std::path::Path::new(nv_stx_mgmt_api::service_upgrade::NATIVE_DEPS_ROOT)
        .join(nv_stx_config::admitted_native::SHIM_NAME);
    match source(
        selected,
        cfg.generation,
        cfg.admitted_native.as_deref(),
        nv_stx_net::proc_ids::current(),
        mode,
        &root,
    ) {
        Ok(src) => {
            let (d, retained) = discovery::activate_retained(Some(&src), node, mode);
            (Arc::new(held_of(d)), retained)
        }
        Err(reason) => {
            tracing::warn!(
                reason,
                release = %selected,
                f.config_generation = cfg.generation,
                "storage: the selected shim release is not admitted (agent's admitted-native document); the \
                 accelerator report is unavailable (503 at the agent), never absent"
            );
            (Arc::new(Held::Unavailable), None)
        }
    }
}

/// CP-015's mode for the node's: only Development runs the development admission; every other mode is Production's
/// (fail closed).
#[cfg(feature = "provider-cp-015")]
fn cp015_mode(
    mode: nv_stx_config::devmode::NodeMode,
) -> nv_stx_cp_015_nvidia_transport::discovery::NodeMode {
    use nv_stx_cp_015_nvidia_transport::discovery::NodeMode;
    if mode == nv_stx_config::devmode::NodeMode::Development {
        NodeMode::Development
    } else {
        NodeMode::Production
    }
}

/// Whether storage may trust the admitted-native document whose open descriptor has permission bits `mode` and owner
/// `owner`, under this process's `ids` (R-S413-2b condition 6): the agent (or root) writes it and storage cannot, so
/// the owner is neither this process's uid nor the overflow uid (an unmapped owner proves nothing, and neither does
/// any owner while this process's own uid is unmapped), and no group or other write bit is set.
///
/// # Errors
/// The reason, for the warn.
#[cfg(feature = "provider-cp-015")]
pub(crate) fn document_trusted(
    mode: u32,
    owner: u32,
    ids: nv_stx_net::proc_ids::ProcessIds,
) -> Result<(), &'static str> {
    if ids.euid == ids.overflow {
        return Err("document_owner_unprovable_unmapped_process");
    }
    if owner == ids.euid {
        return Err("document_owned_by_storage");
    }
    if owner == ids.overflow {
        return Err("document_owner_unmapped");
    }
    if mode & 0o022 != 0 {
        return Err("document_group_or_world_writable");
    }
    Ok(())
}

/// The discovery source of the selected shim release `selected`, for storage's configuration generation
/// `generation`, from the admitted-native document at `doc` (module docs): the document's trust, shape, selection
/// and generation, then CP-015's admission under `shim_root` in `mode`.
///
/// # Errors
/// Why nothing is admitted (a stable reason for the warn).
#[cfg(feature = "provider-cp-015")]
pub(crate) fn source(
    selected: nv_stx_types::ArtifactDigest,
    generation: u64,
    doc: Option<&std::path::Path>,
    ids: Result<nv_stx_net::proc_ids::ProcessIds, nv_stx_net::proc_ids::ProcIdsError>,
    mode: nv_stx_cp_015_nvidia_transport::discovery::NodeMode,
    shim_root: &std::path::Path,
) -> Result<nv_stx_cp_015_nvidia_transport::discovery::ShimSource, &'static str> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use nv_stx_config::admitted_native as an;
    use nv_stx_cp_015_nvidia_transport::discovery;

    // R-S413-2b condition 8: the document is the one source; without it there is no shim, never a default path
    let path = doc.ok_or("document_path_unknown")?;
    let fd = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|e| {
        if e == rustix::io::Errno::NOENT {
            "document_missing"
        } else {
            "document_unopenable"
        }
    })?;
    let file = std::fs::File::from(fd);
    let meta = file.metadata().map_err(|_| "document_unreadable")?; // fstat of the open descriptor
    if !meta.is_file() {
        return Err("document_not_a_regular_file");
    }
    let ids = ids.map_err(|_| "process_ids_unreadable")?;
    document_trusted(meta.permissions().mode(), meta.uid(), ids)?;
    let mut bytes = Vec::new();
    let limit = u64::try_from(an::MAX_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    file.take(limit)
        .read_to_end(&mut bytes)
        .map_err(|_| "document_unreadable")?;
    let doc = an::parse(&bytes).map_err(|_| "document_malformed")?;
    // R34 (3): the document is for this configuration's selection and generation, else it is another launch's
    if doc.selected.0 != selected.0 {
        return Err("document_selects_another_release");
    }
    if doc.config_generation != generation {
        return Err("document_for_another_config_generation");
    }
    let artifact =
        discovery::admitted_artifact(&doc, mode, shim_root).map_err(discovery::Refusal::as_str)?;
    Ok(discovery::shim_source(artifact))
}

/// The held answer of the generic build: no CP-015, so the explicit absent answer, decided at start; nothing is read.
/// The ownership view is still held (no device to claim).
#[cfg(not(feature = "provider-cp-015"))]
pub(crate) fn activation(
    _node: nv_stx_types::id::NodeId,
    _mode: nv_stx_config::devmode::NodeMode,
    _cfg: &crate::config::StorageConfig,
) -> (Arc<Held>, Arc<crate::ownership::Ownership>) {
    (
        Arc::new(Held::Absent {
            reported_at_ms: now_ms(),
        }),
        Arc::new(crate::ownership::Ownership::new(None)),
    )
}

/// The SCC answer of a CP-015 discovery result.
#[cfg(feature = "provider-cp-015")]
pub(crate) fn held_of(d: nv_stx_cp_015_nvidia_transport::discovery::Discovery) -> Held {
    use nv_stx_cp_015_nvidia_transport::discovery::Discovery;
    match d {
        Discovery::Absent => Held::Absent {
            reported_at_ms: now_ms(),
        },
        Discovery::Observed {
            report_json,
            provider_generation,
        } => match CapabilityReport::observed(report_json, provider_generation, now_ms()) {
            Ok(r) => Held::Observed(r),
            Err(e) => {
                tracing::warn!(refusal = %e, "CP-015 capability report refused before it could be sent; unavailable");
                Held::Unavailable
            }
        },
        Discovery::Unavailable { stage } => {
            tracing::warn!(
                stage,
                "storage: CP-015 capability discovery unavailable; CapabilityQuery goes unanswered (503 at the agent)"
            );
            Held::Unavailable
        }
    }
}

/// `reported_at_ms`: the producer's wall clock in Unix milliseconds (0 before the epoch).
#[allow(
    clippy::disallowed_methods,
    reason = "CapabilityReport.reported_at_ms is display only and decides nothing (R32); SEAM-06 TrustedTime is not wired to it"
)]
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

// the CP-015 admission half (`#[cfg(test)]` right above the declaration: check-layers and the pools test read it
// to class the file test-only)
#[cfg(feature = "provider-cp-015")]
#[cfg(test)]
mod tests;
