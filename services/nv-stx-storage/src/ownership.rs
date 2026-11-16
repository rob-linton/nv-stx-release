//! The agent's ownership view storage holds, and the CP-015 device claims made under it (S4.13 slice 5b; SEAM-26
//! §3.6-§3.8; SEAM-17 §3.21.1 `OwnershipView`).
//!
//! - **The view.** The agent pushes `OwnershipView` (the records with a delegation to nv-stx) at a session start and
//!   after each change of its registry. [`Ownership::apply`] keeps it only when its `registry_generation` is newer than
//!   the one held (an older or equal one changes nothing); a view breaking its bounds is refused whole. The view is
//!   process memory: a restarted storage holds none until the agent pushes again.
//! - **The guard.** With CP-015 (feature `provider-cp-015`), a newer view becomes a storage-local `OwnershipGuard`
//!   (`ViewGuard`) and the claims of the devices the activation discovered are refreshed under it
//!   (`claim::DeviceClaims`): each device's identity is its function `fn/<pci_bdf>` from discovery (the `mlx5_N` name
//!   is a hint, SEAM-26 §3.2); a device opens only through `ClaimedDevice::open` when its function is delegated `Use`,
//!   and the opened device contexts stay held. A device without a delegation is never opened. Discovery's own
//!   open/close probe at activation is unchanged: a claim is a separate, later open.
//! - **Shown.** [`Ownership::claims`] is what the `CapabilityReport` carries per claimed device (owner, generations,
//!   delegation); an unclaimed device has no entry.
//! - **Not here** (later slices): revoke, drain, DMA fence and `OwnershipRelease`; the queue-allocation claim.

use std::sync::{Mutex, PoisonError};

use nv_stx_mgmt_api::scc::{self, DeviceClaim, OwnershipView};

/// What a view's claims did, for the log.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Summary {
    pub(crate) opened: usize,
    pub(crate) kept: usize,
    pub(crate) closed: usize,
    pub(crate) failed: usize,
}

/// The device claims behind the view (CP-015's in a build with it).
pub(crate) trait Claimer: Send {
    /// Re-runs the claims under `view`.
    fn refresh(&mut self, view: &OwnershipView) -> Summary;
    /// The held claims, as the capability report carries them.
    fn claims(&self) -> Vec<DeviceClaim>;
}

/// What [`Ownership::apply`] did with a view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Applied {
    /// Newer than the one held: held now, and the claims refreshed under it.
    Newer(Summary),
    /// Not newer than the one held: nothing changed.
    NotNewer,
    /// It breaks its bounds: refused whole, nothing changed.
    Malformed(scc::ViewRefusal),
}

struct Inner {
    view: Option<OwnershipView>,
    claimer: Option<Box<dyn Claimer>>,
}

/// The held view and the claims made under it (module docs).
pub(crate) struct Ownership {
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for Ownership {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ownership")
            .field("registry_generation", &self.registry_generation())
            .finish_non_exhaustive()
    }
}

impl Ownership {
    /// No view yet, claims made by `claimer` (none: a build or activation with no device to claim).
    pub(crate) fn new(claimer: Option<Box<dyn Claimer>>) -> Self {
        Self {
            inner: Mutex::new(Inner {
                view: None,
                claimer,
            }),
        }
    }

    /// The held view's registry generation; 0 before any view.
    pub(crate) fn registry_generation(&self) -> u64 {
        self.lock()
            .view
            .as_ref()
            .map_or(0, |v| v.registry_generation)
    }

    /// Takes `view` (module docs "The view").
    pub(crate) fn apply(&self, view: OwnershipView) -> Applied {
        if let Err(e) = scc::check_ownership_view(&view) {
            return Applied::Malformed(e);
        }
        let mut inner = self.lock();
        let held = inner.view.as_ref().map_or(0, |v| v.registry_generation);
        // only a newer registry generation is applied: a late, reordered push never rolls the guard back
        if view.registry_generation <= held {
            return Applied::NotNewer;
        }
        let summary = inner
            .claimer
            .as_mut()
            .map(|c| c.refresh(&view))
            .unwrap_or_default();
        inner.view = Some(view);
        Applied::Newer(summary)
    }

    /// The held claims ([`Claimer::claims`]); none without a claimer.
    pub(crate) fn claims(&self) -> Vec<DeviceClaim> {
        self.lock()
            .claimer
            .as_ref()
            .map(|c| c.claims())
            .unwrap_or_default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// CP-015's claims (module docs "The guard"), over any device opener (the native context in production; a counting
/// opener in the tests).
#[cfg(feature = "provider-cp-015")]
pub(crate) struct Cp015Claims<O>(pub(crate) nv_stx_cp_015_nvidia_transport::claim::DeviceClaims<O>)
where
    O: nv_stx_cp_015_nvidia_transport::claim::DeviceOpener;

#[cfg(feature = "provider-cp-015")]
impl<O> Claimer for Cp015Claims<O>
where
    O: nv_stx_cp_015_nvidia_transport::claim::DeviceOpener + Send,
    O::Device: Send,
{
    fn refresh(&mut self, view: &OwnershipView) -> Summary {
        use nv_stx_cp_015_nvidia_transport::claim::{self as claim, ActorRef, OwnerId, ViewGuard};
        // an entry this guard cannot read grants nothing here (never more): it is left out of the guard
        let entries = view
            .entries
            .iter()
            .filter_map(|e| {
                claim::view_entry(
                    e.kind,
                    &e.resource,
                    e.owner,
                    e.generation,
                    e.delegation_id,
                    e.delegation_version,
                    e.rights,
                    e.quota,
                    e.state,
                )
            })
            .collect();
        // SEAM-26 INV-NVP-02: storage's guard is the agent's view of the delegations to nv-stx, nothing more
        let guard = ViewGuard::new(OwnerId::NVSTX, view.registry_generation, entries);
        let r = self.0.refresh(
            &guard,
            &ActorRef {
                owner: OwnerId::NVSTX,
            },
        );
        Summary {
            opened: r.opened,
            kept: r.kept,
            closed: r.closed,
            failed: r.failed,
        }
    }

    fn claims(&self) -> Vec<DeviceClaim> {
        self.0
            .claims()
            .into_iter()
            .filter_map(|c| {
                Some(DeviceClaim {
                    device: c.device,
                    function: c.function,
                    owner: u32::try_from(c.owner).ok()?,
                    registry_generation: c.registry_generation,
                    generation: c.generation,
                    delegation_id: c.delegation_id,
                    delegation_version: c.delegation_version,
                })
            })
            .collect()
    }
}

// the CP-015 claim half (`#[cfg(test)]` right above the declaration: check-layers and the pools test read it to class
// the file test-only)
#[cfg(feature = "provider-cp-015")]
#[cfg(test)]
mod tests;
