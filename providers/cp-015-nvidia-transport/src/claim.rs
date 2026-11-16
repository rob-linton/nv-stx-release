//! Guarded RDMA device open (SEAM-26 §3.8 "CP-015 device context open"; S4.13 slice 5, WP-D3-13 task 5).
//!
//! CP-015 opens a device only after the node's [`OwnershipGuard`] gave it an [`OwnershipProof`] for `Use` on the
//! function (`fn/<bdf>` or `sf/<bdf>/<sfnum>`) the device sits on. The guard runs first: a refusal returns the NVP
//! error and the shim is never called. The proof is revalidated once the open returns, so a record that moved while
//! the device opened closes the device again and reports the proof stale.
//!
//! The claim keeps the [`OwnershipProof`] rather than a `nv_stx_types::platform::ResourceOwnerRef`: the conversion is
//! not direct. The proof names the actor, not the record's owner; its resource has no `NodeId`; its `OwnerId` is the
//! registry's `u64`, not the `u16` ordinal; and the registry's delegations carry no `DelegationId` or version yet.
//!
//! Not here (next slices): the `QueueAllocation` check before `Engine::open` (`Allocate{n}` needs the §3.5
//! `Allocate { quota }` right, which the registry's rights and the management view do not carry yet). The device name
//! is a hint (§3.2): the caller binds it to the function's BDF from its discovery over the configured allowlist.
//!
//! S4.13 slice 5b: [`DeviceClaims`] is the storage wiring. nv-stx-storage holds the agent's latest `OwnershipView` as a
//! [`ViewGuard`] and refreshes the claims of the devices its activation discovered on each newer view.

use std::sync::Arc;

/// A device open's error ([`DeviceOpener`]); re-exported so a consumer's test opener needs no `nv-stx-nvidia` edge.
pub use nv_stx_nvidia::NativeError;
use nv_stx_nvidia::{Device, NativeContext};
use nv_stx_platform::ownership::{
    NvpError, OwnershipGuard, OwnershipProof, PlatformResourceKind, ResourceAction, ResourceId,
};
use nv_stx_types::platform::{PlatformResourceKind as KindCode, Selector};

/// What opens a device by name: the native context in production; a test harness may count the calls.
pub trait DeviceOpener {
    /// The open device; dropping it closes the device.
    type Device;

    /// Opens the device `name`.
    ///
    /// # Errors
    /// The native layer's refusal.
    fn open_device(&self, name: &str) -> Result<Self::Device, NativeError>;
}

impl DeviceOpener for NativeContext {
    type Device = Arc<Device>;

    fn open_device(&self, name: &str) -> Result<Arc<Device>, NativeError> {
        Self::open_device(self, name)
    }
}

/// Why a claimed open failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimError {
    /// The function is not a canonical `fn/<bdf>` or `sf/<bdf>/<sfnum>` selector (SEAM-26 §3.2). Nothing was checked
    /// or opened.
    InvalidSelector,
    /// The guard refused: [`NvpError::NotDelegated`] (`NVP_NOT_DELEGATED`) before the open, which was then never
    /// attempted, or [`NvpError::Stale`] (`NVP_OWNERSHIP_STALE`) when the record moved during the open, whose device
    /// was closed again.
    Ownership(NvpError),
    /// The guard allowed the open and the native layer refused it.
    Native(NativeError),
}

/// A device opened under an ownership proof for `Use` on its function.
#[derive(Debug)]
pub struct ClaimedDevice<D = Arc<Device>> {
    device: D,
    proof: OwnershipProof,
}

impl<D> ClaimedDevice<D> {
    /// Checks `Use` on `function` for `actor`, then opens `device_name` through `opener`, then revalidates the proof.
    ///
    /// # Errors
    /// [`ClaimError::InvalidSelector`] for a malformed function; [`ClaimError::Ownership`] when the guard refuses
    /// (the device is never opened) or the proof went stale during the open (the device is closed again);
    /// [`ClaimError::Native`] when the open itself fails.
    pub fn open<O>(
        opener: &O,
        guard: &dyn OwnershipGuard,
        actor: &ActorRef,
        function: &str,
        device_name: &str,
    ) -> Result<Self, ClaimError>
    where
        O: DeviceOpener<Device = D> + ?Sized,
    {
        let (kind, resource) = function_resource(function)?;
        // SEAM-26 INV-NVP-02: CP-015's device open presents a proof for `Use` on the function; a refusal returns here,
        // before any shim call
        let proof = guard
            .check(actor, kind, &resource, ResourceAction::Use)
            .map_err(ClaimError::Ownership)?;
        let device = opener
            .open_device(device_name)
            .map_err(ClaimError::Native)?;
        // SEAM-26 INV-NVP-02: the proof was held across the open; a record that moved meanwhile drops (closes) the
        // device and reports NVP_OWNERSHIP_STALE
        guard.revalidate(&proof).map_err(ClaimError::Ownership)?;
        Ok(Self { device, proof })
    }

    /// The open device.
    pub const fn device(&self) -> &D {
        &self.device
    }

    /// The proof the open was made under (record and registry generation at the check).
    pub const fn proof(&self) -> &OwnershipProof {
        &self.proof
    }

    /// Revalidates the held proof before a later step on the device (queue creation, registration pool sizing).
    ///
    /// # Errors
    /// [`NvpError::Stale`] (`NVP_OWNERSHIP_STALE`) when the record moved since the open.
    pub fn revalidate(&self, guard: &dyn OwnershipGuard) -> Result<(), NvpError> {
        // SEAM-26 INV-NVP-02: a proof held across operations is revalidated, never reused stale
        guard.revalidate(&self.proof)
    }

    /// The device and its proof.
    pub fn into_parts(self) -> (D, OwnershipProof) {
        (self.device, self.proof)
    }
}

/// The guard storage runs its claims under: the agent's `OwnershipView` (SEAM-26 §3.6), re-exported so the service
/// names it without depending on nv-stx-platform itself.
pub use nv_stx_platform::ownership::view::{ViewEntry, ViewGuard, ViewRights, ViewState};
pub use nv_stx_platform::ownership::{
    ActorRef, OwnerId, PlatformResourceKind as ViewKind, ResourceId as ViewResource,
};

/// One `OwnerRefEntry` of the SCC `OwnershipView` (wire codes: SEAM-26 §3.2 kind, the SEAM-03 mirror's rights 1-5 and
/// states 1-2) as a [`ViewEntry`]; `None` for a kind, resource, rights or state this guard does not know (such an entry
/// grants nothing here, never more).
#[allow(
    clippy::too_many_arguments,
    reason = "the nine OwnerRefEntry fields, mapped one for one"
)]
#[must_use]
pub fn view_entry(
    kind: u32,
    resource: &[u8],
    owner: u32,
    generation: u64,
    delegation_id: u32,
    delegation_version: u32,
    rights: u32,
    quota: u32,
    state: u32,
) -> Option<ViewEntry> {
    let kind = ViewKind::from_code(u16::try_from(kind).ok()?)?;
    let resource = ViewResource::new(std::str::from_utf8(resource).ok()?).ok()?;
    let rights = match rights {
        1 => ViewRights::Observe,
        2 => ViewRights::Use,
        3 if quota != 0 => ViewRights::Allocate { quota },
        4 => ViewRights::Operate,
        5 => ViewRights::Own,
        _ => return None,
    };
    let state = match state {
        1 => ViewState::Active,
        2 => ViewState::Revoking,
        _ => return None,
    };
    Some(ViewEntry {
        kind,
        resource,
        owner: OwnerId(u64::from(owner)),
        generation,
        delegation_id,
        delegation_version,
        rights,
        state,
    })
}

/// The function selector of a discovered device: `fn/<pci_bdf>` when the BDF is a canonical SEAM-26 §3.2 function
/// selector (lower-case, with its domain), else `None` (an unclaimable device). The device name is never the identity.
#[must_use]
pub fn function_of(pci_bdf: Option<&str>) -> Option<String> {
    let sel = format!("fn/{}", pci_bdf?);
    function_resource(&sel).ok().map(|_| sel)
}

/// One held claim, as the capability report shows it: the device, the function it was checked on, the record's owner,
/// the generations and the delegation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimInfo {
    /// The device's name.
    pub device: String,
    /// The function selector the claim was checked on.
    pub function: String,
    /// The function record's owner.
    pub owner: u64,
    /// The view's registry generation at the check.
    pub registry_generation: u64,
    /// The record's generation at the check.
    pub generation: u64,
    /// The delegation's id.
    pub delegation_id: u32,
    /// The delegation's version.
    pub delegation_version: u32,
}

/// What one [`DeviceClaims::refresh`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Refreshed {
    /// Devices opened under a new proof.
    pub opened: usize,
    /// Claims kept: their proof still holds under the view.
    pub kept: usize,
    /// Claims closed: their proof went stale under the view.
    pub closed: usize,
    /// Devices with a function delegated `Use` whose open failed.
    pub failed: usize,
}

/// The devices CP-015 holds open under ownership proofs (S4.13 slice 5; SEAM-26 §3.8 "CP-015 device context open").
///
/// - Each discovered device with a canonical BDF is the function `fn/<bdf>` ([`function_of`]); a device without one
///   is never claimed.
/// - [`DeviceClaims::refresh`] runs on every newer view: a held claim whose proof still revalidates is kept; one whose
///   record moved or whose delegation is no longer active is closed (its device dropped; nothing has used it yet in
///   this slice, and the revoke, drain, DMA fence and `OwnershipRelease` path is a later slice); then every unheld
///   device whose function the view delegates `Use` is opened through [`ClaimedDevice::open`], and no other device is
///   ever opened.
pub struct DeviceClaims<O: DeviceOpener> {
    opener: O,
    devices: Vec<(String, Option<String>)>,
    held: Vec<(ClaimInfo, ClaimedDevice<O::Device>)>,
}

impl<O: DeviceOpener> DeviceClaims<O> {
    /// Claims over `opener` for the discovered `(name, pci_bdf)` devices; nothing is opened until a view arrives.
    pub fn new(opener: O, devices: Vec<(String, Option<String>)>) -> Self {
        Self {
            opener,
            devices,
            held: Vec::new(),
        }
    }

    /// The opener (the native context in production).
    pub const fn opener(&self) -> &O {
        &self.opener
    }

    /// The held claims, in the devices' discovery order.
    #[must_use]
    pub fn claims(&self) -> Vec<ClaimInfo> {
        let mut out: Vec<ClaimInfo> = self.held.iter().map(|(i, _)| i.clone()).collect();
        let order = |d: &str| self.devices.iter().position(|(n, _)| n == d);
        out.sort_by_key(|i| order(&i.device));
        out
    }

    /// Re-runs the claims under `guard` (the type's docs) as `actor`.
    pub fn refresh(&mut self, guard: &ViewGuard, actor: &ActorRef) -> Refreshed {
        let mut r = Refreshed::default();
        let before = self.held.len();
        // SEAM-26 INV-NVP-02: a proof held across views is revalidated; a stale one is never reused
        self.held.retain(|(_, c)| c.revalidate(guard).is_ok());
        r.kept = self.held.len();
        r.closed = before.saturating_sub(r.kept);
        for (name, bdf) in &self.devices {
            if self.held.iter().any(|(i, _)| &i.device == name) {
                continue;
            }
            let Some(function) = function_of(bdf.as_deref()) else {
                continue;
            };
            let Ok((kind, resource)) = function_resource(&function) else {
                continue;
            };
            let Some(entry) = guard.entry(kind, &resource) else {
                continue;
            };
            let (owner, delegation_id, delegation_version) =
                (entry.owner.0, entry.delegation_id, entry.delegation_version);
            // SEAM-26 INV-NVP-02: CP-015's device context open, only under a proof for `Use` on the function
            match ClaimedDevice::open(&self.opener, guard, actor, &function, name) {
                Ok(c) => {
                    let info = ClaimInfo {
                        device: name.clone(),
                        function,
                        owner,
                        registry_generation: c.proof().registry_generation,
                        generation: c.proof().generation,
                        delegation_id,
                        delegation_version,
                    };
                    self.held.push((info, c));
                    r.opened = r.opened.saturating_add(1);
                }
                Err(ClaimError::Ownership(NvpError::NotDelegated)) => {}
                Err(e) => {
                    // the kind only: a native error's text may name a path
                    let error_kind = match e {
                        ClaimError::InvalidSelector => "invalid_selector",
                        ClaimError::Ownership(NvpError::Stale) => "ownership_stale",
                        ClaimError::Ownership(_) => "ownership",
                        ClaimError::Native(_) => "native_open",
                    };
                    tracing::warn!(
                        device = %name,
                        function = %function,
                        error_kind,
                        "CP-015: a device delegated Use did not open; it stays unclaimed"
                    );
                    r.failed = r.failed.saturating_add(1);
                }
            }
        }
        r
    }
}

/// The ownership kind and registry resource of a function selector: `fn/<bdf>` is a `NetworkFunction`,
/// `sf/<bdf>/<sfnum>` a `SubFunction` (SEAM-26 §3.2 grammar, checked by `nv_stx_types::platform::Selector`).
fn function_resource(function: &str) -> Result<(PlatformResourceKind, ResourceId), ClaimError> {
    let sel = Selector::parse(function).map_err(|_| ClaimError::InvalidSelector)?;
    let kind = if KindCode::NetworkFunction.admits(&sel) {
        PlatformResourceKind::NetworkFunction
    } else if KindCode::SubFunction.admits(&sel) {
        PlatformResourceKind::SubFunction
    } else {
        return Err(ClaimError::InvalidSelector);
    };
    let resource = ResourceId::new(sel.as_str()).map_err(|_| ClaimError::InvalidSelector)?;
    Ok((kind, resource))
}
