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
//! `Allocate { quota }` right, which the registry's rights and the management view do not carry yet); the storage
//! wiring and its agent-to-storage ownership channel. The device name is a hint (§3.2): the caller binds it to the
//! function's BDF from its discovery over the configured allowlist.

use std::sync::Arc;

use nv_stx_nvidia::{Device, NativeContext, NativeError};
use nv_stx_platform::ownership::{
    ActorRef, NvpError, OwnershipGuard, OwnershipProof, PlatformResourceKind, ResourceAction,
    ResourceId,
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
