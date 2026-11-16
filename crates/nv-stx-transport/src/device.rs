//! Memory a device may be given (S4.13 slice 4; SEAM-09 INV-TR-03, INV-TR-35).
//!
//! The kernel's buffer broker implements [`DeviceWindow`] for a slot exposed to a device (`ExposedSlot`), and CP-015's
//! `native_mem` registers any `DeviceWindow` with the shim; the service that links both (nv-stx-storage) joins them. The
//! trait sits here, below both, because a provider never depends on the kernel (SEAM-01 INV-WS-07).

use std::ptr::NonNull;

/// A window whose address and length stay fixed while its holder lives, and whose bytes nothing reads or writes except
/// through the device registration. Dropping the holder gives the memory back to its owner (a kernel slot returns to
/// its pool, zeroed), so the holder is dropped only when no device can reach the window any more.
pub trait DeviceWindow: Send + 'static {
    /// The window, taken through the unique borrow. A registrar calls it once, where the window then stays.
    fn window(&mut self) -> NonNull<[u8]>;
}
