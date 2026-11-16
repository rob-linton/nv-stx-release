//! Memory a device may be given (S4.13 slice 4; SEAM-09 INV-TR-03, INV-TR-35).
//!
//! The kernel's buffer broker implements [`DeviceWindow`] for a slot exposed to a device (`ExposedSlot`), and CP-015's
//! `native_mem` registers any `DeviceWindow` with the shim; the service that links both (nv-stx-storage) joins them. The
//! trait sits here, below both, because a provider never depends on the kernel (SEAM-01 INV-WS-07).
//!
//! **Sealed.** A registrar trusts a `DeviceWindow` with a device's reach into memory: an implementation that lets its
//! window move, be freed or be read while its holder lives would turn the registrar's `unsafe` into undefined behaviour
//! from safe code. So the trait has a required method, [`DeviceWindow::sealed`], whose signature names
//! `nv_stx_buffer_seal::BufferSeal`. Only crates with a direct dependency on `nv-stx-buffer-seal` can name that type,
//! and SEAM-01 `[first-party.confined]` allows exactly this crate and `nv-stx-kernel-buffers`. So the two
//! implementations are this crate's [`HeapWindow`] and the kernel's `ExposedSlot`, and a new one needs SEAM-09 owner
//! review. A foreign implementation does not compile (E0046: the missing `sealed`, which it cannot write):
//!
//! ```compile_fail,E0046
//! struct Mine(Vec<u8>);
//! impl nv_stx_transport::device::DeviceWindow for Mine {
//!     fn window(&mut self) -> std::ptr::NonNull<[u8]> {
//!         std::ptr::NonNull::from(&mut self.0[..])
//!     }
//! }
//! ```

use std::ptr::NonNull;

/// A window whose address and length stay fixed while its holder lives, and whose bytes nothing reads or writes except
/// through the device registration. Dropping the holder gives the memory back to its owner (a kernel slot returns to
/// its pool, zeroed), so the holder is dropped only when no device can reach the window any more. Sealed (module
/// comment): implemented only by [`HeapWindow`] and the kernel's `ExposedSlot`.
pub trait DeviceWindow: Send + 'static {
    /// The window, taken through the unique borrow. A registrar calls it once, where the window then stays.
    fn window(&mut self) -> NonNull<[u8]>;

    /// The seal: never called, it only makes the trait unimplementable outside the two seal holders.
    #[doc(hidden)]
    fn sealed(&self, seal: &nv_stx_buffer_seal::BufferSeal);
}

/// An owned heap window with no CPU view: `len` bytes at an `align`-aligned address plus `skew` bytes, zeroed, inside a
/// heap block that never moves while this lives. For a registrar's own tests and anything else that needs device
/// memory without a kernel pool; `skew` is 0 except to test a registrar's refusal of a misaligned window.
pub struct HeapWindow {
    block: Box<[u8]>,
    off: usize,
    len: usize,
}

impl std::fmt::Debug for HeapWindow {
    // never the bytes
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeapWindow")
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

impl HeapWindow {
    /// A zeroed window of `len` bytes at an `align`-aligned address plus `skew`. `None` when `align` is not a power of
    /// two or the block size overflows.
    #[must_use]
    pub fn new(len: usize, align: usize, skew: usize) -> Option<Self> {
        if !align.is_power_of_two() {
            return None;
        }
        let size = len.checked_add(align)?.checked_add(skew)?;
        let block = vec![0u8; size].into_boxed_slice();
        let off = block.as_ptr().align_offset(align).checked_add(skew)?;
        (off.checked_add(len)? <= size).then_some(Self { block, off, len })
    }

    /// The window's length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the window is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl DeviceWindow for HeapWindow {
    fn window(&mut self) -> NonNull<[u8]> {
        NonNull::from(&mut self.block[self.off..self.off + self.len])
    }

    fn sealed(&self, _seal: &nv_stx_buffer_seal::BufferSeal) {}
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn a_heap_window_is_aligned_skewed_and_stays_put() {
        for (align, skew) in [(4096, 0), (4096, 8), (64, 1)] {
            let mut w = HeapWindow::new(8192, align, skew).unwrap();
            let p = w.window();
            assert_eq!((p.cast::<u8>().as_ptr() as usize) % align, skew % align);
            assert_eq!(p.len(), 8192);
            let moved = Box::new(w);
            let mut moved = *moved;
            assert_eq!(moved.window(), p, "the block never moves with its holder");
        }
        assert!(HeapWindow::new(1, 3, 0).is_none());
        assert!(HeapWindow::new(usize::MAX, 4096, 0).is_none());
    }
}
