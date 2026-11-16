//! Allowlisted `unsafe` module `native_mem` (schemas/workspace/unsafe-allowlist.toml). Every unsafe block here
//! needs a `// SAFETY:` comment covering ownership, bounds, aliasing and lifetime (INV-WS-04).
//!
//! S4.13 slice 4 (WP-D3-13 task 2; SEAM-09 INV-TR-03, INV-TR-05, INV-TR-35; SEAM-10 INV-FFI-06, INV-FFI-09): the one
//! `unsafe impl RegistrableMemory` of production memory (SEAM-10 §3.14: "production memory comes from CP-015
//! `native_mem`"). A [`NativeSlot`] holds a [`DeviceWindow`], in practice a kernel slot exposed to a device (the
//! kernel's `ExposedSlot`: `Registered` in its buffer ledger, no CPU view; nv-stx-storage joins the two), inside the
//! `Arc` that nv-stx-nvidia's
//! `Region` holds. `DeviceWindow` is sealed (only the kernel's `ExposedSlot` and nv-stx-transport's `HeapWindow`
//! implement it), so the `unsafe impl` below cannot be broken by a safe-code window. nv-stx-nvidia drops its last clone of that `Arc` only after a reaped `QUIESCED` completion and a
//! successful deregistration; an unproven completion moves it to the context's quarantine, which never drops it. So the
//! window, and with it the kernel slot, comes back to its pool only when no device can reach it any more: never while
//! DMA on it may be live.

use std::ptr::NonNull;
use std::sync::Arc;

use nv_stx_nvidia::RegistrableMemory;
pub use nv_stx_transport::device::DeviceWindow;

/// Why a window was not made registrable. The window is dropped with the refusal: never registered, an
/// `ExposedSlot` returns its slot to the pool, zeroed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeSlotError {
    /// The window does not start on a page of the running kernel, or is not a whole, nonzero number of pages
    /// (`madvise` works on whole pages only; build the pool with `align` and `slot_bytes` multiples of the page size).
    NotPageAligned { page: usize },
    /// `madvise(MADV_DONTFORK)` failed (the errno).
    DontFork(i32),
}

/// A [`DeviceWindow`] in the `Arc` a `Region` registers (see the module comment): its address, taken once in place,
/// and its pages marked `MADV_DONTFORK` while it lives.
pub struct NativeSlot<W: DeviceWindow> {
    ptr: NonNull<u8>,
    len: usize,
    window: W,
}

impl<W: DeviceWindow> std::fmt::Debug for NativeSlot<W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeSlot")
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

/// The smallest page size assumed when `sysconf` cannot say.
const MIN_PAGE: usize = 4096;

/// The running kernel's page size, at least [`MIN_PAGE`].
fn page_size() -> usize {
    static PAGE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *PAGE.get_or_init(|| {
        // SAFETY: ownership: no memory crosses the call; bounds: a constant name argument; aliasing: none, sysconf
        // only reads process-wide configuration; lifetime: nothing outlives the call.
        let v = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        usize::try_from(v)
            .ok()
            .filter(|p| p.is_power_of_two())
            .map_or(MIN_PAGE, |p| p.max(MIN_PAGE))
    })
}

impl<W: DeviceWindow> NativeSlot<W> {
    /// Places `window` in its `Arc`, takes its address there (through the unique borrow, so every later access derives
    /// from it) and marks its pages `MADV_DONTFORK` (a child process never inherits memory a device may write).
    ///
    /// # Errors
    /// [`NativeSlotError`]; the window is dropped (never registered).
    pub fn new(window: W) -> Result<Arc<Self>, NativeSlotError> {
        let page = page_size();
        let mut arc = Arc::new(Self {
            ptr: NonNull::dangling(),
            len: 0,
            window,
        });
        // the Arc was made above and has one owner, so this is always `Some`
        let me = Arc::get_mut(&mut arc).ok_or(NativeSlotError::NotPageAligned { page })?;
        let w = me.window.window();
        let (ptr, len) = (w.cast::<u8>(), w.len());
        if len == 0 || !len.is_multiple_of(page) || !(ptr.as_ptr() as usize).is_multiple_of(page) {
            return Err(NativeSlotError::NotPageAligned { page });
        }
        // SAFETY: ownership: the window's memory is held by `me.window` for as long as this NativeSlot lives; bounds:
        // `[ptr, ptr + len)` is exactly the window, page-aligned and a whole number of pages (checked above), so
        // madvise touches only the window's own pages; aliasing: madvise reads and writes none of the bytes; lifetime:
        // the pages stay mapped until Drop, which undoes this.
        let rc = unsafe { libc::madvise(ptr.as_ptr().cast(), len, libc::MADV_DONTFORK) };
        if rc != 0 {
            return Err(NativeSlotError::DontFork(
                std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
            ));
        }
        me.ptr = ptr;
        me.len = len;
        Ok(arc)
    }
}

impl<W: DeviceWindow> Drop for NativeSlot<W> {
    fn drop(&mut self) {
        if self.len == 0 {
            return;
        }
        // The last reference is gone (nv-stx-nvidia drops it only after a QUIESCED reap and a deregistration): the
        // pages go back to normal fork behaviour before the window returns to its pool.
        // SAFETY: ownership: the window is still held (it drops after this body); bounds: the same whole pages
        // `new` marked; aliasing: madvise touches none of the bytes; lifetime: the pages are mapped until the window
        // drops, after this call.
        let rc = unsafe { libc::madvise(self.ptr.as_ptr().cast(), self.len, libc::MADV_DOFORK) };
        if rc != 0 {
            // harmless (the pages only stay out of children), so recorded and not fatal
            tracing::debug!(
                len = self.len,
                "MADV_DOFORK not applied to a returning slot"
            );
        }
    }
}

// SAFETY: ownership: the NativeSlot owns its window (`W: Send`), so moving it to another thread moves sole ownership
// of the window and of the address that points into it; bounds: no access is made here; aliasing: the address is a
// plain value, and the bytes are reached only through the device registration; lifetime: the address stays valid until
// the window drops with this NativeSlot.
unsafe impl<W: DeviceWindow> Send for NativeSlot<W> {}
// SAFETY: ownership: a shared `&NativeSlot` hands out only the address and length (`Copy` values), never `&W` or the
// bytes; bounds: no access is made here; aliasing: threads sharing it share nothing they could race on through Rust,
// and the bytes are reached only through the device registration, which nv-stx-nvidia serialises; lifetime: the
// address stays valid until the last `Arc` clone drops.
unsafe impl<W: DeviceWindow> Sync for NativeSlot<W> {}

// SAFETY: ownership: (RegistrableMemory's contract) `DeviceWindow` is sealed (nv-stx-transport `device`): its only
// implementations are the kernel's `ExposedSlot` and the transport's `HeapWindow`, each an owned heap block that never
// moves and gives no CPU view, so no safe-code implementation can move, free or read the window under this impl. The
// window is owned by this NativeSlot, which the `Arc` the Region holds owns: an exposed kernel slot is `Registered` in its ledger, so no grant hands it out, and it returns to its pool
// only when this NativeSlot (the last `Arc` clone) drops; bounds: `as_ptr()..as_ptr() + len()` is exactly the window,
// one heap range that never moves; aliasing: its bytes are accessed only through the Region it is registered as (an
// exposed slot and a NativeSlot give no CPU view; the kernel zeroes the window only after the last reference), and it
// is not inherited by child processes (`MADV_DONTFORK`, `new`); lifetime: mapped and unreused while any clone of the
// `Arc` lives.
unsafe impl<W: DeviceWindow> RegistrableMemory for NativeSlot<W> {
    fn as_ptr(&self) -> NonNull<u8> {
        self.ptr
    }

    fn len(&self) -> usize {
        self.len
    }
}

#[cfg(test)]
mod tests;
