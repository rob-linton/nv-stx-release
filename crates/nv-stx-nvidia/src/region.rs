//! Registered memory regions (SEAM-10 §3.9, §3.14; part B3b, plan R3).
//!
//! SEAM-10 INV-FFI-05: ranges are checked here, overflow-safe, before any native call (the shim checks again).
//! SEAM-10 INV-FFI-06: the memory `Arc` lives as long as the registration; when the last owner goes away while a
//!   task may still reach it, or the shim refuses to deregister, the memory moves to the context quarantine and is
//!   never freed or reused.
//! SEAM-10 INV-FFI-18: the owner tag given at registration (or relabel) is what the shim checks every op against.

use std::sync::Arc;

use nv_stx_nvidia_sys::bindings_v1::{nvstx_handle_t, nvstx_range_t};

use crate::context::NativeError;
use crate::device::Device;
use crate::ffi::{self, RegistrableMemory};
use crate::lifecycle::{DropAction, Pins, StdSync, drop_action};

/// An opaque owner tag issued by the SEAM-09 broker.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OwnerTag(pub u64);

/// Access rights of a registration (the shim's `NVSTX_ACCESS_*` bits).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Access(pub u32);

impl Access {
    pub const LOCAL_READ: Self = Self(0x1);
    pub const LOCAL_WRITE: Self = Self(0x2);
    pub const LOCAL_RW: Self = Self(0x3);
}

/// `offset + len <= region_len` without overflow, and `len > 0` (SEAM-10 INV-FFI-05). Fuzzed (plan R7).
pub fn check_range(region_len: u64, offset: u64, len: u64) -> bool {
    len > 0 && offset.checked_add(len).is_some_and(|end| end <= region_len)
}

#[cfg(test)]
mod tests {
    use super::check_range;

    /// The u128 oracle the fuzz target `nvidia-range` uses.
    fn oracle(region_len: u64, offset: u64, len: u64) -> bool {
        len > 0 && u128::from(offset) + u128::from(len) <= u128::from(region_len)
    }

    #[test]
    fn ct_ffi_05_range_check_matches_the_u128_oracle_at_the_boundaries() {
        let cases = [
            (4096, 4000, 96, true),
            (4096, 4000, 97, false),
            (4096, 0, 4096, true),
            (4096, 0, 0, false),
            (4096, u64::MAX, 2, false),
            (u64::MAX, u64::MAX - 1, 1, true),
            (u64::MAX, 1, u64::MAX, false),
        ];
        for (l, o, n, want) in cases {
            assert_eq!(check_range(l, o, n), want, "({l}, {o}, {n})");
            assert_eq!(oracle(l, o, n), want, "oracle ({l}, {o}, {n})");
        }
    }

    #[test]
    fn the_oracle_catches_a_wrong_bound() {
        // Broken double: `<` instead of `<=` refuses the exact-end range; the oracle disagrees on that boundary.
        let broken = |l: u64, o: u64, n: u64| n > 0 && o.checked_add(n).is_some_and(|e| e < l);
        assert_ne!(broken(4096, 0, 4096), oracle(4096, 0, 4096));
    }
}

pub(crate) struct RegionInner {
    pub(crate) dev: Arc<Device>,
    pub(crate) handle: nvstx_handle_t,
    pub(crate) mem: Arc<dyn RegistrableMemory>,
    pub(crate) pins: Pins<StdSync>,
}

impl RegionInner {
    pub(crate) fn len(&self) -> u64 {
        self.mem.len() as u64
    }
}

impl Drop for RegionInner {
    fn drop(&mut self) {
        let ctx = &self.dev.ctx;
        let quarantine = |why: &'static str| {
            tracing::warn!(
                len = self.mem.len(),
                why,
                "registered memory quarantined, never freed"
            );
            // The registration and the device stay too: nothing about this memory is torn down.
            ctx.quarantine.hold(
                Box::new((self.mem.clone(), self.dev.clone())),
                self.mem.len() as u64,
            );
        };
        match drop_action(&self.pins) {
            DropAction::Quarantine => quarantine("pinned by an in-flight task"),
            DropAction::Deregister => match ffi::region_deregister(ctx.table(), self.handle) {
                // Only a successful deregister gives the address window back (quarantined memory keeps it).
                Ok(()) => ctx.release_window(self.mem.as_ptr().as_ptr() as usize),
                Err(e) => {
                    tracing::warn!(status = ?e.status, message_id = e.message_id, "region_deregister refused");
                    quarantine("deregister refused");
                }
            },
        }
    }
}

/// A registration of `RegistrableMemory` on a device. Not `Clone`: CPU access and relabel need `&mut`.
pub struct Region {
    pub(crate) inner: Arc<RegionInner>,
    owner: OwnerTag,
    access: Access,
}

/// A checked byte range of a region, borrowed from it (it cannot outlive the `&Region`).
#[derive(Clone, Copy)]
pub struct RangeRef<'r> {
    pub(crate) region: &'r Region,
    pub(crate) offset: u64,
    pub(crate) len: u64,
}

impl RangeRef<'_> {
    pub(crate) fn raw(&self) -> nvstx_range_t {
        nvstx_range_t {
            region: self.region.inner.handle,
            offset: self.offset,
            length: self.len,
        }
    }
    pub fn len(&self) -> u64 {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Region {
    pub fn register(
        dev: &Arc<Device>,
        mem: Arc<dyn RegistrableMemory>,
        access: Access,
        owner: OwnerTag,
    ) -> Result<Self, NativeError> {
        // One registration per byte: an overlapping window would let CPU access through this Region race device
        // access through another (S16; SEAM-10 INV-FFI-16 "one registration exposes exactly one granted window").
        let start = mem.as_ptr().as_ptr() as usize;
        if !dev.ctx.reserve_window(start, mem.len()) {
            return Err(NativeError::InvalidOp(
                "memory overlaps a registered region",
            ));
        }
        let handle =
            match ffi::region_register(dev.ctx.table(), dev.handle, &*mem, access.0, owner.0) {
                Ok(h) => h,
                Err(error) => {
                    dev.ctx.release_window(start);
                    return Err(NativeError::Call {
                        op: "region_register",
                        error,
                    });
                }
            };
        Ok(Self {
            inner: Arc::new(RegionInner {
                dev: dev.clone(),
                handle,
                mem,
                pins: Pins::default(),
            }),
            owner,
            access,
        })
    }

    pub fn len(&self) -> u64 {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn owner(&self) -> OwnerTag {
        self.owner
    }

    pub fn access(&self) -> Access {
        self.access
    }

    /// Tasks that may still access this region.
    pub fn pinned(&self) -> u32 {
        self.inner.pins.count()
    }

    /// SEAM-10 INV-FFI-05: checked here first.
    pub fn range(&self, offset: u64, len: u64) -> Result<RangeRef<'_>, NativeError> {
        if !check_range(self.len(), offset, len) {
            return Err(NativeError::OutOfBounds);
        }
        Ok(RangeRef {
            region: self,
            offset,
            len,
        })
    }

    fn cpu_access(&self, offset: u64, len: usize) -> Result<usize, NativeError> {
        // `&mut self` excludes a new submit; the pin count covers tasks accepted earlier (INV-FFI-06).
        if self.inner.pins.count() != 0 {
            return Err(NativeError::Busy);
        }
        if len == 0 {
            return Ok(0);
        }
        let len64 = u64::try_from(len).map_err(|_| NativeError::OutOfBounds)?;
        if !check_range(self.len(), offset, len64) {
            return Err(NativeError::OutOfBounds);
        }
        usize::try_from(offset).map_err(|_| NativeError::OutOfBounds)
    }

    /// Copies bytes out of the region. BUSY while any task pins it.
    pub fn read(&mut self, offset: u64, out: &mut [u8]) -> Result<(), NativeError> {
        let off = self.cpu_access(offset, out.len())?;
        if !out.is_empty() {
            ffi::copy_out(&*self.inner.mem, off, out);
        }
        Ok(())
    }

    /// Copies bytes into the region. BUSY while any task pins it.
    pub fn write(&mut self, offset: u64, src: &[u8]) -> Result<(), NativeError> {
        let off = self.cpu_access(offset, src.len())?;
        if !src.is_empty() {
            ffi::copy_in(&*self.inner.mem, off, src);
        }
        Ok(())
    }

    /// SEAM-10 INV-FFI-17: only when idle (the shim refuses BUSY otherwise).
    pub fn relabel(&mut self, new: OwnerTag) -> Result<(), NativeError> {
        ffi::region_relabel(self.inner.dev.ctx.table(), self.inner.handle, new.0).map_err(
            |error| NativeError::Call {
                op: "region_relabel",
                error,
            },
        )?;
        self.owner = new;
        Ok(())
    }

    /// `&mut`: no outstanding `RangeRef` can exist while the registration is re-keyed.
    pub fn rekey(&mut self) -> Result<(), NativeError> {
        ffi::region_rekey(self.inner.dev.ctx.table(), self.inner.handle).map_err(|error| {
            NativeError::Call {
                op: "region_rekey",
                error,
            }
        })
    }
}
