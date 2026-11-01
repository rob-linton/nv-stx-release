//! ABI v0.1 of the fabric shim, mirrored by hand from `native/fabric-shim/include/nvstx_fabric_shim.h`.
//!
//! The "Layout (the oracle)" row of SEAM-10 §3.24 fixes every size and offset below; the header's `_Static_assert`s check the
//! same numbers, so a drift on either side fails a build.

use core::mem::{offset_of, size_of};

pub const NVSTX_FABRIC_ABI_MAJOR: u32 = 0;
pub const NVSTX_FABRIC_ABI_MINOR: u32 = 1;
pub const NVSTX_FABRIC_SEAM_VERSION: &[u8; 4] = b"0.5\0";

pub type nvstx_fabric_status_t = u32;
pub const NVSTX_FABRIC_OK: u32 = 0;
pub const NVSTX_FABRIC_E_INVALID_ARGUMENT: u32 = 1;
pub const NVSTX_FABRIC_E_ABI_MISMATCH: u32 = 2;
pub const NVSTX_FABRIC_E_NO_MEMORY: u32 = 3;
pub const NVSTX_FABRIC_E_INTERNAL_EXCEPTION: u32 = 4;
pub const NVSTX_FABRIC_E_NOT_IMPLEMENTED: u32 = 5;

pub const NVSTX_FABRIC_BUILD_NULL_BACKEND: u32 = 0x1;

pub const NVSTX_FABRIC_EMULATION_REAL: u8 = 0;
pub const NVSTX_FABRIC_EMULATION_EMULATED: u8 = 1;
pub const NVSTX_FABRIC_EMULATION_UNKNOWN: u8 = 2;

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct nvstx_fabric_build_info_t {
    pub struct_size: u32,
    pub build_flags: u32,
    pub backend: [u8; 16],
    pub seam_version: [u8; 8],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct nvstx_fabric_report_t {
    pub struct_size: u32,
    pub device_count: u32,
    pub provider: [u8; 32],
    pub write_emulated: u8,
    pub read_emulated: u8,
    pub reserved: [u8; 6],
}

pub type build_info_fn =
    unsafe extern "C" fn(out: *mut nvstx_fabric_build_info_t) -> nvstx_fabric_status_t;
pub type probe_fn = unsafe extern "C" fn(out: *mut nvstx_fabric_report_t) -> nvstx_fabric_status_t;

/// The v0 function table. A null member reads as `None` (SEAM-10 §3.6 convention).
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct nvstx_fabric_api_v0_t {
    pub struct_size: u32,
    pub abi_major: u32,
    pub abi_minor: u32,
    pub reserved0: u32,
    pub build_info: Option<build_info_fn>,
    pub probe: Option<probe_fn>,
}

/// Signature of the single exported symbol, `nvstx_fabric_query_api`.
pub type query_api_fn = unsafe extern "C" fn(
    abi_major: u32,
    abi_minor: u32,
    out: *mut *const nvstx_fabric_api_v0_t,
) -> nvstx_fabric_status_t;

impl nvstx_fabric_build_info_t {
    /// A zeroed value with `struct_size` set, ready to pass to the shim.
    pub const fn sized() -> Self {
        Self {
            struct_size: size_of::<Self>() as u32,
            build_flags: 0,
            backend: [0; 16],
            seam_version: [0; 8],
        }
    }
}

impl nvstx_fabric_report_t {
    /// A zeroed value with `struct_size` set, ready to pass to the shim.
    pub const fn sized() -> Self {
        Self {
            struct_size: size_of::<Self>() as u32,
            device_count: 0,
            provider: [0; 32],
            write_emulated: 0,
            read_emulated: 0,
            reserved: [0; 6],
        }
    }
}

// The layout oracle of SEAM-10 §3.24 (CT-FFI-37 golden half): sizes and offsets.
const _: () = assert!(size_of::<nvstx_fabric_build_info_t>() == 32);
const _: () = assert!(offset_of!(nvstx_fabric_build_info_t, build_flags) == 4);
const _: () = assert!(offset_of!(nvstx_fabric_build_info_t, backend) == 8);
const _: () = assert!(offset_of!(nvstx_fabric_build_info_t, seam_version) == 24);
const _: () = assert!(size_of::<nvstx_fabric_report_t>() == 48);
const _: () = assert!(offset_of!(nvstx_fabric_report_t, device_count) == 4);
const _: () = assert!(offset_of!(nvstx_fabric_report_t, provider) == 8);
const _: () = assert!(offset_of!(nvstx_fabric_report_t, write_emulated) == 40);
const _: () = assert!(offset_of!(nvstx_fabric_report_t, read_emulated) == 41);
const _: () = assert!(offset_of!(nvstx_fabric_report_t, reserved) == 42);
const _: () = assert!(offset_of!(nvstx_fabric_api_v0_t, build_info) == 16);
#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<nvstx_fabric_api_v0_t>() == 32);
#[cfg(target_pointer_width = "64")]
const _: () = assert!(offset_of!(nvstx_fabric_api_v0_t, probe) == 24);
