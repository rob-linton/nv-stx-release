//! Shim status values (SEAM-10 §3.5). `0` is the only success; any value this crate does not know becomes
//! `ShimStatus::Unknown`, which is an error (SEAM-10 INV-FFI-04). The mapping onto the SEAM-20 error taxonomy
//! (FFI domain `0x0A`, `schemas/errors/ffi.v1.toml`) is not part of WP-M0-09 task 1.

use nv_stx_nvidia_sys::bindings_v1 as sys;

/// A status returned by the shim.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum ShimStatus {
    Ok,
    InvalidArgument,
    OutOfBounds,
    StaleHandle,
    WrongHandleKind,
    AbiMismatch,
    OwnerMismatch,
    Unsupported,
    NotQualified,
    LimitExceeded,
    QueueFull,
    NoMemory,
    ResourceExhausted,
    Busy,
    NotCancellable,
    Cancelled,
    DeviceError,
    DataIntegrity,
    RemoteError,
    TransportUnavailable,
    Fenced,
    FenceUnproven,
    InternalException,
    Internal,
    VendorUnknown,
    /// A Rust panic caught at a provider export (SEAM-10 0.7, §3.5; SEAM-16 §3.19.4). The NVIDIA shim never
    /// returns it.
    Panic,
    /// A value outside the §3.5 table (a newer shim, or corruption): always an error.
    Unknown(i32),
}

const TABLE: &[(i32, ShimStatus)] = &[
    (sys::NVSTX_E_INVALID_ARGUMENT, ShimStatus::InvalidArgument),
    (sys::NVSTX_E_OUT_OF_BOUNDS, ShimStatus::OutOfBounds),
    (sys::NVSTX_E_STALE_HANDLE, ShimStatus::StaleHandle),
    (sys::NVSTX_E_WRONG_HANDLE_KIND, ShimStatus::WrongHandleKind),
    (sys::NVSTX_E_ABI_MISMATCH, ShimStatus::AbiMismatch),
    (sys::NVSTX_E_OWNER_MISMATCH, ShimStatus::OwnerMismatch),
    (sys::NVSTX_E_UNSUPPORTED, ShimStatus::Unsupported),
    (sys::NVSTX_E_NOT_QUALIFIED, ShimStatus::NotQualified),
    (sys::NVSTX_E_LIMIT_EXCEEDED, ShimStatus::LimitExceeded),
    (sys::NVSTX_E_QUEUE_FULL, ShimStatus::QueueFull),
    (sys::NVSTX_E_NO_MEMORY, ShimStatus::NoMemory),
    (
        sys::NVSTX_E_RESOURCE_EXHAUSTED,
        ShimStatus::ResourceExhausted,
    ),
    (sys::NVSTX_E_BUSY, ShimStatus::Busy),
    (sys::NVSTX_E_NOT_CANCELLABLE, ShimStatus::NotCancellable),
    (sys::NVSTX_E_CANCELLED, ShimStatus::Cancelled),
    (sys::NVSTX_E_DEVICE_ERROR, ShimStatus::DeviceError),
    (sys::NVSTX_E_DATA_INTEGRITY, ShimStatus::DataIntegrity),
    (sys::NVSTX_E_REMOTE_ERROR, ShimStatus::RemoteError),
    (
        sys::NVSTX_E_TRANSPORT_UNAVAILABLE,
        ShimStatus::TransportUnavailable,
    ),
    (sys::NVSTX_E_FENCED, ShimStatus::Fenced),
    (sys::NVSTX_E_FENCE_UNPROVEN, ShimStatus::FenceUnproven),
    (
        sys::NVSTX_E_INTERNAL_EXCEPTION,
        ShimStatus::InternalException,
    ),
    (sys::NVSTX_E_INTERNAL, ShimStatus::Internal),
    (sys::NVSTX_E_VENDOR_UNKNOWN, ShimStatus::VendorUnknown),
    (sys::NVSTX_E_PANIC, ShimStatus::Panic),
];

impl ShimStatus {
    /// Decodes a raw status. SEAM-10 INV-FFI-04: an unknown value is `Unknown`, never success.
    pub fn from_raw(raw: i32) -> Self {
        if raw == 0 {
            return Self::Ok;
        }
        TABLE
            .iter()
            .find(|(v, _)| *v == raw)
            .map_or(Self::Unknown(raw), |(_, s)| *s)
    }

    /// The raw value (round trip of `from_raw`).
    pub fn raw(self) -> i32 {
        match self {
            Self::Ok => 0,
            Self::Unknown(v) => v,
            s => TABLE
                .iter()
                .find(|(_, t)| *t == s)
                .map_or(i32::MIN, |(v, _)| *v),
        }
    }

    /// Only `Ok` is success.
    pub fn is_success(self) -> bool {
        self == Self::Ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_ffi_02_every_header_status_round_trips() {
        // 25 since SEAM-10 0.7 added NVSTX_E_PANIC (-63)
        assert_eq!(TABLE.len(), 25, "§3.5 lists 25 error statuses");
        for (raw, s) in TABLE {
            assert_eq!(ShimStatus::from_raw(*raw), *s);
            assert_eq!(s.raw(), *raw);
            assert!(!s.is_success());
        }
        let mut values: Vec<i32> = TABLE.iter().map(|(v, _)| *v).collect();
        values.sort_unstable();
        values.dedup();
        assert_eq!(values.len(), TABLE.len(), "status values are distinct");
        // Paired positive: 0 is success, and only 0.
        assert!(ShimStatus::from_raw(0).is_success());
    }

    #[test]
    fn ct_ffi_03_unknown_status_is_an_error() {
        for raw in [1, -7, -9, -99, i32::MIN, i32::MAX] {
            let s = ShimStatus::from_raw(raw);
            assert_eq!(s, ShimStatus::Unknown(raw));
            assert!(!s.is_success());
            assert_eq!(s.raw(), raw);
        }
    }
}
