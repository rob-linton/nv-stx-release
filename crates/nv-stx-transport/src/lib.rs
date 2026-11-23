//! `nv-stx-transport`: local IPC, TCP/TLS, typed buffers, RegisteredBufferLease and TransferBroker (SEAM-09).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-09-data-transport.md`.
//! Bodies arrive with the work packages that own this crate.
#![deny(unsafe_code)]

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-09-data-transport.md`).
pub const SEAM_VERSION: &str = "1.0";

pub mod buffer;
pub mod class;
/// SEAM-09 TL-05 (WP RDMA R1): the cuObject client descriptor and the provider-implemented direct writer.
pub mod cuobject;
/// S4.13 slice 4 (SEAM-09 INV-TR-03): memory a device may be given ([`device::DeviceWindow`]).
pub mod device;
pub mod error;
pub mod local_ipc;
/// SEAM-09 §3.4 (0.7): the broker's sealed constructor. Sealed by `&nv_stx_buffer_seal::BufferSeal` (SEAM-09 0.14,
/// INV-TR-45), which only this crate and the kernel's buffer broker can obtain (SEAM-01 CT-WS-66).
pub mod mint;
pub mod profile;
/// SEAM-09 §3.17: the process's payload pool bytes, for `nvstx_transport_registered_bytes{service,pool}`.
pub mod registered;
pub mod segment;
pub mod state;
/// SEAM-09 §3.4 (0.12): the sealed record verifier, sealed the same way as [`mint`].
pub mod verify;
pub mod window;
