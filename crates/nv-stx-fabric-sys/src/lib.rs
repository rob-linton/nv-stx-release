//! `nv-stx-fabric-sys`: checked-in raw bindings and runtime loader for `native/fabric-shim` (SEAM-10 §3.24).
//!
//! The fabric shim is the vendor-neutral RDMA boundary of D35 item 4, a second shim beside the NVIDIA one with its
//! own header and ABI version (0.1). Only `nv-stx-fabric` depends on this crate (`schemas/workspace/layers.toml`:
//! `[fabric-providers]` reach `nv-stx-fabric`, never this crate; CT-WS-54). There is no `build.rs`: the bindings are
//! a hand-written mirror of `include/nvstx_fabric_shim.h`, and their sizes and offsets are asserted at compile time
//! against the §3.24 layout table, the same numbers the header asserts.
// SEAM-01 INV-WS-05: native boundary crate; every module is allowlisted (schemas/workspace/unsafe-allowlist.toml).
// Every unsafe block needs a `// SAFETY:` comment covering ownership, bounds, aliasing and lifetime (INV-WS-04).
#![allow(unsafe_code)]
#![deny(
    unsafe_op_in_unsafe_fn,
    clippy::undocumented_unsafe_blocks,
    clippy::multiple_unsafe_ops_per_block
)]

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-10-native-ffi.md`).
pub const SEAM_VERSION: &str = "0.6";

/// Raw ABI v0.1 types and constants (a mirror of `native/fabric-shim/include/nvstx_fabric_shim.h`).
#[allow(non_camel_case_types, missing_docs)]
pub mod bindings_v0;

/// The runtime loader: `dlopen("/proc/self/fd/N")` of an already-verified descriptor, never `dlclose`.
pub mod loader;

pub use loader::{FabricHandle, LoadError};
