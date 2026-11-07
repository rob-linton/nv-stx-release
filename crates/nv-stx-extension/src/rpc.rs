//! Worker RPC `nvwk/1`, broker side (SEAM-16 0.3 §3.12): frame header codec, `HELLO` negotiation, protobuf bodies
//! (OD-EXT-06 (a), hand-mirrored until an `xtask codegen` generator exists) and the broker session.

/// The `nvwk` version the broker speaks: the one source in `nv-stx-extension-api` (SEAM-16 §3.12), never a second
/// literal here.
pub use nv_stx_extension_api::nvwk::RPC_VERSION;

pub mod frame;
pub mod hello;
pub mod proto;
pub mod recv;
pub mod session;
