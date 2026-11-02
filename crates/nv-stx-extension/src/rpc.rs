//! Worker RPC `nvwk/1`, broker side (SEAM-16 0.3 §3.12): frame header codec, `HELLO` negotiation, protobuf bodies
//! (OD-EXT-06 (a), hand-mirrored until an `xtask codegen` generator exists) and the broker session.

pub mod frame;
pub mod hello;
pub mod proto;
pub mod recv;
pub mod session;
