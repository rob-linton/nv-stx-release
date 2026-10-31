//! Worker RPC `nvwk/1`, broker side (SEAM-16 §3.12). Slice 1: frame header codec and `HELLO` negotiation.
//! The protobuf bodies (OD-EXT-06 (a)) arrive with the generated bindings.

pub mod frame;
pub mod hello;
