//! Same-DPU local IPC (SEAM-09 §3.13), phase 1: bounded owned-buffer transfers, payload copied through the socket
//! (MVP §12 L936). No socket code lives here: the channel works over any `Read`/`Write`, and the peer rule is a pure
//! function, so both are tested off card and the socket wiring stays in the caller (WP-M0-13 design note, D3-D5).

pub mod channel;
pub mod peer;
