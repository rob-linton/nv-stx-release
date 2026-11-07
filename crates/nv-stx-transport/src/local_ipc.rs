//! Same-DPU local IPC (SEAM-09 §3.13), phase 1: bounded owned-buffer transfers, payload copied through the socket
//! (MVP §12 L936). The channel works over any `Read`/`Write`, and the peer rule is a pure function, so both are tested
//! off card and the payload socket wiring stays in the caller (WP-M0-13 design note, D3-D5). The one socket module is
//! [`seqpacket`]: the `SOCK_SEQPACKET` control-session socket both services open (WP-D0-16 P5-3c), which neither std nor
//! tokio provides.

/// `PayloadChannelBind` v1, a channel's first frame (SEAM-09 §3.13 "Binding", 0.13).
pub mod bind;
pub mod channel;
/// 1..=K payload channels per (session, namespace): the acceptor's ledger (SEAM-09 §3.13 "Channel set", 0.8).
pub mod channels;
/// One payload channel, many streams: the writer mux and the reader demux (SEAM-09 §3.13, WP-D0-16 P2c).
pub mod mux;
pub mod peer;
/// The lb-owned GET relay pool on one machine (operator q44 R-E; SEAM-09 TL-01 local).
#[cfg(feature = "ipc-relay")]
pub mod relay;
/// `AF_UNIX` `SOCK_SEQPACKET` connect, listen, send, receive and `SO_PEERCRED`, one packet per nvrpc/1 frame.
pub mod seqpacket;
