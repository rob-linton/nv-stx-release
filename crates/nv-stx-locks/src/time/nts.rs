//! The NTS client of the trusted-time sampler (SEAM-06 §3.15.1-§3.15.2: kind `nts`, authenticated NTP; RFC 8915),
//! sans-I/O. Its qualification is CT-LK-45; until the evaluator admits `nts` (the sampler slice) nothing reads it.
//!
//! - [`ke`]: the NTS Key Establishment records: the request, and the strict parse of the response (cookies, the
//!   NTPv4 server and port).
//! - [`siv`]: `AEAD_AES_SIV_CMAC_256` on aws-lc-rs primitives, keyed by the KE session's RFC 5705 exporter output.
//! - [`ntp`]: the NTPv4 request with its unique identifier, cookie and authenticator, the verification of the reply,
//!   and the interval one reply gives at the local boottime of receipt.
//!
//! The transport is not here (the SEAM-01 owners' placement, 10 November 2026): the NTS-KE TLS 1.3 session (ALPN
//! [`KE_ALPN`], exporter label [`EXPORTER_LABEL`] with [`C2S_CONTEXT`] / [`S2C_CONTEXT`]) is nv-stx-net's
//! `tls::nts_ke`, and the UDP socket is the caller's, under its SEAM-12 egress grant. The caller wires them.
//!
//! Trust (the design note of 10 November 2026, XO ruling): only NTS sources count; the host clock, an OS time
//! daemon, Amazon Time Sync and PTP never do (rule 8, step 7).

pub mod ke;
pub mod ntp;
pub mod siv;

pub use ke::{KeRefusal, KeResponse};
pub use ntp::{NtpRefusal, Reply, Request, Sample};
pub use siv::{SivError, SivKey};

/// The NTS-KE ALPN protocol id (RFC 8915 §4).
pub const KE_ALPN: &[u8] = b"ntske/1";
/// The NTS-KE TCP port (RFC 8915 §4).
pub const KE_PORT: u16 = 4460;
/// The NTP UDP port, unless the KE response names another (RFC 8915 §4.1.8).
pub const NTP_PORT: u16 = 123;
/// The RFC 5705 exporter label (RFC 8915 §5.1).
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-network-time-security";
/// The NTS Next Protocol id of NTPv4.
pub const PROTOCOL_NTPV4: u16 = 0;
/// The AEAD id of `AEAD_AES_SIV_CMAC_256` (IANA AEAD registry).
pub const AEAD_AES_SIV_CMAC_256: u16 = 15;
/// The exporter context of the client-to-server key: protocol id, AEAD id, 0x00 (RFC 8915 §5.1).
pub const C2S_CONTEXT: [u8; 5] = [0, 0, 0, 15, 0];
/// The exporter context of the server-to-client key: protocol id, AEAD id, 0x01.
pub const S2C_CONTEXT: [u8; 5] = [0, 0, 0, 15, 1];
/// The exporter output length (the AEAD key length).
pub const KEY_LEN: usize = siv::KEY_LEN;
