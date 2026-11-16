//! `nv-stx-nvi-11-redfish`: the NVI-11 BMC adapter's read-only inventory half (S4.28 R1), hosting-neutral. It reads a
//! fixed set of Redfish documents from one configured BMC and turns them into a small read-only inventory and the same
//! `integration_status` report body the NVI-06 DTS adapter sends (`nv_stx_platform::status::ObservationReport`), so a
//! later hosting slice (the card agent or a host-profile agent: R2) only wires it.
//!
//! - [`config`]: the base URL (an `https://` IP literal), the certificate pin and the credential *reference* (a path),
//!   from the environment a launcher writes. The crate never fetches a secret.
//! - [`credential`]: the referenced credential file: mode 0600 or tighter, owned by this process's uid, read once;
//!   its bytes are wiped on drop and no `Debug` or `Display` shows them (SEAM-26 INV-NVP-34).
//! - [`tls`]: TLS 1.3 with the BMC's certificate pinned by the SHA-256 of its SPKI or DER. No system trust store, no
//!   name check standing in for the pin.
//! - [`client`]: the only network code. GET only, a closed allowlist of six paths, no redirect followed, bounded in
//!   size and time.
//! - [`inventory`]: one poll (at most one request per allowlisted document; the first non-200 stops it and is recorded
//!   by status code only, never its body) and the bounded inventory parsed from it. Serial numbers, UUIDs and MAC
//!   addresses are never read into it.
//! - [`status`]: the poll results as the §3.12 report body and `healthy` facet (unknown and stale never healthy), and
//!   the descriptor rule of an observe-only adapter (no `operations`, INV-NVP-35).
//!
//! Out of scope here: hosting (no hostable-list entry, supervisor spec, unit or route; R2), the cross-node surface
//! (R3), DMS, and task observation beyond reading task states. nv-stx-agent never links this crate (SEAM-01
//! `layers.toml` forbids `nv-stx-nvi-*` in the agent; SEAM-26 §3.1).
#![forbid(unsafe_code)]

pub mod client;
pub mod config;
pub mod credential;
pub mod inventory;
pub mod status;
pub mod tls;

/// The integration this adapter is (its descriptor's `integration`, §3.11 `nvi-NN-<name>`).
pub const INTEGRATION: &str = "nvi-11-redfish";
