//! `nv-stx-nvi-11-redfish`: the NVI-11 BMC adapter's read-only inventory (S4.28 R1), hosted on the card by nv-stx-agent
//! as a provider process (S4.28 R2, operator q147 option A). It reads a fixed set of Redfish documents from one
//! configured BMC, turns them into a small read-only inventory, and reports it to the agent through the same
//! `integration_status` host method the NVI-06 DTS adapter uses (`nv_stx_platform::status::ObservationReport`, with
//! its inventory summary), which the agent shows in node `/capabilities` `integrations[]`.
//!
//! - [`config`]: the base URL (an `https://` IP literal on port 443), the certificate pin and the credential
//!   *reference* (a path, by default `/etc/nv-stx/providers/nvi-11-bmc/bmc-credential`), from the environment the
//!   unit writes. The crate never fetches a secret.
//! - [`credential`]: the referenced credential file: mode 0600 or tighter, owned by this process's uid, read once;
//!   its bytes are wiped on drop and no `Debug` or `Display` shows them (SEAM-26 INV-NVP-34).
//! - [`tls`]: TLS 1.3 with the BMC's certificate pinned by the SHA-256 of its SPKI or DER. No system trust store, no
//!   name check standing in for the pin.
//! - [`client`]: the only network code. GET only, a closed allowlist of six paths, no redirect followed, bounded in
//!   size and time; every dial through `nv_stx_net::egress` under one SEAM-12 E-16 grant naming only the configured
//!   address.
//! - [`inventory`]: one poll (at most one request per allowlisted document; the first non-200 stops it and is recorded
//!   by status code only, never its body) and the bounded inventory parsed from it. Serial numbers, UUIDs and MAC
//!   addresses are never read into it.
//! - [`status`]: the poll results as the §3.12 report body (with the inventory summary) and `healthy` facet (unknown
//!   and stale never healthy), and the descriptor rule of an observe-only adapter (no `operations`, INV-NVP-35).
//! - [`provider`]: the `nvpv/1` side: environment, `HELLO`, every `DISPATCH` refused, the poll loop and its reports.
//!
//! Out of scope: the cross-node surface (R3), DMS, and task observation beyond reading task states. nv-stx-agent never
//! links this crate (SEAM-01 `layers.toml` forbids `nv-stx-nvi-*` in the agent; SEAM-26 §3.1).
#![forbid(unsafe_code)]

pub mod client;
pub mod config;
pub mod credential;
pub mod inventory;
pub mod provider;
pub mod status;
pub mod tls;

/// The integration this adapter is (its descriptor's `integration`, §3.11 `nvi-NN-<name>`).
/// S4.28 R2 (XO ruling): the instance `nvi-11-bmc`, so no core crate that names it holds a vendor protocol token.
pub const INTEGRATION: &str = "nvi-11-bmc";
