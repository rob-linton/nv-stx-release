//! The `nvwk` worker RPC version: the ONE source of the platform's worker-host ABI (SEAM-16 §3.12, §3.4.2 `abi` row).
//!
//! The broker (`nv-stx-extension::rpc`, which re-exports [`RPC_VERSION`]) speaks it in `HELLO`, and nv-stx-agent reads
//! it here for the platform release's host ABIs (SEAM-19 §3.15 step 6 at staging; nv-stx ruling R2). Two crates that
//! cannot take an edge to this crate keep their own value and are held to this one by tests: the worker runtime
//! `nv-stx-plugin-sdk-rt::RPC_VERSION` (L5p, no first-party dependency; `nv-stx-extension`'s `nvwk_version_agrees`)
//! and `nv-stx-plugin pack`, which writes `abi.worker_rpc` from the author's `sdk-abi` (SEAM-01 §3.6 lists no
//! nv-stx-plugin → nv-stx-extension-api edge; its `pack` and `check` tests).

/// The `nvwk` RPC version this release's broker speaks (`nvwk/1`).
pub const RPC_VERSION: u16 = 1;

/// The manifest `abi` key a worker plugin declares its `nvwk` version under (SEAM-16 §3.4.2).
pub const MANIFEST_ABI_KEY: &str = "worker_rpc";

/// The manifest form of [`RPC_VERSION`]: SEAM-19's single `abi_version` string `"<rpc_version>.0"`, which step 6
/// matches exactly. While `nvwk` has one version the `{min, max}` range of SEAM-16 §3.4.2 is that one value (`nvwk/1`
/// ⇒ `"1.0"`). A constant, so this module stays constant-only (SEAM-01 §3.6); the test holds it to [`RPC_VERSION`].
pub const MANIFEST_ABI_VERSION: &str = "1.0";

#[cfg(test)]
mod tests {
    use super::*;

    /// SEAM-16 §3.4.2: the manifest string is the RPC version followed by `.0`, nothing else.
    #[test]
    fn the_manifest_form_is_the_rpc_version_dot_zero() {
        let (major, minor) = MANIFEST_ABI_VERSION.split_once('.').unwrap();
        assert_eq!((major.parse::<u16>().unwrap(), minor), (RPC_VERSION, "0"));
    }
}
