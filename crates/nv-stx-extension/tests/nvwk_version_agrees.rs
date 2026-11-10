//! The `nvwk` version has one source, `nv-stx-extension-api::nvwk::RPC_VERSION` (SEAM-16 §3.12, §3.4.2 `abi` row):
//! the broker re-exports it, and the worker runtime, which takes no first-party edge (`layers.toml` L5p), must speak the
//! same value. nv-stx-agent derives the platform release's `abi.worker_rpc` from the same constant (nv-stx ruling R2),
//! so a worker runtime that drifted from it would pass staging and then fail every `HELLO`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use nv_stx_extension::rpc::hello::{BrokerOffer, HelloOffer, negotiate};

/// The broker's version is the one source, and the worker runtime's equals it.
#[test]
fn the_worker_runtime_speaks_the_one_nvwk_version() {
    assert_eq!(
        nv_stx_extension::rpc::RPC_VERSION,
        nv_stx_extension_api::nvwk::RPC_VERSION
    );
    assert_eq!(
        nv_stx_plugin_sdk_rt::RPC_VERSION,
        nv_stx_extension_api::nvwk::RPC_VERSION,
        "nv-stx-plugin-sdk-rt::RPC_VERSION drifted from the one nvwk source"
    );
}

/// SEAM-16 §3.12.4 (owner's ruling, 10 November 2026): the state value cap, 61,440 B, has one source,
/// `nv-stx-extension-api::nvwk::STATE_VALUE_MAX`. The broker uses it and the worker runtime's copy equals it, so the two
/// sides cannot drift (a runtime above it would send values the broker refuses; below it, refuse values it accepts).
#[test]
fn the_broker_and_the_worker_runtime_share_the_one_state_value_cap() {
    assert_eq!(nv_stx_extension_api::nvwk::STATE_VALUE_MAX, 61_440);
    assert_eq!(
        nv_stx_extension::broker::state::MAX_STATE_VALUE,
        nv_stx_extension_api::nvwk::STATE_VALUE_MAX
    );
    assert_eq!(
        nv_stx_plugin_sdk_rt::host::STATE_MAX_VALUE,
        nv_stx_extension_api::nvwk::STATE_VALUE_MAX,
        "nv-stx-plugin-sdk-rt::host::STATE_MAX_VALUE drifted from the one state value cap"
    );
}

/// A worker offering exactly the SDK runtime's version and a broker offering exactly the one source agree on it
/// (SEAM-16 §3.12.3 step 2); a broker one version ahead with no overlap refuses, so the agreement is not vacuous.
#[test]
fn a_hello_between_the_sdk_and_the_broker_agrees_on_that_version() {
    let worker = HelloOffer {
        rpc_min: nv_stx_plugin_sdk_rt::RPC_VERSION,
        rpc_max: nv_stx_plugin_sdk_rt::RPC_VERSION,
        required_features: 0,
        optional_features: 0,
        release_digest: [7; 32],
        spawn_nonce: [9; 32],
    };
    let broker = BrokerOffer {
        rpc_min: nv_stx_extension::rpc::RPC_VERSION,
        rpc_max: nv_stx_extension::rpc::RPC_VERSION,
        known_features: 0,
        required_features: 0,
        pinned_digest: [7; 32],
        launched_digest: [7; 32],
        spawn_nonce: [9; 32],
        config: Default::default(),
    };
    assert_eq!(
        negotiate(&worker, &broker).unwrap().rpc_version,
        nv_stx_extension_api::nvwk::RPC_VERSION
    );
    let ahead = BrokerOffer {
        rpc_min: nv_stx_extension::rpc::RPC_VERSION + 1,
        rpc_max: nv_stx_extension::rpc::RPC_VERSION + 1,
        ..broker
    };
    assert!(negotiate(&worker, &ahead).is_err());
}
