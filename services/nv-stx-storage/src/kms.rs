//! WP-M0-20 task 4c slice 1: storage's data-KMS key provider (`[kms]`, SEAM-15 §3.9, §3.12).
//!
//! With `[kms]`, storage's key provider is `KeyProviderHandle::Present` over the colocated `kms.local` authority. Its
//! client presents storage's own service identity (the `svc` leaf it presents to peers, signed through its role key
//! store; SEAM-13 INV-ID-14) and its own admission result in `HELLO`, never a new secret. The start probes once
//! (connect and `HELLO` for one namespace storage serves) and logs the outcome; an unreachable or refusing KMS never
//! fails the start: [`KeyProviderHandle::status`] reports it and every key-using request fails closed. Without
//! `[kms]` the provider is `Absent`, exactly as before.

use std::sync::Arc;

use nv_stx_config::devmode::NodeMode;
use nv_stx_kms_client::KeyProviderHandle;
use nv_stx_kms_client::provider::{
    KeyPurpose, KmsClientRole, KmsProvider, NODE_MODE_DEVELOPMENT, NODE_MODE_PRODUCTION,
    ProviderHello,
};
use nv_stx_kms_client::session::{ClientKey, LocalKmsConfig};
use nv_stx_types::id::NodeId;
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::InstanceRef;

use crate::acceptor::{Identity, read_identity_file};
use crate::config::KmsConfig;
use crate::node_mode::NodeState;

/// The size cap of the `kms.pinned_root` file (one PEM certificate).
const MAX_ROOT_FILE: u64 = 64 * 1024;

/// The `HELLO` node mode and development epoch of `node` (0 in production, the epoch in development); `None` for a mode
/// in transition, which has no `nvkms/1` form.
fn hello_mode(node: NodeState) -> Option<(u32, u64)> {
    match node.mode {
        NodeMode::Production => Some((NODE_MODE_PRODUCTION, 0)),
        NodeMode::Development => Some((NODE_MODE_DEVELOPMENT, node.epoch.get())),
        _ => None,
    }
}

/// The provider `[kms]` describes, for this storage `instance` on its verified identity, probed on `probe` when storage
/// serves a namespace at start (otherwise the first namespace used opens its session).
///
/// # Errors
/// A start refusal (exit 78): the pinned root is unreadable or not exactly one certificate, the service key cannot be
/// read, the node mode has no `HELLO` form, or the verified identity names an all-zero node. Never the KMS's state.
pub(crate) async fn at_start(
    cfg: &KmsConfig,
    ident: &Identity,
    instance: InstanceRef,
    node: NodeState,
    probe: Option<NamespaceScope>,
) -> Result<KeyProviderHandle, String> {
    let root_pem = read_identity_file(&cfg.pinned_root, MAX_ROOT_FILE, false, "kms.pinned_root")
        .map_err(|e| e.0)?;
    let mut roots = nv_stx_identity::cert::pem_certificates(&root_pem)
        .map_err(|c| format!("kms.pinned_root: {}", c.as_str()))?;
    let (Some(pinned_root), None) = (roots.pop(), roots.pop()) else {
        return Err("kms.pinned_root: must hold exactly one certificate".into());
    };
    let client = ident.kms_client().map_err(|e| e.0)?;
    let (node_mode, development_epoch) = hello_mode(node).ok_or_else(|| {
        format!(
            "kms: node mode {} has no nvkms/1 HELLO form",
            node.mode.as_str()
        )
    })?;
    let node_id = NodeId::from_bytes(ident.node_id())
        .map_err(|_| "kms: the verified identity names an all-zero node".to_owned())?;
    let local = LocalKmsConfig {
        socket: cfg.socket.clone(),
        pinned_root,
        expected_kms_uri: cfg.expected_kms_uri.clone(),
        chain: client.chain.into_iter().map(Into::into).collect(),
        // SEAM-13 INV-ID-14: storage's own service key, signing in its role key store; it never leaves the store
        key: ClientKey::Signer(Arc::new(client.signer)),
        io_timeout: cfg.io_timeout,
        call_deadline_ms: cfg.call_deadline_ms,
    };
    let hello = ProviderHello {
        role: KmsClientRole::Storage,
        node_id,
        instance_id: instance.id,
        instance_generation: instance.generation.get(),
        admission_result: client.admission_result,
        node_mode,
        development_epoch,
        // audit only (SEAM-15 §3.12.4): storage has no release digest source yet
        software_digest: [0u8; 32],
        purposes: vec![KeyPurpose::ObjectRecord],
    };
    let provider = Arc::new(KmsProvider::new(local, hello));
    let keys = KeyProviderHandle::Present(Arc::clone(&provider));
    let Some(scope) = probe else {
        tracing::info!(
            data_kms = keys.status().as_str(),
            socket = %cfg.socket.display(),
            "storage: data-KMS configured; no namespace served at start, so the first namespace used opens its session"
        );
        return Ok(keys);
    };
    // the probe blocks on the socket (each step bounded by io_timeout_ms), so it runs off the runtime's workers
    let outcome = tokio::task::spawn_blocking(move || provider.probe(&scope)).await;
    let status = keys.status();
    match outcome {
        Ok(Ok(())) => tracing::info!(
            data_kms = status.as_str(),
            socket = %cfg.socket.display(),
            namespace = ?scope,
            "storage: data-KMS probe: connected and admitted (HELLO)"
        ),
        Ok(Err(e)) => tracing::warn!(
            data_kms = status.as_str(),
            reason = status.reason().unwrap_or("-"),
            error = ?e,
            socket = %cfg.socket.display(),
            namespace = ?scope,
            "storage: data-KMS probe failed; starting anyway, and every key-using request fails closed"
        ),
        Err(e) => tracing::error!(
            data_kms = status.as_str(),
            error = %e,
            "storage: data-KMS probe did not finish; every key-using request fails closed"
        ),
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nv_stx_types::generation::DevelopmentEpoch;

    #[test]
    fn hello_mode_production_is_epoch_zero_and_development_carries_its_epoch() {
        let at = |mode, epoch| NodeState {
            mode,
            epoch: DevelopmentEpoch::new(epoch).unwrap(),
        };
        assert_eq!(
            hello_mode(crate::node_mode::at_start()),
            Some((NODE_MODE_PRODUCTION, 0))
        );
        assert_eq!(
            hello_mode(at(NodeMode::Development, 5)),
            Some((NODE_MODE_DEVELOPMENT, 5))
        );
        for m in [
            NodeMode::EnteringDevelopment,
            NodeMode::Disabling,
            NodeMode::ProductionIneligible,
        ] {
            assert_eq!(hello_mode(at(m, 5)), None, "{m:?}");
        }
    }
}
