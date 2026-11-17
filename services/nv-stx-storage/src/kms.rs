//! WP-M0-20 task 4c: storage's data-KMS key provider (`[kms]`, SEAM-15 §3.9, §3.12).
//!
//! With `[kms]`, storage's key provider is `KeyProviderHandle::Present` over the colocated `kms.local` authority. Its
//! client presents storage's own service identity (the `svc` leaf it presents to peers, signed through its role key
//! store; SEAM-13 INV-ID-14) and its own admission result in `HELLO`, never a new secret. The `HELLO`'s node mode is
//! that verified decision's mode and development epoch (`ProviderHello::storage`), never the pilot constant: the
//! decision is what the KMS verifies, and the colocated development KMS admits only development nodes (SEAM-22
//! INV-KMS-27), so a bed storage with a development decision for the `kms` audience reaches `ready`, and a production
//! decision is refused. The start probes once (connect and `HELLO` for one namespace storage serves) and logs the
//! outcome; an unreachable or refusing KMS never fails the start: [`KeyProviderHandle::status`] reports it and every
//! key-using request fails closed. Without `[kms]` the provider is `Absent`, exactly as before.

use std::sync::Arc;

use nv_stx_kms_client::KeyProviderHandle;
use nv_stx_kms_client::provider::{KmsProvider, ProviderHello};
use nv_stx_kms_client::session::{ClientKey, LocalKmsConfig};
use nv_stx_types::id::NodeId;
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::InstanceRef;

use crate::acceptor::{Identity, read_identity_file};
use crate::config::KmsConfig;

/// The size cap of the `kms.pinned_root` file (one PEM certificate).
const MAX_ROOT_FILE: u64 = 64 * 1024;

/// SEAM-15 OD-KEY-23 (a) (S4.12b C3; XO ruling, 15 November 2026): a process that holds a key provider is not dumpable
/// (`PR_SET_DUMPABLE` = 0), so no core dump, ptrace attach or `/proc/<pid>/mem` read by another user reaches the key
/// state aws-lc keeps in this process's heap outside the locked arena. With `LimitCORE=0` and `MemorySwapMax=0` (the
/// unit) that is the whole of (a); there is no `mlockall`. `Absent` changes nothing: the raw path stays debuggable.
///
/// # Errors
/// A start refusal: the kernel refused `PR_SET_DUMPABLE`.
pub(crate) fn hold(keys: KeyProviderHandle) -> Result<KeyProviderHandle, String> {
    if matches!(keys, KeyProviderHandle::Present(_)) {
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
            .map_err(|e| format!("kms: PR_SET_DUMPABLE refused ({e})"))?;
    }
    Ok(keys)
}

/// The provider `[kms]` describes, for this storage `instance` on its verified identity, probed on `probe` when storage
/// serves a namespace at start (otherwise the first namespace used opens its session).
///
/// # Errors
/// A start refusal (exit 78): the pinned root is unreadable or not exactly one certificate, the service key cannot be
/// read, the verified decision is a development decision with epoch 0, or it names an all-zero node. Never the KMS's
/// state.
pub(crate) async fn at_start(
    cfg: &KmsConfig,
    ident: &Identity,
    instance: InstanceRef,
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
    let node_id = NodeId::from_bytes(ident.node_id())
        .map_err(|_| "kms: the verified identity names an all-zero node".to_owned())?;
    // SEAM-22 INV-KMS-27: the node mode is the verified decision's, so a production node is never sent as development
    let hello = ProviderHello::storage(
        node_id,
        instance.id,
        instance.generation.get(),
        client.admission_result,
        client.mode,
        client.development_epoch,
    )
    .map_err(|e| format!("kms: storage's admission decision has no HELLO form ({e:?})"))?;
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
    let node_mode = hello.node_mode;
    let provider = Arc::new(KmsProvider::new(local, hello));
    let keys = hold(KeyProviderHandle::Present(Arc::clone(&provider)))?;
    let Some(scope) = probe else {
        tracing::info!(
            data_kms = keys.status().as_str(),
            node_mode,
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
            node_mode,
            socket = %cfg.socket.display(),
            namespace = ?scope,
            "storage: data-KMS probe: connected and admitted (HELLO)"
        ),
        Ok(Err(e)) => tracing::warn!(
            data_kms = status.as_str(),
            reason = status.reason().unwrap_or("-"),
            error = ?e,
            node_mode,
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
