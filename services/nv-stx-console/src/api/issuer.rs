//! The console's device-management issuer (WP-D0-09 slice 3, PR 3a; SEAM-23 §3.4.4, SEAM-13 §3.6; nv-stx3's owner
//! ruling of 7 November 2026).
//!
//! - Two keys in the console's key store, created by `init` beside the `console.api` TLS key ([`create_keys`]), or by
//!   the first `serve` of a console initialised before them ([`Issuer::open`]): the device-management CA key
//!   [`DEVICE_CA_KEY`] and the SEPARATE desired-state key [`DESIRED_STATE_KEY`] (SEAM-23 INV-CON-48: separate roots).
//!   Neither private key leaves the store or is logged; only their public keys and the store's signatures come out.
//! - `serve` issues the CA certificate over the CA key ([`nv_stx_identity::cert::issue_device_mgmt_ca`]); the first
//!   consuming redeem issues the card's credential under it ([`Issuer::issue`]), and the console stores the chain in
//!   the `RegisteredDevice` so a re-delivery is byte-identical (INV-CON-06).
//! - The desired-state key signs nothing yet (receipts and transfer authorizations are later slices); its SPKI is
//!   delivered for the card to pin (`desired_state_key_spki_b64`).
//!
//! Time: the console's system clock (no SEAM-06 trusted time yet).

use std::sync::Arc;

use nv_stx_identity::cert::{
    CertError, CertificateDer, CredentialRequest, IssueTime, MgmtCredential, issue_device_mgmt_ca,
    issue_mgmt_credential,
};
use nv_stx_identity::keystore::{KeyStoreError, ServiceKeyStore};
use nv_stx_types::id::{ConsoleId, NodeId};

/// The device-management CA key's name in the console key store.
pub(crate) const DEVICE_CA_KEY: &str = "device-mgmt-ca";
/// The desired-state key's name in the console key store.
pub(crate) const DESIRED_STATE_KEY: &str = "desired-state";

/// `init`: creates both keys (an existing key is `KeyStoreError::Exists`, never replaced).
pub(crate) fn create_keys(keys: &dyn ServiceKeyStore) -> Result<(), KeyStoreError> {
    keys.generate(DEVICE_CA_KEY)?;
    keys.generate(DESIRED_STATE_KEY)?;
    Ok(())
}

/// The public key of `name`, creating the key when the store has none.
fn ensure(keys: &dyn ServiceKeyStore, name: &str) -> Result<Vec<u8>, KeyStoreError> {
    match keys.public_key_spki(name) {
        Err(KeyStoreError::NotFound) => keys.generate(name),
        r => r,
    }
}

/// The serving console's issuer: the key store, the CA certificate and the desired-state public key.
pub(crate) struct Issuer {
    keys: Arc<dyn ServiceKeyStore + Send + Sync>,
    console_id: ConsoleId,
    ca_cert: CertificateDer<'static>,
    desired_state_spki: Vec<u8>,
}

impl std::fmt::Debug for Issuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Issuer")
            .field("console_id", &self.console_id)
            .finish_non_exhaustive()
    }
}

impl Issuer {
    /// Opens the issuer over `keys` for `console_id` at `now_s` (Unix seconds): both keys, created if absent, and a CA
    /// certificate issued now. The error names what failed, never key material.
    pub(crate) fn open(
        keys: Arc<dyn ServiceKeyStore + Send + Sync>,
        console_id: ConsoleId,
        now_s: u64,
    ) -> Result<Self, String> {
        let ca_spki = ensure(keys.as_ref(), DEVICE_CA_KEY)
            .map_err(|e| format!("device-management CA key: {e}"))?;
        let desired_state_spki = ensure(keys.as_ref(), DESIRED_STATE_KEY)
            .map_err(|e| format!("desired-state key: {e}"))?;
        // SEAM-23 INV-CON-48: the device-management CA and the desired-state key are separate roots
        if ca_spki == desired_state_spki {
            return Err("the device-management CA and desired-state keys are the same key".into());
        }
        let ca_cert =
            issue_device_mgmt_ca(keys.as_ref(), DEVICE_CA_KEY, &console_id, IssueTime(now_s))
                .map_err(|e| format!("device-management CA certificate: {e}"))?;
        Ok(Self {
            keys,
            console_id,
            ca_cert,
            desired_state_spki,
        })
    }

    /// The desired-state key's SubjectPublicKeyInfo DER.
    pub(crate) fn desired_state_spki(&self) -> &[u8] {
        &self.desired_state_spki
    }

    /// The card's management credential, `[leaf, CA]`, over `mk_spki` for (`console_identity`, `node_id`,
    /// `binding_generation`), issued at `now_s`.
    pub(crate) fn issue(
        &self,
        mk_spki: &[u8],
        console_identity: &str,
        node_id: &NodeId,
        binding_generation: u64,
        now_s: u64,
    ) -> Result<MgmtCredential, CertError> {
        issue_mgmt_credential(
            self.keys.as_ref(),
            DEVICE_CA_KEY,
            &self.ca_cert,
            &self.console_id,
            &CredentialRequest {
                mk_spki,
                console_identity,
                node_id,
                binding_generation,
            },
            IssueTime(now_s),
        )
    }
}
