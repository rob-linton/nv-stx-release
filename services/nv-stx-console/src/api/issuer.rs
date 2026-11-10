//! The console's device-management issuer (WP-D0-09 slice 3, PR 3a; SEAM-23 §3.4.4, SEAM-13 §3.6; nv-stx3's owner
//! ruling of 7 November 2026).
//!
//! - Two keys in the console's key store, created by `init` beside the `console.api` TLS key ([`create_keys`]), or by
//!   the first `serve` of a console initialised before them while no registered device holds a chain ([`Issuer::open`];
//!   with one, a missing key refuses `serve` and is never re-created): the device-management CA key
//!   [`DEVICE_CA_KEY`] and the SEPARATE desired-state key [`DESIRED_STATE_KEY`] (SEAM-23 INV-CON-48: separate roots).
//!   Neither private key leaves the store or is logged; only their public keys and the store's signatures come out.
//! - `serve` issues the CA certificate over the CA key ([`nv_stx_identity::cert::issue_device_mgmt_ca`]); the first
//!   consuming redeem issues the card's credential under it ([`Issuer::issue`]), and the console stores the chain in
//!   the `RegisteredDevice` so a re-delivery is byte-identical (INV-CON-06).
//! - The CA key also signs the unattended enrollment grants (SEAM-13 §3.6 rule 7: COSE_Sign1, ES256, over
//!   deterministic CBOR; [`Issuer::sign_grant`]). The store's DER signature is converted to COSE's fixed `r || s`.
//! - The desired-state key signs the §3.15.3 desired-state receipts ([`Issuer::sign_receipt`], WP-D1-01 T5; transfer
//!   authorizations are a later slice); its SPKI is delivered for the card to pin (`desired_state_key_spki_b64`).
//!
//! Time: the console's system clock (no SEAM-06 trusted time yet).

use std::sync::Arc;

use nv_stx_dcbor::DValue;
use nv_stx_dcbor::cose::{CoseAlg, Sign1Error, Sign1Header, sign1};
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

/// Why [`Issuer::open`] refused.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum OpenError {
    /// The key `.0` is missing while a registered device holds a credential chain: never re-created.
    Missing(&'static str),
    /// Anything else; names what failed, never key material.
    Other(String),
}

/// The public key of `name`. A missing key is created only while `bound` is false, that is while no registered device
/// holds a stored credential chain (a fresh store, or one initialised before PR 3a). Once one does, a missing key is
/// refused and never re-created: a new key would silently break every bound card, which identifies the CA by SPKI
/// (0x8021 key 9) and pins the desired-state key (key 17). nv-stx3's SEAM-23 ruling, 7 November 2026; re-creating a
/// key over bound devices is a later key-rotation command.
fn ensure(
    keys: &dyn ServiceKeyStore,
    name: &'static str,
    bound: bool,
) -> Result<Vec<u8>, OpenError> {
    match keys.public_key_spki(name) {
        Err(KeyStoreError::NotFound) if bound => Err(OpenError::Missing(name)),
        Err(KeyStoreError::NotFound) => keys
            .generate(name)
            .map_err(|e| OpenError::Other(format!("{name} key: {e}"))),
        r => r.map_err(|e| OpenError::Other(format!("{name} key: {e}"))),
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
    /// Opens the issuer over `keys` for `console_id` at `now_s` (Unix seconds): both keys, and a CA certificate issued
    /// now. A missing key is created only while `bound` is false (no registered device holds a stored chain); with
    /// `bound`, it is [`OpenError::Missing`] ([`ensure`]). The error names what failed, never key material.
    pub(crate) fn open(
        keys: Arc<dyn ServiceKeyStore + Send + Sync>,
        console_id: ConsoleId,
        now_s: u64,
        bound: bool,
    ) -> Result<Self, OpenError> {
        let ca_spki = ensure(keys.as_ref(), DEVICE_CA_KEY, bound)?;
        let desired_state_spki = ensure(keys.as_ref(), DESIRED_STATE_KEY, bound)?;
        // SEAM-23 INV-CON-48: the device-management CA and the desired-state key are separate roots (the one rule,
        // `custody::first_shared_pair`, which `serve` also applies to all four console keys)
        if let Some((a, b)) = crate::custody::first_shared_pair(&[
            (DEVICE_CA_KEY, &ca_spki),
            (DESIRED_STATE_KEY, &desired_state_spki),
        ]) {
            return Err(OpenError::Other(format!(
                "the {a} and {b} keys are the same key"
            )));
        }
        let ca_cert =
            issue_device_mgmt_ca(keys.as_ref(), DEVICE_CA_KEY, &console_id, IssueTime(now_s))
                .map_err(|e| OpenError::Other(format!("device-management CA certificate: {e}")))?;
        Ok(Self {
            keys,
            console_id,
            ca_cert,
            desired_state_spki,
        })
    }

    /// The device-management CA certificate this `serve` issued over [`DEVICE_CA_KEY`]: the trust anchor (its subject
    /// and key, never its DER) of the channel route's client certificates (SEAM-23 owner ruling R-C4).
    pub(crate) fn ca_cert(&self) -> &CertificateDer<'static> {
        &self.ca_cert
    }

    /// The desired-state key's SubjectPublicKeyInfo DER.
    pub(crate) fn desired_state_spki(&self) -> &[u8] {
        &self.desired_state_spki
    }

    /// An unattended enrollment grant's COSE_Sign1 over `payload` (deterministic CBOR, no external AAD), signed with
    /// the device-management CA key (SEAM-13 §3.6 rule 7; SEAM-23 §3.4.5).
    pub(crate) fn sign_grant(&self, payload: &DValue) -> Result<Vec<u8>, Sign1Error> {
        sign1(&Sign1Header::new(CoseAlg::Es256), payload, &[], |tbs| {
            self.keys
                .sign(DEVICE_CA_KEY, tbs)
                .ok()
                .and_then(|der| der_to_fixed(&der))
        })
    }

    /// A desired-state receipt's COSE_Sign1 (SEAM-23 §3.15.3; WP-D1-01 T5), signed with the desired-state key, never
    /// the CA key (INV-CON-48: separate roots), ES256 as the `alg` the card pinned at redeem records.
    pub(crate) fn sign_receipt(
        &self,
        receipt: &nv_stx_console_proto::receipt::DesiredStateReceipt,
    ) -> Result<Vec<u8>, nv_stx_console_proto::receipt::ReceiptError> {
        receipt.sign(|tbs| {
            self.keys
                .sign(DESIRED_STATE_KEY, tbs)
                .ok()
                .and_then(|der| der_to_fixed(&der))
        })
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

/// An ECDSA P-256 signature from ASN.1 DER (`SEQUENCE { INTEGER r, INTEGER s }`, short-form lengths: at most 72
/// bytes) to COSE's fixed 64-byte `r || s` (RFC 9053 §2.1). `None` for anything else.
fn der_to_fixed(der: &[u8]) -> Option<Vec<u8>> {
    let rest = der.strip_prefix(&[0x30])?;
    let (&len, rest) = rest.split_first()?;
    if usize::from(len) != rest.len() {
        return None;
    }
    let (r, rest) = der_uint(rest)?;
    let (s, rest) = der_uint(rest)?;
    if !rest.is_empty() {
        return None;
    }
    let mut out = vec![0u8; 64];
    out.get_mut(32usize.checked_sub(r.len())?..32)?
        .copy_from_slice(r);
    out.get_mut(64usize.checked_sub(s.len())?..64)?
        .copy_from_slice(s);
    Some(out)
}

/// One DER INTEGER of at most 32 value bytes (its sign byte dropped), and the bytes after it.
fn der_uint(b: &[u8]) -> Option<(&[u8], &[u8])> {
    let rest = b.strip_prefix(&[0x02])?;
    let (&len, rest) = rest.split_first()?;
    let (v, rest) = rest.split_at_checked(usize::from(len))?;
    let v = match v {
        [0, tail @ ..] if tail.first().is_some_and(|x| x & 0x80 != 0) => tail,
        _ => v,
    };
    (!v.is_empty() && v.len() <= 32).then_some((v, rest))
}

#[cfg(test)]
mod der_tests {
    use super::der_to_fixed;

    #[test]
    fn der_signatures_become_fixed_r_s_and_anything_else_is_refused() {
        // r with a sign byte, s short (31 bytes): both left-padded into 32
        let mut der = vec![0x30, 2 + 33 + 2 + 31, 0x02, 33, 0x00];
        der.extend([0x80; 32]);
        der.extend([0x02, 31]);
        der.extend([0x11; 31]);
        let f = der_to_fixed(&der).unwrap();
        assert_eq!(&f[..32], &[0x80; 32]);
        assert_eq!(f[32], 0);
        assert_eq!(&f[33..], &[0x11; 31]);
        for bad in [&der[..der.len() - 1], &[0x31, 0][..], &[][..]] {
            assert_eq!(der_to_fixed(bad), None);
        }
        let mut long = vec![0x30, 2 + 33 + 2 + 1, 0x02, 33, 0x01];
        long.extend([0x80; 32]);
        long.extend([0x02, 1, 1]);
        assert_eq!(der_to_fixed(&long), None, "a 33-byte r without a sign byte");
    }
}
