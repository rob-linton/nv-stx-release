//! S4.18 T2-1c-2: the kernel's two keys of a checkpoint attempt.
//!
//! - **The attempt MAC** ([`AttemptMac`], ruling R4; SEAM-24 §3.9.3): HMAC-SHA-256 under a 256-bit key drawn from the OS
//!   CSPRNG when `OpenCheckpoint` adopts the ticket, held in memory only and never persisted or sent. Every receipt's
//!   `binding_mac` (the loopback put) and every `ReadSnapshot` cursor tag is made under it, and A8 checks them under it;
//!   a restart forgets it, so a receipt or cursor of an earlier process is never accepted.
//! - **The seal signer** ([`BackupSealer`], nv-stx7's SEAM-13 ruling of 16 November 2026, OD-BAK-04 (a)): storage's own
//!   `svc` leaf signs the `CheckpointAcceptance` over `"nv-stx backup-seal v1"` ‖ the seal input inside its key store
//!   (only the input and the signature cross, the `audit_sealer` pattern), and the answer carries the chain
//!   `[leaf DER, svc-issuing CA DER]`. There is no fallback key: without both certificates the sealer is not built,
//!   and `ProposeCheckpoint` is refused before any acceptance, never answered unsigned. The same leaf signs a held
//!   attempt's manifest (`SignManifest`, S4.18 T2-1d-3a) over `"nv-stx backup-manifest v1"` ‖ its commitment, and the
//!   stored seal's `NXBK` trailer carries the acceptance's own signature.

use std::sync::Arc;

use nv_stx_backup::container::{SIG_ALG_ECDSA_P256_SHA256, SignedTrailer};
use nv_stx_backup::manifest::{manifest_signing_input, seal_signing_input};
use nv_stx_backup::receipt::{ReceiptMac, mac_matches};
use nv_stx_backup::wire::{Acceptance, SignManifestAnswer};
use nv_stx_errors::{ErrorCode, err};
use nv_stx_identity::keystore::ServiceKeyStore;
use nv_stx_types::topology::ServiceRole;
use zeroize::Zeroizing;

/// The cursor tag's domain: a `ReadSnapshot` cursor is `after ‖ HMAC(domain ‖ after)` under the attempt's key.
const CURSOR_DOMAIN: &[u8] = b"nvstx-bak-cursor-v1";

/// One attempt's in-memory HMAC-SHA-256 key (module docs).
pub(crate) struct AttemptMac(aws_lc_rs::hmac::Key);

impl AttemptMac {
    /// A fresh key from the OS CSPRNG.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the CSPRNG fails (nothing is opened then).
    pub(crate) fn fresh() -> Result<Self, ErrorCode> {
        use aws_lc_rs::rand::SecureRandom as _;
        let mut k = Zeroizing::new([0u8; 32]);
        aws_lc_rs::rand::SystemRandom::new()
            .fill(&mut *k)
            .map_err(|_| err::ERR_INTERNAL)?;
        Ok(Self(aws_lc_rs::hmac::Key::new(
            aws_lc_rs::hmac::HMAC_SHA256,
            &*k,
        )))
    }
}

impl ReceiptMac for AttemptMac {
    fn mac(&self, input: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(aws_lc_rs::hmac::sign(&self.0, input).as_ref());
        out
    }
}

/// The cursor CP-005 passes back for the page after stored key `after` (module docs).
pub(crate) fn cursor(mac: &dyn ReceiptMac, after: &[u8]) -> Vec<u8> {
    let tag = mac.mac(&[CURSOR_DOMAIN, after].concat());
    [after, tag.as_slice()].concat()
}

/// The stored key a cursor names, when its tag is this attempt's; `None` for another attempt's or a forged cursor.
pub(crate) fn cursor_key(mac: &dyn ReceiptMac, cursor: &[u8]) -> Option<Vec<u8>> {
    let split = cursor.len().checked_sub(32)?;
    let (after, tag) = cursor.split_at(split);
    let tag: [u8; 32] = tag.try_into().ok()?;
    // SEAM-24 INV-BAK-07: a cursor never moves between attempts (another attempt's key cannot have tagged it)
    mac_matches(mac, &[CURSOR_DOMAIN, after].concat(), &tag).then(|| after.to_vec())
}

/// (S4.18 T2-1e) The `record_ref` tag's domain.
const REF_DOMAIN: &[u8] = b"nvstx-bak-fetch-ref-v1";

/// The tag input of a `record_ref`: domain ‖ attempt ‖ `T` u64 ‖ record ID ‖ stored key.
fn ref_input(attempt: &[u8; 16], t: u64, rid: &[u8; 16], key: &[u8]) -> Vec<u8> {
    [REF_DOMAIN, attempt, &t.to_be_bytes(), rid, key].concat()
}

/// (S4.18 T2-1e, nv-stx6's C2) The opaque `FetchRecords` reference of record `rid` at stored key `key` of the snapshot
/// at `t` of `attempt`: `rid ‖ key ‖ HMAC(domain ‖ attempt ‖ t ‖ rid ‖ key)` under the attempt's key.
pub(crate) fn record_ref(
    mac: &dyn ReceiptMac,
    attempt: &[u8; 16],
    t: u64,
    rid: &[u8; 16],
    key: &[u8],
) -> Vec<u8> {
    let tag = mac.mac(&ref_input(attempt, t, rid, key));
    [rid.as_slice(), key, tag.as_slice()].concat()
}

/// The record ID and stored key a reference names, when its tag is this attempt's at `t`; `None` for another
/// attempt's, another `T`'s, a flipped byte or a forged reference.
pub(crate) fn open_ref(
    mac: &dyn ReceiptMac,
    attempt: &[u8; 16],
    t: u64,
    r: &[u8],
) -> Option<([u8; 16], Vec<u8>)> {
    let split = r.len().checked_sub(32)?;
    let (body, tag) = r.split_at(split);
    let tag: [u8; 32] = tag.try_into().ok()?;
    let (rid, key) = body.split_at_checked(16)?;
    let rid: [u8; 16] = rid.try_into().ok()?;
    if key.is_empty() {
        return None;
    }
    // SEAM-24 INV-BAK-07: a reference never moves between attempts or snapshots (C2: the MAC is not tenancy, C1 is)
    mac_matches(mac, &ref_input(attempt, t, &rid, key), &tag).then(|| (rid, key.to_vec()))
}

/// Storage's seal signer (module docs).
pub(crate) struct BackupSealer {
    store: Arc<dyn ServiceKeyStore + Send + Sync>,
    name: &'static str,
    /// `[leaf DER, svc-issuing CA DER]`.
    chain: Vec<Vec<u8>>,
    node: [u8; 16],
    spki_sha256: [u8; 32],
}

impl core::fmt::Debug for BackupSealer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BackupSealer").finish_non_exhaustive()
    }
}

impl BackupSealer {
    /// The signer over key `name` of `store` for `node`, whose chain starts `[leaf, issuing CA]` (more is dropped)
    /// and whose leaf SPKI SHA-256 is `spki_sha256`; `None` without both certificates (no fallback key).
    pub(crate) fn new(
        store: Arc<dyn ServiceKeyStore + Send + Sync>,
        name: &'static str,
        chain: &[Vec<u8>],
        node: [u8; 16],
        spki_sha256: [u8; 32],
    ) -> Option<Self> {
        let [leaf, ca, ..] = chain else {
            return None;
        };
        if leaf.is_empty() || ca.is_empty() {
            return None;
        }
        Some(Self {
            store,
            name,
            chain: vec![leaf.clone(), ca.clone()],
            node,
            spki_sha256,
        })
    }

    /// `a` signed: the signer fields set, then the signature over the seal signing input, then the chain.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the key store does not sign (never an unsigned answer).
    pub(crate) fn seal(&self, mut a: Acceptance) -> Result<Acceptance, ErrorCode> {
        a.signer_node = self.node.to_vec();
        a.signer_role = u32::from(ServiceRole::Storage.code());
        a.signer_spki_sha256 = self.spki_sha256.to_vec();
        a.signature = Vec::new();
        a.chain = Vec::new();
        // SEAM-13 INV-ID-14: the signature is made inside the key store; only the input and the output cross
        a.signature = self
            .store
            .sign(self.name, &seal_signing_input(&a))
            .map_err(|_| {
                tracing::error!("recovery: the svc leaf key did not sign a checkpoint seal");
                err::ERR_INTERNAL
            })?;
        a.chain.clone_from(&self.chain);
        Ok(a)
    }

    /// The `NXBK` trailer of a seal this sealer signed (`signature` over the seal signing input of its acceptance).
    pub(crate) fn trailer(&self, signature: Vec<u8>) -> SignedTrailer {
        SignedTrailer {
            alg: SIG_ALG_ECDSA_P256_SHA256,
            signer_spki_sha256: self.spki_sha256,
            signature,
        }
    }

    /// The SHA-256 of the leaf's DER SubjectPublicKeyInfo (the trailer's signer digest).
    pub(crate) fn spki_sha256(&self) -> [u8; 32] {
        self.spki_sha256
    }

    /// (S4.18) The `NXBK` trailer of the repository descriptor of header `h` and `body`: the leaf's signature over the
    /// container's generic signing input (`"nv-stx/bak/nxbk-trailer/v1\0"` ‖ header ‖ body), never one of the
    /// manifest's or the seal's domain-tagged inputs.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the header is refused or the key store does not sign (never an unsigned descriptor).
    pub(crate) fn sign_descriptor(
        &self,
        h: &nv_stx_backup::container::ContainerHeader,
        body: &[u8],
    ) -> Result<SignedTrailer, ErrorCode> {
        if h.kind != nv_stx_backup::container::ObjectKind::Repository {
            return Err(err::ERR_INTERNAL);
        }
        let input = nv_stx_backup::container::signing_input(h, body, &super::sha256)
            .map_err(|_| err::ERR_INTERNAL)?;
        // SEAM-13 INV-ID-14: the signature is made inside the key store; only the input and the output cross
        let signature = self.store.sign(self.name, &input).map_err(|_| {
            tracing::error!("recovery: the svc leaf key did not sign a repository descriptor");
            err::ERR_INTERNAL
        })?;
        Ok(self.trailer(signature))
    }

    /// (S4.18 T2-1d-3a, `SignManifest`) The manifest trailer over `"nv-stx backup-manifest v1"` ‖ `commitment` (nv-stx6's
    /// conditions 1 and 5: the kernel's own commitment, never caller bytes; the answer carries the signature, its
    /// algorithm, the signer digest and the chain, never the key).
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the key store does not sign (never an unsigned answer).
    pub(crate) fn sign_manifest(
        &self,
        commitment: &[u8; 32],
    ) -> Result<SignManifestAnswer, ErrorCode> {
        // SEAM-13 INV-ID-14: the signature is made inside the key store; only the input and the output cross
        let signature = self
            .store
            .sign(self.name, &manifest_signing_input(commitment))
            .map_err(|_| {
                tracing::error!("recovery: the svc leaf key did not sign a backup manifest");
                err::ERR_INTERNAL
            })?;
        Ok(SignManifestAnswer {
            alg: u32::from(SIG_ALG_ECDSA_P256_SHA256),
            signer_spki_sha256: self.spki_sha256.to_vec(),
            signature,
            chain: self.chain.clone(),
        })
    }

    /// (S4.18 T5-1) The leaf's SubjectPublicKeyInfo (DER): the anchor the kernel verifies its own export packages under.
    pub(crate) fn leaf_spki(&self) -> Option<Vec<u8>> {
        nv_stx_identity::peer_binding::leaf_spki(self.chain.first()?)
    }

    /// (S4.18 T5-1, `SignExportManifest`) The export manifest trailer over `"nv-stx export-manifest v1"` ‖ `digest`
    /// (SHA-256 of a manifest body the kernel checked; its own domain, so neither a backup manifest's nor a seal's
    /// signature verifies as it, nor it as them). The answer carries what [`Self::sign_manifest`]'s does, never the key.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the key store does not sign (never an unsigned answer).
    pub(crate) fn sign_export_manifest(
        &self,
        digest: &[u8; 32],
    ) -> Result<SignManifestAnswer, ErrorCode> {
        // SEAM-13 INV-ID-14: the signature is made inside the key store; only the input and the output cross
        let input = nv_stx_backup::export::manifest_signing_input(digest);
        let signature = self.store.sign(self.name, &input).map_err(|_| {
            tracing::error!("recovery: the svc leaf key did not sign an export manifest");
            err::ERR_INTERNAL
        })?;
        Ok(SignManifestAnswer {
            alg: u32::from(SIG_ALG_ECDSA_P256_SHA256),
            signer_spki_sha256: self.spki_sha256.to_vec(),
            signature,
            chain: self.chain.clone(),
        })
    }
}
