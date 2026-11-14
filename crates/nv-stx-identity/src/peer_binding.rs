//! The HELLO channel-binding proof (SEAM-13 §3.14, 0.22): `transcript_v1` and the proofs over it.
//!
//! One construction serves both transports (mTLS and Unix-domain `SOCK_SEQPACKET`). The acceptor's proof travels in
//! HELLO_ACK with `signer_side` 2; the initiator's travels in SEAM-08 0.9's HELLO_FINISH with `signer_side` 1. The two
//! transcripts carry the same fields, but `signer_side` and `signer_trust_bundle_generation` are the signer's own, so
//! their bytes differ: `signer_side` is the domain separator, and a proof made over one side's bytes never verifies as
//! the other side's ([`verify_proof`] rebuilds the transcript itself, with the side it is told the signer has).
//!
//! The proof is ECDSA P-256 SHA-256 in ASN.1 DER (at most 72 bytes) by the signer's admitted service key, made through
//! [`ServiceKeyStore::sign`], so no key bytes ever reach this module.

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, ParsedPublicKey};

use crate::keystore::ServiceKeyStore;
use crate::tls::PeerAuthAlg;

/// The transcript label and its terminator (§3.14).
pub const TRANSCRIPT_LABEL_V1: &[u8] = b"nv-stx/peer-binding/v1\0";

/// Length of `transcript_v1`: label 23, transport 1, side 1, two (node 16, role 2), two nonces 32, transport binding
/// 32, two instance generations 8, the signer's trust-bundle generation 8 and the cap-key-shares digest 32.
pub const TRANSCRIPT_V1_LEN: usize = 23 + 1 + 1 + 18 + 18 + 32 + 32 + 32 + 8 + 8 + 8 + 32;

/// Largest DER ECDSA P-256 signature (§3.14 "DER, ≤ 72 bytes"; SEAM-08 §3.6 bounds the field 1..=72).
pub const MAX_PROOF_LEN: usize = 72;

/// `cap_key_shares_digest` on an mTLS session: 32 zero bytes (the capability key comes from the TLS exporter).
pub const MTLS_CAP_KEY_SHARES_DIGEST: [u8; 32] = [0; 32];

/// Offset of the DER SPKI's uncompressed P-256 point (after the fixed 26-byte prefix `PeerAuthAlg` checks).
const SPKI_P256_POINT_OFFSET: usize = 26;

/// The session transport (§3.14 `transport`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Transport {
    /// Mutual TLS 1.3.
    Mtls = 1,
    /// Unix-domain `SOCK_SEQPACKET`.
    UnixSeqpacket = 2,
}

/// Which side made a proof (§3.14 `signer_side`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SignerSide {
    /// The session's initiator; its proof travels in HELLO_FINISH (SEAM-08 0.9 rule 15).
    Initiator = 1,
    /// The session's acceptor; its proof travels in HELLO_ACK.
    Acceptor = 2,
}

/// One end of the session: its `NodeId` bytes and SEAM-02 `ServiceRole` code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoint {
    /// `NodeId` (16 bytes).
    pub node_id: [u8; 16],
    /// SEAM-02 `ServiceRole` code.
    pub role: u16,
    /// SEAM-11 instance generation.
    pub instance_generation: u64,
}

/// The fields both sides' transcripts share. The signer's side and trust-bundle generation are added per proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TranscriptFields {
    /// The session transport.
    pub transport: Transport,
    /// The initiator.
    pub initiator: Endpoint,
    /// The acceptor.
    pub acceptor: Endpoint,
    /// The initiator's HELLO nonce.
    pub initiator_nonce: [u8; 32],
    /// The acceptor's HELLO_ACK nonce.
    pub acceptor_nonce: [u8; 32],
    /// The TLS exporter value, or [`unix_transport_binding`] of the signer's own credentials.
    pub transport_binding: [u8; 32],
    /// [`cap_key_shares_digest`] on Unix-domain sessions, [`MTLS_CAP_KEY_SHARES_DIGEST`] on mTLS.
    pub cap_key_shares_digest: [u8; 32],
}

/// Why a proof was not made or did not verify. Every verification failure is the one opaque
/// [`ProofError::KeyPossessionFailed`] (`ID_KEY_POSSESSION_FAILED`), so a refusal says nothing about which field
/// differed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofError {
    /// The proof did not verify, or the key or proof was not a P-256 one (`ID_KEY_POSSESSION_FAILED`).
    KeyPossessionFailed,
    /// The key store could not sign, or produced a signature outside 1..=72 bytes.
    SignFailed,
}

impl core::fmt::Display for ProofError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ProofError::KeyPossessionFailed => f.write_str("channel-binding proof did not verify"),
            ProofError::SignFailed => f.write_str("channel-binding proof could not be made"),
        }
    }
}

impl std::error::Error for ProofError {}

/// `transcript_v1` (§3.14) for `signer`, whose own trust-bundle generation is `signer_trust_bundle_generation`.
/// All integers are big-endian.
pub fn transcript_v1(
    fields: &TranscriptFields,
    signer: SignerSide,
    signer_trust_bundle_generation: u64,
) -> [u8; TRANSCRIPT_V1_LEN] {
    let mut out = [0u8; TRANSCRIPT_V1_LEN];
    let parts: [&[u8]; 14] = [
        TRANSCRIPT_LABEL_V1,
        &[fields.transport as u8],
        &[signer as u8],
        &fields.initiator.node_id,
        &fields.initiator.role.to_be_bytes(),
        &fields.acceptor.node_id,
        &fields.acceptor.role.to_be_bytes(),
        &fields.initiator_nonce,
        &fields.acceptor_nonce,
        &fields.transport_binding,
        &fields.initiator.instance_generation.to_be_bytes(),
        &fields.acceptor.instance_generation.to_be_bytes(),
        &signer_trust_bundle_generation.to_be_bytes(),
        &fields.cap_key_shares_digest,
    ];
    let mut at = 0;
    for p in parts {
        // the parts sum to TRANSCRIPT_V1_LEN exactly (unit-tested), so every slice is in bounds
        if let Some(dst) = out.get_mut(at..at + p.len()) {
            dst.copy_from_slice(p);
        }
        at += p.len();
    }
    out
}

/// `cap_key_shares_digest` on a Unix-domain session (§3.14; SEAM-08 §3.6; SEAM-14 §3.15.1):
/// SHA-256(u16 BE len ‖ initiator share ‖ u16 BE len ‖ acceptor share). `None` for a share over 65,535 bytes.
pub fn cap_key_shares_digest(initiator_share: &[u8], acceptor_share: &[u8]) -> Option<[u8; 32]> {
    let li = u16::try_from(initiator_share.len()).ok()?;
    let la = u16::try_from(acceptor_share.len()).ok()?;
    let mut m = Vec::with_capacity(4 + initiator_share.len() + acceptor_share.len());
    m.extend_from_slice(&li.to_be_bytes());
    m.extend_from_slice(initiator_share);
    m.extend_from_slice(&la.to_be_bytes());
    m.extend_from_slice(acceptor_share);
    digest(&SHA256, &m).as_ref().try_into().ok()
}

/// The Unix-domain `transport_binding` (§3.14): SHA-256(socket path bytes ‖ u32 BE uid ‖ u32 BE gid ‖ u32 BE pid), with
/// the **signer's own** credentials. The verifier computes it from the peer's `SO_PEERCRED` of the connected socket.
pub fn unix_transport_binding(socket_path: &[u8], uid: u32, gid: u32, pid: u32) -> [u8; 32] {
    let mut m = Vec::with_capacity(socket_path.len() + 12);
    m.extend_from_slice(socket_path);
    m.extend_from_slice(&uid.to_be_bytes());
    m.extend_from_slice(&gid.to_be_bytes());
    m.extend_from_slice(&pid.to_be_bytes());
    let d = digest(&SHA256, &m);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Makes `side`'s proof with key `key_name` of `store` (§3.14; the acceptor with [`SignerSide::Acceptor`] for
/// HELLO_ACK, the initiator with [`SignerSide::Initiator`] for HELLO_FINISH).
///
/// # Errors
/// [`ProofError::SignFailed`] when the store refuses or yields a signature outside 1..=72 bytes.
pub fn sign_proof(
    store: &dyn ServiceKeyStore,
    key_name: &str,
    fields: &TranscriptFields,
    side: SignerSide,
    own_trust_bundle_generation: u64,
) -> Result<Vec<u8>, ProofError> {
    let t = transcript_v1(fields, side, own_trust_bundle_generation);
    let sig = store
        .sign(key_name, &t)
        .map_err(|_| ProofError::SignFailed)?;
    if sig.is_empty() || sig.len() > MAX_PROOF_LEN {
        return Err(ProofError::SignFailed);
    }
    Ok(sig)
}

/// Verifies the peer's proof (§3.14 "Verification by the receiver", the signature half). `signer_spki_der` is the DER
/// SubjectPublicKeyInfo of the peer's admitted service key; `signer_side` is the side the peer **has** in this session
/// (never read from the peer's message); `signer_trust_bundle_generation` is the generation the peer sent in its HELLO.
/// The transcript is rebuilt here, never taken from the caller.
///
/// # Errors
/// [`ProofError::KeyPossessionFailed`] for any failure: a proof outside 1..=72 bytes, a key that is not P-256, or a
/// signature that does not verify over this side's transcript.
pub fn verify_proof(
    signer_spki_der: &[u8],
    fields: &TranscriptFields,
    signer_side: SignerSide,
    signer_trust_bundle_generation: u64,
    proof: &[u8],
) -> Result<(), ProofError> {
    // SEAM-13 INV-ID-55: the transcript is rebuilt with the signer's own side and generation, so a proof over the
    // other side's bytes (a reflected proof) never verifies
    if proof.is_empty() || proof.len() > MAX_PROOF_LEN {
        return Err(ProofError::KeyPossessionFailed);
    }
    if PeerAuthAlg::from_spki(signer_spki_der) != PeerAuthAlg::EcdsaP256 {
        return Err(ProofError::KeyPossessionFailed);
    }
    let point = signer_spki_der
        .get(SPKI_P256_POINT_OFFSET..)
        .ok_or(ProofError::KeyPossessionFailed)?;
    let key = ParsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
        .map_err(|_| ProofError::KeyPossessionFailed)?;
    let t = transcript_v1(fields, signer_side, signer_trust_bundle_generation);
    key.verify_sig(&t, proof)
        .map_err(|_| ProofError::KeyPossessionFailed)
}

/// The DER SubjectPublicKeyInfo of a DER leaf certificate (outer SEQUENCE included), parsed by `rustls-webpki` (no
/// first-party ASN.1 parser). `None` when the certificate does not parse. The receiver passes it to [`verify_proof`].
pub fn leaf_spki(leaf_cert_der: &[u8]) -> Option<Vec<u8>> {
    let der = rustls::pki_types::CertificateDer::from(leaf_cert_der);
    webpki::EndEntityCert::try_from(&der)
        .ok()
        .map(|c| c.subject_public_key_info().as_ref().to_vec())
}

/// SHA-256 of [`leaf_spki`]: the `presented_spki_sha256` a service decision must bind (§3.10 rule 2, §3.15 check 5).
pub fn leaf_spki_sha256(leaf_cert_der: &[u8]) -> Option<[u8; 32]> {
    let spki = leaf_spki(leaf_cert_der)?;
    digest(&SHA256, &spki).as_ref().try_into().ok()
}

/// The RFC 8446 §7.5 exporter label of an mTLS session's `transport_binding` (§3.14): empty context, 32 bytes. Never
/// the capability exporter (SEAM-14's `EXPORTER-nv-stx-capability-v1`, whose context is the two HELLO nonces).
pub const PEER_BINDING_EXPORTER_LABEL: &[u8] = b"EXPORTER-nv-stx-peer-binding-v1";

/// The `transport_binding` of an mTLS session (§3.14): the TLS exporter under [`PEER_BINDING_EXPORTER_LABEL`] with an
/// empty context, 32 bytes. Both ends of one TLS session compute the same value and no other session's does, so a
/// proof signed over it never verifies on another connection.
///
/// # Errors
/// [`ProofError::KeyPossessionFailed`] while the handshake is still in progress (rustls exports nothing then).
pub fn mtls_transport_binding<D>(
    conn: &rustls::ConnectionCommon<D>,
) -> Result<[u8; 32], ProofError> {
    conn.export_keying_material([0u8; 32], PEER_BINDING_EXPORTER_LABEL, Some(&[]))
        .map_err(|_| ProofError::KeyPossessionFailed)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn the_peer_binding_label_is_not_the_capability_label() {
        assert_eq!(
            PEER_BINDING_EXPORTER_LABEL,
            b"EXPORTER-nv-stx-peer-binding-v1"
        );
        assert_ne!(
            PEER_BINDING_EXPORTER_LABEL,
            b"EXPORTER-nv-stx-capability-v1"
        );
    }

    #[test]
    fn the_parts_fill_the_transcript_exactly() {
        let f = TranscriptFields {
            transport: Transport::Mtls,
            initiator: Endpoint {
                node_id: [1; 16],
                role: 3,
                instance_generation: 4,
            },
            acceptor: Endpoint {
                node_id: [2; 16],
                role: 5,
                instance_generation: 6,
            },
            initiator_nonce: [7; 32],
            acceptor_nonce: [8; 32],
            transport_binding: [9; 32],
            cap_key_shares_digest: [10; 32],
        };
        let t = transcript_v1(&f, SignerSide::Initiator, 11);
        assert_eq!(TRANSCRIPT_V1_LEN, 213);
        assert_eq!(&t[..23], TRANSCRIPT_LABEL_V1);
        assert_eq!(t[23..25], [1, 1]);
        assert_eq!(&t[t.len() - 32..], &[10; 32]);
        assert_eq!(t[t.len() - 40..t.len() - 32], 11u64.to_be_bytes());
        let a = transcript_v1(&f, SignerSide::Acceptor, 11);
        assert_eq!(a[24], 2);
        assert_ne!(t, a);
    }
}
