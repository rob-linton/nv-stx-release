//! SEAM-24 §3.11: the backup manifest body a T2-1 `Full` writes, its commitment digest, and the two signing inputs
//! (nv-stx7's SEAM-13 ruling of 16 November 2026, OD-BAK-04 (a): the storage service leaf signs both):
//! - the manifest: [`MANIFEST_PREFIX`] ‖ commitment;
//! - the seal: [`SEAL_PREFIX`] ‖ the acceptance without its signature and chain.
//!
//! The prefixes differ, so a manifest signature never verifies as a seal signature over the same bytes, nor the
//! reverse. Signing and verification are T2-1c's; this module only builds bytes.
//!
//! The commitment ([`commitment`]) is the SHA-256 of the body's one protobuf byte form; it is the manifest digest the
//! ticket chain (`prev_manifest_digest`, A7) and the acceptance carry. The body lists every other object's receipt
//! (snapshot and inventory parts with their SHA-256), so it commits to the whole checkpoint (§3.9.3 "Readback").

use prost::Message;

use crate::families;
use crate::proposal::{CheckpointProposal, CheckpointTicket};
use crate::wire::{self, kind_code};

/// The manifest signing input's prefix.
pub const MANIFEST_PREFIX: &[u8] = b"nv-stx backup-manifest v1";
/// The seal signing input's prefix.
pub const SEAL_PREFIX: &[u8] = b"nv-stx backup-seal v1";

/// The manifest body of the checkpoint `t` opened and `p` proposes, written at `created_tso` (advisory).
#[must_use]
pub fn body(t: &CheckpointTicket, p: &CheckpointProposal, created_tso: u64) -> wire::Manifest {
    wire::Manifest {
        repository: p.repository.as_bytes().to_vec(),
        checkpoint_id: p.checkpoint_id.as_bytes().to_vec(),
        seq: p.seq,
        kind: kind_code(p.kind),
        base_seq: p.base_seq,
        prev_manifest_digest: p.prev_manifest_digest.map(|d| d.to_vec()),
        tenant: t.tenant.as_bytes().to_vec(),
        namespace: p.namespace.as_bytes().to_vec(),
        profile_version: t.profile_version,
        provider_profile_generation: t.provider_profile_generation,
        policy_generation: p.policy_generation,
        barrier: Some(wire::Barrier::from(&t.barrier)),
        protection: Some(wire::Protection::from(&p.protection)),
        snapshot_parts: p.snapshot_parts.iter().map(wire::Receipt::from).collect(),
        inventory: Some(wire::Inventory::from(&p.inventory)),
        data: Some(wire::Data::from(&p.data)),
        key_dependencies: p.key_dependencies.iter().map(wire::KeyDep::from).collect(),
        key_dependencies_digest: p.key_dependencies_digest.to_vec(),
        encryption: Some(wire::Encryption::from(&p.encryption)),
        writer_release: p.provider_release.0.to_vec(),
        families: families::snapshot_families()
            .into_iter()
            .map(u32::from)
            .collect(),
        extension_state_digest: p.extension_state_digest.to_vec(),
        created_tso,
        // SEAM-24 INV-BAK-07: (nv-stx7's SEAM-13 I3) the signed body binds the envelope root beside tenant, namespace,
        // repository and seq
        envelopes: Some(wire::Envelopes::from(&p.envelopes)),
    }
}

/// `m` without its advisory fields (`created_tso`): what A9 compares.
#[must_use]
pub fn strip(m: &wire::Manifest) -> wire::Manifest {
    wire::Manifest {
        created_tso: 0,
        ..m.clone()
    }
}

/// The manifest digest: SHA-256 (`sha256`) of the body's bytes.
#[must_use]
pub fn commitment(m: &wire::Manifest, sha256: &dyn Fn(&[u8]) -> [u8; 32]) -> [u8; 32] {
    sha256(&m.encode_to_vec())
}

/// What the storage leaf signs for a manifest: [`MANIFEST_PREFIX`] ‖ `commitment`.
#[must_use]
pub fn manifest_signing_input(commitment: &[u8; 32]) -> Vec<u8> {
    [MANIFEST_PREFIX, commitment.as_slice()].concat()
}

/// The seal input: the acceptance's bytes without `signature` and `chain` (they are what the signature produces).
#[must_use]
pub fn seal_input(acceptance: &wire::Acceptance) -> Vec<u8> {
    wire::Acceptance {
        signature: Vec::new(),
        chain: Vec::new(),
        ..acceptance.clone()
    }
    .encode_to_vec()
}

/// What the storage leaf signs for a seal: [`SEAL_PREFIX`] ‖ [`seal_input`].
#[must_use]
pub fn seal_signing_input(acceptance: &wire::Acceptance) -> Vec<u8> {
    [SEAL_PREFIX, seal_input(acceptance).as_slice()].concat()
}
