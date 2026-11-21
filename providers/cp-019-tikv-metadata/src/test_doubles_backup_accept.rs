//! (S4.18 T2-1b-3) The all-good T2-1 `Full` proposal of a stored ticket, the kernel's readback of its manifest and
//! [`Kernel`], a stand-in for the storage kernel's `accept_checkpoint` (the same pure `validate` A1..A13 and the same
//! commitment; CP-019 has no kernel edge). Used by the in-memory double's tests and the real-TiKV S43 accept case.
//! Test-only (`cfg(test)` or the sealed `test-doubles` feature).

use nv_stx_backup::destination::{DestinationProfile, DurabilityClass, ObjectLockMode};
use nv_stx_backup::proposal::{
    AcceptanceInputs, BakRefusal, CheckpointProposal, CheckpointTicket, InventoryCommitment,
    KeyDependency, ManifestRead, ManifestReadback, MdReads, ProtectionCommitment,
    ReceiptCommitment, key_dependencies_digest, validate,
};
use nv_stx_backup::receipt::{ObjectReceipt, ReceiptMac, ReceiptScope, mac_input};
use nv_stx_backup::{destination_codec, manifest};
use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::id::{EgressGrantId, NamespaceId, TenantId};
use nv_stx_types::name::BucketName;

use crate::backup_accept::CheckpointAcceptance;

/// The admitted CP-005 release.
pub const RELEASE: ArtifactDigest = ArtifactDigest([0xCC; 32]);

/// SHA-256.
#[must_use]
pub fn sha256(b: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b).as_ref());
    out
}

/// The kernel's receipt MAC stand-in (a fixed key).
pub struct KeyedMac;

impl ReceiptMac for KeyedMac {
    fn mac(&self, input: &[u8]) -> [u8; 32] {
        sha256(&[[0x4B; 32].as_slice(), input].concat())
    }
}

/// A development-loopback destination profile's bytes (durability `DestinationCommitted`).
///
/// # Panics
/// Never: the fixed IDs and name are valid.
#[must_use]
#[allow(clippy::unwrap_used)]
pub fn profile_bytes() -> Vec<u8> {
    destination_codec::encode(&DestinationProfile::development_loopback_v1(
        EgressGrantId::from_bytes([0x49; 16]).unwrap(),
        BucketName::new("loopback").unwrap(),
        "backups",
    ))
}

fn receipt(key: &str, fill: u8) -> ObjectReceipt {
    ObjectReceipt {
        key: key.to_owned(),
        size: 100 + u64::from(fill),
        sha256: [fill; 32],
        dest_version_id: Some(format!("v{fill}")),
        etag: format!("\"e{fill}\""),
        retain_until_ms: None,
        lock_mode: Some(ObjectLockMode::Compliance),
        durability: DurabilityClass::DestinationCommitted,
        binding_mac: [0; 32],
    }
}

/// The all-good `Full` proposal of ticket `t` (no prior accepted checkpoint, `records` live records counted at `T`)
/// listing `keys` (strictly ascending), its receipts sealed with [`KeyedMac`].
#[must_use]
pub fn proposal(
    t: &CheckpointTicket,
    records: u64,
    keys: Vec<KeyDependency>,
) -> CheckpointProposal {
    let mut p = CheckpointProposal {
        attempt: t.attempt,
        checkpoint_id: t.checkpoint_id,
        namespace: t.namespace,
        policy: t.policy,
        policy_generation: t.policy_generation,
        repository: t.repository,
        builder_fence: t.builder_fence,
        provider_release: RELEASE,
        seq: t.seq,
        kind: t.kind,
        base_seq: t.base_seq,
        barrier_digest: t.barrier.digest(&sha256),
        prev_manifest_digest: t.prev.as_ref().map(|a| a.manifest_digest),
        manifest: receipt("ckpt/0000000000000001.mf", 1),
        manifest_readback: ManifestReadback {
            key: "ckpt/0000000000000001.mf".into(),
            sha256: [1; 32],
            size: 101,
            dest_version_id: Some("v1".into()),
            read_after_receipt_index: 1,
            binding_mac: [0; 32],
        },
        segments: vec![],
        snapshot_parts: vec![receipt("snap/0000000000000001/00000000.sp", 2)],
        inventory: InventoryCommitment {
            merkle_root: [3; 32],
            records,
            stored_bytes: 0,
            added: 0,
            removed: 0,
            parts: vec![receipt("inv/0000000000000001/00000000.iv", 3)],
        },
        data: ReceiptCommitment {
            merkle_root: [4; 32],
            objects: 0,
            bytes: 0,
        },
        protection: ProtectionCommitment {
            generation_watermark: 0,
            state_digest: [5; 32],
            ledger_frontier: None,
        },
        key_dependencies_digest: key_dependencies_digest(&keys, &sha256).unwrap_or([0; 32]),
        key_dependencies: keys,
        extension_state_digest: [6; 32],
        encryption: t.encryption,
        envelopes: nv_stx_backup::envelope::EnvelopeCommitment::empty(&sha256),
    };
    let scope = ReceiptScope {
        namespace: p.namespace,
        repository: p.repository,
        attempt: p.attempt,
        seq: p.seq,
    };
    let seal = |r: &mut ObjectReceipt| r.binding_mac = KeyedMac.mac(&r.mac_input(&scope));
    seal(&mut p.manifest);
    p.snapshot_parts.iter_mut().for_each(seal);
    p.inventory.parts.iter_mut().for_each(seal);
    let rb = &mut p.manifest_readback;
    rb.binding_mac = KeyedMac.mac(&mac_input(
        &scope,
        &rb.key,
        rb.size,
        &rb.sha256,
        rb.dest_version_id.as_deref(),
    ));
    p
}

/// The kernel's readback of the manifest CP-005 stored for `p` under ticket `t`.
#[must_use]
pub fn readback(t: &CheckpointTicket, p: &CheckpointProposal) -> ManifestRead {
    ManifestRead {
        sha256: p.manifest.sha256,
        body: manifest::body(t, p, 0x5EED),
    }
}

/// The kernel's acceptance of one proposal on the admitted session of tenant `tenant`, namespace `namespace`.
pub struct Kernel {
    pub proposal: CheckpointProposal,
    pub read: Option<ManifestRead>,
    pub tenant: TenantId,
    pub namespace: NamespaceId,
}

impl CheckpointAcceptance for Kernel {
    fn accept(&self, md: &MdReads) -> Result<[u8; 32], BakRefusal> {
        let i = AcceptanceInputs {
            admitted_session: true,
            admitted_release: RELEASE,
            tenant: self.tenant,
            namespace: self.namespace,
            state: &md.state,
            policy: &md.policy,
            profile_version: md.profile_version,
            provider_profile_generation: md.provider_profile_generation,
            lease_active: md.lease_active,
            protection_generation_at_barrier: None,
            manifest: self.read.as_ref(),
            recount: md.recount,
            needed_keys: &md.needed_keys,
            // the double hosts no FetchRecords
            served: None,
            mac: &KeyedMac,
            sha256: &sha256,
        };
        // (S4.18 T2-1e-2) A13 is an exact match to the kernel's needed keys, the snapshot's and the served records'; the
        // double hosts no FetchRecords, so it stands for a kernel that served exactly the keys the proposal lists (the
        // exact match itself is the kernel's and nv-stx-backup's tests, never this transaction's)
        let needed = nv_stx_backup::proposal::key_union(
            md.needed_keys
                .iter()
                .chain(&self.proposal.key_dependencies)
                .copied(),
        );
        let i = AcceptanceInputs {
            needed_keys: &needed,
            ..i
        };
        validate(&self.proposal, &i)?;
        self.readback_commitment().ok_or(BakRefusal {
            check: nv_stx_backup::proposal::Check::A9,
            code: nv_stx_backup::proposal::BakCode::CheckpointNotDurable,
        })
    }

    fn readback_commitment(&self) -> Option<[u8; 32]> {
        self.read
            .as_ref()
            .map(|r| manifest::commitment(&manifest::strip(&r.body), &sha256))
    }
}
