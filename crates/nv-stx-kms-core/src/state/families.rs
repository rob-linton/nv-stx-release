//! State-store families and key encoding (SEAM-22 §3.12, `schemas/records/kms/families.v1.toml`): `family u8 ‖
//! fields`, IDs 16 bytes, integers big-endian, so byte order is iteration order and one namespace is one contiguous
//! prefix range (`family ‖ tenant ‖ namespace`).
//!
//! Only the families `decide_lease`'s [`StateView`](crate::policy::StateView) reads are implemented (WP-D3-14
//! task 2). Families `0x18`, `0x19`, `0x1A` (task 6), `0x23`, `0x41` (task 6 slice 3b) and the Meta names are this
//! slice's choices where SEAM-22 leaves the layout open; they are listed for the docs PR. Family `0x11` (WP-M0-20 task 4c
//! slice 2c) takes SEAM-22's key layout and struct code, with a value chosen here.

use nv_stx_kms_proto::keyref::KeyDomain;
use nv_stx_locks::UnixMillis;
use nv_stx_types::id::{
    AdmissionId, BucketEncryptionProfileId, InstanceId, KeyId, LeaseId, NodeId, SecurityDomainId,
};
use nv_stx_types::scope::NamespaceScope;

use crate::hierarchy::Id16;

/// A state-store family (SEAM-22 §3.12; codes are append-only).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Family {
    /// `01`: the `AuthorityRecord` (0x2201); `01 ‖ "ausk" ‖ key_id`: an `AuskRecord` (0x2206; chosen here).
    Authority = 0x01,
    /// `10 ‖ tenant ‖ namespace`: `NamespaceKeyDomainRecord` (0x2210).
    Domain = 0x10,
    /// `11 ‖ tenant ‖ namespace ‖ security_domain`: `SecurityDomainRecord` (0x2211), the security domain's registered
    /// default suite (SEAM-22 §3.12 names the family and struct; the value is chosen here, WP-M0-20 task 4c slice 2c,
    /// written only by `KmsAdmin` op 0x0201).
    SecurityDomain = 0x11,
    /// `12 ‖ tenant ‖ namespace ‖ security_domain (zero when namespace-wide) ‖ purpose u16`: the key policy (0x2212).
    Policy = 0x12,
    /// `13 ‖ tenant ‖ namespace ‖ key_id`: `KeyLineageRecord` (0x2213).
    Lineage = 0x13,
    /// `14 ‖ tenant ‖ namespace ‖ key_id ‖ version u64`: `KeyVersionRecord` (0x2214).
    Version = 0x14,
    /// `15 ‖ tenant ‖ namespace ‖ recovery_generation u64`: the namespace's roots, `NamespaceRootsRecord` (0x2215):
    /// its NSK escrowed under ARR (`EscrowRecord` 0x2205) and its NRK sealed under the NSK. SEAM-22 §3.12 lists the
    /// value as the `EscrowRecord` alone; the sealed NRK rides beside it here (chosen here, S4.14 CP-022 slice 1, for
    /// the docs PR) instead of as a version in family 0x14, so no lease, rotate, revoke or destroy path, which read
    /// families 0x13 and 0x14 only, can name a root (SEAM-22 INV-KMS-03).
    NamespaceEscrow = 0x15,
    /// `18 ‖ tenant ‖ namespace ‖ bep_id`: the BEP projection pool batches and unwraps check (0x2218; chosen here).
    BucketProfile = 0x18,
    /// `19 ‖ tenant ‖ namespace ‖ node_id ‖ instance_id`: an instance assigned to the namespace, from the agent
    /// descriptor (0x2219; chosen here).
    Assignment = 0x19,
    /// `1A ‖ tenant ‖ namespace ‖ key_id ‖ version u64`: the seal nonces of every write of that version's record while
    /// it held key material (0x221A; chosen here, WP-D3-14 task 6): what a destruction scans the file for.
    VersionSealLog = 0x1A,
    /// `20 ‖ tenant ‖ namespace ‖ lease_id`: `LeaseRecord` (0x2220).
    Lease = 0x20,
    /// `22 ‖ tenant ‖ namespace ‖ request_id`: SEAM-22's `RequestDedup` (§3.10 "Idempotency", 10 minutes). Written so
    /// far only by the `KmsAdmin` rotate and revoke path (`AdminDedupRecord` 0x2223, chosen here, S4.14): a retry with
    /// the same `request_id` and op body answers the committed outcome and changes nothing. Never in a backup bundle.
    RequestDedup = 0x22,
    /// `23 ‖ remove_at (ordered i64) ‖ tenant ‖ namespace ‖ lease_id`: empty index, so removal of expired lease
    /// records is a prefix range scan, never a scan of every lease (chosen here).
    LeaseExpiry = 0x23,
    /// `30 ‖ revocation_seq u64`: `RevocationRecord` (0x2230).
    Revocation = 0x30,
    /// `31 ‖ admission_id`: `{reason, feed_generation}` (0x2231); `31` alone: the verifier-feed watermark (0x2232;
    /// chosen here).
    AdmissionFloor = 0x31,
    /// `41 ‖ expires_ms u64 ‖ nonce`: an admitted `KmsAdminAssertion` nonce (0x2241); `41` alone: the replay set's
    /// monotonic high-water time (0x2242). Chosen here (WP-D3-14 task 6 slice 3b, SEAM-14 owner decision 9 Nov 2026):
    /// written only by the `KmsAdmin` path, in the admitted op's own transaction or, when the handler refuses, in one
    /// separate write that is the same for every refusal.
    AdminNonce = 0x41,
    /// `7F ‖ name`: plaintext store metadata (format version, `min_software`, last applied stamp).
    Meta = 0x7F,
}

impl Family {
    /// Every implemented family, in code order.
    pub const ALL: [Family; 17] = [
        Family::Authority,
        Family::Domain,
        Family::SecurityDomain,
        Family::Policy,
        Family::Lineage,
        Family::Version,
        Family::NamespaceEscrow,
        Family::BucketProfile,
        Family::Assignment,
        Family::VersionSealLog,
        Family::Lease,
        Family::RequestDedup,
        Family::LeaseExpiry,
        Family::Revocation,
        Family::AdmissionFloor,
        Family::AdminNonce,
        Family::Meta,
    ];

    /// The key's first byte.
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Whether values are sealed with `kms-store-gcm-v1` under the SEK. Meta stays plaintext so a sealed member can
    /// run the format guard before unseal (Meta is authenticated by its AuSK signature, [`META_STORE_SIG`], which
    /// needs no SEK); the expiry index holds empty values.
    pub const fn sealed(self) -> bool {
        !matches!(self, Family::Meta | Family::LeaseExpiry)
    }

    /// The redb table that holds this family's keys.
    pub(crate) const fn table_name(self) -> &'static str {
        match self {
            Family::Authority => "kms.f01",
            Family::Domain => "kms.f10",
            Family::SecurityDomain => "kms.f11",
            Family::Policy => "kms.f12",
            Family::Lineage => "kms.f13",
            Family::Version => "kms.f14",
            Family::NamespaceEscrow => "kms.f15",
            Family::BucketProfile => "kms.f18",
            Family::Assignment => "kms.f19",
            Family::VersionSealLog => "kms.f1a",
            Family::Lease => "kms.f20",
            Family::RequestDedup => "kms.f22",
            Family::LeaseExpiry => "kms.f23",
            Family::Revocation => "kms.f30",
            Family::AdmissionFloor => "kms.f31",
            Family::AdminNonce => "kms.f41",
            Family::Meta => "kms.f7f",
        }
    }
}

/// Meta name of the store format version (a bare big-endian u16, readable by every format).
pub const META_STORE_FORMAT: &str = "store_format";
/// Meta name of the `StoreMetaRecord` (0x227F): `min_software` and the last applied stamp.
pub const META_STORE: &str = "store";
/// Meta name of the AuSK signature over Meta (SEAM-22 §3.12 "plaintext, signed by AuSK"; chosen here): the
/// [`RecordSignature`](crate::seal::manifest::RecordSignature) list of the unseal manifest's form, over
/// `"nvstx-kms-store-meta-v1" ‖ store_format u16 ‖ StoreMetaRecord bytes`. Written with every [`META_STORE`] write, in
/// the same transaction; the store opens only when it verifies against a pinned AuSK key.
pub const META_STORE_SIG: &str = "store_sig";
/// Meta name of the `RevocationFloorRecord` (0x227E; S4.14 slice 3, a SEAM-22 additive record): the `RevocationSeq` a
/// restored authority starts above (§3.11 "Restore jump", INV-KMS-32). SEK-sealed like every record but Meta's own; a
/// store holds it only from a restore, and an older binary refuses a store that holds it (an unknown Meta name).
pub const META_REVOCATION_FLOOR: &str = "revocation_floor";
/// Name prefix of a sealed AuSK record in family `0x01` (`01 ‖ "ausk" ‖ key_id`; chosen here).
pub const AUTHORITY_AUSK: &[u8] = b"ausk";

fn key(f: Family, cap: usize) -> Vec<u8> {
    let mut k = Vec::with_capacity(cap);
    k.push(f.code());
    k
}

fn push_scope(k: &mut Vec<u8>, scope: &NamespaceScope) {
    k.extend_from_slice(scope.tenant.as_bytes());
    k.extend_from_slice(scope.namespace.as_bytes());
}

/// `01`.
pub fn authority_key() -> Vec<u8> {
    key(Family::Authority, 1)
}

/// `01 ‖ "ausk"`: every sealed AuSK record.
pub fn ausk_prefix() -> Vec<u8> {
    let mut k = key(Family::Authority, 1 + AUTHORITY_AUSK.len() + 16);
    k.extend_from_slice(AUTHORITY_AUSK);
    k
}

/// `01 ‖ "ausk" ‖ key_id` (21 bytes): the SEK-sealed AuSK private key of that `key_id`.
pub fn ausk_key(key_id: &Id16) -> Vec<u8> {
    let mut k = ausk_prefix();
    k.extend_from_slice(&key_id.0);
    k
}

/// `10 ‖ tenant ‖ namespace`.
pub fn domain_key(scope: &NamespaceScope) -> Vec<u8> {
    let mut k = key(Family::Domain, 33);
    push_scope(&mut k, scope);
    k
}

/// `11 ‖ tenant ‖ namespace ‖ security_domain`.
pub fn security_domain_key(scope: &NamespaceScope, sd: &SecurityDomainId) -> Vec<u8> {
    let mut k = key(Family::SecurityDomain, 49);
    push_scope(&mut k, scope);
    k.extend_from_slice(sd.as_bytes());
    k
}

/// `18`: every BEP projection of every namespace (a key scan that reads no value).
pub fn bep_family_prefix() -> Vec<u8> {
    key(Family::BucketProfile, 1)
}

/// The BEP ID of a family-0x18 key (`18 ‖ tenant ‖ namespace ‖ bep_id`), `None` for a key of another shape.
pub fn bep_of_key(k: &[u8]) -> Option<&[u8]> {
    match k {
        [f, rest @ ..] if *f == Family::BucketProfile.code() && rest.len() == 48 => rest.get(32..),
        _ => None,
    }
}

/// `12 ‖ tenant ‖ namespace ‖ security_domain (zero when namespace-wide) ‖ purpose u16`.
pub fn policy_key(domain: &KeyDomain) -> Vec<u8> {
    let mut k = key(Family::Policy, 51);
    push_scope(&mut k, domain.scope());
    k.extend_from_slice(
        domain
            .security_domain()
            .as_ref()
            .map_or(&[0u8; 16], |sd| sd.as_bytes()),
    );
    k.extend_from_slice(&domain.purpose().code().to_be_bytes());
    k
}

/// `13 ‖ tenant ‖ namespace`: every lineage of a namespace.
pub fn lineage_prefix(scope: &NamespaceScope) -> Vec<u8> {
    let mut k = key(Family::Lineage, 49);
    push_scope(&mut k, scope);
    k
}

/// `13 ‖ tenant ‖ namespace ‖ key_id`.
pub fn lineage_key(scope: &NamespaceScope, key_id: &KeyId) -> Vec<u8> {
    let mut k = lineage_prefix(scope);
    k.extend_from_slice(key_id.as_bytes());
    k
}

/// `14 ‖ tenant ‖ namespace ‖ key_id ‖ version u64`.
pub fn version_key(scope: &NamespaceScope, key_id: &KeyId, version: u64) -> Vec<u8> {
    let mut k = key(Family::Version, 57);
    push_scope(&mut k, scope);
    k.extend_from_slice(key_id.as_bytes());
    k.extend_from_slice(&version.to_be_bytes());
    k
}

/// Length of a family-0x15 key.
pub const NAMESPACE_ESCROW_KEY_LEN: usize = 41;

/// `15 ‖ tenant ‖ namespace ‖ recovery_generation u64`: a namespace's roots under one ARR generation.
pub fn namespace_escrow_key(scope: &NamespaceScope, recovery_generation: u64) -> Vec<u8> {
    let mut k = key(Family::NamespaceEscrow, NAMESPACE_ESCROW_KEY_LEN);
    push_scope(&mut k, scope);
    k.extend_from_slice(&recovery_generation.to_be_bytes());
    k
}

/// `1A ‖ tenant ‖ namespace ‖ key_id ‖ version u64`: the seal-nonce log of a version.
pub fn seal_log_key(scope: &NamespaceScope, key_id: &KeyId, version: u64) -> Vec<u8> {
    let mut k = key(Family::VersionSealLog, 57);
    push_scope(&mut k, scope);
    k.extend_from_slice(key_id.as_bytes());
    k.extend_from_slice(&version.to_be_bytes());
    k
}

/// `18 ‖ tenant ‖ namespace ‖ bep_id`.
pub fn bep_key(scope: &NamespaceScope, bep: &BucketEncryptionProfileId) -> Vec<u8> {
    let mut k = key(Family::BucketProfile, 49);
    push_scope(&mut k, scope);
    k.extend_from_slice(bep.as_bytes());
    k
}

/// `19 ‖ tenant ‖ namespace`: every assignment of a namespace.
pub fn assignment_prefix(scope: &NamespaceScope) -> Vec<u8> {
    let mut k = key(Family::Assignment, 65);
    push_scope(&mut k, scope);
    k
}

/// `19 ‖ tenant ‖ namespace ‖ node_id ‖ instance_id`.
pub fn assignment_key(scope: &NamespaceScope, node: &NodeId, instance: &InstanceId) -> Vec<u8> {
    let mut k = assignment_prefix(scope);
    k.extend_from_slice(node.as_bytes());
    k.extend_from_slice(instance.as_bytes());
    k
}

/// `20 ‖ tenant ‖ namespace`: every lease record of a namespace.
pub fn lease_prefix(scope: &NamespaceScope) -> Vec<u8> {
    let mut k = key(Family::Lease, 49);
    push_scope(&mut k, scope);
    k
}

/// `20 ‖ tenant ‖ namespace ‖ lease_id`.
pub fn lease_key(scope: &NamespaceScope, lease_id: &LeaseId) -> Vec<u8> {
    let mut k = lease_prefix(scope);
    k.extend_from_slice(lease_id.as_bytes());
    k
}

/// `22 ‖ tenant ‖ namespace ‖ request_id`: one `RequestDedup` row (SEAM-22 family 0x22).
pub fn request_dedup_key(scope: &NamespaceScope, request_id: &[u8; 16]) -> Vec<u8> {
    let mut k = key(Family::RequestDedup, 49);
    push_scope(&mut k, scope);
    k.extend_from_slice(request_id);
    k
}

/// An `i64` as 8 bytes whose unsigned order is the numeric order (sign bit flipped).
pub fn ordered_i64(t: i64) -> [u8; 8] {
    (u64::from_be_bytes(t.to_be_bytes()) ^ (1 << 63)).to_be_bytes()
}

/// The inverse of [`ordered_i64`].
pub fn i64_from_ordered(b: [u8; 8]) -> i64 {
    i64::from_be_bytes((u64::from_be_bytes(b) ^ (1 << 63)).to_be_bytes())
}

/// `23 ‖ remove_at ‖ tenant ‖ namespace ‖ lease_id` (57 bytes).
pub fn lease_expiry_key(
    remove_at: UnixMillis,
    scope: &NamespaceScope,
    lease_id: &LeaseId,
) -> Vec<u8> {
    let mut k = key(Family::LeaseExpiry, 57);
    k.extend_from_slice(&ordered_i64(remove_at.as_millis()));
    push_scope(&mut k, scope);
    k.extend_from_slice(lease_id.as_bytes());
    k
}

/// `30 ‖ revocation_seq u64`.
pub fn revocation_key(seq: u64) -> Vec<u8> {
    let mut k = key(Family::Revocation, 9);
    k.extend_from_slice(&seq.to_be_bytes());
    k
}

/// `31 ‖ admission_id`.
pub fn admission_floor_key(admission: &AdmissionId) -> Vec<u8> {
    let mut k = key(Family::AdmissionFloor, 17);
    k.extend_from_slice(admission.as_bytes());
    k
}

/// `31`: the verifier-feed watermark (no admission ID; a real admission key is always 17 bytes).
pub fn admission_feed_key() -> Vec<u8> {
    key(Family::AdmissionFloor, 1)
}

/// Length of an admin-nonce key: `41 ‖ expires_ms u64 ‖ nonce[16]`.
pub const ADMIN_NONCE_KEY_LEN: usize = 25;

/// `41 ‖ expires_ms u64 (big-endian) ‖ nonce`: one admitted `KmsAdminAssertion` nonce, ordered by expiry so the
/// expired ones are a prefix range (chosen here, WP-D3-14 task 6 slice 3b).
pub fn admin_nonce_key(expires_ms: u64, nonce: &[u8; 16]) -> Vec<u8> {
    let mut k = key(Family::AdminNonce, ADMIN_NONCE_KEY_LEN);
    k.extend_from_slice(&expires_ms.to_be_bytes());
    k.extend_from_slice(nonce);
    k
}

/// `41`: the admin replay set's monotonic high-water time (a nonce key is always [`ADMIN_NONCE_KEY_LEN`] bytes).
pub fn admin_replay_mark_key() -> Vec<u8> {
    key(Family::AdminNonce, 1)
}

/// `7F ‖ name`.
pub fn meta_key(name: &str) -> Vec<u8> {
    let mut k = key(Family::Meta, 1 + name.len());
    k.extend_from_slice(name.as_bytes());
    k
}
