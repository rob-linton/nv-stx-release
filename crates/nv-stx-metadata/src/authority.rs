//! The MD-owned pieces of the SEAM-03 §3.7 `MetadataAuthority` surface and the §3.8/§3.9 publication key set that
//! need no foreign type (D36 S1a, `PLANS/implementation/notes/D36-WP-D0-14-15-throughput-plan.md`).
//!
//! The traits themselves (`MetadataAuthority`, `GuardedTxn`) and `MetadataScope` take SEAM-02 `RequestContext`,
//! SEAM-18 `TraceContext`, SEAM-06 `LockOwnerRef` and SEAM-20 `IdempotencyRef`. They arrive when those types are on
//! main; nothing here stands in for them (router rule 4).
//!
//! Pure and crypto-free (INV-MD-59): the stripe selection takes the SHA-256 digest from the caller, as the token codec
//! does (CP-019 computes it with aws-lc-rs).

use crate::error::MdCodecError;
use crate::key::{KeyBuf, esc_into};

/// Policy stripes per scope, S = K = 16 (§3.8; SEAM-14 §3.12).
// SEAM-03 OD-MD-07: the recommended default S = 16, benchmarked in M1
pub const STRIPES: u16 = 16;

/// §3.7 `TxnOptions` bounds (§3.23): at most 256 mutations, 1 MiB of writes, a 30 s lifetime.
pub const MAX_MUTATIONS: u16 = 256;
pub const MAX_WRITE_BYTES: u32 = 1 << 20;
pub const MAX_TXN_LIFETIME_MS: u32 = 30_000;

/// The family tags of the §3.9 publication key set (§3.4.4 registry).
pub const FAMILY_POLICY_STRIPE: u8 = 0x05;
pub const FAMILY_OBJECT_HEAD: u8 = 0x10;
pub const FAMILY_OBJECT_VERSION: u8 = 0x11;
pub const FAMILY_OBJECT_VERSION_ORDER: u8 = 0x19;
pub const FAMILY_PROCESSING_STATE: u8 = 0x81;

/// PolicyStripe `scope_kind` values (§3.4.4 `0x05`): `0x01` namespace (`scope_id` zero), `0x02` bucket.
pub const STRIPE_SCOPE_NAMESPACE: u8 = 0x01;
pub const STRIPE_SCOPE_BUCKET: u8 = 0x02;

/// §3.7 `TxnMode`: which TiKV transaction model a builder uses.
// SEAM-05 OD-IO-05: publication uses pessimistic locks on the head and policy-generation keys
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TxnMode {
    Optimistic,
    Pessimistic,
}

/// §3.7 `CommitOutcome`: a commit either committed at a timestamp or failed with an `MdError` (conflict, ambiguous).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommitOutcome {
    Committed { commit_ts: u64 },
}

/// §3.7 `Versioned<R>`: a record with the revision it was read at.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Versioned<R> {
    pub record: R,
    pub revision: u64,
}

/// The SHA-256 input of §3.8 stripe selection: `bucket_id ‖ esc(key)`, `esc` with its terminator, the same bytes the
/// key codec writes for an object key.
pub fn stripe_hash_input(bucket: &[u8; 16], key: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(bucket.len().saturating_add(key.len()).saturating_add(2));
    v.extend_from_slice(bucket);
    esc_into(&mut v, key, true);
    v
}

/// §3.8: `stripe = u16::from_be_bytes(SHA-256(bucket_id ‖ esc(key))[0..2]) mod S`, from the caller's digest.
pub fn stripe_from_digest(digest: &[u8; 32]) -> u16 {
    let [a, b, ..] = *digest;
    u16::from_be_bytes([a, b]) % STRIPES
}

/// The keys of one simple publication (§3.8, §3.9): the guard stripes it locks and the records it writes. Every key is
/// built by this crate's codec (INV-MD-06) under one namespace header, so a publication never touches another
/// namespace (INV-MD-04).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicationKeys {
    /// PolicyStripe `0x05`, namespace scope, stripe `s`.
    pub policy_stripe_ns: Vec<u8>,
    /// PolicyStripe `0x05`, bucket scope, stripe `s`.
    pub policy_stripe_bucket: Vec<u8>,
    /// ObjectHead `0x10` (bucket, key).
    pub head: Vec<u8>,
    /// ObjectVersion `0x11` (bucket, key, generation).
    pub version: Vec<u8>,
    /// ObjectVersionOrder `0x19` (bucket, key, inv_u64 version_seq).
    pub order: Vec<u8>,
    /// The version release row: ProcessingState `0x81` with the all-zero binding (§3.6).
    pub release_row: Vec<u8>,
}

/// One object publication's identity, as the kernel minted it (the IDs are SEAM-02 kernel-minted bytes; this crate
/// mints nothing, INV-WS-40).
#[derive(Clone, Copy, Debug)]
pub struct PublicationTarget<'a> {
    pub tenant: &'a [u8; 16],
    pub namespace: &'a [u8; 16],
    pub bucket: &'a [u8; 16],
    pub key: &'a [u8],
    pub generation: &'a [u8; 16],
    pub version_seq: u64,
}

/// Builds the §3.9 publication key set for `t`, with the stripe the caller computed by [`stripe_from_digest`].
///
/// # Errors
/// An `MdCodecError` for an all-zero ID where none is allowed, or a stripe outside `0..S`.
pub fn publication_keys(
    t: &PublicationTarget<'_>,
    stripe: u16,
) -> Result<PublicationKeys, MdCodecError> {
    if stripe >= STRIPES {
        return Err(MdCodecError::KeyMalformed("policy stripe outside 0..S"));
    }
    let ns = |family: u8| KeyBuf::namespace(t.tenant, t.namespace, family);
    let mut policy_stripe_ns = ns(FAMILY_POLICY_STRIPE)?;
    policy_stripe_ns
        .u8(STRIPE_SCOPE_NAMESPACE)
        .id_or_zero(None)?
        .u16(stripe);
    let mut policy_stripe_bucket = ns(FAMILY_POLICY_STRIPE)?;
    policy_stripe_bucket
        .u8(STRIPE_SCOPE_BUCKET)
        .id(t.bucket)?
        .u16(stripe);
    let mut head = ns(FAMILY_OBJECT_HEAD)?;
    head.id(t.bucket)?.esc(t.key);
    let mut version = ns(FAMILY_OBJECT_VERSION)?;
    version.id(t.bucket)?.esc(t.key).id(t.generation)?;
    let mut order = ns(FAMILY_OBJECT_VERSION_ORDER)?;
    order.id(t.bucket)?.esc(t.key).inv_u64(t.version_seq);
    let mut release_row = ns(FAMILY_PROCESSING_STATE)?;
    release_row
        .id_or_zero(None)?
        .u64(0)
        .id(t.bucket)?
        .esc(t.key)
        .id(t.generation)?;
    Ok(PublicationKeys {
        policy_stripe_ns: policy_stripe_ns.finish()?,
        policy_stripe_bucket: policy_stripe_bucket.finish()?,
        head: head.finish()?,
        version: version.finish()?,
        order: order.finish()?,
        release_row: release_row.finish()?,
    })
}
