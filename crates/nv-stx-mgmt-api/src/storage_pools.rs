//! Node `POST /v1/system/nodes/{node_id}/storage-pools/adopt` (q192 G5 PR2; SEAM-04 §3.2 adopt row; SEAM-17 §3.12 node
//! routes, self only): a node administrator asks the node's nv-stx-storage to adopt one mounted XFS as a pool.
//!
//! - **Body.** [`StoragePoolAdopt`] `{mount, fs_uuid}`, checked by [`check_body`]: `mount` an absolute path of
//!   1..=[`MAX_MOUNT_BYTES`] bytes with no control character (storage canonicalises it and applies every other rule),
//!   `fs_uuid` a canonical 8-4-4-4-12 UUID. A refusal names the field, never the value.
//! - **Answer.** [`StoragePoolAdopted`] `{pool_id, fs_uuid, mount}`: the pool's ID as SEAM-02 text, the fs UUID
//!   lowercase, the mount as the request named it. A new key on an already-adopted mount is 409
//!   `PF_POOL_ALREADY_ADOPTED` whose problem carries `params.pool_id` ([`PARAM_POOL_ID`]).
//! - **Intent record.** [`PoolAdoptIntent`], host-journal type [`INTENT_RECORD_TYPE`] (non-critical, owner MGT): the
//!   agent journals it before it relays the request to storage (SEAM-17 §2, journal first), so a retry of the same key
//!   after a crash between the relay and the outcome answers the pool storage already adopted. Its payload is one
//!   `nvstx-dcbor-v1` map: `{1: actor (16-byte bstr), 2: idempotency key (tstr), 3: binding digest (32-byte bstr),
//!   4: request ID (16-byte bstr)}`; no mount path or fs UUID (the binding digest covers the body). It answers nothing
//!   once its key's `0x0042` exists or that record's retention has passed.
//!
//! No I/O here.

use core::fmt;

use nv_stx_dcbor::{DValue, DcborError, MAX_CAP};
use nv_stx_types::id::PrincipalId;
use serde::{Deserialize, Serialize};

pub use crate::scc::MAX_MOUNT_BYTES;

/// The route's operation name (SEAM-17 §3.2 registry row).
pub const ADOPT_OPERATION: &str = "system.nodes.storage_pools.adopt";
/// The node routes' path prefix.
pub const NODES_PREFIX: &str = "/v1/system/nodes/";
/// The route's path after the node ID.
pub const ADOPT_SUFFIX: &str = "/storage-pools/adopt";
/// The longest body (the registry row's `max_bytes`).
pub const MAX_BODY_BYTES: usize = 4096;
/// The body's mount member, named by a field refusal.
pub const FIELD_MOUNT: &str = "mount";
/// The body's fs UUID member, named by a field refusal.
pub const FIELD_FS_UUID: &str = "fs_uuid";
/// The 409 problem's parameter naming the existing pool.
pub const PARAM_POOL_ID: &str = "pool_id";

/// The route's path for the node whose ID text is `node`.
#[must_use]
pub fn adopt_path(node: &str) -> String {
    format!("{NODES_PREFIX}{node}{ADOPT_SUFFIX}")
}

/// The node ID text of an adopt target (`/v1/system/nodes/{node_id}/storage-pools/adopt`, no query), as sent; `None`
/// for any other target.
#[must_use]
pub fn adopt_target_node(target: &str) -> Option<&str> {
    let node = target
        .strip_prefix(NODES_PREFIX)?
        .strip_suffix(ADOPT_SUFFIX)?;
    (!node.is_empty() && !node.contains('/') && !node.contains('?')).then_some(node)
}

/// The request body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoragePoolAdopt {
    /// The mount point of the XFS to adopt, an absolute path.
    pub mount: String,
    /// Its filesystem UUID, canonical 8-4-4-4-12 hex.
    pub fs_uuid: String,
}

/// The answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoragePoolAdopted {
    /// The pool's ID, SEAM-02 text (`pl_…`).
    pub pool_id: String,
    /// The pool's fs UUID, lowercase canonical.
    pub fs_uuid: String,
    /// The mount as the request named it.
    pub mount: String,
}

/// A checked body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidAdopt {
    /// The mount as sent.
    pub mount: String,
    /// The fs UUID's bytes.
    pub fs_uuid: [u8; 16],
}

/// Parses a canonical 8-4-4-4-12 UUID (either case). Anything else is `None`.
#[must_use]
pub fn parse_uuid(s: &str) -> Option<[u8; 16]> {
    let b = s.as_bytes();
    if b.len() != 36 {
        return None;
    }
    let mut out = [0u8; 16];
    let mut hex = b
        .iter()
        .enumerate()
        .filter(|(i, _)| !matches!(i, 8 | 13 | 18 | 23))
        .map(|(_, c)| *c);
    if b.iter()
        .enumerate()
        .any(|(i, c)| matches!(i, 8 | 13 | 18 | 23) != (*c == b'-'))
    {
        return None;
    }
    for o in &mut out {
        let hi = char::from(hex.next()?).to_digit(16)?;
        let lo = char::from(hex.next()?).to_digit(16)?;
        *o = u8::try_from(hi.checked_mul(16)?.checked_add(lo)?).ok()?;
    }
    Some(out)
}

/// The lowercase canonical 8-4-4-4-12 form of `u`.
#[must_use]
pub fn uuid_text(u: &[u8; 16]) -> String {
    use fmt::Write as _;
    let mut s = String::with_capacity(36);
    for (i, b) in u.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            s.push('-');
        }
        // writing to a String cannot fail
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// The route's body check (module docs, "Body").
///
/// # Errors
/// The name of the first refused field: [`FIELD_MOUNT`], then [`FIELD_FS_UUID`].
pub fn check_body(b: &StoragePoolAdopt) -> Result<ValidAdopt, &'static str> {
    if !b.mount.starts_with('/')
        || b.mount.len() > MAX_MOUNT_BYTES
        || b.mount.chars().any(char::is_control)
    {
        return Err(FIELD_MOUNT);
    }
    let fs_uuid = parse_uuid(&b.fs_uuid)
        .filter(|u| *u != [0; 16])
        .ok_or(FIELD_FS_UUID)?;
    Ok(ValidAdopt {
        mount: b.mount.clone(),
        fs_uuid,
    })
}

/// The host-journal record type of a [`PoolAdoptIntent`] (q192 G5 PR2; XO NUMBER REGISTER grant of 24 November 2026:
/// non-critical, bit 15 clear, owner MGT). An intent is dead once the `0x0042` of its (actor, key) exists or under that
/// record's retention; compaction keeps it whole, as it keeps `0x0042`. The journal's known-type list repeats it.
pub const INTENT_RECORD_TYPE: u16 = 0x0046;
/// The only payload version this codec reads or writes.
pub const INTENT_PAYLOAD_VERSION: u16 = 1;
const K_ACTOR: u64 = 1;
const K_KEY: u64 = 2;
const K_DIGEST: u64 = 3;
const K_REQUEST: u64 = 4;

/// One adoption the agent is about to relay (module docs, "Intent record").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolAdoptIntent {
    /// The principal that asked.
    pub actor: PrincipalId,
    /// Its idempotency key.
    pub key: String,
    /// The request's SEAM-20 §3.16 binding digest.
    pub binding_digest: [u8; 32],
    /// The HTTP request's SEAM-02 `RequestId` bytes.
    pub request_id: [u8; 16],
}

/// Why a [`PoolAdoptIntent`] payload does not decode or encode. Carries no field value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntentCodecError {
    /// A payload version other than [`INTENT_PAYLOAD_VERSION`].
    UnknownPayloadVersion(u16),
    /// The bytes are not one `nvstx-dcbor-v1` item.
    Malformed(DcborError),
    /// Not a map of exactly the four keys, a member of the wrong type or length, an all-zero ID, or a key outside
    /// SEAM-20 §3.16's key rule.
    Rule(&'static str),
}

impl fmt::Display for IntentCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownPayloadVersion(v) => {
                write!(f, "unknown PoolAdoptIntent payload version {v}")
            }
            Self::Malformed(e) => write!(
                f,
                "the PoolAdoptIntent payload is not nvstx-dcbor-v1: {e:?}"
            ),
            Self::Rule(r) => write!(f, "the PoolAdoptIntent payload breaks a rule: {r}"),
        }
    }
}

impl std::error::Error for IntentCodecError {}

/// SEAM-20 §3.16's key rule, the one the route applied.
fn key_ok(key: &str) -> bool {
    nv_stx_errors::idempotency::valid_key(key.as_bytes())
}

/// Encodes `i` as its payload.
///
/// # Errors
/// [`IntentCodecError::Rule`] for a key outside SEAM-20 §3.16's key rule or an all-zero request ID;
/// [`IntentCodecError::Malformed`] if the encoder refuses.
pub fn encode_intent(i: &PoolAdoptIntent) -> Result<Vec<u8>, IntentCodecError> {
    if !key_ok(&i.key) {
        return Err(IntentCodecError::Rule("key is empty or too long"));
    }
    if i.request_id == [0; 16] {
        return Err(IntentCodecError::Rule("request_id is all-zero"));
    }
    nv_stx_dcbor::encode(&DValue::Map(vec![
        (
            DValue::Uint(K_ACTOR),
            DValue::Bytes(i.actor.as_bytes().to_vec()),
        ),
        (DValue::Uint(K_KEY), DValue::Text(i.key.clone())),
        (
            DValue::Uint(K_DIGEST),
            DValue::Bytes(i.binding_digest.to_vec()),
        ),
        (
            DValue::Uint(K_REQUEST),
            DValue::Bytes(i.request_id.to_vec()),
        ),
    ]))
    .map_err(IntentCodecError::Malformed)
}

fn fixed<const N: usize>(v: &DValue, why: &'static str) -> Result<[u8; N], IntentCodecError> {
    match v {
        DValue::Bytes(b) => {
            <[u8; N]>::try_from(b.as_slice()).map_err(|_| IntentCodecError::Rule(why))
        }
        _ => Err(IntentCodecError::Rule(why)),
    }
}

/// Decodes a payload of `payload_version`.
///
/// # Errors
/// [`IntentCodecError`]: the version is checked before any byte is read; a map with any key other than 1..=4, or
/// without one of them, is refused, never skipped.
pub fn decode_intent(
    bytes: &[u8],
    payload_version: u16,
) -> Result<PoolAdoptIntent, IntentCodecError> {
    if payload_version != INTENT_PAYLOAD_VERSION {
        return Err(IntentCodecError::UnknownPayloadVersion(payload_version));
    }
    let value = nv_stx_dcbor::decode(bytes, MAX_CAP).map_err(IntentCodecError::Malformed)?;
    let DValue::Map(m) = value else {
        return Err(IntentCodecError::Rule("not a map"));
    };
    let keys: Vec<u64> = m
        .iter()
        .map(|(k, _)| match k {
            DValue::Uint(n) => *n,
            _ => 0,
        })
        .collect();
    // decode returns the entries in encoded-key order, so exactly the four keys read 1, 2, 3, 4
    if keys != [K_ACTOR, K_KEY, K_DIGEST, K_REQUEST] {
        return Err(IntentCodecError::Rule("not exactly the keys 1..=4"));
    }
    let mut it = m.into_iter().map(|(_, v)| v);
    let (Some(actor), Some(key), Some(digest), Some(request)) =
        (it.next(), it.next(), it.next(), it.next())
    else {
        return Err(IntentCodecError::Rule("not exactly the keys 1..=4"));
    };
    let actor = PrincipalId::from_bytes(fixed::<16>(&actor, "actor is not a 16-byte bstr")?)
        .map_err(|_| IntentCodecError::Rule("actor is all-zero"))?;
    let DValue::Text(key) = key else {
        return Err(IntentCodecError::Rule("key is not a tstr"));
    };
    if !key_ok(&key) {
        return Err(IntentCodecError::Rule("key is empty or too long"));
    }
    let binding_digest = fixed::<32>(&digest, "binding_digest is not a 32-byte bstr")?;
    let request_id = fixed::<16>(&request, "request_id is not a 16-byte bstr")?;
    if request_id == [0; 16] {
        return Err(IntentCodecError::Rule("request_id is all-zero"));
    }
    Ok(PoolAdoptIntent {
        actor,
        key,
        binding_digest,
        request_id,
    })
}

#[cfg(test)]
#[path = "storage_pools_tests.rs"]
mod tests;
