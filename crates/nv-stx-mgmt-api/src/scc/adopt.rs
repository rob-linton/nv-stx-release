//! The storage pool adoption request and its answer (SEAM-17 §3.21.1, `ScMessage.body` tags 16 and 17; q192 G5 PR2):
//! the agent relays node `POST /v1/system/nodes/{node_id}/storage-pools/adopt` to nv-stx-storage, which decides.
//!
//! - **Messages.** [`StoragePoolAdopt`] (agent → storage: the request's mount path and fs UUID) and
//!   [`StoragePoolAdoptResult`] (storage → agent: adopted, already adopted, or refused with a SEAM-20 code name).
//! - **Field rules** (the proto header): [`check_adopt`] is storage's check of a received request and
//!   [`check_adopt_result`] the agent's check of a received answer, which it turns into an [`AdoptAnswer`]. A broken
//!   rule refuses the whole message, never part of it.
//!
//! No I/O here.

use core::fmt;

/// Longest `StoragePoolAdopt.mount`, in bytes (Linux `PATH_MAX` less its NUL).
pub const MAX_MOUNT_BYTES: usize = 4095;

/// `StoragePoolAdoptResult.outcome`: a new pool was written.
pub const ADOPT_OUTCOME_ADOPTED: u32 = 1;
/// `StoragePoolAdoptResult.outcome`: the mount already holds this node's pool on this filesystem; nothing was written.
pub const ADOPT_OUTCOME_ALREADY_ADOPTED: u32 = 2;
/// `StoragePoolAdoptResult.outcome`: refused; `error` names the code.
pub const ADOPT_OUTCOME_REFUSED: u32 = 3;

/// One adoption, agent → nv-stx-storage. `Debug` prints no path.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct StoragePoolAdopt {
    /// Not 0; the result carries it back.
    #[prost(uint64, tag = "1")]
    pub request_id: u64,
    /// The mount path as the request named it: 1..=[`MAX_MOUNT_BYTES`] bytes, no control character. Storage
    /// canonicalises and checks it; the agent never resolves it.
    #[prost(string, tag = "2")]
    pub mount: String,
    /// The fs UUID the request names: 16 bytes, not all zero.
    #[prost(bytes = "vec", tag = "3")]
    pub fs_uuid: Vec<u8>,
}

impl fmt::Debug for StoragePoolAdopt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoragePoolAdopt")
            .field("request_id", &self.request_id)
            .field("mount_len", &self.mount.len())
            .finish_non_exhaustive()
    }
}

/// The adoption's answer, nv-stx-storage → agent.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct StoragePoolAdoptResult {
    /// The request's `request_id`.
    #[prost(uint64, tag = "1")]
    pub request_id: u64,
    /// [`ADOPT_OUTCOME_ADOPTED`], [`ADOPT_OUTCOME_ALREADY_ADOPTED`] or [`ADOPT_OUTCOME_REFUSED`].
    #[prost(uint32, tag = "2")]
    pub outcome: u32,
    /// The pool's 16-byte ID for adopted and already adopted; empty for refused.
    #[prost(bytes = "vec", tag = "3")]
    pub pool_id: Vec<u8>,
    /// The pool's 16-byte fs UUID for adopted and already adopted; empty for refused.
    #[prost(bytes = "vec", tag = "4")]
    pub fs_uuid: Vec<u8>,
    /// For refused, the SEAM-20 code name (1..=64 bytes of `[A-Z0-9_]`); else empty.
    #[prost(string, tag = "5")]
    pub error: String,
}

/// A checked [`StoragePoolAdoptResult`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdoptAnswer {
    /// A new pool was written.
    Adopted {
        pool_id: [u8; 16],
        fs_uuid: [u8; 16],
    },
    /// The mount already holds this node's pool on this filesystem; nothing was written.
    AlreadyAdopted {
        pool_id: [u8; 16],
        fs_uuid: [u8; 16],
    },
    /// Refused before any write, or failed; `code` is a SEAM-20 code name the agent resolves.
    Refused { code: String },
}

/// Why a [`StoragePoolAdopt`] or [`StoragePoolAdoptResult`] was refused. Carries no field value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdoptRefusal {
    /// `request_id` is 0, or the result's differs from the request's.
    RequestId,
    /// `mount` is empty, longer than [`MAX_MOUNT_BYTES`] or holds a control character.
    Mount,
    /// An fs UUID or pool ID that is not 16 bytes, or is all zero.
    Id,
    /// `outcome` is not one of the three values.
    Outcome,
    /// `error` is not 1..=64 bytes of `[A-Z0-9_]` for refused, or is set otherwise; or a refused result carries an ID.
    Error,
}

impl fmt::Display for AdoptRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::RequestId => "the adoption's request_id is 0 or another request's",
            Self::Mount => "the adoption's mount is empty, too long or holds a control character",
            Self::Id => "the adoption's fs UUID or pool ID is not 16 non-zero bytes",
            Self::Outcome => "the adoption result's outcome is unknown",
            Self::Error => "the adoption result's error does not match its outcome",
        })
    }
}

impl std::error::Error for AdoptRefusal {}

fn id16(b: &[u8]) -> Result<[u8; 16], AdoptRefusal> {
    let id = <[u8; 16]>::try_from(b).map_err(|_| AdoptRefusal::Id)?;
    if id == [0; 16] {
        return Err(AdoptRefusal::Id);
    }
    Ok(id)
}

fn code_form(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// Storage's check of a received request: `request_id` not 0, `mount` 1..=[`MAX_MOUNT_BYTES`] bytes with no control
/// character, `fs_uuid` 16 bytes not all zero. Returns the fs UUID.
///
/// # Errors
/// The first [`AdoptRefusal`] found, in field order.
pub fn check_adopt(req: &StoragePoolAdopt) -> Result<[u8; 16], AdoptRefusal> {
    if req.request_id == 0 {
        return Err(AdoptRefusal::RequestId);
    }
    if req.mount.is_empty()
        || req.mount.len() > MAX_MOUNT_BYTES
        || req.mount.chars().any(char::is_control)
    {
        return Err(AdoptRefusal::Mount);
    }
    id16(&req.fs_uuid)
}

/// The agent's check of a received answer to the request `request_id`: the same `request_id`, a known outcome, both
/// IDs 16 non-zero bytes and no error for adopted and already adopted, no ID and a code form for refused.
///
/// # Errors
/// The first [`AdoptRefusal`] found.
pub fn check_adopt_result(
    r: &StoragePoolAdoptResult,
    request_id: u64,
) -> Result<AdoptAnswer, AdoptRefusal> {
    if r.request_id == 0 || r.request_id != request_id {
        return Err(AdoptRefusal::RequestId);
    }
    match r.outcome {
        ADOPT_OUTCOME_ADOPTED | ADOPT_OUTCOME_ALREADY_ADOPTED => {
            if !r.error.is_empty() {
                return Err(AdoptRefusal::Error);
            }
            let pool_id = id16(&r.pool_id)?;
            let fs_uuid = id16(&r.fs_uuid)?;
            Ok(if r.outcome == ADOPT_OUTCOME_ADOPTED {
                AdoptAnswer::Adopted { pool_id, fs_uuid }
            } else {
                AdoptAnswer::AlreadyAdopted { pool_id, fs_uuid }
            })
        }
        ADOPT_OUTCOME_REFUSED => {
            if !r.pool_id.is_empty() || !r.fs_uuid.is_empty() || !code_form(&r.error) {
                return Err(AdoptRefusal::Error);
            }
            Ok(AdoptAnswer::Refused {
                code: r.error.clone(),
            })
        }
        _ => Err(AdoptRefusal::Outcome),
    }
}

/// Storage's encoding of its answer to `request_id`.
#[must_use]
pub fn adopt_result(request_id: u64, answer: &AdoptAnswer) -> StoragePoolAdoptResult {
    match answer {
        AdoptAnswer::Adopted { pool_id, fs_uuid } => StoragePoolAdoptResult {
            request_id,
            outcome: ADOPT_OUTCOME_ADOPTED,
            pool_id: pool_id.to_vec(),
            fs_uuid: fs_uuid.to_vec(),
            error: String::new(),
        },
        AdoptAnswer::AlreadyAdopted { pool_id, fs_uuid } => StoragePoolAdoptResult {
            request_id,
            outcome: ADOPT_OUTCOME_ALREADY_ADOPTED,
            pool_id: pool_id.to_vec(),
            fs_uuid: fs_uuid.to_vec(),
            error: String::new(),
        },
        AdoptAnswer::Refused { code } => StoragePoolAdoptResult {
            request_id,
            outcome: ADOPT_OUTCOME_REFUSED,
            pool_id: Vec::new(),
            fs_uuid: Vec::new(),
            error: code.clone(),
        },
    }
}

#[cfg(test)]
#[path = "adopt_tests.rs"]
mod tests;
