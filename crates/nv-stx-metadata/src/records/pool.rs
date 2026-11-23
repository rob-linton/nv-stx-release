//! q192 G5 PR3 (part A; the SEAM-03 owner nv-stx5's and the XO's ruling): the infrastructure Pool `0x08` body v1
//! (`schema_id` 0x0355, a pilot allocation in MD's `0x03xx` range), the hand-written prost mirror of
//! `schemas/records/md/pool.v1.proto`. One record per XFS pool, keyed `pool_id:id128` (§3.4.5): the record-backed
//! registration of a pool beside the signed catalog's `pools[]` rows (OD-MD-29 item (11), whose exit this record is).
//!
//! - **Body**: exactly the pool's `POOL.desc` identity (SEAM-04 §3.5) and its registration row: `pool_id` (the key's),
//!   `node_id`, `fs_uuid`, the mount path, the declared attachment class and the descriptor's `pool_generation`.
//!   Nothing else: the cluster is the deployment's, never a body field.
//! - **Rules** (each refused `MD_VALUE_MALFORMED`, never defaulted): the three IDs are 16 bytes and non-zero, and
//!   `pool_id` equals the key's (checked on every read and write); the mount is the catalog's one normalized spelling
//!   ([`crate::catalog`]'s rule: absolute, not `/`, at most 4095 bytes, no control character, no empty, `.` or `..`
//!   segment); the attachment is a SEAM-04 §3.10 class a check can compare (1 `dpu-pcie`, 2 `dpu-hba`,
//!   3 `host-exported`; 4 `unknown` and every other code refused, as the catalog refuses `unknown`); the generation is
//!   at least 1; an unknown field or a non-canonical encoding is refused (R4).
//! - **Header**: infrastructure domain, no owner stamp, no protection, no flags, `record_revision` 1. The record is
//!   insert-only: CP-019's writer (`pool_record::insert_pool_record`) inserts it if absent, answers an identical
//!   re-insert as a no-op and refuses a differing one; nothing deletes or rewrites it.
//!
//! The body has no `Record` impl, so no tenant or namespace `MetadataScope` reaches the family (as ServiceAssignment
//! `0x0E`). Encoding and decoding go through [`encode_pool_record`] / [`decode_pool_record`].
//!
//! Pilot status: `0x0355` was checked free against main (highest `0x0353`) and every open `origin/PR/*` branch (highest
//! `0x0354`, FingerprintIndex) on 23 November 2026. The §3.6.11 row and the generated `key-layout.v1.toml` `schemas`
//! entry follow in the daily docs PR (carried ahead of the document by `md_registry.py`'s `PENDING_BODIES`).

use std::path::PathBuf;

use nv_stx_format::desc::AttachmentClass;
use nv_stx_types::id::{NodeId, PoolId};

use super::publication::{Body, bad, decode_body, encode_body, id};
use crate::error::MdCodecError;
use crate::key::{DomainClass, KeyBuf, KeyHeader, read_header};
use crate::value::{ValueHeader, ValueProtection, decode_value, encode_value};

/// The infrastructure family tag of Pool.
pub const FAMILY_POOL: u8 = 0x08;
/// `schema_id` of [`PoolRecord`] (pilot allocation, see the module note).
pub const POOL_RECORD_SCHEMA_ID: u16 = 0x0355;
/// `schema_version` of [`PoolRecord`].
pub const POOL_RECORD_SCHEMA_VERSION: u16 = 1;
/// The value header's `record_revision` of every Pool record: it is inserted once and never rewritten.
pub const POOL_RECORD_REVISION: u64 = 1;

/// The Pool body v1 (pilot `0x0355`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PoolRecord {
    /// SEAM-02 `PoolId`, 16 B, non-zero; equal to the key's.
    #[prost(bytes = "vec", tag = "1")]
    pub pool_id: Vec<u8>,
    /// SEAM-02 `NodeId` of the storage node that opens the pool, 16 B, non-zero.
    #[prost(bytes = "vec", tag = "2")]
    pub node_id: Vec<u8>,
    /// The filesystem UUID `POOL.desc` names, 16 B, non-zero.
    #[prost(bytes = "vec", tag = "3")]
    pub fs_uuid: Vec<u8>,
    /// The mount path, absolute in its one normalized spelling.
    #[prost(string, tag = "4")]
    pub mount: String,
    /// The declared SEAM-04 §3.10 attachment class code: 1 dpu-pcie, 2 dpu-hba, 3 host-exported.
    #[prost(uint32, tag = "5")]
    pub attachment: u32,
    /// `POOL.desc`'s `pool_generation` (SEAM-04 §3.5 offset 104), at least 1.
    #[prost(uint64, tag = "6")]
    pub pool_generation: u64,
}

/// One pool's registration as the record states it, every field checked: what a reader hands its consumer and what
/// the writer encodes. `Debug` renders the mount through `Path`'s escaping `Debug`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolRow {
    /// The pool (the record's key).
    pub pool: PoolId,
    /// The storage node that opens it.
    pub node: NodeId,
    /// The mount path, absolute in its one normalized spelling.
    pub mount: PathBuf,
    /// The filesystem UUID, never all zero.
    pub fs_uuid: [u8; 16],
    /// The declared attachment class: `DpuPcie`, `DpuHba` or `HostExported`, never `Unknown`.
    pub attachment: AttachmentClass,
    /// `POOL.desc`'s `pool_generation`, at least 1.
    pub pool_generation: u64,
}

/// The declared class of wire code `code`: 1..=3 only (`unknown` and every other code refused).
fn attachment_of(code: u32) -> Result<AttachmentClass, MdCodecError> {
    let c = u16::try_from(code).map_err(|_| bad("attachment is not an attachment class"))?;
    match AttachmentClass::from_code(c) {
        Ok(
            a
            @ (AttachmentClass::DpuPcie | AttachmentClass::DpuHba | AttachmentClass::HostExported),
        ) => Ok(a),
        _ => Err(bad(
            "attachment is not dpu-pcie, dpu-hba or host-exported (unknown refused)",
        )),
    }
}

fn id16(b: &[u8], what: &'static str) -> Result<[u8; 16], MdCodecError> {
    id(b, what)?;
    b.try_into().map_err(|_| bad(what))
}

impl PoolRecord {
    /// The body of `row`, every field written.
    #[must_use]
    pub fn of(row: &PoolRow) -> Self {
        Self {
            pool_id: row.pool.as_bytes().to_vec(),
            node_id: row.node.as_bytes().to_vec(),
            fs_uuid: row.fs_uuid.to_vec(),
            mount: row.mount.to_string_lossy().into_owned(),
            attachment: u32::from(row.attachment.code()),
            pool_generation: row.pool_generation,
        }
    }

    /// The typed row, every rule checked.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` naming the first rule broken.
    pub fn row(&self) -> Result<PoolRow, MdCodecError> {
        let pool = PoolId::from_bytes(id16(&self.pool_id, "pool_id is not a 16-byte non-zero id")?)
            .map_err(|_| bad("pool_id is not a PoolId"))?;
        let node = NodeId::from_bytes(id16(&self.node_id, "node_id is not a 16-byte non-zero id")?)
            .map_err(|_| bad("node_id is not a NodeId"))?;
        let fs_uuid = id16(&self.fs_uuid, "fs_uuid is not 16 non-zero bytes")?;
        let mount = crate::catalog::bed_mount(&self.mount).ok_or(bad(
            "mount is not an absolute path in its one normalized spelling",
        ))?;
        let attachment = attachment_of(self.attachment)?;
        if self.pool_generation == 0 {
            return Err(bad("pool_generation is 0"));
        }
        Ok(PoolRow {
            pool,
            node,
            mount,
            fs_uuid,
            attachment,
            pool_generation: self.pool_generation,
        })
    }
}

impl Body for PoolRecord {
    const SCHEMA_ID: u16 = POOL_RECORD_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        self.row().map(|_| ())
    }
}

/// The key `<infrastructure> 08 <pool_id>`.
///
/// # Errors
/// `MD_KEY_MALFORMED` from the key codec.
pub fn pool_key(pool: &PoolId) -> Result<Vec<u8>, MdCodecError> {
    let mut k = KeyBuf::infrastructure(FAMILY_POOL);
    k.id(pool.as_bytes())?;
    k.finish()
}

/// The pool a Pool key names, checked: the family, a non-zero ID, no trailing byte.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a key outside the family or a refused component.
pub fn decode_pool_key(key: &[u8]) -> Result<PoolId, MdCodecError> {
    let (kh, mut r) = read_header(key)?;
    check_family(&kh)?;
    let pool = r.id()?;
    r.finish()?;
    PoolId::from_bytes(pool).map_err(|_| bad("a Pool key with a zero id"))
}

fn check_family(kh: &KeyHeader) -> Result<(), MdCodecError> {
    if kh.domain != DomainClass::Infrastructure || kh.family != FAMILY_POOL {
        return Err(bad("a key outside the Pool family"));
    }
    Ok(())
}

/// The family's key prefix `<infrastructure> 08`: every Pool key starts with it and no other key does.
#[must_use]
pub fn pool_prefix() -> Vec<u8> {
    KeyBuf::infrastructure(FAMILY_POOL).as_bytes().to_vec()
}

/// The body's `pool_id` against the key's pool, on every read and every write.
fn key_matches(key_pool: &PoolId, row: &PoolRow) -> Result<(), MdCodecError> {
    // SEAM-03 INV-MD-05: the body names the record its key names; a body is never stored or released under another key
    if row.pool != *key_pool {
        return Err(bad("pool_id is not the key's pool"));
    }
    Ok(())
}

/// The stored value of `row` at its key: the §3.5 header (infrastructure domain, no owner stamp, no protection, no
/// flags, `record_revision` 1) and the checked body. Answers `(key, value)`.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a row that breaks a rule; `MD_KEY_MALFORMED` from the key codec.
pub fn encode_pool_record(row: &PoolRow) -> Result<(Vec<u8>, Vec<u8>), MdCodecError> {
    let key = pool_key(&row.pool)?;
    let body = PoolRecord::of(row);
    // the body as encoded is checked again (its mount spelling, its attachment), never only the typed row; a mount that
    // is not UTF-8 would not survive the string field, so the checked body must be the row itself
    let checked = body.row()?;
    key_matches(&row.pool, &checked)?;
    if checked != *row {
        return Err(bad(
            "the row does not encode to itself (a mount that is not UTF-8)",
        ));
    }
    let (kh, _) = read_header(&key)?;
    let h = ValueHeader {
        domain: DomainClass::Infrastructure,
        family: FAMILY_POOL,
        protection: ValueProtection::None,
        schema_id: POOL_RECORD_SCHEMA_ID,
        schema_version: POOL_RECORD_SCHEMA_VERSION,
        flags: 0,
        owner_tenant: [0; 16],
        owner_namespace: [0; 16],
        record_revision: POOL_RECORD_REVISION,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let value = encode_value(&kh, &h, &encode_body(&body)?)?;
    Ok((key, value))
}

/// The row of the stored `bytes` at `key`: the key's pool, the header (schema, version, protection, flags, revision 1),
/// then the body rules and the body's `pool_id` against the key.
///
/// # Errors
/// `MD_VALUE_MALFORMED`.
pub fn decode_pool_record(key: &[u8], bytes: &[u8]) -> Result<PoolRow, MdCodecError> {
    let pool = decode_pool_key(key)?;
    let (kh, _) = read_header(key)?;
    let v = decode_value(&kh, bytes, &[])?;
    // SEAM-03 INV-MD-38: the format metadata is the one registered body, never read as another schema or as none
    if v.header.schema_id != POOL_RECORD_SCHEMA_ID
        || v.header.schema_version != POOL_RECORD_SCHEMA_VERSION
        || v.header.protection != ValueProtection::None
        || v.header.flags != 0
        || v.header.record_revision != POOL_RECORD_REVISION
    {
        return Err(bad(
            "a pool record with another schema, protection, flags or revision",
        ));
    }
    let body: PoolRecord = decode_body(&v.body)?;
    let row = body.row()?;
    key_matches(&pool, &row)?;
    Ok(row)
}

/// The names of the registration fields on which `a` and `b` differ (pool, node, mount, fs_uuid, attachment,
/// pool_generation), in that order; empty when they are the same registration. Names only: a caller logs these, never
/// the values.
#[must_use]
pub fn differing_fields(a: &PoolRow, b: &PoolRow) -> Vec<&'static str> {
    let mut out = Vec::new();
    for (same, name) in [
        (a.pool == b.pool, "pool_id"),
        (a.node == b.node, "node_id"),
        (a.mount == b.mount, "mount"),
        (a.fs_uuid == b.fs_uuid, "fs_uuid"),
        (a.attachment == b.attachment, "attachment"),
        (a.pool_generation == b.pool_generation, "pool_generation"),
    ] {
        if !same {
            out.push(name);
        }
    }
    out
}

#[cfg(test)]
#[path = "pool_tests.rs"]
mod tests;
