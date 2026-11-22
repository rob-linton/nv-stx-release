//! S6.23 M6b-1 (SEAM-18 §3.7 T2, the infrastructure stream; OD-TEL-04 (a); the SEAM-03 owner's reuse ruling of
//! 16 November 2026, code first under the pilot): the keys and stored values of the infrastructure audit families that
//! CP-019's bed-only membership release writes, in the release's own transaction:
//!
//! | Family | Name | Key | Body |
//! |---|---|---|---|
//! | `0x12` | AuditEvent | `<infrastructure> 12 <partition:u16> <seq:u64>`, `seq >= 1` | [`AdminAuditEvent`] (0x1202 v1) |
//! | `0x13` | AuditHead | `<infrastructure> 13 <partition:u16>` | [`AdminAuditHead`] (0x1203 v1) |
//! | `0x14` | AuditBatch | `<infrastructure> 14 <partition:u16> <batch_seq:u64>`, `batch_seq >= 1` | [`AdminAuditBatch`] (0x1201 v1) |
//!
//! The bodies are the Administrative T2 ones (one claim per schema ID, never a second body): an event is the SEAM-18
//! `AuditEvent` bytes verbatim, which MD never decodes or re-encodes (INV-MD-59); a head is the stream's next seq; a
//! batch is SEAM-18's `AuditBatch` bytes verbatim (the one 0x1201 body, as the Administrative `0x22` and namespace
//! `0x90` store it). Only the domain and family differ. (OD-TEL-24, the infrastructure sealer) CP-019's
//! `TikvAuthority::seal_infra_audit` writes `0x14`, and the writer's reserve lag is the events after the newest
//! batch's `last_audit_seq`.

use super::admin_audit::{
    ADMIN_AUDIT_EVENT_SCHEMA_ID, ADMIN_AUDIT_HEAD_SCHEMA_ID, ADMIN_AUDIT_SCHEMA_VERSION,
    AdminAuditBatch, AdminAuditEvent, AdminAuditHead,
};
use super::audit_batch::{AUDIT_BATCH_SCHEMA_ID, AUDIT_BATCH_SCHEMA_VERSION, AuditBatchBody};
use super::publication::{bad, decode_body, encode_body};
use crate::error::MdCodecError;
use crate::key::{DomainClass, KeyBuf, KeyHeader, KeyRange, read_header, strinc};
use crate::value::{ValueHeader, ValueProtection, decode_value, encode_value};

/// The infrastructure AuditEvent family tag (§3.4.6; families table row 0x12).
pub const FAMILY_INFRA_AUDIT_EVENT: u8 = 0x12;
/// The infrastructure AuditHead family tag (§3.4.6; families table row 0x13).
pub const FAMILY_INFRA_AUDIT_HEAD: u8 = 0x13;
/// The infrastructure AuditBatch family tag (§3.4.6; families table row 0x14).
pub const FAMILY_INFRA_AUDIT_BATCH: u8 = 0x14;
/// The one infrastructure partition the membership records use.
pub const INFRA_AUDIT_PARTITION: u16 = 0;

/// The AuditEvent key `<infrastructure> 12 <partition> <seq>`.
///
/// # Errors
/// `MD_KEY_MALFORMED` for `seq` 0.
pub fn infra_audit_event_key(partition: u16, seq: u64) -> Result<Vec<u8>, MdCodecError> {
    if seq == 0 {
        return Err(MdCodecError::KeyMalformed("infrastructure audit seq is 0"));
    }
    let mut k = KeyBuf::infrastructure(FAMILY_INFRA_AUDIT_EVENT);
    k.u16(partition).u64(seq);
    k.finish()
}

/// The AuditHead key `<infrastructure> 13 <partition>`.
///
/// # Errors
/// The key codec's.
pub fn infra_audit_head_key(partition: u16) -> Result<Vec<u8>, MdCodecError> {
    let mut k = KeyBuf::infrastructure(FAMILY_INFRA_AUDIT_HEAD);
    k.u16(partition);
    k.finish()
}

/// The AuditEvent keys of `partition` with `seq > after`: `[H ‖ u16 ‖ u64(after + 1), strinc(H ‖ u16))`.
///
/// # Errors
/// `MD_KEY_MALFORMED` for `after` = `u64::MAX`.
// SEAM-03 INV-MD-07: both bounds inside one partition of the 0x12 family, never open-ended
pub fn infra_audit_event_range(partition: u16, after: u64) -> Result<KeyRange, MdCodecError> {
    let first = after.checked_add(1).ok_or(MdCodecError::KeyMalformed(
        "infrastructure audit seq exhausted",
    ))?;
    let mut p = KeyBuf::infrastructure(FAMILY_INFRA_AUDIT_EVENT);
    p.u16(partition);
    let end = strinc(p.as_bytes())?;
    p.u64(first);
    Ok(KeyRange {
        start: p.finish()?,
        end,
    })
}

/// `(partition, seq)` of an AuditEvent key read back.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a key outside the family, of another shape, or with seq 0.
pub fn decode_infra_audit_event_key(key: &[u8]) -> Result<(u16, u64), MdCodecError> {
    let (kh, mut r) = read_header(key)?;
    if kh.domain != DomainClass::Infrastructure || kh.family != FAMILY_INFRA_AUDIT_EVENT {
        return Err(bad("a key outside the infrastructure AuditEvent family"));
    }
    let (partition, seq) = (r.u16()?, r.u64()?);
    r.finish()?;
    if seq == 0 {
        return Err(bad("infrastructure audit seq is 0"));
    }
    Ok((partition, seq))
}

/// The AuditBatch key `<infrastructure> 14 <partition> <batch_seq>`.
///
/// # Errors
/// `MD_KEY_MALFORMED` for `batch_seq` 0.
pub fn infra_audit_batch_key(partition: u16, batch_seq: u64) -> Result<Vec<u8>, MdCodecError> {
    if batch_seq == 0 {
        return Err(MdCodecError::KeyMalformed(
            "infrastructure audit batch_seq is 0",
        ));
    }
    let mut k = KeyBuf::infrastructure(FAMILY_INFRA_AUDIT_BATCH);
    k.u16(partition).u64(batch_seq);
    k.finish()
}

/// Every AuditBatch key of `partition`: `[H ‖ u16, strinc(H ‖ u16))` (its newest batch is the range's last row).
///
/// # Errors
/// The key codec's.
// SEAM-03 INV-MD-07: both bounds inside one partition of the 0x14 family, never open-ended
pub fn infra_audit_batch_range(partition: u16) -> Result<KeyRange, MdCodecError> {
    let mut p = KeyBuf::infrastructure(FAMILY_INFRA_AUDIT_BATCH);
    p.u16(partition);
    let end = strinc(p.as_bytes())?;
    Ok(KeyRange {
        start: p.finish()?,
        end,
    })
}

/// `(partition, batch_seq)` of an AuditBatch key read back.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a key outside the family, of another shape, or with `batch_seq` 0.
pub fn decode_infra_audit_batch_key(key: &[u8]) -> Result<(u16, u64), MdCodecError> {
    let (kh, mut r) = read_header(key)?;
    if kh.domain != DomainClass::Infrastructure || kh.family != FAMILY_INFRA_AUDIT_BATCH {
        return Err(bad("a key outside the infrastructure AuditBatch family"));
    }
    let (partition, batch_seq) = (r.u16()?, r.u64()?);
    r.finish()?;
    if batch_seq == 0 {
        return Err(bad("infrastructure audit batch_seq is 0"));
    }
    Ok((partition, batch_seq))
}

/// The key's header, held to `family` and its shape (an event or batch key decodes as one; a head key has only its
/// partition).
fn header(key: &[u8], family: u8) -> Result<KeyHeader, MdCodecError> {
    if family == FAMILY_INFRA_AUDIT_EVENT {
        decode_infra_audit_event_key(key)?;
        return Ok(read_header(key)?.0);
    }
    if family == FAMILY_INFRA_AUDIT_BATCH {
        decode_infra_audit_batch_key(key)?;
        return Ok(read_header(key)?.0);
    }
    let (kh, mut r) = read_header(key)?;
    if kh.domain != DomainClass::Infrastructure || kh.family != family {
        return Err(bad("a key outside the infrastructure AuditHead family"));
    }
    r.u16()?;
    r.finish()?;
    Ok(kh)
}

/// The `schema_version` of a body by its schema ID: the batch's own (0x1201), else the Administrative event's and
/// head's.
fn schema_version_of(schema_id: u16) -> u16 {
    if schema_id == AUDIT_BATCH_SCHEMA_ID {
        AUDIT_BATCH_SCHEMA_VERSION
    } else {
        ADMIN_AUDIT_SCHEMA_VERSION
    }
}

fn value_header(family: u8, schema_id: u16, revision: u64) -> ValueHeader {
    ValueHeader {
        domain: DomainClass::Infrastructure,
        family,
        protection: ValueProtection::None,
        schema_id,
        schema_version: schema_version_of(schema_id),
        flags: 0,
        owner_tenant: [0; 16],
        owner_namespace: [0; 16],
        record_revision: revision,
        required_caps: Vec::new(),
        ext: Vec::new(),
    }
}

/// The body bytes and `record_revision` of `bytes` at `key` (`family`), with the schema, version, protection and flags
/// checked.
fn decode_checked(
    key: &[u8],
    bytes: &[u8],
    family: u8,
    schema_id: u16,
) -> Result<(Vec<u8>, u64), MdCodecError> {
    let kh = header(key, family)?;
    let v = decode_value(&kh, bytes, &[])?;
    if v.header.schema_id != schema_id
        || v.header.schema_version != schema_version_of(schema_id)
        || v.header.protection != ValueProtection::None
        || v.header.flags != 0
    {
        return Err(bad(
            "an infrastructure audit row with another schema, protection or flags",
        ));
    }
    Ok((v.body, v.header.record_revision))
}

/// The stored value of the event `body` at `key` (an AuditEvent key), record revision `revision`.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a key outside the family.
pub fn encode_infra_audit_event(
    key: &[u8],
    body: &AdminAuditEvent,
    revision: u64,
) -> Result<Vec<u8>, MdCodecError> {
    let kh = header(key, FAMILY_INFRA_AUDIT_EVENT)?;
    // SEAM-03 INV-MD-59: SEAM-18's event bytes verbatim; MD never decodes or re-encodes them
    encode_value(
        &kh,
        &value_header(
            FAMILY_INFRA_AUDIT_EVENT,
            ADMIN_AUDIT_EVENT_SCHEMA_ID,
            revision,
        ),
        body.as_bytes(),
    )
}

/// The event and record revision stored at `key`.
///
/// # Errors
/// `MD_VALUE_MALFORMED`.
pub fn decode_infra_audit_event(
    key: &[u8],
    bytes: &[u8],
) -> Result<(AdminAuditEvent, u64), MdCodecError> {
    let (body, revision) = decode_checked(
        key,
        bytes,
        FAMILY_INFRA_AUDIT_EVENT,
        ADMIN_AUDIT_EVENT_SCHEMA_ID,
    )?;
    Ok((AdminAuditEvent::new(body)?, revision))
}

/// The stored value of the head `body` at `key` (an AuditHead key), record revision `revision`.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a key outside the family or a head with `next_seq` 0.
pub fn encode_infra_audit_head(
    key: &[u8],
    body: &AdminAuditHead,
    revision: u64,
) -> Result<Vec<u8>, MdCodecError> {
    let kh = header(key, FAMILY_INFRA_AUDIT_HEAD)?;
    encode_value(
        &kh,
        &value_header(
            FAMILY_INFRA_AUDIT_HEAD,
            ADMIN_AUDIT_HEAD_SCHEMA_ID,
            revision,
        ),
        &encode_body(body)?,
    )
}

/// The head and record revision stored at `key`.
///
/// # Errors
/// `MD_VALUE_MALFORMED` (a head with `next_seq` 0 too).
pub fn decode_infra_audit_head(
    key: &[u8],
    bytes: &[u8],
) -> Result<(AdminAuditHead, u64), MdCodecError> {
    let (body, revision) = decode_checked(
        key,
        bytes,
        FAMILY_INFRA_AUDIT_HEAD,
        ADMIN_AUDIT_HEAD_SCHEMA_ID,
    )?;
    Ok((decode_body(&body)?, revision))
}

/// The stored value of the batch `body` at `key` (an AuditBatch key), record revision `revision`.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a key outside the family.
pub fn encode_infra_audit_batch(
    key: &[u8],
    body: &AdminAuditBatch,
    revision: u64,
) -> Result<Vec<u8>, MdCodecError> {
    let kh = header(key, FAMILY_INFRA_AUDIT_BATCH)?;
    // SEAM-03 INV-MD-59: SEAM-18's batch bytes verbatim; MD never decodes or re-encodes them
    encode_value(
        &kh,
        &value_header(FAMILY_INFRA_AUDIT_BATCH, AUDIT_BATCH_SCHEMA_ID, revision),
        body.as_bytes(),
    )
}

/// The batch and record revision stored at `key`.
///
/// # Errors
/// `MD_VALUE_MALFORMED`.
pub fn decode_infra_audit_batch(
    key: &[u8],
    bytes: &[u8],
) -> Result<(AdminAuditBatch, u64), MdCodecError> {
    let (body, revision) =
        decode_checked(key, bytes, FAMILY_INFRA_AUDIT_BATCH, AUDIT_BATCH_SCHEMA_ID)?;
    Ok((AdminAuditBatch(AuditBatchBody::new(body)?), revision))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn keys_sit_in_their_infrastructure_family_and_a_zero_seq_is_refused() {
        let e = infra_audit_event_key(0, 7).unwrap();
        // key_format 1, Infrastructure, family 0x12, partition u16 BE, seq u64 BE
        assert_eq!(&e[2..], &[0x12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7]);
        assert_eq!(decode_infra_audit_event_key(&e).unwrap(), (0, 7));
        let h = infra_audit_head_key(0).unwrap();
        assert_eq!(&h[2..], &[0x13, 0, 0]);
        // DENY: seq 0, a head key read as an event key
        assert!(infra_audit_event_key(0, 0).is_err());
        assert!(decode_infra_audit_event_key(&h).is_err());
    }

    #[test]
    fn the_event_range_is_one_partition_after_a_seq() {
        let r = infra_audit_event_range(0, 3).unwrap();
        assert_eq!(r.start, infra_audit_event_key(0, 4).unwrap());
        assert!(infra_audit_event_key(0, 3).unwrap() < r.start);
        assert!(infra_audit_event_key(0, u64::MAX).unwrap() < r.end);
        assert!(infra_audit_event_key(1, 1).unwrap() >= r.end);
        assert!(infra_audit_event_range(0, u64::MAX).is_err());
    }

    #[test]
    fn values_round_trip_and_a_foreign_row_is_refused() {
        let ek = infra_audit_event_key(0, 1).unwrap();
        let ev = AdminAuditEvent::new(vec![0x08, 0x01, 0x12]).unwrap();
        let bytes = encode_infra_audit_event(&ek, &ev, 1).unwrap();
        assert_eq!(decode_infra_audit_event(&ek, &bytes).unwrap(), (ev, 1));
        let hk = infra_audit_head_key(0).unwrap();
        let head = AdminAuditHead { next_seq: 2 };
        let hb = encode_infra_audit_head(&hk, &head, 3).unwrap();
        assert_eq!(decode_infra_audit_head(&hk, &hb).unwrap(), (head, 3));
        // DENY: a head under the event key, an event under the head key, a zero head, bytes that are no value
        assert!(decode_infra_audit_head(&ek, &hb).is_err());
        assert!(decode_infra_audit_event(&hk, &bytes).is_err());
        assert!(encode_infra_audit_head(&hk, &AdminAuditHead { next_seq: 0 }, 1).is_err());
        assert!(decode_infra_audit_head(&hk, b"junk").is_err());
    }

    /// OD-TEL-24: the AuditBatch `0x14` key sits in its family and partition, and its value is the one 0x1201 body
    /// verbatim. DENY: `batch_seq` 0, an event or head key as a batch key, a batch read under an event key.
    #[test]
    fn a_batch_round_trips_in_its_family_and_a_foreign_row_is_refused() {
        let bk = infra_audit_batch_key(0, 3).unwrap();
        assert_eq!(&bk[2..], &[0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]);
        assert_eq!(decode_infra_audit_batch_key(&bk).unwrap(), (0, 3));
        let r = infra_audit_batch_range(0).unwrap();
        assert!(r.start <= infra_audit_batch_key(0, 1).unwrap());
        assert!(infra_audit_batch_key(0, u64::MAX).unwrap() < r.end);
        assert!(infra_audit_batch_key(1, 1).unwrap() >= r.end);
        let body = AdminAuditBatch(AuditBatchBody::new(vec![0x0A, 0x02, 0x08, 0x01]).unwrap());
        let bytes = encode_infra_audit_batch(&bk, &body, 1).unwrap();
        let (back, rev) = decode_infra_audit_batch(&bk, &bytes).unwrap();
        assert_eq!((back.as_bytes(), rev), (body.as_bytes(), 1));
        let v = decode_value(&read_header(&bk).unwrap().0, &bytes, &[]).unwrap();
        assert_eq!(
            (v.header.schema_id, v.header.schema_version),
            (AUDIT_BATCH_SCHEMA_ID, AUDIT_BATCH_SCHEMA_VERSION)
        );
        // DENY
        assert!(infra_audit_batch_key(0, 0).is_err());
        let ek = infra_audit_event_key(0, 3).unwrap();
        assert!(decode_infra_audit_batch_key(&ek).is_err());
        assert!(decode_infra_audit_batch_key(&infra_audit_head_key(0).unwrap()).is_err());
        assert!(decode_infra_audit_event(&ek, &bytes).is_err());
        assert!(decode_infra_audit_batch(&ek, &bytes).is_err());
        let ev = encode_infra_audit_event(&ek, &AdminAuditEvent::new(vec![1]).unwrap(), 1).unwrap();
        assert!(decode_infra_audit_batch(&bk, &ev).is_err());
    }
}
