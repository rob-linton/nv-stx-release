//! The `object.version-deleted` outbox event (SEAM-03 §3.6.6; S4.2 (h) follow-up): written inside a DELETE's own
//! transaction, in the same `emit_all` as its `gc.handoff` event (one partition, one head read: one extra key, no extra
//! round trip), so the event commits with the DELETE or not at all. It names the version that left its key's head with
//! the two values the built-in indexes keyed it by (its content type and logical length), because the version row is
//! gone once the DELETE commits: the built-in index consumer removes that version's IndexEntry rows from it.
//!
//! A DELETE writes it only when its caller names an event ID ([`super::delete::DeleteRequest::removed_event_id`]): a
//! node with no built-in index consumer writes nothing, and its DELETE costs what it did. The same payload is the one a
//! delete-marker publication (S4.6, `object.delete-marker`) is to write for the version the marker hides; no such
//! emitter exists yet.
//!
//! Payload v1 (namespace-private, never rendered; [`MAX_OUTBOX_DATA_LEN`] bounds it): big-endian, in this order, no
//! trailing byte. `version` `0x01`; `bucket` 16 B; `generation` 16 B; `length` u64 (the version's logical length);
//! `content_type_len` u16 then its bytes (0..=1,024; 0 is "no content type"); `key_len` u16 then the key's bytes
//! (1..=1,024). Every ID is a non-zero SEAM-02 ID; anything else decodes as `None`, never as a default.
use nv_stx_metadata::authority::OutboxEventDraft;
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::outbox::MAX_OUTBOX_DATA_LEN;
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{BucketId, CommitId, InternalGenerationId, OutboxEventId};
use nv_stx_types::name::ObjectKey;

use super::gc_handoff::{Reader, partition};

/// The payload's version byte.
pub const PAYLOAD_VERSION: u8 = 1;
/// The longest content type the payload carries (ObjectVersion's own bound).
pub const MAX_CONTENT_TYPE: usize = 1_024;

/// One version that left its key's head, as its `object.version-deleted` (or, S4.6, `object.delete-marker`) event
/// names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Removed {
    pub bucket: BucketId,
    pub key: ObjectKey,
    pub generation: InternalGenerationId,
    /// The version's logical length in bytes.
    pub length: u64,
    /// The version's content type as stored (empty: none).
    pub content_type: Vec<u8>,
}

impl Removed {
    /// Payload v1 (module doc); `None` for a key or content type the layout cannot hold.
    #[must_use]
    pub fn encode(&self) -> Option<Vec<u8>> {
        let k = self.key.as_bytes();
        if k.is_empty() || k.len() > ObjectKey::MAX_BYTES {
            return None;
        }
        if self.content_type.len() > MAX_CONTENT_TYPE {
            return None;
        }
        let mut out = Vec::with_capacity(45 + self.content_type.len() + k.len());
        out.push(PAYLOAD_VERSION);
        out.extend_from_slice(self.bucket.as_bytes());
        out.extend_from_slice(self.generation.as_bytes());
        out.extend_from_slice(&self.length.to_be_bytes());
        out.extend_from_slice(&u16::try_from(self.content_type.len()).ok()?.to_be_bytes());
        out.extend_from_slice(&self.content_type);
        out.extend_from_slice(&u16::try_from(k.len()).ok()?.to_be_bytes());
        out.extend_from_slice(k);
        (out.len() <= MAX_OUTBOX_DATA_LEN).then_some(out)
    }

    /// Payload v1 back; `None` for any byte outside the layout (an unknown version, a zero ID, a content type or key
    /// out of bounds, a short or long payload).
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader(bytes);
        if r.u8()? != PAYLOAD_VERSION {
            return None;
        }
        let bucket = BucketId::from_bytes(r.id()?).ok()?;
        let generation = InternalGenerationId::from_bytes(r.id()?).ok()?;
        let length = r.u64()?;
        let ct_len = usize::from(r.u16()?);
        if ct_len > MAX_CONTENT_TYPE {
            return None;
        }
        let content_type = r.take(ct_len)?.to_vec();
        let key_len = usize::from(r.u16()?);
        if key_len == 0 || key_len > ObjectKey::MAX_BYTES {
            return None;
        }
        let key = ObjectKey::from_wire_bytes(r.take(key_len)?).ok()?;
        r.0.is_empty().then_some(Self {
            bucket,
            key,
            generation,
            length,
            content_type,
        })
    }
}

/// The `object.version-deleted` draft of `r` under the request `ctx`, in the object's partition (the partition of the
/// DELETE's `gc.handoff` event and of the version's `object.committed` event), for the DELETE committing as
/// `commit_id`. `None` when `r` does not encode (a wiring fault the caller refuses as `ERR_INTERNAL`).
pub(crate) fn draft(
    ctx: &RequestContext,
    event_id: OutboxEventId,
    commit_id: CommitId,
    time_ns: i64,
    r: &Removed,
) -> Option<OutboxEventDraft> {
    Some(OutboxEventDraft {
        event_id,
        class: EventClass::ObjectVersionDeleted,
        partition: partition(r.bucket, &r.key),
        time_ns,
        commit_id: Some(commit_id),
        policy_generation: ctx.policy_generation().get(),
        trace_id: Some(*ctx.request_id().as_bytes()),
        data: r.encode()?,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    fn id16(b: u8) -> [u8; 16] {
        let mut x = [0u8; 16];
        x[15] = b;
        x
    }

    fn sample(key: &[u8], ct: &[u8]) -> Removed {
        Removed {
            bucket: BucketId::from_bytes(id16(1)).unwrap(),
            key: ObjectKey::from_wire_bytes(key).unwrap(),
            generation: InternalGenerationId::from_bytes(id16(2)).unwrap(),
            length: 65_536,
            content_type: ct.to_vec(),
        }
    }

    #[test]
    fn payload_v1_round_trips_and_has_the_documented_layout() {
        let r = sample(b"k/1", b"text/plain");
        let b = r.encode().unwrap();
        assert_eq!(b.len(), 1 + 16 * 2 + 8 + 2 + 10 + 2 + 3);
        assert_eq!(b[0], PAYLOAD_VERSION);
        assert_eq!(&b[1..17], &id16(1));
        assert_eq!(&b[17..33], &id16(2));
        assert_eq!(&b[33..41], &65_536u64.to_be_bytes());
        assert_eq!(&b[41..43], &10u16.to_be_bytes());
        assert_eq!(&b[43..53], b"text/plain");
        assert_eq!(&b[53..55], &3u16.to_be_bytes());
        assert_eq!(&b[55..], b"k/1");
        assert_eq!(Removed::decode(&b), Some(r));
        // no content type, and the longest key and content type
        let none = sample(b"k", b"");
        assert_eq!(Removed::decode(&none.encode().unwrap()), Some(none));
        let longest = sample(&[b'a'; ObjectKey::MAX_BYTES], &[b'c'; MAX_CONTENT_TYPE]);
        assert_eq!(Removed::decode(&longest.encode().unwrap()), Some(longest));
        assert_eq!(sample(b"k", &[b'c'; MAX_CONTENT_TYPE + 1]).encode(), None);
    }

    #[test]
    fn anything_outside_the_layout_decodes_as_none() {
        let b = sample(b"k", b"").encode().unwrap();
        // a trailing byte, a short payload, an unknown version
        let mut long = b.clone();
        long.push(0);
        assert_eq!(Removed::decode(&long), None);
        assert_eq!(Removed::decode(&b[..b.len() - 1]), None);
        let mut v2 = b.clone();
        v2[0] = 2;
        assert_eq!(Removed::decode(&v2), None);
        // a zero bucket or generation
        for at in [1usize, 17] {
            let mut z = b.clone();
            z[at..at + 16].fill(0);
            assert_eq!(Removed::decode(&z), None, "zero ID at {at}");
        }
        // a content type above the bound, a zero key length
        let mut ct = b[..41].to_vec();
        ct.extend_from_slice(&u16::try_from(MAX_CONTENT_TYPE + 1).unwrap().to_be_bytes());
        ct.extend_from_slice(&[b'c'; MAX_CONTENT_TYPE + 1]);
        ct.extend_from_slice(&1u16.to_be_bytes());
        ct.push(b'k');
        assert_eq!(Removed::decode(&ct), None);
        let mut k0 = b[..43].to_vec();
        k0.extend_from_slice(&0u16.to_be_bytes());
        assert_eq!(Removed::decode(&k0), None);
        assert_eq!(Removed::decode(&[]), None);
    }
}
