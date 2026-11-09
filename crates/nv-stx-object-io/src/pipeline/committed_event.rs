//! The `object.committed` outbox event (SEAM-05 §3.28, SEAM-03 §3.6.6; WP-D1-07 task 5 slice 2): written inside the
//! W6 publication transaction, in the same `emit_all` as the PUT's `audit.required` event (one partition, one head read:
//! one extra key, no extra round trip), so the event commits with the version or not at all. Its consumers read it
//! after the commit, at least once (SEAM-16 §3.18.4); nothing they do reaches the acknowledged PUT (SEAM-05
//! INV-IO-27).
//!
//! A publication writes it only when its caller names an event ID ([`super::publication::PublishRequest::committed_event_id`]):
//! a node with no `object.committed` consumer writes nothing, and its PUT costs what it did.
//!
//! Payload v1 (namespace-private, never rendered; [`MAX_OUTBOX_DATA_LEN`] bounds it): big-endian, in this order, no
//! trailing byte. `version` `0x01`; `bucket` 16 B; `generation` 16 B; `commit_id` 16 B; `version_seq` u64; `length` u64
//! (the version's logical length); `key_len` u16 then the key's bytes (1..=1,024). Every ID is a non-zero SEAM-02 ID;
//! anything else decodes as `None`, never as a default. It is the §3.28 subset this release has: the public versionId,
//! checksums, release state and lineage ref are later fields of a later payload version; a consumer that needs the
//! version's metadata reads its ObjectVersion at (`bucket`, `key`, `generation`).
use nv_stx_metadata::authority::OutboxEventDraft;
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::outbox::MAX_OUTBOX_DATA_LEN;
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{BucketId, CommitId, InternalGenerationId, OutboxEventId};
use nv_stx_types::name::ObjectKey;

use super::gc_handoff::{Reader, partition};

/// The payload's version byte.
pub const PAYLOAD_VERSION: u8 = 1;
/// (WP-D2-05 slice 1) The version byte of a derived output's event: v1's layout, then [`ORIGIN_DERIVED`].
pub const PAYLOAD_VERSION_DERIVED: u8 = 2;
/// v2's trailing origin byte: a derived-output publication.
pub const ORIGIN_DERIVED: u8 = 1;

/// One committed version, as its `object.committed` event names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Committed {
    pub bucket: BucketId,
    pub key: ObjectKey,
    pub generation: InternalGenerationId,
    /// The publication's commit identity.
    pub commit_id: CommitId,
    /// The version's commit-order sequence at the key.
    pub version_seq: u64,
    /// The version's logical length in bytes.
    pub length: u64,
}

impl Committed {
    /// Payload v1 (module doc); `None` for a key the layout cannot hold.
    #[must_use]
    pub fn encode(&self) -> Option<Vec<u8>> {
        let k = self.key.as_bytes();
        if k.is_empty() || k.len() > ObjectKey::MAX_BYTES {
            return None;
        }
        let mut out = Vec::with_capacity(67 + k.len());
        out.push(PAYLOAD_VERSION);
        out.extend_from_slice(self.bucket.as_bytes());
        out.extend_from_slice(self.generation.as_bytes());
        out.extend_from_slice(self.commit_id.as_bytes());
        out.extend_from_slice(&self.version_seq.to_be_bytes());
        out.extend_from_slice(&self.length.to_be_bytes());
        out.extend_from_slice(&u16::try_from(k.len()).ok()?.to_be_bytes());
        out.extend_from_slice(k);
        (out.len() <= MAX_OUTBOX_DATA_LEN).then_some(out)
    }

    /// (WP-D2-05 slice 1) Payload v2 ([`PAYLOAD_VERSION_DERIVED`]): v1's fields then the origin byte
    /// [`ORIGIN_DERIVED`]. Written only by a derived-output publication (the publication sets it from its job alone),
    /// so nothing a client sends can produce it; `None` as [`Committed::encode`].
    #[must_use]
    pub fn encode_derived(&self) -> Option<Vec<u8>> {
        let mut out = self.encode()?;
        *out.first_mut()? = PAYLOAD_VERSION_DERIVED;
        out.push(ORIGIN_DERIVED);
        (out.len() <= MAX_OUTBOX_DATA_LEN).then_some(out)
    }

    /// Whether `bytes` is a well-formed v2 payload: an event a derived-output publication wrote. The `object.committed`
    /// feed never dispatches one (SEAM-16 INV-EXT-35: an extension's own outputs never re-trigger it); every other
    /// consumer reads it as any committed version.
    #[must_use]
    pub fn is_derived(bytes: &[u8]) -> bool {
        bytes.first() == Some(&PAYLOAD_VERSION_DERIVED) && Self::decode(bytes).is_some()
    }

    /// Payload v1 or v2 back (v2's origin byte is [`Self::is_derived`]'s); `None` for any byte outside the layout (an
    /// unknown version or origin, a zero ID, a key out of bounds, a short or long payload).
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes = match bytes.first()? {
            &PAYLOAD_VERSION => bytes,
            &PAYLOAD_VERSION_DERIVED => match bytes.split_last()? {
                (&ORIGIN_DERIVED, rest) => rest,
                _ => return None,
            },
            _ => return None,
        };
        let mut r = Reader(bytes);
        r.u8()?;
        let bucket = BucketId::from_bytes(r.id()?).ok()?;
        let generation = InternalGenerationId::from_bytes(r.id()?).ok()?;
        let commit_id = CommitId::from_bytes(r.id()?).ok()?;
        let version_seq = r.u64()?;
        let length = r.u64()?;
        let key_len = usize::from(r.u16()?);
        if key_len == 0 || key_len > ObjectKey::MAX_BYTES {
            return None;
        }
        let key = ObjectKey::from_wire_bytes(r.take(key_len)?).ok()?;
        r.0.is_empty().then_some(Self {
            bucket,
            key,
            generation,
            commit_id,
            version_seq,
            length,
        })
    }
}

/// The outbox partition an object's `object.committed` event is written in (SEAM-03 §3.12: SHA-256(bucket_id ‖
/// esc(key)) mod P), for a consumer told of a commit that returns no outbox position (a CompleteMultipartUpload).
#[must_use]
pub fn partition_of(bucket: BucketId, key: &ObjectKey) -> u16 {
    partition(bucket, key)
}

/// The `object.committed` draft of `c` under the request `ctx`, in the object's partition (the partition of the PUT's
/// `audit.required` event). `None` when `c` does not encode (a wiring fault the caller refuses as `ERR_INTERNAL`).
pub(crate) fn draft(
    ctx: &RequestContext,
    event_id: OutboxEventId,
    time_ns: i64,
    c: &Committed,
    derived: bool,
) -> Option<OutboxEventDraft> {
    Some(OutboxEventDraft {
        event_id,
        class: EventClass::ObjectCommitted,
        partition: partition(c.bucket, &c.key),
        time_ns,
        commit_id: Some(c.commit_id),
        policy_generation: ctx.policy_generation().get(),
        trace_id: Some(*ctx.request_id().as_bytes()),
        data: if derived {
            c.encode_derived()?
        } else {
            c.encode()?
        },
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

    fn sample(key: &[u8]) -> Committed {
        Committed {
            bucket: BucketId::from_bytes(id16(1)).unwrap(),
            key: ObjectKey::from_wire_bytes(key).unwrap(),
            generation: InternalGenerationId::from_bytes(id16(2)).unwrap(),
            commit_id: CommitId::from_bytes(id16(3)).unwrap(),
            version_seq: 7,
            length: 65_536,
        }
    }

    #[test]
    fn payload_v1_round_trips_and_has_the_documented_layout() {
        let c = sample(b"k/1");
        let b = c.encode().unwrap();
        assert_eq!(b.len(), 1 + 16 * 3 + 8 + 8 + 2 + 3);
        assert_eq!(b[0], PAYLOAD_VERSION);
        assert_eq!(&b[1..17], &id16(1));
        assert_eq!(&b[33..49], &id16(3));
        assert_eq!(&b[49..57], &7u64.to_be_bytes());
        assert_eq!(&b[57..65], &65_536u64.to_be_bytes());
        assert_eq!(&b[65..67], &3u16.to_be_bytes());
        assert_eq!(Committed::decode(&b), Some(c));
        let longest = sample(&[b'a'; ObjectKey::MAX_BYTES]);
        assert_eq!(Committed::decode(&longest.encode().unwrap()), Some(longest));
    }

    /// WP-D2-05 slice 1, the origin marker. ALLOW: a v2 payload is v1's bytes with version 2 and the trailing origin
    /// byte; it decodes to the same version and is derived. DENY: a v1 payload is never derived, whatever its key (a
    /// client's object under `.nvstx-derived/` included), and a v2 payload with any other origin byte or none decodes
    /// as nothing.
    #[test]
    fn only_a_v2_payload_is_derived() {
        let c = sample(b".nvstx-derived/k/1.txt");
        let v1 = c.encode().unwrap();
        let v2 = c.encode_derived().unwrap();
        assert_eq!((v2[0], v2.len()), (PAYLOAD_VERSION_DERIVED, v1.len() + 1));
        assert_eq!(&v2[1..v1.len()], &v1[1..]);
        assert_eq!(v2.last(), Some(&ORIGIN_DERIVED));
        assert_eq!(Committed::decode(&v2), Some(c.clone()));
        assert!(Committed::is_derived(&v2));
        assert!(
            !Committed::is_derived(&v1),
            "a client's v1 event under the prefix"
        );
        let mut forged = v1.clone();
        forged[0] = PAYLOAD_VERSION_DERIVED;
        assert_eq!(
            Committed::decode(&forged),
            None,
            "v2 without its origin byte"
        );
        assert!(!Committed::is_derived(&forged));
        let mut other = v2.clone();
        *other.last_mut().unwrap() = 2;
        assert_eq!(Committed::decode(&other), None);
        assert!(!Committed::is_derived(&other));
    }

    #[test]
    fn anything_outside_the_layout_decodes_as_none() {
        let b = sample(b"k").encode().unwrap();
        // a trailing byte, a short payload, an unknown version
        let mut long = b.clone();
        long.push(0);
        assert_eq!(Committed::decode(&long), None);
        assert_eq!(Committed::decode(&b[..b.len() - 1]), None);
        let mut v2 = b.clone();
        v2[0] = 2;
        assert_eq!(Committed::decode(&v2), None);
        // a zero bucket, generation or commit ID
        for at in [1usize, 17, 33] {
            let mut z = b.clone();
            z[at..at + 16].fill(0);
            assert_eq!(Committed::decode(&z), None, "zero ID at {at}");
        }
        // a zero key length
        let mut k0 = b[..65].to_vec();
        k0.extend_from_slice(&0u16.to_be_bytes());
        assert_eq!(Committed::decode(&k0), None);
        assert_eq!(Committed::decode(&[]), None);
    }
}
