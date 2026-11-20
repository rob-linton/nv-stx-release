//! The HeldKeyMarker `0x1D` body (S6.23 MAJOR-B, H2 ruled (A); the SEAM-03 owner nv-stx5's yes of 18 November 2026):
//! one key a returning storage node still holds unpublished, so no reader on any node answers it not found.
//!
//! A node X released by its peers keeps the PUTs it acked while it was away. On its return its start replay holds the
//! ones its membership fence refused (`held`) or could not order (`held_unresolved`). Before its rejoin, X writes one
//! marker per held key here, in separate batched transactions (at most [`MAX_MARKERS_PER_TXN`] each, upserts), through
//! the narrow `HeldKeyMarker` scope (`ScopePurpose` 39): only puts of this family under the scope's own namespace, and
//! CP-019 refuses a marker naming another node or another process instance. The marker is deleted in the same
//! transaction that resolves its key (the publication, the superseded withdrawal, the drop); a re-hold after a restart
//! upserts the same single row.
//!
//! A reader that would answer not found (META ResolveRead, HEAD) point-gets the marker in the same snapshot: present
//! with its holder not Removed, the read answers a retryable 503; holder Removed, 404 (and a rate-limited WARN); the
//! marker read failing, 503.
//!
//! Key: the namespace header, `0x1D`, the bucket ID and the object key in exactly the ObjectHead `0x10` key tail
//! encoding (`id128 ‖ esc(key)`). The body names its own bucket and key, and a reader refuses a body stored under
//! another key (INV-MD-38, R9's rule, [`crate::authority::Record::self_key`]).
//!
//! Pilot status: `0x034A` is this pilot's allocation in MD's `0x03xx` range and `0x1D` a namespace tag (nv-stx5,
//! 18 November 2026). The §3.4.4 and §3.6.11 rows follow in the daily docs PR; `held-key-marker.v1.proto` mirrors this
//! file.

use super::publication::{Body, at_most, bad, id};
use crate::error::MdCodecError;
use nv_stx_types::name::ObjectKey;

/// `schema_id` of [`HeldKeyMarker`] (pilot allocation, see the module note).
pub const HELD_KEY_MARKER_SCHEMA_ID: u16 = 0x034A;
/// `schema_version` of [`HeldKeyMarker`].
pub const HELD_KEY_MARKER_SCHEMA_VERSION: u16 = 1;
/// The most bytes [`HeldKeyMarker::carrier`] holds (the holder's opaque reference to its carrier record).
pub const MAX_MARKER_CARRIER: usize = 64;
/// The most markers one write transaction carries (nv-stx5's yes, item 2).
pub const MAX_MARKERS_PER_TXN: usize = 256;

/// The HeldKeyMarker body v1 (pilot `0x034A`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct HeldKeyMarker {
    /// The 16-byte BucketId of the key it is stored under (must equal the key's).
    #[prost(bytes = "vec", tag = "1")]
    pub bucket: Vec<u8>,
    /// The SEAM-02 ObjectKey wire bytes it is stored under (must equal the key's).
    #[prost(bytes = "vec", tag = "2")]
    pub key: Vec<u8>,
    /// The holder: the NodeId of the node that holds the key unpublished.
    #[prost(bytes = "vec", tag = "3")]
    pub node: Vec<u8>,
    /// The holding process's instance ID (its MemberLease `instance`), 16 B, non-zero.
    #[prost(bytes = "vec", tag = "4")]
    pub instance: Vec<u8>,
    /// The holder's MemberLease generation when it wrote the marker, ≥ 1.
    #[prost(uint64, tag = "5")]
    pub generation: u64,
    /// The holder's opaque reference to its held carrier (its commit ID, for the log), at most
    /// [`MAX_MARKER_CARRIER`] bytes.
    #[prost(bytes = "vec", tag = "6")]
    pub carrier: Vec<u8>,
    /// The TSO the holder read before it wrote the marker, non-zero.
    #[prost(uint64, tag = "7")]
    pub at_tso: u64,
}

impl Body for HeldKeyMarker {
    const SCHEMA_ID: u16 = HELD_KEY_MARKER_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(&self.bucket, "bucket is not a 16-byte non-zero id")?;
        ObjectKey::from_wire_bytes(&self.key).map_err(|_| bad("key is not a SEAM-02 ObjectKey"))?;
        id(&self.node, "node is not a 16-byte non-zero id")?;
        id(&self.instance, "instance is not a 16-byte non-zero id")?;
        if self.generation == 0 {
            return Err(bad("generation is 0"));
        }
        at_most(&self.carrier, MAX_MARKER_CARRIER, "carrier above 64 bytes")?;
        if self.at_tso == 0 {
            return Err(bad("at_tso is 0"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::publication::{decode_body, encode_body};

    fn marker() -> HeldKeyMarker {
        HeldKeyMarker {
            bucket: vec![1; 16],
            key: b"a/b".to_vec(),
            node: vec![2; 16],
            instance: vec![3; 16],
            generation: 4,
            carrier: vec![5; 16],
            at_tso: 6,
        }
    }

    #[test]
    fn s623_majb_a_marker_round_trips_and_its_rules_are_refused() {
        let ok = marker();
        let bytes = encode_body(&ok).unwrap();
        assert_eq!(decode_body::<HeldKeyMarker>(&bytes).unwrap(), ok);
        // ALLOW: an empty carrier and a 64-byte one are both valid
        let mut empty = ok.clone();
        empty.carrier.clear();
        assert!(encode_body(&empty).is_ok());
        let mut full = ok.clone();
        full.carrier = vec![9; MAX_MARKER_CARRIER];
        assert!(encode_body(&full).is_ok());
        // DENY: each rule broken once
        let mut long = ok.clone();
        long.carrier = vec![9; MAX_MARKER_CARRIER + 1];
        let mut zero_bucket = ok.clone();
        zero_bucket.bucket = vec![0; 16];
        let mut short_bucket = ok.clone();
        short_bucket.bucket = vec![1; 15];
        let mut no_key = ok.clone();
        no_key.key.clear();
        let mut zero_node = ok.clone();
        zero_node.node = vec![0; 16];
        let mut zero_instance = ok.clone();
        zero_instance.instance = vec![0; 16];
        let mut gen0 = ok.clone();
        gen0.generation = 0;
        let mut tso0 = ok.clone();
        tso0.at_tso = 0;
        for b in [
            long,
            zero_bucket,
            short_bucket,
            no_key,
            zero_node,
            zero_instance,
            gen0,
            tso0,
        ] {
            assert!(encode_body(&b).is_err(), "{b:?}");
            // a reader refuses the same bytes a writer would have refused
            assert!(decode_body::<HeldKeyMarker>(&prost::Message::encode_to_vec(&b)).is_err());
        }
    }
}
