//! SEAM-03 §3.6 (S85; the SEAM-03 owner nv-stx5's ruling of 19 November 2026): the namespace BindingState `0x85` value
//! body v1 [`BindingStateValue`] (`schema_id` 0x034B, a pilot allocation in MD's `0x03xx` range; 0x034A is
//! HeldKeyMarker's), the hand-written prost mirror of `schemas/records/md/binding-state.v1.proto`.
//!
//! One key of one plugin binding's private state (SEAM-16 §3.12.4, capability `state.private`), keyed
//! `(binding_id, binding_key)` under the binding's namespace ([`crate::authority::BindingStateKey`]). The state's
//! version is the value header's `record_revision` (1 on create, +1 on each exchange), never a body field. The body
//! names its binding as the key does (INV-MD-02: ownership in both), and the CommitId of the transaction that wrote it,
//! which settles an undetermined commit. Decoding and encoding use [`super::publication::decode_body`] /
//! [`super::publication::encode_body`]: wire decode, the canonical re-encode check (R4), then [`Body::check`]; every
//! refusal is `MD_VALUE_MALFORMED`.

use super::publication::{Body, at_most, id};
use crate::error::MdCodecError;

/// `schema_id` of the BindingState value body (pilot allocation, nv-stx5's ruling of 19 November 2026).
pub const BINDING_STATE_SCHEMA_ID: u16 = 0x034B;
/// `schema_version` of the BindingState value body.
pub const BINDING_STATE_SCHEMA_VERSION: u16 = 1;
/// BindingState family tag (§3.4.4 `0x85`).
pub const FAMILY_BINDING_STATE: u8 = 0x85;
/// The largest state value (SEAM-16 §3.12.4: 61,440 B = 60 KiB).
pub const MAX_BINDING_STATE_VALUE: usize = 61_440;
/// The longest binding key (SEAM-16 §3.12.4: 1..=256 B).
pub const MAX_BINDING_STATE_KEY: usize = 256;

/// BindingState value body, namespace family `0x85`, key `(binding_id, binding_key)`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct BindingStateValue {
    /// The owning PluginBinding's ID (SEAM-02 `pb`), 16 B: the key's `binding_id`.
    #[prost(bytes = "vec", tag = "1")]
    pub binding_id: Vec<u8>,
    /// The state value, at most [`MAX_BINDING_STATE_VALUE`] bytes (may be empty).
    #[prost(bytes = "vec", tag = "2")]
    pub value: Vec<u8>,
    /// The CommitId of the writing transaction, 16 B.
    #[prost(bytes = "vec", tag = "3")]
    pub commit_id: Vec<u8>,
}

impl Body for BindingStateValue {
    const SCHEMA_ID: u16 = BINDING_STATE_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(
            &self.binding_id,
            "binding state binding_id is not a 16-byte non-zero id",
        )?;
        at_most(
            &self.value,
            MAX_BINDING_STATE_VALUE,
            "binding state value is over 61,440 bytes",
        )?;
        id(
            &self.commit_id,
            "binding state commit_id is not a 16-byte non-zero id",
        )
    }
}

impl BindingStateValue {
    /// The binding the body names.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for a `binding_id` that is not a 16-byte non-zero id.
    pub fn binding(&self) -> Result<nv_stx_types::id::BindingId, MdCodecError> {
        let b: [u8; 16] = self.binding_id.as_slice().try_into().map_err(|_| {
            MdCodecError::ValueMalformed("binding state binding_id is not 16 bytes")
        })?;
        nv_stx_types::id::BindingId::from_bytes(b).map_err(|_| {
            MdCodecError::ValueMalformed("binding state binding_id is not a BindingId")
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::super::publication::{decode_body, encode_body};
    use super::*;

    fn state() -> BindingStateValue {
        BindingStateValue {
            binding_id: vec![0xB1; 16],
            value: b"counter=3".to_vec(),
            commit_id: vec![0xC0; 16],
        }
    }

    #[test]
    fn a_state_value_round_trips_up_to_the_value_bound() {
        let bytes = encode_body(&state()).unwrap();
        assert_eq!(decode_body::<BindingStateValue>(&bytes).unwrap(), state());
        // the bound itself, and an empty value, are stored
        for len in [0, MAX_BINDING_STATE_VALUE] {
            let v = BindingStateValue {
                value: vec![7; len],
                ..state()
            };
            let bytes = encode_body(&v).unwrap();
            assert_eq!(decode_body::<BindingStateValue>(&bytes).unwrap(), v);
        }
        assert_eq!(BINDING_STATE_SCHEMA_ID, 0x034B);
        assert_eq!(MAX_BINDING_STATE_VALUE, 61_440);
    }

    #[test]
    fn a_malformed_state_value_is_refused() {
        for f in [
            |m: &mut BindingStateValue| m.binding_id.clear(),
            |m: &mut BindingStateValue| m.binding_id = vec![0; 16],
            |m: &mut BindingStateValue| m.value = vec![1; MAX_BINDING_STATE_VALUE + 1],
            |m: &mut BindingStateValue| m.commit_id = vec![1; 15],
            |m: &mut BindingStateValue| m.commit_id = vec![0; 16],
        ] {
            let mut m = state();
            f(&mut m);
            assert!(encode_body(&m).is_err());
        }
        // R4: an unknown field (4, varint 1) appended to a valid body is refused, never stripped
        let mut extra = encode_body(&state()).unwrap();
        extra.extend_from_slice(&[0x20, 0x01]);
        assert!(decode_body::<BindingStateValue>(&extra).is_err());
    }
}
