//! SEAM-03 §3.4.4 NamespaceFence `0x0F`: the value body v1 ([`NamespaceFence`], `schema_id` 0x0601), mirroring
//! `schemas/records/lk/namespace-fence.v1.proto` (SEAM-06 §3.17). SEAM-06 owns the meaning of every field; MD owns the
//! bytes. The record's CAS `revision` is the §3.5 header's `record_revision`; the tenant and namespace are the header's
//! owner stamp (INV-MD-05). Decoding goes through [`super::publication::decode_body`]: wire decode, the canonical
//! re-encode check (R4), then [`Body::check`] (the rules in the `.proto`). Every refusal is `MD_VALUE_MALFORMED`.
//!
//! Pilot status (WP-D0-13 task 5; the multipart pattern): `0x0601` is SEAM-06's `0x06xx` body range. The §3.6.11 table
//! row, the generated `key-layout.v1.toml` `schemas` entry and reference-laid golden fixtures are owed with the seam
//! text (the daily docs PR); until then the `.proto` and this file are the definition of the bytes.

use super::publication::{Body, bad, id, required_enum};
use crate::error::MdCodecError;

/// `schema_version` of [`NamespaceFence`].
pub const NAMESPACE_FENCE_SCHEMA_VERSION: u16 = 1;
/// `schema_id` of [`NamespaceFence`] (SEAM-06's `0x06xx` body range).
pub const NAMESPACE_FENCE_SCHEMA_ID: u16 = 0x0601;
/// The most `epoch_history` entries (SEAM-06 §3.17: a ring of 16).
pub const EPOCH_HISTORY_MAX: usize = 16;
/// `reason` is 1..=this many bytes; `actor_audit_ref` at most this many.
pub const HISTORY_TEXT_MAX: usize = 64;
/// `successor_ref` is 1..=this many bytes.
pub const SUCCESSOR_REF_MAX: usize = 256;

/// SEAM-06 §3.17 `fence_state`, the LK sub-state of the SEAM-02 §3.15 namespace lifecycle state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum FenceState {
    Unspecified = 0,
    /// Mutations accepted, subject to every guard.
    Active = 1,
    /// Mutations rejected.
    Suspended = 2,
    /// Mutations rejected until restore step 7.
    Promoting = 3,
    /// The old authority after a DR promotion elsewhere.
    Fenced = 4,
}

/// SEAM-06 §3.17 `protection_state`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum ProtectionState {
    Unspecified = 0,
    Reconciled = 1,
    /// Blocks every destructive path (SEAM-06 §3.14.2).
    Uncertain = 2,
}

/// One `epoch_history` entry.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct EpochHistoryEntry {
    #[prost(uint64, tag = "1")]
    pub epoch: u64,
    #[prost(string, tag = "2")]
    pub reason: String,
    #[prost(int64, tag = "3")]
    pub at_ms: i64,
    #[prost(bytes = "vec", tag = "4")]
    pub actor_audit_ref: Vec<u8>,
}

/// NamespaceFence `0x0F` v1 (SEAM-06 §3.17).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct NamespaceFence {
    #[prost(uint64, tag = "1")]
    pub namespace_epoch: u64,
    #[prost(enumeration = "FenceState", tag = "2")]
    pub fence_state: i32,
    #[prost(bytes = "vec", tag = "3")]
    pub restore_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub successor_ref: Vec<u8>,
    #[prost(enumeration = "ProtectionState", tag = "5")]
    pub protection_state: i32,
    #[prost(int64, tag = "6")]
    pub uncertain_since_ms: i64,
    #[prost(bytes = "vec", tag = "7")]
    pub uncertain_restore_id: Vec<u8>,
    #[prost(uint32, tag = "8")]
    pub lock_token_key_generation: u32,
    #[prost(uint64, tag = "9")]
    pub lock_counter_floor: u64,
    #[prost(message, repeated, tag = "10")]
    pub epoch_history: Vec<EpochHistoryEntry>,
}

impl NamespaceFence {
    /// A fence at `epoch` in state `Active` with protection `Reconciled` and no history: the record a namespace is
    /// created with (the bed seeder writes it; a product namespace-create path writes the same).
    #[must_use]
    pub fn active(epoch: u64) -> Self {
        Self {
            namespace_epoch: epoch,
            fence_state: FenceState::Active as i32,
            protection_state: ProtectionState::Reconciled as i32,
            ..Self::default()
        }
    }

    /// The decoded `fence_state` (a checked body always has a listed one).
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for an unlisted or zero code.
    pub fn state(&self) -> Result<FenceState, MdCodecError> {
        required_enum(self.fence_state, "fence_state is not a listed state")
    }
}

impl Body for NamespaceFence {
    const SCHEMA_ID: u16 = NAMESPACE_FENCE_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        if self.namespace_epoch == 0 {
            return Err(bad("namespace_epoch is 0"));
        }
        let state = self.state()?;
        let protection: ProtectionState = required_enum(
            self.protection_state,
            "protection_state is not a listed state",
        )?;
        // SEAM-03 INV-MD-38: presence couplings, never a defaulted sub-field
        if state == FenceState::Promoting {
            id(&self.restore_id, "promoting without a 16-byte restore_id")?;
        } else if !self.restore_id.is_empty() {
            return Err(bad("restore_id outside promoting"));
        }
        if state == FenceState::Fenced {
            if !(1..=SUCCESSOR_REF_MAX).contains(&self.successor_ref.len()) {
                return Err(bad("fenced without a successor_ref of 1..=256 bytes"));
            }
        } else if !self.successor_ref.is_empty() {
            return Err(bad("successor_ref outside fenced"));
        }
        if protection == ProtectionState::Uncertain {
            if self.uncertain_since_ms == 0 {
                return Err(bad("uncertain without uncertain_since_ms"));
            }
            id(
                &self.uncertain_restore_id,
                "uncertain without a 16-byte uncertain_restore_id",
            )?;
        } else if self.uncertain_since_ms != 0 || !self.uncertain_restore_id.is_empty() {
            return Err(bad("uncertain fields outside uncertain"));
        }
        if self.epoch_history.len() > EPOCH_HISTORY_MAX {
            return Err(bad("epoch_history holds more than 16 entries"));
        }
        let mut last = 0u64;
        for e in &self.epoch_history {
            if e.epoch <= last || e.epoch > self.namespace_epoch {
                return Err(bad(
                    "epoch_history epochs are not increasing up to namespace_epoch",
                ));
            }
            last = e.epoch;
            if !(1..=HISTORY_TEXT_MAX).contains(&e.reason.len())
                || e.actor_audit_ref.len() > HISTORY_TEXT_MAX
            {
                return Err(bad("epoch_history entry out of bounds"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::records::publication::{decode_body, encode_body};
    use prost::Message;

    fn entry(epoch: u64) -> EpochHistoryEntry {
        EpochHistoryEntry {
            epoch,
            reason: "suspend".to_owned(),
            at_ms: 1,
            actor_audit_ref: vec![],
        }
    }

    #[test]
    fn an_active_fence_round_trips_canonically() {
        let f = NamespaceFence {
            epoch_history: vec![entry(1), entry(2)],
            ..NamespaceFence::active(2)
        };
        let bytes = encode_body(&f).unwrap();
        assert_eq!(decode_body::<NamespaceFence>(&bytes).unwrap(), f);
        assert_eq!(f.state().unwrap(), FenceState::Active);
        // R4: an unknown field is refused, never stripped
        let mut extra = bytes.clone();
        extra.extend_from_slice(&[0x58, 0x01]); // field 11, varint 1
        assert!(decode_body::<NamespaceFence>(&extra).is_err());
    }

    #[test]
    fn the_rules_refuse_defaults_and_broken_couplings() {
        let ok = NamespaceFence::active(3);
        let bad_ones = [
            NamespaceFence {
                namespace_epoch: 0,
                ..ok.clone()
            },
            NamespaceFence {
                fence_state: 0,
                ..ok.clone()
            },
            NamespaceFence {
                fence_state: 9,
                ..ok.clone()
            },
            NamespaceFence {
                protection_state: 0,
                ..ok.clone()
            },
            NamespaceFence {
                fence_state: FenceState::Promoting as i32,
                ..ok.clone()
            },
            NamespaceFence {
                restore_id: vec![1; 16],
                ..ok.clone()
            },
            NamespaceFence {
                fence_state: FenceState::Fenced as i32,
                ..ok.clone()
            },
            NamespaceFence {
                successor_ref: vec![1],
                ..ok.clone()
            },
            NamespaceFence {
                protection_state: ProtectionState::Uncertain as i32,
                ..ok.clone()
            },
            NamespaceFence {
                uncertain_since_ms: 5,
                ..ok.clone()
            },
            NamespaceFence {
                epoch_history: vec![entry(2), entry(2)],
                ..ok.clone()
            },
            NamespaceFence {
                epoch_history: vec![entry(4)],
                ..ok.clone()
            },
            NamespaceFence {
                epoch_history: (1..=17).map(entry).collect(),
                namespace_epoch: 17,
                ..ok.clone()
            },
        ];
        for (i, b) in bad_ones.iter().enumerate() {
            assert!(b.check().is_err(), "case {i} passed: {b:?}");
            assert!(
                decode_body::<NamespaceFence>(&b.encode_to_vec()).is_err(),
                "case {i}"
            );
        }
        for good in [
            NamespaceFence {
                fence_state: FenceState::Promoting as i32,
                restore_id: vec![7; 16],
                ..ok.clone()
            },
            NamespaceFence {
                fence_state: FenceState::Fenced as i32,
                successor_ref: b"dr-site-b".to_vec(),
                ..ok.clone()
            },
            NamespaceFence {
                protection_state: ProtectionState::Uncertain as i32,
                uncertain_since_ms: 5,
                uncertain_restore_id: vec![9; 16],
                ..ok.clone()
            },
        ] {
            assert!(good.check().is_ok(), "{good:?}");
        }
    }
}
