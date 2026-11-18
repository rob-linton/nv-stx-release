//! SEAM-21 §3.8.3 / SEAM-03 §3.6.6, §3.12 (S4.19 T3 follow-up): the `data` of an OutboxEvent `0x70` of class
//! `limits.changed`, the hand-written prost mirror of `schemas/records/adm/limits-changed.v1.proto` (message
//! `nvstx.adm.v1.LimitsChanged`). It is an event payload, not a record body: no `schema_id`, no value header, and no
//! canonical re-encode check, so a decoder tolerates unknown fields (a later field is not a refusal).
//!
//! The decoder refuses as `MD_VALUE_MALFORMED`, never defaults: a `scope_kind` that is 0, unregistered (SEAM-21 §3.3:
//! 0x01..0x06) or, in this release, anything but 0x03 Namespace or (S4.19 T3 user grant) 0x06 PrincipalInNamespace; a
//! `scope_id` that is not 16 bytes or is all zero; a `limits_generation` of 0; data above 16 KiB. The encoder checks
//! the same rules (a writer never emits what a reader refuses, INV-MD-38).

use super::outbox::MAX_OUTBOX_DATA_LEN;
use super::publication::{at_most, bad, id};
use super::scope_kind::{SCOPE_KIND_NAMESPACE, SCOPE_KIND_PRINCIPAL_IN_NAMESPACE};
use crate::error::MdCodecError;

/// SEAM-21 §3.3 `scope_kind` Namespace (the one code table, [`super::scope_kind`]).
pub const LIMITS_SCOPE_NAMESPACE: u32 = SCOPE_KIND_NAMESPACE as u32;
/// (S4.19 T3 user grant) SEAM-21 §3.3 `scope_kind` PrincipalInNamespace: `scope_id` is the principal, the namespace the
/// outbox's own (the event sits in that namespace's partition 0).
pub const LIMITS_SCOPE_PRINCIPAL_IN_NAMESPACE: u32 = SCOPE_KIND_PRINCIPAL_IN_NAMESPACE as u32;
/// SEAM-21 §3.3: the highest registered `scope_kind` (0x06 PrincipalInNamespace).
pub const LIMITS_SCOPE_KIND_MAX: u32 = 0x06;

/// `limits.changed { scope, limits_generation }` (SEAM-21 §3.8.3).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct LimitsChanged {
    /// SEAM-21 §3.3 `scope_kind`; 0x03 Namespace in this release.
    #[prost(uint32, tag = "1")]
    pub scope_kind: u32,
    /// The scope's own ID (here the namespace ID): 16 bytes, not all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub scope_id: Vec<u8>,
    /// The scope's enforced generation (the value `/limits` reports as `enforced_generation`), ≥ 1.
    #[prost(uint64, tag = "3")]
    pub limits_generation: u64,
}

impl LimitsChanged {
    /// A namespace scope's event at enforced generation `limits_generation`.
    #[must_use]
    pub fn namespace(namespace_id: [u8; 16], limits_generation: u64) -> Self {
        Self {
            scope_kind: LIMITS_SCOPE_NAMESPACE,
            scope_id: namespace_id.to_vec(),
            limits_generation,
        }
    }

    /// (S4.19 T3 user grant) A principal-in-namespace scope's event: `principal_id`'s PrincipalNamespaceGrant in the
    /// outbox's own namespace, at its grant generation `limits_generation`.
    #[must_use]
    pub fn principal_in_namespace(principal_id: [u8; 16], limits_generation: u64) -> Self {
        Self {
            scope_kind: LIMITS_SCOPE_PRINCIPAL_IN_NAMESPACE,
            scope_id: principal_id.to_vec(),
            limits_generation,
        }
    }

    /// The proto rules (module docs).
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for any broken rule.
    pub fn check(&self) -> Result<(), MdCodecError> {
        if self.scope_kind == 0 || self.scope_kind > LIMITS_SCOPE_KIND_MAX {
            return Err(bad("limits.changed scope_kind 0 or unregistered"));
        }
        // SEAM-21 INV-ADM-17: (S4.19 T3) only a namespace scope's and (user grant) a principal-in-namespace scope's
        // enforced limits are emitted in this release; a registered kind nothing emits yet is refused, never applied
        // to the wrong scope
        if self.scope_kind != LIMITS_SCOPE_NAMESPACE
            && self.scope_kind != LIMITS_SCOPE_PRINCIPAL_IN_NAMESPACE
        {
            return Err(bad(
                "limits.changed scope_kind other than namespace or principal-in-namespace",
            ));
        }
        id(&self.scope_id, "limits.changed scope_id")?;
        if self.limits_generation == 0 {
            return Err(bad("limits.changed limits_generation 0"));
        }
        Ok(())
    }

    /// The checked event's `data` bytes.
    ///
    /// # Errors
    /// [`Self::check`]'s.
    pub fn encode_data(&self) -> Result<Vec<u8>, MdCodecError> {
        self.check()?;
        Ok(::prost::Message::encode_to_vec(self))
    }

    /// An event's `data` bytes, decoded and checked; unknown fields are skipped.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for bytes above 16 KiB, bytes that do not decode, or a broken rule.
    pub fn decode_data(data: &[u8]) -> Result<Self, MdCodecError> {
        at_most(
            data,
            MAX_OUTBOX_DATA_LEN,
            "limits.changed data above 16 KiB",
        )?;
        let v = <Self as ::prost::Message>::decode(data)
            .map_err(|_| bad("limits.changed data does not decode"))?;
        v.check()?;
        Ok(v)
    }
}

#[cfg(test)]
#[path = "limits_changed_tests.rs"]
mod tests;
