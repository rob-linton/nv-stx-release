//! (S3.9 slice 5; nv-stx7's SEAM-14 B1 and the event-carrier conditions of 18 November 2026) The `job.requested`
//! outbox event's data: the pinned source version as `object.committed` payload v1 names it (its `commit_id` the
//! request's own CommitId, never the version's), then the POST decision's binding, so that the job's context is minted
//! from exactly what was accepted and audited, in the same transaction as its T1 audit row.
//!
//! Layout (big-endian, no trailing byte): the v1 `Committed` bytes (`67 + key_len`), then `binding_version` `0x01`;
//! `principal` 16 B (the POST's verified session principal); `policy_generation` u64 (the namespace generation the
//! decision was accepted at); `target_digest` 32 B ([`target_digest`]); `action_len` u8 (1..=64) and the action's
//! ASCII bytes (`s3:GetObjectVersion`); `audit_event_id` 16 B (the POST's T1 audit event). Every ID is non-zero;
//! anything else decodes as `None`, never a default, and a payload without the binding is not a requested event.
//!
//! The digest binds the exact version: `AuthzTarget::Object` names no version, so the version's generation is bound
//! here (reviewer note).
use nv_stx_object_io::pipeline::committed_event::{Committed, PAYLOAD_VERSION};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{BucketId, InternalGenerationId, PrincipalId};
use nv_stx_types::name::ObjectKey;

/// The binding trailer's version byte.
pub(crate) const BINDING_VERSION: u8 = 0x01;
/// The digest's domain label.
const TARGET_LABEL: &[u8] = b"nvstx.job-source.v1";
/// The longest action name the trailer holds.
const MAX_ACTION: usize = 64;
/// v1's fixed prefix before the key bytes: version, bucket, generation, commit, version_seq, length, key_len.
const COMMITTED_FIXED: usize = 1 + 16 + 16 + 16 + 8 + 8 + 2;

/// The POST decision's binding a requested job's context is minted from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct JobBinding {
    pub(crate) principal: PrincipalId,
    pub(crate) policy_generation: u64,
    pub(crate) target_digest: [u8; 32],
    pub(crate) action: String,
    pub(crate) audit_event_id: [u8; 16],
}

/// One `job.requested` event's data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RequestedEvent {
    pub(crate) source: Committed,
    pub(crate) binding: JobBinding,
}

/// SHA-256 of the label ‖ tenant ‖ namespace ‖ bucket ‖ key length (u16) ‖ key ‖ generation: the exact source version.
pub(crate) fn target_digest(
    scope: &NamespaceScope,
    bucket: BucketId,
    key: &ObjectKey,
    generation: InternalGenerationId,
) -> [u8; 32] {
    let mut c = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    c.update(TARGET_LABEL);
    c.update(scope.tenant.as_bytes());
    c.update(scope.namespace.as_bytes());
    c.update(bucket.as_bytes());
    let k = key.as_bytes();
    c.update(&u16::try_from(k.len()).unwrap_or(u16::MAX).to_be_bytes());
    c.update(k);
    c.update(generation.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(c.finish().as_ref());
    out
}

impl RequestedEvent {
    /// The data bytes (module docs); `None` for a source v1 cannot hold, an empty or long action, a zero audit ID or a
    /// payload over the outbox's bound.
    pub(crate) fn encode(&self) -> Option<Vec<u8>> {
        let mut out = self.source.encode()?;
        let b = &self.binding;
        let action = b.action.as_bytes();
        if action.is_empty() || action.len() > MAX_ACTION || !b.action.is_ascii() {
            return None;
        }
        if b.audit_event_id == [0; 16] {
            return None;
        }
        out.push(BINDING_VERSION);
        out.extend_from_slice(b.principal.as_bytes());
        out.extend_from_slice(&b.policy_generation.to_be_bytes());
        out.extend_from_slice(&b.target_digest);
        out.push(u8::try_from(action.len()).ok()?);
        out.extend_from_slice(action);
        out.extend_from_slice(&b.audit_event_id);
        (out.len() <= nv_stx_metadata::records::outbox::MAX_OUTBOX_DATA_LEN).then_some(out)
    }

    /// The event back; `None` for any byte outside the layout (no binding included).
    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.first() != Some(&PAYLOAD_VERSION) {
            return None;
        }
        let len_at = COMMITTED_FIXED - 2;
        let key_len = usize::from(u16::from_be_bytes([
            *bytes.get(len_at)?,
            *bytes.get(len_at + 1)?,
        ]));
        let (head, mut rest) = bytes.split_at_checked(COMMITTED_FIXED + key_len)?;
        let source = Committed::decode(head)?;
        let mut take = |n: usize| -> Option<&[u8]> {
            let (a, b) = rest.split_at_checked(n)?;
            rest = b;
            Some(a)
        };
        if take(1)? != [BINDING_VERSION] {
            return None;
        }
        let principal = PrincipalId::from_bytes(take(16)?.try_into().ok()?).ok()?;
        let policy_generation = u64::from_be_bytes(take(8)?.try_into().ok()?);
        let target_digest: [u8; 32] = take(32)?.try_into().ok()?;
        let action_len = usize::from(*take(1)?.first()?);
        if action_len == 0 || action_len > MAX_ACTION {
            return None;
        }
        let action = core::str::from_utf8(take(action_len)?).ok()?;
        if !action.is_ascii() {
            return None;
        }
        let action = action.to_owned();
        let audit_event_id: [u8; 16] = take(16)?.try_into().ok()?;
        if audit_event_id == [0; 16] || !rest.is_empty() {
            return None;
        }
        Some(Self {
            source,
            binding: JobBinding {
                principal,
                policy_generation,
                target_digest,
                action,
                audit_event_id,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nv_stx_types::id::{CommitId, NamespaceId, TenantId};

    fn event() -> RequestedEvent {
        RequestedEvent {
            source: Committed {
                bucket: BucketId::from_bytes([0xB0; 16]).unwrap(),
                key: ObjectKey::from_wire_bytes(b"k/1").unwrap(),
                generation: InternalGenerationId::from_bytes([0x61; 16]).unwrap(),
                commit_id: CommitId::from_bytes([0x77; 16]).unwrap(),
                version_seq: 3,
                length: 9,
            },
            binding: JobBinding {
                principal: PrincipalId::from_bytes([0x5A; 16]).unwrap(),
                policy_generation: 4,
                target_digest: [0x0D; 32],
                action: "s3:GetObjectVersion".into(),
                audit_event_id: [0xAE; 16],
            },
        }
    }

    /// ALLOW: the event round-trips. DENY: a v1 `object.committed` payload alone (no binding), a trailing byte, a
    /// truncated trailer, another trailer version, a zero audit ID are no requested event; `Committed::decode` never
    /// reads one as an object.committed event either.
    #[test]
    fn s39_5_requested_event_round_trips_and_needs_its_binding() {
        let e = event();
        let bytes = e.encode().unwrap();
        assert_eq!(RequestedEvent::decode(&bytes), Some(e.clone()));
        assert!(Committed::decode(&bytes).is_none());
        let plain = e.source.encode().unwrap();
        assert!(RequestedEvent::decode(&plain).is_none());
        let mut long = bytes.clone();
        long.push(0);
        assert!(RequestedEvent::decode(&long).is_none());
        assert!(RequestedEvent::decode(&bytes[..bytes.len() - 1]).is_none());
        let mut other = bytes.clone();
        other[plain.len()] = 0x02;
        assert!(RequestedEvent::decode(&other).is_none());
        let mut zero = e;
        zero.binding.audit_event_id = [0; 16];
        assert!(zero.encode().is_none());
    }

    /// The digest binds every part of the exact source: another tenant, namespace, bucket, key or generation differs.
    #[test]
    fn s39_5_target_digest_binds_the_exact_version() {
        let scope = NamespaceScope {
            tenant: TenantId::from_bytes([1; 16]).unwrap(),
            namespace: NamespaceId::from_bytes([2; 16]).unwrap(),
        };
        let b = BucketId::from_bytes([3; 16]).unwrap();
        let k = ObjectKey::from_wire_bytes(b"a").unwrap();
        let g = InternalGenerationId::from_bytes([4; 16]).unwrap();
        let d = target_digest(&scope, b, &k, g);
        let other_ns = NamespaceScope {
            namespace: NamespaceId::from_bytes([9; 16]).unwrap(),
            ..scope
        };
        assert_ne!(d, target_digest(&other_ns, b, &k, g));
        assert_ne!(
            d,
            target_digest(&scope, BucketId::from_bytes([9; 16]).unwrap(), &k, g)
        );
        assert_ne!(
            d,
            target_digest(&scope, b, &ObjectKey::from_wire_bytes(b"b").unwrap(), g)
        );
        assert_ne!(
            d,
            target_digest(
                &scope,
                b,
                &k,
                InternalGenerationId::from_bytes([9; 16]).unwrap()
            )
        );
        assert_eq!(d, target_digest(&scope, b, &k, g));
    }
}
