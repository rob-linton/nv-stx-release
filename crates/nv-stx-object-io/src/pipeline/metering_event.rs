//! The `metering.evidence` outbox event of a publication (S6.25 item 1(b); SEAM-25 §3.8, §3.10; SEAM-05 §3.14 E6;
//! SEAM-03 §3.6.6 emitter row "SEAM-05 lifecycle evidence, in the metered change's transaction").
//!
//! The kernel captures the version's `LifecycleDelta` from values the publication transaction holds
//! (`nv_stx_kernel::resources::metering::capture_put`); this module turns it into SEAM-25's `MeteringEvidence` v1 and
//! encodes it with the seam's own codec (`nv_stx_billing::evidence::encode`, which runs the payload rules and the
//! 16 KiB bound). The publication writes the draft in the same `emit_all` as its audit event, in the object's
//! partition, so the evidence commits exactly when the version does (SEAM-25 §6: no evidence without the commit).
//!
//! Pure in-process code (SEAM-05 INV-IO-05: nothing but kernel and engine code inside the open transaction): no read,
//! no clock, no call out.
//!
//! The payload carries no object key, version ID, user metadata, tags or content (SEAM-25 INV-BIL-29): the kernel's
//! delta holds none, and nothing here is given the request's key.

use nv_stx_billing::evidence::{self as bil, Body, MeteringEvidence};
use nv_stx_kernel::resources::metering::LifecycleDelta;
use nv_stx_metadata::authority::OutboxEventDraft;
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::outbox::MAX_OUTBOX_DATA_LEN;
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::OutboxEventId;

/// SEAM-25 §3.8's `MeteringEvidence` v1 of a captured delta: field for field, nothing added.
#[must_use]
pub(crate) fn evidence(d: &LifecycleDelta) -> MeteringEvidence {
    MeteringEvidence {
        schema_version: bil::SCHEMA_VERSION,
        body: Some(Body::Lifecycle(bil::LifecycleDelta {
            bucket_id: d.bucket.as_bytes().to_vec(),
            owner_principal: d.owner_principal.clone(),
            actor_principal: d.actor_principal.as_bytes().to_vec(),
            transition: d.transition as u32,
            deltas: d
                .deltas
                .iter()
                .map(|x| bil::LevelDelta {
                    meter_ordinal: x.meter_ordinal,
                    delta: x.delta,
                })
                .collect(),
            effective_ms: d.effective_ms,
            time_quality: d.time_quality,
            // opaque, an audit cross-reference only, never exported (SEAM-25 §3.20)
            commit_ref: d.commit_ref.as_bytes().to_vec(),
        })),
    }
}

/// The `metering.evidence` draft of `d` under the request `ctx`, in outbox `partition` (the object's, the audit
/// event's). `None` when the payload breaks a SEAM-25 rule (an owner that is not a 16-byte ID, a time quality outside
/// the SEAM-06 codes, over 16 KiB) or the outbox bound: a wiring fault the caller refuses as `ERR_INTERNAL`, so the
/// version never commits with evidence intake would refuse.
pub(crate) fn draft(
    ctx: &RequestContext,
    event_id: OutboxEventId,
    partition: u16,
    time_ns: i64,
    d: &LifecycleDelta,
) -> Option<OutboxEventDraft> {
    // SEAM-25 INV-BIL-29: the payload is built from the delta alone, which holds no key, version ID or metadata
    let data = bil::encode(&evidence(d)).ok()?;
    if data.len() > MAX_OUTBOX_DATA_LEN {
        return None;
    }
    Some(OutboxEventDraft {
        event_id,
        class: EventClass::MeteringEvidence,
        partition,
        time_ns,
        commit_id: Some(d.commit_ref),
        policy_generation: ctx.policy_generation().get(),
        trace_id: Some(*ctx.request_id().as_bytes()),
        data,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use nv_stx_kernel::resources::metering::{
        LevelDelta, LifecycleTransition, STORAGE_LOGICAL_RETAINED, STORAGE_VERSIONS,
    };
    use nv_stx_types::id::{BucketId, CommitId, PrincipalId};

    fn delta() -> LifecycleDelta {
        LifecycleDelta {
            bucket: BucketId::from_bytes([3; 16]).unwrap(),
            owner_principal: vec![6; 16],
            actor_principal: PrincipalId::from_bytes([7; 16]).unwrap(),
            transition: LifecycleTransition::VersionPublished,
            deltas: vec![
                LevelDelta {
                    meter_ordinal: STORAGE_LOGICAL_RETAINED,
                    delta: 5000,
                },
                LevelDelta {
                    meter_ordinal: STORAGE_VERSIONS,
                    delta: 1,
                },
            ],
            effective_ms: 1_762_000_000_000,
            time_quality: 2,
            commit_ref: CommitId::from_bytes([0x61; 16]).unwrap(),
        }
    }

    fn ctx() -> std::sync::Arc<RequestContext> {
        crate::pipeline::publication::tests::context()
    }

    /// ALLOW (CT-BIL-06): the draft's data decodes through SEAM-25's own decoder, passes its rules, and every field is
    /// the captured value; the envelope is `metering.evidence` in the given partition with the commit's identity.
    #[test]
    fn ct_bil_06_the_draft_round_trips_through_the_seam_25_codec() {
        let ctx = ctx();
        let id = OutboxEventId::from_bytes([0x25; 16]).unwrap();
        let d = delta();
        let draft = draft(&ctx, id, 7, 1_762_000_000_000_123_456, &d).unwrap();
        assert_eq!(draft.class, EventClass::MeteringEvidence);
        assert_eq!((draft.event_id, draft.partition), (id, 7));
        assert_eq!(draft.commit_id, Some(d.commit_ref));
        assert_eq!(draft.time_ns, 1_762_000_000_000_123_456);
        let e = bil::decode(&draft.data).unwrap();
        bil::check(&e).unwrap();
        let Some(Body::Lifecycle(l)) = e.body else {
            panic!("a lifecycle body")
        };
        assert_eq!(e.schema_version, 1);
        assert_eq!(l.bucket_id, vec![3; 16]);
        assert_eq!(l.owner_principal, vec![6; 16]);
        assert_eq!(l.actor_principal, vec![7; 16]);
        assert_eq!(l.transition, 1);
        assert_eq!(
            l.deltas,
            vec![
                bil::LevelDelta {
                    meter_ordinal: 1,
                    delta: 5000
                },
                bil::LevelDelta {
                    meter_ordinal: 3,
                    delta: 1
                }
            ]
        );
        assert_eq!((l.effective_ms, l.time_quality), (1_762_000_000_000, 2));
        assert_eq!(l.commit_ref, vec![0x61; 16]);
    }

    /// DENY: an owner that is not a 16-byte ID (absent, or short) and a time quality outside the SEAM-06 codes give no
    /// draft, so the publication refuses rather than commit evidence intake would refuse. PRESERVE: the same delta
    /// with each value valid gives one.
    #[test]
    fn deny_a_payload_the_seam_25_rules_refuse_gives_no_draft() {
        let ctx = ctx();
        let id = OutboxEventId::from_bytes([0x25; 16]).unwrap();
        let bad: [&dyn Fn(&mut LifecycleDelta); 4] = [
            &|d| d.owner_principal.clear(),
            &|d| d.owner_principal = vec![6; 15],
            &|d| d.time_quality = 0,
            &|d| d.time_quality = 4,
        ];
        for (i, f) in bad.iter().enumerate() {
            let mut d = delta();
            f(&mut d);
            assert!(draft(&ctx, id, 0, 0, &d).is_none(), "case {i}");
        }
        for tq in 1..=3 {
            let mut d = delta();
            d.time_quality = tq;
            assert!(draft(&ctx, id, 0, 0, &d).is_some(), "time quality {tq}");
        }
    }
}
