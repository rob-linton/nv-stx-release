//! CT-MD-65 (unit half, policy state): the SEAM-03 §3.16 `ReadPolicyState` request and its `PolicyStateAnswer`
//! (SEAM-03 0.7; OD-MD-23), with lane nv-stx's owner rulings of 2 November 2026.
//!
//! - PRESERVE: 32 guard keys covering all six readable kinds (SEAM-02 §3.13b `0x0001`-`0x0006`) and a 63-byte bucket
//!   name are accepted, and so is a request without a bucket. An answer with every requested key exactly once,
//!   present or explicitly `Absent`, is accepted.
//! - DENY: 33 keys; a 64-byte name; each administrative kind (`0x0008`-`0x000A`) and `SystemMirror` (`0x0007`, no v1
//!   emitter), alone or mixed into an otherwise valid list. An answer with an unrequested key, a key twice, or a
//!   missing requested key is refused, as is a generation 0.
//! - A bucket context is answered only for a bucket the request named: a named bucket answered with its
//!   `BucketContext` or with `None` (not found) is accepted; a bucket context for a request that named none is refused.
//! - The bucket name never reaches `Debug`.
//!
//! The bounds 32 and 63 and the refused kinds are written by hand from SEAM-03 §3.16, the SEAM-02 §3.13b table and the
//! owner rulings. The real-card half (CP-019 serving the read at one timestamp) is NOT_AVAILABLE: there is no adapter
//! server yet, and the card is held.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::num::{NonZeroU16, NonZeroU64};

use nv_stx_metadata::lb_adapter::wire::{
    decode_policy_state_answer, encode_policy_state_answer, pb,
};
use nv_stx_metadata::lb_adapter::{
    BUCKET_POLICY_DOCUMENT_MAX, BucketPolicyState, GuardRead, NamespaceAuthorityView,
    PolicyStateAnswer, ReadAudit, ReadPolicyState,
};
use nv_stx_metadata::records::policy_state::Versioning;
use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::generation::{
    BucketGeneration, CredentialGeneration, EndpointGeneration, NamespaceEpoch, PipelineGeneration,
    PolicyGeneration, ProfileVersion, ProviderProfileGeneration,
};
use nv_stx_types::id::{
    BucketEncryptionProfileId, BucketId, CredentialId, EndpointId, NamespaceProfileId, PackageId,
    PrincipalId, ReleaseId, SecurityDomainId, TenantId,
};
use nv_stx_types::profile::{Selection, TrustClass};
use nv_stx_types::{
    BucketContext, BucketEncryptionSummary, Cbe, CredentialRef, EncryptionSummary, FolderPrefix,
    PolicyGuardKey, ProviderRef,
};
use prost::Message;

fn bucket_id(b: u8) -> BucketId {
    BucketId::from_bytes([b; 16]).unwrap()
}

/// One key of each of the six kinds the data plane reads (SEAM-02 §3.13b `0x0001`-`0x0006`).
fn readable_kinds() -> Vec<PolicyGuardKey> {
    vec![
        PolicyGuardKey::NsPolicy { stripe: 3 },
        PolicyGuardKey::BucketPolicy {
            bucket: bucket_id(0x30),
        },
        PolicyGuardKey::Folder {
            bucket: bucket_id(0x30),
            prefix: FolderPrefix::new(b"reports/").unwrap(),
        },
        PolicyGuardKey::Credential {
            credential: CredentialId::from_bytes([0x18; 16]).unwrap(),
        },
        PolicyGuardKey::PrincipalMirror {
            principal: PrincipalId::from_bytes([0x0F; 16]).unwrap(),
        },
        PolicyGuardKey::TenantMirror,
    ]
}

/// The refused kinds, written by hand: `SystemMirror` (`0x0007`, no v1 emitter) and the administrative
/// `Principal`, `Tenant` and `System` (`0x0008`-`0x000A`).
fn refused_kinds() -> Vec<PolicyGuardKey> {
    vec![
        PolicyGuardKey::SystemMirror,
        PolicyGuardKey::Principal {
            principal: PrincipalId::from_bytes([0x0F; 16]).unwrap(),
        },
        PolicyGuardKey::Tenant {
            tenant: TenantId::from_bytes([0x01; 16]).unwrap(),
        },
        PolicyGuardKey::System,
    ]
}

/// `n` keys: the six readable kinds, then distinct `NsPolicy` stripes.
fn keys(n: usize) -> Vec<PolicyGuardKey> {
    let mut k = readable_kinds();
    let mut stripe = 100u16;
    while k.len() < n {
        k.push(PolicyGuardKey::NsPolicy { stripe });
        stripe += 1;
    }
    k.truncate(n);
    k
}

fn req(guard_keys: Vec<PolicyGuardKey>, bucket: Option<Vec<u8>>) -> ReadPolicyState {
    ReadPolicyState {
        endpoint: EndpointId::from_bytes([0x15; 16]).unwrap(),
        endpoint_generation: EndpointGeneration::new(3).unwrap(),
        credential: CredentialRef {
            id: CredentialId::from_bytes([0x18; 16]).unwrap(),
            generation: CredentialGeneration::new(4).unwrap(),
        },
        guard_keys,
        bucket,
        folder_chain: nv_stx_metadata::lb_adapter::FolderChain::default(),
        version_id: None,
    }
}

#[test]
fn ct_md_65_read_policy_state_preserve_namespace_keys_at_the_limits() {
    assert_eq!(
        keys(32).len(),
        32,
        "harness: the builder makes the count asked for"
    );
    assert!(req(keys(32), Some(vec![b'b'; 63])).check_shape().is_ok());
    assert!(req(readable_kinds(), None).check_shape().is_ok());
    assert!(
        req(Vec::new(), Some(b"photos".to_vec()))
            .check_shape()
            .is_ok()
    );
}

#[test]
fn ct_md_65_read_policy_state_deny_over_the_limits() {
    // paired positive of the same shape one below each limit
    assert!(req(keys(32), Some(vec![b'b'; 63])).check_shape().is_ok());
    assert!(req(keys(33), Some(vec![b'b'; 63])).check_shape().is_err());
    assert!(req(keys(32), Some(vec![b'b'; 64])).check_shape().is_err());
}

#[test]
fn ct_md_65_read_policy_state_deny_administrative_guard_kinds() {
    for refused in refused_kinds() {
        // alone
        let r = req(vec![refused.clone()], None).check_shape();
        assert!(r.is_err(), "{refused:?} accepted alone");
        assert!(!r.unwrap_err().is_evidence_rejection());
        // mixed into an otherwise valid list, which on its own is accepted
        let mut mixed = readable_kinds();
        assert!(req(mixed.clone(), None).check_shape().is_ok());
        mixed.insert(3, refused.clone());
        assert!(
            req(mixed, None).check_shape().is_err(),
            "{refused:?} accepted inside a list"
        );
    }
}

fn present(g: u64) -> GuardRead {
    GuardRead::Present(NonZeroU64::new(g).unwrap())
}

/// A valid SEAM-03 0.25 `NamespaceAuthorityView` at policy generation `pg`, written by hand from the §3.16 field table.
fn view(pg: u64) -> NamespaceAuthorityView {
    NamespaceAuthorityView {
        profile_id: NamespaceProfileId::from_bytes([0x60; 16]).unwrap(),
        profile_version: ProfileVersion::new(2).unwrap(),
        trust_class: TrustClass::TrustedInfrastructure,
        policy_generation: PolicyGeneration::new(pg).unwrap(),
        namespace_epoch: NamespaceEpoch::new(3).unwrap(),
        storage_format_version: NonZeroU16::new(1).unwrap(),
        authz_selection: Selection::None,
        read_audit: ReadAudit::NotRequired,
        storage_provider_profile_generation: ProviderProfileGeneration::new(5).unwrap(),
    }
}

/// The view for an answer whose subject is another rule: its generation is the answer's `NsPolicy` value (every
/// `NsPolicy` key of these answers carries one value), or 1 when none is answered.
fn view_for(guards: &[(PolicyGuardKey, GuardRead)]) -> NamespaceAuthorityView {
    let pg = guards
        .iter()
        .find_map(|(k, r)| match (k, r) {
            (PolicyGuardKey::NsPolicy { .. }, GuardRead::Present(g)) => Some(g.get()),
            _ => None,
        })
        .unwrap_or(1);
    view(pg)
}

fn answer(guards: Vec<(PolicyGuardKey, GuardRead)>) -> PolicyStateAnswer {
    PolicyStateAnswer {
        namespace_authority: view_for(&guards),
        guards,
        bucket: None,
        bucket_policy: None,
        bucket_owner: None,
        namespace_owner: None,
        bucket_versioning: None,
        bucket_has_folders: false,
        folders: Vec::new(),
        caller_mapping: None,
        role_bindings: Vec::new(),
        caller_is_owner: None,
        evaluated_selection: None,
        evaluated_delete_marker: false,
        bucket_requires_whole_sha256: false,
        binding_set_generation: 0,
    }
}

/// A principal ID (SEAM-03 0.18 owners).
fn owner(b: u8) -> PrincipalId {
    PrincipalId::from_bytes([b; 16]).unwrap()
}

/// The D13 policy state of an answered bucket (SEAM-03 0.16).
fn policy(generation: u64, document: Option<&[u8]>) -> BucketPolicyState {
    BucketPolicyState {
        generation: NonZeroU64::new(generation).unwrap(),
        document: document.map(<[u8]>::to_vec),
    }
}

/// A well-formed SEAM-02 §3.13 `BucketContext` built through nv-stx-types' public constructors (explicit `none`
/// for dedup, compression and encryption, as a plain bucket has).
fn bucket_context() -> BucketContext {
    BucketContext {
        bucket: bucket_id(0x30),
        bucket_generation: BucketGeneration::new(2).unwrap(),
        pipeline_generation: PipelineGeneration::new(1).unwrap(),
        deduplication: Selection::None,
        compression: Selection::None,
        encryption: BucketEncryptionSummary {
            id: BucketEncryptionProfileId::from_bytes([0x0E; 16]).unwrap(),
            mode: EncryptionSummary::None,
            security_domain: SecurityDomainId::from_bytes([0x0C; 16]).unwrap(),
        },
    }
}

#[test]
fn ct_md_65_policy_state_answer_bucket_only_when_named() {
    let ctx = bucket_context();
    // oracle: the value is a well-formed SEAM-02 value (its DM-CBE round-trips), not a hand-made stub
    assert_eq!(
        BucketContext::from_cbe_slice(&ctx.to_cbe_vec()).unwrap(),
        ctx
    );
    let guards: Vec<_> = readable_kinds()
        .into_iter()
        .map(|k| (k, present(3)))
        .collect();
    let named = req(readable_kinds(), Some(b"photos".to_vec()));
    let unnamed = req(readable_kinds(), None);
    let with = |bucket: Option<BucketContext>| PolicyStateAnswer {
        guards: guards.clone(),
        bucket_policy: bucket.as_ref().map(|_| policy(3, None)),
        bucket_owner: bucket.as_ref().map(|_| owner(0x51)),
        bucket_versioning: bucket.as_ref().map(|_| Versioning::Unversioned),
        bucket,
        namespace_owner: Some(owner(0x52)),
        namespace_authority: view(3),
        bucket_has_folders: false,
        folders: Vec::new(),
        caller_mapping: None,
        role_bindings: Vec::new(),
        caller_is_owner: None,
        evaluated_selection: None,
        evaluated_delete_marker: false,
        bucket_requires_whole_sha256: false,
        binding_set_generation: 0,
    };
    // PRESERVE: a named bucket answered with its context, or with `None` when the name is not a bucket here
    assert!(with(Some(ctx.clone())).check_against(&named).is_ok());
    assert!(with(None).check_against(&named).is_ok());
    // PRESERVE: no bucket named, none answered
    assert!(with(None).check_against(&unnamed).is_ok());
    // DENY: a bucket context the request did not ask for
    let e = with(Some(ctx)).check_against(&unnamed).unwrap_err();
    assert!(!e.is_evidence_rejection());
}

/// SEAM-03 0.16 (D13; owner ruling C5): the bucket policy content travels exactly with an answered bucket, is bounded,
/// and agrees with a requested `BucketPolicy` guard for that bucket.
#[test]
fn ct_md_65_policy_state_bucket_policy_d13() {
    let ctx = bucket_context();
    let named = req(readable_kinds(), Some(b"photos".to_vec()));
    let guards = |bucket_gen: u64| -> Vec<(PolicyGuardKey, GuardRead)> {
        readable_kinds()
            .into_iter()
            .map(|k| {
                let g = if matches!(k, PolicyGuardKey::BucketPolicy { .. }) {
                    bucket_gen
                } else {
                    3
                };
                (k, present(g))
            })
            .collect()
    };
    let answer = |bucket: Option<BucketContext>, p: Option<BucketPolicyState>, bucket_gen| {
        PolicyStateAnswer {
            guards: guards(bucket_gen),
            bucket_owner: bucket.as_ref().map(|_| owner(0x51)),
            bucket_versioning: bucket.as_ref().map(|_| Versioning::Unversioned),
            bucket,
            bucket_policy: p,
            namespace_owner: None,
            namespace_authority: view(3),
            bucket_has_folders: false,
            folders: Vec::new(),
            caller_mapping: None,
            role_bindings: Vec::new(),
            caller_is_owner: None,
            evaluated_selection: None,
            evaluated_delete_marker: false,
            bucket_requires_whole_sha256: false,
            binding_set_generation: 0,
        }
    };
    let doc: &[u8] = br#"{"version":"nv-stx-bucket-policy/1","statements":[]}"#;
    // PRESERVE: an owned bucket with its policy document, and an owned bucket with no policy record
    assert!(
        answer(Some(ctx.clone()), Some(policy(9, Some(doc))), 9)
            .check_against(&named)
            .is_ok()
    );
    assert!(
        answer(Some(ctx.clone()), Some(policy(9, None)), 9)
            .check_against(&named)
            .is_ok()
    );
    // PRESERVE: the bound is inclusive
    let max = vec![b'a'; BUCKET_POLICY_DOCUMENT_MAX];
    assert!(
        answer(Some(ctx.clone()), Some(policy(9, Some(&max))), 9)
            .check_against(&named)
            .is_ok()
    );
    // PRESERVE: a concealed (foreign or absent) bucket carries no policy state
    assert!(answer(None, None, 9).check_against(&named).is_ok());
    // DENY: the requested BucketPolicy guard disagrees with the content's generation (a stale or torn read)
    let e = answer(Some(ctx.clone()), Some(policy(8, Some(doc))), 9)
        .check_against(&named)
        .unwrap_err();
    assert!(
        format!("{e:?}").contains("differs from the BucketPolicy guard"),
        "{e:?}"
    );
    // DENY: policy state without a bucket (a concealed bucket never gets `document: None`), and a bucket without it
    assert!(
        answer(None, Some(policy(9, None)), 9)
            .check_against(&named)
            .is_err()
    );
    assert!(
        answer(Some(ctx.clone()), None, 9)
            .check_against(&named)
            .is_err()
    );
    // DENY: an empty document is not "no policy", and a document above the bound is refused
    assert!(
        answer(Some(ctx.clone()), Some(policy(9, Some(b""))), 9)
            .check_against(&named)
            .is_err()
    );
    let over = vec![b'a'; BUCKET_POLICY_DOCUMENT_MAX + 1];
    assert!(
        answer(Some(ctx.clone()), Some(policy(9, Some(&over))), 9)
            .check_against(&named)
            .is_err()
    );
    // a BucketPolicy guard of another bucket is not compared with this bucket's content
    let other = req(
        vec![PolicyGuardKey::BucketPolicy {
            bucket: bucket_id(0x31),
        }],
        Some(b"photos".to_vec()),
    );
    let a = PolicyStateAnswer {
        guards: vec![(
            PolicyGuardKey::BucketPolicy {
                bucket: bucket_id(0x31),
            },
            present(4),
        )],
        bucket: Some(ctx),
        bucket_policy: Some(policy(9, None)),
        bucket_owner: Some(owner(0x51)),
        namespace_owner: None,
        namespace_authority: view(1),
        bucket_versioning: Some(Versioning::Unversioned),
        bucket_has_folders: false,
        folders: Vec::new(),
        caller_mapping: None,
        role_bindings: Vec::new(),
        caller_is_owner: None,
        evaluated_selection: None,
        evaluated_delete_marker: false,
        bucket_requires_whole_sha256: false,
        binding_set_generation: 0,
    };
    assert!(a.check_against(&other).is_ok());
    // the document is never rendered
    let p = policy(9, Some(b"SECRET-POLICY"));
    assert!(!format!("{p:?}").contains("SECRET"), "{p:?}");
}

#[test]
fn ct_md_65_policy_guard_values_every_requested_key_exactly_once() {
    let request = req(readable_kinds(), None);
    let all: Vec<_> = readable_kinds()
        .into_iter()
        .map(|k| (k, present(7)))
        .collect();
    // PRESERVE: every requested key, in request order and reversed; an explicit Absent for a key with no record
    assert!(answer(all.clone()).check_against(&request).is_ok());
    let mut reversed = all.clone();
    reversed.reverse();
    assert!(answer(reversed).check_against(&request).is_ok());
    let mut with_absent = all.clone();
    with_absent[2].1 = GuardRead::Absent;
    assert!(answer(with_absent).check_against(&request).is_ok());
    // PRESERVE: a request that names a key twice is answered once for it
    let mut dup_request = readable_kinds();
    dup_request.push(PolicyGuardKey::TenantMirror);
    assert!(
        answer(all.clone())
            .check_against(&req(dup_request, None))
            .is_ok()
    );

    // DENY: a requested key left out (never omitted, owner ruling 2 (a)), and the empty answer
    assert!(answer(all[..5].to_vec()).check_against(&request).is_err());
    assert!(answer(Vec::new()).check_against(&request).is_err());
    // DENY: an unrequested key (another bucket's policy), even with a requested key dropped to keep the count
    let mut foreign = all[..5].to_vec();
    foreign.push((
        PolicyGuardKey::BucketPolicy {
            bucket: bucket_id(0x31),
        },
        present(7),
    ));
    assert!(answer(foreign).check_against(&request).is_err());
    // DENY: a key answered twice, with the same or another value
    let mut twice = all.clone();
    twice.push((all[1].0.clone(), GuardRead::Absent));
    assert!(answer(twice).check_against(&request).is_err());
}

/// SEAM-14 OD-AUZ-28 (b) (SEAM-03 0.8 §3.8, §3.16): only a `Folder` key may be answered `Absent`.
/// - PRESERVE: `Absent` on the folder key is accepted ("no record at that prefix").
/// - DENY: `Absent` on each kind that exists by construction (`NsPolicy`, `BucketPolicy`, `Credential`,
///   `PrincipalMirror`, `TenantMirror`) is refused, so the request fails closed.
#[test]
fn ct_md_65_absent_only_for_folder_keys() {
    let request = req(readable_kinds(), None);
    let all: Vec<_> = readable_kinds()
        .into_iter()
        .map(|k| (k, present(7)))
        .collect();
    let mut checked = 0;
    for i in 0..all.len() {
        let mut a = all.clone();
        a[i].1 = GuardRead::Absent;
        let r = answer(a).check_against(&request);
        if matches!(all[i].0, PolicyGuardKey::Folder { .. }) {
            assert!(r.is_ok(), "folder Absent refused: {r:?}");
        } else {
            let e = r.expect_err("Absent on a kind that exists by construction");
            assert!(!e.is_evidence_rejection());
            checked += 1;
        }
    }
    assert_eq!(checked, 5, "harness: five non-folder kinds checked");
}

#[test]
fn ct_md_65_guard_read_generation_zero_is_refused() {
    // PRESERVE: the first generation and the largest
    assert_eq!(GuardRead::present(1).unwrap(), present(1));
    assert_eq!(GuardRead::present(u64::MAX).unwrap(), present(u64::MAX));
    // DENY: 0 is neither a value nor "absent" (owner ruling 2 (a); SEAM-02 INV-DM-22)
    let e = GuardRead::present(0).unwrap_err();
    assert!(!e.is_evidence_rejection());
    assert_ne!(GuardRead::Absent, present(1));
}

#[test]
fn ct_md_65_read_policy_state_bucket_name_never_reaches_debug() {
    let shown = format!("{:?}", req(keys(2), Some(b"payroll-archive".to_vec())));
    assert!(!shown.contains("payroll"), "bucket name leaked: {shown}");
    assert!(shown.contains("bucket_len: Some(15)"), "{shown}");
}

/// SEAM-03 0.18: `bucket_owner` travels exactly with an answered (owned) bucket, and `namespace_owner` is independent
/// of the bucket (present or absent in any answer).
#[test]
fn ct_md_65_policy_state_owners() {
    let ctx = bucket_context();
    let named = req(readable_kinds(), Some(b"photos".to_vec()));
    let guards: Vec<_> = readable_kinds()
        .into_iter()
        .map(|k| (k, present(3)))
        .collect();
    let a = |bucket: Option<BucketContext>, bo: Option<PrincipalId>, no: Option<PrincipalId>| {
        PolicyStateAnswer {
            guards: guards.clone(),
            bucket_policy: bucket.as_ref().map(|_| policy(3, None)),
            bucket_versioning: bucket.as_ref().map(|_| Versioning::Unversioned),
            bucket,
            bucket_owner: bo,
            namespace_owner: no,
            namespace_authority: view(3),
            bucket_has_folders: false,
            folders: Vec::new(),
            caller_mapping: None,
            role_bindings: Vec::new(),
            caller_is_owner: None,
            evaluated_selection: None,
            evaluated_delete_marker: false,
            bucket_requires_whole_sha256: false,
            binding_set_generation: 0,
        }
    };
    // PRESERVE: an owned bucket with its owner, with and without a namespace owner
    let ok = a(Some(ctx.clone()), Some(owner(0x51)), Some(owner(0x52)));
    assert!(ok.check_against(&named).is_ok());
    let ok = a(Some(ctx.clone()), Some(owner(0x51)), None);
    assert!(ok.check_against(&named).is_ok());
    // PRESERVE: a concealed bucket with only the namespace owner, and with neither
    assert!(
        a(None, None, Some(owner(0x52)))
            .check_against(&named)
            .is_ok()
    );
    assert!(a(None, None, None).check_against(&named).is_ok());
    // DENY: a concealed bucket never carries an owner (it would confirm the name exists), and an answered bucket
    // always does
    let e = a(None, Some(owner(0x51)), None)
        .check_against(&named)
        .unwrap_err();
    assert!(format!("{e:?}").contains("bucket_owner"), "{e:?}");
    let e = a(Some(ctx), None, Some(owner(0x52)))
        .check_against(&named)
        .unwrap_err();
    assert!(format!("{e:?}").contains("bucket_owner"), "{e:?}");
}

/// S4.6 slice 2 (field 7, nv-stx5's approval): the versioning state travels exactly with an answered bucket and is a
/// state a record may hold. PRESERVE: each of Unversioned, Enabled and Suspended with the bucket, none without. DENY:
/// one without the bucket (it would confirm a concealed name), the bucket without one, and Unspecified.
#[test]
fn ct_md_65_policy_state_bucket_versioning() {
    let ctx = bucket_context();
    let named = req(readable_kinds(), Some(b"photos".to_vec()));
    let guards: Vec<_> = readable_kinds()
        .into_iter()
        .map(|k| (k, present(3)))
        .collect();
    let a = |bucket: Option<BucketContext>, v: Option<Versioning>| PolicyStateAnswer {
        guards: guards.clone(),
        bucket_policy: bucket.as_ref().map(|_| policy(3, None)),
        bucket_owner: bucket.as_ref().map(|_| owner(0x51)),
        bucket,
        namespace_owner: None,
        namespace_authority: view(3),
        bucket_versioning: v,
        bucket_has_folders: false,
        folders: Vec::new(),
        caller_mapping: None,
        role_bindings: Vec::new(),
        caller_is_owner: None,
        evaluated_selection: None,
        evaluated_delete_marker: false,
        bucket_requires_whole_sha256: false,
        binding_set_generation: 0,
    };
    for v in [
        Versioning::Unversioned,
        Versioning::Enabled,
        Versioning::Suspended,
    ] {
        assert!(
            a(Some(ctx.clone()), Some(v)).check_against(&named).is_ok(),
            "{v:?}"
        );
    }
    assert!(a(None, None).check_against(&named).is_ok());
    for (bucket, v) in [
        (None, Some(Versioning::Enabled)),
        (Some(ctx.clone()), None),
        (Some(ctx), Some(Versioning::Unspecified)),
    ] {
        let e = a(bucket, v).check_against(&named).unwrap_err();
        assert!(format!("{e:?}").contains("bucket_versioning"), "{e:?}");
    }
}

/// SEAM-03 0.25 (OD-MD-36; owner ruling of lane nv-stx, 4 November 2026): the view's `policy_generation` equals every
/// answered `NsPolicy` stripe, whichever stripe the request named; a mismatch fails closed (never "the newer wins"),
/// and a request naming no `NsPolicy` accepts any valid generation.
#[test]
fn ct_md_65_view_generation_agrees_with_every_answered_ns_policy_stripe() {
    let one = |stripe: u16, g: u64, pg: u64| {
        let r = req(vec![PolicyGuardKey::NsPolicy { stripe }], None);
        let a = PolicyStateAnswer {
            guards: vec![(PolicyGuardKey::NsPolicy { stripe }, present(g))],
            namespace_authority: view(pg),
            ..answer(Vec::new())
        };
        a.check_against(&r)
    };
    for stripe in [0, 5] {
        // PRESERVE: the matching generation
        assert!(one(stripe, 9, 9).is_ok(), "stripe {stripe}");
        // DENY: older and newer views both refuse, for the agreement's reason
        for pg in [8, 10] {
            let e = one(stripe, 9, pg).unwrap_err();
            assert!(
                e.why.contains("differs from the view's policy_generation"),
                "stripe {stripe} view {pg}: {e:?}"
            );
            assert!(!e.is_evidence_rejection());
        }
    }
    // DENY: two stripes, one of which disagrees (the agreement is per answered stripe, not stripe 0 alone)
    let r = req(
        vec![
            PolicyGuardKey::NsPolicy { stripe: 0 },
            PolicyGuardKey::NsPolicy { stripe: 7 },
        ],
        None,
    );
    let two = |g7: u64| PolicyStateAnswer {
        guards: vec![
            (PolicyGuardKey::NsPolicy { stripe: 0 }, present(9)),
            (PolicyGuardKey::NsPolicy { stripe: 7 }, present(g7)),
        ],
        namespace_authority: view(9),
        ..answer(Vec::new())
    };
    assert!(two(9).check_against(&r).is_ok());
    assert!(two(10).check_against(&r).is_err());
    // PRESERVE: no NsPolicy key named, so any valid view generation is accepted
    let r = req(vec![PolicyGuardKey::TenantMirror], None);
    for pg in [1, 4, u64::MAX] {
        let a = PolicyStateAnswer {
            guards: vec![(PolicyGuardKey::TenantMirror, present(4))],
            namespace_authority: view(pg),
            ..answer(Vec::new())
        };
        assert!(a.check_against(&r).is_ok(), "view {pg}");
    }
}

/// SEAM-03 0.25: the trust class is the one view rule the types cannot hold. A baseline broker answers only
/// `TrustedInfrastructure`; `ConfidentialNamespace` is refused by `check_shape` and so by every answer check
/// (MVP §4 L333; SEAM-02 INV-DM-11).
#[test]
fn ct_md_65_view_refuses_confidential_namespace() {
    let r = req(vec![PolicyGuardKey::NsPolicy { stripe: 3 }], None);
    let a = answer(vec![(PolicyGuardKey::NsPolicy { stripe: 3 }, present(4))]);
    // PRESERVE
    assert!(a.namespace_authority.check_shape().is_ok());
    assert!(a.check_against(&r).is_ok());
    // DENY
    let mut c = a.clone();
    c.namespace_authority.trust_class = TrustClass::ConfidentialNamespace;
    assert!(c.namespace_authority.check_shape().is_err());
    let e = c.check_against(&r).unwrap_err();
    assert!(e.why.contains("trust_class"), "{e:?}");
}

/// SEAM-03 0.25: each view field's invalid wire value is refused at decode, each with a valid control. The bytes are a
/// valid encoded answer whose prost mirror has one field changed, so each case breaks exactly one rule.
#[test]
fn ct_md_65_view_each_field_refused_on_the_wire() {
    let r = req(vec![PolicyGuardKey::NsPolicy { stripe: 3 }], None);
    let good = answer(vec![(PolicyGuardKey::NsPolicy { stripe: 3 }, present(4))]);
    let bytes = encode_policy_state_answer(&good, &r).unwrap();
    let base = pb::PolicyStateAnswer::decode(bytes.as_slice()).unwrap();
    let with = |f: &dyn Fn(&mut pb::NamespaceAuthorityView)| {
        let mut m = base.clone();
        f(m.namespace_authority.as_mut().unwrap());
        decode_policy_state_answer(&m.encode_to_vec(), &r)
    };
    // PRESERVE: the untouched answer, the selected-provider form and both audit values decode
    assert_eq!(decode_policy_state_answer(&bytes, &r).unwrap(), good);
    let provider = Selection::Selected(ProviderRef {
        package: PackageId::from_bytes([0x61; 16]).unwrap(),
        release: ReleaseId::from_bytes([0x62; 16]).unwrap(),
        release_digest: ArtifactDigest::from_cbe([0x63; 32]),
    });
    let sel = provider.to_cbe_vec();
    assert_eq!(sel.len(), 66, "harness: a selected provider is 66 bytes");
    assert!(with(&|v| v.authz_selection = sel.clone()).is_ok());
    assert!(with(&|v| v.read_audit = 2).is_ok());
    assert!(with(&|v| v.storage_format_version = 65_535).is_ok());
    assert!(with(&|v| v.storage_provider_profile_generation = 1).is_ok());
    // DENY: one field at a time
    type Mutate<'a> = &'a dyn Fn(&mut pb::NamespaceAuthorityView);
    let refused: [(&str, Mutate<'_>); 16] = [
        ("profile_id zero", &|v| v.profile_id = vec![0; 16]),
        ("profile_id 15 bytes", &|v| v.profile_id = vec![0x60; 15]),
        ("profile_version 0", &|v| v.profile_version = 0),
        ("trust_class 0", &|v| v.trust_class = 0),
        ("trust_class 2", &|v| v.trust_class = 2),
        ("trust_class 3", &|v| v.trust_class = 3),
        ("policy_generation 0", &|v| v.policy_generation = 0),
        ("namespace_epoch 0", &|v| v.namespace_epoch = 0),
        ("storage_format_version 0", &|v| {
            v.storage_format_version = 0
        }),
        ("storage_format_version 65536", &|v| {
            v.storage_format_version = 65_536
        }),
        ("authz_selection 3 bytes", &|v| {
            v.authz_selection = vec![0x00, 0x01, 0x00]
        }),
        ("authz_selection code 3", &|v| {
            v.authz_selection = vec![0x00, 0x03]
        }),
        ("read_audit 0", &|v| v.read_audit = 0),
        ("read_audit 3", &|v| v.read_audit = 3),
        ("storage_provider_profile_generation 0", &|v| {
            v.storage_provider_profile_generation = 0
        }),
        ("authz_selection empty", &|v| v.authz_selection = Vec::new()),
    ];
    for (what, f) in refused {
        assert!(with(f).is_err(), "{what} accepted");
    }
    // DENY: an answer without the view at all (it is required)
    let mut none = base.clone();
    none.namespace_authority = None;
    let e = decode_policy_state_answer(&none.encode_to_vec(), &r).unwrap_err();
    assert!(e.why.contains("namespace_authority absent"), "{e:?}");
    // ReadAudit has no "unspecified" value: only 1 and 2 are codes
    assert_eq!(ReadAudit::from_code(1).unwrap(), ReadAudit::NotRequired);
    assert_eq!(ReadAudit::from_code(2).unwrap(), ReadAudit::Required);
    for c in [0, 3, -1, i32::MAX] {
        assert!(ReadAudit::from_code(c).is_err(), "{c}");
    }
}
