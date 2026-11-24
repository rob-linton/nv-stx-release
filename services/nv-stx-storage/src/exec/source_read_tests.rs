//! S3.9 product (SEAM-16 INV-EXT-15, INV-EXT-28; SEAM-02 INV-DM-18): the context a job's source read runs under
//! (`serve::source_read::job_source_context`, which the product start's reader and the bed's both call), resolved per
//! event from the event's own binding exactly as the derived sink resolves it, over CP-019's real read code on real
//! encoded records in `bed_view`'s store. The host extension is a product start's: none of its own (uid 0, no binding).
//! The read under that context, pinned to the event's generation in the context's own bucket, is
//! `drive_tests::ec_tests::s3_9_source_read`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use nv_stx_kernel::authority::LocalService;
use nv_stx_kms_client::KeyProviderHandle;
use nv_stx_metadata::records::policy_state::BucketState;
use nv_stx_types::context::{
    AdmissionRef, BucketEncryptionSummary, EncryptionSummary, RequestContext,
};
use nv_stx_types::generation::AdmissionGeneration;
use nv_stx_types::principal::PrincipalKind;
use nv_stx_types::profile::Selection;
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};

use super::bed_view::{block, job_fixture, store};
use super::{A, B, BUCKET, ns, tid};
use crate::exec::audit_sealer::run_tests::ctx_for;
use crate::exec::bed_authority::ExecReads;
use crate::exec::binding_gate::Bound;
use crate::exec::committed_feed::{CommittedEvent, SourceReadError};
use crate::exec::derived::{ExtensionRef, job_principal};
use crate::exec::serve::source_read::job_source_context;

/// A product start's host extension (`serve.rs`): none of its own.
const PRODUCT_HOST: ExtensionRef = ExtensionRef {
    release_digest: [0u8; 32],
    provider_uid: 0,
    binding: [0u8; 16],
};
/// The release the test bindings pin.
const RELEASE: [u8; 32] = [0xC8; 32];

fn service() -> LocalService {
    let issuer = ServiceInstanceRef {
        node: tid(0x1E),
        role: ServiceRole::Storage,
    };
    LocalService {
        issuer,
        admission: AdmissionRef {
            admission: tid(0x1F),
            generation: AdmissionGeneration::new(2).unwrap(),
            service: issuer,
        },
    }
}

/// The binding `n` of [`RELEASE`], read under namespace A.
fn bound(n: u8) -> Bound {
    Bound {
        binding: [n; 16],
        generation: 1,
        release: RELEASE,
        settings: None,
        output: None,
        set_generation: 1,
        namespace: Some(*ns(A).namespace.as_bytes()),
        tenant: None,
        bucket: None,
    }
}

/// A committed event of `bucket` from namespace A's outbox, under `binding`.
fn event(binding: Option<Bound>, bucket: u8) -> CommittedEvent {
    CommittedEvent {
        operation_id: u128::from_be_bytes([0x21; 16]),
        bucket: b"b1".to_vec(),
        key: b"k1".to_vec(),
        size: 3,
        content_type: Vec::new(),
        user_metadata: Vec::new(),
        generation: [0x31; 16],
        bucket_id: tid(bucket),
        binding: binding.map(Arc::new),
        namespace: *ns(A).namespace.as_bytes(),
        invoker: None,
        version_seq: 1,
        version_kind: 2,
    }
}

/// The page's kernel-minted source context in `scope` (epoch 1, a raw bucket).
fn source(scope: NamespaceScope) -> Arc<RequestContext> {
    ctx_for(
        scope,
        BucketEncryptionSummary {
            id: tid(0x0E),
            mode: EncryptionSummary::None,
            security_domain: tid(0x0F),
        },
    )
}

/// ALLOW: a job under binding `0x0B` reads as that binding's job principal (its release, uid 0, the binding), in the
/// source's namespace, under a context of the event's own bucket; another binding of the same release reads as another
/// principal. DENY, each refused before any read: a job under no binding (the product host names no extension: never
/// read as anyone, and never as the zero extension), a job under an all-zero binding ID, the event's bucket read from a
/// source context of namespace B (another namespace's), and a bucket that is not namespace A's.
#[test]
fn s39_a_product_jobs_source_read_runs_as_its_own_binding_in_its_own_namespace_only() {
    let fx = job_fixture(Selection::None);
    let reads = ExecReads::new(store(BucketState::Active), &fx);
    let read_ctx = |src: &RequestContext, ev: &CommittedEvent| {
        block(job_source_context(
            &reads,
            &service(),
            &PRODUCT_HOST,
            &KeyProviderHandle::Absent,
            src,
            ev,
        ))
    };
    let in_a = source(ns(A));
    // ALLOW
    let c = read_ctx(&in_a, &event(Some(bound(0x0B)), BUCKET)).expect("a bound job's context");
    let as_binding = ExtensionRef {
        release_digest: RELEASE,
        provider_uid: 0,
        binding: [0x0B; 16],
    };
    assert_eq!(c.principal().kind, PrincipalKind::ExtensionJob);
    assert_eq!(
        c.principal().principal,
        job_principal(&ns(A), &as_binding).unwrap()
    );
    assert_ne!(c.principal().principal, in_a.principal().principal);
    assert_eq!(*c.scope(), ns(A));
    assert_eq!(c.bucket().map(|b| b.bucket), Some(tid(BUCKET)));
    let other = read_ctx(&in_a, &event(Some(bound(0x0C)), BUCKET)).expect("another binding");
    assert_ne!(
        other.principal().principal,
        c.principal().principal,
        "each binding reads as its own principal"
    );
    // DENY: no binding on a product start
    assert_eq!(
        read_ctx(&in_a, &event(None, BUCKET)).unwrap_err(),
        SourceReadError::Refused,
        "an unbound job is never read as anyone"
    );
    // DENY: an all-zero binding ID
    let zero = Bound {
        binding: [0u8; 16],
        ..bound(0x0B)
    };
    assert_eq!(
        read_ctx(&in_a, &event(Some(zero), BUCKET)).unwrap_err(),
        SourceReadError::Refused
    );
    // DENY: namespace A's bucket from a source context of namespace B
    assert_eq!(
        read_ctx(&source(ns(B)), &event(Some(bound(0x0B)), BUCKET)).unwrap_err(),
        SourceReadError::Refused,
        "another namespace's bucket"
    );
    // DENY: a bucket that is not namespace A's
    assert_eq!(
        read_ctx(&in_a, &event(Some(bound(0x0B)), 0x6B)).unwrap_err(),
        SourceReadError::Refused,
        "a bucket that is not the namespace's own"
    );
}
