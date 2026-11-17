//! X5-a admission through a real kernel-minted `RequestContext` (D36-X5 plan §4), obtained from the sealed
//! `nv-stx-kernel/test-doubles` authority (SEAM-01 `[mint.dev-only]`, #463). Both halves: a PUT and a GET naming the
//! context's bucket are admitted, and the same requests naming another bucket, or under a context without a bucket,
//! get the one concealed answer an absent object gets (SEAM-20 INV-ERR-06).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{Duration, Instant};

use nv_stx_errors::{Deadline, err};
use nv_stx_kernel::authority::{
    AuthenticatedNamespaceAuthority, LocalService, OwnedBucket, RequestParts, mint_request_context,
};
use nv_stx_object_io::pipeline::engine::{
    EngineLimits, GetRequest, PutCondition, PutMetadata, PutRequest, VersionSelector, admit_get,
    admit_put,
};
use nv_stx_types::context::{
    AccessClass, AdmissionRef, BucketContext, BucketEncryptionSummary, EncryptionSummary,
    EndpointBinding, OperationCode, RequestContext, StorageFormatVersion,
};
use nv_stx_types::generation::{
    AdmissionGeneration, BucketGeneration, CredentialGeneration, EndpointGeneration,
    NamespaceEpoch, PipelineGeneration, PolicyGeneration, ProfileVersion,
};
use nv_stx_types::id::{
    AdmissionId, BucketEncryptionProfileId, BucketId, ClusterId, CredentialId, EndpointId,
    InternalGenerationId, NamespaceId, NamespaceProfileId, NodeId, PrincipalId, RequestId,
    SecurityDomainId, TenantId,
};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::principal::{
    AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
};
use nv_stx_types::profile::{NamespaceProfileRef, Selection, TrustClass};
use nv_stx_types::scope::{BucketScope, NamespaceScope};
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};

fn ns() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([1; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([2; 16]).unwrap(),
    }
}

fn bucket_id(b: u8) -> BucketId {
    BucketId::from_bytes([b; 16]).unwrap()
}

fn authority() -> AuthenticatedNamespaceAuthority {
    AuthenticatedNamespaceAuthority::for_test(
        ns(),
        Some(EndpointBinding {
            endpoint: EndpointId::from_bytes([5; 16]).unwrap(),
            generation: EndpointGeneration::new(1).unwrap(),
        }),
        PrincipalContext {
            principal: PrincipalId::from_bytes([6; 16]).unwrap(),
            kind: PrincipalKind::LocalUser,
            home: PrincipalHome::Tenant(TenantId::from_bytes([1; 16]).unwrap()),
            credential: CredentialRef {
                id: CredentialId::from_bytes([7; 16]).unwrap(),
                generation: CredentialGeneration::new(1).unwrap(),
            },
            authority: AuthorityScope::Cluster(ClusterId::from_bytes([18; 16]).unwrap()),
        },
        NamespaceProfileRef {
            profile_id: NamespaceProfileId::from_bytes([9; 16]).unwrap(),
            profile_version: ProfileVersion::new(3).unwrap(),
            trust_class: TrustClass::TrustedInfrastructure,
        },
        PolicyGeneration::new(4).unwrap(),
        StorageFormatVersion(1),
        NamespaceEpoch::new(1).unwrap(),
    )
}

fn local() -> LocalService {
    let issuer = ServiceInstanceRef {
        node: NodeId::from_bytes([8; 16]).unwrap(),
        role: ServiceRole::Storage,
    };
    LocalService {
        issuer,
        admission: AdmissionRef {
            admission: AdmissionId::from_bytes([10; 16]).unwrap(),
            generation: AdmissionGeneration::new(1).unwrap(),
            service: issuer,
        },
    }
}

fn owned(b: u8) -> OwnedBucket {
    OwnedBucket {
        scope: BucketScope {
            ns: ns(),
            bucket: bucket_id(b),
        },
        context: BucketContext {
            bucket: bucket_id(b),
            bucket_generation: BucketGeneration::new(1).unwrap(),
            pipeline_generation: PipelineGeneration::new(1).unwrap(),
            deduplication: Selection::None,
            compression: Selection::None,
            encryption: BucketEncryptionSummary {
                id: BucketEncryptionProfileId::from_bytes([14; 16]).unwrap(),
                mode: EncryptionSummary::None,
                security_domain: SecurityDomainId::from_bytes([15; 16]).unwrap(),
            },
        },
    }
}

fn context(bucket: Option<u8>) -> std::sync::Arc<RequestContext> {
    mint_request_context(
        &authority(),
        &local(),
        RequestParts {
            request_id: RequestId::from_bytes([11; 16]).unwrap(),
            target_scope: ns(),
            operation: OperationCode(1),
            access: AccessClass::Write,
            bucket: bucket.map(owned),
            object: None,
            authorized_range: None,
            writer: None,
            placement: None,
            deadline: Deadline::after(Instant::now(), Duration::from_secs(5)),
        },
    )
    .unwrap()
}

fn put(b: u8) -> PutRequest {
    PutRequest {
        bucket: bucket_id(b),
        key: ObjectKey::from_wire_bytes(b"a/b").unwrap(),
        len: 10 << 20,
        conditional: PutCondition::None,
        generation: InternalGenerationId::from_bytes([0x11; 16]).unwrap(),
        metadata: PutMetadata::default(),
        expected_head: None,
    }
}

fn get(b: u8) -> GetRequest {
    GetRequest {
        bucket: bucket_id(b),
        key: ObjectKey::from_wire_bytes(b"a/b").unwrap(),
        version: VersionSelector::Current,
        range: None.into(),
    }
}

/// PRESERVE: the kernel-minted context's own bucket is admitted; a 10 MiB PUT plans three 4 MiB-bounded records.
#[test]
fn preserve_the_minted_contexts_bucket_is_admitted() {
    let ctx = context(Some(3));
    let plan = admit_put(&ctx, &put(3), &EngineLimits::DEFAULT).unwrap();
    assert_eq!(plan.count, 3);
    assert_eq!(plan.last_len, 2 << 20);
    admit_get(&ctx, &get(3)).unwrap();
}

/// DENY: another bucket, or a context minted without a bucket, is refused with the concealed not-found answer.
#[test]
fn deny_a_request_outside_the_minted_contexts_bucket() {
    let ctx = context(Some(3));
    let no_bucket = context(None);
    for c in [
        admit_put(&ctx, &put(4), &EngineLimits::DEFAULT)
            .unwrap_err()
            .code(),
        admit_get(&ctx, &get(4)).unwrap_err().code(),
        admit_put(&no_bucket, &put(3), &EngineLimits::DEFAULT)
            .unwrap_err()
            .code(),
        admit_get(&no_bucket, &get(3)).unwrap_err().code(),
    ] {
        assert_eq!(c, err::ERR_CONCEALED_NOT_FOUND);
    }
}

// ---- X5-b1: the store scope is bound to the context before any I/O

use nv_stx_encoded_store::store::{StoreOps, StoreScope};
use nv_stx_errors::pf;
use nv_stx_object_io::pipeline::engine::bind_store_scope;
use nv_stx_types::id::{AllocationId, ScopedCapabilityId};

fn store_scope(tenant: u8, namespace: u8, ops: StoreOps, epoch: Option<u64>) -> StoreScope {
    StoreScope {
        capability: ScopedCapabilityId::from_bytes([20; 16]).unwrap(),
        tenant: TenantId::from_bytes([tenant; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([namespace; 16]).unwrap(),
        allocation: AllocationId::from_bytes([21; 16]).unwrap(),
        allocation_generation: 1,
        ops,
        writer_epoch: epoch,
    }
}

/// PRESERVE: a scope of the context's own tenant and namespace, granting WRITE with an epoch, is bound; READ needs no
/// epoch.
#[test]
fn preserve_the_contexts_own_store_scope_is_bound() {
    let ctx = context(Some(3));
    let rw = StoreOps::WRITE.union(StoreOps::READ);
    bind_store_scope(&ctx, &store_scope(1, 2, rw, Some(1)), StoreOps::WRITE).unwrap();
    bind_store_scope(
        &ctx,
        &store_scope(1, 2, StoreOps::READ, None),
        StoreOps::READ,
    )
    .unwrap();
}

/// DENY: another tenant, another namespace, a missing op, a reserved op bit, and WRITE without an epoch are each
/// refused before any I/O.
#[test]
fn deny_a_store_scope_not_bound_to_the_context() {
    let ctx = context(Some(3));
    let w = StoreOps::WRITE;
    let code =
        |s: StoreScope, needed: StoreOps| bind_store_scope(&ctx, &s, needed).unwrap_err().code();
    assert_eq!(code(store_scope(9, 2, w, Some(1)), w), err::ERR_INTERNAL);
    assert_eq!(code(store_scope(1, 9, w, Some(1)), w), err::ERR_INTERNAL);
    assert_eq!(
        code(store_scope(1, 2, StoreOps::READ, Some(1)), w),
        pf::PF_OWNERSHIP_MISMATCH
    );
    assert_eq!(
        // bit 16 is reserved (bit 4 is RECLAIM since SEAM-04 0.14, bit 8 RELOCATE since S4.3)
        code(store_scope(1, 2, StoreOps::from_bits(0b1_0001), Some(1)), w),
        pf::PF_OWNERSHIP_MISMATCH
    );
    assert_eq!(code(store_scope(1, 2, w, None), w), err::ERR_INTERNAL);
}
