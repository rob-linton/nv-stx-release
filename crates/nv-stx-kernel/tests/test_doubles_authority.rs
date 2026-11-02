//! `nv-stx-kernel/test-doubles` (SEAM-01 §3.5 `[mint.dev-only]`, 0.39; D36 S2b-2 B1): the test authority is reachable
//! from outside the kernel, as the walking skeleton's tests in nv-stx-storage and nv-stx-object-io will reach it, and
//! every check of `mint_request_context` still applies to what it builds. Runs only with the feature on
//! (`cargo test -p nv-stx-kernel --all-features`, and the all-features CI step).
#![cfg(feature = "test-doubles")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{Duration, Instant};

use nv_stx_errors::Deadline;
use nv_stx_kernel::authority::{
    AuthenticatedNamespaceAuthority, LocalService, RequestParts, mint_request_context,
};
use nv_stx_types::DomainError;
use nv_stx_types::context::{
    AccessClass, AdmissionRef, EndpointBinding, OperationCode, StorageFormatVersion,
};
use nv_stx_types::generation::{
    AdmissionGeneration, CredentialGeneration, EndpointGeneration, NamespaceEpoch,
    PolicyGeneration, ProfileVersion,
};
use nv_stx_types::id::{
    AdmissionId, ClusterId, CredentialId, EndpointId, NamespaceId, NamespaceProfileId, NodeId,
    PrincipalId, RequestId, TenantId,
};
use nv_stx_types::principal::{
    AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
};
use nv_stx_types::profile::{NamespaceProfileRef, TrustClass};
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};

fn ns(n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([1; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
    }
}

fn authority(n: u8, authority: AuthorityScope) -> AuthenticatedNamespaceAuthority {
    AuthenticatedNamespaceAuthority::for_test(
        ns(n),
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
            authority,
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

fn cluster() -> AuthorityScope {
    AuthorityScope::Cluster(ClusterId::from_bytes([18; 16]).unwrap())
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

fn parts(target: u8) -> RequestParts {
    RequestParts {
        request_id: RequestId::from_bytes([11; 16]).unwrap(),
        target_scope: ns(target),
        operation: OperationCode(1),
        access: AccessClass::Read,
        bucket: None,
        object: None,
        authorized_range: None,
        writer: None,
        placement: None,
        deadline: Deadline::after(Instant::now(), Duration::from_secs(5)),
    }
}

/// PRESERVE: a test authority built outside the kernel mints a context carrying its namespace, principal and profile.
#[test]
fn a_test_authority_from_outside_the_kernel_mints_its_own_namespace() {
    let a = authority(2, cluster());
    let c = mint_request_context(&a, &local(), parts(2)).unwrap();
    assert_eq!(c.scope(), a.scope());
    assert_eq!(c.scope(), &ns(2));
    assert_eq!(
        c.principal().principal,
        PrincipalId::from_bytes([6; 16]).unwrap()
    );
    assert_eq!(c.profile().trust_class, TrustClass::TrustedInfrastructure);
    assert_eq!(c.issuer(), local().issuer);
}

/// DENY: the test authority confers nothing beyond its namespace. A request naming another namespace, and a
/// node-authority principal acting at namespace scope (SEAM-14 INV-AUZ-13), are refused with the concealed error.
#[test]
fn a_test_authority_is_still_bound_by_every_mint_check() {
    let e = mint_request_context(&authority(2, cluster()), &local(), parts(3)).unwrap_err();
    assert_eq!(e, DomainError::ScopeMismatch);
    let node = AuthorityScope::Node(NodeId::from_bytes([8; 16]).unwrap());
    let e = mint_request_context(&authority(2, node), &local(), parts(2)).unwrap_err();
    assert_eq!(e, DomainError::ScopeMismatch);
}
