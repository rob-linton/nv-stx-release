//! K-AUTH (D36 P5-3d-3a): `S3AuthorityInput::bind`, `CheckedPolicyFacts::check` and `from_s3`, both halves. This is the
//! unit half of SEAM-14 INV-AUZ-18's binding. CT-AUZ-16 is a real-card test and is not claimed here. The fixture is
//! shared with the acceptance tests (`accept_tests.rs`).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use nv_stx_types::generation::ProfileVersion;
use nv_stx_types::id::NamespaceProfileId;

pub(super) const TENANT: u8 = 1;
pub(super) const NS: u8 = 2;
pub(super) const ENDPOINT: u8 = 5;
pub(super) const PRINCIPAL: u8 = 6;
pub(super) const CREDENTIAL: u8 = 7;
pub(super) const CLUSTER: u8 = 18;
pub(super) const CREDENTIAL_GEN: u64 = 3;
pub(super) const POLICY_GEN: u64 = 4;

pub(super) fn scope(n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([TENANT; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
    }
}

pub(super) fn principal_id(b: u8) -> PrincipalId {
    PrincipalId::from_bytes([b; 16]).unwrap()
}

pub(super) fn credential_id(b: u8) -> CredentialId {
    CredentialId::from_bytes([b; 16]).unwrap()
}

fn binding(endpoint_generation: u64) -> EndpointBinding {
    EndpointBinding {
        endpoint: EndpointId::from_bytes([ENDPOINT; 16]).unwrap(),
        generation: EndpointGeneration::new(endpoint_generation).unwrap(),
    }
}

/// Namespace `n`'s endpoint, at generation 1.
pub(super) fn endpoint(n: u8) -> EndpointFacts {
    EndpointFacts {
        binding: binding(1),
        scope: scope(n),
        cluster: ClusterId::from_bytes([CLUSTER; 16]).unwrap(),
    }
}

/// What SigV4 verification established on namespace NS's endpoint.
pub(super) fn evidence() -> S3EvidenceFacts {
    S3EvidenceFacts {
        tenant: TenantId::from_bytes([TENANT; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([NS; 16]).unwrap(),
        endpoint: EndpointId::from_bytes([ENDPOINT; 16]).unwrap(),
        endpoint_generation: EndpointGeneration::new(1).unwrap(),
        credential: credential_id(CREDENTIAL),
        credential_generation: CredentialGeneration::new(CREDENTIAL_GEN).unwrap(),
        principal: principal_id(PRINCIPAL),
    }
}

/// The credential answer the evidence was verified with.
pub(super) fn credential() -> CredentialFacts {
    CredentialFacts {
        credential: credential_id(CREDENTIAL),
        generation: CredentialGeneration::new(CREDENTIAL_GEN).unwrap(),
        principal: principal_id(PRINCIPAL),
        namespace: NamespaceId::from_bytes([NS; 16]).unwrap(),
        principal_kind: PrincipalKind::LocalUser,
        principal_home: PrincipalHome::Tenant(TenantId::from_bytes([TENANT; 16]).unwrap()),
    }
}

/// Namespace `n`'s authority view, read through its endpoint at generation 1.
fn view(n: u8) -> PolicyViewParts {
    PolicyViewParts {
        scope: scope(n),
        endpoint: binding(1),
        profile: NamespaceProfileRef {
            profile_id: NamespaceProfileId::from_bytes([9; 16]).unwrap(),
            profile_version: ProfileVersion::new(3).unwrap(),
            trust_class: TrustClass::TrustedInfrastructure,
        },
        policy_generation: PolicyGeneration::new(POLICY_GEN).unwrap(),
        storage_format: StorageFormatVersion(1),
        namespace_epoch: NamespaceEpoch::new(2).unwrap(),
    }
}

fn checked(n: u8) -> CheckedPolicyFacts {
    CheckedPolicyFacts::check(view(n), &endpoint(n)).unwrap()
}

fn bind_with(
    evidence: S3EvidenceFacts,
    credential: CredentialFacts,
    policy: CheckedPolicyFacts,
) -> Result<S3AuthorityInput, AuthorityRefusal> {
    S3AuthorityInput::bind(evidence, credential, policy, endpoint(NS))
}

/// The authority of the fixture's request, through the product path.
pub(super) fn authority() -> AuthenticatedNamespaceAuthority {
    AuthenticatedNamespaceAuthority::from_s3(
        &bind_with(evidence(), credential(), checked(NS)).unwrap(),
    )
}

/// PRESERVE: the bound authority's namespace, principal and credential are the evidence's, it acts under the
/// endpoint's cluster, and a request context minted from it carries them.
#[test]
fn preserve_principal_and_namespace_are_the_evidences() {
    let input = bind_with(evidence(), credential(), checked(NS)).unwrap();
    assert_eq!(*input.scope(), scope(NS));
    assert_eq!(input.principal().principal, evidence().principal);
    let a = AuthenticatedNamespaceAuthority::from_s3(&input);
    let ev = evidence();
    assert_eq!(a.scope().tenant, ev.tenant);
    assert_eq!(a.scope().namespace, ev.namespace);
    assert_eq!(a.principal().principal, ev.principal);
    assert_eq!(
        a.principal().credential,
        CredentialRef {
            id: ev.credential,
            generation: ev.credential_generation
        }
    );
    assert_eq!(
        a.credential(),
        Some((ev.credential, ev.credential_generation))
    );
    assert_eq!(
        a.principal().authority,
        AuthorityScope::Cluster(ClusterId::from_bytes([CLUSTER; 16]).unwrap())
    );
    assert_eq!(
        a.policy_generation(),
        PolicyGeneration::new(POLICY_GEN).unwrap()
    );
    // the context minted from it carries the evidence's namespace, principal and endpoint
    let issuer = nv_stx_types::topology::ServiceInstanceRef {
        node: nv_stx_types::id::NodeId::from_bytes([8; 16]).unwrap(),
        role: nv_stx_types::topology::ServiceRole::Lb,
    };
    let local = LocalService {
        issuer,
        admission: AdmissionRef {
            admission: nv_stx_types::id::AdmissionId::from_bytes([10; 16]).unwrap(),
            generation: nv_stx_types::generation::AdmissionGeneration::new(1).unwrap(),
            service: issuer,
        },
    };
    let parts = RequestParts {
        request_id: RequestId::from_bytes([11; 16]).unwrap(),
        target_scope: scope(NS),
        operation: OperationCode(1),
        access: AccessClass::Read,
        bucket: None,
        object: None,
        authorized_range: None,
        writer: None,
        placement: None,
        deadline: Deadline::after(std::time::Instant::now(), std::time::Duration::from_secs(5)),
    };
    let c = mint_request_context(&a, &local, parts).unwrap();
    assert_eq!(*c.scope(), scope(NS));
    assert_eq!(c.principal().principal, ev.principal);
    assert_eq!(c.endpoint(), Some(&binding(1)));
    // a system principal (no tenant home) binds too: INV-DM-30 constrains only tenant homes
    let mut system = credential();
    system.principal_home = PrincipalHome::System;
    assert!(bind_with(evidence(), system, checked(NS)).is_ok());
}

/// DENY: a foreign namespace from each of the three sources (the evidence, the credential answer, the policy view),
/// a foreign or stale endpoint in the evidence, and a tenant principal of another tenant. The paired PRESERVE is the
/// all-NS bind above.
#[test]
fn deny_a_foreign_namespace_from_each_source() {
    let mismatch = Some(AuthorityRefusal::NamespaceMismatch);
    // the evidence: another namespace, another tenant, another endpoint, another endpoint generation
    let mut e = evidence();
    e.namespace = NamespaceId::from_bytes([NS + 1; 16]).unwrap();
    assert_eq!(bind_with(e, credential(), checked(NS)).err(), mismatch);
    let mut e = evidence();
    e.tenant = TenantId::from_bytes([TENANT + 1; 16]).unwrap();
    assert_eq!(bind_with(e, credential(), checked(NS)).err(), mismatch);
    let mut e = evidence();
    e.endpoint = EndpointId::from_bytes([ENDPOINT + 1; 16]).unwrap();
    assert_eq!(bind_with(e, credential(), checked(NS)).err(), mismatch);
    let mut e = evidence();
    e.endpoint_generation = EndpointGeneration::new(2).unwrap();
    assert_eq!(bind_with(e, credential(), checked(NS)).err(), mismatch);
    // the credential answer: a credential of another namespace
    let mut c = credential();
    c.namespace = NamespaceId::from_bytes([NS + 1; 16]).unwrap();
    assert_eq!(bind_with(evidence(), c, checked(NS)).err(), mismatch);
    // the policy view: checked for namespace NS+1's own endpoint, then bound to NS's
    assert_eq!(
        bind_with(evidence(), credential(), checked(NS + 1)).err(),
        mismatch
    );
    // the policy view: read through NS's endpoint at another generation
    let mut stale = view(NS);
    stale.endpoint = binding(2);
    let mut stale_endpoint = endpoint(NS);
    stale_endpoint.binding = binding(2);
    let stale = CheckedPolicyFacts::check(stale, &stale_endpoint).unwrap();
    assert_eq!(bind_with(evidence(), credential(), stale).err(), mismatch);
    // a tenant principal of another tenant
    let mut c = credential();
    c.principal_home = PrincipalHome::Tenant(TenantId::from_bytes([TENANT + 1; 16]).unwrap());
    assert_eq!(bind_with(evidence(), c, checked(NS)).err(), mismatch);
}

/// DENY: a credential answer of another credential ID or another principal (`CredentialMismatch`), or at another
/// generation, higher or lower (`CredentialGenerationMismatch`).
#[test]
fn deny_a_credential_answer_that_is_not_the_evidences() {
    let mut c = credential();
    c.credential = credential_id(CREDENTIAL + 1);
    assert_eq!(
        bind_with(evidence(), c, checked(NS)).err(),
        Some(AuthorityRefusal::CredentialMismatch)
    );
    let mut c = credential();
    c.principal = principal_id(PRINCIPAL + 1);
    assert_eq!(
        bind_with(evidence(), c, checked(NS)).err(),
        Some(AuthorityRefusal::CredentialMismatch)
    );
    for g in [CREDENTIAL_GEN - 1, CREDENTIAL_GEN + 1] {
        let mut c = credential();
        c.generation = CredentialGeneration::new(g).unwrap();
        assert_eq!(
            bind_with(evidence(), c, checked(NS)).err(),
            Some(AuthorityRefusal::CredentialGenerationMismatch),
            "{g}"
        );
    }
}

/// DENY: a view of another namespace or read through another endpoint generation does not check
/// (`NamespaceMismatch`), and a confidential profile or storage format 0 is refused (`PolicyViewInvalid`). An
/// unchecked view cannot be passed to `bind` at all (the compile-fail doctest of `CheckedPolicyFacts`). PRESERVE: the
/// NS view checks.
#[test]
fn deny_a_policy_view_that_does_not_check() {
    assert!(CheckedPolicyFacts::check(view(NS), &endpoint(NS)).is_ok());
    assert_eq!(
        CheckedPolicyFacts::check(view(NS + 1), &endpoint(NS)).err(),
        Some(AuthorityRefusal::NamespaceMismatch)
    );
    let mut v = view(NS);
    v.endpoint = binding(2);
    assert_eq!(
        CheckedPolicyFacts::check(v, &endpoint(NS)).err(),
        Some(AuthorityRefusal::NamespaceMismatch)
    );
    let mut v = view(NS);
    v.profile.trust_class = TrustClass::ConfidentialNamespace;
    assert_eq!(
        CheckedPolicyFacts::check(v, &endpoint(NS)).err(),
        Some(AuthorityRefusal::PolicyViewInvalid)
    );
    let mut v = view(NS);
    v.storage_format = StorageFormatVersion(0);
    assert_eq!(
        CheckedPolicyFacts::check(v, &endpoint(NS)).err(),
        Some(AuthorityRefusal::PolicyViewInvalid)
    );
}

/// PRESERVE: the test authority is unchanged and holds no verified credential, so the kernel never binds a
/// credential for it (acceptance refuses it).
#[test]
fn preserve_the_test_authority_has_no_credential() {
    let a = AuthenticatedNamespaceAuthority::for_test(
        scope(NS),
        Some(binding(1)),
        *authority().principal(),
        view(NS).profile,
        PolicyGeneration::new(POLICY_GEN).unwrap(),
        StorageFormatVersion(1),
        NamespaceEpoch::new(2).unwrap(),
    );
    assert_eq!(a.credential(), None);
    assert_eq!(
        authority().credential().map(|(id, _)| id),
        Some(credential_id(CREDENTIAL))
    );
}
