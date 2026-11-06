//! K-AUTH (D36 P5-3d-3a): `S3AuthorityInput::bind`, `CheckedPolicyFacts::check` and `from_s3` (the `from_s3` tests with
//! the feature `capabilities`, which `from_s3` needs since the SEC MED-1 fix), both halves. This is the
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
        principal_kind: Some(PrincipalKind::LocalUser),
        principal_home: Some(PrincipalHome::Tenant(
            TenantId::from_bytes([TENANT; 16]).unwrap(),
        )),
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

pub(super) fn checked(n: u8) -> CheckedPolicyFacts {
    CheckedPolicyFacts::check(view(n), &endpoint(n)).unwrap()
}

pub(super) fn bind_with(
    evidence: S3EvidenceFacts,
    credential: CredentialFacts,
    policy: CheckedPolicyFacts,
) -> Result<S3AuthorityInput, AuthorityRefusal> {
    S3AuthorityInput::bind(evidence, credential, policy, endpoint(NS))
}

/// The bound input of the fixture's request, through the product path (its users are the `capabilities` tests).
#[cfg(feature = "capabilities")]
pub(super) fn input() -> S3AuthorityInput {
    bind_with(evidence(), credential(), checked(NS)).unwrap()
}

/// An acceptance for `principal` in `scope` that no evaluator made (the guard set holds only `Credential(c)`): what
/// `from_s3` cross-checks is the principal and the namespace, whoever accepted. The real acceptance path is
/// `accept_tests::preserve_from_s3_takes_the_real_acceptance_of_the_same_request`.
#[cfg(feature = "capabilities")]
pub(super) fn accepted_for(principal: PrincipalId, scope: NamespaceScope) -> AcceptedDecision {
    let guards = nv_stx_types::guard::PolicyGuardSet::new(vec![(
        nv_stx_types::guard::PolicyGuardKey::Credential {
            credential: credential_id(CREDENTIAL),
        },
        std::num::NonZeroU64::new(CREDENTIAL_GEN).unwrap(),
    )])
    .unwrap();
    AcceptedDecision::for_test(
        guards,
        principal,
        scope,
        [0; 32],
        "s3:GetObject".parse().unwrap(),
    )
}

/// The fixture request's acceptance: its principal, in namespace NS.
#[cfg(feature = "capabilities")]
pub(super) fn accepted() -> AcceptedDecision {
    accepted_for(principal_id(PRINCIPAL), scope(NS))
}

/// The authority of the fixture's request, through the product path.
#[cfg(feature = "capabilities")]
pub(super) fn authority() -> AuthenticatedNamespaceAuthority {
    AuthenticatedNamespaceAuthority::from_s3(&input(), &accepted()).unwrap()
}

/// PRESERVE: the bound input's namespace, principal and credential are the evidence's, and a system principal (no
/// tenant home) binds too: INV-DM-30 constrains only tenant homes. The authority built from it:
/// `preserve_the_authority_and_its_context_are_the_evidences`.
#[test]
fn preserve_principal_and_namespace_are_the_evidences() {
    let input = bind_with(evidence(), credential(), checked(NS)).unwrap();
    assert_eq!(*input.scope(), scope(NS));
    assert_eq!(input.principal(), evidence().principal);
    assert_eq!(
        input.credential(),
        CredentialRef {
            id: evidence().credential,
            generation: evidence().credential_generation
        }
    );
    let mut system = credential();
    system.principal_home = Some(PrincipalHome::System);
    assert!(bind_with(evidence(), system, checked(NS)).is_ok());
}

/// PRESERVE: the authority built from the bound input and the matching acceptance has the evidence's namespace,
/// principal and credential, acts under the endpoint's cluster, and a request context minted from it carries them.
#[cfg(feature = "capabilities")]
#[test]
fn preserve_the_authority_and_its_context_are_the_evidences() {
    let input = bind_with(evidence(), credential(), checked(NS)).unwrap();
    let a = AuthenticatedNamespaceAuthority::from_s3(&input, &accepted()).unwrap();
    assert_eq!(a.principal().kind, PrincipalKind::LocalUser);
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
    system.principal_home = Some(PrincipalHome::System);
    assert!(bind_with(evidence(), system, checked(NS)).is_ok());
}

/// SEC MED-1 (D36 P5-3d-3a gate): DENY an acceptance of another request: one for another principal, one in another
/// namespace of the same tenant, one in the same namespace ID under another tenant. Each is `DecisionMismatch`, with
/// served principal facts, so the cross-check alone refuses it. PRESERVE on the same fixture: the acceptance for the
/// input's principal and namespace builds the authority.
#[cfg(feature = "capabilities")]
#[test]
fn deny_from_s3_with_the_acceptance_of_another_request() {
    let input = input();
    let other_tenant = NamespaceScope {
        tenant: TenantId::from_bytes([TENANT + 1; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([NS; 16]).unwrap(),
    };
    for (name, acc) in [
        (
            "another principal",
            accepted_for(principal_id(PRINCIPAL + 1), scope(NS)),
        ),
        (
            "another namespace",
            accepted_for(principal_id(PRINCIPAL), scope(NS + 1)),
        ),
        (
            "another tenant",
            accepted_for(principal_id(PRINCIPAL), other_tenant),
        ),
    ] {
        assert_eq!(
            AuthenticatedNamespaceAuthority::from_s3(&input, &acc).err(),
            Some(AuthorityRefusal::DecisionMismatch),
            "{name}"
        );
    }
    let a = AuthenticatedNamespaceAuthority::from_s3(&input, &accepted()).unwrap();
    assert_eq!(a.principal().principal, principal_id(PRINCIPAL));
    assert_eq!(*a.scope(), scope(NS));
}

/// SEC LOW-1 (D36 P5-3d-3a gate): after any occurrence of unserved principal facts, every later one logs at debug, so
/// the interim (every request unserved) warns once per process, not once per request.
#[test]
fn unserved_principal_facts_warn_once_per_process() {
    let _ = first_unserved_principal_facts();
    assert!(!first_unserved_principal_facts());
    assert!(!first_unserved_principal_facts());
}

/// nv-stx7's condition (SEAM-14 0.26): DENY an unserved kind, an unserved home, and both: `bind` binds (logged) and
/// `from_s3` refuses `PrincipalFactsMissing`, even with the matching acceptance, so no authority and no context exists,
/// and no kind or home is ever defaulted. PRESERVE on the same fixture: both served, the authority carries exactly
/// them.
#[cfg(feature = "capabilities")]
#[test]
fn deny_from_s3_without_principal_kind_or_home() {
    let unserved = [
        (None, Some(PrincipalHome::System)),
        (Some(PrincipalKind::LocalUser), None),
        (None, None),
    ];
    for (kind, home) in unserved {
        let mut c = credential();
        c.principal_kind = kind;
        c.principal_home = home;
        let input =
            bind_with(evidence(), c, checked(NS)).expect("binds: the facts are carried unserved");
        assert_eq!(
            AuthenticatedNamespaceAuthority::from_s3(&input, &accepted()).err(),
            Some(AuthorityRefusal::PrincipalFactsMissing),
            "{kind:?} {home:?}"
        );
    }
    let a = authority();
    assert_eq!(a.principal().kind, PrincipalKind::LocalUser);
    assert_eq!(
        a.principal().home,
        PrincipalHome::Tenant(TenantId::from_bytes([TENANT; 16]).unwrap())
    );
}

/// PRESERVE: a `System`-home principal binds and gets an authority on the endpoint of any tenant (INV-DM-30 constrains
/// only tenant homes). Its membership is binding check 4's, outside `bind` (see the lb report: the lb cannot express
/// an inactive membership yet). DENY on the same fixtures: a principal homed in the first tenant on the second
/// tenant's endpoint is `NamespaceMismatch`.
#[cfg(feature = "capabilities")]
#[test]
fn preserve_a_system_home_binds_on_any_tenants_endpoint() {
    for t in [TENANT, TENANT + 1] {
        let tenant = TenantId::from_bytes([t; 16]).unwrap();
        let sc = NamespaceScope {
            tenant,
            namespace: NamespaceId::from_bytes([NS; 16]).unwrap(),
        };
        let ep = EndpointFacts {
            scope: sc,
            ..endpoint(NS)
        };
        let mut v = view(NS);
        v.scope = sc;
        let policy = CheckedPolicyFacts::check(v, &ep).unwrap();
        let ev = S3EvidenceFacts {
            tenant,
            ..evidence()
        };
        let mut system = credential();
        system.principal_home = Some(PrincipalHome::System);
        let input = S3AuthorityInput::bind(ev, system, policy.clone(), ep).unwrap();
        let a = AuthenticatedNamespaceAuthority::from_s3(
            &input,
            &accepted_for(principal_id(PRINCIPAL), sc),
        )
        .unwrap();
        assert_eq!(a.scope().tenant, tenant);
        assert_eq!(a.principal().home, PrincipalHome::System);
        if t != TENANT {
            assert_eq!(
                S3AuthorityInput::bind(ev, credential(), policy, ep).err(),
                Some(AuthorityRefusal::NamespaceMismatch),
                "a first-tenant home on tenant {t}'s endpoint"
            );
        }
    }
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
    c.principal_home = Some(PrincipalHome::Tenant(
        TenantId::from_bytes([TENANT + 1; 16]).unwrap(),
    ));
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
#[cfg(feature = "capabilities")]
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
