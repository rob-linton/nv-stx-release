//! The LB adapter's single-node skeleton fixture (SEAM-03 §3.16 skeleton item (c), OD-MD-29; D36 D12 part 2b).
//!
//! [`LbAdapterFixture`] stands in for four facts that have no record or API yet:
//! - the endpoint directory (SEAM-12 EndpointRecord);
//! - the service assignments (SEAM-11 ServiceAssignment);
//! - the S3 credential records (SEAM-14 S3Credential);
//! - the `s3-credential-seal` ring key (SEAM-13 §3.19);
//! - since SEAM-03 0.17, the `ReadPolicyState` guard generations with no record yet (`GuardStandIns`): the `0x08`
//!   credential generation (from the credential records above) and the OD-MD-24 principal and tenant mirrors.
//!
//! It also supplies a fixed clock for the credential authority. It exists only under `cfg(test)` or the
//! `test-doubles` feature, which SEAM-01 `[mint.dev-only]` seals to nv-stx-storage's `[dev-dependencies]`.
//! `check-layers` confines its constructor [`LbAdapterFixture::for_test`] to CP-019 and that grantee's test code, and
//! `xtask dist` refuses the feature in any artifact (SEAM-01 INV-WS-15, INV-WS-40).
// SEAM-03 INV-MD-61 OD-MD-29: every stand-in here leaves when its owner's record or API lands

use crate::lb_adapter::{EndpointDirectory, GuardStandIns, ServiceAssignments};
use aws_lc_rs::rand::SystemRandom;
use core::num::NonZeroU64;
use nv_stx_auth::AuthError;
use nv_stx_auth::s3cred::seal::{RingSecretOpener, seal_secret};
use nv_stx_auth::s3cred::{
    Clock, CredentialKind, CredentialState, RecordLookup, S3CredentialRecord, SECRET_LEN,
    SealedSecret, SecretOpener,
};
use nv_stx_types::generation::{CredentialGeneration, EndpointGeneration};
use nv_stx_types::id::{CredentialId, EndpointId, NodeId, PrincipalId};
use nv_stx_types::{NamespaceScope, ServiceInstanceRef};
use zeroize::Zeroizing;

/// Marks this fixture in a binary: a release build without the feature must not contain it.
#[used]
static FIXTURE_MARKER: [u8; 24] = *b"nvstx-lb-adapter-fixture";

/// The fixture's ring member id (`s3-credential-seal`, B2 stand-in).
const RING_KEY_ID: u32 = 1;

/// One fixture credential: its secret is sealed by [`LbAdapterFixture::for_test`] under the fixture ring key.
pub struct FixtureCredential {
    pub scope: NamespaceScope,
    pub access_key_id: String,
    pub credential_id: CredentialId,
    pub principal_id: PrincipalId,
    pub generation: CredentialGeneration,
    pub secret: Zeroizing<[u8; SECRET_LEN]>,
}

/// What a fixture holds.
pub struct FixtureParts {
    /// `(endpoint, current generation, namespace)`.
    pub endpoints: Vec<(EndpointId, EndpointGeneration, NamespaceScope)>,
    /// `(LB node, namespace)` assignments.
    pub assignments: Vec<(NodeId, NamespaceScope)>,
    pub credentials: Vec<FixtureCredential>,
    /// The fixed trusted time, Unix milliseconds.
    pub now_ms: u64,
    /// The fixture `s3-credential-seal` ring key.
    pub ring_key: Zeroizing<[u8; 32]>,
    /// `(namespace, principal, generation)`: the principal mirror generations (SEAM-03 0.17, OD-MD-29; 0 refused).
    pub principal_mirrors: Vec<(NamespaceScope, PrincipalId, u64)>,
    /// `(namespace, generation)`: the tenant mirror generations (SEAM-03 0.17, OD-MD-29; 0 refused).
    pub tenant_mirrors: Vec<(NamespaceScope, u64)>,
    /// `(namespace, tenant root principal)`: the `namespace_owner` stand-ins (SEAM-03 0.18, OD-MD-29; a `PrincipalId`
    /// is never zero by construction; a namespace listed twice is refused).
    pub namespace_owners: Vec<(NamespaceScope, PrincipalId)>,
}

/// The skeleton's endpoint directory, assignments, credential records, mirror generations, ring key and clock (see the
/// module note).
pub struct LbAdapterFixture {
    endpoints: Vec<(EndpointId, EndpointGeneration, NamespaceScope)>,
    assignments: Vec<(NodeId, NamespaceScope)>,
    records: Vec<S3CredentialRecord>,
    principal_mirrors: Vec<(NamespaceScope, PrincipalId, NonZeroU64)>,
    tenant_mirrors: Vec<(NamespaceScope, NonZeroU64)>,
    namespace_owners: Vec<(NamespaceScope, PrincipalId)>,
    opener: RingSecretOpener,
    now_ms: u64,
}

impl LbAdapterFixture {
    /// The fixture, with every credential secret sealed under the fixture ring key.
    ///
    /// # Errors
    /// [`AuthError::DependencyUnavailable`] if the ring key or the random source fails.
    pub fn for_test(parts: FixtureParts) -> Result<Self, AuthError> {
        let rng = SystemRandom::new();
        let records = parts
            .credentials
            .iter()
            .map(|c| {
                Ok(S3CredentialRecord {
                    credential_id: c.credential_id,
                    access_key_id: c.access_key_id.clone(),
                    scope: c.scope,
                    principal_id: c.principal_id,
                    kind: CredentialKind::Permanent,
                    restriction: None,
                    sealed_secret: seal_secret(
                        &parts.ring_key,
                        RING_KEY_ID,
                        c.scope,
                        c.credential_id,
                        &c.secret,
                        &rng,
                    )?,
                    state: CredentialState::Active,
                    credential_generation: c.generation,
                    created_at_ms: 1,
                    expires_at_ms: None,
                })
            })
            .collect::<Result<_, AuthError>>()?;
        // SEAM-02 INV-DM-22: a mirror generation is a generation, never 0
        let nz = |g: u64| NonZeroU64::new(g).ok_or(AuthError::InvalidInput);
        let principal_mirrors = parts
            .principal_mirrors
            .iter()
            .map(|(s, p, g)| Ok((*s, *p, nz(*g)?)))
            .collect::<Result<_, AuthError>>()?;
        let tenant_mirrors = parts
            .tenant_mirrors
            .iter()
            .map(|(s, g)| Ok((*s, nz(*g)?)))
            .collect::<Result<_, AuthError>>()?;
        // a namespace has one tenant root principal: two values would make the answer depend on list order
        let owners = &parts.namespace_owners;
        if owners
            .iter()
            .enumerate()
            .any(|(i, (s, _))| owners.iter().take(i).any(|(e, _)| e == s))
        {
            return Err(AuthError::InvalidInput);
        }
        Ok(Self {
            endpoints: parts.endpoints,
            assignments: parts.assignments,
            records,
            principal_mirrors,
            tenant_mirrors,
            namespace_owners: parts.namespace_owners,
            opener: RingSecretOpener::new([(RING_KEY_ID, parts.ring_key)])?,
            now_ms: parts.now_ms,
        })
    }

    /// The marker's length (keeps the marker referenced by the fixture's own code).
    pub fn marker_len() -> usize {
        FIXTURE_MARKER.len()
    }
}

impl EndpointDirectory for &LbAdapterFixture {
    fn namespace_of(&self, e: &EndpointId, g: EndpointGeneration) -> Option<NamespaceScope> {
        self.endpoints
            .iter()
            .find(|(id, gen_, _)| id == e && *gen_ == g)
            .map(|(_, _, s)| *s)
    }
}

impl ServiceAssignments for &LbAdapterFixture {
    fn is_assigned(&self, peer: &ServiceInstanceRef, scope: &NamespaceScope) -> bool {
        self.assignments
            .iter()
            .any(|(node, s)| *node == peer.node && s == scope)
    }
}

impl RecordLookup for &LbAdapterFixture {
    fn lookup(&self, scope: NamespaceScope, access_key_id: &str) -> Option<S3CredentialRecord> {
        self.records
            .iter()
            .find(|r| r.scope == scope && r.access_key_id == access_key_id)
            .cloned()
    }
}

impl SecretOpener for &LbAdapterFixture {
    fn open(
        &self,
        scope: NamespaceScope,
        credential_id: CredentialId,
        sealed: &SealedSecret,
    ) -> Result<Zeroizing<[u8; SECRET_LEN]>, AuthError> {
        self.opener.open(scope, credential_id, sealed)
    }
}

impl GuardStandIns for &LbAdapterFixture {
    fn credential_generation(
        &self,
        scope: &NamespaceScope,
        credential: &CredentialId,
        access_key_id: &[u8],
    ) -> Option<NonZeroU64> {
        // the same records LookupCredential serves: one source for the credential's generation, matched on both the
        // credential ID and the access key ID (nv-stx review of #535, advisory 2)
        self.records
            .iter()
            .find(|r| {
                r.scope == *scope
                    && r.credential_id == *credential
                    && r.access_key_id.as_bytes() == access_key_id
            })
            .and_then(|r| NonZeroU64::new(r.credential_generation.get()))
    }
    fn principal_mirror(
        &self,
        scope: &NamespaceScope,
        principal: &PrincipalId,
    ) -> Option<NonZeroU64> {
        self.principal_mirrors
            .iter()
            .find(|(s, p, _)| s == scope && p == principal)
            .map(|(_, _, g)| *g)
    }
    fn tenant_mirror(&self, scope: &NamespaceScope) -> Option<NonZeroU64> {
        self.tenant_mirrors
            .iter()
            .find(|(s, _)| s == scope)
            .map(|(_, g)| *g)
    }
    fn namespace_owner(&self, scope: &NamespaceScope) -> Option<PrincipalId> {
        // SEAM-03 INV-MD-02: keyed by the whole (tenant, namespace) scope, never by the namespace ID alone
        self.namespace_owners
            .iter()
            .find(|(s, _)| s == scope)
            .map(|(_, p)| *p)
    }
}

impl Clock for &LbAdapterFixture {
    fn now_ms(&self) -> Option<u64> {
        Some(self.now_ms)
    }
}
