//! The CP-019 nv-stx-lb metadata adapter server (SEAM-03 §3.16; SEAM-08 C2), D36 D12 part 2a: `LookupCredential`.
//!
//! The adapter answers SEAM-03's closed operation set over the logical messages of `md-lb-adapter.v1.proto`
//! (`nv_stx_metadata::lb_adapter::wire`). SEAM-08's `meta.proto` and its transport carry them, and they hand the
//! adapter the **authenticated** peer (`ServiceInstanceRef`); the adapter never trusts a request field for the
//! caller's identity.
//!
//! It serves `LookupCredential` (D12 part 2a) and, since SEAM-03 0.17 (D12 part 3b), `ReadPolicyState`: one read-only
//! snapshot ([`PolicyStateStore`]) under the endpoint's namespace, with the guard generations that have no record yet
//! taken from [`GuardStandIns`] (skeleton item (d), OD-MD-29, OD-MD-30). `ResolveRead` waits on its prerequisites.
//!
//! The §3.16 acceptance rule needs two facts with no record codec yet: an endpoint's namespace at its current
//! generation (EndpointRecord `0x19`, SEAM-12) and the LB member's ServiceAssignment (`0x0E`, SEAM-11). Here they are
//! the ports [`EndpointDirectory`] and [`ServiceAssignments`]. In the single-node skeleton they are fixtures; the
//! record-backed implementations come with those seams' bodies. The credential itself comes from SEAM-14's
//! [`CredentialAuthority`], which alone opens the sealed secret.

use core::future::Future;
use core::num::NonZeroU64;

use nv_stx_auth::AuthError;
use nv_stx_auth::s3cred::CredentialAuthority;
use nv_stx_errors::{NvStxError, auz, err, md};
use nv_stx_metadata::authority::{
    BucketNameKey, BucketPolicyDocumentKey, BucketRecordKey, MdError, NamespaceKey,
    PolicyStripeKey, Record, S3CredentialByIdKey, STRIPES, StripeScope,
};
use nv_stx_metadata::lb_adapter::wire;
use nv_stx_metadata::lb_adapter::{
    BucketPolicyState, CredentialAnswer, GuardRead, PolicyStateAnswer, SigningKey,
};
use nv_stx_metadata::records::policy_state::{
    AssembledBucket, BucketNameEntry, BucketRecord, PolicyDocument, S3CredentialById,
    assemble_bucket,
};
use nv_stx_metadata::records::publication::PolicyStripe;
use nv_stx_types::generation::EndpointGeneration;
use nv_stx_types::id::{BucketId, CredentialId, EndpointId, PrincipalId};
use nv_stx_types::{NamespaceScope, PolicyGuardKey, ServiceInstanceRef, ServiceRole};
use zeroize::Zeroizing;

/// An endpoint's namespace at its current generation (SEAM-12 §3.8 EndpointRecord; SEAM-03 §3.16 acceptance rule).
// SEAM-03 INV-MD-61 OD-MD-29: a skeleton port; its only implementations are sealed test-doubles fixtures until the
// EndpointRecord body (owner SEAM-12) replaces them
pub trait EndpointDirectory: Send + Sync {
    /// The `(tenant, namespace)` of `endpoint` if `generation` is its current generation; `None` for an unknown
    /// endpoint or any other generation. Never a guess and never a fallback.
    fn namespace_of(
        &self,
        endpoint: &EndpointId,
        generation: EndpointGeneration,
    ) -> Option<NamespaceScope>;
}

/// Whether an LB member is assigned to a namespace (SEAM-11 ServiceAssignment; SEAM-03 §3.16 acceptance rule).
// SEAM-03 INV-MD-61 OD-MD-29: a skeleton port; its only implementations are sealed test-doubles fixtures until the
// ServiceAssignment body (owner SEAM-11) replaces them
pub trait ServiceAssignments: Send + Sync {
    /// True only when `peer` holds a current assignment for `scope`.
    fn is_assigned(&self, peer: &ServiceInstanceRef, scope: &NamespaceScope) -> bool;
}

/// One read-only snapshot of the metadata store: every read sees one timestamp (SEAM-03 §3.16 skeleton item (d)).
pub trait PolicySnapshot: Send {
    /// The stored value of `key`, or `None` when it has no record.
    ///
    /// # Errors
    /// The store's failure class (`MD_QUORUM_UNAVAILABLE`, …), never an empty answer in place of a failure.
    fn get(
        &mut self,
        key: Vec<u8>,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, MdError>> + Send;
}

/// Opens [`PolicySnapshot`]s: `TikvAuthority` in production, an in-memory store in unit tests. No write, lock or commit
/// is reachable through it.
// SEAM-03 INV-MD-34 OD-MD-30: the adapter's read path is a read-only snapshot, never a transaction
pub trait PolicyStateStore: Send + Sync {
    type Snapshot: PolicySnapshot;
    /// A snapshot at the store's current timestamp.
    ///
    /// # Errors
    /// The store's failure class.
    fn snapshot(&self) -> impl Future<Output = Result<Self::Snapshot, MdError>> + Send;
}

/// Guard generations that have no MD record or body yet (SEAM-03 §3.16 skeleton item (d)).
// SEAM-03 INV-MD-61 OD-MD-29: a skeleton port; its only implementation is the sealed test-doubles fixture until the
// owners' records land (SEAM-14 S3Credential 0x08, the OD-MD-24 principal and tenant mirrors)
pub trait GuardStandIns: Send + Sync {
    /// The `credential_generation` of the namespace's credential `credential` whose access key ID is
    /// `access_key_id`; `None` unless both match one credential (a stale `0x45` row never answers with another
    /// credential's generation).
    fn credential_generation(
        &self,
        scope: &NamespaceScope,
        credential: &CredentialId,
        access_key_id: &[u8],
    ) -> Option<NonZeroU64>;
    /// The namespace mirror of a principal's state generation.
    fn principal_mirror(
        &self,
        scope: &NamespaceScope,
        principal: &PrincipalId,
    ) -> Option<NonZeroU64>;
    /// The namespace mirror of the tenant policy generation.
    fn tenant_mirror(&self, scope: &NamespaceScope) -> Option<NonZeroU64>;
    /// The tenant root principal of `scope`'s namespace (SEAM-03 0.18; SEAM-14 §3.3 `TenantRecord.root_principal`,
    /// fenced by `TenantMirror(ns)`); `None` when no value is held.
    fn namespace_owner(&self, scope: &NamespaceScope) -> Option<PrincipalId>;
}

/// The adapter server over its ports.
pub struct LbAdapter<E, S, C> {
    endpoints: E,
    assignments: S,
    credentials: C,
}

fn error(code: nv_stx_errors::ErrorCode) -> NvStxError {
    NvStxError::builder(code).build()
}

fn not_assigned() -> NvStxError {
    error(auz::AUZ_SERVICE_NOT_ASSIGNED)
}

/// SEAM-14 `AuthError` to its registered code. `InvalidInput` (a date or region outside SEAM-07's bounds) is a
/// malformed request.
fn auth_error(e: AuthError) -> NvStxError {
    error(match e {
        AuthError::CredentialUnknown => auz::AUZ_CREDENTIAL_UNKNOWN,
        AuthError::CredentialRevoked => auz::AUZ_CREDENTIAL_REVOKED,
        AuthError::ServiceNotAssigned => auz::AUZ_SERVICE_NOT_ASSIGNED,
        AuthError::TimeUntrusted => auz::AUZ_TIME_UNTRUSTED,
        AuthError::DependencyUnavailable => auz::AUZ_DEPENDENCY_UNAVAILABLE,
        AuthError::LoginFailed => auz::AUZ_LOGIN_FAILED,
        AuthError::InvalidInput => err::ERR_MALFORMED_MESSAGE,
        // SEAM-20 INV-ERR-01: an AuthError this adapter does not know yet fails closed as an internal error, never as
        // an answer
        _ => err::ERR_INTERNAL,
    })
}

impl<E, S, C> LbAdapter<E, S, C> {
    /// Composes the adapter. Each operation states the ports it needs (`ReadPolicyState` needs no credential
    /// authority).
    pub fn new(endpoints: E, assignments: S, credentials: C) -> Self {
        Self {
            endpoints,
            assignments,
            credentials,
        }
    }
}

impl<E: EndpointDirectory, S: ServiceAssignments, C: CredentialAuthority> LbAdapter<E, S, C> {
    /// C2 `LookupCredential` (SEAM-08 method 4): the encoded `CredentialAnswer` for one encoded
    /// `LookupCredentialRequest` from the authenticated `peer`. The bytes hold the signing key and are wiped on drop.
    ///
    /// # Errors
    /// - `ERR_MALFORMED_MESSAGE`: the request is outside its fixed §3.16 shape (refused before any lookup), or its date
    ///   or region is outside SEAM-07's bounds.
    /// - `AUZ_SERVICE_NOT_ASSIGNED`: the peer is not nv-stx-lb, the endpoint is unknown or not at that generation, or
    ///   the peer is not assigned to the endpoint's namespace. All three give the same answer.
    /// - `AUZ_CREDENTIAL_UNKNOWN`: the access key is unknown in that namespace, whether it exists elsewhere or nowhere.
    /// - `AUZ_CREDENTIAL_REVOKED`, `AUZ_TIME_UNTRUSTED`, `AUZ_DEPENDENCY_UNAVAILABLE`: from the credential authority.
    pub fn lookup_credential(
        &self,
        peer: &ServiceInstanceRef,
        request: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, NvStxError> {
        // SEAM-03 INV-MD-34: the fixed shape is checked before any lookup
        let req = wire::decode_lookup_credential(request)
            .map_err(|_| error(err::ERR_MALFORMED_MESSAGE))?;
        // SEAM-14 INV-AUZ-19: only nv-stx-lb receives date-scoped signing keys; checked before any lookup
        if peer.role != ServiceRole::Lb {
            return Err(not_assigned());
        }
        // SEAM-14 INV-AUZ-18: the credential is looked up only under the namespace of the named endpoint at its
        // current generation; an unknown endpoint and a stale generation answer like an unassigned one
        let scope = self
            .endpoints
            .namespace_of(&req.endpoint, req.endpoint_generation)
            .ok_or_else(not_assigned)?;
        // SEAM-03 INV-MD-61 OD-MD-29: a namespace-scoped request needs the LB member's ServiceAssignment for that
        // namespace
        if !self.assignments.is_assigned(peer, &scope) {
            return Err(not_assigned());
        }
        let derived = self
            .credentials
            .derive(scope, &req.access_key_id, req.date, &req.region, peer)
            .map_err(auth_error)?;
        let answer = CredentialAnswer {
            // borrowed from the authority's Zeroizing key; no by-value temporary of the key (nv-stx review on #493)
            k_signing: SigningKey::from_bytes(&derived.k_signing),
            credential: derived.credential,
            principal: derived.principal,
            namespace_id: derived.namespace_id,
            restriction: derived.restriction.map(|r| {
                (
                    r.buckets().to_vec(),
                    r.actions().iter().map(|a| a.as_str().to_string()).collect(),
                )
            }),
            not_after_ms: derived.not_after_ms,
        };
        // SEAM-03 INV-MD-34: an answer never crosses into another namespace's endpoint
        if answer.check_namespace(&scope.namespace).is_err() {
            // the authority answered for a namespace other than the one it was asked for: an invariant broke. The
            // record names the endpoint and both namespaces, never the key
            tracing::error!(
                endpoint = ?req.endpoint,
                endpoint_namespace = ?scope.namespace,
                answer_namespace = ?answer.namespace_id,
                "md.lb_adapter: credential answer for another namespace refused"
            );
            return Err(not_assigned());
        }
        encode_answer(&answer)
    }
}

impl<E: EndpointDirectory, S: ServiceAssignments, C> LbAdapter<E, S, C> {
    /// C2 `ReadPolicyState` (SEAM-08 method 8; SEAM-03 §3.16 skeleton item (d)): the encoded `PolicyStateAnswer` for
    /// one encoded `ReadPolicyStateRequest` from the authenticated `peer`, read in one snapshot of `store`.
    ///
    /// # Errors
    /// - `ERR_MALFORMED_MESSAGE`: the request is outside its fixed §3.16 shape, or names an `NsPolicy` stripe ≥ 16 or
    ///   an unusable bucket name (refused before any read).
    /// - `AUZ_SERVICE_NOT_ASSIGNED`: not nv-stx-lb, an unknown or stale endpoint, or an unassigned member (uniform).
    /// - `ERR_FEATURE_DISABLED`: a `Folder` key (OD-MD-29; refused before any read).
    /// - the store's failure class (`MD_QUORUM_UNAVAILABLE`, …), never an answer.
    /// - `MD_VALUE_MALFORMED` / `MD_OWNERSHIP_MISMATCH`: malformed or foreign-owned stored state (fail closed).
    /// - `ERR_INTERNAL`: an answer that cannot be encoded.
    pub async fn read_policy_state<P: PolicyStateStore, G: GuardStandIns>(
        &self,
        peer: &ServiceInstanceRef,
        request: &[u8],
        store: &P,
        stand_ins: &G,
    ) -> Result<Vec<u8>, NvStxError> {
        // SEAM-03 INV-MD-34: the fixed shape is checked before any read
        let req = wire::decode_read_policy_state(request)
            .map_err(|_| error(err::ERR_MALFORMED_MESSAGE))?;
        // SEAM-03 INV-MD-61: the acceptance rule of skeleton item (c), with its one uniform answer
        if peer.role != ServiceRole::Lb {
            return Err(not_assigned());
        }
        let scope = self
            .endpoints
            .namespace_of(&req.endpoint, req.endpoint_generation)
            .ok_or_else(not_assigned)?;
        if !self.assignments.is_assigned(peer, &scope) {
            return Err(not_assigned());
        }
        // each distinct key is answered once, in first-seen order (check_against wants every distinct key once)
        let mut keys: Vec<&PolicyGuardKey> = Vec::new();
        for k in &req.guard_keys {
            if !keys.contains(&k) {
                keys.push(k);
            }
        }
        for k in &keys {
            match k {
                // SEAM-03 INV-MD-61 OD-MD-29: FolderSecurity 0x40 has no body yet; refused, never answered Absent
                PolicyGuardKey::Folder { .. } => return Err(error(err::ERR_FEATURE_DISABLED)),
                PolicyGuardKey::NsPolicy { stripe } if *stripe >= STRIPES => {
                    return Err(error(err::ERR_MALFORMED_MESSAGE));
                }
                _ => {}
            }
        }
        let name_key = match &req.bucket {
            Some(name) => Some(
                BucketNameKey { name: name.clone() }
                    .encode_in(&scope)
                    .map_err(|_| error(err::ERR_MALFORMED_MESSAGE))?,
            ),
            None => None,
        };
        let mut snap = store.snapshot().await?;
        let read = async {
            let mut guards = Vec::with_capacity(keys.len());
            for k in keys {
                guards.push((
                    k.clone(),
                    read_guard(&mut snap, &scope, k, stand_ins).await?,
                ));
            }
            let (bucket, bucket_policy, bucket_owner) = match (&req.bucket, name_key) {
                (Some(name), Some(key)) => match read_bucket(&mut snap, &scope, name, key).await? {
                    Some((a, p)) => (Some(a.context), Some(p), Some(a.owner)),
                    None => (None, None, None),
                },
                _ => (None, None, None),
            };
            let answer = PolicyStateAnswer {
                guards,
                bucket,
                bucket_policy,
                bucket_owner,
                // SEAM-03 INV-MD-02 OD-MD-29: (0.18) looked up by the endpoint's own scope, never a caller-named ID;
                // no value is an absent field, and nv-stx-lb then denies every namespace-scope action
                namespace_owner: stand_ins.namespace_owner(&scope),
            };
            // SEAM-03 INV-MD-34: the adapter checks its own answer; a refusal here is malformed stored state, for
            // example a guard record of a kind that exists by construction found absent
            answer.check_against(&req).map_err(|_| malformed())?;
            Ok::<_, MdError>(answer)
        }
        .await;
        let answer = match read {
            Ok(a) => a,
            Err(e) => {
                if e.code() == md::MD_GUARD_KEY_UNKNOWN {
                    // (i): an ordinary race or a caller's stale view, never an alarm
                    tracing::debug!(endpoint = ?req.endpoint, "md.lb_adapter: requested guard has no record");
                } else if e.code() == md::MD_VALUE_MALFORMED
                    || e.code() == md::MD_OWNERSHIP_MISMATCH
                {
                    // an integrity failure names the endpoint and the code only: never a name, key or document
                    tracing::error!(
                        endpoint = ?req.endpoint,
                        code = ?e.code(),
                        "md.lb_adapter: policy state refused on malformed stored state"
                    );
                }
                return Err(e);
            }
        };
        wire::encode_policy_state_answer(&answer, &req).map_err(|_| error(err::ERR_INTERNAL))
    }
}

fn malformed() -> NvStxError {
    error(md::MD_VALUE_MALFORMED)
}

/// Reads `key` in `snap` and decodes it as an `R`, with every §3.5 check (the owner stamp included, INV-MD-05).
async fn read_record<R: Record, P: PolicySnapshot>(
    snap: &mut P,
    key: Vec<u8>,
) -> Result<Option<R>, MdError> {
    match snap.get(key.clone()).await? {
        None => Ok(None),
        Some(bytes) => Ok(Some(
            crate::authority::decode_record::<R>(&key, &bytes)?.record,
        )),
    }
}

fn present(found: Option<NonZeroU64>) -> GuardRead {
    found.map_or(GuardRead::Absent, GuardRead::Present)
}

/// One guard's value as read (§3.16 skeleton item (d)).
async fn read_guard<P: PolicySnapshot, G: GuardStandIns>(
    snap: &mut P,
    scope: &NamespaceScope,
    key: &PolicyGuardKey,
    stand_ins: &G,
) -> Result<GuardRead, MdError> {
    let stripe = |scope_kind, stripe| PolicyStripeKey {
        scope: scope_kind,
        stripe,
    };
    // SEAM-03 INV-MD-34: (0.17, nv-stx owner ruling of 3 November 2026) a key that names a caller-chosen ID and has no
    // record in this namespace is a uniform concealed refusal (the same for a foreign, deleted or invented ID), never
    // corruption and never an answer; a structural key with no record stays malformed state (check_against)
    let named =
        |found: Option<NonZeroU64>| found.map(GuardRead::Present).ok_or_else(guard_key_unknown);
    Ok(match key {
        PolicyGuardKey::NsPolicy { stripe: s } => {
            stripe_read(snap, scope, stripe(StripeScope::Namespace, *s)).await?
        }
        // SEAM-03 OD-MD-30: a bucket's one logical generation, read at stripe 0 (all S stripes carry it, §3.8)
        PolicyGuardKey::BucketPolicy { bucket } => {
            named(stripe_generation(snap, scope, stripe(StripeScope::Bucket(*bucket), 0)).await?)?
        }
        PolicyGuardKey::Credential { credential } => {
            let index = S3CredentialByIdKey {
                credential: *credential,
            }
            .encode_in(scope)?;
            let generation = match read_record::<S3CredentialById, _>(snap, index).await? {
                // SEAM-03 OD-MD-29: the 0x08 generation comes from the stand-in until SEAM-14's body lands; it must be
                // this credential's, so a stale index row never answers with another credential's generation
                Some(i) => stand_ins.credential_generation(scope, credential, &i.access_key_id),
                None => None,
            };
            named(generation)?
        }
        // SEAM-03 OD-MD-29: the OD-MD-24 mirrors have no record yet (XO ruling, 3 November 2026: served by the fixture)
        PolicyGuardKey::PrincipalMirror { principal } => {
            named(stand_ins.principal_mirror(scope, principal))?
        }
        PolicyGuardKey::TenantMirror => present(stand_ins.tenant_mirror(scope)),
        // refused by the shape check before any read; never answered
        _ => return Err(error(err::ERR_MALFORMED_MESSAGE)),
    })
}

async fn stripe_generation<P: PolicySnapshot>(
    snap: &mut P,
    scope: &NamespaceScope,
    key: PolicyStripeKey,
) -> Result<Option<NonZeroU64>, MdError> {
    let k = key.encode_in(scope)?;
    Ok(read_record::<PolicyStripe, _>(snap, k)
        .await?
        .and_then(|s| NonZeroU64::new(s.policy_generation)))
}

async fn stripe_read<P: PolicySnapshot>(
    snap: &mut P,
    scope: &NamespaceScope,
    key: PolicyStripeKey,
) -> Result<GuardRead, MdError> {
    Ok(present(stripe_generation(snap, scope, key).await?))
}

/// (i) of the owner ruling: the one concealed refusal for a caller-named ID with no record (a refresh-class kind; the
/// lb refreshes and retries once).
fn guard_key_unknown() -> NvStxError {
    error(md::MD_GUARD_KEY_UNKNOWN)
}

/// The named bucket's context and owner (0.18) with its policy state, or the concealed `None` when the name is not a
/// bucket of the endpoint's namespace (SEAM-03 §3.16, owner ruling C5).
async fn read_bucket<P: PolicySnapshot>(
    snap: &mut P,
    scope: &NamespaceScope,
    name: &[u8],
    name_key: Vec<u8>,
) -> Result<Option<(AssembledBucket, BucketPolicyState)>, MdError> {
    // SEAM-03 INV-MD-05: a name of another namespace is simply not under this namespace's key; the same answer as none
    let Some(catalog) = read_record::<BucketNameEntry, _>(snap, name_key).await? else {
        return Ok(None);
    };
    let id: [u8; 16] = catalog
        .bucket_id
        .as_slice()
        .try_into()
        .map_err(|_| malformed())?;
    let bucket = BucketId::from_bytes(id).map_err(|_| malformed())?;
    // SEAM-03 INV-MD-38: a catalog entry exists only with its record; one without is malformed state
    let record = read_record::<BucketRecord, _>(snap, BucketRecordKey { bucket }.encode_in(scope)?)
        .await?
        .ok_or_else(malformed)?;
    let assembled = assemble_bucket(name, &catalog, &record)?;
    let stripe = read_record::<PolicyStripe, _>(
        snap,
        PolicyStripeKey {
            scope: StripeScope::Bucket(bucket),
            stripe: 0,
        }
        .encode_in(scope)?,
    )
    .await?
    .ok_or_else(malformed)?;
    // SEAM-03 INV-MD-38 OD-MD-30: the record's bucket_policy_generation is written to every bucket stripe
    if stripe.policy_generation != record.bucket_policy_generation {
        return Err(malformed());
    }
    let generation = NonZeroU64::new(stripe.policy_generation).ok_or_else(malformed)?;
    let document = read_record::<PolicyDocument, _>(
        snap,
        BucketPolicyDocumentKey { bucket }.encode_in(scope)?,
    )
    .await?
    .map(|d| d.document);
    Ok(Some((
        assembled,
        BucketPolicyState {
            generation,
            document,
        },
    )))
}

/// The encoded answer. A failure here is an answer the authority should never have produced (its restriction lists
/// are bounded at the source), so it is an internal error, not a malformed request (nv-stx review on #493).
fn encode_answer(answer: &CredentialAnswer) -> Result<Zeroizing<Vec<u8>>, NvStxError> {
    wire::encode_credential_answer(answer).map_err(|_| error(err::ERR_INTERNAL))
}

#[cfg(test)]
#[path = "lb_adapter_tests.rs"]
mod tests;
