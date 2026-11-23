//! D36 D9-1 plan §6: both halves of every admission check. The lb's context is minted by the real kernel over the sealed
//! `AuthenticatedNamespaceAuthority::for_test`, sent as `ContextClaim` bytes, and every token comes from the
//! independent oracle `tools/fixture-ref/d91_dispatch_admission_ref.py` (storage cannot mint). Every envelope passes
//! `nv_stx_rpc::exec::validate_envelope` first, as it will in D9-4. Each DENY asserts the status, the registered code
//! and the refusing check, and the shared PRESERVE runs on the same fixture.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use nv_stx_auth::capability::device_context_digest;
use nv_stx_kernel::authority::{
    AuthenticatedNamespaceAuthority, LiveNamespace, OwnedBucket, RequestParts, mint_request_context,
};
use nv_stx_rpc::exec::{ExecRequest, validate_envelope};
use nv_stx_rpc::features::{Feature, FeatureSet};
use nv_stx_rpc::proto::envelope::Body;
use nv_stx_types::context::{
    AccessClass, AdmissionRef, BoundGeneration, BucketContext, BucketEncryptionSummary,
    EncryptionSummary, EndpointBinding, ObjectTargetClaim, OperationCode, ResolvedVersionClaim,
    StorageFormatVersion,
};
use nv_stx_types::generation::{
    AdmissionGeneration, BucketGeneration, CredentialGeneration, EndpointGeneration,
    InstanceGeneration, NamespaceEpoch, PipelineGeneration, PolicyGeneration, ProfileVersion,
};
use nv_stx_types::id::{EndpointId, IdKind, TypedId};
use nv_stx_types::principal::{
    AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
};
use nv_stx_types::profile::{NamespaceProfileRef, Selection, TrustClass};
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};
use nv_stx_types::version::{PublicVersionId, PublicVersionSelector, VersionKind, VersionSeq};
use prost::Message;

const VECTORS: &str = include_str!("../../tests/vectors/dispatch-admission-v1.txt");

// the oracle's fixture (see its docstring); an ID "n" is 15 zero bytes then n
const A: u8 = 0x02;
const B: u8 = 0x03;
const BUCKET: u8 = 0x14;
const KEY: &[u8] = b"k";
const GEN: u8 = 0x30;
const GEN2: u8 = 0x31;
const CAP: u8 = 0x63;
const CAP2: u8 = 0x64;
const REQUEST: u8 = 0x0B;
const BUDGET_MS: u32 = 5_000;

fn v(name: &str) -> Vec<u8> {
    let hex = VECTORS
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{name}=")))
        .unwrap_or_else(|| panic!("no vector {name}"));
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn raw(n: u8) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[15] = n;
    b
}

fn tid<K: IdKind>(n: u8) -> TypedId<K> {
    TypedId::from_bytes(raw(n)).unwrap()
}

fn ns(n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: tid(0x01),
        namespace: tid(n),
    }
}

// ---- the lb side: its kernel mints the context the claim carries ----

fn lb_service() -> LocalService {
    let issuer = ServiceInstanceRef {
        node: tid(0x1E),
        role: ServiceRole::Lb,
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

fn endpoint() -> EndpointBinding {
    EndpointBinding {
        endpoint: tid::<_>(0x0C),
        generation: EndpointGeneration::new(1).unwrap(),
    }
}

fn principal(n: u8) -> PrincipalContext {
    PrincipalContext {
        principal: tid(n),
        kind: PrincipalKind::LocalUser,
        home: PrincipalHome::Tenant(tid(0x01)),
        credential: CredentialRef {
            id: tid(0x07),
            generation: CredentialGeneration::new(1).unwrap(),
        },
        authority: AuthorityScope::Cluster(tid(0x12)),
    }
}

fn profile() -> NamespaceProfileRef {
    NamespaceProfileRef {
        profile_id: tid(0x09),
        profile_version: ProfileVersion::new(3).unwrap(),
        trust_class: TrustClass::TrustedInfrastructure,
    }
}

fn bucket_ctx(b: u8) -> BucketContext {
    BucketContext {
        bucket: tid(b),
        bucket_generation: BucketGeneration::new(1).unwrap(),
        pipeline_generation: PipelineGeneration::new(1).unwrap(),
        deduplication: Selection::None,
        compression: Selection::None,
        encryption: BucketEncryptionSummary {
            id: tid(0x0E),
            mode: EncryptionSummary::None,
            security_domain: tid(0x0F),
        },
    }
}

fn lb_authority(n: u8) -> AuthenticatedNamespaceAuthority {
    AuthenticatedNamespaceAuthority::for_test(
        ns(n),
        Some(endpoint()),
        principal(0x08),
        profile(),
        PolicyGeneration::new(4).unwrap(),
        StorageFormatVersion(1),
        NamespaceEpoch::new(1).unwrap(),
    )
}

/// The lb's claim for namespace `n`, bucket `b`, key `key`, request `req`, as it crossed the wire.
fn lb_claim_for(n: u8, b: u8, key: &[u8], req: u8) -> ContextClaim {
    lb_claim_ranged(n, b, key, req, ByteRange::new(0, 1024))
}

/// `lb_claim_for` with its authorized range; B3's unresolved GET has none (the lb does not know the length).
fn lb_claim_ranged(
    n: u8,
    b: u8,
    key: &[u8],
    req: u8,
    authorized_range: Option<ByteRange>,
) -> ContextClaim {
    let parts = RequestParts {
        request_id: tid(req),
        target_scope: ns(n),
        operation: OperationCode(21),
        access: AccessClass::Read,
        bucket: Some(OwnedBucket {
            scope: BucketScope {
                ns: ns(n),
                bucket: tid(b),
            },
            context: bucket_ctx(b),
        }),
        object: Some(ObjectTarget::Unresolved {
            key: ObjectKey::from_wire_bytes(key).unwrap(),
            selector: PublicVersionSelector::Current,
        }),
        authorized_range,
        writer: None,
        placement: None,
        deadline: Deadline::after(Instant::now(), Duration::from_secs(5)),
    };
    let ctx = mint_request_context(&lb_authority(n), &lb_service(), parts).unwrap();
    ContextClaim::from_cbe_slice(&ctx.to_claim().to_cbe_vec()).unwrap()
}

fn lb_claim(n: u8) -> ContextClaim {
    lb_claim_for(n, BUCKET, KEY, REQUEST)
}

// ---- the storage side ----

/// Where a version is: (scope, bucket, key, generation).
type VersionAt = (NamespaceScope, BucketId, Vec<u8>, InternalGenerationId);

#[derive(Default)]
struct MapAuthority {
    admissions: HashMap<ServiceInstanceRef, AdmissionRef>,
    namespaces: HashMap<NamespaceScope, LiveNamespace>,
    endpoints: HashMap<(NamespaceScope, EndpointId), EndpointGeneration>,
    buckets: HashMap<(NamespaceScope, BucketId), BucketContext>,
    guards: HashMap<(NamespaceScope, BucketId), [u8; 16]>,
    fail_guard: bool,
    /// D9-3b: set after an admission to answer every later guard read with this (a moved digest, a policy change, or
    /// a failed read), so a test sees whether the `PUBLISH` re-run reads the guard live.
    guard_after: Mutex<Option<Result<[u8; 16], ReadFailed>>>,
    /// The versions row w reads: (scope, bucket, key, generation) to the version's kind and commit. Behind a mutex so a
    /// test can commit a version after an admission (plan §6.2).
    versions: Mutex<HashMap<VersionAt, (VersionKind, CommitId)>>,
    fail_versions: bool,
    /// B3: the verdict of an unresolved GET's guard re-read (`None`: no re-read owed, `Ok(true)`).
    guards_live: Option<Result<bool, ReadFailed>>,
    reads: AtomicUsize,
}

impl MapAuthority {
    fn read(&self) {
        self.reads.fetch_add(1, Ordering::Relaxed);
    }
}

impl LiveAuthority for MapAuthority {
    fn admission(&self, s: &ServiceInstanceRef) -> Option<AdmissionRef> {
        self.read();
        self.admissions.get(s).copied()
    }
    fn namespace(&self, s: &NamespaceScope) -> Option<LiveNamespace> {
        self.read();
        self.namespaces.get(s).copied()
    }
    fn endpoint(&self, s: &NamespaceScope, e: EndpointId) -> Option<EndpointGeneration> {
        self.read();
        self.endpoints.get(&(*s, e)).copied()
    }
    fn bucket(&self, s: &NamespaceScope, b: BucketId) -> Option<BucketContext> {
        self.read();
        self.buckets.get(&(*s, b)).cloned()
    }
}

impl ExecAuthority for MapAuthority {
    fn guard_digest(&self, s: &NamespaceScope, b: BucketId) -> Result<[u8; 16], ReadFailed> {
        self.read();
        if self.fail_guard {
            return Err(ReadFailed);
        }
        if let Some(after) = *self.guard_after.lock().unwrap() {
            return after;
        }
        self.guards.get(&(*s, b)).copied().ok_or(ReadFailed)
    }
    fn guards_live(&self) -> Result<bool, ReadFailed> {
        self.guards_live.unwrap_or(Ok(true))
    }
    fn writer_fence(
        &self,
        _: &NamespaceScope,
        _: BucketId,
        _: &ObjectKey,
    ) -> Result<Option<FencingCounter>, ReadFailed> {
        self.read();
        Ok(None)
    }
    fn version_at(
        &self,
        s: &NamespaceScope,
        b: BucketId,
        key: &ObjectKey,
        generation: InternalGenerationId,
    ) -> Result<Option<CommitId>, ReadFailed> {
        self.read();
        if self.fail_versions {
            return Err(ReadFailed);
        }
        // a version of any kind answers (an object or a delete marker, plan §6.1)
        let versions = self.versions.lock().map_err(|_| ReadFailed)?;
        Ok(versions
            .get(&(*s, b, key.as_bytes().to_vec(), generation))
            .map(|(_, commit)| *commit))
    }
}

impl MapAuthority {
    /// Records a committed version of `kind` at (`n`, bucket 14, "k", `generation`).
    fn commit_version(&self, n: u8, generation: u8, kind: VersionKind) {
        self.versions.lock().unwrap().insert(
            (
                ns(n),
                tid(BUCKET),
                KEY.to_vec(),
                InternalGenerationId::from_bytes(raw(generation)).unwrap(),
            ),
            (kind, CommitId::from_bytes([0xC0; 16]).unwrap()),
        );
    }
}

fn add_bucket(m: &mut MapAuthority, n: u8, b: u8) {
    m.buckets.insert((ns(n), tid(b)), bucket_ctx(b));
    m.guards.insert((ns(n), tid(b)), [0x11; 16]);
}

/// Current authority for namespaces A and B, each owning bucket 14 (same ID, same key "k").
fn live() -> MapAuthority {
    let mut m = MapAuthority::default();
    m.admissions
        .insert(lb_service().issuer, lb_service().admission);
    for n in [A, B] {
        m.namespaces.insert(
            ns(n),
            LiveNamespace {
                profile: profile(),
                policy_generation: PolicyGeneration::new(4).unwrap(),
                storage_format: StorageFormatVersion(1),
                namespace_epoch: NamespaceEpoch::new(1).unwrap(),
            },
        );
        m.endpoints
            .insert((ns(n), endpoint().endpoint), endpoint().generation);
        add_bucket(&mut m, n, BUCKET);
    }
    m
}

fn live_with(f: impl FnOnce(&mut MapAuthority)) -> MapAuthority {
    let mut m = live();
    f(&mut m);
    m
}

fn worker() -> ServiceInstanceRef {
    ServiceInstanceRef {
        node: tid(0x05),
        role: ServiceRole::Storage,
    }
}

fn local() -> LocalExec {
    LocalExec {
        instance: InstanceRef {
            id: tid(0x28),
            generation: InstanceGeneration::new(3).unwrap(),
        },
        service: LocalService {
            issuer: worker(),
            admission: AdmissionRef {
                admission: tid(0x0A),
                generation: AdmissionGeneration::new(2).unwrap(),
                service: worker(),
            },
        },
        device_context_digest: v("device-context-digest").try_into().unwrap(),
    }
}

fn session_key() -> SessionCapKey {
    SessionCapKey::new(77, [0x5A; 32])
}

fn negotiated() -> FeatureSet {
    FeatureSet::default()
        .with(Feature::CORE_V1)
        .with(Feature::TRANSPORT_LOCAL_OWNED)
        .with(Feature::PERMIT_SHA256)
}

/// The admission fixture's session also negotiated bit 12 (OD-RPC-15 (b)); an envelope requires it only when its
/// credit is `ReserveInline`.
fn negotiated_admit() -> FeatureSet {
    negotiated().with(Feature::EXEC_RESERVE_INLINE)
}

fn scope_wire(n: u8) -> proto::EnvelopeScope {
    proto::EnvelopeScope {
        tenant: raw(0x01).to_vec(),
        namespace: raw(n).to_vec(),
        profile_id: raw(0x09).to_vec(),
        profile_version: 3,
        policy_generation: 4,
        namespace_epoch: 1,
        storage_format_version: 1,
    }
}

fn ids(attempt: u32) -> proto::RequestIds {
    proto::RequestIds {
        request_id: raw(REQUEST).to_vec(),
        route_attempt: attempt,
        delegation_depth: 1,
        commit_id: vec![],
    }
}

fn wrap(n: u8, attempt: u32, body: Body, method: u32) -> proto::Envelope {
    proto::Envelope {
        service: nv_stx_rpc::exec::service::EXEC,
        method,
        required: Some(negotiated().into()),
        ids: Some(ids(attempt)),
        scope: Some(scope_wire(n)),
        budget_ms: BUDGET_MS,
        trace: vec![0xAA; 32],
        config_generation: 1,
        ext: vec![],
        body: Some(body),
    }
}

fn plan(read: bool) -> px::TransportPlan {
    px::TransportPlan {
        kind: nv_stx_rpc::exec::TRANSPORT_LOCAL_IPC,
        protection: nv_stx_rpc::exec::PROTECTION_LOCAL_PROCESS,
        suite: 0,
        window_size: 1 << 20,
        initial_window_credits: 8,
        class: 0x0401,
        digest_alg: nv_stx_rpc::exec::DIGEST_SHA256,
        release_token: if read { vec![0x55; 32] } else { vec![] },
    }
}

fn dispatch(claim: &ContextClaim, token: Vec<u8>, grant: u64, put: bool) -> px::Dispatch {
    let kind = if put {
        px::target_identity::Kind::Put(px::PutTarget {
            bucket: raw(BUCKET).to_vec(),
            key: KEY.to_vec(),
            declared_len: Some(5),
            // SEAM-08 INV-RPC-37: a valid lb-minted generation (16 bytes, not all zeros), so the PUT passes
            // validate_target and reaches admission rather than BadId (the PUT tests below set their own)
            generation: vec![0x5A; 16],
            ..px::PutTarget::default()
        })
    } else {
        px::target_identity::Kind::Read(px::ReadTarget {
            bucket: raw(BUCKET).to_vec(),
            key: KEY.to_vec(),
            generation: raw(GEN).to_vec(),
            range: None,
            ..px::ReadTarget::default()
        })
    };
    px::Dispatch {
        op: vec![1; 40],
        context: claim.to_cbe_vec(),
        capability: token,
        capability_id: raw(CAP).to_vec(),
        evidence: Some(px::OriginalRequestEvidence {
            method: b"GET".to_vec(),
            host: b"bk.s3.example".to_vec(),
            raw_path: b"/k".to_vec(),
            raw_query: vec![],
            signed_header_names: vec![b"host".to_vec()],
            signed_header_values: vec![b"bk.s3.example".to_vec()],
            credential_scope: b"20261104/us-east-1/s3/aws4_request".to_vec(),
        }),
        pins: Some(px::PinnedGenerations {
            bucket_pipeline: 1,
            provider_profile: 3,
            policy: 4,
            binding: 1,
            placement: 1,
            topology: 1,
            configuration: 1,
            namespace_epoch: 1,
            lock_policy: None,
            writer_fence: vec![],
        }),
        target: Some(px::TargetIdentity { kind: Some(kind) }),
        credit: Some(px::CreditRef {
            kind: Some(px::credit_ref::Kind::GrantId(grant)),
        }),
        transport: Some(plan(!put)),
        route: Some(px::RouteDecisionRecord {
            attempt: 1,
            chosen: Some(proto::InstanceRef {
                instance_id: raw(0x28).to_vec(),
                generation: 3,
            }),
            reason: 1,
            band_floor_us: 10,
            band_ceiling_us: 11,
            candidates_considered: 1,
            fallback: 0,
        }),
        // (0.14) A valid PolicyGuardSet (SEAM-08 §3.28), so the Dispatch passes validate_dispatch and reaches
        // admission; storage's re-read of the set at step 6 is E3's (lane nv-stx5), not this fixture's
        policy_guards: nv_stx_types::PolicyGuardSet::new(vec![(
            nv_stx_types::PolicyGuardKey::NsPolicy { stripe: 0 },
            core::num::NonZeroU64::MIN,
        )])
        .expect("one pair")
        .to_cbe_vec(),
        early_windows: 0,
    }
}

/// A GET in namespace `n` with its own claim and token `token`, spending `grant`.
pub(crate) fn get(n: u8, token: &str, grant: u64) -> proto::Envelope {
    get_with(n, &lb_claim(n), v(token), grant)
}

fn get_with(n: u8, claim: &ContextClaim, token: Vec<u8>, grant: u64) -> proto::Envelope {
    wrap(
        n,
        1,
        Body::Dispatch(dispatch(claim, token, grant, false)),
        nv_stx_rpc::exec::method::DISPATCH,
    )
}

fn dmut(e: &mut proto::Envelope) -> &mut px::Dispatch {
    match e.body.as_mut() {
        Some(Body::Dispatch(d)) => d,
        _ => panic!("a Dispatch envelope"),
    }
}

fn target(e: &mut proto::Envelope) -> &mut px::ReadTarget {
    match dmut(e).target.as_mut().and_then(|t| t.kind.as_mut()) {
        Some(px::target_identity::Kind::Read(r)) => r,
        _ => panic!("a Read target"),
    }
}

/// Moves the envelope to route attempt `a` (ids and route record together, as validate_dispatch requires).
fn set_attempt(e: &mut proto::Envelope, a: u32) {
    e.ids.as_mut().unwrap().route_attempt = a;
    dmut(e).route.as_mut().unwrap().attempt = a;
}

struct Fx {
    s: ExecSession,
    t0: Instant,
    credits: Arc<WorkerCredits>,
    executions: Arc<Executions>,
    live: Option<Arc<MapAuthority>>,
}

struct Spec {
    peer: Vec<u8>,
    live: Option<MapAuthority>,
    local: LocalExec,
    key: SessionCapKey,
    limits: ExecLimits,
    credits: Option<Arc<WorkerCredits>>,
    executions: Option<Arc<Executions>>,
    permit_key: PermitKey,
}

fn spec() -> Spec {
    Spec {
        peer: vec![A, B],
        live: Some(live()),
        local: local(),
        key: session_key(),
        limits: ExecLimits::default(),
        credits: None,
        executions: None,
        permit_key: permit_key(),
    }
}

/// The session's permit key: a published test vector (`d93_put_permit_ref.py`), never a real key.
fn permit_key() -> PermitKey {
    PermitKey::new(
        [0x60; 16],
        core::num::NonZeroU64::new(7).unwrap(),
        [0x6B; 32],
    )
}

impl Fx {
    fn from(sp: Spec) -> Self {
        let t0 = Instant::now();
        let credits = sp
            .credits
            .unwrap_or_else(|| Arc::new(WorkerCredits::standard()));
        let executions = sp.executions.unwrap_or_else(|| Arc::new(Executions::new()));
        let live = sp.live.map(Arc::new);
        let peer = AuthenticatedPeer::for_test(
            lb_service().issuer,
            sp.peer.iter().map(|n| ns(*n)).collect(),
        );
        let s = ExecSession::new(SessionParts {
            peer,
            cap_key: sp.key,
            permit_key: sp.permit_key,
            local: sp.local,
            credits: credits.clone(),
            executions: executions.clone(),
            epoch: t0,
            limits: sp.limits,
        });
        Self {
            s,
            t0,
            credits,
            executions,
            live,
        }
    }

    fn std() -> Self {
        Self::from(spec())
    }

    fn at(&self, ms: u64) -> Instant {
        self.t0 + Duration::from_millis(ms)
    }

    fn reserve_class(
        &mut self,
        n: u8,
        attempt: u32,
        op_class: u32,
        at: Instant,
    ) -> Result<px::CreditGrant, Refused> {
        self.reserve_allocated(n, attempt, op_class, at, None)
    }

    /// [`Fx::reserve_class`] on a worker whose open pools answer `allocated` for the namespace (S6.29-AIS-L1 option C;
    /// `None`: no data path open).
    fn reserve_allocated(
        &mut self,
        n: u8,
        attempt: u32,
        op_class: u32,
        at: Instant,
        allocated: Option<bool>,
    ) -> Result<px::CreditGrant, Refused> {
        let env = wrap(
            n,
            attempt,
            Body::ReserveCredits(px::ReserveCredits {
                op_class,
                est_bytes: 0,
                est_cpu_us: 0,
                namespace: raw(n).to_vec(),
            }),
            nv_stx_rpc::exec::method::RESERVE_CREDITS,
        );
        let Ok(ExecRequest::ReserveCredits(r)) = validate_envelope(&env, negotiated()) else {
            panic!("a valid ReserveCredits");
        };
        // D37 item 4: a reservation reads no authority; only the Dispatch does
        self.s.reserve_credits(&env, r, at, |_| allocated)
    }

    fn reserve(&mut self, n: u8, attempt: u32, at: Instant) -> u64 {
        self.reserve_class(n, attempt, 1, at).unwrap().grant_id
    }

    fn admit(&mut self, env: &proto::Envelope, at: Instant) -> Result<Admission, Refused> {
        let req = validate_envelope(env, negotiated_admit()).expect("structurally valid");
        let ExecRequest::Dispatch(d, kind) = req else {
            panic!("a Dispatch");
        };
        let live = self.live.clone();
        let source: AuthoritySource<'_> = live.as_deref().map(|l| l as &dyn ExecAuthority);
        admit(&mut self.s, source, env, d, kind, at)
    }

    fn reads(&self) -> usize {
        self.live
            .as_ref()
            .map_or(0, |l| l.reads.load(Ordering::Relaxed))
    }

    /// The authority one call reads (D9 E3: passed per call, never kept on the session); `None` with no live double.
    fn source(&self) -> AuthoritySource<'_> {
        self.live.as_deref().map(|l| l as &dyn ExecAuthority)
    }
}

/// The standard GET in namespace A, with a grant reserved at t0.
fn ready() -> (Fx, proto::Envelope) {
    let mut fx = Fx::std();
    let g = fx.reserve(A, 1, fx.t0);
    (fx, get(A, "token-get-a", g))
}

#[track_caller]
fn admitted(r: Result<Admission, Refused>) -> Admitted {
    match r {
        Ok(Admission::New(a)) => *a,
        Ok(Admission::Duplicate(k)) => panic!("duplicate {k:?}"),
        Err(e) => panic!("refused: {e:?}"),
    }
}

#[track_caller]
fn deny(
    r: Result<Admission, Refused>,
    check: AdmitCheck,
    status: RpcStatus,
    code: ErrorCode,
) -> Refused {
    let e = match r {
        Err(e) => e,
        Ok(a) => panic!("admitted: {a:?}"),
    };
    assert_eq!(
        (e.check, e.status, e.error.code()),
        (check, status, code),
        "{e:?}"
    );
    // a refusal carries no params (SEAM-20 INV-ERR-05, INV-ERR-06)
    let status = e.to_response().error.unwrap();
    assert!(status.params.is_empty());
    e
}

fn wire(e: &Refused) -> Vec<u8> {
    e.to_response().encode_to_vec()
}

#[track_caller]
fn concealed_at(r: Result<Admission, Refused>, check: AdmitCheck) -> Refused {
    deny(r, check, RpcStatus::NamespaceMismatch, dm::DM_OWNERSHIP)
}

// =====================================================================================================================
// PRESERVE
// =====================================================================================================================

/// The oracle and the code agree on the holder's device context digest (SEAM-14 §3.15), so the tokens below are bound
/// to this worker by an independent computation.
#[test]
fn the_oracle_device_digest_matches_the_code() {
    assert_eq!(
        device_context_digest(&tid(0x05), &tid(0x06), &[7u8; 32]).to_vec(),
        v("device-context-digest")
    );
}

/// PRESERVE (plan §6): a consistent GET is admitted. The minted context is the lb's in every field the claim carries,
/// with this storage instance as issuer and admission and the deadline from the envelope budget; the grant is
/// consumed and the dedupe entry recorded.
#[test]
fn preserve_a_consistent_get_is_admitted() {
    let (mut fx, env) = ready();
    let at = fx.at(1);
    let a = admitted(fx.admit(&env, at));
    let lb = lb_claim(A);
    let ctx = &a.ctx;
    assert_eq!(*ctx.scope(), lb.scope);
    assert_eq!(ctx.endpoint(), lb.endpoint.as_ref());
    assert_eq!(*ctx.profile(), lb.profile);
    assert_eq!(ctx.policy_generation(), lb.policy_generation);
    assert_eq!(*ctx.principal(), lb.principal);
    assert_eq!(ctx.operation(), lb.operation);
    assert_eq!(ctx.access(), lb.access);
    assert_eq!(ctx.bucket(), lb.bucket.as_ref());
    assert_eq!(ctx.object().map(ObjectTargetClaim::of), lb.object.clone());
    assert_eq!(ctx.authorized_range(), lb.authorized_range.as_ref());
    assert_eq!(ctx.request_id(), lb.request_id);
    assert_eq!(ctx.issuer(), worker());
    assert_eq!(*ctx.admission(), local().service.admission);
    assert_eq!(
        ctx.deadline(),
        Deadline::from_wire(RemainingBudget::from_millis(BUDGET_MS).unwrap(), at)
    );
    assert_eq!(a.capability.header().capability_id.as_bytes(), &raw(CAP));
    assert_eq!(
        a.target,
        AdmittedTarget::Read {
            generation: InternalGenerationId::from_bytes(raw(GEN)).unwrap().into()
        }
    );
    assert_eq!(
        a.dedupe,
        DedupeKey {
            request_id: raw(REQUEST),
            route_attempt: 1
        }
    );
    assert_eq!(fx.s.dedupe_len(), 1);
    // the grant is consumed: it cannot be redeemed again, and it holds its slot while the operation runs
    let session = fx.s.session.unwrap();
    let what = GrantFor {
        scope: ns(A),
        class: CreditClass::Read,
        request_id: raw(REQUEST),
        route_attempt: 1,
    };
    assert!(fx.credits.redeem(session, a.grant.id(), what, at).is_err());
    assert_eq!(fx.credits.live(at), 1);
}

/// Diagnostics only (the `ERR_RESERVE_EXHAUSTED` WARN): each credit refusal names the rule that refused and the table's
/// occupancy, and the answer is unchanged (a refused redemption is still refused, a declined reservation still
/// `Overload`).
#[test]
fn a_credit_refusal_names_its_rule_and_the_tables_occupancy() {
    let credits = Arc::new(WorkerCredits::new(2, credits::GRANT_TTL));
    let t0 = Instant::now();
    let s1 = credits.open_session().unwrap();
    let s2 = credits.open_session().unwrap();
    let what = |class, route_attempt| GrantFor {
        scope: ns(A),
        class,
        request_id: raw(REQUEST),
        route_attempt,
    };
    let read = what(CreditClass::Read, 1);
    let g = credits.reserve(s1, read, t0).unwrap();
    let why = |r: Result<(), CreditMiss>| r.unwrap_err().why;
    assert_eq!(
        why(credits.redeem(s1, g.grant_id + 100, read, t0)),
        "unknown_grant"
    );
    assert_eq!(
        why(credits.redeem(s2, g.grant_id, read, t0)),
        "other_session"
    );
    let wrong = credits
        .redeem(s1, g.grant_id, what(CreditClass::Write, 1), t0)
        .unwrap_err();
    assert_eq!(
        (wrong.why, wrong.grant_class),
        ("terms.class", Some(CreditClass::Read))
    );
    assert_eq!(
        why(credits.redeem(s1, g.grant_id, read, t0 + credits::GRANT_TTL)),
        "expired"
    );
    // none of the refusals spent it
    assert_eq!(credits.redeem(s1, g.grant_id, read, t0), Ok(()));
    let again = credits.redeem(s1, g.grant_id, read, t0).unwrap_err();
    assert_eq!(
        (again.why, again.running, again.unused, again.capacity),
        ("consumed", 1, 0, 2)
    );
    // a second reservation fills the table; a third is declined Overload, as before, named `table_full`
    credits.reserve(s1, what(CreditClass::Read, 2), t0).unwrap();
    let full = credits
        .reserve(s1, what(CreditClass::Read, 3), t0)
        .unwrap_err();
    assert_eq!(full.decline, Decline::Overload);
    assert_eq!(
        (full.miss.why, full.miss.running, full.miss.unused),
        ("table_full", 1, 1)
    );
    let other = credits
        .reserve(s1, what(CreditClass::Write, 2), t0)
        .unwrap_err();
    assert_eq!(
        (other.decline, other.miss.why),
        (Decline::Overload, "key_other_terms")
    );
    assert_eq!(credits.miss_now("no_session", t0).why, "no_session");
}

/// SEAM-18 §3.4 (WARN only rate-limited, with a `suppressed` count): the first 32 events of a site are logged, then the
/// 64th, 128th, 256th ..., each with the events skipped since the previous logged one.
#[test]
fn the_warn_gate_logs_the_first_events_then_powers_of_two_with_the_skipped_count() {
    let gate = WarnGate::new();
    let logged: Vec<(u64, u64)> = (0..300).filter_map(|_| gate.tick()).collect();
    let first: Vec<(u64, u64)> = (1..=32).map(|n| (n, 0)).collect();
    assert_eq!(logged[..32], first[..]);
    assert_eq!(logged[32..], [(64, 31), (128, 63), (256, 127)]);
}

/// SEAM-08 L860 (T1 dry run 5): a redeemed grant is its operation's slot. It holds the slot past the grant's TTL while
/// the operation runs (refused: another reservation on a full table), and frees it the moment the operation ends
/// (allowed: the next reservation), not a TTL later.
#[test]
fn a_redeemed_grant_holds_its_slot_until_its_operation_ends() {
    let credits = Arc::new(WorkerCredits::new(1, credits::GRANT_TTL));
    let mut fx = Fx::from(Spec {
        credits: Some(credits.clone()),
        ..spec()
    });
    let g = fx.reserve(A, 1, fx.t0);
    let running = admitted(fx.admit(&get(A, "token-get-a", g), fx.at(1)));
    let long_after = fx.t0 + credits::GRANT_TTL * 30;
    assert_eq!(
        credits.live(long_after),
        1,
        "a running operation keeps its slot"
    );
    let e = fx.reserve_class(A, 2, 1, long_after).unwrap_err();
    assert_eq!(
        (e.status, e.error.code()),
        (RpcStatus::DeclinedOverload, err::ERR_RESERVE_EXHAUSTED)
    );
    drop(running);
    assert_eq!(
        credits.live(fx.at(2)),
        0,
        "the ended operation freed its slot"
    );
    assert!(fx.reserve_class(A, 2, 1, fx.at(2)).is_ok());
}

/// OD-RPC-15 (b), bit 12 (XO GO, 7 November 2026). DENY: with the one-slot table held by another session's grant, a
/// GET Dispatch whose credit is `ReserveInline` is declined at check e, `DECLINED_OVERLOAD` (`ERR_RESERVE_EXHAUSTED`)
/// before any execution, and takes no slot. PRESERVE: once the slot is free the same Dispatch is admitted with no
/// `ReserveCredits` first, holds the one slot while it runs, and frees it when it ends.
#[test]
fn an_inline_reservation_is_admitted_and_bounded_like_a_grant() {
    let credits = Arc::new(WorkerCredits::new(1, credits::GRANT_TTL));
    let mut fx = Fx::from(Spec {
        credits: Some(credits.clone()),
        ..spec()
    });
    let mut other = Fx::from(Spec {
        credits: Some(credits.clone()),
        ..spec()
    });
    let mut env = get(A, "token-get-a", 1);
    env.required = Some(negotiated_admit().into());
    dmut(&mut env).credit = Some(px::CreditRef {
        kind: Some(px::credit_ref::Kind::ReserveInline(px::ReserveInline {})),
    });
    // DENY
    other.reserve(A, 7, other.t0);
    assert_eq!(credits.live(fx.at(1)), 1);
    deny(
        fx.admit(&env, fx.at(1)),
        AdmitCheck::Credit,
        RpcStatus::DeclinedOverload,
        err::ERR_RESERVE_EXHAUSTED,
    );
    assert_eq!(
        credits.live(fx.at(1)),
        1,
        "a declined inline reservation takes no slot"
    );
    // PRESERVE: the other session ends and its grant goes back
    drop(other);
    assert_eq!(credits.live(fx.at(2)), 0);
    let running = admitted(fx.admit(&env, fx.at(2)));
    assert_eq!(
        credits.live(fx.at(3)),
        1,
        "the inline reservation is the running operation's slot"
    );
    // the same Dispatch again (nv-stx's condition): the §3.9 dedupe answer, never an overload decline and no slot
    assert!(
        matches!(fx.admit(&env, fx.at(3)), Ok(Admission::Duplicate(_))),
        "a repeated inline Dispatch is a Duplicate"
    );
    assert_eq!(credits.live(fx.at(3)), 1);
    drop(running);
    assert_eq!(credits.live(fx.at(4)), 0, "the ended operation freed it");
}

/// PRESERVE (SEAM-08 §3.9): the same (request, attempt) reserves the same grant again; another attempt gets its own.
#[test]
fn preserve_a_repeated_reserve_returns_the_same_grant() {
    let mut fx = Fx::std();
    let first = fx.reserve_class(A, 1, 1, fx.t0).unwrap();
    let again = fx.reserve_class(A, 1, 1, fx.at(5)).unwrap();
    assert_eq!(first, again);
    assert_eq!((first.credits, first.ttl_ms), (1, 2_000));
    let other = fx.reserve(A, 2, fx.at(5));
    assert_ne!(other, first.grant_id);
    // DENY: the same (request, attempt) with other terms is never a second grant (another namespace, another class)
    let e = fx.reserve_class(B, 1, 1, fx.at(6)).unwrap_err();
    assert_eq!(
        (e.status, e.error.code()),
        (RpcStatus::DeclinedOverload, err::ERR_RESERVE_EXHAUSTED)
    );
    let e = fx.reserve_class(A, 1, 2, fx.at(6)).unwrap_err();
    assert_eq!(e.status, RpcStatus::DeclinedOverload);
}

/// PRESERVE: two namespaces holding the same bucket ID and key, the peer authorized for both: each GET is admitted
/// under its own scope (D9-1 plan §6, "Two namespaces, same key").
#[test]
fn preserve_two_namespaces_with_the_same_key_each_admit_their_own() {
    let mut fx = Fx::std();
    let ga = fx.reserve(A, 1, fx.t0);
    let gb = fx.reserve(B, 2, fx.t0);
    let a = admitted(fx.admit(&get(A, "token-get-a", ga), fx.at(1)));
    let mut eb = get(B, "token-get-b", gb);
    set_attempt(&mut eb, 2);
    let b = admitted(fx.admit(&eb, fx.at(2)));
    assert_eq!(*a.ctx.scope(), ns(A));
    assert_eq!(*b.ctx.scope(), ns(B));
    assert_eq!(fx.s.dedupe_len(), 2);
}

/// SEAM-14 INV-AUZ-42: the session's diagnostics show no key material.
#[test]
fn debug_shows_no_key() {
    let fx = Fx::std();
    let shown = format!("{:?}", fx.s);
    assert!(
        !shown.to_lowercase().contains("5a, 5a") && !shown.contains("90, 90"),
        "{shown}"
    );
    // D9-3b: nor the permit key's 32 bytes (6B), whose Debug is redacted
    assert!(
        !shown.to_lowercase().contains("6b, 6b") && !shown.contains("107, 107"),
        "{shown}"
    );
}

// =====================================================================================================================
// DENY, one group per check (plan §6 table)
// =====================================================================================================================

/// Check 0: no authority source refuses first, before the claim is decoded or a grant spent.
#[test]
fn deny_0_no_authority_refuses_before_anything() {
    let mut fx = Fx::from(Spec {
        live: None,
        ..spec()
    });
    let mut env = get(A, "token-get-a", 1);
    dmut(&mut env).context = vec![0xFF; 8];
    deny(
        fx.admit(&env, fx.at(1)),
        AdmitCheck::Authority,
        RpcStatus::AuthorityUnavailable,
        md::MD_AUTHORITY_UNAVAILABLE,
    );
}

/// D37 item 4 (XO ruling (a), condition 1): with no authority source, a reservation is granted (a local credit, no
/// metadata read), its `Dispatch` is refused at row 0 before any work, and the grant it names goes back to the table at
/// once (never redeemed: the refusal releases it). A Dispatch naming another session's grant releases nothing.
#[test]
fn deny_0_a_reserved_dispatch_is_refused_and_its_credit_returns() {
    let credits = Arc::new(WorkerCredits::new(4, credits::GRANT_TTL));
    let mut fx = Fx::from(Spec {
        live: None,
        credits: Some(credits.clone()),
        ..spec()
    });
    let mut other = Fx::from(Spec {
        live: None,
        credits: Some(credits.clone()),
        ..spec()
    });
    // PRESERVE: the reservation is granted with metadata down
    let g = fx.reserve(A, 1, fx.t0);
    let foreign = other.reserve(A, 1, other.t0);
    assert_eq!(credits.live(fx.t0), 2);
    // DENY: its Dispatch is refused first, at row 0, and its credit returns to the table at once
    let env = get(A, "token-get-a", g);
    deny(
        fx.admit(&env, fx.at(1)),
        AdmitCheck::Authority,
        RpcStatus::AuthorityUnavailable,
        md::MD_AUTHORITY_UNAVAILABLE,
    );
    assert_eq!(
        credits.live(fx.at(1)),
        1,
        "the refused Dispatch's grant is back"
    );
    // DENY: a Dispatch naming another session's grant is refused and leaves that grant alone
    let env = get(A, "token-get-a", foreign);
    deny(
        fx.admit(&env, fx.at(2)),
        AdmitCheck::Authority,
        RpcStatus::AuthorityUnavailable,
        md::MD_AUTHORITY_UNAVAILABLE,
    );
    assert_eq!(
        credits.live(fx.at(2)),
        1,
        "another session's grant is untouched"
    );
    // and an unused grant still expires after GRANT_TTL
    assert_eq!(credits.live(other.t0 + credits::GRANT_TTL), 0);
}

/// D37 item 4 (XO condition 2): with metadata down, a peer's reserve-then-Dispatch loop never holds credits (each
/// refused Dispatch returns its grant), and bare reservations without a Dispatch stop at the table's bound
/// (`DECLINED_OVERLOAD`, never an eviction) and expire after `GRANT_TTL`.
#[test]
fn deny_0_reservations_with_metadata_down_stay_bounded() {
    let cap = 8;
    let credits = Arc::new(WorkerCredits::new(cap, credits::GRANT_TTL));
    let mut fx = Fx::from(Spec {
        live: None,
        credits: Some(credits.clone()),
        ..spec()
    });
    let at = fx.at(1);
    // the lb's pattern: reserve, then Dispatch; every one is granted and refused, and nothing accumulates
    for attempt in 1..=u32::try_from(cap * 4).unwrap() {
        let g = fx.reserve(A, attempt, at);
        let mut env = get(A, "token-get-a", g);
        set_attempt(&mut env, attempt);
        deny(
            fx.admit(&env, at),
            AdmitCheck::Authority,
            RpcStatus::AuthorityUnavailable,
            md::MD_AUTHORITY_UNAVAILABLE,
        );
        assert_eq!(credits.live(at), 0);
    }
    // bare reservations (no Dispatch) are bounded by the table and declined past it
    let mut granted = 0;
    for attempt in 1_000..1_000 + u32::try_from(cap * 2).unwrap() {
        match fx.reserve_class(A, attempt, 1, at) {
            Ok(_) => granted += 1,
            Err(e) => assert_eq!(
                (e.check, e.status),
                (AdmitCheck::Credit, RpcStatus::DeclinedOverload)
            ),
        }
        assert!(credits.live(at) <= cap);
    }
    assert_eq!(granted, cap);
    // PRESERVE: past GRANT_TTL the unused grants have expired and a reservation is granted again
    let later = at + credits::GRANT_TTL;
    assert!(fx.reserve_class(A, 5_000, 1, later).is_ok());
    assert_eq!(credits.live(later), 1);
}

/// Check 1: a scope outside the peer's namespaces, and a peer authorized for none (the kernel's form of a `Pool`
/// decision until D9-4), are concealed, before any live read.
#[test]
fn deny_1_scope_outside_the_peer() {
    for peer in [vec![B], vec![]] {
        let mut fx = Fx::from(Spec { peer, ..spec() });
        concealed_at(
            fx.admit(&get(A, "token-get-a", 1), fx.at(1)),
            AdmitCheck::Namespace,
        );
        assert_eq!(fx.reads(), 0, "row 1 runs before any live read");
    }
}

// D9-1's PUT row (every PUT `METHOD_UNSUPPORTED`, XO X7) is replaced by D9-3a's admission; its three properties (no
// live read, no grant spent, row 1 first) are kept for the Put0 row in `deny_put_without_declared_len_is_method_unsupported`
// and `deny_put_row_1_still_first` below.

/// Check a (INV-RPC-24): a foreign `route.chosen` with a token held by this worker is caught by row a alone; the same
/// id at generation + 1 too.
/// CT-RPC-40 (unit part, read half): a GET routed at another instance generation is refused as stale; the write half is
/// `ct_rpc_40_deny_a_put_routed_at_another_instance_generation`.
#[test]
fn deny_a_route_must_name_this_worker() {
    let (mut fx, mut env) = ready();
    dmut(&mut env).route.as_mut().unwrap().chosen = Some(proto::InstanceRef {
        instance_id: raw(0x27).to_vec(),
        generation: 3,
    });
    deny(
        fx.admit(&env, fx.at(1)),
        AdmitCheck::Route,
        RpcStatus::StaleGeneration,
        dm::DM_STALE_GENERATION,
    );
    let (mut fx, mut env) = ready();
    dmut(&mut env)
        .route
        .as_mut()
        .unwrap()
        .chosen
        .as_mut()
        .unwrap()
        .generation = 4;
    deny(
        fx.admit(&env, fx.at(1)),
        AdmitCheck::Route,
        RpcStatus::StaleGeneration,
        dm::DM_STALE_GENERATION,
    );
}

/// CT-RPC-40 (unit part, write half): a PUT routed at another instance generation of this worker is refused as stale
/// at check a, with nothing admitted; the same PUT at the worker's own generation is admitted.
#[test]
fn ct_rpc_40_deny_a_put_routed_at_another_instance_generation() {
    let mut fx = Fx::std();
    let g = reserve_write(&mut fx, A, 1);
    let mut env = put(A, "token-put-stage-a", GEN, Some(3), g);
    dmut(&mut env)
        .route
        .as_mut()
        .unwrap()
        .chosen
        .as_mut()
        .unwrap()
        .generation += 1;
    deny(
        fx.admit(&env, fx.at(1)),
        AdmitCheck::Route,
        RpcStatus::StaleGeneration,
        dm::DM_STALE_GENERATION,
    );
    assert_eq!(fx.s.dedupe_len(), 0);
    // ALLOW: the same PUT at this worker's generation
    let mut fx = Fx::std();
    let g = reserve_write(&mut fx, A, 1);
    admitted(fx.admit(&put(A, "token-put-stage-a", GEN, Some(3), g), fx.at(1)));
}

/// Check c: a stale pinned/envelope epoch is `STALE_GENERATION` at row c; a namespace live authority does not answer
/// is the concealed answer.
#[test]
fn deny_c_epoch_must_be_current() {
    let mut fx = Fx::from(Spec {
        live: Some(live_with(|m| {
            m.namespaces.get_mut(&ns(A)).unwrap().namespace_epoch = NamespaceEpoch::new(2).unwrap();
        })),
        ..spec()
    });
    let g = fx.reserve(A, 1, fx.t0);
    deny(
        fx.admit(&get(A, "token-get-a", g), fx.at(1)),
        AdmitCheck::Epoch,
        RpcStatus::StaleGeneration,
        dm::DM_STALE_GENERATION,
    );
    let mut fx = Fx::from(Spec {
        live: Some(live_with(|m| {
            m.namespaces.remove(&ns(A));
        })),
        ..spec()
    });
    let g = fx.reserve(A, 1, fx.t0);
    concealed_at(
        fx.admit(&get(A, "token-get-a", g), fx.at(1)),
        AdmitCheck::Epoch,
    );
}

/// CT-RPC-40 (unit part, topology half): a PUT and a GET whose `pins.topology` is not the worker's current topology
/// generation (the next one, and another far from it) are refused `STALE_GENERATION` + `DM_STALE_GENERATION` at check
/// t, with nothing admitted; the same requests pinned at the current generation are admitted.
#[test]
fn ct_rpc_40_deny_a_dispatch_pinned_at_another_topology_generation() {
    let current = super::topology_generation().get();
    for other in [current + 1, u64::MAX] {
        // DENY, write: a PUT
        let mut fx = Fx::std();
        let g = reserve_write(&mut fx, A, 1);
        let mut env = put(A, "token-put-stage-a", GEN, Some(3), g);
        dmut(&mut env).pins.as_mut().unwrap().topology = other;
        deny(
            fx.admit(&env, fx.at(1)),
            AdmitCheck::Topology,
            RpcStatus::StaleGeneration,
            dm::DM_STALE_GENERATION,
        );
        assert_eq!(fx.s.dedupe_len(), 0, "{other}: nothing admitted");
        // DENY, new work: a GET
        let (mut fx, mut env) = ready();
        dmut(&mut env).pins.as_mut().unwrap().topology = other;
        deny(
            fx.admit(&env, fx.at(1)),
            AdmitCheck::Topology,
            RpcStatus::StaleGeneration,
            dm::DM_STALE_GENERATION,
        );
        assert_eq!(fx.s.dedupe_len(), 0, "{other}: nothing admitted");
    }
    // ALLOW: the same PUT and GET pinned at the current generation
    let mut fx = Fx::std();
    let g = reserve_write(&mut fx, A, 1);
    let mut env = put(A, "token-put-stage-a", GEN, Some(3), g);
    dmut(&mut env).pins.as_mut().unwrap().topology = current;
    admitted(fx.admit(&env, fx.at(1)));
    let (mut fx, mut env) = ready();
    dmut(&mut env).pins.as_mut().unwrap().topology = current;
    admitted(fx.admit(&env, fx.at(1)));
}

/// Check b0: a truncated claim is `PROTOCOL_VIOLATION` + `DM_MALFORMED_ENCODING`.
#[test]
fn deny_b0_truncated_claim() {
    let (mut fx, mut env) = ready();
    dmut(&mut env).context.pop();
    deny(
        fx.admit(&env, fx.at(1)),
        AdmitCheck::ClaimDecode,
        RpcStatus::ProtocolViolation,
        dm::DM_MALFORMED_ENCODING,
    );
}

#[track_caller]
fn deny_capability(r: Result<Admission, Refused>) -> Refused {
    deny(
        r,
        AdmitCheck::Capability,
        RpcStatus::CapabilityInvalid,
        auz::AUZ_CAPABILITY_INVALID,
    )
}

/// D9-4c (the lb's exec pool; keys, both halves): two sessions, each with its own capability key. The token minted for
/// session A is admitted on A (PRESERVE) and refused on B (DENY), so a pooled lb's token works only on the session it
/// was minted for.
#[test]
fn a_pooled_sessions_token_is_admitted_only_on_its_own_session() {
    let mut a = Fx::from(spec());
    let ga = a.reserve(A, 1, a.t0);
    let ok = admitted(a.admit(&get(A, "token-get-a", ga), a.at(1)));
    assert_eq!(ok.capability.header().capability_id.as_bytes(), &raw(CAP));
    let mut b = Fx::from(Spec {
        key: SessionCapKey::new(77, [0x5B; 32]),
        ..spec()
    });
    let gb = b.reserve(A, 1, b.t0);
    deny_capability(b.admit(&get(A, "token-get-a", gb), b.at(1)));
}

fn flip_tag(env: &mut proto::Envelope) {
    let token = &mut dmut(env).capability;
    let last = token.len() - 1;
    token[last] ^= 0x01;
}

/// Check b, step 2: a flipped tag byte (only the MAC can catch it: every field is intact).
#[test]
fn deny_b_flipped_tag_byte() {
    let (mut fx, mut env) = ready();
    flip_tag(&mut env);
    deny_capability(fx.admit(&env, fx.at(1)));
}

/// Check b, step 2: a token from a session with another `cap_key_id`.
#[test]
fn deny_b_another_cap_key_id() {
    let mut fx = Fx::from(Spec {
        key: SessionCapKey::new(78, [0x5A; 32]),
        ..spec()
    });
    let g = fx.reserve(A, 1, fx.t0);
    deny_capability(fx.admit(&get(A, "token-get-a", g), fx.at(1)));
}

/// Check b, step 2: the same `cap_key_id` under another session key.
#[test]
fn deny_b_another_session_key() {
    let mut fx = Fx::from(Spec {
        key: SessionCapKey::new(77, [0x5B; 32]),
        ..spec()
    });
    let g = fx.reserve(A, 1, fx.t0);
    deny_capability(fx.admit(&get(A, "token-get-a", g), fx.at(1)));
}

thread_local! {
    /// The events [`Capture`] saw on this thread, as text.
    static EVENTS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// A tracing subscriber that keeps each event as text in the emitting thread's own buffer, to read the security
/// record. It is the process-wide default ([`captured`]), not a scoped one. Harness: tracing caches each callsite's
/// interest globally, computed under the default of whichever thread registers the callsite first. With only a scoped
/// subscriber, a parallel test that first reaches `refused`'s `warn!` with no subscriber caches it as never, even after
/// `rebuild_interest_cache` (captured on the builder: `LevelFilter::current()` was TRACE before and after `admit`, and
/// no event arrived). With a global default, every thread registers against this subscriber.
struct Capture;

/// Runs `f` with [`Capture`] installed as the global default, and returns its result and the events this thread
/// emitted meanwhile. Each libtest test runs on its own thread, so another test's events never appear here.
pub(crate) fn captured<R>(f: impl FnOnce() -> R) -> (R, String) {
    static INSTALLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let installed =
        *INSTALLED.get_or_init(|| tracing::subscriber::set_global_default(Capture).is_ok());
    assert!(
        installed,
        "harness: another global tracing subscriber is set"
    );
    // a callsite a thread registered before the global default existed is recomputed under it
    tracing::callsite::rebuild_interest_cache();
    EVENTS.with(|e| e.borrow_mut().clear());
    let r = f();
    let events = EVENTS.with(|e| e.borrow_mut().drain(..).collect::<Vec<_>>());
    (r, events.join("\n"))
}

impl tracing::Subscriber for Capture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        struct Text(String);
        impl tracing::field::Visit for Text {
            fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn core::fmt::Debug) {
                self.0.push_str(&format!("{}={v:?} ", f.name()));
            }
        }
        let mut t = Text(format!("{} ", event.metadata().level()));
        event.record(&mut t);
        EVENTS.with(|e| e.borrow_mut().push(t.0));
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// Check b, step 3a: a token for another device is refused with the security-event marker, and the security record
/// is logged with the check, status and marker only (no token, key, bucket or object bytes).
#[test]
fn deny_b_another_device_is_a_security_event_and_is_logged() {
    let mut l = local();
    l.device_context_digest = [0x99; 16];
    let mut fx = Fx::from(Spec { local: l, ..spec() });
    let g = fx.reserve(A, 1, fx.t0);
    let env = get(A, "token-get-a", g);
    let (r, events) = captured(|| fx.admit(&env, fx.at(1)));
    let e = deny_capability(r);
    assert!(e.security_event);
    assert!(
        events.contains("WARN")
            && events.contains("check=Capability")
            && events.contains("security_event=true")
            && events.contains("CAPABILITY_INVALID"),
        "{events}"
    );
    let token_hex: String = v("token-get-a")[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(
        !events.contains(&token_hex) && !events.contains("90, 90"),
        "{events}"
    );
    // PRESERVE: a refusal that is not 3a carries no marker
    let (mut fx, env) = ready();
    let mut env = env;
    target(&mut env).generation = raw(GEN2).to_vec();
    assert!(!deny_capability(fx.admit(&env, fx.at(1))).security_event);
}

/// Check b, step 3b: this worker's instance generation moved on (and the route names it): `STALE_GENERATION` +
/// `AUZ_STALE_GENERATION`.
#[test]
fn deny_b_holder_generation_is_current() {
    let mut l = local();
    l.instance.generation = InstanceGeneration::new(4).unwrap();
    let mut fx = Fx::from(Spec { local: l, ..spec() });
    let g = fx.reserve(A, 1, fx.t0);
    let mut env = get(A, "token-get-a", g);
    dmut(&mut env)
        .route
        .as_mut()
        .unwrap()
        .chosen
        .as_mut()
        .unwrap()
        .generation = 4;
    deny(
        fx.admit(&env, fx.at(1)),
        AdmitCheck::Capability,
        RpcStatus::StaleGeneration,
        auz::AUZ_STALE_GENERATION,
    );
}

/// Check b, step 4: 1 ns past the token's lifetime from first sight is refused; exactly at it, admitted.
#[test]
fn deny_b_one_nanosecond_past_ttl() {
    let (mut fx, env) = ready();
    let first = fx.at(1);
    admitted(fx.admit(&env, first));
    let ttl = Duration::from_millis(30_000);
    let at_ttl = first + ttl;
    let g = fx.reserve(A, 2, at_ttl);
    let mut e2 = get(A, "token-get-a", g);
    set_attempt(&mut e2, 2);
    admitted(fx.admit(&e2, at_ttl));
    let late = at_ttl + Duration::from_nanos(1);
    let g = fx.reserve(A, 3, late);
    let mut e3 = get(A, "token-get-a", g);
    set_attempt(&mut e3, 3);
    deny_capability(fx.admit(&e3, late));
}

/// Check b, step 5: another internal generation than the token binds.
#[test]
fn deny_b_another_generation() {
    let (mut fx, mut env) = ready();
    target(&mut env).generation = raw(GEN2).to_vec();
    deny_capability(fx.admit(&env, fx.at(1)));
}

/// Check b, step 5: another key than the token binds.
#[test]
fn deny_b_another_key() {
    let (mut fx, mut env) = ready();
    target(&mut env).key = b"j".to_vec();
    deny_capability(fx.admit(&env, fx.at(1)));
}

/// Check b: the `Dispatch.capability_id` must be the token's own.
#[test]
fn deny_b_capability_id_is_not_the_tokens() {
    let (mut fx, mut env) = ready();
    dmut(&mut env).capability_id = raw(CAP2).to_vec();
    deny_capability(fx.admit(&env, fx.at(1)));
}

#[track_caller]
fn stale_b(r: Result<Admission, Refused>) -> Refused {
    deny(
        r,
        AdmitCheck::Capability,
        RpcStatus::StaleGeneration,
        auz::AUZ_STALE_GENERATION,
    )
}

/// Check b, step 6: a token bound to another policy generation than current authority's.
#[test]
fn deny_b_stale_policy() {
    let mut fx = Fx::std();
    let g = fx.reserve(A, 1, fx.t0);
    stale_b(fx.admit(&get(A, "token-get-a-policy-other", g), fx.at(1)));
}

/// Check b, step 6: the bucket's guard set changed since the token was minted.
#[test]
fn deny_b_changed_guard_digest() {
    let mut fx = Fx::from(Spec {
        live: Some(live_with(|m| {
            m.guards.insert((ns(A), tid(BUCKET)), [0x12; 16]);
        })),
        ..spec()
    });
    let g = fx.reserve(A, 1, fx.t0);
    stale_b(fx.admit(&get(A, "token-get-a", g), fx.at(1)));
}

/// Check b, step 6: this worker was re-admitted since the token was minted.
#[test]
fn deny_b_stale_holder_admission() {
    let mut l = local();
    l.service.admission.generation = AdmissionGeneration::new(3).unwrap();
    let mut fx = Fx::from(Spec { local: l, ..spec() });
    let g = fx.reserve(A, 1, fx.t0);
    stale_b(fx.admit(&get(A, "token-get-a", g), fx.at(1)));
}

/// Check b, step 6: a failed guard read refuses with `AUTHORITY_UNAVAILABLE` + `AUZ_DEPENDENCY_UNAVAILABLE` (fail
/// closed), never passes.
#[test]
fn deny_b_failed_guard_read() {
    let mut fx = Fx::from(Spec {
        live: Some(live_with(|m| m.fail_guard = true)),
        ..spec()
    });
    let g = fx.reserve(A, 1, fx.t0);
    deny(
        fx.admit(&get(A, "token-get-a", g), fx.at(1)),
        AdmitCheck::Capability,
        RpcStatus::AuthorityUnavailable,
        auz::AUZ_DEPENDENCY_UNAVAILABLE,
    );
}

/// Check b, step 7: a revoked token is refused.
#[test]
fn deny_b_revoked() {
    let (mut fx, env) = ready();
    fx.s.revoked.insert(raw(CAP));
    deny_capability(fx.admit(&env, fx.at(1)));
}

/// Check b, step 4: a full first-seen table refuses a new token rather than evict a live entry.
#[test]
fn deny_b_full_seen_table() {
    let mut fx = Fx::from(Spec {
        limits: ExecLimits {
            seen_entries: 1,
            ..ExecLimits::default()
        },
        ..spec()
    });
    let g = fx.reserve(A, 1, fx.t0);
    admitted(fx.admit(&get(A, "token-get-a", g), fx.at(1)));
    let g = fx.reserve(A, 2, fx.at(2));
    let mut env = get(A, "token-get-a-cap2", g);
    set_attempt(&mut env, 2);
    dmut(&mut env).capability_id = raw(CAP2).to_vec();
    deny_capability(fx.admit(&env, fx.at(2)));
}

/// Check d: the claim's issuer is not the session peer (another lb instance holding the same namespaces).
#[test]
fn deny_d_issuer_is_not_the_peer() {
    let (mut fx, env) = ready();
    fx.s.peer = AuthenticatedPeer::for_test(
        ServiceInstanceRef {
            node: tid(0x40),
            role: ServiceRole::Lb,
        },
        [ns(A), ns(B)].into_iter().collect(),
    );
    concealed_at(fx.admit(&env, fx.at(1)), AdmitCheck::Revalidate);
}

/// Check d: the bucket context moved on (bucket generation) since the lb minted the claim.
#[test]
fn deny_d_stale_bucket_generation() {
    let mut fx = Fx::from(Spec {
        live: Some(live_with(|m| {
            m.buckets
                .get_mut(&(ns(A), tid(BUCKET)))
                .unwrap()
                .bucket_generation = BucketGeneration::new(2).unwrap();
        })),
        ..spec()
    });
    let g = fx.reserve(A, 1, fx.t0);
    deny(
        fx.admit(&get(A, "token-get-a", g), fx.at(1)),
        AdmitCheck::Revalidate,
        RpcStatus::StaleGeneration,
        dm::DM_STALE_GENERATION,
    );
}

/// Check d: a resolved object target is `FAILED` + `DM_UNSUPPORTED_SCHEMA` (the receiver resolves for itself).
#[test]
fn deny_d_resolved_target() {
    let (mut fx, _) = ready();
    let g = fx.reserve(A, 2, fx.t0);
    let mut c = lb_claim(A);
    c.object = Some(ObjectTargetClaim::Resolved {
        selector: PublicVersionSelector::Current,
        resolved: ResolvedVersionClaim {
            object: ObjectIdentity {
                bucket: BucketScope {
                    ns: ns(A),
                    bucket: tid(BUCKET),
                },
                key: ObjectKey::from_wire_bytes(KEY).unwrap(),
            },
            generation: tid(GEN),
            seq: VersionSeq::FIRST,
            public: PublicVersionId::Null,
            kind: VersionKind::DeleteMarker,
            manifest: None,
            logical_length: None,
        },
    });
    let mut env = get_with(A, &c, v("token-get-a"), g);
    set_attempt(&mut env, 2);
    deny(
        fx.admit(&env, fx.at(1)),
        AdmitCheck::Revalidate,
        RpcStatus::Failed,
        dm::DM_UNSUPPORTED_SCHEMA,
    );
}

/// Check d2: envelope A with B's claim and A's token (the peer holds both, so revalidate passes and mints a B
/// context): the row 1 answer.
#[test]
fn deny_d2_claim_scope_is_not_the_envelopes() {
    let (mut fx, _) = ready();
    let g = fx.reserve(A, 2, fx.t0);
    let mut env = get_with(A, &lb_claim(B), v("token-get-a"), g);
    set_attempt(&mut env, 2);
    concealed_at(fx.admit(&env, fx.at(1)), AdmitCheck::ContextBinding);
}

fn deny_d2_claim(claim: &ContextClaim) {
    let mut fx = Fx::from(Spec {
        live: Some(live_with(|m| add_bucket(m, A, 0x15))),
        ..spec()
    });
    let g = fx.reserve(A, 1, fx.t0);
    concealed_at(
        fx.admit(&get_with(A, claim, v("token-get-a"), g), fx.at(1)),
        AdmitCheck::ContextBinding,
    );
}

/// Check d2: the claim names another bucket of the same namespace than the target.
#[test]
fn deny_d2_bucket_is_not_the_claims() {
    deny_d2_claim(&lb_claim_for(A, 0x15, KEY, REQUEST));
}

/// Check d2: the claim names another key than the target.
#[test]
fn deny_d2_key_is_not_the_claims() {
    deny_d2_claim(&lb_claim_for(A, BUCKET, b"j", REQUEST));
}

/// Check d2: the claim belongs to another request than the envelope's ids (plan §3 row d2: fail closed).
#[test]
fn deny_d2_request_is_not_the_claims() {
    deny_d2_claim(&lb_claim_for(A, BUCKET, KEY, 0x0D));
}

/// Check d2: an envelope generation (policy) that is not the minted context's is `STALE_GENERATION`.
#[test]
fn deny_d2_envelope_generation_is_not_the_contexts() {
    let (mut fx, mut env) = ready();
    env.scope.as_mut().unwrap().policy_generation = 5;
    dmut(&mut env).pins.as_mut().unwrap().policy = 5;
    deny(
        fx.admit(&env, fx.at(1)),
        AdmitCheck::ContextBinding,
        RpcStatus::StaleGeneration,
        dm::DM_STALE_GENERATION,
    );
}

/// Check d3: the token's binding must name the context: another worker, another principal and a wider range are
/// refused at d3. Another operation and another policy are already refused at b (steps 5 and 6), so d3 is their belt
/// (plan §3 row d3).
#[test]
fn deny_d3_the_token_names_the_context() {
    for token in [
        "token-get-a-worker-other",
        "token-get-a-principal-other",
        "token-get-a-range-wide",
    ] {
        let mut fx = Fx::std();
        let g = fx.reserve(A, 1, fx.t0);
        deny(
            fx.admit(&get(A, token, g), fx.at(1)),
            AdmitCheck::TokenBinding,
            RpcStatus::CapabilityInvalid,
            auz::AUZ_CAPABILITY_INVALID,
        );
    }
    let mut fx = Fx::std();
    let g = fx.reserve(A, 1, fx.t0);
    deny_capability(fx.admit(&get(A, "token-get-a-op-other", g), fx.at(1)));
    let mut fx = Fx::std();
    let g = fx.reserve(A, 1, fx.t0);
    deny(
        fx.admit(&get(A, "token-get-a-policy-other", g), fx.at(1)),
        AdmitCheck::Capability,
        RpcStatus::StaleGeneration,
        auz::AUZ_STALE_GENERATION,
    );
}

/// Check 2: an identical duplicate is `Duplicate` (no context, no grant); a full table is `RESOURCE_EXHAUSTED`.
#[test]
fn deny_2_duplicate_and_full_table() {
    let (mut fx, env) = ready();
    admitted(fx.admit(&env, fx.at(1)));
    let live = fx.credits.live(fx.at(2));
    match fx.admit(&env, fx.at(2)) {
        Ok(Admission::Duplicate(k)) => assert_eq!(k.route_attempt, 1),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        fx.credits.live(fx.at(2)),
        live,
        "a duplicate takes no grant"
    );
    assert_eq!(fx.s.dedupe_len(), 1);
    let mut fx = Fx::from(Spec {
        limits: ExecLimits {
            dedupe_entries: 1,
            ..ExecLimits::default()
        },
        ..spec()
    });
    let g = fx.reserve(A, 1, fx.t0);
    admitted(fx.admit(&get(A, "token-get-a", g), fx.at(1)));
    let g = fx.reserve(A, 2, fx.at(2));
    let mut env = get(A, "token-get-a", g);
    set_attempt(&mut env, 2);
    deny(
        fx.admit(&env, fx.at(2)),
        AdmitCheck::Dedupe,
        RpcStatus::ResourceExhausted,
        err::ERR_RESERVE_EXHAUSTED,
    );
}

/// A session whose standard GET (namespace A, request 0B, attempt 1) was admitted at t0 + 1 ms.
fn after_one_get() -> Fx {
    let (mut fx, env) = ready();
    admitted(fx.admit(&env, fx.at(1)));
    fx
}

/// Check 2 after authorization: the same ids in another scope (B's claim, token and envelope; the peer holds both)
/// get the row 1 answer, never `Duplicate`. The grant is bogus and never reached.
#[test]
fn deny_2_reused_id_in_another_scope() {
    let mut fx = after_one_get();
    concealed_at(
        fx.admit(&get(B, "token-get-b", 999), fx.at(2)),
        AdmitCheck::Dedupe,
    );
}

/// Check 2: the same ids with another valid token (another `capability_id`) get the row 1 answer.
#[test]
fn deny_2_reused_id_with_another_token() {
    let mut fx = after_one_get();
    let mut env = get(A, "token-get-a-cap2", 999);
    dmut(&mut env).capability_id = raw(CAP2).to_vec();
    concealed_at(fx.admit(&env, fx.at(2)), AdmitCheck::Dedupe);
}

/// Check 2: the same ids for another target (internal generation) get the row 1 answer.
#[test]
fn deny_2_reused_id_for_another_target() {
    let mut fx = after_one_get();
    let mut env = get(A, "token-get-a-gen2", 999);
    target(&mut env).generation = raw(GEN2).to_vec();
    concealed_at(fx.admit(&env, fx.at(2)), AdmitCheck::Dedupe);
}

/// Check 2 runs after b: the same ids with a flipped token byte are refused by the MAC, never answered `Duplicate`.
#[test]
fn deny_2_reused_id_with_a_flipped_token_is_refused_at_b() {
    let mut fx = after_one_get();
    let mut env = get(A, "token-get-a", 999);
    flip_tag(&mut env);
    deny_capability(fx.admit(&env, fx.at(2)));
}

/// Check 2 lifetime (plan §10, until D9-4 binds the entry to its stream): a live entry is never evicted, and an
/// expired one (admission + `grant_ttl_ms`) frees its slot.
#[test]
fn deny_2_a_live_entry_is_kept_and_an_expired_one_freed() {
    let mut fx = Fx::from(Spec {
        limits: ExecLimits {
            dedupe_entries: 1,
            ..ExecLimits::default()
        },
        ..spec()
    });
    let g = fx.reserve(A, 1, fx.t0);
    admitted(fx.admit(&get(A, "token-get-a", g), fx.at(1)));
    let g2 = fx.reserve(A, 2, fx.at(1_000));
    let mut env = get(A, "token-get-a", g2);
    set_attempt(&mut env, 2);
    deny(
        fx.admit(&env, fx.at(1_000)),
        AdmitCheck::Dedupe,
        RpcStatus::ResourceExhausted,
        err::ERR_RESERVE_EXHAUSTED,
    );
    admitted(fx.admit(&env, fx.at(2_002)));
    assert_eq!(fx.s.dedupe_len(), 1);
}

#[track_caller]
fn deny_credit(r: Result<Admission, Refused>) -> Refused {
    deny(
        r,
        AdmitCheck::Credit,
        RpcStatus::DeclinedOverload,
        err::ERR_RESERVE_EXHAUSTED,
    )
}

/// Check e: a grant this worker never issued.
#[test]
fn deny_e_unknown_grant() {
    let mut fx = Fx::std();
    deny_credit(fx.admit(&get(A, "token-get-a", 77), fx.at(1)));
}

/// Check e: a grant past its `grant_ttl_ms`.
#[test]
fn deny_e_expired_grant() {
    let mut fx = Fx::std();
    let g = fx.reserve(A, 1, fx.t0);
    deny_credit(fx.admit(&get(A, "token-get-a", g), fx.at(2_001)));
}

/// Check e: a consumed grant, re-presented by the same request and attempt once its dedupe entry is gone (so only
/// the grant's single use refuses it).
#[test]
fn deny_e_consumed_grant() {
    let (mut fx, env) = ready();
    admitted(fx.admit(&env, fx.at(1)));
    fx.s.dedupe.clear();
    deny_credit(fx.admit(&env, fx.at(2)));
}

/// Check e: another request's grant (attempt 2's grant presented by attempt 1).
#[test]
fn deny_e_another_requests_grant() {
    let mut fx = Fx::std();
    let g = fx.reserve(A, 2, fx.t0);
    deny_credit(fx.admit(&get(A, "token-get-a", g), fx.at(1)));
}

/// Check e: namespace B's grant presented in A.
#[test]
fn deny_e_namespace_b_grant_in_a() {
    let mut fx = Fx::std();
    let g = fx.reserve(B, 1, fx.t0);
    deny_credit(fx.admit(&get(A, "token-get-a", g), fx.at(1)));
}

/// Check e: another session's grant on the same worker (redeemable only on the reserving session, plan §10).
#[test]
fn deny_e_another_sessions_grant() {
    let credits = Arc::new(WorkerCredits::standard());
    let mut other = Fx::from(Spec {
        credits: Some(credits.clone()),
        ..spec()
    });
    let g = other.reserve(A, 1, other.t0);
    let mut fx = Fx::from(Spec {
        credits: Some(credits),
        ..spec()
    });
    deny_credit(fx.admit(&get(A, "token-get-a", g), fx.at(1)));
}

/// Credits are worker-wide (plan §10): a bound of one is shared by two sessions, a full table declines and never
/// evicts, and a session's teardown returns its grants. `Meta` is declined as ineligible.
#[test]
fn credits_are_bounded_per_worker_and_released_at_teardown() {
    let credits = Arc::new(WorkerCredits::new(1, credits::GRANT_TTL));
    let mut s1 = Fx::from(Spec {
        credits: Some(credits.clone()),
        ..spec()
    });
    let mut s2 = Fx::from(Spec {
        credits: Some(credits.clone()),
        ..spec()
    });
    let g1 = s1.reserve(A, 1, s1.t0);
    let e = s2.reserve_class(A, 1, 1, s2.t0).unwrap_err();
    assert_eq!(
        (e.status, e.error.code()),
        (RpcStatus::DeclinedOverload, err::ERR_RESERVE_EXHAUSTED)
    );
    assert_eq!(credits.live(s1.t0), 1);
    drop(s1);
    assert_eq!(
        credits.live(s2.t0),
        0,
        "teardown released the session's grant"
    );
    let g2 = s2.reserve(A, 1, s2.t0);
    assert!(g2 > g1);
    let e = s2.reserve_class(A, 3, 3, s2.t0).unwrap_err();
    assert_eq!(
        (e.status, e.error.code()),
        (RpcStatus::DeclinedIneligible, err::ERR_UNSUPPORTED)
    );
    // ReleaseCredits returns an unused grant of this session only
    let session = s2.s.session.unwrap();
    assert!(credits.release(session, g2));
    assert!(!credits.release(session, g2));
}

/// S6.29-AIS-L1 option C (the SEAM-08 owner's ruling of 13 November 2026, condition 5), DENY: a Write reservation on a
/// worker none of whose open pools holds the namespace is declined `DECLINED_INELIGIBLE` with `RPC_DECLINED_INELIGIBLE`,
/// with no grant taken and nothing held (the worker-wide table stays empty, and its one slot still serves the next
/// reservation). Row 1 still comes first: a namespace outside the peer's is concealed, never declined ineligible.
#[test]
fn deny_a_write_reservation_without_an_allocation_is_declined_ineligible() {
    let credits = Arc::new(WorkerCredits::new(1, credits::GRANT_TTL));
    let mut fx = Fx::from(Spec {
        credits: Some(credits.clone()),
        ..spec()
    });
    let e = fx
        .reserve_allocated(A, 1, 2, fx.t0, Some(false))
        .unwrap_err();
    assert_eq!(
        (e.check, e.status, e.error.code()),
        (
            AdmitCheck::Credit,
            RpcStatus::DeclinedIneligible,
            rpc::RPC_DECLINED_INELIGIBLE
        )
    );
    assert_eq!(
        credits.live(fx.t0),
        0,
        "a declined reservation holds nothing"
    );
    // the bound of one is still free: the same worker grants the next reservation it can serve
    assert!(fx.reserve_allocated(A, 2, 2, fx.at(1), Some(true)).is_ok());
    assert_eq!(credits.live(fx.at(1)), 1);
    // row 1 first: another namespace than the peer's is concealed, whatever the allocations say
    let mut other = Fx::from(Spec {
        peer: vec![B],
        ..spec()
    });
    let e = other
        .reserve_allocated(A, 1, 2, other.t0, Some(false))
        .unwrap_err();
    assert_eq!(
        (e.check, e.status),
        (AdmitCheck::Namespace, RpcStatus::NamespaceMismatch)
    );
}

/// S6.29-AIS-L1 option C, ALLOW: a Write reservation on a worker whose open pool holds the namespace gets its
/// `CreditGrant` as before; a Read reservation is never declined for a missing write allocation, and with no data path
/// open (`None`, unknown) a Write reservation is granted too (its `Dispatch` keeps its own answer).
#[test]
fn allow_a_write_reservation_with_an_allocation_is_granted() {
    let mut fx = Fx::std();
    let g = fx.reserve_allocated(A, 1, 2, fx.t0, Some(true)).unwrap();
    assert_eq!((g.credits, g.ttl_ms), (1, 2_000));
    assert!(fx.reserve_allocated(A, 2, 1, fx.t0, Some(false)).is_ok());
    assert!(fx.reserve_allocated(A, 3, 2, fx.t0, None).is_ok());
}

/// A reservation follows row 1 too: a namespace outside the peer's, or a body naming another namespace than the
/// envelope's, is concealed.
#[test]
fn reserve_follows_row_1() {
    let mut fx = Fx::from(Spec {
        peer: vec![B],
        ..spec()
    });
    let e = fx.reserve_class(A, 1, 1, fx.t0).unwrap_err();
    assert_eq!(
        (e.check, e.status),
        (AdmitCheck::Namespace, RpcStatus::NamespaceMismatch)
    );
}

// =====================================================================================================================
// Concealment (INV-DM-18, INV-ERR-06): identical response bytes, no params
// =====================================================================================================================

/// A scope that is not the peer's and an unknown namespace; a namespace-B bucket named from A and a bucket that
/// exists nowhere; a namespace-B grant and an unknown grant.
#[test]
fn concealment_pairs_render_identical_bytes() {
    // scope not the peer's / unknown namespace
    let mut fx = Fx::from(Spec {
        peer: vec![B],
        ..spec()
    });
    let not_peers = concealed_at(
        fx.admit(&get(A, "token-get-a", 1), fx.at(1)),
        AdmitCheck::Namespace,
    );
    let mut fx = Fx::from(Spec {
        live: Some(live_with(|m| {
            m.namespaces.remove(&ns(A));
        })),
        ..spec()
    });
    let unknown = concealed_at(
        fx.admit(&get(A, "token-get-a", 1), fx.at(1)),
        AdmitCheck::Epoch,
    );
    assert_eq!(wire(&not_peers), wire(&unknown));
    // a namespace-B bucket named from A / a bucket that exists nowhere
    let foreign_bucket = {
        let mut fx = Fx::from(Spec {
            live: Some(live_with(|m| add_bucket(m, B, 0x16))),
            ..spec()
        });
        let g = fx.reserve(A, 1, fx.t0);
        let c = lb_claim_for(A, 0x16, KEY, REQUEST);
        concealed_at(
            fx.admit(&get_with(A, &c, v("token-get-a"), g), fx.at(1)),
            AdmitCheck::Revalidate,
        )
    };
    let nowhere = {
        let mut fx = Fx::std();
        let g = fx.reserve(A, 1, fx.t0);
        let c = lb_claim_for(A, 0x17, KEY, REQUEST);
        concealed_at(
            fx.admit(&get_with(A, &c, v("token-get-a"), g), fx.at(1)),
            AdmitCheck::Revalidate,
        )
    };
    assert_eq!(wire(&foreign_bucket), wire(&nowhere));
    assert_eq!(wire(&foreign_bucket), wire(&not_peers));
    // a namespace-B grant / an unknown grant
    let mut fx = Fx::std();
    let gb = fx.reserve(B, 1, fx.t0);
    let b_grant = deny_credit(fx.admit(&get(A, "token-get-a", gb), fx.at(1)));
    let mut fx = Fx::std();
    let unknown_grant = deny_credit(fx.admit(&get(A, "token-get-a", 4242), fx.at(1)));
    assert_eq!(wire(&b_grant), wire(&unknown_grant));
}

/// Two namespaces, same key (plan §6): envelope A with B's token is refused at step 5 (4); envelope A with B's claim
/// gets the row 1 answer at d2; B's grant cannot be spent in A (in `deny_e_namespace_b_grant_in_a`).
#[test]
fn two_namespaces_never_cross() {
    let (mut fx, _) = ready();
    let g = fx.reserve(A, 2, fx.t0);
    let mut env = get(A, "token-get-b", g);
    set_attempt(&mut env, 2);
    deny_capability(fx.admit(&env, fx.at(1)));
    let mut env = get_with(A, &lb_claim(B), v("token-get-a"), g);
    set_attempt(&mut env, 2);
    concealed_at(fx.admit(&env, fx.at(2)), AdmitCheck::ContextBinding);
    // PRESERVE on the same session: A's own GET still passes
    let g = fx.reserve(A, 1, fx.at(3));
    admitted(fx.admit(&get(A, "token-get-a", g), fx.at(3)));
}

// =====================================================================================================================
// D9-3a: PUT admission (plan D36-D9-3 §4 and §13.1)
// =====================================================================================================================

/// The lb's claim for a PUT of `KEY` in namespace `n`: operation 20 (the PUT-stage tokens' operation), write access,
/// the tokens' range [0, 1024).
fn lb_put_claim(n: u8) -> ContextClaim {
    let mut claim = lb_claim(n);
    claim.operation = OperationCode(20);
    claim.access = AccessClass::Write;
    claim
}

/// A PUT in namespace `n` presenting `token` for `PutTarget.generation` = `raw(generation)` and `declared_len`,
/// spending `grant`.
fn put_with(
    n: u8,
    claim: &ContextClaim,
    token: Vec<u8>,
    generation: u8,
    declared_len: Option<u64>,
    grant: u64,
) -> proto::Envelope {
    let mut d = dispatch(claim, token, grant, true);
    match d.target.as_mut().and_then(|t| t.kind.as_mut()) {
        Some(px::target_identity::Kind::Put(p)) => {
            p.generation = raw(generation).to_vec();
            p.declared_len = declared_len;
        }
        _ => panic!("a Put target"),
    }
    wrap(n, 1, Body::Dispatch(d), nv_stx_rpc::exec::method::DISPATCH)
}

fn put(
    n: u8,
    token: &str,
    generation: u8,
    declared_len: Option<u64>,
    grant: u64,
) -> proto::Envelope {
    put_with(
        n,
        &lb_put_claim(n),
        v(token),
        generation,
        declared_len,
        grant,
    )
}

/// A `Write` grant in namespace `n` for route attempt `attempt`, reserved at t0 (op class 2, `credits.rs`).
fn reserve_write(fx: &mut Fx, n: u8, attempt: u32) -> u64 {
    let at = fx.t0;
    fx.reserve_class(n, attempt, 2, at).unwrap().grant_id
}

/// S4.7 folder ACL slice B: a PUT's `PutTarget` oneof `expected_head` (fields 9/10) is what admission hands the PUT path
/// for the publication's G3 `HeadIs`. ALLOW: a pinned generation and "no version" each arrive as that pin; no pin
/// arrives as none (the bucket with no folder, unchanged). DENY: a 15-byte or all-zero pinned generation and
/// `expected_none = false` are refused before admission, as malformed, with nothing admitted.
#[test]
fn s47_folder_put_an_admitted_put_carries_its_head_pin() {
    use nv_stx_object_io::pipeline::engine::ExpectedHead;
    use px::put_target::ExpectedHead as Wire;
    let pinned_env = |fx: &mut Fx, pin: Option<Wire>| {
        let g = reserve_write(fx, A, 1);
        let mut env = put(A, "token-put-stage-a", GEN, Some(3), g);
        let Some(proto::envelope::Body::Dispatch(d)) = env.body.as_mut() else {
            unreachable!("put() builds a Dispatch")
        };
        let Some(px::target_identity::Kind::Put(t)) =
            d.target.as_mut().and_then(|t| t.kind.as_mut())
        else {
            unreachable!("put() targets a PUT")
        };
        t.expected_head = pin;
        env
    };
    let pinned = |pin: Option<Wire>| {
        let mut fx = Fx::std();
        let env = pinned_env(&mut fx, pin);
        let at = fx.at(1);
        fx.admit(&env, at)
    };
    let head = |r: Result<Admission, Refused>| match admitted(r).target {
        AdmittedTarget::Put { expected_head, .. } => expected_head,
        other => panic!("a PUT target, got {other:?}"),
    };
    assert_eq!(
        head(pinned(Some(Wire::ExpectedGeneration(vec![0x7E; 16])))),
        Some(ExpectedHead::Version(
            InternalGenerationId::from_bytes([0x7E; 16]).unwrap()
        ))
    );
    assert_eq!(
        head(pinned(Some(Wire::ExpectedNone(true)))),
        Some(ExpectedHead::NoVersion)
    );
    assert_eq!(head(pinned(None)), None);
    for (what, bad) in [
        ("15 bytes", Wire::ExpectedGeneration(vec![0x7E; 15])),
        ("all zeros", Wire::ExpectedGeneration(vec![0; 16])),
        ("none = false", Wire::ExpectedNone(false)),
    ] {
        let mut fx = Fx::std();
        let env = pinned_env(&mut fx, Some(bad));
        assert!(
            validate_envelope(&env, negotiated_admit()).is_err(),
            "DENY {what}: refused before admission"
        );
    }
}

/// S3 If-None-Match: `PutTarget.if_none_match_any` (field 11) reaches the admitted PUT target, which `put.rs` turns into
/// the publication's `PutCondition::IfNoneMatchAny` (G3 in W6). ALLOW: set, it is carried. PRESERVE: unset, the target
/// carries none, as before field 11.
#[test]
fn s3_inm_an_admitted_put_carries_if_none_match_any() {
    let carried = |inm: bool| {
        let mut fx = Fx::std();
        let g = reserve_write(&mut fx, A, 1);
        let mut env = put(A, "token-put-stage-a", GEN, Some(3), g);
        let Some(proto::envelope::Body::Dispatch(d)) = env.body.as_mut() else {
            unreachable!("put() builds a Dispatch")
        };
        let Some(px::target_identity::Kind::Put(t)) =
            d.target.as_mut().and_then(|t| t.kind.as_mut())
        else {
            unreachable!("put() targets a PUT")
        };
        t.if_none_match_any = inm;
        let at = fx.at(1);
        match admitted(fx.admit(&env, at)).target {
            AdmittedTarget::Put {
                if_none_match_any, ..
            } => if_none_match_any,
            other => panic!("a PUT target, got {other:?}"),
        }
    };
    assert!(carried(true));
    assert!(!carried(false));
}

/// WP-D1-07 slice 2 part B, ALLOW: a PUT's `PutTarget` fields 5 and 6 (validated by `validate_envelope`) are what
/// admission hands the PUT path to store, byte for byte and in wire order; a PUT without them hands on none (the
/// PRESERVE half is `ct_rpc_53_b_put_generation_match_admitted`'s empty `PutMetadata`).
#[test]
fn an_admitted_put_carries_its_target_metadata() {
    let mut fx = Fx::std();
    let g = reserve_write(&mut fx, A, 1);
    let at = fx.at(1);
    let mut env = put(A, "token-put-stage-a", GEN, Some(3), g);
    let Some(proto::envelope::Body::Dispatch(d)) = env.body.as_mut() else {
        unreachable!("put() builds a Dispatch")
    };
    let Some(px::target_identity::Kind::Put(t)) = d.target.as_mut().and_then(|t| t.kind.as_mut())
    else {
        unreachable!("put() targets a PUT")
    };
    t.content_type = b"image/jpeg".to_vec();
    t.user_metadata = vec![
        px::UserMetadataEntry {
            name: b"camera".to_vec(),
            value: b"x100v".to_vec(),
        },
        px::UserMetadataEntry {
            name: b"color".to_vec(),
            value: b"blue sky".to_vec(),
        },
    ];
    // S4.6: PutTarget 7, the tag set
    t.tags = vec![px::Tag {
        key: b"env".to_vec(),
        value: b"prod".to_vec(),
    }];
    let a = admitted(fx.admit(&env, at));
    let AdmittedTarget::Put { metadata, .. } = &a.target else {
        panic!("a PUT target, got {:?}", a.target)
    };
    assert_eq!(metadata.content_type, b"image/jpeg");
    assert_eq!(
        metadata.user_metadata,
        vec![
            (b"camera".to_vec(), b"x100v".to_vec()),
            (b"color".to_vec(), b"blue sky".to_vec()),
        ]
    );
    assert_eq!(metadata.tags, vec![(b"env".to_vec(), b"prod".to_vec())]);
}

/// PRESERVE (CT-RPC-53 (b)): the gen-A PUT-stage token with `PutTarget.generation` A and a declared length inside the
/// token's range is admitted; the minted context is the lb's and the `Write` grant is consumed.
#[test]
fn ct_rpc_53_b_put_generation_match_admitted() {
    let mut fx = Fx::std();
    let g = reserve_write(&mut fx, A, 1);
    let at = fx.at(1);
    let a = admitted(fx.admit(&put(A, "token-put-stage-a", GEN, Some(3), g), at));
    let lb = lb_put_claim(A);
    let ctx = &a.ctx;
    assert_eq!(*ctx.scope(), lb.scope);
    assert_eq!(*ctx.principal(), lb.principal);
    assert_eq!(ctx.operation(), lb.operation);
    assert_eq!(ctx.access(), lb.access);
    assert_eq!(ctx.bucket(), lb.bucket.as_ref());
    assert_eq!(ctx.object().map(ObjectTargetClaim::of), lb.object.clone());
    assert_eq!(ctx.request_id(), lb.request_id);
    assert_eq!(a.capability.header().capability_id.as_bytes(), &raw(CAP));
    // the admitted generation is the decoded PutTarget.generation (D9-3b's only source)
    assert_eq!(
        a.target,
        AdmittedTarget::Put {
            generation: InternalGenerationId::from_bytes(raw(GEN)).unwrap(),
            declared_len: 3,
            metadata: nv_stx_object_io::pipeline::engine::PutMetadata::default(),
            expected_head: None,
            if_none_match_any: false,
        }
    );
    assert_eq!(fx.s.dedupe_len(), 1);
    let what = GrantFor {
        scope: ns(A),
        class: CreditClass::Write,
        request_id: raw(REQUEST),
        route_attempt: 1,
    };
    assert!(
        fx.credits
            .redeem(fx.s.session.unwrap(), a.grant.id(), what, at)
            .is_err()
    );
}

/// DENY (CT-RPC-53 (b), SEAM-14 INV-AUZ-64): the gen-A token with `PutTarget.generation` B is refused at step 5,
/// concealed: the same bytes as a flipped tag. No dedupe entry, no grant spent.
#[test]
fn ct_rpc_53_b_put_generation_mismatch_refused() {
    let mut fx = Fx::std();
    let g = reserve_write(&mut fx, A, 1);
    let other = deny_capability(fx.admit(&put(A, "token-put-stage-a", GEN2, Some(3), g), fx.at(1)));
    assert_eq!(fx.s.dedupe_len(), 0);
    let mut flipped = put(A, "token-put-stage-a", GEN, Some(3), g);
    flip_tag(&mut flipped);
    assert_eq!(
        wire(&other),
        wire(&deny_capability(fx.admit(&flipped, fx.at(2))))
    );
    // the grant is unspent: the matching PUT of the same request spends it
    admitted(fx.admit(&put(A, "token-put-stage-a", GEN, Some(3), g), fx.at(3)));
}

/// DENY Put0 (plan §19 Q2, nv-stx8): a PUT with no declared length is `METHOD_UNSUPPORTED`, before any live read; the
/// grant is untouched.
#[test]
fn deny_put_without_declared_len_is_method_unsupported() {
    let mut fx = Fx::std();
    let g = reserve_write(&mut fx, A, 1);
    let reads = fx.reads();
    deny(
        fx.admit(&put(A, "token-put-stage-a", GEN, None, g), fx.at(1)),
        AdmitCheck::Put,
        RpcStatus::MethodUnsupported,
        err::ERR_UNSUPPORTED,
    );
    assert_eq!(fx.reads(), reads, "row Put0 reads no live authority");
    admitted(fx.admit(&put(A, "token-put-stage-a", GEN, Some(3), g), fx.at(2)));
}

/// DENY: a declared length past the token's range [0, 1024) is refused at step 5; 1024 itself is inside.
#[test]
fn deny_put_declared_len_past_the_token_range() {
    let mut fx = Fx::std();
    let g = reserve_write(&mut fx, A, 1);
    deny_capability(fx.admit(&put(A, "token-put-stage-a", GEN, Some(1025), g), fx.at(1)));
    admitted(fx.admit(&put(A, "token-put-stage-a", GEN, Some(1024), g), fx.at(2)));
}

/// DENY (cross-kind): a GET token on a PUT dispatch, and a PUT token on a GET dispatch, are refused at step 5.
#[test]
fn deny_put_and_get_tokens_never_cross_kinds() {
    let mut fx = Fx::std();
    let g = reserve_write(&mut fx, A, 1);
    let get_token_on_put = put_with(A, &lb_put_claim(A), v("token-get-a"), GEN, Some(3), g);
    deny_capability(fx.admit(&get_token_on_put, fx.at(1)));
    let (mut fx, _) = ready();
    let g = fx.reserve(A, 2, fx.t0);
    let mut put_token_on_get = get_with(A, &lb_claim(A), v("token-put-stage-a"), g);
    set_attempt(&mut put_token_on_get, 2);
    deny_capability(fx.admit(&put_token_on_get, fx.at(1)));
}

/// DENY (plan §4 row e): a `Read` grant redeemed for a PUT is `DECLINED_OVERLOAD`; nothing is admitted.
#[test]
fn deny_put_with_a_read_grant() {
    let mut fx = Fx::std();
    let g = fx.reserve(A, 1, fx.t0);
    deny_credit(fx.admit(&put(A, "token-put-stage-a", GEN, Some(3), g), fx.at(1)));
    assert_eq!(fx.s.dedupe_len(), 0);
}

/// DENY (two namespaces, plan §9): namespace B's PUT token in envelope A is refused at step 5, with the same bytes as
/// the generation mismatch.
#[test]
fn deny_put_namespace_b_token_in_a() {
    let mut fx = Fx::std();
    let g = reserve_write(&mut fx, A, 1);
    let cross = deny_capability(fx.admit(&put(A, "token-put-stage-b", GEN, Some(3), g), fx.at(1)));
    let generation =
        deny_capability(fx.admit(&put(A, "token-put-stage-a", GEN2, Some(3), g), fx.at(2)));
    assert_eq!(wire(&cross), wire(&generation));
}

/// DENY (row 1 still first): a PUT for a namespace outside the peer is concealed before any live read, even with no
/// declared length.
#[test]
fn deny_put_row_1_still_first() {
    for declared_len in [Some(3), None] {
        let mut fx = Fx::from(Spec {
            peer: vec![B],
            ..spec()
        });
        concealed_at(
            fx.admit(&put(A, "token-put-stage-a", GEN, declared_len, 1), fx.at(1)),
            AdmitCheck::Namespace,
        );
        assert_eq!(fx.reads(), 0);
    }
}

/// Two namespaces on a PUT (plan §9, mutant M11): envelope A carrying namespace B's claim with A's token gets the row 1
/// answer at d2; B's own PUT, in envelope B, is admitted on the same session.
#[test]
fn two_namespaces_never_cross_on_a_put() {
    let mut fx = Fx::std();
    let g = reserve_write(&mut fx, A, 1);
    let env = put_with(A, &lb_put_claim(B), v("token-put-stage-a"), GEN, Some(3), g);
    concealed_at(fx.admit(&env, fx.at(1)), AdmitCheck::ContextBinding);
    assert_eq!(fx.s.dedupe_len(), 0);
    let gb = reserve_write(&mut fx, B, 2);
    let mut eb = put(B, "token-put-stage-b", GEN, Some(3), gb);
    set_attempt(&mut eb, 2);
    admitted(fx.admit(&eb, fx.at(2)));
}

/// PRESERVE (nv-stx's F6): a zero-length PUT declares 0 and is admitted over the empty range [0, 0).
#[test]
fn preserve_a_zero_length_put_is_admitted() {
    let mut fx = Fx::std();
    let g = reserve_write(&mut fx, A, 1);
    let a = admitted(fx.admit(&put(A, "token-put-stage-a", GEN, Some(0), g), fx.at(1)));
    assert!(matches!(
        a.target,
        AdmittedTarget::Put {
            declared_len: 0,
            ..
        }
    ));
}

/// The live authority of `fx`, to commit a version in it.
fn authority(fx: &Fx) -> &MapAuthority {
    fx.live.as_deref().unwrap()
}

#[track_caller]
fn deny_generation_exists(r: Result<Admission, Refused>) -> Refused {
    deny(
        r,
        AdmitCheck::Generation,
        RpcStatus::Internal,
        io::IO_GENERATION_EXISTS,
    )
}

/// DENY CT-IO-59 W1 (SEAM-05 INV-IO-54): a version at the PUT's generation, an object or a delete marker, refuses it
/// with 22 + `IO_GENERATION_EXISTS`. No dedupe entry, the grant is unspent, and one `error` record names the request,
/// the generation and the code, never the key, the bucket or token bytes.
#[test]
fn ct_io_59_w1_deny_generation_exists() {
    for kind in [VersionKind::Object, VersionKind::DeleteMarker] {
        let mut fx = Fx::std();
        authority(&fx).commit_version(A, GEN, kind);
        let g = reserve_write(&mut fx, A, 1);
        let env = put(A, "token-put-stage-a", GEN, Some(3), g);
        let (r, events) = captured(|| fx.admit(&env, fx.at(1)));
        deny_generation_exists(r);
        assert_eq!(fx.s.dedupe_len(), 0);
        let errors: Vec<&str> = events.lines().filter(|l| l.starts_with("ERROR")).collect();
        assert_eq!(errors.len(), 1, "{events}");
        let generation = format!("{}", InternalGenerationId::from_bytes(raw(GEN)).unwrap());
        assert!(
            errors[0].contains(&generation)
                && errors[0].contains("IO_GENERATION_EXISTS")
                && errors[0].contains("nv-stx-storage/exec.w1"),
            "{events}"
        );
        let token_hex: String = v("token-put-stage-a")[..16]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let bucket_hex: String = raw(BUCKET).iter().map(|b| format!("{b:02x}")).collect();
        assert!(
            !events.contains(&token_hex)
                && !events.contains(&bucket_hex)
                && !events.contains("key="),
            "{events}"
        );
        // the grant is unspent: once the version is gone, the same request's PUT spends it
        authority(&fx).versions.lock().unwrap().clear();
        admitted(fx.admit(&env, fx.at(2)));
    }
}

/// DENY: a failed W1 read fails closed with 12 + `MD_AUTHORITY_UNAVAILABLE`; no dedupe entry.
#[test]
fn ct_io_59_w1_deny_failed_read() {
    let mut fx = Fx::from(Spec {
        live: Some(live_with(|m| m.fail_versions = true)),
        ..spec()
    });
    let g = reserve_write(&mut fx, A, 1);
    deny(
        fx.admit(&put(A, "token-put-stage-a", GEN, Some(3), g), fx.at(1)),
        AdmitCheck::Generation,
        RpcStatus::AuthorityUnavailable,
        md::MD_AUTHORITY_UNAVAILABLE,
    );
    assert_eq!(fx.s.dedupe_len(), 0);
    // PRESERVE: a GET never reads the version (row w is PUT-only)
    let g = fx.reserve(A, 2, fx.t0);
    let mut env = get(A, "token-get-a", g);
    set_attempt(&mut env, 2);
    admitted(fx.admit(&env, fx.at(2)));
}

/// PRESERVE CT-IO-59 W1 (two namespaces): a version at the same bucket ID, key and generation in namespace B does not
/// refuse the PUT in A.
#[test]
fn ct_io_59_w1_preserve_a_version_in_another_namespace() {
    let mut fx = Fx::std();
    authority(&fx).commit_version(B, GEN, VersionKind::Object);
    let g = reserve_write(&mut fx, A, 1);
    admitted(fx.admit(&put(A, "token-put-stage-a", GEN, Some(3), g), fx.at(1)));
}

/// PRESERVE (plan §6.2, M-4 precedence): a duplicate of an admitted PUT attaches even after its version is committed;
/// it is never answered `IO_GENERATION_EXISTS`. A new route attempt reusing the generation is refused.
#[test]
fn ct_io_59_w1_preserve_duplicate_attaches() {
    let mut fx = Fx::std();
    let g = reserve_write(&mut fx, A, 1);
    let env = put(A, "token-put-stage-a", GEN, Some(3), g);
    let first = admitted(fx.admit(&env, fx.at(1)));
    authority(&fx).commit_version(A, GEN, VersionKind::Object);
    match fx.admit(&env, fx.at(2)) {
        Ok(Admission::Duplicate(k)) => assert_eq!(k, first.dedupe),
        other => panic!("expected Duplicate, got {other:?}"),
    }
    // DENY (SECURITY LOW-1): the same ids declaring another length are not the admitted attempt, so they get the
    // concealed row 1 answer, never `Duplicate`
    let other_len = put(A, "token-put-stage-a", GEN, Some(4), g);
    concealed_at(fx.admit(&other_len, fx.at(2)), AdmitCheck::Dedupe);
    // DENY: the same generation on another route attempt is a real fault
    let g2 = reserve_write(&mut fx, A, 2);
    let mut again = put(A, "token-put-stage-a", GEN, Some(3), g2);
    set_attempt(&mut again, 2);
    deny_generation_exists(fx.admit(&again, fx.at(3)));
}

// =====================================================================================================================
// PILOT (XO ruling R2): the unary key DELETE's admission
// =====================================================================================================================

/// A DELETE in namespace `n` of `KEY`'s resolved generation `raw(GEN)`, presenting `token` and spending `grant`.
fn delete_with(n: u8, token: &str, grant: u64) -> proto::Envelope {
    let mut claim = lb_claim(n);
    // the DELETE token's operation (DELETE_OBJECT) and access class
    claim.operation = OperationCode(23);
    claim.access = AccessClass::Delete;
    let mut d = dispatch(&claim, v(token), grant, true);
    d.target = Some(px::TargetIdentity {
        kind: Some(px::target_identity::Kind::Delete(px::DeleteTarget {
            bucket: raw(BUCKET).to_vec(),
            key: KEY.to_vec(),
            generation: raw(GEN).to_vec(),
        })),
    });
    wrap(n, 1, Body::Dispatch(d), nv_stx_rpc::exec::method::DISPATCH)
}

/// PRESERVE: namespace A's DELETE token (kind ObjectDelete, ops DELETE) for the target's generation is admitted on a
/// Write grant, and the admitted target is that generation.
#[test]
fn pilot_delete_admitted_with_its_delete_token() {
    let mut fx = Fx::std();
    let g = reserve_write(&mut fx, A, 1);
    let a = admitted(fx.admit(&delete_with(A, "token-delete-a", g), fx.at(1)));
    assert_eq!(
        a.target,
        AdmittedTarget::Delete {
            generation: InternalGenerationId::from_bytes(raw(GEN)).unwrap(),
        }
    );
    assert!(a.stage_pass.is_none());
}

/// DENY (SEAM-14 step 5, ops): a GET token for the same object and generation never authorizes a DELETE, and a PUT
/// token neither; each is refused concealed as a bad capability and spends no grant.
#[test]
fn deny_pilot_delete_with_a_read_or_put_token() {
    let mut fx = Fx::std();
    let g = reserve_write(&mut fx, A, 1);
    deny_capability(fx.admit(&delete_with(A, "token-get-a", g), fx.at(1)));
    deny_capability(fx.admit(&delete_with(A, "token-put-stage-a", g), fx.at(2)));
    assert_eq!(fx.s.dedupe_len(), 0);
    // PRESERVE on the same session: the unspent grant still admits the DELETE token
    admitted(fx.admit(&delete_with(A, "token-delete-a", g), fx.at(3)));
}

// =====================================================================================================================
// B3: one metadata snapshot per GET. The lb sends an unresolved Current read; this worker resolves it (XO GO, SEAM-02)
// =====================================================================================================================

/// An unresolved GET in namespace A: no generation on the target, a context with no authorized range, and `token`.
fn unresolved_get(token: &str, grant: u64) -> proto::Envelope {
    let claim = lb_claim_ranged(A, BUCKET, KEY, REQUEST, None);
    let mut env = get_with(A, &claim, v(token), grant);
    target(&mut env).generation = Vec::new();
    env
}

/// B3 PRESERVE: an unresolved GET with the unbound token is admitted as a Read of `UnresolvedCurrent`. DENY (1): the
/// unbound token presented with a named generation; DENY (2): a resolved token presented for an unresolved read, and a
/// DELETE token carrying the zero generation presented with a named generation (S6.23 D2-3: an ObjectDelete body may now
/// be unbound, so step 5 refuses the mismatch). None of the refusals spends the grant.
#[test]
fn b3_an_unresolved_get_is_admitted_only_with_an_unbound_read_token() {
    let mut fx = Fx::std();
    let g = fx.reserve(A, 1, fx.t0);
    // DENY (1): the unbound claim never reads a named version
    let claim = lb_claim_ranged(A, BUCKET, KEY, REQUEST, None);
    let named = get_with(A, &claim, v("token-get-a-unresolved"), g);
    deny_capability(fx.admit(&named, fx.at(1)));
    // DENY (2): a token bound to a generation never admits an unresolved read
    deny_capability(fx.admit(&unresolved_get("token-get-a", g), fx.at(2)));
    // DENY (2): the zero generation in a DELETE token is refused before step 5
    let gw = reserve_write(&mut fx, A, 2);
    let mut del = delete_with(A, "token-delete-a-unresolved", gw);
    if let Some(Body::Dispatch(d)) = del.body.as_mut()
        && let Some(px::target_identity::Kind::Delete(t)) =
            d.target.as_mut().and_then(|t| t.kind.as_mut())
    {
        t.generation = raw(GEN).to_vec();
    }
    deny_capability(fx.admit(&del, fx.at(3)));
    assert_eq!(fx.s.dedupe_len(), 0);
    // PRESERVE: the unbound token for the unresolved read, on the same unspent grant
    let a = admitted(fx.admit(&unresolved_get("token-get-a-unresolved", g), fx.at(4)));
    assert_eq!(
        a.target,
        AdmittedTarget::Read {
            generation: BoundGeneration::UnresolvedCurrent
        }
    );
    assert_eq!(
        a.capability.body().binding.generation,
        BoundGeneration::UnresolvedCurrent
    );
}

/// S6.23 D2-3 (shape A; SEAM-14 INV-AUZ-68, the owner's conditions 2 and 3). PRESERVE: a DELETE with no generation and
/// the unbound ObjectDelete token is admitted as `Withdraw`, the withdraw-only target that never reaches the head-removing
/// `delete`. DENY: the unbound token with a named generation (it never removes a version), a resolved DELETE token with
/// no generation (a resolved token never withdraws blind), and the unbound GET token on a blind DELETE (another kind and
/// operation). None of the refusals spends the grant.
#[test]
fn d23_a_blind_delete_is_admitted_only_as_a_withdrawal_with_an_unbound_delete_token() {
    fn blind(token: &str, grant: u64) -> proto::Envelope {
        let mut del = delete_with(A, token, grant);
        if let Some(Body::Dispatch(d)) = del.body.as_mut()
            && let Some(px::target_identity::Kind::Delete(t)) =
                d.target.as_mut().and_then(|t| t.kind.as_mut())
        {
            t.generation = Vec::new();
        }
        del
    }
    let mut fx = Fx::std();
    let gw = reserve_write(&mut fx, A, 1);
    // DENY: the unbound DELETE token never names (so never removes) a version
    deny_capability(fx.admit(&delete_with(A, "token-delete-a-unresolved", gw), fx.at(1)));
    // DENY: a token bound to a generation never admits a blind DELETE
    deny_capability(fx.admit(&blind("token-delete-a", gw), fx.at(2)));
    // DENY: the unbound GET token is not a DELETE token
    deny_capability(fx.admit(&blind("token-get-a-unresolved", gw), fx.at(3)));
    assert_eq!(fx.s.dedupe_len(), 0);
    // PRESERVE: the unbound DELETE token on a blind DELETE is a withdrawal, on the same unspent grant
    let a = admitted(fx.admit(&blind("token-delete-a-unresolved", gw), fx.at(4)));
    assert_eq!(a.target, AdmittedTarget::Withdraw);
    assert_eq!(
        a.capability.body().binding.generation,
        BoundGeneration::UnresolvedCurrent
    );
}

/// B3 (pilot review H1; SEAM-14 INV-AUZ-29): an unresolved GET reads only while its decision's guard pairs are current
/// where this worker re-read them (the lb made no ResolveRead). DENY: a moved guard is refused as stale at step 6, and a
/// failed re-read as dependency-unavailable (never stale); neither spends the grant. PRESERVE: current guards admit.
#[test]
fn b3_an_unresolved_get_is_refused_when_its_guards_moved() {
    for (live, want) in [
        (
            Ok(false),
            Some((RpcStatus::StaleGeneration, auz::AUZ_STALE_GENERATION)),
        ),
        (
            Err(ReadFailed),
            Some((
                RpcStatus::AuthorityUnavailable,
                auz::AUZ_DEPENDENCY_UNAVAILABLE,
            )),
        ),
        (Ok(true), None),
    ] {
        let mut fx = Fx::from(Spec {
            live: Some(live_with(|m| m.guards_live = Some(live))),
            ..spec()
        });
        let g = fx.reserve(A, 1, fx.t0);
        let r = fx.admit(&unresolved_get("token-get-a-unresolved", g), fx.at(1));
        match want {
            Some((status, code)) => {
                deny(r, AdmitCheck::Capability, status, code);
                assert_eq!(fx.s.dedupe_len(), 0, "{live:?}: nothing recorded");
            }
            None => {
                admitted(r);
            }
        }
    }
}

/// D37 item C (b) step 1 (SEAM-14 INV-AUZ-29): a PutObject is admitted only while its decision's guard pairs are
/// current where this worker re-read them (nothing later in a PUT rereads them; SEAM-05 G2 at publication is owed).
/// DENY: a moved pair (a revoked credential, a changed bucket or namespace policy) is refused as stale at step 6, and
/// a failed re-read as dependency-unavailable (never stale), both before Accepted: no grant spent, nothing recorded.
/// PRESERVE: current guards admit the PUT.
#[test]
fn a_put_is_refused_before_accepted_when_its_guards_moved_or_their_reread_failed() {
    for (live, want) in [
        (
            Ok(false),
            Some((RpcStatus::StaleGeneration, auz::AUZ_STALE_GENERATION)),
        ),
        (
            Err(ReadFailed),
            Some((
                RpcStatus::AuthorityUnavailable,
                auz::AUZ_DEPENDENCY_UNAVAILABLE,
            )),
        ),
        (Ok(true), None),
    ] {
        let mut fx = Fx::from(Spec {
            live: Some(live_with(|m| m.guards_live = Some(live))),
            ..spec()
        });
        let g = reserve_write(&mut fx, A, 1);
        let r = fx.admit(&put(A, "token-put-stage-a", GEN, Some(3), g), fx.at(1));
        match want {
            Some((status, code)) => {
                deny(r, AdmitCheck::Capability, status, code);
                assert_eq!(fx.s.dedupe_len(), 0, "{live:?}: nothing recorded");
            }
            None => {
                let a = admitted(r);
                assert!(matches!(a.target, AdmittedTarget::Put { .. }));
            }
        }
    }
}

/// D37 item C (b) step 1: which `Dispatch` kinds this worker re-reads the carried guards for (serve.rs, the one
/// selection `dispatch_traced` uses). PRESERVE: a PutObject and an unresolved GET are re-read. DENY of the widening: a
/// resolved GET (its lb ResolveRead rechecked them), a DELETE and no target are not. `serve` exists in a
/// `data-path` build only.
#[cfg(feature = "data-path")]
#[test]
fn the_carried_guards_are_reread_for_a_put_and_an_unresolved_get_only() {
    let kind = |env: &proto::Envelope| match env.body.as_ref() {
        Some(proto::envelope::Body::Dispatch(d)) => d.target.as_ref().and_then(|t| t.kind.clone()),
        _ => None,
    };
    let put = kind(&put(A, "token-put-stage-a", GEN, Some(3), 1));
    assert!(matches!(put, Some(px::target_identity::Kind::Put(_))));
    assert!(super::serve::rereads_carried_guards(put.as_ref()));
    let unresolved = kind(&unresolved_get("token-get-a-unresolved", 1));
    assert!(super::serve::rereads_carried_guards(unresolved.as_ref()));
    // S4.6 tagging slice 2: a tag write's guards are re-read too (its transaction checks none)
    let tag = kind(&tagging_with(
        A,
        "token-tag-put-a",
        px::METADATA_OP_PUT_TAGGING,
        27,
        1,
    ));
    assert!(matches!(tag, Some(px::target_identity::Kind::Metadata(_))));
    assert!(super::serve::rereads_carried_guards(tag.as_ref()));
    let resolved = kind(&get_with(A, &lb_claim(A), v("token-get-a"), 1));
    assert!(matches!(resolved, Some(px::target_identity::Kind::Read(_))));
    assert!(!super::serve::rereads_carried_guards(resolved.as_ref()));
    let delete = Some(px::target_identity::Kind::Delete(
        px::DeleteTarget::default(),
    ));
    assert!(!super::serve::rereads_carried_guards(delete.as_ref()));
    assert!(!super::serve::rereads_carried_guards(None));
}

/// B3: the If-Match comparison is the lb's (strong, byte-exact, quotes stripped from the stored ETag, weak never
/// matches), and HeadConfirm's Content-Type bound is the read plan's. `serve` exists in a `data-path` build only.
#[cfg(feature = "data-path")]
#[test]
fn b3_if_match_and_content_type_bound() {
    use super::serve::etag_matches;
    assert!(etag_matches(b"\"abc\"", b"abc"));
    assert!(etag_matches(b"abc", b"abc"));
    assert!(!etag_matches(b"\"abc\"", b"abd"));
    assert!(!etag_matches(b"\"abc\"", b"\"abc\""));
    assert!(!etag_matches(b"W/\"abc\"", b"W/\"abc\""));
    assert_eq!(
        nv_stx_rpc::exec::MAX_CONTENT_TYPE,
        nv_stx_metadata::lb_adapter::CONTENT_TYPE_MAX
    );
}

// =====================================================================================================================
// PILOT multipart S1: UploadPart and the unary Create/Abort admissions (ObjectStage tokens, the XO's ruling)
// =====================================================================================================================

const UPLOAD: u8 = 0x55;

fn multipart_dispatch(
    n: u8,
    token: &str,
    grant: u64,
    kind: px::target_identity::Kind,
) -> proto::Envelope {
    // the lb's claim names the operation the target is (UploadPart 31, Create 30, Abort 34, Complete 33; the tokens'
    // operations)
    let operation = match &kind {
        px::target_identity::Kind::Part(_) => 31,
        px::target_identity::Kind::Complete(_) => 33,
        px::target_identity::Kind::Upload(u) if u.op == px::UPLOAD_OP_CREATE => 30,
        px::target_identity::Kind::Upload(_) => 34,
        _ => 20,
    };
    multipart_dispatch_as(n, token, grant, kind, operation)
}

/// [`multipart_dispatch`] with the claim's operation given, for a token or claim presented as another operation.
fn multipart_dispatch_as(
    n: u8,
    token: &str,
    grant: u64,
    kind: px::target_identity::Kind,
    operation: u16,
) -> proto::Envelope {
    let mut claim = lb_put_claim(n);
    claim.operation = OperationCode(operation);
    let mut d = dispatch(&claim, v(token), grant, true);
    d.target = Some(px::TargetIdentity { kind: Some(kind) });
    wrap(n, 1, Body::Dispatch(d), nv_stx_rpc::exec::method::DISPATCH)
}

/// An UploadPart of part 2 of `UPLOAD` in namespace `n`, `PartTarget.generation` = `raw(GEN)`.
fn part_with(n: u8, token: &str, declared_len: Option<u64>, grant: u64) -> proto::Envelope {
    multipart_dispatch(
        n,
        token,
        grant,
        px::target_identity::Kind::Part(px::PartTarget {
            bucket: raw(BUCKET).to_vec(),
            key: KEY.to_vec(),
            upload_id: raw(UPLOAD).to_vec(),
            part_number: 2,
            declared_len,
            generation: raw(GEN).to_vec(),
            checksum_alg: 0,
            lock_token: Vec::new(),
        }),
    )
}

/// A Create (`op` 1) or Abort (`op` 2) of `UPLOAD` in namespace `n`, `UploadTarget.generation` = `raw(GEN)`.
fn upload_with(n: u8, token: &str, op: u32, grant: u64) -> proto::Envelope {
    multipart_dispatch(
        n,
        token,
        grant,
        px::target_identity::Kind::Upload(px::UploadTarget {
            bucket: raw(BUCKET).to_vec(),
            key: KEY.to_vec(),
            upload_id: raw(UPLOAD).to_vec(),
            op,
            generation: raw(GEN).to_vec(),
            checksum_alg: 0,
            lock_token: Vec::new(),
        }),
    )
}

/// PRESERVE: a part with its declared length and the UploadPart stage token for `PartTarget.generation` is admitted on
/// a Write grant, with the head's pass (it streams like a PUT) and no W1 version read.
#[test]
fn pilot_part_admitted_with_a_stage_token() {
    let mut fx = Fx::std();
    let g = reserve_write(&mut fx, A, 1);
    let a = admitted(fx.admit(&part_with(A, "token-part-stage-a", Some(3), g), fx.at(1)));
    assert_eq!(
        a.target,
        AdmittedTarget::Part {
            generation: InternalGenerationId::from_bytes(raw(GEN)).unwrap(),
            declared_len: 3,
            upload_id: UploadId::from_bytes(raw(UPLOAD)).unwrap(),
            part_number: 2,
            checksum_alg: 0,
        }
    );
    assert!(a.stage_pass.is_some());
}

/// DENY Put0 for a part: no declared length is `METHOD_UNSUPPORTED` before any live read, and the grant stays
/// unspent; a GET token or a part past the token's range is refused at step 5.
#[test]
fn deny_pilot_part_without_declared_len_or_with_a_wrong_token() {
    let mut fx = Fx::std();
    let g = reserve_write(&mut fx, A, 1);
    let reads = fx.reads();
    deny(
        fx.admit(&part_with(A, "token-part-stage-a", None, g), fx.at(1)),
        AdmitCheck::Put,
        RpcStatus::MethodUnsupported,
        err::ERR_UNSUPPORTED,
    );
    assert_eq!(fx.reads(), reads, "row Put0 reads no live authority");
    deny_capability(fx.admit(&part_with(A, "token-get-a", Some(3), g), fx.at(2)));
    deny_capability(fx.admit(&part_with(A, "token-part-stage-a", Some(1025), g), fx.at(3)));
    assert_eq!(fx.s.dedupe_len(), 0);
    // PRESERVE on the same session: the unspent grant still admits the part
    admitted(fx.admit(&part_with(A, "token-part-stage-a", Some(3), g), fx.at(4)));
}

/// The claim's operation binds the multipart target (review MED-1; XO: required before multipart is done). Put, Part,
/// Create and Abort all carry STAGE ops, so only the operation tells their tokens apart.
/// DENY: an UploadPart claim and token presented as an Abort or a Create; a PutObject claim and token presented as an
/// Abort or a part (the review's case); an Abort claim with the UploadPart token (d3: the token binds 31); each refused
/// at the binding with the grant unspent. PRESERVE: on the same session the matching pair is still admitted.
#[test]
fn deny_pilot_multipart_token_presented_for_another_operation() {
    let mut fx = Fx::std();
    let g = reserve_write(&mut fx, A, 1);
    let upload = |op: u32| {
        px::target_identity::Kind::Upload(px::UploadTarget {
            bucket: raw(BUCKET).to_vec(),
            key: KEY.to_vec(),
            upload_id: raw(UPLOAD).to_vec(),
            op,
            generation: raw(GEN).to_vec(),
            checksum_alg: 0,
            lock_token: Vec::new(),
        })
    };
    let part = px::target_identity::Kind::Part(px::PartTarget {
        bucket: raw(BUCKET).to_vec(),
        key: KEY.to_vec(),
        upload_id: raw(UPLOAD).to_vec(),
        part_number: 2,
        declared_len: Some(3),
        generation: raw(GEN).to_vec(),
        checksum_alg: 0,
        lock_token: Vec::new(),
    });
    let cases = [
        (
            "UploadPart as Abort",
            "token-part-stage-a",
            upload(px::UPLOAD_OP_ABORT),
            31,
        ),
        (
            "UploadPart as Create",
            "token-part-stage-a",
            upload(px::UPLOAD_OP_CREATE),
            31,
        ),
        (
            "PutObject as Abort",
            "token-put-stage-a",
            upload(px::UPLOAD_OP_ABORT),
            20,
        ),
        ("PutObject as a part", "token-put-stage-a", part.clone(), 20),
        (
            "Abort claim, UploadPart token",
            "token-part-stage-a",
            upload(px::UPLOAD_OP_ABORT),
            34,
        ),
    ];
    for (i, (what, token, kind, operation)) in cases.into_iter().enumerate() {
        let at = fx.at(u64::try_from(i).unwrap() + 1);
        match fx.admit(&multipart_dispatch_as(A, token, g, kind, operation), at) {
            Err(r) => assert_eq!(r.status, RpcStatus::CapabilityInvalid, "{what}"),
            Ok(_) => panic!("DENY {what}: admitted"),
        }
    }
    assert_eq!(fx.s.dedupe_len(), 0);
    // PRESERVE: the matching pairs on the same session and grant
    admitted(fx.admit(
        &upload_with(A, "token-abort-stage-a", px::UPLOAD_OP_ABORT, g),
        fx.at(9),
    ));
}

/// The claim's operation binds a PUT and a DELETE too (S2 review MED-1, XO GO 6 November 2026). DENY: an UploadPart
/// (31) or Create (30) claim with its own STAGE-and-PUBLISH token, whose kind, ops, object, generation and range all fit
/// a PutTarget, is refused at the binding with the grant unspent; so is a DELETE whose claim names another operation
/// than DeleteObject (23). PRESERVE: on the same session and grant the PutObject pair (claim 20) is admitted.
#[test]
fn deny_pilot_put_or_delete_with_a_claim_of_another_operation() {
    let mut fx = Fx::std();
    let g = reserve_write(&mut fx, A, 1);
    for (i, (token, operation)) in [("token-part-stage-a", 31), ("token-create-stage-a", 30)]
        .into_iter()
        .enumerate()
    {
        let mut claim = lb_put_claim(A);
        claim.operation = OperationCode(operation);
        let env = put_with(A, &claim, v(token), GEN, Some(3), g);
        match fx.admit(&env, fx.at(u64::try_from(i).unwrap() + 1)) {
            Err(r) => assert_eq!(r.status, RpcStatus::CapabilityInvalid, "{token}"),
            Ok(_) => panic!("DENY {token} on a PutTarget: admitted"),
        }
    }
    let mut d = delete_with(A, "token-delete-a", g);
    if let Some(Body::Dispatch(dispatch)) = d.body.as_mut() {
        let mut claim = lb_claim(A);
        claim.operation = OperationCode(20);
        claim.access = AccessClass::Delete;
        dispatch.context = claim.to_cbe_vec();
    } else {
        panic!("a Dispatch");
    }
    match fx.admit(&d, fx.at(3)) {
        Err(r) => assert_eq!(r.status, RpcStatus::CapabilityInvalid),
        Ok(_) => panic!("DENY a PutObject claim on a DeleteTarget: admitted"),
    }
    assert_eq!(fx.s.dedupe_len(), 0);
    admitted(fx.admit(&put(A, "token-put-stage-a", GEN, Some(3), g), fx.at(4)));
}

/// PRESERVE: a Create and an Abort with the stage token are admitted (range [0, 0), ops STAGE, Write grant) with
/// their upload and operation.
#[test]
fn pilot_upload_create_and_abort_admitted() {
    for (op, want, token) in [
        (
            px::UPLOAD_OP_CREATE,
            UploadOp::Create,
            "token-create-stage-a",
        ),
        (px::UPLOAD_OP_ABORT, UploadOp::Abort, "token-abort-stage-a"),
    ] {
        let mut fx = Fx::std();
        let g = reserve_write(&mut fx, A, 1);
        let a = admitted(fx.admit(&upload_with(A, token, op, g), fx.at(1)));
        assert_eq!(
            a.target,
            AdmittedTarget::Upload {
                generation: InternalGenerationId::from_bytes(raw(GEN)).unwrap(),
                upload_id: UploadId::from_bytes(raw(UPLOAD)).unwrap(),
                op: want,
            }
        );
    }
}

/// DENY: a GET or DELETE token never authorizes a Create or Abort (step 5, ops), and a Read grant never pays for one.
#[test]
fn deny_pilot_upload_with_a_read_or_delete_token_or_a_read_grant() {
    let mut fx = Fx::std();
    let g = reserve_write(&mut fx, A, 1);
    deny_capability(fx.admit(
        &upload_with(A, "token-get-a", px::UPLOAD_OP_CREATE, g),
        fx.at(1),
    ));
    deny_capability(fx.admit(
        &upload_with(A, "token-delete-a", px::UPLOAD_OP_ABORT, g),
        fx.at(2),
    ));
    assert_eq!(fx.s.dedupe_len(), 0);
    let mut fx = Fx::std();
    let read = fx.reserve(A, 1, fx.t0);
    deny_credit(fx.admit(
        &upload_with(A, "token-create-stage-a", px::UPLOAD_OP_CREATE, read),
        fx.at(1),
    ));
}

// =====================================================================================================================
// PILOT multipart S2: CompleteMultipartUpload admission (an ObjectPublish token, operation 33, W1)
// =====================================================================================================================

fn complete_target() -> px::target_identity::Kind {
    px::target_identity::Kind::Complete(px::CompleteTarget {
        bucket: raw(BUCKET).to_vec(),
        key: KEY.to_vec(),
        upload_id: raw(UPLOAD).to_vec(),
        generation: raw(GEN).to_vec(),
        parts: vec![px::CompletedPart {
            part_number: 1,
            etag: b"\"e\"".to_vec(),
            ..Default::default()
        }],
        continued: false,
        expected_head: None,
        if_none_match_any: false,
        lock_token: Vec::new(),
    })
}

/// A Complete of `UPLOAD` in namespace `n`, `CompleteTarget.generation` = `raw(GEN)`, claim operation 33.
fn complete_with(n: u8, token: &str, grant: u64) -> proto::Envelope {
    multipart_dispatch(n, token, grant, complete_target())
}

/// PRESERVE: a Complete with the ObjectPublish token for operation 33 and `CompleteTarget.generation` is admitted on a
/// Write grant (range [0, 0), ops PUBLISH), with its generation and upload, after one W1 read that found no version;
/// it streams nothing, so it carries no stage pass.
#[test]
fn pilot_complete_admitted_with_a_publish_token() {
    let mut fx = Fx::std();
    let g = reserve_write(&mut fx, A, 1);
    let reads = fx.reads();
    let a = admitted(fx.admit(&complete_with(A, "token-complete-publish-a", g), fx.at(1)));
    assert_eq!(
        a.target,
        AdmittedTarget::Complete {
            generation: InternalGenerationId::from_bytes(raw(GEN)).unwrap(),
            upload_id: UploadId::from_bytes(raw(UPLOAD)).unwrap(),
            expected_head: None,
        }
    );
    assert!(a.stage_pass.is_none());
    assert!(fx.reads() > reads, "W1 read the generation");
    assert_eq!(fx.s.dedupe_len(), 1);
}

/// S4.7 folder ACL slice B (SEAM-08 `CompleteTarget.expected_head`, fields 7/8): ALLOW: admission hands a validated pin
/// (a 16-byte generation, or "no version") on to Complete's publication unchanged, and none as none. DENY: a pin that
/// breaks PutTarget's decode rules (15 bytes, all zeros, `expected_none = false`) is refused before admission.
#[test]
fn s47_folder_put_an_admitted_complete_carries_its_head_pin() {
    use nv_stx_object_io::pipeline::engine::ExpectedHead;
    use px::complete_target::ExpectedHead as Wire;
    let pinned_env = |fx: &mut Fx, pin: Option<Wire>| {
        let g = reserve_write(fx, A, 1);
        let mut env = complete_with(A, "token-complete-publish-a", g);
        let Some(proto::envelope::Body::Dispatch(d)) = env.body.as_mut() else {
            unreachable!("complete_with() builds a Dispatch")
        };
        let Some(px::target_identity::Kind::Complete(t)) =
            d.target.as_mut().and_then(|t| t.kind.as_mut())
        else {
            unreachable!("complete_with() targets a Complete")
        };
        t.expected_head = pin;
        env
    };
    let head = |pin: Option<Wire>| {
        let mut fx = Fx::std();
        let env = pinned_env(&mut fx, pin);
        let at = fx.at(1);
        match admitted(fx.admit(&env, at)).target {
            AdmittedTarget::Complete { expected_head, .. } => expected_head,
            other => panic!("a Complete target, got {other:?}"),
        }
    };
    assert_eq!(
        head(Some(Wire::ExpectedGeneration(vec![0x7E; 16]))),
        Some(ExpectedHead::Version(
            InternalGenerationId::from_bytes([0x7E; 16]).unwrap()
        ))
    );
    assert_eq!(
        head(Some(Wire::ExpectedNone(true))),
        Some(ExpectedHead::NoVersion)
    );
    assert_eq!(head(None), None);
    for (what, bad) in [
        ("15 bytes", Wire::ExpectedGeneration(vec![0x7E; 15])),
        ("all zeros", Wire::ExpectedGeneration(vec![0; 16])),
        ("none = false", Wire::ExpectedNone(false)),
    ] {
        let mut fx = Fx::std();
        let env = pinned_env(&mut fx, Some(bad));
        assert!(
            validate_envelope(&env, negotiated_admit()).is_err(),
            "DENY {what}: refused before admission"
        );
    }
}

/// DENY (the XO's required case, SEAM-14 INV-AUZ-31): a token or claim of another operation never admits a Complete:
/// the UploadPart token with its own claim (31) or with a Complete claim (33), the PutObject token (20) either way, the
/// Abort token (34), and the Complete token under a part's claim; plus, by kind, an ObjectStage token bound to
/// operation 33 (it carries PUBLISH, which verify admits) and the DELETE and GET tokens (step 5, ops). Each is
/// CAPABILITY_INVALID with no dedupe entry and the grant unspent. PRESERVE: the ObjectPublish token is then admitted
/// on the same session and grant.
#[test]
fn deny_pilot_complete_with_a_token_or_claim_of_another_operation_or_kind() {
    let mut fx = Fx::std();
    let g = reserve_write(&mut fx, A, 1);
    let part = px::target_identity::Kind::Part(px::PartTarget {
        bucket: raw(BUCKET).to_vec(),
        key: KEY.to_vec(),
        upload_id: raw(UPLOAD).to_vec(),
        part_number: 2,
        declared_len: Some(3),
        generation: raw(GEN).to_vec(),
        checksum_alg: 0,
        lock_token: Vec::new(),
    });
    let cases = [
        (
            "UploadPart token and claim as Complete",
            "token-part-stage-a",
            complete_target(),
            31,
        ),
        (
            "UploadPart token, Complete claim",
            "token-part-stage-a",
            complete_target(),
            33,
        ),
        (
            "PutObject token and claim as Complete",
            "token-put-stage-a",
            complete_target(),
            20,
        ),
        (
            "PutObject token, Complete claim",
            "token-put-stage-a",
            complete_target(),
            33,
        ),
        (
            "Abort token, Complete claim",
            "token-abort-stage-a",
            complete_target(),
            33,
        ),
        (
            "ObjectStage token bound to Complete",
            "token-complete-stage-a",
            complete_target(),
            33,
        ),
        ("DELETE token", "token-delete-a", complete_target(), 33),
        ("GET token", "token-get-a", complete_target(), 33),
        (
            "Complete token and claim as a part",
            "token-complete-publish-a",
            part,
            33,
        ),
    ];
    for (i, (what, token, kind, operation)) in cases.into_iter().enumerate() {
        let at = fx.at(u64::try_from(i).unwrap() + 1);
        match fx.admit(&multipart_dispatch_as(A, token, g, kind, operation), at) {
            Err(r) => assert_eq!(r.status, RpcStatus::CapabilityInvalid, "{what}"),
            Ok(_) => panic!("DENY {what}: admitted"),
        }
    }
    assert_eq!(fx.s.dedupe_len(), 0);
    admitted(fx.admit(&complete_with(A, "token-complete-publish-a", g), fx.at(20)));
}

/// DENY CT-IO-59 W1 for a Complete (SEAM-05 INV-IO-54): a committed version at `CompleteTarget.generation` refuses it
/// with `IO_GENERATION_EXISTS` and no dedupe entry; a Read grant never pays for a Complete. PRESERVE: once the version
/// is gone, the unspent Write grant admits it.
#[test]
fn deny_pilot_complete_generation_exists_or_read_grant() {
    let mut fx = Fx::std();
    authority(&fx).commit_version(A, GEN, VersionKind::Object);
    let g = reserve_write(&mut fx, A, 1);
    let env = complete_with(A, "token-complete-publish-a", g);
    deny_generation_exists(fx.admit(&env, fx.at(1)));
    assert_eq!(fx.s.dedupe_len(), 0);
    authority(&fx).versions.lock().unwrap().clear();
    admitted(fx.admit(&env, fx.at(2)));

    let mut fx = Fx::std();
    let read = fx.reserve(A, 1, fx.t0);
    deny_credit(fx.admit(
        &complete_with(A, "token-complete-publish-a", read),
        fx.at(1),
    ));
}

// =====================================================================================================================
// S4.6 tagging slice 2: PutObjectTagging and DeleteObjectTagging admission (an ObjectMetadata token, ops TAG, 27/28)
// =====================================================================================================================

/// A tag write in namespace `n` of `KEY`'s resolved generation `raw(GEN)`, the claim naming `operation`.
fn tagging_with(n: u8, token: &str, op: u32, operation: u16, grant: u64) -> proto::Envelope {
    let tags = if op == px::METADATA_OP_PUT_TAGGING {
        vec![px::Tag {
            key: b"env".to_vec(),
            value: b"prod".to_vec(),
        }]
    } else {
        Vec::new()
    };
    let mut env = multipart_dispatch_as(
        n,
        token,
        grant,
        px::target_identity::Kind::Metadata(px::MetadataTarget {
            op,
            bucket: raw(BUCKET).to_vec(),
            key: KEY.to_vec(),
            generation: raw(GEN).to_vec(),
            tags,
            legal_hold: 0,
            ..Default::default()
        }),
        operation,
    );
    // the Dispatch's op is the target's S3OperationId (validate_dispatch), whatever the claim names
    let wire_op: u16 = if op == px::METADATA_OP_PUT_TAGGING {
        27
    } else {
        28
    };
    match env.body.as_mut() {
        Some(Body::Dispatch(d)) => d.op = wire_op.to_be_bytes().to_vec(),
        _ => panic!("a Dispatch"),
    }
    env
}

/// ALLOW (the owner): a PutObjectTagging (claim 27) and a DeleteObjectTagging (claim 28), each with its own
/// ObjectMetadata token for the resolved generation, are admitted on a Write grant, and the admitted target is that
/// generation.
#[test]
fn tagging_admitted_with_its_object_metadata_token() {
    for (op, operation, token) in [
        (px::METADATA_OP_PUT_TAGGING, 27, "token-tag-put-a"),
        (px::METADATA_OP_DELETE_TAGGING, 28, "token-tag-delete-a"),
    ] {
        let mut fx = Fx::std();
        let g = reserve_write(&mut fx, A, 1);
        let a = admitted(fx.admit(&tagging_with(A, token, op, operation, g), fx.at(1)));
        assert_eq!(
            a.target,
            AdmittedTarget::Metadata {
                generation: InternalGenerationId::from_bytes(raw(GEN)).unwrap(),
            },
            "{token}"
        );
        assert!(a.stage_pass.is_none());
    }
}

/// S4.6 tagging slice 2 (L1, fail closed): a tag write's carried guards are re-read in this worker's snapshot
/// (`rereads_carried_guards`), so a policy revoked after the lb's decision refuses it. DENY: a moved pair is refused as
/// stale at step 6, and a failed re-read as dependency-unavailable, both with nothing recorded. PRESERVE: current
/// guards admit the tag write.
#[test]
fn a_tag_write_is_refused_when_its_guards_moved_or_their_reread_failed() {
    for (live, want) in [
        (
            Ok(false),
            Some((RpcStatus::StaleGeneration, auz::AUZ_STALE_GENERATION)),
        ),
        (
            Err(ReadFailed),
            Some((
                RpcStatus::AuthorityUnavailable,
                auz::AUZ_DEPENDENCY_UNAVAILABLE,
            )),
        ),
        (Ok(true), None),
    ] {
        let mut fx = Fx::from(Spec {
            live: Some(live_with(|m| m.guards_live = Some(live))),
            ..spec()
        });
        let g = reserve_write(&mut fx, A, 1);
        let r = fx.admit(
            &tagging_with(A, "token-tag-put-a", px::METADATA_OP_PUT_TAGGING, 27, g),
            fx.at(1),
        );
        match want {
            Some((status, code)) => {
                deny(r, AdmitCheck::Capability, status, code);
                assert_eq!(fx.s.dedupe_len(), 0, "{live:?}: nothing recorded");
            }
            None => {
                let a = admitted(r);
                assert!(matches!(a.target, AdmittedTarget::Metadata { .. }));
            }
        }
    }
}

/// DENY: a tag write is refused, spending no grant, for a GET or DELETE token (step 5, ops), namespace B's tag token in
/// envelope A, the PutObjectTagging token on a DeleteObjectTagging (its binding names 27), a claim of the other
/// tagging operation (b1), and a Read grant. PRESERVE on the same session: the unspent grant admits the owner's token.
#[test]
fn deny_tagging_with_another_token_namespace_operation_or_grant() {
    let mut fx = Fx::std();
    let g = reserve_write(&mut fx, A, 1);
    let put = px::METADATA_OP_PUT_TAGGING;
    let del = px::METADATA_OP_DELETE_TAGGING;
    for (i, env) in [
        tagging_with(A, "token-get-a", put, 27, g),
        tagging_with(A, "token-delete-a", put, 27, g),
        tagging_with(A, "token-tag-put-b", put, 27, g),
        tagging_with(A, "token-tag-put-a", del, 28, g),
        tagging_with(A, "token-tag-put-a", del, 27, g),
        tagging_with(A, "token-tag-delete-a", put, 28, g),
    ]
    .iter()
    .enumerate()
    {
        match fx.admit(env, fx.at(u64::try_from(i).unwrap() + 1)) {
            Err(r) => assert_eq!(r.status, RpcStatus::CapabilityInvalid, "case {i}"),
            Ok(_) => panic!("DENY case {i}: admitted"),
        }
    }
    assert_eq!(fx.s.dedupe_len(), 0);
    admitted(fx.admit(&tagging_with(A, "token-tag-put-a", put, 27, g), fx.at(10)));

    let mut fx = Fx::std();
    let read = fx.reserve(A, 1, fx.t0);
    deny_credit(fx.admit(&tagging_with(A, "token-tag-put-a", put, 27, read), fx.at(1)));
}

// =====================================================================================================================
// S4.6 Object Lock slice 1: PutObjectLegalHold (kind 14 LEGAL_HOLD, 44) and GetObjectLegalHold (ObjectRead, 45)
// =====================================================================================================================

/// A legal-hold write (`op` PUT_LEGAL_HOLD, ON) or read (GET_LEGAL_HOLD) of `raw(GEN)`, the claim naming `operation`.
fn hold_with(token: &str, op: u32, operation: u16, grant: u64) -> proto::Envelope {
    let put = op == px::METADATA_OP_PUT_LEGAL_HOLD;
    let mut env = multipart_dispatch_as(
        A,
        token,
        grant,
        px::target_identity::Kind::Metadata(px::MetadataTarget {
            op,
            bucket: raw(BUCKET).to_vec(),
            key: KEY.to_vec(),
            generation: raw(GEN).to_vec(),
            tags: Vec::new(),
            legal_hold: if put { px::LEGAL_HOLD_ON } else { 0 },
            ..Default::default()
        }),
        operation,
    );
    let wire_op: u16 = if put { 44 } else { 45 };
    match env.body.as_mut() {
        Some(Body::Dispatch(d)) => d.op = wire_op.to_be_bytes().to_vec(),
        _ => panic!("a Dispatch"),
    }
    env
}

/// ALLOW: a PutObjectLegalHold with its kind 14 `LEGAL_HOLD` token on a Write grant, and a GetObjectLegalHold with its
/// `ObjectRead` token on a Read grant, are admitted as `Metadata` of that generation. DENY (the SEAM-14 owner's
/// conditions 1 and 3), each spending no grant: a `TAG` token on the legal-hold write, the `LEGAL_HOLD` token on a tag
/// write and on the legal-hold read, a GetObject token on the read (its binding names 21), the claim of the other
/// legal-hold operation, a Read grant for the write and a Write grant for the read.
#[test]
fn legal_hold_admitted_only_with_its_own_token_and_grant() {
    let put = px::METADATA_OP_PUT_LEGAL_HOLD;
    let get = px::METADATA_OP_GET_LEGAL_HOLD;
    let mut fx = Fx::std();
    let w = reserve_write(&mut fx, A, 1);
    let r = fx.reserve(A, 2, fx.t0);
    let bound = InternalGenerationId::from_bytes(raw(GEN)).unwrap();
    for (i, env) in [
        hold_with("token-tag-put-a", put, 44, w),
        tagging_with(A, "token-hold-put-a", px::METADATA_OP_PUT_TAGGING, 27, w),
        hold_with("token-hold-put-a", get, 45, r),
        hold_with("token-get-a", get, 45, r),
        hold_with("token-hold-put-a", put, 45, w),
        hold_with("token-hold-get-a", get, 44, r),
    ]
    .iter()
    .enumerate()
    {
        match fx.admit(env, fx.at(u64::try_from(i).unwrap() + 1)) {
            Err(e) => assert_eq!(e.status, RpcStatus::CapabilityInvalid, "case {i}"),
            Ok(_) => panic!("DENY case {i}: admitted"),
        }
    }
    deny_credit(fx.admit(&hold_with("token-hold-put-a", put, 44, r), fx.at(10)));
    deny_credit(fx.admit(&hold_with("token-hold-get-a", get, 45, w), fx.at(11)));
    assert_eq!(fx.s.dedupe_len(), 0);
    let a = admitted(fx.admit(&hold_with("token-hold-put-a", put, 44, w), fx.at(12)));
    assert_eq!(a.target, AdmittedTarget::Metadata { generation: bound });
    // the read on a session of its own (one request ID per admitted dispatch)
    let mut fx = Fx::std();
    let r = fx.reserve(A, 1, fx.t0);
    let a = admitted(fx.admit(&hold_with("token-hold-get-a", get, 45, r), fx.at(1)));
    assert_eq!(a.target, AdmittedTarget::Metadata { generation: bound });
}

// =====================================================================================================================
// S4.6 Object Lock slice 2: PutObjectRetention (kind 14 RETENTION [| RETENTION_BYPASS], 42) and GetObjectRetention
// (ObjectRead, 43)
// =====================================================================================================================

/// A retention write (`op` PUT_RETENTION, GOVERNANCE until 5,000 ms, asking for the bypass when `bypass`) or read
/// (GET_RETENTION) of `raw(GEN)`, the claim naming `operation`.
fn retention_with(
    token: &str,
    op: u32,
    operation: u16,
    grant: u64,
    bypass: bool,
) -> proto::Envelope {
    let put = op == px::METADATA_OP_PUT_RETENTION;
    let mut env = multipart_dispatch_as(
        A,
        token,
        grant,
        px::target_identity::Kind::Metadata(px::MetadataTarget {
            op,
            bucket: raw(BUCKET).to_vec(),
            key: KEY.to_vec(),
            generation: raw(GEN).to_vec(),
            retention_mode: if put {
                px::RETENTION_MODE_GOVERNANCE
            } else {
                0
            },
            retain_until_ms: if put { 5_000 } else { 0 },
            bypass_governance: bypass,
            ..Default::default()
        }),
        operation,
    );
    let wire_op: u16 = if put { 42 } else { 43 };
    match env.body.as_mut() {
        Some(Body::Dispatch(d)) => d.op = wire_op.to_be_bytes().to_vec(),
        _ => panic!("a Dispatch"),
    }
    env
}

/// ALLOW: a PutObjectRetention with its kind 14 `RETENTION` token, a bypass write with its `RETENTION | RETENTION_BYPASS`
/// token, a plain write with the bypass token (the bypass is only what the target asks for), each on a Write grant, and a
/// GetObjectRetention with its `ObjectRead` token on a Read grant, are admitted as `Metadata` of that generation. DENY,
/// each spending no grant: a bypass write with the plain `RETENTION` token (SEAM-06 §3.14.2: storage never takes the
/// bypass from the target alone), a `LEGAL_HOLD` or `TAG` token on the retention write, the retention token on a
/// legal-hold write and on the retention read, a GetObject token on the read, the claim of the other retention
/// operation, a Read grant for the write and a Write grant for the read.
#[test]
fn retention_admitted_only_with_its_own_token_grant_and_bypass_bit() {
    let put = px::METADATA_OP_PUT_RETENTION;
    let get = px::METADATA_OP_GET_RETENTION;
    let mut fx = Fx::std();
    let w = reserve_write(&mut fx, A, 1);
    let r = fx.reserve(A, 2, fx.t0);
    let bound = InternalGenerationId::from_bytes(raw(GEN)).unwrap();
    for (i, env) in [
        retention_with("token-ret-put-a", put, 42, w, true),
        retention_with("token-hold-put-a", put, 42, w, false),
        retention_with("token-tag-put-a", put, 42, w, false),
        hold_with("token-ret-put-a", px::METADATA_OP_PUT_LEGAL_HOLD, 44, w),
        retention_with("token-ret-put-a", get, 43, r, false),
        retention_with("token-get-a", get, 43, r, false),
        retention_with("token-ret-put-a", put, 43, w, false),
        retention_with("token-ret-get-a", get, 42, r, false),
    ]
    .iter()
    .enumerate()
    {
        match fx.admit(env, fx.at(u64::try_from(i).unwrap() + 1)) {
            Err(e) => assert_eq!(e.status, RpcStatus::CapabilityInvalid, "case {i}"),
            Ok(_) => panic!("DENY case {i}: admitted"),
        }
    }
    deny_credit(fx.admit(
        &retention_with("token-ret-put-a", put, 42, r, false),
        fx.at(10),
    ));
    deny_credit(fx.admit(
        &retention_with("token-ret-get-a", get, 43, w, false),
        fx.at(11),
    ));
    assert_eq!(fx.s.dedupe_len(), 0);
    let a = admitted(fx.admit(
        &retention_with("token-ret-put-a", put, 42, w, false),
        fx.at(12),
    ));
    assert_eq!(a.target, AdmittedTarget::Metadata { generation: bound });
    // each further admission on a session of its own (one request ID per admitted dispatch)
    for (token, op, operation, bypass, write) in [
        ("token-ret-bypass-a", put, 42, true, true),
        ("token-ret-bypass-a", put, 42, false, true),
        ("token-ret-get-a", get, 43, false, false),
    ] {
        let mut fx = Fx::std();
        let g = if write {
            reserve_write(&mut fx, A, 1)
        } else {
            fx.reserve(A, 1, fx.t0)
        };
        let a = admitted(fx.admit(&retention_with(token, op, operation, g, bypass), fx.at(1)));
        assert_eq!(
            a.target,
            AdmittedTarget::Metadata { generation: bound },
            "{token}"
        );
    }
}

/// S4.6 Object Lock slice 2 (the XO's route A condition): the product wiring has no qualified time, so a retention
/// change that needs it is refused `LK_TIME_UNQUALIFIED`, carried as FAILED (23) with that code, which the S3 front
/// renders 503; a test build's injected time is the only qualified one (`ExecHost::test_now`, `cfg(test)` only).
// `exec::serve` exists only with the data path (the zero-provider build checks without it)
#[cfg(feature = "data-path")]
#[test]
fn product_retention_time_is_unqualified_and_answers_503() {
    use nv_stx_errors::map::s3::{S3Resource, to_s3};
    let now = super::serve::product_retention_now();
    assert_eq!(
        now,
        Err(nv_stx_locks::time::TimeUnavailable {
            state: nv_stx_locks::time::TimeState::Unqualified,
        })
    );
    let e = NvStxError::builder(nv_stx_errors::lk::LK_TIME_UNQUALIFIED).build();
    assert_eq!(super::put::engine_status(&e), RpcStatus::Failed);
    assert_eq!(to_s3(&e, S3Resource::Object).http, 503);
}

// =====================================================================================================================
// D9 E3: the bed's CP-019-backed view (plan-d9-e3 §3), over CP-019's in-memory store of real encoded records and the
// sealed skeleton fixture (SEAM-03 OD-MD-29; SEAM-01 INV-WS-40: `LbAdapterFixture::for_test` in cfg(test) code only)
// =====================================================================================================================

#[cfg(feature = "data-path")]
mod bed_view {
    use super::*;

    use core::num::NonZeroU16;
    use std::future::Future;

    use nv_stx_cp_019_tikv_metadata::lb_adapter::NamespaceAuthorityStandIn;
    use nv_stx_cp_019_tikv_metadata::record_value::encode_owned;
    use nv_stx_cp_019_tikv_metadata::test_doubles::{
        FixtureParts, LbAdapterFixture, MemPolicyStore,
    };
    use nv_stx_metadata::authority::{BucketRecordKey, NamespaceKey, PolicyStripeKey, StripeScope};
    use nv_stx_metadata::lb_adapter::ReadAudit;
    use nv_stx_metadata::records::policy_state::{BucketRecord, BucketState, Versioning};
    use nv_stx_metadata::records::publication::PolicyStripe;
    use nv_stx_types::generation::ProviderProfileGeneration;
    use nv_stx_types::id::ClusterId;

    use crate::exec::bed_authority::{ExecReads, ExecView};

    type Reads<'a> = ExecReads<MemPolicyStore, &'a LbAdapterFixture>;

    pub(super) fn block<F: Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(f)
    }

    /// Namespace A's stand-in, equal to `profile()` and the claims' epoch and format, and A's endpoint row. Namespace
    /// B has none: the peer is authorized for it, but no authority answers it.
    pub(super) fn fixture() -> LbAdapterFixture {
        fixture_with(ReadAudit::NotRequired)
    }

    /// `route_put`'s exec reads over `policy` and [`fixture`]: shared, because a PUT's early permit view runs on the
    /// runtime holding its own reference (S6.28 fix A2), so the stand-ins live as long as the test binary (one small
    /// fixture leaked per call, harness only).
    pub(crate) fn shared_reads<S: nv_stx_cp_019_tikv_metadata::lb_adapter::PolicyStateStore>(
        policy: S,
    ) -> std::sync::Arc<ExecReads<S, &'static LbAdapterFixture>> {
        std::sync::Arc::new(ExecReads::new(policy, Box::leak(Box::new(fixture()))))
    }

    /// [`fixture`] with namespace A's read-audit policy `read_audit`.
    fn fixture_with(read_audit: ReadAudit) -> LbAdapterFixture {
        LbAdapterFixture::for_test(parts(read_audit)).unwrap()
    }

    /// (SEAM-14 §3.16) [`fixture`] with namespace A's tenant mirror at generation 6, which a derived output's product
    /// decision binds (the owner-only evaluator denies a decision without it), and A selecting `selection`.
    #[cfg(feature = "dev-gate")]
    pub(super) fn job_fixture(
        selection: Selection<nv_stx_types::profile::ProviderRef>,
    ) -> LbAdapterFixture {
        let mut parts = parts(ReadAudit::NotRequired);
        parts.tenant_mirrors = vec![(ns(A), 6)];
        for (_, a) in &mut parts.namespace_authorities {
            a.authz_selection = selection.clone();
        }
        LbAdapterFixture::for_test(parts).unwrap()
    }

    fn parts(read_audit: ReadAudit) -> FixtureParts {
        FixtureParts {
            endpoints: vec![(endpoint().endpoint, endpoint().generation, ns(A))],
            assignments: vec![],
            credentials: vec![],
            now_ms: 0,
            ring_key: zeroize::Zeroizing::new([0x6b; 32]),
            principal_mirrors: vec![],
            principal_facts: vec![],
            tenant_mirrors: vec![],
            namespace_owners: vec![],
            namespace_authorities: vec![(
                ns(A),
                NamespaceAuthorityStandIn {
                    profile_id: profile().profile_id,
                    profile_version: profile().profile_version,
                    trust_class: TrustClass::TrustedInfrastructure,
                    namespace_epoch: NamespaceEpoch::new(1).unwrap(),
                    storage_format_version: NonZeroU16::new(1).unwrap(),
                    authz_selection: Selection::None,
                    read_audit,
                    storage_provider_profile_generation: ProviderProfileGeneration::new(5).unwrap(),
                },
            )],
            token_root: vec![],
            token_root_active: None,
            cluster: ClusterId::from_bytes(raw(0xC1)).unwrap(),
            holders: vec![],
        }
    }

    /// A's NsPolicy stripe 0 at generation 4 and A's bucket `BUCKET` in `state`, Unversioned, as real encoded records.
    /// S6.24 slice 1: the permit view now reads the bucket's versioning, and one-sync answers an Unversioned bucket's
    /// PUT as before (an Enabled one's only in a bed build, [`store_versioned`]), so the harness's default bucket is the
    /// one main's one-sync tests model.
    pub(super) fn store(state: BucketState) -> MemPolicyStore {
        store_versioned(state, Versioning::Unversioned as i32)
    }

    /// [`store`] with A's bucket's stored versioning `versioning`.
    pub(super) fn store_versioned(state: BucketState, versioning: i32) -> MemPolicyStore {
        let mut m = MemPolicyStore::default();
        let key = PolicyStripeKey {
            scope: StripeScope::Namespace,
            stripe: 0,
        }
        .encode_in(&ns(A))
        .unwrap();
        let value = encode_owned(&ns(A), &key, &stripe0(4)).unwrap();
        m.insert(key, value);
        let key = BucketRecordKey {
            bucket: tid(BUCKET),
        }
        .encode_in(&ns(A))
        .unwrap();
        let record = BucketRecord {
            versioning,
            ..bucket_record(state)
        };
        let value = encode_owned(&ns(A), &key, &record).unwrap();
        m.insert(key, value);
        m
    }

    /// q87 MP1: `store` with A's upload `UPLOAD` of `KEY` in bucket `BUCKET`, in `state`, requesting `checksum_alg`, as a
    /// real encoded record.
    pub(super) fn with_upload(
        m: &mut MemPolicyStore,
        state: nv_stx_metadata::records::multipart::UploadState,
        checksum_alg: u32,
    ) {
        use nv_stx_metadata::authority::MultipartUploadKey;
        let key = MultipartUploadKey {
            bucket: tid(BUCKET),
            upload: nv_stx_types::id::UploadId::from_bytes(raw(UPLOAD)).unwrap(),
        }
        .encode_in(&ns(A))
        .unwrap();
        let upload = nv_stx_metadata::records::multipart::MultipartUpload {
            upload_id: raw(UPLOAD).to_vec(),
            key: KEY.to_vec(),
            initiated_ns: 1,
            owner_principal: vec![6; 16],
            state: state as i32,
            policy_generation: 4,
            encryption_profile: vec![14; 16],
            checksum_alg,
            ..Default::default()
        };
        let value = encode_owned(&ns(A), &key, &upload).unwrap();
        m.insert(key, value);
    }

    /// A's NsPolicy stripe 0 at `generation` ([`store`]'s is 4).
    pub(crate) fn stripe0(generation: u64) -> PolicyStripe {
        PolicyStripe {
            policy_generation: generation,
        }
    }

    /// A's bucket `BUCKET` in `state`, as [`store`] holds it.
    pub(crate) fn bucket_record(state: BucketState) -> BucketRecord {
        BucketRecord {
            bucket_id: raw(BUCKET).to_vec(),
            name: b"photos".to_vec(),
            owner_principal: raw(0x50).to_vec(),
            created_at_ns: 1,
            versioning: Versioning::Enabled as i32,
            encryption_profile: raw(0x0E).to_vec(),
            pipeline_generation: 1,
            bucket_policy_generation: 1,
            state: state as i32,
            context: bucket_ctx(BUCKET).to_cbe_vec(),
            provider_attachment: Vec::new(),
            folders_ever: false,
            require_whole_sha256: false,
        }
    }

    fn peer(namespaces: &[u8]) -> AuthenticatedPeer {
        AuthenticatedPeer::for_test(
            lb_service().issuer,
            namespaces.iter().map(|n| ns(*n)).collect(),
        )
    }

    fn view_of(reads: &Reads<'_>, p: &AuthenticatedPeer, n: u8) -> ExecView {
        block(reads.view(p, lb_service().admission, ns(n), Some(tid(BUCKET)))).unwrap()
    }

    fn live_a() -> LiveNamespace {
        LiveNamespace {
            profile: profile(),
            policy_generation: PolicyGeneration::new(4).unwrap(),
            storage_format: StorageFormatVersion(1),
            namespace_epoch: NamespaceEpoch::new(1).unwrap(),
        }
    }

    /// [`store`] with A's bucket's field 64 set to `field64`.
    fn store_with_lock(field64: Vec<u8>) -> MemPolicyStore {
        let mut m = store(BucketState::Active);
        let key = BucketRecordKey {
            bucket: tid(BUCKET),
        }
        .encode_in(&ns(A))
        .unwrap();
        let record = BucketRecord {
            provider_attachment: field64,
            folders_ever: false,
            require_whole_sha256: false,
            ..bucket_record(BucketState::Active)
        };
        m.insert(key.clone(), encode_owned(&ns(A), &key, &record).unwrap());
        m
    }

    /// S4.6 Object Lock slice 2 step 2d, W1 (owner ruling nv-stx-8c 7(i) and 8), over real CP-019 reads of 0x03 in the
    /// Dispatch's view (storage's own read; the lb never sees field 64). The view carries the bucket's field 64 exactly.
    /// DENY: a lock-enabled bucket with a default rule refuses the PUT at admission, before `Accepted` (so nothing is
    /// staged): `LK_TIME_UNQUALIFIED` with the reference provider installed (no build has qualified time); with no
    /// provider (or one not owning the attachment) fail closed, `ERR_FEATURE_NOT_INSTALLED`, never "no lock". ALLOW
    /// (7(v)): an unlocked bucket is admitted with or without a provider; with the provider, a lock-enabled bucket with
    /// no rule is admitted.
    #[test]
    fn put_admission_refuses_a_default_rule_without_qualified_time() {
        use crate::exec::versioning::{admit_put_retention, object_policy};
        use nv_stx_object_io::pipeline::versioning::{
            DefaultRetention, LockConfig, RetentionMode, RetentionPeriod, with_lock_config,
        };
        let fx = fixture();
        // PRESERVE: unlocked, with and without a provider
        let reads = ExecReads::new(store(BucketState::Active), &fx);
        let v = view_of(&reads, &peer(&[A]), A);
        assert!(v.bucket_lock().is_empty());
        assert!(admit_put_retention(None, Some(&v)).is_ok());
        assert!(admit_put_retention(object_policy(), Some(&v)).is_ok());
        // DENY, no provider owning it: a foreign attachment present is refused, never read as "no lock"
        let o = nv_stx_types::ProviderRef {
            package: nv_stx_types::id::PackageId::from_bytes([0x4C; 16]).unwrap(),
            release: nv_stx_types::id::ReleaseId::from_bytes([0x4D; 16]).unwrap(),
            release_digest: nv_stx_types::ArtifactDigest::from_cbe([0x4E; 32]),
        };
        let foreign = nv_stx_types::ProviderAttachment::new(o, 1, vec![0xB1, 0, 0, 0, 0, 0, 0])
            .unwrap()
            .to_cbe_vec();
        let reads = ExecReads::new(store_with_lock(foreign.clone()), &fx);
        let v = view_of(&reads, &peer(&[A]), A);
        assert_eq!(v.bucket_lock(), foreign.as_slice(), "the view's field 64");
        for p in [None, object_policy()] {
            assert_eq!(
                admit_put_retention(p, Some(&v)).unwrap_err().code(),
                err::ERR_FEATURE_NOT_INSTALLED
            );
        }
        // with the reference provider installed: its own attachment, with and without a rule
        let Some(p) = object_policy() else {
            return;
        };
        let rule = LockConfig {
            default_retention: Some(DefaultRetention {
                mode: RetentionMode::Compliance,
                period: RetentionPeriod::Years(7),
            }),
        };
        let none = LockConfig {
            default_retention: None,
        };
        let enabled = Versioning::Enabled as i32;
        let with_rule = with_lock_config(Some(p), &[], enabled, &rule).unwrap();
        let reads = ExecReads::new(store_with_lock(with_rule), &fx);
        let v = view_of(&reads, &peer(&[A]), A);
        assert_eq!(
            admit_put_retention(Some(p), Some(&v)).unwrap_err().code(),
            nv_stx_errors::lk::LK_TIME_UNQUALIFIED
        );
        let no_rule = with_lock_config(Some(p), &[], enabled, &none).unwrap();
        let reads = ExecReads::new(store_with_lock(no_rule), &fx);
        let v = view_of(&reads, &peer(&[A]), A);
        assert!(admit_put_retention(Some(p), Some(&v)).is_ok());
    }

    /// D9-4 pilot (the GET audit fix's review HIGH). PRESERVE: a namespace whose policy is `NotRequired` may be served a
    /// GET. DENY: one that requires read audit is not, and neither is a namespace with no policy (B: no stand-in).
    #[test]
    fn a_get_is_served_only_where_read_audit_is_not_required() {
        let fx = fixture_with(ReadAudit::NotRequired);
        let reads = ExecReads::new(store(BucketState::Active), &fx);
        assert!(view_of(&reads, &peer(&[A, B]), A).reads_need_no_audit());
        assert!(!view_of(&reads, &peer(&[A, B]), B).reads_need_no_audit());
        let fx = fixture_with(ReadAudit::Required);
        let reads = ExecReads::new(store(BucketState::Active), &fx);
        assert!(!view_of(&reads, &peer(&[A]), A).reads_need_no_audit());
    }

    /// S6.24 slice 1 (a), over real CP-019 reads of A's BucketRecord in the Dispatch's view: the view carries the
    /// bucket's stored `versioning` from the same snapshot as its context (Enabled, Suspended, Unversioned exactly);
    /// DENY: no bucket answered (a Deleting bucket, another namespace's view) carries `0`, never another state's value.
    #[test]
    fn s624_the_view_carries_the_buckets_versioning() {
        let fx = fixture();
        for v in [
            Versioning::Unversioned,
            Versioning::Enabled,
            Versioning::Suspended,
        ] {
            let reads = ExecReads::new(store_versioned(BucketState::Active, v as i32), &fx);
            let view = view_of(&reads, &peer(&[A, B]), A);
            assert_eq!(view.bucket_versioning(), v as i32, "{v:?}");
            assert_eq!(reads.store().snapshots(), 1, "{v:?}: one snapshot");
            assert_eq!(view_of(&reads, &peer(&[A, B]), B).bucket_versioning(), 0);
        }
        let enabled = Versioning::Enabled as i32;
        let reads = ExecReads::new(store_versioned(BucketState::Deleting, enabled), &fx);
        let view = view_of(&reads, &peer(&[A]), A);
        assert_eq!(view.bucket(&ns(A), tid(BUCKET)), None);
        assert_eq!(
            view.bucket_versioning(),
            0,
            "a Deleting bucket is no bucket"
        );
    }

    /// PRESERVE: the view answers its own scope's real values, from exactly one snapshot. DENY: another namespace of
    /// the same tenant, the same bucket ID under it, another bucket, another endpoint and another service get `None`.
    #[test]
    fn the_view_answers_its_own_scope_and_bucket_only() {
        let fx = fixture();
        let reads = ExecReads::new(store(BucketState::Active), &fx);
        let v = view_of(&reads, &peer(&[A, B]), A);
        assert_eq!(reads.store().snapshots(), 1, "one snapshot per Dispatch");
        assert_eq!(v.namespace(&ns(A)), Some(live_a()));
        assert_eq!(v.bucket(&ns(A), tid(BUCKET)), Some(bucket_ctx(BUCKET)));
        assert_eq!(
            v.endpoint(&ns(A), endpoint().endpoint),
            Some(endpoint().generation)
        );
        assert_eq!(
            v.admission(&lb_service().issuer),
            Some(lb_service().admission)
        );
        assert_eq!(v.namespace(&ns(B)), None);
        assert_eq!(v.bucket(&ns(B), tid(BUCKET)), None);
        assert_eq!(v.bucket(&ns(A), tid(0x15)), None);
        assert_eq!(v.endpoint(&ns(B), endpoint().endpoint), None);
        assert_eq!(v.endpoint(&ns(A), tid(0x0D)), None);
        assert_eq!(v.admission(&worker()), None);
        // DENY: an admission the session holds for another service is never answered as the peer's, even when the
        // peer itself asks (the view's second condition); PRESERVE above: the peer's own admission is
        let foreign = AdmissionRef {
            service: worker(),
            ..lb_service().admission
        };
        let p = peer(&[A]);
        let v = block(reads.view(&p, foreign, ns(A), Some(tid(BUCKET)))).unwrap();
        assert_eq!(v.admission(&lb_service().issuer), None);
        assert_eq!(v.admission(&worker()), None);
        assert_eq!(v.namespace(&ns(A)), Some(live_a()));
    }

    /// DENY: a scope the peer is not authorized for reads nothing (zero snapshots) and answers nothing. PRESERVE: the
    /// same read for an authorized peer opens exactly one snapshot and answers.
    #[test]
    fn an_unauthorized_scope_reads_nothing() {
        let fx = fixture();
        let reads = ExecReads::new(store(BucketState::Active), &fx);
        let v = view_of(&reads, &peer(&[B]), A);
        assert_eq!(
            reads.store().snapshots(),
            0,
            "the acceptance rule runs before any read"
        );
        assert_eq!(v.namespace(&ns(A)), None);
        assert_eq!(v.bucket(&ns(A), tid(BUCKET)), None);
        assert_eq!(v.endpoint(&ns(A), endpoint().endpoint), None);
        let v = view_of(&reads, &peer(&[A]), A);
        assert_eq!(reads.store().snapshots(), 1);
        assert_eq!(v.namespace(&ns(A)), Some(live_a()));
    }

    /// DENY: a `Deleting` or `Tombstoned` bucket is not answered (a `Deleting` record keeps its context). PRESERVE: the
    /// same record `Active` is.
    #[test]
    fn only_an_active_bucket_is_answered() {
        let fx = fixture();
        for (state, want) in [
            (BucketState::Deleting, None),
            (BucketState::Tombstoned, None),
            (BucketState::Active, Some(bucket_ctx(BUCKET))),
        ] {
            let reads = ExecReads::new(store(state), &fx);
            let v = view_of(&reads, &peer(&[A]), A);
            assert_eq!(v.bucket(&ns(A), tid(BUCKET)), want, "{state:?}");
        }
    }

    /// DENY: a store failure is `Err` (row 0 in `admit`), never an empty view.
    #[test]
    fn a_store_failure_is_an_error() {
        let fx = fixture();
        let mut m = store(BucketState::Active);
        m.set_down(true);
        let reads = ExecReads::new(m, &fx);
        let (r, events) = captured(|| {
            block(reads.view(
                &peer(&[A]),
                lb_service().admission,
                ns(A),
                Some(tid(BUCKET)),
            ))
        });
        assert_eq!(r.unwrap_err(), ReadFailed);
        // plan L1: the log line names the code and the scope, at warn (an availability failure)
        assert!(
            events.contains("WARN") && events.contains("MD_QUORUM_UNAVAILABLE"),
            "{events}"
        );
        assert!(
            events.contains(&format!("{:?}", ns(A).namespace)),
            "{events}"
        );
    }

    /// DENY (INV-MD-05): B's correctly stamped record planted at A's key is refused, and the error line carries the
    /// code and the scope IDs only, never the bucket's name (plan L1, SEAM-18 INV-TEL-10). PRESERVE: the unplanted store
    /// answers A's bucket (`the_view_answers_its_own_scope_and_bucket_only`).
    #[test]
    fn an_integrity_failure_is_logged_with_the_code_and_scope_only() {
        let fx = fixture();
        let mut m = store(BucketState::Active);
        let key_of = |n: u8| {
            BucketRecordKey {
                bucket: tid(BUCKET),
            }
            .encode_in(&ns(n))
            .unwrap()
        };
        let record = BucketRecord {
            bucket_id: raw(BUCKET).to_vec(),
            name: b"secret-bucket-name".to_vec(),
            owner_principal: raw(0x50).to_vec(),
            created_at_ns: 1,
            versioning: Versioning::Enabled as i32,
            encryption_profile: raw(0x0E).to_vec(),
            pipeline_generation: 1,
            bucket_policy_generation: 1,
            state: BucketState::Active as i32,
            context: bucket_ctx(BUCKET).to_cbe_vec(),
            provider_attachment: Vec::new(),
            folders_ever: false,
            require_whole_sha256: false,
        };
        let b_value = encode_owned(&ns(B), &key_of(B), &record).unwrap();
        m.insert(key_of(A), b_value);
        let reads = ExecReads::new(m, &fx);
        let (r, events) = captured(|| {
            block(reads.view(
                &peer(&[A]),
                lb_service().admission,
                ns(A),
                Some(tid(BUCKET)),
            ))
        });
        assert_eq!(r.unwrap_err(), ReadFailed);
        assert!(
            events.contains("ERROR") && events.contains("MD_OWNERSHIP_MISMATCH"),
            "{events}"
        );
        assert!(
            events.contains(&format!("{:?}", ns(A).namespace)),
            "{events}"
        );
        assert!(!events.contains("secret-bucket-name"), "{events}");
    }

    /// DENY (fail closed until the carried guard set and SEAM-03's `WriterLock` exist): both step 6 reads refuse.
    #[test]
    fn the_step_6_reads_fail_closed() {
        let fx = fixture();
        let reads = ExecReads::new(store(BucketState::Active), &fx);
        let v = view_of(&reads, &peer(&[A]), A);
        assert_eq!(v.guard_digest(&ns(A), tid(BUCKET)), Err(ReadFailed));
        let key = ObjectKey::from_wire_bytes(KEY).unwrap();
        assert_eq!(v.writer_fence(&ns(A), tid(BUCKET), &key), Err(ReadFailed));
        // D9-3a's row w: "no version at this generation" is never assumed either
        let generation = InternalGenerationId::from_bytes(raw(GEN)).unwrap();
        assert_eq!(
            v.version_at(&ns(A), tid(BUCKET), &key, generation),
            Err(ReadFailed)
        );
    }

    /// PRESERVE (SEAM-02 §3.13): the kernel's `revalidate` mints a fresh context from the lb's claim over the view.
    /// DENY: the same claim while the bucket is `Deleting` is the concealed scope mismatch.
    #[test]
    fn revalidate_over_the_view() {
        let fx = fixture();
        let p = peer(&[A]);
        let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
        let reads = ExecReads::new(store(BucketState::Active), &fx);
        let v = view_of(&reads, &p, A);
        let ctx = authority::revalidate(&lb_claim(A), &p, &v, &local().service, deadline).unwrap();
        assert_eq!(ctx.bucket(), Some(&bucket_ctx(BUCKET)));
        assert_eq!(*ctx.admission(), local().service.admission);
        let reads = ExecReads::new(store(BucketState::Deleting), &fx);
        let v = view_of(&reads, &p, A);
        let e =
            authority::revalidate(&lb_claim(A), &p, &v, &local().service, deadline).unwrap_err();
        assert_eq!(e, DomainError::ScopeMismatch);
    }

    fn admit_over(
        fx: &mut Fx,
        view: Option<&ExecView>,
        env: &proto::Envelope,
    ) -> Result<Admission, Refused> {
        let Ok(ExecRequest::Dispatch(d, kind)) = validate_envelope(env, negotiated()) else {
            panic!("a valid Dispatch");
        };
        let at = fx.at(1);
        admit(
            &mut fx.s,
            view.map(|v| v as &dyn ExecAuthority),
            env,
            d,
            kind,
            at,
        )
    }

    /// End to end through `admit` (plan §3): a valid GET over the view passes rows 1, a and c, capability steps 1-5
    /// and step 6's namespace and policy-generation reads, then refuses at the guard digest (fail closed: 12 +
    /// `AUZ_DEPENDENCY_UNAVAILABLE`), the documented E3 state. With a failed prefetch (`None` passed for this call)
    /// the same GET refuses at row 0.
    #[test]
    fn a_valid_get_over_the_view_refuses_at_step_6() {
        let store_fx = fixture();
        let reads = ExecReads::new(store(BucketState::Active), &store_fx);
        let mut fx = Fx::std();
        let g = fx.reserve(A, 1, fx.t0);
        let v = view_of(&reads, &fx.s.peer, A);
        deny(
            admit_over(&mut fx, Some(&v), &get(A, "token-get-a", g)),
            AdmitCheck::Capability,
            RpcStatus::AuthorityUnavailable,
            auz::AUZ_DEPENDENCY_UNAVAILABLE,
        );
        let mut fx = Fx::std();
        let g = fx.reserve(A, 1, fx.t0);
        deny(
            admit_over(&mut fx, None, &get(A, "token-get-a", g)),
            AdmitCheck::Authority,
            RpcStatus::AuthorityUnavailable,
            md::MD_AUTHORITY_UNAVAILABLE,
        );
    }

    /// Concealment (plan L2: the encoded refusal bytes, not the check): a scope the peer is not authorized for (row 1)
    /// and an authorized scope no authority answers (row c) are byte-identical, both before any capability check.
    #[test]
    fn an_unauthorized_scope_and_an_unanswered_scope_look_the_same() {
        let store_fx = fixture();
        let reads = ExecReads::new(store(BucketState::Active), &store_fx);
        let not_peers = {
            let mut fx = Fx::from(Spec {
                peer: vec![B],
                ..spec()
            });
            let v = view_of(&reads, &fx.s.peer, A);
            concealed_at(
                admit_over(&mut fx, Some(&v), &get(A, "token-get-a", 1)),
                AdmitCheck::Namespace,
            )
        };
        let unanswered = {
            let mut fx = Fx::std();
            let g = fx.reserve(B, 1, fx.t0);
            let v = view_of(&reads, &fx.s.peer, B);
            concealed_at(
                admit_over(&mut fx, Some(&v), &get(B, "token-get-b", g)),
                AdmitCheck::Epoch,
            )
        };
        assert_eq!(wire(&not_peers), wire(&unanswered));
    }
}

// =====================================================================================================================
// D9-3b: the worker-wide execution generation (plan D36-D9-3 §21.2, the draw; §21.7 MED-B5)
// =====================================================================================================================

/// A session on the worker counter `executions`.
fn on_counter(executions: &Arc<Executions>) -> Fx {
    Fx::from(Spec {
        executions: Some(executions.clone()),
        ..spec()
    })
}

/// PRESERVE (MED-B5): one counter per worker, shared by its sessions: generations drawn on two sessions strictly
/// increase across both, and a PUT's admission carries its pass bound to its own generation (a GET has none).
#[test]
fn execution_generations_increase_across_two_sessions() {
    let executions = Arc::new(Executions::new());
    let (mut one, mut two) = (on_counter(&executions), on_counter(&executions));
    let g = reserve_write(&mut one, A, 1);
    let first = admitted(one.admit(&put(A, "token-put-stage-a", GEN, Some(3), g), one.at(1)));
    let g = two.reserve(A, 1, two.t0);
    let second = admitted(two.admit(&get(A, "token-get-a", g), two.at(1)));
    let g = one.reserve(A, 2, one.t0);
    let mut env = get(A, "token-get-a", g);
    set_attempt(&mut env, 2);
    let third = admitted(one.admit(&env, one.at(2)));
    let drawn: Vec<u64> = [&first, &second, &third]
        .iter()
        .map(|a| a.execution.get())
        .collect();
    assert_eq!(drawn, vec![1, 2, 3]);
    assert_eq!(executions.last(), 3);
    assert!(first.stage_pass.is_some(), "a PUT head records its pass");
    assert!(second.stage_pass.is_none() && third.stage_pass.is_none());
}

/// DENY: a refused `Dispatch` draws nothing (the counter is unchanged); PRESERVE: the valid one then draws 1.
#[test]
fn a_refused_dispatch_draws_no_execution() {
    let mut fx = Fx::std();
    let g = reserve_write(&mut fx, A, 1);
    let mut flipped = put(A, "token-put-stage-a", GEN, Some(3), g);
    flip_tag(&mut flipped);
    deny_capability(fx.admit(&flipped, fx.at(1)));
    deny_capability(fx.admit(&put(A, "token-put-stage-a", GEN2, Some(3), g), fx.at(1)));
    assert_eq!(fx.executions.last(), 0);
    let a = admitted(fx.admit(&put(A, "token-put-stage-a", GEN, Some(3), g), fx.at(2)));
    assert_eq!((a.execution.get(), fx.executions.last()), (1, 1));
}

/// DENY: a duplicate attaches and draws nothing; it carries only the dedupe key, so no second pass is reachable.
/// PRESERVE: the first admission keeps generation 1 and its one pass.
#[test]
fn a_duplicate_draws_no_execution() {
    let mut fx = Fx::std();
    let g = reserve_write(&mut fx, A, 1);
    let env = put(A, "token-put-stage-a", GEN, Some(3), g);
    let first = admitted(fx.admit(&env, fx.at(1)));
    match fx.admit(&env, fx.at(2)) {
        Ok(Admission::Duplicate(k)) => assert_eq!(k, first.dedupe),
        other => panic!("expected Duplicate, got {other:?}"),
    }
    assert_eq!(fx.executions.last(), 1);
    assert_eq!(first.execution.get(), 1);
    assert!(first.stage_pass.is_some());
}

/// DENY (MED-B5): a draw that would wrap refuses the admission (20 + `ERR_RESERVE_EXHAUSTED`) and reuses no generation;
/// PRESERVE: the last generation below the wrap is still drawn.
#[test]
fn a_wrapping_execution_generation_refuses() {
    let mut fx = Fx::from(Spec {
        executions: Some(Arc::new(Executions::after(u64::MAX))),
        ..spec()
    });
    let g = reserve_write(&mut fx, A, 1);
    deny(
        fx.admit(&put(A, "token-put-stage-a", GEN, Some(3), g), fx.at(1)),
        AdmitCheck::Execution,
        RpcStatus::ResourceExhausted,
        err::ERR_RESERVE_EXHAUSTED,
    );
    assert_eq!(fx.executions.last(), u64::MAX);
    assert_eq!(fx.s.dedupe_len(), 0, "a refused draw records no execution");
    let mut fx = Fx::from(Spec {
        executions: Some(Arc::new(Executions::after(u64::MAX - 1))),
        ..spec()
    });
    let g = reserve_write(&mut fx, A, 1);
    let a = admitted(fx.admit(&put(A, "token-put-stage-a", GEN, Some(3), g), fx.at(1)));
    assert_eq!(a.execution.get(), u64::MAX);
}

#[path = "put_tests.rs"]
mod put_tests;

#[path = "bucket_tests.rs"]
mod bucket_tests;

// the S1 slice (SEAM-18 §3.7): a real admission refusal read back from the node spool; the D1 bed names
#[path = "audit_s1_tests.rs"]
mod audit_s1_tests;

#[cfg(test)]
#[path = "principal_tests.rs"]
mod principal_tests;

// S4.7: admission of an IdentityMapping Dispatch and the operations after it
#[path = "identity_mapping_tests.rs"]
mod identity_mapping_tests;

// S4.7 (WP-D3-07): admission of a FolderSecurity Dispatch and the operations after it
#[path = "folder_security_tests.rs"]
mod folder_security_tests;

// S4.7 (SEAM-14 §3.16): a derived output's FILE_ADD_FILE decision for its invoking principal, over `bed_view`'s store
#[cfg(feature = "dev-gate")]
#[path = "derived_folder_tests.rs"]
mod derived_folder_tests;

/// A GET's dedupe terms in namespace `n` for `key`.
fn terms_of(n: u8, key: &[u8]) -> DedupeTerms {
    DedupeTerms {
        scope: ns(n),
        capability_id: [0x11; 16],
        bucket: [0x22; 16],
        key: key.to_vec(),
        generation: [0x33; 16],
        declared_len: None,
    }
}

fn dkey(i: u32) -> DedupeKey {
    DedupeKey {
        request_id: [0x0B; 16],
        route_attempt: i,
    }
}

/// Check 2's digest (SEAM-08 §3.9): two terms that differ in any one field digest apart, so no field the digest left
/// out could turn a reused id into a `Duplicate` (scope, token, bucket, key, generation, declared length, and a key
/// boundary moved into `declared_len`'s encoding).
#[test]
fn deny_2_terms_differing_in_any_field_digest_apart() {
    let base = terms_of(A, b"k");
    let mut variants = vec![terms_of(B, b"k"), terms_of(A, b"k2"), terms_of(A, b"")];
    let mut t = terms_of(A, b"k");
    t.capability_id[15] ^= 1;
    variants.push(t);
    let mut t = terms_of(A, b"k");
    t.bucket[0] ^= 1;
    variants.push(t);
    let mut t = terms_of(A, b"k");
    t.generation[7] ^= 1;
    variants.push(t);
    let mut t = terms_of(A, b"k");
    t.declared_len = Some(0);
    variants.push(t);
    let mut t = terms_of(A, b"k");
    t.declared_len = Some(1);
    variants.push(t);
    let mut digests: Vec<[u8; 32]> = variants.iter().map(DedupeTerms::digest).collect();
    for d in &digests {
        assert_ne!(*d, base.digest(), "a changed field must change the digest");
    }
    digests.push(base.digest());
    let n = digests.len();
    digests.sort_unstable();
    digests.dedup();
    assert_eq!(
        digests.len(),
        n,
        "every variant digests apart from every other"
    );
    // PRESERVE: the same terms digest alike (a true replay is a `Duplicate`)
    assert_eq!(terms_of(A, b"k").digest(), base.digest());
}

/// Check 2's table (SEAM-08 §3.9): DENY, a replay inside `grant_ttl_ms` is answered (`Duplicate`, or `Mismatch` for
/// other terms) until its entry expires, and a table full of live entries refuses; an expired entry frees its slot.
#[test]
fn deny_2_a_replay_inside_grant_ttl_is_answered_and_a_live_full_table_refuses() {
    let t0 = Instant::now();
    let at = |ms: u64| t0 + Duration::from_millis(ms);
    let ttl = credits::GRANT_TTL;
    let mut table = DedupeTable::new(2);
    let d = terms_of(A, b"k").digest();
    assert_eq!(table.check(&dkey(1), &d, at(0)), DedupeCheck::New);
    table.insert(dkey(1), d, at(0) + ttl);
    // a replay just before the entry's expiry: still answered
    let last = ttl.saturating_sub(Duration::from_millis(1));
    assert_eq!(table.check(&dkey(1), &d, t0 + last), DedupeCheck::Duplicate);
    let other = terms_of(B, b"k").digest();
    assert_eq!(
        table.check(&dkey(1), &other, t0 + last),
        DedupeCheck::Mismatch
    );
    assert_eq!(table.check(&dkey(2), &d, at(1)), DedupeCheck::New);
    table.insert(dkey(2), d, at(1) + ttl);
    // full of live entries: a new key is refused, the live ones still answer
    assert_eq!(table.check(&dkey(3), &d, at(2)), DedupeCheck::Full);
    assert_eq!(table.check(&dkey(1), &d, at(2)), DedupeCheck::Duplicate);
    // PRESERVE: once the first expires, its slot is free and it is no longer a replay
    assert_eq!(table.check(&dkey(3), &d, at(0) + ttl), DedupeCheck::New);
    assert_eq!(table.len(), 1);
}

/// Check 2's bound (ALLOW): a burst at twice the measured 64 KiB GET c32 rate per session (about 1.7k admissions/s,
/// nv-stx7 #31) for a whole `grant_ttl_ms` and more never fills the default table; each entry stays answerable for its
/// whole window.
#[test]
fn allow_2_a_burst_at_twice_the_c32_rate_never_exhausts_the_default_table() {
    let t0 = Instant::now();
    let ttl = credits::GRANT_TTL;
    let mut table = DedupeTable::new(ExecLimits::default().dedupe_entries);
    let d = terms_of(A, b"k").digest();
    // 3,400 admissions/s for 3 s: every 294 us
    let step = Duration::from_micros(294);
    let mut now = t0;
    let mut peak = 0;
    for i in 0..10_200u32 {
        assert_eq!(
            table.check(&dkey(i), &d, now),
            DedupeCheck::New,
            "admission {i}"
        );
        table.insert(dkey(i), d, now + ttl);
        peak = peak.max(table.len());
        now += step;
    }
    assert!(peak < ExecLimits::default().dedupe_entries, "peak {peak}");
    // the burst's last admission is still a replay inside its window
    assert_eq!(table.check(&dkey(10_199), &d, now), DedupeCheck::Duplicate);
}

/// WP-D1-07 slice 2: put.admit on a PutObject (`exec::put_admit`), the zero-plugin default and every refusal.
#[cfg(feature = "data-path")]
pub(crate) mod put_admit_gate {
    use super::*;
    use crate::exec::put_admit::run as run_with;
    use crate::exec::spans;
    use nv_stx_extension_api::dispatch::{HookDispatcher, MetadataView};
    use nv_stx_extension_api::errors::ExtError;
    use nv_stx_extension_api::hooks::{BoundedReason, GateOutcome, HookId};
    use nv_stx_extension_api::plan::{PlanOperation, PlanRef};

    /// `put.admit` with no package named (the span is tested on its own below).
    fn run(
        g: &dyn HookDispatcher,
        ctx: &RequestContext,
        t: &px::PutTarget,
    ) -> Result<(), (RpcStatus, nv_stx_errors::ErrorCode)> {
        run_with(g, None, false, ctx, t)
    }

    /// WP-D1-07 task 6 (SEAM-18 §3.14): a provider's `put.admit` is the Dispatch's one `ext.hook` line, naming the
    /// package, the mode and the outcome; a refusal names its code and counts as failed. PRESERVE: the zero-plugin host
    /// runs no hook and writes no line (INV-EXT-38), and neither does a call outside an open Dispatch.
    #[test]
    fn a_provider_s_put_admit_is_one_ext_hook_span_and_the_zero_plugin_host_writes_none() {
        const PKG: [u8; 32] = [0x5a; 32];
        let ctx = put_ctx();
        spans::open();
        assert_eq!(
            run_with(&*zero_plugin_gate(), None, false, &ctx, &target(true)),
            Ok(())
        );
        assert!(spans::close().is_empty(), "the zero-plugin host ran a hook");
        for (answer, outcome, failed) in [
            (Ok(GateOutcome::Continue), "continue", 0),
            (
                Ok(GateOutcome::Deny {
                    reason: BoundedReason::new("dataset-id metadata is required"),
                    code: None,
                }),
                "EXT_HOOK_DENIED",
                1,
            ),
            (Err(ExtError::HookTimeout), "EXT_HOOK_TIMEOUT", 1),
            (Err(ExtError::WorkerCrashed), "EXT_WORKER_CRASHED", 1),
        ] {
            spans::open();
            let _ = run_with(&fixed(answer), Some(PKG), false, &ctx, &target(true));
            let lines = spans::close();
            assert_eq!(lines.len(), 1, "{outcome}: {lines:?}");
            let c = &lines[0];
            assert_eq!(
                (c.op, c.calls, c.failed),
                (spans::EXT_HOOK, 1, failed),
                "{outcome}"
            );
            assert_eq!(
                c.ext,
                Some(spans::HookSpan {
                    hook: "put.admit",
                    package: PKG,
                    mode: "sync",
                    outcome,
                    binding_generation: None,
                    receipt: None,
                    release: None,
                })
            );
        }
        // no Dispatch open: the provider still answers, and nothing is recorded
        assert_eq!(
            run_with(
                &fixed(Ok(GateOutcome::Continue)),
                Some(PKG),
                false,
                &ctx,
                &target(true)
            ),
            Ok(())
        );
        assert!(spans::close().is_empty());
    }

    /// WP-D2-03 task 8 (SEAM-16 §3.9 0x0009, INV-EXT-23): `get.admit` asks the gate with the resolved version's
    /// Content-Type and metadata and records its own `ext.hook` line; `continue` serves, and a veto or a failed gate
    /// refuses with its registered code (INV-EXT-18), never a pass.
    #[test]
    fn get_admit_asks_the_gate_with_the_version_s_metadata_and_refuses_on_a_veto_or_a_failure() {
        const PKG: [u8; 32] = [0x5d; 32];
        let ctx = put_ctx();
        let md: [(&[u8], &[u8]); 2] = [
            (b"x-nvstx-plugin-dev-schema-version", b"3"),
            (b"owner", b"team-a"),
        ];
        let view = || MetadataView {
            content_type: b"text/csv",
            user_metadata: &md,
        };
        for (answer, want, outcome, failed) in [
            (Ok(GateOutcome::Continue), Ok(()), "continue", 0),
            (
                Ok(GateOutcome::Deny {
                    reason: BoundedReason::new("schema-version 3 only"),
                    code: None,
                }),
                Err((RpcStatus::Failed, nv_stx_errors::ext::EXT_HOOK_DENIED)),
                "EXT_HOOK_DENIED",
                1,
            ),
            (
                Err(ExtError::WorkerCrashed),
                Err((RpcStatus::Failed, nv_stx_errors::ext::EXT_WORKER_CRASHED)),
                "EXT_WORKER_CRASHED",
                1,
            ),
        ] {
            let g = fixed(answer);
            spans::open();
            let got =
                crate::exec::put_admit::run_view(&g, Some(PKG), false, &ctx, "get.admit", view());
            let lines = spans::close();
            assert_eq!(got, want, "{outcome}");
            assert_eq!(
                *g.1.lock().unwrap(),
                [(0x0009, b"text/csv".to_vec(), 2)],
                "{outcome}: the gate saw get.admit and the version's metadata"
            );
            let l: Vec<_> = lines
                .iter()
                .map(|l| (l.op, l.calls, l.failed, l.ext.map(|e| (e.hook, e.outcome))))
                .collect();
            assert_eq!(
                l,
                [(spans::EXT_HOOK, 1, failed, Some(("get.admit", outcome)))],
                "{outcome}"
            );
        }
    }

    /// A gate that continues every `put.admit` and answers `object.pre-publish` with one result.
    struct PrePublishes(Result<nv_stx_extension_api::dispatch::PrePublishOutcome, ExtError>);

    impl HookDispatcher for PrePublishes {
        fn plan(&self, _: &RequestContext, _: PlanOperation) -> Result<PlanRef, ExtError> {
            Ok(PlanRef::Empty)
        }
        fn metadata_gate(
            &self,
            _: &RequestContext,
            _: HookId,
            _: MetadataView<'_>,
            _: Duration,
        ) -> Result<GateOutcome, ExtError> {
            Ok(GateOutcome::Continue)
        }
        fn pre_publish(
            &self,
            _: &RequestContext,
            _: HookId,
            _: nv_stx_extension_api::dispatch::CandidateView<'_>,
            _: Duration,
        ) -> Result<nv_stx_extension_api::dispatch::PrePublishOutcome, ExtError> {
            self.0.clone()
        }
    }

    /// WP-D2-02 (the bed's `put.admit calls 2, failed 1`, evidence wp-d2-02-pre-publish-bed-x86-20261108): a gated
    /// PUT's two hooks are two `ext.hook` lines, each naming its own hook and outcome. An allowed pre-publish
    /// (`publish`) is not a failure; a denied one is, on its own line, while put.admit's line stays `continue`.
    #[test]
    fn a_gated_put_s_two_hooks_are_two_ext_hook_lines_and_an_allowed_pre_publish_is_not_failed() {
        use nv_stx_extension_api::dispatch::PrePublishOutcome;
        const PKG: [u8; 32] = [0x5b; 32];
        let ctx = put_ctx();
        let key = ObjectKey::from_wire_bytes(KEY).unwrap();
        let md = nv_stx_object_io::pipeline::engine::PutMetadata::default();
        for (answer, outcome, failed) in [
            (
                Ok(PrePublishOutcome::Publish {
                    metadata: vec![(b"seen-size".to_vec(), b"3".to_vec())],
                }),
                "publish",
                0,
            ),
            (
                Ok(PrePublishOutcome::Deny {
                    reason: BoundedReason::new("deny- keys are refused"),
                }),
                "EXT_HOOK_DENIED",
                1,
            ),
        ] {
            let g = crate::exec::pre_publish::PrePublishGate {
                gate: Arc::new(PrePublishes(answer)),
                package: PKG,
                optional: false,
                receipts: None,
            };
            spans::open();
            assert_eq!(
                run_with(&*g.gate, Some(PKG), false, &ctx, &target(false)),
                Ok(())
            );
            let c = crate::exec::pre_publish::Candidate {
                bucket: tid(BUCKET),
                key: &key,
                len: 3,
                metadata: &md,
            };
            let published = crate::exec::pre_publish::run(&g, &ctx, &c, None);
            assert_eq!(published.is_ok(), failed == 0, "{outcome}");
            let lines = spans::close();
            let got: Vec<_> = lines
                .iter()
                .map(|l| (l.op, l.calls, l.failed, l.ext.map(|e| (e.hook, e.outcome))))
                .collect();
            assert_eq!(
                got,
                [
                    (spans::EXT_HOOK, 1, 0, Some(("put.admit", "continue"))),
                    (
                        spans::EXT_HOOK,
                        1,
                        failed,
                        Some(("object.pre-publish", outcome))
                    ),
                ],
                "{outcome}"
            );
        }
    }

    /// WP-D2-03 task 3 (b) (XO binding): a CompleteMultipartUpload's pre-publish answer mints a receipt bound to the
    /// ordered parts' digest and goes through the same release decision as a PUT's. ALLOW: an allowing gate with a
    /// clean receipt publishes. DENY: the same allow whose receipt expired before the decision (a clock that jumps past
    /// its lifetime) is refused with nothing to publish (`complete_upload_gated` returns the gate's `Err` before any
    /// commit), and so is a veto. The receipt names the Complete's candidate generation.
    #[test]
    fn a_gated_complete_publishes_only_on_a_releasing_receipt_over_its_parts() {
        use crate::exec::receipts::ReceiptBook;
        use nv_stx_extension_api::dispatch::PrePublishOutcome;
        use std::sync::atomic::{AtomicU64, Ordering};
        static T: AtomicU64 = AtomicU64::new(1_000);
        fn jumping() -> u64 {
            T.fetch_add(10, Ordering::SeqCst)
        }
        const PKG: [u8; 32] = [0x5b; 32];
        let ctx = put_ctx();
        let key = ObjectKey::from_wire_bytes(KEY).unwrap();
        let none = nv_stx_object_io::pipeline::engine::PutMetadata::default();
        let c = crate::exec::pre_publish::Candidate {
            bucket: tid(BUCKET),
            key: &key,
            len: 6 << 20,
            metadata: &none,
        };
        let node = nv_stx_types::id::NodeId::from_bytes([0x11; 16]).unwrap();
        let generation: InternalGenerationId = tid(BUCKET);
        let parts_digest = [0x9A; 32];
        let allow = || Ok(PrePublishOutcome::Publish { metadata: vec![] });
        let gate = |answer, book: ReceiptBook| crate::exec::pre_publish::PrePublishGate {
            gate: Arc::new(PrePublishes(answer)),
            package: PKG,
            optional: false,
            receipts: Some(Arc::new(book)),
        };
        // ALLOW
        let steady = ReceiptBook::with_clock(node, PKG, 1, None, || 1_000).unwrap();
        let g = gate(allow(), steady);
        assert_eq!(
            crate::exec::pre_publish::run(&g, &ctx, &c, Some((generation, parts_digest))),
            Ok(none.clone())
        );
        // DENY: the allow's receipt expired before the decision
        let late = ReceiptBook::with_clock(node, PKG, 1, Some(1), jumping).unwrap();
        let g = gate(allow(), late);
        assert_eq!(
            crate::exec::pre_publish::run(&g, &ctx, &c, Some((generation, parts_digest))),
            Err((RpcStatus::Internal, nv_stx_errors::err::ERR_INTERNAL))
        );
        // DENY: a veto
        let steady = ReceiptBook::with_clock(node, PKG, 1, None, || 1_000).unwrap();
        let g = gate(
            Ok(PrePublishOutcome::Deny {
                reason: BoundedReason::new("no"),
            }),
            steady,
        );
        assert_eq!(
            crate::exec::pre_publish::run(&g, &ctx, &c, Some((generation, parts_digest))),
            Err((RpcStatus::Failed, nv_stx_errors::ext::EXT_HOOK_DENIED))
        );
    }

    /// S3.3 (WP-D2-03): a gated answer the kernel releases hands the publication its release decision for the version
    /// release row: `Released`, the one clean receipt as a ref on the bed binding's pre-publish hook, at the book's
    /// binding-set generation. With no receipt book (no decision taken) there is none, and the row stays the ungated one.
    #[test]
    fn a_released_gate_answer_carries_its_decision_for_the_release_row() {
        use crate::exec::receipts::ReceiptBook;
        use nv_stx_extension_api::dispatch::PrePublishOutcome;
        use nv_stx_types::processing::{EvidenceState, ReleaseState};
        const PKG: [u8; 32] = [0x5b; 32];
        let ctx = put_ctx();
        let key = ObjectKey::from_wire_bytes(KEY).unwrap();
        let none = nv_stx_object_io::pipeline::engine::PutMetadata::default();
        let c = crate::exec::pre_publish::Candidate {
            bucket: tid(BUCKET),
            key: &key,
            len: 3,
            metadata: &none,
        };
        let node = nv_stx_types::id::NodeId::from_bytes([0x11; 16]).unwrap();
        let generation: InternalGenerationId = tid(BUCKET);
        let gate = |receipts| crate::exec::pre_publish::PrePublishGate {
            gate: Arc::new(PrePublishes(Ok(PrePublishOutcome::Publish {
                metadata: vec![],
            }))),
            package: PKG,
            optional: false,
            receipts,
        };
        let book = ReceiptBook::with_clock(node, PKG, 3, None, || 1_000).unwrap();
        let g = gate(Some(Arc::new(book)));
        let (md, decided) = crate::exec::pre_publish::run_released(
            &g,
            &ctx,
            &c,
            Some((generation, [0x9A; 32])),
            &[],
        )
        .unwrap();
        assert_eq!(md, none);
        let r = decided.expect("a released gated answer carries its decision");
        assert_eq!(r.state, ReleaseState::Released);
        assert_eq!(r.binding_set_generation.get(), 3);
        assert_eq!(r.receipts.len(), 1);
        assert_eq!(r.receipts[0].evidence, EvidenceState::Clean);
        assert_eq!(
            Some(r.receipts[0].hook),
            nv_stx_extension_api::hooks::HookId::from_name("object.pre-publish").map(|h| h.code())
        );
        // no receipt book: no decision, the ungated row
        let g = gate(None);
        assert_eq!(
            crate::exec::pre_publish::run_released(
                &g,
                &ctx,
                &c,
                Some((generation, [0x9A; 32])),
                &[]
            ),
            Ok((none.clone(), None))
        );
    }

    /// WP-D2-03 task 4, Q3 (c), and the `gated_complete` wiring (task 3 (b) review MED): a Complete bound to a
    /// pre-publish gate hands object-io the answer gate and, in its request, the proposal gate the commit runs inside
    /// its version transaction. ALLOW: the admission's pipeline and policy generations still hold, and the answer's
    /// receipt binds the Complete's generation and ordered-parts digest (it is found for that digest, never another).
    /// DENY: a moved pipeline or policy generation, or a missing record, refuses (`IO_PUBLISH_CONFLICT`); object-io's
    /// commit then publishes nothing (`a_complete_s_gate_runs_in_its_transaction_on_its_own_reads`).
    #[test]
    fn a_gated_complete_carries_its_proposal_gate_and_binds_its_receipt_to_the_parts() {
        use crate::exec::receipts::ReceiptBook;
        use crate::exec::tests::bed_view;
        use nv_stx_extension_api::dispatch::PrePublishOutcome;
        use nv_stx_metadata::records::policy_state::{BucketRecord, BucketState};
        use nv_stx_metadata::records::publication::PolicyStripe;
        use nv_stx_object_io::pipeline::multipart::{CompleteCandidate, CompleteRequest};
        use nv_stx_object_io::pipeline::publication::GateFacts;
        const PKG: [u8; 32] = [0x5b; 32];
        let ctx = put_ctx();
        let key = ObjectKey::from_wire_bytes(KEY).unwrap();
        let generation: InternalGenerationId = tid(BUCKET);
        let req = CompleteRequest {
            expected_head: None,
            if_none_match_any: false,
            versioning: None,
            retention_time: None,
            ctx: &ctx,
            bucket: tid(BUCKET),
            key: &key,
            upload_id: tid(0x71),
            generation,
            commit_id: tid(0x72),
            manifest_id: tid(0x73),
            parts: &[],
            committed_at_ns: 1,
            placement_generation: 1,
            handoff_event_id: tid(0x74),
            committed_event_id: None,
            audit: nv_stx_object_io::pipeline::multipart::CompleteAudit {
                audit_event_id: tid(0xA7),
                outbox_event_id: tid(0xA8),
            },
            metadata: None,
            gated: None,
            gate: None,
            release: None,
            metered: false,
        };
        let node = nv_stx_types::id::NodeId::from_bytes([0x11; 16]).unwrap();
        let book = Arc::new(ReceiptBook::with_clock(node, PKG, 1, Some(60_000), || 1_000).unwrap());
        let g = crate::exec::pre_publish::PrePublishGate {
            gate: Arc::new(PrePublishes(Ok(PrePublishOutcome::Publish {
                metadata: vec![],
            }))),
            package: PKG,
            optional: false,
            receipts: Some(book.clone()),
        };
        let pipeline = ctx.bucket().unwrap().pipeline_generation.get();
        let policy = ctx.policy_generation().get();
        let record = |p: u64| {
            let mut b = bed_view::bucket_record(BucketState::Active);
            b.pipeline_generation = p;
            b
        };
        let parts_digest = [0x9A; 32];
        // S4.7 folder ACL slice B (pilot review H1): DENY that the gated wiring drops a pin: a pinned request reaches
        // the commit with exactly its pin (the unpinned one below stays unpinned)
        {
            use nv_stx_object_io::pipeline::engine::ExpectedHead;
            let pinned = CompleteRequest {
                expected_head: Some(ExpectedHead::NoVersion),
                ..req
            };
            let seen = crate::exec::serve::complete_gated_with(&g, &pinned, |r, _| {
                Ok(matches!(r.expected_head, Some(ExpectedHead::NoVersion)))
            });
            assert_eq!(
                seen.map_err(|e| e.code()),
                Ok(true),
                "a gated Complete keeps its pin"
            );
        }
        let out = crate::exec::serve::complete_gated_with(&g, &req, |r, gate| {
            assert!(
                r.expected_head.is_none(),
                "an unpinned Complete stays unpinned"
            );
            let pg = r
                .gate
                .expect("a gated Complete carries its proposal gate into the commit");
            let admit = |b: Option<BucketRecord>, s: Option<PolicyStripe>| {
                pg.admit(&GateFacts {
                    bucket: b.as_ref(),
                    policy_stripe0: s.as_ref(),
                })
                .map_err(|e| e.code())
            };
            let conflict = Err(nv_stx_errors::io::IO_PUBLISH_CONFLICT);
            // ALLOW
            assert_eq!(
                admit(Some(record(pipeline)), Some(bed_view::stripe0(policy))),
                Ok(())
            );
            // DENY
            assert_eq!(
                admit(Some(record(pipeline + 1)), Some(bed_view::stripe0(policy))),
                conflict
            );
            assert_eq!(
                admit(Some(record(pipeline)), Some(bed_view::stripe0(policy + 1))),
                conflict
            );
            assert_eq!(admit(None, Some(bed_view::stripe0(policy))), conflict);
            assert_eq!(admit(Some(record(pipeline)), None), conflict);
            // the metadata half; the release decision is `a_gated_complete_hands_its_release_decision_to_the_commit`'s
            gate(&CompleteCandidate {
                len: 6 << 20,
                etag: vec![],
                parts_digest,
            })
            .map(|(md, _)| md)
        });
        let none = nv_stx_object_io::pipeline::engine::PutMetadata::default();
        assert_eq!(out.map_err(|e| e.code()), Ok(none.clone()));
        let c = crate::exec::pre_publish::Candidate {
            bucket: tid(BUCKET),
            key: &key,
            len: 6 << 20,
            metadata: &none,
        };
        let hook = nv_stx_extension_api::hooks::HookId::from_name("object.pre-publish").unwrap();
        assert!(
            book.reuse(&book.facts(&ctx, &c, generation, parts_digest, hook))
                .is_some()
        );
        assert!(
            book.reuse(&book.facts(&ctx, &c, generation, [0x9B; 32], hook))
                .is_none()
        );
    }

    /// S3.5 (WP-D2-05 slice 1, #2258 review M1): `complete_gated_with`, the product's gated Complete wiring, hands the
    /// commit the kernel's release decision with the version's metadata, as a PUT's (object-io
    /// `a_gated_complete_writes_its_refs_sorted_and_its_generation` writes it): `Released`, the one clean receipt as a
    /// ref on the pre-publish hook, at the book's binding-set generation. With no receipt book no decision is taken,
    /// and the Complete writes the ungated row.
    #[test]
    fn a_gated_complete_hands_its_release_decision_to_the_commit() {
        use crate::exec::receipts::ReceiptBook;
        use nv_stx_extension_api::dispatch::PrePublishOutcome;
        use nv_stx_object_io::pipeline::multipart::{CompleteCandidate, CompleteRequest};
        use nv_stx_types::processing::{EvidenceState, ReleaseState};
        const PKG: [u8; 32] = [0x5b; 32];
        let ctx = put_ctx();
        let key = ObjectKey::from_wire_bytes(KEY).unwrap();
        let generation: InternalGenerationId = tid(BUCKET);
        let req = CompleteRequest {
            expected_head: None,
            if_none_match_any: false,
            versioning: None,
            retention_time: None,
            ctx: &ctx,
            bucket: tid(BUCKET),
            key: &key,
            upload_id: tid(0x71),
            generation,
            commit_id: tid(0x72),
            manifest_id: tid(0x73),
            parts: &[],
            committed_at_ns: 1,
            placement_generation: 1,
            handoff_event_id: tid(0x74),
            committed_event_id: None,
            audit: nv_stx_object_io::pipeline::multipart::CompleteAudit {
                audit_event_id: tid(0xA7),
                outbox_event_id: tid(0xA8),
            },
            metadata: None,
            gated: None,
            gate: None,
            release: None,
            metered: false,
        };
        let node = nv_stx_types::id::NodeId::from_bytes([0x11; 16]).unwrap();
        let gate = |receipts| crate::exec::pre_publish::PrePublishGate {
            gate: Arc::new(PrePublishes(Ok(PrePublishOutcome::Publish {
                metadata: vec![],
            }))),
            package: PKG,
            optional: false,
            receipts,
        };
        let candidate = CompleteCandidate {
            len: 6 << 20,
            etag: vec![],
            parts_digest: [0x9A; 32],
        };
        let none = nv_stx_object_io::pipeline::engine::PutMetadata::default();
        let book = ReceiptBook::with_clock(node, PKG, 3, Some(60_000), || 1_000).unwrap();
        let g = gate(Some(Arc::new(book)));
        let (md, decided) =
            crate::exec::serve::complete_gated_with(&g, &req, |_, gate| gate(&candidate)).unwrap();
        assert_eq!(md, none);
        let r = decided.expect("a released gated Complete carries its decision");
        assert_eq!(r.state, ReleaseState::Released);
        assert_eq!(r.binding_set_generation.get(), 3);
        assert_eq!(r.receipts.len(), 1);
        assert_eq!(r.receipts[0].evidence, EvidenceState::Clean);
        assert_eq!(
            Some(r.receipts[0].hook),
            nv_stx_extension_api::hooks::HookId::from_name("object.pre-publish").map(|h| h.code())
        );
        // no receipt book: no decision, the ungated row
        let g = gate(None);
        assert_eq!(
            crate::exec::serve::complete_gated_with(&g, &req, |_, gate| gate(&candidate))
                .map_err(|e| e.code()),
            Ok((none.clone(), None))
        );
        // S3.7 task 4b: ALLOW: the released Complete hands nothing to the audit sink; DENY: a vetoing gate's refusal is
        // handed over once as object.pre-publish with the request's bucket and RequestId, and the refusal is unchanged
        let rec = crate::exec::hook_denied::Recorded::default();
        let audited = |g: &crate::exec::pre_publish::PrePublishGate| {
            crate::exec::serve::complete_gated_audited(Some(&rec), g, &req, |_, gate| {
                gate(&candidate)
            })
            .map(|_| ())
            .map_err(|e| e.code())
        };
        assert_eq!(audited(&gate(None)), Ok(()));
        assert!(
            rec.0.lock().unwrap().is_empty(),
            "nothing for a released Complete"
        );
        let veto = crate::exec::pre_publish::PrePublishGate {
            gate: Arc::new(PrePublishes(Ok(PrePublishOutcome::Deny {
                reason: nv_stx_extension_api::hooks::BoundedReason::new("no"),
            }))),
            package: PKG,
            optional: false,
            receipts: None,
        };
        assert_eq!(audited(&veto), Err(nv_stx_errors::ext::EXT_HOOK_DENIED));
        let got = rec.0.lock().unwrap().clone();
        assert_eq!(got.len(), 1);
        assert_eq!(
            (got[0].hook, got[0].code),
            ("object.pre-publish", "EXT_HOOK_DENIED")
        );
        assert_eq!(got[0].bucket, *ctx.bucket().unwrap().bucket.as_bytes());
        assert_eq!(got[0].request_id, *ctx.request_id().as_bytes());
    }

    pub(super) fn put_ctx() -> Arc<RequestContext> {
        put_ctx_for(KEY)
    }

    /// [`put_ctx`] for the object key `key`.
    pub(super) fn put_ctx_for(key: &[u8]) -> Arc<RequestContext> {
        let parts = RequestParts {
            request_id: tid(REQUEST),
            target_scope: ns(A),
            operation: OperationCode(21),
            access: AccessClass::Write,
            bucket: Some(OwnedBucket {
                scope: BucketScope {
                    ns: ns(A),
                    bucket: tid(BUCKET),
                },
                context: bucket_ctx(BUCKET),
            }),
            object: Some(ObjectTarget::Unresolved {
                key: ObjectKey::from_wire_bytes(key).unwrap(),
                selector: PublicVersionSelector::Current,
            }),
            authorized_range: None,
            writer: None,
            placement: None,
            deadline: Deadline::after(Instant::now(), Duration::from_secs(5)),
        };
        mint_request_context(&lb_authority(A), &lb_service(), parts).unwrap()
    }

    fn target(with_dataset: bool) -> px::PutTarget {
        px::PutTarget {
            content_type: b"text/csv".to_vec(),
            user_metadata: if with_dataset {
                vec![px::UserMetadataEntry {
                    name: b"dataset-id".to_vec(),
                    value: b"ds-1".to_vec(),
                }]
            } else {
                vec![]
            },
            ..px::PutTarget::default()
        }
    }

    /// A gate that answers every call with one result, and records what it saw.
    struct Fixed(
        Result<GateOutcome, ExtError>,
        Mutex<Vec<(u16, Vec<u8>, usize)>>,
    );

    impl HookDispatcher for Fixed {
        fn plan(&self, _: &RequestContext, _: PlanOperation) -> Result<PlanRef, ExtError> {
            Ok(PlanRef::Empty)
        }
        fn metadata_gate(
            &self,
            _: &RequestContext,
            hook: HookId,
            input: MetadataView<'_>,
            _: Duration,
        ) -> Result<GateOutcome, ExtError> {
            self.1.lock().unwrap().push((
                hook.code(),
                input.content_type.to_vec(),
                input.user_metadata.len(),
            ));
            self.0.clone()
        }
        fn pre_publish(
            &self,
            _: &RequestContext,
            _: HookId,
            _: nv_stx_extension_api::dispatch::CandidateView<'_>,
            _: Duration,
        ) -> Result<nv_stx_extension_api::dispatch::PrePublishOutcome, ExtError> {
            Err(ExtError::HookError)
        }
    }

    fn fixed(r: Result<GateOutcome, ExtError>) -> Fixed {
        Fixed(r, Mutex::new(Vec::new()))
    }

    /// The zero-plugin host as a gate value (the extension's own; storage installs it nowhere since S2.7 3e).
    fn zero_plugin_gate() -> Arc<dyn HookDispatcher> {
        Arc::new(nv_stx_extension::zero_plugin::ZeroPluginHost)
    }

    /// S2.7 3e (SEAM-16 INV-EXT-79): replaces "the default gate is the zero-plugin host". A binding is creatable in
    /// every build with the exec server, so no storage source outside its tests names the zero-plugin host: a product
    /// start runs the binding resolver, and a bed with no development gate runs no gate. An independent oracle for the
    /// wiring: the source text itself, not the code under test.
    #[test]
    fn s27_3e_no_storage_source_outside_tests_names_the_zero_plugin_host() {
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    if p.file_name().is_some_and(|n| n != "tests") {
                        walk(&p, out);
                    }
                } else if p.extension().is_some_and(|x| x == "rs")
                    && !p
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.contains("tests"))
                {
                    out.push(p);
                }
            }
        }
        let mut files = Vec::new();
        walk(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut files,
        );
        assert!(
            files.len() > 50,
            "the walk found the sources: {}",
            files.len()
        );
        let named: Vec<_> = files
            .iter()
            .filter(|p| {
                let t = std::fs::read_to_string(p).unwrap();
                t.contains("ZeroPluginHost")
                    || t.contains("zero_plugin_gate")
                    || t.contains("zero_plugin::")
            })
            .collect();
        assert!(named.is_empty(), "{named:?}");
    }

    #[test]
    fn put_admit_sees_the_put_s_metadata_and_its_veto_refuses_the_put() {
        let ctx = put_ctx();
        // ALLOW: Continue lets the PUT on, and the gate saw put.admit with fields 5 and 6
        let allow = fixed(Ok(GateOutcome::Continue));
        assert_eq!(run(&allow, &ctx, &target(true)), Ok(()));
        let seen = allow.1.lock().unwrap().clone();
        assert_eq!(
            seen,
            vec![(
                HookId::from_name("put.admit").unwrap().code(),
                b"text/csv".to_vec(),
                1
            )]
        );
        // DENY: a veto is EXT_HOOK_DENIED (gate_rejected, S3 AccessDenied 403), never a pass
        let deny = fixed(Ok(GateOutcome::Deny {
            reason: BoundedReason::new("dataset-id metadata is required"),
            code: None,
        }));
        assert_eq!(
            run(&deny, &ctx, &target(false)),
            Err((RpcStatus::Failed, nv_stx_errors::ext::EXT_HOOK_DENIED))
        );
        // DENY: an outcome a PUT cannot apply is refused too
        let restrict = fixed(Ok(GateOutcome::Restrict {
            restriction: BoundedReason::new("narrow"),
        }));
        assert_eq!(
            run(&restrict, &ctx, &target(true)),
            Err((RpcStatus::Failed, nv_stx_errors::ext::EXT_HOOK_DENIED))
        );
    }

    #[test]
    fn a_missing_or_failed_gate_provider_refuses_the_put() {
        // SEAM-16 INV-EXT-39: never a fallback to no gate
        let ctx = put_ctx();
        assert_eq!(
            run(&fixed(Err(ExtError::ProviderMissing)), &ctx, &target(true)),
            Err((RpcStatus::Failed, nv_stx_errors::ext::EXT_PROVIDER_MISSING))
        );
        assert_eq!(
            run(
                &fixed(Err(ExtError::ProviderUnavailable)),
                &ctx,
                &target(true)
            ),
            Err((
                RpcStatus::Failed,
                nv_stx_errors::ext::EXT_PROVIDER_UNAVAILABLE
            ))
        );
        assert_eq!(
            nv_stx_errors::map::s3::to_s3(
                &NvStxError::builder(nv_stx_errors::ext::EXT_HOOK_DENIED).build(),
                nv_stx_errors::map::s3::S3Resource::Object
            )
            .http,
            403
        );
    }

    /// The XO's deny test: storage built with `dev-gate` and configured for a `dev --serve` peer that is not there
    /// refuses the PUT; never allows.
    #[cfg(feature = "dev-gate")]
    #[test]
    fn a_dev_gate_build_with_no_dev_serve_peer_refuses_the_put() {
        let dir =
            std::env::temp_dir().join(format!("nvstx-storage-devgate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let cfg = |socket: std::path::PathBuf| nv_stx_dev_gate::DevGateConfig {
            socket,
            release_digest: [0x5A; 32],
            provider_uid: 0,
        };
        let ctx = put_ctx();
        // no socket at all: nobody ran dev --serve
        let absent = nv_stx_dev_gate::DevGate::new(cfg(dir.join("absent.sock")));
        assert_eq!(
            run(&absent, &ctx, &target(true)),
            Err((RpcStatus::Failed, nv_stx_errors::ext::EXT_PROVIDER_MISSING))
        );
        // a socket file whose listener is gone (dev --serve exited): connection refused
        let stale = dir.join("stale.sock");
        drop(std::os::unix::net::UnixListener::bind(&stale).unwrap());
        let gone = nv_stx_dev_gate::DevGate::new(cfg(stale));
        assert_eq!(
            run(&gone, &ctx, &target(true)),
            Err((
                RpcStatus::Failed,
                nv_stx_errors::ext::EXT_PROVIDER_UNAVAILABLE
            ))
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// S4.23 slice 1c, the product path: a bucket whose records bind a `put.admit` gate of this release runs the PUT's
    /// gate on the worker of that binding, launched with its stored settings (never the fixed dev key and `{}`); two
    /// active gates of the release refuse the PUT, with no launch.
    #[cfg(feature = "dev-worker")]
    mod bound_binding {
        use super::*;
        use crate::exec::audit_sealer::run_tests::{Mem, block_on};
        use crate::exec::put_admit::admit;
        use nv_stx_extension::supervisor::{
            BindingConfigOffer, LiveWorker, SupervisedGate, WorkerKey, WorkerLauncher,
        };
        use nv_stx_metadata::authority::{
            MetadataScope, PluginBindingKey, Record, RecordKey, ScopePurpose,
        };
        use nv_stx_metadata::records::plugin_binding::{
            BindingSetHead, DesiredState, EffectiveState, HookMode, PluginBinding, Subscription,
        };
        use nv_stx_types::id::BindingId;

        const D: [u8; 32] = [0xD1; 32];

        struct W;
        impl LiveWorker for W {
            fn digest(&self) -> [u8; 32] {
                D
            }
            fn pid(&self) -> i32 {
                9
            }
            fn gate(
                &mut self,
                _: HookId,
                _: MetadataView<'_>,
                _: Duration,
            ) -> Result<GateOutcome, ExtError> {
                Ok(GateOutcome::Continue)
            }
            fn kill(&mut self) {}
        }
        type Launches = Arc<Mutex<Vec<(WorkerKey, Vec<u8>)>>>;
        struct L(Launches);
        impl WorkerLauncher for L {
            fn launch(
                &self,
                key: &WorkerKey,
                config: &BindingConfigOffer,
            ) -> Result<Box<dyn LiveWorker>, ExtError> {
                self.0
                    .lock()
                    .unwrap()
                    .push((*key, config.settings_json.clone()));
                Ok(Box::new(W))
            }
        }

        /// The PUT's bucket with a binding-set head row and one active `put.admit` gate of release `D` per `ids`, each
        /// with `settings`.
        fn bound(ids: &[u8], settings: &[u8]) -> Mem {
            bound_to(D, ids, settings)
        }

        /// [`bound`], with the gates' release digest `release`.
        fn bound_to(release: [u8; 32], ids: &[u8], settings: &[u8]) -> Mem {
            bound_at(release, ids, settings, 1)
        }

        /// [`bound_to`], each binding at `generation`.
        fn bound_at(release: [u8; 32], ids: &[u8], settings: &[u8], generation: u64) -> Mem {
            let ctx = put_ctx();
            let scope = MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap();
            let mem = Mem::default();
            let mut head = Vec::new();
            BindingSetHead {
                binding_set_generation: 1,
            }
            .encode_body(&mut head)
            .unwrap();
            let bucket = tid(BUCKET);
            mem.rows.lock().unwrap().insert(
                PluginBindingKey::head(bucket).encode(&scope).unwrap(),
                (1, head),
            );
            for id in ids {
                let b = PluginBinding {
                    binding_id: vec![*id; 16],
                    generation,
                    bucket_id: raw(BUCKET).to_vec(),
                    installation_id: vec![0x55; 16],
                    installation_generation: 1,
                    release_digest: release.to_vec(),
                    schema_digest: vec![0xCD; 32],
                    desired_state: DesiredState::Enabled as i32,
                    disable_mode: 0,
                    effective_state: EffectiveState::Active as i32,
                    reason: 0,
                    subscriptions: vec![Subscription {
                        hook: 1,
                        mode: HookMode::Sync as i32,
                        required: true,
                        deadline_ms: 2_000,
                    }],
                    order: u32::from(*id),
                    output: None,
                    created_by: None,
                    settings: Some(settings.to_vec()),
                };
                let mut body = Vec::new();
                b.encode_body(&mut body).unwrap();
                let k = PluginBindingKey::binding(
                    bucket,
                    BindingId::from_bytes([*id; 16]).unwrap(),
                    generation,
                )
                .unwrap();
                mem.rows
                    .lock()
                    .unwrap()
                    .insert(k.encode(&scope).unwrap(), (1, body));
            }
            mem
        }

        fn gate() -> (SupervisedGate<L>, Launches) {
            let launches = Launches::default();
            let key = WorkerKey {
                binding: crate::exec::put_admit::DEV_WORKER_BINDING,
                generation: 1,
                digest: D,
                namespace: None,
            };
            (SupervisedGate::new(L(launches.clone()), key), launches)
        }

        /// S3.7 gap 1 (SEAM-18 §3.14): a bound `put.admit`'s `ext.hook` line names the generation of the bucket's own
        /// binding it ran under (7 here, never the dev key's 1), in the record and in the written line. PRESERVE: the
        /// interim path (a bucket with no binding records) still writes `null`.
        #[test]
        fn s37_a_bound_put_admit_s_ext_hook_line_carries_the_binding_generation() {
            use crate::exec::spans;
            let (g, _) = gate();
            let mem = bound_at(D, &[1], b"{}", 7);
            spans::open();
            let got = block_on(admit(
                &g,
                Some(D),
                false,
                None,
                &mem,
                &put_ctx(),
                &target(true),
            ));
            let lines = spans::close();
            assert_eq!(got, Ok(()));
            assert_eq!(lines.len(), 1, "{lines:?}");
            let ext = lines[0].ext.expect("an ext.hook line");
            assert_eq!(
                (ext.hook, ext.outcome, ext.binding_generation),
                ("put.admit", "continue", Some(7))
            );
            let env = proto::Envelope::default();
            let l = spans::child_line(&env, [0x34; 8], &lines[0]);
            let v: serde_json::Value =
                serde_json::from_str(&l).unwrap_or_else(|e| panic!("{e}: {l}"));
            assert_eq!(v["ext"]["binding_generation"], 7, "{l}");
            // PRESERVE: no binding records, so no binding is known: null
            spans::open();
            let got = block_on(admit(
                &g,
                Some(D),
                false,
                None,
                &Mem::default(),
                &put_ctx(),
                &target(true),
            ));
            let lines = spans::close();
            assert_eq!(got, Ok(()));
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert_eq!(lines[0].ext.and_then(|e| e.binding_generation), None);
            let l = spans::child_line(&env, [0x34; 8], &lines[0]);
            let v: serde_json::Value =
                serde_json::from_str(&l).unwrap_or_else(|e| panic!("{e}: {l}"));
            assert!(v["ext"]["binding_generation"].is_null(), "{l}");
        }

        #[test]
        fn s423_a_bound_put_admit_runs_on_its_bindings_worker_with_its_settings() {
            let (g, launches) = gate();
            let mem = bound(&[1], br#"{"mode":"enforce"}"#);
            assert_eq!(
                block_on(admit(
                    &g,
                    Some(D),
                    false,
                    None,
                    &mem,
                    &put_ctx(),
                    &target(true)
                )),
                Ok(())
            );
            assert_eq!(
                *launches.lock().unwrap(),
                vec![(
                    WorkerKey {
                        binding: [1; 16],
                        generation: 1,
                        digest: D,
                        // S4.23 piece B: the PUT's own namespace reaches the launch
                        namespace: Some(*put_ctx().scope().namespace.as_bytes()),
                    },
                    br#"{"mode":"enforce"}"#.to_vec()
                )]
            );
            // DENY: two active gates of the release on the bucket refuse the PUT; nothing is launched
            let (g, launches) = gate();
            let mem = bound(&[1, 2], b"{}");
            assert_eq!(
                block_on(admit(
                    &g,
                    Some(D),
                    false,
                    None,
                    &mem,
                    &put_ctx(),
                    &target(true)
                )),
                Err((
                    RpcStatus::Failed,
                    nv_stx_errors::ext::EXT_PROVIDER_UNAVAILABLE
                ))
            );
            assert!(launches.lock().unwrap().is_empty());
        }

        /// S3.3 task 6 (XO MAJOR on #2912 review M1): a dev-gate bucket whose binding was disabled and enabled once
        /// (its head row now at generation 2, above `[dev_gate] binding_generation` 1) is still served when the
        /// dispatch pins the head row's generation (ALLOW), and a pin below the head is refused `StaleGeneration`
        /// before any launch (DENY); admission row c2 admits the higher pin and refuses one below the configured
        /// generation (`a_stale_binding_pin_is_refused_while_gates_are_bound`).
        #[test]
        fn s33_a_dev_gate_bucket_after_a_binding_cycle_is_served_at_its_head_generation() {
            use crate::exec::put_admit::admit_pinned;
            let mem = bound(&[1], b"{}");
            let scope = MetadataScope::from_verified(&put_ctx(), ScopePurpose::ObjectIo).unwrap();
            let mut head = Vec::new();
            BindingSetHead {
                binding_set_generation: 2,
            }
            .encode_body(&mut head)
            .unwrap();
            mem.rows.lock().unwrap().insert(
                PluginBindingKey::head(tid(BUCKET)).encode(&scope).unwrap(),
                (1, head),
            );
            let (g, launches) = gate();
            assert_eq!(
                block_on(admit_pinned(
                    &g,
                    Some(D),
                    false,
                    None,
                    &mem,
                    &put_ctx(),
                    Some(2),
                    &target(true)
                )),
                Ok(()),
                "ALLOW: the pin is the head row's generation"
            );
            assert_eq!(launches.lock().unwrap().len(), 1);
            let (g, launches) = gate();
            assert_eq!(
                block_on(admit_pinned(
                    &g,
                    Some(D),
                    false,
                    None,
                    &mem,
                    &put_ctx(),
                    Some(1),
                    &target(true)
                )),
                Err((
                    RpcStatus::StaleGeneration,
                    nv_stx_errors::dm::DM_STALE_GENERATION
                )),
                "DENY: a pin below the head row"
            );
            assert!(launches.lock().unwrap().is_empty(), "nothing launched");
        }

        /// S2.7 (EX-D1-12, `put.admit` part; WP-D1-08 task 2 slice C2): the real `plugins/pdk-probe` worker, started
        /// by storage's supervised gate for the bucket's own stored binding, decides each PutObject by THAT binding's
        /// settings, which reach it through the product path (`admit` -> `put_admit_plan` -> `metadata_gate_bound` ->
        /// the launcher's settings offer -> `HELLO_ACK` -> `config_json`).
        /// - ALLOW: enforce with `probe_key` `team`, `max_id_len` 4: a PUT with `team` of at most 4 bytes continues.
        /// - DENY: under those settings, a PUT carrying only `probe-id` (the default key) and one with a 5-byte `team`
        ///   are the probe's veto (`EXT_HOOK_DENIED`).
        /// - ALLOW: the same binding switched to observe admits the PUT enforce refused (a new worker for the new
        ///   settings, SEAM-16 INV-EXT-45).
        /// - DENY: settings outside the probe's schema (a stored value the agent would never write) refuse every PUT.
        ///
        /// Local development launch, never isolation evidence (SEAM-16 §3.21).
        #[cfg(feature = "dev-worker")]
        #[test]
        fn s2_7_the_pdk_probe_gates_a_put_by_its_bound_bindings_settings() {
            let (exe, digest) = super::built_pdk_probe();
            let scratch =
                std::env::temp_dir().join(format!("nvstx-storage-s2-7-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&scratch);
            std::fs::create_dir(&scratch).unwrap();
            let gate = crate::exec::put_admit::supervised_gate(&crate::config::DevWorkerConfig {
                exe,
                scratch: scratch.clone(),
                release_digest: digest,
                slot: None,
                committed: false,
                output_grant: None,
                capabilities: Vec::new(),
                webhooks: None,
                pre_publish: false,
                get_admit: false,
                put_inspect: false,
            })
            .unwrap();
            let with = |md: &[(&[u8], &[u8])]| px::PutTarget {
                user_metadata: md
                    .iter()
                    .map(|(name, value)| px::UserMetadataEntry {
                        name: name.to_vec(),
                        value: value.to_vec(),
                    })
                    .collect(),
                ..target(false)
            };
            let ctx = put_ctx();
            let put = |settings: &[u8], md: &[(&[u8], &[u8])]| {
                block_on(admit(
                    &*gate,
                    Some(digest),
                    false,
                    None,
                    &bound_to(digest, &[1], settings),
                    &ctx,
                    &with(md),
                ))
                .map_err(|(_, c)| c)
            };
            let enforce = br#"{"max_id_len":4,"mode":"enforce","probe_key":"team"}"#;
            let observe = br#"{"max_id_len":4,"mode":"observe","probe_key":"team"}"#;
            let denied = Err(nv_stx_errors::ext::EXT_HOOK_DENIED);
            // ALLOW
            assert_eq!(put(enforce, &[(b"team", b"t-1")]), Ok(()));
            // DENY: the default key no longer admits; an over-long value is vetoed
            assert_eq!(put(enforce, &[(b"probe-id", b"p-1")]), denied);
            assert_eq!(put(enforce, &[(b"team", b"t-123")]), denied);
            // ALLOW after a veto, on the same binding
            assert_eq!(put(enforce, &[(b"team", b"t-12")]), Ok(()));
            // ALLOW: observe never vetoes
            assert_eq!(put(observe, &[(b"probe-id", b"p-1")]), Ok(()));
            assert_eq!(put(observe, &[(b"team", b"t-123")]), Ok(()));
            // DENY: settings outside the schema fail closed, even for a PUT the default rule admits
            assert_eq!(
                put(br#"{"mode":"strict"}"#, &[(b"probe-id", b"p-1")]),
                denied
            );
            drop(gate);
            let _ = std::fs::remove_dir_all(scratch);
        }

        /// S3.7 (WP-D2-07 task 3; EX-D2-02's faults): the bed fault path's `ext.*` points on the `[dev_worker]` route,
        /// through the PutObject arm's gate step (`then_put`) with the real `plugins/pdk-probe` worker:
        /// - `ext.hook.timeout` (armed key prefix): the PUT is refused with `EXT_HOOK_TIMEOUT` and the PUT arm never
        ///   runs (nothing staged or published), and the next PUT is served by a fresh worker;
        /// - `ext.worker.kill` (armed key prefix): the PUT is refused with `EXT_WORKER_CRASHED`, the arm never runs,
        ///   and the next PUT is served by a fresh worker;
        /// - PRESERVE: an unarmed key's PUT is admitted and its arm runs once, on the same worker.
        ///
        /// Local development launch, never isolation evidence (SEAM-16 §3.21).
        #[cfg(feature = "dev-failpoints")]
        #[test]
        fn s37_the_ext_failpoints_refuse_a_supervised_put_before_its_arm_and_a_fresh_worker_serves_next()
         {
            use nv_stx_extension::supervisor::LocalDevLauncher;
            let (exe, digest) = super::built_pdk_probe();
            let scratch =
                std::env::temp_dir().join(format!("nvstx-storage-s37-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&scratch);
            std::fs::create_dir(&scratch).unwrap();
            let gate = crate::exec::failpoint::ExtArms::parse(
                "ext.hook.timeout=c4fault-admit/,ext.worker.kill=c4fault-kill/",
            )
            .apply(SupervisedGate::new(
                LocalDevLauncher::new(exe, scratch.clone()).unwrap(),
                WorkerKey {
                    binding: crate::exec::put_admit::DEV_WORKER_BINDING,
                    generation: 1,
                    digest,
                    namespace: None,
                },
            ));
            // the probe's default rule admits a PUT carrying `probe-id`
            let t = px::PutTarget {
                user_metadata: vec![px::UserMetadataEntry {
                    name: b"probe-id".to_vec(),
                    value: b"p-1".to_vec(),
                }],
                ..target(false)
            };
            let mem = Mem::default();
            let arms = std::cell::Cell::new(0);
            let put = |key: &[u8]| {
                crate::exec::put_admit::then_put(
                    &gate,
                    Some(digest),
                    false,
                    Some((None, &mem)),
                    |f| block_on(f),
                    &put_ctx_for(key),
                    1,
                    &t,
                    || arms.set(arms.get() + 1),
                )
                .map_err(|(_, c)| c)
            };
            let pid = || gate.supervisor().worker_pid();
            // PRESERVE: unarmed keys are admitted on one worker
            assert_eq!(put(b"plain/a"), Ok(()));
            let pid1 = pid().expect("a worker serves");
            assert_eq!(put(b"plain/b"), Ok(()));
            assert_eq!((pid(), arms.get()), (Some(pid1), 2));
            // ext.hook.timeout: refused before the arm, the worker replaced
            assert_eq!(
                put(b"c4fault-admit/a"),
                Err(nv_stx_errors::ext::EXT_HOOK_TIMEOUT)
            );
            assert_eq!((pid(), arms.get()), (None, 2));
            assert_eq!(put(b"plain/c"), Ok(()));
            let pid2 = pid().expect("a fresh worker serves");
            assert_ne!(pid2, pid1);
            assert_eq!(arms.get(), 3);
            // ext.worker.kill: refused before the arm, the worker killed and replaced
            assert_eq!(
                put(b"c4fault-kill/a"),
                Err(nv_stx_errors::ext::EXT_WORKER_CRASHED)
            );
            assert_eq!((pid(), arms.get()), (None, 3));
            assert!(
                !std::path::Path::new(&format!("/proc/{pid2}")).exists(),
                "the killed worker is still there"
            );
            assert_eq!(put(b"plain/d"), Ok(()));
            let pid3 = pid().expect("a fresh worker serves");
            assert!(pid3 != pid1 && pid3 != pid2, "{pid1} {pid2} {pid3}");
            assert_eq!(arms.get(), 4);
            drop(gate);
            let _ = std::fs::remove_dir_all(scratch);
        }
    }

    /// WP-D1-07 task 3, interim (the XO's order on #1331's MED, 8 November 2026): the PutObject arm's gate step with
    /// the bed's bucket list, through the bucket name read from the stored `BucketRecord` (the in-memory metadata
    /// double holds a real encoded record under the PUT's own scope). A listed bucket's PUT goes through `put.admit`
    /// and a refusing provider refuses it; an unlisted bucket's PUT never reaches the provider; a name lookup that
    /// finds nothing or fails gates the PUT (fail closed, SEAM-16 INV-EXT-18).
    mod listed_buckets {
        use super::*;
        use crate::exec::audit_sealer::run_tests::{Mem, block_on};
        use crate::exec::gate_buckets::GateBuckets;
        use crate::exec::put_admit::admit;
        use nv_stx_metadata::authority::{
            BucketRecordKey, MetadataScope, Record, RecordKey, ScopePurpose,
        };
        use nv_stx_metadata::records::policy_state::{BucketRecord, BucketState, Versioning};

        /// The PUT's bucket stored as `name`, a real encoded record under the PUT's scope.
        fn stored(name: &str) -> Mem {
            let ctx = put_ctx();
            let scope = MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap();
            let record = BucketRecord {
                bucket_id: raw(BUCKET).to_vec(),
                name: name.as_bytes().to_vec(),
                owner_principal: raw(0x50).to_vec(),
                created_at_ns: 1,
                versioning: Versioning::Enabled as i32,
                encryption_profile: raw(0x0E).to_vec(),
                pipeline_generation: 1,
                bucket_policy_generation: 1,
                state: BucketState::Active as i32,
                context: bucket_ctx(BUCKET).to_cbe_vec(),
                provider_attachment: Vec::new(),
                folders_ever: false,
                require_whole_sha256: false,
            };
            let mut body = Vec::new();
            record.encode_body(&mut body).unwrap();
            let key = BucketRecordKey {
                bucket: tid(BUCKET),
            }
            .encode(&scope)
            .unwrap();
            let mem = Mem::default();
            mem.rows.lock().unwrap().insert(key, (1, body));
            mem
        }

        fn deny() -> Fixed {
            fixed(Ok(GateOutcome::Deny {
                reason: BoundedReason::new("dataset-id metadata is required"),
                code: None,
            }))
        }

        fn calls(g: &Fixed) -> usize {
            g.1.lock().unwrap().len()
        }

        fn list() -> GateBuckets {
            GateBuckets::parse(&["gated-bucket".into()]).unwrap()
        }

        #[test]
        fn a_listed_bucket_s_put_goes_through_put_admit_and_a_refusing_provider_refuses_it() {
            let (mem, ctx, g) = (stored("gated-bucket"), put_ctx(), deny());
            assert_eq!(
                block_on(admit(
                    &g,
                    None,
                    false,
                    Some(&list()),
                    &mem,
                    &ctx,
                    &target(true)
                )),
                Err((RpcStatus::Failed, nv_stx_errors::ext::EXT_HOOK_DENIED))
            );
            assert_eq!(calls(&g), 1);
            // and a provider that lets it through admits it
            let ok = fixed(Ok(GateOutcome::Continue));
            assert_eq!(
                block_on(admit(
                    &ok,
                    None,
                    false,
                    Some(&list()),
                    &mem,
                    &ctx,
                    &target(true)
                )),
                Ok(())
            );
            assert_eq!(calls(&ok), 1);
        }

        #[test]
        fn an_unlisted_bucket_s_put_never_reaches_the_provider() {
            let (mem, ctx, g) = (stored("plain-bucket"), put_ctx(), deny());
            let l = list();
            for _ in 0..2 {
                assert_eq!(
                    block_on(admit(&g, None, false, Some(&l), &mem, &ctx, &target(true))),
                    Ok(())
                );
            }
            assert_eq!(calls(&g), 0, "the empty plan: no provider call");
        }

        #[test]
        fn a_name_lookup_that_finds_nothing_or_fails_gates_the_put() {
            let (ctx, g) = (put_ctx(), deny());
            // nothing stored: no name, so the PUT is gated and the refusal stands
            assert_eq!(
                block_on(admit(
                    &g,
                    None,
                    false,
                    Some(&list()),
                    &Mem::default(),
                    &ctx,
                    &target(true)
                )),
                Err((RpcStatus::Failed, nv_stx_errors::ext::EXT_HOOK_DENIED))
            );
            // the read fails (a body that does not decode): gated
            let mem = stored("plain-bucket");
            for (_, body) in mem.rows.lock().unwrap().values_mut() {
                *body = vec![0xFF; 3];
            }
            assert_eq!(
                block_on(admit(
                    &g,
                    None,
                    false,
                    Some(&list()),
                    &mem,
                    &ctx,
                    &target(true)
                )),
                Err((RpcStatus::Failed, nv_stx_errors::ext::EXT_HOOK_DENIED))
            );
            assert_eq!(calls(&g), 2);
        }

        /// The list-aware `then_put` (the merge of #1353's bucket list with D36 (c)): the PUT arm runs only after the
        /// listed gate step answered `Ok`. DENY: a listed bucket's refused PUT, and a PUT whose name lookup finds
        /// nothing (gated, fail closed), never call the arm. PRESERVE: an unlisted bucket's PUT calls it once with no
        /// provider call, and a listed bucket's PUT that the provider lets through calls it once.
        #[test]
        fn then_put_with_the_list_runs_the_put_arm_only_after_the_listed_gate_step() {
            let ctx = put_ctx();
            let then_put = |g: &Fixed, mem: &Mem| {
                let read = std::cell::Cell::new(0);
                let r = crate::exec::put_admit::then_put(
                    g,
                    None,
                    false,
                    Some((Some(&list()), mem)),
                    |f| block_on(f),
                    &ctx,
                    1,
                    &target(true),
                    || read.set(read.get() + 1),
                );
                (r, read.get())
            };
            let denied = Err((RpcStatus::Failed, nv_stx_errors::ext::EXT_HOOK_DENIED));
            // DENY: listed and refused; and nothing stored, so gated and refused
            let g = deny();
            assert_eq!(then_put(&g, &stored("gated-bucket")), (denied, 0));
            assert_eq!(then_put(&g, &Mem::default()), (denied, 0));
            assert_eq!(calls(&g), 2);
            // PRESERVE: unlisted, so the empty plan and the arm runs; listed and let through, the arm runs
            let g = deny();
            assert_eq!(then_put(&g, &stored("plain-bucket")), (Ok(()), 1));
            assert_eq!(calls(&g), 0, "the empty plan: no provider call");
            let ok = fixed(Ok(GateOutcome::Continue));
            assert_eq!(then_put(&ok, &stored("gated-bucket")), (Ok(()), 1));
            assert_eq!(calls(&ok), 1);
        }

        /// S3.7 task 4b (nv-stx3's SEAM-18 ruling of 18 November 2026, `ext.hook.denied` via S1): DENY: a PUT the
        /// listed gate refuses hands exactly one refusal to the audit sink, naming the request's tenant, namespace,
        /// bucket and RequestId, the hook and the code (no key, no metadata), and returns the same refusal. ALLOW: an
        /// admitted PUT hands nothing over. An unavailable spool (an S1 writer with no spool) or no writer at all never
        /// turns the refusal into an admit.
        #[test]
        fn s37_4b_a_refused_put_hands_one_hook_denial_over_and_an_admitted_put_none() {
            use crate::exec::hook_denied::{DenialSink, Recorded};
            let ctx = put_ctx();
            let run = |sink: Option<&dyn DenialSink>, g: &Fixed, mem: &Mem| {
                let read = std::cell::Cell::new(0);
                let r = crate::exec::put_admit::then_put_audited(
                    sink,
                    g,
                    None,
                    false,
                    Some((Some(&list()), mem)),
                    |f| block_on(f),
                    &ctx,
                    1,
                    &target(true),
                    || read.set(read.get() + 1),
                );
                (r, read.get())
            };
            let denied = Err((RpcStatus::Failed, nv_stx_errors::ext::EXT_HOOK_DENIED));
            let rec = Recorded::default();
            assert_eq!(
                run(Some(&rec), &deny(), &stored("gated-bucket")),
                (denied, 0)
            );
            let got = rec.0.lock().unwrap().clone();
            assert_eq!(got.len(), 1, "one refusal, one hand-over");
            let d = got[0];
            assert_eq!((d.hook, d.code), ("put.admit", "EXT_HOOK_DENIED"));
            assert_eq!(d.bucket, *ctx.bucket().unwrap().bucket.as_bytes());
            assert_eq!(d.tenant, *ctx.scope().tenant.as_bytes());
            assert_eq!(d.namespace, *ctx.scope().namespace.as_bytes());
            assert_eq!(d.request_id, *ctx.request_id().as_bytes());
            // ALLOW: an admitted PUT runs its arm and hands nothing over
            let ok = fixed(Ok(GateOutcome::Continue));
            assert_eq!(run(Some(&rec), &ok, &stored("gated-bucket")), (Ok(()), 1));
            assert_eq!(
                rec.0.lock().unwrap().len(),
                1,
                "nothing for an admitted PUT"
            );
            // fail closed: an S1 writer whose spool is unavailable, and no writer, leave the refusal as it was
            let s1 = nv_stx_kernel::resources::audit::writer::S1Audit::start(
                None,
                [0x4e; 16],
                crate::exec::entropy::OsEntropy::new(),
                || 1,
            )
            .unwrap();
            assert_eq!(
                run(Some(&s1), &deny(), &stored("gated-bucket")),
                (denied, 0)
            );
            assert_eq!(run(None, &deny(), &stored("gated-bucket")), (denied, 0));
        }

        /// The release a binding pins when this process's gate serves it, and another one.
        const DEV: [u8; 32] = [0xD1; 32];
        const OTHER: [u8; 32] = [0x07; 32];

        /// Stores `v` at `k` under the PUT's scope as committed revision 1.
        fn store<R: Record>(mem: &Mem, k: &R::Key, v: &R) {
            let scope = MetadataScope::from_verified(&put_ctx(), ScopePurpose::ObjectIo).unwrap();
            let mut body = Vec::new();
            v.encode_body(&mut body).unwrap();
            mem.rows
                .lock()
                .unwrap()
                .insert(k.encode(&scope).unwrap(), (1, body));
        }

        /// `mem` with the PUT's bucket's binding-set head row, and an active `put.admit` gate pinned to `release`.
        fn bound(mem: Mem, release: Option<[u8; 32]>) -> Mem {
            use nv_stx_metadata::authority::PluginBindingKey;
            use nv_stx_metadata::records::plugin_binding::{
                BindingSetHead, DesiredState, EffectiveState, HookMode, PluginBinding, Subscription,
            };
            store(
                &mem,
                &PluginBindingKey::head(tid(BUCKET)),
                &BindingSetHead {
                    binding_set_generation: 1,
                },
            );
            if let Some(release) = release {
                let b = PluginBinding {
                    binding_id: raw(0x61).to_vec(),
                    generation: 1,
                    bucket_id: raw(BUCKET).to_vec(),
                    installation_id: raw(0x62).to_vec(),
                    installation_generation: 1,
                    release_digest: release.to_vec(),
                    schema_digest: vec![0xCD; 32],
                    desired_state: DesiredState::Enabled as i32,
                    disable_mode: 0,
                    effective_state: EffectiveState::Active as i32,
                    reason: 0,
                    subscriptions: vec![Subscription {
                        hook: 1,
                        mode: HookMode::Sync as i32,
                        required: true,
                        deadline_ms: 2_000,
                    }],
                    order: 1,
                    output: None,
                    created_by: None,
                    settings: None,
                };
                store(&mem, &b.self_key().unwrap().unwrap(), &b);
            }
            mem
        }

        /// WP-D1-07 task 3 (2b): a bucket's stored binding records decide before the list. A listed bucket whose
        /// records bind nothing takes the empty plan; an unlisted bucket with an active gate on this release runs it;
        /// a gate pinned to another release refuses before any provider call (SEAM-16 INV-EXT-39).
        #[test]
        fn the_bucket_s_binding_records_decide_before_the_list() {
            let (ctx, l) = (put_ctx(), list());
            let put = |g: &Fixed, mem: &Mem| {
                block_on(admit(
                    g,
                    Some(DEV),
                    false,
                    Some(&l),
                    mem,
                    &ctx,
                    &target(true),
                ))
            };
            // the records win over the list: listed, but its head row binds nothing, so no provider call
            let g = deny();
            assert_eq!(put(&g, &bound(stored("gated-bucket"), None)), Ok(()));
            assert_eq!(calls(&g), 0, "the empty plan");
            // ALLOW the gate: unlisted, but an active binding on this release runs put.admit, and its veto stands
            let mem = bound(stored("plain-bucket"), Some(DEV));
            let denied = (RpcStatus::Failed, nv_stx_errors::ext::EXT_HOOK_DENIED);
            assert_eq!(put(&g, &mem), Err(denied));
            assert_eq!(calls(&g), 1);
            let ok = fixed(Ok(GateOutcome::Continue));
            assert_eq!(put(&ok, &mem), Ok(()));
            // DENY: the binding pins another release: refused, and the provider is never asked
            let missing = (RpcStatus::Failed, nv_stx_errors::ext::EXT_PROVIDER_MISSING);
            let other = bound(stored("gated-bucket"), Some(OTHER));
            assert_eq!(put(&ok, &other), Err(missing));
            assert_eq!(calls(&ok), 1, "only the allowed PUT reached the provider");
            // and through `then_put`, the PUT arm's path: the records' refusal answers before the arm reads its stream
            let read = std::cell::Cell::new(0);
            let r = crate::exec::put_admit::then_put(
                &ok,
                Some(DEV),
                false,
                Some((Some(&l), &other)),
                |f| block_on(f),
                &ctx,
                1,
                &target(true),
                || read.set(read.get() + 1),
            );
            assert_eq!((r, read.get()), (Err(missing), 0));
        }
    }

    /// WP-D1-07 task 2 t2b: PutObjects through the worker supervisor's gate (the `[dev_worker]` route). On a scripted
    /// launcher whose workers apply the dataset-id rule: ALLOW a PUT with the key, DENY one without (the worker's veto,
    /// same worker), DENY a PUT whose worker crashes (refused, never a pass) and ALLOW the next PUT on a fresh worker.
    /// And the real `[dev_worker]` gate over an executable that does not exist refuses the PUT.
    #[cfg(feature = "dev-worker")]
    #[test]
    fn a_dev_worker_build_puts_through_the_supervised_worker() {
        use nv_stx_extension::supervisor::{LiveWorker, SupervisedGate, WorkerKey, WorkerLauncher};
        use std::sync::atomic::{AtomicI32, Ordering};
        const DIGEST: [u8; 32] = [0x5A; 32];
        struct W(i32);
        impl LiveWorker for W {
            fn digest(&self) -> [u8; 32] {
                DIGEST
            }
            fn pid(&self) -> i32 {
                self.0
            }
            fn gate(
                &mut self,
                _: HookId,
                input: MetadataView<'_>,
                _: Duration,
            ) -> Result<GateOutcome, ExtError> {
                match input
                    .user_metadata
                    .iter()
                    .find(|(k, _)| *k == b"dataset-id")
                {
                    Some((_, v)) if *v == b"crash" => Err(ExtError::WorkerCrashed),
                    Some(_) => Ok(GateOutcome::Continue),
                    None => Ok(GateOutcome::Deny {
                        reason: BoundedReason::new("dataset-id metadata is required"),
                        code: None,
                    }),
                }
            }
            fn kill(&mut self) {}
        }
        struct L(AtomicI32);
        impl WorkerLauncher for L {
            fn launch(
                &self,
                _: &WorkerKey,
                _: &nv_stx_extension::supervisor::BindingConfigOffer,
            ) -> Result<Box<dyn LiveWorker>, ExtError> {
                Ok(Box::new(W(100 + self.0.fetch_add(1, Ordering::SeqCst))))
            }
        }
        let key = WorkerKey {
            binding: crate::exec::put_admit::DEV_WORKER_BINDING,
            generation: 1,
            digest: DIGEST,
            namespace: None,
        };
        let gate = SupervisedGate::new(L(AtomicI32::new(0)), key);
        let ctx = put_ctx();
        let code = |r: Result<(), (RpcStatus, nv_stx_errors::ErrorCode)>| r.map_err(|(_, c)| c);
        assert_eq!(code(run(&gate, &ctx, &target(true))), Ok(()));
        assert_eq!(gate.supervisor().worker_pid(), Some(100));
        assert_eq!(
            code(run(&gate, &ctx, &target(false))),
            Err(nv_stx_errors::ext::EXT_HOOK_DENIED)
        );
        assert_eq!(
            gate.supervisor().worker_pid(),
            Some(100),
            "a veto kept the worker"
        );
        let mut crash = target(true);
        crash.user_metadata[0].value = b"crash".to_vec();
        assert_eq!(
            code(run(&gate, &ctx, &crash)),
            Err(nv_stx_errors::ext::EXT_WORKER_CRASHED)
        );
        assert_eq!(
            gate.supervisor().worker_pid(),
            None,
            "the crashed worker was kept"
        );
        assert_eq!(code(run(&gate, &ctx, &target(true))), Ok(()));
        assert_eq!(gate.supervisor().worker_pid(), Some(101), "no fresh worker");
        // the real constructor: nothing to execute, so no worker and the PUT is refused
        let dir =
            std::env::temp_dir().join(format!("nvstx-storage-devworker-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let real = crate::exec::put_admit::supervised_gate(&crate::config::DevWorkerConfig {
            exe: dir.join("absent-worker"),
            scratch: dir.clone(),
            release_digest: DIGEST,
            slot: None,
            committed: false,
            output_grant: None,
            capabilities: Vec::new(),
            webhooks: None,
            pre_publish: false,
            get_admit: false,
            put_inspect: false,
        })
        .unwrap();
        assert_eq!(
            code(run(&*real, &ctx, &target(true))),
            Err(nv_stx_errors::ext::EXT_PROVIDER_UNAVAILABLE)
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Builds the checked-in `plugins/pdk-probe` from the nested `plugins/` workspace with its committed lock
    /// (`--offline --locked`) and returns its executable and the SHA-256 of its bytes (the release pin). (S2.9b) The
    /// metadata tests run its configuration callbacks through the binding resolver too.
    #[cfg(feature = "dev-worker")]
    pub(crate) fn built_pdk_probe() -> (std::path::PathBuf, [u8; 32]) {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let probe = root.join("plugins/pdk-probe");
        assert!(
            probe.join("Cargo.toml").is_file(),
            "harness: {} is missing (NO DATA)",
            probe.display()
        );
        let target_dir = root.join("target/s2-8-pdk-probe");
        // the probe's directory is the working directory, so rustup honours the plugins workspace's toolchain file
        let built = std::process::Command::new("cargo")
            .args(["build", "--offline", "--locked", "--manifest-path"])
            .arg(probe.join("Cargo.toml"))
            .env("CARGO_TARGET_DIR", &target_dir)
            .current_dir(&probe)
            .output()
            .unwrap_or_else(|e| panic!("harness: cargo did not start (NO DATA): {e}"));
        assert!(
            built.status.success(),
            "harness: the probe did not build (NO DATA): {}",
            String::from_utf8_lossy(&built.stderr)
        );
        let exe = target_dir.join("debug/nv-stx-pdk-probe");
        let bytes = std::fs::read(&exe).unwrap();
        let mut digest = [0u8; 32];
        digest.copy_from_slice(
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes).as_ref(),
        );
        (exe, digest)
    }

    /// WP-D1-08 (S2.8): the first real plugin through the worker supervisor. Storage's own `[dev_worker]` gate
    /// (`supervised_gate`, the bed route) starts the checked-in `plugins/pdk-probe` worker, built from the nested
    /// `plugins/` workspace with its committed lock (`--offline --locked`), and a PutObject gets the probe's answer.
    /// - ALLOW: a PUT with `probe-id` continues, and so does the next one, on the same worker after a veto.
    /// - DENY: one without `probe-id`, or with an empty one, is the probe's veto (`EXT_HOOK_DENIED`).
    /// - DENY: a pin that is not the probe's bytes runs nothing and refuses the PUT (`EXT_PROVIDER_UNAVAILABLE`).
    ///
    /// Local development launch, never isolation evidence (SEAM-16 §3.21).
    #[cfg(feature = "dev-worker")]
    #[test]
    fn s2_8_a_put_reaches_the_pdk_probe_through_the_supervised_worker() {
        let (exe, digest) = built_pdk_probe();
        let scratch =
            std::env::temp_dir().join(format!("nvstx-storage-s2-8-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        std::fs::create_dir(&scratch).unwrap();
        let cfg = |release_digest| crate::config::DevWorkerConfig {
            exe: exe.clone(),
            scratch: scratch.clone(),
            release_digest,
            slot: None,
            committed: false,
            output_grant: None,
            capabilities: Vec::new(),
            webhooks: None,
            pre_publish: false,
            get_admit: false,
            put_inspect: false,
        };
        let with = |md: &[(&[u8], &[u8])]| px::PutTarget {
            user_metadata: md
                .iter()
                .map(|(name, value)| px::UserMetadataEntry {
                    name: name.to_vec(),
                    value: value.to_vec(),
                })
                .collect(),
            ..target(false)
        };
        let code = |r: Result<(), (RpcStatus, nv_stx_errors::ErrorCode)>| r.map_err(|(_, c)| c);
        let ctx = put_ctx();
        let gate = crate::exec::put_admit::supervised_gate(&cfg(digest)).unwrap();
        // ALLOW
        assert_eq!(
            code(run(&*gate, &ctx, &with(&[(b"probe-id", b"p-1")]))),
            Ok(())
        );
        // DENY: the probe's veto, without the key and with an empty one
        assert_eq!(
            code(run(&*gate, &ctx, &with(&[(b"dataset-id", b"ds-7")]))),
            Err(nv_stx_errors::ext::EXT_HOOK_DENIED)
        );
        assert_eq!(
            code(run(&*gate, &ctx, &with(&[(b"probe-id", b"")]))),
            Err(nv_stx_errors::ext::EXT_HOOK_DENIED)
        );
        // ALLOW after a veto: the worker still serves
        assert_eq!(
            code(run(&*gate, &ctx, &with(&[(b"probe-id", b"p-2")]))),
            Ok(())
        );
        // DENY: another pin than the probe's bytes runs nothing
        let mut other = digest;
        other[0] ^= 1;
        let pinned = crate::exec::put_admit::supervised_gate(&cfg(other)).unwrap();
        assert_eq!(
            code(run(&*pinned, &ctx, &with(&[(b"probe-id", b"p-1")]))),
            Err(nv_stx_errors::ext::EXT_PROVIDER_UNAVAILABLE)
        );
        drop((gate, pinned));
        let _ = std::fs::remove_dir_all(scratch);
    }

    /// Builds the checked-in `plugins/cp-007-validator` from the nested `plugins/` workspace with its committed lock
    /// (`--offline --locked`) into `target/s3-8-cp007`: the worker executable and the SHA-256 of its bytes. Every S3.8
    /// test builds into the same directory, so cargo's own lock serialises their builds.
    #[cfg(feature = "dev-worker")]
    pub(super) fn build_cp007() -> (std::path::PathBuf, [u8; 32]) {
        build_plugin("cp-007-validator", "s3-8-cp007")
    }

    /// (S3.9) As [`build_cp007`], for `plugins/<dir>` (package `nv-stx-<dir>`) into `target/<target>`.
    #[cfg(feature = "dev-worker")]
    pub(crate) fn build_plugin(dir: &str, target: &str) -> (std::path::PathBuf, [u8; 32]) {
        build_package(&format!("plugins/{dir}"), &format!("nv-stx-{dir}"), target)
    }

    /// (S3.10) As [`build_plugin`], for the package at `path` (relative to the repository root, with its own lockfile
    /// and toolchain pin: `plugins/<dir>`, or a test fixture such as `tests/scenarios/ext/fixtures/hostile-worker`)
    /// whose executable is `bin`, into `target/<target>`.
    #[cfg(feature = "dev-worker")]
    pub(crate) fn build_package(
        path: &str,
        bin: &str,
        target: &str,
    ) -> (std::path::PathBuf, [u8; 32]) {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let plugin = root.join(path);
        assert!(
            plugin.join("Cargo.toml").is_file(),
            "harness: {} is missing (NO DATA)",
            plugin.display()
        );
        let target_dir = root.join("target").join(target);
        // the plugin's directory is the working directory, so rustup honours the plugins workspace's toolchain file
        let built = std::process::Command::new("cargo")
            .args(["build", "--offline", "--locked", "--manifest-path"])
            .arg(plugin.join("Cargo.toml"))
            .env("CARGO_TARGET_DIR", &target_dir)
            .current_dir(&plugin)
            .output()
            .unwrap_or_else(|e| panic!("harness: cargo did not start (NO DATA): {e}"));
        assert!(
            built.status.success(),
            "harness: {path} did not build (NO DATA): {}",
            String::from_utf8_lossy(&built.stderr)
        );
        let exe = target_dir.join("debug").join(bin);
        let bytes = std::fs::read(&exe).unwrap();
        let mut digest = [0u8; 32];
        digest.copy_from_slice(
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes).as_ref(),
        );
        (exe, digest)
    }

    /// WP-D2-08 slice 1 (S3.8): the reference plugin CP-007 validating a PUT's user metadata through storage's own
    /// `[dev_worker]` gate (`supervised_gate`, the bed route). The test builds the checked-in
    /// `plugins/cp-007-validator` from the nested `plugins/` workspace with its committed lock (`--offline --locked`),
    /// pins its bytes, and sends PutObjects to the worker the supervisor starts.
    /// - ALLOW: metadata that matches CP-007's schema continues, with and without the optional integer key.
    /// - DENY: a missing required key, an empty one, a value outside the `classification` enum and a non-integer
    ///   `record-count` are each CP-007's veto (`EXT_HOOK_DENIED`).
    /// - ALLOW after a veto: the same worker still serves.
    ///
    /// Local development launch, never isolation evidence (SEAM-16 §3.21).
    #[cfg(feature = "dev-worker")]
    #[test]
    fn s3_8_cp007_validates_put_metadata_through_the_supervised_worker() {
        let (exe, digest) = build_cp007();
        let scratch =
            std::env::temp_dir().join(format!("nvstx-storage-s3-8-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        std::fs::create_dir(&scratch).unwrap();
        let gate = crate::exec::put_admit::supervised_gate(&crate::config::DevWorkerConfig {
            exe: exe.clone(),
            scratch: scratch.clone(),
            release_digest: digest,
            slot: None,
            committed: false,
            output_grant: None,
            capabilities: Vec::new(),
            webhooks: None,
            pre_publish: false,
            get_admit: false,
            put_inspect: false,
        })
        .unwrap();
        let with = |md: &[(&str, &str)]| px::PutTarget {
            user_metadata: md
                .iter()
                .map(|(name, value)| px::UserMetadataEntry {
                    name: name.as_bytes().to_vec(),
                    value: value.as_bytes().to_vec(),
                })
                .collect(),
            ..target(false)
        };
        let code = |r: Result<(), (RpcStatus, nv_stx_errors::ErrorCode)>| r.map_err(|(_, c)| c);
        let ctx = put_ctx();
        let put = |md: &[(&str, &str)]| code(run(&*gate, &ctx, &with(md)));
        // ALLOW
        assert_eq!(
            put(&[("dataset-id", "ds-7"), ("classification", "internal")]),
            Ok(())
        );
        assert_eq!(
            put(&[
                ("dataset-id", "ds-7"),
                ("classification", "public"),
                ("record-count", "42"),
            ]),
            Ok(())
        );
        // DENY: each kind of mismatch is CP-007's veto
        for md in [
            &[("classification", "public")][..],
            &[("dataset-id", "ds-7")][..],
            &[("dataset-id", ""), ("classification", "public")][..],
            &[("dataset-id", "ds-7"), ("classification", "secret")][..],
            &[
                ("dataset-id", "ds-7"),
                ("classification", "public"),
                ("record-count", "-1"),
            ][..],
        ] {
            assert_eq!(put(md), Err(nv_stx_errors::ext::EXT_HOOK_DENIED), "{md:?}");
        }
        // ALLOW after a veto: the worker still serves
        assert_eq!(
            put(&[("dataset-id", "ds-8"), ("classification", "restricted")]),
            Ok(())
        );
        drop(gate);
        let _ = std::fs::remove_dir_all(scratch);
    }

    /// D36 (c), nv-stx6's SEAM-16 condition: the PUT arm, the first reader of the stream and so of its early windows,
    /// runs only after `put.admit` Continue. DENY: a veto (EXT_HOOK_DENIED) and a failed gate (EXT_HOOK_TIMEOUT,
    /// EXT_PROVIDER_UNAVAILABLE) answer without it. ALLOW: Continue runs it once.
    #[test]
    fn the_put_arm_reads_its_early_windows_only_after_put_admit_continue() {
        use crate::exec::audit_sealer::run_tests::{Mem, block_on};
        use crate::exec::gate_buckets::GateBuckets;
        // no gate provider: the zero-plugin path, every PUT through `run` and no metadata read
        let no_records = None::<(Option<&GateBuckets>, &Mem)>;
        let ctx = put_ctx();
        for (gate, want) in [
            (
                fixed(Ok(GateOutcome::Deny {
                    reason: BoundedReason::new("dataset-id metadata is required"),
                    code: None,
                })),
                nv_stx_errors::ext::EXT_HOOK_DENIED,
            ),
            (
                fixed(Err(ExtError::HookTimeout)),
                nv_stx_errors::ext::EXT_HOOK_TIMEOUT,
            ),
            (
                fixed(Err(ExtError::ProviderUnavailable)),
                nv_stx_errors::ext::EXT_PROVIDER_UNAVAILABLE,
            ),
        ] {
            let read = std::cell::Cell::new(0);
            let r = crate::exec::put_admit::then_put(
                &gate,
                None,
                false,
                no_records,
                |f| block_on(f),
                &ctx,
                1,
                &target(false),
                || read.set(read.get() + 1),
            );
            assert_eq!(r, Err((RpcStatus::Failed, want)));
            assert_eq!(read.get(), 0, "no window read before Continue");
        }
        let read = std::cell::Cell::new(0);
        let allow = fixed(Ok(GateOutcome::Continue));
        let r = crate::exec::put_admit::then_put(
            &allow,
            None,
            false,
            no_records,
            |f| block_on(f),
            &ctx,
            1,
            &target(true),
            || read.set(read.get() + 1),
        );
        assert_eq!(r, Ok(()));
        assert_eq!(read.get(), 1);
    }

    // S2.7 3e: the binding resolver on the PUT, Complete and GET paths, over the real release-tree reader
    mod resolved;
}

/// nv-stx2's card profile of 10 November 2026 (71 ms of an 82.5 ms DELETE outside every span): a DELETE's root read and
/// its transaction are each one span class under the Dispatch, also when a W6 failpoint leaves the commit unknown (the
/// transaction class then counts as failed); outside an open Dispatch the DELETE records nothing.
#[cfg(feature = "bed-config-source")]
mod delete_spans {
    use super::*;
    use crate::exec::failpoint::W6;
    use crate::exec::spans;
    use nv_stx_errors::Effect;
    use nv_stx_object_io::pipeline::delete::DeleteRequest;

    #[test]
    fn a_delete_s_root_read_and_transaction_are_each_one_span_class() {
        let mem = crate::exec::audit_sealer::run_tests::Mem::default();
        let ctx = super::put_admit_gate::put_ctx();
        let key = ObjectKey::from_wire_bytes(KEY).unwrap();
        let req = DeleteRequest {
            ctx: &ctx,
            bucket: tid(BUCKET),
            key: &key,
            generation: tid(0x61),
            commit_id: tid(0x62),
            handoff_event_id: tid(0x63),
            now_ns: 0,
            removed_event_id: None,
            withdraw: &[],
            withdraw_ids: &[],
            withdraw_chunks: &[],
            versioning: None,
            marker_generation: None,
            bypass_governance: false,
            metered: false,
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        for fp in [None, Some(W6::BeforeCommit)] {
            spans::open();
            let (_, deleted) = rt.block_on(crate::exec::serve::delete_steps(&mem, &req, fp));
            let got = spans::close();
            let classes: Vec<_> = got.iter().map(|c| (c.op, c.calls)).collect();
            assert_eq!(
                classes,
                [("cp019.version_root", 1), ("cp019.delete", 1)],
                "{fp:?}"
            );
            assert_eq!(got[1].failed, u32::from(deleted.is_err()), "{fp:?}");
            if fp.is_some() {
                assert_eq!(deleted.unwrap_err().effect(), Effect::Unknown);
            }
        }
        let _ = rt.block_on(crate::exec::serve::delete_steps(&mem, &req, None));
        assert!(spans::close().is_empty(), "no Dispatch open: nothing");
    }
}

// =====================================================================================================================
// S4.6 slice 3: the holder's own PutObject under its lock, fingerprint first (nv-stx7's ruling, 9 November 2026). The
// tokens are the oracle's (`d91_dispatch_admission_ref.py`): A's PUT token whose SEAM-05 io (IoCapabilityFields 0x0501)
// names `lock_token_fp(put-lock-token)`, names none, or is malformed
// =====================================================================================================================

mod put_lock {
    use super::*;

    /// A PUT in namespace A presenting the oracle's `token`, with `lock_token` in `PutTarget.lock_token` (field 8).
    fn locked_put(fx: &mut Fx, token: &str, lock_token: Vec<u8>) -> proto::Envelope {
        let g = reserve_write(fx, A, 1);
        let mut env = put(A, token, GEN, Some(3), g);
        let Some(Body::Dispatch(d)) = env.body.as_mut() else {
            unreachable!("put() builds a Dispatch")
        };
        let Some(px::target_identity::Kind::Put(t)) =
            d.target.as_mut().and_then(|t| t.kind.as_mut())
        else {
            unreachable!("put() targets a PUT")
        };
        t.lock_token = lock_token;
        env
    }

    /// Admits `token` with `lock_token` on a fresh session; returns the result, the debug events, and whether the
    /// request's write grant was still unspent afterwards.
    fn try_admit(token: &str, lock_token: Vec<u8>) -> (Result<Admission, Refused>, String, bool) {
        let mut fx = Fx::std();
        let env = locked_put(&mut fx, token, lock_token);
        let at = fx.at(1);
        let (r, events) = captured(|| fx.admit(&env, at));
        let grant = match env.body.as_ref() {
            Some(Body::Dispatch(d)) => match d.credit.as_ref().and_then(|c| c.kind.as_ref()) {
                Some(px::credit_ref::Kind::GrantId(g)) => *g,
                _ => unreachable!("put() spends a grant"),
            },
            _ => unreachable!("put() builds a Dispatch"),
        };
        let what = GrantFor {
            scope: ns(A),
            class: CreditClass::Write,
            request_id: raw(REQUEST),
            route_attempt: 1,
        };
        let unspent = r.is_err()
            && fx.s.dedupe_len() == 0
            && fx
                .credits
                .redeem(fx.s.session.unwrap(), grant, what, at)
                .is_ok();
        (r, events, unspent)
    }

    #[track_caller]
    fn deny_lock(r: Result<Admission, Refused>) -> Refused {
        deny(
            r,
            AdmitCheck::LockToken,
            RpcStatus::Failed,
            nv_stx_errors::lk::LK_TOKEN_INVALID,
        )
    }

    /// DENY (fingerprint first): the PUT token's io names fingerprint A and the PUT presents token B. Refused at b2,
    /// right after `verify`, before `revalidate`, the dedupe and the grant: nothing recorded, the grant unspent, and no
    /// `LockFpMatched` exists, which is the only thing the open takes (so nothing was opened). The log names only the
    /// case: no token or fingerprint bytes (SEAM-06 INV-LK-40).
    #[test]
    fn deny_a_token_the_io_fingerprint_does_not_name_before_any_open() {
        let (r, events, unspent) = try_admit("token-put-stage-a-io-fp", v("put-lock-token-other"));
        deny_lock(r);
        assert!(unspent, "refused before the dedupe and the grant");
        assert!(events.contains("case=\"fp_mismatch\""), "{events}");
        let other = v("put-lock-token-other");
        for secret in [
            &other[..8],
            &nv_stx_locks::token::lock_token_fp(&v("put-lock-token"))[..8],
        ] {
            let hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
            let dbg = format!("{secret:?}");
            let dbg = dbg.trim_end_matches(']');
            assert!(!events.contains(&hex) && !events.contains(dbg), "{events}");
        }
    }

    /// DENY each side missing: a token with no io fingerprint (no io at all, or an io that names none) and an io
    /// fingerprint with no token. Every case is the same bytes as the mismatch (INV-LK-17: no oracle), each logged by
    /// its case only.
    #[test]
    fn deny_each_side_missing_with_the_same_bytes() {
        let (mismatch, _, _) = try_admit("token-put-stage-a-io-fp", v("put-lock-token-other"));
        let mismatch = wire(&deny_lock(mismatch));
        for (token, lock_token, case) in [
            ("token-put-stage-a", v("put-lock-token"), "missing_fp"),
            (
                "token-put-stage-a-io-none",
                v("put-lock-token"),
                "missing_fp",
            ),
            ("token-put-stage-a-io-fp", Vec::new(), "unexpected_fp"),
        ] {
            let (r, events, unspent) = try_admit(token, lock_token);
            assert_eq!(wire(&deny_lock(r)), mismatch, "{token}");
            assert!(unspent, "{token}");
            assert!(
                events.contains(&format!("case=\"{case}\"")),
                "{token}: {events}"
            );
        }
    }

    /// DENY: a malformed io (version 2; one trailing byte) is `AUZ_CAPABILITY_INVALID` at decode, before any token
    /// work, whether or not the PUT presents the matching token (the agreed codes; `IO_CAPABILITY_INVALID` stays HELD).
    #[test]
    fn deny_a_malformed_io_at_decode() {
        for token in ["token-put-stage-a-io-v2", "token-put-stage-a-io-trailing"] {
            for lock_token in [v("put-lock-token"), Vec::new()] {
                let (r, events, unspent) = try_admit(token, lock_token);
                deny(
                    r,
                    AdmitCheck::IoFields,
                    RpcStatus::CapabilityInvalid,
                    auz::AUZ_CAPABILITY_INVALID,
                );
                assert!(unspent, "{token}");
                assert!(!events.contains("case="), "no token work: {events}");
            }
        }
    }

    /// ALLOW: the holder's PUT (its token under its own io fingerprint) is admitted with the fingerprint proof and no
    /// writer yet (the handler opens the proof); the dedupe is recorded as for any PUT. ALLOW: an unlocked PUT, with no
    /// io or an io that names no fingerprint, carries no proof.
    #[test]
    fn allow_the_holders_put_and_an_unlocked_put() {
        let (r, _, _) = try_admit("token-put-stage-a-io-fp", v("put-lock-token"));
        let a = admitted(r);
        assert!(a.lock.is_some());
        assert!(a.writer.is_none());
        for token in ["token-put-stage-a", "token-put-stage-a-io-none"] {
            let (r, _, _) = try_admit(token, Vec::new());
            let a = admitted(r);
            assert!(a.lock.is_none() && a.writer.is_none(), "{token}");
        }
    }

    /// The handler's open (`writer_lock::open_put_lock`) over a really sealed token. ALLOW: the holder's token for
    /// this namespace, bucket and exact key names its fence and the requesting principal as the owner. DENY (each
    /// `None`, answered as the one `LK_TOKEN_INVALID`): another cluster, a token for another key, a token of namespace
    /// B, and a ring that does not hold the sealing key.
    #[cfg(feature = "bed-config-source")]
    #[test]
    fn the_opened_token_names_its_fence_and_the_requesting_owner() {
        use crate::exec::lock_fp::match_put_lock;
        use crate::exec::writer_lock::{lock_token_key, open_put_lock};
        use nv_stx_cp_019_tikv_metadata::token_seal::{RingKey, RingKeyState, TokenRootRing};
        use nv_stx_locks::token::{LockTokenHeader, LockTokenPayload, lock_token_fp, seal};
        use nv_stx_object_io::pipeline::publication::HeldWriter;
        use nv_stx_types::generation::{FencingCounter, LockTokenKeyGeneration, WriterFenceRef};
        use zeroize::Zeroizing;

        struct Ring(Zeroizing<[u8; 32]>, u32);
        impl TokenRootRing for Ring {
            fn key(&self, key_id: u32) -> Option<RingKey<'_>> {
                (key_id == self.1).then_some(RingKey {
                    secret: &self.0,
                    state: RingKeyState::Active,
                    not_after_ms: u64::MAX,
                })
            }
            fn active(&self) -> Option<u32> {
                Some(self.1)
            }
        }
        let ring = Ring(Zeroizing::new([0x42; 32]), 1);
        let cluster = nv_stx_types::id::ClusterId::from_bytes([0x5C; 16]).unwrap();
        let epoch = NamespaceEpoch::new(1).unwrap();
        let session = nv_stx_types::id::LockSessionId::from_bytes([0x5E; 16]).unwrap();
        let counter = FencingCounter::new(4).unwrap();
        let identity_in = |n: u8, key: &[u8]| nv_stx_locks::LockIdentity {
            tenant: tid(0x01),
            namespace: tid(n),
            bucket: tid(BUCKET),
            key: ObjectKey::from_wire_bytes(key).unwrap(),
        };
        let sealed = |n: u8, key: &[u8]| {
            let identity = identity_in(n, key);
            let header = LockTokenHeader {
                cluster,
                scope: ns(n),
                bucket: tid(BUCKET),
                scope_generation: epoch,
                expires_at_ms: core::num::NonZeroU64::MAX,
                sealing_key_id: LockTokenKeyGeneration::new(1).unwrap(),
            };
            let payload = LockTokenPayload {
                workflow: true,
                identity_digest: identity.digest(),
                namespace_epoch: epoch,
                fencing_counter: counter,
                lock_session_id: session,
                owner_principal_id: tid(0x08),
                issued_at_ms: 0,
            };
            let key = lock_token_key(&ring, 1, &ns(n), true).unwrap();
            seal(
                &header,
                &payload,
                &key,
                [0x3B; nv_stx_types::token::NONCE_LEN],
            )
            .unwrap()
            .as_bytes()
            .to_vec()
        };
        let proof = |bytes: &[u8]| {
            match_put_lock(bytes, Some(&lock_token_fp(bytes)))
                .unwrap()
                .unwrap()
        };
        // the admitted context of A's PUT of "k" by principal 08
        let (r, _, _) = try_admit("token-put-stage-a", Vec::new());
        let a = admitted(r);
        let holder = sealed(A, KEY);
        assert_eq!(
            open_put_lock(&proof(&holder), &a.ctx, cluster, &ring),
            Some(HeldWriter {
                fence: WriterFenceRef {
                    identity_digest: identity_in(A, KEY).digest(),
                    fencing_counter: counter,
                    session,
                    namespace_epoch: epoch,
                },
                owner: a.ctx.principal().principal,
            })
        );
        let other_cluster = nv_stx_types::id::ClusterId::from_bytes([0x5D; 16]).unwrap();
        assert_eq!(
            open_put_lock(&proof(&holder), &a.ctx, other_cluster, &ring),
            None
        );
        assert_eq!(
            open_put_lock(&proof(&sealed(A, b"k2")), &a.ctx, cluster, &ring),
            None
        );
        assert_eq!(
            open_put_lock(&proof(&sealed(B, KEY)), &a.ctx, cluster, &ring),
            None
        );
        let empty = Ring(Zeroizing::new([0x42; 32]), 2);
        assert_eq!(
            open_put_lock(&proof(&holder), &a.ctx, cluster, &empty),
            None
        );
    }
}

// =====================================================================================================================
// S5.12 step 2b: the holder's multipart Create, UploadPart and Complete under its lock (SEAM-06 §3.9; SEAM-08 co-owner
// ruling, 20 November 2026: UploadTarget.lock_token 7, PartTarget 8, CompleteTarget 10), fingerprint first, as the PUT
// (`put_lock`). The tokens are the oracle's (`d91_dispatch_admission_ref.py`): A's Create, UploadPart and Complete
// tokens whose io names `lock_token_fp(put-lock-token)`, and the same operations' tokens with no io
// =====================================================================================================================

mod multipart_lock {
    use super::*;

    /// A multipart step.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Step {
        Create,
        Part,
        Complete,
    }

    const STEPS: [Step; 3] = [Step::Create, Step::Part, Step::Complete];

    impl Step {
        /// The oracle's token for this step whose io names the holder's fingerprint.
        fn io_fp(self) -> &'static str {
            match self {
                Step::Create => "token-create-stage-a-io-fp",
                Step::Part => "token-part-stage-a-io-fp",
                Step::Complete => "token-complete-publish-a-io-fp",
            }
        }

        /// The oracle's token for this step with no io.
        fn plain(self) -> &'static str {
            match self {
                Step::Create => "token-create-stage-a",
                Step::Part => "token-part-stage-a",
                Step::Complete => "token-complete-publish-a",
            }
        }
    }

    /// The step in namespace A presenting the oracle's `token`, with `lock_token` in its target's `lock_token`.
    fn locked(fx: &mut Fx, step: Step, token: &str, lock_token: Vec<u8>) -> proto::Envelope {
        let g = reserve_write(fx, A, 1);
        let mut env = match step {
            Step::Create => upload_with(A, token, px::UPLOAD_OP_CREATE, g),
            Step::Part => part_with(A, token, Some(3), g),
            Step::Complete => complete_with(A, token, g),
        };
        let Some(Body::Dispatch(d)) = env.body.as_mut() else {
            unreachable!("the step builders build a Dispatch")
        };
        match d.target.as_mut().and_then(|t| t.kind.as_mut()) {
            Some(px::target_identity::Kind::Upload(t)) => t.lock_token = lock_token,
            Some(px::target_identity::Kind::Part(t)) => t.lock_token = lock_token,
            Some(px::target_identity::Kind::Complete(t)) => t.lock_token = lock_token,
            _ => unreachable!("a multipart target"),
        }
        env
    }

    /// Admits the step on a fresh session; returns the result, the debug events, and whether the request's write
    /// grant was still unspent afterwards.
    fn try_admit(
        step: Step,
        token: &str,
        lock_token: Vec<u8>,
    ) -> (Result<Admission, Refused>, String, bool) {
        let mut fx = Fx::std();
        let env = locked(&mut fx, step, token, lock_token);
        let at = fx.at(1);
        let (r, events) = captured(|| fx.admit(&env, at));
        let grant = match env.body.as_ref() {
            Some(Body::Dispatch(d)) => match d.credit.as_ref().and_then(|c| c.kind.as_ref()) {
                Some(px::credit_ref::Kind::GrantId(g)) => *g,
                _ => unreachable!("the step spends a grant"),
            },
            _ => unreachable!("the step builders build a Dispatch"),
        };
        let what = GrantFor {
            scope: ns(A),
            class: CreditClass::Write,
            request_id: raw(REQUEST),
            route_attempt: 1,
        };
        let unspent = r.is_err()
            && fx.s.dedupe_len() == 0
            && fx
                .credits
                .redeem(fx.s.session.unwrap(), grant, what, at)
                .is_ok();
        (r, events, unspent)
    }

    #[track_caller]
    fn deny_lock(r: Result<Admission, Refused>) -> Refused {
        deny(
            r,
            AdmitCheck::LockToken,
            RpcStatus::Failed,
            nv_stx_errors::lk::LK_TOKEN_INVALID,
        )
    }

    /// ALLOW: the holder's Create, part and Complete (its token under its own io fingerprint) are each admitted with
    /// the fingerprint proof and no writer yet (the handler opens the proof, `SessionExec::open_writer`, as a PUT's).
    /// PRESERVE: each step with no token and a token with no io carries no proof (the token-less step, unchanged).
    #[test]
    fn allow_the_holders_create_part_and_complete_and_preserve_token_less_steps() {
        for step in STEPS {
            let (r, _, _) = try_admit(step, step.io_fp(), v("put-lock-token"));
            let a = admitted(r);
            assert!(a.lock.is_some(), "{step:?}: the proof");
            assert!(a.writer.is_none(), "{step:?}: opened only by the handler");
            let (r, _, _) = try_admit(step, step.plain(), Vec::new());
            let a = admitted(r);
            assert!(
                a.lock.is_none() && a.writer.is_none(),
                "{step:?}: token-less"
            );
        }
    }

    /// DENY, each step, as the PUT (`put_lock`): another principal's token (`put-lock-token-other`) under the holder's
    /// io fingerprint is `LK_TOKEN_INVALID` (`fp_mismatch`), and a token with no io fingerprint (`missing_fp`) is the
    /// same bytes; each is refused at b2, before the dedupe and the grant, with nothing opened (no `LockFpMatched`
    /// exists), and the log names only the case (SEAM-06 INV-LK-40).
    #[test]
    fn deny_another_token_or_a_token_without_an_io_fingerprint() {
        let put_mismatch = super::put_lock_try_admit_mismatch();
        for step in STEPS {
            let (r, events, unspent) = try_admit(step, step.io_fp(), v("put-lock-token-other"));
            let mismatch = wire(&deny_lock(r));
            assert_eq!(mismatch, put_mismatch, "{step:?}: the PUT's refusal");
            assert!(unspent, "{step:?}: refused before the dedupe and the grant");
            assert!(
                events.contains("case=\"fp_mismatch\""),
                "{step:?}: {events}"
            );
            let other = v("put-lock-token-other");
            let hex: String = other[..8].iter().map(|b| format!("{b:02x}")).collect();
            assert!(!events.contains(&hex), "{step:?}: no token bytes: {events}");
            let (r, events, unspent) = try_admit(step, step.plain(), v("put-lock-token"));
            assert_eq!(wire(&deny_lock(r)), mismatch, "{step:?}");
            assert!(unspent, "{step:?}");
            assert!(events.contains("case=\"missing_fp\""), "{step:?}: {events}");
        }
    }

    /// OLD PEER, at admission (the XO's required case): the lb sent the holder's token and its capability's io names
    /// its fingerprint, but the token was dropped on the way (a storage decoding the targets as they were before
    /// SEAM-08's fields 7, 8 and 10 skips them: `nv-stx-rpc` `multipart_target_lock_token_both_halves`), so the target
    /// arrives with none. Each step is refused `LK_TOKEN_INVALID` (`unexpected_fp`), the mismatch's bytes, before the
    /// dedupe and the grant: never run token-less. (An older storage runs this same `match_put_lock` with an empty
    /// token for every non-PUT target, so it refuses the same way; object-io's
    /// `old_peer_storage_dropping_the_holders_token_never_creates_stages_or_completes` is the layer below.)
    #[test]
    fn old_peer_a_dropped_lock_token_is_refused_at_admission_never_run_token_less() {
        let put_mismatch = super::put_lock_try_admit_mismatch();
        for step in STEPS {
            let (r, events, unspent) = try_admit(step, step.io_fp(), Vec::new());
            assert_eq!(wire(&deny_lock(r)), put_mismatch, "{step:?}");
            assert!(unspent, "{step:?}");
            assert!(
                events.contains("case=\"unexpected_fp\""),
                "{step:?}: {events}"
            );
        }
    }

    /// DENY (the SEAM-08 co-owner's condition 3): a wrong-length token on each step (1, 209 and 211 bytes) is refused
    /// exactly as a PUT's: the same `ExecError::Length { field: "target.lock_token" }` from the same structural check
    /// (`nv_stx_rpc::exec::validate_envelope`), so the same PROTOCOL_VIOLATION, before admission. An Abort presenting a
    /// token is refused there too (`Inconsistent`). PRESERVE: exactly 210 bytes passes the check on every step.
    #[test]
    fn deny_a_wrong_length_token_as_the_put_refuses_it() {
        let put_env = |len: usize| {
            let mut fx = Fx::std();
            let g = reserve_write(&mut fx, A, 1);
            let mut env = put(A, "token-put-stage-a", GEN, Some(3), g);
            let Some(Body::Dispatch(d)) = env.body.as_mut() else {
                unreachable!("put() builds a Dispatch")
            };
            let Some(px::target_identity::Kind::Put(t)) =
                d.target.as_mut().and_then(|t| t.kind.as_mut())
            else {
                unreachable!("put() targets a PUT")
            };
            t.lock_token = vec![0x3C; len];
            env
        };
        for len in [
            1,
            nv_stx_rpc::exec::LOCK_TOKEN_LEN - 1,
            nv_stx_rpc::exec::LOCK_TOKEN_LEN + 1,
        ] {
            let put_err = validate_envelope(&put_env(len), negotiated_admit()).unwrap_err();
            assert_eq!(
                put_err,
                nv_stx_rpc::exec::ExecError::Length {
                    field: "target.lock_token"
                }
            );
            for step in STEPS {
                let mut fx = Fx::std();
                let env = locked(&mut fx, step, step.io_fp(), vec![0x3C; len]);
                let e = validate_envelope(&env, negotiated_admit()).unwrap_err();
                assert_eq!(e, put_err, "{step:?}, {len} bytes");
                assert_eq!(e.status(), put_err.status(), "{step:?}");
                assert_eq!(e.status(), RpcStatus::ProtocolViolation, "{step:?}");
            }
        }
        for step in STEPS {
            let mut fx = Fx::std();
            let env = locked(
                &mut fx,
                step,
                step.io_fp(),
                vec![0x3C; nv_stx_rpc::exec::LOCK_TOKEN_LEN],
            );
            assert!(
                validate_envelope(&env, negotiated_admit()).is_ok(),
                "PRESERVE {step:?}: 210 bytes"
            );
        }
        let mut fx = Fx::std();
        let g = reserve_write(&mut fx, A, 1);
        let mut env = upload_with(A, "token-abort-stage-a", px::UPLOAD_OP_ABORT, g);
        if let Some(Body::Dispatch(d)) = env.body.as_mut()
            && let Some(px::target_identity::Kind::Upload(t)) =
                d.target.as_mut().and_then(|t| t.kind.as_mut())
        {
            t.lock_token = v("put-lock-token");
        }
        assert_eq!(
            validate_envelope(&env, negotiated_admit())
                .map_err(nv_stx_rpc::exec::ExecError::name)
                .err(),
            Some("Inconsistent"),
            "an Abort names no token"
        );
    }
}

/// The PUT's fingerprint-mismatch refusal (`put_lock::deny_a_token_the_io_fingerprint_does_not_name_before_any_open`)
/// as wire bytes: the refusal every multipart step's lock-token failure must equal (S5.12 step 2b).
fn put_lock_try_admit_mismatch() -> Vec<u8> {
    let mut fx = Fx::std();
    let g = reserve_write(&mut fx, A, 1);
    let mut env = put(A, "token-put-stage-a-io-fp", GEN, Some(3), g);
    if let Some(Body::Dispatch(d)) = env.body.as_mut()
        && let Some(px::target_identity::Kind::Put(t)) =
            d.target.as_mut().and_then(|t| t.kind.as_mut())
    {
        t.lock_token = v("put-lock-token-other");
    }
    let at = fx.at(1);
    let refused = deny(
        fx.admit(&env, at),
        AdmitCheck::LockToken,
        RpcStatus::Failed,
        nv_stx_errors::lk::LK_TOKEN_INVALID,
    );
    wire(&refused)
}

/// S3.5 slice 3b-ii tripwire (replaces slice 2's, the SEAM-03 owner's condition of 14 Nov 2026). object-io writes
/// ObjectVersion field 24 `lineage_ref` only from `PublishJob::lineage()`, whose default is `None`. Storage's one
/// lineage writer is `StorageJob`'s override in the dev-gate `exec::derived`, and it returns only the record the
/// `[dev_gate] lineage` key built (`None` unless the key is on: the unit half,
/// `derived::tests::s35_tripwire_storage_jobs_lineage_is_none_unless_the_key_is_on`). This scans storage's non-test
/// sources whatever the features and fails on a second `fn lineage(` anywhere, an override whose body is not the
/// key-built field, a second `PublishJob` impl, a record built other than through the one keyed `lineage_of` call, the
/// key read anywhere but the sink's wiring, or (pre-key item 3) any mention of `DerivedArtifactKey` or `lineage_ref`,
/// which would be a direct write of the 0x17 row or field 24 past `PublishJob::lineage()`.
#[test]
fn s35_tripwire_the_only_lineage_writer_is_the_keyed_derived_job() {
    fn walk(dir: &std::path::Path, out: &mut Vec<(String, String)>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(&p, out);
                continue;
            }
            let name = p.to_string_lossy().into_owned();
            let test_file = name.ends_with("tests.rs")
                || name.ends_with("_tests.rs")
                || name.contains("/tests/")
                || name.contains("_tests/");
            if name.ends_with(".rs") && !test_file {
                out.push((name, std::fs::read_to_string(&p).unwrap()));
            }
        }
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    walk(&root, &mut files);
    assert!(files.len() > 10, "the walk found storage's sources");
    let mut impls = Vec::new();
    let mut overrides = Vec::new();
    let mut builders = Vec::new();
    let mut key_reads = Vec::new();
    let mut direct_writes = Vec::new();
    for (name, src) in &files {
        for (at, _) in src.match_indices("fn lineage(") {
            overrides.push((name.clone(), at));
        }
        for (at, _) in src.match_indices("lineage_of(") {
            // the definition (`fn lineage_of(`) is not a call
            if !src[..at].ends_with("fn ") {
                let call: String = src[at..]
                    .chars()
                    .take(80)
                    .filter(|c| !c.is_whitespace())
                    .collect();
                builders.push(format!("{name}: {call}"));
            }
        }
        if src.contains(".dev_gate_lineage") {
            key_reads.push(name.clone());
        }
        // (S3.5 pre-key item 3, #2314 review M1) storage never names the lineage record's key or field 24 itself: the
        // 0x17 row and `lineage_ref` are written only by object-io's publication, from `PublishJob::lineage()`
        for direct in ["DerivedArtifactKey", "lineage_ref"] {
            if src.contains(direct) {
                direct_writes.push(format!("{name}: {direct}"));
            }
        }
        for line in src.lines() {
            let l = line.trim_start();
            if l.starts_with("impl") && l.contains("PublishJob for ") {
                impls.push(format!("{name}: {l}"));
            }
        }
    }
    assert!(
        direct_writes.is_empty(),
        "storage names the lineage key or field directly: {direct_writes:?}"
    );
    assert_eq!(impls.len(), 1, "storage's PublishJob impls: {impls:?}");
    assert!(impls[0].contains("PublishJob for StorageJob"), "{impls:?}");
    // exactly one `fn lineage(` in storage, StorageJob's in exec/derived.rs
    assert_eq!(overrides.len(), 1, "storage's `fn lineage(`: {overrides:?}");
    let (file, at) = &overrides[0];
    assert!(
        file.ends_with("/src/exec/derived.rs"),
        "the one lineage writer is exec/derived.rs's: {file}"
    );
    // its body returns the field and nothing else
    let src = &files.iter().find(|(n, _)| n == file).unwrap().1;
    let body = &src[*at..];
    let body = &body[..body.find("\n    }").expect("the override's end")];
    let code: Vec<&str> = body
        .lines()
        .skip(1)
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("//"))
        .collect();
    assert_eq!(
        code,
        vec!["self.lineage.clone()"],
        "StorageJob::lineage returns only the key-built field"
    );
    // the field is built only by the one keyed call, from the sink's `[dev_gate] lineage` binding
    assert_eq!(builders.len(), 1, "lineage_of calls: {builders:?}");
    assert!(
        builders[0].contains("/src/exec/derived.rs: lineage_of(self.lineage.as_ref(),"),
        "{builders:?}"
    );
    // and the key is read only where the sink is wired
    assert_eq!(
        key_reads,
        vec![format!("{}/src/serve.rs", env!("CARGO_MANIFEST_DIR"))],
        "`[dev_gate] lineage` reads"
    );
}

/// S3.5 slice 4 tripwire (XO ruling: no binding writes lineage without an owner principal). The one lineage writer
/// (above) builds its record only from a `LineageBinding`, so this scans storage's non-test sources whatever the
/// features and fails if a binding can exist, or reach the writer, without an owner: the struct's `owner` field must be
/// a plain `PrincipalId` (never an `Option`); the struct is built in exactly one place, `LineageBinding::dev_gate`, which
/// takes the owner; that constructor is called once, in serve.rs, from the config's `dev_gate_lineage`, which is
/// `Some(owner)` only (the config refuses `lineage = true` without `[dev_gate] owner_principal`:
/// `config::tests::s35_dev_gate_lineage_requires_an_owner_principal`); and `lineage_of` refuses a key that is on with no
/// owner read, then decides for `b.owner`. The behavioural half is
/// `derived::tests::s35_tripwire_lineage_is_decided_for_the_bindings_owner_only`.
#[test]
fn s35_tripwire_no_binding_writes_lineage_without_an_owner_principal() {
    fn walk(dir: &std::path::Path, out: &mut Vec<(String, String)>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(&p, out);
                continue;
            }
            let name = p.to_string_lossy().into_owned();
            let test_file =
                name.ends_with("tests.rs") || name.contains("/tests/") || name.contains("_tests/");
            if name.ends_with(".rs") && !test_file {
                out.push((name, std::fs::read_to_string(&p).unwrap()));
            }
        }
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    walk(&root, &mut files);
    assert!(files.len() > 10, "the walk found storage's sources");
    let flat = |s: &str| s.chars().filter(|c| !c.is_whitespace()).collect::<String>();
    let mut literals = Vec::new();
    let mut constructors = Vec::new();
    for (name, src) in &files {
        let code = flat(src);
        for (at, _) in code.match_indices("LineageBinding{") {
            // the type's own declaration and impl blocks are not literals
            let before = &code[..at];
            if !(before.ends_with("struct") || before.ends_with("impl")) {
                literals.push((name.clone(), at));
            }
        }
        for (at, _) in code.match_indices("LineageBinding::dev_gate(") {
            let from_config =
                code[..at].ends_with("cfg.dev_gate_lineage.map(|owner|{crate::exec::derived::");
            constructors.push((name.clone(), from_config));
        }
    }
    let derived = flat(
        &files
            .iter()
            .find(|(n, _)| n.ends_with("/src/exec/derived.rs"))
            .expect("exec/derived.rs")
            .1,
    );
    // the owner is a plain principal, never optional
    let decl = &derived[derived
        .find("pub(crate)structLineageBinding{")
        .expect("the struct")..];
    let decl = &decl[..decl.find('}').unwrap()];
    assert!(decl.contains("pub(crate)owner:PrincipalId,"), "{decl}");
    assert!(!decl.contains("Option<PrincipalId>"), "{decl}");
    // no literal outside the type's own impl, whose one function is the owner-taking constructor
    assert!(literals.is_empty(), "LineageBinding literals: {literals:?}");
    let raw = &files
        .iter()
        .find(|(n, _)| n.ends_with("/src/exec/derived.rs"))
        .unwrap()
        .1;
    let imp = &raw[raw.find("\nimpl LineageBinding {").expect("the impl")..];
    let imp = flat(&imp[..imp.find("\n}\n").expect("the impl's end")]);
    assert_eq!(imp.matches("fn").count(), 1, "one constructor: {imp}");
    assert!(
        imp.contains("fndev_gate(package:[u8;32],generation:u64,owner:PrincipalId)->Self{"),
        "dev_gate takes the owner: {imp}"
    );
    assert!(imp.contains("owner,}"), "and keeps it: {imp}");
    // called once, from the config's owner
    assert_eq!(constructors.len(), 1, "dev_gate calls: {constructors:?}");
    assert!(
        constructors[0].0.ends_with("/src/serve.rs"),
        "{constructors:?}"
    );
    assert!(constructors[0].1, "from `cfg.dev_gate_lineage`'s owner");
    let config = flat(
        &files
            .iter()
            .find(|(n, _)| n.ends_with("/src/config.rs"))
            .expect("config.rs")
            .1,
    );
    assert!(
        config.contains("pub(crate)dev_gate_lineage:Option<nv_stx_types::id::PrincipalId>,"),
        "the key carries its owner"
    );
    assert!(config.contains("dev_gate_lineage:lineage_owner(v.dev_gate.as_ref())?,"));
    // the writer refuses a key with no owner read, then decides for the binding's owner
    let body = &derived[derived.find("pub(crate)fnlineage_of(").expect("lineage_of")..];
    let no_read = body
        .find("letSome(read)=ownerelse{")
        .expect("no owner read refuses");
    let decided = body
        .find("owner_may_read(b.owner,")
        .expect("decided for b.owner");
    let minted = body
        .find("ids::mint::<Storage,DerivedArtifactKind>")
        .expect("the mint");
    assert!(
        no_read < decided && decided < minted,
        "owner checks before the record"
    );
}
