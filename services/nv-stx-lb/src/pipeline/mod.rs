//! The lb's S3 front end up to "authenticated and authorized" (WP-D0-16 P5-3d-2; plan
//! `/var/tmp/nvstx-nv-stx8/plan-p5-3d-2.md` D1-D9). Built with `provider-cp-021`, bed or product (S1.23); without CP-021
//! the listener keeps #608's not-ready 503 (SEAM-07 §3.26).
//!
//! Per request, in order (each refusal rendered by CP-021's `render_error`, SEAM-07 §3.22):
//! 1. the endpoint, from the TLS SNI only, in the endpoint directory ([`endpoint`]; no alias: 421). A product build's
//!    directory is empty until a product endpoint source exists (S1.23 P11), so every product request is 421;
//! 2. CP-021's `parse_head` (Host equal to SNI, endpoint state, the unsigned `x-nv-stx-*` header, scope, addressing,
//!    classification);
//! 3. the op gate: only GetObject, PutObject, DeleteObject, ListObjectsV2, HeadBucket, GetBucketLocation, ListBuckets,
//!    CreateBucket, DeleteBucket and DeleteObjects go further, every other operation is 501 before any lookup (D3); a ListObjectsV2 query and the
//!    bucket operations' checks are parsed here, before any lookup (SEAM-07 §3.13, §3.8 rows 1-4);
//! 4. qualified time ([`clock`]; none: 503 `AUZ_TIME_UNTRUSTED`) and CP-021's `precheck_time`;
//! 5. authentication ([`authn`]): the grant through C2 `LookupCredential`, `verify` against it pinned, one refetch on a
//!    signature mismatch;
//! 6. authorization ([`authz`]): two C2 `ReadPolicyState` calls (bucket-ID discovery, then the decision's five guard
//!    keys, one retry in total), the credential's generation (CT-AUZ-26), the verified grant's credential restriction
//!    (SEAM-14 §3.8 binding check 6), the kernel's `S3AuthorityInput::bind`, the evaluator, the kernel's
//!    `accept_decision` (P5-3d-3a);
//! 7. `AuthenticatedNamespaceAuthority::from_s3(input, accepted)` (the kernel feature `capabilities`; the acceptance
//!    must be for the input's principal and namespace), with the principal kind and home SEAM-03 0.32's
//!    `CredentialAnswer` serves (fields 7 and 8, carried from the verified grant). Authentication has already refused
//!    an `Inactive` membership (field 9; SEAM-14 §3.8 check 4, after the signature) and authorization binds the
//!    `PrincipalMirror(p)` pair at exactly the grant's generation (field 10);
//! 8. (pilot goal 1) with an authority, [`relay`] mints the request context, issues the capability for the session's
//!    storage worker and relays the GET, PUT or key DELETE (XO ruling R2: resolved first; an absent key is 204 with no
//!    dispatch) over [`exec`]; with no EXEC client the request is the not-ready 503. A
//!    ListObjectsV2 is never relayed: [`list`] answers it with one C2 `ListObjects` page (XO ruling R1). Nor is a
//!    HeadBucket: authorization already found the bucket (absent: `ERR_CONCEALED_NOT_FOUND`, 404 `NoSuchBucket`), so
//!    an authority answers it 200 with no further call. A ListBuckets names no bucket: [`list_buckets`] answers it
//!    after one namespace `ReadPolicyState`, one C2 `ListBuckets` and `s3:ListBuckets` evaluated per bucket. A
//!    CreateBucket names no existing bucket: [`create_bucket`] decides `s3:CreateBucket` on the namespace target after
//!    the same namespace read, issues a kind 13 `BucketAdmin` token and dispatches the `Bucket` target to storage.
//!
//! No per-connection state outlives its connection and nothing durable is held here (SEAM-07 INV-S3-27).

use core::num::NonZeroU64;
use std::time::Instant;

use nv_stx_cp_021_s3::adapter::Cp021Adapter;
use nv_stx_errors::{
    Deadline, ErrorCode, adm, auz, dep, dm, err, net as net_codes, s3 as s3_codes,
};
use nv_stx_kernel::authority::AuthenticatedNamespaceAuthority;
use nv_stx_locks::time::MonotonicClock;
use nv_stx_metadata::records::policy_state::Versioning;
use nv_stx_s3::adapter::{
    ConnectionContext, ErrorTarget, Framing, S3Error, S3ProtocolAdapter as _, S3Response,
    SuccessOutcome,
};
use nv_stx_s3::op::{S3OperationId, SourceAddr, TransportFacts};
use nv_stx_telemetry::{TraceContext, TraceFlags, TraceScope};
use nv_stx_types::id::RequestId;
use tokio::io::{AsyncBufRead, AsyncWrite};

use crate::meta::{MetaClient, MetaCredentialFetch, MetaHeader};
use crate::signing::LbSigningKeyProvider;

pub(crate) mod authn;
pub(crate) mod authz;
/// S1.23 P11: the product endpoint directory from the signed metadata catalog (the lb's one catalog door).
pub(crate) mod catalog_door;
pub(crate) mod clock;
pub(crate) mod connection;
mod copy;
mod counted;
mod create_bucket;
mod create_principal;
mod delete_objects;
/// WP RDMA R1: the cuObject direct-client GET sink (development-only).
pub(crate) mod direct;
pub(crate) mod endpoint;
pub(crate) mod exec;
mod folder_security;
pub(crate) mod holder_hint;
mod identity_mapping;
mod legal_hold;
/// S3.5 slice 3b-i: the lb half of SEAM-16's LineageGuard (INV-EXT-27).
mod lineage;
mod list;
mod list_buckets;
mod md5x;
/// WP-D3-20 task 1: the lb's producer checkpoints (sealed and inspected, never appended).
pub(crate) mod metering;
mod mpl_list;
mod multipart;
pub(crate) mod put_admit;
mod relay;
pub(crate) mod render;
mod retention;
pub(crate) mod s3_metrics;
pub(crate) mod sig_budget;
pub(crate) mod stage;
mod tag_write;
pub(crate) mod warn_gate;
mod writer_lock;
// q143 PR 3: a PutObject's permit digest under its bucket's "requires whole SHA-256" setting
mod whole_sha;

#[cfg(test)]
pub(crate) mod double;
// the front end's tests run on the bed's session fixtures and endpoint directory; the product start's are in
// `session/product_tests.rs`
#[cfg(feature = "bed-file-identity")]
#[cfg(test)]
mod tests;

#[cfg(feature = "bed-file-identity")]
pub(crate) use clock::BedClock;
#[cfg(any(not(feature = "bed-file-identity"), test))]
pub(crate) use clock::SyncedClock;
pub(crate) use clock::{BoottimeClock, HeadClock};
pub(crate) use endpoint::EndpointDirectory;
pub(crate) use md5x::configure_workers as configure_md5_workers;

/// The operations this slice takes past the op gate (plan D3). `tests.rs`
/// `the_op_gate_serves_exactly_what_cp021_normalizes` holds this list to its oracle: for each of the 14 operations
/// CP-021's `parse_head` classifies, a signed request is authenticated and normalized, and an operation is here iff
/// `normalize` answers it (every other one is `S3_OPERATION_UNSUPPORTED`, SEAM-07 §3.9.1). Operations outside that
/// subset are refused 501 by `parse_head` and never reach this gate.
/// ListObjectsV2 is served too (XO ruling R1): its oracle is CP-021's `list_v2_args`, since `normalize` keeps object
/// operations only and LIST never reaches the relay. HeadBucket likewise (warp's `BucketExists`): its oracle is
/// CP-021's `head_bucket_args`. ListBuckets is served too (bucket ops PR2a): its oracle is CP-021's
/// `list_buckets_args`, and it is answered by C2 `ListBuckets`, never relayed. CreateBucket likewise (bucket ops PR2b):
/// its oracle is CP-021's `create_bucket_args`, and it is dispatched as a `Bucket` target, never as a normalized
/// operation. DeleteBucket likewise (bucket ops PR2c): its oracle is CP-021's `delete_bucket_args`. GetBucketLocation
/// (mc and the SDKs call it before a listing) is answered like HeadBucket, with HeadBucket's checks as its oracle.
/// DeleteObjects likewise (XO task, 6 November 2026): its oracle is CP-021's `delete_objects_args`, and each of its
/// keys is relayed as the key DELETE CP-021's `delete::normalize_entry` makes of it.
/// The four pilot multipart steps are served too (row L): `normalize` answers them (a malformed `uploadId` is
/// `NoSuchUpload`, never 501), and the relay hands them to `multipart`.
/// The two pilot multipart listings are served like LIST: their oracles are CP-021's `mpl_list::uploads_args` and
/// `parts_args`, and `mpl_list` answers them with one C2 page each, never relayed.
/// CopyObject likewise (S1.13, same namespace): its oracle is CP-021's `copy_object_args`, and it is relayed as a GET of
/// the source and a PUT of the destination (`copy`), never normalized as one operation.
/// The three bucket-policy operations are served too (WP-D0-17 PR-2): their oracles are CP-021's
/// `put_bucket_policy_args` and `bucket_policy_args`; GetBucketPolicy is answered from the decision's read, the two
/// writes are dispatched as `Bucket` targets, and a namespace with no authorization provider answers them 501.
/// CreateTenantPrincipal likewise (S1.14 task 3, pilot): its oracle is CP-021's `create_principal_args`, and it is
/// dispatched as a `Principal` target, the namespace owner's alone.
/// ListObjectVersions likewise (WP-D3-02 task 7): its oracle is CP-021's `versions_args`, and it is answered over the
/// C2 `ListObjects` head scan (`list`), never relayed.
/// GetObjectTagging likewise (S4.6, pilot): its oracle is CP-021's `get_object_tagging_args`, and it is answered from the
/// resolved current version like a HEAD (`relay::tagging`), never relayed; its tag set is empty, as no version stores tags.
/// GetBucketVersioning likewise (WP-D3-02): HeadBucket's checks and authorization (`s3:GetBucketVersioning`), then
/// answered from the bucket record's versioning state in the same read (S4.6 slice 2).
/// PutBucketVersioning likewise (S4.6 slice 1): its oracles are CP-021's `put_bucket_versioning_args` and
/// `parse_versioning`, authorized as `s3:PutBucketVersioning` on the bucket target, and dispatched as a `Bucket` target
/// whose node version-lifecycle provider decides. Storage's `default` and `generic` builds install the reference
/// provider (15 November 2026), so a bucket can be versioned; GetBucketVersioning and the listings read the bucket
/// record's real state (below, and `list`), never an assumed Unversioned.
/// UploadPartCopy likewise (S4.6, pilot): its oracle is CP-021's `upload_part_copy_args`, and it is relayed as a GET of
/// the source's range and an UploadPart of the bytes (`copy::part_copy`), never normalized as one operation.
/// ListObjects v1 likewise (WP-D3-02): its oracle is CP-021's `list_v1_args`, and it is answered over the same head scan
/// as ListObjectVersions (`list_versions`), never relayed.
/// PutObjectTagging and DeleteObjectTagging likewise (S4.6 tagging slice 2): their oracles are CP-021's
/// `put_object_tagging_args` and `delete_object_tagging_args`; the current version is resolved, then the write is
/// dispatched as a `Metadata` target under a kind 14 `ObjectMetadata` token (`tag_write`), never normalized.
/// CreateDestinationGrant and RevokeDestinationGrant likewise (WP-D2-05 task 2 PR-2, pilot): their oracles are CP-021's
/// `create_destination_grant_args` and `revoke_destination_grant_args`, authorized on the bucket target for its owner
/// alone, and dispatched as `Bucket` targets whose storage mints a create's grant ID.
/// The five writer-lock operations likewise (S4.6 writer locks; reconcile and break since slice 3): their oracle is
/// CP-021's `writer_lock_args`; each is dispatched as a `WriterLock` target under a kind 15 `WriterLock` token
/// (`writer_lock`), never normalized.
/// PutObjectLegalHold and GetObjectLegalHold likewise (S4.6 Object Lock slice 1): their oracles are CP-021's
/// `put_object_legal_hold_args` and `get_object_legal_hold_args`; the named or current version is resolved, then one
/// `Metadata` dispatch (`legal_hold`), never normalized.
/// PutObjectRetention and GetObjectRetention likewise (S4.6 Object Lock slice 2): CP-021's `put_object_retention_args`
/// and `get_object_retention_args`, then one `Metadata` dispatch (`retention`).
/// GetBucketLimits and PutBucketLimits likewise (SEAM-21 slice 1, pilot): their oracles are CP-021's
/// `get_bucket_limits_args` and `put_bucket_limits_args` (a PUT names exactly one `If-Match`), authorized on the bucket
/// target for its owner alone, and dispatched as `Bucket` targets: storage renders the view, or checks the change
/// against its dimension registry and commits it. The production registry enforces no dimension, so every PUT is
/// storage's 501 `ADM_DIMENSION_UNSUPPORTED` (SEAM-21 INV-ADM-17) until a later slice enforces one.
/// The four identity-mapping operations likewise (S4.7, XO ruling (d)): their oracle is CP-021's
/// `identity::identity_mapping_args`; each is authorized on the namespace target for its owner alone and dispatched as an
/// `IdentityMapping` target (`identity_mapping`), never normalized.
/// The three folder-security operations likewise (S4.7, WP-D3-07): their oracle is CP-021's
/// `folder::folder_security_args`; each is authorized on the namespace target for its owner alone and dispatched as a
/// `FolderSecurity` target (`folder_security`), never normalized; a PUT's descriptor is read after the decision and
/// parsed by SEAM-14's codec before anything is minted.
/// PutObjectLockConfiguration and GetObjectLockConfiguration likewise (S4.6 Object Lock slice 2): their oracles are
/// CP-021's `put_object_lock_configuration_args` with `parse_object_lock_configuration`, and `bucket_policy_args`;
/// both are authorized on the bucket target for its owner and dispatched as `Bucket` targets, storage's provider
/// deciding and reading the bucket record's field 64 (the lb only relays; it never reads it).
pub(crate) const SERVED: [S3OperationId; 52] = [
    S3OperationId::GetObject,
    S3OperationId::HeadObject,
    S3OperationId::GetObjectTagging,
    S3OperationId::PutObjectTagging,
    S3OperationId::DeleteObjectTagging,
    S3OperationId::PutObject,
    S3OperationId::DeleteObject,
    S3OperationId::ListObjectsV2,
    S3OperationId::ListObjects,
    S3OperationId::HeadBucket,
    S3OperationId::GetBucketLocation,
    S3OperationId::GetBucketVersioning,
    S3OperationId::PutBucketVersioning,
    S3OperationId::ListBuckets,
    S3OperationId::CreateBucket,
    S3OperationId::DeleteBucket,
    S3OperationId::DeleteObjects,
    S3OperationId::CreateMultipartUpload,
    S3OperationId::UploadPart,
    S3OperationId::CompleteMultipartUpload,
    S3OperationId::AbortMultipartUpload,
    S3OperationId::ListMultipartUploads,
    S3OperationId::ListParts,
    S3OperationId::CopyObject,
    S3OperationId::UploadPartCopy,
    S3OperationId::PutBucketPolicy,
    S3OperationId::GetBucketPolicy,
    S3OperationId::DeleteBucketPolicy,
    S3OperationId::CreateTenantPrincipal,
    S3OperationId::ListObjectVersions,
    S3OperationId::CreateDestinationGrant,
    S3OperationId::RevokeDestinationGrant,
    S3OperationId::WriterLockAcquire,
    S3OperationId::WriterLockHeartbeat,
    S3OperationId::WriterLockRelease,
    S3OperationId::PutObjectLegalHold,
    S3OperationId::GetObjectLegalHold,
    S3OperationId::WriterLockReconcile,
    S3OperationId::WriterLockBreak,
    S3OperationId::PutObjectRetention,
    S3OperationId::GetObjectRetention,
    S3OperationId::GetBucketLimits,
    S3OperationId::PutBucketLimits,
    S3OperationId::PutIdentityMapping,
    S3OperationId::GetIdentityMapping,
    S3OperationId::DeleteIdentityMapping,
    S3OperationId::ListIdentityMappings,
    S3OperationId::PutObjectLockConfiguration,
    S3OperationId::GetObjectLockConfiguration,
    S3OperationId::PutFolderSecurity,
    S3OperationId::GetFolderSecurity,
    S3OperationId::DeleteFolderSecurity,
];

/// The document a bucket with no policy record answers GetBucketPolicy with: CP-019's owner-only document (its
/// `bucket_admin::OWNER_ONLY_POLICY`, which every created bucket gets), never an invented one.
/// An answered request's unread body is read and discarded while bytes keep arriving: at most this long between two
/// reads ...
const UNREAD_BODY_IDLE: core::time::Duration = core::time::Duration::from_millis(200);
/// ... and at most this long in all (the response write's own bound, `serve::gate::Limits::respond`).
const UNREAD_BODY_TOTAL: core::time::Duration = core::time::Duration::from_secs(10);

/// Reads and discards up to `left` body bytes before the answer goes out, within [`UNREAD_BODY_IDLE`] and
/// [`UNREAD_BODY_TOTAL`]; stops at the client's end, an error or either bound (the connection then closes as before).
async fn discard_unread<R: tokio::io::AsyncRead + Unpin>(body: &mut R, mut left: u64) {
    use tokio::io::AsyncReadExt as _;
    if left == 0 {
        return;
    }
    let mut sink = vec![0u8; 64 * 1024];
    let _ = tokio::time::timeout(UNREAD_BODY_TOTAL, async {
        while left > 0 {
            let want = usize::try_from(left).map_or(sink.len(), |l| l.min(sink.len()));
            let into = sink.get_mut(..want).unwrap_or_default();
            let got = tokio::time::timeout(UNREAD_BODY_IDLE, body.read(into)).await;
            let Ok(Ok(n)) = got else { break };
            if n == 0 {
                break;
            }
            left = left.saturating_sub(u64::try_from(n).unwrap_or(u64::MAX));
        }
    })
    .await;
}

const OWNER_ONLY_POLICY: &[u8] = br#"{"version":"nv-stx-bucket-policy/1","statements":[]}"#;

/// The S3 front end, shared by the connections of one `lb.s3` listener.
pub(crate) struct Pipeline<C = BoottimeClock> {
    /// CP-021, in process.
    pub(crate) adapter: Cp021Adapter,
    /// The bed's endpoint view (D5).
    pub(crate) endpoints: EndpointDirectory,
    /// The qualified-time producer (D6); `None`: no producer, every request 503.
    pub(crate) clock: Option<HeadClock>,
    /// The C2 META client on the storage session.
    pub(crate) meta: MetaClient,
    /// GetObject and HeadObject read #2 answers, rechecked by each request's ResolveRead (authz::PolicyCache).
    pub(crate) policy_cache: authz::PolicyCache,
    /// The bucket IDs PutObject's read #1 answered, so a later PutObject reads the policy state once
    /// (authz::BucketHints; never authority).
    pub(crate) bucket_hints: authz::BucketHints,
    /// E4 (a): the storage instance that last held each GET key, on a multi-target pool (`holder_hint`).
    pub(crate) holder_hints: holder_hint::HolderHints,
    /// The grant cache and its fetch front (D4).
    pub(crate) keys: LbSigningKeyProvider<authn::CacheOnly, C>,
    /// SEAM-19 `ConfigGeneration` of every META envelope.
    pub(crate) config_generation: NonZeroU64,
    /// The cluster the lb was admitted to (its SEAM-13 admission signers'): an S3 principal acts under its authority.
    pub(crate) cluster: nv_stx_types::id::ClusterId,
    /// The EXEC clients on the storage sessions (pilot goal 1; D9-4c a pool); `None`: an authorized request is the
    /// not-ready 503.
    pub(crate) exec: Option<exec::ExecPool>,
    /// WP-D0-11 PR-2b: the PUT ingest and GET emit meters, and their spool writer when one is configured.
    pub(crate) stage: stage::LbStage,
    /// WP-D3-20 task 1: the `LbRelay` producer; empty without an installed `ProducerId` (SEAM-25 owner ruling B2), and
    /// then nothing is counted. S4.21 5b-2b: a product build's is filled once storage answers `OwnMeterProducer`
    /// (`metering::own`); nothing waits on it.
    pub(crate) metering: metering::MeterSlot,
    /// S4.22 task 2 slice 1a: the per-namespace S3 request metric (SEAM-18 P3); always on, unlike `metering`.
    pub(crate) s3_metrics: std::sync::Arc<s3_metrics::S3RequestMetrics>,
    /// WP RDMA R1: the direct-client RDMA writer of a cuObject GET (the provider crate's, behind a feature); `None`: a
    /// cuObject header is CP-021's `501 S3_CUOBJECT_NOT_QUALIFIED`, as before.
    pub(crate) direct: Option<std::sync::Arc<dyn nv_stx_transport::cuobject::DirectClientWriter>>,
    /// RDMA R3 (development-only): the provider a cuObject PutObject's body is read through; `None` keeps the 501.
    pub(crate) direct_read:
        Option<std::sync::Arc<dyn nv_stx_transport::cuobject::DirectClientReader>>,
    /// The budget for the WARN lines anyone can raise (SEAM-18; [`warn_gate::PRE_AUTH`] in the service, a test's own
    /// gate in the tests that count lines).
    pub(crate) warns: &'static warn_gate::WarnGate,
    /// S1.16: the per-source signature-failure budget (SEAM-07 §3.3; [`sig_budget::SigFailBudget::s3`] in the service).
    pub(crate) sig_fails: std::sync::Arc<sig_budget::SigFailBudget>,
    /// S2.7 (SEAM-16 OD-EXT-04 (a)): the `put.admit` metadata gate a PutObject passes before its Dispatch, its
    /// `100 Continue` and its first body byte. `None` is the zero-plugin host (no binding can exist, so no hook runs,
    /// INV-EXT-79); a `dev-worker` bed with a `[dev_worker]` table runs the worker supervisor's gate.
    pub(crate) gate: Option<std::sync::Arc<dyn nv_stx_extension_api::dispatch::HookDispatcher>>,
    /// What the tests observe of the decision path without unsealing anything (P5-3d-3a).
    #[cfg(test)]
    pub(crate) probe: Probe,
}

/// The tests' view of the decision path (P5-3d-3a): the accepted guard pairs, read through
/// `AcceptedDecision::guards()`, and how often `from_s3` refused or built an authority (a request context can be minted
/// only from a built authority, so 0 built means `mint_request_context` was never reachable).
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct Probe {
    /// Per accepted decision, its pairs (key, generation), in the set's order.
    pub(crate) accepted: std::sync::Mutex<Vec<Vec<(nv_stx_types::PolicyGuardKey, u64)>>>,
    /// `from_s3` refused `PrincipalFactsMissing`.
    pub(crate) facts_missing: std::sync::atomic::AtomicUsize,
    /// `from_s3` built an authority.
    pub(crate) authorities: std::sync::atomic::AtomicUsize,
    /// DeleteObjects entries in flight now, and the most at once (#1855: a serial handler peaks at 1).
    pub(crate) entries_live: std::sync::atomic::AtomicUsize,
    /// See `entries_live`.
    pub(crate) entries_peak: std::sync::atomic::AtomicUsize,
    /// (S4.6) Per accepted decision, whether it carries an allowed GOVERNANCE bypass (the second decision).
    pub(crate) bypass: std::sync::Mutex<Vec<bool>>,
}

impl<C> core::fmt::Debug for Pipeline<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Pipeline")
            .field("endpoints", &self.endpoints.len())
            .field("clock", &self.clock.is_some())
            .finish_non_exhaustive()
    }
}

/// What the connection knows of itself, per request.
#[derive(Clone)]
pub(crate) struct ConnFacts {
    /// The TLS SNI, lower-cased (never logged: an endpoint alias).
    pub(crate) sni: String,
    /// The TCP peer (audit and budgets only, never authority).
    pub(crate) source: SourceAddr,
    /// Whether the TLS session was resumed.
    pub(crate) resumed: bool,
}

impl core::fmt::Debug for ConnFacts {
    // SEAM-07 INV-S3-39: shapes only; the SNI is an endpoint alias and never reaches diagnostics
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ConnFacts")
            .field("sni_len", &self.sni.len())
            .field("source", &self.source)
            .field("resumed", &self.resumed)
            .finish()
    }
}

/// The stage a request reached, for its log line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    /// No endpoint for the SNI.
    Endpoint,
    /// `parse_head` refused it.
    Parse,
    /// The op gate refused it.
    OpGate,
    /// No qualified time, or the skew precheck.
    Time,
    /// Authentication refused it.
    Authn,
    /// Authorization refused it.
    Authz,
    /// Authorized, and not relayed (no authority yet, or no EXEC client): the not-ready 503.
    Authorized,
    /// The relay to storage refused or failed it.
    Relay,
    /// The C2 `ListObjects` page or `ListBuckets` answer was refused, or CP-021 refused to render it.
    List,
    /// Served: storage committed the PUT or returned the GET's bytes.
    Served,
}

impl Stage {
    /// A stable name.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Stage::Endpoint => "endpoint",
            Stage::Parse => "parse",
            Stage::OpGate => "op_gate",
            Stage::Time => "time",
            Stage::Authn => "authn",
            Stage::Authz => "authz",
            Stage::Authorized => "authorized",
            Stage::Relay => "relay",
            Stage::List => "list",
            Stage::Served => "served",
        }
    }

    /// The request's SigV4 verified before this stage answered it (authorization onwards).
    fn authenticated(self) -> bool {
        matches!(
            self,
            Stage::Authz | Stage::Authorized | Stage::Relay | Stage::List | Stage::Served
        )
    }
}

/// The registered code of an answer; `None` for a success (no `ErrorCode` names one).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AnswerCode(Option<ErrorCode>);

impl AnswerCode {
    /// The error's code; `None` for a success.
    #[cfg(all(test, feature = "bed-file-identity"))]
    pub(crate) fn error(self) -> Option<ErrorCode> {
        self.0
    }

    /// The code's registered name, or `OK` for a success.
    pub(crate) fn name(self) -> Option<&'static str> {
        self.0.map_or(Some("OK"), ErrorCode::name)
    }
}

impl PartialEq<ErrorCode> for AnswerCode {
    fn eq(&self, other: &ErrorCode) -> bool {
        self.0 == Some(*other)
    }
}

impl From<ErrorCode> for AnswerCode {
    fn from(c: ErrorCode) -> Self {
        Self(Some(c))
    }
}

/// One request's answer.
#[derive(Debug)]
pub(crate) struct Answer {
    /// The rendered response.
    pub(crate) response: S3Response,
    /// HEAD: no body.
    pub(crate) head_only: bool,
    /// The connection may read another request after it (plan D2.5).
    pub(crate) keep_alive: bool,
    /// How far the request got.
    pub(crate) stage: Stage,
    /// The registered code of the response (`OK` for a success).
    pub(crate) code: AnswerCode,
    /// The classified operation, once `parse_head` succeeded.
    pub(crate) op: Option<S3OperationId>,
    /// `Some`: the relay already wrote the response to the connection (a streamed GET; `response` is its head, for the
    /// log). `None`: the connection frames and writes `response`.
    pub(crate) streamed: Option<Streamed>,
}

/// A response the relay wrote to the connection itself (a streamed GET, D9-4d).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Streamed {
    /// Head and whole body written and flushed.
    Complete,
    /// The head went out but the body stopped short: the connection is aborted, never reused (the client sees fewer
    /// bytes than `Content-Length`, never a complete response). `client_gone`: the client ended its connection (a client
    /// abort, logged at INFO), not the lb or storage.
    Aborted { client_gone: bool },
}

/// A request's root as its connection minted and decided it: the `RequestId` (the trace ID) and the root's trace flags
/// (SEAM-18 §3.14: decided once, at the root, by `bed_spans::SpanSink::root`, and carried in every envelope).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Root {
    pub(crate) id: RequestId,
    pub(crate) flags: TraceFlags,
}

impl Root {
    /// A root whose trace is neither sampled nor forced.
    #[cfg(all(test, feature = "bed-file-identity"))]
    pub(crate) fn unsampled(id: RequestId) -> Self {
        Self {
            id,
            flags: TraceFlags::default(),
        }
    }
}

/// The `TraceContext` of a request the lb roots: its `RequestId` is the trace ID (SEAM-18 INV-TEL-45), namespace scope,
/// the root's sampling `flags`, and the parent span is the lb's own root span ([`root_span_id`]), so a receiver's span
/// names the lb's span as its parent (SEAM-18 §3.13: `parent_span_id` is the sender's current span).
fn root_trace(request_id: &RequestId, flags: TraceFlags) -> [u8; 32] {
    // SEAM-18 INV-TEL-45: the root trace ID of an external request is its RequestId, minted by the lb
    TraceContext {
        flags,
        scope: TraceScope::Namespace,
        trace_id: *request_id.as_bytes(),
        parent_span_id: root_span_id(request_id),
        sample_rate_ppm: 0,
    }
    .encode()
}

/// R4 (bed_spans): the child class of one policy-state read, by where it was answered from.
fn policy_read_class(cached: bool) -> &'static str {
    if cached {
        "lb.policy.cached"
    } else {
        "lb.policy.fetched"
    }
}

/// The span ID of the lb's root span of a request: the last 8 of its `RequestId`'s 16 CSPRNG bytes (SEAM-02 §3.2), never
/// all zero (W3C: an all-zero span ID is invalid), so the envelope's `parent_span_id` and the lb's own span line name the
/// same span without per-request state.
pub(crate) fn root_span_id(request_id: &RequestId) -> [u8; 8] {
    let mut span = [0u8; 8];
    for (s, b) in span.iter_mut().zip(request_id.as_bytes().iter().skip(8)) {
        *s = *b;
    }
    if span == [0; 8]
        && let Some(last) = span.last_mut()
    {
        *last = 1;
    }
    span
}

impl<C: MonotonicClock> Pipeline<C> {
    /// The answer to one request head. `deadline` is the request's own (from its first byte); the META calls forward
    /// what is left of it. `body` is the connection after the head: a relayed PUT reads its body from it, and a relayed
    /// GET writes its response to it. `last`: the connection ends after this answer whatever it is (its request cap).
    ///
    /// Keep-alive (plan D2.5, SEAM-07 §3.2): the connection serves another request only when the client allows it and
    /// the stream is at the next head, i.e. the body was read to its framed end. A body left unread (a refusal before
    /// it, a failure part way) or chunked closes; a fully read `Content-Length` body keeps the connection.
    pub(crate) async fn answer<R: AsyncBufRead + AsyncWrite + Unpin>(
        &self,
        conn: &ConnFacts,
        head: &[u8],
        root: Root,
        deadline: Deadline,
        last: bool,
        body: &mut R,
    ) -> Answer {
        let started = Instant::now();
        let mut counted = counted::Counted::new(body);
        let mut facts = metering::MeterFacts::default();
        // boxed to keep the request future's size bounded (clippy large_futures)
        let mut answer = Box::pin(self.answer_counted(
            conn,
            head,
            root,
            deadline,
            last,
            &mut counted,
            &mut facts,
        ))
        .await;
        // SEAM-25 INV-BIL-24: the one counting point of an external request, at its terminal response, once per
        // RequestId whatever internal calls answering it took
        // S4.21 5b-2b: no producer yet (a product lb before OwnMeterProducer is answered): not counted, never waited for
        if let Some(m) = self.metering.get() {
            m.count(&facts, answer.op, answer.stage, answer.response.status);
        }
        // S4.22 slice 1a (SEAM-18 §3.11): the same counting point records the request's duration under its verified
        // namespace (none: not recorded); every status counts, unlike billing's rule
        self.s3_metrics.record(
            facts.namespace,
            answer.op,
            s3_metrics::outcome_of(answer.response.status, answer.streamed),
            started.elapsed(),
        );
        // T1-37 r5: 8 of a 64 MiB PUT c32 run's requests ended `transport` at the client with nothing in the lb's log.
        // A body left unread (the client still sending when the lb answers and closes) or a 5xx is logged with how far
        // the body got, so the next run shows which (SEAM-18 fields; never the peer, the SNI or a request byte)
        let unread = counted.expected().is_some_and(|n| counted.consumed() < n);
        let read_before = counted.consumed();
        // ... and every one was "Broken pipe" at the client: the lb answered before the body, closed over the unread
        // bytes (its close drains 256 KiB, `serve::gate::Limits::drain_bytes`) and the kernel reset the client mid-send,
        // so the answer was lost. The rest of a framed body is read and discarded first, while the client keeps sending
        // (SEAM-07 §3.2 "graceful HTTP drain"): the client gets the answer, and a body read to its end keeps the
        // connection (plan D2.5). A client that sends nothing (waiting for a 100 that never came) is waited for at most
        // UNREAD_BODY_IDLE. Only for a request whose SigV4 verified: a refusal before it (an anonymous or unsigned
        // body) keeps the close's own small drain, so an unauthenticated client gets no 10 s bandwidth sink (SEAM-07
        // INV-S3-07, pre-authentication budgets)
        if let Some(n) = counted.expected().filter(|_| answer.stage.authenticated()) {
            discard_unread(&mut counted, n.saturating_sub(read_before)).await;
        }
        answer.keep_alive = answer.keep_alive && counted.complete();
        if unread || answer.response.status >= 500 {
            let emit = || {
                tracing::warn!(
                    listener = crate::serve::LB_S3_NAME,
                    req = %root.id,
                    op = ?answer.op,
                    stage = answer.stage.name(),
                    status = answer.response.status,
                    err.code = answer.code.name(),
                    body_declared = counted.expected(),
                    body_read = read_before,
                    body_drained = counted.consumed().saturating_sub(read_before),
                    keep_alive = answer.keep_alive,
                    "lb.s3 request answered with its body unread or a server error"
                );
            };
            // a refusal before SigV4 verified is anyone's to raise at request rate, so its line is rate-limited
            // with a suppressed count (SEAM-18 log rules, warn_gate); a verified request's is not
            if answer.stage.authenticated() {
                emit();
            } else {
                self.warns.warn(emit);
            }
        }
        answer
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "the request's own inputs plus the facts its count reads"
    )]
    async fn answer_counted<R: AsyncBufRead + AsyncWrite + Unpin>(
        &self,
        conn: &ConnFacts,
        head: &[u8],
        root: Root,
        deadline: Deadline,
        last: bool,
        body: &mut counted::Counted<'_, R>,
        facts: &mut metering::MeterFacts,
    ) -> Answer {
        let Root {
            id: request_id,
            flags: trace_flags,
        } = root;
        let unparsed_head_only = head.starts_with(b"HEAD ");
        let refuse = |code: ErrorCode, target: ErrorTarget, stage: Stage, keep_alive: bool| {
            let response = self
                .adapter
                .render_error(&S3Error::code(code), target, &request_id);
            Answer {
                response,
                head_only: target.head_only,
                keep_alive,
                stage,
                code: code.into(),
                op: target.op,
                streamed: None,
            }
        };
        // 1. The endpoint, from the SNI only
        // SEAM-07 INV-S3-01: the namespace comes only from the binding the SNI selects; Host, path and headers never
        // choose it
        let Some(ep) = self.endpoints.lookup(&conn.sni) else {
            // SEAM-12 INV-NET-25: no alias for the SNI is never a default namespace
            // SEAM-03 OD-MD-29: interim: an SNI the leaf covers but the bed directory lacks is a post-handshake 421
            // (SEAM-07 0.7 §3.2 note)
            return refuse(
                net_codes::NET_MISDIRECTED,
                ErrorTarget::unparsed(unparsed_head_only),
                Stage::Endpoint,
                false,
            );
        };
        let ctx = ConnectionContext {
            sni_host: conn.sni.as_bytes(),
            endpoint_alias: ep.alias.as_bytes(),
            endpoint: ep.binding,
            signing_region: &ep.region,
            state: ep.state,
            transport: TransportFacts {
                resumed: conn.resumed,
            },
            source: conn.source,
            request_id,
        };
        // 2. parse_head
        let p = match self.adapter.parse_head(&ctx, head) {
            Ok(p) => p,
            Err(e) => {
                let target = ErrorTarget::unparsed(unparsed_head_only);
                let response = self.adapter.render_error(&e, target, &request_id);
                return Answer {
                    response,
                    head_only: target.head_only,
                    keep_alive: false,
                    stage: Stage::Parse,
                    code: e.error().code().into(),
                    op: None,
                    streamed: None,
                };
            }
        };
        let target = ErrorTarget::for_request(&p);
        // plan D2.5 (SEAM-07 §3.2): keep-alive needs a body whose end the lb knows (none, or `Content-Length`), and
        // `answer` keeps the connection only if exactly that many bytes were read; chunked always closes
        let framed = match p.framing() {
            Framing::None => Some(0),
            Framing::Length(n) => Some(n),
            Framing::Chunked => None,
        };
        if let Some(n) = framed {
            body.expect(n);
        }
        let keep_alive = p.keep_alive() && framed.is_some();
        let fail = |e: S3Error, stage: Stage| {
            let e = with_outage_hint(e, self.storage_outage());
            let mut response = self.adapter.render_error(&e, target, &request_id);
            // S4.6 slice 2 (XO): a GET or HEAD whose key's current version is a delete marker is 404 with
            // `x-amz-delete-marker: true` (relay's `resolve_current` marks that refusal by its origin)
            if e.error().origin() == Some(relay::DELETE_MARKER_ORIGIN) {
                response
                    .headers
                    .push(("x-amz-delete-marker", "true".to_owned()));
            }
            Answer {
                response,
                head_only: target.head_only,
                keep_alive,
                stage,
                code: e.error().code().into(),
                op: Some(p.op()),
                streamed: None,
            }
        };
        // 3. The op gate, before any lookup
        // SEAM-07 INV-S3-22: an operation outside the served set is an explicit 501 before precheck_time, a lookup or
        // verify
        if !SERVED.contains(&p.op()) {
            return fail(
                S3Error::code(s3_codes::S3_OPERATION_UNSUPPORTED),
                Stage::OpGate,
            );
        }
        // Per SEAM-07 §3.13, the ListObjectsV2 query (an over-long token included) is refused before any metadata call
        let list_args = if p.op() == S3OperationId::ListObjectsV2 {
            match nv_stx_cp_021_s3::list::list_v2_args(&p) {
                Ok(a) => Some(a),
                Err(e) => return fail(e, Stage::Parse),
            }
        } else {
            None
        };
        // Per SEAM-07 §3.12 and §3.13, so is the ListObjectVersions query (a malformed version-id-marker included);
        // boxed, so it does not grow every request's future (clippy::large_futures)
        // ListObjects v1's too (WP-D3-02): the same head page, its `marker` held as the key marker
        let versions_args = match p.op() {
            S3OperationId::ListObjectVersions => {
                match nv_stx_cp_021_s3::versions::versions_args(&p) {
                    Ok(a) => Some(Box::new(a)),
                    Err(e) => return fail(e, Stage::Parse),
                }
            }
            S3OperationId::ListObjects => match nv_stx_cp_021_s3::list_v1::list_v1_args(&p) {
                Ok(a) => Some(Box::new(a)),
                Err(e) => return fail(e, Stage::Parse),
            },
            _ => None,
        };
        // Per SEAM-07 §3.15, the multipart listings' queries are refused, like LIST's, before any metadata call
        let mpl_args = match p.op() {
            S3OperationId::ListMultipartUploads => {
                match nv_stx_cp_021_s3::mpl_list::uploads_args(&p) {
                    Ok(a) => Some(mpl_list::Args::Uploads(a)),
                    Err(e) => return fail(e, Stage::Parse),
                }
            }
            S3OperationId::ListParts => match nv_stx_cp_021_s3::mpl_list::parts_args(&p) {
                Ok(a) => Some(mpl_list::Args::Parts(a)),
                Err(e) => return fail(e, Stage::Parse),
            },
            _ => None,
        };
        // SEAM-07 INV-S3-22: a HeadBucket, GetBucketLocation or GetBucketVersioning with a body or a header this version
        // cannot honour is refused, never ignored
        if matches!(
            p.op(),
            S3OperationId::HeadBucket
                | S3OperationId::GetBucketLocation
                | S3OperationId::GetBucketVersioning
        ) && let Err(e) = nv_stx_cp_021_s3::adapter::head_bucket_args(&p)
        {
            return fail(e, Stage::Parse);
        }
        // S4.6: GetObjectTagging's bucket, key, body and refused headers, before any lookup
        if p.op() == S3OperationId::GetObjectTagging
            && let Err(e) = nv_stx_cp_021_s3::adapter::get_object_tagging_args(&p)
        {
            return fail(e, Stage::Parse);
        }
        // S4.6 slice 2: the tag writes' target, refused headers and body (PUT: 1 byte to 8 MiB with at most one
        // digest; DELETE: none), before any lookup
        let tagging_args = match p.op() {
            S3OperationId::PutObjectTagging => {
                nv_stx_cp_021_s3::adapter::put_object_tagging_args(&p).map(|_| ())
            }
            // S4.6 Object Lock slice 1: likewise, and the `versionId` the query names
            S3OperationId::PutObjectLegalHold => {
                nv_stx_cp_021_s3::adapter::put_object_legal_hold_args(&p).map(|_| ())
            }
            S3OperationId::GetObjectLegalHold => {
                nv_stx_cp_021_s3::adapter::get_object_legal_hold_args(&p).map(|_| ())
            }
            // S4.6 Object Lock slice 2: likewise
            S3OperationId::PutObjectRetention => {
                nv_stx_cp_021_s3::adapter::put_object_retention_args(&p).map(|_| ())
            }
            S3OperationId::GetObjectRetention => {
                nv_stx_cp_021_s3::adapter::get_object_retention_args(&p).map(|_| ())
            }
            S3OperationId::DeleteObjectTagging => {
                nv_stx_cp_021_s3::adapter::delete_object_tagging_args(&p)
            }
            _ => Ok(()),
        };
        if let Err(e) = tagging_args {
            return fail(e, Stage::Parse);
        }
        // S4.6 writer locks: target, no body, refused headers, the token rule and a break's headers, before any lookup
        if writer_lock::is_lock_op(p.op())
            && let Err(e) = nv_stx_cp_021_s3::adapter::writer_lock_args(&p)
        {
            return fail(e, Stage::Parse);
        }
        // per SEAM-07 §3.8 row 1, ListBuckets has no bucket, no body and no refused header, checked before any lookup
        if p.op() == S3OperationId::ListBuckets
            && let Err(e) = nv_stx_cp_021_s3::bucket::list_buckets_args(&p)
        {
            return fail(e, Stage::Parse);
        }
        // S1.14 task 3: CreateTenantPrincipal has ListBuckets' head (the service path, no body, no refused header)
        if p.op() == S3OperationId::CreateTenantPrincipal
            && let Err(e) = nv_stx_cp_021_s3::bucket::create_principal_args(&p)
        {
            return fail(e, Stage::Parse);
        }
        // S4.7: an identity-mapping operation has CreateTenantPrincipal's head and its arguments (the subject, the SID,
        // the page), each malformed one 400 before any lookup
        let identity_args = if identity_mapping::is_identity_op(p.op()) {
            match nv_stx_cp_021_s3::identity::identity_mapping_args(&p) {
                Ok(a) => Some(a),
                Err(e) => return fail(e, Stage::Parse),
            }
        } else {
            None
        };
        // S4.7 (WP-D3-07): a folder-security operation's bucket name, exact prefix and (a put's) body head, each
        // malformed one 400 before any lookup (a declared length past 60 KiB is AUZ_DESCRIPTOR_UNSUPPORTED)
        let folder_args = if folder_security::is_folder_op(p.op()) {
            match nv_stx_cp_021_s3::folder::folder_security_args(&p) {
                Ok(a) => Some(a),
                Err(e) => return fail(e, Stage::Parse),
            }
        } else {
            None
        };
        // per SEAM-07 §3.8 row 3, DeleteBucket has a valid name, no body and no refused header, before any lookup
        if p.op() == S3OperationId::DeleteBucket
            && let Err(e) = nv_stx_cp_021_s3::bucket::delete_bucket_args(&p)
        {
            return fail(e, Stage::Parse);
        }
        // WP-D2-05 task 2 PR-2: a destination-grant write has DeleteBucket's head and its one argument (the release
        // digest, the grant's text), each malformed one 400 before any lookup
        let grant_write = match p.op() {
            S3OperationId::CreateDestinationGrant => {
                match nv_stx_cp_021_s3::bucket::create_destination_grant_args(&p) {
                    Ok(digest) => Some(create_bucket::BucketWrite::CreateGrant(digest)),
                    Err(e) => return fail(e, Stage::Parse),
                }
            }
            S3OperationId::RevokeDestinationGrant => {
                match nv_stx_cp_021_s3::bucket::revoke_destination_grant_args(&p) {
                    Ok(grant) => Some(create_bucket::BucketWrite::RevokeGrant(grant)),
                    Err(e) => return fail(e, Stage::Parse),
                }
            }
            // Slice 1 of SEAM-21: GetBucketLimits has DeleteBucket's head; PutBucketLimits a bounded body and exactly one
            // `If-Match` naming a limits ETag (none: 403 precondition required; two or another form: 412), each before
            // any lookup. A PUT's change is read after the decision (`limits_body`)
            S3OperationId::GetBucketLimits => {
                match nv_stx_cp_021_s3::bucket::get_bucket_limits_args(&p) {
                    Ok(()) => Some(create_bucket::BucketWrite::GetLimits),
                    Err(e) => return fail(e, Stage::Parse),
                }
            }
            S3OperationId::PutBucketLimits => {
                if let Err(e) = nv_stx_cp_021_s3::bucket::put_bucket_limits_args(&p) {
                    return fail(e, Stage::Parse);
                }
                None
            }
            _ => None,
        };
        // WP-D0-17 PR-2: a policy operation's name, refused headers and body (PUT: 1..=20 KiB; GET, DELETE: none),
        // before any lookup
        let policy_args = match p.op() {
            S3OperationId::PutBucketPolicy => {
                nv_stx_cp_021_s3::bucket::put_bucket_policy_args(&p).map(|_| ())
            }
            // S4.6 slice 1: PutBucketVersioning's name, refused headers (x-amz-mfa) and body (1..=1 KiB)
            S3OperationId::PutBucketVersioning => {
                nv_stx_cp_021_s3::bucket::put_bucket_versioning_args(&p).map(|_| ())
            }
            S3OperationId::GetBucketPolicy | S3OperationId::DeleteBucketPolicy => {
                nv_stx_cp_021_s3::bucket::bucket_policy_args(&p)
            }
            // S4.6 Object Lock slice 2: PutObjectLockConfiguration's name, refused headers (the lock token, MFA) and
            // body (1..=1 KiB); GetObjectLockConfiguration's are GetBucketPolicy's (a name, no body, no refused header)
            S3OperationId::PutObjectLockConfiguration => {
                nv_stx_cp_021_s3::bucket::put_object_lock_configuration_args(&p).map(|_| ())
            }
            S3OperationId::GetObjectLockConfiguration => {
                nv_stx_cp_021_s3::bucket::bucket_policy_args(&p)
            }
            _ => Ok(()),
        };
        if let Err(e) = policy_args {
            return fail(e, Stage::Parse);
        }
        // per SEAM-07 §3.8 row 2, CreateBucket's name, refused headers, Object Lock and body bound, before any lookup
        if p.op() == S3OperationId::CreateBucket
            && let Err(e) = nv_stx_cp_021_s3::bucket::create_bucket_args(&p)
        {
            return fail(e, Stage::Parse);
        }
        // per SEAM-07 §3.14, DeleteObjects' body framing, bound and required digest, before any lookup
        let delete_args = if p.op() == S3OperationId::DeleteObjects {
            match nv_stx_cp_021_s3::delete::delete_objects_args(&p) {
                Ok(a) => Some(a),
                Err(e) => return fail(e, Stage::Parse),
            }
        } else {
            None
        };
        // Per SEAM-07 §3.16, CopyObject's source form, refused headers and body, before any lookup
        let copy_source = if p.op() == S3OperationId::CopyObject {
            match nv_stx_cp_021_s3::adapter::copy_object_args(&p) {
                Ok(s) => Some(s),
                Err(e) => return fail(e, Stage::Parse),
            }
        } else {
            None
        };
        // S4.6: UploadPartCopy's part, source form, range form and refused headers, before any lookup
        let part_copy = if p.op() == S3OperationId::UploadPartCopy {
            match nv_stx_cp_021_s3::adapter::upload_part_copy_args(&p) {
                // boxed: it is held across every await of the request future, which clippy bounds
                Ok(pc) => Some(Box::new(pc)),
                Err(e) => return fail(e, Stage::Parse),
            }
        } else {
            None
        };
        // 4. Qualified time
        // SEAM-06 OD-LK-25: the bed producer (dev trust domain, bed-file-identity) or the product's synced kernel clock;
        // none, or no synchronised time: 503, never the system clock as a fallback
        let Some(now) = self.clock.as_ref().and_then(HeadClock::now) else {
            return fail(S3Error::code(auz::AUZ_TIME_UNTRUSTED), Stage::Time);
        };
        if let Err(e) = self.adapter.precheck_time(&p, &now) {
            return fail(e, Stage::Time);
        }
        // 5. Authentication
        // SEAM-07 INV-S3-07: (§3.3 "Signature failures per source") a source in its penalty is refused before any
        // credential lookup or SigV4 work, as 503 SlowDown (ADM_PREAUTH_BUDGET), never 403
        let source = sig_budget::source_key(&conn.source);
        if let Some(left_ms) = self.sig_fails.penalty_left(source, self.sig_fails.now_ms()) {
            let e = NvStxError::builder(adm::ADM_PREAUTH_BUDGET)
                .retry_after(left_ms)
                .build();
            return fail(S3Error::new(e), Stage::Authn);
        }
        let header = MetaHeader {
            request_id,
            // SEAM-08 INV-RPC-01: the envelope scope is the SNI binding's, never the Host label's
            scope: ep.scope.clone(),
            deadline,
            trace: root_trace(&request_id, trace_flags),
            config_generation: self.config_generation,
        };
        let fetch = MetaCredentialFetch {
            client: &self.meta,
            header: &header,
        };
        let budget = deadline.remaining(Instant::now()).unwrap_or_default();
        let timer = crate::spans::Timer::start();
        let authenticated =
            authn::authenticate(&self.adapter, &self.keys, &fetch, &p, &ctx, &now, budget).await;
        timer.end("lb.authn", authenticated.is_ok());
        let verified = match authenticated {
            Ok(v) => v,
            Err(e) => {
                // only a failed signature or an unknown/revoked key counts, never a transient refusal (INV-S3-09)
                if sig_budget::counts(e.error().code()) {
                    self.sig_fails.failed(source, self.sig_fails.now_ms());
                }
                return fail(e, Stage::Authn);
            }
        };
        let ev = &verified.evidence;
        // SEAM-25 INV-BIL-24: (section 3.7) the count's namespace and actor are the verified request's, never a new lookup
        facts.namespace = Some(ev.namespace);
        facts.principal = Some(ev.principal);
        // 6. Authorization
        // 6d. DeleteObjects: the body, then one decision and one key DELETE per key (the first decision gates the
        // request)
        if let Some(args) = delete_args.as_ref() {
            let b = delete_objects::Batch {
                p: &p,
                ev,
                endpoint: &ep.binding,
                grant: verified.grant,
                restriction: verified.restriction.as_ref(),
                header: &header,
                args,
                // (S4.7 folder ACL slice A) a pre-epoch bound (never on a qualified clock) is 0, so no mapping is ever
                // valid at it
                lower_ms: u64::try_from(now.lower().as_millis()).unwrap_or(0),
                upper_ms: u64::try_from(now.upper().as_millis()).unwrap_or(0),
            };
            // boxed: with the bed features this future measured 16,400 bytes once LbReadPlan gained field 17 (S3.5
            // slice 3a), over clippy::large_futures' 16 KiB
            return match Box::pin(self.delete_objects(b, body)).await {
                Ok(response) => Answer {
                    response,
                    head_only: target.head_only,
                    keep_alive,
                    stage: Stage::Served,
                    code: AnswerCode(None),
                    op: Some(p.op()),
                    streamed: None,
                },
                Err((e, stage)) => fail(e, stage),
            };
        }
        // 6a. ListBuckets: a namespace read naming no bucket, one C2 list and a per-bucket evaluation; never relayed.
        // CreateBucket: the same namespace read, then the namespace-target decision and one `Bucket` dispatch
        if matches!(
            p.op(),
            S3OperationId::ListBuckets
                | S3OperationId::CreateBucket
                | S3OperationId::CreateTenantPrincipal
                | S3OperationId::PutIdentityMapping
                | S3OperationId::GetIdentityMapping
                | S3OperationId::DeleteIdentityMapping
                | S3OperationId::ListIdentityMappings
                | S3OperationId::PutFolderSecurity
                | S3OperationId::GetFolderSecurity
                | S3OperationId::DeleteFolderSecurity
        ) {
            let parts = authz::DecideParts {
                endpoint: &ep.binding,
                cluster: self.cluster,
                op: p.op(),
                key: None,
                evidence: ev,
                grant: verified.grant,
                restriction: verified.restriction.as_ref(),
                version_selected: false,
                bypass_requested: false,
                windows: None,
            };
            let decided = match authz::read_namespace_policy_state(&self.meta, &header, ev).await {
                Ok(answer) => authz::decide_namespace(&parts, &answer),
                Err(code) => Err(code),
            };
            let decided = match decided {
                Ok(d) => d,
                Err(code) => return fail(S3Error::code(code), Stage::Authz),
            };
            if let Some(args) = folder_args.as_ref() {
                // interim: owner; namespace.security-admin replaces it when namespace role bindings land
                // (decided and accepted before the body is read or anything is dispatched, so a refusal mints, reads
                // and writes nothing)
                let accepted = match decided.accept_folder_security(p.op()) {
                    Ok(a) => a,
                    Err(code) => return fail(S3Error::code(code), Stage::Authz),
                };
                let Some(pool) = self.exec.as_ref() else {
                    // SEAM-07 INV-S3-22: no EXEC client is the explicit not-ready 503, never a fake success
                    return fail(S3Error::code(dep::DEP_NOT_READY), Stage::Authorized);
                };
                // SEAM-07 INV-S3-02: (§3.9 "Body") a put's grant is fetched again after the decision for the body
                // validator, never the grant cache's synchronous path
                let body_key = if relay::takes_body(p.op()) {
                    let timer = crate::spans::Timer::start();
                    let grant = authn::body_grant(&self.keys, &fetch, &p, &ctx, &now).await;
                    timer.end("lb.body_grant", grant.is_ok());
                    match grant {
                        Ok(k) => Some(k),
                        Err(e) => return fail(e, Stage::Relay),
                    }
                } else {
                    None
                };
                let exec = pool.pick();
                let c = folder_security::FolderSecurity {
                    p: &p,
                    ev,
                    args,
                    decided: &decided,
                    accepted: &accepted,
                    header: &header,
                    key: body_key
                        .as_ref()
                        .map(|k| k as &dyn nv_stx_s3::sigv4::SigningKeyProvider),
                };
                return match Box::pin(self.folder_security(&exec, c, body)).await {
                    Ok(response) => Answer {
                        response,
                        head_only: target.head_only,
                        keep_alive,
                        stage: Stage::Served,
                        code: AnswerCode(None),
                        op: Some(p.op()),
                        streamed: None,
                    },
                    Err(e) => fail(e, Stage::Relay),
                };
            }
            if let Some(args) = identity_args.as_ref() {
                // interim: owner; namespace.security-admin replaces it when namespace role bindings land
                // (decided and accepted before any dispatch, so a refusal mints, reads and writes nothing)
                let accepted = match decided.accept_identity_mapping(p.op()) {
                    Ok(a) => a,
                    Err(code) => return fail(S3Error::code(code), Stage::Authz),
                };
                let Some(pool) = self.exec.as_ref() else {
                    // SEAM-07 INV-S3-22: no EXEC client is the explicit not-ready 503, never a fake success
                    return fail(S3Error::code(dep::DEP_NOT_READY), Stage::Authorized);
                };
                let exec = pool.pick();
                let c = identity_mapping::IdentityMapping {
                    p: &p,
                    ev,
                    args,
                    decided: &decided,
                    accepted: &accepted,
                    header: &header,
                };
                return match self.identity_mapping(&exec, c).await {
                    Ok(response) => Answer {
                        response,
                        head_only: target.head_only,
                        keep_alive,
                        stage: Stage::Served,
                        code: AnswerCode(None),
                        op: Some(p.op()),
                        streamed: None,
                    },
                    Err(e) => fail(e, Stage::Relay),
                };
            }
            if p.op() == S3OperationId::CreateTenantPrincipal {
                // SEAM-14 OD-AUZ-30: only the namespace owner may create a principal, decided and accepted before any
                // dispatch, so a refusal mints and writes nothing
                let accepted = match decided.accept_create_principal() {
                    Ok(a) => a,
                    Err(code) => return fail(S3Error::code(code), Stage::Authz),
                };
                let Some(pool) = self.exec.as_ref() else {
                    // SEAM-07 INV-S3-22: no EXEC client is the explicit not-ready 503, never a fake success
                    return fail(S3Error::code(dep::DEP_NOT_READY), Stage::Authorized);
                };
                let exec = pool.pick();
                let c = create_principal::CreatePrincipal {
                    p: &p,
                    ev,
                    decided: &decided,
                    accepted: &accepted,
                    header: &header,
                };
                return match self.create_principal(&exec, c).await {
                    Ok(response) => Answer {
                        response,
                        head_only: target.head_only,
                        keep_alive,
                        stage: Stage::Served,
                        code: AnswerCode(None),
                        op: Some(p.op()),
                        streamed: None,
                    },
                    Err(e) => fail(e, Stage::Relay),
                };
            }
            if p.op() == S3OperationId::CreateBucket {
                // SEAM-14 OD-AUZ-30: only the namespace owner may create, decided and accepted before any dispatch
                let accepted = match decided.accept_create() {
                    Ok(a) => a,
                    Err(code) => return fail(S3Error::code(code), Stage::Authz),
                };
                let Some(pool) = self.exec.as_ref() else {
                    // SEAM-07 INV-S3-22: no EXEC client is the explicit not-ready 503, never a fake success
                    return fail(S3Error::code(dep::DEP_NOT_READY), Stage::Authorized);
                };
                // D9-4c: one session for the create; its capability is minted under that session's key
                let exec = pool.pick();
                let c = create_bucket::Create {
                    p: &p,
                    ev,
                    decided: &decided,
                    accepted: &accepted,
                    header: &header,
                    region: &ep.region,
                };
                return match self.create_bucket(&exec, c, body).await {
                    Ok(response) => Answer {
                        response,
                        head_only: target.head_only,
                        keep_alive,
                        stage: Stage::Served,
                        code: AnswerCode(None),
                        op: Some(p.op()),
                        streamed: None,
                    },
                    Err(e) => fail(e, Stage::Relay),
                };
            }
            let l = list_buckets::BucketList {
                ev,
                decided: &decided,
                header: &header,
                region: &ep.region,
            };
            return match self.list_buckets(l).await {
                Ok(response) => Answer {
                    response,
                    head_only: target.head_only,
                    keep_alive,
                    stage: Stage::Served,
                    code: AnswerCode(None),
                    op: Some(p.op()),
                    streamed: None,
                },
                Err(e) => fail(e, Stage::List),
            };
        }
        // 6b. CopyObject: two decisions (source read, destination write), then a GET and a PUT of its own
        if let Some(source) = copy_source.as_ref() {
            let c = copy::Copy {
                p: &p,
                endpoint: &ep.binding,
                ev,
                grant: verified.grant,
                restriction: verified.restriction.as_ref(),
                header: &header,
                source,
                now,
            };
            return match self.copy(c).await {
                Ok(response) => Answer {
                    response,
                    head_only: target.head_only,
                    keep_alive,
                    stage: Stage::Served,
                    code: AnswerCode(None),
                    op: Some(p.op()),
                    streamed: None,
                },
                Err((e, stage)) => fail(e, stage),
            };
        }
        // 6b'. UploadPartCopy (S4.6): the same two decisions (source read, the upload's write), then a ranged GET and
        // an UploadPart of its own
        if let Some(pc) = part_copy.as_deref() {
            let c = copy::Copy {
                p: &p,
                endpoint: &ep.binding,
                ev,
                grant: verified.grant,
                restriction: verified.restriction.as_ref(),
                header: &header,
                source: &pc.source,
                now,
            };
            return match self.part_copy(c, pc).await {
                Ok(response) => Answer {
                    response,
                    head_only: target.head_only,
                    keep_alive,
                    stage: Stage::Served,
                    code: AnswerCode(None),
                    op: Some(p.op()),
                    streamed: None,
                },
                Err((e, stage)) => fail(e, stage),
            };
        }
        let Some(bucket) = p.bucket() else {
            tracing::error!("a served object operation without a bucket passed parse_head");
            return fail(
                S3Error::code(nv_stx_errors::err::ERR_INTERNAL),
                Stage::Authz,
            );
        };
        // a bucket operation (LIST, HeadBucket, DeleteBucket) carries no key; an object operation exactly one
        let key = p.key();
        if key.is_some() == authz::bucket_op(p.op()) {
            tracing::error!("a served operation's key does not match its kind after parse_head");
            return fail(
                S3Error::code(nv_stx_errors::err::ERR_INTERNAL),
                Stage::Authz,
            );
        }
        // S4.7 (SEAM-14 §3.10 L3, XO ruling of 13 November 2026): a GetObject or HeadObject sends its key's candidate
        // folder chain on read #2. A key with more than FOLDER_PREFIXES_MAX of them sends none and is refused only if
        // the answered bucket has folders (`authz::windows_layer`), never decided on a truncated chain; in a bucket that
        // never had a folder it is served exactly as before (pilot M1)
        // (S4.7 folder ACL slice A) a DeleteObject, of the current version or a named one, too: DELETE on the object
        // OR FILE_DELETE_CHILD on its parent (SEAM-14 §3.10 L1504 [PROPOSED]); its owner is the version it names, and
        // a current-version DELETE's ResolveRead carries the M1 pin (`Decided::evaluated_selection`)
        // (S4.7 folder ACL slice C) a ListObjects, ListObjectsV2 or ListObjectVersions, by its prefix and delimiter as
        // CP-021 parsed them before any lookup: a delimiter "/" listing of a prefix ending in "/" asks its own container
        // (FILE_LIST_DIRECTORY, SEAM-14 §3.10 L1500 [PROPOSED]); any other is refused in a folder bucket (slice D)
        let list_ask = list_args
            .as_ref()
            .map(|a| (a.prefix.as_slice(), a.delimiter.as_slice()))
            .or_else(|| {
                versions_args
                    .as_deref()
                    .map(|a| (a.prefix.as_slice(), a.delimiter.as_slice()))
            })
            .map(|(prefix, delimiter)| authz::list_ask_of(prefix, delimiter))
            // (S4.7 folder ACL slice C) a ListMultipartUploads takes no delimiter (CP-021 refuses one), so it lists keys
            // across every folder: recursive, refused in a folder bucket until slice D (OD-AUZ-11), as a ListObjects is
            .or_else(|| {
                (p.op() == S3OperationId::ListMultipartUploads).then(|| {
                    (
                        authz::WindowsAccess::List { recursive: true },
                        authz::FolderAsk::default(),
                        false,
                    )
                })
            });
        let windows_access = match p.op() {
            S3OperationId::GetObject | S3OperationId::HeadObject => {
                Some(authz::WindowsAccess::Read)
            }
            S3OperationId::DeleteObject => Some(authz::WindowsAccess::Delete),
            // (S4.7 folder ACL slice B) a PutObject, and a CreateMultipartUpload (advisory: its early refusal; the
            // Complete is decided again, the Create decision never carries): FILE_ADD_FILE on the parent for a new key,
            // FILE_WRITE_DATA on the object for an overwrite (SEAM-14 §3.10 L1501 [PROPOSED]); a PutObject is pinned
            // to the selection its decision was made on (`Decided::evaluated_selection`, PutTarget.expected_head)
            // CompleteMultipartUpload is decided afresh here (never cached, the Create's decision never carries) and
            // pinned as a PutObject is (CompleteTarget.expected_head): it is the step that publishes, UploadPart and
            // UploadPartCopy only stage
            // (S4.7 folder ACL, the SEAM-14 owner's ListParts ruling) a ListParts of a key shows an upload's part sizes,
            // ETags and Initiator: it takes the decision a PutObject of that key gets (whoever may complete the upload
            // may see its parts); it publishes nothing, so its pin is unused. An UploadPart and an AbortMultipartUpload
            // likewise (the same ruling; #2666 review L3): a caller refused the key's write never stages a part into
            // another's upload (a part the owner's Complete would publish) nor aborts it; neither publishes, so neither
            // is pinned (UploadPartCopy's part write: `copy::copy_side`)
            S3OperationId::PutObject
            | S3OperationId::CreateMultipartUpload
            | S3OperationId::CompleteMultipartUpload
            | S3OperationId::ListParts
            | S3OperationId::UploadPart
            | S3OperationId::AbortMultipartUpload => Some(authz::WindowsAccess::Put),
            _ => list_ask.as_ref().map(|(access, _, _)| *access),
        };
        let windows_op = windows_access.is_some();
        // S4.7 task 3 ("owner-at-GET"): beside the chain, the version the GET or HEAD names (CP-021's own parse, the
        // one its normalization makes), whose owner resolves CREATOR OWNER; a versionId it refuses leaves the owner
        // unknown
        let (folder_chain, too_long) = match key {
            // (S4.7 folder ACL slice B) a write names the key's current version, never a versionId
            Some(k) if windows_access == Some(authz::WindowsAccess::Put) => {
                authz::folder_ask_of(k, Ok::<_, core::convert::Infallible>(None))
            }
            Some(k) if windows_op => authz::folder_ask_of(
                k,
                nv_stx_cp_021_s3::adapter::version_selector(p.raw_query())
                    .map(authz::FolderAsk::version_of),
            ),
            // (S4.7 folder ACL slice C) a listing's container ask, sent only to a bucket with folders
            None => list_ask
                .map(|(_, ask, too_long)| (ask, too_long))
                .unwrap_or_default(),
            _ => (authz::FolderAsk::default(), false),
        };
        let parts = authz::DecideParts {
            windows: windows_access.map(|access| authz::WindowsInputs {
                ask: &folder_chain,
                too_long,
                // a pre-epoch bound (never on a qualified clock) is 0, so no mapping is ever valid at it
                lower_ms: u64::try_from(now.lower().as_millis()).unwrap_or(0),
                upper_ms: u64::try_from(now.upper().as_millis()).unwrap_or(0),
                access,
            }),
            endpoint: &ep.binding,
            cluster: self.cluster,
            op: p.op(),
            key,
            evidence: ev,
            grant: verified.grant,
            restriction: verified.restriction.as_ref(),
            // S4.6 slice 3a: the same test the error target uses (`ErrorTarget::for_request`), so a version read is
            // decided, and refused, as one
            version_selected: p.version_selected(),
            // S4.6 Object Lock slice 2 (the SEAM-14 owner's condition 1): the bypass header, read once, by CP-021, and
            // only for a PutObjectRetention or (S4.6, SEAM-06 §3.14.2) a DELETE naming a version; the lb never reads the
            // raw header again
            bypass_requested: (p.op() == S3OperationId::PutObjectRetention
                || (p.op() == S3OperationId::DeleteObject && p.version_selected()))
                && nv_stx_cp_021_s3::retention::bypass_governance(&p),
        };
        // SEAM-14 INV-AUZ-29: a GET or HEAD may be decided from a cached answer, because its ResolveRead rechecks the
        // decision's policy generation and guards in the snapshot it resolves from (authz::PolicyCache)
        let cache = authz::policy_cacheable(p.op()).then_some(&self.policy_cache);
        // D37 item C: a PutObject skips read #1 when the bucket's ID is known; the hint decides nothing
        // (authz::read_policy_state_hinted)
        let hints = (p.op() == S3OperationId::PutObject).then_some(&self.bucket_hints);
        let mut from_cache = false;
        let authz_timer = crate::spans::Timer::start();
        let read = authz::read_policy_state_via(
            cache,
            hints,
            &self.meta,
            &header,
            ev,
            bucket,
            key,
            &folder_chain,
        );
        // R4 (bed_spans): the policy-state read alone, named by where it was answered from (the cache or C2)
        let read_timer = crate::spans::Timer::start();
        let decided = match read.await {
            Ok((answer, cached)) => {
                read_timer.end(policy_read_class(cached), true);
                from_cache = cached;
                authz::decide(&parts, &answer)
            }
            Err(code) => {
                read_timer.end(policy_read_class(false), false);
                Err(code)
            }
        };
        // A refusal decided from a cached answer is never final: the slot is dropped and the request decided once
        // more from a fresh read, which alone may refuse it
        let decided = match (decided, cache) {
            (Err(_), Some(c)) if from_cache => {
                c.forget(&authz::slot_key(ev, bucket));
                from_cache = false;
                let read = authz::read_policy_state_via(
                    cache,
                    None,
                    &self.meta,
                    &header,
                    ev,
                    bucket,
                    key,
                    &folder_chain,
                );
                let read_timer = crate::spans::Timer::start();
                match read.await {
                    Ok((answer, cached)) => {
                        read_timer.end(policy_read_class(cached), true);
                        authz::decide(&parts, &answer)
                    }
                    Err(code) => {
                        read_timer.end(policy_read_class(false), false);
                        Err(code)
                    }
                }
            }
            (d, _) => d,
        };
        // S2.10 c: an allowed decision names the namespace policy generation it was made at
        authz_timer.end_with(
            "lb.authz",
            decided.is_ok(),
            decided.as_ref().ok().map(|d| {
                nv_stx_telemetry::explain::SpanAttr::PolicyGeneration(
                    d.view.policy_generation.get(),
                )
            }),
        );
        let decided = match decided {
            Ok(d) => d,
            Err(code) => return fail(S3Error::code(code), Stage::Authz),
        };
        facts.bucket = Some(decided.bucket.bucket);
        #[cfg(test)]
        self.probe
            .bypass
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(decided.bypass_governance.is_some());
        #[cfg(test)]
        self.probe
            .accepted
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(
                decided
                    .accepted
                    .guards()
                    .pairs()
                    .map(|(k, g)| (k.clone(), g.get()))
                    .collect(),
            );
        // 7. The authority (P5-3d-3a): from the bound input and the kernel's acceptance of the same request's decision
        // (SEAM-14 INV-AUZ-21), with the principal's kind and home from the verified grant (SEAM-03 0.32)
        match AuthenticatedNamespaceAuthority::from_s3(&decided.input, &decided.accepted) {
            Err(refusal) => {
                #[cfg(test)]
                if refusal == nv_stx_kernel::authority::AuthorityRefusal::PrincipalFactsMissing {
                    self.probe
                        .facts_missing
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                let code = authz::authority_code(refusal);
                // SEAM-02 INV-DM-09: no authority, so no request context is minted; authorized, not ready
                let stage = if code == dep::DEP_NOT_READY {
                    Stage::Authorized
                } else {
                    Stage::Authz
                };
                fail(S3Error::code(code), stage)
            }
            Ok(authority) => {
                #[cfg(test)]
                self.probe
                    .authorities
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                // WP-M0-20 4c slice 2b (SEAM-05 INV-IO-09): multipart into an encrypted bucket is not served (its parts
                // are not sealed), so its upload is refused at create, before any storage call, not only at its parts.
                // S4.8 task 3: likewise into a compressed bucket (its parts are not compressed)
                if p.op() == S3OperationId::CreateMultipartUpload
                    && (!matches!(
                        decided.bucket.encryption.mode,
                        nv_stx_types::context::EncryptionSummary::None
                    ) || !matches!(
                        decided.bucket.compression,
                        nv_stx_types::profile::Selection::None
                    ))
                {
                    return fail(S3Error::code(err::ERR_UNSUPPORTED), Stage::Relay);
                }
                // 8a. ListObjectsV2: one C2 page, read-only, no capability (XO ruling R1); never relayed
                if let Some(args) = list_args.as_ref() {
                    let l = list::List {
                        scope: *authority.scope(),
                        bucket_name: bucket,
                        args,
                        ev,
                        decided: &decided,
                        header: &header,
                    };
                    return match self.list(l).await {
                        Ok(response) => Answer {
                            response,
                            head_only: target.head_only,
                            keep_alive,
                            stage: Stage::Served,
                            code: AnswerCode(None),
                            op: Some(p.op()),
                            streamed: None,
                        },
                        Err(e) => fail(e, Stage::List),
                    };
                }
                // 8a''. ListObjectVersions and ListObjects v1: the same head scan, read-only, no capability; never
                // relayed
                if let Some(args) = versions_args.as_deref() {
                    let v = list::Versions {
                        v1: p.op() == S3OperationId::ListObjects,
                        scope: *authority.scope(),
                        bucket_name: bucket,
                        args,
                        ev,
                        decided: &decided,
                        header: &header,
                    };
                    // boxed: its loop would otherwise grow every request's future (clippy::large_futures)
                    return match Box::pin(self.list_versions(v)).await {
                        Ok(response) => Answer {
                            response,
                            head_only: target.head_only,
                            keep_alive,
                            stage: Stage::Served,
                            code: AnswerCode(None),
                            op: Some(p.op()),
                            streamed: None,
                        },
                        Err(e) => fail(e, Stage::List),
                    };
                }
                // 8a'. The pilot multipart listings: one C2 page each, read-only, no capability; never relayed
                if let Some(args) = mpl_args.as_ref() {
                    let m = mpl_list::MplList {
                        scope: *authority.scope(),
                        bucket_name: bucket,
                        key: p.key(),
                        args,
                        ev,
                        decided: &decided,
                        header: &header,
                    };
                    return match self.mpl_list(m).await {
                        Ok(response) => Answer {
                            response,
                            head_only: target.head_only,
                            keep_alive,
                            stage: Stage::Served,
                            code: AnswerCode(None),
                            op: Some(p.op()),
                            streamed: None,
                        },
                        Err(e) => fail(e, Stage::List),
                    };
                }
                // 8b. HeadBucket: authorization found the bucket in this namespace and the caller may list it; no
                // capability and no storage call
                // GetBucketLocation likewise, with the endpoint's region as its LocationConstraint (OD-S3-06 (a))
                let located = match p.op() {
                    S3OperationId::HeadBucket => {
                        Some(SuccessOutcome::HeadBucket { region: &ep.region })
                    }
                    S3OperationId::GetBucketLocation => {
                        Some(SuccessOutcome::GetBucketLocation { region: &ep.region })
                    }
                    // GetBucketVersioning likewise, from the bucket record's state in the same read (S4.6 slice 2,
                    // PolicyStateAnswer field 7 of SEAM-03, which the decoder requires with every answered bucket)
                    S3OperationId::GetBucketVersioning => match decided.bucket_versioning {
                        Some(Versioning::Unversioned) => {
                            Some(SuccessOutcome::GetBucketVersioningUnversioned)
                        }
                        Some(Versioning::Enabled) => {
                            Some(SuccessOutcome::GetBucketVersioningStatus { enabled: true })
                        }
                        Some(Versioning::Suspended) => {
                            Some(SuccessOutcome::GetBucketVersioningStatus { enabled: false })
                        }
                        // never a default state: an answer the decoder should have refused
                        Some(Versioning::Unspecified) | None => {
                            return fail(S3Error::code(err::ERR_INTERNAL), Stage::Authz);
                        }
                    },
                    _ => None,
                };
                if let Some(outcome) = located {
                    let response = self.adapter.render_success(outcome, &request_id);
                    return Answer {
                        response,
                        head_only: target.head_only,
                        keep_alive,
                        stage: Stage::Served,
                        code: AnswerCode(None),
                        op: Some(p.op()),
                        streamed: None,
                    };
                }
                // SEAM-07 INV-S3-02: (§3.9 "Body") the grant of a request with a body (PUT, UploadPart, Complete) is
                // fetched again after the decision for the body validator, on the asynchronous front and pinned, never
                // through the grant cache's synchronous path (a 500 once the entry has aged past 5 s since verify)
                let body_key = if relay::takes_body(p.op()) {
                    let timer = crate::spans::Timer::start();
                    let grant = authn::body_grant(&self.keys, &fetch, &p, &ctx, &now).await;
                    timer.end("lb.body_grant", grant.is_ok());
                    match grant {
                        Ok(k) => Some(k),
                        Err(e) => return fail(e, Stage::Relay),
                    }
                } else {
                    None
                };
                // 8c'. WP-D0-17 PR-2: the bucket-policy operations, after the owner's decision (CP-018 decides them by
                // ownership alone; a namespace with no provider was 501 in authz). GET renders the document the
                // decision read; PUT and DELETE are one unary `Bucket` dispatch each
                if p.op() == S3OperationId::GetBucketPolicy {
                    let document = decided
                        .bucket_policy
                        .clone()
                        .unwrap_or_else(|| OWNER_ONLY_POLICY.to_vec());
                    let response = self
                        .adapter
                        .render_success(SuccessOutcome::GetBucketPolicy { document }, &request_id);
                    return Answer {
                        response,
                        head_only: target.head_only,
                        keep_alive,
                        stage: Stage::Served,
                        code: AnswerCode(None),
                        op: Some(p.op()),
                        streamed: None,
                    };
                }
                if authz::policy_op(p.op())
                    || matches!(
                        p.op(),
                        S3OperationId::PutBucketVersioning
                            | S3OperationId::PutObjectLockConfiguration
                            | S3OperationId::GetObjectLockConfiguration
                    )
                {
                    // the document is read and checked first, so a malformed one is 400 whatever storage's state
                    let write = if p.op() == S3OperationId::GetObjectLockConfiguration {
                        // S4.6 Object Lock slice 2: storage reads the configuration; the lb only relays it
                        create_bucket::BucketWrite::GetLockConfig
                    } else if p.op() == S3OperationId::PutObjectLockConfiguration {
                        let Some(key) = body_key.as_ref() else {
                            tracing::error!(
                                "a PutObjectLockConfiguration reached its body without a re-fetched grant"
                            );
                            return fail(
                                S3Error::code(nv_stx_errors::err::ERR_INTERNAL),
                                Stage::Relay,
                            );
                        };
                        match Box::pin(self.lock_config_body(&p, ev, &header, key, body)).await {
                            Ok(config) => create_bucket::BucketWrite::PutLockConfig(config),
                            Err(e) => return fail(e, Stage::Relay),
                        }
                    } else if p.op() == S3OperationId::PutBucketVersioning {
                        let Some(key) = body_key.as_ref() else {
                            tracing::error!(
                                "a PutBucketVersioning reached its body without a re-fetched grant"
                            );
                            return fail(
                                S3Error::code(nv_stx_errors::err::ERR_INTERNAL),
                                Stage::Relay,
                            );
                        };
                        match Box::pin(self.versioning_body(&p, ev, &header, key, body)).await {
                            Ok(status) => create_bucket::BucketWrite::PutVersioning(status),
                            Err(e) => return fail(e, Stage::Relay),
                        }
                    } else if p.op() == S3OperationId::PutBucketPolicy {
                        let Some(key) = body_key.as_ref() else {
                            tracing::error!(
                                "a PutBucketPolicy reached its body without a re-fetched grant"
                            );
                            return fail(
                                S3Error::code(nv_stx_errors::err::ERR_INTERNAL),
                                Stage::Relay,
                            );
                        };
                        // boxed to keep the request future's size bounded
                        match Box::pin(self.policy_body(&p, ev, &header, key, body)).await {
                            Ok(doc) => create_bucket::BucketWrite::PutPolicy(doc),
                            Err(e) => return fail(e, Stage::Relay),
                        }
                    } else {
                        create_bucket::BucketWrite::DeletePolicy
                    };
                    let Some(pool) = self.exec.as_ref() else {
                        // SEAM-07 INV-S3-22: no EXEC client is the explicit not-ready 503, never a fake success
                        return fail(S3Error::code(dep::DEP_NOT_READY), Stage::Authorized);
                    };
                    let exec = pool.pick();
                    let w = create_bucket::Delete {
                        p: &p,
                        ev,
                        decided: &decided,
                        authority: &authority,
                        header: &header,
                    };
                    return match Box::pin(self.bucket_write(&exec, w, write)).await {
                        Ok(response) => Answer {
                            response,
                            head_only: target.head_only,
                            keep_alive,
                            stage: Stage::Served,
                            code: AnswerCode(None),
                            op: Some(p.op()),
                            streamed: None,
                        },
                        Err(e) => fail(e, Stage::Relay),
                    };
                }
                // Slice 1 of SEAM-21: PutBucketLimits' change is read and parsed after the owner's decision, so a malformed
                // one is 400 whatever storage's registry enforces
                let grant_write = if p.op() == S3OperationId::PutBucketLimits {
                    let Some(key) = body_key.as_ref() else {
                        tracing::error!(
                            "a PutBucketLimits reached its body without a re-fetched grant"
                        );
                        return fail(
                            S3Error::code(nv_stx_errors::err::ERR_INTERNAL),
                            Stage::Relay,
                        );
                    };
                    match Box::pin(self.limits_body(&p, ev, &header, key, body)).await {
                        Ok(write) => Some(write),
                        Err(e) => return fail(e, Stage::Relay),
                    }
                } else {
                    grant_write
                };
                // 8c''. WP-D2-05 task 2 PR-2: a destination-grant write, after the bucket owner's decision; one unary
                // `Bucket` dispatch whose storage mints a create's grant ID, never relayed. SEAM-21 slice 1: the two
                // bucket-limits operations likewise (storage renders the view or commits the change)
                if let Some(write) = grant_write {
                    let Some(pool) = self.exec.as_ref() else {
                        // SEAM-07 INV-S3-22: no EXEC client is the explicit not-ready 503, never a fake success
                        return fail(S3Error::code(dep::DEP_NOT_READY), Stage::Authorized);
                    };
                    let exec = pool.pick();
                    let w = create_bucket::Delete {
                        p: &p,
                        ev,
                        decided: &decided,
                        authority: &authority,
                        header: &header,
                    };
                    return match Box::pin(self.bucket_write(&exec, w, write)).await {
                        Ok(response) => Answer {
                            response,
                            head_only: target.head_only,
                            keep_alive,
                            stage: Stage::Served,
                            code: AnswerCode(None),
                            op: Some(p.op()),
                            streamed: None,
                        },
                        Err(e) => fail(e, Stage::Relay),
                    };
                }
                // 8c. DeleteBucket (bucket ops PR2c): authorization found the bucket and its owner allowed; one unary
                // `Bucket` dispatch, never relayed as an object operation
                if p.op() == S3OperationId::DeleteBucket {
                    let Some(pool) = self.exec.as_ref() else {
                        // SEAM-07 INV-S3-22: no EXEC client is the explicit not-ready 503, never a fake success
                        return fail(S3Error::code(dep::DEP_NOT_READY), Stage::Authorized);
                    };
                    let exec = pool.pick();
                    let del = create_bucket::Delete {
                        p: &p,
                        ev,
                        decided: &decided,
                        authority: &authority,
                        header: &header,
                    };
                    return match self.delete_bucket(&exec, del).await {
                        Ok(response) => Answer {
                            response,
                            head_only: target.head_only,
                            keep_alive,
                            stage: Stage::Served,
                            code: AnswerCode(None),
                            op: Some(p.op()),
                            streamed: None,
                        },
                        Err(e) => fail(e, Stage::Relay),
                    };
                }
                // D37 item C (b) step 2: whether storage refused a PutObject at step 6, before `Accepted`
                let before_accepted = std::sync::atomic::AtomicBool::new(false);
                let key_provider = body_key
                    .as_ref()
                    .map(|k| k as &dyn nv_stx_s3::sigv4::SigningKeyProvider);
                // S3.5 slice 3b-i: the caller a derived version's sources are authorized for (the decision's own facts)
                let caller = lineage::Caller::new(
                    &ep.binding,
                    verified.grant,
                    verified.restriction.as_ref(),
                    &now,
                );
                let r = relay::Relay {
                    p: &p,
                    ev,
                    decided: &decided,
                    authority: &authority,
                    header: &header,
                    key: key_provider,
                    close: !keep_alive || last,
                    before_accepted: Some(&before_accepted),
                    resolved: None,
                    caller: Some(caller),
                };
                // 8b. A HEAD is answered from metadata alone (no EXEC session needed)
                let answered = if p.op() == S3OperationId::HeadObject {
                    self.head(r).await.map(relay::Relayed::Response)
                } else if p.op() == S3OperationId::GetObjectTagging {
                    // S4.6: answered from metadata alone too, never relayed
                    self.tagging(r).await.map(relay::Relayed::Response)
                } else if matches!(
                    p.op(),
                    S3OperationId::PutObjectTagging | S3OperationId::DeleteObjectTagging
                ) {
                    // S4.6 slice 2: resolved, then one unary Metadata dispatch, never relayed
                    let Some(pool) = self.exec.as_ref() else {
                        // SEAM-07 INV-S3-22: no EXEC client is the explicit not-ready 503, never a fake success
                        return fail(S3Error::code(dep::DEP_NOT_READY), Stage::Authorized);
                    };
                    let exec = pool.pick();
                    Box::pin(self.tag_write(&exec, r, body))
                        .await
                        .map(relay::Relayed::Response)
                } else if matches!(
                    p.op(),
                    S3OperationId::PutObjectLegalHold | S3OperationId::GetObjectLegalHold
                ) {
                    // S4.6 Object Lock slice 1: resolved, then one unary Metadata dispatch, never relayed
                    let Some(pool) = self.exec.as_ref() else {
                        // SEAM-07 INV-S3-22: no EXEC client is the explicit not-ready 503, never a fake success
                        return fail(S3Error::code(dep::DEP_NOT_READY), Stage::Authorized);
                    };
                    let exec = pool.pick();
                    Box::pin(self.legal_hold(&exec, r, body))
                        .await
                        .map(relay::Relayed::Response)
                } else if matches!(
                    p.op(),
                    S3OperationId::PutObjectRetention | S3OperationId::GetObjectRetention
                ) {
                    // S4.6 Object Lock slice 2: resolved, then one unary Metadata dispatch, never relayed
                    let Some(pool) = self.exec.as_ref() else {
                        // SEAM-07 INV-S3-22: no EXEC client is the explicit not-ready 503, never a fake success
                        return fail(S3Error::code(dep::DEP_NOT_READY), Stage::Authorized);
                    };
                    let exec = pool.pick();
                    Box::pin(self.retention(&exec, r, body))
                        .await
                        .map(relay::Relayed::Response)
                } else if writer_lock::is_lock_op(p.op()) {
                    // S4.6 writer locks: one unary WriterLock dispatch, never relayed
                    let Some(pool) = self.exec.as_ref() else {
                        // SEAM-07 INV-S3-22: no EXEC client is the explicit not-ready 503, never a fake success
                        return fail(S3Error::code(dep::DEP_NOT_READY), Stage::Authorized);
                    };
                    let exec = pool.pick();
                    Box::pin(self.writer_lock(&exec, r))
                        .await
                        .map(relay::Relayed::Response)
                } else {
                    // 8. The relay (pilot goal 1)
                    if let Err(e) = self.cuobject_precheck(&p) {
                        return fail(e, Stage::Authorized);
                    }
                    let Some(pool) = self.exec.as_ref() else {
                        // SEAM-07 INV-S3-22: no EXEC client is the explicit not-ready 503, never a fake success
                        return fail(S3Error::code(dep::DEP_NOT_READY), Stage::Authorized);
                    };
                    // D9-4c: one session for the whole relay; its capability is minted under that session's key. E4b: on
                    // a multi-target pool, the session of the key's holder
                    self.relay_pooled(pool, r, body).await
                };
                // CT-RPC-40: storage refused a stale generation (a moved topology among them): the pool's locality
                // caches go (SEAM-08 INV-RPC-24)
                if let (Some(pool), Err(e)) = (self.exec.as_ref(), answered.as_ref()) {
                    pool.note_answer(e.error().code());
                }
                // SEAM-14 INV-AUZ-29: a decision made from the cache whose ResolveRead found the policy moved is made
                // once more on a fresh read; the request is refused only if that decision refuses (nothing was written:
                // a relay that wrote a head answers `Streamed`, never `Err`). A PutObject likewise when storage step 6
                // refused it stale before `Accepted` (#1159): no body byte read, no 100 sent; a stale refusal after
                // `Accepted` (the publication re-run) never sets the flag and stays the answer. D36 (#1166 review MED-1):
                // a cached view refused stale at admission (DM_STALE_GENERATION, a moved namespace epoch or profile) is
                // the same case: the decision's view is old, and a fresh decision reads the current one
                let moved = |e: &S3Error| match p.op() {
                    S3OperationId::PutObject => {
                        let c = e.error().code();
                        (c == auz::AUZ_STALE_GENERATION || c == dm::DM_STALE_GENERATION)
                            && before_accepted.load(std::sync::atomic::Ordering::Relaxed)
                    }
                    // S4.6 slice 2: a tag write is never decided from the cache (`authz::policy_cacheable`), so
                    // `from_cache` is false for it and this arm is never reached; storage re-reads its carried guards
                    // before step 6 (`rereads_carried_guards`), so a revocation after the decision refuses it
                    S3OperationId::PutObjectTagging | S3OperationId::DeleteObjectTagging => false,
                    // S4.6 Object Lock slice 1: likewise never decided from the cache
                    S3OperationId::PutObjectLegalHold | S3OperationId::GetObjectLegalHold => false,
                    // S4.6 Object Lock slice 2: likewise
                    S3OperationId::PutObjectRetention | S3OperationId::GetObjectRetention => false,
                    // S4.6 writer locks: likewise never decided from the cache (`authz::policy_cacheable`)
                    S3OperationId::WriterLockAcquire
                    | S3OperationId::WriterLockHeartbeat
                    | S3OperationId::WriterLockRelease
                    | S3OperationId::WriterLockReconcile
                    | S3OperationId::WriterLockBreak => false,
                    // S4.7: a GetObject's ResolveRead answers a moved guard AUZ_POLICY_CHANGED, and storage step 6 the
                    // same move AUZ_STALE_GENERATION (a cached no-folder decision after a bucket's first folder create
                    // bumped NsPolicy and BucketPolicy); either is refused before any byte is relayed (a relay that wrote
                    // a head answers `Streamed`, never `Err`), so it is decided again, on a fresh read
                    S3OperationId::GetObject => {
                        let c = e.error().code();
                        c == auz::AUZ_POLICY_CHANGED
                            || c == auz::AUZ_STALE_GENERATION
                            || c == dm::DM_STALE_GENERATION
                    }
                    _ => e.error().code() == auz::AUZ_POLICY_CHANGED,
                };
                // S4.7 task 3 (the M1 pin): CP-019 found the head moved since this decision resolved CREATOR OWNER on
                // the version it selected (MD_SELECTION_MOVED, nothing served): the policy read, the decision and the
                // pinned ResolveRead run once more (never an unpinned read); a second move is the answer, SlowDown 503
                // by its kind
                let pin_moved = |e: &S3Error| {
                    decided.evaluated_selection.is_some()
                        && e.error().code() == nv_stx_errors::md::MD_SELECTION_MOVED
                };
                // S4.7 folder ACL slice B (nv-stx's SEAM-05 ruling of 16 November 2026): storage's W6 transaction found
                // the head moved off the selection this PutObject's folder decision was made on (IO_SELECTION_MOVED,
                // nothing published). The body is spent, so the PUT is not sent again: the policy read and the decision
                // run once more, fresh, and a refusal there is the answer; otherwise the move is (503 by its kind,
                // never 412), and the client's retry is decided and pinned anew. A CompleteMultipartUpload likewise: its
                // upload stays open (nothing was committed), and the client's retried Complete is decided afresh
                if matches!(
                    p.op(),
                    S3OperationId::PutObject | S3OperationId::CompleteMultipartUpload
                ) && decided.evaluated_selection.is_some()
                    && answered
                        .as_ref()
                        .is_err_and(|e| e.error().code() == nv_stx_errors::io::IO_SELECTION_MOVED)
                {
                    // SEAM-18 INV-TEL-10: the code only, never the key, principal or generation
                    tracing::info!(
                        err.code = nv_stx_errors::io::IO_SELECTION_MOVED.name(),
                        "a pinned PUT found the head moved at publication; decided once more"
                    );
                    let again = Box::pin(self.redecide_decision(&parts, &header, ev, bucket)).await;
                    return match (again, answered) {
                        (Err((e, stage)), _) => fail(e, stage),
                        (Ok(()), Err(e)) => fail(e, Stage::Relay),
                        (Ok(()), Ok(_)) => fail(S3Error::code(err::ERR_INTERNAL), Stage::Relay),
                    };
                }
                let answered = match answered {
                    Err(e) if (from_cache && moved(&e)) || pin_moved(&e) => {
                        if pin_moved(&e) {
                            // SEAM-18 INV-TEL-10: the code only, never the key, principal or generation
                            tracing::info!(
                                err.code = nv_stx_errors::md::MD_SELECTION_MOVED.name(),
                                "a pinned read found the version moved; decided and resolved once more"
                            );
                        }
                        let again = Redecide {
                            parts: &parts,
                            p: &p,
                            ev,
                            header: &header,
                            bucket,
                            close: !keep_alive || last,
                            key: key_provider,
                            caller,
                        };
                        match Box::pin(self.redecide(again, body)).await {
                            Ok(a) => Ok(a),
                            Err((e, stage)) => return fail(e, stage),
                        }
                    }
                    other => other,
                };
                match answered {
                    Ok(relay::Relayed::Response(response)) => Answer {
                        response,
                        head_only: target.head_only,
                        keep_alive,
                        stage: Stage::Served,
                        code: AnswerCode(None),
                        op: Some(p.op()),
                        streamed: None,
                    },
                    Ok(relay::Relayed::Streamed {
                        head,
                        aborted,
                        client_gone,
                    }) => Answer {
                        response: head,
                        head_only: target.head_only,
                        keep_alive: keep_alive && aborted.is_none(),
                        stage: if aborted.is_some() {
                            Stage::Relay
                        } else {
                            Stage::Served
                        },
                        code: AnswerCode(aborted),
                        op: Some(p.op()),
                        streamed: Some(if aborted.is_some() {
                            Streamed::Aborted { client_gone }
                        } else {
                            Streamed::Complete
                        }),
                    },
                    Err(e) => fail(e, Stage::Relay),
                }
            }
        }
    }

    /// (S4.7 folder ACL slice B) The decision of a PutObject made once more after storage refused its pin
    /// (`IO_SELECTION_MOVED`): a fresh read #2 (never the cache), with the same folder prefixes, and the decision on it.
    /// Nothing is relayed (the body is spent). `Ok`: the fresh decision allows (the move stays the answer).
    ///
    /// # Errors
    /// The fresh read's or decision's refusal, at `Stage::Authz`: the request's answer.
    async fn redecide_decision(
        &self,
        parts: &authz::DecideParts<'_>,
        header: &MetaHeader,
        ev: &nv_stx_s3::op::VerifiedRequestEvidence,
        bucket: &[u8],
    ) -> Result<(), (S3Error, Stage)> {
        let authz_fail = |code| (S3Error::code(code), Stage::Authz);
        let folders = parts.windows.map_or(authz::FolderAsk::none(), |w| w.ask);
        let answer = authz::read_policy_state(&self.meta, header, ev, bucket, parts.key, folders)
            .await
            .map_err(authz_fail)?;
        authz::decide(parts, &answer).map_err(authz_fail)?;
        Ok(())
    }

    /// A GetObject or HeadObject decided again after its cached decision's ResolveRead found the policy moved, or a
    /// PutObject after storage step 6 refused its cached decision stale before `Accepted` (SEAM-14 INV-AUZ-29, D37
    /// policy cache): the entry is dropped, read #2 is read afresh and kept, and the decision, the authority and the
    /// relay are made once more (a PUT with its body key; its body is still unread). Any refusal on the way is the
    /// request's answer, at its stage: the redecided relay carries no flag, so a second stale refusal is final.
    async fn redecide<R: AsyncBufRead + AsyncWrite + Unpin>(
        &self,
        a: Redecide<'_, '_>,
        body: &mut R,
    ) -> Result<relay::Relayed, (S3Error, Stage)> {
        let ev = a.ev;
        let authz_fail = |code| (S3Error::code(code), Stage::Authz);
        // never through the cache: this is the fresh read (S4.7: with the same folder prefixes, and the same version,
        // as the decision names)
        let folders = a.parts.windows.map_or(authz::FolderAsk::none(), |w| w.ask);
        let answer =
            authz::read_policy_state(&self.meta, a.header, ev, a.bucket, a.p.key(), folders)
                .await
                .map_err(authz_fail)?;
        let decided = authz::decide(a.parts, &answer).map_err(authz_fail)?;
        let authority = AuthenticatedNamespaceAuthority::from_s3(&decided.input, &decided.accepted)
            .map_err(|refusal| authz_fail(authz::authority_code(refusal)))?;
        if let Some(k) = a.p.key() {
            self.policy_cache.put(
                authz::slot_key(ev, a.bucket),
                k,
                &answer,
                std::time::Instant::now(),
            );
        }
        let r = relay::Relay {
            p: a.p,
            ev,
            decided: &decided,
            authority: &authority,
            header: a.header,
            key: a.key,
            close: a.close,
            before_accepted: None,
            resolved: None,
            caller: Some(a.caller),
        };
        let relayed = if a.p.op() == S3OperationId::HeadObject {
            self.head(r).await.map(relay::Relayed::Response)
        } else {
            self.cuobject_precheck(a.p)
                .map_err(|e| (e, Stage::Authorized))?;
            let Some(pool) = self.exec.as_ref() else {
                return Err((S3Error::code(dep::DEP_NOT_READY), Stage::Authorized));
            };
            self.relay_pooled(pool, r, body).await
        };
        relayed.map_err(|e| (e, Stage::Relay))
    }
}

/// q81 (XO, 9 November 2026): the `Retry-After` an outage 503 carries, in milliseconds. The lb retries a lost storage
/// session at least every 8 s (`SESSION_RETRY_MAX`), so a client is never told to wait past a recovery.
const OUTAGE_RETRY_AFTER_MS: u32 = 1_000;

/// q81: while a storage session is lost and being re-established (`outage`), a refusal that renders as a 503 whose
/// `Retry-After` SEAM-20 §3.20 sends only with a known hint gets the lb's own hint, so a client of the outage reads a
/// clean `ServiceUnavailable` with `Retry-After` (SEAM-07 §3.22). Only an error with no hint, no effect and no reconcile
/// reference is rebuilt, keeping its code and retry class; every other error is unchanged.
fn with_outage_hint(e: S3Error, outage: bool) -> S3Error {
    use nv_stx_errors::map::s3::{RetryAfterRule, S3Resource, to_s3};
    let err = e.error();
    if !outage
        || err.retry_after().is_some()
        || err.effect() != nv_stx_errors::Effect::None
        || err.reconcile().is_some()
    {
        return e;
    }
    let m = to_s3(err, S3Resource::Object);
    if m.http != 503 || m.retry_after != RetryAfterRule::WhenHintKnown {
        return e;
    }
    S3Error::new(
        nv_stx_errors::NvStxError::builder(err.code())
            .retry(err.retry())
            .retry_after(OUTAGE_RETRY_AFTER_MS)
            .build(),
    )
}

impl<C> Pipeline<C> {
    /// q81: whether a storage session is lost and not yet re-established (the lb answers 503 with `Retry-After`).
    fn storage_outage(&self) -> bool {
        self.meta.any_lost() || self.exec.as_ref().is_some_and(|p| p.any_lost())
    }

    /// WP RDMA R1 (development-only; SEAM-07 OD-S3-24/29, XO ruling of 7 November 2026): a GetObject's cuObject token
    /// is admitted only signed and only with a provider, and its descriptor (P-5) must parse, before any dispatch, so
    /// no refused token ever reaches a transfer. Every other operation is unchanged (its own refusals stand).
    /// RDMA R3 (the XO's ruling (a)): a PutObject's likewise, with its signed object length, which must fit the
    /// descriptor's region (`DM_RANGE_INVALID` otherwise), so a forged or oversize region never reaches a read.
    fn cuobject_precheck(&self, p: &nv_stx_s3::adapter::ParsedRequest<'_>) -> Result<(), S3Error> {
        let length = match p.op() {
            S3OperationId::GetObject => {
                nv_stx_cp_021_s3::adapter::cuobject_get_precheck(p, self.direct.is_some())?;
                None
            }
            S3OperationId::PutObject => {
                nv_stx_cp_021_s3::adapter::cuobject_put_precheck(p, self.direct_read.is_some())?
            }
            _ => return Ok(()),
        };
        if let Some(t) = nv_stx_cp_021_s3::adapter::cuobject_token(p) {
            let d = nv_stx_transport::cuobject::Descriptor::parse(t)
                .map_err(|_| S3Error::code(nv_stx_errors::err::ERR_MALFORMED_MESSAGE))?;
            if length.is_some_and(|n| !d.holds(0, n)) {
                return Err(S3Error::code(nv_stx_errors::dm::DM_RANGE_INVALID));
            }
        }
        Ok(())
    }
}

/// What [`Pipeline::redecide`] needs of the request it decides again.
struct Redecide<'r, 'p> {
    parts: &'r authz::DecideParts<'r>,
    p: &'r nv_stx_s3::adapter::ParsedRequest<'p>,
    ev: &'r nv_stx_s3::op::VerifiedRequestEvidence,
    header: &'r MetaHeader,
    bucket: &'r [u8],
    close: bool,
    /// A PutObject's body key (the grant pinned to the request), `None` for a GetObject or HeadObject.
    key: Option<&'r dyn nv_stx_s3::sigv4::SigningKeyProvider>,
    /// (S3.5 slice 3b-i) The request's caller, for a derived version's sources ([`relay::Relay::caller`]).
    caller: lineage::Caller<'r>,
}
