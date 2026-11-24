//! CreateBucket and DeleteBucket metadata (SEAM-03 0.32 §3.6.1; bucket ops PR2b): the two `BucketAdmin`
//! transactions, each one guarded transaction committed with a publication marker that carries the caller's
//! storage-minted `CommitId` (the reconcile identity of SEAM-20 INV-ERR-13, as object-io's DELETE does).
//!
//! - [`create_bucket`] writes BucketNameCatalog `0x02`, BucketRecord `0x03` (`Active`, generation 1), the bucket's `S`
//!   PolicyStripes `0x05` and its owner-only PolicyDocument `0x06`, each insert-if-absent, the same record set the bed
//!   seed writes (one shared builder, [`new_bucket_records`]), and (S4.10a) its BucketEncryptionProfile `0xC1`, which
//!   the bed seed does not write ([`encryption_profile_record`]). The name entry is read for update, so of two concurrent
//!   creates of one name exactly one commits and the other conflicts (`MD_CONFLICT`) or, once the first has committed,
//!   sees the name taken. A taken name is `MD_BUCKET_OWNED` when the existing bucket's owner is the caller and
//!   `MD_BUCKET_EXISTS` otherwise. Names are unique per namespace (SEAM-02 INV-DM-04): the same name in another
//!   namespace is another key and never collides. The owner is the scope's principal (the creator becomes the owner,
//!   ADMIN §4 L146). The encryption profile is the explicit `none` with the caller's IDs, the namespace-default
//!   stand-in of SEAM-07 OD-S3-28 (a), as the bed source's `default_bucket_profile` holds it.
//! - [`delete_bucket`] reads the bucket's `0x03` for update in the scope's namespace. A missing record or one that is
//!   not `Active` is `ERR_CONCEALED_NOT_FOUND`: keys derive from the scope, so another namespace's bucket of the same
//!   ID is simply absent (the tenancy property). Then a bounded emptiness probe ([`bucket_has_content`]) over the
//!   bucket's MultipartUpload `0x30` range (any row blocks) and ObjectHead `0x10` range (a head with a current or null
//!   version blocks; an emptied head, which the pilot DELETE leaves behind, does not); content is
//!   `MD_BUCKET_NOT_EMPTY` with nothing written. Past 10,000 heads the probe fails closed and reports content. Otherwise the record is rewritten `Deleting` and the name entry deleted (freeing the name), in one commit,
//!   which CP-019's §3.6.1 coupling check requires anyway. (S4.19 metering-on follow-up) The same commit folds one page
//!   of the bucket's unfolded UsageDelta `0x64` rows into its shard 0 and deletes them (`usage_deltas::fold_bucket_in`).
//!
//! **Out of scope:** the BucketIdTombstone `0x04`, the `Deleting` → `Tombstoned` step and the reclaim of the bucket's
//! stripes and policy document (SEAM-03 §3.20) come later; a `Deleting` bucket keeps those records.
//!
//! **The probe's snapshot (a known residual).** The probe reads at the transaction's start timestamp
//! ([`BucketAdminTxn::content_page`]); `GuardedTxn` has no scan (§3.7a). A PUT that commits a head after that
//! timestamp writes no key this transaction writes or locks, so the commit does not conflict with it: a PUT racing
//! DeleteBucket can publish into a `Deleting` bucket. The fix is a RecordLive guard on the bucket record in
//! publication (SEAM-05); accepted by the XO, not fixed here.
//!
//! **Retries.** Neither transaction retries: `MD_CONFLICT` reaches the caller, which owns the one retry layer (SEAM-20
//! §3.10). An undetermined commit is `MD_AMBIGUOUS_COMMIT` carrying the `CommitId`, reconciled by reading the marker.

use core::future::Future;

use nv_stx_errors::{NvStxError, dm, err, md};
use nv_stx_metadata::MdCodecError;
#[cfg(test)]
use nv_stx_metadata::authority::NamespaceSecurityProfileKey;
use nv_stx_metadata::authority::{
    BucketEncryptionProfileKey, BucketNameKey, BucketPolicyDocumentKey, BucketRecordKey,
    CommitOutcome, DestinationGrantKey, GuardedTxn, MarkerPut, MdError, MetadataAuthority,
    MetadataScope, OP_CREATE_BUCKET, OP_CREATE_DESTINATION_GRANT, OP_DELETE_BUCKET,
    OP_DELETE_BUCKET_POLICY, OP_GET_OBJECT_LOCK_CONFIGURATION, OP_PUT_BUCKET_POLICY,
    OP_PUT_BUCKET_VERSIONING, OP_PUT_OBJECT_LOCK_CONFIGURATION, OP_REVOKE_DESTINATION_GRANT,
    OutboxEventDraft, PolicyStripeKey, PrincipalMirrorKey, STRIPES, ScopePurpose, StripeScope,
    TxnOptions, UsageCounterShardKey, bucket_content_ranges, commit_placed,
};
use nv_stx_metadata::key::KeyRange;
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::destination_grant::{
    ACTION_DERIVED_CREATE, ACTION_MUTATION_DELETE, DestinationGrant, GrantState,
};
use nv_stx_metadata::records::namespace_security_profile::NamespaceSecurityProfile;
use nv_stx_metadata::records::policy_state::{
    BucketNameEntry, BucketRecord, BucketState, PolicyDocument, Versioning,
};
use nv_stx_metadata::records::principal_mirror::PrincipalMirror;
use nv_stx_metadata::records::publication::Body as _;
use nv_stx_metadata::records::publication::{
    MarkerOutcome, ObjectHead, PolicyStripe, PublicationMarker,
};
use nv_stx_metadata::records::quota::{
    COVERAGE_SINCE_CREATE, SCOPE_KIND_BUCKET, UsageCounterShard,
};
use nv_stx_types::NamespaceScope;
use nv_stx_types::context::OperationCode;
use nv_stx_types::generation::{BucketGeneration, PipelineGeneration, ProfileVersion};
use nv_stx_types::id::{
    BucketEncryptionProfileId, BucketId, CommitId, DestinationGrantId, OutboxEventId, PrincipalId,
    SecurityDomainId,
};
use nv_stx_types::profile::{
    BucketEncryptionProfile, BucketTransformConfig, CodecSelection, DedupSelection,
    EncryptionDefault, EncryptionMode,
};
use nv_stx_types::{Cbe, Selection};

/// The bucket policy document a new bucket gets: SEAM-14 `bucket-policy.v1` with no statement, so nothing grants
/// beyond the owner-only evaluator's owner rule. Never a permissive default.
pub const OWNER_ONLY_POLICY: &[u8] = br#"{"version":"nv-stx-bucket-policy/1","statements":[]}"#;

/// The bucket-name rule (SEAM-02 §3.3 `BucketName`): 3-63 bytes of `[a-z0-9.-]`, alphanumeric at both ends, no
/// `..`, `.-` or `-.`, and not formatted as an IPv4 address. A pure function with no locale or Unicode tables, so the
/// seed tool and the library give the same verdict.
#[must_use]
pub fn is_bucket_name(name: &[u8]) -> bool {
    let inner = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'.' || *c == b'-';
    let edge = |c: Option<&u8>| c.is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    let has = |pair: &[u8; 2]| name.windows(2).any(|w| w == pair);
    let ipv4 = {
        let mut parts = 0usize;
        let all_digits = name.split(|c| *c == b'.').all(|p| {
            parts += 1;
            !p.is_empty() && p.iter().all(u8::is_ascii_digit)
        });
        all_digits && parts == 4
    };
    (3..=63).contains(&name.len())
        && name.iter().all(inner)
        && edge(name.first())
        && edge(name.last())
        && !has(b"..")
        && !has(b".-")
        && !has(b"-.")
        && !ipv4
}

/// One new bucket's identity, every ID drawn by the caller (CP-019 mints nothing, SEAM-01 INV-WS-40).
pub(crate) struct NewBucket<'a> {
    pub(crate) bucket: BucketId,
    /// Already checked against [`is_bucket_name`] by the caller, with the caller's own refusal.
    pub(crate) name: &'a [u8],
    pub(crate) owner: PrincipalId,
    pub(crate) encryption_profile: BucketEncryptionProfileId,
    pub(crate) security_domain: SecurityDomainId,
    /// The bucket's creation-time encryption (SEAM-02 INV-DM-13): explicit `none`, or the namespace default's
    /// encrypted profile (KMS slice 2e, [`resolve_encryption`]).
    pub(crate) encryption: EncryptionMode,
    /// (S4.8 task 3) The bucket's creation-time compression: explicit `none`, or the namespace default's codec
    /// ([`compression_for_new_bucket`]).
    pub(crate) compression: Selection<CodecSelection>,
    /// (S4.9 slice 1) The bucket's creation-time deduplication: explicit `none`, or the namespace default's pipeline
    /// ([`dedup_for_new_bucket`]).
    pub(crate) deduplication: Selection<DedupSelection>,
    pub(crate) created_at_ns: i64,
}

/// The typed records of one new bucket, all at generation 1 (its `S` stripes are [`PolicyStripe`]s at 1 too).
pub(crate) struct NewBucketRecords {
    pub(crate) catalog: BucketNameEntry,
    pub(crate) record: BucketRecord,
    pub(crate) document: PolicyDocument,
}

/// The records of a new bucket, shared by [`create_bucket`] and the bed seed (`bed_source::bucket_rows`).
///
/// # Errors
/// `MD_VALUE_MALFORMED` if a generation 1 cannot be formed (never, for the constants used).
pub(crate) fn new_bucket_records(b: &NewBucket<'_>) -> Result<NewBucketRecords, MdError> {
    // SEAM-02 INV-DM-13: the encryption profile is the explicit `none` with its security domain, fixed at creation
    // SEAM-02 INV-DM-14: compression and deduplication are persisted explicitly (each the creation-time selection,
    // S4.8 task 3 and S4.9 slice 1), never left out
    // SEAM-03 INV-MD-38: (S4.8 task 3, owner ruling R3) the compression rides the 0x03 record's BucketContext, which
    // every row has always carried with it (explicit `none` before), so an older row reads as none and the PUT reads
    // it in the same snapshot as the rest of the context; (S4.9 slice 1) the deduplication likewise, captured once at
    // creation, so a later profile (or an old writer dropping its field 3) never changes an existing bucket's
    // SEAM-02 INV-DM-17: the empty pipeline is a valid configuration, built as the SEAM-02 §3.10 types
    let config = BucketTransformConfig {
        pipeline_generation: PipelineGeneration::new(1)
            .ok_or(MdCodecError::ValueMalformed("pipeline generation"))?,
        deduplication: b.deduplication.clone(),
        compression: b.compression.clone(),
        encryption: b.encryption_profile,
    };
    let context = config.bucket_context(
        b.bucket,
        BucketGeneration::new(1).ok_or(MdCodecError::ValueMalformed("bucket generation"))?,
        &b.encryption,
        b.security_domain,
    );
    Ok(NewBucketRecords {
        catalog: BucketNameEntry {
            bucket_id: b.bucket.as_bytes().to_vec(),
            owner_principal: b.owner.as_bytes().to_vec(),
            generation: 1,
            encryption_profile: b.encryption_profile.as_bytes().to_vec(),
        },
        record: BucketRecord {
            bucket_id: b.bucket.as_bytes().to_vec(),
            name: b.name.to_vec(),
            owner_principal: b.owner.as_bytes().to_vec(),
            created_at_ns: b.created_at_ns,
            versioning: Versioning::Unversioned as i32,
            encryption_profile: b.encryption_profile.as_bytes().to_vec(),
            pipeline_generation: 1,
            // SEAM-03 INV-MD-16: the bucket's one policy generation, the value of every one of its S stripes
            bucket_policy_generation: 1,
            state: BucketState::Active as i32,
            context: context.to_cbe_vec(),
            provider_attachment: Vec::new(),
            // (SEAM-03 §3.16, S4.7) a new bucket has had no folder; only folder_admin's first create sets it
            folders_ever: false,
            // (q143 PR 3) a new bucket does not require the whole SHA-256 (field 12 absent); only
            // `put_bucket_integrity` sets it
            require_whole_sha256: false,
        },
        document: PolicyDocument {
            document: OWNER_ONLY_POLICY.to_vec(),
        },
    })
}

/// The bucket a catalog entry names.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a `bucket_id` that is not a bucket ID.
pub(crate) fn catalog_bucket(entry: &BucketNameEntry) -> Result<BucketId, MdError> {
    let id: [u8; 16] = entry
        .bucket_id
        .as_slice()
        .try_into()
        .map_err(|_| MdCodecError::ValueMalformed("catalog bucket_id is not 16 bytes"))?;
    Ok(BucketId::from_bytes(id)
        .map_err(|_| MdCodecError::ValueMalformed("catalog bucket_id is not an ID"))?)
}

mod sealed {
    /// Seals [`super::BucketAdminTxn`]: only CP-019 decides which transactions can probe a bucket's content.
    pub trait Sealed {}
}

/// Which of a bucket's two content ranges a probe page reads (`bucket_content_ranges`, SEAM-03 §3.6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentRange {
    /// The bucket's ObjectHead `0x10` rows.
    Heads,
    /// The bucket's MultipartUpload `0x30` rows.
    Uploads,
}

/// A `GuardedTxn` that can run DeleteBucket's emptiness probe: CP-019's `TikvTxn` (and, in this crate's tests, an
/// in-memory double). Sealed; it names no raw range, only the bucket and which of its two ranges, whose bounds come
/// from the transaction's own scope ([`content_bounds`], SEAM-03 INV-MD-07). The probe's logic is
/// [`bucket_has_content`], shared by every implementation.
pub trait BucketAdminTxn: GuardedTxn + Send + sealed::Sealed {
    /// Up to `limit` stored rows (key, value bytes) of `bucket`'s `which` range in the transaction's namespace, in key
    /// order, strictly after `after` when it is given, read at the transaction's start timestamp.
    ///
    /// # Errors
    /// `MD_KEY_MALFORMED` for an `after` outside the range; the store's failure class otherwise (never a short page in
    /// place of a failure, INV-MD-19).
    fn content_page(
        &mut self,
        bucket: &BucketId,
        which: ContentRange,
        after: Option<&[u8]>,
        limit: u32,
    ) -> impl Future<Output = Result<crate::lb_adapter::ScanPairs, MdError>> + Send;

    /// The transaction namespace's current NamespaceSecurityProfile `0xC0` (its highest `profile_version`), read at the
    /// transaction's start timestamp; `None` when the namespace has no profile row (KMS slice 2e).
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` / `MD_OWNERSHIP_MISMATCH` for a stored row that does not decode, is stamped for another
    /// namespace or names another version than its key (fail closed: never `None` in place of a bad row); the store's
    /// failure class otherwise.
    fn current_namespace_profile(
        &mut self,
    ) -> impl Future<Output = Result<Option<NamespaceSecurityProfile>, MdError>> + Send;

    /// S6.23 J1b: every stored NodeWindow `0x1B` row (key, value bytes) of the transaction's namespace, in key order,
    /// read at ONE FRESH snapshot taken by this call (never at the transaction's start timestamp: the pessimistic
    /// transaction's locking reads take later `for_update_ts`, so its start-timestamp view can miss a row committed
    /// before one of its locks), in pages of [`NODE_WINDOW_PAGE`](crate::authority::NODE_WINDOW_PAGE).
    ///
    /// # Errors
    /// `MD_BOUND_EXCEEDED` past [`NODE_WINDOW_MAX`](crate::authority::NODE_WINDOW_MAX) rows (never a short answer,
    /// INV-MD-19); the store's failure class otherwise.
    fn node_windows_fresh(
        &mut self,
    ) -> impl Future<Output = Result<crate::lb_adapter::ScanPairs, MdError>> + Send;
}

/// S6.23 J1b: one scanned page appended to `out`; where the next page starts (`None`: the range is exhausted).
///
/// # Errors
/// `MD_BOUND_EXCEEDED` for a page above [`NODE_WINDOW_PAGE`](crate::authority::NODE_WINDOW_PAGE) or a total above
/// [`NODE_WINDOW_MAX`](crate::authority::NODE_WINDOW_MAX).
pub(crate) fn window_page_into(
    page: crate::lb_adapter::ScanPairs,
    out: &mut crate::lb_adapter::ScanPairs,
) -> Result<Option<Vec<u8>>, MdError> {
    use crate::authority::{NODE_WINDOW_MAX, NODE_WINDOW_PAGE};
    let full = usize::try_from(NODE_WINDOW_PAGE).unwrap_or(usize::MAX);
    // SEAM-03 INV-MD-08: bounded; INV-MD-19: never a short answer in place of the whole range
    if page.len() > full || out.len().saturating_add(page.len()) > NODE_WINDOW_MAX {
        return Err(refuse(md::MD_BOUND_EXCEEDED));
    }
    let next = (page.len() == full)
        .then(|| page.last().map(|(k, _)| k.clone()))
        .flatten();
    out.extend(page);
    Ok(next)
}

/// S6.23 J1b: the bounds of one page of [`node_windows_fresh`](BucketAdminTxn::node_windows_fresh): `scope`'s
/// NodeWindow `0x1B` range, starting strictly after `after` when it is given.
///
/// # Errors
/// `MD_KEY_MALFORMED` when `after` lies outside the range or the scope has no namespace.
pub(crate) fn node_window_bounds(
    scope: &MetadataScope,
    after: Option<&[u8]>,
) -> Result<KeyRange, MdError> {
    use nv_stx_metadata::key::{KeyBuf, strinc};
    let (Some(t), Some(n)) = (scope.tenant_id(), scope.namespace_id()) else {
        return Err(MdCodecError::ScopeViolation("not a namespace scope").into());
    };
    let start = KeyBuf::namespace(
        t.as_bytes(),
        n.as_bytes(),
        nv_stx_metadata::authority::FAMILY_NODE_WINDOW,
    )
    .and_then(KeyBuf::finish)?;
    let end = strinc(&start)?;
    let mut r = KeyRange { start, end };
    if let Some(a) = after {
        // SEAM-03 INV-MD-07: a resume point stays inside the namespace's own window range
        if a < r.start.as_slice() || a >= r.end.as_slice() {
            return Err(MdCodecError::KeyMalformed("window resume point outside the range").into());
        }
        let mut start = a.to_vec();
        start.push(0);
        r.start = start;
    }
    Ok(r)
}

/// The bounds of one [`content_page`](BucketAdminTxn::content_page): `bucket`'s `which` range under `scope`, starting
/// strictly after `after` when it is given.
///
/// # Errors
/// `MD_KEY_MALFORMED` when `after` lies outside the range; the codec's error for a scope with no namespace.
pub(crate) fn content_bounds(
    scope: &MetadataScope,
    bucket: &BucketId,
    which: ContentRange,
    after: Option<&[u8]>,
) -> Result<KeyRange, MdError> {
    let [heads, uploads] = bucket_content_ranges(scope, bucket)?;
    let mut r = match which {
        ContentRange::Heads => heads,
        ContentRange::Uploads => uploads,
    };
    if let Some(a) = after {
        // SEAM-03 INV-MD-07: a resume point stays inside the bucket's own range, so a page never leaves it
        if a < r.start.as_slice() || a >= r.end.as_slice() {
            return Err(
                MdCodecError::KeyMalformed("probe resume point outside the bucket range").into(),
            );
        }
        let mut start = a.to_vec();
        start.push(0); // the least key after `a`
        r.start = start;
    }
    Ok(r)
}

/// Rows read per probe page.
const PROBE_PAGE: u32 = 256;
/// The most ObjectHead rows one probe examines (the INV-MD-08 page bound).
const PROBE_MAX_HEADS: usize = 10_000;

/// Whether `bucket` holds content that blocks DeleteBucket, read at `txn`'s start timestamp: any MultipartUpload row,
/// or an ObjectHead with a current or null version. A head with neither is what the pilot DELETE (object-io
/// `delete_current`) leaves after removing a key's last version (it keeps `last_version_seq`): that key holds no object,
/// so it does not block. Every head is read through CP-019's decoder (owner stamp included), so a malformed row is an
/// error, never "empty".
///
/// # Errors
/// The store's failure class or the decoder's (never `false` in place of a failure, INV-MD-19).
pub(crate) async fn bucket_has_content<T: BucketAdminTxn>(
    txn: &mut T,
    bucket: &BucketId,
) -> Result<bool, MdError> {
    // SEAM-03 INV-MD-08: an upload of the bucket blocks it; one row is enough
    if !txn
        .content_page(bucket, ContentRange::Uploads, None, 1)
        .await?
        .is_empty()
    {
        return Ok(true);
    }
    let mut after: Option<Vec<u8>> = None;
    let mut examined = 0usize;
    loop {
        // SEAM-03 INV-MD-08: at most one row past the bound is read in all, so the probe can tell "exactly at the
        // bound" from "past it"
        let budget = (PROBE_MAX_HEADS + 1).saturating_sub(examined);
        let limit = PROBE_PAGE.min(u32::try_from(budget).unwrap_or(PROBE_PAGE));
        let page = txn
            .content_page(bucket, ContentRange::Heads, after.as_deref(), limit)
            .await?;
        for (key, value) in &page {
            let head = crate::authority::decode_record::<ObjectHead>(key, value)?.record;
            if !head.current.is_empty() || !head.null_version.is_empty() {
                return Ok(true);
            }
        }
        examined = examined.saturating_add(page.len());
        if page.len() < limit as usize {
            return Ok(false);
        }
        // SEAM-03 INV-MD-08: past the bound the probe fails closed (reports content), so a bucket with more emptied
        // heads than the bound stays until reclamation removes them (CP-017, not yet built)
        if examined > PROBE_MAX_HEADS {
            return Ok(true);
        }
        after = page.last().map(|(k, _)| k.clone());
    }
}

impl sealed::Sealed for crate::authority::TikvTxn<'_> {}

/// A CreateBucket's metadata, under a `BucketAdmin` scope of operation `CreateBucket`.
#[derive(Debug)]
pub struct CreateBucketRequest<'a> {
    /// `MetadataScope::for_bucket_admin` of the kernel-minted CreateBucket context; its principal becomes the owner
    /// and its deadline bounds the transaction.
    pub scope: &'a MetadataScope,
    /// The new bucket's ID, storage-minted.
    pub bucket: BucketId,
    /// The bucket name (SEAM-02 §3.3; refused with `DM_INVALID_NAME` when it breaks the rule).
    pub name: &'a [u8],
    /// The explicit-`none` encryption profile's ID and security domain, storage-minted (OD-S3-28 (a) stand-in).
    pub encryption_profile: BucketEncryptionProfileId,
    pub security_domain: SecurityDomainId,
    /// The creation time, as BucketRecord stores it.
    pub created_at_ns: i64,
    /// The storage-minted commit identity the publication marker carries.
    pub commit_id: CommitId,
    /// S4.6 Object Lock slice 2: `Some` for a lock-enabled create (S3 `x-amz-bucket-object-lock-enabled: true`):
    /// the record is written versioning Enabled with this field 64, in the create's own transaction (nv-stx-8c
    /// condition 6); `None` for a plain bucket (Unversioned, no field 64), exactly as before.
    pub object_lock: Option<LockConfigWrite<'a>>,
    /// (S4.19 PR-A) The creating node's metering switch is on (`[billing] metering_enabled`): the create also writes
    /// the bucket's UsageCounterShard `0x61` shard 0 with `coverage` SINCE_CREATE (counted from its first byte).
    /// `false`: no usage row, so the bucket's coverage is unknown (uncounted), exactly as before.
    pub metered: bool,
}

/// One write of a bucket's Object Lock configuration, BucketRecord field 64 (S4.6 Object Lock slice 2), with the
/// `bucket.config-changed` outbox event it commits with (nv-stx-8c condition 2). CP-019 stores both as given and
/// interprets neither: the attachment is the version-lifecycle provider's (SEAM-02 INV-DM-46), the payload SEAM-06's
/// `ProtectionChangeEvent` (kind `object_lock_config_changed`), both built by the caller.
#[derive(Clone, Debug)]
pub struct LockConfigWrite<'a> {
    /// The new field 64: one encoded SEAM-02 `ProviderAttachment`, never empty (Object Lock is never turned off).
    pub attachment: &'a [u8],
    /// The event's payload.
    pub payload: &'a [u8],
    /// The event's storage-minted ID.
    pub event_id: OutboxEventId,
    /// The event's advisory time.
    pub time_ns: i64,
    /// The request's trace ID, if any.
    pub trace_id: Option<[u8; 16]>,
}

/// The `bucket.config-changed` draft of `w` in a transaction committed under `commit_id` (SEAM-03 §3.6.6, §3.12: a
/// bucket configuration event is not an object event, so partition 0).
fn config_changed(
    scope: &MetadataScope,
    commit_id: CommitId,
    w: &LockConfigWrite<'_>,
) -> OutboxEventDraft {
    OutboxEventDraft {
        event_id: w.event_id,
        class: EventClass::BucketConfigChanged,
        partition: 0,
        time_ns: w.time_ns,
        commit_id: Some(commit_id),
        policy_generation: scope.policy_generation().get(),
        trace_id: w.trace_id,
        data: w.payload.to_vec(),
    }
}

/// A DeleteBucket's metadata, under a `BucketAdmin` scope of operation `DeleteBucket`.
#[derive(Debug)]
pub struct DeleteBucketRequest<'a> {
    /// `MetadataScope::for_bucket_admin` of the kernel-minted DeleteBucket context; its deadline bounds the
    /// transaction.
    pub scope: &'a MetadataScope,
    /// The bucket to delete, resolved in the scope's namespace.
    pub bucket: BucketId,
    /// The storage-minted commit identity the publication marker carries.
    pub commit_id: CommitId,
}

/// A PutBucketPolicy's or DeleteBucketPolicy's metadata (WP-D0-17 PR-2), under a `BucketAdmin` scope of that
/// operation. A delete writes [`OWNER_ONLY_POLICY`], never removes the record.
#[derive(Debug)]
pub struct PutBucketPolicyRequest<'a> {
    /// `MetadataScope::for_bucket_admin` of the kernel-minted context; its deadline bounds the transaction.
    pub scope: &'a MetadataScope,
    /// The bucket, resolved in the scope's namespace.
    pub bucket: BucketId,
    /// The SEAM-14 §3.13 document, 1..=[`MAX_POLICY_DOCUMENT`] bytes. Its grammar is the authorization provider's
    /// (CP-018 validated it before dispatch); core checks only the bound (SEAM-14 §3.13 "Who evaluates").
    pub document: &'a [u8],
    /// The storage-minted commit identity the publication marker carries.
    pub commit_id: CommitId,
}

/// The largest bucket policy document (SEAM-14 §3.13 "Limits": 20 KiB).
pub const MAX_POLICY_DOCUMENT: usize = 20 * 1024;

pub(crate) fn refuse(code: nv_stx_errors::ErrorCode) -> MdError {
    NvStxError::builder(code).build()
}

/// SEAM-03 §3.6.1 (0.32): a bucket-admin transaction runs only under a `BucketAdmin` scope of its own operation.
pub(crate) fn check_scope(scope: &MetadataScope, op: OperationCode) -> Result<(), MdError> {
    // SEAM-03 INV-MD-02: the purpose and operation come from the kernel-minted context only; any other scope opens
    // nothing
    if scope.purpose() != ScopePurpose::BucketAdmin || scope.operation() != Some(op) {
        return Err(refuse(md::MD_SCOPE_VIOLATION));
    }
    Ok(())
}

/// The publication marker of a bucket-admin commit: the caller's `CommitId`, outcome `Committed`. The marker body
/// names an object publication (bucket, key, generation); a bucket-admin commit has no object, so its key is empty and
/// its `generation` carries the bucket's ID bytes (the body requires a non-zero 16-byte value there). A reconciler
/// reads only whether the `CommitId`'s marker exists.
pub(crate) fn marker(bucket: BucketId, commit_id: CommitId) -> PublicationMarker {
    PublicationMarker {
        commit_id: commit_id.as_bytes().to_vec(),
        outcome: MarkerOutcome::Committed as i32,
        bucket_id: bucket.as_bytes().to_vec(),
        key: Vec::new(),
        generation: bucket.as_bytes().to_vec(),
        expires_after_ns: 0,
    }
}

pub(crate) fn integrity(what: &'static str) -> MdError {
    // SEAM-18 INV-TEL-10: the bucket name is customer data and is never logged; the check names itself
    tracing::error!(check = what, "bucket admin found malformed bucket state");
    MdCodecError::ValueMalformed(what).into()
}

/// S4.6 Object Lock slice 2 (owner ruling D3 (ii), 10 November 2026): a rewrite of a BucketRecord never drops its
/// field 64. Object Lock is never turned off; the provider refuses that first (`LK_OBJECT_LOCK_IRREVERSIBLE`), and this
/// is the store's backstop, read against the record this transaction already holds. Presence only, never the bytes.
fn keeps_lock(current: &BucketRecord, next: &BucketRecord) -> Result<(), MdError> {
    // SEAM-03 INV-MD-38: a lock-enabled bucket stays lock-enabled (MVP §7 L548)
    if current.lock_enabled() && !next.lock_enabled() {
        return Err(integrity(
            "a bucket record rewrite drops its Object Lock attachment",
        ));
    }
    Ok(())
}

/// CreateBucket's reads and writes in `txn`, every write queued and nothing committed; returns the marker to commit
/// with.
/// The new bucket's encryption and security domain from its namespace's current NamespaceSecurityProfile `0xC0` (KMS
/// slice 2e; SEAM-07 OD-S3-28 (a): an S3-created bucket takes the namespace's configured default). No profile row, or
/// a default of explicit `none`, is `none` with the storage-minted stand-in domain, exactly as before. A selected
/// default is that encrypted profile, and the bucket joins the security domain the namespace registered with its key
/// authority (KmsAdmin 0x0201, XO ruling (B)); the storage-minted domain is not used.
///
/// The mapping is `CreateTransforms::resolve`'s encryption branch for a create that names no encryption (S3 carries
/// none). The provider admission half of `resolve` is checked when the default is written (part (ii)): the partial
/// body holds no admission set to check against, and nothing absent is defaulted (nv-stx condition 2).
///
/// # Errors
/// The read's errors: a present row that does not decode, is another namespace's, names another version than its key,
/// or breaks a body rule fails the create closed (`MD_VALUE_MALFORMED` / `MD_OWNERSHIP_MISMATCH`), never `none`, because
/// a fallback would create an unencrypted bucket in an encrypted namespace (nv-stx5 condition 3).
pub(crate) fn resolve_encryption(
    profile: Option<&NamespaceSecurityProfile>,
    stand_in: SecurityDomainId,
) -> Result<(EncryptionMode, SecurityDomainId), MdError> {
    let Some(profile) = profile else {
        return Ok((EncryptionMode::None, stand_in));
    };
    // SEAM-03 INV-MD-38: the read already applied the body rules; a selected default without its domain is corrupt
    match profile.encryption_default()? {
        (EncryptionDefault::None, _) => Ok((EncryptionMode::None, stand_in)),
        (EncryptionDefault::Selected(p), Some(sd)) => Ok((EncryptionMode::Encrypted(p), sd)),
        (EncryptionDefault::Selected(_), None) => Err(integrity(
            "a selected namespace encryption default names no security domain",
        )),
    }
}

/// (S4.8 task 3) The new bucket's compression from its namespace's current NamespaceSecurityProfile `0xC0` (the same
/// row [`resolve_encryption`] reads, read once): no profile row, or one written before its compression field, is
/// `none`; otherwise the namespace default as it says. The provider was admitted when the default was written
/// ([`crate::namespace_profile::admit_compression`]) and is checked again by storage's write path; the record is
/// created with it explicitly.
///
/// # Errors
/// A present compression default its rules refuse (`MD_VALUE_MALFORMED`), never `none` in place of a bad row;
/// `ERR_UNSUPPORTED` when it selects a codec and `encryption` is encrypted (no write path compresses an encrypted
/// bucket's records yet), before anything is written.
pub fn compression_for_new_bucket(
    profile: Option<&NamespaceSecurityProfile>,
    encryption: &EncryptionMode,
) -> Result<Selection<CodecSelection>, MdError> {
    let Some(profile) = profile else {
        return Ok(Selection::None);
    };
    let compression = profile.compression_default()?;
    // SEAM-05 INV-IO-09: compression with encryption is refused at creation, never a bucket whose PUTs all fail
    if matches!(compression, Selection::Selected(_)) && !matches!(encryption, EncryptionMode::None)
    {
        tracing::info!("bucket create refused: the namespace selects compression and encryption");
        return Err(NvStxError::builder(err::ERR_UNSUPPORTED).build());
    }
    Ok(compression)
}

/// (S4.9 slice 1) The new bucket's deduplication from its namespace's current NamespaceSecurityProfile `0xC0` (the
/// same row, read once): no profile row, or one written before its dedup field, is `none`; otherwise the namespace
/// default as it says. The provider was admitted when the default was written
/// ([`crate::namespace_profile::admit_dedup`]) and is checked again by storage's write path; the record is created
/// with it explicitly.
///
/// # Errors
/// A present dedup default its rules refuse (`MD_VALUE_MALFORMED`), never `none` in place of a bad row;
/// `ERR_UNSUPPORTED` when it selects dedup and `compression` selects a codec or `encryption` is encrypted (slice 1
/// deduplicates neither), before anything is written.
pub fn dedup_for_new_bucket(
    profile: Option<&NamespaceSecurityProfile>,
    compression: &Selection<CodecSelection>,
    encryption: &EncryptionMode,
) -> Result<Selection<DedupSelection>, MdError> {
    let Some(profile) = profile else {
        return Ok(Selection::None);
    };
    let dedup = profile.dedup_default()?;
    // SEAM-05 INV-IO-09: dedup with compression or encryption is refused at creation, never a bucket whose PUTs all
    // fail
    if matches!(dedup, Selection::Selected(_))
        && (matches!(compression, Selection::Selected(_))
            || !matches!(encryption, EncryptionMode::None))
    {
        tracing::info!(
            "bucket create refused: the namespace selects dedup with compression or encryption"
        );
        return Err(NvStxError::builder(err::ERR_UNSUPPORTED).build());
    }
    Ok(dedup)
}

/// (S4.10a) The new bucket's BucketEncryptionProfile `0xC1` record (SEAM-02 §3.10): the request's profile ID, the
/// scope's namespace as owner, the encryption and security domain [`resolve_encryption`] chose, created under the
/// namespace profile's version and the context's policy generation. A namespace with no `0xC0` row is read as its
/// explicit-`none` version 1 (`NamespaceSecurityProfile::initial_none`), which is what [`resolve_encryption`] already
/// does for its encryption.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for a scope with no namespace; `MD_VALUE_MALFORMED` for a profile row at version 0 (its own
/// read refuses one first).
fn encryption_profile_record(
    req: &CreateBucketRequest<'_>,
    profile: Option<&NamespaceSecurityProfile>,
    encryption: &EncryptionMode,
    security_domain: SecurityDomainId,
) -> Result<BucketEncryptionProfile, MdError> {
    let owner = NamespaceScope {
        tenant: req
            .scope
            .tenant_id()
            .ok_or_else(|| refuse(md::MD_SCOPE_VIOLATION))?,
        namespace: req
            .scope
            .namespace_id()
            .ok_or_else(|| refuse(md::MD_SCOPE_VIOLATION))?,
    };
    let version = match profile {
        Some(p) => ProfileVersion::new(p.profile_version)
            .ok_or_else(|| integrity("a namespace profile row is at version 0"))?,
        None => ProfileVersion::FIRST,
    };
    Ok(BucketEncryptionProfile::create(
        req.encryption_profile,
        owner,
        req.bucket,
        encryption.clone(),
        security_domain,
        (version, req.scope.policy_generation()),
    ))
}

/// (S4.19 PR-A) The shard 0 a bucket created while metering is on starts with: nothing counted, coverage SINCE_CREATE.
fn coverage_row(bucket: BucketId) -> UsageCounterShard {
    UsageCounterShard {
        scope_kind: SCOPE_KIND_BUCKET,
        scope_id: bucket.as_bytes().to_vec(),
        dimension: u32::from(nv_stx_admission::DimensionCode::LOGICAL_TOTAL_BYTES.0),
        shard: 0,
        coverage: COVERAGE_SINCE_CREATE,
        ..UsageCounterShard::default()
    }
}

pub(crate) async fn stage_create<T: BucketAdminTxn>(
    txn: &mut T,
    req: &CreateBucketRequest<'_>,
) -> Result<PublicationMarker, MdError> {
    // SEAM-03 INV-MD-02: a BucketAdmin scope comes from a request context, which always names its principal; a scope
    // with none (an outbox grant's, S6.25 (F)) never creates a bucket
    let owner = req
        .scope
        .principal()
        .ok_or_else(|| refuse(md::MD_SCOPE_VIOLATION))?
        .principal;
    let name_key = BucketNameKey {
        name: req.name.to_vec(),
    };
    // SEAM-02 INV-DM-04: a bucket name is unique in its namespace; the entry is read for update, so a concurrent
    // create of the same name conflicts instead of both committing
    if let Some(entry) = txn.get_for_update::<BucketNameEntry>(&name_key).await? {
        let existing = catalog_bucket(&entry.record)?;
        let Some(rec) = txn
            .get::<BucketRecord>(&BucketRecordKey { bucket: existing })
            .await?
        else {
            return Err(integrity("a catalog entry names a bucket with no record"));
        };
        let rec = rec.record;
        // SEAM-03 INV-MD-38: the catalog and the record agree (assemble_bucket's rule), or the state is corrupt
        if rec.bucket_id != entry.record.bucket_id
            || rec.name != req.name
            || rec.owner_principal != entry.record.owner_principal
        {
            return Err(integrity(
                "a catalog entry disagrees with its bucket record",
            ));
        }
        return Err(if rec.owner_principal.as_slice() == owner.as_bytes() {
            refuse(md::MD_BUCKET_OWNED)
        } else {
            refuse(md::MD_BUCKET_EXISTS)
        });
    }
    // the namespace's current profile, read once for every default (S4.8 task 3, S4.9 slice 1)
    let profile = txn.current_namespace_profile().await?;
    let (encryption, security_domain) = resolve_encryption(profile.as_ref(), req.security_domain)?;
    let compression = compression_for_new_bucket(profile.as_ref(), &encryption)?;
    let deduplication = dedup_for_new_bucket(profile.as_ref(), &compression, &encryption)?;
    let encryption_record =
        encryption_profile_record(req, profile.as_ref(), &encryption, security_domain)?;
    let mut new = new_bucket_records(&NewBucket {
        bucket: req.bucket,
        name: req.name,
        owner,
        encryption_profile: req.encryption_profile,
        security_domain,
        encryption,
        compression,
        deduplication,
        created_at_ns: req.created_at_ns,
    })?;
    // S4.6 Object Lock slice 2 (nv-stx-8c condition 6): a lock-enabled bucket is born versioning Enabled with its
    // field 64, on the same 0x03 put as the create, so no reader ever sees it unlocked; the record's own rules (R5, R14)
    // refuse an empty or malformed attachment on this write
    if let Some(lock) = &req.object_lock {
        if lock.attachment.is_empty() {
            return Err(integrity(
                "a lock-enabled create carries no Object Lock attachment",
            ));
        }
        new.record.versioning = Versioning::Enabled as i32;
        new.record.provider_attachment = lock.attachment.to_vec();
        new.record.check()?;
    }
    // SEAM-03 INV-MD-16: every record is insert-if-absent, so a reused bucket ID conflicts instead of overwriting
    txn.put_if_revision(&name_key, &new.catalog, None)?;
    txn.put_if_revision(&BucketRecordKey { bucket: req.bucket }, &new.record, None)?;
    // SEAM-02 INV-DM-13: (S4.10a) the creation-time encryption profile, mode `none` included, written with the catalog
    // entry and the record in this one transaction, insert-if-absent and never updated (SEAM-03 §3.6.1)
    txn.put_if_revision(
        &BucketEncryptionProfileKey { bucket: req.bucket },
        &encryption_record,
        None,
    )?;
    // SEAM-03 INV-MD-16 OD-MD-07: the bucket's S stripes exist by construction (§3.8 (b1)), all at generation 1
    for stripe in 0..STRIPES {
        txn.put_if_revision(
            &PolicyStripeKey {
                scope: StripeScope::Bucket(req.bucket),
                stripe,
            },
            &PolicyStripe {
                policy_generation: 1,
            },
            None,
        )?;
    }
    txn.put_if_revision(
        &BucketPolicyDocumentKey { bucket: req.bucket },
        &new.document,
        None,
    )?;
    // SEAM-21 INV-ADM-03: (S4.19 PR-A, coverage) created while metering is on, the bucket is counted from its first
    // byte: shard 0 records that (coverage SINCE_CREATE), expected absent, in the create's own transaction
    if req.metered {
        txn.put_if_revision(
            &UsageCounterShardKey::bucket(
                req.bucket,
                nv_stx_admission::DimensionCode::LOGICAL_TOTAL_BYTES.0,
                0,
            ),
            &coverage_row(req.bucket),
            None,
        )?;
    }
    // S4.6 Object Lock slice 2 (nv-stx-8c condition 2): a lock configuration written commits with its
    // `bucket.config-changed` event, last before the commit (OD-MD-06)
    if let Some(lock) = &req.object_lock {
        txn.emit(config_changed(req.scope, req.commit_id, lock))
            .await?;
    }
    Ok(marker(req.bucket, req.commit_id))
}

/// DeleteBucket's reads and writes in `txn`, every write queued and nothing committed; returns the marker to commit
/// with.
/// q90 Q3: `others`' window rows read for update in `txn`; `MD_BUCKET_NOT_EMPTY` when one lists `bucket`. An absent
/// row is locked too, so a node's first listing also conflicts.
async fn fence_windows<T: BucketAdminTxn>(
    txn: &mut T,
    bucket: BucketId,
    others: &[nv_stx_types::id::NodeId],
) -> Result<(), MdError> {
    use nv_stx_metadata::authority::NodeWindowKey;
    use nv_stx_metadata::records::node_window::NodeWindow;
    for node in others {
        let row = txn
            .get_for_update::<NodeWindow>(&NodeWindowKey { node: *node })
            .await?;
        if row.is_some_and(|r| r.record.lists(bucket.as_bytes())) {
            return Err(refuse(md::MD_BUCKET_NOT_EMPTY));
        }
    }
    Ok(())
}

/// S6.23 J1b (membership-independent): the bucket's record is locked first (a locking read), then every NodeWindow
/// `0x1B` row of the transaction's namespace is read at one fresh snapshot taken after that lock
/// ([`BucketAdminTxn::node_windows_fresh`]); `MD_BUCKET_NOT_EMPTY` when a row of any node but `own` lists `bucket`, a
/// joiner outside the bed's holders included.
///
/// Why no listing is missed (J1a: a listing reads the bucket record for update, which leaves a Lock write on it, in its
/// own optimistic transaction): a listing committed before this lock was granted committed before the fresh snapshot,
/// so the scan sees it; one that reaches its prewrite after the lock meets this transaction's lock on the bucket key and
/// then this commit's write of it, a write conflict, so it never commits (its PUT takes two-sync); one whose snapshot
/// follows this commit reads the bucket `Deleting` and refuses itself.
async fn scan_windows<T: BucketAdminTxn>(
    txn: &mut T,
    bucket: BucketId,
    own: nv_stx_types::id::NodeId,
) -> Result<(), MdError> {
    use nv_stx_metadata::records::node_window::NodeWindow;
    // SEAM-03 INV-MD-16: the lock that orders every later listing of the bucket after this transaction
    txn.get_for_update::<BucketRecord>(&BucketRecordKey { bucket })
        .await?;
    let rows = txn.node_windows_fresh().await?;
    // SEAM-03 INV-MD-08: bounded (the implementation refuses past the bound; checked again here)
    if rows.len() > crate::authority::NODE_WINDOW_MAX {
        return Err(refuse(md::MD_BOUND_EXCEEDED));
    }
    for (k, v) in &rows {
        let row = crate::authority::decode_record::<NodeWindow>(k, v)?.record;
        if row.node.as_slice() != own.as_bytes().as_slice() && row.lists(bucket.as_bytes()) {
            return Err(refuse(md::MD_BUCKET_NOT_EMPTY));
        }
    }
    Ok(())
}

/// S6.29-P4b: a multi-holder product's DeleteBucket fence, [`scan_windows`] with liveness. The bucket's record is
/// locked first, then the ClusterMembership `0x22` record is POINT-READ LOCKED in this same transaction
/// ([`GuardedTxn::cluster_membership_for_update`](nv_stx_metadata::authority::GuardedTxn::cluster_membership_for_update),
/// never a cached view, so a member release or rejoin and this delete serialise on it), then every NodeWindow `0x1B` row
/// of the namespace is read at one fresh snapshot taken after both locks. A row of any node but `own` that lists
/// `bucket` refuses with `MD_AUTHORITY_UNAVAILABLE` (retryable 503, nothing written), unless the record names its node
/// in a state that holds no ack
/// ([`window_row_counts`](nv_stx_metadata::records::cluster_membership::window_row_counts)); with no record every such
/// row refuses. Nothing of the record
/// or the rows is written.
async fn scan_member_windows<T: BucketAdminTxn>(
    txn: &mut T,
    bucket: BucketId,
    own: nv_stx_types::id::NodeId,
) -> Result<(), MdError> {
    use nv_stx_metadata::records::cluster_membership::window_row_counts;
    use nv_stx_metadata::records::node_window::NodeWindow;
    // SEAM-03 INV-MD-16: the lock that orders every later listing of the bucket after this transaction (J1a)
    txn.get_for_update::<BucketRecord>(&BucketRecordKey { bucket })
        .await?;
    let members = txn.cluster_membership_for_update().await?;
    let rows = txn.node_windows_fresh().await?;
    // SEAM-03 INV-MD-08: bounded (the implementation refuses past the bound; checked again here)
    if rows.len() > crate::authority::NODE_WINDOW_MAX {
        return Err(refuse(md::MD_BOUND_EXCEEDED));
    }
    let mut skipped = 0usize;
    for (k, v) in &rows {
        let row = crate::authority::decode_record::<NodeWindow>(k, v)?.record;
        if row.node.as_slice() == own.as_bytes().as_slice() || !row.lists(bucket.as_bytes()) {
            continue;
        }
        if window_row_counts(members.as_ref(), &row.node) {
            tracing::info!(
                rows = rows.len(),
                membership = members.is_some(),
                "cp-019: DeleteBucket refused: another live node's window lists the bucket (retryable), nothing written"
            );
            return Err(refuse(md::MD_AUTHORITY_UNAVAILABLE));
        }
        skipped += 1;
    }
    if skipped > 0 {
        tracing::info!(
            skipped,
            "cp-019: DeleteBucket skipped the window rows of members that hold no ack (Fenced, Removed, Drained or \
             Declared-api)"
        );
    }
    Ok(())
}

pub(crate) async fn stage_delete<T: BucketAdminTxn>(
    txn: &mut T,
    req: &DeleteBucketRequest<'_>,
) -> Result<PublicationMarker, MdError> {
    let record_key = BucketRecordKey { bucket: req.bucket };
    // SEAM-03 INV-MD-02: the key derives from the scope, so another namespace's bucket of this ID is absent here,
    // concealed exactly like a bucket that does not exist (SEAM-20 §3.9)
    let Some(current) = txn.get_for_update::<BucketRecord>(&record_key).await? else {
        return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
    };
    if current.record.state != BucketState::Active as i32 {
        return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
    }
    // SEAM-03 INV-MD-08: the emptiness probe is bounded (bucket_has_content)
    if bucket_has_content(txn, &req.bucket).await? {
        return Err(refuse(md::MD_BUCKET_NOT_EMPTY));
    }
    let name_key = BucketNameKey {
        name: current.record.name.clone(),
    };
    // SEAM-03 INV-MD-38: the name entry deleted must be this bucket's, never another bucket's of the same name
    match txn.get_for_update::<BucketNameEntry>(&name_key).await? {
        Some(entry) if entry.record.bucket_id == current.record.bucket_id => {}
        Some(_) => {
            return Err(integrity(
                "an Active bucket's name entry names another bucket",
            ));
        }
        None => return Err(integrity("an Active bucket has no name entry")),
    }
    // SEAM-21 INV-ADM-03: (S4.19 metering-on follow-up) the emptied bucket's unfolded UsageDelta 0x64 rows (one page) fold
    // into its shard 0 and are deleted in this commit, so its usage stays shards + deltas (exactly 0 once counted) with
    // no delta row left behind; any past the page are folded by storage's background fold
    nv_stx_metadata::usage_deltas::fold_bucket_in(
        txn,
        req.bucket,
        nv_stx_admission::DimensionCode::LOGICAL_TOTAL_BYTES.0,
    )
    .await?;
    let mut deleting = current.record.clone();
    deleting.state = BucketState::Deleting as i32;
    keeps_lock(&current.record, &deleting)?;
    // SEAM-03 INV-MD-38: §3.6.1, the Active -> Deleting commit releases the name in the same transaction
    txn.put_if_revision(&record_key, &deleting, Some(current.revision))?;
    txn.delete::<BucketNameEntry>(&name_key)?;
    Ok(marker(req.bucket, req.commit_id))
}

/// A bucket policy write's reads and writes in `txn`, nothing committed; returns the marker to commit with.
pub(crate) async fn stage_put_policy<T: BucketAdminTxn>(
    txn: &mut T,
    req: &PutBucketPolicyRequest<'_>,
) -> Result<PublicationMarker, MdError> {
    let record_key = BucketRecordKey { bucket: req.bucket };
    // SEAM-03 INV-MD-02: the key derives from the scope, so another namespace's bucket of this ID is absent here,
    // concealed exactly like a bucket that does not exist; the record is read for update, so two policy writes of one
    // bucket conflict instead of both advancing from the same generation
    let Some(current) = txn.get_for_update::<BucketRecord>(&record_key).await? else {
        return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
    };
    if current.record.state != BucketState::Active as i32 {
        return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
    }
    // Per SEAM-14 §3.13 "Change", a policy change advances BucketPolicy(ns, bucket), so every decision, cache entry and
    // capability bound to the old document is refused at acceptance
    let next = current
        .record
        .bucket_policy_generation
        .checked_add(1)
        .ok_or_else(|| integrity("the bucket policy generation is exhausted"))?;
    let mut record = current.record.clone();
    record.bucket_policy_generation = next;
    keeps_lock(&current.record, &record)?;
    txn.put_if_revision(&record_key, &record, Some(current.revision))?;
    // SEAM-03 INV-MD-16: every one of the bucket's S stripes carries its one policy generation
    for stripe in 0..STRIPES {
        txn.put(
            &PolicyStripeKey {
                scope: StripeScope::Bucket(req.bucket),
                stripe,
            },
            &PolicyStripe {
                policy_generation: next,
            },
        )?;
    }
    txn.put(
        &BucketPolicyDocumentKey { bucket: req.bucket },
        &PolicyDocument {
            document: req.document.to_vec(),
        },
    )?;
    Ok(marker(req.bucket, req.commit_id))
}

/// Replaces a bucket's policy document in one guarded transaction (WP-D0-17 PR-2): the PolicyDocument `0x06`, the
/// record's `bucket_policy_generation` and its `S` stripes, advanced together.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: the scope is not `BucketAdmin` with operation `PutBucketPolicy` or `DeleteBucketPolicy`,
///   before anything is read.
/// - `MD_BOUND_EXCEEDED`: an empty document or one over [`MAX_POLICY_DOCUMENT`], before anything is read.
/// - `ERR_CONCEALED_NOT_FOUND`: no `Active` bucket of this ID in the scope's namespace.
/// - `MD_CONFLICT`, `MD_AMBIGUOUS_COMMIT` with the `CommitId`, or the store's failure class.
pub async fn put_bucket_policy<A>(
    authority: &A,
    req: &PutBucketPolicyRequest<'_>,
) -> Result<CommitOutcome, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
{
    if check_scope(req.scope, OP_PUT_BUCKET_POLICY).is_err() {
        check_scope(req.scope, OP_DELETE_BUCKET_POLICY)?;
    }
    if req.document.is_empty() || req.document.len() > MAX_POLICY_DOCUMENT {
        return Err(refuse(md::MD_BOUND_EXCEEDED));
    }
    let mut txn = authority
        .begin(req.scope, TxnOptions::publication(req.scope.deadline()))
        .await?;
    match stage_put_policy(&mut txn, req).await {
        // D37 K1: a bucket operation publishes no object; its marker stays at `0x16 commit_id`
        Ok(m) => commit_placed(txn, MarkerPut::standalone, m).await,
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

/// A bucket versioning write (S4.6 slice 1): the bucket and the requested state. The state is the versioning
/// provider's to admit (operator directive, 3 November 2026: S3-visible versioning is a SEAM-16 provider); core only
/// stores the `BucketRecord` field the admission decided.
pub struct PutBucketVersioningRequest<'a> {
    /// `MetadataScope::for_bucket_admin` of the kernel-minted context; its deadline bounds the transaction.
    pub scope: &'a MetadataScope,
    /// The bucket, resolved in the scope's namespace.
    pub bucket: BucketId,
    /// [`Versioning::Enabled`] or [`Versioning::Suspended`]; any other value is refused before anything is read.
    pub to: Versioning,
    /// The storage-minted commit identity the publication marker carries.
    pub commit_id: CommitId,
}

/// The provider's admission of one versioning change, `(from, to, lock_enabled)`, run inside the transaction against
/// the record read for update, so the decision and the write see the same state. `lock_enabled` is the record's field
/// 64 presence (S4.6 Object Lock slice 2: presence only, never the bytes), so the caller refuses a Suspend of a
/// lock-enabled bucket before anything is written; [`keeps_lock`] and R14 stay the store's backstop.
pub type AdmitVersioning<'a> =
    &'a (dyn Fn(Versioning, Versioning, bool) -> Result<(), MdError> + Sync);

async fn stage_put_versioning<T: BucketAdminTxn>(
    txn: &mut T,
    req: &PutBucketVersioningRequest<'_>,
    admit: AdmitVersioning<'_>,
) -> Result<PublicationMarker, MdError> {
    let record_key = BucketRecordKey { bucket: req.bucket };
    // SEAM-03 INV-MD-02: the key derives from the scope, so another namespace's bucket of this ID is concealed; read
    // for update, so two versioning writes of one bucket conflict instead of both admitting against the same state
    let Some(current) = txn.get_for_update::<BucketRecord>(&record_key).await? else {
        return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
    };
    if current.record.state != BucketState::Active as i32 {
        return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
    }
    let from = Versioning::try_from(current.record.versioning)
        .map_err(|_| integrity("the bucket record's versioning is not a known state"))?;
    admit(from, req.to, current.record.lock_enabled())?;
    // S4.6 slice 2 (the F5 race): the change advances the bucket's policy generation and every one of its S stripes,
    // as a policy write does. An object DELETE decided on the old state at its snapshot locks its key's stripe and finds
    // it newer, so it conflicts and decides again; one that locked first makes this commit wait. The lb's policy view
    // (cached by generation) is invalidated with it, so its GetBucketVersioning answer follows the change
    let next = current
        .record
        .bucket_policy_generation
        .checked_add(1)
        .ok_or_else(|| integrity("the bucket policy generation is exhausted"))?;
    let mut record = current.record.clone();
    record.versioning = req.to as i32;
    record.bucket_policy_generation = next;
    keeps_lock(&current.record, &record)?;
    // BucketContext carries no versioning input, so the record and its stripes change (R16 holds: 0x03 is the write)
    txn.put_if_revision(&record_key, &record, Some(current.revision))?;
    // SEAM-03 INV-MD-16: every one of the bucket's S stripes carries its one policy generation
    for stripe in 0..STRIPES {
        txn.put(
            &PolicyStripeKey {
                scope: StripeScope::Bucket(req.bucket),
                stripe,
            },
            &PolicyStripe {
                policy_generation: next,
            },
        )?;
    }
    Ok(marker(req.bucket, req.commit_id))
}

/// Sets a bucket's versioning state in one guarded transaction (S4.6 slice 1), after `admit` (the versioning
/// provider's decision) accepts the change from the record's current state.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: the scope is not `BucketAdmin` with operation `PutBucketVersioning`, before anything is read.
/// - `MD_BOUND_EXCEEDED`: `to` is neither Enabled nor Suspended, before anything is read.
/// - `ERR_CONCEALED_NOT_FOUND`: no `Active` bucket of this ID in the scope's namespace.
/// - `admit`'s refusal, with nothing written.
/// - `MD_CONFLICT`, `MD_AMBIGUOUS_COMMIT` with the `CommitId`, or the store's failure class.
pub async fn put_bucket_versioning<A>(
    authority: &A,
    req: &PutBucketVersioningRequest<'_>,
    admit: AdmitVersioning<'_>,
) -> Result<CommitOutcome, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
{
    check_scope(req.scope, OP_PUT_BUCKET_VERSIONING)?;
    if !matches!(req.to, Versioning::Enabled | Versioning::Suspended) {
        return Err(refuse(md::MD_BOUND_EXCEEDED));
    }
    let mut txn = authority
        .begin(req.scope, TxnOptions::publication(req.scope.deadline()))
        .await?;
    match stage_put_versioning(&mut txn, req, admit).await {
        // D37 K1: a bucket operation publishes no object; its marker stays at `0x16 commit_id`
        Ok(m) => commit_placed(txn, MarkerPut::standalone, m).await,
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

/// q143 PR 3 (SEAM-03 owners nv-stx and nv-stx5, 17 November 2026): one bucket's "requires whole SHA-256" setting
/// (BucketRecord field 12), as `metadata.bucket_integrity.update` asks it.
pub struct PutBucketIntegrityRequest<'a> {
    /// `MetadataScope::for_bucket_integrity` of the kernel's grant: self-marked, its actor `idem.actor`.
    pub scope: &'a MetadataScope,
    /// The bucket, resolved in the scope's namespace (another namespace's is concealed).
    pub bucket: BucketId,
    /// The asked state.
    pub require_whole_sha256: bool,
    /// The route's `If-Match`: the `bucket_policy_generation` the caller read.
    pub if_match: u64,
    /// The dispatch's attribution and replay binding (fields 4, 9 and 14).
    pub idem: &'a crate::namespace_profile::ProfileIdempotency,
}

/// One bucket's integrity view: the setting and the `bucket_policy_generation` its ETag names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BucketIntegrity {
    /// The bucket.
    pub bucket: BucketId,
    /// BucketRecord field 12.
    pub require_whole_sha256: bool,
    /// The record's `bucket_policy_generation` (>= 1): the route's revision.
    pub generation: u64,
}

/// A committed (or replayed) integrity write: the view after it and where its T1 audit row sits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BucketIntegrityWritten {
    /// The view the write left (for a replay: the generation the first request committed and the asked state).
    pub view: BucketIntegrity,
    /// The audit row's outbox position.
    pub audit: nv_stx_metadata::authority::OutboxPosition,
    /// The audit event's SEAM-18 event ID.
    pub audit_event_id: [u8; 16],
    /// `true`: a replay under the same key and digest; nothing was written now.
    pub replayed: bool,
    /// `false`: the bucket was already in the asked state; the record, its generation and its stripes are untouched.
    pub changed: bool,
}

/// The bucket's Active record, read for update under the scope's namespace (shared by the read and the write, each
/// after its owner check).
async fn integrity_record<T: BucketAdminTxn>(
    txn: &mut T,
    bucket: BucketId,
) -> Result<nv_stx_metadata::authority::Versioned<BucketRecord>, MdError> {
    // SEAM-03 INV-MD-02: the key derives from the scope, so another namespace's bucket of this ID is concealed exactly
    // like one that does not exist; SEAM-03 INV-MD-05: the value's owner stamp is checked by the read itself
    let Some(current) = txn
        .get_for_update::<BucketRecord>(&BucketRecordKey { bucket })
        .await?
    else {
        return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
    };
    if current.record.state != BucketState::Active as i32 {
        return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
    }
    Ok(current)
}

/// Checks the scope a bucket-integrity read or write runs under: `BucketIntegrityAdmin`, self-marked, acting as
/// `actor`, with a session generation.
fn integrity_scope(
    scope: &MetadataScope,
    actor: &PrincipalId,
    principal_state_generation: u64,
) -> Result<(), MdError> {
    // SEAM-03 INV-MD-02: only the grant's scope, with its own reconcile identity and the dispatch's actor
    if scope.purpose() != ScopePurpose::BucketIntegrityAdmin
        || scope.self_marked_commit().is_none()
        || scope.profile_actor() != Some(actor)
    {
        return Err(refuse(md::MD_SCOPE_VIOLATION));
    }
    // SEAM-14 INV-AUZ-62: the owner check needs the generation the session was verified at; 0 names none
    if principal_state_generation == 0 {
        return Err(refuse(err::ERR_MALFORMED_MESSAGE));
    }
    Ok(())
}

/// The integrity write's reads and writes in `txn`, nothing committed (q143 PR 3; shaped as [`stage_put_versioning`]).
async fn stage_put_integrity<T: BucketAdminTxn, F: crate::namespace_profile::ProfileAudit>(
    txn: &mut T,
    req: &PutBucketIntegrityRequest<'_>,
    audit: F,
) -> Result<BucketIntegrityWritten, MdError> {
    use nv_stx_metadata::authority::IdempotencyRecordKey;
    use nv_stx_metadata::records::idempotency::{IdempotencyRecord, idem_key_of};
    let idem = req.idem;
    // SEAM-14 INV-AUZ-62: owner-only, the tenant's Active root at the session's generation, first, in this transaction
    crate::namespace_profile::owner_check_as(
        txn,
        req.scope,
        idem.actor,
        idem.principal_state_generation,
    )
    .await?;
    let key = IdempotencyRecordKey {
        actor_id: *idem.actor.as_bytes(),
        idem_key: idem_key_of(&idem.key_fingerprint),
    };
    // SEAM-20 INV-ERR-24: a key already used answers its first outcome, or refuses a changed request, before anything is
    // written
    if let Some(prior) = txn.get::<IdempotencyRecord>(&key).await? {
        let r = prior.record;
        if r.binding_digest.as_slice() != idem.binding_digest {
            return Err(refuse(err::ERR_IDEMPOTENCY_KEY_REUSED));
        }
        let (Some(generation), Ok(audit_event_id), Ok(partition)) = (
            r.etag_revision,
            <[u8; 16]>::try_from(r.audit_event_id.as_slice()),
            u16::try_from(r.audit_partition),
        ) else {
            return Err(integrity("idempotency record names no outcome"));
        };
        return Ok(BucketIntegrityWritten {
            view: BucketIntegrity {
                bucket: req.bucket,
                require_whole_sha256: req.require_whole_sha256,
                generation,
            },
            audit: nv_stx_metadata::authority::OutboxPosition {
                partition,
                commit_order: r.audit_commit_order,
            },
            audit_event_id,
            replayed: true,
            changed: false,
        });
    }
    let current = integrity_record(txn, req.bucket).await?;
    let from = current.record.bucket_policy_generation;
    // SEAM-17 INV-MGT-11: the If-Match names the generation this transaction read, or nothing is written
    if from != req.if_match {
        return Err(refuse(err::ERR_REVISION_CONFLICT));
    }
    let changed = current.record.require_whole_sha256 != req.require_whole_sha256;
    let to = if changed {
        // the change advances the bucket's policy generation and every one of its S stripes, as a versioning or policy
        // write does: nv-stx-lb's policy view (cached by generation) is invalidated with it, so its next PUT into the
        // bucket reads the new setting
        let next = from
            .checked_add(1)
            .ok_or_else(|| integrity("the bucket policy generation is exhausted"))?;
        let mut record = current.record.clone();
        // SEAM-03 INV-MD-38: field 12 is written only when true; a clear removes it (prost omits a false bool), so the
        // cleared body is byte-identical to one before the field
        record.require_whole_sha256 = req.require_whole_sha256;
        record.bucket_policy_generation = next;
        keeps_lock(&current.record, &record)?;
        txn.put_if_revision(
            &BucketRecordKey { bucket: req.bucket },
            &record,
            Some(current.revision),
        )?;
        // SEAM-03 INV-MD-16: every one of the bucket's S stripes carries its one policy generation
        for stripe in 0..STRIPES {
            txn.put(
                &PolicyStripeKey {
                    scope: StripeScope::Bucket(req.bucket),
                    stripe,
                },
                &PolicyStripe {
                    policy_generation: next,
                },
            )?;
        }
        next
    } else {
        // (nv-stx's condition (c)) already in the asked state: the record, its generation and its stripes stay as they
        // are; only the request's own audit row and idempotency record are written, so the 2xx carries its audit
        // reference (SEAM-17 INV-MGT-12)
        from
    };
    // SEAM-18 INV-TEL-02: the request's T1 audit row commits with it or not at all
    let (draft, audit_event_id) = audit(from, to)?;
    let at = txn.emit(draft).await?;
    let commit = req
        .scope
        .self_marked_commit()
        .ok_or_else(|| refuse(md::MD_SCOPE_VIOLATION))?;
    // SEAM-20 INV-ERR-24: the outcome's idempotency record, in the same transaction, insert-if-absent
    txn.put_if_revision(
        &key,
        &IdempotencyRecord {
            actor_id: idem.actor.as_bytes().to_vec(),
            key_fingerprint: idem.key_fingerprint.to_vec(),
            binding_digest: idem.binding_digest.to_vec(),
            operation: idem.operation.clone(),
            status: 200,
            etag_revision: Some(to),
            commit_id: commit.as_bytes().to_vec(),
            audit_event_id: audit_event_id.to_vec(),
            audit_partition: u32::from(at.partition),
            audit_commit_order: at.commit_order,
            committed_unix_ms: idem.committed_unix_ms,
            resource_id: req.bucket.as_bytes().to_vec(),
            answer: Vec::new(),
        },
        None,
    )?;
    Ok(BucketIntegrityWritten {
        view: BucketIntegrity {
            bucket: req.bucket,
            require_whole_sha256: req.require_whole_sha256,
            generation: to,
        },
        audit: at,
        audit_event_id,
        replayed: false,
        changed,
    })
}

/// Sets or clears one bucket's "requires whole SHA-256" setting (BucketRecord field 12) in one guarded transaction
/// (q143 PR 3; the SEAM-03 owners' conditions): the owner check, then the actor's idempotency record (a replay answers
/// the first outcome), then the bucket's record read for update under the scope's namespace and its
/// `bucket_policy_generation` compared with `if_match`. A change rewrites the record by compare-and-set with
/// `bucket_policy_generation + 1` and puts every bucket PolicyStripe at it; a request for the state the bucket is
/// already in writes neither and bumps nothing. Either way the request's T1 audit row (`audit(from, to)`) and its
/// idempotency record commit in the same transaction. Clearing the flag rewrites no object: an object keeps whatever
/// checksum it stored.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a self-marked `BucketIntegrityAdmin` scope acting as `idem.actor`; nothing read.
/// - `ERR_MALFORMED_MESSAGE`: a `principal_state_generation` of 0; nothing read.
/// - `AUZ_DENIED`: the owner check failed; nothing written.
/// - `ERR_IDEMPOTENCY_KEY_REUSED`: the key holds another binding digest; nothing written.
/// - `ERR_CONCEALED_NOT_FOUND`: no `Active` bucket of this ID in the scope's namespace; nothing written.
/// - `ERR_REVISION_CONFLICT`: `if_match` is not the record's generation; nothing written.
/// - the audit closure's refusal; `MD_CONFLICT`, `MD_AMBIGUOUS_COMMIT` with the scope's CommitId, or the store's class.
pub async fn put_bucket_integrity<A, F>(
    authority: &A,
    req: &PutBucketIntegrityRequest<'_>,
    audit: F,
) -> Result<BucketIntegrityWritten, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
    F: crate::namespace_profile::ProfileAudit,
{
    integrity_scope(
        req.scope,
        &req.idem.actor,
        req.idem.principal_state_generation,
    )?;
    let mut txn = authority
        .begin(req.scope, TxnOptions::publication(req.scope.deadline()))
        .await?;
    match stage_put_integrity(&mut txn, req, audit).await {
        // the commit is self-marked (the scope's CommitId): no marker row
        Ok(w) if !w.replayed => txn.commit(None).await.map(|_| w),
        // a replay wrote nothing: the transaction is let go
        Ok(w) => {
            let _ = txn.rollback().await;
            Ok(w)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

/// Reads one bucket's integrity view (q143 PR 3; `metadata.bucket_integrity.get`): the owner check, then the bucket's
/// Active record under the scope's namespace. Writes nothing.
///
/// # Errors
/// As [`put_bucket_integrity`]'s scope, owner and concealment refusals, or the store's class.
pub async fn get_bucket_integrity<A>(
    authority: &A,
    scope: &MetadataScope,
    bucket: BucketId,
    actor: PrincipalId,
    principal_state_generation: u64,
) -> Result<BucketIntegrity, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
{
    integrity_scope(scope, &actor, principal_state_generation)?;
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    // SEAM-14 INV-AUZ-62: owner-only, first, as the write's
    let read = match crate::namespace_profile::owner_check_as(
        &mut txn,
        scope,
        actor,
        principal_state_generation,
    )
    .await
    {
        Ok(()) => integrity_record(&mut txn, bucket).await,
        Err(e) => Err(e),
    };
    let _ = txn.rollback().await;
    let current = read?;
    Ok(BucketIntegrity {
        bucket,
        require_whole_sha256: current.record.require_whole_sha256,
        generation: current.record.bucket_policy_generation,
    })
}

/// A PutObjectLockConfiguration's metadata (S4.6 Object Lock slice 2), under a `BucketAdmin` scope of that operation.
#[derive(Debug)]
pub struct PutLockConfigRequest<'a> {
    /// `MetadataScope::for_bucket_admin` of the kernel-minted context; its deadline bounds the transaction.
    pub scope: &'a MetadataScope,
    /// The bucket, resolved in the scope's namespace.
    pub bucket: BucketId,
    /// The storage-minted commit identity the publication marker and the event carry.
    pub commit_id: CommitId,
    /// The event's storage-minted ID.
    pub event_id: OutboxEventId,
    /// The event's advisory time.
    pub time_ns: i64,
    /// The request's trace ID, if any.
    pub trace_id: Option<[u8; 16]>,
}

/// What the caller decides for one configuration write, from the bucket's field 64 (empty: absent) and versioning as
/// read for update in the writing transaction: the new field 64 and the event's payload (the version-lifecycle
/// provider's admission and encoding, SEAM-16; SEAM-06's payload). A refusal is returned unchanged, with nothing
/// written.
pub type DecideLockConfig<'a> =
    &'a (dyn Fn(&[u8], Versioning) -> Result<(Vec<u8>, Vec<u8>), MdError> + Sync);

async fn stage_put_lock_config<T: BucketAdminTxn>(
    txn: &mut T,
    req: &PutLockConfigRequest<'_>,
    decide: DecideLockConfig<'_>,
) -> Result<PublicationMarker, MdError> {
    let record_key = BucketRecordKey { bucket: req.bucket };
    // SEAM-03 INV-MD-02: the key derives from the scope, so another namespace's bucket of this ID is concealed; read
    // for update, so a configuration write and a versioning write of one bucket conflict instead of both deciding on
    // the same state
    let Some(current) = txn.get_for_update::<BucketRecord>(&record_key).await? else {
        return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
    };
    if current.record.state != BucketState::Active as i32 {
        return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
    }
    let versioning = Versioning::try_from(current.record.versioning)
        .map_err(|_| integrity("the bucket record's versioning is not a known state"))?;
    let (attachment, payload) = decide(&current.record.provider_attachment, versioning)?;
    // SEAM-03 INV-MD-38: Object Lock is never turned off; a decision with no attachment is a wiring fault
    if attachment.is_empty() {
        return Err(integrity(
            "an Object Lock configuration write carries no attachment",
        ));
    }
    // Owner ruling D1 (nv-stx-8c, final with nv-stx5): only 0x03 changes. No bucket_generation or policy generation
    // moves and no stripe is written: the lb never sees field 64, and SEAM-05 G11 reads 0x03 inside the publication
    // transaction, which is the fence against a PUT decided under the old configuration
    let mut record = current.record.clone();
    record.provider_attachment = attachment;
    keeps_lock(&current.record, &record)?;
    // SEAM-03 INV-MD-38: R5 and R14 (field 64 present => versioning Enabled) on the write, before it is queued
    record.check()?;
    txn.put_if_revision(&record_key, &record, Some(current.revision))?;
    let write = LockConfigWrite {
        attachment: &record.provider_attachment,
        payload: &payload,
        event_id: req.event_id,
        time_ns: req.time_ns,
        trace_id: req.trace_id,
    };
    // nv-stx-8c condition 2: the `bucket.config-changed` event commits with the 0x03 rewrite, last before the commit
    txn.emit(config_changed(req.scope, req.commit_id, &write))
        .await?;
    Ok(marker(req.bucket, req.commit_id))
}

/// Writes a bucket's Object Lock configuration (BucketRecord field 64) in one guarded transaction (S4.6 Object Lock
/// slice 2): the record read for update, `decide` (the provider's admission and new bytes, against that record), the
/// record rewritten with the new field 64 by CAS on its revision, and the `bucket.config-changed` event, committed
/// together under the request's `CommitId`.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: the scope is not `BucketAdmin` with operation `PutObjectLockConfiguration`, before anything
///   is read.
/// - `ERR_CONCEALED_NOT_FOUND`: no `Active` bucket of this ID in the scope's namespace.
/// - `decide`'s refusal (`LK_OBJECT_LOCK_NOT_ENABLED` for a bucket whose versioning is not Enabled), nothing written.
/// - `MD_VALUE_MALFORMED`: an empty or malformed attachment, or one the record's rules refuse.
/// - `MD_CONFLICT`, `MD_AMBIGUOUS_COMMIT` with the `CommitId`, or the store's failure class.
pub async fn put_bucket_lock_config<A>(
    authority: &A,
    req: &PutLockConfigRequest<'_>,
    decide: DecideLockConfig<'_>,
) -> Result<CommitOutcome, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
{
    check_scope(req.scope, OP_PUT_OBJECT_LOCK_CONFIGURATION)?;
    let mut txn = authority
        .begin(req.scope, TxnOptions::publication(req.scope.deadline()))
        .await?;
    match stage_put_lock_config(&mut txn, req, decide).await {
        // D37 K1: a bucket operation publishes no object; its marker stays at `0x16 commit_id`
        Ok(m) => commit_placed(txn, MarkerPut::standalone, m).await,
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

/// Reads a bucket's Object Lock configuration (S4.6 Object Lock slice 2): its BucketRecord field 64, empty when absent
/// (the bucket is not lock-enabled). Nothing is written; the transaction is rolled back.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: the scope is not `BucketAdmin` with operation `GetObjectLockConfiguration`, before anything
///   is read.
/// - `ERR_CONCEALED_NOT_FOUND`: no `Active` bucket of this ID in the scope's namespace.
/// - The store's failure class or the decoder's (never an empty answer in place of a failure, INV-MD-19).
pub async fn get_bucket_lock_config<A>(
    authority: &A,
    scope: &MetadataScope,
    bucket: BucketId,
) -> Result<Vec<u8>, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
{
    check_scope(scope, OP_GET_OBJECT_LOCK_CONFIGURATION)?;
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let read = txn.get::<BucketRecord>(&BucketRecordKey { bucket }).await;
    let _ = txn.rollback().await;
    // SEAM-03 INV-MD-02: another namespace's bucket of this ID is absent here, concealed as one that does not exist
    match read? {
        Some(r) if r.record.state == BucketState::Active as i32 => Ok(r.record.provider_attachment),
        _ => Err(refuse(err::ERR_CONCEALED_NOT_FOUND)),
    }
}

/// A CreateDestinationGrant's metadata (WP-D2-05 task 2 PR-2; SEAM-14 §3.16), under a `BucketAdmin` scope of that
/// operation. The grant is the scope's principal's (`granted_by`) and names the bucket of the kernel-minted context,
/// never a bucket of the request.
#[derive(Debug)]
pub struct CreateDestinationGrantRequest<'a> {
    /// `MetadataScope::for_bucket_admin` of the kernel-minted context; its principal is the grantor and its deadline
    /// bounds the transaction.
    pub scope: &'a MetadataScope,
    /// The context's bucket (the verified token's target), resolved in the scope's namespace.
    pub bucket: BucketId,
    /// The new grant's ID, storage-minted.
    pub grant: DestinationGrantId,
    /// The extension release the grant names.
    pub release_digest: [u8; 32],
    /// (S4.25) The grant also names `nvstx:mutation.delete`, so the release's jobs may propose deletes in the bucket;
    /// false for a write-only grant (`nvstx:derived.create` alone).
    pub allow_delete: bool,
    /// The creation time in Unix milliseconds (the caller's bed clock), at least 1.
    pub created_ms: u64,
    /// The storage-minted commit identity the publication marker carries.
    pub commit_id: CommitId,
    /// (S3.9 1b) The source bucket the grant names (field 14), resolved by nv-stx-lb in the scope's namespace;
    /// `None` for none. It must be an `Active` bucket of the scope's namespace, read in this transaction.
    pub source_bucket: Option<BucketId>,
    /// (S3.9 1b) The grantee the grant names (field 15); `None` for none. Required when `source_bucket` names another
    /// bucket than `bucket`; it must be an Active member of the scope's namespace (its principal mirror), read in this
    /// transaction.
    pub grantee: Option<PrincipalId>,
}

/// A RevokeDestinationGrant's metadata (WP-D2-05 task 2 PR-2), under a `BucketAdmin` scope of that operation.
#[derive(Debug)]
pub struct RevokeDestinationGrantRequest<'a> {
    /// `MetadataScope::for_bucket_admin` of the kernel-minted context; its deadline bounds the transaction.
    pub scope: &'a MetadataScope,
    /// The context's bucket: a grant of another bucket is concealed as absent.
    pub bucket: BucketId,
    /// The grant to revoke.
    pub grant: DestinationGrantId,
    /// The revoke time in Unix milliseconds (the caller's bed clock); the stored `revoked_ms` is never before the
    /// grant's `created_ms`.
    pub now_ms: u64,
    /// The storage-minted commit identity the publication marker carries.
    pub commit_id: CommitId,
}

/// The fields of a new DestinationGrant ([`new_grant_body`]).
pub(crate) struct NewGrant {
    pub(crate) grant: DestinationGrantId,
    pub(crate) bucket: BucketId,
    pub(crate) release_digest: [u8; 32],
    pub(crate) allow_delete: bool,
    pub(crate) granted_by: PrincipalId,
    pub(crate) created_ms: u64,
    pub(crate) source_bucket: Option<BucketId>,
    pub(crate) grantee: Option<PrincipalId>,
}

/// The body a new grant is written with: `Active`, generation 1, no expiry, no binding, action
/// `nvstx:derived.create` (and `nvstx:mutation.delete` when `allow_delete`), checked by its own rules. The create's one
/// constructor; the bed grant seed (`bed_source::seed_grant`) uses it too.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a body its own rules refuse.
pub(crate) fn new_grant_body(n: &NewGrant) -> Result<DestinationGrant, MdError> {
    // S4.25: a write-only grant never names the delete action; the owner opts in per grant
    let mut actions = vec![ACTION_DERIVED_CREATE.to_owned()];
    if n.allow_delete {
        actions.push(ACTION_MUTATION_DELETE.to_owned());
    }
    let grant = DestinationGrant {
        grant_id: n.grant.as_bytes().to_vec(),
        bucket: n.bucket.as_bytes().to_vec(),
        release_digest: n.release_digest.to_vec(),
        binding_id: Vec::new(),
        binding_generation: 0,
        actions,
        granted_by: n.granted_by.as_bytes().to_vec(),
        created_ms: n.created_ms,
        expires_at_ms: 0,
        generation: 1,
        state: u32::from(GrantState::Active.code()),
        revoked_ms: 0,
        // S3.9 1b (nv-stx5 condition 3): written once at create, by ID; no update path writes either field
        source_bucket: n
            .source_bucket
            .map(|b| b.as_bytes().to_vec())
            .unwrap_or_default(),
        grantee: n.grantee.map(|p| p.as_bytes().to_vec()).unwrap_or_default(),
    };
    // SEAM-03 INV-MD-38: the body's own rules before it is queued (a writer never stores what a reader refuses)
    grant.check()?;
    Ok(grant)
}

async fn stage_create_grant<T: BucketAdminTxn>(
    txn: &mut T,
    req: &CreateDestinationGrantRequest<'_>,
) -> Result<PublicationMarker, MdError> {
    // SEAM-03 INV-MD-02: the key derives from the scope, so another namespace's bucket of this ID is concealed
    let Some(current) = txn
        .get::<BucketRecord>(&BucketRecordKey { bucket: req.bucket })
        .await?
    else {
        return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
    };
    if current.record.state != BucketState::Active as i32 {
        return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
    }
    // SEAM-03 INV-MD-02: the grantor is the context's principal; a scope with none never grants (S6.25 (F))
    let granted_by = req
        .scope
        .principal()
        .ok_or_else(|| refuse(md::MD_SCOPE_VIOLATION))?
        .principal;
    // SEAM-14 INV-AUZ-36: (S3.9 1b, nv-stx7's pairing) a grant naming another source bucket names its grantee, refused
    // at issue before anything more is read (the body's check refuses it again)
    if req.source_bucket.is_some_and(|s| s != req.bucket) && req.grantee.is_none() {
        return Err(refuse(md::MD_VALUE_MALFORMED));
    }
    // SEAM-03 INV-MD-02: (S3.9 1b, nv-stx5 condition 2) the source bucket is an Active bucket of the SAME namespace,
    // read for update in the grant's own transaction (a concurrent delete conflicts); the key derives from the scope,
    // so another namespace's bucket of this ID is concealed exactly like one that does not exist
    if let Some(source) = req.source_bucket.filter(|s| *s != req.bucket) {
        let live = txn
            .get_for_update::<BucketRecord>(&BucketRecordKey { bucket: source })
            .await?
            .is_some_and(|r| r.record.state == BucketState::Active as i32);
        if !live {
            tracing::info!(
                "destination grant refused: the source bucket is not a bucket of this namespace"
            );
            return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
        }
    }
    // SEAM-14 INV-AUZ-41: (S3.9 1b, nv-stx7) the grantee is an ACTIVE member of this namespace at issue: its principal
    // mirror, read for update (a concurrent disable conflicts); an absent, inactive or foreign mirror is one concealed
    // answer, so no principal can be probed
    if let Some(grantee) = req.grantee {
        let member = txn
            .get_for_update::<PrincipalMirror>(&PrincipalMirrorKey { principal: grantee })
            .await?
            .is_some_and(|m| {
                m.record.principal_id.as_slice() == grantee.as_bytes().as_slice()
                    && matches!(m.record.membership_active(), Ok(true))
            });
        if !member {
            tracing::info!(
                "destination grant refused: the grantee is not an active member of this namespace"
            );
            return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
        }
    }
    let grant = new_grant_body(&NewGrant {
        grant: req.grant,
        // SEAM-14 INV-AUZ-36: the grant names the context's bucket, never a bucket the request names
        bucket: req.bucket,
        release_digest: req.release_digest,
        allow_delete: req.allow_delete,
        granted_by,
        created_ms: req.created_ms,
        source_bucket: req.source_bucket,
        grantee: req.grantee,
    })?;
    // SEAM-03 INV-MD-16: insert-if-absent, so a reused grant ID conflicts instead of overwriting
    txn.put_if_revision(&DestinationGrantKey { grant: req.grant }, &grant, None)?;
    Ok(marker(req.bucket, req.commit_id))
}

/// Writes one new DestinationGrant `0x44` in one guarded transaction (WP-D2-05 task 2 PR-2): `Active`, generation 1,
/// action `nvstx:derived.create` (and `nvstx:mutation.delete` when `allow_delete`, S4.25), no expiry, no binding,
/// granted by the scope's principal, for the request's bucket of the scope's namespace.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: the scope is not `BucketAdmin` with operation `CreateDestinationGrant`, before anything is
///   read.
/// - `ERR_CONCEALED_NOT_FOUND`: no `Active` bucket of this ID in the scope's namespace; (S3.9 1b) no `Active` source
///   bucket of that ID there, or a grantee that is not an Active member of the namespace, nothing written.
/// - `MD_VALUE_MALFORMED`: a body its own rules refuse (an all-zero digest, `created_ms` 0; (S3.9 1b) another source
///   bucket with no grantee), nothing written.
/// - `MD_CONFLICT` (a reused grant ID), `MD_AMBIGUOUS_COMMIT` with the `CommitId`, or the store's failure class.
pub async fn create_destination_grant<A>(
    authority: &A,
    req: &CreateDestinationGrantRequest<'_>,
) -> Result<CommitOutcome, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
{
    check_scope(req.scope, OP_CREATE_DESTINATION_GRANT)?;
    let mut txn = authority
        .begin(req.scope, TxnOptions::publication(req.scope.deadline()))
        .await?;
    match stage_create_grant(&mut txn, req).await {
        // D37 K1: a bucket operation publishes no object; its marker stays at `0x16 commit_id`
        Ok(m) => commit_placed(txn, MarkerPut::standalone, m).await,
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

/// The revoke's reads and writes in `txn`; `None` for a grant already revoked (nothing queued).
async fn stage_revoke_grant<T: BucketAdminTxn>(
    txn: &mut T,
    req: &RevokeDestinationGrantRequest<'_>,
) -> Result<Option<PublicationMarker>, MdError> {
    let key = DestinationGrantKey { grant: req.grant };
    // SEAM-03 INV-MD-02: the key derives from the scope, so another namespace's grant of this ID is absent here; read
    // for update, so two revokes of one grant conflict instead of both advancing from the same generation
    let Some(current) = txn.get_for_update::<DestinationGrant>(&key).await? else {
        return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
    };
    // SEAM-14 INV-AUZ-36: a grant of another bucket of the namespace is concealed exactly like an absent one, so a
    // bucket owner never learns of, or revokes, a grant on a bucket that is not theirs
    if current.record.bucket.as_slice() != req.bucket.as_bytes() {
        return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
    }
    match current.record.grant_state() {
        // idempotent: a revoked grant stays revoked, with nothing written
        Some(GrantState::Revoked) => return Ok(None),
        Some(GrantState::Active) => {}
        None => return Err(integrity("a stored grant has no known state")),
    }
    let mut revoked = current.record.clone();
    revoked.state = u32::from(GrantState::Revoked.code());
    revoked.revoked_ms = req.now_ms.max(revoked.created_ms);
    revoked.generation = revoked
        .generation
        .checked_add(1)
        .ok_or_else(|| integrity("the grant generation is exhausted"))?;
    revoked.check()?;
    txn.put_if_revision(&key, &revoked, Some(current.revision))?;
    Ok(Some(marker(req.bucket, req.commit_id)))
}

/// Revokes one DestinationGrant `0x44` of the request's bucket in one guarded transaction (WP-D2-05 task 2 PR-2):
/// `Revoked`, `revoked_ms` set, generation advanced. A grant already revoked is `Ok(None)` with nothing written.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: the scope is not `BucketAdmin` with operation `RevokeDestinationGrant`, before anything is
///   read.
/// - `ERR_CONCEALED_NOT_FOUND`: no grant of this ID in the scope's namespace, or one of another bucket.
/// - `MD_CONFLICT` (a concurrent revoke; the caller owns the one retry layer, as for every bucket-admin write),
///   `MD_AMBIGUOUS_COMMIT` with the `CommitId`, or the store's failure class.
pub async fn revoke_destination_grant<A>(
    authority: &A,
    req: &RevokeDestinationGrantRequest<'_>,
) -> Result<Option<CommitOutcome>, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
{
    check_scope(req.scope, OP_REVOKE_DESTINATION_GRANT)?;
    let mut txn = authority
        .begin(req.scope, TxnOptions::publication(req.scope.deadline()))
        .await?;
    match stage_revoke_grant(&mut txn, req).await {
        // D37 K1: a bucket operation publishes no object; its marker stays at `0x16 commit_id`
        Ok(Some(m)) => commit_placed(txn, MarkerPut::standalone, m).await.map(Some),
        Ok(None) => {
            let _ = txn.rollback().await;
            Ok(None)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

/// Creates a bucket's metadata in one guarded transaction (SEAM-03 0.32 §3.6.1).
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: the scope is not `BucketAdmin` with operation `CreateBucket`, before anything is read.
/// - `DM_INVALID_NAME`: the name breaks SEAM-02 §3.3, before anything is read.
/// - `MD_BUCKET_OWNED` / `MD_BUCKET_EXISTS`: the name is already a bucket of the caller / of another owner.
/// - `MD_CONFLICT`: a concurrent create of the name, or a reused bucket ID.
/// - `MD_AMBIGUOUS_COMMIT` with the `CommitId`, or the store's failure class.
pub async fn create_bucket<A>(
    authority: &A,
    req: &CreateBucketRequest<'_>,
) -> Result<CommitOutcome, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
{
    check_scope(req.scope, OP_CREATE_BUCKET)?;
    // SEAM-02 INV-DM-04: only a name the SEAM-02 rule admits ever forms a catalog key
    if !is_bucket_name(req.name) {
        return Err(refuse(dm::DM_INVALID_NAME));
    }
    let mut txn = authority
        .begin(req.scope, TxnOptions::publication(req.scope.deadline()))
        .await?;
    match stage_create(&mut txn, req).await {
        // D37 K1: a bucket operation publishes no object; its marker stays at `0x16 commit_id`
        Ok(m) => commit_placed(txn, MarkerPut::standalone, m).await,
        Err(e) => {
            // the stage's refusal wins; a failed rollback leaves locks to their TTL
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

/// Deletes a bucket's metadata in one guarded transaction (SEAM-03 0.32 §3.6.1): `Active` → `Deleting`, name freed.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: the scope is not `BucketAdmin` with operation `DeleteBucket`, before anything is read.
/// - `ERR_CONCEALED_NOT_FOUND`: no `Active` bucket of this ID in the scope's namespace.
/// - `MD_BUCKET_NOT_EMPTY`: the bucket has an object head or a multipart upload; nothing is written.
/// - `MD_VALUE_MALFORMED`: the bucket's name entry is missing or names another bucket.
/// - `MD_CONFLICT`, `MD_AMBIGUOUS_COMMIT` with the `CommitId`, or the store's failure class.
pub async fn delete_bucket<A>(
    authority: &A,
    req: &DeleteBucketRequest<'_>,
) -> Result<CommitOutcome, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
{
    delete_bucket_fenced(authority, req, &[], None).await
}

/// [`delete_bucket`] fenced against the other storage nodes' one-sync windows (q90 Q3, XO ruling on review M2): the
/// same transaction first reads `others`' NodeWindow `0x1B` rows for update, and refuses with `MD_BUCKET_NOT_EMPTY`
/// (nothing written) when one lists the bucket. A node lists a bucket in a committed row before it stamps a PUT
/// there, so a PUT another node answers is either listed before this read (refused here), or its listing conflicts
/// with this transaction's lock, or it is stamped after this commit and sees the bucket `Deleting`: never an answered
/// PUT in a bucket this deletes. `others` empty is [`delete_bucket`].
///
/// S6.23 J1b: with `own` (this node), the same transaction also scans every NodeWindow row of the namespace and refuses
/// with `MD_BUCKET_NOT_EMPTY` when a row of any other node lists the bucket, whether or not that node is among
/// `others` (a joiner the bed's holders do not name yet); see [`scan_windows`]. `None` scans nothing (a start that keeps
/// no window).
///
/// # Errors
/// As [`delete_bucket`]; `MD_BUCKET_NOT_EMPTY` also when another node's row lists the bucket; `MD_BOUND_EXCEEDED` past
/// the scan bound.
pub async fn delete_bucket_fenced<A>(
    authority: &A,
    req: &DeleteBucketRequest<'_>,
    others: &[nv_stx_types::id::NodeId],
    own: Option<nv_stx_types::id::NodeId>,
) -> Result<CommitOutcome, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
{
    delete_bucket_fenced_then(authority, req, others, own, async {}, async {}).await
}

/// S6.29-P4b: [`delete_bucket`] on a multi-holder product node (`own`, its service identity), fenced across the other
/// nodes in the delete's ONE transaction ([`scan_member_windows`]): the bucket record locked, the ClusterMembership
/// `0x22` record point-read locked, every NodeWindow row of the namespace read fresh, and a listing of the bucket by
/// another node that may hold an ack refuses it; then the delete's own reads and writes ([`delete_bucket`]'s). A lone
/// product node keeps no window and calls [`delete_bucket`] instead (no NodeWindow or `0x22` read).
///
/// # Errors
/// As [`delete_bucket`]; `MD_AUTHORITY_UNAVAILABLE` (retryable 503, nothing written) while another live node's row
/// lists the bucket; `MD_BOUND_EXCEEDED` past the scan bound; `MD_VALUE_MALFORMED` for a membership record or row that
/// does not decode; `ERR_UNSUPPORTED` from a transaction that cannot read the membership record.
pub async fn delete_bucket_member_fenced<A>(
    authority: &A,
    req: &DeleteBucketRequest<'_>,
    own: nv_stx_types::id::NodeId,
) -> Result<CommitOutcome, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
{
    check_scope(req.scope, OP_DELETE_BUCKET)?;
    let mut txn = authority
        .begin(req.scope, TxnOptions::publication(req.scope.deadline()))
        .await?;
    let staged = match scan_member_windows(&mut txn, req.bucket, own).await {
        Ok(()) => stage_delete(&mut txn, req).await,
        Err(e) => Err(e),
    };
    match staged {
        // D37 K1: a bucket operation publishes no object; its marker stays at `0x16 commit_id`
        Ok(m) => commit_placed(txn, MarkerPut::standalone, m).await,
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

/// [`delete_bucket_fenced`] that runs `racer` once its transaction has begun (its start timestamp taken) and before its
/// first read (CP-019's real TiKV test of S6.23 J1: a listing that adds the bucket after this transaction began and
/// commits before it must make it refuse or conflict, never commit `Deleting`). Test tooling only.
///
/// # Errors
/// As [`delete_bucket_fenced`].
#[cfg(feature = "test-doubles")]
pub async fn delete_bucket_fenced_racing<A>(
    authority: &A,
    req: &DeleteBucketRequest<'_>,
    others: &[nv_stx_types::id::NodeId],
    own: Option<nv_stx_types::id::NodeId>,
    racer: impl Future<Output = ()>,
) -> Result<CommitOutcome, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
{
    delete_bucket_fenced_then(authority, req, others, own, racer, async {}).await
}

/// [`delete_bucket_fenced`] that runs `racer` once its transaction has locked the bucket record and its fresh window
/// scan found no listing ([`scan_windows`]), and before it stages and commits (CP-019's real TiKV test of S6.23 J1a,
/// closing #2522 review M1: a listing that reads the bucket `Active` after the scan must never commit, because its
/// locking read meets this transaction's lock and then its write). Test tooling only.
///
/// # Errors
/// As [`delete_bucket_fenced`].
#[cfg(feature = "test-doubles")]
pub async fn delete_bucket_fenced_racing_after_scan<A>(
    authority: &A,
    req: &DeleteBucketRequest<'_>,
    others: &[nv_stx_types::id::NodeId],
    own: Option<nv_stx_types::id::NodeId>,
    racer: impl Future<Output = ()>,
) -> Result<CommitOutcome, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
{
    delete_bucket_fenced_then(authority, req, others, own, async {}, racer).await
}

async fn delete_bucket_fenced_then<A>(
    authority: &A,
    req: &DeleteBucketRequest<'_>,
    others: &[nv_stx_types::id::NodeId],
    own: Option<nv_stx_types::id::NodeId>,
    after_begin: impl Future<Output = ()>,
    after_scan: impl Future<Output = ()>,
) -> Result<CommitOutcome, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
{
    check_scope(req.scope, OP_DELETE_BUCKET)?;
    let mut txn = authority
        .begin(req.scope, TxnOptions::publication(req.scope.deadline()))
        .await?;
    after_begin.await;
    let mut staged = fence_windows(&mut txn, req.bucket, others).await;
    if let (Ok(()), Some(own)) = (&staged, own) {
        staged = scan_windows(&mut txn, req.bucket, own).await;
    }
    if staged.is_ok() {
        after_scan.await;
    }
    let staged = match staged {
        Ok(()) => stage_delete(&mut txn, req).await,
        Err(e) => Err(e),
    };
    match staged {
        // D37 K1: a bucket operation publishes no object; its marker stays at `0x16 commit_id`
        Ok(m) => commit_placed(txn, MarkerPut::standalone, m).await,
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

#[cfg(test)]
#[path = "bucket_admin_tests.rs"]
pub(crate) mod tests;
