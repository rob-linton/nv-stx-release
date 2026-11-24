//! D36 WP-D0-14 S2-min-a: CP-019's `MetadataAuthority`, the SEAM-03 §3.7a subset over the pinned TiKV client.
//!
//! - `begin` checks `TxnOptions` (INV-MD-08) and the scope's deadline, then opens a pessimistic TiKV transaction
//!   (SEAM-05 OD-IO-05).
//! - Keys come only from `RecordKey::encode` under the scope (INV-MD-02, -06). Every value is decoded with
//!   `decode_value`, which verifies the CRC and that the value's owner stamp equals the key header (INV-MD-03, -05),
//!   before any field is used. An ObjectHead body must carry `head_revision` equal to the header's revision (§3.6.11
//!   R8) on write and on read: the caller sets it to the revision the commit assigns (current + 1, or 1 if absent).
//! - Writes are buffered: the trait's `put` is synchronous. At `commit`, every buffered key is locked with
//!   `get_for_update`, and its expectation is checked against the stored revision. `MD_CONFLICT` refuses a mismatch.
//!   The new value is written with `record_revision = current + 1`, stamped with the scope as owner.
//! - A commit that writes needs a publication marker: in §3.7a only the marker gives a reconcile identity (SEAM-20
//!   INV-ERR-13). `commit(None)` with buffered writes is refused with `ERR_FEATURE_DISABLED` before anything is
//!   written; a read-only `commit(None)` is allowed.
//! - A publication marker is written in the same transaction, expected absent (INV-MD-60). After an ambiguous commit
//!   the kernel reconciles by reading the marker (SEAM-05). It never re-commits, and a marker that is already present
//!   is a conflict here.
//! - Errors: an undetermined commit is `MD_AMBIGUOUS_COMMIT`, with the commit ID when there is a marker. A lock or
//!   write conflict is `MD_CONFLICT`. A lost region, leader or transport is `MD_QUORUM_UNAVAILABLE` (INV-MD-18), never
//!   success, an empty answer or a local fallback (INV-MD-19).
//! - Guards: `HeadCondition` locks and compares the object head. `NamespaceEpoch` reads the NamespaceFence `0x0F`
//!   record (SEAM-06 `namespace-fence.v1`) as a snapshot read, never a lock, and refuses an absent, stale or inactive
//!   fence with `LK_NAMESPACE_EPOCH_STALE`. `NoWriterLock` locks the WriterLock `0x12` key in `apply`'s one batch and
//!   refuses a present record with `ERR_FEATURE_DISABLED` (WP-D0-13 task 5). `QuotaReservation` (SEAM-21 slice 2,
//!   SEAM-05 G10) reads the bucket-scope QuotaReservation `0x60` record locked and refuses an absent one with
//!   `ADM_RESERVATION_FENCED`. `RecordLive` (§3.15, S4.2 task 4) finds the record's grouped RecordDirectory `0x22`
//!   entry through its RecordOwner `0x2B` row, reads the entry locked and admits only a `Protected` entry at the
//!   expected live generation (`record_live`); anything else is `MD_CONFLICT`.
//!   `PolicyGuards` (S3.5 key-on item 7) accepts a set of `NsPolicy` (stripe), `BucketPolicy` and `PrincipalMirror`
//!   keys only: each key is built under the transaction's own namespace and its PolicyStripe `0x05` record is read
//!   locked in this transaction (`get_for_update`, so a concurrent bump conflicts), through the one guard read and
//!   comparison the lb's re-checks use (`lb_adapter::exec_reads::read_guard_set`, `lb_adapter::compare_guards`), with no
//!   stand-ins. A moved generation is `AUZ_POLICY_CHANGED` (the lb's `ResolveRead` code, OD-MD-32); a caller-named key
//!   with no record in this namespace (a bucket or principal of another namespace, deleted or invented) reaches
//!   nothing outside the scope and is `AUZ_POLICY_CHANGED` too, as the lb answers it; `expected_digest` must equal the SEAM-14 §3.12 digest (`nv_stx_auth::capability::
//!   guard_digest`) of the pairs as read, else `ERR_INTERNAL`. A set holding any other kind (`Folder`, `Credential`,
//!   the tenant, system and administrative mirrors) is refused whole with `ERR_FEATURE_DISABLED`, when declared. Every
//!   refusal comes before the commit, with nothing written. (key-on M2) Declared before the transaction's lock request,
//!   as `NoWriterLock` is, its keys join that request after the first key, so they are locked before the outbox
//!   partition head (OD-MD-06), and `apply` checks it from the values that request locked, before the commit request;
//!   declared after it, it is checked when declared.
//!   BindingGeneration and ProviderProfile need record bodies SEAM-03 does not register yet. They are refused with
//!   `ERR_FEATURE_DISABLED` (SEAM-20 OD-ERR-11), never accepted silently.
//! - `resolve` reads the head, then the version, for `Current` and `Null`. `Id(VersionToken)` needs SEAM-02's
//!   token-to-generation rule and is refused with `ERR_FEATURE_DISABLED`.
//! - `read_snapshot` (SEAM-03 0.24 §3.7b) opens one read-only TiKV snapshot at the caller's timestamp or one fresh
//!   TSO, through the same `snapshot_at` the LB adapter's `PolicyStateStore` uses; `crate::read_snapshot` decodes and
//!   owner-checks every value it reads.
//!
//! Runtime: tikv-client needs a tokio runtime context, so poll these futures inside one (nv-stx-storage runs tokio).
//! The deadline is checked at `begin` only (not in `resolve`); per-operation deadlines and the 30 s lifetime come with
//! S2-min-b. Reads do not see the transaction's own buffered writes: the trait's `put` is synchronous and applied at
//! `commit`, so read every record before writing it (the publication sequence does). A tikv-client `KeyError` maps
//! to `MD_CONFLICT`, the retryable class, even for key errors that are not write conflicts.
//! Drop: a transaction must end in `commit` or `rollback`. One that is dropped instead is only logged (drop check
//! `Warn`), and its pessimistic locks stay until their TTL expires.

use core::marker::PhantomData;
use core::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use crate::lb_adapter::{PolicySnapshot, PolicyStateStore};
use nv_stx_errors::{NvStxError, err, lk, md};
use nv_stx_metadata::admin_audit::{
    AdminAuditBatchKey, AdminAuditEventKey, admin_audit_batch_range, admin_audit_event_range,
};
use nv_stx_metadata::authority::NodeWindowKey;
use nv_stx_metadata::authority::{
    AuditBatchKey, CommitOutcome, FAMILY_OBJECT_HEAD, FAMILY_OBJECT_VERSION, FAMILY_PLUGIN_BINDING,
    Guard, GuardedTxn, HeadCondition, IndexDefinitionKey, MAX_OUTBOX_READ, MarkerPut, MdError,
    MetadataAuthority, MetadataScope, NamespaceFenceKey, ObjectHeadKey, ObjectSelector,
    ObjectVersionKey, OutboxEventKey, Record, RecordKey, ScanKey, ScanRows, ScopedRange,
    TxnOptions, VersionRecordView, Versioned, WriterLockKey, ambiguous_commit, audit_batch_range,
    check_outbox_run, check_scan_limit, check_withdrawal, conflict, feed_gap, heads_after_range,
    index_definitions_after_range, outbox_after_range, outbox_leading_gap,
};
use nv_stx_metadata::error::MdCodecError;
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::key::{DomainClass, KeyHeader, read_header};
use nv_stx_metadata::records::admin_audit::{AdminAuditBatch, AdminAuditEvent};
use nv_stx_metadata::records::audit_batch::AuditBatchBody;
use nv_stx_metadata::records::binding_settings::{
    BINDING_CREATED_BY_CAP, BINDING_OUTPUT_CAP, BINDING_SETTINGS_CAP, CLEARED_AT_CAP, LINEAGE_CAP,
    check_caps, check_cleared_at_caps, check_created_by_caps, check_lineage_caps,
    check_output_caps,
};
use nv_stx_metadata::records::cluster_membership::{
    ClusterMembership, MemberState, PendingStep, check_own_change, check_release,
    cluster_membership_key, decode_cluster_membership, encode_cluster_membership, released_record,
    with_pending_bucket,
};
use nv_stx_metadata::records::credential::S3CredentialBody;
use nv_stx_metadata::records::index::IndexDefinition;
use nv_stx_metadata::records::member_lease::{
    LeaseStep, MemberLease, decode_member_lease, encode_member_lease, member_lease_key,
};
use nv_stx_metadata::records::namespace_fence::{FenceState, NamespaceFence};
use nv_stx_metadata::records::node_md_capabilities::{
    CapabilityGate, NodeMdCapabilities, capability_gate_of, decode_node_md_capabilities,
    encode_node_md_capabilities, node_md_capabilities_key,
};
use nv_stx_metadata::records::node_window::NodeWindow;
use nv_stx_metadata::records::outbox::OutboxEvent;
use nv_stx_metadata::records::plugin_binding::{PLUGIN_BINDING_SCHEMA_ID, PluginBinding};
use nv_stx_metadata::records::policy_state::{
    BucketNameEntry, BucketRecord, BucketState, S3CredentialById,
};
use nv_stx_metadata::records::publication::{
    EntryKind, ObjectHead, ObjectVersion, PublicVersionKind, cleared_at_field_present,
    decode_object_head, lineage_field_present,
};
use nv_stx_metadata::scope_gate::{ScopeGate, refuse_grant_scope};
use nv_stx_metadata::value::{
    FLAG_EXTERNAL_BODY, ValueHeader, ValueProtection, decode_value, encode_value,
};
use nv_stx_types::generation::NamespaceEpoch;
use nv_stx_types::id::{BucketId, CommitId, InternalGenerationId, NamespaceId, TenantId};
use nv_stx_types::{NamespaceScope, PublicVersionSelector, VersionKind};
use tikv_client::{CheckLevel, TimestampExt, Transaction, TransactionClient, TransactionOptions};

/// The most keys one start-time transaction holds ([`TikvAuthority::bed_rewrite_index_definitions`] and
/// [`TikvAuthority::bed_register_outbox_consumer`]; inside SEAM-03's 256 mutations, INV-MD-08).
#[cfg(feature = "bed-config-source")]
pub const START_REWRITE_BATCH: usize = 128;

/// One transaction's part of [`TikvAuthority::bed_rewrite_index_definitions`]: each key of `chunk` read locked, judged
/// again by `rewrite` on that value, and written at its stored revision + 1; returns how many it wrote.
#[cfg(feature = "bed-config-source")]
async fn rewrite_chunk(
    txn: &mut Transaction,
    scope: &NamespaceScope,
    chunk: &[Vec<u8>],
    rewrite: &(dyn Fn(&IndexDefinition) -> Option<IndexDefinition> + Sync),
) -> Result<usize, MdError> {
    let mut n = 0usize;
    for k in chunk {
        // SEAM-03 INV-MD-16: read locked, judged again as it now is, then written
        let Some(bytes) = txn
            .get_for_update(k.clone())
            .await
            .map_err(|e| map_client_error(&e, None))?
        else {
            continue;
        };
        let stored = decode_record::<IndexDefinition>(k, &bytes)?;
        let Some(next) = rewrite(&stored.record) else {
            continue;
        };
        // §3.6.11 R9: the rewritten body names the key it is stored under
        let bucket = <[u8; 16]>::try_from(next.bucket_id.as_slice())
            .ok()
            .and_then(|b| BucketId::from_bytes(b).ok())
            .ok_or_else(malformed)?;
        let own = nv_stx_metadata::authority::NamespaceKey::encode_in(
            &IndexDefinitionKey {
                bucket,
                field_id: next.field_id,
            },
            scope,
        )?;
        if own != *k {
            return Err(malformed());
        }
        let revision = next_revision(Some(stored.revision), Expect::Revision(stored.revision))?;
        // SEAM-03 INV-MD-05: owner-stamped to the scope and read back through this broker's reader before it is written
        let value = crate::record_value::encode_owned_at(scope, k, &next, revision)?;
        txn.put(k.clone(), value)
            .await
            .map_err(|e| map_client_error(&e, None))?;
        n = n.saturating_add(1);
    }
    Ok(n)
}

/// One transaction's part of [`TikvAuthority::bed_register_outbox_consumer`]: each consumer row of `chunk` read
/// locked and judged by `consumer_registration`; an absent one is written at revision 1. Returns how many it wrote.
#[cfg(feature = "bed-config-source")]
async fn register_chunk(
    txn: &mut Transaction,
    scope: &NamespaceScope,
    chunk: &[Vec<u8>],
    consumer_id: &str,
    mandatory: bool,
    classes: &[nv_stx_metadata::outbox::EventClass],
    updated_ns: i64,
) -> Result<usize, MdError> {
    use nv_stx_metadata::records::outbox::OutboxConsumer;
    let mut n = 0usize;
    for k in chunk {
        // SEAM-03 INV-MD-16: read locked, then judged and written
        let stored = txn
            .get_for_update(k.clone())
            .await
            .map_err(|e| map_client_error(&e, None))?
            .map(|bytes| decode_record::<OutboxConsumer>(k, &bytes))
            .transpose()?;
        let Some(row) = nv_stx_metadata::authority::consumer_registration(
            consumer_id,
            stored.as_ref().map(|s| &s.record),
            mandatory,
            classes,
            updated_ns,
        )?
        else {
            continue;
        };
        let revision = next_revision(None, Expect::Absent)?;
        // SEAM-03 INV-MD-05: owner-stamped to the scope and read back through this broker's reader before it is written
        let value = crate::record_value::encode_owned_at(scope, k, &row, revision)?;
        txn.put(k.clone(), value)
            .await
            .map_err(|e| map_client_error(&e, None))?;
        n = n.saturating_add(1);
    }
    Ok(n)
}

/// What a buffered write expects to find at commit time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expect {
    /// Any current state (a plain `put` or `delete`).
    Any,
    /// No record (`put_if_revision(.., None)`, and every publication marker).
    Absent,
    /// The record at exactly this revision.
    Revision(u64),
}

/// The revision a write gets, given the stored revision (`None`: absent) and the write's expectation.
///
/// # Errors
/// `MD_CONFLICT` when the expectation does not hold; `MD_BOUND_EXCEEDED` if the revision would overflow.
pub fn next_revision(current: Option<u64>, expect: Expect) -> Result<u64, MdError> {
    // SEAM-03 INV-MD-16: a conditional write commits only against the state it was written for
    let ok = match expect {
        Expect::Any => true,
        Expect::Absent => current.is_none(),
        Expect::Revision(r) => current == Some(r),
    };
    if !ok {
        return Err(conflict());
    }
    match current {
        None => Ok(1),
        Some(r) => r
            .checked_add(1)
            .ok_or_else(|| NvStxError::builder(md::MD_BOUND_EXCEEDED).build()),
    }
}

#[derive(Debug)]
enum Op {
    Put {
        header: ValueHeader,
        body: Vec<u8>,
    },
    Delete,
    /// (S4.18 T4-3a) A restore staging write of the `0x31` domain (`crate::restore_stage::StagingTxn`): `Some` the
    /// verbatim value bytes inserted (never re-encoded, re-revisioned or sealed), `None` a delete. Never a live record,
    /// so no coupling or seal rule of the `0x30` write set reads it.
    Staged(Option<Vec<u8>>),
}

impl Op {
    /// The `0x30` write this is for the write-set rules: `Some(Some(..))` a put, `Some(None)` a delete, `None` a staged
    /// `0x31` write those rules never see.
    fn live(&self) -> Option<Option<(&ValueHeader, &[u8])>> {
        match self {
            Self::Put { header, body } => Some(Some((header, body.as_slice()))),
            Self::Delete => Some(None),
            Self::Staged(_) => None,
        }
    }
}

#[derive(Debug)]
struct Mutation {
    key: Vec<u8>,
    op: Op,
    expect: Expect,
}

/// The buffered writes of one transaction, bounded by its `TxnOptions` (INV-MD-08).
#[derive(Debug)]
pub struct WriteBuffer {
    muts: Vec<Mutation>,
    bytes: u64,
    max_mutations: u16,
    max_bytes: u32,
}

impl WriteBuffer {
    pub fn new(opts: &TxnOptions) -> Self {
        Self {
            muts: Vec::new(),
            bytes: 0,
            max_mutations: opts.max_mutations,
            max_bytes: opts.max_write_bytes,
        }
    }

    pub fn len(&self) -> usize {
        self.muts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.muts.is_empty()
    }

    /// Accounts for one more write of `size` bytes, or refuses it.
    ///
    /// # Errors
    /// `MD_BOUND_EXCEEDED` past the mutation count or the byte budget.
    pub fn admit(&mut self, size: usize) -> Result<(), MdError> {
        // SEAM-03 INV-MD-08: a transaction never exceeds its mutation count or write bytes
        let bytes = u64::try_from(size)
            .ok()
            .and_then(|s| self.bytes.checked_add(s));
        match bytes {
            Some(b)
                if self.muts.len() < usize::from(self.max_mutations)
                    && b <= u64::from(self.max_bytes) =>
            {
                self.bytes = b;
                Ok(())
            }
            _ => Err(NvStxError::builder(md::MD_BOUND_EXCEEDED).build()),
        }
    }

    fn push(&mut self, m: Mutation, size: usize) -> Result<(), MdError> {
        self.admit(size)?;
        self.muts.push(m);
        Ok(())
    }

    /// S6 B1: the lease rows of the buffered leased keys (one each, deduplicated), counted against the same bounds
    /// as the writes themselves (INV-MD-08: a lease delete is one more mutation of the transaction).
    ///
    /// # Errors
    /// `MD_BOUND_EXCEEDED` when the write set with its lease rows exceeds the mutation count or the byte budget.
    fn lease_rows(&mut self) -> Result<Vec<Vec<u8>>, MdError> {
        let mut seen = std::collections::HashSet::new();
        let rows: Vec<Vec<u8>> = self
            .muts
            .iter()
            .filter_map(|m| crate::read_lease::lease_key(&m.key))
            .filter(|r| seen.insert(r.clone()))
            .collect();
        // a row is rewritten with its holders revoked: its key and at most a full row value
        let bytes = rows.iter().try_fold(self.bytes, |b, r| {
            b.checked_add(u64::try_from(r.len() + crate::read_lease::ROW_VALUE_MAX).ok()?)
        });
        match bytes {
            Some(b)
                if self.muts.len() + rows.len() <= usize::from(self.max_mutations)
                    && b <= u64::from(self.max_bytes) =>
            {
                self.bytes = b;
                Ok(rows)
            }
            _ => Err(NvStxError::builder(md::MD_BOUND_EXCEEDED).build()),
        }
    }
}

/// BucketEncryptionProfile, BucketTransformConfig, BucketNameCatalog and BucketRecord family tags (SEAM-03 §3.4.4).
const FAMILY_BUCKET_ENCRYPTION_PROFILE: u8 = 0xC1;
const FAMILY_BUCKET_TRANSFORM_CONFIG: u8 = 0xC2;
const FAMILY_BUCKET_NAME_CATALOG: u8 = 0x02;
const FAMILY_BUCKET_RECORD: u8 = 0x03;
/// S3Credential and S3CredentialById family tags (SEAM-03 §3.4.4; coupled by §3.6.11 R18, 0.21).
const FAMILY_S3_CREDENTIAL: u8 = nv_stx_metadata::authority::FAMILY_S3_CREDENTIAL;
const FAMILY_S3_CREDENTIAL_BY_ID: u8 = nv_stx_metadata::authority::FAMILY_S3_CREDENTIAL_BY_ID;

/// One buffered mutation as [`check_bucket_context_coupling`] sees it: its key and, for a put, the body's
/// `schema_version` and bytes (a delete has none).
#[derive(Clone, Copy, Debug)]
pub struct CoupledWrite<'a> {
    pub key: &'a [u8],
    pub put: Option<(u16, &'a [u8])>,
}

/// SEAM-03 §3.6.1 (0.16, owner ruling C2; 0.18, lane nv-stx's #522 advisories 1 and 4): the BucketContext inputs
/// change only with the bucket's BucketRecord `0x03`, whose denormalised `context` the `ReadPolicyState` read serves.
/// CP-019 enforces it on every commit, never its callers, over the whole write set; a refused write set writes nothing.
/// - A `0xC1` or `0xC2` mutation needs a `0x03` mutation of that bucket.
/// - (0.18) A catalog entry `0x02` put needs a `0x03` put of the bucket it names, and that record `Active` (SEAM-02
///   §3.15 releases the name at the `Deleting` commit).
/// - (0.18) A `0x02` delete needs a `0x03` put in the same namespace (its key holds the name only, and the check reads
///   no stored state, so it cannot name the bucket).
///
/// The same write-set check enforces §3.6.11 R18 (0.21, lane nv-stx's #522 advisory 2), the S3Credential `0x08` /
/// S3CredentialById `0x45` coupling:
/// - a `0x08` put needs a `0x45` put in its namespace keyed by the body's `credential_id`, whose body `access_key_id`
///   equals the `0x08` key's;
/// - a `0x45` put needs that matching `0x08` put;
/// - a `0x08` delete needs a `0x45` delete in its namespace, and a `0x45` delete a `0x08` delete (a delete has no body,
///   so the two pair by namespace only).
///
/// For every coupled family only each key's LAST mutation counts.
///
/// # Errors
/// `MD_VALUE_MALFORMED` (a writer never stores what a reader refuses) for an uncoupled change, or a key or body of
/// those families that does not decode.
pub fn check_bucket_context_coupling<'a>(
    writes: impl IntoIterator<Item = CoupledWrite<'a>>,
) -> Result<(), MdError> {
    let mut inputs = Vec::new();
    let mut records = Vec::new();
    // The write buffer keeps every mutation and the commit applies them in order, so for 0x03 and 0x02 only each
    // key's LAST mutation is what the commit stores (lane nv-stx's A1 on #555): an earlier put that a later put or
    // delete of the same key overrides must never satisfy the rule.
    // 0x03: (tenant, namespace, bucket) -> Some(leaves the record Active) for a final put, None for a final delete
    let mut record_last: Vec<(_, [u8; 16], Option<bool>)> = Vec::new();
    // 0x02: key -> (tenant, namespace) and Some(bucket named) for a final put, None for a final delete
    let mut catalog_last: Vec<(&[u8], _, Option<[u8; 16]>)> = Vec::new();
    // 0x08: (tenant, namespace, access_key_id from the key) -> Some(credential_id) for a final put, None for a delete
    let mut credential_last: Vec<CredentialWrite> = Vec::new();
    // 0x45: (tenant, namespace, credential_id from the key) -> Some(access_key_id) for a final put, None for a delete
    let mut by_id_last: Vec<ByIdWrite> = Vec::new();
    for w in writes {
        let (h, mut r) = read_header(w.key)?;
        if h.domain != DomainClass::Namespace {
            continue;
        }
        let ns = (h.tenant, h.namespace);
        match (h.family, w.put) {
            (FAMILY_BUCKET_ENCRYPTION_PROFILE | FAMILY_BUCKET_TRANSFORM_CONFIG, _) => {
                // the namespace (tenant, namespace) and the bucket name one bucket; these families key by bucket_id
                inputs.push((ns, r.id()?));
            }
            (FAMILY_BUCKET_RECORD, put) => {
                let bucket = r.id()?;
                records.push((ns, bucket));
                let state = match put {
                    Some((version, body)) => Some(
                        BucketRecord::decode_body(body, version)?.state
                            == BucketState::Active as i32,
                    ),
                    None => None,
                };
                record_last.retain(|(n, b, _)| !(*n == ns && *b == bucket));
                record_last.push((ns, bucket, state));
            }
            (FAMILY_BUCKET_NAME_CATALOG, put) => {
                let named = match put {
                    Some((version, body)) => {
                        let entry = BucketNameEntry::decode_body(body, version)?;
                        Some(entry.bucket_id.as_slice().try_into().map_err(|_| {
                            MdCodecError::ValueMalformed("catalog bucket_id is not 16 bytes")
                        })?)
                    }
                    None => None,
                };
                catalog_last.retain(|(k, _, _)| *k != w.key);
                catalog_last.push((w.key, ns, named));
            }
            (FAMILY_S3_CREDENTIAL, put) => {
                let akid = r.esc()?;
                let credential = match put {
                    Some((version, body)) => {
                        let b = S3CredentialBody::decode_body(body, version)?;
                        Some(b.credential_id.as_slice().try_into().map_err(|_| {
                            MdCodecError::ValueMalformed("credential_id is not 16 bytes")
                        })?)
                    }
                    None => None,
                };
                credential_last.retain(|(n, a, _)| !(*n == ns && *a == akid));
                credential_last.push((ns, akid, credential));
            }
            (FAMILY_S3_CREDENTIAL_BY_ID, put) => {
                let credential = r.id()?;
                let akid = match put {
                    Some((version, body)) => {
                        Some(S3CredentialById::decode_body(body, version)?.access_key_id)
                    }
                    None => None,
                };
                by_id_last.retain(|(n, c, _)| !(*n == ns && *c == credential));
                by_id_last.push((ns, credential, akid));
            }
            _ => {}
        }
    }
    check_credential_coupling(&credential_last, &by_id_last)?;
    // SEAM-03 INV-MD-38: a BucketContext input never changes without its BucketRecord rewritten in the same commit
    if inputs.iter().any(|b| !records.contains(b)) {
        return Err(MdCodecError::ValueMalformed(
            "a bucket encryption or transform record changed without its BucketRecord",
        )
        .into());
    }
    // SEAM-03 INV-MD-38: (0.18) the catalog entry carries the context's bucket_generation and the owner, so it is an
    // input too; and it names only an Active bucket, so the read side's refusal of one that is not is corruption
    for (_, ns, named) in &catalog_last {
        let Some(bucket) = named else { continue };
        match record_last.iter().find(|(n, b, _)| n == ns && b == bucket) {
            None | Some((_, _, None)) => {
                return Err(MdCodecError::ValueMalformed(
                    "a bucket catalog entry written without its BucketRecord",
                )
                .into());
            }
            Some((_, _, Some(false))) => {
                return Err(MdCodecError::ValueMalformed(
                    "a bucket catalog entry names a bucket that is not Active",
                )
                .into());
            }
            Some(_) => {}
        }
    }
    if catalog_last.iter().any(|(_, ns, named)| {
        named.is_none()
            && !record_last
                .iter()
                .any(|(n, _, state)| n == ns && state.is_some())
    }) {
        return Err(MdCodecError::ValueMalformed(
            "a bucket catalog entry deleted without a BucketRecord write",
        )
        .into());
    }
    Ok(())
}

/// One write as [`check_plugin_binding_coupling`] reads it: the key and, for a put, the value's `schema_id`,
/// `schema_version` and body (`None` for a delete).
pub struct BindingWrite<'a> {
    pub key: &'a [u8],
    pub put: Option<(u16, u16, &'a [u8])>,
}

/// SEAM-03 §3.6.11 R22/R23 over a whole write set, before anything is applied (WP-D1-07 task 3). CP-019 enforces it
/// on every commit, never its callers; a refused write set writes nothing. Every refusal is `MD_VALUE_MALFORMED`.
/// - A PluginBinding `0x80` key whose `scope_id` is all-zero (a namespace-level binding or head row) is refused: v1 has
///   bucket scope only (R22, the XO's MED-4 (a) ruling).
/// - The head key (all-zero `binding_id`) has generation 0 and holds only `BindingSetHead` (`0x0319`); it is never
///   deleted, because a removed last binding must not take the bucket's generation back to 0.
/// - A binding key has generation ≥ 1 and holds only `PluginBinding` (`0x0318`), whose body names that bucket, binding
///   and generation (R9's rule).
/// - A put or delete of a binding of a bucket needs a put of that bucket's head row in the same write set (R23). The
///   head's new value is the writer's: one above what it read in the same transaction.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a write set that breaks a rule above; `MD_KEY_MALFORMED` for an unparsable key.
pub fn check_plugin_binding_coupling<'a>(
    writes: impl IntoIterator<Item = BindingWrite<'a>>,
) -> Result<(), MdError> {
    use nv_stx_metadata::records::plugin_binding::{
        BINDING_SET_HEAD_SCHEMA_ID, BindingSetHead, PLUGIN_BINDING_SCHEMA_ID, PluginBinding,
    };
    let bad = |why: &'static str| -> MdError { MdCodecError::ValueMalformed(why).into() };
    let mut changed: Vec<(NsOf, [u8; 16])> = Vec::new();
    let mut heads: Vec<(NsOf, [u8; 16])> = Vec::new();
    for w in writes {
        let (h, mut r) = read_header(w.key)?;
        if h.domain != DomainClass::Namespace || h.family != FAMILY_PLUGIN_BINDING {
            continue;
        }
        let ns = (h.tenant, h.namespace);
        // SEAM-03 INV-MD-38: bucket scope only in v1 (R22)
        let Some(bucket) = r.id_or_zero()? else {
            return Err(bad("a namespace-level binding is refused in v1 (R22)"));
        };
        let binding = r.id_or_zero()?;
        let generation = r.inv_u64()?;
        r.finish()?;
        match (binding, w.put) {
            (None, _) if generation != 0 => {
                return Err(bad(
                    "a binding-set head row key has a generation other than 0",
                ));
            }
            (None, None) => return Err(bad("a binding-set head row is never deleted (R23)")),
            (None, Some((schema, version, body))) => {
                if schema != BINDING_SET_HEAD_SCHEMA_ID {
                    return Err(bad(
                        "the head row key holds a body other than BindingSetHead",
                    ));
                }
                BindingSetHead::decode_body(body, version)?;
                heads.push((ns, bucket));
            }
            (Some(_), _) if generation == 0 => {
                return Err(bad("a binding key has generation 0"));
            }
            (Some(binding), put) => {
                if let Some((schema, version, body)) = put {
                    if schema != PLUGIN_BINDING_SCHEMA_ID {
                        return Err(bad("a binding key holds a body other than PluginBinding"));
                    }
                    let b = PluginBinding::decode_body(body, version)?;
                    // SEAM-03 INV-MD-38: the body names the key it is stored under (R22, R9's rule)
                    if b.bucket_id != bucket
                        || b.binding_id != binding
                        || b.generation != generation
                    {
                        return Err(bad("a PluginBinding body names another key"));
                    }
                }
                changed.push((ns, bucket));
            }
        }
    }
    // SEAM-03 INV-MD-38: R23, a bucket's binding set never changes without its head row advanced in the same commit
    if changed.iter().any(|c| !heads.contains(c)) {
        return Err(bad(
            "a binding changed without its bucket's binding-set head row (R23)",
        ));
    }
    Ok(())
}

/// The `(tenant, namespace)` of a namespace-domain key header.
type NsOf = (Option<[u8; 16]>, Option<[u8; 16]>);
/// A `0x08` key's last mutation: its namespace, the key's `access_key_id`, and the body's `credential_id` for a put
/// (`None` for a delete).
type CredentialWrite = (NsOf, Vec<u8>, Option<[u8; 16]>);
/// A `0x45` key's last mutation: its namespace, the key's `credential_id`, and the body's `access_key_id` for a put
/// (`None` for a delete).
type ByIdWrite = (NsOf, [u8; 16], Option<Vec<u8>>);

/// SEAM-03 §3.6.11 R18 (0.21) over each key's last mutation: the S3Credential `0x08` (by `access_key_id`, with the
/// body's `credential_id` for a put) and S3CredentialById `0x45` (by `credential_id`, with the body's `access_key_id`
/// for a put) writes of one transaction.
fn check_credential_coupling(
    credential_last: &[CredentialWrite],
    by_id_last: &[ByIdWrite],
) -> Result<(), MdError> {
    let refuse = |why: &'static str| -> MdError { MdCodecError::ValueMalformed(why).into() };
    // SEAM-03 INV-MD-38: R18, a credential and its by-id index row are written in one transaction or not at all
    for (ns, akid, credential) in credential_last {
        match credential {
            Some(c) => {
                let indexed = by_id_last
                    .iter()
                    .any(|(n, k, a)| n == ns && k == c && a.as_ref() == Some(akid));
                if !indexed {
                    return Err(refuse(
                        "an S3Credential written without its matching S3CredentialById",
                    ));
                }
            }
            None => {
                if !by_id_last.iter().any(|(n, _, a)| n == ns && a.is_none()) {
                    return Err(refuse(
                        "an S3Credential deleted without an S3CredentialById delete",
                    ));
                }
            }
        }
    }
    for (ns, c, akid) in by_id_last {
        match akid {
            Some(a) => {
                let stored = credential_last
                    .iter()
                    .any(|(n, k, cred)| n == ns && k == a && cred.as_ref() == Some(c));
                if !stored {
                    return Err(refuse(
                        "an S3CredentialById written without its matching S3Credential",
                    ));
                }
            }
            None => {
                if !credential_last
                    .iter()
                    .any(|(n, _, cred)| n == ns && cred.is_none())
                {
                    return Err(refuse(
                        "an S3CredentialById deleted without an S3Credential delete",
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Whether `cond` holds for the head read under lock (`None`: no head record).
pub fn head_condition_holds(head: Option<&Versioned<ObjectHead>>, cond: HeadCondition) -> bool {
    match cond {
        HeadCondition::Absent => head.is_none_or(|h| h.record.current.is_empty()),
        HeadCondition::CurrentGeneration(g) => {
            head.is_some_and(|h| h.record.current.as_slice() == g.as_bytes())
        }
        HeadCondition::Revision(r) => head.is_some_and(|h| h.revision == r),
    }
}

/// TiKV's `WriteConflict.reason` for a pessimistic lock that lost to a write committed after its `for_update_ts`
/// (kvrpcpb `WriteConflict.Reason::PessimisticRetry`; the field is a raw `i32` in the client's generated code).
const REASON_PESSIMISTIC_RETRY: i32 = 2;

/// How many times a locking read is re-acquired after a [`REASON_PESSIMISTIC_RETRY`] conflict before it is
/// `MD_CONFLICT`. Each try fetches a fresh `for_update_ts` and returns the newest committed value, which the caller
/// re-checks, so a retry never hides a state change (TiDB retries the same answer the same way).
const LOCK_RETRIES: u32 = 16;

/// The process's count of locks retaken in place, so contention on a shared key shows even when no request fails.
static RETAKEN: Retaken = Retaken::new();

/// Locks retaken after a [`REASON_PESSIMISTIC_RETRY`] loss and the time those lost requests waited, reported as one
/// `warn` line at most every [`Retaken::REPORT_EVERY_S`] seconds, with the counts since the previous line (the key
/// family never appears: CP-019 does not log key bytes, SEAM-18).
pub(crate) struct Retaken {
    count: AtomicU64,
    waited_us: AtomicU64,
    /// Seconds since `since` at the last line (0: none yet).
    last_s: AtomicU64,
    since: OnceLock<Instant>,
}

impl Retaken {
    pub(crate) const REPORT_EVERY_S: u64 = 10;

    pub(crate) const fn new() -> Self {
        Self {
            count: AtomicU64::new(0),
            waited_us: AtomicU64::new(0),
            last_s: AtomicU64::new(0),
            since: OnceLock::new(),
        }
    }

    /// Counts one retaken lock whose lost request waited `waited`; returns the `(count, waited_us)` it reported, if
    /// this call wrote the line.
    pub(crate) fn note(&self, waited: Duration) -> Option<(u64, u64)> {
        self.count.fetch_add(1, Ordering::Relaxed);
        let us = u64::try_from(waited.as_micros()).unwrap_or(u64::MAX);
        self.waited_us.fetch_add(us, Ordering::Relaxed);
        let now = self.since.get_or_init(Instant::now).elapsed().as_secs() + Self::REPORT_EVERY_S;
        let last = self.last_s.load(Ordering::Relaxed);
        if now < last + Self::REPORT_EVERY_S
            || self
                .last_s
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            return None;
        }
        let (n, w) = (
            self.count.swap(0, Ordering::Relaxed),
            self.waited_us.swap(0, Ordering::Relaxed),
        );
        tracing::warn!(
            f.retaken = n,
            f.waited_ms = w / 1_000,
            "cp-019: pessimistic locks retaken after losing to a later commit (contention on a shared key); counts since the previous line"
        );
        Some((n, w))
    }
}

/// The key errors inside a client failure (a lock request reports them wrapped in `PessimisticLockError`).
fn key_errors(e: &tikv_client::Error) -> Vec<&tikv_client::ProtoKeyError> {
    use tikv_client::Error as E;
    match e {
        E::KeyError(k) => vec![k.as_ref()],
        E::PessimisticLockError { inner, .. } => key_errors(inner),
        E::MultipleKeyErrors(v) | E::ExtractedErrors(v) => v.iter().flat_map(key_errors).collect(),
        _ => Vec::new(),
    }
}

/// Every key error is a write conflict that a fresh locking read resolves (module doc: "Locks").
fn pessimistic_retry(e: &tikv_client::Error) -> bool {
    let ks = key_errors(e);
    !ks.is_empty()
        && ks.iter().all(|k| {
            k.conflict
                .as_ref()
                .is_some_and(|c| c.reason == REASON_PESSIMISTIC_RETRY)
        })
}

/// The kind of a TiKV answer mapped to `MD_CONFLICT`, for the log line (never the key bytes).
fn conflict_kind(e: &tikv_client::Error) -> &'static str {
    let ks = key_errors(e);
    if ks.iter().any(|k| k.deadlock.is_some()) {
        "deadlock"
    } else if pessimistic_retry(e) {
        "write-conflict:pessimistic-retry"
    } else if ks.iter().any(|k| k.conflict.is_some()) {
        "write-conflict"
    } else if ks.iter().any(|k| k.locked.is_some()) {
        "locked"
    } else if ks.iter().any(|k| k.already_exist.is_some()) {
        "already-exists"
    } else if matches!(e, tikv_client::Error::DuplicateKeyInsertion) {
        "duplicate-key"
    } else if matches!(e, tikv_client::Error::ResolveLockError(_)) {
        // the client's lock backoff ended with locks still live (their TTL not expired)
        "resolve-lock:live"
    } else if ks.iter().any(|k| k.txn_not_found.is_some()) {
        "txn-not-found"
    } else if ks.iter().any(|k| k.txn_lock_not_found.is_some()) {
        "txn-lock-not-found"
    } else if ks.iter().any(|k| k.commit_ts_expired.is_some()) {
        "commit-ts-expired"
    } else if ks.iter().any(|k| k.commit_ts_too_large.is_some()) {
        "commit-ts-too-large"
    } else if ks.iter().any(|k| k.primary_mismatch.is_some()) {
        "primary-mismatch"
    } else if ks.iter().any(|k| k.assertion_failed.is_some()) {
        "assertion-failed"
    } else if ks.iter().any(|k| !k.abort.is_empty()) {
        "abort"
    } else if ks.iter().any(|k| !k.retryable.is_empty()) {
        "retryable"
    } else {
        "other-key-error"
    }
}

/// The locks a TiKV answer names (a live-lock resolve failure, or a key error's `locked`).
fn answer_locks(e: &tikv_client::Error) -> Vec<&tikv_client::ProtoLockInfo> {
    match e {
        tikv_client::Error::ResolveLockError(v) => v.iter().collect(),
        _ => key_errors(e)
            .into_iter()
            .filter_map(|k| k.locked.as_ref())
            .collect(),
    }
}

/// The record family byte of an encoded key, or -1 when it does not decode: the only part of a key a log line carries
/// (SEAM-03 INV-MD-41: never key bytes).
fn key_family(k: &[u8]) -> i32 {
    read_header(k).map_or(-1, |(h, _)| i32::from(h.record_family))
}

/// `(family, primary family, reason)` of the first write conflict in a TiKV answer, else `None`. XO order of 11 Nov
/// 2026: which family concurrent PUTs collide on (the optimistic card arm's 242 prewrite write conflicts named none).
fn conflict_families(e: &tikv_client::Error) -> Option<(i32, i32, i32)> {
    key_errors(e).into_iter().find_map(|k| {
        k.conflict
            .as_ref()
            .map(|c| (key_family(&c.key), key_family(&c.primary), c.reason))
    })
}

/// The lock-wait observer CP-019 registers with the TiKV client (vendored patch 0008): one debug line (target
/// `cp019.lockwait`) per lock a request waited on, with the lock's family and its primary's, the wait from meeting the
/// locks to the request's retry, and whether they were live (the client backed off) or resolved. Families only.
fn observe_lock_wait(met: &[tikv_client::nvstx_hooks::LockWaitKey], waited: Duration, live: bool) {
    let wait_us = u64::try_from(waited.as_micros()).unwrap_or(u64::MAX);
    for (k, p) in met {
        tracing::debug!(
            target: "cp019.lockwait",
            family = key_family(k),
            primary_family = key_family(p),
            wait_us,
            live,
            locks = met.len(),
            "cp-019: a request waited on a lock"
        );
    }
}

/// The facts of each lock behind an `MD_CONFLICT`, for the crash-replay finding of 8 November 2026 (#1503 c1 kill 2:
/// "other-key-error"; instrument before a fix). Numbers and record-family bytes only, never key bytes (SEAM-18): the
/// lock's TSO `lock_version` and its physical part (no wall clock is read here), `lock_ttl`, the lock type and
/// the family of the locked key and of its primary.
fn log_lock_facts(e: &tikv_client::Error) {
    let fam = key_family;
    for l in answer_locks(e).into_iter().take(4) {
        tracing::warn!(
            lock.version = l.lock_version,
            // the TSO's physical part (unix ms): its age is the log line's own time minus this
            lock.physical_ms = l.lock_version >> 18,
            lock.ttl_ms = l.lock_ttl,
            lock.since_update_ms = l.duration_to_last_update_ms,
            lock.kind = l.lock_type,
            lock.async_commit = l.use_async_commit,
            lock.secondaries = l.secondaries.len(),
            lock.for_update_ts = l.lock_for_update_ts,
            lock.min_commit_ts = l.min_commit_ts,
            lock.family = fam(&l.key),
            lock.primary_family = fam(&l.primary_lock),
            "cp-019: a lock behind MD_CONFLICT"
        );
    }
}

/// The SEAM-03 class of a TiKV client failure. Never a success, an empty answer or a fallback (INV-MD-18, -19).
pub fn map_client_error(e: &tikv_client::Error, marker: Option<&CommitId>) -> MdError {
    use tikv_client::Error as E;
    match e {
        // S4.15 MV-c (SEAM-03 §3.22): a sealed value that does not open (another key, namespace or header, tampered
        // bytes) is an integrity failure; every other open refusal (no sealer, no key) falls through to unavailable
        E::StringError(s) if s == crate::value_seal::MALFORMED_MARKER => {
            NvStxError::builder(md::MD_VALUE_MALFORMED).build()
        }
        // SEAM-03 INV-MD-60: an undetermined commit is ambiguous, reconciled through the marker, never failed
        E::UndeterminedError(_) => match marker {
            Some(id) => ambiguous_commit(id),
            // without a marker no write was committed: `commit(None)` refuses buffered writes, so this is a
            // read-only commit or a step before the commit; SEAM-20 INV-ERR-13 forbids an unknown effect without a
            // reconcile identity, and nothing here can have taken effect
            None => {
                log_unavailable(e, "MD_QUORUM_UNAVAILABLE");
                NvStxError::builder(md::MD_QUORUM_UNAVAILABLE).build()
            }
        },
        E::KeyError(_)
        | E::PessimisticLockError { .. }
        | E::MultipleKeyErrors(_)
        | E::ExtractedErrors(_)
        | E::ResolveLockError(_)
        | E::DuplicateKeyInsertion => {
            // which TiKV answer became MD_CONFLICT (the concurrent-UploadPart conflicts of 7 November 2026 could not be
            // told apart without it); the kind only, never key bytes (they carry object keys, SEAM-18)
            // the conflicting key's record family (and its primary's), never the key: -1 when the answer names none
            let (family, primary_family, reason) = conflict_families(e).unwrap_or((-1, -1, -1));
            tracing::warn!(
                tikv.conflict = conflict_kind(e),
                conflict.family = family,
                conflict.primary_family = primary_family,
                conflict.reason = reason,
                "cp-019: MD_CONFLICT from a TiKV key error"
            );
            log_lock_facts(e);
            conflict()
        }
        E::RegionError(_)
        | E::LeaderNotFound { .. }
        | E::NoCurrentRegions
        | E::RegionForKeyNotFound { .. }
        | E::RegionForRangeNotFound { .. }
        | E::RegionNotFoundInResponse { .. }
        | E::EntryNotFoundInRegionCache
        | E::Grpc(_)
        | E::GrpcAPI(_)
        | E::Io(_)
        | E::Channel(_)
        | E::Canceled(_) => {
            log_unavailable(e, "MD_QUORUM_UNAVAILABLE");
            NvStxError::builder(md::MD_QUORUM_UNAVAILABLE).build()
        }
        _ => {
            log_unavailable(e, "MD_AUTHORITY_UNAVAILABLE");
            NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build()
        }
    }
}

/// The cause of an unavailable answer, at warn level (the T1-37 dry run's Tier 3 canary PUT got
/// `MD_QUORUM_UNAVAILABLE` with nothing to say which TiKV failure it was; XO ruling of 6 November 2026, instrument
/// before a fix).
fn log_unavailable(e: &tikv_client::Error, code: &'static str) {
    // SEAM-03 INV-MD-41: a closed vocabulary only (the client error's variant, the region error's field, a gRPC status
    // code); never the error's text, which can carry key bytes (object keys) and region boundaries
    let (cause, detail) = client_error_cause(e);
    tracing::warn!(code, cause, detail, "the metadata store was unavailable");
}

/// `(variant, detail)` of a TiKV client error from a fixed set of names; `detail` is the region error's set field, or
/// the gRPC status code, else "".
pub(crate) fn client_error_cause(e: &tikv_client::Error) -> (&'static str, &'static str) {
    use tikv_client::Error as E;
    match e {
        E::RegionError(r) => ("RegionError", region_error_field(r)),
        E::LeaderNotFound { .. } => ("LeaderNotFound", ""),
        E::NoCurrentRegions => ("NoCurrentRegions", ""),
        E::RegionForKeyNotFound { .. } => ("RegionForKeyNotFound", ""),
        E::RegionForRangeNotFound { .. } => ("RegionForRangeNotFound", ""),
        E::RegionNotFoundInResponse { .. } => ("RegionNotFoundInResponse", ""),
        E::EntryNotFoundInRegionCache => ("EntryNotFoundInRegionCache", ""),
        E::Grpc(_) => ("Grpc", "transport"),
        // tonic's fixed description of the status code, never the status message
        E::GrpcAPI(s) => ("GrpcAPI", s.code().description()),
        E::Io(_) => ("Io", ""),
        E::Channel(_) => ("Channel", ""),
        E::Canceled(_) => ("Canceled", ""),
        E::UndeterminedError(_) => ("UndeterminedError", ""),
        // F (vendor patch 0002): the plaintext dial gate's refusal keeps its reason as a fixed name (never the address)
        E::InternalError { message } if message.contains(PLAINTEXT_REFUSAL) => {
            ("InternalError", "plaintext-non-loopback")
        }
        _ => ("Other", ""),
    }
}

/// The text of vendor patch 0002's refusal (`SecurityManager::default_channel`), a plaintext dial to a non-loopback
/// address; the client's `internal_err!` puts `[file:line]: ` before it.
const PLAINTEXT_REFUSAL: &str = "plaintext connection refused:";

fn region_error_field(r: &tikv_client::ProtoRegionError) -> &'static str {
    let set: [(bool, &'static str); 22] = [
        (r.not_leader.is_some(), "not_leader"),
        (r.region_not_found.is_some(), "region_not_found"),
        (r.key_not_in_region.is_some(), "key_not_in_region"),
        (r.epoch_not_match.is_some(), "epoch_not_match"),
        (r.server_is_busy.is_some(), "server_is_busy"),
        (r.stale_command.is_some(), "stale_command"),
        (r.store_not_match.is_some(), "store_not_match"),
        (r.raft_entry_too_large.is_some(), "raft_entry_too_large"),
        (
            r.max_timestamp_not_synced.is_some(),
            "max_timestamp_not_synced",
        ),
        (r.read_index_not_ready.is_some(), "read_index_not_ready"),
        (
            r.proposal_in_merging_mode.is_some(),
            "proposal_in_merging_mode",
        ),
        (r.data_is_not_ready.is_some(), "data_is_not_ready"),
        (r.region_not_initialized.is_some(), "region_not_initialized"),
        (r.disk_full.is_some(), "disk_full"),
        (r.recovery_in_progress.is_some(), "recovery_in_progress"),
        (r.flashback_in_progress.is_some(), "flashback_in_progress"),
        (r.flashback_not_prepared.is_some(), "flashback_not_prepared"),
        (r.is_witness.is_some(), "is_witness"),
        (r.mismatch_peer_id.is_some(), "mismatch_peer_id"),
        (
            r.bucket_version_not_match.is_some(),
            "bucket_version_not_match",
        ),
        (r.undetermined_result.is_some(), "undetermined_result"),
        (true, "unnamed"),
    ];
    set.iter().find(|(s, _)| *s).map_or("unnamed", |(_, n)| n)
}

fn unsupported() -> MdError {
    NvStxError::builder(err::ERR_FEATURE_DISABLED).build()
}

/// SEAM-06 §3.9 decision table row 1: the namespace fence admits a mutation only when its record is present, `Active`
/// and at the epoch the request was admitted under. Absent, another epoch or any other state is
/// `LK_NAMESPACE_EPOCH_STALE`; nothing is read as a default.
pub(crate) fn fence_admits(
    fence: Option<&NamespaceFence>,
    expected: NamespaceEpoch,
) -> Result<(), MdError> {
    let why = match fence {
        None => "absent",
        Some(f) if f.namespace_epoch != expected.get() => "epoch",
        Some(f) if f.state().ok() != Some(FenceState::Active) => "state",
        Some(_) => return Ok(()),
    };
    // SEAM-06 INV-LK-04: the current namespace epoch is rechecked inside the publication transaction
    tracing::warn!(
        cause = why,
        "cp-019: the namespace fence refuses the mutation (absent, another epoch or not active)"
    );
    Err(NvStxError::builder(lk::LK_NAMESPACE_EPOCH_STALE).build())
}

// `Guard::RecordLive`'s entry key and admission rule (SEAM-03 §3.15) are the metadata crate's, shared with its pin
// transaction (`nv_stx_metadata::record_pins::pin_record`), so the guard and the pin decide alike
pub(crate) use nv_stx_metadata::record_pins::{record_entry_key, record_live};

/// SEAM-06 §3.9 rows 9-13 for a decoded WriterLock `0x12` record under [`Guard::NoWriterLock`] (S4.6; nv-stx5's
/// conditions of 9 November 2026): `released` admits (the tombstone keeps only the counter); `active` is
/// `LK_LOCK_HELD`, `orphaned` `LK_LOCK_ORPHANED`, `recovery-blocked` `LK_LOCK_RECOVERY_BLOCKED`; a `format_version`,
/// `kind` or `state` this release does not know is `LK_UNSUPPORTED_RECORD` and treated as held (INV-LK-47). Until slice
/// 3 carries the lock token on a PUT, the lock's own owner is refused like anyone else.
pub(crate) fn writer_lock_admits(
    lock: &nv_stx_metadata::records::writer_lock::WriterLock,
) -> Result<(), MdError> {
    let Some(code) = lock.publish_refusal() else {
        return Ok(());
    };
    if code == lk::LK_UNSUPPORTED_RECORD {
        tracing::error!(
            format_version = lock.format_version,
            kind = lock.kind,
            state = lock.state,
            "cp-019: a writer-lock record of an unknown format guards this key; treated as held"
        );
    }
    // SEAM-06 INV-LK-04: the lock record is read inside the publication transaction, never from a cache
    tracing::debug!(
        state = lock.state,
        "cp-019: a writer lock refuses the mutation"
    );
    Err(NvStxError::builder(code).build())
}

/// SEAM-06 §3.9 rows 4-13 under [`Guard::WriterLockHeld`] (S4.6 slice 3; nv-stx5's ruling of 9 November 2026): the
/// record read in `apply`'s one locking batch (`None`: absent) admits the mutation only when `holder` is its current
/// holder ([`WriterLock::held_refusal`](nv_stx_metadata::records::writer_lock::WriterLock::held_refusal); absent is
/// `LK_FENCED`). Only the case is logged, never a token, fingerprint, session or principal (SEAM-06 INV-LK-40).
pub(crate) fn writer_lock_held(
    lock: Option<&nv_stx_metadata::records::writer_lock::WriterLock>,
    holder: &nv_stx_metadata::records::writer_lock::LockHolder,
) -> Result<(), MdError> {
    use nv_stx_metadata::records::writer_lock::held_absent_refusal;
    let code = match lock {
        None => held_absent_refusal(),
        Some(l) => match l.held_refusal(holder) {
            None => return Ok(()),
            Some(code) => code,
        },
    };
    // SEAM-06 INV-LK-04: the lock record is read inside the publication transaction's locking batch, never a cache
    tracing::debug!(
        absent = lock.is_none(),
        state = lock.map(|l| l.state),
        code = code.name(),
        "cp-019: the presented writer lock is not the key's current lock"
    );
    Err(NvStxError::builder(code).build())
}

fn malformed() -> MdError {
    NvStxError::builder(md::MD_VALUE_MALFORMED).build()
}

fn owner(scope: &MetadataScope) -> Result<(TenantId, NamespaceId), MdError> {
    match (scope.tenant_id(), scope.namespace_id()) {
        (Some(t), Some(n)) => Ok((t, n)),
        _ => Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build()),
    }
}

/// The value header a write of `R` carries under `scope`, its revision set at commit. A system-scope administrative
/// record (the `ClusterBootstrap` scope's latch) carries the all-zero owner §3.5 requires; every other scope stamps its
/// own tenant and namespace. The writer sets `required_caps` to the body's own ([`Record::required_caps`]; C2).
pub(crate) fn header_of<R: Record>(scope: &MetadataScope) -> Result<ValueHeader, MdError> {
    let (t, n) = match (scope.domain(), scope.tenant_id(), scope.namespace_id()) {
        // SEAM-03 INV-MD-05: a system administrative value's owner is all-zero, which the read path checks against
        // the key header (`value::check_ownership`)
        (DomainClass::Administrative, None, None) if R::DOMAIN == DomainClass::Administrative => {
            ([0u8; 16], [0u8; 16])
        }
        // SEAM-03 INV-MD-05: (S4.19 T3) an infrastructure value (a BudgetGrant 0x0A row, an infrastructure audit
        // 0x12/0x13 row) written under a BudgetGrantAdmin scope carries the all-zero owner §3.5 requires of the domain,
        // although the scope names its tenant (the key does)
        (DomainClass::Infrastructure, Some(_), None)
            if R::DOMAIN == DomainClass::Infrastructure
                && scope.purpose()
                    == nv_stx_metadata::authority::ScopePurpose::BudgetGrantAdmin =>
        {
            ([0u8; 16], [0u8; 16])
        }
        // SEAM-03 INV-MD-05: (S5.8 slice 2) an infrastructure value (the IngressGroup 0x0B the write scope puts) is owned
        // by no tenant: all-zero, as `encode_ingress_group_record` stamps it
        (DomainClass::Infrastructure, None, None) if R::DOMAIN == DomainClass::Infrastructure => {
            ([0u8; 16], [0u8; 16])
        }
        // SEAM-03 INV-MD-05: (S4.20 P3 prerequisite) a provider's row of a system-scope administrative family
        // (BillingSystem 0x1F, keyed under `01 20 00`) is owned by no tenant: all-zero, which the read path checks
        // against the key header
        (_, Some(_), _)
            if R::DOMAIN == DomainClass::Administrative
                && scope.purpose()
                    == nv_stx_metadata::authority::ScopePurpose::ProviderOwnedRecords
                && nv_stx_metadata::authority::owned_key_scope(R::FAMILY)
                    == Some(nv_stx_metadata::authority::OwnedKeyScope::System) =>
        {
            ([0u8; 16], [0u8; 16])
        }
        // SEAM-03 INV-MD-05: (WP-D3-19 task 2) a tenant administrative value's owner is the tenant, with no namespace,
        // also when a namespace target's limits scope writes it beside that namespace's own rows
        // (S4.20 P1b-1) as a provider's ProviderOwnedRecords scope writes its rows beside its namespace's cursor
        (_, Some(t), _)
            if R::DOMAIN == DomainClass::Administrative
                && matches!(
                    scope.purpose(),
                    nv_stx_metadata::authority::ScopePurpose::LimitsAdmin
                        | nv_stx_metadata::authority::ScopePurpose::ProviderOwnedRecords
                ) =>
        {
            (*t.as_bytes(), [0u8; 16])
        }
        // SEAM-03 INV-MD-05: (S3.6 slice 2, nv-stx's M1 ruling (ii)) the tenant user create's AdminIdempotency 0x0B,
        // keyed under its tenant's administrative header, is owned by the tenant with no namespace; every other record
        // a PrincipalAdmin scope writes (its namespace rows) keeps the scope's (tenant, namespace)
        (_, Some(t), _)
            if R::DOMAIN == DomainClass::Administrative
                && R::FAMILY == nv_stx_metadata::authority::FAMILY_ADMIN_IDEMPOTENCY
                && scope.purpose() == nv_stx_metadata::authority::ScopePurpose::PrincipalAdmin =>
        {
            (*t.as_bytes(), [0u8; 16])
        }
        // (P9 9b-3, nv-stx5's ruling) the tenant-rows bootstrap scope: its tenant's 0x01 and root 0x04 are stamped
        // (tenant, 0), its system-scope 0x2B and 0x02 all-zero
        // SEAM-03 INV-MD-05: (S3.6 slice 1a) the tenant create's likewise: its new tenant's 0x01 and root 0x04 (tenant,
        // 0), its system-scope 0x02, 0x0B and T2 rows all-zero
        (DomainClass::Administrative, Some(t), None)
            if R::DOMAIN == DomainClass::Administrative
                && matches!(
                    scope.purpose(),
                    nv_stx_metadata::authority::ScopePurpose::ClusterBootstrap
                        | nv_stx_metadata::authority::ScopePurpose::TenantCreate
                        // SEAM-03 INV-MD-05: (S4.10 P2 (a)) a redeem's System 0x05 all-zero, its 0x25 and 0x27 (tenant, 0)
                        | nv_stx_metadata::authority::ScopePurpose::CredentialReset
                        // SEAM-03 INV-MD-05: (S4.10 P2 (b)) an issue's 0x0B and T2 rows all-zero, its 0x27 (tenant, 0)
                        | nv_stx_metadata::authority::ScopePurpose::CredentialResetIssue
                ) =>
        {
            if nv_stx_metadata::scope_gate::system_owned(scope.purpose(), R::FAMILY) {
                ([0u8; 16], [0u8; 16])
            } else {
                (*t.as_bytes(), [0u8; 16])
            }
        }
        // SEAM-03 INV-MD-05: (S3.6 slice 1b) the namespace create's non-namespace rows: its infrastructure
        // NamespaceOwnership 0x02 and its system-scope 0x0B and T2 rows all-zero, its tenant's NamespaceNameIndex 0x2E
        // (tenant, 0); its namespace rows take the default arm below, (tenant, namespace)
        (DomainClass::Namespace, Some(t), Some(_))
            if R::DOMAIN != DomainClass::Namespace
                && scope.purpose() == nv_stx_metadata::authority::ScopePurpose::NamespaceCreate =>
        {
            if R::DOMAIN == DomainClass::Infrastructure
                || nv_stx_metadata::scope_gate::system_owned(scope.purpose(), R::FAMILY)
            {
                ([0u8; 16], [0u8; 16])
            } else {
                (*t.as_bytes(), [0u8; 16])
            }
        }
        // SEAM-03 INV-MD-05: (S1.18 (C)) any other tenant-scope administrative value's owner is the tenant, its
        // namespace all-zero; the read path checks the tenant against the key's `01 20 01 ‖ tenant` header
        (DomainClass::Administrative, Some(t), None)
            if R::DOMAIN == DomainClass::Administrative =>
        {
            (*t.as_bytes(), [0u8; 16])
        }
        _ => {
            let (t, n) = owner(scope)?;
            (*t.as_bytes(), *n.as_bytes())
        }
    };
    Ok(ValueHeader {
        domain: R::DOMAIN,
        family: R::FAMILY,
        protection: ValueProtection::None,
        schema_id: R::SCHEMA_ID,
        schema_version: R::SCHEMA_VERSION,
        flags: 0,
        // SEAM-03 INV-MD-03: the owner stamp is the scope's, never a caller's field
        owner_tenant: t,
        owner_namespace: n,
        record_revision: 0,
        required_caps: Vec::new(),
        ext: Vec::new(),
    })
}

/// The §3.6.11 rules that tie a body to its value header, checked on every write and every read, so CP-019 never
/// stores what a reader refuses. R8: an ObjectHead's `head_revision` equals the header's `record_revision`.
fn check_header_rules(family: u8, record_revision: u64, body: &[u8]) -> Result<(), MdError> {
    if family == FAMILY_OBJECT_HEAD {
        decode_object_head(body, record_revision)?;
    }
    Ok(())
}

/// C2, checked on every write and every read beside [`check_header_rules`]: the header requires
/// `md.binding-settings` exactly when the body is a PluginBinding that carries settings, and (S3.5 (b))
/// `md.binding-output` exactly when it carries field 17 `output`.
fn check_caps_rule(header: &ValueHeader, body: &[u8]) -> Result<(), MdError> {
    let binding =
        if header.family == FAMILY_PLUGIN_BINDING && header.schema_id == PLUGIN_BINDING_SCHEMA_ID {
            Some(PluginBinding::decode_body(body, header.schema_version)?)
        } else {
            None
        };
    // SEAM-03 INV-MD-39: the capability travels with the field it guards, so a reader that predates the field
    // refuses the record instead of running a binding without its settings (C2 condition 1)
    check_caps(
        &header.required_caps,
        binding.as_ref().map(|b| b.settings.is_some()),
    )?;
    // SEAM-03 INV-MD-39: S3.5 (b), md.binding-output exactly when a PluginBinding carries field 17; both mismatches
    // refuse the record (a binding with output never stored without the capability an older reader must refuse it by)
    check_output_caps(
        &header.required_caps,
        binding.as_ref().map(|b| b.output.is_some()),
    )?;
    // SEAM-03 INV-MD-39: md.binding-created-by exactly when a PluginBinding carries field 30; both mismatches refuse
    check_created_by_caps(
        &header.required_caps,
        binding.as_ref().map(|b| b.created_by.is_some()),
    )?;
    // SEAM-03 INV-MD-39: S3.5 slice 2, md.lineage exactly when an ObjectVersion carries field 24, found by walking the
    // body's top-level fields (no second decode of an inline payload); both mismatches refuse the record
    let has_lineage = if header.family == FAMILY_OBJECT_VERSION
        && header.schema_id
            == <ObjectVersion as nv_stx_metadata::records::publication::Body>::SCHEMA_ID
    {
        Some(lineage_field_present(body)?)
    } else {
        None
    };
    check_lineage_caps(&header.required_caps, has_lineage)?;
    // SEAM-03 INV-MD-39: S6.23, md.cleared_at exactly when an ObjectHead carries a non-zero field 10, found the same
    // way; both mismatches refuse the record (a stamped head never stored without the capability an older reader
    // must refuse it by)
    let has_stamp = if header.family == FAMILY_OBJECT_HEAD
        && header.schema_id
            == <ObjectHead as nv_stx_metadata::records::publication::Body>::SCHEMA_ID
    {
        Some(cleared_at_field_present(body)?)
    } else {
        None
    };
    check_cleared_at_caps(&header.required_caps, has_stamp)?;
    Ok(())
}

/// §3.6.11 R9 (0.13): a body that names its own key (`Record::self_key`) is stored only under that key.
fn check_self_key<R: Record>(scope: &MetadataScope, record: &R, key: &[u8]) -> Result<(), MdError> {
    // D37 K2: a grouped RecordDirectoryEntry's R9 is its key's tail (`Record::owns_key`)
    if !record.owns_key(key)? {
        return Err(malformed());
    }
    match record.self_key()? {
        Some(k) if k.encode(scope)? != key => Err(malformed()),
        _ => Ok(()),
    }
}

/// §3.6.11 R17 (0.21): the scope-free half of [`check_self_key`], for [`decode_record`]. A body that names its own key
/// (`Record::self_key_in`, S3CredentialBody's `access_key_id`) is read only under that key, in the key's own namespace;
/// such a body under another domain (the `0x31` restore staging copy has no reader yet) is refused, never read
/// unchecked.
fn check_self_key_in<R: Record>(kh: &KeyHeader, record: &R, key: &[u8]) -> Result<(), MdError> {
    let (Some(t), Some(n)) = (kh.tenant, kh.namespace) else {
        return Ok(());
    };
    let ns = NamespaceScope {
        tenant: TenantId::from_bytes(t).map_err(|_| malformed())?,
        namespace: NamespaceId::from_bytes(n).map_err(|_| malformed())?,
    };
    // SEAM-03 INV-MD-38: R17, a credential body is never released under another credential's key
    match record.self_key_in(&ns)? {
        Some(own) if kh.domain != DomainClass::Namespace || own != key => Err(malformed()),
        _ => Ok(()),
    }
}

/// Decodes the stored `bytes` of `key` as an `R` under `scope`, with every §3.5 check before a field is used.
fn decode<R: Record>(
    scope: &MetadataScope,
    key: &[u8],
    bytes: &[u8],
) -> Result<Versioned<R>, MdError> {
    let v = decode_record::<R>(key, bytes)?;
    check_self_key(scope, &v.record, key)?;
    Ok(v)
}

/// The rows of one [`GuardedTxn::scan`] read under `scope`, each released only after [`decode`] (the §3.5 owner check
/// and R9) and its key's parse under the scope: one row stamped for another namespace fails the whole read closed
/// (`MD_OWNERSHIP_MISMATCH`), never skipped and never returned.
fn scan_rows<R: Record>(
    scope: &MetadataScope,
    pairs: impl IntoIterator<Item = (Vec<u8>, Vec<u8>)>,
) -> Result<ScanRows<R>, MdError>
where
    R::Key: ScanKey,
{
    let mut out = Vec::new();
    for (k, v) in pairs {
        // SEAM-03 INV-MD-05: every row passes the §3.5 owner check (and R9) before it is released
        let row = decode::<R>(scope, &k, &v)?;
        out.push((R::Key::decode_under(scope, &k)?, row));
    }
    Ok(out)
}

/// Decodes the stored `bytes` of `key` as an `R` with every §3.5 check (the owner stamp against the key, family,
/// schema, external flag, header rules, body). The scope-free part of [`decode`], shared with the LB adapter's
/// `ReadPolicyState` reads (SEAM-03 0.17, OD-MD-30), whose bodies name no key of their own.
pub(crate) fn decode_record<R: Record>(key: &[u8], bytes: &[u8]) -> Result<Versioned<R>, MdError> {
    // SEAM-03 INV-MD-05: decode_value refuses a value whose owner stamp differs from the key it was read
    // under (MD_OWNERSHIP_MISMATCH), before any field is used
    let (kh, _) = validate_key(key)?;
    let v = decode_value(&kh, bytes, KNOWN_CAPS)?;
    if v.header.family != R::FAMILY || v.header.schema_id != R::SCHEMA_ID {
        return Err(malformed());
    }
    if v.header.protection != ValueProtection::None {
        // S4.15 MV-c (SEAM-03 §3.22, nv-stx5 ruling (b)): the read choke point (`head_place`) opens every sealed value
        // before it gets here; one that did not pass it is refused, its sealed body never decoded as plaintext
        tracing::warn!(
            family = v.header.family,
            "cp-019: a sealed value reached the decoder unopened"
        );
        return Err(NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build());
    }
    if v.header.flags & FLAG_EXTERNAL_BODY != 0 {
        // §3.6.11 R12 (0.13): the §3.7a subset stores inline pages only; an external_page body is a locator, never
        // read as page bytes
        return Err(unsupported());
    }
    check_header_rules(v.header.family, v.header.record_revision, &v.body)?;
    check_caps_rule(&v.header, &v.body)?;
    let record = R::decode_body(&v.body, v.header.schema_version)?;
    check_self_key_in(&kh, &record, key)?;
    Ok(Versioned {
        record,
        revision: v.header.record_revision,
    })
}

/// (S4.3 PR-C C1) The §3.5 header of the stored `bytes` of `key`, through `decode_value`'s checks (the value's bound,
/// CRC, owner stamp against the key, protection and required capabilities), for a family with no registered body
/// schema (StagingLease `0x24`, read by the retirement census). The body is never decoded or returned.
pub(crate) fn decode_header(key: &[u8], bytes: &[u8]) -> Result<ValueHeader, MdError> {
    // SEAM-03 INV-MD-05: decode_value refuses a value whose owner stamp differs from the key it was read under
    // (MD_OWNERSHIP_MISMATCH), before any field is used
    let (kh, _) = validate_key(key)?;
    Ok(decode_value(&kh, bytes, KNOWN_CAPS)?.header)
}

/// What one TiKV batch read may answer: tikv-client refuses a response over its gRPC decoding cap (4 MiB by default;
/// [`crate::client::client_config`] keeps the default), and a refused batch would turn a readable object into a
/// retryable store failure. 64 KiB is left for the response's own framing (`batch_lens_keep_every_answer_under_the_
/// client_cap` checks it against the client's cap).
pub(crate) const BATCH_ANSWER_BUDGET: usize = (4 << 20) - (64 << 10);

/// The framing allowance per pair in a `BatchGetResponse` (`KvPair` field tags and length prefixes, with margin).
const BATCH_PAIR_FRAMING: usize = 64;

/// The most keys in one batch read, whatever their size (a bound on the request and on the work per round trip).
pub(crate) const MAX_BATCH_KEYS: usize = 1024;

/// The largest stored ManifestPage `0x20` value: a SEAM-04 page (≤ 32 KiB, R12) plus a value header allowance.
pub(crate) const PAGE_VALUE_MAX: usize =
    nv_stx_metadata::records::record_directory::MAX_MANIFEST_PAGE_BYTES + 1024;

/// The largest stored RecordDirectory `0x22` value: R11 bounds the entry (≤ 8 placements of fixed-size fields, a
/// 96-byte key reference, a ≤ 64-byte fingerprint, no stripe in v1); `directory_value_max_holds_a_maximal_entry`
/// encodes the largest entry R11 admits and checks it fits with room to spare.
pub(crate) const DIRECTORY_VALUE_MAX: usize = 3 * 1024;

/// The batch sizes for reading `keys` whose stored values are at most `max_value_len` bytes each: consecutive batches in
/// key order, each at most [`MAX_BATCH_KEYS`] keys and each with a largest possible answer (every key present at
/// `max_value_len`) within [`BATCH_ANSWER_BUDGET`]. A part-page read gets about 120 keys a batch, a directory-row read
/// 1,024. The one sizing rule for every CP-019 batch read (D37; nv-stx5's `complete_upload` part reads use it too).
pub(crate) fn batch_lens(keys: &[Vec<u8>], max_value_len: usize) -> Vec<usize> {
    batch_lens_by(keys, |_| max_value_len)
}

/// [`batch_lens`] with each key's own largest value, `bound(key)`.
fn batch_lens_by(keys: &[Vec<u8>], bound: impl Fn(&[u8]) -> usize) -> Vec<usize> {
    let mut lens = Vec::new();
    let (mut n, mut bytes) = (0usize, 0usize);
    for k in keys {
        let one = k
            .len()
            .saturating_add(bound(k))
            .saturating_add(BATCH_PAIR_FRAMING);
        if n > 0 && (n == MAX_BATCH_KEYS || bytes.saturating_add(one) > BATCH_ANSWER_BUDGET) {
            lens.push(n);
            (n, bytes) = (0, 0);
        }
        n += 1;
        bytes = bytes.saturating_add(one);
    }
    if n > 0 {
        lens.push(n);
    }
    lens
}

/// The batches of a transaction's [`GuardedTxn::get_many`]: the distinct keys of `keys` in ascending byte order, sized by
/// [`batch_lens`] at each key's own family bound ([`key_value_bound`]: 64 KiB, or 192 KiB for an ObjectVersion, which
/// may carry an inline payload). The sort makes the request order deterministic whatever the caller's
/// order. It is not a deadlock guarantee: tikv-client locks one batch's regions concurrently, and TiKV's deadlock
/// detector answers a lock-wait cycle as a pessimistic-lock error, which `map_client_error` maps to `MD_CONFLICT`.
fn read_batches(keys: &[Vec<u8>]) -> Vec<Vec<Vec<u8>>> {
    let mut sorted = keys.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut rest = sorted.as_slice();
    let mut out = Vec::new();
    for n in batch_lens_by(rest, key_value_bound) {
        let (chunk, tail) = rest.split_at(n);
        out.push(chunk.to_vec());
        rest = tail;
    }
    out
}

/// The largest stored value under `key`: its family's bound (`nv_stx_metadata::value::max_value_len`); a key that does
/// not parse is sized at the largest bound of any family, so a batch never exceeds its answer budget.
pub(crate) fn key_value_bound(key: &[u8]) -> usize {
    nv_stx_metadata::key::read_header(key)
        .map_or(nv_stx_metadata::value::MAX_STORED_VALUE_LEN, |(h, _)| {
            nv_stx_metadata::value::max_value_len(&h)
        })
}

/// A batch read's answer (the present pairs, any order) as one value per key of `keys`, in `keys` order: `None` for a
/// key the store did not return. A key asked twice gets its value twice.
fn in_key_order(keys: &[Vec<u8>], pairs: Vec<(Vec<u8>, Vec<u8>)>) -> Vec<Option<Vec<u8>>> {
    let found: std::collections::HashMap<Vec<u8>, Vec<u8>> = pairs.into_iter().collect();
    keys.iter().map(|k| found.get(k).cloned()).collect()
}

/// A read-only TiKV snapshot for the LB adapter (SEAM-03 §3.16 skeleton item (d)): reads only, at one timestamp.
/// S6 B1: or a storage GET's leased entry (`read_lease`), the values one populate read at one timestamp, answered with
/// no TiKV read while the lease holds; a key outside the entry fails closed and evicts it (never a value read at
/// another timestamp: SEAM-03 INV-MD-62).
pub struct TikvPolicySnapshot {
    src: SnapSrc,
    /// SEAM-03 §3.14: the snapshot's entry in the broker lease's active set (none for a leased entry: no TiKV read).
    _active: Option<crate::gc_safepoint::ActiveGuard>,
    /// The fresh TSO this snapshot reads at ([`PolicySnapshot::read_ts`]); `None` for a pinned or leased one.
    fresh_ts: Option<u64>,
}

enum SnapSrc {
    Tikv(Box<crate::head_place::PlacedSnap>),
    // built only by storage's held GET (exec_reads)
    Leased {
        values: std::sync::Arc<crate::read_lease::LeasedValues>,
        leases: std::sync::Arc<crate::read_lease::ReadLeases>,
        entry: Vec<u8>,
    },
}

impl TikvPolicySnapshot {
    /// S6 B1: the snapshot of a live leased entry (storage's held GET only).
    pub(crate) fn leased(
        values: std::sync::Arc<crate::read_lease::LeasedValues>,
        leases: std::sync::Arc<crate::read_lease::ReadLeases>,
        entry: Vec<u8>,
    ) -> Self {
        Self {
            src: SnapSrc::Leased {
                values,
                leases,
                entry,
            },
            _active: None,
            fresh_ts: None,
        }
    }
}

/// S6 B1: a leased entry was asked for a key it does not hold. The entry goes and the GET fails closed (retryable);
/// the next GET reads TiKV.
fn lease_gap(leases: &crate::read_lease::ReadLeases, entry: &[u8]) -> MdError {
    leases.evict(entry);
    tracing::warn!(
        "cp-019: a leased GET entry lacked a key its GET read; evicted, the GET fails closed"
    );
    NvStxError::builder(err::ERR_NOT_AVAILABLE).build()
}

impl PolicySnapshot for TikvPolicySnapshot {
    fn read_ts(&self) -> Option<u64> {
        self.fresh_ts
    }

    async fn get(&mut self, key: Vec<u8>) -> Result<Option<Vec<u8>>, MdError> {
        let snap = match &mut self.src {
            SnapSrc::Tikv(s) => s,
            SnapSrc::Leased {
                values,
                leases,
                entry,
            } => {
                return values
                    .map
                    .get(&key)
                    .cloned()
                    .ok_or_else(|| lease_gap(leases, entry));
            }
        };
        // SEAM-03 INV-MD-19: a store failure is its class, never an empty answer
        snap.get(key).await.map_err(|e| map_client_error(&e, None))
    }

    async fn get_decoded<R: Record + Clone + 'static>(
        &mut self,
        key: Vec<u8>,
    ) -> Result<Option<Versioned<R>>, MdError> {
        if let SnapSrc::Leased {
            values,
            leases,
            entry,
        } = &self.src
        {
            // R2b: the entry's decode of its own bytes, revoked with its lease; a key it lacks fails closed as in `get`
            return values
                .decoded::<R>(&key)
                .unwrap_or_else(|| Err(lease_gap(leases, entry)));
        }
        match self.get(key.clone()).await? {
            None => Ok(None),
            Some(bytes) => decode_record::<R>(&key, &bytes).map(Some),
        }
    }

    async fn get_many(
        &mut self,
        keys: Vec<Vec<u8>>,
        max_value_len: usize,
    ) -> Result<Vec<Option<Vec<u8>>>, MdError> {
        let snap = match &mut self.src {
            SnapSrc::Tikv(s) => s,
            SnapSrc::Leased {
                values,
                leases,
                entry,
            } => {
                return keys
                    .iter()
                    .map(|k| {
                        values
                            .map
                            .get(k)
                            .cloned()
                            .ok_or_else(|| lease_gap(leases, entry))
                    })
                    .collect();
            }
        };
        let mut out = Vec::with_capacity(keys.len());
        let mut rest = keys.as_slice();
        for n in batch_lens(&keys, max_value_len) {
            let (chunk, tail) = rest.split_at(n);
            rest = tail;
            // SEAM-03 INV-MD-19: one batch read per chunk at the snapshot's timestamp; a store failure is its class
            let pairs: Vec<(Vec<u8>, Vec<u8>)> = snap
                .batch_get(chunk.to_vec())
                .await
                .map_err(|e| map_client_error(&e, None))?
                .map(|tikv_client::KvPair(k, v)| (Vec::<u8>::from(k), v))
                .collect();
            out.extend(in_key_order(chunk, pairs));
        }
        Ok(out)
    }

    async fn scan(
        &mut self,
        start: Vec<u8>,
        end: Vec<u8>,
        limit: u32,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, MdError> {
        let snap = match &mut self.src {
            SnapSrc::Tikv(s) => s,
            // a GET reads no range; a leased entry answers none
            SnapSrc::Leased { leases, entry, .. } => return Err(lease_gap(leases, entry)),
        };
        // SEAM-03 INV-MD-19: a bounded forward range at the snapshot's timestamp (INV-MD-07); a store failure is its
        // class, never a short answer
        let pairs = snap
            .scan(start..end, limit)
            .await
            .map_err(|e| map_client_error(&e, None))?;
        Ok(pairs
            .map(|p| {
                let (k, v): (tikv_client::Key, tikv_client::Value) = p.into();
                (Vec::<u8>::from(k), v)
            })
            .collect())
    }

    async fn scan_heads(
        &mut self,
        start: Vec<u8>,
        end: Vec<u8>,
        limit: u32,
    ) -> Result<crate::lb_adapter::HeadBatch, MdError> {
        let snap = match &mut self.src {
            SnapSrc::Tikv(s) => s,
            SnapSrc::Leased { leases, entry, .. } => return Err(lease_gap(leases, entry)),
        };
        // S6.28 step 2 (SEAM-03 INV-MD-08, the co-owner's condition 1): a head range walks at most
        // LIST_WALK_BUDGET stored rows per read and names where to resume; the page charges them to its budget
        let w = snap
            .scan_heads(start..end, limit)
            .await
            .map_err(|e| map_client_error(&e, None))?;
        Ok(crate::lb_adapter::HeadBatch {
            rows: w
                .rows
                .into_iter()
                .map(|tikv_client::KvPair(k, v)| (Vec::<u8>::from(k), v))
                .collect(),
            walked: w.walked,
            resume: w.resume,
        })
    }
}

impl PolicyStateStore for TikvAuthority {
    type Snapshot = TikvPolicySnapshot;
    async fn snapshot(&self) -> Result<TikvPolicySnapshot, MdError> {
        // SEAM-03 INV-MD-34 OD-MD-30: one snapshot at one timestamp; a Snapshot has no write, lock or commit API
        Ok(self.snapshot_at(None).await?.1)
    }

    async fn count_versions_now(
        &self,
        ns: &nv_stx_types::NamespaceScope,
        bucket: nv_stx_types::id::BucketId,
        deadline: nv_stx_errors::Deadline,
    ) -> Result<crate::count_versions::BucketVersionCount, MdError> {
        self.counted_now(&ns.tenant, &ns.namespace, deadline, bucket)
            .await
    }
}

impl crate::read_snapshot::SnapshotSource for TikvAuthority {
    type Raw = TikvPolicySnapshot;
    async fn raw_snapshot(&self, at: Option<u64>) -> Result<(u64, TikvPolicySnapshot), MdError> {
        self.snapshot_at(at).await
    }

    fn gc_lease(&self) -> Option<std::sync::Arc<crate::gc_safepoint::BrokerLease>> {
        self.gc.clone()
    }
}

impl TikvAuthority {
    /// One raw read-only snapshot, shared by the LB adapter's `PolicyStateStore` and §3.7b `read_snapshot` (SEAM-03
    /// 0.24): at `at`, or at one fresh TSO for `None`; returns the timestamp it reads at.
    pub(crate) async fn snapshot_at(
        &self,
        at: Option<u64>,
    ) -> Result<(u64, TikvPolicySnapshot), MdError> {
        // SEAM-03 INV-MD-62: exactly one timestamp per snapshot: the caller's, or one TSO taken here
        let fresh = at.is_none();
        let (ts, active) = match at {
            Some(v) => {
                let active = self.gc_enter()?;
                if let (Some(lease), Some(a)) = (&self.gc, &active) {
                    // SEAM-03 OD-MD-35: a pinned read at or below the SafePoint is refused, never served
                    lease.check_read_ts(v)?;
                    a.started(v);
                }
                (tikv_client::Timestamp::from_version(v), active)
            }
            None => {
                let (ts, active) = self.gc_tso().await?;
                (ts, active)
            }
        };
        let version = ts.version();
        Ok((
            version,
            TikvPolicySnapshot {
                src: SnapSrc::Tikv(Box::new(self.placed_snapshot(ts, Self::snapshot_options()))),
                _active: active,
                fresh_ts: fresh.then_some(version),
            },
        ))
    }

    /// SEAM-03 §3.14: this broker's entry for one transaction or snapshot, registered before its timestamp is
    /// requested (`None` for an authority without a broker lease: tests and bed tools).
    ///
    /// # Errors
    /// The broker lease's refusal (`MD_AUTHORITY_UNAVAILABLE`, `MD_LEASE_FENCED`).
    pub(crate) fn gc_enter(&self) -> Result<Option<crate::gc_safepoint::ActiveGuard>, MdError> {
        self.gc
            .as_ref()
            .map(crate::gc_safepoint::BrokerLease::enter)
            .transpose()
    }

    /// One fresh TSO taken inside this broker's active set: the timestamp and the entry that protects it.
    ///
    /// # Errors
    /// The broker lease's refusal, or the client's failure class.
    pub(crate) async fn gc_tso(
        &self,
    ) -> Result<
        (
            tikv_client::Timestamp,
            Option<crate::gc_safepoint::ActiveGuard>,
        ),
        MdError,
    > {
        let active = self.gc_enter()?;
        let ts = self
            .client
            .current_timestamp()
            .await
            .map_err(|e| map_client_error(&e, None))?;
        if let Some(a) = &active {
            a.started(ts.version());
        }
        Ok((ts, active))
    }

    fn snapshot_options() -> TransactionOptions {
        // SEAM-03 INV-MD-62: a read snapshot is optimistic and read-only (no lock is ever taken); a dropped one is
        // logged, never a panic in the storage process
        TransactionOptions::new_optimistic()
            .read_only()
            .drop_check(CheckLevel::Warn)
    }
}

/// The stored revision of `key` (any record type), validating the value it reads.
fn revision_of(key: &[u8], bytes: &[u8]) -> Result<u64, MdError> {
    let (kh, _) = validate_key(key)?;
    Ok(decode_value(&kh, bytes, KNOWN_CAPS)?.header.record_revision)
}

/// The SEAM-02 §3.12 capabilities this broker implements, so the only `required_caps` codes a record it reads may
/// name (§3.5; INV-MD-39): `md.binding-settings` (C2), `md.lineage` (S3.5), `md.cleared_at` (S6.23) and
/// `md.binding-output` (S3.5 (b)) and `md.binding-created-by` (PluginBinding field 30). A record requiring any other code
/// is unreadable here, never stripped or downgraded. Ascending: it is also the set this binary advertises in its
/// `NodeMdCapabilities` row.
pub const KNOWN_CAPS: &[u16] = &[
    BINDING_SETTINGS_CAP,
    LINEAGE_CAP,
    CLEARED_AT_CAP,
    // S6.23 (b2): advertised only (no record requires it): this binary marks every head-clearing write with no order
    // stamp (UnstampedDeleteMark 0x1C)
    nv_stx_metadata::records::binding_settings::DELETE_MARK_CAP,
    BINDING_OUTPUT_CAP,
    BINDING_CREATED_BY_CAP,
];

/// q90 Q3: one NodeWindow scan page (`TikvAuthority::bed_node_windows`; S6.23 J1b, DeleteBucket's window scan).
pub const NODE_WINDOW_PAGE: u32 = 256;
/// q90 Q3: the most NodeWindow rows one namespace answers (16 pages); past it the read fails closed.
pub const NODE_WINDOW_MAX: usize = 4096;

/// (q90 Q3): decodes one scanned page into `out` and answers where the next page starts: `None` for a short
/// page (the range is exhausted), else just past its last key. A full page is never the end of the read (Q1 review L3).
///
/// # Errors
/// `MD_BOUND_EXCEEDED` past [`NODE_WINDOW_MAX`] rows or for a page longer than [`NODE_WINDOW_PAGE`]; a row that does not
/// decode.
fn node_window_page(
    page: Vec<(Vec<u8>, Vec<u8>)>,
    out: &mut Vec<NodeWindow>,
) -> Result<Option<Vec<u8>>, MdError> {
    let limit = usize::try_from(NODE_WINDOW_PAGE).unwrap_or(usize::MAX);
    // SEAM-03 INV-MD-08: bounded; INV-MD-19: never a short answer in place of the whole range
    if page.len() > limit || out.len().saturating_add(page.len()) > NODE_WINDOW_MAX {
        return Err(NvStxError::builder(md::MD_BOUND_EXCEEDED).build());
    }
    let full = page.len() == limit;
    let mut next = None;
    for (k, v) in page {
        out.push(decode_record::<NodeWindow>(&k, &v)?.record);
        next = Some(k);
    }
    Ok(match next {
        Some(mut k) if full => {
            k.push(0x00);
            Some(k)
        }
        _ => None,
    })
}

/// (S6.23 J1a): the buckets `row` lists that the `stored` row does not (`None`: no stored row), each a
/// listing this write adds.
pub(crate) fn node_window_adds<'r>(
    stored: Option<&NodeWindow>,
    row: &'r NodeWindow,
) -> Vec<&'r [u8]> {
    row.buckets
        .iter()
        .map(Vec::as_slice)
        .filter(|b| !stored.is_some_and(|s| s.buckets.iter().any(|x| x.as_slice() == *b)))
        .collect()
}

/// (S6.23 J1a): whether the bucket record read for update admits a new listing of its bucket: only an `Active`
/// one (absent, `Deleting` or any other state refuses).
pub(crate) fn listing_admitted(rec: Option<&BucketRecord>) -> bool {
    rec.is_some_and(|r| r.state == BucketState::Active as i32)
}

/// (q90 Q2): the CAS half of [`TikvAuthority::bed_put_node_window`] inside `txn`: the stored revision of `key`
/// must be `expected`, and the row is put at the next revision.
///
/// S6.23 J1a (DeleteBucket against a listing): each bucket the write adds to the row has its BucketRecord read for
/// update in the same transaction and must be `Active`, else `ERR_CONCEALED_NOT_FOUND` and nothing is written. The read
/// for update leaves a Lock write on the bucket key at this commit and the row is never put there, so a DeleteBucket
/// that began before this commit conflicts at its prewrite of that key (`MD_CONFLICT`), and one that committed first
/// left the bucket `Deleting` or conflicts this commit: a listing never lands beside a DeleteBucket that missed it.
async fn node_window_put_in(
    txn: &mut Transaction,
    scope: &NamespaceScope,
    key: &[u8],
    row: &NodeWindow,
    expected: Option<u64>,
) -> Result<u64, MdError> {
    use nv_stx_metadata::authority::{BucketRecordKey, NamespaceKey as _};
    let stored = match txn
        .get(key.to_vec())
        .await
        .map_err(|e| map_client_error(&e, None))?
    {
        None => None,
        Some(v) => Some(decode_record::<NodeWindow>(key, &v)?),
    };
    // SEAM-03 INV-MD-16: the row is written only over the state its writer read
    let revision = next_revision(
        stored.as_ref().map(|s| s.revision),
        expected.map_or(Expect::Absent, Expect::Revision),
    )?;
    for b in node_window_adds(stored.as_ref().map(|s| &s.record), row) {
        let bucket = <[u8; 16]>::try_from(b)
            .ok()
            .and_then(|b| BucketId::from_bytes(b).ok())
            .ok_or_else(malformed)?;
        let bk = BucketRecordKey { bucket }.encode_in(scope)?;
        // SEAM-03 INV-MD-16: read for update, never put, so DeleteBucket's write of this key conflicts with the listing
        let rec = match txn
            .get_for_update(bk.clone())
            .await
            .map_err(|e| map_client_error(&e, None))?
        {
            None => None,
            Some(v) => Some(decode_record::<BucketRecord>(&bk, &v)?.record),
        };
        if !listing_admitted(rec.as_ref()) {
            return Err(NvStxError::builder(err::ERR_CONCEALED_NOT_FOUND).build());
        }
    }
    let value = node_window_value(scope, key, row, revision)?;
    txn.put(key.to_vec(), value)
        .await
        .map_err(|e| map_client_error(&e, None))?;
    Ok(revision)
}

/// (q90 Q2): the stored value of `row` at `key` and `revision`, owner-stamped to `scope`, read back through
/// [`decode_record`] before it is used (a writer never stores what the reader refuses).
///
/// # Errors
/// The key or body codec's refusal, or the reader's.
fn node_window_value(
    scope: &NamespaceScope,
    key: &[u8],
    row: &NodeWindow,
    revision: u64,
) -> Result<Vec<u8>, MdError> {
    let (kh, _) = validate_key(key)?;
    let mut body = Vec::new();
    row.encode_body(&mut body)?;
    let header = ValueHeader {
        domain: NodeWindow::DOMAIN,
        family: NodeWindow::FAMILY,
        protection: ValueProtection::None,
        schema_id: NodeWindow::SCHEMA_ID,
        schema_version: NodeWindow::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: *scope.tenant.as_bytes(),
        owner_namespace: *scope.namespace.as_bytes(),
        record_revision: revision,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let v = encode_value(&kh, &header, &body)?;
    // SEAM-03 INV-MD-05: the owner stamp and R9 are the reader's, checked before the write
    decode_record::<NodeWindow>(key, &v)?;
    Ok(v)
}

/// (S6.23 C1): what a MemberLease `0x21` acquire or renewal did ([`TikvAuthority::acquire_member_lease`],
/// [`TikvAuthority::renew_member_lease`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MemberLeaseCas {
    /// `row` was committed at record revision `revision`. `took_over`: an acquire that replaced another generation's
    /// row (that holder's lease may still run for one TTL on its own clock).
    Written {
        /// The row written.
        row: MemberLease,
        /// Its record revision.
        revision: u64,
        /// An acquire over another generation's row.
        took_over: bool,
    },
    /// The row names another generation or instance, is absent, or is at another revision: the holder's lease is lost;
    /// nothing was written.
    Conflict,
    /// The row is fenced: nothing was written, and the holder stops for good.
    Fenced,
}

/// (S6.23 C1): the pure half of a MemberLease write over the `stored` value bytes at `key`: the stored row is
/// decoded (owner, family and node checked; a row that does not decode is refused, never overwritten), `decide` runs
/// on it, and a write is encoded and read back through the reader's checks before it is returned. Answers the outcome
/// and the value to put (`None`: nothing is written).
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a stored or new row the codec refuses; `MD_KEY_MALFORMED` for a bad key.
pub(crate) fn member_lease_apply(
    key: &[u8],
    stored: Option<&[u8]>,
    decide: impl FnOnce(Option<(&MemberLease, u64)>) -> Result<LeaseStep, MdCodecError>,
) -> Result<(MemberLeaseCas, Option<Vec<u8>>), MdError> {
    let current = stored.map(|v| decode_member_lease(key, v)).transpose()?;
    match decide(current.as_ref().map(|(r, rev)| (r, *rev)))? {
        LeaseStep::Write {
            row,
            revision,
            took_over,
        } => {
            let v = encode_member_lease(key, &row, revision)?;
            // SEAM-03 INV-MD-05: a writer never stores what the reader refuses
            decode_member_lease(key, &v)?;
            Ok((
                MemberLeaseCas::Written {
                    row,
                    revision,
                    took_over,
                },
                Some(v),
            ))
        }
        LeaseStep::Conflict => Ok((MemberLeaseCas::Conflict, None)),
        LeaseStep::Fenced => Ok((MemberLeaseCas::Fenced, None)),
    }
}

/// One row to put: its key and its value bytes.
pub(crate) type KeyValue = (Vec<u8>, Vec<u8>);

/// (S6.23, the SEAM-03 owner's md.cleared_at gate): the pure half of the NodeMdCapabilities `0x23` write a MemberLease
/// acquire or rejoin makes in its own transaction: when `cas` wrote a lease row, the node's capabilities row at that
/// row's `(instance, generation)`, `caps` this binary's supported set ([`KNOWN_CAPS`]) and `written_tso` the
/// transaction's start TSO, at the stored row's revision + 1 (1 when absent). The stored row is decoded first (one that
/// does not decode is refused, never overwritten blindly). Answers the `(key, value)` to put, or `None` when the lease
/// answer wrote nothing (a renewal never calls it).
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a stored or new row the codec refuses; `MD_KEY_MALFORMED` for a bad node.
pub(crate) fn caps_row_apply(
    cas: &MemberLeaseCas,
    prior: Option<&[u8]>,
    stored: Option<&[u8]>,
    caps: &[u16],
    written_tso: u64,
) -> Result<Option<KeyValue>, MdError> {
    let MemberLeaseCas::Written { row, .. } = cas else {
        return Ok(None);
    };
    let node: [u8; 16] = row.node.as_slice().try_into().map_err(|_| malformed())?;
    let key = node_md_capabilities_key(&node)?;
    let stored = stored
        .map(|v| decode_node_md_capabilities(&key, v))
        .transpose()?;
    let revision = match &stored {
        None => 1,
        Some((_, rev)) => rev.checked_add(1).ok_or_else(malformed)?,
    };
    // the SEAM-03 owner's field 6: capable_since kept only over a row current for the lease as it was before this
    // acquire (`prior`, the stored lease bytes)
    let prior = prior
        .map(|v| decode_member_lease(&member_lease_key(&node)?, v))
        .transpose()?;
    let body = nv_stx_metadata::records::node_md_capabilities::row_for(
        row,
        caps,
        written_tso,
        prior.as_ref().map(|(l, _)| l),
        stored.as_ref().map(|(c, _)| c),
    )?;
    let value = encode_node_md_capabilities(&key, &body, revision)?;
    // SEAM-03 INV-MD-05: a writer never stores what the reader refuses
    decode_node_md_capabilities(&key, &value)?;
    Ok(Some((key, value)))
}

/// (S6.23 M6a): one member's activity as a release observer reads it ([`TikvAuthority::member_activity`]):
/// its MemberLease `0x21` row and its NodeWindow `0x1B` row in each namespace asked, each with its record revision.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MemberActivity {
    /// The lease row and its revision (`None`: no row).
    pub lease: Option<(MemberLease, u64)>,
    /// The window row and its revision per namespace asked, in order (`None`: no row).
    pub windows: Vec<Option<(NodeWindow, u64)>>,
}

impl MemberActivity {
    /// The revisions alone: what a release compares with what it re-reads.
    #[must_use]
    pub fn revisions(&self) -> (Option<u64>, Vec<Option<u64>>) {
        (
            self.lease.as_ref().map(|(_, r)| *r),
            self.windows
                .iter()
                .map(|w| w.as_ref().map(|(_, r)| *r))
                .collect(),
        )
    }
}

/// S6.23 M6a: what [`TikvAuthority::release_member`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseOutcome {
    /// Committed: the victim is Fenced at `cluster_epoch`; its settled window rows listed `pending_buckets` buckets.
    Released {
        /// The record's new cluster epoch.
        cluster_epoch: u64,
        /// The buckets its settled rows listed (each may hold acks of the victim that are not published).
        pending_buckets: usize,
        /// S6.23 M6b-1: the seq of its PROVISIONAL `top.membership.changed` record on the infrastructure T2 stream
        /// (partition 0), committed in the same transaction.
        audit_seq: u64,
    },
    /// The record, the victim's entry, its lease row or a window row changed since the observation: nothing written.
    Changed,
    /// S6.23 M6a (XO MAJOR, nv-stx3 option 2): on a record not `created_on_empty`, the victim has a window row and no
    /// lease row (a process from before the protocol may be writing it): never released, nothing written.
    NotAllowed,
}

/// (S6.23 M6a, the per-victim release rule decided inside the release's transaction over the values it read
/// locked): a member may be released when the record was `created_on_empty`, or it has a MemberLease `0x21` row (a
/// process of the protocol held a lease, so it sees the fence), or it has no NodeWindow `0x1B` row in any bed
/// namespace (nothing of it to settle). A member with window rows and no lease row may be a pre-protocol writer, which
/// never sees a release: never released.
///
/// q162 option A (XO, 20 Nov 2026): a member whose entry declares windowless acks (`Member::windowless_acks`) is never
/// released either. No window row lists which keys it may hold unpublished, so a release would let every other member
/// serve those keys at their prior version until it returned (the S1 window); kept, the others' META reads stay refused
/// (retryable) until it returns, publishes and clears its flag. There is no administrator path past it yet (a DELETE
/// refuses an Active member, `removed_record`); the dead-disk step is q134's, and q162 option C replaces this pause.
#[must_use]
pub fn release_allowed(
    created_on_empty: bool,
    lease_row: bool,
    window_rows: bool,
    windowless_acks: bool,
) -> bool {
    // q162 option A: a member that may hold acks no window row lists is never released by silence
    !windowless_acks && (created_on_empty || lease_row || !window_rows)
}

/// q162 option A as q163 narrows it (C2 implements B instead of the A default, 20 Nov 2026): whether `victim`'s entry
/// in `rec` declares windowless acks that no pending bucket list covers (absent entry: no), the `windowless_acks` input
/// of [`release_allowed`]. A flagged member that lists under a `protocol_floor` of at least 3 is released; its list
/// keeps its buckets refused ([`ClusterMembership::windowless_unlisted`]). Pre-list clusters keep option A.
#[must_use]
pub fn windowless_unlisted(rec: &ClusterMembership, victim: &[u8; 16]) -> bool {
    rec.windowless_unlisted(victim)
}

/// (S6.23 M6a): the pure half of [`TikvAuthority::release_member`] over the values read locked: the record
/// (`(key, value)`), the victim's lease row and its window rows (`(scope, key, value)` per namespace). Refuses
/// ([`ReleaseOutcome::Changed`]) unless the record is at `expected` and every revision equals `seen`'s, and
/// ([`ReleaseOutcome::NotAllowed`]) unless [`release_allowed`] admits the victim over these values, then writes the
/// record as [`released_record`] at the lease row's generation (0 without one) under [`check_release`], the lease row
/// fenced at its generation, and each window row [`NodeWindow::settled_by_release`] at TSO `s`, each at its next revision.
/// S6.23 M6b-1: a release also appends its PROVISIONAL `top.membership.changed` record over the infrastructure head
/// `audit` read locked ([`crate::membership_audit::infra_append`]); a `Changed` or `NotAllowed` answer writes no record.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` (the M8 release rule), `MD_VALUE_MALFORMED` (a stored value that does not decode, never
/// overwritten), `TEL_AUDIT_RESERVE_FULL` (the infrastructure head at SEAM-18 §3.9's mutation-floor: the release writes
/// nothing), the codec's.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub(crate) fn release_apply(
    record: (&[u8], Option<&[u8]>),
    lease: (&[u8], Option<&[u8]>),
    windows: &[(NamespaceScope, Vec<u8>, Option<Vec<u8>>)],
    writer: &[u8; 16],
    victim: &[u8; 16],
    expected: u64,
    seen: (Option<u64>, Vec<Option<u64>>),
    s: u64,
    audit: &ReleaseAudit<'_>,
) -> Result<(ReleaseOutcome, Vec<(Vec<u8>, Vec<u8>)>), MdError> {
    let changed = Ok((ReleaseOutcome::Changed, Vec::new()));
    let Some((old, rev)) = record
        .1
        .map(|v| decode_cluster_membership(record.0, v))
        .transpose()?
    else {
        return changed;
    };
    let row = lease
        .1
        .map(|v| decode_member_lease(lease.0, v))
        .transpose()?;
    let mut rows = Vec::with_capacity(windows.len());
    for (_, k, v) in windows {
        rows.push(
            v.as_deref()
                .map(|v| decode_record::<NodeWindow>(k, v).map(|r| (r.record, r.revision)))
                .transpose()?,
        );
    }
    let now = (
        row.as_ref().map(|(_, r)| *r),
        rows.iter().map(|w| w.as_ref().map(|(_, r)| *r)).collect(),
    );
    // SEAM-03 INV-MD-16: written only over exactly what the observer saw unchanged for T
    if rev != expected || now != seen {
        return changed;
    }
    // S6.23 M6a: the per-victim rule over what this transaction read locked, never the observer's word
    if !release_allowed(
        old.created_on_empty,
        row.is_some(),
        rows.iter().any(Option::is_some),
        windowless_unlisted(&old, victim),
    ) {
        return Ok((ReleaseOutcome::NotAllowed, Vec::new()));
    }
    let fenced_at = row.as_ref().map_or(0, |(r, _)| r.generation);
    let Some(new) = released_record(&old, victim, fenced_at) else {
        return changed;
    };
    check_release(&old, &new, writer, victim)?;
    let mut writes = Vec::new();
    let next = |r: u64| r.checked_add(1).ok_or_else(malformed);
    writes.push((
        record.0.to_vec(),
        encode_cluster_membership(record.0, &new, next(rev)?)?,
    ));
    if let Some((mut r, lrev)) = row {
        r.fenced_at_generation = r.generation;
        writes.push((
            lease.0.to_vec(),
            encode_member_lease(lease.0, &r, next(lrev)?)?,
        ));
    }
    let mut pending_buckets = 0usize;
    for ((scope, k, _), w) in windows.iter().zip(rows) {
        if let Some((w, wrev)) = w {
            pending_buckets = pending_buckets.saturating_add(w.buckets.len());
            let settled = w.settled_by_release(s);
            writes.push((
                k.clone(),
                node_window_value(scope, k, &settled, next(wrev)?)?,
            ));
        }
    }
    // SEAM-18 INV-TEL-02: the release's record in the same writes, or no release at all (S6.23 M6b-1)
    let event = crate::membership_audit::release_event(
        &crate::membership_audit::ReleaseFacts {
            writer,
            victim,
            cluster_epoch: new.cluster_epoch,
            pending_buckets,
            release_tso: s,
        },
        audit.ids,
    )?;
    let (appended, audit_writes) = crate::membership_audit::infra_append(
        audit.head.0,
        audit.head.1,
        audit.row_at_next,
        audit.sealed_through,
        event,
    )?;
    writes.extend(audit_writes);
    Ok((
        ReleaseOutcome::Released {
            cluster_epoch: new.cluster_epoch,
            pending_buckets,
            audit_seq: appended.seq,
        },
        writes,
    ))
}

/// S6.23 M6b-2: what [`rejoin_final_apply`] reads: the member's return, its counts and its record's IDs.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Rejoin<'a> {
    pub(crate) node: &'a [u8; 16],
    pub(crate) instance: &'a [u8; 16],
    pub(crate) ttl_ms: u32,
    pub(crate) renew_ms: u32,
    /// S6.23 (XO design B): what its start replay found for the acks it held, the FINAL's counts.
    pub(crate) counts: crate::membership_audit::FinalCounts,
    pub(crate) ids: &'a crate::membership_audit::ReleaseAuditIds,
}

/// (S6.23 M6b-2): the pure half of [`TikvAuthority::rejoin_member_with_final`] over the values read
/// locked: the record (`(key, value)`), the member's lease row, the infrastructure stream's rows at the locked head
/// `audit.head` (seq order) and whether the row at its `next_seq` exists. Unless the member's own entry is Fenced,
/// answers [`MemberLeaseCas::Fenced`] with nothing written; then the lease row is decided by
/// [`nv_stx_metadata::records::member_lease::rejoin_step`] (a `Conflict` or `Fenced` answer writes nothing); then the
/// FINAL record over the member's last PROVISIONAL ([`crate::membership_audit::last_release`],
/// [`crate::membership_audit::final_event`]) is appended with the lease write, or the rejoin is refused whole.
/// Answers the lease outcome, the FINAL's seq and the writes.
///
/// # Errors
/// - `ERR_FAILED_PREREQUISITE` (nv-stx3's SEAM-18 ruling): no PROVISIONAL for the member (its release record is lost:
///   it must be seen), or a FINAL for that (member, cluster epoch) already written (once per pair); one ERROR line
///   naming the member, nothing written.
/// - `TEL_AUDIT_RESERVE_FULL` at the stream's mutation-floor; `MD_VALUE_MALFORMED` for a stored value that does not
///   decode; the codec's.
#[allow(clippy::type_complexity)]
pub(crate) fn rejoin_final_apply(
    record: (&[u8], Option<&[u8]>),
    lease: (&[u8], Option<&[u8]>),
    rows: &[(u64, Vec<u8>)],
    audit: (&[u8], Option<&[u8]>, bool, u64),
    r: &Rejoin<'_>,
) -> Result<(MemberLeaseCas, Option<u64>, Vec<(Vec<u8>, Vec<u8>)>), MdError> {
    let fenced = record
        .1
        .map(|v| decode_cluster_membership(record.0, v))
        .transpose()?
        .is_some_and(|(m, _)| {
            m.member(r.node)
                .is_some_and(|e| e.member_state() == MemberState::Fenced)
        });
    if !fenced {
        return Ok((MemberLeaseCas::Fenced, None, Vec::new()));
    }
    let (cas, value) = member_lease_apply(lease.0, lease.1, |stored| {
        nv_stx_metadata::records::member_lease::rejoin_step(
            stored, r.node, r.instance, r.ttl_ms, r.renew_ms,
        )
    })?;
    let Some(value) = value else {
        return Ok((cas, None, Vec::new()));
    };
    let refuse = |why: &'static str| {
        tracing::error!(
            member = %r.node.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            code = %err::ERR_FAILED_PREREQUISITE,
            why,
            "S6.23 M6b-2: this released node's return has no FINAL top.membership.changed record to write; the rejoin \
             is refused whole (nothing written) and the node keeps its stop-for-good"
        );
        Err(NvStxError::builder(err::ERR_FAILED_PREREQUISITE).build())
    };
    // SEAM-18 INV-TEL-02: (nv-stx3's ruling) FINAL only over its release's PROVISIONAL, once per (member, epoch)
    let (last, done) = crate::membership_audit::last_release(r.node, rows)?;
    let Some(release) = last else {
        return refuse("no PROVISIONAL record of its release");
    };
    if done {
        return refuse("a FINAL record for its release exists already");
    }
    let event = crate::membership_audit::final_event(r.node, &release, &r.counts, r.ids)?;
    let (appended, audit_writes) =
        crate::membership_audit::infra_append(audit.0, audit.1, audit.2, audit.3, event)?;
    let mut writes = vec![(lease.0.to_vec(), value)];
    writes.extend(audit_writes);
    Ok((cas, Some(appended.seq), writes))
}

/// (S6.23 M6b-1): what [`release_apply`] appends its record over: the infrastructure AuditHead `0x13`
/// (`(key, value)`, read locked), whether the AuditEvent row at that head's `next_seq` exists (read locked too), the
/// newest batch's `sealed_through` (OD-TEL-24, snapshot-read: [`infra_seal::read_sealed_through`]), and the caller's
/// IDs.
pub(crate) struct ReleaseAudit<'a> {
    pub(crate) head: (&'a [u8], Option<&'a [u8]>),
    pub(crate) row_at_next: bool,
    pub(crate) sealed_through: u64,
    pub(crate) ids: &'a crate::membership_audit::ReleaseAuditIds,
}

/// (S6.23 M2/M8): the pure half of [`TikvAuthority::put_cluster_membership`] over the `stored` value bytes
/// at `key`: the stored record is decoded (a record that does not decode is refused, never overwritten), the write is
/// a revision CAS (`expected` `None`: the record must be absent; another revision is `MD_CONFLICT`), then `writer`'s
/// own-entry rule ([`check_own_change`]: `MD_SCOPE_VIOLATION`), and the new value is encoded and read back through the
/// reader's checks. Answers the new record revision and the value to put.
///
/// # Errors
/// `MD_CONFLICT`, `MD_SCOPE_VIOLATION`, `MD_VALUE_MALFORMED` (`MD_BOUND_EXCEEDED` past 256 members); nothing is
/// written on any of them.
pub(crate) fn cluster_membership_apply(
    key: &[u8],
    stored: Option<&[u8]>,
    writer: &[u8; 16],
    expected: Option<u64>,
    new: &ClusterMembership,
) -> Result<(u64, Vec<u8>), MdError> {
    let current = stored
        .map(|v| decode_cluster_membership(key, v))
        .transpose()?;
    let expect = expected.map_or(Expect::Absent, Expect::Revision);
    // SEAM-03 INV-MD-16: the record is written only over the revision its writer read
    let revision = next_revision(current.as_ref().map(|(_, r)| *r), expect)?;
    check_own_change(current.as_ref().map(|(r, _)| r), new, writer)?;
    let v = encode_cluster_membership(key, new, revision)?;
    // SEAM-03 INV-MD-05: a writer never stores what the reader refuses
    decode_cluster_membership(key, &v)?;
    Ok((revision, v))
}

/// q162 C (C1): what [`TikvAuthority::add_pending_bucket`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingAddOutcome {
    /// Committed: the bucket is listed on the writer's own entry, the record at `revision`.
    Added {
        /// The record's new revision.
        revision: u64,
    },
    /// The bucket was already listed (or the entry already has `pending_all`): nothing written.
    Listed,
    /// Committed: the list was full, so the entry's `pending_all` is set and its list cleared, the record at
    /// `revision`.
    AllPending {
        /// The record's new revision.
        revision: u64,
    },
    /// The record is absent or not at the expected revision: nothing written (the caller re-reads).
    Changed,
}

/// q162 C (C1, pure; the rule [`TikvAuthority::add_pending_bucket`] runs over the record it read locked, and test
/// stand-ins run over theirs): `stored` (the record and its revision) with `bucket` added to `writer`'s own pending
/// list ([`with_pending_bucket`]), only at revision `expected`. Answers the outcome and the record to write at
/// `expected + 1` (`None`: nothing written).
///
/// # Errors
/// `MD_SCOPE_VIOLATION` when the step is refused (a floor below 3, no own entry, an entry without the windowless flag
/// or not in an own state, a zero bucket) or the result breaks the own-entry rule; `MD_VALUE_MALFORMED` at revision
/// overflow. Nothing is written on any of them.
pub fn pending_bucket_step(
    stored: Option<(&ClusterMembership, u64)>,
    writer: &[u8; 16],
    bucket: &[u8; 16],
    expected: u64,
) -> Result<(PendingAddOutcome, Option<ClusterMembership>), MdError> {
    let Some((old, rev)) = stored else {
        return Ok((PendingAddOutcome::Changed, None));
    };
    // SEAM-03 INV-MD-16: written only over the revision its writer read
    if rev != expected {
        return Ok((PendingAddOutcome::Changed, None));
    }
    let revision = rev.checked_add(1).ok_or_else(malformed)?;
    let (outcome, new) = match with_pending_bucket(old, writer, bucket) {
        PendingStep::Unchanged => return Ok((PendingAddOutcome::Listed, None)),
        PendingStep::Refused => {
            return Err(MdCodecError::ScopeViolation(
                "a pending bucket added other than to the writer's own windowless entry at floor 3",
            )
            .into());
        }
        PendingStep::Added(new) => (PendingAddOutcome::Added { revision }, new),
        PendingStep::Overflow(new) => (PendingAddOutcome::AllPending { revision }, new),
    };
    // M8: the add is an own-entry change, never another member's
    check_own_change(Some(old), &new, writer)?;
    Ok((outcome, Some(new)))
}

/// q162 C (C1): the byte half of [`TikvAuthority::add_pending_bucket`] over the `stored` value at `key`
/// ([`pending_bucket_step`]), the new value encoded and read back through the reader's checks.
///
/// # Errors
/// As [`pending_bucket_step`]; `MD_VALUE_MALFORMED` for a stored record that does not decode (never overwritten).
pub(crate) fn pending_bucket_apply(
    key: &[u8],
    stored: Option<&[u8]>,
    writer: &[u8; 16],
    bucket: &[u8; 16],
    expected: u64,
) -> Result<(PendingAddOutcome, Option<Vec<u8>>), MdError> {
    let current = stored
        .map(|v| decode_cluster_membership(key, v))
        .transpose()?;
    let (outcome, new) = pending_bucket_step(
        current.as_ref().map(|(r, rev)| (r, *rev)),
        writer,
        bucket,
        expected,
    )?;
    let (
        Some(new),
        PendingAddOutcome::Added { revision } | PendingAddOutcome::AllPending { revision },
    ) = (new, outcome)
    else {
        return Ok((outcome, None));
    };
    let v = encode_cluster_membership(key, &new, revision)?;
    // SEAM-03 INV-MD-05: a writer never stores what the reader refuses
    decode_cluster_membership(key, &v)?;
    Ok((outcome, Some(v)))
}

/// The infrastructure audit head as a product membership write read it locked ([`product_membership_apply`]).
#[derive(Clone, Copy, Debug)]
pub(crate) struct HeadRead<'a> {
    pub(crate) key: &'a [u8],
    pub(crate) value: Option<&'a [u8]>,
    /// Whether the AuditEvent row at the head's `next_seq` exists.
    pub(crate) row_at_next: bool,
    /// OD-TEL-24: the newest batch's `last_audit_seq` ([`infra_seal::read_sealed_through`]).
    pub(crate) sealed_through: u64,
}

/// SKEW-STALE-READ (nv-stx3's R38; the pure half of [`TikvAuthority::put_cluster_membership_product`]):
/// [`cluster_membership_apply`] over the `stored` record, then, when this write is `writer`'s own seed (the record was
/// absent) or self-add (the stored record did not name it, the new one does), exactly one `top.membership.changed`
/// record (SEEDED or SELF_ADDED, [`crate::membership_audit::self_event`]) appended to the infrastructure stream over
/// the locked `head` in the same writes. Any other own write (a join of an entry the record already names, an
/// Active or Drained CAS, a flag clear) appends nothing. Answers the new revision, the change audited and the writes.
///
/// # Errors
/// As [`cluster_membership_apply`]; `TEL_AUDIT_RESERVE_FULL` at the stream's floor (nothing written);
/// `MD_VALUE_MALFORMED` for a head that does not decode; `ERR_INTERNAL` if the event's codec refuses it.
pub(crate) fn product_membership_apply(
    key: &[u8],
    stored: Option<&[u8]>,
    writer: &[u8; 16],
    expected: Option<u64>,
    new: &ClusterMembership,
    head: HeadRead<'_>,
    ids: &crate::membership_audit::ReleaseAuditIds,
) -> Result<
    (
        u64,
        Option<crate::membership_audit::SelfChange>,
        crate::membership_audit::Writes,
    ),
    MdError,
> {
    use crate::membership_audit::SelfChange;
    let named = stored
        .map(|v| decode_cluster_membership(key, v))
        .transpose()?
        .map(|(r, _)| r.member(writer).is_some());
    let (revision, value) = cluster_membership_apply(key, stored, writer, expected, new)?;
    let change = match named {
        _ if new.member(writer).is_none() => None,
        None => Some(SelfChange::Seeded),
        Some(false) => Some(SelfChange::SelfAdded),
        Some(true) => None,
    };
    let mut writes = vec![(key.to_vec(), value)];
    if let Some(c) = change {
        // SEAM-18 INV-TEL-02: no seed or self-add without its record, in the same transaction
        let event = crate::membership_audit::self_event(c, writer, new.cluster_epoch, ids)?;
        let (_, audit) = crate::membership_audit::infra_append(
            head.key,
            head.value,
            head.row_at_next,
            head.sealed_through,
            event,
        )?;
        writes.extend(audit);
    }
    Ok((revision, change, writes))
}

/// S6.23 (b2): the nodes an own write of the ClusterMembership record adds (`new`'s entries `stored` does not name;
/// every entry when there is no record), as `put_cluster_membership` and `put_cluster_membership_product` check them
/// against the S6.23 floor.
///
/// # Errors
/// `MD_VALUE_MALFORMED` (and the codec's other errors) for a stored record that does not decode.
pub(crate) fn membership_added(
    key: &[u8],
    stored: Option<&[u8]>,
    new: &ClusterMembership,
) -> Result<Vec<Vec<u8>>, MdError> {
    let old = stored
        .map(|v| decode_cluster_membership(key, v))
        .transpose()?;
    Ok(delete_mark_floor::added_nodes(
        old.as_ref().map(|(r, _)| r),
        new,
    ))
}

/// What the S6.23 floor check of one add read in its transaction: the floor row, each added node's MemberLease and
/// NodeMdCapabilities rows (`delete_mark_floor::join_floor_reads`), and the transaction's TSO.
pub(crate) struct FloorRead<'a> {
    pub(crate) floor: Option<&'a [u8]>,
    pub(crate) joiners: &'a [delete_mark_floor::Joiner<'a>],
    pub(crate) tso: u64,
}

/// SKEW-STALE-READ + S6.23 (b2): every write of a product node's own ClusterMembership write, planned from what its
/// transaction read: [`product_membership_apply`] (the record, and a SEEDED or SELF_ADDED row for a seed or self-add),
/// then the S6.23 floor's add rule over the added nodes (`delete_mark_floor::join_floor_apply`), exactly as
/// `put_cluster_membership` applies it: under the floor a joiner without md.cleared_at + md.delete-mark at its current
/// lease (or advertised at generation 0 with no lease) refuses the whole write, nothing written; an admitted joiner's
/// capabilities row is rewritten with `added_tso`. No floor: nothing is checked or added.
///
/// # Errors
/// As [`product_membership_apply`]; `MD_UNKNOWN_REQUIRED_CAPABILITY` for a joiner the floor refuses.
pub(crate) fn product_membership_floor_apply(
    key: &[u8],
    stored: Option<&[u8]>,
    writer: &[u8; 16],
    expected: Option<u64>,
    new: &ClusterMembership,
    (head, ids): (HeadRead<'_>, &crate::membership_audit::ReleaseAuditIds),
    floor: FloorRead<'_>,
) -> Result<(u64, crate::membership_audit::Writes), MdError> {
    let (revision, _, mut writes) =
        product_membership_apply(key, stored, writer, expected, new, head, ids)?;
    writes.extend(delete_mark_floor::join_floor_apply(
        floor.floor,
        floor.joiners,
        floor.tso,
    )?);
    Ok((revision, writes))
}

/// One lock of a lock census ([`TikvAuthority::sweep_locks`]): key classes and numbers, never key bytes (SEAM-18,
/// INV-MD-41).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CensusLock {
    /// TiKV `Op` (0 Put, 1 Del, 2 Lock, 3 Rollback, 4 Insert, 5 PessimisticLock, 6 CheckNotExists).
    pub kind: i32,
    /// The locked key's domain-class byte (`0x30` namespace) and record family; -1 when the header does not parse.
    pub domain: i32,
    pub family: i32,
    /// The primary's record family; -1 when the header does not parse.
    pub primary_family: i32,
    /// Both the key and its primary lie inside the scanned namespace range.
    pub in_range: bool,
    pub ttl_ms: u64,
    pub async_commit: bool,
    /// The lock's start_ts.
    pub version: u64,
    pub min_commit_ts: u64,
    pub for_update_ts: u64,
    pub secondaries: usize,
}

/// What one lock sweep ([`TikvAuthority::sweep_locks`]) saw and left.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockSweep {
    /// The timestamp the sweep scanned up to: only locks of transactions started at or before it are seen.
    pub upto: u64,
    /// The locks the first scan found.
    pub before: Vec<CensusLock>,
    /// The locks a second scan, after the resolution, still found (live, unexpired ones; never rolled back).
    pub left: Vec<CensusLock>,
}

/// The largest stored ObjectHead `0x10` value a batch read is sized for (a head carries IDs, a summary and a root
/// reference; a larger answer would only make the batch read fail, never pass).
const HEAD_VALUE_MAX: usize = 4 * 1024;

/// The most locks one sweep scan lists.
const SWEEP_SCAN_LIMIT: u32 = 4096;

/// CP-019's `MetadataAuthority` (§3.7a) over one TiKV/PD deployment.
pub struct TikvAuthority {
    client: TransactionClient,
    one_pc: OnePcGate,
    /// S6 B1: this process's read leases (storage's bed build); `None` everywhere else, where every listed holder is
    /// another process's, so a write that revokes one always waits.
    leases: Option<std::sync::Arc<crate::read_lease::ReadLeases>>,
    /// S6 B1: how long a write that revoked another process's lease waits after its commit returned.
    lease_wait: Duration,
    /// SEAM-03 §3.14: this broker instance's MVCC lease (storage's build); `None` for tests and bed tools, whose
    /// transactions live far below `min_mvcc_history`.
    gc: Option<std::sync::Arc<crate::gc_safepoint::BrokerLease>>,
    /// SEAM-06 §3.15 / nv-stx's SEAM-03 ruling (b) condition 3: the node whose TimeFrontier writes this authority
    /// certifies, set once from the hosting service's verified identity; `None` refuses every frontier write.
    time_writer: Option<[u8; 16]>,
    /// S6.28 step 2: whether ObjectHead rows are stored in their object group (metadata layout 4), set from the
    /// recorded layout by [`TikvAuthority::check_metadata_layout`] before anything is served; layout 3 until then.
    heads_grouped: std::sync::atomic::AtomicBool,
    /// (S3.5 key-on (c)) Test seam, [`TikvAuthority::set_guard_held_pause_for_test`]: awaited inside a transaction
    /// that carries a `Guard::PolicyGuards`, while it holds its guard locks. Never in a product or bed build.
    #[cfg(any(test, feature = "test-doubles"))]
    guard_held_pause: std::sync::Mutex<Option<GuardHeldPause>>,
    /// S4.15 MV-c (SEAM-03 §3.22): seals the values of a namespace that selected `Sealed` and opens `0x02` values on
    /// every read ([`TikvAuthority::with_value_keys`]); `None` when no key provider is wired, which refuses both.
    sealer: Option<std::sync::Arc<crate::value_seal::ValueSealer>>,
    /// S4.15 MV-c: each namespace's metadata-value selection, cached once its NamespaceSecurityProfile `0xC0` exists
    /// (immutable, SEAM-02 §3.9); a namespace with no profile is read again on its next write.
    selections: std::sync::Mutex<
        std::collections::BTreeMap<NamespaceScope, nv_stx_types::profile::MetadataValueProtection>,
    >,
    /// S6.23 M6a: this process's membership fence on its write commits (a storage node's that is a declared member, set once before its start
    /// replay, [`TikvAuthority::install_member_fence`]); unset everywhere else.
    member_fence: OnceLock<MemberFence>,
    /// (OQ-D0-17 (B) slice 1) The broker's meta-health reader over the PD endpoints and link [`TikvAuthority::connect`]
    /// was given; `None` for an authority built from a bare client.
    meta_health: Option<crate::meta_health::MetaHealthReader>,
}

/// (S6.23 M6a, review HIGH-2: a released process never commits a publication over a later DELETE): the node
/// whose MemberLease `0x21` row fences this process's write commits, the freshness bound `fresh_ms` (the lease's
/// self-fence bound L) and the commit TSO of this process's last own lease write (0: none known, as in a start replay,
/// which runs before the lease).
///
/// The check (`TikvTxn::commit_many`, after every lock of the transaction is held and before its prewrite): `X` is the
/// transaction's own latest `for_update_ts` ([`fence_ts`]; vendored patch 0010), no TSO of its own (the XO, 15
/// November 2026: TSO is already ~22 % of a c1 PUT on arm64); unless [`fence_needs_read`] says `X` is within
/// `fresh_ms` of that lease write and was obtained less than `fresh_ms` ago on the monotonic clock
/// ([`fence_read_at_aged`]), the own row is read at `X`; a fenced row ([`MemberLease::fenced_at_generation`]
/// non-zero: a release committed at or before `X`) refuses the commit `MD_INSTANCE_FENCED` with nothing written.
///
/// Why `X` is enough. Every key this commit locked was locked at a `for_update_ts` `F_k <= X` (the client pushes each
/// request's `for_update_ts` into the transaction's maximum before sending it, `TikvTxn::lock_batch` and `read_at`
/// retake a lost lock at a fresh one, and every lock of the write set is taken by `apply` before this check); TiKV
/// grants a pessimistic lock at `F` only if no write on the key committed after `F` (else a PessimisticRetry
/// conflict, retaken at a fresh, larger `F`, which then raises `X`), and the client sends no lock-with-conflict
/// mode. An unlocked insert (vendored patch 0004) is constraint-checked at prewrite against every write committed after the
/// start timestamp, which is at or below `X`. So no write on a key of this commit committed in `(F_k, acquisition]`,
/// and a later one waits on this lock. A release committed at or before `X`: the read at `X` sees it (fresh cannot
/// apply: fresh means `X < renewal + L < renewal + T <` the release's commit). A release committed after `X`, and any
/// DELETE after it (so committing after `X >= F_k`): it cannot have committed before this commit's lock of the key
/// (that lock would have conflicted and been retaken above it), so it waits on that lock and orders after this commit
/// (or rolls this transaction back once its lock TTL ran out). Not the start timestamp alone: a lock that loses to a
/// newer write is retaken at a fresh `for_update_ts` and reads the newest value, so a transaction begun before a
/// release can still lock and read the head a later DELETE left; that retake raises `X` above the DELETE, so above the
/// release.
#[derive(Debug)]
pub(crate) struct MemberFence {
    node: [u8; 16],
    /// S6.23 MAJOR-B: this process's instance ID (`TikvAuthority::bind_member_instance`), the only instance a
    /// HeldKeyMarker `0x1D` it writes may name; unset: every marker write refused.
    instance: OnceLock<[u8; 16]>,
    fresh_ms: u64,
    renewed_ts: AtomicU64,
    logged: std::sync::atomic::AtomicBool,
}

/// (S6.23 M6a): whether a commit whose fence timestamp ([`fence_ts`]) is `x_ts` must read its own lease row:
/// no own lease write is known (`renewed_ts` 0), or `x_ts` is `fresh_ms` or more (TSO physical milliseconds) past it. Within `fresh_ms` no
/// release can have committed: the observer must see the row unchanged for T (`membership.release_after_ms`, above the
/// self-fence bound plus a margin) from at or after that write's commit before its release transaction starts.
#[must_use]
pub fn fence_needs_read(x_ts: u64, renewed_ts: u64, fresh_ms: u64) -> bool {
    renewed_ts == 0 || (x_ts >> 18).saturating_sub(renewed_ts >> 18) >= fresh_ms
}

/// (S6.23 M6a): the fence timestamp `X` of a pessimistic write commit ([`MemberFence`]): its own latest
/// `for_update_ts`, or its start timestamp when it requested no lock (`None`; its only writes are then unlocked
/// inserts, constraint-checked against the start timestamp). Never a TSO of its own.
#[must_use]
pub fn fence_ts(start_ts: u64, for_update_ts: Option<u64>) -> u64 {
    for_update_ts.map_or(start_ts, |f| f.max(start_ts))
}

/// (S6.23 M6a): the fence's one decision over the transaction's own timestamps: `None` admits with no read
/// (fresh), `Some(x)` reads the own row at `x` = [`fence_ts`]. No arm takes a TSO.
#[must_use]
pub fn fence_read_at(
    start_ts: u64,
    for_update_ts: Option<u64>,
    renewed_ts: u64,
    fresh_ms: u64,
) -> Option<u64> {
    let x = fence_ts(start_ts, for_update_ts);
    fence_needs_read(x, renewed_ts, fresh_ms).then_some(x)
}

/// (S6.23 M6a stall guard, XO 15 November 2026): [`fence_read_at`], except that a commit whose `X` was obtained
/// `fresh_ms` or more ago on this process's monotonic clock (`x_age`, from before the request that obtained it) reads
/// at `X` even when `X` is fresh on TiKV time: a stall between the last lock and the prewrite cannot land a commit
/// judged fresh after a release. `fresh_ms` (L), not T − L: stricter, and no new input.
#[must_use]
pub fn fence_read_at_aged(
    start_ts: u64,
    for_update_ts: Option<u64>,
    renewed_ts: u64,
    fresh_ms: u64,
    x_age: Duration,
) -> Option<u64> {
    if x_age.as_millis() >= u128::from(fresh_ms) {
        return Some(fence_ts(start_ts, for_update_ts));
    }
    fence_read_at(start_ts, for_update_ts, renewed_ts, fresh_ms)
}

/// (S6.23 M6a): whether an own MemberLease row read by the fence says a release fenced this node (absent: no
/// process of the protocol ever held it, so no one-sync ack of it exists to protect).
#[must_use]
pub fn member_row_fenced(row: Option<&MemberLease>) -> bool {
    row.is_some_and(|r| r.fenced_at_generation != 0)
}

/// S6.23 M9-1 (the SEAM-03 owner's D3-c condition, unfenced unchanged): a commit's withdraw-only decision, `decide`
/// run only when this authority has a membership fence installed (`fenced`). With none, nothing of the write set is
/// decoded and the answer is a refusal no fence ever consults.
pub(crate) fn fence_write_set(
    fenced: bool,
    decide: impl FnOnce() -> Result<usize, &'static str>,
) -> Result<usize, &'static str> {
    if fenced {
        decide()
    } else {
        Err("no membership fence installed")
    }
}

/// The [`TikvAuthority::set_guard_held_pause_for_test`] test seam: one future per paused transaction.
#[cfg(any(test, feature = "test-doubles"))]
pub type GuardHeldPause = std::sync::Arc<
    dyn Fn() -> core::pin::Pin<Box<dyn core::future::Future<Output = ()> + Send>> + Send + Sync,
>;

/// How long after TiKV declined a one-phase commit new transactions commit in two phases (D37; XO, 7 November 2026,
/// on #1154's review L2): the retry of the declined transaction runs in 2PC, so a write set TiKV always declines can
/// never loop through the publish retries.
const ONE_PC_HOLD_MS: u64 = 1_000;

/// When this authority last saw TiKV decline a one-phase commit: milliseconds since [`OnePcGate::epoch`] plus 1, or 0
/// for never.
#[derive(Default)]
struct OnePcGate(AtomicU64);

impl OnePcGate {
    fn epoch() -> Instant {
        static EPOCH: OnceLock<Instant> = OnceLock::new();
        *EPOCH.get_or_init(Instant::now)
    }

    fn now_ms() -> u64 {
        u64::try_from(Self::epoch().elapsed().as_millis())
            .unwrap_or(u64::MAX - 1)
            .saturating_add(1)
    }

    fn declined(&self) {
        self.0.store(Self::now_ms(), Ordering::Relaxed);
    }

    fn allows(&self) -> bool {
        one_pc_allowed(self.0.load(Ordering::Relaxed), Self::now_ms())
    }
}

/// Whether a transaction begun at `now_ms` may try a one-phase commit, given the last decline at `declined_ms` (0:
/// never).
fn one_pc_allowed(declined_ms: u64, now_ms: u64) -> bool {
    declined_ms == 0 || now_ms.saturating_sub(declined_ms) >= ONE_PC_HOLD_MS
}

impl TikvAuthority {
    /// Storage's crash replay's fast classification (the bench (A) crash replay, XO 9 November 2026; every build since
    /// S1.23 P3b-2): the current generation of each
    /// `(bucket, key)` head of `scope`, all read at ONE snapshot timestamp; `None` for an absent head, one a lock holds
    /// at that timestamp (never read, never waited for), or one whose current is not a generation. Every value passes the §3.5 owner check (`decode_record`).
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` or the key codec's for a bad key; the metadata store's for a failed read; the value codec's
    /// for a head that does not decode. One error answers the whole call (the caller then takes the slow path).
    pub async fn head_generations(
        &self,
        scope: &NamespaceScope,
        keys: &[(BucketId, nv_stx_types::name::ObjectKey)],
    ) -> Result<Vec<Option<[u8; 16]>>, MdError> {
        use nv_stx_metadata::authority::NamespaceKey;
        let encoded = keys
            .iter()
            .map(|(bucket, key)| {
                ObjectHeadKey {
                    bucket: *bucket,
                    key: key.clone(),
                }
                .encode_in(scope)
            })
            .collect::<Result<Vec<_>, _>>()?;
        // SEAM-03 INV-MD-62: one timestamp for every head of the call
        let (ts, mut snap) = self.snapshot_at(None).await?;
        // a head a crashed publication still locks (a live async-commit prewrite, unresolvable until its TTL runs out)
        // would fail the whole batch read after the client's lock backoff (#1552 crash series, 8 November 2026): the
        // locks at the snapshot's timestamp are found first and handed to the reader resolution (one pass, no wait: a
        // final transaction's lock is resolved at once); the heads of the locks still live are not read (answered
        // `None`: the caller's per-object step waits them out); a lock that appears after the scan still fails the read
        // (the slow path)
        // S6.28 step 2: TiKV's locks sit on the stored keys (a head's group key under layout 4), so the lock scan and its
        // match run on the stored keys and the held ones map back to the logical keys the read uses
        let place = self.placement();
        let stored: Vec<Vec<u8>> = encoded.iter().map(|k| place.store_key(k.clone())).collect();
        let wanted: std::collections::HashSet<&Vec<u8>> = stored.iter().collect();
        let locked: std::collections::HashSet<Vec<u8>> = match (
            stored.iter().min(),
            stored.iter().max(),
        ) {
            (Some(lo), Some(hi)) => {
                let mut end = hi.clone();
                end.push(0);
                let locks = self
                    .client
                    .scan_locks(
                        &tikv_client::Timestamp::from_version(ts),
                        lo.clone()..end,
                        SWEEP_SCAN_LIMIT,
                    )
                    .await
                    .map_err(|e| map_client_error(&e, None))?;
                if locks.len() >= SWEEP_SCAN_LIMIT as usize {
                    // the scan may be cut short: no head of the call is trusted
                    return Err(NvStxError::builder(md::MD_CONFLICT).build());
                }
                let ours: Vec<tikv_client::ProtoLockInfo> = locks
                    .into_iter()
                    .filter(|l| wanted.contains(&l.key))
                    .collect();
                let live = if ours.is_empty() {
                    ours
                } else {
                    self.client
                        .resolve_locks(
                            ours,
                            tikv_client::Timestamp::from_version(ts),
                            tikv_client::Backoff::no_backoff(),
                        )
                        .await
                        .map_err(|e| map_client_error(&e, None))?
                };
                let held: std::collections::HashSet<Vec<u8>> = live
                    .iter()
                    .map(|l| place.logical_key(l.key.clone()))
                    .collect();
                if !held.is_empty() {
                    let oldest = live.iter().map(|l| l.lock_version).min().unwrap_or(0);
                    let ttl = live.iter().map(|l| l.lock_ttl).max().unwrap_or(0);
                    tracing::warn!(
                        heads = keys.len(),
                        locked = held.len(),
                        lock.oldest_version = oldest,
                        lock.max_ttl_ms = ttl,
                        "cp-019: heads a lock holds are left unread (the caller's per-object step waits them out)"
                    );
                }
                held
            }
            _ => std::collections::HashSet::new(),
        };
        let readable: Vec<Vec<u8>> = encoded
            .iter()
            .filter(|k| !locked.contains(*k))
            .cloned()
            .collect();
        let mut values = snap
            .get_many(readable.clone(), HEAD_VALUE_MAX)
            .await?
            .into_iter();
        encoded
            .iter()
            .map(|k| {
                if locked.contains(k) {
                    return Ok(None);
                }
                match values.next().flatten() {
                    None => Ok(None),
                    Some(bytes) => {
                        let head = decode_record::<ObjectHead>(k, &bytes)?.record;
                        Ok(<[u8; 16]>::try_from(head.current.as_slice()).ok())
                    }
                }
            })
            .collect()
    }

    /// Option (A)'s versioning rule (XO 9 November 2026; every build since S1.23 P3b-2): the `versioning` state of every bucket of `scope`,
    /// read at one snapshot over the namespace's BucketRecord `0x03` rows, each through [`decode_record`] (the §3.5
    /// owner check). More than 4,096 buckets is `MD_BOUND_EXCEEDED`, never a short answer.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for a zero ID; `MD_BOUND_EXCEEDED`; a row that does not decode; the metadata store's.
    pub async fn bucket_versioning(
        &self,
        scope: &NamespaceScope,
    ) -> Result<Vec<(Vec<u8>, i32)>, MdError> {
        const MAX: usize = 4096;
        let start = nv_stx_metadata::key::KeyBuf::namespace(
            scope.tenant.as_bytes(),
            scope.namespace.as_bytes(),
            nv_stx_metadata::authority::FAMILY_BUCKET_RECORD,
        )
        .and_then(nv_stx_metadata::key::KeyBuf::finish)
        .map_err(|_| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
        let end = nv_stx_metadata::key::strinc(&start)
            .map_err(|_| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
        let (_, mut snap) = self.snapshot_at(None).await?;
        let limit = u32::try_from(MAX + 1).unwrap_or(u32::MAX);
        let rows = PolicySnapshot::scan(&mut snap, start, end, limit).await?;
        if rows.len() > MAX {
            return Err(NvStxError::builder(md::MD_BOUND_EXCEEDED).build());
        }
        rows.iter()
            .map(|(k, v)| {
                decode_record::<BucketRecord>(k, v)
                    .map(|r| (r.record.bucket_id.clone(), r.record.versioning))
            })
            .collect()
    }

    /// One fresh TSO (the bound a later [`TikvAuthority::sweep_locks`] scans up to).
    ///
    /// # Errors
    /// The metadata store's.
    pub async fn current_ts(&self) -> Result<u64, MdError> {
        Ok(self
            .client
            .current_timestamp()
            .await
            .map_err(|e| map_client_error(&e, None))?
            .version())
    }

    /// (q90 Q2): `node`'s NodeWindow `0x1B` row in `scope`'s namespace and its record revision, read at one
    /// fresh timestamp through [`decode_record`] (the §3.5 owner check, and R9: a body naming another node is refused);
    /// `None` when the node has no row.
    ///
    /// The `bed_` name is historical: since S6.29-P4a a product start on a multi-holder catalog calls the three
    /// NodeWindow calls ([`Self::bed_node_windows`], [`Self::bed_put_node_window`]) too.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for a zero ID; a row that does not decode; the metadata store's.
    pub async fn bed_node_window(
        &self,
        scope: &NamespaceScope,
        node: nv_stx_types::id::NodeId,
    ) -> Result<Option<(NodeWindow, u64)>, MdError> {
        use nv_stx_metadata::authority::NamespaceKey;
        let key = NodeWindowKey { node }.encode_in(scope)?;
        let (_, mut snap) = self.snapshot_at(None).await?;
        match PolicySnapshot::get(&mut snap, key.clone()).await? {
            None => Ok(None),
            Some(v) => {
                let r = decode_record::<NodeWindow>(&key, &v)?;
                Ok(Some((r.record, r.revision)))
            }
        }
    }

    /// (q90 Q3): every NodeWindow `0x1B` row of `scope`'s namespace at one fresh snapshot, with that
    /// snapshot's timestamp (the barrier's `T_R`). The rows are read in pages of [`NODE_WINDOW_PAGE`] and each passes
    /// [`decode_record`] (owner check, R9); more than [`NODE_WINDOW_MAX`] rows is `MD_BOUND_EXCEEDED`, never a short
    /// answer (Q1 review L3: a full page is never taken as the whole namespace). A bed's, and (S6.29-P4a) a
    /// multi-holder product start's.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for a zero ID; `MD_BOUND_EXCEEDED`; a row that does not decode; the metadata store's.
    pub async fn bed_node_windows(
        &self,
        scope: &NamespaceScope,
    ) -> Result<(u64, Vec<NodeWindow>), MdError> {
        let start = nv_stx_metadata::key::KeyBuf::namespace(
            scope.tenant.as_bytes(),
            scope.namespace.as_bytes(),
            nv_stx_metadata::authority::FAMILY_NODE_WINDOW,
        )
        .and_then(nv_stx_metadata::key::KeyBuf::finish)
        .map_err(|_| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
        let end = nv_stx_metadata::key::strinc(&start)
            .map_err(|_| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
        let (ts, mut snap) = self.snapshot_at(None).await?;
        let mut rows = Vec::new();
        let mut from = Some(start);
        while let Some(f) = from {
            let page = PolicySnapshot::scan(&mut snap, f, end.clone(), NODE_WINDOW_PAGE).await?;
            from = node_window_page(page, &mut rows)?;
        }
        Ok((ts, rows))
    }

    /// (q90 Q2): writes `row` as its node's NodeWindow row in `scope`'s namespace, only over the revision its
    /// writer last wrote (`expected`; `None`: no row yet), in one optimistic transaction. Another revision, or another
    /// writer's commit racing it, is `MD_CONFLICT` and writes nothing, so two processes claiming one node never
    /// overwrite each other's listing silently. Returns the new revision. A bed's, and (S6.29-P4a) a multi-holder
    /// product start's, each writing only its own node's row.
    ///
    /// S6.23 J1a: a write that adds a bucket to the row reads that bucket's record for update and refuses unless it is
    /// `Active` ([`node_window_put_in`]).
    ///
    /// # Errors
    /// `MD_CONFLICT`; `ERR_CONCEALED_NOT_FOUND` for an added bucket that is not `Active` in the namespace;
    /// `MD_VALUE_MALFORMED` for a row its body rules refuse; the metadata store's.
    pub async fn bed_put_node_window(
        &self,
        scope: &NamespaceScope,
        row: &NodeWindow,
        expected: Option<u64>,
    ) -> Result<u64, MdError> {
        use nv_stx_metadata::authority::NamespaceKey;
        let key = row.key()?.encode_in(scope)?;
        let active = self.gc_enter()?;
        let mut txn = self
            .client
            .begin_with_options(TransactionOptions::new_optimistic().drop_check(CheckLevel::Warn))
            .await
            .map_err(|e| map_client_error(&e, None))?;
        if let Some(a) = &active {
            a.started(txn.start_timestamp().version());
        }
        match node_window_put_in(&mut txn, scope, &key, row, expected).await {
            Ok(revision) => match txn.commit().await {
                Ok(_) => Ok(revision),
                Err(e) => {
                    let _ = txn.rollback().await;
                    Err(map_client_error(&e, None))
                }
            },
            Err(e) => {
                let _ = txn.rollback().await;
                Err(e)
            }
        }
    }

    /// (S6.23 C1, the writer lease): acquires `node`'s MemberLease `0x21` row for the process `instance`, in
    /// one optimistic transaction that reads the row and writes it at the next record revision with generation =
    /// stored + 1 (1 when absent) and `renew_seq` 0 ([`member_lease_apply`] over `acquire_step`). Two processes
    /// acquiring at once never both commit (the later commit is `MD_CONFLICT`). A fenced row is never acquired
    /// ([`MemberLeaseCas::Fenced`]). The row stores no clock reading: the caller times its lease on its own monotonic
    /// clock from before this call.
    ///
    /// # Errors
    /// `MD_KEY_MALFORMED` for a zero node; `MD_VALUE_MALFORMED` for timing outside the rule or a stored row that does not
    /// decode (never overwritten blindly); the metadata store's (a racing writer is `MD_CONFLICT`).
    pub async fn acquire_member_lease(
        &self,
        node: nv_stx_types::id::NodeId,
        instance: [u8; 16],
        ttl_ms: u32,
        renew_ms: u32,
    ) -> Result<MemberLeaseCas, MdError> {
        let n = *node.as_bytes();
        // S6.23: an acquire advertises this binary's capabilities (NodeMdCapabilities) in its own transaction
        self.member_lease_cas(node, true, move |stored| {
            nv_stx_metadata::records::member_lease::acquire_step(
                stored, &n, &instance, ttl_ms, renew_ms,
            )
        })
        .await
    }

    /// (S6.23 C1): renews `node`'s MemberLease row held by `(instance, generation)`, whose holder last wrote
    /// revision `expected` (`None` after a write whose outcome it did not learn), in one optimistic transaction: the
    /// row with `renew_seq + 1` at the next revision. Another generation or instance, no row or another revision is
    /// [`MemberLeaseCas::Conflict`] and a fenced row [`MemberLeaseCas::Fenced`], both writing nothing.
    ///
    /// # Errors
    /// As [`Self::acquire_member_lease`].
    pub async fn renew_member_lease(
        &self,
        node: nv_stx_types::id::NodeId,
        instance: [u8; 16],
        generation: u64,
        expected: Option<u64>,
    ) -> Result<MemberLeaseCas, MdError> {
        // a renewal never writes the capabilities row
        self.member_lease_cas(node, false, move |stored| {
            nv_stx_metadata::records::member_lease::renew_step(
                stored, &instance, generation, expected,
            )
        })
        .await
    }

    /// The transaction of [`Self::acquire_member_lease`] and [`Self::renew_member_lease`]: read the row,
    /// [`member_lease_apply`] `decide`, write and commit (or roll back with nothing written). S6.23: with `advertise`
    /// (an acquire or a rejoin, never a renewal) a written lease row is accompanied, in the same transaction, by the
    /// node's NodeMdCapabilities row at its new `(instance, generation)` ([`caps_row_apply`]).
    async fn member_lease_cas(
        &self,
        node: nv_stx_types::id::NodeId,
        advertise: bool,
        decide: impl FnOnce(Option<(&MemberLease, u64)>) -> Result<LeaseStep, MdCodecError>,
    ) -> Result<MemberLeaseCas, MdError> {
        let key = member_lease_key(node.as_bytes())?;
        let caps_key = node_md_capabilities_key(node.as_bytes())?;
        let active = self.gc_enter()?;
        let mut txn = self
            .client
            .begin_with_options(TransactionOptions::new_optimistic().drop_check(CheckLevel::Warn))
            .await
            .map_err(|e| map_client_error(&e, None))?;
        if let Some(a) = &active {
            a.started(txn.start_timestamp().version());
        }
        let stored = match txn.get(key.clone()).await {
            Ok(v) => v,
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(map_client_error(&e, None));
            }
        };
        let (answer, write) = match member_lease_apply(&key, stored.as_deref(), decide) {
            Ok(a) => a,
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        };
        let Some(value) = write else {
            let _ = txn.rollback().await;
            return Ok(answer);
        };
        // S6.23 (the SEAM-03 owner's md.cleared_at gate): the capabilities row commits with the lease row or not at all
        let caps = if advertise {
            let stored_caps = match txn.get(caps_key).await {
                Ok(v) => v,
                Err(e) => {
                    let _ = txn.rollback().await;
                    return Err(map_client_error(&e, None));
                }
            };
            let tso = txn.start_timestamp().version();
            match caps_row_apply(
                &answer,
                stored.as_deref(),
                stored_caps.as_deref(),
                KNOWN_CAPS,
                tso,
            ) {
                Ok(w) => w,
                Err(e) => {
                    let _ = txn.rollback().await;
                    return Err(e);
                }
            }
        } else {
            None
        };
        if let Err(e) = txn.put(key, value).await {
            let _ = txn.rollback().await;
            return Err(map_client_error(&e, None));
        }
        if let Some((k, v)) = caps
            && let Err(e) = txn.put(k, v).await
        {
            let _ = txn.rollback().await;
            return Err(map_client_error(&e, None));
        }
        // a concurrent writer of the row surfaces here as MD_CONFLICT; an undetermined commit is the store's
        // unavailable class: the holder then extends nothing and its next renewal re-reads the row by generation
        match txn.commit().await {
            Ok(ts) => {
                // S6.23 M6a: the anchor of this process's membership fence (a release needs this row unchanged for T)
                if let (MemberLeaseCas::Written { .. }, Some(ts)) = (&answer, ts) {
                    self.note_own_lease_write(&node, ts.version());
                }
                Ok(answer)
            }
            Err(e) => {
                let _ = txn.rollback().await;
                Err(map_client_error(&e, None))
            }
        }
    }

    /// (S6.23 M2): the cluster's ClusterMembership `0x22` record and its record revision, read at one fresh
    /// timestamp through the codec's checks; `None` when no record exists yet.
    ///
    /// # Errors
    /// A record that does not decode; the metadata store's.
    pub async fn cluster_membership(&self) -> Result<Option<(ClusterMembership, u64)>, MdError> {
        let key = cluster_membership_key()?;
        let (_, mut snap) = self.snapshot_at(None).await?;
        match PolicySnapshot::get(&mut snap, key.clone()).await? {
            None => Ok(None),
            Some(v) => Ok(Some(decode_cluster_membership(&key, &v)?)),
        }
    }

    /// (S6.23, XO design B, reconcile on return): `node`'s last release as the infrastructure stream records it, read at
    /// one fresh timestamp: its last PROVISIONAL `top.membership.changed` record ([`crate::membership_audit::last_release`];
    /// `None`: never released, or released by a binary from before M6b-1) and whether that release's FINAL is written
    /// (`false`: its return has not rejoined yet, so its start replay reconciles). A read only.
    ///
    /// # Errors
    /// A stream row that does not decode (fail closed); the metadata store's.
    pub async fn last_release_of(
        &self,
        node: nv_stx_types::id::NodeId,
    ) -> Result<(Option<crate::membership_audit::ReleaseOf>, bool), MdError> {
        use nv_stx_metadata::records::infra_audit::INFRA_AUDIT_PARTITION;
        let (_, mut snap) = self.snapshot_at(None).await?;
        let rows = crate::infra_audit_read::read_infra(&mut snap, INFRA_AUDIT_PARTITION).await?;
        crate::membership_audit::last_release(node.as_bytes(), &rows)
    }

    /// (S6.23, the SEAM-03 owner's md.cleared_at gate): whether every cluster member advertises capability `cap`, read
    /// at ONE fresh snapshot: the ClusterMembership `0x22` record (none: not capable) and, for each member, its
    /// MemberLease `0x21` and NodeMdCapabilities `0x23` rows, decided by [`capability_gate_of`] (a member counts only
    /// with a row at its current lease's `(instance, generation)` listing `cap`; a Removed member is ignored; a Fenced
    /// one is judged by its last generation). `since_tso` is the latest `capable_since` of the counted rows, `own`'s left
    /// out (its row still required current): a released node's late publication of its OWN carriers names itself, a
    /// DELETE's stamp decision names none (the SEAM-03 owner's ruling). A read only.
    ///
    /// # Errors
    /// A row that does not decode (the caller then treats the gate as closed); the metadata store's.
    pub async fn md_capability_gate(
        &self,
        cap: u16,
        own: Option<nv_stx_types::id::NodeId>,
    ) -> Result<CapabilityGate, MdError> {
        let rkey = cluster_membership_key()?;
        let (_, mut snap) = self.snapshot_at(None).await?;
        let Some(v) = PolicySnapshot::get(&mut snap, rkey.clone()).await? else {
            return Ok(CapabilityGate::not_capable(0));
        };
        let (record, revision) = decode_cluster_membership(&rkey, &v)?;
        let mut rows: Vec<(Option<MemberLease>, Option<NodeMdCapabilities>)> =
            Vec::with_capacity(record.members.len());
        for m in &record.members {
            let node: [u8; 16] = m.node.as_slice().try_into().map_err(|_| malformed())?;
            let lkey = member_lease_key(&node)?;
            let ckey = node_md_capabilities_key(&node)?;
            let lease = match PolicySnapshot::get(&mut snap, lkey.clone()).await? {
                None => None,
                Some(v) => Some(decode_member_lease(&lkey, &v)?.0),
            };
            let caps = match PolicySnapshot::get(&mut snap, ckey.clone()).await? {
                None => None,
                Some(v) => Some(decode_node_md_capabilities(&ckey, &v)?.0),
            };
            rows.push((lease, caps));
        }
        Ok(capability_gate_of(
            Some((&record, revision)),
            &rows,
            cap,
            own.as_ref().map(nv_stx_types::id::NodeId::as_bytes),
        ))
    }

    /// (S6.23 M4, the joiner's Active check): the MemberLease `0x21` rows of `nodes`, in order, read at one
    /// fresh timestamp through the codec's checks (`None` where a node has no row). A read only: the caller judges
    /// each row's liveness on its own monotonic clock (the row stores no clock reading).
    ///
    /// # Errors
    /// `MD_KEY_MALFORMED` for a zero node; a row that does not decode; the metadata store's.
    pub async fn member_leases(
        &self,
        nodes: &[nv_stx_types::id::NodeId],
    ) -> Result<Vec<Option<MemberLease>>, MdError> {
        let (_, mut snap) = self.snapshot_at(None).await?;
        let mut rows = Vec::with_capacity(nodes.len());
        for node in nodes {
            let key = member_lease_key(node.as_bytes())?;
            rows.push(match PolicySnapshot::get(&mut snap, key.clone()).await? {
                None => None,
                Some(v) => Some(decode_member_lease(&key, &v)?.0),
            });
        }
        Ok(rows)
    }

    /// (S6.23 M2/M8): writes `new` as the ClusterMembership record by `writer` (this storage node), in one
    /// optimistic transaction that reads the record and puts it at the next record revision
    /// ([`cluster_membership_apply`]): `expected` is the revision the writer read (`None`: the record must be absent,
    /// the seed's creation), and the own-entry rule runs on the record read inside the transaction. Two writers racing
    /// never both commit (the later commit is `MD_CONFLICT`). Answers the new revision.
    ///
    /// # Errors
    /// `MD_CONFLICT` (another revision, or a racing writer), `MD_SCOPE_VIOLATION` (`writer` changing what is not its
    /// own entry), `MD_VALUE_MALFORMED` (a record that breaks a rule, or a stored one that does not decode, never
    /// overwritten); the metadata store's. Nothing is written on any of them.
    pub async fn put_cluster_membership(
        &self,
        writer: nv_stx_types::id::NodeId,
        expected: Option<u64>,
        new: ClusterMembership,
    ) -> Result<u64, MdError> {
        let key = cluster_membership_key()?;
        let active = self.gc_enter()?;
        let mut txn = self
            .client
            .begin_with_options(TransactionOptions::new_optimistic().drop_check(CheckLevel::Warn))
            .await
            .map_err(|e| map_client_error(&e, None))?;
        if let Some(a) = &active {
            a.started(txn.start_timestamp().version());
        }
        let stored = match txn.get(key.clone()).await {
            Ok(v) => v,
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(map_client_error(&e, None));
            }
        };
        let (revision, value) = match cluster_membership_apply(
            &key,
            stored.as_deref(),
            writer.as_bytes(),
            expected,
            &new,
        ) {
            Ok(a) => a,
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        };
        // S6.23 (b2): every node this write adds is an add under the S6.23 floor (its capabilities row checked and its
        // added_tso written in this transaction, or nothing is written); the stored record decoded above already
        let added = match stored
            .as_deref()
            .map(|v| decode_cluster_membership(&key, v))
            .transpose()
        {
            Ok(old) => delete_mark_floor::added_nodes(old.as_ref().map(|(r, _)| r), &new),
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e.into());
            }
        };
        let tso = txn.start_timestamp().version();
        let joins = match Self::join_floor_writes(&mut txn, &added, tso).await {
            Ok(w) => w,
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        };
        if let Err(e) = txn.put(key, value).await {
            let _ = txn.rollback().await;
            return Err(map_client_error(&e, None));
        }
        for (k, v) in joins {
            if let Err(e) = txn.put(k, v).await {
                let _ = txn.rollback().await;
                return Err(map_client_error(&e, None));
            }
        }
        // a concurrent writer of the record surfaces here as MD_CONFLICT (the caller re-reads and retries)
        match txn.commit().await {
            Ok(_) => Ok(revision),
            Err(e) => {
                let _ = txn.rollback().await;
                Err(map_client_error(&e, None))
            }
        }
    }

    /// SKEW-STALE-READ (nv-stx3's R38): a product storage node's own write of the ClusterMembership record, as
    /// [`Self::put_cluster_membership`] (revision CAS, own-entry rule), in ONE pessimistic transaction that reads the
    /// record and the infrastructure audit head locked: its own seed (the record absent) or self-add (the record not
    /// naming it) appends one SEEDED or SELF_ADDED `top.membership.changed` record with the write
    /// ([`product_membership_apply`]); any other own write appends none. A lost seed race is `MD_CONFLICT` with
    /// nothing written. Answers the new revision.
    ///
    /// # Errors
    /// As [`Self::put_cluster_membership`]; `TEL_AUDIT_RESERVE_FULL` at the infrastructure stream's reserve floor
    /// (nothing written: the caller stays two-sync, never a refused start).
    pub async fn put_cluster_membership_product(
        &self,
        writer: nv_stx_types::id::NodeId,
        expected: Option<u64>,
        new: ClusterMembership,
        ids: &crate::membership_audit::ReleaseAuditIds,
    ) -> Result<u64, MdError> {
        use nv_stx_metadata::records::infra_audit::{
            INFRA_AUDIT_PARTITION, infra_audit_event_key, infra_audit_head_key,
        };
        let key = cluster_membership_key()?;
        let hkey = infra_audit_head_key(INFRA_AUDIT_PARTITION)?;
        let active = self.gc_enter()?;
        let mut txn = self
            .client
            .begin_with_options(TransactionOptions::new_pessimistic().drop_check(CheckLevel::Warn))
            .await
            .map_err(|e| map_client_error(&e, None))?;
        if let Some(a) = &active {
            a.started(txn.start_timestamp().version());
        }
        // the record, then the head and the row at its next_seq, all locked: a racing seed, declare or release
        // serialises with this write, so the stream's seq is gap-free
        let mut read = Vec::with_capacity(2);
        for k in [&key, &hkey] {
            match txn.get_for_update(k.clone()).await {
                Ok(v) => read.push(v),
                Err(e) => {
                    let _ = txn.rollback().await;
                    return Err(map_client_error(&e, None));
                }
            }
        }
        let [stored, head] = <[Option<Vec<u8>>; 2]>::try_from(read).map_err(|_| malformed())?;
        let next_seq = match crate::membership_audit::infra_head(&hkey, head.as_deref()) {
            Ok((n, _)) => n,
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        };
        let row_at_next = match infra_audit_event_key(INFRA_AUDIT_PARTITION, next_seq) {
            Ok(k) => match txn.get_for_update(k).await {
                Ok(v) => v.is_some(),
                Err(e) => {
                    let _ = txn.rollback().await;
                    return Err(map_client_error(&e, None));
                }
            },
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e.into());
            }
        };
        // OD-TEL-24: the newest infrastructure batch, a snapshot read (never locked)
        let sealed_through =
            match infra_seal::read_sealed_through(&mut txn, INFRA_AUDIT_PARTITION).await {
                Ok(s) => s,
                Err(e) => {
                    let _ = txn.rollback().await;
                    return Err(e);
                }
            };
        // S6.23 (b2), as `put_cluster_membership`: a seed or self-add is an add under the S6.23 floor (the joiner's
        // capabilities row checked and its added_tso written in this transaction, or nothing is written)
        let added = match membership_added(&key, stored.as_deref(), &new) {
            Ok(a) => a,
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        };
        let (floor, joiner_rows) = match Self::join_floor_reads(&mut txn, &added).await {
            Ok(r) => r,
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        };
        let (revision, writes) = match product_membership_floor_apply(
            &key,
            stored.as_deref(),
            writer.as_bytes(),
            expected,
            &new,
            (
                HeadRead {
                    key: &hkey,
                    value: head.as_deref(),
                    row_at_next,
                    sealed_through,
                },
                ids,
            ),
            FloorRead {
                floor: floor.as_deref(),
                joiners: &delete_mark_floor::joiners_of(&joiner_rows),
                tso: txn.start_timestamp().version(),
            },
        ) {
            Ok(a) => a,
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        };
        for (k, v) in writes {
            if let Err(e) = txn.put(k, v).await {
                let _ = txn.rollback().await;
                return Err(map_client_error(&e, None));
            }
        }
        match txn.commit().await {
            Ok(_) => Ok(revision),
            Err(e) => {
                let _ = txn.rollback().await;
                Err(map_client_error(&e, None))
            }
        }
    }

    /// (S6.23 M6a, the release observer): each of `nodes`' [`MemberActivity`] over `namespaces`, read at one
    /// fresh snapshot, and that snapshot's TSO (its physical part is the observer's clock: TiKV time, design rev 2 §3 M6).
    /// `nodes.len() * (1 + namespaces.len())` point reads.
    ///
    /// # Errors
    /// `MD_BOUND_EXCEEDED` past 256 nodes; a zero ID; a row that does not decode; the metadata store's.
    pub async fn member_activity(
        &self,
        nodes: &[nv_stx_types::id::NodeId],
        namespaces: &[NamespaceScope],
    ) -> Result<(u64, Vec<MemberActivity>), MdError> {
        use nv_stx_metadata::authority::NamespaceKey;
        // SEAM-03 INV-MD-08: bounded by the record's own member bound
        if nodes.len() > nv_stx_metadata::records::cluster_membership::MEMBERS_MAX {
            return Err(NvStxError::builder(md::MD_BOUND_EXCEEDED).build());
        }
        let (ts, mut snap) = self.snapshot_at(None).await?;
        let mut out = Vec::with_capacity(nodes.len());
        for node in nodes {
            let key = member_lease_key(node.as_bytes())?;
            let lease = match PolicySnapshot::get(&mut snap, key.clone()).await? {
                None => None,
                Some(v) => Some(decode_member_lease(&key, &v)?),
            };
            let mut windows = Vec::with_capacity(namespaces.len());
            for scope in namespaces {
                let k = NodeWindowKey { node: *node }.encode_in(scope)?;
                windows.push(match PolicySnapshot::get(&mut snap, k.clone()).await? {
                    None => None,
                    Some(v) => {
                        let r = decode_record::<NodeWindow>(&k, &v)?;
                        Some((r.record, r.revision))
                    }
                });
            }
            out.push(MemberActivity { lease, windows });
        }
        Ok((ts, out))
    }

    /// (S6.23 M6a, design rev 2 §3 M6 "Permanent failure"): releases `victim` by `writer` (a joined storage
    /// node) in ONE pessimistic transaction: the record, the victim's lease row and its window rows in `namespaces` are
    /// read locked (an absent key too), and [`release_apply`] writes, only when nothing changed since `seen` (the
    /// observation) and the record is still at `expected`: the victim's entry Fenced at its lease generation with the
    /// cluster epoch + 1 (M8's release rule), its lease row fenced, its window rows settled and departed at this
    /// transaction's start TSO. Nothing is deleted. An unknown commit outcome is the store's error: the caller's next
    /// pass re-reads. S6.23 M6b-1: the infrastructure AuditHead `0x13` and the AuditEvent row at its `next_seq` are read
    /// locked too, and a release appends its PROVISIONAL `top.membership.changed` record (event `ids`) in the same
    /// transaction ([`crate::membership_audit`]).
    ///
    /// # Errors
    /// As [`release_apply`] (`TEL_AUDIT_RESERVE_FULL` included: nothing written); `MD_CONFLICT` for a racing writer;
    /// the metadata store's.
    pub async fn release_member(
        &self,
        writer: nv_stx_types::id::NodeId,
        victim: nv_stx_types::id::NodeId,
        expected: u64,
        seen: &MemberActivity,
        namespaces: &[NamespaceScope],
        ids: &crate::membership_audit::ReleaseAuditIds,
    ) -> Result<ReleaseOutcome, MdError> {
        use nv_stx_metadata::authority::NamespaceKey;
        use nv_stx_metadata::records::infra_audit::{
            INFRA_AUDIT_PARTITION, infra_audit_event_key, infra_audit_head_key,
        };
        if seen.windows.len() != namespaces.len() {
            return Err(malformed());
        }
        let rkey = cluster_membership_key()?;
        let hkey = infra_audit_head_key(INFRA_AUDIT_PARTITION)?;
        let lkey = member_lease_key(victim.as_bytes())?;
        let wkeys = namespaces
            .iter()
            .map(|s| NodeWindowKey { node: victim }.encode_in(s))
            .collect::<Result<Vec<_>, _>>()?;
        let active = self.gc_enter()?;
        let mut txn = self
            .client
            .begin_with_options(TransactionOptions::new_pessimistic().drop_check(CheckLevel::Warn))
            .await
            .map_err(|e| map_client_error(&e, None))?;
        let s = txn.start_timestamp().version();
        if let Some(a) = &active {
            a.started(s);
        }
        let mut read = Vec::with_capacity(2 + wkeys.len());
        for k in std::iter::once(&rkey).chain([&lkey]).chain(&wkeys) {
            match txn.get_for_update(k.clone()).await {
                Ok(v) => read.push(v),
                Err(e) => {
                    let _ = txn.rollback().await;
                    return Err(map_client_error(&e, None));
                }
            }
        }
        // S6.23 M6b-1: the infrastructure head, then the event row at its next_seq, both locked: concurrent releases
        // serialise on the head, so the seq is gap-free and never shared
        let head = match txn.get_for_update(hkey.clone()).await {
            Ok(v) => v,
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(map_client_error(&e, None));
            }
        };
        let next_seq = match crate::membership_audit::infra_head(&hkey, head.as_deref()) {
            Ok((n, _)) => n,
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        };
        let row_at_next = match infra_audit_event_key(INFRA_AUDIT_PARTITION, next_seq) {
            Ok(k) => match txn.get_for_update(k).await {
                Ok(v) => v.is_some(),
                Err(e) => {
                    let _ = txn.rollback().await;
                    return Err(map_client_error(&e, None));
                }
            },
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e.into());
            }
        };
        // OD-TEL-24: the newest infrastructure batch, a snapshot read (never locked)
        let sealed_through =
            match infra_seal::read_sealed_through(&mut txn, INFRA_AUDIT_PARTITION).await {
                Ok(s) => s,
                Err(e) => {
                    let _ = txn.rollback().await;
                    return Err(e);
                }
            };
        let mut read = read.into_iter();
        let (r, l) = (read.next().flatten(), read.next().flatten());
        let windows: Vec<_> = namespaces
            .iter()
            .zip(wkeys)
            .zip(read)
            .map(|((s, k), v)| (*s, k, v))
            .collect();
        let applied = release_apply(
            (&rkey, r.as_deref()),
            (&lkey, l.as_deref()),
            &windows,
            writer.as_bytes(),
            victim.as_bytes(),
            expected,
            seen.revisions(),
            s,
            &ReleaseAudit {
                head: (&hkey, head.as_deref()),
                row_at_next,
                sealed_through,
                ids,
            },
        );
        let (outcome, writes) = match applied {
            Ok(a) => a,
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        };
        if writes.is_empty() {
            let _ = txn.rollback().await;
            return Ok(outcome);
        }
        for (k, v) in writes {
            if let Err(e) = txn.put(k, v).await {
                let _ = txn.rollback().await;
                return Err(map_client_error(&e, None));
            }
        }
        match txn.commit().await {
            Ok(_) => Ok(outcome),
            Err(e) => {
                let _ = txn.rollback().await;
                Err(map_client_error(&e, None))
            }
        }
    }

    /// q162 C (C1): adds `bucket` to `writer`'s OWN pending bucket list in the ClusterMembership record, in ONE
    /// pessimistic transaction that reads the record locked and writes it at the next revision only if it is at
    /// `expected` ([`pending_bucket_apply`]): insert only, kept sorted, no other entry, no cluster-wide field and no lease
    /// row touched; past the cap the entry's `pending_all` is set instead. Nothing in production calls it yet (C2: a
    /// windowless node, before the first one-sync ack in a bucket it does not list).
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` (no own windowless entry at floor 3, a zero bucket), `MD_VALUE_MALFORMED` (a stored record
    /// that does not decode, never overwritten), the metadata store's (the outcome may be unknown: an over-listing,
    /// which is safe). Nothing is written on a refusal or on [`PendingAddOutcome::Changed`].
    pub async fn add_pending_bucket(
        &self,
        writer: nv_stx_types::id::NodeId,
        bucket: BucketId,
        expected: u64,
    ) -> Result<PendingAddOutcome, MdError> {
        let rkey = cluster_membership_key()?;
        let active = self.gc_enter()?;
        let mut txn = self
            .client
            .begin_with_options(TransactionOptions::new_pessimistic().drop_check(CheckLevel::Warn))
            .await
            .map_err(|e| map_client_error(&e, None))?;
        if let Some(a) = &active {
            a.started(txn.start_timestamp().version());
        }
        let stored = match txn.get_for_update(rkey.clone()).await {
            Ok(v) => v,
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(map_client_error(&e, None));
            }
        };
        let (outcome, value) = match pending_bucket_apply(
            &rkey,
            stored.as_deref(),
            writer.as_bytes(),
            bucket.as_bytes(),
            expected,
        ) {
            Ok(a) => a,
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        };
        let Some(value) = value else {
            let _ = txn.rollback().await;
            return Ok(outcome);
        };
        if let Err(e) = txn.put(rkey, value).await {
            let _ = txn.rollback().await;
            return Err(map_client_error(&e, None));
        }
        match txn.commit().await {
            Ok(_) => Ok(outcome),
            Err(e) => {
                let _ = txn.rollback().await;
                Err(map_client_error(&e, None))
            }
        }
    }

    /// (S6.23 M6a, the return of a released node): acquires `node`'s MemberLease row over the fence its release
    /// wrote ([`nv_stx_metadata::records::member_lease::rejoin_step`]: the next generation, unfenced), only while the
    /// node's ClusterMembership entry is Fenced (a release committed; else [`MemberLeaseCas::Fenced`], nothing written).
    /// Storage asks only from a process whose start replay left no pending ack. The entry stays Fenced until this node
    /// itself rejoins, so the record is read at a fresh snapshot before the lease transaction.
    ///
    /// # Errors
    /// As [`Self::acquire_member_lease`]; a record that does not decode.
    pub async fn rejoin_member_lease(
        &self,
        node: nv_stx_types::id::NodeId,
        instance: [u8; 16],
        ttl_ms: u32,
        renew_ms: u32,
    ) -> Result<MemberLeaseCas, MdError> {
        let n = *node.as_bytes();
        let fenced = self.cluster_membership().await?.is_some_and(|(r, _)| {
            r.member(&n)
                .is_some_and(|m| m.member_state() == MemberState::Fenced)
        });
        if !fenced {
            return Ok(MemberLeaseCas::Fenced);
        }
        // S6.23: a rejoin is an acquire at a new generation: it advertises too
        self.member_lease_cas(node, true, move |stored| {
            nv_stx_metadata::records::member_lease::rejoin_step(
                stored, &n, &instance, ttl_ms, renew_ms,
            )
        })
        .await
    }

    /// (S6.23 M6b-2): the return of a released node with its FINAL `top.membership.changed` record, in ONE
    /// pessimistic transaction: the ClusterMembership record, `node`'s MemberLease row, the infrastructure AuditHead
    /// `0x13` and the AuditEvent row at its `next_seq` are read locked; the stream's rows are read at the
    /// transaction's latest `for_update_ts` (the head is locked and every appender locks it first, so they are exactly
    /// seq 1 below the locked head's `next_seq`, else `MD_CONFLICT`); then [`rejoin_final_apply`]. The lease row and
    /// the FINAL commit together or not at all. Answers the lease outcome and the FINAL's seq (`None` when nothing was
    /// written: the entry not Fenced, or the lease answer `Conflict` or `Fenced`). S6.23 (XO design B): the FINAL
    /// carries `counts` ([`crate::membership_audit::FinalCounts`]).
    ///
    /// # Errors
    /// As [`rejoin_final_apply`] (`ERR_FAILED_PREREQUISITE`: no PROVISIONAL, or a FINAL already written); `MD_CONFLICT`
    /// for a racing writer; the metadata store's.
    #[allow(clippy::too_many_arguments)]
    pub async fn rejoin_member_with_final(
        &self,
        node: nv_stx_types::id::NodeId,
        instance: [u8; 16],
        ttl_ms: u32,
        renew_ms: u32,
        counts: crate::membership_audit::FinalCounts,
        ids: &crate::membership_audit::ReleaseAuditIds,
    ) -> Result<(MemberLeaseCas, Option<u64>), MdError> {
        use nv_stx_metadata::records::infra_audit::{
            INFRA_AUDIT_PARTITION, infra_audit_event_key, infra_audit_head_key,
        };
        let n = *node.as_bytes();
        let rkey = cluster_membership_key()?;
        let lkey = member_lease_key(&n)?;
        let hkey = infra_audit_head_key(INFRA_AUDIT_PARTITION)?;
        let active = self.gc_enter()?;
        let mut txn = self
            .client
            .begin_with_options(TransactionOptions::new_pessimistic().drop_check(CheckLevel::Warn))
            .await
            .map_err(|e| map_client_error(&e, None))?;
        let start = txn.start_timestamp().version();
        if let Some(a) = &active {
            a.started(start);
        }
        let ckey = node_md_capabilities_key(&n)?;
        let mut read = Vec::with_capacity(4);
        for k in [&rkey, &lkey, &hkey, &ckey] {
            match txn.get_for_update(k.clone()).await {
                Ok(v) => read.push(v),
                Err(e) => {
                    let _ = txn.rollback().await;
                    return Err(map_client_error(&e, None));
                }
            }
        }
        let mut read = read.into_iter();
        let (r, l, head, stored_caps) = (
            read.next().flatten(),
            read.next().flatten(),
            read.next().flatten(),
            read.next().flatten(),
        );
        let locked = async {
            let (next_seq, _) = crate::membership_audit::infra_head(&hkey, head.as_deref())?;
            let at_next = infra_audit_event_key(INFRA_AUDIT_PARTITION, next_seq)?;
            let row_at_next = txn
                .get_for_update(at_next)
                .await
                .map_err(|e| map_client_error(&e, None))?
                .is_some();
            // OD-TEL-24: the newest infrastructure batch, a snapshot read (never locked)
            let sealed_through =
                infra_seal::read_sealed_through(&mut txn, INFRA_AUDIT_PARTITION).await?;
            // the rows at the latest for_update_ts: at or above every lock taken, so above the head's last append
            let x = txn
                .for_update_timestamp()
                .map_or(start, |t| t.version())
                .max(start);
            let (_, mut snap) = self.snapshot_at(Some(x)).await?;
            let rows =
                crate::infra_audit_read::read_infra(&mut snap, INFRA_AUDIT_PARTITION).await?;
            if u64::try_from(rows.len()).map_err(|_| malformed())? + 1 != next_seq {
                return Err(conflict());
            }
            let (cas, seq, mut writes) = rejoin_final_apply(
                (&rkey, r.as_deref()),
                (&lkey, l.as_deref()),
                &rows,
                (&hkey, head.as_deref(), row_at_next, sealed_through),
                &Rejoin {
                    node: &n,
                    instance: &instance,
                    ttl_ms,
                    renew_ms,
                    counts,
                    ids,
                },
            )?;
            // S6.23 (the SEAM-03 owner's md.cleared_at gate): a rejoin that writes its lease row advertises this
            // binary's capabilities at the new generation in the same transaction
            if !writes.is_empty()
                && let Some(w) = caps_row_apply(
                    &cas,
                    l.as_deref(),
                    stored_caps.as_deref(),
                    KNOWN_CAPS,
                    start,
                )?
            {
                writes.push(w);
            }
            Ok((cas, seq, writes))
        }
        .await;
        let (cas, seq, writes) = match locked {
            Ok(a) => a,
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        };
        if writes.is_empty() {
            let _ = txn.rollback().await;
            return Ok((cas, None));
        }
        for (k, v) in writes {
            if let Err(e) = txn.put(k, v).await {
                let _ = txn.rollback().await;
                return Err(map_client_error(&e, None));
            }
        }
        match txn.commit().await {
            Ok(ts) => {
                // S6.23 M6a: the anchor of this process's membership fence (its row unfenced at a new generation)
                if let Some(ts) = ts {
                    self.note_own_lease_write(&node, ts.version());
                }
                Ok((cas, seq))
            }
            Err(e) => {
                let _ = txn.rollback().await;
                Err(map_client_error(&e, None))
            }
        }
    }

    /// (S6.23 M6a, review HIGH-2): from now on every write commit of this authority is fenced by `node`'s
    /// MemberLease row ([`MemberFence`]), fresh for `fresh_ms` (the lease's self-fence bound L) after each of this
    /// process's own lease writes. Storage installs it once, before its start replay publishes anything; a second call
    /// changes nothing.
    pub fn install_member_fence(&self, node: nv_stx_types::id::NodeId, fresh_ms: u64) {
        let _ = self.member_fence.set(MemberFence {
            node: *node.as_bytes(),
            instance: OnceLock::new(),
            fresh_ms,
            renewed_ts: AtomicU64::new(0),
            logged: std::sync::atomic::AtomicBool::new(false),
        });
    }

    /// (S6.23 MAJOR-B, H2 ruled (A)): binds this process's instance ID (its MemberLease `instance`) to the installed
    /// membership fence, once: a HeldKeyMarker `0x1D` this authority commits must name exactly the fence's node and this
    /// instance ([`crate::held_marker::marker_only`]). Answers whether `instance` is the bound one: `false` with no fence
    /// installed, or when another instance was bound first (nothing changes).
    pub fn bind_member_instance(&self, instance: [u8; 16]) -> bool {
        let Some(f) = self.member_fence.get() else {
            return false;
        };
        *f.instance.get_or_init(|| instance) == instance
    }

    /// (S6.23, XO design B): whether [`Self::install_member_fence`] ran (this process is a member's, so its start replay
    /// reads its last release).
    #[must_use]
    pub fn member_fence_installed(&self) -> bool {
        self.member_fence.get().is_some()
    }

    /// The fence of a write commit ([`MemberFence`]): called with every lock of the transaction held, before its
    /// prewrite, with the transaction's start timestamp and latest `for_update_ts`. No fence installed: nothing.
    ///
    /// # Errors
    /// `MD_INSTANCE_FENCED` when the own lease row is fenced (nothing is written; the caller keeps its record for M6b);
    /// a row that does not decode; the metadata store's (fail closed: the commit is not made).
    async fn check_member_fence(
        &self,
        start_ts: u64,
        for_update_ts: Option<u64>,
        x_age: Duration,
    ) -> Result<(), MdError> {
        let Some(f) = self.member_fence.get() else {
            return Ok(());
        };
        // X: the transaction's own latest for_update_ts (every lock it holds was taken at or below it), no new TSO;
        // obtained L or more ago (a stall): read anyway
        let Some(x) = fence_read_at_aged(
            start_ts,
            for_update_ts,
            f.renewed_ts.load(Ordering::Acquire),
            f.fresh_ms,
            x_age,
        ) else {
            return Ok(());
        };
        // a pinned snapshot at X: no TSO (inside this transaction's own active-set entry, start_ts <= X)
        let (_, mut snap) = self.snapshot_at(Some(x)).await?;
        let key = member_lease_key(&f.node)?;
        let row = match PolicySnapshot::get(&mut snap, key.clone()).await? {
            None => None,
            Some(v) => Some(decode_member_lease(&key, &v)?.0),
        };
        if !member_row_fenced(row.as_ref()) {
            return Ok(());
        }
        if !f.logged.swap(true, Ordering::AcqRel) {
            tracing::error!(
                code = %md::MD_INSTANCE_FENCED,
                fenced_at_generation = row.as_ref().map_or(0, |r| r.fenced_at_generation),
                "S6.23 M6a: this node was released (its MemberLease row is fenced); its write commits are refused \
                 with nothing written, its unpublished records kept for M6b (logged once)"
            );
        }
        Err(NvStxError::builder(md::MD_INSTANCE_FENCED).build())
    }

    /// Notes the commit TSO of this process's own lease write of `node` (a fence's freshness anchor; the newest wins).
    fn note_own_lease_write(&self, node: &nv_stx_types::id::NodeId, commit_ts: u64) {
        if let Some(f) = self.member_fence.get()
            && f.node == *node.as_bytes()
        {
            f.renewed_ts.fetch_max(commit_ts, Ordering::AcqRel);
        }
    }

    /// Storage's crash replay's lock sweep (the bench (A) crash replay, XO 9 November 2026; every build since S1.23
    /// P3b-2): every lock of `scope`'s key range of a
    /// transaction started at or before `upto` (a fresh TSO when `None`) is handed to the client's reader resolution
    /// (`TransactionClient::resolve_locks`, one pass, no wait), then the range is scanned again. The reader path never
    /// rolls back an unexpired lock: a live transaction's lock is left and listed in `left`; only a lock whose
    /// transaction is final, or expired and dead, is committed or rolled back, as any reader meeting it would. It is
    /// never the forced GC cleanup (`cleanup_locks`) and assumes nothing about who owns a lock.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for a zero ID; the metadata store's for a failed scan or resolution.
    pub async fn sweep_locks(
        &self,
        scope: &NamespaceScope,
        upto: Option<u64>,
    ) -> Result<LockSweep, MdError> {
        let h = nv_stx_metadata::key::ScopeHeader::namespace(
            scope.tenant.as_bytes(),
            scope.namespace.as_bytes(),
        )
        .map_err(|_| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
        let start = h.as_bytes().to_vec();
        let end = nv_stx_metadata::key::strinc(&start)
            .map_err(|_| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
        let upto = match upto {
            Some(v) => tikv_client::Timestamp::from_version(v),
            None => self
                .client
                .current_timestamp()
                .await
                .map_err(|e| map_client_error(&e, None))?,
        };
        let found = self
            .client
            .scan_locks(&upto, start.clone()..end.clone(), SWEEP_SCAN_LIMIT)
            .await
            .map_err(|e| map_client_error(&e, None))?;
        let before = census(&found, &start, &end);
        // reader resolution only (SEAM-03 §3.14; S1.23 P3b-2, now in every build), the client's
        // `transaction::resolve_locks`, the very function every snapshot read runs when it meets a lock
        // (`request::plan` ResolveLock); never the forced GC `cleanup_locks`, which `cleanup_locks_guard` keeps out of
        // every function that is not the GC's or bed-only
        if !found.is_empty() {
            let now = self
                .client
                .current_timestamp()
                .await
                .map_err(|e| map_client_error(&e, None))?;
            self.client
                .resolve_locks(found, now, tikv_client::Backoff::no_backoff())
                .await
                .map_err(|e| map_client_error(&e, None))?;
        }
        let left = self
            .client
            .scan_locks(&upto, start.clone()..end.clone(), SWEEP_SCAN_LIMIT)
            .await
            .map_err(|e| map_client_error(&e, None))?;
        Ok(LockSweep {
            upto: upto.version(),
            before,
            left: census(&left, &start, &end),
        })
    }
}

/// The census of `locks` scanned over `[start, end)`: key classes and numbers, never key bytes.
fn census(locks: &[tikv_client::ProtoLockInfo], start: &[u8], end: &[u8]) -> Vec<CensusLock> {
    let inside = |k: &[u8]| k >= start && k < end;
    let class = |k: &[u8]| {
        read_header(k).map_or((-1, -1), |(h, _)| {
            (i32::from(h.domain.byte()), i32::from(h.record_family))
        })
    };
    locks
        .iter()
        .map(|l| {
            let (domain, family) = class(&l.key);
            let (_, primary_family) = class(&l.primary_lock);
            CensusLock {
                kind: l.lock_type,
                domain,
                family,
                primary_family,
                in_range: inside(&l.key) && inside(&l.primary_lock),
                ttl_ms: l.lock_ttl,
                async_commit: l.use_async_commit,
                version: l.lock_version,
                min_commit_ts: l.min_commit_ts,
                for_update_ts: l.lock_for_update_ts,
                secondaries: l.secondaries.len(),
            }
        })
        .collect()
}

impl TikvAuthority {
    /// An authority over `client`, built from `client::client_config` (mTLS only, INV-MD-01).
    pub fn new(client: TransactionClient) -> Self {
        // once per process (the first registration stays): lock waits by record family, at debug (cp019.lockwait)
        let _ = tikv_client::nvstx_hooks::set_lock_wait_observer(observe_lock_wait);
        Self {
            client,
            one_pc: OnePcGate::default(),
            leases: None,
            lease_wait: crate::read_lease::WRITER_WAIT,
            gc: None,
            time_writer: None,
            heads_grouped: std::sync::atomic::AtomicBool::new(false),
            #[cfg(any(test, feature = "test-doubles"))]
            guard_held_pause: std::sync::Mutex::new(None),
            sealer: None,
            selections: std::sync::Mutex::new(std::collections::BTreeMap::new()),
            member_fence: OnceLock::new(),
            meta_health: None,
        }
    }

    /// (S3.5 key-on (c)) Real-TiKV scenarios only: `pause` (or none) is awaited by every transaction of this authority
    /// that carries a `Guard::PolicyGuards`, inside `apply`, after its lock request and the guard check and before its
    /// write set is sent and committed: the window in which a separate transaction races the held guard locks.
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn set_guard_held_pause_for_test(&self, pause: Option<GuardHeldPause>) {
        if let Ok(mut slot) = self.guard_held_pause.lock() {
            *slot = pause;
        }
    }

    /// S4.15 MV-c (SEAM-03 §3.22): seals the values of every namespace whose NamespaceSecurityProfile `0xC0` selects
    /// `Sealed` under its `metadata-value` working key from `keys`, and opens sealed values on read; lease deadlines
    /// are read on `clock` (CLOCK_BOOTTIME). Without it, a sealed namespace's writes and every sealed value's reads are
    /// refused; an unselected namespace never calls `keys` (SEAM-15 INV-KEY-01).
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the sealer's salt cannot be drawn from the random source.
    pub fn with_value_keys(
        mut self,
        keys: std::sync::Arc<dyn nv_stx_kms_client::working::WorkingKeySource>,
        clock: std::sync::Arc<dyn nv_stx_locks::MonotonicClock + Send + Sync>,
    ) -> Result<Self, MdError> {
        let sealer = crate::value_seal::ValueSealer::new(keys, clock)
            .map_err(|_| NvStxError::builder(err::ERR_INTERNAL).build())?;
        self.sealer = Some(std::sync::Arc::new(sealer));
        Ok(self)
    }

    /// The namespace's metadata-value selection for a commit at `ts` (S4.15 MV-c): from the cache, or from one reverse
    /// read of its newest NamespaceSecurityProfile `0xC0` at `ts`. The read is internal (never released to the caller,
    /// so no scope's readable families widen): the selection decides only how this commit stores its values. `range`
    /// is the namespace's `0xC0` range, built under the transaction's own scope (INV-MD-07).
    async fn value_selection(
        &self,
        scope: NamespaceScope,
        range: nv_stx_metadata::key::KeyRange,
        ts: tikv_client::Timestamp,
    ) -> Result<nv_stx_types::profile::MetadataValueProtection, MdError> {
        use nv_stx_metadata::records::namespace_security_profile::NamespaceSecurityProfile;
        let cached = self
            .selections
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&scope)
            .copied();
        if let Some(s) = cached {
            return Ok(s);
        }
        let mut snap = self.placed_snapshot(ts, Self::snapshot_options());
        let rows = snap
            .scan_reverse(range.start..range.end, 1)
            .await
            .map_err(|e| map_client_error(&e, None))?;
        let Some(tikv_client::KvPair(k, v)) = rows.into_iter().next() else {
            // per SEAM-02 explicit-none rule and SEAM-05 INV-IO-08: a namespace with no profile row predates KMS slice
            // 2e and is plaintext. Not cached: its first profile may still be written
            return Ok(nv_stx_types::profile::MetadataValueProtection::None);
        };
        let k = Vec::<u8>::from(k);
        // SEAM-03 INV-MD-05: the §3.5 owner check and the body's checks, fail closed (never none in place of a bad row)
        let profile = decode_record::<NamespaceSecurityProfile>(&k, &v)?.record;
        let s = profile
            .value_protection_selection()
            .map_err(MdError::from)?;
        self.selections
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(scope, s);
        Ok(s)
    }

    /// The sealer, when one is wired.
    pub(crate) fn sealer(&self) -> Option<std::sync::Arc<crate::value_seal::ValueSealer>> {
        self.sealer.clone()
    }

    /// S6.28 step 2: where this authority stores ObjectHead rows.
    #[must_use]
    pub fn placement(&self) -> crate::head_place::Placement {
        if self.heads_grouped.load(Ordering::Acquire) {
            crate::head_place::Placement::HEADS_GROUPED
        } else {
            crate::head_place::Placement::PLAIN
        }
    }

    /// A snapshot at `ts` that reads through this authority's head placement (S6.28 step 2).
    pub(crate) fn placed_snapshot(
        &self,
        ts: tikv_client::Timestamp,
        opts: TransactionOptions,
    ) -> crate::head_place::PlacedSnap {
        crate::head_place::PlacedSnap::new(
            self.client.snapshot(ts, opts),
            self.placement(),
            self.sealer(),
        )
    }

    /// S6.28 step 2: stores ObjectHead rows by `place` from now on. Storage sets it once, from the recorded layout,
    /// before it serves ([`TikvAuthority::check_metadata_layout`]); the real-TiKV scenarios set it per namespace.
    pub fn set_placement(&self, place: crate::head_place::Placement) {
        self.heads_grouped
            .store(place.heads_grouped(), Ordering::Release);
    }

    /// SEAM-06 §3.15 (nv-stx's SEAM-03 ruling (b) condition 3): this authority certifies TimeFrontier writes as
    /// `node`, the hosting service's own verified node identity (nv-stx-storage, at construction). Never per call.
    #[must_use]
    pub fn with_time_writer(mut self, node: &nv_stx_types::id::NodeId) -> Self {
        self.time_writer = Some(*node.as_bytes());
        self
    }

    /// The node this authority certifies TimeFrontier writes as, when it has one.
    pub(crate) fn time_writer(&self) -> Option<[u8; 16]> {
        self.time_writer
    }

    /// SEAM-03 §3.14: every transaction and snapshot of this authority runs inside `lease`'s active set, and none
    /// starts while the lease is not current. The caller renews it ([`TikvAuthority::renew_gc_lease`]).
    #[must_use]
    pub fn with_gc_lease(
        mut self,
        lease: std::sync::Arc<crate::gc_safepoint::BrokerLease>,
    ) -> Self {
        self.gc = Some(lease);
        self
    }

    /// This broker's MVCC lease, when it holds one.
    pub fn gc_lease(&self) -> Option<&std::sync::Arc<crate::gc_safepoint::BrokerLease>> {
        self.gc.as_ref()
    }

    /// SEAM-05 G2, OD-IO-05 option 2: after a policy change committed at `commit_ts`, waits until every guarded
    /// transaction this broker started before it has ended (`BrokerLease::drain_writers_before`), bounded by
    /// `deadline`. Call it before answering the change.
    ///
    /// # Errors
    /// `MD_DEADLINE` when one is still open at the deadline; `MD_AUTHORITY_UNAVAILABLE` without a broker lease (no
    /// active set to drain, so an old-generation publication cannot be excluded: fail closed).
    pub async fn drain_writers_before(
        &self,
        commit_ts: u64,
        deadline: nv_stx_errors::Deadline,
    ) -> Result<(), MdError> {
        let Some(lease) = &self.gc else {
            tracing::warn!(
                "cp-019: a policy change committed on a broker with no MVCC lease; it is not answered"
            );
            return Err(NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build());
        };
        let now = Instant::now();
        let until = now + deadline.remaining(now).unwrap_or(Duration::ZERO);
        lease.drain_writers_before(commit_ts, until).await
    }

    /// One renewal of this broker's MVCC lease (the first registers it); `None` without one.
    ///
    /// # Errors
    /// As `BrokerLease::renew`.
    pub async fn renew_gc_lease(&self) -> Option<Result<crate::gc_safepoint::Renewed, MdError>> {
        let l = self.gc.as_ref()?;
        match l.renew(&self.client).await {
            // SEAM-03 INV-MD-24: the fenced lease is rotated away; the fresh one registers at once (the same SafePoint
            // check), not at the next renewal period, so new transactions wait (retryably) for one registration, not
            // up to `broker_renew_every` (XO defect, nv-stx8's M1 c32-major, 9 November 2026)
            Err(e) if e.code() == nv_stx_errors::md::MD_LEASE_FENCED => {
                tracing::warn!(
                    "cp-019: the fenced MVCC lease was rotated; registering the fresh lease now"
                );
                Some(l.renew(&self.client).await)
            }
            other => Some(other),
        }
    }

    /// Real-TiKV scenarios only: a raw pessimistic transaction started inside this broker's active set, as every
    /// product transaction is (the in-flight DENY of SEAM-03 §3.14: its locks survive the GC call).
    ///
    /// # Errors
    /// The broker lease's refusal, or the client's failure class.
    #[cfg(any(test, feature = "test-doubles"))]
    pub async fn begin_raw_in_lease_for_test(
        &self,
    ) -> Result<(Transaction, Option<crate::gc_safepoint::ActiveGuard>), MdError> {
        let active = self.gc_enter()?;
        let txn = self
            .client
            .begin_with_options(TransactionOptions::new_pessimistic().drop_check(CheckLevel::Warn))
            .await
            .map_err(|e| map_client_error(&e, None))?;
        if let Some(a) = &active {
            a.started(txn.start_timestamp().version());
        }
        Ok((txn, active))
    }

    /// BED ONLY (S4.2 (h) review M1 option (b), XO GO 9 November 2026): rewrites every IndexDefinition `0x51` of
    /// `scope` for which `rewrite` answers a new body, and returns how many it rewrote. A storage node runs it once at
    /// its start, before it serves, for the built-in index fields whose switch is off there, so a definition never stays
    /// `Ready` across a period in which that node publishes without the field's events.
    ///
    /// The rows are read at one snapshot over the namespace's own `0x51` range (INV-MD-07), at most `max` of them:
    /// more is `MD_BOUND_EXCEEDED`, with nothing written (never a partial pass). The rewrites then commit in pessimistic
    /// transactions of at most [`START_REWRITE_BATCH`] keys (INV-MD-08). Each key is read locked, its value passes
    /// [`decode_record`] (the §3.5 owner check, INV-MD-05), and `rewrite` is asked again on that locked value, so a
    /// definition that changed since the snapshot is judged as it now is. Each write keeps the key (R9: the new body
    /// must name it), is owner-stamped to `scope` through `record_value::encode_owned_at` and takes the stored
    /// revision plus one. Like the seeds, it carries no publication marker: a lost commit answer fails the start, and
    /// the next start runs the pass again (the rewrite of an already rewritten definition is `None`).
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for a zero ID; `MD_BOUND_EXCEEDED`; `MD_VALUE_MALFORMED` for a row that does not decode or a
    /// rewritten body that names another key or breaks a body rule; the broker lease's refusal; the metadata store's.
    #[cfg(feature = "bed-config-source")]
    pub async fn bed_rewrite_index_definitions(
        &self,
        scope: &NamespaceScope,
        max: usize,
        rewrite: &(dyn Fn(&IndexDefinition) -> Option<IndexDefinition> + Sync),
    ) -> Result<usize, MdError> {
        let start = nv_stx_metadata::key::KeyBuf::namespace(
            scope.tenant.as_bytes(),
            scope.namespace.as_bytes(),
            nv_stx_metadata::authority::FAMILY_INDEX_DEFINITION,
        )
        .and_then(nv_stx_metadata::key::KeyBuf::finish)
        .map_err(|_| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
        let end = nv_stx_metadata::key::strinc(&start)
            .map_err(|_| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
        let rows = {
            let (_, mut snap) = self.snapshot_at(None).await?;
            let limit = u32::try_from(max.saturating_add(1)).unwrap_or(u32::MAX);
            PolicySnapshot::scan(&mut snap, start, end, limit).await?
        };
        // SEAM-03 INV-MD-08: a bounded pass; past the bound nothing is written
        if rows.len() > max {
            return Err(NvStxError::builder(md::MD_BOUND_EXCEEDED).build());
        }
        let mut due = Vec::new();
        for (k, v) in rows {
            // SEAM-03 INV-MD-05: every row passes the owner check before it is judged
            let d = decode_record::<IndexDefinition>(&k, &v)?;
            if rewrite(&d.record).is_some() {
                due.push(k);
            }
        }
        let mut rewritten = 0usize;
        for chunk in due.chunks(START_REWRITE_BATCH) {
            let active = self.gc_enter()?;
            let mut txn = self
                .client
                .begin_with_options(
                    TransactionOptions::new_pessimistic().drop_check(CheckLevel::Warn),
                )
                .await
                .map_err(|e| map_client_error(&e, None))?;
            if let Some(a) = &active {
                a.started(txn.start_timestamp().version());
            }
            let queued = rewrite_chunk(&mut txn, scope, chunk, rewrite).await;
            match queued {
                Ok(n) => {
                    txn.commit().await.map_err(|e| map_client_error(&e, None))?;
                    rewritten = rewritten.saturating_add(n);
                }
                Err(e) => {
                    let _ = txn.rollback().await;
                    return Err(e);
                }
            }
        }
        Ok(rewritten)
    }

    /// BED ONLY (WP-D3-02 task 2): registers `consumer_id` for `classes` in every outbox partition of `scope`
    /// (OutboxConsumer `0x72`, one row per partition), and returns how many rows it wrote. A bed storage node runs it
    /// once at its start, beside [`Self::bed_rewrite_index_definitions`], for the consumers whose events must be retained
    /// before their reader first runs (`cp023.metering`). A product node never calls it: its start registers the consumer
    /// through the scoped purpose-49 `OutboxConsumerRegister` grant over its assigned namespaces only (S4.20 P1b-2a;
    /// SEAM-03 owner nv-stx5's ruling on #3148). The rule is `nv_stx_metadata::authority::consumer_registration`, the
    /// one `GuardedTxn::register_outbox_consumer` applies: an absent row is written at revision 1 (cursor 0, fence 1), a
    /// row of the same classes is kept (its cursor and fence are never reset), a row of other classes is `MD_CONFLICT`.
    /// The rows commit in pessimistic transactions of at most [`START_REWRITE_BATCH`] keys (INV-MD-08), each read locked
    /// and passing [`decode_record`] (the §3.5 owner check, INV-MD-05) before it is judged. Like the rewrite, it carries
    /// no publication marker: a lost commit answer fails the start, and the next start writes nothing it already wrote.
    ///
    /// # Errors
    /// The key codec's refusal of `scope` or `consumer_id`; `MD_CONFLICT`; `MD_VALUE_MALFORMED` for a row that does not
    /// decode; the broker lease's refusal; the metadata store's.
    #[cfg(feature = "bed-config-source")]
    pub async fn bed_register_outbox_consumer(
        &self,
        scope: &NamespaceScope,
        consumer_id: &str,
        mandatory: bool,
        classes: &[nv_stx_metadata::outbox::EventClass],
        updated_ns: i64,
    ) -> Result<usize, MdError> {
        let keys = (0..nv_stx_metadata::authority::OUTBOX_PARTITIONS)
            .map(|partition| {
                nv_stx_metadata::authority::NamespaceKey::encode_in(
                    &nv_stx_metadata::authority::OutboxConsumerKey {
                        consumer_id: consumer_id.into(),
                        partition,
                    },
                    scope,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut written = 0usize;
        for chunk in keys.chunks(START_REWRITE_BATCH) {
            let active = self.gc_enter()?;
            let mut txn = self
                .client
                .begin_with_options(
                    TransactionOptions::new_pessimistic().drop_check(CheckLevel::Warn),
                )
                .await
                .map_err(|e| map_client_error(&e, None))?;
            if let Some(a) = &active {
                a.started(txn.start_timestamp().version());
            }
            let queued = register_chunk(
                &mut txn,
                scope,
                chunk,
                consumer_id,
                mandatory,
                classes,
                updated_ns,
            )
            .await;
            match queued {
                Ok(0) => {
                    let _ = txn.rollback().await;
                }
                Ok(n) => {
                    txn.commit().await.map_err(|e| map_client_error(&e, None))?;
                    written = written.saturating_add(n);
                }
                Err(e) => {
                    let _ = txn.rollback().await;
                    return Err(e);
                }
            }
        }
        Ok(written)
    }

    /// One tick of `coordinator` over this authority's client.
    pub async fn gc_tick(
        &self,
        coordinator: &crate::gc_safepoint::GcCoordinator,
    ) -> crate::gc_safepoint::Tick {
        coordinator.tick(&self.client).await
    }

    /// S6 B1: this authority's writes evict `leases`' entries in process (and wait only for other processes' leases).
    #[must_use]
    pub fn with_read_leases(
        mut self,
        leases: std::sync::Arc<crate::read_lease::ReadLeases>,
    ) -> Self {
        self.leases = Some(leases);
        self
    }

    /// S6 B1: this process's read leases, when it holds any.
    pub fn read_leases(&self) -> Option<&std::sync::Arc<crate::read_lease::ReadLeases>> {
        self.leases.as_ref()
    }

    /// S6 B1: how long a write, or a full-row compaction, that revoked another process's lease waits after its commit.
    pub(crate) fn lease_wait(&self) -> Duration {
        self.lease_wait
    }

    pub(crate) fn client(&self) -> &TransactionClient {
        &self.client
    }

    /// Connects an authority to the PD members `pd_endpoints` over the meta-plane mTLS `tls`, each request bounded by
    /// `request_timeout` (`client::client_config`). For a caller that may not name the TiKV client (nv-stx-storage's
    /// bed adapter host, Q8): CP-019 stays the only crate that links it (INV-MD-01). The connect itself is not bounded
    /// here; the caller wraps it in its own timeout so a dead PD fails its start instead of hanging it. Requests to each
    /// TiKV store spread over `kv_connections` gRPC connections (S6.12; 0 is taken as 1).
    ///
    /// # Errors
    /// The client's failure class through [`map_client_error`] (`MD_QUORUM_UNAVAILABLE` for an unreachable PD).
    pub async fn connect(
        pd_endpoints: Vec<String>,
        link: &crate::client::MetaLink,
        request_timeout: std::time::Duration,
        kv_connections: usize,
    ) -> Result<Self, MdError> {
        // SEAM-03 INV-MD-01 OD-MD-02: the client is built only here; mTLS, or plaintext only to a loopback PD/TiKV
        // (operator ruling q40), refused before any dial otherwise
        let Some(cfg) = crate::client::link_config(link, &pd_endpoints, request_timeout) else {
            tracing::error!(
                endpoints = pd_endpoints.len(),
                "cp019: a plaintext meta-plane link is refused: every PD endpoint must be a loopback IP"
            );
            return Err(NvStxError::builder(err::ERR_UNSUPPORTED).build());
        };
        let cfg = cfg.with_kv_connections_per_store(kv_connections);
        // OQ-D0-17 (B) slice 1: the broker's meta-health read goes to the same PD endpoints over the same link
        let reader = crate::meta_health::MetaHealthReader::new(pd_endpoints.clone(), link.clone());
        TransactionClient::new_with_config(pd_endpoints, cfg)
            .await
            .map(|c| {
                let mut a = Self::new(c);
                a.meta_health = Some(reader);
                a
            })
            .map_err(|e| map_client_error(&e, None))
    }

    /// The meta-health reader over this authority's own PD endpoints and link (OQ-D0-17 (B) slice 1); `None` for an
    /// authority not built by [`TikvAuthority::connect`].
    #[must_use]
    pub fn meta_health_reader(&self) -> Option<crate::meta_health::MetaHealthReader> {
        let reader = self.meta_health.clone()?;
        // OQ-D0-17 (B) slice 3, pilot HIGH-2: the roll call's cluster roll lease goes through this authority's own TiKV
        // client, its transactions in this broker's active set; outside a runtime there is none, and a hold then
        // fails closed
        match tokio::runtime::Handle::try_current() {
            Ok(rt) => Some(
                reader.with_lease(std::sync::Arc::new(
                    crate::meta_roll_lease::TikvRollLease::new(self.client.clone(), rt)
                        .with_gc(self.gc.clone()),
                )),
            ),
            Err(_) => {
                tracing::warn!(
                    "cp019: no runtime to drive the cluster roll lease; every roll hold is refused"
                );
                Some(reader)
            }
        }
    }

    fn txn_options(one_pc: bool) -> TransactionOptions {
        // SEAM-05 OD-IO-05: pessimistic; a dropped transaction is logged, never a panic in the storage process.
        // D37 (XO GO, 7 November 2026): one-phase commit. A write set that one prewrite request carries whole (one
        // region, one batch) commits in that prewrite: no commit TSO, no commit RPC, one raft write instead of two.
        // Any other write set is sent with 1PC off on every shard (the client's per-shard gate) and commits in 2PC.
        // Either way INV-MD-60 (SEAM-03) holds: the PublicationMarker is in the same write set, and a 1PC prewrite
        // whose outcome is unknown is undetermined, never a failure (the client's commit point classification).
        // `one_pc` is off for ONE_PC_HOLD_MS after TiKV declined one (OnePcGate).
        // D37 (A) (XO GO, 8 November 2026): async commit for every write set that is not one-phase. Its prewrite is
        // the commit point (the commit TSO and the primary's commit round leave the publication's path); a write set
        // over the vendored client's gate (256 keys, 4 KiB of keys) or a region that falls back commits in 2PC; an
        // unknown prewrite outcome is undetermined (INV-MD-60, reconciled by CommitId), and a reader resolves an
        // expired async-commit lock through its secondaries (vendored patch 0006)
        let o = TransactionOptions::new_pessimistic()
            .drop_check(CheckLevel::Warn)
            .use_async_commit();
        if one_pc { o.try_one_pc() } else { o }
    }
}

/// A §3.7a `GuardedTxn` on one pessimistic TiKV transaction under one scope (INV-MD-04).
pub struct TikvTxn<'a> {
    txn: crate::head_place::PlacedTxn,
    scope: MetadataScope,
    /// S6.25 (F) D3 (SEAM-03 INV-MD-02): the scope purpose's family gate, asked before every typed get, range read,
    /// put and delete and before the marker; it restricts only the two outbox-grant purposes.
    gate: ScopeGate,
    /// (S5.8 slice 2; nv-stx5's ruling (A): two scopes, one transaction) The joined administrative audit scope and its
    /// own gate ([`GuardedTxn::join_admin_audit`]): the T2 audit families `0x20`-`0x22` are built, gated and decoded
    /// under it; every other family under `scope`. `None` until joined. Boxed: every transaction's future carries this
    /// field, and only the one write that joins an audit scope fills it.
    audit: Option<Box<(MetadataScope, ScopeGate)>>,
    buf: WriteBuffer,
    /// Keys `Guard::NoWriterLock` requires absent, and (S4.6 slice 3) the keys `Guard::WriterLockHeld` requires held by
    /// the publisher: locked and checked in `apply`'s one batch, with no write.
    absent: Vec<Vec<u8>>,
    /// S4.6 slice 3: the holder each `Guard::WriterLockHeld` key in `absent` must name (a key here is checked with
    /// `writer_lock_held`, every other one with `writer_lock_admits`).
    held: std::collections::HashMap<Vec<u8>, nv_stx_metadata::records::writer_lock::LockHolder>,
    /// (key-on M2) The `Guard::PolicyGuards` declared before the lock request: their keys join it after the first key
    /// and `apply` checks them from the values it locked.
    policy: crate::lb_adapter::policy_guards::Deferred,
    /// D37: every key this transaction holds locked, with the value its locking read returned (`None`: absent). A
    /// held key cannot change under the transaction, so a later locking read of it, and `apply`'s check of its
    /// revision, are answered from here with no request.
    locked: std::collections::HashMap<Vec<u8>, Option<Vec<u8>>>,
    /// The authority's one-phase-commit gate, told when TiKV declines one.
    one_pc: &'a OnePcGate,
    /// D37 instrumentation: where this transaction's wall time went, logged once at commit.
    phases: Phases,
    /// S6 B1: the lease rows of the leased keys this commit writes (locked and deleted in `apply`).
    lease_rows: Vec<Vec<u8>>,
    /// S6 B1: what `commit` owes those leases once the commit returned (set by `apply`).
    revoke: Option<crate::read_lease::Revoke>,
    /// S6 B1: the authority (its read leases, the writer's wait, and the post-wait removal of waited-out holders).
    owner: &'a TikvAuthority,
    /// SEAM-03 §3.14: this transaction's entry in the broker lease's active set (held until the transaction drops).
    _active: Option<crate::gc_safepoint::ActiveGuard>,
    _p: PhantomData<&'a ()>,
}

/// D37 (XO, 7 November 2026: break the publish down before cutting it): wall time per TiKV call class of one
/// transaction, in microseconds. `begin` is the start TSO; `lock` is every locking read before commit (each one a
/// pessimistic-lock RPC plus, after the first, a for_update_ts TSO in the pinned client (the first lock's is the
/// start timestamp, vendored patch 0005), retakes included); `read` every snapshot read;
/// `apply` commit's locking of the write set (a locking batch read, then the client's `batch_mutate`, which locks every
/// key again: two lock round trips); `commit` the client's commit (prewrite, commit TSO, commit primary). Logged only
/// when the commit is reached.
/// Logged at debug as numbers only (target `cp019.phase`; SEAM-03 INV-MD-41: no key, name or value).
#[derive(Default)]
struct Phases {
    begin_us: u64,
    lock_n: u32,
    lock_us: u64,
    read_n: u32,
    read_us: u64,
    apply_us: u64,
}

/// `fenced_keys`' answer: `k`'s key, the NamespaceFence key, and the read set.
type FencedKeys = (Vec<u8>, Vec<u8>, Vec<Vec<u8>>);

/// Runs `a` and `b` concurrently on the calling task and returns both outputs (D37 cut 5a; no `futures` crate and no
/// tokio `macros` feature in CP-019).
async fn join2<A: core::future::Future, B: core::future::Future>(
    a: A,
    b: B,
) -> (A::Output, B::Output) {
    let (mut a, mut b) = (core::pin::pin!(a), core::pin::pin!(b));
    let (mut ra, mut rb) = (None, None);
    core::future::poll_fn(move |cx| {
        if ra.is_none()
            && let core::task::Poll::Ready(v) = a.as_mut().poll(cx)
        {
            ra = Some(v);
        }
        if rb.is_none()
            && let core::task::Poll::Ready(v) = b.as_mut().poll(cx)
        {
            rb = Some(v);
        }
        match (ra.take(), rb.take()) {
            (Some(x), Some(y)) => core::task::Poll::Ready((x, y)),
            (x, y) => {
                ra = x;
                rb = y;
                core::task::Poll::Pending
            }
        }
    })
    .await
}

fn us_since(t: Instant) -> u64 {
    u64::try_from(t.elapsed().as_micros()).unwrap_or(u64::MAX)
}

impl Phases {
    fn note(&mut self, lock: bool, t: Instant) {
        let us = us_since(t);
        if lock {
            self.lock_n += 1;
            self.lock_us = self.lock_us.saturating_add(us);
        } else {
            self.read_n += 1;
            self.read_us = self.read_us.saturating_add(us);
        }
    }

    fn log(&self, muts: usize, commit_us: u64, ok: bool) {
        tracing::debug!(
            target: "cp019.phase",
            begin_us = self.begin_us,
            lock_n = self.lock_n,
            lock_us = self.lock_us,
            read_n = self.read_n,
            read_us = self.read_us,
            apply_us = self.apply_us,
            commit_us,
            muts,
            ok,
            "cp-019: transaction phases"
        );
    }
}

impl MetadataAuthority for TikvAuthority {
    type Txn<'a> = TikvTxn<'a>;
    type Snapshot<'a> = crate::read_snapshot::ScopedSnapshot<TikvPolicySnapshot>;

    async fn read_snapshot(
        &self,
        scope: &MetadataScope,
        at: Option<nv_stx_metadata::authority::ReadTs>,
    ) -> Result<crate::read_snapshot::ScopedSnapshot<TikvPolicySnapshot>, MdError> {
        // SEAM-03 INV-MD-62: §3.7b, one read-only snapshot at one timestamp under the caller's scope
        // SEAM-03 INV-MD-02: S6.25 (F) D3, never under a grant scope, except (S4.3 PR-C C1, R-S43C1) the read-only
        // retirement census, whose snapshot reads `snapshot_key`, `snapshot_range` and the census ranges narrow to its
        // own families, and (S4.32 S6r, nv-stx-6e's P2) the read-only protection census, narrowed to RecordDirectory 0x22
        if !matches!(
            scope.purpose(),
            nv_stx_metadata::authority::ScopePurpose::RetireCensus
                | nv_stx_metadata::authority::ScopePurpose::ProtectionCensus
        ) {
            refuse_grant_scope(scope)?;
        }
        crate::read_snapshot::open(self, scope, at).await
    }

    async fn begin(&self, scope: &MetadataScope, opts: TxnOptions) -> Result<TikvTxn<'_>, MdError> {
        opts.check()?;
        if scope.deadline().expired(Instant::now()) {
            return Err(NvStxError::builder(md::MD_DEADLINE).build());
        }
        // S6.25 (F) D3: the gate exists before the transaction does (no write is declared up front, so begin admits)
        let gate = ScopeGate::new(scope)?;
        // SEAM-03 INV-MD-02: (S4.18 T5-1b, nv-stx's C2) an export-read scope opens only a read-only transaction
        gate.admit_txn(&opts)?;
        let t = Instant::now();
        // SEAM-03 INV-MD-21: in the broker lease's active set before the start timestamp is requested
        let active = self.gc_enter()?;
        if let Some(a) = &active {
            // SEAM-05 OD-IO-05: a guarded transaction can publish, so a policy writer's drain (G2) waits for it
            a.writes();
        }
        let txn = self
            .client
            .begin_with_options(Self::txn_options(self.one_pc.allows()))
            .await
            .map_err(|e| map_client_error(&e, None))?;
        if let Some(a) = &active {
            a.started(txn.start_timestamp().version());
        }
        Ok(TikvTxn {
            // S6.28 step 2: every request of this transaction goes through the deployment's head placement
            txn: crate::head_place::PlacedTxn::new(txn, self.placement(), self.sealer())
                .with_x_at(t),
            scope: scope.clone(),
            gate,
            audit: None,
            buf: WriteBuffer::new(&opts),
            absent: Vec::new(),
            held: std::collections::HashMap::new(),
            policy: crate::lb_adapter::policy_guards::Deferred::default(),
            locked: std::collections::HashMap::new(),
            one_pc: &self.one_pc,
            phases: Phases {
                begin_us: us_since(t),
                ..Phases::default()
            },
            lease_rows: Vec::new(),
            revoke: None,
            owner: self,
            _active: active,
            _p: PhantomData,
        })
    }

    async fn resolve(
        &self,
        scope: &MetadataScope,
        sel: &ObjectSelector,
    ) -> Result<VersionRecordView, MdError> {
        // SEAM-03 INV-MD-02: S6.25 (F) D3, a grant scope never resolves an object
        refuse_grant_scope(scope)?;
        let (t, n) = owner(scope)?;
        let (ts, _active) = self.gc_tso().await?;
        let mut snap = self.placed_snapshot(ts, Self::txn_options(true));
        let head_key = ObjectHeadKey {
            bucket: sel.bucket,
            key: sel.key.clone(),
        }
        .encode(scope)?;
        let head_bytes = snap
            .get(head_key.clone())
            .await
            .map_err(|e| map_client_error(&e, None))?
            .ok_or_else(not_found)?;
        let head = decode::<ObjectHead>(scope, &head_key, &head_bytes)?.record;
        let generation = match &sel.version {
            PublicVersionSelector::Current => head.current.clone(),
            PublicVersionSelector::Null => head.null_version.clone(),
            _ => return Err(unsupported()),
        };
        let generation: [u8; 16] = generation.as_slice().try_into().map_err(|_| not_found())?;
        let gen_id = InternalGenerationId::from_bytes(generation).map_err(|_| malformed())?;
        let version_key = ObjectVersionKey {
            bucket: sel.bucket,
            key: sel.key.clone(),
            generation: gen_id,
        }
        .encode(scope)?;
        let version_bytes = snap
            .get(version_key.clone())
            .await
            .map_err(|e| map_client_error(&e, None))?
            .ok_or_else(not_found)?;
        let v = decode::<ObjectVersion>(scope, &version_key, &version_bytes)?.record;
        let kind = match EntryKind::try_from(v.kind) {
            Ok(EntryKind::Object) => VersionKind::Object,
            Ok(EntryKind::DeleteMarker) => VersionKind::DeleteMarker,
            _ => return Err(malformed()),
        };
        let public_version =
            PublicVersionKind::try_from(v.public_version).map_err(|_| malformed())?;
        Ok(VersionRecordView {
            bucket_id: sel.bucket,
            key: sel.key.clone(),
            generation,
            version_seq: v.version_seq,
            public_version,
            kind,
            payload_sha256: v.payload_digest(),
            // B3: the response headers a worker that resolves Current itself reports; None for a delete marker
            etag: matches!(kind, VersionKind::Object).then(|| v.etag.clone()),
            content_type: matches!(kind, VersionKind::Object).then(|| v.content_type.clone()),
            committed_at_ns: matches!(kind, VersionKind::Object).then_some(v.committed_at_ns),
            user_metadata: nv_stx_metadata::authority::metadata_pairs(kind, &v.user_metadata),
            lineage: v.lineage(),
            inline_payload: (!v.inline_payload.is_empty()).then_some(v.inline_payload),
            manifest_root: v.manifest_root,
            logical_length: matches!(kind, VersionKind::Object).then_some(v.logical_length),
            owner_tenant: t,
            owner_namespace: n,
        })
    }

    fn commit_settled(&self, commit: CommitId) {
        // SEAM-05 OD-IO-05: the undetermined commit is settled, so a policy writer's drain (G2) stops waiting for it
        if let Some(l) = &self.gc {
            l.settled(*commit.as_bytes());
        }
    }
}

/// SEAM-05 OD-IO-05 (G2): the commits a policy writer's drain waits for when a commit's outcome is undetermined, until
/// a reconcile settles each (`commit_settled`): every publication's own CommitId, one per marker, and nothing else.
///
/// A self-marked scope's commit with no marker (the NamespaceProfileAdmin `0xC0` append, the ClusterBootstrap latch)
/// is never held (nv-stx5's SEAM-03 ruling (a), 13 November 2026): G2 stops an old-generation publication committing
/// after a policy change, and such a commit is not one; its own create-only or version compare-and-set serialises it,
/// and with no marker row nothing would ever settle it, so every later drain would wait to `MD_DEADLINE`. A
/// self-marked scope must therefore never be a publication that reads a policy generation; if one ever is, it needs
/// (b) instead: settle itself by a fresh read of its key and `commit_settled`, never this exclusion.
// SEAM-03 INV-MD-60: only a marker-reconciled commit is held for the drain; an unmarked one would never be settled
pub(crate) fn drain_held(markers: &[MarkerPut], _self_marked: Option<&CommitId>) -> Vec<[u8; 16]> {
    markers
        .iter()
        .map(|m| *m.key().commit().as_bytes())
        .collect()
}

fn not_found() -> MdError {
    // a resolve of a missing head or version. Keys are built under the scope, so another namespace's record and a
    // record that does not exist look the same (SEAM-20 §3.9 concealment); the kernel maps it to NoSuchKey/Version
    NvStxError::builder(err::ERR_CONCEALED_NOT_FOUND).build()
}

/// The keys one `lock_ahead` request locks, in its order: each of `keys` (encoded, in the caller's lock order) not in
/// `locked`, then its S6 B1 lease row, and after the first key the `Guard::NoWriterLock` keys (`absent`) and then the
/// `Guard::PolicyGuards` keys (`policy`) declared so far.
fn ahead_order(
    keys: Vec<Vec<u8>>,
    absent: &[Vec<u8>],
    policy: &[Vec<u8>],
    locked: &std::collections::HashMap<Vec<u8>, Option<Vec<u8>>>,
) -> Vec<Vec<u8>> {
    let mut fresh = Vec::with_capacity(2 * keys.len() + absent.len() + policy.len());
    for (i, key) in keys.into_iter().enumerate() {
        // D37 cut 3, S6 B1 (q40 B): a leased key's lease row joins the same request, right after its key, so the
        // commit that writes the key revokes from a row it already holds (read under this lock, as the commit's
        // own locking read would) and takes no lock request of its own
        let row = crate::read_lease::lease_key(&key);
        // D37 cut 4: the keys `Guard::NoWriterLock` has required absent so far join the same request, right after
        // the caller's first key (a publication's head stays the primary lock and first in the lock order, and its
        // outbox head stays last). `apply` still refuses a present one from the value read here (SEAM-03
        // INV-MD-16), and a guard declared after this call is locked at commit, as before
        // SEAM-03 OD-MD-06: (key-on M2) and so do the `Guard::PolicyGuards` keys, so they are locked before the
        // outbox partition head, never after it
        let guarded: &[Vec<u8>] = if i == 0 { absent } else { &[] };
        let guarded_policy: &[Vec<u8>] = if i == 0 { policy } else { &[] };
        for k in core::iter::once(key)
            .chain(row)
            .chain(guarded.iter().cloned())
            .chain(guarded_policy.iter().cloned())
        {
            if !locked.contains_key(&k) && !fresh.contains(&k) {
                fresh.push(k);
            }
        }
    }
    fresh
}

/// (S3.5 key-on item 7) The reads of `Guard::PolicyGuards`: the shared guard read ([`crate::lb_adapter::exec_reads`]'s
/// `read_guard_set`) over this open transaction, every read a locking point read (`get_for_update`), so each guard
/// record it reads enters the write set (SEAM-03 §3.8; INV-MD-16). Only PolicyStripe `0x05` keys of the transaction's
/// own namespace (`header` = its namespace header and that family): the NsPolicy stripes, the bucket stripes and the
/// principal mirror rows. Any other key, and any range read, is `MD_SCOPE_VIOLATION` before the store is asked.
struct LockedGuardReads<'t, 'a> {
    txn: &'t mut TikvTxn<'a>,
    header: Vec<u8>,
    /// (key-on L1) `apply`'s check of a set declared before the lock request: every key it reads was locked by that
    /// request, so a key not held is refused ([`held_answer`]) and nothing is ever locked after the outbox head.
    held_only: bool,
}

/// (key-on L1) The answer of a [`LockedGuardReads`] point read from the keys this transaction holds: `Some` with the
/// value its locking read returned for a held key; `None` for a key not held when `held_only` is off (the caller then
/// locks it, the declare-time path).
///
/// # Errors
/// `ERR_INTERNAL` for a key not held when `held_only` is on: `apply`'s check read a key its lock request did not lock.
fn held_answer(
    locked: &std::collections::HashMap<Vec<u8>, Option<Vec<u8>>>,
    key: &[u8],
    held_only: bool,
) -> Result<Option<Option<Vec<u8>>>, MdError> {
    if let Some(held) = locked.get(key) {
        return Ok(Some(held.clone()));
    }
    if held_only {
        // SEAM-03 OD-MD-06: never a lock after the outbox head; the guard keys were all in the lock request
        tracing::error!(
            code = "ERR_INTERNAL",
            "cp-019: a PolicyGuards read at apply was not in the lock request; refused, nothing committed"
        );
        return Err(NvStxError::builder(err::ERR_INTERNAL).build());
    }
    Ok(None)
}

/// (S3.5 key-on item 7) The namespace `Guard::PolicyGuards` keys are built under, and the key prefix
/// [`LockedGuardReads`] admits: `scope`'s namespace header and the PolicyStripe `0x05` family byte.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for a scope with no namespace.
fn policy_guard_scope_of(scope: &MetadataScope) -> Result<(NamespaceScope, Vec<u8>), MdError> {
    // SEAM-03 INV-MD-02: every guard key is built under this transaction's own namespace, never from the set
    // (whose keys carry none)
    let (Some(tenant), Some(namespace)) = (scope.tenant_id(), scope.namespace_id()) else {
        return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
    };
    let mut header =
        nv_stx_metadata::key::ScopeHeader::namespace(tenant.as_bytes(), namespace.as_bytes())
            .map_err(MdError::from)?
            .as_bytes()
            .to_vec();
    header.push(nv_stx_metadata::authority::FAMILY_POLICY_STRIPE);
    Ok((NamespaceScope { tenant, namespace }, header))
}

/// (key-on L2) The one admission of a [`LockedGuardReads`] point read, before the store is asked: a key strictly longer
/// than `header` (the namespace's PolicyStripe prefix, [`policy_guard_scope_of`]) that starts with it, and that the
/// purpose's gate admits as a PolicyStripe get.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for any other key: another family, another namespace, the bare prefix.
fn admit_guard_key(header: &[u8], gate: &ScopeGate, key: &[u8]) -> Result<(), MdError> {
    // SEAM-03 INV-MD-02: a point read of this namespace's PolicyStripe family only, through the purpose's gate
    if key.len() <= header.len() || !key.starts_with(header) {
        return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
    }
    gate.get::<nv_stx_metadata::records::publication::PolicyStripe>(key)
}

impl PolicySnapshot for LockedGuardReads<'_, '_> {
    async fn get(&mut self, key: Vec<u8>) -> Result<Option<Vec<u8>>, MdError> {
        admit_guard_key(&self.header, &self.txn.gate, &key)?;
        if let Some(held) = held_answer(&self.txn.locked, &key, self.held_only)? {
            return Ok(held);
        }
        self.txn.read_raw(key, true).await
    }

    async fn scan(
        &mut self,
        _start: Vec<u8>,
        _end: Vec<u8>,
        _limit: u32,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, MdError> {
        // SEAM-03 INV-MD-02: the guard reads are point reads; no range is ever read under this guard
        Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build())
    }
}

impl TikvTxn<'_> {
    /// (S6.23 M6b-2, the SEAM-05 owner's four conditions): whether this transaction's whole write set is a
    /// withdraw-only batch, decided from the decoded writes alone ([`crate::fence_exemption::withdraw_only`]) in its own
    /// ObjectIo namespace scope, with no guard key and no lease row. Read from the buffered writes, so it is called
    /// BEFORE `apply` takes them (review HIGH-1: decided after `apply`, the set was always empty and never admitted).
    fn withdraw_only_set(&self) -> Result<usize, &'static str> {
        use crate::fence_exemption::{FencedWrite, withdraw_only};
        use nv_stx_metadata::authority::ScopePurpose;
        if self.scope.purpose() != ScopePurpose::ObjectIo {
            return Err("not an ObjectIo scope");
        }
        if !self.absent.is_empty() || !self.lease_rows.is_empty() {
            return Err("guard keys or lease rows in the transaction");
        }
        let (Some(t), Some(n)) = (self.scope.tenant_id(), self.scope.namespace_id()) else {
            return Err("no namespace scope");
        };
        if self.buf.muts.iter().any(|m| m.op.live().is_none()) {
            return Err("a restore staging write in the transaction");
        }
        let writes = self.buf.muts.iter().map(|m| FencedWrite {
            key: &m.key,
            put: m.op.live().flatten().map(|(_, body)| body),
            absent: matches!(m.expect, Expect::Absent),
        });
        withdraw_only(writes, (*t.as_bytes(), *n.as_bytes()))
    }

    /// (S6.23 M6b-2): whether a commit the membership fence refused (`e`) is still admitted: only
    /// `MD_INSTANCE_FENCED`, and only when [`Self::withdraw_only_set`], taken before `apply`, found a withdraw-only
    /// batch (`decided`). Logged at WARN when admitted.
    fn fenced_withdrawal(e: &MdError, decided: Result<usize, &'static str>) -> bool {
        if e.code() != md::MD_INSTANCE_FENCED {
            return false;
        }
        match decided {
            Ok(markers) => {
                tracing::warn!(
                    markers,
                    "S6.23 M6b-2: this released node's commit is a withdraw-only batch of its own pending acks; \
                     admitted through its membership fence"
                );
                true
            }
            Err(why) => {
                tracing::debug!(
                    why,
                    "S6.23 M6b-2: a fenced commit is not a withdraw-only batch"
                );
                false
            }
        }
    }

    /// (S6.23 MAJOR-B): whether this `HeldKeyMarker` transaction's write set is markers of this process only
    /// ([`crate::held_marker::marker_only`]), decided from the buffered writes before `apply` takes them.
    fn held_marker_set(&self) -> Result<usize, &'static str> {
        use crate::held_marker::{MarkerWrite, marker_only};
        if !self.absent.is_empty() || !self.lease_rows.is_empty() {
            return Err("guard keys or lease rows in the transaction");
        }
        let (Some(t), Some(n)) = (self.scope.tenant_id(), self.scope.namespace_id()) else {
            return Err("no namespace scope");
        };
        if self.buf.muts.iter().any(|m| m.op.live().is_none()) {
            return Err("a restore staging write in the transaction");
        }
        let fence = self.owner.member_fence.get();
        let writes = self.buf.muts.iter().map(|m| MarkerWrite {
            key: &m.key,
            put: m.op.live().flatten().map(|(_, body)| body),
        });
        marker_only(
            writes,
            (*t.as_bytes(), *n.as_bytes()),
            fence.map(|f| f.node),
            fence.and_then(|f| f.instance.get().copied()),
        )
    }

    /// (S6.23 MAJOR-B; nv-stx5's yes, item 2): whether a commit the membership fence refused (`e`) is a HeldKeyMarker
    /// write of this process's own markers (`decided`, [`Self::held_marker_set`]): the narrow exemption, so a released
    /// process writes its markers BEFORE its rejoin. Logged at INFO when admitted.
    fn fenced_markers(e: &MdError, decided: Option<usize>) -> bool {
        if e.code() != md::MD_INSTANCE_FENCED {
            return false;
        }
        let Some(markers) = decided else {
            return false;
        };
        tracing::info!(
            markers,
            "S6.23 MAJOR-B: this released node's commit is its own HeldKeyMarker rows; admitted through its \
             membership fence"
        );
        true
    }

    /// (S5.8 slice 2) Whether `R` is built, gated and decoded under the joined audit scope: a T2 audit family, once a
    /// scope was joined ([`GuardedTxn::join_admin_audit`]).
    fn audit_lane<R: Record>(&self) -> bool {
        self.audit.is_some()
            && nv_stx_metadata::admin_audit::is_admin_audit_family(R::DOMAIN, R::FAMILY)
    }

    /// The scope `R`'s keys are built and decoded under (`scope`, or the joined audit scope for its families).
    fn scope_of<R: Record>(&self) -> &MetadataScope {
        match self.audit.as_deref() {
            Some((s, _)) if self.audit_lane::<R>() => s,
            _ => &self.scope,
        }
    }

    /// The gate `R`'s reads and writes pass (`gate`, or the joined audit scope's for its families).
    fn gate_of<R: Record>(&mut self) -> &mut ScopeGate {
        let lane = self.audit_lane::<R>();
        match self.audit.as_deref_mut() {
            Some((_, g)) if lane => g,
            _ => &mut self.gate,
        }
    }

    async fn read<R: Record>(
        &mut self,
        k: &R::Key,
        lock: bool,
    ) -> Result<Option<Versioned<R>>, MdError> {
        // SEAM-03 INV-MD-02: the key is built under this transaction's scope (S5.8 slice 2: or, for the T2 audit
        // families, its joined audit scope), never from a caller's bytes
        let key = k.encode(self.scope_of::<R>())?;
        // SEAM-03 INV-MD-02: S6.25 (F) D3, the purpose's family gate, before the store is asked
        self.gate_of::<R>().get::<R>(&key)?;
        let got = self.read_at::<R>(key.clone(), lock).await?;
        self.gate_of::<R>().read::<R>(&key, got.as_ref());
        Ok(got)
    }

    async fn read_at<R: Record>(
        &mut self,
        key: Vec<u8>,
        lock: bool,
    ) -> Result<Option<Versioned<R>>, MdError> {
        let got = self.read_raw(key.clone(), lock).await?;
        got.map(|bytes| decode::<R>(self.scope_of::<R>(), &key, &bytes))
            .transpose()
    }

    /// The stored bytes at `key` (`None`: absent), read locked (`get_for_update`, its key then in the write set) when
    /// `lock`, else at the start timestamp. A key this transaction already holds is answered from the value its locking
    /// read returned.
    async fn read_raw(&mut self, key: Vec<u8>, lock: bool) -> Result<Option<Vec<u8>>, MdError> {
        if lock && let Some(held) = self.locked.get(&key) {
            // D37: held since an earlier locking read or `lock_ahead`, so the stored value is the one read then
            return Ok(held.clone());
        }
        let t = Instant::now();
        let got = if lock {
            // A lock that loses to a write committed after its for_update_ts (another transaction held the same key and
            // committed while this one waited: concurrent part re-uploads all lock their one upload record) is taken
            // again with a fresh for_update_ts, at most LOCK_RETRIES times. The read returns the newest committed
            // value, which the caller checks, so this changes no outcome; it only stops a lock wait from failing the
            // whole transaction (bed, 7 November 2026: IO_PUBLISH_CONFLICT after three whole-transaction retries).
            let mut tries = 0u32;
            loop {
                let asked = Instant::now();
                match self.txn.get_for_update(key.clone()).await {
                    Err(e) if tries < LOCK_RETRIES && pessimistic_retry(&e) => {
                        RETAKEN.note(asked.elapsed());
                        // XO perf lead of 20 Nov (pfdel): which family a single-key lock is retaken on, as `lock_batch`
                        // logs it; `asked_family` is the family of the key this read locks (SEAM-03 INV-MD-41: families
                        // only, never key bytes)
                        let (family, primary_family, _) =
                            conflict_families(&e).unwrap_or((-1, -1, -1));
                        tracing::debug!(
                            target: "cp019.lockwait",
                            asked_family = key_family(&key),
                            family,
                            primary_family,
                            wait_us = us_since(asked),
                            retaken = true,
                            "cp-019: a lock was taken again after a newer write"
                        );
                        tries += 1;
                    }
                    r => break r,
                }
            }
        } else {
            self.txn.get(key.clone()).await
        }
        .map_err(|e| map_client_error(&e, None))?;
        self.phases.note(lock, t);
        if lock {
            self.locked.insert(key, got.clone());
        }
        Ok(got)
    }

    /// (S3.5 key-on item 7) The namespace `Guard::PolicyGuards` keys are built under, and the key prefix
    /// [`LockedGuardReads`] admits (its PolicyStripe `0x05` family).
    fn policy_guard_scope(&self) -> Result<(NamespaceScope, Vec<u8>), MdError> {
        policy_guard_scope_of(&self.scope)
    }

    /// The keys one `lock_ahead` request locks, in its order ([`ahead_order`]); once a request with a first key is
    /// built, a `Guard::PolicyGuards` declared later is checked when declared.
    fn ahead_keys(&mut self, keys: &[&dyn RecordKey]) -> Result<Vec<Vec<u8>>, MdError> {
        // SEAM-03 INV-MD-02: every key is built under this transaction's scope by its typed builder
        let encoded = keys
            .iter()
            .map(|k| k.encode(&self.scope))
            .collect::<Result<Vec<_>, _>>()?;
        if !encoded.is_empty() {
            self.policy.mark_taken();
        }
        Ok(ahead_order(
            encoded,
            &self.absent,
            self.policy.keys(),
            &self.locked,
        ))
    }

    /// At most `limit` OutboxEvent `0x70` rows of `[start, end)`, a range the caller built under this transaction's
    /// scope (INV-MD-07), read at the start timestamp; every row passes the §3.5 owner check (INV-MD-05).
    async fn outbox_scan(
        &mut self,
        start: Vec<u8>,
        end: Vec<u8>,
        limit: u32,
    ) -> Result<Vec<(OutboxEventKey, OutboxEvent)>, MdError> {
        let pairs = self
            .txn
            .scan(start..end, limit)
            .await
            .map_err(|e| map_client_error(&e, None))?;
        let mut run = Vec::new();
        for p in pairs {
            let (k, v): (tikv_client::Key, tikv_client::Value) = p.into();
            let k = Vec::<u8>::from(k);
            let event = decode::<OutboxEvent>(&self.scope, &k, &v)?.record;
            run.push((OutboxEventKey::decode_under(&self.scope, &k)?, event));
        }
        Ok(run)
    }

    /// `get_fenced`'s keys: `k`'s, the scope's NamespaceFence key, and the read set (the fence, then `k` unless it is
    /// the fence itself).
    fn fenced_keys<R: Record>(&self, k: &R::Key) -> Result<FencedKeys, MdError> {
        let key = k.encode(&self.scope)?;
        let fence_key = NamespaceFenceKey.encode(&self.scope)?;
        let mut read = vec![fence_key.clone()];
        if key != fence_key {
            read.push(key.clone());
        }
        Ok((key, fence_key, read))
    }

    /// `get_fenced_lock_ahead`'s round: the snapshot read of `read` and the lock request of `keys`, concurrently. The
    /// read's failure is the error; the lock's outcome is returned for the caller to check after its fence check.
    async fn fenced_read_and_lock(
        &mut self,
        read: Vec<Vec<u8>>,
        keys: &[&dyn RecordKey],
    ) -> Result<
        (
            std::collections::HashMap<Vec<u8>, Vec<u8>>,
            Result<(), MdError>,
        ),
        MdError,
    > {
        let fresh = self.ahead_keys(keys)?;
        // D37 cut 5a: the fenced read goes on a snapshot of its own at this transaction's start timestamp, the same
        // view `get_fenced`'s transactional read has (SEAM-06 INV-LK-04 unchanged), concurrently with the lock
        // request: one round trip instead of two. The snapshot is read-only and takes no lock
        let snap = {
            let (owner, ts) = (self.owner, self.txn.start_timestamp());
            async move {
                let t = Instant::now();
                let mut s = owner.placed_snapshot(ts, TikvAuthority::snapshot_options());
                let got = s.batch_get(read).await.map(|pairs| {
                    pairs
                        .map(|tikv_client::KvPair(k, v)| (Vec::<u8>::from(k), v))
                        .collect::<std::collections::HashMap<Vec<u8>, Vec<u8>>>()
                });
                (got, t)
            }
        };
        let ((got, t), locked) = join2(snap, self.lock_batch(fresh)).await;
        self.phases.note(false, t);
        let got = got.map_err(|e| map_client_error(&e, None))?;
        Ok((got, locked))
    }

    /// `get_fenced`'s answer from one read of its keys: the fence admits `expected` (SEAM-06 INV-LK-04) or the read is
    /// refused with no record, then `k`'s record through the §3.5 owner check.
    fn fenced_answer<R: Record>(
        &self,
        got: &std::collections::HashMap<Vec<u8>, Vec<u8>>,
        key: &[u8],
        fence_key: &[u8],
        expected: NamespaceEpoch,
    ) -> Result<Option<Versioned<R>>, MdError> {
        let fence = got
            .get(fence_key)
            .map(|bytes| decode::<NamespaceFence>(&self.scope, fence_key, bytes))
            .transpose()?;
        fence_admits(fence.as_ref().map(|f| &f.record), expected)?;
        got.get(key)
            .map(|bytes| decode::<R>(&self.scope, key, bytes))
            .transpose()
    }

    /// One locking batch read of `keys` (encoded, distinct), each lock that lost to a newer commit taken again as
    /// [`TikvTxn::read`] does, recording every key in `locked` (absent ones as `None`).
    async fn lock_batch(&mut self, keys: Vec<Vec<u8>>) -> Result<(), MdError> {
        if keys.is_empty() {
            return Ok(());
        }
        let t = Instant::now();
        let mut tries = 0u32;
        let pairs = loop {
            let asked = Instant::now();
            match self.txn.batch_get_for_update(keys.clone()).await {
                Err(e) if tries < LOCK_RETRIES && pessimistic_retry(&e) => {
                    RETAKEN.note(asked.elapsed());
                    // the family whose newer write made the lock be taken again (a c32 wait the observer misses)
                    let (family, primary_family, _) = conflict_families(&e).unwrap_or((-1, -1, -1));
                    tracing::debug!(
                        target: "cp019.lockwait",
                        family,
                        primary_family,
                        wait_us = us_since(asked),
                        retaken = true,
                        "cp-019: a lock was taken again after a newer write"
                    );
                    tries += 1;
                }
                r => break r,
            }
        }
        .map_err(|e| map_client_error(&e, None))?;
        self.phases.note(true, t);
        for k in keys {
            self.locked.entry(k).or_insert(None);
        }
        for tikv_client::KvPair(k, v) in pairs {
            self.locked.insert(Vec::<u8>::from(k), Some(v));
        }
        Ok(())
    }

    fn queue<R: Record>(
        &mut self,
        k: &R::Key,
        v: Option<&R>,
        expect: Expect,
    ) -> Result<(), MdError> {
        let key = k.encode(self.scope_of::<R>())?;
        // SEAM-03 INV-MD-02: S6.25 (F) D3, every put and delete passes the purpose's family gate here, the one point
        // `put`, `put_if_revision`, `delete` and `emit` share (S5.8 slice 2: the joined audit scope's for its families)
        match v {
            Some(v) => self.gate_of::<R>().put(
                &key,
                v,
                match &expect {
                    Expect::Any => None,
                    Expect::Absent => Some(None),
                    Expect::Revision(r) => Some(Some(*r)),
                },
            )?,
            None => self.gate_of::<R>().delete::<R>(&key)?,
        }
        let (op, size) = match v {
            Some(v) => {
                // §3.6.11 R9 (0.13): a writer never stores a body under a key other than the one it names
                check_self_key(self.scope_of::<R>(), v, &key)?;
                let mut body = Vec::new();
                v.encode_body(&mut body)?;
                let size = key.len().saturating_add(body.len());
                (
                    Op::Put {
                        header: ValueHeader {
                            required_caps: v.required_caps(),
                            // (S4.19 PR-A) the body's own version: an older one when it needs no newer field
                            schema_version: v.schema_version(),
                            ..header_of::<R>(self.scope_of::<R>())?
                        },
                        body,
                    },
                    size,
                )
            }
            None => (Op::Delete, key.len()),
        };
        self.buf.push(Mutation { key, op, expect }, size)
    }

    /// Locks every buffered key, checks its expectation and writes it with its next revision.
    ///
    /// At most one lock request for the whole write set: one locking read of every key this transaction does not
    /// hold yet (none when the caller locked them all up front), then the puts and deletes, which lock nothing again
    /// (vendored patch 0003). Each pessimistic lock after the transaction's first fetches its own `for_update_ts` from
    /// PD (the first uses the start timestamp, vendored patch 0005), so every lock request saved is a round trip saved
    /// and, after the first, a timestamp. A locking read sees TiKV, not this transaction's buffer, so a key
    /// queued twice is checked against the stored value both times, as before.
    async fn apply(&mut self) -> Result<(), MdError> {
        let muts = core::mem::take(&mut self.buf.muts);
        // first-seen order, so the first buffered key stays the transaction's primary lock
        let mut keys: Vec<Vec<u8>> = Vec::with_capacity(muts.len() + self.absent.len());
        let mut seen = std::collections::HashSet::with_capacity(muts.len() + self.absent.len());
        // SEAM-03 INV-MD-16: the NoWriterLock keys join the same locking read, so the guard costs no round trip
        // S6 B1 (q40 B): every leased key's lease row joins the same locking read, so the revoke costs no round trip and
        // reads the newest committed holders (a lock, never this transaction's start-timestamp view)
        // (key-on M2) and the keys of a PolicyGuards declared before a lock request that never came are locked here
        for k in muts
            .iter()
            .map(|m| &m.key)
            .chain(self.absent.iter())
            .chain(self.policy.keys().iter())
            .chain(self.lease_rows.iter())
        {
            if seen.insert(k.as_slice()) {
                keys.push(k.clone());
            }
        }
        drop(seen);
        // D37 cut 3 (vendored patch 0004): an expected-absent put of a key this transaction does not hold is not
        // locked. It is buffered as an Insert that TiKV constraint-checks at prewrite: the key must not exist and no
        // write may have committed to it after the start timestamp, else the commit fails (AlreadyExist, write
        // conflict: MD_CONFLICT, so the kernel's retry re-evaluates every guard). Only a key written once in this
        // commit and not a NoWriterLock or lease-row key qualifies.
        let mut inserts: std::collections::HashSet<Vec<u8>> = {
            let mut writes_of: std::collections::HashMap<&[u8], usize> =
                std::collections::HashMap::with_capacity(muts.len());
            for m in &muts {
                *writes_of.entry(m.key.as_slice()).or_default() += 1;
            }
            muts.iter()
                .filter(|m| {
                    matches!(m.expect, Expect::Absent)
                        && matches!(m.op, Op::Put { .. })
                        && writes_of.get(m.key.as_slice()) == Some(&1)
                        && !self.locked.contains_key(&m.key)
                        && !self.absent.contains(&m.key)
                        && !self.policy.keys().contains(&m.key)
                        && !self.lease_rows.contains(&m.key)
                })
                .map(|m| m.key.clone())
                .collect()
        };
        // D37: a key already held (an earlier locking read or `lock_ahead`) is not locked again, here or in the
        // client's `batch_mutate` (vendored patch 0003), so a write set read up front costs no lock request at commit
        let fresh: Vec<Vec<u8>> = keys
            .iter()
            .filter(|k| !self.locked.contains_key(*k) && !inserts.contains(*k))
            .cloned()
            .collect();
        // S4.15 MV-c (SEAM-03 §3.22): when this commit puts a sealable value, its namespace's selection is read (or
        // taken from the cache) concurrently with the write set's lock, so it costs no round trip of its own
        let seal_scope = self.seal_scope(&muts)?;
        let selection = {
            let (owner, ts) = (self.owner, self.txn.start_timestamp());
            let range = match seal_scope {
                Some(_) => {
                    Some(nv_stx_metadata::authority::namespace_security_profile_range(&self.scope)?)
                }
                None => None,
            };
            // boxed: the commit future stays the size it was (clippy large_futures)
            Box::pin(async move {
                match (seal_scope, range) {
                    (Some(scope), Some(range)) => owner.value_selection(scope, range, ts).await,
                    _ => Ok(nv_stx_types::profile::MetadataValueProtection::None),
                }
            })
        };
        let (locked, selection) = join2(self.lock_batch(fresh), selection).await;
        locked?;
        let sealing = Box::pin(self.sealing(seal_scope, selection?)).await?;
        if self.locked.is_empty() && !inserts.is_empty() {
            // patch 0004: an unlocked Insert needs a locked primary key; a transaction that locked nothing locks its
            // inserts as before
            let all: Vec<Vec<u8>> = inserts.drain().collect();
            self.lock_batch(all).await?;
        }
        // SEAM-14 INV-AUZ-28: (key-on M2) a PolicyGuards declared before the lock request is checked here, before the
        // commit request, from the values that request (or the batch above) locked: every key the check reads is held,
        // so `LockedGuardReads` answers from `locked` with no request (`held_only`: a key not held is refused, never
        // locked after the outbox head; key-on L1). A refusal returns before the commit, effect
        // none (the caller's abort rolls the locks back), never MD_AMBIGUOUS_COMMIT
        let pending = self.policy.take_sets();
        if !pending.is_empty() {
            let (ns, header) = self.policy_guard_scope()?;
            for (set, expected_digest) in pending {
                crate::lb_adapter::policy_guards::check_policy_guards(
                    &mut LockedGuardReads {
                        txn: self,
                        header: header.clone(),
                        held_only: true,
                    },
                    &ns,
                    &set,
                    expected_digest,
                )
                .await?;
            }
            // (S3.5 key-on (c)) the test seam: the guard keys are held and checked, nothing is sent or committed yet
            #[cfg(any(test, feature = "test-doubles"))]
            {
                let pause = self
                    .owner
                    .guard_held_pause
                    .lock()
                    .ok()
                    .and_then(|slot| slot.clone());
                if let Some(pause) = pause {
                    pause().await;
                }
            }
        }
        let stored: std::collections::HashMap<&[u8], &[u8]> = keys
            .iter()
            .filter_map(|k| {
                self.locked
                    .get(k)
                    .and_then(Option::as_deref)
                    .map(|v| (k.as_slice(), v))
            })
            .collect();
        // S4.6: a present writer-lock record is decoded from the value this locking read returned (nv-stx5's condition
        // 1: no second read; the absent path is unchanged). A header, owner or body fault keeps its MD class
        // (condition 2), logged at error and never folded into a lock answer
        // S4.6 slice 3 (nv-stx5's ruling): a WriterLockHeld key is answered from the same locked value, so a break,
        // release or orphaning committing before this commit has either conflicted it or is what it reads
        for k in &self.absent {
            let lock = match stored.get(k.as_slice()) {
                None => None,
                Some(bytes) => Some(
                    decode::<nv_stx_metadata::records::writer_lock::WriterLock>(
                        &self.scope,
                        k,
                        bytes,
                    )
                    .inspect_err(|e| {
                        tracing::error!(
                            error = ?e,
                            "cp-019: a writer-lock record guarding this key does not decode"
                        );
                    })?,
                ),
            };
            match (self.held.get(k), lock) {
                (Some(holder), lock) => writer_lock_held(lock.as_ref().map(|l| &l.record), holder)?,
                (None, Some(lock)) => writer_lock_admits(&lock.record)?,
                (None, None) => {}
            }
        }
        let mut writes = Vec::with_capacity(muts.len() + self.lease_rows.len());
        // S6 B1 (q40 B): every row is rewritten in this commit with its holders kept and revoked (a populate that read
        // before it then conflicts; a later writer still sees them and waits); a holder that is not this process makes
        // `commit` wait out its lease
        let me = self
            .owner
            .leases
            .as_deref()
            .map(crate::read_lease::ReadLeases::node);
        let mut lease_writes = Vec::with_capacity(self.lease_rows.len());
        let mut revoke = crate::read_lease::Revoke::default();
        for r in &self.lease_rows {
            let rr = crate::read_lease::revoke_row(r, stored.get(r.as_slice()).copied(), me);
            revoke.wait |= rr.wait;
            if !rr.waited.is_empty() {
                revoke.waited.push((r.clone(), rr.waited));
            }
            lease_writes.push(match rr.value {
                Some(v) => tikv_client::transaction::Mutation::Put(r.clone().into(), v),
                None => tikv_client::transaction::Mutation::Delete(r.clone().into()),
            });
        }
        // D36 pg (pp45): this process's populates in flight are refused per key, so the commit marks every key it
        // attempts, never only the leased ones (nv-stx5's review: an entry's dependency missing here would let a stale
        // populate in)
        if !self.lease_rows.is_empty() || me.is_some() {
            revoke.written = muts.iter().map(|m| m.key.clone()).collect();
            self.revoke = Some(revoke);
        }
        let mut unlocked = Vec::with_capacity(inserts.len());
        for m in muts {
            // SEAM-24 INV-BAK-29: (S4.18 T4-3a) a staged write keeps the backup's bytes verbatim: no revision of this
            // commit's, no re-encoding, no seal; its insert holds only against the value its own locking read saw
            if let Op::Staged(value) = m.op {
                if matches!(m.expect, Expect::Absent) && stored.contains_key(m.key.as_slice()) {
                    return Err(conflict());
                }
                writes.push(match value {
                    Some(bytes) => tikv_client::transaction::Mutation::Put(m.key.into(), bytes),
                    None => tikv_client::transaction::Mutation::Delete(m.key.into()),
                });
                continue;
            }
            let current = stored
                .get(m.key.as_slice())
                .map(|bytes| revision_of(&m.key, bytes))
                .transpose()?;
            // an unlocked insert has no stored value here (current None): absence is TiKV's check at prewrite
            let next = next_revision(current, m.expect)?;
            let insert = inserts.contains(&m.key);
            let mutation = match m.op {
                Op::Put { mut header, body } => {
                    header.record_revision = next;
                    // §3.6.11 R8 (SEAM-03): the head body must carry the revision this commit assigns
                    check_header_rules(header.family, next, &body)?;
                    check_caps_rule(&header, &body)?;
                    let (kh, _) = validate_key(&m.key)?;
                    let bytes = match &sealing {
                        // S4.15 MV-c (SEAM-03 §3.22): a sealed namespace's value is stored sealed, never as 0x01; the
                        // AAD binds this key and the header with the revision just assigned
                        Some((sealer, lease)) if crate::value_seal::seals(&header) => {
                            let sealed = sealer
                                .seal(lease, &m.key, &header, &body)
                                .map_err(crate::value_seal::as_md_error)?;
                            header.protection = ValueProtection::Sealed;
                            encode_value(&kh, &header, &sealed)?
                        }
                        _ => encode_value(&kh, &header, &body)?,
                    };
                    if insert {
                        unlocked.push((m.key, bytes));
                        continue;
                    }
                    tikv_client::transaction::Mutation::Put(m.key.into(), bytes)
                }
                Op::Delete => tikv_client::transaction::Mutation::Delete(m.key.into()),
                // answered above
                Op::Staged(_) => continue,
            };
            writes.push(mutation);
        }
        // after the write set, so its first key stays the primary lock
        writes.extend(lease_writes);
        self.txn
            .batch_mutate(writes)
            .await
            .map_err(|e| map_client_error(&e, None))?;
        for (key, bytes) in unlocked {
            self.txn
                .insert_unlocked(key, bytes)
                .await
                .map_err(|e| map_client_error(&e, None))?;
        }
        Ok(())
    }

    /// S4.15 MV-c: the namespace whose selection decides how this commit stores its values: `Some` when a buffered put
    /// is sealable ([`crate::value_seal::seals`]). Every such put is owned by this transaction's own namespace
    /// (`header_of` stamps the scope's); one that is not is refused, never stored under another namespace's selection.
    fn seal_scope(&self, muts: &[Mutation]) -> Result<Option<NamespaceScope>, MdError> {
        let mut any = false;
        for m in muts {
            if let Op::Put { header, .. } = &m.op
                && crate::value_seal::seals(header)
            {
                any = true;
                let (t, n) = owner(&self.scope)?;
                if header.owner_tenant != *t.as_bytes() || header.owner_namespace != *n.as_bytes() {
                    return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
                }
            }
        }
        if !any {
            return Ok(None);
        }
        let (tenant, namespace) = owner(&self.scope)?;
        Ok(Some(NamespaceScope { tenant, namespace }))
    }

    /// S4.15 MV-c: the sealer and the namespace's current working key when `selection` is `Sealed` and this commit
    /// puts a sealable value; `None` otherwise, with no call to the sealer or the key source (SEAM-15 INV-KEY-01).
    ///
    /// # Errors
    /// `MD_AUTHORITY_UNAVAILABLE` when the namespace is sealed and no sealer is wired, or its working key cannot be
    /// leased: the commit fails closed, never storing a `0x01` value in a sealed namespace.
    async fn sealing(
        &self,
        scope: Option<NamespaceScope>,
        selection: nv_stx_types::profile::MetadataValueProtection,
    ) -> Result<
        Option<(
            std::sync::Arc<crate::value_seal::ValueSealer>,
            std::sync::Arc<nv_stx_kms_client::working::WorkingKeyLease>,
        )>,
        MdError,
    > {
        let (Some(scope), nv_stx_types::profile::MetadataValueProtection::Sealed) =
            (scope, selection)
        else {
            return Ok(None);
        };
        let Some(sealer) = self.owner.sealer() else {
            // SEAM-15 INV-KEY-03: a selected feature with no key provider fails explicitly, never plaintext
            tracing::warn!(
                "cp-019: a sealed namespace's write refused: no metadata-value key provider wired"
            );
            return Err(NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build());
        };
        let lease = sealer
            .write_key(scope)
            .await
            .map_err(crate::value_seal::as_md_error)?;
        Ok(Some((sealer, lease)))
    }

    async fn abort(mut self, e: MdError) -> MdError {
        // the original error wins; a failed rollback leaves locks to their TTL, which the drop check logs
        let _ = self.txn.rollback().await;
        e
    }

    /// [`crate::backup_coverage::check_backup_coverage`] over this commit's write set, with the stored values it needs
    /// read in this transaction (before any buffered mutation is applied, so a read answers the stored row).
    async fn check_backup_coverage(&mut self) -> Result<(), MdError> {
        let writes: Vec<CoupledWrite<'_>> = self
            .buf
            .muts
            .iter()
            .filter_map(|m| {
                Some(CoupledWrite {
                    key: m.key.as_slice(),
                    put: m.op.live()?.map(|(h, body)| (h.schema_version, body)),
                })
            })
            .collect();
        let mut stored = Vec::new();
        for key in crate::backup_coverage::coverage_reads(&writes)? {
            let v = self
                .txn
                .get(key.clone())
                .await
                .map_err(|e| map_client_error(&e, None))?;
            stored.push((key, v));
        }
        crate::backup_coverage::check_backup_coverage(&writes, &stored)
    }
}

impl GuardedTxn for TikvTxn<'_> {
    fn start_ts(&self) -> u64 {
        self.txn.start_timestamp().version()
    }

    async fn cluster_membership_revision(&mut self) -> Result<Option<u64>, MdError> {
        // SEAM-03 INV-MD-39: S6.23 C1, the md.cleared_at gate's membership revision re-read in the stamping
        // transaction (a plain get at the start timestamp; the record body is decoded and checked, only its revision
        // leaves); the scope gate is not asked: no typed family of the scope is read
        let key = cluster_membership_key()?;
        let got = self
            .txn
            .get(key.clone())
            .await
            .map_err(|e| map_client_error(&e, None))?;
        got.map(|v| decode_cluster_membership(&key, &v).map(|(_, rev)| rev))
            .transpose()
            .map_err(Into::into)
    }

    async fn get<R: Record>(&mut self, k: &R::Key) -> Result<Option<Versioned<R>>, MdError> {
        self.read(k, false).await
    }

    async fn get_for_update<R: Record>(
        &mut self,
        k: &R::Key,
    ) -> Result<Option<Versioned<R>>, MdError> {
        self.read(k, true).await
    }

    async fn get_many<R: Record>(
        &mut self,
        ks: &[R::Key],
        lock: bool,
    ) -> Result<Vec<Option<Versioned<R>>>, MdError> {
        // SEAM-03 INV-MD-02: every key is built under this transaction's scope, never from a caller's bytes
        let keys = ks
            .iter()
            .map(|k| k.encode(&self.scope))
            .collect::<Result<Vec<_>, _>>()?;
        // SEAM-03 INV-MD-02: S6.25 (F) D3, every key through the purpose's family gate, before any is read
        for key in &keys {
            self.gate.get::<R>(key)?;
        }
        let mut found = std::collections::HashMap::with_capacity(keys.len());
        // one batch per chunk instead of one round trip (and, locked, one for_update_ts) per key; chunks go in
        // ascending key order (read_batches)
        for chunk in read_batches(&keys) {
            let t = Instant::now();
            let pairs: Vec<tikv_client::KvPair> = if lock {
                self.txn.batch_get_for_update(chunk).await
            } else {
                self.txn.batch_get(chunk).await.map(Iterator::collect)
            }
            .map_err(|e| map_client_error(&e, None))?;
            self.phases.note(lock, t);
            for tikv_client::KvPair(k, v) in pairs {
                found.insert(Vec::<u8>::from(k), v);
            }
        }
        if lock {
            // D37: held now, so `apply` checks these keys without locking them again
            for key in &keys {
                self.locked.insert(key.clone(), found.get(key).cloned());
            }
        }
        let out = keys
            .iter()
            .map(|key| {
                found
                    .get(key)
                    .map(|bytes| decode::<R>(&self.scope, key, bytes))
                    .transpose()
            })
            .collect::<Result<Vec<_>, MdError>>()?;
        for (key, got) in keys.iter().zip(&out) {
            self.gate.read::<R>(key, got.as_ref());
        }
        Ok(out)
    }

    async fn cluster_membership_for_update(
        &mut self,
    ) -> Result<Option<ClusterMembership>, MdError> {
        // S6.25 (F) D3: an infrastructure key names no family of the namespace gate; refused under a grant scope
        self.gate.unchecked()?;
        // S6.29-P4b: the 0x22 record locked in this transaction (its key in the write set, never written), so a member
        // release or rejoin committing the record and this fence serialise on it; the codec's checks, never a raw read
        let key = cluster_membership_key()?;
        let got = self.read_raw(key.clone(), true).await?;
        Ok(got
            .map(|v| decode_cluster_membership(&key, &v))
            .transpose()?
            .map(|(r, _)| r))
    }

    async fn lock_ahead(&mut self, keys: &[&dyn RecordKey]) -> Result<(), MdError> {
        // S6.25 (F) D3: untyped keys name no family the gate can check; refused under a grant scope
        self.gate.unchecked()?;
        let fresh = self.ahead_keys(keys)?;
        // one request in the caller's order (the client splits it by region); the later locking reads of these keys
        // and `apply`'s check are answered from `locked`
        self.lock_batch(fresh).await
    }

    async fn get_fenced_lock_ahead<R: Record>(
        &mut self,
        k: &R::Key,
        expected: NamespaceEpoch,
        keys: &[&dyn RecordKey],
    ) -> Result<Option<Versioned<R>>, MdError> {
        // S6.25 (F) D3: a fenced read and a lock batch are refused under a grant scope
        self.gate.unchecked()?;
        let (key, fence_key, read) = self.fenced_keys::<R>(k)?;
        let (got, locked) = self.fenced_read_and_lock(read, keys).await?;
        // the fence and the record are checked exactly as `get_fenced` checks them, before the lock outcome: a
        // refused fence is the answer even when the locks were taken (the caller rolls back)
        let r = self.fenced_answer::<R>(&got, &key, &fence_key, expected)?;
        locked?;
        Ok(r)
    }

    async fn get_fenced_lock_ahead_also<R: Record, A: Record>(
        &mut self,
        k: &R::Key,
        expected: NamespaceEpoch,
        keys: &[&dyn RecordKey],
        also: &A::Key,
    ) -> Result<nv_stx_metadata::authority::FencedAlso<R, A>, MdError> {
        // S6.25 (F) D3: a fenced read and a lock batch are refused under a grant scope
        self.gate.unchecked()?;
        let (key, fence_key, mut read) = self.fenced_keys::<R>(k)?;
        // SEAM-03 INV-MD-02: built under this transaction's scope, never from a caller's bytes
        let also_key = also.encode(&self.scope)?;
        // the D36 permit-view fold: one more key in the fenced read's batch, at the same start timestamp (no round trip)
        if !read.contains(&also_key) {
            read.push(also_key.clone());
        }
        let (got, locked) = self.fenced_read_and_lock(read, keys).await?;
        let r = self.fenced_answer::<R>(&got, &key, &fence_key, expected)?;
        // SEAM-03 INV-MD-05: through the §3.5 owner check, as `get` decodes it
        let a = got
            .get(&also_key)
            .map(|bytes| decode::<A>(&self.scope, &also_key, bytes))
            .transpose()?;
        locked?;
        Ok((r, a))
    }

    fn put<R: Record>(&mut self, k: &R::Key, v: &R) -> Result<(), MdError> {
        self.queue(k, Some(v), Expect::Any)
    }

    fn put_if_revision<R: Record>(
        &mut self,
        k: &R::Key,
        v: &R,
        expected: Option<u64>,
    ) -> Result<(), MdError> {
        let expect = expected.map_or(Expect::Absent, Expect::Revision);
        self.queue(k, Some(v), expect)
    }

    fn delete<R: Record>(&mut self, k: &R::Key) -> Result<(), MdError> {
        self.queue::<R>(k, None, Expect::Any)
    }

    fn withdraw(&mut self, m: MarkerPut) -> Result<(), MdError> {
        // SEAM-03 INV-MD-60: an Abandoned marker only, by compare-and-swap on absence, in this transaction's write set
        check_withdrawal(&m)?;
        self.queue(m.key(), Some(m.body()), Expect::Absent)
    }

    fn join_admin_audit(&mut self, audit: &MetadataScope) -> Result<(), MdError> {
        // SEAM-03 INV-MD-02: (S5.8 slice 2, nv-stx5's ruling (A)) only the AdminAudit scope built of this transaction's
        // own system-authority scope joins it, once; its own gate then answers for the T2 audit families
        if self.audit.is_some() {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        MetadataScope::check_admin_audit_join(&self.scope, audit)?;
        if audit.deadline().expired(Instant::now()) {
            return Err(NvStxError::builder(md::MD_DEADLINE).build());
        }
        let gate = ScopeGate::new(audit)?;
        self.audit = Some(Box::new((audit.clone(), gate)));
        Ok(())
    }

    async fn guard(&mut self, g: Guard) -> Result<(), MdError> {
        // S6.25 (F) D3: a guard's key enters the write set; refused under a grant scope
        self.gate.unchecked()?;
        match g {
            Guard::HeadCondition { bucket, key, cond } => {
                // SEAM-03 INV-MD-16: the head is locked, so the guard's key is in the write set
                let head = self
                    .read::<ObjectHead>(&ObjectHeadKey { bucket, key }, true)
                    .await?;
                if head_condition_holds(head.as_ref(), cond) {
                    Ok(())
                } else {
                    Err(conflict())
                }
            }
            Guard::NamespaceEpoch { expected } => {
                // SEAM-06 INV-LK-04: §3.9 row 1 (WP-D0-13 task 5), a snapshot read, never a lock: the fence is one
                // key per namespace, and a lock would serialise every publication of the namespace on it. Residual: an
                // epoch advance that commits while this transaction is open is not seen here (SEAM-06 §3.17's
                // fence-then-advance protocol closes it)
                let fence = self
                    .read::<NamespaceFence>(&NamespaceFenceKey, false)
                    .await?;
                fence_admits(fence.as_ref().map(|f| &f.record), expected)
            }
            Guard::NoWriterLock { bucket, key } => {
                // SEAM-03 INV-MD-16: the lock key enters the write set; `apply` locks and checks it in its one batch
                self.absent
                    .push(WriterLockKey { bucket, key }.encode(&self.scope)?);
                Ok(())
            }
            Guard::QuotaReservation { key } => {
                // SEAM-03 INV-MD-16: the reservation is read locked, so its key enters the write set; SEAM-05 G10
                // (SEAM-21 slice 2): an absent one was released after its holder was fenced, so the publication that
                // reserved it can no longer commit on it
                let r = self
                    .read::<nv_stx_metadata::records::quota::QuotaReservation>(&key, true)
                    .await?;
                match r {
                    Some(r)
                        if r.record.state
                            == nv_stx_metadata::records::quota::RESERVATION_STATE_RESERVED =>
                    {
                        Ok(())
                    }
                    _ => {
                        Err(NvStxError::builder(nv_stx_errors::adm::ADM_RESERVATION_FENCED).build())
                    }
                }
            }
            Guard::WriterLockHeld {
                bucket,
                key,
                holder,
            } => {
                // S4.6 slice 3 (nv-stx5's condition): the same key and the same batch as NoWriterLock, never a snapshot
                // read; `apply` answers it with `writer_lock_held`
                let k = WriterLockKey { bucket, key }.encode(&self.scope)?;
                self.held.insert(k.clone(), holder);
                self.absent.push(k);
                Ok(())
            }
            Guard::RecordLive {
                record,
                live_generation,
            } => {
                // SEAM-03 INV-MD-16: since D37 K2 the RecordDirectory 0x22 entry (§3.15, S4.2 task 4 slice 1) is grouped
                // under its object, so the record's RecordOwner 0x2B intent row (written before the entry and never
                // deleted) names the group; a snapshot read, as the row never changes once written
                let owner = self
                    .read::<nv_stx_metadata::records::record_directory::RecordOwner>(
                        &nv_stx_metadata::authority::RecordOwnerKey { record },
                        false,
                    )
                    .await?;
                let Some(owner) = owner else {
                    // no such record in this namespace: the writer loses the race and creates a fresh record
                    return Err(conflict());
                };
                let key = record_entry_key(&owner.record, record)?;
                // SEAM-03 INV-MD-16: the entry is read locked, so it enters the write set while both are open. A pin
                // must also write the entry (pin_count_hint + 1, §3.15): only that write makes a retire that starts
                // after the pin commit see it
                let entry = self
                    .read::<nv_stx_metadata::records::record_directory::RecordDirectoryEntry>(
                        &key, true,
                    )
                    .await?;
                record_live(entry.as_ref().map(|e| &e.record), live_generation)
            }
            Guard::PolicyGuards {
                set,
                expected_digest,
            } => {
                let (ns, header) = self.policy_guard_scope()?;
                // SEAM-03 OD-MD-06: (key-on M2) declared before the lock request, the set is refused whole now if it
                // must be, its keys join that request after the first key (before the outbox head) and `apply` checks it
                let Some((set, expected_digest)) =
                    self.policy.declare(&ns, set, expected_digest)?
                else {
                    return Ok(());
                };
                // SEAM-14 INV-AUZ-28: the decision's guard records are read locked in this transaction, so a revoke
                // committed before a read refuses and one racing it conflicts
                crate::lb_adapter::policy_guards::check_policy_guards(
                    &mut LockedGuardReads {
                        txn: self,
                        header,
                        held_only: false,
                    },
                    &ns,
                    &set,
                    expected_digest,
                )
                .await
            }
            _ => Err(unsupported()),
        }
    }

    async fn get_fenced<R: Record>(
        &mut self,
        k: &R::Key,
        expected: NamespaceEpoch,
    ) -> Result<Option<Versioned<R>>, MdError> {
        // SEAM-06 INV-LK-04: the epoch is rechecked inside the publication from the same snapshot read as `k`: one
        // round trip for both keys, and the fence is never locked (D36). Residual as `Guard::NamespaceEpoch`'s
        // S6.25 (F) D3: the fence family is outside every grant scope's set
        self.gate.unchecked()?;
        let (key, fence_key, keys) = self.fenced_keys::<R>(k)?;
        let t = Instant::now();
        let got: std::collections::HashMap<Vec<u8>, Vec<u8>> = self
            .txn
            .batch_get(keys)
            .await
            .map_err(|e| map_client_error(&e, None))?
            .map(|tikv_client::KvPair(k, v)| (Vec::<u8>::from(k), v))
            .collect();
        self.phases.note(false, t);
        self.fenced_answer::<R>(&got, &key, &fence_key, expected)
    }

    async fn scan<R: Record>(
        &mut self,
        r: &ScopedRange<R>,
        limit: u32,
    ) -> Result<ScanRows<R>, MdError>
    where
        R::Key: ScanKey,
    {
        check_scan_limit(limit)?;
        // SEAM-03 INV-MD-07: the bounds are built by the codec under this transaction's own scope (the family header,
        // the lead when named, a resume key only inside them); bounded by `limit` (INV-MD-08); read at the start
        // timestamp, never locked
        let b = r.bounds(&self.scope)?;
        // SEAM-03 INV-MD-02: S6.25 (F) D3, the purpose's family gate, before the store is asked; (S2.7 task 3) with the
        // bounds, so a BindingAdmin scope reads only its bucket's rows
        self.gate.scan_range::<R>(&b)?;
        // SEAM-03 INV-MD-07: (S4.19 T3) the gate checks the built range and the limit against its own pins (a
        // BudgetGrantAdmin scope's one tenant prefix and its cap); every other purpose passes unchanged
        self.gate.scan_bounded::<R>(&b, limit)?;
        let pairs = self
            .txn
            .scan(b.start..b.end, limit)
            .await
            .map_err(|e| map_client_error(&e, None))?;
        scan_rows::<R>(
            &self.scope,
            pairs.map(|p| {
                let (k, v): (tikv_client::Key, tikv_client::Value) = p.into();
                (Vec::<u8>::from(k), v)
            }),
        )
    }

    async fn record_pins_locked(
        &mut self,
        record: nv_stx_types::id::RecordId,
        limit: u32,
    ) -> Result<ScanRows<nv_stx_metadata::records::record_directory::RecordPin>, MdError> {
        use nv_stx_metadata::records::record_directory::RecordPin;
        nv_stx_metadata::authority::check_record_pin_limit(limit)?;
        // SEAM-03 INV-MD-07: (S4.9 slice 1, nv-stx2's ruling) the record's own 0x23 prefix only, built by the codec
        // under this transaction's scope, bounded by `limit`
        let r = nv_stx_metadata::authority::record_pin_range(&self.scope, record)?;
        self.gate.scan_range::<RecordPin>(&r)?;
        self.gate.scan_bounded::<RecordPin>(&r, limit)?;
        // SEAM-03 INV-MD-43: read at the latest for_update_ts, at or above the caller's entry lock, so a pin that
        // committed before that lock was granted is seen (a read at the start timestamp would miss it while the
        // entry lock was being retaken); no TSO of its own
        let x = fence_ts(
            self.txn.start_timestamp().version(),
            self.txn.for_update_timestamp().map(|t| t.version()),
        );
        let (_, mut snap) = self.owner.snapshot_at(Some(x)).await?;
        let pairs = PolicySnapshot::scan(&mut snap, r.start, r.end, limit).await?;
        scan_rows::<RecordPin>(&self.scope, pairs)
    }

    async fn reset_target_credentials_locked(
        &mut self,
        limit: u32,
    ) -> Result<ScanRows<nv_stx_metadata::records::local_account::LocalCredentialBody>, MdError>
    {
        use nv_stx_metadata::records::local_account::LocalCredentialBody;
        check_scan_limit(limit)?;
        // SEAM-03 INV-MD-07: (S4.10 P2 (a)) the reset target's own 0x25 prefix only, built by the codec from the scope
        let r =
            ScopedRange::<LocalCredentialBody>::reset_target_credentials().bounds(&self.scope)?;
        self.gate.scan_range::<LocalCredentialBody>(&r)?;
        self.gate.scan_bounded::<LocalCredentialBody>(&r, limit)?;
        // SEAM-03 INV-MD-16: (S4.10 P2 (a) review HIGH) read at the latest for_update_ts, at or above the caller's lock
        // of the target's 0x04 row, so a credential a concurrent redeem committed before that lock was granted is seen
        // (a read at the start timestamp would miss it); no TSO of its own
        let x = fence_ts(
            self.txn.start_timestamp().version(),
            self.txn.for_update_timestamp().map(|t| t.version()),
        );
        let (_, mut snap) = self.owner.snapshot_at(Some(x)).await?;
        let pairs = PolicySnapshot::scan(&mut snap, r.start, r.end, limit).await?;
        scan_rows::<LocalCredentialBody>(&self.scope, pairs)
    }

    async fn issue_tenant_resets_locked(
        &mut self,
        after: Option<nv_stx_metadata::authority::CredentialResetKey>,
        limit: u32,
    ) -> Result<ScanRows<nv_stx_metadata::records::credential_reset::CredentialReset>, MdError>
    {
        use nv_stx_metadata::records::credential_reset::CredentialReset;
        check_scan_limit(limit)?;
        // SEAM-03 INV-MD-07: (S4.10 P2 (b)) the issue scope's own tenant's 0x27 prefix only, built by the codec from the
        // scope (a resume point inside it), through the gate's exact-range pin
        let range = match after {
            None => ScopedRange::<CredentialReset>::issue_tenant_resets(),
            Some(k) => ScopedRange::<CredentialReset>::issue_tenant_resets().after(k),
        };
        let r = range.bounds(&self.scope)?;
        self.gate.scan_range::<CredentialReset>(&r)?;
        self.gate.scan_bounded::<CredentialReset>(&r, limit)?;
        // SEAM-03 INV-MD-16: (S4.10 P2 (c), nv-stx7's M1 of #4117) read at the latest for_update_ts, at or above the
        // issue's lock of the target's 0x04 row, so a reset a concurrent issue of the same target committed before that
        // lock was granted is seen and superseded (a read at the start timestamp would miss it); no TSO of its own
        let x = fence_ts(
            self.txn.start_timestamp().version(),
            self.txn.for_update_timestamp().map(|t| t.version()),
        );
        let (_, mut snap) = self.owner.snapshot_at(Some(x)).await?;
        let pairs = PolicySnapshot::scan(&mut snap, r.start, r.end, limit).await?;
        scan_rows::<CredentialReset>(&self.scope, pairs)
    }

    async fn outbox_after(
        &mut self,
        partition: u16,
        after: u64,
        limit: u32,
    ) -> Result<Vec<(OutboxEventKey, OutboxEvent)>, MdError> {
        if limit == 0 || limit > MAX_OUTBOX_READ {
            return Err(MdCodecError::KeyMalformed("outbox read limit outside 1..=256").into());
        }
        // SEAM-03 INV-MD-07: one partition of this transaction's own 0x70 range, built by the codec under its scope,
        // bounded by `limit` (INV-MD-08); read at the start timestamp, so it sees a gap-free prefix (INV-MD-31)
        // S6.25 (F) D3: a range read of OutboxEvent 0x70 through the purpose's family gate
        self.gate
            .scan(nv_stx_metadata::authority::FAMILY_OUTBOX_EVENT)?;
        let r = outbox_after_range(&self.scope, partition, after)?;
        // SEAM-03 INV-MD-07: (B5-18 M1) and the range itself, before the store: under the namespace audit sealer's scope
        // both bounds lie inside one partition under its own header (nv-stx5's condition); every other purpose as before
        self.gate.scan_range::<OutboxEvent>(&r)?;
        let run = self.outbox_scan(r.start.clone(), r.end, limit).await?;
        // SEAM-03 INV-MD-31: outbox retention (§3.12): a run past `after + 1` with nothing retained at or below `after` is a trimmed
        // prefix (MD_FEED_GAP); with an older event still retained it is a hole, and `check_outbox_run` refuses it
        if outbox_leading_gap(after, &run) {
            let front = outbox_after_range(&self.scope, partition, 0)?;
            if after == 0 || self.outbox_scan(front.start, r.start, 1).await?.is_empty() {
                return Err(feed_gap());
            }
        }
        check_outbox_run(partition, after, limit, &run)?;
        Ok(run)
    }

    async fn outbox_from(
        &mut self,
        partition: u16,
        from: u64,
        limit: u32,
    ) -> Result<Vec<(OutboxEventKey, OutboxEvent)>, MdError> {
        if limit == 0 || limit > MAX_OUTBOX_READ {
            return Err(MdCodecError::KeyMalformed("outbox read limit outside 1..=256").into());
        }
        let Some(after) = from.checked_sub(1) else {
            return Err(MdCodecError::KeyMalformed("outbox read from order 0").into());
        };
        // SEAM-03 INV-MD-07: the same partition range as `outbox_after`; the run is checked from its own first event
        let r = outbox_after_range(&self.scope, partition, after)?;
        let run = self.outbox_scan(r.start, r.end, limit).await?;
        if let Some((k, _)) = run.first() {
            check_outbox_run(partition, k.commit_order.saturating_sub(1), limit, &run)?;
        }
        Ok(run)
    }

    async fn heads_after(
        &mut self,
        bucket: BucketId,
        after: Option<Vec<u8>>,
        limit: u32,
    ) -> Result<Vec<(ObjectHeadKey, ObjectHead)>, MdError> {
        if limit == 0 || limit > MAX_OUTBOX_READ {
            return Err(MdCodecError::KeyMalformed("head read limit outside 1..=256").into());
        }
        // SEAM-03 INV-MD-07: one bucket of this transaction's own 0x10 range, built by the codec under its scope,
        // bounded by `limit` (INV-MD-08), read at the start timestamp
        // S6.25 (F) D3: a range read of ObjectHead 0x10 through the purpose's family gate
        self.gate.scan(FAMILY_OBJECT_HEAD)?;
        let r = heads_after_range(&self.scope, &bucket, after.as_deref())?;
        let pairs = self
            .txn
            .scan(r.start..r.end, limit)
            .await
            .map_err(|e| map_client_error(&e, None))?;
        let mut out = Vec::new();
        for p in pairs {
            let (k, v): (tikv_client::Key, tikv_client::Value) = p.into();
            let k = Vec::<u8>::from(k);
            // SEAM-03 INV-MD-05: every row passes the §3.5 owner check before it is released
            let head = decode::<ObjectHead>(&self.scope, &k, &v)?.record;
            out.push((ObjectHeadKey::decode_under(&self.scope, &k)?, head));
        }
        Ok(out)
    }

    async fn index_definitions_after(
        &mut self,
        after: Option<IndexDefinitionKey>,
        limit: u32,
    ) -> Result<Vec<(IndexDefinitionKey, IndexDefinition)>, MdError> {
        if limit == 0 || limit > MAX_OUTBOX_READ {
            return Err(
                MdCodecError::KeyMalformed("index definition read limit outside 1..=256").into(),
            );
        }
        // SEAM-03 INV-MD-07: this transaction's own 0x51 range, built by the codec under its scope, bounded by
        // `limit` (INV-MD-08), read at the start timestamp
        // S6.25 (F) D3: a range read of IndexDefinition 0x51 through the purpose's family gate
        self.gate
            .scan(nv_stx_metadata::authority::FAMILY_INDEX_DEFINITION)?;
        let r = index_definitions_after_range(&self.scope, after.as_ref())?;
        let pairs = self
            .txn
            .scan(r.start..r.end, limit)
            .await
            .map_err(|e| map_client_error(&e, None))?;
        let mut out = Vec::new();
        for p in pairs {
            let (k, v): (tikv_client::Key, tikv_client::Value) = p.into();
            let k = Vec::<u8>::from(k);
            // SEAM-03 INV-MD-05: every row passes the §3.5 owner check before it is released
            let def = decode::<IndexDefinition>(&self.scope, &k, &v)?.record;
            out.push((IndexDefinitionKey::decode_under(&self.scope, &k)?, def));
        }
        Ok(out)
    }

    async fn job_queue_after(
        &mut self,
        state: u8,
        after: Option<nv_stx_metadata::authority::JobQueueIndexKey>,
        limit: u32,
    ) -> Result<
        Vec<(
            nv_stx_metadata::authority::JobQueueIndexKey,
            nv_stx_metadata::records::job::JobQueueEntry,
        )>,
        MdError,
    > {
        use nv_stx_metadata::authority::{JobQueueIndexKey, MAX_JOB_QUEUE_READ, job_queue_range};
        if limit == 0 || limit > MAX_JOB_QUEUE_READ {
            return Err(MdCodecError::KeyMalformed("job queue read limit outside 1..=256").into());
        }
        // SEAM-03 INV-MD-07: one state of this transaction's own 0x83 range, built by the codec under its scope and
        // bounded by `limit` (INV-MD-08); read, not locked, at the start timestamp
        // S6.25 (F) D3: a range read of JobQueueIndex 0x83 through the purpose's family gate
        self.gate
            .scan(nv_stx_metadata::authority::FAMILY_JOB_QUEUE_INDEX)?;
        let r = job_queue_range(&self.scope, state, after.as_ref())?;
        let pairs = self
            .txn
            .scan(r.start..r.end, limit)
            .await
            .map_err(|e| map_client_error(&e, None))?;
        let mut out = Vec::new();
        for p in pairs {
            let (k, v): (tikv_client::Key, tikv_client::Value) = p.into();
            let k = Vec::<u8>::from(k);
            // SEAM-03 INV-MD-05: every row passes the §3.5 owner check before it is released
            let entry =
                decode::<nv_stx_metadata::records::job::JobQueueEntry>(&self.scope, &k, &v)?.record;
            out.push((JobQueueIndexKey::decode_under(&self.scope, &k)?, entry));
        }
        Ok(out)
    }

    async fn last_audit_batch(
        &mut self,
        stream_kind: u8,
        partition: u16,
    ) -> Result<Option<(AuditBatchKey, AuditBatchBody)>, MdError> {
        // SEAM-03 INV-MD-07: one (stream_kind, partition) of this transaction's own 0x90 range, newest first, one row
        // S6.25 (F) D3: a range read of AuditBatch 0x90 through the purpose's family gate
        self.gate
            .scan(nv_stx_metadata::authority::FAMILY_AUDIT_BATCH)?;
        let r = audit_batch_range(&self.scope, stream_kind, partition)?;
        // SEAM-03 INV-MD-07: (B5-18 M1) under the namespace audit sealer's scope, one (T1, partition) of its own 0x90 rows
        self.gate.scan_range::<AuditBatchBody>(&r)?;
        let mut pairs = self
            .txn
            .scan_reverse(r.start..r.end, 1)
            .await
            .map_err(|e| map_client_error(&e, None))?;
        let Some(p) = pairs.next() else {
            return Ok(None);
        };
        let (k, v): (tikv_client::Key, tikv_client::Value) = p.into();
        let k = Vec::<u8>::from(k);
        let body = decode::<AuditBatchBody>(&self.scope, &k, &v)?.record;
        let key = AuditBatchKey::decode_under(&self.scope, &k)?;
        if key.stream_kind != stream_kind || key.partition != partition {
            return Err(MdCodecError::ValueMalformed("audit batch row outside its range").into());
        }
        Ok(Some((key, body)))
    }

    async fn last_admin_audit_batch(
        &mut self,
        partition: u16,
    ) -> Result<Option<(AdminAuditBatchKey, AdminAuditBatch)>, MdError> {
        // SEAM-03 INV-MD-07: one partition of this transaction's own Administrative 0x22 range, newest first, one row,
        // read at the start timestamp (never locked: a stale read over-reports the T2 lag, so the bound fails closed).
        // (S5.8 slice 2) Under the joined audit scope when there is one
        let scope = self.scope_of::<AdminAuditBatch>().clone();
        let r = admin_audit_batch_range(&scope, partition)?;
        // SEAM-03 INV-MD-02: (S1.18 (C)) the purpose's family gate and its partition-prefix bound, before the store
        self.gate_of::<AdminAuditBatch>()
            .scan_range::<AdminAuditBatch>(&r)?;
        let mut pairs = self
            .txn
            .scan_reverse(r.start..r.end, 1)
            .await
            .map_err(|e| map_client_error(&e, None))?;
        let Some(p) = pairs.next() else {
            return Ok(None);
        };
        let (k, v): (tikv_client::Key, tikv_client::Value) = p.into();
        let k = Vec::<u8>::from(k);
        // SEAM-03 INV-MD-02: the key's header is proven to be the scope's before its tuple is parsed
        let key = AdminAuditBatchKey::decode_under(&scope, &k)?;
        // SEAM-03 INV-MD-05: the §3.5 owner check before the body is released
        let body = decode::<AdminAuditBatch>(&scope, &k, &v)?.record;
        if key.partition != partition {
            return Err(
                MdCodecError::ValueMalformed("admin audit batch row outside its range").into(),
            );
        }
        Ok(Some((key, body)))
    }

    async fn last_infra_audit_batch(
        &mut self,
        partition: u16,
    ) -> Result<nv_stx_metadata::authority::InfraBatchRaw, MdError> {
        // SEAM-03 INV-MD-02: (OD-TEL-24 follow-up, nv-stx5's condition 3) built under a BudgetGrantAdmin scope and
        // pinned by its gate to partition 0's 0x14 range, before the store is asked
        let r = infra_seal::gated_batch_range(&self.scope, &self.gate, partition)?;
        // SEAM-03 INV-MD-07: one partition, newest first, one row, read at the start timestamp (condition 4: never
        // locked; a stale read over-reports the lag, so the bound fails closed). Answered raw: the caller parses it with
        // `infra_seal::sealed_through` (condition 1: the one parser), which holds the row to the partition
        let mut pairs = self
            .txn
            .scan_reverse(r.start..r.end, 1)
            .await
            .map_err(|e| map_client_error(&e, None))?;
        Ok(pairs.next().map(|p| {
            let (k, v): (tikv_client::Key, tikv_client::Value) = p.into();
            (Vec::<u8>::from(k), v)
        }))
    }

    async fn admin_audit_events_after(
        &mut self,
        partition: u16,
        after: u64,
        limit: u32,
    ) -> Result<Vec<(AdminAuditEventKey, AdminAuditEvent)>, MdError> {
        if limit == 0 || limit > MAX_OUTBOX_READ {
            return Err(
                MdCodecError::KeyMalformed("admin audit read limit outside 1..=256").into(),
            );
        }
        let r = admin_audit_event_range(&self.scope, partition, after)?;
        // SEAM-03 INV-MD-02: (S1.18 (C)) the sealer's family gate and its partition-prefix bound, before the store
        self.gate.scan_range::<AdminAuditEvent>(&r)?;
        let pairs = self
            .txn
            .scan(r.start..r.end, limit)
            .await
            .map_err(|e| map_client_error(&e, None))?;
        let mut out = Vec::new();
        for p in pairs {
            let (k, v): (tikv_client::Key, tikv_client::Value) = p.into();
            let k = Vec::<u8>::from(k);
            let key = AdminAuditEventKey::decode_under(&self.scope, &k)?;
            // SEAM-03 INV-MD-05: every row passes the §3.5 owner check before it is released
            let event = decode::<AdminAuditEvent>(&self.scope, &k, &v)?.record;
            out.push((key, event));
        }
        Ok(out)
    }

    async fn commit(self, marker: Option<MarkerPut>) -> Result<CommitOutcome, MdError> {
        self.commit_many(marker.into_iter().collect()).await
    }

    // S6.28 L1: every commit, with no marker, one (a publication) or several (a group of publications under this one
    // scope, INV-MD-04)
    async fn commit_many(mut self, markers: Vec<MarkerPut>) -> Result<CommitOutcome, MdError> {
        // S6.25 (F) D3: each marker (0x16) through the purpose's gate: an OutboxScan transaction writes nothing
        for m in &markers {
            if let Err(e) = self.gate.marker(m) {
                return Err(self.abort(e).await);
            }
        }
        // SEAM-03 INV-MD-02: (S4.32 S6r PR C, nv-stx-6e's L1) the purpose's commit-time check, marker or not: a
        // self-marked commit never reaches `marker` above
        if let Err(e) = self.gate.at_commit() {
            return Err(self.abort(e).await);
        }
        // (P9 9b-1) a self-marked scope (the ClusterBootstrap latch) is its own reconcile identity: the row it writes
        // records this CommitId, so an undetermined commit is ambiguous under it and settled by reading that row. A
        // group's undetermined commit is reported under its first member's CommitId; every member is settled by its own
        let commit_id = markers
            .first()
            .map(|m| m.key().commit())
            .or_else(|| self.scope.self_marked_commit().copied());
        if markers.is_empty() && self.scope.self_marked_commit().is_none() && !self.buf.is_empty() {
            // SEAM-20 INV-ERR-13: a write commit needs a reconcile identity; in §3.7a only the publication marker
            // gives one (INV-MD-60). Non-publication write commits wait for SEAM-03 to define theirs
            let e = unsupported();
            return Err(self.abort(e).await);
        }
        for m in &markers {
            // SEAM-03 INV-MD-60: each marker is written in its publication's own transaction, expected absent, at the
            // caller's placement (D37 K1: an object publication's marker is in its object's group)
            if let Err(e) = self.queue(m.key(), Some(m.body()), Expect::Absent) {
                return Err(self.abort(e).await);
            }
        }
        // S6.28 L1: a group's members never share a key. A locking read sees TiKV, not this buffer (`apply`), so a key
        // two members queued would be checked against the stored value twice and the later write would win unseen:
        // refused before anything is applied, and the caller publishes each member on its own
        if markers.len() > 1 {
            let mut seen = std::collections::HashSet::with_capacity(self.buf.muts.len());
            let shared = !self.buf.muts.iter().all(|m| seen.insert(m.key.as_slice()));
            drop(seen);
            if shared {
                tracing::warn!(
                    members = markers.len(),
                    "cp-019: a group publication's members share a key; refused, each publishes alone"
                );
                let e = unsupported();
                return Err(self.abort(e).await);
            }
        }
        // SEAM-03 INV-MD-38: §3.6.1's coupling is checked over the whole write set before anything is applied
        // (S4.18 T4-3a) a staged 0x31 write is never a live record: no 0x30 rule reads it
        if let Err(e) = check_bucket_context_coupling(self.buf.muts.iter().filter_map(|m| {
            Some(CoupledWrite {
                key: m.key.as_slice(),
                put: m.op.live()?.map(|(h, body)| (h.schema_version, body)),
            })
        })) {
            return Err(self.abort(e).await);
        }
        // SEAM-03 INV-MD-38: R22/R23, the PluginBinding rows and their bucket's head row, over the whole write set
        if let Err(e) = check_plugin_binding_coupling(self.buf.muts.iter().filter_map(|m| {
            Some(BindingWrite {
                key: m.key.as_slice(),
                put: m
                    .op
                    .live()?
                    .map(|(h, body)| (h.schema_id, h.schema_version, body)),
            })
        })) {
            return Err(self.abort(e).await);
        }
        // SEAM-24 INV-BAK-28: (XO ruling (ii)) BackupCoverage stays monotonic, coupled to every 0x0B put and written
        // with a namespace's creation; its stored rows are read in this transaction (one read per touched key)
        if let Err(e) = self.check_backup_coverage().await {
            return Err(self.abort(e).await);
        }
        // S6 B1 (q40 B): every writer revokes the read leases of the leased keys it writes, inside this commit
        match self.buf.lease_rows() {
            Ok(rows) => self.lease_rows = rows,
            Err(e) => return Err(self.abort(e).await),
        }
        let muts = self.buf.muts.len();
        // S6.23 M6b-2 (review HIGH-1): decided from the buffered writes before `apply` takes them; M9-1: only under an
        // installed membership fence (an unfenced commit decodes nothing of its write set)
        let withdraw_only = fence_write_set(self.owner.member_fence.get().is_some(), || {
            self.withdraw_only_set()
        });
        // S6.23 MAJOR-B (nv-stx5's yes of 18 November 2026, item 2): a HeldKeyMarker scope commits only markers naming
        // this process's node and instance, fenced or not; that set alone passes the fence (below)
        let held_markers =
            if self.scope.purpose() == nv_stx_metadata::authority::ScopePurpose::HeldKeyMarker {
                match self.held_marker_set() {
                    Ok(n) => Some(n),
                    Err(why) => {
                        tracing::warn!(
                            why,
                            "S6.23 MAJOR-B: a HeldKeyMarker write set is refused; nothing written"
                        );
                        let e = NvStxError::builder(md::MD_SCOPE_VIOLATION).build();
                        return Err(self.abort(e).await);
                    }
                }
            } else {
                None
            };
        let t = Instant::now();
        if let Err(e) = self.apply().await {
            return Err(self.abort(e).await);
        }
        self.phases.apply_us = us_since(t);
        // S6.23 M6a (review HIGH-2): a released process commits no write; checked with every lock held, before prewrite,
        // at the transaction's own latest for_update_ts (vendored patch 0010; no TSO of its own)
        if muts > 0
            && let Err(e) = self
                .owner
                .check_member_fence(
                    self.txn.start_timestamp().version(),
                    self.txn.for_update_timestamp().map(|t| t.version()),
                    self.txn.x_age(),
                )
                .await
            && !Self::fenced_withdrawal(&e, withdraw_only)
            && !Self::fenced_markers(&e, held_markers)
        {
            return Err(self.abort(e).await);
        }
        // XO condition 3 (D36 pg): from here the commit may land whatever this future sees, so the attempted keys are
        // marked even if it is dropped before `settle` (`PendingRevoke`'s drop)
        let owner = self.owner;
        let mut pending = crate::read_lease::PendingRevoke::new(
            owner.read_leases().map(std::sync::Arc::as_ref),
            self.revoke.take(),
        );
        let t = Instant::now();
        let r = self.txn.commit().await;
        self.phases.log(muts, us_since(t), r.is_ok());
        if matches!(r, Err(tikv_client::Error::OnePcFailure)) {
            // TiKV answered the one-request prewrite but did not commit it (one_pc_commit_ts 0): a definite non-commit
            // that leaves prewrite locks. They are rolled back here, and the caller retries the whole transaction as
            // a conflict (SEAM-05 INV-IO-52 re-evaluates every guard), never as an ambiguous commit. The gate turns
            // 1PC off for ONE_PC_HOLD_MS first, so the retry commits in two phases and a decline cannot repeat
            self.one_pc.declined();
            tracing::warn!(
                "cp-019: TiKV declined the one-phase commit; rolled back, retried as a conflict in two phases"
            );
            let _ = self.txn.rollback().await;
            // S6 B1: a definite non-commit still settles (every outcome, XO ruling (1)); the retry revokes again
            if let Some(r) = pending.take() {
                crate::read_lease::settle(r, Some(self.owner), self.owner.lease_wait).await;
            }
            return Err(conflict());
        }
        let out = match &r {
            Ok(ts) => Ok(CommitOutcome::Committed {
                commit_ts: ts.as_ref().map_or(0, |t| t.version()),
            }),
            Err(e) => {
                let mapped = map_client_error(e, commit_id.as_ref());
                if let (tikv_client::Error::UndeterminedError(_), Some(a)) = (e, &self._active) {
                    // SEAM-05 OD-IO-05: an undetermined commit (two-phase, async or 1PC) may still commit later, under
                    // what it read; a policy writer's drain (G2) waits for it until its reconcile settles it. S6.28 L1:
                    // so does every other member of a group, each until its own reconcile
                    for c in drain_held(&markers, self.scope.self_marked_commit()) {
                        a.undetermined(c);
                    }
                }
                if !matches!(e, tikv_client::Error::UndeterminedError(_)) {
                    // a definite non-commit (since D37 cut 3 also an unlocked insert refused by TiKV's constraint check
                    // at prewrite) leaves this transaction's pessimistic and prewrite locks: roll them back, so the
                    // next writer of these keys (the kernel's retry first) does not wait out their TTL. Never after
                    // an undetermined commit, which may have committed (SEAM-03 INV-MD-60)
                    let _ = self.txn.rollback().await;
                }
                Err(mapped)
            }
        };
        // S6 B1 (q40 B; XO ruling (1)): after the commit returned and its locks are gone (never inside the open
        // transaction, nv-stx5), on every outcome (an ambiguous commit may have committed, and its reconcile may then
        // acknowledge it): this process's entries go, and another process's lease is waited out on the monotonic clock.
        // MED-1 of #1716: an undetermined commit may still land, so its keys take the sticky mark; its transaction is
        // dropped first (status Dropped), so no heartbeat extends its locks past the hold while the settle waits
        if crate::read_lease::outcome_unknown(&r) {
            drop(self.txn);
        }
        pending
            .settle_after(&r, Some(owner), owner.lease_wait)
            .await;
        out
    }

    async fn rollback(mut self) -> Result<(), MdError> {
        self.txn
            .rollback()
            .await
            .map_err(|e| map_client_error(&e, None))
    }
}

impl crate::bucket_admin::BucketAdminTxn for TikvTxn<'_> {
    async fn content_page(
        &mut self,
        bucket: &BucketId,
        which: crate::bucket_admin::ContentRange,
        after: Option<&[u8]>,
        limit: u32,
    ) -> Result<crate::lb_adapter::ScanPairs, MdError> {
        // SEAM-03 INV-MD-07: both bounds come from the codec under this transaction's own scope, one bucket's 0x10 or
        // 0x30 range, never open-ended; the page is bounded by `limit` (INV-MD-08). A tikv-client transactional scan
        // reads at the transaction's start timestamp (bucket_admin's module docs state the residual this leaves)
        // S6.25 (F) D3: the bucket-admin scan is outside every grant scope's set
        self.gate.unchecked()?;
        let r = crate::bucket_admin::content_bounds(&self.scope, bucket, which, after)?;
        let pairs = self
            .txn
            .scan(r.start..r.end, limit)
            .await
            .map_err(|e| map_client_error(&e, None))?;
        Ok(pairs
            .map(|p| {
                let (k, v): (tikv_client::Key, tikv_client::Value) = p.into();
                (Vec::<u8>::from(k), v)
            })
            .collect())
    }

    async fn current_namespace_profile(
        &mut self,
    ) -> Result<
        Option<nv_stx_metadata::records::namespace_security_profile::NamespaceSecurityProfile>,
        MdError,
    > {
        use nv_stx_metadata::authority::{NamespaceSecurityProfileKey, ScanKey as _};
        use nv_stx_metadata::records::namespace_security_profile::NamespaceSecurityProfile;
        // KMS slice 2e (nv-stx5 condition 4): one reverse scan of limit 1 over this transaction's own 0xC0 range, at the
        // transaction's start timestamp, the same snapshot as the create's other reads. A snapshot read is enough: a
        // later profile append never changes a bucket already created (SEAM-02 §3.9, never retroactive)
        // S6.25 (F) D3: a range read of 0xC0, which the gate admits only to unrestricted scopes and (KMS 2e (ii-a1)) the
        // NamespaceProfileAdmin grant scope; every other grant scope is refused, as before
        self.gate
            .scan(nv_stx_metadata::authority::FAMILY_NAMESPACE_SECURITY_PROFILE)?;
        let r = nv_stx_metadata::authority::namespace_security_profile_range(&self.scope)?;
        let mut pairs = self
            .txn
            .scan_reverse(r.start..r.end, 1)
            .await
            .map_err(|e| map_client_error(&e, None))?;
        let Some(p) = pairs.next() else {
            return Ok(None);
        };
        let (k, v): (tikv_client::Key, tikv_client::Value) = p.into();
        let k = Vec::<u8>::from(k);
        // SEAM-03 INV-MD-05: the §3.5 owner check, and R9 (the body's version equal to its key's), fail closed
        let body = decode::<NamespaceSecurityProfile>(&self.scope, &k, &v)?.record;
        NamespaceSecurityProfileKey::decode_under(&self.scope, &k)?;
        Ok(Some(body))
    }

    async fn node_windows_fresh(&mut self) -> Result<crate::lb_adapter::ScanPairs, MdError> {
        // S6.25 (F) D3: the bucket-admin window scan is outside every grant scope's set
        self.gate.unchecked()?;
        // S6.23 J1b: one fresh snapshot, taken after the caller's lock on the bucket record (bucket_admin::scan_windows),
        // never this transaction's start timestamp; both bounds from the codec under this transaction's own scope, one
        // namespace's 0x1B range (SEAM-03 INV-MD-07), paged and bounded (INV-MD-08)
        let (_, mut snap) = self.owner.snapshot_at(None).await?;
        let mut out = Vec::new();
        let mut after: Option<Vec<u8>> = None;
        loop {
            let r = crate::bucket_admin::node_window_bounds(&self.scope, after.as_deref())?;
            let page = PolicySnapshot::scan(&mut snap, r.start, r.end, NODE_WINDOW_PAGE).await?;
            match crate::bucket_admin::window_page_into(page, &mut out)? {
                Some(next) => after = Some(next),
                None => return Ok(out),
            }
        }
    }
}

impl crate::restore_stage::sealed::Sealed for TikvTxn<'_> {}

impl crate::restore_stage::StagingTxn for TikvTxn<'_> {
    async fn stage_insert(&mut self, rows: Vec<(Vec<u8>, Vec<u8>)>) -> Result<(), MdError> {
        // SEAM-03 INV-MD-02: (S4.18 T4-3a) every key under the RestoreStage scope's own restore header, and each value
        // decoded under its 0x31 key (nv-stx2's conditions (1), (2)), before anything is locked or buffered
        for (key, value) in &rows {
            self.gate.staged_write(key, true)?;
            crate::restore_stage::check_staged_value(key, value)?;
        }
        let fresh: Vec<Vec<u8>> = rows
            .iter()
            .map(|(k, _)| k.clone())
            .filter(|k| !self.locked.contains_key(k))
            .collect();
        self.lock_batch(fresh).await?;
        for (key, value) in rows {
            // SEAM-24 INV-BAK-12: a row already staged is a second copy of the batch, never overwritten
            if self.locked.get(&key).is_some_and(Option::is_some)
                || self.buf.muts.iter().any(|m| m.key == key)
            {
                tracing::warn!("cp-019: a staged row is already present; the batch is refused");
                return Err(
                    NvStxError::builder(nv_stx_errors::bak::BAK_REPOSITORY_INTEGRITY).build(),
                );
            }
            let size = key.len().saturating_add(value.len());
            self.buf.push(
                Mutation {
                    key,
                    op: Op::Staged(Some(value)),
                    expect: Expect::Absent,
                },
                size,
            )?;
        }
        Ok(())
    }

    async fn staged_keys(&mut self, limit: u32) -> Result<Vec<Vec<u8>>, MdError> {
        check_scan_limit(limit)?;
        // SEAM-03 INV-MD-07: the one range of the scope's own restore header, built by the gate from the verified
        // scope; bounded by `limit` (INV-MD-08); read at the start timestamp, never locked
        let r = self.gate.staged_range()?;
        let pairs = self
            .txn
            .scan(r.start..r.end, limit)
            .await
            .map_err(|e| map_client_error(&e, None))?;
        Ok(pairs
            .map(|p| {
                let (k, _): (tikv_client::Key, tikv_client::Value) = p.into();
                Vec::<u8>::from(k)
            })
            .collect())
    }

    async fn staged_scan(
        &mut self,
        after: Option<Vec<u8>>,
        limit: u32,
    ) -> Result<crate::restore_stage::StagedRows, MdError> {
        check_scan_limit(limit)?;
        // SEAM-03 INV-MD-07: (S4.18 T4-3b) the scope's own restore header, resumed only from a key inside it; bounded
        // by `limit` (INV-MD-08); read at the start timestamp, never locked, never served as a live object
        let r = match after {
            Some(a) => self.gate.staged_range_from(&a)?,
            None => self.gate.staged_range()?,
        };
        let pairs = self
            .txn
            .scan(r.start..r.end, limit)
            .await
            .map_err(|e| map_client_error(&e, None))?;
        Ok(pairs
            .map(|p| {
                let (k, v): (tikv_client::Key, tikv_client::Value) = p.into();
                (Vec::<u8>::from(k), v)
            })
            .collect())
    }

    async fn stage_delete(&mut self, keys: Vec<Vec<u8>>) -> Result<(), MdError> {
        for key in keys {
            // SEAM-03 INV-MD-02: only under the scope's own restore header
            self.gate.staged_write(&key, false)?;
            let size = key.len();
            self.buf.push(
                Mutation {
                    key,
                    op: Op::Staged(None),
                    expect: Expect::Any,
                },
                size,
            )?;
        }
        Ok(())
    }
}

/// S6.23 M9-2: the cluster-membership management route's CP-019 half (`S/membership` GET and declare), a child module
/// so its pessimistic transaction runs on this authority's own client.
#[path = "membership_declare.rs"]
pub mod membership_declare;
// S6.23 (b2): the join declaration (advertise), the S6.23 floor, the add's floor rule and the absent-head bound
#[path = "delete_mark_floor.rs"]
pub mod delete_mark_floor;
/// OD-TEL-24 (borrowed): the infrastructure T2 audit sealer's CP-019 half (AuditBatch `0x14`) and the appenders'
/// `sealed_through`, a child module so its pessimistic transaction runs on this authority's own client.
#[path = "infra_seal.rs"]
pub mod infra_seal;
/// q163 = B: the automatic, audited expiry of a Fenced member's pending bucket list, a child module so its pessimistic
/// transaction runs on this authority's own client.
#[path = "membership_unblock.rs"]
pub mod membership_unblock;

#[cfg(test)]
#[path = "authority_tests.rs"]
mod tests;
