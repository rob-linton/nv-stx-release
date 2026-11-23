//! S4.18 T4-3b: a restore's `Staged → Verified` transition (SEAM-24 §3.14.2-§3.14.3; SEAM-03 §3.4.1), under the same
//! self-marked [`ScopePurpose::RestoreStage`] scope of ONE restore as its staging (purpose 60), in ONE pessimistic
//! transaction ([`verify_stage`]). The kernel runs it right after [`crate::restore_stage::complete_stage`] commits, in the
//! same CompleteStage host call (T4-3d wires that call); a replayed CompleteStage on a `Staged` restore runs it again.
//!
//! 1. **Replay.** A record already `Verified` at the fence is answered as stored; nothing is written.
//! 2. **Lock.** The record is read for update: `Staged` at the fence's generation and plan digest, else
//!    `BAK_RESTORE_STATE_CONFLICT`, nothing written.
//! 3. **Scan.** A bounded snapshot scan of the restore's own `0x31` rows (the gate's one range, pages of 256, read at the
//!    transaction's start timestamp, never locked): each row is decoded under its `0x31` key with SEAM-03's own value
//!    decode (nv-stx2's conditions (1), (2)) and its body with the MD body codecs, and folded by
//!    [`nv_stx_backup::restore_verify::VerifyFold`] (owner fields, §3.7.4 coverage, ruling Q10, key order, the record's
//!    `staged_rows`, the bucket/key/version invariants I1-I4, the per-bucket levels). (S4.18 T4-3f) A row under an
//!    ObjectGroup `0xE7` key, as main writes every version, order, writer-lock and release row, is decoded by the family
//!    it groups. An ACL row passes CP-018's parse again ([`Cp018Acl`]), every folder names a staged descriptor at its
//!    generation and every staged descriptor is named by a folder.
//! 4. **Pass.** The caller's T4-3e hook ([`VerifyTrueUp`]: the V7 [`crate::restore_quota::RestoreTrueUp`], or
//!    [`NoTrueUp`] in tests) runs inside the transaction with the levels; the
//!    record takes `restored_levels` and moves `Staged → Verified` by compare-and-set at the revision read, with the
//!    caller's `bak.restore.verified` T1 row in partition 0.
//! 5. **Refusal.** The record moves `Staged → Failed{code}` by compare-and-set with `discard_pending` (its rows are owed a
//!    discard, ruling Q5; the head stays held), with the caller's failure row (its details are T4-3d's, as
//!    [`crate::restore_stage::fail_staging`]'s).
//!
//! A store, deadline, hook or audit error rolls the transaction back: nothing is written, and the next call retries.
//! (S4.18 T4-3e, V7) The hook is [`crate::restore_quota::RestoreTrueUp`]; a refusal (5) releases the restore's quota
//! reservation in its transaction. A hook that refuses with `ADM_QUOTA_EXCEEDED` (the true-up's increase exceeds the
//! namespace's ceiling) rolls the verification back and then, in ONE fresh transaction fenced on (restore, generation,
//! `Staged`), writes `Failed{ADM_QUOTA_EXCEEDED}` with `discard_pending`, releases the reservation and emits the failure
//! row (the SEAM-21 owner's ruling); `Verified` is never written. Any other hook error leaves the restore `Staged`.
//! Condition (5): verification reads `0x31` only through the gate's own range and answers counts only; no reader serves
//! a staged row as a live object (only T4-4's promotion moves them).

use core::future::Future;
use core::num::NonZeroU64;

use nv_stx_auth::windows::SecurityDescriptor;
use nv_stx_backup::restore::StageFence;
use nv_stx_backup::restore_stage::{AclParse, StageCode};
use nv_stx_backup::restore_verify::{
    EntryKind, Fact, ManifestRoot, RestoredLevel, Verified, VerifyFold,
};
use nv_stx_errors::{Deadline, adm, md};
use nv_stx_format::manifest::{AuthTagPolicy, Entries, decode_manifest_page};
use nv_stx_metadata::authority::{
    GuardedTxn, MAX_SCAN_READ, MdError, MetadataAuthority, MetadataScope, OutboxEventDraft,
    OutboxPosition, RestoreRecordKey, TxnOptions,
};
use nv_stx_metadata::key::{FAMILY_OBJECT_GROUP, KeyBuf, KeyReader, read_header};
use nv_stx_metadata::records::folder_security::{
    FolderSecurity, SecurityDescriptorBody, is_exact_prefix,
};
use nv_stx_metadata::records::policy_state::{BucketNameEntry, BucketRecord};
use nv_stx_metadata::records::publication::{
    self as publication, Body as _, ObjectHead, ObjectVersion, ObjectVersionOrder, decode_body,
    decode_object_head,
};
use nv_stx_metadata::records::record_directory::{MANIFEST_PAGE_SCHEMA_ID, RecordDirectoryEntry};
use nv_stx_metadata::records::restore::{RestoreRecord, RestoreRecordState, RestoredLevelBody};
use nv_stx_metadata::value::FLAG_EXTERNAL_BODY;
use nv_stx_types::id::{BackupPolicyId, NamespaceId, RestoreId, TenantId};

use crate::count_versions::within;
use crate::restore::{
    check_driver, conflict, fenced, free_head, malformed, policy_of, stage_driver,
};
use crate::restore_quota::release;
use crate::restore_stage::{
    StageWritten, StagingFailedAudit, StagingFailedFacts, StagingTxn, check_staged_value,
    emit_with, stage_scope, written,
};

/// What the caller's `bak.restore.verified` row (and the T4-3e true-up) names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedFacts {
    pub restore: RestoreId,
    pub policy: BackupPolicyId,
    pub stage_generation: NonZeroU64,
    pub plan_digest: [u8; 32],
    /// The staged rows verified (the record's `staged_rows`).
    pub rows: u64,
    /// One entry per restored bucket, ascending.
    pub levels: Vec<RestoredLevel>,
}

/// The caller's `bak.restore.verified` row (partition 0).
pub trait VerifiedAudit:
    FnOnce(&VerifiedFacts) -> Result<OutboxEventDraft, MdError> + Send
{
}
impl<F: FnOnce(&VerifiedFacts) -> Result<OutboxEventDraft, MdError> + Send> VerifiedAudit for F {}

/// The work that runs inside the verifying transaction once the fold passed, before `Verified` is written: T4-3e's V7
/// true-up of the staging reservation to the levels ([`crate::restore_quota::RestoreTrueUp`]). An error from it writes
/// nothing.
pub trait VerifyTrueUp: Sync {
    /// Runs inside `txn` with the verified `facts`; `record` (the restore's, as read for update) is written `Verified`
    /// with whatever reservation ID (field 30) the true-up leaves in it.
    ///
    /// # Errors
    /// Its refusal: the verifying transaction rolls back. `ADM_QUOTA_EXCEEDED` (the increase exceeds the ceiling) then
    /// fails the restore in a fresh transaction ([`verify_stage`]); any other error leaves it `Staged`.
    fn true_up<T: GuardedTxn + Send>(
        &self,
        txn: &mut T,
        facts: &VerifiedFacts,
        record: &mut RestoreRecord,
    ) -> impl Future<Output = Result<(), MdError>> + Send;
}

/// No true-up: a test double. The V7 true-up is [`crate::restore_quota::RestoreTrueUp`]; no storage path calls
/// [`verify_stage`] yet (T4-3d wires it, with `RestoreTrueUp`).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoTrueUp;

impl VerifyTrueUp for NoTrueUp {
    async fn true_up<T: GuardedTxn + Send>(
        &self,
        _: &mut T,
        _: &VerifiedFacts,
        _: &mut RestoreRecord,
    ) -> Result<(), MdError> {
        Ok(())
    }
}

/// The code a restore whose true-up exceeds its namespace's ceiling is written `Failed` with (SEAM-21 §6.1 row 1).
pub const CODE_QUOTA_EXCEEDED: &str = "ADM_QUOTA_EXCEEDED";

/// What one verification left.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyWritten {
    /// The record's state (`Verified` or `Failed`) and cursor, the audit row's position.
    pub written: StageWritten,
    /// The refusal the restore failed with, when it did now.
    pub refused: Option<StageCode>,
    /// (S4.18 T4-3e) The restore failed now with [`CODE_QUOTA_EXCEEDED`]: its true-up exceeded the namespace's ceiling.
    pub quota_refused: bool,
    /// The record's `restored_levels` as stored.
    pub levels: Vec<RestoredLevelBody>,
}

fn kind_of(k: i32) -> Result<EntryKind, StageCode> {
    match publication::EntryKind::try_from(k) {
        Ok(publication::EntryKind::Object) => Ok(EntryKind::Object),
        Ok(publication::EntryKind::DeleteMarker) => Ok(EntryKind::DeleteMarker),
        _ => Err(StageCode::Integrity),
    }
}

fn id16(b: &[u8]) -> Result<[u8; 16], StageCode> {
    <[u8; 16]>::try_from(b).map_err(|_| StageCode::Integrity)
}

/// The escaped object key component's bytes as the key holds them (one canonical form per key, so equal keys are
/// equal bytes).
fn esc_span<'a>(r: &mut KeyReader<'a>) -> Result<&'a [u8], StageCode> {
    let before = r.remaining();
    r.esc().map_err(|_| StageCode::Integrity)?;
    let used = before.len() - r.remaining().len();
    before.get(..used).ok_or(StageCode::Integrity)
}

/// The SEAM-03 code of a value decode refusal, as a verdict: another owner is a scope mismatch, an unknown required
/// capability unsupported, anything else a broken snapshot.
fn decode_verdict(e: &MdError) -> StageCode {
    let c = e.code();
    if c == md::MD_OWNERSHIP_MISMATCH {
        StageCode::ScopeMismatch
    } else if c == md::MD_UNKNOWN_REQUIRED_CAPABILITY {
        StageCode::SchemaUnsupported
    } else {
        StageCode::Integrity
    }
}

/// The body of `value` (already decoded under `key`) as a `B` of its registered schema.
fn body<B: nv_stx_metadata::records::publication::Body>(
    v: &nv_stx_metadata::value::Value,
) -> Result<B, StageCode> {
    if v.header.schema_id != B::SCHEMA_ID {
        return Err(StageCode::Integrity);
    }
    decode_body::<B>(&v.body).map_err(|_| StageCode::Integrity)
}

/// The fact of one staged row (module docs step 3): its value decoded under its `0x31` key, then its tuple and body.
fn fact_of<'a>(key: &'a [u8], value: &[u8]) -> Result<Fact<'a>, StageCode> {
    // SEAM-03 INV-MD-05: the value decodes under its 0x31 key, its ownership stamp the key's (nv-stx2 (1), (2))
    let v = check_staged_value(key, value).map_err(|e| decode_verdict(&e))?;
    let (h, mut r) = read_header(key).map_err(|_| StageCode::Integrity)?;
    let id = |r: &mut KeyReader<'a>| r.id().map_err(|_| StageCode::Integrity);
    if h.family == FAMILY_OBJECT_GROUP {
        return grouped_fact(h.record_family, &v, &h, r);
    }
    let fact = match h.family {
        0x02 => {
            let b: BucketNameEntry = body(&v)?;
            Fact::BucketName {
                bucket: id16(&b.bucket_id)?,
            }
        }
        0x03 => {
            let bucket = id(&mut r)?;
            let b: BucketRecord = body(&v)?;
            // the bucket a BucketRecord key names is its body's own
            if b.bucket_id.as_slice() != bucket.as_slice() {
                return Err(StageCode::Integrity);
            }
            Fact::Bucket { bucket }
        }
        0x10 => {
            let bucket = id(&mut r)?;
            let key = esc_span(&mut r)?;
            if v.header.schema_id != ObjectHead::SCHEMA_ID {
                return Err(StageCode::Integrity);
            }
            let head = decode_object_head(&v.body, v.header.record_revision)
                .map_err(|_| StageCode::Integrity)?;
            let current = if head.current.is_empty() {
                None
            } else {
                Some((id16(&head.current)?, kind_of(head.current_kind)?))
            };
            Fact::Head {
                bucket,
                key,
                current,
                last_version_seq: head.last_version_seq,
            }
        }
        0x11 => {
            let bucket = id(&mut r)?;
            let key = esc_span(&mut r)?;
            let generation = id(&mut r)?;
            let ver: ObjectVersion = body(&v)?;
            version_fact(bucket, key, generation, &ver)?
        }
        // (S4.18 T4-3f-2a) a staged data record's filled row and a manifest page, top level
        0x20 => page_fact(None, &mut r, &v, &h)?,
        0x22 => record_fact(None, &mut r, &v)?,
        0x19 => {
            let bucket = id(&mut r)?;
            let key = esc_span(&mut r)?;
            let o: ObjectVersionOrder = body(&v)?;
            Fact::Order {
                bucket,
                key,
                generation: id16(&o.generation)?,
                kind: kind_of(o.kind)?,
            }
        }
        0x14 | 0x15 | 0x17 => {
            let bucket = id(&mut r)?;
            let key = esc_span(&mut r)?;
            let generation = id(&mut r)?;
            Fact::Child {
                bucket,
                key,
                generation,
            }
        }
        // (S4.18 T4-3f) ACL rows reach here only after Cp018Acl passed them (the descriptor parses, key = body id)
        0x40 => {
            let bucket = id(&mut r)?;
            let f: FolderSecurity = body(&v)?;
            Fact::Folder {
                bucket,
                descriptor_id: id16(&f.descriptor_id)?,
                descriptor_generation: f.descriptor_generation,
            }
        }
        0x41 => {
            let d: SecurityDescriptorBody = body(&v)?;
            Fact::Descriptor {
                descriptor_id: id16(&d.descriptor_id)?,
                generation: d.generation,
            }
        }
        _ => Fact::Plain,
    };
    Ok(fact)
}

/// (S4.18 T4-3f, ruling Q10) CP-018's parse of a staged FolderSecurity `0x40` or SecurityDescriptor `0x41` row, at
/// staging ([`crate::restore_stage::stage_batch`]) and again at verification: the value decodes under its namespace
/// key as an explicit-none body of its family; a `0x40` key names an exact prefix; a `0x41` key's `descriptor_id` is
/// its body's, and its canonical bytes pass `nv_stx_auth::windows::SecurityDescriptor::from_self_relative`. A
/// descriptor the parse refuses is `BAK_SCHEMA_UNSUPPORTED`; nothing is re-serialised (the accepted input is the
/// canonical form, byte for byte).
#[derive(Clone, Copy, Debug, Default)]
pub struct Cp018Acl;

impl AclParse for Cp018Acl {
    fn check(
        &self,
        family: u8,
        tuple: &[u8],
        value: &[u8],
        tenant: &TenantId,
        namespace: &NamespaceId,
    ) -> Result<(), StageCode> {
        let mut key = KeyBuf::namespace(tenant.as_bytes(), namespace.as_bytes(), family)
            .and_then(KeyBuf::finish)
            .map_err(|_| StageCode::Integrity)?;
        key.extend_from_slice(tuple);
        // SEAM-03 INV-MD-05: the value decodes under the key it is restored to, its ownership stamp that key's
        let v = check_staged_value(&key, value).map_err(|e| decode_verdict(&e))?;
        let (_, mut r) = read_header(&key).map_err(|_| StageCode::Integrity)?;
        match family {
            0x40 => {
                r.id().map_err(|_| StageCode::Integrity)?;
                let prefix = r.esc().map_err(|_| StageCode::Integrity)?;
                if !is_exact_prefix(&prefix) {
                    return Err(StageCode::Integrity);
                }
                let _: FolderSecurity = body(&v)?;
            }
            0x41 => {
                let id = r.id().map_err(|_| StageCode::Integrity)?;
                let d: SecurityDescriptorBody = body(&v)?;
                if d.descriptor_id.as_slice() != id.as_slice() {
                    return Err(StageCode::Integrity);
                }
                // SEAM-14 INV-AUZ-25: a restored descriptor is the one CP-018 accepts, refused if not, never repaired
                if let Err(e) = SecurityDescriptor::from_self_relative(&d.canonical) {
                    tracing::debug!(reason = ?e, "cp-019: a staged security descriptor refused by CP-018's parse");
                    return Err(StageCode::SchemaUnsupported);
                }
            }
            _ => return Err(StageCode::Integrity),
        }
        Ok(())
    }
}

/// The fact of an ObjectVersion body under a key naming `bucket`, `key` and `generation`; (S4.18 T4-3f-2a) with the
/// manifest root a non-inline Object names.
fn version_fact<'a>(
    bucket: [u8; 16],
    key: &'a [u8],
    generation: [u8; 16],
    ver: &ObjectVersion,
) -> Result<Fact<'a>, StageCode> {
    let manifest_root = match &ver.manifest_root {
        None => None,
        Some(m) => Some(ManifestRoot {
            manifest_id: id16(&m.manifest_id)?,
            page_count: m.page_count,
            root_digest: <[u8; 32]>::try_from(m.root_digest.as_slice())
                .map_err(|_| StageCode::Integrity)?,
        }),
    };
    Ok(Fact::Version {
        bucket,
        key,
        generation,
        body_generation: id16(&ver.generation)?,
        kind: kind_of(ver.kind)?,
        version_seq: ver.version_seq,
        logical_length: ver.logical_length,
        inline: !ver.inline_payload.is_empty(),
        manifest_root,
    })
}

/// (S4.18 T4-3f-2a) The fact of a staged ManifestPage `0x20` row: `r` stands at its `manifest_id ‖ page`; the inline
/// body is the SEAM-04 page, decoded under the plaintext policy (`decode_manifest_page`: structure, bounds, CRC), which
/// must be the page its key names and belong to the key's tenant and namespace (SEAM-04 INV-PF-06).
fn page_fact<'a>(
    bucket: Option<[u8; 16]>,
    r: &mut KeyReader<'_>,
    v: &nv_stx_metadata::value::Value,
    h: &nv_stx_metadata::key::KeyHeader,
) -> Result<Fact<'a>, StageCode> {
    let manifest_id = r.id().map_err(|_| StageCode::Integrity)?;
    let page = r.u32().map_err(|_| StageCode::Integrity)?;
    // SEAM-24 INV-BAK-08: a page whose body is not inline, or that carries an auth tag, waits for its key path
    if v.header.schema_id != MANIFEST_PAGE_SCHEMA_ID || v.header.flags & FLAG_EXTERNAL_BODY != 0 {
        return Err(StageCode::SchemaUnsupported);
    }
    let p =
        decode_manifest_page(&v.body, AuthTagPolicy::Absent).map_err(|_| StageCode::Integrity)?;
    if p.manifest_id != manifest_id || p.page_number != page {
        return Err(StageCode::Integrity);
    }
    // SEAM-04 INV-PF-06: every page of a restored manifest is the restore's own tenant's and namespace's
    if Some(p.tenant_id) != h.tenant || Some(p.namespace_id) != h.namespace {
        return Err(StageCode::ScopeMismatch);
    }
    let records = match &p.entries {
        Entries::Leaf(es) => es.iter().map(|e| e.record_id).collect(),
        Entries::Interior(_) => Vec::new(),
        // SEAM-24 INV-BAK-12: an assembly (multipart) manifest is not restored by T4-3f-2a
        Entries::Part(_) => return Err(StageCode::SchemaUnsupported),
    };
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &v.body);
    let sha256 = <[u8; 32]>::try_from(d.as_ref()).map_err(|_| StageCode::Integrity)?;
    Ok(Fact::Page {
        bucket,
        manifest_id,
        page,
        root: p.root,
        sha256,
        records,
    })
}

/// (S4.18 T4-3f-2a) The fact of a staged RecordDirectory `0x22` row: `r` stands at its `record_id`; the body is the
/// stored-row decode (R11 included), so a row with no placement is refused here already.
fn record_fact<'a>(
    bucket: Option<[u8; 16]>,
    r: &mut KeyReader<'_>,
    v: &nv_stx_metadata::value::Value,
) -> Result<Fact<'a>, StageCode> {
    let record_id = r.id().map_err(|_| StageCode::Integrity)?;
    let e: RecordDirectoryEntry = body(v)?;
    // SEAM-03 INV-MD-38: R9, the record a key names is its body's own
    if e.record_id.as_slice() != record_id.as_slice() {
        return Err(StageCode::Integrity);
    }
    Ok(Fact::Record {
        bucket,
        record_id,
        stored_length: e.stored_length,
        placements: e.placements.len(),
        coverage_set: e.coverage.is_some(),
        stripe_set: e.stripe.is_some(),
    })
}

/// (S4.18 T4-3f) The fact of a staged row under an ObjectGroup `0xE7` key (D37 K-6): `r` stands at `bucket_id`, then
/// `esc(key)`, the grouped `family` byte and its tail without bucket and key (SEAM-03 `families::validate_key`).
fn grouped_fact<'a>(
    family: u8,
    v: &nv_stx_metadata::value::Value,
    h: &nv_stx_metadata::key::KeyHeader,
    mut r: KeyReader<'a>,
) -> Result<Fact<'a>, StageCode> {
    let bucket = r.id().map_err(|_| StageCode::Integrity)?;
    let key = esc_span(&mut r)?;
    // the grouped family byte the key header already read
    if r.byte().map_err(|_| StageCode::Integrity)? != family {
        return Err(StageCode::Integrity);
    }
    let fact = match family {
        0x11 => {
            let generation = r.id().map_err(|_| StageCode::Integrity)?;
            let ver: ObjectVersion = body(v)?;
            version_fact(bucket, key, generation, &ver)?
        }
        // (S4.18 T4-3f-2a) a grouped manifest page or data record names its group's bucket
        0x20 => page_fact(Some(bucket), &mut r, v, h)?,
        0x22 => record_fact(Some(bucket), &mut r, v)?,
        0x19 => {
            let o: ObjectVersionOrder = body(v)?;
            Fact::Order {
                bucket,
                key,
                generation: id16(&o.generation)?,
                kind: kind_of(o.kind)?,
            }
        }
        0x81 => {
            // binding_id (or zero), binding_gen, then the version's generation
            r.id_or_zero().map_err(|_| StageCode::Integrity)?;
            r.u64().map_err(|_| StageCode::Integrity)?;
            let generation = r.id().map_err(|_| StageCode::Integrity)?;
            Fact::Release {
                bucket,
                key,
                generation,
            }
        }
        _ => Fact::Grouped { bucket },
    };
    Ok(fact)
}

/// The fold of the restore's staged rows, or the refusal; a store error is the outer one.
async fn scan<T: StagingTxn>(
    txn: &mut T,
    t: TenantId,
    n: NamespaceId,
    (expected, stored): (u64, u64),
    deadline: Deadline,
) -> Result<Result<Verified, StageCode>, MdError> {
    // SEAM-21 INV-ADM-01: (T4-3f-2a, I7) the staged records must sum to the start's reservation (field 31)
    let mut fold = match VerifyFold::with_acl(t, n, expected, &Cp018Acl) {
        Ok(f) => f.with_stored_bytes(stored),
        Err(c) => return Ok(Err(c)),
    };
    let mut after: Option<Vec<u8>> = None;
    loop {
        within(deadline)?;
        // SEAM-03 INV-MD-07: the gate's one range of this restore, resumed after the last key read; the fold refuses
        // a row past the record's count, so the loop reads at most `staged_rows + 1` rows
        let page = txn.staged_scan(after.take(), MAX_SCAN_READ).await?;
        for (key, value) in &page {
            let Ok((h, r)) = read_header(key) else {
                return Ok(Err(StageCode::Integrity));
            };
            let tuple = r.remaining();
            if let Err(c) = fold.push_row(h.family, tuple, value, || fact_of(key, value)) {
                return Ok(Err(c));
            }
        }
        if page.len() < MAX_SCAN_READ as usize {
            break;
        }
        after = page.into_iter().last().map(|(k, _)| k);
    }
    Ok(fold.finish())
}

/// Moves `fence`'s `Staged` restore to `Verified`, or fails it with the verification's refusal (module docs).
///
/// # Errors
/// `MD_SCOPE_VIOLATION`; `BAK_RESTORE_STATE_CONFLICT` for a record that is not `Staged` (or `Verified`) at the fence;
/// the hook's or an audit closure's refusal; `MD_DEADLINE`; the store's class. Nothing is written on any of them. (A hook
/// refusal of `ADM_QUOTA_EXCEEDED` is not an error: the restore is written `Failed`, [`VerifyWritten::quota_refused`];
/// the failure transaction's own refusal is the error.)
pub async fn verify_stage<A, H, F, G>(
    store: &A,
    scope: &MetadataScope,
    fence: &StageFence,
    true_up: &H,
    audit: F,
    failed_audit: G,
) -> Result<VerifyWritten, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: StagingTxn,
    H: VerifyTrueUp,
    F: VerifiedAudit,
    G: StagingFailedAudit,
{
    verify_stage_resumed(store, scope, fence, true_up, audit, failed_audit, None).await
}

/// (S4.18 T4-3f-2b commit C) [`verify_stage`] carrying a resumed restore's `bak.restore.resumed` row (nv-stx3's
/// SEAM-18 ruling): emitted in the verification's own transaction when it writes (Verified, or Failed by its refusal),
/// or in the quota failure's fresh transaction; never on a replay.
///
/// # Errors
/// As [`verify_stage`].
pub async fn verify_stage_resumed<A, H, F, G>(
    store: &A,
    scope: &MetadataScope,
    fence: &StageFence,
    true_up: &H,
    audit: F,
    failed_audit: G,
    resumed: Option<OutboxEventDraft>,
) -> Result<VerifyWritten, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: StagingTxn,
    H: VerifyTrueUp,
    F: VerifiedAudit,
    G: StagingFailedAudit,
{
    let (t, n, _) = stage_scope(scope, Some(fence))?;
    let driver = stage_driver(scope)?;
    within(scope.deadline())?;
    let mut txn = store
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let mut failed_audit = Some(failed_audit);
    // SEAM-18 INV-TEL-02: (commit C) the resume's row commits with the verification that writes, or not at all
    let out = stage_verify(
        &mut txn,
        (t, n, &driver),
        fence,
        scope.deadline(),
        true_up,
        (audit, &mut failed_audit),
        resumed.as_ref(),
    )
    .await;
    match out {
        // the commit is self-marked (the scope's CommitId): no marker row
        Ok(w) if !w.written.replayed => txn.commit(None).await.map(|_| w).inspect_err(|e| {
            tracing::warn!(step = "commit", op = "verify_stage", code = %e.code(), err = ?e, "cp-019: a restore verification failed");
        }),
        Ok(w) => {
            let _ = txn.rollback().await;
            Ok(w)
        }
        Err(e) => {
            tracing::warn!(step = "verify", op = "verify_stage", code = %e.code(), err = ?e, "cp-019: a restore verification failed");
            let _ = txn.rollback().await;
            // SEAM-21 INV-ADM-03: (T4-3e, nv-stx8's ruling) only the true-up's quota refusal fails the restore, in ONE
            // fresh transaction fenced on (restore, g, Staged); a transient or any other error leaves it Staged with
            // nothing released, for a retry
            match failed_audit {
                Some(g) if e.code() == adm::ADM_QUOTA_EXCEEDED => {
                    fail_quota(store, scope, (n, &driver), fence, g, resumed).await
                }
                _ => Err(e),
            }
        }
    }
}

/// The restore of `fence`, `Staged` at its generation, written `Failed{ADM_QUOTA_EXCEEDED}` with `discard_pending` and
/// its reservation released, in one fresh transaction (the verifying one rolled back), with the resumed row if any.
async fn fail_quota<A, G>(
    store: &A,
    scope: &MetadataScope,
    (n, driver): (NamespaceId, &[u8; 16]),
    fence: &StageFence,
    failed_audit: G,
    resumed: Option<OutboxEventDraft>,
) -> Result<VerifyWritten, MdError>
where
    A: MetadataAuthority,
    G: StagingFailedAudit,
{
    within(scope.deadline())?;
    let mut txn = store
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let failed =
        stage_quota_failed(&mut txn, (n, driver), fence, failed_audit, resumed.as_ref()).await;
    match failed {
        Ok(w) => txn.commit(None).await.map(|_| w).inspect_err(|e| {
            tracing::warn!(step = "commit", op = "verify_quota_failed", code = %e.code(), err = ?e, "cp-019: a restore's quota failure was not written");
        }),
        Err(e) => {
            tracing::warn!(step = "stage", op = "verify_quota_failed", code = %e.code(), err = ?e, "cp-019: a restore's quota failure was not written");
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

async fn stage_quota_failed<T: GuardedTxn, G: StagingFailedAudit>(
    txn: &mut T,
    (n, driver): (NamespaceId, &[u8; 16]),
    fence: &StageFence,
    failed_audit: G,
    resumed: Option<&OutboxEventDraft>,
) -> Result<VerifyWritten, MdError> {
    let key = RestoreRecordKey {
        restore: fence.restore,
    };
    let row = txn.get_for_update::<RestoreRecord>(&key).await?;
    // SEAM-24 INV-BAK-12: only the Staged record of this very fence fails; anything else moved meanwhile
    let Some(row) = row.filter(|r| fenced(&r.record, fence, RestoreRecordState::Staged)) else {
        return Err(conflict());
    };
    // SEAM-24 INV-BAK-12: (S4.18 T4-3f-2b) only the node that drives the restore fails it
    check_driver(&row.record, fence, driver)?;
    let mut record = row.record;
    let policy = policy_of(&record)?;
    tracing::warn!(
        restore = %fence.restore.to_text(),
        code = CODE_QUOTA_EXCEEDED,
        "cp-019: a staged restore failed its quota true-up"
    );
    record.state = RestoreRecordState::Failed as i32;
    CODE_QUOTA_EXCEEDED.clone_into(&mut record.failure_code);
    // SEAM-24 INV-BAK-12: (ruling Q5) the staged rows are owed a discard; the head stays held until it completes
    record.discard_pending = record.staged_batches > 0;
    release(txn, n, fence.restore, &mut record).await?;
    // SEAM-03 INV-MD-12: by compare-and-set at the revision read
    txn.put_if_revision(&key, &record, Some(row.revision))?;
    if !record.discard_pending {
        free_head(txn, n, fence.restore).await?;
    }
    // SEAM-18 INV-TEL-02: the failure's row (and a resumed restore's) commits with the Failed record or not at all
    let at = emit_with(
        txn,
        failed_audit(&StagingFailedFacts {
            restore: fence.restore,
            policy,
            stage_generation: fence.generation,
            code: CODE_QUOTA_EXCEEDED.to_owned(),
            discard_pending: record.discard_pending,
            // (S4.18 T4-3d) the batches staged when the true-up refused them (the record's cursor)
            batches_staged: u64::from(record.staged_batches),
        })?,
        resumed,
    )
    .await?;
    Ok(VerifyWritten {
        written: written(fence.restore, &record, Some(at), false)?,
        refused: None,
        quota_refused: true,
        levels: record.restored_levels,
    })
}

fn level_body(l: &RestoredLevel) -> RestoredLevelBody {
    RestoredLevelBody {
        bucket_id: l.bucket_id.to_vec(),
        logical_total_bytes: l.logical_total_bytes,
        versions: l.versions,
    }
}

async fn stage_verify<T, H, F, G>(
    txn: &mut T,
    (t, n, driver): (TenantId, NamespaceId, &[u8; 16]),
    fence: &StageFence,
    deadline: Deadline,
    true_up: &H,
    (audit, failed_audit): (F, &mut Option<G>),
    resumed: Option<&OutboxEventDraft>,
) -> Result<VerifyWritten, MdError>
where
    T: StagingTxn,
    H: VerifyTrueUp,
    F: VerifiedAudit,
    G: StagingFailedAudit,
{
    let key = RestoreRecordKey {
        restore: fence.restore,
    };
    let row = txn.get_for_update::<RestoreRecord>(&key).await?;
    // SEAM-24 INV-BAK-12: (S4.18 T4-3f-2b) only the node that drives the restore verifies it (a replay included)
    if let Some(r) = &row {
        check_driver(&r.record, fence, driver)?;
    }
    // SEAM-24 INV-BAK-12: a verification already committed at this fence answers and writes nothing
    if let Some(r) = &row
        && fenced(&r.record, fence, RestoreRecordState::Verified)
    {
        return Ok(VerifyWritten {
            written: written(fence.restore, &r.record, None, true)?,
            refused: None,
            quota_refused: false,
            levels: r.record.restored_levels.clone(),
        });
    }
    // SEAM-24 INV-BAK-12: (ruling R-c) only the Staged record of this very fence is verified
    let Some(row) = row.filter(|r| fenced(&r.record, fence, RestoreRecordState::Staged)) else {
        tracing::warn!(
            restore = %fence.restore.to_text(),
            generation = fence.generation.get(),
            "cp-019: a verification of a restore that is not Staged at its fence was refused"
        );
        return Err(conflict());
    };
    let mut record = row.record;
    let policy = policy_of(&record)?;
    let plan_digest = <[u8; 32]>::try_from(record.plan_digest.as_slice())
        .map_err(|_| malformed("restore plan_digest is not 32 bytes"))?;
    let stored = record.reserve_estimate.unwrap_or(0);
    let verdict = scan(txn, t, n, (record.staged_rows, stored), deadline).await?;
    let at: OutboxPosition;
    let refused = match verdict {
        Ok(v) => {
            let facts = VerifiedFacts {
                restore: fence.restore,
                policy,
                stage_generation: fence.generation,
                plan_digest,
                rows: v.rows,
                levels: v.levels,
            };
            // SEAM-24 INV-BAK-12: (T4-3e hook) the V7 true-up commits with Verified or not at all
            true_up.true_up(txn, &facts, &mut record).await?;
            record.restored_levels = facts.levels.iter().map(level_body).collect();
            record.state = RestoreRecordState::Verified as i32;
            // SEAM-03 INV-MD-12: by compare-and-set at the revision read, the generation unchanged
            txn.put_if_revision(&key, &record, Some(row.revision))?;
            // SEAM-18 INV-TEL-02: bak.restore.verified (and a resumed restore's row) commits with the Verified record
            // or not at all
            at = emit_with(txn, audit(&facts)?, resumed).await?;
            None
        }
        Err(code) => {
            tracing::warn!(
                restore = %fence.restore.to_text(),
                code = code.as_str(),
                "cp-019: a staged restore failed verification"
            );
            record.state = RestoreRecordState::Failed as i32;
            code.as_str().clone_into(&mut record.failure_code);
            // SEAM-24 INV-BAK-12: (ruling Q5) the staged rows are owed a discard; the head stays held until it completes
            record.discard_pending = record.staged_batches > 0;
            // (T4-3e) the restore's reservation is released with its terminal state
            release(txn, n, fence.restore, &mut record).await?;
            // SEAM-03 INV-MD-12: by compare-and-set at the revision read
            txn.put_if_revision(&key, &record, Some(row.revision))?;
            if !record.discard_pending {
                free_head(txn, n, fence.restore).await?;
            }
            let failed_audit = failed_audit
                .take()
                .ok_or_else(|| malformed("a verification's failure row was already used"))?;
            // SEAM-18 INV-TEL-02: the failure's row (and a resumed restore's) commits with the Failed record or not at
            // all
            at = emit_with(
                txn,
                failed_audit(&StagingFailedFacts {
                    restore: fence.restore,
                    policy,
                    stage_generation: fence.generation,
                    code: code.as_str().to_owned(),
                    discard_pending: record.discard_pending,
                    // (S4.18 T4-3d) the batches staged when the verification refused them (the record's cursor)
                    batches_staged: u64::from(record.staged_batches),
                })?,
                resumed,
            )
            .await?;
            Some(code)
        }
    };
    Ok(VerifyWritten {
        written: written(fence.restore, &record, Some(at), false)?,
        refused,
        quota_refused: false,
        levels: record.restored_levels,
    })
}

/// (S4.18 T4-3f-2b item 2) The scope's restore's staged RecordDirectory `0x22` rows (top level, and grouped under an
/// ObjectGroup `0xE7` key), in key order, read in one read-only transaction by the gate's one range of this restore
/// (as verification's scan): what the storage kernel reads each copy back by before `Verified`. Reads only; a row whose
/// value does not decode under its `0x31` key, or whose key names another record than its body, is refused.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` (not this restore's staging scope); `MD_VALUE_MALFORMED` for a row refused as above;
/// `MD_BOUND_EXCEEDED` past [`MAX_VERIFY_ROWS`](nv_stx_backup::restore_verify::MAX_VERIFY_ROWS) rows; `MD_DEADLINE`;
/// the store's class.
pub async fn staged_records<A>(
    store: &A,
    scope: &MetadataScope,
) -> Result<Vec<RecordDirectoryEntry>, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: StagingTxn,
{
    stage_scope(scope, None)?;
    within(scope.deadline())?;
    let mut txn = store
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let out = staged_record_rows(&mut txn, scope.deadline()).await;
    let _ = txn.rollback().await;
    out
}

async fn staged_record_rows<T: StagingTxn>(
    txn: &mut T,
    deadline: Deadline,
) -> Result<Vec<RecordDirectoryEntry>, MdError> {
    let refused = || malformed("a staged record row does not decode under its key");
    let mut out = Vec::new();
    let (mut after, mut read) = (None::<Vec<u8>>, 0u64);
    loop {
        within(deadline)?;
        // SEAM-03 INV-MD-07: the gate's one range of this restore, resumed after the last key read, bounded as the
        // verification's own scan
        let page = txn.staged_scan(after.take(), MAX_SCAN_READ).await?;
        for (key, value) in &page {
            read += 1;
            if read > nv_stx_backup::restore_verify::MAX_VERIFY_ROWS {
                return Err(nv_stx_errors::NvStxError::builder(md::MD_BOUND_EXCEEDED).build());
            }
            let (h, mut r) = read_header(key).map_err(|_| refused())?;
            let grouped = h.family == FAMILY_OBJECT_GROUP && h.record_family == 0x22;
            if h.family != 0x22 && !grouped {
                continue;
            }
            // SEAM-03 INV-MD-05: the value decodes under its 0x31 key, its ownership stamp the key's
            let v = check_staged_value(key, value).map_err(|_| refused())?;
            let e: RecordDirectoryEntry = body(&v).map_err(|_| refused())?;
            if grouped {
                // bucket, esc(key), the grouped family byte, then the record's tail
                r.id().map_err(|_| refused())?;
                esc_span(&mut r).map_err(|_| refused())?;
                if r.byte().map_err(|_| refused())? != 0x22 {
                    return Err(refused());
                }
            }
            // SEAM-03 INV-MD-38: R9, the record a key names is its body's own
            if r.id().map_err(|_| refused())?.as_slice() != e.record_id.as_slice() {
                return Err(refused());
            }
            out.push(e);
        }
        if page.len() < MAX_SCAN_READ as usize {
            break;
        }
        after = page.into_iter().last().map(|(k, _)| k);
    }
    Ok(out)
}

impl crate::authority::TikvAuthority {
    /// (S4.18 T4-3f-2b item 2) The scope's restore's staged record rows ([`staged_records`]).
    ///
    /// # Errors
    /// As [`staged_records`].
    pub async fn restore_staged_records(
        &self,
        scope: &MetadataScope,
    ) -> Result<Vec<RecordDirectoryEntry>, MdError> {
        staged_records(self, scope).await
    }

    /// `fence`'s `Staged` restore verified ([`verify_stage`]).
    ///
    /// # Errors
    /// As [`verify_stage`].
    pub async fn restore_verify_stage<H, F, G>(
        &self,
        scope: &MetadataScope,
        fence: &StageFence,
        true_up: &H,
        audit: F,
        failed_audit: G,
    ) -> Result<VerifyWritten, MdError>
    where
        H: VerifyTrueUp,
        F: VerifiedAudit,
        G: StagingFailedAudit,
    {
        verify_stage(self, scope, fence, true_up, audit, failed_audit).await
    }

    /// (S4.18 T4-3f-2b commit C) [`Self::restore_verify_stage`] carrying a resumed restore's `bak.restore.resumed` row
    /// ([`verify_stage_resumed`]).
    ///
    /// # Errors
    /// As [`verify_stage`].
    pub async fn restore_verify_stage_resumed<H, F, G>(
        &self,
        scope: &MetadataScope,
        fence: &StageFence,
        true_up: &H,
        audit: F,
        failed_audit: G,
        resumed: Option<OutboxEventDraft>,
    ) -> Result<VerifyWritten, MdError>
    where
        H: VerifyTrueUp,
        F: VerifiedAudit,
        G: StagingFailedAudit,
    {
        // (commit C) boxed: over clippy's large-future bound with the resumed row
        Box::pin(verify_stage_resumed(
            self,
            scope,
            fence,
            true_up,
            audit,
            failed_audit,
            resumed,
        ))
        .await
    }
}
