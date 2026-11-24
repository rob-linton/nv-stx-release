//! `tikv-pd-fit authority` (D36 WP-D0-14 S2-min-a, T2): CP-019's `TikvAuthority`, the SEAM-03 §3.7a subset, against
//! the pinned single-member TiKV/PD with run-scoped mTLS. Test tooling only (MASTER_PLAN §9.2.5).
//!
//! Scopes come from `MetadataScope::for_test` (`test-doubles`, CP-019's dev-dependencies only, SEAM-01 `[mint.dev-only]`).
//! Every scenario uses a bucket ID drawn for this run, so data left by an earlier run on the same data root never
//! decides a result. Every transaction ends in `commit` or `rollback`.
//! - S1 publication: version + head + `commit(Some(marker))`, then `resolve(Current)` returns that version.
//! - S2 duplicate marker: a second commit with the same marker is `MD_CONFLICT`; the first publication still resolves.
//! - S3 namespace isolation: namespace B's `resolve` and `get` of A's object find nothing
//!   (`ERR_CONCEALED_NOT_FOUND`, `None`), and A's still resolves (both halves).
//! - S4 stale revision: `put_if_revision` with a stale revision is `MD_CONFLICT` and changes nothing; with the current
//!   revision it commits and the revision advances by one.
//! - S5 `commit(None)` with writes is `ERR_FEATURE_DISABLED`, and nothing is written.
//! - S6 ownership on real TiKV, both halves: namespace B's correctly stamped head, written by a raw client **at A's
//!   key** (a misplaced or tampered record), is refused to A by `get` and `resolve` with `MD_OWNERSHIP_MISMATCH` and
//!   never released (INV-MD-05); after the planted value is removed, A's own publication there resolves.
//! - S7 (SEAM-03 0.13, B4): one publication transaction also writes the inline manifest page 0 (ManifestPage `0x20`)
//!   and the record's RecordDirectory `0x22` entry. A reads the page bytes back verbatim and the entry field for field
//!   (PRESERVE); namespace B finds neither key (DENY); the same entry under another record's key is refused (R9).
//! - S9 (SEAM-03 0.17, D12 part 3b): the LB adapter's `ReadPolicyState` over a real TiKV snapshot. A's endpoint gets
//!   every guard kind and its bucket with the policy document (PRESERVE); B's endpoint asking for the same name gets the
//!   concealed answer while its own stripe answers, and B asking for A's bucket guard gets the concealed refusal
//!   `MD_GUARD_KEY_UNKNOWN` (DENY). Since SEAM-03 0.25 every answer carries its own namespace's authority view at that
//!   namespace's stripe 0, a request naming no NsPolicy included (PRESERVE); the run's own namespace C with no stripe 0,
//!   and with a stripe 5 that disagrees with stripe 0, is refused `MD_VALUE_MALFORMED`, while its stripe 0 answers
//!   (DENY with its pair).
//! - S11 (SEAM-03 0.22, D12 part 4b): the LB adapter's `ResolveRead` over a real TiKV snapshot. A's endpoint gets the
//!   plan and a kind-8 token that opens (PRESERVE); B's endpoint, with its own context, gets for A's key exactly the
//!   answer it gets for a key that exists nowhere (DENY). S11 writes both namespaces' stripes itself.
//! - S13 (SEAM-03 0.30, D9 E3): storage's exec reads (`lb_adapter::exec_reads::read_exec_facts`, §3.16 item (g)) over a
//!   real TiKV snapshot, in the run's own namespaces D, E, F and G. D's Active bucket answers its context with D's view
//!   at stripe 0 and D's endpoint row (PRESERVE); the same bucket ID asked under E is absent while E's own view answers,
//!   D's Deleting bucket is not answered, E's correctly stamped record planted at D's key is `MD_OWNERSHIP_MISMATCH`,
//!   F (a stand-in but no stripe 0) is `MD_VALUE_MALFORMED`, and G (no stand-in) has no namespace (DENY).
//! - S15 (WP-D0-11 (e) slice 2c): the audit sealer's range reads `outbox_after` and `last_audit_batch`, the consumer
//!   cursor `0x72` and batches `0x90`; B sees none of A's, and B's batch planted at A's key is `MD_OWNERSHIP_MISMATCH`.
//! - S31 (§3.7 `GuardedTxn::scan`): a `ScopedRange` under one bucket answers only A's rows of that bucket, in key
//!   order and paged by `after` (ALLOW); B under the same bucket sees only its own row, and a resume key outside the
//!   range or a limit outside 1..=256 is `MD_KEY_MALFORMED` (DENY). (Its namespace-wide release-row arm is gone: D37 K1
//!   groups the `0x81` release rows under each object, so they form no namespace range.)
//! - S16 (multipart IO_PUBLISH_CONFLICT): eight transactions lock one shared record, the first holding it while the
//!   others wait, and each writes only its own object; all eight commit (a waiter's PessimisticRetry is locked again).
//! - S20 (D37 cut 3, unlocked inserts): two publications carrying one CommitId race to insert its marker, which neither
//!   locks: exactly one commits, the other is `MD_CONFLICT` and leaves nothing, and its retry in a new transaction
//!   (every guard read again) commits under a fresh CommitId (DENY); two with distinct CommitIds both commit (ALLOW).
//! - S21 (D37 cut 3, the abandon race): reconcile's abandon against a staged publication of the same CommitId; whichever
//!   commits first wins and the other is `MD_CONFLICT` (an abandoned candidate never resolves).
//! - S22 (D37 cut 4, the writer-lock guard locked ahead): two guarded writers of one object that both expected it
//!   absent race and exactly one commits (the other `MD_CONFLICT`); a writer-lock record still refuses a guarded
//!   publication (`ERR_FEATURE_DISABLED`, DENY) and, removed, the publication commits (ALLOW). S17 also counts the
//!   guarded publication's timestamps: 1 since D37 cut 5b (begin; its one lock request is the first lock, at the
//!   start timestamp, vendored patch 0005).
//! - S23 (D37 cut 5a, the fenced read beside the lock request; test-doubles builds): a stale namespace epoch and a
//!   `Deleting` bucket still refuse a publication whose fenced BucketRecord read runs concurrently with its
//!   `lock_ahead`, and the rolled-back locks never hold up the next writer of the same keys (DENY); a race of two
//!   writers still commits exactly one (DENY), and an `Active` bucket at the fence's epoch commits (ALLOW).
//! - S26 (D37 cut 5b, the first lock at the start timestamp): a publication whose first lock meets a head written after
//!   its start timestamp locks the newer head (revision 1, after the lock batch's retry), never the stale view, and
//!   commits at revision 2. S17-S19 count one timestamp fewer per publication.
//! - S35 (the 7 November 2026 distinct-key PUT 503): 32 publications of distinct keys in one bucket, in the kernel's
//!   order, all emitting into one outbox partition (one shared head, locked last), each run once with no whole-
//!   transaction retry: all 32 commit and resolve, at 32 consecutive orders (a lost head lock is taken again in place).
//! - S33 (S4.2 (h) review M1 option (b); bed + test-doubles builds): storage's start-time rewrite of switched-off index
//!   definitions moves 300 `Ready` rows back to `Building` across three transactions (ALLOW), rewrites nothing on a
//!   second call, refuses a foreign-stamped row with nothing rewritten (DENY), and never answers `Ok` for a partial
//!   pass while another transaction holds a lock in its second batch.
//! - S34 (S4.2 (h); test-doubles builds): the built-in `size` index served through the broker search's serve path
//!   (`LbAdapter::serve_broker`: admission, the indexed range query, the per-hit `s3:GetObject` recheck) over objects
//!   published and deleted through `TikvAuthority`, with the definition and entries written by storage's index steps
//!   with the same builders: `MD_INDEX_NOT_READY` until `Ready`; inclusive bounds in (size, key) order; paging inside
//!   one size; DENY + ALLOW of hits, count and facet; an overwritten version's old size and a deleted object's stored
//!   entry are never hits; the consumer's removal deletes the entry.
//! - S42 (S6.23 J1; bed + test-doubles builds): a window listing committed inside a DeleteBucket transaction (after its
//!   start, before its reads) makes it refuse or conflict, never commit `Deleting`; drained, it commits; a listing of
//!   the `Deleting` bucket is refused.
//! - S44 (S6.23 M6b-1; bed builds): two members race `release_member` of one victim over the same observation:
//!   exactly one releases, and its PROVISIONAL `top.membership.changed` record is the one infrastructure AuditEvent
//!   `0x12` the race wrote, at the head's `next_seq` with the head moved by one; the loser (`Changed` or `MD_CONFLICT`)
//!   writes none.
//! - S48 (S4.18 T2-1b; test-doubles builds): checkpoint tickets: each concurrent ticket's barrier equals the outbox
//!   head at its `T`; two concurrent opens of one policy open once; a GC advancement stops below every open `T` and the
//!   page still reads at `T`; namespace B never reaches A's ticket or rows; an expired ticket is `Abandoned`.
//! - S24 (SEAM-03 §3.14, the MVCC GC coordination; test-doubles builds; last, because its GC call cleans up locks
//!   keyspace-wide): an in-flight leased transaction holds the safe point back and its lock survives the GC call
//!   (DENY); an idle deployment advances to `ts(now - min_mvcc_history)` (ALLOW); a read pinned below the safe point
//!   is `MD_SNAPSHOT_TOO_OLD` and a fresh one reads; a lost coordinator epoch writes nothing; a lapsed broker lease is
//!   fenced and its broker refuses every new transaction (DENY).

use std::time::{Duration, Instant};

use nv_stx_cp_019_tikv_metadata::authority::TikvAuthority;
use nv_stx_errors::{Deadline, ErrorCode, err, md};
use nv_stx_metadata::authority::{
    CommitOutcome, Guard, GuardedTxn, ManifestPageKey, MarkerPut, MdError, MetadataAuthority,
    MetadataScope, ObjectHeadKey, ObjectSelector, ObjectVersionKey, PublicationMarkerKey, Record,
    RecordDirectoryKey, RecordKey, TestScopeParts, TxnOptions, Versioned, WriterLockKey,
};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::key::KeyBuf;
use nv_stx_metadata::records::publication::{
    EntryKind, HeadSummary, ManifestRootRef, MarkerOutcome, ObjectHead, ObjectVersion,
    PublicationMarker,
};
use nv_stx_metadata::records::record_directory::{
    ManifestPageBody, Placement, ProtectionState, RecordDirectoryEntry, RecordRepresentation,
    ReprTag,
};
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use nv_stx_types::PublicVersionSelector;
use nv_stx_types::generation::{CredentialGeneration, NamespaceEpoch, PolicyGeneration};
use nv_stx_types::id::CommitId;
use nv_stx_types::id::{
    BucketId, ClusterId, CredentialId, InternalGenerationId, NamespaceId, PrincipalId, TenantId,
};
use nv_stx_types::id::{ManifestId, RecordId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::principal::{
    AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
};
use tikv_client::{CheckLevel, TransactionClient, TransactionOptions};

// The LB adapter scenarios S9, S10 and S11 serve stand-in guard values through `GuardStandIns`, which is sealed to
// CP-019; their stand-ins go through the `test_doubles::GuardStandInsSeal` door, so they exist only in a
// `test-doubles` build (builder-only real-TiKV evidence; `not_built` names them otherwise).
// SEAM-03 INV-MD-61 OD-MD-29: stand-in guard values come only from CP-019 or a test-doubles build
#[cfg(feature = "test-doubles")]
use {
    core::num::{NonZeroU16, NonZeroU64},
    nv_stx_cp_019_tikv_metadata::lb_adapter::{
        AdapterPorts, EndpointDirectory, FencedFacts, GuardStandIns, LbAdapter,
        NamespaceAuthorityStandIn, PolicyStateStore, PrincipalFacts, ServiceAssignments,
    },
    nv_stx_cp_019_tikv_metadata::test_doubles::GuardStandInsSeal,
    nv_stx_metadata::authority::{
        BucketNameKey, BucketPolicyDocumentKey, BucketRecordKey, NamespaceKey, PolicyStripeKey,
        S3CredentialByIdKey, S3CredentialKey, StripeScope,
    },
    nv_stx_metadata::lb_adapter::wire::{decode_policy_state_answer, encode_read_policy_state},
    nv_stx_metadata::lb_adapter::{
        BucketPolicyState, GuardRead, MembershipFact, NamespaceAuthorityView, ReadAudit,
        ReadPolicyState,
    },
    nv_stx_metadata::records::credential::{
        CredentialKind as StoredKind, CredentialState as StoredState, S3CredentialBody,
        SealedSecret as StoredSealed,
    },
    nv_stx_metadata::records::policy_state::{
        BucketNameEntry, BucketRecord, BucketState, PolicyDocument, S3CredentialById, Versioning,
    },
    nv_stx_metadata::records::publication::PolicyStripe,
    nv_stx_types::generation::{
        BucketGeneration, EndpointGeneration, PipelineGeneration, ProfileVersion,
        ProviderProfileGeneration,
    },
    nv_stx_types::id::{
        BucketEncryptionProfileId, EndpointId, NamespaceProfileId, NodeId, SecurityDomainId,
    },
    nv_stx_types::profile::{Selection, TrustClass},
    nv_stx_types::{
        BucketContext, BucketEncryptionSummary, Cbe, EncryptionSummary, NamespaceScope,
        PolicyGuardKey, ServiceInstanceRef, ServiceRole,
    },
};

/// One scenario's result: `Ok` when every assertion held, else what differed.
pub(crate) type Outcome = (&'static str, Result<(), String>);

/// The run verdict: `no-data` for an unhealthy harness or no scenario run, `fail` if any scenario failed, else `pass`.
pub(crate) fn verdict(results: &[Outcome], harness_healthy: bool) -> (&'static str, String) {
    if !harness_healthy {
        return (
            "no-data",
            "harness unhealthy after start or before stop".into(),
        );
    }
    if results.is_empty() {
        return ("no-data", "no scenario ran".into());
    }
    let failed: Vec<String> = results
        .iter()
        .filter_map(|(n, r)| r.as_ref().err().map(|e| format!("{n}: {e}")))
        .collect();
    if failed.is_empty() {
        ("pass", String::new())
    } else {
        ("fail", failed.join("; "))
    }
}

/// 16 ID bytes for this run: `0x01`, `tag`, then 14 random bytes (aws-lc-rs), so runs never collide. A failed random
/// source is an error, never zero bytes that could reuse an earlier run's IDs.
fn run_bytes(tag: u8) -> Result<[u8; 16], String> {
    let mut b = [0u8; 16];
    aws_lc_rs::rand::fill(&mut b[2..]).map_err(|_| "random source unavailable".to_owned())?;
    b[0] = 0x01;
    b[1] = tag;
    Ok(b)
}

fn ids<T>(r: Result<T, impl std::fmt::Debug>, what: &str) -> Result<T, String> {
    r.map_err(|e| format!("{what}: {e:?}"))
}

fn scope(tenant: u8, namespace: u8) -> Result<MetadataScope, String> {
    scope_for(tenant, namespace, None)
}

/// [`scope`] as a `BucketAdmin` scope of operation `op` when it is given (`MetadataScope::for_test`).
fn scope_for(
    tenant: u8,
    namespace: u8,
    bucket_admin: Option<nv_stx_types::context::OperationCode>,
) -> Result<MetadataScope, String> {
    scope_within(tenant, namespace, bucket_admin, Duration::from_secs(60))
}

/// S24's scope deadline. Its fixed waits alone are about 68.5 s at test timings (history 2 s): history + 1 s twice,
/// the 8 s hold, the below-gc probe's 40 s cap, the 9.5 s lease lapse and history + 3 s before the sweep, plus its
/// TiKV calls. With the 60 s of [`scope`], a run whose probe reaches its cap (TiKV not yet collected after 40 s) hits
/// the deadline before the post-fence `read_snapshot`, which then answers `MD_DEADLINE` (read_snapshot.rs checks the
/// deadline first) instead of the `MD_AUTHORITY_UNAVAILABLE` it tests (card row s0112c, fsp01-bf3, 21 Nov 2026:
/// "after 40.1 s answered v1"). x86 runs collect early and never reach it.
#[cfg(feature = "test-doubles")]
const S24_SCOPE_DEADLINE: Duration = Duration::from_secs(180);

/// S24 on its own fresh scope, as the full run calls it (`clockstep`, WP-M0-11 task 4a: lease expiry and the GC
/// safe-point candidate, CT-MD-24 with its paired valid-snapshot read, while PD's TSO leads the wall clock).
#[cfg(feature = "test-doubles")]
pub(crate) async fn s24_fresh(raw: &TransactionClient) -> Result<(), String> {
    let fresh = scope_within(1, 2, None, S24_SCOPE_DEADLINE)?;
    Box::pin(s24_mvcc_safe_point(raw, &fresh)).await
}

/// [`scope_for`] with a deadline `within` from now.
fn scope_within(
    tenant: u8,
    namespace: u8,
    bucket_admin: Option<nv_stx_types::context::OperationCode>,
    within: Duration,
) -> Result<MetadataScope, String> {
    let t = ids(TenantId::from_bytes([tenant; 16]), "tenant")?;
    Ok(MetadataScope::for_test(TestScopeParts {
        tenant: t,
        namespace: ids(NamespaceId::from_bytes([namespace; 16]), "namespace")?,
        principal: PrincipalContext {
            principal: ids(PrincipalId::from_bytes([6; 16]), "principal")?,
            kind: PrincipalKind::LocalUser,
            home: PrincipalHome::Tenant(t),
            credential: CredentialRef {
                id: ids(CredentialId::from_bytes([7; 16]), "credential")?,
                generation: CredentialGeneration::new(1).ok_or("credential generation")?,
            },
            authority: AuthorityScope::Cluster(ids(ClusterId::from_bytes([18; 16]), "cluster")?),
        },
        policy_generation: PolicyGeneration::new(4).ok_or("policy generation")?,
        namespace_epoch: NamespaceEpoch::new(2).ok_or("namespace epoch")?,
        deadline: Deadline::after(Instant::now(), within),
        bucket_admin,
    }))
}

fn key(k: &str) -> Result<ObjectKey, String> {
    ids(ObjectKey::from_wire_bytes(k.as_bytes()), "object key")
}

fn version(g: &InternalGenerationId, seq: u64, commit: &[u8; 16]) -> ObjectVersion {
    ObjectVersion {
        generation: g.as_bytes().to_vec(),
        version_seq: seq,
        public_version: 2,
        kind: EntryKind::Object as i32,
        commit_id: commit.to_vec(),
        committed_at_ns: 1,
        logical_length: 5,
        etag: b"\"e\"".to_vec(),
        manifest_root: Some(manifest_root()),
        representation: Some(nv_stx_metadata::records::publication::Representation {
            encryption_profile: vec![0x36; 16],
            pipeline_digest_alg: 1,
            pipeline_digest: vec![0x37; 32],
            record_format_version: 1,
        }),
        policy_generation: 4,
        owner_principal: vec![6; 16],
        provider_attachment: vec![], // R5 (SEAM-03 0.20): absent, no versioning/lock provider bound
        ..Default::default()
    }
}

fn manifest_root() -> ManifestRootRef {
    ManifestRootRef {
        manifest_id: vec![0x34; 16],
        page_count: 1,
        root_digest: vec![0x35; 32],
        page_format_version: 1,
    }
}

fn head(g: &InternalGenerationId, seq: u64, revision: u64, commit: &[u8; 16]) -> ObjectHead {
    ObjectHead {
        current: g.as_bytes().to_vec(),
        current_kind: EntryKind::Object as i32,
        last_version_seq: seq,
        manifest_root: Some(manifest_root()),
        summary: Some(HeadSummary {
            logical_length: 5,
            etag: vec![],
            last_modified_ns: 1,
            storage_class: 0,
            tso_ordered: false,
        }),
        head_revision: revision,
        last_commit_id: commit.to_vec(),
        ..Default::default()
    }
}

fn marker_body(
    commit: &[u8; 16],
    bucket: BucketId,
    k: &str,
    g: &InternalGenerationId,
) -> PublicationMarker {
    PublicationMarker {
        commit_id: commit.to_vec(),
        outcome: 1,
        bucket_id: bucket.as_bytes().to_vec(),
        key: k.as_bytes().to_vec(),
        generation: g.as_bytes().to_vec(),
        expires_after_ns: 1,
    }
}

/// The `Committed` marker of an object publication, placed in its object's group (D37 K1).
fn marker(
    commit: &[u8; 16],
    bucket: BucketId,
    k: &str,
    g: &InternalGenerationId,
) -> Result<MarkerPut, MdError> {
    MarkerPut::object(marker_body(commit, bucket, k, g))
}

/// [`marker`] for a scenario step (its error as the step's text).
fn marker_s(
    commit: &[u8; 16],
    bucket: BucketId,
    k: &str,
    g: &InternalGenerationId,
) -> Result<MarkerPut, String> {
    marker(commit, bucket, k, g).map_err(|e| format!("marker: {:?}", e.code()))
}

/// The object marker key of `commit` for `k` (D37 K1: in the object's group).
fn marker_key(
    bucket: BucketId,
    k: &str,
    commit: &[u8; 16],
) -> Result<PublicationMarkerKey, String> {
    Ok(PublicationMarkerKey::Object {
        bucket,
        key: key(k)?,
        commit: ids(CommitId::from_bytes(*commit), "commit")?,
    })
}

/// Polls every future until all are ready, so their transactions run concurrently on one task (no `futures` crate and
/// no tokio `macros` feature in this example's dependencies).
async fn join_all<F: std::future::Future>(fs: Vec<F>) -> Vec<F::Output> {
    use std::task::Poll;
    let mut fs: Vec<_> = fs.into_iter().map(|f| Some(Box::pin(f))).collect();
    let mut out: Vec<Option<F::Output>> = fs.iter().map(|_| None).collect();
    std::future::poll_fn(|cx| {
        let mut pending = false;
        for (slot, o) in fs.iter_mut().zip(out.iter_mut()) {
            if let Some(f) = slot {
                match f.as_mut().poll(cx) {
                    Poll::Ready(v) => {
                        *o = Some(v);
                        *slot = None;
                    }
                    Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await;
    out.into_iter().flatten().collect()
}

/// S16 (the concurrent multipart IO_PUBLISH_CONFLICT, 7 November 2026): eight transactions each lock one shared,
/// existing record and write only their own object, the shape of concurrent part re-uploads that each lock their one
/// MultipartUpload record (SEAM-05 INV-IO-24). The first holds the lock for 400 ms while the other seven wait on it, then
/// commits. A waiter whose lock request predates that commit gets TiKV's WriteConflict reason PessimisticRetry. CP-019
/// takes the lock again with a fresh `for_update_ts`, so every transaction commits and every object resolves to its own
/// generation. Before that, each such waiter failed `MD_CONFLICT`, and object-io's three whole-transaction retries could
/// run out (`IO_PUBLISH_CONFLICT`).
async fn s16_shared_lock_waiters(
    auth: &TikvAuthority,
    a: &MetadataScope,
    bucket: BucketId,
) -> Result<(), String> {
    const SHARED: &str = "s16-upload";
    const TAGS: [u8; 8] = [0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8];
    publish(
        auth,
        a,
        bucket,
        SHARED,
        &generation(0xB0)?,
        &run_bytes(0xB0)?,
        None,
    )
    .await
    .map_err(|e| format!("seed the shared record: {:?}", e.code()))?;
    let one = |i: usize, tag: u8| async move {
        let k = format!("s16-part-{i}");
        let g = generation(tag)?;
        let commit = run_bytes(tag)?;
        // the first locks at once and holds; the others ask for the lock while it is held
        let (start, hold) = if i == 0 {
            (Duration::ZERO, Duration::from_millis(400))
        } else {
            (Duration::from_millis(100), Duration::ZERO)
        };
        tokio::time::sleep(start).await;
        let mut t = auth
            .begin(a, TxnOptions::publication(a.deadline()))
            .await
            .map_err(|e| format!("{k} begin: {:?}", e.code()))?;
        let sk = ObjectHeadKey {
            bucket,
            key: key(SHARED)?,
        };
        let shared: Result<Option<Versioned<ObjectHead>>, MdError> = t.get_for_update(&sk).await;
        match shared {
            Ok(Some(_)) => {}
            Ok(None) => {
                let _ = t.rollback().await;
                return Err(format!("{k}: the shared record read absent"));
            }
            Err(e) => {
                let _ = t.rollback().await;
                return Err(format!("{k} lock: {:?}", e.code()));
            }
        }
        tokio::time::sleep(hold).await;
        let hk = ObjectHeadKey {
            bucket,
            key: key(&k)?,
        };
        let vk = ObjectVersionKey {
            bucket,
            key: key(&k)?,
            generation: g,
        };
        let staged = t
            .put(&vk, &version(&g, 1, &commit))
            .and_then(|()| t.put_if_revision(&hk, &head(&g, 1, 1, &commit), None));
        if let Err(e) = staged {
            let _ = t.rollback().await;
            return Err(format!("{k} stage: {:?}", e.code()));
        }
        t.commit(Some(marker_s(&commit, bucket, &k, &g)?))
            .await
            .map(|_| g)
            .map_err(|e| format!("{k} commit: {:?}", e.code()))
    };
    let got = join_all(TAGS.iter().enumerate().map(|(i, t)| one(i, *t)).collect()).await;
    let failed: Vec<&String> = got.iter().filter_map(|r| r.as_ref().err()).collect();
    if !failed.is_empty() {
        return Err(format!(
            "{} of {} lost: {failed:?}",
            failed.len(),
            TAGS.len()
        ));
    }
    for (i, g) in got.iter().flatten().enumerate() {
        let k = format!("s16-part-{i}");
        match resolve(auth, a, bucket, &k).await? {
            Ok(r) if &r == g.as_bytes() => {}
            other => return Err(format!("{k} resolved as {other:?}")),
        }
    }
    Ok(())
}

/// S15 (WP-D0-11 (e) slice 2c): the audit sealer's two range reads over real TiKV, and its cursor and batch records.
/// A's partition 7 gets three committed events. `outbox_after` answers them in order after `acked_order` (bounded by
/// `limit`, empty past the head), `last_audit_batch` is `None` before the genesis, and one transaction that writes the
/// consumer row and batches 1 and 2 makes it answer batch 2 with its exact bytes. DENY: B sees neither A's events nor
/// A's batches, and B's correctly stamped batch planted at A's next key is `MD_OWNERSHIP_MISMATCH` to A, never a batch.
/// S31 (§3.7 `GuardedTxn::scan`): heads written under a bucket drawn for the run in A (keys a, b, c) and under a
/// second run bucket in A (x), and under the first bucket in B (z). A's `ScopedRange::lead(bucket)` answers exactly
/// a, b, c in key order with their bodies (ALLOW), paged by `after`; B's answers only z (DENY: never A's rows); a
/// resume key under the other bucket and limits 0 and 257 are `MD_KEY_MALFORMED` (DENY, before any read).
async fn s31_scoped_scan(
    auth: &TikvAuthority,
    a: &MetadataScope,
    b: &MetadataScope,
) -> Result<(), String> {
    use nv_stx_metadata::authority::{MAX_SCAN_READ, ScopedRange, VersionReleaseRowKey};
    use nv_stx_metadata::records::publication::VersionReleaseRow;
    let one = ids(BucketId::from_bytes(run_bytes(0xD1)?), "bucket")?;
    let two = ids(BucketId::from_bytes(run_bytes(0xD2)?), "bucket")?;
    let hk = |bucket: BucketId, k: &str| -> Result<ObjectHeadKey, String> {
        Ok(ObjectHeadKey {
            bucket,
            key: key(k)?,
        })
    };
    let write = |s: MetadataScope, bucket: BucketId, k: &'static str| async move {
        let g = ids(
            InternalGenerationId::from_bytes(run_bytes(0xD3)?),
            "generation",
        )?;
        let commit = run_bytes(0xD4)?;
        let mut t = auth
            .begin(&s, TxnOptions::publication(s.deadline()))
            .await
            .map_err(|e| format!("begin: {:?}", e.code()))?;
        let (vk, h) = (
            ObjectVersionKey {
                bucket,
                key: key(k)?,
                generation: g,
            },
            hk(bucket, k)?,
        );
        let rk = VersionReleaseRowKey {
            bucket,
            key: key(k)?,
            generation: g,
        };
        let staged = t
            .put(&vk, &version(&g, 1, &commit))
            .and_then(|()| t.put_if_revision(&h, &head(&g, 1, 1, &commit), None))
            .and_then(|()| {
                t.put(
                    &rk,
                    &VersionReleaseRow {
                        release_state: 1,
                        required_receipts: vec![],
                        binding_set_generation: 1,
                        changed_at_ns: 1,
                    },
                )
            });
        if let Err(e) = staged {
            let _ = t.rollback().await;
            return Err(format!("{k} stage: {:?}", e.code()));
        }
        let m = match marker(&commit, bucket, k, &g) {
            Ok(m) => m,
            Err(e) => {
                let _ = t.rollback().await;
                return Err(format!("{k} marker: {:?}", e.code()));
            }
        };
        t.commit(Some(m))
            .await
            .map(|_| ())
            .map_err(|e| format!("{k} commit: {:?}", e.code()))
    };
    for (s, bucket, k) in [
        (a, one, "s31-a"),
        (a, one, "s31-b"),
        (a, one, "s31-c"),
        (a, two, "s31-x"),
        (b, one, "s31-z"),
    ] {
        write(s.clone(), bucket, k).await?;
    }
    let scan = |s: MetadataScope, r: ScopedRange<ObjectHead>, limit: u32| async move {
        let mut t = auth
            .begin(&s, TxnOptions::publication(s.deadline()))
            .await
            .map_err(|e| e.code())?;
        let got = t.scan(&r, limit).await;
        let _ = t.rollback().await;
        got.map_err(|e| e.code()).map(|rows| {
            rows.into_iter()
                .map(|(k, v)| {
                    (
                        k.bucket,
                        String::from_utf8_lossy(k.key.as_bytes()).into_owned(),
                        v.record.last_version_seq,
                    )
                })
                .collect::<Vec<_>>()
        })
    };
    let want = |b: BucketId, ks: &[&str]| -> Vec<(BucketId, String, u64)> {
        ks.iter().map(|k| (b, (*k).to_owned(), 1)).collect()
    };
    // ALLOW: A's three rows under the first bucket, in key order, bodies decoded
    let got = scan(a.clone(), ScopedRange::lead(&one), MAX_SCAN_READ).await;
    if got != Ok(want(one, &["s31-a", "s31-b", "s31-c"])) {
        return Err(format!("A lead scan: {got:?}"));
    }
    // paging: one row after s31-a
    let got = scan(
        a.clone(),
        ScopedRange::lead(&one).after(hk(one, "s31-a")?),
        1,
    )
    .await;
    if got != Ok(want(one, &["s31-b"])) {
        return Err(format!("A paged scan: {got:?}"));
    }
    // DENY (tenancy): B, under the same bucket, sees only its own row
    let got = scan(b.clone(), ScopedRange::lead(&one), MAX_SCAN_READ).await;
    if got != Ok(want(one, &["s31-z"])) {
        return Err(format!("B lead scan: {got:?}"));
    }
    // DENY: a resume key outside the range and limits outside 1..=256 are refused
    for (r, limit) in [
        (ScopedRange::lead(&one).after(hk(two, "s31-x")?), 5),
        (ScopedRange::lead(&one), 0),
        (ScopedRange::lead(&one), MAX_SCAN_READ + 1),
    ] {
        let got = scan(a.clone(), r, limit).await;
        if got != Err(md::MD_KEY_MALFORMED) {
            return Err(format!("refusal (limit {limit}): {got:?}"));
        }
    }
    // no namespace-wide release-row scan: D37 K1 groups the version release rows (0x81) under each object's 0xE7
    // prefix, so they are no longer one 0x81 range; a reader reaches one through its object's head
    Ok(())
}

async fn s15_audit_sealer_reads(
    auth: &TikvAuthority,
    raw: &TransactionClient,
    a: &MetadataScope,
    b: &MetadataScope,
    bucket: BucketId,
    g: &InternalGenerationId,
) -> Result<(), String> {
    use nv_stx_metadata::authority::{
        AuditBatchKey, OutboxConsumerKey, OutboxEventDraft, OutboxEventKey,
    };
    use nv_stx_metadata::outbox::EventClass;
    use nv_stx_metadata::records::audit_batch::AuditBatchBody;
    use nv_stx_metadata::records::outbox::{OutboxConsumer, OutboxEvent};
    const P: u16 = 7;
    const T1: u8 = 1;
    let begin = |s: &MetadataScope| {
        let s = s.clone();
        async move {
            auth.begin(&s, TxnOptions::publication(s.deadline()))
                .await
                .map_err(|e| format!("begin: {:?}", e.code()))
        }
    };
    for tag in [0x91u8, 0x92, 0x93] {
        let mut t = begin(a).await?;
        let ev = OutboxEventDraft {
            event_id: ids(
                nv_stx_types::id::OutboxEventId::from_bytes(run_bytes(tag)?),
                "outbox event",
            )?,
            class: EventClass::AuditRequired,
            partition: P,
            time_ns: 1,
            commit_id: None,
            policy_generation: 4,
            trace_id: None,
            data: vec![tag; 8],
        };
        if let Err(e) = t.emit(ev).await {
            let _ = t.rollback().await;
            return Err(format!("emit {tag:#x}: {:?}", e.code()));
        }
        t.commit(Some(marker_s(&run_bytes(tag)?, bucket, "s15-outbox", g)?))
            .await
            .map_err(|e| format!("commit {tag:#x}: {:?}", e.code()))?;
    }
    let orders = |run: &[(OutboxEventKey, OutboxEvent)]| -> Vec<(u64, u8)> {
        run.iter()
            .map(|(k, e)| (k.commit_order, e.data.first().copied().unwrap_or(0)))
            .collect()
    };
    let mut t = begin(a).await?;
    let all = t
        .outbox_after(P, 0, 256)
        .await
        .map_err(|e| format!("outbox_after: {:?}", e.code()))?;
    if orders(&all) != vec![(1, 0x91), (2, 0x92), (3, 0x93)] {
        return Err(format!("A's partition read back as {:?}", orders(&all)));
    }
    let one = t
        .outbox_after(P, 1, 1)
        .await
        .map_err(|e| format!("outbox_after limit 1: {:?}", e.code()))?;
    let past = t
        .outbox_after(P, 3, 256)
        .await
        .map_err(|e| format!("outbox_after past the head: {:?}", e.code()))?;
    if orders(&one) != vec![(2, 0x92)] || !past.is_empty() {
        return Err(format!(
            "after 1 limit 1: {:?}; after 3: {:?}",
            orders(&one),
            orders(&past)
        ));
    }
    expect_code(t.outbox_after(P, 0, 257).await, md::MD_KEY_MALFORMED)?;
    let none = t
        .last_audit_batch(T1, P)
        .await
        .map_err(|e| format!("last_audit_batch: {:?}", e.code()))?;
    if none.is_some() {
        return Err("a batch before the genesis".into());
    }
    // one sealer transaction: the cursor and two batches
    let body = |n: u8| AuditBatchBody::new(vec![n; 40 + usize::from(n)]);
    let ck = OutboxConsumerKey {
        consumer_id: "audit-sealer".into(),
        partition: P,
    };
    let consumer = OutboxConsumer {
        consumer_id: ck.consumer_id.clone(),
        mandatory: true,
        class_filter: vec!["audit.required".into()],
        max_evidence_version: 0,
        acked_order: 3,
        consumer_fence: 1,
        updated_ns: 1,
        bytes_acked: None,
    };
    let bk = |n: u64| AuditBatchKey {
        stream_kind: T1,
        partition: P,
        batch_seq: n,
    };
    let wrote = (|| {
        t.put_if_revision(&ck, &consumer, None)?;
        for n in [1u8, 2] {
            let v = body(n).map_err(MdError::from)?;
            t.put_if_revision(&bk(u64::from(n)), &v, None)?;
        }
        Ok::<_, MdError>(())
    })();
    if let Err(e) = wrote {
        let _ = t.rollback().await;
        return Err(format!("queue: {:?}", e.code()));
    }
    t.commit(Some(marker_s(&run_bytes(0x94)?, bucket, "s15-seal", g)?))
        .await
        .map_err(|e| format!("seal commit: {:?}", e.code()))?;
    let mut t = begin(a).await?;
    let last = t
        .last_audit_batch(T1, P)
        .await
        .map_err(|e| format!("last_audit_batch after seal: {:?}", e.code()))?;
    let cursor: Option<Versioned<OutboxConsumer>> = t
        .get(&ck)
        .await
        .map_err(|e| format!("consumer get: {:?}", e.code()))?;
    let _ = t.rollback().await;
    let want = body(2).map_err(|e| format!("body: {e}"))?;
    match last {
        Some((k, v)) if k == bk(2) && v == want => {}
        other => return Err(format!("last batch read back as {other:?}")),
    }
    if cursor.map(|c| c.record.acked_order) != Some(3) {
        return Err("the cursor did not commit at acked_order 3".into());
    }
    // DENY: B sees nothing of A's
    let mut t = begin(b).await?;
    let b_events = t
        .outbox_after(P, 0, 256)
        .await
        .map_err(|e| format!("B outbox_after: {:?}", e.code()))?;
    let b_batch = t
        .last_audit_batch(T1, P)
        .await
        .map_err(|e| format!("B last_audit_batch: {:?}", e.code()))?;
    let _ = t.rollback().await;
    if !b_events.is_empty() || b_batch.is_some() {
        return Err("B read A's outbox events or audit batches".into());
    }
    // DENY: B's correctly stamped batch planted at A's batch 3 key is refused to A
    let planted_key = bk(3)
        .encode(a)
        .map_err(|e| format!("key: {:?}", e.code()))?;
    let (bt, bn) = (
        b.tenant_id().ok_or("scope without tenant")?,
        b.namespace_id().ok_or("scope without namespace")?,
    );
    let header = ValueHeader {
        domain: <AuditBatchBody as Record>::DOMAIN,
        family: <AuditBatchBody as Record>::FAMILY,
        protection: ValueProtection::None,
        schema_id: <AuditBatchBody as Record>::SCHEMA_ID,
        schema_version: <AuditBatchBody as Record>::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: *bt.as_bytes(),
        owner_namespace: *bn.as_bytes(),
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    // stamped and encoded as B's own record (under B's key, as S6 does), then planted at A's key
    let b_key = bk(3)
        .encode(b)
        .map_err(|e| format!("key: {:?}", e.code()))?;
    let (kh, _) = validate_key(&b_key).map_err(|e| format!("key: {e}"))?;
    let planted =
        encode_value(&kh, &header, want.as_bytes()).map_err(|e| format!("encode value: {e}"))?;
    raw_write(raw, planted_key, Some(planted)).await?;
    let mut t = begin(a).await?;
    let got = t.last_audit_batch(T1, P).await;
    let _ = t.rollback().await;
    expect_code(got, md::MD_OWNERSHIP_MISMATCH)
}

fn expect_code(r: Result<impl std::fmt::Debug, MdError>, want: ErrorCode) -> Result<(), String> {
    match r {
        Err(e) if e.code() == want => Ok(()),
        Err(e) => Err(format!("want {want:?}, got {:?}", e.code())),
        Ok(v) => Err(format!("want {want:?}, got Ok({v:?})")),
    }
}

fn step_ok(r: Result<impl Sized, MdError>, step: &str) -> Result<(), String> {
    r.map(|_| ()).map_err(|e| format!("{step}: {:?}", e.code()))
}

/// One publication of `g` at `bucket`/`k` under `s`, the S2b-2 sequence: lock the head, write the version and the head
/// at the next revision (`expected` = the head revision this writer read; `None` uses the one it reads now), commit
/// with the marker.
async fn publish(
    auth: &TikvAuthority,
    s: &MetadataScope,
    bucket: BucketId,
    k: &str,
    g: &InternalGenerationId,
    commit: &[u8; 16],
    expected: Option<Option<u64>>,
) -> Result<CommitOutcome, MdError> {
    let mut t = auth.begin(s, TxnOptions::publication(s.deadline())).await?;
    let ok = || key(k).map_err(|_| md_malformed());
    let hk = ObjectHeadKey { bucket, key: ok()? };
    let cur: Option<Versioned<ObjectHead>> = match t.get_for_update(&hk).await {
        Ok(h) => h,
        Err(e) => {
            let _ = t.rollback().await;
            return Err(e);
        }
    };
    let base = expected.unwrap_or(cur.as_ref().map(|h| h.revision));
    let seq = cur.as_ref().map_or(1, |h| h.record.last_version_seq + 1);
    let next = base.map_or(1, |r| r + 1);
    let vk = ObjectVersionKey {
        bucket,
        key: ok()?,
        generation: *g,
    };
    let staged = t
        .put(&vk, &version(g, seq, commit))
        .and_then(|()| t.put_if_revision(&hk, &head(g, seq, next, commit), base));
    if let Err(e) = staged {
        let _ = t.rollback().await;
        return Err(e);
    }
    t.commit(Some(marker(commit, bucket, k, g)?)).await
}

fn md_malformed() -> MdError {
    nv_stx_errors::NvStxError::builder(md::MD_VALUE_MALFORMED).build()
}

async fn resolve(
    auth: &TikvAuthority,
    s: &MetadataScope,
    bucket: BucketId,
    k: &str,
) -> Result<Result<[u8; 16], MdError>, String> {
    let sel = ObjectSelector {
        bucket,
        key: key(k)?,
        version: PublicVersionSelector::Current,
    };
    Ok(auth.resolve(s, &sel).await.map(|v| v.generation))
}

/// The head revision under `s` (a read-only transaction, rolled back).
async fn head_revision(
    auth: &TikvAuthority,
    s: &MetadataScope,
    bucket: BucketId,
    k: &str,
) -> Result<Option<u64>, String> {
    let mut t = auth
        .begin(s, TxnOptions::publication(s.deadline()))
        .await
        .map_err(|e| format!("begin: {:?}", e.code()))?;
    let hk = ObjectHeadKey {
        bucket,
        key: key(k)?,
    };
    let got: Result<Option<Versioned<ObjectHead>>, MdError> = t.get(&hk).await;
    let rb = t.rollback().await;
    let got = got.map_err(|e| format!("get: {:?}", e.code()))?;
    rb.map_err(|e| format!("rollback: {:?}", e.code()))?;
    Ok(got.map(|h| h.revision))
}

fn generation(tag: u8) -> Result<InternalGenerationId, String> {
    ids(
        InternalGenerationId::from_bytes(run_bytes(tag)?),
        "generation",
    )
}

fn same(
    got: Result<[u8; 16], MdError>,
    g: &InternalGenerationId,
    step: &str,
) -> Result<(), String> {
    match got {
        Ok(b) if &b == g.as_bytes() => Ok(()),
        Ok(_) => Err(format!("{step}: resolved another generation")),
        Err(e) => Err(format!("{step}: {:?}", e.code())),
    }
}

/// The value bytes CP-019 would store for head `h` of `owner` under `owner`'s own `key` (stamped with `owner`, at
/// revision `h.head_revision`). S6 plants them at another namespace's key.
fn stamped(owner: &MetadataScope, key: &[u8], h: &ObjectHead) -> Result<Vec<u8>, String> {
    let (t, n) = (
        owner.tenant_id().ok_or("scope without tenant")?,
        owner.namespace_id().ok_or("scope without namespace")?,
    );
    let header = ValueHeader {
        domain: <ObjectHead as Record>::DOMAIN,
        family: <ObjectHead as Record>::FAMILY,
        protection: ValueProtection::None,
        schema_id: <ObjectHead as Record>::SCHEMA_ID,
        schema_version: <ObjectHead as Record>::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: *t.as_bytes(),
        owner_namespace: *n.as_bytes(),
        record_revision: h.head_revision,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let mut body = Vec::new();
    h.encode_body(&mut body)
        .map_err(|e| format!("encode body: {:?}", e.code()))?;
    let (kh, _) = validate_key(key).map_err(|e| format!("key: {e}"))?;
    encode_value(&kh, &header, &body).map_err(|e| format!("encode value: {e}"))
}

/// One raw write outside the authority (`Some`: put, `None`: delete), as a misplaced or tampered record would arrive.
async fn raw_write(raw: &TransactionClient, k: Vec<u8>, v: Option<Vec<u8>>) -> Result<(), String> {
    let opts = TransactionOptions::new_optimistic().drop_check(CheckLevel::Warn);
    let mut t = raw
        .begin_with_options(opts)
        .await
        .map_err(|e| format!("raw begin: {e}"))?;
    let r = match v {
        Some(v) => t.put(k, v).await,
        None => t.delete(k).await,
    };
    if let Err(e) = r {
        let _ = t.rollback().await;
        return Err(format!("raw write: {e}"));
    }
    t.commit()
        .await
        .map(|_| ())
        .map_err(|e| format!("raw commit: {e}"))
}

/// A's `get` of the head at `bucket`/`k` (read-only, rolled back): the error code, or `None` when the read succeeded.
async fn get_code(
    auth: &TikvAuthority,
    s: &MetadataScope,
    bucket: BucketId,
    k: &str,
) -> Result<Option<ErrorCode>, String> {
    let mut t = auth
        .begin(s, TxnOptions::publication(s.deadline()))
        .await
        .map_err(|e| format!("begin: {:?}", e.code()))?;
    let hk = ObjectHeadKey {
        bucket,
        key: key(k)?,
    };
    let got: Result<Option<Versioned<ObjectHead>>, MdError> = t.get(&hk).await;
    t.rollback()
        .await
        .map_err(|e| format!("rollback: {:?}", e.code()))?;
    Ok(got.err().map(|e| e.code()))
}

/// D37 (S17, S18): the servers' own view of a commit, independent of CP-019. `pd_get(path)` and `pd_post(path, body)`
/// call PD's HTTP API over the run's meta-plane mTLS. Only the real-TiKV test target has one; `tikv-pd-fit authority`
/// lists S17 and S18 as not run. `pd_get_all(path)` is every PD member's own answer to `path` (an error when any member
/// gives none): PD counts a timestamp request only on the member that serves it, its leader, and a restarted member's
/// counters start again at 0, so the TSO count is measured over every member, whichever one leads.
pub(crate) struct ServerProbe<'a> {
    pub(crate) pd_get: &'a (dyn Fn(&str) -> Result<String, String> + Sync),
    pub(crate) pd_get_all: &'a (dyn Fn(&str) -> Result<Vec<String>, String> + Sync),
    pub(crate) pd_post: &'a (dyn Fn(&str, &str) -> Result<String, String> + Sync),
}

/// The scenarios that need a [`ServerProbe`]; a run without one lists them with [`PROBE_REASON`].
pub(crate) fn probe_scenarios() -> &'static [&'static str] {
    &[
        "s17_one_phase_commit",
        "s18_split_write_set_two_phase",
        "s19_lock_ahead_one_request",
        "s27_async_commit",
    ]
}

/// Why a scenario needing the server probe did not run.
pub(crate) const PROBE_REASON: &str =
    "not-run: needs PD's HTTP API probe (the real-TiKV test target only)";

/// The timestamp requests PD has served: the sum of every `pd_server_handle_tso_duration_seconds_count` series in every
/// PD member's `/metrics` (PD's own counter, updated as it answers). PD counts a request on the member that serves it
/// (the leader) and a restarted member starts again at 0, so one member's counter reads 0 requests whenever another
/// leads; the sum over the members ([`ServerProbe::pd_get_all`]) counts them whichever member leads. No such series on
/// any member is an error, so a renamed metric never reads as zero requests.
///
/// It is the oracle for one phase against two because the vendored client takes a timestamp per pessimistic lock
/// (`for_update_ts`) after the first, whose for_update_ts is the start timestamp (vendored patch 0005, D37 cut 5b),
/// and, in two phases only, one more for the commit; a one-phase commit's commit point is TiKV's prewrite. The
/// kernel's publication shape ([`Locks::Ahead`]) therefore takes 1 timestamp in one phase (begin; its one `lock_ahead`
/// of the head and version with their S6 B1 lease rows is the first lock; the marker is an unlocked insert, vendored
/// patch 0004) and 2 in two. Before cut 5b it took 2 and 3, before D37 cut 3 3 and 4 (commit's locking read of the
/// marker and the lease rows), and before patch 0003 one more (`batch_mutate` locked the whole write set again).
fn tso_handled(probe: &ServerProbe<'_>) -> Result<f64, String> {
    let texts = (probe.pd_get_all)("/metrics")?;
    let mut sum = None;
    for l in texts.iter().flat_map(|t| t.lines()) {
        let Some(rest) = l.strip_prefix("pd_server_handle_tso_duration_seconds_count") else {
            continue;
        };
        let v = match rest.split_once('}') {
            Some((_, v)) if rest.starts_with('{') => v,
            _ => rest,
        };
        if let Ok(v) = v.trim().parse::<f64>() {
            *sum.get_or_insert(0.0) += v;
        }
    }
    sum.ok_or_else(|| {
        "PD /metrics has no pd_server_handle_tso_duration_seconds_count series".into()
    })
}

/// A scenario's result, its failure logged when it is known (target `oqd017b`, the roll test's diagnosis of the
/// scenarios that read PD's own counters and split API).
fn traced(name: &str, r: Result<(), String>) -> Result<(), String> {
    if let Err(e) = &r {
        tracing::warn!(target: "oqd017b", scenario = name, error = %e, "scenario failed");
    }
    r
}

/// How a measured publication locks its head and version keys before it stages them.
#[derive(Clone, Copy, Debug)]
enum Locks {
    /// The head only, by `get_for_update`; the version is written expected absent, as the kernel writes it ([`stage`]),
    /// so (D37 cut 3) it is an unlocked insert that TiKV checks at prewrite.
    Head,
    /// The head, then the version, each by its own `get_for_update` (the kernel's publication before D37's lock batch).
    PerKey,
    /// Both in one `lock_ahead` request, head first, then the same two `get_for_update` calls (the kernel's
    /// publication since the lock batch); they are answered from the batch.
    Ahead,
    /// [`Locks::Ahead`] after a `Guard::NoWriterLock` on the object, the kernel's publication order (`fenced_bucket`
    /// declares the guard before `lock_ahead`): [`publish_guarded`].
    Guarded,
}

/// [`publish`] with the head and version locked as `locks` says. The version must be absent and the head at the
/// revision read; the commit writes the head, the version and the marker.
async fn publish_locked(
    auth: &TikvAuthority,
    s: &MetadataScope,
    bucket: BucketId,
    k: &str,
    g: &InternalGenerationId,
    commit: &[u8; 16],
    locks: Locks,
) -> Result<CommitOutcome, MdError> {
    if matches!(locks, Locks::Guarded) {
        return publish_guarded(auth, s, bucket, k, g, commit, None).await;
    }
    if matches!(locks, Locks::Head) {
        let t = stage(auth, s, bucket, k, g, commit).await?;
        return t.commit(Some(marker(commit, bucket, k, g)?)).await;
    }
    let mut t = auth.begin(s, TxnOptions::publication(s.deadline())).await?;
    let ok = || key(k).map_err(|_| md_malformed());
    let hk = ObjectHeadKey { bucket, key: ok()? };
    let vk = ObjectVersionKey {
        bucket,
        key: ok()?,
        generation: *g,
    };
    let read = async {
        if matches!(locks, Locks::Ahead) {
            t.lock_ahead(&[&hk, &vk]).await?;
        }
        let cur: Option<Versioned<ObjectHead>> = t.get_for_update(&hk).await?;
        let existing: Option<Versioned<ObjectVersion>> = t.get_for_update(&vk).await?;
        if existing.is_some() {
            return Err(md_malformed());
        }
        let base = cur.as_ref().map(|h| h.revision);
        let seq = cur.as_ref().map_or(1, |h| h.record.last_version_seq + 1);
        t.put(&vk, &version(g, seq, commit))?;
        t.put_if_revision(&hk, &head(g, seq, base.map_or(1, |r| r + 1), commit), base)
    }
    .await;
    if let Err(e) = read {
        let _ = t.rollback().await;
        return Err(e);
    }
    t.commit(Some(marker(commit, bucket, k, g)?)).await
}

/// The kernel's publication order (D37 cut 4): `Guard::NoWriterLock` on the object, then one `lock_ahead` of the head
/// and version, the head read from the batch, the version written expected absent and the head at the next revision
/// (`expected` = the head revision this writer read; `None` uses the one it reads now), committed with the marker.
async fn publish_guarded(
    auth: &TikvAuthority,
    s: &MetadataScope,
    bucket: BucketId,
    k: &str,
    g: &InternalGenerationId,
    commit: &[u8; 16],
    expected: Option<Option<u64>>,
) -> Result<CommitOutcome, MdError> {
    let mut t = auth.begin(s, TxnOptions::publication(s.deadline())).await?;
    let ok = || key(k).map_err(|_| md_malformed());
    let staged = async {
        t.guard(Guard::NoWriterLock { bucket, key: ok()? }).await?;
        let hk = ObjectHeadKey { bucket, key: ok()? };
        let vk = ObjectVersionKey {
            bucket,
            key: ok()?,
            generation: *g,
        };
        t.lock_ahead(&[&hk, &vk]).await?;
        let cur: Option<Versioned<ObjectHead>> = t.get_for_update(&hk).await?;
        let base = expected.unwrap_or(cur.as_ref().map(|h| h.revision));
        let seq = cur.as_ref().map_or(1, |h| h.record.last_version_seq + 1);
        t.put_if_revision(&vk, &version(g, seq, commit), None)?;
        t.put_if_revision(&hk, &head(g, seq, base.map_or(1, |r| r + 1), commit), base)
    }
    .await;
    if let Err(e) = staged {
        let _ = t.rollback().await;
        return Err(e);
    }
    t.commit(Some(marker(commit, bucket, k, g)?)).await
}

/// S22 (D37 cut 4, the writer-lock guard locked ahead). DENY: two publications of one object that both expected it
/// absent, each declaring `Guard::NoWriterLock` before its `lock_ahead` (the kernel's order), race: exactly one
/// commits, the other is `MD_CONFLICT` (it waited on the winner's locks and read its head), and the object resolves to
/// the winner. DENY: a writer-lock record at the object's lock key refuses a guarded publication with
/// `ERR_FEATURE_DISABLED` (the absence check still runs, on the value `lock_ahead` read) and nothing resolves. ALLOW:
/// with the record removed, the same publication commits.
async fn s22_writer_lock_ahead(
    auth: &TikvAuthority,
    raw: &TransactionClient,
    s: &MetadataScope,
    bucket: BucketId,
) -> Result<(), String> {
    let (ga, gb) = (generation(0x31)?, generation(0x32)?);
    let (ca, cb) = (run_bytes(0x3F)?, run_bytes(0x41)?);
    let mut got = join_all(vec![
        publish_guarded(auth, s, bucket, "s22-race", &ga, &ca, Some(None)),
        publish_guarded(auth, s, bucket, "s22-race", &gb, &cb, Some(None)),
    ])
    .await
    .into_iter();
    let (wg, lr) = match (got.next(), got.next()) {
        (Some(Ok(_)), Some(r)) => (ga, r),
        (Some(r), Some(Ok(_))) => (gb, r),
        (a, b) => {
            return Err(format!(
                "neither writer committed: {:?} {:?}",
                a.map(|r| r.map_err(|e| e.code())),
                b.map(|r| r.map_err(|e| e.code()))
            ));
        }
    };
    conflicted(lr, "the second writer of one object")?;
    same(
        resolve(auth, s, bucket, "s22-race").await?,
        &wg,
        "race winner resolve",
    )?;
    // DENY: a writer-lock record at the object's lock key (planted raw, so it does not decode: S4.6 keeps the MD class
    // of an undecodable lock record, never a lock answer)
    let lk = WriterLockKey {
        bucket,
        key: key("s22-locked")?,
    }
    .encode(s)
    .map_err(|e| format!("lock key: {:?}", e.code()))?;
    raw_write(raw, lk.clone(), Some(vec![0x4D, 0x44])).await?;
    let (gl, cl) = (generation(0x42)?, run_bytes(0x44)?);
    match publish_guarded(auth, s, bucket, "s22-locked", &gl, &cl, None).await {
        Err(e) if e.code() == nv_stx_errors::md::MD_VALUE_MALFORMED => {}
        other => {
            return Err(format!(
                "a writer-lock record did not refuse the publication: {:?}",
                other.map_err(|e| e.code())
            ));
        }
    }
    unresolved(auth, s, bucket, "s22-locked").await?;
    // ALLOW: the record removed, the same publication commits
    raw_write(raw, lk, None).await?;
    step_ok(
        publish_guarded(auth, s, bucket, "s22-locked", &gl, &cl, None).await,
        "the publication after the record is removed",
    )?;
    same(
        resolve(auth, s, bucket, "s22-locked").await?,
        &gl,
        "s22-locked resolve",
    )
}

/// The kernel's publication order since D37 cut 5a (object-io `attempt`): `Guard::NoWriterLock`, then one
/// `get_fenced_lock_ahead` (the fenced BucketRecord read on a snapshot at the transaction's start timestamp, concurrently
/// with the lock request of the head and version), the bucket refused unless `Active` as object-io's
/// `bucket_accepts_writes` refuses it (`ERR_CONCEALED_NOT_FOUND`), then the head read from the batch. Any refusal rolls
/// the transaction back, as the kernel's publish loop does after every failed attempt.
#[cfg(feature = "test-doubles")]
#[allow(clippy::too_many_arguments)]
async fn publish_fenced(
    auth: &TikvAuthority,
    s: &MetadataScope,
    bucket: BucketId,
    k: &str,
    g: &InternalGenerationId,
    commit: &[u8; 16],
    epoch: NamespaceEpoch,
    expected: Option<Option<u64>>,
) -> Result<CommitOutcome, MdError> {
    let mut t = auth.begin(s, TxnOptions::publication(s.deadline())).await?;
    let ok = || key(k).map_err(|_| md_malformed());
    let staged = async {
        t.guard(Guard::NoWriterLock { bucket, key: ok()? }).await?;
        let hk = ObjectHeadKey { bucket, key: ok()? };
        let vk = ObjectVersionKey {
            bucket,
            key: ok()?,
            generation: *g,
        };
        let b: Option<Versioned<BucketRecord>> = t
            .get_fenced_lock_ahead(&BucketRecordKey { bucket }, epoch, &[&hk, &vk])
            .await?;
        if b.is_some_and(|b| b.record.state != BucketState::Active as i32) {
            return Err(nv_stx_errors::NvStxError::builder(err::ERR_CONCEALED_NOT_FOUND).build());
        }
        let cur: Option<Versioned<ObjectHead>> = t.get_for_update(&hk).await?;
        let base = expected.unwrap_or(cur.as_ref().map(|h| h.revision));
        let seq = cur.as_ref().map_or(1, |h| h.record.last_version_seq + 1);
        t.put_if_revision(&vk, &version(g, seq, commit), None)?;
        t.put_if_revision(&hk, &head(g, seq, base.map_or(1, |r| r + 1), commit), base)
    }
    .await;
    if let Err(e) = staged {
        let _ = t.rollback().await;
        return Err(e);
    }
    t.commit(Some(marker(commit, bucket, k, g)?)).await
}

/// S23 (D37 cut 5a, the fenced read beside the lock request), in the run's own namespace `0x23` with its NamespaceFence
/// at epoch 2 and its BucketRecord `Active`. ALLOW: a publication commits and resolves. DENY: two publications of one
/// object that both expected it absent race and exactly one commits (the read beside the lock request still takes the
/// locks). DENY: admitted under epoch 1, the fence refuses the publication with `LK_NAMESPACE_EPOCH_STALE`; the bucket
/// rewritten `Deleting` refuses it with `ERR_CONCEALED_NOT_FOUND`. After each refusal nothing resolves, and its locks
/// were rolled back: the next writer of the same keys commits at once (well under TiKV's 1 s lock wait).
#[cfg(feature = "test-doubles")]
async fn s23_fenced_read_with_locks(
    auth: &TikvAuthority,
    raw: &TransactionClient,
) -> Result<(), String> {
    use nv_stx_metadata::authority::NamespaceFenceKey;
    use nv_stx_metadata::records::namespace_fence::NamespaceFence;
    let (s, owner) = (scope(1, 0x23)?, ns_scope(1, 0x23)?);
    let bucket = ids(BucketId::from_bytes([0x23; 16]), "bucket")?;
    let epoch = |e| NamespaceEpoch::new(e).ok_or_else(|| format!("epoch {e}"));
    let (e1, e2) = (epoch(1)?, epoch(2)?);
    let code = |e: MdError| format!("key: {:?}", e.code());
    put_owned(
        raw,
        &owner,
        NamespaceFenceKey.encode(&s).map_err(code)?,
        &NamespaceFence::active(2),
    )
    .await?;
    let context = BucketContext {
        bucket,
        bucket_generation: BucketGeneration::new(5).ok_or("bucket generation")?,
        pipeline_generation: PipelineGeneration::new(2).ok_or("pipeline generation")?,
        deduplication: Selection::None,
        compression: Selection::None,
        encryption: BucketEncryptionSummary {
            id: ids(BucketEncryptionProfileId::from_bytes([0x0E; 16]), "profile")?,
            mode: EncryptionSummary::None,
            security_domain: ids(SecurityDomainId::from_bytes([0x0C; 16]), "domain")?,
        },
    }
    .to_cbe_vec();
    let record = |state: BucketState| BucketRecord {
        bucket_id: bucket.as_bytes().to_vec(),
        name: b"s23".to_vec(),
        owner_principal: vec![0x50; 16],
        created_at_ns: 1,
        versioning: Versioning::Enabled as i32,
        encryption_profile: vec![0x0E; 16],
        pipeline_generation: 2,
        bucket_policy_generation: 7,
        state: state as i32,
        context: context.clone(),
        provider_attachment: Vec::new(),
        folders_ever: false,
        require_whole_sha256: false,
    };
    let bk = BucketRecordKey { bucket }.encode(&s).map_err(code)?;
    put_owned(raw, &owner, bk.clone(), &record(BucketState::Active)).await?;
    // ALLOW
    let (g0, c0) = (generation(0x51)?, run_bytes(0x52)?);
    step_ok(
        publish_fenced(auth, &s, bucket, "s23-ok", &g0, &c0, e2, None).await,
        "the fenced publication",
    )?;
    same(
        resolve(auth, &s, bucket, "s23-ok").await?,
        &g0,
        "s23-ok resolve",
    )?;
    // DENY: the race
    let (ga, gb) = (generation(0x53)?, generation(0x54)?);
    let (ca, cb) = (run_bytes(0x55)?, run_bytes(0x56)?);
    let mut got = join_all(vec![
        publish_fenced(auth, &s, bucket, "s23-race", &ga, &ca, e2, Some(None)),
        publish_fenced(auth, &s, bucket, "s23-race", &gb, &cb, e2, Some(None)),
    ])
    .await
    .into_iter();
    let (wg, lr) = match (got.next(), got.next()) {
        (Some(Ok(_)), Some(r)) => (ga, r),
        (Some(r), Some(Ok(_))) => (gb, r),
        (a, b) => {
            return Err(format!(
                "neither writer committed: {:?} {:?}",
                a.map(|r| r.map_err(|e| e.code())),
                b.map(|r| r.map_err(|e| e.code()))
            ));
        }
    };
    conflicted(lr, "the second fenced writer of one object")?;
    same(
        resolve(auth, &s, bucket, "s23-race").await?,
        &wg,
        "s23-race resolve",
    )?;
    // DENY: a stale epoch, then a Deleting bucket; each refusal's locks rolled back
    let stale = nv_stx_errors::lk::LK_NAMESPACE_EPOCH_STALE;
    s23_refused(auth, &s, bucket, "s23-stale", 0x57, stale, e1).await?;
    put_owned(raw, &owner, bk, &record(BucketState::Deleting)).await?;
    s23_refused(
        auth,
        &s,
        bucket,
        "s23-deleting",
        0x59,
        err::ERR_CONCEALED_NOT_FOUND,
        e2,
    )
    .await
}

/// S23's refusal arm: the fenced publication of `k` at epoch `at` is refused with `want` and nothing resolves; then the
/// next writer of the same keys (the head and this generation's version) commits at once, so the refused attempt's
/// locks were rolled back.
#[cfg(feature = "test-doubles")]
async fn s23_refused(
    auth: &TikvAuthority,
    s: &MetadataScope,
    bucket: BucketId,
    k: &str,
    gt: u8,
    want: ErrorCode,
    at: NamespaceEpoch,
) -> Result<(), String> {
    let (g, c) = (generation(gt)?, run_bytes(gt.wrapping_add(1))?);
    match publish_fenced(auth, s, bucket, k, &g, &c, at, None).await {
        Err(e) if e.code() == want => {}
        other => {
            return Err(format!(
                "{k}: want {want:?}, got {:?}",
                other.map_err(|e| e.code())
            ));
        }
    }
    unresolved(auth, s, bucket, k).await?;
    let t0 = Instant::now();
    step_ok(
        publish_guarded(auth, s, bucket, k, &g, &c, None).await,
        "the writer after a refusal",
    )?;
    let waited = t0.elapsed();
    if waited >= Duration::from_millis(500) {
        return Err(format!(
            "{k}: the writer after the refusal took {waited:?}: a lock was left behind"
        ));
    }
    same(resolve(auth, s, bucket, k).await?, &g, "after the refusal")
}

/// The vendored client's async-commit test hooks (patch 0006; `test-doubles` builds only), all off again on drop, so a
/// failing step never leaves a switch on for a later scenario.
#[cfg(feature = "test-doubles")]
struct AsyncHooks;

#[cfg(feature = "test-doubles")]
impl AsyncHooks {
    fn set(stop: bool, undetermined: bool, fallback: bool, upstream: bool) {
        use std::sync::atomic::Ordering::Relaxed;
        use tikv_client::nvstx_hooks::switches as h;
        h::STOP_AFTER_PREWRITE.store(stop, Relaxed);
        h::UNDETERMINED_AFTER_PREWRITE.store(undetermined, Relaxed);
        h::FORCE_FALLBACK.store(fallback, Relaxed);
        h::UPSTREAM_RESOLVER.store(upstream, Relaxed);
    }

    /// The partial-prewrite hooks: only the primary prewritten, or the shards without it falling back.
    fn partial(primary_only: bool, mixed: bool) {
        use std::sync::atomic::Ordering::Relaxed;
        use tikv_client::nvstx_hooks::switches as h;
        h::PREWRITE_PRIMARY_ONLY.store(primary_only, Relaxed);
        h::MIXED_FALLBACK.store(mixed, Relaxed);
    }

    /// (async-commit locks the read path met still locked, of which it resolved)
    fn counts() -> (u64, u64) {
        use std::sync::atomic::Ordering::Relaxed;
        use tikv_client::nvstx_hooks::switches as h;
        (
            h::ASYNC_LOCKS_MET.load(Relaxed),
            h::ASYNC_LOCKS_RESOLVED.load(Relaxed),
        )
    }
}

#[cfg(feature = "test-doubles")]
impl Drop for AsyncHooks {
    fn drop(&mut self) {
        Self::set(false, false, false, false);
        Self::partial(false, false);
    }
}

/// Reads `k` every 100 ms while it is refused with `MD_CONFLICT` (a live lock), for at most `cap`: the answer, how long
/// readers were held off and how many reads were refused.
#[cfg(feature = "test-doubles")]
async fn read_through_locks(
    auth: &TikvAuthority,
    s: &MetadataScope,
    bucket: BucketId,
    k: &str,
    cap: Duration,
) -> Result<(Result<[u8; 16], MdError>, Duration, u32), String> {
    let t0 = Instant::now();
    let mut refused = 0u32;
    loop {
        match resolve(auth, s, bucket, k).await? {
            Err(e) if e.code() == md::MD_CONFLICT && t0.elapsed() < cap => {
                refused += 1;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            other => return Ok((other, t0.elapsed(), refused)),
        }
    }
}

/// S27 (D37 (A), async commit, vendored patch 0006; XO GO of 8 November 2026). Runs after S18's split, so a
/// publication's write set spans two regions and is not one-phase. Each step takes a fresh scope from `fresh` (the
/// crash cases wait out a lock TTL, longer than one scope's deadline).
/// - Async commit: 1 PD timestamp per publication (begin only: no commit timestamp), resolves at once.
/// - Forced fallback (`max_commit_ts` = start + 1, so every region answers `min_commit_ts` 0): 2 timestamps (2PC),
///   commit timestamp above a timestamp taken before the publication, never 0; resolves; marker `Committed`.
/// - Deny half (the upstream read-path resolver, test hook): a client that dies after its async prewrite leaves a key
///   readers are still refused at the 25 s cap; the resolver met live async-commit locks and resolved none.
/// - Allow half: with patch 0006's resolver the same key resolves to the dead client's publication within 5 s, and its
///   marker is `Committed`.
/// - A second dead client, and a client whose async prewrite answer is lost (test hook): that publish reports
///   `MD_AMBIGUOUS_COMMIT` carrying its `CommitId`; readers of both keys are held off for at most the 20 s
///   pessimistic-lock TTL (cap 30 s), then both resolve as committed, and the lost answer's marker, read by its
///   `CommitId`, is `Committed` (INV-MD-60).
/// - Review H1/M1: a client that dies after prewriting only its primary (the secondaries never prewritten), and one
///   that dies after a mixed prewrite (the primary's region accepted async commit, the other fell back): readers roll
///   both back within the lock TTL (absent), and neither marker reads `Committed` (never a half-published object).
/// - Two writers of one object race: exactly one commits, the other `MD_CONFLICT`.
#[cfg(feature = "test-doubles")]
async fn s27_async_commit(
    auth: &TikvAuthority,
    fresh: &dyn Fn() -> Result<MetadataScope, String>,
    bucket: BucketId,
    probe: &ServerProbe<'_>,
) -> Result<(), String> {
    let _reset = AsyncHooks;
    let mut report = Vec::new();
    let s = &fresh()?;
    for (k, g) in
        publish_tso_min(auth, s, bucket, probe, "s27-async", 0xD1, 1.0, Locks::Ahead).await?
    {
        same(resolve(auth, s, bucket, &k).await?, &g, "async resolve")?;
    }
    report.push("async: 1 TSO, resolves".to_owned());

    AsyncHooks::set(false, false, true, false);
    for (k, g) in publish_tso_min(
        auth,
        s,
        bucket,
        probe,
        "s27-fallback",
        0xD7,
        2.0,
        Locks::Ahead,
    )
    .await?
    {
        same(resolve(auth, s, bucket, &k).await?, &g, "fallback resolve")?;
    }
    // the floor: an async publication's commit timestamp just before (TSO-ordered, no wall clock); the fallback's
    // commit timestamp is a fresh PD timestamp taken after it, so never below it and never 0 (the commit the unpatched
    // client made on a fallback)
    AsyncHooks::set(false, false, false, false);
    let (gl, cl) = (generation(0xD8)?, run_bytes(0xD9)?);
    let floor = match publish_locked(auth, s, bucket, "s27-floor", &gl, &cl, Locks::Ahead).await {
        Ok(CommitOutcome::Committed { commit_ts }) if commit_ts > 0 => commit_ts,
        other => {
            return Err(format!(
                "floor publication: {:?}",
                other.map_err(|e| e.code())
            ));
        }
    };
    AsyncHooks::set(false, false, true, false);
    let (gf, cf) = (generation(0xDA)?, run_bytes(0xDB)?);
    let out = publish_locked(auth, s, bucket, "s27-fallback-ts", &gf, &cf, Locks::Ahead).await;
    AsyncHooks::set(false, false, false, false);
    match out {
        Ok(CommitOutcome::Committed { commit_ts }) if commit_ts > 0 && commit_ts >= floor => {}
        other => {
            return Err(format!(
                "forced fallback: {:?}, want a commit timestamp at or above {floor}",
                other.map_err(|e| e.code())
            ));
        }
    }
    same(
        resolve(auth, s, bucket, "s27-fallback-ts").await?,
        &gf,
        "fallback ts resolve",
    )?;
    committed_marker(auth, s, (bucket, "s27-fallback-ts"), &cf, "forced fallback").await?;
    report.push(
        "forced fallback: 2 TSO (2PC), commit ts above the start, resolves, marker Committed"
            .to_owned(),
    );

    // deny half: the upstream resolver keeps the dead client's expired async-commit locks live
    let s = &fresh()?;
    let (gd, cd) = (generation(0xDD)?, run_bytes(0xDE)?);
    AsyncHooks::set(true, false, false, true);
    let died = publish_locked(auth, s, bucket, "s27-died", &gd, &cd, Locks::Ahead).await;
    AsyncHooks::set(false, false, false, true);
    step_ok(
        died,
        "the publication whose client died after its async prewrite",
    )?;
    let (met0, res0) = AsyncHooks::counts();
    let (r, held, refused) =
        read_through_locks(auth, s, bucket, "s27-died", Duration::from_secs(25)).await?;
    let (met1, res1) = AsyncHooks::counts();
    match r {
        Err(e) if e.code() == md::MD_CONFLICT => {}
        other => {
            return Err(format!(
                "deny half: the upstream resolver answered {:?} after {:.1} s, want still refused",
                other.map_err(|e| e.code()),
                held.as_secs_f64()
            ));
        }
    }
    if met1 == met0 || res1 != res0 {
        return Err(format!(
            "deny half: the resolver met {} live async-commit locks and resolved {}, want some and none",
            met1 - met0,
            res1 - res0
        ));
    }
    report.push(format!(
        "deny (upstream resolver): still refused after {:.1} s ({refused} reads), {} live async-commit locks met, 0 resolved",
        held.as_secs_f64(),
        met1 - met0
    ));
    // allow half, the same key: patch 0006's resolver decides through the secondaries
    AsyncHooks::set(false, false, false, false);
    let (r, held, _) =
        read_through_locks(auth, s, bucket, "s27-died", Duration::from_secs(5)).await?;
    same(r, &gd, "allow half: the dead client's key")?;
    let (_, res2) = AsyncHooks::counts();
    if res2 == res1 {
        return Err("allow half: resolved without the async-commit resolver".into());
    }
    committed_marker(
        auth,
        s,
        (bucket, "s27-died"),
        &cd,
        "the dead client's publication",
    )
    .await?;
    report.push(format!(
        "allow (patch 0006 resolver): the same key resolves in {:.2} s, committed, marker Committed",
        held.as_secs_f64()
    ));

    // a second dead client and a lost prewrite answer, read together: held off at most the lock TTL
    let s = &fresh()?;
    let (g2, c2) = (generation(0xE1)?, run_bytes(0xE2)?);
    let (g3, c3) = (generation(0xE3)?, run_bytes(0xE4)?);
    AsyncHooks::set(true, false, false, false);
    let died = publish_locked(auth, s, bucket, "s27-died-2", &g2, &c2, Locks::Ahead).await;
    AsyncHooks::set(false, true, false, false);
    let lost = publish_locked(auth, s, bucket, "s27-lost", &g3, &c3, Locks::Ahead).await;
    AsyncHooks::set(false, false, false, false);
    step_ok(died, "the second dead client's publication")?;
    let want = u128::from_be_bytes(c3);
    match &lost {
        Err(e)
            if e.code() == md::MD_AMBIGUOUS_COMMIT
                && matches!(e.reconcile(), Some(nv_stx_errors::ReconcileRef::Commit { commit_id }) if *commit_id == want) =>
            {}
        other => {
            return Err(format!(
                "lost prewrite answer: {:?}, want MD_AMBIGUOUS_COMMIT with its CommitId",
                other
                    .as_ref()
                    .map_err(|e| (e.code(), e.reconcile().cloned()))
            ));
        }
    }
    let cap = Duration::from_secs(30);
    let mut both = join_all(vec![
        read_through_locks(auth, s, bucket, "s27-died-2", cap),
        read_through_locks(auth, s, bucket, "s27-lost", cap),
    ])
    .await
    .into_iter();
    let (Some(a), Some(b)) = (both.next(), both.next()) else {
        return Err("the two readers did not both answer".into());
    };
    let ((ra, ha, _), (rb, hb, _)) = (a?, b?);
    same(ra, &g2, "the second dead client's key")?;
    same(rb, &g3, "the lost answer's key")?;
    committed_marker(
        auth,
        s,
        (bucket, "s27-died-2"),
        &c2,
        "the second dead client's publication",
    )
    .await?;
    committed_marker(
        auth,
        s,
        (bucket, "s27-lost"),
        &c3,
        "the lost answer's publication, by its CommitId",
    )
    .await?;
    report.push(format!(
        "dead client and lost answer: readers held off {:.1} s and {:.1} s, both committed; the lost answer was \
         MD_AMBIGUOUS_COMMIT with its CommitId and reconciles Committed",
        ha.as_secs_f64(),
        hb.as_secs_f64()
    ));

    // review H1: the client dies after only its primary was prewritten (async), so the secondaries hold at most a
    // pessimistic lock; review M1: the client dies after a mixed prewrite (the primary's region accepted async commit,
    // the other region fell back). Readers must roll both back (the old state: absent) within the lock TTL, and
    // neither marker may read Committed
    let s = &fresh()?;
    let (gm, cm) = (generation(0xE9)?, run_bytes(0xEA)?);
    let (gx, cx) = (generation(0xEB)?, run_bytes(0xEC)?);
    AsyncHooks::set(true, false, false, false);
    AsyncHooks::partial(true, false);
    let missing = publish_locked(auth, s, bucket, "s27-missing", &gm, &cm, Locks::Ahead).await;
    AsyncHooks::partial(false, true);
    let mixed = publish_locked(auth, s, bucket, "s27-mixed", &gx, &cx, Locks::Ahead).await;
    AsyncHooks::partial(false, false);
    AsyncHooks::set(false, false, false, false);
    step_ok(missing, "the publication that prewrote only its primary")?;
    step_ok(
        mixed,
        "the publication with a mixed accept/fallback prewrite",
    )?;
    let mut both = join_all(vec![
        read_through_locks(auth, s, bucket, "s27-missing", cap),
        read_through_locks(auth, s, bucket, "s27-mixed", cap),
    ])
    .await
    .into_iter();
    let (Some(a), Some(b)) = (both.next(), both.next()) else {
        return Err("the two readers did not both answer".into());
    };
    let ((ra, ha, _), (rb, hb, _)) = (a?, b?);
    for (r, what) in [
        (ra, "missing secondary (review H1)"),
        (rb, "mixed accept/fallback (review M1)"),
    ] {
        match r {
            Err(e) if e.code() == err::ERR_CONCEALED_NOT_FOUND => {}
            other => {
                return Err(format!(
                    "{what}: a reader got {:?}, want the transaction rolled back (absent)",
                    other.map_err(|e| e.code())
                ));
            }
        }
    }
    for (k, c, what) in [
        ("s27-missing", &cm, "missing secondary"),
        ("s27-mixed", &cx, "mixed accept/fallback"),
    ] {
        if let Some(m) = stored_marker(auth, s, bucket, k, c).await?
            && m.outcome == MarkerOutcome::Committed as i32
        {
            return Err(format!("{what}: marker Committed after a rollback"));
        }
    }
    report.push(format!(
        "missing secondary + dead client: rolled back after {:.1} s, absent; mixed accept/fallback + dead client: \
         rolled back after {:.1} s, absent; neither marker Committed",
        ha.as_secs_f64(),
        hb.as_secs_f64()
    ));

    // two writers of one object
    let (ga, gb) = (generation(0xE5)?, generation(0xE6)?);
    let (ca, cb) = (run_bytes(0xE7)?, run_bytes(0xE8)?);
    let mut got = join_all(vec![
        publish_guarded(auth, s, bucket, "s27-race", &ga, &ca, Some(None)),
        publish_guarded(auth, s, bucket, "s27-race", &gb, &cb, Some(None)),
    ])
    .await
    .into_iter();
    let (wg, lr) = match (got.next(), got.next()) {
        (Some(Ok(_)), Some(r)) => (ga, r),
        (Some(r), Some(Ok(_))) => (gb, r),
        (a, b) => {
            return Err(format!(
                "neither async writer committed: {:?} {:?}",
                a.map(|r| r.map_err(|e| e.code())),
                b.map(|r| r.map_err(|e| e.code()))
            ));
        }
    };
    conflicted(lr, "the second async writer of one object")?;
    same(
        resolve(auth, s, bucket, "s27-race").await?,
        &wg,
        "race resolve",
    )?;
    report.push("race: one commits, the other MD_CONFLICT".to_owned());
    eprintln!("tikv-pd-fit: s27 {}", report.join("; "));
    Ok(())
}

/// The marker of `commit` of object `k` is stored and `Committed`.
#[cfg(feature = "test-doubles")]
async fn committed_marker(
    auth: &TikvAuthority,
    s: &MetadataScope,
    (bucket, k): (BucketId, &str),
    commit: &[u8; 16],
    what: &str,
) -> Result<(), String> {
    match stored_marker(auth, s, bucket, k, commit).await? {
        Some(m) if m.outcome == MarkerOutcome::Committed as i32 => Ok(()),
        other => Err(format!("{what}: marker {other:?}, want Committed")),
    }
}

/// S35 (the 7 November 2026 PUT 503, "commit conflicted after bounded retries" on distinct keys): 32 publications of
/// distinct keys in one bucket race in the kernel's order (`Guard::NoWriterLock`, one `lock_ahead` of head and
/// version, then the T1 audit event through `emit_all`), every one into the same outbox partition, so all 32 lock one
/// shared partition head last (the worst case of SHA-256(bucket ‖ key) mod P). Each runs ONCE, with no whole-
/// transaction retry, as a PUT's first attempt. ALLOW: all 32 commit and resolve, and the partition holds 32 events
/// at consecutive orders: a waiter that loses the head to a committed writer takes its lock again in place
/// (PessimisticRetry, `LOCK_RETRIES`) instead of failing the transaction as `MD_CONFLICT`. DENY: none is lost, and no
/// two share an order.
/// S41 (S6.28 step 2, region locality): with heads in their object group (metadata layout 4) a publication writes its
/// head at the object group's head key and nothing at the head family's, and every head reader returns what layout 3
/// returns. One namespace (`0x41`), two buckets drawn for the run: `plain` through `auth` (layout 3), `grouped`
/// through a second authority on layout 4, the same objects published into each.
/// 1. Placement: each grouped head is stored at the codec's own group key `ObjectGroup(bucket, key, 0x10)` and absent at
///    its `0x10` key; each plain head is at its `0x10` key.
/// 2. Point reads: a second publication of one grouped key reads its head (`get_for_update`) and moves it to seq 2.
/// 3. LIST, both readers: storage's `heads_after` (from the start, after a key, page size 2) and the LB adapter's
///    snapshot scan of a `HeadScan` prefix range give the same object keys in the same order in both layouts.
async fn s41_head_in_group(auth: &TikvAuthority, raw: &TransactionClient) -> Result<(), String> {
    use nv_stx_cp_019_tikv_metadata::head_place::Placement as HeadPlacement;
    use nv_stx_cp_019_tikv_metadata::lb_adapter::{PolicySnapshot as _, PolicyStateStore as _};
    use nv_stx_metadata::list::HeadScan;
    use nv_stx_types::scope::NamespaceScope;
    const KEYS: [&str; 6] = ["a", "a/b", "ab", "b", "s41-\u{e9}", "z"];
    let grouped_auth = TikvAuthority::new(raw.clone());
    grouped_auth.set_placement(HeadPlacement::HEADS_GROUPED);
    let s = scope(1, 0x41)?;
    let ns = NamespaceScope {
        tenant: s.tenant_id().ok_or("tenant")?,
        namespace: s.namespace_id().ok_or("namespace")?,
    };
    let plain = ids(BucketId::from_bytes(run_bytes(0xB4)?), "bucket")?;
    let grouped = ids(BucketId::from_bytes(run_bytes(0xB5)?), "bucket")?;
    for (i, k) in (0u8..).zip(KEYS) {
        for (a, b, tag) in [(auth, plain, 0x70 + i), (&grouped_auth, grouped, 0x80 + i)] {
            match publish(a, &s, b, k, &generation(tag)?, &run_bytes(tag)?, None).await {
                Ok(CommitOutcome::Committed { .. }) => {}
                other => return Err(format!("publish {k}: {other:?}")),
            }
        }
    }
    // 1. where each head is stored
    for k in KEYS {
        let logical = |b: BucketId| {
            ObjectHeadKey {
                bucket: b,
                key: key(k)?,
            }
            .encode(&s)
            .map_err(|e| format!("{k}: {:?}", e.code()))
        };
        let group_key = KeyBuf::object_group(
            ns.tenant.as_bytes(),
            ns.namespace.as_bytes(),
            grouped.as_bytes(),
            k.as_bytes(),
            0x10,
        )
        .map_err(|e| format!("{k}: {e:?}"))?
        .as_bytes()
        .to_vec();
        if !s34_raw_has(raw, group_key).await? || s34_raw_has(raw, logical(grouped)?).await? {
            return Err(format!(
                "{k}: the grouped head is not at its group key alone"
            ));
        }
        if !s34_raw_has(raw, logical(plain)?).await? {
            return Err(format!("{k}: the plain head is not at its 0x10 key"));
        }
    }
    // 2. a point read of a grouped head: the second publication reads seq 1 and writes seq 2
    match publish(
        &grouped_auth,
        &s,
        grouped,
        "ab",
        &generation(0x8F)?,
        &run_bytes(0x8F)?,
        None,
    )
    .await
    {
        Ok(CommitOutcome::Committed { .. }) => {}
        other => return Err(format!("republish ab: {other:?}")),
    }
    // 3. the LIST readers
    async fn heads(
        a: &TikvAuthority,
        s: &MetadataScope,
        b: BucketId,
        after: Option<&str>,
        limit: u32,
    ) -> Result<Vec<(Vec<u8>, u64)>, String> {
        let mut t = a
            .begin(s, TxnOptions::publication(s.deadline()))
            .await
            .map_err(|e| format!("begin: {:?}", e.code()))?;
        let got = t
            .heads_after(b, after.map(|x| x.as_bytes().to_vec()), limit)
            .await;
        let _ = t.rollback().await;
        let got = got.map_err(|e| format!("heads_after: {:?}", e.code()))?;
        Ok(got
            .into_iter()
            .map(|(k, h)| (k.key.as_bytes().to_vec(), h.last_version_seq))
            .collect())
    }
    let all = heads(&grouped_auth, &s, grouped, None, 256).await?;
    let mut want: Vec<Vec<u8>> = KEYS.iter().map(|k| k.as_bytes().to_vec()).collect();
    want.sort();
    if all.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>() != want {
        return Err(format!("grouped heads_after: {all:?}"));
    }
    if all
        .iter()
        .any(|(k, seq)| *seq != if k.as_slice() == b"ab" { 2 } else { 1 })
    {
        return Err(format!("grouped head seqs: {all:?}"));
    }
    for (after, limit) in [
        (None, 256),
        (Some("a"), 256),
        (Some("a"), 2),
        (Some("ab"), 1),
        (Some("z"), 5),
    ] {
        let p: Vec<_> = heads(auth, &s, plain, after, limit)
            .await?
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        let g: Vec<_> = heads(&grouped_auth, &s, grouped, after, limit)
            .await?
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        if p != g {
            return Err(format!(
                "heads_after {after:?} {limit}: plain {p:?} grouped {g:?}"
            ));
        }
    }
    for (prefix, limit) in [("", 256), ("a", 256), ("a", 2), ("s41", 5), ("y", 5)] {
        let mut pages = Vec::new();
        for (a, b) in [(auth, plain), (&grouped_auth, grouped)] {
            let scan = HeadScan::new(&ns, &b).map_err(|e| format!("scan: {:?}", e.code()))?;
            let r = scan
                .range(prefix.as_bytes())
                .map_err(|e| format!("range: {:?}", e.code()))?;
            let mut snap = a
                .snapshot()
                .await
                .map_err(|e| format!("snapshot: {:?}", e.code()))?;
            let rows = snap
                .scan(r.start, r.end, limit)
                .await
                .map_err(|e| format!("snapshot scan: {:?}", e.code()))?;
            let keys: Result<Vec<_>, _> = rows.iter().map(|(k, _)| scan.key_of(k)).collect();
            pages.push(keys.map_err(|e| format!("key_of: {:?}", e.code()))?);
        }
        if pages[0] != pages[1] || (prefix == "a" && limit == 256 && pages[0].len() != 3) {
            return Err(format!("LIST prefix {prefix:?} {limit}: {pages:?}"));
        }
    }
    Ok(())
}

async fn s35_distinct_keys_share_one_outbox_head(
    auth: &TikvAuthority,
    s: &MetadataScope,
    bucket: BucketId,
) -> Result<(), String> {
    use nv_stx_metadata::authority::{OutboxEventDraft, OutboxPartitionHeadKey};
    use nv_stx_metadata::outbox::EventClass;
    use nv_stx_metadata::records::outbox::OutboxPartitionHead;
    const N: u8 = 32;
    const P: u16 = 211;
    let one = |i: u8| async move {
        let k = format!("s35-obj-{i}");
        let (g, commit) = (generation(0x40 + i)?, run_bytes(0x40 + i)?);
        let mut t = auth
            .begin(s, TxnOptions::publication(s.deadline()))
            .await
            .map_err(|e| format!("{k} begin: {:?}", e.code()))?;
        let staged = async {
            t.guard(Guard::NoWriterLock {
                bucket,
                key: key(&k).map_err(|_| md_malformed())?,
            })
            .await?;
            let hk = ObjectHeadKey {
                bucket,
                key: key(&k).map_err(|_| md_malformed())?,
            };
            let vk = ObjectVersionKey {
                bucket,
                key: key(&k).map_err(|_| md_malformed())?,
                generation: g,
            };
            t.lock_ahead(&[&hk, &vk]).await?;
            t.put_if_revision(&vk, &version(&g, 1, &commit), None)?;
            t.put_if_revision(&hk, &head(&g, 1, 1, &commit), None)?;
            let ev = OutboxEventDraft {
                event_id: nv_stx_types::id::OutboxEventId::from_bytes(commit)
                    .map_err(|_| md_malformed())?,
                class: EventClass::AuditRequired,
                partition: P,
                time_ns: 1,
                commit_id: None,
                policy_generation: 4,
                trace_id: None,
                data: vec![i; 8],
            };
            t.emit_all(vec![ev]).await
        }
        .await;
        if let Err(e) = staged {
            let _ = t.rollback().await;
            return Err(format!("{k} stage: {:?}", e.code()));
        }
        t.commit(Some(marker_s(&commit, bucket, &k, &g)?))
            .await
            .map(|_| g)
            .map_err(|e| format!("{k} commit: {:?}", e.code()))
    };
    let got = join_all((0..N).map(one).collect()).await;
    let failed: Vec<&String> = got.iter().filter_map(|r| r.as_ref().err()).collect();
    if !failed.is_empty() {
        return Err(format!(
            "{} of {N} distinct-key publications lost: {failed:?}",
            failed.len()
        ));
    }
    for (i, g) in got.iter().flatten().enumerate() {
        let k = format!("s35-obj-{i}");
        match resolve(auth, s, bucket, &k).await? {
            Ok(r) if &r == g.as_bytes() => {}
            other => return Err(format!("{k} resolved as {other:?}")),
        }
    }
    // the shared head took one consecutive order per publication: 32 events, orders 1..=32, no gap and no repeat
    let mut t = auth
        .begin(s, TxnOptions::publication(s.deadline()))
        .await
        .map_err(|e| format!("head begin: {:?}", e.code()))?;
    let h: Result<Option<Versioned<OutboxPartitionHead>>, MdError> =
        t.get(&OutboxPartitionHeadKey { partition: P }).await;
    let _ = t.rollback().await;
    let next = h
        .map_err(|e| format!("head read: {:?}", e.code()))?
        .map(|h| h.record.next_order);
    if next != Some(u64::from(N) + 1) {
        return Err(format!(
            "partition {P} head next_order {next:?}, not {}",
            u64::from(N) + 1
        ));
    }
    Ok(())
}

/// S26 (D37 cut 5b, the first lock at the start timestamp, vendored patch 0005): a publication whose first lock request
/// meets a write committed to its head after its start timestamp never locks the stale view. TiKV refuses that lock
/// (a PessimisticRetry write conflict) and CP-019's lock batch takes it again under a fresh timestamp, so the head read
/// under the lock is the newer writer's (revision 1, never the start timestamp's absent head), and the publication
/// commits at revision 2 and resolves (no lost update).
async fn s26_first_lock_meets_a_newer_write(
    auth: &TikvAuthority,
    s: &MetadataScope,
    bucket: BucketId,
) -> Result<(), String> {
    let k = "s26";
    let code = |e: MdError| format!("{:?}", e.code());
    let (g1, c1) = (generation(0xC1)?, run_bytes(0xC2)?);
    let (g2, c2) = (generation(0xC3)?, run_bytes(0xC4)?);
    let mut t = auth
        .begin(s, TxnOptions::publication(s.deadline()))
        .await
        .map_err(code)?;
    // another publication of the same key commits after t's start timestamp, before t's first lock
    step_ok(
        publish_locked(auth, s, bucket, k, &g1, &c1, Locks::Ahead).await,
        "the newer writer",
    )?;
    let hk = ObjectHeadKey {
        bucket,
        key: key(k)?,
    };
    let vk = ObjectVersionKey {
        bucket,
        key: key(k)?,
        generation: g2,
    };
    let staged = async {
        t.lock_ahead(&[&hk, &vk]).await?;
        let cur: Option<Versioned<ObjectHead>> = t.get_for_update(&hk).await?;
        let Some(cur) = cur else {
            return Ok(None);
        };
        let seq = cur.record.last_version_seq + 1;
        t.put_if_revision(&vk, &version(&g2, seq, &c2), None)?;
        t.put_if_revision(
            &hk,
            &head(&g2, seq, cur.revision + 1, &c2),
            Some(cur.revision),
        )?;
        Ok::<_, MdError>(Some(cur.revision))
    }
    .await;
    match staged {
        Ok(Some(1)) => {}
        other => {
            let _ = t.rollback().await;
            return Err(format!(
                "the head under the first lock after a newer write: {:?}, want revision 1",
                other.map_err(|e| e.code())
            ));
        }
    }
    step_ok(
        t.commit(Some(marker_s(&c2, bucket, k, &g2)?)).await,
        "commit",
    )?;
    same(resolve(auth, s, bucket, k).await?, &g2, "s26 resolve")?;
    match head_revision(auth, s, bucket, k).await? {
        Some(2) => Ok(()),
        other => Err(format!("s26 head revision {other:?}, want 2")),
    }
}

/// A publication of `g` at `k` with commit `commit`, staged and not committed, in the kernel's write shapes: the head
/// locked by `get_for_update`, the version written expected absent, the head at the next revision (D37 cut 3: the
/// version, like the marker `commit` adds, is an unlocked insert).
async fn stage<'a>(
    auth: &'a TikvAuthority,
    s: &MetadataScope,
    bucket: BucketId,
    k: &str,
    g: &InternalGenerationId,
    commit: &[u8; 16],
) -> Result<<TikvAuthority as MetadataAuthority>::Txn<'a>, MdError> {
    let mut t = auth.begin(s, TxnOptions::publication(s.deadline())).await?;
    let ok = || key(k).map_err(|_| md_malformed());
    let staged = async {
        let hk = ObjectHeadKey { bucket, key: ok()? };
        let vk = ObjectVersionKey {
            bucket,
            key: ok()?,
            generation: *g,
        };
        let cur: Option<Versioned<ObjectHead>> = t.get_for_update(&hk).await?;
        let base = cur.as_ref().map(|h| h.revision);
        let seq = cur.as_ref().map_or(1, |h| h.record.last_version_seq + 1);
        t.put_if_revision(&vk, &version(g, seq, commit), None)?;
        t.put_if_revision(&hk, &head(g, seq, base.map_or(1, |r| r + 1), commit), base)
    }
    .await;
    if let Err(e) = staged {
        let _ = t.rollback().await;
        return Err(e);
    }
    Ok(t)
}

/// The fewest timestamp requests PD served across up to three publications of `prefix-0..2` (each a fresh key and
/// generation), stopping at the first that took exactly `want`. Other timestamp users on the run's PD (TiKV's own
/// resolved-ts) can only add to a window, so the minimum is the publication's own count. Every publication must
/// commit, and each key's resolve is checked by the caller through the returned names.
#[allow(clippy::too_many_arguments)]
async fn publish_tso_min(
    auth: &TikvAuthority,
    s: &MetadataScope,
    bucket: BucketId,
    probe: &ServerProbe<'_>,
    prefix: &str,
    seed: u8,
    want: f64,
    locks: Locks,
) -> Result<Vec<(String, InternalGenerationId)>, String> {
    let mut seen = Vec::new();
    let mut done = Vec::new();
    for i in 0..3u8 {
        let k = format!("{prefix}-{i}");
        let g = generation(seed.wrapping_add(2 * i))?;
        let c = run_bytes(seed.wrapping_add(2 * i + 1))?;
        // diagnosis only (oqd017b run 9: requests counted between publications, no client of the harness asking): the
        // requests PD served in 150 ms with no publication running, just before this one
        let idle0 = tso_handled(probe)?;
        tokio::time::sleep(Duration::from_millis(150)).await;
        let t0 = tso_handled(probe)?;
        let w = Instant::now();
        step_ok(
            publish_locked(auth, s, bucket, &k, &g, &c, locks).await,
            "publish",
        )?;
        let d = tso_handled(probe)? - t0;
        tracing::info!(target: "oqd017b", publication = %k, before = t0, delta = d, want, idle_150ms = t0 - idle0,
            window = ?w.elapsed(), "TSO count around one publication");
        seen.push(d);
        done.push((k, g));
        if d == want {
            break;
        }
    }
    let min = seen.iter().copied().fold(f64::INFINITY, f64::min);
    if min != want {
        return Err(format!(
            "{prefix}: want {want} timestamp requests on PD for one publication, saw {seen:?}"
        ));
    }
    Ok(done)
}

/// TiKV's memcomparable form of a transactional key, as PD stores region boundaries: 8-byte groups, each followed by
/// `0xFF` minus its padding (a whole group of padding ends a key whose length is a multiple of 8).
fn memcomparable(k: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity((k.len() / 8 + 1) * 9);
    let mut i = 0;
    loop {
        let rest = k.len() - i;
        if rest >= 8 {
            out.extend_from_slice(&k[i..i + 8]);
            out.push(0xFF);
            i += 8;
        } else {
            let pad = 8 - rest;
            out.extend_from_slice(&k[i..]);
            out.extend(std::iter::repeat_n(0u8, pad));
            out.push(0xFF - u8::try_from(pad).unwrap_or(8));
            return out;
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// S17 (D37, one-phase commit): a publication whose write set is in one region takes no commit timestamp on PD (the
/// commit point is TiKV's one-phase prewrite), and it resolves whole; a publication staged and rolled back leaves
/// nothing (no half-published object either way: the marker is in the same write set, INV-MD-60).
async fn s17_one_phase_commit(
    auth: &TikvAuthority,
    s: &MetadataScope,
    bucket: BucketId,
    probe: &ServerProbe<'_>,
) -> Result<(), String> {
    let c = run_bytes(0x72)?;
    // D37 cut 3, the kernel's shape: begin and one lock_ahead (head, version and their lease rows); the marker is an
    // unlocked insert, so commit locks nothing (was 3). D37 cut 5b: the lock_ahead is the first lock, at the start
    // timestamp (vendored patch 0005), so only begin takes one (was 2)
    for (k, g) in publish_tso_min(auth, s, bucket, probe, "s17", 0x71, 1.0, Locks::Ahead).await? {
        same(resolve(auth, s, bucket, &k).await?, &g, "resolve")?;
    }
    // D37 cut 4: the kernel's publication also declares Guard::NoWriterLock before lock_ahead; its key joins the one
    // lock request, so the guarded publication also takes 1 (begin, and exactly one lock request, the first, at the
    // start timestamp; 2 before cut 5b, 3 before cut 4, the guard's key locked at commit)
    for (k, g) in publish_tso_min(
        auth,
        s,
        bucket,
        probe,
        "s17-guarded",
        0x38,
        1.0,
        Locks::Guarded,
    )
    .await?
    {
        same(resolve(auth, s, bucket, &k).await?, &g, "guarded resolve")?;
    }
    // abort after staging: nothing resolves
    let ga = generation(0x7F)?;
    let mut t = auth
        .begin(s, TxnOptions::publication(s.deadline()))
        .await
        .map_err(|e| format!("begin: {:?}", e.code()))?;
    let vk = ObjectVersionKey {
        bucket,
        key: key("s17-abort")?,
        generation: ga,
    };
    let hk = ObjectHeadKey {
        bucket,
        key: key("s17-abort")?,
    };
    let staged = t
        .put(&vk, &version(&ga, 1, &c))
        .and_then(|()| t.put_if_revision(&hk, &head(&ga, 1, 1, &c), None));
    let rb = t.rollback().await;
    staged.map_err(|e| format!("stage: {:?}", e.code()))?;
    rb.map_err(|e| format!("rollback: {:?}", e.code()))?;
    match resolve(auth, s, bucket, "s17-abort").await? {
        Err(e) if e.code() == err::ERR_CONCEALED_NOT_FOUND => Ok(()),
        other => Err(format!(
            "the rolled-back object resolved: {:?}",
            other.map_err(|e| e.code())
        )),
    }
}

/// `Ok(())` when `r` failed `MD_CONFLICT`.
fn conflicted(r: Result<CommitOutcome, MdError>, step: &str) -> Result<(), String> {
    match r {
        Err(e) if e.code() == md::MD_CONFLICT => Ok(()),
        Err(e) => Err(format!("{step}: {:?}, not MD_CONFLICT", e.code())),
        Ok(_) => Err(format!("{step}: committed, not MD_CONFLICT")),
    }
}

/// `Ok(())` when `k` does not resolve (the concealed not-found).
async fn unresolved(
    auth: &TikvAuthority,
    s: &MetadataScope,
    bucket: BucketId,
    k: &str,
) -> Result<(), String> {
    match resolve(auth, s, bucket, k).await? {
        Err(e) if e.code() == err::ERR_CONCEALED_NOT_FOUND => Ok(()),
        other => Err(format!("{k} resolved: {:?}", other.map_err(|e| e.code()))),
    }
}

/// The marker stored for `commit` of object `k` (a read-only transaction, rolled back).
async fn stored_marker(
    auth: &TikvAuthority,
    s: &MetadataScope,
    bucket: BucketId,
    k: &str,
    commit: &[u8; 16],
) -> Result<Option<PublicationMarker>, String> {
    let mk = marker_key(bucket, k, commit)?;
    let mut t = auth
        .begin(s, TxnOptions::publication(s.deadline()))
        .await
        .map_err(|e| format!("begin: {:?}", e.code()))?;
    let got: Result<Option<Versioned<PublicationMarker>>, MdError> = t.get(&mk).await;
    let _ = t.rollback().await;
    Ok(got
        .map_err(|e| format!("marker get: {:?}", e.code()))?
        .map(|m| m.record))
}

type Staged<'a> = (<TikvAuthority as MetadataAuthority>::Txn<'a>, MarkerPut);

/// Concurrent commits of staged publications (one task, interleaved), each with its own marker.
async fn commit_all(staged: Vec<Staged<'_>>) -> Vec<Result<CommitOutcome, MdError>> {
    join_all(staged.into_iter().map(|(t, m)| t.commit(Some(m))).collect()).await
}

/// S20 (D37 cut 3, DENY then ALLOW; D37 K1). The marker is in its object's group, so the exclusion of one CommitId is
/// per object: two writers of one object's marker each hold that object's head, and the unlocked-insert race on one
/// marker key is S21's (abandon against publication). DENY: `s20-a` commits under CommitId `shared`; a retry of the
/// same object under `shared` is a new transaction that reads and locks its head again, so every guard is evaluated
/// again, and it is `MD_CONFLICT` (the stored marker excludes it) with the object still at its first generation;
/// under a fresh CommitId it commits and resolves. A second object `s20-b` under `shared` commits: its marker key is
/// its own (the uniqueness of a CommitId across objects is its mint's, SEAM-05 INV-IO-03), and each stored marker
/// names its own object. ALLOW: `s20-c` and `s20-d` with distinct CommitIds, committed concurrently, both commit and
/// resolve.
async fn s20_insert_race(
    auth: &TikvAuthority,
    s: &MetadataScope,
    bucket: BucketId,
) -> Result<(), String> {
    fn staged<T>(r: Result<T, MdError>) -> Result<T, String> {
        r.map_err(|e| format!("stage: {:?}", e.code()))
    }
    let shared = run_bytes(0xB0)?;
    let (ga, gb, ga2) = (generation(0xB1)?, generation(0xB2)?, generation(0xB8)?);
    step_ok(
        publish_locked(auth, s, bucket, "s20-a", &ga, &shared, Locks::Head).await,
        "the first commit under shared",
    )?;
    same(
        resolve(auth, s, bucket, "s20-a").await?,
        &ga,
        "s20-a resolve",
    )?;
    // the retry under the same CommitId: a new transaction, the head read and locked again, and refused
    conflicted(
        publish_locked(auth, s, bucket, "s20-a", &ga2, &shared, Locks::Head).await,
        "the retry under the taken CommitId",
    )?;
    same(
        resolve(auth, s, bucket, "s20-a").await?,
        &ga,
        "s20-a after the refused retry",
    )?;
    let fresh = run_bytes(0xB3)?;
    step_ok(
        publish_locked(auth, s, bucket, "s20-a", &ga2, &fresh, Locks::Head).await,
        "the retry under a fresh CommitId",
    )?;
    same(
        resolve(auth, s, bucket, "s20-a").await?,
        &ga2,
        "retry resolve",
    )?;
    // another object under the same CommitId: its own marker key
    step_ok(
        publish_locked(auth, s, bucket, "s20-b", &gb, &shared, Locks::Head).await,
        "another object under shared",
    )?;
    same(
        resolve(auth, s, bucket, "s20-b").await?,
        &gb,
        "s20-b resolve",
    )?;
    for k in ["s20-a", "s20-b"] {
        match stored_marker(auth, s, bucket, k, &shared).await? {
            Some(m) if m.key == k.as_bytes() && m.outcome == MarkerOutcome::Committed as i32 => {}
            other => return Err(format!("{k}: the marker does not name it: {other:?}")),
        }
    }
    // ALLOW: distinct CommitIds race and both commit
    let (gc, gd) = (generation(0xB4)?, generation(0xB5)?);
    let (cc, cd) = (run_bytes(0xB6)?, run_bytes(0xB7)?);
    let tc = staged(stage(auth, s, bucket, "s20-c", &gc, &cc).await)?;
    let td = staged(stage(auth, s, bucket, "s20-d", &gd, &cd).await)?;
    let both = commit_all(vec![
        (tc, marker_s(&cc, bucket, "s20-c", &gc)?),
        (td, marker_s(&cd, bucket, "s20-d", &gd)?),
    ])
    .await;
    for (i, r) in both.into_iter().enumerate() {
        step_ok(r, &format!("allow commit {i}"))?;
    }
    same(
        resolve(auth, s, bucket, "s20-c").await?,
        &gc,
        "s20-c resolve",
    )?;
    same(
        resolve(auth, s, bucket, "s20-d").await?,
        &gd,
        "s20-d resolve",
    )
}

/// Reconcile's abandon of `commit` (object-io `reconcile`): begin, read the marker without a lock (it must be absent),
/// and return the transaction, to be committed later with an `Abandoned` marker.
async fn abandon_begin<'a>(
    auth: &'a TikvAuthority,
    s: &MetadataScope,
    (bucket, k): (BucketId, &str),
    commit: &[u8; 16],
) -> Result<<TikvAuthority as MetadataAuthority>::Txn<'a>, String> {
    let mk = marker_key(bucket, k, commit)?;
    let mut t = auth
        .begin(s, TxnOptions::publication(s.deadline()))
        .await
        .map_err(|e| format!("abandon begin: {:?}", e.code()))?;
    let got: Result<Option<Versioned<PublicationMarker>>, MdError> = t.get(&mk).await;
    match got {
        Ok(None) => Ok(t),
        other => {
            let _ = t.rollback().await;
            Err(format!(
                "abandon read the marker: {:?}",
                other.map(|m| m.is_some()).map_err(|e| e.code())
            ))
        }
    }
}

fn abandoned(
    commit: &[u8; 16],
    bucket: BucketId,
    k: &str,
    g: &InternalGenerationId,
) -> Result<MarkerPut, String> {
    MarkerPut::object(PublicationMarker {
        outcome: MarkerOutcome::Abandoned as i32,
        ..marker_body(commit, bucket, k, g)
    })
    .map_err(|e| format!("abandoned marker: {:?}", e.code()))
}

/// S21 (D37 cut 3, the abandon race). The abandon holds no lock, so CP-019 locks its marker (an unlocked insert needs
/// a locked primary); the publication holds its head and inserts the marker unlocked. (a) The abandon commits between
/// the publication's staging and its commit: the publication is `MD_CONFLICT`, nothing resolves, and the marker says
/// Abandoned. (b) The abandon reads the marker first, the publication then commits: the abandon is `MD_CONFLICT`, the
/// object resolves and the marker says Committed. Exactly one outcome either way (SEAM-05 INV-IO-44).
async fn s21_abandon_race(
    auth: &TikvAuthority,
    s: &MetadataScope,
    bucket: BucketId,
) -> Result<(), String> {
    // (a) abandon first
    let (ga, ca) = (generation(0xC1)?, run_bytes(0xC2)?);
    let p = stage(auth, s, bucket, "s21-a", &ga, &ca)
        .await
        .map_err(|e| format!("(a) stage: {:?}", e.code()))?;
    let a = abandon_begin(auth, s, (bucket, "s21-a"), &ca).await?;
    step_ok(
        a.commit(Some(abandoned(&ca, bucket, "s21-a", &ga)?)).await,
        "(a) abandon",
    )?;
    conflicted(
        p.commit(Some(marker_s(&ca, bucket, "s21-a", &ga)?)).await,
        "(a) the publication after its abandon",
    )?;
    unresolved(auth, s, bucket, "s21-a").await?;
    match stored_marker(auth, s, bucket, "s21-a", &ca).await? {
        Some(m) if m.outcome == MarkerOutcome::Abandoned as i32 => {}
        other => return Err(format!("(a) marker: {other:?}")),
    }
    // (b) publication first, the abandon having read the marker before it
    let (gb, cb) = (generation(0xC3)?, run_bytes(0xC4)?);
    let a = abandon_begin(auth, s, (bucket, "s21-b"), &cb).await?;
    step_ok(
        publish_locked(auth, s, bucket, "s21-b", &gb, &cb, Locks::Head).await,
        "(b) publication",
    )?;
    conflicted(
        a.commit(Some(abandoned(&cb, bucket, "s21-b", &gb)?)).await,
        "(b) the abandon after the publication",
    )?;
    same(resolve(auth, s, bucket, "s21-b").await?, &gb, "(b) resolve")?;
    match stored_marker(auth, s, bucket, "s21-b", &cb).await? {
        Some(m) if m.outcome == MarkerOutcome::Committed as i32 => Ok(()),
        other => Err(format!("(b) marker: {other:?}")),
    }
}

/// S19 (D37, the up-front lock batch): a publication that locks its head and version keys one `get_for_update` each
/// takes 3 timestamps in one phase (begin, the second lock, and commit's locking read of their S6 B1 lease rows; the
/// first lock is at the start timestamp, vendored patch 0005; 4 before D37 cut 5b); the same publication with both
/// keys in one `lock_ahead` takes 1 (2 before cut 5b, 3 before D37 cut 3), its two `get_for_update` calls
/// answered from the batch, which also holds the keys' lease rows, and its marker an unlocked insert, so commit locks
/// nothing. Both resolve whole,
/// and a second publication over the same key through the batch moves the head to revision 2 (commit's revision check
/// is answered from the batch's read of the head, not skipped).
async fn s19_lock_ahead_one_request(
    auth: &TikvAuthority,
    s: &MetadataScope,
    bucket: BucketId,
    probe: &ServerProbe<'_>,
) -> Result<(), String> {
    for (k, g) in publish_tso_min(
        auth,
        s,
        bucket,
        probe,
        "s19-perkey",
        0x91,
        3.0,
        Locks::PerKey,
    )
    .await?
    {
        same(resolve(auth, s, bucket, &k).await?, &g, "per-key resolve")?;
    }
    let ahead =
        publish_tso_min(auth, s, bucket, probe, "s19-ahead", 0xA1, 1.0, Locks::Ahead).await?;
    for (k, g) in &ahead {
        same(resolve(auth, s, bucket, k).await?, g, "lock-ahead resolve")?;
    }
    let (k, _) = ahead.first().ok_or("no lock-ahead publication")?;
    let (g2, c2) = (generation(0xB1)?, run_bytes(0xB2)?);
    step_ok(
        publish_locked(auth, s, bucket, k, &g2, &c2, Locks::Ahead).await,
        "overwrite through the batch",
    )?;
    same(resolve(auth, s, bucket, k).await?, &g2, "overwrite resolve")?;
    match head_revision(auth, s, bucket, k).await? {
        Some(2) => Ok(()),
        r => Err(format!(
            "{k}: head revision {r:?} after the overwrite, want Some(2)"
        )),
    }
}

/// S18 (D37, the 2PC fallback): PD splits the region at the boundary between the namespace's head and version
/// families, so every publication's head and version keys lie in two regions and no one prewrite request carries the
/// whole write set; the client sends 1PC off on every shard, the publication commits at its async-commit prewrite (D37
/// (A); before it, two phases with a commit timestamp) and resolves whole.
async fn s18_split_write_set_two_phase(
    auth: &TikvAuthority,
    s: &MetadataScope,
    bucket: BucketId,
    probe: &ServerProbe<'_>,
) -> Result<(), String> {
    let hk = ObjectHeadKey {
        bucket,
        key: key("s18")?,
    }
    .encode(s)
    .map_err(|e| format!("head key: {:?}", e.code()))?;
    let vk = ObjectVersionKey {
        bucket,
        key: key("s18")?,
        generation: generation(0x81)?,
    }
    .encode(s)
    .map_err(|e| format!("version key: {:?}", e.code()))?;
    // §3.4: key_format, domain_class, tenant[16], namespace[16], then the family byte at offset 34
    const FAMILY_END: usize = 35;
    if hk.len() <= FAMILY_END
        || vk.len() <= FAMILY_END
        || hk[..FAMILY_END - 1] != vk[..FAMILY_END - 1]
        || hk[FAMILY_END - 1] == vk[FAMILY_END - 1]
    {
        return Err(format!(
            "head and version keys do not share the 34-byte namespace header with distinct family bytes: {} / {}",
            hex(&hk),
            hex(&vk)
        ));
    }
    let split = memcomparable(&std::cmp::max(&hk, &vk)[..FAMILY_END]);
    // PD answers the split when its split operator has finished, and after a PD leader change that operator waits for
    // the new leader to reach the region's leader store (oqd017b run 4: done about 13 s later; run 6: PD's log shows
    // the operator taking 26.6 s, and each request sent again meanwhile "add region split operator failed"). The
    // probe's POST waits for PD's answer (the harness sets its read timeout) and the request is sent again on no 200
    // answer for up to 60 s; the answer and the split itself are checked as before
    let body = format!("{{\"split_keys\":[\"{}\"],\"retry_limit\":5}}", hex(&split));
    let window = Instant::now();
    let mut attempt = 0u32;
    let answer = loop {
        attempt += 1;
        match (probe.pd_post)("/pd/api/v1/regions/split", &body) {
            Ok(a) => break a,
            Err(e) if window.elapsed() < Duration::from_secs(60) => {
                tracing::warn!(target: "oqd017b", attempt, elapsed = ?window.elapsed(), error = %e,
                    "s18: PD split got no 200 answer, sending it again");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Err(e) => {
                return Err(format!(
                    "{e} ({attempt} attempts in {} ms)",
                    window.elapsed().as_millis()
                ));
            }
        }
    };
    tracing::info!(target: "oqd017b", attempt, elapsed = ?window.elapsed(), answer = %answer, "s18: PD split answered");
    let done: serde_json::Value =
        serde_json::from_str(&answer).map_err(|e| format!("PD split answer: {e}: {answer}"))?;
    if done["processed-percentage"].as_f64() != Some(100.0) {
        return Err(format!("PD did not split the region: {answer}"));
    }
    // the split lands asynchronously: wait until PD lists a region that starts at the split key (a first run published
    // into the unsplit region)
    let want = hex(&split).to_uppercase();
    let mut starts: Vec<String> = Vec::new();
    for _ in 0..20 {
        let regions = (probe.pd_get)("/pd/api/v1/regions")?;
        let v: serde_json::Value =
            serde_json::from_str(&regions).map_err(|e| format!("PD regions: {e}"))?;
        starts = v["regions"]
            .as_array()
            .map(|rs| {
                rs.iter()
                    .filter_map(|r| r["start_key"].as_str().map(str::to_uppercase))
                    .collect()
            })
            .unwrap_or_default();
        if starts.contains(&want) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    if !starts.contains(&want) {
        return Err(format!(
            "PD lists no region starting at the split key {want} after 10 s; region starts {starts:?}"
        ));
    }
    // D37 cut 3, the kernel's shape: begin, one lock_ahead and the commit timestamp (was 4, with commit's lock); D37
    // cut 5b: the lock_ahead is the first lock, at the start timestamp (was 3); D37 (A): async commit, so a write set in
    // two regions commits at its prewrite with no commit timestamp (was 2; S27's forced fallback keeps the 2PC count)
    for (k, g) in publish_tso_min(auth, s, bucket, probe, "s18", 0x81, 1.0, Locks::Ahead).await? {
        same(resolve(auth, s, bucket, &k).await?, &g, "resolve")?;
        match head_revision(auth, s, bucket, &k).await? {
            Some(1) => {}
            r => return Err(format!("{k}: head revision {r:?}, want Some(1)")),
        }
    }
    Ok(())
}

/// Connects `TikvAuthority` and a second (raw) client to PD at `pd` over the meta-plane mTLS `tls` (INV-MD-01), on a
/// runtime of its own, and runs the scenarios within `limit` (S17-S18 only with a `probe`). A connect failure on a
/// healthy harness is CP-019's own failure, never NO DATA; the caller applies the harness gate.
pub(crate) fn connect_and_run(
    pd: &str,
    tls: &nv_stx_cp_019_tikv_metadata::client::MetaTls,
    limit: Duration,
    probe: Option<&ServerProbe<'_>>,
) -> Vec<Outcome> {
    connect_and_run_endpoints(&[pd.to_owned()], tls, limit, probe)
}

/// [`connect_and_run`] against a cluster of several PD endpoints (OQ-D0-17 (B) slice 3: the 3 PD + 3 TiKV roll test
/// reruns the SEAM-03 scenarios after its rolls): every client is given all of `pds`.
pub(crate) fn connect_and_run_endpoints(
    pds: &[String],
    tls: &nv_stx_cp_019_tikv_metadata::client::MetaTls,
    limit: Duration,
    probe: Option<&ServerProbe<'_>>,
) -> Vec<Outcome> {
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return vec![("runtime", Err(format!("tokio runtime: {e}")))],
    };
    rt.block_on(async {
        let connect = || {
            let cfg =
                nv_stx_cp_019_tikv_metadata::client::client_config(tls, Duration::from_secs(10));
            TransactionClient::new_with_config(pds.to_vec(), cfg)
        };
        let all = async {
            match (connect().await, connect().await) {
                // boxed: every scenario's scope is held across its awaits, so the whole run is a large future
                // (and the scenarios' future holds every transaction it opens; clippy large_futures)
                (Ok(client), Ok(raw)) => {
                    let mut out = Box::pin(run(&TikvAuthority::new(client), &raw, probe)).await;
                    // S-MV (S4.15 MV-c): three authorities of their own (no sealer, a sealer, a failing sealer)
                    if std::env::var("NV_STX_FIT_ONLY").is_err() {
                        out.push((
                            "s_mv_metadata_value_sealing",
                            Box::pin(s_mv_metadata_value_sealing(pds, tls, &raw)).await,
                        ));
                    }
                    out
                }
                (Err(e), _) | (_, Err(e)) => {
                    vec![("connect", Err(format!("TransactionClient: {e}")))]
                }
            }
        };
        // boxed: the scenario future holds every scope it builds and outgrew clippy's large_futures bound when
        // MetadataScope gained a field (S4.7 slice 5)
        tokio::time::timeout(limit, Box::pin(all))
            .await
            .unwrap_or_else(|_| {
                vec![(
                    "timeout",
                    Err(format!("scenarios exceeded {} s", limit.as_secs())),
                )]
            })
    })
}

/// CLOCK_BOOTTIME stand-in of the S-MV authorities' lease deadlines (monotonic, from this process's first reading).
struct MvClock(Instant);

impl nv_stx_locks::MonotonicClock for MvClock {
    fn boottime_ns(&self) -> u64 {
        u64::try_from(self.0.elapsed().as_nanos())
            .unwrap_or(u64::MAX)
            .saturating_add(1_000_000_000)
    }
}

/// The raw `(key, value)` pairs of namespace `(tenant, namespace)` at one fresh timestamp (at most 10,000).
async fn namespace_pairs(
    raw: &TransactionClient,
    tenant: [u8; 16],
    namespace: [u8; 16],
) -> Result<Vec<(Vec<u8>, Vec<u8>)>, String> {
    let mut lo = vec![0x01, 0x30];
    lo.extend_from_slice(&tenant);
    lo.extend_from_slice(&namespace);
    let hi = nv_stx_metadata::key::strinc(&lo).map_err(|e| e.to_string())?;
    let ts = raw.current_timestamp().await.map_err(|e| e.to_string())?;
    let mut snap = raw.snapshot(ts, TransactionOptions::new_optimistic().read_only());
    Ok(snap
        .scan(lo..hi, 10_000)
        .await
        .map_err(|e| e.to_string())?
        .map(|tikv_client::KvPair(k, v)| (Vec::<u8>::from(k), v))
        .collect())
}

/// S-MV (S4.15 MV-c; SEAM-03 §3.22, SEAM-15 INV-KEY-01), real TiKV, three authorities over their own clients: `plain`
/// (no key source wired), `sealed` (an in-process `TestWorkingKeys` source) and `failing` (a source that serves no
/// namespace). Namespace C selects `Sealed` on its NamespaceSecurityProfile 0xC0 after one value was published in it;
/// namespace U has no selection.
/// - ALLOW (c): U's put/get/list through `plain` (nothing wired) and through `sealed` with zero key calls; C's value
///   from before the selection reads through `sealed` with zero key calls (0x01, decided by its own header byte).
/// - ALLOW: C's put/get/list through `sealed`; read raw, every value C stored after the selection is 0x02 and carries
///   no plaintext generation bytes (DENY half: a sealed namespace never writes 0x01).
/// - DENY: C read and written through `plain` (no sealer) and written through `failing` (no lease) are refused
///   (`MD_AUTHORITY_UNAVAILABLE`), and nothing is stored; a sealed head copied raw under another key fails to open
///   (`MD_VALUE_MALFORMED`).
async fn s_mv_metadata_value_sealing(
    pds: &[String],
    tls: &nv_stx_cp_019_tikv_metadata::client::MetaTls,
    raw: &TransactionClient,
) -> Result<(), String> {
    use nv_stx_kms_client::working::WorkingKeySource;
    use nv_stx_kms_client::working::test_provider::TestWorkingKeys;
    use nv_stx_metadata::authority::{NamespaceKey as _, NamespaceSecurityProfileKey, ScopedRange};
    use nv_stx_metadata::records::namespace_security_profile::NamespaceSecurityProfile;
    use nv_stx_types::NamespaceScope;
    use nv_stx_types::profile::MetadataValueProtection;
    use std::sync::Arc;

    let connect = || async {
        let cfg = nv_stx_cp_019_tikv_metadata::client::client_config(tls, Duration::from_secs(10));
        TransactionClient::new_with_config(pds.to_vec(), cfg)
            .await
            .map_err(|e| format!("connect: {e}"))
    };
    let (t, cn, un) = (1u8, 0x5Cu8, 0x5Du8);
    let (c, u) = (scope(t, cn)?, scope(t, un)?);
    let ns_of = |n: u8| -> Result<NamespaceScope, String> {
        Ok(NamespaceScope {
            tenant: ids(TenantId::from_bytes([t; 16]), "tenant")?,
            namespace: ids(NamespaceId::from_bytes([n; 16]), "namespace")?,
        })
    };
    let (c_ns, u_ns) = (ns_of(cn)?, ns_of(un)?);
    let bucket = ids(BucketId::from_bytes(run_bytes(0xB5)?), "bucket")?;
    let keys = Arc::new(TestWorkingKeys::new(&[c_ns, u_ns]).map_err(|e| format!("{e:?}"))?);
    let none = Arc::new(TestWorkingKeys::new(&[]).map_err(|e| format!("{e:?}"))?);
    let clock = Arc::new(MvClock(Instant::now()));
    let src: Arc<dyn WorkingKeySource> = keys.clone();
    let plain = TikvAuthority::new(connect().await?);
    let sealed = TikvAuthority::new(connect().await?)
        .with_value_keys(src, clock.clone())
        .map_err(|e| format!("with_value_keys: {:?}", e.code()))?;
    let failing = TikvAuthority::new(connect().await?)
        .with_value_keys(none, clock)
        .map_err(|e| format!("with_value_keys: {:?}", e.code()))?;
    // LIST: the heads of `bucket` under `s`, their keys in key order
    async fn heads(
        auth: &TikvAuthority,
        s: &MetadataScope,
        bucket: BucketId,
    ) -> Result<Vec<String>, String> {
        let mut tx = auth
            .begin(s, TxnOptions::publication(s.deadline()))
            .await
            .map_err(|e| format!("begin: {:?}", e.code()))?;
        let got = tx.scan(&ScopedRange::<ObjectHead>::lead(&bucket), 64).await;
        let _ = tx.rollback().await;
        got.map_err(|e| format!("scan: {:?}", e.code()))
            .map(|rows| {
                rows.into_iter()
                    .map(|(k, _)| String::from_utf8_lossy(k.key.as_bytes()).into_owned())
                    .collect()
            })
    }
    let (g0, g1, g2, g3) = (
        generation(0x70)?,
        generation(0x71)?,
        generation(0x72)?,
        generation(0x73)?,
    );
    let (c0, c1, c2, c3) = (
        run_bytes(0xD0)?,
        run_bytes(0xD1)?,
        run_bytes(0xD2)?,
        run_bytes(0xD3)?,
    );

    // C's value from before its selection (plaintext, as every namespace was until it selected)
    step_ok(
        publish(&plain, &c, bucket, "mv-pre", &g0, &c0, None).await,
        "C pre publish",
    )?;
    // C selects sealing: its 0xC0 version 1, as the bed seed's --metadata-value sealed writes it
    let pk = NamespaceSecurityProfileKey { profile_version: 1 }
        .encode_in(&c_ns)
        .map_err(|e| format!("0xC0 key: {:?}", e.code()))?;
    let pv = nv_stx_cp_019_tikv_metadata::record_value::encode_owned(
        &c_ns,
        &pk,
        &NamespaceSecurityProfile::initial(MetadataValueProtection::Sealed),
    )
    .map_err(|e| format!("0xC0 value: {:?}", e.code()))?;
    raw_write(raw, pk, Some(pv)).await?;

    // ALLOW (c): U, no selection: put/get/list with no key source wired, and with one wired but never called
    step_ok(
        publish(&plain, &u, bucket, "mv-u1", &g1, &c1, None).await,
        "U plain publish",
    )?;
    same(
        resolve(&plain, &u, bucket, "mv-u1").await?,
        &g1,
        "U plain resolve",
    )?;
    step_ok(
        publish(&sealed, &u, bucket, "mv-u2", &g2, &c2, None).await,
        "U sealed publish",
    )?;
    same(
        resolve(&sealed, &u, bucket, "mv-u2").await?,
        &g2,
        "U sealed resolve",
    )?;
    let listed = heads(&sealed, &u, bucket).await?;
    if listed != ["mv-u1", "mv-u2"] {
        return Err(format!("U list: {listed:?}"));
    }
    if heads(&plain, &u, bucket).await? != listed {
        return Err("U list differs between the authorities".into());
    }
    // ALLOW: C's value from before the selection reads by its own header byte, with no key call
    same(
        resolve(&sealed, &c, bucket, "mv-pre").await?,
        &g0,
        "C pre resolve",
    )?;
    if keys.calls() != 0 {
        return Err(format!(
            "{} key calls on unselected or plaintext paths",
            keys.calls()
        ));
    }
    let before: std::collections::BTreeSet<Vec<u8>> = namespace_pairs(raw, [t; 16], [cn; 16])
        .await?
        .into_iter()
        .map(|(k, _)| k)
        .collect();

    // ALLOW: C's sealed put/get/list
    step_ok(
        publish(&sealed, &c, bucket, "mv-c1", &g3, &c3, None).await,
        "C sealed publish",
    )?;
    same(
        resolve(&sealed, &c, bucket, "mv-c1").await?,
        &g3,
        "C sealed resolve",
    )?;
    match head_revision(&sealed, &c, bucket, "mv-c1").await? {
        Some(1) => {}
        r => return Err(format!("C head revision {r:?}")),
    }
    let listed = heads(&sealed, &c, bucket).await?;
    if listed != ["mv-c1", "mv-pre"] {
        return Err(format!("C list: {listed:?}"));
    }
    if keys.calls() == 0 {
        return Err("C's sealed path made no key call".into());
    }
    // DENY half: every value C stored after its selection is 0x02, with no plaintext generation bytes in it
    let after = namespace_pairs(raw, [t; 16], [cn; 16]).await?;
    let fresh: Vec<&(Vec<u8>, Vec<u8>)> =
        after.iter().filter(|(k, _)| !before.contains(k)).collect();
    if fresh.is_empty() {
        return Err("C stored nothing new".into());
    }
    for (k, v) in &fresh {
        let family = validate_key(k).map_err(|e| e.to_string())?.0.record_family;
        if v.get(5) != Some(&0x02) {
            return Err(format!(
                "C stored a value of family {family:#04x} as {:?}",
                v.get(5)
            ));
        }
        if v.windows(16).any(|w| w == g3.as_bytes()) {
            return Err(format!(
                "C's family {family:#04x} value carries the plaintext generation"
            ));
        }
    }

    // DENY: no sealer wired: C's sealed value is refused on read, and a write to C is refused (nothing stored)
    match resolve(&plain, &c, bucket, "mv-c1").await? {
        Err(e) if e.code() == md::MD_AUTHORITY_UNAVAILABLE => {}
        r => return Err(format!("C read with no sealer: {r:?}")),
    }
    let (g4, c4) = (generation(0x74)?, run_bytes(0xD4)?);
    expect_code(
        publish(&plain, &c, bucket, "mv-c2", &g4, &c4, None).await,
        md::MD_AUTHORITY_UNAVAILABLE,
    )?;
    // DENY: the working-key lease fails: the write is refused, never stored as 0x01
    expect_code(
        publish(&failing, &c, bucket, "mv-c2", &g4, &c4, None).await,
        md::MD_AUTHORITY_UNAVAILABLE,
    )?;
    if heads(&sealed, &c, bucket).await? != ["mv-c1", "mv-pre"] {
        return Err("a refused write to C left a head".into());
    }
    // DENY: C's sealed head copied raw under another key fails to open
    let hk = |k: &str| -> Result<Vec<u8>, String> {
        ObjectHeadKey {
            bucket,
            key: key(k)?,
        }
        .encode(&c)
        .map_err(|e| format!("head key: {:?}", e.code()))
    };
    let (src_k, dst_k) = (hk("mv-c1")?, hk("mv-copy")?);
    let src_v = after
        .iter()
        .find(|(k, _)| *k == src_k)
        .map(|(_, v)| v.clone())
        .ok_or("C's head is not stored under its key")?;
    raw_write(raw, dst_k, Some(src_v)).await?;
    let mut tx = sealed
        .begin(&c, TxnOptions::publication(c.deadline()))
        .await
        .map_err(|e| format!("begin: {:?}", e.code()))?;
    let got: Result<Option<Versioned<ObjectHead>>, MdError> = tx
        .get(&ObjectHeadKey {
            bucket,
            key: key("mv-copy")?,
        })
        .await;
    let _ = tx.rollback().await;
    expect_code(got, md::MD_VALUE_MALFORMED)
}

/// Every key of the namespace `(tenant, namespace)`, read raw at one fresh timestamp (at most 10,000).
async fn namespace_keys(
    raw: &TransactionClient,
    tenant: [u8; 16],
    namespace: [u8; 16],
) -> Result<Vec<Vec<u8>>, String> {
    let mut lo = vec![0x01, 0x30];
    lo.extend_from_slice(&tenant);
    lo.extend_from_slice(&namespace);
    let hi = nv_stx_metadata::key::strinc(&lo).map_err(|e| e.to_string())?;
    let ts = raw.current_timestamp().await.map_err(|e| e.to_string())?;
    let mut snap = raw.snapshot(ts, TransactionOptions::new_optimistic().read_only());
    Ok(snap
        .scan_keys(lo..hi, 10_000)
        .await
        .map_err(|e| e.to_string())?
        .map(Vec::<u8>::from)
        .collect())
}

/// S29 (D37 K1, plan §5; real TiKV, the raw-key oracle of the grouped layout). Objects `s29/o` and `s29/o/x` (one key a
/// prefix of the other) are published and resolve. Read raw, each object's version and object marker lie in its own
/// group `G = ns ‖ 0xE7 ‖ bucket ‖ esc(key)` (`G ‖ 0x11 ‖ generation`, `G ‖ 0x16 ‖ commit_id`), the head stays in
/// `0x10` (LIST's index), and neither the ungrouped version key nor the ungrouped marker exists (DENY: no second copy,
/// no legacy layout). The two groups do not interleave: every key under `s29/o`'s `G` belongs to that object (the esc
/// terminator), and each group holds exactly its one version. The stored marker is read back (reconcile's read).
async fn s29_grouped_publication(
    auth: &TikvAuthority,
    raw: &TransactionClient,
    s: &MetadataScope,
    bucket: BucketId,
) -> Result<(), String> {
    // scope(1, 2): tenant [1; 16], namespace [2; 16]
    let (t, n, b) = ([1u8; 16], [2u8; 16], *bucket.as_bytes());
    let objects = [
        ("s29/o", generation(0x29)?, run_bytes(0xC9)?),
        ("s29/o/x", generation(0x2A)?, run_bytes(0xCA)?),
    ];
    for (k, g, c) in &objects {
        step_ok(publish(auth, s, bucket, k, g, c, None).await, "publish")?;
        same(resolve(auth, s, bucket, k).await?, g, "resolve")?;
    }
    let keys = namespace_keys(raw, t, n).await?;
    let has = |k: &[u8]| keys.iter().any(|x| x.as_slice() == k);
    let fail = |e: nv_stx_metadata::error::MdCodecError| e.to_string();
    for (k, g, c) in &objects {
        let mut group = KeyBuf::object_group(&t, &n, &b, k.as_bytes(), 0x11)
            .map_err(fail)?
            .finish()
            .map_err(fail)?;
        group.pop(); // G: the logical family byte comes next
        let grouped = |family: u8, tail: &[u8]| [group.as_slice(), &[family], tail].concat();
        if !has(&grouped(0x11, g.as_bytes())) || !has(&grouped(0x16, c)) {
            return Err(format!(
                "{k}: the version or the object marker is not in its group"
            ));
        }
        let mut head = KeyBuf::namespace(&t, &n, 0x10).map_err(fail)?;
        head.id(&b).map_err(fail)?.esc(k.as_bytes());
        if !has(&head.finish().map_err(fail)?) {
            return Err(format!("{k}: no ObjectHead 0x10 (LIST's index)"));
        }
        let mut flat = KeyBuf::namespace(&t, &n, 0x11).map_err(fail)?;
        flat.id(&b)
            .map_err(fail)?
            .esc(k.as_bytes())
            .id(g.as_bytes())
            .map_err(fail)?;
        let mut flat_marker = KeyBuf::namespace(&t, &n, 0x16).map_err(fail)?;
        flat_marker.id(c).map_err(fail)?;
        if has(&flat.finish().map_err(fail)?) || has(&flat_marker.finish().map_err(fail)?) {
            return Err(format!(
                "{k}: an ungrouped version or marker exists (a legacy-layout write)"
            ));
        }
        let mine: Vec<&Vec<u8>> = keys.iter().filter(|x| x.starts_with(&group)).collect();
        let versions = mine
            .iter()
            .filter(|x| x.get(group.len()) == Some(&0x11))
            .count();
        if versions != 1
            || mine
                .iter()
                .any(|x| validate_key(x).is_err() && x.get(group.len()) != Some(&0x1A))
        {
            return Err(format!(
                "{k}: its group holds {versions} versions or a key that is not its own"
            ));
        }
        match stored_marker(auth, s, bucket, k, c).await? {
            Some(m) if m.outcome == MarkerOutcome::Committed as i32 => {}
            m => return Err(format!("{k}: stored marker {m:?}, want Committed")),
        }
    }
    Ok(())
}

/// Runs S1-S6 in order and returns each result. `raw` is a second client on the same deployment, used only by S6 to
/// plant a record outside the authority.
pub(crate) async fn run(
    auth: &TikvAuthority,
    raw: &TransactionClient,
    probe: Option<&ServerProbe<'_>>,
) -> Vec<Outcome> {
    let mut out: Vec<Outcome> = Vec::new();
    let setup = (|| {
        Ok::<_, String>((
            scope(1, 2)?,
            scope(1, 3)?,
            ids(BucketId::from_bytes(run_bytes(0xB0)?), "bucket")?,
            run_bytes(0xC1)?,
            generation(0x61)?,
            generation(0x62)?,
        ))
    })();
    let (a, b, bucket, c1, g1, g2) = match setup {
        Ok(s) => s,
        Err(e) => return vec![("setup", Err(e))],
    };

    // S0 (D37 key layout K-1): as at storage's start, the empty store records the served layout before anything is written,
    // and the next check reads it back (ALLOW); S30 holds the refusals
    out.push(("s0_metadata_layout", s0_metadata_layout(auth).await));
    // S31 (patch 0007): `NV_STX_FIT_ONLY=s31` runs it alone after S0; the full run also runs it, before S30
    #[cfg(feature = "test-doubles")]
    if std::env::var("NV_STX_FIT_ONLY").as_deref() == Ok("s31") {
        out.push((
            "s31_crashed_publication_locks",
            // boxed (clippy large_futures, --all-features): 16632 bytes once the scope holds #3237's grants and
            // main's TimePolicyWrite slot; S4.19 T3's ownership bucket and budget grant grow it further
            Box::pin(s31_crashed_publication_locks(auth, raw, bucket)).await,
        ));
        return out;
    }

    // S1: publication, then resolve
    let s1 = async {
        step_ok(
            publish(auth, &a, bucket, "s1", &g1, &c1, None).await,
            "publish",
        )?;
        same(resolve(auth, &a, bucket, "s1").await?, &g1, "resolve")?;
        match head_revision(auth, &a, bucket, "s1").await? {
            Some(1) => Ok(()),
            r => Err(format!("head revision {r:?}, want Some(1)")),
        }
    }
    .await;
    out.push(("s1_publication", s1));

    // S2: a second commit carrying the same marker is a conflict; the first publication stays current
    let s2 = async {
        expect_code(
            publish(auth, &a, bucket, "s1", &g2, &c1, None).await,
            md::MD_CONFLICT,
        )?;
        same(resolve(auth, &a, bucket, "s1").await?, &g1, "resolve after")
    }
    .await;
    out.push(("s2_duplicate_marker", s2));

    // S3: namespace isolation, both halves
    let s3 = async {
        expect_code(
            resolve(auth, &b, bucket, "s1").await?,
            err::ERR_CONCEALED_NOT_FOUND,
        )
        .map_err(|e| format!("B resolve: {e}"))?;
        match head_revision(auth, &b, bucket, "s1").await? {
            None => {}
            Some(r) => return Err(format!("B reads A's head at revision {r}")),
        }
        same(resolve(auth, &a, bucket, "s1").await?, &g1, "A resolve")
    }
    .await;
    out.push(("s3_namespace_isolation", s3));

    // S4: a stale revision is refused and changes nothing; the current one commits and advances by one
    let s4 = async {
        let r = head_revision(auth, &a, bucket, "s1")
            .await?
            .ok_or("no head")?;
        let stale = r.checked_sub(1).filter(|x| *x > 0).unwrap_or(r + 7);
        expect_code(
            publish(
                auth,
                &a,
                bucket,
                "s1",
                &g2,
                &run_bytes(0xC4)?,
                Some(Some(stale)),
            )
            .await,
            md::MD_CONFLICT,
        )
        .map_err(|e| format!("stale: {e}"))?;
        same(resolve(auth, &a, bucket, "s1").await?, &g1, "after stale")?;
        step_ok(
            publish(
                auth,
                &a,
                bucket,
                "s1",
                &g2,
                &run_bytes(0xC5)?,
                Some(Some(r)),
            )
            .await,
            "current",
        )?;
        same(resolve(auth, &a, bucket, "s1").await?, &g2, "after current")?;
        match head_revision(auth, &a, bucket, "s1").await? {
            Some(n) if n == r + 1 => Ok(()),
            n => Err(format!("revision {n:?}, want {}", r + 1)),
        }
    }
    .await;
    out.push(("s4_stale_revision", s4));

    // S5: commit(None) with buffered writes is refused before anything is written
    let s5 = async {
        let mut t = auth
            .begin(&a, TxnOptions::publication(a.deadline()))
            .await
            .map_err(|e| format!("begin: {:?}", e.code()))?;
        let hk = ObjectHeadKey {
            bucket,
            key: key("s5")?,
        };
        if let Err(e) = t.put(&hk, &head(&g1, 1, 1, &c1)) {
            let _ = t.rollback().await;
            return Err(format!("put: {:?}", e.code()));
        }
        expect_code(t.commit(None).await, err::ERR_FEATURE_DISABLED)?;
        match head_revision(auth, &a, bucket, "s5").await? {
            None => Ok(()),
            Some(r) => Err(format!("a refused commit wrote revision {r}")),
        }
    }
    .await;
    out.push(("s5_commit_none_refused", s5));

    // S6: ownership on real TiKV. B's correctly stamped head, planted at A's key, is refused to A (DENY); with the
    // plant removed, A's own publication at that key resolves (PRESERVE)
    let s6 = async {
        let at = |s: &MetadataScope| -> Result<Vec<u8>, String> {
            ObjectHeadKey {
                bucket,
                key: key("s6")?,
            }
            .encode(s)
            .map_err(|e| format!("key: {:?}", e.code()))
        };
        let (ka, kb) = (at(&a)?, at(&b)?);
        let planted = stamped(&b, &kb, &head(&g1, 1, 1, &c1))?;
        raw_write(raw, ka.clone(), Some(planted)).await?;
        let deny = async {
            match get_code(auth, &a, bucket, "s6").await? {
                Some(c) if c == md::MD_OWNERSHIP_MISMATCH => {}
                other => return Err(format!("A get of the planted record: {other:?}")),
            }
            expect_code(
                resolve(auth, &a, bucket, "s6").await?,
                md::MD_OWNERSHIP_MISMATCH,
            )
            .map_err(|e| format!("A resolve of the planted record: {e}"))
        }
        .await;
        // the plant is removed whatever the DENY showed
        raw_write(raw, ka, None).await?;
        deny?;
        step_ok(
            publish(auth, &a, bucket, "s6", &g1, &run_bytes(0xC6)?, None).await,
            "A publish after the plant is removed",
        )?;
        same(resolve(auth, &a, bucket, "s6").await?, &g1, "A resolve")
    }
    .await;
    out.push(("s6_foreign_stamp_refused", s6));

    // S7: the inline page and the RecordDirectory entry, written in the publication transaction (SEAM-05 E3, E9)
    // boxed (clippy large_futures): the scope grew with S2.7's binding/installation fields and S4.19's usage prefix
    let s7 = Box::pin(async {
        let manifest = ids(ManifestId::from_bytes(run_bytes(0x4D)?), "manifest")?;
        let record = ids(RecordId::from_bytes(run_bytes(0x5E)?), "record")?;
        let page =
            ManifestPageBody::new(page_bytes(&manifest)).map_err(|e| format!("page: {e}"))?;
        let entry = directory_entry(&record);
        // D37 K2: both sit in the s7 object's group
        let obj = key("s7").map_err(|_| "key".to_string())?;
        let pk = ManifestPageKey {
            bucket,
            key: obj.clone(),
            manifest,
            page: 0,
        };
        let rk = RecordDirectoryKey {
            bucket,
            key: obj.clone(),
            record,
        };
        let commit = run_bytes(0xC7)?;
        let g = generation(0x67)?;
        let mut t = auth
            .begin(&a, TxnOptions::publication(a.deadline()))
            .await
            .map_err(|e| format!("begin: {:?}", e.code()))?;
        let hk = ObjectHeadKey {
            bucket,
            key: key("s7")?,
        };
        let vk = ObjectVersionKey {
            bucket,
            key: key("s7")?,
            generation: g,
        };
        let staged = t
            .put(&vk, &version(&g, 1, &commit))
            .and_then(|()| t.put_if_revision(&hk, &head(&g, 1, 1, &commit), None))
            .and_then(|()| t.put_if_revision(&pk, &page, None))
            .and_then(|()| t.put_if_revision(&rk, &entry, None));
        if let Err(e) = staged {
            let _ = t.rollback().await;
            return Err(format!("stage: {:?}", e.code()));
        }
        step_ok(
            t.commit(Some(marker_s(&commit, bucket, "s7", &g)?)).await,
            "commit",
        )?;
        // PRESERVE: A reads both back exactly
        let mut r = auth
            .begin(&a, TxnOptions::publication(a.deadline()))
            .await
            .map_err(|e| format!("begin: {:?}", e.code()))?;
        let got_page: Result<Option<Versioned<ManifestPageBody>>, MdError> = r.get(&pk).await;
        let got_entry: Result<Option<Versioned<RecordDirectoryEntry>>, MdError> = r.get(&rk).await;
        let _ = r.rollback().await;
        match got_page.map_err(|e| format!("A page: {:?}", e.code()))? {
            Some(v) if v.record == page => {}
            other => return Err(format!("A page read back {:?}", other.map(|v| v.revision))),
        }
        match got_entry.map_err(|e| format!("A entry: {:?}", e.code()))? {
            Some(v) if v.record == entry => {}
            other => return Err(format!("A entry read back {:?}", other.map(|v| v.revision))),
        }
        same(resolve(auth, &a, bucket, "s7").await?, &g, "A resolve")?;
        // DENY: B finds neither key (its keys are other keys; no discovery)
        let mut rb = auth
            .begin(&b, TxnOptions::publication(b.deadline()))
            .await
            .map_err(|e| format!("begin: {:?}", e.code()))?;
        let b_page: Result<Option<Versioned<ManifestPageBody>>, MdError> = rb.get(&pk).await;
        let b_entry: Result<Option<Versioned<RecordDirectoryEntry>>, MdError> = rb.get(&rk).await;
        let _ = rb.rollback().await;
        if !matches!(b_page, Ok(None)) || !matches!(b_entry, Ok(None)) {
            return Err("B found A's page or entry".into());
        }
        // DENY (R9): the entry under another record's key is refused before anything is written
        let other = RecordDirectoryKey {
            bucket,
            key: obj.clone(),
            record: ids(RecordId::from_bytes(run_bytes(0x5F)?), "record")?,
        };
        let mut w = auth
            .begin(&a, TxnOptions::publication(a.deadline()))
            .await
            .map_err(|e| format!("begin: {:?}", e.code()))?;
        let refused = w.put_if_revision(&other, &entry, None);
        let _ = w.rollback().await;
        match refused {
            Err(e) if e.code() == md::MD_VALUE_MALFORMED => Ok(()),
            Err(e) => Err(format!("R9 refusal {:?}", e.code())),
            Ok(()) => Err("an entry was accepted under another record's key".into()),
        }
    })
    .await;
    out.push(("s7_inline_page_and_directory", s7));

    // S14 (WP-D0-11 (e), SEAM-03 §3.12): `GuardedTxn::emit` over real TiKV. An event commits at its partition head's
    // next order and advances the head in the same pessimistic transaction; a rolled-back emit consumes no number (the
    // next committed event takes the same order: gap-free, INV-MD-30, INV-MD-31); the stored event decodes back; and
    // B's namespace finds nothing at A's position (INV-MD-03).
    let s14 = async {
        use nv_stx_metadata::authority::{OutboxEventDraft, OutboxEventKey};
        use nv_stx_metadata::outbox::EventClass;
        use nv_stx_metadata::records::outbox::OutboxEvent;
        let draft = |tag: u8| {
            Ok::<_, String>(OutboxEventDraft {
                event_id: ids(
                    nv_stx_types::id::OutboxEventId::from_bytes(run_bytes(tag)?),
                    "outbox event",
                )?,
                class: EventClass::AuditRequired,
                partition: 5,
                time_ns: 1,
                commit_id: None,
                policy_generation: 4,
                trace_id: None,
                data: vec![tag; 8],
            })
        };
        let (sa, sg) = (&a, &g1);
        // a write commit needs its reconcile identity (SEAM-20 INV-ERR-13): each commits with its own marker, as a
        // publication does
        let emit = |ev: OutboxEventDraft, commit: bool| async move {
            let mut t = auth
                .begin(sa, TxnOptions::publication(sa.deadline()))
                .await
                .map_err(|e| format!("begin: {:?}", e.code()))?;
            let at = match t.emit(ev).await {
                Ok(at) => at,
                Err(e) => {
                    let _ = t.rollback().await;
                    return Err(format!("emit: {:?}", e.code()));
                }
            };
            if commit {
                t.commit(Some(marker_s(&run_bytes(0x7F)?, bucket, "s14-outbox", sg)?))
                    .await
                    .map_err(|e| format!("commit: {:?}", e.code()))?;
            } else {
                let _ = t.rollback().await;
            }
            Ok::<_, String>(at)
        };
        let first = draft(0x71)?;
        let first_id = first.event_id;
        let one = emit(first, true).await?;
        let aborted = emit(draft(0x72)?, false).await?;
        let two = emit(draft(0x73)?, true).await?;
        if aborted.commit_order != one.commit_order + 1 || two.commit_order != one.commit_order + 1
        {
            return Err(format!(
                "orders {} / aborted {} / {}: not gap-free",
                one.commit_order, aborted.commit_order, two.commit_order
            ));
        }
        let at_one = OutboxEventKey {
            partition: one.partition,
            commit_order: one.commit_order,
            event: first_id,
        };
        let read = |s: MetadataScope| async move {
            let mut t = auth
                .begin(&s, TxnOptions::publication(s.deadline()))
                .await
                .map_err(|e| format!("begin: {:?}", e.code()))?;
            let v: Result<Option<Versioned<OutboxEvent>>, MdError> = t.get(&at_one).await;
            let _ = t.rollback().await;
            v.map_err(|e| format!("get: {:?}", e.code()))
        };
        let ev = read(a.clone())
            .await?
            .ok_or("A's committed event is not there")?
            .record;
        if ev.r#type != "nvstx.audit.required.v1"
            || ev.data != vec![0x71; 8]
            || ev.commit_order != one.commit_order
        {
            return Err(format!("A's event read back as {ev:?}"));
        }
        match read(b.clone()).await? {
            None => Ok(()),
            Some(_) => Err("B found A's outbox event".into()),
        }
    }
    .await;
    out.push(("s14_outbox_emit", s14));
    out.push((
        "s15_audit_sealer_reads",
        // boxed: the scope fields of the binding and installation grants grew this future past clippy's large_futures bound
        Box::pin(s15_audit_sealer_reads(auth, raw, &a, &b, bucket, &g1)).await,
    ));
    out.push(("s31_scoped_scan", s31_scoped_scan(auth, &a, &b).await));
    out.push((
        "s16_shared_lock_waiters",
        s16_shared_lock_waiters(auth, &a, bucket).await,
    ));
    out.push(("s20_insert_race", s20_insert_race(auth, &a, bucket).await));
    // (S4.19 T3, S4.19 PR-A) boxed: the scoped QuotaReservationKey, the wider ScopedRange and the transfer's bucket
    // in the metadata scope grew this future past clippy's large_futures bound
    out.push((
        "s21_abandon_race",
        Box::pin(s21_abandon_race(auth, &a, bucket)).await,
    ));
    out.push((
        "s22_writer_lock_ahead",
        s22_writer_lock_ahead(auth, raw, &a, bucket).await,
    ));
    // (S4.19 T3 re-merge) boxed: the fold's grant fields beside main's S5.8 `ingress_write` grew MetadataScope, and this
    // future with it, past clippy's large_futures bound
    out.push((
        "s26_first_lock_meets_a_newer_write",
        // boxed (clippy large_futures): the scope gate's provider-owned and binding arms, and S3.6 slice 3's credential
        // principal, grew this future
        Box::pin(s26_first_lock_meets_a_newer_write(auth, &a, bucket)).await,
    ));
    out.push((
        "s35_distinct_keys_share_one_outbox_head",
        s35_distinct_keys_share_one_outbox_head(auth, &a, bucket).await,
    ));
    out.push((
        "s29_grouped_publication",
        s29_grouped_publication(auth, raw, &a, bucket).await,
    ));
    // boxed: with the T3 and S3.6 slice 4 scope fields its future is past clippy's large_futures bound
    out.push((
        "s41_head_in_group",
        Box::pin(s41_head_in_group(auth, raw)).await,
    ));
    // S17-S18 need the servers' own counters; a run without the probe lists them as not run (the writer's job)
    if let Some(p) = probe {
        // boxed: `MetadataScope`'s S4.19 user-grant `target_user` field, on top of `binding_bucket` and `budget_grant`,
        // pushed this future past clippy's large_futures bound
        out.push((
            "s17_one_phase_commit",
            traced(
                "s17_one_phase_commit",
                Box::pin(s17_one_phase_commit(auth, &a, bucket, p)).await,
            ),
        ));
        // S19 before S18: S18 leaves the namespace's head and version families in two regions
        out.push((
            "s19_lock_ahead_one_request",
            traced(
                "s19_lock_ahead_one_request",
                // boxed: with the gate's remembered grant rows (CT-AUZ-34) its future is past clippy's large_futures bound
                Box::pin(s19_lock_ahead_one_request(auth, &a, bucket, p)).await,
            ),
        ));
        out.push((
            "s18_split_write_set_two_phase",
            traced(
                "s18_split_write_set_two_phase",
                // boxed: with the T3 and S3.6 scope fields its future is past clippy's large_futures bound
                Box::pin(s18_split_write_set_two_phase(auth, &a, bucket, p)).await,
            ),
        ));
    }
    // S9-S11 exist only in a test-doubles build; otherwise `not_built` names them and nothing is pushed
    #[cfg(feature = "test-doubles")]
    out.push((
        "s9_read_policy_state",
        s9_read_policy_state(auth, raw).await,
    ));
    #[cfg(all(feature = "bed-config-source", feature = "test-doubles"))]
    out.push((
        "s10_bed_seed_lookup_credential",
        s10_bed_seed_lookup_credential(auth, raw).await,
    ));
    #[cfg(feature = "test-doubles")]
    out.push((
        "s11_resolve_read",
        s11_resolve_read(auth, raw, &a, bucket).await,
    ));
    #[cfg(all(feature = "bed-config-source", feature = "test-doubles"))]
    out.push((
        "s12_bed_seed_bucket_policy_state",
        s12_bed_seed_bucket_policy_state(auth, raw).await,
    ));
    #[cfg(all(feature = "bed-config-source", feature = "test-doubles"))]
    out.push(("s13_exec_reads", s13_exec_reads(auth, raw).await));
    // S33 (S4.2 (h) M1 option (b)): storage's start-time rewrite of switched-off index definitions
    #[cfg(all(feature = "bed-config-source", feature = "test-doubles"))]
    out.push((
        "s33_bed_rewrite_index_definitions",
        s33_bed_rewrite_index_definitions(auth, raw).await,
    ));
    // S34 (S4.2 (h)): the built-in size index served through the broker search on real TiKV
    #[cfg(feature = "test-doubles")]
    out.push((
        "s34_size_index_search",
        Box::pin(s34_size_index_search(auth, raw)).await,
    ));
    #[cfg(feature = "test-doubles")]
    out.push((
        "s23_fenced_read_with_locks",
        s23_fenced_read_with_locks(auth, raw).await,
    ));
    // S40 (TrustedTime T2b-3): before S24 moves the GC safe point, since it reads one snapshot at an earlier timestamp
    out.push(("s40_time_state", s40_time_state(raw).await));
    // S27 after S18's split (head and version families in two regions, so a publication is not one-phase); its crash
    // cases wait out lock TTLs on fresh scopes, longer than the shared scope's deadline
    #[cfg(feature = "test-doubles")]
    if let Some(p) = probe {
        // boxed: `MetadataScope` grew by S2.7's `binding_bucket`, S4.19's `budget_grant` and S4.19 T3's
        // `ownership_bucket` fields together, which pushed this future past clippy's large_futures bound
        out.push((
            "s27_async_commit",
            traced(
                "s27_async_commit",
                Box::pin(s27_async_commit(auth, &|| scope(1, 2), bucket, p)).await,
            ),
        ));
    }
    // S24 last, after S27: its GC call cleans up locks across the whole keyspace (S27's crash cases are done by then)
    // and moves PD's GC safe point to about now
    #[cfg(feature = "test-doubles")]
    // on a fresh scope: S27 runs longer than the shared scope's deadline; S24's own, longer than its worst case
    out.push((
        "s24_mvcc_safe_point",
        match scope_within(1, 2, None, S24_SCOPE_DEADLINE) {
            Ok(fresh) => s24_mvcc_safe_point(raw, &fresh).await,
            Err(e) => Err(e),
        },
    ));
    // S31 (patch 0007): crashed-publication locks, resolved as client-go resolves them
    #[cfg(feature = "test-doubles")]
    out.push((
        "s31_crashed_publication_locks",
        // boxed (clippy large_futures, --all-features): 16632 bytes once the scope holds #3237's grants and main's
        // TimePolicyWrite slot; S4.19 T3's ownership bucket and budget grant grow it further
        Box::pin(s31_crashed_publication_locks(auth, raw, bucket)).await,
    ));
    // S32: the bench (A) crash replay's bed-only reads, on fresh scopes (it waits out a lock TTL)
    #[cfg(feature = "bed-config-source")]
    out.push((
        "s32_bed_replay_reads",
        // boxed (clippy large_futures, --all-features): 16680 bytes with #3237's cp-019 types; (S3.6 slice 3) and the
        // credential principal grew the scope past clippy's large_futures bound
        Box::pin(s32_bed_replay_reads(auth, raw, bucket, &g1)).await,
    ));
    // S42 (S6.23 J1): a joiner's window listing against DeleteBucket, the listing committed inside its transaction
    #[cfg(all(feature = "bed-config-source", feature = "test-doubles"))]
    out.push((
        "s42_listing_vs_delete_bucket",
        Box::pin(s42_listing_vs_delete_bucket(auth, raw)).await,
    ));
    // S43 (S6.23 J1a, #2522 review M1): a listing started after DeleteBucket's bucket lock and window scan never commits
    #[cfg(all(feature = "bed-config-source", feature = "test-doubles"))]
    out.push((
        "s43_listing_after_delete_bucket_lock",
        Box::pin(s43_listing_after_delete_bucket_lock(auth, raw)).await,
    ));
    // S44 (S6.23 M6b-1): two observers race one release; exactly one PROVISIONAL record commits with it
    #[cfg(feature = "bed-config-source")]
    out.push((
        "s44_release_audit_race",
        Box::pin(s44_release_audit_race(auth, raw)).await,
    ));
    // S45 (S6.23 M9-1): the product member methods and the membership fence, in every build (no feature gate)
    out.push((
        "s45_member_methods_product",
        Box::pin(s45_member_methods_product(auth, raw)).await,
    ));
    // S46 (S6.23 M9-2): the cluster administrator's declare and read of the membership record, in every build
    out.push((
        "s46_declare_cluster_member",
        Box::pin(s46_declare_cluster_member(auth, raw)).await,
    ));
    // S47 (S6.23 M9-2b): drain, the node's own Drained CAS and remove, with their races, in every build
    out.push((
        "s47_drain_remove_cluster_member",
        Box::pin(s47_drain_remove_cluster_member(auth, raw)).await,
    ));
    // S48 (S4.18 T2-1b): checkpoint tickets (barrier, concurrent opens, a GC tick, isolation, expiry), on its own
    // broker lease; about 70 s (it waits out a ticket's 60 s lease)
    #[cfg(feature = "test-doubles")]
    out.push(("s48_backup_ticket", Box::pin(s48_backup_ticket(raw)).await));
    // S58 (S4.32 S6r PR C, nv-stx-6e's L1): purpose 58's event and head move commit together, through commit_many
    #[cfg(feature = "test-doubles")]
    out.push((
        "s58_protection_audit_pairing",
        Box::pin(s58_protection_audit_pairing(auth, raw)).await,
    ));
    // S49 (S6.23 L1): a product member released after its silence, never while it renews, once
    out.push((
        "s49_release_member_product",
        Box::pin(s49_release_member_product(auth, raw)).await,
    ));
    // S30 last: it removes and rewrites the DeploymentDescriptor, restoring the served layout before it returns
    out.push((
        "s30_metadata_layout_refusals",
        s30_metadata_layout_refusals(auth, raw).await,
    ));
    out
}

/// S40 (TrustedTime T2b-3; owed by #1897's review M1 and nv-stx's SEAM-03 ruling (b)): CP-019's time state on real
/// TiKV, through an authority whose time writer is node `0x40…`.
/// - One snapshot: `read_time_state` answers TimePolicy and TimeFrontier from one timestamp. A raw snapshot at the
///   answer's `read_ts` holds exactly the bytes it answered, and a later CAS is not in it.
/// - A lost race: two CASes from the same expected bytes run at once. Exactly one is `Applied`; the other loses, as
///   `Conflict` or as the optimistic commit's `MD_CONFLICT`. The store holds the winner at revision 2.
/// - A stale expected value (the bytes before the race) is a `Conflict` naming the winner, and nothing is written.
///
/// The TimePolicy is seeded raw (CP-019 has no writer for it); both keys are deleted at the end.
async fn s40_time_state(raw: &TransactionClient) -> Result<(), String> {
    use nv_stx_cp_019_tikv_metadata::time_state::FrontierCas;
    use nv_stx_metadata::records::time_state::{
        TimeFrontier, TimePolicy, TimePolicySource, TimeSourceKind, decode_time_record,
        encode_time_record, time_frontier_key, time_policy_key,
    };
    use tikv_client::TimestampExt;
    let fail = |e: nv_stx_metadata::MdCodecError| e.to_string();
    let code = |e: MdError| e.code().to_string();
    let node = nv_stx_types::id::NodeId::from_bytes([0x40; 16]).map_err(|e| e.to_string())?;
    let auth = TikvAuthority::new(raw.clone()).with_time_writer(&node);
    let (pk, fk) = (
        time_policy_key().map_err(fail)?,
        time_frontier_key().map_err(fail)?,
    );
    let src = |id: &str| TimePolicySource {
        id: id.to_owned(),
        kind: TimeSourceKind::Nts as i32,
        endpoint_ref: format!("{id}.example:4460"),
        trust_anchor_ref: "file:/etc/ssl/certs/ca-certificates.crt".to_owned(),
    };
    let policy = TimePolicy::with_defaults(vec![src("a"), src("b")]);
    let f1 = TimeFrontier {
        hwm_lower_ms: 1_794_268_800_000,
        certified_by: node.as_bytes().to_vec(),
        generation: 1,
        test_clock: false,
    };
    let opts = || TransactionOptions::new_optimistic().drop_check(CheckLevel::Warn);
    let mut t = raw
        .begin_with_options(opts())
        .await
        .map_err(|e| e.to_string())?;
    t.put(
        pk.clone(),
        encode_time_record(&pk, &policy, 1).map_err(fail)?,
    )
    .await
    .map_err(|e| e.to_string())?;
    t.commit().await.map_err(|e| e.to_string())?;
    match auth.cas_time_frontier(None, &f1).await.map_err(code)? {
        FrontierCas::Applied => {}
        o => return Err(format!("first frontier write: {o:?}")),
    }
    let r1 = auth.read_time_state().await.map_err(code)?;
    if r1.policy.as_ref() != Some(&(policy.clone(), 1))
        || r1.frontier.as_ref() != Some(&(f1.clone(), 1))
    {
        return Err(format!("first read: {r1:?}"));
    }
    let raw1 = r1
        .frontier_raw
        .clone()
        .ok_or("first read: no frontier bytes")?;

    // the race: both from raw1, generation 2, different values
    let next = |ms: i64| TimeFrontier {
        hwm_lower_ms: f1.hwm_lower_ms + ms,
        generation: 2,
        ..f1.clone()
    };
    let (fa, fb) = (next(32_000), next(33_000));
    let (a, b) = tokio::join!(
        auth.cas_time_frontier(Some(&raw1), &fa),
        auth.cas_time_frontier(Some(&raw1), &fb)
    );
    let won = |r: &Result<FrontierCas, MdError>| matches!(r, Ok(FrontierCas::Applied));
    let lost = |r: &Result<FrontierCas, MdError>| match r {
        Ok(FrontierCas::Conflict { .. }) => true,
        Err(e) => e.code() == md::MD_CONFLICT,
        _ => false,
    };
    let winner = if won(&a) && lost(&b) {
        &fa
    } else if won(&b) && lost(&a) {
        &fb
    } else {
        return Err(format!(
            "race: exactly one must win, the other lose: {a:?} / {b:?}"
        ));
    };
    let r2 = auth.read_time_state().await.map_err(code)?;
    if r2.frontier.as_ref() != Some(&(winner.clone(), 2)) {
        return Err(format!("after the race: {:?}", r2.frontier));
    }

    // a stale expected: the pre-race bytes
    let f3 = TimeFrontier {
        hwm_lower_ms: winner.hwm_lower_ms + 1,
        generation: 3,
        ..f1.clone()
    };
    match auth
        .cas_time_frontier(Some(&raw1), &f3)
        .await
        .map_err(code)?
    {
        FrontierCas::Conflict { current: Some(c) } if &c == winner => {}
        o => return Err(format!("stale expected: {o:?}")),
    }

    // one snapshot: at r1's timestamp both keys hold exactly what r1 answered
    let mut snap = raw.snapshot(
        tikv_client::Timestamp::from_version(r1.read_ts),
        TransactionOptions::new_optimistic().read_only(),
    );
    let at_f = snap.get(fk.clone()).await.map_err(|e| e.to_string())?;
    let at_p = snap.get(pk.clone()).await.map_err(|e| e.to_string())?;
    if at_f.as_deref() != Some(raw1.as_slice()) {
        return Err("the snapshot at read_ts does not hold the frontier bytes answered".to_owned());
    }
    let p = at_p.ok_or("the snapshot at read_ts has no policy")?;
    if decode_time_record::<TimePolicy>(&pk, &p).map_err(fail)? != (policy, 1) {
        return Err("the snapshot at read_ts holds another policy".to_owned());
    }

    let mut t = raw
        .begin_with_options(opts())
        .await
        .map_err(|e| e.to_string())?;
    t.delete(pk).await.map_err(|e| e.to_string())?;
    t.delete(fk).await.map_err(|e| e.to_string())?;
    t.commit().await.map_err(|e| e.to_string())?;
    Ok(())
}

/// The namespace-domain class of a key: `ns.fam=0xNN` (the family byte after the 34-byte header) for scope(1, 2)'s
/// keys, else `other(<first 2 bytes>)`. Never more key bytes than the header (no object key bytes).
#[cfg(feature = "test-doubles")]
fn key_class(k: &[u8], header: &[u8]) -> String {
    match (k.starts_with(header), k.get(header.len())) {
        (true, Some(f)) => format!("ns.fam=0x{f:02x}"),
        (true, None) => "ns.header".to_owned(),
        (false, _) => format!("other({})", hex(&k[..k.len().min(2)])),
    }
}

/// Every lock of scope(1, 2)'s key range at a fresh timestamp, one line each (#1521 kind-2 repro).
#[cfg(feature = "test-doubles")]
async fn lock_census(raw: &TransactionClient, header: &[u8], at: &str) -> Result<String, String> {
    let hi = nv_stx_metadata::key::strinc(header).map_err(|e| e.to_string())?;
    let ts = raw.current_timestamp().await.map_err(|e| e.to_string())?;
    let locks = raw
        .scan_locks(&ts, header.to_vec()..hi, 1024)
        .await
        .map_err(|e| format!("scan_locks: {e}"))?;
    let mut out = format!("  census[{at}] {} lock(s)", locks.len());
    for l in &locks {
        out.push_str(&format!(
            "\n    key={} primary={} primary_in_range={} type={} start_ts={} for_update_ts={} min_commit_ts={} ttl={} async={} secondaries={}",
            key_class(&l.key, header),
            key_class(&l.primary_lock, header),
            l.primary_lock.starts_with(header),
            l.lock_type,
            l.lock_version,
            l.lock_for_update_ts,
            l.min_commit_ts,
            l.lock_ttl,
            l.use_async_commit,
            l.secondaries.len()
        ));
    }
    Ok(out)
}

/// The vendored client's CheckTxnStatus/ResolveLock lines since the last call (test hooks), distinct in order.
#[cfg(feature = "test-doubles")]
fn take_resolve_log() -> String {
    let mut g = tikv_client::nvstx_hooks::switches::RESOLVE_LOG
        .lock()
        .map(|mut g| std::mem::take(&mut *g))
        .unwrap_or_default();
    let n = g.len();
    g.dedup();
    let mut out = format!("  resolve-log {n} line(s), distinct in order:");
    for l in g.iter().take(12) {
        out.push_str(&format!("\n    {l}"));
    }
    out
}

/// One S31 object of scope(1, 2): the publication's head key (its primary), version key, generation and commit.
#[cfg(feature = "test-doubles")]
struct S31Obj {
    k: String,
    head: Vec<u8>,
    ver: Vec<u8>,
    g: InternalGenerationId,
    c: [u8; 16],
}

#[cfg(feature = "test-doubles")]
fn s31_obj(bucket: BucketId, k: &str, tag: u8) -> Result<S31Obj, String> {
    let (t, n, b) = ([1u8; 16], [2u8; 16], *bucket.as_bytes());
    let fail = |e: nv_stx_metadata::error::MdCodecError| e.to_string();
    let g = generation(tag)?;
    let mut hk = KeyBuf::namespace(&t, &n, 0x10).map_err(fail)?;
    hk.id(&b).map_err(fail)?.esc(k.as_bytes());
    let head = hk.finish().map_err(fail)?;
    let mut group = KeyBuf::object_group(&t, &n, &b, k.as_bytes(), 0x11)
        .map_err(fail)?
        .finish()
        .map_err(fail)?;
    group.pop();
    let ver = [group.as_slice(), &[0x11], g.as_bytes()].concat();
    Ok(S31Obj {
        k: k.to_owned(),
        head,
        ver,
        g,
        c: run_bytes(tag)?,
    })
}

/// Begins shape `shape`'s publication of `o` on `raw` and stops it where a kill -9 can: A locks the head (primary) and
/// the version; B locks only the version, naming the head as primary (the primary's shard never landed); C as B, then
/// the version's async-commit prewrite lands. A crashed one (`live` false) sends no heartbeat, so each lock keeps its
/// own TTL (pessimistic 20 s); a live one (the deny arm's owner) heartbeats every 2 s, extending its TTL as a running
/// client does. Returns the transaction (dropped by the caller with no commit and no rollback, or kept by the deny
/// arm) and its start_ts.
#[cfg(feature = "test-doubles")]
async fn s31_crash(
    raw: &TransactionClient,
    o: &S31Obj,
    shape: char,
    live: bool,
) -> Result<(tikv_client::Transaction, u64), String> {
    use std::sync::atomic::Ordering::Relaxed;
    use tikv_client::TimestampExt;
    use tikv_client::nvstx_hooks::switches as h;
    use tikv_client::transaction::HeartbeatOption;
    let beat = if live {
        HeartbeatOption::FixedTime(Duration::from_secs(2))
    } else {
        HeartbeatOption::NoHeartbeat
    };
    let mut t = raw
        .begin_with_options(
            TransactionOptions::new_pessimistic()
                .use_async_commit()
                .heartbeat_option(beat)
                .drop_check(CheckLevel::None),
        )
        .await
        .map_err(|e| format!("begin: {e}"))?;
    let start = t.start_timestamp().version();
    let r = if shape == 'A' {
        t.lock_keys(vec![o.head.clone(), o.ver.clone()]).await
    } else {
        if let Ok(mut p) = h::PRIMARY_OVERRIDE.lock() {
            *p = Some(o.head.clone());
        }
        let mut r = t.lock_keys(vec![o.ver.clone()]).await;
        if shape == 'C' && r.is_ok() {
            h::STOP_AFTER_PREWRITE.store(true, Relaxed);
            r = match t.put(o.ver.clone(), b"s31-garbage".to_vec()).await {
                Ok(()) => t.commit().await.map(|_| ()),
                Err(e) => Err(e),
            };
            h::STOP_AFTER_PREWRITE.store(false, Relaxed);
        }
        if let Ok(mut p) = h::PRIMARY_OVERRIDE.lock() {
            *p = None;
        }
        r
    };
    r.map_err(|e| format!("shape {shape} crash step: {e}"))?;
    Ok((t, start))
}

/// The locks of `header`'s range at or before `ts` (a fresh timestamp when `None`).
#[cfg(feature = "test-doubles")]
async fn s31_locks(
    raw: &TransactionClient,
    header: &[u8],
    ts: Option<&tikv_client::Timestamp>,
) -> Result<Vec<tikv_client::ProtoLockInfo>, String> {
    let hi = nv_stx_metadata::key::strinc(header).map_err(|e| e.to_string())?;
    let now = match ts {
        Some(t) => t.clone(),
        None => raw.current_timestamp().await.map_err(|e| e.to_string())?,
    };
    raw.scan_locks(&now, header.to_vec()..hi, 4096)
        .await
        .map_err(|e| format!("scan_locks: {e}"))
}

/// PD's physical clock now, in milliseconds (the clock lock TTLs are measured against).
#[cfg(feature = "test-doubles")]
async fn s31_now_ms(raw: &TransactionClient) -> Result<i64, String> {
    raw.current_timestamp()
        .await
        .map(|t| t.physical)
        .map_err(|e| e.to_string())
}

/// When the earliest of `start`'s locks expires (its start_ts's physical ms plus its own TTL), in PD milliseconds.
#[cfg(feature = "test-doubles")]
async fn s31_expiry(raw: &TransactionClient, header: &[u8], start: u64) -> Result<i64, String> {
    s31_locks(raw, header, None)
        .await?
        .iter()
        .filter(|l| l.lock_version == start)
        .map(|l| {
            i64::try_from(l.lock_version >> 18)
                .unwrap_or(i64::MAX)
                .saturating_add(i64::try_from(l.lock_ttl).unwrap_or(i64::MAX))
        })
        .min()
        .ok_or_else(|| format!("S31: no lock of start_ts {start}"))
}

/// S31 mixed (patch 0007 review M1): ONE transaction's expired shape-B pessimistic lock `s1` (its primary, the head,
/// never locked) and its prewrite (Put) lock `s2`, met by a reader in ONE resolve batch, the pessimistic lock first.
/// The owner is alive but slow: its 2PC prewrite lands one key per wave (test hook `PREWRITE_WAVES`): `s2`'s Put;
/// then, after the reader saw both locks, `s1`'s Lock; then, after the reader resolved, its primary (an unlocked
/// Insert, `DoConstraintCheck`), and it commits. `s1`'s CheckTxnStatus answers LockNotExistDoNothing, a status that
/// is not final (client-go's StatusCacheable/IsRolledBack exclude it): reused for `s2`, it rolls `s2` back with no
/// rollback record on the primary, so the owner's primary commits and `s2` is lost. Pass: never lost (the head and
/// `s2` both committed with the owner's commit reported, or neither with its commit refused).
#[cfg(feature = "test-doubles")]
async fn s31_mixed(
    raw: &TransactionClient,
    bucket: BucketId,
    header: &[u8],
) -> Result<Vec<String>, String> {
    use std::sync::atomic::Ordering::Relaxed;
    use tikv_client::TimestampExt;
    use tikv_client::nvstx_hooks::switches as h;
    use tikv_client::transaction::HeartbeatOption;
    struct Waves;
    impl Drop for Waves {
        fn drop(&mut self) {
            if let Ok(mut w) = h::PREWRITE_WAVES.lock() {
                w.clear();
            }
            h::PREWRITE_GATE.store(0, Relaxed);
            h::PREWRITE_WAVES_SENT.store(0, Relaxed);
        }
    }
    let o = s31_obj(bucket, "s31/mixed", 0x38)?;
    let (head, s1) = (o.head.clone(), o.ver.clone());
    let s2 = s31_obj(bucket, "s31/mixed", 0x39)?.ver;
    let mut lines = Vec::new();
    let mut owner = raw
        .begin_with_options(
            TransactionOptions::new_pessimistic()
                .heartbeat_option(HeartbeatOption::NoHeartbeat)
                .drop_check(CheckLevel::None),
        )
        .await
        .map_err(|e| format!("mixed begin: {e}"))?;
    let start = owner.start_timestamp().version();
    if let Ok(mut p) = h::PRIMARY_OVERRIDE.lock() {
        *p = Some(head.clone());
    }
    let locked = owner.lock_keys(vec![s1.clone()]).await;
    if let Ok(mut p) = h::PRIMARY_OVERRIDE.lock() {
        *p = None;
    }
    locked.map_err(|e| format!("mixed lock s1: {e}"))?;
    owner
        .put(s2.clone(), b"s31-mixed-s2".to_vec())
        .await
        .map_err(|e| format!("mixed put s2: {e}"))?;
    owner
        .insert_unlocked(head.clone(), b"s31-mixed-head".to_vec())
        .await
        .map_err(|e| format!("mixed insert head: {e}"))?;
    let _waves = Waves;
    if let Ok(mut w) = h::PREWRITE_WAVES.lock() {
        *w = vec![s2.clone(), s1.clone(), head.clone()];
    }
    h::PREWRITE_GATE.store(0, Relaxed);
    h::PREWRITE_WAVES_SENT.store(0, Relaxed);
    let sent = |n: u64| async move {
        for _ in 0..1200 {
            if h::PREWRITE_WAVES_SENT.load(Relaxed) >= n {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Err(format!("mixed: prewrite wave {n} never landed"))
    };
    let drive = async {
        sent(1).await?;
        // past both locks' TTL (each its start_ts's physical ms plus its own TTL)
        let mut batch = Vec::new();
        for _ in 0..60 {
            let locks: Vec<_> = s31_locks(raw, header, None)
                .await?
                .into_iter()
                .filter(|l| l.lock_version == start)
                .collect();
            let expiry = locks
                .iter()
                .map(|l| {
                    i64::try_from(l.lock_version >> 18)
                        .unwrap_or(i64::MAX)
                        .saturating_add(i64::try_from(l.lock_ttl).unwrap_or(i64::MAX))
                })
                .max()
                .ok_or("mixed: no lock of the owner")?;
            if s31_now_ms(raw).await? > expiry + 500 {
                batch = locks;
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let pick = |k: &[u8]| batch.iter().find(|l| l.key == k).cloned();
        let (l1, l2) = match (pick(&s1), pick(&s2)) {
            (Some(a), Some(b)) => (a, b),
            _ => {
                return Err(format!(
                    "mixed: {} lock(s) past the TTL, want s1 and s2",
                    batch.len()
                ));
            }
        };
        let types = format!(
            "s1 type={} s2 type={}, head locked={}",
            l1.lock_type,
            l2.lock_type,
            pick(&head).is_some()
        );
        if l1.lock_type != 5 || l2.lock_type != 0 || pick(&head).is_some() {
            return Err(format!(
                "mixed: wrong shape past the TTL: {types} (want 5, 0, false)"
            ));
        }
        // the owner's s1 prewrite lands between the reader's look and its resolution
        h::PREWRITE_GATE.store(1, Relaxed);
        sent(2).await?;
        let ts = raw.current_timestamp().await.map_err(|e| e.to_string())?;
        let live = raw
            .resolve_locks(vec![l1, l2], ts, tikv_client::Backoff::no_backoff())
            .await;
        let r = format!(
            "mixed: one batch [s1 pessimistic, s2 put] past the TTL ({types}) -> {:?}",
            live.as_ref().map(|l| l.len()).map_err(|e| e.to_string())
        );
        // the owner's primary lands, then it commits
        h::PREWRITE_GATE.store(2, Relaxed);
        Ok::<_, String>(r)
    };
    let (committed, driven) = tokio::join!(owner.commit(), async {
        let d = drive.await;
        if d.is_err() {
            // release the owner's waves so its commit returns
            h::PREWRITE_GATE.store(u64::MAX, Relaxed);
        }
        d
    });
    lines.push(driven?);
    lines.push(take_resolve_log());
    if committed.is_err() {
        let _ = owner.rollback().await;
    }
    let at = raw.current_timestamp().await.map_err(|e| e.to_string())?;
    let mut snap = raw.snapshot(at, TransactionOptions::new_optimistic().read_only());
    let got_head = snap
        .get(head.clone())
        .await
        .map_err(|e| format!("mixed read head: {e}"))?;
    let got_s2 = snap
        .get(s2.clone())
        .await
        .map_err(|e| format!("mixed read s2: {e}"))?;
    let left = s31_locks(raw, header, None)
        .await?
        .iter()
        .filter(|l| l.lock_version == start)
        .count();
    lines.push(format!(
        "mixed: the owner's commit -> {}; head committed {}, s2 committed {}, its locks left {left}",
        // the error's shape is in the resolve log (labels only: the error's text carries key bytes)
        if committed.is_ok() { "Ok" } else { "refused" },
        got_head.is_some(),
        got_s2.is_some()
    ));
    // the owner's test values are not CP-019 records: remove them
    raw_write(raw, head.clone(), None).await?;
    raw_write(raw, s2.clone(), None).await?;
    let fail = |why: &str| Err(format!("S31 mixed: {why}\n{}", lines.join("\n")));
    if got_head.is_some() && got_s2.is_none() {
        return fail("the owner's primary committed but its secondary s2 was rolled back (LOST)");
    }
    if got_head.is_some() != got_s2.is_some() || committed.is_ok() != got_head.is_some() {
        return fail("the outcome is not all-or-nothing as the owner's commit reported");
    }
    if left > 0 {
        return fail("the owner's locks are left");
    }
    Ok(lines)
}

/// S31 (#1521 kind 2, real TiKV; vendored-client patch 0007): the lock shapes a kill -9 of a CP-019 publication can
/// leave (`s31_crash`: A, B, C), and how each is resolved, as client-go resolves them (lock_resolver.go @ a0d0bf6):
/// - reader path (a CP-019 publication of the same object, the replay's), no cleanup: inside the lock's TTL the lock
///   may be a live owner's, so it is waited on, never removed (the publication fails); past the TTL the dead
///   transaction is rolled back (`rollback_if_not_exist`, `PessimisticRollback` for a pessimistic lock) and the
///   publication succeeds, its census empty;
/// - cleanup path (the client's `cleanup_locks` over the namespace range, GC semantics): fresh crashes are removed at
///   once, whatever their TTL, `resolved_locks` = the locks actually removed, and each object then publishes;
/// - deny arm: a LIVE owner holding a shape-B lock (its primary not yet locked) inside its TTL is waited on, not rolled
///   back, by the reader path, and the owner then locks its primary, writes and commits;
/// - mixed (`s31_mixed`, review M1): a pessimistic lock's non-final status is never reused for its transaction's
///   prewrite lock in the same batch.
///
/// Each reader-path shape crashes just before its own publication, and the deny arm's owner just before the reader's,
/// so the wait inside the TTL is asserted; a publication that outlasts the TTL proves nothing and fails the scenario.
///
/// Before patch 0007 the reader path failed with `txn_not_found` forever and `cleanup_locks` counted pessimistic
/// locks it left in place (#1521 bed, `resolved=80` on every pass).
#[cfg(feature = "test-doubles")]
async fn s31_crashed_publication_locks(
    auth: &TikvAuthority,
    raw: &TransactionClient,
    bucket: BucketId,
) -> Result<(), String> {
    let header = [&[0x01u8, 0x30][..], &[1u8; 16], &[2u8; 16]].concat();
    // each publication takes a fresh scope (its deadline is 60 s; the scenario runs longer)
    let mut report = vec!["S31".to_owned()];
    macro_rules! check {
        ($cond:expr, $($why:tt)*) => {
            if !$cond {
                report.push(take_resolve_log());
                return Err(format!("{}\n{}", format!($($why)*), report.join("\n")));
            }
        };
    }
    let mine = |locks: &[tikv_client::ProtoLockInfo], start: u64| {
        locks.iter().filter(|l| l.lock_version == start).count()
    };
    let _ = take_resolve_log();

    // mixed: one batch of a pessimistic lock with a non-final status and a prewrite lock of the same transaction
    report.extend(Box::pin(s31_mixed(raw, bucket, &header)).await?);

    // reader path: each shape crashes just before its own publication, which must end inside the lock's TTL and be
    // refused with the locks kept (a publication that outlasts the TTL proves no wait: a failure, never a pass); then,
    // past every TTL, each publishes
    let mut dead = Vec::new();
    let mut last_expiry = 0i64;
    for (shape, tag) in [('A', 0x31u8), ('B', 0x32), ('C', 0x33)] {
        let o = s31_obj(bucket, &format!("s31/r{shape}"), tag)?;
        let (t, start) = s31_crash(raw, &o, shape, false).await?;
        drop(t);
        let n = mine(&s31_locks(raw, &header, None).await?, start);
        report.push(format!(
            "reader {shape}: crashed start_ts={start}, {n} lock(s)"
        ));
        check!(n > 0, "S31 reader {shape}: the crash left no lock");
        report.push(lock_census(raw, &header, &format!("reader {shape}, after its crash")).await?);
        let expires = s31_expiry(raw, &header, start).await?;
        last_expiry = last_expiry.max(expires);
        let p = publish(auth, &scope(1, 2)?, bucket, &o.k, &o.g, &o.c, None).await;
        let end = s31_now_ms(raw).await?;
        let left = mine(&s31_locks(raw, &header, None).await?, start);
        let inside = end < expires;
        report.push(format!(
            "reader {shape}: publish -> {:?}, its locks left {left}, ended {} ms {} the lock's expiry",
            p.as_ref().map(|_| ()).map_err(|e| e.code()),
            (expires - end).abs(),
            if inside { "before" } else { "after" }
        ));
        check!(
            inside,
            "S31 reader {shape}: INCONCLUSIVE: the publication outlasted the lock's TTL, so its wait is unproven"
        );
        check!(
            p.is_err(),
            "S31 reader {shape}: published over a lock inside its TTL"
        );
        check!(
            left > 0,
            "S31 reader {shape}: a lock inside its TTL was removed"
        );
        dead.push((shape, o, start));
    }
    report.push(take_resolve_log());
    // past every lock's TTL (each its start_ts's physical ms plus its own TTL)
    let wait = last_expiry.saturating_sub(s31_now_ms(raw).await?) + 2_000;
    tokio::time::sleep(Duration::from_millis(u64::try_from(wait).unwrap_or(0))).await;
    for (shape, o, start) in &dead {
        // the kernel's retry of MD_CONFLICT, bounded: a try may only fail on TiKV's one-phase-commit decline (a
        // publication that waited past the 2 s async-commit window commits too late for 1PC; CP-019 rolls it back,
        // turns 1PC off and answers MD_CONFLICT, so the retry commits in two phases), never on a lock
        let mut p = publish(auth, &scope(1, 2)?, bucket, &o.k, &o.g, &o.c, None).await;
        let mut tries = 1;
        while p.is_err() && tries < 3 {
            let log = take_resolve_log();
            let declined = log.contains("-> Err(OnePcFailure)");
            report.push(format!(
                "reader {shape}: publish past the TTL try {tries} -> {:?} (1PC declined: {declined})\n{log}",
                p.as_ref().map(|_| ()).map_err(|e| e.code())
            ));
            check!(
                declined,
                "S31 reader {shape}: a publication past the TTL failed other than by a 1PC decline (kind 2)"
            );
            p = publish(auth, &scope(1, 2)?, bucket, &o.k, &o.g, &o.c, None).await;
            tries += 1;
        }
        let left = mine(&s31_locks(raw, &header, None).await?, *start);
        report.push(format!(
            "reader {shape}: publish past the TTL -> {:?} after {tries} tr(ies), its locks left {left}",
            p.as_ref().map(|_| ()).map_err(|e| e.code())
        ));
        check!(
            p.is_ok(),
            "S31 reader {shape}: no publication past the TTL (kind 2)"
        );
        check!(
            left == 0,
            "S31 reader {shape}: locks left after the publication"
        );
    }
    report.push(take_resolve_log());

    // cleanup path: fresh crashes A, B, C (inside their TTL), cleanup_locks over the namespace range at a fresh ts
    let mut dead = Vec::new();
    for (shape, tag) in [('A', 0x34u8), ('B', 0x35), ('C', 0x36)] {
        let o = s31_obj(bucket, &format!("s31/c{shape}"), tag)?;
        let (t, start) = s31_crash(raw, &o, shape, false).await?;
        drop(t);
        dead.push((shape, o, start));
    }
    let ts = raw.current_timestamp().await.map_err(|e| e.to_string())?;
    let before = s31_locks(raw, &header, Some(&ts)).await?;
    for (shape, _, start) in &dead {
        report.push(format!(
            "cleanup {shape}: start_ts={start}, {} lock(s)",
            mine(&before, *start)
        ));
    }
    report.push(lock_census(raw, &header, "cleanup, before").await?);
    let hi = nv_stx_metadata::key::strinc(&header).map_err(|e| e.to_string())?;
    let r = raw
        .cleanup_locks(
            header.clone()..hi,
            &ts,
            tikv_client::transaction::ResolveLocksOptions::default(),
        )
        .await
        .map_err(|e| format!("cleanup_locks: {e}"))?;
    let after = s31_locks(raw, &header, Some(&ts)).await?;
    let removed = before.len().saturating_sub(after.len());
    report.push(format!(
        "cleanup: resolved_locks={} removed={removed} (before {}, after {}) key_error={} region_error={}",
        r.resolved_locks,
        before.len(),
        after.len(),
        r.key_error.is_some(),
        r.region_error.is_some()
    ));
    report.push(take_resolve_log());
    check!(
        r.key_error.is_none() && r.region_error.is_none(),
        "S31 cleanup: an error"
    );
    check!(
        r.resolved_locks == removed,
        "S31 cleanup: resolved_locks {} is not the {removed} locks removed",
        r.resolved_locks
    );
    for (shape, o, start) in &dead {
        let left = mine(&after, *start);
        check!(left == 0, "S31 cleanup {shape}: {left} lock(s) left");
        let p = publish(auth, &scope(1, 2)?, bucket, &o.k, &o.g, &o.c, None).await;
        report.push(format!(
            "cleanup {shape}: publish -> {:?}",
            p.as_ref().map(|_| ()).map_err(|e| e.code())
        ));
        check!(
            p.is_ok(),
            "S31 cleanup {shape}: no publication after the cleanup"
        );
    }

    // deny arm: a LIVE owner's shape-B lock inside its TTL is waited on, not rolled back, and its commit succeeds
    let o = s31_obj(bucket, "s31/live", 0x37)?;
    let (mut owner, start) = s31_crash(raw, &o, 'B', true).await?;
    let _ = take_resolve_log();
    let expires = s31_expiry(raw, &header, start).await?;
    let t0 = s31_now_ms(raw).await?;
    let p = publish(auth, &scope(1, 2)?, bucket, &o.k, &o.g, &o.c, None).await;
    let t1 = s31_now_ms(raw).await?;
    let locks = s31_locks(raw, &header, None).await?;
    let left = mine(&locks, start);
    let ttl = locks
        .iter()
        .filter(|l| l.lock_version == start)
        .map(|l| l.lock_ttl)
        .max();
    let inside = t1 < expires;
    report.push(format!(
        "deny: publish over a live owner's lock -> {:?} after {} ms, ended {} ms {} the lock's expiry, its locks \
         left {left} (ttl now {ttl:?})",
        p.as_ref().map(|_| ()).map_err(|e| e.code()),
        t1 - t0,
        (expires - t1).abs(),
        if inside { "before" } else { "after" }
    ));
    report.push(take_resolve_log());
    // the reader must give up while the owner's lock is live, so it must have waited, not rolled back; a reader that
    // outlived the TTL proves nothing: a failure, never a pass
    if !inside || p.is_ok() || left == 0 {
        let _ = owner.rollback().await;
    }
    check!(
        inside,
        "S31 deny: INCONCLUSIVE: the reader outlived the owner's TTL, so its wait is unproven"
    );
    check!(p.is_err(), "S31 deny: published over a live owner's lock");
    check!(left > 0, "S31 deny: a live owner's lock was rolled back");
    let committed = async {
        owner.lock_keys(vec![o.head.clone()]).await?;
        owner.put(o.ver.clone(), b"s31-live".to_vec()).await?;
        owner.commit().await
    }
    .await;
    report.push(format!(
        "deny: the owner locks its primary, writes, commits -> {:?}",
        committed.as_ref().map(|_| ()).map_err(|e| e.to_string())
    ));
    let at = raw.current_timestamp().await.map_err(|e| e.to_string())?;
    let got = raw
        .snapshot(at, TransactionOptions::new_optimistic().read_only())
        .get(o.ver.clone())
        .await
        .map_err(|e| format!("deny read: {e}"))?;
    if committed.is_err() {
        let _ = owner.rollback().await;
    }
    check!(
        committed.is_ok(),
        "S31 deny: the live owner's commit failed"
    );
    check!(
        got.as_deref() == Some(&b"s31-live"[..]),
        "S31 deny: the owner's committed write is not readable (silent loss)"
    );
    // the owner's test value is not a CP-019 record: remove it
    raw_write(raw, o.ver.clone(), None).await?;
    report.push(lock_census(raw, &header, "end").await?);
    eprintln!("{}", report.join("\n"));
    Ok(())
}

/// S42 (S6.23 J1, nv-stx3's SEAM-11 condition 4 by conflict): a window listing by a node the bed's holders do not name
/// (a joiner, J) against a DeleteBucket by node M, in the run's own namespace `0x42` with a bucket, a name and node IDs
/// drawn for the run.
/// - DENY (the exact interleaving): M's DeleteBucket transaction begins (start timestamp taken); J's listing then adds
///   the bucket (CP-019 `bed_put_node_window`: the bucket record read for update, a Lock write, J1a) and commits; then
///   the DeleteBucket runs and must refuse (`MD_BUCKET_NOT_EMPTY`, J1b's scan after its bucket lock) or conflict
///   (`MD_CONFLICT`), and never commits `Deleting`.
/// - ALLOW: J's row drained (lists nothing), the same DeleteBucket commits, which also proves the DENY left the bucket
///   `Active` (a `Deleting` bucket is `ERR_CONCEALED_NOT_FOUND`).
/// - DENY: a listing of the `Deleting` bucket afterwards is refused (`ERR_CONCEALED_NOT_FOUND`) and writes nothing.
///
/// J's row is removed at the end.
#[cfg(all(feature = "bed-config-source", feature = "test-doubles"))]
async fn s42_listing_vs_delete_bucket(
    auth: &TikvAuthority,
    raw: &TransactionClient,
) -> Result<(), String> {
    use nv_stx_cp_019_tikv_metadata::bucket_admin::{
        CreateBucketRequest, DeleteBucketRequest, create_bucket, delete_bucket_fenced,
        delete_bucket_fenced_racing,
    };
    use nv_stx_metadata::authority::{
        NamespaceKey, NodeWindowKey, OP_CREATE_BUCKET, OP_DELETE_BUCKET,
    };
    use nv_stx_metadata::records::node_window::NodeWindow;
    use nv_stx_types::id::{BucketEncryptionProfileId, NodeId, SecurityDomainId};
    let code = |e: &MdError| format!("{:?}", e.code());
    let c = scope_for(1, 0x42, Some(OP_CREATE_BUCKET))?;
    let d = scope_for(1, 0x42, Some(OP_DELETE_BUCKET))?;
    let ns = nv_stx_types::NamespaceScope {
        tenant: d.tenant_id().ok_or("tenant")?,
        namespace: d.namespace_id().ok_or("namespace")?,
    };
    let me = ids(NodeId::from_bytes(run_bytes(0x4D)?), "node M")?;
    let j = ids(NodeId::from_bytes(run_bytes(0x4A)?), "node J")?;
    let b = ids(BucketId::from_bytes(run_bytes(0x42)?), "bucket")?;
    let name: String = b
        .as_bytes()
        .iter()
        .skip(2)
        .take(6)
        .map(|x| format!("{x:02x}"))
        .collect();
    let name = format!("s42-{name}");
    step_ok(
        Box::pin(create_bucket(
            auth,
            &CreateBucketRequest {
                scope: &c,
                bucket: b,
                name: name.as_bytes(),
                encryption_profile: ids(
                    BucketEncryptionProfileId::from_bytes([0x40; 16]),
                    "profile",
                )?,
                security_domain: ids(SecurityDomainId::from_bytes([0x41; 16]), "domain")?,
                created_at_ns: 1_700_000_000_000_000_000,
                commit_id: ids(CommitId::from_bytes(run_bytes(0xC1)?), "commit")?,
                object_lock: None,
                metered: false,
            },
        ))
        .await,
        "create",
    )?;
    let row = |buckets: Vec<Vec<u8>>, s: u64| NodeWindow {
        node: j.as_bytes().to_vec(),
        s,
        mark: 1,
        buckets,
        epoch: 1,
        seen: 0,
        features: 0,
    };
    let del = |cid: [u8; 16]| -> Result<DeleteBucketRequest<'_>, String> {
        Ok(DeleteBucketRequest {
            scope: &d,
            bucket: b,
            commit_id: ids(CommitId::from_bytes(cid), "commit")?,
        })
    };
    let jkey = NodeWindowKey { node: j }
        .encode_in(&ns)
        .map_err(|e| format!("key: {}", code(&e)))?;
    let result: Result<(), String> = async {
        // DENY: the listing commits after the DeleteBucket began and before it reads or commits anything
        let listed = std::sync::Mutex::new(None);
        let racer = async {
            let r = auth
                .bed_put_node_window(&ns, &row(vec![b.as_bytes().to_vec()], 10), None)
                .await;
            *listed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(r);
        };
        let first = del(run_bytes(0xD1)?)?;
        let got = Box::pin(delete_bucket_fenced_racing(
            auth,
            &first,
            &[],
            Some(me),
            racer,
        ))
        .await;
        let rev = match listed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            Some(Ok(rev)) => rev,
            Some(Err(e)) => return Err(format!("the racing listing did not commit: {}", code(&e))),
            None => return Err("the racing listing never ran".into()),
        };
        match got {
            Err(e) if e.code() == md::MD_BUCKET_NOT_EMPTY || e.code() == md::MD_CONFLICT => {}
            Err(e) => {
                return Err(format!(
                    "DeleteBucket after the racing listing: {}",
                    code(&e)
                ));
            }
            Ok(_) => {
                return Err(
                    "DeleteBucket committed Deleting under a listing committed inside it".into(),
                );
            }
        }
        // ALLOW: J's row drained, the DeleteBucket commits (so the DENY left the bucket Active)
        let rev = auth
            .bed_put_node_window(&ns, &row(Vec::new(), 11), Some(rev))
            .await
            .map_err(|e| format!("drain: {}", code(&e)))?;
        let second = del(run_bytes(0xD2)?)?;
        step_ok(
            Box::pin(delete_bucket_fenced(auth, &second, &[], Some(me))).await,
            "DeleteBucket after the drain",
        )?;
        // DENY: a listing of the Deleting bucket is refused and writes nothing
        expect_code(
            auth.bed_put_node_window(&ns, &row(vec![b.as_bytes().to_vec()], 12), Some(rev))
                .await,
            err::ERR_CONCEALED_NOT_FOUND,
        )?;
        let after = auth
            .bed_node_window(&ns, j)
            .await
            .map_err(|e| format!("read J: {}", code(&e)))?;
        match after {
            Some((w, r)) if r == rev && w.buckets.is_empty() => Ok(()),
            other => Err(format!("a refused listing wrote: {other:?}")),
        }
    }
    .await;
    raw_write(raw, jkey, None).await?;
    result
}

/// How long S43's hook holds DeleteBucket's commit back while the racing listing runs (well under a lock TTL, so no
/// reader resolves the DeleteBucket's pessimistic lock as dead).
#[cfg(all(feature = "bed-config-source", feature = "test-doubles"))]
const S43_HOLD: Duration = Duration::from_millis(300);

/// One raw read outside the authority, at a fresh timestamp (rolled back).
async fn raw_get(raw: &TransactionClient, k: Vec<u8>) -> Result<Option<Vec<u8>>, String> {
    let opts = TransactionOptions::new_optimistic().drop_check(CheckLevel::Warn);
    let mut t = raw
        .begin_with_options(opts)
        .await
        .map_err(|e| format!("raw begin: {e}"))?;
    let v = t.get(k).await.map_err(|e| format!("raw get: {e}"));
    let _ = t.rollback().await;
    v
}

/// S44 (S6.23 M6b-1, the XO's ruling q135): members X and Z race the release of Y (`release_member`, both over
/// the same record revision and the same observation, run concurrently on this task). Exactly one answers `Released`;
/// the other answers `Changed` (its locked read saw the winner's record) or `MD_CONFLICT`. The infrastructure stream
/// then holds exactly one new AuditEvent `0x12`, at the head's `next_seq` before the race, naming the winner as
/// `released_by` and Y as `member` (PROVISIONAL, the record's new epoch), the head moved by exactly one, and no row at
/// the next seq: the loser wrote no record. The planted record, the event and the head are removed afterwards.
#[cfg(feature = "bed-config-source")]
async fn s44_release_audit_race(
    auth: &TikvAuthority,
    raw: &TransactionClient,
) -> Result<(), String> {
    use nv_stx_cp_019_tikv_metadata::authority::{MemberActivity, ReleaseOutcome};
    use nv_stx_cp_019_tikv_metadata::membership_audit::ReleaseAuditIds;
    use nv_stx_metadata::records::cluster_membership::{
        ClusterMembership, Member, MemberState, cluster_membership_key, encode_cluster_membership,
    };
    use nv_stx_metadata::records::infra_audit::{
        decode_infra_audit_event, decode_infra_audit_head, infra_audit_event_key,
        infra_audit_head_key,
    };
    use nv_stx_telemetry::audit::proto::{TopMembershipStatus, audit_details::Details};
    use nv_stx_types::id::{AuditEventId, NodeId};
    let (x, y, z) = ([0x58u8; 16], [0x59u8; 16], [0x5Au8; 16]);
    let joining = |n: [u8; 16], g: u64| Member {
        node: n.to_vec(),
        state: MemberState::Joining as i32,
        instance_generation: g,
        protocol: 1,
        fenced_at_generation: 0,
        windowless_acks: false,
        pending_buckets: Vec::new(),
        pending_all: false,
    };
    let rkey = cluster_membership_key().map_err(|e| format!("record key: {e:?}"))?;
    let hkey = infra_audit_head_key(0).map_err(|e| format!("head key: {e:?}"))?;
    if raw_get(raw, rkey.clone()).await?.is_some() {
        return Err(
            "a ClusterMembership record exists before S44: refusing to plant over it".into(),
        );
    }
    let rec = ClusterMembership {
        cluster_epoch: 3,
        protocol_floor: 1,
        created_on_empty: true,
        members: vec![joining(x, 1), joining(y, 4), joining(z, 1)],
    };
    let rval =
        encode_cluster_membership(&rkey, &rec, 7).map_err(|e| format!("record value: {e:?}"))?;
    raw_write(raw, rkey.clone(), Some(rval)).await?;
    let result = async {
        let before = match raw_get(raw, hkey.clone()).await? {
            None => 1,
            Some(v) => {
                decode_infra_audit_head(&hkey, &v)
                    .map_err(|e| format!("head before: {e:?}"))?
                    .0
                    .next_seq
            }
        };
        let node = |b: [u8; 16]| ids(NodeId::from_bytes(b), "node");
        let (xn, yn, zn) = (node(x)?, node(y)?, node(z)?);
        let seen = MemberActivity {
            lease: None,
            windows: Vec::new(),
        };
        let mint = |b: u8| -> Result<ReleaseAuditIds, String> {
            Ok(ReleaseAuditIds {
                event_id: ids(AuditEventId::from_bytes([b; 16]), "event id")?,
                occurred_ns: 1_793_000_000_000_000_000,
            })
        };
        let (ix, iz) = (mint(0xE1)?, mint(0xE2)?);
        let got = join_all(vec![
            auth.release_member(xn, yn, 7, &seen, &[], &ix),
            auth.release_member(zn, yn, 7, &seen, &[], &iz),
        ])
        .await;
        let released: Vec<usize> = got
            .iter()
            .enumerate()
            .filter(|(_, r)| matches!(r, Ok(ReleaseOutcome::Released { .. })))
            .map(|(i, _)| i)
            .collect();
        let [winner] = released.as_slice() else {
            return Err(format!("exactly one release must commit: {got:?}"));
        };
        let loser_ok = got.iter().enumerate().all(|(i, r)| {
            i == *winner
                || matches!(r, Ok(ReleaseOutcome::Changed))
                || matches!(r, Err(e) if e.code() == md::MD_CONFLICT)
        });
        if !loser_ok {
            return Err(format!(
                "the loser must answer Changed or MD_CONFLICT: {got:?}"
            ));
        }
        let Some(Ok(ReleaseOutcome::Released { audit_seq, .. })) = got.get(*winner) else {
            return Err("no winner".into());
        };
        if *audit_seq != before {
            return Err(format!("audit_seq {audit_seq}, the head was at {before}"));
        }
        let head = raw_get(raw, hkey.clone())
            .await?
            .ok_or("no infrastructure head after the release")?;
        let (h, _) = decode_infra_audit_head(&hkey, &head).map_err(|e| format!("head: {e:?}"))?;
        if h.next_seq != before + 1 {
            return Err(format!(
                "head {} after one release from {before}",
                h.next_seq
            ));
        }
        let next = infra_audit_event_key(0, before + 1).map_err(|e| format!("{e:?}"))?;
        if raw_get(raw, next).await?.is_some() {
            return Err("a second event row: the loser wrote a record".into());
        }
        let ekey = infra_audit_event_key(0, before).map_err(|e| format!("{e:?}"))?;
        let ev = raw_get(raw, ekey.clone())
            .await?
            .ok_or("no event row at the head's next_seq")?;
        let (body, _) =
            decode_infra_audit_event(&ekey, &ev).map_err(|e| format!("event: {e:?}"))?;
        let d = nv_stx_telemetry::audit::decode(body.as_bytes())
            .map_err(|e| format!("event decode: {}", e.reason()))?;
        let Some(Details::TopMembershipChanged(m)) =
            d.event().details.as_ref().and_then(|d| d.details.as_ref())
        else {
            return Err("the event is not top.membership.changed".into());
        };
        let by = if *winner == 0 { x } else { z };
        if m.member != y
            || m.released_by != by
            || m.cluster_epoch != 4
            || m.status != TopMembershipStatus::Provisional as i32
        {
            return Err(format!(
                "the record does not name the winning release: {m:?}"
            ));
        }
        // cleanup: on a stream this scenario started, its event and head go; an older stream keeps them (gap-free)
        if before == 1 {
            raw_write(raw, ekey, None).await?;
            raw_write(raw, hkey.clone(), None).await?;
        }
        Ok(())
    }
    .await;
    raw_write(raw, rkey, None).await?;
    result
}

/// The infrastructure audit stream's next seq (partition 0), read raw: 1 when it has no head yet.
async fn infra_next_seq(raw: &TransactionClient) -> Result<u64, String> {
    use nv_stx_metadata::records::infra_audit::{decode_infra_audit_head, infra_audit_head_key};
    let hkey = infra_audit_head_key(0).map_err(|e| format!("head key: {e:?}"))?;
    match raw_get(raw, hkey.clone()).await? {
        None => Ok(1),
        Some(v) => Ok(decode_infra_audit_head(&hkey, &v)
            .map_err(|e| format!("head: {e:?}"))?
            .0
            .next_seq),
    }
}

/// The `top.membership.changed` details of the infrastructure audit row at `seq`, read raw and decoded.
async fn infra_membership_event(
    raw: &TransactionClient,
    seq: u64,
) -> Result<nv_stx_telemetry::audit::proto::TopMembershipChanged, String> {
    use nv_stx_metadata::records::infra_audit::{decode_infra_audit_event, infra_audit_event_key};
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    let ekey = infra_audit_event_key(0, seq).map_err(|e| format!("{e:?}"))?;
    let ev = raw_get(raw, ekey.clone())
        .await?
        .ok_or(format!("no infrastructure audit row at seq {seq}"))?;
    let (body, _) = decode_infra_audit_event(&ekey, &ev).map_err(|e| format!("event: {e:?}"))?;
    let d = nv_stx_telemetry::audit::decode(body.as_bytes())
        .map_err(|e| format!("event decode: {}", e.reason()))?;
    match d.event().details.as_ref().and_then(|d| d.details.as_ref()) {
        Some(Details::TopMembershipChanged(m)) => Ok(m.clone()),
        _ => Err(format!(
            "the row at seq {seq} is not top.membership.changed"
        )),
    }
}

/// Cleanup of the infrastructure audit stream: on a stream a scenario started (`before` 1), every row below the head's
/// next seq and the head go; an older stream keeps them (gap-free).
async fn infra_cleanup(raw: &TransactionClient, before: u64) -> Result<(), String> {
    use nv_stx_metadata::records::infra_audit::{infra_audit_event_key, infra_audit_head_key};
    if before != 1 {
        return Ok(());
    }
    let next = infra_next_seq(raw).await?;
    for seq in 1..next {
        let k = infra_audit_event_key(0, seq).map_err(|e| format!("{e:?}"))?;
        raw_write(raw, k, None).await?;
    }
    let hkey = infra_audit_head_key(0).map_err(|e| format!("head key: {e:?}"))?;
    raw_write(raw, hkey, None).await
}

/// S45 (S6.23 M9-1 on real TiKV; owed from the M9-1 review): the member methods, product API in every build, through
/// an authority `fa` with the membership fence of member F installed at freshness 0, so every write commit of `fa`
/// reads F's MemberLease row at the commit's own X (the fence's read, never its freshness shortcut, decides):
/// - `acquire_member_lease` writes F's row at generation 1, renew_seq 0; `renew_member_lease` over that revision
///   writes renew_seq 1 at the next revision; a renew over the stale revision is `Conflict` and writes nothing;
/// - `put_cluster_membership` by W creates the record (W Joining, F Declared-seeded), F's own put moves F to Joining,
///   and `cluster_membership` answers each exactly; a put over the stale revision is `MD_CONFLICT`, nothing written;
/// - F's row unfenced: `fa`'s publication commits;
/// - `release_member` by W fences F and appends exactly one PROVISIONAL `top.membership.changed` row (F released by W
///   at the record's new epoch) in its transaction: the head moved by one, no row at the next seq, F's row fenced;
/// - F fenced: `fa`'s publication is `MD_INSTANCE_FENCED` with nothing written (no head, no marker), F's renew is
///   `Fenced`, and a pure withdraw (an Abandoned marker expected absent and its `audit.required` event) commits.
///
/// The record, F's lease row and (on a stream this scenario started) the audit rows and head are removed afterwards.
async fn s45_member_methods_product(
    auth: &TikvAuthority,
    raw: &TransactionClient,
) -> Result<(), String> {
    use nv_stx_cp_019_tikv_metadata::authority::{MemberLeaseCas, ReleaseOutcome};
    use nv_stx_cp_019_tikv_metadata::membership_audit::ReleaseAuditIds;
    use nv_stx_metadata::authority::OutboxEventDraft;
    use nv_stx_metadata::outbox::EventClass;
    use nv_stx_metadata::records::cluster_membership::{
        ClusterMembership, Member, MemberState, cluster_membership_key,
    };
    use nv_stx_metadata::records::member_lease::{decode_member_lease, member_lease_key};
    use nv_stx_telemetry::audit::proto::TopMembershipStatus;
    use nv_stx_types::id::{AuditEventId, NodeId, OutboxEventId};
    let (w, f) = (run_bytes(0x45)?, run_bytes(0x46)?);
    let node = |b: [u8; 16]| ids(NodeId::from_bytes(b), "node");
    let (wn, fnode) = (node(w)?, node(f)?);
    let rkey = cluster_membership_key().map_err(|e| format!("record key: {e:?}"))?;
    let lkey = member_lease_key(&f).map_err(|e| format!("lease key: {e:?}"))?;
    if raw_get(raw, rkey.clone()).await?.is_some() {
        return Err(
            "a ClusterMembership record exists before S45: refusing to plant over it".into(),
        );
    }
    let before = infra_next_seq(raw).await?;
    // boxed (clippy large_futures): S3.9 5b's job-mint pins, S4.20's provider-owned rows in the scope gate and S3.6
    // slice 4's revoke target grew it; with #3237 the scope measured 16472 bytes (over 16384) in the queue's u951
    // probe; 16408 bytes on main after the scope gained the TimePolicyWrite slot (SEAM-06 §3.15.5)
    let result = Box::pin(async {
        let fa = TikvAuthority::new(raw.clone());
        fa.install_member_fence(fnode, 0);
        let instance = run_bytes(0x47)?;
        // the lease: acquire, renew over its revision, a stale renew refused
        let r1 = match fa
            .acquire_member_lease(fnode, instance, 10_000, 3_000)
            .await
        {
            Ok(MemberLeaseCas::Written {
                row,
                revision,
                took_over: false,
            }) if row.generation == 1 && row.renew_seq == 0 => revision,
            r => return Err(format!("acquire: {r:?}")),
        };
        let r2 = match fa.renew_member_lease(fnode, instance, 1, Some(r1)).await {
            Ok(MemberLeaseCas::Written { row, revision, .. })
                if row.generation == 1 && row.renew_seq == 1 && revision == r1 + 1 =>
            {
                revision
            }
            r => return Err(format!("renew over revision {r1}: {r:?}")),
        };
        match fa.renew_member_lease(fnode, instance, 1, Some(r1)).await {
            Ok(MemberLeaseCas::Conflict) => {}
            r => return Err(format!("renew over the stale revision {r1}: {r:?}")),
        }
        let lk = &lkey;
        let lease_row = || async move {
            let v = raw_get(raw, lk.clone()).await?.ok_or("no lease row of F")?;
            decode_member_lease(lk, &v).map_err(|e| format!("lease row: {e:?}"))
        };
        match lease_row().await? {
            (row, rev) if rev == r2 && row.renew_seq == 1 && row.fenced_at_generation == 0 => {}
            got => return Err(format!("F's row after the stale renew: {got:?}")),
        }
        // the record: W creates it, F writes its own entry, each read back; a stale put refused
        let joining = |n: [u8; 16]| Member {
            node: n.to_vec(),
            state: MemberState::Joining as i32,
            instance_generation: 1,
            protocol: 1,
            fenced_at_generation: 0,
            windowless_acks: false,
            pending_buckets: Vec::new(),
            pending_all: false,
        };
        let created = ClusterMembership {
            cluster_epoch: 3,
            protocol_floor: 1,
            created_on_empty: false,
            members: vec![joining(w), Member::seeded(f)],
        };
        let m1 = fa
            .put_cluster_membership(wn, None, created.clone())
            .await
            .map_err(|e| format!("create: {:?}", e.code()))?;
        if fa
            .cluster_membership()
            .await
            .map_err(|e| format!("{e:?}"))?
            != Some((created, m1))
        {
            return Err("the created record does not read back".into());
        }
        let own = ClusterMembership {
            cluster_epoch: 3,
            protocol_floor: 1,
            created_on_empty: false,
            members: vec![joining(w), joining(f)],
        };
        let m2 = fa
            .put_cluster_membership(fnode, Some(m1), own.clone())
            .await
            .map_err(|e| format!("F's own put: {:?}", e.code()))?;
        if m2 != m1 + 1
            || fa
                .cluster_membership()
                .await
                .map_err(|e| format!("{e:?}"))?
                != Some((own.clone(), m2))
        {
            return Err(format!("F's own entry at {m2} does not read back"));
        }
        let stored = raw_get(raw, rkey.clone()).await?;
        expect_code(
            fa.put_cluster_membership(fnode, Some(m1), own).await,
            md::MD_CONFLICT,
        )
        .map_err(|e| format!("a put over the stale revision: {e}"))?;
        if raw_get(raw, rkey.clone()).await? != stored {
            return Err("the stale put wrote the record".into());
        }
        // F unfenced: a publication through the fenced authority commits
        let s = scope(1, 0x45)?;
        let bucket = ids(BucketId::from_bytes(run_bytes(0xB6)?), "bucket")?;
        let (ga, ca) = (generation(0xC1)?, run_bytes(0xC1)?);
        step_ok(
            publish(&fa, &s, bucket, "s45-a", &ga, &ca, None).await,
            "unfenced publication",
        )?;
        // the release: one PROVISIONAL record in its transaction
        let (_, seen) = auth
            .member_activity(&[fnode], &[])
            .await
            .map_err(|e| format!("activity: {:?}", e.code()))?;
        let [seen] = seen.as_slice() else {
            return Err(format!("activity of one node: {} answers", seen.len()));
        };
        let rid = ReleaseAuditIds {
            event_id: ids(AuditEventId::from_bytes(run_bytes(0xE1)?), "event id")?,
            occurred_ns: 1_793_000_000_000_000_000,
        };
        match auth.release_member(wn, fnode, m2, seen, &[], &rid).await {
            Ok(ReleaseOutcome::Released {
                cluster_epoch: 4,
                audit_seq,
                ..
            }) if audit_seq == before => {}
            r => return Err(format!("release at seq {before}: {r:?}")),
        }
        if infra_next_seq(raw).await? != before + 1 {
            return Err("the release did not move the head by exactly one".into());
        }
        let next = nv_stx_metadata::records::infra_audit::infra_audit_event_key(0, before + 1)
            .map_err(|e| format!("{e:?}"))?;
        if raw_get(raw, next).await?.is_some() {
            return Err("a second audit row after one release".into());
        }
        let m = infra_membership_event(raw, before).await?;
        if m.member != f
            || m.released_by != w
            || m.cluster_epoch != 4
            || m.status != TopMembershipStatus::Provisional as i32
        {
            return Err(format!("the release's record: {m:?}"));
        }
        let lease_rev = match lease_row().await? {
            (row, rev) if row.fenced_at_generation == 1 => rev,
            got => return Err(format!("F's row after the release: {got:?}")),
        };
        // F fenced: a publication is refused with nothing written
        let (gb, cb) = (generation(0xC2)?, run_bytes(0xC2)?);
        expect_code(
            publish(&fa, &s, bucket, "s45-b", &gb, &cb, None).await,
            md::MD_INSTANCE_FENCED,
        )
        .map_err(|e| format!("fenced publication: {e}"))?;
        if head_revision(auth, &s, bucket, "s45-b").await?.is_some()
            || stored_marker(auth, &s, bucket, "s45-b", &cb)
                .await?
                .is_some()
        {
            return Err("the fenced publication wrote its head or marker".into());
        }
        match fa
            .renew_member_lease(fnode, instance, 1, Some(lease_rev))
            .await
        {
            Ok(MemberLeaseCas::Fenced) => {}
            r => return Err(format!("renew of the fenced row: {r:?}")),
        }
        // F fenced: a pure withdraw (the strict exemption) still commits
        let (gc, cc) = (generation(0xC3)?, run_bytes(0xC3)?);
        let commit = ids(CommitId::from_bytes(cc), "commit")?;
        let mut t = fa
            .begin(&s, TxnOptions::publication(s.deadline()))
            .await
            .map_err(|e| format!("withdraw begin: {:?}", e.code()))?;
        let ev = OutboxEventDraft {
            event_id: ids(OutboxEventId::from_bytes(run_bytes(0xE3)?), "outbox event")?,
            class: EventClass::AuditRequired,
            partition: 0,
            time_ns: 1,
            commit_id: Some(commit),
            policy_generation: 4,
            trace_id: None,
            data: vec![0x45; 8],
        };
        if let Err(e) = t.emit(ev).await {
            let _ = t.rollback().await;
            return Err(format!("withdraw emit: {:?}", e.code()));
        }
        step_ok(
            t.commit(Some(MarkerPut::withdrawal_of(
                bucket,
                key("s45-c")?,
                commit,
                gc,
            )))
            .await,
            "fenced pure withdraw",
        )?;
        match stored_marker(auth, &s, bucket, "s45-c", &cc).await? {
            Some(m) if m.outcome == MarkerOutcome::Abandoned as i32 => Ok(()),
            m => Err(format!("the withdraw's marker: {m:?}")),
        }
    })
    .await;
    raw_write(raw, rkey, None).await?;
    raw_write(raw, lkey, None).await?;
    infra_cleanup(raw, before).await?;
    result
}

/// S49 (S6.23 L1, a product cluster drops a dead node; product API, every build): the release of a product member on
/// real TiKV. The record is a product one (not `created_on_empty`; W Joining, D Declared-api) and D joins it as a
/// product node does: its lease row acquired at generation 1, its own put DeclaredApi -> Joining. Observations carry no
/// window rows (a product node has none).
/// - DENY: D renews after W's observation: `release_member` over that observation is `Changed` and writes nothing (the
///   record, D's lease row and the audit head unchanged): a live node is never released.
/// - ALLOW: over a fresh observation W releases D: `Released` at the record's epoch + 1 with the audit head's
///   `next_seq`; D's entry is Fenced at its lease generation, its lease row fenced, the head moved by exactly one, and
///   the row is a PROVISIONAL `top.membership.changed` naming D released by W.
/// - DENY: a second release over the same observation is `Changed` and writes no second audit row.
///
/// The record, D's lease row and (on a stream this scenario started) the audit rows and head are removed afterwards.
async fn s49_release_member_product(
    auth: &TikvAuthority,
    raw: &TransactionClient,
) -> Result<(), String> {
    use nv_stx_cp_019_tikv_metadata::authority::{MemberLeaseCas, ReleaseOutcome};
    use nv_stx_cp_019_tikv_metadata::membership_audit::ReleaseAuditIds;
    use nv_stx_metadata::records::cluster_membership::{
        ClusterMembership, Member, MemberState, cluster_membership_key, encode_cluster_membership,
    };
    use nv_stx_metadata::records::infra_audit::infra_audit_head_key;
    use nv_stx_metadata::records::member_lease::{decode_member_lease, member_lease_key};
    use nv_stx_telemetry::audit::proto::TopMembershipStatus;
    use nv_stx_types::id::{AuditEventId, NodeId};
    let (w, d) = (run_bytes(0x49)?, run_bytes(0x4A)?);
    let node = |b: [u8; 16]| ids(NodeId::from_bytes(b), "node");
    let (wn, dn) = (node(w)?, node(d)?);
    let rkey = cluster_membership_key().map_err(|e| format!("record key: {e:?}"))?;
    let lkey = member_lease_key(&d).map_err(|e| format!("lease key: {e:?}"))?;
    let hkey = infra_audit_head_key(0).map_err(|e| format!("head key: {e:?}"))?;
    if raw_get(raw, rkey.clone()).await?.is_some() {
        return Err(
            "a ClusterMembership record exists before S49: refusing to plant over it".into(),
        );
    }
    let before = infra_next_seq(raw).await?;
    let result = async {
        let member = |n: [u8; 16], state: MemberState, g: u64| Member {
            node: n.to_vec(),
            state: state as i32,
            instance_generation: g,
            protocol: u32::from(g != 0),
            fenced_at_generation: 0,
            windowless_acks: false,
            pending_buckets: Vec::new(),
            pending_all: false,
        };
        let planted = ClusterMembership {
            cluster_epoch: 5,
            protocol_floor: 1,
            created_on_empty: false,
            members: vec![
                member(w, MemberState::Joining, 1),
                member(d, MemberState::DeclaredApi, 0),
            ],
        };
        let rval = encode_cluster_membership(&rkey, &planted, 7)
            .map_err(|e| format!("record value: {e:?}"))?;
        raw_write(raw, rkey.clone(), Some(rval)).await?;
        // D joins as a product node: its lease row, then its own entry Joining at the lease generation
        let instance = run_bytes(0x4B)?;
        let r1 = match auth.acquire_member_lease(dn, instance, 20_000, 5_000).await {
            Ok(MemberLeaseCas::Written { row, revision, .. }) if row.generation == 1 => revision,
            r => return Err(format!("acquire: {r:?}")),
        };
        let joined = ClusterMembership {
            members: vec![
                member(w, MemberState::Joining, 1),
                member(d, MemberState::Joining, 1),
            ],
            ..planted
        };
        let m = auth
            .put_cluster_membership(dn, Some(7), joined)
            .await
            .map_err(|e| format!("D's own put: {:?}", e.code()))?;
        let observe = || async {
            let (_, seen) = auth
                .member_activity(&[dn], &[])
                .await
                .map_err(|e| format!("activity: {:?}", e.code()))?;
            match <[_; 1]>::try_from(seen) {
                Ok([one]) => Ok::<_, String>(one),
                Err(v) => Err(format!("activity of one node: {} answers", v.len())),
            }
        };
        let rid = |b: u8| -> Result<ReleaseAuditIds, String> {
            Ok(ReleaseAuditIds {
                event_id: ids(AuditEventId::from_bytes(run_bytes(b)?), "event id")?,
                occurred_ns: 1_793_000_000_000_000_000,
            })
        };
        let snapshot = || async {
            Ok::<_, String>((
                raw_get(raw, rkey.clone()).await?,
                raw_get(raw, lkey.clone()).await?,
                raw_get(raw, hkey.clone()).await?,
            ))
        };
        // DENY: D renews after the observation (it is alive): the release over it changes nothing
        let stale = observe().await?;
        match auth.renew_member_lease(dn, instance, 1, Some(r1)).await {
            Ok(MemberLeaseCas::Written { .. }) => {}
            r => return Err(format!("D's renewal: {r:?}")),
        }
        let kept = snapshot().await?;
        match auth
            .release_member(wn, dn, m, &stale, &[], &rid(0xE4)?)
            .await
        {
            Ok(ReleaseOutcome::Changed) => {}
            r => return Err(format!("a release over a stale observation: {r:?}")),
        }
        if snapshot().await? != kept {
            return Err("the refused release wrote the record, the lease row or the head".into());
        }
        // ALLOW: D is silent; over a fresh observation W releases it
        let seen = observe().await?;
        match auth
            .release_member(wn, dn, m, &seen, &[], &rid(0xE5)?)
            .await
        {
            Ok(ReleaseOutcome::Released {
                cluster_epoch: 6,
                pending_buckets: 0,
                audit_seq,
            }) if audit_seq == before => {}
            r => return Err(format!("release at seq {before}: {r:?}")),
        }
        match auth
            .cluster_membership()
            .await
            .map_err(|e| format!("{e:?}"))?
        {
            Some((rec, rev))
                if rev == m + 1
                    && rec.cluster_epoch == 6
                    && rec.member(&d).is_some_and(|e| {
                        e.member_state() == MemberState::Fenced && e.fenced_at_generation == 1
                    })
                    && rec
                        .member(&w)
                        .is_some_and(|e| e.member_state() == MemberState::Joining) => {}
            got => return Err(format!("the record after the release: {got:?}")),
        }
        let v = raw_get(raw, lkey.clone())
            .await?
            .ok_or("no lease row of D")?;
        match decode_member_lease(&lkey, &v).map_err(|e| format!("lease row: {e:?}"))? {
            (row, _) if row.fenced_at_generation == 1 => {}
            got => return Err(format!("D's row after the release: {got:?}")),
        }
        if infra_next_seq(raw).await? != before + 1 {
            return Err("the release did not move the head by exactly one".into());
        }
        let ev = infra_membership_event(raw, before).await?;
        if ev.member != d
            || ev.released_by != w
            || ev.cluster_epoch != 6
            || ev.status != TopMembershipStatus::Provisional as i32
        {
            return Err(format!("the release's record: {ev:?}"));
        }
        // DENY: a second release over the same observation changes nothing and writes no second row
        let kept = snapshot().await?;
        match auth
            .release_member(wn, dn, m, &seen, &[], &rid(0xE6)?)
            .await
        {
            Ok(ReleaseOutcome::Changed) => {}
            r => return Err(format!("a second release: {r:?}")),
        }
        if snapshot().await? != kept || infra_next_seq(raw).await? != before + 1 {
            return Err("the second release wrote something".into());
        }
        Ok(())
    }
    .await;
    raw_write(raw, rkey, None).await?;
    raw_write(raw, lkey, None).await?;
    infra_cleanup(raw, before).await?;
    result
}

/// The stored value of the system-home Principal `0x04` row of `actor` in `state` at `generation` (no owner stamp,
/// revision 1), as `membership_declare_tests.rs` seeds it.
fn s46_principal(
    actor: [u8; 16],
    state: u32,
    generation: u64,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    use nv_stx_metadata::authority::FAMILY_PRINCIPAL;
    use nv_stx_metadata::key::AdminScope;
    use nv_stx_metadata::records::cluster_session::PrincipalRecord;
    let fail = |e: nv_stx_metadata::MdCodecError| format!("principal row: {e}");
    let mut k = KeyBuf::administrative(AdminScope::System, FAMILY_PRINCIPAL).map_err(fail)?;
    k.id(&actor).map_err(fail)?;
    let key = k.finish().map_err(fail)?;
    let r = PrincipalRecord {
        principal_id: actor.to_vec(),
        kind: 1,
        home_tenant_id: Vec::new(),
        state,
        state_generation: generation,
    };
    let mut body = Vec::new();
    r.encode_body(&mut body)
        .map_err(|e| format!("principal body: {:?}", e.code()))?;
    let h = ValueHeader {
        domain: PrincipalRecord::DOMAIN,
        family: PrincipalRecord::FAMILY,
        protection: ValueProtection::None,
        schema_id: PrincipalRecord::SCHEMA_ID,
        schema_version: PrincipalRecord::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: [0; 16],
        owner_namespace: [0; 16],
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).map_err(|e| format!("principal key: {e}"))?;
    let v = encode_value(&kh, &h, &body).map_err(|e| format!("principal value: {e}"))?;
    Ok((key, v))
}

/// One declare of `node` by `actor` at [`S46_PSG`] under the key fingerprint `[fp; 8]` and the binding digest
/// `[digest; 32]`, with a fresh CommitId.
fn s46_declare(
    actor: [u8; 16],
    fp: u8,
    digest: u8,
    if_match: u64,
    node: [u8; 16],
    audit: &nv_stx_cp_019_tikv_metadata::membership_audit::DeclareAuditIds,
) -> Result<nv_stx_cp_019_tikv_metadata::authority::membership_declare::MemberDeclare<'_>, String> {
    Ok(
        nv_stx_cp_019_tikv_metadata::authority::membership_declare::MemberDeclare {
            actor: ids(PrincipalId::from_bytes(actor), "actor")?,
            principal_state_generation: S46_PSG,
            key_fingerprint: [fp; 8],
            binding_digest: [digest; 32],
            if_match,
            node: ids(nv_stx_types::id::NodeId::from_bytes(node), "node")?,
            commit: ids(CommitId::from_bytes(run_bytes(0x4F)?), "commit")?,
            committed_unix_ms: 1_793_000_000_000,
            audit,
        },
    )
}

/// S46's principals' `state_generation` (their sessions' `principal_state_generation`).
const S46_PSG: u64 = 3;

/// S46 (S6.23 M9-2 on real TiKV; owed from the M9-2 review): `declare_cluster_member` and `cluster_membership_for`,
/// each outcome re-read raw (the record `0x22`, the infrastructure head `0x13` and rows `0x12`, the system-scope
/// AdminIdempotency `0x0B` rows), with Active system principals A and B and a Suspended one S seeded raw:
/// 1. "r0" with no record creates it (N1 DeclaredApi, epoch 1), one DECLARED audit row and A's `0x0B` row;
/// 2. after the tag moved (N2 declared at "r1"), the same key and request answers the stored outcome, nothing written;
/// 3. the same key with another node and body is `ERR_IDEMPOTENCY_KEY_REUSED`, nothing written;
/// 4. a stale tag is 412 `ERR_REVISION_CONFLICT`, nothing written;
/// 5. a no-op (a new key, the matching tag, N1 already DeclaredApi) writes its `0x0B` row and one audit row, and the
///    record's bytes (its revision) stay;
/// 6. S (not Active) is `AUZ_DENIED` for the declare and the read, nothing written; A's read at another generation is
///    `AUZ_DENIED` and at its own answers the record;
/// 7. with the record removed, A's and B's concurrent "r0" declares of N3 and N4 meet on the absent record's lock:
///    exactly one commits and the other writes nothing: it is 412 at once, or `MD_CONFLICT` (effect none, retryable;
///    real TiKV answers this when the lock wait ends in a write conflict) whose same-key retry is then 412.
///
/// "Nothing written" compares every key of the scenario (the record, the head, each `0x0B` key, the audit rows from
/// the stream's next seq) before and after. The record, the principal and `0x0B` rows and (on a stream this scenario
/// started) the audit rows and head are removed afterwards.
async fn s46_declare_cluster_member(
    auth: &TikvAuthority,
    raw: &TransactionClient,
) -> Result<(), String> {
    use nv_stx_cp_019_tikv_metadata::authority::membership_declare::MemberDeclared;
    use nv_stx_cp_019_tikv_metadata::membership_audit::DeclareAuditIds;
    use nv_stx_errors::auz;
    use nv_stx_metadata::records::cluster_membership::{
        ClusterMembership, Member, cluster_membership_key, decode_cluster_membership,
    };
    use nv_stx_metadata::records::cluster_session::{PRINCIPAL_ACTIVE, PRINCIPAL_SUSPENDED};
    use nv_stx_metadata::records::idempotency::{
        decode_system_idempotency, system_idempotency_key,
    };
    use nv_stx_metadata::records::infra_audit::{infra_audit_event_key, infra_audit_head_key};
    use nv_stx_telemetry::audit::proto::TopMembershipStatus;
    use nv_stx_types::id::AuditEventId;
    const PSG: u64 = S46_PSG;
    // 412: the management status of the kind RevisionConflict (SEAM-20 §3.21; the code has no per-code override)
    let is_412 = |e: &MdError| e.kind() == nv_stx_errors::ErrorKind::RevisionConflict;
    let (a, b, s) = (run_bytes(0x48)?, run_bytes(0x49)?, run_bytes(0x4A)?);
    let n = [
        run_bytes(0x4B)?,
        run_bytes(0x4C)?,
        run_bytes(0x4D)?,
        run_bytes(0x4E)?,
    ];
    let rkey = cluster_membership_key().map_err(|e| format!("record key: {e:?}"))?;
    let hkey = infra_audit_head_key(0).map_err(|e| format!("head key: {e:?}"))?;
    if raw_get(raw, rkey.clone()).await?.is_some() {
        return Err(
            "a ClusterMembership record exists before S46: refusing to plant over it".into(),
        );
    }
    let ikey = |p: &[u8; 16], fp: u8| {
        system_idempotency_key(p, &[fp; 8]).map_err(|e| format!("0x0B key: {e:?}"))
    };
    let mut ikeys = Vec::new();
    for fp in 1..=7 {
        ikeys.push(ikey(&a, fp)?);
    }
    ikeys.push(ikey(&b, 7)?);
    ikeys.push(ikey(&s, 5)?);
    let mut pkeys = Vec::new();
    for (p, st) in [
        (a, PRINCIPAL_ACTIVE),
        (b, PRINCIPAL_ACTIVE),
        (s, PRINCIPAL_SUSPENDED),
    ] {
        let (k, v) = s46_principal(p, st, PSG)?;
        raw_write(raw, k.clone(), Some(v)).await?;
        pkeys.push(k);
    }
    let before = infra_next_seq(raw).await?;
    let mut watched = vec![rkey.clone(), hkey.clone()];
    watched.extend(ikeys.iter().cloned());
    for seq in before..before + 8 {
        watched.push(infra_audit_event_key(0, seq).map_err(|e| format!("{e:?}"))?);
    }
    let watched = &watched;
    let state = || async move {
        let mut out = Vec::with_capacity(watched.len());
        for k in watched {
            out.push(raw_get(raw, k.clone()).await?);
        }
        Ok::<_, String>(out)
    };
    let audit = |tag: u8| -> Result<DeclareAuditIds, String> {
        Ok(DeclareAuditIds {
            event_id: ids(AuditEventId::from_bytes(run_bytes(tag)?), "event id")?,
            occurred_ns: 1_793_000_000_000_000_000,
            node: [0x58; 16],
            boot_epoch: 2,
            request_id: [0x41; 16],
            idempotency_digest: Some([0x1D; 32]),
        })
    };
    let declare = s46_declare;
    let refused = |r: Result<MemberDeclared, MdError>, want: ErrorCode, step: &str| match r {
        Err(e) if e.code() == want => Ok(e),
        r => Err(format!(
            "{step}: want {want:?}, got {:?}",
            r.map_err(|e| e.code())
        )),
    };
    let result = async {
        let pa = ids(PrincipalId::from_bytes(a), "actor")?;
        // 1. "r0" creates the record, one DECLARED row and A's 0x0B row
        let ids1 = audit(0xA1)?;
        let d1 = declare(a, 1, 0xD1, 0, n[0], &ids1)?;
        let out1 = auth
            .declare_cluster_member(&d1)
            .await
            .map_err(|e| format!("1. create: {:?}", e.code()))?;
        if out1
            != (MemberDeclared {
                revision: 1,
                audit_event_id: *ids1.event_id.as_bytes(),
                audit_seq: before,
                replayed: false,
                changed: true,
            })
        {
            return Err(format!("1. create answered {out1:?}"));
        }
        let rv = raw_get(raw, rkey.clone())
            .await?
            .ok_or("1. no record after the create")?;
        let created = ClusterMembership {
            cluster_epoch: 1,
            // #3047 SKEW-STALE-READ: `declared_record` creates the record at the windowless floor
            protocol_floor: nv_stx_metadata::records::cluster_membership::WINDOWLESS_PROTOCOL,
            created_on_empty: false,
            members: vec![Member::declared_api(n[0])],
        };
        match decode_cluster_membership(&rkey, &rv) {
            Ok((r, 1)) if r == created => {}
            got => return Err(format!("1. the record: {got:?}")),
        }
        if infra_next_seq(raw).await? != before + 1 {
            return Err("1. the head did not move by exactly one".into());
        }
        let m = infra_membership_event(raw, before).await?;
        if m.member != n[0]
            || m.cluster_epoch != 1
            || m.status != TopMembershipStatus::Declared as i32
        {
            return Err(format!("1. the DECLARED row: {m:?}"));
        }
        let iv = raw_get(raw, ikey(&a, 1)?)
            .await?
            .ok_or("1. no 0x0B row after the create")?;
        let idem = decode_system_idempotency(&ikey(&a, 1)?, &iv)
            .map_err(|e| format!("1. the 0x0B row: {e:?}"))?;
        if idem.etag_revision != Some(1)
            || idem.audit_commit_order != before
            || idem.audit_event_id != ids1.event_id.as_bytes().to_vec()
            || idem.binding_digest != vec![0xD1; 32]
            || idem.resource_id != n[0].to_vec()
            || idem.status != 200
        {
            return Err(format!("1. the 0x0B row: {idem:?}"));
        }
        match auth.cluster_membership_for(pa, PSG).await {
            Ok(Some((r, 1))) if r == created => {}
            got => return Err(format!("1. the administrator's read: {got:?}")),
        }
        // 2. the tag moves (N2 at "r1"), then the same key and request replays the stored answer
        let ids2 = audit(0xA2)?;
        let d2 = declare(a, 2, 0xD2, 1, n[1], &ids2)?;
        match auth.declare_cluster_member(&d2).await {
            Ok(o) if o.revision == 2 && o.changed => {}
            r => return Err(format!("2. the tag move: {r:?}")),
        }
        let st = state().await?;
        let replay = auth
            .declare_cluster_member(&d1)
            .await
            .map_err(|e| format!("2. replay: {:?}", e.code()))?;
        if replay
            != (MemberDeclared {
                replayed: true,
                changed: false,
                ..out1
            })
        {
            return Err(format!("2. the replay answered {replay:?}, first {out1:?}"));
        }
        if state().await? != st {
            return Err("2. the replay wrote".into());
        }
        // 3. the same key with another node and body
        let d3 = declare(a, 1, 0xD3, 2, n[2], &ids1)?;
        let _ = refused(
            auth.declare_cluster_member(&d3).await,
            err::ERR_IDEMPOTENCY_KEY_REUSED,
            "3. another body",
        )?;
        if state().await? != st {
            return Err("3. the refused reuse wrote".into());
        }
        // 4. a stale tag
        let ids4 = audit(0xA4)?;
        let d4 = declare(a, 3, 0xD4, 1, n[2], &ids4)?;
        let e = refused(
            auth.declare_cluster_member(&d4).await,
            err::ERR_REVISION_CONFLICT,
            "4. a stale tag",
        )?;
        if !is_412(&e) {
            return Err(format!("4. a stale tag is of kind {:?}", e.kind()));
        }
        if state().await? != st {
            return Err("4. the stale tag wrote".into());
        }
        // 5. a no-op: its 0x0B row and one audit row, the record's bytes kept
        let ids5 = audit(0xA5)?;
        let d5 = declare(a, 4, 0xD5, 2, n[0], &ids5)?;
        let rec_before = raw_get(raw, rkey.clone()).await?;
        let out5 = auth
            .declare_cluster_member(&d5)
            .await
            .map_err(|e| format!("5. no-op: {:?}", e.code()))?;
        if (out5.revision, out5.changed, out5.replayed, out5.audit_seq)
            != (2, false, false, before + 2)
        {
            return Err(format!("5. the no-op answered {out5:?}"));
        }
        if raw_get(raw, rkey.clone()).await? != rec_before {
            return Err("5. the no-op wrote the record".into());
        }
        if infra_next_seq(raw).await? != before + 3 {
            return Err("5. the no-op did not append exactly one audit row".into());
        }
        let m = infra_membership_event(raw, before + 2).await?;
        if m.member != n[0] || m.status != TopMembershipStatus::Declared as i32 {
            return Err(format!("5. the no-op's row: {m:?}"));
        }
        if raw_get(raw, ikey(&a, 4)?).await?.is_none() {
            return Err("5. no 0x0B row for the no-op".into());
        }
        // 6. a principal that is not Active (and A at another generation) is denied, nothing written
        let st = state().await?;
        let ids6 = audit(0xA6)?;
        let d6 = declare(s, 5, 0xD6, 2, n[3], &ids6)?;
        let _ = refused(
            auth.declare_cluster_member(&d6).await,
            auz::AUZ_DENIED,
            "6. a suspended principal's declare",
        )?;
        if state().await? != st {
            return Err("6. the denied declare wrote".into());
        }
        let ps = ids(PrincipalId::from_bytes(s), "actor")?;
        expect_code(auth.cluster_membership_for(ps, PSG).await, auz::AUZ_DENIED)
            .map_err(|e| format!("6. a suspended principal's read: {e}"))?;
        expect_code(
            auth.cluster_membership_for(pa, PSG + 1).await,
            auz::AUZ_DENIED,
        )
        .map_err(|e| format!("6. a read at another generation: {e}"))?;
        match auth.cluster_membership_for(pa, PSG).await {
            Ok(Some((_, 2))) => {}
            got => return Err(format!("6. the administrator's read: {got:?}")),
        }
        // 7. two concurrent "r0" declares on the absent record: one commits, the other is 412 with nothing written
        raw_write(raw, rkey.clone(), None).await?;
        let (ids7a, ids7b) = (audit(0xA7)?, audit(0xA8)?);
        let d7a = declare(a, 6, 0xD7, 0, n[2], &ids7a)?;
        let d7b = declare(b, 7, 0xD8, 0, n[3], &ids7b)?;
        let got = join_all(vec![
            auth.declare_cluster_member(&d7a),
            auth.declare_cluster_member(&d7b),
        ])
        .await;
        let won: Vec<usize> = got
            .iter()
            .enumerate()
            .filter(|(_, r)| matches!(r, Ok(o) if o.revision == 1 && o.changed))
            .map(|(i, _)| i)
            .collect();
        let codes: Vec<_> = got
            .iter()
            .map(|r| r.as_ref().map_err(|e| e.code()))
            .collect();
        // the stored state after the race, decoded, for the failure text (read before any verdict)
        let after = {
            let rec = raw_get(raw, rkey.clone()).await?.map(|v| {
                decode_cluster_membership(&rkey, &v).map(|(r, rev)| {
                    let m: Vec<_> = r.members.iter().map(|m| (hex(&m.node), m.state)).collect();
                    (rev, r.cluster_epoch, m)
                })
            });
            let rows = (
                raw_get(raw, ikey(&a, 6)?).await?.is_some(),
                raw_get(raw, ikey(&b, 7)?).await?.is_some(),
            );
            format!(
                "after: record {rec:?}; 0x0B rows (A's N3 key, B's N4 key) present {rows:?}; head next_seq {} (before \
                 the race {}); N3 {} N4 {}",
                infra_next_seq(raw).await?,
                before + 3,
                hex(&n[2]),
                hex(&n[3])
            )
        };
        let [w] = won.as_slice() else {
            return Err(format!(
                "7. exactly one r0 declare must commit: {codes:?}; {after}"
            ));
        };
        let l = 1 - *w;
        // the loser is 412 at once, or MD_CONFLICT (effect none, retry backoff: the method's documented racing-writer
        // answer when its lock wait ends in a write conflict; SEAM-03 owner ruling, 16 Nov 2026), whose same-key retry
        // below must then be 412 with nothing written
        let loser_conflicted = match got.get(l) {
            Some(Err(e)) if e.code() == err::ERR_REVISION_CONFLICT && is_412(e) => false,
            Some(Err(e)) if e.code() == md::MD_CONFLICT => true,
            _ => {
                return Err(format!(
                    "7. the loser must be 412 or MD_CONFLICT: {codes:?}; {after}"
                ));
            }
        };
        let (wnode, lkey) = if *w == 0 {
            (n[2], ikey(&b, 7)?)
        } else {
            (n[3], ikey(&a, 6)?)
        };
        let rv = raw_get(raw, rkey.clone())
            .await?
            .ok_or("7. no record after the race")?;
        match decode_cluster_membership(&rkey, &rv) {
            Ok((r, 1)) if r.members == vec![Member::declared_api(wnode)] => {}
            got => return Err(format!("7. the record after the race: {got:?}")),
        }
        if raw_get(raw, lkey).await?.is_some() {
            return Err("7. the loser wrote its 0x0B row".into());
        }
        if infra_next_seq(raw).await? != before + 4 {
            return Err("7. the race did not append exactly one audit row".into());
        }
        let m = infra_membership_event(raw, before + 3).await?;
        if m.member != wnode {
            return Err(format!("7. the race's row names {:?}", m.member));
        }
        if loser_conflicted {
            // the client's retry: the same key and "r0", which is stale now, so 412 with nothing written (its key has
            // no 0x0B row, so it is no replay)
            let retry = if l == 0 { &d7a } else { &d7b };
            match auth.declare_cluster_member(retry).await {
                Err(e) if e.code() == err::ERR_REVISION_CONFLICT && is_412(&e) => {}
                got => return Err(format!("7. the loser's retry must be 412: {got:?}")),
            }
            let lkey = if l == 0 { ikey(&a, 6)? } else { ikey(&b, 7)? };
            if raw_get(raw, lkey).await?.is_some() || infra_next_seq(raw).await? != before + 4 {
                return Err("7. the loser's retry wrote something".into());
            }
        }
        Ok(())
    }
    .await;
    raw_write(raw, rkey, None).await?;
    for k in pkeys.into_iter().chain(ikeys) {
        raw_write(raw, k, None).await?;
    }
    infra_cleanup(raw, before).await?;
    result
}

/// S47 (S6.23 M9-2b on real TiKV; plan §4, nv-stx's SEAM-03 conditions 3b and R28 (e)): `cluster_member_admin`'s drain
/// and remove beside the nodes' own `put_cluster_membership` CASes, each outcome re-read raw, with Active system
/// principals A and B seeded raw:
/// 1. N1..N4 declared (A, "r0".."r3"); N1, N2 and N3 write their own entries Joining then Active, N4 Joining only;
/// 2. a remove of N1 while Active is 409 `DM_ILLEGAL_TRANSITION` and a drain at "r0" is 412, each nothing written;
/// 3. a drain of N1 moves its entry to Draining with the epoch + 1, one DRAINING audit row, and a `0x0B` row naming
///    the drain operation; the administrator's read shows it;
/// 4. N1's own Draining → Drained CAS and an admin drain of N4 (Joining), both at the same revision, race: exactly one
///    commits; the loser retries from a fresh read (the CAS after `MD_CONFLICT`, never a blind write; the drain after
///    412 or `MD_CONFLICT` with a new key), and both moves land: N1 Drained (no audit row of its own), N4 Draining;
/// 5. drains of N2 and N3, the last two Active members, by A and B at one tag race: exactly one commits; the loser is
///    409 `DM_ILLEGAL_TRANSITION` with the detail "the last Active member", or 412 / `MD_CONFLICT` whose same-key retry
///    at the fresh tag is that 409; the loser writes nothing;
/// 6. a remove of N1 (Drained) writes the Removed tombstone (fenced_at 0, epoch kept), one REMOVED row and a `0x0B` row
///    naming the remove; a second remove under a new key is a no-op (revision and record bytes kept, its `0x0B` row and
///    one audit row written);
/// 7. a re-declare of N1 (Removed) is 409 `DM_ILLEGAL_TRANSITION`, nothing written.
///
/// "Nothing written" compares every key of the scenario (the record, the head, each `0x0B` key, the audit rows from the
/// stream's next seq) before and after. The record, the principal and `0x0B` rows and (on a stream this scenario
/// started) the audit rows and head are removed afterwards.
async fn s47_drain_remove_cluster_member(
    auth: &TikvAuthority,
    raw: &TransactionClient,
) -> Result<(), String> {
    use nv_stx_cp_019_tikv_metadata::authority::membership_declare::{
        DRAIN_OPERATION, MemberDeclared, REMOVE_OPERATION, membership_detail,
    };
    use nv_stx_cp_019_tikv_metadata::membership_audit::DeclareAuditIds;
    use nv_stx_errors::dm;
    use nv_stx_metadata::records::cluster_membership::{
        AdminOp, ClusterMembership, MemberState, cluster_membership_key, decode_cluster_membership,
    };
    use nv_stx_metadata::records::cluster_session::PRINCIPAL_ACTIVE;
    use nv_stx_metadata::records::idempotency::{
        decode_system_idempotency, system_idempotency_key,
    };
    use nv_stx_metadata::records::infra_audit::{infra_audit_event_key, infra_audit_head_key};
    use nv_stx_telemetry::audit::proto::TopMembershipStatus;
    use nv_stx_types::id::{AuditEventId, NodeId};
    use std::future::Future;
    use std::pin::Pin;
    const PSG: u64 = S46_PSG;
    const LAST: &str = "the last Active member";
    let is_412 = |e: &MdError| {
        e.code() == err::ERR_REVISION_CONFLICT
            && e.kind() == nv_stx_errors::ErrorKind::RevisionConflict
    };
    let (a, b) = (run_bytes(0x60)?, run_bytes(0x61)?);
    let n = [
        run_bytes(0x62)?,
        run_bytes(0x63)?,
        run_bytes(0x64)?,
        run_bytes(0x65)?,
    ];
    let rkey = cluster_membership_key().map_err(|e| format!("record key: {e:?}"))?;
    let hkey = infra_audit_head_key(0).map_err(|e| format!("head key: {e:?}"))?;
    if raw_get(raw, rkey.clone()).await?.is_some() {
        return Err(
            "a ClusterMembership record exists before S47: refusing to plant over it".into(),
        );
    }
    let ikey = |p: &[u8; 16], fp: u8| {
        system_idempotency_key(p, &[fp; 8]).map_err(|e| format!("0x0B key: {e:?}"))
    };
    let mut ikeys = Vec::new();
    for p in [&a, &b] {
        for fp in 1..=14 {
            ikeys.push(ikey(p, fp)?);
        }
    }
    let mut pkeys = Vec::new();
    for p in [a, b] {
        let (k, v) = s46_principal(p, PRINCIPAL_ACTIVE, PSG)?;
        raw_write(raw, k.clone(), Some(v)).await?;
        pkeys.push(k);
    }
    let before = infra_next_seq(raw).await?;
    let mut watched = vec![rkey.clone(), hkey.clone()];
    watched.extend(ikeys.iter().cloned());
    for seq in before..before + 12 {
        watched.push(infra_audit_event_key(0, seq).map_err(|e| format!("{e:?}"))?);
    }
    let watched = &watched;
    let state = || async move {
        let mut out = Vec::with_capacity(watched.len());
        for k in watched {
            out.push(raw_get(raw, k.clone()).await?);
        }
        Ok::<_, String>(out)
    };
    let audit = |tag: u8| -> Result<DeclareAuditIds, String> {
        Ok(DeclareAuditIds {
            event_id: ids(AuditEventId::from_bytes(run_bytes(tag)?), "event id")?,
            occurred_ns: 1_793_000_000_000_000_000,
            node: [0x58; 16],
            boot_epoch: 2,
            request_id: [0x47; 16],
            idempotency_digest: Some([0x1D; 32]),
        })
    };
    let rk = &rkey;
    let record = || async move {
        let v = raw_get(raw, rk.clone())
            .await?
            .ok_or("no membership record")?;
        decode_cluster_membership(rk, &v).map_err(|e| format!("the record: {e:?}"))
    };
    let entry = |r: &ClusterMembership, node: &[u8; 16]| {
        r.members
            .iter()
            .find(|m| m.node.as_slice() == node)
            .map(|m| (m.member_state(), m.fenced_at_generation))
    };
    // `r` with `node`'s own entry moved to `to` (generation 1 and protocol 1 once it writes), every other entry kept
    let own_moved = |r: &ClusterMembership, node: &[u8; 16], to: MemberState| {
        let mut r = r.clone();
        for m in &mut r.members {
            if m.node.as_slice() == node {
                m.state = to as i32;
                m.instance_generation = m.instance_generation.max(1);
                m.protocol = m.protocol.max(1);
            }
        }
        r
    };
    let node_id = |b: &[u8; 16]| ids(NodeId::from_bytes(*b), "node");
    let refused = |r: Result<MemberDeclared, MdError>, want: ErrorCode, step: &str| match r {
        Err(e) if e.code() == want => Ok(e),
        r => Err(format!(
            "{step}: want {want:?}, got {:?}",
            r.map_err(|e| e.code())
        )),
    };
    let ok_row = |seq: u64, node: [u8; 16], status: TopMembershipStatus, epoch: u64| async move {
        let m = infra_membership_event(raw, seq).await?;
        if m.member != node.to_vec() || m.status != status as i32 || m.cluster_epoch != epoch {
            return Err(format!(
                "the row at {seq}: {m:?}, want {status:?} at epoch {epoch}"
            ));
        }
        Ok::<_, String>(())
    };
    let op_row = |p: [u8; 16], fp: u8, want: &'static str| async move {
        let k = ikey(&p, fp)?;
        let v = raw_get(raw, k.clone())
            .await?
            .ok_or(format!("no 0x0B row for key {fp}"))?;
        let r = decode_system_idempotency(&k, &v).map_err(|e| format!("0x0B row: {e:?}"))?;
        if r.operation != want || r.status != 200 {
            return Err(format!("the 0x0B row of key {fp}: {r:?}, want {want}"));
        }
        Ok::<_, String>(())
    };
    let result = async {
        let pa = ids(PrincipalId::from_bytes(a), "actor")?;
        // 1. four declares, then the nodes' own entries
        let mut seq = before;
        for (i, node) in n.iter().enumerate() {
            let ids_d = audit(0xA1)?;
            let fp = i as u8 + 1;
            let d = s46_declare(a, fp, fp, i as u64, *node, &ids_d)?;
            match auth.cluster_member_admin(AdminOp::Declare, &d).await {
                Ok(o) if o.changed && o.revision == i as u64 + 1 && o.audit_seq == seq => {}
                r => return Err(format!("1. declare of N{}: {r:?}", i + 1)),
            }
            seq += 1;
        }
        let own = |node: [u8; 16], to: MemberState| async move {
            let (r, rev) = record().await?;
            let new = own_moved(&r, &node, to);
            let got = auth
                .put_cluster_membership(node_id(&node)?, Some(rev), new)
                .await
                .map_err(|e| format!("own {to:?}: {:?}", e.code()))?;
            if got != rev + 1 {
                return Err(format!("own {to:?} at {got}, read {rev}"));
            }
            Ok::<_, String>(got)
        };
        for node in &n[..3] {
            own(*node, MemberState::Joining).await?;
            own(*node, MemberState::Active).await?;
        }
        let mut rev = own(n[3], MemberState::Joining).await?;
        if rev != 11 {
            return Err(format!(
                "1. the record is at {rev} after the own writes, want 11"
            ));
        }
        // 2. remove of an Active member; drain at "r0"
        let st = state().await?;
        let ids2 = audit(0xA2)?;
        let _ = refused(
            auth.cluster_member_admin(AdminOp::Remove, &s46_declare(a, 5, 5, rev, n[0], &ids2)?)
                .await,
            dm::DM_ILLEGAL_TRANSITION,
            "2. remove of an Active member",
        )?;
        let e = refused(
            auth.cluster_member_admin(AdminOp::Drain, &s46_declare(a, 6, 6, 0, n[0], &ids2)?)
                .await,
            err::ERR_REVISION_CONFLICT,
            "2. drain at r0",
        )?;
        if !is_412(&e) || state().await? != st {
            return Err(format!(
                "2. the refusals: kind {:?} or something written",
                e.kind()
            ));
        }
        // 3. drain N1
        let ids3 = audit(0xA3)?;
        let out = auth
            .cluster_member_admin(AdminOp::Drain, &s46_declare(a, 7, 7, rev, n[0], &ids3)?)
            .await
            .map_err(|e| format!("3. drain of N1: {:?}", e.code()))?;
        if (out.revision, out.changed, out.audit_seq) != (rev + 1, true, seq) {
            return Err(format!("3. the drain answered {out:?}"));
        }
        rev += 1;
        let (r, at) = record().await?;
        if at != rev || r.cluster_epoch != 2 || entry(&r, &n[0]) != Some((MemberState::Draining, 0))
        {
            return Err(format!("3. the record after the drain: {r:?} at {at}"));
        }
        ok_row(seq, n[0], TopMembershipStatus::Draining, 2).await?;
        seq += 1;
        op_row(a, 7, DRAIN_OPERATION).await?;
        match auth.cluster_membership_for(pa, PSG).await {
            Ok(Some((g, at)))
                if at == rev && entry(&g, &n[0]) == Some((MemberState::Draining, 0)) => {}
            got => return Err(format!("3. the administrator's read: {got:?}")),
        }
        // 4. N1's own Drained CAS against an admin drain of N4, both at `rev`
        let drained = own_moved(&r, &n[0], MemberState::Drained);
        let n1 = node_id(&n[0])?;
        let ids4 = audit(0xA4)?;
        let d4 = s46_declare(a, 8, 8, rev, n[3], &ids4)?;
        type Race<'f> = Pin<Box<dyn Future<Output = Result<(), MdError>> + 'f>>;
        let race: Vec<Race<'_>> = vec![
            Box::pin(async {
                auth.put_cluster_membership(n1, Some(rev), drained)
                    .await
                    .map(|_| ())
            }),
            Box::pin(async {
                auth.cluster_member_admin(AdminOp::Drain, &d4)
                    .await
                    .map(|_| ())
            }),
        ];
        let got = join_all(race).await;
        let codes: Vec<_> = got
            .iter()
            .map(|r| r.as_ref().map_err(|e| e.code()))
            .collect();
        match codes.as_slice() {
            [Ok(_), Err(c)] if *c == md::MD_CONFLICT || *c == err::ERR_REVISION_CONFLICT => {
                // the drain lost: a new key at the fresh tag
                let ids4b = audit(0xA5)?;
                let d = s46_declare(a, 9, 9, rev + 1, n[3], &ids4b)?;
                auth.cluster_member_admin(AdminOp::Drain, &d)
                    .await
                    .map_err(|e| format!("4. the drain's retry: {:?}", e.code()))?;
            }
            [Err(c), Ok(_)] if *c == md::MD_CONFLICT => {
                // the CAS lost: re-read, never a blind write
                own(n[0], MemberState::Drained)
                    .await
                    .map_err(|e| format!("4. the CAS's retry: {e}"))?;
            }
            _ => {
                return Err(format!(
                    "4. exactly one of the CAS and the drain must commit: {codes:?}"
                ));
            }
        }
        rev += 2;
        let (r, at) = record().await?;
        if at != rev
            || r.cluster_epoch != 3
            || entry(&r, &n[0]) != Some((MemberState::Drained, 0))
            || entry(&r, &n[3]) != Some((MemberState::Draining, 0))
        {
            return Err(format!(
                "4. the record after the race: {r:?} at {at}; {codes:?}"
            ));
        }
        if infra_next_seq(raw).await? != seq + 1 {
            return Err(format!(
                "4. the race did not append exactly one audit row: {codes:?}"
            ));
        }
        ok_row(seq, n[3], TopMembershipStatus::Draining, 3).await?;
        seq += 1;
        // 5. drains of the last two Active members at one tag
        let (ids5a, ids5b) = (audit(0xA6)?, audit(0xA7)?);
        let d5a = s46_declare(a, 11, 11, rev, n[1], &ids5a)?;
        let d5b = s46_declare(b, 10, 10, rev, n[2], &ids5b)?;
        let got = join_all(vec![
            auth.cluster_member_admin(AdminOp::Drain, &d5a),
            auth.cluster_member_admin(AdminOp::Drain, &d5b),
        ])
        .await;
        let codes: Vec<_> = got
            .iter()
            .map(|r| r.as_ref().map(|o| o.revision).map_err(|e| e.code()))
            .collect();
        let won: Vec<usize> = (0..2)
            .filter(|i| matches!(got[*i], Ok(ref o) if o.changed))
            .collect();
        let [w] = won.as_slice() else {
            return Err(format!("5. exactly one drain must commit: {codes:?}"));
        };
        let l = 1 - *w;
        rev += 1;
        // the loser's same key and body at the fresh tag
        let (wnode, lnode, retry, lkey) = if *w == 0 {
            (
                n[1],
                n[2],
                s46_declare(b, 10, 10, rev, n[2], &ids5b)?,
                ikey(&b, 10)?,
            )
        } else {
            (
                n[2],
                n[1],
                s46_declare(a, 11, 11, rev, n[1], &ids5a)?,
                ikey(&a, 11)?,
            )
        };
        let st = state().await?;
        let last = |e: &MdError| {
            e.code() == dm::DM_ILLEGAL_TRANSITION && membership_detail(e) == Some(LAST)
        };
        match got.get(l) {
            Some(Err(e)) if last(e) => {}
            Some(Err(e)) if is_412(e) || e.code() == md::MD_CONFLICT => {
                // the same key at the fresh tag: no stored outcome, so the guard answers
                match auth.cluster_member_admin(AdminOp::Drain, &retry).await {
                    Err(e) if last(&e) => {}
                    r => {
                        return Err(format!(
                            "5. the loser's retry must be 409 with the detail: {:?}",
                            r.map_err(|e| (e.code(), membership_detail(&e).map(str::to_owned)))
                        ));
                    }
                }
            }
            _ => return Err(format!("5. the loser: {codes:?}")),
        }
        if state().await? != st || raw_get(raw, lkey).await?.is_some() {
            return Err("5. the loser wrote".into());
        }
        let (r, at) = record().await?;
        if at != rev
            || r.cluster_epoch != 4
            || entry(&r, &wnode) != Some((MemberState::Draining, 0))
            || entry(&r, &lnode) != Some((MemberState::Active, 0))
        {
            return Err(format!(
                "5. the record after the race: {r:?} at {at}; {codes:?}"
            ));
        }
        ok_row(seq, wnode, TopMembershipStatus::Draining, 4).await?;
        seq += 1;
        // 6. remove N1, then a no-op remove
        let ids6 = audit(0xA8)?;
        let out = auth
            .cluster_member_admin(AdminOp::Remove, &s46_declare(a, 12, 12, rev, n[0], &ids6)?)
            .await
            .map_err(|e| format!("6. remove of N1: {:?}", e.code()))?;
        if (out.revision, out.changed, out.audit_seq) != (rev + 1, true, seq) {
            return Err(format!("6. the remove answered {out:?}"));
        }
        rev += 1;
        let (r, at) = record().await?;
        if at != rev || r.cluster_epoch != 4 || entry(&r, &n[0]) != Some((MemberState::Removed, 0))
        {
            return Err(format!("6. the record after the remove: {r:?} at {at}"));
        }
        ok_row(seq, n[0], TopMembershipStatus::Removed, 4).await?;
        seq += 1;
        op_row(a, 12, REMOVE_OPERATION).await?;
        let bytes = raw_get(raw, rkey.clone()).await?;
        let ids6b = audit(0xA9)?;
        let out = auth
            .cluster_member_admin(AdminOp::Remove, &s46_declare(a, 13, 13, rev, n[0], &ids6b)?)
            .await
            .map_err(|e| format!("6. the no-op remove: {:?}", e.code()))?;
        if (out.revision, out.changed, out.replayed, out.audit_seq) != (rev, false, false, seq) {
            return Err(format!("6. the no-op remove answered {out:?}"));
        }
        if raw_get(raw, rkey.clone()).await? != bytes || infra_next_seq(raw).await? != seq + 1 {
            return Err("6. the no-op wrote the record or not exactly one audit row".into());
        }
        ok_row(seq, n[0], TopMembershipStatus::Removed, 4).await?;
        op_row(a, 13, REMOVE_OPERATION).await?;
        // 7. a re-declare of a Removed member
        let st = state().await?;
        let ids7 = audit(0xAA)?;
        let _ = refused(
            auth.cluster_member_admin(AdminOp::Declare, &s46_declare(a, 14, 14, rev, n[0], &ids7)?)
                .await,
            dm::DM_ILLEGAL_TRANSITION,
            "7. re-declare of a Removed member",
        )?;
        if state().await? != st {
            return Err("7. the refused re-declare wrote".into());
        }
        Ok(())
    }
    .await;
    raw_write(raw, rkey, None).await?;
    for k in pkeys.into_iter().chain(ikeys) {
        raw_write(raw, k, None).await?;
    }
    infra_cleanup(raw, before).await?;
    result
}

/// S43 (S6.23 J1a on real TiKV; XO order closing #2522 review M1): a listing that starts AFTER DeleteBucket locked the
/// bucket record and its fresh window scan found no listing. In the hook after the scan, a listing of the bucket by
/// node J (`bed_put_node_window` adding it) is started concurrently (`tokio::join!` on this task) and given
/// [`S43_HOLD`] to read the bucket `Active` and try to commit; then DeleteBucket commits. DeleteBucket must commit
/// `Deleting`, and the listing must answer an error and write no row (J's row re-read: the bucket not listed). Red if
/// J1a's locking read of the bucket record (`authority.rs` `get_for_update`) were a plain get: the listing would read
/// `Active` and commit a row listing a bucket DeleteBucket deletes.
#[cfg(all(feature = "bed-config-source", feature = "test-doubles"))]
async fn s43_listing_after_delete_bucket_lock(
    auth: &TikvAuthority,
    raw: &TransactionClient,
) -> Result<(), String> {
    use nv_stx_cp_019_tikv_metadata::bucket_admin::{
        CreateBucketRequest, DeleteBucketRequest, create_bucket,
        delete_bucket_fenced_racing_after_scan,
    };
    use nv_stx_metadata::authority::{
        NamespaceKey, NodeWindowKey, OP_CREATE_BUCKET, OP_DELETE_BUCKET,
    };
    use nv_stx_metadata::records::node_window::NodeWindow;
    use nv_stx_types::id::{BucketEncryptionProfileId, NodeId, SecurityDomainId};
    use std::sync::atomic::{AtomicBool, Ordering};
    let code = |e: &MdError| format!("{:?}", e.code());
    let c = scope_for(1, 0x43, Some(OP_CREATE_BUCKET))?;
    let d = scope_for(1, 0x43, Some(OP_DELETE_BUCKET))?;
    let ns = nv_stx_types::NamespaceScope {
        tenant: d.tenant_id().ok_or("tenant")?,
        namespace: d.namespace_id().ok_or("namespace")?,
    };
    let me = ids(NodeId::from_bytes(run_bytes(0x4D)?), "node M")?;
    let j = ids(NodeId::from_bytes(run_bytes(0x4A)?), "node J")?;
    let b = ids(BucketId::from_bytes(run_bytes(0x43)?), "bucket")?;
    let name: String = b
        .as_bytes()
        .iter()
        .skip(2)
        .take(6)
        .map(|x| format!("{x:02x}"))
        .collect();
    let name = format!("s43-{name}");
    step_ok(
        Box::pin(create_bucket(
            auth,
            &CreateBucketRequest {
                scope: &c,
                bucket: b,
                name: name.as_bytes(),
                encryption_profile: ids(
                    BucketEncryptionProfileId::from_bytes([0x40; 16]),
                    "profile",
                )?,
                security_domain: ids(SecurityDomainId::from_bytes([0x41; 16]), "domain")?,
                created_at_ns: 1_700_000_000_000_000_000,
                commit_id: ids(CommitId::from_bytes(run_bytes(0xC3)?), "commit")?,
                object_lock: None,
                metered: false,
            },
        ))
        .await,
        "create",
    )?;
    let jkey = NodeWindowKey { node: j }
        .encode_in(&ns)
        .map_err(|e| format!("key: {}", code(&e)))?;
    let result: Result<(), String> = async {
        let listing = NodeWindow {
            node: j.as_bytes().to_vec(),
            s: 10,
            mark: 1,
            buckets: vec![b.as_bytes().to_vec()],
            epoch: 1,
            seen: 0,
            features: 0,
        };
        let req = DeleteBucketRequest {
            scope: &d,
            bucket: b,
            commit_id: ids(CommitId::from_bytes(run_bytes(0xD3)?), "commit")?,
        };
        let scanned = AtomicBool::new(false);
        // the hook: DeleteBucket holds its bucket lock and has scanned; the listing runs, then DeleteBucket commits
        let hook = async {
            scanned.store(true, Ordering::SeqCst);
            tokio::time::sleep(S43_HOLD).await;
        };
        let racer = async {
            while !scanned.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            auth.bed_put_node_window(&ns, &listing, None).await
        };
        let (deleted, listed) = tokio::join!(
            Box::pin(delete_bucket_fenced_racing_after_scan(
                auth,
                &req,
                &[],
                Some(me),
                hook,
            )),
            racer
        );
        if !scanned.load(Ordering::SeqCst) {
            return Err("harness: DeleteBucket never reached its scan hook".into());
        }
        deleted.map_err(|e| format!("DeleteBucket did not commit Deleting: {}", code(&e)))?;
        if let Ok(rev) = listed {
            return Err(format!(
                "a listing that read the bucket after DeleteBucket's lock committed (revision {rev})"
            ));
        }
        let after = auth
            .bed_node_window(&ns, j)
            .await
            .map_err(|e| format!("read J: {}", code(&e)))?;
        match after {
            Some((w, _)) if w.lists(b.as_bytes()) => {
                Err("the refused listing's row lists the deleted bucket".into())
            }
            _ => Ok(()),
        }
    }
    .await;
    raw_write(raw, jkey, None).await?;
    result
}

#[cfg(feature = "test-doubles")]
use {
    nv_stx_cp_019_tikv_metadata::backup_ticket::TicketOpen,
    nv_stx_metadata::authority::OutboxEventDraft,
    nv_stx_types::id::{BackupPolicyId, CheckpointId},
};

/// S48 (S4.18 T2-1b; test-doubles builds): checkpoint tickets on real TiKV, through an authority with its own broker
/// lease (GC test timings: 2 s history). Namespaces A and B are drawn for this run; policies are written raw. Each
/// sub-case prints one `tikv-pd-fit: s48 <case>: pass` line.
/// - `barrier`: four tickets of four policies open at once, all emitting into partition 0: each ticket's barrier
///   `last_order[0]` equals the head a raw snapshot at its own `T` holds (`next_order - 1`).
/// - `concurrent-open`: two opens of one policy at once: exactly one opens; the other is `Busy` naming it or
///   `MD_CONFLICT`; BackupState names the winner and the loser's Checkpoint row does not exist.
/// - `gc-tick`: a GC advancement taken while the tickets are open stops below every ticket's `T`, and the snapshot page
///   at `T` still reads A's policy rows byte for byte (and the recount is 0: XO R6, no `0x22` row).
/// - `isolation`: B's ticket and policy never appear in A's page; B's scope asking for A's ticket is
///   `MD_LEASE_FENCED`, and A's resume key under B is `MD_SCOPE_VIOLATION`.
/// - `expiry`: an `Expired` abandon while the ticket's lease protects `T` is `StillLeased`; past its
///   `expires_at_tso_ms` it is `Abandoned` (`BAK_SNAPSHOT_FENCED`), the open ticket is cleared and the lease row gone.
/// - `concurrent-accept` (T2-1b-3): two accepts of one ticket at once give exactly one `Accepted`
///   ([`s48_concurrent_accept`]).
///
/// Every ticket still open at the end is abandoned (its lease released), pass or fail.
#[cfg(feature = "test-doubles")]
async fn s48_backup_ticket(raw: &TransactionClient) -> Result<(), String> {
    use nv_stx_cp_019_tikv_metadata::gc_safepoint::{BrokerLease, GcConfig};
    let cfg = GcConfig::for_test(Duration::from_secs(2), Duration::from_secs(30));
    let lease = BrokerLease::new(cfg).map_err(|e| format!("{:?}", e.code()))?;
    let auth = TikvAuthority::new(raw.clone()).with_gc_lease(lease.clone());
    s48_renew(&auth).await?;
    let mut open: Vec<(NamespaceId, BackupPolicyId, CheckpointId)> = Vec::new();
    let result = Box::pin(s48_cases(&auth, raw, &lease, cfg, &mut open)).await;
    for (ns, p, ck) in open {
        let _ = s48_renew(&auth).await;
        if let Ok(s) = s48_scope(ns) {
            let cause = nv_stx_cp_019_tikv_metadata::backup_ticket::AbandonCause::Requested {
                code: "BAK_PROPOSAL_FENCED".into(),
            };
            let _ = s48_abandon(&auth, &s, p, ck, cause).await;
        }
    }
    result
}

#[cfg(feature = "test-doubles")]
async fn s48_renew(auth: &TikvAuthority) -> Result<(), String> {
    match auth.renew_gc_lease().await {
        Some(Ok(_)) => Ok(()),
        r => Err(format!(
            "broker lease: {:?}",
            r.map(|x| x.map_err(|e| e.code()))
        )),
    }
}

/// A self-marked ticket scope of tenant 1's namespace `ns` (a fresh CommitId each) acting as actor `0x5A…`.
#[cfg(feature = "test-doubles")]
fn s48_scope(ns: NamespaceId) -> Result<MetadataScope, String> {
    Ok(MetadataScope::for_test_backup_ticket(
        ids(TenantId::from_bytes([1; 16]), "tenant")?,
        ns,
        ids(CommitId::from_bytes(run_bytes(0xC0)?), "commit")?,
        Deadline::after(Instant::now(), Duration::from_secs(20)),
        Some(ids(PrincipalId::from_bytes([0x5A; 16]), "actor")?),
    ))
}

#[cfg(feature = "test-doubles")]
fn s48_draft(s: &MetadataScope) -> Result<(OutboxEventDraft, [u8; 16]), String> {
    use nv_stx_metadata::outbox::EventClass;
    let id = run_bytes(0xE0)?;
    Ok((
        OutboxEventDraft {
            event_id: ids(nv_stx_types::id::OutboxEventId::from_bytes(id), "event")?,
            class: EventClass::AuditRequired,
            partition: 0,
            time_ns: 1,
            commit_id: s.self_marked_commit().copied(),
            policy_generation: 1,
            trace_id: None,
            data: b"s48".to_vec(),
        },
        id,
    ))
}

/// One open of `policy` under a fresh scope of `ns`, with fresh ticket IDs and Idempotency-Key.
#[cfg(feature = "test-doubles")]
async fn s48_open(
    auth: &TikvAuthority,
    ns: NamespaceId,
    policy: BackupPolicyId,
) -> Result<(CheckpointId, Result<TicketOpen, MdError>), String> {
    use nv_stx_cp_019_tikv_metadata::backup_ticket::TicketRequest;
    use nv_stx_cp_019_tikv_metadata::namespace_profile::ProfileIdempotency;
    let s = s48_scope(ns)?;
    let checkpoint = ids(CheckpointId::from_bytes(run_bytes(0xCC)?), "ck")?;
    let attempt = ids(
        nv_stx_types::id::BackupAttemptId::from_bytes(run_bytes(0xBB)?),
        "bt",
    )?;
    let mut fp = [0u8; 8];
    fp.copy_from_slice(&run_bytes(0xF0)?[8..]);
    let idem = ProfileIdempotency {
        actor: ids(PrincipalId::from_bytes([0x5A; 16]), "actor")?,
        key_fingerprint: fp,
        binding_digest: [0x43; 32],
        operation: "namespaces.backups.create".into(),
        committed_unix_ms: 1_800_000_000_000,
        principal_state_generation: 1,
    };
    let draft = s48_draft(&s)?;
    let req = TicketRequest {
        policy,
        checkpoint,
        attempt,
        idem: &idem,
    };
    let r = auth.open_backup_ticket(&s, req, move |_| Ok(draft)).await;
    Ok((checkpoint, r))
}

#[cfg(feature = "test-doubles")]
async fn s48_abandon(
    auth: &TikvAuthority,
    s: &MetadataScope,
    policy: BackupPolicyId,
    checkpoint: CheckpointId,
    cause: nv_stx_cp_019_tikv_metadata::backup_ticket::AbandonCause,
) -> Result<nv_stx_cp_019_tikv_metadata::backup_ticket::TicketClose, String> {
    let (draft, _) = s48_draft(s)?;
    auth.abandon_backup_ticket(s, policy, checkpoint, cause, move |_| Ok(draft))
        .await
        .map_err(|e| format!("abandon: {:?}", e.code()))
}

/// The record at `key` in a raw snapshot at `at` (a fresh timestamp for `None`), decoded through its header.
#[cfg(feature = "test-doubles")]
async fn s48_read<B: nv_stx_metadata::records::publication::Body>(
    raw: &TransactionClient,
    key: &[u8],
    at: Option<u64>,
) -> Result<Option<(B, Vec<u8>)>, String> {
    use tikv_client::TimestampExt;
    let ts = match at {
        Some(v) => tikv_client::Timestamp::from_version(v),
        None => raw.current_timestamp().await.map_err(|e| e.to_string())?,
    };
    let mut snap = raw.snapshot(ts, TransactionOptions::new_optimistic().read_only());
    let Some(v) = snap.get(key.to_vec()).await.map_err(|e| e.to_string())? else {
        return Ok(None);
    };
    let (kh, _) = validate_key(key).map_err(|e| format!("key: {e}"))?;
    let value = nv_stx_metadata::value::decode_value(&kh, &v, &[]).map_err(|e| format!("{e}"))?;
    let body = nv_stx_metadata::records::publication::decode_body::<B>(&value.body)
        .map_err(|e| format!("{e}"))?;
    Ok(Some((body, v)))
}

/// The value bytes CP-019 stores for `r` at `key` of `s`'s namespace (revision 1).
#[cfg(feature = "test-doubles")]
fn s48_value<R: Record>(s: &MetadataScope, key: &[u8], r: &R) -> Result<Vec<u8>, String> {
    let header = ValueHeader {
        domain: R::DOMAIN,
        family: R::FAMILY,
        protection: ValueProtection::None,
        schema_id: R::SCHEMA_ID,
        schema_version: R::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: *s.tenant_id().ok_or("tenant")?.as_bytes(),
        owner_namespace: *s.namespace_id().ok_or("namespace")?.as_bytes(),
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let mut body = Vec::new();
    r.encode_body(&mut body)
        .map_err(|e| format!("encode body: {:?}", e.code()))?;
    let (kh, _) = validate_key(key).map_err(|e| format!("key: {e}"))?;
    encode_value(&kh, &header, &body).map_err(|e| format!("encode value: {e}"))
}

#[cfg(feature = "test-doubles")]
async fn s48_cases(
    auth: &TikvAuthority,
    raw: &TransactionClient,
    lease: &std::sync::Arc<nv_stx_cp_019_tikv_metadata::gc_safepoint::BrokerLease>,
    cfg: nv_stx_cp_019_tikv_metadata::gc_safepoint::GcConfig,
    open: &mut Vec<(NamespaceId, BackupPolicyId, CheckpointId)>,
) -> Result<(), String> {
    use nv_stx_cp_019_tikv_metadata::backup_ticket::{AbandonCause, TicketClose};
    use nv_stx_cp_019_tikv_metadata::gc_safepoint::{GcCoordinator, Tick, physical_ms};
    use nv_stx_metadata::authority::{
        BackupPolicyKey, BackupStateKey, CheckpointKey, OutboxPartitionHeadKey,
    };
    use nv_stx_metadata::key::ScopeHeader;
    use nv_stx_metadata::records::backup_policy::{BackupPolicy, ENCRYPTION_NONE, STATE_ACTIVE};
    use nv_stx_metadata::records::backup_state::{BackupState, Checkpoint, CheckpointState};
    use nv_stx_metadata::records::deployment_gc as dg;
    use nv_stx_metadata::records::outbox::OutboxPartitionHead;
    use tikv_client::TimestampExt;
    let code = |e: &MdError| format!("{:?}", e.code());
    let ns_a = ids(NamespaceId::from_bytes(run_bytes(0x43)?), "namespace A")?;
    let ns_b = ids(NamespaceId::from_bytes(run_bytes(0x44)?), "namespace B")?;
    let (sa, sb) = (s48_scope(ns_a)?, s48_scope(ns_b)?);
    // the policies, written raw: pe (expiry), p[0..4] (barrier), pc (concurrent opens) in A; pb in B
    let new_policy = |s: &MetadataScope| -> Result<(BackupPolicyId, Vec<u8>, Vec<u8>), String> {
        let id = ids(BackupPolicyId::from_bytes(run_bytes(0xB1)?), "policy")?;
        let rec = BackupPolicy {
            policy_id: id.as_bytes().to_vec(),
            generation: 1,
            dest_id: run_bytes(0x0D)?.to_vec(),
            egress_grant: run_bytes(0x49)?.to_vec(),
            repository_id: run_bytes(0xB2)?.to_vec(),
            interval_s: 3600,
            verify_every_s: 86_400,
            state: STATE_ACTIVE,
            required: false,
            backup_encryption: ENCRYPTION_NONE,
        };
        let key = BackupPolicyKey { policy: id }
            .encode(s)
            .map_err(|e| code(&e))?;
        let value = s48_value(s, &key, &rec)?;
        Ok((id, key, value))
    };
    let mut planted = Vec::new();
    for s in [&sa, &sa, &sa, &sa, &sa, &sa, &sb] {
        planted.push(new_policy(s)?);
    }
    for (_, k, v) in &planted {
        raw_write(raw, k.clone(), Some(v.clone())).await?;
    }
    let pe = planted[0].0;
    let ps: Vec<BackupPolicyId> = planted[1..5].iter().map(|p| p.0).collect();
    let pc = planted[5].0;
    let pb = planted[6].0;
    let state_of = |s: &MetadataScope, p: BackupPolicyId| {
        let key = BackupStateKey { policy: p }.encode(s).map_err(|e| code(&e));
        async move { s48_read::<BackupState>(raw, &key?, None).await }
    };
    let opened = |r: Result<TicketOpen, MdError>, what: &str| match r {
        Ok(TicketOpen::Opened(o)) if !o.replayed => Ok(o),
        other => Err(format!("{what}: {other:?}")),
    };

    // expiry (early half): the lease protects T, so an Expired abandon writes nothing
    let (ck_e, r) = s48_open(auth, ns_a, pe).await?;
    let e = opened(r, "expiry open")?;
    open.push((ns_a, pe, ck_e));
    let ticket_e = state_of(&sa, pe)
        .await?
        .and_then(|(s, _)| s.open)
        .ok_or("expiry ticket")?;
    match s48_abandon(auth, &sa, pe, ck_e, AbandonCause::Expired).await? {
        TicketClose::StillLeased => {}
        other => {
            return Err(format!(
                "expiry: an Expired abandon under a live lease answered {other:?}"
            ));
        }
    }

    // barrier: four opens at once, every one emitting into partition 0
    s48_renew(auth).await?;
    let got = join_all(ps.iter().map(|p| s48_open(auth, ns_a, *p)).collect()).await;
    let head_key = OutboxPartitionHeadKey { partition: 0 }
        .encode(&sa)
        .map_err(|e| code(&e))?;
    let mut ts = vec![e.barrier_ts];
    for (p, g) in ps.iter().zip(got) {
        let (ck, r) = g?;
        let o = opened(r, "barrier open")?;
        open.push((ns_a, *p, ck));
        let t = state_of(&sa, *p)
            .await?
            .and_then(|(s, _)| s.open)
            .ok_or("barrier ticket")?;
        let b = t.barrier.ok_or("barrier")?;
        let at_t = s48_read::<OutboxPartitionHead>(raw, &head_key, Some(b.barrier_ts))
            .await?
            .map_or(0, |(h, _)| h.next_order.saturating_sub(1));
        if b.barrier_ts != o.barrier_ts
            || b.last_order.first() != Some(&at_t)
            || b.last_order.len() != 256
        {
            return Err(format!(
                "barrier: ticket at {} holds {:?} for partition 0, the head at T says {at_t}",
                b.barrier_ts,
                b.last_order.first()
            ));
        }
        ts.push(b.barrier_ts);
    }
    let final_head = s48_read::<OutboxPartitionHead>(raw, &head_key, None)
        .await?
        .map_or(0, |(h, _)| h.next_order.saturating_sub(1));
    eprintln!("tikv-pd-fit: s48 barrier: pass (4 concurrent opens, partition 0 at {final_head})");

    // concurrent-open: two opens of one policy at once
    s48_renew(auth).await?;
    let two = join_all(vec![s48_open(auth, ns_a, pc), s48_open(auth, ns_a, pc)]).await;
    let mut winners = Vec::new();
    let mut losers = Vec::new();
    for g in two {
        let (ck, r) = g?;
        match r {
            Ok(TicketOpen::Opened(_)) => winners.push(ck),
            Ok(TicketOpen::Busy { open }) => losers.push((ck, Some(open))),
            Err(e) if e.code() == md::MD_CONFLICT => losers.push((ck, None)),
            other => {
                return Err(format!(
                    "concurrent-open: {:?}",
                    other.map_err(|e| e.code())
                ));
            }
        }
    }
    let [winner] = winners.as_slice() else {
        return Err(format!("concurrent-open: {} opened", winners.len()));
    };
    open.push((ns_a, pc, *winner));
    let held = state_of(&sa, pc)
        .await?
        .and_then(|(s, _)| s.open)
        .ok_or("concurrent ticket")?;
    for (ck, busy) in &losers {
        let ckey = CheckpointKey { checkpoint: *ck }
            .encode(&sa)
            .map_err(|e| code(&e))?;
        if busy.is_some_and(|b| b != *winner)
            || s48_read::<Checkpoint>(raw, &ckey, None).await?.is_some()
            || held.checkpoint_id.as_slice() != winner.as_bytes()
        {
            return Err(
                "concurrent-open: the loser wrote, or the state names another ticket".into(),
            );
        }
    }
    eprintln!(
        "tikv-pd-fit: s48 concurrent-open: pass (loser {})",
        if losers.first().is_some_and(|l| l.1.is_some()) {
            "Busy"
        } else {
            "MD_CONFLICT"
        }
    );

    // gc-tick: an advancement while the tickets are open stops below every T, and the page still reads at T
    tokio::time::sleep(Duration::from_secs(3)).await;
    s48_renew(auth).await?;
    let c = GcCoordinator::new(lease.instance(), cfg);
    let deadline = Instant::now() + Duration::from_secs(20);
    let sp = loop {
        match auth.gc_tick(&c).await {
            Tick::Advanced { safe_point, .. } => break safe_point,
            t if Instant::now() < deadline => {
                eprintln!("tikv-pd-fit: s48 gc-tick: waiting ({t:?})");
                tokio::time::sleep(Duration::from_secs(2)).await;
                s48_renew(auth).await?;
            }
            t => return Err(format!("gc-tick: no advancement: {t:?}")),
        }
    };
    let low = ts.iter().copied().min().unwrap_or(0);
    if sp >= low {
        return Err(format!(
            "gc-tick: the safe point {sp} passed a ticket's T {low}"
        ));
    }
    let (ck1, p1) = (open[1].2, open[1].1);
    let page = auth
        .backup_snapshot_page(&sa, p1, ck1, None, 1_000, 4 << 20)
        .await
        .map_err(|e| format!("gc-tick page: {}", code(&e)))?;
    for (_, key, value) in &planted[..6] {
        if !page.rows.iter().any(|(k, v)| k == key && v == value) {
            return Err("gc-tick: a policy row of A is not in the page verbatim".into());
        }
    }
    let rc = auth
        .backup_recount(&sa, p1, ck1)
        .await
        .map_err(|e| code(&e))?;
    if (rc.records, rc.stored_bytes) != (0, 0) || page.next.is_some() {
        return Err(format!(
            "gc-tick: recount {rc:?}, next {:?}",
            page.next.is_some()
        ));
    }
    eprintln!(
        "tikv-pd-fit: s48 gc-tick: pass (safe point {sp} below T {low}, page of {} rows at T)",
        page.rows.len()
    );

    // isolation: B's ticket and rows never appear in A's page, and B never reaches A's ticket
    s48_renew(auth).await?;
    let (ck_b, r) = s48_open(auth, ns_b, pb).await?;
    opened(r, "isolation open")?;
    open.push((ns_b, pb, ck_b));
    let hb = ScopeHeader::namespace(&[1; 16], ns_b.as_bytes()).map_err(|e| format!("{e}"))?;
    if page.rows.iter().any(|(k, _)| k.starts_with(hb.as_bytes())) {
        return Err("isolation: A's page holds a row of B".into());
    }
    let pb_page = auth
        .backup_snapshot_page(&sb, pb, ck_b, None, 1_000, 4 << 20)
        .await
        .map_err(|e| format!("isolation page: {}", code(&e)))?;
    let ha = ScopeHeader::namespace(&[1; 16], ns_a.as_bytes()).map_err(|e| format!("{e}"))?;
    if pb_page
        .rows
        .iter()
        .any(|(k, _)| k.starts_with(ha.as_bytes()))
        || !pb_page.rows.iter().any(|(k, _)| *k == planted[6].1)
    {
        return Err("isolation: B's page holds a row of A, or misses its own policy".into());
    }
    expect_code(
        auth.backup_snapshot_page(&sb, p1, ck1, None, 10, 1 << 20)
            .await,
        md::MD_LEASE_FENCED,
    )
    .map_err(|e| format!("isolation, B asks for A's ticket: {e}"))?;
    expect_code(
        auth.backup_snapshot_page(&sb, pb, ck_b, Some(&planted[1].1), 10, 1 << 20)
            .await,
        md::MD_SCOPE_VIOLATION,
    )
    .map_err(|e| format!("isolation, A's resume key under B: {e}"))?;
    eprintln!("tikv-pd-fit: s48 isolation: pass");

    // expiry (late half): past expires_at_tso_ms the Expired abandon records Abandoned and releases the lease
    loop {
        let now = physical_ms(
            raw.current_timestamp()
                .await
                .map_err(|e| e.to_string())?
                .version(),
        );
        if now > ticket_e.expires_at_tso_ms.saturating_add(1_000) {
            break;
        }
        s48_renew(auth).await?;
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    s48_renew(auth).await?;
    let sa2 = s48_scope(ns_a)?;
    match s48_abandon(auth, &sa2, pe, ck_e, AbandonCause::Expired).await? {
        TicketClose::Abandoned { .. } => {}
        other => {
            return Err(format!(
                "expiry: past its expiry the ticket answered {other:?}"
            ));
        }
    }
    open.retain(|o| o.2 != ck_e);
    let ckey = CheckpointKey { checkpoint: ck_e }
        .encode(&sa)
        .map_err(|e| code(&e))?;
    let row = s48_read::<Checkpoint>(raw, &ckey, None)
        .await?
        .ok_or("expiry: no Checkpoint row")?
        .0;
    let lease_id =
        <[u8; 16]>::try_from(ticket_e.snapshot_lease.as_slice()).map_err(|_| "lease id")?;
    let lkey = dg::lease_key(&lease_id).map_err(|e| format!("{e}"))?;
    let mut snap = raw.snapshot(
        raw.current_timestamp().await.map_err(|e| e.to_string())?,
        TransactionOptions::new_optimistic().read_only(),
    );
    let lease_left = snap.get(lkey).await.map_err(|e| e.to_string())?.is_some();
    if row.state != CheckpointState::Abandoned as i32
        || row.code != "BAK_SNAPSHOT_FENCED"
        || state_of(&sa, pe).await?.and_then(|(s, _)| s.open).is_some()
        || lease_left
    {
        return Err(format!(
            "expiry: state {} code {:?}, lease row left {lease_left}",
            row.state, row.code
        ));
    }
    eprintln!("tikv-pd-fit: s48 expiry: pass");

    // concurrent-accept (T2-1b-3): two accepts of one ticket at once
    s48_renew(auth).await?;
    Box::pin(s48_concurrent_accept(auth, raw, ns_a, open)).await
}

/// S48 `concurrent-accept` (S4.18 T2-1b-3): a fresh policy of `ns` with its Destination (written raw) opens a ticket;
/// two accepts of its all-good proposal run at once. Exactly one answers `Accepted`; the other is `Replayed` (it read
/// the committed `Accepted`) or `MD_CONFLICT`. The Checkpoint is `Accepted`, BackupState holds `accepted.seq == 1` and
/// no open ticket, and the ticket's lease row is gone.
#[cfg(feature = "test-doubles")]
async fn s48_concurrent_accept(
    auth: &TikvAuthority,
    raw: &TransactionClient,
    ns: NamespaceId,
    open: &mut Vec<(NamespaceId, BackupPolicyId, CheckpointId)>,
) -> Result<(), String> {
    use nv_stx_cp_019_tikv_metadata::backup_accept::{
        AcceptRequest, CheckpointAccept, ticket_view,
    };
    use nv_stx_cp_019_tikv_metadata::test_doubles::backup_accept::{
        Kernel, profile_bytes, proposal, readback,
    };
    use nv_stx_cp_019_tikv_metadata::test_doubles::backup_read::destination;
    use nv_stx_metadata::authority::{
        BackupPolicyKey, BackupStateKey, CheckpointKey, DestinationKey,
    };
    use nv_stx_metadata::records::backup_policy::{BackupPolicy, ENCRYPTION_NONE, STATE_ACTIVE};
    use nv_stx_metadata::records::backup_state::{BackupState, Checkpoint, CheckpointState};
    use nv_stx_metadata::records::deployment_gc as dg;
    let code = |e: &MdError| format!("{:?}", e.code());
    let s = s48_scope(ns)?;
    let tenant = ids(TenantId::from_bytes([1; 16]), "tenant")?;
    let dest = run_bytes(0x0D)?;
    let policy = ids(BackupPolicyId::from_bytes(run_bytes(0xB1)?), "policy")?;
    let rec = BackupPolicy {
        policy_id: policy.as_bytes().to_vec(),
        generation: 1,
        dest_id: dest.to_vec(),
        egress_grant: vec![0x49; 16],
        repository_id: run_bytes(0xB2)?.to_vec(),
        interval_s: 3600,
        verify_every_s: 86_400,
        state: STATE_ACTIVE,
        required: false,
        backup_encryption: ENCRYPTION_NONE,
    };
    let pkey = BackupPolicyKey { policy }
        .encode(&s)
        .map_err(|e| code(&e))?;
    let pval = s48_value(&s, &pkey, &rec)?;
    raw_write(raw, pkey, Some(pval)).await?;
    let dkey = DestinationKey { dest_id: dest }
        .encode(&s)
        .map_err(|e| code(&e))?;
    let dval = s48_value(&s, &dkey, &destination(dest, profile_bytes()))?;
    raw_write(raw, dkey, Some(dval)).await?;
    let (ck, r) = s48_open(auth, ns, policy).await?;
    match r {
        Ok(TicketOpen::Opened(o)) if !o.replayed => {}
        other => {
            return Err(format!(
                "concurrent-accept open: {:?}",
                other.map_err(|e| e.code())
            ));
        }
    }
    open.push((ns, policy, ck));
    let skey = BackupStateKey { policy }.encode(&s).map_err(|e| code(&e))?;
    let ticket = s48_read::<BackupState>(raw, &skey, None)
        .await?
        .and_then(|(st, _)| st.open)
        .ok_or("concurrent-accept: no open ticket")?;
    let t = ticket_view(&tenant, &ns, policy, &ticket).map_err(|e| code(&e))?;
    // the recount at T is 0: XO R6 opened the ticket only with no live 0x22 row
    let p = proposal(&t, 0, vec![]);
    let k = Kernel {
        read: Some(readback(&t, &p)),
        proposal: p,
        tenant,
        namespace: ns,
    };
    let one = || {
        let k = &k;
        async move {
            let s = s48_scope(ns)?;
            let (draft, _) = s48_draft(&s)?;
            let req = AcceptRequest {
                proposal: &k.proposal,
            };
            Ok::<_, String>(
                auth.accept_backup_checkpoint(&s, req, k, move |_| Ok(draft))
                    .await,
            )
        }
    };
    let mut accepted = 0;
    for g in join_all(vec![one(), one()]).await {
        match g? {
            Ok(CheckpointAccept::Accepted { .. }) => accepted += 1,
            Ok(CheckpointAccept::Replayed { .. }) => {}
            Err(e) if e.code() == md::MD_CONFLICT => {}
            other => return Err(format!("concurrent-accept: {other:?}")),
        }
    }
    if accepted != 1 {
        return Err(format!("concurrent-accept: {accepted} answered Accepted"));
    }
    open.retain(|o| o.2 != ck);
    let ckey = CheckpointKey { checkpoint: ck }
        .encode(&s)
        .map_err(|e| code(&e))?;
    let row = s48_read::<Checkpoint>(raw, &ckey, None)
        .await?
        .ok_or("concurrent-accept: no Checkpoint row")?
        .0;
    let st = s48_read::<BackupState>(raw, &skey, None)
        .await?
        .ok_or("concurrent-accept: no BackupState")?
        .0;
    let lease_id =
        <[u8; 16]>::try_from(ticket.snapshot_lease.as_slice()).map_err(|_| "lease id")?;
    let lkey = dg::lease_key(&lease_id).map_err(|e| format!("{e}"))?;
    let mut snap = raw.snapshot(
        raw.current_timestamp().await.map_err(|e| e.to_string())?,
        TransactionOptions::new_optimistic().read_only(),
    );
    let lease_left = snap.get(lkey).await.map_err(|e| e.to_string())?.is_some();
    if row.state != CheckpointState::Accepted as i32
        || st.open.is_some()
        || st.accepted.as_ref().map(|a| a.seq) != Some(1)
        || lease_left
    {
        return Err(format!(
            "concurrent-accept: checkpoint state {}, open {}, accepted {:?}, lease row left {lease_left}",
            row.state,
            st.open.is_some(),
            st.accepted.map(|a| a.seq)
        ));
    }
    eprintln!("tikv-pd-fit: s48 concurrent-accept: pass");
    Ok(())
}

/// S32 (the bench (A) crash replay, XO 9 November 2026), storage's crash-replay reads on real TiKV:
/// - (A) `head_generations`: one batched read at one timestamp answers a published head's own generation and
///   `None` for an absent head (ALLOW); another namespace asking for the same bucket and key gets `None` (DENY);
/// - (B) `sweep_locks`: a dead transaction's pessimistic lock (no heartbeat, dropped) and a live one's (heartbeat
///   on) are both left by a sweep while unexpired (never a rollback of an unexpired lock); after the dead lock's TTL
///   the sweep removes it and leaves only the live one; after the live transaction rolls back, none is left.
#[cfg(feature = "bed-config-source")]
async fn s32_bed_replay_reads(
    auth: &TikvAuthority,
    raw: &TransactionClient,
    bucket: BucketId,
    g: &InternalGenerationId,
) -> Result<(), String> {
    use nv_stx_types::scope::NamespaceScope;
    use tikv_client::TimestampExt;
    let ns = |s: &MetadataScope| -> Result<NamespaceScope, String> {
        Ok(NamespaceScope {
            tenant: s.tenant_id().ok_or("tenant")?,
            namespace: s.namespace_id().ok_or("namespace")?,
        })
    };
    let (a, b) = (scope(1, 2)?, scope(1, 3)?);
    step_ok(
        publish(auth, &a, bucket, "s32", g, &run_bytes(0xD2)?, None).await,
        "publish",
    )?;
    let keys = vec![(bucket, key("s32")?), (bucket, key("s32-none")?)];
    let got = auth
        .head_generations(&ns(&a)?, &keys)
        .await
        .map_err(|e| format!("A heads: {:?}", e.code()))?;
    if got != vec![Some(*g.as_bytes()), None] {
        return Err(format!("A heads {got:?}"));
    }
    let other = auth
        .head_generations(&ns(&b)?, &keys[..1])
        .await
        .map_err(|e| format!("B heads: {:?}", e.code()))?;
    if other != vec![None] {
        return Err(format!("B reads A's head: {other:?}"));
    }
    // a head a live transaction locks (as a crashed publication's prewrite does until its TTL) is answered `None`, never
    // read and never waited for, and the batch still answers every other head (#1552 crash series, 8 November 2026)
    step_ok(
        publish(auth, &a, bucket, "s32-b", g, &run_bytes(0xD3)?, None).await,
        "publish s32-b",
    )?;
    {
        use nv_stx_metadata::authority::NamespaceKey;
        let held = ObjectHeadKey {
            bucket,
            key: key("s32")?,
        }
        .encode_in(&ns(&a)?)
        .map_err(|e| format!("key: {:?}", e.code()))?;
        let mut holder = raw
            .begin_pessimistic()
            .await
            .map_err(|e| format!("holder begin: {e}"))?;
        if let Err(e) = holder.lock_keys(vec![held]).await {
            return Err(format!("holder lock: {e}"));
        }
        let started = Instant::now();
        let got = auth
            .head_generations(&ns(&a)?, &[(bucket, key("s32")?), (bucket, key("s32-b")?)])
            .await;
        let took = started.elapsed();
        let _ = holder.rollback().await;
        let got = got.map_err(|e| format!("locked batch failed: {:?}", e.code()))?;
        if got != vec![None, Some(*g.as_bytes())] {
            return Err(format!("locked batch answered {got:?}"));
        }
        if took > Duration::from_millis(1_000) {
            return Err(format!(
                "locked batch waited {took:?} (it must never wait for the lock)"
            ));
        }
    }

    // (B) on a namespace of its own, so no other scenario's lock is counted
    let sweep_ns = NamespaceScope {
        tenant: ids(TenantId::from_bytes([0x32; 16]), "tenant")?,
        namespace: ids(NamespaceId::from_bytes([0x33; 16]), "namespace")?,
    };
    let base = nv_stx_metadata::key::ScopeHeader::namespace(
        sweep_ns.tenant.as_bytes(),
        sweep_ns.namespace.as_bytes(),
    )
    .map_err(|_| "scope header".to_owned())?
    .as_bytes()
    .to_vec();
    let at = |tail: &[u8]| {
        let mut k = base.clone();
        k.extend_from_slice(tail);
        k
    };
    let mut dead = raw
        .begin_with_options(
            TransactionOptions::new_pessimistic()
                .heartbeat_option(tikv_client::transaction::HeartbeatOption::NoHeartbeat)
                .drop_check(CheckLevel::None),
        )
        .await
        .map_err(|e| format!("dead begin: {e}"))?;
    dead.lock_keys(vec![at(b"s32-dead")])
        .await
        .map_err(|e| format!("dead lock: {e}"))?;
    // the crash: the transaction is gone, its lock stays until its TTL (20 s) runs out
    drop(dead);
    // (C) a crashed publication's pessimistic locks on four keys (#94 lockwait run, 9 November 2026: a publication
    // meeting them waited TiKV's 1 s lock wait once per key)
    let publication: Vec<Vec<u8>> = (0u8..4).map(|i| at(&[b's', b'3', b'2', b'p', i])).collect();
    let mut dead_pub = raw
        .begin_with_options(
            TransactionOptions::new_pessimistic()
                .heartbeat_option(tikv_client::transaction::HeartbeatOption::NoHeartbeat)
                .drop_check(CheckLevel::None),
        )
        .await
        .map_err(|e| format!("dead publication begin: {e}"))?;
    dead_pub
        .lock_keys(publication.clone())
        .await
        .map_err(|e| format!("dead publication lock: {e}"))?;
    drop(dead_pub);
    let mut live = raw
        .begin_pessimistic()
        .await
        .map_err(|e| format!("live begin: {e}"))?;
    live.lock_keys(vec![at(b"s32-live")])
        .await
        .map_err(|e| format!("live lock: {e}"))?;
    let live_ts = live.start_timestamp().version();
    let sweep = |upto| async move {
        auth.sweep_locks(&sweep_ns, upto)
            .await
            .map_err(|e| format!("sweep: {:?}", e.code()))
    };
    let first = sweep(None).await?;
    if first.before.len() != 6 || first.left.len() != 6 {
        let _ = live.rollback().await;
        return Err(format!(
            "unexpired: before {} left {} (an unexpired lock was rolled back, or a lock is missing)",
            first.before.len(),
            first.left.len()
        ));
    }
    tokio::time::sleep(Duration::from_secs(21)).await;
    let second = sweep(Some(first.upto)).await?;
    let left: Vec<u64> = second.left.iter().map(|l| l.version).collect();
    if left != vec![live_ts] {
        let _ = live.rollback().await;
        return Err(format!(
            "after the TTL: left {left:?}, want only the live transaction's {live_ts}"
        ));
    }
    // (C) the swept keys take a new publication's pessimistic locks at once: no TiKV lock wait (1 s per key unswept)
    let mut next = raw
        .begin_pessimistic()
        .await
        .map_err(|e| format!("publication begin: {e}"))?;
    let asked = std::time::Instant::now();
    let locked = next.lock_keys(publication).await;
    let took = asked.elapsed();
    let _ = next.rollback().await;
    if let Err(e) = locked {
        let _ = live.rollback().await;
        return Err(format!("publication lock after the sweep: {e}"));
    }
    if took >= Duration::from_millis(800) {
        let _ = live.rollback().await;
        return Err(format!(
            "publication lock after the sweep took {took:?}: a swept lock was still waited out"
        ));
    }
    live.rollback()
        .await
        .map_err(|e| format!("live rollback: {e}"))?;
    let third = sweep(Some(first.upto)).await?;
    if !third.left.is_empty() {
        return Err(format!("after the rollback: {} left", third.left.len()));
    }
    Ok(())
}

/// S0 (D37 key layout K-1, ALLOW): the first check on an empty store records the served layout (`RecordedNow`); the
/// next finds it (`Recorded`).
async fn s0_metadata_layout(auth: &TikvAuthority) -> Result<(), String> {
    use nv_stx_cp_019_tikv_metadata::layout::LayoutGate;
    match auth.check_metadata_layout().await {
        Ok(LayoutGate::RecordedNow) => {}
        r => return Err(format!("first check on the empty store: {r:?}")),
    }
    match auth.check_metadata_layout().await {
        Ok(LayoutGate::Recorded) => Ok(()),
        r => Err(format!("second check: {r:?}")),
    }
}

/// S30 (D37 key layout K-1, DENY): a store holding namespace records (every earlier scenario's) is refused when no
/// layout is recorded (a store written before K1), and nothing is written by the refusal; a store recording layout 1
/// is refused, and so is K1's layout 2 (D37 K2); with the served layout restored it serves again (ALLOW).
async fn s30_metadata_layout_refusals(
    auth: &TikvAuthority,
    raw: &TransactionClient,
) -> Result<(), String> {
    use nv_stx_cp_019_tikv_metadata::layout::{LayoutGate, LayoutRefusal};
    use nv_stx_metadata::records::deployment_gc::{
        self as dg, DeploymentDescriptor, METADATA_LAYOUT_GROUPED,
    };
    let key = dg::deployment_descriptor_key().map_err(|e| format!("{e:?}"))?;
    let set = |layout: Option<u32>| {
        let key = key.clone();
        async move {
            let value = match layout {
                None => None,
                Some(l) => Some(
                    dg::encode_record(&key, &DeploymentDescriptor { metadata_layout: l }, 1)
                        .map_err(|e| format!("{e:?}"))?,
                ),
            };
            let mut t = raw.begin_optimistic().await.map_err(|e| e.to_string())?;
            match value {
                None => t.delete(key).await,
                Some(v) => t.put(key, v).await,
            }
            .map_err(|e| e.to_string())?;
            t.commit().await.map(|_| ()).map_err(|e| e.to_string())
        }
    };
    let stored = || async {
        let ts = raw.current_timestamp().await.map_err(|e| e.to_string())?;
        raw.snapshot(ts, TransactionOptions::new_optimistic().read_only())
            .get(key.clone())
            .await
            .map_err(|e| e.to_string())
    };
    set(None).await?;
    match auth.check_metadata_layout().await {
        Err(LayoutRefusal::PreK1Store) => {}
        r => return Err(format!("namespace records, no layout: {r:?}")),
    }
    if stored().await?.is_some() {
        return Err("the refused check wrote a layout".into());
    }
    set(Some(1)).await?;
    match auth.check_metadata_layout().await {
        Err(LayoutRefusal::Layout(1)) => {}
        r => return Err(format!("layout 1: {r:?}")),
    }
    // D37 K2: a store a K1 broker wrote (layout 2: plain page and directory rows, no RecordOwner intents) is refused
    set(Some(2)).await?;
    match auth.check_metadata_layout().await {
        Err(LayoutRefusal::Layout(2)) => {}
        r => return Err(format!("K1 layout 2: {r:?}")),
    }
    set(Some(METADATA_LAYOUT_GROUPED)).await?;
    match auth.check_metadata_layout().await {
        Ok(LayoutGate::Recorded) => Ok(()),
        r => Err(format!("served layout restored: {r:?}")),
    }
}

/// S24 (SEAM-03 §3.14, WP-D3-02 task 3; XO GO of 8 November 2026): the broker instance lease and the GC coordinator on
/// a real TiKV/PD, at test timings (`min_mvcc_history` 2 s, TTL 6 s). In order:
/// - DENY (in-flight): a pessimistic transaction of the leased broker that wrote a key holds the safe point below its
///   start timestamp, and its lock survives the coordinator's GC call (`cleanup_locks` below the safe point): it
///   commits and its value reads back.
/// - ALLOW (idle): with nothing open, the next advancement moves the safe point to `ts(now - min_mvcc_history)`, the
///   GC call answers OK or PD-newer, and the recorded SafePoint is that value.
/// - DENY (pinned reader, S6.29-P2): a read-only snapshot held open while its key is overwritten holds the next
///   advancement below its timestamp, and the version it sees survives that pass's GC call; ALLOW: once it ends, the
///   next pass advances past it, and a read pinned at its timestamp is then `MD_SNAPSHOT_TOO_OLD`.
/// - DENY/ALLOW (reads, OD-MD-35): a snapshot pinned at a timestamp the safe point passed is `MD_SNAPSHOT_TOO_OLD`; a
///   fresh one reads.
/// - CT-MD-66 real-TiKV half (records, never decides): a raw read below PD's GC safe point after TiKV's eager GC
///   collected the history there (this test's TiKV runs `gc.enable-compaction-filter = false`), polled for at most
///   40 s and printed as `s24 below-gc`. Pinned TiKV v8.5.8, first run 8 November 2026: absent with no error, 4.0 s
///   after the GC call. TiKV is not a second guard: CP-019's `check_read_ts` and the hold bound below
///   `min_mvcc_history` are the only ones. Harness health: before any GC the probe reads v1 at its timestamp and v2
///   now; a later version at the old timestamp fails the scenario.
/// - DENY (lost epoch): a second instance takes the coordinator lease after the first one's lapses; the first one's
///   advancement at its old epoch writes nothing (the SafePoint revision is unchanged).
/// - DENY (expiry): the first broker's lease, left unrenewed past expiry + grace, is fenced by the new coordinator; its
///   next renewal is `MD_LEASE_FENCED`, and a new transaction meanwhile is refused retryably (`MD_AUTHORITY_UNAVAILABLE`,
///   never the fenced holder's `MD_LEASE_FENCED`).
/// - ALLOW (recovery): the broker's following renewal registers a fresh lease (new `MvccLeaseId`, generation 2)
///   through the SafePoint check, and it serves again without a restart.
#[cfg(feature = "test-doubles")]
async fn s24_mvcc_safe_point(raw: &TransactionClient, a: &MetadataScope) -> Result<(), String> {
    use nv_stx_cp_019_tikv_metadata::gc_safepoint::{
        BrokerLease, GcConfig, GcCoordinator, Renewed, Tick, physical_ms, ts_at_ms,
    };
    use nv_stx_metadata::authority::{MetadataAuthority, ReadSnapshot};
    use nv_stx_metadata::records::deployment_gc::{self as dg, GcCallOutcome, SafePoint};
    use tikv_client::TimestampExt;

    let history = Duration::from_secs(2);
    let cfg = GcConfig::for_test(history, Duration::from_secs(6));
    let code = |e: MdError| format!("{:?}", e.code());
    let lease = BrokerLease::new(cfg).map_err(code)?;
    let auth = TikvAuthority::new(raw.clone()).with_gc_lease(lease.clone());
    let read_sp = || async {
        let ts = raw.current_timestamp().await.map_err(|e| e.to_string())?;
        let mut s = raw.snapshot(ts, TransactionOptions::new_optimistic().read_only());
        let k = dg::safe_point_key().map_err(|e| format!("{e:?}"))?;
        match s.get(k.clone()).await.map_err(|e| e.to_string())? {
            Some(v) => dg::decode_record::<SafePoint>(&k, &v)
                .map(Some)
                .map_err(|e| format!("SafePoint: {e:?}")),
            None => Ok(None),
        }
    };
    // DENY: nothing starts before the lease is registered
    if auth.read_snapshot(a, None).await.is_ok() {
        return Err("a snapshot opened before the broker lease was registered".into());
    }
    match auth.renew_gc_lease().await {
        Some(Ok(Renewed::Registered { .. })) => {}
        r => {
            return Err(format!(
                "registration: {:?}",
                r.map(|x| x.map_err(|e| e.code()))
            ));
        }
    }
    // CT-MD-66 real-TiKV half: `v1` is visible only at `below_ts`, which the coming safe point passes (`v2` follows)
    let below_key = b"\xFEnvstx-s24/below-gc".to_vec();
    let raw_get = |ts: tikv_client::Timestamp| {
        let k = below_key.clone();
        async move {
            raw.snapshot(ts, TransactionOptions::new_optimistic().read_only())
                .get(k)
                .await
        }
    };
    raw_write(raw, below_key.clone(), Some(b"v1".to_vec())).await?;
    let below_ts = raw.current_timestamp().await.map_err(|e| e.to_string())?;
    raw_write(raw, below_key.clone(), Some(b"v2".to_vec())).await?;
    // harness health: before any GC the probe reads v1 at below_ts and v2 now (else the probe proves nothing)
    let now = raw.current_timestamp().await.map_err(|e| e.to_string())?;
    match (raw_get(below_ts.clone()).await, raw_get(now).await) {
        (Ok(Some(a)), Ok(Some(b))) if a == b"v1" && b == b"v2" => {}
        r => return Err(format!("below-gc probe before GC: {r:?}")),
    }
    // the pinned timestamp the later read DENY uses (its snapshot dropped at once)
    let pinned = {
        let s = auth.read_snapshot(a, None).await.map_err(code)?;
        s.read_ts()
    };
    // DENY (in-flight): an old pessimistic transaction with a lock
    let (mut old, guard) = auth.begin_raw_in_lease_for_test().await.map_err(code)?;
    let old_ts = old.start_timestamp().version();
    let probe_key = b"\xFEnvstx-s24/in-flight".to_vec();
    old.put(probe_key.clone(), b"held".to_vec())
        .await
        .map_err(|e| e.to_string())?;
    tokio::time::sleep(history + Duration::from_secs(1)).await;
    auth.renew_gc_lease()
        .await
        .ok_or("no lease")?
        .map_err(code)?;
    let c1 = GcCoordinator::new(lease.instance(), cfg);
    let (e1, sp1, gc1) = match auth.gc_tick(&c1).await {
        Tick::Advanced {
            epoch,
            safe_point,
            gc,
            ..
        } => (epoch, safe_point, gc),
        t => return Err(format!("first tick: {t:?}")),
    };
    if sp1 >= old_ts || sp1 == 0 {
        return Err(format!(
            "safe point {sp1} not below the in-flight start {old_ts}"
        ));
    }
    if !matches!(gc1, Some(GcCallOutcome::Ok | GcCallOutcome::PdNewer)) {
        return Err(format!("first GC call: {gc1:?}"));
    }
    old.commit()
        .await
        .map_err(|e| format!("the in-flight transaction lost its lock: {e}"))?;
    drop(guard);
    let mut s = raw.snapshot(
        raw.current_timestamp().await.map_err(|e| e.to_string())?,
        TransactionOptions::new_optimistic().read_only(),
    );
    if s.get(probe_key).await.map_err(|e| e.to_string())? != Some(b"held".to_vec()) {
        return Err("the in-flight transaction's write is not there".into());
    }
    // S6.29-P2 DENY (a reader pinned across a GC pass, the XO's condition on the product coordinator): a read-only
    // snapshot of the leased broker, held open while its key is overwritten, holds the next advancement below its
    // timestamp, and the version it sees survives that pass's GC call (polled past TiKV's eager GC, which collected a
    // passed version in 4.0 s on the first run): the coordinator never collects what a held reader can still see
    let pin_key = b"\xFEnvstx-s24/pinned-reader".to_vec();
    raw_write(raw, pin_key.clone(), Some(b"r1".to_vec())).await?;
    let reader = auth.read_snapshot(a, None).await.map_err(code)?;
    let reader_at = reader.read_ts();
    let reader_ts = reader_at.store_version();
    raw_write(raw, pin_key.clone(), Some(b"r2".to_vec())).await?;
    let pin_get = |ts: u64| {
        let k = pin_key.clone();
        async move {
            raw.snapshot(
                tikv_client::Timestamp::from_version(ts),
                TransactionOptions::new_optimistic().read_only(),
            )
            .get(k)
            .await
            .map_err(|e| e.to_string())
        }
    };
    tokio::time::sleep(history + Duration::from_secs(1)).await;
    auth.renew_gc_lease()
        .await
        .ok_or("no lease")?
        .map_err(code)?;
    let sp_r = match auth.gc_tick(&c1).await {
        Tick::Advanced { safe_point, gc, .. } => {
            if !matches!(gc, None | Some(GcCallOutcome::Ok | GcCallOutcome::PdNewer)) {
                return Err(format!("pinned-reader GC call: {gc:?}"));
            }
            safe_point
        }
        t => return Err(format!("pinned-reader tick: {t:?}")),
    };
    if sp_r >= reader_ts || sp_r < sp1 {
        return Err(format!(
            "safe point {sp1} -> {sp_r} not held below the pinned reader at {reader_ts}"
        ));
    }
    let held_since = Instant::now();
    while held_since.elapsed() < Duration::from_secs(8) {
        match pin_get(reader_ts).await? {
            Some(v) if v == b"r1" => tokio::time::sleep(Duration::from_secs(1)).await,
            other => {
                return Err(format!(
                    "the pinned reader's version is gone after the GC pass: {other:?}"
                ));
            }
        }
    }
    drop(reader);
    // ALLOW (idle): the next advancement reaches ts(now - history)
    tokio::time::sleep(history + Duration::from_secs(1)).await;
    auth.renew_gc_lease()
        .await
        .ok_or("no lease")?
        .map_err(code)?;
    let sp2 = match auth.gc_tick(&c1).await {
        Tick::Advanced { safe_point, gc, .. } => {
            if !matches!(gc, Some(GcCallOutcome::Ok | GcCallOutcome::PdNewer)) {
                return Err(format!("second GC call: {gc:?}"));
            }
            safe_point
        }
        t => return Err(format!("second tick: {t:?}")),
    };
    let now_ms = physical_ms(
        raw.current_timestamp()
            .await
            .map_err(|e| e.to_string())?
            .version(),
    );
    let history_ms = u64::try_from(history.as_millis()).unwrap_or(u64::MAX);
    if sp2 <= sp1 || sp2 <= old_ts || sp2 > ts_at_ms(now_ms - history_ms) {
        return Err(format!(
            "idle advance {sp1} -> {sp2}, in-flight {old_ts}, now {now_ms} ms"
        ));
    }
    // S6.29-P2 ALLOW: once the pinned reader ended, the next pass advances past its timestamp
    if sp2 <= reader_ts || sp2 <= sp_r {
        return Err(format!(
            "after the pinned reader ended: {sp_r} -> {sp2}, reader at {reader_ts}"
        ));
    }
    let (rec, rev_before) = read_sp().await?.ok_or("no SafePoint record")?;
    if rec.safe_point_ts != sp2 || rec.coordinator_epoch != e1 {
        return Err(format!(
            "SafePoint record {rec:?}, want {sp2} at epoch {e1}"
        ));
    }
    // DENY/ALLOW (reads): the broker learns the safe point at its next renewal
    auth.renew_gc_lease()
        .await
        .ok_or("no lease")?
        .map_err(code)?;
    expect_code(
        auth.read_snapshot(a, Some(pinned)).await.map(|_| ()),
        md::MD_SNAPSHOT_TOO_OLD,
    )?;
    // S6.29-P2 DENY (nv-stx5): a read pinned at the ended reader's timestamp, now below the advanced safe point, is
    // refused, never served (TiKV would answer it empty with no error, CT-MD-66 below)
    expect_code(
        auth.read_snapshot(a, Some(reader_at)).await.map(|_| ()),
        md::MD_SNAPSHOT_TOO_OLD,
    )?;
    auth.read_snapshot(a, None)
        .await
        .map(|_| ())
        .map_err(code)?;
    // CT-MD-66 real-TiKV half (SEAM-03 §3.7b "qualify in M0"): what TiKV itself answers for a read below its GC safe
    // point once the history there is gone. PD's GC safe point is now sp2 > below_ts; the eager GC worker (the test's
    // TiKV runs `gc.enable-compaction-filter = false`) polls PD and deletes v1. Poll the raw read at below_ts until it
    // stops answering v1, at most 40 s, and record exactly what it answers. CP-019 itself refused that timestamp above
    // (`MD_SNAPSHOT_TOO_OLD`, before any read): this records whether TiKV is a second guard or not.
    if below_ts.version() >= sp2 {
        return Err(format!(
            "below_ts {} not below the safe point {sp2}",
            below_ts.version()
        ));
    }
    let probe_start = Instant::now();
    let seen = loop {
        match raw_get(below_ts.clone()).await {
            Ok(Some(v)) if v == b"v1" && probe_start.elapsed() < Duration::from_secs(40) => {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Ok(Some(v)) if v == b"v1" => {
                break "v1 (history not yet collected after 40 s)".to_owned();
            }
            Ok(Some(v)) => {
                // a later version at an older timestamp is wrong data, not an observation
                return Err(format!(
                    "below-gc probe: a read at below_ts answered another version {:?}",
                    String::from_utf8_lossy(&v)
                ));
            }
            Ok(None) => break "absent, no error (an empty answer)".to_owned(),
            Err(e) => break format!("error: {e}"),
        }
    };
    eprintln!(
        "tikv-pd-fit: s24 below-gc: raw read at {} (safe point {sp2}) after {:.1} s answered {seen}",
        below_ts.version(),
        probe_start.elapsed().as_secs_f64()
    );
    // the fresh read still answers the current value
    let now = raw.current_timestamp().await.map_err(|e| e.to_string())?;
    match raw_get(now).await {
        Ok(Some(v)) if v == b"v2" => {}
        r => return Err(format!("below-gc probe, current value: {r:?}")),
    }
    // DENY (lost epoch): let both leases lapse, a second instance takes the coordinator lease
    // TTL 6 s + grace 2 s past the last renewal and hold, with 1.5 s of margin
    tokio::time::sleep(Duration::from_millis(9_500)).await;
    let other = BrokerLease::new(cfg).map_err(code)?;
    let c2 = GcCoordinator::new(other.instance(), cfg);
    let (e2, swept_at_takeover) = match auth.gc_tick(&c2).await {
        Tick::Advanced {
            epoch,
            fenced,
            swept,
            ..
        } => {
            // DENY (expiry): the first broker's lease was past expiry + grace, so this advancement fenced it
            if fenced != 1 {
                return Err(format!("{fenced} leases fenced, want the lapsed one"));
            }
            // this tick runs about at the fenced row's retention edge (expiry + grace + history), so its sweep may
            // already take it
            (epoch, swept)
        }
        t => return Err(format!("takeover tick: {t:?}")),
    };
    if e2 != e1 + 1 {
        return Err(format!("takeover epoch {e2}, want {}", e1 + 1));
    }
    let (_, rev_mid) = read_sp().await?.ok_or("no SafePoint record")?;
    match c1.advance_for_test(raw, e1).await {
        Err(_) => {}
        Ok(t) => return Err(format!("the lost epoch advanced: {t:?}")),
    }
    let (_, rev_after) = read_sp().await?.ok_or("no SafePoint record")?;
    if rev_after != rev_mid || rev_mid < rev_before {
        return Err(format!(
            "SafePoint revision {rev_before} -> {rev_mid} -> {rev_after} after a lost-epoch advance"
        ));
    }
    let fenced_id = lease.lease_id();
    // the bare lease's renewal finds the fence (MD_LEASE_FENCED) and rotates the lease away
    expect_code(lease.renew(raw).await.map(|_| ()), md::MD_LEASE_FENCED)?;
    // XO defect (nv-stx8's M1 c32-major, 9 November 2026): a NEW transaction meanwhile waits for the fresh lease's
    // registration, retryably (MD_AUTHORITY_UNAVAILABLE, a 503), never the fenced holder's MD_LEASE_FENCED (a 409)
    expect_code(
        auth.read_snapshot(a, None).await.map(|_| ()),
        md::MD_AUTHORITY_UNAVAILABLE,
    )?;
    // ALLOW (recovery, pilot review H1): the broker re-registers a fresh lease through the SafePoint check and serves
    // again without a restart; the fenced lease is never continued. The authority's renewal registers at once after a
    // fence (`renew_gc_lease`), not at the next renewal period
    match auth.renew_gc_lease().await {
        Some(Ok(Renewed::Registered { protected_ts })) if protected_ts > sp2 => {}
        r => {
            return Err(format!(
                "re-registration: {:?}",
                r.map(|x| x.map_err(|e| e.code()))
            ));
        }
    }
    if lease.lease_id() == fenced_id || lease.instance().generation != 2 {
        return Err("re-registration reused the fenced lease or generation".into());
    }
    auth.read_snapshot(a, None)
        .await
        .map(|_| ())
        .map_err(code)?;
    // ALLOW (sweep, §3.14 "Fenced --> [*]"): once grace + history passed the fenced row's expiry, the coordinator's
    // next cycle deletes it; DENY: the re-registered (Active) row stays
    let lease_row = |id: [u8; 16]| async move {
        let ts = raw.current_timestamp().await.map_err(|e| e.to_string())?;
        let mut s = raw.snapshot(ts, TransactionOptions::new_optimistic().read_only());
        let k = dg::lease_key(&id).map_err(|e| format!("{e:?}"))?;
        s.get(k).await.map_err(|e| e.to_string())
    };
    tokio::time::sleep(history + Duration::from_secs(3)).await;
    match auth.gc_tick(&c2).await {
        Tick::Advanced { swept, .. } if swept + swept_at_takeover == 1 => {}
        t => {
            return Err(format!(
                "sweep tick: {t:?} ({swept_at_takeover} swept at the takeover), want the one fenced row"
            ));
        }
    }
    if lease_row(fenced_id).await?.is_some() {
        return Err("the fenced lease row survived the sweep".into());
    }
    if lease_row(lease.lease_id()).await?.is_none() {
        return Err("the sweep deleted the re-registered lease row".into());
    }
    Ok(())
}

/// S58's `top.protection.rows_lost` draft in `s`'s namespace by the system actor `storage`, with `action`, as storage's
/// `lost_rows::audit::draft` builds it.
#[cfg(feature = "test-doubles")]
fn s58_draft(
    s: &MetadataScope,
    tag: u8,
    action: u32,
) -> Result<nv_stx_metadata::authority::OutboxEventDraft, String> {
    use nv_stx_telemetry::audit::proto::{
        self as tp, actor::Actor as ActorForm, audit_outcome::Outcome, audit_source::Source,
        mode_stamp::Mode,
    };
    let scope_t = tp::TelemetryScope {
        kind: tp::ScopeKind::Namespace as i32,
        tenant_id: s.tenant_id().ok_or("tenant")?.as_bytes().to_vec(),
        namespace_id: s.namespace_id().ok_or("namespace")?.as_bytes().to_vec(),
        ..Default::default()
    };
    let ev = tp::AuditEvent {
        schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
        event_id: run_bytes(tag)?.to_vec(),
        kind_code: nv_stx_telemetry::audit::kinds::TOP_PROTECTION_ROWS_LOST,
        stream: Some(tp::AuditStreamRef {
            scope: Some(scope_t.clone()),
            stream_kind: tp::StreamKind::T1 as i32,
            partition: vec![0, 0],
        }),
        occurred_unix_ns: 1_800_000_000_000_000_000,
        clock: Some(tp::ClockQualityStamp {
            state: tp::ClockState::Unqualified as i32,
            uncertainty_ns: None,
            policy_generation: 0,
        }),
        source: Some(tp::AuditSource {
            source: Some(Source::Live(tp::LiveSource {
                node_id: vec![0x6E; 16],
                service: "storage".into(),
                boot_epoch: 0,
                console_id: Vec::new(),
            })),
        }),
        actor: Some(tp::Actor {
            actor: Some(ActorForm::System(tp::SystemActor {
                service: "storage".into(),
            })),
        }),
        target: Some(tp::AuditTarget {
            scope: Some(scope_t),
            ..Default::default()
        }),
        action,
        outcome: Some(tp::AuditOutcome {
            outcome: Some(Outcome::Succeeded(tp::Succeeded {})),
        }),
        mode: Some(tp::ModeStamp {
            mode: Some(Mode::Production(tp::Production {})),
        }),
        ..Default::default()
    };
    Ok(nv_stx_metadata::authority::OutboxEventDraft {
        event_id: ids(
            nv_stx_types::id::OutboxEventId::from_bytes(run_bytes(tag)?),
            "event",
        )?,
        class: nv_stx_metadata::outbox::EventClass::AuditRequired,
        partition: 0,
        time_ns: 1,
        commit_id: s.self_marked_commit().copied(),
        policy_generation: 1,
        trace_id: None,
        data: nv_stx_telemetry::audit::encode(&ev).map_err(|e| format!("audit encode: {e:?}"))?,
    })
}

/// S58 (S4.32 S6r PR C, nv-stx-6e's L1): purpose 58's commit-time pairing through CP-019's own `commit_many` on real
/// TiKV. The `ProtectionAudit` scope is self-marked, so its commit never reaches `ScopeGate::marker`; `commit_many`
/// asks `ScopeGate::at_commit` before anything is applied. In a fresh namespace:
/// - DENY (`MD_SCOPE_VIOLATION`, nothing stored): the event alone, the head move alone (read, then +1 at its
///   revision), an empty commit; an event of action 157 is refused at its write.
/// - ALLOW: `emit` of one event (action 155, then 156) commits self-marked; the head advances by one each time.
#[cfg(feature = "test-doubles")]
async fn s58_protection_audit_pairing(
    auth: &TikvAuthority,
    raw: &TransactionClient,
) -> Result<(), String> {
    use nv_stx_metadata::authority::{OutboxEventKey, OutboxPartitionHeadKey};
    use nv_stx_metadata::records::outbox::{OutboxEvent, OutboxPartitionHead, event_type};
    let tenant = [1u8; 16];
    let namespace = run_bytes(0x58)?;
    let s = MetadataScope::for_test_protection_audit(
        ids(TenantId::from_bytes(tenant), "tenant")?,
        ids(NamespaceId::from_bytes(namespace), "namespace")?,
        ids(CommitId::from_bytes(run_bytes(0x59)?), "commit")?,
        Deadline::after(Instant::now(), Duration::from_secs(30)),
    );
    let head_key = OutboxPartitionHeadKey { partition: 0 };
    let begin = || async {
        auth.begin(&s, TxnOptions::publication(s.deadline()))
            .await
            .map_err(|e| format!("begin: {:?}", e.code()))
    };
    let refused = |what: &str, r: Result<CommitOutcome, MdError>| match r {
        Err(e) if e.code() == md::MD_SCOPE_VIOLATION => Ok(()),
        other => Err(format!(
            "{what}: {:?}, not MD_SCOPE_VIOLATION",
            other.map_err(|e| e.code())
        )),
    };
    // DENY: the event alone, inserted at order 1 of the absent head (read first, as emit does: S4.32 S5, #3770 MED-1)
    let mut t = begin().await?;
    let _: Option<Versioned<OutboxPartitionHead>> = t
        .get_for_update(&head_key)
        .await
        .map_err(|e| format!("head read: {:?}", e.code()))?;
    let d = s58_draft(&s, 0x5A, 155)?;
    let body = OutboxEvent {
        id: d.event_id.as_bytes().to_vec(),
        r#type: event_type(d.class),
        time_ns: d.time_ns,
        partition: 0,
        commit_order: 1,
        policy_generation: 1,
        data: d.data,
        ..OutboxEvent::default()
    };
    let at_one = OutboxEventKey {
        partition: 0,
        commit_order: 1,
        event: d.event_id,
    };
    if let Err(e) = t.put_if_revision(&at_one, &body, None) {
        return Err(format!("the event's put: {:?}", e.code()));
    }
    refused("an event without its head move", t.commit(None).await)?;
    // DENY: the head move alone, read and advanced by one
    let mut t = begin().await?;
    let read: Option<Versioned<OutboxPartitionHead>> = t
        .get_for_update(&head_key)
        .await
        .map_err(|e| format!("head read: {:?}", e.code()))?;
    if read.is_some() {
        return Err("a fresh namespace has a partition 0 head".into());
    }
    let moved = OutboxPartitionHead {
        next_order: 2,
        last_event_id: at_one.event.as_bytes().to_vec(),
        bytes_emitted: Some(1),
    };
    if let Err(e) = t.put_if_revision(&head_key, &moved, None) {
        return Err(format!("the head's put: {:?}", e.code()));
    }
    refused("a head move without its event", t.commit(None).await)?;
    // DENY: a commit that wrote nothing
    refused("an empty commit", begin().await?.commit(None).await)?;
    // DENY: action 157, at its write
    let mut t = begin().await?;
    match t.emit(s58_draft(&s, 0x5B, 157)?).await {
        Err(e) if e.code() == md::MD_SCOPE_VIOLATION => {}
        other => return Err(format!("action 157: {:?}", other.map_err(|e| e.code()))),
    }
    let _ = t.rollback().await;
    // nothing refused reached the store
    let pairs = namespace_pairs(raw, tenant, namespace).await?;
    if !pairs.is_empty() {
        return Err(format!("{} rows stored by refused commits", pairs.len()));
    }
    // ALLOW: one event and its head move, each commit self-marked; the head advances by one
    for (tag, action, order) in [(0x5C, 155, 1), (0x5D, 156, 2)] {
        let mut t = begin().await?;
        let at = match t.emit(s58_draft(&s, tag, action)?).await {
            Ok(at) => at,
            Err(e) => {
                let _ = t.rollback().await;
                return Err(format!("emit action {action}: {:?}", e.code()));
            }
        };
        t.commit(None)
            .await
            .map_err(|e| format!("commit action {action}: {:?}", e.code()))?;
        if at.commit_order != order {
            return Err(format!("action {action} at order {}", at.commit_order));
        }
    }
    let mut t = begin().await?;
    let head: Option<Versioned<OutboxPartitionHead>> = t
        .get(&head_key)
        .await
        .map_err(|e| format!("head read: {:?}", e.code()))?;
    let _ = t.rollback().await;
    match head {
        Some(h) if h.record.next_order == 3 => Ok(()),
        other => Err(format!(
            "head after two emits: {:?}",
            other.map(|h| h.record.next_order)
        )),
    }
}

/// Why a scenario of this build's run plan was not built (empty in a `test-doubles` build).
pub(crate) const NOT_BUILT_REASON: &str =
    "not-built: needs CP-019 test-doubles (the sealed GuardStandIns door)";

/// The run plan's scenarios this build does not contain: the LB adapter scenarios need the `test-doubles` door through
/// `GuardStandIns`' seal, which no bed or card binary carries (`xtask dist` refuses the feature). A writer lists them
/// as `not-built`, never as `pass` or `fail`, and never drops them silently.
pub(crate) fn not_built() -> &'static [&'static str] {
    #[cfg(feature = "test-doubles")]
    {
        &[]
    }
    #[cfg(all(not(feature = "test-doubles"), feature = "bed-config-source"))]
    {
        &[
            "s9_read_policy_state",
            "s10_bed_seed_lookup_credential",
            "s11_resolve_read",
            "s12_bed_seed_bucket_policy_state",
            "s13_exec_reads",
            "s33_bed_rewrite_index_definitions",
            "s34_size_index_search",
            "s23_fenced_read_with_locks",
            "s27_async_commit",
            "s24_mvcc_safe_point",
            "s42_listing_vs_delete_bucket",
            "s43_listing_after_delete_bucket_lock",
            "s48_backup_ticket",
            "s58_protection_audit_pairing",
        ]
    }
    #[cfg(all(not(feature = "test-doubles"), not(feature = "bed-config-source")))]
    {
        &[
            "s9_read_policy_state",
            "s11_resolve_read",
            "s34_size_index_search",
            "s23_fenced_read_with_locks",
            "s27_async_commit",
            "s24_mvcc_safe_point",
            "s32_bed_replay_reads",
            "s48_backup_ticket",
            "s58_protection_audit_pairing",
        ]
    }
}

/// S11 (SEAM-03 0.22, D12 part 4b): the LB adapter's `ResolveRead` over a real TiKV snapshot. One publication
/// transaction writes the object (a real SEAM-04 inline page with its root digest), its version release row and the
/// RecordDirectory rows; the namespace stripes are written raw. Then:
/// - PRESERVE: A's endpoint gets the plan (generation, length, the holder of the record's node) and a kind-8 token
///   that opens for A's namespace, bucket and endpoint generation;
/// - DENY: B's endpoint, with B's own current context (S11 writes B's stripes itself, so S9's order never decides it),
///   asking for the same bucket and key gets the concealed `ERR_CONCEALED_NOT_FOUND`, the very answer B gets for a key
///   that exists nowhere; B's request at A's policy generation is `AUZ_POLICY_CHANGED`, so B's answer was read against
///   B's own stripes.
#[cfg(feature = "test-doubles")]
async fn s11_resolve_read(
    auth: &TikvAuthority,
    raw: &TransactionClient,
    a: &MetadataScope,
    bucket: BucketId,
) -> Result<(), String> {
    use nv_stx_cp_019_tikv_metadata::lb_adapter::{HolderDirectory, PLAN_TTL_MS};
    use nv_stx_cp_019_tikv_metadata::token_seal::{Expect, RingKey, RingKeyState, TokenRootRing};
    use nv_stx_errors::auz;
    use nv_stx_format::manifest::{
        AuthTagPolicy, Entries, LeafEntry, ManifestPageV1, encode_manifest_page,
    };
    use nv_stx_metadata::authority::VersionReleaseRowKey;
    use nv_stx_metadata::lb_adapter::wire::{decode_lb_read_plan, encode_resolve_read};
    use nv_stx_metadata::lb_adapter::{LbVerifiedContext, ResolveRead};
    use nv_stx_metadata::records::publication::VersionReleaseRow;
    use nv_stx_types::generation::{InstanceGeneration, PolicyGeneration};
    use nv_stx_types::id::{ClusterId, InstanceId};
    use nv_stx_types::principal::AuthorityScope;
    use nv_stx_types::token::TokenKind;
    use nv_stx_types::topology::InstanceRef;
    use nv_stx_types::{PolicyGuardSet, PublicVersionSelector};

    struct Ring(zeroize::Zeroizing<[u8; 32]>);
    impl TokenRootRing for Ring {
        fn key(&self, id: u32) -> Option<RingKey<'_>> {
            (id == 1).then_some(RingKey {
                secret: &self.0,
                state: RingKeyState::Active,
                not_after_ms: u64::MAX,
            })
        }
        fn active(&self) -> Option<u32> {
            Some(1)
        }
    }
    struct Holders;
    impl HolderDirectory for Holders {
        fn instance_of(&self, n: &NodeId) -> Option<InstanceRef> {
            if n.as_bytes()[0] != 0x4E {
                return None;
            }
            Some(InstanceRef {
                id: InstanceId::from_bytes([0x4E; 16]).ok()?,
                generation: InstanceGeneration::new(2)?,
            })
        }
    }
    struct Fixed(u64);
    impl nv_stx_auth::s3cred::Clock for Fixed {
        fn now_ms(&self) -> Option<u64> {
            Some(self.0)
        }
    }

    let (na, nb) = (ns_scope(1, 2)?, ns_scope(1, 3)?);
    let manifest = run_bytes(0x4B)?;
    let record = run_bytes(0x5B)?;
    let g = generation(0x6B)?;
    let commit = run_bytes(0xCB)?;
    let len = 5u64;
    // the real root leaf page of this 5-byte object (SEAM-04 §3.13), and its digest in the version's root
    let page = ManifestPageV1 {
        page_level: 0,
        root: true,
        assembly: false,
        manifest_id: manifest,
        page_number: 0,
        logical_start: 0,
        logical_end: len,
        object_logical_length: len,
        tenant_id: *na.tenant.as_bytes(),
        namespace_id: *na.namespace.as_bytes(),
        entries: Entries::Leaf(vec![LeafEntry {
            logical_offset: 0,
            logical_length: len,
            record_id: record,
            record_logical_offset: 0,
            record_logical_length: len,
            record_kind: 1,
        }]),
        auth_tag: None,
    };
    let page_bytes =
        encode_manifest_page(&page, AuthTagPolicy::Absent).map_err(|e| format!("page: {e:?}"))?;
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &page_bytes);
    let mut v = version(&g, 1, &commit);
    // a real commit time: ResolveRead answers Last-Modified in milliseconds and refuses a stored commit time below
    // 1 ms as ERR_INTERNAL (plan M6), which the shared helper's placeholder `committed_at_ns: 1` would hit
    v.committed_at_ns = 1_762_000_000_123_456_789;
    v.logical_length = len;
    v.manifest_root = Some(ManifestRootRef {
        manifest_id: manifest.to_vec(),
        page_count: 1,
        root_digest: digest.as_ref().to_vec(),
        page_format_version: 1,
    });
    let mut h = head(&g, 1, 1, &commit);
    h.manifest_root = v.manifest_root.clone();
    let rid = ids(RecordId::from_bytes(record), "record")?;
    let mid = ids(ManifestId::from_bytes(manifest), "manifest")?;
    let mut t = auth
        .begin(a, TxnOptions::publication(a.deadline()))
        .await
        .map_err(|e| format!("begin: {:?}", e.code()))?;
    let staged = t
        .put(
            &ObjectVersionKey {
                bucket,
                key: key("s11")?,
                generation: g,
            },
            &v,
        )
        .and_then(|()| {
            t.put_if_revision(
                &ObjectHeadKey {
                    bucket,
                    key: key("s11").map_err(|_| md_malformed())?,
                },
                &h,
                None,
            )
        })
        .and_then(|()| {
            t.put(
                &VersionReleaseRowKey {
                    bucket,
                    key: key("s11").map_err(|_| md_malformed())?,
                    generation: g,
                },
                &VersionReleaseRow {
                    release_state: 1,
                    required_receipts: vec![],
                    binding_set_generation: 1,
                    changed_at_ns: 1,
                },
            )
        })
        .and_then(|()| {
            t.put_if_revision(
                &ManifestPageKey {
                    bucket,
                    key: key("s11").map_err(|_| md_malformed())?,
                    manifest: mid,
                    page: 0,
                },
                &ManifestPageBody::new(page_bytes.clone()).map_err(|_| md_malformed())?,
                None,
            )
        })
        .and_then(|()| {
            t.put_if_revision(
                &RecordDirectoryKey {
                    bucket,
                    key: key("s11").map_err(|_| md_malformed())?,
                    record: rid,
                },
                &directory_entry(&rid),
                None,
            )
        });
    if let Err(e) = staged {
        let _ = t.rollback().await;
        return Err(format!("stage: {:?}", e.code()));
    }
    step_ok(
        t.commit(Some(marker_s(&commit, bucket, "s11", &g)?)).await,
        "commit",
    )?;
    // every namespace stripe of both namespaces, raw: A at policy generation 4, B at 6. S11 writes B's own stripes, so
    // B's context check never depends on S9 having run first (S9 writes B's stripe 0 at 6 too, so the two agree in
    // either order). The generations differ, so a B answer read against A's stripes would fail the context check
    const A_POLICY: u64 = 4;
    const B_POLICY: u64 = 6;
    let md = |e: MdError| format!("key: {:?}", e.code());
    for (owner, policy_generation) in [(na, A_POLICY), (nb, B_POLICY)] {
        for stripe in 0..16 {
            put_owned(
                raw,
                &owner,
                PolicyStripeKey {
                    scope: StripeScope::Namespace,
                    stripe,
                }
                .encode_in(&owner)
                .map_err(md)?,
                &PolicyStripe { policy_generation },
            )
            .await?;
        }
    }
    let now = 1_800_000_000_000u64;
    let cluster = ids(ClusterId::from_bytes([0xC1; 16]), "cluster")?;
    let ring = Ring(zeroize::Zeroizing::new([0x7C; 32]));
    let adapter = LbAdapter::new(AdapterPorts {
        endpoints: S9Endpoints {
            a: na,
            b: nb,
            c: None,
        },
        assignments: S9Assigned,
        store: S9Store(auth),
        guards: S9StandIns {
            a: na,
            principals: Vec::new(),
        },
        opener: (),
        clock: Fixed(now),
        ring,
        holders: Holders,
        cluster,
    });
    let peer = ServiceInstanceRef {
        node: ids(NodeId::from_bytes([0x4C; 16]), "node")?,
        role: ServiceRole::Lb,
    };
    // one request shape for every call (the same empty guard set), so two answers differ only by what the store holds
    let request = |e: u8, eg: u64, scope: NamespaceScope, policy: u64, object: &[u8]| {
        Ok::<_, String>(ResolveRead {
            ctx: LbVerifiedContext {
                endpoint: ids(EndpointId::from_bytes([e; 16]), "endpoint")?,
                endpoint_generation: EndpointGeneration::new(eg).ok_or("endpoint generation")?,
                scope,
                principal: ids(PrincipalId::from_bytes([0x0F; 16]), "principal")?,
                credential: CredentialRef {
                    id: ids(CredentialId::from_bytes([0x43; 16]), "credential")?,
                    generation: CredentialGeneration::new(3).ok_or("credential generation")?,
                },
                policy_generation: PolicyGeneration::new(policy).ok_or("policy generation")?,
                guards: PolicyGuardSet::new(vec![]).map_err(|e| format!("guards: {e:?}"))?,
            },
            bucket,
            key: object.to_vec(),
            version: PublicVersionSelector::Current,
            range: None,
            window_pages: 1,
            lineage_aware: true,
            expected_selection: None,
        })
    };
    // PRESERVE: A's endpoint
    let ra = request(0x45, 7, na, A_POLICY, b"s11")?;
    let bytes = encode_resolve_read(&ra).map_err(|e| format!("request: {e:?}"))?;
    let answer = adapter
        .resolve_read(&peer, &bytes)
        .await
        .map_err(|e| format!("A refused: {:?}", e.code()))?;
    let plan = decode_lb_read_plan(&answer, 1).map_err(|e| format!("answer: {e:?}"))?;
    if plan.generation != g || plan.logical_length != len || plan.ttl_ms != PLAN_TTL_MS {
        return Err(format!(
            "A plan: generation match {}, length {}, ttl {}",
            plan.generation == g,
            plan.logical_length,
            plan.ttl_ms
        ));
    }
    let holders: Vec<_> = plan
        .pages
        .first()
        .map(|p| {
            p.candidates
                .iter()
                .map(|c| c.worker.id.as_bytes()[0])
                .collect()
        })
        .unwrap_or_default();
    if holders != vec![0x4E] {
        return Err(format!("A candidates {holders:?}"));
    }
    let e = Expect {
        kind: TokenKind::ReadPlan,
        authority: AuthorityScope::Cluster(cluster),
        scope: na,
        bucket: Some(bucket),
        scope_generation: 7,
        now_ms: now,
    };
    adapter
        .sealer()
        .open(&adapter.ports().ring, &plan.plan.0, &e)
        .map_err(|e| format!("A token: {:?}", e.code()))?;
    // B's endpoint, the run's bucket: the refusal of each request (an answer is a failure of S11)
    let (adapter, peer, request) = (&adapter, &peer, &request);
    let ask_b = |policy: u64, object: &'static [u8]| async move {
        let r = request(0x46, 1, nb, policy, object)?;
        let bytes = encode_resolve_read(&r).map_err(|e| format!("request: {e:?}"))?;
        match adapter.resolve_read(peer, &bytes).await {
            Err(e) => Ok::<MdError, String>(e),
            Ok(_) => Err(format!("B resolved {}", String::from_utf8_lossy(object))),
        }
    };
    // the whole refusal as the LB receives it: code, kind, retry class, effect, every optional field and the static
    // form (NvStxError has no PartialEq; its Debug renders every model field)
    let shape = |e: &MdError| (format!("{e:?}"), e.to_string(), e.is_static());
    // DENY: B's endpoint, same bucket and key, with B's own current context: concealed
    let foreign = ask_b(B_POLICY, b"s11").await?;
    if foreign.code() != err::ERR_CONCEALED_NOT_FOUND {
        return Err(format!("B: {:?}", foreign.code()));
    }
    // DENY pair (L5): B asking, in the same shape, for a key that exists nowhere gets exactly the same answer, so A's
    // object leaves no trace in B's answer
    let nowhere = ask_b(B_POLICY, b"s11-absent").await?;
    if shape(&foreign) != shape(&nowhere) {
        return Err(format!(
            "B: A's key answers {foreign:?}, a key that exists nowhere {nowhere:?}"
        ));
    }
    // the concealment comes after B's context held against B's own stripes: B's request at A's generation is refused
    // as a changed policy (OD-MD-32), before the head is read
    match ask_b(A_POLICY, b"s11").await?.code() {
        c if c == auz::AUZ_POLICY_CHANGED => Ok(()),
        c => Err(format!("B at A's policy generation: {c:?}")),
    }
}

/// The NsPolicy stripes `scope` holds, read raw at one snapshot and decoded by nv-stx-metadata's own codec, as
/// `[stripe@generation, …]`: the evidence a seed refusal is judged against.
#[cfg(all(feature = "bed-config-source", feature = "test-doubles"))]
async fn ns_stripe_census(
    raw: &TransactionClient,
    scope: &NamespaceScope,
) -> Result<String, String> {
    let mut t = raw
        .begin_optimistic()
        .await
        .map_err(|e| format!("census begin: {e}"))?;
    let mut found = Vec::new();
    for stripe in 0..nv_stx_metadata::authority::STRIPES {
        let k = PolicyStripeKey {
            scope: StripeScope::Namespace,
            stripe,
        }
        .encode_in(scope)
        .map_err(|e| format!("key: {:?}", e.code()))?;
        if let Some(v) = t
            .get(k.clone())
            .await
            .map_err(|e| format!("census get: {e}"))?
        {
            let (kh, _) = validate_key(&k).map_err(|e| format!("census key: {e:?}"))?;
            let value = nv_stx_metadata::value::decode_value(&kh, &v, &[])
                .map_err(|e| format!("census value: {e:?}"))?;
            let body = PolicyStripe::decode_body(&value.body, value.header.schema_version)
                .map_err(|e| format!("census body: {e:?}"))?;
            found.push(format!("{stripe}@{}", body.policy_generation));
        }
    }
    let _ = t.rollback().await;
    Ok(format!("[{}]", found.join(", ")))
}

/// The refusal's own detail (the source's text, never a value), so a capture names the check that refused.
#[cfg(all(feature = "bed-config-source", feature = "test-doubles"))]
fn seed_refusal_detail(e: &MdError) -> String {
    std::error::Error::source(e).map_or_else(|| "no detail".to_owned(), ToString::to_string)
}

/// S10 (SEAM-03 0.21, the XO's Q1 (b) ruling C3; bed builds only): the bed seed's write path end to end on real TiKV.
/// `bed_source::seed_credential` writes the run's `0x08` record and `0x45` row, and the LB adapter's `LookupCredential`
/// reads that record back through `TikvAuthority` and derives the date-scoped key. Since Q9 the seed also creates the
/// namespace's 16 NsPolicy stripes, so it seeds N, a namespace drawn for this run that no other scenario touches:
/// - PRESERVE: the seed into N is `Written` and N then holds stripes 0..16 at generation 1; the assigned lb gets
///   SEAM-14's SigV4 key of the seeded secret (the independent oracle), and `ReadPolicyState` answers the
///   credential's stored generation with N's view at generation 1;
/// - DENY: a seed into S9's namespace A, which holds NsPolicy stripe 0 only, is refused `MD_VALUE_MALFORMED` by the
///   partial-stripe check and writes nothing (A's stripes, `0x08` and `0x45` unchanged); a second seed of the same
///   access key writes nothing (insert-if-absent); the same key at namespace B's endpoint is unknown, with the answer
///   of a key that exists nowhere.
#[cfg(all(feature = "bed-config-source", feature = "test-doubles"))]
async fn s10_bed_seed_lookup_credential(
    auth: &TikvAuthority,
    raw: &TransactionClient,
) -> Result<(), String> {
    use nv_stx_auth::s3cred::seal::{RingSecretOpener, seal_secret};
    use nv_stx_auth::s3cred::{
        Clock, CredentialKind, CredentialState, S3CredentialRecord, SECRET_LEN, date_start_ms,
        sigv4_signing_key,
    };
    use nv_stx_cp_019_tikv_metadata::bed_source::{NamespaceStripes, seed_credential};
    use nv_stx_metadata::lb_adapter::LookupCredential;
    use nv_stx_metadata::lb_adapter::wire::{decode_credential_answer, encode_lookup_credential};
    use zeroize::Zeroizing;

    struct Fixed(u64);
    impl Clock for Fixed {
        fn now_ms(&self) -> Option<u64> {
            Some(self.0)
        }
    }
    // N is drawn for this run and written only by this scenario's seed (since Q9 the seed creates a namespace's 16
    // NsPolicy stripes, so it needs a namespace no other scenario has touched); A is S9's namespace, holding only
    // NsPolicy stripe 0 at 4; B is S9's other namespace
    let n = NamespaceScope {
        tenant: ids(TenantId::from_bytes([1; 16]), "tenant")?,
        namespace: ids(NamespaceId::from_bytes(run_bytes(0x2A)?), "namespace N")?,
    };
    let (a, b) = (ns_scope(1, 2)?, ns_scope(1, 3)?);
    let cred = ids(CredentialId::from_bytes(run_bytes(0xCA)?), "credential")?;
    let akid = String::from_utf8(record_akid(run_bytes(0xEA)?)).map_err(|_| "akid")?;
    let ring_key = Zeroizing::new([0x6B; 32]);
    let secret = Zeroizing::new([0x5A; SECRET_LEN]);
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let record_in = |scope: NamespaceScope,
                     credential_id: CredentialId,
                     access_key_id: String|
     -> Result<S3CredentialRecord, String> {
        Ok(S3CredentialRecord {
            credential_id,
            access_key_id,
            scope,
            principal_id: ids(PrincipalId::from_bytes([0x0F; 16]), "principal")?,
            kind: CredentialKind::Permanent,
            restriction: None,
            sealed_secret: seal_secret(&ring_key, 1, scope, credential_id, &secret, &rng)
                .map_err(|e| format!("seal: {e:?}"))?,
            state: CredentialState::Active,
            credential_generation: CredentialGeneration::new(4).ok_or("generation")?,
            created_at_ms: 1,
            expires_at_ms: None,
        })
    };
    let raw_get = |k: Vec<u8>| async move {
        let mut t = raw
            .begin_optimistic()
            .await
            .map_err(|e| format!("raw begin: {e}"))?;
        let v = t.get(k).await.map_err(|e| format!("raw get: {e}"));
        let _ = t.rollback().await;
        v
    };
    let key_err = |e: MdError| format!("key: {:?}", e.code());
    // DENY (Q9): a credential seed into A, which S9 left with NsPolicy stripe 0 only, is refused by the partial-stripe
    // check and writes nothing. A's stripe 0 is (re)written here at S9's value, so S10 stands alone
    put_owned(
        raw,
        &a,
        PolicyStripeKey {
            scope: StripeScope::Namespace,
            stripe: 0,
        }
        .encode_in(&a)
        .map_err(key_err)?,
        &PolicyStripe {
            policy_generation: 4,
        },
    )
    .await?;
    let a_before = ns_stripe_census(raw, &a).await?;
    if a_before != "[0@4]" {
        return Err(format!("A's stripes before the DENY: {a_before}"));
    }
    let into_a = record_in(
        a,
        ids(CredentialId::from_bytes(run_bytes(0xCC)?), "credential A")?,
        String::from_utf8(record_akid(run_bytes(0xEC)?)).map_err(|_| "akid A")?,
    )?;
    match seed_credential(raw, &into_a).await {
        Err(e)
            if e.code() == md::MD_VALUE_MALFORMED
                && seed_refusal_detail(&e).ends_with("(partial)") => {}
        other => {
            return Err(format!(
                "a seed into partially seeded A: {:?}",
                other.map_err(|e| (e.code(), seed_refusal_detail(&e)))
            ));
        }
    }
    let a_after = ns_stripe_census(raw, &a).await?;
    let a_k08 = S3CredentialKey {
        access_key_id: into_a.access_key_id.as_bytes().to_vec(),
    }
    .encode_in(&a)
    .map_err(key_err)?;
    let a_k45 = S3CredentialByIdKey {
        credential: into_a.credential_id,
    }
    .encode_in(&a)
    .map_err(key_err)?;
    if a_after != a_before || raw_get(a_k08).await?.is_some() || raw_get(a_k45).await?.is_some() {
        return Err(format!("the refused seed into A wrote: stripes {a_after}"));
    }
    // PRESERVE: the seed into N writes the credential and N's 16 NsPolicy stripes at generation 1
    let rec = record_in(n, cred, akid.clone())?;
    let n_before = ns_stripe_census(raw, &n).await?;
    match seed_credential(raw, &rec).await {
        Ok(NamespaceStripes::Written) => {}
        other => {
            return Err(format!(
                "seed: {:?}; N's stripes before the seed: {n_before}",
                other.map_err(|e| (e.code(), seed_refusal_detail(&e)))
            ));
        }
    }
    let all_16_at_1: Vec<String> = (0..16).map(|s| format!("{s}@1")).collect();
    let n_after = ns_stripe_census(raw, &n).await?;
    if n_after != format!("[{}]", all_16_at_1.join(", ")) {
        return Err(format!("N's stripes after the seed: {n_after}"));
    }
    // DENY: a second seed of the same access key (another credential ID) writes nothing
    let mut again = rec.clone();
    again.credential_id = ids(CredentialId::from_bytes(run_bytes(0xCB)?), "credential 2")?;
    if seed_credential(raw, &again).await.is_ok() {
        return Err("a second seed of the same access key was written".into());
    }
    let again_k45 = S3CredentialByIdKey {
        credential: again.credential_id,
    }
    .encode_in(&n)
    .map_err(key_err)?;
    if raw_get(again_k45).await?.is_some() || ns_stripe_census(raw, &n).await? != n_after {
        return Err("the refused second seed wrote".into());
    }
    let date = *b"20261104";
    let adapter = LbAdapter::new(AdapterPorts {
        endpoints: S9Endpoints { a: n, b, c: None },
        assignments: S9Assigned,
        store: S9Store(auth),
        guards: S9StandIns {
            a: n,
            principals: Vec::new(),
        },
        opener: RingSecretOpener::new([(1, ring_key.clone())])
            .map_err(|e| format!("ring: {e:?}"))?,
        clock: Fixed(date_start_ms(date).map_err(|e| format!("date: {e:?}"))? + 3_600_000),
        ring: (),
        holders: (),
        cluster: ids(
            nv_stx_types::id::ClusterId::from_bytes([0xC1; 16]),
            "cluster",
        )?,
    });
    let peer = ServiceInstanceRef {
        node: ids(NodeId::from_bytes([0x4C; 16]), "node")?,
        role: ServiceRole::Lb,
    };
    let ask = |e: u8, g: u64, key: &str| {
        encode_lookup_credential(&LookupCredential {
            endpoint: EndpointId::from_bytes([e; 16]).map_err(|_| "endpoint".to_string())?,
            endpoint_generation: EndpointGeneration::new(g).ok_or("endpoint generation")?,
            access_key_id: key.as_bytes().to_vec(),
            date,
            region: "us-east-1".to_string(),
        })
        .map_err(|e| format!("request: {e:?}"))
    };
    // PRESERVE: N's endpoint derives the seeded secret's key
    let bytes = adapter
        .lookup_credential(&peer, &ask(0x45, 7, &akid)?)
        .await
        .map_err(|e| format!("N refused: {:?}", e.code()))?;
    let ans =
        decode_credential_answer(&bytes, &n.namespace).map_err(|e| format!("answer: {e:?}"))?;
    if ans.k_signing.expose() != &*sigv4_signing_key(&secret, date, "us-east-1") {
        return Err("the derived key is not SEAM-14's SigV4 key of the seeded secret".into());
    }
    if ans.credential.id != cred || ans.credential.generation.get() != 4 {
        return Err(format!("credential ref {:?}", ans.credential));
    }
    // PRESERVE (SEAM-03 0.32): the answer carries the principal's facts the stand-in holds for N, over the real store
    if (ans.principal_kind, ans.principal_home, ans.membership)
        != (
            PrincipalKind::LocalUser,
            PrincipalHome::Tenant(n.tenant),
            MembershipFact::Active,
        )
    {
        return Err(format!(
            "principal facts {:?} {:?} {:?}",
            ans.principal_kind, ans.principal_home, ans.membership
        ));
    }
    // PRESERVE (SEAM-03 0.32 §12 D13): field 10 is the generation of the facts' own row. Since #993 the seed writes
    // the principal's mirror row at generation 1 and the adapter reads it before the stand-in, so the answer is the
    // stored row's 1, never the stand-in's 9 for the same principal. LookupCredential's fallback is the stand-in's
    // `principal_facts` (not `principal_mirror`), asked of the same fixture here, so its answer could not pass as the
    // row's
    let stand_in = S9StandIns {
        a: n,
        principals: Vec::new(),
    }
    .principal_facts(&n, &ids(PrincipalId::from_bytes([0x0F; 16]), "principal")?)
    .map(|f| f.mirror_generation.get());
    if stand_in != Some(9) {
        return Err(format!(
            "the stand-in serves {stand_in:?} for the principal, not 9"
        ));
    }
    if ans.principal_mirror_generation.get() != 1 {
        return Err(format!(
            "principal_mirror_generation {} (the stored row is at 1; the stand-in serves 9)",
            ans.principal_mirror_generation
        ));
    }
    // PRESERVE: ReadPolicyState answers the stored generation through 0x45 -> 0x08
    let rps = ReadPolicyState {
        endpoint: ids(EndpointId::from_bytes([0x45; 16]), "endpoint")?,
        endpoint_generation: EndpointGeneration::new(7).ok_or("endpoint generation")?,
        credential: CredentialRef {
            id: cred,
            generation: CredentialGeneration::new(4).ok_or("generation")?,
        },
        guard_keys: vec![PolicyGuardKey::Credential { credential: cred }],
        bucket: None,
        folder_chain: nv_stx_metadata::lb_adapter::FolderChain::default(),
        version_id: None,
    };
    let req = encode_read_policy_state(&rps).map_err(|e| format!("request: {e:?}"))?;
    let got = adapter
        .read_policy_state(&peer, &req)
        .await
        .map_err(|e| format!("policy state refused: {:?}", e.code()))?;
    let got = decode_policy_state_answer(&got, &rps).map_err(|e| format!("answer: {e:?}"))?;
    let want = NonZeroU64::new(4)
        .map(GuardRead::Present)
        .ok_or("generation")?;
    if got.guards != vec![(PolicyGuardKey::Credential { credential: cred }, want)] {
        return Err(format!("guards {:?}", got.guards));
    }
    // (SEAM-03 0.25) the answer carries N's view at N's stripe 0, the generation 1 the seed wrote
    if got.namespace_authority != s9_view(&n, 1)? {
        return Err(format!("view {:?}", got.namespace_authority));
    }
    // DENY: the same key at B's endpoint is unknown, exactly like a key that exists nowhere
    let foreign = adapter
        .lookup_credential(&peer, &ask(0x46, 1, &akid)?)
        .await;
    let nowhere = adapter
        .lookup_credential(&peer, &ask(0x45, 7, "NXZZZZZZZZZZZZZZZZZZ")?)
        .await;
    match (foreign, nowhere) {
        (Err(f), Err(n))
            if f.code() == n.code() && f.code() == nv_stx_errors::auz::AUZ_CREDENTIAL_UNKNOWN =>
        {
            Ok(())
        }
        (Err(f), _) if f.code() == nv_stx_errors::auz::AUZ_SERVICE_NOT_ASSIGNED => {
            // namespace B is not assigned in S9Assigned only if the lb node differs; S9Assigned assigns node 0x4C to
            // every namespace, so this is not expected
            Err("B's endpoint refused as unassigned, not as an unknown key".into())
        }
        (f, n) => Err(format!(
            "foreign {:?} / nowhere {:?}",
            f.map(|_| ()).map_err(|e| e.code()),
            n.map(|_| ()).map_err(|e| e.code())
        )),
    }
}

/// S12 (D36 P5-3d Q9 PR-1, T2; bed builds only): both bed seeds end to end on real TiKV, in a namespace drawn for this
/// run that nothing else writes. `bed_source::seed_credential` creates it (its credential and its 16 NsPolicy stripes,
/// SEAM-03 §3.8 (b1)), `bed_source::seed_bucket` writes the bucket, and the LB adapter's real `ReadPolicyState` reads
/// them back through `TikvAuthority`:
/// - PRESERVE: NsPolicy stripes 0 and 9 and the bucket guard answer Present at generation 1, the bucket's owner is the
///   credential's principal, its context is explicit `none` and its document the owner-only one (parsed: no
///   statement); a second credential seed in the namespace, for a second principal, leaves stripe 0's bytes unchanged;
///   the namespace's authorization selection chooses SEAM-14's owner-only evaluator, which over the answer's own
///   fields allows the owner `s3:GetObject`, `s3:PutObject` and `s3:ListBucket`. Since P5-3d-3a those fields include
///   the guards, the answer's `Present` pairs. The decision is made over each principal's own decision read, which
///   names stripe 0, the bucket guard, its credential, its mirror and the tenant mirror (the mirrors from the
///   stand-ins); the first answer, with two stripes and no mirror, is denied `GuardMissing`;
/// - DENY: the same evaluation for the second principal, a member of the namespace, is `NotOwner`, both over the
///   owner's answer and over the `ReadPolicyState` made with the member's own credential (read as a guard from its
///   real record, Present at 1; that answer equals the owner's in every other field);
/// - DENY: the bucket seed into a second fresh namespace the credential seed never wrote refuses and writes nothing
///   (no stripe, no name), and that namespace's endpoint is still refused `MD_VALUE_MALFORMED`; in a third namespace
///   holding one of its 16 stripes (written raw), both seeds refuse `MD_VALUE_MALFORMED` and write nothing; the same
///   name again in the seeded namespace is refused naming the first bucket.
#[cfg(all(feature = "bed-config-source", feature = "test-doubles"))]
async fn s12_bed_seed_bucket_policy_state(
    auth: &TikvAuthority,
    raw: &TransactionClient,
) -> Result<(), String> {
    use nv_stx_auth::s3cred::seal::seal_secret;
    use nv_stx_auth::s3cred::{CredentialKind, CredentialState, S3CredentialRecord, SECRET_LEN};
    use nv_stx_cp_019_tikv_metadata::bed_source::{
        BucketSeed, BucketSeedOutcome, NamespaceStripes, OWNER_ONLY_POLICY, PolicyStripes,
        namespace_stripe_rows, seed_bucket, seed_credential,
    };
    use nv_stx_types::id::SecurityDomainId;
    use zeroize::Zeroizing;

    // E is seeded by this scenario; U is never seeded by anyone
    let e = NamespaceScope {
        tenant: ids(TenantId::from_bytes(run_bytes(0x1E)?), "tenant")?,
        namespace: ids(NamespaceId::from_bytes(run_bytes(0x2E)?), "namespace E")?,
    };
    let u = NamespaceScope {
        tenant: e.tenant,
        namespace: ids(NamespaceId::from_bytes(run_bytes(0x3E)?), "namespace U")?,
    };
    let principal = ids(PrincipalId::from_bytes(run_bytes(0x5E)?), "principal")?;
    // a second principal of E, with its own credential there, never the bucket's owner
    let member = ids(PrincipalId::from_bytes(run_bytes(0x6E)?), "member")?;
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let ring_key = Zeroizing::new([0x6B; 32]);
    let secret = Zeroizing::new([0x5A; SECRET_LEN]);
    let credential_of = |tag: u8,
                         scope: NamespaceScope,
                         principal_id: PrincipalId|
     -> Result<S3CredentialRecord, String> {
        let cred = ids(CredentialId::from_bytes(run_bytes(tag)?), "credential")?;
        Ok(S3CredentialRecord {
            credential_id: cred,
            access_key_id: String::from_utf8(record_akid(run_bytes(tag ^ 0x80)?))
                .map_err(|_| "akid")?,
            scope,
            principal_id,
            kind: CredentialKind::Permanent,
            restriction: None,
            sealed_secret: seal_secret(&ring_key, 1, scope, cred, &secret, &rng)
                .map_err(|e| format!("seal: {e:?}"))?,
            state: CredentialState::Active,
            credential_generation: CredentialGeneration::new(1).ok_or("generation")?,
            created_at_ms: 1,
            expires_at_ms: None,
        })
    };
    let rec = credential_of(0xC1, e, principal)?;
    match seed_credential(raw, &rec).await {
        Ok(NamespaceStripes::Written) => {}
        other => return Err(format!("credential seed {:?}", other.map_err(|e| e.code()))),
    }
    let stripe0 = |s: &NamespaceScope| {
        PolicyStripeKey {
            scope: StripeScope::Namespace,
            stripe: 0,
        }
        .encode_in(s)
        .map_err(|e| format!("key: {:?}", e.code()))
    };
    let raw_get = |k: Vec<u8>| async move {
        let mut t = raw
            .begin_optimistic()
            .await
            .map_err(|e| format!("raw begin: {e}"))?;
        let v = t.get(k).await.map_err(|e| format!("raw get: {e}"));
        let _ = t.rollback().await;
        v
    };
    let first = raw_get(stripe0(&e)?)
        .await?
        .ok_or("stripe 0 was not written")?;
    // PRESERVE: a second credential seed in E, the member's, keeps every stripe as stored
    let rec_member = credential_of(0xC2, e, member)?;
    match seed_credential(raw, &rec_member).await {
        Ok(NamespaceStripes::Kept) => {}
        other => {
            return Err(format!(
                "second credential seed {:?}",
                other.map_err(|e| e.code())
            ));
        }
    }
    if raw_get(stripe0(&e)?).await?.as_ref() != Some(&first) {
        return Err("a re-seed changed stripe 0".into());
    }
    let suffix: String = run_bytes(0xD2)?[2..8]
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect();
    let name = format!("s12-{suffix}").into_bytes();
    let bucket = ids(BucketId::from_bytes(run_bytes(0xB2)?), "bucket")?;
    let seed = |scope: NamespaceScope, bucket: BucketId| -> Result<BucketSeed, String> {
        Ok(BucketSeed {
            scope,
            bucket,
            name: name.clone(),
            owner: principal,
            encryption_profile: ids(
                BucketEncryptionProfileId::from_bytes(run_bytes(0xE2)?),
                "profile",
            )?,
            security_domain: ids(SecurityDomainId::from_bytes(run_bytes(0xF2)?), "domain")?,
            created_at_ns: 1,
            policy_stripes: PolicyStripes::BED_DEFAULT,
            compression: nv_stx_types::Selection::None,
        })
    };
    // DENY: U was never seeded; the bucket seed refuses and writes nothing there
    match seed_bucket(raw, &seed(u, bucket)?).await {
        Ok(BucketSeedOutcome::NamespaceUnseeded) => {}
        other => {
            return Err(format!(
                "bucket seed into U {:?}",
                other.map_err(|e| e.code())
            ));
        }
    }
    let u_name = BucketNameKey { name: name.clone() }
        .encode_in(&u)
        .map_err(|e| format!("key: {:?}", e.code()))?;
    if raw_get(stripe0(&u)?).await?.is_some() || raw_get(u_name).await?.is_some() {
        return Err("the refused bucket seed wrote into U".into());
    }
    // DENY: M holds one of its S stripes (stripe 3, written raw): neither seed accepts the mix, and neither writes
    let m = NamespaceScope {
        tenant: e.tenant,
        namespace: ids(NamespaceId::from_bytes(run_bytes(0x4E)?), "namespace M")?,
    };
    let (k3, v3) = namespace_stripe_rows(&m, PolicyStripes::BED_DEFAULT)
        .map_err(|e| format!("rows: {:?}", e.code()))?
        .swap_remove(3);
    raw_write(raw, k3, Some(v3)).await?;
    let rec_m = credential_of(0xC3, m, principal)?;
    match seed_credential(raw, &rec_m).await {
        Err(err) if err.code() == md::MD_VALUE_MALFORMED => {}
        other => {
            return Err(format!(
                "credential seed into M {:?}",
                other.map_err(|e| e.code())
            ));
        }
    }
    match seed_bucket(raw, &seed(m, bucket)?).await {
        Err(err) if err.code() == md::MD_VALUE_MALFORMED => {}
        other => {
            return Err(format!(
                "bucket seed into M {:?}",
                other.map_err(|e| e.code())
            ));
        }
    }
    let m_cred = S3CredentialKey {
        access_key_id: rec_m.access_key_id.as_bytes().to_vec(),
    }
    .encode_in(&m)
    .map_err(|e| format!("key: {:?}", e.code()))?;
    if raw_get(stripe0(&m)?).await?.is_some() || raw_get(m_cred).await?.is_some() {
        return Err("a refused seed wrote into M".into());
    }
    // the bucket in E
    let written = seed(e, bucket)?;
    match seed_bucket(raw, &written).await {
        Ok(BucketSeedOutcome::Written) => {}
        other => return Err(format!("bucket seed {:?}", other.map_err(|e| e.code()))),
    }
    // DENY: the same name again is refused, naming the first bucket
    let again = ids(BucketId::from_bytes(run_bytes(0xB3)?), "bucket 2")?;
    match seed_bucket(raw, &seed(e, again)?).await {
        Ok(BucketSeedOutcome::NameTaken(b)) if b == bucket => {}
        other => {
            return Err(format!(
                "second bucket seed {:?}",
                other.map_err(|e| e.code())
            ));
        }
    }
    // option (A)'s versioning gate (XO, 9 November 2026) reads E's BucketRecord range: exactly the one bucket the seed
    // wrote, with the seed's (unversioned) state; M, where every seed was refused, holds none
    let states = auth
        .bucket_versioning(&e)
        .await
        .map_err(|x| format!("versioning of E: {:?}", x.code()))?;
    let unversioned = nv_stx_metadata::records::policy_state::Versioning::Unversioned as i32;
    if states != vec![(bucket.as_bytes().to_vec(), unversioned)] {
        return Err(format!("versioning of E: {states:?}"));
    }
    let none = auth
        .bucket_versioning(&m)
        .await
        .map_err(|x| format!("versioning of M: {:?}", x.code()))?;
    if !none.is_empty() {
        return Err(format!("versioning of M: {none:?}"));
    }
    let adapter = LbAdapter::new(AdapterPorts {
        endpoints: S9Endpoints {
            a: e,
            b: u,
            c: None,
        },
        assignments: S9Assigned,
        store: S9Store(auth),
        guards: S9StandIns {
            a: e,
            principals: vec![principal, member],
        },
        opener: (),
        clock: (),
        ring: (),
        holders: (),
        cluster: ids(
            nv_stx_types::id::ClusterId::from_bytes([0xC1; 16]),
            "cluster",
        )?,
    });
    let peer = ServiceInstanceRef {
        node: ids(NodeId::from_bytes([0x4C; 16]), "node")?,
        role: ServiceRole::Lb,
    };
    let keys = vec![
        PolicyGuardKey::NsPolicy { stripe: 0 },
        PolicyGuardKey::NsPolicy { stripe: 9 },
        PolicyGuardKey::BucketPolicy { bucket },
    ];
    let request = |cred: &S3CredentialRecord,
                   ep: u8,
                   g: u64,
                   keys: Vec<PolicyGuardKey>,
                   bucket_name: Option<Vec<u8>>| {
        Ok::<_, String>(ReadPolicyState {
            endpoint: ids(EndpointId::from_bytes([ep; 16]), "endpoint")?,
            endpoint_generation: EndpointGeneration::new(g).ok_or("endpoint generation")?,
            credential: CredentialRef {
                id: cred.credential_id,
                generation: cred.credential_generation,
            },
            guard_keys: keys,
            bucket: bucket_name,
            folder_chain: nv_stx_metadata::lb_adapter::FolderChain::default(),
            version_id: None,
        })
    };
    // PRESERVE: E's endpoint
    let rps = request(&rec, 0x45, 7, keys.clone(), Some(name.clone()))?;
    let bytes = encode_read_policy_state(&rps).map_err(|e| format!("request: {e:?}"))?;
    let got = adapter
        .read_policy_state(&peer, &bytes)
        .await
        .map_err(|e| format!("E refused: {:?}", e.code()))?;
    let got = decode_policy_state_answer(&got, &rps).map_err(|e| format!("answer: {e:?}"))?;
    let one = NonZeroU64::new(1)
        .map(GuardRead::Present)
        .ok_or("generation")?;
    let want: Vec<_> = keys.iter().map(|k| (k.clone(), one)).collect();
    if got.guards != want {
        return Err(format!("E guards {:?}", got.guards));
    }
    if got.bucket_owner != Some(principal) {
        return Err(format!("bucket owner {:?}", got.bucket_owner));
    }
    let ctx = got.bucket.as_ref().ok_or("no bucket context")?;
    if ctx.bucket != bucket
        || ctx.deduplication != Selection::None
        || ctx.compression != Selection::None
        || ctx.encryption.mode != EncryptionSummary::None
        || ctx.encryption.security_domain != written.security_domain
    {
        return Err(format!("bucket context {ctx:?}"));
    }
    let policy = got.bucket_policy.as_ref().ok_or("no bucket policy state")?;
    if policy.generation.get() != 1 || policy.document.as_deref() != Some(OWNER_ONLY_POLICY) {
        return Err("bucket policy state differs".into());
    }
    if got.namespace_authority != s9_view(&e, 1)? {
        return Err(format!("view {:?}", got.namespace_authority));
    }
    // the member's own ReadPolicyState: its credential, read as a guard from its real 0x08 record in E
    let member_keys = vec![
        PolicyGuardKey::NsPolicy { stripe: 0 },
        PolicyGuardKey::BucketPolicy { bucket },
        PolicyGuardKey::Credential {
            credential: rec_member.credential_id,
        },
    ];
    let rps_m = request(
        &rec_member,
        0x45,
        7,
        member_keys.clone(),
        Some(name.clone()),
    )?;
    let bytes = encode_read_policy_state(&rps_m).map_err(|e| format!("request: {e:?}"))?;
    let got_m = adapter
        .read_policy_state(&peer, &bytes)
        .await
        .map_err(|e| format!("E refused the member: {:?}", e.code()))?;
    let got_m = decode_policy_state_answer(&got_m, &rps_m).map_err(|e| format!("answer: {e:?}"))?;
    let want_m: Vec<_> = member_keys.iter().map(|k| (k.clone(), one)).collect();
    if got_m.guards != want_m {
        return Err(format!("member guards {:?}", got_m.guards));
    }
    // The decision reads (P5-3d-3a, SEAM-14 §3.12). Each principal's own read names the five keys nv-stx-lb's
    // decision read names: one namespace stripe, the bucket guard, its credential, its mirror and the tenant mirror.
    // The tenant mirror comes from the stand-in (OD-MD-29) at 2. The principal mirror is the stored row each
    // principal's credential seed wrote at 1 (#993, OD-MD-24 (a)): the adapter reads it before the stand-in, which
    // serves 3 for both principals (checked below), so a stand-in answer cannot pass as the row's.
    let stand = S9StandIns {
        a: e,
        principals: vec![principal, member],
    };
    for p in [principal, member] {
        let s = stand.principal_mirror(&e, &p).map(NonZeroU64::get);
        if s != Some(3) {
            return Err(format!("the stand-in serves {s:?} for {p:?}, not 3"));
        }
    }
    let decision_keys = |cred: &S3CredentialRecord, p: PrincipalId| {
        vec![
            PolicyGuardKey::NsPolicy { stripe: 0 },
            PolicyGuardKey::BucketPolicy { bucket },
            PolicyGuardKey::Credential {
                credential: cred.credential_id,
            },
            PolicyGuardKey::PrincipalMirror { principal: p },
            PolicyGuardKey::TenantMirror,
        ]
    };
    let mut decision_reads = Vec::new();
    for (cred, p) in [(&rec, principal), (&rec_member, member)] {
        let keys = decision_keys(cred, p);
        let rps_d = request(cred, 0x45, 7, keys.clone(), Some(name.clone()))?;
        let bytes = encode_read_policy_state(&rps_d).map_err(|e| format!("request: {e:?}"))?;
        let got_d = adapter
            .read_policy_state(&peer, &bytes)
            .await
            .map_err(|e| format!("E refused a decision read: {:?}", e.code()))?;
        let got_d =
            decode_policy_state_answer(&got_d, &rps_d).map_err(|e| format!("answer: {e:?}"))?;
        let want_d = keys
            .into_iter()
            .zip([1u64, 1, 1, 1, 2])
            .map(|(k, n)| {
                NonZeroU64::new(n)
                    .map(|g| (k, GuardRead::Present(g)))
                    .ok_or("generation")
            })
            .collect::<Result<Vec<_>, _>>()?;
        if got_d.guards != want_d {
            return Err(format!("decision read guards {:?}", got_d.guards));
        }
        decision_reads.push(got_d);
    }
    let mut decision_reads = decision_reads.into_iter();
    let (Some(got_d), Some(got_md)) = (decision_reads.next(), decision_reads.next()) else {
        return Err("two decision reads".into());
    };
    // SEAM-14 INV-AUZ-62: the owner-only evaluation over this real answer, as nv-stx-lb runs it after ReadPolicyState:
    // the namespace's authorization selection chooses the evaluator (only an explicit none is owner-only, rule 8), and
    // the PolicySnapshot is the answer's own fields
    {
        use nv_stx_auth::decision::{
            AuthzRequest, AuthzTarget, DecisionEffect, DenyReason, EvaluatorChoice, PolicySnapshot,
            choose_evaluator, resolve_evaluator,
        };
        use nv_stx_metadata::lb_adapter::PolicyStateAnswer;
        use nv_stx_types::ActionId;
        use nv_stx_types::canon::Cbe;
        let view = &got.namespace_authority;
        let choice = choose_evaluator(Some(&view.authz_selection.to_cbe_vec()))
            .map_err(|err| format!("evaluator choice {err:?}"))?;
        if choice != EvaluatorChoice::OwnerOnly {
            return Err(format!("evaluator choice {choice:?}"));
        }
        let evaluator =
            resolve_evaluator(&choice, |_| None).map_err(|err| format!("evaluator {err:?}"))?;
        // the evaluator never reads the document (rule 5), so the document is checked on its own: no statement
        let document = policy.document.clone().ok_or("no bucket policy document")?;
        let parsed: serde_json::Value =
            serde_json::from_slice(&document).map_err(|_| "the bucket policy is not JSON")?;
        if parsed["version"] != "nv-stx-bucket-policy/1"
            || parsed["statements"] != serde_json::json!([])
        {
            return Err("the bucket policy document carries a statement".into());
        }
        // each principal is decided over the answer read with its own credential, never over another's
        let snapshot =
            |ans: &PolicyStateAnswer, p: PrincipalId| -> Result<PolicySnapshot, String> {
                let state = ans.bucket_policy.as_ref().ok_or("no bucket policy state")?;
                // the guards are the answer's `Present` pairs; any other answer is a failed read, never a pair
                let pairs = ans
                    .guards
                    .iter()
                    .map(|(k, r)| match r {
                        GuardRead::Present(g) => Ok((k.clone(), *g)),
                        other => Err(format!("guard {k:?} answered {other:?}")),
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let guards = nv_stx_types::guard::PolicyGuardSet::new(pairs)
                    .map_err(|err| format!("guard set {err:?}"))?;
                Ok(PolicySnapshot {
                    guards,
                    role_grants: None,
                    scope: e,
                    bucket: Some(bucket),
                    policy_generation: ans.namespace_authority.policy_generation,
                    bucket_owner: ans.bucket_owner,
                    namespace_owner: ans.namespace_owner,
                    bucket_policy: Some((
                        state.generation.get(),
                        state.document.clone().ok_or("no bucket policy document")?,
                    )),
                    // the snapshot is read for the requesting principal, whose credential is in E
                    namespace_member: Some(p),
                })
            };
        let key = ids(ObjectKey::from_wire_bytes(b"s12/object"), "object key")?;
        for (action, target) in [
            ("s3:GetObject", AuthzTarget::Object(bucket, key.clone())),
            ("s3:PutObject", AuthzTarget::Object(bucket, key)),
            ("s3:ListBucket", AuthzTarget::Bucket(bucket)),
        ] {
            let decide =
                |ans: &PolicyStateAnswer, p: PrincipalId| -> Result<DecisionEffect, String> {
                    let req = AuthzRequest {
                        scope: e,
                        principal: p,
                        action: ids(action.parse::<ActionId>(), "action")?,
                        target: target.clone(),
                    };
                    Ok(evaluator
                        .evaluate(&req, &snapshot(ans, p)?)
                        .map_err(|err| format!("evaluate {err:?}"))?
                        .effect)
                };
            // PRESERVE: the credential's principal, the bucket's owner, over its own decision read
            if decide(&got_d, principal)? != DecisionEffect::Allow {
                return Err(format!("{action}: the owner was denied"));
            }
            // DENY (P5-3d-3a): the owner over the first answer, which holds two stripes and no mirror, is refused
            // GuardMissing: the evaluator never picks a stripe or allows on a partial read
            if decide(&got, principal)? != DecisionEffect::Deny(DenyReason::GuardMissing) {
                return Err(format!("{action}: the owner was not denied GuardMissing"));
            }
            // DENY: the second principal of E is not the owner, over the owner's answer and over its own
            if decide(&got_d, member)? != DecisionEffect::Deny(DenyReason::NotOwner) {
                return Err(format!("{action}: the member was not denied as NotOwner"));
            }
            if decide(&got_md, member)? != DecisionEffect::Deny(DenyReason::NotOwner) {
                return Err(format!(
                    "{action}: the member, over its own answer, was not denied as NotOwner"
                ));
            }
        }
    }
    // the member's answer is the owner's in every field but the guards it asked for
    if got_m.bucket_owner != got.bucket_owner
        || got_m.namespace_owner != got.namespace_owner
        || got_m.bucket != got.bucket
        || got_m.bucket_policy != got.bucket_policy
        || got_m.namespace_authority != got.namespace_authority
    {
        return Err("the member's answer differs from the owner's".into());
    }
    // DENY: U's endpoint, never seeded, is still refused for its absent stripe 0
    let rps_u = request(
        &rec,
        0x46,
        1,
        vec![PolicyGuardKey::NsPolicy { stripe: 0 }],
        None,
    )?;
    let bytes = encode_read_policy_state(&rps_u).map_err(|e| format!("request: {e:?}"))?;
    match adapter.read_policy_state(&peer, &bytes).await {
        Err(err) if err.code() == md::MD_VALUE_MALFORMED => Ok(()),
        Err(err) => Err(format!("U refused as {:?}", err.code())),
        Ok(_) => Err("U, never seeded, was answered".into()),
    }
}

// --- S9 (SEAM-03 0.17, D12 part 3b): the LB adapter's ReadPolicyState over a real TiKV snapshot ------------------------

#[cfg(feature = "test-doubles")]
fn ns_scope(tenant: u8, namespace: u8) -> Result<NamespaceScope, String> {
    Ok(NamespaceScope {
        tenant: ids(TenantId::from_bytes([tenant; 16]), "tenant")?,
        namespace: ids(NamespaceId::from_bytes([namespace; 16]), "namespace")?,
    })
}

/// `body` encoded as a value owned by `owner` at `key`, exactly as CP-019 stores it.
#[cfg(feature = "test-doubles")]
fn owned_value<R: Record>(owner: &NamespaceScope, key: &[u8], body: &R) -> Result<Vec<u8>, String> {
    let header = ValueHeader {
        domain: R::DOMAIN,
        family: R::FAMILY,
        protection: ValueProtection::None,
        schema_id: R::SCHEMA_ID,
        schema_version: R::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: *owner.tenant.as_bytes(),
        owner_namespace: *owner.namespace.as_bytes(),
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let mut b = Vec::new();
    body.encode_body(&mut b)
        .map_err(|e| format!("encode body: {:?}", e.code()))?;
    let (kh, _) = validate_key(key).map_err(|e| format!("key: {e}"))?;
    encode_value(&kh, &header, &b).map_err(|e| format!("encode value: {e}"))
}

#[cfg(feature = "test-doubles")]
async fn put_owned<R: Record>(
    raw: &TransactionClient,
    owner: &NamespaceScope,
    key: Vec<u8>,
    body: &R,
) -> Result<(), String> {
    let v = owned_value(owner, &key, body)?;
    raw_write(raw, key, Some(v)).await
}

/// Endpoint `0x45` (generation 7) is namespace A, endpoint `0x46` (generation 1) namespace B, and (SEAM-03 0.25)
/// endpoint `0x47` (generation 1) the run's own namespace C, if any; LB node `0x4C` is assigned to all. Scenario-local
/// implementations of the CP-019 ports: no fixture is involved.
#[cfg(feature = "test-doubles")]
struct S9Endpoints {
    a: NamespaceScope,
    b: NamespaceScope,
    c: Option<NamespaceScope>,
}

#[cfg(feature = "test-doubles")]
impl EndpointDirectory for S9Endpoints {
    fn namespace_of(&self, e: &EndpointId, g: EndpointGeneration) -> Option<NamespaceScope> {
        match (e.as_bytes()[0], g.get()) {
            (0x45, 7) => Some(self.a),
            (0x46, 1) => Some(self.b),
            (0x47, 1) => self.c,
            _ => None,
        }
    }
}

#[cfg(feature = "test-doubles")]
struct S9Assigned;

#[cfg(feature = "test-doubles")]
impl ServiceAssignments for S9Assigned {
    fn is_assigned(&self, p: &ServiceInstanceRef, _: &NamespaceScope) -> bool {
        p.node.as_bytes()[0] == 0x4C
    }
}

/// The guard generations with no MD record yet (OD-MD-29): the run's credential at 3, principal `0x0F` at 9, each of
/// `principals` at 3 (S12's owner and member, P5-3d-3a), the tenant mirror at 2, all in namespace A only; (SEAM-03 0.32)
/// principal `0x0F`'s facts in A only: a local user homed in A's tenant, membership active.
#[cfg(feature = "test-doubles")]
struct S9StandIns {
    a: NamespaceScope,
    principals: Vec<PrincipalId>,
}

/// The run's `TikvAuthority` borrowed as the adapter's store port.
#[cfg(feature = "test-doubles")]
struct S9Store<'a>(&'a TikvAuthority);

#[cfg(feature = "test-doubles")]
impl PolicyStateStore for S9Store<'_> {
    type Snapshot = <TikvAuthority as PolicyStateStore>::Snapshot;
    async fn snapshot(&self) -> Result<Self::Snapshot, MdError> {
        self.0.snapshot().await
    }
}

/// A record-form access key ID (`NX` + 18 RFC 4648 base32, SEAM-03 §3.6.11 R17) unique to this run.
#[cfg(feature = "test-doubles")]
fn record_akid(b: [u8; 16]) -> Vec<u8> {
    const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = b"NX".to_vec();
    out.extend((0..18usize).map(|i| B32[usize::from(b[i % 16] ^ (i as u8)) % 32]));
    out
}

// the one out-of-crate implementer, through the test-doubles door (SEAM-03 INV-MD-61 OD-MD-29)
#[cfg(feature = "test-doubles")]
impl GuardStandInsSeal for S9StandIns {}

#[cfg(feature = "test-doubles")]
impl GuardStandIns for S9StandIns {
    fn principal_mirror(&self, s: &NamespaceScope, p: &PrincipalId) -> Option<NonZeroU64> {
        if *s != self.a {
            return None;
        }
        if p.as_bytes() == &[0x0F; 16] {
            return Some(NonZeroU64::MIN.saturating_add(8));
        }
        self.principals
            .contains(p)
            .then_some(NonZeroU64::MIN.saturating_add(2))
    }
    // (SEAM-03 0.32) the same row's facts, with the mirror generation above that fences them (§12 D13: one row)
    fn principal_facts(&self, s: &NamespaceScope, p: &PrincipalId) -> Option<FencedFacts> {
        (*s == self.a && p.as_bytes() == &[0x0F; 16]).then_some(FencedFacts {
            facts: PrincipalFacts {
                kind: PrincipalKind::LocalUser,
                home: PrincipalHome::Tenant(self.a.tenant),
                membership: MembershipFact::Active,
            },
            mirror_generation: NonZeroU64::MIN.saturating_add(8),
        })
    }
    fn tenant_mirror(&self, s: &NamespaceScope) -> Option<NonZeroU64> {
        (*s == self.a).then_some(NonZeroU64::MIN.saturating_add(1))
    }
    // the namespace owner stand-in (SEAM-03 0.18): A's tenant root principal is 0x5B; B holds none
    fn namespace_owner(&self, s: &NamespaceScope) -> Option<PrincipalId> {
        (*s == self.a)
            .then(|| PrincipalId::from_bytes([0x5B; 16]).ok())
            .flatten()
    }
    // the namespace-authority stand-in (SEAM-03 0.25, OD-MD-36): every namespace's view names that namespace (its
    // profile ID is the namespace's own ID bytes), so an answer carrying another namespace's view is visible
    fn namespace_authority(&self, s: &NamespaceScope) -> Option<NamespaceAuthorityStandIn> {
        s9_stand_in(s)
    }
}

/// S9's namespace-authority stand-in for `s`: profile ID = the namespace ID bytes, version 2, trusted infrastructure,
/// epoch 3, storage format 1, the explicit none selection, read audit not required, storage profile generation 5.
#[cfg(feature = "test-doubles")]
fn s9_stand_in(s: &NamespaceScope) -> Option<NamespaceAuthorityStandIn> {
    Some(NamespaceAuthorityStandIn {
        profile_id: NamespaceProfileId::from_bytes(*s.namespace.as_bytes()).ok()?,
        profile_version: ProfileVersion::new(2)?,
        trust_class: TrustClass::TrustedInfrastructure,
        namespace_epoch: NamespaceEpoch::new(3)?,
        storage_format_version: NonZeroU16::new(1)?,
        authz_selection: Selection::None,
        read_audit: ReadAudit::NotRequired,
        storage_provider_profile_generation: ProviderProfileGeneration::new(5)?,
    })
}

/// The view S9 expects for `s` at policy generation `pg` (the stand-in plus stripe 0 as written).
#[cfg(feature = "test-doubles")]
fn s9_view(s: &NamespaceScope, pg: u64) -> Result<NamespaceAuthorityView, String> {
    Ok(s9_stand_in(s)
        .ok_or("stand-in")?
        .view(PolicyGeneration::new(pg).ok_or("generation")?))
}

/// S9: namespace A's policy-state records written raw (the run's bucket, catalog entry under a run-scoped name,
/// record, all S bucket stripes at 7, the document, the credential's `0x45` row, namespace stripe 0 at 4). Then:
/// - PRESERVE: A's endpoint gets every guard and the bucket with its policy document, exactly;
/// - DENY: B's endpoint asking for the same name gets the concealed `(None, None)`, and B asking for A's bucket guard
///   gets the concealed refusal `MD_GUARD_KEY_UNKNOWN`, so nothing of A crosses to B.
#[cfg(feature = "test-doubles")]
async fn s9_read_policy_state(auth: &TikvAuthority, raw: &TransactionClient) -> Result<(), String> {
    let (a, b) = (ns_scope(1, 2)?, ns_scope(1, 3)?);
    let bucket = ids(BucketId::from_bytes(run_bytes(0xB9)?), "bucket")?;
    let cred = ids(CredentialId::from_bytes(run_bytes(0xC9)?), "credential")?;
    let suffix: String = run_bytes(0xD9)?[2..8]
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect();
    let name = format!("s9-{suffix}").into_bytes();
    let akid = record_akid(run_bytes(0xE9)?);
    let doc = br#"{"version":"nv-stx-bucket-policy/1","statements":[]}"#.to_vec();
    let ctx = BucketContext {
        bucket,
        bucket_generation: BucketGeneration::new(5).ok_or("bucket generation")?,
        pipeline_generation: PipelineGeneration::new(2).ok_or("pipeline generation")?,
        deduplication: Selection::None,
        compression: Selection::None,
        encryption: BucketEncryptionSummary {
            id: ids(BucketEncryptionProfileId::from_bytes([0x0E; 16]), "profile")?,
            mode: EncryptionSummary::None,
            security_domain: ids(SecurityDomainId::from_bytes([0x0C; 16]), "domain")?,
        },
    };
    let md = |e: MdError| format!("key: {:?}", e.code());
    put_owned(
        raw,
        &a,
        PolicyStripeKey {
            scope: StripeScope::Namespace,
            stripe: 0,
        }
        .encode_in(&a)
        .map_err(md)?,
        &PolicyStripe {
            policy_generation: 4,
        },
    )
    .await?;
    for stripe in 0..16 {
        put_owned(
            raw,
            &a,
            PolicyStripeKey {
                scope: StripeScope::Bucket(bucket),
                stripe,
            }
            .encode_in(&a)
            .map_err(md)?,
            &PolicyStripe {
                policy_generation: 7,
            },
        )
        .await?;
    }
    put_owned(
        raw,
        &a,
        BucketNameKey { name: name.clone() }
            .encode_in(&a)
            .map_err(md)?,
        &BucketNameEntry {
            bucket_id: bucket.as_bytes().to_vec(),
            owner_principal: vec![0x50; 16],
            generation: 5,
            encryption_profile: vec![0x0E; 16],
        },
    )
    .await?;
    put_owned(
        raw,
        &a,
        BucketRecordKey { bucket }.encode_in(&a).map_err(md)?,
        &BucketRecord {
            bucket_id: bucket.as_bytes().to_vec(),
            name: name.clone(),
            owner_principal: vec![0x50; 16],
            created_at_ns: 1,
            versioning: Versioning::Enabled as i32,
            encryption_profile: vec![0x0E; 16],
            pipeline_generation: 2,
            bucket_policy_generation: 7,
            state: BucketState::Active as i32,
            context: ctx.to_cbe_vec(),
            provider_attachment: Vec::new(),
            folders_ever: false,
            require_whole_sha256: false,
        },
    )
    .await?;
    put_owned(
        raw,
        &a,
        BucketPolicyDocumentKey { bucket }
            .encode_in(&a)
            .map_err(md)?,
        &PolicyDocument {
            document: doc.clone(),
        },
    )
    .await?;
    put_owned(
        raw,
        &a,
        S3CredentialByIdKey { credential: cred }
            .encode_in(&a)
            .map_err(md)?,
        &S3CredentialById {
            access_key_id: akid.clone(),
        },
    )
    .await?;
    // the credential's real 0x08 record at generation 3 (R17, since 0.21), coupled with its 0x45 row (R18); the
    // adapter reads the generation from it (no stand-in). Its sealed secret is filler: S9 never opens it
    put_owned(
        raw,
        &a,
        S3CredentialKey {
            access_key_id: akid.clone(),
        }
        .encode_in(&a)
        .map_err(md)?,
        &S3CredentialBody {
            credential_id: cred.as_bytes().to_vec(),
            access_key_id: akid.clone(),
            principal_id: vec![0x0F; 16],
            kind: StoredKind::Permanent as i32,
            restriction: None,
            sealed_secret: Some(StoredSealed {
                key_id: 1,
                nonce: vec![0x11; 12],
                ciphertext: vec![0x22; 30],
                tag: vec![0x33; 16],
            }),
            state: StoredState::Active as i32,
            credential_generation: 3,
            created_at_ms: 1,
            expires_at_ms: None,
        },
    )
    .await?;

    // (SEAM-03 0.25) namespace C is this run's own, so its stripes start absent on every run
    let c = NamespaceScope {
        tenant: a.tenant,
        namespace: ids(NamespaceId::from_bytes(run_bytes(0x9C)?), "namespace C")?,
    };
    let stand = S9StandIns {
        a,
        principals: Vec::new(),
    };
    let adapter = LbAdapter::new(AdapterPorts {
        endpoints: S9Endpoints { a, b, c: Some(c) },
        assignments: S9Assigned,
        store: S9Store(auth),
        guards: stand,
        opener: (),
        clock: (),
        ring: (),
        holders: (),
        cluster: ids(
            nv_stx_types::id::ClusterId::from_bytes([0xC1; 16]),
            "cluster",
        )?,
    });
    let peer = ServiceInstanceRef {
        node: ids(NodeId::from_bytes([0x4C; 16]), "node")?,
        role: ServiceRole::Lb,
    };
    let principal = ids(PrincipalId::from_bytes([0x0F; 16]), "principal")?;
    let keys = vec![
        PolicyGuardKey::NsPolicy { stripe: 0 },
        PolicyGuardKey::BucketPolicy { bucket },
        PolicyGuardKey::Credential { credential: cred },
        PolicyGuardKey::PrincipalMirror { principal },
        PolicyGuardKey::TenantMirror,
    ];
    let request = |e: u8, g: u64, keys: Vec<PolicyGuardKey>, bucket_name: Option<Vec<u8>>| {
        Ok::<_, String>(ReadPolicyState {
            endpoint: ids(EndpointId::from_bytes([e; 16]), "endpoint")?,
            endpoint_generation: EndpointGeneration::new(g).ok_or("endpoint generation")?,
            credential: CredentialRef {
                id: cred,
                generation: CredentialGeneration::new(3).ok_or("credential generation")?,
            },
            guard_keys: keys,
            bucket: bucket_name,
            folder_chain: nv_stx_metadata::lb_adapter::FolderChain::default(),
            version_id: None,
        })
    };
    let (adapter, peer) = (&adapter, &peer);
    let ask = |r: ReadPolicyState| async move {
        let bytes = encode_read_policy_state(&r).map_err(|e| format!("request: {e:?}"))?;
        Ok::<_, String>(match adapter.read_policy_state(peer, &bytes).await {
            Ok(b) => Ok(decode_policy_state_answer(&b, &r).map_err(|e| format!("answer: {e:?}"))?),
            Err(e) => Err(e.code()),
        })
    };
    // PRESERVE: A's endpoint
    let ans = ask(request(0x45, 7, keys.clone(), Some(name.clone()))?)
        .await?
        .map_err(|c| format!("A refused: {c:?}"))?;
    let gen_ = |g: u64| {
        NonZeroU64::new(g)
            .map(GuardRead::Present)
            .ok_or("generation 0")
    };
    let want = vec![
        (keys[0].clone(), gen_(4)?),
        (keys[1].clone(), gen_(7)?),
        (keys[2].clone(), gen_(3)?),
        (keys[3].clone(), gen_(9)?),
        (keys[4].clone(), gen_(2)?),
    ];
    if ans.guards != want {
        return Err(format!("A guards {:?}", ans.guards));
    }
    if ans.bucket != Some(ctx) {
        return Err("A bucket context differs".into());
    }
    let want_policy = BucketPolicyState {
        generation: NonZeroU64::new(7).ok_or("generation 0")?,
        document: Some(doc),
    };
    if ans.bucket_policy != Some(want_policy) {
        return Err("A bucket policy differs".into());
    }
    // the owners (SEAM-03 0.18): the one both stored bucket records name, and A's tenant root principal
    let owner = |b: u8| PrincipalId::from_bytes([b; 16]).map_err(|e| format!("{e:?}"));
    if ans.bucket_owner != Some(owner(0x50)?) || ans.namespace_owner != Some(owner(0x5B)?) {
        return Err(format!(
            "A owners {:?} {:?}",
            ans.bucket_owner, ans.namespace_owner
        ));
    }
    // PRESERVE (SEAM-03 0.25): A's view in the same answer, its policy generation A's stripe 0 (4) at this snapshot; and
    // a request naming no NsPolicy key still gets stripe 0's generation
    if ans.namespace_authority != s9_view(&a, 4)? {
        return Err(format!("A view {:?}", ans.namespace_authority));
    }
    let no_ns = ask(request(0x45, 7, vec![PolicyGuardKey::TenantMirror], None)?)
        .await?
        .map_err(|c| format!("A without NsPolicy refused: {c:?}"))?;
    if no_ns.namespace_authority != s9_view(&a, 4)? {
        return Err(format!(
            "A view without NsPolicy {:?}",
            no_ns.namespace_authority
        ));
    }
    // DENY: B's endpoint, the same bucket name: concealed, while B's own stripe still answers (the paired positive)
    put_owned(
        raw,
        &b,
        PolicyStripeKey {
            scope: StripeScope::Namespace,
            stripe: 0,
        }
        .encode_in(&b)
        .map_err(md)?,
        &PolicyStripe {
            policy_generation: 6,
        },
    )
    .await?;
    let b_keys = vec![PolicyGuardKey::NsPolicy { stripe: 0 }];
    let b_ans = ask(request(0x46, 1, b_keys.clone(), Some(name.clone()))?)
        .await?
        .map_err(|c| format!("B refused its own read: {c:?}"))?;
    if b_ans.bucket.is_some() || b_ans.bucket_policy.is_some() || b_ans.bucket_owner.is_some() {
        return Err("B saw A's bucket".into());
    }
    // DENY (SEAM-03 0.18): A's tenant root never reaches B (B holds none: absent, never A's value)
    if b_ans.namespace_owner.is_some() {
        return Err("B saw a namespace owner".into());
    }
    if b_ans.guards != vec![(b_keys[0].clone(), gen_(6)?)] {
        return Err(format!("B guards {:?}", b_ans.guards));
    }
    // DENY (SEAM-03 0.25): B's endpoint gets B's own view at B's stripe 0, never A's
    if b_ans.namespace_authority != s9_view(&b, 6)? {
        return Err(format!("B view {:?}", b_ans.namespace_authority));
    }
    // DENY (0.25): C's NsPolicy stripe 0 is structural; with no record the answer is malformed state
    let c_ask = |stripe: u16| request(0x47, 1, vec![PolicyGuardKey::NsPolicy { stripe }], None);
    match ask(c_ask(0)?).await? {
        Err(code) if code == md::MD_VALUE_MALFORMED => {}
        other => return Err(format!("C without stripe 0: {other:?}")),
    }
    // DENY (0.25): a stripe that disagrees with stripe 0 (a torn write, here stripe 5) fails closed, never "newer wins"
    for (stripe, g) in [(0u16, 3u64), (5, 8)] {
        put_owned(
            raw,
            &c,
            PolicyStripeKey {
                scope: StripeScope::Namespace,
                stripe,
            }
            .encode_in(&c)
            .map_err(md)?,
            &PolicyStripe {
                policy_generation: g,
            },
        )
        .await?;
    }
    match ask(c_ask(5)?).await? {
        Err(code) if code == md::MD_VALUE_MALFORMED => {}
        other => return Err(format!("C stripe 5 disagreeing with stripe 0: {other:?}")),
    }
    // PRESERVE pair: C's stripe 0 answers, with C's own view at 3
    let c_ans = ask(c_ask(0)?)
        .await?
        .map_err(|code| format!("C refused its own stripe 0: {code:?}"))?;
    if c_ans.namespace_authority != s9_view(&c, 3)? {
        return Err(format!("C view {:?}", c_ans.namespace_authority));
    }
    // DENY: B's endpoint asking for A's bucket guard: absent in B, fails closed
    match ask(request(
        0x46,
        1,
        vec![PolicyGuardKey::BucketPolicy { bucket }],
        None,
    )?)
    .await?
    {
        // (i) of nv-stx's ruling on #535: a caller-named ID with no record in B is the one concealed refusal
        Err(c) if c == md::MD_GUARD_KEY_UNKNOWN => Ok(()),
        other => Err(format!("B read A's bucket guard: {other:?}")),
    }
}

/// S13's stand-ins (D9 E3): S9's namespace-authority stand-in for the namespaces in `with_view` only, and one
/// endpoint row, `0x48` at generation 3, in `d` only. Every other port answers nothing.
#[cfg(all(feature = "bed-config-source", feature = "test-doubles"))]
struct S13StandIns {
    d: NamespaceScope,
    with_view: [NamespaceScope; 3],
}

// the one out-of-crate implementer, through the test-doubles door (SEAM-03 OD-MD-29)
#[cfg(all(feature = "bed-config-source", feature = "test-doubles"))]
impl GuardStandInsSeal for S13StandIns {}

#[cfg(all(feature = "bed-config-source", feature = "test-doubles"))]
impl GuardStandIns for S13StandIns {
    fn principal_mirror(&self, _: &NamespaceScope, _: &PrincipalId) -> Option<NonZeroU64> {
        None
    }
    fn tenant_mirror(&self, _: &NamespaceScope) -> Option<NonZeroU64> {
        None
    }
    fn namespace_owner(&self, _: &NamespaceScope) -> Option<PrincipalId> {
        None
    }
    fn namespace_authority(&self, s: &NamespaceScope) -> Option<NamespaceAuthorityStandIn> {
        self.with_view.contains(s).then(|| s9_stand_in(s)).flatten()
    }
    fn endpoints_of(&self, s: &NamespaceScope) -> Vec<(EndpointId, EndpointGeneration)> {
        if *s != self.d {
            return Vec::new();
        }
        match (
            EndpointId::from_bytes([0x48; 16]).ok(),
            EndpointGeneration::new(3),
        ) {
            (Some(e), Some(g)) => vec![(e, g)],
            _ => Vec::new(),
        }
    }
}

/// S13 (SEAM-03 0.30, D9 E3): storage's exec reads over a real TiKV snapshot, in the run's own namespaces D, E and F
/// (and G, which has no stand-in). Records are written raw, as CP-019 stores them.
/// - PRESERVE: D's Active bucket answers its context, with D's view at stripe 0 (4) and D's endpoint row.
/// - DENY: the same bucket ID asked under E is absent, while E's own view (stripe 0 at 6) answers and E has no
///   endpoint; D's Deleting bucket is not answered (D's view still is); E's correctly stamped record planted at D's
///   key is `MD_OWNERSHIP_MISMATCH`; F, with a stand-in and no stripe 0, is `MD_VALUE_MALFORMED`; G has no view.
#[cfg(all(feature = "bed-config-source", feature = "test-doubles"))]
async fn s13_exec_reads(auth: &TikvAuthority, raw: &TransactionClient) -> Result<(), String> {
    use nv_stx_cp_019_tikv_metadata::lb_adapter::exec_reads::read_exec_facts;
    let (d, e, f, g) = (
        ns_scope(1, 0x13)?,
        ns_scope(1, 0x14)?,
        ns_scope(1, 0x15)?,
        ns_scope(1, 0x16)?,
    );
    let active = ids(BucketId::from_bytes(run_bytes(0xBD)?), "bucket")?;
    let deleting = ids(BucketId::from_bytes(run_bytes(0xBE)?), "bucket")?;
    let planted = ids(BucketId::from_bytes(run_bytes(0xBF)?), "bucket")?;
    let md = |x: MdError| format!("key: {:?}", x.code());
    let ctx = |b: BucketId| -> Result<BucketContext, String> {
        Ok(BucketContext {
            bucket: b,
            bucket_generation: BucketGeneration::new(5).ok_or("bucket generation")?,
            pipeline_generation: PipelineGeneration::new(2).ok_or("pipeline generation")?,
            deduplication: Selection::None,
            compression: Selection::None,
            encryption: BucketEncryptionSummary {
                id: ids(BucketEncryptionProfileId::from_bytes([0x0E; 16]), "profile")?,
                mode: EncryptionSummary::None,
                security_domain: ids(SecurityDomainId::from_bytes([0x0C; 16]), "domain")?,
            },
        })
    };
    let record = |b: BucketId, state: BucketState| -> Result<BucketRecord, String> {
        Ok(BucketRecord {
            bucket_id: b.as_bytes().to_vec(),
            name: b"s13".to_vec(),
            owner_principal: vec![0x50; 16],
            created_at_ns: 1,
            versioning: Versioning::Enabled as i32,
            encryption_profile: vec![0x0E; 16],
            pipeline_generation: 2,
            bucket_policy_generation: 7,
            state: state as i32,
            context: ctx(b)?.to_cbe_vec(),
            provider_attachment: Vec::new(),
            folders_ever: false,
            require_whole_sha256: false,
        })
    };
    let stripe0 = |s: &NamespaceScope| {
        PolicyStripeKey {
            scope: StripeScope::Namespace,
            stripe: 0,
        }
        .encode_in(s)
    };
    let record_key = |s: &NamespaceScope, b: BucketId| BucketRecordKey { bucket: b }.encode_in(s);
    put_owned(
        raw,
        &d,
        stripe0(&d).map_err(md)?,
        &PolicyStripe {
            policy_generation: 4,
        },
    )
    .await?;
    put_owned(
        raw,
        &e,
        stripe0(&e).map_err(md)?,
        &PolicyStripe {
            policy_generation: 6,
        },
    )
    .await?;
    // F has a stand-in and no stripe 0, whatever an earlier run on this data root left
    raw_write(raw, stripe0(&f).map_err(md)?, None).await?;
    put_owned(
        raw,
        &d,
        record_key(&d, active).map_err(md)?,
        &record(active, BucketState::Active)?,
    )
    .await?;
    put_owned(
        raw,
        &d,
        record_key(&d, deleting).map_err(md)?,
        &record(deleting, BucketState::Deleting)?,
    )
    .await?;
    // E's correctly stamped record (the encoder builds it only at E's key), planted at D's key
    let e_value = owned_value(
        &e,
        &record_key(&e, planted).map_err(md)?,
        &record(planted, BucketState::Active)?,
    )?;
    raw_write(raw, record_key(&d, planted).map_err(md)?, Some(e_value)).await?;

    let stand = S13StandIns {
        d,
        with_view: [d, e, f],
    };
    let store = S9Store(auth);
    let read = |s: NamespaceScope, b: Option<BucketId>| {
        let (store, stand) = (&store, &stand);
        async move { read_exec_facts(store, stand, &s, b).await }
    };
    // PRESERVE: D's Active bucket, D's view at stripe 0, D's endpoint row
    let got = read(d, Some(active))
        .await
        .map_err(|x| format!("D, Active bucket: {:?}", x.code()))?;
    if got.namespace != Some(s9_view(&d, 4)?) {
        return Err(format!("D's view: {:?}", got.namespace));
    }
    if got.bucket != Some(ctx(active)?) {
        return Err("D's Active bucket did not answer its context".into());
    }
    let row = (
        ids(EndpointId::from_bytes([0x48; 16]), "endpoint")?,
        EndpointGeneration::new(3).ok_or("endpoint generation")?,
    );
    if got.endpoints != vec![row] {
        return Err(format!("D's endpoints: {:?}", got.endpoints));
    }
    // DENY: D's bucket ID asked under E is absent; E's own view answers, and E has no endpoint
    let got = read(e, Some(active))
        .await
        .map_err(|x| format!("E, D's bucket ID: {:?}", x.code()))?;
    if got.bucket.is_some() {
        return Err("E answered D's bucket".into());
    }
    if got.namespace != Some(s9_view(&e, 6)?) {
        return Err(format!("E's view: {:?}", got.namespace));
    }
    if !got.endpoints.is_empty() {
        return Err(format!("E's endpoints: {:?}", got.endpoints));
    }
    // DENY: D's Deleting bucket is not answered, while D's view is
    let got = read(d, Some(deleting))
        .await
        .map_err(|x| format!("D, Deleting bucket: {:?}", x.code()))?;
    if got.bucket.is_some() || got.namespace.is_none() {
        return Err(format!(
            "D, Deleting bucket: bucket {} namespace {}",
            got.bucket.is_some(),
            got.namespace.is_some()
        ));
    }
    // DENY (INV-MD-05): E's record at D's key
    match read(d, Some(planted)).await {
        Err(x) if x.code() == md::MD_OWNERSHIP_MISMATCH => {}
        other => return Err(format!("E's record at D's key: {other:?}")),
    }
    // DENY: F's stand-in with no stripe 0 is malformed state
    match read(f, None).await {
        Err(x) if x.code() == md::MD_VALUE_MALFORMED => {}
        other => return Err(format!("F with no stripe 0: {other:?}")),
    }
    // DENY: G has no stand-in, so no view
    let got = read(g, None)
        .await
        .map_err(|x| format!("G: {:?}", x.code()))?;
    if got.namespace.is_some() {
        return Err("G answered a view with no stand-in".into());
    }
    Ok(())
}

// --- S33 (S4.2 (h) review M1 option (b)): the start-time rewrite of switched-off index definitions on real TiKV ----

/// S33's seeded definitions per namespace: 150 buckets × the two built-in fields, more than two of the writer's
/// 128-key transactions.
#[cfg(all(feature = "bed-config-source", feature = "test-doubles"))]
const S33_BUCKETS: usize = 150;
/// The stored revision and `definition_generation` S33 seeds (so "+ 1" is checked against a value other than 1).
#[cfg(all(feature = "bed-config-source", feature = "test-doubles"))]
const S33_REVISION: u64 = 3;
#[cfg(all(feature = "bed-config-source", feature = "test-doubles"))]
const S33_GENERATION: u64 = 5;

/// S33's rule, storage's start rule for both switches off: a `Ready` built-in definition goes back to `Building`
/// (position cleared, `definition_generation` + 1, watermark kept); anything else is left as it is.
#[cfg(all(feature = "bed-config-source", feature = "test-doubles"))]
fn s33_rule(
    d: &nv_stx_metadata::records::index::IndexDefinition,
) -> Option<nv_stx_metadata::records::index::IndexDefinition> {
    use nv_stx_metadata::records::index::{IndexDefinition, IndexState};
    (d.state == IndexState::Ready as u32).then(|| IndexDefinition {
        state: IndexState::Building as u32,
        backfill_after: Vec::new(),
        definition_generation: d.definition_generation + 1,
        ..d.clone()
    })
}

/// The watermark S33 seeds (and expects back unchanged).
#[cfg(all(feature = "bed-config-source", feature = "test-doubles"))]
fn s33_watermark() -> nv_stx_metadata::records::index::IndexWatermark {
    nv_stx_metadata::records::index::IndexWatermark {
        snapshot_ts: 7,
        frontier: (0..nv_stx_metadata::authority::OUTBOX_PARTITIONS)
            .map(u64::from)
            .collect(),
    }
}

/// Seeds `S33_BUCKETS` × 2 `Ready` built-in definitions in `ns`, each at revision `S33_REVISION` and generation
/// `S33_GENERATION`, raw in one optimistic transaction (as CP-019 stores them); returns their keys in key order.
#[cfg(all(feature = "bed-config-source", feature = "test-doubles"))]
async fn s33_seed(
    raw: &TransactionClient,
    ns: &NamespaceScope,
    tag: u8,
) -> Result<Vec<Vec<u8>>, String> {
    use nv_stx_metadata::authority::IndexDefinitionKey;
    use nv_stx_metadata::records::index::{
        FIELD_CONTENT_TYPE, FIELD_SIZE, IndexDefinition, IndexState,
    };
    let mut rows = Vec::new();
    for _ in 0..S33_BUCKETS {
        let bucket = ids(BucketId::from_bytes(run_bytes(tag)?), "bucket")?;
        for field_id in [FIELD_CONTENT_TYPE, FIELD_SIZE] {
            let d = IndexDefinition {
                definition_generation: S33_GENERATION,
                ..IndexDefinition::builtin(
                    field_id,
                    *bucket.as_bytes(),
                    IndexState::Ready,
                    Some(s33_watermark()),
                )
                .ok_or("a built-in field")?
            };
            let k = IndexDefinitionKey { bucket, field_id }
                .encode_in(ns)
                .map_err(|e| format!("key: {:?}", e.code()))?;
            let v = nv_stx_cp_019_tikv_metadata::record_value::encode_owned_at(
                ns,
                &k,
                &d,
                S33_REVISION,
            )
            .map_err(|e| format!("value: {:?}", e.code()))?;
            rows.push((k, v));
        }
    }
    raw_put_all(raw, rows.clone()).await?;
    let mut keys: Vec<Vec<u8>> = rows.into_iter().map(|(k, _)| k).collect();
    keys.sort();
    Ok(keys)
}

/// Every `(key, value)` of `rows` put raw in one optimistic transaction.
#[cfg(all(feature = "bed-config-source", feature = "test-doubles"))]
async fn raw_put_all(raw: &TransactionClient, rows: Vec<(Vec<u8>, Vec<u8>)>) -> Result<(), String> {
    let mut t = raw
        .begin_with_options(TransactionOptions::new_optimistic().drop_check(CheckLevel::Warn))
        .await
        .map_err(|e| format!("raw begin: {e}"))?;
    for (k, v) in rows {
        if let Err(e) = t.put(k, v).await {
            let _ = t.rollback().await;
            return Err(format!("raw put: {e}"));
        }
    }
    t.commit()
        .await
        .map(|_| ())
        .map_err(|e| format!("raw commit: {e}"))
}

/// The stored `(revision, body)` of each of `keys`, read raw at one fresh timestamp and decoded through
/// nv-stx-metadata's own value codec (its owner check included), independent of the writer under test.
#[cfg(all(feature = "bed-config-source", feature = "test-doubles"))]
async fn s33_read(
    raw: &TransactionClient,
    keys: &[Vec<u8>],
) -> Result<Vec<(u64, nv_stx_metadata::records::index::IndexDefinition)>, String> {
    let ts = raw.current_timestamp().await.map_err(|e| e.to_string())?;
    let mut snap = raw.snapshot(ts, TransactionOptions::new_optimistic().read_only());
    let mut out = Vec::with_capacity(keys.len());
    for k in keys {
        let bytes = snap
            .get(k.clone())
            .await
            .map_err(|e| format!("raw get: {e}"))?
            .ok_or("a seeded definition is gone")?;
        let (kh, _) = validate_key(k).map_err(|e| format!("key: {e}"))?;
        let v = nv_stx_metadata::value::decode_value(&kh, &bytes, &[])
            .map_err(|e| format!("value: {e}"))?;
        let d = <nv_stx_metadata::records::index::IndexDefinition as Record>::decode_body(
            &v.body,
            v.header.schema_version,
        )
        .map_err(|e| format!("body: {:?}", e.code()))?;
        out.push((v.header.record_revision, d));
    }
    Ok(out)
}

/// Whether `(revision, d)` is S33's seeded definition moved back exactly once: `Building`, no position, generation
/// and revision each one past the seed, the watermark unchanged.
#[cfg(all(feature = "bed-config-source", feature = "test-doubles"))]
fn s33_demoted(revision: u64, d: &nv_stx_metadata::records::index::IndexDefinition) -> bool {
    use nv_stx_metadata::records::index::IndexState;
    d.state == IndexState::Building as u32
        && d.backfill_after.is_empty()
        && d.definition_generation == S33_GENERATION + 1
        && revision == S33_REVISION + 1
        && d.watermark.as_ref() == Some(&s33_watermark())
}

/// Whether `(revision, d)` is still S33's seed, untouched.
#[cfg(all(feature = "bed-config-source", feature = "test-doubles"))]
fn s33_untouched(revision: u64, d: &nv_stx_metadata::records::index::IndexDefinition) -> bool {
    use nv_stx_metadata::records::index::IndexState;
    d.state == IndexState::Ready as u32
        && d.definition_generation == S33_GENERATION
        && revision == S33_REVISION
}

/// S33 (S4.2 (h) review M1 option (b); XO, 9 November 2026): `TikvAuthority::bed_rewrite_index_definitions`, storage's
/// start-time pass, on real TiKV. Each case has its own namespace.
/// - (A) ALLOW, multi-transaction: 300 `Ready` definitions (150 buckets × 2 fields; three 128-key transactions) are all
///   moved back to `Building`, position cleared, generation + 1, watermark unchanged, stored revision exactly + 1;
///   the call answers 300.
/// - (D) a second call over the demoted set answers 0 and changes no revision.
/// - (B) DENY, owner check: one row under the namespace's key stamped as another namespace's makes the call refuse
///   `MD_OWNERSHIP_MISMATCH`, and nothing is rewritten (neither that row nor the namespace's own `Ready` rows).
/// - (C) a concurrent writer: another pessimistic transaction holds the lock of a key in the second 128-key batch while
///   the call runs (released after `HOLD`). The call must answer `Err`, or `Ok` only with all 300 moved back; `Ok`
///   with a partial set fails the scenario. Which of the two it did, and how many rows were moved back by then, is
///   printed (`tikv-pd-fit: s33 (C) ...`). A second call after the release completes the set.
#[cfg(all(feature = "bed-config-source", feature = "test-doubles"))]
async fn s33_bed_rewrite_index_definitions(
    auth: &TikvAuthority,
    raw: &TransactionClient,
) -> Result<(), String> {
    const MAX: usize = 8_192;
    const HOLD: Duration = Duration::from_secs(8);
    let total = S33_BUCKETS * 2;

    // (A) more than two batches, all moved back exactly once
    let na = ns_scope(1, 0x33)?;
    let keys = s33_seed(raw, &na, 0x33).await?;
    let n = auth
        .bed_rewrite_index_definitions(&na, MAX, &s33_rule)
        .await
        .map_err(|e| format!("(A) call: {:?}", e.code()))?;
    if n != total {
        return Err(format!("(A) answered {n} rewrites for {total} seeded"));
    }
    let after = s33_read(raw, &keys).await?;
    let bad = after.iter().filter(|(r, d)| !s33_demoted(*r, d)).count();
    if bad != 0 {
        return Err(format!("(A) {bad} of {total} not moved back exactly once"));
    }

    // (D) idempotent: nothing left to rewrite, no revision moves
    let again = auth
        .bed_rewrite_index_definitions(&na, MAX, &s33_rule)
        .await
        .map_err(|e| format!("(D) call: {:?}", e.code()))?;
    if again != 0 {
        return Err(format!("(D) the second call answered {again}"));
    }
    if s33_read(raw, &keys).await? != after {
        return Err("(D) the second call changed a stored definition".into());
    }

    // (B) a foreign-stamped row: refused, nothing rewritten
    let nb = ns_scope(1, 0x34)?;
    let foreign = ns_scope(1, 0x35)?;
    let own = s33_seed(raw, &nb, 0x34).await?;
    let fk = nv_stx_metadata::authority::IndexDefinitionKey {
        bucket: ids(BucketId::from_bytes(run_bytes(0x34)?), "bucket")?,
        field_id: nv_stx_metadata::records::index::FIELD_SIZE,
    };
    let fkey = fk
        .encode_in(&nb)
        .map_err(|e| format!("key: {:?}", e.code()))?;
    let forged = {
        use nv_stx_metadata::records::index::{IndexDefinition, IndexState};
        let d = IndexDefinition::builtin_size(
            *fk.bucket.as_bytes(),
            IndexState::Ready,
            Some(s33_watermark()),
        );
        let mut body = Vec::new();
        d.encode_body(&mut body)
            .map_err(|e| format!("body: {:?}", e.code()))?;
        let header = ValueHeader {
            domain: <IndexDefinition as Record>::DOMAIN,
            family: <IndexDefinition as Record>::FAMILY,
            protection: ValueProtection::None,
            schema_id: <IndexDefinition as Record>::SCHEMA_ID,
            schema_version: <IndexDefinition as Record>::SCHEMA_VERSION,
            flags: 0,
            owner_tenant: *foreign.tenant.as_bytes(),
            owner_namespace: *foreign.namespace.as_bytes(),
            record_revision: S33_REVISION,
            required_caps: Vec::new(),
            ext: Vec::new(),
        };
        // as S6: a correctly stamped value of the foreign namespace (encoded at that namespace's own key, which the
        // codec requires), planted at this namespace's key
        let at_foreign = fk
            .encode_in(&foreign)
            .map_err(|e| format!("key: {:?}", e.code()))?;
        let (kh, _) = validate_key(&at_foreign).map_err(|e| format!("key: {e}"))?;
        encode_value(&kh, &header, &body).map_err(|e| format!("encode value: {e}"))?
    };
    raw_write(raw, fkey.clone(), Some(forged.clone())).await?;
    let deny = auth
        .bed_rewrite_index_definitions(&nb, MAX, &s33_rule)
        .await;
    let stored_forged = {
        let ts = raw.current_timestamp().await.map_err(|e| e.to_string())?;
        let mut snap = raw.snapshot(ts, TransactionOptions::new_optimistic().read_only());
        snap.get(fkey.clone())
            .await
            .map_err(|e| format!("raw get: {e}"))?
    };
    let own_after = s33_read(raw, &own).await?;
    // the plant is removed whatever the DENY showed
    raw_write(raw, fkey, None).await?;
    match deny {
        Err(e) if e.code() == md::MD_OWNERSHIP_MISMATCH => {}
        other => {
            return Err(format!(
                "(B) a foreign-stamped row answered {:?}",
                other.map_err(|e| e.code())
            ));
        }
    }
    if stored_forged.as_deref() != Some(forged.as_slice()) {
        return Err("(B) the foreign-stamped row was rewritten".into());
    }
    let touched = own_after
        .iter()
        .filter(|(r, d)| !s33_untouched(*r, d))
        .count();
    if touched != 0 {
        return Err(format!(
            "(B) {touched} of the namespace's own rows were rewritten"
        ));
    }

    // (C) a lock held on a key of the second batch while the call runs
    let nc = ns_scope(1, 0x36)?;
    let keys = s33_seed(raw, &nc, 0x36).await?;
    let held = keys
        .get(nv_stx_cp_019_tikv_metadata::authority::START_REWRITE_BATCH + 72)
        .cloned()
        .ok_or("(C) fewer keys than two batches")?;
    let mut holder = raw
        .begin_with_options(TransactionOptions::new_pessimistic().drop_check(CheckLevel::Warn))
        .await
        .map_err(|e| format!("(C) holder begin: {e}"))?;
    holder
        .get_for_update(held)
        .await
        .map_err(|e| format!("(C) holder lock: {e}"))?;
    let t0 = Instant::now();
    let (call, took) = {
        let call = async {
            let r = auth
                .bed_rewrite_index_definitions(&nc, MAX, &s33_rule)
                .await;
            (r, t0.elapsed())
        };
        let release = async {
            tokio::time::sleep(HOLD).await;
            let _ = holder.rollback().await;
        };
        let ((r, took), ()) = tokio::join!(call, release);
        (r, took)
    };
    let mid = s33_read(raw, &keys).await?;
    let moved = mid.iter().filter(|(r, d)| s33_demoted(*r, d)).count();
    let left = mid.iter().filter(|(r, d)| s33_untouched(*r, d)).count();
    let behaviour = match &call {
        Ok(n) => format!("Ok({n}) after {} ms", took.as_millis()),
        Err(e) => format!("Err({:?}) after {} ms", e.code(), took.as_millis()),
    };
    eprintln!(
        "tikv-pd-fit: s33 (C) lock held {} s on key {} of {total}: the call answered {behaviour}; {moved} moved back, {left} untouched",
        HOLD.as_secs(),
        nv_stx_cp_019_tikv_metadata::authority::START_REWRITE_BATCH + 72
    );
    if moved + left != total {
        return Err(format!(
            "(C) {} rows neither moved back exactly once nor untouched",
            total - moved - left
        ));
    }
    match call {
        Ok(n) if n == total && moved == total => {}
        Ok(n) => {
            return Err(format!(
                "(C) Ok({n}) with {moved} of {total} moved back: a partial pass answered Ok"
            ));
        }
        Err(_) => {}
    }
    // after the release the next start completes the set
    auth.bed_rewrite_index_definitions(&nc, MAX, &s33_rule)
        .await
        .map_err(|e| format!("(C) the call after the release: {:?}", e.code()))?;
    let done = s33_read(raw, &keys).await?;
    let bad = done.iter().filter(|(r, d)| !s33_demoted(*r, d)).count();
    if bad != 0 {
        return Err(format!(
            "(C) after the release {bad} of {total} not moved back exactly once"
        ));
    }
    Ok(())
}

// --- S34 (S4.2 (h)): the built-in size index served through the broker search on real TiKV ----------------------------

/// S34's bucket owner: an Active member of S34's namespace.
#[cfg(feature = "test-doubles")]
const S34_OWNER: u8 = 0x5A;
/// An Active member of S34's namespace whom the bucket policy lets list and read, except under `secret/`.
#[cfg(feature = "test-doubles")]
const S34_READER: u8 = 0x5D;
/// S34's bucket policy, as [`S34Evaluator`] reads it from the snapshot (the (f) recheck test's policy): members may list
/// the bucket and read its objects; `s3:GetObject` under `secret/` is denied to anyone but the owner.
#[cfg(feature = "test-doubles")]
const S34_POLICY: &[u8] = b"members-read;deny-get:secret/";
#[cfg(feature = "test-doubles")]
const MIB: u64 = 1 << 20;
/// The range of checks 1-5: 1 MiB ..= 64 MiB, inclusive at both ends.
#[cfg(feature = "test-doubles")]
const S34_RANGE: (u64, u64) = (MIB, 64 * MIB);
/// The content type only the `secret/` objects in the range carry.
#[cfg(feature = "test-doubles")]
const S34_SECRET_TYPE: &str = "application/x-secret";
/// S34's objects, published for real: (key, logical size, content type). Five share 1 MiB (four readable, one secret);
/// `c/below` and `c/above` sit one byte outside each bound; `d/overwrite` is overwritten with another size (check 4)
/// and `d/delete` deleted (check 5).
#[cfg(feature = "test-doubles")]
const S34_OBJECTS: &[(&str, u64, &str)] = &[
    ("a/zero", 0, "text/plain"),
    ("a/one", 1, "text/plain"),
    ("b/k1", MIB, "application/octet-stream"),
    ("b/k2", MIB, "application/octet-stream"),
    ("b/k3", MIB, "application/octet-stream"),
    ("b/k4", MIB, "application/octet-stream"),
    ("c/below", MIB - 1, "application/octet-stream"),
    ("c/mid", 4 * MIB, "application/octet-stream"),
    ("c/max", 64 * MIB, "video/mp4"),
    ("c/above", 64 * MIB + 1, "video/mp4"),
    ("d/delete", 3 * MIB, "application/pdf"),
    ("d/overwrite", 2_048, "text/plain"),
    ("secret/1", MIB, S34_SECRET_TYPE),
    ("secret/2", 2 * MIB, S34_SECRET_TYPE),
    ("secret/3", 64 * MIB, "video/mp4"),
];
/// The commit time S34's publications carry (a hit's `last_modified_ms` is derived from it).
#[cfg(feature = "test-doubles")]
const S34_TIME_NS: i64 = 1_762_000_000_123_456_789;
/// The standalone marker key of an index commit, as storage's index consumer writes it.
#[cfg(feature = "test-doubles")]
const S34_INDEX_MARKER_KEY: &[u8] = b"content-type-index-feed";

/// A stand-in for the namespace's selected authorization provider (no CP-018 instance can be admitted in a CP-019
/// test target), reading [`S34_POLICY`] from the snapshot's bucket policy document exactly as the (f) recheck unit test's
/// evaluator does. Everything else is the owner-only decision.
#[cfg(feature = "test-doubles")]
struct S34Evaluator;

#[cfg(feature = "test-doubles")]
impl nv_stx_auth::decision::AuthorizationEvaluator for S34Evaluator {
    fn identity(&self) -> nv_stx_auth::decision::EvaluatorIdentity {
        nv_stx_auth::decision::EvaluatorIdentity {
            name: "tikv-pd-fit.s34.bucket-policy".into(),
            generation: 1,
        }
    }

    fn evaluate(
        &self,
        r: &nv_stx_auth::decision::AuthzRequest,
        s: &nv_stx_auth::decision::PolicySnapshot,
    ) -> Result<nv_stx_auth::decision::AuthzDecision, nv_stx_auth::decision::AuthzError> {
        use nv_stx_auth::decision::{AuthzTarget, DecisionEffect, DenyReason, OwnerOnlyEvaluator};
        let mut d = OwnerOnlyEvaluator.evaluate(r, s)?;
        let doc = s
            .bucket_policy
            .as_ref()
            .map_or(&[][..], |(_, d)| d.as_slice());
        if d.effect != DecisionEffect::Deny(DenyReason::NotOwner)
            || !doc.starts_with(b"members-read;")
        {
            return Ok(d);
        }
        let denied = doc
            .split(|b| *b == b';')
            .find_map(|part| part.strip_prefix(b"deny-get:"));
        d.effect = match (&r.target, r.action.as_str()) {
            (AuthzTarget::Bucket(_), "s3:ListBucket") => DecisionEffect::Allow,
            (AuthzTarget::Object(_, k), "s3:GetObject")
                if denied.is_some_and(|p| k.as_bytes().starts_with(p)) =>
            {
                DecisionEffect::Deny(DenyReason::NotOwner)
            }
            (AuthzTarget::Object(_, _), "s3:GetObject") => DecisionEffect::Allow,
            _ => d.effect,
        };
        Ok(d)
    }
}

/// S34's guard stand-ins (OD-MD-29): [`S34_OWNER`] and [`S34_READER`] are Active local users homed in the namespace's
/// tenant (mirror generation 3), the tenant mirror is at 2, and the namespace's authority view (S9's, so stripe 0 is
/// the only stored input) selects a provider, which the adapter resolves to [`S34Evaluator`].
#[cfg(feature = "test-doubles")]
struct S34StandIns {
    ns: NamespaceScope,
}

#[cfg(feature = "test-doubles")]
impl S34StandIns {
    fn member(&self, s: &NamespaceScope, p: &PrincipalId) -> bool {
        *s == self.ns && (p.as_bytes() == &[S34_OWNER; 16] || p.as_bytes() == &[S34_READER; 16])
    }
}

// the one out-of-crate implementer, through the test-doubles door (SEAM-03 INV-MD-61 OD-MD-29)
#[cfg(feature = "test-doubles")]
impl GuardStandInsSeal for S34StandIns {}

#[cfg(feature = "test-doubles")]
impl GuardStandIns for S34StandIns {
    fn principal_mirror(&self, s: &NamespaceScope, p: &PrincipalId) -> Option<NonZeroU64> {
        self.member(s, p)
            .then_some(NonZeroU64::MIN.saturating_add(2))
    }
    fn principal_facts(&self, s: &NamespaceScope, p: &PrincipalId) -> Option<FencedFacts> {
        self.member(s, p).then_some(FencedFacts {
            facts: PrincipalFacts {
                kind: PrincipalKind::LocalUser,
                home: PrincipalHome::Tenant(self.ns.tenant),
                membership: MembershipFact::Active,
            },
            mirror_generation: NonZeroU64::MIN.saturating_add(2),
        })
    }
    fn tenant_mirror(&self, s: &NamespaceScope) -> Option<NonZeroU64> {
        (*s == self.ns).then_some(NonZeroU64::MIN.saturating_add(1))
    }
    fn namespace_owner(&self, _: &NamespaceScope) -> Option<PrincipalId> {
        None
    }
    fn namespace_authority(&self, s: &NamespaceScope) -> Option<NamespaceAuthorityStandIn> {
        if *s != self.ns {
            return None;
        }
        let mut v = s9_stand_in(s)?;
        v.authz_selection = Selection::Selected(nv_stx_types::ProviderRef {
            package: nv_stx_types::id::PackageId::from_bytes([0x21; 16]).ok()?,
            release: nv_stx_types::id::ReleaseId::from_bytes([0x22; 16]).ok()?,
            release_digest: nv_stx_types::ArtifactDigest::from_cbe([0x23; 32]),
        });
        Some(v)
    }
}

/// S34's token ring: one Active key, so the search seals and opens its kind-6 cursors.
#[cfg(feature = "test-doubles")]
struct S34Ring(zeroize::Zeroizing<[u8; 32]>);

#[cfg(feature = "test-doubles")]
impl nv_stx_cp_019_tikv_metadata::token_seal::TokenRootRing for S34Ring {
    fn key(&self, id: u32) -> Option<nv_stx_cp_019_tikv_metadata::token_seal::RingKey<'_>> {
        (id == 1).then_some(nv_stx_cp_019_tikv_metadata::token_seal::RingKey {
            secret: &self.0,
            state: nv_stx_cp_019_tikv_metadata::token_seal::RingKeyState::Active,
            not_after_ms: u64::MAX,
        })
    }
    fn active(&self) -> Option<u32> {
        Some(1)
    }
}

/// S34's trusted time (a cursor's expiry is on it).
#[cfg(feature = "test-doubles")]
struct S34Clock;

#[cfg(feature = "test-doubles")]
impl nv_stx_auth::s3cred::Clock for S34Clock {
    fn now_ms(&self) -> Option<u64> {
        Some(1_800_000_000_000)
    }
}

/// The adapter S34 drives: the run's `TikvAuthority` as the store, S34's stand-ins, ring and clock.
#[cfg(feature = "test-doubles")]
type S34Adapter<'a> =
    LbAdapter<S9Endpoints, S9Assigned, S9Store<'a>, S34StandIns, (), S34Clock, S34Ring, ()>;

/// One page as `(size, key)` pairs, in the order answered.
#[cfg(feature = "test-doubles")]
type S34Hits = Vec<(u64, String)>;

/// One size-range search through the broker's serve path, built the way nv-stx-agent's `POST /v1/search` builds it
/// (`nv_stx_metadata::broker::BrokerRequest`, empty prefix): principal `who`, `range` inclusive, `page` hits, from
/// `cursor`; `want` adds the count and the `content_type` facet. The answer bytes are decoded as the agent decodes them:
/// a page, or the refusal code.
#[cfg(feature = "test-doubles")]
#[allow(clippy::too_many_arguments)]
async fn s34_ask(
    ad: &S34Adapter<'_>,
    ns: NamespaceScope,
    who: u8,
    bucket: &str,
    range: (Option<u64>, Option<u64>),
    page: u16,
    cursor: Option<Vec<u8>>,
    want: bool,
) -> Result<Result<nv_stx_metadata::broker::SearchPage, ErrorCode>, String> {
    use nv_stx_metadata::broker::{
        self, BrokerAnswer, BrokerOp, BrokerRequest, SearchKeyPrefix, SizeRange,
    };
    let req = BrokerRequest {
        principal: ids(PrincipalId::from_bytes([who; 16]), "principal")?,
        scope: ns,
        trace: None,
        op: BrokerOp::Search(SearchKeyPrefix {
            bucket: ids(nv_stx_types::name::BucketName::new(bucket), "bucket name")?,
            key_prefix: Vec::new(),
            page_size: NonZeroU16::new(page).ok_or("page size")?,
            cursor,
            content_type: None,
            want_count: want,
            facets: if want {
                vec!["content_type".to_owned()]
            } else {
                Vec::new()
            },
            size_range: Some(SizeRange {
                min: range.0,
                max: range.1,
            }),
        }),
    };
    let body = broker::encode_request(&req).map_err(|e| format!("request: {e:?}"))?;
    let answer = ad.serve_broker(ServiceRole::Agent, &body).await;
    match broker::decode_answer(&answer).map_err(|e| format!("answer: {e:?}"))? {
        BrokerAnswer::Page(p) => Ok(Ok(p)),
        BrokerAnswer::Refused(c) => Ok(Err(c)),
        BrokerAnswer::Indexes(_) => Err("answer: an index list answering a search".to_owned()),
        BrokerAnswer::Counts(_) => Err("answer: version counts answering a search".to_owned()),
        BrokerAnswer::Health(_) => Err("answer: a meta-health view answering a search".to_owned()),
        BrokerAnswer::Roll(_) => Err("answer: a roll state answering a search".to_owned()),
    }
}

/// [`s34_ask`] that must answer a page.
#[cfg(feature = "test-doubles")]
#[allow(clippy::too_many_arguments)]
async fn s34_page(
    ad: &S34Adapter<'_>,
    ns: NamespaceScope,
    who: u8,
    bucket: &str,
    range: (Option<u64>, Option<u64>),
    page: u16,
    cursor: Option<Vec<u8>>,
    want: bool,
    step: &str,
) -> Result<nv_stx_metadata::broker::SearchPage, String> {
    let p = s34_ask(ad, ns, who, bucket, range, page, cursor, want)
        .await?
        .map_err(|c| format!("{step}: refused {c:?}"))?;
    if p.watermark.is_none() {
        return Err(format!("{step}: a size page without its index watermark"));
    }
    Ok(p)
}

#[cfg(feature = "test-doubles")]
fn s34_hits(p: &nv_stx_metadata::broker::SearchPage) -> S34Hits {
    p.hits
        .iter()
        .map(|h| {
            (
                h.logical_length,
                String::from_utf8_lossy(&h.key).into_owned(),
            )
        })
        .collect()
}

/// What one page counted past its hits: the count `(value, exact)`, the `content_type` facet as `(value, count)`
/// sorted by value, and the facet's `exact`.
#[cfg(feature = "test-doubles")]
struct S34Window {
    count: (u64, bool),
    facet: Vec<(String, u64)>,
    facet_exact: bool,
}

#[cfg(feature = "test-doubles")]
fn s34_window(p: &nv_stx_metadata::broker::SearchPage) -> Result<S34Window, String> {
    let c = p.count.ok_or("no count")?;
    let f = p.facets.first().ok_or("no facet")?;
    let mut facet: Vec<(String, u64)> = f
        .values
        .iter()
        .map(|x| (String::from_utf8_lossy(&x.value).into_owned(), x.count))
        .collect();
    facet.sort();
    Ok(S34Window {
        count: (c.value, c.exact),
        facet,
        facet_exact: f.exact,
    })
}

/// Every page of one size-range search, first to last, following `next`.
#[cfg(feature = "test-doubles")]
async fn s34_walk(
    ad: &S34Adapter<'_>,
    ns: NamespaceScope,
    who: u8,
    bucket: &str,
    range: (u64, u64),
    page: u16,
) -> Result<Vec<S34Hits>, String> {
    let mut pages = Vec::new();
    let mut cursor = None;
    loop {
        let p = s34_page(
            ad,
            ns,
            who,
            bucket,
            (Some(range.0), Some(range.1)),
            page,
            cursor,
            false,
            &format!("walk page {}", pages.len() + 1),
        )
        .await?;
        pages.push(s34_hits(&p));
        match p.next {
            Some(n) => cursor = Some(n),
            None => return Ok(pages),
        }
        if pages.len() > 64 {
            return Err("the walk did not end".into());
        }
    }
}

/// Check 2's verdict on one walk: the pages' union is `want` exactly (so in order, no duplicate and no gap), every
/// page but the last holds `page` hits, and at least one page boundary falls inside one size. Answers the page sizes.
#[cfg(feature = "test-doubles")]
fn s34_check_walk(
    pages: &[S34Hits],
    want: &[(u64, String)],
    page: usize,
    who: &str,
) -> Result<Vec<usize>, String> {
    let sizes: Vec<usize> = pages.iter().map(Vec::len).collect();
    let union: S34Hits = pages.iter().flatten().cloned().collect();
    if union != want {
        return Err(format!(
            "(2) {who}: the pages' union {union:?} is not {want:?}"
        ));
    }
    if let Some((_, full)) = sizes.split_last()
        && full.iter().any(|n| *n != page)
    {
        return Err(format!(
            "(2) {who}: page sizes {sizes:?} at page size {page}"
        ));
    }
    let inside = pages.windows(2).any(|w| match (w[0].last(), w[1].first()) {
        (Some(a), Some(b)) => a.0 == b.0,
        _ => false,
    });
    if !inside {
        return Err(format!(
            "(2) {who}: no page boundary fell inside one size (page sizes {sizes:?})"
        ));
    }
    Ok(sizes)
}

/// The expected hits of `objects` in `[min, max]`, ascending by (size, key); `reader` leaves out `secret/`.
#[cfg(feature = "test-doubles")]
fn s34_expected(objects: &[(String, u64, String)], range: (u64, u64), reader: bool) -> S34Hits {
    let mut v: S34Hits = objects
        .iter()
        .filter(|(k, s, _)| *s >= range.0 && *s <= range.1 && !(reader && k.starts_with("secret/")))
        .map(|(k, s, _)| (*s, k.clone()))
        .collect();
    v.sort();
    v
}

/// The expected `content_type` facet of [`s34_expected`]'s hits, sorted by value.
#[cfg(feature = "test-doubles")]
fn s34_expected_facet(
    objects: &[(String, u64, String)],
    range: (u64, u64),
    reader: bool,
) -> Vec<(String, u64)> {
    let mut m = std::collections::BTreeMap::<String, u64>::new();
    for (k, s, ct) in objects {
        if *s >= range.0 && *s <= range.1 && !(reader && k.starts_with("secret/")) {
            *m.entry(ct.clone()).or_default() += 1;
        }
    }
    m.into_iter().collect()
}

/// The standalone marker of one index commit (an index commit publishes no object), as storage's consumer writes it.
#[cfg(feature = "test-doubles")]
fn s34_index_marker(bucket: BucketId) -> Result<MarkerPut, String> {
    MarkerPut::standalone(PublicationMarker {
        commit_id: run_bytes(0x5E)?.to_vec(),
        outcome: MarkerOutcome::Committed as i32,
        bucket_id: bucket.as_bytes().to_vec(),
        key: S34_INDEX_MARKER_KEY.to_vec(),
        generation: run_bytes(0x5F)?.to_vec(),
        expires_after_ns: 0,
    })
    .map_err(|e| format!("index marker: {:?}", e.code()))
}

/// One real publication of `k` at `size` through `TikvAuthority`, a storage PUT's metadata write set: the head locked,
/// then the version (with its size and content type), its order row, its release row and the head at the next
/// revision naming it, committed with the object's marker. No payload: sizes are metadata only.
#[cfg(feature = "test-doubles")]
#[allow(clippy::too_many_arguments)]
async fn s34_publish(
    auth: &TikvAuthority,
    s: &MetadataScope,
    bucket: BucketId,
    k: &str,
    size: u64,
    content_type: &str,
    g: &InternalGenerationId,
) -> Result<(), String> {
    use nv_stx_metadata::authority::{ObjectVersionOrderKey, VersionReleaseRowKey};
    use nv_stx_metadata::records::publication::{ObjectVersionOrder, VersionReleaseRow};
    let commit = run_bytes(0xC4)?;
    let mut t = auth
        .begin(s, TxnOptions::publication(s.deadline()))
        .await
        .map_err(|e| format!("{k}: begin: {:?}", e.code()))?;
    let staged = async {
        let ok = || key(k).map_err(|_| md_malformed());
        let hk = ObjectHeadKey { bucket, key: ok()? };
        let cur = t.get_for_update::<ObjectHead>(&hk).await?;
        let seq = cur.as_ref().map_or(1, |h| h.record.last_version_seq + 1);
        let base = cur.as_ref().map(|h| h.revision);
        let mut v = version(g, seq, &commit);
        v.logical_length = size;
        v.content_type = content_type.as_bytes().to_vec();
        v.committed_at_ns = S34_TIME_NS;
        v.etag = b"\"s34\"".to_vec();
        let mut h = head(g, seq, base.map_or(1, |r| r + 1), &commit);
        h.summary = Some(HeadSummary {
            logical_length: size,
            etag: b"\"s34\"".to_vec(),
            last_modified_ns: S34_TIME_NS,
            storage_class: 0,
            tso_ordered: false,
        });
        t.put(
            &ObjectVersionKey {
                bucket,
                key: ok()?,
                generation: *g,
            },
            &v,
        )?;
        t.put(
            &ObjectVersionOrderKey {
                bucket,
                key: ok()?,
                version_seq: seq,
            },
            &ObjectVersionOrder {
                generation: g.as_bytes().to_vec(),
                kind: EntryKind::Object as i32,
            },
        )?;
        t.put(
            &VersionReleaseRowKey {
                bucket,
                key: ok()?,
                generation: *g,
            },
            &VersionReleaseRow {
                release_state: 1,
                required_receipts: vec![],
                binding_set_generation: 1,
                changed_at_ns: 1,
            },
        )?;
        t.put_if_revision(&hk, &h, base)
    }
    .await;
    if let Err(e) = staged {
        let _ = t.rollback().await;
        return Err(format!("{k}: stage: {:?}", e.code()));
    }
    step_ok(
        t.commit(Some(marker_s(&commit, bucket, k, g)?)).await,
        &format!("{k}: commit"),
    )
}

/// One real DELETE of `k`'s current version `g` through `TikvAuthority`, the write set of nv-stx-object-io's
/// `pipeline::delete::delete_current` (which needs a kernel-minted `RequestContext`, so it cannot run here): the head
/// locked and checked to name `g`, the version locked, the head rewritten with no current version at the next revision,
/// the version, its order row and its release row deleted, committed with the DELETE's object marker. Answers the
/// removed version (its size and content type, which the `object.version-deleted` event carries).
#[cfg(feature = "test-doubles")]
async fn s34_delete(
    auth: &TikvAuthority,
    s: &MetadataScope,
    bucket: BucketId,
    k: &str,
    g: &InternalGenerationId,
) -> Result<ObjectVersion, String> {
    use nv_stx_metadata::authority::{ObjectVersionOrderKey, VersionReleaseRowKey};
    use nv_stx_metadata::records::publication::{ObjectVersionOrder, VersionReleaseRow};
    let commit = ids(CommitId::from_bytes(run_bytes(0xD4)?), "commit")?;
    let mut t = auth
        .begin(s, TxnOptions::publication(s.deadline()))
        .await
        .map_err(|e| format!("{k}: begin: {:?}", e.code()))?;
    let staged = async {
        let ok = || key(k).map_err(|_| md_malformed());
        let hk = ObjectHeadKey { bucket, key: ok()? };
        let h = t
            .get_for_update::<ObjectHead>(&hk)
            .await?
            .ok_or_else(md_malformed)?;
        if h.record.current != g.as_bytes().as_slice() {
            return Err(md_malformed());
        }
        let vk = ObjectVersionKey {
            bucket,
            key: ok()?,
            generation: *g,
        };
        let v = t
            .get_for_update::<ObjectVersion>(&vk)
            .await?
            .ok_or_else(md_malformed)?;
        let emptied = ObjectHead {
            current: Vec::new(),
            current_kind: 0,
            last_version_seq: h.record.last_version_seq,
            null_version: Vec::new(),
            manifest_root: None,
            summary: None,
            head_revision: h.revision + 1,
            last_commit_id: commit.as_bytes().to_vec(),
            payload_inline: false,
            cleared_at_tso: 0,
        };
        t.put_if_revision(&hk, &emptied, Some(h.revision))?;
        t.delete::<ObjectVersion>(&vk)?;
        t.delete::<ObjectVersionOrder>(&ObjectVersionOrderKey {
            bucket,
            key: ok()?,
            version_seq: v.record.version_seq,
        })?;
        t.delete::<VersionReleaseRow>(&VersionReleaseRowKey {
            bucket,
            key: ok()?,
            generation: *g,
        })?;
        Ok(v.record)
    }
    .await;
    let removed = match staged {
        Ok(v) => v,
        Err(e) => {
            let _ = t.rollback().await;
            return Err(format!("{k}: delete stage: {:?}", e.code()));
        }
    };
    let marker = MarkerPut::object_of(
        bucket,
        key(k)?,
        commit,
        PublicationMarker {
            commit_id: Vec::new(),
            outcome: MarkerOutcome::Committed as i32,
            bucket_id: Vec::new(),
            key: Vec::new(),
            generation: g.as_bytes().to_vec(),
            expires_after_ns: 0,
        },
    );
    step_ok(t.commit(Some(marker)).await, &format!("{k}: delete commit"))?;
    Ok(removed)
}

/// Storage's index consumer's first sight of the bucket (`index_feed::write_page`): the built-in `size` definition
/// locked and, absent, put `Building` (`IndexDefinition::builtin`) with the page's watermark, committed with the
/// standalone index marker.
#[cfg(feature = "test-doubles")]
async fn s34_define_building(
    auth: &TikvAuthority,
    s: &MetadataScope,
    bucket: BucketId,
) -> Result<(), String> {
    use nv_stx_metadata::authority::{IndexDefinitionKey, OUTBOX_PARTITIONS};
    use nv_stx_metadata::records::index::{
        FIELD_SIZE, IndexDefinition, IndexState, IndexWatermark,
    };
    let mut t = auth
        .begin(s, TxnOptions::publication(s.deadline()))
        .await
        .map_err(|e| format!("define: begin: {:?}", e.code()))?;
    let staged = async {
        let dk = IndexDefinitionKey {
            bucket,
            field_id: FIELD_SIZE,
        };
        let cur = t.get_for_update::<IndexDefinition>(&dk).await?;
        let def = IndexDefinition {
            watermark: Some(IndexWatermark {
                snapshot_ts: t.start_ts(),
                frontier: vec![0; usize::from(OUTBOX_PARTITIONS)],
            }),
            ..IndexDefinition::builtin(FIELD_SIZE, *bucket.as_bytes(), IndexState::Building, None)
                .ok_or_else(md_malformed)?
        };
        t.put_if_revision(&dk, &def, cur.map(|c| c.revision))
    }
    .await;
    if let Err(e) = staged {
        let _ = t.rollback().await;
        return Err(format!("define: stage: {:?}", e.code()));
    }
    step_ok(
        t.commit(Some(s34_index_marker(bucket)?)).await,
        "define: commit",
    )
}

/// Storage's backfill (`index_feed::backfill_page`, one page: the bucket holds fewer heads than its page) of the size
/// field, through the same `GuardedTxn` calls: a read transaction (rolled back) reads the `Building` definition, the
/// bucket's heads (`heads_after`) and each listable head's current ObjectVersion, whose logical length gives its
/// IndexEntry key (`entries_of`'s size rule); a write transaction re-reads the definition locked, checks it did not
/// move, puts it `Ready` (`definition_generation` + 1, position cleared, watermark kept) with the entries, and commits
/// with the standalone index marker. Answers the number of entries put.
#[cfg(feature = "test-doubles")]
async fn s34_backfill(
    auth: &TikvAuthority,
    s: &MetadataScope,
    bucket: BucketId,
) -> Result<usize, String> {
    use nv_stx_metadata::authority::{IndexDefinitionKey, IndexEntryKey};
    use nv_stx_metadata::key::IndexValue;
    use nv_stx_metadata::records::index::{FIELD_SIZE, IndexDefinition, IndexEntry, IndexState};
    let dk = IndexDefinitionKey {
        bucket,
        field_id: FIELD_SIZE,
    };
    let mut t = auth
        .begin(s, TxnOptions::publication(s.deadline()))
        .await
        .map_err(|e| format!("backfill read: begin: {:?}", e.code()))?;
    let read = async {
        let d = t
            .get::<IndexDefinition>(&dk)
            .await?
            .filter(|d| d.record.state == IndexState::Building as u32)
            .ok_or_else(md_malformed)?;
        let heads = t.heads_after(bucket, None, 100).await?;
        let mut entries = Vec::new();
        for (hk, head) in &heads {
            if head.current_kind != EntryKind::Object as i32 {
                continue;
            }
            let g = <[u8; 16]>::try_from(head.current.as_slice())
                .ok()
                .and_then(|g| InternalGenerationId::from_bytes(g).ok())
                .ok_or_else(md_malformed)?;
            let Some(v) = t
                .get::<ObjectVersion>(&ObjectVersionKey {
                    bucket,
                    key: hk.key.clone(),
                    generation: g,
                })
                .await?
            else {
                continue;
            };
            entries.push(IndexEntryKey {
                bucket,
                field_id: FIELD_SIZE,
                value: IndexValue::U64(v.record.logical_length),
                key: hk.key.clone(),
                generation: g,
            });
        }
        Ok::<_, MdError>((d.record, entries, heads.len()))
    }
    .await;
    let _ = t.rollback().await;
    let (seen, entries, heads) = read.map_err(|e| format!("backfill read: {:?}", e.code()))?;
    if heads >= 100 {
        return Err(format!("backfill: {heads} heads, more than one page"));
    }
    let mut t = auth
        .begin(s, TxnOptions::publication(s.deadline()))
        .await
        .map_err(|e| format!("backfill write: begin: {:?}", e.code()))?;
    let written = async {
        let d = t
            .get_for_update::<IndexDefinition>(&dk)
            .await?
            .ok_or_else(md_malformed)?;
        if d.record.state != IndexState::Building as u32
            || d.record.definition_generation != seen.definition_generation
            || d.record.watermark.is_none()
        {
            return Err(md_malformed());
        }
        let ready = IndexDefinition {
            state: IndexState::Ready as u32,
            definition_generation: d.record.definition_generation + 1,
            backfill_after: Vec::new(),
            ..d.record
        };
        t.put_if_revision(&dk, &ready, Some(d.revision))?;
        for e in &entries {
            t.put(e, &IndexEntry {})?;
        }
        Ok::<_, MdError>(())
    }
    .await;
    if let Err(e) = written {
        let _ = t.rollback().await;
        return Err(format!("backfill write: stage: {:?}", e.code()));
    }
    step_ok(
        t.commit(Some(s34_index_marker(bucket)?)).await,
        "backfill write: commit",
    )?;
    Ok(entries.len())
}

/// One page of storage's index consumer (`index_feed::write_page`) for this bucket's size field: the definition locked
/// and its watermark moved to this transaction's start timestamp, `puts` put (an `object.committed` version's entries)
/// and `deletes` deleted (an `object.version-deleted` version's entries of both built-in fields, `entry_keys` over
/// `IndexFields::ALL`; an absent one is a no-op), committed with the standalone index marker.
#[cfg(feature = "test-doubles")]
async fn s34_consume(
    auth: &TikvAuthority,
    s: &MetadataScope,
    bucket: BucketId,
    puts: &[nv_stx_metadata::authority::IndexEntryKey],
    deletes: &[nv_stx_metadata::authority::IndexEntryKey],
) -> Result<(), String> {
    use nv_stx_metadata::authority::IndexDefinitionKey;
    use nv_stx_metadata::records::index::{FIELD_SIZE, IndexDefinition, IndexEntry};
    let mut t = auth
        .begin(s, TxnOptions::publication(s.deadline()))
        .await
        .map_err(|e| format!("consume: begin: {:?}", e.code()))?;
    let staged = async {
        let dk = IndexDefinitionKey {
            bucket,
            field_id: FIELD_SIZE,
        };
        let d = t
            .get_for_update::<IndexDefinition>(&dk)
            .await?
            .ok_or_else(md_malformed)?;
        let mut def = d.record;
        if let Some(w) = def.watermark.as_mut() {
            w.snapshot_ts = t.start_ts();
        }
        t.put_if_revision(&dk, &def, Some(d.revision))?;
        for k in puts {
            t.put(k, &IndexEntry {})?;
        }
        for k in deletes {
            t.delete::<IndexEntry>(k)?;
        }
        Ok::<_, MdError>(())
    }
    .await;
    if let Err(e) = staged {
        let _ = t.rollback().await;
        return Err(format!("consume: stage: {:?}", e.code()));
    }
    step_ok(
        t.commit(Some(s34_index_marker(bucket)?)).await,
        "consume: commit",
    )
}

/// Whether the store holds `k`, read raw at one fresh timestamp (independent of the adapter under test). In every
/// feature set: the S6.28 step 2 layout scenario uses it too.
async fn s34_raw_has(raw: &TransactionClient, k: Vec<u8>) -> Result<bool, String> {
    let ts = raw.current_timestamp().await.map_err(|e| e.to_string())?;
    let mut snap = raw.snapshot(ts, TransactionOptions::new_optimistic().read_only());
    snap.get(k)
        .await
        .map(|v| v.is_some())
        .map_err(|e| format!("raw get: {e}"))
}

/// S34 (S4.2 (h); XO, 9 November 2026): the built-in `size` index served on real TiKV through the broker search's own
/// serve path (`LbAdapter::serve_broker`, broker op `0x0026`: admission, the indexed query and the per-hit
/// `s3:GetObject` recheck), with the request built as nv-stx-agent's `POST /v1/search` builds it. Its own namespace
/// (`0x37`) and a bucket drawn for the run. Objects are published and one deleted through `TikvAuthority` for real; the
/// size definition and its IndexEntry rows are written through `TikvAuthority` transactions by storage's index
/// consumer and backfill steps, with the same nv-stx-metadata builders (storage's `index_feed` cannot be linked here).
/// 1. Mixed sizes (0 B, 1 B, 1 MiB - 1, five at 1 MiB, ..., 64 MiB, 64 MiB + 1): no definition and a `Building` one
///    both answer `MD_INDEX_NOT_READY`; once `Ready`, `[1 MiB, 64 MiB]` answers exactly the expected (size, key) set in
///    ascending (size, key) order, both bounds inclusive and the objects one byte outside each absent; `[0, 1]` answers
///    the 0-byte and the 1-byte object.
/// 2. Paging: the owner at page size 2 and the reader at 3 (both below the 1 MiB group): following `next` to the end,
///    the union is the full expected list, no duplicate, no gap, in order, and a page boundary falls inside one size.
/// 3. Authz DENY + ALLOW: the reader, denied `s3:GetObject` under `secret/` by the bucket policy, gets no `secret/`
///    hit, count or facet contribution (the value only secrets carry is absent); the owner gets them all.
/// 4. Overwrite: `d/overwrite` republished at another size with its old entry left in place: the old size is never a
///    hit; the new size is a hit only once the consumer has put its entry.
/// 5. DELETE: `d/delete` deleted for real: (a) with its entry still stored, the search does not return it; (b) the
///    consumer's removal deletes the entry, gone in a raw read.
#[cfg(feature = "test-doubles")]
async fn s34_size_index_search(
    auth: &TikvAuthority,
    raw: &TransactionClient,
) -> Result<(), String> {
    use nv_stx_metadata::authority::IndexEntryKey;
    use nv_stx_metadata::key::IndexValue;
    use nv_stx_metadata::records::index::{FIELD_CONTENT_TYPE, FIELD_SIZE};
    let ns = ns_scope(1, 0x37)?;
    let ms = || scope(1, 0x37);
    let bucket = ids(BucketId::from_bytes(run_bytes(0x37)?), "bucket")?;
    let name = format!("s34-{}", hex(&bucket.as_bytes()[2..8]));
    let owner = vec![S34_OWNER; 16];
    let md = |e: MdError| format!("key: {:?}", e.code());

    // the namespace and bucket policy state, raw (as S9): NsPolicy stripes at 4, the bucket's catalog entry, its
    // unversioned Active record and stripes at 7, and the policy document
    for stripe in 0..16 {
        put_owned(
            raw,
            &ns,
            PolicyStripeKey {
                scope: StripeScope::Namespace,
                stripe,
            }
            .encode_in(&ns)
            .map_err(md)?,
            &PolicyStripe {
                policy_generation: 4,
            },
        )
        .await?;
        put_owned(
            raw,
            &ns,
            PolicyStripeKey {
                scope: StripeScope::Bucket(bucket),
                stripe,
            }
            .encode_in(&ns)
            .map_err(md)?,
            &PolicyStripe {
                policy_generation: 7,
            },
        )
        .await?;
    }
    put_owned(
        raw,
        &ns,
        BucketNameKey {
            name: name.as_bytes().to_vec(),
        }
        .encode_in(&ns)
        .map_err(md)?,
        &BucketNameEntry {
            bucket_id: bucket.as_bytes().to_vec(),
            owner_principal: owner.clone(),
            generation: 5,
            encryption_profile: vec![0x0E; 16],
        },
    )
    .await?;
    let ctx = BucketContext {
        bucket,
        bucket_generation: BucketGeneration::new(5).ok_or("bucket generation")?,
        pipeline_generation: PipelineGeneration::new(2).ok_or("pipeline generation")?,
        deduplication: Selection::None,
        compression: Selection::None,
        encryption: BucketEncryptionSummary {
            id: ids(BucketEncryptionProfileId::from_bytes([0x0E; 16]), "profile")?,
            mode: EncryptionSummary::None,
            security_domain: ids(SecurityDomainId::from_bytes([0x0C; 16]), "domain")?,
        },
    };
    put_owned(
        raw,
        &ns,
        BucketRecordKey { bucket }.encode_in(&ns).map_err(md)?,
        &BucketRecord {
            bucket_id: bucket.as_bytes().to_vec(),
            name: name.as_bytes().to_vec(),
            owner_principal: owner,
            created_at_ns: 1,
            versioning: Versioning::Unversioned as i32,
            encryption_profile: vec![0x0E; 16],
            pipeline_generation: 2,
            bucket_policy_generation: 7,
            state: BucketState::Active as i32,
            context: ctx.to_cbe_vec(),
            provider_attachment: Vec::new(),
            folders_ever: false,
            require_whole_sha256: false,
        },
    )
    .await?;
    put_owned(
        raw,
        &ns,
        BucketPolicyDocumentKey { bucket }
            .encode_in(&ns)
            .map_err(md)?,
        &PolicyDocument {
            document: S34_POLICY.to_vec(),
        },
    )
    .await?;

    let adapter: S34Adapter<'_> = LbAdapter::new(AdapterPorts {
        endpoints: S9Endpoints {
            a: ns,
            b: ns,
            c: None,
        },
        assignments: S9Assigned,
        store: S9Store(auth),
        guards: S34StandIns { ns },
        opener: (),
        clock: S34Clock,
        ring: S34Ring(zeroize::Zeroizing::new([0x34; 32])),
        holders: (),
        cluster: ids(ClusterId::from_bytes([0xC1; 16]), "cluster")?,
    })
    .with_authz_providers(std::sync::Arc::new(|_| {
        Some(std::sync::Arc::new(S34Evaluator)
            as std::sync::Arc<
                dyn nv_stx_auth::decision::AuthorizationEvaluator,
            >)
    }));
    let ad = &adapter;
    let range = (Some(S34_RANGE.0), Some(S34_RANGE.1));

    // the objects, published for real
    let mut objects: Vec<(String, u64, String)> = Vec::new();
    let mut gens = std::collections::BTreeMap::new();
    for (k, size, ct) in S34_OBJECTS {
        let g = generation(0x34)?;
        s34_publish(auth, &ms()?, bucket, k, *size, ct, &g).await?;
        gens.insert(*k, g);
        objects.push(((*k).to_owned(), *size, (*ct).to_owned()));
    }
    let g_of = |k: &str| gens.get(k).copied().ok_or(format!("no generation for {k}"));
    let size_entry = |size: u64, k: &str, g: InternalGenerationId| {
        Ok::<_, String>(IndexEntryKey {
            bucket,
            field_id: FIELD_SIZE,
            value: IndexValue::U64(size),
            key: key(k)?,
            generation: g,
        })
    };

    // (1) no definition, then a Building one: MD_INDEX_NOT_READY, never a page
    for step in ["no definition", "Building"] {
        if step == "Building" {
            s34_define_building(auth, &ms()?, bucket).await?;
        }
        match s34_ask(ad, ns, S34_OWNER, &name, range, 1000, None, true).await? {
            Err(c) if c == md::MD_INDEX_NOT_READY => {}
            Err(c) => return Err(format!("(1) {step}: refused {c:?}, not MD_INDEX_NOT_READY")),
            Ok(p) => {
                return Err(format!(
                    "(1) {step}: answered a page of {} hits",
                    p.hits.len()
                ));
            }
        }
    }
    let indexed = s34_backfill(auth, &ms()?, bucket).await?;
    if indexed != S34_OBJECTS.len() {
        return Err(format!(
            "(1) the backfill put {indexed} entries for {} objects",
            S34_OBJECTS.len()
        ));
    }
    // (1) Ready: exactly the expected set, ascending (size, key), both bounds inclusive
    let want = s34_expected(&objects, S34_RANGE, false);
    let full = s34_page(ad, ns, S34_OWNER, &name, range, 1000, None, true, "(1)").await?;
    let got = s34_hits(&full);
    if got != want || full.next.is_some() {
        return Err(format!(
            "(1) [1 MiB, 64 MiB] answered {got:?} (next {}), want {want:?}",
            full.next.is_some()
        ));
    }
    for (outside, size) in [("c/below", MIB - 1), ("c/above", 64 * MIB + 1)] {
        if got.iter().any(|(_, k)| k == outside) {
            return Err(format!("(1) {outside} ({size} B) is a hit"));
        }
    }
    if !(got.first().is_some_and(|h| h.0 == S34_RANGE.0)
        && got.last().is_some_and(|h| h.0 == S34_RANGE.1))
    {
        return Err("(1) a bound's own size is not a hit (not inclusive)".into());
    }
    let small = s34_page(
        ad,
        ns,
        S34_OWNER,
        &name,
        (Some(0), Some(1)),
        1000,
        None,
        false,
        "(1) [0, 1]",
    )
    .await?;
    let small_want = vec![(0, "a/zero".to_owned()), (1, "a/one".to_owned())];
    if s34_hits(&small) != small_want {
        return Err(format!("(1) [0, 1] answered {:?}", s34_hits(&small)));
    }
    eprintln!(
        "tikv-pd-fit: s34 (1) {} objects published, {indexed} entries backfilled; NOT_READY with no definition and \
         Building; Ready [1 MiB, 64 MiB]: {} hits in (size, key) order {got:?}; c/below and c/above absent; [0, 1]: {:?}",
        S34_OBJECTS.len(),
        got.len(),
        s34_hits(&small)
    );

    // (2) paging with the page boundary inside the 1 MiB group (five objects, four the reader may read)
    let owner_pages = s34_walk(ad, ns, S34_OWNER, &name, S34_RANGE, 2).await?;
    let owner_sizes = s34_check_walk(&owner_pages, &want, 2, "owner")?;
    let reader_want = s34_expected(&objects, S34_RANGE, true);
    let reader_pages = s34_walk(ad, ns, S34_READER, &name, S34_RANGE, 3).await?;
    let reader_sizes = s34_check_walk(&reader_pages, &reader_want, 3, "reader")?;
    eprintln!(
        "tikv-pd-fit: s34 (2) owner page size 2: pages {owner_sizes:?} = {} hits, first boundary {:?} | {:?}; reader \
         page size 3: pages {reader_sizes:?} = {} hits, first boundary {:?} | {:?}",
        want.len(),
        owner_pages.first().and_then(|p| p.last()),
        owner_pages.get(1).and_then(|p| p.first()),
        reader_want.len(),
        reader_pages.first().and_then(|p| p.last()),
        reader_pages.get(1).and_then(|p| p.first()),
    );

    // (3) DENY + ALLOW: hits, count and facet over the authorized hits only
    let S34Window {
        count: owner_count,
        facet: owner_facet,
        facet_exact: owner_fx,
    } = s34_window(&full)?;
    let reader_page = s34_page(
        ad,
        ns,
        S34_READER,
        &name,
        range,
        1000,
        None,
        true,
        "(3) reader",
    )
    .await?;
    let S34Window {
        count: reader_count,
        facet: reader_facet,
        facet_exact: reader_fx,
    } = s34_window(&reader_page)?;
    let reader_got = s34_hits(&reader_page);
    if reader_got != reader_want || reader_got.iter().any(|(_, k)| k.starts_with("secret/")) {
        return Err(format!(
            "(3) DENY: the reader got {reader_got:?}, want {reader_want:?}"
        ));
    }
    if reader_count != (reader_want.len() as u64, true) || !reader_fx {
        return Err(format!(
            "(3) DENY: the reader's count {reader_count:?} (facet exact {reader_fx})"
        ));
    }
    if reader_facet != s34_expected_facet(&objects, S34_RANGE, true)
        || reader_facet.iter().any(|(v, _)| v == S34_SECRET_TYPE)
    {
        return Err(format!("(3) DENY: the reader's facet {reader_facet:?}"));
    }
    let secrets = want
        .iter()
        .filter(|(_, k)| k.starts_with("secret/"))
        .count();
    if owner_count != (want.len() as u64, true)
        || !owner_fx
        || owner_facet != s34_expected_facet(&objects, S34_RANGE, false)
        || secrets == 0
        || !owner_facet
            .iter()
            .any(|(v, n)| v == S34_SECRET_TYPE && *n == 2)
    {
        return Err(format!(
            "(3) ALLOW: the owner's count {owner_count:?}, facet {owner_facet:?} (exact {owner_fx})"
        ));
    }
    eprintln!(
        "tikv-pd-fit: s34 (3) DENY reader: {} hits, count {reader_count:?}, facet {reader_facet:?}; ALLOW owner: {} hits \
         ({secrets} under secret/), count {owner_count:?}, facet {owner_facet:?}",
        reader_got.len(),
        got.len()
    );

    // (4) overwrite with another size; the old entry stays, as the consumer leaves it until it catches up
    let (ow, old_size, new_size) = ("d/overwrite", 2_048u64, 8 * MIB);
    let g_old = g_of(ow)?;
    let g_new = generation(0x35)?;
    s34_publish(auth, &ms()?, bucket, ow, new_size, "image/png", &g_new).await?;
    if let Some(o) = objects.iter_mut().find(|o| o.0 == ow) {
        o.1 = new_size;
        o.2 = "image/png".to_owned();
    }
    let old_key = size_entry(old_size, ow, g_old)?
        .encode_in(&ns)
        .map_err(md)?;
    if !s34_raw_has(raw, old_key.clone()).await? {
        return Err("(4) the old-size entry is not stored".into());
    }
    let only = |p: &nv_stx_metadata::broker::SearchPage| s34_hits(p);
    let at = |size: u64| (Some(size), Some(size));
    let old_hits = only(
        &s34_page(
            ad,
            ns,
            S34_OWNER,
            &name,
            at(old_size),
            1000,
            None,
            false,
            "(4) old",
        )
        .await?,
    );
    if !old_hits.is_empty() {
        return Err(format!("(4) the old size answered {old_hits:?}"));
    }
    let before = only(
        &s34_page(
            ad,
            ns,
            S34_OWNER,
            &name,
            at(new_size),
            1000,
            None,
            false,
            "(4) new, before",
        )
        .await?,
    );
    if !before.is_empty() {
        return Err(format!(
            "(4) the new size answered {before:?} before its entry"
        ));
    }
    s34_consume(
        auth,
        &ms()?,
        bucket,
        &[size_entry(new_size, ow, g_new)?],
        &[],
    )
    .await?;
    let after = only(
        &s34_page(
            ad,
            ns,
            S34_OWNER,
            &name,
            at(new_size),
            1000,
            None,
            false,
            "(4) new, after",
        )
        .await?,
    );
    let old_after = only(
        &s34_page(
            ad,
            ns,
            S34_OWNER,
            &name,
            at(old_size),
            1000,
            None,
            false,
            "(4) old, after",
        )
        .await?,
    );
    if after != vec![(new_size, ow.to_owned())] || !old_after.is_empty() {
        return Err(format!(
            "(4) after the new entry: new size {after:?}, old size {old_after:?}"
        ));
    }
    if !s34_raw_has(raw, old_key).await? {
        return Err(
            "(4) the old-size entry was removed (the recheck was not what dropped it)".into(),
        );
    }
    eprintln!(
        "tikv-pd-fit: s34 (4) {ow} {old_size} B -> {new_size} B, old entry still stored: old size {} hits; new size \
         {} hits before its entry, {after:?} after",
        old_after.len(),
        before.len()
    );

    // (5) DELETE for real; (a) its entry still stored is never a hit; (b) the consumer's removal deletes it
    let del = "d/delete";
    let g_del = g_of(del)?;
    let removed = s34_delete(auth, &ms()?, bucket, del, &g_del).await?;
    objects.retain(|o| o.0 != del);
    let del_key = size_entry(removed.logical_length, del, g_del)?
        .encode_in(&ns)
        .map_err(md)?;
    if !s34_raw_has(raw, del_key.clone()).await? {
        return Err("(5a) the deleted version's entry is not stored".into());
    }
    let want_now = s34_expected(&objects, S34_RANGE, false);
    let a_pages = s34_walk(ad, ns, S34_OWNER, &name, S34_RANGE, 1000).await?;
    let a_hits: S34Hits = a_pages.into_iter().flatten().collect();
    if a_hits.iter().any(|(_, k)| k == del) || a_hits != want_now {
        return Err(format!(
            "(5a) with the entry stored: {a_hits:?}, want {want_now:?}"
        ));
    }
    // the removal event names both built-in fields' entries (`entry_keys` over `IndexFields::ALL`)
    let mut removals = vec![size_entry(removed.logical_length, del, g_del)?];
    if let Ok(ct) = String::from_utf8(removed.content_type.clone())
        && !ct.is_empty()
    {
        removals.push(IndexEntryKey {
            bucket,
            field_id: FIELD_CONTENT_TYPE,
            value: IndexValue::Str(ct),
            key: key(del)?,
            generation: g_del,
        });
    }
    s34_consume(auth, &ms()?, bucket, &[], &removals).await?;
    if s34_raw_has(raw, del_key).await? {
        return Err("(5b) the deleted version's entry is still stored after the removal".into());
    }
    let b_pages = s34_walk(ad, ns, S34_OWNER, &name, S34_RANGE, 4).await?;
    let b_hits: S34Hits = b_pages.iter().flatten().cloned().collect();
    if b_hits != want_now {
        return Err(format!(
            "(5b) after the removal: {b_hits:?}, want {want_now:?}"
        ));
    }
    eprintln!(
        "tikv-pd-fit: s34 (5) {del} ({} B) deleted: (a) entry still stored, {} hits without it; (b) entry gone in a raw \
         read, page size 4 walk {:?} = {} hits",
        removed.logical_length,
        a_hits.len(),
        b_pages.iter().map(Vec::len).collect::<Vec<_>>(),
        b_hits.len()
    );
    Ok(())
}

/// A SEAM-04 §3.13-shaped page for `manifest`: MD stores the bytes verbatim and never decodes them (R12), so the
/// scenario needs only stable, bounded bytes, not a decodable page.
fn page_bytes(manifest: &ManifestId) -> Vec<u8> {
    let mut b = b"NVSTXMPG".to_vec();
    b.extend_from_slice(manifest.as_bytes());
    b.extend_from_slice(&[0xE7; 200]);
    b
}

fn directory_entry(record: &RecordId) -> RecordDirectoryEntry {
    let tag = |code| Some(ReprTag { code, version: 1 });
    RecordDirectoryEntry {
        record_id: record.as_bytes().to_vec(),
        security_domain: vec![0x53; 16],
        representation: Some(RecordRepresentation {
            compression: tag(0x0101),
            encryption: tag(0x0201),
            chunking: tag(0x0301),
            representation_version: 1,
            checksum_code: 1,
        }),
        logical_length: 5,
        stored_length: 4096,
        placements: vec![Placement {
            node_id: vec![0x4E; 16],
            pool_id: vec![0x50; 16],
            locator: vec![0xAA; 80],
            placement_generation: 1,
            allocation_generation: 1,
            flush_profile: 1,
            qualification: 2,
            writer_epoch: 1,
        }],
        protection_state: ProtectionState::Protected as i32,
        live_generation: 1,
        payload_crc32c: 0x1EDC_6F41,
        ..Default::default()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn verdict_applies_the_harness_gate() {
        let ok: Vec<Outcome> = vec![("a", Ok(())), ("b", Ok(()))];
        let bad: Vec<Outcome> = vec![("a", Ok(())), ("b", Err("x".into()))];
        // PRESERVE: every scenario held on a healthy harness
        assert_eq!(verdict(&ok, true).0, "pass");
        // DENY: a failed scenario on a healthy harness is a failure, and names the scenario
        let (v, why) = verdict(&bad, true);
        assert_eq!((v, why.as_str()), ("fail", "b: x"));
        // an unhealthy harness is NO DATA whatever the scenarios showed, and so is a run with no scenario
        assert_eq!(verdict(&ok, false).0, "no-data");
        assert_eq!(verdict(&bad, false).0, "no-data");
        assert_eq!(verdict(&[], true).0, "no-data");
    }

    #[test]
    fn run_ids_are_distinct_and_valid() {
        let (a, b) = (run_bytes(1).unwrap(), run_bytes(2).unwrap());
        assert_ne!(a, b);
        assert!(BucketId::from_bytes(a).is_ok());
        assert!(InternalGenerationId::from_bytes(b).is_ok());
        assert!(scope(1, 2).is_ok());
    }
}
