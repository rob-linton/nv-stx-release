//! S4.18 T2-1c-2, the owed end-to-end: OpenCheckpoint → PutRepositoryObject (a snapshot part, an inventory part, the
//! manifest) → ProposeCheckpoint → Accepted, through the host methods ([`StorageRecoveryMethods`]) over a port whose
//! puts run the REAL writer path ([`publish_object`]: the derived ingest, `MdPublisher` → `publication::publish` with
//! the ticket rows checked in the transaction, step 6 on `IO_PRECONDITION_FAILED`) and whose readback is the REAL
//! [`read_current`] + [`stored_bytes`], over the in-memory `MetadataAuthority` ([`Mem`]). Ticket reads and the
//! acceptance transaction stay scripted (`recovery_methods::tests::Fake`, which runs the kernel's real
//! `accept_checkpoint`): CP-019's `accept` is crate-private over a TiKV store, with no in-memory backend storage can
//! reach (its real-TiKV run is the S43 accept case).
//!
//! Twice: on a store double that refuses every write, and on a REAL CP-014 store (six temp pools, the PUT arm's drive
//! set and home WRITE scope). A repository object is inline (B4), durable in the publication commit, so neither store
//! takes a record: the real pool proves the ingest really runs against a CP-014 drive set and still writes nothing to it.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::sync::atomic::{AtomicUsize, Ordering};

use nv_stx_backup::manifest;
use nv_stx_backup::proposal::{CheckpointProposal, CheckpointTicket};
use nv_stx_backup::receipt::ObjectReceipt;
use nv_stx_backup::recovery_family::PUT_REPOSITORY_OBJECT;
use nv_stx_backup::wire::Acceptance;
use nv_stx_cp_019_tikv_metadata::backup_accept::CheckpointAccept;
use nv_stx_cp_019_tikv_metadata::backup_ticket::TicketClose;
use nv_stx_cp_019_tikv_metadata::test_doubles::backup_accept::RELEASE;
use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_encoded_store::store::{EncodedRecord, PfError, ReadRequest, WriteBatch};
use nv_stx_metadata::authority::{Record, RecordKey};
use nv_stx_types::context::BucketContext;
use nv_stx_types::generation::PolicyGeneration;
use nv_stx_types::profile::TrustClass;
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};

use super::*;
use crate::exec::audit_sealer::run_tests::{Mem, ctx as home_ctx, tid};
use crate::exec::serve::drive_tests::ec_tests::{Bed, bed, route_wiring};
use crate::recovery_host::RecoveryMethods as _;
use crate::recovery_methods::tests as rm;
use crate::recovery_methods::{
    CheckpointPort, KernelAcceptance, RepositoryPut, SnapshotRows, StorageRecoveryMethods,
};

/// Counts the writes reaching `inner`.
pub(crate) struct Counted<S> {
    inner: Arc<S>,
    writes: AtomicUsize,
}

impl<S: EncodedStore> EncodedStore for Counted<S> {
    async fn write_records(
        &self,
        scope: &StoreScope,
        batch: WriteBatch<'_>,
    ) -> Result<Vec<DurabilityReceipt>, PfError> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        self.inner.write_records(scope, batch).await
    }
    async fn read_record<'b>(
        &self,
        scope: &StoreScope,
        req: ReadRequest,
        buf: &'b mut [u8],
    ) -> Result<EncodedRecord<&'b mut [u8]>, PfError> {
        self.inner.read_record(scope, req, buf).await
    }
    async fn read_record_for_seal<'b>(
        &self,
        scope: &StoreScope,
        req: ReadRequest,
        buf: &'b mut [u8],
    ) -> Result<EncodedRecord<&'b mut [u8]>, PfError> {
        self.inner.read_record_for_seal(scope, req, buf).await
    }
}

/// The in-memory store double: refuses every write and read, so any record the path wrote would fail the test.
pub(crate) struct Refuse;

impl EncodedStore for Refuse {
    async fn write_records(
        &self,
        _: &StoreScope,
        _: WriteBatch<'_>,
    ) -> Result<Vec<DurabilityReceipt>, PfError> {
        Err(NvStxError::builder(err::ERR_INTERNAL).build())
    }
    async fn read_record<'b>(
        &self,
        _: &StoreScope,
        _: ReadRequest,
        _: &'b mut [u8],
    ) -> Result<EncodedRecord<&'b mut [u8]>, PfError> {
        Err(NvStxError::builder(err::ERR_INTERNAL).build())
    }
    async fn read_record_for_seal<'b>(
        &self,
        _: &StoreScope,
        _: ReadRequest,
        _: &'b mut [u8],
    ) -> Result<EncodedRecord<&'b mut [u8]>, PfError> {
        Err(NvStxError::builder(err::ERR_INTERNAL).build())
    }
}

/// The port: real puts and readback over `md` and `store`, the rest scripted by `fake`.
pub(crate) struct Real<S> {
    fake: rm::Fake,
    pub(crate) md: Mem,
    store: Counted<S>,
    scope: StoreScope,
    rt: tokio::runtime::Runtime,
    /// What the methods handed the writer, by key (the bytes CP-005 sent).
    pub(crate) sent: Mutex<HashMap<String, Vec<u8>>>,
    /// Each put's (key, replayed) as the real path answered it.
    pub(crate) answers: Mutex<Vec<(String, bool)>>,
    /// (S4.18 T2-1d-3b) The binding of the last put (the M3 e2e reads back through it after the attempt ended).
    pub(crate) binding: Mutex<Option<AttemptBinding>>,
    /// (S4.18 T2-1e-1b) The kernel READ scopes record reads go through on `store` (the product's `read_whole`); empty:
    /// the scripted `fake` answers record reads.
    read_scopes: Vec<StoreScope>,
    /// (T2-1e-1b) The real pools `store` is over, kept for the port's life.
    _bed: Option<Bed>,
    /// (T2-1e-2b) The KMS bed and pool root of a sealed port, kept for its life (behind a mutex: the bed's log
    /// receiver is Send but not Sync).
    _sealed: Option<Mutex<Box<dyn std::any::Any + Send>>>,
    /// (S4.18 T5-1b) The engine inline bound (B4) the writer path runs under (the engine's default unless set).
    pub(crate) inline_max: u64,
}

impl<S: EncodedStore> Real<S> {
    /// The port over `store` under WRITE scope `scope`, seeded with namespace `s`'s open ticket, policy and
    /// Destination, the ticket scripted by [`rm::Fake::with_ticket`].
    pub(crate) fn seeded(store: Arc<S>, scope: StoreScope, s: NamespaceScope) -> Self {
        Self {
            fake: rm::Fake::with_ticket(s),
            md: seeded(&rm::ticket(s)),
            store: Counted {
                inner: store,
                writes: AtomicUsize::new(0),
            },
            scope,
            rt: tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap(),
            sent: Mutex::new(HashMap::new()),
            answers: Mutex::new(Vec::new()),
            binding: Mutex::new(None),
            read_scopes: Vec::new(),
            _bed: None,
            _sealed: None,
            inline_max: EngineLimits::DEFAULT.inline_max,
        }
    }

    /// The writer path's engine limits: the defaults with this port's inline bound.
    fn limits(&self) -> EngineLimits {
        EngineLimits {
            inline_max: self.inline_max,
            ..EngineLimits::DEFAULT
        }
    }

    /// (S4.18 T6-1) The scripted half (its fault knobs, CT-BAK-06).
    pub(crate) fn fake(&self) -> &rm::Fake {
        &self.fake
    }

    /// (S4.18 T6-1) `t` is opened on the policy as CP-019's open leaves it: `BackupState.open` (the accepted reference
    /// kept), its `Open` Checkpoint row, and the scripted ticket.
    pub(crate) fn reopen(&self, t: &CheckpointTicket) {
        use nv_stx_metadata::records::backup_state::{Checkpoint, CheckpointState};
        let s = MetadataScope::from_verified(&home_ctx(), ScopePurpose::ObjectIo).unwrap();
        let accepted = self.backup_state().and_then(|b| b.accepted);
        put_row(
            &self.md,
            &s,
            &BackupStateKey { policy: t.policy },
            &BackupState {
                policy_id: t.policy.as_bytes().to_vec(),
                accepted,
                open: Some(ticket_body(t)),
                builder_fence: t.builder_fence,
            },
        );
        put_row(
            &self.md,
            &s,
            &CheckpointKey {
                checkpoint: t.checkpoint_id,
            },
            &Checkpoint {
                checkpoint_id: t.checkpoint_id.as_bytes().to_vec(),
                attempt: t.attempt.as_bytes().to_vec(),
                policy_id: t.policy.as_bytes().to_vec(),
                seq: t.seq,
                kind: KIND_FULL,
                base_seq: t.base_seq,
                barrier: ticket_body(t).barrier,
                state: CheckpointState::Open as i32,
                ..Checkpoint::default()
            },
        );
        self.fake.set_ticket(t.clone());
    }

    /// (S4.18 T6-1b) The kernel's next ticket `t`, as CP-019's open writes it ([`Self::reopen`]); CP-019's open answers
    /// `Busy` while another ticket of the policy is open, so this asserts none is (the last one was accepted or
    /// abandoned).
    pub(crate) fn open_next(&self, t: &CheckpointTicket) {
        let open = self.backup_state().and_then(|b| b.open);
        assert!(
            open.is_none(),
            "CP-019's open answers Busy while a ticket is open: {open:?}"
        );
        self.reopen(t);
    }

    /// (S4.18 T6-1b) Checkpoint row `ck` as stored.
    pub(crate) fn checkpoint(
        &self,
        ck: CheckpointId,
    ) -> Option<nv_stx_metadata::records::backup_state::Checkpoint> {
        use nv_stx_metadata::records::backup_state::Checkpoint;
        let s = MetadataScope::from_verified(&home_ctx(), ScopePurpose::ObjectIo).unwrap();
        let key = CheckpointKey { checkpoint: ck }.encode(&s).unwrap();
        let rows = self.md.rows.lock().unwrap();
        rows.get(&key).map(|(_, body)| {
            <Checkpoint as Record>::decode_body(body, <Checkpoint as Record>::SCHEMA_VERSION)
                .unwrap()
        })
    }

    /// (S4.18 T6-1b) The rows CP-019's abandon leaves (`backup_ticket::stage_abandon`): the policy's open ticket of
    /// `b`'s checkpoint cleared and its Checkpoint row `Open` → `Abandoned` with `code`, and the scripted ticket closed;
    /// a ticket that is not the policy's open one of that checkpoint is `NotOpen` and nothing is written.
    fn abandon_rows(&self, b: &AttemptBinding, code: &str) -> bool {
        use nv_stx_metadata::records::backup_state::CheckpointState;
        let s = MetadataScope::from_verified(&home_ctx(), ScopePurpose::ObjectIo).unwrap();
        let Some(mut state) = self.backup_state() else {
            return false;
        };
        if state
            .open
            .as_ref()
            .is_none_or(|o| o.checkpoint_id.as_slice() != b.checkpoint.as_bytes())
        {
            return false;
        }
        state.open = None;
        put_row(&self.md, &s, &BackupStateKey { policy: b.policy }, &state);
        // a port seeded without the open's Checkpoint row ([`Self::seeded`]) clears the ticket only
        if let Some(mut c) = self.checkpoint(b.checkpoint) {
            assert_eq!(
                c.state,
                CheckpointState::Open as i32,
                "an open ticket's row"
            );
            c.state = CheckpointState::Abandoned as i32;
            c.code = code.to_owned();
            put_row(
                &self.md,
                &s,
                &CheckpointKey {
                    checkpoint: b.checkpoint,
                },
                &c,
            );
        }
        self.fake.close_ticket(b.ticket.scope);
        true
    }

    /// (S4.18 T6-1) The policy's `BackupState` row as stored.
    pub(crate) fn backup_state(&self) -> Option<BackupState> {
        let s = MetadataScope::from_verified(&home_ctx(), ScopePurpose::ObjectIo).unwrap();
        let key = BackupStateKey {
            policy: BackupPolicyId::from_bytes(rm::POLICY).unwrap(),
        }
        .encode(&s)
        .unwrap();
        let rows = self.md.rows.lock().unwrap();
        rows.get(&key).map(|(_, body)| {
            <BackupState as Record>::decode_body(body, <BackupState as Record>::SCHEMA_VERSION)
                .unwrap()
        })
    }
}

impl Real<Refuse> {
    /// (S4.18 T2-1d-3b) [`Real::seeded`] for the home context's namespace on the store double that refuses every
    /// write, under the home WRITE scope of a bed named `tag` (a repository object is inline: no pool is ever touched,
    /// so the bed is not kept).
    pub(crate) fn in_memory(tag: &str) -> Self {
        let bed = bed(tag);
        let (_, home, _, _) = route_wiring(&bed, &home_ctx(), 1, false);
        Self::seeded(Arc::new(Refuse), home, *home_ctx().scope())
    }
}

/// (S4.18 T2-1e-1b) A port over REAL CP-014 pools holding pool-stored objects.
pub(crate) type Pooled = Real<crate::drives::DriveSet<nv_stx_cp_014_xfs_store::store::XfsStore>>;

impl Pooled {
    /// [`Real::seeded`] for the home context's namespace over six real CP-014 pools (bed `tag`, the PUT arm's drive set
    /// and home WRITE scope), after the plain PUTs of `objects` (key, body) through the PUT path wrote their records onto
    /// the pools (record IDs from `id_tag`). CP-019's side stays scripted as everywhere in this e2e: the snapshot names
    /// each published RecordDirectory row under its stored key (grouped, family `0xE7`; the snapshot body), the read at
    /// `T` answers the published row, and the recount is theirs. Record reads are the product's `read_whole` on the
    /// pools under the namespace's kernel READ scopes. Also answers the published rows.
    pub(crate) fn with_objects(
        tag: &str,
        objects: &[(&[u8], &[u8])],
        id_tag: u8,
    ) -> (
        Self,
        Vec<(
            Vec<u8>,
            nv_stx_metadata::records::record_directory::RecordDirectoryEntry,
        )>,
    ) {
        use nv_stx_cp_019_tikv_metadata::backup_snapshot::SnapshotRecord;
        let bed = bed(tag);
        let (_, home, _, _) = route_wiring(&bed, &home_ctx(), 1, false);
        let mut real = Self::seeded(bed.drives(), home, *home_ctx().scope());
        let rows = real
            .rt
            .block_on(crate::exec::serve::drive_tests::ec_tests::put_rows(
                &bed, objects, id_tag,
            ));
        for (k, e) in &rows {
            real.fake.rows.push((k.clone(), e.snapshot_body()));
            real.fake.page_records.push(SnapshotRecord {
                record_id: e.record_id.as_slice().try_into().unwrap(),
                stored_length: e.stored_length,
                key: k.clone(),
            });
            real.fake.at_t.insert(k.clone(), e.clone());
            real.fake.recount.0 += 1;
            real.fake.recount.1 += e.stored_length;
        }
        real.fake.rows.sort();
        real.read_scopes = crate::exec::serve::drive_tests::ec_tests::read_scopes(&bed);
        real._bed = Some(bed);
        (real, rows)
    }

    /// (S4.18 T2-1e-2b) [`Pooled::with_objects`] for SEALED objects: `objects` (key, body) written through the PUT
    /// path's CP-011 sealer (AES-256-GCM v1, DEKs from the real `nv-stx-kms serve` bed pinned to the home context's
    /// namespace) in records of `record` bytes onto a real CP-014 pool, published, their rows named by the scripted
    /// snapshot as `with_objects` names them, beside the extra snapshot rows `extra` (MD key and value, verbatim).
    /// Record reads are the product's `read_whole` under the namespace's kernel READ scopes. Also answers the rows.
    #[cfg(feature = "provider-cp-011")]
    pub(crate) fn with_sealed_objects(
        objects: &[(&[u8], &[u8])],
        record: u64,
        extra: &[(Vec<u8>, Vec<u8>)],
    ) -> (
        Self,
        Vec<(
            Vec<u8>,
            nv_stx_metadata::records::record_directory::RecordDirectoryEntry,
        )>,
    ) {
        use nv_stx_cp_019_tikv_metadata::backup_snapshot::SnapshotRecord;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let s = *home_ctx().scope();
        let sealed =
            crate::exec::serve::drive_tests::cp011_e2e::sealed_rows(s, objects, record, &rt);
        drop(rt);
        let mut real = Self::seeded(Arc::clone(&sealed.set), sealed.write.clone(), s);
        let rows = sealed.rows.clone();
        for (k, e) in &rows {
            real.fake.rows.push((k.clone(), e.snapshot_body()));
            real.fake.page_records.push(SnapshotRecord {
                record_id: e.record_id.as_slice().try_into().unwrap(),
                stored_length: e.stored_length,
                key: k.clone(),
            });
            real.fake.at_t.insert(k.clone(), e.clone());
            real.fake.recount.0 += 1;
            real.fake.recount.1 += e.stored_length;
        }
        real.fake.rows.extend(extra.iter().cloned());
        real.fake.rows.sort();
        real.read_scopes = sealed.read.clone();
        real._sealed = Some(Mutex::new(Box::new(sealed)));
        (real, rows)
    }
}

fn service() -> LocalService {
    let issuer = ServiceInstanceRef {
        node: tid(0x1E),
        role: ServiceRole::Storage,
    };
    LocalService {
        issuer,
        admission: nv_stx_types::context::AdmissionRef {
            admission: tid(0x1F),
            generation: nv_stx_types::generation::AdmissionGeneration::new(2).unwrap(),
            service: issuer,
        },
    }
}

/// The kernel's fresh read of the namespace and its loopback bucket (the home context's bucket, unencrypted).
fn fresh(s: NamespaceScope) -> JobAuthorityRead {
    let context: BucketContext = home_ctx().bucket().unwrap().clone();
    JobAuthorityRead {
        profile: NamespaceProfileRef {
            profile_id: tid(0x09),
            profile_version: nv_stx_types::generation::ProfileVersion::new(3).unwrap(),
            trust_class: TrustClass::TrustedInfrastructure,
        },
        policy_generation: PolicyGeneration::new(4).unwrap(),
        storage_format: StorageFormatVersion(1),
        namespace_epoch: NamespaceEpoch::new(1).unwrap(),
        bucket: OwnedBucket {
            scope: BucketScope {
                ns: s,
                bucket: context.bucket,
            },
            context,
        },
    }
}

fn repo() -> RepositoryId {
    RepositoryId::from_bytes(rm::REPO).unwrap()
}

impl<S: EncodedStore> Real<S> {
    /// The write context, bucket key and ticket rows of `rel` for `b`, as `RepositoryWriter::target` derives them.
    fn target(
        &self,
        b: &AttemptBinding,
        rel: &str,
    ) -> (Arc<RequestContext>, ObjectKey, TicketRows) {
        let mut e = OsEntropy::new();
        let request_id = ids::mint::<Storage, RequestKind>(&mut e).unwrap();
        let ctx = mint_backup_write_context(
            &service(),
            b.ticket,
            fresh(b.ticket.scope),
            request_id,
            Deadline::after(Instant::now(), PUBLISH_DEADLINE),
        )
        .unwrap();
        let dest = destination(profile_bytes(true));
        let key = bucket_key(&loopback(&dest, true).unwrap(), repo(), rel).unwrap();
        let rows = TicketRows {
            policy_id: b.policy,
            attempt: b.attempt,
            checkpoint: b.checkpoint,
            seq: b.seq,
            policy: policy(),
            destination: dest,
            seal: is_kernel_key(rel),
        };
        (ctx, key, rows)
    }
}

impl<S: EncodedStore> RepositoryPut for Real<S> {
    fn inline_max(&self) -> u64 {
        self.inline_max
    }
    fn put_stored(
        &self,
        b: &AttemptBinding,
        input: &PutInput,
    ) -> Result<(Receipt, bool), ErrorCode> {
        self.sent
            .lock()
            .unwrap()
            .insert(input.key.clone(), input.bytes.clone());
        *self.binding.lock().unwrap() = Some(b.clone());
        let (ctx, key, rows) = self.target(b, &input.key);
        // SEAM-21 INV-ADM-02: the loopback bucket's limits decision, as `RepositoryWriter::put` takes it (V3')
        let bucket = ctx.bucket().unwrap().bucket;
        let quota = self
            .rt
            .block_on(nv_stx_object_io::pipeline::quota::derived(
                &self.md, &ctx, bucket,
            ))
            .map_err(|e| e.code())?;
        let publisher = MdPublisher(&self.md, None, None, None, None, None, Metering::Disabled);
        let mut entropy = OsEntropy::new();
        let stored = self.rt.block_on(Box::pin(publish_object(
            &self.md,
            &publisher,
            &self.store,
            self.scope.clone(),
            &self.limits(),
            Prepared {
                ctx: &ctx,
                key: &key,
                rows: &rows,
                input,
                quota,
                committed_at_ns: 1_000,
                tso_ordered: false,
            },
            &mut entropy,
        )))?;
        self.answers
            .lock()
            .unwrap()
            .push((input.key.clone(), stored.replayed));
        Ok((receipt(b, repo(), input, &stored), stored.replayed))
    }
}

impl<S: EncodedStore> CheckpointPort for Real<S> {
    fn cluster(&self) -> Option<ClusterId> {
        self.fake.cluster()
    }
    fn open_ticket(
        &self,
        scope: &NamespaceScope,
        policy: BackupPolicyId,
    ) -> Result<Option<CheckpointTicket>, ErrorCode> {
        // (S4.18 T6-1) a ticket the A-commit closed is closed: CP-019 reads `BackupState.open`
        if self.backup_state().is_some_and(|b| b.open.is_none()) {
            return Ok(None);
        }
        self.fake.open_ticket(scope, policy)
    }
    fn snapshot_page(
        &self,
        b: &AttemptBinding,
        after: Option<&[u8]>,
        limit: u32,
        max_bytes: usize,
    ) -> Result<SnapshotRows, ErrorCode> {
        self.fake.snapshot_page(b, after, limit, max_bytes)
    }
    fn read_stored(&self, b: &AttemptBinding, key: &str) -> Result<Option<Vec<u8>>, ErrorCode> {
        let (ctx, k, _) = self.target(b, key);
        let bucket = ctx.bucket().unwrap().bucket;
        let (head, version) = self
            .rt
            .block_on(read_current(&self.md, &ctx, bucket, &k))
            .map_err(|e| e.code())?;
        Ok(stored_bytes(head.as_ref(), version))
    }
    fn destination(&self, _b: &AttemptBinding) -> Result<Destination, ErrorCode> {
        Ok(destination(profile_bytes(true)))
    }
    fn accept(
        &self,
        b: &AttemptBinding,
        p: &CheckpointProposal,
        k: &KernelAcceptance<'_>,
    ) -> Result<CheckpointAccept, ErrorCode> {
        let out = self.fake.accept(b, p, k)?;
        // the rows CP-019's A-commit leaves (T2-1d M2): the ticket closed, BackupState.accepted at the sequence and the
        // Checkpoint Accepted with this attempt, which the kernel's seal put is admitted on
        if let CheckpointAccept::Accepted { .. } = out {
            accepted_rows(&self.md, b);
        }
        Ok(out)
    }
    fn abandon(&self, b: &AttemptBinding, code: &str) -> Result<TicketClose, ErrorCode> {
        // the scripted half records the call; (S4.18 T6-1b) the rows are CP-019's abandon's
        let out = self.fake.abandon(b, code)?;
        Ok(if self.abandon_rows(b, code) {
            out
        } else {
            TicketClose::NotOpen
        })
    }
    fn development(&self) -> bool {
        self.fake.development()
    }
    fn record_at(
        &self,
        b: &AttemptBinding,
        key: &[u8],
    ) -> Result<Option<nv_stx_metadata::records::record_directory::RecordDirectoryEntry>, ErrorCode>
    {
        self.fake.record_at(b, key)
    }
    fn read_record(
        &self,
        b: &AttemptBinding,
        e: &nv_stx_metadata::records::record_directory::RecordDirectoryEntry,
    ) -> Result<(nv_stx_format::record::RecordHeaderV1, Vec<u8>), ErrorCode> {
        if self.read_scopes.is_empty() {
            return self.fake.read_record(b, e);
        }
        // (T2-1e-1b) the product's read of the record from the real pools (SEAM-04 ruling (a))
        self.rt.block_on(crate::recovery_methods::fetch::read_whole(
            &self.store,
            &self.read_scopes,
            e,
        ))
    }
}

/// A committed row of the double.
fn put_row<R: Record>(md: &Mem, s: &MetadataScope, k: &R::Key, v: &R) {
    let mut body = Vec::new();
    v.encode_body(&mut body).unwrap();
    md.rows
        .lock()
        .unwrap()
        .insert(k.encode(s).unwrap(), (1, body));
}

/// The A-commit's rows for `b` (module docs: CP-019's `accept` is scripted here).
fn accepted_rows(md: &Mem, b: &AttemptBinding) {
    use nv_stx_metadata::records::backup_state::{
        AcceptedRefBody, BarrierBody, Checkpoint, CheckpointState,
    };
    let s = MetadataScope::from_verified(&home_ctx(), ScopePurpose::ObjectIo).unwrap();
    let t = b.view.as_deref().unwrap();
    let barrier = Some(BarrierBody {
        barrier_ts: t.barrier.barrier_ts,
        partitions: u32::from(t.barrier.partitions),
        last_order: t.barrier.last_order.clone(),
    });
    put_row(
        md,
        &s,
        &BackupStateKey { policy: b.policy },
        &BackupState {
            policy_id: b.policy.as_bytes().to_vec(),
            accepted: Some(AcceptedRefBody {
                seq: b.seq,
                barrier: barrier.clone(),
                manifest_digest: vec![0x4D; 32],
                accepted_commit_ts: rm::COMMIT_TS,
            }),
            open: None,
            builder_fence: t.builder_fence,
        },
    );
    put_row(
        md,
        &s,
        &CheckpointKey {
            checkpoint: b.checkpoint,
        },
        &Checkpoint {
            checkpoint_id: b.checkpoint.as_bytes().to_vec(),
            attempt: b.attempt.as_bytes().to_vec(),
            policy_id: b.policy.as_bytes().to_vec(),
            seq: b.seq,
            kind: KIND_FULL,
            base_seq: b.seq,
            barrier,
            manifest_digest: Some(vec![0x4D; 32]),
            state: CheckpointState::Accepted as i32,
            bytes: Some(1),
            accepted_commit_ts: Some(rm::COMMIT_TS),
            ..Checkpoint::default()
        },
    );
}

/// `t` as `BackupState.open` stores it.
fn ticket_body(t: &CheckpointTicket) -> TicketBody {
    TicketBody {
        attempt: t.attempt.as_bytes().to_vec(),
        checkpoint_id: t.checkpoint_id.as_bytes().to_vec(),
        policy_generation: t.policy_generation,
        repository_id: rm::REPO.to_vec(),
        seq: t.seq,
        kind: KIND_FULL,
        base_seq: t.base_seq,
        snapshot_lease: t.snapshot_lease.as_bytes().to_vec(),
        builder_fence: t.builder_fence,
        expires_at_tso_ms: t.expires_at_tso_ms,
        barrier: Some(nv_stx_metadata::records::backup_state::BarrierBody {
            barrier_ts: t.barrier.barrier_ts,
            partitions: u32::from(t.barrier.partitions),
            last_order: t.barrier.last_order.clone(),
        }),
        encryption: nv_stx_metadata::records::backup_state::ENCRYPTION_NONE,
        ..TicketBody::default()
    }
}

/// The rows T2-1d's POST and the policy route wrote: `t` open on the policy, the policy and its Destination.
fn seeded(t: &CheckpointTicket) -> Mem {
    let md = Mem::default();
    let s = MetadataScope::from_verified(&home_ctx(), ScopePurpose::ObjectIo).unwrap();
    let open = ticket_body(t);
    let policy_id = BackupPolicyId::from_bytes(rm::POLICY).unwrap();
    put_row(
        &md,
        &s,
        &BackupStateKey { policy: policy_id },
        &BackupState {
            policy_id: rm::POLICY.to_vec(),
            accepted: None,
            open: Some(open),
            builder_fence: t.builder_fence,
        },
    );
    put_row(&md, &s, &BackupPolicyKey { policy: policy_id }, &policy());
    put_row(
        &md,
        &s,
        &DestinationKey { dest_id: DEST },
        &destination(profile_bytes(true)),
    );
    md
}

/// The flow on `store` under WRITE scope `scope`; returns the writes that reached the store.
fn open_put_propose_accepted<S: EncodedStore>(store: Arc<S>, scope: StoreScope) -> usize {
    let (leaf, ca, sealer, _) = rm::leaf();
    let s = *home_ctx().scope();
    let real = Real::seeded(store, scope, s);
    let attempts = Arc::new(OpenAttempts::default());
    attempts.kernel_opened(rm::policy(), s, NamespaceEpoch::new(1).unwrap());
    let m = StorageRecoveryMethods::new(attempts, real, RELEASE, Some(Arc::new(sealer)));

    // Open, then the three puts through the real publication
    let p = rm::build_in(&m, s, |_| {});
    let w = &m.writer;
    assert_eq!(
        *w.answers.lock().unwrap(),
        vec![
            (rm::SNAP.to_string(), false),
            (rm::INV.to_string(), false),
            (rm::MF.to_string(), false)
        ]
    );
    let commits = w.md.markers.lock().unwrap().len();
    assert_eq!(commits, 3, "one publication per repository object");

    // the readback (the kernel's own, from the stored version) equals the bytes written, for every object
    let b = m.attempts.get(&rm::attempt()).unwrap();
    let sent = w.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 3);
    for (k, bytes) in &sent {
        assert_eq!(w.read_stored(&b, k).unwrap().as_ref(), Some(bytes), "{k}");
    }
    // a key never written reads nothing
    assert_eq!(
        w.read_stored(&b, "snap/0000000000000001/00000001.sp")
            .unwrap(),
        None
    );

    // an identical retry of each put replays through the real publisher: the same receipt, nothing published
    for (k, first) in [
        (rm::SNAP, &p.snapshot_parts[0]),
        (rm::INV, &p.inventory.parts[0]),
        (rm::MF, &p.manifest),
    ] {
        let again: ObjectReceipt = rm::put(&m, k, &sent[k]);
        assert_eq!(&again, first, "{k}");
    }
    assert_eq!(
        w.answers.lock().unwrap()[3..]
            .iter()
            .map(|(_, r)| *r)
            .collect::<Vec<_>>(),
        vec![true; 3]
    );
    assert_eq!(
        w.md.markers.lock().unwrap().len(),
        commits,
        "nothing new published"
    );
    // another body at a written key is integrity, never a second version
    assert_eq!(
        m.handle(
            PUT_REPOSITORY_OBJECT,
            &rm::put_body(rm::SNAP, b"other bytes")
        ),
        Err(bak::BAK_REPOSITORY_INTEGRITY)
    );

    // Propose: Accepted, sealed by the storage leaf over the readback's commitment
    let out = rm::propose(&m, &p).unwrap();
    let a = Acceptance::decode(&*out).unwrap();
    assert_eq!(a.checkpoint_id, rm::CK.to_vec());
    assert_eq!(a.chain, vec![leaf.clone(), ca]);
    assert_eq!(
        a.accepted_commit_ts,
        rm::COMMIT_TS,
        "the A-commit's ts, sealed"
    );
    assert!(rm::verifies(
        &leaf,
        &manifest::seal_signing_input(&a),
        &a.signature
    ));
    assert!(
        m.attempts.get(&rm::attempt()).is_none(),
        "accepted: the attempt ends"
    );
    // S4.18 T2-1d M2 ALLOW: the kernel stored the seal through the real publication, admitted on the accepted
    // checkpoint (the ticket closed): it reads back equal to the answer, and names the accepted attempt's checkpoint
    // and sequence
    assert_eq!(
        *w.answers.lock().unwrap().last().unwrap(),
        (rm::SEAL.to_string(), false)
    );
    // (S4.18) the repository's first accepted checkpoint is its activation: the descriptor, then the seal
    assert_eq!(
        w.md.markers.lock().unwrap().len(),
        commits + 2,
        "the descriptor and the seal"
    );
    assert_eq!(
        w.answers.lock().unwrap()[6..],
        [
            (rm::DESCRIPTOR.to_string(), false),
            (rm::SEAL.to_string(), false)
        ]
    );
    let descriptor = w.read_stored(&b, rm::DESCRIPTOR).unwrap().unwrap();
    rm::verified_descriptor(&leaf, &descriptor, &b);
    // (S4.18 T2-1d-3a) an NXBK kind-8 container: its body is the answer, its trailer verifies under the leaf
    let stored = w.read_stored(&b, rm::SEAL).unwrap().unwrap();
    let (body, ck) = rm::sealed_body(&leaf, &stored);
    assert_eq!(body, out);
    assert_eq!(ck, Some(b.checkpoint));
    let sealed = Acceptance::decode(&*body).unwrap();
    assert_eq!(
        (sealed.checkpoint_id.as_slice(), sealed.seq),
        (b.checkpoint.as_bytes().as_slice(), b.seq)
    );
    // the identical resend replays the same bytes; one acceptance, one seal
    assert_eq!(rm::propose(&m, &p).unwrap(), out);
    assert_eq!(w.fake.writes().iter().filter(|x| *x == "accept").count(), 1);
    assert_eq!(w.md.markers.lock().unwrap().len(), commits + 2);
    // the same seal put again (the kernel's resend path) replays through the real publisher: put-if-absent idempotence
    let seal = PutInput::seal(&b, stored.clone());
    w.put(&b, &seal).unwrap();
    assert_eq!(
        *w.answers.lock().unwrap().last().unwrap(),
        (rm::SEAL.to_string(), true)
    );
    // M2 DENY through the real publication: after the accept any other key of the attempt is refused (the ticket is
    // closed), and the seal of an attempt the acceptance did not commit is refused
    let late = PutInput {
        key: "snap/0000000000000001-c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4/00000001.sp".into(),
        ..seal.clone()
    };
    assert_eq!(w.put(&b, &late), Err(err::ERR_CONCEALED_NOT_FOUND));
    let mut other = b.clone();
    other.attempt = BackupAttemptId::from_bytes([0xBB; 16]).unwrap();
    let foreign = PutInput {
        key: "ckpt/0000000000000001.seal".into(),
        attempt: other.attempt,
        ..seal.clone()
    };
    assert_eq!(w.put(&other, &foreign), Err(err::ERR_CONCEALED_NOT_FOUND));
    assert_eq!(
        w.md.markers.lock().unwrap().len(),
        commits + 2,
        "nothing published"
    );
    // and a provider's seal put never reaches the writer
    assert_eq!(
        m.handle(PUT_REPOSITORY_OBJECT, &rm::put_body(rm::SEAL, b"seal")),
        Err(err::ERR_MALFORMED_MESSAGE)
    );
    w.store.writes.load(Ordering::SeqCst)
}

#[test]
fn e2e_on_the_in_memory_double_open_put_propose_is_accepted_and_every_retry_replays() {
    // the double refuses every write: a record written anywhere on the path fails the flow
    let bed = bed("t21c2-e2e-scope");
    let (_, home, _, _) = route_wiring(&bed, &home_ctx(), 1, false);
    assert_eq!(open_put_propose_accepted(Arc::new(Refuse), home), 0);
}

#[test]
fn e2e_on_a_real_cp014_pool_open_put_propose_is_accepted_and_the_pool_takes_no_record() {
    let bed = bed("t21c2-e2e-real");
    let (_, home, _, _) = route_wiring(&bed, &home_ctx(), 1, false);
    // SEAM-05 INV-IO-04: (B4) an inline repository object is durable in its publication commit; the pool takes nothing
    assert_eq!(open_put_propose_accepted(bed.drives(), home), 0);
}

/// The loopback bucket's limits document with `logical_total_bytes` at `ceiling` bytes (as PutBucketLimits writes it).
fn seed_limit(md: &Mem, ceiling: u64) {
    use nv_stx_metadata::records::bucket_limits::{BucketLimitEntry, BucketLimitsDocument};
    let bucket = home_ctx().bucket().unwrap().bucket;
    let s = MetadataScope::from_verified(&home_ctx(), ScopePurpose::ObjectIo).unwrap();
    let doc = BucketLimitsDocument {
        bucket: bucket.as_bytes().to_vec(),
        limits_generation: 1,
        entries: vec![BucketLimitEntry {
            dimension: 0x0004,
            ceiling: nv_stx_admission::LimitValue::Max(ceiling).to_bytes(),
            guaranteed: 0,
            burst: vec![1],
        }],
    };
    put_row(
        md,
        &s,
        &nv_stx_metadata::authority::BucketLimitsKey { bucket },
        &doc,
    );
}

/// The methods over `real` in a fresh process (no attempt held), the ticket adopted and record `RID` served whole: its
/// `rec/` part objects, in order.
fn served_in(real: Real<Refuse>) -> (StorageRecoveryMethods<Real<Refuse>>, Vec<Vec<u8>>) {
    use crate::recovery_methods::fetch::tests as ft;
    let s = *home_ctx().scope();
    let attempts = Arc::new(OpenAttempts::default());
    attempts.kernel_opened(rm::policy(), s, NamespaceEpoch::new(1).unwrap());
    let m = StorageRecoveryMethods::new(attempts, real, RELEASE, None);
    m.handle(
        nv_stx_backup::recovery_family::OPEN_CHECKPOINT,
        &rm::open_body(0),
    )
    .unwrap();
    let r = ft::record_ref_of(&m);
    let parts = ft::fetch_all(&m, &r)
        .into_iter()
        .map(|a| ft::part_object_in(s, rm::REPO, 0, &a.bytes))
        .collect();
    (m, parts)
}

/// S4.18 T2-1e-1a, the XO's V3' ruling: the per-namespace `rec/` cap is the loopback bucket's durable E8 quota. ALLOW:
/// a part within the quota is stored through the real publication. DENY: the next part past it is
/// `ADM_QUOTA_EXCEEDED`, nothing published; after a restart (a fresh process over the same metadata, the attempt
/// re-adopted and the record served again) the same part is still refused, the usage durable.
#[test]
fn v3_a_rec_part_past_the_loopback_buckets_quota_is_refused_and_still_refused_after_a_restart() {
    use crate::recovery_methods::fetch::tests as ft;
    let s = *home_ctx().scope();
    let mut real = Real::in_memory("t21e1a-v3-quota");
    ft::seed(&mut real.fake, s);
    // room for part 0 (312 bytes: a 200-byte chunk in its NXBK kind-6 container), not for part 1 beside it
    seed_limit(&real.md, 400);
    let (m, parts) = served_in(real);
    assert_eq!(parts.len(), 3);
    assert_eq!(parts[0].len(), 312);
    let key0 = nv_stx_backup::verify::data_record_key(&ft::RID, 0);
    let key1 = nv_stx_backup::verify::data_record_key(&ft::RID, 1);
    ft::put(&m, &key0, &parts[0]).unwrap();
    let commits = m.writer.md.markers.lock().unwrap().len();
    assert_eq!(
        ft::put(&m, &key1, &parts[1]),
        Err(nv_stx_errors::adm::ADM_QUOTA_EXCEEDED)
    );
    assert_eq!(m.writer.md.markers.lock().unwrap().len(), commits);
    let b = m.attempts.get(&rm::attempt()).unwrap();
    assert_eq!(m.writer.read_stored(&b, &key1).unwrap(), None);

    // restart: the in-memory attempts are gone; the metadata (and the bucket's usage) is what survives
    let StorageRecoveryMethods { writer, .. } = m;
    let mut again = Real::in_memory("t21e1a-v3-quota-2");
    again.md = writer.md;
    ft::seed(&mut again.fake, s);
    let (m, parts) = served_in(again);
    let commits = m.writer.md.markers.lock().unwrap().len();
    assert_eq!(
        ft::put(&m, &key1, &parts[1]),
        Err(nv_stx_errors::adm::ADM_QUOTA_EXCEEDED)
    );
    assert_eq!(m.writer.md.markers.lock().unwrap().len(), commits);
    let b = m.attempts.get(&rm::attempt()).unwrap();
    assert_eq!(
        m.writer.read_stored(&b, &key0).unwrap(),
        Some(parts[0].clone())
    );
    assert_eq!(m.writer.read_stored(&b, &key1).unwrap(), None);
}

/// S4.18 T2-1e-1a (nv-stx7's S4, create-only): DENY a DELETE and an overwrite of a stored `rec/` part under the
/// backup-writer context. The DELETE (object-io `delete_current`) is the concealed miss before anything is read; an
/// overwrite through the gate is refused (S2: not the served chunk) and one straight to the real publication is
/// `BAK_REPOSITORY_INTEGRITY`; nothing is published and the part reads back unchanged. ALLOW (the control): the same
/// part stored first is `written`, its identical repeat answers again with nothing published.
#[test]
fn s4_a_stored_rec_part_is_never_deleted_or_overwritten_by_the_backup_writer() {
    use crate::recovery_methods::fetch::tests as ft;
    use nv_stx_object_io::pipeline::delete::{DeleteRequest, delete_current};
    let s = *home_ctx().scope();
    let mut real = Real::in_memory("t21e1a-s4-create-only");
    ft::seed(&mut real.fake, s);
    let (m, parts) = served_in(real);
    let key0 = nv_stx_backup::verify::data_record_key(&ft::RID, 0);
    let first = ft::put(&m, &key0, &parts[0]).unwrap();
    let commits = m.writer.md.markers.lock().unwrap().len();
    assert_eq!(ft::put(&m, &key0, &parts[0]).unwrap(), first);
    assert_eq!(m.writer.md.markers.lock().unwrap().len(), commits);
    assert_eq!(
        *m.writer.answers.lock().unwrap(),
        vec![(key0.clone(), false), (key0.clone(), true)]
    );
    let b = m.attempts.get(&rm::attempt()).unwrap();

    // DELETE under the backup-writer context the writer itself mints for this key
    let (ctx, key, _) = m.writer.target(&b, &key0);
    assert_eq!(
        ctx.principal().kind,
        nv_stx_types::principal::PrincipalKind::BackupWriter
    );
    let bucket = ctx.bucket().unwrap().bucket;
    let (head, _) = m
        .writer
        .rt
        .block_on(read_current(&m.writer.md, &ctx, bucket, &key))
        .unwrap();
    let generation =
        InternalGenerationId::from_bytes(head.unwrap().current.as_slice().try_into().unwrap())
            .unwrap();
    let req = DeleteRequest {
        ctx: &ctx,
        bucket,
        key: &key,
        generation,
        commit_id: nv_stx_types::id::CommitId::from_bytes([0xC0; 16]).unwrap(),
        handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0xE0; 16]).unwrap(),
        removed_event_id: None,
        now_ns: 2_000,
        withdraw: &[],
        withdraw_ids: &[],
        withdraw_chunks: &[],
        versioning: None,
        marker_generation: None,
        bypass_governance: false,
        metered: false,
        metering_event_id: None,
    };
    let refused = m
        .writer
        .rt
        .block_on(delete_current(&m.writer.md, &req))
        .unwrap_err();
    assert_eq!(refused.code(), err::ERR_CONCEALED_NOT_FOUND);

    // overwrite: through the gate (other bytes are not the served chunk), then straight to the real publication
    let other = ft::part_object_in(s, rm::REPO, 0, b"other bytes");
    assert_eq!(
        ft::put(&m, &key0, &other),
        Err(bak::BAK_REPOSITORY_INTEGRITY)
    );
    let direct = PutInput {
        attempt: b.attempt,
        key: key0.clone(),
        scope: KeyScope::Rec {
            record_id: ft::RID,
            part: 0,
        },
        sha256: crate::recovery_methods::sha256(&other),
        bytes: other,
    };
    assert_eq!(
        m.writer.put(&b, &direct),
        Err(bak::BAK_REPOSITORY_INTEGRITY)
    );

    assert_eq!(
        m.writer.md.markers.lock().unwrap().len(),
        commits,
        "nothing published"
    );
    assert_eq!(
        m.writer.read_stored(&b, &key0).unwrap(),
        Some(parts[0].clone())
    );
}

/// S4.18 T5-1b, the SEAM-24 owner's ruling (e), the repository writer half: a package object at exactly the export's
/// effective bound (the worst-case part-0 container of `export_payload_max(effective)` payload bytes, the worst
/// case of a part 0, T5-1d folded) is written through the REAL writer path (the derived ingest under the engine's
/// B4 and the publication) and read back byte-equal, its frames whole; one byte more is over the bound and refused
/// before any write, nothing published. Once with a non-zero
/// `object_max` (`ticket_object_max` of the engine's default B4, as the BeginExport answer names it) and once with the 0
/// fallback (`effective_object_max(0)`, the writer at the largest B4 a namespace may have, which holds it).
#[test]
fn t51b_a_package_object_at_the_effective_bound_is_written_and_read_back() {
    use crate::recovery_methods::export::export_payload_max;
    use crate::recovery_methods::export::tests::worst_case_package;
    use nv_stx_backup::export as xp;
    let default_b4 = EngineLimits::DEFAULT.inline_max;
    let widest_b4 = nv_stx_metadata::value::INLINE_PAYLOAD_MAX as u64;
    for (tag, inline_max, object_max) in [
        ("t51b-e-nonzero", default_b4, ticket_object_max(default_b4)),
        ("t51b-e-fallback", widest_b4, 0),
    ] {
        let effective = xp::effective_object_max(object_max);
        let mut real = Real::in_memory(tag);
        real.inline_max = inline_max;
        let s = *home_ctx().scope();
        let attempts = Arc::new(OpenAttempts::default());
        attempts.kernel_opened(rm::policy(), s, NamespaceEpoch::new(1).unwrap());
        let m = StorageRecoveryMethods::new(attempts, real, RELEASE, None);
        m.handle(
            nv_stx_backup::recovery_family::OPEN_CHECKPOINT,
            &rm::open_body(0),
        )
        .unwrap();
        let limit = export_payload_max(effective);
        let (at, payload) = worst_case_package(limit);
        assert!(at.len() <= effective, "{tag}: {} > {effective}", at.len());
        rm::put(&m, rm::SNAP, &at);
        let b = m.attempts.get(&rm::attempt()).unwrap();
        let back = m.writer.read_stored(&b, rm::SNAP).unwrap().unwrap();
        assert_eq!(back, at, "{tag}");
        assert_eq!(xp::decode_object(&back).unwrap().frames.concat(), payload);
        // one byte more: over the bound, refused before any write
        let commits = m.writer.md.markers.lock().unwrap().len();
        let (over, _) = worst_case_package(limit + 1);
        assert!(over.len() > effective, "{tag}");
        assert_eq!(
            m.handle(PUT_REPOSITORY_OBJECT, &rm::put_body(rm::INV, &over)),
            Err(err::ERR_LIMIT_EXCEEDED),
            "{tag}"
        );
        assert_eq!(m.writer.md.markers.lock().unwrap().len(), commits, "{tag}");
        assert_eq!(m.writer.read_stored(&b, rm::INV).unwrap(), None, "{tag}");
        assert_eq!(m.writer.store.writes.load(Ordering::SeqCst), 0, "{tag}");
    }
}
